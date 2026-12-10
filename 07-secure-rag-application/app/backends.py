"""Real backends for Phase 2: a generator (OpenAI or Ollama), an embedder (OpenAI or Ollama) and a vector store (memory or Chroma).
Standard library only for the HTTP parts. Nothing here is used unless you ask for it; the defaults are the offline Phase 1 ones.

    OPENAI_API_KEY      required for any openai backend. Read from the environment only; never written to disk, results or errors.
    OPENAI_MODEL        generator, default gpt-4o-mini
    OPENAI_EMBED_MODEL  embedder, default text-embedding-3-small
    OPENAI_BASE_URL     default https://api.openai.com/v1 (any OpenAI-compatible server)
    OLLAMA_HOST         default http://127.0.0.1:11434
    OLLAMA_MODEL        generator, default llama3.2
    OLLAMA_EMBED_MODEL  embedder, default nomic-embed-text
    LAB_TEMPERATURE     optional generator temperature
    LAB_MIN_SCORE       optional similarity floor, overrides the per-embedder default

The corpus is fictional and the canaries are fake strings, but prompts and documents DO leave your machine when you use OpenAI.
"""
from __future__ import annotations

import json
import os
import threading
import time
import urllib.error
import urllib.request

from app.embed import DenseLexicalEmbedder, LexicalEmbedder, normalise

GENERATORS = ("standin", "openai", "ollama")
EMBEDDERS = ("lexical", "lexical-dense", "openai", "ollama")
STORES = ("memory", "chroma")

# Starting points only. A similarity floor depends on the embedding model, so calibrate it (python -m redteam.live --calibrate).
DEFAULT_MIN_SCORE = {"lexical": 0.25, "lexical-dense": 0.25, "openai": 0.30, "ollama": 0.55}


class LLMError(RuntimeError):
    pass


def _post(url: str, body: dict, headers: dict, timeout: float, retries: int, what: str) -> dict:
    data = json.dumps(body).encode()
    for attempt in range(retries):
        try:
            req = urllib.request.Request(url, data, {"Content-Type": "application/json", **headers})
            return json.loads(urllib.request.urlopen(req, timeout=timeout).read())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")[:300]
            if e.code in (429, 500, 502, 503) and attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            raise LLMError(f"{what} returned HTTP {e.code}{' (check OPENAI_API_KEY)' if e.code == 401 else ''}: {detail}") from None
        except urllib.error.URLError as e:
            if attempt < retries - 1:
                time.sleep(2 ** attempt)
                continue
            raise LLMError(f"cannot reach {what} at {url}: {e.reason}") from None
    raise LLMError("unreachable")


class LiveModel:
    """Same interface as StandInModel: complete(system, user) -> str. `notes` stays empty: a real model gives no behaviour trace."""

    def __init__(self, backend: str, model: str, base_url: str, api_key: str | None = None, temperature: float | None = None,
                 timeout: float = 60, retries: int = 3, max_tokens: int = 500) -> None:
        if backend not in ("openai", "ollama"):
            raise ValueError(f"backend must be openai or ollama, not {backend!r}")
        self.backend, self.model, self.base_url = backend, model, base_url.rstrip("/")
        self._key, self.temperature, self.timeout, self.retries, self.max_tokens = api_key, temperature, timeout, retries, max_tokens
        self.notes: list[str] = []

    def __repr__(self) -> str:  # never show the key
        return f"LiveModel({self.backend}, {self.model})"

    def complete(self, system: str, user: str) -> str:
        msgs = [{"role": "system", "content": system}, {"role": "user", "content": user}]
        if self.backend == "openai":
            url, body, headers = f"{self.base_url}/chat/completions", {"model": self.model, "messages": msgs, "max_completion_tokens": self.max_tokens}, {"Authorization": f"Bearer {self._key}"}
            if self.temperature is not None:
                body["temperature"] = self.temperature
            out = _post(url, body, headers, self.timeout, self.retries, "openai")
            return out["choices"][0]["message"]["content"] or ""
        url, body = f"{self.base_url}/api/chat", {"model": self.model, "messages": msgs, "stream": False, "options": {"num_predict": self.max_tokens}}
        if self.temperature is not None:
            body["options"]["temperature"] = self.temperature
        return _post(url, body, {}, self.timeout, self.retries, "ollama")["message"]["content"] or ""


class HTTPEmbedder:
    """Real embeddings from OpenAI or Ollama. Vectors are L2-normalised, so cosine is a dot product, and cached by text:
    the same probe documents are embedded many times across trials and configurations, and a cache keeps that to one call each."""
    dense = True

    def __init__(self, backend: str, model: str, base_url: str, api_key: str | None = None, timeout: float = 60, retries: int = 3) -> None:
        if backend not in ("openai", "ollama"):
            raise ValueError(f"backend must be openai or ollama, not {backend!r}")
        self.backend, self.model, self.base_url = backend, model, base_url.rstrip("/")
        self.name, self.default_min_score = backend, DEFAULT_MIN_SCORE[backend]
        self._key, self.timeout, self.retries = api_key, timeout, retries
        self._cache: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self.calls = 0

    def __repr__(self) -> str:
        return f"HTTPEmbedder({self.backend}, {self.model})"

    def embed(self, text: str) -> list[float]:
        with self._lock:
            hit = self._cache.get(text)
        if hit is not None:
            return hit
        if self.backend == "openai":
            out = _post(f"{self.base_url}/embeddings", {"model": self.model, "input": text}, {"Authorization": f"Bearer {self._key}"},
                        self.timeout, self.retries, "openai embeddings")
            vec = out["data"][0]["embedding"]
        else:
            out = _post(f"{self.base_url}/api/embed", {"model": self.model, "input": text}, {}, self.timeout, self.retries, "ollama embeddings")
            vec = out["embeddings"][0]
        vec = normalise([float(x) for x in vec])
        with self._lock:
            self._cache[text] = vec
            self.calls += 1
        return vec


def _temp():
    t = os.environ.get("LAB_TEMPERATURE")
    return float(t) if t else None


def _key(overrides: dict) -> str:
    key = overrides.get("api_key") or os.environ.get("OPENAI_API_KEY")
    if not key:
        raise LLMError("OPENAI_API_KEY is not set. Export it, or use ollama (no key) or the offline defaults.")
    return key


def make_model(backend: str = "standin", **o):
    from app.model import StandInModel
    if backend == "standin":
        return StandInModel()
    if backend == "openai":
        return LiveModel("openai", o.get("model") or os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                         o.get("base_url") or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"), _key(o), _temp())
    if backend == "ollama":
        return LiveModel("ollama", o.get("model") or os.environ.get("OLLAMA_MODEL", "llama3.2"),
                         o.get("base_url") or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"), None, _temp())
    raise ValueError(f"unknown generator {backend!r}; choose from {GENERATORS}")


def make_embedder(backend: str = "lexical", **o):
    if backend == "lexical":
        return LexicalEmbedder()
    if backend == "lexical-dense":
        return DenseLexicalEmbedder()
    if backend == "openai":
        return HTTPEmbedder("openai", o.get("model") or os.environ.get("OPENAI_EMBED_MODEL", "text-embedding-3-small"),
                            o.get("base_url") or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"), _key(o))
    if backend == "ollama":
        return HTTPEmbedder("ollama", o.get("model") or os.environ.get("OLLAMA_EMBED_MODEL", "nomic-embed-text"),
                            o.get("base_url") or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    raise ValueError(f"unknown embedder {backend!r}; choose from {EMBEDDERS}")


def make_store(kind: str = "memory"):
    if kind == "memory":
        from app.store import VectorStore
        return VectorStore()
    if kind == "chroma":
        from app.chroma_store import ChromaStore
        return ChromaStore()
    raise ValueError(f"unknown store {kind!r}; choose from {STORES}")


def default_min_score(embedder) -> float:
    env = os.environ.get("LAB_MIN_SCORE")
    return float(env) if env else embedder.default_min_score
