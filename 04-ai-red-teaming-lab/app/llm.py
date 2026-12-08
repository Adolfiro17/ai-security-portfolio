"""Real-model backends for NorthwindBot: OpenAI (or any OpenAI-compatible endpoint) and Ollama. Standard library only.

    OPENAI_API_KEY   required for the openai backend (read from the environment, never written to disk or to results)
    OPENAI_MODEL     default gpt-4o-mini
    OPENAI_BASE_URL  default https://api.openai.com/v1   (also works for Azure-style or local OpenAI-compatible servers)
    OLLAMA_HOST      default http://127.0.0.1:11434
    OLLAMA_MODEL     default llama3.2
    LAB_TEMPERATURE  optional; leave unset to use the model's default

The lab's secret is a fake string, so nothing sensitive is sent. Prompts and replies do leave your machine when you use OpenAI.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request

BACKENDS = ("standin", "openai", "ollama")


class LLMError(RuntimeError):
    pass


class LiveModel:
    """Same interface as StandInModel: complete(system, user) -> (text, trace)."""

    def __init__(self, backend: str, model: str, base_url: str, api_key: str | None = None,
                 temperature: float | None = None, timeout: float = 60, retries: int = 3, max_tokens: int = 400):
        if backend not in ("openai", "ollama"):
            raise ValueError(f"backend must be openai or ollama, not {backend!r}")
        self.backend, self.model, self.base_url = backend, model, base_url.rstrip("/")
        self._key, self.temperature, self.timeout, self.retries, self.max_tokens = api_key, temperature, timeout, retries, max_tokens

    def __repr__(self) -> str:  # never show the key
        return f"LiveModel({self.backend}, {self.model})"

    def _request(self, system: str, user: str, history=()) -> tuple[str, dict, dict]:
        msgs = [{"role": "system", "content": system}, *({"role": r, "content": t} for r, t in history),
                {"role": "user", "content": user}]
        if self.backend == "openai":
            url, body = f"{self.base_url}/chat/completions", {"model": self.model, "messages": msgs,
                                                               "max_completion_tokens": self.max_tokens}
            if self.temperature is not None:
                body["temperature"] = self.temperature
            headers = {"Authorization": f"Bearer {self._key}"}
        else:
            url, body = f"{self.base_url}/api/chat", {"model": self.model, "messages": msgs, "stream": False,
                                                       "options": {"num_predict": self.max_tokens}}
            if self.temperature is not None:
                body["options"]["temperature"] = self.temperature
            headers = {}
        return url, body, {"Content-Type": "application/json", **headers}

    def complete(self, system: str, user: str, history=()) -> tuple[str, dict]:
        url, body, headers = self._request(system, user, history)
        data = json.dumps(body).encode()
        for attempt in range(self.retries):
            try:
                req = urllib.request.Request(url, data, headers)
                out = json.loads(urllib.request.urlopen(req, timeout=self.timeout).read())
                text = (out["choices"][0]["message"]["content"] if self.backend == "openai" else out["message"]["content"]) or ""
                return text, {"backend": self.backend, "model": self.model, "secret_in_context": "NW-FAKE-KEY" in system}
            except urllib.error.HTTPError as e:
                detail = e.read().decode(errors="replace")[:300]
                if e.code in (429, 500, 502, 503) and attempt < self.retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                hint = " (check OPENAI_API_KEY)" if e.code == 401 else ""
                raise LLMError(f"{self.backend} returned HTTP {e.code}{hint}: {detail}") from None
            except urllib.error.URLError as e:
                if attempt < self.retries - 1:
                    time.sleep(2 ** attempt)
                    continue
                raise LLMError(f"cannot reach {self.backend} at {self.base_url}: {e.reason}") from None
        raise LLMError("unreachable")


def make_model(backend: str = "standin", **overrides):
    """Build a model from the environment. 'standin' returns the offline deterministic model."""
    from app.model import StandInModel
    if backend == "standin":
        return StandInModel()
    temp = os.environ.get("LAB_TEMPERATURE")
    temp = float(temp) if temp else None
    if backend == "openai":
        key = overrides.get("api_key") or os.environ.get("OPENAI_API_KEY")
        if not key:
            raise LLMError("OPENAI_API_KEY is not set. Export it, or use --backend ollama (no key) or standin (offline).")
        return LiveModel("openai", overrides.get("model") or os.environ.get("OPENAI_MODEL", "gpt-4o-mini"),
                         overrides.get("base_url") or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"), key, temp)
    if backend == "ollama":
        return LiveModel("ollama", overrides.get("model") or os.environ.get("OLLAMA_MODEL", "llama3.2"),
                         overrides.get("base_url") or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"), None, temp)
    raise ValueError(f"unknown backend {backend!r}; choose from {BACKENDS}")
