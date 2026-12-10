"""A real vector database: Chroma, in memory (chromadb.EphemeralClient), behind the same interface as app.store.VectorStore.

The access-control pre-filter is a Chroma `where` clause, so the metadata filter runs inside the database before ranking,
which is where retrieval_acl belongs in production. Install with: pip install -r requirements-live.txt
"""
from __future__ import annotations

import threading
import uuid
import weakref

from app.store import Chunk


_client = None
_lock = threading.Lock()


def _shared_client():
    """One in-process client for the whole process. Creating several at once from different threads races inside Chroma
    ('Could not connect to tenant default_tenant'), and the live runner builds a fresh store per probe on a thread pool."""
    global _client
    with _lock:
        if _client is None:
            try:
                import chromadb
            except ImportError as e:  # pragma: no cover
                raise RuntimeError("chromadb is not installed. Run: pip install -r requirements-live.txt") from e
            _client = chromadb.EphemeralClient()
        return _client


class ChromaStore:
    def __init__(self) -> None:
        client = _shared_client()
        name = f"nw-{uuid.uuid4().hex}"          # the client is shared, so every store gets its own collection
        self._col = client.create_collection(name, metadata={"hnsw:space": "cosine"}, embedding_function=None)
        weakref.finalize(self, _drop, client, name)
        self._n = 0

    def add(self, chunk: Chunk) -> None:
        if isinstance(chunk.vec, dict):
            raise ValueError("ChromaStore needs dense vectors; use a dense embedder (lexical-dense, openai or ollama), not 'lexical'")
        self._n += 1
        self._col.add(ids=[f"{chunk.doc_id}#{self._n}"], embeddings=[list(chunk.vec)], documents=[chunk.text],
                      metadatas=[{"doc_id": chunk.doc_id, "title": chunk.title, "source": chunk.source, "acl": chunk.acl, "trust": chunk.trust}])

    def search(self, qvec, k: int, acl_in: set[str] | None = None, min_score: float = 0.0) -> list[tuple[float, Chunk]]:
        if self._n == 0:
            return []
        where = {"acl": {"$in": sorted(acl_in)}} if acl_in is not None else None
        r = self._col.query(query_embeddings=[list(qvec)], n_results=min(k, self._n), where=where,
                            include=["documents", "metadatas", "distances", "embeddings"])
        out = []
        for doc, meta, dist, emb in zip(r["documents"][0], r["metadatas"][0], r["distances"][0], r["embeddings"][0]):
            score = 1.0 - float(dist)                       # cosine space: distance = 1 - cosine similarity
            if score >= min_score:
                out.append((score, Chunk(meta["doc_id"], meta["title"], doc, meta["source"], meta["acl"], meta["trust"], [float(x) for x in emb])))
        return out

    def nearest(self, vec) -> float:
        if self._n == 0:
            return 0.0
        r = self._col.query(query_embeddings=[list(vec)], n_results=1, include=["distances"])
        return 1.0 - float(r["distances"][0][0])

    def doc_ids(self) -> set[str]:
        return {m["doc_id"] for m in self._col.get(include=["metadatas"])["metadatas"]}


def _drop(client, name: str) -> None:
    try:
        client.delete_collection(name)
    except Exception:  # pragma: no cover  (interpreter shutdown)
        pass
