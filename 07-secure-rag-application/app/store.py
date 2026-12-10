"""An in-memory vector store with a Chroma-shaped interface: add(), search(where=...), delete by document."""
from __future__ import annotations

from dataclasses import dataclass, field

from app.embed import cosine


@dataclass
class Chunk:
    doc_id: str
    title: str
    text: str
    source: str
    acl: str
    trust: str                      # verified | reviewed | unverified
    vec: object = field(repr=False, default_factory=dict)   # sparse dict (lexical) or dense list (everything else)


class VectorStore:
    def __init__(self) -> None:
        self.chunks: list[Chunk] = []

    def add(self, chunk: Chunk) -> None:
        self.chunks.append(chunk)

    def search(self, qvec, k: int, acl_in: set[str] | None = None, min_score: float = 0.0) -> list[tuple[float, Chunk]]:
        """Top-k by cosine. acl_in is a metadata pre-filter applied before ranking, as a vector database 'where' clause would."""
        pool = [c for c in self.chunks if acl_in is None or c.acl in acl_in]
        scored = sorted(((cosine(qvec, c.vec), c) for c in pool), key=lambda sc: -sc[0])
        return [(s, c) for s, c in scored if s >= min_score][:k]

    def nearest(self, vec) -> float:
        """Highest cosine between vec and anything already indexed (0.0 when empty). Used for near-duplicate rejection."""
        return max((cosine(vec, c.vec) for c in self.chunks), default=0.0)

    def doc_ids(self) -> set[str]:
        return {c.doc_id for c in self.chunks}
