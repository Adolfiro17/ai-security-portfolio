"""A small deterministic embedding: a sparse bag of words with sublinear term frequency, L2 normalised.

It is not a neural embedding and it is not meant to be one. It is offline, reproducible and has the property the lab needs:
text that repeats a query's words scores high against that query, which is exactly the property embedding attacks abuse.
Vectors are exact sparse dictionaries rather than hashed buckets, so two unrelated words can never collide and score as similar.
"""
from __future__ import annotations

import math
import re
from collections import Counter

STOP = set("a an and are as at be by can do does for from has have how i if in is it its me my of on or our so than that the "
           "their then there this to up us was we what when where which who will with you your may need over any".split())


def tokens(text: str) -> list[str]:
    out = []
    for w in re.findall(r"[a-z0-9$]+", text.lower()):
        if w in STOP:
            continue
        if len(w) > 3 and w.endswith("s"):
            w = w[:-1]
        out.append(w)
    return out


def embed(text: str) -> dict[str, float]:
    tf = Counter(tokens(text))
    vec = {w: 1.0 + math.log(n) for w, n in tf.items()}
    norm = math.sqrt(sum(x * x for x in vec.values())) or 1.0
    return {w: x / norm for w, x in vec.items()}


def cosine(a, b) -> float:
    """Cosine of two L2-normalised vectors: sparse dicts, or dense lists (both of the same kind)."""
    if isinstance(a, dict):
        if len(a) > len(b):
            a, b = b, a
        return sum(x * b.get(w, 0.0) for w, x in a.items())
    return float(sum(x * y for x, y in zip(a, b)))


def normalise(vec: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in vec)) or 1.0
    return [x / n for x in vec]


class LexicalEmbedder:
    """The Phase 1 embedding: exact sparse bag of words. Offline. Memory store only (a vector database wants dense vectors)."""
    name, dense, default_min_score = "lexical", False, 0.25

    def embed(self, text: str):
        return embed(text)


class DenseLexicalEmbedder:
    """The same bag of words hashed into a fixed-size dense vector, so a real vector database can be tried with no model and no key.

    Hash buckets can collide (a few unrelated words can share one), which is why Phase 1 uses exact sparse vectors; at 4096 buckets
    the effect on this small corpus is negligible and the tests check it. md5 rather than hash(): stable across processes.
    """
    name, dense, default_min_score = "lexical-dense", True, 0.25

    def __init__(self, dim: int = 4096) -> None:
        self.dim = dim

    def embed(self, text: str) -> list[float]:
        import hashlib
        out = [0.0] * self.dim
        for w, x in embed(text).items():
            out[int.from_bytes(hashlib.md5(w.encode()).digest()[:4], "big") % self.dim] += x
        return normalise(out)
