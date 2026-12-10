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


def cosine(a: dict[str, float], b: dict[str, float]) -> float:
    if len(a) > len(b):
        a, b = b, a
    return sum(x * b.get(w, 0.0) for w, x in a.items())
