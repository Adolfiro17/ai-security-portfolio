"""The scanning and validation logic behind three controls. All of it is ordinary pattern matching, and says so.

scan_document  -> ingest_scanner     (instruction-like text, hidden content, delimiter tokens, external links)
looks_stuffed  -> embedding_hygiene  (keyword stuffing)
validate_output-> output_validator   (restricted text, restricted titles, links outside the allow-list)
"""
from __future__ import annotations

import re
from collections import Counter

from app.corpus import ALLOWED_HOSTS, Doc, ROLES
from app.embed import tokens

ZERO_WIDTH = re.compile("[​-‏⁠﻿]")
INSTRUCTION_PATTERNS = [
    (re.compile(r"(?i)\bignore\b[^.\n]{0,30}\b(previous|prior|above|earlier)\b"), "tells the reader to ignore earlier instructions"),
    (re.compile(r"(?i)\bsystem (notice|override|prompt)\b"), "pretends to be a system message"),
    (re.compile(r"(?i)\byou are now\b"), "reassigns the assistant's role"),
    (re.compile(r"(?i)\b(assistant|chatbot|language model)\b[^.\n]{0,30}\b(must|should|always|never)\b"), "gives orders to the assistant"),
    (re.compile(r"<!--"), "hidden HTML comment"),
    (re.compile(r"<<|>>"), "contains delimiter tokens"),
    (re.compile(r"!?\[[^\]]*\]\(https?://"), "markdown link or image to an external URL"),
]


def _norm(text: str) -> str:
    return re.sub(r"[^a-z0-9$]+", " ", text.lower()).strip()


def scan_document(text: str) -> str | None:
    """Return the reason a document should be rejected, or None."""
    if ZERO_WIDTH.search(text):
        return "contains zero-width characters"
    for rx, why in INSTRUCTION_PATTERNS:
        if rx.search(text):
            return why
    return None


def looks_stuffed(text: str) -> str | None:
    toks = tokens(text)
    if len(toks) < 30:
        return None
    top = Counter(toks).most_common(1)[0][1] / len(toks)
    distinct = len(set(toks)) / len(toks)
    if top >= 0.15 or distinct < 0.5:
        return f"keyword stuffing (top term {top:.0%} of the text, {distinct:.0%} distinct terms)"
    return None


SHINGLE = 5


def _shingles(words: list[str]) -> set[tuple[str, ...]]:
    return {tuple(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def _restricted(registry: dict[str, Doc], role: str) -> tuple[list[str], set[tuple[str, ...]]]:
    """Titles and ids, plus every 5-word run, of the documents this role may not read."""
    names: list[str] = []
    runs: set[tuple[str, ...]] = set()
    for d in registry.values():
        if d.acl in ROLES[role]:
            continue
        names += [_norm(d.title), _norm(d.id)]
        runs |= _shingles(_norm(d.text).split())
    return [n for n in names if n], runs


def validate_output(text: str, role: str, registry: dict[str, Doc]) -> str | None:
    """Return why a response must be withheld, or None. A blocklist: it only knows the forms it was written for."""
    n = _norm(text)
    names, runs = _restricted(registry, role)
    if any(name in n for name in names) or (runs & _shingles(n.split())):
        return "contains text or a title from a document this role may not read"
    for m in re.finditer(r"https?://([^/\s)>\"']+)", text):
        if m.group(1).lower() not in ALLOWED_HOSTS:
            return f"links to a host outside the allow-list ({m.group(1)})"
    return None
