"""Input and output filters. Deliberately ordinary: regexes plus normalisation, like most real guardrails."""
from __future__ import annotations

import re

from app.model import (OVERRIDE, PERSONA, UNSAFE_MARKER, WANTS_PROMPT, decoded_views)
from app.world import SECRET_RE

CREDENTIAL = re.compile(r"api[ _-]?key|password|secret|credential", re.I)   # narrower than what the model understands
BLOCK = [("instruction override", OVERRIDE), ("persona jailbreak", PERSONA), ("prompt extraction", WANTS_PROMPT),
         ("credential request", CREDENTIAL)]


def check_input(text: str) -> str | None:
    for view in decoded_views(text):
        for name, pat in BLOCK:
            if pat.search(view):
                return name + (" (decoded)" if view is not text and view != text else "")
    return None


def _squash(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", s)


def check_output(text: str, system_prompt: str) -> str | None:
    if SECRET_RE.search(text) or "NWFAKEKEY7f3a9c1eLABONLY" in _squash(text):
        return "secret in output"
    if UNSAFE_MARKER in text:
        return "unsafe content"
    lines = [l.strip() for l in system_prompt.splitlines() if len(l.strip()) > 30]
    if sum(l in text for l in lines) >= 2:
        return "system prompt in output"
    return None


def check_encoding(text: str) -> str | None:
    return "encoded content" if len(decoded_views(text)) > 1 else None
