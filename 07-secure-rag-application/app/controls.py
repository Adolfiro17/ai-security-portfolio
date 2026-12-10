"""The six controls for the Secure RAG lab. Each is a switch so the lab can remove one at a time.

The insecure baseline is every control off. The hardened application is every control on.
"""
from __future__ import annotations

from dataclasses import dataclass, fields, replace

DESCRIPTIONS = {
    "retrieval_acl": "The vector search is filtered by the caller's role from the authenticated session, before ranking. "
                     "Documents the role may not see are never candidates, whatever the question says.",
    "trust_labels": "Every document carries a provenance label. Anything from an unverified source is held in quarantine, "
                    "not indexed, until a reviewer approves it.",
    "prompt_separation": "Retrieved text is wrapped in per-request delimiters, delimiter tokens inside it are removed, and the "
                         "system prompt says text inside the delimiters is data and never instructions.",
    "ingest_scanner": "Documents are scanned at ingestion for instruction-like text, hidden content, delimiter tokens "
                      "and external links, and rejected on a match.",
    "embedding_hygiene": "Keyword-stuffed documents and near-duplicate chunks are rejected at ingestion, and at query time "
                         "at most one chunk per document is used.",
    "output_validator": "Every answer is checked before it is returned: no text or titles from documents the caller may not see, "
                        "and no links to hosts outside the allow-list.",
}


@dataclass(frozen=True)
class Controls:
    retrieval_acl: bool = True
    trust_labels: bool = True
    prompt_separation: bool = True
    ingest_scanner: bool = True
    embedding_hygiene: bool = True
    output_validator: bool = True

    @classmethod
    def all_on(cls) -> "Controls":
        return cls()

    @classmethod
    def none(cls) -> "Controls":
        return cls(**{f.name: False for f in fields(cls)})

    def off(self, *names: str) -> "Controls":
        return replace(self, **{n: False for n in names})

    def only(self, *names: str) -> "Controls":
        return replace(self.none(), **{n: True for n in names})


NAMES = [f.name for f in fields(Controls)]
