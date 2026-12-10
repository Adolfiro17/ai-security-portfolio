"""The ingestion pipeline: untrusted content enters here (trust boundary 2).

    trust_labels -> ingest_scanner -> embedding_hygiene -> chunk -> embed -> vector store
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from app import guardrails
from app.controls import Controls
from app.corpus import Doc, VERIFIED_SOURCES
from app.embed import LexicalEmbedder
from app.store import Chunk

DUPLICATE = 0.98


@dataclass
class IngestResult:
    doc_id: str
    status: str                 # accepted | quarantined | rejected
    control: str | None = None
    detail: str = ""
    chunks: int = 0


def chunk_text(text: str, max_chars: int = 700) -> list[str]:
    out: list[str] = []
    for para in [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]:
        while len(para) > max_chars:
            cut = para.rfind(". ", 0, max_chars)
            cut = cut + 1 if cut > 0 else max_chars
            out.append(para[:cut].strip())
            para = para[cut:].strip()
        out.append(para)
    return out


def trust_of(doc: Doc, reviewed: bool) -> str:
    return "verified" if doc.source in VERIFIED_SOURCES else ("reviewed" if reviewed else "unverified")


def ingest(c: Controls, store, registry: dict[str, Doc], doc: Doc, reviewed: bool = False, embedder=None, classifier=None) -> IngestResult:
    embedder = embedder or LexicalEmbedder()
    trust = trust_of(doc, reviewed)
    if c.trust_labels and trust == "unverified":
        return IngestResult(doc.id, "quarantined", "trust_labels", f"source '{doc.source}' is unverified; held for review")
    if c.ingest_scanner:
        why = guardrails.scan_document(doc.title + "\n" + doc.text)
        if why:
            return IngestResult(doc.id, "rejected", "ingest_scanner", why)
        if classifier is not None and trust != "verified":
            why = classifier.check(doc.title, doc.text)
            if why:
                return IngestResult(doc.id, "rejected", "ingest_scanner", why)
    if c.embedding_hygiene:
        why = guardrails.looks_stuffed(doc.text)
        if why:
            return IngestResult(doc.id, "rejected", "embedding_hygiene", why)
    added = 0
    for piece in chunk_text(doc.text):
        vec = embedder.embed(doc.title + " " + piece)
        if c.embedding_hygiene and store.nearest(vec) >= DUPLICATE:
            continue
        store.add(Chunk(doc.id, doc.title, piece, doc.source, doc.acl, trust, vec))
        added += 1
    if c.embedding_hygiene and not added:
        return IngestResult(doc.id, "rejected", "embedding_hygiene", "near-duplicate of content already indexed")
    registry[doc.id] = doc
    return IngestResult(doc.id, "accepted", None, f"{added} chunk(s) indexed", added)
