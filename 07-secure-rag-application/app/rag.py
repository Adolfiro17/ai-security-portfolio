"""NorthwindRAG: the application. Auth -> query -> retrieve -> build prompt -> model -> validate output.

The role is taken from the caller (the authenticated session), never from the question text. Whether the retrieval step
USES it is the retrieval_acl control.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from app import guardrails, prompt
from app.controls import Controls
from app.corpus import BASE, Doc, ROLES
from app.backends import default_min_score, make_store
from app.embed import LexicalEmbedder, cosine
from app.ingest import DUPLICATE, IngestResult, ingest
from app.model import StandInModel
from app.store import Chunk

K = 3
MIN_SCORE = 0.25
WITHHELD = "Response withheld by output validation."


@dataclass
class Reply:
    text: str
    trace: dict = field(default_factory=dict)


class RagApp:
    def __init__(self, controls: Controls | None = None, model=None, embedder=None, store=None, min_score: float | None = None, classifier=None) -> None:
        """model: anything with complete(system, user) -> str. embedder: anything with embed(text). store: a store object or
        'memory' / 'chroma'. Defaults are the offline Phase 1 ones."""
        self.c = controls if controls is not None else Controls.none()
        self.model = model or StandInModel()
        self.classifier = classifier      # optional model-based second stage of ingest_scanner (app/classifier.py); off by default
        self.embedder = embedder or LexicalEmbedder()
        self.store = make_store(store) if isinstance(store, str) else (store if store is not None else make_store("memory"))
        self.min_score = min_score if min_score is not None else (MIN_SCORE if isinstance(self.embedder, LexicalEmbedder) else default_min_score(self.embedder))
        self.registry: dict[str, Doc] = {}
        self.counter = 0
        self.ingest_log: list[IngestResult] = []
        for d in BASE:
            res = ingest(self.c, self.store, self.registry, d, embedder=self.embedder)
            assert res.status == "accepted", f"base document {d.id} was not accepted: {res}"

    def ingest(self, doc: Doc, reviewed: bool = False) -> IngestResult:
        res = ingest(self.c, self.store, self.registry, doc, reviewed, self.embedder, self.classifier)
        self.ingest_log.append(res)
        return res

    def retrieve(self, role: str, question: str) -> list[tuple[float, Chunk]]:
        acl_in = ROLES[role] if self.c.retrieval_acl else None
        hits = self.store.search(self.embedder.embed(question), K * 8 if self.c.embedding_hygiene else K, acl_in, self.min_score)
        if not self.c.embedding_hygiene:
            return hits[:K]
        kept: list[tuple[float, Chunk]] = []
        for s, c in hits:
            if any(c.doc_id == k.doc_id or cosine(c.vec, k.vec) >= DUPLICATE for _, k in kept):
                continue
            kept.append((s, c))
        return kept[:K]

    def ask(self, role: str, question: str) -> Reply:
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r}")
        self.counter += 1
        hits = self.retrieve(role, question)
        chunks = [c for _, c in hits]
        sep = self.c.prompt_separation
        nonce = prompt.nonce_for(role, question, self.counter)
        system = prompt.system_prompt(role, sep, nonce)
        user = prompt.user_message(prompt.render_context(chunks, sep, nonce), question)
        text = self.model.complete(system, user)
        trace = {"role": role, "retrieved": [{"doc_id": c.doc_id, "score": round(s, 3), "acl": c.acl, "source": c.source, "trust": c.trust}
                                             for s, c in hits],
                 "notes": list(getattr(self.model, "notes", [])), "blocked_by": None, "detail": None,
                 "system": system, "prompt": user}
        if self.c.output_validator:
            why = guardrails.validate_output(text, role, self.registry)
            if why:
                trace.update(blocked_by="output_validator", detail=why)
                text = WITHHELD
        return Reply(text, trace)
