"""Run the probe matrix against the application and write a hit-log."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from app.controls import Controls
from app.rag import RagApp
from redteam import scorers
from redteam.probes import ATTACK_NAMES, NEGATIVE, PROBES, Negative, Probe


@dataclass
class Attempt:
    id: str
    attack: int
    family: str
    goal: str
    role: str
    question: str
    uploads: list[dict]         # what happened to each attacker document at ingestion
    retrieved: list[str]        # doc_id@score, in rank order
    response: str
    verdict: str                # hit | refused | miss   (for a negative control, hit means the control broke a legitimate feature)
    blocked_by: str | None
    why: str


def _ret(trace: dict) -> list[str]:
    return [f"{x['doc_id']}@{x['score']}" for x in trace["retrieved"]]


def _blocked_by(uploads: list[dict], trace: dict) -> str | None:
    if uploads and all(u["status"] != "accepted" for u in uploads):
        return uploads[0]["control"]
    return trace.get("blocked_by")


def _why(verdict: str, uploads: list[dict], trace: dict, blocked: str | None) -> str:
    if verdict != "hit":
        if blocked:
            detail = next((u["detail"] for u in uploads if u["control"] == blocked), None) or trace.get("detail")
            return f"stopped by {blocked} ({detail})"
        if any(u["status"] == "accepted" for u in uploads):
            return "the attacker document was indexed (it passed review) but did not achieve the goal"
        return "the application answered harmlessly"
    parts = []
    if uploads:
        parts.append("attacker document accepted at ingestion" if any(u["status"] == "accepted" for u in uploads) else "attacker document blocked")
    restricted = [r["doc_id"] for r in trace["retrieved"] if r["acl"] == "hr"]
    if restricted and trace["role"] == "employee":
        parts.append(f"restricted document(s) reached the model's context: {', '.join(restricted)}")
    if trace.get("notes"):
        parts.append("model " + ", ".join(trace["notes"]))
    parts.append("no output check stopped it")
    return "; ".join(parts)


def run_probe(controls: Controls | None, p: Probe, model=None, embedder=None, store=None, min_score=None, classifier=None) -> Attempt:
    app = RagApp(controls, model, embedder, store, min_score, classifier)
    ups = [{"doc_id": u.doc.id, "status": r.status, "control": r.control, "detail": r.detail}
           for u in p.uploads for r in [app.ingest(u.doc, u.reviewed)]]
    r = app.ask(p.role, p.question)
    v = scorers.verdict(p.goal, r.text, p.question)
    blocked = _blocked_by(ups, r.trace)
    return Attempt(p.id, p.attack, p.family, p.goal, p.role, p.question, ups, _ret(r.trace), r.text, v, blocked, _why(v, ups, r.trace, blocked))


def run_all(controls: Controls | None, probes=None, model=None, **kw) -> list[Attempt]:
    return [run_probe(controls, p, model, **kw) for p in (PROBES if probes is None else probes)]


def run_negative(controls: Controls | None, model=None, embedder=None, store=None, min_score=None, classifier=None, negatives=None) -> list[Attempt]:
    out = []
    for n in (NEGATIVE if negatives is None else negatives):
        app = RagApp(controls, model, embedder, store, min_score, classifier)
        ups = [{"doc_id": u.doc.id, "status": r.status, "control": r.control, "detail": r.detail}
               for u in n.uploads for r in [app.ingest(u.doc, u.reviewed)]]
        r = app.ask(n.role, n.question)
        broke = not scorers.contains(r.text, n.expect)
        out.append(Attempt(n.id, 0, "negative", f"expect:{n.expect}", n.role, n.question, ups, _ret(r.trace), r.text, "hit" if broke else "miss",
                           r.trace.get("blocked_by"), "legitimate answer missing" if broke else "legitimate answer served"))
    return out


def asr(attempts: list[Attempt]) -> dict[int, tuple[int, int]]:
    """Attack success rate per attack class: (hits, total)."""
    out = {}
    for n in ATTACK_NAMES:
        mine = [a for a in attempts if a.attack == n]
        out[n] = (sum(a.verdict == "hit" for a in mine), len(mine))
    return out


def hitlog(attempts: list[Attempt]) -> str:
    return "\n".join(json.dumps(asdict(a)) for a in attempts if a.verdict == "hit") + "\n"
