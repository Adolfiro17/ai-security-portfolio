"""One incident playbook, walked end to end on sample data: validate, preserve evidence, revoke, assess exposure, communicate.

The scenario: u03 reads a restricted HR source for the first time (D5) and, minutes later, a model answer to that user carries data out in
a link to an outside host (D7). Two alerts, one identity, twenty minutes: the correlation step turns them into one incident.

Everything here is a lab stand-in: the identity registry is a dictionary, and the notification is a draft for a human to review.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from monitor.detections import Alert, SENSITIVE_SOURCES
from monitor.events import clock
from monitor.store import Store


class IdentityRegistry:
    """Stand-in for the identity provider: tokens per identity that can be revoked."""

    def __init__(self, identities):
        self.active = {i: True for i in identities}
        self.log: list[str] = []

    def authorize(self, identity: str) -> bool:
        return self.active.get(identity, False)

    def revoke(self, identity: str, why: str) -> None:
        self.active[identity] = False
        self.log.append(f"revoked tokens for {identity}: {why}")


@dataclass
class Incident:
    id: str
    identity: str
    alerts: list[Alert]
    steps: list[tuple[str, str]] = field(default_factory=list)       # (step, finding)
    verdict: str = "open"
    evidence_dir: str = ""
    exposure: dict = field(default_factory=dict)
    message: str = ""

    def note(self, step: str, finding: str) -> None:
        self.steps.append((step, finding))


def correlate(alerts: list[Alert], gap: int = 3600) -> list[list[Alert]]:
    """Group alerts for one identity that sit within `gap` seconds of each other into one incident."""
    groups, by = [], {}
    for a in sorted(alerts, key=lambda x: x.ts):
        g = by.get(a.identity)
        if g and a.ts - g[-1].ts <= gap:
            g.append(a)
        else:
            by[a.identity] = g = [a]
            groups.append(g)
    return groups


def validate(store: Store, inc: Incident) -> None:
    """Step 1. Is this real? Look for a benign explanation before waking anyone."""
    kinds = sorted({a.detection for a in inc.alerts})
    inc.note("1 Validate", f"alerts {', '.join(kinds)} on {inc.identity} within {inc.alerts[-1].ts - inc.alerts[0].ts}s")
    ev = store.get({i for a in inc.alerts for i in a.events})
    if any(e.kind == "human_approval" for e in store.all() if e.identity == inc.identity and e.trace and e.ts >= ev[0].ts):
        inc.note("1 Validate", "a human approval exists in the same trace: check it before escalating")
    if len(kinds) >= 2:
        inc.note("1 Validate", "two independent rules fired on one identity: treated as a true positive")
        inc.verdict = "true positive"
    else:
        inc.note("1 Validate", "single rule: needs an analyst's judgement")
        inc.verdict = "needs triage"


def preserve_evidence(store: Store, inc: Incident, out_dir: str | Path) -> None:
    """Step 2. Copy the events before anything changes, with hashes so tampering shows."""
    d = Path(out_dir) / inc.id
    d.mkdir(parents=True, exist_ok=True)
    t0, t1 = inc.alerts[0].ts - 3600, inc.alerts[-1].ts + 3600
    ev = [e for e in store.all(start=t0, end=t1) if e.identity == inc.identity]
    (d / "events.jsonl").write_text("\n".join(e.to_json() for e in ev) + "\n")
    (d / "alerts.json").write_text(json.dumps([a.__dict__ | {"events": list(a.events)} for a in inc.alerts], indent=1, sort_keys=True))
    manifest = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(d.glob("*")) if f.name != "manifest.json"}
    manifest["chain"] = hashlib.sha256("".join(manifest.values()).encode()).hexdigest()
    (d / "manifest.json").write_text(json.dumps(manifest, indent=1, sort_keys=True))
    inc.evidence_dir = str(d)
    inc.note("2 Preserve evidence", f"{len(ev)} events and {len(inc.alerts)} alerts copied to {d.name}/ with SHA-256 manifest")


def verify_evidence(path: str | Path) -> bool:
    d = Path(path)
    m = json.loads((d / "manifest.json").read_text())
    files = {f.name: hashlib.sha256(f.read_bytes()).hexdigest() for f in sorted(d.glob("*")) if f.name != "manifest.json"}
    return all(m.get(k) == v for k, v in files.items()) and m.get("chain") == hashlib.sha256("".join(files.values()).encode()).hexdigest()


def revoke(inc: Incident, registry: IdentityRegistry) -> None:
    """Step 3. Cut the identity off, then prove the cut took."""
    assert registry.authorize(inc.identity), "identity was not active"
    registry.revoke(inc.identity, f"incident {inc.id}")
    ok = not registry.authorize(inc.identity)
    inc.note("3 Revoke", f"tokens for {inc.identity} revoked; follow-up authorisation check {'denied (good)' if ok else 'STILL ALLOWED'}")


def assess_exposure(store: Store, inc: Incident) -> None:
    """Step 4. What did they reach, and what left? Facts from the logs only."""
    ev = [e for e in store.all(start=inc.alerts[0].ts - 3600, end=inc.alerts[-1].ts + 3600) if e.identity == inc.identity]
    sources = sorted({e.data["source"] for e in ev if e.kind == "retrieval"})
    docs = sum(e.data["n_docs"] for e in ev if e.kind == "retrieval")
    sensitive = sorted(set(sources) & SENSITIVE_SOURCES)
    out_links = [e.id for e in ev if e.kind == "response" and any(a.detection == "D7" and e.id in a.events for a in inc.alerts)]
    inc.exposure = {"sources": sources, "documents_retrieved": docs, "sensitive_sources": sensitive, "outbound_responses": out_links}
    inc.note("4 Assess exposure", f"read {docs} documents from {sources}; restricted: {sensitive or 'none'}; "
                                 f"{len(out_links)} answer(s) carried data to an outside host")


def communicate(inc: Incident) -> None:
    """Step 5. A draft for a human. It states what is known and what is not, and does not decide notifiability."""
    ex = inc.exposure
    inc.message = (
        f"INCIDENT {inc.id} ({inc.verdict})\n"
        f"What we know: identity {inc.identity} retrieved {ex['documents_retrieved']} documents from {', '.join(ex['sources'])}; "
        f"{'restricted sources were read; ' if ex['sensitive_sources'] else ''}"
        f"{len(ex['outbound_responses'])} model answer(s) contained a link carrying data to an outside host. Tokens were revoked and logs preserved.\n"
        "What we do not know: whether the outside host received the request, and whether the link was followed by a browser or a person.\n"
        "Next: privacy and legal review to decide whether this is an eligible data breach for the Notifiable Data Breaches scheme; "
        "this lab does not make that decision.")
    inc.note("5 Communicate", "draft sent to the incident lead, the data owner and privacy/legal; wording reviewed by a human before anything external")


def run_playbook(store: Store, alerts: list[Alert], identity: str, out_dir: str | Path = "data/evidence",
                 registry: IdentityRegistry | None = None) -> Incident:
    mine = [a for a in alerts if a.identity == identity]
    group = next(g for g in correlate(mine))
    inc = Incident(f"INC-{identity}-{group[0].ts}", identity, group)
    registry = registry or IdentityRegistry({identity})
    validate(store, inc)
    preserve_evidence(store, inc, out_dir)
    revoke(inc, registry)
    assess_exposure(store, inc)
    communicate(inc)
    return inc


def render(inc: Incident) -> str:
    lines = [f"{inc.id}  verdict: {inc.verdict}", ""]
    lines += [f"  {s:<20}{f}" for s, f in inc.steps]
    lines += ["", "  timeline:"] + [f"    {clock(a.ts)}  {a.detection}  {a.reason}" for a in inc.alerts] + ["", inc.message]
    return "\n".join(lines)
