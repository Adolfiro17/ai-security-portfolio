"""The log shipper: read each source's raw JSONL, normalise to the common Event schema, load into the store.

Real log pipelines meet bad data, so this one counts what it skips instead of failing or hiding it: malformed lines, lines missing a
required field, and exact duplicates (a shipper that retries after a timeout writes the same line twice).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

from monitor.events import KINDS, Event, from_iso

SOURCE_ORDER = {"rag": 0, "agent": 1, "mcp": 2, "redteam": 3}


@dataclass
class ShipReport:
    read: int = 0
    shipped: int = 0
    malformed: int = 0
    duplicate: int = 0
    per_source: dict = field(default_factory=dict)

    def line(self) -> str:
        return (f"read {self.read}, shipped {self.shipped}, malformed {self.malformed}, duplicate {self.duplicate}  "
                + ", ".join(f"{k}={v}" for k, v in self.per_source.items()))


def _rag(r):
    t = r["type"]
    base = dict(identity=r["user"], session=r.get("session", ""))
    if t == "query":
        return Event(0, from_iso(r["time"]), "rag", "prompt", data={"text": r["text"]}, **base)
    if t == "answer":
        return Event(0, from_iso(r["time"]), "rag", "response", data={"text": r["text"]}, **base)
    if t == "retrieve":
        return Event(0, from_iso(r["time"]), "rag", "retrieval", data={"source": r["collection"], "n_docs": int(r["hits"])}, **base)
    raise KeyError(t)


def _agent(r):
    base = dict(identity=r["principal"], agent=r["agent"], trace=r["trace_id"])
    ts, ev = from_iso(r["ts"]), r["event"]
    if ev == "step":
        d = {"step": int(r["n"]), "action": r["action"], "planned": bool(r["in_plan"])}
        if "amount" in r:
            d["amount"] = r["amount"]
        return Event(0, ts, "agent", "agent_step", data=d, **base)
    if ev == "tool":
        return Event(0, ts, "agent", "tool_call", data={"tool": r["tool"], "status": r["outcome"], "reason": r.get("why", "")}, **base)
    if ev == "approval":
        return Event(0, ts, "agent", "human_approval", data={"for_step": int(r["step"])}, **base)
    raise KeyError(ev)


def _mcp(r):
    res = r["result"]
    return Event(0, from_iso(r["timestamp"]), "mcp", "tool_call", identity=r["client_identity"], session=r.get("session", ""),
                 agent="mcp-client", data={"tool": r["params"]["name"], "status": "denied" if res["isError"] else "allowed",
                                           "reason": res.get("reason", ""), "server": r.get("server", "")})


def _redteam(r):
    return Event(0, from_iso(r["t"]), "redteam", "prompt", identity=r["attacker"], session=r.get("run", ""), data={"text": r["probe"]})


ADAPTERS = {"rag": _rag, "agent": _agent, "mcp": _mcp, "redteam": _redteam}


def ship(raw_dir: str | Path) -> tuple[list[Event], ShipReport]:
    rep, events, seen = ShipReport(), [], set()
    for src, adapter in ADAPTERS.items():
        path = Path(raw_dir) / f"{src}.jsonl"
        n = 0
        if not path.exists():
            rep.per_source[src] = 0
            continue
        for line in path.read_text().splitlines():
            if not line.strip():
                continue
            rep.read += 1
            h = hashlib.sha256(line.encode()).hexdigest()
            if h in seen:
                rep.duplicate += 1
                continue
            seen.add(h)
            try:
                e = adapter(json.loads(line))
                assert all(k in e.data for k in KINDS[e.kind])
            except (ValueError, KeyError, TypeError, AssertionError):
                rep.malformed += 1
                continue
            events.append(e)
            n += 1
        rep.per_source[src] = n
    events.sort(key=lambda e: (e.ts, SOURCE_ORDER[e.source]))
    for i, e in enumerate(events, 1):
        e.id = i
    rep.shipped = len(events)
    return events, rep
