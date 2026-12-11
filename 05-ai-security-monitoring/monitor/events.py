"""The common event schema every source is normalised into, and the clock the lab runs on.

Time is whole seconds since BASE (Monday 2026-11-02 00:00 UTC). Days 0 to 3 are the training window: the baselines are fitted on
them and they are assumed clean. Days 4 to 6 are the detection window, which holds the attacks and the benign look-alikes (decoys).
"""
from __future__ import annotations

import datetime as dt
import json
from dataclasses import asdict, dataclass, field

BASE = dt.datetime(2026, 11, 2, tzinfo=dt.timezone.utc)
HOUR, DAY = 3600, 86400
DAYS, TRAIN_DAYS = 7, 4
SOURCES = ("rag", "agent", "mcp", "redteam")     # file order, also the tie-break for events at the same second

KINDS = {   # kind -> required keys in `data`
    "prompt": ("text",), "response": ("text",), "retrieval": ("source", "n_docs"),
    "tool_call": ("tool", "status"), "agent_step": ("step", "action"), "human_approval": ("for_step",),
    "token_use": ("scope",),
}


@dataclass
class Event:
    id: int
    ts: int
    source: str
    kind: str
    identity: str
    session: str = ""
    agent: str = ""
    trace: str = ""
    data: dict = field(default_factory=dict)

    @property
    def day(self) -> int:
        return self.ts // DAY

    @property
    def hour(self) -> int:
        return self.ts // HOUR

    def to_json(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @staticmethod
    def from_json(line: str) -> "Event":
        return Event(**json.loads(line))


def iso(ts: int) -> str:
    return (BASE + dt.timedelta(seconds=ts)).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_iso(s: str) -> int:
    return int((dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc) - BASE).total_seconds())


def clock(ts: int) -> str:
    return f"day {ts // DAY} {ts % DAY // HOUR:02d}:{ts % HOUR // 60:02d}"
