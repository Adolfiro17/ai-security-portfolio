"""A small searchable store: SQLite in memory or on disk. The same events could be bulk-loaded into Elastic or OpenSearch (see README);
SQLite keeps the lab runnable with nothing installed and makes every detection an inspectable query."""
from __future__ import annotations

import json
import sqlite3

from monitor.events import Event

SCHEMA = """CREATE TABLE events(id INTEGER PRIMARY KEY, ts INTEGER, source TEXT, kind TEXT, identity TEXT, session TEXT, agent TEXT,
trace TEXT, data TEXT);
CREATE INDEX ix_ident ON events(identity, ts); CREATE INDEX ix_kind ON events(kind, ts); CREATE INDEX ix_trace ON events(trace);"""


class Store:
    def __init__(self, events: list[Event], path: str = ":memory:"):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("DROP TABLE IF EXISTS events;" + SCHEMA)
        self.db.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)",
                            [(e.id, e.ts, e.source, e.kind, e.identity, e.session, e.agent, e.trace,
                              json.dumps(e.data, sort_keys=True)) for e in events])
        self.db.commit()
        self.db.execute("PRAGMA query_only = ON")
        self.events = {e.id: e for e in events}

    def all(self, kind=None, start=0, end=10**9) -> list[Event]:
        return [e for e in self.events.values() if (kind is None or e.kind == kind) and start <= e.ts < end]

    def get(self, ids) -> list[Event]:
        return [self.events[i] for i in sorted(ids)]

    def sql(self, query: str, params=()) -> list[tuple]:
        """Read-only SQL for analysts. Anything other than a single SELECT is refused."""
        q = query.strip().rstrip(";")
        if not q.lower().startswith("select") or ";" in q:
            raise ValueError("only a single SELECT statement is allowed")
        return self.db.execute(q, params).fetchall()

    def search(self, text="", identity="", kind="", source="", limit=200) -> list[Event]:
        out = []
        for e in self.events.values():
            if identity and e.identity != identity or kind and e.kind != kind or source and e.source != source:
                continue
            if text and text.lower() not in json.dumps(e.data).lower():
                continue
            out.append(e)
            if len(out) >= limit:
                break
        return out
