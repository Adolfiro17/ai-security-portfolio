import json

from monitor.events import Event
from monitor.generate import generate, to_raw, write_raw
from monitor.shipper import ship
from monitor.store import Store


def test_generation_is_deterministic_and_seed_changes_the_background():
    a, _ = generate(7); b, _ = generate(7); c, _ = generate(3)
    assert [e.to_json() for e in a] == [e.to_json() for e in b]
    assert [e.to_json() for e in a] != [e.to_json() for e in c]


def test_shipping_round_trips_every_event_exactly(tmp_path):
    ev, _ = generate(7)
    write_raw(tmp_path, ev)
    shipped, rep = ship(tmp_path)
    assert rep.malformed == 0 and rep.duplicate == 0 and rep.shipped == len(ev)
    strip = lambda e: (e.ts, e.source, e.kind, e.identity, e.session, e.agent, e.trace, json.dumps(e.data, sort_keys=True))  # noqa: E731
    assert sorted(map(strip, ev)) == sorted(map(strip, shipped))


def test_all_four_sources_are_present(world):
    store, _, rep = world
    assert set(rep.per_source) == {"rag", "agent", "mcp", "redteam"} and all(rep.per_source.values())


def test_shipper_counts_malformed_and_duplicate_lines_instead_of_failing(tmp_path):
    ev, _ = generate(7)
    write_raw(tmp_path, ev)
    p = tmp_path / "rag.jsonl"
    lines = p.read_text().splitlines()
    p.write_text("\n".join(lines + [lines[0], "{not json", json.dumps({"time": "2026-11-02T00:00:00Z", "type": "query"})]) + "\n")
    _, rep = ship(tmp_path)
    assert rep.duplicate == 1 and rep.malformed == 2


def test_shipped_events_are_time_ordered_with_stable_ids(world):
    store, _, _ = world
    ts = [store.events[i].ts for i in sorted(store.events)]
    assert ts == sorted(ts) and sorted(store.events) == list(range(1, len(ts) + 1))


def test_store_search_and_read_only_sql(world):
    store, _, _ = world
    assert store.search(identity="u03", kind="retrieval", source="rag")
    assert store.sql("select count(*) from events")[0][0] == len(store.events)
    for bad in ("delete from events", "select 1; drop table events", "update events set ts=0"):
        try:
            store.sql(bad)
        except ValueError:
            continue
        raise AssertionError(bad)


def test_no_secret_shaped_text_is_committed_in_source():
    from pathlib import Path
    import re
    root = Path(__file__).resolve().parent.parent
    rx = re.compile(r"AKIA[0-9A-Z]{16}|sk-[A-Za-z0-9]{30,}|eyJ[\w-]{20,}\.eyJ")
    for f in list(root.rglob("*.py")) + list(root.rglob("*.md")) + list(root.rglob("*.json")):
        if ".venv" in f.parts or "data" in f.parts:
            continue
        assert not rx.search(f.read_text()), f
