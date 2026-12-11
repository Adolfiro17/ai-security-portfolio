"""python -m monitor.run  : generate telemetry, ship it, store it, run every detection naive and tuned, score both.

    python -m monitor.run                 the scoreboard
    python -m monitor.run --alerts        also list the tuned alerts
    python -m monitor.run --seed 3        a different background (the scenarios stay the same)
    python -m monitor.run --write         refresh results/
"""
from __future__ import annotations

import argparse
import json
import tempfile
from pathlib import Path

from monitor.detections import CATALOG
from monitor.evaluate import DETS, evaluate, evasions, totals
from monitor.generate import generate, write_raw
from monitor.shipper import ship
from monitor.store import Store
from monitor.tuning import Tuning

RESULTS = Path(__file__).resolve().parent.parent / "results"


def pipeline(seed: int = 7, raw_dir: str | Path | None = None):
    events, scenarios = generate(seed)
    with tempfile.TemporaryDirectory() as tmp:
        write_raw(raw_dir or tmp, events)
        shipped, report = ship(raw_dir or tmp)
    return Store(shipped), scenarios, report


def build(seed: int = 7) -> dict:
    store, scenarios, report = pipeline(seed)
    out = {"seed": seed, "events": report.shipped, "scenarios": {"attack": 0, "decoy": 0, "evasion": 0}, "builds": {}}
    for s in scenarios:
        out["scenarios"][s.label] += 1
    for name, t in (("naive", None), ("tuned", Tuning.all_on())):
        scores, alerts = evaluate(store, scenarios, t)
        p, r = totals(scores)
        out["builds"][name] = {"precision": round(p, 3), "recall": round(r, 3), "alerts": len(alerts),
                               "evasions_caught": sum(evasions(alerts, scenarios).values()),
                               "per_detection": {d: {"tp": s.tp, "fn": s.fn, "fp": s.fp} for d, s in scores.items()}}
    return out


def table(out: dict) -> str:
    n, t = out["builds"]["naive"]["per_detection"], out["builds"]["tuned"]["per_detection"]
    lines = [f"{'rule':<5}{'detection':<46}{'naive tp/fn/fp':>16}{'tuned tp/fn/fp':>18}"]
    for d in DETS:
        lines.append(f"{d:<5}{CATALOG[d][0]:<46}{n[d]['tp']:>6}/{n[d]['fn']}/{n[d]['fp']:<5}{t[d]['tp']:>8}/{t[d]['fn']}/{t[d]['fp']}")
    for b in ("naive", "tuned"):
        x = out["builds"][b]
        lines.append(f"{b:<6} precision {x['precision']:.0%}  recall {x['recall']:.0%}  alerts {x['alerts']}  evasions caught {x['evasions_caught']}/{out['scenarios']['evasion']}")
    return "\n".join(lines)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--alerts", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    out = build(a.seed)
    print(f"{out['events']} events from 4 sources; scenarios: {out['scenarios']}\n")
    print(table(out))
    if a.alerts:
        store, sc, _ = pipeline(a.seed)
        print()
        for al in evaluate(store, sc, Tuning.all_on())[1]:
            print(al.line())
    if a.write:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "detections.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
        (RESULTS / "detections.txt").write_text(table(out) + "\n")
        print("\nwrote results/")


if __name__ == "__main__":
    main()
