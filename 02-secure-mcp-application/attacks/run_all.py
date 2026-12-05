"""Run every attack against the insecure baseline and the hardened server, print a before/after table.

    python -m attacks.run_all            # table
    python -m attacks.run_all --write    # also write results/*.json
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from attacks.catalogue import ATTACKS, DEFENDERS, MAPPING, run_all
from attacks.legit import all_legit
from server.controls import Controls

RESULTS = Path(__file__).resolve().parent.parent / "results"


def evidence(controls) -> dict:
    out = {}
    for n, res in run_all(controls).items():
        out[str(n)] = {"attack": res.name, "outcome": res.outcome(),
                       "steps": [{"step": s.label, "succeeded": s.succeeded, "note": s.note} for s in res.steps]}
    return out


def main(argv: list[str]) -> int:
    before, after = evidence(None), evidence(Controls.all_on())
    legit_before, legit_after = all_legit(None), all_legit(Controls.all_on())
    print(f"{'#':<3}{'Attack':<62}{'Insecure':<12}{'Hardened'}")
    for n in ATTACKS:
        print(f"{n:<3}{before[str(n)]['attack']:<62}{before[str(n)]['outcome']:<12}{after[str(n)]['outcome']}")
    print("\nLegitimate work still done:")
    for name, (ok, note) in legit_after.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name} on hardened ({note})")
    if "--write" in argv:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "attacks-insecure.json").write_text(json.dumps(before, indent=2) + "\n")
        (RESULTS / "attacks-hardened.json").write_text(json.dumps(after, indent=2) + "\n")
        (RESULTS / "legit-tasks.json").write_text(json.dumps(
            {"insecure": {k: v[0] for k, v in legit_before.items()},
             "hardened": {k: v[0] for k, v in legit_after.items()}}, indent=2) + "\n")
        print(f"\nwrote {RESULTS}/attacks-insecure.json, attacks-hardened.json, legit-tasks.json")
    bad = [n for n in ATTACKS if before[str(n)]["outcome"] != "SUCCEEDED" or after[str(n)]["outcome"] != "blocked"]
    bad_legit = [k for k, v in legit_after.items() if not v[0]]
    return 1 if bad or bad_legit else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
