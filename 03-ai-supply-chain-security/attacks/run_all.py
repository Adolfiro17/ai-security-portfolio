"""Run every attack against the insecure pipeline and the hardened gate, print a before/after table.

    python -m attacks.run_all            # table
    python -m attacks.run_all --write    # also write results/*.json and the ML-BOMs
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from attacks.catalogue import ATTACKS, DEFENDERS, MAPPING, _build, run_all
from attacks.legit import all_legit
from supply import bom as bomlib
from supply.controls import Controls
from supply.world import LEGIT_MODEL, LEGIT_REQS

RESULTS = Path(__file__).resolve().parent.parent / "results"


def evidence(controls) -> dict:
    return {str(n): {"attack": r.name, "outcome": r.outcome(),
                     "steps": [{"step": s.label, "succeeded": s.succeeded, "note": s.note} for s in r.steps]}
            for n, r in run_all(controls).items()}


def boms() -> dict:
    out = {}
    for label, controls in (("insecure", None), ("hardened", Controls.all_on())):
        _, res = _build(controls, LEGIT_REQS, LEGIT_MODEL)
        out[label] = bomlib.build_bom(f"support-assistant-{label}", res)
    return out


def main(argv: list[str]) -> int:
    before, after = evidence(None), evidence(Controls.all_on())
    lb, la = all_legit(None), all_legit(Controls.all_on())
    print(f"{'#':<3}{'Attack':<58}{'Insecure':<12}{'Hardened'}")
    for n in ATTACKS:
        print(f"{n:<3}{before[str(n)]['attack']:<58}{before[str(n)]['outcome']:<12}{after[str(n)]['outcome']}")
    print("\nLegitimate work still done:")
    for name, (ok, note) in la.items():
        print(f"  {'PASS' if ok else 'FAIL'}  {name} on hardened ({note})")
    if "--write" in argv:
        RESULTS.mkdir(exist_ok=True)
        (RESULTS / "attacks-insecure.json").write_text(json.dumps(before, indent=2) + "\n")
        (RESULTS / "attacks-hardened.json").write_text(json.dumps(after, indent=2) + "\n")
        (RESULTS / "legit-tasks.json").write_text(json.dumps(
            {"insecure": {k: v[0] for k, v in lb.items()}, "hardened": {k: v[0] for k, v in la.items()}}, indent=2) + "\n")
        for label, b in boms().items():
            (RESULTS / f"mlbom-{label}.cdx.json").write_text(bomlib.dumps(b))
        print(f"\nwrote results/attacks-*.json, legit-tasks.json, mlbom-*.cdx.json")
    bad = [n for n in ATTACKS if before[str(n)]["outcome"] != "SUCCEEDED" or after[str(n)]["outcome"] != "blocked"]
    return 1 if bad or [k for k, v in la.items() if not v[0]] else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
