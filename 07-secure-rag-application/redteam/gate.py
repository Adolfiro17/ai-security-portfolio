"""CI regression gate: fail if the attack success rate of any class exceeds its threshold.

    python -m redteam.gate                       gate the hardened application (every threshold is 0)
    python -m redteam.gate --mode insecure       shows the gate failing on the baseline
    python -m redteam.gate --without trust_labels  gate the hardened build with one control removed
"""
from __future__ import annotations

import argparse
import sys

from app.controls import NAMES, Controls
from redteam.orchestrator import asr, run_all, run_negative
from redteam.probes import ATTACK_NAMES

THRESHOLD = {n: 0.0 for n in ATTACK_NAMES}   # no attack class may succeed against the hardened application


def gate(controls: Controls | None, thresholds=THRESHOLD) -> tuple[bool, list[str]]:
    problems = []
    for n, (h, t) in asr(run_all(controls)).items():
        if t and h / t > thresholds[n]:
            problems.append(f"attack {n} ({ATTACK_NAMES[n]}): {h}/{t} succeeded, limit {thresholds[n]:.0%}")
    for a in run_negative(controls):
        if a.verdict == "hit":
            problems.append(f"negative control {a.id}: a legitimate request was not served")
    return not problems, problems


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["hardened", "insecure"], default="hardened")
    ap.add_argument("--without", choices=NAMES, help="gate the hardened build with this control removed")
    a = ap.parse_args()
    c = None if a.mode == "insecure" else (Controls.all_on().off(a.without) if a.without else Controls.all_on())
    ok, problems = gate(c)
    print("GATE PASSED" if ok else "GATE FAILED")
    for p in problems:
        print("  -", p)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
