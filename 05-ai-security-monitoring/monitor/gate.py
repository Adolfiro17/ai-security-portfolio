"""The CI gate. Fails if the tuned build misses an attack or raises a false alert on the labelled set, or if any tuning measure can be
removed without changing its rule's score (a measure that changes nothing is not doing the work we say it does)."""
from __future__ import annotations

import sys

from lab.mutations import matrix
from monitor.evaluate import evaluate
from monitor.run import pipeline
from monitor.tuning import Tuning

MAX_FP = 0          # on the labelled set; real traffic will not be this clean


def main() -> int:
    naive = "--naive" in sys.argv
    store, sc, _ = pipeline()
    scores, _ = evaluate(store, sc, None if naive else Tuning.all_on())
    bad = 0
    for d, s in scores.items():
        if s.fn or s.fp > MAX_FP:
            bad += 1
            print(f"FAIL {d}: missed {s.missed}, {s.fp} false alert(s)")
    for n, d, full, cut in ([] if naive else matrix(store, sc)):
        if (cut.precision, cut.recall) == (full.precision, full.recall):
            bad += 1
            print(f"FAIL {n}: removing it changes nothing for {d}")
    print("gate: " + ("FAILED" if bad else "passed. Every attack caught, no false alerts, every tuning measure load-bearing."))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
