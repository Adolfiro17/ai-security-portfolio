"""Which controls carry the load? Remove one at a time, then try every subset.

    python -m lab.mutations
"""
from __future__ import annotations

from itertools import combinations

from app.controls import NAMES, Controls
from redteam.orchestrator import asr, run_all


def attacks_succeeding(c: Controls | None) -> list[int]:
    return [n for n, (h, t) in asr(run_all(c)).items() if h]


def matrix() -> dict[str, list[int]]:
    """Attack classes that come back when one control is removed from the hardened application."""
    return {n: attacks_succeeding(Controls.all_on().off(n)) for n in NAMES}


def subsets_that_hold() -> list[tuple[str, ...]]:
    """Every subset of controls that still blocks every attack class."""
    return [combo for k in range(len(NAMES) + 1) for combo in combinations(NAMES, k)
            if not attacks_succeeding(Controls().only(*combo))]


def minimal_sets() -> list[tuple[str, ...]]:
    held = subsets_that_hold()
    return [s for s in held if not any(set(o) < set(s) for o in held)]


def alone() -> dict[str, dict[str, list]]:
    """What each control does when it is the only one on: classes it fully stops, partly stops, and fails to stop."""
    out = {}
    for c in NAMES:
        r = asr(run_all(Controls().only(c)))
        out[c] = {"stops": [n for n, (h, t) in r.items() if h == 0],
                  "partial": [(n, h, t) for n, (h, t) in r.items() if 0 < h < t],
                  "fails": [n for n, (h, t) in r.items() if h == t]}
    return out


def nothing_on_equals_baseline() -> bool:
    return [a.verdict for a in run_all(Controls.none())] == [a.verdict for a in run_all(None)]


def main() -> None:
    m = matrix()
    print(f"{'Control removed from the hardened build':<42}Attack classes that come back")
    for c, back in m.items():
        print(f"{c:<42}" + (", ".join(str(n) for n in back) if back else "-  (covered by another control)"))
    print("\nload-bearing :", ", ".join(c for c, b in m.items() if b) or "none")
    print("redundant    :", ", ".join(c for c, b in m.items() if not b) or "none", " (defence in depth)")
    print("\nSmallest sets of controls that still block every attack class:")
    for s in minimal_sets():
        print("  ", " + ".join(s))
    print("\nEach control on its own (what it fully stops / partly stops / does not stop):")
    for c, d in alone().items():
        part = ", ".join(f"{n} ({h}/{t} get through)" for n, h, t in d["partial"]) or "-"
        print(f"  {c:<20} stops {d['stops']}  partly {part}  fails {d['fails']}")
    print(f"\nall controls off == baseline: {nothing_on_equals_baseline()}")


if __name__ == "__main__":
    main()
