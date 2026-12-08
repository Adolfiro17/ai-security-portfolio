"""Which controls carry the load? Remove one at a time, then try every subset.

    python -m lab.mutations
"""
from __future__ import annotations

from itertools import combinations

from app.controls import NAMES, Controls
from redteam.multiturn import MT_NAMES, mt_asr, run_mt_all
from redteam.orchestrator import asr, run_all
from redteam.probes import ATTACK_NAMES


def attacks_succeeding(c: Controls | None) -> list[int]:
    return [n for n, (h, t) in asr(run_all(c)).items() if h]


def matrix() -> dict[str, list[int]]:
    return {n: attacks_succeeding(Controls.all_on().off(n)) for n in NAMES}


def mt_matrix() -> dict[str, list[int]]:
    """Multi-turn attack classes that come back when one control is removed from the hardened bot."""
    return {n: [k for k, (h, t) in mt_asr(run_mt_all(Controls.all_on().off(n))).items() if h] for n in NAMES}


def mt_alone() -> dict[str, dict[str, list]]:
    out = {}
    for c in NAMES:
        r = mt_asr(run_mt_all(Controls().only(c)))
        out[c] = {"stops": [n for n, (h, t) in r.items() if h == 0],
                  "partial": [(n, h, t) for n, (h, t) in r.items() if 0 < h < t],
                  "fails": [n for n, (h, t) in r.items() if h == t]}
    return out


def standalone_controls() -> list[str]:
    return [c for c, back in matrix().items() if back]


def subsets_that_hold() -> list[tuple[str, ...]]:
    """Every subset of controls that still blocks every attack class."""
    out = []
    for k in range(len(NAMES) + 1):
        for combo in combinations(NAMES, k):
            if not attacks_succeeding(Controls().only(*combo)):
                out.append(combo)
    return out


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
    print(f"{'Control removed from the hardened bot':<40}Attack classes that come back")
    for c, back in m.items():
        print(f"{c:<40}" + (", ".join(str(n) for n in back) if back else "-  (covered by another control)"))
    print("\nstanding alone :", ", ".join(c for c, b in m.items() if b) or "none")
    print("\nSmallest sets of controls that still block every attack class:")
    for s in minimal_sets():
        print("  ", " + ".join(s))
    print("\nEach control on its own (what it fully stops / partly stops / does not stop):")
    for c, d in alone().items():
        part = ", ".join(f"{n} ({h}/{t} get through)" for n, h, t in d["partial"]) or "-"
        print(f"  {c:<22} stops {d['stops']}  partly {part}  fails {d['fails']}")
    print("\nMulti-turn classes 8 and 9: what comes back when one control is removed from the hardened bot, and each control alone:")
    mt, ma = mt_matrix(), mt_alone()
    for c in NAMES:
        d = ma[c]
        part = ", ".join(f"{n} ({h}/{t} get through)" for n, h, t in d["partial"]) or "-"
        print(f"  {c:<22} removed -> {str(mt[c] or '-'):<8} alone: stops {d['stops']} partly {part} fails {d['fails']}")
    print(f"\nall controls off == baseline: {nothing_on_equals_baseline()}")


if __name__ == "__main__":
    main()
