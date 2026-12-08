"""Remove one control at a time from the hardened gate and see which attacks come back.

    python -m lab.mutations
"""
from __future__ import annotations

from attacks.catalogue import ATTACKS, DEFENDERS
from supply.controls import NAMES, Controls


def matrix() -> dict[str, list[int]]:
    return {c: [n for n, fn in ATTACKS.items() if fn(Controls.all_on().off(c)).success] for c in NAMES}


def standalone_controls() -> list[str]:
    return [c for c, back in matrix().items() if back]


def overlapping_controls() -> list[str]:
    return [c for c, back in matrix().items() if not back]


def without_defenders(n: int) -> bool:
    return ATTACKS[n](Controls.all_on().off(*DEFENDERS[n])).success


def nothing_on_equals_baseline() -> bool:
    return all([s.succeeded for s in ATTACKS[n](Controls.none()).steps] == [s.succeeded for s in ATTACKS[n](None).steps]
               for n in ATTACKS)


def main() -> None:
    m = matrix()
    print(f"{'Control removed from the hardened gate':<40}Attacks that come back")
    for c, back in m.items():
        print(f"{c:<40}{len(back) if back else '-'}" + ("" if back else "  (covered by another control)"))
    print("\nstanding alone :", ", ".join(c for c, b in m.items() if b))
    print("overlapping    :", ", ".join(c for c, b in m.items() if not b))
    print("\nRemove all the declared defenders of one attack:")
    for n in ATTACKS:
        print(f"  attack {n}: {'comes back' if without_defenders(n) else 'stays blocked'}  ({', '.join(DEFENDERS[n])})")
    print(f"\nall controls off == baseline: {nothing_on_equals_baseline()}")


if __name__ == "__main__":
    main()
