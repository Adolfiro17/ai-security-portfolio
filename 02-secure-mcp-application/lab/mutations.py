"""Remove controls from the hardened server and see what comes back.

`matrix()` removes ONE control at a time and reports which attacks succeed again.
A control that brings nothing back when removed alone is covered by another control
(defence in depth). That is a finding to report, not a reason to delete the control.

    python -m lab.mutations
"""
from __future__ import annotations

from attacks.catalogue import ATTACKS, DEFENDERS, run_all
from server.controls import Controls


def matrix() -> dict[str, list[int]]:
    """control -> attacks that succeed once only that control is removed from the hardened server."""
    return {name: [n for n, res in run_all(Controls.all_on().off(name)).items() if res.success]
            for name in Controls.names()}


def standalone_controls() -> list[str]:
    return [c for c, back in matrix().items() if back]


def overlapping_controls() -> list[str]:
    return [c for c, back in matrix().items() if not back]


def without_defenders(attack: int) -> bool:
    """Remove EVERY control declared to defend this attack. Does the attack come back?"""
    return ATTACKS[attack](Controls.all_on().off(*DEFENDERS[attack])).success


def nothing_on_equals_baseline() -> bool:
    """The hardened server with every control off must be exactly as breakable as the baseline."""
    return all(r.success for r in run_all(Controls.none()).values())


def main() -> None:
    m = matrix()
    print(f"{'Control removed from the hardened server':<44}Attacks that come back")
    for name, back in m.items():
        print(f"{name:<44}{', '.join(map(str, back)) if back else '-  (covered by another control)'}")
    print("\nstanding alone :", ", ".join(c for c, b in m.items() if b))
    print("overlapping    :", ", ".join(c for c, b in m.items() if not b))
    print("\nRemove all the declared defenders of one attack:")
    for n in ATTACKS:
        print(f"  attack {n}: {'comes back' if without_defenders(n) else 'still blocked'}  ({', '.join(DEFENDERS[n])})")
    print("\nall controls off == baseline:", nothing_on_equals_baseline())


if __name__ == "__main__":
    main()
