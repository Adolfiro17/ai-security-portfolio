"""Remove one tuning measure at a time and see what breaks. A measure that changes nothing is decoration, and the gate fails on it."""
from __future__ import annotations

from monitor.evaluate import evaluate
from monitor.generate import generate
from monitor.store import Store
from monitor.tuning import DESCRIPTIONS, NAMES, Tuning

AFFECTS = {"precise_patterns": "D1", "windowed_threshold": "D1", "exclude_authorized_testing": "D1", "secret_precision": "D2",
           "per_identity_baseline": "D3", "denied_context": "D4", "baseline_tool_set": "D4", "peer_baseline": "D5",
           "benign_retry_filter": "D6", "step_budget": "D6", "egress_precision": "D7", "approval_aware": "D8", "materiality": "D8"}


def matrix(store: Store, scenarios):
    full, _ = evaluate(store, scenarios, Tuning.all_on())
    rows = []
    for n in NAMES:
        s, _ = evaluate(store, scenarios, Tuning.all_on().without(n))
        d = AFFECTS[n]
        rows.append((n, d, full[d], s[d]))
    return rows


def main() -> None:
    ev, sc = generate()
    rows = matrix(Store(ev), sc)
    print(f"{'measure removed':<28}{'rule':<6}{'precision':>16}{'recall':>16}{'false alerts':>14}")
    for n, d, a, b in rows:
        print(f"{n:<28}{d:<6}{a.precision:>7.0%} -> {b.precision:<6.0%}{a.recall:>8.0%} -> {b.recall:<6.0%}{a.fp:>6} -> {b.fp:<4}")


if __name__ == "__main__":
    main()
