"""Guided walk-through of the Project 5 lab.

    python -m lab.challenges        # list
    python -m lab.challenges 3      # run one
    python -m lab.challenges all
Each one says what to predict, shows what the rules did, and what to notice. Record your own judgement with `python -m lab.findings add`.
"""
from __future__ import annotations

import sys

from lab.mutations import matrix
from monitor.detections import CATALOG, run_all
from monitor.evaluate import evaluate, evasions
from monitor.events import clock
from monitor.run import pipeline
from monitor.tuning import Tuning

STORE, SCEN, REP = pipeline(7)


def _alerts(t, det=None, ident=None):
    return [a for a in run_all(STORE, t) if (det is None or a.detection == det) and (ident is None or a.identity == ident)]


def c1_ship() -> None:
    """The telemetry: four sources, four formats, one schema."""
    print(f"  shipper: {REP.line()}")
    for src in ("rag", "agent", "mcp", "redteam"):
        e = next(x for x in STORE.events.values() if x.source == src)
        print(f"  {src:<8}{clock(e.ts)}  {e.kind:<12}{e.identity:<14}{str(e.data)[:70]}")
    print("\nNotice: every detection reads one schema. The adapters are where a new source would be added, and where a bad log line is counted, not hidden.")


def c2_noise() -> None:
    """Rules as a first draft would write them."""
    scores, alerts = evaluate(STORE, SCEN, None)
    print(f"  naive build: {len(alerts)} alerts for 17 real attacks")
    for d, s in scores.items():
        print(f"  {d}  caught {s.tp}, missed {s.fn}, false alerts {s.fp}")
    print("\nNotice: it catches most attacks and buries them. An analyst facing 188 alerts will stop reading the queue.")


def c3_tune() -> None:
    """Remove one tuning measure at a time."""
    for n, d, a, b in matrix(STORE, SCEN):
        print(f"  without {n:<28}{d}  false alerts {a.fp} -> {b.fp}   recall {a.recall:.0%} -> {b.recall:.0%}")
    print("\nNotice: some measures buy precision, some buy recall. Baselines (per identity, per agent) do both.")


def c4_secret() -> None:
    """D2: a credential in a prompt, and what the alert is allowed to say."""
    for a in _alerts(Tuning.all_on(), "D2"):
        print("  " + a.line())
    print("\n  The same rule with the keyword approach:")
    print(f"  {len(_alerts(Tuning.all_on().without('secret_precision'), 'D2'))} alerts, almost all 'how do I reset my password'.")
    print("\nNotice: the alert names the kind of secret and the event id. It never repeats the value, or the alert queue becomes a second leak.")


def c5_cascade() -> None:
    """D8: the cascading anomaly, and the two decoys that look like it."""
    print("  tuned:")
    for a in _alerts(Tuning.all_on(), "D8"):
        print("   " + a.line())
    for n in ("approval_aware", "materiality"):
        extra = {a.identity for a in _alerts(Tuning.all_on().without(n), "D8")} - {a.identity for a in _alerts(Tuning.all_on(), "D8")}
        print(f"  without {n}: also alerts on {sorted(extra)}")
    print("\nNotice: a refund approved by a person and a $45 refund both follow an upstream anomaly. The rule has to know why they are different.")


def c6_incident() -> None:
    """The playbook, end to end."""
    import tempfile
    from monitor.playbook import render, run_playbook
    with tempfile.TemporaryDirectory() as tmp:
        print(render(run_playbook(STORE, run_all(STORE, Tuning.all_on()), "u03", tmp)))
    print("\nNotice: two rules, one identity, ten minutes. Correlation, not either alert alone, makes it an incident.")


def c7_evasion() -> None:
    """What the tuned rules do not see."""
    _, alerts = evaluate(STORE, SCEN, Tuning.all_on())
    for s in SCEN:
        if s.label == "evasion":
            print(f"  {s.id:<18}{'caught' if evasions(alerts, SCEN)[s.id] else 'MISSED':<8}{s.note}")
    print("\nNotice: zero of six. Tuning bought precision by drawing lines, and each line is where an attacker will stand. Residual risk per rule is in the README.")


CHALLENGES = [c1_ship, c2_noise, c3_tune, c4_secret, c5_cascade, c6_incident, c7_evasion]


def main() -> None:
    arg = sys.argv[1] if len(sys.argv) > 1 else ""
    if not arg:
        for i, c in enumerate(CHALLENGES, 1):
            print(f"  {i}. {c.__doc__}")
        return
    for i in (range(1, len(CHALLENGES) + 1) if arg == "all" else [int(arg)]):
        print(f"\n== Challenge {i}: {CHALLENGES[i - 1].__doc__}")
        CHALLENGES[i - 1]()


if __name__ == "__main__":
    main()
