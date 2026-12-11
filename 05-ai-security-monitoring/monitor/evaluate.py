"""Score alerts against the labelled scenarios: precision and recall per detection, for any tuning."""
from __future__ import annotations

from dataclasses import dataclass, field

from monitor.detections import Alert, run_all
from monitor.generate import Scenario
from monitor.store import Store
from monitor.tuning import Tuning

DETS = [f"D{i}" for i in range(1, 9)]


@dataclass
class Score:
    tp: int = 0
    fn: int = 0
    fp: int = 0
    fp_alerts: list = field(default_factory=list)
    missed: list = field(default_factory=list)

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if self.tp + self.fp else 1.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if self.tp + self.fn else 1.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0


def evasions(alerts: list[Alert], scenarios: list[Scenario]) -> dict[str, bool]:
    """Which of the attacks written to slip past the rules were caught anyway."""
    return {sc.id: any(a.detection in sc.detections and sc.covers(a.identity, a.ts) for a in alerts) for sc in scenarios if sc.label == "evasion"}


def evaluate(store: Store, scenarios: list[Scenario], tuning: Tuning | None) -> tuple[dict[str, Score], list[Alert]]:
    alerts = run_all(store, tuning)
    scores = {d: Score() for d in DETS}
    attacks = [s for s in scenarios if s.label == "attack"]
    for d in DETS:
        s = scores[d]
        want = [a for a in attacks if d in a.detections]
        mine = [a for a in alerts if a.detection == d]
        for sc in want:
            if any(sc.covers(a.identity, a.ts) for a in mine):
                s.tp += 1
            else:
                s.fn += 1
                s.missed.append(sc.id)
        for a in mine:
            if any(d in sc.tolerate and sc.covers(a.identity, a.ts) for sc in scenarios):
                continue                       # a decoy built around an upstream anomaly: that rule is expected to see it
            on_attack = [sc for sc in scenarios if sc.label in ("attack", "evasion") and sc.covers(a.identity, a.ts)]
            if any(d in sc.detections for sc in on_attack):
                continue                       # counted as a true positive above
            if on_attack:
                continue                       # a real attack seen by a second rule: corroboration, not noise
            s.fp += 1
            s.fp_alerts.append(a)
    return scores, alerts


def totals(scores: dict[str, Score]) -> tuple[float, float]:
    tp = sum(s.tp for s in scores.values()); fn = sum(s.fn for s in scores.values()); fp = sum(s.fp for s in scores.values())
    return (tp / (tp + fp) if tp + fp else 1.0, tp / (tp + fn) if tp + fn else 1.0)
