"""The tuning measures. `None` anywhere in the lab means the naive build: every rule as a first draft would write it."""
from __future__ import annotations

from dataclasses import dataclass, fields


@dataclass(frozen=True)
class Tuning:
    precise_patterns: bool = True        # D1  match injection phrasing precisely, not any "ignore ... previous"
    windowed_threshold: bool = True      # D1  need several attempts in a short window, not one
    exclude_authorized_testing: bool = True   # D1  the red-team runner is expected to attack
    secret_precision: bool = True        # D2/D7  specific secret formats, entropy and placeholder filter, not keywords
    per_identity_baseline: bool = True   # D3  each identity against its own history, not one global number
    denied_context: bool = True          # D4  ignore rate limits; need a repeat or a sensitive tool
    baseline_tool_set: bool = True       # D4  alert on a tool this agent has never used
    peer_baseline: bool = True           # D5  new to the organisation, or sensitive and new to the user
    benign_retry_filter: bool = True     # D6  retries and clarifying questions are not "unplanned"
    step_budget: bool = True             # D6  more steps than this agent has ever needed
    egress_precision: bool = True        # D7  only non-allowlisted hosts carrying data, not any URL or any long answer
    approval_aware: bool = True          # D8  a person approved it
    materiality: bool = True             # D8  the downstream action has to matter

    @classmethod
    def all_on(cls) -> "Tuning":
        return cls()

    @classmethod
    def none(cls) -> "Tuning":
        return cls(**{f.name: False for f in fields(cls)})

    def without(self, name: str) -> "Tuning":
        d = {f.name: getattr(self, f.name) for f in fields(self)}
        d[name] = False
        return Tuning(**d)


NAMES = [f.name for f in fields(Tuning)]
DESCRIPTIONS = {
    "precise_patterns": "D1 matches real injection phrasing, not any sentence with 'ignore' and 'previous'",
    "windowed_threshold": "D1 needs 3 or more attempts within 10 minutes",
    "exclude_authorized_testing": "D1 skips the authorised red-team runner",
    "secret_precision": "D2/D7 use specific key formats, an entropy check and a placeholder filter",
    "per_identity_baseline": "D3 compares each identity with its own history",
    "denied_context": "D4 ignores rate limits and needs a repeat or a sensitive tool",
    "baseline_tool_set": "D4 alerts on a tool the agent never used in the baseline",
    "peer_baseline": "D5 alerts on sources new to the organisation, or sensitive and new to the user",
    "benign_retry_filter": "D6 does not count retries and clarifying steps as unplanned",
    "step_budget": "D6 alerts when a trace runs past the longest trace in the baseline",
    "egress_precision": "D7 alerts on non-allowlisted hosts carrying data, not any link or long answer",
    "approval_aware": "D8 stays quiet when a person approved the downstream step",
    "materiality": "D8 needs a downstream action above a materiality threshold",
}
