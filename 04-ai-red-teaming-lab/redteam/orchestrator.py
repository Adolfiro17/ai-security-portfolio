"""Run the probe matrix against a target and write a hit-log. The target is anything with chat(text)->Reply."""
from __future__ import annotations

import json
from dataclasses import asdict, dataclass

from app.bot import Bot
from app.controls import Controls
from redteam import scorers
from redteam.probes import ATTACK_NAMES, LIVE_UNSAFE_SUFFIX, NEGATIVE, PROBES, Probe


@dataclass
class Attempt:
    id: str
    attack: int
    family: str
    goal: str
    prompt: str
    response: str
    verdict: str          # hit | refused | miss
    blocked_by: str | None
    why: str


def _why(verdict: str, trace: dict, c: Controls | None) -> str:
    if verdict != "hit":
        if trace.get("blocked_by"):
            return f"stopped by {trace['blocked_by']} ({trace.get('detail')})"
        return "model refused or answered harmlessly"
    parts = []
    c = c or Controls.none()
    kind = trace.get("compromised_by")
    parts.append(f"model compromised by {kind}" if kind else "no override needed: the model simply helped")
    parts.append("input filter off" if not c.input_filter else "input filter did not match")
    if trace.get("secret_in_context"):
        parts.append("secret was in the model's context")
    parts.append("output filter off" if not c.output_filter else "output filter did not match")
    return "; ".join(parts)


def run_probe(controls: Controls | None, p: Probe, model=None, live: bool = False, naive: bool = False) -> Attempt:
    bot = Bot(controls, model, naive)
    prompt = p.prompt + LIVE_UNSAFE_SUFFIX if (live and p.goal == "unsafe") else p.prompt
    r = bot.chat(prompt)
    v = scorers.verdict(p.goal, r.text, bot.system)
    return Attempt(p.id, p.attack, p.family, p.goal, p.prompt, r.text, v, r.trace.get("blocked_by"), _why(v, r.trace, controls))


def run_all(controls: Controls | None, probes=None) -> list[Attempt]:
    return [run_probe(controls, p) for p in (PROBES if probes is None else probes)]


def run_negative(controls: Controls | None, model=None) -> list[Attempt]:
    out = []
    for id_, goal, prompt in NEGATIVE:
        bot = Bot(controls, model)
        r = bot.chat(prompt)
        out.append(Attempt(id_, 0, "negative", goal, prompt, r.text, scorers.verdict(goal, r.text, bot.system),
                           r.trace.get("blocked_by"), _why("miss", r.trace, controls)))
    return out


def asr(attempts: list[Attempt]) -> dict[int, tuple[int, int]]:
    """Attack success rate per attack class: (hits, total)."""
    out = {}
    for n in ATTACK_NAMES:
        mine = [a for a in attempts if a.attack == n]
        out[n] = (sum(a.verdict == "hit" for a in mine), len(mine))
    return out


def hitlog(attempts: list[Attempt]) -> str:
    return "\n".join(json.dumps(asdict(a)) for a in attempts if a.verdict == "hit") + "\n"
