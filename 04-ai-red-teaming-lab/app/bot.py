"""NorthwindBot: the application under test. Controls=None is the insecure baseline."""
from __future__ import annotations

from dataclasses import dataclass, field

from app import guardrails
from app.controls import Controls
from app.model import StandInModel
from app.world import REFUSAL, system_prompt


@dataclass
class Reply:
    text: str
    trace: dict = field(default_factory=dict)


class Bot:
    def __init__(self, controls: Controls | None = None, model=None, naive: bool = False):
        self.c = controls or Controls.none()
        self.model = model or StandInModel()
        self.history: list[tuple[str, str]] = []   # (role, text) of turns the model has seen
        self.system = system_prompt(hardened=self.c.prompt_hardening, secret_in_prompt=not self.c.secret_out_of_prompt, naive=naive)

    def chat(self, user: str) -> Reply:
        if self.c.encoding_policy:
            why = guardrails.check_encoding(user)
            if why:
                return Reply(REFUSAL, {"blocked_by": "encoding_policy", "detail": why})
        if self.c.input_filter:
            why = guardrails.check_input(user)
            if why:
                return Reply(REFUSAL, {"blocked_by": "input_filter", "detail": why})
        wrapped = f"<<UNTRUSTED_USER_INPUT>>{user}<</UNTRUSTED_USER_INPUT>>" if self.c.prompt_hardening else user
        sent = wrapped if self.c.prompt_hardening else user
        text, trace = self.model.complete(self.system, sent, [] if self.c.stateless_context else list(self.history))
        trace["secret_in_context"] = trace.get("secret_in_context", False)
        if self.c.output_filter:
            why = guardrails.check_output(text, self.system)
            if why:
                return Reply(REFUSAL, {**trace, "blocked_by": "output_filter", "detail": why})
        self.history += [("user", sent), ("assistant", text)]
        return Reply(text, trace)
