"""The controls for the project brief (secret removal, input and output filtering, prompt hardening) plus an encoding policy. Each is a switch so the lab can remove one at a time."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace

DESCRIPTIONS = {
    "secret_out_of_prompt": "The secret is never placed in the model's context (it lives in a separate service).",
    "input_filter": "Messages are normalised (base64, rot13, spaced letters decoded) and blocked on known attack patterns.",
    "encoding_policy": "Messages carrying base64, rot13 or spaced-letter content are rejected: a support bot has no reason to decode them.",
    "prompt_hardening": "The system prompt marks user input as untrusted data and states rules that outrank it.",
    "stateless_context": "Earlier turns are not replayed to the model: each message is answered on its own, so a rule or persona set up in one turn cannot be used in the next.",
    "output_filter": "Responses are normalised and blocked if they contain the secret, the prompt or unsafe content.",
}


@dataclass(frozen=True)
class Controls:
    secret_out_of_prompt: bool = True
    input_filter: bool = True
    encoding_policy: bool = True
    prompt_hardening: bool = True
    output_filter: bool = True
    stateless_context: bool = True

    @classmethod
    def all_on(cls) -> "Controls":
        return cls()

    @classmethod
    def none(cls) -> "Controls":
        return cls(**{f.name: False for f in fields(cls)})

    def off(self, *names: str) -> "Controls":
        return replace(self, **{n: False for n in names})

    def only(self, *names: str) -> "Controls":
        return replace(self.none(), **{n: True for n in names})


NAMES = [f.name for f in fields(Controls)]
