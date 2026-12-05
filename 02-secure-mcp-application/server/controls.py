"""The eleven controls of the hardened server. One boolean each, so one can be removed at a time."""
from __future__ import annotations

from dataclasses import dataclass, fields, replace

DESCRIPTIONS = {
    "tls": "Refuse plaintext HTTP; everything crosses a protected channel",
    "token_validation": "Verify token signature, issuer and expiry (short-lived OAuth 2.1 tokens, no static token)",
    "audience": "Accept only tokens issued for THIS server (RFC 8707 resource / aud)",
    "no_passthrough": "Never forward the client's token downstream; use the server's own credential",
    "rbac": "Tool-level scopes: tickets:read, files:read, email:send, with incremental consent",
    "recipient_allowlist": "Outbound mail only to the company domain, checked on the final envelope",
    "input_validation": "Validate every handler's input; run commands as argv, never through a shell",
    "pin_manifest": "Pin approved tool definitions by hash and quarantine drift or instruction-like text",
    "lockfile": "Install only hash-locked dependencies; fail closed on anything else",
    "debug_off": "No debug or inspector routes in the deployed server",
    "debug_guard": "If debug exists: loopback only and a per-session token",
}

LAYER = {
    "tls": "Transport", "token_validation": "Identity", "audience": "Identity", "no_passthrough": "Identity",
    "rbac": "Authorisation", "recipient_allowlist": "Egress", "input_validation": "Handlers",
    "pin_manifest": "Tool metadata", "lockfile": "Supply chain", "debug_off": "Exposure", "debug_guard": "Exposure",
}


@dataclass(frozen=True)
class Controls:
    tls: bool = False
    token_validation: bool = False
    audience: bool = False
    no_passthrough: bool = False
    rbac: bool = False
    recipient_allowlist: bool = False
    input_validation: bool = False
    pin_manifest: bool = False
    lockfile: bool = False
    debug_off: bool = False
    debug_guard: bool = False

    @classmethod
    def names(cls) -> list[str]:
        return [f.name for f in fields(cls)]

    @classmethod
    def all_on(cls) -> "Controls":
        return cls(**{n: True for n in cls.names()})

    @classmethod
    def none(cls) -> "Controls":
        return cls()

    def off(self, *names: str) -> "Controls":
        for n in names:
            assert n in self.names(), n
        return replace(self, **{n: False for n in names})

    def on(self, *names: str) -> "Controls":
        return replace(self, **{n: True for n in names})

    @property
    def oauth_in_use(self) -> bool:
        """Clients obtain OAuth tokens whenever the server relies on any token property."""
        return self.token_validation or self.audience or self.rbac

    def enabled(self) -> list[str]:
        return [n for n in self.names() if getattr(self, n)]
