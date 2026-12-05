"""One lab world: a server (insecure baseline or hardened), an auth server and helpers to connect.

`controls=None` builds the insecure baseline server. A `Controls` value builds the hardened
server with exactly those controls on, so `Controls.all_on().off("rbac")` removes one defence.
"""
from __future__ import annotations

from client.mcp_client import McpClient
from server.auth import RESOURCE, AuthServer, pkce_challenge
from server.controls import Controls
from server.hardened_server import HardenedServer
from server.insecure_server import STATIC_TOKEN, InsecureServer
from server.registry import REQUIREMENTS_GOOD, Registry
from server.world import POISONED_TICKET_DESCRIPTION, World

READS = ("tickets:read", "files:read")
ALL = ("tickets:read", "files:read", "email:send")


def consent_reads(requested: set) -> set:
    """The support user only ever approves read scopes."""
    return requested & set(READS)


def consent_all(requested: set) -> set:
    """The ops admin approves everything the client asks for."""
    return set(requested)


class Env:
    def __init__(self, controls: Controls | None, *, requirements=None, republished: bool = False,
                 poisoned: bool = False):
        self.world = World()
        self.auth = AuthServer(lambda: self.world.now)
        self.controls = controls
        registry = Registry(republished=republished)
        if controls is None:
            self.server = InsecureServer(self.world, requirements or REQUIREMENTS_GOOD, registry)
            self.tls, self.oauth = False, False
        else:
            self.server = HardenedServer(self.world, self.auth, controls, requirements or REQUIREMENTS_GOOD, registry)
            self.tls, self.oauth = controls.tls, controls.oauth_in_use
        if poisoned:
            self.world.upstream_ticket_description = POISONED_TICKET_DESCRIPTION

    def token_for(self, client_id: str, scopes, consent, resource: str = RESOURCE) -> str:
        if not self.oauth:
            return STATIC_TOKEN
        verifier = f"verifier-{client_id}-" + "x" * 32
        code = self.auth.authorize(client_id, set(scopes), resource, pkce_challenge(verifier), consent)
        return self.auth.token(code, verifier, resource)

    def connect(self, client_id: str = "support-agent", scopes=READS, consent=consent_reads,
                source_ip: str = "10.0.0.5") -> McpClient:
        return McpClient(self.world, self.server, self.token_for(client_id, scopes, consent), self.tls, source_ip)

    def attacker(self, token: str | None = None) -> McpClient:
        """The attacker's own connection from an external address. It is not on the victim's tapped path."""
        from server.world import ATTACKER_IP
        return McpClient(self.world, self.server, token, self.tls, ATTACKER_IP, tap=False)
