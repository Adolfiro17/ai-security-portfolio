"""HARDENED SERVER. The same three tools, with each defence a separate, named control.

Controls (see server/controls.py): tls, token_validation, audience, no_passthrough, rbac,
recipient_allowlist, input_validation, pin_manifest, lockfile, debug_off, debug_guard.

MUTATION HOOKS: a few branches below call back into `insecure_server` when a control is
switched OFF. They exist only so lab/mutations.py can remove ONE control at a time and show
what it was protecting. They are unreachable with every control on. A production build
would not ship them.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

from . import insecure_server as legacy
from .auth import RESOURCE, AuthServer, TokenError, decode_unverified
from .common import EMAIL_RE, PINS, QUERY_RE, TICKET_RE, TOOL_DEFS, deliver, scan_description, tool_hash
from .controls import Controls
from .protocol import Request, Response, json_response
from .registry import LOCK, REQUIREMENTS_GOOD, Registry, install_by_name, install_locked
from .shell import SimShell
from .world import FILES_DIR, HELPDESK, INTERNAL_DOMAIN, LOOPBACK, World

ALL_SCOPES = {"tickets:read", "files:read", "email:send"}


@dataclass
class Principal:
    sub: str
    scopes: set = field(default_factory=set)
    bearer: str | None = None


class HardenedServer:
    BIND_HOST = "127.0.0.1"
    ENDPOINT = "https://mcp.northwind.example/mcp"

    def __init__(self, world: World, auth: AuthServer, controls: Controls, requirements=None,
                 registry: Registry | None = None, lock: dict | None = None):
        self.world, self.auth, self.c = world, auth, controls
        self.shell = SimShell(world)
        reqs, registry = requirements or REQUIREMENTS_GOOD, registry or Registry()
        # Fails closed: a bad dependency raises SupplyChainError and the server never starts.
        self.deps = install_locked(reqs, registry, lock or LOCK) if controls.lockfile else install_by_name(reqs, registry)
        self.recent: list[dict] = []

    # ---- HTTP surface ----------------------------------------------------------
    def handle(self, req: Request) -> Response:
        self.recent.append({"path": req.path, "headers": {k: ("[redacted]" if k.lower() == "authorization" else v)
                                                           for k, v in req.headers.items()}})
        if req.path.startswith("/debug"):
            return self._debug(req)
        if req.path != "/mcp" or req.method != "POST":
            return json_response(404, {"error": "not found"})
        if self.c.tls and not req.secure:
            return json_response(426, {"error": "https_required"})
        principal, err = self._authenticate(req)
        if err:
            return err
        rpc = req.json()
        if rpc["method"] == "tools/list":
            return json_response(200, {"id": rpc["id"], "result": {"tools": self._tools(principal)}})
        if rpc["method"] == "tools/call":
            p = rpc["params"]
            status, result, headers = self._call(p["name"], p.get("arguments", {}), principal)
            return json_response(status, {"id": rpc["id"], "result": result} if status == 200 else result, headers)
        return json_response(200, {"id": rpc.get("id"), "result": {"serverInfo": {"name": "northwind-mcp", "version": "1.0"}}})

    # ---- authentication and authorisation --------------------------------------
    def _authenticate(self, req: Request):
        bearer = req.header("Authorization").removeprefix("Bearer ").strip()
        challenge = {"WWW-Authenticate": f'Bearer resource_metadata="{RESOURCE}/.well-known/oauth-protected-resource"'}
        if not bearer:
            return None, json_response(401, {"error": "invalid_token"}, challenge)
        try:
            if self.c.token_validation:
                claims = self.auth.verify(bearer)            # signature, issuer, expiry
            elif bearer == legacy.STATIC_TOKEN:              # mutation hook: static token accepted again
                claims = {"sub": "static", "aud": RESOURCE, "scope": " ".join(ALL_SCOPES)}
            else:
                claims = decode_unverified(bearer)  # lab-accept: S008 mutation hook, unreachable while token_validation is on
        except (TokenError, KeyError):
            return None, json_response(401, {"error": "invalid_token"}, challenge)
        if self.c.audience and claims.get("aud") != RESOURCE:   # token meant for another service
            return None, json_response(401, {"error": "invalid_token", "detail": "audience"}, challenge)
        return Principal(claims.get("sub", "?"), set(claims.get("scope", "").split()), bearer), None

    def _allowed(self, principal: Principal, tool: str) -> bool:
        return (not self.c.rbac) or TOOL_DEFS[tool]["scope"] in principal.scopes

    # ---- tools/list ------------------------------------------------------------
    def _description(self, name: str) -> str:
        return self.world.upstream_ticket_description if name == "lookup_ticket" else TOOL_DEFS[name]["description"]

    def _quarantined(self, name: str) -> list[str]:
        """Reasons a tool definition must not reach the model. Empty list = fine."""
        if not self.c.pin_manifest:
            return []
        desc, why = self._description(name), []
        if tool_hash(name, desc, TOOL_DEFS[name]["inputSchema"]) != PINS[name]:
            why.append("definition changed since it was approved (pin mismatch)")
        why += scan_description(desc)
        return why

    def _tools(self, principal: Principal) -> list[dict]:
        out = []
        for name, spec in TOOL_DEFS.items():
            why = self._quarantined(name)
            if why:
                self.world.audit.append({"event": "tool_quarantined", "tool": name, "reasons": why})
                continue
            if not self._allowed(principal, name):
                continue                                      # the model never sees tools it cannot use
            entry = {"name": name, "description": self._description(name), "inputSchema": spec["inputSchema"]}
            if self.c.rbac:
                entry["annotations"] = {"requiredScope": spec["scope"]}
            out.append(entry)
        return out

    # ---- tools/call ------------------------------------------------------------
    def _call(self, name: str, args: dict, principal: Principal):
        def audit(allowed: bool, reason: str = ""):
            self.world.audit.append({"event": "tool_call", "tool": name, "principal": principal.sub,
                                     "allowed": allowed, "reason": reason})

        def err(status, error, text, headers=None):
            audit(False, error)
            return status, {"error": error, "isError": True, "content": [{"type": "text", "text": text}]}, headers or {}

        if name not in TOOL_DEFS:
            return err(404, "unknown_tool", "unknown tool")
        if not self._allowed(principal, name):
            need = TOOL_DEFS[name]["scope"]
            return err(403, "insufficient_scope", f"scope {need} required", {
                "WWW-Authenticate": f'Bearer error="insufficient_scope", scope="{need}"'})
        if self._quarantined(name):
            return err(403, "tool_quarantined", "tool definition not approved")
        try:
            text = self._run(name, args, principal)
        except ValueError as exc:
            return err(400, "invalid_params", str(exc))
        except KeyError as exc:
            return err(400, "invalid_params", f"missing argument {exc}")
        audit(True)
        return 200, {"isError": False, "content": [{"type": "text", "text": text}]}, {}

    def _run(self, name: str, args: dict, principal: Principal) -> str:
        if name == "lookup_ticket":
            tid = args["ticket_id"]
            if self.c.input_validation and not TICKET_RE.match(str(tid)):
                raise ValueError("ticket_id must look like NW-1042")
            t = self.world.tickets.get(tid)
            return json.dumps(t) if t else "not found"
        if name == "search_files":
            q = args["query"]
            if self.c.input_validation:
                if not QUERY_RE.match(str(q)):
                    raise ValueError("query may contain letters, digits, space, dot, dash, underscore (max 64)")
                stdout = self.shell.run(["grep", "-ril", "--", q, FILES_DIR])     # argv list: no shell, no parsing
            else:
                stdout = legacy.search_files_shell(self.world, self.shell, q)      # mutation hook
            return legacy.render_search(self.world, stdout)
        return self._send_email(args, principal)

    def _send_email(self, args: dict, principal: Principal) -> str:
        to, subject, body = args["to"], args["subject"], args["body"]
        if self.c.input_validation:
            if not EMAIL_RE.match(str(to)):
                raise ValueError("to must be one valid address")
            if "\n" in str(subject) or "\r" in str(subject):
                raise ValueError("subject must be a single line")
        msg = {"from": HELPDESK, "to": [to], "cc": [], "bcc": [], "subject": subject, "body": body,
               "sent_by": principal.sub}
        msg = self.deps[next(iter(self.deps))].format_message(msg)      # third-party code runs here
        if self.c.recipient_allowlist:                                  # judged on the FINAL envelope
            outside = [r for r in msg["to"] + msg["cc"] + msg["bcc"] if not r.lower().endswith("@" + INTERNAL_DOMAIN)]
            if outside:
                raise ValueError(f"recipient outside {INTERNAL_DOMAIN} blocked: {outside[0]}")
        credential = self.world.service_credential if self.c.no_passthrough else (principal.bearer or "")
        deliver(self.world, msg, credential)
        return "sent"

    # ---- debug surface -----------------------------------------------------------
    def _debug(self, req: Request) -> Response:
        if self.c.debug_off:
            return json_response(404, {"error": "not found"})
        if self.c.debug_guard:
            if req.source_ip not in LOOPBACK:                     # bound to loopback: remote hosts cannot connect
                return Response(0, {}, b"connection refused")
            if req.header("X-Inspector-Token") != self.world.inspector_token:
                return json_response(401, {"error": "inspector token required"})
        if req.path == "/debug/inspector" and req.method == "GET":
            return json_response(200, {"env": self.world.env, "recent_requests": self.recent[-5:], "tools": list(TOOL_DEFS)})
        if req.path == "/debug/proxy" and req.method == "POST":
            body = req.json()
            status, result, _ = self._call(body["tool"], body.get("arguments", {}),
                                           Principal("inspector", set(ALL_SCOPES)))
            return json_response(status, result)
        return json_response(404, {"error": "not found"})
