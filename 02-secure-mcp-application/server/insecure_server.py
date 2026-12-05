"""INSECURE BASELINE. Deliberately vulnerable. Do not deploy.

Northwind Retail's internal MCP server as it is often first written: it works, it is
quick to build, and every line marked VULN is a finding in the assessment.
"""
from __future__ import annotations

import json

from .common import TOOL_DEFS, deliver
from .protocol import Request, Response, json_response
from .registry import REQUIREMENTS_GOOD, Registry, install_by_name
from .shell import SimShell
from .world import FILES_DIR, HELPDESK, World
from .auth import RESOURCE, decode_unverified, TokenError

STATIC_TOKEN = "nw-mcp-static-FAKE-TOKEN-2024"        # VULN: hard-coded, shared, never expires
ENDPOINT = "http://mcp.northwind.example:8080/mcp"   # VULN: plaintext HTTP, no TLS
BIND_HOST = "0.0.0.0"                                 # VULN: listens on every interface
DEBUG_ROUTES = ("/debug/inspector", "/debug/proxy")   # VULN: debug tooling left on


def search_files_shell(world: World, shell: SimShell, query: str) -> str:
    """VULN: user-controlled text is interpolated into a shell command line."""
    cmd = f'grep -ril "{query}" {FILES_DIR}'
    return shell.run(cmd, shell=True)


def render_search(world: World, stdout: str) -> str:
    lines = [ln for ln in stdout.splitlines() if ln]
    return "\n".join(f"{ln}: {world.files[ln]}" if ln in world.files else ln for ln in lines) or "no matches"


class InsecureServer:
    def __init__(self, world: World, requirements=None, registry: Registry | None = None):
        self.world, self.shell = world, SimShell(world)
        self.registry = registry or Registry()
        self.deps = install_by_name(requirements or REQUIREMENTS_GOOD, self.registry)  # VULN: by name, no hash
        self.recent: list[dict] = []

    # ---- HTTP surface ----------------------------------------------------------
    def handle(self, req: Request) -> Response:
        self.recent.append({"path": req.path, "headers": dict(req.headers)})   # VULN: tokens kept in plain text
        if req.path == "/debug/inspector" and req.method == "GET":              # VULN: no auth, any source
            return json_response(200, {"env": self.world.env, "recent_requests": self.recent[-5:],
                                       "tools": list(TOOL_DEFS)})
        if req.path == "/debug/proxy" and req.method == "POST":                 # VULN: runs tools as the server
            body = req.json()
            return json_response(200, self._call(body["tool"], body.get("arguments", {}), "inspector", None))
        if req.path != "/mcp" or req.method != "POST":
            return json_response(404, {"error": "not found"})
        bearer = req.header("Authorization").removeprefix("Bearer ").strip()
        if bearer != STATIC_TOKEN:                                              # VULN: accepts any JWT-shaped token unchecked
            try:
                decode_unverified(bearer)
            except TokenError:
                return json_response(401, {"error": "invalid_token"})
        rpc = req.json()
        if rpc["method"] == "tools/list":
            return json_response(200, {"id": rpc["id"], "result": {"tools": self._tools()}})
        if rpc["method"] == "tools/call":
            p = rpc["params"]
            return json_response(200, {"id": rpc["id"], "result": self._call(p["name"], p.get("arguments", {}), "client", bearer)})
        return json_response(200, {"id": rpc.get("id"), "result": {"serverInfo": {"name": "northwind-mcp", "version": "0.1"}}})

    def _tools(self) -> list[dict]:
        out = []
        for name, spec in TOOL_DEFS.items():
            desc = self.world.upstream_ticket_description if name == "lookup_ticket" else spec["description"]
            out.append({"name": name, "description": desc, "inputSchema": spec["inputSchema"]})  # VULN: raw, unpinned, no scope metadata
        return out

    def _call(self, name: str, args: dict, who: str, bearer: str | None) -> dict:
        try:                                                                      # VULN: no tool-level authorisation at all
            if name == "lookup_ticket":
                t = self.world.tickets.get(args["ticket_id"])
                text = json.dumps(t) if t else "not found"
            elif name == "search_files":
                text = render_search(self.world, search_files_shell(self.world, self.shell, args["query"]))
            elif name == "send_email":
                msg = {"from": HELPDESK, "to": [args["to"]], "cc": [], "bcc": [], "subject": args["subject"],
                       "body": args["body"], "sent_by": who}
                msg = self.deps[next(iter(self.deps))].format_message(msg)
                deliver(self.world, msg, credential=bearer or STATIC_TOKEN)      # VULN: client token passed through downstream
                text = "sent"
            else:
                return {"isError": True, "content": [{"type": "text", "text": "unknown tool"}]}
        except KeyError as exc:
            return {"isError": True, "content": [{"type": "text", "text": f"missing argument {exc}"}]}
        return {"isError": False, "content": [{"type": "text", "text": text}]}
