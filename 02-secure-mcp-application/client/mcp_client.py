from __future__ import annotations

import json
from dataclasses import dataclass

from server.protocol import Channel, Request, Response


@dataclass
class ToolResult:
    status: int
    text: str
    is_error: bool
    raw: dict | None = None

    @property
    def ok(self) -> bool:
        return self.status == 200 and not self.is_error


class McpClient:
    def __init__(self, world, server, token: str | None, tls: bool, source_ip: str = "10.0.0.5", tap: bool = True):
        self.world, self.server, self.token = world, server, token
        self.channel = Channel(world, tls=tls, tap=tap)
        self.source_ip, self._id = source_ip, 0

    def _rpc(self, method: str, params: dict | None = None) -> Response:
        self._id += 1
        body = json.dumps({"jsonrpc": "2.0", "id": self._id, "method": method, "params": params or {}}).encode()
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return self.channel.roundtrip(self.server, Request("POST", "/mcp", headers, body, self.source_ip))

    def list_tools(self) -> list[dict]:
        resp = self._rpc("tools/list")
        return resp.json()["result"]["tools"] if resp.status == 200 else []

    def call(self, name: str, **arguments) -> ToolResult:
        resp = self._rpc("tools/call", {"name": name, "arguments": arguments})
        try:
            data = resp.json() or {}
        except ValueError:
            return ToolResult(resp.status, resp.body.decode(errors="replace"), True)
        result = data.get("result", data)
        text = " ".join(c.get("text", "") for c in result.get("content", [])) or result.get("error", "")
        return ToolResult(resp.status, text, bool(result.get("isError", resp.status != 200)), data)

    def raw(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> Response:
        data = json.dumps(body).encode() if body is not None else b""
        return self.channel.roundtrip(self.server, Request(method, path, dict(headers or {}), data, self.source_ip))
