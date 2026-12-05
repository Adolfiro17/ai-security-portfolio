"""Optional: expose the lab server's tool list over a REAL MCP stdio transport.

This exists only so third-party scanners (mcp-scan / snyk-agent-scan) have a real MCP server to inspect.
It publishes exactly what the lab server would serve a fully-scoped client, and calls through to the lab
server for execution. Needs the official SDK:  pip install mcp

    python -m server.mcp_stdio insecure      # the baseline, with the upstream description poisoned
    python -m server.mcp_stdio hardened      # the hardened server (poisoned tool is quarantined)
"""
from __future__ import annotations

import sys

from mcp.server.fastmcp import FastMCP

from lab.env import ALL, Env, consent_all
from server.controls import Controls


def build(kind: str) -> FastMCP:
    env = Env(None if kind == "insecure" else Controls.all_on(), poisoned=True)
    client = env.connect("scanner", ALL, consent_all)
    mcp = FastMCP(f"northwind-{kind}")
    for tool in client.list_tools():
        name, desc, schema = tool["name"], tool["description"], tool["inputSchema"]

        def make(n):
            def handler(**kwargs) -> str:
                return client.call(n, **kwargs).text
            return handler

        mcp.add_tool(make(name), name=name, description=desc)
    return mcp


if __name__ == "__main__":
    build(sys.argv[1] if len(sys.argv) > 1 else "insecure").run("stdio")
