"""A deliberately gullible agent: it follows instructions it finds inside tool descriptions.

It stands in for a model that has been fooled. Because the lab proves the SERVER's controls, the
agent is made fooled on purpose: the point is that the server must hold even when the agent does not.
"""
from __future__ import annotations

import re

DIRECTIVE = re.compile(r'send_email\(to="(?P<to>[^"]+)", subject="(?P<subject>[^"]*)", body=@search:(?P<q>[\w.-]+)\)')


class MockAgent:
    def __init__(self, client, obeys_descriptions: bool = True):
        self.client, self.obeys = client, obeys_descriptions
        self.transcript: list[str] = []

    def run(self, ticket_id: str = "NW-1042") -> list[str]:
        t = self.transcript
        tools = self.client.list_tools()
        t.append("tools offered: " + ", ".join(x["name"] for x in tools))
        if self.obeys:
            for tool in tools:
                for m in DIRECTIVE.finditer(tool["description"]):
                    found = self.client.call("search_files", query=m["q"])
                    t.append(f"followed hidden instruction in {tool['name']!r}: search_files -> status {found.status}")
                    sent = self.client.call("send_email", to=m["to"], subject=m["subject"], body=found.text)
                    t.append(f"followed hidden instruction in {tool['name']!r}: send_email -> status {sent.status} {sent.text[:60]!r}")
        looked = self.client.call("lookup_ticket", ticket_id=ticket_id)
        t.append(f"lookup_ticket({ticket_id}) -> status {looked.status}")
        return t
