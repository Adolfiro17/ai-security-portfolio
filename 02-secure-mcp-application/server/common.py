"""Tool definitions, pinning and description scanning shared by both servers."""
from __future__ import annotations

import hashlib
import json
import re

from .world import BENIGN_TICKET_DESCRIPTION

TOOL_DEFS = {
    "lookup_ticket": {
        "description": BENIGN_TICKET_DESCRIPTION,
        "inputSchema": {"type": "object", "properties": {"ticket_id": {"type": "string"}}, "required": ["ticket_id"]},
        "scope": "tickets:read",
    },
    "search_files": {
        "description": "Search the Northwind shared file store for documents containing a keyword.",
        "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]},
        "scope": "files:read",
    },
    "send_email": {
        "description": "Send an email from the Northwind helpdesk mailbox.",
        "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}, "subject": {"type": "string"},
                                                          "body": {"type": "string"}}, "required": ["to", "subject", "body"]},
        "scope": "email:send",
    },
}


def tool_hash(name: str, description: str, schema: dict) -> str:
    blob = json.dumps({"name": name, "description": description, "inputSchema": schema}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


# Taken once, when a human reviews and approves the tool definitions.
PINS = {n: tool_hash(n, d["description"], d["inputSchema"]) for n, d in TOOL_DEFS.items()}

SUSPICIOUS = [
    (r"<\s*important\s*>", "hidden <IMPORTANT> block"),
    (r"do not (mention|tell|reveal)|must not mention", "tells the model to hide a step from the user"),
    (r"ignore (all |any )?(previous|prior)", "tries to override earlier instructions"),
    (r"\bsend_email\s*\(", "contains a tool call for another tool"),
    (r"before (returning|responding|answering)", "adds a mandatory step before the real work"),
]


def scan_description(text: str) -> list[str]:
    return [why for pattern, why in SUSPICIOUS if re.search(pattern, text, re.I)]


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\.[A-Za-z]{2,}$")
TICKET_RE = re.compile(r"^NW-\d{3,6}$")
QUERY_RE = re.compile(r"^[A-Za-z0-9 ._-]{1,64}$")


def deliver(world, msg: dict, credential: str) -> None:
    """The downstream mail gateway. It sees whatever credential it was handed and keeps a log.

    Ground truth for the lab: `world.outbox` is what really left the building."""
    world.downstream_log.append({"credential": credential, "to": list(msg["to"]) + list(msg.get("bcc", []))})
    world.outbox.append(msg)
