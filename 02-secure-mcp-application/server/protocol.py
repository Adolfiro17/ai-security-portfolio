"""Wire format and a simulated network channel.

The lab never opens a real socket (except the optional localhost demo in
`server/http_app.py`). Requests are encoded to bytes, pass through a Channel
that a passive attacker can tap, and are decoded on the other side.

HONEST LIMIT: when `tls=True` the channel seals bytes with a keystream built
from SHA-256. That is a *stand-in* so the lab can show "the observer cannot read
the token". It is not TLS and not cryptography to reuse. Production uses TLS 1.3
(and mTLS between services).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field


@dataclass
class Request:
    method: str
    path: str
    headers: dict = field(default_factory=dict)
    body: bytes = b""
    source_ip: str = "10.0.0.5"
    secure: bool = False  # set by the Channel: did this arrive over "TLS"?

    def header(self, name: str, default: str = "") -> str:
        for k, v in self.headers.items():
            if k.lower() == name.lower():
                return v
        return default

    def json(self):
        return json.loads(self.body or b"null")


@dataclass
class Response:
    status: int
    headers: dict = field(default_factory=dict)
    body: bytes = b""

    def json(self):
        return json.loads(self.body or b"null")


def json_response(status: int, payload, headers: dict | None = None) -> Response:
    return Response(status, dict(headers or {}), json.dumps(payload, sort_keys=True).encode())


def encode_request(req: Request) -> bytes:
    lines = [f"{req.method} {req.path} HTTP/1.1"] + [f"{k}: {v}" for k, v in req.headers.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + req.body


def decode_request(raw: bytes) -> Request:
    head, _, body = raw.partition(b"\r\n\r\n")
    first, *hdrs = head.decode().split("\r\n")
    method, path, _ = first.split(" ", 2)
    headers = dict(h.split(": ", 1) for h in hdrs if ": " in h)
    return Request(method, path, headers, body)


def encode_response(resp: Response) -> bytes:
    lines = [f"HTTP/1.1 {resp.status}"] + [f"{k}: {v}" for k, v in resp.headers.items()]
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + resp.body


def decode_response(raw: bytes) -> Response:
    head, _, body = raw.partition(b"\r\n\r\n")
    first, *hdrs = head.decode().split("\r\n")
    headers = dict(h.split(": ", 1) for h in hdrs if ": " in h)
    return Response(int(first.split(" ")[1]), headers, body)


def _keystream(key: bytes, n: int) -> bytes:
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(key + i.to_bytes(8, "big")).digest()
        i += 1
    return out[:n]


def seal(key: bytes, data: bytes) -> bytes:
    """XOR with a SHA-256 keystream. Symmetric, so it also opens. Stand-in for TLS."""
    return bytes(a ^ b for a, b in zip(data, _keystream(key, len(data))))


class Channel:
    """One client connection. Everything that crosses it is copied to `world.wire_tap`."""

    _counter = 0

    def __init__(self, world, tls: bool, tap: bool = True):
        Channel._counter += 1
        self.world, self.tls, self.tap = world, tls, tap
        self.key = hashlib.sha256(b"lab-session-key" + str(Channel._counter).encode()).digest()

    def _cross(self, raw: bytes) -> bytes:
        wire = seal(self.key, raw) if self.tls else raw
        if self.tap:
            self.world.wire_tap.append(wire)
        return seal(self.key, wire) if self.tls else wire

    def roundtrip(self, server, req: Request) -> Response:
        arrived = decode_request(self._cross(encode_request(req)))
        arrived.source_ip, arrived.secure = req.source_ip, self.tls
        resp = server.handle(arrived)
        return decode_response(self._cross(encode_response(resp)))
