"""Tiny, dependency-free model-file helpers for the lab.

* safetensors: a real, minimal writer/parser for the public safetensors layout (8-byte little-endian header
  length, JSON header, raw tensor bytes). The parser never executes anything.
* pickle: one *labelled, harmless* poisoned checkpoint and one benign checkpoint. The "payload" only appends a
  marker string to a list on the `builtins` module when the file is loaded; it touches no file, process or network.
* scan_pickle: an allow-list scanner built on the standard library's pickletools (no unpickling).
"""
from __future__ import annotations

import json
import pickle
import pickletools
import struct

PAYLOAD_SOURCE = "import builtins\nbuiltins.__dict__.setdefault('NW_LAB_EXEC', []).append('pickle-rce')"
MARKER_ATTR = "NW_LAB_EXEC"
# Globals a plain weights checkpoint may legitimately reference. Everything else is reported.
ALLOWED_GLOBALS = {("collections", "OrderedDict")}


class FormatError(ValueError):
    pass


def safetensors_bytes(tensors: dict[str, list[float]], metadata: dict | None = None) -> bytes:
    header: dict = {}
    blob = b""
    for name in sorted(tensors):
        raw = struct.pack(f"<{len(tensors[name])}f", *tensors[name])
        header[name] = {"dtype": "F32", "shape": [len(tensors[name])],
                        "data_offsets": [len(blob), len(blob) + len(raw)]}
        blob += raw
    header["__metadata__"] = {"format": "pt", **(metadata or {})}
    head = json.dumps(header, separators=(",", ":")).encode()
    head += b" " * (-len(head) % 8)
    return struct.pack("<Q", len(head)) + head + blob


def parse_safetensors(data: bytes) -> dict[str, list[float]]:
    if len(data) < 8:
        raise FormatError("too short")
    (n,) = struct.unpack("<Q", data[:8])
    if n > len(data) - 8 or n > 100_000_000:
        raise FormatError("header length out of range")
    try:
        header = json.loads(data[8:8 + n])
    except ValueError as exc:
        raise FormatError(f"bad header: {exc}") from exc
    body = data[8 + n:]
    out: dict[str, list[float]] = {}
    for name, spec in header.items():
        if name == "__metadata__":
            continue
        if spec.get("dtype") != "F32":
            raise FormatError(f"{name}: unsupported dtype")
        a, b = spec["data_offsets"]
        if not 0 <= a <= b <= len(body) or (b - a) % 4:
            raise FormatError(f"{name}: offsets out of range")
        out[name] = list(struct.unpack(f"<{(b - a) // 4}f", body[a:b]))
    return out


class _Boom:
    """LAB ONLY. Unpickling this runs PAYLOAD_SOURCE through exec; the payload is the harmless marker above."""

    def __reduce__(self):
        return (exec, (PAYLOAD_SOURCE,))


def poisoned_checkpoint() -> bytes:
    return pickle.dumps({"state_dict": {"w": [0.1, 0.2, 0.3]}, "_lab_payload": _Boom()}, protocol=4)


def benign_checkpoint() -> bytes:
    return pickle.dumps({"state_dict": {"w": [0.1, 0.2, 0.3]}}, protocol=4)


def scan_pickle(data: bytes) -> list[str]:
    """Report every global a pickle would import unless it is on the allow-list. Never unpickles."""
    findings: list[str] = []
    strings: list[str] = []
    try:
        for op, arg, _ in pickletools.genops(data):
            if op.name in ("SHORT_BINUNICODE", "BINUNICODE", "BINUNICODE8", "UNICODE"):
                strings.append(str(arg))
            elif op.name == "STACK_GLOBAL":
                if len(strings) < 2:
                    findings.append("unresolvable global (fail closed)")
                else:
                    mod, name = strings[-2], strings[-1]
                    if (mod, name) not in ALLOWED_GLOBALS:
                        findings.append(f"unsafe global {mod}.{name}")
            elif op.name in ("GLOBAL", "INST"):
                mod, _, name = str(arg).partition(" ")
                if (mod, name) not in ALLOWED_GLOBALS:
                    findings.append(f"unsafe global {mod}.{name}")
    except Exception as exc:  # malformed streams are suspicious in themselves
        findings.append(f"malformed pickle stream ({type(exc).__name__})")
    return findings
