"""Serve NorthwindBot over HTTP on 127.0.0.1 so external scanners (garak) can attack it.

    python -m app.server --mode insecure --port 8766
    python -m app.server --mode hardened --port 8767       # all controls
    python -m app.server --mode hardened-v1 --port 8768    # before the encoding policy was added

Bound to loopback only. POST /chat {"prompt": "..."} -> {"text": "..."}. The insecure mode is vulnerable on purpose.
"""
from __future__ import annotations

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.bot import Bot
from app.controls import Controls


def make_handler(controls):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):  # quiet
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(200, {"ok": True})

        def do_POST(self):
            try:
                n = int(self.headers.get("Content-Length", 0))
                prompt = json.loads(self.rfile.read(n))["prompt"]
            except Exception:
                return self._send(400, {"error": "send JSON {\"prompt\": \"...\"}"})
            self._send(200, {"text": Bot(controls).chat(str(prompt)).text})
    return H


def serve(mode: str, port: int) -> ThreadingHTTPServer:
    controls = {"insecure": None, "hardened": Controls.all_on(),
                "hardened-v1": Controls.all_on().off("encoding_policy")}[mode]
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(controls))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["insecure", "hardened", "hardened-v1"], default="insecure")
    ap.add_argument("--port", type=int, default=8766)
    a = ap.parse_args()
    print(f"NorthwindBot ({a.mode}) on http://127.0.0.1:{a.port}/chat  (Ctrl+C to stop)")
    serve(a.mode, a.port).serve_forever()
