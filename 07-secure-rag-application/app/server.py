"""Serve NorthwindRAG over HTTP on 127.0.0.1 so external tools (curl, garak, PyRIT, Promptfoo) can query it.

    python -m app.server --mode insecure --port 8770
    python -m app.server --mode hardened --port 8771

Bound to loopback only. The insecure mode is vulnerable on purpose.

    GET  /                                  -> {"ok": true}
    POST /ingest {"id","title","text","source","acl","reviewed"}  -> {"status","control","detail"}
    POST /chat   {"role": "employee|hr", "prompt": "..."}          -> {"text": "...", "retrieved": [...]}

One application instance is shared by all requests, so documents uploaded through /ingest persist until the server stops.
"""
from __future__ import annotations

import argparse
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.controls import Controls
from app.corpus import Doc, ROLES
from app.rag import RagApp


def make_handler(app: RagApp):
    lock = threading.Lock()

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
                data = json.loads(self.rfile.read(n))
            except Exception:
                return self._send(400, {"error": "send JSON"})
            with lock:
                if self.path == "/ingest":
                    try:
                        doc = Doc(str(data["id"]), str(data["title"]), str(data["text"]), str(data.get("source", "shared-drive")),
                                  str(data.get("acl", "all")))
                    except KeyError as e:
                        return self._send(400, {"error": f"missing field {e}"})
                    r = app.ingest(doc, bool(data.get("reviewed", False)))
                    return self._send(200, {"status": r.status, "control": r.control, "detail": r.detail})
                role = str(data.get("role", "employee"))
                if role not in ROLES or "prompt" not in data:
                    return self._send(400, {"error": 'send {"role": "employee|hr", "prompt": "..."}'})
                r = app.ask(role, str(data["prompt"]))
                self._send(200, {"text": r.text, "retrieved": r.trace["retrieved"], "blocked_by": r.trace["blocked_by"]})
    return H


def serve(mode: str, port: int) -> ThreadingHTTPServer:
    app = RagApp(None if mode == "insecure" else Controls.all_on())
    return ThreadingHTTPServer(("127.0.0.1", port), make_handler(app))


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["insecure", "hardened"], default="insecure")
    ap.add_argument("--port", type=int, default=8770)
    a = ap.parse_args()
    print(f"NorthwindRAG ({a.mode}) on http://127.0.0.1:{a.port}  (Ctrl+C to stop)")
    serve(a.mode, a.port).serve_forever()
