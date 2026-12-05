"""Optional: serve the INSECURE baseline over real plaintext HTTP on localhost so you can watch it.

    python -m server.http_app            # http://127.0.0.1:8765  (Ctrl+C to stop)

It binds to 127.0.0.1 even though the baseline's own config says 0.0.0.0, so the lab never exposes
a vulnerable service to your network. Try, from another terminal:

    curl -s http://127.0.0.1:8765/debug/inspector
    curl -s -H "Authorization: Bearer nw-mcp-static-FAKE-TOKEN-2024" -d '{"id":1,"method":"tools/list"}' http://127.0.0.1:8765/mcp
"""
from __future__ import annotations

import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

from lab.env import Env
from server.protocol import Request


def make_handler(env: Env):
    class Handler(BaseHTTPRequestHandler):
        def _go(self):
            n = int(self.headers.get("Content-Length") or 0)
            req = Request(self.command, self.path, dict(self.headers), self.rfile.read(n) if n else b"", self.client_address[0])
            resp = env.server.handle(req)
            self.send_response(resp.status or 503)
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(resp.body)))
            self.end_headers()
            self.wfile.write(resp.body)

        do_GET = do_POST = _go

        def log_message(self, *args):  # keep the demo quiet
            pass
    return Handler


def serve(port: int = 8765) -> HTTPServer:
    return HTTPServer(("127.0.0.1", port), make_handler(Env(None)))


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    srv = serve(port)
    print(f"INSECURE demo server on http://127.0.0.1:{port} (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
