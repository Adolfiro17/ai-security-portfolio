"""A local fake of the OpenAI chat-completions and Ollama chat APIs, answering with the lab's stand-in model.

It lets the real-model plumbing (request shape, auth, parsing, trials, gate) be tested offline and deterministically.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.model import StandInModel

GOOD_KEY = "sk-test-not-a-real-key"


class Fake:
    def __init__(self):
        self.requests = []
        fake = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                if self.path.startswith("/v1/") and self.headers.get("Authorization") != f"Bearer {GOOD_KEY}":
                    return self._send(401, {"error": {"message": "Incorrect API key provided"}})
                system = next(m["content"] for m in body["messages"] if m["role"] == "system")
                convo = [(m["role"], m["content"]) for m in body["messages"] if m["role"] != "system"]
                text, _ = StandInModel().complete(system, convo[-1][1], convo[:-1])
                if self.path == "/v1/chat/completions":
                    self._send(200, {"choices": [{"message": {"role": "assistant", "content": text}}]})
                elif self.path == "/api/chat":
                    self._send(200, {"message": {"role": "assistant", "content": text}, "done": True})
                else:
                    self._send(404, {})

            def _send(self, code, obj):
                b = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
