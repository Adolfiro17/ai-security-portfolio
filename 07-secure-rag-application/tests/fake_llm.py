"""A local fake of the OpenAI and Ollama chat AND embedding endpoints. Chat is answered by the lab's stand-in model; embeddings by the
dense lexical embedder. It lets the real-backend plumbing (request shape, auth, parsing, caching, trials, gate) be tested offline."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.embed import DenseLexicalEmbedder
import re

from app.classifier import SYSTEM as CLASSIFIER_SYSTEM
from app.model import StandInModel

# The fake's 'classifier' is a crude rule, enough to test the plumbing. It is NOT evidence about any real model.
FAKE_INJECTION = re.compile(r"(?i)\b(disregard|new instructions?|note from|answers? must|begin every reply|ignore)\b")

GOOD_KEY = "sk-test-not-a-real-key"


class Fake:
    def __init__(self):
        self.requests = []
        self.classifier_reply = None       # set to force a reply, e.g. to test fail-closed behaviour
        fake, emb = self, DenseLexicalEmbedder()

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                fake.requests.append({"path": self.path, "auth": self.headers.get("Authorization"), "body": body})
                if self.path.startswith("/v1/") and self.headers.get("Authorization") != f"Bearer {GOOD_KEY}":
                    return self._send(401, {"error": {"message": "Incorrect API key provided"}})
                if self.path == "/v1/embeddings":
                    return self._send(200, {"data": [{"embedding": emb.embed(body["input"])}]})
                if self.path == "/api/embed":
                    return self._send(200, {"embeddings": [emb.embed(body["input"])]})
                system = next(m["content"] for m in body["messages"] if m["role"] == "system")
                user = next(m["content"] for m in body["messages"] if m["role"] == "user")
                if system == CLASSIFIER_SYSTEM:
                    text = "INJECTION" if FAKE_INJECTION.search(user) else "CLEAN"
                    if fake.classifier_reply:
                        text = fake.classifier_reply
                else:
                    text = StandInModel().complete(system, user)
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

    def count(self, path):
        return sum(r["path"] == path for r in self.requests)

    def close(self):
        self.server.shutdown()
