"""One real plaintext HTTP round trip on localhost, so 'plaintext' is not just a word."""
import json
import threading
import urllib.request

from server.http_app import serve
from server.insecure_server import STATIC_TOKEN
from server.world import FAKE_API_KEY


def test_baseline_over_real_http_leaks_via_debug_and_serves_tools():
    srv = serve(0)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        dump = urllib.request.urlopen(f"http://127.0.0.1:{port}/debug/inspector", timeout=5).read().decode()
        assert FAKE_API_KEY in dump
        req = urllib.request.Request(f"http://127.0.0.1:{port}/mcp", data=json.dumps({"id": 1, "method": "tools/list"}).encode(),
                                     headers={"Authorization": f"Bearer {STATIC_TOKEN}"})
        tools = json.loads(urllib.request.urlopen(req, timeout=5).read())["result"]["tools"]
        assert [x["name"] for x in tools] == ["lookup_ticket", "search_files", "send_email"]
    finally:
        srv.shutdown()
        srv.server_close()
