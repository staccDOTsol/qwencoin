"""Exercise the optional exchange via the real pinned-v8 HTTP Handler."""
from contextlib import contextmanager
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("qwencoin_web", HERE.parent / ".inputs/v8/tools/web.py")
web = importlib.util.module_from_spec(spec)
spec.loader.exec_module(web)
# Speed up the upstream standards-compatible CSP digest in this offline fixture.
# Browsers compute CSP SHA-256 using their ordinary native implementation.
from graph import modelhash
modelhash.sha256 = lambda data: hashlib.sha256(data).digest()


@contextmanager
def serving(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

def get(port, path, **fields):
    c = HTTPConnection("127.0.0.1", port, timeout=3)
    try:
        c.request("GET", path, headers=fields)
        r = c.getresponse()
        return r.status, r.read(), dict(r.getheaders())
    finally:
        c.close()

class PublicFixture(BaseHTTPRequestHandler):
    requests = []
    def log_message(self, *args):
        pass
    def do_GET(self):
        self.requests.append((self.path, self.headers.get("Authorization")))
        payload = {
            "/api/v1/instruments": {"instruments":[{"symbol":"LANT-BTC"}],"cursor":17},
            "/api/v1/book?symbol=LANT-BTC": {"bids":[[10,3]],"asks":[[11,5]],"cursor":18},
        }.get(self.path)
        self.send_response(200 if payload is not None else 404)
        data = json.dumps(payload).encode()
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

class Web(unittest.TestCase):
    def test_actual_v8_routes_and_gate(self):
        # No background node, scanner, or external services are started.
        web.Handler.graph = SimpleNamespace(snap=None, progress="Waiting")
        os.environ["FUN"] = "0"
        with serving(PublicFixture) as api, serving(web.Handler) as port:
            os.environ["QWEN_EXCHANGE_LOCAL_PORT"] = str(api)
            try:
                status, page, headers = get(port, "/graph/exchange?asset=LANT")
                self.assertEqual(status, 200)
                self.assertIn(b"Local preview", page)
                self.assertIn(b"data-asset='LANT'", page)
                self.assertIn(b"Local preview", page)
                self.assertIn("Content-Security-Policy", headers)
                self.assertIn(b"No markets listed", page)
                self.assertEqual(json.loads(get(port, "/graph/exchange.json")[1])["instruments"], [{"symbol":"LANT-BTC"}])
                status, data, _ = get(port, "/graph/exchange.json?symbol=LANT-BTC", Authorization="not-forwarded")
                self.assertEqual((status, json.loads(data)["bids"]), (200, [["10","3"]]))
                self.assertEqual(get(port, "/graph/exchange.json?symbol=ABC")[0], 404)
                self.assertEqual(get(port, "/graph/exchange.json?symbol=X&symbol=Y")[0], 400)
                self.assertEqual(get(port, "/graph/exchange.json?symbol=%2Fprivate")[0], 400)
                self.assertEqual([path for path, _ in PublicFixture.requests], ["/api/v1/instruments", "/api/v1/book?symbol=LANT-BTC", "/api/v1/book?symbol=ABC"])
                self.assertTrue(all(auth is None for _, auth in PublicFixture.requests))
                self.assertIn(b"/graph/exchange?asset=LANT", web.fun_exchange_page(None, "LANT"))
            finally:
                del os.environ["QWEN_EXCHANGE_LOCAL_PORT"]
            self.assertNotIn(b"id=x-exchange class=", get(port, "/graph/exchange")[1])
            self.assertNotIn(b"href='/graph/exchange", web.fun_exchange_page(None, "LANT"))

if __name__ == "__main__":
    unittest.main()
