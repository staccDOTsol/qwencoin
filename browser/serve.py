"""Serve two loopback browser peers. Only SDP crosses the rendezvous."""
import argparse
import contextlib
import hashlib
import json
import mimetypes
import os
import re
import secrets
import signal
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from regtest import Node, DEFAULT_ARCHIVE
from replay import QwencoinNode

ROOT = Path(__file__).resolve().parent
ASSETS = {"preview/qwen-kernels.wasm","preview/qwen-kernels.js","preview/regtest-blocks.js",
          "preview/regtest-headers.js","preview/regtest-utxo.js","index.html", "app.js", "blocks.js", "capsule.js", "style.css",
          "pow/verify.js", "pow/qwork.wasm", "pow/vectors.json"}
TABLE_SHA = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
LAYER = 22020096
MAX_HEIGHT = 32


class Rendezvous:
    def __init__(self):
        self.lock = threading.Lock()
        self.session = None
        self.desc = {}

    def join(self):
        with self.lock:
            self.session = secrets.token_hex(12)
            self.desc.clear()
            return {"session": self.session}

    def poll(self, role):
        with self.lock:
            return {"session": self.session, "remote": self.desc.get(
                "source" if role == "peer" else "peer")}

    def post(self, role, body):
        kind = "offer" if role == "source" else "answer"
        sdp = body.get("sdp")
        if not isinstance(sdp, str) or not sdp.startswith("v=0\r\n") or len(sdp) > 16384:
            raise ValueError("Expected WebRTC description")
        with self.lock:
            if not self.session or self.session != body.get("session"):
                raise ValueError("Pairing changed")
            self.desc[role] = {"type": kind, "sdp": sdp}
            return {"ok": True}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, obj, status=200, mime="application/json"):
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self, post=False):
        if "http://" + self.headers.get("Host", "") != self.server.url:
            return False
        if post and self.headers.get("Origin") != self.server.url:
            return False
        return self.headers.get("Sec-Fetch-Site") in (None, "none", "same-origin") or (
            not post and self.path == "/" and self.headers.get("Sec-Fetch-Mode") == "navigate")

    def do_GET(self):
        s = self.server
        if not self.allowed():
            return self.reply({}, 403)
        name = self.path[1:]
        if name == "":
            name = "index.html"
        if name in ASSETS:
            mime = "application/wasm" if name.endswith(".wasm") else mimetypes.guess_type(name)[0]
            return self.reply((ROOT / name).read_bytes(), mime=mime)
        if name == "status":
            with s.guard:
                tip = s.node.tip()
            return self.reply(dict(role=s.role, tip=tip, peer=s.peer, limit=MAX_HEIGHT,
                                   table=bool(s.table), restore=s.restore, engine=s.engine, **s.pair.poll(s.role)))
        if name == "native" and s.role == "source" and s.table:
            with s.pow_lock:
                if s.proof is None:
                    try:
                        from pow.native import verify
                        s.proof = verify(s.table)
                    except Exception:
                        return self.reply({"error": "Native QWork failed. Check table and C compiler."}, 422)
                return self.reply(s.proof)
        match = re.fullmatch(r"table/([0-9]{1,2})", name)
        if match and s.role == "source" and s.table and int(match[1]) < 24:
            with s.table.open("rb") as f:
                f.seek(24 + int(match[1]) * LAYER)
                return self.reply(f.read(LAYER), mime="application/octet-stream")
        match = re.fullmatch(r"block/([1-9][0-9]?)", name)
        if match:
            with s.guard:
                n = int(match[1])
                if n <= s.node.tip()["height"]:
                    return self.reply({"block": s.node.block(n)})
        return self.reply({"error": "Unavailable"}, 404)

    def do_POST(self):
        s = self.server
        if not self.allowed(True) or self.headers.get("Content-Type") != "application/json":
            return self.reply({}, 403)
        try:
            length = int(self.headers.get("Content-Length", 0))
            if not 0 < length <= 65536:
                raise ValueError("Invalid request length")
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise ValueError("Expected object")
            if (self.path, s.role) in (("/join", "peer"), ("/renew", "source")):
                return self.reply(s.pair.join())
            if self.path == "/signal":
                return self.reply(s.pair.post(s.role, body))
            with s.guard:
                if s.node.tip()["height"] >= MAX_HEIGHT:
                    raise ValueError("Regtest session limit reached")
                if self.path == "/advance" and s.role == "source":
                    return self.reply(s.node.advance())
                if self.path == "/accept" and s.role == "peer":
                    block = body.get("block")
                    if not isinstance(block, str) or not re.fullmatch("[0-9a-f]{162,64000}", block):
                        raise ValueError("Malformed block")
                    return self.reply(s.node.accept(block))
            return self.reply({}, 404)
        except (UnicodeError, json.JSONDecodeError):
            return self.reply({"error": "Invalid JSON"}, 400)
        except ValueError as exc:
            return self.reply({"error": str(exc)[:160]}, 422)
        except Exception:
            return self.reply({"error": "Regtest operation failed"}, 500)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, default=DEFAULT_ARCHIVE)
    parser.add_argument("--table", type=Path, default=os.getenv("QWORK_TABLE") or None)
    parser.add_argument("--restore", action="store_true", help="Start only a fresh PNG receiver")
    parser.add_argument("--node", type=Path, default=os.getenv("QWENCOIN_NODE") or None,
                        help="Use the pinned qwencoind node-14 archive as receiver")
    opts = parser.parse_args()
    if opts.restore:
        opts.table = None
    if opts.table:
        with opts.table.open("rb") as f:
            if hashlib.file_digest(f, "sha256").hexdigest() != TABLE_SHA:
                sys.exit("QWork table digest mismatch")
    with contextlib.ExitStack() as stack:
        pair = Rendezvous()
        servers = []
        for role in (("peer",) if opts.restore else ("source", "peer")):
            qwen = role == "peer" and opts.node
            node = stack.enter_context(QwencoinNode(opts.node) if qwen else Node(opts.archive))
            srv = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Handler))
            srv.url = "http://127.0.0.1:%d" % srv.server_port
            srv.node, srv.role, srv.pair = node, role, pair
            srv.restore, srv.peer = opts.restore, None
            srv.engine = "qwencoind" if qwen else "hashfund"
            srv.table = opts.table if role == "source" else None
            srv.guard, srv.pow_lock, srv.proof = threading.Lock(), threading.Lock(), None
            servers.append(srv)
        if not opts.restore:
            source, peer = servers
            source.peer = peer.url
            for _ in range(2):
                source.node.advance()
        stop = threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        for s in servers:
            threading.Thread(target=s.serve_forever, daemon=True).start()
            stack.callback(s.shutdown)
        print(servers[0].url, flush=True)
        stop.wait()


if __name__ == "__main__":
    main()
