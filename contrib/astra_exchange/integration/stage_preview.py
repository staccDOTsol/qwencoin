"""Serve an empty, read-only Astra preview beside the existing node. No trading routes."""
import argparse
import hashlib
from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import signal
import sys
from threading import Thread
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from clob import Engine

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--v8",required=True,type=Path,help="path to isolated patched v8 checkout")
    p.add_argument("--port",required=True,type=int,help="public preview proxy's loopback port")
    p.add_argument("--gateway-port",required=True,type=int,help="private loopback port; do not route")
    args=p.parse_args()
    if not (1024<=args.port<65536 and 1024<=args.gateway_port<65536 and args.port!=args.gateway_port):
        p.error("use two distinct unprivileged ports")
    os.environ["QWEN_EXCHANGE_LOCAL_PORT"]=str(args.gateway_port)
    os.environ["FUN"]="0"  # no miner, wallet, FUN or Ord access in the preview process
    spec=importlib.util.spec_from_file_location("astra_v8_web",args.v8.resolve()/"tools/web.py")
    web=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(web)
    if not callable(getattr(web,"exchange_public",None)):
        p.error("apply the exact pinned v8 patch first")
    # Standard SHA-256 for this browser's CSP; never changes native node PoW hashing.
    from graph import modelhash
    modelhash.sha256=lambda x:hashlib.sha256(x).digest()

    class Preview(web.Handler):
        def route(self):
            u=urlsplit(self.path)
            if not u.scheme and not u.netloc and not u.fragment and u.path in ("/graph/exchange","/graph/exchange/","/graph/exchange.json"):
                return super().route()
            return self.send(404,"Preview route not found\n","text/plain; charset=utf-8",{"Cache-Control":"no-store"})
        def do_POST(self):
            return self.send(405,"Read-only preview\n","text/plain; charset=utf-8",{"Allow":"GET, HEAD","Cache-Control":"no-store"})

    # This is intentionally not the regular order-write API. It queries an empty
    # reference Engine with no keys, funding mechanism, fixture data or DB on disk.
    with Engine(":memory:") as engine:
        class Empty(web.Handler):
            def route(self):
                u=urlsplit(self.path)
                if not u.scheme and not u.netloc and not u.query and u.path=="/api/v1/instruments":
                    return self.data(engine.instruments())
                if not u.scheme and not u.netloc and not u.query and u.path=="/api/v1/derivatives/instruments":
                    return self.data({"instruments":[]})
                return self.send(404,'{"error":"No markets listed"}',"application/json")
            def do_POST(self):
                return self.send(405,'{"error":"Read only"}',"application/json",{"Allow":"GET, HEAD"})

        with ThreadingHTTPServer(("127.0.0.1",args.gateway_port),Empty) as gateway, ThreadingHTTPServer(("127.0.0.1",args.port),Preview) as preview:
            for srv in (preview,gateway):
                srv.daemon_threads=True
            threads=[Thread(target=srv.serve_forever,daemon=True) for srv in (gateway,preview)]
            for t in threads:t.start()
            from threading import Event
            stop=Event()
            for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,lambda *a:stop.set())
            print(json.dumps({"mode":"read-only-empty-preview","port":args.port,"bind":"127.0.0.1",
                              "trading":False,"production_consensus":False}),flush=True)
            stop.wait()
            for srv in (preview,gateway):srv.shutdown()

if __name__=="__main__":main()
