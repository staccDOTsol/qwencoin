"""Offline normal HTTP entry points: real v8 Handler and real Astra gateway."""
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from check_web import get, serving, web

ROOT = Path(__file__).resolve().parent.parent

@contextmanager
def gateway():
    with tempfile.TemporaryDirectory(prefix="astra-loopback-") as tmp:
        db, auth, key = [str(Path(tmp)/x) for x in ("book.sqlite","auth.sqlite","key.json")]
        def cli(*args):
            return subprocess.run([sys.executable,"-m","api",*args],capture_output=True,check=True,cwd=ROOT)
        with socket.socket() as s:
            s.bind(("127.0.0.1",0))
            port=s.getsockname()[1]
        cli("init-regtest","--db",db)
        cli("keygen",key,"test-maker")
        risk = str(Path(tmp)/"risk.json")
        cli("init-risk-regtest","--config",risk)
        p=subprocess.Popen([sys.executable,"-m","api","serve","--port",str(port),"--db",db,
                            "--auth-db",auth,"--key",key,"--risk-config",risk],cwd=ROOT,
                           stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            for _ in range(150):
                try:
                    if get(port,"/api/v1/health")[0] == 200:break
                except OSError:pass
                if p.poll() is not None:raise RuntimeError("Gateway exited")
                time.sleep(.025)
            else:raise RuntimeError("Gateway failed to start")
            cli("maker","--port",str(port),"--key",key,"--symbol","TEST/BTC","--bid","10",
                "--ask","11","--qty","3","--ttl-ms","30000")
            yield port
        finally:
            if p.poll() is None:
                p.terminate()
                try:p.wait(5)
                except subprocess.TimeoutExpired:p.kill();p.wait()

class Test(unittest.TestCase):
    def test_cli_gateway_to_existing_v8(self):
        web.Handler.graph=SimpleNamespace(snap=None, progress="Waiting")
        os.environ["FUN"]="0"
        with gateway() as api, serving(web.Handler) as v8:
            os.environ["QWEN_EXCHANGE_LOCAL_PORT"]=str(api)
            try:
                self.assertEqual(get(v8,"/graph/exchange?asset=TEST")[0],200)
                status, markets, _=get(v8,"/graph/exchange.json")
                self.assertEqual(status,200)
                self.assertEqual(json.loads(markets)["instruments"][0]["symbol"],"TEST/BTC")
                status, book, _=get(v8,"/graph/exchange.json?symbol=TEST%2FBTC")
                self.assertEqual(status,200)
                self.assertEqual(json.loads(book)["asks"],[["11","3"]])
                self.assertEqual(json.loads(book)["bids"],[["10","3"]])
                status, contracts, _=get(v8,"/graph/exchange.json?view=derivatives")
                self.assertEqual(status,200)
                self.assertEqual(json.loads(contracts)["instruments"][0]["index"],"10000")
                status, book, _=get(v8,"/graph/exchange.json?view=derivatives&symbol=TEST-PERP")
                self.assertEqual(status,200)
                self.assertEqual(json.loads(book)["asks"],[])
            finally:
                del os.environ["QWEN_EXCHANGE_LOCAL_PORT"]

if __name__ == "__main__":
    unittest.main()
