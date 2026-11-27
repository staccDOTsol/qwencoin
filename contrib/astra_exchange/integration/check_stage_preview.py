"""Exercise the deployable read-only process, with no seeded accounts or chain IO."""
import json
from http.client import HTTPConnection
from pathlib import Path
import socket
import subprocess
import sys
import time
import unittest

ROOT=Path(__file__).resolve().parents[1]

class StageTest(unittest.TestCase):
    def test_preview_is_read_only_and_empty(self):
        with socket.socket() as a, socket.socket() as b:
            for s in (a,b):s.bind(("127.0.0.1",0))
            preview,gateway=[s.getsockname()[1] for s in (a,b)]
        p=subprocess.Popen([sys.executable,"integration/stage_preview.py","--v8",".inputs/v8",
                            "--port",str(preview),"--gateway-port",str(gateway)],
                            cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
        def req(port,path,method="GET"):
            c=HTTPConnection("127.0.0.1",port,timeout=2)
            try:
                c.request(method,path)
                r=c.getresponse()
                return r.status,r.read()
            finally:c.close()
        try:
            for _ in range(80):
                try:
                    status,body=req(preview,"/graph/exchange")
                    if status==200:break
                except OSError:pass
                if p.poll() is not None:self.fail(p.stderr.read().decode())
                time.sleep(.05)
            else:self.fail("preview didn't start")
            self.assertIn(b"Local preview",body)
            for url in ("/graph/exchange.json","/graph/exchange.json?view=derivatives"):
                status,data=req(preview,url);self.assertEqual(status,200)
                self.assertEqual(json.loads(data),{"instruments":[]})
            for url in ("/","/graph/status.json","/fun/","/api/v1/account"):
                self.assertEqual(req(preview,url)[0],404)
            for port in (preview,gateway):
                self.assertEqual(req(port,"/graph/exchange","POST")[0],405)
                self.assertEqual(req(port,"/api/v1/command","POST")[0],405)
        finally:
            if p.poll() is None:p.terminate()
            try:p.wait(4)
            except subprocess.TimeoutExpired:p.kill();p.wait()
            p.stderr.close()

if __name__=="__main__":unittest.main()
