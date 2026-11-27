"""An actual CLI process, bidirectional traffic, WebSocket cursors and server-enforced cancellation."""
import asyncio,json,os,socket,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from urllib.request import Request,urlopen
from urllib.error import HTTPError
from aiohttp import ClientSession
from .client import request
from .gateway import signature_headers,BASE,load_keys,compact
ROOT=Path(__file__).resolve().parents[1]

class TransportTest(unittest.IsolatedAsyncioTestCase):
    async def test_normal_entrypoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp); db=str(d/"exchange.sqlite"); nonces=str(d/"auth.sqlite")
            def cli(*args):
                return subprocess.run([sys.executable,"-m","api",*args],cwd=ROOT,capture_output=True,text=True,check=True)
            for a in ("test-maker","test-taker"):cli("keygen",str(d/a),a)
            cli("init-regtest","--db",db);cli("init-regtest","--db",db)
            mk=next(iter(load_keys([d/"test-maker"]).values()));tk=next(iter(load_keys([d/"test-taker"]).values()))
            with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
            def launch():
                return subprocess.Popen([sys.executable,"-m","api","serve","--port",str(port),"--db",db,"--auth-db",nonces,"--key",str(d/"test-maker"),"--key",str(d/"test-taker")],cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            proc=launch()
            async def ready():
                for i in range(100):
                    try:
                        async with http.get(base+"health") as resp:
                            if resp.status==200:return
                    except OSError:pass
                    await asyncio.sleep(.04)
                self.fail("server unavailable")
            async def cmd(k,**c):return await asyncio.to_thread(request,port,"POST","command",k,c)
            async def msgs(ws,typ,reason=None):
                found=[]
                async with asyncio.timeout(5):
                    while True:
                        p=await ws.receive_json()
                        found+=p["events"]
                        if any(x["type"]==typ and (not reason or x.get("reason")==reason) for x in found):
                            return p,found
            try:
                base="http://127.0.0.1:%d%s"%(port,BASE)
                async with ClientSession() as http:
                    await ready()
                    async with http.get(base+"health",headers={"Origin":"https://example.invalid"}) as r:self.assertEqual(r.status,403)
                    async with http.get(base+"health",headers={"Host":"attacker.invalid"}) as r:self.assertEqual(r.status,403)
                    acc=await asyncio.to_thread(request,port,"GET","account",mk)
                    public=await asyncio.to_thread(request,port,"GET","instruments")
                    self.assertEqual(public["instruments"][0]["symbol"],"TEST/BTC")
                    route="ws/private?after=%d"%acc["cursor"]; ps="ws/public?after=%d"%public["cursor"]
                    async with http.ws_connect(base+route,headers=signature_headers(mk,"GET",BASE+route)) as private, http.ws_connect(base+ps) as pub:
                        self.assertEqual((await private.receive_json())["events"],[])
                        self.assertEqual((await pub.receive_json())["events"],[])
                        await asyncio.to_thread(cli,"maker","--port",str(port),"--key",str(d/"test-maker"),"--symbol","TEST/BTC","--bid","98","--ask","101","--qty","10","--ttl-ms","3000")
                        take={"op":"place","id":"take","symbol":"TEST/BTC","side":"buy","price":102,"qty":3,"client_order_id":"t1","tif":"IOC"}
                        ans=await cmd(tk,**take);self.assertEqual(ans["order"]["filled"],3)
                        self.assertEqual(await cmd(tk,**take),ans)
                        pp,events=await msgs(pub,"trade");priv,personal=await msgs(private,"fill")
                        trade=next(e for e in events if e["type"]=="trade")
                        self.assertEqual((trade["price"],trade["qty"]),(101,3))
                        self.assertNotIn("test-maker",json.dumps(events));self.assertNotIn("test-taker",json.dumps(personal))
                        book=await asyncio.to_thread(request,port,"GET","book?symbol=TEST%2FBTC")
                        self.assertEqual(book["asks"],[[101,7]])
                        account=await asyncio.to_thread(request,port,"GET","account",mk)
                        self.assertEqual(account["balances"]["BTC"]["pending"],303)
                    # Simulate a maker disconnect; no renewals. Reconnect from previous cursor and recover exactly.
                    async with http.ws_connect(base+"ws/public?after=%s"%pp["next_cursor"]) as again:
                        got=await again.receive_json()
                        self.assertEqual(got["from_cursor"],pp["next_cursor"])
                    for _ in range(60):
                        book=await asyncio.to_thread(request,port,"GET","book?symbol=TEST%2FBTC")
                        if not(book["bids"] or book["asks"]):break
                        await asyncio.sleep(.1)
                    self.assertEqual((book["bids"],book["asks"]),([],[]))
                    old=await asyncio.to_thread(request,port,"GET","private/events?after=%s"%priv["next_cursor"],mk)
                    self.assertTrue(any(e["type"]=="deadman_expired" for e in old["events"]))
                    proc.terminate(); await asyncio.to_thread(proc.wait,3);proc.stderr.close();proc=launch();await ready()
                    self.assertEqual(await cmd(tk,**take),ans)
                    info=await asyncio.to_thread(request,port,"GET","account",tk)
                    self.assertEqual(info["balances"]["TEST"]["pending"],3)
            finally:
                if proc.poll() is None:proc.terminate();await asyncio.to_thread(proc.wait,4)
                proc.stderr.close()
if __name__=="__main__":unittest.main()
