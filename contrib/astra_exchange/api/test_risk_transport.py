import asyncio,json,os,socket,subprocess,sys,tempfile,time,unittest
from pathlib import Path
from aiohttp import ClientSession
from .gateway import BASE,load_keys,signature_headers,compact
from .client import request
ROOT=Path(__file__).resolve().parents[1]
class RiskTransportTest(unittest.IsolatedAsyncioTestCase):
    async def test_isolated_book_over_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            d=Path(tmp);cfg=str(d/"gold.json")
            def cli(*args):return subprocess.run([sys.executable,"-m","api",*args],cwd=ROOT,check=True,capture_output=True)
            await asyncio.to_thread(cli,"init-risk-regtest","--config",cfg)
            for a in ("test-maker","test-taker"):await asyncio.to_thread(cli,"keygen",str(d/a),a)
            ks=load_keys([d/"test-maker",d/"test-taker"]);mk,tk=ks.values()
            with socket.socket() as s:s.bind(("127.0.0.1",0));p=s.getsockname()[1]
            args=[sys.executable,"-m","api","serve","--db",str(d/"other.db"),"--auth-db",str(d/"auth"),"--risk-config",cfg,"--port",str(p),"--key",str(d/"test-maker"),"--key",str(d/"test-taker")]
            def start():return subprocess.Popen(args,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.PIPE)
            proc=start();suffix="?symbol=TEST-PERP";url=f"http://127.0.0.1:{p}";cmd=BASE+"derivatives/command"+suffix
            try:
                async with ClientSession() as http:
                    async def wait():
                        for _ in range(100):
                            try:
                                async with http.get(url+BASE+"health") as r:
                                    if r.status==200:return
                            except OSError:pass
                            if proc.poll() is not None:self.fail(proc.stderr.read().decode())
                            await asyncio.sleep(.04)
                        self.fail("server unavailable")
                    await wait()
                    async def send(w,c):
                        b=compact(c);h=signature_headers(w,"POST",cmd,b);h["Content-Type"]="application/json"
                        async with http.post(url+cmd,headers=h,data=b) as r:return r.status,await r.json()
                    instruments=await asyncio.to_thread(request,p,"GET","derivatives/instruments")
                    self.assertEqual(instruments["instruments"][0]["index"],10000)
                    self.assertNotIn("accounts",instruments["instruments"][0]);self.assertNotIn("test-maker",json.dumps(instruments))
                    spot=await asyncio.to_thread(request,p,"GET","account",mk)
                    self.assertEqual(spot["balances"],{})
                    m=dict(op="place",id="first",order="one",side="sell",qty=5,price=10010,post_only=True)
                    t=dict(op="place",id="first",order="one",side="buy",qty=2,price=10010,tif="IOC")
                    self.assertEqual((await send(mk,m))[0],200)
                    self.assertEqual((await send(tk,{"op":"fill","id":"fraud"}))[0],403)
                    self.assertEqual((await send(tk,dict(t,account="test-maker")))[0],403)
                    self.assertEqual((await send(tk,dict(t,ts=1)))[0],400)
                    priv=await asyncio.to_thread(request,p,"GET","derivatives/account"+suffix,mk)
                    route=BASE+"ws/derivatives/private"+suffix+f"&after={priv['cursor']}"
                    async with http.ws_connect(url+route,headers=signature_headers(mk,"GET",route)) as ws:
                        self.assertEqual((await ws.receive_json())["events"],[])
                        st,r=await send(tk,t);self.assertEqual(st,200,r);self.assertEqual(r["fills"],[{"price":10010,"qty":2}])
                        self.assertNotIn("test-maker",json.dumps(r))
                        page=await asyncio.wait_for(ws.receive_json(),3)
                        self.assertNotIn("test-taker",json.dumps(page));self.assertIn("fill",[e["type"] for e in page["events"]])
                    book=await asyncio.to_thread(request,p,"GET","derivatives/book"+suffix)
                    self.assertEqual(book["asks"],[[10010,3]])
                    stock=await asyncio.to_thread(request,p,"GET","derivatives/account"+suffix,mk)
                    self.assertEqual(stock["position"]["position"],-2);self.assertIn("one",stock["orders"])
                    evt=await asyncio.to_thread(request,p,"GET","derivatives/events"+suffix)
                    self.assertNotIn("test-maker",json.dumps(evt));self.assertNotIn("test-taker",json.dumps(evt))
                    watch=dict(op="deadman",id="lease",deadline_ms=time.time_ns()//1_000_000+300)
                    self.assertEqual((await send(mk,watch))[0],200)
                    await asyncio.sleep(.6)
                    self.assertEqual((await send(mk,watch))[0],200) # idempotent, not rearmed
                    late=await asyncio.to_thread(request,p,"GET","derivatives/account"+suffix,mk)
                    self.assertEqual(late["deadline_ms"],0);self.assertFalse(late["orders"])
                    own=await asyncio.to_thread(request,p,"GET","derivatives/private/events"+suffix,mk)
                    self.assertIn("deadman_expired",[e["type"] for e in own["events"]])
                    # Same request and own order ID can appear in two accounts. Retries are stable even across wall-time and restart.
                    proc.terminate();await asyncio.to_thread(proc.wait,5);proc.stderr.close();proc=start();await wait()
                    self.assertEqual((await send(tk,t))[1],r)
                    rej=BASE+"ws/private/rejects"
                    async with http.ws_connect(url+rej,headers=signature_headers(tk,"GET",rej)) as errors:
                        self.assertEqual((await errors.receive_json())["events"],[])
                        bad=dict(t,qty=4);self.assertEqual((await send(tk,bad))[0],422)
                        row=(await asyncio.wait_for(errors.receive_json(),3))["events"][0]
                        self.assertEqual((row["venue"],row["request_id"],row["code"]),("derivatives","first","derivative_rejected"))
                    recovered=await asyncio.to_thread(request,p,"GET","derivatives/account"+suffix,tk)
                    self.assertEqual(recovered["position"]["position"],2)
            finally:
                if proc.poll() is None:proc.terminate();await asyncio.to_thread(proc.wait,5)
                proc.stderr.close()
if __name__=="__main__":unittest.main()
