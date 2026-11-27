"""Reproducible local synthetic benchmark. Writes only a temporary regtest directory."""
import argparse,asyncio,json,math,os,platform,socket,statistics,subprocess,sys,tempfile,time
from pathlib import Path
from aiohttp import ClientSession
from clob import Engine
from .gateway import save_new_key, BASE, compact, signature_headers
ROOT=Path(__file__).resolve().parents[1]

def quant(values):
    if not values:return {}
    s=sorted(values)
    return {k:round(s[math.ceil(p*len(s))-1],3) for k,p in (("p50",.50),("p95",.95),("p99",.99))}
async def run(n,lanes):
    if not 10<=n<=160 or not 2<=lanes<=12: raise ValueError("n=10..160, lanes=2..12")
    with tempfile.TemporaryDirectory() as tmp:
        d=Path(tmp); db=d/"reg.db";auth=d/"nonces";names=["maker","sustained"]+["burst"+str(i) for i in range(lanes)]
        ks={a:save_new_key(d/a,a) for a in names}
        with Engine(db) as e:
            e.execute(dict(op="instrument",id="i",symbol="TEST/BTC",base="TEST",quote="BTC"))
            e.execute(dict(op="credit",id="m",account="maker",asset="TEST",amount=n*5))
            for a in names[1:]:e.execute(dict(op="credit",id="c"+a,account=a,asset="BTC",amount=n*200))
        with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        cmd=[sys.executable,"-m","api","serve","--port",str(port),"--db",str(db),"--auth-db",str(auth)]
        for a in names:cmd+=["--key",str(d/a)]
        def launch():return subprocess.Popen(cmd,cwd=ROOT,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        p=launch();base=f"http://127.0.0.1:{port}";zone=BASE+"command"; timestamps={};observed={}
        async with ClientSession(trust_env=False) as session:
            async def ready():
                for _ in range(500):
                    try:
                        async with session.get(base+BASE+"health") as r:
                            if r.status==200:return
                    except OSError:pass
                    await asyncio.sleep(.01)
                raise RuntimeError("serve failed")
            async def submit(a,oid,side,qty,price,post=False):
                obj=dict(op="place",id=oid,client_order_id=oid,symbol="TEST/BTC",side=side,qty=qty,price=price,tif="GTC" if post else "IOC",post_only=post)
                body=compact(obj);h=signature_headers(ks[a],"POST",zone,body);h["Content-Type"]="application/json"
                start=time.perf_counter()
                async with session.post(base+zone,data=body,headers=h) as r:
                    out=await r.json()
                    if r.status!=200:raise RuntimeError(out)
                stop=time.perf_counter()
                if not post:
                    trade=next(z for z in out["events"] if z["type"]=="trade")
                    timestamps[trade["trade_id"]]=start
                return 1000*(stop-start)
            try:
                await ready();ack=[]
                # Actual maker posts observations on n distinct (non-crossing) price levels.
                for i in range(n):ack.append(await submit("maker","rest"+str(i),"sell",1,200+i,True))
                await submit("maker","depth","sell",2*n,101,True)
                async with session.get(base+BASE+"instruments") as r:cur=(await r.json())["cursor"]
                async with session.ws_connect(base+BASE+f"ws/public?after={cur}&limit=500") as ws:
                    await ws.receive_json()
                    async def feed():
                        while len(observed)<2*n:
                            frame=await ws.receive_json();seen=time.perf_counter()
                            for ev in frame["events"]:
                                if ev["type"]=="trade":observed[ev["trade_id"]]=seen
                    watcher=asyncio.create_task(feed())
                    t=time.perf_counter();sustained=[]
                    for i in range(n):sustained.append(await submit("sustained","take"+str(i),"buy",1,101))
                    steady=n/(time.perf_counter()-t)
                    burst=[]
                    async def lane(l):
                        for i in range(l,n,lanes): burst.append(await submit("burst"+str(l),"b"+str(i),"buy",1,101))
                    t=time.perf_counter();await asyncio.gather(*(lane(l) for l in range(lanes)));b_rate=n/(time.perf_counter()-t)
                    await asyncio.wait_for(watcher,10)
                p.terminate();await asyncio.to_thread(p.wait,5)
                t=time.perf_counter();p=launch();await ready()
                async with session.get(base+BASE+"book?symbol=TEST%2FBTC") as r:
                    assert len((await r.json())["asks"])==n
                recovered=(time.perf_counter()-t)*1000
            finally:
                if p.poll() is None:p.terminate();await asyncio.to_thread(p.wait,5)
        cpu=platform.processor()
        try:cpu=next(l.split(":",1)[1].strip() for l in Path("/proc/cpuinfo").read_text().splitlines() if l.startswith("model name"))
        except (OSError,StopIteration):pass
        with Engine(db) as e:
            t=time.perf_counter();assert e.verify_replay() and e.audit()["ok"]; replay=1000*(time.perf_counter()-t)
        return {"mode":"loopback-synthetic","n_per_phase":n,"concurrent_burst_accounts":lanes,"instruments":1,
                "hardware":{"cpu_reported":cpu,"logical_cpu_visible":os.cpu_count(),"os":platform.system(),"arch":platform.machine(),"python":platform.python_version()},
                "resting_order_ack_ms":quant(ack),"steady_ioc_fill_reply_ms":quant(sustained),"burst_ioc_fill_reply_ms":quant(burst),
                "submit_to_public_ws_trade_ms":quant([(observed[k]-t)*1000 for k,t in timestamps.items()]),
                "steady_fills_per_s":round(steady,2),"burst_fills_per_s":round(b_rate,2),"process_start_through_book_ms":round(recovered,2),"full_replay_and_invariants_ms":round(replay,2),
                "settlement":"pending; burst and steady identical 1-lot takers non-netted; WAL FULL, single local engine, aiohttp keepalive, WS post-commit notification plus 100 ms external-writer fallback"}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--n",type=int,default=80);p.add_argument("--lanes",type=int,default=4);a=p.parse_args()
    print(json.dumps(asyncio.run(run(a.n,a.lanes)),indent=2))
