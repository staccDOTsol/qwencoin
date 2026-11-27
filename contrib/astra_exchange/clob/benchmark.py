"""Reproducible synthetic microbenchmark of the local synchronous engine, not a venue/network benchmark."""
import argparse
import concurrent.futures
import json
import math
import os
import platform
import sqlite3
import statistics
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from . import Engine

def pct(arr):
    ar=sorted(arr)
    return {f"p{p}_ms":round(ar[math.ceil(len(ar)*p/100)-1]/1e6,4) for p in (50,95,99)}

def run(cycles=500,workers=4):
    def one(scenario,nwriters):
        with tempfile.TemporaryDirectory(dir=".") as d:
            path=Path(d)/"book.sqlite"
            cpu=next((s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text().splitlines() if s.startswith("model name")),platform.machine()) if Path("/proc/cpuinfo").exists() else platform.machine()
            try: fs=subprocess.check_output(["stat","-f","-c","%T",d],text=True).strip()
            except (OSError,subprocess.CalledProcessError): fs="unknown"
            with Engine(path) as e:
                for k in range(nwriters):
                    s=f"R{k}/BTC"
                    for c in (
                        dict(op="instrument",id=f"i{k}",symbol=s,base=f"R{k}",quote="BTC"),
                        dict(op="credit",id=f"c{k}",account=f"M{k}",asset=f"R{k}",amount=cycles*10),
                        dict(op="credit",id=f"b{k}",account=f"B{k}",asset="BTC",amount=cycles*10000)):
                        e.execute(c)
            barrier=threading.Barrier(nwriters); t0=time.perf_counter_ns()
            def worker(k):
                ack=[];fill=[]; feed=[]
                with Engine(path) as con:
                    barrier.wait(); c=con.head()
                    for j in range(cycles):
                        for side,a in (("sell",f"M{k}"),("buy",f"B{k}")):
                            cmd=dict(op="place",id=f"{side}{j}",account=a,symbol=f"R{k}/BTC",client_order_id=str(j),side=side,qty=1,price=100)
                            t=time.perf_counter_ns(); r=con.execute(cmd); a1=time.perf_counter_ns(); ack.append(a1-t)
                            if side=="buy":
                                assert any(ev["type"]=="fill" for ev in r["events"]);fill.append(a1-t)
                                # Measures public feed visibility through a local read, not push/network latency.
                                target=next(ev["cursor"] for ev in r["events"] if ev["type"]=="trade")
                                chunk=con.events(after=target-1,limit=1)
                                assert chunk[0]["cursor"]==target;feed.append(time.perf_counter_ns()-a1)
                    return ack,fill,feed
            with concurrent.futures.ThreadPoolExecutor(nwriters) as pool: res=list(pool.map(worker,range(nwriters)))
            dur=time.perf_counter_ns()-t0
            t=time.perf_counter_ns(); e=Engine(path); snap=e.book("R0/BTC"); restart=time.perf_counter_ns()-t
            t=time.perf_counter_ns(); good=e.verify_replay();replay=time.perf_counter_ns()-t
            assert good and e.audit()["ok"] and snap["asks"]==[];digest=e.state_hash();e.close()
            ack,fill,feed=[sum((w[i] for w in res),[]) for i in range(3)]
            return {"mode":scenario,"markets":nwriters,"commands":len(ack),"fills":len(fill),"seconds":round(dur/1e9,4),
                    "commands_per_sec":round(len(ack)/(dur/1e9),1),"ack":pct(ack),"fill_ack":pct(fill),"public_feed_read_after_ack":pct(feed),
                    "reopen_first_snapshot_ms":round(restart/1e6,3),"full_independent_replay_ms":round(replay/1e6,3),"state_hash":digest,
                    "python":platform.python_version(),"sqlite":sqlite3.sqlite_version,"platform":platform.platform(),"cpu":cpu,
                    "logical_cpus":os.cpu_count(),"affinity_cpus":len(os.sched_getaffinity(0)) if hasattr(os,"sched_getaffinity") else None,
                    "filesystem":fs,"durability":"SQLite WAL synchronous=FULL at OS interface; storage power-loss guarantee untested",
                    "limitations":"In-process command+FULL commit latency; receipts include fill, not network delivery; one resting order/market; no HTTP, WS, node, or funded settlement."}
    return [one("serial maker–taker",1),one("contending writers (one market each)",workers)]

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--cycles",type=int,default=500);p.add_argument("--workers",type=int,default=4)
    a=p.parse_args();print(json.dumps(run(a.cycles,a.workers),indent=2,ensure_ascii=False))
