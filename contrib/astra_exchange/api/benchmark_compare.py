"""Compare the same loopback load against an immutable source revision, alternating pair order."""
import argparse
import hashlib
import io
import json
import statistics
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
METRICS={
    "steady_fills_per_s":("steady_fills_per_s",),
    "burst_fills_per_s":("burst_fills_per_s",),
    "steady_ioc_p99_ms":("steady_ioc_fill_reply_ms","p99"),
    "burst_ioc_p99_ms":("burst_ioc_fill_reply_ms","p99"),
    "slowest_listener_ws_p99_ms":("submit_to_public_ws_trade_ms","p99"),
    "restart_book_ms":("process_start_through_book_ms",),
    "replay_audit_ms":("full_replay_and_invariants_ms",),
}
def hash_file(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def metric(row,keys):
    for k in keys:row=row[k]
    return row
def run(rev,n,lanes,repeats,subscribers):
    revision=subprocess.check_output(["git","rev-parse",rev+"^{commit}"],cwd=ROOT,text=True).strip()
    archive=subprocess.check_output(["git","archive",revision,"api","clob"],cwd=ROOT)
    watched=("api/gateway.py","api/server.py","api/benchmark.py","clob/engine.py")
    verified={k:hash_file(ROOT/k) for k in watched}
    rows=[]
    with tempfile.TemporaryDirectory(prefix="astra-ab-loopback-") as d:
        base=Path(d)
        with tarfile.open(fileobj=io.BytesIO(archive)) as tar:tar.extractall(base,filter="data")
        (base/"api/benchmark.py").write_bytes((ROOT/"api/benchmark.py").read_bytes())
        # The storage/matching engine must be identical, so the observed gain cannot
        # be the result of a changed commit policy, validation, or pending ledger.
        if hash_file(base/"clob/engine.py")!=verified["clob/engine.py"]:
            raise RuntimeError("engine differs; benchmark comparison is not isolated")
        for trial in range(repeats):
            for idx,sockets in enumerate(subscribers):
                choices=[("baseline",base),("candidate",ROOT)]
                if (trial+idx)%2:choices.reverse()
                for name,path in choices:
                    cmd=[sys.executable,"-m","api.benchmark","--n",str(n),"--lanes",str(lanes),"--subscribers",str(sockets)]
                    r=json.loads(subprocess.check_output(cmd,cwd=path,text=True))
                    rows.append({"trial":trial+1,"variant":name,**r})
    if any(hash_file(ROOT/k)!=h for k,h in verified.items()):
        raise RuntimeError("source changed during benchmark; discard this run")
    if any(r["hardware"]!=rows[0]["hardware"] for r in rows):
        raise RuntimeError("hardware changed during trial; discard this run")
    medians={}
    for sockets in subscribers:
        group=medians[str(sockets)]={}
        samples={name:[r for r in rows if r["public_ws_subscribers"]==sockets and r["variant"]==name] for name in ("baseline","candidate")}
        for k,t in METRICS.items():
            vals={side:[metric(r,t) for r in suite] for side,suite in samples.items()}
            a,b=vals["baseline"],vals["candidate"]
            group[k]={"baseline_median":round(statistics.median(a),3),"candidate_median":round(statistics.median(b),3),
                "median_paired_percent_change":round(statistics.median([(y/x-1)*100 for x,y in zip(a,b)]),1)}
    return {"baseline_revision":revision,"candidate_source_sha256":verified,"mode":"paired loopback-only synthetic tests; no live or consensus timing",
            "n":n,"lanes":lanes,"trials_per_case":repeats,"medians":medians,"trials":rows}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--baseline",default="2cd6af4")
    p.add_argument("--n",type=int,default=80);p.add_argument("--lanes",type=int,default=4)
    p.add_argument("--trials",type=int,default=5);p.add_argument("--subscribers",type=int,nargs="+",default=[1,12])
    a=p.parse_args()
    if not 1<=a.trials<=15:p.error("--trials must be 1..15")
    print(json.dumps(run(a.baseline,a.n,a.lanes,a.trials,a.subscribers),indent=2))
