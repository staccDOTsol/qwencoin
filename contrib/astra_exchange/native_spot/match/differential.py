"""Compile exact native replay and compare matched ledger/fills to the independently implemented existing engine."""
import argparse
import hashlib
import json
import random
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from consensus_spot import Config, Validator, public_key, sign_order, wire

HERE=Path(__file__).resolve().parent
BASE="3db09a1b5821b049af295091055c39e0f80846c7"
ACCOUNT=("maker","taker")
STATE_MAP={"open":0,"canceled":1,"filled":2}

def cfg_at(genesis,anchor,prior_height):
    keys={n:Key.from_private_bytes(bytes([v])*32) for v,n in enumerate(ACCOUNT,1)}
    c=Config(network="regtest:native-match-fixture",native_genesis=genesis,anchor=anchor,activation_height=prior_height,
      keyring={n:public_key(k) for n,k in keys.items()},instruments=[{"base":"G","quote":"BTC","symbol":"G/BTC"}],
      balances=[{"account":n,"asset":a,"amount":v} for n in ACCOUNT for a,v in {"G":9,"BTC":999}.items()])
    return c,keys

def state_root(v):
    e=v._engine  # diagnostic-only harness; derive fields from the prior independent SQLite engine
    d=v.config.domain
    orders=[dict(r) for r in e.q("SELECT * FROM orders ORDER BY priority")]
    order_index={(o["account"],o["oid"]):i for i,o in enumerate(orders)}
    private=[]
    for i,a in enumerate(ACCOUNT):
        b=e.account(a)["balances"]
        source=[v._nonces.get(a,0),b.get("G",{}).get("available",0),b.get("BTC",{}).get("available",0),
                b.get("G",{}).get("reserved",0),b.get("BTC",{}).get("reserved",0),
                b.get("G",{}).get("pending",0),b.get("BTC",{}).get("pending",0)]
        d+="\na:"+":".join(map(str,[i,*source]))
        private+=[e for e in v.events(account=a)["events"] if e["type"]=="fill"]
    for o in orders:
        d+="\no:"+":".join(map(str,[ACCOUNT.index(o["account"]),int(o["side"]=="buy"),len(o["oid"]),
                    o["oid"],o["price"],o["remaining"],o["filled"],STATE_MAP[o["status"]]]))
    for p in v.events()["events"]:
        if p["type"]!="trade":continue
        fragments=[e for e in private if e["trade_id"]==p["trade_id"]]
        assert len(fragments)==2
        m=next(e for e in fragments if e["side"]!=p["taker_side"]);t=next(e for e in fragments if e["side"]==p["taker_side"])
        order=lambda e:order_index[e["stream"],e["client_order_id"]]
        d+="\nf:"+":".join(map(str,[order(m),order(t),p["price"],p["qty"]]))
    return hashlib.sha256(b"QWEN/SPOT/NATIVE-FIXTURE/STATE/V1\0"+d.encode()).hexdigest()

def sign(c,keys,hist):
    nonce={a:0 for a in ACCOUNT}
    result=[]
    for b in hist:
        batch=[]
        for a,k in b:
            nonce[a]+=1
            batch.append(sign_order(c,keys[a],a,nonce[a],c.activation_height+8,{"symbol":"G/BTC",**k}))
        result.append(batch)
    return result

def place(oid,side,price,qty,tif="GTC",post=False):
    return {"op":"place","client_order_id":oid,"side":side,"price":price,"qty":qty,"tif":tif,"post_only":post}
def cancel(oid):return {"op":"cancel","client_order_id":oid}
def gen_cases(c,keys):
    histories={
      "price_time_partial_cancel":{
        "blocks":[[("maker",place("high","sell",102,2)),("maker",place("first","sell",100,3)),("maker",place("second","sell",100,3))],
                 [("taker",place("ioc","buy",105,5,"IOC"))],[("maker",cancel("second"))]],
        },
      "ioc_fok_post_and_failed_balance":{
        "blocks":[[("maker",place("best","sell",100,4))],
                  [("taker",place("f","buy",100,7,"FOK")),("taker",place("p","buy",100,1,post=True)),
                   ("taker",place("big","buy",900,2)),("taker",place("q","buy",100,4,"FOK"))]]
        },
      "self_trade_stops_and_duplicates":{
        "blocks":[[("maker",place("old","sell",100,2)),("taker",place("own","sell",101,2))],
                  [("taker",place("bid","buy",102,4)),("taker",place("bid","buy",102,4)),("taker",place("bid","buy",105,1)),
                   ("taker",cancel("own")),("maker",cancel("missing"))]]
        },
      "replacement_history_buy_runs_first":{
        "blocks":[[("taker",place("ioc","buy",105,5,"IOC")),("maker",place("high","sell",102,2)),
                   ("maker",place("first","sell",100,3)),("maker",place("second","sell",100,3))]]
        }
    }
    rng=random.Random(193)
    for j in range(12):
        nb=[]
        for b in range(4):
            cmds=[]
            for i in range(rng.randrange(4,9)):
                a=rng.choice(ACCOUNT);p=rng.randrange(88,115);q=rng.randrange(1,5);side=rng.choice(["buy","sell"])
                if rng.randrange(8)==0:oi=cancel(f"h{b-1}.{rng.randrange(4)}")
                else:
                    tif=rng.choice(["GTC","GTC","IOC","FOK"])
                    oi=place(f"h{b}.{i}",side,p,q,tif,post=(tif=="GTC" and rng.randrange(3)==0))
                cmds.append((a,oi))
            nb.append(cmds)
        histories[f"seeded_cross_engine_{j:02d}"]={"blocks":nb}
    return {k:sign(c,keys,s["blocks"]) for k,s in histories.items()}

def run(source):
    source=Path(source).resolve(); src=source/"src"
    assert subprocess.check_output(["git","-C",str(source),"rev-parse","HEAD"],text=True).strip()==BASE
    if not (src/"consensus/astra_spot.h").is_file():raise ValueError("apply pinned native transcript patch before running")
    c,k=cfg_at("11"*32,"22"*32,109)
    cases=gen_cases(c,k)
    with tempfile.TemporaryDirectory(prefix="native-match-") as d:
        folder=Path(d); exe=folder/"replay"
        (folder/"bitcoin-build-config.h").write_text("#define DISABLE_OPTIMIZED_SHA256 1\n")
        qsha=src/"crypto/qsha.cpp"
        subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-I"+d,"-I"+str(src),
           str(HERE/"check.cpp"),str(src/"crypto/sha256.cpp"),*([str(qsha)] if qsha.is_file() else []),"-lcrypto","-o",str(exe)],check=True)
        def cpp(blocks):
            script="R\n"+"".join("B\n"+"".join("O "+wire(x).decode()+"\n" for x in b)+"R\n" for b in blocks)
            return subprocess.run([str(exe),c.descriptor["native_genesis"],c.descriptor["anchor"],str(c.activation_height)],
                                  input=script,text=True,capture_output=True)
        positive={}
        for tag,hist in cases.items():
            with Validator(c) as v:
                out=[c.domain,state_root(v)]
                for block in hist:
                    v.connect(v.propose(block))
                    out.append(state_root(v))
            p=cpp(hist)
            assert p.returncode==0 and p.stdout.splitlines()==out,(tag,p.returncode,p.stdout,out,p.stderr)
            positive[tag]={"blocks":len(hist),"intents":sum(map(len,hist)),"final_state":out[-1]}
        good=cases["price_time_partial_cancel"][0][0]
        malformed={
          "wrong_signature":[[{**good,"sig":"00"*64}]],
          "tampered_payload":[[{**good,"command":{**good["command"],"qty":3}}]],
          "wrong_domain":[[sign_order(type("Fake",(),{"domain":"aa"*32})(),k["maker"],"maker",1,116,good["command"])]],
          "same_history_nonce_replay":[[good],[good]],
          "unsupported_operation":[[sign_order(c,k["maker"],"maker",1,116,{"op":"amend","symbol":"G/BTC","client_order_id":"a","qty":1})]],
          "wrong_signer":[[sign_order(c,k["taker"],"maker",1,116,good["command"])]],
          "expired_signature":[[sign_order(c,k["maker"],"maker",1,109,good["command"])]],
          "nonce_gap":[[sign_order(c,k["maker"],"maker",2,116,good["command"])]],
          "allowlist_unknown_account":[[sign_order(c,k["maker"],"other",1,116,good["command"])]],
          "inactive_fixture_height":[[]]*9,
          "per_block_limit":sign(c,k,[[("maker",place(f"extra{n}","sell",99,1)) for n in range(17)]]),
        }
        for tag,hist in malformed.items():
            p=cpp(hist)
            assert p.returncode==1,(tag,p.returncode,p.stdout,p.stderr)
    return {"level":"compiled independent native C++ Ed25519/nonce/price-time replay, not node enforcement or settlement",
            "native_base":BASE,"openssl":subprocess.check_output(["openssl","version"],text=True).strip(),
            "sha_backend":"qwencoin executor" if qsha.is_file() else "inquisition vendored SHA256",
            "replay_source_sha256":hashlib.sha256((HERE/"replay.h").read_bytes()).hexdigest(),
            "approved":positive,"invalid_cases":sorted(malformed)}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--source",required=True);a=p.parse_args()
    print(json.dumps(run(a.source),sort_keys=True,indent=2))
