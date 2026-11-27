"""Compile and test the exact C++ native rule against actual Python signed carrier vectors."""
import argparse
import hashlib
import json
import subprocess
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key
from consensus_spot import Config, Validator, pack, public_key, sign_order, wire

HERE=Path(__file__).resolve().parent
BASE="3db09a1b5821b049af295091055c39e0f80846c7"

def cfg_at(genesis,anchor,height):
    keys={name:Key.from_private_bytes(bytes([n])*32) for n,name in enumerate(("maker","taker"),1)}
    c=Config(network="regtest:native-transcript",native_genesis=genesis,anchor=anchor,activation_height=height,
      keyring={a:public_key(k) for a,k in keys.items()},instruments=[{"symbol":"G/BTC","base":"G","quote":"BTC"}],
      balances=[{"account":"maker","asset":"G","amount":9},{"account":"taker","asset":"BTC","amount":999}])
    return c,keys

def orders_at(c,keys):
    return [sign_order(c,keys[a],a,1,c.activation_height+8,
                       {"op":"place","symbol":"G/BTC","client_order_id":a,"side":side,"price":p,"qty":q,"tif":tif})
            for a,side,p,q,tif in [("maker","sell",100,5,"GTC"),("taker","buy",103,3,"IOC")]]

def op_return(raw,force_nonminimal=False):
    size=len(raw)
    if force_nonminimal:head=b'\x4e'+size.to_bytes(4,"little")
    elif size<=75:head=bytes([size])
    elif size<=255:head=b'\x4c'+bytes([size])
    else:head=b'\x4d'+size.to_bytes(2,"little")
    return b'\x6a'+head+raw

def cases(c,keys):
    parent=c.descriptor["anchor"]
    with Validator(c) as v:
        p=v.propose(orders_at(c,keys)); e=v.propose([])
    *orders,mark=pack(p,parent)
    good=[op_return(x) for x in [*orders,mark]]
    empty=[op_return(x) for x in pack(e,parent)]
    def plain(xs):return [(0,1,x) for x in xs]
    marker_fields=json.loads(mark[5:])
    amount_border=op_return(orders[0][:5]+b"{"+b"r"*4094+b"}")
    long_order=op_return(orders[0][:5]+b"{"+b"x"*4095+b"}")
    return {
      "real_signed_order_vectors":(plain(good),True),
      "empty_block":([],True),
      "empty_but_exact_marker":(plain(empty),True),
      "unrelated_data":(plain([b"\x51",op_return(b"ordinary"),*good]),True),
      "order_sequence_is_bound":(plain(good[1::-1]+good[2:]),False),
      "one_order_removed":(plain([good[1],good[2]]),False),
      "missing_marker":(plain(good[:2]),False),
      "marker_before_order":(plain(good[::-1]),False),
      "duplicate_marker":(plain(good+[good[-1]]),False),
      "wrong_native_parent":(plain([*good[:2],op_return(mark[:5]+wire({**marker_fields,"native_parent":"ab"*32}))]),False),
      "wrong_native_height":(plain([*good[:2],op_return(mark[:5]+wire({**marker_fields,"height":p["height"]+1}))]),False),
      "wrong_domain":(plain([*good[:2],op_return(mark[:5]+wire({**marker_fields,"domain":"ab"*32}))]),False),
      "noncanonical_push":(plain([*good[:2],op_return(mark,True)]),False),
      "nonzero_value":(plain(good[:2])+[(0,0,good[-1])],False),
      "coinbase":([(1,1,good[0])]+plain(good[1:]),False),
      "order_count_bound":(plain([good[0]]*129),False),
      "marker_digest_requires_final_list_length":(plain([amount_border]*33+[good[-1]]),False),
      "individual_order_size_bound":(plain([long_order,good[-1]]),False),
      "state_root_shape_not_state_enforcement":(plain([*good[:2],op_return(mark[:5]+wire({**marker_fields,"state_root":"aa"*32}))]),True),
    }

def run(source):
    source=Path(source).resolve()
    source_commit=subprocess.check_output(["git","-C",str(source),"rev-parse","HEAD"],text=True).strip()
    if source_commit!=BASE:raise ValueError("requires authenticated v29.4-inq base source")
    src=source/"src"; rule=src/"consensus/astra_spot.h"
    if not rule.is_file():raise ValueError("apply v29.4-inq-regtest-transcript.patch to the worktree first")
    c,keys=cfg_at("11"*32,"22"*32,109)
    with tempfile.TemporaryDirectory(prefix="native-spot-unit-") as d:
        h=Path(d); exe=h/"transcript"
        (h/"bitcoin-build-config.h").write_text("#define DISABLE_OPTIMIZED_SHA256 1\n")
        # Compile each source tree's exact native SHA implementation.
        qsha=src/"crypto/qsha.cpp"
        backend="qwencoin-pinned-executor" if qsha.is_file() else "inquisition-vendored-sha256"
        extra=[str(qsha)] if qsha.is_file() else []
        subprocess.run(["g++","-std=c++20","-O2","-Wall","-Wextra","-Werror","-Wno-unused-parameter","-I"+d,"-I"+str(src),
               str(HERE/"rule_harness.cpp"),str(src/"crypto/sha256.cpp"),*extra,"-o",str(exe)],check=True)
        result={}
        for name,(rows,expected) in cases(c,keys).items():
            body="".join(f"{i} {j} {sp.hex()}\n" for i,j,sp in rows)
            proc=subprocess.run([str(exe),"110",c.descriptor["anchor"],c.domain],input=body,text=True,check=False)
            assert proc.returncode==(0 if expected else 1),(name,proc.returncode)
            result[name]="accepted" if expected else "rejected"
    return {"base":source_commit,"rule_sha256":hashlib.sha256(rule.read_bytes()).hexdigest(),
            "compiler":subprocess.check_output(["g++","--version"],text=True).splitlines()[0],
            "level":"compiled exact C++ rule against checkout SHA; not a daemon activation result",
            "sha_backend":backend,"cases":result}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--source",required=True);a=p.parse_args()
    print(json.dumps(run(a.source),sort_keys=True,indent=2))
