"""Verify activated daemon rejection, not merely sidecar rejection, on isolated regtest."""
import argparse
import json
import subprocess
import tempfile
from pathlib import Path

from consensus_spot import Validator, pack
from settlement.regtest import Local
from .harness import cfg_at, orders_at

def transfer(a,b,h,*,setup=False):
    bh=a.call("getblockhash",h)
    r=b.call("submitblock",a.call("getblock",bh,0))
    if setup:assert r is None or r in {"duplicate","inconclusive"},r
    return bh,r

def mine(a,payloads):
    raws=[]
    for data in payloads:
        tx=a.call("createrawtransaction",[],[{"data":data.hex()}])
        tx=a.call("fundrawtransaction",tx,{"lockUnspents":True})["hex"]
        signed=a.call("signrawtransactionwithwallet",tx)
        assert signed["complete"]
        raws.append(signed["hex"])
    return a.call("generateblock",a.address,raws)["hash"]

def run(directory):
    folder=Path(directory).resolve()
    daemon=folder/"bitcoind"
    assert daemon.is_file() and (folder/"bitcoin-cli").is_file()
    with tempfile.TemporaryDirectory(prefix="native-transcript-daemon-") as tmp:
        root=Path(tmp)
        probe=root/"probe"
        probe.mkdir()
        helptext=subprocess.check_output([str(daemon),"-regtest","-datadir="+str(probe),"-help","-help-debug"],text=True,timeout=10)
        if "-astraspot" not in helptext:raise ValueError("daemon is not built with the native transcript patch")
        with Local(root/"producer-disabled",folder) as a:
            a.mine(8)
            parent=a.call("getbestblockhash");height=a.call("getblockchaininfo")["blocks"]
            c,k=cfg_at(a.call("getblockhash",0),parent,height)
            b=Local(root/"validator-enabled",folder)
            # Use dedicated chainstate and no peers. The switch is deliberately off by default.
            b.args += [f"-astraspot={height+1}:{c.domain}"]
            with b:
                for h in range(1,height+1):anchor,_=transfer(a,b,h,setup=h<=101)
                assert anchor==b.call("getbestblockhash")==parent
                with Validator(c) as v:
                    block=v.propose(orders_at(c,k)); entries=pack(block,parent)
                swapped=mine(a,[entries[1],entries[0],entries[2]])
                assert a.call("getbestblockhash")==swapped
                h,res=transfer(a,b,height+1)
                assert h==swapped and res=="bad-astra-spot-transcript",(res,h)
                assert b.call("getbestblockhash")==parent
                a.call("invalidateblock",swapped)
                assert a.call("getbestblockhash")==parent
                canonical=mine(a,entries)
                assert transfer(a,b,height+1)==(canonical,None)
                assert b.call("getbestblockhash")==canonical
                second_manifest=pack({**block,"height":height+2},canonical)
                no_marker=mine(a,second_manifest[:1])
                assert transfer(a,b,height+2)==(no_marker,"bad-astra-spot-transcript")
                assert b.call("getbestblockhash")==canonical
                a.call("invalidateblock",no_marker)
                assert a.call("getbestblockhash")==canonical
                with Validator(c) as projection:
                    projection.connect(block)
                    valid_next=projection.propose([])
                    lying={**valid_next,"state_root":"42"*32}
                    # Honest test of the boundary; native only verifies transcript, not application state.
                    next_hash=mine(a,pack(lying,canonical))
                    assert transfer(a,b,height+2)==(next_hash,None)
                    assert b.call("getbestblockhash")==next_hash
                    try:projection.connect(lying)
                    except ValueError as err:assert str(err)=="bad_state_root"
                    else:raise AssertionError("full projection accepted wrong root")
                ordinary=mine(a,[])
                assert transfer(a,b,height+3)==(ordinary,None)
                assert b.call("getbestblockhash")==ordinary
                denied=root/"non-regtest"
                denied.mkdir()
                r=subprocess.run([str(daemon),"-signet","-datadir="+str(denied),"-listen=0","-connect=0","-dnsseed=0",
                                  f"-astraspot={height+1}:{c.domain}"],capture_output=True,text=True,timeout=10)
                assert r.returncode!=0 and "isolated regtest only" in r.stderr, r.stderr
                return {"network":"two isolated local regtest daemons; activates only on validator node",
                        "daemon":b.call("getnetworkinfo")["subversion"],"activation_height":height+1,
                        "domain":c.domain,"base_native_anchor":parent,"applied_native_block":canonical,
                        "wrong_order_block":swapped,"missing_marker_block":no_marker,
                        "wrong_state_with_correct_transcript_block":next_hash,
                        "checks":{"native_wrong_order_rejected":True,"native_valid_commit_accepted":True,
                                  "native_missing_commit_rejected":True,"native_state_root_not_enabled":True,
                                  "ordinary_block_still_native_valid":True,
                                  "non_regtest_denied_at_startup":True,"zero_public_network_or_funds":True}}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--bitcoin-bin",required=True);a=p.parse_args()
    print(json.dumps(run(a.bitcoin_bin),indent=2,sort_keys=True))
