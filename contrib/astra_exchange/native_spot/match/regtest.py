"""Acceptance of a compiled native matching rule. No service endpoint, wallet user, or real coins."""
import argparse
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from consensus_spot import Validator, pack, sign_order
from consensus_spot.state import root
from settlement.regtest import Local
from ..regtest import transfer
from ..harness import op_return
from .differential import cfg_at, state_root, place, cancel

def vec(b):
    n=len(b)
    return (bytes([n]) if n<253 else b"\xfd"+struct.pack("<H",n))+b

class RawNode(Local):
    """Spend isolated, trivially-scripted regtest fixture outputs without a wallet."""
    p2wsh=b"\x00\x20"+hashlib.sha256(b"\x51").digest()
    next_output=1
    def __enter__(self):
        self.proc=subprocess.Popen([str(self.bin/"bitcoind"),*self.args,"-listen=0","-connect=0","-dnsseed=0",
              "-discover=0","-listenonion=0","-disablewallet=1","-printtoconsole=0"],stderr=subprocess.PIPE)
        try:
            self.call("getblockchaininfo",wait=True)
            node=self.call("decodescript","51")["segwit"]
            self.address=node["address"]
            self.mine(101)
        except BaseException:
            self.__exit__(None,None,None);raise
        return self
    def carrier(self,raw):
        h=self.next_output;self.next_output+=1
        assert self.call("getblockchaininfo")["blocks"]+1-h>=100
        funding=self.call("getblock",self.call("getblockhash",h),2)["tx"][0]
        out=next(v for v in funding["vout"] if v["scriptPubKey"]["hex"]==self.p2wsh.hex())
        value=int(out["value"]*100_000_000)
        prev=bytes.fromhex(funding["txid"])[::-1]+struct.pack("<I",out["n"])
        tx=b"\x02\x00\x00\x00\x00\x01\x01"+prev+b"\x00\xff\xff\xff\xff\x02"
        tx+=bytes(8)+vec(op_return(raw))+struct.pack("<Q",value-1000)+vec(self.p2wsh)
        return (tx+b"\x01\x01\x51"+bytes(4)).hex()

def mine(a,pieces):
    return a.call("generateblock",a.address,[a.carrier(p) for p in pieces])["hash"]

def newer(block,parent,result):
    """Existing exact QCSO signed bytes, versioned QCSM fixture-state marker."""
    p=pack({**block,"state_root":result},parent)
    return [*p[:-1],b"QCSM"+p[-1][4:]]

def unsigned_transcript(block,orders):
    # The native checker must verify signatures/nonces, not trust a good hash.
    return {**block,"orders":orders,"tx_root":root(b"QWEN/SPOT/ORDER-LIST/V1",orders)}
def row(c,keys,role,nonce,cmd):
    return sign_order(c,keys[role],role,nonce,c.activation_height+20,{"symbol":"G/BTC",**cmd})

def run(directory):
    folder=Path(directory).resolve()
    daemon=folder/"bitcoind"; cli=folder/"bitcoin-cli"
    assert daemon.is_file() and cli.is_file()
    with tempfile.TemporaryDirectory(prefix="astra-native-match-daemon-") as tmp:
        temp=Path(tmp)
        probe=temp/"probe";probe.mkdir()
        helptext=subprocess.check_output([str(daemon),"-regtest","-datadir="+str(probe),"-help","-help-debug"],text=True,timeout=10)
        if "-astramatch" not in helptext:raise ValueError("daemon lacks ENABLE_ASTRA_NATIVE_MATCH")
        with RawNode(temp/"producer",folder) as a:
            a.mine(40)
            h=a.call("getblockchaininfo")["blocks"];base=a.call("getbestblockhash")
            cfg,keys=cfg_at(a.call("getblockhash",0),base,h)
            b=RawNode(temp/"native-matcher",folder)
            b.args.append(f"-astramatch={h+1}:{base}")
            with b, Validator(cfg) as expected:
                for i in range(1,h+1):anchor,_=transfer(a,b,i,setup=i<=101)
                assert anchor==base==b.call("getbestblockhash")
                def selected(p):
                    bh=mine(a,p)
                    assert transfer(a,b,a.call("getblockchaininfo")["blocks"])==(bh,None)
                    assert a.call("getbestblockhash")==bh==b.call("getbestblockhash")
                    return bh
                def drop(p):
                    old=a.call("getbestblockhash")
                    candidate=mine(a,p); assert candidate==a.call("getbestblockhash")
                    bh,r=transfer(a,b,a.call("getblockchaininfo")["blocks"])
                    assert bh==candidate and r=="bad-astra-native-match",(bh,r)
                    assert b.call("getbestblockhash")==old
                    a.call("invalidateblock",candidate)
                    assert a.call("getbestblockhash")==old
                    return candidate
                ask=row(cfg,keys,"maker",1,place("ask","sell",100,5))
                b1=expected.propose([ask]);expected.connect(b1)
                root1=state_root(expected)
                first=selected(newer(b1,base,root1))
                assert expected.book("G/BTC")["asks"]==[[100,5]]
                bid=row(cfg,keys,"taker",1,place("hit","buy",103,3,"IOC"))
                b2=expected.propose([bid]);out=expected.connect(b2)
                root2=state_root(expected)
                actual=[e for x in out["outcomes"] for e in x["events"] if e["type"]=="trade"]
                assert [(r["qty"],r["price"]) for r in actual]==[(3,100)]
                rejects={}
                rejects["not_legacy_state_marker"]=drop(pack(b2,first))
                rejects["valid_order_with_wrong_matching_root"]=drop(newer(b2,first,"42"*32))
                badsig=unsigned_transcript(b2,[{**bid,"sig":"00"*64}])
                rejects["bad_ed25519_with_correct_transcript"]=drop(newer(badsig,first,root2))
                replayed=unsigned_transcript(b2,[ask])
                rejects["ancestral_nonce_replay"]=drop(newer(replayed,first,root2))
                second=selected(newer(b2,first,root2))
                assert expected.book("G/BTC")["asks"]==[[100,2]]
                for node in (a,b):node.call("invalidateblock",second)
                assert a.call("getbestblockhash")==first==b.call("getbestblockhash")
                expected.disconnect(out["block_id"])
                alt=row(cfg,keys,"taker",1,place("hit-alternate","buy",99,3,"IOC"))
                b_alt=expected.propose([alt]);aout=expected.connect(b_alt)
                assert not any(e["type"]=="trade" for x in aout["outcomes"] for e in x["events"])
                altroot=state_root(expected);branch=selected(newer(b_alt,first,altroot))
                assert altroot!=root2 and expected.book("G/BTC")["asks"]==[[100,5]]
                stop=row(cfg,keys,"maker",2,cancel("ask"))
                b_stop=expected.propose([stop]);expected.connect(b_stop)
                assert expected.book("G/BTC")["asks"]==[]
                stoproot=state_root(expected);stopblock=selected(newer(b_stop,branch,stoproot))
                pre=probe/"nonregtest";pre.mkdir()
                e=subprocess.run([str(daemon),"-signet","-datadir="+str(pre),"-connect=0","-listen=0","-dnsseed=0",
                                      f"-astramatch={h+1}:{base}"],capture_output=True,text=True,timeout=10)
                assert e.returncode!=0 and "isolated regtest only" in e.stderr,e.stderr
                sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest()
                return {"level":"the patched daemon natively verified the bounded Ed25519 price-time fixture",
                        "daemon":a.call("getnetworkinfo")["subversion"],"base_anchor":base,"activation":h+1,
                        "binary_hashes":{"bitcoind":sha(daemon),"bitcoin-cli":sha(cli)},
                        "native_blocks":{"ask":first,"matched_bid_then_reorged":second,"replaced_bid":branch,"signed_cancel":stopblock},
                        "native_rejected":rejects,"verified_native_roots":{"ask":root1,"filled":root2,"replacement_no_fill":altroot,"cancel":stoproot},
                        "predicted_fill_independently_confirmed_by_native_root":{"price":100,"qty":3,"settlement":"synthetic pending only"},
                        "ordinary_chain_is_legacy_default":True,"nonregtest_refused":True,"no_public_network_or_value":True,"native_wallet_disabled":True}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--bitcoin-bin",required=True);a=p.parse_args()
    print(json.dumps(run(a.bitcoin_bin),sort_keys=True,indent=2))
