"""Cross-module acceptance with signed *test keys*, no production inputs."""
from contextlib import closing
import hashlib
import json
from pathlib import Path
import tempfile

from api.gateway import Gateway, Key, compact, signature_headers
from clob import Engine
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from derivatives import Contract, RiskEngine
from fun.launch import LaunchBook, sample_manifest
from oracle import canon, digest, quote_btc
import struct

def pack(fmt, *values):
    return struct.pack("<" + fmt, *values)

def build_round():
    height, round_us = 100, 3_000_000
    key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))  # test-only
    pub = key.public_key().public_bytes_raw()
    snap = {
        "activation_height": 0,
        "adapter": "pyth-pro-ed25519-v1",
        "signers": [pub.hex()],
        "quorum": 1, "channel": 1, "max_age_us": 10_000_000,
        "max_skew_us": 1_000_000, "max_conf_bps": 25, "max_divergence_bps": 25,
        "feeds": {"100":{"base":"XAU/ozt","quote":"USD"}, "101":{"base":"BTC","quote":"USD"}},
        "assets": {"XAU/g":[{"from":"XAU/ozt","scale":[10_000_000,311_034_768],
                             "legs":[[100,1],[101,-1]]}]},
    }
    registry = {"format":"btc-oracle/1","versions":[snap]}
    payload = pack("IQBB",2479346549,round_us,1,2)
    for fid, price, confidence in [(100, 31_103_477, 500), (101,1_000_000_000, 10_000)]:
        payload += pack("IBBqBhBQB BQ".replace(" ",""),fid,4,0,price,4,-4,5,confidence,12,1,round_us)
    proof = bytes.fromhex("b9011a82") + key.sign(payload) + pub + pack("H",len(payload)) + payload
    return registry,digest(canon(snap)),[proof],height,round_us

def run():
    registry, reg_hash, proofs, height, round_us = build_round()
    def read_round(asset,h,r):
        return quote_btc(registry,height=h,round_us=r,proofs=proofs,asset=asset)
    quote = read_round("XAU/g",height,round_us)
    assert quote["sats"] == 100_000 and len(quote["path"]) == 2
    assert quote == read_round("XAU/g",height,round_us)
    with tempfile.TemporaryDirectory(prefix="astra-regtest-") as tmp:
        tmp = Path(tmp)
        with closing(LaunchBook(tmp/"fun.sqlite",{"hash":reg_hash,"assets":["XAU/g"]},read_round)) as launch:
            asset = launch.launch_verified(sample_manifest(reg_hash),round_us,height)
            ref = launch.reference(asset["id"],round_us,height)
            settle_price = ref["sats"]
            assert settle_price == 100_000
            launch.seed_venue(asset["id"],"otc:regtest",kind="otc",units=50,sats=10_000_000,
                              fee_bps=0,bid=102_000,ask=103_000)
            mint = launch.rebalance(asset["id"],round_us,height,"otc:regtest",6)
            assert launch.asset(asset["id"])["supply"] == 1004
            risk = RiskEngine(Contract("GOLDR-PERP","XAU:gram/BTC:sat"))
            def risk_cmd(op, ts, **kw):
                return risk.apply(dict(op=op,id=f"risk-{len(risk.events)+1}",ts=ts,**kw))
            for name in ("maker","taker"):
                risk_cmd("credit",0,account=name,sats=1_000_000)
            proof_commitment = hashlib.sha256(compact(ref)).hexdigest()
            risk_cmd("index",3,reference=risk.contract.reference,proof_id=proof_commitment,
                     index=settle_price,impact=settle_price,published=3)
            risk_cmd("place",3,account="maker",order="offer",side="sell",qty=5,price=settle_price,post_only=True)
            risk_cmd("place",3,account="taker",order="take",side="buy",qty=2,price=settle_price,tif="IOC")
            assert risk.pos("taker")==2 and risk.pos("maker")==-2
            assert risk.replay(risk.journal()).state_hash() == risk.state_hash()

            with Engine(tmp/"spot.sqlite") as spot:
                symbol="GOLDR-BTC"
                spot.execute(dict(op="instrument",id="market",symbol=symbol,base=asset["id"],quote="BTC"))
                spot.execute(dict(op="credit",id="fund-b",account="taker",asset="BTC",amount=1_000_000))
                spot.execute(dict(op="credit",id="fund-a",account="maker",asset=asset["id"],amount=10))
                keys = {who:Key(who,who,bytes([n])*32,frozenset({"trade","read"}))
                        for n,who in enumerate(("maker","taker"),1)}
                with closing(Gateway(spot,keys=keys,clock=lambda: 3_000,projections={
                    "assets":lambda:[launch.asset(asset["id"])],"references":lambda:[ref],
                    "contracts":lambda:[{"instrument":risk.contract.symbol,**{x:risk.snapshot()[x] for x in ("index","mark","last")}}],
                })) as gw:
                    def order(who, side, qty):
                        target="/api/v1/command"
                        body=compact(dict(op="place",id=f"order-{who}",symbol=symbol,side=side,qty=qty,
                                          price=settle_price,client_order_id=f"id-{who}",tif="GTC"))
                        return gw.dispatch("POST",target,signature_headers(keys[who],"POST",target,body,now=3000,nonce=1),body)
                    for who,side,qty in [("maker","sell",5),("taker","buy",2)]:
                        status, receipt = order(who,side,qty)
                        assert status == 200, receipt
                    status, book = gw.dispatch("GET","/api/v1/book?symbol="+symbol,{},b"")
                    assert status == 200 and [settle_price,3] in book["asks"], book
                    streams = gw.dispatch("GET","/api/v1/events",{},b"")[1]
                    trade=next(x for x in streams["events"] if x["type"]=="trade")
                    for part in ("assets","references","contracts"):
                        assert gw.dispatch("GET","/api/v1/"+part,{},b"")[1]["items"], part
                    assert spot.verify_replay()
            return {"test_keys_and_balances_only":True,"reference_sats":settle_price,
                    "reference_path":[x["feed"] for x in quote["path"]],
                    "funded_settlement_test":False,"asset_id":asset["id"],
                    "treasury_receipt":mint,"spot_trade":trade,"remaining_asks":book["asks"],
                    "isolated_perp_ledger":risk.state_hash(),"proof_commitment":proof_commitment}

if __name__ == "__main__":
    print(json.dumps(run(),indent=2,sort_keys=True))
