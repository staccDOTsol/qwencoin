"""Start an isolated signed-intent exchange and execute the real CLI workflow, or mine manually from this terminal."""
import argparse
import asyncio
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from aiohttp import ClientSession, web
from settlement.regtest import Local
from . import Config,pack
from .intent_relay import Relay, RelayError, app_for

ROOT=Path(__file__).resolve().parents[1]
SYMBOL="GLD/BTC"

def client(*args):
    # Wallet runs in a different process; the gateway receives only public
    # keys at genesis and signed wire bytes on submit, never the signing seed.
    out=subprocess.run([sys.executable,"-m","consensus_spot.intent_cli",*map(str,args)],
                      cwd=ROOT,text=True,capture_output=True,timeout=25,check=True)
    return json.loads(out.stdout)

def transfer(a,b,height,*,fork_setup=False):
    bh=a.call("getblockhash",height)
    out=b.call("submitblock",a.call("getblock",bh,0))
    assert out is None or (fork_setup and out in {"inconclusive","duplicate"}),(height,out)
    return bh

class Operator:
    """No HTTP route can reach this object; terminal-only local regtest wallet and miner."""
    def __init__(self,relay,a,b,peer):
        self.relay,self.a,self.b,self.peer=relay,a,b,peer
    def mine(self):
        parent,proposal=self.relay.candidate()
        if self.a.call("getbestblockhash")!=parent:raise RuntimeError("native tip moved; rerun mine")
        raws=[]
        for piece in pack(proposal,parent):
            empty=self.a.call("createrawtransaction",[],[{"data":piece.hex()}])
            funded=self.a.call("fundrawtransaction",empty,{"lockUnspents":True})["hex"]
            signed=self.a.call("signrawtransactionwithwallet",funded)
            if not signed["complete"]:raise RuntimeError("fixture carrier signing failed")
            raws.append(signed["hex"])
        if self.a.call("getbestblockhash")!=parent:raise RuntimeError("native tip moved; rerun mine")
        bh=self.a.call("generateblock",self.a.address,raws)["hash"]
        assert transfer(self.a,self.b,proposal["height"])==bh
        self._same()
        return bh
    def reorg(self):
        bh=self.a.call("getbestblockhash")
        if bh==self.relay.config.descriptor["anchor"]:raise ValueError("cannot invalidate fixture anchor")
        for n in (self.a,self.b):n.call("invalidateblock",bh)
        self._same()
        return bh
    def _same(self):
        local=self.relay.tip()
        peer=self.peer.tip()
        assert local==peer, (local,peer)
        return local

async def workflow(port,relay,op,keys):
    cliport=["--port",str(port)]
    async def cli(*args):return await asyncio.to_thread(client,*args)
    def command(side):
        return {"op":"place","symbol":SYMBOL,"client_order_id":side,"side":side,
                "price":100 if side=="sell" else 103,"qty":5 if side=="sell" else 3,
                "tif":"GTC" if side=="sell" else "IOC","post_only":side=="sell"}
    expires=relay.config.activation_height+8
    async def submit(who,nonce,obj,*,domain=None):
        return await cli("submit",*cliport,"--key",keys[who],"--domain",domain or relay.config.domain,
                         "--account",who,"--nonce",nonce,"--expires",expires,"--command",json.dumps(obj))
    async def book():return await cli("book",*cliport,"--symbol",SYMBOL)
    async def status(ident):return await cli("status",*cliport,ident)
    seller,buyer="Maker","Taker"
    b0=await book()
    try:await submit(seller,1,command("sell"),domain="aa"*32)
    except subprocess.CalledProcessError as e:assert "wrong_domain" in e.stderr
    else:raise AssertionError("foreign domain admitted")
    first=await submit(seller,1,command("sell"))
    second=await submit(buyer,1,command("buy"))
    assert first["status"]==second["status"]=="provisional"
    assert not any(x["included"] or x["fills"] or x["exchange_final"] for x in (first,second))
    try:await submit(seller,1,{**command("sell"),"qty":6})
    except subprocess.CalledProcessError as e:assert "nonce_already_staged" in e.stderr
    else:raise AssertionError("relay admitted two alternatives for one nonce")
    assert await submit(seller,1,command("sell"))==first
    assert await book()==b0
    observed={}
    async with ClientSession(trust_env=False) as s:
        for bad in ("mine","rpc","settle"):
            async with s.post(f"http://127.0.0.1:{port}/v1/spot/{bad}",json={"method":"generateblock"}) as r:
                observed[bad]=r.status
                assert r.status in (404,405)
        async with s.get(f"http://127.0.0.1:{port}/v1/spot/tip",headers={"Origin":"https://invalid.example"}) as r:
            assert r.status==403
    included_block=await asyncio.to_thread(op.mine)
    canonical=await status(second["intent_id"])
    assert canonical["status"]=="canonical" and canonical["included"] and canonical["native_block"]==included_block
    assert not canonical["exchange_final"] and not canonical["settled"]
    assert len(canonical["fills"])==1
    assert (canonical["fills"][0]["price"],canonical["fills"][0]["qty"])==(100,3)
    sells=await status(first["intent_id"])
    assert sells["order"]["filled"]==3 and sells["order"]["remaining"]==2
    assert (await book())["asks"]==[[100,2]]
    cancel=await submit(seller,2,{"op":"cancel","symbol":SYMBOL,"client_order_id":"sell"})
    assert cancel["status"]=="provisional" and (await book())["asks"]==[[100,2]]
    cancel_block=await asyncio.to_thread(op.mine)
    done=await status(cancel["intent_id"])
    assert done["included"] and done["native_block"]==cancel_block and done["order"]["status"]=="canceled"
    assert (await book())["asks"]==[]
    assert await asyncio.to_thread(op.reorg)==cancel_block
    orphan=await status(cancel["intent_id"])
    assert orphan["status"]=="reorged" and not orphan["included"] and orphan["resubmission_required"]
    assert (await book())["asks"]==[[100,2]]
    assert await asyncio.to_thread(op.reorg)==included_block
    reverted=await status(second["intent_id"])
    assert reverted["status"]=="reorged" and not reverted["fills"] and (await book())["asks"]==[]
    assert relay.feed.validator.account(buyer)["balances"].get("GLD",{}).get("pending",0)==0
    try:relay.candidate()
    except RelayError as e:assert e.code=="no_provisional_intents"
    else:raise AssertionError("orphaned intents silently requeued")
    return {"scope":"two Bitcoin Core local regtest nodes; application validation only",
            "network":relay.config.descriptor["network"],"native_version":op.a.call("getnetworkinfo")["subversion"],
            "domain":relay.config.domain,"quote_symbol":SYMBOL,"native_activation_anchor":b0["tip"]["native_hash"],
            "sign_submit":{"provisional_receipt":second["status"],"book_unchanged":True,"idempotency":True,
                           "foreign_domain_denied":True,"nonce_alternative_denied":True},
            "inclusion":{"native_block":included_block,"bitcoin_output_position":canonical["position"],
                         "fills":canonical["fills"],"settled":False,"confirmed_final":False},
            "cancel":{"native_block":cancel_block,"order_status":done["order"]["status"],"book_empty":True},
            "reorg":{"cancel_status":orphan["status"],"ask_restored":[100,2],"fill_status":reverted["status"],
                     "pending_inventory_rolled_back":True,"orphans_not_requeued":True},
            "http_forbidden_actions":observed,"separate_peer_matched_all_tips":True,"private_key_transmitted":False,
            "real_money_or_live_network":False}

async def interactive(port,relay,op,keys):
    print(json.dumps({"mode":"isolated_regtest_only","url":f"http://127.0.0.1:{port}/v1/spot/",
                     "domain":relay.config.domain,"tip":relay.tip(),"demo_wallet_paths":keys},indent=2),flush=True)
    print("In another terminal use intent_cli. Here type mine, reorg or quit; there is no HTTP mining endpoint.",flush=True)
    while True:
        line=await asyncio.to_thread(sys.stdin.readline)
        if not line or line.strip()=="quit":return None
        try:
            f={"mine":op.mine,"reorg":op.reorg}.get(line.strip())
            if f is None:print("Choose mine, reorg or quit.",flush=True);continue
            print(await asyncio.to_thread(f),flush=True)
        except (RelayError,ValueError,RuntimeError) as ex:print(f"Not executed: {ex}",flush=True)

async def run(bin_dir,manual=False):
    with tempfile.TemporaryDirectory(prefix="astra-spot-interactive-") as temp:
        d=Path(temp)
        with Local(d/"node-a",bin_dir) as a, Local(d/"node-b",bin_dir) as b:
            a.mine(12)
            height=a.call("getblockchaininfo")["blocks"]
            for h in range(1,height+1):anchor=transfer(a,b,h,fork_setup=h<=101)
            assert anchor==a.call("getbestblockhash")==b.call("getbestblockhash")
            keys={k:str(d/(k+".seed")) for k in ("Maker","Taker")}
            pubs={k:client("keygen",path)["public_key"] for k,path in keys.items()}
            config=Config(network="regtest:spot-interactive",native_genesis=a.call("getblockhash",0),anchor=anchor,
                          activation_height=height,keyring=pubs,instruments=[{"symbol":SYMBOL,"base":"GLD","quote":"BTC"}],
                          balances=[{"account":"Maker","asset":"GLD","amount":9},{"account":"Taker","asset":"BTC","amount":999}])
            relay=Relay(config,a.call);peer=Relay(config,b.call)
            runner=web.AppRunner(app_for(relay),access_log=None)
            try:
                await runner.setup()
                await web.TCPSite(runner,"127.0.0.1",0).start()
                port=runner.addresses[0][1]
                return await (interactive if manual else workflow)(port,relay,Operator(relay,a,b,peer),keys)
            finally:
                await runner.cleanup();relay.close();peer.close()

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--bitcoin-bin",required=True,type=lambda x:str(Path(x).resolve()))
    p.add_argument("--interactive",action="store_true");ns=p.parse_args()
    result=asyncio.run(run(ns.bitcoin_bin,ns.interactive))
    if result is not None:print(json.dumps(result,indent=2,sort_keys=True))
