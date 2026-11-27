"""Exercise actual block-byte ordering on two isolated Bitcoin Core 28.x regtest nodes."""
import argparse
import json
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from settlement.regtest import Local
from . import BlockError,Config,pack,public_key,sign_order
from .carrier import NativeFeed

def run(bin_dir):
    with tempfile.TemporaryDirectory(prefix="consensus-spot-") as temp:
        with Local(Path(temp)/"a",bin_dir) as a, Local(Path(temp)/"b",bin_dir) as b:
            # Local helpers mine independent starts. Give B a validated, higher-work copy
            # of A before activation. The two processes remain disconnected, never mainnet.
            a.mine(8)
            def transfer(height):
                bh=a.call("getblockhash",height)
                raw=a.call("getblock",bh,0)
                got=b.call("submitblock",raw)
                assert got is None or (height<=101 and got in {"inconclusive","duplicate"}), (height,bh,got)
                return bh
            activation=a.call("getblockchaininfo")["blocks"]
            for height in range(1,activation+1): anchor=transfer(height)
            assert anchor==a.call("getbestblockhash")==b.call("getbestblockhash")
            p,q=[Ed25519PrivateKey.generate() for _ in range(2)]
            c=Config(network="regtest:reference-btc",native_genesis=a.call("getblockhash",0),
                anchor=anchor,activation_height=activation,keyring={"Maker":public_key(p),"Taker":public_key(q)},
                instruments=[{"symbol":"GLD/BTC","base":"GLD","quote":"BTC"}],
                balances=[{"account":"Maker","asset":"GLD","amount":9},{"account":"Taker","asset":"BTC","amount":999}])
            ask=sign_order(c,p,"Maker",1,activation+5,
                {"op":"place","symbol":"GLD/BTC","client_order_id":"ask","side":"sell","price":100,"qty":5,"post_only":True})
            take=sign_order(c,q,"Taker",1,activation+5,
                {"op":"place","symbol":"GLD/BTC","client_order_id":"take","side":"buy","price":102,"qty":3,"tif":"IOC"})
            with NativeFeed(c,a.call) as va, NativeFeed(c,b.call) as vb:
                invite=va.validator.preflight(take)
                assert not invite["included"] and va.validator.book("GLD/BTC")["asks"]==[]
                def mine(orders, *, corrupt=False):
                    candidate=va.validator.propose(orders)
                    if corrupt:candidate["state_root"]="00"*32
                    raws=[]
                    for piece in pack(candidate,a.call("getbestblockhash")):
                        raw=a.call("createrawtransaction",[],[{"data":piece.hex()}])
                        with_funds=a.call("fundrawtransaction",raw,{"lockUnspents":True})["hex"]
                        signed=a.call("signrawtransactionwithwallet",with_funds);assert signed["complete"]
                        raws.append(signed["hex"])
                    bh=a.call("generateblock",a.address,raws)["hash"]
                    assert transfer(candidate["height"])==bh
                    return bh
                original=mine([ask,take])
                first=va.sync(); assert first==vb.sync()
                row=first["added"][0]
                assert first["native_tip"]==original and len(row["carrier_positions"])==3
                assert [tx for tx,_ in row["carrier_positions"]]==[1,2,3]
                trades=[e for o in row["outcomes"] for e in o["events"] if e["type"]=="trade"]
                assert len(trades)==1 and trades[0]["qty"]==3 and trades[0]["price"]==100
                assert va.validator.book("GLD/BTC")["asks"]==[[100,2]]
                assert va.validator.account("Taker")["balances"]["GLD"]["pending"]==3
                for node in a,b:
                    node.call("invalidateblock",original)
                    assert node.call("getbestblockhash")==anchor
                undo=va.sync();assert undo==vb.sync() and len(undo["removed"])==1
                assert va.validator.book("GLD/BTC")["asks"]==[]
                assert va.validator.account("Taker")["balances"].get("GLD",{}).get("pending",0)==0
                assert va.validator.events(at_tip=row["block_id"])["resnapshot_required"]
                # Invalidation can put old transaction inputs into mempool spends.
                # On an unchanged parent, assemble the alternative using other confirmed inputs only.
                alt=mine([take,ask]);assert alt!=original
                replacement=va.sync();assert replacement==vb.sync() and replacement["native_tip"]==alt
                replacement_events=[e for result in replacement["added"][0]["outcomes"] for e in result["events"]]
                assert not any(e["type"]=="trade" for e in replacement_events)
                assert va.validator.book("GLD/BTC")["asks"]==[[100,5]]
                with NativeFeed(c,b.call) as restarted:
                    assert restarted.sync()["added"]==replacement["added"]
                bad=mine([],corrupt=True)
                for node in a,b:assert node.call("getbestblockhash")==bad
                for peer in va,vb:
                    try:peer.sync()
                    except BlockError as exc:assert exc.code=="bad_state_root"
                    else:raise AssertionError("invalid application commitment accepted")
                    assert peer.validator.tip()==replacement["tip"]
                # This negative case proves the enforcement boundary, not activated consensus.
                for node in a,b:node.call("invalidateblock",bad)
                assert va.sync()["native_tip"]==vb.sync()["native_tip"]==alt
                return {"environment":"two disconnected Bitcoin Core regtest nodes; application adapter, no native activation",
                        "version":a.call("getnetworkinfo")["subversion"],"domain":c.domain,"native_anchor":anchor,
                        "activation_height":activation,"native_original":original,"native_replacement":alt,
                        "first":{"positions":row["carrier_positions"],"state_root":row["state_root"],
                                 "price":trades[0]["price"],"qty":trades[0]["qty"],"pending_only":True},
                        "replacement":{"positions":replacement["added"][0]["carrier_positions"],
                                       "state_root":replacement["tip"]["state_root"],"trade_count":0},
                        "checks":{"provisional_cannot_match":True,"two_validators":True,"order_tied_to_native_tx_order":True,
                                  "reorg_removed_fill_and_pending_credit":True,"restart_from_accepted_native_blocks":True,
                                  "bad_commitment_accepted_by_bitcoin_rejected_by_both_app_validators":True,
                                  "zero_live_network_or_value":True}}

if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--bitcoin-bin",required=True)
    print(json.dumps(run(p.parse_args().bitcoin_bin),indent=2,sort_keys=True))
