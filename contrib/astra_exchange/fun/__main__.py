"""Offline CLI. Demo always uses an isolated in-memory regtest DB."""
import argparse,json
from .launch import LaunchBook,SyntheticRoundReader,reg_for,sample_manifest

def demo():
    refs={"XAU/g":100,"ENERGY/barrel":200}; reg={"hash":reg_for(refs),"assets":list(refs)}
    book=LaunchBook(":memory:",reg,SyntheticRoundReader(refs,reg["hash"]))
    asset=book.launch_verified(sample_manifest(reg["hash"]),500_000,99); id=asset["id"]
    book.seed_venue(id,"otc:regtest",kind="otc",units=50,sats=10000,fee_bps=0,bid=105,ask=106)
    book.seed_venue(id,"amm:regtest",kind="amm",units=500,sats=45_000)
    up=book.rebalance(id,1_000_000,100,"otc:regtest",10)
    down=book.rebalance(id,3_000_000,102,"amm:regtest",5)
    basket=sample_manifest(reg["hash"],symbol="BASKR",formula="basket",terms=[{"asset":k,"numerator":1,"denominator":2} for k in sorted(refs)])
    basket_id=book.launch_verified(basket,3_000_000,102)["id"]
    out={"mode":"isolated-regtest-simulation","real_prices_or_funds":False,"assets":[id,basket_id],"receipts":[up,down],"basket_quote":book.reference(basket_id,3_000_000,102),"state":book.asset(id)}
    book.close();return out
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("action",choices=["demo"])
    p.parse_args();print(json.dumps(demo(),indent=2,sort_keys=True))
