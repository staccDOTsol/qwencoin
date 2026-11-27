"""Run from exchange-astra: python -m api --help."""
import argparse,json
from clob import Engine
from .gateway import Gateway,save_new_key,load_keys
def main():
    ap=argparse.ArgumentParser(description="Loopback regtest exchange API (never real funds)")
    sub=ap.add_subparsers(dest="cmd",required=True)
    k=sub.add_parser("keygen");k.add_argument("path");k.add_argument("account");k.add_argument("--read-only",action="store_true")
    i=sub.add_parser("init-regtest",help="Explicitly create TEST/BTC and synthetic maker/taker inventory (test accounts only)")
    i.add_argument("--db",required=True)
    rr=sub.add_parser("init-risk-regtest");rr.add_argument("--config",required=True)
    s=sub.add_parser("serve");s.add_argument("--risk-config",action="append",default=[]);s.add_argument("--db",required=True);s.add_argument("--auth-db",required=True);s.add_argument("--key",action="append",default=[]);s.add_argument("--port",type=int,default=8765)
    m=sub.add_parser("maker");m.add_argument("--key",required=True);m.add_argument("--port",type=int,default=8765);m.add_argument("--symbol",required=True)
    for f in ("bid","ask","qty"):m.add_argument("--"+f,type=int,required=True)
    m.add_argument("--ttl-ms",type=int,default=30000);m.add_argument("--seconds",type=float,default=0)
    args=ap.parse_args()
    if args.cmd=="keygen":
        k=save_new_key(args.path,args.account,("read",) if args.read_only else ("read","trade"))
        print(json.dumps({"key_id":k.kid,"account":k.account,"scopes":sorted(k.scopes)}));return
    if args.cmd=="init-risk-regtest":
        from .risk_adapter import init_demo
        init_demo(args.config);print("Created isolated TEST-PERP config and synthetic opening mark (90-second validity).");return
    if args.cmd=="init-regtest":
        with Engine(args.db) as ex:
            ex.execute(dict(id="demo-instrument-v1",op="instrument",symbol="TEST/BTC",base="TEST",quote="BTC"))
            for acct in ("test-maker","test-taker"):
                for a,n in (("TEST",10000),("BTC",1000000)):
                    ex.execute(dict(op="credit",id="demo-credit-"+acct+"-"+a,account=acct,asset=a,amount=n))
        print("Created synthetic TEST/BTC and two regtest-only accounts.");return
    if args.cmd=="maker":
        from .client import run_maker
        k=next(iter(load_keys([args.key]).values()))
        print(json.dumps(run_maker(args.port,k,args.symbol,args.bid,args.ask,args.qty,args.ttl_ms,args.seconds)));return
    from .server import serve
    with Engine(args.db) as ex:
        risks={}
        if args.risk_config:
            from .risk_adapter import from_configs
            risks=from_configs(args.risk_config)
        g=Gateway(ex,keys=load_keys(args.key),auth_db=args.auth_db,risks=risks)
        try: serve(g,args.port)
        finally:
            g.close()
            for risk in risks.values():risk.close()
if __name__=="__main__":main()
