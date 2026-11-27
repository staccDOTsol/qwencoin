import argparse, json, sys
from . import Engine, Reject

def main():
    p=argparse.ArgumentParser(description="Offline/regtest spot engine; no network or real funds.")
    p.add_argument("--db",required=True)
    sp=p.add_subparsers(dest="action",required=True)
    sp.add_parser("exec",help="read one JSON command per line from stdin")
    sp.add_parser("instruments"); sp.add_parser("audit"); sp.add_parser("replay")
    sp.add_parser("book").add_argument("symbol"); sp.add_parser("account").add_argument("name")
    ev=sp.add_parser("events"); ev.add_argument("--account"); ev.add_argument("--after",type=int,default=0)
    a=p.parse_args()
    with Engine(a.db) as e:
        try:
            if a.action=="exec":
                for line in sys.stdin:
                    if line.strip(): print(json.dumps(e.execute(json.loads(line))))
            elif a.action=="replay":
                ok=e.verify_replay(); print(json.dumps({"verified":ok,"state_hash":e.state_hash()})); return int(not ok)
            elif a.action=="book": print(json.dumps(e.book(a.symbol)))
            elif a.action=="account": print(json.dumps(e.account(a.name)))
            elif a.action=="events": print(json.dumps(e.events(after=a.after,account=a.account)))
            else: print(json.dumps(getattr(e,a.action)()))
        except (Reject,ValueError) as err:
            print(json.dumps({"error":str(err)}),file=sys.stderr); return 2
    return 0
if __name__=="__main__": sys.exit(main())
