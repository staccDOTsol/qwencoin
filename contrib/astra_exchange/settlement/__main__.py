import argparse, json
from .regtest import run
p=argparse.ArgumentParser(description='Prove matched spot settlement through two isolated Bitcoin regtest nodes')
p.add_argument('command',choices=['regtest'])
p.add_argument('--bitcoin-bin',required=True,help='directory containing bitcoind and bitcoin-cli')
if __name__=='__main__': 
    args=p.parse_args();print(json.dumps(run(args.bitcoin_bin),indent=2,sort_keys=True))
