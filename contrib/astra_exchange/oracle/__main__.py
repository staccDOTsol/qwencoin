"""Offline file-only CLI. No built-in provider keys or HTTP calls."""
import argparse,json,pathlib,sys
from . import verify_proof,quote_btc,OracleError
def main():
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='cmd',required=True)
    v=sub.add_parser('verify');v.add_argument('--key',action='append',required=True);v.add_argument('--hex-file',required=True)
    q=sub.add_parser('quote');q.add_argument('--registry',required=True);q.add_argument('--height',type=int,required=True)
    q.add_argument('--round-us',type=int,required=True);q.add_argument('--asset',required=True);q.add_argument('--hex-file',action='append',required=True)
    a=p.parse_args()
    def read(path):
        with open(path,'rb') as f: raw=f.read(2*65638+10)
        if len(raw)>2*65637+2:raise OracleError('oversized proof file')
        return bytes.fromhex(raw.decode().strip())
    try:
        if a.cmd=='verify': result=verify_proof(read(a.hex_file),a.key)
        else: result=quote_btc(json.loads(pathlib.Path(a.registry).read_text()),height=a.height,round_us=a.round_us,
                               asset=a.asset,proofs=[read(i) for i in a.hex_file])
        print(json.dumps(result,sort_keys=True));return 0
    except (ValueError,OSError) as e:
        print(json.dumps({'error':str(e)}),file=sys.stderr);return 2
if __name__=='__main__':sys.exit(main())
