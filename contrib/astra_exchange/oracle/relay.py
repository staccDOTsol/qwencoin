"""Optional, non-consensus relayer; requires the operator's own Pyth token. No automatic broadcast.
    python -m oracle.relay --feed 1 --feed <approved numeric id> --timestamp-us <fixed round>
Outputs ONLY proof hex; it becomes usable only once independently verified and committed to a block.
"""
import argparse,json,os,sys
from urllib.request import Request, build_opener, HTTPRedirectHandler
from . import OracleError,require,integer
ENDPOINT='https://pyth-lazer.dourolabs.app/v1/price'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        raise OracleError('unexpected Pyth redirect')
def request_body(feed_ids,timestamp_us):
    require(1 <= len(feed_ids) <= 32 and len(set(feed_ids))==len(feed_ids),'invalid feed list')
    for f in feed_ids:integer(f,0,2**32-1,'invalid feed')
    integer(timestamp_us,1,2**64-1,'invalid timestamp')
    return {'channel':'real_time','formats':['solana'],'properties':['price','exponent','confidence','feedUpdateTimestamp'],
            'timestamp':timestamp_us,'priceFeedIds':sorted(feed_ids),'jsonBinaryEncoding':'hex','parsed':False}
def fetch(feed_ids,timestamp_us):
    data=request_body(feed_ids,timestamp_us)
    token=os.environ.get('PYTH_API_KEY')
    require(bool(token),'missing PYTH_API_KEY (offline verify/quote requires no key)')
    req=Request(ENDPOINT,data=json.dumps(data).encode(),headers={'Authorization':'Bearer '+token,'Content-Type':'application/json'})
    with build_opener(NoRedirect()).open(req,timeout=12) as res:
        r=res.read(150001)
    require(len(r)<=150000,'oversized Pyth response')
    result=json.loads(r)['solana']
    require(result['encoding']=='hex','unexpected response encoding')
    proof=bytes.fromhex(result['data']);require(102<len(proof)<=65637,'bad response proof size')
    return proof
if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--feed',type=int,action='append',required=True)
    p.add_argument('--timestamp-us',type=int,required=True);a=p.parse_args()
    try: print(fetch(a.feed,a.timestamp_us).hex())
    except (ValueError,OSError,KeyError) as e:
        print('Pyth fetch failed: '+str(e),file=sys.stderr);sys.exit(2)
