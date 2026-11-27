"""Build a BTC-first reference catalog from saved JSON or read-only live aichat endpoints."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import json,pathlib,time
from urllib.request import Request,build_opener,HTTPRedirectHandler
from . import SOURCES,USD_SOURCE,TICKER,build_catalog,pair,pair_page
ORIGIN='https://aichat.fyi'
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*a,**k):raise ValueError('unexpected source redirect')
def fetch(url,timeout=7):
    with build_opener(NoRedirect()).open(Request(url,headers={'Accept':'application/json','User-Agent':'AstraMarketCatalog/1'}),timeout=timeout) as r:
        raw=r.read(4_000_001)
    if len(raw)>4_000_000:raise ValueError('oversized priced source')
    return json.loads(raw,parse_float=Decimal)
def capture(urls, *, include_usd=False, detail=False):
    """Only explicit source URLs supplied by trusted caller. Safe to point at local views."""
    if include_usd:urls=dict(urls,usd=USD_SOURCE)
    def send(row):
        name,url=row
        try:
            v=fetch(url)
            if name=='usd':v=dict(v,source=url)
            return name,v,None
        except (OSError,ValueError,TypeError) as e:return name,None,type(e).__name__
    with ThreadPoolExecutor(max_workers=8) as ex:
        data={};err={}
        for k,v,e in ex.map(send,urls.items()):
            if e:err[k]=e
            else:data[k]=v
        if detail:
            routed={t:ORIGIN+'/fun/api/coin/'+t for x in data.get('fun',[]) if isinstance(x,dict)
                     and isinstance((t:=x.get('ticker')),str) and TICKER.fullmatch(t)}
            data['coin_details']={k:v for k,v,e in ex.map(send,list(sorted(routed.items()))[:64]) if not e}
    return data,err
def main():
    p=argparse.ArgumentParser(description=__doc__); src=p.add_mutually_exclusive_group(required=True)
    src.add_argument('--snapshot');src.add_argument('--live',action='store_true')
    p.add_argument('--show-usd',action='store_true');p.add_argument('--as-of',type=int)
    p.add_argument('--coin-details',action='store_true')
    p.add_argument('--pair',nargs=2);p.add_argument('--pair-page',type=int);p.add_argument('--only-verified',action='store_true')
    p.add_argument('--oracle-registry');p.add_argument('--oracle-round')
    p.add_argument('--assets')
    a=p.parse_args();err={}
    if a.live:
        d,err=capture({k:ORIGIN+v for k,v in SOURCES.items() if k!='instruments'},
                      include_usd=a.show_usd,detail=a.coin_details)
    else:d=json.loads(pathlib.Path(a.snapshot).read_text(),parse_float=Decimal)
    read=lambda f:json.loads(pathlib.Path(f).read_text()) if f else None
    run=read(a.oracle_round)
    if run is not None:run['proofs']=[bytes.fromhex(b) for b in run['proofs']]
    c=build_catalog(d,as_of=a.as_of or int(time.time()),assets=read(a.assets),
                    oracle_registry=read(a.oracle_registry),oracle_round=run)
    if a.pair:res=pair(c,*a.pair)
    elif a.pair_page is not None:res=pair_page(c,offset=a.pair_page,verified_only=a.only_verified)
    else:res=dict(c,source_errors=err)
    print(json.dumps(res,indent=2,sort_keys=True,ensure_ascii=False))
if __name__=='__main__':main()
