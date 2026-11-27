"""Source-backed catalog for the gateway; does not read wallet or trading state."""
import http.client
import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit
import market_catalog

class CatalogSource:
    def __init__(self,port,refresh=30,clock=time.time):
        if type(port) is not int or not 1<=port<=65535: raise ValueError('invalid origin port')
        self.port=port; self.refresh=refresh; self.clock=clock
        self.lock=threading.Lock(); self.latest=None
    @staticmethod
    def read(conn,path,maxsize):
        try:
            conn.request('GET',path,headers={'Accept':'application/json','User-Agent':'aichat-server-market-catalog/1'})
            r=conn.getresponse(); raw=r.read(maxsize+1)
            if r.status==200 and len(raw)<=maxsize:
                return json.loads(raw)
        except (OSError,ValueError,http.client.HTTPException):
            pass
        finally:
            conn.close()
    def refresh_once(self):
        def local(item):
            name,route=item
            return name,self.read(http.client.HTTPConnection('127.0.0.1',self.port,timeout=4),route,3145728)
        def dollars():
            target=urlsplit(market_catalog.USD_SOURCE)
            out=self.read(http.client.HTTPSConnection(target.hostname,timeout=4),target.path,65536)
            return 'usd',dict(out,source=market_catalog.USD_SOURCE) if isinstance(out,dict) else None
        paths=[(name,path) for name,path in market_catalog.SOURCES.items() if name not in ('instruments','superchain')]
        with ThreadPoolExecutor(max_workers=8) as pool:
            usd=pool.submit(dollars); data=dict(pool.map(local,paths)); name,value=usd.result();data[name]=value
        now=int(self.clock())
        out=market_catalog.build_catalog({k:v for k,v in data.items() if v is not None},as_of=now)
        # Only successful current observations are represented. Never fabricate, merge old
        # depth or retain stale observations after the serving process loses upstream.
        with self.lock:self.latest=out
    def run(self,stop):
        while not stop.is_set():
            try:self.refresh_once()
            except Exception:
                with self.lock:self.latest=None
            stop.wait(self.refresh)
    def current(self):
        with self.lock:return self.latest
    def view(self,params):
        cat=self.current()
        if cat is None:return 503,{'error':'References are loading'}
        if not params:
            return 200,{k:cat[k] for k in ('schema','as_of','display_currency','markets','native_pairs',
                    'assets','pair_universe','verified_pairs','usd_status','usd_rate','sources','warnings')}
        if set(params)=={'base','quote'} and all(len(items)==1 for items in params.values()):
            try:return 200,market_catalog.pair(cat,params['base'][0],params['quote'][0])
            except (KeyError,ValueError):return 404,{'error':'Pair not available'}
        return 400,{'error':'Invalid reference request'}
