"""Regtest headless API client. Never accepts remote URLs, proxy settings or redirects."""
import json,time,uuid
from urllib.error import HTTPError
from urllib.request import build_opener,ProxyHandler,HTTPRedirectHandler,Request
from .gateway import BASE, compact, signature_headers
class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args): return None
def request(port,method,path,key=None,payload=None):
    if type(port) is not int or not 1<=port<=65535:raise ValueError("invalid loopback port")
    body=compact(payload) if payload is not None else b""; target=BASE+path
    h=signature_headers(key,method,target,body) if key else {}
    if payload is not None:h["Content-Type"]="application/json"
    op=build_opener(ProxyHandler({}),NoRedirect())
    req=Request("http://127.0.0.1:%d%s"%(port,target),data=body if payload is not None else None,headers=h,method=method)
    try:
        with op.open(req,timeout=4) as resp:return json.load(resp)
    except HTTPError as e:raise RuntimeError(f"HTTP {e.code}: {e.read(4096).decode(errors='replace')}") from None

def run_maker(port,key,symbol,bid,ask,qty,ttl_ms=30000,seconds=0):
    """Quote both sides post-only. No inventory fronting; cancel on failure. Never funds an account."""
    if not(0<bid<ask and qty>0 and 500<=ttl_ms<=120000 and seconds>=0):raise ValueError("invalid market parameters")
    prefix=uuid.uuid4().hex[:16]; mine=[]
    def cmd(op,**kw):return request(port,"POST","command",key,{"op":op,"id":uuid.uuid4().hex,**kw})
    def arm():return cmd("deadman",deadline_ms=time.time_ns()//1_000_000+ttl_ms)
    arm();ok=False
    try:
        for side,p in (("buy",bid),("sell",ask)):
            oid=prefix+"-"+side;mine.append(oid)
            cmd("place",symbol=symbol,client_order_id=oid,price=p,qty=qty,side=side,post_only=True,tif="GTC")
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            time.sleep(min(ttl_ms/3000,max(0,end-time.monotonic())));arm()
        ok=True
        return {"symbol":symbol,"orders":mine,"deadman_ms":ttl_ms,"mode":"regtest"}
    finally:
        # A one-shot maker intentionally leaves the orders live for one dead-man interval.
        if not ok or seconds:
            for oid in mine:
                try:cmd("cancel",symbol=symbol,client_order_id=oid)
                except RuntimeError:pass
