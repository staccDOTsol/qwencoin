"""Opt-in regtest derivatives adapter. Isolated sats per book; never reads the spot balances."""
import collections,hashlib,json,re,threading,time
from pathlib import Path
from derivatives.risk import Contract,RiskEngine,RiskError
from derivatives.store import SQLiteRiskBook
from .gateway import ApiError,need

UO={"place","amend","cancel","cancel_all"}
ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\Z")
def scoped(who,token):
    need(type(token) is str and ID.fullmatch(token),400,"invalid_client_id")
    return "u."+hashlib.sha256(who.encode()).hexdigest()[:48]+"."+token
def external(who,oid):
    prefix="u."+hashlib.sha256(who.encode()).hexdigest()[:48]+"."
    return oid[len(prefix):] if oid.startswith(prefix) else None

class RiskInstrument:
    """One durable canonical risk store plus deterministic, rebuildable HTTP projections."""
    def __init__(self,store):
        self.store=store;self.mu=threading.RLock()
        cfg=store.genesis
        self.shadow=RiskEngine(Contract(**cfg["contract"]),cfg["start"])
        self.seq=0;self.streams=collections.defaultdict(list);self.times={};self.refresh()
    def emit(self,stream,kind,**d):
        rows=self.streams[stream]
        rows.append({"stream":stream,"type":kind,"symbol":self.shadow.contract.symbol,"seq":self.seq,"cursor":len(rows)+1,**d})
    def own_orders(self,who):
        return {ext:{k:v for k,v in o.items() if k!="account"} for oid,o in self.shadow.orders.items()
                if o["account"]==who and (ext:=external(who,oid)) is not None}
    def visible(self):
        s=self.shadow.snapshot()
        keys=("contract","collateral","seq","index","mark","last","proof_id","published","next_funding","expired","simulation_only")
        return {k:s[k] for k in keys}
    def refresh(self):
        with self.mu:
            while True:
                rows=self.store.accepted_after(self.seq,500)
                if not rows:break
                for row in rows:
                    c=row["command"];before=self.shadow.snapshot();book=self.shadow.book();r=self.shadow.apply(c)
                    if r!=row["receipt"] or row["seq"]!=self.seq+1:raise RuntimeError("risk projection journal mismatch")
                    self.seq=row["seq"];self.times[c["id"]]=c["ts"]
                    s=self.shadow.snapshot(); nowbook=self.shadow.book()
                    op=c["op"];owner=c.get("account")
                    if op in ("index","funding","skip_funding","expire"):
                        d=self.visible()
                        if op in ("funding","skip_funding"):d.update(boundary=r["boundary"],sats_per_long_lot=r["sats_per_long_lot"])
                        self.emit("@public",op,**d)
                    fills=r.get("fills",[])
                    if op=="fill":fills=[{**r,"buyer":c["buyer"],"seller":c["seller"]}]
                    for idx,f in enumerate(fills,1):
                        if "price" not in f or "qty" not in f:continue
                        ref=f"{self.seq}:{idx}"
                        self.emit("@public","trade",trade_id=ref,price=f["price"],qty=f["qty"])
                        for side,who in (("buy",f.get("buyer")),("sell",f.get("seller"))):
                            if who:self.emit(who,"fill",trade_id=ref,side=side,price=f["price"],qty=f["qty"])
                    for side,field in (("buy","bids"),("sell","asks")):
                        old=dict(book[field]);new=dict(nowbook[field])
                        for p in sorted(set(old)|set(new)):
                            if old.get(p,0)!=new.get(p,0):self.emit("@public","level",side=side,price=p,qty=new.get(p,0))
                    if owner and op in UO:
                        if c["id"].startswith("deadman."):self.emit(owner,"deadman_expired",op=op)
                        else:self.emit(owner,"ack",op=op,request_id=external(owner,c["id"]),order=external(owner,c["order"]) if "order" in c else None)
                    for who in s["accounts"]:
                        before_ord={i:o for i,o in before["orders"].items() if o["account"]==who}
                        after_ord={i:o for i,o in s["orders"].items() if o["account"]==who}
                        if before["accounts"].get(who)!=s["accounts"][who] or before_ord!=after_ord:
                            self.emit(who,"position",position=s["accounts"][who],orders=self.own_orders(who))
                if len(rows)<500:break
    def metadata(self):
        with self.mu:self.refresh();return self.visible()
    def book(self):
        with self.mu:self.refresh();return {**self.shadow.book(),"cursor":len(self.streams.get("@public",[]))}
    def account(self,who):
        with self.mu:
            self.refresh();s=self.shadow.snapshot()
            return {"symbol":self.shadow.contract.symbol,"account":who,"collateral":"BTC:satoshi","isolated":True,
                    "position":s["accounts"].get(who),"orders":self.own_orders(who),"seq":self.seq,"cursor":len(self.streams.get(who,[]))}
    def page(self,who,after,limit):
        with self.mu:
            self.refresh();events=self.streams.get(who or "@public",[]);head=len(events)
            need(after<=head,409,"cursor_ahead_resnapshot");rows=events[after:after+limit];end=after+len(rows)
            return {"events":rows,"from_cursor":after,"next_cursor":end,"head_cursor":head,"more":end<head}
    def command(self,who,body,now_ms):
        with self.mu:
            self.refresh();c=dict(body)
            need(c.get("op") in UO if type(c.get("op")) is str else False,403,"operation_not_permitted")
            need(c.get("account",who)==who,403,"account_mismatch")
            need("ts" not in c,400,"timestamp_is_server_assigned")
            req=c.get("id");c["id"]=scoped(who,req);c["account"]=who
            if "order" in c:c["order"]=scoped(who,c["order"])
            c["ts"]=self.times.get(c["id"],now_ms//1000)
            try:r=self.store.apply(c)
            except RiskError as e:raise ApiError(422,"derivative_rejected",str(e)) from None
            self.refresh()
            allow=("seq","op","filled_qty","remaining","canceled_qty","reason","canceled","priority_retained")
            return {"id":req,**{k:r[k] for k in allow if k in r},"fills":[{"qty":f["qty"],"price":f["price"]} for f in r.get("fills",[])]}
    def expire_lease(self,who,req,now_ms):
        with self.mu:
            self.refresh()
            ident="deadman."+hashlib.sha256((self.shadow.contract.symbol+"\x00"+who+"\x00"+req).encode()).hexdigest()
            self.store.apply(dict(id=ident,op="cancel_all",account=who,ts=self.times.get(ident,now_ms//1000)))
            self.refresh()
    def close(self):self.store.close()

def from_configs(paths):
    out={}
    try:
        for path in paths:
            p=Path(path).resolve();cfg=json.loads(p.read_text())
            db=(p.parent/cfg["db"]).resolve()
            if not db.is_file():raise ValueError("configured risk journal must already exist")
            ct=Contract(**cfg["contract"])
            if ct.symbol in out:raise ValueError("duplicate contract symbol")
            out[ct.symbol]=RiskInstrument(SQLiteRiskBook(db,ct,cfg["start"]))
    except BaseException:
        for b in out.values():b.close()
        raise
    return out
def init_demo(path):
    """Explicit, isolated bootstrap only. Test publisher, not an authenticated production price."""
    from dataclasses import asdict
    p=Path(path);db=p.with_suffix(p.suffix+".sqlite")
    if p.exists() or db.exists():raise ValueError("choose a new regtest config path")
    start=int(time.time());ct=Contract("TEST-PERP","SYNTHETIC:TEST/BTC",funding_interval=86400)
    with SQLiteRiskBook(db,ct,start) as b:
        for a in ("test-maker","test-taker"):b.apply(dict(op="credit",id="demo."+a,account=a,sats=100000,ts=start))
        b.apply(dict(op="index",id="demo.index",ts=start,reference=ct.reference,proof_id="synthetic-test-only",index=10000,impact=10000,published=start))
    with p.open("x") as f:json.dump(dict(db=db.name,start=start,contract=asdict(ct)),f)
