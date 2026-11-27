"""Transactional fixed-point spot matcher. All prices are quote atoms per base lot."""
import hashlib
import json
import re
import sqlite3
import threading

MAX = 2**63 - 1
PPM = 1_000_000
HOUSE = "@fees"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./:@-]{0,95}\Z")

class Reject(ValueError):
    """Semantic or format rejection; state was not changed."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)

def need(ok, code):
    if not ok:
        raise Reject(code)

def ident(x, field):
    need(type(x) is str and NAME.fullmatch(x), "invalid_" + field)
    return x

def integer(x, field, lower=1, upper=MAX):
    need(type(x) is int and lower <= x <= upper, "invalid_" + field)
    return x

def bounded(x):
    return integer(x, "arithmetic_range", 0)

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)

def asdict(row):
    return None if row is None else dict(row)

FIELDS = {
  "instrument": ("symbol base quote", "tick_size lot_size min_notional maker_fee_ppm taker_fee_ppm"),
  "credit": ("account asset amount", ""),
  "place": ("account symbol client_order_id side price qty", "tif post_only"),
  "amend": ("account symbol client_order_id", "price qty post_only"),
  "cancel": ("account symbol client_order_id", ""),
  "cancel_all": ("account", "symbol"),
  "batch_cancel": ("account symbol client_order_ids", ""),
  "deadman": ("account deadline_ms", ""),
  "tick": ("now_ms", ""),
  "settle": ("trade_id outcome", ""),
}
USER = {"place","amend","cancel","cancel_all","batch_cancel","deadman"}

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, n INTEGER NOT NULL);
INSERT OR IGNORE INTO meta VALUES ('clock_ms',0);
CREATE TABLE IF NOT EXISTS instruments(symbol TEXT PRIMARY KEY,base TEXT,quote TEXT,tick_size INTEGER,lot_size INTEGER,
 min_notional INTEGER,maker_fee_ppm INTEGER,taker_fee_ppm INTEGER);
CREATE TABLE IF NOT EXISTS balances(account TEXT,asset TEXT,available INTEGER NOT NULL, reserved INTEGER NOT NULL,pending INTEGER NOT NULL,
 PRIMARY KEY(account,asset), CHECK(available>=0 AND reserved>=0 AND pending>=0));
CREATE TABLE IF NOT EXISTS minted(asset TEXT PRIMARY KEY,amount INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS orders(account TEXT,symbol TEXT,oid TEXT, side TEXT, price INTEGER,remaining INTEGER,priority INTEGER,
 status TEXT,filled INTEGER, PRIMARY KEY(account,symbol,oid));
CREATE TABLE IF NOT EXISTS order_requests(account TEXT,symbol TEXT,oid TEXT,payload TEXT,receipt TEXT,PRIMARY KEY(account,symbol,oid));
CREATE INDEX IF NOT EXISTS bids ON orders(symbol,side,status,price DESC,priority);
CREATE INDEX IF NOT EXISTS asks ON orders(symbol,side,status,price ASC,priority);
CREATE TABLE IF NOT EXISTS trades(trade_id TEXT PRIMARY KEY,symbol TEXT,qty INTEGER,price INTEGER,buyer TEXT,seller TEXT,
 buyer_fee INTEGER,seller_fee INTEGER, status TEXT);
CREATE TABLE IF NOT EXISTS deadman(account TEXT PRIMARY KEY,deadline_ms INTEGER);
CREATE TABLE IF NOT EXISTS commands(seq INTEGER PRIMARY KEY,scope TEXT,request_id TEXT,cmd TEXT,receipt TEXT, UNIQUE(scope,request_id));
CREATE TABLE IF NOT EXISTS events(stream TEXT,cursor INTEGER,cmd_seq INTEGER,body TEXT,PRIMARY KEY(stream,cursor));
"""

class Engine:
    """One local SQLite database is the sole sequencer. Startup never creates funds or instruments."""
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(str(path), isolation_level=None, timeout=15, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=15000")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
    def close(self):
        with self.lock: self.db.close()
    def __enter__(self): return self
    def __exit__(self, *args): self.close()
    def q(self, sql, args=()): return self.db.execute(sql, args)
    def one(self, sql, args=()): return self.q(sql,args).fetchone()
    def many(self, sql, args=()): return [dict(r) for r in self.q(sql,args)]
    def _validate(self,c):
        need(type(c) is dict and type(c.get("op")) is str and c["op"] in FIELDS, "unknown_op")
        op = c["op"]; req,opt = [set(s.split()) for s in FIELDS[op]]
        need(req | {"id","op"} <= c.keys() <= req | opt | {"id","op"}, "unexpected_or_missing_fields")
        for f in ("id","symbol","base","quote","account","asset","client_order_id","trade_id"):
            if f in c: ident(c[f],f)
        if "post_only" in c: need(type(c["post_only"]) is bool, "invalid_post_only")
        for f in ("price","qty","amount","tick_size","lot_size","min_notional"):
            if f in c: integer(c[f],f)
        if op=="amend": need("price" in c or "qty" in c, "amend_requires_change")
        for f in ("maker_fee_ppm","taker_fee_ppm"):
            if f in c: integer(c[f],f,0,PPM-1)
        if op=="place":
            need(c["side"] in ("buy","sell"),"invalid_side")
            need(c.get("tif","GTC") in ("GTC","IOC","FOK"),"invalid_tif")
            need(not c.get("post_only") or c.get("tif","GTC")=="GTC","post_only_requires_gtc")
        if op=="batch_cancel":
            ids=c["client_order_ids"]; need(type(ids) is list and 0<len(ids)<=100,"invalid_batch")
            for x in ids: ident(x,"client_order_id")
            need(len(set(ids))==len(ids),"duplicate_batch_id")
        if op=="settle": need(c["outcome"] in ("settled","refunded"),"invalid_outcome")
        for f in ("now_ms","deadline_ms"):
            if f in c: integer(c[f],f,0)

    def execute(self, command):
        """Execute a trusted command, not an HTTP auth boundary. Admin operations must not be publicly exposed."""
        self._validate(command)
        raw=canonical(command); c=json.loads(raw); op=c["op"]
        scope=c["account"] if op in USER else "@admin"
        with self.lock:
            self.q("BEGIN IMMEDIATE")
            try:
                prev=self.one("SELECT cmd,receipt FROM commands WHERE scope=? AND request_id=?", (scope,c["id"]))
                if prev:
                    need(prev["cmd"]==raw,"idempotency_conflict")
                    out=json.loads(prev["receipt"])
                else:
                    self.seq=self.one("SELECT coalesce(max(seq),0)+1 FROM commands")[0]
                    self.ordinal=0; self.visible=[]; self.caller=scope
                    orig=None
                    if op=="place":
                        key=(scope,c["symbol"],c["client_order_id"])
                        payload=canonical({**{"post_only":False,"tif":"GTC"},**{k:v for k,v in c.items() if k!="id"}})
                        orig=self.one("SELECT payload,receipt FROM order_requests WHERE account=? AND symbol=? AND oid=?", key)
                    if orig:
                        need(orig["payload"]==payload,"client_order_id_conflict")
                        out=json.loads(orig["receipt"])
                    else:
                        result=getattr(self,"_"+op)(c) or {}
                        out={"seq":self.seq,"events":self.visible,**result}
                        if op=="place":
                            self.q("INSERT INTO order_requests VALUES(?,?,?,?,?)",(*key,payload,canonical(out)))
                    self.q("INSERT INTO commands VALUES(?,?,?,?,?)",(self.seq,scope,c["id"],raw,canonical(out)))
                self.q("COMMIT"); return out
            except BaseException:
                self.q("ROLLBACK"); raise

    def emit(self,stream,kind,**data):
        cur=self.one("SELECT coalesce(max(cursor),0)+1 FROM events WHERE stream=?",(stream,))[0]
        e={"cursor":cur,"stream":stream,"seq":self.seq,"type":kind,**data}
        self.q("INSERT INTO events VALUES(?,?,?,?)",(stream,cur,self.seq,canonical(e)))
        if stream in ("@public",self.caller): self.visible.append(e)
    def inst(self,s):
        i=self.one("SELECT * FROM instruments WHERE symbol=?",(s,)); need(i is not None,"unknown_symbol"); return i
    def _instrument(self,c):
        need(c["base"]!=c["quote"],"identical_assets")
        need(not self.one("SELECT 1 FROM instruments WHERE symbol=?",(c["symbol"],)), "symbol_exists")
        self.q("INSERT INTO instruments VALUES(?,?,?,?,?,?,?,?)",tuple(c.get(k,1) for k in
            ("symbol","base","quote","tick_size","lot_size","min_notional"))+(c.get("maker_fee_ppm",0),c.get("taker_fee_ppm",0)))
        self.emit("@public","instrument",**dict(self.inst(c["symbol"])))
    def move(self,a,asset,av=0,rs=0,pd=0):
        if not (av or rs or pd): return
        row=self.one("SELECT available,reserved,pending FROM balances WHERE account=? AND asset=?",(a,asset))
        before=tuple(row) if row else (0,0,0)
        after=tuple(b+d for b,d in zip(before,(av,rs,pd)))
        need(after[0]>=0,"insufficient_available")
        if min(after[1:])<0: raise RuntimeError("internal negative reserve or pending")
        for n in after: bounded(n)
        self.q("INSERT OR REPLACE INTO balances VALUES(?,?,?,?,?)",(a,asset,*after))
        self.emit(a,"balance",asset=asset,available=after[0],reserved=after[1],pending=after[2])
    def _credit(self,c):
        a=c["asset"]; old=self.one("SELECT amount FROM minted WHERE asset=?",(a,))
        n=bounded((old[0] if old else 0)+c["amount"])
        self.q("INSERT OR REPLACE INTO minted VALUES(?,?)",(a,n))
        self.move(c["account"],a,av=c["amount"])
    def reserve_amt(self,i,side,price,qty):
        if side=="sell": return bounded(qty*i["lot_size"])
        total=bounded(price*qty); ppm=max(i["maker_fee_ppm"],i["taker_fee_ppm"])
        return bounded(total+(total*ppm+PPM-1)//PPM)
    def setreserve(self,i,o,old,new):
        dif=new-old
        self.move(o["account"], i["quote"] if o["side"]=="buy" else i["base"], av=-dif,rs=dif)
    def _ord(self,a,s,oid):
        return asdict(self.one("SELECT * FROM orders WHERE account=? AND symbol=? AND oid=?",(a,s,oid)))
    def resting(self,c):
        o=self._ord(c["account"],c["symbol"],c["client_order_id"])
        need(o is not None and o["status"]=="open","order_not_open"); return o
    def write_order(self,o):
        self.q("""INSERT OR REPLACE INTO orders VALUES(:account,:symbol,:oid,:side,:price,:remaining,:priority,:status,:filled)""",o)
    def notify_order(self,o,reason):
        self.emit(o["account"],"order",**o,reason=reason)
    def level(self,s,side,p):
        r=self.one("SELECT coalesce(sum(remaining),0) FROM orders WHERE symbol=? AND side=? AND price=? AND status='open'",(s,side,p))
        self.emit("@public","level",symbol=s,side=side,price=p,qty=r[0])
    def candidates(self,o):
        if o["side"]=="buy": side,cut,way="sell","<=","ASC"
        else: side,cut,way="buy",">=","DESC"
        return self.q(f"SELECT * FROM orders WHERE symbol=? AND side=? AND status='open' AND price {cut} ? ORDER BY price {way},priority",
                      (o["symbol"],side,o["price"]))
    def checkmatch(self,o,tif,post):
        if post: need(self.candidates(o).fetchone() is None,"post_only_would_cross")
        if tif=="FOK":
            left=o["remaining"]
            for m in self.candidates(o):
                if m["account"]==o["account"]: break
                left-=m["remaining"]
                if left<=0: break
            need(left<=0,"fok_unfilled")
    def admissible(self,i,p,q):
        need(p%i["tick_size"]==0,"off_tick")
        need(bounded(p*q)>=i["min_notional"],"below_min_notional")
        bounded(q*i["lot_size"])
    def _place(self,c):
        i=self.inst(c["symbol"]); a=c["account"]; side=c["side"]; p=c["price"]; qty=c["qty"]; oid=c["client_order_id"]
        need(not self._ord(a,c["symbol"],oid),"client_order_id_exists")
        self.admissible(i,p,qty)
        o=dict(account=a,symbol=i["symbol"],oid=oid,side=side,price=p,remaining=qty,priority=self.seq,status="incoming",filled=0)
        tif=c.get("tif","GTC")
        self.checkmatch(o,tif,c.get("post_only",False))
        self.setreserve(i,o,0,self.reserve_amt(i,side,p,qty))
        self.notify_order(o,"accepted")
        self.match(i,o,tif)
        return {"order":o}
    def match(self,i,o,tif):
        reason="resting"
        while o["remaining"]:
            r=self.candidates(o).fetchone()
            if not r: break
            m=dict(r)
            if m["account"]==o["account"]:
                reason="self_trade_prevented"; break
            self.fill(i,o,m)
        if not o["remaining"]:
            o["status"]="filled"; reason="filled"
        elif tif in ("IOC","FOK") or reason=="self_trade_prevented":
            if tif=="FOK": raise RuntimeError("failed FOK invariant")
            if reason!="self_trade_prevented": reason="ioc_remainder"
            self.setreserve(i,o,self.reserve_amt(i,o["side"],o["price"],o["remaining"]),0)
            o["status"]="canceled"
        else: o["status"]="open"
        self.write_order(o); self.notify_order(o,reason)
        if o["status"]=="open": self.level(o["symbol"],o["side"],o["price"])
    def fill(self,i,t,m):
        n=min(t["remaining"],m["remaining"]); price=m["price"]; gross=bounded(price*n); units=n*i["lot_size"]
        buyer,seller=(t,m) if t["side"]=="buy" else (m,t)
        bf=gross*i["taker_fee_ppm" if buyer is t else "maker_fee_ppm"]//PPM
        sf=gross*i["maker_fee_ppm" if buyer is t else "taker_fee_ppm"]//PPM
        free=self.reserve_amt(i,"buy",buyer["price"],buyer["remaining"])-self.reserve_amt(i,"buy",buyer["price"],buyer["remaining"]-n)
        assert free>=gross+bf
        self.move(buyer["account"],i["quote"],av=free-gross-bf,rs=-free)
        self.move(seller["account"],i["base"],rs=-units)
        self.move(buyer["account"],i["base"],pd=units)
        self.move(seller["account"],i["quote"],pd=gross-sf)
        self.move(HOUSE,i["quote"],pd=bf+sf)
        self.ordinal+=1; tid=f"{self.seq}:{self.ordinal}"
        self.q("INSERT INTO trades VALUES(?,?,?,?,?,?,?,?,?)",(tid,i["symbol"],n,price,buyer["account"],seller["account"],bf,sf,"pending"))
        for o in (m,t):
            o["remaining"]-=n; o["filled"]+=n
            self.emit(o["account"],"fill",trade_id=tid,symbol=i["symbol"],client_order_id=o["oid"],price=price,qty=n,
                      remaining=o["remaining"],side=o["side"],fee=bf if o is buyer else sf,settlement="pending")
        if not m["remaining"]: m["status"]="filled"
        self.write_order(m); self.notify_order(m,"maker_fill")
        self.emit("@public","trade",trade_id=tid,symbol=i["symbol"],price=price,qty=n,taker_side=t["side"])
        self.level(i["symbol"],m["side"],price)
    def _amend(self,c):
        i=self.inst(c["symbol"]); o=self.resting(c)
        oldp,oldq=o["price"],o["remaining"]; p,q=c.get("price",oldp),c.get("qty",oldq)
        if (p,q)==(oldp,oldq): return {"order":o}
        if p==oldp and q<oldq:
            # An existing partial lot may already rest below min_notional; reductions are allowed.
            self.setreserve(i,o,self.reserve_amt(i,o["side"],oldp,oldq),self.reserve_amt(i,o["side"],p,q))
            o["remaining"]=q; self.write_order(o); self.notify_order(o,"reduced_priority_retained"); self.level(i["symbol"],o["side"],p)
        else:
            self.admissible(i,p,q)
            o.update(price=p,remaining=q,priority=self.seq,status="incoming")
            self.write_order(o)  # removes old displayed level in the same transaction
            self.checkmatch(o,"GTC",c.get("post_only",False))
            self.setreserve(i,o,self.reserve_amt(i,o["side"],oldp,oldq),self.reserve_amt(i,o["side"],p,q))
            self.level(i["symbol"],o["side"],oldp); self.match(i,o,"GTC")
        return {"order":o}
    def cancel_order(self,o,reason):
        i=self.inst(o["symbol"])
        self.setreserve(i,o,self.reserve_amt(i,o["side"],o["price"],o["remaining"]),0)
        o["status"]="canceled"; self.write_order(o); self.notify_order(o,reason); self.level(o["symbol"],o["side"],o["price"])
    def _cancel(self,c):
        o=self.resting(c); self.cancel_order(o,"client_cancel"); return {"order":o}
    def _cancel_all(self,c):
        if "symbol" in c: self.inst(c["symbol"])
        args=(c["account"],); cond=""
        if "symbol" in c: cond=" AND symbol=?"; args+=(c["symbol"],)
        rows=self.many("SELECT * FROM orders WHERE account=? AND status='open'"+cond+" ORDER BY priority",args)
        for o in rows: self.cancel_order(o,"cancel_all")
        return {"canceled":len(rows)}
    def _batch_cancel(self,c):
        rows=[self.resting({**c,"client_order_id":x}) for x in c["client_order_ids"]]
        for o in rows: self.cancel_order(o,"batch_cancel")
        return {"canceled":len(rows)}
    def _deadman(self,c):
        now=self.one("SELECT n FROM meta WHERE k='clock_ms'")[0]; dl=c["deadline_ms"]
        need(dl==0 or dl>now,"deadline_already_expired")
        self.q("INSERT OR REPLACE INTO deadman VALUES(?,?)",(c["account"],dl)); self.emit(c["account"],"deadman",deadline_ms=dl)
    def _tick(self,c):
        n=c["now_ms"]; old=self.one("SELECT n FROM meta WHERE k='clock_ms'")[0]; need(n>=old,"clock_regression")
        self.q("UPDATE meta SET n=? WHERE k='clock_ms'",(n,))
        for row in list(self.q("SELECT * FROM deadman WHERE deadline_ms>0 AND deadline_ms<=? ORDER BY account",(n,))):
            a=row["account"]
            for o in self.many("SELECT * FROM orders WHERE account=? AND status='open' ORDER BY priority",(a,)): self.cancel_order(o,"deadman_expired")
            self.q("DELETE FROM deadman WHERE account=?",(a,)); self.emit(a,"deadman_expired",now_ms=n)
    def _settle(self,c):
        t=self.one("SELECT * FROM trades WHERE trade_id=?",(c["trade_id"],)); need(t is not None,"unknown_trade")
        outcome=c["outcome"]
        if t["status"]==outcome: return {"trade_id":c["trade_id"],"status":outcome}
        need(t["status"]=="pending","terminal_settlement_conflict")
        i=self.inst(t["symbol"]); b=t["buyer"]; s=t["seller"]; v=t["qty"]*i["lot_size"]; gross=t["qty"]*t["price"]
        bf,sf=t["buyer_fee"],t["seller_fee"]
        for a,asset,n in ((b,i["base"],v),(s,i["quote"],gross-sf),(HOUSE,i["quote"],bf+sf)):
            self.move(a,asset,av=n if outcome=="settled" else 0,pd=-n)
        if outcome=="refunded":
            self.move(s,i["base"],av=v); self.move(b,i["quote"],av=gross+bf)
        self.q("UPDATE trades SET status=? WHERE trade_id=?",(outcome,c["trade_id"]))
        for a in (b,s): self.emit(a,"settlement",trade_id=c["trade_id"],status=outcome)
        return {"trade_id":c["trade_id"],"status":outcome}
    def _read(self,fn):
        """One consistent snapshot, including between processes using the same SQLite database."""
        with self.lock:
            self.q("BEGIN")
            try:
                val=fn(); self.q("COMMIT"); return val
            except BaseException:
                self.q("ROLLBACK"); raise
    def _seq(self):
        return self.one("SELECT coalesce(max(seq),0) FROM commands")[0]
    def _cursor(self,a):
        return self.one("SELECT coalesce(max(cursor),0) FROM events WHERE stream=?",(a,))[0]
    def book(self,symbol):
        ident(symbol,"symbol")
        def read():
            self.inst(symbol)
            def side(s,sort):
                return [list(r) for r in self.q("SELECT price,sum(remaining) FROM orders WHERE symbol=? AND side=? AND status='open' GROUP BY price ORDER BY price "+sort,(symbol,s))]
            return {"symbol":symbol,"bids":side("buy","DESC"),"asks":side("sell","ASC"),"seq":self._seq(),"cursor":self._cursor("@public")}
        return self._read(read)
    def instruments(self):
        return self._read(lambda:{"instruments":self.many("SELECT * FROM instruments ORDER BY symbol"),"seq":self._seq(),"cursor":self._cursor("@public")})
    def head(self,account=None):
        a="@public" if account is None else ident(account,"account")
        return self._read(lambda:self._cursor(a))
    def next_deadline_ms(self):
        return self._read(lambda:self.one("SELECT min(deadline_ms) FROM deadman WHERE deadline_ms>0")[0])
    def settlement_claim(self,trade_id):
        """Trusted settlement-adapter query; not a public route."""
        ident(trade_id,"trade_id")
        def read():
            r=self.one("SELECT t.*,i.base,i.quote,i.lot_size FROM trades t JOIN instruments i ON i.symbol=t.symbol WHERE trade_id=?",(trade_id,))
            need(r is not None,"unknown_trade"); return dict(r)
        return self._read(read)
    def account(self,account):
        a=ident(account,"account")
        def read():
            b=self.many("SELECT asset,available,reserved,pending FROM balances WHERE account=? ORDER BY asset",(a,))
            t=self.many("""SELECT trade_id,symbol,qty,price,CASE WHEN buyer=? THEN 'buy' ELSE 'sell' END AS side,
              CASE WHEN buyer=? THEN buyer_fee ELSE seller_fee END AS fee,status FROM trades WHERE buyer=? OR seller=? ORDER BY rowid""",(a,a,a,a))
            return {"account":a,"balances":{r.pop("asset"):r for r in b},"orders":self.many("SELECT * FROM orders WHERE account=? ORDER BY priority",(a,)),
                    "trades":t,"seq":self._seq(),"cursor":self._cursor(a)}
        return self._read(read)
    def events(self,after=0,limit=100,account=None):
        a="@public" if account is None else ident(account,"account")
        integer(after,"after",0); integer(limit,"limit",1,1000)
        return self._read(lambda:[json.loads(r[0]) for r in self.q("SELECT body FROM events WHERE stream=? AND cursor>? ORDER BY cursor LIMIT ?",(a,after,limit))])
    def _digest(self):
        h=hashlib.sha256()
        for tab,order in (("meta","k"),("commands","seq"),("instruments","symbol"),("balances","account,asset"),("minted","asset"),
                          ("orders","account,symbol,oid"),("order_requests","account,symbol,oid"),("trades","trade_id"),("deadman","account"),("events","stream,cursor")):
            h.update((tab+"\n").encode())
            for r in self.q("SELECT * FROM "+tab+" ORDER BY "+order):
                h.update((canonical(list(r))+"\n").encode())
        return h.hexdigest()
    def state_hash(self): return self._read(self._digest)
    def verify_replay(self):
        expected,commands=self._read(lambda:(self._digest(),[json.loads(r[0]) for r in self.q("SELECT cmd FROM commands ORDER BY seq")]))
        with Engine(":memory:") as copy:
            for c in commands: copy.execute(c)
            return expected==copy.state_hash()
    def audit(self):
        """Independently reconcile simulated issuance, open reservations, and unsettled claims."""
        def run():
            rs={}; pd={}; have={}
            def add(d,k,n): d[k]=d.get(k,0)+n
            for o in self.q("SELECT * FROM orders WHERE status='open'"):
                i=self.inst(o["symbol"]); add(rs,(o["account"],i["quote"] if o["side"]=="buy" else i["base"]),self.reserve_amt(i,o["side"],o["price"],o["remaining"]))
            for t in self.q("SELECT * FROM trades WHERE status='pending'"):
                i=self.inst(t["symbol"]); v=t["qty"]*t["price"]
                add(pd,(t["buyer"],i["base"]),t["qty"]*i["lot_size"])
                add(pd,(t["seller"],i["quote"]),v-t["seller_fee"]); add(pd,(HOUSE,i["quote"]),t["buyer_fee"]+t["seller_fee"])
            for b in self.q("SELECT * FROM balances"):
                k=(b["account"],b["asset"])
                if rs.pop(k,0)!=b["reserved"] or pd.pop(k,0)!=b["pending"]: raise RuntimeError("ledger claim mismatch")
                add(have,b["asset"],sum(b[x] for x in ("available","reserved","pending")))
            minted=dict(self.q("SELECT asset,amount FROM minted"))
            if any(rs.values()) or any(pd.values()) or {k:v for k,v in have.items() if v}!=minted:
                raise RuntimeError("issuance mismatch")
            return {"ok":True,"issued":minted,"seq":self._seq()}
        return self._read(run)
