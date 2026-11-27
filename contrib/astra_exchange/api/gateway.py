"""Framework-independent local/regtest exchange API. No public-chain adapter."""
from __future__ import annotations
import hashlib, hmac, json, os, re, secrets, sqlite3, stat, threading, time
from collections import deque
from dataclasses import dataclass
from urllib.parse import urlsplit, parse_qsl

from clob import Reject

MAX_BODY = 65536
BASE = "/api/v1/"
USER_OPS = frozenset({"place","amend","cancel","cancel_all","batch_cancel","deadman"})
SCOPES = frozenset({"read","trade"})
TOKEN = re.compile(r"[a-zA-Z0-9_.-]{1,80}\Z")
MAX_I64 = (1 << 63) - 1
def millis(): return time.time_ns() // 1_000_000
def compact(x): return json.dumps(x,separators=(",",":"),sort_keys=True,allow_nan=False).encode("utf-8")

class ApiError(Exception):
    def __init__(self,status,code,message=None):
        super().__init__(message or code)
        self.status,self.code,self.message=status,code,message or code.replace("_"," ")

def need(ok,status,code):
    if not ok: raise ApiError(status,code)

def read_json(body):
    def obj(items):
        out={}
        for k,v in items:
            if k in out: raise ValueError("duplicate key")
            out[k]=v
        return out
    def nofloat(_): raise ValueError("integer or string expected")
    try: return json.loads(body.decode("utf-8"),object_pairs_hook=obj,parse_constant=nofloat,parse_float=nofloat)
    except (UnicodeError,ValueError,RecursionError): raise ApiError(400,"invalid_json") from None

@dataclass(frozen=True)
class Key:
    kid:str
    account:str
    secret:bytes
    scopes:frozenset
    def __post_init__(self):
        if (not TOKEN.fullmatch(self.kid) or not TOKEN.fullmatch(self.account) or
            len(self.secret)!=32 or not self.scopes or not self.scopes<=SCOPES):
            raise ValueError("invalid local key configuration")
    def to_dict(self):
        return {"id":self.kid,"account":self.account,"secret_hex":self.secret.hex(),"scopes":sorted(self.scopes)}

def save_new_key(path,account,scopes=("read","trade")):
    """Create one credential in a new mode-0600 file. Never prints secret."""
    key=Key(secrets.token_hex(12),account,secrets.token_bytes(32),frozenset(scopes))
    with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb") as f:
        f.write(compact(key.to_dict())+b"\n")
    return key

def load_keys(paths):
    out={}
    for path in paths:
        with open(path,"rb") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or (os.name=="posix" and st.st_mode&0o077):
                raise ValueError("credential must be a private regular file (chmod 600)")
            d=json.load(f)
        k=Key(d["id"],d["account"],bytes.fromhex(d["secret_hex"]),frozenset(d["scopes"]))
        if k.kid in out: raise ValueError("duplicate key id")
        out[k.kid]=k
    return out

def signature_headers(key,method,target,body=b"",*,now=None,nonce=None):
    ts=str(millis() if now is None else now)
    nonce=str(time.time_ns() if nonce is None else nonce)
    raw="\n".join(("ASTRA-REGTEST/1",key.kid,method.upper(),target,ts,nonce,hashlib.sha256(body).hexdigest()))
    sig=hmac.new(key.secret,raw.encode("ascii"),hashlib.sha256).hexdigest()
    return {"X-Astra-Key":key.kid,"X-Astra-Time":ts,"X-Astra-Nonce":nonce,"X-Astra-Signature":sig}

class Gateway:
    """keys: key ID -> Key. projection callables accept no user input and return approved public items."""
    mode="regtest"
    def __init__(self,engine,*,keys=None,auth_db=":memory:",clock=millis,projections=None,
                 rate_per_minute=300,skew_ms=30000,max_watch_ms=120000,risks=None):
        self.engine,self.keys,self.clock=engine,dict(keys or {}),clock
        self.projections=dict(projections or {})
        if not set(self.projections)<={"assets","references","contracts"}: raise ValueError("unspecified projection")
        self.rate,self.skew,self.max_watch_ms=rate_per_minute,skew_ms,max_watch_ms
        self.risks=dict(risks or {})
        self.mu=threading.RLock()
        self.window={}
        self.auth=sqlite3.connect(str(auth_db),check_same_thread=False,isolation_level=None)
        self.auth.execute("PRAGMA busy_timeout=10000")
        self.auth.execute("PRAGMA journal_mode=WAL")
        self.auth.execute("PRAGMA synchronous=FULL")
        self.auth.executescript("""
        CREATE TABLE IF NOT EXISTS nonces(k TEXT PRIMARY KEY,n INTEGER NOT NULL);
        CREATE TABLE IF NOT EXISTS rejects(account TEXT,cursor INTEGER,venue TEXT,symbol TEXT,request_id TEXT,code TEXT,message TEXT,
          UNIQUE(account,venue,symbol,request_id,code,message),PRIMARY KEY(account,cursor));
        CREATE TABLE IF NOT EXISTS risk_leases(symbol TEXT,account TEXT,deadline_ms INTEGER,request_id TEXT,
          PRIMARY KEY(symbol,account));
        CREATE TABLE IF NOT EXISTS risk_timer_requests(symbol TEXT,account TEXT,id TEXT,deadline_ms INTEGER,
          PRIMARY KEY(symbol,account,id));
        """)
    def close(self):
        with self.mu: self.auth.close()
    def authenticate(self,method,target,headers,body,scope):
        h={k.lower():v for k,v in headers.items()}; kid=h.get("x-astra-key","")
        k=self.keys.get(kid)
        need(k is not None,401,"authentication_failed")
        ts=h.get("x-astra-time",""); nonce=h.get("x-astra-nonce",""); sig=h.get("x-astra-signature","")
        need(re.fullmatch("[0-9]{1,19}",ts) and re.fullmatch("[1-9][0-9]{0,18}",nonce) and
             re.fullmatch("[a-f0-9]{64}",sig),401,"authentication_failed")
        expected=signature_headers(k,method,target,body,now=ts,nonce=nonce)["X-Astra-Signature"]
        need(hmac.compare_digest(sig,expected),401,"authentication_failed")
        now=self.clock(); n=int(nonce)
        need(abs(int(ts)-now)<=self.skew and n<=MAX_I64,401,"expired_or_invalid_signature")
        need(scope in k.scopes,403,"scope_required")
        with self.mu:
            # One atomic conditional UPSERT in autocommit mode (WAL/FULL).
            # No verifier can observe or accept a nonce before it is durable.
            added=self.auth.execute("INSERT INTO nonces VALUES(?,?) ON CONFLICT(k) DO UPDATE SET n=excluded.n WHERE excluded.n>nonces.n",(kid,n)).rowcount
            need(added==1,409,"nonce_replay")
            # Only authenticated keys get rate buckets. Rejected/expired signatures cannot exhaust another key.
            q=self.window.setdefault(kid,deque()); t=time.monotonic()
            while q and q[0]<=t-60:q.popleft()
            need(len(q)<self.rate,429,"rate_limited");q.append(t)
        return k
    def tick(self):
        """Advance a due account timer before any new command; idle clocks do not grow the ledger."""
        with self.mu:
            now=self.clock()
            due=self.engine.next_deadline_ms()
            for symbol,risk in self.risks.items():
                self.auth.execute("BEGIN IMMEDIATE")
                try:
                    rows=self.auth.execute("SELECT account,request_id FROM risk_leases WHERE symbol=? AND deadline_ms<=? ORDER BY account",(symbol,now)).fetchall()
                    for who,req in rows:
                        # Journal cancellation before clearing the timer. Restart between commits reuses the original command.
                        risk.expire_lease(who,req,now)
                        self.auth.execute("DELETE FROM risk_leases WHERE symbol=? AND account=?",(symbol,who))
                    self.auth.execute("COMMIT")
                except BaseException:
                    self.auth.execute("ROLLBACK");raise
            if due is not None and due<=now:
                return self.engine.execute({"op":"tick","id":"gw-tick:"+str(now),"now_ms":now})
    @staticmethod
    def split(target):
        need(type(target) is str and len(target)<=2048 and target.isascii() and all(32<ord(c)<127 for c in target),400,"invalid_target")
        u=urlsplit(target)
        need(not u.netloc and not u.scheme and not u.fragment and u.path.startswith(BASE),404,"unknown_route")
        try: p=parse_qsl(u.query,strict_parsing=True,max_num_fields=6)
        except ValueError: raise ApiError(400,"invalid_query") from None
        need(len(dict(p))==len(p),400,"duplicate_query")
        return u.path[len(BASE):],dict(p)
    @staticmethod
    def bounds(q):
        need(set(q)<={"after","limit"},400,"unexpected_query")
        a,l=q.get("after","0"),q.get("limit","100")
        need(re.fullmatch("[0-9]{1,19}",a) and re.fullmatch("[0-9]{1,3}",l),400,"invalid_cursor_or_limit")
        a,l=int(a),int(l)
        need(a<=MAX_I64 and 1<=l<=500,400,"invalid_cursor_or_limit")
        return a,l
    def page(self,account,after,limit):
        with self.mu:
            head=self.engine.head(account=account)
            need(after<=head,409,"cursor_ahead_resnapshot")
            # A caught-up subscriber needs no range read. For a nonempty page,
            # cap the range at the sampled head in case a second process appended.
            rows=self.engine.events(after=after,limit=limit,account=account) if after<head else []
            rows=[r for r in rows if r["cursor"]<=head]
            if rows: need(rows[0]["cursor"]==after+1,409,"cursor_expired_resnapshot")
            end=rows[-1]["cursor"] if rows else after
            return {"events":rows,"from_cursor":after,"next_cursor":end,"head_cursor":head,"more":end<head}
    def rejection(self,who,venue,symbol,req,code,message):
        # No supplied command bodies, hashes, secrets, counterparty IDs or arbitrary malformed identifiers are recorded.
        if not (type(req) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,96}",req)):return
        symbol=symbol if type(symbol) is str and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,96}",symbol) else ""
        with self.mu:
            self.auth.execute("""INSERT OR IGNORE INTO rejects(account,cursor,venue,symbol,request_id,code,message)
                SELECT ?,coalesce(max(cursor),0)+1,?,?,?,?,? FROM rejects WHERE account=?""",(who,venue,symbol,req,code,message,who))
    def rejects_page(self,who,a,n):
        with self.mu:
            head=self.auth.execute("SELECT coalesce(max(cursor),0) FROM rejects WHERE account=?",(who,)).fetchone()[0]
            need(a<=head,409,"cursor_ahead_resnapshot")
            rows=self.auth.execute("""SELECT cursor,venue,symbol,request_id,code,message FROM rejects
                WHERE account=? AND cursor>? AND cursor<=? ORDER BY cursor LIMIT ?""",(who,a,head,n)).fetchall()
            events=[{"type":"reject","cursor":i,"venue":v,"symbol":s,"request_id":r,"code":c,"message":m} for i,v,s,r,c,m in rows]
            end=events[-1]["cursor"] if events else a
            return {"events":events,"from_cursor":a,"next_cursor":end,"head_cursor":head,"more":end<head}
    def risk_lease(self,symbol,risk,who,c):
        need(set(c) in ({"id","op","deadline_ms"},{"id","op","deadline_ms","account"}),400,"unexpected_fields")
        need(c.get("account",who)==who,403,"account_mismatch")
        req=c["id"];d=c["deadline_ms"]
        need(type(req) is str and TOKEN.fullmatch(req) and type(d) is int and 0<=d<=MAX_I64,400,"invalid_deadman")
        with self.mu:
            self.auth.execute("BEGIN IMMEDIATE")
            try:
                old=self.auth.execute("SELECT deadline_ms FROM risk_timer_requests WHERE symbol=? AND account=? AND id=?",(symbol,who,req)).fetchone()
                if old is not None:
                    need(old[0]==d,409,"idempotency_conflict")
                else:
                    need(risk.account(who)["position"] is not None,422,"unknown_derivative_account")
                    need(d==0 or self.clock()<d<=self.clock()+self.max_watch_ms,400,"invalid_watch_window")
                    self.auth.execute("DELETE FROM risk_leases WHERE symbol=? AND account=?",(symbol,who))
                    if d:self.auth.execute("INSERT INTO risk_leases VALUES(?,?,?,?)",(symbol,who,d,req))
                    self.auth.execute("INSERT INTO risk_timer_requests VALUES(?,?,?,?)",(symbol,who,req,d))
                self.auth.execute("COMMIT")
            except BaseException:
                self.auth.execute("ROLLBACK");raise
        return {"id":req,"op":"deadman","symbol":symbol,"deadline_ms":d}
    def risk_query(self,q):
        q=dict(q);symbol=q.pop("symbol",None)
        need(type(symbol) is str and bool(symbol),400,"symbol_required")
        risk=self.risks.get(symbol);need(risk is not None,404,"unknown_contract")
        return risk,q
    def dispatch(self,method,target,headers,body=b""):
        try:
            need(type(body) is bytes and len(body)<=MAX_BODY,413,"body_too_large")
            path,q=self.split(target)
            if path.startswith("derivatives/"):
                name=path.split("/",1)[1]
                if name=="instruments" and method=="GET":
                    need(not q and not body,400,"unexpected_query")
                    return 200,{"instruments":[b.metadata() for _,b in sorted(self.risks.items())]}
                risk,params=self.risk_query(q)
                if method=="GET":
                    need(not body,400,"unexpected_body")
                    if name in ("events","private/events"):
                        a,n=self.bounds(params);who=self.authenticate(method,target,headers,body,"read").account if name.startswith("private/") else None
                        return 200,risk.page(who,a,n)
                    need(not params,400,"unexpected_query")
                    if name=="book":return 200,risk.book()
                    if name=="account":
                        who=self.authenticate(method,target,headers,body,"read").account
                        with self.mu:
                            current=self.auth.execute("SELECT deadline_ms FROM risk_leases WHERE symbol=? AND account=?",(q["symbol"],who)).fetchone()
                            return 200,{**risk.account(who),"deadline_ms":current[0] if current else 0}
                if method=="POST" and name=="command":
                    need(not params,400,"unexpected_query");who=self.authenticate(method,target,headers,body,"trade").account
                    c=read_json(body);need(type(c) is dict,400,"object_required")
                    with self.mu:
                        self.tick()
                        if c.get("op")=="deadman": return 200,self.risk_lease(q["symbol"],risk,who,c)
                        try:return 200,risk.command(who,c,self.clock())
                        except ApiError as err:
                            if err.status==422:self.rejection(who,"derivatives",q["symbol"],c.get("id"),err.code,err.message)
                            raise
                raise ApiError(404,"unknown_route")
            if method=="GET":
                need(not body,400,"unexpected_body")
                if path=="private/rejects":
                    a,n=self.bounds(q);who=self.authenticate(method,target,headers,body,"read").account
                    return 200,self.rejects_page(who,a,n)
                if path in ("events","private/events"):
                    a,n=self.bounds(q)
                    k=self.authenticate(method,target,headers,body,"read") if path.startswith("private/") else None
                    return 200,self.page(k.account if k else None,a,n)
                if path=="book":
                    need(set(q)=={"symbol"} and 0<len(q["symbol"])<=96,400,"symbol_required")
                    return 200,self.engine.book(q["symbol"])
                need(not q,400,"unexpected_query")
                if path=="health": return 200,{"mode":"regtest","live":False,"status":"ok"}
                if path=="instruments":return 200,self.engine.instruments()
                if path in ("assets","references","contracts"):
                    f=self.projections.get(path)
                    return 200,{"items":f() if f else [],"configured":f is not None}
                if path=="account":
                    k=self.authenticate(method,target,headers,body,"read")
                    return 200,self.engine.account(k.account)
                raise ApiError(404,"unknown_route")
            need(method=="POST" and path=="command",405,"method_not_allowed")
            need(not q,400,"unexpected_query")
            k=self.authenticate(method,target,headers,body,"trade")
            c=read_json(body);need(type(c) is dict,400,"object_required")
            need(type(c.get("op")) is str and c["op"] in USER_OPS,403,"operation_not_permitted")
            need("account" not in c or c["account"]==k.account,403,"account_mismatch")
            c["account"]=k.account
            with self.mu:
                self.tick()
                if c["op"]=="deadman":
                    d=c.get("deadline_ms")
                    need(type(d) is int and (d==0 or self.clock()<d<=self.clock()+self.max_watch_ms),400,"invalid_watch_window")
                try: receipt=self.engine.execute(c)
                except Reject as err:
                    self.rejection(k.account,"spot",c.get("symbol"),c.get("id"),err.code,err.code.replace("_"," "))
                    raise
                return 200,receipt
        except ApiError as e: return e.status,{"error":{"code":e.code,"message":e.message}}
        except Reject as e: return (404 if e.code=="unknown_symbol" else 422),{"error":{"code":e.code,"message":e.code.replace("_"," ")}}
