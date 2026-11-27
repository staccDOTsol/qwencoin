"""Local signed mailbox; never handles plaintext, private identities or symmetric keys."""
import argparse
from contextlib import closing
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
import sqlite3
import time
from .wire import *

class Mailbox:
    def __init__(self, path, audience, clock=lambda:int(time.time()), policy=None):
        hx(audience,16);self.audience=audience;self.clock=clock;self.policy=policy
        self.db=sqlite3.connect(str(path),isolation_level=None)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=DELETE")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY,v TEXT);
            CREATE TABLE IF NOT EXISTS request(actor TEXT,nonce TEXT,expires INTEGER,
              PRIMARY KEY(actor,nonce));
            CREATE INDEX IF NOT EXISTS expiry ON request(expires);
            CREATE TABLE IF NOT EXISTS room(room TEXT PRIMARY KEY,epoch INTEGER,statement TEXT);
            CREATE TABLE IF NOT EXISTS member(room TEXT,id TEXT,PRIMARY KEY(room,id));
            CREATE INDEX IF NOT EXISTS bymember ON member(id);
            CREATE TABLE IF NOT EXISTS history(room TEXT,epoch INTEGER,statement TEXT,
              PRIMARY KEY(room,epoch));
            CREATE TABLE IF NOT EXISTS message(seq INTEGER PRIMARY KEY,room TEXT,mid TEXT,envelope TEXT,
              UNIQUE(room,mid));
            CREATE TABLE IF NOT EXISTS delivery(seq INTEGER,recipient TEXT,room TEXT,PRIMARY KEY(seq,recipient));
            CREATE INDEX IF NOT EXISTS inbox ON delivery(recipient,room,seq);
        """)
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('audience',?)",(audience,))
        need(self.db.execute("SELECT v FROM meta WHERE k='audience'").fetchone()[0]==audience,"database_audience_mismatch")
        self.db.execute("INSERT OR IGNORE INTO meta VALUES('timefloor','0')")

    def close(self):self.db.close()

    def _active(self,room):
        row=self.db.execute("SELECT statement FROM room WHERE room=?",(room,)).fetchone()
        return decode(row[0].encode("ascii")) if row else None

    def _member(self,room,actor):
        return self.db.execute("SELECT 1 FROM member WHERE room=? AND id=?",(room,actor)).fetchone() is not None

    def execute(self, r):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            # Preserve a wall-clock floor across restarts so a clock rollback cannot
            # renew already-pruned nonce windows or replay previously accepted requests.
            floor=int(self.db.execute("SELECT v FROM meta WHERE k='timefloor'").fetchone()[0])
            now=max(floor,self.clock())
            t=request(r,self.audience,now)
            actor,nonce=r["actor"],r["nonce"]
            allowed=self.policy() if self.policy else None
            need(allowed is None or actor in allowed,"identity_not_enrolled")
            if now>floor:self.db.execute("UPDATE meta SET v=? WHERE k='timefloor'",(str(now),))
            self.db.execute("DELETE FROM request WHERE expires<?",(now,))
            need(not self.db.execute("SELECT 1 FROM request WHERE actor=? AND nonce=?",(actor,nonce)).fetchone(),"request_replay")
            need(self.db.execute("SELECT count(*) FROM request").fetchone()[0] < 4096,"nonce_capacity")
            need(self.db.execute("SELECT count(*) FROM request WHERE actor=?",(actor,)).fetchone()[0]<96,"request_rate")
            self.db.execute("INSERT INTO request VALUES(?,?,?)",(actor,nonce,t+60))
            # Commit authenticated nonce even when the operation fails. Changes to data roll back.
            self.db.execute("SAVEPOINT operation")
            try:
                out=getattr(self,"_"+r["op"])(actor,r["body"],allowed)
                self.db.execute("RELEASE operation")
            except ProtocolError:
                self.db.execute("ROLLBACK TO operation");self.db.execute("RELEASE operation");self.db.execute("COMMIT");raise
            self.db.execute("COMMIT")
            return out
        except BaseException:
            if self.db.in_transaction:self.db.execute("ROLLBACK")
            raise

    def _membership(self,actor,signed,allowed):
        m,ids=membership(signed);r,ep=m["room"],m["epoch"]
        need(actor==m["owner"],"membership_forbidden")
        self._allowed_roster(m,allowed)
        old=self._active(r)
        if old is None:
            need(ep==1 and m["prev"] is None,"bad_genesis")
            need(self.db.execute("SELECT count(*) FROM room").fetchone()[0]<128,"room_capacity")
        else:
            prev=old["body"]
            need(prev["owner"]==actor and prev["kind"]==m["kind"],"membership_forbidden")
            if old==signed: return {"room":r,"epoch":ep,"membership":h(signed)}
            need(ep==prev["epoch"]+1 and m["prev"]==h(old),"membership_conflict")
        body=enc(signed).decode("ascii")
        self.db.execute("INSERT OR REPLACE INTO room VALUES(?,?,?)",(r,ep,body))
        self.db.execute("INSERT INTO history VALUES(?,?,?)",(r,ep,body))
        self.db.execute("DELETE FROM member WHERE room=?",(r,))
        self.db.executemany("INSERT INTO member VALUES(?,?)",((r,k) for k in ids))
        return {"room":r,"epoch":ep,"membership":h(signed)}

    @staticmethod
    def _allowed_roster(statement,allowed):
        if allowed is not None:
            need(all(allowed.get(c["id"])==c["x"] for c in statement["members"]),"roster_not_enrolled")

    def _send_ready(self,actor,b,allowed):
        fields(b,"room","epoch","membership")
        hx(b["room"],16); number(b["epoch"],1,MAX_EPOCH); hx(b["membership"],32)
        need(self._member(b["room"],actor),"message_forbidden")
        active=self._active(b["room"])
        need(b["epoch"]==active["body"]["epoch"] and b["membership"]==h(active),"stale_membership")
        self._allowed_roster(active["body"],allowed)
        return {"ready":True}

    def _send(self,actor,signed,allowed):
        m,ids=message(signed);r=m["room"]
        need(m["sender"]==actor and self._member(r,actor),"message_forbidden")
        active=self._active(r)
        a=active["body"]
        self._allowed_roster(a,allowed)
        need(m["epoch"]==a["epoch"] and m["membership"]==h(active),"stale_membership")
        need(ids==[c["id"] for c in a["members"]],"wrong_wrap_members")
        raw=enc(signed).decode("ascii")
        previous=self.db.execute("SELECT seq,envelope FROM message WHERE room=? AND mid=?",(r,m["mid"])).fetchone()
        if previous:
            need(previous[1]==raw,"message_conflict");return {"seq":previous[0],"mid":m["mid"]}
        need(self.db.execute("SELECT count(*) FROM message").fetchone()[0]<4096,"message_capacity")
        seq=self.db.execute("INSERT INTO message(room,mid,envelope) VALUES(?,?,?)",(r,m["mid"],raw)).lastrowid
        self.db.executemany("INSERT INTO delivery VALUES(?,?,?)",((seq,k,r) for k in ids))
        return {"seq":seq,"mid":m["mid"]}

    def _rooms(self,actor,body,allowed):
        fields(body)
        rows=self.db.execute("SELECT room.room,epoch FROM room JOIN member ON room.room=member.room WHERE id=? ORDER BY room.room",(actor,))
        return {"rooms":[{"room":r,"epoch":e} for r,e in rows]}

    def _inbox(self,actor,b,allowed):
        fields(b,"room","after","limit","epoch_after")
        r=b["room"]; hx(r,16);after=number(b["after"],0,MAX_CURSOR);n=number(b["limit"],1,16)
        prior=number(b["epoch_after"],0,MAX_EPOCH)
        need(self._member(r,actor),"inbox_forbidden")
        top=self.db.execute("SELECT epoch FROM room WHERE room=?",(r,)).fetchone()[0]
        need(prior<=top,"epoch_rollback")
        rows=self.db.execute("SELECT statement FROM history WHERE room=? AND epoch>? ORDER BY epoch LIMIT 8",(r,prior))
        history=[decode(x[0].encode("ascii")) for x in rows]
        m=[]
        # Complete membership synchronization before returning records from later epochs.
        if prior+len(history)==top:
            msgs=self.db.execute("""SELECT message.seq,envelope FROM delivery JOIN message ON delivery.seq=message.seq
             WHERE recipient=? AND delivery.room=? AND message.seq>? ORDER BY message.seq LIMIT ?""",(actor,r,after,n))
            m=[{"seq":seq,"message":decode(raw.encode("ascii"))} for seq,raw in msgs]
        return {"epoch":top,"history":history,"messages":m,"next":m[-1]["seq"] if m else after}

def bind(box,host="127.0.0.1",port=0):
    need(host=="127.0.0.1","loopback_required")
    root=Path(__file__).with_name("browser")
    asset_types={"/chat":("index.html","text/html; charset=utf-8"),"/chat.js":("chat.js","text/javascript; charset=utf-8"),"/chat.css":("chat.css","text/css; charset=utf-8")}
    frozen_assets={url:((root/file).read_bytes(),ct) for url,(file,ct) in asset_types.items()}
    import hashlib
    asset_hashes={url:hashlib.sha256(raw).hexdigest() for url,(raw,_) in frozen_assets.items()}
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            self.connection.settimeout(4)
        def log_message(self,*_):pass
        def origin(self):
            authority=f"127.0.0.1:{self.server.server_port}"
            need(self.headers.get_all("Host")==[authority],"bad_host")
            vals=self.headers.get_all("Origin") or []
            need(not vals or vals==["http://"+authority],"bad_origin")
        def reply(self,status,out,kind="application/json"):
            try:
                self.send_response(status)
                self.send_header("Content-Type",kind)
                self.send_header("Content-Length",str(len(out)))
                for name,value in (
                    ("Cache-Control","no-store"),("X-Content-Type-Options","nosniff"),
                    ("Referrer-Policy","no-referrer"),("X-Frame-Options","DENY"),
                    ("Cross-Origin-Resource-Policy","same-origin"),
                    ("Content-Security-Policy","default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
                ): self.send_header(name,value)
                self.end_headers();self.wfile.write(out)
            except OSError: pass
        def do_GET(self):
            try:
                self.origin()
                if self.path=="/v1/relay-info":
                    self.reply(200,enc({"audience":box.audience,"protocol":PROTOCOL}));return
                if self.path=="/v1/health":
                    try:
                        if box.policy is not None:box.policy()
                        ok=box.db.execute("PRAGMA quick_check(1)").fetchone()[0]=="ok"
                    except (ProtocolError,sqlite3.Error):ok=False
                    self.reply(200 if ok else 503,enc({"status":"ready" if ok else "unavailable",
                        "mode":"private-stage" if box.policy is not None else "local-dev",
                        "protocol":PROTOCOL,"assets":asset_hashes}));return
                if self.path in frozen_assets:
                    raw,kind=frozen_assets[self.path];self.reply(200,raw,kind);return
            except (ProtocolError,OSError):
                self.reply(400,enc({"error":"bad_request"}));return
            self.reply(404,enc({"error":"not_found"}))
        def do_POST(self):
            try:
                self.origin()
                need(self.path=="/v1/mailbox" and self.headers.get("Transfer-Encoding") is None,"bad_request")
                v=self.headers.get_all("Content-Length") or []
                need(len(v)==1 and len(v[0])<=6 and v[0].isdigit(),"bad_request")
                need(self.headers.get_content_type()=="application/json","bad_request")
                n=number(int(v[0]),1,MAX_BODY);data=self.rfile.read(n);need(len(data)==n,"bad_request")
                result=box.execute(decode(data));status=200
            except ProtocolError as e:
                result={"error":str(e)};status=400
            except sqlite3.Error:
                result={"error":"relay_unavailable"};status=503
            except (OSError,ValueError,TypeError,KeyError,OverflowError,RecursionError):
                result={"error":"bad_request"};status=400
            self.reply(status,enc(result))
    # Intentionally one short-request loopback server; one connection owns the sqlite handle.
    return HTTPServer((host,port),Handler)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--db",required=True);p.add_argument("--audience",required=True,help="random 16-byte lowercase hex deployment ID")
    p.add_argument("--port",type=int,default=0);a=p.parse_args()
    with closing(Mailbox(a.db,a.audience)) as box, bind(box,port=a.port) as server:
        print(server.server_port,flush=True);server.serve_forever()
