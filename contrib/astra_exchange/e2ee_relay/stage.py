"""Private staging operator CLI. Local only, no public bind or production credentials."""
from __future__ import annotations
import argparse
from contextlib import closing,contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import stat
import sys
from tempfile import TemporaryDirectory
from .relay import Mailbox,bind
from .wire import PROTOCOL,ProtocolError,card,decode,enc,fields,hx,need,number

CONFIG="config.json"
POLICY="contacts.json"
DB="relay.sqlite"
MAX_POLICY=64

def owned(path,dir=False):
    try:s=path.lstat()
    except FileNotFoundError as e: raise ProtocolError(f"missing {path.name}") from e
    kind=stat.S_ISDIR if dir else stat.S_ISREG
    need(kind(s.st_mode) and s.st_uid==os.geteuid() and not s.st_mode&0o077,
         f"{path.name} must be privately owned and not a symlink")
    if not dir:need(s.st_nlink==1,f"{path.name} must not be hard linked")
    return path

def private_read(path,limit):
    owned(path)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"rb") as file:
        out=file.read(limit+1)
        need(len(out)<=limit,"staging document too large");return out

def fsync_dir(path):
    fd=os.open(path,os.O_DIRECTORY|os.O_RDONLY)
    try:os.fsync(fd)
    finally:os.close(fd)

def atomic_json(path,value):
    raw=enc(value)+b"\n";temp=path.parent/("."+path.name+"-"+secrets.token_hex(8))
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    try:
        with os.fdopen(fd,"wb") as f:f.write(raw);f.flush();os.fsync(f.fileno())
        os.replace(temp,path);fsync_dir(path.parent)
    finally:
        if temp.exists():temp.unlink()

@contextmanager
def lock(root,name):
    path=root/name
    if path.exists():owned(path)
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW,0o600)
    try:
        try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError as exc:raise ProtocolError("staging process or other operator command active") from exc
        yield
    finally:os.close(fd)

def config(root):
    c=decode(private_read(root/CONFIG,2048));fields(c,"protocol","audience","port")
    need(c["protocol"]==PROTOCOL,"incompatible staging protocol"); hx(c["audience"],16);number(c["port"],1024,65535)
    return c

def contacts(root):
    dot=decode(private_read(root/POLICY,32768));fields(dot,"contacts")
    values=dot["contacts"];need(type(values) is list and len(values)<=MAX_POLICY,"invalid staging roster")
    for c in values:card(c)
    ids=[c["id"] for c in values]
    need(ids==sorted(set(ids)) and len({c["x"] for c in values})==len(ids),"duplicate enrollment")
    return values

def policy(root):
    try:return {c["id"]:c["x"] for c in contacts(root)}
    except (OSError,ValueError,TypeError,RecursionError) as e:raise ProtocolError("staging_policy_unavailable") from e

def init(root,port):
    number(port,1024,65535)
    if not root.exists():root.mkdir(mode=0o700,parents=False)
    owned(root,dir=True)
    with lock(root,".admin.lock"):
        need(not any(p.name!=".admin.lock" for p in root.iterdir()),"staging directory is not empty")
        atomic_json(root/CONFIG,{"protocol":PROTOCOL,"audience":secrets.token_hex(16),"port":port})
        atomic_json(root/POLICY,{"contacts":[]})
        with closing(Mailbox(root/DB,config(root)["audience"],policy=lambda:policy(root))) as box:
            assert box.db.execute("PRAGMA quick_check(1)").fetchone()[0]=="ok"
        fsync_dir(root)

def enroll(root,file):
    with lock(root,".admin.lock"):
        with file.open("rb") as inp:raw=inp.read(1025)
        need(len(raw)<=1024,"contact card exceeds limit")
        c=decode(raw);w=card(c);entries={x["id"]:x for x in contacts(root)}
        need(w not in entries or entries[w]==c,"identity appeared with a different contact key; stage needs operator intervention")
        need(len(entries)<MAX_POLICY or w in entries,"private staging roster full")
        need(all(p["x"]!=c["x"] or k==w for k,p in entries.items()),"encryption key already enrolled")
        entries[w]=c;atomic_json(root/POLICY,{"contacts":[entries[k] for k in sorted(entries)]})

def revoke(root,w):
    hx(w,32)
    with lock(root,".admin.lock"):
        old=contacts(root);new=[x for x in old if x["id"]!=w]
        need(len(old)!=len(new),"identity is not enrolled");atomic_json(root/POLICY,{"contacts":new})

def serve(root):
    c=config(root);owned(root/DB);policy(root)
    with lock(root,".relay.lock"),closing(Mailbox(root/DB,c["audience"],policy=lambda:policy(root))) as box,bind(box,port=c["port"]) as server:
        signal.signal(signal.SIGTERM,lambda *_:signal.raise_signal(signal.SIGINT))
        print(f"http://127.0.0.1:{c['port']}/chat",flush=True)
        try:server.serve_forever(poll_interval=0.25)
        except KeyboardInterrupt:pass

def status(root):
    c=config(root)
    conn=http.client.HTTPConnection("127.0.0.1",c["port"],timeout=5)
    try:
        conn.request("GET","/v1/relay-info");r=conn.getresponse();data=decode(r.read(4096))
        need(r.status==200 and data=={"audience":c["audience"],"protocol":PROTOCOL},"incorrect relay audience")
        conn.request("GET","/v1/health");r=conn.getresponse();data=decode(r.read(4096))
        need(r.status==200 and data.get("status")=="ready" and data.get("mode")=="private-stage","relay not ready")
        assets=data["assets"]
        source=Path(__file__).with_name("browser")
        want={url:hashlib.sha256((source/filename).read_bytes()).hexdigest()
              for url,filename in (("/chat","index.html"),("/chat.js","chat.js"),("/chat.css","chat.css"))}
        need(assets==want,"incorrect staging build")
        for path,digest in assets.items():
            hx(digest,32);conn.request("GET",path);r=conn.getresponse()
            need(r.status==200 and hashlib.sha256(r.read(1_000_000)).hexdigest()==digest,"asset integrity mismatch")
        return {"url":f"http://127.0.0.1:{c['port']}/chat",**data}
    finally:conn.close()

def backup(root,name):
    need(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,59}",name) is not None,"invalid snapshot name")
    # Strict maintenance window: no producer and no policy update. Snapshots are offline evidence, not rollback input.
    with lock(root,".relay.lock"),lock(root,".admin.lock"):
        config(root);policy(root);owned(root/DB)
        dest=root/"snapshots"
        if not dest.exists():dest.mkdir(mode=0o700)
        owned(dest,dir=True);final=dest/name;need(not final.exists(),"snapshot name already used")
        with TemporaryDirectory(prefix=".snapshot-",dir=dest) as tmp:
            t=Path(tmp)
            with closing(sqlite3.connect((root/DB).as_uri()+"?mode=ro",uri=True)) as source:
                with closing(sqlite3.connect(t/DB)) as target:
                    source.backup(target);need(target.execute("PRAGMA quick_check(1)").fetchone()[0]=="ok","snapshot DB malformed")
            atomic_json(t/CONFIG,config(root));atomic_json(t/POLICY,{"contacts":contacts(root)})
            files={p:hashlib.sha256(private_read(t/p,128_000_000)).hexdigest() for p in (CONFIG,POLICY,DB)}
            atomic_json(t/"manifest.json",{"format":"astra-e2ee-offline-snapshot-1","files":files})
            fsync_dir(t);os.rename(t,final);fsync_dir(dest)
        return final

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--state",required=True,type=Path,help="dedicated 0700 directory")
    sub=p.add_subparsers(dest="op",required=True)
    sub.add_parser("init").add_argument("--port",type=int,default=9847)
    sub.add_parser("serve");sub.add_parser("status")
    sub.add_parser("enroll").add_argument("card",type=Path,help="participant public contact card JSON, preverified out of band")
    sub.add_parser("revoke").add_argument("identity",help="authenticated participant's 64-char lowercase Ed25519 public hex")
    sub.add_parser("backup").add_argument("name")
    a=p.parse_args()
    os.umask(0o077)
    try:
        if a.op!="init":owned(a.state,dir=True)
        root=a.state.absolute()
        if a.op=="init":init(root,a.port);print("Private staging initialized with no enrolled identities")
        elif a.op=="enroll":enroll(root,a.card);print("Public contact card enrolled")
        elif a.op=="revoke":revoke(root,a.identity);print("Identity revoked; affected rooms need a new signed roster before sending")
        elif a.op=="serve":serve(root)
        elif a.op=="status":print(json.dumps(status(root),sort_keys=True))
        elif a.op=="backup":print(f"Created offline snapshot {backup(root,a.name).name}")
    except (OSError,ValueError,TypeError,sqlite3.Error,http.client.HTTPException) as e:
        print(f"Staging command failed: {e}",file=sys.stderr);return 2
    return 0
if __name__=="__main__":raise SystemExit(main())
