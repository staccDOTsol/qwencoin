"""Bounded local ciphertext delivery, paging, restart, offline snapshot, no latency claim."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from e2ee_relay.client import Client,Identity
from e2ee_relay.wire import MAX_TEXT

def main():
    with TemporaryDirectory(prefix="astra-e2ee-load-") as d:
        root=Path(d);state=root/"state"
        with socket.socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        cmd=[sys.executable,"-B","-m","e2ee_relay.stage","--state",str(state)]
        def op(*args):return subprocess.check_output(cmd+list(args),text=True,timeout=12)
        def start():
            proc=subprocess.Popen(cmd+["serve"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
            assert proc.stdout.readline().strip()==f"http://127.0.0.1:{port}/chat"
            return proc
        def stop(p):
            if p.poll() is None:p.terminate()
            out,err=p.communicate(timeout=8);assert p.returncode==0,(out,err)
        op("init","--port",str(port))
        cfg=json.loads((state/"config.json").read_text())
        ia,ib=Identity(),Identity()
        for n,i in enumerate((ia,ib)):
            f=root/f"card-{n}.json";f.write_text(json.dumps(i.contact));op("enroll",str(f))
        p=start()
        try:
            a,b=(Client(i,port,cfg["audience"]) for i in (ia,ib))
            a.trust(ib.contact);b.trust(ia.contact)
            room=secrets.token_hex(16);a.expect(room,ia.id,"dm",peer=ib.id)
            a.set_members(room,[ia.contact,ib.contact]);invite=a.invitation(room)
            b.expect(**invite,peer=ia.id);b.sync(room)
            sent=[]
            for n in range(32):
                prefix=f"private-load-{n}-{secrets.token_hex(10)}-"
                text=prefix+"x"*(MAX_TEXT-len(prefix))
                sent.append((prefix,text,a.send(room,text)["seq"]))
            got=[]
            while page:=b.sync(room,limit=7):got.extend(page)
            assert [(g["text"],g["seq"]) for g in got]==[(t,s) for _,t,s in sent]
            stop(p);op("backup","after-load")
            p=start();b2=Client(ib,port,cfg["audience"]);b2.trust(ia.contact)
            b2.expect(**invite,peer=ia.id)
            readback=[]
            while page:=b2.sync(room,limit=9):readback.extend(page)
            assert [(g["text"],g["seq"]) for g in readback]==[(t,s) for _,t,s in sent]
            for f in (state/"relay.sqlite",state/"snapshots/after-load/relay.sqlite"):
                raw=f.read_bytes();assert all(p.encode() not in raw and t.encode() not in raw for p,t,_ in sent)
                assert b"ciphertext" in raw
            print("32×4 KiB ciphertext load PASS: exact multi-page sequence and verification, restart/readback, no plaintext in live DB or offline backup; scoped bounded test, not capacity benchmark")
        finally:stop(p)
if __name__=="__main__":main()
