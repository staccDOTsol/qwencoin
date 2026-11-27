"""Non-mutating loopback Messages preview using the exact v8 source and gated handoff."""
from __future__ import annotations
import argparse
import hashlib
from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import subprocess
import types
from urllib.parse import urlsplit
from .stage import status,config,owned
from .wire import need,number

BASE_REV="33f3f426b4424e0b308ac7f605c5c143f91e4487"
BASE_WEB="63bbabdc866ba0f75250de93dd3cd9701f49867b"
MESSAGE_LINE='    body = top + f"<div class=x-dm-wrap><div class=x-dm-list>{items_html}</div><div class=x-dm-pane>{pane_html}</div></div>"'

def baseline(root):
    def git(*argv):
        return subprocess.check_output(["git","-C",str(root),*argv],timeout=5,stderr=subprocess.DEVNULL)
    need(git("rev-parse","HEAD").strip().decode()==BASE_REV,"preview requires the exact v8 checkout")
    need(not git("status","--porcelain=v1","--untracked-files=all"),"preview requires a clean v8 checkout")
    code=git("show",BASE_REV+":tools/web.py")
    need(hashlib.sha1(f"blob {len(code)}\0".encode()+code).hexdigest()==BASE_WEB,"v8 source fingerprint mismatch")
    return code.decode("utf-8")

def make_handler(root,stage=None):
    code=baseline(root)
    local_config=None
    if stage is not None:
        owned(stage,dir=True)
        status(stage)
        local_config=config(stage)
        p=number(local_config["port"],1024,65535)
        link=("<div class=x-pad id=astra-local-chat>"
              f"<a class='x-pill-sm blue' href='http://127.0.0.1:{p}/chat' rel='noreferrer noopener'>Private chat (local stage)</a> "
              "<span class=dim>Separate keys. No inscriptions.</span></div>")
        need(code.count(MESSAGE_LINE)==1,"pinned Messages anchor missing")
        code=code.replace(MESSAGE_LINE,MESSAGE_LINE+"\n    if mode == 'e2ee':\n        body = top + "+repr(link)+" + body[len(top):]")
    name=types.ModuleType("v8_messages_preview")
    name.__file__=str(root/"tools/web.py")
    os.environ["FUN"]="0"
    exec(compile(code,name.__file__,"exec"),name.__dict__)
    # Use the same SHA256 output via the standard library, without any graph worker/RPC.
    from graph import modelhash
    modelhash.sha256=lambda data: hashlib.sha256(data).digest()
    class Handler(name.Handler):
        def log_message(self,*_):pass
        def _allow(self):
            authority=f"127.0.0.1:{self.server.server_port}"
            return (self.client_address[0]=="127.0.0.1"
                    and self.headers.get_all("Host")==[authority]
                    and not any(k.lower() in ("forwarded","x-forwarded-for","x-forwarded-host","cf-connecting-ip")
                                for k in self.headers.keys()))
        def do_GET(self):
            if not self._allow():self.close_connection=True;return self.send(403,"Local browser only","text/plain")
            url=urlsplit(self.path)
            if url.path!="/graph/messages":return self.send(404,"Messages preview only","text/plain")
            return super().do_GET()
        do_HEAD=do_GET
        def do_POST(self):
            self.close_connection=True
            return self.send(405,"No mutating request supported","text/plain")
    g=Handler.graph=name.Graph(1);g.chain={}
    g.snap={"posts":[],"post":{},"threads":[],"identities":{},"status":{}}
    return Handler

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--v8",type=Path,required=True,help=f"pristine checkout at {BASE_REV}")
    p.add_argument("--stage-state",type=Path,help="optional private stage, disabled by default")
    p.add_argument("--port",type=int,default=9848)
    a=p.parse_args();number(a.port,0,65535)
    with ThreadingHTTPServer(("127.0.0.1",a.port),make_handler(a.v8.resolve(),a.stage_state)) as web:
        print(f"http://127.0.0.1:{web.server_port}/graph/messages?type=e2ee",flush=True)
        try:web.serve_forever()
        except KeyboardInterrupt:pass
if __name__=="__main__":main()
