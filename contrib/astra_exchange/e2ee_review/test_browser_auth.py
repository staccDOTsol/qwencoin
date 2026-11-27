"""Normal offline v8 fixture in isolated Chromium client contexts, no live writes.
Run from exchange-astra: python -B e2ee_review/test_browser_auth.py [--baseline]
"""
import argparse
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
import os
from pathlib import Path
import shutil
import subprocess
import threading
import types
from unittest.mock import patch
from playwright.sync_api import sync_playwright
from patch_auth import patch as harden

ROOT = Path(__file__).resolve().parents[1]/".inputs/v8-clean"
E2EE = "/graph/messages?type=e2ee"

@contextmanager
def serve(graph, baseline):
    # The Python use of this exact __file__ resolves only v8 dependencies. Nothing is written to the source.
    git = lambda *cmd: subprocess.check_output(["git","-C",str(ROOT),*cmd],text=True)
    assert git("rev-parse","HEAD").strip()=="33f3f426b4424e0b308ac7f605c5c143f91e4487"
    source = git("show","HEAD:tools/web.py")
    web = types.ModuleType("e2ee_test_web")
    web.__file__ = str(ROOT/"tools/web.py")
    os.environ["FUN"]="0"
    exec(compile(source if baseline else harden(source),web.__file__,"exec"),web.__dict__)
    graph["web"]=web
    from graph import modelhash
    modelhash.sha256=lambda d: hashlib.sha256(d).digest()
    class Handler(web.Handler):
        def log_message(self,*a): pass
        def do_POST(self): raise AssertionError("Unexpected network send in this offline browser fixture")
    Handler.graph=graph["graph"]=web.Graph(1)
    Handler.graph.chain={}
    Handler.graph.snap={"posts":[],"post":{},"threads":[],"identities":{},"status":{}}
    srv=ThreadingHTTPServer(("127.0.0.1",0),Handler)
    t=threading.Thread(target=srv.serve_forever,daemon=True);t.start()
    try: yield f"http://127.0.0.1:{srv.server_port}"
    finally:srv.shutdown();srv.server_close();t.join(timeout=5)

def run(baseline=False):
    graph={}; errors=[]; transfers=[]; request_urls=[]; report=[]
    with serve(graph,baseline) as origin,sync_playwright() as pw:
        exe=os.environ.get("ASTRA_CHROMIUM") or shutil.which("chromium")
        browser=pw.chromium.launch(executable_path=exe)
        def client():
            p=browser.new_page()
            p.on('pageerror',lambda e:errors.append(str(e)))
            def route(r):
                method=r.request.method
                request_urls.append(r.request.url)
                if method!="GET":transfers.append(method)
                return (r.continue_() if r.request.url.startswith(origin+"/") and method=="GET" else r.abort())
            p.route("**/*",route)
            resp=p.goto(origin+E2EE,wait_until="domcontentloaded")
            assert resp.status==200 and resp.headers.get("content-security-policy")
            p.locator("#x-e2ee-gen").click()
            key=p.locator("#x-e2ee-pub").inner_text().split()[-1]
            assert len(key)==64
            return p,key
        a,ak=client();b,bk=client();c,ck=client();d,dk=client()
        s1="synthetic-dm-not-on-server-1933 🔐"
        s2="synthetic-group-before-change-9923"
        s3="synthetic-group-after-change-5007"
        def compose(sender,text,recipients,room=None):
            sender.locator("#x-e2ee-mode").select_option("gc" if room else "dm")
            if room:sender.locator("#x-e2ee-room").fill(room)
            sender.locator("#x-e2ee-to-custom").fill(",".join(recipients))
            sender.locator("#x-e2ee-msg").fill(text)
            sender.locator("#x-e2ee-enc-btn").click()
            obj=json.loads(sender.locator("#x-e2ee-dec-in").input_value())
            assert text not in json.dumps(obj) and obj["text"].startswith("QWG-GC1:" if room else "QWG-DM1:")
            return obj
        def open_manual(receiver,obj,expected=None):
            receiver.locator("#x-e2ee-dec-in").fill(json.dumps(obj,ensure_ascii=False) if not isinstance(obj,str) else obj)
            receiver.locator("#x-e2ee-dec-btn").click()
            box=receiver.locator("#x-e2ee-dec-out")
            if expected is not None:
                assert expected in box.inner_text()
                assert ("Signature VERIFIED" if baseline else "Signed author verified") in box.inner_text()
            else:
                assert not box.locator(".unlocked").count()
        dm=compose(a,s1,[bk]);open_manual(b,dm,s1);open_manual(c,dm)
        gc=compose(a,s2,[bk,ck],"test-room");open_manual(b,gc,s2);open_manual(c,gc,s2);open_manual(d,gc)
        updated=compose(a,s3,[bk,dk],"test-room");open_manual(b,updated,s3);open_manual(c,updated);open_manual(d,updated,s3);open_manual(d,gc)
        b.reload(wait_until="domcontentloaded");open_manual(b,dm,s1)
        if not baseline:
            open_manual(b,dm["text"]);open_manual(b,dict(dm,sig=""));open_manual(b,dict(dm,id=ck,sig=""))
        report.extend(["browser DM round trip and no opening by unaddressed context","three-member group round trip and fresh per-message recipients after manual swap; no cryptographic membership epoch","recipient reload within the same tab retained its session key"])
        if not baseline:report.append("manual viewer refuses bare or unsigned data")
        # Give the exact real index protocol three valid envelopes, with a synthetic on-chain cursor.
        # Only metadata and payload retrieval are stubbed, not parse, graph state or HTML handlers.
        from graph import e2ee,protocol
        from graph.index import Index
        graph_web=graph["web"];ix=Index(1)
        id0="11"*32+"i0";id1="22"*32+"i0";id2="33"*32+"i0"
        bob_sec=bytes.fromhex(b.locator("#x-e2ee-sec").input_value())
        response_text="fixture-bob-signed-on-index-1015"
        response_wire=e2ee.encrypt_dm(bob_sec,bytes.fromhex(ak),response_text)
        response=protocol.post_msg(bob_sec,bytes.fromhex(bk),2**53+33,response_wire,re=id0,att=(id2,))
        signed_objects={id0:dm,id1:response,id2:gc};numbers={id0:1,id1:2,id2:3}
        ix._content=lambda i:json.dumps(signed_objects[i]).encode()
        g=graph["graph"];g.times[121]=1795745544
        g.carried=lambda i:{"id":i,"type":"application/json","bytes":len(json.dumps(signed_objects[i])),"number":numbers[i],"text":None}
        with patch.object(graph_web.net,"ord_get",lambda n,r:dict(number=numbers[r.split("/")[-1]],height=121)),patch.object(graph_web.net,"cli",lambda *a,**k:{"blocks":121,"bestblockhash":"44"*32}):
            for i in signed_objects:ix._ingest(i)
            snap=g.snap=g.build(ix)
        saved=json.dumps(ix.records)+json.dumps(snap)
        assert len(snap["posts"])==3 and all(m not in saved for m in (s1,s2,s3,response_text))
        if not baseline:
            assert snap["post"][id1]["signed_e2ee"]["seq"]==str(2**53+33)
        from urllib.parse import urlsplit
        conn=HTTPConnection("127.0.0.1",urlsplit(origin).port,timeout=4);conn.request("GET","/graph/feed.json")
        api=conn.getresponse();assert api.status==200;body=api.read().decode();conn.close()
        assert s1 not in body and response_text not in body and dm["text"] in body
        report.append("real v8 protocol/parser/index + HTTP feed preserve only encrypted bodies; fixture supplies nodal metadata instead of mining inscriptions")
        if not baseline:
            a.goto(origin+E2EE+"&t=1",wait_until="domcontentloaded")
            opened=a.locator(".x-e2ee-box.unlocked")
            assert opened.count()==2
            assert s1 in opened.all_inner_texts()[0] and response_text in opened.all_inner_texts()[1]
            assert "VERIFIED MESSAGE" in opened.all_inner_texts()[1]
            a.reload(wait_until="domcontentloaded");assert opened.count()==2
            d.goto(origin+E2EE+"&t=1",wait_until="domcontentloaded"); assert not d.locator(".x-e2ee-box.unlocked").count()
            report.append("published signed-only E2EE bubbles unlock in same tab with valid author binding, including 64-bit reply with signed attachment reference; reload and outsider isolation pass")
        from urllib.parse import unquote
        all_urls=unquote(" ".join(request_urls))
        secrets=[x.locator("#x-e2ee-sec").input_value() for x in (b,c)]
        assert all(x not in all_urls for x in [s1,s2,s3,response_text,*secrets])
        assert errors==[],errors; assert transfers==[],transfers
        browser.close()
    return {"baseline":baseline,"isolated_contexts":4,"local_non_get_requests":len(transfers),"browser_exceptions":len(errors),"checks":report}
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("--baseline",action="store_true")
    print(json.dumps(run(p.parse_args().baseline),indent=2))
