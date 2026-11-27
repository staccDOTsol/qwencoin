"""Exercise enrolled-only staging with three separate Chromium profile directories."""
import hashlib
import http.client
import json
import os
from pathlib import Path
import socket
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright

from e2ee_relay.client import Client, Identity
from e2ee_relay.wire import ProtocolError

def check():
    with TemporaryDirectory(prefix="astra-e2ee-private-test-") as tmp, sync_playwright() as pw:
        base=Path(tmp);state=base/"state"
        with socket.socket() as s:
            s.bind(("127.0.0.1",0));port=s.getsockname()[1]
        cmd=[sys.executable,"-B","-m","e2ee_relay.stage","--state",str(state)]
        release=Path(__file__).resolve().parents[2]
        def op(*argv,ok=True,root=release):
            r=subprocess.run(cmd+list(argv),cwd=root,text=True,capture_output=True,timeout=10)
            assert (r.returncode==0)==ok,(argv,r.stderr,r.stdout)
            return r.stdout
        op("init","--port",str(port))
        cfg=json.loads((state/"config.json").read_text())
        def start(root=release):
            proc=subprocess.Popen(cmd+["serve"],cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
            assert proc.stdout.readline().strip()==f"http://127.0.0.1:{port}/chat",proc.stderr.read() if proc.poll() is not None else ""
            try:assert json.loads(op("status",root=root))["mode"]=="private-stage"
            except BaseException:
                proc.terminate();proc.communicate(timeout=8);raise
            return proc
        def stop(proc):
            if proc.poll() is None:proc.terminate()
            out,err=proc.communicate(timeout=8)
            assert proc.returncode==0,(out,err)
        def denied(c):
            try:c.mailbox_rooms()
            except ProtocolError as e:assert str(e)=="identity_not_enrolled"
            else:raise AssertionError("Anonymous relay access enabled")
        origin=f"http://127.0.0.1:{port}"
        traces=[];errors=[]
        def profile(i):
            browser_opts = {"executable_path":os.environ["ASTRA_CHROMIUM"]} if "ASTRA_CHROMIUM" in os.environ else {}
            context=pw.chromium.launch_persistent_context(str(base/f"profile-{i}"),viewport={"width":640+i*70,"height":900},**browser_opts)
            page=context.pages[0]
            page.on("pageerror",lambda error:errors.append(str(error)))
            page.on("request",lambda r:traces.append((r.url,r.post_data)))
            page.route("**/*", lambda route:route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
            page.goto(origin+"/chat")
            expect(page.locator("#state")).to_have_text("Private keys stay in this browser")
            return context,page,json.loads(page.locator("#identity").input_value())
        srv=start();contexts=[]
        try:
            stranger=Identity();denied(Client(stranger,port,cfg["audience"]))
            request=http.client.HTTPConnection("127.0.0.1",port,timeout=3)
            request.request("GET","/v1/health",headers={"Host":"different.local"});r=request.getresponse()
            assert r.status==400;r.read();request.close()
            op("serve",ok=False);op("backup","running",ok=False)
            clients=[]
            for i in range(3):
                ctx,page,card=profile(i);contexts.append(ctx);clients.append((page,card))
                f=base/f"contact-{i}.json";f.write_text(json.dumps(card));op("enroll",str(f))
            cards=[c for _,c in clients]
            for p,card in clients:
                p.get_by_text("Trusted contacts",exact=True).click()
                for other in cards:
                    if other==card:continue
                    p.locator("#contact").fill(json.dumps(other));p.get_by_role("button",name="Trust contact").click()
                    expect(p.locator("#contact")).to_have_value("")
            a,b,c=[p for p,_ in clients]
            a.locator("#kind").select_option("group");a.locator("#invitees").select_option([k["id"] for k in cards[1:]])
            a.get_by_role("button",name="Create chat").click()
            expect(a.locator("#room-status")).to_have_text("Verified epoch 1")
            a.get_by_text("Invite",exact=True).click()
            invite=a.locator("#invitation").input_value()
            room=json.loads(invite)["room"]
            for p in (b,c):
                p.locator("#invite").fill(invite);p.get_by_role("button",name="Join chat").click()
                expect(p.locator("#state")).to_have_text("Chat joined")
            before="test-before-private-stage-restart"
            after="test-after-private-stage-restart"
            def send(p,msg):
                p.locator("#draft").fill(msg);p.get_by_role("button",name="Send",exact=True).click()
                expect(p.locator("#draft")).to_have_value("")
            def seen(p,msg):expect(p.locator("#messages").get_by_text(msg)).to_be_visible(timeout=12000)
            send(a,before);seen(b,before);seen(c,before)
            sends_before=len([b for _,b in traces if b and json.loads(b)["op"]=="send"])
            op("revoke",cards[2]["id"])
            expect(c.locator("#room-status")).to_have_text("identity_not_enrolled",timeout=12000)
            a.locator("#draft").fill("must-remain-unsent");a.get_by_role("button",name="Send",exact=True).click()
            expect(a.locator("#state")).to_have_text("roster_not_enrolled")
            expect(a.locator("#draft")).to_have_value("must-remain-unsent")
            assert len([b for _,b in traces if b and json.loads(b)["op"]=="send"])==sends_before
            a.get_by_text("Group membership",exact=True).click()
            a.locator("#roster").select_option(cards[1]["id"]);a.get_by_role("button",name="Update membership").click()
            expect(a.locator("#room-status")).to_have_text("Verified epoch 2")
            for ctx in contexts:ctx.close()
            contexts.clear()
            stop(srv);op("status",ok=False);op("backup","checkpoint")
            snapshot=state/"snapshots"/"checkpoint"
            manifest=json.loads((snapshot/"manifest.json").read_text())
            assert all(hashlib.sha256((snapshot/k).read_bytes()).hexdigest()==v for k,v in manifest["files"].items())
            # Compatible alternate static release exercises stage-select/status and rollback
            # without restoring the DB or dropping the current verified membership.
            candidate=base/"compatible-candidate"
            shutil.copytree(release/"e2ee_relay",candidate/"e2ee_relay",ignore=shutil.ignore_patterns("__pycache__"))
            html=candidate/"e2ee_relay/browser/index.html"
            html.write_text(html.read_text().replace("<title>Astra local encrypted chat</title>","<title>Compatible candidate</title>"))
            srv=start(candidate);op("status",ok=False);op("status",root=candidate)
            stop(srv);srv=start();restored=[]
            for i in range(3):
                ctx,page,card=profile(i);contexts.append(ctx);restored.append(page)
                assert card==cards[i]
                page.locator('#rooms [data-room="'+room+'"]').click()
            a,b,c=restored
            seen(a,before);seen(b,before)
            expect(c.locator("#room-status")).to_have_text("identity_not_enrolled",timeout=12000)
            send(a,after);seen(b,after)
            assert after not in c.locator("#messages").inner_text()
            denied(Client(stranger,port,cfg["audience"]))
            for p in (state/"relay.sqlite",snapshot/"relay.sqlite"):
                raw=p.read_bytes()
                assert all(x.encode() not in raw for x in (before,after,"must-remain-unsent"))
            for url,body in traces:
                assert url.startswith(origin+"/"),url
                if body:assert all(x not in body for x in (before,after,"must-remain-unsent"))
            assert not errors,errors
            print("Private stage PASS: separate persistent browser profiles, operator enroll/revoke, denied unapproved identities, no send to revoked roster, saved verified epoch and key restart, ciphertext-only HTTP/DB/snapshot, loopback Host gate, health/static hashes, duplicate service rejected, offline checked snapshot, compatible code rollback on current state")
        finally:
            for ctx in contexts:ctx.close()
            stop(srv)

if __name__=="__main__":check()
