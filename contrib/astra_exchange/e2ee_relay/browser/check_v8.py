"""Actual pinned v8 Messages navigation to the separate private-stage browser origin."""
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
from playwright.sync_api import sync_playwright,expect

def main():
    root=Path(__file__).resolve().parents[2]
    v8=Path(os.getenv("ASTRA_V8_SOURCE") or root/".inputs/v8-clean")
    procs=[]
    def launch(mod,*args):
        p=subprocess.Popen([sys.executable,"-B","-m",mod,*map(str,args)],
                           cwd=root,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE)
        procs.append(p);line=p.stdout.readline().strip()
        assert line.startswith("http://127.0.0.1:"),p.stderr.read()
        return line
    try:
        with TemporaryDirectory(prefix="astra-v8-e2ee-proof-") as d, sync_playwright() as pw:
            state=Path(d)/"stage"
            checkout=Path(d)/"pristine-v8"
            subprocess.run(["git","clone","--quiet","--shared","--no-checkout",str(v8),str(checkout)],check=True,capture_output=True,timeout=30)
            subprocess.run(["git","-C",str(checkout),"checkout","--quiet","--detach","33f3f426b4424e0b308ac7f605c5c143f91e4487"],check=True,capture_output=True,timeout=30)
            with socket.socket() as s:s.bind(("127.0.0.1",0));port=s.getsockname()[1]
            stage_cmd=[sys.executable,"-B","-m","e2ee_relay.stage","--state",str(state)]
            subprocess.run(stage_cmd+["init","--port",str(port)],cwd=root,check=True,capture_output=True)
            stage=launch("e2ee_relay.stage","--state",state,"serve")
            private=launch("e2ee_relay.v8_preview","--v8",checkout,"--stage-state",state,"--port",0)
            default=launch("e2ee_relay.v8_preview","--v8",checkout,"--port",0)
            origins=[s.split("/")[2] for s in [private,default,stage]]
            pconn=http.client.HTTPConnection(origins[0],timeout=4)
            pconn.request("GET","/graph/messages?type=e2ee",headers={"X-Forwarded-For":"127.0.0.1"})
            r=pconn.getresponse();assert r.status==403;r.read();pconn.close()
            pconn=http.client.HTTPConnection(origins[0],timeout=4)
            pconn.request("POST","/v1/mailbox");r=pconn.getresponse();assert r.status==405;r.read();pconn.close()
            exe=os.environ.get("ASTRA_CHROMIUM")
            browser=pw.chromium.launch(**({"executable_path":exe} if exe else {}))
            requests=[];errors=[];pages=[]
            for idx in range(2):
                p=browser.new_page();pages.append(p)
                p.on("pageerror",lambda err:errors.append(str(err)))
                def intercept(route):
                    r=route.request
                    requests.append((r.url,r.method,r.post_data,r.headers.get("referer"),r.headers.get("authorization"),r.headers.get("cookie")))
                    if r.url.split("/")[2] in origins:route.continue_()
                    else:route.abort()
                p.route("**/*",intercept)
                p.goto(default)
                expect(p.get_by_role("link",name="Private chat (local stage)")).to_have_count(0)
                expect(p.locator("#x-e2ee-sec")).to_have_count(1)
                p.goto(private)
                link=p.get_by_role("link",name="Private chat (local stage)");expect(link).to_have_attribute("href",stage)
                expect(p.locator("#x-e2ee-sec")).to_have_count(1)
                # Simulate an unrelated legacy browser-local key; it never enters the independent origin.
                p.evaluate("sessionStorage.setItem('qwg-e2ee-sec','legacy-test-never-transferred')")
                link.click();expect(p).to_have_url(stage)
                expect(p.locator("#state")).to_have_text("Private keys stay in this browser")
                assert p.evaluate("sessionStorage.getItem('qwg-e2ee-sec')===null")
            cards=[]
            for n,p in enumerate(pages):
                c=json.loads(p.locator("#identity").input_value());cards.append(c)
                f=Path(d)/f"card-{n}.json";f.write_text(json.dumps(c))
                subprocess.run(stage_cmd+["enroll",str(f)],cwd=root,check=True,capture_output=True)
            for n,p in enumerate(pages):
                p.get_by_text("Trusted contacts",exact=True).click()
                p.locator("#contact").fill(json.dumps(cards[1-n]));p.get_by_role("button",name="Trust contact").click()
                expect(p.locator("#contact")).to_have_value("")
            a,b=pages
            a.locator("#invitees").select_option(cards[1]["id"]);a.get_by_role("button",name="Create chat").click()
            expect(a.locator("#room-status")).to_have_text("Verified epoch 1")
            a.get_by_text("Invite",exact=True).click();b.locator("#invite").fill(a.locator("#invitation").input_value())
            b.get_by_role("button",name="Join chat").click();expect(b.locator("#state")).to_have_text("Chat joined")
            msg="fixture-only between origins"
            a.locator("#draft").fill(msg);a.get_by_role("button",name="Send",exact=True).click()
            expect(b.locator("#messages").get_by_text(msg)).to_be_visible(timeout=12000)
            for url,method,body,ref,auth,cookie in requests:
                if url.split("/")[2] in origins[:2]:assert method=="GET"
                if url==stage:assert ref is None and auth is None and cookie is None
                assert not body or (msg not in body and "legacy-test-never-transferred" not in body)
            assert not errors,errors
            print("Pinned v8 PASS: default-off link; isolated Host/forwarding gates; real Messages renderer → separate loopback stage without legacy key, referrer, cookie or authorization; enrolled browser-to-browser encrypted send/receive, no POST to v8")
            browser.close()
    finally:
        for p in reversed(procs):
            if p.poll() is None:p.terminate()
            p.communicate(timeout=8)
if __name__=="__main__":main()
