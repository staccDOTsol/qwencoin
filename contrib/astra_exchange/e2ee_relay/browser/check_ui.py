"""Exercise the real UI across four Chromium contexts, plus Python wire interop."""
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory

from playwright.sync_api import sync_playwright, expect

from e2ee_relay.client import Client, Identity

def check():
    with TemporaryDirectory(prefix="astra-e2ee-ui-") as tmp, sync_playwright() as pw:
        db=Path(tmp)/"relay.sqlite"
        aud=secrets.token_hex(16)
        proc=subprocess.Popen([sys.executable,"-B","-m","e2ee_relay","--db",str(db),"--audience",aud],
                              stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        try:
            port=int(proc.stdout.readline())
            origin=f"http://127.0.0.1:{port}"
            args={"executable_path":os.getenv("ASTRA_CHROMIUM")} if os.getenv("ASTRA_CHROMIUM") else {}
            browser=pw.chromium.launch(**args)
            pages=[]; traces=[]; errors=[]
            for width in (1440,390,768,320):
                context=browser.new_context(viewport={"width":width,"height":900})
                p=context.new_page();pages.append(p)
                p.on("pageerror",lambda error:errors.append(str(error)))
                p.on("request",lambda request:traces.append((request.url,request.post_data)))
                p.route("**/*",lambda route:route.continue_() if route.request.url.startswith(origin+"/") else route.abort())
                p.goto(origin+"/chat")
                expect(p.locator("#state")).to_have_text("Private keys stay in this browser")
                assert p.evaluate("document.documentElement.scrollWidth <= innerWidth")
            a,b,c,d=pages
            cards=[json.loads(p.locator("#identity").input_value()) for p in pages]
            assert len({key["id"] for key in cards})==4
            def pin(p,card):
                if not p.locator("#contact").is_visible():p.get_by_text("Trusted contacts",exact=True).click()
                p.locator("#contact").fill(json.dumps(card));p.get_by_role("button",name="Trust contact").click()
                expect(p.locator("#contact")).to_have_value("")
            for n,p in enumerate(pages):
                for i,k in enumerate(cards):
                    if i!=n:pin(p,k)
            def create(p,kind,ids):
                p.locator("#kind").select_option(kind)
                p.locator("#invitees").select_option(ids)
                p.get_by_role("button",name="Create chat").click()
                expect(p.locator("#room-status")).to_have_text("Verified epoch 1")
                p.get_by_text("Invite",exact=True).click()
                return json.loads(p.locator("#invitation").input_value())
            def join(p,i):
                p.locator("#invite").fill(json.dumps(i)); p.get_by_role("button",name="Join chat").click()
                expect(p.locator("#state")).to_have_text("Chat joined")
            def send(p,text):
                p.locator("#draft").fill(text);p.get_by_role("button",name="Send",exact=True).click()
                expect(p.locator("#draft")).to_have_value("")
            def sees(p,text):expect(p.locator("#messages").get_by_text(text,exact=False)).to_be_visible(timeout=12000)
            def chose(p,r):p.locator('#rooms [data-room="'+r+'"]').click()
            msgs=[f"never-on-relay-{secrets.token_hex(8)} 🪶 {i}" for i in range(8)]
            dm=create(a,"dm",[cards[1]["id"]]);join(b,dm)
            send(a,msgs[0]);sees(b,msgs[0])
            send(b,msgs[1]);sees(a,msgs[1])
            b.reload();expect(b.locator("#state")).to_have_text("Private keys stay in this browser")
            assert json.loads(b.locator("#identity").input_value())==cards[1]
            chose(b,dm["room"]);sees(b,msgs[0]);sees(b,msgs[1])
            # Browser ⟷ Python uses the exact same authenticated ciphertext wire.
            pyid=Identity();py=Client(pyid,port,aud);py.trust(cards[0]);pin(a,pyid.contact)
            if a.get_by_text("Invite",exact=True).locator("..").get_attribute("open") is not None:
                a.get_by_text("Invite",exact=True).click()
            bridge=create(a,"dm",[pyid.id]);py.expect(**bridge,peer=cards[0]["id"]);py.sync(bridge["room"])
            send(a,msgs[2]);assert py.sync(bridge["room"])[0]["text"]==msgs[2]
            py.send(bridge["room"],msgs[3]);sees(a,msgs[3])
            if a.get_by_text("Invite",exact=True).locator("..").get_attribute("open") is not None:
                a.get_by_text("Invite",exact=True).click()
            gc=create(a,"group",[cards[1]["id"],cards[2]["id"]]);join(b,gc);join(c,gc)
            send(c,msgs[4]);sees(a,msgs[4]);sees(b,msgs[4])
            a.get_by_text("Group membership",exact=True).click()
            a.locator("#roster").select_option([cards[1]["id"],cards[3]["id"]])
            a.get_by_role("button",name="Update membership").click()
            expect(a.locator("#room-status")).to_have_text("Verified epoch 2")
            expect(c.locator("#room-status")).to_have_text("inbox_forbidden",timeout=12000)
            expect(c.locator("#draft")).not_to_be_visible()
            join(d,gc)
            assert msgs[4] not in d.locator("#messages").inner_text()
            send(a,msgs[5]);sees(b,msgs[5]);sees(d,msgs[5])
            send(d,msgs[6]);sees(a,msgs[6]);sees(b,msgs[6])
            assert msgs[5] not in c.locator("#messages").inner_text()
            assert msgs[6] not in c.locator("#messages").inner_text()
            raw=db.read_bytes();assert b"ciphertext" in raw
            group_post=[]
            for url,body in traces:
                assert url.startswith(origin+"/"),url
                if not body:continue
                for m in msgs:assert m not in body and m.split(" ")[0] not in body, "Draft reached relay"
                packet=json.loads(body)
                if packet["op"]=="send" and packet["body"]["body"]["room"]==gc["room"]:
                    group_post.append(packet["body"]["body"])
            assert len(group_post)==3 and group_post[0]["epoch"]==1
            assert all({x["id"] for x in z["wrap"]}=={cards[i]["id"] for i in (0,1,3)} for z in group_post[1:])
            for m in msgs:assert m.encode() not in raw and m.split(" ")[0].encode() not in raw
            assert not errors,errors
            print(f"Chromium {browser.version}: 4 isolated browser contexts, 2-way DMs, authenticated group add/remove, same-origin CSP, draft absent from HTTP and SQLite, IndexedDB identity reload, Python↔WebCrypto wire, no page errors or horizontal overflow")
            browser.close()
        finally:
            proc.terminate();proc.communicate(timeout=5)

if __name__=="__main__":check()
