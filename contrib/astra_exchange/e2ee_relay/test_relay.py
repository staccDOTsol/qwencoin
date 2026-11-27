import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import unittest
from .client import Identity,Client
from .wire import ProtocolError, decode

class RelayTests(unittest.TestCase):
    def setUp(self):
        self.dir=tempfile.TemporaryDirectory(); self.addCleanup(self.dir.cleanup)
        self.db=Path(self.dir.name)/"ciphertext.sqlite"
        self.aud=secrets.token_hex(16)
        self.start_server()
        self.al,self.bo,self.ca,self.da=[Identity() for _ in range(4)]
        self.a,self.b,self.c,self.d=[Client(i,self.port,self.aud) for i in (self.al,self.bo,self.ca,self.da)]
        for cl in (self.a,self.b,self.c,self.d):
            for p in (self.al,self.bo,self.ca,self.da): cl.trust(p.contact)
    def start_server(self):
        proc=subprocess.Popen([sys.executable,"-B","-m",__package__,"--db",str(self.db),"--audience",self.aud],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
        self.addCleanup(self.stop_server,proc)
        self.port=int(proc.stdout.readline())
        self.proc=proc
    @staticmethod
    def stop_server(proc):
        if proc.poll() is None:proc.terminate()
        proc.communicate(timeout=5)
    def prepare(self,kind,clients,cards):
        r=secrets.token_hex(16)
        self.a.expect(r,self.al.id,kind,peer=self.bo.id if kind=="dm" else None)
        self.a.set_members(r,[x.contact for x in cards])
        invitation=self.a.invitation(r)
        for cl in clients:
            if cl is not self.a:
                cl.expect(**invitation,peer=self.al.id if kind=="dm" else None)
        return r

    def test_dm_round_trip_relay_restart_pin_and_ciphertext(self):
        r=self.prepare("dm",[self.a,self.b],[self.al,self.bo]);self.b.sync(r)
        msg="private-distinct-dm-😺-not-persisted"
        self.a.send(r,msg)
        got=self.b.sync(r);self.assertEqual([x["text"] for x in got],[msg]);self.assertEqual(got[0]["sender"],self.al.id)
        reply="recipient-to-sender-unique-68S"
        self.b.send(r,reply)
        got=self.a.sync(r);self.assertEqual([x["text"] for x in got],[msg,reply])
        self.assertEqual(self.b.sync(r)[0]["text"],reply);self.assertEqual(self.b.sync(r),[])
        with self.assertRaisesRegex(ProtocolError,"inbox_forbidden"):
            self.c.call("inbox",{"room":r,"after":0,"limit":1,"epoch_after":0})
        self.stop_server(self.proc); self.start_server();self.b.port=self.port
        self.assertEqual(self.b.sync(r),[])
        raw=self.db.read_bytes()
        for p in (msg,reply):
            self.assertNotIn(p.encode(),raw);self.assertNotIn(json.dumps(p)[1:-1].encode(),raw)
        self.assertIn(b"ciphertext",raw)

    def test_room_add_remove_cannot_decrypt_future_or_prejoin(self):
        r=self.prepare("group",[self.a,self.b,self.c,self.d],[self.al,self.bo,self.ca])
        self.b.sync(r);self.c.sync(r)
        old=self.a._entry(r)["chain"][-1]
        before=self.al.encrypt(old,"one-before-join")
        self.a.call("send",before)
        self.assertEqual(self.c.sync(r)[0]["text"],"one-before-join")
        old_out=self.ca.encrypt(old,"removed sender attempted this")
        self.a.set_members(r,[x.contact for x in (self.al,self.bo,self.da)])
        new=self.a._entry(r)["chain"][-1]
        after=self.al.encrypt(new,"two-after-removal")
        seq=self.a.call("send",after)["seq"]
        self.assertEqual(set(w["id"] for w in after["body"]["wrap"]),{p.id for p in (self.al,self.bo,self.da)})
        with self.assertRaisesRegex(ProtocolError,"no_key_for_recipient"): self.ca.decrypt(new,after)
        with self.assertRaisesRegex(ProtocolError,"no_key_for_recipient"): self.da.decrypt(old,before)
        with self.assertRaisesRegex(ProtocolError,"inbox_forbidden"):self.c.sync(r)
        with self.assertRaisesRegex(ProtocolError,"message_forbidden"):self.c.call("send",old_out)
        with self.assertRaisesRegex(ProtocolError,"stale_membership"):self.b.send(r,"still-on-old-epoch")
        self.assertEqual([p["text"] for p in self.b.sync(r)],["one-before-join","two-after-removal"])
        self.assertEqual([(p["seq"],p["text"]) for p in self.d.sync(r)],[(seq,"two-after-removal")])
        self.d.send(r,"new member can send after verifying epoch")
        self.assertEqual([p["text"] for p in self.b.sync(r)],["new member can send after verifying epoch"])

    def test_signature_authorization_replay_membership_fork_and_wrappers(self):
        r=self.prepare("group",[self.a,self.b,self.c],[self.al,self.bo,self.ca]); self.b.sync(r)
        read=self.bo.request(self.aud,"inbox",{"room":r,"after":0,"limit":2,"epoch_after":0})
        self.b.transact(read)
        with self.assertRaisesRegex(ProtocolError,"request_replay"):self.b.transact(read)
        with self.assertRaisesRegex(ProtocolError,"wrong_audience"):
            self.b.transact(self.bo.request(secrets.token_hex(16),"rooms",{}))
        with self.assertRaisesRegex(ProtocolError,"request_expired"):
            self.b.transact(self.bo.request(self.aud,"rooms",{},ts=1))
        with self.assertRaisesRegex(ProtocolError,"bad_signature"):
            self.b.transact({**read,"actor":self.ca.id})
        st=self.a._entry(r)["chain"][-1]
        non_owner=self.bo.statement("group",r,[self.bo.contact,self.ca.contact],st)
        with self.assertRaisesRegex(ProtocolError,"membership_forbidden"):self.b.call("membership",non_owner)
        self.a.set_members(r,[self.al.contact,self.bo.contact]); active=self.a._entry(r)["chain"][-1]
        fork=self.al.statement("group",r,[self.al.contact,self.ca.contact],st)
        with self.assertRaisesRegex(ProtocolError,"membership_conflict"):self.a.call("membership",fork)
        valid=self.al.encrypt(active,"the body is local only")
        with self.assertRaisesRegex(ProtocolError,"message_forbidden"):self.b.call("send",valid)
        invalid={**valid["body"],"wrap":self.al.encrypt(st,"unrelated")["body"]["wrap"]}
        with self.assertRaisesRegex(ProtocolError,"wrong_wrap_members"):
            self.a.call("send",{"body":invalid,"sig":self.al.sign("message",invalid)})
        injected={**valid["body"],"plaintext":"refuse extra attribute"}
        with self.assertRaisesRegex(ProtocolError,"bad_shape"):
            self.a.call("send",{"body":injected,"sig":self.al.sign("message",injected)})
        tampered={**valid["body"],"ciphertext":self.al.encrypt(active,"different ciphertext")["body"]["ciphertext"]}
        with self.assertRaisesRegex(ProtocolError,"bad_signature"): self.a.call("send",{"body":tampered,"sig":valid["sig"]})
        with self.assertRaisesRegex(ProtocolError,"ciphertext_authentication_failed"):
            self.bo.decrypt(active,{"body":tampered,"sig":self.al.sign("message",tampered)})
        self.assertEqual(self.a.call("send",valid),self.a.call("send",valid))
        with self.assertRaisesRegex(ProtocolError,"message_conflict"):
            self.a.call("send",{"body":tampered,"sig":self.al.sign("message",tampered)})

    def test_trust_on_independent_channel_and_duplicate_keys(self):
        with self.assertRaisesRegex(ProtocolError,"duplicate_key"):decode(b'{"x":1,"x":2}')
        r=self.prepare("group",[self.a,self.b],[self.al,self.bo]);self.b.sync(r)
        stranger=Identity();self.a.trust(stranger.contact)
        self.a.set_members(r,[self.al.contact,self.bo.contact,stranger.contact])
        with self.assertRaisesRegex(ProtocolError,"unverified_member_contact"):self.b.sync(r)
        self.b.trust(stranger.contact);self.assertEqual(self.b.sync(r),[])
        self.a.send(r,"after verified membership update")
        self.assertEqual(self.b.sync(r)[0]["text"],"after verified membership update")


    def test_invite_pins_genesis_and_secure_loopback(self):
        r=self.prepare("dm",[self.a,self.b],[self.al,self.bo])
        bogus={**self.a.invitation(r),"genesis":secrets.token_hex(32)}
        another=Client(self.bo,self.port,self.aud);another.trust(self.al.contact)
        another.expect(**bogus,peer=self.al.id)
        with self.assertRaisesRegex(ProtocolError,"genesis_pin_mismatch"):another.sync(r)
        with self.assertRaisesRegex(ProtocolError,"room_invite_changed"):another.expect(**self.a.invitation(r),peer=self.al.id)


    def test_replay_stays_expired_after_clock_rollback(self):
        from contextlib import closing
        from .relay import Mailbox
        clock=[1000]
        with closing(Mailbox(":memory:",self.aud,clock=lambda:clock[0])) as box:
            q=self.bo.request(self.aud,"rooms",{},ts=1000);box.execute(q)
            clock[0]=1100
            box.execute(self.bo.request(self.aud,"rooms",{},ts=1100))
            clock[0]=1000
            with self.assertRaisesRegex(ProtocolError,"request_expired"):box.execute(q)
