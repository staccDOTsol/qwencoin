"""Local client. Message plaintext and private keys never leave this process."""
import http.client
import secrets
import time
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey,X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from .wire import *

class Identity:
    def __init__(self):
        self._sign=Ed25519PrivateKey.generate()
        self._box=X25519PrivateKey.generate()
        self.id=self._sign.public_key().public_bytes_raw().hex()
        core={"id":self.id,"x":self._box.public_key().public_bytes_raw().hex()}
        self.contact={**core,"sig":self.sign("contact",core)}

    def sign(self,kind,core):return b64(self._sign.sign(tagged(kind,core)))

    def statement(self,kind,room,cards,previous=None):
        m={"room":room,"kind":kind,"owner":self.id,"epoch":1 if previous is None else previous["body"]["epoch"]+1,
           "prev":h(previous) if previous else None,"members":sorted(cards,key=lambda c:c["id"])}
        s={"body":m,"sig":self.sign("membership",m)}
        membership(s)
        return s

    def request(self,audience,op,body,ts=None,nonce=None):
        r={"aud":audience,"actor":self.id,"nonce":nonce or secrets.token_hex(16),
           "ts":int(time.time()) if ts is None else ts,"op":op,"body":body}
        return {**r,"sig":self.sign("request",r)}

    @staticmethod
    def _wrap_key(shared,hd,peer):
        return HKDF(algorithm=hashes.SHA256(),length=32,
                    salt=bytes.fromhex(hd["membership"]),
                    info=tagged("key-derivation",{"header":hd,"peer":peer})).derive(shared)

    def encrypt(self,statement,content):
        m,ids=membership(statement);need(self.id in ids,"message_forbidden")
        need(type(content) is str,"bad_content");raw=content.encode("utf8")
        need(1<=len(raw)<=MAX_TEXT,"bad_content_length")
        ephemeral=X25519PrivateKey.generate()
        hd={"room":m["room"],"epoch":m["epoch"],"membership":h(statement),"sender":self.id,
            "mid":secrets.token_hex(16),"ephemeral":ephemeral.public_key().public_bytes_raw().hex(),
            "nonce":b64(secrets.token_bytes(12))}
        k=ChaCha20Poly1305.generate_key()
        box=ChaCha20Poly1305(k);wrapped=[]
        for c in m["members"]:
            p=c["id"];pkey=X25519PublicKey.from_public_bytes(hx(c["x"],32))
            try:shared=ephemeral.exchange(pkey)
            except ValueError as e:raise ProtocolError("bad_recipient_key") from e
            w=ChaCha20Poly1305(self._wrap_key(shared,hd,p)); nonce=secrets.token_bytes(12)
            wrapped.append({"id":p,"nonce":b64(nonce),"key":b64(w.encrypt(nonce,k,tagged("wrap",{"header":hd,"peer":p})))})
        body={**hd,"wrap":wrapped,"ciphertext":b64(box.encrypt(un64(hd["nonce"],12),raw,tagged("content",hd)))}
        return {"body":body,"sig":self.sign("message",body)}

    def decrypt(self,statement,signed):
        m,members=membership(statement);v,recipients=message(signed)
        need(v["room"]==m["room"] and v["epoch"]==m["epoch"] and v["membership"]==h(statement),"membership_mismatch")
        need(v["sender"] in members and recipients==members,"wrong_wrap_members")
        item=next((w for w in v["wrap"] if w["id"]==self.id),None)
        need(item is not None,"no_key_for_recipient")
        hd={k:v[k] for k in HEADER_FIELDS}
        try:
            shared=self._box.exchange(X25519PublicKey.from_public_bytes(hx(hd["ephemeral"],32)))
            wrapper=ChaCha20Poly1305(self._wrap_key(shared,hd,self.id))
            k=wrapper.decrypt(un64(item["nonce"],12),un64(item["key"],48),tagged("wrap",{"header":hd,"peer":self.id}))
            raw=ChaCha20Poly1305(k).decrypt(un64(hd["nonce"],12),un64(v["ciphertext"],16,MAX_TEXT+16),tagged("content",hd))
            return raw.decode("utf8")
        except (InvalidTag,ValueError,UnicodeError) as e:raise ProtocolError("ciphertext_authentication_failed") from e

class Client:
    def __init__(self,identity,port,audience):
        hx(audience,16); self.identity=identity;self.port=number(port,1,65535);self.audience=audience
        self.pins={identity.id:identity.contact["x"]};self._rooms={}
    def trust(self,peer):
        """Only call after validating the contact fingerprint via an independent channel."""
        pid=card(peer);old=self.pins.get(pid)
        need(old is None or old==peer["x"],"contact_key_changed")
        self.pins[pid]=peer["x"];return pid

    def expect(self,room,owner,kind,peer=None,genesis=None):
        hx(room,16);hx(owner,32);need(owner in self.pins and kind in ("group","dm"),"untrusted_room")
        if kind=="dm":
            hx(peer,32)
            need(peer!=self.identity.id and peer in self.pins and owner in (peer,self.identity.id),"untrusted_dm")
        else:need(peer is None,"bad_group_invite")
        if owner!=self.identity.id or genesis is not None: hx(genesis,32)
        cfg=(owner,kind,peer,genesis)
        if room not in self._rooms:self._rooms[room]={"pin":cfg,"chain":[],"cursor":0,"seen":set()}
        else:need(self._rooms[room]["pin"]==cfg,"room_invite_changed")

    def transact(self,r):
        # No proxies, network DNS, negotiation, redirects, cookies or credentials.
        conn=http.client.HTTPConnection("127.0.0.1",self.port,timeout=6)
        try:
            conn.request("POST","/v1/mailbox",body=enc(r),headers={"Content-Type":"application/json"})
            res=conn.getresponse();data=res.read(262145)
            need(len(data)<=262144,"response_too_large")
            d=decode(data);need(res.status==200,d.get("error","relay_rejected") if type(d) is dict else "relay_rejected")
            return d
        finally:conn.close()

    def call(self,op,body):
        return self.transact(self.identity.request(self.audience,op,body))

    def _entry(self,room):
        need(room in self._rooms,"untrusted_room");return self._rooms[room]

    def _verified_chain(self,room,old,items):
        owner,kind,peer,genesis=self._entry(room)["pin"];new=list(old)
        for s in items:
            m,ids=membership(s)
            need(m["room"]==room and m["owner"]==owner and m["kind"]==kind,"membership_pin_mismatch")
            need(m["epoch"]==len(new)+1 and m["prev"]==(h(new[-1]) if new else None),"membership_fork")
            need(all(self.pins.get(c["id"])==c["x"] for c in m["members"]),"unverified_member_contact")
            if not new and genesis is not None:need(h(s)==genesis,"genesis_pin_mismatch")
            if kind=="dm":need(set(ids)=={peer,self.identity.id},"unexpected_dm_peer")
            new.append(s)
        return new

    def set_members(self,room,cards):
        e=self._entry(room);chain=e["chain"];owner,kind,_,_=e["pin"]
        need(owner==self.identity.id,"membership_forbidden")
        s=self.identity.statement(kind,room,cards,chain[-1] if chain else None)
        new=self._verified_chain(room,chain,[s])
        ack=self.call("membership",s)
        need(ack=={"room":room,"epoch":len(new),"membership":h(s)},"membership_ack_mismatch")
        e["chain"]=new;return ack

    def invitation(self,room):
        e=self._entry(room);need(bool(e["chain"]),"sync_required")
        return {"room":room,"owner":e["pin"][0],"kind":e["pin"][1],"genesis":h(e["chain"][0])}

    def sync(self,room,limit=16):
        e=self._entry(room)
        for _ in range((MAX_EPOCH+7)//8+1):
            old=e["chain"]
            d=self.call("inbox",{"room":room,"after":e["cursor"],"limit":limit,"epoch_after":len(old)})
            fields(d,"history","messages","epoch","next")
            total=number(d["epoch"],max(1,len(old)),MAX_EPOCH)
            need(type(d["history"]) is list and type(d["messages"]) is list and len(d["messages"])<=limit,"bad_inbox")
            new=self._verified_chain(room,old,d["history"])
            need(len(new)<=total,"bad_history")
            if len(new)!=total:
                need(len(new)>len(old) and not d["messages"],"incomplete_history")
                e["chain"]=new;continue
            need(self.identity.id in [c["id"] for c in new[-1]["body"]["members"]],"inbox_forbidden")
            items=[];cursor=e["cursor"];seen=set(e["seen"])
            for row in d["messages"]:
                fields(row,"seq","message");cursor=number(row["seq"],cursor+1,MAX_CURSOR)
                m,_=message(row["message"]);ep=number(m["epoch"],1,len(new))
                need(m["room"]==room,"wrong_room")
                text=self.identity.decrypt(new[ep-1],row["message"])
                if m["mid"] not in seen:items.append({"sender":m["sender"],"seq":cursor,"epoch":ep,"text":text})
                seen.add(m["mid"])
            need(d["next"]==cursor,"bad_cursor")
            e.update(chain=new,seen=seen,cursor=cursor)
            return items
        raise ProtocolError("too_many_history_pages")

    def send(self,room,text):
        e=self._entry(room)
        need(bool(e["chain"]),"sync_required")
        current=e["chain"][-1]
        need(self.call("send_ready",{"room":room,"epoch":current["body"]["epoch"],"membership":h(current)})=={"ready":True},"not_ready")
        encrypted=self.identity.encrypt(current,text)
        return self.call("send",encrypted)

    def mailbox_rooms(self):
        return self.call("rooms",{})
