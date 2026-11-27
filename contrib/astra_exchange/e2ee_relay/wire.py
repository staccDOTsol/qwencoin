"""Bounded ASTRA-E2EE-1 envelopes. Server-side code imports no private key."""
import base64
import binascii
import hashlib
import json
import re
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL = "ASTRA-E2EE-1"
MAX_TEXT = 4096
MAX_BODY = 32768
MAX_MEMBERS = 16
MAX_EPOCH = 128
MAX_CURSOR = 2**53 - 1

class ProtocolError(ValueError):
    pass

def need(ok, code):
    if not ok: raise ProtocolError(code)

def enc(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("ascii")

def h(x):
    return hashlib.sha256(enc(x)).hexdigest()

def tagged(kind,obj):
    return (PROTOCOL+"/"+kind+"\0").encode("ascii")+enc(obj)

def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

def un64(x, lo, hi=None):
    if hi is None: hi=lo
    need(type(x) is str and 2*hi >= len(x) and re.fullmatch(r"[A-Za-z0-9_-]+",x) is not None,"bad_encoding")
    try: out=base64.b64decode(x+"="*(-len(x)%4),altchars=b"-_",validate=True)
    except (ValueError,binascii.Error) as e: raise ProtocolError("bad_encoding") from e
    need(lo<=len(out)<=hi and b64(out)==x,"bad_encoding"); return out

def hx(x,n):
    need(type(x) is str and len(x)==2*n and re.fullmatch(r"[a-f0-9]+",x) is not None,"bad_key")
    return bytes.fromhex(x)

def number(x,lo,hi):
    need(type(x) is int and lo<=x<=hi,"bad_number");return x

def fields(obj,*names):
    need(type(obj) is dict and set(obj)==set(names),"bad_shape")

def verify(key,kind,obj,sig):
    pk=Ed25519PublicKey.from_public_bytes(hx(key,32))
    try: pk.verify(un64(sig,64),tagged(kind,obj))
    except InvalidSignature as e: raise ProtocolError("bad_signature") from e

def _pairs(pairs):
    out={}
    for k,v in pairs:
        need(k not in out,"duplicate_key");out[k]=v
    return out

def decode(raw):
    try:return json.loads(raw.decode("utf8"),object_pairs_hook=_pairs,
                          parse_constant=lambda _:need(False,"bad_json"))
    except (UnicodeError,json.JSONDecodeError,RecursionError) as e:raise ProtocolError("bad_json") from e

def card(c):
    fields(c,"id","x","sig")
    core={"id":c["id"],"x":c["x"]}
    need(hx(c["x"],32)!=bytes(32),"bad_key");verify(c["id"],"contact",core,c["sig"])
    return c["id"]

def membership(s):
    fields(s,"body","sig"); m=s["body"]
    fields(m,"room","kind","owner","epoch","prev","members")
    hx(m["room"],16);hx(m["owner"],32)
    need(m["kind"] in ("dm","group"),"bad_room_kind")
    ep=number(m["epoch"],1,MAX_EPOCH)
    if ep==1: need(m["prev"] is None,"bad_previous_epoch")
    else: hx(m["prev"],32)
    mem=m["members"];need(type(mem) is list and 2<=len(mem)<=MAX_MEMBERS,"bad_member_count")
    ids=[card(c) for c in mem]
    need(ids==sorted(set(ids)) and m["owner"] in ids and len({c["x"] for c in mem})==len(mem),"bad_members")
    if m["kind"]=="dm":need(len(mem)==2 and ep==1,"immutable_dm")
    verify(m["owner"],"membership",m,s["sig"])
    return m,ids

HEADER_FIELDS=("room","epoch","membership","sender","mid","ephemeral","nonce")

def message(m):
    fields(m,"body","sig");v=m["body"];fields(v,*HEADER_FIELDS,"wrap","ciphertext")
    hx(v["room"],16);number(v["epoch"],1,MAX_EPOCH);hx(v["membership"],32);hx(v["sender"],32)
    hx(v["mid"],16);need(hx(v["ephemeral"],32)!=bytes(32),"bad_key")
    un64(v["nonce"],12);un64(v["ciphertext"],16,MAX_TEXT+16)
    w=v["wrap"];need(type(w) is list and 2<=len(w)<=MAX_MEMBERS,"bad_wrap_count")
    ks=[]
    for z in w:
        fields(z,"id","nonce","key");hx(z["id"],32);un64(z["nonce"],12);un64(z["key"],48);ks.append(z["id"])
    need(ks==sorted(set(ks)),"bad_wrap_members")
    verify(v["sender"],"message",v,m["sig"])
    return v,ks

def request(r,audience,now):
    fields(r,"aud","actor","nonce","ts","op","body","sig")
    need(r["aud"]==audience,"wrong_audience");hx(r["nonce"],16)
    t=number(r["ts"],0,MAX_CURSOR);need(abs(now-t)<=60,"request_expired")
    need(type(r["op"]) is str and r["op"] in ("membership","send","inbox","rooms","send_ready"),"bad_op")
    verify(r["actor"],"request",{k:v for k,v in r.items() if k!="sig"},r["sig"])
    return t
