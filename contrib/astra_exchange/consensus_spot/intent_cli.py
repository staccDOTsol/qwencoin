"""Offline intent signer and explicit loopback-only client. Never uploads private keys."""
import argparse
from http.client import HTTPConnection
import json
import os
import stat
import sys
from types import SimpleNamespace
from urllib.parse import urlencode

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from .state import HASH, hex_re, public_key, sign_order, wire

PREFIX="/v1/spot/"

def keygen(path):
    key=Ed25519PrivateKey.generate()
    raw=key.private_bytes(serialization.Encoding.Raw,serialization.PrivateFormat.Raw,serialization.NoEncryption())
    with os.fdopen(os.open(path,os.O_CREAT|os.O_WRONLY|os.O_EXCL,0o600),"wb") as fp:
        fp.write(raw)
    return {"public_key":public_key(key)}

def load_key(path):
    with os.fdopen(os.open(path,os.O_RDONLY|getattr(os,"O_NOFOLLOW",0)),"rb") as fp:
        m=os.fstat(fp.fileno())
        if not stat.S_ISREG(m.st_mode) or (os.name=="posix" and m.st_mode&0o077):
            raise ValueError("private-key file must be a private regular file (mode 0600)")
        key=fp.read(33)
        if len(key)!=32:raise ValueError("invalid key file")
    return Ed25519PrivateKey.from_private_bytes(key)

def http(port,method,path,raw=None):
    if type(port) is not int or not 1024<=port<=65535:raise ValueError("invalid loopback port")
    if not path.startswith(PREFIX):raise ValueError("invalid local route")
    with_context=HTTPConnection("127.0.0.1",port,timeout=12)
    try:
        heads={"Accept":"application/json"}
        if raw is not None:heads["Content-Type"]="application/json"
        with_context.request(method,path,body=raw,headers=heads)
        r=with_context.getresponse()
        data=r.read(1_048_577)
        if len(data)>1_048_576:raise ValueError("oversize response")
        if r.status>=400:
            try:code=json.loads(data).get("error")
            except (AttributeError,ValueError):code=None
            raise ValueError(f"HTTP {r.status}: {code or r.reason}")
        if r.status not in (200,202):raise ValueError(f"unexpected HTTP {r.status}")
        return json.loads(data)
    finally:with_context.close()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    sub=p.add_subparsers(dest="op",required=True)
    gen=sub.add_parser("keygen");gen.add_argument("path")
    for name in ("submit","tip","config","book","status"):
        one=sub.add_parser(name);one.add_argument("--port",type=int,required=True)
        if name=="submit":
            for f in ("key","domain","account","command"):one.add_argument("--"+f,required=True)
            for f in ("nonce","expires"):one.add_argument("--"+f,type=int,required=True)
        if name=="book":one.add_argument("--symbol",required=True)
        if name=="status":one.add_argument("intent_id")
    a=p.parse_args()
    try:
        if a.op=="keygen":result=keygen(a.path)
        elif a.op=="submit":
            if not hex_re(a.domain,HASH):raise ValueError("require pinned regtest domain (64 hex characters)")
            cmd=json.loads(a.command)
            obj=sign_order(SimpleNamespace(domain=a.domain),load_key(a.key),a.account,a.nonce,a.expires,cmd)
            result=http(a.port,"POST",PREFIX+"intents",wire(obj))
        else:
            dest=PREFIX+a.op
            if a.op=="book":dest+="?"+urlencode({"symbol":a.symbol})
            if a.op=="status":
                if not hex_re(a.intent_id,HASH):raise ValueError("invalid intent ID")
                dest=PREFIX+"intents/"+a.intent_id
            result=http(a.port,"GET",dest)
        print(json.dumps(result,sort_keys=True,indent=2))
    except (ValueError,OSError) as ex:
        print(str(ex),file=sys.stderr);return 2
    return 0

if __name__=="__main__":sys.exit(main())
