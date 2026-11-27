"""Reproducible E2EE release inventory with an independently pinned SHA-256 receipt."""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
from .wire import PROTOCOL,enc,hx,need

FILES=tuple(sorted("""
__init__.py
__main__.py
wire.py
relay.py
client.py
stage.py
v8_preview.py
release.py
test_relay.py
browser/index.html
browser/chat.css
browser/chat.js
browser/check_ui.py
browser/check_stage.py
browser/check_v8.py
browser/check_load.py
README.md
PRIVATE-STAGING.md
PROTOCOL.md
RELEASE-GATES.md
""".strip().splitlines()))

def sha(raw):return hashlib.sha256(raw).hexdigest()

def inventory(root):
    metadata={}
    for name in FILES:
        p=root/name
        need(p.is_file() and not p.is_symlink() and all(not x.is_symlink() for x in p.parents if x!=root.parent),
             f"release file missing or symlink: {name}")
        b=p.read_bytes();metadata[name]={"bytes":len(b),"sha256":sha(b)}
    return enc({"format":"astra-e2ee-release-1","protocol":PROTOCOL,"files":metadata})+b"\n"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root",type=Path,default=Path(__file__).resolve().parent)
    sub=p.add_subparsers(dest="cmd",required=True)
    sub.add_parser("make").add_argument("manifest",type=Path)
    v=sub.add_parser("verify");v.add_argument("manifest",type=Path);v.add_argument("--sha256",required=True)
    a=p.parse_args();root=a.root.absolute()
    try:
        if a.cmd=="make":
            raw=inventory(root)
            with a.manifest.open("xb") as f:f.write(raw)
            print(sha(raw))
        else:
            hx(a.sha256,32);raw=a.manifest.read_bytes()
            need(sha(raw)==a.sha256,"manifest does not match the separately pinned digest")
            need(raw==inventory(root),"release bytes differ from pinned inventory")
            print(f"Verified {len(FILES)} pinned release files ({a.sha256})")
    except (OSError,ValueError,TypeError) as e:p.exit(2,f"Release check denied: {e}\n")
if __name__=="__main__":main()
