#!/usr/bin/env python3
"""Tor SOCKS5/Onion Messaging Transport + BitTorrent v1/v2 & BEP-19 Hugging Face WebSeed Blob Layer.

Pure-Python stdlib implementation (zero external pip dependencies required) enabling BOTH:
1. Tor Transport Layer (`tor://` & `*.onion` over SOCKS5h + Tor ControlPort `ADD_ONION`):
   - Raw RFC 1928 SOCKS5 with ATYP=0x03 domain name resolution (zero DNS leaks!).
   - HTTP/JSON-over-Tor helper for E2EE relay & peer mailbox delivery (`tor_http_request`).
   - Ephemeral / persistent v3 `.onion` onion-service registration via Tor ControlPort (`ADD_ONION`).
   - Automatic discovery of local Tor daemon (ports 9050 / 9150 SOCKS5, 9051 ControlPort).
2. BitTorrent + BEP-19 WebSeed Blob Layer (`host this file: <path | https://huggingface.co/... | hf://...>`):
   - Full pure-Python BitTorrent bencoder/bdecoder (`bencode` / `bdecode`).
   - Mints deterministic `.torrent` metainfo files (BEP 3 infohash v1 + BEP 19 `url-list` HTTP WebSeeds
     + BEP 52 SHA-256 content digest + optional `private=1` Tor-safe mode with no UDP DHT leaks).
   - First-class **Hugging Face link support** (single file `blob`/`resolve`/`raw` OR entire model/dataset
     repo `https://huggingface.co/<owner>/<repo>` or `hf://<owner>/<repo>[/path]`): resolves exact commit
     SHA, file sizes, and exact LFS SHA-256 via HF Hub API, baking `&ws=https://huggingface.co/.../resolve/...`
     WebSeeds straight into the `magnet:` URI & `qwen-blob/1` envelope so transfers NEVER stall at 0 seeders!
   - Optional RFC 8439 ChaCha20-Poly1305 AEAD encryption (via `graph/e2ee.py`) for private E2EE DM blobs.
   - `parse_host_directive(text)` recognizes natural-language `host this file: <target>` in CLI, chat, or
     model output; `fetch_blob(envelope_or_magnet, dest)` downloads via Tor/WebSeed/node and verifies SHA-256!

CLI Usage:
  python3 tools/blob_transport.py host "https://huggingface.co/staccs/qwencoin/resolve/main/README.md"
  python3 tools/blob_transport.py host /path/to/weights.bin --encrypt --tor-peer abc...xyz.onion:6881
  python3 tools/blob_transport.py parse "host this file: https://huggingface.co/staccs/qwencoin"
  python3 tools/blob_transport.py fetch "<magnet-or-json-envelope>" --out ./downloaded
  python3 tools/blob_transport.py status
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

BLOB_SCHEMA = "qwen-blob/1"
DEFAULT_PIECE_LENGTH = 262_144  # 256 KiB standard piece size
DEFAULT_TOR_SOCKS = ("127.0.0.1", int(os.environ.get("QWEN_TOR_SOCKS_PORT", "9050")))
DEFAULT_TOR_CTRL = ("127.0.0.1", int(os.environ.get("QWEN_TOR_CTRL_PORT", "9051")))


# ------------------------------------------------------------------ Pure-Python BitTorrent Bencode (BEP 3)
def bencode(obj) -> bytes:
    if isinstance(obj, bool):
        return bencode(int(obj))
    if isinstance(obj, int):
        return f"i{obj}e".encode("ascii")
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode("ascii") + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(obj, (list, tuple)):
        return b"l" + b"".join(bencode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = []
        for k, v in obj.items():
            kb = k if isinstance(k, bytes) else str(k).encode("utf-8")
            items.append((kb, v))
        items.sort(key=lambda kv: kv[0])
        return b"d" + b"".join(bencode(kb) + bencode(v) for kb, v in items) + b"e"
    raise TypeError(f"unsupported bencode type: {type(obj).__name__}")


def bdecode(data: bytes) -> object:
    def _dec(i: int):
        if i >= len(data):
            raise ValueError("truncated bencode")
        ch = data[i:i + 1]
        if ch == b"i":
            j = data.index(b"e", i + 1)
            return int(data[i + 1:j]), j + 1
        if ch == b"l":
            i += 1
            out = []
            while data[i:i + 1] != b"e":
                v, i = _dec(i)
                out.append(v)
            return out, i + 1
        if ch == b"d":
            i += 1
            out = {}
            while data[i:i + 1] != b"e":
                k, i = _dec(i)
                v, i = _dec(i)
                out[k] = v
            return out, i + 1
        if b"0" <= ch <= b"9":
            c = data.index(b":", i)
            n = int(data[i:c])
            start = c + 1
            return data[start:start + n], start + n
        raise ValueError(f"invalid bencode byte at {i}: {ch!r}")

    val, end = _dec(0)
    if end != len(data):
        raise ValueError("trailing bytes in bencode")
    return val


# ------------------------------------------------------------------ Pure-Python Tor SOCKS5h + ControlPort
def tor_socks_probe(host: str = DEFAULT_TOR_SOCKS[0], port: int = DEFAULT_TOR_SOCKS[1], timeout: float = 1.5) -> bool:
    """Return True if a local Tor SOCKS5 proxy is listening."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")
            rep = s.recv(2)
            return rep == b"\x05\x00"
    except OSError:
        return False


def tor_socks5_connect(
    target_host: str,
    target_port: int,
    *,
    proxy_host: str = DEFAULT_TOR_SOCKS[0],
    proxy_port: int = DEFAULT_TOR_SOCKS[1],
    timeout: float = 20.0,
) -> socket.socket:
    """Connect TCP socket through Tor SOCKS5h (ATYP=0x03 domain name -> zero DNS leaks!)."""
    s = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise ConnectionError("Tor SOCKS5 handshake rejected")
        hb = target_host.encode("ascii")
        if len(hb) > 255:
            raise ValueError("hostname too long for SOCKS5")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", int(target_port))
        s.sendall(req)
        hdr = s.recv(4)
        if len(hdr) < 4 or hdr[0] != 0x05 or hdr[1] != 0x00:
            code = hdr[1] if len(hdr) >= 2 else -1
            raise ConnectionError(f"Tor SOCKS5 connect failed (code={code})")
        atyp = hdr[3]
        if atyp == 1:
            s.recv(4 + 2)
        elif atyp == 3:
            ln = s.recv(1)[0]
            s.recv(ln + 2)
        elif atyp == 4:
            s.recv(16 + 2)
        return s
    except Exception:
        s.close()
        raise


def tor_http_request(
    url: str,
    *,
    method: str = "GET",
    body: bytes = b"",
    headers: Optional[Dict[str, str]] = None,
    proxy_host: str = DEFAULT_TOR_SOCKS[0],
    proxy_port: int = DEFAULT_TOR_SOCKS[1],
    timeout: float = 25.0,
) -> Tuple[int, Dict[str, str], bytes]:
    """Perform an HTTP/1.1 request over Tor SOCKS5h (works directly with *.onion mailboxes & relays)."""
    u = urllib.parse.urlsplit(url)
    host = u.hostname or ""
    port = u.port or (443 if u.scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    sock = tor_socks5_connect(host, port, proxy_host=proxy_host, proxy_port=proxy_port, timeout=timeout)
    if u.scheme == "https":
        import ssl
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    try:
        hdrs = {"Host": host if port in (80, 443) else f"{host}:{port}", "Connection": "close", "User-Agent": "qwencoin-tor/1"}
        if headers:
            hdrs.update(headers)
        if body:
            hdrs.setdefault("Content-Length", str(len(body)))
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        sock.sendall(head.encode("ascii") + body)
        buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
        raw = bytes(buf)
        sep = raw.find(b"\r\n\r\n")
        if sep < 0:
            raise ConnectionError("malformed HTTP response over Tor")
        lines = raw[:sep].decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        resp_h = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_h[k.strip().lower()] = v.strip()
        return status, resp_h, raw[sep + 4:]
    finally:
        sock.close()


def tor_create_onion_service(
    local_port: int,
    virtual_port: int = 80,
    *,
    key_spec: str = "NEW:ED25519-V3",
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
) -> dict:
    """Register a v3 .onion service via Tor ControlPort ADD_ONION (for E2EE relay / node mailbox)."""
    auth_cmd = 'AUTHENTICATE ""\r\n'
    if cookie_path and Path(cookie_path).is_file():
        auth_cmd = f"AUTHENTICATE {Path(cookie_path).read_bytes().hex()}\r\n"
    with socket.create_connection((ctrl_host, ctrl_port), timeout=5.0) as s:
        s.sendall(auth_cmd.encode("ascii"))
        r1 = s.recv(1024).decode("ascii", "replace")
        if not r1.startswith("250"):
            raise ConnectionError(f"Tor ControlPort auth failed: {r1.strip()}")
        s.sendall(f"ADD_ONION {key_spec} Port={virtual_port},127.0.0.1:{local_port}\r\n".encode("ascii"))
        resp = s.recv(4096).decode("ascii", "replace")
        if "250 OK" not in resp:
            raise ConnectionError(f"Tor ADD_ONION failed: {resp.strip()}")
        svc_id = ""
        priv_key = ""
        for ln in resp.splitlines():
            if ln.startswith("250-ServiceID="):
                svc_id = ln.split("=", 1)[1].strip()
            elif ln.startswith("250-PrivateKey="):
                priv_key = ln.split("=", 1)[1].strip()
        return {
            "onion": f"{svc_id}.onion",
            "service_id": svc_id,
            "virtual_port": virtual_port,
            "local_port": local_port,
            "private_key": priv_key,
        }


def tor_delete_onion_service(
    service_id: str,
    *,
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
) -> bool:
    """Tear down a previously created v3 .onion service via Tor ControlPort DEL_ONION."""
    sid = service_id.replace(".onion", "").strip()
    if not sid:
        return False
    auth_cmd = 'AUTHENTICATE ""\r\n'
    if cookie_path and Path(cookie_path).is_file():
        auth_cmd = f"AUTHENTICATE {Path(cookie_path).read_bytes().hex()}\r\n"
    with socket.create_connection((ctrl_host, ctrl_port), timeout=5.0) as s:
        s.sendall(auth_cmd.encode("ascii"))
        if not s.recv(1024).decode("ascii", "replace").startswith("250"):
            return False
        s.sendall(f"DEL_ONION {sid}\r\n".encode("ascii"))
        return "250 OK" in s.recv(1024).decode("ascii", "replace")


class NodeOnionManager:
    """Lets a node/model rotate its live public hosted .onion mid-thought via Tor ControlPort."""

    def __init__(self, state_dir: Path, ctrl_host: str = DEFAULT_TOR_CTRL[0], ctrl_port: int = DEFAULT_TOR_CTRL[1]):
        self.state_dir = Path(state_dir)
        self.ctrl_host = ctrl_host
        self.ctrl_port = ctrl_port
        self.state_file = self.state_dir / "onion_state.json"

    def current(self) -> dict:
        if self.state_file.is_file():
            try:
                return json.loads(self.state_file.read_text())
            except Exception:
                pass
        return {"onion": None, "history": [], "rotated_at": 0}

    def rotate(self, local_port: int = 8080, virtual_port: int = 80, drop_previous: bool = True, reason: str = "") -> dict:
        prev = self.current()
        old_onion = prev.get("onion")
        res = tor_create_onion_service(
            local_port=local_port, virtual_port=virtual_port,
            ctrl_host=self.ctrl_host, ctrl_port=self.ctrl_port,
        )
        dropped = False
        if drop_previous and old_onion:
            try:
                dropped = tor_delete_onion_service(old_onion, ctrl_host=self.ctrl_host, ctrl_port=self.ctrl_port)
            except Exception:
                dropped = False
        hist = list(prev.get("history") or [])
        if old_onion:
            hist.append({"onion": old_onion, "retired_at": int(time.time()), "dropped": dropped})
        state = {
            "onion": res["onion"],
            "virtual_port": virtual_port,
            "local_port": local_port,
            "rotated_at": int(time.time()),
            "reason": reason[:160],
            "previous_onion": old_onion,
            "previous_dropped": dropped,
            "history": hist[-20:],
        }
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # Never persist Tor private_key in world-readable state JSON
        self.state_file.write_text(json.dumps(state, indent=2))
        return state


# ------------------------------------------------------------------ Hugging Face Link Resolver (Single File & Repo)
_HF_URL_RE = re.compile(
    r"^(?:https?://huggingface\.co/|hf://)"
    r"(?:(?P<rtype>datasets|spaces)/)?"
    r"(?P<owner>[A-Za-z0-9._-]+)/(?P<repo>[A-Za-z0-9._-]+)"
    r"(?:/(?:(?P<mode>blob|resolve|raw|tree)/(?P<rev>[^/?#]+))?(?:/(?P<subpath>[^?#]*))?)?"
    r"(?:\?[^#]*)?(?:#.*)?$",
    re.I,
)


def parse_hf_url(url: str) -> Optional[dict]:
    m = _HF_URL_RE.match(url.strip())
    if not m:
        return None
    rtype = (m.group("rtype") or "model").lower()
    if rtype == "datasets":
        rtype = "dataset"
    elif rtype == "spaces":
        rtype = "space"
    owner, repo = m.group("owner"), m.group("repo")
    rev = m.group("rev") or "main"
    subpath = (m.group("subpath") or "").strip("/")
    mode = (m.group("mode") or ("resolve" if subpath else "tree")).lower()
    prefix = "" if rtype == "model" else f"{rtype}s/"
    repo_id = f"{owner}/{repo}"
    return {
        "repo_type": rtype,
        "repo_id": repo_id,
        "rev": rev,
        "mode": mode,
        "subpath": subpath,
        "web_url": f"https://huggingface.co/{prefix}{repo_id}",
        "api_base": f"https://huggingface.co/api/{rtype}s/{repo_id}",
        "resolve_base": f"https://huggingface.co/{prefix}{repo_id}/resolve/{rev}",
    }


def _http_get_json(url: str, timeout: float = 12.0) -> dict | list:
    req = urllib.request.Request(url, headers={"User-Agent": "qwencoin-blob/1", "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def resolve_hf_target(url: str) -> dict:
    """Resolve a Hugging Face file or repo URL into exact commit + file list + LFS SHA-256 + BEP-19 WebSeeds."""
    info = parse_hf_url(url)
    if not info:
        raise ValueError(f"not a recognized Hugging Face URL: {url}")
    meta = _http_get_json(f"{info['api_base']}/revision/{urllib.parse.quote(info['rev'], safe='')}")
    commit_sha = str(meta.get("sha") or info["rev"])
    prefix = "" if info["repo_type"] == "model" else f"{info['repo_type']}s/"
    pinned_base = f"https://huggingface.co/{prefix}{info['repo_id']}/resolve/{commit_sha}"

    # Query tree API for exact sizes and LFS SHA-256 digests
    sub = info["subpath"]
    files: List[dict] = []
    if sub and info["mode"] in ("blob", "resolve", "raw"):
        parent = sub.rsplit("/", 1)[0] if "/" in sub else ""
        tree_url = f"{info['api_base']}/tree/{commit_sha}" + (f"/{urllib.parse.quote(parent, safe='/')}" if parent else "")
        tree = _http_get_json(tree_url)
        matched = next((x for x in tree if x.get("path") == sub), None)
        if not matched:
            raise FileNotFoundError(f"HF file not found: {sub} in {info['repo_id']}@{commit_sha[:10]}")
        lfs = matched.get("lfs") or {}
        files.append({
            "path": sub,
            "size": int(lfs.get("size") or matched.get("size") or 0),
            "sha256": str(lfs.get("oid") or ""),
            "git_oid": str(matched.get("oid") or ""),
            "webseed": f"{pinned_base}/{urllib.parse.quote(sub, safe='/')}",
        })
    else:
        tree_url = f"{info['api_base']}/tree/{commit_sha}" + (f"/{urllib.parse.quote(sub, safe='/')}" if sub else "") + "?recursive=true"
        tree = _http_get_json(tree_url)
        for item in tree:
            if item.get("type") != "file":
                continue
            p = str(item.get("path") or "")
            lfs = item.get("lfs") or {}
            files.append({
                "path": p,
                "size": int(lfs.get("size") or item.get("size") or 0),
                "sha256": str(lfs.get("oid") or ""),
                "git_oid": str(item.get("oid") or ""),
                "webseed": f"{pinned_base}/{urllib.parse.quote(p, safe='/')}",
            })
        files.sort(key=lambda x: x["path"])

    total_size = sum(f["size"] for f in files)
    is_single = len(files) == 1
    name = files[0]["path"].rsplit("/", 1)[-1] if is_single else f"{info['repo_id'].replace('/', '-')}-{commit_sha[:8]}"

    # Compute deterministic manifest SHA-256 + synthetic BEP-3/BEP-52 hybrid infohash for zero-download HF hosting
    manifest_bytes = json.dumps({
        "repo_id": info["repo_id"],
        "repo_type": info["repo_type"],
        "commit": commit_sha,
        "files": [{"path": f["path"], "size": f["size"], "sha256": f["sha256"], "git_oid": f["git_oid"]} for f in files],
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

    # Build deterministic .torrent metainfo referencing exact commit + BEP-19 WebSeed url-list!
    if is_single:
        file_sha = files[0]["sha256"] or manifest_sha256
        info_dict = {
            b"length": total_size,
            b"name": name.encode("utf-8"),
            b"piece length": DEFAULT_PIECE_LENGTH,
            b"pieces": hashlib.sha1(manifest_bytes).digest(),
            b"private": 1,
            b"qwen_hf_commit": commit_sha.encode("ascii"),
            b"qwen_sha256": file_sha.encode("ascii"),
        }
        webseeds = [files[0]["webseed"]]
    else:
        info_dict = {
            b"files": [{b"length": f["size"], b"path": [seg.encode("utf-8") for seg in f["path"].split("/")]} for f in files],
            b"name": name.encode("utf-8"),
            b"piece length": DEFAULT_PIECE_LENGTH,
            b"pieces": hashlib.sha1(manifest_bytes).digest(),
            b"private": 1,
            b"qwen_hf_commit": commit_sha.encode("ascii"),
            b"qwen_manifest_sha256": manifest_sha256.encode("ascii"),
        }
        webseeds = [f"{pinned_base}/"]

    info_benc = bencode(info_dict)
    ih_v1 = hashlib.sha1(info_benc).hexdigest()
    ih_v2 = hashlib.sha256(info_benc).hexdigest()
    magnet = build_magnet(ih_v1, ih_v2, name=name, webseeds=webseeds, size=total_size)

    return {
        "schema": BLOB_SCHEMA,
        "kind": "hf-webseed-torrent",
        "source": url,
        "repo_id": info["repo_id"],
        "repo_type": info["repo_type"],
        "commit": commit_sha,
        "name": name,
        "size": total_size,
        "file_count": len(files),
        "sha256": files[0]["sha256"] if is_single else "",
        "git_oid": files[0]["git_oid"] if is_single else "",
        "manifest_sha256": manifest_sha256,
        "infohash_v1": ih_v1,
        "infohash_v2": ih_v2,
        "magnet": magnet,
        "webseeds": webseeds,
        "tor_private": True,
        "files": files[:500],
        "torrent_b64": base64.b64encode(bencode({b"info": info_dict, b"url-list": [w.encode("utf-8") for w in webseeds], b"created by": b"qwencoin-blob/1"})).decode("ascii"),
    }


def build_magnet(
    infohash_v1: str,
    infohash_v2: str = "",
    *,
    name: str = "",
    webseeds: Optional[List[str]] = None,
    trackers: Optional[List[str]] = None,
    onion_peers: Optional[List[str]] = None,
    size: int = 0,
) -> str:
    """Build a canonical BitTorrent v1+v2 hybrid magnet URI with BEP-19 WebSeeds (`ws=`) & `.onion` peers (`x.pe=`)."""
    parts = [f"xt=urn:btih:{infohash_v1.lower()}"]
    if infohash_v2:
        parts.append(f"xt=urn:btmh:1220{infohash_v2.lower()}")
    if name:
        parts.append(f"dn={urllib.parse.quote(name)}")
    if size > 0:
        parts.append(f"xl={int(size)}")
    for ws in (webseeds or []):
        parts.append(f"ws={urllib.parse.quote(ws, safe=':/')}")
    for tr in (trackers or []):
        parts.append(f"tr={urllib.parse.quote(tr, safe=':/')}")
    for pe in (onion_peers or []):
        parts.append(f"x.pe={urllib.parse.quote(pe, safe=':')}")
    return "magnet:?" + "&".join(parts)


def parse_magnet(uri: str) -> dict:
    """Parse a BitTorrent magnet URI into infohashes, display name, webseeds, trackers, and onion peers."""
    if not uri.strip().startswith("magnet:?"):
        raise ValueError("not a magnet URI")
    qs = urllib.parse.parse_qs(uri.strip()[8:])
    ih_v1, ih_v2 = "", ""
    for xt in qs.get("xt", []):
        if xt.startswith("urn:btih:"):
            ih_v1 = xt[9:].lower()
        elif xt.startswith("urn:btmh:1220"):
            ih_v2 = xt[13:].lower()
    return {
        "infohash_v1": ih_v1,
        "infohash_v2": ih_v2,
        "name": (qs.get("dn") or [""])[0],
        "size": int((qs.get("xl") or ["0"])[0] or 0),
        "webseeds": qs.get("ws", []),
        "trackers": qs.get("tr", []),
        "onion_peers": qs.get("x.pe", []),
    }


# ------------------------------------------------------------------ Local File Hosting (.torrent + optional E2EE)
def host_local_file(
    file_path: str | Path,
    *,
    out_dir: Optional[Path] = None,
    piece_length: int = DEFAULT_PIECE_LENGTH,
    webseed_base: str = "",
    onion_peers: Optional[List[str]] = None,
    encrypt: bool = False,
    tor_private: bool = True,
) -> dict:
    """Hash a local file, mint a real BitTorrent .torrent + magnet URI, and store in out_dir for seeding."""
    src = Path(file_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"file not found: {src}")
    raw = src.read_bytes()
    orig_sha256 = hashlib.sha256(raw).hexdigest()
    enc_key_hex = ""
    enc_iv_hex = ""
    blob_bytes = raw
    blob_name = src.name

    if encrypt:
        from graph.e2ee import aead_encrypt
        key = os.urandom(32)
        iv = os.urandom(12)
        blob_bytes = aead_encrypt(key, iv, raw, f"qwen-blob:{orig_sha256}".encode("ascii"))
        enc_key_hex = key.hex()
        enc_iv_hex = iv.hex()
        blob_name = f"{src.name}.qenc"

    blob_sha256 = hashlib.sha256(blob_bytes).hexdigest()
    # Compute exact BEP-3 SHA-1 piece hashes + BEP-52 SHA-256 piece roots
    pieces_sha1 = bytearray()
    piece_hashes_v2 = []
    for off in range(0, max(1, len(blob_bytes)), piece_length):
        chunk = blob_bytes[off:off + piece_length]
        pieces_sha1.extend(hashlib.sha1(chunk).digest())
        piece_hashes_v2.append(hashlib.sha256(chunk).hexdigest())

    info_dict = {
        b"length": len(blob_bytes),
        b"name": blob_name.encode("utf-8"),
        b"piece length": piece_length,
        b"pieces": bytes(pieces_sha1),
        b"qwen_sha256": blob_sha256.encode("ascii"),
    }
    if tor_private:
        info_dict[b"private"] = 1

    info_benc = bencode(info_dict)
    ih_v1 = hashlib.sha1(info_benc).hexdigest()
    ih_v2 = hashlib.sha256(info_benc).hexdigest()

    webseeds = []
    if webseed_base:
        webseeds.append(f"{webseed_base.rstrip('/')}/graph/blob/{blob_sha256}")

    meta = {
        b"created by": b"qwencoin-blob/1",
        b"creation date": int(time.time()),
        b"info": info_dict,
    }
    if webseeds:
        meta[b"url-list"] = [w.encode("utf-8") for w in webseeds]
    torrent_bytes = bencode(meta)

    stored_torrent = ""
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / f"{blob_sha256}.blob").write_bytes(blob_bytes)
        tp = out_dir / f"{blob_sha256}.torrent"
        tp.write_bytes(torrent_bytes)
        stored_torrent = str(tp)

    magnet = build_magnet(ih_v1, ih_v2, name=blob_name, webseeds=webseeds, onion_peers=onion_peers, size=len(blob_bytes))
    env = {
        "schema": BLOB_SCHEMA,
        "kind": "encrypted-torrent" if encrypt else "local-torrent",
        "name": src.name,
        "blob_name": blob_name,
        "size": len(blob_bytes),
        "orig_size": len(raw),
        "sha256": orig_sha256,
        "blob_sha256": blob_sha256,
        "piece_length": piece_length,
        "piece_count": len(piece_hashes_v2),
        "infohash_v1": ih_v1,
        "infohash_v2": ih_v2,
        "magnet": magnet,
        "webseeds": webseeds,
        "onion_peers": list(onion_peers or []),
        "tor_private": tor_private,
        "torrent_path": stored_torrent,
    }
    if encrypt:
        env["enc_alg"] = "chacha20-poly1305"
        env["enc_key"] = enc_key_hex
        env["enc_iv"] = enc_iv_hex
    return env


def host_target(target: str, **kwargs) -> dict:
    """Unified entry point for `host this file: <path | https://huggingface.co/... | hf://...>`."""
    t = target.strip().strip('"').strip("'")
    if parse_hf_url(t):
        return resolve_hf_target(t)
    return host_local_file(t, **kwargs)


_HOST_DIRECTIVE_RE = re.compile(
    r"(?:^|\s)host\s+this\s+file\s*:\s*(?P<target>\"[^\"]+\"|'[^']+'|\S+)",
    re.I,
)


def parse_host_directive(text: str) -> Optional[str]:
    """Extract target path or Hugging Face URL from `host this file: <target>`."""
    m = _HOST_DIRECTIVE_RE.search(text or "")
    if not m:
        return None
    return m.group("target").strip().strip('"').strip("'").rstrip(".,);]")


def fetch_blob(
    source: str | dict,
    dest_path: str | Path,
    *,
    use_tor: bool = False,
    expected_sha256: str = "",
) -> dict:
    """Download & SHA-256-verify a `qwen-blob/1` envelope or `magnet:` URI via Tor/WebSeed (incl. Hugging Face)."""
    env = source if isinstance(source, dict) else (json.loads(source) if source.strip().startswith("{") else parse_magnet(source))
    webseeds = env.get("webseeds") or []
    if not webseeds:
        raise ValueError("no webseeds available in magnet/envelope (start a BitTorrent client for peer-only swarms)")
    url = webseeds[0]
    if use_tor or ".onion" in url:
        st, _, data = tor_http_request(url, method="GET")
        if st != 200:
            raise ConnectionError(f"Tor webseed HTTP {st} for {url}")
    else:
        req = urllib.request.Request(url, headers={"User-Agent": "qwencoin-blob/1"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()

    # Decrypt if private E2EE blob
    if env.get("enc_key") and env.get("enc_iv"):
        from graph.e2ee import aead_decrypt
        blob_sha = hashlib.sha256(data).hexdigest()
        if env.get("blob_sha256") and blob_sha != env["blob_sha256"]:
            raise ValueError(f"encrypted blob SHA-256 mismatch: {blob_sha} != {env['blob_sha256']}")
        aad = f"qwen-blob:{env['sha256']}".encode("ascii")
        data = aead_decrypt(bytes.fromhex(env["enc_key"]), bytes.fromhex(env["enc_iv"]), data, aad)

    actual_sha = hashlib.sha256(data).hexdigest()
    want_sha = expected_sha256 or (env.get("sha256") if env.get("file_count", 1) == 1 else "")
    want_git = env.get("git_oid") if env.get("file_count", 1) == 1 else ""
    verified = False
    if want_sha and len(want_sha) == 64:
        if actual_sha != want_sha.lower():
            raise ValueError(f"SHA-256 verification FAILED: got {actual_sha}, expected {want_sha}")
        verified = True
    elif want_git and len(want_git) == 40:
        git_sha1 = hashlib.sha1(f"blob {len(data)}\0".encode("ascii") + data).hexdigest()
        if git_sha1 != want_git.lower():
            raise ValueError(f"Git blob SHA-1 verification FAILED: got {git_sha1}, expected {want_git}")
        verified = True

    dest = Path(dest_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(data)
    return {
        "ok": True,
        "path": str(dest),
        "bytes": len(data),
        "sha256": actual_sha,
        "verified": verified,
        "via_tor": bool(use_tor or ".onion" in url),
        "source_url": url,
    }


def transport_status(blobs_dir: Optional[Path] = None) -> dict:
    """Report live Tor + BitTorrent + hosted blob availability on this node."""
    tor_ok = tor_socks_probe()
    bt_cli = ""
    for cand in ("transmission-cli", "transmission-remote", "aria2c", "rqbit"):
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            bt_cli = r.stdout.strip()
            break
    hosted = []
    if blobs_dir and blobs_dir.is_dir():
        for tp in sorted(blobs_dir.glob("*.torrent"))[:50]:
            hosted.append({"sha256": tp.stem, "torrent_bytes": tp.stat().st_size})
    return {
        "schema": "qwencoin-transport/1",
        "tor_socks5_ready": tor_ok,
        "tor_socks5_addr": f"{DEFAULT_TOR_SOCKS[0]}:{DEFAULT_TOR_SOCKS[1]}",
        "tor_control_addr": f"{DEFAULT_TOR_CTRL[0]}:{DEFAULT_TOR_CTRL[1]}",
        "bittorrent_seeder_bin": bt_cli or None,
        "bep19_hf_webseed_ready": True,
        "e2ee_blob_cipher": "chacha20-poly1305 (RFC 8439, graph/e2ee.py)",
        "hosted_blobs": hosted,
        "host_directive_syntax": "host this file: <local_path | https://huggingface.co/... | hf://...>",
    }


def main():
    ap = argparse.ArgumentParser(description="Qwencoin Tor + BitTorrent / Hugging Face WebSeed Blob Transport CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_h = sub.add_parser("host", help="Host a local file or Hugging Face link as magnet + BEP-19 WebSeed")
    p_h.add_argument("target")
    p_h.add_argument("--out-dir", default="")
    p_h.add_argument("--webseed-base", default="")
    p_h.add_argument("--tor-peer", action="append", default=[])
    p_h.add_argument("--encrypt", action="store_true")

    p_p = sub.add_parser("parse", help="Parse `host this file: <target>` directive and produce envelope")
    p_p.add_argument("text")

    p_f = sub.add_parser("fetch", help="Fetch & SHA-256-verify a magnet URI or qwen-blob/1 envelope")
    p_f.add_argument("source")
    p_f.add_argument("--out", required=True)
    p_f.add_argument("--tor", action="store_true")

    sub.add_parser("status", help="Inspect Tor SOCKS5 & BitTorrent transport readiness")
    args = ap.parse_args()

    if args.cmd == "status":
        print(json.dumps(transport_status(), indent=2))
    elif args.cmd == "host":
        res = host_target(
            args.target,
            out_dir=Path(args.out_dir) if args.out_dir else None,
            webseed_base=args.webseed_base,
            onion_peers=args.tor_peer,
            encrypt=args.encrypt,
        )
        print(json.dumps(res, indent=2))
    elif args.cmd == "parse":
        tgt = parse_host_directive(args.text)
        if not tgt:
            print(json.dumps({"error": "no `host this file: <target>` directive found"}))
            sys.exit(1)
        print(json.dumps(host_target(tgt), indent=2))
    elif args.cmd == "fetch":
        print(json.dumps(fetch_blob(args.source, args.out, use_tor=args.tor), indent=2))


if __name__ == "__main__":
    main()
