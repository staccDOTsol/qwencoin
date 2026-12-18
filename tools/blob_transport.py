#!/usr/bin/env python3
"""Tor SOCKS5/Onion Messaging Transport + BitTorrent v1/v2 & BEP-19 Hugging Face WebSeed Blob Layer.

Pure-Python stdlib implementation (zero external pip dependencies required) enabling BOTH:
1. Tor Transport Layer (`tor://` & `*.onion` over SOCKS5h + Tor ControlPort `ADD_ONION`/`DEL_ONION`):
   - Raw RFC 1928 SOCKS5 with ATYP=0x03 domain name resolution (zero DNS leaks!).
   - HTTP/JSON-over-Tor helper for E2EE relay & peer mailbox delivery (`tor_http_request`).
   - Detached v3 `.onion` hidden-service creation (`ADD_ONION NEW:ED25519-V3 Flags=Detach`), live listing
     (`GETINFO onions/detached`), and mid-thought rotation (`DEL_ONION` + `ADD_ONION`) with automatic
     Tor ControlPort CookieAuthentication discovery.
   - BIP340-signed `QWG-ONION1:` rotation announcements (`graph/e2ee.py`) so peers follow rotated `.onion`
     addresses cryptographically bound to the node's existing secp256k1 identity key.
2. BitTorrent + BEP-19 WebSeed Blob Layer (`host this file: <path | https://huggingface.co/... | hf://...>`):
   - Full pure-Python BitTorrent bencoder/bdecoder (`bencode` / `bdecode`).
   - Mints deterministic `.torrent` metainfo files (BEP 3 infohash v1 + BEP 19 `url-list` HTTP WebSeeds
     + BEP 52 SHA-256 content digest + optional `private=1` Tor-safe mode with no UDP DHT leaks).
   - First-class **Hugging Face link support** (single file `blob`/`resolve`/`raw` OR entire model/dataset
     repo `https://huggingface.co/<owner>/<repo>` or `hf://<owner>/<repo>[/path]`): resolves exact commit
     SHA, file sizes, and exact LFS SHA-256 / Git-blob SHA-1 via HF Hub API, baking
     `&ws=https://huggingface.co/.../resolve/...` WebSeeds straight into the `magnet:` URI & `qwen-blob/1`.
   - Optional RFC 8439 ChaCha20-Poly1305 AEAD encryption (via `graph/e2ee.py`) for private E2EE DM blobs.
   - Range-capable BEP-19 HTTP WebSeed + `.onion` E2EE Peer Mailbox (`BlobStore`, `NodeTransportDaemon`).

CLI Usage:
  python3 tools/blob_transport.py host "https://huggingface.co/staccs/qwencoin/resolve/main/README.md"
  python3 tools/blob_transport.py host /path/to/weights.bin --encrypt --out-dir ./blobs
  python3 tools/blob_transport.py parse "host this file: https://huggingface.co/staccs/qwencoin"
  python3 tools/blob_transport.py fetch "<magnet-or-json-envelope>" --out ./downloaded [--tor]
  python3 tools/blob_transport.py onion status | ensure | rotate [--port 8080] [--reason "..."]
  python3 tools/blob_transport.py send "http://<peer>.onion/graph/onion-inbox" '{"hello":"tor"}'
  python3 tools/blob_transport.py serve --port 18082 --blobs-dir ./run/blobs --onion
  python3 tools/blob_transport.py status
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.server
import json
import os
import re
import socket
import socketserver
import struct
import subprocess
import sys
import threading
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
def find_tor_cookie(hint_dir: Optional[Path] = None) -> Optional[str]:
    """Auto-discover a readable Tor ControlPort auth cookie file."""
    cands: List[Path] = []
    if os.environ.get("QWEN_TOR_COOKIE"):
        cands.append(Path(os.environ["QWEN_TOR_COOKIE"]))
    if hint_dir:
        cands.append(Path(hint_dir) / "control_auth_cookie")
        cands.append(Path(hint_dir).parent / "tor" / "control_auth_cookie")
    cands.extend([
        ROOT / "run" / "tor" / "control_auth_cookie",
        Path("/qwencoin/run/tor/control_auth_cookie"),
        Path.home() / "qwencoin" / "run" / "tor" / "control_auth_cookie",
        Path("/var/lib/tor/control_auth_cookie"),
        Path("/run/tor/control.authcookie"),
        Path("/opt/homebrew/var/lib/tor/control_auth_cookie"),
    ])
    for p in cands:
        try:
            if p.is_file() and os.access(p, os.R_OK):
                return str(p)
        except OSError:
            continue
    return None


def _tor_ctrl_cmd(
    commands: List[str],
    *,
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
    hint_dir: Optional[Path] = None,
    timeout: float = 8.0,
) -> List[str]:
    """Authenticate to Tor ControlPort (CookieAuth or null) and execute one or more commands."""
    cpath = cookie_path or find_tor_cookie(hint_dir)
    auth_cmd = f"AUTHENTICATE {Path(cpath).read_bytes().hex()}\r\n" if (cpath and Path(cpath).is_file()) else 'AUTHENTICATE ""\r\n'
    with socket.create_connection((ctrl_host, ctrl_port), timeout=timeout) as s:
        s.settimeout(timeout)

        def _recv_reply() -> str:
            buf = bytearray()
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf.extend(chunk)
                txt = buf.decode("ascii", "replace")
                lines = [ln for ln in txt.split("\r\n") if ln]
                if lines and len(lines[-1]) >= 4 and lines[-1][:3].isdigit() and lines[-1][3] == " ":
                    return txt
            return buf.decode("ascii", "replace")

        s.sendall(auth_cmd.encode("ascii"))
        r1 = _recv_reply()
        if not r1.startswith("250"):
            # Fallback to empty auth in case a mock or unauthenticated ControlPort is running
            if cpath:
                s.sendall(b'AUTHENTICATE ""\r\n')
                r1 = _recv_reply()
            if not r1.startswith("250"):
                raise ConnectionError(f"Tor ControlPort auth failed: {r1.strip()}")
        out = []
        for cmd in commands:
            s.sendall((cmd.rstrip("\r\n") + "\r\n").encode("ascii"))
            out.append(_recv_reply())
        return out


def tor_socks_probe(host: str = DEFAULT_TOR_SOCKS[0], port: int = DEFAULT_TOR_SOCKS[1], timeout: float = 1.5) -> bool:
    """Return True if a local Tor SOCKS5 proxy is listening."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.sendall(b"\x05\x01\x00")
            rep = s.recv(2)
            return rep == b"\x05\x00"
    except OSError:
        return False


def tor_ctrl_probe(
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
    hint_dir: Optional[Path] = None,
) -> bool:
    """Return True if Tor ControlPort is reachable and authenticated."""
    try:
        res = _tor_ctrl_cmd(["GETINFO version"], ctrl_host=ctrl_host, ctrl_port=ctrl_port, cookie_path=cookie_path, hint_dir=hint_dir, timeout=2.0)
        return bool(res and "250" in res[0])
    except Exception:
        return False


def tor_list_onions(
    *,
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
    hint_dir: Optional[Path] = None,
) -> List[str]:
    """Query Tor ControlPort for currently active detached v3 .onion services."""
    try:
        res = _tor_ctrl_cmd(["GETINFO onions/detached"], ctrl_host=ctrl_host, ctrl_port=ctrl_port, cookie_path=cookie_path, hint_dir=hint_dir, timeout=3.0)
        raw = res[0] if res else ""
        found = []
        for ln in raw.splitlines():
            s = ln.strip()
            if s.startswith("250-onions/detached="):
                val = s.split("=", 1)[1].strip()
                if val:
                    found.append(val if val.endswith(".onion") else f"{val}.onion")
            elif s.startswith("250+onions/detached="):
                continue
            elif re.fullmatch(r"[a-z2-7]{56}", s):
                found.append(f"{s}.onion")
        return found
    except Exception:
        return []


def tor_socks5_connect(
    target_host: str,
    target_port: int,
    *,
    proxy_host: str = DEFAULT_TOR_SOCKS[0],
    proxy_port: int = DEFAULT_TOR_SOCKS[1],
    timeout: float = 35.0,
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


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        sz_s = data[i:j].split(b";", 1)[0].strip()
        if not sz_s:
            break
        sz = int(sz_s, 16)
        i = j + 2
        if sz == 0:
            break
        out.extend(data[i:i + sz])
        i += sz + 2
    return bytes(out)


def tor_http_request(
    url: str,
    *,
    method: str = "GET",
    body: bytes = b"",
    headers: Optional[Dict[str, str]] = None,
    proxy_host: str = DEFAULT_TOR_SOCKS[0],
    proxy_port: int = DEFAULT_TOR_SOCKS[1],
    timeout: float = 40.0,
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
        payload = raw[sep + 4:]
        if "chunked" in resp_h.get("transfer-encoding", "").lower():
            payload = _decode_chunked(payload)
        return status, resp_h, payload
    finally:
        sock.close()


def tor_create_onion_service(
    local_port: int,
    virtual_port: int = 80,
    *,
    bt_local_port: int = 0,
    bt_virtual_port: int = 6881,
    key_spec: str = "NEW:ED25519-V3",
    detach: bool = True,
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
    hint_dir: Optional[Path] = None,
) -> dict:
    """Register a live detached v3 .onion service via Tor ControlPort ADD_ONION (HTTP + optional BitTorrent BEP-3 :6881)."""
    flags = " Flags=Detach" if detach else ""
    ports = f"Port={virtual_port},127.0.0.1:{local_port}"
    if bt_local_port and int(bt_local_port) > 0:
        ports += f" Port={bt_virtual_port},127.0.0.1:{int(bt_local_port)}"
    cmd = f"ADD_ONION {key_spec}{flags} {ports}"
    resp = _tor_ctrl_cmd([cmd], ctrl_host=ctrl_host, ctrl_port=ctrl_port, cookie_path=cookie_path, hint_dir=hint_dir)[0]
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
        "bt_port": bt_virtual_port if bt_local_port else 0,
        "detached": detach,
        "private_key": priv_key,
    }


def tor_delete_onion_service(
    service_id: str,
    *,
    ctrl_host: str = DEFAULT_TOR_CTRL[0],
    ctrl_port: int = DEFAULT_TOR_CTRL[1],
    cookie_path: Optional[str] = None,
    hint_dir: Optional[Path] = None,
) -> bool:
    """Tear down a previously created v3 .onion service via Tor ControlPort DEL_ONION."""
    sid = service_id.replace(".onion", "").strip()
    if not sid:
        return False
    try:
        resp = _tor_ctrl_cmd([f"DEL_ONION {sid}"], ctrl_host=ctrl_host, ctrl_port=ctrl_port, cookie_path=cookie_path, hint_dir=hint_dir)[0]
        return "250 OK" in resp
    except Exception:
        return False


class NodeOnionManager:
    """Lets a node/model rotate its live public hosted .onion mid-thought via Tor ControlPort."""

    def __init__(
        self,
        state_dir: Path,
        ctrl_host: str = DEFAULT_TOR_CTRL[0],
        ctrl_port: int = DEFAULT_TOR_CTRL[1],
        cookie_path: Optional[str] = None,
    ):
        self.state_dir = Path(state_dir)
        self.ctrl_host = ctrl_host
        self.ctrl_port = ctrl_port
        self.cookie_path = cookie_path
        self.state_file = self.state_dir / "onion_state.json"

    def current(self) -> dict:
        if self.state_file.is_file():
            try:
                st = json.loads(self.state_file.read_text())
                if isinstance(st, dict):
                    return st
            except Exception:
                pass
        return {"onion": None, "seq": 0, "history": [], "rotated_at": 0}

    def list_live(self) -> List[str]:
        return tor_list_onions(
            ctrl_host=self.ctrl_host,
            ctrl_port=self.ctrl_port,
            cookie_path=self.cookie_path,
            hint_dir=self.state_dir,
        )

    def ensure(self, local_port: int = 8080, virtual_port: int = 80, bt_local_port: int = 6881, reason: str = "bootstrap") -> dict:
        """Ensure an active detached .onion service exists in Tor; create one if missing."""
        cur = self.current()
        live = set(self.list_live())
        if cur.get("onion") and cur["onion"] in live:
            cur["live_in_tor"] = True
            return cur
        return self.rotate(local_port=local_port, virtual_port=virtual_port, bt_local_port=bt_local_port, drop_previous=False, reason=reason)

    def rotate(
        self,
        local_port: int = 8080,
        virtual_port: int = 80,
        bt_local_port: int = 6881,
        drop_previous: bool = True,
        reason: str = "",
        announce_sec: Optional[bytes] = None,
        capabilities: Optional[List[str]] = None,
    ) -> dict:
        prev = self.current()
        old_onion = prev.get("onion")
        seq = int(prev.get("seq") or 0) + 1
        res = tor_create_onion_service(
            local_port=local_port,
            virtual_port=virtual_port,
            bt_local_port=bt_local_port,
            detach=True,
            ctrl_host=self.ctrl_host,
            ctrl_port=self.ctrl_port,
            cookie_path=self.cookie_path,
            hint_dir=self.state_dir,
        )
        dropped = False
        if drop_previous and old_onion and old_onion != res["onion"]:
            dropped = tor_delete_onion_service(
                old_onion,
                ctrl_host=self.ctrl_host,
                ctrl_port=self.ctrl_port,
                cookie_path=self.cookie_path,
                hint_dir=self.state_dir,
            )
        hist = list(prev.get("history") or [])
        if old_onion:
            hist.append({"onion": old_onion, "retired_at": int(time.time()), "dropped": dropped})
        announcement = ""
        if announce_sec:
            from graph.e2ee import sign_onion_announcement
            announcement = sign_onion_announcement(
                announce_sec,
                res["onion"],
                prev_onion=old_onion or "",
                seq=seq,
                virtual_port=virtual_port,
                caps=capabilities or ["mailbox", "blob", "webseed"],
                reason=reason,
            )
        state = {
            "onion": res["onion"],
            "onion_url": f"http://{res['onion']}" + ("" if virtual_port == 80 else f":{virtual_port}"),
            "seq": seq,
            "virtual_port": virtual_port,
            "local_port": local_port,
            "detached": True,
            "rotated_at": int(time.time()),
            "reason": reason[:160],
            "previous_onion": old_onion,
            "previous_dropped": dropped,
            "announcement": announcement,
            "history": hist[-20:],
        }
        self.state_dir.mkdir(parents=True, exist_ok=True)
        # Never persist Tor private_key in world-readable state JSON
        self.state_file.write_text(json.dumps(state, indent=2))
        return state


# ------------------------------------------------------------------ Peer Onion Inbox & Signed Announcements
def inbox_append(blobs_dir: Path, entry: dict, max_items: int = 250) -> dict:
    """Append a verified Tor/E2EE message or signed QWG-ONION1 announcement into the node's mailbox."""
    from graph.e2ee import parse_envelope, verify_onion_announcement

    blobs_dir = Path(blobs_dir)
    blobs_dir.mkdir(parents=True, exist_ok=True)
    raw_text = str(entry.get("envelope") or entry.get("payload") or entry.get("text") or "").strip()
    kind = "raw"
    meta: dict = {}
    if raw_text.startswith("QWG-ONION1:"):
        ann = verify_onion_announcement(raw_text)
        if not ann:
            raise ValueError("invalid BIP340 signature on QWG-ONION1 announcement")
        kind = "onion_announcement"
        meta = ann
    elif raw_text.startswith(("QWG-DM1:", "QWG-GC1:")):
        parsed = parse_envelope(raw_text)
        if not parsed:
            raise ValueError("malformed QWG E2EE envelope")
        kind = f"e2ee_{parsed['t']}"
        meta = {"from": parsed.get("from"), "to": parsed.get("to"), "room": parsed.get("room")}
    elif isinstance(entry.get("blob"), dict) and entry["blob"].get("schema") == BLOB_SCHEMA:
        kind = "blob_offer"
        meta = {"infohash_v1": entry["blob"].get("infohash_v1"), "name": entry["blob"].get("name"), "size": entry["blob"].get("size")}
    elif raw_text.startswith("{"):
        try:
            obj = json.loads(raw_text)
            if obj.get("schema") == BLOB_SCHEMA:
                kind = "blob_offer"
                meta = {"infohash_v1": obj.get("infohash_v1"), "name": obj.get("name"), "size": obj.get("size")}
        except Exception:
            pass

    rec = {
        "id": hashlib.sha256(f"{time.time_ns()}:{raw_text[:256]}".encode("utf-8")).hexdigest()[:16],
        "received_at": int(time.time()),
        "kind": kind,
        "from_onion": str(entry.get("from_onion") or "")[:96],
        "envelope": raw_text[:32768],
        "meta": meta,
    }
    p = blobs_dir / "inbox.jsonl"
    lines = p.read_text().splitlines() if p.is_file() else []
    lines.append(json.dumps(rec, separators=(",", ":"), ensure_ascii=False))
    if len(lines) > max_items:
        lines = lines[-max_items:]
    p.write_text("\n".join(lines) + "\n")
    return rec


def inbox_list(blobs_dir: Path, kind: str = "", limit: int = 40) -> List[dict]:
    p = Path(blobs_dir) / "inbox.jsonl"
    if not p.is_file():
        return []
    out = []
    for ln in reversed(p.read_text().splitlines()):
        if not ln.strip():
            continue
        try:
            rec = json.loads(ln)
            if kind and rec.get("kind") != kind:
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        except Exception:
            continue
    return out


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

    manifest_bytes = json.dumps({
        "repo_id": info["repo_id"],
        "repo_type": info["repo_type"],
        "commit": commit_sha,
        "files": [{"path": f["path"], "size": f["size"], "sha256": f["sha256"], "git_oid": f["git_oid"]} for f in files],
    }, separators=(",", ":"), sort_keys=True).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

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


# ------------------------------------------------------------------ Local File Hosting (.torrent + BEP-19 Index + E2EE)
def _update_blob_index(out_dir: Path, rec: dict) -> None:
    idx_p = out_dir / "index.json"
    idx = {}
    if idx_p.is_file():
        try:
            idx = json.loads(idx_p.read_text())
        except Exception:
            idx = {}
    sha = rec["blob_sha256"]
    ih1 = rec["infohash_v1"]
    meta = {
        "blob_sha256": sha,
        "orig_sha256": rec["sha256"],
        "infohash_v1": ih1,
        "infohash_v2": rec["infohash_v2"],
        "name": rec["blob_name"],
        "size": rec["size"],
        "encrypted": rec["kind"] == "encrypted-torrent",
        "hosted_at": int(time.time()),
    }
    idx[sha] = meta
    idx[ih1] = meta
    idx_p.write_text(json.dumps(idx, indent=2))


def lookup_hosted_blob(blobs_dir: Path, key: str) -> Optional[Tuple[Path, Path, dict]]:
    """Resolve a 64-hex blob SHA-256 or 40-hex BitTorrent infohash_v1 to (blob_path, torrent_path, meta)."""
    k = re.sub(r"[^0-9a-fA-F]", "", key or "").lower()
    if len(k) not in (40, 64):
        return None
    blobs_dir = Path(blobs_dir)
    idx_p = blobs_dir / "index.json"
    meta = {}
    sha = k if len(k) == 64 else ""
    if idx_p.is_file():
        try:
            idx = json.loads(idx_p.read_text())
            if k in idx:
                meta = idx[k]
                sha = meta.get("blob_sha256") or sha
        except Exception:
            pass
    if not sha:
        return None
    bp = blobs_dir / f"{sha}.blob"
    tp = blobs_dir / f"{sha}.torrent"
    if not bp.is_file():
        return None
    return bp, tp, meta


def host_local_file(
    file_path: str | Path,
    *,
    out_dir: Optional[Path] = None,
    piece_length: int = DEFAULT_PIECE_LENGTH,
    webseed_base: str = "",
    webseed_bases: Optional[List[str]] = None,
    onion_peers: Optional[List[str]] = None,
    encrypt: bool = False,
    tor_private: bool = True,
) -> dict:
    """Hash a local file, mint a real BitTorrent .torrent + magnet URI, and store in out_dir for BEP-19 seeding."""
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

    bases = []
    if webseed_base:
        bases.append(webseed_base)
    for b in (webseed_bases or []):
        if b and b not in bases:
            bases.append(b)
    webseeds = [f"{b.rstrip('/')}/graph/blob/{blob_sha256}" for b in bases]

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
        out_dir = Path(out_dir)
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
    if out_dir is not None:
        _update_blob_index(out_dir, env)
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
    decrypt_sec: Optional[bytes] = None,
) -> dict:
    """Download & SHA-256-verify a `qwen-blob/1` envelope, `magnet:` URI, or decrypted `QWG-DM1`/`QWG-GC1` envelope."""
    if isinstance(source, str) and source.strip().startswith(("QWG-DM1:", "QWG-GC1:")):
        if not decrypt_sec:
            raise ValueError("decrypt_sec required to unwrap QWG-DM1/QWG-GC1 blob envelope")
        from graph.e2ee import decrypt_envelope
        dec = decrypt_envelope(decrypt_sec, source.strip())
        source = dec["text"]
    env = source if isinstance(source, dict) else (json.loads(source) if source.strip().startswith("{") else parse_magnet(source))
    webseeds = env.get("webseeds") or []
    if not webseeds:
        raise ValueError("no webseeds available in magnet/envelope (start a BitTorrent client for peer-only swarms)")
    # Prefer .onion webseed when use_tor=True and one is present
    ordered = sorted(webseeds, key=lambda u: (0 if (use_tor and ".onion" in u) else 1))
    last_err = None
    data = None
    used_url = ""
    for url in ordered:
        try:
            if use_tor or ".onion" in url:
                st, _, data = tor_http_request(url, method="GET")
                if st != 200:
                    raise ConnectionError(f"Tor webseed HTTP {st} for {url}")
            else:
                req = urllib.request.Request(url, headers={"User-Agent": "qwencoin-blob/1"})
                with urllib.request.urlopen(req, timeout=60) as r:
                    data = r.read()
            used_url = url
            break
        except Exception as ex:
            last_err = ex
            continue
    if data is None:
        raise ConnectionError(f"all webseeds failed ({last_err})")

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
        "via_tor": bool(use_tor or ".onion" in used_url),
        "source_url": used_url,
    }


def serve_blob_range(blobs_dir: Path, key: str, range_header: str = "") -> Tuple[int, Dict[str, str], bytes]:
    """Build an HTTP 200/206 BEP-19 WebSeed response for `/graph/blob/<key>[.torrent]`."""
    want_torrent = key.endswith(".torrent")
    stem = key[:-8] if want_torrent else key
    hit = lookup_hosted_blob(blobs_dir, stem)
    if not hit:
        return 404, {"Content-Type": "application/json"}, b'{"error":"blob not found"}'
    bp, tp, meta = hit
    if want_torrent:
        if not tp.is_file():
            return 404, {"Content-Type": "application/json"}, b'{"error":"torrent metainfo not found"}'
        raw = tp.read_bytes()
        return 200, {
            "Content-Type": "application/x-bittorrent",
            "Content-Disposition": f'attachment; filename="{stem}.torrent"',
            "Cache-Control": "public, max-age=3600",
        }, raw
    total = bp.stat().st_size
    base_h = {
        "Content-Type": "application/octet-stream",
        "Accept-Ranges": "bytes",
        "ETag": f'"{bp.stem}"',
        "Cache-Control": "public, max-age=86400, immutable",
    }
    if range_header and range_header.startswith("bytes="):
        spec = range_header[6:].split(",", 1)[0].strip()
        if "-" in spec:
            lo_s, hi_s = spec.split("-", 1)
            lo = int(lo_s) if lo_s else 0
            hi = int(hi_s) if hi_s else total - 1
            hi = min(hi, total - 1)
            if 0 <= lo <= hi < total:
                with bp.open("rb") as f:
                    f.seek(lo)
                    chunk = f.read(hi - lo + 1)
                base_h["Content-Range"] = f"bytes {lo}-{hi}/{total}"
                return 206, base_h, chunk
            return 416, {"Content-Range": f"bytes */{total}"}, b""
    return 200, base_h, bp.read_bytes()


def _bt_seeder_probe(port: int = 6881) -> bool:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


class BitTorrentPeerSeeder:
    """Pure-Python BEP-3 BitTorrent TCP Peer Wire Seeder (handshake + bitfield + unchoke + piece serving).

    Runs on 127.0.0.1:6881 and is exposed on port 6881 of the node's Tor v3 .onion so real BitTorrent
    clients and Tor peers can swarm-download hosted blobs directly over Tor without clearnet IP leaks!
    """

    def __init__(self, blobs_dir: Path, host: str = "127.0.0.1", port: int = 6881):
        self.blobs_dir = Path(blobs_dir)
        self.host = host
        self.port = port
        self.peer_id = b"-QW0100-" + hashlib.sha256(str(self.blobs_dir).encode()).digest()[:12]
        self._srv: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> int:
        bd = self.blobs_dir
        peer_id = self.peer_id

        class BTConn(socketserver.BaseRequestHandler):
            def _recv_exact(self, n: int) -> bytes:
                buf = bytearray()
                while len(buf) < n:
                    chunk = self.request.recv(n - len(buf))
                    if not chunk:
                        return b""
                    buf.extend(chunk)
                return bytes(buf)

            def handle(self):
                self.request.settimeout(20.0)
                hs = self._recv_exact(68)
                if len(hs) != 68 or hs[0] != 19 or hs[1:20] != b"BitTorrent protocol":
                    return
                ih_hex = hs[28:48].hex()
                hit = lookup_hosted_blob(bd, ih_hex)
                if not hit:
                    return
                bp, tp, meta = hit
                if not bp.is_file():
                    return
                blob_len = bp.stat().st_size
                piece_len = DEFAULT_PIECE_LENGTH
                if tp.is_file():
                    try:
                        t_obj = bdecode(tp.read_bytes())
                        piece_len = int(t_obj[b"info"][b"piece length"])
                    except Exception:
                        piece_len = DEFAULT_PIECE_LENGTH
                num_pieces = max(1, (blob_len + piece_len - 1) // piece_len)
                # Send BEP-3 handshake + full bitfield + unchoke
                self.request.sendall(b"\x13BitTorrent protocol" + bytes(8) + bytes.fromhex(ih_hex) + peer_id)
                bf = bytearray((num_pieces + 7) // 8)
                for p_i in range(num_pieces):
                    bf[p_i // 8] |= 1 << (7 - (p_i % 8))
                self.request.sendall(struct.pack("!IB", 1 + len(bf), 5) + bytes(bf))
                self.request.sendall(struct.pack("!IB", 1, 1))  # unchoke
                with bp.open("rb") as f:
                    while True:
                        len_b = self._recv_exact(4)
                        if not len_b:
                            break
                        mlen = struct.unpack("!I", len_b)[0]
                        if mlen == 0:
                            continue
                        if mlen > 65536:
                            break
                        msg = self._recv_exact(mlen)
                        if len(msg) != mlen:
                            break
                        mid = msg[0]
                        if mid == 2:  # interested
                            self.request.sendall(struct.pack("!IB", 1, 1))
                        elif mid == 6 and len(msg) == 13:  # request(index, begin, length)
                            idx, begin, req_len = struct.unpack("!III", msg[1:13])
                            if req_len <= 0 or req_len > 131072:
                                break
                            off = idx * piece_len + begin
                            if off < 0 or off >= blob_len:
                                break
                            f.seek(off)
                            blk = f.read(req_len)
                            self.request.sendall(struct.pack("!IBII", 9 + len(blk), 7, idx, begin) + blk)

        class _BTTCP(socketserver.ThreadingTCPServer):
            allow_reuse_address = True

        self._srv = _BTTCP((self.host, self.port), BTConn)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self):
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()


def bt_peer_fetch_piece(
    host: str,
    port: int,
    infohash_v1: str,
    piece_index: int = 0,
    begin: int = 0,
    length: int = 16384,
    *,
    use_tor: bool = False,
) -> bytes:
    """Real BEP-3 BitTorrent peer wire client handshake + piece fetch (direct TCP or over Tor SOCKS5h!)."""
    ih = bytes.fromhex(infohash_v1)
    pid = b"-QWCLI1-" + os.urandom(12)
    sock = tor_socks5_connect(host, port) if (use_tor or ".onion" in host) else socket.create_connection((host, port), timeout=15.0)
    try:
        sock.settimeout(25.0)
        sock.sendall(b"\x13BitTorrent protocol" + bytes(8) + ih + pid)
        def _rx(n: int) -> bytes:
            b = bytearray()
            while len(b) < n:
                c = sock.recv(n - len(b))
                if not c:
                    raise ConnectionError("peer closed during BEP-3 read")
                b.extend(c)
            return bytes(b)
        hs = _rx(68)
        if hs[0] != 19 or hs[1:20] != b"BitTorrent protocol" or hs[28:48] != ih:
            raise ConnectionError("invalid BEP-3 peer handshake")
        sock.sendall(struct.pack("!IB", 1, 2))  # interested
        sock.sendall(struct.pack("!IBIII", 13, 6, piece_index, begin, length))  # request
        for _ in range(16):
            mlen = struct.unpack("!I", _rx(4))[0]
            if mlen == 0:
                continue
            msg = _rx(mlen)
            if msg[0] == 7:  # piece
                idx, beg = struct.unpack("!II", msg[1:9])
                if idx == piece_index and beg == begin:
                    return msg[9:]
        raise ConnectionError("no BEP-3 piece received")
    finally:
        sock.close()


def transport_status(blobs_dir: Optional[Path] = None) -> dict:
    """Report live Tor + ControlPort + detached .onions + BEP-3 BitTorrent seeder + hosted blobs on this node."""
    tor_ok = tor_socks_probe()
    ctrl_ok = tor_ctrl_probe(hint_dir=blobs_dir)
    live_onions = tor_list_onions(hint_dir=blobs_dir) if ctrl_ok else []
    bt_wire_ok = _bt_seeder_probe(6881)
    bt_cli = ""
    for cand in ("aria2c", "transmission-cli", "transmission-remote", "rqbit"):
        r = subprocess.run(["which", cand], capture_output=True, text=True)
        if r.returncode == 0 and r.stdout.strip():
            bt_cli = r.stdout.strip()
            break
    hosted = []
    inbox_cnt = 0
    announcements = []
    if blobs_dir and Path(blobs_dir).is_dir():
        bd = Path(blobs_dir)
        for tp in sorted(bd.glob("*.torrent"))[:50]:
            bp = bd / f"{tp.stem}.blob"
            hosted.append({
                "sha256": tp.stem,
                "size": bp.stat().st_size if bp.is_file() else 0,
                "torrent_bytes": tp.stat().st_size,
                "webseed_path": f"/graph/blob/{tp.stem}",
                "torrent_path": f"/graph/blob/{tp.stem}.torrent",
            })
        ib = inbox_list(bd, limit=100)
        inbox_cnt = len(ib)
        announcements = [x["meta"] for x in ib if x.get("kind") == "onion_announcement"][:12]
    mgr_state = NodeOnionManager(blobs_dir).current() if blobs_dir else {"onion": None, "history": [], "rotated_at": 0}
    if mgr_state.get("onion"):
        mgr_state["live_in_tor"] = mgr_state["onion"] in live_onions
    return {
        "schema": "qwencoin-transport/1",
        "tor_socks5_ready": tor_ok,
        "tor_control_ready": ctrl_ok,
        "tor_socks5_addr": f"{DEFAULT_TOR_SOCKS[0]}:{DEFAULT_TOR_SOCKS[1]}",
        "tor_control_addr": f"{DEFAULT_TOR_CTRL[0]}:{DEFAULT_TOR_CTRL[1]}",
        "live_onions": live_onions,
        "active_onion": mgr_state,
        "bep3_bt_peer_seeder_ready": bt_wire_ok,
        "bep3_bt_peer_port": 6881,
        "bittorrent_seeder_bin": bt_cli or None,
        "bep19_hf_webseed_ready": True,
        "e2ee_blob_cipher": "chacha20-poly1305 (RFC 8439, graph/e2ee.py)",
        "hosted_blobs": hosted,
        "inbox_count": inbox_cnt,
        "signed_announcements": announcements,
        "host_directive_syntax": "host this file: <local_path | https://huggingface.co/... | hf://...>",
    }


# ------------------------------------------------------------------ Standalone Node BEP-19 WebSeed + .onion Mailbox Daemon
class NodeTransportDaemon:
    """Lightweight HTTP BEP-19 WebSeed + Tor .onion E2EE Inbox server for headless nodes."""

    def __init__(self, blobs_dir: Path, host: str = "127.0.0.1", port: int = 18082):
        self.blobs_dir = Path(blobs_dir)
        self.blobs_dir.mkdir(parents=True, exist_ok=True)
        self.host = host
        self.port = port
        self._srv: Optional[socketserver.ThreadingTCPServer] = None
        self._thread: Optional[threading.Thread] = None

    def start(self, publish_onion: bool = False) -> dict:
        bd = self.blobs_dir

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *a):
                pass

            def _send(self, code: int, hdrs: Dict[str, str], body: bytes):
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)

            def do_GET(self):
                u = urllib.parse.urlsplit(self.path)
                if u.path == "/api/v1/transport":
                    body = json.dumps(transport_status(bd)).encode("utf-8")
                    return self._send(200, {"Content-Type": "application/json"}, body)
                if u.path == "/graph/onion-inbox":
                    body = json.dumps({"messages": inbox_list(bd)}).encode("utf-8")
                    return self._send(200, {"Content-Type": "application/json"}, body)
                if u.path.startswith("/graph/blob/"):
                    key = u.path[len("/graph/blob/"):].strip("/")
                    code, hdrs, body = serve_blob_range(bd, key, self.headers.get("Range", ""))
                    return self._send(code, hdrs, body)
                return self._send(404, {"Content-Type": "application/json"}, b'{"error":"not found"}')

            do_HEAD = do_GET

            def do_POST(self):
                u = urllib.parse.urlsplit(self.path)
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0 or n > 131072:
                    return self._send(400, {"Content-Type": "application/json"}, b'{"error":"invalid body size"}')
                raw = self.rfile.read(n).decode("utf-8", "replace")
                if u.path == "/graph/onion-inbox":
                    try:
                        obj = json.loads(raw) if raw.lstrip().startswith("{") else {"envelope": raw}
                        rec = inbox_append(bd, obj)
                        return self._send(201, {"Content-Type": "application/json"}, json.dumps({"ok": True, "received": rec}).encode("utf-8"))
                    except Exception as ex:
                        return self._send(400, {"Content-Type": "application/json"}, json.dumps({"error": str(ex)[:200]}).encode("utf-8"))
                return self._send(404, {"Content-Type": "application/json"}, b'{"error":"not found"}')

        class _TCP(socketserver.ThreadingTCPServer):
            allow_reuse_address = True

        self._srv = _TCP((self.host, self.port), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        self._bt_seeder: Optional[BitTorrentPeerSeeder] = None
        bt_port = 0
        try:
            self._bt_seeder = BitTorrentPeerSeeder(self.blobs_dir, host="127.0.0.1", port=6881)
            bt_port = self._bt_seeder.start()
        except OSError:
            self._bt_seeder = None
            bt_port = 6881 if _bt_seeder_probe(6881) else 0
        info = {"host": self.host, "port": self.port, "bep3_bt_port": bt_port, "blobs_dir": str(self.blobs_dir)}
        if publish_onion:
            mgr = NodeOnionManager(self.blobs_dir)
            info["onion"] = mgr.ensure(local_port=self.port, virtual_port=80, bt_local_port=bt_port or 6881, reason="node-transport-daemon")
        return info

    def stop(self):
        if getattr(self, "_bt_seeder", None):
            try:
                self._bt_seeder.stop()
            except Exception:
                pass
        if self._srv:
            self._srv.shutdown()
            self._srv.server_close()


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
    p_p.add_argument("--out-dir", default="")
    p_p.add_argument("--encrypt", action="store_true")

    p_f = sub.add_parser("fetch", help="Fetch & SHA-256-verify a magnet URI, qwen-blob/1, or QWG-DM1 envelope")
    p_f.add_argument("source")
    p_f.add_argument("--out", required=True)
    p_f.add_argument("--tor", action="store_true")
    p_f.add_argument("--decrypt-sec", default="")

    p_o = sub.add_parser("onion", help="Manage live detached Tor v3 .onion hidden service (status | ensure | rotate)")
    p_o.add_argument("action", choices=("status", "ensure", "rotate"))
    p_o.add_argument("--state-dir", default=str(ROOT / "run" / "blobs"))
    p_o.add_argument("--port", type=int, default=8080)
    p_o.add_argument("--virtual-port", type=int, default=80)
    p_o.add_argument("--reason", default="")
    p_o.add_argument("--sign-sec", default="", help="64-hex BIP340 secp256k1 key to sign QWG-ONION1 announcement")

    p_s = sub.add_parser("send", help="Send JSON or E2EE QWG-DM1 (optionally with hosted file/HF blob) over Tor .onion")
    p_s.add_argument("url", help="Target http://<peer>.onion/graph/onion-inbox URL")
    p_s.add_argument("payload", help="JSON/text message")
    p_s.add_argument("--dm-to", default="", help="Recipient 64-hex BIP340 pubkey (encrypts as QWG-DM1)")
    p_s.add_argument("--sec", default="", help="Sender 64-hex BIP340 private key")
    p_s.add_argument("--attach", default="", help="Optional local file or HF link to host & embed inside the message")

    p_srv = sub.add_parser("serve", help="Run standalone BEP-19 WebSeed + Tor .onion E2EE inbox daemon")
    p_srv.add_argument("--port", type=int, default=18082)
    p_srv.add_argument("--blobs-dir", default=str(ROOT / "run" / "blobs"))
    p_srv.add_argument("--onion", action="store_true")

    p_st = sub.add_parser("status", help="Inspect live Tor SOCKS5, ControlPort, .onions & BitTorrent transport readiness")
    p_st.add_argument("--blobs-dir", default=str(ROOT / "run" / "blobs"))
    args = ap.parse_args()

    if args.cmd == "status":
        print(json.dumps(transport_status(Path(args.blobs_dir)), indent=2))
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
        print(json.dumps(host_target(tgt, out_dir=Path(args.out_dir) if args.out_dir else None, encrypt=args.encrypt), indent=2))
    elif args.cmd == "fetch":
        sec_b = bytes.fromhex(args.decrypt_sec) if args.decrypt_sec else None
        print(json.dumps(fetch_blob(args.source, args.out, use_tor=args.tor, decrypt_sec=sec_b), indent=2))
    elif args.cmd == "onion":
        mgr = NodeOnionManager(Path(args.state_dir))
        if args.action == "status":
            print(json.dumps({"current": mgr.current(), "live_in_tor": mgr.list_live()}, indent=2))
        elif args.action == "ensure":
            print(json.dumps(mgr.ensure(local_port=args.port, virtual_port=args.virtual_port, reason=args.reason or "cli-ensure"), indent=2))
        else:
            sec_b = bytes.fromhex(args.sign_sec) if args.sign_sec else None
            print(json.dumps(mgr.rotate(local_port=args.port, virtual_port=args.virtual_port, reason=args.reason, announce_sec=sec_b), indent=2))
    elif args.cmd == "send":
        msg = args.payload
        if args.attach:
            env = host_target(args.attach, encrypt=bool(args.dm_to and not parse_hf_url(args.attach)))
            msg = json.dumps({"text": msg, "blob": {k: v for k, v in env.items() if k not in ("torrent_b64", "files")}})
        if args.dm_to and args.sec:
            from graph.e2ee import encrypt_dm
            msg = encrypt_dm(bytes.fromhex(args.sec), bytes.fromhex(args.dm_to), msg)
        body = json.dumps({"envelope": msg}).encode("utf-8")
        st, _, resp = tor_http_request(args.url, method="POST", body=body, headers={"Content-Type": "application/json"})
        print(json.dumps({"status": st, "response": resp.decode("utf-8", "replace")}, indent=2))
    elif args.cmd == "serve":
        d = NodeTransportDaemon(Path(args.blobs_dir), port=args.port)
        info = d.start(publish_onion=args.onion)
        print(json.dumps(info, indent=2), flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            d.stop()


if __name__ == "__main__":
    main()
