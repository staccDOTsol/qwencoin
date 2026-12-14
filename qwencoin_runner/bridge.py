#!/usr/bin/env python3
"""Zero-Redownload HF-to-Node & aichat.fyi Compute Worker Bridge (`qwencoin-bridge` / `aichat-join`).

Pure Python 3 stdlib CLI (zero external dependencies) that:
  1. Scans local model caches (`~/.cache/huggingface/hub`, `~/.lmstudio/models`,
     `~/.ollama/models`, `~/.cache/lm-studio`) for ALREADY-DOWNLOADED `staccs/*`
     GGUF and MLX/Safetensors models plus co-located Qwencoin/Leanify circuit shards.
  2. Probes live local inference servers (`ollama` :11434, `lmstudio` :1234,
     `llama-server` :8080, `gguf_circuit_proxy` :8787, `qwencoin-runner` :8089).
  3. Attaches a local endpoint directly as a BIP-340 Schnorr authenticated RFC 6455
     WebSocket compute worker for `aichat.fyi` (`/v1/workers/connect`) WITHOUT
     redownloading 20GB of weights or compiling C++/Rust.
  4. Handles `aichat.fyi`'s fail-closed BIP-340 pubkey allowlist gracefully by
     emitting exact enrollment metadata and local proxy fallback instructions
     rather than crashing with an opaque HTTP 403.

Security invariant:
  - Private worker keys are stored with mode 0600 and NEVER printed or logged.
  - Never reads or displays wallet JSONs, seed phrases, HF tokens, or `.env` files.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import http.client
import json
import os
import queue
import re
import secrets
import select
import signal
import socket
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

# ===========================================================================
# Pure-Stdlib BIP-340 Schnorr (exact wire parity with qwencoin worker_auth.py)
# ===========================================================================

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
WS_OP_CONT = 0x0
WS_OP_TEXT = 0x1
WS_OP_BINARY = 0x2
WS_OP_CLOSE = 0x8
WS_OP_PING = 0x9
WS_OP_PONG = 0xA

DEFAULT_GATEWAY_WS = "wss://aichat.fyi/v1/workers/connect"
DEFAULT_GATEWAY_HTTP = "https://aichat.fyi"
DEFAULT_KEY_REL = Path(".config") / "qwencoin" / "worker.key"

_SPLIT_GGUF_RE = re.compile(r"^(.*)-(\d{5})-of-(\d{5})\.gguf$", re.IGNORECASE)
_STACCS_MODEL_HINT_RE = re.compile(
    r"(staccs|qwencoin|qwork|lecore|inkling-2-mini|leanify|qwen4-35b-a3b|deepseek-v4\.1-flash)",
    re.IGNORECASE,
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BTC_BECH32_RE = re.compile(r"^(?:bc1|tb1)[ac-hj-np-z02-9]{11,87}$")
_BTC_BASE58_RE = re.compile(r"^[13][1-9A-HJ-NP-Za-km-z]{25,34}$")


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _tagged_hash(tag: str, data: bytes) -> bytes:
    t = _sha256(tag.encode("utf-8"))
    return _sha256(t + t + data)


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def _point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= SECP_N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int] | None = None
    addend: tuple[int, int] | None = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _lift_x(x_bytes: bytes) -> tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP_P:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        raise ValueError("invalid secp256k1 x")
    return (x, y if (y % 2 == 0) else SECP_P - y)


def _even_priv(sec: bytes) -> tuple[int, bytes]:
    if len(sec) != 32:
        raise ValueError("seckey must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, SECP_G)
    assert pt is not None
    d = d0 if (pt[1] % 2 == 0) else (SECP_N - d0)
    return d, pt[0].to_bytes(32, "big")


def generate_seckey_hex() -> str:
    while True:
        raw = secrets.token_bytes(32)
        d = int.from_bytes(raw, "big")
        if 1 <= d < SECP_N:
            return raw.hex()


def derive_pubkey_hex(seckey_hex: str) -> str:
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    return px.hex()


def schnorr_sign(seckey_bytes: bytes, msg32: bytes) -> bytes:
    d, px = _even_priv(seckey_bytes)
    aux = secrets.token_bytes(32)
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg32), "big") % SECP_N
    if k0 == 0:
        raise ValueError("zero nonce")
    r_pt = _point_mul(k0, SECP_G)
    assert r_pt is not None
    k = k0 if (r_pt[1] % 2 == 0) else (SECP_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % SECP_N
    s = (k + e * d) % SECP_N
    return rx + s.to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = _lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= SECP_P or s >= SECP_N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % SECP_N
        r_pt = _point_add(_point_mul(s, SECP_G), _point_mul(SECP_N - e, pt))
        return r_pt is not None and (r_pt[1] % 2 == 0) and r_pt[0] == r
    except Exception:
        return False


def worker_auth_digest(path: str, ts: int | str, nonce: str) -> bytes:
    return _sha256(f"qwg-worker-auth-v1:{path}:{ts}:{nonce}".encode("utf-8"))


def validate_payout_address(address: str | None) -> tuple[bool, str, str]:
    """Validate optional non-PII payout address (Elysium 0x, BTC bech32/base58, or 64-hex BIP-340 pubkey)."""
    raw = str(address or "").strip()
    if not raw:
        return True, "", "none"
    if len(raw) > 128 or any(ch.isspace() for ch in raw):
        return False, "", "invalid"
    if _EVM_ADDR_RE.fullmatch(raw):
        return True, raw, "elysium"
    low = raw.lower()
    if _BTC_BECH32_RE.fullmatch(low):
        return True, low, "btc_bech32"
    if _BTC_BASE58_RE.fullmatch(raw):
        return True, raw, "btc_legacy"
    if _HEX64_RE.fullmatch(low):
        return True, low, "bip340_pubkey"
    return False, "", "invalid"


def worker_hello_digest(worker_id: str, pubkey_hex: str, payout_address: str, ts: int | str) -> bytes:
    return _sha256(
        f"qwg-worker-hello-v1:{worker_id}:{pubkey_hex.strip().lower()}:{payout_address.strip()}:{ts}".encode("utf-8")
    )


def sign_worker_hello(
    seckey_hex: str,
    *,
    worker_id: str,
    payout_address: str = "",
    ts: int | None = None,
) -> dict[str, Any]:
    """Sign worker registration hello metadata binding worker_id + payout_address to BIP-340 pubkey."""
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    pub_hex = px.hex()
    ok_p, norm_payout, payout_rail = validate_payout_address(payout_address)
    if not ok_p:
        raise ValueError(f"invalid_payout_address:{payout_address}")
    eff_ts = int(time.time()) if ts is None else int(ts)
    digest = worker_hello_digest(worker_id, pub_hex, norm_payout, eff_ts)
    sig = schnorr_sign(sec, digest)
    return {
        "pubkey": pub_hex,
        "payout_address": norm_payout,
        "payout_rail": payout_rail,
        "hello_ts": eff_ts,
        "hello_sig": sig.hex(),
    }


def build_bip340_worker_headers(
    seckey_hex: str,
    path: str = "/v1/workers/connect",
    *,
    ts: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    sec = bytes.fromhex(seckey_hex.strip())
    _, px = _even_priv(sec)
    eff_ts = int(time.time()) if ts is None else int(ts)
    eff_nonce = nonce.strip().lower() if nonce is not None else secrets.token_hex(16)
    digest = worker_auth_digest(path, eff_ts, eff_nonce)
    sig = schnorr_sign(sec, digest)
    return {
        "X-Worker-Pubkey": px.hex(),
        "X-Worker-Ts": str(eff_ts),
        "X-Worker-Nonce": eff_nonce,
        "X-Worker-Sig": sig.hex(),
    }


def ensure_worker_keyfile(key_path: Path, *, overwrite: bool = False) -> dict[str, Any]:
    """Ensure a 0600 BIP-340 worker keyfile exists; return ONLY public metadata."""
    kp = key_path.expanduser()
    kp.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(kp.parent, 0o700)
    except OSError:
        pass
    created = False
    if overwrite or not kp.is_file():
        sec_hex = generate_seckey_hex()
        fd = os.open(str(kp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (sec_hex + "\n").encode("ascii"))
        finally:
            os.close(fd)
        created = True
    else:
        sec_hex = kp.read_text(encoding="utf-8").strip()
    pub_hex = derive_pubkey_hex(sec_hex)
    return {
        "ok": True,
        "created": created,
        "key_file": str(kp),
        "pubkey": pub_hex,
    }


# ===========================================================================
# Pure-Stdlib RFC 6455 WebSocket Client (parity with qwencoin ws_proto.py)
# ===========================================================================

class WebSocketClosed(Exception):
    """Raised when the WebSocket peer closes or drops."""


class WebSocketHandshakeError(RuntimeError):
    """Raised when the HTTP 101 WebSocket upgrade fails."""

    def __init__(self, status_code: int, status_line: str, body: str = "") -> None:
        super().__init__(f"WebSocket handshake failed (HTTP {status_code}): {status_line}")
        self.status_code = status_code
        self.status_line = status_line
        self.body = body


def compute_ws_accept(sec_websocket_key: str) -> str:
    raw = (sec_websocket_key.strip() + WS_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise WebSocketClosed("EOF while reading WebSocket frame")
        buf.extend(chunk)
    return bytes(buf)


def _apply_mask(data: bytes, mask: bytes) -> bytes:
    if not data:
        return b""
    out = bytearray(len(data))
    for i, b in enumerate(data):
        out[i] = b ^ mask[i & 3]
    return bytes(out)


class WSConnection:
    """Thread-safe RFC 6455 WebSocket framing wrapper over a TCP/TLS socket."""

    def __init__(self, sock: socket.socket, *, is_client: bool = True) -> None:
        self.sock = sock
        self.is_client = is_client
        self._send_lock = threading.Lock()
        self.closed = False

    def send_frame(self, opcode: int, payload: bytes = b"") -> None:
        if self.closed:
            raise WebSocketClosed("socket closed")
        hdr = bytearray([0x80 | (opcode & 0x0F)])
        mask_bit = 0x80 if self.is_client else 0x00
        length = len(payload)
        if length < 126:
            hdr.append(mask_bit | length)
        elif length < 65536:
            hdr.append(mask_bit | 126)
            hdr.extend(struct.pack("!H", length))
        else:
            hdr.append(mask_bit | 127)
            hdr.extend(struct.pack("!Q", length))
        if self.is_client:
            mask = os.urandom(4)
            hdr.extend(mask)
            body = _apply_mask(payload, mask)
        else:
            body = payload
        with self._send_lock:
            try:
                self.sock.sendall(bytes(hdr) + body)
            except OSError as exc:
                self.closed = True
                raise WebSocketClosed(str(exc)) from exc

    def send_json(self, obj: Any) -> None:
        self.send_frame(WS_OP_TEXT, json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def recv_frame(self, max_bytes: int = 8 << 20) -> tuple[int, bytes]:
        while True:
            b1, b2 = _recv_exact(self.sock, 2)
            fin = bool(b1 & 0x80)
            opcode = b1 & 0x0F
            masked = bool(b2 & 0x80)
            length = b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", _recv_exact(self.sock, 2))[0]
            elif length == 127:
                length = struct.unpack("!Q", _recv_exact(self.sock, 8))[0]
            if length > max_bytes:
                self.close(1009, "message too big")
                raise WebSocketClosed("message too big")
            mask = _recv_exact(self.sock, 4) if masked else b""
            data = _recv_exact(self.sock, length) if length else b""
            if masked:
                data = _apply_mask(data, mask)
            if opcode == WS_OP_PING:
                try:
                    self.send_frame(WS_OP_PONG, data)
                except WebSocketClosed:
                    pass
                continue
            if opcode == WS_OP_PONG:
                continue
            if opcode == WS_OP_CLOSE:
                self.closed = True
                raise WebSocketClosed("peer sent close frame")
            if fin:
                return opcode, data

            chunks = [data]
            total = len(data)
            first_op = opcode
            while True:
                fb1, fb2 = _recv_exact(self.sock, 2)
                ffin = bool(fb1 & 0x80)
                fop = fb1 & 0x0F
                fmasked = bool(fb2 & 0x80)
                flen = fb2 & 0x7F
                if flen == 126:
                    flen = struct.unpack("!H", _recv_exact(self.sock, 2))[0]
                elif flen == 127:
                    flen = struct.unpack("!Q", _recv_exact(self.sock, 8))[0]
                if total + flen > max_bytes:
                    self.close(1009, "message too big")
                    raise WebSocketClosed("message too big")
                fmask = _recv_exact(self.sock, 4) if fmasked else b""
                fdata = _recv_exact(self.sock, flen) if flen else b""
                if fmasked:
                    fdata = _apply_mask(fdata, fmask)
                if fop == WS_OP_PING:
                    self.send_frame(WS_OP_PONG, fdata)
                    continue
                if fop == WS_OP_CLOSE:
                    self.closed = True
                    raise WebSocketClosed("peer sent close frame")
                chunks.append(fdata)
                total += len(fdata)
                if ffin:
                    return first_op, b"".join(chunks)

    def recv_json(self) -> Any:
        op, data = self.recv_frame()
        if op not in (WS_OP_TEXT, WS_OP_BINARY):
            raise WebSocketClosed(f"unexpected opcode {op}")
        return json.loads(data.decode("utf-8"))

    def close(self, code: int = 1000, reason: str = "") -> None:
        if not self.closed:
            try:
                payload = struct.pack("!H", code) + reason.encode("utf-8")[:100]
                self.send_frame(WS_OP_CLOSE, payload)
            except Exception:
                pass
            self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


def connect_websocket(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> WSConnection:
    parsed = urllib.parse.urlparse(url)
    use_tls = parsed.scheme == "wss"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        ctx = ssl.create_default_context()
        sock: socket.socket = ctx.wrap_socket(raw_sock, server_hostname=host)
    else:
        sock = raw_sock

    ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
    host_hdr = host if (use_tls and port == 443) or (not use_tls and port == 80) else f"{host}:{port}"
    hdr_lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_hdr}",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Key: {ws_key}",
        "Sec-WebSocket-Version: 13",
    ]
    caller_hdrs = dict(headers or {})
    if not any(k.lower() == "user-agent" for k in caller_hdrs):
        hdr_lines.append("User-Agent: qwencoin-bridge/1.0")
    for hk, hv in caller_hdrs.items():
        hdr_lines.append(f"{hk}: {hv}")
    sock.sendall(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii"))

    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise WebSocketHandshakeError(0, "EOF during handshake")
        buf += chunk
        if len(buf) > 65536:
            sock.close()
            raise WebSocketHandshakeError(0, "Handshake header overflow")
    head_raw, rest = buf.split(b"\r\n\r\n", 1)
    lines = head_raw.decode("latin1").split("\r\n")
    status_line = lines[0] if lines else ""
    parts = status_line.split(" ", 2)
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
    if status_code != 101:
        body_tail = rest.decode("utf-8", errors="replace")
        try:
            sock.settimeout(0.5)
            extra = sock.recv(4096)
            if extra:
                body_tail += extra.decode("utf-8", errors="replace")
        except OSError:
            pass
        sock.close()
        raise WebSocketHandshakeError(status_code, status_line, body_tail.strip())

    expected_accept = compute_ws_accept(ws_key)
    hdr_map: dict[str, str] = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdr_map[k.strip().lower()] = v.strip()
    if hdr_map.get("sec-websocket-accept") != expected_accept:
        sock.close()
        raise WebSocketHandshakeError(101, "Invalid Sec-WebSocket-Accept")
    return WSConnection(sock, is_client=True)


# ===========================================================================
# Local Weight Cache Scanner (HF Hub, LM Studio, Ollama, Cache-LM-Studio)
# ===========================================================================

@dataclass
class DiscoveredModel:
    repo_id: str
    source: str  # hf_hub | lmstudio | ollama | cache_lmstudio | extra
    format: str  # gguf | mlx_safetensors | safetensors
    path: str
    size_bytes: int
    shard_count: int = 1
    is_staccs: bool = False
    has_qwencoin_circuits: bool = False
    has_leanify_circuits: bool = False
    has_chat_template: bool = False
    ollama_tag: str | None = None

    @property
    def size_gib(self) -> float:
        return round(self.size_bytes / (1024 ** 3), 3)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["size_gib"] = self.size_gib
        return d


def _safe_file_size(path: Path) -> int:
    try:
        return int(path.stat().st_size)
    except OSError:
        return 0


def _infer_repo_from_hf_dir(dir_name: str) -> str | None:
    # models--staccs--Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin -> staccs/Qwen4-35B-A3B-Uncensored-GGUF-Qwencoin
    if not dir_name.startswith("models--"):
        return None
    rest = dir_name[len("models--") :]
    parts = rest.split("--", 1)
    if len(parts) == 2 and parts[0] and parts[1]:
        return f"{parts[0]}/{parts[1]}"
    return None


def _is_staccs_related(repo_id: str, path_str: str) -> bool:
    if repo_id.lower().startswith("staccs/"):
        return True
    return bool(_STACCS_MODEL_HINT_RE.search(repo_id) or _STACCS_MODEL_HINT_RE.search(path_str))


def _scan_dir_for_weights(
    root: Path,
    *,
    source: str,
    repo_hint: str | None = None,
    only_staccs: bool = False,
) -> list[DiscoveredModel]:
    if not root.is_dir():
        return []

    found: list[DiscoveredModel] = []
    # 1. Group GGUF files by split base or standalone path
    gguf_groups: dict[tuple[Path, str], list[Path]] = {}
    st_dirs: dict[Path, list[Path]] = {}

    for dirpath, _dirnames, filenames in os.walk(root):
        dp = Path(dirpath)
        for fn in filenames:
            low = fn.lower()
            fp = dp / fn
            if low.endswith(".gguf"):
                m = _SPLIT_GGUF_RE.match(fn)
                key_name = m.group(1) if m else fn
                gguf_groups.setdefault((dp, key_name), []).append(fp)
            elif low.endswith(".safetensors") and not low.startswith("model-qwencoin-circuits") and not low.startswith("model-leanify-circuits"):
                st_dirs.setdefault(dp, []).append(fp)

    for (dp, key_name), files in sorted(gguf_groups.items(), key=lambda kv: str(kv[0][0] / kv[0][1])):
        files_sorted = sorted(files)
        total_bytes = sum(_safe_file_size(f) for f in files_sorted)
        rel_parts = dp.relative_to(root).parts if dp != root else ()
        if repo_hint:
            repo_id = repo_hint
        elif len(rel_parts) >= 2:
            repo_id = f"{rel_parts[0]}/{rel_parts[1]}"
        elif len(rel_parts) == 1:
            repo_id = f"{rel_parts[0]}/{key_name}"
        else:
            repo_id = key_name

        is_staccs = _is_staccs_related(repo_id, str(files_sorted[0]))
        if only_staccs and not is_staccs:
            continue
        found.append(
            DiscoveredModel(
                repo_id=repo_id,
                source=source,
                format="gguf",
                path=str(files_sorted[0]),
                size_bytes=total_bytes,
                shard_count=len(files_sorted),
                is_staccs=is_staccs,
                has_qwencoin_circuits=(dp / "model-qwencoin-circuits.safetensors").exists(),
                has_leanify_circuits=(dp / "model-leanify-circuits.safetensors").exists(),
                has_chat_template=(dp / "chat_template.jinja").exists(),
            )
        )

    for dp, files in sorted(st_dirs.items(), key=lambda kv: str(kv[0])):
        files_sorted = sorted(files)
        total_bytes = sum(_safe_file_size(f) for f in files_sorted)
        rel_parts = dp.relative_to(root).parts if dp != root else ()
        if repo_hint:
            repo_id = repo_hint
        elif len(rel_parts) >= 2:
            repo_id = f"{rel_parts[0]}/{rel_parts[1]}"
        else:
            repo_id = dp.name
        is_staccs = _is_staccs_related(repo_id, str(dp))
        if only_staccs and not is_staccs:
            continue
        is_mlx = "mlx" in repo_id.lower() or "mlx" in str(dp).lower() or (dp / "weights.npz").exists()
        found.append(
            DiscoveredModel(
                repo_id=repo_id,
                source=source,
                format="mlx_safetensors" if is_mlx else "safetensors",
                path=str(dp),
                size_bytes=total_bytes,
                shard_count=len(files_sorted),
                is_staccs=is_staccs,
                has_qwencoin_circuits=(dp / "model-qwencoin-circuits.safetensors").exists(),
                has_leanify_circuits=(dp / "model-leanify-circuits.safetensors").exists(),
                has_chat_template=(dp / "chat_template.jinja").exists(),
            )
        )

    return found


def _scan_hf_hub(hub_dir: Path, *, only_staccs: bool = False) -> list[DiscoveredModel]:
    if not hub_dir.is_dir():
        return []
    out: list[DiscoveredModel] = []
    for entry in sorted(hub_dir.iterdir()):
        if not entry.is_dir():
            continue
        repo_id = _infer_repo_from_hf_dir(entry.name)
        if not repo_id:
            continue
        if only_staccs and not _is_staccs_related(repo_id, str(entry)):
            continue
        snaps = entry / "snapshots"
        if not snaps.is_dir():
            continue
        snap_dirs = sorted([p for p in snaps.iterdir() if p.is_dir()], key=lambda p: p.stat().st_mtime, reverse=True)
        if not snap_dirs:
            continue
        # Scan latest snapshot only to avoid double-counting identical symlinks across revisions
        out.extend(_scan_dir_for_weights(snap_dirs[0], source="hf_hub", repo_hint=repo_id, only_staccs=only_staccs))
    return out


def _scan_ollama_models(ollama_root: Path, *, only_staccs: bool = False) -> list[DiscoveredModel]:
    manifests_root = ollama_root / "manifests"
    blobs_root = ollama_root / "blobs"
    if not manifests_root.is_dir():
        return []
    out: list[DiscoveredModel] = []
    for dirpath, _dirnames, filenames in os.walk(manifests_root):
        dp = Path(dirpath)
        for fn in sorted(filenames):
            mp = dp / fn
            try:
                manifest = json.loads(mp.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(manifest, dict):
                continue
            rel = mp.relative_to(manifests_root).parts
            # Typical layout: registry/namespace/model/tag
            if len(rel) >= 3:
                ns = rel[-3]
                model_name = rel[-2]
                tag = rel[-1]
                repo_id = f"{ns}/{model_name}" if ns != "library" else model_name
                ollama_tag = f"{rel[0]}/{ns}/{model_name}:{tag}" if rel[0] != "registry.ollama.ai" else (
                    f"{model_name}:{tag}" if ns == "library" else f"{ns}/{model_name}:{tag}"
                )
            else:
                repo_id = "/".join(rel)
                ollama_tag = repo_id
            layers = manifest.get("layers") or []
            model_bytes = 0
            blob_path = str(mp)
            for layer in layers:
                if not isinstance(layer, dict):
                    continue
                mtype = str(layer.get("mediaType") or "")
                digest = str(layer.get("digest") or "")
                sz = int(layer.get("size") or 0)
                if "model" in mtype:
                    if digest.startswith("sha256:"):
                        cand = blobs_root / digest.replace(":", "-")
                        if cand.is_file():
                            blob_path = str(cand)
                            sz = max(sz, _safe_file_size(cand))
                    model_bytes += sz
            is_staccs = _is_staccs_related(repo_id, ollama_tag)
            if only_staccs and not is_staccs:
                continue
            if model_bytes > 0 or is_staccs:
                out.append(
                    DiscoveredModel(
                        repo_id=repo_id,
                        source="ollama",
                        format="gguf",
                        path=blob_path,
                        size_bytes=model_bytes,
                        shard_count=1,
                        is_staccs=is_staccs,
                        ollama_tag=ollama_tag,
                    )
                )
    return out


def scan_local_models(
    *,
    home_dir: Path | None = None,
    extra_dirs: list[Path] | None = None,
    only_staccs: bool = False,
) -> dict[str, Any]:
    """Scan HF Hub, LM Studio, Ollama, and cache directories for already-downloaded models."""
    home = (home_dir or Path.home()).expanduser()
    hf_hub = Path(os.environ.get("HF_HUB_CACHE") or (home / ".cache" / "huggingface" / "hub"))
    if home_dir is not None:
        hf_hub = home / ".cache" / "huggingface" / "hub"

    lmstudio_dir = home / ".lmstudio" / "models"
    cache_lmstudio_dir = home / ".cache" / "lm-studio" / "models"
    cache_lmstudio_alt = home / ".cache" / "lm-studio"
    ollama_dir = Path(os.environ.get("OLLAMA_MODELS") or (home / ".ollama" / "models"))
    if home_dir is not None:
        ollama_dir = home / ".ollama" / "models"

    scanned_roots = [
        ("hf_hub", str(hf_hub), hf_hub.is_dir()),
        ("lmstudio", str(lmstudio_dir), lmstudio_dir.is_dir()),
        ("cache_lmstudio", str(cache_lmstudio_dir if cache_lmstudio_dir.is_dir() else cache_lmstudio_alt), cache_lmstudio_alt.is_dir()),
        ("ollama", str(ollama_dir), ollama_dir.is_dir()),
    ]

    models: list[DiscoveredModel] = []
    models.extend(_scan_hf_hub(hf_hub, only_staccs=only_staccs))
    models.extend(_scan_dir_for_weights(lmstudio_dir, source="lmstudio", only_staccs=only_staccs))
    if cache_lmstudio_dir.is_dir():
        models.extend(_scan_dir_for_weights(cache_lmstudio_dir, source="cache_lmstudio", only_staccs=only_staccs))
    elif cache_lmstudio_alt.is_dir():
        models.extend(_scan_dir_for_weights(cache_lmstudio_alt, source="cache_lmstudio", only_staccs=only_staccs))
    models.extend(_scan_ollama_models(ollama_dir, only_staccs=only_staccs))

    for ex in extra_dirs or []:
        ex_p = Path(ex).expanduser()
        scanned_roots.append(("extra", str(ex_p), ex_p.is_dir()))
        models.extend(_scan_dir_for_weights(ex_p, source="extra", only_staccs=only_staccs))

    # Deduplicate by resolved file/dir path
    seen_paths: set[str] = set()
    unique_models: list[DiscoveredModel] = []
    for m in models:
        try:
            canon = str(Path(m.path).resolve())
        except OSError:
            canon = m.path
        if canon in seen_paths:
            continue
        seen_paths.add(canon)
        unique_models.append(m)

    staccs_models = [m for m in unique_models if m.is_staccs]
    total_bytes = sum(m.size_bytes for m in unique_models)
    staccs_bytes = sum(m.size_bytes for m in staccs_models)
    return {
        "ok": True,
        "scanned_roots": [{"source": s, "path": p, "exists": e} for s, p, e in scanned_roots],
        "total_models": len(unique_models),
        "staccs_models_count": len(staccs_models),
        "total_cached_gib": round(total_bytes / (1024 ** 3), 3),
        "staccs_cached_gib": round(staccs_bytes / (1024 ** 3), 3),
        "models": [m.to_dict() for m in unique_models],
    }


# ===========================================================================
# Live Local Backend Endpoint Prober (Ollama, LM Studio, llama-server, Proxy)
# ===========================================================================

def _http_get_json(url: str, *, timeout: float = 1.5) -> tuple[int, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "qwencoin-bridge/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                return resp.status, json.loads(raw)
            except json.JSONDecodeError:
                return resp.status, {"raw": raw[:300]}
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.read().decode("utf-8", errors="replace")[:300]}
    except Exception as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def probe_local_endpoints(
    *,
    ollama_url: str = "http://127.0.0.1:11434",
    lmstudio_url: str = "http://127.0.0.1:1234",
    llama_url: str = "http://127.0.0.1:8080",
    proxy_url: str = "http://127.0.0.1:8787",
    runner_url: str = "http://127.0.0.1:8089",
    timeout: float = 1.5,
) -> dict[str, Any]:
    """Probe running local OpenAI/Ollama inference endpoints without spawning anything."""
    endpoints: list[dict[str, Any]] = []

    # 1. Ollama (:11434)
    o_base = ollama_url.rstrip("/")
    o_code, o_body = _http_get_json(f"{o_base}/api/tags", timeout=timeout)
    o_models: list[str] = []
    if o_code == 200 and isinstance(o_body, dict):
        for item in o_body.get("models") or []:
            if isinstance(item, dict) and item.get("name"):
                o_models.append(str(item["name"]))
    else:
        v_code, v_body = _http_get_json(f"{o_base}/v1/models", timeout=timeout)
        if v_code == 200 and isinstance(v_body, dict):
            o_code = 200
            o_models = [str(m.get("id")) for m in (v_body.get("data") or []) if isinstance(m, dict) and m.get("id")]
    endpoints.append(
        {
            "backend": "ollama",
            "url": o_base,
            "openai_base_url": f"{o_base}/v1",
            "alive": o_code == 200,
            "http_status": o_code,
            "models": o_models,
            "staccs_models": [m for m in o_models if _is_staccs_related(m, m)],
        }
    )

    # 2. LM Studio (:1234)
    lm_base = lmstudio_url.rstrip("/")
    lm_code, lm_body = _http_get_json(f"{lm_base}/v1/models", timeout=timeout)
    lm_models = (
        [str(m.get("id")) for m in (lm_body.get("data") or []) if isinstance(m, dict) and m.get("id")]
        if (lm_code == 200 and isinstance(lm_body, dict))
        else []
    )
    endpoints.append(
        {
            "backend": "lmstudio",
            "url": lm_base,
            "openai_base_url": f"{lm_base}/v1",
            "alive": lm_code == 200,
            "http_status": lm_code,
            "models": lm_models,
            "staccs_models": [m for m in lm_models if _is_staccs_related(m, m)],
        }
    )

    # 3. llama-server (:8080)
    ll_base = llama_url.rstrip("/")
    ll_code, ll_body = _http_get_json(f"{ll_base}/v1/models", timeout=timeout)
    ll_models = (
        [str(m.get("id")) for m in (ll_body.get("data") or []) if isinstance(m, dict) and m.get("id")]
        if (ll_code == 200 and isinstance(ll_body, dict))
        else []
    )
    ll_alive = ll_code == 200
    if not ll_alive:
        hc, _ = _http_get_json(f"{ll_base}/health", timeout=timeout)
        ll_alive = hc == 200
        ll_code = hc or ll_code
    endpoints.append(
        {
            "backend": "llama_server",
            "url": ll_base,
            "openai_base_url": f"{ll_base}/v1",
            "alive": ll_alive,
            "http_status": ll_code,
            "models": ll_models,
            "staccs_models": [m for m in ll_models if _is_staccs_related(m, m)],
        }
    )

    # 4. Local GGUF circuit proxy (:8787) and qwencoin-runner (:8089)
    for name, base in (("gguf_circuit_proxy", proxy_url.rstrip("/")), ("qwencoin_runner", runner_url.rstrip("/"))):
        hc, hbody = _http_get_json(f"{base}/health", timeout=timeout)
        alive = hc == 200 and isinstance(hbody, dict) and bool(hbody.get("ok", True))
        models: list[str] = []
        if alive:
            mc, mbody = _http_get_json(f"{base}/v1/models", timeout=timeout)
            if mc == 200 and isinstance(mbody, dict):
                models = [str(m.get("id")) for m in (mbody.get("data") or []) if isinstance(m, dict) and m.get("id")]
        endpoints.append(
            {
                "backend": name,
                "url": base,
                "openai_base_url": f"{base}/v1",
                "alive": alive,
                "http_status": hc,
                "models": models,
                "staccs_models": [m for m in models if _is_staccs_related(m, m)],
            }
        )

    alive_eps = [e for e in endpoints if e["alive"]]
    return {
        "ok": True,
        "alive_count": len(alive_eps),
        "endpoints": endpoints,
        "recommended_upstream": alive_eps[0]["url"] if alive_eps else None,
    }


def probe_upstream_health(upstream_url: str, *, timeout: float = 2.0) -> dict[str, Any]:
    """Probe a local llama-server / Ollama / LM Studio endpoint for live readiness.

    Checks `/health` first (llama-server native status; distinguishes 503 'Loading model'
    from 200 'ok'), then `/v1/models` to verify OpenAI readiness and list loaded models.
    """
    base = str(upstream_url or "").strip().rstrip("/")
    if not base:
        return {
            "ok": False,
            "ready": False,
            "url": "",
            "http_status": 0,
            "status": "missing_upstream",
            "models": [],
            "latency_ms": 0.0,
            "error": "missing_upstream_url",
        }
    t0 = time.monotonic()
    h_code, h_body = _http_get_json(f"{base}/health", timeout=timeout)
    health_ok = False
    health_status = "unknown"
    health_err = ""
    if h_code == 200:
        health_ok = True
        if isinstance(h_body, dict):
            st = str(h_body.get("status") or ("ok" if h_body.get("ok", True) else "error")).lower()
            health_status = st
            if st not in ("ok", "ready", "healthy", "true"):
                health_ok = False
                health_err = f"unhealthy_status:{st}"
        else:
            health_status = "ok"
    elif h_code == 503:
        health_status = "loading"
        if isinstance(h_body, dict):
            health_err = str(h_body.get("error") or "loading_model")
        else:
            health_err = "service_unavailable"
    elif h_code > 0:
        health_status = f"http_{h_code}"

    # Always check /v1/models (works on llama-server, Ollama, LM Studio, qwencoin-runner)
    m_path = f"{base}/models" if base.endswith("/v1") else f"{base}/v1/models"
    m_code, m_body = _http_get_json(m_path, timeout=timeout)
    models: list[str] = []
    if m_code == 200 and isinstance(m_body, dict):
        models = [
            str(m.get("id"))
            for m in (m_body.get("data") or [])
            if isinstance(m, dict) and m.get("id")
        ]

    # If /health explicitly returned 503 (e.g. llama-server still loading weights), treat as not ready!
    if h_code == 503:
        ready = False
    else:
        ready = bool(health_ok or m_code == 200)

    latency_ms = round((time.monotonic() - t0) * 1000.0, 2)
    eff_code = h_code if h_code in (200, 503) else (m_code or h_code)
    err = "" if ready else (
        health_err
        or (str(m_body.get("error")) if isinstance(m_body, dict) and m_body.get("error") else "")
        or (str(h_body.get("error")) if isinstance(h_body, dict) and h_body.get("error") else "")
        or f"probe_failed_http_{eff_code}"
    )
    return {
        "ok": ready,
        "ready": ready,
        "url": base,
        "http_status": eff_code,
        "status": "ok" if ready else health_status,
        "models": models,
        "latency_ms": latency_ms,
        "error": err,
    }


def probe_gateway_health(gateway_ws_or_http: str = DEFAULT_GATEWAY_HTTP, *, timeout: float = 5.0) -> dict[str, Any]:
    """Query `/health` on an `aichat.fyi`-compatible gateway to inspect pool & worker_auth."""
    parsed = urllib.parse.urlparse(gateway_ws_or_http)
    scheme = "https" if parsed.scheme in ("wss", "https") else "http"
    netloc = parsed.netloc or "aichat.fyi"
    health_url = f"{scheme}://{netloc}/health"
    code, body = _http_get_json(health_url, timeout=timeout)
    if code == 200 and isinstance(body, dict):
        wa = body.get("worker_auth") if isinstance(body.get("worker_auth"), dict) else {}
        pool = body.get("pool") if isinstance(body.get("pool"), dict) else {}
        return {
            "ok": True,
            "health_url": health_url,
            "http_status": code,
            "ws_workers": int(pool.get("ws_workers") or 0),
            "fail_closed": bool(wa.get("fail_closed", True)),
            "bearer_configured": bool(wa.get("bearer_configured", False)),
            "bip340_pubkeys_count": int(wa.get("bip340_pubkeys_count") or 0),
            "raw": body,
        }
    return {
        "ok": False,
        "health_url": health_url,
        "http_status": code,
        "error": body.get("error") if isinstance(body, dict) else "unreachable",
    }


# ===========================================================================
# Upstream OpenAI Chat Streamer + Outbound WS Compute Worker Client
# ===========================================================================

def iter_openai_chat_events(
    upstream_base_url: str,
    *,
    model_id: str,
    messages: list[dict[str, Any]],
    max_tokens: int = 512,
    temperature: float | None = None,
    tools: list[dict[str, Any]] | None = None,
    enable_thinking: bool | None = None,
    timeout: float = 120.0,
) -> Iterator[dict[str, Any]]:
    """Forward an inference job to a local Ollama / LM Studio / llama-server /v1 endpoint."""
    parsed = urllib.parse.urlparse(upstream_base_url.rstrip("/"))
    use_tls = parsed.scheme == "https"
    conn_cls = http.client.HTTPSConnection if use_tls else http.client.HTTPConnection
    port = parsed.port or (443 if use_tls else 80)
    path_prefix = parsed.path.rstrip("/")
    req_path = f"{path_prefix}/chat/completions" if path_prefix.endswith("/v1") else f"{path_prefix}/v1/chat/completions"

    payload: dict[str, Any] = {
        "model": model_id,
        "messages": messages,
        "max_tokens": max_tokens,
        "stream": True,
    }
    # This bridge also runs as a standalone file without the gateway package.
    if model_id.lower() == "staccs/qwen3.5-9b-ablit-qwencoin-gguf":
        payload["chat_template_kwargs"] = {"enable_thinking": enable_thinking is True}
    if temperature is not None:
        payload["temperature"] = temperature
    if tools:
        payload["tools"] = tools

    conn = conn_cls(parsed.hostname or "127.0.0.1", port, timeout=timeout)
    try:
        conn.request(
            "POST",
            req_path,
            body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "text/event-stream, application/json"},
        )
        resp = conn.getresponse()
        ctype = (resp.getheader("Content-Type") or "").lower()
        if resp.status != 200:
            err = resp.read().decode("utf-8", errors="replace")[:400]
            yield {"type": "error", "error": f"upstream_http_{resp.status}: {err}"}
            return

        if "text/event-stream" in ctype:
            usage: dict[str, Any] = {}
            finish_reason = "stop"
            while True:
                raw_line = resp.readline()
                if not raw_line:
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                data_s = line[5:].strip()
                if data_s == "[DONE]":
                    break
                try:
                    chunk = json.loads(data_s)
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("usage"), dict):
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if choices and isinstance(choices[0], dict):
                    delta = choices[0].get("delta") or {}
                    if isinstance(delta, dict):
                        txt = delta.get("content")
                        if isinstance(txt, str) and txt:
                            yield {"type": "delta", "content": txt}
                        rc = delta.get("reasoning_content")
                        if isinstance(rc, str) and rc:
                            yield {"type": "delta", "reasoning_content": rc}
                    fr = choices[0].get("finish_reason")
                    if fr:
                        finish_reason = str(fr)
            yield {"type": "done", "finish_reason": finish_reason, "usage": usage}
            return

        # Non-streaming JSON response from local OpenAI backend
        raw_body = resp.read().decode("utf-8", errors="replace")
        obj = json.loads(raw_body)
        choices = obj.get("choices") or []
        content = ""
        finish_reason = "stop"
        if choices and isinstance(choices[0], dict):
            msg = choices[0].get("message") or {}
            content = str(msg.get("content") or "")
            finish_reason = str(choices[0].get("finish_reason") or "stop")
        if content:
            yield {"type": "delta", "content": content}
        yield {"type": "done", "finish_reason": finish_reason, "usage": obj.get("usage") or {}}
    except Exception as exc:
        yield {"type": "error", "error": f"upstream_exception: {exc}"}
    finally:
        conn.close()


class BridgeWorkerClient:
    """Outbound RFC 6455 WebSocket compute worker attaching local GGUF/MLX backends to aichat.fyi."""

    def __init__(
        self,
        *,
        gateway_ws_url: str,
        upstream_url: str,
        models: list[str],
        worker_id: str | None = None,
        max_concurrent: int = 1,
        bip340_seckey_hex: str | None = None,
        bearer_token: str | None = None,
        payout_address: str = "",
        community: bool = False,
        infer_fn: Callable[[dict[str, Any]], Iterator[dict[str, Any]]] | None = None,
        timeout: float = 120.0,
    ) -> None:
        self.gateway_ws_url = gateway_ws_url
        self.upstream_url = upstream_url.rstrip("/")
        self.models = models or ["*"]
        self.worker_id = worker_id or f"bridge-{socket.gethostname()}-{os.getpid()}"
        self.max_concurrent = max(1, int(max_concurrent))
        self._bip340_seckey_hex = (bip340_seckey_hex or "").strip() or None
        self._bearer_token = (bearer_token or "").strip() or None
        ok_p, norm_payout, payout_rail = validate_payout_address(payout_address)
        if not ok_p:
            raise ValueError(f"invalid_payout_address:{payout_address}")
        self.payout_address = norm_payout
        self.payout_rail = payout_rail
        self.community = bool(community)
        self.timeout = float(timeout)
        self._infer_fn = infer_fn or self._default_infer
        self._stop = threading.Event()
        self._ws: WSConnection | None = None
        self.jobs_completed = 0
        self.cancelled_jobs: set[str] = set()
        self.reconnect_attempts = 0
        self.health_probe_failures = 0
        self.last_registered: dict[str, Any] | None = None

    def _default_infer(self, job: dict[str, Any]) -> Iterator[dict[str, Any]]:
        return iter_openai_chat_events(
            self.upstream_url,
            model_id=str(job.get("model") or self.models[0]),
            messages=list(job.get("messages") or []),
            max_tokens=int(job.get("max_tokens") or 512),
            temperature=job.get("temperature"),
            enable_thinking=job.get("enable_thinking"),
            tools=job.get("tools"),
            timeout=self.timeout,
        )

    def stop(self) -> None:
        self._stop.set()
        if self._ws is not None:
            self._ws.close()

    def build_connect_headers(self) -> dict[str, str]:
        parsed = urllib.parse.urlparse(self.gateway_ws_url)
        ws_path = parsed.path or "/v1/workers/connect"
        headers: dict[str, str] = {"User-Agent": "qwencoin-bridge/1.0"}
        if self._bip340_seckey_hex:
            headers.update(build_bip340_worker_headers(self._bip340_seckey_hex, path=ws_path))
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    def build_register_payload(self) -> dict[str, Any]:
        meta: dict[str, Any] = {
            "client": "qwencoin-bridge/1.0",
            "zero_redownload": True,
            "community": self.community,
        }
        payload: dict[str, Any] = {
            "type": "register",
            "worker_id": self.worker_id,
            "models": self.models,
            "max_concurrent": self.max_concurrent,
            "meta": meta,
        }
        if self.payout_address:
            payload["payout_address"] = self.payout_address
            meta["payout_address"] = self.payout_address
            meta["payout_rail"] = self.payout_rail
        if self._bip340_seckey_hex:
            hello = sign_worker_hello(
                self._bip340_seckey_hex,
                worker_id=self.worker_id,
                payout_address=self.payout_address,
            )
            payload.update(hello)
            meta.update(hello)
        return payload

    def run_session(self, *, max_jobs: int | None = None, ping_interval_s: float = 25.0) -> dict[str, Any]:
        """Connect once, register with signed hello, and process/cancel jobs until closed or max_jobs reached."""
        headers = self.build_connect_headers()
        ws = connect_websocket(self.gateway_ws_url, headers=headers, timeout=10.0)
        self._ws = ws
        out_q: queue.Queue[dict[str, Any]] = queue.Queue()
        active_cancels: dict[str, threading.Event] = {}
        cancels_lock = threading.Lock()
        session_jobs = 0
        try:
            ws.send_json(self.build_register_payload())
            ack = ws.recv_json()
            if not isinstance(ack, dict) or ack.get("type") != "registered":
                return {"ok": False, "error": f"unexpected_ack: {ack}"}
            check = urllib.parse.parse_qs(urllib.parse.urlparse(self.gateway_ws_url).query).get("check") == ["1"]
            if check and ack.get("check") is not True:
                return {"ok": False, "error": "gateway_does_not_support_check_only"}
            self.last_registered = ack
            ws.sock.settimeout(max(5.0, float(ping_interval_s) * 2.5))
            last_ping = time.monotonic()

            def _run_job(job_msg: dict[str, Any], jid: str, cancel_ev: threading.Event) -> None:
                gen = None
                completed = False
                try:
                    gen = self._infer_fn(job_msg)
                    for ev in gen:
                        if cancel_ev.is_set() or self._stop.is_set():
                            break
                        out_ev = dict(ev)
                        out_ev["job_id"] = jid
                        out_q.put(out_ev)
                        if str(ev.get("type") or "") == "done":
                            completed = True
                except Exception as exc:  # noqa: BLE001
                    if not cancel_ev.is_set():
                        out_q.put({"type": "error", "job_id": jid, "error": f"{type(exc).__name__}: {exc}"})
                finally:
                    close_fn = getattr(gen, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:  # noqa: BLE001
                            pass
                    with cancels_lock:
                        active_cancels.pop(jid, None)
                    if completed and not cancel_ev.is_set():
                        out_q.put({"type": "_job_done", "job_id": jid})

            while not self._stop.is_set():
                # 1. Drain outbound frames queued by worker threads
                while True:
                    try:
                        item = out_q.get_nowait()
                    except queue.Empty:
                        break
                    if item.get("type") == "_job_done":
                        self.jobs_completed += 1
                        session_jobs += 1
                        continue
                    item_jid = str(item.get("job_id") or "")
                    if item_jid and item_jid in self.cancelled_jobs:
                        continue
                    ws.send_json(item)

                if max_jobs is not None and session_jobs >= max_jobs:
                    break

                now = time.monotonic()
                if now - last_ping >= ping_interval_s:
                    ws.send_json({"type": "ping", "ts": int(time.time())})
                    last_ping = now

                pending_fn = getattr(ws.sock, "pending", None)
                has_buffered = bool(callable(pending_fn) and pending_fn() > 0)
                if not has_buffered:
                    rdy, _, _ = select.select([ws.sock], [], [], 0.05)
                    if not rdy:
                        continue

                try:
                    msg = ws.recv_json()
                except socket.timeout:
                    ws.send_json({"type": "ping", "ts": int(time.time())})
                    last_ping = time.monotonic()
                    continue
                if not isinstance(msg, dict):
                    continue
                mtype = str(msg.get("type") or "")
                if check and mtype == "checked":
                    return {"ok": msg.get("probes") == len(self.models) * 2, "check_only": True,
                            "probes": msg.get("probes"), "registered": ack, "jobs_completed": 0}
                if mtype == "ping":
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                if mtype == "pong":
                    continue
                if mtype == "cancel":
                    cjid = str(msg.get("job_id") or "")
                    if cjid:
                        self.cancelled_jobs.add(cjid)
                        with cancels_lock:
                            ev_c = active_cancels.get(cjid)
                        if ev_c is not None:
                            ev_c.set()
                    continue
                if mtype == "infer":
                    job_id = str(msg.get("job_id") or "")
                    cancel_ev = threading.Event()
                    with cancels_lock:
                        active_cancels[job_id] = cancel_ev
                    threading.Thread(target=_run_job, args=(msg, job_id, cancel_ev), daemon=True).start()

            return {
                "ok": True,
                "worker_id": self.worker_id,
                "registered": ack,
                "jobs_completed": self.jobs_completed,
                "cancelled_jobs": len(self.cancelled_jobs),
            }
        finally:
            with cancels_lock:
                for ev_c in active_cancels.values():
                    ev_c.set()
            ws.close()
            self._ws = None

    def serve_forever(
        self,
        *,
        reconnect_delay: float = 2.0,
        max_delay: float = 30.0,
        max_sessions: int | None = None,
        max_jobs_per_session: int | None = None,
        probe_upstream: bool = True,
        health_timeout: float = 2.0,
        retry_on_auth_error: bool = False,
        on_event: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Maintain persistent outbound worker session with local llama-server health probing and exponential backoff."""
        base_delay = max(0.05, float(reconnect_delay))
        cap_delay = max(base_delay, float(max_delay))
        delay = base_delay
        sessions = 0
        last_error = ""
        last_status = 0

        def _emit(ev: dict[str, Any]) -> None:
            if on_event is not None:
                try:
                    on_event(ev)
                except Exception:  # noqa: BLE001
                    pass

        while not self._stop.is_set():
            if max_sessions is not None and sessions >= max_sessions:
                break

            if probe_upstream:
                hp = probe_upstream_health(self.upstream_url, timeout=health_timeout)
                if not hp["ok"]:
                    self.health_probe_failures += 1
                    last_error = str(hp.get("error") or "upstream_unhealthy")
                    _emit({"event": "health_probe_failed", "probe": hp, "backoff_s": round(delay, 2)})
                    sys.stderr.write(
                        f"[qwencoin-share] local backend {self.upstream_url} not ready ({last_error}); "
                        f"retrying in {delay:.1f}s\n"
                    )
                    sys.stderr.flush()
                    if self._stop.wait(delay):
                        break
                    delay = min(cap_delay, delay * 1.5)
                    continue
                _emit({"event": "health_probe_ok", "probe": hp})

            sessions += 1
            self.reconnect_attempts = sessions
            session_start = time.monotonic()
            try:
                res = self.run_session(max_jobs=max_jobs_per_session)
                _emit({"event": "session_ended", "result": res, "session": sessions})
                if res.get("ok") and max_jobs_per_session is not None:
                    return {
                        "ok": True,
                        "worker_id": self.worker_id,
                        "sessions": sessions,
                        "jobs_completed": self.jobs_completed,
                        "health_probe_failures": self.health_probe_failures,
                        "registered": res.get("registered"),
                    }
                if (time.monotonic() - session_start) >= 5.0:
                    delay = base_delay
            except WebSocketHandshakeError as exc:
                last_status = exc.status_code
                last_error = exc.body or exc.status_line
                _emit({"event": "handshake_error", "status_code": exc.status_code, "detail": last_error, "backoff_s": round(delay, 2)})
                if exc.status_code in (401, 403) and not retry_on_auth_error:
                    raise
                sys.stderr.write(
                    f"[qwencoin-share] gateway handshake HTTP {exc.status_code}; reconnecting in {delay:.1f}s\n"
                )
                sys.stderr.flush()
            except (WebSocketClosed, OSError, RuntimeError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                _emit({"event": "disconnected", "error": last_error, "backoff_s": round(delay, 2)})
                if self._stop.is_set():
                    break
                sys.stderr.write(
                    f"[qwencoin-share] connection dropped ({last_error}); reconnecting in {delay:.1f}s\n"
                )
                sys.stderr.flush()

            if max_sessions is not None and sessions >= max_sessions:
                break
            if self._stop.wait(delay):
                break
            delay = min(cap_delay, delay * 1.5)

        return {
            "ok": not last_error or self.jobs_completed > 0,
            "worker_id": self.worker_id,
            "sessions": sessions,
            "jobs_completed": self.jobs_completed,
            "health_probe_failures": self.health_probe_failures,
            "last_error": last_error,
            "last_http_status": last_status,
        }


# ===========================================================================
# High-Level Attachment Planner & CLI
# ===========================================================================

def build_attachment_plan(
    *,
    home_dir: Path | None = None,
    extra_dirs: list[Path] | None = None,
    gateway_ws_url: str = DEFAULT_GATEWAY_WS,
    ollama_url: str = "http://127.0.0.1:11434",
    lmstudio_url: str = "http://127.0.0.1:1234",
    llama_url: str = "http://127.0.0.1:8080",
    proxy_url: str = "http://127.0.0.1:8787",
    runner_url: str = "http://127.0.0.1:8089",
    probe_gateway: bool = False,
) -> dict[str, Any]:
    """Compute a zero-redownload attachment plan combining disk cache + live endpoints."""
    scan = scan_local_models(home_dir=home_dir, extra_dirs=extra_dirs, only_staccs=False)
    live = probe_local_endpoints(
        ollama_url=ollama_url,
        lmstudio_url=lmstudio_url,
        llama_url=llama_url,
        proxy_url=proxy_url,
        runner_url=runner_url,
    )
    gw_health = probe_gateway_health(gateway_ws_url) if probe_gateway else None

    staccs_cached = [m for m in scan["models"] if m["is_staccs"]]
    alive_backends = [ep for ep in live["endpoints"] if ep["alive"]]

    selected_upstream = None
    selected_models: list[str] = []
    for ep in alive_backends:
        if ep["staccs_models"]:
            selected_upstream = ep["url"]
            selected_models = list(ep["staccs_models"])
            break
    if not selected_upstream and alive_backends:
        selected_upstream = alive_backends[0]["url"]
        selected_models = list(alive_backends[0]["models"])

    if not selected_models and staccs_cached:
        selected_models = sorted({m["repo_id"] for m in staccs_cached})

    redownload_avoided_gib = scan["staccs_cached_gib"] if scan["staccs_cached_gib"] > 0 else scan["total_cached_gib"]
    actions: list[str] = []
    if selected_upstream:
        actions.append(
            f"Attach live local server {selected_upstream} via gguf_circuit_proxy.py (127.0.0.1:8787) for active SHA-256 + Leanify/1 circuits."
        )
        actions.append(
            f"Join compute mesh with zero redownload: python3 qwencoin_bridge.py join --upstream {selected_upstream} --gateway {gateway_ws_url}"
        )
    elif staccs_cached:
        top = staccs_cached[0]
        actions.append(
            f"Reuse local cached weights at {top['path']} ({top['size_gib']} GiB already on disk; 0 GiB redownload) in LM Studio, Ollama, or llama-server."
        )
        actions.append(
            "Then point gguf_circuit_proxy.py and qwencoin_bridge.py at the running local port."
        )
    else:
        actions.append(
            "No local GGUF or running backend detected yet; start LM Studio, Ollama, or run_v2.sh to pull one hardware-sized staccs/* quant."
        )

    if gw_health and gw_health.get("ok") and gw_health.get("fail_closed") and not gw_health.get("bearer_configured"):
        actions.append(
            f"Gateway {gw_health['health_url']} enforces BIP-340 pubkey allowlist ({gw_health['bip340_pubkeys_count']} allowlisted keys); run `qwencoin_bridge.py keygen` and submit pubkey or connect to a community/open gateway."
        )

    return {
        "ok": True,
        "zero_redownload_ready": bool(selected_upstream or staccs_cached),
        "redownload_avoided_gib": redownload_avoided_gib,
        "selected_upstream": selected_upstream,
        "selected_models": selected_models,
        "local_cache": scan,
        "local_endpoints": live,
        "gateway_health": gw_health,
        "recommended_actions": actions,
    }


def _cmd_scan(args: argparse.Namespace) -> int:
    home = Path(args.home) if args.home else None
    extra = [Path(p) for p in (args.extra_dir or [])]
    res = scan_local_models(home_dir=home, extra_dirs=extra, only_staccs=args.only_staccs)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[qwencoin-bridge] found {res['total_models']} local models "
            f"({res['staccs_models_count']} staccs/*, {res['staccs_cached_gib']} GiB already cached)"
        )
        for m in res["models"]:
            tag = "staccs" if m["is_staccs"] else "other"
            print(f"  - [{tag}] {m['source']} {m['format']} {m['repo_id']} ({m['size_gib']} GiB) -> {m['path']}")
    return 0


def _cmd_probe(args: argparse.Namespace) -> int:
    res = probe_local_endpoints(
        ollama_url=args.ollama_url,
        lmstudio_url=args.lmstudio_url,
        llama_url=args.llama_url,
        proxy_url=args.proxy_url,
        runner_url=args.runner_url,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"[qwencoin-bridge] live local backends: {res['alive_count']}")
        for ep in res["endpoints"]:
            state = "UP" if ep["alive"] else "down"
            print(f"  - {ep['backend']:<18} {state:<4} {ep['url']} models={len(ep['models'])}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    kp = Path(args.key_file) if args.key_file else (Path.home() / DEFAULT_KEY_REL)
    res = ensure_worker_keyfile(kp, overwrite=args.force)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        verb = "generated" if res["created"] else "loaded"
        print(f"[qwencoin-bridge] {verb} BIP-340 worker identity (0600 file: {res['key_file']})")
        print(f"pubkey: {res['pubkey']}")
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    home = Path(args.home) if args.home else None
    res = build_attachment_plan(
        home_dir=home,
        gateway_ws_url=args.gateway,
        ollama_url=args.ollama_url,
        lmstudio_url=args.lmstudio_url,
        llama_url=args.llama_url,
        probe_gateway=args.probe_gateway,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(
            f"[qwencoin-bridge] zero_redownload_ready={res['zero_redownload_ready']} "
            f"avoided={res['redownload_avoided_gib']} GiB upstream={res['selected_upstream']}"
        )
        for act in res["recommended_actions"]:
            print(f"  * {act}")
    return 0


def _cmd_join(args: argparse.Namespace) -> int:
    home = Path(args.home) if getattr(args, "home", None) else None
    upstream = args.upstream
    models = [m.strip() for m in (args.models or "").split(",") if m.strip()]
    payout_raw = str(getattr(args, "payout", "") or "").strip()
    ok_p, norm_payout, payout_rail = validate_payout_address(payout_raw)
    if not ok_p:
        print(
            f"[qwencoin-bridge] ERROR: Invalid --payout address {payout_raw!r}. "
            "Expected Elysium 0x... (40 hex), Bitcoin bc1.../1.../3..., or 64-hex BIP-340 pubkey.",
            file=sys.stderr,
        )
        return 2

    if not upstream or not models:
        plan = build_attachment_plan(
            home_dir=home,
            gateway_ws_url=args.gateway,
            ollama_url=args.ollama_url,
            lmstudio_url=args.lmstudio_url,
            llama_url=args.llama_url,
            probe_gateway=False,
        )
        upstream = upstream or plan["selected_upstream"]
        if not models:
            models = plan["selected_models"]

    kp = Path(args.key_file) if args.key_file else ((home or Path.home()) / DEFAULT_KEY_REL)
    key_meta = ensure_worker_keyfile(kp)
    sec_hex = kp.read_text(encoding="utf-8").strip()
    bearer = os.environ.get(args.auth_token_env, "").strip() or None
    community = bool(getattr(args, "community", False))
    probe_upstream = not bool(getattr(args, "skip_health_probe", False))
    no_reconnect = bool(getattr(args, "no_reconnect", False))
    reconnect_delay = float(getattr(args, "reconnect_delay", 2.0) or 2.0)
    max_reconnect_delay = float(getattr(args, "max_reconnect_delay", 30.0) or 30.0)

    parsed_gw = urllib.parse.urlparse(args.gateway)
    lb_scheme = "https" if parsed_gw.scheme in ("wss", "https") else "http"
    leaderboard_url = f"{lb_scheme}://{parsed_gw.netloc or 'aichat.fyi'}/v1/workers/leaderboard"

    if args.dry_run:
        health = probe_upstream_health(upstream, timeout=1.5) if (upstream and probe_upstream) else None
        out = {
            "ok": True,
            "dry_run": True,
            "gateway": args.gateway,
            "leaderboard_url": leaderboard_url,
            "upstream": upstream,
            "upstream_health": health,
            "models": models,
            "worker_id": args.worker_id or f"bridge-{socket.gethostname()}",
            "pubkey": key_meta["pubkey"],
            "payout_address": norm_payout,
            "payout_rail": payout_rail,
            "community": community,
            "reconnect_backoff": {
                "enabled": not (args.once or no_reconnect),
                "initial_delay_s": reconnect_delay,
                "max_delay_s": max_reconnect_delay,
            },
            "auth_mode": "bip340+bearer" if bearer else ("community_bip340" if community else "bip340"),
        }
        print(json.dumps(out, indent=2))
        return 0

    if not upstream:
        print(
            "[qwencoin-bridge] ERROR: No live local inference server detected (Ollama :11434, LM Studio :1234, llama-server :8080). "
            "Start one of those with your already-downloaded GGUF or pass --upstream URL.",
            file=sys.stderr,
        )
        return 2

    client = BridgeWorkerClient(
        gateway_ws_url=args.gateway,
        upstream_url=upstream,
        models=models or ["*"],
        worker_id=args.worker_id,
        max_concurrent=args.max_concurrent,
        bip340_seckey_hex=sec_hex,
        bearer_token=bearer,
        payout_address=norm_payout,
        community=community,
        timeout=args.timeout,
    )

    def _sig(_signum: int, _frame: Any) -> None:
        client.stop()

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    if not args.json:
        payout_bit = f" payout={norm_payout}({payout_rail})" if norm_payout else ""
        print(
            f"[qwencoin-share] pubkey={key_meta['pubkey']} gateway={args.gateway} "
            f"upstream={upstream} models={','.join(client.models)}{payout_bit}",
            flush=True,
        )
        print(f"[qwencoin-share] leaderboard: {leaderboard_url}", flush=True)

    try:
        check = urllib.parse.parse_qs(parsed_gw.query).get("check") == ["1"]
        if args.once or no_reconnect or check:
            if probe_upstream:
                hp = probe_upstream_health(upstream, timeout=2.0)
                if not hp["ok"]:
                    err_obj = {
                        "ok": False,
                        "reason": "upstream_unhealthy",
                        "upstream_health": hp,
                    }
                    if args.json:
                        print(json.dumps(err_obj, indent=2))
                    else:
                        print(
                            f"[qwencoin-bridge] ERROR: local backend {upstream} failed health probe ({hp.get('error')})",
                            file=sys.stderr,
                        )
                    return 2
            res = client.run_session(max_jobs=1 if args.once and not check else None)
        else:
            res = client.serve_forever(
                reconnect_delay=reconnect_delay,
                max_delay=max_reconnect_delay,
                probe_upstream=probe_upstream,
            )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            print(f"[qwencoin-bridge] session ended ok={res.get('ok')} jobs={res.get('jobs_completed', 0)}")
        return 0 if res.get("ok") else 1
    except WebSocketHandshakeError as exc:
        reason = (
            "worker_auth_required"
            if exc.status_code == 401
            else ("worker_pubkey_not_allowlisted" if exc.status_code == 403 else f"handshake_http_{exc.status_code}")
        )
        enrollment = {
            "ok": False,
            "reason": reason,
            "http_status": exc.status_code,
            "detail": exc.body or exc.status_line,
            "pubkey": key_meta["pubkey"],
            "payout_address": norm_payout,
            "worker_id": client.worker_id,
            "models": client.models,
            "next_step": (
                "Gateway rejected worker handshake (fail-closed BIP-340 allowlist). "
                "Submit your public key above for allowlist admission, ask the operator to enable QWEN_COMMUNITY_WORKERS=1, "
                f"or run local circuit proxy mode: python3 gguf_circuit_proxy.py --upstream {upstream}"
            ),
        }
        if args.json:
            print(json.dumps(enrollment, indent=2))
        else:
            print(f"[qwencoin-bridge] handshake refused (HTTP {exc.status_code}): {enrollment['detail']}", file=sys.stderr)
            print(f"[qwencoin-bridge] worker pubkey: {enrollment['pubkey']}", file=sys.stderr)
            print(f"[qwencoin-bridge] next step: {enrollment['next_step']}", file=sys.stderr)
        return 3


def add_share_arguments(parser: argparse.ArgumentParser, *, default_community: bool = False) -> None:
    """Attach canonical GPU-sharing / community self-enroll arguments to a CLI subparser."""
    parser.add_argument("--home", default=None)
    parser.add_argument("--gateway", default=DEFAULT_GATEWAY_WS)
    parser.add_argument("--upstream", default=None, help="Local llama-server / Ollama / LM Studio base URL")
    parser.add_argument("--models", default=None, help="Comma-separated model IDs")
    parser.add_argument("--worker-id", default=None)
    parser.add_argument("--max-concurrent", type=int, default=2 if default_community else 1)
    parser.add_argument("--key-file", default=None)
    parser.add_argument("--auth-token-env", default="QWEN_WORKER_TOKEN")
    parser.add_argument(
        "--payout",
        default="",
        help="Optional non-PII payout address (Elysium 0x..., BTC bc1.../1.../3..., or 64-hex BIP-340 pubkey)",
    )
    if default_community:
        parser.add_argument("--community", action="store_true", default=True, help="Self-enroll via BIP-340 community lane (default on share)")
    else:
        parser.add_argument("--community", action="store_true", help="Self-enroll via BIP-340 community lane with signed hello metadata")
    parser.add_argument("--reconnect-delay", type=float, default=2.0, help="Initial reconnect backoff delay in seconds")
    parser.add_argument("--max-reconnect-delay", type=float, default=30.0, help="Maximum reconnect backoff delay in seconds")
    parser.add_argument("--no-reconnect", action="store_true", help="Exit after a single session instead of auto-reconnecting")
    parser.add_argument("--skip-health-probe", action="store_true", help="Skip local llama-server /health readiness probe")
    parser.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    parser.add_argument("--lmstudio-url", default="http://127.0.0.1:1234")
    parser.add_argument("--llama-url", default="http://127.0.0.1:8080")
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--once", action="store_true", help="Exit after completing 1 inference job")
    parser.add_argument("--json", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qwencoin-bridge",
        description="Zero-redownload sidecar attaching local GGUF/MLX models and Ollama/LM Studio/llama-server to aichat.fyi.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="Scan HF Hub, LM Studio, and Ollama caches for already-downloaded models")
    p_scan.add_argument("--home", default=None)
    p_scan.add_argument("--extra-dir", action="append", default=[])
    p_scan.add_argument("--only-staccs", action="store_true")
    p_scan.add_argument("--json", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_probe = sub.add_parser("probe", help="Probe live local Ollama, LM Studio, llama-server, and proxy endpoints")
    p_probe.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p_probe.add_argument("--lmstudio-url", default="http://127.0.0.1:1234")
    p_probe.add_argument("--llama-url", default="http://127.0.0.1:8080")
    p_probe.add_argument("--proxy-url", default="http://127.0.0.1:8787")
    p_probe.add_argument("--runner-url", default="http://127.0.0.1:8089")
    p_probe.add_argument("--timeout", type=float, default=1.5)
    p_probe.add_argument("--json", action="store_true")
    p_probe.set_defaults(func=_cmd_probe)

    p_kg = sub.add_parser("keygen", help="Generate or load a 0600 BIP-340 worker identity (prints pubkey only)")
    p_kg.add_argument("--key-file", default=None)
    p_kg.add_argument("--force", action="store_true")
    p_kg.add_argument("--json", action="store_true")
    p_kg.set_defaults(func=_cmd_keygen)

    p_plan = sub.add_parser("plan", help="Compute zero-redownload attachment plan across disk caches and live endpoints")
    p_plan.add_argument("--home", default=None)
    p_plan.add_argument("--gateway", default=DEFAULT_GATEWAY_WS)
    p_plan.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p_plan.add_argument("--lmstudio-url", default="http://127.0.0.1:1234")
    p_plan.add_argument("--llama-url", default="http://127.0.0.1:8080")
    p_plan.add_argument("--probe-gateway", action="store_true")
    p_plan.add_argument("--json", action="store_true")
    p_plan.set_defaults(func=_cmd_plan)

    p_join = sub.add_parser("join", help="Attach a local endpoint to an aichat.fyi-compatible WS compute gateway")
    add_share_arguments(p_join, default_community=False)
    p_join.set_defaults(func=_cmd_join)

    p_share = sub.add_parser("share", help="1-command community GPU sharing with BIP-340 signed payout hello, health probing & reconnect backoff")
    add_share_arguments(p_share, default_community=True)
    p_share.set_defaults(func=_cmd_join)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
