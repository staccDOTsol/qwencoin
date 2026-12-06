"""Pure Python stdlib RFC 6455 WebSocket server + client framing (zero external dependencies)."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import urllib.parse
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


class WebSocketClosed(Exception):
    """Raised when the WebSocket peer closes cleanly or disconnects."""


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
    """Thread-safe RFC 6455 WebSocket framing wrapper over a raw TCP socket."""

    def __init__(self, sock: socket.socket, *, is_client: bool = False) -> None:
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

    def send_text(self, text: str) -> None:
        self.send_frame(OP_TEXT, text.encode("utf-8"))

    def send_json(self, obj: Any) -> None:
        self.send_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")))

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

            if opcode == OP_PING:
                try:
                    self.send_frame(OP_PONG, data)
                except WebSocketClosed:
                    pass
                continue
            if opcode == OP_PONG:
                continue
            if opcode == OP_CLOSE:
                self.closed = True
                raise WebSocketClosed("peer sent close frame")

            if fin:
                return opcode, data

            # Reassemble fragmented frames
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
                if fop == OP_PING:
                    self.send_frame(OP_PONG, fdata)
                    continue
                if fop == OP_CLOSE:
                    self.closed = True
                    raise WebSocketClosed("peer sent close frame")
                chunks.append(fdata)
                total += len(fdata)
                if ffin:
                    return first_op, b"".join(chunks)

    def recv_json(self) -> Any:
        op, data = self.recv_frame()
        if op not in (OP_TEXT, OP_BINARY):
            raise WebSocketClosed(f"unexpected opcode {op}")
        return json.loads(data.decode("utf-8"))

    def close(self, code: int = 1000, reason: str = "") -> None:
        if not self.closed:
            try:
                payload = struct.pack("!H", code) + reason.encode("utf-8")[:100]
                self.send_frame(OP_CLOSE, payload)
            except Exception:  # noqa: BLE001
                pass
            self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass


def accept_websocket_handshake(handler: Any) -> WSConnection | None:
    """Upgrade a BaseHTTPRequestHandler GET request to RFC 6455 WebSocket."""
    upgrade = str(handler.headers.get("Upgrade") or "").strip().lower()
    ws_key = str(handler.headers.get("Sec-WebSocket-Key") or "").strip()
    if upgrade != "websocket" or not ws_key:
        return None
    accept_val = compute_ws_accept(ws_key)
    resp = (
        "HTTP/1.1 101 Switching Protocols\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Accept: {accept_val}\r\n"
        "Access-Control-Allow-Origin: *\r\n"
        "\r\n"
    ).encode("ascii")
    handler.wfile.write(resp)
    handler.wfile.flush()
    handler.close_connection = True
    return WSConnection(handler.connection, is_client=False)


def connect_websocket_client(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> WSConnection:
    """Connect as a pure-stdlib RFC 6455 WebSocket client (`ws://` or `wss://`)."""
    parsed = urllib.parse.urlparse(url)
    use_tls = parsed.scheme == "wss"
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if use_tls else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    raw_sock = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        import ssl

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
        hdr_lines.append("User-Agent: qwencoin-worker/0.2")
    for hk, hv in caller_hdrs.items():
        hdr_lines.append(f"{hk}: {hv}")
    sock.sendall(("\r\n".join(hdr_lines) + "\r\n\r\n").encode("ascii"))

    # Read HTTP 101 headers
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            sock.close()
            raise RuntimeError("WebSocket handshake EOF")
        buf += chunk
        if len(buf) > 65536:
            sock.close()
            raise RuntimeError("WebSocket handshake header overflow")
    head = buf.split(b"\r\n\r\n", 1)[0].decode("latin1")
    lines = head.split("\r\n")
    if "101" not in lines[0]:
        sock.close()
        raise RuntimeError(f"WebSocket handshake failed: {lines[0]}")
    expected_accept = compute_ws_accept(ws_key)
    hdr_map = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            hdr_map[k.strip().lower()] = v.strip()
    if hdr_map.get("sec-websocket-accept") != expected_accept:
        sock.close()
        raise RuntimeError("Invalid Sec-WebSocket-Accept from server")
    return WSConnection(sock, is_client=True)
