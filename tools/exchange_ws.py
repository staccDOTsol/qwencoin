"""RFC 6455 Public & Private Sequenced WebSocket Hub + REST /api/v1/* Router
for the aichat.fyi Bitcoin-fork Spot + Price-Perpetuals CLOB Exchange.

Works directly inside tools/web.py's ThreadingHTTPServer using pure Python stdlib
(zero external WS libraries required). Supports:
- Public WS (/ws/v1/public): l2:<SYM> (snapshot + sequenced deltas), trades:<SYM>,
  index:<SYM>, status
- Private WS (/ws/v1/private): BIP340-authenticated session with since_seq cursor
  gap recovery, streaming ORDER_ACK, ORDER_REJECT, TRADE, ORDER_AMEND, ORDER_CANCEL,
  BALANCE_UPDATE, POSITION_UPDATE, SETTLEMENT_STATE, LIQUIDATION, FUNDING_TICK
- Full REST /api/v1/* endpoints with X-RateLimit-Remaining headers and clean JSON errors.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import select
import socket
import ssl
import struct
import threading
import time
from typing import Dict, List, Optional, Set, Tuple

from exchange_spec import (
    CUSTODY_AND_EXIT_SPEC,
    EXCHANGE_API_SPEC,
    ERR_AUTH_INVALID,
    ERR_AUTH_MISSING,
    ERR_INDEX_OUTAGE,
    ERR_INVALID_FLAGS,
    ERR_UNKNOWN_INSTRUMENT,
)
from exchange_engine import ExchangeEngine, ExchangeError, RateLimiter
try:
    from exchange_pyth import verify_pyth_pro_proof, PythVerifyError
except Exception:  # noqa: BLE001
    verify_pyth_pro_proof = None
    PythVerifyError = ValueError

try:
    import exchange_vault as _vault
except Exception:  # noqa: BLE001
    _vault = None

try:
    import exchange_charts as _charts
except Exception:  # noqa: BLE001
    _charts = None

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


# ------------------------------------------------------------------ RFC 6455 Framing
def ws_accept_key(sec_ws_key: str) -> str:
    return base64.b64encode(hashlib.sha1((sec_ws_key.strip() + WS_GUID).encode("ascii")).digest()).decode("ascii")


def ws_encode_frame(payload: bytes, opcode: int = 0x1, mask: bool = False) -> bytes:
    """Encode an RFC 6455 WebSocket frame (server frames unmasked; client frames masked)."""
    hdr = bytearray([0x80 | (opcode & 0x0F)])
    n = len(payload)
    mbit = 0x80 if mask else 0x00
    if n < 126:
        hdr.append(mbit | n)
    elif n < 65536:
        hdr.append(mbit | 126)
        hdr.extend(struct.pack("!H", n))
    else:
        hdr.append(mbit | 127)
        hdr.extend(struct.pack("!Q", n))
    if mask:
        mkey = os.urandom(4)
        hdr.extend(mkey)
        masked = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
        return bytes(hdr) + masked
    return bytes(hdr) + payload


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def ws_read_frame(sock: socket.socket) -> Optional[Tuple[int, bytes]]:
    """Read a single RFC 6455 frame. Returns (opcode, payload) or None on EOF."""
    b2 = _recv_exact(sock, 2)
    if not b2:
        return None
    opcode = b2[0] & 0x0F
    masked = bool(b2[1] & 0x80)
    length = b2[1] & 0x7F
    if length == 126:
        ext = _recv_exact(sock, 2)
        if not ext:
            return None
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(sock, 8)
        if not ext:
            return None
        length = struct.unpack("!Q", ext)[0]
    if length > 2_000_000:
        return None
    mkey = _recv_exact(sock, 4) if masked else None
    if masked and not mkey:
        return None
    payload = _recv_exact(sock, length) if length else b""
    if payload is None:
        return None
    if masked and mkey:
        payload = bytes(b ^ mkey[i & 3] for i, b in enumerate(payload))
    return opcode, payload


# ------------------------------------------------------------------ Lightweight Sync WS Client (for headless bots & tests)
class SimpleWSClient:
    """Zero-dependency RFC 6455 WebSocket client for headless market makers & tests (ws:// & wss://)."""

    def __init__(self, host: str, port: int, path: str, timeout: float = 10.0, tls: bool = False):
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        if tls:
            ctx = ssl.create_default_context()
            self.sock = ctx.wrap_socket(raw_sock, server_hostname=host)
        else:
            self.sock = raw_sock
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        host_hdr = host if (tls and port == 443) or (not tls and port == 80) else f"{host}:{port}"
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_hdr}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n\r\n"
        )
        self.sock.sendall(req.encode("ascii"))
        head = b""
        while b"\r\n\r\n" not in head:
            c = self.sock.recv(1)
            if not c:
                raise ConnectionError("WS handshake closed")
            head += c
        if b" 101 " not in head.split(b"\r\n")[0]:
            raise ConnectionError(f"WS upgrade failed: {head.decode('utf-8', 'replace')}")

    def send_json(self, obj: dict) -> None:
        self.sock.sendall(ws_encode_frame(json.dumps(obj).encode("utf-8"), opcode=0x1, mask=True))

    def recv_json(self, timeout: float = 5.0) -> Optional[dict]:
        self.sock.settimeout(timeout)
        try:
            while True:
                frm = ws_read_frame(self.sock)
                if frm is None:
                    return None
                op, data = frm
                if op == 0x8:
                    return None
                if op == 0x9:
                    self.sock.sendall(ws_encode_frame(data, opcode=0xA, mask=True))
                    continue
                if op in (0x1, 0x2):
                    return json.loads(data.decode("utf-8"))
        except socket.timeout:
            return None

    def close(self) -> None:
        try:
            self.sock.sendall(ws_encode_frame(b"", opcode=0x8, mask=True))
        except Exception:
            pass
        try:
            self.sock.close()
        except Exception:
            pass


# ------------------------------------------------------------------ WebSocket Hub
class ExchangeWSHub:
    """Fans out real-time sequenced public & private events to connected WebSocket clients."""

    def __init__(self, engine: ExchangeEngine):
        self.engine = engine
        self._lock = threading.Lock()
        self._conns: Set[_WSConn] = set()
        self.engine.add_listener(self._on_event)

    def _on_event(self, ev: dict) -> None:
        with self._lock:
            conns = list(self._conns)
        for conn in conns:
            conn.deliver(ev)

    def serve_connection(self, sock: socket.socket, *, private: bool = False) -> None:
        conn = _WSConn(self.engine, sock, private=private)
        with self._lock:
            self._conns.add(conn)
        try:
            conn.run()
        finally:
            with self._lock:
                self._conns.discard(conn)


class _WSConn:
    def __init__(self, engine: ExchangeEngine, sock: socket.socket, *, private: bool):
        self.engine = engine
        self.sock = sock
        self.private = private
        self.account: str = ""
        self.channels: Set[str] = set()
        self._send_lock = threading.Lock()
        self.closed = False

    def send_json(self, obj: dict) -> bool:
        if self.closed:
            return False
        raw = ws_encode_frame(json.dumps(obj, separators=(",", ":")).encode("utf-8"), opcode=0x1, mask=False)
        with self._send_lock:
            try:
                self.sock.sendall(raw)
                return True
            except OSError:
                self.closed = True
                return False

    def deliver(self, ev: dict) -> None:
        if self.closed:
            return
        kind = ev["kind"]
        sym = ev["symbol"]
        if self.private:
            if not self.account:
                return
            d = ev["data"]
            acct = self.account
            if ev["account"] == acct or d.get("maker") == acct or d.get("taker") == acct or d.get("buyer") == acct or d.get("seller") == acct:
                self.send_json({"channel": "private", "event": ev})
            return
        # Public channel routing
        if kind in ("ORDER_ACK", "ORDER_AMEND", "ORDER_CANCEL", "TRADE") and f"l2:{sym}" in self.channels:
            snap = self.engine.books[sym].l2_snapshot(depth=25)
            self.send_json({"channel": f"l2:{sym}", "type": "delta", "event_seq": ev["event_seq"], "book": snap})
        if kind == "TRADE" and f"trades:{sym}" in self.channels:
            self.send_json({"channel": f"trades:{sym}", "type": "trade", "event_seq": ev["event_seq"], "data": ev["data"]})
        if kind in ("INDEX_UPDATE", "FUNDING_TICK") and f"index:{sym}" in self.channels:
            self.send_json({"channel": f"index:{sym}", "type": kind.lower(), "event_seq": ev["event_seq"], "data": ev["data"]})
        if kind == "INSTRUMENT_STATE" and "status" in self.channels:
            self.send_json({"channel": "status", "type": "status", "event_seq": ev["event_seq"], "symbol": sym, "data": ev["data"]})

    def run(self) -> None:
        self.send_json({
            "type": "welcome",
            "mode": "private" if self.private else "public",
            "fence_epoch": self.engine.fence_epoch,
            "event_seq": self.engine.event_seq,
        })
        self.sock.settimeout(30.0)
        while not self.closed:
            try:
                r, _, _ = select.select([self.sock], [], [], 25.0)
                if not r:
                    with self._send_lock:
                        self.sock.sendall(ws_encode_frame(b"hb", opcode=0x9, mask=False))
                    continue
                frm = ws_read_frame(self.sock)
                if frm is None:
                    break
                op, payload = frm
                if op == 0x8:
                    break
                if op == 0x9:
                    with self._send_lock:
                        self.sock.sendall(ws_encode_frame(payload, opcode=0xA, mask=False))
                    continue
                if op == 0xA:
                    continue
                if op != 0x1:
                    continue
                msg = json.loads(payload.decode("utf-8"))
                self._handle_msg(msg)
            except (OSError, ValueError, json.JSONDecodeError):
                break
        self.closed = True

    def _handle_msg(self, msg: dict) -> None:
        op = str(msg.get("op") or "").lower()
        if op == "ping":
            self.send_json({"type": "pong", "ts": int(time.time() * 1000)})
            return
        if not self.private and op == "subscribe":
            chs = msg.get("channels") or []
            if len(self.channels) + len(chs) > 50:
                self.send_json({"type": "error", "code": ERR_INVALID_FLAGS, "error": "max 50 subscriptions"})
                return
            for ch in chs:
                ch = str(ch)
                self.channels.add(ch)
                if ch.startswith("l2:"):
                    sym = ch.split(":", 1)[1]
                    if sym in self.engine.books:
                        self.send_json({"channel": ch, "type": "snapshot", "event_seq": self.engine.event_seq, "book": self.engine.books[sym].l2_snapshot(depth=25)})
                elif ch.startswith("trades:"):
                    sym = ch.split(":", 1)[1]
                    if sym in self.engine.trades:
                        self.send_json({"channel": ch, "type": "snapshot", "event_seq": self.engine.event_seq, "trades": list(self.engine.trades[sym])[:50]})
                elif ch.startswith("index:"):
                    sym = ch.split(":", 1)[1]
                    if sym in self.engine.indices:
                        self.send_json({"channel": ch, "type": "snapshot", "event_seq": self.engine.event_seq, "data": self.engine.indices[sym].to_dict()})
                elif ch == "status":
                    self.send_json({"channel": "status", "type": "snapshot", "event_seq": self.engine.event_seq, "instruments": {k: v.state for k, v in self.engine.instruments.items()}})
            self.send_json({"type": "subscribed", "channels": sorted(self.channels)})
            return
        if self.private and op == "auth":
            hdrs = {
                "x-api-key": str(msg.get("api_key") or ""),
                "x-api-expires": str(msg.get("expires") or ""),
                "x-api-nonce": str(msg.get("nonce") or ""),
                "x-api-signature": str(msg.get("signature") or ""),
            }
            try:
                acct = self.engine.authenticate(hdrs, "GET", "/ws/v1/private", b"", required_scope="READ")
                self.account = acct
                self.send_json({"type": "authenticated", "account": acct, "event_seq": self.engine.event_seq})
                since_seq = int(msg.get("since_seq") or 0)
                if since_seq > 0:
                    missed = self.engine.get_events(cursor=since_seq, limit=500, account=acct)
                    for ev in missed:
                        self.send_json({"channel": "private", "replay": True, "event": ev})
                self.send_json({"channel": "private", "type": "snapshot", "account": self.engine.get_account_summary(acct)})
            except ExchangeError as ex:
                self.send_json({"type": "error", "code": ex.code, "error": ex.message})
            return
        self.send_json({"type": "error", "code": ERR_INVALID_FLAGS, "error": f"unsupported op: {op}"})


# ------------------------------------------------------------------ REST /api/v1/* Router
_ATTEST_LOCK = threading.Lock()
_EXPLAIN_RL = RateLimiter(rate_per_sec=0.5, burst=4.0)  # an explain replays the whole WAL
CLOSE_WINDOW = 120  # seconds a signed close request stays good


def covenant_close_msg(contract_id: str, side: str, ts: int) -> bytes:
    """What a party signs (BIP340, its x-only key in the contract) to ask the oracle to close a covenant perp."""
    return hashlib.sha256(f"QWEN-CPERP-CLOSE-v1:{contract_id}:{side}:{int(ts)}".encode()).digest()


def covenant_attest(engine: ExchangeEngine, data: dict, now: Optional[int] = None) -> Tuple[int, dict]:
    """The oracle signs one outcome per covenant perp, once, and never another: with two signed outcomes either
    party could take the one that pays it. The price is the instrument's verified on-chain print (a Pyth-pegged
    instrument) or its live market index (a fork-tier one), never a price given in the request.
      * liquidation: anyone, when that price is at or past a liquidation bucket's price;
      * close: a party, with a BIP340 signature by its key over covenant_close_msg (within CLOSE_WINDOW). The
        bucket is rounded against the party asking (a long gets the bucket at or below the price, a short the one
        at or above), so asking at a favourable instant gains nothing from rounding.
    The attestation, the price and the proof of the print behind it are kept (exchange-covenant-attestations.jsonl)."""
    import covenant_perp as cp
    from exchange_engine import _PureBIP340, proof_digest
    now = int(now if now is not None else time.time())
    cid = str(data.get("contract_id") or "").strip()
    c = _vault.get_covenant_perp(cid)
    if not c:
        raise ExchangeError(ERR_INVALID_FLAGS, f"unknown covenant contract_id {cid}", 404)
    with _ATTEST_LOCK:
        done = _vault.get_covenant_attestation(cid)
        if done:
            return 200, {"ok": True, "attestation": done, "final": True}
        leaves = c["outcome_leaves"]
        if data.get("bucket_idx") is not None:
            if os.environ.get("QWG_COVENANT_TEST_ATTEST") != "1":
                raise ExchangeError(ERR_INVALID_FLAGS, "the oracle picks the bucket from the verified price; a requested bucket is refused")
            b_idx, mode, who = max(0, min(len(leaves) - 1, int(data["bucket_idx"]))), "test", "test"
            live_px, src = int(leaves[b_idx]["settlement_price_int"]), {}
        else:
            sym = str(c["symbol"]).upper()
            inst = engine.instruments.get(sym)
            ix = engine.indices.get(sym)
            if inst is None or ix is None:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {sym}", 404)
            if inst.feed_tier == "PYTH_PEGGED":
                src = ix.sources.get("PYTH") or {}
                if not src.get("verified") or now > int(src.get("valid_until") or 0):
                    raise ExchangeError(ERR_INDEX_OUTAGE, f"no verified on-chain print for {sym} right now: nothing is signed", 409)
                live_px = int(src["price"])
            else:
                if ix.outage or ix.index_price <= 0:
                    raise ExchangeError(ERR_INDEX_OUTAGE, f"{sym} has no live index: nothing is signed", 409)
                src, live_px = {"proof": "", "market_index": True}, int(ix.index_price)
            prices = [int(lf["settlement_price_int"]) for lf in leaves]
            side = str(data.get("side") or "").strip().lower()
            if side in ("long", "short"):
                ts = int(data.get("ts") or 0)
                sig = bytes.fromhex(str(data.get("sig") or "")) if len(str(data.get("sig") or "")) == 128 else b""
                pub = bytes.fromhex(c["long_xonly"] if side == "long" else c["short_xonly"])
                if abs(now - ts) > CLOSE_WINDOW or not sig or not _PureBIP340.verify_schnorr(pub, sig, covenant_close_msg(cid, side, ts)):
                    raise ExchangeError(ERR_AUTH_INVALID, "a close is signed by that side's key over covenant_close_msg(contract_id, side, ts), ts within 120 s", 401)
                if side == "long":
                    b_idx = max([i for i, p in enumerate(prices) if p <= live_px], default=0)
                else:
                    b_idx = min([i for i, p in enumerate(prices) if p >= live_px], default=len(prices) - 1)
                mode, who = "close", side
            elif live_px <= prices[0]:
                b_idx, mode, who = 0, "liquidation", "anyone"
            elif live_px >= prices[-1]:
                b_idx, mode, who = len(prices) - 1, "liquidation", "anyone"
            else:
                raise ExchangeError(ERR_INVALID_FLAGS, f"price {live_px} is inside ({prices[0]}, {prices[-1]}): only a party can close, with its signature")
        oracle_sec, _ = _vault.load_oracle_attestation_key()
        att = cp.sign_oracle_bucket(c, b_idx, oracle_sec)
        att.update(mode=mode, requested_by=who, live_oracle_price_int=live_px, signed_ts=now,
                   price_proof=src.get("proof", ""), price_valid_until=src.get("valid_until"),
                   price_source="market index (fork tier, unverified)" if src.get("market_index") else ("verified on-chain print" if src else "test"))
        att["attestation_digest"] = proof_digest(att)
        _vault.record_covenant_attestation(att)
    ftx = str(data.get("funding_txid") or "").strip().lower()
    fvout = data.get("funding_vout")
    out = dict(att)
    if len(ftx) == 64 and fvout is not None:
        stxid, sraw = cp.build_csfs_ctv_settlement_tx(contract=c, funding_txid=ftx, funding_vout=int(fvout),
                                                      bucket_idx=b_idx, oracle_sig64_hex=att["oracle_sig64"])
        out["settlement_txid"], out["settlement_raw_tx_hex"] = stxid, sraw
    return 200, {"ok": True, "attestation": out, "final": True}


def handle_exchange_rest(
    engine: ExchangeEngine,
    method: str,
    path: str,
    raw_path_with_query: str,
    q: dict,
    headers: dict,
    body: bytes,
    oracle_hub=None,
) -> Tuple[int, dict]:
    """Dispatch all /api/v1/* REST endpoints. Returns (http_status, json_dict)."""
    try:
        # ---- Public GET endpoints ----
        if method == "GET" and path == "/api/v1/instruments":
            return 200, {
                "fence_epoch": engine.fence_epoch,
                "event_seq": engine.event_seq,
                "quote_fx_e4": dict(getattr(engine, "quote_fx_e4", {})),
                "instruments": [i.to_dict() for i in engine.instruments.values()],
            }
        if method == "GET" and path == "/api/v1/vault/reserves":
            res = engine.vault_reserves_summary()
            if _vault is not None:
                try:
                    mpub, cmode = _vault.load_vault_master_pub()
                    res["vault_master_pubkey"] = mpub.hex()
                    res["custody_mode"] = "non-custodial-2of2-plus-csfs-ctv-covenants"
                    res["pod_signer_mode"] = cmode
                    res["derived_deposit_addresses_count"] = len(_vault.list_derived_addresses())
                    anchors = _vault.list_chain_anchors(limit=5, enrich_confs=True)
                    res["chain_anchors_count"] = len(anchors)
                    res["latest_chain_anchor"] = anchors[0] if anchors else None
                    res["l1_orders_count"] = len(_vault.list_l1_orders(limit=50))
                    res["covenant_perps_count"] = len(_vault.list_covenant_perps(limit=50))
                    _, opub = _vault.load_oracle_attestation_key()
                    res["oracle_csfs_pubkey"] = opub
                except Exception:
                    pass
            return 200, res
        if method == "GET" and path == "/api/v1/chain/anchors":
            if _vault is None:
                return 503, {"error": "L1 anchor store unavailable", "code": ERR_INVALID_FLAGS}
            lim = max(1, min(100, int(q.get("limit", ["25"])[0] or 25)))
            anchors = _vault.list_chain_anchors(limit=lim, enrich_confs=True)
            return 200, {
                "schema": "qwencoin-l1-anchors/1",
                "count": len(anchors),
                "latest": anchors[0] if anchors else None,
                "anchors": anchors,
            }
        if method == "GET" and path == "/api/v1/l1/orders":
            if _vault is None:
                return 503, {"error": "L1 order index unavailable", "code": ERR_INVALID_FLAGS}
            lim = max(1, min(100, int(q.get("limit", ["50"])[0] or 50)))
            ords = _vault.list_l1_orders(limit=lim)
            return 200, {"schema": "qwencoin-l1-orders/1", "count": len(ords), "orders": ords}
        if method == "GET" and path == "/api/v1/wal/export":
            lim = max(1, min(5000, int(q.get("limit", ["1500"])[0] or 1500)))
            wal_p = getattr(engine, "wal_path", None)
            lines = []
            if wal_p and wal_p.is_file():
                lines = wal_p.read_text(errors="replace").splitlines()[-lim:]
            return 200, {
                "schema": "qwencoin-wal-export/1",
                "fence_epoch": engine.fence_epoch,
                "event_seq": engine.event_seq,
                "state_hash": engine.state_hash(),
                "wal_lines_count": len(lines),
                "wal_lines": lines,
            }
        if method == "GET" and path == "/api/v1/verify/state":
            res = engine.vault_reserves_summary()
            amap = res.get("assets") or {}
            unbacked = sum(int(v.get("operator_quote_credit_sats") or 0) for v in amap.values())
            anchors = _vault.list_chain_anchors(limit=50, enrich_confs=True) if _vault else []
            l1_ords = _vault.list_l1_orders(limit=50) if _vault else []
            cperps = _vault.list_covenant_perps(limit=50) if _vault else []
            # Verify conservation across ALL accounts & assets (6 buckets == credit_total)
            bucket_ok = True
            for _a, am in getattr(engine, "balances", {}).items():
                for _sym, b in am.items():
                    if (b.spendable + b.reserved_orders + b.reserved_margin + b.pending_settlement + b.pending_withdrawal) != b.credit_total:
                        bucket_ok = False
            # Verify QCSC anchor chain linkage
            asc = list(reversed(anchors))
            chain_ok = True
            prev_tid = "00" * 32
            for idx, a in enumerate(asc):
                if idx > 0 and str(a.get("prev_anchor_txid") or "") != prev_tid:
                    chain_ok = False
                prev_tid = str(a.get("qcsc_txid") or "")
            return 200, {
                "schema": "qwencoin-verify-state/1",
                "ok": bool(unbacked == 0 and bucket_ok and chain_ok),
                "custody_default": "non-custodial-2of2-musig2-plus-csv-escape",
                "covenant_opcodes_live": ["OP_CHECKTEMPLATEVERIFY", "OP_CHECKSIGFROMSTACK", "OP_CHECKSEQUENCEVERIFY", "OP_CHECKSIGADD", "OP_CAT", "OP_TEMPLATEHASH"],
                "operator_unbacked_credit_sats": unbacked,
                "six_bucket_conservation_ok": bucket_ok,
                "qcsc_anchor_chain_ok": chain_ok,
                "event_seq": engine.event_seq,
                "state_hash": engine.state_hash(),
                "anchors_count": len(anchors),
                "latest_anchor": anchors[0] if anchors else None,
                "l1_qcso_orders_count": len(l1_ords),
                "covenant_perps_count": len(cperps),
                "verified_at": int(time.time()),
            }
        if method == "GET" and path == "/api/v1/covenant/perps":
            if _vault is None:
                return 503, {"error": "covenant store unavailable", "code": ERR_INVALID_FLAGS}
            _, opub = _vault.load_oracle_attestation_key()
            rows = _vault.list_covenant_perps(limit=30)
            return 200, {
                "schema": "qwencoin-covenant-perps/1",
                "oracle_xonly": opub,
                "operator_key_present": False,
                "count": len(rows),
                "contracts": rows,
            }
        if method == "GET" and path == "/api/v1/oracle":
            if oracle_hub is not None:
                return 200, oracle_hub.snapshot()
            return 200, {"schema": "qwencoin-pyth-oracle/1", "feeds": {}, "updated": 0}
        if method == "POST" and path == "/api/v1/oracle/verify":
            if verify_pyth_pro_proof is None:
                return 503, {"error": "pyth verifier unavailable", "code": ERR_INVALID_FLAGS}
            payload_obj = json.loads(body.decode("utf-8")) if body else {}
            proof_hex = str(payload_obj.get("proof_hex") or "").strip().lower()
            if proof_hex.startswith("0x"):
                proof_hex = proof_hex[2:]
            signers = payload_obj.get("trusted_signers")
            if isinstance(signers, list):
                signers = [str(s).strip().lower() for s in signers if str(s).strip()]
            else:
                signers = None
            try:
                res = verify_pyth_pro_proof(bytes.fromhex(proof_hex), trusted_signers=signers)
                return 200, res
            except (ValueError, PythVerifyError) as ex:
                return 400, {"valid": False, "error": str(ex), "code": ERR_INVALID_FLAGS}
        if method == "GET" and path == "/api/v1/explain":
            acct = (q.get("account", [""])[0] or "").strip().lower()
            if len(acct) != 64 or any(c not in "0123456789abcdef" for c in acct):
                raise ExchangeError(ERR_INVALID_FLAGS, "account: the 64-hex BIP340 key the account trades under")
            sym = (q.get("symbol", [""])[0] or "").strip().upper()
            limit = max(1, min(5000, int(q.get("limit", ["500"])[0] or 500)))
            if not _EXPLAIN_RL.allow("explain")[0]:
                return 429, {"error": "explain replays the whole log: at most one every 2 s", "retry_after_ms": 2000}
            return 200, engine.explain(acct, sym, limit=limit)
        if method == "GET" and path == "/api/v1/exchange/commitment":
            return 200, engine.commitment()
        if method == "GET" and path == "/api/v1/exchange/solvency":
            try:
                inv = engine.verify_invariants()
                inv_ok, inv_err = True, None
            except AssertionError as ex:
                inv, inv_ok, inv_err = {}, False, str(ex)
            return 200, {"rules": dict(engine.rules), "invariants_ok": inv_ok, "invariants_error": inv_err,
                         "state_hash": inv.get("state_hash") or engine.state_hash(), "assets": engine.solvency(),
                         "futures_settled": dict(engine.futures_settled),
                         "states": {k: v.state for k, v in sorted(engine.instruments.items())},
                         "wal": "/api/v1/exchange/wal", "explain": "/api/v1/explain?account=<64-hex>"}
        if method == "GET" and path == "/api/v1/orderbook":
            sym = (q.get("symbol", ["QWEN-BTC"])[0] or "QWEN-BTC").upper()
            depth = max(1, min(100, int(q.get("depth", ["25"])[0] or 25)))
            book = engine.books.get(sym)
            if not book:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {sym}", 404)
            snap = book.l2_snapshot(depth=depth)
            snap["event_seq"] = engine.event_seq
            snap["fence_epoch"] = engine.fence_epoch
            return 200, snap
        if method == "GET" and path == "/api/v1/trades":
            sym = (q.get("symbol", ["QWEN-BTC"])[0] or "QWEN-BTC").upper()
            limit = max(1, min(200, int(q.get("limit", ["50"])[0] or 50)))
            if sym not in engine.trades:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {sym}", 404)
            return 200, {"symbol": sym, "event_seq": engine.event_seq, "trades": list(engine.trades[sym])[:limit]}
        if method == "GET" and path == "/api/v1/candles":
            if _charts is None:
                return 503, {"error": "charts module unavailable", "code": ERR_INVALID_FLAGS}
            sym = (q.get("symbol", ["XAU-USD-PERP"])[0] or "XAU-USD-PERP").upper()
            tf = (q.get("tf", ["15m"])[0] or "15m").strip()
            limit = max(10, min(1000, int(q.get("limit", ["240"])[0] or 240)))
            if sym not in engine.instruments:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {sym}", 404)
            return 200, _charts.fetch_candles(engine, sym, tf=tf, limit=limit)
        if method == "GET" and path == "/api/v1/feed":
            if _charts is None:
                return 503, {"error": "feed module unavailable", "code": ERR_INVALID_FLAGS}
            sym = (q.get("symbol", [""])[0] or "").upper()
            limit = max(5, min(100, int(q.get("limit", ["35"])[0] or 35)))
            return 200, _charts.live_trade_and_l1_feed(engine, vault_mod=_vault, symbol=sym, limit=limit)
        if method == "GET" and path == "/api/v1/tv/config":
            return 200, (_charts.tv_udf_config() if _charts else {})
        if method == "GET" and path == "/api/v1/tv/time":
            return 200, int(time.time())
        if method == "GET" and path == "/api/v1/tv/symbols":
            sym = (q.get("symbol", ["XAU-USD-PERP"])[0] or "XAU-USD-PERP").upper()
            return 200, (_charts.tv_udf_symbol(engine, sym) if _charts else {"s": "error"})
        if method == "GET" and path == "/api/v1/tv/history":
            if _charts is None:
                return 503, {"s": "error", "errmsg": "charts module unavailable"}
            sym = (q.get("symbol", ["XAU-USD-PERP"])[0] or "XAU-USD-PERP").upper()
            res_s = (q.get("resolution", ["15"])[0] or "15").strip()
            frm = int(q.get("from", ["0"])[0] or 0)
            to_t = int(q.get("to", ["0"])[0] or 0)
            return 200, _charts.tv_udf_history(engine, sym, res_s, frm=frm, to=to_t)
        if method == "GET" and path == "/api/v1/index":
            sym = (q.get("symbol", [""])[0] or "").upper()
            if sym:
                if sym not in engine.indices:
                    raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {sym}", 404)
                return 200, engine.indices[sym].to_dict()
            return 200, {"indices": {k: v.to_dict() for k, v in engine.indices.items()}}
        if method == "GET" and path == "/api/v1/events":
            cursor = int(q.get("cursor", ["0"])[0] or 0)
            limit = max(1, min(500, int(q.get("limit", ["200"])[0] or 200)))
            sym = (q.get("symbol", [""])[0] or "").upper()
            acct = ""
            if any(k.lower() == "x-api-key" for k in headers):
                acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            evs = engine.get_events(cursor=cursor, limit=limit, symbol=sym, account=acct)
            return 200, {"cursor": cursor, "next_cursor": evs[-1]["event_seq"] if evs else cursor, "event_seq": engine.event_seq, "events": evs}
        if method == "GET" and path == "/api/v1/exchange/custody":
            return 200, CUSTODY_AND_EXIT_SPEC
        if method == "GET" and path == "/api/v1/exchange/schemas":
            return 200, EXCHANGE_API_SPEC

        # ---- Private BIP340-Authenticated Endpoints ----
        if method == "GET" and path == "/api/v1/account":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            return 200, engine.get_account_summary(acct)
        if method == "GET" and path == "/api/v1/orders":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            summary = engine.get_account_summary(acct)
            sym = (q.get("symbol", [""])[0] or "").upper()
            orders = summary["open_orders"]
            if sym:
                orders = [o for o in orders if o["symbol"] == sym]
            return 200, {"account": acct, "event_seq": engine.event_seq, "orders": orders}
        if method == "GET" and path == "/api/v1/positions":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            summary = engine.get_account_summary(acct)
            return 200, {"account": acct, "event_seq": engine.event_seq, "positions": summary["positions"]}
        if method == "GET" and path == "/api/v1/fills":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            summary = engine.get_account_summary(acct)
            return 200, {"account": acct, "event_seq": engine.event_seq, "fills": summary.get("recent_fills", [])}
        if method == "GET" and path == "/api/v1/settlements":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            summary = engine.get_account_summary(acct)
            return 200, {"account": acct, "event_seq": engine.event_seq, "settlements": summary["settlements"]}
        if method == "GET" and path == "/api/v1/deposit/address":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            if _vault is None:
                return 503, {"error": "L1 deposit vault unavailable", "code": ERR_INVALID_FLAGS}
            asset = (q.get("asset", ["BTC"])[0] or "BTC").strip().upper()
            if (q.get("all", [""])[0] or "").strip() in ("1", "true", "yes"):
                return 200, {"account": acct, "network": "mainnet", "addresses": _vault.all_deposit_addresses(acct)}
            return 200, _vault.derive_deposit_address(acct, asset)

        if method == "GET" and path == "/api/v1/nc/vault":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            if _vault is None:
                return 503, {"error": "L1 deposit vault unavailable", "code": ERR_INVALID_FLAGS}
            asset = (q.get("asset", ["BTC"])[0] or "BTC").strip().upper()
            csv_raw = (q.get("csv_blocks", [""])[0] or "").strip()
            csv_opt = int(csv_raw) if csv_raw.isdigit() and 1 <= int(csv_raw) <= 65535 else None
            desc = _vault.derive_nc_deposit_address(acct, asset, csv_blocks=csv_opt)
            tip, utxos, src = 0, [], ""
            try:
                tip, raw_outs, src = _vault.scan_address_utxos(asset, desc["address"], desc["script_pubkey"])
                csv_b = int(desc["csv_blocks"])
                for o in raw_outs:
                    c = int(o.get("confs") or 0)
                    utxos.append({
                        **o,
                        "value": int(o.get("amount_sats") or 0),
                        "escape_ready": c >= csv_b,
                        "blocks_until_escape": max(0, csv_b - c),
                    })
            except Exception as ex:
                src = f"scan-warn: {str(ex)[:80]}"
            conf_sats = sum(u["value"] for u in utxos if u.get("confirmed"))
            mp_sats = sum(u["value"] for u in utxos if not u.get("confirmed"))
            return 200, {
                **desc,
                "tip_height": tip,
                "source": src,
                "utxos": utxos,
                "confirmed_sats": conf_sats,
                "mempool_sats": mp_sats,
            }

        data = json.loads(body.decode("utf-8")) if body else {}
        if method == "POST" and path == "/api/v1/covenant/perp/build":
            if _vault is None:
                return 503, {"error": "covenant module unavailable", "code": ERR_INVALID_FLAGS}
            import covenant_perp as cp
            sym = str(data.get("symbol") or "XAU-USD-PERP").strip().upper()
            asset = str(data.get("asset") or "QWEN").strip().upper()
            long_pub = str(data.get("long_xonly") or "").strip().lower()
            short_pub = str(data.get("short_xonly") or "").strip().lower()
            long_addr = str(data.get("long_payout_addr") or "").strip()
            short_addr = str(data.get("short_payout_addr") or "").strip()
            if len(long_pub) != 64 or len(short_pub) != 64:
                raise ExchangeError(ERR_INVALID_FLAGS, "long_xonly and short_xonly must be 64-hex BIP340 pubkeys")
            if len(long_addr) < 14 or len(short_addr) < 14:
                raise ExchangeError(ERR_INVALID_FLAGS, "valid long_payout_addr and short_payout_addr required")
            long_col = int(data.get("long_collateral_sats") or 10_000_000)
            short_col = int(data.get("short_collateral_sats") or 10_000_000)
            lev = max(1, min(100, int(data.get("leverage") or 10)))
            fee_sats = max(300, int(data.get("fee_sats") or 5_000))
            csv_b = max(2, min(65535, int(data.get("csv_blocks") or 144)))
            nb = max(3, min(19, int(data.get("num_buckets") or 9)))
            ix = engine.indices.get(sym)
            entry_px = int(data.get("entry_price_int") or (ix.index_price if ix else 0) or 365000)
            _, oracle_pub = _vault.load_oracle_attestation_key()
            cid = str(data.get("contract_id") or f"cperp-{sym.lower()}-{int(time.time() * 1000)}")
            contract = cp.build_covenant_perp_contract(
                contract_id=cid,
                symbol=sym,
                asset=asset,
                long_xonly_hex=long_pub,
                short_xonly_hex=short_pub,
                long_payout_addr=long_addr,
                short_payout_addr=short_addr,
                oracle_xonly_hex=oracle_pub,
                long_collateral_sats=long_col,
                short_collateral_sats=short_col,
                entry_price_int=entry_px,
                leverage=lev,
                fee_sats=fee_sats,
                csv_blocks=csv_b,
                num_buckets=nb,
            )
            saved = _vault.record_covenant_perp(contract)
            return 201, {"ok": True, "contract": saved}

        if method == "POST" and path == "/api/v1/covenant/perp/attest":
            if _vault is None:
                return 503, {"error": "covenant module unavailable", "code": ERR_INVALID_FLAGS}
            return covenant_attest(engine, data)

        if method == "POST" and path == "/api/v1/nc/withdraw":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="WITHDRAW")
            if _vault is None:
                return 503, {"error": "L1 deposit vault unavailable", "code": ERR_INVALID_FLAGS}
            import taproot_nc as nc
            import vault_signer as vs
            asset = str(data.get("asset") or "BTC").strip().upper()
            amount_sats = int(data.get("amount_sats") or 0)
            dest_addr = str(data.get("dest_addr") or "").strip()
            utxos_in = data.get("utxos") or []
            outputs_spec = data.get("outputs_spec") or []
            trader_sigs = data.get("trader_sigs_hex") or []
            csv_raw = data.get("csv_blocks")
            csv_opt = int(csv_raw) if isinstance(csv_raw, int) and 1 <= csv_raw <= 65535 else None
            if len(dest_addr) < 14 or amount_sats <= 546:
                raise ExchangeError(ERR_INVALID_FLAGS, "valid mainnet dest_addr and amount_sats > 546 required")
            if not isinstance(utxos_in, list) or not utxos_in or not isinstance(outputs_spec, list) or not outputs_spec:
                raise ExchangeError(ERR_INVALID_FLAGS, "utxos and outputs_spec required for Leaf 1 2-of-2 co-sign")
            if not isinstance(trader_sigs, list) or len(trader_sigs) != len(utxos_in):
                raise ExchangeError(ERR_INVALID_FLAGS, "trader_sigs_hex count must equal utxos count")
            desc = _vault.derive_nc_deposit_address(acct, asset, csv_blocks=csv_opt)
            dest_spk = vs.address_to_script_pubkey(dest_addr)
            nc_spk = bytes.fromhex(desc["script_pubkey"])
            leaf1 = bytes.fromhex(desc["leaf1_coop"]["script_hex"])
            trader_pub = bytes.fromhex(desc["trader_xonly"])
            outs_ser: List[Tuple[bytes, int]] = []
            paid_dest = 0
            for o in outputs_spec:
                o_addr = str(o.get("addr") or "").strip()
                o_sats = int(o.get("sats") or 0)
                if o_sats <= 546:
                    raise ExchangeError(ERR_INVALID_FLAGS, "output below dust (546 sats)")
                o_spk = vs.address_to_script_pubkey(o_addr)
                if o_spk == dest_spk:
                    paid_dest += o_sats
                elif o_spk != nc_spk:
                    raise ExchangeError(ERR_INVALID_FLAGS, f"extra output must return change to trader NC vault {desc['address']}")
                outs_ser.append((o_spk, o_sats))
            if paid_dest < amount_sats:
                raise ExchangeError(ERR_INVALID_FLAGS, f"outputs_spec pays {paid_dest} < amount_sats {amount_sats}")
            norm_inputs = [
                {"txid": str(u["txid"]).strip().lower(), "vout": int(u["vout"]), "value": int(u["value"]), "script_pubkey": nc_spk, "sequence": 0xFFFFFFFD}
                for u in utxos_in
            ]
            for idx in range(len(norm_inputs)):
                sh = nc.bip342_tapscript_sighash(inputs=norm_inputs, outputs=outs_ser, input_index=idx, leaf_script=leaf1)
                sig_b = bytes.fromhex(str(trader_sigs[idx]).strip().lower())
                if len(sig_b) != 64 or not nc.bip340_verify_xonly(trader_pub, sh, sig_b):
                    raise ExchangeError(ERR_AUTH_INVALID, f"invalid trader BIP342 Leaf 1 Schnorr signature on input {idx}", 401)
            wid = str(data.get("withdraw_id") or f"ncwd-{acct[:10]}-{int(time.time() * 1000)}")
            bal = engine.withdraw_request(acct, asset, amount_sats, dest_addr, withdraw_id=wid)
            rec = _vault.record_nc_coop_withdrawal(
                account=acct,
                asset=asset,
                amount_sats=amount_sats,
                dest_addr=dest_addr,
                withdraw_id=wid,
                balance=bal,
                vault_desc=desc,
                utxos=[{"txid": i["txid"], "vout": i["vout"], "value": i["value"]} for i in norm_inputs],
                outputs_spec=[{"addr": str(o["addr"]).strip(), "sats": int(o["sats"])} for o in outputs_spec],
                trader_sigs_hex=[str(s).strip().lower() for s in trader_sigs],
            )
            return 201, {"ok": True, "custody_mode": "p2tr_nc_leaf1_2of2", "withdrawal": rec}
        if method == "POST" and path == "/api/v1/deposit/claim":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="READ")
            if _vault is None:
                return 503, {"error": "L1 deposit vault unavailable", "code": ERR_INVALID_FLAGS}
            asset = str(data.get("asset") or "BTC").strip().upper()
            txid_hint = str(data.get("txid") or "").strip()
            return 200, _vault.scan_and_credit_deposits(engine, acct, asset=asset, txid_hint=txid_hint)

        if method == "POST" and path == "/api/v1/withdraw":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="WITHDRAW")
            asset = str(data.get("asset") or "BTC").strip().upper()
            amount_sats = int(data.get("amount_sats") or 0)
            dest_addr = str(data.get("dest_addr") or "").strip()
            if len(dest_addr) < 14:
                raise ExchangeError(ERR_INVALID_FLAGS, "valid mainnet destination address required")
            wid = str(data.get("withdraw_id") or f"wd-{acct[:10]}-{int(time.time() * 1000)}")
            bal = engine.withdraw_request(acct, asset, amount_sats, dest_addr, withdraw_id=wid)
            rec = _vault.record_withdrawal_queue(acct, asset, amount_sats, dest_addr, wid, bal) if _vault else {
                "withdraw_id": wid, "asset": asset, "amount_sats": amount_sats, "dest_addr": dest_addr, "status": "QUEUED_FOR_L1_BROADCAST", "balance": bal
            }
            return 201, {"ok": True, "withdrawal": rec}
        if method == "POST" and path == "/api/v1/orders":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            res = engine.place_order(
                account=acct,
                symbol=str(data.get("symbol") or "").upper(),
                side=str(data.get("side") or ""),
                price_sats=int(data.get("price_sats") or 0),
                qty_sats=int(data.get("qty_sats") or 0),
                client_order_id=str(data.get("client_order_id") or ""),
                order_type=str(data.get("order_type") or "LIMIT"),
                tif=str(data.get("tif") or "GTC"),
                post_only=bool(data.get("post_only", False)),
                reduce_only=bool(data.get("reduce_only", False)),
                stp=str(data.get("stp") or "CANCEL_NEWEST"),
            )
            return (200 if res.get("idempotent_replay") else 201), res

        if method in ("POST", "PATCH") and path in ("/api/v1/orders/amend", "/api/v1/orders"):
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            res = engine.amend_order(
                account=acct,
                order_id=str(data.get("order_id") or ""),
                new_price_sats=int(data["new_price_sats"]) if data.get("new_price_sats") is not None else None,
                new_qty_sats=int(data["new_qty_sats"]) if data.get("new_qty_sats") is not None else None,
            )
            return 200, res

        if method in ("POST", "DELETE") and path in ("/api/v1/orders/cancel", "/api/v1/orders"):
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            if isinstance(data.get("order_ids"), list):
                return 200, engine.batch_cancel(acct, [str(x) for x in data["order_ids"]])
            return 200, engine.cancel_order(
                account=acct,
                order_id=str(data.get("order_id") or ""),
                client_order_id=str(data.get("client_order_id") or ""),
            )

        if method == "POST" and path == "/api/v1/orders/cancel_all":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            return 200, engine.cancel_all(account=acct, symbol=str(data.get("symbol") or "").upper())

        if method == "POST" and path == "/api/v1/orders/deadman":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            return 200, engine.cancel_all_after(acct, int(data.get("timeout_ms") or 0))

        if method == "POST" and path == "/api/v1/settlement/update":
            acct = engine.authenticate(headers, method, raw_path_with_query, body, required_scope="TRADE")
            return 200, engine.settlement_update(
                settlement_id=str(data.get("settlement_id") or ""),
                action=str(data.get("action") or ""),
                actor=acct,
                txid=str(data.get("txid") or ""),
                addr=str(data.get("addr") or ""),
                hashlock=str(data.get("hashlock") or ""),
                timelock_a=int(data.get("timelock_a") or 0),
                timelock_b=int(data.get("timelock_b") or 0),
                secret=str(data.get("secret") or ""),
                block_hash=str(data.get("block_hash") or ""),
                confs=int(data.get("confs") or 0),
                note=str(data.get("note") or ""),
            )

        return 404, {"error": f"unknown exchange endpoint {method} {path}", "code": ERR_UNKNOWN_INSTRUMENT}
    except ExchangeError as ex:
        return ex.status, ex.to_dict()
    except (ValueError, KeyError, json.JSONDecodeError) as ex:
        return 400, {"error": str(ex)[:200], "code": ERR_INVALID_FLAGS}
