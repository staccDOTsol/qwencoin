"""Deterministic fixed-point Bitcoin-fork Spot + Price-Perpetuals CLOB Engine.

Features:
- Single-writer exclusive file lock + monotonic fence_epoch (prevents split-brain matchers)
- Append-only JSONL WAL with deterministic replay & SHA-256 state_hash() verification
- Price-time priority CLOB: LIMIT, MARKETABLE_LIMIT, GTC, IOC, FOK, post-only,
  reduce-only (perps), STP (CANCEL_NEWEST/OLDEST/BOTH/NONE), amend priority rules,
  batch cancel, cancel-all, renewable server-side dead-man switch, idempotent clOrdID
- Six distinct integer ledger buckets (spendable, reserved_orders, reserved_margin,
  pending_settlement, pending_withdrawal, credit_total) with exact satoshi conservation
- Cross-chain Spot Settlement state machine outside the matching latency path:
  MATCHED -> LOCK_A_PENDING -> LOCK_A_CONFIRMED -> LOCK_B_CONFIRMED -> SETTLED /
  REORG_DETECTED / TIMED_OUT / REFUNDED / FAILED / DISPUTED + multilateral batch netting
- Linear Price Perpetuals: distinct Last / Spot Index / Liquidation Mark, stale & outlier
  index filtering + outage halt, long/short netting, exact funding accrual, maintenance
  margin liquidation -> Insurance Fund -> deterministic Auto-Deleveraging (ADL)
- BIP340 Schnorr auth, scopes, expiry/nonce replay protection, token-bucket rate limits
"""
from __future__ import annotations

import bisect
import copy
import fcntl
import hashlib
import json
import os
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Callable, Deque, Dict, List, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

# Pure-Python BIP340 Schnorr over secp256k1 (zero external/numpy dependencies; bit-exact with graph/covenant.py & browser JS)
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _padd(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _pmul(k: int, pt):
    k %= _SECP_N
    if k == 0 or pt is None:
        return None
    res, add = None, pt
    while k:
        if k & 1:
            res = _padd(res, add)
        add = _padd(add, add)
        k >>= 1
    return res


def _thash(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + msg).digest()


def _lift_x(xb: bytes):
    if len(xb) != 32:
        return None
    x = int.from_bytes(xb, "big")
    if x >= _SECP_P:
        return None
    ysq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(ysq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != ysq:
        return None
    return (x, y if (y & 1) == 0 else _SECP_P - y)


class _PureBIP340:
    @staticmethod
    def compute_xonly_pubkey(sec: bytes):
        d = int.from_bytes(sec, "big")
        if not (1 <= d < _SECP_N):
            raise ValueError("invalid seckey")
        pt = _pmul(d, _SECP_G)
        return pt[0].to_bytes(32, "big"), (pt[1] & 1) == 1

    @staticmethod
    def sign_schnorr(sec: bytes, msg: bytes, aux: bytes) -> bytes:
        d0 = int.from_bytes(sec, "big")
        pt = _pmul(d0, _SECP_G)
        d = d0 if (pt[1] & 1) == 0 else _SECP_N - d0
        pub = pt[0].to_bytes(32, "big")
        t = (d ^ int.from_bytes(_thash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
        k0 = int.from_bytes(_thash("BIP0340/nonce", t + pub + msg), "big") % _SECP_N
        if k0 == 0:
            raise ValueError("zero nonce")
        R = _pmul(k0, _SECP_G)
        k = k0 if (R[1] & 1) == 0 else _SECP_N - k0
        rx = R[0].to_bytes(32, "big")
        e = int.from_bytes(_thash("BIP0340/challenge", rx + pub + msg), "big") % _SECP_N
        s = (k + e * d) % _SECP_N
        return rx + s.to_bytes(32, "big")

    @staticmethod
    def verify_schnorr(pub: bytes, sig: bytes, msg: bytes) -> bool:
        if len(pub) != 32 or len(sig) != 64:
            return False
        P = _lift_x(pub)
        if P is None:
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if r >= _SECP_P or s >= _SECP_N:
            return False
        e = int.from_bytes(_thash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP_N
        R = _padd(_pmul(s, _SECP_G), _pmul((_SECP_N - e) % _SECP_N, P))
        return R is not None and (R[1] & 1) == 0 and R[0] == r


_bip340 = _PureBIP340()

from exchange_spec import (  # noqa: E402
    SCALE, BPS_DENOM, FUNDING_DENOM,
    CANONICAL_ASSETS, Instrument, default_instruments, is_margined, future_instrument,
    mul_div_floor, mul_div_ceil, calc_notional_sats, calc_collateral_notional_sats, calc_collateral_pnl_sats,
    calc_fee_sats, calc_margin_sats,
    ERR_AUTH_MISSING, ERR_AUTH_INVALID, ERR_AUTH_EXPIRED, ERR_NONCE_REPLAY,
    ERR_SCOPE_DENIED, ERR_RATE_LIMITED, ERR_STALE_FENCE, ERR_UNKNOWN_INSTRUMENT,
    ERR_INSTRUMENT_HALTED, ERR_INSTRUMENT_POST_ONLY, ERR_INSTRUMENT_SETTLE_ONLY,
    ERR_INVALID_SIDE, ERR_INVALID_ORDER_TYPE, ERR_INVALID_TIF, ERR_INVALID_FLAGS,
    ERR_INVALID_PRICE, ERR_INVALID_QTY, ERR_MIN_NOTIONAL, ERR_POST_ONLY_WOULD_CROSS,
    ERR_FOK_UNFILLABLE, ERR_REDUCE_ONLY_SPOT, ERR_REDUCE_ONLY_REJECT,
    ERR_INSUFFICIENT_BALANCE, ERR_MAX_POSITION_EXCEEDED, ERR_CLORDID_CONFLICT,
    ERR_ORDER_NOT_FOUND, ERR_ORDER_NOT_OPEN, ERR_INVALID_AMEND, ERR_INDEX_OUTAGE,
    ERR_SETTLEMENT_NOT_FOUND, ERR_SETTLEMENT_INVALID_STATE, ERR_LOCK_VERIFY_FAILED,
    ERR_REFUND_LOCKED, ERR_DUPLICATE_DEPOSIT,
)

# Rules the WAL was written under. A log replays under the rules of its own lines: a `set_rules` line switches them
# where it stands, so a log written before a fix replays to the very state (and state hash) it had.
#   1: as first shipped.
#   2: funding pays receivers only what payers paid plus what the insurance fund holds (pro rata, never more); a fee
#      is credited only as far as it was taken; a liquidation that partly fills a resting order releases that
#      order's reservation for the filled part; marks of Pyth-pegged instruments can be restricted to verified
#      on-chain prints (verified_only); dated futures; funding on wall-clock interval boundaries.
RULES_VERSION = 2


def proof_digest(proof: Optional[dict]) -> str:
    """What a WAL line and a chain anchor commit to for one oracle print (tools/pyth_onchain.py proof)."""
    if not proof:
        return ""
    return hashlib.sha256(json.dumps(proof, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


FEE_POOL_ACCOUNT = "__fee_pool__"
INSURANCE_ACCOUNT = "__insurance_fund__"
PERP_CLEARING_ACCOUNT = "__perp_clearing__"
SYSTEM_ACCOUNTS = {FEE_POOL_ACCOUNT, INSURANCE_ACCOUNT, PERP_CLEARING_ACCOUNT}


class ExchangeError(Exception):
    def __init__(self, code: str, message: str, status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.status = status

    def to_dict(self) -> dict:
        return {"error": self.message, "code": self.code}


# ------------------------------------------------------------------ BIP340 Auth Helpers
def bip340_pubkey_hex(sec_hex: str) -> str:
    pub, _ = _bip340.compute_xonly_pubkey(bytes.fromhex(sec_hex))
    return pub.hex()


def bip340_sign_request(sec_hex: str, method: str, path: str, expires: int, nonce: str, body: bytes = b"") -> dict:
    """Sign a BitMEX-style BIP340 REST/WS request."""
    sec = bytes.fromhex(sec_hex)
    pub, _ = _bip340.compute_xonly_pubkey(sec)
    body_h = hashlib.sha256(body).hexdigest()
    msg = f"{method.upper()}\n{path}\n{int(expires)}\n{nonce}\n{body_h}".encode("utf-8")
    sig = _bip340.sign_schnorr(sec, msg, hashlib.sha256(msg + sec).digest())
    return {
        "X-API-KEY": pub.hex(),
        "X-API-EXPIRES": str(int(expires)),
        "X-API-NONCE": str(nonce),
        "X-API-SIGNATURE": sig.hex(),
    }


def bip340_verify_request(pub_hex: str, sig_hex: str, method: str, path: str, expires: int, nonce: str, body: bytes = b"") -> bool:
    try:
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
        if len(pub) != 32 or len(sig) != 64:
            return False
        body_h = hashlib.sha256(body).hexdigest()
        msg = f"{method.upper()}\n{path}\n{int(expires)}\n{nonce}\n{body_h}".encode("utf-8")
        return bool(_bip340.verify_schnorr(pub, sig, msg))
    except Exception:
        return False


# ------------------------------------------------------------------ Data Models
@dataclass
class BalanceBucket:
    spendable: int = 0
    reserved_orders: int = 0
    reserved_margin: int = 0
    pending_settlement: int = 0
    pending_withdrawal: int = 0

    @property
    def credit_total(self) -> int:
        return (
            self.spendable
            + self.reserved_orders
            + self.reserved_margin
            + self.pending_settlement
            + self.pending_withdrawal
        )

    def to_dict(self) -> dict:
        return {
            "spendable": self.spendable,
            "reserved_orders": self.reserved_orders,
            "reserved_margin": self.reserved_margin,
            "pending_settlement": self.pending_settlement,
            "pending_withdrawal": self.pending_withdrawal,
            "credit_total": self.credit_total,
        }


@dataclass
class Order:
    order_id: str
    client_order_id: str
    account: str
    symbol: str
    side: str                  # "BUY" | "SELL"
    order_type: str            # "LIMIT" | "MARKETABLE_LIMIT"
    tif: str                   # "GTC" | "IOC" | "FOK"
    price_sats: int
    qty_sats: int
    leaves_qty: int
    filled_qty: int = 0
    post_only: bool = False
    reduce_only: bool = False
    stp: str = "CANCEL_NEWEST"
    status: str = "OPEN"       # "OPEN" | "PARTIALLY_FILLED" | "FILLED" | "CANCELED" | "REJECTED"
    reserved_asset: str = ""
    reserved_sats: int = 0
    seq: int = 0               # authoritative per-book command seq at priority assignment
    created_seq: int = 0
    created_ts: int = 0
    updated_ts: int = 0
    cancel_reason: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Position:
    account: str
    symbol: str
    collateral_asset: str
    size_sats: int = 0         # positive = LONG, negative = SHORT
    entry_price_sats: int = 0
    margin_sats: int = 0       # initial margin locked in reserved_margin
    realized_pnl_sats: int = 0
    funding_paid_sats: int = 0
    updated_ts: int = 0

    def unrealized_pnl_sats(self, mark_price_sats: int, mult: int = 1, *, inst: Optional[Instrument] = None, quote_fx_e4: int = 0) -> int:
        if self.size_sats == 0 or mark_price_sats <= 0:
            return 0
        diff = mark_price_sats - self.entry_price_sats
        if inst is not None:
            return calc_collateral_pnl_sats(inst, self.size_sats, diff, quote_fx_e4)
        raw = self.size_sats * diff * mult
        if raw >= 0:
            return raw // SCALE
        return -((-raw) // SCALE)

    def to_dict(self, mark_price_sats: int = 0, mult: int = 1, *, inst: Optional[Instrument] = None, quote_fx_e4: int = 0) -> dict:
        d = asdict(self)
        d["unrealized_pnl_sats"] = self.unrealized_pnl_sats(mark_price_sats, mult, inst=inst, quote_fx_e4=quote_fx_e4)
        d["mark_price_sats"] = mark_price_sats
        if quote_fx_e4 > 0:
            d["collateral_fx_e4"] = quote_fx_e4
        return d


@dataclass
class SpotSettlement:
    settlement_id: str
    trade_id: str
    symbol: str
    buyer: str
    seller: str
    base_asset: str
    quote_asset: str
    base_qty_sats: int
    quote_notional_sats: int
    buyer_fee_sats: int
    seller_fee_sats: int
    buyer_locked_quote: int    # exact quote sats parked in buyer.pending_settlement
    state: str = "MATCHED"     # MATCHED | LOCK_A_PENDING | LOCK_A_CONFIRMED | LOCK_B_CONFIRMED | SETTLED | REORG_DETECTED | TIMED_OUT | REFUNDED | FAILED | DISPUTED
    hashlock: str = ""
    timelock_a: int = 0
    timelock_b: int = 0
    txid_a: str = ""
    addr_a: str = ""
    confs_a: int = 0
    block_hash_a: str = ""
    verified_a: bool = False
    txid_b: str = ""
    addr_b: str = ""
    confs_b: int = 0
    block_hash_b: str = ""
    verified_b: bool = False
    secret: str = ""
    batch_id: str = ""
    retries: int = 0
    released: bool = False     # idempotent single-release guard
    audit_log: List[dict] = field(default_factory=list)
    created_ts: int = 0
    updated_ts: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class IndexState:
    symbol: str
    last_trade_price: int = 0
    index_price: int = 0
    mark_price: int = 0
    basis_ewma_bps: int = 0
    funding_rate_e8: int = 0
    next_funding_ts: int = 0
    outage: bool = False
    sources: Dict[str, dict] = field(default_factory=dict)  # source -> {price, weight, ts}
    updated_ts: int = 0

    def to_dict(self) -> dict:
        return asdict(self)


# ------------------------------------------------------------------ Price-Time Order Book
class OrderBook:
    """Fixed-point integer price-time priority CLOB for a single instrument."""

    def __init__(self, inst: Instrument):
        self.inst = inst
        self.bids: Dict[int, Deque[Order]] = {}
        self.asks: Dict[int, Deque[Order]] = {}
        self.bid_prices: List[int] = []  # ascending; best bid is bid_prices[-1]
        self.ask_prices: List[int] = []  # ascending; best ask is ask_prices[0]
        self.orders: Dict[str, Order] = {}
        self.seq: int = 0

    def best_bid(self) -> Optional[int]:
        return self.bid_prices[-1] if self.bid_prices else None

    def best_ask(self) -> Optional[int]:
        return self.ask_prices[0] if self.ask_prices else None

    def add_resting(self, order: Order) -> None:
        book = self.bids if order.side == "BUY" else self.asks
        prices = self.bid_prices if order.side == "BUY" else self.ask_prices
        lvl = book.get(order.price_sats)
        if lvl is None:
            lvl = deque()
            book[order.price_sats] = lvl
            bisect.insort(prices, order.price_sats)
        lvl.append(order)
        self.orders[order.order_id] = order

    def remove_resting(self, order: Order) -> bool:
        if order.order_id not in self.orders:
            return False
        book = self.bids if order.side == "BUY" else self.asks
        prices = self.bid_prices if order.side == "BUY" else self.ask_prices
        lvl = book.get(order.price_sats)
        if lvl is not None:
            try:
                lvl.remove(order)
            except ValueError:
                pass
            if not lvl:
                del book[order.price_sats]
                idx = bisect.bisect_left(prices, order.price_sats)
                if idx < len(prices) and prices[idx] == order.price_sats:
                    prices.pop(idx)
        del self.orders[order.order_id]
        return True

    def l2_snapshot(self, depth: int = 25) -> dict:
        bids = []
        for p in reversed(self.bid_prices[-depth:]):
            lvl = self.bids[p]
            q = sum(o.leaves_qty for o in lvl)
            if q > 0:
                bids.append([p, q, len(lvl)])
        asks = []
        for p in self.ask_prices[:depth]:
            lvl = self.asks[p]
            q = sum(o.leaves_qty for o in lvl)
            if q > 0:
                asks.append([p, q, len(lvl)])
        return {"symbol": self.inst.symbol, "seq": self.seq, "bids": bids, "asks": asks}

    def available_crossing_qty(self, side: str, limit_price: int, account: str, stp: str) -> int:
        """Exact fillable opposite qty at or better than limit_price (used for atomic FOK pre-check)."""
        avail = 0
        if side == "BUY":
            for p in self.ask_prices:
                if p > limit_price:
                    break
                for o in self.asks[p]:
                    if o.account == account and stp != "NONE":
                        if stp in ("CANCEL_NEWEST", "CANCEL_BOTH"):
                            return avail
                        continue
                    avail += o.leaves_qty
        else:
            for p in reversed(self.bid_prices):
                if p < limit_price:
                    break
                for o in self.bids[p]:
                    if o.account == account and stp != "NONE":
                        if stp in ("CANCEL_NEWEST", "CANCEL_BOTH"):
                            return avail
                        continue
                    avail += o.leaves_qty
        return avail


# ------------------------------------------------------------------ Token Bucket Rate Limiter
class RateLimiter:
    def __init__(self, rate_per_sec: float = 50.0, burst: float = 100.0):
        self.rate = rate_per_sec
        self.burst = burst
        self._lock = threading.Lock()
        self._buckets: Dict[str, List[float]] = {}

    def allow(self, key: str, cost: float = 1.0) -> Tuple[bool, int]:
        now = time.monotonic()
        with self._lock:
            toks, last = self._buckets.get(key, [self.burst, now])
            toks = min(self.burst, toks + (now - last) * self.rate)
            if toks < cost:
                self._buckets[key] = [toks, now]
                return False, 0
            toks -= cost
            self._buckets[key] = [toks, now]
            return True, int(toks)


# ------------------------------------------------------------------ Main Exchange Engine
class ExchangeEngine:
    """Authoritative single-writer exchange engine with WAL persistence & fencing."""

    def __init__(
        self,
        data_dir: str | Path,
        instruments: Optional[List[Instrument]] = None,
        *,
        durable_fsync: bool = False,
        enable_deadman_thread: bool = True,
        verify_lock_fn: Optional[Callable[[str, str, str, int, int], dict]] = None,
        keep_all_events: bool = False,
    ):
        self.data_dir = Path(data_dir)
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.durable_fsync = durable_fsync
        self._lock = threading.RLock()
        self._verify_lock_fn = verify_lock_fn

        # ---- Single-writer exclusive OS lock + monotonic fence epoch ----
        self._lock_fp = open(self.data_dir / "matcher.lock", "a+")
        try:
            fcntl.flock(self._lock_fp.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as ex:
            self._lock_fp.close()
            raise ExchangeError(ERR_STALE_FENCE, "book fenced by another active matcher instance", 409) from ex

        fence_file = self.data_dir / "fence.json"
        prev_epoch = 0
        if fence_file.is_file():
            try:
                prev_epoch = int(json.loads(fence_file.read_text()).get("fence_epoch", 0))
            except Exception:
                prev_epoch = 0
        self.fence_epoch = prev_epoch + 1
        fence_file.write_text(json.dumps({"fence_epoch": self.fence_epoch, "pid": os.getpid(), "ts": int(time.time())}))

        # ---- Core State ----
        base_instruments = list(instruments or default_instruments())
        self._initial_instruments = copy.deepcopy(base_instruments)  # what a replay of this WAL starts from (explain)
        self.instruments: Dict[str, Instrument] = {i.symbol: i for i in base_instruments}
        self.books: Dict[str, OrderBook] = {sym: OrderBook(inst) for sym, inst in self.instruments.items()}
        self.balances: Dict[str, Dict[str, BalanceBucket]] = {}
        self.deposits_total: Dict[str, int] = {}
        self.withdrawals_total: Dict[str, int] = {}
        self.deposit_provenance: Dict[str, Dict[str, int]] = {"l1": {}, "operator_credit": {}}
        self.quote_fx_e4: Dict[str, int] = {}
        self.seen_deposits: set = set()
        self.orders_all: Dict[str, Order] = {}
        self.clord_index: Dict[Tuple[str, str], Tuple[str, str]] = {}  # (acct, clordid) -> (payload_hash, order_id)
        self.positions: Dict[Tuple[str, str], Position] = {}
        self.settlements: Dict[str, SpotSettlement] = {}
        self.settlement_batches: Dict[str, dict] = {}
        self.indices: Dict[str, IndexState] = {
            sym: IndexState(symbol=sym, next_funding_ts=0) for sym in self.instruments
        }
        self.trades: Dict[str, Deque[dict]] = {sym: deque(maxlen=500) for sym in self.instruments}
        self.events: Deque[dict] = deque(maxlen=None if keep_all_events else 50_000)
        self.event_seq: int = 0
        self.order_counter: int = 0
        self.trade_counter: int = 0
        self.settlement_counter: int = 0
        self.rules: Dict[str, object] = {"version": 1, "verified_only": False}
        self.fx_meta: Dict[str, dict] = {}            # "USD:BTC" -> {"verified", "valid_until", "proof"}
        self.futures_settled: Dict[str, dict] = {}    # FUTURE symbol -> its fixing and when it was applied
        self._health_at: Dict[str, int] = {}          # symbol -> when its mark next goes stale (not state: a hint)

        # Auth subkeys, replay nonces, rate limiters, dead-man timers, WS listeners
        self.subkeys: Dict[str, dict] = {}  # sub_pub -> {account, scopes: set}
        self._nonces: Dict[str, Dict[str, int]] = {}
        self.rate_limiter = RateLimiter(rate_per_sec=100.0, burst=200.0)
        self.deadman_deadlines: Dict[str, int] = {}  # account -> expiry_ms
        self._listeners: List[Callable[[dict], None]] = []
        self._replaying: bool = False
        self._closed: bool = False

        # ---- WAL Setup & Replay ----
        self.wal_path = self.data_dir / "wal.jsonl"
        self._replay_wal()
        self._wal_fp = open(self.wal_path, "a", encoding="utf-8")

        # Background dead-man timer thread
        self._stop_ev = threading.Event()
        self._dm_thread = None
        if enable_deadman_thread:
            self._dm_thread = threading.Thread(target=self._deadman_loop, daemon=True)
            self._dm_thread.start()

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._stop_ev.set()
            try:
                self._wal_fp.flush()
                self._wal_fp.close()
            except Exception:
                pass
            try:
                fcntl.flock(self._lock_fp.fileno(), fcntl.LOCK_UN)
                self._lock_fp.close()
            except Exception:
                pass

    # ------------------------------------------------------------------ Listeners & Events
    def add_listener(self, fn: Callable[[dict], None]) -> None:
        with self._lock:
            self._listeners.append(fn)

    def remove_listener(self, fn: Callable[[dict], None]) -> None:
        with self._lock:
            try:
                self._listeners.remove(fn)
            except ValueError:
                pass

    def _emit(self, kind: str, payload: dict, *, symbol: str = "", account: str = "", ts: Optional[int] = None) -> dict:
        self.event_seq += 1
        ev = {
            "event_seq": self.event_seq,
            "fence_epoch": self.fence_epoch,
            "kind": kind,
            "symbol": symbol,
            "account": account,
            "ts": int(ts if ts is not None else time.time()),
            "data": payload,
        }
        self.events.append(ev)
        if not self._replaying and self._listeners:
            for fn in list(self._listeners):
                try:
                    fn(ev)
                except Exception:
                    pass
        return ev

    def get_events(self, cursor: int = 0, limit: int = 200, *, symbol: str = "", account: str = "") -> List[dict]:
        with self._lock:
            out = []
            for ev in self.events:
                if ev["event_seq"] <= cursor:
                    continue
                if symbol and ev["symbol"] != symbol:
                    continue
                if account:
                    if ev["account"] != account and ev["data"].get("maker") != account and ev["data"].get("taker") != account and ev["data"].get("buyer") != account and ev["data"].get("seller") != account:
                        continue
                out.append(ev)
                if len(out) >= limit:
                    break
            return out

    # ------------------------------------------------------------------ WAL Append & Replay
    def _wal_append(self, op: str, args: dict) -> None:
        if self._replaying:
            return
        line = json.dumps({"op": op, "fence_epoch": self.fence_epoch, "args": args}, separators=(",", ":"), sort_keys=True)
        self._wal_fp.write(line + "\n")
        self._wal_fp.flush()
        if self.durable_fsync:
            os.fsync(self._wal_fp.fileno())

    def _replay_wal(self) -> None:
        if not self.wal_path.is_file():
            return
        self._replaying = True
        try:
            with open(self.wal_path, "r", encoding="utf-8") as fp:
                for raw in fp:
                    raw = raw.strip()
                    if not raw:
                        continue
                    try:
                        rec = json.loads(raw)
                    except json.JSONDecodeError:
                        # Incomplete trailing WAL line from hard crash: safely ignored
                        continue
                    op = rec.get("op")
                    a = rec.get("args") or {}
                    try:
                        self._dispatch_wal_op(op, a)
                    except ExchangeError:
                        pass
        finally:
            self._replaying = False

    def _dispatch_wal_op(self, op: str, a: dict) -> None:
        if op == "deposit":
            self.deposit(a["account"], a["asset"], int(a["amount_sats"]), deposit_id=a["deposit_id"], ts=a["ts"])
        elif op == "withdraw_request":
            self.withdraw_request(a["account"], a["asset"], int(a["amount_sats"]), a["dest_addr"], withdraw_id=a["withdraw_id"], ts=a["ts"])
        elif op == "withdraw_finalize":
            self.withdraw_finalize(a["account"], a["asset"], int(a["amount_sats"]), a["txid"], ts=a["ts"])
        elif op == "place_order":
            self.place_order(**a)
        elif op == "amend_order":
            self.amend_order(**a)
        elif op == "cancel_order":
            self.cancel_order(**a)
        elif op == "cancel_all":
            self.cancel_all(**a)
        elif op == "set_instrument_state":
            self.set_instrument_state(a["symbol"], a["state"], reason=a.get("reason", ""), ts=a["ts"])
        elif op == "update_index_source":
            self.update_index_source(a["symbol"], a["source"], int(a["price_sats"]), int(a["weight"]), ts=a["ts"],
                                     proof=a.get("proof"), valid_until=a.get("valid_until"))
        elif op == "check_index_health":
            self.check_index_health(a["symbol"], now_ts=a["now_ts"])
        elif op == "apply_funding_tick":
            self.apply_funding_tick(a["symbol"], now_ts=a["now_ts"], algo=int(a.get("algo", 1)))
        elif op == "set_rules":
            self.set_rules(version=int(a["version"]), verified_only=bool(a["verified_only"]), ts=a["ts"])
        elif op == "list_future":
            self.list_future(a["base"], int(a["expiry_ts"]), ts=a["ts"])
        elif op == "settle_future":
            self.settle_future(a["symbol"], int(a["price_sats"]), publish_time=int(a["publish_time"]),
                               proof=a.get("proof"), ts=a["ts"])
        elif op == "check_liquidations":
            self.check_liquidations(a["symbol"], now_ts=a["now_ts"])
        elif op == "settlement_update":
            self.settlement_update(**a)
        elif op == "create_settlement_batch":
            self.create_settlement_batch(a["settlement_ids"], batch_id=a["batch_id"], ts=a["ts"])
        elif op == "register_subkey":
            self.register_subkey(a["account"], a["subkey_pub"], a["scopes"])
        elif op == "update_quote_fx":
            self.update_quote_fx(a["quote_asset"], a["collateral_asset"], int(a["sats_per_unit_e4"]), ts=a.get("ts"),
                                 proof=a.get("proof"), valid_until=a.get("valid_until"))

    # ------------------------------------------------------------------ Deterministic State Hash
    def state_hash(self) -> str:
        """Bit-exact SHA-256 over all order books, orders, positions, settlements, and ledger buckets."""
        with self._lock:
            snap = {
                "instruments": {k: v.state for k, v in sorted(self.instruments.items())},
                "books": {
                    sym: {
                        "seq": b.seq,
                        "bids": [(o.order_id, o.price_sats, o.leaves_qty, o.seq) for p in reversed(b.bid_prices) for o in b.bids[p]],
                        "asks": [(o.order_id, o.price_sats, o.leaves_qty, o.seq) for p in b.ask_prices for o in b.asks[p]],
                    }
                    for sym, b in sorted(self.books.items())
                },
                "balances": {
                    acct: {asset: b.to_dict() for asset, b in sorted(amap.items())}
                    for acct, amap in sorted(self.balances.items())
                },
                "positions": {
                    f"{acct}:{sym}": pos.to_dict()
                    for (acct, sym), pos in sorted(self.positions.items())
                    if pos.size_sats != 0 or pos.realized_pnl_sats != 0 or pos.funding_paid_sats != 0
                },
                "settlements": {
                    sid: {
                        "state": s.state, "released": s.released, "txid_a": s.txid_a, "txid_b": s.txid_b,
                        "verified_a": s.verified_a, "verified_b": s.verified_b, "secret": s.secret, "batch_id": s.batch_id,
                    }
                    for sid, s in sorted(self.settlements.items())
                },
                "indices": {
                    sym: {
                        "last": idx.last_trade_price, "index": idx.index_price,
                        "mark": idx.mark_price, "funding": idx.funding_rate_e8, "outage": idx.outage,
                    }
                    for sym, idx in sorted(self.indices.items())
                },
                "counters": [self.order_counter, self.trade_counter, self.settlement_counter],
            }
            if int(self.rules.get("version", 1)) >= 2:
                snap["rules"] = dict(self.rules)
                snap["futures_settled"] = {k: v["price_sats"] for k, v in sorted(self.futures_settled.items())}
            return hashlib.sha256(json.dumps(snap, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()

    # ------------------------------------------------------------------ Auth & Scope Verification
    def register_subkey(self, account: str, subkey_pub: str, scopes: List[str]) -> dict:
        with self._lock:
            self.subkeys[subkey_pub.lower()] = {"account": account.lower(), "scopes": sorted(set(scopes))}
            self._wal_append("register_subkey", {"account": account.lower(), "subkey_pub": subkey_pub.lower(), "scopes": sorted(set(scopes))})
            return self.subkeys[subkey_pub.lower()]

    def authenticate(self, headers: dict, method: str, path: str, body: bytes, required_scope: str = "TRADE") -> str:
        """Verify BIP340 signature, expiry window, nonce uniqueness, scope, and rate limit. Returns canonical account pubkey."""
        h = {k.lower(): v for k, v in headers.items()}
        api_key = (h.get("x-api-key") or "").strip().lower()
        exp_s = (h.get("x-api-expires") or "").strip()
        nonce = (h.get("x-api-nonce") or "").strip()
        sig = (h.get("x-api-signature") or "").strip().lower()
        if not (api_key and exp_s and nonce and sig):
            raise ExchangeError(ERR_AUTH_MISSING, "missing X-API-KEY / X-API-EXPIRES / X-API-NONCE / X-API-SIGNATURE", 401)
        try:
            expires = int(exp_s)
        except ValueError as ex:
            raise ExchangeError(ERR_AUTH_INVALID, "invalid X-API-EXPIRES integer", 401) from ex
        now = int(time.time())
        if expires < now - 5 or expires > now + 300:
            raise ExchangeError(ERR_AUTH_EXPIRED, f"signature expired or outside 300s window (expires={expires}, now={now})", 401)
        if not bip340_verify_request(api_key, sig, method, path, expires, nonce, body):
            raise ExchangeError(ERR_AUTH_INVALID, "BIP340 Schnorr request signature invalid", 401)
        with self._lock:
            # Nonce replay check (prune expired nonces)
            nmap = self._nonces.setdefault(api_key, {})
            if len(nmap) > 1000:
                nmap = {k: v for k, v in nmap.items() if v >= now - 10}
                self._nonces[api_key] = nmap
            if nonce in nmap:
                raise ExchangeError(ERR_NONCE_REPLAY, "nonce already used for this key", 401)
            nmap[nonce] = expires
            # Scope resolution (master key has all scopes; subkey checked against registered scopes)
            sub = self.subkeys.get(api_key)
            if sub:
                if required_scope not in sub["scopes"]:
                    raise ExchangeError(ERR_SCOPE_DENIED, f"subkey lacks required scope {required_scope}", 403)
                account = sub["account"]
            else:
                account = api_key
        ok, _ = self.rate_limiter.allow(account)
        if not ok:
            raise ExchangeError(ERR_RATE_LIMITED, "rate limit exceeded", 429)
        return account

    # ------------------------------------------------------------------ Ledger & Conservation
    def _bucket(self, account: str, asset: str) -> BalanceBucket:
        return self.balances.setdefault(account, {}).setdefault(asset, BalanceBucket())

    def get_balance(self, account: str, asset: str) -> dict:
        with self._lock:
            return self._bucket(account, asset).to_dict()

    def get_account_summary(self, account: str) -> dict:
        with self._lock:
            bals = {asset: b.to_dict() for asset, b in sorted(self.balances.get(account, {}).items())}
            open_ords = [o.to_dict() for b in self.books.values() for o in b.orders.values() if o.account == account]
            poss = [
                p.to_dict(
                    self.indices[sym].mark_price,
                    self.instruments[sym].contract_multiplier,
                    inst=self.instruments[sym],
                    quote_fx_e4=self._fx_e4(self.instruments[sym]),
                )
                for (a, sym), p in self.positions.items()
                if a == account and (p.size_sats != 0 or p.realized_pnl_sats != 0)
            ]
            stls = [s.to_dict() for s in self.settlements.values() if s.buyer == account or s.seller == account]
            return {
                "account": account,
                "fence_epoch": self.fence_epoch,
                "event_seq": self.event_seq,
                "balances": bals,
                "open_orders": open_ords,
                "positions": poss,
                "settlements": stls[-50:],
                "deadman_expires_ms": self.deadman_deadlines.get(account, 0),
            }

    def deposit(self, account: str, asset: str, amount_sats: int, *, deposit_id: str, ts: Optional[int] = None) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            if amount_sats <= 0:
                raise ExchangeError(ERR_INVALID_QTY, "deposit amount must be positive")
            if deposit_id in self.seen_deposits:
                raise ExchangeError(ERR_DUPLICATE_DEPOSIT, f"duplicate deposit_id {deposit_id}", 409)
            self.seen_deposits.add(deposit_id)
            b = self._bucket(account, asset)
            b.spendable += amount_sats
            self.deposits_total[asset] = self.deposits_total.get(asset, 0) + amount_sats
            prov_key = "l1" if str(deposit_id).startswith("l1:") else "operator_credit"
            self.deposit_provenance[prov_key][asset] = self.deposit_provenance[prov_key].get(asset, 0) + amount_sats
            self._wal_append("deposit", {"account": account, "asset": asset, "amount_sats": amount_sats, "deposit_id": deposit_id, "ts": ts})
            self._emit("BALANCE_UPDATE", {"asset": asset, "reason": "DEPOSIT", "deposit_id": deposit_id, "delta": amount_sats, "balance": b.to_dict()}, account=account, ts=ts)
            return b.to_dict()

    def _fx_e4(self, inst: Instrument) -> int:
        if inst.quote_asset == inst.collateral_asset:
            return 0
        return int(self.quote_fx_e4.get(f"{inst.quote_asset}:{inst.collateral_asset}", 0))

    def update_quote_fx(self, quote_asset: str, collateral_asset: str, sats_per_unit_e4: int, *, ts: Optional[int] = None,
                        proof: Optional[dict] = None, valid_until: Optional[int] = None) -> dict:
        """WAL-logged FX rate converting 1.0 quote unit into collateral satoshis * 10_000 (e.g. USD:BTC). With a proof
        (the on-chain print(s) it was computed from) the rate counts for verified marks until valid_until."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            if sats_per_unit_e4 <= 0:
                raise ExchangeError(ERR_INVALID_PRICE, "sats_per_unit_e4 must be positive")
            qa = quote_asset.strip().upper()
            ca = collateral_asset.strip().upper()
            k = f"{qa}:{ca}"
            self.quote_fx_e4[k] = int(sats_per_unit_e4)
            args = {"quote_asset": qa, "collateral_asset": ca, "sats_per_unit_e4": int(sats_per_unit_e4), "ts": ts}
            if proof is not None:
                vu = int(valid_until if valid_until is not None else ts + 120)
                self.fx_meta[k] = {"verified": True, "valid_until": vu, "proof": proof_digest(proof)}
                args.update(proof=proof, valid_until=vu)
            else:
                self.fx_meta[k] = {"verified": False, "valid_until": ts + 120, "proof": ""}
            self._wal_append("update_quote_fx", args)
            return {"pair": k, "sats_per_unit_e4": int(sats_per_unit_e4), "ts": ts, **({"proof": proof_digest(proof)} if proof else {})}

    def vault_reserves_summary(self) -> dict:
        """Honest Proof-of-Reserves separation: real verified L1 deposits vs operator maker quote credit."""
        with self._lock:
            assets = sorted(set(list(self.deposits_total.keys()) + list(self.withdrawals_total.keys())))
            per_asset = {}
            for a in assets:
                real_in = int(self.deposit_provenance["l1"].get(a, 0))
                op_in = int(self.deposit_provenance["operator_credit"].get(a, 0))
                wd_out = int(self.withdrawals_total.get(a, 0))
                pending_wd = sum(amap[a].pending_withdrawal for amap in self.balances.values() if a in amap)
                per_asset[a] = {
                    "real_l1_deposits_sats": real_in,
                    "operator_quote_credit_sats": op_in,
                    "finalized_withdrawals_sats": wd_out,
                    "pending_withdrawals_sats": pending_wd,
                    "net_real_l1_vault_sats": max(0, real_in - wd_out),
                }
            return {
                "schema": "qwencoin-vault-reserves/1",
                "as_of": int(time.time()),
                "quote_fx_e4": dict(self.quote_fx_e4),
                "assets": per_asset,
                "disclosure": "Real L1 deposits (l1:*) are accounted strictly separately from operator house maker quote credit.",
            }

    def withdraw_request(self, account: str, asset: str, amount_sats: int, dest_addr: str, *, withdraw_id: str, ts: Optional[int] = None) -> dict:
        """Atomically move spendable -> pending_withdrawal so concurrent orders cannot double-use collateral."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            if amount_sats <= 0:
                raise ExchangeError(ERR_INVALID_QTY, "withdrawal amount must be positive")
            b = self._bucket(account, asset)
            if b.spendable < amount_sats:
                raise ExchangeError(ERR_INSUFFICIENT_BALANCE, f"spendable {b.spendable} < withdrawal {amount_sats}")
            b.spendable -= amount_sats
            b.pending_withdrawal += amount_sats
            self._wal_append("withdraw_request", {"account": account, "asset": asset, "amount_sats": amount_sats, "dest_addr": dest_addr, "withdraw_id": withdraw_id, "ts": ts})
            self._emit("BALANCE_UPDATE", {"asset": asset, "reason": "WITHDRAW_PENDING", "withdraw_id": withdraw_id, "dest_addr": dest_addr, "delta": -amount_sats, "balance": b.to_dict()}, account=account, ts=ts)
            return b.to_dict()

    def withdraw_finalize(self, account: str, asset: str, amount_sats: int, txid: str, *, ts: Optional[int] = None) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            b = self._bucket(account, asset)
            if b.pending_withdrawal < amount_sats:
                raise ExchangeError(ERR_INSUFFICIENT_BALANCE, "pending_withdrawal insufficient")
            b.pending_withdrawal -= amount_sats
            self.withdrawals_total[asset] = self.withdrawals_total.get(asset, 0) + amount_sats
            self._wal_append("withdraw_finalize", {"account": account, "asset": asset, "amount_sats": amount_sats, "txid": txid, "ts": ts})
            self._emit("BALANCE_UPDATE", {"asset": asset, "reason": "WITHDRAW_FINALIZED", "txid": txid, "balance": b.to_dict()}, account=account, ts=ts)
            return b.to_dict()

    def verify_invariants(self) -> dict:
        """Strict audit: zero negative buckets, exact satoshi conservation per asset, reservation parity."""
        with self._lock:
            totals: Dict[str, int] = {}
            for acct, amap in self.balances.items():
                for asset, b in amap.items():
                    for fname in ("spendable", "reserved_orders", "reserved_margin", "pending_settlement", "pending_withdrawal"):
                        val = getattr(b, fname)
                        # Only PERP_CLEARING_ACCOUNT.spendable may temporarily be negative (counter-entry for unrealized variation margin)
                        if val < 0 and not (acct == PERP_CLEARING_ACCOUNT and fname == "spendable"):
                            raise AssertionError(f"NEGATIVE BUCKET: {acct} {asset}.{fname} = {val}")
                    totals[asset] = totals.get(asset, 0) + b.credit_total
            # Exact conservation: sum(credit_total across ALL accounts incl. fee_pool & insurance_fund) == deposits - withdrawals
            for asset in set(list(totals.keys()) + list(self.deposits_total.keys()) + list(self.withdrawals_total.keys())):
                expected = self.deposits_total.get(asset, 0) - self.withdrawals_total.get(asset, 0)
                actual = totals.get(asset, 0)
                if actual != expected:
                    raise AssertionError(f"CONSERVATION VIOLATION on {asset}: actual={actual} != expected={expected} (diff={actual - expected})")
            # Verify reserved_orders matches sum of open orders exactly
            exp_res: Dict[Tuple[str, str], int] = {}
            for b in self.books.values():
                for o in b.orders.values():
                    exp_res[(o.account, o.reserved_asset)] = exp_res.get((o.account, o.reserved_asset), 0) + o.reserved_sats
            for acct, amap in self.balances.items():
                for asset, buck in amap.items():
                    if buck.reserved_orders != exp_res.get((acct, asset), 0):
                        raise AssertionError(f"ORDER RESERVATION MISMATCH {acct} {asset}: bucket={buck.reserved_orders} != orders={exp_res.get((acct, asset), 0)}")
            # Verify reserved_margin matches open positions exactly
            exp_m: Dict[Tuple[str, str], int] = {}
            for (acct, sym), pos in self.positions.items():
                if pos.margin_sats > 0:
                    exp_m[(acct, pos.collateral_asset)] = exp_m.get((acct, pos.collateral_asset), 0) + pos.margin_sats
            for acct, amap in self.balances.items():
                for asset, buck in amap.items():
                    if buck.reserved_margin != exp_m.get((acct, asset), 0):
                        raise AssertionError(f"MARGIN RESERVATION MISMATCH {acct} {asset}: bucket={buck.reserved_margin} != pos={exp_m.get((acct, asset), 0)}")
            return {"ok": True, "assets": totals, "state_hash": self.state_hash()}

    # ------------------------------------------------------------------ Instrument & Index / Mark / Funding
    def set_instrument_state(self, symbol: str, state: str, *, reason: str = "", ts: Optional[int] = None) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            inst = self.instruments.get(symbol)
            if not inst:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {symbol}", 404)
            if state not in ("OPEN", "POST_ONLY", "HALTED", "SETTLE_ONLY"):
                raise ExchangeError(ERR_INVALID_FLAGS, f"invalid state {state}")
            inst.state = state
            self._wal_append("set_instrument_state", {"symbol": symbol, "state": state, "reason": reason, "ts": ts})
            self._emit("INSTRUMENT_STATE", {"state": state, "reason": reason}, symbol=symbol, ts=ts)
            return inst.to_dict()

    def update_index_source(self, symbol: str, source: str, price_sats: int, weight: int = 100, *, ts: Optional[int] = None,
                            proof: Optional[dict] = None, valid_until: Optional[int] = None) -> dict:
        """One source's price for an instrument's index. With `proof` (what tools/pyth_onchain.py checked: the
        on-chain account or contract, slot or block, publish time, and the bytes' hash) the source is verified and
        counts until `valid_until`; the proof itself goes into the WAL line, so every mark, funding charge and
        liquidation can be traced to the prints behind it. A print already given (same proof) changes nothing."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            inst = self.instruments.get(symbol)
            if not inst:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {symbol}", 404)
            if source == "OTC" and not inst.otc_in_index:
                raise ExchangeError(ERR_INVALID_FLAGS, "bilateral OTC prints are excluded from index calculation")
            idx = self.indices[symbol]
            rec = {"price": int(price_sats), "weight": max(1, int(weight)), "ts": ts}
            args = {"symbol": symbol, "source": source, "price_sats": int(price_sats), "weight": int(weight), "ts": ts}
            if proof is not None:
                digest = proof_digest(proof)
                old = idx.sources.get(source) or {}
                if old.get("proof") == digest and old.get("price") == int(price_sats) and not self._replaying:
                    return idx.to_dict()
                rec.update(verified=True, proof=digest,
                           valid_until=int(valid_until if valid_until is not None else ts + inst.max_index_age_sec))
                args.update(proof=proof, valid_until=rec["valid_until"])
            idx.sources[source] = rec
            self._recompute_index_mark(symbol, ts)
            self._wal_append("update_index_source", args)
            return idx.to_dict()

    # ------------------------------------------------------------------ Rules
    def set_rules(self, *, version: int, verified_only: bool, ts: Optional[int] = None) -> dict:
        """Switch the rules the engine runs under (RULES_VERSION), recorded in the WAL where it happens."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            version = int(version)
            if version < int(self.rules["version"]) or version > RULES_VERSION:
                raise ExchangeError(ERR_INVALID_FLAGS, f"rules go from {self.rules['version']} up to {RULES_VERSION}, not to {version}")
            self.rules = {"version": version, "verified_only": bool(verified_only)}
            self._wal_append("set_rules", {"version": version, "verified_only": bool(verified_only), "ts": ts})
            self._emit("RULES", dict(self.rules), ts=ts)
            for sym, inst in self.instruments.items():
                if is_margined(inst) and inst.state != "EXPIRED":
                    self._recompute_index_mark(sym, ts)
            return dict(self.rules)

    def ensure_rules(self, *, verified_only: bool, ts: Optional[int] = None) -> dict:
        """The current rules, with verified_only as asked: written to the WAL only if that changes anything."""
        with self._lock:
            want = {"version": RULES_VERSION, "verified_only": bool(verified_only)}
            if self.rules != want:
                return self.set_rules(**want, ts=ts)
            return dict(self.rules)

    def _verified_only(self, inst: Instrument) -> bool:
        """Pyth-pegged instruments mark only on verified prints when the rules say so. Fork-tier instruments are
        priced by their own markets (CLOB / AMM / FUN) by design, and say so in their inputs."""
        return bool(self.rules.get("verified_only")) and inst.feed_tier == "PYTH_PEGGED"

    def health_due(self, symbol: str, now_ts: int) -> bool:
        """True when a source behind this mark has expired since it was computed: check_index_health should run
        (it is WAL-logged, so a mark going stale is a line in the log, not a guess at replay)."""
        idx = self.indices.get(symbol)
        if idx is None or idx.outage:
            return False
        due = self._health_at.get(symbol)
        return due is not None and now_ts > due

    def check_index_health(self, symbol: str, *, now_ts: Optional[int] = None) -> dict:
        with self._lock:
            now_ts = int(now_ts if now_ts is not None else time.time())
            self._recompute_index_mark(symbol, now_ts)
            self._wal_append("check_index_health", {"symbol": symbol, "now_ts": now_ts})
            return self.indices[symbol].to_dict()

    def _recompute_index_mark(self, symbol: str, now_ts: int) -> None:
        inst = self.instruments[symbol]
        idx = self.indices[symbol]
        if inst.state == "EXPIRED":
            return
        # 1. Filter stale sources (verified ones by their own validity; with verified_only, unverified ones not at all)
        strict = self._verified_only(inst)
        fresh, until = [], []
        for s, d in idx.sources.items():
            if d["price"] <= 0:
                continue
            if d.get("verified"):
                if now_ts <= d["valid_until"]:
                    fresh.append((s, d["price"], d["weight"]))
                    until.append(d["valid_until"])
            elif not strict and (now_ts - d["ts"]) <= inst.max_index_age_sec:
                fresh.append((s, d["price"], d["weight"]))
                until.append(d["ts"] + inst.max_index_age_sec)
        if strict and fresh and is_margined(inst) and inst.quote_asset != inst.collateral_asset:
            fx = self.fx_meta.get(f"{inst.quote_asset}:{inst.collateral_asset}") or {}
            if fx.get("verified") and now_ts <= fx["valid_until"]:
                until.append(fx["valid_until"])
            else:
                fresh = []  # margin in BTC needs a verified USD:BTC rate as much as a verified index
        if fresh and int(self.rules.get("version", 1)) >= 2:
            self._health_at[symbol] = min(until)
        else:
            self._health_at.pop(symbol, None)
        if not fresh:
            if not idx.outage:
                idx.outage = True
                if is_margined(inst) and inst.state == "OPEN":
                    inst.state = "SETTLE_ONLY"
                    self._emit("INSTRUMENT_STATE", {"state": inst.state, "reason": "INDEX_OUTAGE"}, symbol=symbol, ts=now_ts)
                self._emit("INDEX_UPDATE", idx.to_dict(), symbol=symbol, ts=now_ts)
            return
        # 2. Outlier filtering against median
        prices_sorted = sorted(p for _, p, _ in fresh)
        med = prices_sorted[len(prices_sorted) // 2]
        valid = [
            (s, p, w) for s, p, w in fresh
            if abs(p - med) * BPS_DENOM <= med * inst.max_index_deviation_bps
        ]
        if not valid:
            valid = fresh
        wsum = sum(w for _, _, w in valid)
        new_index = sum(p * w for _, p, w in valid) // wsum
        was_outage = idx.outage
        idx.outage = False
        idx.index_price = new_index
        # 3. Compute liquidation mark = index * (1 + clamped_basis) using mid-book basis
        book = self.books[symbol]
        bb, ba = book.best_bid(), book.best_ask()
        if bb is not None and ba is not None:
            mid = (bb + ba) // 2
            raw_basis_bps = ((mid - new_index) * BPS_DENOM) // new_index
            clamped = max(-inst.funding_clamp_bps, min(inst.funding_clamp_bps, raw_basis_bps))
            idx.basis_ewma_bps = (idx.basis_ewma_bps * 3 + clamped) // 4
        else:
            idx.basis_ewma_bps = 0
        idx.mark_price = (new_index * (BPS_DENOM + idx.basis_ewma_bps)) // BPS_DENOM
        if idx.mark_price <= 0:
            idx.mark_price = new_index
        # 4. Compute classic BitMEX funding rate: clamp(premium + clamp(interest - premium, -5bps, +5bps), -clamp, +clamp)
        prem_bps = ((idx.mark_price - new_index) * BPS_DENOM) // new_index
        damp = max(-5, min(5, inst.funding_interest_bps - prem_bps))
        rate_bps = max(-inst.funding_clamp_bps, min(inst.funding_clamp_bps, prem_bps + damp))
        idx.funding_rate_e8 = rate_bps * (FUNDING_DENOM // BPS_DENOM)
        idx.updated_ts = now_ts
        if idx.next_funding_ts == 0:
            if int(self.rules.get("version", 1)) >= 2:  # on the interval's wall-clock boundaries (00/08/16 UTC for 8 h)
                idx.next_funding_ts = (now_ts // inst.funding_interval_sec + 1) * inst.funding_interval_sec
            else:
                idx.next_funding_ts = now_ts + inst.funding_interval_sec
        if was_outage and is_margined(inst) and inst.state == "SETTLE_ONLY":
            inst.state = "OPEN"
            self._emit("INSTRUMENT_STATE", {"state": "OPEN", "reason": "INDEX_RECOVERED"}, symbol=symbol, ts=now_ts)
        self._emit("INDEX_UPDATE", idx.to_dict(), symbol=symbol, ts=now_ts)

    def apply_funding_tick(self, symbol: str, *, now_ts: Optional[int] = None, algo: Optional[int] = None) -> dict:
        """Zero-sum funding across a perpetual's open positions. algo 2 (rules 2): payers pay what they can, receivers
        get what was paid plus what the insurance fund holds, pro rata and never more; every account gets a FUNDING
        event with the inputs (mark, index, rate, the sources and their proofs) its charge came from. algo 1 is the
        first version, kept so that a WAL written under it replays to the same state."""
        with self._lock:
            now_ts = int(now_ts if now_ts is not None else time.time())
            if algo is None:
                algo = 2 if int(self.rules.get("version", 1)) >= 2 else 1
            if int(algo) >= 2:
                return self._funding_v2(symbol, now_ts)
            return self._funding_v1(symbol, now_ts)

    def _funding_v2(self, symbol: str, now_ts: int) -> dict:
        inst = self.instruments.get(symbol)
        if not inst or inst.kind != "PERP":
            raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"not a perp instrument: {symbol}")
        idx = self.indices[symbol]
        if idx.outage or idx.mark_price <= 0:
            raise ExchangeError(ERR_INDEX_OUTAGE, "cannot apply funding during index outage")
        rate_e8, mark, fx = idx.funding_rate_e8, idx.mark_price, self._fx_e4(inst)
        boundary = idx.next_funding_ts
        inputs = {
            "mark_price": mark, "index_price": idx.index_price, "basis_ewma_bps": idx.basis_ewma_bps,
            "funding_rate_e8": rate_e8, "collateral_fx_e4": fx, "boundary_ts": boundary,
            "sources": {k: {"price": d["price"], "verified": bool(d.get("verified")), "proof": d.get("proof", "")}
                        for k, d in sorted(idx.sources.items())},
            "fx_proof": (self.fx_meta.get(f"{inst.quote_asset}:{inst.collateral_asset}") or {}).get("proof", ""),
        }
        payers, receivers = [], []
        for (acct, sym), pos in sorted(self.positions.items()):
            if sym != symbol or pos.size_sats == 0:
                continue
            notional = calc_collateral_notional_sats(inst, abs(pos.size_sats), mark, fx)
            owed = (notional * abs(rate_e8)) // FUNDING_DENOM
            if owed == 0:
                continue
            pays = (pos.size_sats > 0) == (rate_e8 > 0)
            (payers if pays else receivers).append((acct, pos, notional, owed))
        lines, collected = [], 0
        for acct, pos, notional, owed in payers:
            buck = self._bucket(acct, inst.collateral_asset)
            from_sp = min(buck.spendable, owed)
            buck.spendable -= from_sp
            from_m = min(pos.margin_sats, owed - from_sp)
            pos.margin_sats -= from_m
            buck.reserved_margin -= from_m
            paid = from_sp + from_m
            pos.funding_paid_sats += paid
            collected += paid
            lines.append({"account": acct, "size_sats": pos.size_sats, "notional_sats": notional, "owed_sats": owed,
                          "delta_sats": -paid, "from_spendable": from_sp, "from_margin": from_m, "unpaid_sats": owed - paid})
        due = sum(o for _, _, _, o in receivers)
        ins = self._bucket(INSURANCE_ACCOUNT, inst.collateral_asset)
        from_ins = 0
        if collected >= due:
            pool = due
        else:
            from_ins = min(ins.spendable, due - collected)
            ins.spendable -= from_ins
            pool = collected + from_ins
        given = 0
        for acct, pos, notional, owed in receivers:
            got = owed if pool >= due else (owed * pool) // due
            self._bucket(acct, inst.collateral_asset).spendable += got
            pos.funding_paid_sats -= got
            given += got
            lines.append({"account": acct, "size_sats": pos.size_sats, "notional_sats": notional, "owed_sats": owed,
                          "delta_sats": got, "haircut_sats": owed - got})
        kept = collected + from_ins - given  # dust and a payers' surplus stay with the fund
        ins.spendable += kept
        if idx.next_funding_ts and now_ts >= idx.next_funding_ts:
            idx.next_funding_ts = (now_ts // inst.funding_interval_sec + 1) * inst.funding_interval_sec
        else:
            idx.next_funding_ts = now_ts + inst.funding_interval_sec
        tick = f"{symbol}@{now_ts}"
        res = {"symbol": symbol, "tick": tick, "ts": now_ts, **inputs, "collected_sats": collected, "due_sats": due,
               "insurance_in_sats": from_ins, "insurance_kept_sats": kept, "insurance_delta": kept - from_ins,
               "transfers": [{"account": ln["account"], "delta_sats": ln["delta_sats"]} for ln in lines],
               "next_funding_ts": idx.next_funding_ts}
        self._wal_append("apply_funding_tick", {"symbol": symbol, "now_ts": now_ts, "algo": 2})
        self._emit("FUNDING_TICK", res, symbol=symbol, ts=now_ts)
        for ln in lines:
            self._emit("FUNDING", {"tick": tick, **ln, "mark_price": mark, "funding_rate_e8": rate_e8,
                                   "collateral_fx_e4": fx, "sources": inputs["sources"], "fx_proof": inputs["fx_proof"]},
                       symbol=symbol, account=ln["account"], ts=now_ts)
        return res

    def _funding_v1(self, symbol: str, now_ts: int) -> dict:
        if True:  # the first version, unchanged, for replaying the WAL lines written under it
            inst = self.instruments.get(symbol)
            if not inst or inst.kind != "PERP":
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"not a perp instrument: {symbol}")
            idx = self.indices[symbol]
            if idx.outage or idx.mark_price <= 0:
                raise ExchangeError(ERR_INDEX_OUTAGE, "cannot apply funding during index outage")
            rate_e8 = idx.funding_rate_e8
            mark = idx.mark_price
            transfers = []
            net_collected = 0  # positive means longs paid more than shorts received (dust)
            for (acct, sym), pos in sorted(self.positions.items()):
                if sym != symbol or pos.size_sats == 0:
                    continue
                # payment > 0 => account pays; payment < 0 => account receives
                # exact integer: size_sats * mark * rate_e8 / (SCALE * FUNDING_DENOM)
                notional = calc_collateral_notional_sats(inst, abs(pos.size_sats), mark, self._fx_e4(inst))
                mag = (notional * abs(rate_e8)) // FUNDING_DENOM
                # Longs pay when rate > 0; shorts pay when rate < 0
                pays = (pos.size_sats > 0 and rate_e8 > 0) or (pos.size_sats < 0 and rate_e8 < 0)
                if mag == 0:
                    continue
                buck = self._bucket(acct, inst.collateral_asset)
                if pays:
                    # Deduct from spendable first, then from position margin if needed
                    from_sp = min(buck.spendable, mag)
                    buck.spendable -= from_sp
                    rem = mag - from_sp
                    if rem > 0:
                        from_m = min(pos.margin_sats, rem)
                        pos.margin_sats -= from_m
                        buck.reserved_margin -= from_m
                        rem -= from_m
                    paid = mag - rem
                    pos.funding_paid_sats += paid
                    net_collected += paid
                    transfers.append({"account": acct, "delta_sats": -paid})
                else:
                    buck.spendable += mag
                    pos.funding_paid_sats -= mag
                    net_collected -= mag
                    transfers.append({"account": acct, "delta_sats": mag})
            # Route any integer rounding dust / asymmetry through Insurance Fund so conservation holds to 1 sat!
            ins = self._bucket(INSURANCE_ACCOUNT, inst.collateral_asset)
            if net_collected >= 0:
                ins.spendable += net_collected
            else:
                need = -net_collected
                if ins.spendable < need:
                    # Cap receivers symmetrically if insurance has zero buffer (only happens with unbalanced synthetic books)
                    pass
                ins.spendable -= min(ins.spendable, need)
            idx.next_funding_ts = now_ts + inst.funding_interval_sec
            res = {"symbol": symbol, "mark_price": mark, "funding_rate_e8": rate_e8, "transfers": transfers, "insurance_delta": net_collected, "ts": now_ts}
            self._wal_append("apply_funding_tick", {"symbol": symbol, "now_ts": now_ts})
            self._emit("FUNDING_TICK", res, symbol=symbol, ts=now_ts)
            return res

    # ------------------------------------------------------------------ Order Entry, Matching, Amend, Cancel
    def _calc_order_reserve(self, inst: Instrument, account: str, side: str, price_sats: int, qty_sats: int, reduce_only: bool) -> Tuple[str, int]:
        if inst.kind == "SPOT":
            if side == "BUY":
                notional = calc_collateral_notional_sats(inst, qty_sats, price_sats, 0)
                max_fee = max(0, calc_fee_sats(notional, inst.taker_fee_bps))
                return inst.quote_asset, notional + max_fee
            return inst.base_asset, qty_sats
        # PERP linear collateral reserve
        if reduce_only:
            return inst.collateral_asset, 0
        pos = self.positions.get((account, inst.symbol))
        # Determine how much of qty_sats increases exposure vs closes existing opposite position
        opp_qty = 0
        if pos and ((side == "BUY" and pos.size_sats < 0) or (side == "SELL" and pos.size_sats > 0)):
            opp_qty = abs(pos.size_sats)
        inc_qty = max(0, qty_sats - opp_qty)
        fx_e4 = self._fx_e4(inst)
        notional_inc = calc_collateral_notional_sats(inst, inc_qty, price_sats, fx_e4)
        notional_full = calc_collateral_notional_sats(inst, qty_sats, price_sats, fx_e4)
        im = calc_margin_sats(notional_inc, inst.im_bps)
        max_fee = max(0, calc_fee_sats(notional_full, inst.taker_fee_bps))
        return inst.collateral_asset, im + max_fee

    def place_order(
        self,
        *,
        account: str,
        symbol: str,
        side: str,
        price_sats: int,
        qty_sats: int,
        client_order_id: str,
        order_type: str = "LIMIT",
        tif: str = "GTC",
        post_only: bool = False,
        reduce_only: bool = False,
        stp: str = "CANCEL_NEWEST",
        ts: Optional[int] = None,
    ) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            side = str(side).upper()
            order_type = str(order_type).upper()
            tif = str(tif).upper()
            stp = str(stp).upper()
            clord = str(client_order_id or "").strip()
            if not clord or len(clord) > 64:
                raise ExchangeError(ERR_INVALID_FLAGS, "client_order_id required (1..64 chars)")

            # 1. Idempotency check BEFORE any validation mutation
            payload_hash = hashlib.sha256(json.dumps({
                "symbol": symbol, "side": side, "order_type": order_type, "tif": tif,
                "price_sats": int(price_sats), "qty_sats": int(qty_sats),
                "post_only": bool(post_only), "reduce_only": bool(reduce_only), "stp": stp,
            }, sort_keys=True).encode()).hexdigest()
            prev = self.clord_index.get((account, clord))
            if prev is not None:
                prev_hash, prev_oid = prev
                if prev_hash != payload_hash:
                    raise ExchangeError(ERR_CLORDID_CONFLICT, f"client_order_id '{clord}' already exists with different payload", 409)
                existing = self.orders_all[prev_oid]
                return {"order": existing.to_dict(), "fills": [], "idempotent_replay": True}

            # 2. Instrument & Flag Validation
            inst = self.instruments.get(symbol)
            if not inst:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"unknown instrument {symbol}", 404)
            if inst.state == "HALTED":
                raise ExchangeError(ERR_INSTRUMENT_HALTED, f"instrument {symbol} is HALTED", 409)
            if inst.state == "SETTLE_ONLY" and not reduce_only:
                raise ExchangeError(ERR_INSTRUMENT_SETTLE_ONLY, f"instrument {symbol} is SETTLE_ONLY (reduce_only required)", 409)
            if side not in ("BUY", "SELL"):
                raise ExchangeError(ERR_INVALID_SIDE, "side must be BUY or SELL")
            if order_type not in ("LIMIT", "MARKETABLE_LIMIT"):
                raise ExchangeError(ERR_INVALID_ORDER_TYPE, "order_type must be LIMIT or MARKETABLE_LIMIT")
            if tif not in ("GTC", "IOC", "FOK"):
                raise ExchangeError(ERR_INVALID_TIF, "tif must be GTC, IOC, or FOK")
            if stp not in ("CANCEL_NEWEST", "CANCEL_OLDEST", "CANCEL_BOTH", "NONE"):
                raise ExchangeError(ERR_INVALID_FLAGS, f"invalid stp mode {stp}")
            if post_only and tif in ("IOC", "FOK"):
                raise ExchangeError(ERR_INVALID_FLAGS, "post_only cannot be combined with IOC or FOK")
            if reduce_only and not is_margined(inst):
                raise ExchangeError(ERR_REDUCE_ONLY_SPOT, "reduce_only is only valid on PERP and FUTURE instruments")
            if inst.state == "EXPIRED" or (inst.kind == "FUTURE" and ts >= inst.expiry_ts):
                raise ExchangeError(ERR_INSTRUMENT_SETTLE_ONLY, f"{symbol} expired at {inst.expiry_ts}: no orders; positions settle at the fixing", 409)
            if not isinstance(price_sats, int) or price_sats <= 0 or price_sats % inst.tick_size != 0:
                raise ExchangeError(ERR_INVALID_PRICE, f"price_sats must be positive integer multiple of tick_size={inst.tick_size}")
            if not isinstance(qty_sats, int) or qty_sats <= 0 or qty_sats % inst.lot_size != 0:
                raise ExchangeError(ERR_INVALID_QTY, f"qty_sats must be positive integer multiple of lot_size={inst.lot_size}")

            book = self.books[symbol]
            # 3. Reduce-only validation & clipping (PERP)
            eff_qty = qty_sats
            if reduce_only:
                pos = self.positions.get((account, symbol))
                if not pos or pos.size_sats == 0:
                    raise ExchangeError(ERR_REDUCE_ONLY_REJECT, "no open position to reduce")
                if (side == "BUY" and pos.size_sats > 0) or (side == "SELL" and pos.size_sats < 0):
                    raise ExchangeError(ERR_REDUCE_ONLY_REJECT, "reduce_only order must oppose open position")
                open_ro = sum(o.leaves_qty for o in book.orders.values() if o.account == account and o.side == side and o.reduce_only)
                max_rem = max(0, abs(pos.size_sats) - open_ro)
                if max_rem == 0:
                    raise ExchangeError(ERR_REDUCE_ONLY_REJECT, "existing reduce_only orders already cover full position")
                eff_qty = min(qty_sats, (max_rem // inst.lot_size) * inst.lot_size)
                if eff_qty <= 0:
                    raise ExchangeError(ERR_REDUCE_ONLY_REJECT, "reducible quantity below lot_size")

            notional = calc_notional_sats(eff_qty, price_sats, inst.contract_multiplier)
            if notional < inst.min_notional:
                raise ExchangeError(ERR_MIN_NOTIONAL, f"notional {notional} < min_notional {inst.min_notional}")

            # Position limit check on PERP / FUTURE
            if is_margined(inst) and not reduce_only:
                cur_pos = self.positions.get((account, symbol))
                cur_sz = cur_pos.size_sats if cur_pos else 0
                proj = cur_sz + eff_qty if side == "BUY" else cur_sz - eff_qty
                if abs(proj) > inst.max_position_sats:
                    raise ExchangeError(ERR_MAX_POSITION_EXCEEDED, f"projected position {abs(proj)} exceeds max {inst.max_position_sats}")

            # 4. Post-only crossing check & POST_ONLY instrument state
            would_cross = (
                (side == "BUY" and book.best_ask() is not None and price_sats >= book.best_ask())
                or (side == "SELL" and book.best_bid() is not None and price_sats <= book.best_bid())
            )
            if (post_only or inst.state == "POST_ONLY") and would_cross:
                code = ERR_POST_ONLY_WOULD_CROSS if post_only else ERR_INSTRUMENT_POST_ONLY
                self._emit("ORDER_REJECT", {"client_order_id": clord, "code": code}, symbol=symbol, account=account, ts=ts)
                raise ExchangeError(code, "order would cross resting book under post_only")

            # 5. Atomic FOK pre-check (before reserving collateral)
            if tif == "FOK":
                avail = book.available_crossing_qty(side, price_sats, account, stp)
                if avail < eff_qty:
                    self._emit("ORDER_REJECT", {"client_order_id": clord, "code": ERR_FOK_UNFILLABLE, "available_qty": avail}, symbol=symbol, account=account, ts=ts)
                    raise ExchangeError(ERR_FOK_UNFILLABLE, f"FOK unfillable: available {avail} < requested {eff_qty}")

            # 6. Atomic Collateral / Inventory Reservation
            res_asset, res_sats = self._calc_order_reserve(inst, account, side, price_sats, eff_qty, reduce_only)
            buck = self._bucket(account, res_asset)
            if buck.spendable < res_sats:
                self._emit("ORDER_REJECT", {"client_order_id": clord, "code": ERR_INSUFFICIENT_BALANCE, "required": res_sats, "spendable": buck.spendable}, symbol=symbol, account=account, ts=ts)
                raise ExchangeError(ERR_INSUFFICIENT_BALANCE, f"insufficient {res_asset}: need {res_sats}, spendable {buck.spendable}")
            buck.spendable -= res_sats
            buck.reserved_orders += res_sats

            # 7. Persist command in WAL & assign authoritative per-book seq
            self._wal_append("place_order", {
                "account": account, "symbol": symbol, "side": side, "price_sats": price_sats,
                "qty_sats": qty_sats, "client_order_id": clord, "order_type": order_type, "tif": tif,
                "post_only": bool(post_only), "reduce_only": bool(reduce_only), "stp": stp, "ts": ts,
            })
            book.seq += 1
            self.order_counter += 1
            oid = f"O{self.order_counter:010d}"
            order = Order(
                order_id=oid, client_order_id=clord, account=account, symbol=symbol, side=side,
                order_type=order_type, tif=tif, price_sats=price_sats, qty_sats=eff_qty,
                leaves_qty=eff_qty, post_only=bool(post_only), reduce_only=bool(reduce_only),
                stp=stp, status="OPEN", reserved_asset=res_asset, reserved_sats=res_sats,
                seq=book.seq, created_seq=book.seq, created_ts=ts, updated_ts=ts,
            )
            self.orders_all[oid] = order
            self.clord_index[(account, clord)] = (payload_hash, oid)
            self._emit("ORDER_ACK", order.to_dict(), symbol=symbol, account=account, ts=ts)

            # 8. Match against resting book (price-time priority, resting price execution)
            fills = self._match_order(book, order, ts)

            # 9. Post-match TIF & resting placement
            if order.leaves_qty == 0:
                if order.status != "CANCELED":
                    order.status = "FILLED"
                self._release_order_reserve(order)
            elif tif == "IOC":
                order.status = "CANCELED"
                order.cancel_reason = "IOC_REMAINDER"
                order.leaves_qty = 0
                self._release_order_reserve(order)
                self._emit("ORDER_CANCEL", {"order_id": order.order_id, "client_order_id": order.client_order_id, "reason": "IOC_REMAINDER", "filled_qty": order.filled_qty}, symbol=symbol, account=account, ts=ts)
            elif order.status != "CANCELED":
                if order.filled_qty > 0:
                    order.status = "PARTIALLY_FILLED"
                book.add_resting(order)

            return {"order": order.to_dict(), "fills": fills, "idempotent_replay": False}

    def _release_order_reserve(self, order: Order) -> None:
        if order.reserved_sats > 0:
            buck = self._bucket(order.account, order.reserved_asset)
            amt = min(buck.reserved_orders, order.reserved_sats)
            buck.reserved_orders -= amt
            buck.spendable += amt
            order.reserved_sats -= amt

    def _match_order(self, book: OrderBook, incoming: Order, ts: int) -> List[dict]:
        inst = book.inst
        fills: List[dict] = []
        opp_map = book.asks if incoming.side == "BUY" else book.bids
        opp_prices = book.ask_prices if incoming.side == "BUY" else book.bid_prices

        while incoming.leaves_qty > 0 and opp_prices:
            best_p = opp_prices[0] if incoming.side == "BUY" else opp_prices[-1]
            if (incoming.side == "BUY" and best_p > incoming.price_sats) or (incoming.side == "SELL" and best_p < incoming.price_sats):
                break
            lvl = opp_map[best_p]
            while incoming.leaves_qty > 0 and lvl:
                resting = lvl[0]
                # Self-Trade Prevention
                if resting.account == incoming.account and incoming.stp != "NONE":
                    if incoming.stp == "CANCEL_NEWEST":
                        incoming.status = "CANCELED"
                        incoming.cancel_reason = "STP_CANCEL_NEWEST"
                        incoming.leaves_qty = 0
                        self._release_order_reserve(incoming)
                        self._emit("ORDER_CANCEL", {"order_id": incoming.order_id, "client_order_id": incoming.client_order_id, "reason": "STP_CANCEL_NEWEST"}, symbol=inst.symbol, account=incoming.account, ts=ts)
                        return fills
                    if incoming.stp == "CANCEL_OLDEST":
                        book.remove_resting(resting)
                        resting.status = "CANCELED"
                        resting.cancel_reason = "STP_CANCEL_OLDEST"
                        resting.leaves_qty = 0
                        self._release_order_reserve(resting)
                        self._emit("ORDER_CANCEL", {"order_id": resting.order_id, "client_order_id": resting.client_order_id, "reason": "STP_CANCEL_OLDEST"}, symbol=inst.symbol, account=resting.account, ts=ts)
                        continue
                    if incoming.stp == "CANCEL_BOTH":
                        book.remove_resting(resting)
                        resting.status = "CANCELED"
                        resting.cancel_reason = "STP_CANCEL_BOTH"
                        resting.leaves_qty = 0
                        self._release_order_reserve(resting)
                        self._emit("ORDER_CANCEL", {"order_id": resting.order_id, "client_order_id": resting.client_order_id, "reason": "STP_CANCEL_BOTH"}, symbol=inst.symbol, account=resting.account, ts=ts)
                        incoming.status = "CANCELED"
                        incoming.cancel_reason = "STP_CANCEL_BOTH"
                        incoming.leaves_qty = 0
                        self._release_order_reserve(incoming)
                        self._emit("ORDER_CANCEL", {"order_id": incoming.order_id, "client_order_id": incoming.client_order_id, "reason": "STP_CANCEL_BOTH"}, symbol=inst.symbol, account=incoming.account, ts=ts)
                        return fills

                # Execute fill at RESTING price
                exec_price = resting.price_sats
                fill_qty = min(incoming.leaves_qty, resting.leaves_qty)
                notional = (
                    calc_collateral_notional_sats(inst, fill_qty, exec_price, 0)
                    if inst.kind == "SPOT"
                    else calc_collateral_notional_sats(inst, fill_qty, exec_price, self._fx_e4(inst))
                )
                maker_fee = calc_fee_sats(notional, inst.maker_fee_bps)
                taker_fee = calc_fee_sats(notional, inst.taker_fee_bps)

                self.trade_counter += 1
                tid = f"T{self.trade_counter:010d}"
                incoming.filled_qty += fill_qty
                incoming.leaves_qty -= fill_qty
                incoming.updated_ts = ts
                resting.filled_qty += fill_qty
                resting.leaves_qty -= fill_qty
                resting.updated_ts = ts

                if resting.leaves_qty == 0:
                    book.remove_resting(resting)
                    resting.status = "FILLED"
                else:
                    resting.status = "PARTIALLY_FILLED"

                settlement_id = ""
                if inst.kind == "SPOT":
                    settlement_id = self._apply_spot_fill(inst, incoming, resting, fill_qty, exec_price, notional, maker_fee, taker_fee, tid, ts)
                else:
                    self._apply_perp_fill(inst, incoming, resting, fill_qty, exec_price, notional, maker_fee, taker_fee, tid, ts)

                # Release any leftover reservation on filled resting order
                if resting.leaves_qty == 0:
                    self._release_order_reserve(resting)

                self.indices[inst.symbol].last_trade_price = exec_price
                trade_rec = {
                    "trade_id": tid, "symbol": inst.symbol, "book_seq": book.seq,
                    "price_sats": exec_price, "qty_sats": fill_qty, "notional_sats": notional,
                    "taker_side": incoming.side,
                    "maker": resting.account, "maker_order_id": resting.order_id, "maker_leaves_qty": resting.leaves_qty, "maker_fee_sats": maker_fee,
                    "taker": incoming.account, "taker_order_id": incoming.order_id, "taker_leaves_qty": incoming.leaves_qty, "taker_fee_sats": taker_fee,
                    "settlement_id": settlement_id, "settlement_state": "MATCHED" if settlement_id else "SETTLED",
                    "ts": ts,
                }
                self.trades[inst.symbol].appendleft(trade_rec)
                fills.append(trade_rec)
                self._emit("TRADE", trade_rec, symbol=inst.symbol, ts=ts)
            if not opp_map.get(best_p):
                continue
        return fills

    def _apply_spot_fill(
        self, inst: Instrument, incoming: Order, resting: Order,
        fill_qty: int, exec_price: int, notional: int, maker_fee: int, taker_fee: int, trade_id: str, ts: int,
    ) -> str:
        buyer_ord = incoming if incoming.side == "BUY" else resting
        seller_ord = resting if incoming.side == "BUY" else incoming
        buyer_fee = taker_fee if incoming.side == "BUY" else maker_fee
        seller_fee = maker_fee if incoming.side == "BUY" else taker_fee

        # Consume proportional reservation from buyer (quote) & seller (base)
        b_buck = self._bucket(buyer_ord.account, inst.quote_asset)
        s_buck = self._bucket(seller_ord.account, inst.base_asset)

        # Buyer's proportional quote reserve for this fill slice
        buyer_needed = notional + max(0, buyer_fee)
        _orig_not = calc_collateral_notional_sats(inst, fill_qty, buyer_ord.price_sats, 0)
        orig_slice = _orig_not + max(0, calc_fee_sats(_orig_not, inst.taker_fee_bps))
        slice_take = min(buyer_ord.reserved_sats, max(buyer_needed, orig_slice))
        # Ensure we pull exact buyer_needed from reserved_orders (and refund price-improvement surplus to spendable!)
        b_buck.reserved_orders -= slice_take
        buyer_ord.reserved_sats -= slice_take
        surplus = slice_take - buyer_needed
        if surplus > 0:
            b_buck.spendable += surplus
        elif surplus < 0:
            # Rounding edge case: pull tiny diff from spendable
            extra = -surplus
            b_buck.spendable -= extra
        b_buck.pending_settlement += buyer_needed

        # Seller's base locked into pending_settlement
        s_buck.reserved_orders -= fill_qty
        seller_ord.reserved_sats -= fill_qty
        s_buck.pending_settlement += fill_qty

        # Create explicit SpotSettlement record (outside matching latency path!)
        self.settlement_counter += 1
        sid = f"S{self.settlement_counter:010d}"
        stl = SpotSettlement(
            settlement_id=sid, trade_id=trade_id, symbol=inst.symbol,
            buyer=buyer_ord.account, seller=seller_ord.account,
            base_asset=inst.base_asset, quote_asset=inst.quote_asset,
            base_qty_sats=fill_qty, quote_notional_sats=notional,
            buyer_fee_sats=buyer_fee, seller_fee_sats=seller_fee,
            buyer_locked_quote=buyer_needed, state="MATCHED",
            created_ts=ts, updated_ts=ts,
            audit_log=[{"state": "MATCHED", "ts": ts, "note": f"matched trade {trade_id}"}],
        )
        self.settlements[sid] = stl
        self._emit("SETTLEMENT_STATE", stl.to_dict(), symbol=inst.symbol, ts=ts)
        return sid

    def _apply_perp_fill(
        self, inst: Instrument, incoming: Order, resting: Order,
        fill_qty: int, exec_price: int, notional: int, maker_fee: int, taker_fee: int, trade_id: str, ts: int,
    ) -> None:
        # Release proportional order reservations first, then settle perp position & fees atomically
        for ord_obj, is_taker in ((resting, False), (incoming, True)):
            fee = taker_fee if is_taker else maker_fee
            signed_delta = fill_qty if ord_obj.side == "BUY" else -fill_qty
            # Release proportional order reservation for this fill slice back to spendable before adjusting margin
            if ord_obj.reserved_sats > 0:
                rem_total = ord_obj.leaves_qty + fill_qty
                rel = ord_obj.reserved_sats if ord_obj.leaves_qty == 0 else (ord_obj.reserved_sats * fill_qty) // rem_total
                buck = self._bucket(ord_obj.account, inst.collateral_asset)
                buck.reserved_orders -= rel
                buck.spendable += rel
                ord_obj.reserved_sats -= rel
            self._update_perp_position(inst, ord_obj.account, signed_delta, exec_price, fee, ts)

    def _update_perp_position(self, inst: Instrument, account: str, signed_delta: int, exec_price: int, fee_sats: int, ts: int) -> None:
        key = (account, inst.symbol)
        pos = self.positions.get(key)
        if pos is None:
            pos = Position(account=account, symbol=inst.symbol, collateral_asset=inst.collateral_asset, updated_ts=ts)
            self.positions[key] = pos
        buck = self._bucket(account, inst.collateral_asset)
        fee_buck = self._bucket(FEE_POOL_ACCOUNT, inst.collateral_asset)

        # 1. Fee settlement (exact conservation with FEE_POOL_ACCOUNT)
        if fee_sats > 0:
            from_sp = min(buck.spendable, fee_sats)
            buck.spendable -= from_sp
            rem_f = fee_sats - from_sp
            from_m = 0
            if rem_f > 0:
                from_m = min(pos.margin_sats, rem_f)
                pos.margin_sats -= from_m
                buck.reserved_margin -= from_m
            # rules 2: the fee pool gets what was taken (rules 1 credited the whole fee even when it was not there)
            fee_buck.spendable += (from_sp + from_m) if int(self.rules.get("version", 1)) >= 2 else fee_sats
        elif fee_sats < 0:
            rebate = -fee_sats
            # Maker rebate funded from fee_pool (since taker_fee > abs(maker_fee), fee_pool stays >= 0!)
            buck.spendable += rebate
            fee_buck.spendable -= rebate

        # 2. Long/Short Netting & Realized P&L (in exact collateral_asset satoshis)
        fx_e4 = self._fx_e4(inst)
        old_sz = pos.size_sats
        if old_sz == 0 or (old_sz > 0 and signed_delta > 0) or (old_sz < 0 and signed_delta < 0):
            # Adding to or opening position
            add_qty = abs(signed_delta)
            new_abs = abs(old_sz) + add_qty
            # Weighted average entry price (exact integer)
            pos.entry_price_sats = (abs(old_sz) * pos.entry_price_sats + add_qty * exec_price) // new_abs
            pos.size_sats = old_sz + signed_delta
            req_im = calc_margin_sats(calc_collateral_notional_sats(inst, add_qty, exec_price, fx_e4), inst.im_bps)
            take_m = min(buck.spendable, req_im)
            buck.spendable -= take_m
            buck.reserved_margin += take_m
            pos.margin_sats += take_m
        else:
            # Reducing, closing, or flipping position
            close_qty = min(abs(old_sz), abs(signed_delta))
            # Release proportional margin
            rel_m = pos.margin_sats if close_qty == abs(old_sz) else (pos.margin_sats * close_qty) // abs(old_sz)
            pos.margin_sats -= rel_m
            buck.reserved_margin -= rel_m
            buck.spendable += rel_m
            # Exact realized P&L in collateral_asset satoshis
            signed_close = close_qty if old_sz > 0 else -close_qty
            rpnl = calc_collateral_pnl_sats(inst, signed_close, exec_price - pos.entry_price_sats, fx_e4)
            pos.realized_pnl_sats += rpnl
            clr = self._bucket(PERP_CLEARING_ACCOUNT, inst.collateral_asset)
            if rpnl >= 0:
                buck.spendable += rpnl
                clr.spendable -= rpnl
            else:
                loss = -rpnl
                take_sp = min(buck.spendable, loss)
                buck.spendable -= take_sp
                rem_l = loss - take_sp
                paid_l = take_sp
                if rem_l > 0 and pos.margin_sats > 0:
                    take_m = min(pos.margin_sats, rem_l)
                    pos.margin_sats -= take_m
                    buck.reserved_margin -= take_m
                    paid_l += take_m
                clr.spendable += paid_l
            rem_delta = signed_delta + (close_qty if old_sz < 0 else -close_qty)
            pos.size_sats = old_sz + signed_delta
            if pos.size_sats == 0:
                pos.entry_price_sats = 0
            elif rem_delta != 0:
                # Flipped to opposite side at exec_price
                pos.entry_price_sats = exec_price
                flip_im = calc_margin_sats(calc_collateral_notional_sats(inst, abs(rem_delta), exec_price, fx_e4), inst.im_bps)
                take_fm = min(buck.spendable, flip_im)
                buck.spendable -= take_fm
                buck.reserved_margin += take_fm
                pos.margin_sats += take_fm

        pos.updated_ts = ts
        self._emit("POSITION_UPDATE", pos.to_dict(self.indices[inst.symbol].mark_price, inst.contract_multiplier, inst=inst, quote_fx_e4=fx_e4), symbol=inst.symbol, account=account, ts=ts)

    def amend_order(
        self,
        *,
        account: str,
        order_id: str,
        new_price_sats: Optional[int] = None,
        new_qty_sats: Optional[int] = None,
        ts: Optional[int] = None,
    ) -> dict:
        """BitMEX amend semantics:
        - Decreasing qty at the SAME price PRESERVES queue priority (in-place update).
        - Increasing qty OR changing price LOSES queue priority (cancel-replace to back of queue).
        """
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            order = self.orders_all.get(order_id)
            if not order or order.account != account:
                raise ExchangeError(ERR_ORDER_NOT_FOUND, f"order {order_id} not found", 404)
            book = self.books[order.symbol]
            if order_id not in book.orders:
                raise ExchangeError(ERR_ORDER_NOT_OPEN, f"order {order_id} is not open", 409)
            inst = book.inst
            if inst.state == "HALTED":
                raise ExchangeError(ERR_INSTRUMENT_HALTED, f"instrument {inst.symbol} is HALTED", 409)
            if int(self.rules.get("version", 1)) >= 2:
                if inst.state == "EXPIRED" or (inst.kind == "FUTURE" and ts >= inst.expiry_ts):
                    raise ExchangeError(ERR_INSTRUMENT_SETTLE_ONLY, f"{inst.symbol} expired: orders can only be cancelled", 409)
                if inst.state == "SETTLE_ONLY" and not order.reduce_only and (
                        (new_price_sats is not None and int(new_price_sats) != order.price_sats)
                        or (new_qty_sats is not None and int(new_qty_sats) > order.qty_sats)):
                    # a re-priced or larger order can match: on a settle-only market that is new risk
                    raise ExchangeError(ERR_INSTRUMENT_SETTLE_ONLY, f"{inst.symbol} is SETTLE_ONLY: only reduce_only orders re-price", 409)

            target_price = order.price_sats if new_price_sats is None else int(new_price_sats)
            target_qty = order.qty_sats if new_qty_sats is None else int(new_qty_sats)
            if target_price <= 0 or target_price % inst.tick_size != 0:
                raise ExchangeError(ERR_INVALID_PRICE, "invalid new_price_sats")
            if target_qty <= order.filled_qty or target_qty % inst.lot_size != 0:
                raise ExchangeError(ERR_INVALID_AMEND, "new_qty_sats must be > filled_qty and multiple of lot_size")
            new_leaves = target_qty - order.filled_qty
            if calc_notional_sats(new_leaves, target_price, inst.contract_multiplier) < inst.min_notional:
                raise ExchangeError(ERR_MIN_NOTIONAL, "amended notional below min_notional")

            # Post-only check if price moved
            price_changed = target_price != order.price_sats
            qty_increased = target_qty > order.qty_sats
            if price_changed and (order.post_only or inst.state == "POST_ONLY"):
                would_cross = (
                    (order.side == "BUY" and book.best_ask() is not None and target_price >= book.best_ask())
                    or (order.side == "SELL" and book.best_bid() is not None and target_price <= book.best_bid())
                )
                if would_cross:
                    raise ExchangeError(ERR_POST_ONLY_WOULD_CROSS, "amended price would cross under post_only")

            # Adjust collateral reservation atomically
            _, new_res = self._calc_order_reserve(inst, account, order.side, target_price, new_leaves, order.reduce_only)
            delta_res = new_res - order.reserved_sats
            buck = self._bucket(account, order.reserved_asset)
            if delta_res > 0:
                if buck.spendable < delta_res:
                    raise ExchangeError(ERR_INSUFFICIENT_BALANCE, f"need {delta_res} extra {order.reserved_asset}")
                buck.spendable -= delta_res
                buck.reserved_orders += delta_res
                order.reserved_sats += delta_res
            elif delta_res < 0:
                rel = -delta_res
                buck.reserved_orders -= rel
                buck.spendable += rel
                order.reserved_sats -= rel

            self._wal_append("amend_order", {
                "account": account, "order_id": order_id,
                "new_price_sats": new_price_sats, "new_qty_sats": new_qty_sats, "ts": ts,
            })

            priority_preserved = (not price_changed) and (not qty_increased)
            fills: List[dict] = []
            if priority_preserved:
                order.qty_sats = target_qty
                order.leaves_qty = new_leaves
                order.updated_ts = ts
            else:
                book.remove_resting(order)
                book.seq += 1
                order.price_sats = target_price
                order.qty_sats = target_qty
                order.leaves_qty = new_leaves
                order.seq = book.seq
                order.updated_ts = ts
                fills = self._match_order(book, order, ts)
                if order.leaves_qty == 0:
                    order.status = "FILLED"
                    self._release_order_reserve(order)
                else:
                    if order.filled_qty > 0:
                        order.status = "PARTIALLY_FILLED"
                    book.add_resting(order)

            self._emit("ORDER_AMEND", {**order.to_dict(), "priority_preserved": priority_preserved}, symbol=order.symbol, account=account, ts=ts)
            return {"order": order.to_dict(), "priority_preserved": priority_preserved, "fills": fills}

    def cancel_order(self, *, account: str, order_id: str = "", client_order_id: str = "", reason: str = "USER_CANCEL", ts: Optional[int] = None) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            if not order_id and client_order_id:
                hit = self.clord_index.get((account, client_order_id))
                if hit:
                    order_id = hit[1]
            order = self.orders_all.get(order_id)
            if not order or order.account != account:
                raise ExchangeError(ERR_ORDER_NOT_FOUND, "order not found", 404)
            book = self.books[order.symbol]
            if order.order_id not in book.orders:
                # Cancel-vs-fill race: already filled or canceled -> explicit clean status!
                raise ExchangeError(ERR_ORDER_NOT_OPEN, f"order {order.order_id} already {order.status}", 409)
            self._wal_append("cancel_order", {"account": account, "order_id": order.order_id, "reason": reason, "ts": ts})
            book.remove_resting(order)
            book.seq += 1
            order.status = "CANCELED"
            order.cancel_reason = reason
            order.leaves_qty = 0
            order.updated_ts = ts
            self._release_order_reserve(order)
            self._emit("ORDER_CANCEL", {"order_id": order.order_id, "client_order_id": order.client_order_id, "reason": reason, "filled_qty": order.filled_qty}, symbol=order.symbol, account=account, ts=ts)
            return order.to_dict()

    def batch_cancel(self, account: str, order_ids: List[str], *, reason: str = "BATCH_CANCEL", ts: Optional[int] = None) -> dict:
        canceled, errors = [], []
        for oid in order_ids:
            try:
                canceled.append(self.cancel_order(account=account, order_id=oid, reason=reason, ts=ts))
            except ExchangeError as ex:
                errors.append({"order_id": oid, "code": ex.code, "error": ex.message})
        return {"canceled": canceled, "errors": errors}

    def cancel_all(self, *, account: str, symbol: str = "", reason: str = "CANCEL_ALL", ts: Optional[int] = None) -> dict:
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            books = [self.books[symbol]] if symbol else list(self.books.values())
            targets = [o for b in books for o in list(b.orders.values()) if o.account == account]
            if not targets:
                return {"canceled": [], "count": 0}
            self._wal_append("cancel_all", {"account": account, "symbol": symbol, "reason": reason, "ts": ts})
            out = []
            for o in targets:
                b = self.books[o.symbol]
                b.remove_resting(o)
                b.seq += 1
                o.status = "CANCELED"
                o.cancel_reason = reason
                o.leaves_qty = 0
                o.updated_ts = ts
                self._release_order_reserve(o)
                self._emit("ORDER_CANCEL", {"order_id": o.order_id, "client_order_id": o.client_order_id, "reason": reason, "filled_qty": o.filled_qty}, symbol=o.symbol, account=account, ts=ts)
                out.append(o.to_dict())
            return {"canceled": out, "count": len(out)}

    # ------------------------------------------------------------------ Dead-Man's Switch
    def cancel_all_after(self, account: str, timeout_ms: int) -> dict:
        """Renewable server-side dead-man's switch (BitMEX /order/cancelAllAfter). timeout_ms=0 disarms."""
        with self._lock:
            now_ms = int(time.time() * 1000)
            if timeout_ms <= 0:
                self.deadman_deadlines.pop(account, None)
                return {"account": account, "armed": False, "expires_ms": 0}
            exp = now_ms + int(timeout_ms)
            self.deadman_deadlines[account] = exp
            return {"account": account, "armed": True, "expires_ms": exp, "timeout_ms": int(timeout_ms)}

    def sweep_deadman(self, now_ms: Optional[int] = None) -> List[dict]:
        now_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        pulled = []
        with self._lock:
            expired = [a for a, exp in self.deadman_deadlines.items() if exp <= now_ms]
            for acct in expired:
                self.deadman_deadlines.pop(acct, None)
                res = self.cancel_all(account=acct, reason="DEAD_MAN_SWITCH")
                if res["count"] > 0:
                    pulled.append({"account": acct, "canceled_count": res["count"]})
        return pulled

    def _deadman_loop(self) -> None:
        while not self._stop_ev.wait(0.1):
            try:
                self.sweep_deadman()
            except Exception:
                pass

    # ------------------------------------------------------------------ Perp Liquidation & ADL Shortfall Policy
    def check_liquidations(self, symbol: str, *, now_ts: Optional[int] = None) -> List[dict]:
        """Enforce maintenance margin at liquidation mark -> CLOB close -> Insurance Fund -> ADL."""
        with self._lock:
            now_ts = int(now_ts if now_ts is not None else time.time())
            inst = self.instruments.get(symbol)
            if not inst or not is_margined(inst) or inst.state == "EXPIRED":
                return []
            if inst.kind == "FUTURE" and now_ts >= inst.expiry_ts:
                return []  # past expiry every position closes at the fixing (settle_future), not at a mark
            idx = self.indices[symbol]
            if idx.outage or idx.mark_price <= 0:
                return []
            mark = idx.mark_price
            fx_e4 = self._fx_e4(inst)
            liqs = []
            for (acct, sym), pos in list(self.positions.items()):
                if sym != symbol or pos.size_sats == 0:
                    continue
                notional = calc_collateral_notional_sats(inst, abs(pos.size_sats), mark, fx_e4)
                mm = calc_margin_sats(notional, inst.mm_bps)
                upnl = pos.unrealized_pnl_sats(mark, inst.contract_multiplier, inst=inst, quote_fx_e4=fx_e4)
                equity = pos.margin_sats + upnl
                if equity >= mm:
                    continue
                # Margin breach -> liquidate!
                self.cancel_all(account=acct, symbol=symbol, reason="LIQUIDATION_PRE_CANCEL", ts=now_ts)
                close_side = "SELL" if pos.size_sats > 0 else "BUY"
                close_qty = abs(pos.size_sats)
                # Try closing against CLOB book first
                book = self.books[symbol]
                filled_qty = 0
                close_notional = 0
                opp_map = book.bids if close_side == "SELL" else book.asks
                opp_prices = book.bid_prices if close_side == "SELL" else book.ask_prices
                while close_qty > filled_qty and opp_prices:
                    p = opp_prices[-1] if close_side == "SELL" else opp_prices[0]
                    lvl = opp_map[p]
                    while close_qty > filled_qty and lvl:
                        rest = lvl[0]
                        if rest.account == acct:
                            break
                        fq = min(close_qty - filled_qty, rest.leaves_qty)
                        fn = calc_notional_sats(fq, p, inst.contract_multiplier)
                        rest.filled_qty += fq
                        rest.leaves_qty -= fq
                        if rest.leaves_qty == 0:
                            book.remove_resting(rest)
                            rest.status = "FILLED"
                            self._release_order_reserve(rest)
                        else:
                            rest.status = "PARTIALLY_FILLED"
                            if int(self.rules.get("version", 1)) >= 2 and rest.reserved_sats > 0:
                                # the filled part's reservation, as _apply_perp_fill releases it
                                rel = (rest.reserved_sats * fq) // (rest.leaves_qty + fq)
                                rb = self._bucket(rest.account, rest.reserved_asset)
                                rb.reserved_orders -= rel
                                rb.spendable += rel
                                rest.reserved_sats -= rel
                        # Update counterparty position (0 fee on liquidation take)
                        c_delta = fq if rest.side == "BUY" else -fq
                        self._update_perp_position(inst, rest.account, c_delta, p, 0, now_ts)
                        filled_qty += fq
                        close_notional += fn
                    break
                # Compute remaining unclosed qty -> ADL against highest-profit opposing position
                adl_qty = close_qty - filled_qty
                adl_events = []
                if adl_qty > 0:
                    opposing = [
                        p2 for (a2, s2), p2 in self.positions.items()
                        if s2 == symbol and a2 != acct and p2.size_sats != 0 and (p2.size_sats * pos.size_sats < 0)
                    ]
                    opposing.sort(key=lambda p2: p2.unrealized_pnl_sats(mark, inst.contract_multiplier), reverse=True)
                    for opp in opposing:
                        if adl_qty <= 0:
                            break
                        aq = min(adl_qty, abs(opp.size_sats))
                        c_delta = aq if opp.size_sats < 0 else -aq
                        self._update_perp_position(inst, opp.account, c_delta, mark, 0, now_ts)
                        adl_qty -= aq
                        close_notional += calc_notional_sats(aq, mark, inst.contract_multiplier)
                        adl_events.append({"counterparty": opp.account, "qty_sats": aq, "price_sats": mark})

                # Settle liquidated account's remaining margin vs loss through Insurance Fund
                avg_close = (close_notional * SCALE) // (close_qty * inst.contract_multiplier) if close_qty > 0 and close_notional > 0 else mark
                rpnl = calc_collateral_pnl_sats(inst, pos.size_sats, avg_close - pos.entry_price_sats, fx_e4)
                buck = self._bucket(acct, inst.collateral_asset)
                ins = self._bucket(INSURANCE_ACCOUNT, inst.collateral_asset)
                clr = self._bucket(PERP_CLEARING_ACCOUNT, inst.collateral_asset)
                # Zero out position margin cleanly & route exact realized P&L through clearinghouse + insurance fund
                locked_m = pos.margin_sats
                pos.margin_sats = 0
                buck.reserved_margin -= locked_m
                rem_after_loss = locked_m + rpnl
                shortfall = 0
                # Exact conservation: locked_m (released) = (-rpnl routed to clearinghouse) + residual (to/from insurance fund)
                clr.spendable -= rpnl
                if rem_after_loss >= 0:
                    # Remaining liquidation residual goes to Insurance Fund (BitMEX classic rule)
                    ins.spendable += rem_after_loss
                else:
                    shortfall = -rem_after_loss
                    # Insurance fund absorbs bankruptcy shortfall
                    ins_cov = min(ins.spendable, shortfall)
                    ins.spendable -= ins_cov
                    if shortfall > ins_cov:
                        # Uncovered bankruptcy residual absorbed by clearinghouse / ADL haircut
                        clr.spendable -= (shortfall - ins_cov)
                pos.realized_pnl_sats += rpnl
                pos.size_sats = 0
                pos.entry_price_sats = 0
                pos.updated_ts = now_ts
                rec = {
                    "account": acct, "symbol": symbol, "mark_price": mark, "avg_close_price": avg_close,
                    "closed_qty_sats": close_qty, "clob_filled_sats": filled_qty, "adl": adl_events,
                    "realized_pnl_sats": rpnl, "shortfall_sats": shortfall, "ts": now_ts,
                }
                liqs.append(rec)
                self._emit("LIQUIDATION", rec, symbol=symbol, account=acct, ts=now_ts)
            if liqs:
                self._wal_append("check_liquidations", {"symbol": symbol, "now_ts": now_ts})
            return liqs

    # ------------------------------------------------------------------ Dated futures
    def list_future(self, base: str, expiry_ts: int, *, ts: Optional[int] = None) -> dict:
        """List a dated future on base/USD (exchange_spec.future_instrument). Idempotent; WAL-logged."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            if int(self.rules.get("version", 1)) < 2:
                raise ExchangeError(ERR_INVALID_FLAGS, "dated futures need rules 2 (ensure_rules)")
            try:
                inst = future_instrument(base, int(expiry_ts))
            except ValueError as ex:
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, str(ex), 404) from ex
            if inst.symbol in self.instruments:
                return self.instruments[inst.symbol].to_dict()
            if int(expiry_ts) <= ts:
                raise ExchangeError(ERR_INVALID_FLAGS, "expiry must be in the future")
            self.instruments[inst.symbol] = inst
            self.books[inst.symbol] = OrderBook(inst)
            self.indices[inst.symbol] = IndexState(symbol=inst.symbol, next_funding_ts=0)
            self.trades[inst.symbol] = deque(maxlen=500)
            self._recompute_index_mark(inst.symbol, ts)  # no price yet: settle-only until its first mark
            self._wal_append("list_future", {"base": inst.base_asset, "expiry_ts": int(expiry_ts), "ts": ts})
            self._emit("INSTRUMENT_LISTED", inst.to_dict(), symbol=inst.symbol, ts=ts)
            return inst.to_dict()

    def settle_future(self, symbol: str, price_sats: int, *, publish_time: int, proof: Optional[dict] = None,
                      ts: Optional[int] = None) -> dict:
        """Expiry: the fixing is the first print published at or after expiry_ts (verified, for a Pyth-pegged
        underlying). Resting orders are cancelled and every position closes at the fixing, through the clearing
        account like any close; a loss larger than what the account holds is covered by the insurance fund as far
        as it goes. Each account gets a FUTURE_SETTLEMENT event with the fixing and its proof."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            inst = self.instruments.get(symbol)
            if not inst or inst.kind != "FUTURE":
                raise ExchangeError(ERR_UNKNOWN_INSTRUMENT, f"not a dated future: {symbol}", 404)
            if inst.state == "EXPIRED":
                return dict(self.futures_settled.get(symbol) or {})
            if ts < inst.expiry_ts:
                raise ExchangeError(ERR_INVALID_FLAGS, f"{symbol} expires at {inst.expiry_ts}")
            if int(publish_time) < inst.expiry_ts:
                raise ExchangeError(ERR_INVALID_PRICE, "the fixing is a print published at or after expiry")
            if self._verified_only(inst) and not proof:
                raise ExchangeError(ERR_INVALID_PRICE, "the fixing of a Pyth-pegged future is a verified print")
            price = int(price_sats)
            if price <= 0:
                raise ExchangeError(ERR_INVALID_PRICE, "fixing must be positive")
            book = self.books[symbol]
            for acct in sorted({o.account for o in book.orders.values()}):
                self.cancel_all(account=acct, symbol=symbol, reason="EXPIRY", ts=ts)
            fx = self._fx_e4(inst)
            ins = self._bucket(INSURANCE_ACCOUNT, inst.collateral_asset)
            clr = self._bucket(PERP_CLEARING_ACCOUNT, inst.collateral_asset)
            digest = proof_digest(proof)
            lines = []
            for (acct, sym), pos in sorted(self.positions.items()):
                if sym != symbol or pos.size_sats == 0:
                    continue
                size, entry = pos.size_sats, pos.entry_price_sats
                rpnl = calc_collateral_pnl_sats(inst, size, price - entry, fx)
                buck = self._bucket(acct, inst.collateral_asset)
                short = max(0, -rpnl - (buck.spendable + pos.margin_sats))
                self._update_perp_position(inst, acct, -size, price, 0, ts)
                cover = min(ins.spendable, short)
                ins.spendable -= cover
                clr.spendable += cover
                ln = {"account": acct, "size_sats": size, "entry_price_sats": entry, "fixing_price_sats": price,
                      "realized_pnl_sats": rpnl, "unpaid_sats": short, "insurance_cover_sats": cover,
                      "collateral_fx_e4": fx, "publish_time": int(publish_time), "proof": digest}
                lines.append(ln)
                self._emit("FUTURE_SETTLEMENT", ln, symbol=symbol, account=acct, ts=ts)
            inst.state = "EXPIRED"
            self.futures_settled[symbol] = {"symbol": symbol, "price_sats": price, "publish_time": int(publish_time),
                                            "proof": digest, "ts": ts, "positions": len(lines)}
            args = {"symbol": symbol, "price_sats": price, "publish_time": int(publish_time), "ts": ts}
            if proof is not None:
                args["proof"] = proof
            self._wal_append("settle_future", args)
            self._emit("INSTRUMENT_STATE", {"state": "EXPIRED", "reason": "FIXING", **self.futures_settled[symbol]}, symbol=symbol, ts=ts)
            return dict(self.futures_settled[symbol])

    # ------------------------------------------------------------------ Explain: every charge, from the WAL alone
    CHARGE_KINDS = ("TRADE", "POSITION_UPDATE", "FUNDING", "LIQUIDATION", "FUTURE_SETTLEMENT", "BALANCE_UPDATE")

    def explain(self, account: str, symbol: str = "", *, limit: int = 2000) -> dict:
        """Why an account was charged what it was: the WAL is replayed into a scratch engine, which keeps every event,
        and the account's fills (with their fees), position updates, funding charges (with the mark, rate, sources
        and proofs behind them), liquidations, futures settlements, deposits and withdrawals are returned. The
        replay's state hash must equal the live one: if it does not, the log does not explain the state."""
        import tempfile
        with self._lock:
            self._wal_fp.flush()
            live_hash = self.state_hash()
            wal = self.wal_path.read_bytes() if self.wal_path.is_file() else b""
            initial = copy.deepcopy(self._initial_instruments)
        with tempfile.TemporaryDirectory(prefix="qwg-explain-") as d:
            (Path(d) / "wal.jsonl").write_bytes(wal)
            twin = ExchangeEngine(d, initial, enable_deadman_thread=False, keep_all_events=True)
            try:
                replayed_hash = twin.state_hash()
                out = []
                for ev in twin.events:
                    if ev["kind"] not in self.CHARGE_KINDS or (symbol and ev["symbol"] != symbol):
                        continue
                    data = ev["data"]
                    if ev["account"] != account and data.get("maker") != account and data.get("taker") != account:
                        continue
                    if ev["kind"] == "TRADE":
                        data = {**data, "fee_sats": data["maker_fee_sats"] if data.get("maker") == account else data["taker_fee_sats"],
                                "role": "maker" if data.get("maker") == account else "taker"}
                    out.append({"event_seq": ev["event_seq"], "kind": ev["kind"], "symbol": ev["symbol"], "ts": ev["ts"], "data": data})
                totals = {
                    "fees_sats": sum(e["data"]["fee_sats"] for e in out if e["kind"] == "TRADE"),
                    "funding_sats": sum(e["data"]["delta_sats"] for e in out if e["kind"] == "FUNDING"),
                    "liquidations": sum(1 for e in out if e["kind"] == "LIQUIDATION"),
                    "futures_settled": sum(1 for e in out if e["kind"] == "FUTURE_SETTLEMENT"),
                }
                positions = {
                    sym: pos.to_dict(twin.indices[sym].mark_price, twin.instruments[sym].contract_multiplier,
                                     inst=twin.instruments[sym], quote_fx_e4=twin._fx_e4(twin.instruments[sym]))
                    for (acct, sym), pos in sorted(twin.positions.items())
                    if acct == account and (not symbol or sym == symbol)
                }
                wal_lines = wal.count(b"\n")
            finally:
                twin.close()
        return {
            "account": account, "symbol": symbol or None, "wal_lines": wal_lines,
            "wal_sha256": hashlib.sha256(wal).hexdigest(),
            "replayed_state_hash": replayed_hash, "live_state_hash": live_hash, "replay_matches": replayed_hash == live_hash,
            "positions": positions, "totals": totals, "events": out[-int(limit):], "events_total": len(out),
            "how": "the WAL (GET /api/v1/exchange/wal) replayed from empty under its own rules lines; "
                   "check: python3 tools/exchange_audit.py wal.jsonl --account " + account,
        }

    def commitment(self) -> dict:
        """What a chain anchor commits to: after the WAL's first `wal_lines` lines (whose bytes hash to wal_sha256),
        a replay from empty is in the state with this state_hash. Anyone holding the WAL can check it."""
        with self._lock:
            self._wal_fp.flush()
            raw = self.wal_path.read_bytes() if self.wal_path.is_file() else b""
            cut = raw.rfind(b"\n") + 1  # whole lines only
            return {"wal_lines": raw[:cut].count(b"\n"), "wal_sha256": hashlib.sha256(raw[:cut]).hexdigest(),
                    "state_hash": self.state_hash(), "rules": dict(self.rules), "ts": int(time.time())}

    def solvency(self) -> dict:
        """Per collateral asset: insurance fund, fee pool, clearing account and the open positions' PnL at mark."""
        with self._lock:
            out: Dict[str, dict] = {}
            for (acct, sym), pos in self.positions.items():
                if pos.size_sats == 0:
                    continue
                inst = self.instruments[sym]
                a = out.setdefault(inst.collateral_asset, {"open_upnl_sats": 0, "open_positions": 0})
                a["open_upnl_sats"] += pos.unrealized_pnl_sats(self.indices[sym].mark_price, inst.contract_multiplier,
                                                               inst=inst, quote_fx_e4=self._fx_e4(inst))
                a["open_positions"] += 1
            for asset in set(out) | {a for acct in SYSTEM_ACCOUNTS for a in self.balances.get(acct, {})}:
                a = out.setdefault(asset, {"open_upnl_sats": 0, "open_positions": 0})
                a["insurance_sats"] = self.balances.get(INSURANCE_ACCOUNT, {}).get(asset, BalanceBucket()).spendable
                a["fee_pool_sats"] = self.balances.get(FEE_POOL_ACCOUNT, {}).get(asset, BalanceBucket()).spendable
                a["clearing_sats"] = self.balances.get(PERP_CLEARING_ACCOUNT, {}).get(asset, BalanceBucket()).spendable
                # Winners are paid from the clearing account and losers pay into it, so with every loss paid it
                # holds what open positions are owed (their PnL at mark). Less than that is unpaid loss not yet
                # covered; FX moves of BTC-margined USD contracts move it too.
                a["clearing_minus_open_upnl_sats"] = a["clearing_sats"] - a["open_upnl_sats"]
            return out

    # ------------------------------------------------------------------ Cross-Chain Spot Settlement & Batch Netting
    def settlement_update(
        self,
        *,
        settlement_id: str,
        action: str,
        actor: str = "",
        txid: str = "",
        addr: str = "",
        hashlock: str = "",
        timelock_a: int = 0,
        timelock_b: int = 0,
        secret: str = "",
        block_hash: str = "",
        confs: int = 0,
        note: str = "",
        ts: Optional[int] = None,
    ) -> dict:
        """Advance spot HTLC settlement: init_htlc -> lock_a -> lock_b -> verify -> reveal | reorg | refund | dispute | recover."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            stl = self.settlements.get(settlement_id)
            if not stl:
                raise ExchangeError(ERR_SETTLEMENT_NOT_FOUND, f"settlement {settlement_id} not found", 404)
            act = action.lower().strip()
            base_conf_req = CANONICAL_ASSETS.get(stl.base_asset, {}).get("finality_confs", 2)
            quote_conf_req = CANONICAL_ASSETS.get(stl.quote_asset, {}).get("finality_confs", 2)

            if act == "init_htlc":
                if stl.state not in ("MATCHED", "LOCK_A_PENDING"):
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, f"cannot init_htlc in state {stl.state}")
                if len(hashlock) != 64 or timelock_a <= timelock_b or timelock_b <= 0:
                    raise ExchangeError(ERR_INVALID_FLAGS, "valid 64-hex hashlock and timelock_a > timelock_b required")
                stl.hashlock = hashlock.lower()
                stl.timelock_a = int(timelock_a)
                stl.timelock_b = int(timelock_b)
                stl.state = "LOCK_A_PENDING"

            elif act == "lock_a":
                if stl.state not in ("MATCHED", "LOCK_A_PENDING", "REORG_DETECTED"):
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, f"cannot lock_a in state {stl.state}")
                stl.txid_a = txid
                stl.addr_a = addr
                stl.block_hash_a = block_hash
                stl.confs_a = int(confs)
                if self._verify_lock_fn is not None:
                    vr = self._verify_lock_fn(stl.quote_asset, txid, addr, stl.quote_notional_sats, quote_conf_req)
                    stl.verified_a = bool(vr.get("verified"))
                    stl.confs_a = int(vr.get("confs", stl.confs_a))
                    stl.block_hash_a = str(vr.get("block_hash", stl.block_hash_a))
                else:
                    stl.verified_a = bool(len(txid) == 64 and addr and stl.confs_a >= quote_conf_req)
                stl.state = "LOCK_A_CONFIRMED" if stl.verified_a else "LOCK_A_PENDING"

            elif act == "lock_b":
                if stl.state not in ("LOCK_A_CONFIRMED", "LOCK_B_CONFIRMED", "REORG_DETECTED"):
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, f"cannot lock_b in state {stl.state}")
                stl.txid_b = txid
                stl.addr_b = addr
                stl.block_hash_b = block_hash
                stl.confs_b = int(confs)
                if self._verify_lock_fn is not None:
                    vr = self._verify_lock_fn(stl.base_asset, txid, addr, stl.base_qty_sats, base_conf_req)
                    stl.verified_b = bool(vr.get("verified"))
                    stl.confs_b = int(vr.get("confs", stl.confs_b))
                    stl.block_hash_b = str(vr.get("block_hash", stl.block_hash_b))
                else:
                    stl.verified_b = bool(len(txid) == 64 and addr and stl.confs_b >= base_conf_req)
                if stl.verified_a and stl.verified_b:
                    stl.state = "LOCK_B_CONFIRMED"

            elif act == "reorg":
                if stl.released or stl.state in ("SETTLED", "REFUNDED"):
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, f"cannot mark reorg after final state {stl.state}")
                stl.verified_a = False if not note or "a" in note.lower() else stl.verified_a
                stl.verified_b = False if not note or "b" in note.lower() else stl.verified_b
                stl.confs_a = 0 if not stl.verified_a else stl.confs_a
                stl.confs_b = 0 if not stl.verified_b else stl.confs_b
                stl.retries += 1
                stl.state = "REORG_DETECTED"

            elif act == "reveal":
                if stl.released:
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, "settlement already finalized (duplicate release blocked)", 409)
                # Strict pre-reveal verification of BOTH locks!
                if not (stl.verified_a and stl.verified_b and stl.confs_a >= quote_conf_req and stl.confs_b >= base_conf_req):
                    raise ExchangeError(ERR_LOCK_VERIFY_FAILED, "both Lock A and Lock B must be confirmed & verified before preimage reveal", 409)
                if len(secret) != 64 or hashlib.sha256(bytes.fromhex(secret)).hexdigest() != stl.hashlock:
                    raise ExchangeError(ERR_LOCK_VERIFY_FAILED, "SHA256(secret) does not match settlement hashlock")
                # Atomic single-release settlement transfer (exact satoshi conservation!)
                b_q = self._bucket(stl.buyer, stl.quote_asset)
                s_q = self._bucket(stl.seller, stl.quote_asset)
                f_q = self._bucket(FEE_POOL_ACCOUNT, stl.quote_asset)
                s_b = self._bucket(stl.seller, stl.base_asset)
                b_b = self._bucket(stl.buyer, stl.base_asset)

                b_q.pending_settlement -= stl.buyer_locked_quote
                s_q.spendable += (stl.quote_notional_sats - stl.seller_fee_sats)
                if stl.buyer_fee_sats < 0:
                    b_q.spendable += (-stl.buyer_fee_sats)
                f_q.spendable += (stl.buyer_fee_sats + stl.seller_fee_sats)

                s_b.pending_settlement -= stl.base_qty_sats
                b_b.spendable += stl.base_qty_sats

                stl.secret = secret.lower()
                stl.released = True
                stl.state = "SETTLED"

            elif act == "refund":
                if stl.released:
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, "settlement already finalized (duplicate refund blocked)", 409)
                if stl.timelock_a > 0 and ts < stl.timelock_a:
                    raise ExchangeError(ERR_REFUND_LOCKED, f"CLTV refund locked until {stl.timelock_a} (now={ts})", 409)
                b_q = self._bucket(stl.buyer, stl.quote_asset)
                s_b = self._bucket(stl.seller, stl.base_asset)
                b_q.pending_settlement -= stl.buyer_locked_quote
                b_q.spendable += stl.buyer_locked_quote
                s_b.pending_settlement -= stl.base_qty_sats
                s_b.spendable += stl.base_qty_sats
                stl.released = True
                stl.state = "REFUNDED"

            elif act in ("dispute", "fail"):
                if stl.released:
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, "settlement already finalized")
                stl.state = "DISPUTED" if act == "dispute" else "FAILED"

            else:
                raise ExchangeError(ERR_INVALID_FLAGS, f"unknown settlement action {action}")

            stl.updated_ts = ts
            stl.audit_log.append({"action": act, "actor": actor, "state": stl.state, "ts": ts, "note": note})
            self._wal_append("settlement_update", {
                "settlement_id": settlement_id, "action": act, "actor": actor, "txid": txid,
                "addr": addr, "hashlock": hashlock, "timelock_a": timelock_a, "timelock_b": timelock_b,
                "secret": secret, "block_hash": block_hash, "confs": confs, "note": note, "ts": ts,
            })
            self._emit("SETTLEMENT_STATE", stl.to_dict(), symbol=stl.symbol, ts=ts)
            return stl.to_dict()

    def create_settlement_batch(self, settlement_ids: List[str], *, batch_id: str = "", ts: Optional[int] = None) -> dict:
        """Net multiple eligible cross-chain spot fills into net per-(account, asset) bilateral HTLC obligations."""
        with self._lock:
            ts = int(ts if ts is not None else time.time())
            net_flows: Dict[Tuple[str, str], int] = {}
            included = []
            for sid in settlement_ids:
                stl = self.settlements.get(sid)
                if not stl or stl.released or stl.state != "MATCHED":
                    raise ExchangeError(ERR_SETTLEMENT_INVALID_STATE, f"settlement {sid} not eligible for batching")
                inst = self.instruments[stl.symbol]
                if not inst.batch_net_eligible:
                    raise ExchangeError(ERR_INVALID_FLAGS, f"pair {stl.symbol} is not batch-netting eligible")
                net_flows[(stl.buyer, stl.base_asset)] = net_flows.get((stl.buyer, stl.base_asset), 0) + stl.base_qty_sats
                net_flows[(stl.seller, stl.base_asset)] = net_flows.get((stl.seller, stl.base_asset), 0) - stl.base_qty_sats
                net_flows[(stl.buyer, stl.quote_asset)] = net_flows.get((stl.buyer, stl.quote_asset), 0) - stl.quote_notional_sats
                net_flows[(stl.seller, stl.quote_asset)] = net_flows.get((stl.seller, stl.quote_asset), 0) + stl.quote_notional_sats
                included.append(stl)
            bid = batch_id or f"B{len(self.settlement_batches) + 1:08d}"
            for stl in included:
                stl.batch_id = bid
            obligations = [
                {"account": acct, "asset": asset, "net_sats": amt}
                for (acct, asset), amt in sorted(net_flows.items()) if amt != 0
            ]
            batch = {"batch_id": bid, "settlement_ids": list(settlement_ids), "gross_trades": len(included), "net_obligations": obligations, "ts": ts}
            self.settlement_batches[bid] = batch
            self._wal_append("create_settlement_batch", {"settlement_ids": list(settlement_ids), "batch_id": bid, "ts": ts})
            return batch
