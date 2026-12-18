#!/usr/bin/env python3
"""Autonomous Mid-Thought CLOB Orderbook & Perpetual Futures Risk Engine for `aichat.fyi`.

Pure Python standard library, 100% deterministic exact integer / satoshi / bps / ppm math
with ZERO floating-point rounding drift.

Core components:
  1. Exact Integer Arithmetic & Formatting (`SATS_PER_COIN = 10^8`, `BPS_SCALE = 10^4`,
     `PPM_SCALE = 10^6`). All prices, quantities, notionals, margins, funding rates,
     PnLs, and liquidation prices are exact arbitrary-precision integers.
  2. Orderbook Microstructure Analyzer (`OrderBookSnapshot`, `OrderBookAnalyzer`):
     - Spread in sats, bps, and ppm; crossed/locked book detection
     - Exact volume-weighted microprice and top-N quantity & notional imbalance (bps)
     - Multi-level VWAP sweep simulator for target quote notional OR target base quantity
     - Depth cliff detector (price-gap voids + sharp liquidity drop-offs + band depth)
  3. Perpetual Futures Exact Engine (`PerpInstrumentSpec`, `PerpPosition`, `PerpEngine`):
     - Mark/index basis (sats, bps, ppm) & clamped funding-rate derivation
     - Exact annualized funding rate (ppm & bps) and funding arbitrage detector
     - Exact unrealized PnL, effective leverage, margin ratio, bankruptcy price, and
       isolated & multi-position cross liquidation prices (to the exact single satoshi)
  4. Hard Pre-Trade Risk Guardrails (`RiskPolicy`, `PreTradeRiskEngine`):
     - Max leverage (policy & instrument cap), max position % of equity, minimum
       liquidation buffer, fat-finger price band, sweep slippage & critical cliff blocks
     - Strict `post_only` (maker non-crossing) & `reduce_only` (non-increasing/non-flipping)
     - Exchange solvency invariant check (`six_bucket_conservation_ok`, zero unbacked credit)
     - Default-deny Unauthorized Write Lock covering all 9 `aichat.fyi` write actions
  5. Native Mid-Thought Tool Adapter (`ClobPerpsMidThoughtAdapter`, `MockAichatExchange`):
     - Exact 38-action `aichat.fyi` `exchange_clob_perps` catalog (29 read-only + 9 write)
       plus all 4 compact template tools (`aichat_exchange_market_read`,
       `aichat_exchange_proof_read`, `aichat_exchange_account_read`, `aichat_exchange_write`)
       and 4 read-only analytical helpers (`clob_analyze_orderbook`, `perps_analyze_position`,
       `perps_detect_funding_arb`, `perps_evaluate_order_risk`)
     - Amazon Ergo inline (`<ctrl1>...<ctrl3>{"name":...}<ctrl4>` -> `<ctrl5>...<ctrl6>`)
       & native multi-turn (`CodeExecutor<ctrl0>...<ctrl100>`) runners
     - Qwen / Inkling (`<think>...<tool_call>...</tool_call>` JSON & XML ->
       `<tool_response>...</tool_response>` -> `</think>`) multi-hop runner
"""
from __future__ import annotations

import argparse
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Exact Integer Scale Constants & Safe Integer Math Helpers (ZERO floats!)
# ---------------------------------------------------------------------------

SATS_PER_COIN: int = 100_000_000  # 10^8 satoshis per coin / base unit
BPS_SCALE: int = 10_000           # 1 bps = 0.01% = 1 / 10_000; 100% = 10_000 bps
PPM_SCALE: int = 1_000_000        # 1 ppm = 0.01 bps = 0.0001%; 1 bps = 100 ppm
SECONDS_PER_YEAR: int = 365 * 86_400
DEFAULT_FUNDING_INTERVAL_SECONDS: int = 8 * 3_600  # 8h -> 1,095 periods/year
DEFAULT_SITE: str = "https://aichat.fyi"
MAX_HTTP_BYTES: int = 65_536


def require_int(value: Any, name: str) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}: {value!r}")
    return value


def require_positive_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v <= 0:
        raise ValueError(f"{name} must be > 0, got {v}")
    return v


def require_non_negative_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v < 0:
        raise ValueError(f"{name} must be >= 0, got {v}")
    return v


def div_floor(num: int, den: int) -> int:
    """Exact floor division toward -infinity."""
    require_int(num, "num")
    require_positive_int(den, "den")
    return num // den


def div_ceil(num: int, den: int) -> int:
    """Exact ceiling division toward +infinity (works for signed `num`)."""
    require_int(num, "num")
    require_positive_int(den, "den")
    return -((-num) // den)


def div_round_half_up(num: int, den: int) -> int:
    """Exact symmetric half-away-from-zero integer division."""
    require_int(num, "num")
    require_positive_int(den, "den")
    if num >= 0:
        return (2 * num + den) // (2 * den)
    return -((2 * (-num) + den) // (2 * den))


def clamp_int(val: int, lo: int, hi: int) -> int:
    require_int(val, "val")
    require_int(lo, "lo")
    require_int(hi, "hi")
    if lo > hi:
        raise ValueError(f"clamp bounds invalid: {lo} > {hi}")
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def notional_sats_floor(price_sats: int, qty_sats: int) -> int:
    """Exact floor quote notional in sats for `(price_sats, qty_sats)`."""
    return (require_non_negative_int(price_sats, "price_sats") * abs(require_int(qty_sats, "qty_sats"))) // SATS_PER_COIN


def notional_sats_ceil(price_sats: int, qty_sats: int) -> int:
    """Exact ceiling quote notional in sats for `(price_sats, qty_sats)`."""
    return div_ceil(
        require_non_negative_int(price_sats, "price_sats") * abs(require_int(qty_sats, "qty_sats")),
        SATS_PER_COIN,
    )


def parse_decimal_to_scaled_int(text: str, decimals: int) -> int:
    """Parse an ASCII base-10 decimal string into an exact scaled integer without `float`."""
    if not isinstance(text, str):
        raise TypeError(f"expected decimal string, got {type(text).__name__}")
    s = text.strip()
    if not s:
        raise ValueError("empty decimal string")
    sign = 1
    if s[0] == "-":
        sign = -1
        s = s[1:]
    elif s[0] == "+":
        s = s[1:]
    if not s or s.count(".") > 1:
        raise ValueError(f"invalid decimal string: {text!r}")
    if "." in s:
        whole_s, frac_s = s.split(".", 1)
    else:
        whole_s, frac_s = s, ""
    if (not whole_s and not frac_s) or (whole_s and not whole_s.isdigit()) or (frac_s and not frac_s.isdigit()):
        raise ValueError(f"invalid decimal string: {text!r}")
    if len(frac_s) > decimals:
        raise ValueError(f"decimal precision exceeds {decimals} places: {text!r}")
    whole = int(whole_s) if whole_s else 0
    frac = int(frac_s.ljust(decimals, "0")) if decimals > 0 else 0
    return sign * (whole * (10 ** decimals) + frac)


def format_sats(sats: int) -> str:
    """Format integer satoshis as exact 8-decimal string (no float)."""
    v = require_int(sats, "sats")
    sign = "-" if v < 0 else ""
    av = abs(v)
    return f"{sign}{av // SATS_PER_COIN}.{av % SATS_PER_COIN:08d}"


def format_bps(bps: int) -> str:
    """Format integer basis points as exact percentage string (e.g. `125` -> `'1.25%'`)."""
    v = require_int(bps, "bps")
    sign = "-" if v < 0 else ""
    av = abs(v)
    return f"{sign}{av // 100}.{av % 100:02d}%"


# ---------------------------------------------------------------------------
# 1. Orderbook Microstructure Analyzer (Exact Integer Math)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class BookLevel:
    price_sats: int
    qty_sats: int

    def __post_init__(self) -> None:
        require_positive_int(self.price_sats, "price_sats")
        require_positive_int(self.qty_sats, "qty_sats")

    @property
    def notional_num(self) -> int:
        """Exact `price_sats * qty_sats` numerator (units: quote_sats * 10^8)."""
        return self.price_sats * self.qty_sats

    @property
    def notional_sats(self) -> int:
        return self.notional_num // SATS_PER_COIN


@dataclass(frozen=True)
class OrderBookSnapshot:
    symbol: str
    bids: tuple[BookLevel, ...]
    asks: tuple[BookLevel, ...]
    seq: int = 0
    event_seq: int = 0

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "OrderBookSnapshot":
        """Build a normalized, strictly sorted L2 orderbook from an `aichat.fyi` `/api/v1/orderbook` dict."""
        symbol = str(payload.get("symbol", "")).strip()
        if not symbol:
            raise ValueError("orderbook payload missing non-empty symbol")
        seq = require_non_negative_int(payload.get("seq", 0), "seq")
        event_seq = require_non_negative_int(payload.get("event_seq", 0), "event_seq")

        def _parse_side(raw_levels: Any, descending: bool) -> tuple[BookLevel, ...]:
            if not isinstance(raw_levels, (list, tuple)):
                raise TypeError("orderbook side must be a list/tuple of levels")
            agg: dict[int, int] = {}
            for item in raw_levels:
                if isinstance(item, BookLevel):
                    p, q = item.price_sats, item.qty_sats
                elif isinstance(item, dict):
                    p = require_positive_int(item["price_sats"], "price_sats")
                    q = require_positive_int(item["qty_sats"], "qty_sats")
                elif isinstance(item, (list, tuple)) and len(item) >= 2:
                    p = require_positive_int(item[0], "price_sats")
                    q = require_positive_int(item[1], "qty_sats")
                else:
                    raise TypeError(f"unsupported book level entry: {item!r}")
                agg[p] = agg.get(p, 0) + q
            ordered = sorted(agg.items(), key=lambda kv: kv[0], reverse=descending)
            return tuple(BookLevel(price_sats=p, qty_sats=q) for p, q in ordered)

        return cls(
            symbol=symbol,
            bids=_parse_side(payload.get("bids", []), descending=True),
            asks=_parse_side(payload.get("asks", []), descending=False),
            seq=seq,
            event_seq=event_seq,
        )

    @property
    def best_bid(self) -> BookLevel | None:
        return self.bids[0] if self.bids else None

    @property
    def best_ask(self) -> BookLevel | None:
        return self.asks[0] if self.asks else None

    @property
    def is_two_sided(self) -> bool:
        return bool(self.bids and self.asks)


@dataclass(frozen=True)
class SweepFillLevel:
    price_sats: int
    qty_sats: int
    notional_sats: int


@dataclass(frozen=True)
class SweepReport:
    symbol: str
    side: str
    target_notional_sats: int | None
    target_qty_sats: int | None
    filled_qty_sats: int
    filled_notional_sats: int
    unfilled_notional_sats: int
    unfilled_qty_sats: int
    fully_filled: bool
    book_exhausted: bool
    levels_consumed: int
    top_price_sats: int
    worst_fill_price_sats: int
    vwap_price_sats: int
    mid_price_sats: int
    slippage_vs_top_bps: int
    impact_vs_mid_bps: int
    price_range_bps: int
    fills: tuple[SweepFillLevel, ...]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["fills"] = [asdict(f) for f in self.fills]
        return d


@dataclass(frozen=True)
class DepthCliff:
    side: str                 # "BID" or "ASK"
    kind: str                 # "price_gap" or "liquidity_drop"
    level_index: int          # index i transitioning to i+1
    from_price_sats: int
    to_price_sats: int
    gap_bps: int
    from_notional_sats: int
    to_notional_sats: int
    drop_bps: int
    distance_from_top_bps: int
    severity: str             # "LOW", "MEDIUM", "HIGH", "CRITICAL"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class MicrostructureReport:
    symbol: str
    seq: int
    event_seq: int
    best_bid_sats: int
    best_ask_sats: int
    mid_price_sats: int
    microprice_sats: int
    spread_sats: int
    spread_bps: int
    spread_ppm: int
    is_crossed: bool
    levels_analyzed: int
    bid_qty_sats: int
    ask_qty_sats: int
    bid_notional_sats: int
    ask_notional_sats: int
    qty_imbalance_bps: int
    notional_imbalance_bps: int
    bid_depth_50bps_sats: int
    ask_depth_50bps_sats: int
    bid_depth_100bps_sats: int
    ask_depth_100bps_sats: int
    cliffs: tuple[DepthCliff, ...]

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["cliffs"] = [c.to_dict() for c in self.cliffs]
        return d


class OrderBookAnalyzer:
    """Exact-integer L2 CLOB microstructure, VWAP sweep, and depth-cliff analyzer."""

    @staticmethod
    def depth_within_bps(book: OrderBookSnapshot, side: str, band_bps: int) -> int:
        """Exact total quote notional (sats) resting within `band_bps` of top-of-book."""
        require_non_negative_int(band_bps, "band_bps")
        side_u = side.upper()
        if side_u == "BID":
            levels = book.bids
            if not levels:
                return 0
            top = levels[0].price_sats
            # level included if (top - p) / top <= band_bps / BPS_SCALE
            total_num = 0
            for lvl in levels:
                if (top - lvl.price_sats) * BPS_SCALE <= top * band_bps:
                    total_num += lvl.notional_num
                else:
                    break
            return total_num // SATS_PER_COIN
        if side_u == "ASK":
            levels = book.asks
            if not levels:
                return 0
            top = levels[0].price_sats
            total_num = 0
            for lvl in levels:
                if (lvl.price_sats - top) * BPS_SCALE <= top * band_bps:
                    total_num += lvl.notional_num
                else:
                    break
            return total_num // SATS_PER_COIN
        raise ValueError(f"side must be BID or ASK, got {side!r}")

    @staticmethod
    def detect_depth_cliffs(
        book: OrderBookSnapshot,
        *,
        price_gap_threshold_bps: int = 50,
        liquidity_drop_threshold_bps: int = 7_500,
        min_reference_notional_sats: int = 1,
    ) -> tuple[DepthCliff, ...]:
        """Detect price-gap voids and sharp liquidity drop-offs on both sides of the book."""
        require_positive_int(price_gap_threshold_bps, "price_gap_threshold_bps")
        require_positive_int(liquidity_drop_threshold_bps, "liquidity_drop_threshold_bps")
        require_non_negative_int(min_reference_notional_sats, "min_reference_notional_sats")

        cliffs: list[DepthCliff] = []
        min_ref_num = min_reference_notional_sats * SATS_PER_COIN

        for side_name, levels in (("BID", book.bids), ("ASK", book.asks)):
            if len(levels) < 2:
                continue
            top_price = levels[0].price_sats
            for i in range(len(levels) - 1):
                cur = levels[i]
                nxt = levels[i + 1]
                gap_bps = div_round_half_up(abs(nxt.price_sats - cur.price_sats) * BPS_SCALE, cur.price_sats)
                dist_top_bps = div_round_half_up(abs(nxt.price_sats - top_price) * BPS_SCALE, top_price)
                cur_num = cur.notional_num
                nxt_num = nxt.notional_num
                drop_bps = (
                    div_round_half_up((cur_num - nxt_num) * BPS_SCALE, cur_num)
                    if cur_num > 0 and nxt_num < cur_num
                    else 0
                )

                if gap_bps >= price_gap_threshold_bps:
                    if gap_bps >= 300:
                        sev = "CRITICAL"
                    elif gap_bps >= 150:
                        sev = "HIGH"
                    elif gap_bps >= 75:
                        sev = "MEDIUM"
                    else:
                        sev = "LOW"
                    cliffs.append(
                        DepthCliff(
                            side=side_name,
                            kind="price_gap",
                            level_index=i,
                            from_price_sats=cur.price_sats,
                            to_price_sats=nxt.price_sats,
                            gap_bps=gap_bps,
                            from_notional_sats=cur.notional_sats,
                            to_notional_sats=nxt.notional_sats,
                            drop_bps=drop_bps,
                            distance_from_top_bps=dist_top_bps,
                            severity=sev,
                        )
                    )

                if cur_num >= min_ref_num and drop_bps >= liquidity_drop_threshold_bps:
                    if drop_bps >= 9_500:
                        sev = "CRITICAL"
                    elif drop_bps >= 9_000:
                        sev = "HIGH"
                    elif drop_bps >= 8_000:
                        sev = "MEDIUM"
                    else:
                        sev = "LOW"
                    cliffs.append(
                        DepthCliff(
                            side=side_name,
                            kind="liquidity_drop",
                            level_index=i,
                            from_price_sats=cur.price_sats,
                            to_price_sats=nxt.price_sats,
                            gap_bps=gap_bps,
                            from_notional_sats=cur.notional_sats,
                            to_notional_sats=nxt.notional_sats,
                            drop_bps=drop_bps,
                            distance_from_top_bps=dist_top_bps,
                            severity=sev,
                        )
                    )
        return tuple(cliffs)

    @classmethod
    def analyze(
        cls,
        book: OrderBookSnapshot,
        *,
        depth_levels: int = 10,
        price_gap_threshold_bps: int = 50,
        liquidity_drop_threshold_bps: int = 7_500,
    ) -> MicrostructureReport:
        """Compute full exact microstructure metrics for a two-sided L2 orderbook."""
        require_positive_int(depth_levels, "depth_levels")
        if not book.is_two_sided:
            raise ValueError(f"orderbook for {book.symbol} must have at least one bid and one ask")

        b0 = book.bids[0]
        a0 = book.asks[0]
        mid_2x = b0.price_sats + a0.price_sats
        mid_price_sats = mid_2x // 2
        spread_sats = a0.price_sats - b0.price_sats
        is_crossed = b0.price_sats >= a0.price_sats
        spread_bps = div_round_half_up(2 * spread_sats * BPS_SCALE, mid_2x)
        spread_ppm = div_round_half_up(2 * spread_sats * PPM_SCALE, mid_2x)

        microprice_sats = div_round_half_up(
            b0.price_sats * a0.qty_sats + a0.price_sats * b0.qty_sats,
            b0.qty_sats + a0.qty_sats,
        )

        top_bids = book.bids[:depth_levels]
        top_asks = book.asks[:depth_levels]
        bid_qty = sum(lvl.qty_sats for lvl in top_bids)
        ask_qty = sum(lvl.qty_sats for lvl in top_asks)
        bid_num = sum(lvl.notional_num for lvl in top_bids)
        ask_num = sum(lvl.notional_num for lvl in top_asks)

        qty_imbalance_bps = div_round_half_up((bid_qty - ask_qty) * BPS_SCALE, bid_qty + ask_qty)
        notional_imbalance_bps = div_round_half_up((bid_num - ask_num) * BPS_SCALE, bid_num + ask_num)

        cliffs = cls.detect_depth_cliffs(
            book,
            price_gap_threshold_bps=price_gap_threshold_bps,
            liquidity_drop_threshold_bps=liquidity_drop_threshold_bps,
        )

        return MicrostructureReport(
            symbol=book.symbol,
            seq=book.seq,
            event_seq=book.event_seq,
            best_bid_sats=b0.price_sats,
            best_ask_sats=a0.price_sats,
            mid_price_sats=mid_price_sats,
            microprice_sats=microprice_sats,
            spread_sats=spread_sats,
            spread_bps=spread_bps,
            spread_ppm=spread_ppm,
            is_crossed=is_crossed,
            levels_analyzed=min(depth_levels, max(len(book.bids), len(book.asks))),
            bid_qty_sats=bid_qty,
            ask_qty_sats=ask_qty,
            bid_notional_sats=bid_num // SATS_PER_COIN,
            ask_notional_sats=ask_num // SATS_PER_COIN,
            qty_imbalance_bps=qty_imbalance_bps,
            notional_imbalance_bps=notional_imbalance_bps,
            bid_depth_50bps_sats=cls.depth_within_bps(book, "BID", 50),
            ask_depth_50bps_sats=cls.depth_within_bps(book, "ASK", 50),
            bid_depth_100bps_sats=cls.depth_within_bps(book, "BID", 100),
            ask_depth_100bps_sats=cls.depth_within_bps(book, "ASK", 100),
            cliffs=cliffs,
        )

    @staticmethod
    def simulate_notional_sweep(
        book: OrderBookSnapshot,
        side: str,
        target_notional_sats: int,
        *,
        lot_size_sats: int = 1,
        limit_price_sats: int | None = None,
    ) -> SweepReport:
        """Walk the L2 book to fill a target quote notional (`target_notional_sats`) with exact VWAP & impact."""
        require_positive_int(target_notional_sats, "target_notional_sats")
        require_positive_int(lot_size_sats, "lot_size_sats")
        if limit_price_sats is not None:
            require_positive_int(limit_price_sats, "limit_price_sats")
        if not book.is_two_sided:
            raise ValueError(f"orderbook for {book.symbol} must be two-sided")

        side_u = side.upper()
        if side_u not in ("BUY", "SELL"):
            raise ValueError(f"side must be BUY or SELL, got {side!r}")

        levels = book.asks if side_u == "BUY" else book.bids
        top_price = levels[0].price_sats
        mid_2x = book.bids[0].price_sats + book.asks[0].price_sats
        mid_price = mid_2x // 2

        rem_num = target_notional_sats * SATS_PER_COIN
        filled_qty = 0
        filled_num = 0
        fills: list[SweepFillLevel] = []
        hit_limit = False
        stopped_inside_level = False

        for lvl in levels:
            if limit_price_sats is not None:
                if side_u == "BUY" and lvl.price_sats > limit_price_sats:
                    hit_limit = True
                    break
                if side_u == "SELL" and lvl.price_sats < limit_price_sats:
                    hit_limit = True
                    break

            avail_qty = (lvl.qty_sats // lot_size_sats) * lot_size_sats
            if avail_qty <= 0:
                continue
            lvl_num = avail_qty * lvl.price_sats

            if rem_num >= lvl_num:
                take_qty = avail_qty
            else:
                raw_qty = rem_num // lvl.price_sats
                take_qty = (raw_qty // lot_size_sats) * lot_size_sats
                stopped_inside_level = True

            if take_qty <= 0:
                stopped_inside_level = True
                break

            take_num = take_qty * lvl.price_sats
            filled_qty += take_qty
            filled_num += take_num
            rem_num -= take_num
            fills.append(
                SweepFillLevel(
                    price_sats=lvl.price_sats,
                    qty_sats=take_qty,
                    notional_sats=take_num // SATS_PER_COIN,
                )
            )
            if rem_num == 0 or stopped_inside_level:
                break

        filled_notional = filled_num // SATS_PER_COIN
        unfilled_notional = max(0, target_notional_sats - filled_notional)
        book_exhausted = (rem_num > 0) and (not stopped_inside_level) and (not hit_limit)
        fully_filled = (not book_exhausted) and (not hit_limit) and (filled_qty > 0)

        if filled_qty == 0:
            return SweepReport(
                symbol=book.symbol,
                side=side_u,
                target_notional_sats=target_notional_sats,
                target_qty_sats=None,
                filled_qty_sats=0,
                filled_notional_sats=0,
                unfilled_notional_sats=target_notional_sats,
                unfilled_qty_sats=0,
                fully_filled=False,
                book_exhausted=not hit_limit,
                levels_consumed=0,
                top_price_sats=top_price,
                worst_fill_price_sats=0,
                vwap_price_sats=0,
                mid_price_sats=mid_price,
                slippage_vs_top_bps=0,
                impact_vs_mid_bps=0,
                price_range_bps=0,
                fills=(),
            )

        worst_price = fills[-1].price_sats
        vwap_price = div_round_half_up(filled_num, filled_qty)

        if side_u == "BUY":
            slip_top_bps = div_round_half_up(
                (filled_num - top_price * filled_qty) * BPS_SCALE,
                top_price * filled_qty,
            )
            impact_mid_bps = div_round_half_up(
                (2 * filled_num - mid_2x * filled_qty) * BPS_SCALE,
                mid_2x * filled_qty,
            )
            range_bps = div_round_half_up((worst_price - top_price) * BPS_SCALE, top_price)
        else:
            slip_top_bps = div_round_half_up(
                (top_price * filled_qty - filled_num) * BPS_SCALE,
                top_price * filled_qty,
            )
            impact_mid_bps = div_round_half_up(
                (mid_2x * filled_qty - 2 * filled_num) * BPS_SCALE,
                mid_2x * filled_qty,
            )
            range_bps = div_round_half_up((top_price - worst_price) * BPS_SCALE, top_price)

        return SweepReport(
            symbol=book.symbol,
            side=side_u,
            target_notional_sats=target_notional_sats,
            target_qty_sats=None,
            filled_qty_sats=filled_qty,
            filled_notional_sats=filled_notional,
            unfilled_notional_sats=unfilled_notional,
            unfilled_qty_sats=0,
            fully_filled=fully_filled,
            book_exhausted=book_exhausted,
            levels_consumed=len(fills),
            top_price_sats=top_price,
            worst_fill_price_sats=worst_price,
            vwap_price_sats=vwap_price,
            mid_price_sats=mid_price,
            slippage_vs_top_bps=slip_top_bps,
            impact_vs_mid_bps=impact_mid_bps,
            price_range_bps=range_bps,
            fills=tuple(fills),
        )

    @staticmethod
    def simulate_qty_sweep(
        book: OrderBookSnapshot,
        side: str,
        target_qty_sats: int,
        *,
        limit_price_sats: int | None = None,
    ) -> SweepReport:
        """Walk the L2 book to fill a target base quantity (`target_qty_sats`) with exact VWAP & impact."""
        require_positive_int(target_qty_sats, "target_qty_sats")
        if limit_price_sats is not None:
            require_positive_int(limit_price_sats, "limit_price_sats")
        if not book.is_two_sided:
            raise ValueError(f"orderbook for {book.symbol} must be two-sided")

        side_u = side.upper()
        if side_u not in ("BUY", "SELL"):
            raise ValueError(f"side must be BUY or SELL, got {side!r}")

        levels = book.asks if side_u == "BUY" else book.bids
        top_price = levels[0].price_sats
        mid_2x = book.bids[0].price_sats + book.asks[0].price_sats
        mid_price = mid_2x // 2

        rem_qty = target_qty_sats
        filled_qty = 0
        filled_num = 0
        fills: list[SweepFillLevel] = []
        hit_limit = False

        for lvl in levels:
            if limit_price_sats is not None:
                if side_u == "BUY" and lvl.price_sats > limit_price_sats:
                    hit_limit = True
                    break
                if side_u == "SELL" and lvl.price_sats < limit_price_sats:
                    hit_limit = True
                    break

            take_qty = min(rem_qty, lvl.qty_sats)
            take_num = take_qty * lvl.price_sats
            filled_qty += take_qty
            filled_num += take_num
            rem_qty -= take_qty
            fills.append(
                SweepFillLevel(
                    price_sats=lvl.price_sats,
                    qty_sats=take_qty,
                    notional_sats=take_num // SATS_PER_COIN,
                )
            )
            if rem_qty == 0:
                break

        filled_notional = filled_num // SATS_PER_COIN
        book_exhausted = (rem_qty > 0) and (not hit_limit)
        fully_filled = rem_qty == 0

        if filled_qty == 0:
            return SweepReport(
                symbol=book.symbol,
                side=side_u,
                target_notional_sats=None,
                target_qty_sats=target_qty_sats,
                filled_qty_sats=0,
                filled_notional_sats=0,
                unfilled_notional_sats=0,
                unfilled_qty_sats=target_qty_sats,
                fully_filled=False,
                book_exhausted=not hit_limit,
                levels_consumed=0,
                top_price_sats=top_price,
                worst_fill_price_sats=0,
                vwap_price_sats=0,
                mid_price_sats=mid_price,
                slippage_vs_top_bps=0,
                impact_vs_mid_bps=0,
                price_range_bps=0,
                fills=(),
            )

        worst_price = fills[-1].price_sats
        vwap_price = div_round_half_up(filled_num, filled_qty)
        if side_u == "BUY":
            slip_top_bps = div_round_half_up(
                (filled_num - top_price * filled_qty) * BPS_SCALE,
                top_price * filled_qty,
            )
            impact_mid_bps = div_round_half_up(
                (2 * filled_num - mid_2x * filled_qty) * BPS_SCALE,
                mid_2x * filled_qty,
            )
            range_bps = div_round_half_up((worst_price - top_price) * BPS_SCALE, top_price)
        else:
            slip_top_bps = div_round_half_up(
                (top_price * filled_qty - filled_num) * BPS_SCALE,
                top_price * filled_qty,
            )
            impact_mid_bps = div_round_half_up(
                (mid_2x * filled_qty - 2 * filled_num) * BPS_SCALE,
                mid_2x * filled_qty,
            )
            range_bps = div_round_half_up((top_price - worst_price) * BPS_SCALE, top_price)

        return SweepReport(
            symbol=book.symbol,
            side=side_u,
            target_notional_sats=None,
            target_qty_sats=target_qty_sats,
            filled_qty_sats=filled_qty,
            filled_notional_sats=filled_notional,
            unfilled_notional_sats=0,
            unfilled_qty_sats=rem_qty,
            fully_filled=fully_filled,
            book_exhausted=book_exhausted,
            levels_consumed=len(fills),
            top_price_sats=top_price,
            worst_fill_price_sats=worst_price,
            vwap_price_sats=vwap_price,
            mid_price_sats=mid_price,
            slippage_vs_top_bps=slip_top_bps,
            impact_vs_mid_bps=impact_mid_bps,
            price_range_bps=range_bps,
            fills=tuple(fills),
        )


# ---------------------------------------------------------------------------
# 2. Perpetual Futures Exact Integer Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class InstrumentSpec:
    symbol: str
    kind: str                                              # "SPOT", "PERP", "LPERP"
    tick_size_sats: int
    lot_size_sats: int
    maker_fee_bps: int = 2                                 # 0.02%
    taker_fee_bps: int = 5                                 # 0.05%
    max_leverage_bps: int = 100_000                        # 10.00x (10_000 = 1.00x)
    mmr_bps: int = 50                                      # 0.50% maintenance margin
    liquidation_fee_bps: int = 0                           # extra liq closeout fee bps
    funding_interval_seconds: int = DEFAULT_FUNDING_INTERVAL_SECONDS
    interest_rate_ppm: int = 100                           # 0.01% per 8h baseline
    funding_damp_ppm: int = 500                            # +/- 0.05% deadband clamp
    funding_cap_ppm: int = 7_500                           # +/- 0.75% hard funding cap per interval
    status: str = "ACTIVE"                                 # "ACTIVE", "HALTED", "SETTLING"

    def __post_init__(self) -> None:
        if self.kind not in ("SPOT", "PERP", "LPERP"):
            raise ValueError(f"unsupported instrument kind: {self.kind!r}")
        require_positive_int(self.tick_size_sats, "tick_size_sats")
        require_positive_int(self.lot_size_sats, "lot_size_sats")
        require_int(self.maker_fee_bps, "maker_fee_bps")  # can be negative (maker rebate!)
        require_non_negative_int(self.taker_fee_bps, "taker_fee_bps")
        require_positive_int(self.max_leverage_bps, "max_leverage_bps")
        require_non_negative_int(self.mmr_bps, "mmr_bps")
        require_non_negative_int(self.liquidation_fee_bps, "liquidation_fee_bps")
        require_positive_int(self.funding_interval_seconds, "funding_interval_seconds")
        if self.mmr_bps + self.liquidation_fee_bps >= BPS_SCALE:
            raise ValueError("mmr_bps + liquidation_fee_bps must be < 10_000")

    @property
    def is_perp(self) -> bool:
        return self.kind in ("PERP", "LPERP")

    @property
    def imr_bps(self) -> int:
        """Minimum initial margin rate in bps derived from `max_leverage_bps`."""
        return div_ceil(BPS_SCALE * BPS_SCALE, self.max_leverage_bps)

    @property
    def funding_periods_per_year(self) -> int:
        return SECONDS_PER_YEAR // self.funding_interval_seconds


@dataclass(frozen=True)
class IndexSnapshot:
    symbol: str
    index_price_sats: int
    mark_price_sats: int
    last_price_sats: int
    basis_ewma_bps: int = 0
    funding_rate_ppm: int = 0                              # per funding interval (e.g. 100 ppm = 1 bps = 0.01%)
    funding_interval_seconds: int = DEFAULT_FUNDING_INTERVAL_SECONDS
    source_healthy: bool = True

    def __post_init__(self) -> None:
        require_positive_int(self.index_price_sats, "index_price_sats")
        require_positive_int(self.mark_price_sats, "mark_price_sats")
        require_positive_int(self.last_price_sats, "last_price_sats")
        require_int(self.basis_ewma_bps, "basis_ewma_bps")
        require_int(self.funding_rate_ppm, "funding_rate_ppm")
        require_positive_int(self.funding_interval_seconds, "funding_interval_seconds")


@dataclass(frozen=True)
class PerpPosition:
    symbol: str
    qty_sats: int                  # signed: > 0 LONG, < 0 SHORT, 0 FLAT
    entry_price_sats: int
    margin_mode: str = "ISOLATED"  # "ISOLATED" or "CROSS"
    isolated_margin_sats: int = 0  # used when margin_mode == "ISOLATED"

    def __post_init__(self) -> None:
        require_int(self.qty_sats, "qty_sats")
        if self.qty_sats != 0:
            require_positive_int(self.entry_price_sats, "entry_price_sats")
        else:
            require_non_negative_int(self.entry_price_sats, "entry_price_sats")
        if self.margin_mode not in ("ISOLATED", "CROSS"):
            raise ValueError(f"margin_mode must be ISOLATED or CROSS, got {self.margin_mode!r}")
        require_int(self.isolated_margin_sats, "isolated_margin_sats")

    @property
    def side(self) -> str:
        if self.qty_sats > 0:
            return "LONG"
        if self.qty_sats < 0:
            return "SHORT"
        return "FLAT"


@dataclass(frozen=True)
class BasisFundingReport:
    symbol: str
    index_price_sats: int
    mark_price_sats: int
    last_price_sats: int
    basis_sats: int
    basis_bps: int
    basis_ppm: int
    funding_rate_ppm: int
    funding_rate_bps: int
    funding_periods_per_year: int
    annualized_funding_ppm: int
    annualized_funding_bps: int
    predicted_funding_rate_ppm: int
    predicted_annualized_funding_bps: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FundingArbReport:
    symbol: str
    strategy: str                    # "CASH_AND_CARRY_SHORT_PERP", "REVERSE_CARRY_LONG_PERP", "NONE"
    funding_rate_ppm: int
    annualized_funding_bps: int
    hold_periods: int
    expected_funding_edge_bps: int
    basis_convergence_edge_bps: int
    round_trip_fee_bps: int
    round_trip_slippage_bps: int
    borrow_cost_bps: int
    total_cost_bps: int
    net_edge_bps: int
    net_annualized_apr_bps: int
    breakeven_periods: int | None
    is_actionable: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class PerpMetrics:
    symbol: str
    side: str
    margin_mode: str
    qty_sats: int
    entry_price_sats: int
    mark_price_sats: int
    notional_entry_sats: int
    notional_mark_sats: int
    effective_collateral_sats: int
    unrealized_pnl_sats: int
    equity_sats: int
    maintenance_margin_sats: int
    initial_margin_sats: int
    effective_leverage_bps: int | None          # 10_000 = 1.00x; None if equity <= 0
    effective_leverage_x100: int | None         # 100 = 1.00x; None if equity <= 0
    margin_ratio_bps: int                       # equity / notional in bps (1000 = 10.00%)
    maintenance_margin_used_bps: int            # MM / equity in bps (>= 10_000 = liquidatable)
    bankruptcy_price_sats: int
    liquidation_price_sats: int
    liquidation_buffer_bps: int                 # distance from mark to liq price (<= 0 = liquidatable)
    is_liquidatable: bool
    is_underwater: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class PerpEngine:
    """100% deterministic exact-integer perpetual futures math engine."""

    @staticmethod
    def compute_clamped_funding_rate_ppm(
        basis_ewma_ppm: int,
        *,
        interest_rate_ppm: int = 100,
        damp_ppm: int = 500,
        cap_ppm: int = 7_500,
    ) -> int:
        """Standard perpetual funding formula in exact ppm:
        `clamp(basis_ewma_ppm + clamp(interest - basis_ewma, -damp, +damp), -cap, +cap)`.
        Equivalently: inside the deadband `[interest - damp, interest + damp]`, funding equals
        `interest_rate_ppm`; outside, it tracks `basis_ewma_ppm` shifted by the deadband up to `+/-cap`.
        """
        require_int(basis_ewma_ppm, "basis_ewma_ppm")
        require_int(interest_rate_ppm, "interest_rate_ppm")
        require_non_negative_int(damp_ppm, "damp_ppm")
        require_positive_int(cap_ppm, "cap_ppm")
        adj = clamp_int(interest_rate_ppm - basis_ewma_ppm, -damp_ppm, damp_ppm)
        return clamp_int(basis_ewma_ppm + adj, -cap_ppm, cap_ppm)

    @classmethod
    def analyze_basis_and_funding(
        cls,
        index: IndexSnapshot,
        spec: InstrumentSpec | None = None,
    ) -> BasisFundingReport:
        """Compute exact mark/index basis (sats, bps, ppm) and annualized funding rate."""
        interval_sec = spec.funding_interval_seconds if spec else index.funding_interval_seconds
        periods_per_year = SECONDS_PER_YEAR // interval_sec
        basis_sats = index.mark_price_sats - index.index_price_sats
        basis_bps = div_round_half_up(basis_sats * BPS_SCALE, index.index_price_sats)
        basis_ppm = div_round_half_up(basis_sats * PPM_SCALE, index.index_price_sats)

        fr_ppm = index.funding_rate_ppm
        fr_bps = div_round_half_up(fr_ppm, 100)
        ann_ppm = fr_ppm * periods_per_year
        ann_bps = div_round_half_up(ann_ppm, 100)

        ewma_ppm = index.basis_ewma_bps * 100 if index.basis_ewma_bps != 0 else basis_ppm
        pred_ppm = cls.compute_clamped_funding_rate_ppm(
            ewma_ppm,
            interest_rate_ppm=spec.interest_rate_ppm if spec else 100,
            damp_ppm=spec.funding_damp_ppm if spec else 500,
            cap_ppm=spec.funding_cap_ppm if spec else 7_500,
        )
        pred_ann_bps = div_round_half_up(pred_ppm * periods_per_year, 100)

        return BasisFundingReport(
            symbol=index.symbol,
            index_price_sats=index.index_price_sats,
            mark_price_sats=index.mark_price_sats,
            last_price_sats=index.last_price_sats,
            basis_sats=basis_sats,
            basis_bps=basis_bps,
            basis_ppm=basis_ppm,
            funding_rate_ppm=fr_ppm,
            funding_rate_bps=fr_bps,
            funding_periods_per_year=periods_per_year,
            annualized_funding_ppm=ann_ppm,
            annualized_funding_bps=ann_bps,
            predicted_funding_rate_ppm=pred_ppm,
            predicted_annualized_funding_bps=pred_ann_bps,
        )

    @staticmethod
    def funding_payment_sats(
        qty_sats: int,
        mark_price_sats: int,
        funding_rate_ppm: int,
    ) -> int:
        """Exact signed funding cashflow in quote sats for one interval.
        Positive = account RECEIVES funding; Negative = account PAYS funding.
        When `funding_rate_ppm > 0`, LONGS (`qty > 0`) pay SHORTS (`qty < 0`).
        Conservative floor division ensures payouts are never overstated and debits never understated.
        """
        require_int(qty_sats, "qty_sats")
        require_positive_int(mark_price_sats, "mark_price_sats")
        require_int(funding_rate_ppm, "funding_rate_ppm")
        if qty_sats == 0 or funding_rate_ppm == 0:
            return 0
        # cashflow = -qty_sats * mark_price_sats * funding_rate_ppm / (SATS_PER_COIN * PPM_SCALE)
        num = -qty_sats * mark_price_sats * funding_rate_ppm
        den = SATS_PER_COIN * PPM_SCALE
        return div_floor(num, den)

    @classmethod
    def detect_funding_arb(
        cls,
        index: IndexSnapshot,
        spec: InstrumentSpec,
        *,
        hold_periods: int = 9,                    # e.g. 3 days of 8h funding intervals
        spot_taker_fee_bps: int = 5,
        perp_entry_fee_bps: int | None = None,
        round_trip_slippage_bps: int = 6,
        spot_borrow_apr_bps: int = 500,           # 5.00% APR borrow cost for reverse carry
        min_net_edge_bps: int = 10,
        max_breakeven_periods: int = 6,
        include_basis_convergence: bool = False,
    ) -> FundingArbReport:
        """Evaluate delta-neutral funding arbitrage (cash-and-carry vs reverse carry) in exact bps."""
        require_positive_int(hold_periods, "hold_periods")
        require_non_negative_int(spot_taker_fee_bps, "spot_taker_fee_bps")
        require_non_negative_int(round_trip_slippage_bps, "round_trip_slippage_bps")
        require_non_negative_int(spot_borrow_apr_bps, "spot_borrow_apr_bps")
        require_non_negative_int(min_net_edge_bps, "min_net_edge_bps")
        require_positive_int(max_breakeven_periods, "max_breakeven_periods")

        bf = cls.analyze_basis_and_funding(index, spec)
        fr_ppm = bf.funding_rate_ppm
        perp_fee = spec.taker_fee_bps if perp_entry_fee_bps is None else require_int(perp_entry_fee_bps, "perp_entry_fee_bps")
        # Round-trip fees across both spot leg (entry+exit) and perp leg (entry+exit)
        rt_fee_bps = max(0, 2 * spot_taker_fee_bps + 2 * perp_fee)

        if fr_ppm == 0:
            return FundingArbReport(
                symbol=index.symbol,
                strategy="NONE",
                funding_rate_ppm=0,
                annualized_funding_bps=0,
                hold_periods=hold_periods,
                expected_funding_edge_bps=0,
                basis_convergence_edge_bps=0,
                round_trip_fee_bps=rt_fee_bps,
                round_trip_slippage_bps=round_trip_slippage_bps,
                borrow_cost_bps=0,
                total_cost_bps=rt_fee_bps + round_trip_slippage_bps,
                net_edge_bps=-(rt_fee_bps + round_trip_slippage_bps),
                net_annualized_apr_bps=0,
                breakeven_periods=None,
                is_actionable=False,
                reason="zero_funding_rate",
            )

        if fr_ppm > 0:
            strategy = "CASH_AND_CARRY_SHORT_PERP"
            borrow_bps = 0
            # Positive basis helps short-perp + long-spot when basis converges toward 0
            basis_edge = max(0, bf.basis_bps) if include_basis_convergence else 0
        else:
            strategy = "REVERSE_CARRY_LONG_PERP"
            # Shorting spot incurs borrow APR over `hold_periods`
            borrow_bps = div_ceil(spot_borrow_apr_bps * hold_periods, bf.funding_periods_per_year)
            basis_edge = max(0, -bf.basis_bps) if include_basis_convergence else 0

        abs_fr_ppm = abs(fr_ppm)
        # Conservative floor on funding capture
        funding_edge_bps = (abs_fr_ppm * hold_periods) // 100
        total_cost_bps = rt_fee_bps + round_trip_slippage_bps + borrow_bps
        net_edge_bps = funding_edge_bps + basis_edge - total_cost_bps
        net_ann_apr_bps = div_floor(net_edge_bps * bf.funding_periods_per_year, hold_periods)

        # Breakeven periods strictly on funding carry (minus per-period borrow if reverse carry)
        borrow_per_period_ppm = (
            div_ceil(spot_borrow_apr_bps * 100, bf.funding_periods_per_year) if fr_ppm < 0 else 0
        )
        net_carry_per_period_ppm = abs_fr_ppm - borrow_per_period_ppm
        entry_exit_cost_ppm = (rt_fee_bps + round_trip_slippage_bps) * 100
        if net_carry_per_period_ppm <= 0:
            breakeven: int | None = None
        else:
            breakeven = div_ceil(entry_exit_cost_ppm, net_carry_per_period_ppm)

        if not index.source_healthy:
            actionable = False
            reason = "oracle_index_source_unhealthy"
        elif breakeven is None:
            actionable = False
            reason = "borrow_cost_exceeds_funding_carry"
        elif net_edge_bps < min_net_edge_bps:
            actionable = False
            reason = f"net_edge_below_threshold:{net_edge_bps}bps<{min_net_edge_bps}bps"
        elif breakeven > max_breakeven_periods:
            actionable = False
            reason = f"breakeven_too_slow:{breakeven}>{max_breakeven_periods}_periods"
        else:
            actionable = True
            reason = "actionable_positive_net_funding_carry"

        return FundingArbReport(
            symbol=index.symbol,
            strategy=strategy,
            funding_rate_ppm=fr_ppm,
            annualized_funding_bps=bf.annualized_funding_bps,
            hold_periods=hold_periods,
            expected_funding_edge_bps=funding_edge_bps,
            basis_convergence_edge_bps=basis_edge,
            round_trip_fee_bps=rt_fee_bps,
            round_trip_slippage_bps=round_trip_slippage_bps,
            borrow_cost_bps=borrow_bps,
            total_cost_bps=total_cost_bps,
            net_edge_bps=net_edge_bps,
            net_annualized_apr_bps=net_ann_apr_bps,
            breakeven_periods=breakeven,
            is_actionable=actionable,
            reason=reason,
        )

    @staticmethod
    def unrealized_pnl_sats(qty_sats: int, entry_price_sats: int, mark_price_sats: int) -> int:
        """Exact risk-conservative unrealized PnL in quote sats (floor toward -infinity)."""
        require_int(qty_sats, "qty_sats")
        require_positive_int(mark_price_sats, "mark_price_sats")
        if qty_sats == 0:
            return 0
        require_positive_int(entry_price_sats, "entry_price_sats")
        return div_floor((mark_price_sats - entry_price_sats) * qty_sats, SATS_PER_COIN)

    @staticmethod
    def maintenance_margin_sats(abs_qty_sats: int, mark_price_sats: int, mmr_bps: int) -> int:
        """Exact conservative ceiling maintenance margin in quote sats."""
        require_non_negative_int(abs_qty_sats, "abs_qty_sats")
        require_positive_int(mark_price_sats, "mark_price_sats")
        require_non_negative_int(mmr_bps, "mmr_bps")
        if abs_qty_sats == 0 or mmr_bps == 0:
            return 0
        return div_ceil(mark_price_sats * abs_qty_sats * mmr_bps, SATS_PER_COIN * BPS_SCALE)

    @staticmethod
    def exact_liquidation_price_sats(
        qty_sats: int,
        entry_price_sats: int,
        effective_margin_sats: int,
        mmr_bps: int,
        liquidation_fee_bps: int = 0,
    ) -> int:
        """Exact single-satoshi liquidation price for linear quote-margined perps.

        Formula (exact integer derivation):
          Let `q = abs(qty_sats)`, `E = entry_price_sats`, `M = effective_margin_sats`,
          `r = mmr_bps + liquidation_fee_bps`, `B = BPS_SCALE`, `S = SATS_PER_COIN`.
          - LONG (`qty > 0`):  `P_liq = ceil(B * (E*q - M*S) / (q * (B - r)))`, floored at `0`.
          - SHORT (`qty < 0`): `P_liq = floor(B * (E*q + M*S) / (q * (B + r)))`, floored at `0`.
        """
        require_int(qty_sats, "qty_sats")
        require_int(effective_margin_sats, "effective_margin_sats")
        require_non_negative_int(mmr_bps, "mmr_bps")
        require_non_negative_int(liquidation_fee_bps, "liquidation_fee_bps")
        if qty_sats == 0:
            return 0
        require_positive_int(entry_price_sats, "entry_price_sats")

        r_bps = mmr_bps + liquidation_fee_bps
        if r_bps >= BPS_SCALE:
            raise ValueError(f"mmr_bps + liquidation_fee_bps ({r_bps}) must be < {BPS_SCALE}")

        q = abs(qty_sats)

        def _is_liq_at(px: int) -> bool:
            if px <= 0:
                return True
            upnl = div_floor((px - entry_price_sats) * qty_sats, SATS_PER_COIN)
            mm_req = div_ceil(px * q * r_bps, SATS_PER_COIN * BPS_SCALE) if r_bps > 0 else 0
            return (effective_margin_sats + upnl) <= mm_req

        if qty_sats > 0:
            num = BPS_SCALE * (entry_price_sats * q - effective_margin_sats * SATS_PER_COIN)
            if num <= 0:
                return 0
            den = q * (BPS_SCALE - r_bps)
            if q >= SATS_PER_COIN:
                # Snap from closed-form rational root to exact discrete satoshi liquidation threshold
                p = div_floor(num, den)
                while _is_liq_at(p + 1):
                    p += 1
                while p > 0 and not _is_liq_at(p):
                    p -= 1
                return p
            return div_ceil(num, den)
        else:
            num = BPS_SCALE * (entry_price_sats * q + effective_margin_sats * SATS_PER_COIN)
            if num <= 0:
                return 0
            den = q * (BPS_SCALE + r_bps)
            if q >= SATS_PER_COIN:
                p = div_ceil(num, den)
                while p > 1 and _is_liq_at(p - 1):
                    p -= 1
                while not _is_liq_at(p):
                    p += 1
                return p
            return div_floor(num, den)

    @classmethod
    def evaluate_position(
        cls,
        position: PerpPosition,
        spec: InstrumentSpec,
        mark_price_sats: int,
        *,
        cross_wallet_balance_sats: int = 0,
        other_cross_upnl_sats: int = 0,
        other_cross_mm_sats: int = 0,
    ) -> PerpMetrics:
        """Compute exact risk metrics for an ISOLATED or CROSS perpetual position."""
        require_positive_int(mark_price_sats, "mark_price_sats")
        require_int(cross_wallet_balance_sats, "cross_wallet_balance_sats")
        require_int(other_cross_upnl_sats, "other_cross_upnl_sats")
        require_non_negative_int(other_cross_mm_sats, "other_cross_mm_sats")

        if position.qty_sats == 0:
            coll = position.isolated_margin_sats if position.margin_mode == "ISOLATED" else cross_wallet_balance_sats
            return PerpMetrics(
                symbol=position.symbol,
                side="FLAT",
                margin_mode=position.margin_mode,
                qty_sats=0,
                entry_price_sats=0,
                mark_price_sats=mark_price_sats,
                notional_entry_sats=0,
                notional_mark_sats=0,
                effective_collateral_sats=coll,
                unrealized_pnl_sats=0,
                equity_sats=coll,
                maintenance_margin_sats=0,
                initial_margin_sats=0,
                effective_leverage_bps=0,
                effective_leverage_x100=0,
                margin_ratio_bps=BPS_SCALE,
                maintenance_margin_used_bps=0,
                bankruptcy_price_sats=0,
                liquidation_price_sats=0,
                liquidation_buffer_bps=BPS_SCALE,
                is_liquidatable=False,
                is_underwater=coll < 0,
            )

        abs_qty = abs(position.qty_sats)
        notional_entry = notional_sats_floor(position.entry_price_sats, abs_qty)
        notional_mark = notional_sats_floor(mark_price_sats, abs_qty)
        notional_mark_num = mark_price_sats * abs_qty

        upnl = cls.unrealized_pnl_sats(position.qty_sats, position.entry_price_sats, mark_price_sats)
        mm_sats = cls.maintenance_margin_sats(abs_qty, mark_price_sats, spec.mmr_bps)
        total_mm_req_sats = cls.maintenance_margin_sats(
            abs_qty, mark_price_sats, spec.mmr_bps + spec.liquidation_fee_bps
        )
        im_sats = cls.maintenance_margin_sats(abs_qty, mark_price_sats, spec.imr_bps)

        if position.margin_mode == "ISOLATED":
            eff_collateral = position.isolated_margin_sats
        else:
            eff_collateral = cross_wallet_balance_sats + other_cross_upnl_sats - other_cross_mm_sats

        equity = eff_collateral + upnl
        is_underwater = equity <= 0
        is_liquidatable = equity <= total_mm_req_sats

        if equity <= 0:
            eff_lev_bps: int | None = None
            eff_lev_x100: int | None = None
            mm_used_bps = 999_999
        else:
            # Conservative ceiling on effective leverage
            eff_lev_bps = div_ceil(notional_mark_num * BPS_SCALE, equity * SATS_PER_COIN)
            eff_lev_x100 = div_ceil(eff_lev_bps, 100)
            mm_used_bps = div_ceil(total_mm_req_sats * BPS_SCALE, equity)

        margin_ratio_bps = div_floor(equity * SATS_PER_COIN * BPS_SCALE, notional_mark_num)

        bankruptcy_px = cls.exact_liquidation_price_sats(
            position.qty_sats,
            position.entry_price_sats,
            eff_collateral,
            mmr_bps=0,
            liquidation_fee_bps=0,
        )
        liq_px = cls.exact_liquidation_price_sats(
            position.qty_sats,
            position.entry_price_sats,
            eff_collateral,
            mmr_bps=spec.mmr_bps,
            liquidation_fee_bps=spec.liquidation_fee_bps,
        )

        if position.qty_sats > 0:
            if liq_px == 0:
                liq_buffer_bps = BPS_SCALE
            else:
                liq_buffer_bps = div_floor((mark_price_sats - liq_px) * BPS_SCALE, mark_price_sats)
        else:
            if liq_px == 0:
                liq_buffer_bps = -BPS_SCALE
            else:
                liq_buffer_bps = div_floor((liq_px - mark_price_sats) * BPS_SCALE, mark_price_sats)

        return PerpMetrics(
            symbol=position.symbol,
            side=position.side,
            margin_mode=position.margin_mode,
            qty_sats=position.qty_sats,
            entry_price_sats=position.entry_price_sats,
            mark_price_sats=mark_price_sats,
            notional_entry_sats=notional_entry,
            notional_mark_sats=notional_mark,
            effective_collateral_sats=eff_collateral,
            unrealized_pnl_sats=upnl,
            equity_sats=equity,
            maintenance_margin_sats=mm_sats,
            initial_margin_sats=im_sats,
            effective_leverage_bps=eff_lev_bps,
            effective_leverage_x100=eff_lev_x100,
            margin_ratio_bps=margin_ratio_bps,
            maintenance_margin_used_bps=mm_used_bps,
            bankruptcy_price_sats=bankruptcy_px,
            liquidation_price_sats=liq_px,
            liquidation_buffer_bps=liq_buffer_bps,
            is_liquidatable=is_liquidatable,
            is_underwater=is_underwater,
        )

    @classmethod
    def evaluate_cross_portfolio(
        cls,
        positions: list[PerpPosition],
        specs: dict[str, InstrumentSpec],
        mark_prices: dict[str, int],
        cross_wallet_balance_sats: int,
    ) -> dict[str, Any]:
        """Evaluate a full cross-margined portfolio accounting for cross-position uPnL & MM sharing."""
        require_int(cross_wallet_balance_sats, "cross_wallet_balance_sats")
        cross_positions = [p for p in positions if p.margin_mode == "CROSS" and p.qty_sats != 0]

        upnls: dict[str, int] = {}
        mms: dict[str, int] = {}
        notionals: dict[str, int] = {}
        for p in cross_positions:
            spec = specs[p.symbol]
            mark = mark_prices[p.symbol]
            upnls[p.symbol] = cls.unrealized_pnl_sats(p.qty_sats, p.entry_price_sats, mark)
            mms[p.symbol] = cls.maintenance_margin_sats(abs(p.qty_sats), mark, spec.mmr_bps + spec.liquidation_fee_bps)
            notionals[p.symbol] = notional_sats_floor(mark, abs(p.qty_sats))

        total_upnl = sum(upnls.values())
        total_mm = sum(mms.values())
        total_notional = sum(notionals.values())
        account_equity = cross_wallet_balance_sats + total_upnl
        account_leverage_bps = (
            div_ceil(total_notional * BPS_SCALE, account_equity)
            if account_equity > 0 and total_notional > 0
            else (0 if total_notional == 0 else None)
        )

        per_position: dict[str, dict[str, Any]] = {}
        for p in cross_positions:
            other_upnl = total_upnl - upnls[p.symbol]
            other_mm = total_mm - mms[p.symbol]
            m = cls.evaluate_position(
                p,
                specs[p.symbol],
                mark_prices[p.symbol],
                cross_wallet_balance_sats=cross_wallet_balance_sats,
                other_cross_upnl_sats=other_upnl,
                other_cross_mm_sats=other_mm,
            )
            per_position[p.symbol] = m.to_dict()

        return {
            "cross_wallet_balance_sats": cross_wallet_balance_sats,
            "total_unrealized_pnl_sats": total_upnl,
            "account_equity_sats": account_equity,
            "total_notional_sats": total_notional,
            "total_maintenance_margin_sats": total_mm,
            "account_leverage_bps": account_leverage_bps,
            "account_is_liquidatable": account_equity <= total_mm and len(cross_positions) > 0,
            "positions": per_position,
        }


# ---------------------------------------------------------------------------
# 3. Hard Pre-Trade Risk Guardrails & Default-Deny Write Lock
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RiskPolicy:
    max_leverage_bps: int = 50_000                         # 5.00x max effective leverage
    max_position_pct_bps: int = 25_000                     # 250% of equity max single-position notional
    min_liq_buffer_bps: int = 1_200                        # >= 12.00% distance from mark to liq price
    force_reduce_only_below_buffer_bps: int = 600          # if existing pos buffer < 6%, only reduce-only allowed
    max_price_deviation_bps: int = 500                     # 5.00% fat-finger limit vs mark/mid
    max_slippage_bps: int = 75                             # 0.75% max VWAP sweep slippage vs top-of-book
    max_order_notional_sats: int | None = None             # optional absolute quote-sat cap per order
    require_post_only_for_open: bool = False               # if True, opening orders must be post_only
    block_on_critical_cliff: bool = True                   # block marketable sweeps crossing a CRITICAL depth cliff
    require_exchange_solvency_ok: bool = True              # block writes if verify_state shows broken invariants
    allow_writes: bool = False                             # HARD DEFAULT-DENY unauthorized write lock!

    def __post_init__(self) -> None:
        require_positive_int(self.max_leverage_bps, "max_leverage_bps")
        require_positive_int(self.max_position_pct_bps, "max_position_pct_bps")
        require_non_negative_int(self.min_liq_buffer_bps, "min_liq_buffer_bps")
        require_non_negative_int(self.force_reduce_only_below_buffer_bps, "force_reduce_only_below_buffer_bps")
        require_positive_int(self.max_price_deviation_bps, "max_price_deviation_bps")
        require_non_negative_int(self.max_slippage_bps, "max_slippage_bps")
        if self.max_order_notional_sats is not None:
            require_positive_int(self.max_order_notional_sats, "max_order_notional_sats")


@dataclass(frozen=True)
class OrderIntent:
    symbol: str
    side: str                                              # "BUY" or "SELL"
    order_type: str                                        # "LIMIT" or "MARKETABLE_LIMIT"
    tif: str                                               # "GTC", "IOC", or "FOK"
    price_sats: int
    qty_sats: int
    client_order_id: str
    post_only: bool = False
    reduce_only: bool = False
    margin_mode: str = "ISOLATED"                          # "ISOLATED" or "CROSS"
    allocated_margin_sats: int | None = None               # optional isolated margin to post for new/added perp qty

    @classmethod
    def from_aichat_args(cls, args: dict[str, Any], *, margin_mode: str = "CROSS", allocated_margin_sats: int | None = None) -> "OrderIntent":
        return cls(
            symbol=str(args["symbol"]),
            side=str(args["side"]).upper(),
            order_type=str(args["order_type"]).upper(),
            tif=str(args["tif"]).upper(),
            price_sats=require_int(args["price_sats"], "price_sats"),
            qty_sats=require_int(args["qty_sats"], "qty_sats"),
            client_order_id=str(args["client_order_id"]),
            post_only=bool(args.get("post_only", False)),
            reduce_only=bool(args.get("reduce_only", False)),
            margin_mode=margin_mode,
            allocated_margin_sats=allocated_margin_sats,
        )


@dataclass(frozen=True)
class RiskViolation:
    code: str
    message: str
    actual: int | str | bool | None = None
    limit: int | str | bool | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class RiskEvaluation:
    allowed: bool
    symbol: str
    is_strictly_reducing: bool
    violations: tuple[RiskViolation, ...]
    warnings: tuple[str, ...]
    order_notional_sats: int
    projected_position: PerpMetrics | None
    sweep_report: SweepReport | None
    position_pct_of_equity_bps: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "symbol": self.symbol,
            "is_strictly_reducing": self.is_strictly_reducing,
            "violations": [v.to_dict() for v in self.violations],
            "warnings": list(self.warnings),
            "order_notional_sats": self.order_notional_sats,
            "projected_position": self.projected_position.to_dict() if self.projected_position else None,
            "sweep_report": self.sweep_report.to_dict() if self.sweep_report else None,
            "position_pct_of_equity_bps": self.position_pct_of_equity_bps,
        }


class PreTradeRiskEngine:
    """Deterministic hard pre-trade guardrail validator for `aichat.fyi` CLOB & Perps."""

    _CLIENT_OID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")

    @classmethod
    def evaluate_order(
        cls,
        order: OrderIntent,
        *,
        spec: InstrumentSpec,
        policy: RiskPolicy,
        book: OrderBookSnapshot | None = None,
        index: IndexSnapshot | None = None,
        current_position: PerpPosition | None = None,
        account_equity_sats: int = 0,
        cross_wallet_balance_sats: int | None = None,
        other_cross_upnl_sats: int = 0,
        other_cross_mm_sats: int = 0,
        exchange_solvency_ok: bool = True,
    ) -> RiskEvaluation:
        """Run every hard pre-trade check and return exact pass/fail + projected metrics."""
        violations: list[RiskViolation] = []
        warnings: list[str] = []

        # 1. Exchange solvency & instrument status
        if policy.require_exchange_solvency_ok and not exchange_solvency_ok:
            violations.append(
                RiskViolation(
                    code="EXCHANGE_SOLVENCY_UNVERIFIED",
                    message="Exchange solvency invariants failed (six_bucket_conservation_ok or unbacked credit != 0)",
                    actual=False,
                    limit=True,
                )
            )
        if spec.status != "ACTIVE":
            violations.append(
                RiskViolation(
                    code="INSTRUMENT_NOT_ACTIVE",
                    message=f"Instrument {spec.symbol} status is {spec.status}, trading halted",
                    actual=spec.status,
                    limit="ACTIVE",
                )
            )

        # 2. Exact `aichat.fyi` order contract validation
        if order.side not in ("BUY", "SELL"):
            violations.append(RiskViolation("INVALID_SIDE", "side must be BUY or SELL", order.side, "BUY|SELL"))
        if order.order_type not in ("LIMIT", "MARKETABLE_LIMIT"):
            violations.append(
                RiskViolation(
                    "INVALID_ORDER_TYPE",
                    "order_type must be LIMIT or MARKETABLE_LIMIT",
                    order.order_type,
                    "LIMIT|MARKETABLE_LIMIT",
                )
            )
        if order.tif not in ("GTC", "IOC", "FOK"):
            violations.append(RiskViolation("INVALID_TIF", "tif must be GTC, IOC, or FOK", order.tif, "GTC|IOC|FOK"))
        if not cls._CLIENT_OID_RE.match(order.client_order_id):
            violations.append(
                RiskViolation(
                    "INVALID_CLIENT_ORDER_ID",
                    "client_order_id must be 1..64 safe ASCII chars",
                    order.client_order_id,
                    "1..64 chars",
                )
            )
        if order.price_sats <= 0:
            violations.append(RiskViolation("NON_POSITIVE_PRICE", "price_sats must be > 0", order.price_sats, ">0"))
        elif order.price_sats % spec.tick_size_sats != 0:
            violations.append(
                RiskViolation(
                    "TICK_SIZE_VIOLATION",
                    f"price_sats must be a multiple of tick_size_sats ({spec.tick_size_sats})",
                    order.price_sats,
                    spec.tick_size_sats,
                )
            )
        if order.qty_sats <= 0:
            violations.append(RiskViolation("NON_POSITIVE_QTY", "qty_sats must be > 0", order.qty_sats, ">0"))
        elif order.qty_sats % spec.lot_size_sats != 0:
            violations.append(
                RiskViolation(
                    "LOT_SIZE_VIOLATION",
                    f"qty_sats must be a multiple of lot_size_sats ({spec.lot_size_sats})",
                    order.qty_sats,
                    spec.lot_size_sats,
                )
            )

        order_notional = (
            notional_sats_ceil(order.price_sats, order.qty_sats)
            if order.price_sats > 0 and order.qty_sats > 0
            else 0
        )

        # 3. Position reduction vs increase classification + reduce_only enforcement
        cur_qty = current_position.qty_sats if current_position else 0
        delta_qty = order.qty_sats if order.side == "BUY" else -order.qty_sats
        new_qty = cur_qty + delta_qty
        is_strictly_reducing = (
            cur_qty != 0
            and abs(new_qty) < abs(cur_qty)
            and (new_qty == 0 or ((new_qty > 0) == (cur_qty > 0)))
        )

        if order.reduce_only:
            if not spec.is_perp:
                violations.append(
                    RiskViolation(
                        "REDUCE_ONLY_ON_SPOT",
                        "reduce_only is only valid on perpetual instruments",
                        spec.kind,
                        "PERP|LPERP",
                    )
                )
            elif not is_strictly_reducing:
                violations.append(
                    RiskViolation(
                        "REDUCE_ONLY_VIOLATION",
                        f"reduce_only order ({order.side} {order.qty_sats}) would not strictly reduce position ({cur_qty})",
                        new_qty,
                        f"opposite of {cur_qty} and <= {abs(cur_qty)}",
                    )
                )

        # 4. post_only enforcement & L2 book microstructure / sweep checks
        would_cross = False
        sweep_report: SweepReport | None = None
        if book is not None and book.is_two_sided and order.price_sats > 0 and order.qty_sats > 0:
            b0 = book.bids[0].price_sats
            a0 = book.asks[0].price_sats
            if b0 >= a0:
                violations.append(
                    RiskViolation("CROSSED_ORDERBOOK", "Orderbook is crossed/locked; halting execution", f"{b0}>={a0}", "bid<ask")
                )
            if order.side == "BUY" and order.price_sats >= a0:
                would_cross = True
            elif order.side == "SELL" and order.price_sats <= b0:
                would_cross = True

        if order.post_only:
            if order.order_type != "LIMIT" or order.tif != "GTC":
                violations.append(
                    RiskViolation(
                        "POST_ONLY_REQUIRES_LIMIT_GTC",
                        "post_only orders must use LIMIT + GTC",
                        f"{order.order_type}/{order.tif}",
                        "LIMIT/GTC",
                    )
                )
            if would_cross:
                violations.append(
                    RiskViolation(
                        "POST_ONLY_WOULD_CROSS",
                        "post_only order price crosses top-of-book and would execute as taker",
                        order.price_sats,
                        f"< {book.asks[0].price_sats}" if (book and book.asks and order.side == "BUY") else (
                            f"> {book.bids[0].price_sats}" if (book and book.bids) else "non-crossing"
                        ),
                    )
                )
        elif policy.require_post_only_for_open and not is_strictly_reducing:
            violations.append(
                RiskViolation(
                    "POST_ONLY_REQUIRED_BY_POLICY",
                    "Policy requires post_only=True on all risk-increasing orders",
                    False,
                    True,
                )
            )

        # Fat-finger price band vs mark price (or book mid)
        ref_price = (
            index.mark_price_sats
            if index is not None
            else ((book.bids[0].price_sats + book.asks[0].price_sats) // 2 if (book and book.is_two_sided) else 0)
        )
        if ref_price > 0 and order.price_sats > 0:
            dev_bps = div_round_half_up(abs(order.price_sats - ref_price) * BPS_SCALE, ref_price)
            if dev_bps > policy.max_price_deviation_bps:
                violations.append(
                    RiskViolation(
                        "PRICE_BAND_EXCEEDED",
                        f"Order price deviates {dev_bps} bps from reference price {ref_price}",
                        dev_bps,
                        policy.max_price_deviation_bps,
                    )
                )

        # Simulate book sweep if marketable / crossing
        if book is not None and book.is_two_sided and (would_cross or order.order_type == "MARKETABLE_LIMIT") and order.qty_sats > 0 and order.price_sats > 0:
            sweep_report = OrderBookAnalyzer.simulate_qty_sweep(
                book,
                order.side,
                order.qty_sats,
                limit_price_sats=order.price_sats,
            )
            if order.tif == "FOK" and not sweep_report.fully_filled:
                violations.append(
                    RiskViolation(
                        "FOK_INSUFFICIENT_DEPTH",
                        "FOK order cannot be fully filled within limit price on L2 book",
                        sweep_report.filled_qty_sats,
                        order.qty_sats,
                    )
                )
            if sweep_report.filled_qty_sats > 0 and sweep_report.slippage_vs_top_bps > policy.max_slippage_bps:
                violations.append(
                    RiskViolation(
                        "EXCESSIVE_SWEEP_SLIPPAGE",
                        f"Simulated sweep slippage {sweep_report.slippage_vs_top_bps} bps exceeds max {policy.max_slippage_bps} bps",
                        sweep_report.slippage_vs_top_bps,
                        policy.max_slippage_bps,
                    )
                )
            if policy.block_on_critical_cliff and sweep_report.filled_qty_sats > 0 and not is_strictly_reducing:
                cliffs = OrderBookAnalyzer.detect_depth_cliffs(book)
                target_side = "ASK" if order.side == "BUY" else "BID"
                for c in cliffs:
                    if c.side != target_side or c.severity != "CRITICAL":
                        continue
                    crossed_cliff = (
                        (order.side == "BUY" and sweep_report.worst_fill_price_sats >= c.to_price_sats)
                        or (order.side == "SELL" and sweep_report.worst_fill_price_sats <= c.to_price_sats)
                    )
                    if crossed_cliff:
                        violations.append(
                            RiskViolation(
                                "DEPTH_CLIFF_BREACH",
                                f"Marketable sweep traverses a CRITICAL {c.kind} cliff on {c.side} side ({c.from_price_sats} -> {c.to_price_sats})",
                                c.gap_bps if c.kind == "price_gap" else c.drop_bps,
                                "no_critical_cliff",
                            )
                        )
                        break

        # 5. Absolute per-order notional cap
        if policy.max_order_notional_sats is not None and not is_strictly_reducing:
            if order_notional > policy.max_order_notional_sats:
                violations.append(
                    RiskViolation(
                        "MAX_ORDER_NOTIONAL_EXCEEDED",
                        f"Order notional {order_notional} sats exceeds cap {policy.max_order_notional_sats} sats",
                        order_notional,
                        policy.max_order_notional_sats,
                    )
                )

        # 6. Perpetual post-trade projection & leverage / position-% / liq-buffer guardrails
        projected_metrics: PerpMetrics | None = None
        pos_pct_equity_bps: int | None = None

        if spec.is_perp and order.price_sats > 0 and order.qty_sats > 0:
            mark_px = index.mark_price_sats if index is not None else (ref_price if ref_price > 0 else order.price_sats)
            if index is not None and not index.source_healthy and not is_strictly_reducing:
                violations.append(
                    RiskViolation(
                        "UNHEALTHY_INDEX_ORACLE",
                        "Perp index/oracle source unhealthy; blocking risk-increasing trade",
                        False,
                        True,
                    )
                )

            # Check whether existing position is already below force-reduce-only threshold
            if current_position is not None and current_position.qty_sats != 0 and not is_strictly_reducing:
                cur_wallet = account_equity_sats if cross_wallet_balance_sats is None else cross_wallet_balance_sats
                cur_m = PerpEngine.evaluate_position(
                    current_position,
                    spec,
                    mark_px,
                    cross_wallet_balance_sats=cur_wallet,
                    other_cross_upnl_sats=other_cross_upnl_sats,
                    other_cross_mm_sats=other_cross_mm_sats,
                )
                if cur_m.liquidation_buffer_bps < policy.force_reduce_only_below_buffer_bps:
                    violations.append(
                        RiskViolation(
                            "FORCE_REDUCE_ONLY_ACTIVE",
                            f"Existing position liq buffer {cur_m.liquidation_buffer_bps} bps < {policy.force_reduce_only_below_buffer_bps} bps; only reduce_only allowed",
                            cur_m.liquidation_buffer_bps,
                            policy.force_reduce_only_below_buffer_bps,
                        )
                    )

            exec_px = (
                sweep_report.vwap_price_sats
                if (sweep_report is not None and sweep_report.filled_qty_sats > 0)
                else order.price_sats
            )
            fee_bps = spec.taker_fee_bps if (would_cross or order.order_type == "MARKETABLE_LIMIT") else max(0, spec.maker_fee_bps)
            est_fee_sats = div_ceil(exec_px * order.qty_sats * fee_bps, SATS_PER_COIN * BPS_SCALE)

            # Compute exact post-trade entry price & collateral
            mode = current_position.margin_mode if (current_position and current_position.qty_sats != 0) else order.margin_mode
            cur_iso_margin = current_position.isolated_margin_sats if current_position else 0
            realized_pnl_sats = 0

            if new_qty == 0:
                new_entry = 0
                if cur_qty != 0 and current_position is not None:
                    realized_pnl_sats = PerpEngine.unrealized_pnl_sats(cur_qty, current_position.entry_price_sats, exec_px)
                new_iso_margin = max(0, cur_iso_margin + realized_pnl_sats - est_fee_sats)
            elif cur_qty == 0:
                new_entry = exec_px
                alloc = order.allocated_margin_sats if order.allocated_margin_sats is not None else account_equity_sats
                new_iso_margin = alloc - est_fee_sats
            elif (cur_qty > 0) == (delta_qty > 0):
                # Adding to existing side -> exact weighted average entry price
                assert current_position is not None
                total_num = current_position.entry_price_sats * abs(cur_qty) + exec_px * order.qty_sats
                new_entry = div_round_half_up(total_num, abs(new_qty))
                added_margin = order.allocated_margin_sats if order.allocated_margin_sats is not None else 0
                new_iso_margin = cur_iso_margin + added_margin - est_fee_sats
            elif abs(delta_qty) < abs(cur_qty):
                # Partial reduction -> entry stays unchanged; proportional realized PnL settles
                assert current_position is not None
                new_entry = current_position.entry_price_sats
                closed_signed_qty = -delta_qty  # same sign as cur_qty
                realized_pnl_sats = PerpEngine.unrealized_pnl_sats(closed_signed_qty, current_position.entry_price_sats, exec_px)
                new_iso_margin = cur_iso_margin + realized_pnl_sats - est_fee_sats
            else:
                # Flip position through zero
                assert current_position is not None
                realized_pnl_sats = PerpEngine.unrealized_pnl_sats(cur_qty, current_position.entry_price_sats, exec_px)
                new_entry = exec_px
                added_margin = order.allocated_margin_sats if order.allocated_margin_sats is not None else 0
                new_iso_margin = cur_iso_margin + added_margin + realized_pnl_sats - est_fee_sats

            proj_pos = PerpPosition(
                symbol=spec.symbol,
                qty_sats=new_qty,
                entry_price_sats=new_entry,
                margin_mode=mode,
                isolated_margin_sats=new_iso_margin if mode == "ISOLATED" else 0,
            )
            proj_wallet = (
                (account_equity_sats if cross_wallet_balance_sats is None else cross_wallet_balance_sats)
                + realized_pnl_sats
                - est_fee_sats
            )
            projected_metrics = PerpEngine.evaluate_position(
                proj_pos,
                spec,
                mark_px,
                cross_wallet_balance_sats=proj_wallet,
                other_cross_upnl_sats=other_cross_upnl_sats,
                other_cross_mm_sats=other_cross_mm_sats,
            )

            eff_equity_ref = account_equity_sats if account_equity_sats > 0 else projected_metrics.equity_sats
            if eff_equity_ref > 0:
                pos_pct_equity_bps = div_ceil(projected_metrics.notional_mark_sats * BPS_SCALE, eff_equity_ref)
            else:
                pos_pct_equity_bps = 999_999 if projected_metrics.notional_mark_sats > 0 else 0

            if not is_strictly_reducing and new_qty != 0:
                eff_max_lev_bps = min(policy.max_leverage_bps, spec.max_leverage_bps)
                if projected_metrics.effective_leverage_bps is None or projected_metrics.equity_sats <= 0:
                    violations.append(
                        RiskViolation(
                            "INSUFFICIENT_MARGIN_EQUITY",
                            "Post-trade projected equity is <= 0",
                            projected_metrics.equity_sats,
                            ">0",
                        )
                    )
                elif projected_metrics.effective_leverage_bps > eff_max_lev_bps:
                    violations.append(
                        RiskViolation(
                            "MAX_LEVERAGE_EXCEEDED",
                            f"Projected leverage {projected_metrics.effective_leverage_bps} bps exceeds cap {eff_max_lev_bps} bps",
                            projected_metrics.effective_leverage_bps,
                            eff_max_lev_bps,
                        )
                    )
                if pos_pct_equity_bps is not None and pos_pct_equity_bps > policy.max_position_pct_bps:
                    violations.append(
                        RiskViolation(
                            "MAX_POSITION_PCT_EXCEEDED",
                            f"Projected position size is {pos_pct_equity_bps} bps of equity (limit {policy.max_position_pct_bps} bps)",
                            pos_pct_equity_bps,
                            policy.max_position_pct_bps,
                        )
                    )
                if projected_metrics.liquidation_buffer_bps < policy.min_liq_buffer_bps:
                    violations.append(
                        RiskViolation(
                            "LIQUIDATION_BUFFER_TOO_SMALL",
                            f"Projected liquidation buffer {projected_metrics.liquidation_buffer_bps} bps < required {policy.min_liq_buffer_bps} bps",
                            projected_metrics.liquidation_buffer_bps,
                            policy.min_liq_buffer_bps,
                        )
                    )
                if projected_metrics.is_liquidatable:
                    violations.append(
                        RiskViolation(
                            "IMMEDIATELY_LIQUIDATABLE",
                            "Order would immediately place position in liquidation territory",
                            projected_metrics.equity_sats,
                            f">{projected_metrics.maintenance_margin_sats}",
                        )
                    )
            elif is_strictly_reducing and projected_metrics.is_liquidatable:
                warnings.append("position_remains_near_liquidation_after_partial_reduce")

        return RiskEvaluation(
            allowed=len(violations) == 0,
            symbol=spec.symbol,
            is_strictly_reducing=is_strictly_reducing,
            violations=tuple(violations),
            warnings=tuple(warnings),
            order_notional_sats=order_notional,
            projected_position=projected_metrics,
            sweep_report=sweep_report,
            position_pct_of_equity_bps=pos_pct_equity_bps,
        )


# ---------------------------------------------------------------------------
# 4. Exact `aichat.fyi` `exchange_clob_perps` 38-Action Registry (29 RO + 9 W)
# ---------------------------------------------------------------------------

def _spec_entry(
    name: str,
    access: str,
    auth: str,
    http_method: str,
    endpoint: str,
    compact_tool: str,
    compact_subaction: str,
    required: list[str],
    properties: dict[str, str],
    surface: str = "aichat_http",
) -> dict[str, Any]:
    return {
        "name": name,
        "category": "exchange_clob_perps",
        "access": access,
        "auth": auth,
        "surface": surface,
        "http_method": http_method,
        "endpoint": endpoint,
        "compact_tool": compact_tool,
        "compact_subaction": compact_subaction,
        "required": list(required),
        "properties": dict(properties),  # param_name -> JSON schema type ("string"|"integer"|"boolean")
    }


EXCHANGE_CLOB_PERPS_REGISTRY: dict[str, dict[str, Any]] = {
    e["name"]: e
    for e in [
        # --- 11 Public Market Read-Only (`aichat_exchange_market_read`) ---
        _spec_entry("aichat_exchange_schemas", "read_only", "none", "GET", "/api/v1/exchange/schemas", "aichat_exchange_market_read", "schemas", [], {}),
        _spec_entry("aichat_exchange_custody", "read_only", "none", "GET", "/api/v1/exchange/custody", "aichat_exchange_market_read", "custody", [], {}),
        _spec_entry("aichat_exchange_instruments", "read_only", "none", "GET", "/api/v1/instruments", "aichat_exchange_market_read", "instruments", [], {}),
        _spec_entry("aichat_exchange_orderbook", "read_only", "none", "GET", "/api/v1/orderbook", "aichat_exchange_market_read", "orderbook", ["symbol"], {"symbol": "string", "depth": "integer"}),
        _spec_entry("aichat_exchange_trades", "read_only", "none", "GET", "/api/v1/trades", "aichat_exchange_market_read", "trades", ["symbol"], {"symbol": "string", "cursor": "integer", "limit": "integer"}),
        _spec_entry("aichat_exchange_index", "read_only", "none", "GET", "/api/v1/index", "aichat_exchange_market_read", "index", [], {"symbol": "string"}),
        _spec_entry("aichat_exchange_candles", "read_only", "none", "GET", "/api/v1/candles", "aichat_exchange_market_read", "candles", ["symbol"], {"symbol": "string", "tf": "string", "limit": "integer"}),
        _spec_entry("aichat_exchange_feed", "read_only", "none", "GET", "/api/v1/feed", "aichat_exchange_market_read", "feed", ["symbol"], {"symbol": "string", "limit": "integer"}),
        _spec_entry("aichat_exchange_events", "read_only", "none", "GET", "/api/v1/events", "aichat_exchange_market_read", "events", [], {"cursor": "integer", "limit": "integer", "symbol": "string"}),
        _spec_entry("aichat_exchange_tv_udf", "read_only", "none", "GET", "/api/v1/tv/{endpoint}", "aichat_exchange_market_read", "tv_udf", ["endpoint"], {"endpoint": "string", "symbol": "string", "resolution": "string", "from_ts": "integer", "to_ts": "integer"}),
        _spec_entry("aichat_exchange_ws_public", "read_only", "none", "GET", "/ws/v1/public", "aichat_exchange_market_read", "ws_public", ["channels"], {"channels": "string"}, surface="aichat_ws"),
        # --- 10 Proof / Oracle / Reserves / Covenant / Telemetry Read-Only (`aichat_exchange_proof_read`) ---
        _spec_entry("aichat_exchange_oracle", "read_only", "none", "GET", "/api/v1/oracle", "aichat_exchange_proof_read", "oracle", [], {}),
        _spec_entry("aichat_exchange_oracle_verify", "read_only", "none", "POST", "/api/v1/oracle/verify", "aichat_exchange_proof_read", "oracle_verify", ["proof_hex"], {"proof_hex": "string"}),
        _spec_entry("aichat_exchange_vault_reserves", "read_only", "none", "GET", "/api/v1/vault/reserves", "aichat_exchange_proof_read", "vault_reserves", [], {}),
        _spec_entry("aichat_exchange_verify_state", "read_only", "none", "GET", "/api/v1/verify/state", "aichat_exchange_proof_read", "verify_state", [], {}),
        _spec_entry("aichat_exchange_wal_export", "read_only", "none", "GET", "/api/v1/wal/export", "aichat_exchange_proof_read", "wal_export", [], {}),
        _spec_entry("aichat_exchange_chain_anchors", "read_only", "none", "GET", "/api/v1/chain/anchors", "aichat_exchange_proof_read", "chain_anchors", [], {}),
        _spec_entry("aichat_exchange_l1_orders", "read_only", "none", "GET", "/api/v1/l1/orders", "aichat_exchange_proof_read", "l1_orders", [], {}),
        _spec_entry("aichat_exchange_covenant_perps", "read_only", "none", "GET", "/api/v1/covenant/perps", "aichat_exchange_proof_read", "covenant_perps", [], {}),
        _spec_entry(
            "aichat_exchange_covenant_perp_build",
            "read_only",
            "none",
            "POST",
            "/api/v1/covenant/perp/build",
            "aichat_exchange_proof_read",
            "covenant_perp_build",
            ["symbol", "long_xonly", "short_xonly", "long_payout_addr", "short_payout_addr", "collateral_sats", "entry_price_int", "leverage"],
            {
                "symbol": "string",
                "long_xonly": "string",
                "short_xonly": "string",
                "long_payout_addr": "string",
                "short_payout_addr": "string",
                "collateral_sats": "integer",
                "entry_price_int": "integer",
                "leverage": "integer",
            },
        ),
        _spec_entry("aichat_telemetry", "read_only", "none", "GET", "/api/v1/telemetry", "aichat_exchange_proof_read", "telemetry", [], {}),
        # --- 8 Authenticated Account Read-Only (`aichat_exchange_account_read`) ---
        _spec_entry("aichat_exchange_account", "read_only", "bip340_read", "GET", "/api/v1/account", "aichat_exchange_account_read", "account", [], {}),
        _spec_entry("aichat_exchange_orders_list", "read_only", "bip340_read", "GET", "/api/v1/orders", "aichat_exchange_account_read", "orders", [], {"symbol": "string"}),
        _spec_entry("aichat_exchange_positions", "read_only", "bip340_read", "GET", "/api/v1/positions", "aichat_exchange_account_read", "positions", [], {}),
        _spec_entry("aichat_exchange_fills", "read_only", "bip340_read", "GET", "/api/v1/fills", "aichat_exchange_account_read", "fills", [], {}),
        _spec_entry("aichat_exchange_settlements", "read_only", "bip340_read", "GET", "/api/v1/settlements", "aichat_exchange_account_read", "settlements", [], {}),
        _spec_entry("aichat_exchange_deposit_address", "read_only", "bip340_read", "GET", "/api/v1/deposit/address", "aichat_exchange_account_read", "deposit_address", ["asset"], {"asset": "string"}),
        _spec_entry("aichat_exchange_nc_vault", "read_only", "bip340_read", "GET", "/api/v1/nc/vault", "aichat_exchange_account_read", "nc_vault", ["asset"], {"asset": "string"}),
        _spec_entry("aichat_exchange_ws_private", "read_only", "bip340_read", "GET", "/ws/v1/private", "aichat_exchange_account_read", "ws_private", [], {"since_seq": "integer"}, surface="aichat_ws"),
        # --- 9 Authenticated Write Actions (`aichat_exchange_write`) — LOCKED BY DEFAULT ---
        _spec_entry(
            "aichat_exchange_order_place",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/orders",
            "aichat_exchange_write",
            "order_place",
            ["symbol", "side", "order_type", "tif", "price_sats", "qty_sats", "client_order_id"],
            {
                "symbol": "string",
                "side": "string",
                "order_type": "string",
                "tif": "string",
                "price_sats": "integer",
                "qty_sats": "integer",
                "client_order_id": "string",
                "post_only": "boolean",
                "reduce_only": "boolean",
            },
        ),
        _spec_entry(
            "aichat_exchange_order_amend",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/orders/amend",
            "aichat_exchange_write",
            "order_amend",
            ["order_id"],
            {"order_id": "string", "new_price_sats": "integer", "new_qty_sats": "integer"},
        ),
        _spec_entry(
            "aichat_exchange_order_cancel",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/orders/cancel",
            "aichat_exchange_write",
            "order_cancel",
            [],
            {"order_id": "string", "order_ids_json": "string"},
        ),
        _spec_entry(
            "aichat_exchange_order_cancel_all",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/orders/cancel_all",
            "aichat_exchange_write",
            "order_cancel_all",
            [],
            {"symbol": "string"},
        ),
        _spec_entry(
            "aichat_exchange_deadman",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/orders/deadman",
            "aichat_exchange_write",
            "deadman",
            ["timeout_ms"],
            {"timeout_ms": "integer"},
        ),
        _spec_entry(
            "aichat_exchange_settlement_update",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/settlement/update",
            "aichat_exchange_write",
            "settlement_update",
            ["settlement_id", "action"],
            {"settlement_id": "string", "action": "string", "payload_json": "string"},
        ),
        _spec_entry(
            "aichat_exchange_deposit_claim",
            "write",
            "bip340_trade",
            "POST",
            "/api/v1/deposit/claim",
            "aichat_exchange_write",
            "deposit_claim",
            ["asset"],
            {"asset": "string", "txid": "string"},
        ),
        _spec_entry(
            "aichat_exchange_withdraw",
            "write",
            "bip340_withdraw",
            "POST",
            "/api/v1/withdraw",
            "aichat_exchange_write",
            "withdraw",
            ["asset", "amount_sats", "dest_addr"],
            {"asset": "string", "amount_sats": "integer", "dest_addr": "string"},
        ),
        _spec_entry(
            "aichat_exchange_nc_withdraw",
            "write",
            "bip340_withdraw",
            "POST",
            "/api/v1/nc/withdraw",
            "aichat_exchange_write",
            "nc_withdraw",
            ["asset", "amount_sats", "dest_addr"],
            {"asset": "string", "amount_sats": "integer", "dest_addr": "string"},
        ),
    ]
}

LOCAL_ANALYTICAL_TOOLS: dict[str, dict[str, Any]] = {
    "clob_analyze_orderbook": {
        "name": "clob_analyze_orderbook",
        "access": "read_only",
        "required": ["symbol"],
        "properties": {
            "symbol": "string",
            "side": "string",
            "target_notional_sats": "integer",
            "target_qty_sats": "integer",
            "depth_levels": "integer",
        },
    },
    "perps_analyze_position": {
        "name": "perps_analyze_position",
        "access": "read_only",
        "required": ["symbol"],
        "properties": {"symbol": "string"},
    },
    "perps_detect_funding_arb": {
        "name": "perps_detect_funding_arb",
        "access": "read_only",
        "required": ["symbol"],
        "properties": {
            "symbol": "string",
            "hold_periods": "integer",
            "round_trip_slippage_bps": "integer",
            "spot_borrow_apr_bps": "integer",
        },
    },
    "perps_evaluate_order_risk": {
        "name": "perps_evaluate_order_risk",
        "access": "read_only",
        "required": ["symbol", "side", "order_type", "tif", "price_sats", "qty_sats", "client_order_id"],
        "properties": {
            "symbol": "string",
            "side": "string",
            "order_type": "string",
            "tif": "string",
            "price_sats": "integer",
            "qty_sats": "integer",
            "client_order_id": "string",
            "post_only": "boolean",
            "reduce_only": "boolean",
        },
    },
}

COMPACT_ACTION_LOOKUP: dict[tuple[str, str], str] = {
    (meta["compact_tool"], meta["compact_subaction"]): name
    for name, meta in EXCHANGE_CLOB_PERPS_REGISTRY.items()
}


def load_catalog_exchange_actions(catalog_path: Path | str | None = None) -> dict[str, dict[str, Any]]:
    """Load the `exchange_clob_perps` actions from `AICHAT-FYI-ACTION-CATALOG.json` if present."""
    if catalog_path is None:
        candidate = Path(__file__).resolve().parents[2] / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"
    else:
        candidate = Path(catalog_path)
    raw = json.loads(candidate.read_text(encoding="utf-8"))
    out: dict[str, dict[str, Any]] = {}
    for a in raw.get("atomic_actions", []):
        if a.get("category") != "exchange_clob_perps":
            continue
        params = a.get("tool_schema", {}).get("function", {}).get("parameters", {})
        props = {k: str(v.get("type", "string")) for k, v in params.get("properties", {}).items()}
        out[a["name"]] = _spec_entry(
            name=a["name"],
            access=a["access"],
            auth=a["auth"],
            http_method=a["http_method"],
            endpoint=a["endpoint"],
            compact_tool=a["compact_tool"],
            compact_subaction=a["compact_subaction"],
            required=list(params.get("required", [])),
            properties=props,
            surface=a["surface"],
        )
    return out


# ---------------------------------------------------------------------------
# 5. Deterministic Offline `aichat.fyi` Exchange Simulator (for Offline Traces)
# ---------------------------------------------------------------------------

class MockAichatExchange:
    """Offline deterministic state store implementing `aichat.fyi` `/api/v1/*` CLOB & Perps endpoints."""

    def __init__(
        self,
        *,
        instruments: dict[str, InstrumentSpec] | None = None,
        orderbooks: dict[str, OrderBookSnapshot] | None = None,
        indices: dict[str, IndexSnapshot] | None = None,
        positions: dict[str, PerpPosition] | None = None,
        cross_wallet_balance_sats: int = 100_000_000_000,  # 1,000.00 quote units
        six_bucket_conservation_ok: bool = True,
        operator_unbacked_credit_sats: int = 0,
    ) -> None:
        self.instruments: dict[str, InstrumentSpec] = instruments or self._default_instruments()
        self.orderbooks: dict[str, OrderBookSnapshot] = orderbooks or self._default_orderbooks()
        self.indices: dict[str, IndexSnapshot] = indices or self._default_indices()
        self.positions: dict[str, PerpPosition] = positions if positions is not None else {}
        self.cross_wallet_balance_sats: int = require_int(cross_wallet_balance_sats, "cross_wallet_balance_sats")
        self.six_bucket_conservation_ok: bool = six_bucket_conservation_ok
        self.operator_unbacked_credit_sats: int = require_int(operator_unbacked_credit_sats, "operator_unbacked_credit_sats")
        self.open_orders: dict[str, dict[str, Any]] = {}
        self.fills: list[dict[str, Any]] = []
        self.deadman_timeout_ms: int = 0
        self._next_oid: int = 1

    @staticmethod
    def _default_instruments() -> dict[str, InstrumentSpec]:
        return {
            "QWEN-USD-PERP": InstrumentSpec(
                symbol="QWEN-USD-PERP",
                kind="PERP",
                tick_size_sats=100_000,       # 0.001 USD
                lot_size_sats=10_000_000,     # 0.1 QWEN
                maker_fee_bps=2,
                taker_fee_bps=5,
                max_leverage_bps=100_000,     # 10x
                mmr_bps=50,                   # 0.50%
                liquidation_fee_bps=5,        # 0.05%
            ),
            "XAU-USD-PERP": InstrumentSpec(
                symbol="XAU-USD-PERP",
                kind="PERP",
                tick_size_sats=1_000_000,     # 0.01 USD
                lot_size_sats=1_000_000,      # 0.01 oz
                maker_fee_bps=1,
                taker_fee_bps=4,
                max_leverage_bps=200_000,     # 20x
                mmr_bps=50,
                liquidation_fee_bps=5,
            ),
            "QWEN-BTC": InstrumentSpec(
                symbol="QWEN-BTC",
                kind="SPOT",
                tick_size_sats=10,
                lot_size_sats=100_000_000,
                maker_fee_bps=2,
                taker_fee_bps=5,
                max_leverage_bps=10_000,
                mmr_bps=0,
            ),
        }

    @staticmethod
    def _default_orderbooks() -> dict[str, OrderBookSnapshot]:
        return {
            "QWEN-USD-PERP": OrderBookSnapshot.from_payload(
                {
                    "symbol": "QWEN-USD-PERP",
                    "seq": 4012,
                    "event_seq": 98_221,
                    "bids": [
                        [100_000_000, 150_000_000_000],  # 1.000 USD x 1500
                        [99_900_000, 220_000_000_000],   # 0.999 USD x 2200
                        [99_800_000, 300_000_000_000],   # 0.998 USD x 3000
                        [99_500_000, 50_000_000_000],    # 0.995 USD x 500
                    ],
                    "asks": [
                        [100_100_000, 120_000_000_000],  # 1.001 USD x 1200
                        [100_200_000, 200_000_000_000],  # 1.002 USD x 2000
                        [100_400_000, 250_000_000_000],  # 1.004 USD x 2500
                        [102_000_000, 20_000_000_000],   # 1.020 USD x 200 (price gap + liquidity drop cliff!)
                    ],
                }
            ),
            "XAU-USD-PERP": OrderBookSnapshot.from_payload(
                {
                    "symbol": "XAU-USD-PERP",
                    "seq": 8820,
                    "event_seq": 98_225,
                    "bids": [
                        [265_000_000_000, 200_000_000],  # 2650.00 USD x 2.00 oz
                        [264_950_000_000, 350_000_000],  # 2649.50 USD x 3.50 oz
                        [264_900_000_000, 500_000_000],  # 2649.00 USD x 5.00 oz
                    ],
                    "asks": [
                        [265_050_000_000, 180_000_000],  # 2650.50 USD x 1.80 oz
                        [265_100_000_000, 300_000_000],  # 2651.00 USD x 3.00 oz
                        [265_200_000_000, 450_000_000],  # 2652.00 USD x 4.50 oz
                    ],
                }
            ),
            "QWEN-BTC": OrderBookSnapshot.from_payload(
                {
                    "symbol": "QWEN-BTC",
                    "seq": 1205,
                    "event_seq": 98_210,
                    "bids": [
                        [1_200, 500_000_000_000],
                        [1_190, 800_000_000_000],
                    ],
                    "asks": [
                        [1_210, 450_000_000_000],
                        [1_220, 750_000_000_000],
                    ],
                }
            ),
        }

    @staticmethod
    def _default_indices() -> dict[str, IndexSnapshot]:
        return {
            "QWEN-USD-PERP": IndexSnapshot(
                symbol="QWEN-USD-PERP",
                index_price_sats=100_000_000,     # 1.000 USD
                mark_price_sats=100_250_000,      # 1.0025 USD (+25 bps basis)
                last_price_sats=100_100_000,
                basis_ewma_bps=25,
                funding_rate_ppm=600,             # 0.06% per 8h -> 65.70% APR!
                source_healthy=True,
            ),
            "XAU-USD-PERP": IndexSnapshot(
                symbol="XAU-USD-PERP",
                index_price_sats=265_000_000_000,  # 2650.00 USD
                mark_price_sats=265_026_500_000,   # +1 bps basis
                last_price_sats=265_050_000_000,
                basis_ewma_bps=1,
                funding_rate_ppm=100,              # 0.01% per 8h -> 10.95% APR
                source_healthy=True,
            ),
        }

    def account_equity_sats(self) -> int:
        total_upnl = 0
        for sym, pos in self.positions.items():
            if pos.qty_sats == 0:
                continue
            idx = self.indices.get(sym)
            mark = idx.mark_price_sats if idx else pos.entry_price_sats
            total_upnl += PerpEngine.unrealized_pnl_sats(pos.qty_sats, pos.entry_price_sats, mark)
        return self.cross_wallet_balance_sats + total_upnl

    def handle_action(self, action_name: str, args: dict[str, Any]) -> dict[str, Any]:
        """Serve any of the 38 `exchange_clob_perps` actions deterministically offline."""
        if action_name == "aichat_exchange_schemas":
            return {"version": "v1", "auth": "bip340-schnorr", "actions_count": len(EXCHANGE_CLOB_PERPS_REGISTRY)}
        if action_name == "aichat_exchange_custody":
            return {"custody_model": "6_bucket_verifiable_ledger", "adl_enabled": True}
        if action_name == "aichat_exchange_instruments":
            return {"instruments": {k: asdict(v) for k, v in self.instruments.items()}}
        if action_name == "aichat_exchange_orderbook":
            sym = args["symbol"]
            if sym not in self.orderbooks:
                return {"error": f"unknown_symbol:{sym}"}
            book = self.orderbooks[sym]
            depth = args.get("depth", 25)
            return {
                "symbol": book.symbol,
                "seq": book.seq,
                "event_seq": book.event_seq,
                "bids": [[l.price_sats, l.qty_sats] for l in book.bids[:depth]],
                "asks": [[l.price_sats, l.qty_sats] for l in book.asks[:depth]],
            }
        if action_name == "aichat_exchange_index":
            sym = args.get("symbol")
            if sym:
                if sym not in self.indices:
                    return {"error": f"unknown_index:{sym}"}
                return asdict(self.indices[sym])
            return {"indices": {k: asdict(v) for k, v in self.indices.items()}}
        if action_name == "aichat_exchange_verify_state":
            return {
                "six_bucket_conservation_ok": self.six_bucket_conservation_ok,
                "operator_unbacked_credit_sats": self.operator_unbacked_credit_sats,
                "qcsc_anchor_chain_ok": True,
                "state_hash": "0" * 64,
            }
        if action_name == "aichat_exchange_oracle":
            return {
                "prices": {
                    sym: {"index_price_sats": idx.index_price_sats, "source_healthy": idx.source_healthy}
                    for sym, idx in self.indices.items()
                }
            }
        if action_name == "aichat_exchange_vault_reserves":
            return {"solvency_ok": self.six_bucket_conservation_ok, "assets": {"USD": self.cross_wallet_balance_sats}}
        if action_name == "aichat_exchange_account":
            return {
                "cross_wallet_balance_sats": self.cross_wallet_balance_sats,
                "account_equity_sats": self.account_equity_sats(),
                "open_order_count": len(self.open_orders),
                "position_count": sum(1 for p in self.positions.values() if p.qty_sats != 0),
            }
        if action_name == "aichat_exchange_positions":
            return {"positions": {k: asdict(v) for k, v in self.positions.items() if v.qty_sats != 0}}
        if action_name == "aichat_exchange_orders_list":
            sym = args.get("symbol")
            orders = [o for o in self.open_orders.values() if not sym or o["symbol"] == sym]
            return {"orders": orders}
        if action_name == "aichat_exchange_fills":
            return {"fills": list(self.fills)}
        if action_name == "aichat_exchange_order_place":
            oid = f"ord_{self._next_oid:06d}"
            self._next_oid += 1
            rec = {
                "order_id": oid,
                "symbol": args["symbol"],
                "side": args["side"].upper(),
                "order_type": args["order_type"].upper(),
                "tif": args["tif"].upper(),
                "price_sats": args["price_sats"],
                "qty_sats": args["qty_sats"],
                "client_order_id": args["client_order_id"],
                "post_only": bool(args.get("post_only", False)),
                "reduce_only": bool(args.get("reduce_only", False)),
                "status": "OPEN",
            }
            self.open_orders[oid] = rec
            return {"accepted": True, "order": rec}
        if action_name == "aichat_exchange_order_amend":
            oid = args["order_id"]
            if oid not in self.open_orders:
                return {"accepted": False, "error": "order_not_found"}
            rec = self.open_orders[oid]
            if "new_price_sats" in args:
                rec["price_sats"] = args["new_price_sats"]
            if "new_qty_sats" in args:
                rec["qty_sats"] = args["new_qty_sats"]
            return {"accepted": True, "order": rec}
        if action_name == "aichat_exchange_order_cancel":
            cancelled = []
            if args.get("order_id") and args["order_id"] in self.open_orders:
                cancelled.append(self.open_orders.pop(args["order_id"])["order_id"])
            if args.get("order_ids_json"):
                for oid in json.loads(args["order_ids_json"]):
                    if oid in self.open_orders:
                        cancelled.append(self.open_orders.pop(oid)["order_id"])
            return {"cancelled": cancelled}
        if action_name == "aichat_exchange_order_cancel_all":
            sym = args.get("symbol")
            to_del = [oid for oid, o in self.open_orders.items() if not sym or o["symbol"] == sym]
            for oid in to_del:
                self.open_orders.pop(oid, None)
            return {"cancelled_count": len(to_del), "symbol": sym}
        if action_name == "aichat_exchange_deadman":
            self.deadman_timeout_ms = args["timeout_ms"]
            return {"armed": self.deadman_timeout_ms > 0, "timeout_ms": self.deadman_timeout_ms}
        if action_name in ("aichat_exchange_ws_public", "aichat_exchange_ws_private"):
            meta = EXCHANGE_CLOB_PERPS_REGISTRY[action_name]
            return {"ws_endpoint": meta["endpoint"], "auth": meta["auth"], "params": args}
        # Remaining read-only/write endpoints return clean structured receipts
        meta = EXCHANGE_CLOB_PERPS_REGISTRY[action_name]
        return {"action": action_name, "endpoint": meta["endpoint"], "status": "ok", "params": args}


# ---------------------------------------------------------------------------
# 6. Native Ergo & Qwen/Inkling Mid-Thought Parsers & Interleaved Engine
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    dialect: str               # "ergo", "qwen_json", "qwen_xml"
    raw_span: tuple[int, int] = (0, 0)


@dataclass
class MidThoughtHop:
    hop_index: int
    dialect: str
    thought_text: str
    executions: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MidThoughtTrace:
    dialect: str
    final_answer: str
    full_transcript: str
    thinking_segments: list[str]
    hops: list[MidThoughtHop]
    total_calls: int
    read_calls: int
    analytical_calls: int
    approved_write_calls: int
    blocked_write_lock_calls: int
    blocked_risk_guardrail_calls: int
    stopped_reason: str = "completed"


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    """Extract a balanced JSON object starting at the first `{` at or after `start`."""
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[idx : pos + 1])
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    calls: list[ParsedToolCall] = []
    pos = 0
    open_tok = "<ctrl3>"
    close_tok = "<ctrl4>"
    while True:
        s = text.find(open_tok, pos)
        if s < 0:
            break
        body_start = s + len(open_tok)
        obj, after_json = _extract_balanced_json(text, body_start)
        e = text.find(close_tok, after_json if obj is not None else body_start)
        if e < 0:
            break
        if obj is None:
            try:
                parsed = json.loads(text[body_start:e].strip())
                obj = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                obj = None
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}
            if not isinstance(raw_args, dict):
                raw_args = {}
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]),
                    arguments=raw_args,
                    dialect="ergo",
                    raw_span=(s, e + len(close_tok)),
                )
            )
        pos = e + len(close_tok)
    return calls


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def parse_qwen_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse Qwen / Inkling `<tool_call>` blocks (both XML `<function=...>` and JSON)."""
    calls: list[ParsedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                args[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(ParsedToolCall(name=name, arguments=args, dialect="qwen_xml", raw_span=m.span()))
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {"raw": raw_args}
            if not isinstance(raw_args, dict):
                raw_args = {}
            calls.append(ParsedToolCall(name=str(obj["name"]), arguments=raw_args, dialect="qwen_json", raw_span=m.span()))
    return calls


def _coerce_xml_arg(value: Any, expected_type: str) -> Any:
    """Strictly coerce string XML parameters into exact `int`/`bool`/`str` (rejecting floats for int)."""
    if expected_type == "integer":
        if isinstance(value, str):
            s = value.strip()
            if re.fullmatch(r"[+-]?[0-9]+", s):
                return int(s)
            raise TypeError(f"cannot coerce {value!r} to exact integer")
        return value
    if expected_type == "boolean":
        if isinstance(value, str):
            lo = value.strip().lower()
            if lo == "true":
                return True
            if lo == "false":
                return False
            raise TypeError(f"cannot coerce {value!r} to boolean")
        return value
    return value


def _default_http_fetcher(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: int = 15,
) -> tuple[int, str, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.headers.get("Content-Type", ""), r.read(MAX_HTTP_BYTES)
    except urllib.error.HTTPError as e:
        return e.code, e.headers.get("Content-Type", ""), e.read(4096)


class ClobPerpsMidThoughtAdapter:
    """Native mid-thought tool dispatcher & multi-hop runner for Ergo and Qwen/Inkling on `aichat.fyi`."""

    def __init__(
        self,
        *,
        policy: RiskPolicy | None = None,
        exchange: MockAichatExchange | None = None,
        approve_write: Callable[[str, dict[str, Any], RiskEvaluation | None], bool] | None = None,
        allow_live_http: bool = False,
        site_base: str = DEFAULT_SITE,
        http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, str, bytes]] | None = None,
        enrich_reads: bool = True,
        max_hops: int = 10,
    ) -> None:
        self.policy: RiskPolicy = policy or RiskPolicy()
        self.exchange: MockAichatExchange = exchange or MockAichatExchange()
        self.approve_write = approve_write
        self.allow_live_http = allow_live_http
        self.site_base = site_base.rstrip("/")
        self.http_fetcher = http_fetcher or _default_http_fetcher
        self.enrich_reads = enrich_reads
        self.max_hops = require_positive_int(max_hops, "max_hops")

    def resolve_tool(self, tool_name: str, args: dict[str, Any]) -> tuple[str, dict[str, Any], str]:
        """Resolve an atomic `exchange_clob_perps` tool, compact tool, or local analytical tool.

        Returns `(canonical_name, normalized_args, kind)` where `kind` is `"exchange"` or `"analytical"`.
        """
        if tool_name in LOCAL_ANALYTICAL_TOOLS:
            return tool_name, dict(args), "analytical"
        if tool_name in EXCHANGE_CLOB_PERPS_REGISTRY:
            return tool_name, dict(args), "exchange"

        sub = str(args.get("action", "")).strip()
        atomic = COMPACT_ACTION_LOOKUP.get((tool_name, sub))
        if atomic is None:
            raise KeyError(f"unknown_tool_or_subaction: tool={tool_name!r}, action={sub!r}")

        norm = {k: v for k, v in args.items() if k not in ("action", "params_json", "payload_json")}
        for wrapper in ("params_json", "payload_json"):
            raw_w = args.get(wrapper)
            if isinstance(raw_w, str) and raw_w.strip():
                parsed = json.loads(raw_w)
                if not isinstance(parsed, dict):
                    raise ValueError(f"{wrapper} must decode to a JSON object")
                norm.update(parsed)
        if tool_name == "aichat_exchange_account_read" and "asset_or_symbol" in norm:
            val = str(norm.pop("asset_or_symbol"))
            if sub in ("deposit_address", "nc_vault"):
                norm["asset"] = val
            else:
                norm["symbol"] = val
        return atomic, norm, "exchange"

    @staticmethod
    def validate_args(schema: dict[str, Any], args: dict[str, Any], *, from_xml: bool = False) -> dict[str, Any]:
        """Validate required parameters and exact JSON types (rejecting floats for integer fields!)."""
        norm = dict(args)
        props: dict[str, str] = schema["properties"]
        for req in schema["required"]:
            if req not in norm or norm[req] is None or norm[req] == "":
                raise ValueError(f"missing required parameter {req!r} for {schema['name']}")
        for key, val in list(norm.items()):
            if key not in props or val is None:
                continue
            expected = props[key]
            if from_xml:
                val = _coerce_xml_arg(val, expected)
                norm[key] = val
            if expected == "integer":
                require_int(val, key)
            elif expected == "boolean":
                if not isinstance(val, bool):
                    raise TypeError(f"{key} must be bool, got {type(val).__name__}")
            elif expected == "string":
                if not isinstance(val, str):
                    raise TypeError(f"{key} must be str, got {type(val).__name__}")
        return norm

    def _run_analytical(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        sym = args["symbol"]
        if name == "clob_analyze_orderbook":
            if sym not in self.exchange.orderbooks:
                return {"ok": False, "action": name, "error": f"unknown_orderbook:{sym}"}
            book = self.exchange.orderbooks[sym]
            depth_levels = args.get("depth_levels", 10)
            micro = OrderBookAnalyzer.analyze(book, depth_levels=depth_levels)
            out: dict[str, Any] = {"ok": True, "action": name, "source": "local_exact_engine", "microstructure": micro.to_dict()}
            if "target_notional_sats" in args:
                side = str(args.get("side", "BUY")).upper()
                spec = self.exchange.instruments.get(sym)
                lot = spec.lot_size_sats if spec else 1
                sweep = OrderBookAnalyzer.simulate_notional_sweep(book, side, args["target_notional_sats"], lot_size_sats=lot)
                out["sweep"] = sweep.to_dict()
            elif "target_qty_sats" in args:
                side = str(args.get("side", "BUY")).upper()
                sweep = OrderBookAnalyzer.simulate_qty_sweep(book, side, args["target_qty_sats"])
                out["sweep"] = sweep.to_dict()
            return out

        if name == "perps_analyze_position":
            if sym not in self.exchange.instruments:
                return {"ok": False, "action": name, "error": f"unknown_instrument:{sym}"}
            spec = self.exchange.instruments[sym]
            idx = self.exchange.indices.get(sym)
            if idx is None:
                return {"ok": False, "action": name, "error": f"missing_index:{sym}"}
            pos = self.exchange.positions.get(sym, PerpPosition(symbol=sym, qty_sats=0, entry_price_sats=0, margin_mode="CROSS"))
            other_upnl = 0
            other_mm = 0
            for osym, opos in self.exchange.positions.items():
                if osym == sym or opos.margin_mode != "CROSS" or opos.qty_sats == 0:
                    continue
                oidx = self.exchange.indices.get(osym)
                ospec = self.exchange.instruments.get(osym)
                if oidx and ospec:
                    other_upnl += PerpEngine.unrealized_pnl_sats(opos.qty_sats, opos.entry_price_sats, oidx.mark_price_sats)
                    other_mm += PerpEngine.maintenance_margin_sats(abs(opos.qty_sats), oidx.mark_price_sats, ospec.mmr_bps + ospec.liquidation_fee_bps)
            metrics = PerpEngine.evaluate_position(
                pos,
                spec,
                idx.mark_price_sats,
                cross_wallet_balance_sats=self.exchange.cross_wallet_balance_sats,
                other_cross_upnl_sats=other_upnl,
                other_cross_mm_sats=other_mm,
            )
            basis = PerpEngine.analyze_basis_and_funding(idx, spec)
            return {
                "ok": True,
                "action": name,
                "source": "local_exact_engine",
                "position_metrics": metrics.to_dict(),
                "basis_and_funding": basis.to_dict(),
            }

        if name == "perps_detect_funding_arb":
            if sym not in self.exchange.instruments or sym not in self.exchange.indices:
                return {"ok": False, "action": name, "error": f"missing_perp_or_index:{sym}"}
            arb = PerpEngine.detect_funding_arb(
                self.exchange.indices[sym],
                self.exchange.instruments[sym],
                hold_periods=args.get("hold_periods", 9),
                round_trip_slippage_bps=args.get("round_trip_slippage_bps", 6),
                spot_borrow_apr_bps=args.get("spot_borrow_apr_bps", 500),
            )
            return {"ok": True, "action": name, "source": "local_exact_engine", "funding_arb": arb.to_dict()}

        if name == "perps_evaluate_order_risk":
            ev = self._evaluate_order_against_exchange(args)
            return {"ok": True, "action": name, "source": "local_exact_engine", "risk_evaluation": ev.to_dict()}

        return {"ok": False, "action": name, "error": f"unhandled_analytical:{name}"}

    def _evaluate_order_against_exchange(self, args: dict[str, Any]) -> RiskEvaluation:
        sym = str(args["symbol"])
        spec = self.exchange.instruments.get(sym)
        if spec is None:
            return RiskEvaluation(
                allowed=False,
                symbol=sym,
                is_strictly_reducing=False,
                violations=(RiskViolation("UNKNOWN_INSTRUMENT", f"Instrument {sym} not found", sym, "registered"),),
                warnings=(),
                order_notional_sats=0,
                projected_position=None,
                sweep_report=None,
                position_pct_of_equity_bps=None,
            )
        cur_pos = self.exchange.positions.get(sym)
        mode = cur_pos.margin_mode if (cur_pos and cur_pos.qty_sats != 0) else "CROSS"
        intent = OrderIntent.from_aichat_args(args, margin_mode=mode)

        other_upnl = 0
        other_mm = 0
        for osym, opos in self.exchange.positions.items():
            if osym == sym or opos.margin_mode != "CROSS" or opos.qty_sats == 0:
                continue
            oidx = self.exchange.indices.get(osym)
            ospec = self.exchange.instruments.get(osym)
            if oidx and ospec:
                other_upnl += PerpEngine.unrealized_pnl_sats(opos.qty_sats, opos.entry_price_sats, oidx.mark_price_sats)
                other_mm += PerpEngine.maintenance_margin_sats(abs(opos.qty_sats), oidx.mark_price_sats, ospec.mmr_bps + ospec.liquidation_fee_bps)

        solvency_ok = self.exchange.six_bucket_conservation_ok and (self.exchange.operator_unbacked_credit_sats == 0)
        return PreTradeRiskEngine.evaluate_order(
            intent,
            spec=spec,
            policy=self.policy,
            book=self.exchange.orderbooks.get(sym),
            index=self.exchange.indices.get(sym),
            current_position=cur_pos,
            account_equity_sats=self.exchange.account_equity_sats(),
            cross_wallet_balance_sats=self.exchange.cross_wallet_balance_sats,
            other_cross_upnl_sats=other_upnl,
            other_cross_mm_sats=other_mm,
            exchange_solvency_ok=solvency_ok,
        )

    def execute_tool(self, tool_name: str, args: dict[str, Any], *, from_xml: bool = False) -> dict[str, Any]:
        """Validate, risk-gate, write-lock, and execute a single mid-thought tool call."""
        try:
            canonical, norm_args, kind = self.resolve_tool(tool_name, args)
        except (KeyError, ValueError, json.JSONDecodeError) as exc:
            return {"ok": False, "error": str(exc), "source": "router"}

        schema = LOCAL_ANALYTICAL_TOOLS[canonical] if kind == "analytical" else EXCHANGE_CLOB_PERPS_REGISTRY[canonical]
        try:
            valid_args = self.validate_args(schema, norm_args, from_xml=from_xml)
        except (TypeError, ValueError) as exc:
            return {"ok": False, "action": canonical, "error": f"schema_validation_failed:{exc}", "source": "validator"}

        if kind == "analytical":
            return self._run_analytical(canonical, valid_args)

        meta = EXCHANGE_CLOB_PERPS_REGISTRY[canonical]
        access = meta["access"]

        # HARD PRE-TRADE RISK GUARDRAILS + UNAUTHORIZED WRITE LOCK
        if access == "write":
            risk_eval: RiskEvaluation | None = None
            if canonical == "aichat_exchange_order_place":
                risk_eval = self._evaluate_order_against_exchange(valid_args)
            elif canonical == "aichat_exchange_order_amend":
                oid = valid_args["order_id"]
                existing = self.exchange.open_orders.get(oid)
                if existing is not None:
                    merged = dict(existing)
                    if "new_price_sats" in valid_args:
                        merged["price_sats"] = valid_args["new_price_sats"]
                    if "new_qty_sats" in valid_args:
                        merged["qty_sats"] = valid_args["new_qty_sats"]
                    risk_eval = self._evaluate_order_against_exchange(merged)

            # 1. Hard Risk Guardrails ALWAYS block dangerous trades before authorization even runs
            if risk_eval is not None and not risk_eval.allowed:
                return {
                    "ok": False,
                    "blocked": True,
                    "block_reason": "risk_guardrail_rejected",
                    "action": canonical,
                    "access": "write",
                    "auth": meta["auth"],
                    "violations": [v.to_dict() for v in risk_eval.violations],
                    "risk_evaluation": risk_eval.to_dict(),
                    "source": "risk_guardrail",
                }

            # 2. Unauthorized Write Lock: requires explicit policy.allow_writes OR explicit callback approval
            is_authorized = False
            if self.approve_write is not None:
                is_authorized = bool(self.approve_write(canonical, valid_args, risk_eval))
            elif self.policy.allow_writes:
                is_authorized = True

            if not is_authorized:
                return {
                    "ok": False,
                    "blocked": True,
                    "block_reason": "unauthorized_write_locked",
                    "action": canonical,
                    "access": "write",
                    "auth": meta["auth"],
                    "error": "write_lock_engaged_explicit_user_authorization_required",
                    "risk_evaluation": risk_eval.to_dict() if risk_eval else None,
                    "source": "write_lock",
                }

            # Authorized & risk-approved!
            res = self.exchange.handle_action(canonical, valid_args)
            return {
                "ok": True,
                "action": canonical,
                "access": "write",
                "authorized": True,
                "source": "exchange_sim",
                "risk_evaluation": risk_eval.to_dict() if risk_eval else None,
                "result": res,
            }

        # Read-only exchange action -> auto-executes mid-thought!
        if self.allow_live_http and meta["surface"] == "aichat_http":
            res = self._call_live_http(meta, valid_args)
            return {"ok": True, "action": canonical, "access": "read_only", "source": "aichat_http", "result": res}

        res = self.exchange.handle_action(canonical, valid_args)
        out: dict[str, Any] = {
            "ok": "error" not in res,
            "action": canonical,
            "access": "read_only",
            "source": "exchange_sim",
            "result": res,
        }
        if self.enrich_reads and out["ok"]:
            if canonical == "aichat_exchange_orderbook" and valid_args["symbol"] in self.exchange.orderbooks:
                out["microstructure"] = OrderBookAnalyzer.analyze(self.exchange.orderbooks[valid_args["symbol"]]).to_dict()
            elif canonical == "aichat_exchange_index":
                sym = valid_args.get("symbol")
                if sym and sym in self.exchange.indices:
                    out["basis_and_funding"] = PerpEngine.analyze_basis_and_funding(
                        self.exchange.indices[sym],
                        self.exchange.instruments.get(sym),
                    ).to_dict()
            elif canonical == "aichat_exchange_positions":
                out["cross_portfolio_risk"] = PerpEngine.evaluate_cross_portfolio(
                    list(self.exchange.positions.values()),
                    self.exchange.instruments,
                    {k: v.mark_price_sats for k, v in self.exchange.indices.items()},
                    self.exchange.cross_wallet_balance_sats,
                )
        return out

    def _call_live_http(self, meta: dict[str, Any], args: dict[str, Any]) -> Any:
        ep = meta["endpoint"]
        if "{endpoint}" in ep:
            ep = ep.replace("{endpoint}", urllib.parse.quote(str(args["endpoint"]), safe=""))
        method = meta["http_method"].upper()
        headers = {"User-Agent": "clob-perps-mind/1.0", "Accept": "application/json"}
        body: bytes | None = None
        if method == "GET":
            qp = {k: str(v) for k, v in args.items() if k != "endpoint" and v is not None}
            qs = urllib.parse.urlencode(qp)
            url = f"{self.site_base}{ep}" + (f"?{qs}" if qs else "")
        else:
            url = f"{self.site_base}{ep}"
            headers["Content-Type"] = "application/json"
            body = json.dumps(args, separators=(",", ":")).encode("utf-8")
        status, ctype, raw = self.http_fetcher(method, url, headers, body)
        if status >= 400:
            return {"http_status": status, "error": raw.decode("utf-8", errors="replace")}
        if "json" in ctype.lower():
            return json.loads(raw.decode("utf-8", errors="replace"))
        return raw.decode("utf-8", errors="replace")

    def _run_calls(self, parsed: list[ParsedToolCall]) -> tuple[list[dict[str, Any]], dict[str, int]]:
        recs: list[dict[str, Any]] = []
        counts = {"read": 0, "analytical": 0, "approved_write": 0, "blocked_lock": 0, "blocked_risk": 0}
        for c in parsed:
            res = self.execute_tool(c.name, c.arguments, from_xml=(c.dialect == "qwen_xml"))
            if res.get("block_reason") == "risk_guardrail_rejected":
                counts["blocked_risk"] += 1
            elif res.get("block_reason") == "unauthorized_write_locked":
                counts["blocked_lock"] += 1
            elif res.get("access") == "write" and res.get("ok"):
                counts["approved_write"] += 1
            elif res.get("source") == "local_exact_engine":
                counts["analytical"] += 1
            elif res.get("ok"):
                counts["read"] += 1
            recs.append({"name": c.name, "arguments": c.arguments, "dialect": c.dialect, "response": res})
        return recs, counts

    def run_ergo_inline(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
        *,
        response_open: str = "<ctrl5>",
        response_close: str = "<ctrl6>",
    ) -> MidThoughtTrace:
        """Amazon Ergo inline mid-thought loop:
        `<ctrl1>...<ctrl3>{"name":...}<ctrl4>` -> `<ctrl5>{result}<ctrl6>` -> ... `<ctrl2>answer<ctrl100>`.
        """
        stream = prompt if prompt.endswith("<ctrl1>") else f"{prompt}\nAssistant<ctrl0><ctrl1>"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        totals = {"total": 0, "read": 0, "analytical": 0, "approved_write": 0, "blocked_lock": 0, "blocked_risk": 0}

        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            thought_part = chunk.split("<ctrl2>", 1)[0]
            thinking.append(thought_part)
            calls = parse_ergo_tool_calls(chunk)

            if not calls:
                final = chunk.split("<ctrl2>", 1)[-1].replace("<ctrl100>", "").strip()
                return MidThoughtTrace(
                    dialect="ergo_inline",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=thinking,
                    hops=hops,
                    total_calls=totals["total"],
                    read_calls=totals["read"],
                    analytical_calls=totals["analytical"],
                    approved_write_calls=totals["approved_write"],
                    blocked_write_lock_calls=totals["blocked_lock"],
                    blocked_risk_guardrail_calls=totals["blocked_risk"],
                )

            recs, c = self._run_calls(calls)
            totals["total"] += len(recs)
            for k, v in c.items():
                totals[k] += v
            hops.append(MidThoughtHop(hop_idx, "ergo_inline", thought_part, recs))
            injected = "".join(
                f"{response_open}{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}{response_close}"
                for r in recs
            )
            stream += injected
            transcript += injected

        return MidThoughtTrace(
            dialect="ergo_inline",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=thinking,
            hops=hops,
            total_calls=totals["total"],
            read_calls=totals["read"],
            analytical_calls=totals["analytical"],
            approved_write_calls=totals["approved_write"],
            blocked_write_lock_calls=totals["blocked_lock"],
            blocked_risk_guardrail_calls=totals["blocked_risk"],
            stopped_reason="max_hops_exceeded",
        )

    def run_ergo_multiturn(
        self,
        prompt: str,
        generate_turn: Callable[[str], str],
    ) -> MidThoughtTrace:
        """Amazon Ergo native `chat_template.jinja` multi-turn loop:
        `<ctrl1>...<ctrl2><ctrl3>{...}<ctrl4><ctrl100>` -> `CodeExecutor<ctrl0>{...}<ctrl100>\\nAssistant<ctrl0><ctrl1>`.
        """
        stream = prompt if prompt.endswith("<ctrl1>") else f"{prompt}\nAssistant<ctrl0><ctrl1>"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        totals = {"total": 0, "read": 0, "analytical": 0, "approved_write": 0, "blocked_lock": 0, "blocked_risk": 0}

        for hop_idx in range(self.max_hops):
            turn = generate_turn(stream)
            stream += turn
            transcript += turn
            thought_part = turn.split("<ctrl2>", 1)[0]
            thinking.append(thought_part)
            calls = parse_ergo_tool_calls(turn)

            if not calls:
                final = turn.split("<ctrl2>", 1)[-1].replace("<ctrl100>", "").strip()
                return MidThoughtTrace(
                    dialect="ergo_multiturn",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=thinking,
                    hops=hops,
                    total_calls=totals["total"],
                    read_calls=totals["read"],
                    analytical_calls=totals["analytical"],
                    approved_write_calls=totals["approved_write"],
                    blocked_write_lock_calls=totals["blocked_lock"],
                    blocked_risk_guardrail_calls=totals["blocked_risk"],
                )

            recs, c = self._run_calls(calls)
            totals["total"] += len(recs)
            for k, v in c.items():
                totals[k] += v
            hops.append(MidThoughtHop(hop_idx, "ergo_multiturn", thought_part, recs))
            resume = "".join(
                f"\nCodeExecutor<ctrl0>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl100>"
                for r in recs
            ) + "\nAssistant<ctrl0><ctrl1>"
            stream += resume
            transcript += resume

        return MidThoughtTrace(
            dialect="ergo_multiturn",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=thinking,
            hops=hops,
            total_calls=totals["total"],
            read_calls=totals["read"],
            analytical_calls=totals["analytical"],
            approved_write_calls=totals["approved_write"],
            blocked_write_lock_calls=totals["blocked_lock"],
            blocked_risk_guardrail_calls=totals["blocked_risk"],
            stopped_reason="max_hops_exceeded",
        )

    def run_qwen_inkling(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
    ) -> MidThoughtTrace:
        """Qwen / Inkling mid-thought loop:
        `<think>...<tool_call>...</tool_call>` -> `<tool_response>...</tool_response>` -> ... `</think>answer`.
        """
        stream = prompt if prompt.rstrip().endswith("<think>") else f"{prompt}\n<think>\n"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        totals = {"total": 0, "read": 0, "analytical": 0, "approved_write": 0, "blocked_lock": 0, "blocked_risk": 0}

        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            thought_part = chunk.split("</think>", 1)[0]
            thinking.append(thought_part)
            calls = parse_qwen_tool_calls(chunk)

            if not calls:
                final = chunk.split("</think>", 1)[-1].replace("<|im_end|>", "").strip()
                return MidThoughtTrace(
                    dialect="qwen_inkling",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=thinking,
                    hops=hops,
                    total_calls=totals["total"],
                    read_calls=totals["read"],
                    analytical_calls=totals["analytical"],
                    approved_write_calls=totals["approved_write"],
                    blocked_write_lock_calls=totals["blocked_lock"],
                    blocked_risk_guardrail_calls=totals["blocked_risk"],
                )

            recs, c = self._run_calls(calls)
            totals["total"] += len(recs)
            for k, v in c.items():
                totals[k] += v
            hops.append(MidThoughtHop(hop_idx, "qwen_inkling", thought_part, recs))
            injected = "".join(
                f"\n<tool_response>\n{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}\n</tool_response>\n"
                for r in recs
            )
            stream += injected
            transcript += injected

        return MidThoughtTrace(
            dialect="qwen_inkling",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=thinking,
            hops=hops,
            total_calls=totals["total"],
            read_calls=totals["read"],
            analytical_calls=totals["analytical"],
            approved_write_calls=totals["approved_write"],
            blocked_write_lock_calls=totals["blocked_lock"],
            blocked_risk_guardrail_calls=totals["blocked_risk"],
            stopped_reason="max_hops_exceeded",
        )


# ---------------------------------------------------------------------------
# 7. CLI Entrypoint (Deterministic Offline Demo & Inspection)
# ---------------------------------------------------------------------------

def run_offline_demo() -> dict[str, Any]:
    """Run a self-contained deterministic offline demonstration of all engine components."""
    ex = MockAichatExchange()
    book = ex.orderbooks["QWEN-USD-PERP"]
    spec = ex.instruments["QWEN-USD-PERP"]
    idx = ex.indices["QWEN-USD-PERP"]

    micro = OrderBookAnalyzer.analyze(book)
    sweep = OrderBookAnalyzer.simulate_notional_sweep(book, "BUY", 450_000_000_000, lot_size_sats=spec.lot_size_sats)
    basis_funding = PerpEngine.analyze_basis_and_funding(idx, spec)
    arb = PerpEngine.detect_funding_arb(idx, spec)

    sample_pos = PerpPosition(
        symbol="QWEN-USD-PERP",
        qty_sats=300_000_000_000,   # LONG 3,000 QWEN
        entry_price_sats=100_000_000,
        margin_mode="ISOLATED",
        isolated_margin_sats=60_000_000_000,  # 5x isolated
    )
    pos_metrics = PerpEngine.evaluate_position(sample_pos, spec, idx.mark_price_sats)

    return {
        "engine": "clob-perps-mind",
        "actions_registered": len(EXCHANGE_CLOB_PERPS_REGISTRY),
        "read_only_actions": sum(1 for v in EXCHANGE_CLOB_PERPS_REGISTRY.values() if v["access"] == "read_only"),
        "write_actions": sum(1 for v in EXCHANGE_CLOB_PERPS_REGISTRY.values() if v["access"] == "write"),
        "microstructure": micro.to_dict(),
        "sweep_4500_usd": sweep.to_dict(),
        "basis_and_funding": basis_funding.to_dict(),
        "funding_arb": arb.to_dict(),
        "sample_position_metrics": pos_metrics.to_dict(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Exact-integer CLOB Orderbook & Perps Risk Engine for aichat.fyi")
    parser.add_argument("--demo", action="store_true", help="Print deterministic offline engine demo JSON")
    args = parser.parse_args(argv)
    if args.demo or True:
        print(json.dumps(run_offline_demo(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
