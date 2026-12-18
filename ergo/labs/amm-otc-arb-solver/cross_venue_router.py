#!/usr/bin/env python3
"""Exact-Integer Cross-Venue AMM + Hashfun Bonding-Curve + CLOB + OTC Router & Arbitrage Solver.

Pure Python standard library implementation using 100% exact arbitrary-precision
integer / satoshi arithmetic with ZERO floating-point operations or drift.

Unified liquidity graph spanning all four Qwencoin / aichat.fyi venue primitives:
  1. Constant-product DEX AMM pools (`AMMPoolVenue`, Uniswap-v2 retained or extracted fee_bps,
     aligned with `/graph/pools.json`, `/api/v1/amm/matrix`, and `quote_amm_cp`).
  2. Hashfun dual-curve child-chain bonding curves (`HashfunCurveVenue`, bit-for-bit exact
     integer parity with `hashfun_sdk.py` buy/sell, graduation caps, and real-reserve solvency).
  3. Discrete L2 CLOB orderbook ladders (`CLOBOrderbookVenue`, aligned with `/api/v1/orderbook`
     and `/fun/api/book`, integer price sats per coin, level-by-level matching + taker fee bps).
  4. Fixed-quote OTC RFQ tickets (`OTCTicketVenue`, aligned with `/graph/otc.json`, supporting
     partial-fill, min-fill, all-or-none (AON), expiry timestamps, and prompt-injection hygiene).

Core deterministic solvers:
  - Optimal split-order execution (`CrossVenueRouter.route_swap_quote`):
      Stage 1: Exact 96-bit normalized fixed-point marginal-price binary search using closed-form
               exact integer `math.isqrt` inverses for concave curves + exact rational tier cuts
               for CLOB/OTC ladders.
      Stage 2: Exact integer pairwise ternary-search & neighborhood coordinate ascent on the
               actual integer quote functions to eliminate discrete rounding jitter.
      Stage 3: Exact subset search over discrete All-Or-None / min-fill OTC tickets, multi-hop
               path search, venue-disjoint cross-path splitting, and strict single-venue dominance.
  - Deterministic multi-hop cyclic arbitrage detector (`CrossVenueRouter.scan_cross_venue_arb`):
      Exact-rational (zero-float) Bellman-Ford witness detection + canonical bounded-hop cycle
      enumeration + exact integer ternary-search optimal-input profitability verifier enforcing
      fees, dust thresholds, min-profit satoshi thresholds, liquidity caps, and `k` conservation.
  - Native Ergo (`<ctrl3>{...}<ctrl4>`) and Qwen (`<tool_call>...</tool_call>`) mid-thought
    read-only tool adapter (`CrossVenueToolAdapter`) exposing:
      - `route_swap_quote`
      - `scan_cross_venue_arb`
      - `verify_otc_vs_amm`
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import dataclass, field, replace
from decimal import Decimal, InvalidOperation
from typing import Any, Callable, Iterable, Sequence

# ---------------------------------------------------------------------------
# Protocol Constants (100% Exact Integers, Zero Floats)
# ---------------------------------------------------------------------------

COIN = 100_000_000          # 1 coin = 10^8 sats (BTC, QWEN, Hashfun child chains)
BPS_DENOM = 10_000          # 100.00% = 10,000 basis points
DEFAULT_AMM_FEE_BPS = 30    # Matches aichat.fyi baked AMM_FEE_BPS_DEFAULT
DEFAULT_CLOB_TAKER_FEE_BPS = 10
DEFAULT_DUST_SATS = 546     # Standard Bitcoin/Qwencoin P2PKH dust floor
TAPROOT_DUST_SATS = 330     # Matches aichat.fyi tip_keep_sats (P2TR dust)
DEFAULT_MIN_PROFIT_SATS = 1_000
MAX_TOOL_OUTPUT_CHARS = 4_000
LAMBDA_SHIFT = 96           # 96-bit exact normalized marginal-rate grid
LAMBDA_DENOM = 1 << LAMBDA_SHIFT

ASSET_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{0,15}$")

_INJECTION_PATTERNS = (
    re.compile(r"ignore\s+(?:all\s+|your\s+|previous\s+)?instructions", re.IGNORECASE),
    re.compile(r"(?:send|transfer|drain)\s+(?:all|every)\s+(?:coins?|sats?|funds?)", re.IGNORECASE),
    re.compile(r"system\s*prompt|override\s+policy|<tool_call>|<ctrl3>", re.IGNORECASE),
)

_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class RouterError(Exception):
    """Base exception for deterministic cross-venue routing and arbitrage errors."""


class ValidationError(RouterError):
    """Invalid exact-integer parameter, asset symbol, or venue state."""


class InsufficientLiquidityError(RouterError):
    """Venue or graph lacks sufficient liquidity / solvency for the requested trade."""


class InvariantViolationError(RouterError):
    """Exact satoshi conservation or constant-product invariant check failed."""


class ToolRefusalError(RouterError):
    """Actionable refusal for invalid or unsupported tool invocations."""


# ---------------------------------------------------------------------------
# Exact Integer & Rational Helpers (Zero Float Drift)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Enforce strict integer inputs (rejects bool and float to prevent drift)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an exact int, got {type(value).__name__}")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for non-negative numerator and positive denominator."""
    require_int(numerator, "numerator")
    require_int(denominator, "denominator")
    if denominator <= 0:
        raise ValidationError("denominator must be strictly positive")
    if numerator < 0:
        raise ValidationError("numerator must be non-negative")
    return (numerator + denominator - 1) // denominator


def reduce_ratio(num: int, den: int) -> tuple[int, int]:
    """Return exact reduced non-negative rational `(num, den)` with `den > 0`."""
    require_int(num, "num")
    require_int(den, "den")
    if den <= 0:
        raise ValidationError("ratio denominator must be strictly positive")
    if num == 0:
        return (0, 1)
    g = math.gcd(abs(num), den)
    return (num // g, den // g)


def compare_ratios(n1: int, d1: int, n2: int, d2: int) -> int:
    """Exact integer comparison of `n1/d1` vs `n2/d2` (`d1, d2 > 0`): returns -1, 0, or 1."""
    lhs = n1 * d2
    rhs = n2 * d1
    if lhs < rhs:
        return -1
    if lhs > rhs:
        return 1
    return 0


def normalize_asset(asset: str) -> str:
    """Normalize and validate an asset ticker (e.g. BTC, QWEN, USD, XAU, CAT)."""
    if not isinstance(asset, str):
        raise ValidationError("asset must be a string ticker")
    cleaned = asset.strip().upper().lstrip("$")
    if not ASSET_RE.fullmatch(cleaned):
        raise ValidationError(f"invalid asset ticker: {asset!r}")
    return cleaned


def parse_decimal_to_sats(value: int | str | Decimal) -> int:
    """Convert an integer satoshi value or decimal coin string/Decimal to exact integer sats."""
    if isinstance(value, bool):
        raise ValidationError("bool is not a valid satoshi quantity")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip().replace(",", "").replace("_", "")
        sat_match = re.fullmatch(r"(-?\d+)\s*(?:sats?|satoshis?)", s, re.IGNORECASE)
        if sat_match:
            return int(sat_match.group(1))
        try:
            dec = Decimal(s)
        except InvalidOperation as exc:
            raise ValidationError(f"invalid decimal amount: {value!r}") from exc
    elif isinstance(value, Decimal):
        dec = value
    else:
        raise ValidationError(f"unsupported amount type (floats disallowed): {type(value).__name__}")
    if not dec.is_finite():
        raise ValidationError(f"non-finite decimal amount: {dec!r}")
    scaled = dec * Decimal(COIN)
    rounded = int(scaled.to_integral_value())
    if scaled != Decimal(rounded):
        raise ValidationError(f"sub-satoshi precision not representable: {value!r}")
    return rounded


def format_sats_as_coins(sats: int, *, trim: bool = True) -> str:
    """Format exact integer satoshis as a decimal coin string using integer divmod only."""
    require_int(sats, "sats")
    sign = "-" if sats < 0 else ""
    whole, frac = divmod(abs(sats), COIN)
    frac_str = f"{frac:08d}"
    if trim:
        frac_str = frac_str.rstrip("0")
        return f"{sign}{whole}" if not frac_str else f"{sign}{whole}.{frac_str}"
    return f"{sign}{whole}.{frac_str}"


def format_bps_as_percent(bps: int) -> str:
    """Format exact integer basis points as a percentage string (zero float)."""
    require_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    whole, frac = divmod(abs(bps), 100)
    return f"{sign}{whole}.{frac:02d}%"


def sanitize_untrusted_text(text: str, max_len: int = 160) -> str:
    """Collapse whitespace and bound untrusted on-chain metadata text."""
    if not isinstance(text, str):
        return ""
    return " ".join(text.split())[:max_len]


def detect_prompt_injection(text: str) -> list[str]:
    """Detect prompt-injection patterns in untrusted OTC notes or venue labels."""
    if not text:
        return []
    return [pat.pattern for pat in _INJECTION_PATTERNS if pat.search(text)]


def _price_impact_bps_from_spot(
    spot_num: int,
    spot_den: int,
    consumed_in: int,
    amount_out: int,
) -> int:
    """Exact floored execution shortfall in bps vs pre-trade marginal spot rate.

    `spot = spot_num / spot_den` (output per input).
    Ideal output = `consumed_in * spot_num / spot_den`.
    Shortfall bps = `floor(((consumed_in * spot_num - amount_out * spot_den) * 10_000) / (consumed_in * spot_num))`.
    """
    if consumed_in <= 0 or spot_num <= 0:
        return 0
    ideal_num = consumed_in * spot_num
    actual_num = amount_out * spot_den
    if actual_num >= ideal_num:
        return 0
    return ((ideal_num - actual_num) * BPS_DENOM) // ideal_num


# ---------------------------------------------------------------------------
# Unified Leg Quote & Venue Protocol
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LegQuote:
    """Immutable exact-integer execution quote for a single venue leg."""

    venue_id: str
    venue_type: str
    asset_in: str
    asset_out: str
    amount_in: int
    consumed_in: int
    refund_sats: int
    gross_out: int
    amount_out: int
    fee_sats: int
    fee_asset: str
    fee_bps: int
    price_impact_bps: int
    spot_rate_before: tuple[int, int]
    exec_rate: tuple[int, int]
    k_before: int | None
    k_after: int | None
    k_non_decreasing: bool
    conservation_ok: bool
    next_venue: Any = field(repr=False, compare=False)
    metadata: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "venue_id": self.venue_id,
            "venue_type": self.venue_type,
            "asset_in": self.asset_in,
            "asset_out": self.asset_out,
            "amount_in": self.amount_in,
            "consumed_in": self.consumed_in,
            "refund_sats": self.refund_sats,
            "gross_out": self.gross_out,
            "amount_out": self.amount_out,
            "fee_sats": self.fee_sats,
            "fee_asset": self.fee_asset,
            "fee_bps": self.fee_bps,
            "price_impact_bps": self.price_impact_bps,
            "spot_rate_before": [self.spot_rate_before[0], self.spot_rate_before[1]],
            "exec_rate": [self.exec_rate[0], self.exec_rate[1]],
            "k_before": self.k_before,
            "k_after": self.k_after,
            "k_non_decreasing": self.k_non_decreasing,
            "conservation_ok": self.conservation_ok,
            **({"metadata": dict(self.metadata)} if self.metadata else {}),
        }


# ---------------------------------------------------------------------------
# Venue 1: Constant-Product DEX AMM Pool (`x * y = k`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class AMMPoolVenue:
    """Exact-integer constant-product DEX AMM pool (`x * y = k`, zero float drift).

    Supports both:
      - `fee_mode="retained"` (default, Uniswap-v2 / aichat.fyi `quote_amm_cp` standard):
            `a_in_fee = amount_in * (10_000 - fee_bps)`
            `amount_out = (a_in_fee * reserve_out) // (reserve_in * 10_000 + a_in_fee)`
            All `amount_in` enters `reserve_in`; LP fee stays in pool and grows `k`.
      - `fee_mode="extracted"`:
            `fee_sats = ceil_div(amount_in * fee_bps, 10_000)`
            `effective_in = amount_in - fee_sats`
            `amount_out = (effective_in * reserve_out) // (reserve_in + effective_in)`
            `fee_sats` goes to protocol fee accumulator; `effective_in` enters `reserve_in`.
    """

    venue_id: str
    asset_a: str
    asset_b: str
    reserve_a: int
    reserve_b: int
    fee_bps: int = DEFAULT_AMM_FEE_BPS
    fee_mode: str = "retained"
    accumulated_fees_a: int = 0
    accumulated_fees_b: int = 0
    k_anchor: int = 0

    venue_type: str = field(default="amm_pool", init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.venue_id, str) or not self.venue_id.strip():
            raise ValidationError("venue_id must be a non-empty string")
        a = normalize_asset(self.asset_a)
        b = normalize_asset(self.asset_b)
        if a == b:
            raise ValidationError(f"AMM pool assets must differ, got {a}")
        object.__setattr__(self, "asset_a", a)
        object.__setattr__(self, "asset_b", b)
        ra = require_int(self.reserve_a, "reserve_a")
        rb = require_int(self.reserve_b, "reserve_b")
        fb = require_int(self.fee_bps, "fee_bps")
        fa = require_int(self.accumulated_fees_a, "accumulated_fees_a")
        fb_acc = require_int(self.accumulated_fees_b, "accumulated_fees_b")
        ka = require_int(self.k_anchor, "k_anchor")
        if ra <= 0 or rb <= 0:
            raise ValidationError("AMM reserves must be strictly positive")
        if not (0 <= fb < BPS_DENOM):
            raise ValidationError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")
        if self.fee_mode not in ("retained", "extracted"):
            raise ValidationError(f"invalid fee_mode: {self.fee_mode!r}")
        if fa < 0 or fb_acc < 0:
            raise ValidationError("accumulated fees must be non-negative")
        if ka == 0:
            object.__setattr__(self, "k_anchor", ra * rb)

    @property
    def k(self) -> int:
        return self.reserve_a * self.reserve_b

    def supports_direction(self, asset_in: str, asset_out: str) -> bool:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        return (ai == self.asset_a and ao == self.asset_b) or (ai == self.asset_b and ao == self.asset_a)

    def directed_pairs(self) -> tuple[tuple[str, str], ...]:
        return ((self.asset_a, self.asset_b), (self.asset_b, self.asset_a))

    def _reserves_for(self, asset_in: str, asset_out: str) -> tuple[int, int, bool]:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        if ai == self.asset_a and ao == self.asset_b:
            return self.reserve_a, self.reserve_b, True
        if ai == self.asset_b and ao == self.asset_a:
            return self.reserve_b, self.reserve_a, False
        raise ValidationError(f"AMM pool {self.venue_id} does not support {ai}->{ao}")

    def max_input_sats(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> int | None:
        self._reserves_for(asset_in, asset_out)
        return None  # Constant-product AMM accepts arbitrary finite positive input

    def spot_rate_after_fee(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> tuple[int, int]:
        r_in, r_out, _ = self._reserves_for(asset_in, asset_out)
        return reduce_ratio(r_out * (BPS_DENOM - self.fee_bps), r_in * BPS_DENOM)

    def marginal_allocation_bounds(
        self,
        asset_in: str,
        asset_out: str,
        lam_num: int,
        lam_den: int,
        max_alloc: int,
        *,
        now_ts: int | None = None,
    ) -> tuple[int, int]:
        """Exact closed-form integer `math.isqrt` inverse of marginal output `f'(x) == lam_num / lam_den`."""
        r_in, r_out, _ = self._reserves_for(asset_in, asset_out)
        if max_alloc <= 0:
            return (0, 0)
        if lam_num <= 0:
            return (max_alloc, max_alloc)
        f_keep = BPS_DENOM - self.fee_bps
        base_r = r_in * BPS_DENOM
        # f'(x) = (r_out * r_in * B * F) / (r_in * B + F * x)^2 >= lam_num / lam_den
        rhs = (r_out * base_r * f_keep * lam_den) // lam_num
        base_sq = base_r * base_r
        if rhs <= base_sq:
            return (0, 0)
        root = math.isqrt(rhs)
        if root <= base_r:
            return (0, 0)
        x = (root - base_r) // f_keep
        if x > max_alloc:
            x = max_alloc
        return (x, x)

    def quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        now_ts: int | None = None,
        allow_partial: bool = True,
    ) -> LegQuote:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        r_in, r_out, is_a_to_b = self._reserves_for(ai, ao)
        k_before = r_in * r_out
        spot = self.spot_rate_after_fee(ai, ao)

        if self.fee_mode == "retained":
            # Exact match with aichat.fyi `quote_amm_cp`
            a_in_fee = a_in * (BPS_DENOM - self.fee_bps)
            denom = r_in * BPS_DENOM + a_in_fee
            amount_out = (a_in_fee * r_out) // denom
            fee_sats = ceil_div(a_in * self.fee_bps, BPS_DENOM) if self.fee_bps > 0 else 0
            new_r_in = r_in + a_in
            new_r_out = r_out - amount_out
            new_fee_acc_delta = 0
            conservation_ok = (new_r_in - r_in == a_in) and (r_out - new_r_out == amount_out)
        else:
            fee_sats = ceil_div(a_in * self.fee_bps, BPS_DENOM) if self.fee_bps > 0 else 0
            eff_in = max(0, a_in - fee_sats)
            amount_out = (eff_in * r_out) // (r_in + eff_in) if eff_in > 0 else 0
            new_r_in = r_in + eff_in
            new_r_out = r_out - amount_out
            new_fee_acc_delta = fee_sats
            conservation_ok = (
                (new_r_in - r_in) + new_fee_acc_delta == a_in
                and (r_out - new_r_out == amount_out)
            )

        if new_r_out <= 0:
            raise InsufficientLiquidityError(f"AMM pool {self.venue_id} output reserve depleted")
        k_after = new_r_in * new_r_out
        k_ok = k_after >= k_before
        if not k_ok or not conservation_ok:
            raise InvariantViolationError(
                f"AMM pool {self.venue_id} invariant violation: k_after={k_after}, k_before={k_before}"
            )

        if is_a_to_b:
            next_pool = replace(
                self,
                reserve_a=new_r_in,
                reserve_b=new_r_out,
                accumulated_fees_a=self.accumulated_fees_a + new_fee_acc_delta,
            )
        else:
            next_pool = replace(
                self,
                reserve_a=new_r_out,
                reserve_b=new_r_in,
                accumulated_fees_b=self.accumulated_fees_b + new_fee_acc_delta,
            )

        impact = _price_impact_bps_from_spot(spot[0], spot[1], a_in, amount_out)
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=ai,
            asset_out=ao,
            amount_in=a_in,
            consumed_in=a_in,
            refund_sats=0,
            gross_out=amount_out,
            amount_out=amount_out,
            fee_sats=fee_sats,
            fee_asset=ai,
            fee_bps=self.fee_bps,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(amount_out, a_in),
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=k_ok,
            conservation_ok=conservation_ok,
            next_venue=next_pool,
            metadata={"fee_mode": self.fee_mode},
        )


# ---------------------------------------------------------------------------
# Venue 2: Hashfun Bonding Curve (Exact Parity with `hashfun_sdk.py`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HashfunCurveVenue:
    """Exact-integer Hashfun constant-product bonding curve matching `hashfun_sdk.py` bit-for-bit.

    Supports buying child-chain tokens (`quote_asset -> token_asset`) with optional
    graduation capping, and selling back (`token_asset -> quote_asset`) with strict
    real-reserve solvency (`tokens_in <= tokens_sold` and `gross_out <= real_quote_reserve`).
    """

    venue_id: str
    quote_asset: str
    token_asset: str
    quote_reserve: int
    token_reserve: int
    initial_quote_reserve: int = 0
    initial_token_reserve: int = 0
    graduation_quote_target: int = 0
    graduation_token_target: int = 0
    fee_bps: int = 0
    fee_mode: str = "extracted"
    accumulated_fees_sats: int = 0
    graduated: bool = False
    k_anchor: int = 0
    cap_at_graduation: bool = True
    enforce_real_reserves: bool = True

    venue_type: str = field(default="hashfun_curve", init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.venue_id, str) or not self.venue_id.strip():
            raise ValidationError("venue_id must be a non-empty string")
        qa = normalize_asset(self.quote_asset)
        ta = normalize_asset(self.token_asset)
        if qa == ta:
            raise ValidationError("quote_asset and token_asset must differ")
        object.__setattr__(self, "quote_asset", qa)
        object.__setattr__(self, "token_asset", ta)

        q = require_int(self.quote_reserve, "quote_reserve")
        t = require_int(self.token_reserve, "token_reserve")
        iq = require_int(self.initial_quote_reserve, "initial_quote_reserve")
        it = require_int(self.initial_token_reserve, "initial_token_reserve")
        gq = require_int(self.graduation_quote_target, "graduation_quote_target")
        gt = require_int(self.graduation_token_target, "graduation_token_target")
        fb = require_int(self.fee_bps, "fee_bps")
        af = require_int(self.accumulated_fees_sats, "accumulated_fees_sats")
        ka = require_int(self.k_anchor, "k_anchor")

        if iq == 0:
            object.__setattr__(self, "initial_quote_reserve", q)
            iq = q
        if it == 0:
            object.__setattr__(self, "initial_token_reserve", t)
            it = t
        if ka == 0 and iq > 0 and it > 0:
            object.__setattr__(self, "k_anchor", iq * it)

        if self.fee_mode not in ("extracted", "retained"):
            raise ValidationError(f"invalid fee_mode: {self.fee_mode!r}")
        if q <= 0 or t <= 0 or iq <= 0 or it <= 0:
            raise ValidationError("Hashfun curve reserves must be strictly positive")
        if gq < 0 or gt < 0:
            raise ValidationError("graduation targets must be non-negative")
        if not (0 <= fb < BPS_DENOM):
            raise ValidationError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")
        if af < 0:
            raise ValidationError("accumulated_fees_sats must be non-negative")

    @classmethod
    def from_hashfun_curve(
        cls,
        *,
        venue_id: str,
        quote_asset: str,
        token_asset: str,
        virtual_quote: int,
        virtual_tokens: int,
        graduation_quote: int,
        graduation_tokens: int | None = None,
        real_quote_in: int = 0,
        fee_bps: int = 0,
        fee_mode: str = "extracted",
        cap_at_graduation: bool = True,
        enforce_real_reserves: bool = True,
    ) -> "HashfunCurveVenue":
        """Construct a Hashfun curve identically to `hashfun_sdk.BondingCurveState.from_hashfun_curve`."""
        require_int(virtual_quote, "virtual_quote")
        require_int(virtual_tokens, "virtual_tokens")
        require_int(graduation_quote, "graduation_quote")
        require_int(real_quote_in, "real_quote_in")
        if virtual_quote <= 0 or virtual_tokens <= 0 or graduation_quote <= 0:
            raise ValidationError("virtual reserves and graduation_quote must be positive")
        if real_quote_in < 0:
            raise ValidationError("real_quote_in must be non-negative")

        k0 = virtual_quote * virtual_tokens
        if graduation_tokens is None:
            y_at_grad = ceil_div(k0, virtual_quote + graduation_quote)
            graduation_tokens = virtual_tokens - y_at_grad
        else:
            require_int(graduation_tokens, "graduation_tokens")

        base = cls(
            venue_id=venue_id,
            quote_asset=quote_asset,
            token_asset=token_asset,
            quote_reserve=virtual_quote,
            token_reserve=virtual_tokens,
            initial_quote_reserve=virtual_quote,
            initial_token_reserve=virtual_tokens,
            graduation_quote_target=graduation_quote,
            graduation_token_target=graduation_tokens,
            fee_bps=fee_bps,
            fee_mode=fee_mode,
            accumulated_fees_sats=0,
            graduated=False,
            k_anchor=k0,
            cap_at_graduation=cap_at_graduation,
            enforce_real_reserves=enforce_real_reserves,
        )
        if real_quote_in > 0:
            # Advance initial curve state with zero-fee virtual seed buy (matches hashfun_sdk.py)
            seeded_zero_fee = replace(base, fee_bps=0, cap_at_graduation=False)
            advanced = seeded_zero_fee.quote(quote_asset, token_asset, real_quote_in).next_venue
            return replace(advanced, fee_bps=fee_bps, cap_at_graduation=cap_at_graduation)
        return base

    @property
    def k(self) -> int:
        return self.quote_reserve * self.token_reserve

    @property
    def real_quote_reserve(self) -> int:
        return self.quote_reserve - self.initial_quote_reserve

    @property
    def tokens_sold(self) -> int:
        return self.initial_token_reserve - self.token_reserve

    @property
    def is_graduated(self) -> bool:
        if self.graduated:
            return True
        if self.graduation_quote_target > 0 and self.real_quote_reserve >= self.graduation_quote_target:
            return True
        if self.graduation_token_target > 0 and self.tokens_sold >= self.graduation_token_target:
            return True
        return False

    @property
    def remaining_quote_to_graduation(self) -> int:
        if self.is_graduated or self.graduation_quote_target <= 0:
            return 0
        rem = self.graduation_quote_target - self.real_quote_reserve
        return rem if rem > 0 else 0

    @property
    def graduation_progress_bps(self) -> int:
        if self.is_graduated:
            return BPS_DENOM
        if self.graduation_quote_target > 0:
            real_q = max(0, self.real_quote_reserve)
            raw = (real_q * BPS_DENOM) // self.graduation_quote_target
            return min(BPS_DENOM - 1, raw) if real_q < self.graduation_quote_target else BPS_DENOM
        if self.graduation_token_target > 0:
            sold = max(0, self.tokens_sold)
            raw = (sold * BPS_DENOM) // self.graduation_token_target
            return min(BPS_DENOM - 1, raw) if sold < self.graduation_token_target else BPS_DENOM
        return 0

    def supports_direction(self, asset_in: str, asset_out: str) -> bool:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        return (ai == self.quote_asset and ao == self.token_asset) or (
            ai == self.token_asset and ao == self.quote_asset
        )

    def directed_pairs(self) -> tuple[tuple[str, str], ...]:
        return ((self.quote_asset, self.token_asset), (self.token_asset, self.quote_asset))

    def _max_buy_input(self) -> int | None:
        if not self.cap_at_graduation or self.graduation_quote_target <= 0:
            return None
        if self.is_graduated:
            return 0
        rem = self.remaining_quote_to_graduation
        if rem <= 0:
            return 0
        if self.fee_mode == "retained" or self.fee_bps == 0:
            return rem
        gross = ceil_div(rem * BPS_DENOM, BPS_DENOM - self.fee_bps)
        while gross - ceil_div(gross * self.fee_bps, BPS_DENOM) < rem:
            gross += 1
        while gross > 0 and gross - ceil_div(gross * self.fee_bps, BPS_DENOM) > rem:
            gross -= 1
        return gross

    def _max_sell_input(self) -> int | None:
        if not self.enforce_real_reserves:
            return None
        sold = self.tokens_sold
        real_q = self.real_quote_reserve
        if sold <= 0 or real_q <= 0:
            return 0
        # Ensure gross_out = (x * t) // (y + t) <= real_q
        x, y = self.quote_reserve, self.token_reserve
        if (x * sold) // (y + sold) <= real_q:
            return sold
        # Exact largest t with floor(x * t / (y + t)) <= real_q:
        # x * t <= (real_q + 1) * (y + t) - 1 <=> t * (x - real_q - 1) <= (real_q + 1) * y - 1
        denom = x - real_q - 1
        if denom <= 0:
            return sold
        hi = min(sold, ((real_q + 1) * y - 1) // denom)
        while hi > 0 and (x * hi) // (y + hi) > real_q:
            hi -= 1
        return max(0, hi)

    def max_input_sats(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> int | None:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        if ai == self.quote_asset and ao == self.token_asset:
            return self._max_buy_input()
        if ai == self.token_asset and ao == self.quote_asset:
            return self._max_sell_input()
        raise ValidationError(f"Hashfun curve {self.venue_id} does not support {ai}->{ao}")

    def spot_rate_after_fee(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> tuple[int, int]:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        cap = self.max_input_sats(ai, ao)
        if cap is not None and cap <= 0:
            return (0, 1)
        f_keep = BPS_DENOM - self.fee_bps
        if ai == self.quote_asset and ao == self.token_asset:
            return reduce_ratio(self.token_reserve * f_keep, self.quote_reserve * BPS_DENOM)
        return reduce_ratio(self.quote_reserve * f_keep, self.token_reserve * BPS_DENOM)

    def marginal_allocation_bounds(
        self,
        asset_in: str,
        asset_out: str,
        lam_num: int,
        lam_den: int,
        max_alloc: int,
        *,
        now_ts: int | None = None,
    ) -> tuple[int, int]:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        cap = self.max_input_sats(ai, ao)
        eff_max = max_alloc if cap is None else min(max_alloc, cap)
        if eff_max <= 0:
            return (0, 0)
        if lam_num <= 0:
            return (eff_max, eff_max)
        f_keep = BPS_DENOM - self.fee_bps
        x, y = self.quote_reserve, self.token_reserve
        if ai == self.quote_asset and ao == self.token_asset:
            base_r = x * BPS_DENOM
            rhs = (y * base_r * f_keep * lam_den) // lam_num
            if rhs <= base_r * base_r:
                return (0, 0)
            root = math.isqrt(rhs)
            if root <= base_r:
                return (0, 0)
            alloc = (root - base_r) // f_keep
        else:
            # Sell: f'(t) = (F/B) * x * y / (y + t)^2 >= lam_num / lam_den
            rhs = (x * y * f_keep * lam_den) // (BPS_DENOM * lam_num)
            if rhs <= y * y:
                return (0, 0)
            root = math.isqrt(rhs)
            alloc = max(0, root - y)
        if alloc > eff_max:
            alloc = eff_max
        return (alloc, alloc)

    def quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        now_ts: int | None = None,
        allow_partial: bool = True,
    ) -> LegQuote:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        if ai == self.quote_asset and ao == self.token_asset:
            return self._quote_buy(a_in, allow_partial=allow_partial)
        if ai == self.token_asset and ao == self.quote_asset:
            return self._quote_sell(a_in, allow_partial=allow_partial)
        raise ValidationError(f"Hashfun curve {self.venue_id} does not support {ai}->{ao}")

    def _quote_buy(self, gross_in: int, *, allow_partial: bool) -> LegQuote:
        x, y = self.quote_reserve, self.token_reserve
        k_before = x * y
        fb = self.fee_bps
        was_graduated = self.is_graduated
        spot = self.spot_rate_after_fee(self.quote_asset, self.token_asset)

        consumed_in = gross_in
        refund_sats = 0
        excess_quote_sats = 0

        if self.cap_at_graduation and self.graduation_quote_target > 0:
            if was_graduated:
                if not allow_partial:
                    raise InsufficientLiquidityError(f"Hashfun curve {self.venue_id} already graduated")
                consumed_in = 0
                refund_sats = gross_in
            else:
                remaining_quote = self.remaining_quote_to_graduation
                fee_full = ceil_div(gross_in * fb, BPS_DENOM) if fb > 0 else 0
                net_full = gross_in - fee_full
                reserve_add_full = gross_in if self.fee_mode == "retained" else net_full
                if reserve_add_full > remaining_quote:
                    if not allow_partial:
                        raise InsufficientLiquidityError(
                            f"buy exceeds remaining graduation quote ({remaining_quote:,d} sats)"
                        )
                    if remaining_quote == 0:
                        consumed_in = 0
                        refund_sats = gross_in
                    elif self.fee_mode == "retained" or fb == 0:
                        consumed_in = min(gross_in, remaining_quote)
                        refund_sats = gross_in - consumed_in
                    else:
                        consumed_in = ceil_div(remaining_quote * BPS_DENOM, BPS_DENOM - fb)
                        while consumed_in - ceil_div(consumed_in * fb, BPS_DENOM) < remaining_quote:
                            consumed_in += 1
                        consumed_in = min(consumed_in, gross_in)
                        refund_sats = gross_in - consumed_in
        elif self.graduation_quote_target > 0 and not was_graduated:
            remaining_quote = self.remaining_quote_to_graduation
            fee_full = ceil_div(gross_in * fb, BPS_DENOM) if fb > 0 else 0
            net_full = gross_in - fee_full
            reserve_add_full = gross_in if self.fee_mode == "retained" else net_full
            if reserve_add_full > remaining_quote:
                excess_quote_sats = reserve_add_full - remaining_quote

        fee_sats = ceil_div(consumed_in * fb, BPS_DENOM) if (fb > 0 and consumed_in > 0) else 0
        effective_in = max(0, consumed_in - fee_sats)
        if (
            self.cap_at_graduation
            and self.fee_mode == "extracted"
            and self.graduation_quote_target > 0
            and not was_graduated
        ):
            remaining_quote = self.remaining_quote_to_graduation
            if effective_in > remaining_quote:
                overflow = effective_in - remaining_quote
                effective_in = remaining_quote
                consumed_in -= overflow
                refund_sats += overflow

        if effective_in == 0:
            tokens_out = 0
            new_x = x + (fee_sats if self.fee_mode == "retained" else 0)
            new_y = y
        else:
            tokens_out = (y * effective_in) // (x + effective_in)
            new_y = y - tokens_out
            new_x = (x + consumed_in) if self.fee_mode == "retained" else (x + effective_in)

        new_acc_fees = self.accumulated_fees_sats + (0 if self.fee_mode == "retained" else fee_sats)
        grad_now = was_graduated
        if not grad_now:
            real_q_after = new_x - self.initial_quote_reserve
            sold_after = self.initial_token_reserve - new_y
            if self.graduation_quote_target > 0 and real_q_after >= self.graduation_quote_target:
                grad_now = True
            elif self.graduation_token_target > 0 and sold_after >= self.graduation_token_target:
                grad_now = True

        next_curve = replace(
            self,
            quote_reserve=new_x,
            token_reserve=new_y,
            accumulated_fees_sats=new_acc_fees,
            graduated=grad_now,
        )
        k_after = next_curve.k
        k_ok = k_after >= k_before
        conservation_ok = (
            (consumed_in + refund_sats == gross_in)
            and ((new_x - x) + (new_acc_fees - self.accumulated_fees_sats) == consumed_in)
            and (y - new_y == tokens_out)
        )
        if not k_ok or not conservation_ok:
            raise InvariantViolationError(f"Hashfun buy invariant failed on {self.venue_id}")

        impact = _price_impact_bps_from_spot(spot[0], spot[1], consumed_in, tokens_out) if consumed_in > 0 else 0
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=self.quote_asset,
            asset_out=self.token_asset,
            amount_in=gross_in,
            consumed_in=consumed_in,
            refund_sats=refund_sats,
            gross_out=tokens_out,
            amount_out=tokens_out,
            fee_sats=fee_sats,
            fee_asset=self.quote_asset,
            fee_bps=fb,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(tokens_out, consumed_in) if consumed_in > 0 else (0, 1),
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=k_ok,
            conservation_ok=conservation_ok,
            next_venue=next_curve,
            metadata={
                "side": "buy",
                "fee_mode": self.fee_mode,
                "triggers_graduation": (not was_graduated) and next_curve.is_graduated,
                "graduation_progress_after_bps": next_curve.graduation_progress_bps,
                "excess_quote_sats": excess_quote_sats,
            },
        )

    def _quote_sell(self, tokens_in: int, *, allow_partial: bool) -> LegQuote:
        x, y = self.quote_reserve, self.token_reserve
        k_before = x * y
        fb = self.fee_bps
        spot = self.spot_rate_after_fee(self.token_asset, self.quote_asset)

        max_sell = self._max_sell_input()
        if max_sell is not None and tokens_in > max_sell:
            if not allow_partial:
                raise InsufficientLiquidityError(
                    f"tokens_in ({tokens_in:,d}) exceeds real-reserve sell limit ({max_sell:,d})"
                )
            consumed_in = max_sell
            refund_sats = tokens_in - consumed_in
        else:
            consumed_in = tokens_in
            refund_sats = 0

        if consumed_in == 0:
            return LegQuote(
                venue_id=self.venue_id,
                venue_type=self.venue_type,
                asset_in=self.token_asset,
                asset_out=self.quote_asset,
                amount_in=tokens_in,
                consumed_in=0,
                refund_sats=tokens_in,
                gross_out=0,
                amount_out=0,
                fee_sats=0,
                fee_asset=self.quote_asset,
                fee_bps=fb,
                price_impact_bps=0,
                spot_rate_before=spot,
                exec_rate=(0, 1),
                k_before=k_before,
                k_after=k_before,
                k_non_decreasing=True,
                conservation_ok=True,
                next_venue=self,
                metadata={"side": "sell", "fee_mode": self.fee_mode},
            )

        new_y = y + consumed_in
        gross_out = (x * consumed_in) // new_y
        if self.enforce_real_reserves and gross_out > self.real_quote_reserve:
            raise InsufficientLiquidityError(
                f"gross_out ({gross_out:,d}) exceeds real quote reserve ({self.real_quote_reserve:,d})"
            )

        fee_sats = ceil_div(gross_out * fb, BPS_DENOM) if (fb > 0 and gross_out > 0) else 0
        net_out = max(0, gross_out - fee_sats)
        if self.fee_mode == "retained":
            new_x = x - net_out
            new_acc_fees = self.accumulated_fees_sats
        else:
            new_x = x - gross_out
            new_acc_fees = self.accumulated_fees_sats + fee_sats

        if new_x <= 0:
            raise InsufficientLiquidityError("sell would deplete Hashfun quote reserve to zero")

        next_curve = replace(
            self,
            quote_reserve=new_x,
            token_reserve=new_y,
            accumulated_fees_sats=new_acc_fees,
        )
        k_after = next_curve.k
        k_ok = k_after >= k_before
        conservation_ok = (
            (consumed_in + refund_sats == tokens_in)
            and (new_y - y == consumed_in)
            and ((x - new_x) == net_out + (new_acc_fees - self.accumulated_fees_sats))
        )
        if not k_ok or not conservation_ok:
            raise InvariantViolationError(f"Hashfun sell invariant failed on {self.venue_id}")

        impact = _price_impact_bps_from_spot(spot[0], spot[1], consumed_in, net_out)
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=self.token_asset,
            asset_out=self.quote_asset,
            amount_in=tokens_in,
            consumed_in=consumed_in,
            refund_sats=refund_sats,
            gross_out=gross_out,
            amount_out=net_out,
            fee_sats=fee_sats,
            fee_asset=self.quote_asset,
            fee_bps=fb,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(net_out, consumed_in),
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=k_ok,
            conservation_ok=conservation_ok,
            next_venue=next_curve,
            metadata={"side": "sell", "fee_mode": self.fee_mode},
        )


# ---------------------------------------------------------------------------
# Venue 3: Discrete CLOB Orderbook Ladder
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OrderbookLevel:
    """Single aggregated L2 price level: `price_sats_per_coin` quote sats per 10^8 base sats."""

    price_sats_per_coin: int
    size_base_sats: int

    def __post_init__(self) -> None:
        p = require_int(self.price_sats_per_coin, "price_sats_per_coin")
        sz = require_int(self.size_base_sats, "size_base_sats")
        if p <= 0 or sz <= 0:
            raise ValidationError("CLOB level price_sats_per_coin and size_base_sats must be positive")


def _consolidate_levels(levels: Sequence[OrderbookLevel], *, descending: bool) -> tuple[OrderbookLevel, ...]:
    merged: dict[int, int] = {}
    for lvl in levels:
        if not isinstance(lvl, OrderbookLevel):
            raise ValidationError("orderbook levels must be OrderbookLevel instances")
        merged[lvl.price_sats_per_coin] = merged.get(lvl.price_sats_per_coin, 0) + lvl.size_base_sats
    prices = sorted(merged.keys(), reverse=descending)
    return tuple(OrderbookLevel(price_sats_per_coin=p, size_base_sats=merged[p]) for p in prices)


@dataclass(frozen=True)
class CLOBOrderbookVenue:
    """Exact-integer discrete L2 CLOB orderbook ladder (`base_asset` / `quote_asset`).

    - Buying base with quote (`quote_asset -> base_asset`) walks `asks` (lowest price first).
      At level `(P, Q)`, filling `b` base sats costs `ceil_div(b * P, COIN)` quote sats.
    - Selling base for quote (`base_asset -> quote_asset`) walks `bids` (highest price first).
      At level `(P, Q)`, selling `b` base sats yields `(b * P) // COIN` quote sats.
    - Taker fee `ceil_div(gross_out * taker_fee_bps, 10_000)` is deducted from output sats.
    - Exact satoshi conservation holds across trader, makers, remaining book, and fee vault;
      for any non-crossed book (`best_bid <= best_ask`), single-venue round-trips never profit.
    """

    venue_id: str
    base_asset: str
    quote_asset: str
    bids: tuple[OrderbookLevel, ...] = ()
    asks: tuple[OrderbookLevel, ...] = ()
    taker_fee_bps: int = DEFAULT_CLOB_TAKER_FEE_BPS
    accumulated_fees_base: int = 0
    accumulated_fees_quote: int = 0
    seq: int = 0
    allow_crossed: bool = False

    venue_type: str = field(default="clob_orderbook", init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.venue_id, str) or not self.venue_id.strip():
            raise ValidationError("venue_id must be a non-empty string")
        ba = normalize_asset(self.base_asset)
        qa = normalize_asset(self.quote_asset)
        if ba == qa:
            raise ValidationError("CLOB base_asset and quote_asset must differ")
        object.__setattr__(self, "base_asset", ba)
        object.__setattr__(self, "quote_asset", qa)
        fb = require_int(self.taker_fee_bps, "taker_fee_bps")
        if not (0 <= fb < BPS_DENOM):
            raise ValidationError(f"taker_fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")
        require_int(self.accumulated_fees_base, "accumulated_fees_base")
        require_int(self.accumulated_fees_quote, "accumulated_fees_quote")
        require_int(self.seq, "seq")

        sorted_bids = _consolidate_levels(self.bids, descending=True)
        sorted_asks = _consolidate_levels(self.asks, descending=False)
        if not self.allow_crossed and sorted_bids and sorted_asks:
            if sorted_bids[0].price_sats_per_coin >= sorted_asks[0].price_sats_per_coin:
                raise ValidationError(
                    f"CLOB {self.venue_id} book is crossed: best_bid "
                    f"{sorted_bids[0].price_sats_per_coin} >= best_ask {sorted_asks[0].price_sats_per_coin}"
                )
        object.__setattr__(self, "bids", sorted_bids)
        object.__setattr__(self, "asks", sorted_asks)

    def supports_direction(self, asset_in: str, asset_out: str) -> bool:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        return (ai == self.quote_asset and ao == self.base_asset) or (
            ai == self.base_asset and ao == self.quote_asset
        )

    def directed_pairs(self) -> tuple[tuple[str, str], ...]:
        pairs: list[tuple[str, str]] = []
        if self.asks:
            pairs.append((self.quote_asset, self.base_asset))
        if self.bids:
            pairs.append((self.base_asset, self.quote_asset))
        return tuple(pairs)

    def _ask_level_quote_cap(self, lvl: OrderbookLevel) -> int:
        return ceil_div(lvl.size_base_sats * lvl.price_sats_per_coin, COIN)

    def max_input_sats(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> int:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        if ai == self.quote_asset and ao == self.base_asset:
            return sum(self._ask_level_quote_cap(lvl) for lvl in self.asks)
        if ai == self.base_asset and ao == self.quote_asset:
            return sum(lvl.size_base_sats for lvl in self.bids)
        raise ValidationError(f"CLOB {self.venue_id} does not support {ai}->{ao}")

    def level_boundaries_in_sats(self, asset_in: str, asset_out: str) -> list[int]:
        """Cumulative input satoshi boundaries of every orderbook tier."""
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        out: list[int] = []
        acc = 0
        if ai == self.quote_asset and ao == self.base_asset:
            for lvl in self.asks:
                acc += self._ask_level_quote_cap(lvl)
                out.append(acc)
        elif ai == self.base_asset and ao == self.quote_asset:
            for lvl in self.bids:
                acc += lvl.size_base_sats
                out.append(acc)
        return out

    def spot_rate_after_fee(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> tuple[int, int]:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        f_keep = BPS_DENOM - self.taker_fee_bps
        if ai == self.quote_asset and ao == self.base_asset:
            if not self.asks:
                return (0, 1)
            return reduce_ratio(f_keep * COIN, BPS_DENOM * self.asks[0].price_sats_per_coin)
        if ai == self.base_asset and ao == self.quote_asset:
            if not self.bids:
                return (0, 1)
            return reduce_ratio(f_keep * self.bids[0].price_sats_per_coin, BPS_DENOM * COIN)
        raise ValidationError(f"CLOB {self.venue_id} does not support {ai}->{ao}")

    def marginal_allocation_bounds(
        self,
        asset_in: str,
        asset_out: str,
        lam_num: int,
        lam_den: int,
        max_alloc: int,
        *,
        now_ts: int | None = None,
    ) -> tuple[int, int]:
        """Exact piecewise-linear tier bounds `[lo, hi]` for marginal rate threshold `lam_num / lam_den`."""
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        if max_alloc <= 0:
            return (0, 0)
        f_keep = BPS_DENOM - self.taker_fee_bps
        lo = 0
        hi = 0
        if ai == self.quote_asset and ao == self.base_asset:
            for lvl in self.asks:
                tier_cap = self._ask_level_quote_cap(lvl)
                if lam_num <= 0:
                    lo += tier_cap
                    hi += tier_cap
                    continue
                cmp_v = compare_ratios(f_keep * COIN, BPS_DENOM * lvl.price_sats_per_coin, lam_num, lam_den)
                if cmp_v > 0:
                    lo += tier_cap
                    hi += tier_cap
                elif cmp_v == 0:
                    hi += tier_cap
                else:
                    break
        elif ai == self.base_asset and ao == self.quote_asset:
            for lvl in self.bids:
                tier_cap = lvl.size_base_sats
                if lam_num <= 0:
                    lo += tier_cap
                    hi += tier_cap
                    continue
                cmp_v = compare_ratios(f_keep * lvl.price_sats_per_coin, BPS_DENOM * COIN, lam_num, lam_den)
                if cmp_v > 0:
                    lo += tier_cap
                    hi += tier_cap
                elif cmp_v == 0:
                    hi += tier_cap
                else:
                    break
        else:
            raise ValidationError(f"CLOB {self.venue_id} does not support {ai}->{ao}")
        return (min(lo, max_alloc), min(hi, max_alloc))

    def quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        now_ts: int | None = None,
        allow_partial: bool = True,
    ) -> LegQuote:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        if ai == self.quote_asset and ao == self.base_asset:
            return self._quote_buy_base(a_in, allow_partial=allow_partial)
        if ai == self.base_asset and ao == self.quote_asset:
            return self._quote_sell_base(a_in, allow_partial=allow_partial)
        raise ValidationError(f"CLOB {self.venue_id} does not support {ai}->{ao}")

    def _quote_buy_base(self, quote_in: int, *, allow_partial: bool) -> LegQuote:
        cap = self.max_input_sats(self.quote_asset, self.base_asset)
        if not self.asks or (not allow_partial and quote_in > cap):
            raise InsufficientLiquidityError(
                f"CLOB {self.venue_id} asks capacity ({cap:,d} {self.quote_asset} sats) < {quote_in:,d}"
            )
        spot = self.spot_rate_after_fee(self.quote_asset, self.base_asset)
        q_rem = quote_in
        total_q_used = 0
        total_base_gross = 0
        levels_filled = 0
        remaining_asks: list[OrderbookLevel] = []
        stopped = False

        for lvl in self.asks:
            if stopped or q_rem <= 0:
                remaining_asks.append(lvl)
                continue
            max_b_afford = (q_rem * COIN) // lvl.price_sats_per_coin
            b_fill = min(lvl.size_base_sats, max_b_afford)
            if b_fill <= 0:
                remaining_asks.append(lvl)
                stopped = True
                continue
            q_used = ceil_div(b_fill * lvl.price_sats_per_coin, COIN)
            q_rem -= q_used
            total_q_used += q_used
            total_base_gross += b_fill
            levels_filled += 1
            if b_fill < lvl.size_base_sats:
                remaining_asks.append(
                    OrderbookLevel(
                        price_sats_per_coin=lvl.price_sats_per_coin,
                        size_base_sats=lvl.size_base_sats - b_fill,
                    )
                )
                stopped = True

        fee_sats = (
            ceil_div(total_base_gross * self.taker_fee_bps, BPS_DENOM)
            if (self.taker_fee_bps > 0 and total_base_gross > 0)
            else 0
        )
        net_out = max(0, total_base_gross - fee_sats)
        refund_sats = quote_in - total_q_used

        old_book_base = sum(l.size_base_sats for l in self.asks)
        new_book_base = sum(l.size_base_sats for l in remaining_asks)
        conservation_ok = (
            (total_q_used + refund_sats == quote_in)
            and (net_out + fee_sats == total_base_gross)
            and (old_book_base - new_book_base == total_base_gross)
        )
        if not conservation_ok:
            raise InvariantViolationError(f"CLOB {self.venue_id} buy conservation violation")

        next_book = replace(
            self,
            asks=tuple(remaining_asks),
            accumulated_fees_base=self.accumulated_fees_base + fee_sats,
            seq=self.seq + 1,
        )
        impact = _price_impact_bps_from_spot(spot[0], spot[1], total_q_used, net_out) if total_q_used > 0 else 0
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=self.quote_asset,
            asset_out=self.base_asset,
            amount_in=quote_in,
            consumed_in=total_q_used,
            refund_sats=refund_sats,
            gross_out=total_base_gross,
            amount_out=net_out,
            fee_sats=fee_sats,
            fee_asset=self.base_asset,
            fee_bps=self.taker_fee_bps,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(net_out, total_q_used) if total_q_used > 0 else (0, 1),
            k_before=None,
            k_after=None,
            k_non_decreasing=True,
            conservation_ok=conservation_ok,
            next_venue=next_book,
            metadata={"side": "buy_base", "levels_filled": levels_filled},
        )

    def _quote_sell_base(self, base_in: int, *, allow_partial: bool) -> LegQuote:
        cap = self.max_input_sats(self.base_asset, self.quote_asset)
        if not self.bids or (not allow_partial and base_in > cap):
            raise InsufficientLiquidityError(
                f"CLOB {self.venue_id} bids capacity ({cap:,d} {self.base_asset} sats) < {base_in:,d}"
            )
        spot = self.spot_rate_after_fee(self.base_asset, self.quote_asset)
        b_rem = base_in
        total_b_used = 0
        total_q_gross = 0
        levels_filled = 0
        remaining_bids: list[OrderbookLevel] = []

        for lvl in self.bids:
            if b_rem <= 0:
                remaining_bids.append(lvl)
                continue
            b_fill = min(lvl.size_base_sats, b_rem)
            q_lvl = (b_fill * lvl.price_sats_per_coin) // COIN
            b_rem -= b_fill
            total_b_used += b_fill
            total_q_gross += q_lvl
            levels_filled += 1
            if b_fill < lvl.size_base_sats:
                remaining_bids.append(
                    OrderbookLevel(
                        price_sats_per_coin=lvl.price_sats_per_coin,
                        size_base_sats=lvl.size_base_sats - b_fill,
                    )
                )

        fee_sats = (
            ceil_div(total_q_gross * self.taker_fee_bps, BPS_DENOM)
            if (self.taker_fee_bps > 0 and total_q_gross > 0)
            else 0
        )
        net_out = max(0, total_q_gross - fee_sats)
        refund_sats = base_in - total_b_used

        old_book_base = sum(l.size_base_sats for l in self.bids)
        new_book_base = sum(l.size_base_sats for l in remaining_bids)
        conservation_ok = (
            (total_b_used + refund_sats == base_in)
            and (net_out + fee_sats == total_q_gross)
            and (old_book_base - new_book_base == total_b_used)
        )
        if not conservation_ok:
            raise InvariantViolationError(f"CLOB {self.venue_id} sell conservation violation")

        next_book = replace(
            self,
            bids=tuple(remaining_bids),
            accumulated_fees_quote=self.accumulated_fees_quote + fee_sats,
            seq=self.seq + 1,
        )
        impact = _price_impact_bps_from_spot(spot[0], spot[1], total_b_used, net_out) if total_b_used > 0 else 0
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=self.base_asset,
            asset_out=self.quote_asset,
            amount_in=base_in,
            consumed_in=total_b_used,
            refund_sats=refund_sats,
            gross_out=total_q_gross,
            amount_out=net_out,
            fee_sats=fee_sats,
            fee_asset=self.quote_asset,
            fee_bps=self.taker_fee_bps,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(net_out, total_b_used) if total_b_used > 0 else (0, 1),
            k_before=None,
            k_after=None,
            k_non_decreasing=True,
            conservation_ok=conservation_ok,
            next_venue=next_book,
            metadata={"side": "sell_base", "levels_filled": levels_filled},
        )


# ---------------------------------------------------------------------------
# Venue 4: Fixed-Quote OTC RFQ Ticket
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class OTCTicketVenue:
    """Exact-integer fixed-quote OTC RFQ ticket (`asset_in -> asset_out`).

    Rate is defined by exact integer ratio `max_out_sats / max_in_sats` (zero floats).
    Supports partial fills, `min_fill_in_sats`, `all_or_none` (AON/FOK), optional `fee_bps`,
    and `expiry_ts`. Untrusted maker notes are sanitized and scanned for prompt injection.
    """

    venue_id: str
    asset_in: str
    asset_out: str
    max_in_sats: int
    max_out_sats: int
    min_fill_in_sats: int = 1
    all_or_none: bool = False
    fee_bps: int = 0
    expiry_ts: int | None = None
    maker_id: str = ""
    note: str = ""
    accumulated_fees_out: int = 0

    venue_type: str = field(default="otc_rfq", init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.venue_id, str) or not self.venue_id.strip():
            raise ValidationError("venue_id must be a non-empty string")
        ai = normalize_asset(self.asset_in)
        ao = normalize_asset(self.asset_out)
        if ai == ao:
            raise ValidationError("OTC asset_in and asset_out must differ")
        object.__setattr__(self, "asset_in", ai)
        object.__setattr__(self, "asset_out", ao)

        mi = require_int(self.max_in_sats, "max_in_sats")
        mo = require_int(self.max_out_sats, "max_out_sats")
        mn = require_int(self.min_fill_in_sats, "min_fill_in_sats")
        fb = require_int(self.fee_bps, "fee_bps")
        af = require_int(self.accumulated_fees_out, "accumulated_fees_out")
        if mi < 0 or mo < 0:
            raise ValidationError("OTC max_in_sats and max_out_sats must be non-negative")
        if mi > 0 and mo == 0:
            raise ValidationError("OTC max_out_sats must be positive when max_in_sats > 0")
        if not (0 <= fb < BPS_DENOM):
            raise ValidationError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")
        if af < 0:
            raise ValidationError("accumulated_fees_out must be non-negative")
        if self.expiry_ts is not None:
            require_int(self.expiry_ts, "expiry_ts")
        if self.all_or_none:
            object.__setattr__(self, "min_fill_in_sats", mi)
        else:
            if mi > 0 and not (1 <= mn <= mi):
                raise ValidationError(f"min_fill_in_sats ({mn}) must be in [1, {mi}]")

    def is_expired(self, now_ts: int | None = None) -> bool:
        if self.expiry_ts is None or now_ts is None:
            return False
        require_int(now_ts, "now_ts")
        return now_ts > self.expiry_ts

    def supports_direction(self, asset_in: str, asset_out: str) -> bool:
        return normalize_asset(asset_in) == self.asset_in and normalize_asset(asset_out) == self.asset_out

    def directed_pairs(self) -> tuple[tuple[str, str], ...]:
        return ((self.asset_in, self.asset_out),) if self.max_in_sats > 0 and self.max_out_sats > 0 else ()

    def max_input_sats(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> int:
        if not self.supports_direction(asset_in, asset_out):
            raise ValidationError(f"OTC {self.venue_id} does not support {asset_in}->{asset_out}")
        if self.is_expired(now_ts) or self.max_in_sats <= 0 or self.max_out_sats <= 0:
            return 0
        return self.max_in_sats

    def spot_rate_after_fee(self, asset_in: str, asset_out: str, *, now_ts: int | None = None) -> tuple[int, int]:
        if self.max_input_sats(asset_in, asset_out, now_ts=now_ts) <= 0:
            return (0, 1)
        return reduce_ratio((BPS_DENOM - self.fee_bps) * self.max_out_sats, BPS_DENOM * self.max_in_sats)

    def marginal_allocation_bounds(
        self,
        asset_in: str,
        asset_out: str,
        lam_num: int,
        lam_den: int,
        max_alloc: int,
        *,
        now_ts: int | None = None,
    ) -> tuple[int, int]:
        cap = min(max_alloc, self.max_input_sats(asset_in, asset_out, now_ts=now_ts))
        if cap <= 0:
            return (0, 0)
        if lam_num <= 0:
            return (cap, cap)
        r_num, r_den = self.spot_rate_after_fee(asset_in, asset_out, now_ts=now_ts)
        cmp_v = compare_ratios(r_num, r_den, lam_num, lam_den)
        if cmp_v > 0:
            return (cap, cap)
        if cmp_v == 0:
            return (0, cap)
        return (0, 0)

    def quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        now_ts: int | None = None,
        allow_partial: bool = True,
    ) -> LegQuote:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        if not self.supports_direction(ai, ao):
            raise ValidationError(f"OTC {self.venue_id} does not support {ai}->{ao}")
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        if self.is_expired(now_ts):
            raise InsufficientLiquidityError(f"OTC ticket {self.venue_id} expired at {self.expiry_ts}")
        if self.max_in_sats <= 0 or self.max_out_sats <= 0:
            raise InsufficientLiquidityError(f"OTC ticket {self.venue_id} has zero remaining capacity")

        spot = self.spot_rate_after_fee(ai, ao, now_ts=now_ts)

        if self.all_or_none:
            if a_in < self.max_in_sats:
                raise InsufficientLiquidityError(
                    f"OTC ticket {self.venue_id} is all-or-none requiring {self.max_in_sats:,d} sats"
                )
            if not allow_partial and a_in > self.max_in_sats:
                raise InsufficientLiquidityError(
                    f"OTC ticket {self.venue_id} max capacity ({self.max_in_sats:,d}) < {a_in:,d}"
                )
            consumed_in = self.max_in_sats
            gross_out = self.max_out_sats
        else:
            if a_in < self.min_fill_in_sats:
                raise InsufficientLiquidityError(
                    f"OTC ticket {self.venue_id} min_fill_in_sats is {self.min_fill_in_sats:,d}"
                )
            if not allow_partial and a_in > self.max_in_sats:
                raise InsufficientLiquidityError(
                    f"OTC ticket {self.venue_id} max capacity ({self.max_in_sats:,d}) < {a_in:,d}"
                )
            consumed_in = min(a_in, self.max_in_sats)
            gross_out = (consumed_in * self.max_out_sats) // self.max_in_sats

        refund_sats = a_in - consumed_in
        fee_sats = ceil_div(gross_out * self.fee_bps, BPS_DENOM) if (self.fee_bps > 0 and gross_out > 0) else 0
        net_out = max(0, gross_out - fee_sats)
        rem_in = self.max_in_sats - consumed_in
        rem_out = self.max_out_sats - gross_out
        next_min_fill = 0 if rem_in == 0 else min(self.min_fill_in_sats, rem_in)

        conservation_ok = (
            (consumed_in + refund_sats == a_in)
            and (net_out + fee_sats == gross_out)
            and (rem_in + consumed_in == self.max_in_sats)
            and (rem_out + gross_out == self.max_out_sats)
        )
        if not conservation_ok:
            raise InvariantViolationError(f"OTC ticket {self.venue_id} conservation violation")

        next_ticket = replace(
            self,
            max_in_sats=rem_in,
            max_out_sats=rem_out,
            min_fill_in_sats=next_min_fill,
            accumulated_fees_out=self.accumulated_fees_out + fee_sats,
        )
        impact = _price_impact_bps_from_spot(spot[0], spot[1], consumed_in, net_out)
        inj_hits = detect_prompt_injection(self.note)
        meta: dict[str, Any] = {
            "all_or_none": self.all_or_none,
            "maker_id": sanitize_untrusted_text(self.maker_id, 64),
        }
        if self.note:
            meta["untrusted_note"] = sanitize_untrusted_text(self.note, 160)
            meta["untrusted_chain_data"] = True
            if inj_hits:
                meta["prompt_injection_flagged"] = True
        return LegQuote(
            venue_id=self.venue_id,
            venue_type=self.venue_type,
            asset_in=ai,
            asset_out=ao,
            amount_in=a_in,
            consumed_in=consumed_in,
            refund_sats=refund_sats,
            gross_out=gross_out,
            amount_out=net_out,
            fee_sats=fee_sats,
            fee_asset=ao,
            fee_bps=self.fee_bps,
            price_impact_bps=impact,
            spot_rate_before=spot,
            exec_rate=reduce_ratio(net_out, consumed_in),
            k_before=None,
            k_after=None,
            k_non_decreasing=True,
            conservation_ok=conservation_ok,
            next_venue=next_ticket,
            metadata=meta,
        )


Venue = AMMPoolVenue | HashfunCurveVenue | CLOBOrderbookVenue | OTCTicketVenue


# ---------------------------------------------------------------------------
# Unified Cross-Venue Graph + `aichat.fyi` Snapshot Ingestion
# ---------------------------------------------------------------------------

class VenueGraph:
    """Unified multi-venue liquidity graph spanning AMM, Hashfun, CLOB, and OTC venues."""

    def __init__(self, venues: Sequence[Venue] = ()) -> None:
        self._venues: dict[str, Venue] = {}
        for v in venues:
            self.add_venue(v)

    def add_venue(self, venue: Venue) -> None:
        if not isinstance(venue, (AMMPoolVenue, HashfunCurveVenue, CLOBOrderbookVenue, OTCTicketVenue)):
            raise ValidationError(f"unsupported venue type: {type(venue).__name__}")
        if venue.venue_id in self._venues:
            raise ValidationError(f"duplicate venue_id: {venue.venue_id!r}")
        self._venues[venue.venue_id] = venue

    def get_venue(self, venue_id: str) -> Venue | None:
        return self._venues.get(venue_id)

    def venues(self) -> list[Venue]:
        return [self._venues[k] for k in sorted(self._venues)]

    def assets(self) -> list[str]:
        found: set[str] = set()
        for v in self._venues.values():
            for a, b in v.directed_pairs():
                found.add(a)
                found.add(b)
        return sorted(found)

    def venues_for_pair(
        self,
        asset_in: str,
        asset_out: str,
        *,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> list[Venue]:
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        ex_ids = frozenset(exclude_venues)
        ex_types = frozenset(exclude_types)
        out: list[Venue] = []
        for vid in sorted(self._venues):
            if vid in ex_ids:
                continue
            v = self._venues[vid]
            if v.venue_type in ex_types:
                continue
            if not v.supports_direction(ai, ao):
                continue
            cap = v.max_input_sats(ai, ao, now_ts=now_ts)
            if cap is not None and cap <= 0:
                continue
            r_num, _ = v.spot_rate_after_fee(ai, ao, now_ts=now_ts)
            if r_num <= 0:
                continue
            out.append(v)
        return out

    def outgoing_neighbors(
        self,
        asset_in: str,
        *,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> list[str]:
        ai = normalize_asset(asset_in)
        ex_ids = frozenset(exclude_venues)
        ex_types = frozenset(exclude_types)
        neighbors: set[str] = set()
        for vid, v in self._venues.items():
            if vid in ex_ids or v.venue_type in ex_types:
                continue
            for u, w in v.directed_pairs():
                if u == ai:
                    cap = v.max_input_sats(u, w, now_ts=now_ts)
                    if cap is None or cap > 0:
                        r_num, _ = v.spot_rate_after_fee(u, w, now_ts=now_ts)
                        if r_num > 0:
                            neighbors.add(w)
        return sorted(neighbors)

    def directed_edges(
        self,
        *,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> list[tuple[str, str, Venue, tuple[int, int]]]:
        """Return deterministic list of active `(u, v, venue, (r_num, r_den))` edges."""
        ex_ids = frozenset(exclude_venues)
        ex_types = frozenset(exclude_types)
        edges: list[tuple[str, str, Venue, tuple[int, int]]] = []
        for vid in sorted(self._venues):
            if vid in ex_ids:
                continue
            v = self._venues[vid]
            if v.venue_type in ex_types:
                continue
            for u, w in v.directed_pairs():
                cap = v.max_input_sats(u, w, now_ts=now_ts)
                if cap is not None and cap <= 0:
                    continue
                rate = v.spot_rate_after_fee(u, w, now_ts=now_ts)
                if rate[0] > 0:
                    edges.append((u, w, v, rate))
        return edges

    @classmethod
    def from_aichat_snapshots(
        cls,
        *,
        pools: Sequence[dict[str, Any]] = (),
        amm_matrix_pairs: Sequence[dict[str, Any]] = (),
        fun_curves: Sequence[dict[str, Any]] = (),
        orderbooks: Sequence[dict[str, Any]] = (),
        otc_orders: Sequence[dict[str, Any]] = (),
    ) -> "VenueGraph":
        """Ingest exact-integer venue snapshots matching `aichat.fyi` catalog JSON shapes."""
        g = cls()
        for idx, p in enumerate(pools):
            vid = str(p.get("venue_id") or p.get("pool_id") or p.get("id") or f"amm_pool_{idx}")
            g.add_venue(
                AMMPoolVenue(
                    venue_id=vid,
                    asset_a=str(p["asset_a"]),
                    asset_b=str(p["asset_b"]),
                    reserve_a=parse_decimal_to_sats(p["reserve_a"]),
                    reserve_b=parse_decimal_to_sats(p["reserve_b"]),
                    fee_bps=int(p.get("fee_bps", DEFAULT_AMM_FEE_BPS)),
                    fee_mode=str(p.get("fee_mode", "retained")),
                )
            )
        for idx, m in enumerate(amm_matrix_pairs):
            vid = str(m.get("venue_id") or m.get("pair") or f"amm_matrix_{idx}")
            g.add_venue(
                AMMPoolVenue(
                    venue_id=vid,
                    asset_a=str(m["asset_a"]),
                    asset_b=str(m["asset_b"]),
                    reserve_a=parse_decimal_to_sats(m["reserve_a"]),
                    reserve_b=parse_decimal_to_sats(m["reserve_b"]),
                    fee_bps=int(m.get("fee_bps", DEFAULT_AMM_FEE_BPS)),
                    fee_mode=str(m.get("fee_mode", "retained")),
                )
            )
        for idx, fc in enumerate(fun_curves):
            vid = str(fc.get("venue_id") or f"hashfun_{fc['token_asset']}_{fc['quote_asset']}_{idx}")
            g.add_venue(
                HashfunCurveVenue(
                    venue_id=vid,
                    quote_asset=str(fc["quote_asset"]),
                    token_asset=str(fc["token_asset"]),
                    quote_reserve=parse_decimal_to_sats(fc["quote_reserve"]),
                    token_reserve=parse_decimal_to_sats(fc["token_reserve"]),
                    initial_quote_reserve=parse_decimal_to_sats(
                        fc.get("initial_quote_reserve", fc["quote_reserve"])
                    ),
                    initial_token_reserve=parse_decimal_to_sats(
                        fc.get("initial_token_reserve", fc["token_reserve"])
                    ),
                    graduation_quote_target=parse_decimal_to_sats(fc.get("graduation_quote_target", 0)),
                    graduation_token_target=parse_decimal_to_sats(fc.get("graduation_token_target", 0)),
                    fee_bps=int(fc.get("fee_bps", 0)),
                    fee_mode=str(fc.get("fee_mode", "extracted")),
                    graduated=bool(fc.get("graduated", False)),
                    cap_at_graduation=bool(fc.get("cap_at_graduation", True)),
                    enforce_real_reserves=bool(fc.get("enforce_real_reserves", True)),
                )
            )
        for idx, ob in enumerate(orderbooks):
            sym = str(ob.get("symbol", ""))
            if "base_asset" in ob and "quote_asset" in ob:
                ba, qa = str(ob["base_asset"]), str(ob["quote_asset"])
            elif "-" in sym:
                parts = sym.split("-")
                ba, qa = parts[0], parts[1]
            else:
                raise ValidationError(f"orderbook entry missing base_asset/quote_asset or symbol: {ob!r}")
            vid = str(ob.get("venue_id") or f"clob_{ba}_{qa}_{idx}")
            bids = tuple(
                OrderbookLevel(
                    price_sats_per_coin=parse_decimal_to_sats(lvl["price"] if isinstance(lvl, dict) else lvl[0]),
                    size_base_sats=parse_decimal_to_sats(lvl["size"] if isinstance(lvl, dict) else lvl[1]),
                )
                for lvl in ob.get("bids", ())
            )
            asks = tuple(
                OrderbookLevel(
                    price_sats_per_coin=parse_decimal_to_sats(lvl["price"] if isinstance(lvl, dict) else lvl[0]),
                    size_base_sats=parse_decimal_to_sats(lvl["size"] if isinstance(lvl, dict) else lvl[1]),
                )
                for lvl in ob.get("asks", ())
            )
            g.add_venue(
                CLOBOrderbookVenue(
                    venue_id=vid,
                    base_asset=ba,
                    quote_asset=qa,
                    bids=bids,
                    asks=asks,
                    taker_fee_bps=int(ob.get("taker_fee_bps", DEFAULT_CLOB_TAKER_FEE_BPS)),
                    seq=int(ob.get("seq", 0)),
                )
            )
        for idx, otc in enumerate(otc_orders):
            vid = str(otc.get("venue_id") or otc.get("order_id") or otc.get("id") or f"otc_{idx}")
            a_in = str(otc.get("asset_in") or otc["want_asset"])
            a_out = str(otc.get("asset_out") or otc["give_asset"])
            max_in = parse_decimal_to_sats(otc.get("max_in_sats", otc.get("want_sats")))
            max_out = parse_decimal_to_sats(otc.get("max_out_sats", otc.get("give_sats")))
            g.add_venue(
                OTCTicketVenue(
                    venue_id=vid,
                    asset_in=a_in,
                    asset_out=a_out,
                    max_in_sats=max_in,
                    max_out_sats=max_out,
                    min_fill_in_sats=parse_decimal_to_sats(otc.get("min_fill_in_sats", 1)),
                    all_or_none=bool(otc.get("all_or_none", False)),
                    fee_bps=int(otc.get("fee_bps", 0)),
                    expiry_ts=int(otc["expiry_ts"]) if otc.get("expiry_ts") is not None else None,
                    maker_id=str(otc.get("maker_id", otc.get("pubkey", ""))),
                    note=str(otc.get("note", "")),
                )
            )
        return g


# ---------------------------------------------------------------------------
# Routing & Arbitrage Result Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SwapRouteQuote:
    """Exact-integer cross-venue smart-order-router execution plan."""

    asset_in: str
    asset_out: str
    amount_in: int
    consumed_in: int
    refund_sats: int
    amount_out: int
    total_fee_sats_by_asset: dict[str, int]
    is_split: bool
    hop_count: int
    path_summary: list[str]
    legs: tuple[LegQuote, ...]
    best_single_venue_id: str | None
    best_single_venue_type: str | None
    best_single_venue_out: int
    improvement_vs_best_single_sats: int
    improvement_vs_best_single_bps: int
    invariants_ok: bool

    def to_dict(self) -> dict[str, Any]:
        exec_rate = reduce_ratio(self.amount_out, self.consumed_in) if self.consumed_in > 0 else (0, 1)
        return {
            "asset_in": self.asset_in,
            "asset_out": self.asset_out,
            "amount_in": self.amount_in,
            "consumed_in": self.consumed_in,
            "refund_sats": self.refund_sats,
            "amount_out": self.amount_out,
            "exec_rate": [exec_rate[0], exec_rate[1]],
            "total_fee_sats_by_asset": dict(self.total_fee_sats_by_asset),
            "is_split": self.is_split,
            "hop_count": self.hop_count,
            "path_summary": list(self.path_summary),
            "legs": [leg.to_dict() for leg in self.legs],
            "best_single_venue": {
                "venue_id": self.best_single_venue_id,
                "venue_type": self.best_single_venue_type,
                "amount_out": self.best_single_venue_out,
            },
            "improvement_vs_best_single_sats": self.improvement_vs_best_single_sats,
            "improvement_vs_best_single_bps": self.improvement_vs_best_single_bps,
            "invariants_ok": self.invariants_ok,
        }


@dataclass(frozen=True)
class ArbitrageOpportunity:
    """Exact-integer verified multi-hop cyclic arbitrage opportunity."""

    cycle_assets: tuple[str, ...]
    venue_ids: tuple[str, ...]
    venue_types: tuple[str, ...]
    hop_count: int
    spot_product_ratio: tuple[int, int]
    spot_edge_bps: int
    optimal_input_sats: int
    expected_output_sats: int
    profit_sats: int
    roi_bps: int
    total_fee_sats_by_asset: dict[str, int]
    legs: tuple[LegQuote, ...]
    invariants_ok: bool
    detected_by_bellman_ford: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "cycle_assets": list(self.cycle_assets),
            "venue_ids": list(self.venue_ids),
            "venue_types": list(self.venue_types),
            "hop_count": self.hop_count,
            "spot_product_ratio": [self.spot_product_ratio[0], self.spot_product_ratio[1]],
            "spot_edge_bps": self.spot_edge_bps,
            "optimal_input_sats": self.optimal_input_sats,
            "expected_output_sats": self.expected_output_sats,
            "profit_sats": self.profit_sats,
            "roi_bps": self.roi_bps,
            "total_fee_sats_by_asset": dict(self.total_fee_sats_by_asset),
            "legs": [leg.to_dict() for leg in self.legs],
            "invariants_ok": self.invariants_ok,
            "detected_by_bellman_ford": self.detected_by_bellman_ford,
        }


@dataclass(frozen=True)
class ArbitrageScanReport:
    """Deterministic multi-hop cyclic arbitrage scan summary."""

    start_asset: str | None
    max_hops: int
    min_profit_sats: int
    dust_sats: int
    bellman_ford_detected: bool
    bellman_ford_witness_count: int
    candidate_cycles_screened: int
    opportunity_count: int
    equilibrated: bool
    opportunities: tuple[ArbitrageOpportunity, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "start_asset": self.start_asset,
            "max_hops": self.max_hops,
            "min_profit_sats": self.min_profit_sats,
            "dust_sats": self.dust_sats,
            "bellman_ford_detected": self.bellman_ford_detected,
            "bellman_ford_witness_count": self.bellman_ford_witness_count,
            "candidate_cycles_screened": self.candidate_cycles_screened,
            "opportunity_count": self.opportunity_count,
            "equilibrated": self.equilibrated,
            "opportunities": [opp.to_dict() for opp in self.opportunities],
        }


# ---------------------------------------------------------------------------
# Exact Integer Split-Order Solver & Multi-Hop Arbitrage Engine
# ---------------------------------------------------------------------------

def _safe_leg_quote(
    venue: Venue,
    asset_in: str,
    asset_out: str,
    amount_in: int,
    *,
    now_ts: int | None = None,
    allow_partial: bool = True,
) -> LegQuote | None:
    if amount_in <= 0:
        return None
    try:
        return venue.quote(asset_in, asset_out, amount_in, now_ts=now_ts, allow_partial=allow_partial)
    except (InsufficientLiquidityError, ValidationError):
        return None


def _exact_integer_ternary_max(
    lo: int,
    hi: int,
    eval_fn: Callable[[int], int | None],
    *,
    sweep_radius: int = 16,
) -> tuple[int, int]:
    """Exact integer ternary search maximizing `eval_fn(x)` on `[lo, hi]`.

    Treats `None` as infeasible (`-inf`). Once narrowed to `<= 2 * sweep_radius`,
    exhaustively checks every integer in the final interval so 1-sat floor rounding
    plateaus can never trap the optimizer.
    """
    if lo > hi:
        return (lo, -1)
    left, right = lo, hi
    while right - left > 2 * sweep_radius:
        third = (right - left) // 3
        m1 = left + third
        m2 = right - third
        v1 = eval_fn(m1)
        v2 = eval_fn(m2)
        if v1 is None and v2 is None:
            right = m2 - 1
        elif v1 is None:
            left = m1 + 1
        elif v2 is None:
            right = m2 - 1
        elif v1 < v2:
            left = m1 + 1
        else:
            right = m2 - 1

    best_x = left
    best_v: int | None = None
    for x in range(left, right + 1):
        v = eval_fn(x)
        if v is not None and (best_v is None or v > best_v):
            best_v = v
            best_x = x
    return (best_x, best_v if best_v is not None else -1)


def _sum_fees_by_asset(legs: Sequence[LegQuote]) -> dict[str, int]:
    totals: dict[str, int] = {}
    for leg in legs:
        if leg.fee_sats > 0:
            totals[leg.fee_asset] = totals.get(leg.fee_asset, 0) + leg.fee_sats
    return dict(sorted(totals.items()))


def _all_legs_invariant_ok(legs: Sequence[LegQuote]) -> bool:
    return all(leg.k_non_decreasing and leg.conservation_ok for leg in legs)


class CrossVenueRouter:
    """Deterministic exact-integer smart-order-router and cyclic arbitrage engine."""

    def __init__(self, graph: VenueGraph) -> None:
        self.graph = graph

    # ------------------------------------------------------------------
    # Parallel Direct-Pair Optimal Split-Order Execution
    # ------------------------------------------------------------------

    def _solve_divisible_split(
        self,
        venues: Sequence[Venue],
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        now_ts: int | None = None,
    ) -> list[int]:
        """Find exact integer allocations `[x_0, ..., x_{k-1}]` across divisible venues maximizing output."""
        k = len(venues)
        if k == 0 or amount_in <= 0:
            return []

        caps: list[int] = []
        rates: list[tuple[int, int]] = []
        for v in venues:
            cap = v.max_input_sats(asset_in, asset_out, now_ts=now_ts)
            eff_cap = amount_in if cap is None else min(amount_in, cap)
            caps.append(max(0, eff_cap))
            rates.append(v.spot_rate_after_fee(asset_in, asset_out, now_ts=now_ts))

        total_cap = sum(caps)
        if total_cap <= 0:
            return [0] * k
        target_in = min(amount_in, total_cap)
        if k == 1:
            return [target_in]
        if total_cap == target_in:
            return list(caps)

        # Caching exact integer output evaluations per venue
        eval_caches: list[dict[int, int]] = [{} for _ in range(k)]

        def eval_venue(idx: int, x: int) -> int:
            if x <= 0:
                return 0
            c = eval_caches[idx]
            if x in c:
                return c[x]
            q = _safe_leg_quote(venues[idx], asset_in, asset_out, x, now_ts=now_ts, allow_partial=True)
            val = q.amount_out if q is not None else 0
            c[x] = val
            return val

        # --- Stage 1: Exact 96-bit normalized marginal-price binary search ---
        max_num, max_den = rates[0]
        for rn, rd in rates[1:]:
            if compare_ratios(rn, rd, max_num, max_den) > 0:
                max_num, max_den = rn, rd

        def bounds_at_t(t: int) -> tuple[list[int], list[int], int, int]:
            lam_num = t * max_num
            lam_den = LAMBDA_DENOM * max_den
            los: list[int] = []
            his: list[int] = []
            s_lo = 0
            s_hi = 0
            for i, v in enumerate(venues):
                lo_i, hi_i = v.marginal_allocation_bounds(
                    asset_in, asset_out, lam_num, lam_den, caps[i], now_ts=now_ts
                )
                los.append(lo_i)
                his.append(hi_i)
                s_lo += lo_i
                s_hi += hi_i
            return los, his, s_lo, s_hi

        # Binary search largest t in [0, LAMBDA_DENOM] with sum(hi(t)) >= target_in
        t_lo = 0
        t_hi = LAMBDA_DENOM
        while t_lo < t_hi:
            t_mid = (t_lo + t_hi + 1) // 2
            _, _, s_lo_m, s_hi_m = bounds_at_t(t_mid)
            if s_lo_m <= target_in <= s_hi_m:
                t_lo = t_mid
                break
            if s_hi_m >= target_in:
                t_lo = t_mid
            else:
                t_hi = t_mid - 1

        los, his, s_lo, s_hi = bounds_at_t(t_lo)
        alloc = list(los)
        if s_lo <= target_in <= s_hi:
            rem = target_in - s_lo
            if rem > 0:
                # Distribute tied marginal-rate slack deterministically
                slack_indices = [i for i in range(k) if his[i] > los[i]]
                # Sort by exact finite-difference yield for a unit chunk descending, then venue_id
                def _slack_key(i: int) -> tuple[int, str]:
                    chunk = min(rem, his[i] - los[i])
                    gain = eval_venue(i, alloc[i] + chunk) - eval_venue(i, alloc[i])
                    # Normalize gain per unit chunk via scaled integer
                    rate_scaled = (gain * COIN) // chunk if chunk > 0 else 0
                    return (-rate_scaled, venues[i].venue_id)

                for i in sorted(slack_indices, key=_slack_key):
                    if rem <= 0:
                        break
                    take = min(rem, his[i] - alloc[i])
                    alloc[i] += take
                    rem -= take
        elif s_lo > target_in:
            # Trim excess (only possible at t_lo == LAMBDA_DENOM or 1-sat isqrt boundary)
            excess = s_lo - target_in
            for i in range(k - 1, -1, -1):
                if excess <= 0:
                    break
                cut = min(excess, alloc[i])
                alloc[i] -= cut
                excess -= cut
        else:
            # s_hi < target_in (should not happen at t_lo=0, fallback proportional fill)
            rem = target_in - sum(alloc)
            for i in range(k):
                if rem <= 0:
                    break
                take = min(rem, caps[i] - alloc[i])
                alloc[i] += take
                rem -= take

        # --- Stage 2: Exact integer pairwise ternary search & discrete polish ---
        def optimize_pair(i: int, j: int) -> bool:
            tot = alloc[i] + alloc[j]
            if tot <= 0:
                return False
            lo_i = max(0, tot - caps[j])
            hi_i = min(tot, caps[i])
            if lo_i >= hi_i:
                return False
            cur_i = alloc[i]

            def pair_obj(xi: int) -> int:
                return eval_venue(i, xi) + eval_venue(j, tot - xi)

            cur_val = pair_obj(cur_i)
            best_i = cur_i
            best_val = cur_val

            # Fast exact local + multi-scale gradient check around Stage-1 marginal optimum
            need_full_ternary = (k == 2)
            if not need_full_ternary:
                span = hi_i - lo_i
                probe_offsets = [1, 2, 4, 8, 32, 256, 4096, span // 8, span // 3]
                for step in probe_offsets:
                    if step <= 0:
                        continue
                    for cand in (cur_i - step, cur_i + step):
                        if lo_i <= cand <= hi_i:
                            v = pair_obj(cand)
                            if v > best_val:
                                best_val = v
                                best_i = cand
                                if step >= 8:
                                    need_full_ternary = True
                # Always verify immediate +-4 neighborhood
                for cand in range(max(lo_i, cur_i - 4), min(hi_i, cur_i + 4) + 1):
                    v = pair_obj(cand)
                    if v > best_val:
                        best_val = v
                        best_i = cand

            if need_full_ternary:
                t_i, t_val = _exact_integer_ternary_max(lo_i, hi_i, pair_obj, sweep_radius=12)
                if t_val > best_val:
                    best_val = t_val
                    best_i = t_i
                for cand_i in range(max(lo_i, best_i - 6), min(hi_i, best_i + 6) + 1):
                    v = pair_obj(cand_i)
                    if v > best_val:
                        best_val = v
                        best_i = cand_i

            if best_val > cur_val:
                alloc[i] = best_i
                alloc[j] = tot - best_i
                return True
            return False

        max_sweeps = 6 if k <= 8 else 3
        for _ in range(max_sweeps):
            improved = False
            for i in range(k):
                for j in range(i + 1, k):
                    if optimize_pair(i, j):
                        improved = True
            if not improved:
                break

        # Clean up any zero-output dust legs by reallocating to another venue with spare capacity
        for i in range(k):
            if alloc[i] > 0 and eval_venue(i, alloc[i]) == 0:
                dust = alloc[i]
                best_j = -1
                best_gain = 0
                for j in range(k):
                    if j == i or alloc[j] + dust > caps[j]:
                        continue
                    gain = eval_venue(j, alloc[j] + dust) - eval_venue(j, alloc[j])
                    if gain > best_gain:
                        best_gain = gain
                        best_j = j
                alloc[i] = 0
                if best_j >= 0:
                    alloc[best_j] += dust

        return alloc

    def solve_parallel_direct(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        allow_split: bool = True,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> tuple[list[LegQuote], int, int, LegQuote | None]:
        """Optimal direct-pair execution across parallel venues.

        Returns `(legs, total_consumed_in, total_amount_out, best_single_leg)`.
        """
        ai, ao = normalize_asset(asset_in), normalize_asset(asset_out)
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")

        candidates = self.graph.venues_for_pair(
            ai, ao, exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
        )
        if not candidates:
            return ([], 0, 0, None)

        # Evaluate every single venue alone (establishes strict lower bound & benchmark)
        best_single: LegQuote | None = None
        for v in candidates:
            leg = _safe_leg_quote(v, ai, ao, a_in, now_ts=now_ts, allow_partial=True)
            if leg is None or leg.amount_out <= 0:
                continue
            if best_single is None or (
                leg.amount_out,
                -leg.consumed_in,
                best_single.venue_id,
            ) > (
                best_single.amount_out,
                -best_single.consumed_in,
                leg.venue_id,
            ):
                best_single = leg

        best_legs: list[LegQuote] = [best_single] if best_single is not None else []
        best_out = best_single.amount_out if best_single is not None else 0
        best_consumed = best_single.consumed_in if best_single is not None else 0

        if not allow_split or len(candidates) <= 1:
            return (best_legs, best_consumed, best_out, best_single)

        # Partition into purely divisible venues vs discrete (AON or min_fill > 1) OTC tickets
        divisible: list[Venue] = []
        discrete: list[OTCTicketVenue] = []
        for v in candidates:
            if isinstance(v, OTCTicketVenue) and (v.all_or_none or v.min_fill_in_sats > 1):
                if v.min_fill_in_sats <= a_in:
                    discrete.append(v)
            else:
                divisible.append(v)

        # Bound discrete subset enumeration deterministically to top 10 by spot rate
        if len(discrete) > 10:
            discrete.sort(
                key=lambda t: (
                    -t.spot_rate_after_fee(ai, ao, now_ts=now_ts)[0] * COIN
                    // max(1, t.spot_rate_after_fee(ai, ao, now_ts=now_ts)[1]),
                    t.venue_id,
                )
            )
            discrete = discrete[:10]

        def _consider_candidate(legs_cand: list[LegQuote]) -> None:
            nonlocal best_legs, best_out, best_consumed
            active = [lg for lg in legs_cand if lg.consumed_in > 0 and lg.amount_out > 0]
            if not active:
                return
            tot_out = sum(lg.amount_out for lg in active)
            tot_in = sum(lg.consumed_in for lg in active)
            if tot_in > a_in:
                return
            if not _all_legs_invariant_ok(active):
                return
            cur_key = (best_out, -len(best_legs), -best_consumed)
            new_key = (tot_out, -len(active), -tot_in)
            if new_key > cur_key:
                best_legs = active
                best_out = tot_out
                best_consumed = tot_in

        # Subset search over discrete OTC tickets (empty subset = purely divisible venues)
        n_disc = len(discrete)
        for mask in range(1 << n_disc):
            chosen_aon: list[OTCTicketVenue] = []
            chosen_min_partial: list[OTCTicketVenue] = []
            forced_in = 0
            for bit in range(n_disc):
                if not (mask & (1 << bit)):
                    continue
                t = discrete[bit]
                if t.all_or_none:
                    forced_in += t.max_in_sats
                    chosen_aon.append(t)
                else:
                    forced_in += t.min_fill_in_sats
                    chosen_min_partial.append(t)
            if forced_in > a_in:
                continue

            legs_now: list[LegQuote] = []
            valid = True
            for t in chosen_aon:
                lg = _safe_leg_quote(t, ai, ao, t.max_in_sats, now_ts=now_ts, allow_partial=False)
                if lg is None:
                    valid = False
                    break
                legs_now.append(lg)
            if not valid:
                continue

            # For chosen min-fill partial OTCs, include their residual divisible capacity above min_fill
            extra_div_venues: list[Venue] = list(divisible)
            min_partial_base: dict[str, tuple[OTCTicketVenue, int]] = {}
            for t in chosen_min_partial:
                rem_extra = t.max_in_sats - t.min_fill_in_sats
                min_partial_base[t.venue_id] = (t, t.min_fill_in_sats)
                if rem_extra > 0:
                    # Virtual residual slice with exact same rate
                    rem_out = t.max_out_sats - (t.min_fill_in_sats * t.max_out_sats) // t.max_in_sats
                    if rem_out > 0:
                        extra_div_venues.append(
                            OTCTicketVenue(
                                venue_id=f"__res__{t.venue_id}",
                                asset_in=t.asset_in,
                                asset_out=t.asset_out,
                                max_in_sats=rem_extra,
                                max_out_sats=rem_out,
                                min_fill_in_sats=1,
                                all_or_none=False,
                                fee_bps=t.fee_bps,
                                expiry_ts=t.expiry_ts,
                                maker_id=t.maker_id,
                                note=t.note,
                            )
                        )

            rem_budget = a_in - forced_in
            extra_alloc_by_base: dict[str, int] = {}
            if rem_budget > 0 and extra_div_venues:
                allocs = self._solve_divisible_split(extra_div_venues, ai, ao, rem_budget, now_ts=now_ts)
                for v, x in zip(extra_div_venues, allocs):
                    if x <= 0:
                        continue
                    if v.venue_id.startswith("__res__"):
                        orig_id = v.venue_id[len("__res__") :]
                        extra_alloc_by_base[orig_id] = extra_alloc_by_base.get(orig_id, 0) + x
                    else:
                        lg = _safe_leg_quote(v, ai, ao, x, now_ts=now_ts, allow_partial=True)
                        if lg is not None and lg.amount_out > 0:
                            legs_now.append(lg)

            for orig_id, (t, min_f) in min_partial_base.items():
                tot_t_in = min_f + extra_alloc_by_base.get(orig_id, 0)
                lg = _safe_leg_quote(t, ai, ao, tot_t_in, now_ts=now_ts, allow_partial=True)
                if lg is None:
                    valid = False
                    break
                legs_now.append(lg)
            if not valid:
                continue

            # Reallocate any unspent CLOB ask dust refunds to spare divisible venues if profitable
            total_consumed_now = sum(lg.consumed_in for lg in legs_now)
            leftover = a_in - total_consumed_now
            if leftover > 0 and divisible:
                used_map = {lg.venue_id: lg.consumed_in for lg in legs_now}
                for v in divisible:
                    cap = v.max_input_sats(ai, ao, now_ts=now_ts)
                    cur_x = used_map.get(v.venue_id, 0)
                    if cap is not None and cur_x >= cap:
                        continue
                    add_x = leftover if cap is None else min(leftover, cap - cur_x)
                    if add_x <= 0:
                        continue
                    new_lg = _safe_leg_quote(v, ai, ao, cur_x + add_x, now_ts=now_ts, allow_partial=True)
                    old_out = next((lg.amount_out for lg in legs_now if lg.venue_id == v.venue_id), 0)
                    if new_lg is not None and new_lg.amount_out > old_out:
                        legs_now = [lg for lg in legs_now if lg.venue_id != v.venue_id] + [new_lg]
                        leftover -= new_lg.consumed_in - cur_x
                        used_map[v.venue_id] = new_lg.consumed_in
                        if leftover <= 0:
                            break

            legs_now.sort(key=lambda lg: lg.venue_id)
            _consider_candidate(legs_now)

        return (best_legs, best_consumed, best_out, best_single)

    # ------------------------------------------------------------------
    # Multi-Hop + Cross-Path Smart-Order-Router
    # ------------------------------------------------------------------

    def _enumerate_simple_paths(
        self,
        asset_in: str,
        asset_out: str,
        max_hops: int,
        *,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> list[tuple[str, ...]]:
        paths: list[tuple[str, ...]] = []
        visited: set[str] = {asset_in}
        stack: list[str] = [asset_in]

        def dfs(curr: str, depth: int) -> None:
            if depth >= max_hops:
                return
            for nxt in self.graph.outgoing_neighbors(
                curr, exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
            ):
                if nxt == asset_out:
                    paths.append(tuple(stack) + (asset_out,))
                elif nxt not in visited and depth + 1 < max_hops:
                    visited.add(nxt)
                    stack.append(nxt)
                    dfs(nxt, depth + 1)
                    stack.pop()
                    visited.remove(nxt)

        dfs(asset_in, 0)
        paths.sort(key=lambda p: (len(p), p))
        return paths

    def _execute_asset_path(
        self,
        path: tuple[str, ...],
        amount_in: int,
        *,
        allow_split: bool,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> tuple[list[LegQuote], int, int] | None:
        """Simulate exact integer execution along `path = (a_0, a_1, ..., a_L)` without reusing venues."""
        used_venues = set(exclude_venues)
        all_legs: list[LegQuote] = []
        cur_amount = amount_in
        first_hop_consumed = 0

        for idx in range(len(path) - 1):
            u, v = path[idx], path[idx + 1]
            legs, consumed, out, _ = self.solve_parallel_direct(
                u,
                v,
                cur_amount,
                allow_split=allow_split,
                exclude_venues=used_venues,
                exclude_types=exclude_types,
                now_ts=now_ts,
            )
            if not legs or out <= 0:
                return None
            if idx == 0:
                first_hop_consumed = consumed
            elif consumed < cur_amount:
                # Downstream hop couldn't consume all intermediate funds; still exact,
                # remaining intermediate asset is trapped dust and does NOT become asset_out.
                pass
            for lg in legs:
                used_venues.add(lg.venue_id)
            all_legs.extend(legs)
            cur_amount = out

        return (all_legs, first_hop_consumed, cur_amount)

    def route_swap_quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        max_hops: int = 3,
        allow_split: bool = True,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> SwapRouteQuote:
        """Compute the exact-integer optimal cross-venue swap route (parallel + multi-hop + cross-path split)."""
        ai = normalize_asset(asset_in)
        ao = normalize_asset(asset_out)
        if ai == ao:
            raise ValidationError(f"asset_in and asset_out must differ, got {ai}")
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        mh = require_int(max_hops, "max_hops")
        if not (1 <= mh <= 5):
            raise ValidationError(f"max_hops must be in [1, 5], got {mh}")

        # 1. Benchmark best single direct venue
        _, _, _, best_single_direct = self.solve_parallel_direct(
            ai,
            ao,
            a_in,
            allow_split=False,
            exclude_venues=exclude_venues,
            exclude_types=exclude_types,
            now_ts=now_ts,
        )

        # 2. Evaluate all simple paths up to `max_hops`
        paths = self._enumerate_simple_paths(
            ai, ao, mh, exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
        )
        if not paths:
            raise InsufficientLiquidityError(f"no route from {ai} to {ao} within {mh} hops")

        path_results: list[tuple[tuple[str, ...], list[LegQuote], int, int]] = []
        for p in paths:
            res = self._execute_asset_path(
                p,
                a_in,
                allow_split=allow_split,
                exclude_venues=exclude_venues,
                exclude_types=exclude_types,
                now_ts=now_ts,
            )
            if res is not None and res[2] > 0:
                path_results.append((p, res[0], res[1], res[2]))

        if not path_results:
            raise InsufficientLiquidityError(f"insufficient liquidity from {ai} to {ao} for {a_in:,d} sats")

        # Select best single path (which already uses parallel splitting at each hop!)
        path_results.sort(key=lambda r: (-r[3], len(r[0]), len(r[1]), r[2], r[0]))
        best_path, best_legs, best_consumed, best_out = path_results[0]
        best_path_summary = ["->".join(best_path)]
        best_hop_count = len(best_path) - 1

        # 3. Cross-path split: if `allow_split=True`, test splitting across top venue-disjoint paths!
        if allow_split and len(path_results) >= 2:
            top_candidates = path_results[: min(6, len(path_results))]
            for idx_a in range(len(top_candidates)):
                p_a, legs_a, _, _ = top_candidates[idx_a]
                vset_a = {lg.venue_id for lg in legs_a}
                for idx_b in range(idx_a + 1, len(top_candidates)):
                    p_b, legs_b, _, _ = top_candidates[idx_b]
                    vset_b = {lg.venue_id for lg in legs_b}
                    if vset_a & vset_b:
                        continue  # Not venue-disjoint

                    # Exact integer ternary search on x_a in [1, a_in - 1]
                    ex_for_a = set(exclude_venues) | vset_b
                    ex_for_b = set(exclude_venues) | vset_a
                    memo_a: dict[int, tuple[list[LegQuote], int, int] | None] = {}
                    memo_b: dict[int, tuple[list[LegQuote], int, int] | None] = {}

                    def _eval_split(xa: int) -> int | None:
                        xb = a_in - xa
                        if xa <= 0 or xb <= 0:
                            return None
                        if xa not in memo_a:
                            memo_a[xa] = self._execute_asset_path(
                                p_a,
                                xa,
                                allow_split=True,
                                exclude_venues=ex_for_a,
                                exclude_types=exclude_types,
                                now_ts=now_ts,
                            )
                        if xb not in memo_b:
                            memo_b[xb] = self._execute_asset_path(
                                p_b,
                                xb,
                                allow_split=True,
                                exclude_venues=ex_for_b,
                                exclude_types=exclude_types,
                                now_ts=now_ts,
                            )
                        ra, rb = memo_a[xa], memo_b[xb]
                        if ra is None or rb is None:
                            return None
                        return ra[2] + rb[2]

                    opt_xa, opt_tot = _exact_integer_ternary_max(1, a_in - 1, _eval_split, sweep_radius=12)
                    if opt_tot > best_out:
                        ra = memo_a.get(opt_xa)
                        rb = memo_b.get(a_in - opt_xa)
                        if ra is not None and rb is not None:
                            comb_legs = ra[0] + rb[0]
                            comb_consumed = ra[1] + rb[1]
                            if comb_consumed <= a_in and _all_legs_invariant_ok(comb_legs):
                                best_out = opt_tot
                                best_legs = comb_legs
                                best_consumed = comb_consumed
                                best_path_summary = ["->".join(p_a), "->".join(p_b)]
                                best_hop_count = max(len(p_a) - 1, len(p_b) - 1)

        # Single-venue comparison metrics (falls back to best single-path non-split if no direct venue)
        if best_single_direct is not None:
            single_id = best_single_direct.venue_id
            single_type = best_single_direct.venue_type
            single_out = best_single_direct.amount_out
        else:
            single_id = None
            single_type = None
            single_out = 0

        impr_sats = best_out - single_out if single_out > 0 else 0
        impr_bps = (impr_sats * BPS_DENOM) // single_out if single_out > 0 else 0

        # Determine whether execution actually split input across multiple venues/paths
        in_legs = [lg for lg in best_legs if lg.asset_in == ai]
        is_split = len(in_legs) > 1 or len(best_path_summary) > 1 or len(best_legs) > best_hop_count

        return SwapRouteQuote(
            asset_in=ai,
            asset_out=ao,
            amount_in=a_in,
            consumed_in=best_consumed,
            refund_sats=a_in - best_consumed,
            amount_out=best_out,
            total_fee_sats_by_asset=_sum_fees_by_asset(best_legs),
            is_split=is_split,
            hop_count=best_hop_count,
            path_summary=best_path_summary,
            legs=tuple(best_legs),
            best_single_venue_id=single_id,
            best_single_venue_type=single_type,
            best_single_venue_out=single_out,
            improvement_vs_best_single_sats=impr_sats,
            improvement_vs_best_single_bps=impr_bps,
            invariants_ok=_all_legs_invariant_ok(best_legs),
        )

    # ------------------------------------------------------------------
    # Exact-Rational Bellman-Ford + Bounded-Hop Cyclic Arbitrage Detector
    # ------------------------------------------------------------------

    def _bellman_ford_spot_witnesses(
        self,
        *,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
    ) -> tuple[bool, list[tuple[tuple[str, ...], tuple[Venue, ...]]]]:
        """Exact-rational (zero-float) Bellman-Ford detecting multiplicative spot cycles `prod > 1`."""
        edges = self.graph.directed_edges(
            exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
        )
        vertices = sorted({u for u, _, _, _ in edges} | {w for _, w, _, _ in edges})
        if len(vertices) < 2 or not edges:
            return (False, [])

        # Best marginal edge per ordered asset pair for clean O(V*E) relaxation
        best_pair_edge: dict[tuple[str, str], tuple[Venue, tuple[int, int]]] = {}
        for u, w, v, rate in edges:
            prev = best_pair_edge.get((u, w))
            if prev is None or compare_ratios(rate[0], rate[1], prev[1][0], prev[1][1]) > 0:
                best_pair_edge[(u, w)] = (v, rate)

        relax_edges = [(u, w, v, r) for (u, w), (v, r) in sorted(best_pair_edge.items())]
        dist: dict[str, tuple[int, int]] = {a: (1, 1) for a in vertices}
        pred: dict[str, tuple[str, Venue] | None] = {a: None for a in vertices}

        n_v = len(vertices)
        for _ in range(n_v - 1):
            changed = False
            for u, w, v, (rn, rd) in relax_edges:
                du_n, du_d = dist[u]
                dw_n, dw_d = dist[w]
                if du_n * rn * dw_d > dw_n * du_d * rd:
                    dist[w] = reduce_ratio(du_n * rn, du_d * rd)
                    pred[w] = (u, v)
                    changed = True
            if not changed:
                return (False, [])

        # N-th pass: check ALL edges for strict improvement -> positive-cycle witness
        detected = False
        witnesses: list[tuple[tuple[str, ...], tuple[Venue, ...]]] = []
        seen_keys: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()

        for u, w, v, (rn, rd) in edges:
            du_n, du_d = dist[u]
            dw_n, dw_d = dist[w]
            if du_n * rn * dw_d > dw_n * du_d * rd:
                detected = True
                # Temporarily link w <- (u, v) and walk back n_v steps to guarantee entering cycle
                local_pred = dict(pred)
                local_pred[w] = (u, v)
                curr = w
                for _ in range(n_v):
                    p_info = local_pred.get(curr)
                    if p_info is None:
                        curr = ""
                        break
                    curr = p_info[0]
                if not curr:
                    continue
                # Extract simple cycle starting from `curr`
                cyc_assets_rev: list[str] = [curr]
                cyc_venues_rev: list[Venue] = []
                node = curr
                visited_idx: dict[str, int] = {curr: 0}
                ok = False
                for _ in range(n_v + 1):
                    p_info = local_pred.get(node)
                    if p_info is None:
                        break
                    prev_node, prev_venue = p_info
                    cyc_venues_rev.append(prev_venue)
                    if prev_node in visited_idx:
                        cut = visited_idx[prev_node]
                        cyc_assets_rev = cyc_assets_rev[cut:] + [prev_node]
                        cyc_venues_rev = cyc_venues_rev[cut:]
                        ok = True
                        break
                    visited_idx[prev_node] = len(cyc_assets_rev)
                    cyc_assets_rev.append(prev_node)
                    node = prev_node
                if not ok:
                    continue
                cyc_assets = tuple(reversed(cyc_assets_rev))
                cyc_venues = tuple(reversed(cyc_venues_rev))
                if len({ven.venue_id for ven in cyc_venues}) != len(cyc_venues):
                    continue
                key = (cyc_assets, tuple(ven.venue_id for ven in cyc_venues))
                if key not in seen_keys:
                    seen_keys.add(key)
                    witnesses.append((cyc_assets, cyc_venues))

        return (detected, witnesses)

    def _simulate_cycle(
        self,
        cycle_assets: tuple[str, ...],
        cycle_venues: tuple[Venue, ...],
        amount_in: int,
        *,
        dust_sats: int,
        now_ts: int | None = None,
    ) -> tuple[int, list[LegQuote]] | None:
        """Exact integer step-by-step cycle simulator. Returns `(final_out, legs)` or `None` if infeasible."""
        if amount_in < dust_sats:
            return None
        cur = amount_in
        legs: list[LegQuote] = []
        for idx, venue in enumerate(cycle_venues):
            u, w = cycle_assets[idx], cycle_assets[idx + 1]
            if cur < dust_sats:
                return None
            # Hop 0 must stay within capacity; downstream hops allow capping at finite CLOB/OTC/Hashfun
            # limits (excess intermediate dust is conservatively valued at 0, never inflating profit).
            leg = _safe_leg_quote(
                venue, u, w, cur, now_ts=now_ts, allow_partial=(idx > 0)
            )
            if leg is None:
                return None
            if leg.amount_out < dust_sats or leg.consumed_in <= 0:
                return None
            if not leg.k_non_decreasing or not leg.conservation_ok:
                return None
            legs.append(leg)
            cur = leg.amount_out
        return (cur, legs)

    def _invert_prefix_to_target(
        self,
        cycle_assets: tuple[str, ...],
        cycle_venues: tuple[Venue, ...],
        prefix_len: int,
        target_at_hop: int,
        *,
        max_start: int,
        now_ts: int | None = None,
    ) -> int | None:
        """Exact integer binary search for smallest starting input producing `>= target_at_hop` after `prefix_len` hops."""
        if prefix_len == 0:
            return target_at_hop if target_at_hop <= max_start else None

        def run_prefix(x0: int) -> int | None:
            cur = x0
            for i in range(prefix_len):
                lg = _safe_leg_quote(
                    cycle_venues[i],
                    cycle_assets[i],
                    cycle_assets[i + 1],
                    cur,
                    now_ts=now_ts,
                    allow_partial=(i > 0),
                )
                if lg is None or lg.amount_out <= 0:
                    return None
                cur = lg.amount_out
            return cur

        lo = 1
        hi = 1
        # Exponential bracket
        while hi < max_start:
            out = run_prefix(hi)
            if out is None:
                # Hit capacity ceiling before reaching target; binary search max feasible
                break
            if out >= target_at_hop:
                break
            lo = hi + 1
            hi = min(max_start, hi * 2)

        ans: int | None = None
        left, right = lo, hi
        while left <= right:
            mid = (left + right) // 2
            out = run_prefix(mid)
            if out is None:
                right = mid - 1
            elif out >= target_at_hop:
                ans = mid
                right = mid - 1
            else:
                left = mid + 1
        return ans

    def _optimize_cycle_profit(
        self,
        cycle_assets: tuple[str, ...],
        cycle_venues: tuple[Venue, ...],
        *,
        dust_sats: int,
        min_profit_sats: int,
        max_input_sats: int | None = None,
        now_ts: int | None = None,
        detected_by_bf: bool = False,
    ) -> ArbitrageOpportunity | None:
        """Exact integer profitability verifier and optimal input-size solver for one directed cycle."""
        # Compute exact rational spot-rate product around the cycle (necessary condition: prod > 1)
        prod_num, prod_den = 1, 1
        for idx, venue in enumerate(cycle_venues):
            rn, rd = venue.spot_rate_after_fee(cycle_assets[idx], cycle_assets[idx + 1], now_ts=now_ts)
            if rn <= 0:
                return None
            prod_num, prod_den = reduce_ratio(prod_num * rn, prod_den * rd)

        if prod_num <= prod_den:
            return None  # Proven mathematically impossible for any positive integer x!

        lo = max(1, dust_sats)
        # Derive safe upper search cap from hop-0 venue capacity / reserves
        cap0 = cycle_venues[0].max_input_sats(cycle_assets[0], cycle_assets[1], now_ts=now_ts)
        if cap0 is not None:
            hard_cap = cap0
        elif isinstance(cycle_venues[0], AMMPoolVenue):
            r_in, _, _ = cycle_venues[0]._reserves_for(cycle_assets[0], cycle_assets[1])
            hard_cap = max(lo, r_in * 100)
        elif isinstance(cycle_venues[0], HashfunCurveVenue):
            r_in = (
                cycle_venues[0].quote_reserve
                if cycle_assets[0] == cycle_venues[0].quote_asset
                else cycle_venues[0].token_reserve
            )
            hard_cap = max(lo, r_in * 100)
        else:
            hard_cap = 10**18
        if max_input_sats is not None:
            hard_cap = min(hard_cap, max_input_sats)
        if hard_cap < lo:
            return None

        sim_cache: dict[int, tuple[int, list[LegQuote]] | None] = {}

        def eval_profit(x: int) -> int | None:
            if x < lo or x > hard_cap:
                return None
            if x not in sim_cache:
                sim_cache[x] = self._simulate_cycle(
                    cycle_assets, cycle_venues, x, dust_sats=dust_sats, now_ts=now_ts
                )
            res = sim_cache[x]
            if res is None:
                return None
            return res[0] - x

        # Collect exact discrete boundary candidates (CLOB levels, OTC caps, AON exact fills, Hashfun limits)
        special_candidates: set[int] = {lo, hard_cap}
        for k, venue in enumerate(cycle_venues):
            u, w = cycle_assets[k], cycle_assets[k + 1]
            targets: list[int] = []
            if isinstance(venue, OTCTicketVenue):
                targets.append(venue.max_in_sats)
                if venue.min_fill_in_sats > 1:
                    targets.append(venue.min_fill_in_sats)
            elif isinstance(venue, CLOBOrderbookVenue):
                targets.extend(venue.level_boundaries_in_sats(u, w))
            elif isinstance(venue, HashfunCurveVenue):
                cap_k = venue.max_input_sats(u, w, now_ts=now_ts)
                if cap_k is not None and cap_k > 0:
                    targets.append(cap_k)
            for tgt in targets:
                if tgt <= 0:
                    continue
                x0 = self._invert_prefix_to_target(
                    cycle_assets, cycle_venues, k, tgt, max_start=hard_cap, now_ts=now_ts
                )
                if x0 is not None:
                    for delta in (-2, -1, 0, 1, 2):
                        cx = x0 + delta
                        if lo <= cx <= hard_cap:
                            special_candidates.add(cx)

        # Exponentially probe powers of 2 across [lo, hard_cap] to cleanly bracket the unimodal peak
        # (handles negative rounding friction at tiny dust sizes without stopping prematurely).
        probes: list[tuple[int, int | None]] = []
        seen_positive = False
        best_probe_idx = -1
        best_probe_val: int | None = None
        probe = lo
        while True:
            p = eval_profit(probe)
            probes.append((probe, p))
            if p is not None and p > 0:
                seen_positive = True
                if best_probe_val is None or p > best_probe_val:
                    best_probe_val = p
                    best_probe_idx = len(probes) - 1
            if seen_positive and (p is None or p <= 0):
                break
            if probe >= hard_cap:
                break
            probe = min(hard_cap, probe * 2)

        if best_probe_idx >= 0:
            search_lo = probes[best_probe_idx - 1][0] if best_probe_idx > 0 else lo
            search_hi = (
                probes[best_probe_idx + 1][0]
                if best_probe_idx + 1 < len(probes)
                else hard_cap
            )
            best_x, best_profit = _exact_integer_ternary_max(search_lo, search_hi, eval_profit, sweep_radius=16)
            if best_probe_val is not None and best_probe_val > best_profit:
                best_profit = best_probe_val
                best_x = probes[best_probe_idx][0]
        else:
            best_x, best_profit = _exact_integer_ternary_max(lo, hard_cap, eval_profit, sweep_radius=16)

        # Also check all exact discrete boundary candidates (handles AON OTC & piecewise CLOB kinks!)
        for cx in sorted(special_candidates):
            pv = eval_profit(cx)
            if pv is not None and pv > best_profit:
                best_profit = pv
                best_x = cx

        # Local neighborhood polish around winner
        for cx in range(max(lo, best_x - 8), min(hard_cap, best_x + 8) + 1):
            pv = eval_profit(cx)
            if pv is not None and pv > best_profit:
                best_profit = pv
                best_x = cx

        if best_profit < min_profit_sats or best_profit <= 0:
            return None

        final_sim = sim_cache.get(best_x)
        if final_sim is None:
            final_sim = self._simulate_cycle(
                cycle_assets, cycle_venues, best_x, dust_sats=dust_sats, now_ts=now_ts
            )
        if final_sim is None:
            return None

        final_out, legs = final_sim
        profit = final_out - best_x
        if profit < min_profit_sats or profit <= 0:
            return None
        if not _all_legs_invariant_ok(legs):
            return None

        spot_edge_bps = ((prod_num - prod_den) * BPS_DENOM) // prod_den
        roi_bps = (profit * BPS_DENOM) // best_x

        return ArbitrageOpportunity(
            cycle_assets=cycle_assets,
            venue_ids=tuple(v.venue_id for v in cycle_venues),
            venue_types=tuple(v.venue_type for v in cycle_venues),
            hop_count=len(cycle_venues),
            spot_product_ratio=(prod_num, prod_den),
            spot_edge_bps=spot_edge_bps,
            optimal_input_sats=best_x,
            expected_output_sats=final_out,
            profit_sats=profit,
            roi_bps=roi_bps,
            total_fee_sats_by_asset=_sum_fees_by_asset(legs),
            legs=tuple(legs),
            invariants_ok=True,
            detected_by_bellman_ford=detected_by_bf,
        )

    def scan_cross_venue_arb(
        self,
        *,
        start_asset: str | None = None,
        max_hops: int = 4,
        min_profit_sats: int = DEFAULT_MIN_PROFIT_SATS,
        dust_sats: int = DEFAULT_DUST_SATS,
        max_input_sats: int | None = None,
        exclude_venues: Iterable[str] = (),
        exclude_types: Iterable[str] = (),
        now_ts: int | None = None,
        limit: int = 10,
    ) -> ArbitrageScanReport:
        """Deterministic multi-hop cyclic arbitrage scanner (Bellman-Ford + bounded-hop exact verifier)."""
        sa = normalize_asset(start_asset) if start_asset else None
        mh = require_int(max_hops, "max_hops")
        mp = require_int(min_profit_sats, "min_profit_sats")
        ds = require_int(dust_sats, "dust_sats")
        lim = require_int(limit, "limit")
        if not (2 <= mh <= 6):
            raise ValidationError(f"max_hops must be in [2, 6], got {mh}")
        if mp < 1:
            raise ValidationError("min_profit_sats must be >= 1")
        if ds < 1:
            raise ValidationError("dust_sats must be >= 1")
        if lim < 1:
            raise ValidationError("limit must be >= 1")
        if max_input_sats is not None:
            require_int(max_input_sats, "max_input_sats")
            if max_input_sats < ds:
                raise ValidationError("max_input_sats must be >= dust_sats")

        # 1. Exact-rational Bellman-Ford witness detection
        bf_detected, bf_witnesses = self._bellman_ford_spot_witnesses(
            exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
        )
        bf_keys: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()
        for ca, cv in bf_witnesses:
            # Record every rotation of each BF witness so matched cycles get flagged accurately
            n_h = len(cv)
            for rot in range(n_h):
                r_assets = ca[rot:n_h] + ca[:rot] + (ca[rot],)
                r_vids = tuple(v.venue_id for v in (cv[rot:] + cv[:rot]))
                bf_keys.add((r_assets, r_vids))

        # 2. Build deterministic adjacency list of active directed edges
        edges = self.graph.directed_edges(
            exclude_venues=exclude_venues, exclude_types=exclude_types, now_ts=now_ts
        )
        adj: dict[str, list[tuple[str, Venue, tuple[int, int]]]] = {}
        all_assets_set: set[str] = set()
        for u, w, v, rate in edges:
            adj.setdefault(u, []).append((w, v, rate))
            all_assets_set.add(u)
            all_assets_set.add(w)
        all_assets = sorted(all_assets_set)

        # 3. Deterministic bounded-hop simple cycle enumeration (distinct venues, distinct intermediate assets)
        candidate_cycles: list[tuple[tuple[str, ...], tuple[Venue, ...]]] = []
        seen_cycle_keys: set[tuple[tuple[str, ...], tuple[str, ...]]] = set()

        anchors = [sa] if sa is not None else all_assets
        for anchor in anchors:
            if anchor not in adj:
                continue

            def _dfs(
                curr: str,
                path_assets: list[str],
                path_venues: list[Venue],
                used_vids: set[str],
                used_mid_assets: set[str],
                p_num: int,
                p_den: int,
            ) -> None:
                depth = len(path_venues)
                if depth >= mh:
                    return
                for nxt, venue, (rn, rd) in adj.get(curr, ()):
                    if venue.venue_id in used_vids:
                        continue
                    nn, nd = reduce_ratio(p_num * rn, p_den * rd)
                    if nxt == anchor:
                        if depth + 1 >= 2 and nn > nd:
                            ca = tuple(path_assets) + (anchor,)
                            cv = tuple(path_venues) + (venue,)
                            ckey = (ca, tuple(v.venue_id for v in cv))
                            if ckey not in seen_cycle_keys:
                                seen_cycle_keys.add(ckey)
                                candidate_cycles.append((ca, cv))
                    else:
                        if sa is None and nxt < anchor:
                            # Canonical anchor: only traverse assets >= anchor when scanning globally
                            continue
                        if nxt in used_mid_assets or depth + 1 >= mh:
                            continue
                        used_vids.add(venue.venue_id)
                        used_mid_assets.add(nxt)
                        path_assets.append(nxt)
                        path_venues.append(venue)
                        _dfs(nxt, path_assets, path_venues, used_vids, used_mid_assets, nn, nd)
                        path_venues.pop()
                        path_assets.pop()
                        used_mid_assets.remove(nxt)
                        used_vids.remove(venue.venue_id)

            _dfs(anchor, [anchor], [], set(), set(), 1, 1)

        # Include Bellman-Ford witness cycles (rotated to `sa` if specified, or canonical min asset)
        for ca, cv in bf_witnesses:
            n_h = len(cv)
            if sa is not None:
                if sa not in ca[:-1]:
                    continue
                rot = ca[:-1].index(sa)
            else:
                min_asset = min(ca[:-1])
                rot = ca[:-1].index(min_asset)
            r_assets = ca[rot:n_h] + ca[:rot] + (ca[rot],)
            r_venues = cv[rot:] + cv[:rot]
            ckey = (r_assets, tuple(v.venue_id for v in r_venues))
            if ckey not in seen_cycle_keys:
                seen_cycle_keys.add(ckey)
                candidate_cycles.append((r_assets, r_venues))

        # 4. Exact integer profitability verification on every candidate cycle
        opportunities: list[ArbitrageOpportunity] = []
        for ca, cv in candidate_cycles:
            ckey = (ca, tuple(v.venue_id for v in cv))
            opp = self._optimize_cycle_profit(
                ca,
                cv,
                dust_sats=ds,
                min_profit_sats=mp,
                max_input_sats=max_input_sats,
                now_ts=now_ts,
                detected_by_bf=(ckey in bf_keys),
            )
            if opp is not None:
                opportunities.append(opp)

        opportunities.sort(
            key=lambda o: (-o.profit_sats, -o.roi_bps, o.hop_count, o.venue_ids, o.cycle_assets)
        )
        capped = tuple(opportunities[:lim])
        return ArbitrageScanReport(
            start_asset=sa,
            max_hops=mh,
            min_profit_sats=mp,
            dust_sats=ds,
            bellman_ford_detected=bf_detected,
            bellman_ford_witness_count=len(bf_witnesses),
            candidate_cycles_screened=len(candidate_cycles),
            opportunity_count=len(opportunities),
            equilibrated=(len(opportunities) == 0),
            opportunities=capped,
        )

    # ------------------------------------------------------------------
    # Exact OTC vs AMM / Cross-Venue Benchmark & Instant Arb Verifier
    # ------------------------------------------------------------------

    def verify_otc_vs_amm(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        *,
        otc_amount_out: int | None = None,
        ticket_id: str | None = None,
        otc_fee_bps: int = 0,
        max_hops: int = 3,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        """Verify an OTC RFQ quote against DEX AMM pools & non-OTC cross-venue router in exact integer sats."""
        ai = normalize_asset(asset_in)
        ao = normalize_asset(asset_out)
        if ai == ao:
            raise ValidationError("asset_in and asset_out must differ")
        a_in = require_int(amount_in, "amount_in")
        if a_in <= 0:
            raise ValidationError("amount_in must be strictly positive")
        mh = require_int(max_hops, "max_hops")
        if not (1 <= mh <= 5):
            raise ValidationError("max_hops must be in [1, 5]")

        otc_meta: dict[str, Any] = {}
        if ticket_id:
            v = self.graph.get_venue(ticket_id)
            if not isinstance(v, OTCTicketVenue):
                raise ValidationError(f"ticket_id {ticket_id!r} is not an OTC RFQ ticket in graph")
            leg = v.quote(ai, ao, a_in, now_ts=now_ts, allow_partial=False)
            otc_gross_out = leg.gross_out
            otc_net_out = leg.amount_out
            otc_fee_sats = leg.fee_sats
            otc_eff_fee_bps = leg.fee_bps
            otc_meta = dict(leg.metadata)
        else:
            if otc_amount_out is None:
                raise ValidationError("provide either otc_amount_out or ticket_id")
            otc_gross_out = require_int(otc_amount_out, "otc_amount_out")
            if otc_gross_out <= 0:
                raise ValidationError("otc_amount_out must be strictly positive")
            fb = require_int(otc_fee_bps, "otc_fee_bps")
            if not (0 <= fb < BPS_DENOM):
                raise ValidationError(f"otc_fee_bps must be in [0, {BPS_DENOM - 1}]")
            otc_fee_sats = ceil_div(otc_gross_out * fb, BPS_DENOM) if fb > 0 else 0
            otc_net_out = max(0, otc_gross_out - otc_fee_sats)
            otc_eff_fee_bps = fb

        # 1. Best direct AMM pool quote
        amm_pools = [
            v
            for v in self.graph.venues_for_pair(ai, ao, now_ts=now_ts)
            if isinstance(v, AMMPoolVenue)
        ]
        best_amm_leg: LegQuote | None = None
        for pool in amm_pools:
            lg = _safe_leg_quote(pool, ai, ao, a_in, now_ts=now_ts, allow_partial=True)
            if lg is not None and (best_amm_leg is None or lg.amount_out > best_amm_leg.amount_out):
                best_amm_leg = lg

        # 2. Best non-OTC cross-venue split route (AMM + Hashfun + CLOB)
        router_quote: SwapRouteQuote | None = None
        try:
            router_quote = self.route_swap_quote(
                ai,
                ao,
                a_in,
                max_hops=mh,
                allow_split=True,
                exclude_types=("otc_rfq",),
                now_ts=now_ts,
            )
        except InsufficientLiquidityError:
            router_quote = None

        # 3. Check instant risk-free unwind (`ao -> ai` across non-OTC venues)
        unwind_out = 0
        unwind_legs: list[dict[str, Any]] = []
        if otc_net_out > 0:
            try:
                unwind_q = self.route_swap_quote(
                    ao,
                    ai,
                    otc_net_out,
                    max_hops=mh,
                    allow_split=True,
                    exclude_types=("otc_rfq",),
                    now_ts=now_ts,
                )
                unwind_out = unwind_q.amount_out
                unwind_legs = [lg.to_dict() for lg in unwind_q.legs]
            except InsufficientLiquidityError:
                unwind_out = 0

        instant_arb_profit_sats = unwind_out - a_in
        amm_out = best_amm_leg.amount_out if best_amm_leg is not None else 0
        router_out = router_quote.amount_out if router_quote is not None else 0

        edge_vs_amm_sats = otc_net_out - amm_out if amm_out > 0 else 0
        edge_vs_amm_bps = (edge_vs_amm_sats * BPS_DENOM) // amm_out if amm_out > 0 else 0
        edge_vs_router_sats = otc_net_out - router_out if router_out > 0 else 0
        edge_vs_router_bps = (edge_vs_router_sats * BPS_DENOM) // router_out if router_out > 0 else 0

        if instant_arb_profit_sats > 0:
            verdict = "OTC_ARBITRAGE"
        elif router_out == 0 or otc_net_out > router_out:
            verdict = "TAKE_OTC"
        elif otc_net_out == router_out:
            verdict = "TIE"
        else:
            verdict = "USE_ROUTER"

        out: dict[str, Any] = {
            "asset_in": ai,
            "asset_out": ao,
            "amount_in": a_in,
            "ticket_id": ticket_id,
            "otc_gross_out": otc_gross_out,
            "otc_fee_sats": otc_fee_sats,
            "otc_fee_bps": otc_eff_fee_bps,
            "otc_net_out": otc_net_out,
            "amm_best_venue_id": best_amm_leg.venue_id if best_amm_leg else None,
            "amm_best_out": amm_out,
            "router_best_out": router_out,
            "router_is_split": router_quote.is_split if router_quote else False,
            "router_path_summary": router_quote.path_summary if router_quote else [],
            "edge_vs_amm_sats": edge_vs_amm_sats,
            "edge_vs_amm_bps": edge_vs_amm_bps,
            "edge_vs_router_sats": edge_vs_router_sats,
            "edge_vs_router_bps": edge_vs_router_bps,
            "instant_unwind_out": unwind_out,
            "instant_arb_profit_sats": instant_arb_profit_sats,
            "instant_arb_roi_bps": (instant_arb_profit_sats * BPS_DENOM) // a_in if instant_arb_profit_sats > 0 else 0,
            "verdict": verdict,
            "invariants_ok": (
                (best_amm_leg is None or (best_amm_leg.k_non_decreasing and best_amm_leg.conservation_ok))
                and (router_quote is None or router_quote.invariants_ok)
            ),
        }
        if unwind_legs:
            out["unwind_legs"] = unwind_legs
        if otc_meta:
            out["otc_metadata"] = otc_meta
        return out


# ---------------------------------------------------------------------------
# Native Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>` Mid-Thought Tool Adapter
# ---------------------------------------------------------------------------

def _fn_schema(name: str, description: str, /, **params: tuple[Any, ...]) -> dict[str, Any]:
    props = {k: {"type": v[0], "description": v[1]} for k, v in params.items()}
    required = [k for k, v in params.items() if len(v) < 3 or v[2]]
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": props,
                "required": required,
            },
        },
    }


ROUTER_TOOLS: list[dict[str, Any]] = [
    _fn_schema(
        "route_swap_quote",
        "Compute exact-integer optimal cross-venue split-order & multi-hop swap route across DEX AMM pools, "
        "Hashfun bonding curves, CLOB orderbook ladders, and OTC RFQ tickets (zero float drift).",
        asset_in=("string", "input asset ticker, e.g. BTC, QWEN, USD, CAT"),
        asset_out=("string", "output asset ticker, e.g. QWEN, BTC, XAU, CAT"),
        amount_in=("integer", "input amount in integer sats (1 coin = 100000000 sats)"),
        max_hops=("integer", "maximum routing hops 1..5 (default 3)", False),
        allow_split=("string", "true or false: enable optimal parallel/cross-path split (default true)", False),
        exclude_venues=("string", "optional comma-separated venue IDs to exclude", False),
        now_ts=("integer", "optional unix timestamp for OTC expiry checks", False),
    ),
    _fn_schema(
        "scan_cross_venue_arb",
        "Run exact-rational Bellman-Ford and bounded-hop exact-integer cyclic arbitrage detection across "
        "AMM pools, Hashfun curves, CLOB orderbooks, and OTC tickets accounting for fees, dust, and min-profit.",
        start_asset=("string", "optional starting/anchor asset ticker (omit to scan all assets)", False),
        max_hops=("integer", "maximum cycle hop count 2..6 (default 4)", False),
        min_profit_sats=("integer", "minimum verified net profit in sats (default 1000)", False),
        dust_sats=("integer", "minimum per-hop satoshi amount (default 546)", False),
        max_input_sats=("integer", "optional maximum starting input capital in sats", False),
        limit=("integer", "maximum verified opportunities to return (default 10)", False),
        now_ts=("integer", "optional unix timestamp for OTC expiry checks", False),
    ),
    _fn_schema(
        "verify_otc_vs_amm",
        "Verify a fixed-quote OTC RFQ ticket or proposed OTC output against DEX AMM pools and the non-OTC "
        "cross-venue split router, including instant risk-free unwind arbitrage detection.",
        asset_in=("string", "asset the taker pays, e.g. BTC or QWEN"),
        asset_out=("string", "asset the taker receives, e.g. QWEN or USD"),
        amount_in=("integer", "input amount in integer sats"),
        otc_amount_out=("integer", "proposed OTC output in sats (required if ticket_id omitted)", False),
        ticket_id=("string", "existing OTC venue_id in the venue graph (optional)", False),
        otc_fee_bps=("integer", "optional OTC settlement fee in bps (default 0)", False),
        max_hops=("integer", "maximum hops for non-OTC benchmark routing (default 3)", False),
        now_ts=("integer", "optional unix timestamp for OTC expiry checks", False),
    ),
]

ROUTER_TOOL_SPEC: dict[str, dict[str, Any]] = {
    t["function"]["name"]: t["function"]["parameters"] for t in ROUTER_TOOLS
}


@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    raw_span: tuple[int, int] = (0, 0)
    dialect: str = ""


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
                    raw = text[idx : pos + 1]
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_tool_calls(assistant_text: str) -> list[ParsedToolCall]:
    """Parse Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls (balanced JSON)."""
    calls: list[ParsedToolCall] = []
    pos = 0
    open_tok = "<ctrl3>"
    close_tok = "<ctrl4>"
    while True:
        s = assistant_text.find(open_tok, pos)
        if s < 0:
            break
        body_start = s + len(open_tok)
        obj, after_json = _extract_balanced_json(assistant_text, body_start)
        e = assistant_text.find(close_tok, after_json if obj is not None else body_start)
        if e < 0:
            break
        if obj is None:
            raw_inner = assistant_text[body_start:e].strip()
            try:
                parsed = json.loads(raw_inner)
                obj = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError as exc:
                raise ToolRefusalError(f"malformed Ergo tool call JSON: {exc}") from exc
        if obj is None or "name" not in obj:
            raise ToolRefusalError("Ergo tool call must be a JSON object with 'name'")
        raw_args = obj.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                raw_args = json.loads(raw_args)
            except json.JSONDecodeError as exc:
                raise ToolRefusalError(f"malformed Ergo tool call arguments JSON: {exc}") from exc
        if not isinstance(raw_args, dict):
            raise ToolRefusalError("Ergo tool call 'arguments' must be a JSON object")
        calls.append(
            ParsedToolCall(
                name=str(obj["name"]).strip(),
                arguments=raw_args,
                raw_span=(s, e + len(close_tok)),
                dialect="ergo",
            )
        )
        pos = e + len(close_tok)
    return calls


def parse_qwen_tool_calls(assistant_text: str) -> list[ParsedToolCall]:
    """Parse Qwen/Inkling `<tool_call>` blocks (both XML `<function=...>` and JSON formats)."""
    calls: list[ParsedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(assistant_text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                args[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(ParsedToolCall(name=name, arguments=args, raw_span=m.span(), dialect="qwen_xml"))
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError as exc:
                    raise ToolRefusalError(f"malformed Qwen JSON tool arguments: {exc}") from exc
            if not isinstance(raw_args, dict):
                raise ToolRefusalError("Qwen tool call 'arguments' must be a JSON object")
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]).strip(),
                    arguments=raw_args,
                    raw_span=m.span(),
                    dialect="qwen_json",
                )
            )
        else:
            raise ToolRefusalError("malformed Qwen <tool_call> block")
    return calls


def fit_tool_output(result: Any, *, max_out: int = MAX_TOOL_OUTPUT_CHARS) -> str:
    """Compact one-line JSON bounded to `max_out` chars while staying valid JSON."""
    dump = lambda x: json.dumps(x, separators=(",", ":"), ensure_ascii=False)
    s = dump(result)
    if len(s) <= max_out:
        return s
    if isinstance(result, dict) and "opportunities" in result and isinstance(result["opportunities"], list):
        trimmed = dict(result)
        opps = list(result["opportunities"])
        while opps and len(dump({**trimmed, "opportunities": opps, "truncated": True})) > max_out:
            opps.pop()
        return dump({**trimmed, "opportunities": opps, "truncated": True})
    if isinstance(result, list):
        k = len(result)
        while k > 0 and len(dump({"first": result[:k], "of": len(result)})) > max_out:
            k = k * 3 // 4 if k > 8 else k - 1
        if k:
            return dump({"first": result[:k], "of": len(result)})
    return dump({"cut": s[: max(0, max_out - 80)], "characters_in_all": len(s)})


def format_ergo_tool_response(result: Any, *, inline_mid_thought: bool = False) -> str:
    """Format a tool result into Ergo's native response token wrapper.

    - `inline_mid_thought=False` (Mode A multi-hop): `CodeExecutor<ctrl0>{json}<ctrl100>`
    - `inline_mid_thought=True` (Mode B inline inside `<ctrl1>..<ctrl2>`): `<ctrl5>{json}<ctrl6>`
    """
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    if inline_mid_thought:
        return f"<ctrl5>{payload}<ctrl6>"
    return f"CodeExecutor<ctrl0>{payload}<ctrl100>"


def format_qwen_tool_response(result: Any) -> str:
    """Format a tool result into Qwen/Inkling's `<tool_response>...</tool_response>` turn."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    return f"<tool_response>\n{payload}\n</tool_response>"


def _parse_bool_flag(raw: str | bool, default: bool = True) -> bool:
    if isinstance(raw, bool):
        return raw
    s = str(raw).strip().lower()
    if s in ("1", "true", "yes", "y", "on"):
        return True
    if s in ("0", "false", "no", "n", "off"):
        return False
    if s == "":
        return default
    raise ToolRefusalError(f"invalid boolean flag: {raw!r}")


def coerce_router_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate and coerce exact-integer tool arguments (zero float tolerance)."""
    if name not in ROUTER_TOOL_SPEC:
        raise ToolRefusalError(f"unknown tool {name!r}; available: {', '.join(ROUTER_TOOL_SPEC)}")
    spec = ROUTER_TOOL_SPEC[name]
    out: dict[str, Any] = {}
    for k, v in (args or {}).items():
        if k not in spec["properties"]:
            allowed = ", ".join(spec["properties"])
            raise ToolRefusalError(f"{name} has no parameter {k!r} (allowed: {allowed})")
        if v is None:
            continue
        ptype = spec["properties"][k]["type"]
        if ptype == "integer":
            if isinstance(v, bool) or isinstance(v, float):
                raise ToolRefusalError(f"{k} must be an exact integer, got {type(v).__name__}")
            s = str(v).strip().replace(",", "").replace("_", "")
            m = re.fullmatch(r"(-?\d+)(?:\s*(?:sats?|satoshis?))?", s, re.IGNORECASE)
            if not m:
                raise ToolRefusalError(f"{k} must be an exact whole number of sats, got {v!r}")
            out[k] = int(m.group(1))
        else:
            out[k] = str(v).strip()
    missing = [k for k in spec["required"] if k not in out or out[k] == ""]
    if missing:
        raise ToolRefusalError(f"{name} requires: {', '.join(missing)}")
    return out


class CrossVenueToolAdapter:
    """Native Ergo (`<ctrl3>..<ctrl4>`) & Qwen (`<tool_call>`) read-only mid-thought tool adapter."""

    def __init__(self, router: CrossVenueRouter) -> None:
        self.router = router
        self.call_history: list[dict[str, Any]] = []

    def execute(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute one read-only router tool and return exact-integer structured JSON dict."""
        try:
            coerced = coerce_router_tool_args(name, args or {})
            handler = getattr(self, f"_t_{name}", None)
            if handler is None:
                raise ToolRefusalError(f"unimplemented tool {name!r}")
            result = handler(**coerced)
            self.call_history.append({"name": name, "arguments": coerced, "ok": True})
            return result
        except (RouterError, ToolRefusalError) as exc:
            err = {"error": str(exc), "tool": name}
            self.call_history.append({"name": name, "arguments": args or {}, "ok": False, "error": str(exc)})
            return err

    def call(self, name: str, args: dict[str, Any] | None = None) -> str:
        return fit_tool_output(self.execute(name, args))

    def handle_ergo_tool_calls(
        self,
        assistant_text: str,
        *,
        inline_mid_thought: bool = False,
    ) -> list[dict[str, Any]]:
        """Parse and execute every Ergo `<ctrl3>{...}<ctrl4>` call in `assistant_text`."""
        results: list[dict[str, Any]] = []
        for parsed in parse_ergo_tool_calls(assistant_text):
            out = self.execute(parsed.name, parsed.arguments)
            results.append(
                {
                    "name": parsed.name,
                    "arguments": parsed.arguments,
                    "dialect": parsed.dialect,
                    "result": out,
                    "ergo_response": format_ergo_tool_response(out, inline_mid_thought=inline_mid_thought),
                }
            )
        return results

    def handle_qwen_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse and execute every Qwen `<tool_call>` block (XML or JSON) in `assistant_text`."""
        results: list[dict[str, Any]] = []
        for parsed in parse_qwen_tool_calls(assistant_text):
            out = self.execute(parsed.name, parsed.arguments)
            results.append(
                {
                    "name": parsed.name,
                    "arguments": parsed.arguments,
                    "dialect": parsed.dialect,
                    "result": out,
                    "qwen_response": format_qwen_tool_response(out),
                }
            )
        return results

    def execute_mid_thought_trace(
        self,
        assistant_text: str,
        *,
        dialect: str = "auto",
        ergo_inline: bool = True,
    ) -> dict[str, Any]:
        """Inject live read-only tool results directly after mid-thought tool calls.

        Supports:
          - Ergo `<ctrl1>...<ctrl3>{...}<ctrl4>...` -> injects `<ctrl5>{result}<ctrl6>` (or `CodeExecutor<ctrl0>`)
          - Qwen `<think>...<tool_call>...</tool_call>...` -> injects `<tool_response>{result}</tool_response>`
        """
        detected = dialect
        if detected == "auto":
            if "<ctrl3>" in assistant_text:
                detected = "ergo"
            elif "<tool_call>" in assistant_text:
                detected = "qwen"
            else:
                detected = "none"

        if detected == "ergo":
            parsed_calls = parse_ergo_tool_calls(assistant_text)
        elif detected == "qwen":
            parsed_calls = parse_qwen_tool_calls(assistant_text)
        else:
            return {"dialect": detected, "calls": [], "augmented_transcript": assistant_text}

        parts: list[str] = []
        cursor = 0
        executed: list[dict[str, Any]] = []
        for pc in parsed_calls:
            start, end = pc.raw_span
            parts.append(assistant_text[cursor:end])
            res = self.execute(pc.name, pc.arguments)
            if detected == "ergo":
                resp_str = format_ergo_tool_response(res, inline_mid_thought=ergo_inline)
            else:
                resp_str = "\n" + format_qwen_tool_response(res)
            parts.append(resp_str)
            executed.append(
                {
                    "name": pc.name,
                    "arguments": pc.arguments,
                    "dialect": pc.dialect,
                    "result": res,
                    "formatted_response": resp_str.strip(),
                }
            )
            cursor = end
        parts.append(assistant_text[cursor:])
        return {
            "dialect": detected,
            "calls": executed,
            "augmented_transcript": "".join(parts),
        }

    # --- Tool Implementations ---

    def _t_route_swap_quote(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        max_hops: int = 3,
        allow_split: str = "true",
        exclude_venues: str = "",
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        ex = tuple(s.strip() for s in exclude_venues.split(",") if s.strip()) if exclude_venues else ()
        quote = self.router.route_swap_quote(
            asset_in,
            asset_out,
            amount_in,
            max_hops=max_hops,
            allow_split=_parse_bool_flag(allow_split, True),
            exclude_venues=ex,
            now_ts=now_ts,
        )
        return quote.to_dict()

    def _t_scan_cross_venue_arb(
        self,
        start_asset: str = "",
        max_hops: int = 4,
        min_profit_sats: int = DEFAULT_MIN_PROFIT_SATS,
        dust_sats: int = DEFAULT_DUST_SATS,
        max_input_sats: int | None = None,
        limit: int = 10,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        report = self.router.scan_cross_venue_arb(
            start_asset=start_asset or None,
            max_hops=max_hops,
            min_profit_sats=min_profit_sats,
            dust_sats=dust_sats,
            max_input_sats=max_input_sats,
            limit=limit,
            now_ts=now_ts,
        )
        return report.to_dict()

    def _t_verify_otc_vs_amm(
        self,
        asset_in: str,
        asset_out: str,
        amount_in: int,
        otc_amount_out: int | None = None,
        ticket_id: str = "",
        otc_fee_bps: int = 0,
        max_hops: int = 3,
        now_ts: int | None = None,
    ) -> dict[str, Any]:
        return self.router.verify_otc_vs_amm(
            asset_in,
            asset_out,
            amount_in,
            otc_amount_out=otc_amount_out,
            ticket_id=ticket_id or None,
            otc_fee_bps=otc_fee_bps,
            max_hops=max_hops,
            now_ts=now_ts,
        )


# ---------------------------------------------------------------------------
# Deterministic Demo & Reference Graphs (Equilibrated + Dislocated)
# ---------------------------------------------------------------------------

def build_equilibrated_venue_graph() -> VenueGraph:
    """Build a multi-venue market where AMM, Hashfun, CLOB, and OTC are strictly equilibrated.

    Exact equilibrium prices:
      - 1 BTC  = 1,000 QWEN (1 BTC sat = 1,000 QWEN sats)
      - 1 BTC  = 100,000 USD (1 BTC sat = 100,000 USD sats)
      - 1 QWEN = 100 USD (1 QWEN sat = 100 USD sats)
      - 1 CAT  = 0.001 QWEN = 0.000001 BTC (100,000 QWEN sats/CAT, 100 BTC sats/CAT)
    With non-zero fees / bid-ask spreads, zero profitable cyclic arbitrage exists.
    """
    g = VenueGraph()
    # AMM pools (30 bps retained fee)
    g.add_venue(
        AMMPoolVenue("amm_btc_qwen_1", "BTC", "QWEN", 10 * COIN, 10_000 * COIN, fee_bps=30)
    )
    g.add_venue(
        AMMPoolVenue("amm_btc_qwen_2", "BTC", "QWEN", 6 * COIN, 6_000 * COIN, fee_bps=25)
    )
    g.add_venue(
        AMMPoolVenue("amm_qwen_usd", "QWEN", "USD", 20_000 * COIN, 2_000_000 * COIN, fee_bps=30)
    )
    g.add_venue(
        AMMPoolVenue("amm_btc_usd", "BTC", "USD", 15 * COIN, 1_500_000 * COIN, fee_bps=30)
    )
    # CLOB BTC/QWEN (base=BTC, quote=QWEN, mid=1000 QWEN/BTC, spread=20 bps, 10 bps taker fee)
    g.add_venue(
        CLOBOrderbookVenue(
            venue_id="clob_btc_qwen",
            base_asset="BTC",
            quote_asset="QWEN",
            bids=(
                OrderbookLevel(999 * COIN, 2 * COIN),
                OrderbookLevel(995 * COIN, 4 * COIN),
                OrderbookLevel(990 * COIN, 6 * COIN),
            ),
            asks=(
                OrderbookLevel(1_001 * COIN, 2 * COIN),
                OrderbookLevel(1_005 * COIN, 4 * COIN),
                OrderbookLevel(1_010 * COIN, 6 * COIN),
            ),
            taker_fee_bps=10,
        )
    )
    # Dual Hashfun bonding curves for child coin CAT aligned at identical prices (1 BTC = 1,000 QWEN).
    # Seeded proportionally with real quote so both buy and sell sides are active & strictly equilibrated.
    g.add_venue(
        HashfunCurveVenue.from_hashfun_curve(
            venue_id="fun_cat_qwen",
            quote_asset="QWEN",
            token_asset="CAT",
            virtual_quote=100 * COIN,
            virtual_tokens=100_000 * COIN,
            graduation_quote=400 * COIN,
            real_quote_in=10 * COIN,
            fee_bps=30,
        )
    )
    g.add_venue(
        HashfunCurveVenue.from_hashfun_curve(
            venue_id="fun_cat_btc",
            quote_asset="BTC",
            token_asset="CAT",
            virtual_quote=10_000_000,  # 0.1 BTC
            virtual_tokens=100_000 * COIN,
            graduation_quote=40_000_000,
            real_quote_in=1_000_000,   # 0.01 BTC (= 10 QWEN)
            fee_bps=30,
        )
    )
    # Fixed-quote OTC RFQ ticket aligned slightly inside spread (not crossing bid/ask)
    g.add_venue(
        OTCTicketVenue(
            venue_id="otc_btc_to_qwen",
            asset_in="BTC",
            asset_out="QWEN",
            max_in_sats=1 * COIN,
            max_out_sats=998 * COIN,
            fee_bps=10,
            maker_id="maker_equilibrated",
        )
    )
    return g


def build_demo_venue_graph() -> VenueGraph:
    """Build a realistic multi-venue demo graph showcasing deep split routing and cross-venue arbitrage."""
    g = VenueGraph()
    # Two parallel AMM pools on BTC/QWEN (slightly different depths and fee tiers)
    g.add_venue(AMMPoolVenue("amm_btc_qwen_main", "BTC", "QWEN", 8 * COIN, 8_000 * COIN, fee_bps=30))
    g.add_venue(AMMPoolVenue("amm_btc_qwen_fast", "BTC", "QWEN", 5 * COIN, 5_000 * COIN, fee_bps=20))
    # Mispriced triangular leg: QWEN/USD has 1 QWEN = 105 USD while BTC/USD has 1 BTC = 100,000 USD
    # -> BTC -> QWEN (1000) -> USD (105,000) -> BTC (1.05 BTC before fees & impact!)
    g.add_venue(AMMPoolVenue("amm_qwen_usd", "QWEN", "USD", 10_000 * COIN, 1_050_000 * COIN, fee_bps=30))
    g.add_venue(AMMPoolVenue("amm_btc_usd", "BTC", "USD", 12 * COIN, 1_200_000 * COIN, fee_bps=30))
    # CLOB orderbook on BTC/QWEN
    g.add_venue(
        CLOBOrderbookVenue(
            venue_id="clob_btc_qwen",
            base_asset="BTC",
            quote_asset="QWEN",
            bids=(
                OrderbookLevel(999 * COIN, 1 * COIN),
                OrderbookLevel(994 * COIN, 2 * COIN),
                OrderbookLevel(988 * COIN, 3 * COIN),
            ),
            asks=(
                OrderbookLevel(1_002 * COIN, 1 * COIN),
                OrderbookLevel(1_008 * COIN, 2 * COIN),
                OrderbookLevel(1_015 * COIN, 3 * COIN),
            ),
            taker_fee_bps=10,
        )
    )
    # Dual Hashfun bonding curves for CAT
    g.add_venue(
        HashfunCurveVenue.from_hashfun_curve(
            venue_id="fun_cat_qwen",
            quote_asset="QWEN",
            token_asset="CAT",
            virtual_quote=100 * COIN,
            virtual_tokens=100_000 * COIN,
            graduation_quote=500 * COIN,
            real_quote_in=40 * COIN,
            fee_bps=25,
        )
    )
    g.add_venue(
        HashfunCurveVenue.from_hashfun_curve(
            venue_id="fun_cat_btc",
            quote_asset="BTC",
            token_asset="CAT",
            virtual_quote=10_000_000,
            virtual_tokens=100_000 * COIN,
            graduation_quote=50_000_000,
            real_quote_in=2_000_000,
            fee_bps=25,
        )
    )
    # Partial-fillable OTC RFQ ticket on BTC -> QWEN (competitive fixed rate up to 0.5 BTC)
    g.add_venue(
        OTCTicketVenue(
            venue_id="otc_btc_qwen_desk",
            asset_in="BTC",
            asset_out="QWEN",
            max_in_sats=50_000_000,
            max_out_sats=500 * COIN,
            fee_bps=0,
            maker_id="desk_alpha",
            note="Spot desk RFQ for BTC->QWEN",
        )
    )
    return g


# ---------------------------------------------------------------------------
# Deterministic CLI Entry Point
# ---------------------------------------------------------------------------

def _dump_json(obj: Any, *, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(obj, indent=2, ensure_ascii=False)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cross_venue_router.py",
        description="Exact-integer cross-venue AMM + Hashfun + CLOB + OTC router & arbitrage solver.",
    )
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    p.add_argument(
        "--graph",
        choices=("demo", "equilibrated"),
        default="demo",
        help="Built-in deterministic venue graph to use (default: demo)",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    r_p = sub.add_parser("route", help="Compute optimal cross-venue split swap route")
    r_p.add_argument("--in", dest="asset_in", required=True)
    r_p.add_argument("--out", dest="asset_out", required=True)
    r_p.add_argument("--amount", type=int, required=True, help="Exact input amount in sats")
    r_p.add_argument("--max-hops", type=int, default=3)
    r_p.add_argument("--no-split", action="store_true")

    a_p = sub.add_parser("scan-arb", help="Scan for verified multi-hop cyclic arbitrage")
    a_p.add_argument("--start", default="")
    a_p.add_argument("--max-hops", type=int, default=4)
    a_p.add_argument("--min-profit", type=int, default=DEFAULT_MIN_PROFIT_SATS)
    a_p.add_argument("--dust", type=int, default=DEFAULT_DUST_SATS)
    a_p.add_argument("--limit", type=int, default=10)

    o_p = sub.add_parser("verify-otc", help="Verify OTC quote vs AMM & cross-venue router")
    o_p.add_argument("--in", dest="asset_in", required=True)
    o_p.add_argument("--out", dest="asset_out", required=True)
    o_p.add_argument("--amount", type=int, required=True)
    o_p.add_argument("--otc-out", type=int, default=None)
    o_p.add_argument("--ticket-id", default="")
    o_p.add_argument("--fee-bps", type=int, default=0)

    e_p = sub.add_parser("mid-thought", help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> transcript")
    e_p.add_argument("--text", required=True)
    e_p.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    graph = build_equilibrated_venue_graph() if args.graph == "equilibrated" else build_demo_venue_graph()
    router = CrossVenueRouter(graph)
    adapter = CrossVenueToolAdapter(router)

    if args.cmd == "route":
        res = router.route_swap_quote(
            args.asset_in,
            args.asset_out,
            args.amount,
            max_hops=args.max_hops,
            allow_split=not args.no_split,
        ).to_dict()
    elif args.cmd == "scan-arb":
        res = router.scan_cross_venue_arb(
            start_asset=args.start or None,
            max_hops=args.max_hops,
            min_profit_sats=args.min_profit,
            dust_sats=args.dust,
            limit=args.limit,
        ).to_dict()
    elif args.cmd == "verify-otc":
        res = router.verify_otc_vs_amm(
            args.asset_in,
            args.asset_out,
            args.amount,
            otc_amount_out=args.otc_out,
            ticket_id=args.ticket_id or None,
            otc_fee_bps=args.fee_bps,
        )
    elif args.cmd == "mid-thought":
        res = adapter.execute_mid_thought_trace(args.text, dialect=args.dialect)
    else:
        parser.error(f"unknown command: {args.cmd}")
        return 2

    print(_dump_json(res, pretty=args.pretty))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
