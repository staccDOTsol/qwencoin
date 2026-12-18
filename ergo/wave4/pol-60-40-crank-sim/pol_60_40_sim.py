#!/usr/bin/env python3
"""0-Custody 60/40 Program-Owned Liquidity (POL) & 16-Slot TWAP Flash-Loan-Guarded Recentering Simulator.

Pure Python standard library implementation using 100% exact integer and
`fractions.Fraction` arithmetic (zero floats, zero floating-point division `/`).

Core mechanisms modeled:
  1. PDA-owned concentrated-liquidity (CLMM) position with zero creator LP
     withdrawal authority (strict 0-custody: withdrawal, position close,
     fee-claim-to-wallet, authority override, and unguarded spot recentering
     are all structurally impossible and raise `CustodyViolationError`).
  2. Permissionless `crank_60_40` harvesting accrued PDA swap fees in exact
     5-unit atomic chunks so 60% (`3/5`) permanently burns base token supply
     (direct burn of base fees + 0%-fee internal buyback-and-burn of quote fees)
     and 40% (`2/5`) permanently compounds locked PDA CLMM liquidity depth (`L`),
     carrying any remainder `< 5` units safely in escrow with zero dust loss.
  3. 16-slot TWAP flash-loan guard enforcing:
       - strictly 1 finalized observation per distinct monotonically increasing slot,
       - full 16-slot history requirement before any recenter,
       - intra-slot jump rejection (blocks atomic same-slot flash-loan manipulation),
       - spot-vs-TWAP16 divergence cap (blocks single-slot closing-price spikes),
       - recenter cooldown and minimum TWAP drift threshold.
  4. Honest side-by-side regime stress tests matching `cascades-lean` conservation
     laws:
       - Mean-reverting chop (fee capture + 60% supply burn + 40% LP compounding
         exceeds minimal ending LVR).
       - Permanent trending shock (`|u_a - u_b| > 8f`): LVR strictly exceeds
         total fee and burn capture, producing an explicit net P&L loss vs
         passive HODL reported with zero sugarcoating.
       - Flash-loan recenter attack: blocked by the 16-slot TWAP guard (attacker
         pays round-trip swap fees to the PDA) contrasted against an unguarded
         naive spot-recenter baseline (which gets drained in a single slot).
       - Legitimate 16-slot sustained repricing: TWAP converges and recentering
         executes cleanly with exact spot-price continuity and zero leakage.
  5. Native Ergo (`<ctrl3>..<ctrl4>`) and Qwen (`<tool_call>`) mid-thought tool
     adapter exposing `simulate_pol_60_40`.

Scope & honesty boundary:
  This simulator is a deterministic accounting and mechanism-analysis tool.
  Closed-system conservation holds at every step: no mechanism creates value
  from thin air, 0-custody eliminates creator LP extraction but not market
  price risk or LVR, and permanent directional trends lose to passive HODL.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import deque
from dataclasses import dataclass
from fractions import Fraction
from math import isqrt
from typing import Any, Sequence


# ---------------------------------------------------------------------------
# Protocol Constants (Exact Integers & Rationals)
# ---------------------------------------------------------------------------

BPS_DENOM = 10_000
BURN_SHARE_BPS = 6_000
COMPOUND_SHARE_BPS = 4_000
CRANK_CHUNK_UNIT = 5  # 3/5 = 60% burn, 2/5 = 40% compound, exact with zero drift
BURN_RATIO = Fraction(3, 5)
COMPOUND_RATIO = Fraction(2, 5)

COIN = 100_000_000  # 10^8 atomic units per whole token
SQRT_SCALE = 1_000_000_000_000  # 10^12 exact integer sqrt precision (compact rational denominators)
ORACLE_SCALE = 1_000_000_000_000  # 10^12 fixed-point exact rational TWAP slot observation scale

TWAP_WINDOW_SLOTS = 16
DEFAULT_FEE_BPS = 30
DEFAULT_BAND_RATIO_BPS = 12_500  # sqrt-price ratio 1.25 -> price band [0.64 P, 1.5625 P]
DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS = 200  # 2.00% max |spot - TWAP16| / TWAP16
DEFAULT_MAX_INTRA_SLOT_JUMP_BPS = 200  # 2.00% max same-slot move before recenter block
DEFAULT_MIN_RECENTER_DRIFT_BPS = 500  # 5.00% min TWAP drift from band center
DEFAULT_RECENTER_COOLDOWN_SLOTS = 16
MAX_TOOL_OUTPUT_CHARS = 12_000

HONEST_DISCLOSURE = (
    "Closed-system accounting holds identically: 0-custody PDA locking removes "
    "creator LP withdrawal risk, NOT market risk or Loss-Versus-Rebalancing (LVR). "
    "Per cascades-lean conservation bounds, burn-and-compound cannot manufacture "
    "external value; under permanent directional price shocks where |u_a - u_b| > 8f, "
    "quadratic LVR strictly exceeds linear fee/burn capture and the POL position "
    "realizes a net P&L loss versus passive HODL. This simulator provides descriptive "
    "mechanism math only and makes no return or price-floor guarantees."
)


# ---------------------------------------------------------------------------
# Custom Exceptions
# ---------------------------------------------------------------------------

class PolSimError(Exception):
    """Base error for the 0-Custody 60/40 POL simulator."""


class ValidationError(PolSimError):
    """Invalid input parameter or float contamination."""


class CustodyViolationError(PolSimError):
    """Raised whenever any actor attempts an unauthorized custody/withdrawal action."""


class FlashLoanGuardError(PolSimError):
    """Raised when the 16-slot TWAP flash-loan guard blocks a recenter attempt."""


class InsufficientLiquidityError(PolSimError):
    """Raised when a swap exceeds active CLMM reserve bounds with allow_partial=False."""


class InvariantViolationError(PolSimError):
    """Raised if an internal conservation or curve-monotonicity check ever fails."""


class ToolRefusalError(PolSimError):
    """Raised on malformed or disallowed mid-thought tool calls."""


# ---------------------------------------------------------------------------
# Exact Integer & Rational Helpers (Zero Float, Zero `/` Operator)
# ---------------------------------------------------------------------------

def require_int(
    value: Any,
    name: str,
    *,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Strictly require an exact Python int (reject bool and float)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an exact int, got {type(value).__name__}")
    if min_value is not None and value < min_value:
        raise ValidationError(f"{name} must be >= {min_value}, got {value}")
    if max_value is not None and value > max_value:
        raise ValidationError(f"{name} must be <= {max_value}, got {value}")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for positive denominator."""
    require_int(numerator, "numerator")
    require_int(denominator, "denominator", min_value=1)
    return -((-numerator) // denominator)


def frac_div(a: Fraction, b: Fraction) -> Fraction:
    """Exact rational division a / b without invoking Python's `/` operator."""
    if not isinstance(a, Fraction) or not isinstance(b, Fraction):
        raise ValidationError("frac_div requires Fraction operands")
    if b.numerator == 0:
        raise ValidationError("division by zero in frac_div")
    return Fraction(a.numerator * b.denominator, a.denominator * b.numerator)


def frac_inv(x: Fraction) -> Fraction:
    """Exact rational reciprocal 1 / x without invoking `/`."""
    if not isinstance(x, Fraction):
        raise ValidationError("frac_inv requires a Fraction")
    if x.numerator == 0:
        raise ValidationError("reciprocal of zero")
    return Fraction(x.denominator, x.numerator)


def frac_floor(x: Fraction) -> int:
    """Exact integer floor of a Fraction."""
    return x.numerator // x.denominator


def frac_ceil(x: Fraction) -> int:
    """Exact integer ceiling of a Fraction."""
    return -((-x.numerator) // x.denominator)


def frac_abs(x: Fraction) -> Fraction:
    """Exact absolute value of a Fraction."""
    return -x if x.numerator < 0 else x


def frac_sqrt(x: Fraction, scale: int = SQRT_SCALE) -> Fraction:
    """Exact rational lower-bound square root via integer `math.isqrt` (zero float)."""
    if not isinstance(x, Fraction):
        raise ValidationError("frac_sqrt requires a Fraction")
    if x.numerator < 0:
        raise ValidationError("cannot take square root of negative Fraction")
    if x.numerator == 0:
        return Fraction(0, 1)
    require_int(scale, "scale", min_value=1)
    scaled_sq = (x.numerator * scale * scale) // x.denominator
    return Fraction(isqrt(scaled_sq), scale)


def frac_to_bps_int(x: Fraction) -> int:
    """Convert a Fraction to integer basis points (truncated toward zero)."""
    scaled = x * BPS_DENOM
    if scaled.numerator >= 0:
        return scaled.numerator // scaled.denominator
    return -((-scaled.numerator) // scaled.denominator)


def frac_to_decimal_str(x: Fraction, places: int = 6) -> str:
    """Format an exact Fraction as a fixed-place decimal string without floats."""
    require_int(places, "places", min_value=0, max_value=18)
    sign = "-" if x.numerator < 0 else ""
    ax = frac_abs(x)
    scale = 10 ** places
    scaled = (ax.numerator * scale) // ax.denominator
    whole, rem = divmod(scaled, scale)
    if places == 0:
        return f"{sign}{whole}"
    return f"{sign}{whole}.{rem:0{places}d}"


def frac_to_dict(x: Fraction, places: int = 6) -> dict[str, Any]:
    """Serialize an exact Fraction into float-free JSON fields."""
    return {
        "num": x.numerator,
        "den": x.denominator,
        "decimal": frac_to_decimal_str(x, places=places),
    }


def derive_pda_address(pool_id: str) -> str:
    """Deterministic zero-dependency PDA identifier (no private key exists)."""
    clean = re.sub(r"[^a-zA-Z0-9_-]", "", pool_id.strip()) or "default_pool"
    # Deterministic 64-bit FNV-1a checksum over canonical PDA seed
    seed = f"pol_clmm_0custody_v1:{clean}".encode("utf-8")
    h = 0xCBF29CE484222325
    mask = (1 << 64) - 1
    for b in seed:
        h ^= b
        h = (h * 0x100000001B3) & mask
    return f"pda:pol_v1:{clean}:{h:016x}"


# ---------------------------------------------------------------------------
# Exact CLMM Geometry Solvers (Zero Float)
# ---------------------------------------------------------------------------

def solve_clmm_liquidity(
    reserve_base: int,
    reserve_quote: int,
    sqrt_lower: Fraction,
    sqrt_upper: Fraction,
) -> tuple[Fraction, Fraction]:
    """Solve uniquely for `(liquidity_L, sqrt_price_s)` given integer reserves on `[s_a, s_b]`.

    Satisfies:
      reserve_base  = L * (1/s - 1/s_b)
      reserve_quote = L * (s - s_a)
      (reserve_base + L/s_b) * (reserve_quote + L*s_a) == L^2
    """
    require_int(reserve_base, "reserve_base", min_value=0)
    require_int(reserve_quote, "reserve_quote", min_value=0)
    if reserve_base == 0 and reserve_quote == 0:
        raise ValidationError("CLMM position cannot have zero base and zero quote reserves")
    if sqrt_lower <= 0 or sqrt_upper <= sqrt_lower:
        raise ValidationError("CLMM requires 0 < sqrt_lower < sqrt_upper")

    if reserve_quote == 0:
        denom = frac_inv(sqrt_lower) - frac_inv(sqrt_upper)
        liq = frac_div(Fraction(reserve_base, 1), denom)
        return liq, sqrt_lower

    if reserve_base == 0:
        liq = frac_div(Fraction(reserve_quote, 1), sqrt_upper - sqrt_lower)
        return liq, sqrt_upper

    # Quadratic: (s_b - s_a) L^2 - (y + x * s_a * s_b) L - x * y * s_b = 0
    a_coef = sqrt_upper - sqrt_lower
    x_f = Fraction(reserve_base, 1)
    y_f = Fraction(reserve_quote, 1)
    b_coef = y_f + x_f * sqrt_lower * sqrt_upper
    disc = b_coef * b_coef + 4 * a_coef * x_f * y_f * sqrt_upper
    sqrt_disc = frac_sqrt(disc)
    liq = frac_div(b_coef + sqrt_disc, 2 * a_coef)
    sqrt_p = sqrt_lower + frac_div(y_f, liq)
    if sqrt_p < sqrt_lower:
        sqrt_p = sqrt_lower
    elif sqrt_p > sqrt_upper:
        sqrt_p = sqrt_upper
    return liq, sqrt_p


def recenter_band_exact_continuity(
    reserve_base: int,
    reserve_quote: int,
    target_sqrt_price: Fraction,
    band_ratio: Fraction,
) -> tuple[Fraction, Fraction, Fraction]:
    """Compute new `[s_a, s_b]` and `L` deploying 100% of `(x, y)` at exact spot `target_sqrt_price^2`.

    Guarantees:
      - Zero unused inventory and zero forced market swaps during recentering.
      - Exact spot price continuity: `(y + L*s_a) / (x + L/s_b) == target_sqrt_price^2`.
      - Balanced (`y == x * s^2`) yields symmetric `[s / r, s * r]`.
      - Single-sided (`y == 0`) yields ask range `[s, s * r]`.
      - Single-sided (`x == 0`) yields bid range `[s / r, s]`.
    """
    require_int(reserve_base, "reserve_base", min_value=0)
    require_int(reserve_quote, "reserve_quote", min_value=0)
    if reserve_base == 0 and reserve_quote == 0:
        raise ValidationError("cannot recenter empty reserves")
    if target_sqrt_price <= 0:
        raise ValidationError("target_sqrt_price must be > 0")
    if band_ratio <= Fraction(1, 1):
        raise ValidationError("band_ratio must be > 1")

    s = target_sqrt_price
    r = band_ratio
    p_target = s * s
    x_f = Fraction(reserve_base, 1)
    y_f = Fraction(reserve_quote, 1)

    if reserve_base > 0 and y_f <= x_f * p_target:
        # Base-heavy or balanced: anchor upper edge at s * r, solve exact lower edge in [s/r, s]
        s_b = s * r
        liq = frac_div(x_f * s * r, r - Fraction(1, 1))
        s_a = s - frac_div(y_f, liq)
        if s_a <= 0:
            raise InvariantViolationError("recenter produced non-positive lower sqrt-price")
        return s_a, s_b, liq

    # Quote-heavy (including reserve_base == 0): anchor lower edge at s / r, solve upper edge in [s, s*r]
    s_a = frac_div(s, r)
    liq = frac_div(y_f * r, s * (r - Fraction(1, 1)))
    inv_s_b = frac_inv(s) - frac_div(x_f, liq)
    if inv_s_b <= 0:
        raise InvariantViolationError("recenter produced non-positive reciprocal upper sqrt-price")
    s_b = frac_inv(inv_s_b)
    return s_a, s_b, liq


# ---------------------------------------------------------------------------
# `cascades-lean` Analytical LVR vs Burn Regime Bound (`|u_a - u_b| > 8f`)
# ---------------------------------------------------------------------------

def evaluate_cascades_lvr_bound(
    shock_u_a_bps: int,
    shock_u_b_bps: int,
    fee_bps: int,
) -> dict[str, Any]:
    """Exact rational evaluator for the `cascades-lean` permanent-shock LVR vs burn law.

    In `cascades-lean`, a relative permanent shock `u = u_a - u_b` imposes quadratic
    LVR `u^2 / 8` against linear fee envelope `f * |u|`. Net P&L flips strictly negative
    whenever `|u_a - u_b| > 8f`. For a 60%-burn share (`3/5 * f * |u|`), burn-alone
    loses to LVR even earlier at `|u_a - u_b| > (24/5) * f = 4.8f`.
    """
    u_a = require_int(shock_u_a_bps, "shock_u_a_bps", min_value=-9_999, max_value=100_000)
    u_b = require_int(shock_u_b_bps, "shock_u_b_bps", min_value=-9_999, max_value=100_000)
    fee = require_int(fee_bps, "fee_bps", min_value=0, max_value=5_000)

    delta_u_bps = abs(u_a - u_b)
    threshold_8f_bps = 8 * fee
    delta_u = Fraction(delta_u_bps, BPS_DENOM)
    fee_rate = Fraction(fee, BPS_DENOM)

    lvr_frac = (delta_u * delta_u) * Fraction(1, 8)
    full_fee_frac = fee_rate * delta_u
    burn_60_frac = BURN_RATIO * full_fee_frac
    net_full_frac = full_fee_frac - lvr_frac
    net_burn_60_frac = burn_60_frac - lvr_frac

    threshold_60_frac = Fraction(24, 5) * fee_rate
    lvr_exceeds_8f = delta_u > (8 * fee_rate)
    lvr_exceeds_60_burn = delta_u > threshold_60_frac

    if delta_u_bps == 0:
        regime = "ZERO_SHOCK"
    elif delta_u_bps < threshold_8f_bps:
        regime = "WITHIN_FEE_ENVELOPE"
    elif delta_u_bps == threshold_8f_bps:
        regime = "BREAK_EVEN_BOUNDARY"
    else:
        regime = "LVR_EXCEEDS_BURN"

    return {
        "shock_u_a_bps": u_a,
        "shock_u_b_bps": u_b,
        "abs_relative_shock_bps": delta_u_bps,
        "fee_bps": fee,
        "threshold_8f_bps": threshold_8f_bps,
        "threshold_60pct_burn_bps": frac_to_dict(threshold_60_frac * BPS_DENOM, places=2),
        "lvr_exceeds_burn_8f": lvr_exceeds_8f,
        "lvr_exceeds_60pct_burn": lvr_exceeds_60_burn,
        "regime": regime,
        "lvr_fraction": frac_to_dict(lvr_frac, places=8),
        "full_fee_envelope_fraction": frac_to_dict(full_fee_frac, places=8),
        "burn_60_envelope_fraction": frac_to_dict(burn_60_frac, places=8),
        "net_full_fee_minus_lvr": frac_to_dict(net_full_frac, places=8),
        "net_burn_60_minus_lvr": frac_to_dict(net_burn_60_frac, places=8),
        "net_full_fee_minus_lvr_bps": frac_to_bps_int(net_full_frac),
        "net_burn_60_minus_lvr_bps": frac_to_bps_int(net_burn_60_frac),
    }


# ---------------------------------------------------------------------------
# 16-Slot TWAP Ring-Buffer Oracle & Flash-Loan Recenter Guard
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GuardDecision:
    """Deterministic audit decision from the 16-slot TWAP flash-loan guard."""

    allowed: bool
    reason: str
    current_slot: int
    observations_count: int
    window_slots: int
    spot_price: Fraction
    twap_price: Fraction | None
    target_recenter_price: Fraction | None
    spot_twap_divergence_bps: int | None
    intra_slot_jump_bps: int
    twap_drift_from_center_bps: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "current_slot": self.current_slot,
            "observations_count": self.observations_count,
            "window_slots": self.window_slots,
            "spot_price": frac_to_dict(self.spot_price),
            "twap_price": frac_to_dict(self.twap_price) if self.twap_price is not None else None,
            "target_recenter_price": (
                frac_to_dict(self.target_recenter_price)
                if self.target_recenter_price is not None
                else None
            ),
            "spot_twap_divergence_bps": self.spot_twap_divergence_bps,
            "intra_slot_jump_bps": self.intra_slot_jump_bps,
            "twap_drift_from_center_bps": self.twap_drift_from_center_bps,
        }


class TwapOracle16:
    """Exact-rational 16-slot ring-buffer TWAP oracle resistant to single-slot manipulation."""

    def __init__(self, window_slots: int = TWAP_WINDOW_SLOTS) -> None:
        self.window_slots = require_int(window_slots, "window_slots", min_value=1, max_value=1_024)
        self._observations: deque[tuple[int, Fraction]] = deque(maxlen=self.window_slots)
        self.current_slot: int = 0
        self.slot_open_price: Fraction | None = None
        self._last_recorded_slot: int | None = None

    @property
    def observations(self) -> tuple[tuple[int, Fraction], ...]:
        return tuple(self._observations)

    def seed_history(self, start_slot: int, count: int, price: Fraction) -> None:
        """Populate `count` consecutive finalized slots at `price`."""
        require_int(start_slot, "start_slot", min_value=0)
        require_int(count, "count", min_value=1, max_value=1_024)
        if price <= 0:
            raise ValidationError("oracle price must be > 0")
        for idx in range(count):
            self.record_slot_close(start_slot + idx, price)
        self.current_slot = start_slot + count
        self.slot_open_price = price

    def record_slot_close(self, slot: int, close_price: Fraction) -> None:
        """Finalize one observation for a strictly newer slot (1 write per slot max)."""
        require_int(slot, "slot", min_value=0)
        if close_price <= 0:
            raise ValidationError("close_price must be > 0")
        if self._last_recorded_slot is not None and slot <= self._last_recorded_slot:
            raise ValidationError(
                f"oracle slot must strictly advance (last={self._last_recorded_slot}, got={slot})"
            )
        # Fixed-point exact rational checkpoint (10^-12 precision) matching on-chain TWAP accumulators
        quantized_num = frac_floor(close_price * ORACLE_SCALE)
        if quantized_num <= 0:
            quantized_num = 1
        quantized = Fraction(quantized_num, ORACLE_SCALE)
        self._observations.append((slot, quantized))
        self._last_recorded_slot = slot

    def advance_slot(self, closing_price_of_current_slot: Fraction) -> int:
        """Close `current_slot` into the ring buffer and open `current_slot + 1`."""
        self.record_slot_close(self.current_slot, closing_price_of_current_slot)
        self.current_slot += 1
        self.slot_open_price = closing_price_of_current_slot
        return self.current_slot

    def twap(self) -> Fraction | None:
        """Return exact arithmetic mean across the full `window_slots` buffer, or None if underfilled."""
        if len(self._observations) < self.window_slots:
            return None
        total = Fraction(0, 1)
        for _, p in self._observations:
            total += p
        return frac_div(total, Fraction(len(self._observations), 1))

    def evaluate_recenter_guard(
        self,
        *,
        spot_price: Fraction,
        band_center_price: Fraction,
        last_recenter_slot: int | None,
        max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
        max_intra_slot_jump_bps: int = DEFAULT_MAX_INTRA_SLOT_JUMP_BPS,
        min_recenter_drift_bps: int = DEFAULT_MIN_RECENTER_DRIFT_BPS,
        cooldown_slots: int = DEFAULT_RECENTER_COOLDOWN_SLOTS,
        enforce_guard: bool = True,
    ) -> GuardDecision:
        """Evaluate whether recentering is permitted under the 16-slot TWAP flash-loan guard."""
        if spot_price <= 0 or band_center_price <= 0:
            raise ValidationError("spot_price and band_center_price must be > 0")

        open_p = self.slot_open_price if self.slot_open_price is not None else spot_price
        intra_jump_frac = frac_div(frac_abs(spot_price - open_p), open_p)
        intra_jump_bps = frac_to_bps_int(intra_jump_frac)

        twap_p = self.twap()
        div_bps: int | None = None
        drift_bps: int | None = None
        if twap_p is not None:
            div_bps = frac_to_bps_int(frac_div(frac_abs(spot_price - twap_p), twap_p))
            drift_bps = frac_to_bps_int(
                frac_div(frac_abs(twap_p - band_center_price), band_center_price)
            )

        if not enforce_guard:
            # Explicit unguarded baseline mode (used ONLY to demonstrate flash-loan exploit risk)
            return GuardDecision(
                allowed=True,
                reason="UNGUARDED_SPOT_RECENTER_ALLOWED",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=spot_price,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        if len(self._observations) < self.window_slots or twap_p is None:
            return GuardDecision(
                allowed=False,
                reason="INSUFFICIENT_TWAP_HISTORY",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=None,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        if last_recenter_slot is not None and (self.current_slot - last_recenter_slot) < cooldown_slots:
            return GuardDecision(
                allowed=False,
                reason="RECENTER_COOLDOWN_ACTIVE",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=None,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        if intra_jump_frac > Fraction(max_intra_slot_jump_bps, BPS_DENOM):
            return GuardDecision(
                allowed=False,
                reason="INTRA_SLOT_MANIPULATION_DETECTED",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=None,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        div_frac = frac_div(frac_abs(spot_price - twap_p), twap_p)
        if div_frac > Fraction(max_spot_twap_divergence_bps, BPS_DENOM):
            return GuardDecision(
                allowed=False,
                reason="SPOT_TWAP_DIVERGENCE_EXCEEDED",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=None,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        drift_frac = frac_div(frac_abs(twap_p - band_center_price), band_center_price)
        if drift_frac < Fraction(min_recenter_drift_bps, BPS_DENOM):
            return GuardDecision(
                allowed=False,
                reason="INSUFFICIENT_TWAP_DRIFT",
                current_slot=self.current_slot,
                observations_count=len(self._observations),
                window_slots=self.window_slots,
                spot_price=spot_price,
                twap_price=twap_p,
                target_recenter_price=None,
                spot_twap_divergence_bps=div_bps,
                intra_slot_jump_bps=intra_jump_bps,
                twap_drift_from_center_bps=drift_bps,
            )

        return GuardDecision(
            allowed=True,
            reason="TWAP16_GUARD_PASSED",
            current_slot=self.current_slot,
            observations_count=len(self._observations),
            window_slots=self.window_slots,
            spot_price=spot_price,
            twap_price=twap_p,
            target_recenter_price=twap_p,
            spot_twap_divergence_bps=div_bps,
            intra_slot_jump_bps=intra_jump_bps,
            twap_drift_from_center_bps=drift_bps,
        )


# ---------------------------------------------------------------------------
# Receipt Dataclasses
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SwapReceipt:
    """Exact-integer receipt for one CLMM swap."""

    slot: int
    trader: str
    side: str
    amount_in: int
    consumed_in: int
    refund_in: int
    fee_collected: int
    fee_asset: str
    net_in: int
    amount_out: int
    spot_before: Fraction
    spot_after: Fraction
    k_non_decreasing: bool
    hit_range_edge: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "trader": self.trader,
            "side": self.side,
            "amount_in": self.amount_in,
            "consumed_in": self.consumed_in,
            "refund_in": self.refund_in,
            "fee_collected": self.fee_collected,
            "fee_asset": self.fee_asset,
            "net_in": self.net_in,
            "amount_out": self.amount_out,
            "spot_before": frac_to_dict(self.spot_before),
            "spot_after": frac_to_dict(self.spot_after),
            "k_non_decreasing": self.k_non_decreasing,
            "hit_range_edge": self.hit_range_edge,
        }


@dataclass(frozen=True)
class CrankReceipt:
    """Exact-integer & rational receipt for one permissionless `crank_60_40` execution."""

    slot: int
    caller: str
    escrow_base_before: int
    escrow_quote_before: int
    burn_base_direct: int
    compound_base: int
    carry_base: int
    buyback_quote: int
    burned_base_from_buyback: int
    compound_quote: int
    carry_quote: int
    quote_crank_deferred: bool
    total_base_burned: int
    circulating_supply_after: int
    liquidity_before: Fraction
    liquidity_after: Fraction
    base_split_exact_60_40: bool
    quote_split_exact_60_40: bool
    conservation_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "caller": self.caller,
            "escrow_base_before": self.escrow_base_before,
            "escrow_quote_before": self.escrow_quote_before,
            "burn_base_direct": self.burn_base_direct,
            "compound_base": self.compound_base,
            "carry_base": self.carry_base,
            "buyback_quote": self.buyback_quote,
            "burned_base_from_buyback": self.burned_base_from_buyback,
            "compound_quote": self.compound_quote,
            "carry_quote": self.carry_quote,
            "quote_crank_deferred": self.quote_crank_deferred,
            "total_base_burned": self.total_base_burned,
            "circulating_supply_after": self.circulating_supply_after,
            "liquidity_before": frac_to_dict(self.liquidity_before),
            "liquidity_after": frac_to_dict(self.liquidity_after),
            "liquidity_delta": frac_to_dict(self.liquidity_after - self.liquidity_before),
            "base_split_exact_60_40": self.base_split_exact_60_40,
            "quote_split_exact_60_40": self.quote_split_exact_60_40,
            "conservation_ok": self.conservation_ok,
        }


@dataclass(frozen=True)
class RecenterReceipt:
    """Receipt for a permissionless TWAP-guarded recenter attempt."""

    slot: int
    caller: str
    executed: bool
    blocked: bool
    guard_decision: GuardDecision
    old_lower_price: Fraction
    old_upper_price: Fraction
    new_lower_price: Fraction
    new_upper_price: Fraction
    liquidity_before: Fraction
    liquidity_after: Fraction
    spot_before: Fraction
    spot_after: Fraction

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "caller": self.caller,
            "executed": self.executed,
            "blocked": self.blocked,
            "guard_decision": self.guard_decision.to_dict(),
            "old_band": [frac_to_dict(self.old_lower_price), frac_to_dict(self.old_upper_price)],
            "new_band": [frac_to_dict(self.new_lower_price), frac_to_dict(self.new_upper_price)],
            "liquidity_before": frac_to_dict(self.liquidity_before),
            "liquidity_after": frac_to_dict(self.liquidity_after),
            "spot_before": frac_to_dict(self.spot_before),
            "spot_after": frac_to_dict(self.spot_after),
        }


# ---------------------------------------------------------------------------
# 0-Custody PDA CLMM Vault (`ZeroCustodyPolVault`)
# ---------------------------------------------------------------------------

class ZeroCustodyPolVault:
    """PDA-owned concentrated-liquidity position with 0 creator withdrawal custody,
    permissionless 60/40 crank, and 16-slot TWAP flash-loan-guarded recentering.
    """

    def __init__(
        self,
        *,
        pool_id: str = "pol_token_quote",
        creator_authority: str = "creator_wallet_0",
        initial_base: int = 10 * COIN,
        initial_quote: int = 1_000 * COIN,
        initial_total_supply: int | None = None,
        fee_bps: int = DEFAULT_FEE_BPS,
        band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
        twap_window_slots: int = TWAP_WINDOW_SLOTS,
        max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
        max_intra_slot_jump_bps: int = DEFAULT_MAX_INTRA_SLOT_JUMP_BPS,
        min_recenter_drift_bps: int = DEFAULT_MIN_RECENTER_DRIFT_BPS,
        recenter_cooldown_slots: int = DEFAULT_RECENTER_COOLDOWN_SLOTS,
        enforce_twap_guard: bool = True,
        seed_twap_slots: int = TWAP_WINDOW_SLOTS,
    ) -> None:
        self.pool_id = str(pool_id).strip() or "pol_token_quote"
        self.creator_authority = str(creator_authority).strip() or "creator_wallet_0"
        self.pda_authority = derive_pda_address(self.pool_id)
        if self.pda_authority == self.creator_authority:
            raise CustodyViolationError("PDA authority cannot equal creator authority")

        # Structurally immutable 0-custody flag: creator has zero withdrawal authority
        self._lp_withdrawal_authority: None = None
        self._zero_custody_locked: bool = True

        self.initial_base = require_int(initial_base, "initial_base", min_value=10)
        self.initial_quote = require_int(initial_quote, "initial_quote", min_value=10)
        if initial_total_supply is None:
            self.initial_total_supply = self.initial_base * 10
        else:
            self.initial_total_supply = require_int(
                initial_total_supply,
                "initial_total_supply",
                min_value=self.initial_base,
            )

        self.fee_bps = require_int(fee_bps, "fee_bps", min_value=0, max_value=2_500)
        band_bps = require_int(band_ratio_bps, "band_ratio_bps", min_value=10_100, max_value=100_000)
        self.band_ratio = Fraction(band_bps, BPS_DENOM)

        self.max_spot_twap_divergence_bps = require_int(
            max_spot_twap_divergence_bps, "max_spot_twap_divergence_bps", min_value=1, max_value=5_000
        )
        self.max_intra_slot_jump_bps = require_int(
            max_intra_slot_jump_bps, "max_intra_slot_jump_bps", min_value=1, max_value=5_000
        )
        self.min_recenter_drift_bps = require_int(
            min_recenter_drift_bps, "min_recenter_drift_bps", min_value=0, max_value=5_000
        )
        self.recenter_cooldown_slots = require_int(
            recenter_cooldown_slots, "recenter_cooldown_slots", min_value=0, max_value=1_024
        )
        self.enforce_twap_guard = bool(enforce_twap_guard)

        # Reserves & accounting state (100% exact integers)
        self.reserve_base: int = self.initial_base
        self.reserve_quote: int = self.initial_quote
        self.fee_escrow_base: int = 0
        self.fee_escrow_quote: int = 0

        self.burned_base_total: int = 0
        self.burned_base_direct_total: int = 0
        self.burned_base_from_buyback_total: int = 0
        self.compounded_base_total: int = 0
        self.compounded_quote_total: int = 0
        self.cranked_burn_base_total: int = 0
        self.cranked_buyback_quote_total: int = 0

        self.total_fees_collected_base: int = 0
        self.total_fees_collected_quote: int = 0
        self.traders_net_base_delta: int = 0
        self.traders_net_quote_delta: int = 0
        self.creator_withdrawn_base: int = 0
        self.creator_withdrawn_quote: int = 0

        # Initialize symmetric CLMM band centered at initial price P0 = initial_quote / initial_base
        self.initial_price = Fraction(self.initial_quote, self.initial_base)
        s0 = frac_sqrt(self.initial_price)
        self.sqrt_lower, self.sqrt_upper, self.liquidity = recenter_band_exact_continuity(
            self.reserve_base,
            self.reserve_quote,
            s0,
            self.band_ratio,
        )
        self.initial_liquidity: Fraction = self.liquidity
        self.band_center_price: Fraction = self.sqrt_lower * self.sqrt_upper

        # Initialize 16-slot TWAP oracle
        self.oracle = TwapOracle16(window_slots=twap_window_slots)
        self.last_recenter_slot: int | None = None
        if seed_twap_slots > 0:
            self.oracle.seed_history(0, seed_twap_slots, self.spot_price)
        else:
            self.oracle.slot_open_price = self.spot_price

        # Audit logs
        self.swap_count: int = 0
        self.custody_refusals: list[dict[str, Any]] = []
        self.crank_events: list[CrankReceipt] = []
        self.recenter_events: list[RecenterReceipt] = []

    # --- Immutable 0-Custody Properties ---

    @property
    def lp_withdrawal_authority(self) -> None:
        return self._lp_withdrawal_authority

    @property
    def zero_custody_locked(self) -> bool:
        return self._zero_custody_locked

    @property
    def circulating_base_supply(self) -> int:
        return self.initial_total_supply - self.burned_base_total

    @property
    def virtual_base_offset(self) -> Fraction:
        return frac_div(self.liquidity, self.sqrt_upper)

    @property
    def virtual_quote_offset(self) -> Fraction:
        return self.liquidity * self.sqrt_lower

    @property
    def virtual_base(self) -> Fraction:
        return Fraction(self.reserve_base, 1) + self.virtual_base_offset

    @property
    def virtual_quote(self) -> Fraction:
        return Fraction(self.reserve_quote, 1) + self.virtual_quote_offset

    @property
    def invariant_k(self) -> Fraction:
        return self.virtual_base * self.virtual_quote

    @property
    def lower_price(self) -> Fraction:
        return self.sqrt_lower * self.sqrt_lower

    @property
    def upper_price(self) -> Fraction:
        return self.sqrt_upper * self.sqrt_upper

    @property
    def spot_price(self) -> Fraction:
        raw = frac_div(self.virtual_quote, self.virtual_base)
        lo = self.lower_price
        hi = self.upper_price
        if raw < lo:
            return lo
        if raw > hi:
            return hi
        return raw

    # --- 0-Custody Prohibited Operations (ALWAYS REFUSED) ---

    def _reject_custody_action(self, action: str, caller: str, detail: str) -> None:
        self.custody_refusals.append(
            {
                "slot": self.oracle.current_slot,
                "action": action,
                "caller": str(caller),
                "pda_authority": self.pda_authority,
                "refused": True,
                "detail": detail,
            }
        )
        raise CustodyViolationError(
            f"0-CUSTODY REFUSAL ({action}) for caller={caller!r}: {detail}"
        )

    def attempt_withdraw_lp(self, caller: str, amount: int = 1) -> None:
        """Structurally impossible: PDA owns LP permanently with zero withdrawal authority."""
        self._reject_custody_action(
            "withdraw_lp",
            caller,
            f"position owned by immutable PDA {self.pda_authority}; lp_withdrawal_authority=None (requested={amount})",
        )

    def attempt_close_position(self, caller: str) -> None:
        """Structurally impossible: PDA CLMM position cannot be closed."""
        self._reject_custody_action(
            "close_position",
            caller,
            f"PDA position {self.pda_authority} is permanently locked (zero close authority)",
        )

    def attempt_claim_fees_to_wallet(self, caller: str, destination: str) -> None:
        """Structurally impossible: fees can ONLY route through permissionless crank_60_40."""
        self._reject_custody_action(
            "claim_fees_to_wallet",
            caller,
            f"fee escrow locked in PDA; wallet claim to {destination!r} prohibited (use crank_60_40)",
        )

    def attempt_transfer_pda_authority(self, caller: str, new_authority: str) -> None:
        """Structurally impossible: PDA authority is non-transferable."""
        self._reject_custody_action(
            "transfer_pda_authority",
            caller,
            f"PDA authority {self.pda_authority} cannot be reassigned to {new_authority!r}",
        )

    def attempt_force_recenter_spot(self, caller: str, target_price: Fraction) -> None:
        """Structurally impossible: no admin bypass around the 16-slot TWAP guard."""
        self._reject_custody_action(
            "force_recenter_spot",
            caller,
            f"admin/creator spot-recenter override to {frac_to_decimal_str(target_price)} prohibited",
        )

    # --- Slot Progression ---

    def advance_slot(self) -> int:
        """Finalize current slot closing spot price into the 16-slot TWAP buffer and step +1 slot."""
        return self.oracle.advance_slot(self.spot_price)

    # --- Exact Integer CLMM Swap Execution ---

    def swap(
        self,
        side: str,
        amount_in: int,
        *,
        allow_partial: bool = True,
        trader: str = "trader",
    ) -> SwapReceipt:
        """Execute an exact-integer swap against the PDA CLMM curve.

        `side`:
          - `"base_to_quote"`: trader sells base token, receives quote token.
          - `"quote_to_base"`: trader pays quote token, receives base token.
        """
        if side not in ("base_to_quote", "quote_to_base"):
            raise ValidationError(f"side must be 'base_to_quote' or 'quote_to_base', got {side!r}")
        a_in = require_int(amount_in, "amount_in", min_value=1)

        spot_before = self.spot_price
        x_v = self.virtual_base_offset
        y_v = self.virtual_quote_offset
        x_tot = Fraction(self.reserve_base, 1) + x_v
        y_tot = Fraction(self.reserve_quote, 1) + y_v
        k_before = x_tot * y_tot

        if side == "base_to_quote":
            if self.reserve_quote == 0:
                if not allow_partial:
                    raise InsufficientLiquidityError("CLMM bid side depleted (reserve_quote == 0)")
                return SwapReceipt(
                    slot=self.oracle.current_slot,
                    trader=trader,
                    side=side,
                    amount_in=a_in,
                    consumed_in=0,
                    refund_in=a_in,
                    fee_collected=0,
                    fee_asset="BASE",
                    net_in=0,
                    amount_out=0,
                    spot_before=spot_before,
                    spot_after=spot_before,
                    k_non_decreasing=True,
                    hit_range_edge=True,
                )

            fee = ceil_div(a_in * self.fee_bps, BPS_DENOM) if self.fee_bps > 0 else 0
            if fee >= a_in:
                fee = a_in
                net_in = 0
            else:
                net_in = a_in - fee

            out_curve = (
                frac_floor(frac_div(Fraction(net_in, 1) * y_tot, x_tot + Fraction(net_in, 1)))
                if net_in > 0
                else 0
            )
            hit_edge = False
            if out_curve <= self.reserve_quote:
                consumed_in = a_in
                fee_collected = fee
                consumed_net = net_in
                amount_out = out_curve
                refund_in = 0
                if amount_out == self.reserve_quote:
                    hit_edge = True
            else:
                hit_edge = True
                net_max = frac_ceil(frac_div(x_tot * Fraction(self.reserve_quote, 1), y_v))
                if self.fee_bps == 0:
                    gross_needed = net_max
                    fee_needed = 0
                else:
                    gross_needed = ceil_div(net_max * BPS_DENOM, BPS_DENOM - self.fee_bps)
                    fee_needed = ceil_div(gross_needed * self.fee_bps, BPS_DENOM)
                    while gross_needed - fee_needed < net_max:
                        gross_needed += 1
                        fee_needed = ceil_div(gross_needed * self.fee_bps, BPS_DENOM)

                if gross_needed >= a_in:
                    consumed_in = a_in
                    fee_collected = fee
                    consumed_net = net_in
                    amount_out = self.reserve_quote
                    refund_in = 0
                else:
                    if not allow_partial:
                        raise InsufficientLiquidityError(
                            f"swap exceeds CLMM lower range boundary (max gross={gross_needed}, got={a_in})"
                        )
                    consumed_in = gross_needed
                    fee_collected = fee_needed
                    consumed_net = gross_needed - fee_needed
                    amount_out = self.reserve_quote
                    refund_in = a_in - gross_needed

            # Apply state update
            self.reserve_base += consumed_net
            self.reserve_quote -= amount_out
            self.fee_escrow_base += fee_collected
            self.total_fees_collected_base += fee_collected
            self.traders_net_base_delta -= consumed_in
            self.traders_net_quote_delta += amount_out
            fee_asset = "BASE"

        else:
            # quote_to_base
            if self.reserve_base == 0:
                if not allow_partial:
                    raise InsufficientLiquidityError("CLMM ask side depleted (reserve_base == 0)")
                return SwapReceipt(
                    slot=self.oracle.current_slot,
                    trader=trader,
                    side=side,
                    amount_in=a_in,
                    consumed_in=0,
                    refund_in=a_in,
                    fee_collected=0,
                    fee_asset="QUOTE",
                    net_in=0,
                    amount_out=0,
                    spot_before=spot_before,
                    spot_after=spot_before,
                    k_non_decreasing=True,
                    hit_range_edge=True,
                )

            fee = ceil_div(a_in * self.fee_bps, BPS_DENOM) if self.fee_bps > 0 else 0
            if fee >= a_in:
                fee = a_in
                net_in = 0
            else:
                net_in = a_in - fee

            out_curve = (
                frac_floor(frac_div(Fraction(net_in, 1) * x_tot, y_tot + Fraction(net_in, 1)))
                if net_in > 0
                else 0
            )
            hit_edge = False
            if out_curve <= self.reserve_base:
                consumed_in = a_in
                fee_collected = fee
                consumed_net = net_in
                amount_out = out_curve
                refund_in = 0
                if amount_out == self.reserve_base:
                    hit_edge = True
            else:
                hit_edge = True
                net_max = frac_ceil(frac_div(y_tot * Fraction(self.reserve_base, 1), x_v))
                if self.fee_bps == 0:
                    gross_needed = net_max
                    fee_needed = 0
                else:
                    gross_needed = ceil_div(net_max * BPS_DENOM, BPS_DENOM - self.fee_bps)
                    fee_needed = ceil_div(gross_needed * self.fee_bps, BPS_DENOM)
                    while gross_needed - fee_needed < net_max:
                        gross_needed += 1
                        fee_needed = ceil_div(gross_needed * self.fee_bps, BPS_DENOM)

                if gross_needed >= a_in:
                    consumed_in = a_in
                    fee_collected = fee
                    consumed_net = net_in
                    amount_out = self.reserve_base
                    refund_in = 0
                else:
                    if not allow_partial:
                        raise InsufficientLiquidityError(
                            f"swap exceeds CLMM upper range boundary (max gross={gross_needed}, got={a_in})"
                        )
                    consumed_in = gross_needed
                    fee_collected = fee_needed
                    consumed_net = gross_needed - fee_needed
                    amount_out = self.reserve_base
                    refund_in = a_in - gross_needed

            # Apply state update
            self.reserve_quote += consumed_net
            self.reserve_base -= amount_out
            self.fee_escrow_quote += fee_collected
            self.total_fees_collected_quote += fee_collected
            self.traders_net_quote_delta -= consumed_in
            self.traders_net_base_delta += amount_out
            fee_asset = "QUOTE"

        k_after = self.invariant_k
        k_ok = k_after >= k_before
        if not k_ok:
            raise InvariantViolationError("CLMM swap decreased constant-product invariant K")
        if consumed_in + refund_in != a_in or consumed_net + fee_collected != consumed_in:
            raise InvariantViolationError("CLMM swap input/fee conservation mismatch")

        self.swap_count += 1
        return SwapReceipt(
            slot=self.oracle.current_slot,
            trader=trader,
            side=side,
            amount_in=a_in,
            consumed_in=consumed_in,
            refund_in=refund_in,
            fee_collected=fee_collected,
            fee_asset=fee_asset,
            net_in=consumed_net,
            amount_out=amount_out,
            spot_before=spot_before,
            spot_after=self.spot_price,
            k_non_decreasing=k_ok,
            hit_range_edge=hit_edge,
        )

    def arbitrage_to_external_price(
        self,
        external_price: Fraction,
        *,
        trader: str = "external_arb",
    ) -> SwapReceipt | None:
        """Execute the exact fee-aware rational arbitrage trade toward `external_price`.

        Returns None when `external_price` lies inside the fee no-arbitrage band
        or the relevant CLMM side is already exhausted.
        """
        if external_price <= 0:
            raise ValidationError("external_price must be > 0")

        spot = self.spot_price
        one_minus_f = Fraction(BPS_DENOM - self.fee_bps, BPS_DENOM)
        k_val = self.invariant_k

        if external_price * one_minus_f > spot and self.reserve_base > 0:
            # Pool base is cheap vs external -> arb pays quote to buy base
            p_target = min(self.upper_price, external_price * one_minus_f)
            y_target = frac_sqrt(k_val * p_target)
            delta_y_net = frac_floor(y_target - self.virtual_quote)
            if delta_y_net <= 0:
                return None
            gross_y = frac_floor(frac_div(Fraction(delta_y_net, 1), one_minus_f))
            if gross_y <= 0:
                return None
            return self.swap("quote_to_base", gross_y, allow_partial=True, trader=trader)

        if external_price < spot * one_minus_f and self.reserve_quote > 0:
            # Pool base is expensive vs external -> arb sells base to receive quote
            p_target = max(self.lower_price, frac_div(external_price, one_minus_f))
            x_target = frac_sqrt(frac_div(k_val, p_target))
            delta_x_net = frac_floor(x_target - self.virtual_base)
            if delta_x_net <= 0:
                return None
            gross_x = frac_floor(frac_div(Fraction(delta_x_net, 1), one_minus_f))
            if gross_x <= 0:
                return None
            return self.swap("base_to_quote", gross_x, allow_partial=True, trader=trader)

        return None

    # --- Permissionless 60/40 Crank ---

    def crank_60_40(self, caller: str = "permissionless_cranker") -> CrankReceipt:
        """Permissionless 60/40 fee crank: 60% burns supply, 40% compounds locked LP depth.

        - Callable by any party with zero custody privileges and zero fee leakage.
        - Splits accrued fees in exact 5-unit chunks (`3` burn : `2` compound) so the
          60/40 ratio is exact rational `Fraction(3, 5)` / `Fraction(2, 5)` with zero
          rounding drift; remainder `< 5` atomic units stays conserved in fee escrow.
        - Base fees: 60% burned directly, 40% compounded into locked PDA base reserves.
        - Quote fees: 60% performs a 0%-fee internal buyback against pool reserves and
          permanently burns the acquired base tokens; 40% compounds into locked PDA
          quote reserves. If quote buyback would buy `< 1` base unit (or base reserve
          is empty), quote fee cranking is deferred in escrow rather than misallocated.
        """
        caller_clean = str(caller).strip()
        if not caller_clean:
            raise ValidationError("caller must be a non-empty identifier")

        escrow_b0 = self.fee_escrow_base
        escrow_q0 = self.fee_escrow_quote
        liq_before = self.liquidity

        # 1. Exact 60/40 split of accrued base fees
        base_chunks = escrow_b0 // CRANK_CHUNK_UNIT
        burn_base_direct = base_chunks * 3
        compound_base = base_chunks * 2
        carry_base = escrow_b0 - (burn_base_direct + compound_base)

        # 2. Exact 60/40 split of accrued quote fees (with real buyback-and-burn check)
        quote_chunks = escrow_q0 // CRANK_CHUNK_UNIT
        cand_buyback_quote = quote_chunks * 3
        cand_compound_quote = quote_chunks * 2
        buyback_quote = 0
        compound_quote = 0
        burned_base_from_buyback = 0
        carry_quote = escrow_q0
        quote_deferred = False

        if quote_chunks > 0:
            if self.reserve_base > 1:
                x_tot = self.virtual_base
                y_tot = self.virtual_quote
                bought = frac_floor(
                    frac_div(
                        Fraction(cand_buyback_quote, 1) * x_tot,
                        y_tot + Fraction(cand_buyback_quote, 1),
                    )
                )
                bought = min(bought, self.reserve_base - 1)
                if bought >= 1:
                    buyback_quote = cand_buyback_quote
                    compound_quote = cand_compound_quote
                    burned_base_from_buyback = bought
                    carry_quote = escrow_q0 - (buyback_quote + compound_quote)
                else:
                    quote_deferred = True
            else:
                quote_deferred = True

        # 3. Atomically apply escrow -> burn + compound transitions
        self.fee_escrow_base = carry_base
        self.fee_escrow_quote = carry_quote

        # Burn 60% base direct + 60% quote-bought base
        self.reserve_base = self.reserve_base - burned_base_from_buyback + compound_base
        self.reserve_quote = self.reserve_quote + buyback_quote + compound_quote

        total_burned_this_crank = burn_base_direct + burned_base_from_buyback
        self.burned_base_direct_total += burn_base_direct
        self.burned_base_from_buyback_total += burned_base_from_buyback
        self.burned_base_total += total_burned_this_crank
        self.cranked_burn_base_total += burn_base_direct
        self.cranked_buyback_quote_total += buyback_quote
        self.compounded_base_total += compound_base
        self.compounded_quote_total += compound_quote

        # 4. Recompute locked CLMM liquidity depth L on the active band [sqrt_lower, sqrt_upper]
        if total_burned_this_crank > 0 or compound_base > 0 or compound_quote > 0:
            new_liq, _ = solve_clmm_liquidity(
                self.reserve_base,
                self.reserve_quote,
                self.sqrt_lower,
                self.sqrt_upper,
            )
            self.liquidity = new_liq

        base_exact = (
            True
            if (burn_base_direct + compound_base == 0)
            else (
                Fraction(burn_base_direct, burn_base_direct + compound_base) == BURN_RATIO
                and Fraction(compound_base, burn_base_direct + compound_base) == COMPOUND_RATIO
            )
        )
        quote_exact = (
            True
            if (buyback_quote + compound_quote == 0)
            else (
                Fraction(buyback_quote, buyback_quote + compound_quote) == BURN_RATIO
                and Fraction(compound_quote, buyback_quote + compound_quote) == COMPOUND_RATIO
            )
        )
        cons = self.verify_conservation()
        if not (base_exact and quote_exact and cons["all_ok"]):
            raise InvariantViolationError("crank_60_40 violated conservation or 60/40 exactness")

        receipt = CrankReceipt(
            slot=self.oracle.current_slot,
            caller=caller_clean,
            escrow_base_before=escrow_b0,
            escrow_quote_before=escrow_q0,
            burn_base_direct=burn_base_direct,
            compound_base=compound_base,
            carry_base=carry_base,
            buyback_quote=buyback_quote,
            burned_base_from_buyback=burned_base_from_buyback,
            compound_quote=compound_quote,
            carry_quote=carry_quote,
            quote_crank_deferred=quote_deferred,
            total_base_burned=total_burned_this_crank,
            circulating_supply_after=self.circulating_base_supply,
            liquidity_before=liq_before,
            liquidity_after=self.liquidity,
            base_split_exact_60_40=base_exact,
            quote_split_exact_60_40=quote_exact,
            conservation_ok=cons["all_ok"],
        )
        self.crank_events.append(receipt)
        return receipt

    # --- Permissionless 16-Slot TWAP-Guarded Recentering ---

    def recenter_position(
        self,
        caller: str = "permissionless_keeper",
        *,
        raise_on_block: bool = False,
    ) -> RecenterReceipt:
        """Permissionless recentering around 16-slot TWAP, guarded against flash-loan attacks."""
        caller_clean = str(caller).strip()
        if not caller_clean:
            raise ValidationError("caller must be a non-empty identifier")

        old_lo = self.lower_price
        old_hi = self.upper_price
        liq_before = self.liquidity
        spot_before = self.spot_price

        decision = self.oracle.evaluate_recenter_guard(
            spot_price=spot_before,
            band_center_price=self.band_center_price,
            last_recenter_slot=self.last_recenter_slot,
            max_spot_twap_divergence_bps=self.max_spot_twap_divergence_bps,
            max_intra_slot_jump_bps=self.max_intra_slot_jump_bps,
            min_recenter_drift_bps=self.min_recenter_drift_bps,
            cooldown_slots=self.recenter_cooldown_slots,
            enforce_guard=self.enforce_twap_guard,
        )

        if not decision.allowed or decision.target_recenter_price is None:
            receipt = RecenterReceipt(
                slot=self.oracle.current_slot,
                caller=caller_clean,
                executed=False,
                blocked=True,
                guard_decision=decision,
                old_lower_price=old_lo,
                old_upper_price=old_hi,
                new_lower_price=old_lo,
                new_upper_price=old_hi,
                liquidity_before=liq_before,
                liquidity_after=liq_before,
                spot_before=spot_before,
                spot_after=spot_before,
            )
            self.recenter_events.append(receipt)
            if raise_on_block:
                raise FlashLoanGuardError(
                    f"recenter blocked at slot {self.oracle.current_slot}: {decision.reason}"
                )
            return receipt

        target_sqrt = frac_sqrt(decision.target_recenter_price)
        new_s_a, new_s_b, new_liq = recenter_band_exact_continuity(
            self.reserve_base,
            self.reserve_quote,
            target_sqrt,
            self.band_ratio,
        )
        self.sqrt_lower = new_s_a
        self.sqrt_upper = new_s_b
        self.liquidity = new_liq
        self.band_center_price = new_s_a * new_s_b
        self.last_recenter_slot = self.oracle.current_slot

        receipt = RecenterReceipt(
            slot=self.oracle.current_slot,
            caller=caller_clean,
            executed=True,
            blocked=False,
            guard_decision=decision,
            old_lower_price=old_lo,
            old_upper_price=old_hi,
            new_lower_price=self.lower_price,
            new_upper_price=self.upper_price,
            liquidity_before=liq_before,
            liquidity_after=self.liquidity,
            spot_before=spot_before,
            spot_after=self.spot_price,
        )
        self.recenter_events.append(receipt)
        return receipt

    # --- Conservation & Valuation Audits ---

    def verify_conservation(self) -> dict[str, Any]:
        """Verify exact closed-system integer conservation and 60/40 + 0-custody invariants."""
        base_sum = (
            self.reserve_base
            + self.fee_escrow_base
            + self.burned_base_total
            + self.traders_net_base_delta
        )
        quote_sum = (
            self.reserve_quote
            + self.fee_escrow_quote
            + self.traders_net_quote_delta
        )
        base_conserved = base_sum == self.initial_base
        quote_conserved = quote_sum == self.initial_quote
        supply_conserved = (
            self.circulating_base_supply + self.burned_base_total == self.initial_total_supply
        )
        fee_base_accounted = (
            self.cranked_burn_base_total + self.compounded_base_total + self.fee_escrow_base
            == self.total_fees_collected_base
        )
        fee_quote_accounted = (
            self.cranked_buyback_quote_total + self.compounded_quote_total + self.fee_escrow_quote
            == self.total_fees_collected_quote
        )
        crank_base_60_40 = self.cranked_burn_base_total * 2 == self.compounded_base_total * 3
        crank_quote_60_40 = self.cranked_buyback_quote_total * 2 == self.compounded_quote_total * 3
        zero_custody_intact = (
            self.creator_withdrawn_base == 0
            and self.creator_withdrawn_quote == 0
            and self.lp_withdrawal_authority is None
            and self.zero_custody_locked is True
        )
        all_ok = (
            base_conserved
            and quote_conserved
            and supply_conserved
            and fee_base_accounted
            and fee_quote_accounted
            and crank_base_60_40
            and crank_quote_60_40
            and zero_custody_intact
        )
        return {
            "all_ok": all_ok,
            "base_conserved": base_conserved,
            "quote_conserved": quote_conserved,
            "supply_conserved": supply_conserved,
            "fee_base_accounted": fee_base_accounted,
            "fee_quote_accounted": fee_quote_accounted,
            "crank_base_60_40_exact": crank_base_60_40,
            "crank_quote_60_40_exact": crank_quote_60_40,
            "zero_custody_intact": zero_custody_intact,
            "base_drift": base_sum - self.initial_base,
            "quote_drift": quote_sum - self.initial_quote,
        }

    def valuation_vs_hodl(self, mark_price: Fraction) -> dict[str, Any]:
        """Compute exact rational valuation vs passive 50/50 HODL at `mark_price`."""
        if mark_price <= 0:
            raise ValidationError("mark_price must be > 0")

        hodl_quote = Fraction(self.initial_base, 1) * mark_price + Fraction(self.initial_quote, 1)
        pda_nav_quote = (
            Fraction(self.reserve_base + self.fee_escrow_base, 1) * mark_price
            + Fraction(self.reserve_quote + self.fee_escrow_quote, 1)
        )
        burned_val_quote = Fraction(self.burned_base_total, 1) * mark_price
        gross_pol_plus_burned_quote = pda_nav_quote + burned_val_quote

        fees_collected_val_quote = (
            Fraction(self.total_fees_collected_base, 1) * mark_price
            + Fraction(self.total_fees_collected_quote, 1)
        )

        pda_vs_hodl_quote = pda_nav_quote - hodl_quote
        gross_vs_hodl_quote = gross_pol_plus_burned_quote - hodl_quote
        # Exact identity: gross_pol_plus_burned - hodl == fees_collected - implied_lvr
        implied_lvr_quote = fees_collected_val_quote - gross_vs_hodl_quote

        pda_vs_hodl_bps = frac_to_bps_int(frac_div(pda_vs_hodl_quote, hodl_quote))
        gross_vs_hodl_bps = frac_to_bps_int(frac_div(gross_vs_hodl_quote, hodl_quote))
        lvr_bps = frac_to_bps_int(frac_div(implied_lvr_quote, hodl_quote))
        fee_capture_bps = frac_to_bps_int(frac_div(fees_collected_val_quote, hodl_quote))

        nav_per_token_initial = frac_div(
            Fraction(self.initial_quote, 1), Fraction(self.initial_total_supply, 1)
        )
        nav_per_token_final = frac_div(
            Fraction(self.reserve_quote + self.fee_escrow_quote, 1),
            Fraction(self.circulating_base_supply, 1),
        )

        return {
            "mark_price": frac_to_dict(mark_price),
            "hodl_benchmark_quote": frac_to_dict(hodl_quote, places=2),
            "pda_nav_quote": frac_to_dict(pda_nav_quote, places=2),
            "burned_supply_mark_value_quote": frac_to_dict(burned_val_quote, places=2),
            "gross_pol_plus_burned_quote": frac_to_dict(gross_pol_plus_burned_quote, places=2),
            "fees_collected_mark_value_quote": frac_to_dict(fees_collected_val_quote, places=2),
            "implied_lvr_quote": frac_to_dict(implied_lvr_quote, places=2),
            "pda_nav_pnl_vs_hodl_quote": frac_to_dict(pda_vs_hodl_quote, places=2),
            "gross_pol_pnl_vs_hodl_quote": frac_to_dict(gross_vs_hodl_quote, places=2),
            "pda_nav_pnl_vs_hodl_bps": pda_vs_hodl_bps,
            "gross_pol_pnl_vs_hodl_bps": gross_vs_hodl_bps,
            "implied_lvr_bps": lvr_bps,
            "fee_capture_bps": fee_capture_bps,
            "lvr_exceeds_total_fees": implied_lvr_quote > fees_collected_val_quote,
            "quote_backing_per_circulating_base_initial": frac_to_dict(nav_per_token_initial, places=6),
            "quote_backing_per_circulating_base_final": frac_to_dict(nav_per_token_final, places=6),
        }

    def snapshot(self) -> dict[str, Any]:
        """Return a deterministic float-free state snapshot of the vault."""
        twap = self.oracle.twap()
        return {
            "pool_id": self.pool_id,
            "pda_authority": self.pda_authority,
            "creator_authority": self.creator_authority,
            "lp_withdrawal_authority": self.lp_withdrawal_authority,
            "zero_custody_locked": self.zero_custody_locked,
            "slot": self.oracle.current_slot,
            "fee_bps": self.fee_bps,
            "reserve_base": self.reserve_base,
            "reserve_quote": self.reserve_quote,
            "fee_escrow_base": self.fee_escrow_base,
            "fee_escrow_quote": self.fee_escrow_quote,
            "initial_total_supply": self.initial_total_supply,
            "circulating_base_supply": self.circulating_base_supply,
            "burned_base_total": self.burned_base_total,
            "burned_base_direct_total": self.burned_base_direct_total,
            "burned_base_from_buyback_total": self.burned_base_from_buyback_total,
            "compounded_base_total": self.compounded_base_total,
            "compounded_quote_total": self.compounded_quote_total,
            "total_fees_collected_base": self.total_fees_collected_base,
            "total_fees_collected_quote": self.total_fees_collected_quote,
            "spot_price": frac_to_dict(self.spot_price),
            "twap16_price": frac_to_dict(twap) if twap is not None else None,
            "band_prices": [frac_to_dict(self.lower_price), frac_to_dict(self.upper_price)],
            "initial_liquidity": frac_to_dict(self.initial_liquidity, places=2),
            "current_liquidity": frac_to_dict(self.liquidity, places=2),
            "liquidity_growth_bps": frac_to_bps_int(
                frac_div(self.liquidity - self.initial_liquidity, self.initial_liquidity)
            ),
            "swap_count": self.swap_count,
            "crank_count": len(self.crank_events),
            "recenter_executed_count": sum(1 for r in self.recenter_events if r.executed),
            "recenter_blocked_count": sum(1 for r in self.recenter_events if r.blocked),
            "custody_refusal_count": len(self.custody_refusals),
            "conservation": self.verify_conservation(),
        }


# ---------------------------------------------------------------------------
# Side-by-Side Regime Stress Tests (Honest, Deterministic, Zero Float)
# ---------------------------------------------------------------------------

def run_zero_custody_audit(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
) -> dict[str, Any]:
    """Verify all 5 prohibited creator/admin custody calls fail with zero state mutation."""
    vault = ZeroCustodyPolVault(
        pool_id="audit_zero_custody",
        creator_authority="creator_wallet_0",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
    )
    # Generate fees so fee_escrow is non-zero before testing fee-claim refusal
    vault.swap("quote_to_base", 50 * COIN, trader="trader_a")
    vault.swap("base_to_quote", 50_000_000, trader="trader_b")

    before = (
        vault.reserve_base,
        vault.reserve_quote,
        vault.fee_escrow_base,
        vault.fee_escrow_quote,
        vault.pda_authority,
        vault.liquidity,
    )

    attempts: list[dict[str, Any]] = []
    probes = (
        ("withdraw_lp", lambda: vault.attempt_withdraw_lp("creator_wallet_0", 1_000)),
        ("close_position", lambda: vault.attempt_close_position("creator_wallet_0")),
        ("claim_fees_to_wallet", lambda: vault.attempt_claim_fees_to_wallet("creator_wallet_0", "creator_wallet_0")),
        ("transfer_pda_authority", lambda: vault.attempt_transfer_pda_authority("creator_wallet_0", "creator_wallet_0")),
        ("force_recenter_spot", lambda: vault.attempt_force_recenter_spot("creator_wallet_0", Fraction(50, 1))),
    )
    for name, fn in probes:
        refused = False
        err_msg = ""
        try:
            fn()
        except CustodyViolationError as exc:
            refused = True
            err_msg = str(exc)
        attempts.append({"action": name, "refused": refused, "error": err_msg})

    after = (
        vault.reserve_base,
        vault.reserve_quote,
        vault.fee_escrow_base,
        vault.fee_escrow_quote,
        vault.pda_authority,
        vault.liquidity,
    )
    state_unchanged = before == after
    all_refused = all(item["refused"] for item in attempts)
    cons = vault.verify_conservation()

    return {
        "scenario": "zero_custody_audit",
        "all_custody_attempts_refused": all_refused,
        "state_unchanged": state_unchanged,
        "lp_withdrawal_authority": vault.lp_withdrawal_authority,
        "pda_authority": vault.pda_authority,
        "attempts": attempts,
        "conservation": cons,
    }


def run_mean_reverting_chop_stress(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
    band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
    chop_amplitude_bps: int = 500,
    chop_cycles: int = 6,
    crank_interval_slots: int = 4,
) -> dict[str, Any]:
    """Stress test Regime 1: Mean-reverting oscillatory chop returning to P0.

    External price oscillates `P0 * (1 + A)` -> `P0 * (1 - A)` -> `P0` across
    `chop_cycles` full cycles while permissionless `crank_60_40` harvests fees.
    """
    amp = require_int(chop_amplitude_bps, "chop_amplitude_bps", min_value=50, max_value=4_500)
    cycles = require_int(chop_cycles, "chop_cycles", min_value=1, max_value=100)
    crank_every = require_int(crank_interval_slots, "crank_interval_slots", min_value=1, max_value=64)

    vault = ZeroCustodyPolVault(
        pool_id="regime_chop",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
    )
    p0 = vault.initial_price
    p_up = p0 * Fraction(BPS_DENOM + amp, BPS_DENOM)
    p_dn = p0 * Fraction(BPS_DENOM - amp, BPS_DENOM)

    # Build mean-reverting price path returning exactly to P0 at end
    path: list[Fraction] = []
    for _ in range(cycles):
        path.extend((p_up, p0, p_dn, p0))

    swaps_executed = 0
    for step_idx, ext_p in enumerate(path, start=1):
        receipt = vault.arbitrage_to_external_price(ext_p, trader=f"chop_arb_{step_idx}")
        if receipt is not None and receipt.consumed_in > 0:
            swaps_executed += 1
        if step_idx % crank_every == 0:
            vault.crank_60_40(caller=f"keeper_{step_idx}")
        vault.advance_slot()

    # Final crank of any remaining >= 5 unit escrow
    vault.crank_60_40(caller="final_keeper")

    valuation = vault.valuation_vs_hodl(p0)
    snap = vault.snapshot()
    beats_hodl = (
        valuation["gross_pol_pnl_vs_hodl_bps"] > 0
        and valuation["pda_nav_pnl_vs_hodl_bps"] > 0
    )

    return {
        "scenario": "mean_reverting_chop",
        "regime_verdict": "OUTPERFORMS_HODL_MEAN_REVERSION" if beats_hodl else "NON_POSITIVE_CHOP",
        "parameters": {
            "fee_bps": fee_bps,
            "band_ratio_bps": band_ratio_bps,
            "chop_amplitude_bps": amp,
            "chop_cycles": cycles,
            "slots_simulated": len(path),
            "crank_interval_slots": crank_every,
        },
        "swaps_executed": swaps_executed,
        "burned_base_total": vault.burned_base_total,
        "supply_reduction_bps": frac_to_bps_int(
            Fraction(vault.burned_base_total, vault.initial_total_supply)
        ),
        "liquidity_grew": vault.liquidity > vault.initial_liquidity,
        "valuation": valuation,
        "snapshot": snap,
        "conservation": vault.verify_conservation(),
    }


def run_permanent_trending_shock_stress(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
    band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
    shock_u_a_bps: int = 5_000,
    shock_u_b_bps: int = 0,
    trend_slots: int = 24,
    crank_interval_slots: int = 4,
    allow_twap_recenter: bool = True,
) -> dict[str, Any]:
    """Stress test Regime 2: Permanent trending shock (`|u_a - u_b| > 8f`).

    Honestly simulates a sustained directional price move (upward or downward)
    persisting over `trend_slots` slots with `crank_60_40` and optional TWAP-guarded
    recentering, explicitly reporting the exact net P&L LOSS vs passive HODL
    when LVR exceeds fee and burn capture (matching `cascades-lean`).
    """
    u_a = require_int(shock_u_a_bps, "shock_u_a_bps", min_value=-9_000, max_value=50_000)
    u_b = require_int(shock_u_b_bps, "shock_u_b_bps", min_value=-9_000, max_value=50_000)
    slots = require_int(trend_slots, "trend_slots", min_value=2, max_value=256)
    crank_every = require_int(crank_interval_slots, "crank_interval_slots", min_value=1, max_value=64)

    cascades_bound = evaluate_cascades_lvr_bound(u_a, u_b, fee_bps)
    # Relative shock factor (1 + u_a) / (1 + u_b)
    rel_factor = frac_div(Fraction(BPS_DENOM + u_a, BPS_DENOM), Fraction(BPS_DENOM + u_b, BPS_DENOM))
    if rel_factor <= 0:
        raise ValidationError("relative shock price factor must be > 0")

    vault = ZeroCustodyPolVault(
        pool_id="regime_trending_shock",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
    )
    p0 = vault.initial_price
    p_final = p0 * rel_factor

    # Ramp smoothly over the first 4 slots to p_final, then hold persistently at p_final
    ramp_steps = min(4, slots)
    swaps_executed = 0
    for step_idx in range(1, slots + 1):
        if step_idx <= ramp_steps:
            progress = Fraction(step_idx, ramp_steps)
            ext_p = p0 + (p_final - p0) * progress
        else:
            ext_p = p_final

        receipt = vault.arbitrage_to_external_price(ext_p, trader=f"trend_arb_{step_idx}")
        if receipt is not None and receipt.consumed_in > 0:
            swaps_executed += 1

        if step_idx % crank_every == 0:
            vault.crank_60_40(caller=f"trend_keeper_{step_idx}")

        if allow_twap_recenter:
            vault.recenter_position(caller=f"recenter_keeper_{step_idx}", raise_on_block=False)

        vault.advance_slot()

    vault.crank_60_40(caller="final_trend_keeper")
    valuation = vault.valuation_vs_hodl(p_final)
    snap = vault.snapshot()

    net_loss_vs_hodl = valuation["gross_pol_pnl_vs_hodl_bps"] < 0
    pda_loss_vs_hodl = valuation["pda_nav_pnl_vs_hodl_bps"] < 0
    lvr_beats_fees = valuation["lvr_exceeds_total_fees"]

    if lvr_beats_fees and net_loss_vs_hodl:
        verdict = "LOSS_VS_HODL_LVR_EXCEEDS_BURN"
    elif net_loss_vs_hodl:
        verdict = "LOSS_VS_HODL"
    else:
        verdict = "NON_NEGATIVE_VS_HODL"

    return {
        "scenario": "permanent_trending_shock",
        "regime_verdict": verdict,
        "honest_loss_summary": (
            f"Permanent relative shock |u_a - u_b|={cascades_bound['abs_relative_shock_bps']} bps "
            f"vs 8f={cascades_bound['threshold_8f_bps']} bps ({cascades_bound['regime']}): "
            f"gross POL+burn P&L vs HODL is {valuation['gross_pol_pnl_vs_hodl_bps']} bps "
            f"(PDA NAV vs HODL: {valuation['pda_nav_pnl_vs_hodl_bps']} bps; "
            f"implied LVR {valuation['implied_lvr_bps']} bps vs fee capture "
            f"{valuation['fee_capture_bps']} bps)."
        ),
        "cascades_lean_bound": cascades_bound,
        "parameters": {
            "fee_bps": fee_bps,
            "band_ratio_bps": band_ratio_bps,
            "shock_u_a_bps": u_a,
            "shock_u_b_bps": u_b,
            "trend_slots": slots,
            "crank_interval_slots": crank_every,
            "allow_twap_recenter": allow_twap_recenter,
        },
        "swaps_executed": swaps_executed,
        "net_loss_vs_hodl": net_loss_vs_hodl,
        "pda_loss_vs_hodl": pda_loss_vs_hodl,
        "lvr_exceeds_burn_and_fees": lvr_beats_fees,
        "burned_base_total": vault.burned_base_total,
        "valuation": valuation,
        "snapshot": snap,
        "conservation": vault.verify_conservation(),
    }


def _execute_flash_loan_sequence(vault: ZeroCustodyPolVault, *, wait_one_slot: bool) -> dict[str, Any]:
    """Execute an atomic (or 1-slot) flash-loan dump -> recenter -> buyback -> repay sequence."""
    p0 = vault.initial_price
    # Borrow enough base to drain the entire quote reserve down to lower tick boundary s_a
    # Exact net base needed to push pool from s0 to s_a:
    x_v = vault.virtual_base_offset
    y_v = vault.virtual_quote_offset
    net_needed = frac_ceil(frac_div(vault.virtual_base * Fraction(vault.reserve_quote, 1), y_v))
    gross_loan = ceil_div(net_needed * BPS_DENOM, BPS_DENOM - vault.fee_bps) + 1_000

    # Step 1: Attacker dumps flash-borrowed base into pool, crashing spot to lower boundary P_a
    dump_receipt = vault.swap("base_to_quote", gross_loan, allow_partial=True, trader="flash_attacker")
    borrowed_base_sold = dump_receipt.consumed_in
    quote_received = dump_receipt.amount_out

    if wait_one_slot:
        # Advance exactly 1 slot so manipulated price enters only 1/16 of TWAP window
        vault.advance_slot()

    # Step 2: Attacker calls permissionless recenter_position trying to compress the ask wall downward
    recenter_receipt = vault.recenter_position(caller="flash_attacker", raise_on_block=False)

    # Step 3: Attacker buys back the exact `borrowed_base_sold` to repay the flash loan
    # Solve exact quote input required to get `borrowed_base_sold` out of current pool curve:
    x_tot = vault.virtual_base
    y_tot = vault.virtual_quote
    if borrowed_base_sold >= vault.reserve_base:
        raise InvariantViolationError("pool cannot cover flash-loan buyback")
    net_quote_buyback = frac_ceil(
        frac_div(y_tot * Fraction(borrowed_base_sold, 1), x_tot - Fraction(borrowed_base_sold, 1))
    )
    gross_quote_buyback = ceil_div(net_quote_buyback * BPS_DENOM, BPS_DENOM - vault.fee_bps)
    # Adjust upward by small steps if integer floor leaves 1-2 units short of exact repayment
    while True:
        f_try = ceil_div(gross_quote_buyback * vault.fee_bps, BPS_DENOM) if vault.fee_bps > 0 else 0
        net_try = gross_quote_buyback - f_try
        out_try = frac_floor(frac_div(Fraction(net_try, 1) * x_tot, y_tot + Fraction(net_try, 1)))
        if out_try >= borrowed_base_sold:
            break
        gross_quote_buyback += 1

    buyback_receipt = vault.swap(
        "quote_to_base",
        gross_quote_buyback,
        allow_partial=False,
        trader="flash_attacker",
    )

    # Attacker repays `borrowed_base_sold` base; any tiny rounding surplus base is valued at p0
    surplus_base = buyback_receipt.amount_out - borrowed_base_sold
    attacker_net_quote = quote_received - buyback_receipt.consumed_in
    attacker_net_value_quote = Fraction(attacker_net_quote, 1) + Fraction(surplus_base, 1) * p0

    # Mark PDA vault at fair pre-attack price p0
    pda_val = vault.valuation_vs_hodl(p0)

    return {
        "enforce_twap_guard": vault.enforce_twap_guard,
        "wait_one_slot": wait_one_slot,
        "recenter_blocked": recenter_receipt.blocked,
        "recenter_executed": recenter_receipt.executed,
        "guard_reason": recenter_receipt.guard_decision.reason,
        "spot_twap_divergence_bps": recenter_receipt.guard_decision.spot_twap_divergence_bps,
        "intra_slot_jump_bps": recenter_receipt.guard_decision.intra_slot_jump_bps,
        "borrowed_base_sold": borrowed_base_sold,
        "quote_extracted_on_dump": quote_received,
        "quote_paid_on_buyback": buyback_receipt.consumed_in,
        "attacker_net_quote_profit": attacker_net_quote,
        "attacker_net_value_quote": frac_to_dict(attacker_net_value_quote, places=2),
        "attacker_profitable": attacker_net_value_quote > 0,
        "pda_pnl_vs_initial_bps": pda_val["pda_nav_pnl_vs_hodl_bps"],
        "pda_protected": (recenter_receipt.blocked and attacker_net_value_quote < 0),
        "band_after": [frac_to_dict(vault.lower_price), frac_to_dict(vault.upper_price)],
        "conservation": vault.verify_conservation(),
    }


def run_flash_loan_attack_stress(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
    band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
    twap_window_slots: int = TWAP_WINDOW_SLOTS,
    max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
) -> dict[str, Any]:
    """Stress test Regime 3: Side-by-side Flash-Loan Recenter Attack (Guarded vs Unguarded).

    Tests:
      1. Atomic same-slot flash-loan dump -> recenter -> buyback on Guarded 16-slot TWAP PDA.
      2. Single-slot closing manipulation (1 slot later) on Guarded 16-slot TWAP PDA.
      3. Identical atomic flash-loan on an Unguarded Spot-Recenter Baseline (proving exploit drain).
    """
    guarded_same_slot = ZeroCustodyPolVault(
        pool_id="flash_guarded_same_slot",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
        enforce_twap_guard=True,
    )
    guarded_one_slot = ZeroCustodyPolVault(
        pool_id="flash_guarded_one_slot",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
        enforce_twap_guard=True,
    )
    unguarded_baseline = ZeroCustodyPolVault(
        pool_id="flash_unguarded_baseline",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
        enforce_twap_guard=False,
    )

    res_same = _execute_flash_loan_sequence(guarded_same_slot, wait_one_slot=False)
    res_one = _execute_flash_loan_sequence(guarded_one_slot, wait_one_slot=True)
    res_unguarded = _execute_flash_loan_sequence(unguarded_baseline, wait_one_slot=False)

    guard_effective = (
        res_same["pda_protected"]
        and res_one["pda_protected"]
        and res_unguarded["attacker_profitable"]
    )
    exploit_prevented_quote = (
        res_unguarded["attacker_net_quote_profit"] - res_same["attacker_net_quote_profit"]
    )

    return {
        "scenario": "flash_loan_recenter_attack",
        "regime_verdict": "FLASH_LOAN_ATTACK_BLOCKED" if guard_effective else "GUARD_CHECK_FAILED",
        "guard_effective": guard_effective,
        "exploit_prevented_quote": exploit_prevented_quote,
        "guarded_same_slot": res_same,
        "guarded_single_slot_spike": res_one,
        "unguarded_spot_baseline": res_unguarded,
    }


def run_sustained_recenter_stress(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
    band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
    shift_bps: int = 2_000,
    twap_window_slots: int = TWAP_WINDOW_SLOTS,
    max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
) -> dict[str, Any]:
    """Verify a legitimate sustained price shift converges TWAP16 and allows clean recentering."""
    shift = require_int(shift_bps, "shift_bps", min_value=600, max_value=5_000)
    vault = ZeroCustodyPolVault(
        pool_id="sustained_recenter",
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
        enforce_twap_guard=True,
    )
    p_new = vault.initial_price * Fraction(BPS_DENOM + shift, BPS_DENOM)

    # First slot: arb moves pool spot to p_new -> immediate recenter MUST be blocked!
    vault.arbitrage_to_external_price(p_new, trader="repricing_arb_0")
    early_attempt = vault.recenter_position(caller="impatient_keeper", raise_on_block=False)
    vault.advance_slot()

    # Hold persistently for `twap_window_slots` more slots so TWAP16 converges cleanly
    for idx in range(1, twap_window_slots + 1):
        vault.arbitrage_to_external_price(p_new, trader=f"repricing_arb_{idx}")
        vault.advance_slot()

    sustained_attempt = vault.recenter_position(caller="patient_keeper", raise_on_block=False)
    spot_continuity_bps = frac_to_bps_int(
        frac_div(
            frac_abs(sustained_attempt.spot_after - sustained_attempt.spot_before),
            sustained_attempt.spot_before,
        )
    )

    return {
        "scenario": "sustained_16_slot_recenter",
        "early_attempt_blocked": early_attempt.blocked,
        "early_block_reason": early_attempt.guard_decision.reason,
        "sustained_attempt_executed": sustained_attempt.executed,
        "sustained_reason": sustained_attempt.guard_decision.reason,
        "spot_continuity_diff_bps": spot_continuity_bps,
        "recenter_receipt": sustained_attempt.to_dict(),
        "conservation": vault.verify_conservation(),
    }


def run_full_stress_suite(
    *,
    initial_base: int = 10 * COIN,
    initial_quote: int = 1_000 * COIN,
    fee_bps: int = DEFAULT_FEE_BPS,
    band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
    shock_u_a_bps: int = 5_000,
    shock_u_b_bps: int = 0,
    chop_amplitude_bps: int = 500,
    chop_cycles: int = 6,
    twap_window_slots: int = TWAP_WINDOW_SLOTS,
    max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
    crank_interval_slots: int = 4,
) -> dict[str, Any]:
    """Run all side-by-side regimes (0-custody, chop, trending shock, flash-loan, sustained recenter)."""
    custody = run_zero_custody_audit(
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
    )
    chop = run_mean_reverting_chop_stress(
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        chop_amplitude_bps=chop_amplitude_bps,
        chop_cycles=chop_cycles,
        crank_interval_slots=crank_interval_slots,
    )
    trending = run_permanent_trending_shock_stress(
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        shock_u_a_bps=shock_u_a_bps,
        shock_u_b_bps=shock_u_b_bps,
        crank_interval_slots=crank_interval_slots,
    )
    flash = run_flash_loan_attack_stress(
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
    )
    sustained = run_sustained_recenter_stress(
        initial_base=initial_base,
        initial_quote=initial_quote,
        fee_bps=fee_bps,
        band_ratio_bps=band_ratio_bps,
        twap_window_slots=twap_window_slots,
        max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
    )

    all_conserved = (
        custody["conservation"]["all_ok"]
        and chop["conservation"]["all_ok"]
        and trending["conservation"]["all_ok"]
        and flash["guarded_same_slot"]["conservation"]["all_ok"]
        and flash["guarded_single_slot_spike"]["conservation"]["all_ok"]
        and flash["unguarded_spot_baseline"]["conservation"]["all_ok"]
        and sustained["conservation"]["all_ok"]
    )

    return {
        "suite": "pol_60_40_regime_stress_suite",
        "all_conserved": all_conserved,
        "summary": {
            "zero_custody_all_refused": custody["all_custody_attempts_refused"],
            "chop_pnl_vs_hodl_bps": chop["valuation"]["gross_pol_pnl_vs_hodl_bps"],
            "chop_pda_nav_vs_hodl_bps": chop["valuation"]["pda_nav_pnl_vs_hodl_bps"],
            "chop_burned_base_total": chop["burned_base_total"],
            "trending_shock_pnl_vs_hodl_bps": trending["valuation"]["gross_pol_pnl_vs_hodl_bps"],
            "trending_shock_pda_nav_vs_hodl_bps": trending["valuation"]["pda_nav_pnl_vs_hodl_bps"],
            "trending_shock_verdict": trending["regime_verdict"],
            "trending_lvr_exceeds_burn_8f": trending["cascades_lean_bound"]["lvr_exceeds_burn_8f"],
            "flash_loan_same_slot_blocked": flash["guarded_same_slot"]["recenter_blocked"],
            "flash_loan_1slot_blocked": flash["guarded_single_slot_spike"]["recenter_blocked"],
            "flash_loan_unguarded_drained": flash["unguarded_spot_baseline"]["attacker_profitable"],
            "sustained_16slot_recenter_executed": sustained["sustained_attempt_executed"],
        },
        "regimes": {
            "zero_custody_audit": custody,
            "mean_reverting_chop": chop,
            "permanent_trending_shock": trending,
            "flash_loan_attack": flash,
            "sustained_recenter": sustained,
        },
        "honest_disclosure": HONEST_DISCLOSURE,
    }


# ---------------------------------------------------------------------------
# Native Ergo (`<ctrl3>..<ctrl4>`) & Qwen (`<tool_call>`) Mid-Thought Adapter
# ---------------------------------------------------------------------------

POL_TOOL_SPEC: dict[str, dict[str, Any]] = {
    "simulate_pol_60_40": {
        "description": (
            "Run exact-integer/rational 0-custody 60/40 Program-Owned Liquidity (POL) "
            "CLMM & 16-slot TWAP flash-loan guard stress simulations (mean-reverting chop, "
            "permanent trending shock |u_a - u_b| > 8f loss regime, flash-loan attack, "
            "sustained recenter, or LVR bound)."
        ),
        "properties": {
            "scenario": {
                "type": "string",
                "enum": [
                    "all",
                    "zero_custody_audit",
                    "mean_reverting_chop",
                    "permanent_trending_shock",
                    "flash_loan_attack",
                    "sustained_recenter",
                    "lvr_bound",
                ],
                "description": "Simulation regime to execute (default: all).",
            },
            "fee_bps": {"type": "integer", "description": "CLMM swap fee in bps (default: 30)."},
            "band_ratio_bps": {
                "type": "integer",
                "description": "CLMM sqrt-price band factor in bps (>10000, default: 12500).",
            },
            "shock_u_a_bps": {
                "type": "integer",
                "description": "Asset A permanent shock in bps (default: 5000).",
            },
            "shock_u_b_bps": {
                "type": "integer",
                "description": "Asset B permanent shock in bps (default: 0).",
            },
            "chop_amplitude_bps": {
                "type": "integer",
                "description": "Mean-reverting chop oscillation amplitude in bps (default: 500).",
            },
            "chop_cycles": {
                "type": "integer",
                "description": "Number of full up/down mean-reverting chop cycles (default: 6).",
            },
            "initial_base": {
                "type": "integer",
                "description": "Initial PDA base token reserve in atomic units.",
            },
            "initial_quote": {
                "type": "integer",
                "description": "Initial PDA quote token reserve in atomic units.",
            },
            "twap_window_slots": {
                "type": "integer",
                "description": "TWAP flash-loan guard window length in slots (default: 16).",
            },
            "max_spot_twap_divergence_bps": {
                "type": "integer",
                "description": "Max |spot - TWAP| / TWAP divergence in bps (default: 200).",
            },
            "crank_interval_slots": {
                "type": "integer",
                "description": "Slots between permissionless crank_60_40 calls (default: 4).",
            },
        },
        "required": [],
    }
}

POL_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": tool_name,
            "description": spec["description"],
            "parameters": {
                "type": "object",
                "properties": spec["properties"],
                "required": spec["required"],
            },
        },
    }
    for tool_name, spec in POL_TOOL_SPEC.items()
]

_QWEN_TOOL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>\s*(.*?)\s*</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>(.*?)</parameter>", re.DOTALL)


@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    raw_span: tuple[int, int]
    dialect: str


def _extract_balanced_json(text: str, start: int = 0) -> tuple[dict[str, Any] | None, int]:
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
    """Parse Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` mid-thought tool calls."""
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
                raise ToolRefusalError(f"malformed Ergo tool arguments JSON: {exc}") from exc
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
    """Parse Qwen `<tool_call>` blocks (both XML `<function=...>` and JSON forms)."""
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
    """Compact one-line JSON bounded to `max_out` characters while remaining valid JSON."""
    s = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    if len(s) <= max_out:
        return s
    if isinstance(result, dict) and "summary" in result:
        compact = {
            k: v
            for k, v in result.items()
            if k in ("suite", "scenario", "all_conserved", "summary", "honest_disclosure")
        }
        compact["details_omitted_for_length"] = True
        cs = json.dumps(compact, separators=(",", ":"), ensure_ascii=False)
        if len(cs) <= max_out:
            return cs
    return json.dumps(
        {"cut": s[: max(0, max_out - 80)], "characters_in_all": len(s)},
        separators=(",", ":"),
        ensure_ascii=False,
    )


def format_ergo_tool_response(result: Any, *, inline_mid_thought: bool = False) -> str:
    """Format a tool result into Ergo's native response token wrapper."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    if inline_mid_thought:
        return f"<ctrl5>{payload}<ctrl6>"
    return f"CodeExecutor<ctrl0>{payload}<ctrl100>"


def format_qwen_tool_response(result: Any) -> str:
    """Format a tool result into Qwen's `<tool_response>` block."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    return f"<tool_response>\n{payload}\n</tool_response>"


def coerce_pol_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Strictly validate and coerce exact-integer/string tool arguments (zero float tolerance)."""
    if name not in POL_TOOL_SPEC:
        raise ToolRefusalError(f"unknown tool {name!r}; available: {', '.join(POL_TOOL_SPEC)}")
    spec = POL_TOOL_SPEC[name]
    out: dict[str, Any] = {}
    for k, v in (args or {}).items():
        if k not in spec["properties"]:
            allowed = ", ".join(spec["properties"])
            raise ToolRefusalError(f"{name} has no parameter {k!r} (allowed: {allowed})")
        if v is None:
            continue
        pdef = spec["properties"][k]
        ptype = pdef["type"]
        if ptype == "integer":
            if isinstance(v, bool) or isinstance(v, float):
                raise ToolRefusalError(f"{k} must be an exact integer, got {type(v).__name__}")
            s = str(v).strip().replace(",", "").replace("_", "")
            if not re.fullmatch(r"-?\d+", s):
                raise ToolRefusalError(f"{k} must be an exact integer, got {v!r}")
            out[k] = int(s)
        else:
            sval = str(v).strip()
            if "enum" in pdef and sval not in pdef["enum"]:
                raise ToolRefusalError(f"{k} must be one of {pdef['enum']}, got {sval!r}")
            out[k] = sval
    return out


class Pol6040ToolAdapter:
    """Native Ergo (`<ctrl3>..<ctrl4>`) & Qwen (`<tool_call>`) mid-thought adapter for `simulate_pol_60_40`."""

    def __init__(self) -> None:
        self.call_history: list[dict[str, Any]] = []

    def execute(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute `simulate_pol_60_40` and return exact float-free JSON dict."""
        try:
            coerced = coerce_pol_tool_args(name, args or {})
            result = self._t_simulate_pol_60_40(**coerced)
            self.call_history.append({"name": name, "arguments": coerced, "ok": True})
            return result
        except (PolSimError, ToolRefusalError) as exc:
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
        """Inject deterministic `simulate_pol_60_40` outputs into an Ergo or Qwen transcript."""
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
            _, end = pc.raw_span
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

    def _t_simulate_pol_60_40(
        self,
        scenario: str = "all",
        fee_bps: int = DEFAULT_FEE_BPS,
        band_ratio_bps: int = DEFAULT_BAND_RATIO_BPS,
        shock_u_a_bps: int = 5_000,
        shock_u_b_bps: int = 0,
        chop_amplitude_bps: int = 500,
        chop_cycles: int = 6,
        initial_base: int = 10 * COIN,
        initial_quote: int = 1_000 * COIN,
        twap_window_slots: int = TWAP_WINDOW_SLOTS,
        max_spot_twap_divergence_bps: int = DEFAULT_MAX_SPOT_TWAP_DIVERGENCE_BPS,
        crank_interval_slots: int = 4,
    ) -> dict[str, Any]:
        if scenario == "all":
            return run_full_stress_suite(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
                band_ratio_bps=band_ratio_bps,
                shock_u_a_bps=shock_u_a_bps,
                shock_u_b_bps=shock_u_b_bps,
                chop_amplitude_bps=chop_amplitude_bps,
                chop_cycles=chop_cycles,
                twap_window_slots=twap_window_slots,
                max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
                crank_interval_slots=crank_interval_slots,
            )
        if scenario == "zero_custody_audit":
            res = run_zero_custody_audit(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
            )
        elif scenario == "mean_reverting_chop":
            res = run_mean_reverting_chop_stress(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
                band_ratio_bps=band_ratio_bps,
                chop_amplitude_bps=chop_amplitude_bps,
                chop_cycles=chop_cycles,
                crank_interval_slots=crank_interval_slots,
            )
        elif scenario == "permanent_trending_shock":
            res = run_permanent_trending_shock_stress(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
                band_ratio_bps=band_ratio_bps,
                shock_u_a_bps=shock_u_a_bps,
                shock_u_b_bps=shock_u_b_bps,
                crank_interval_slots=crank_interval_slots,
            )
        elif scenario == "flash_loan_attack":
            res = run_flash_loan_attack_stress(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
                band_ratio_bps=band_ratio_bps,
                twap_window_slots=twap_window_slots,
                max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
            )
        elif scenario == "sustained_recenter":
            res = run_sustained_recenter_stress(
                initial_base=initial_base,
                initial_quote=initial_quote,
                fee_bps=fee_bps,
                band_ratio_bps=band_ratio_bps,
                twap_window_slots=twap_window_slots,
                max_spot_twap_divergence_bps=max_spot_twap_divergence_bps,
            )
        elif scenario == "lvr_bound":
            res = {
                "scenario": "lvr_bound",
                "cascades_lean_bound": evaluate_cascades_lvr_bound(
                    shock_u_a_bps, shock_u_b_bps, fee_bps
                ),
            }
        else:
            raise ToolRefusalError(f"unsupported scenario: {scenario!r}")

        res["honest_disclosure"] = HONEST_DISCLOSURE
        return res


# ---------------------------------------------------------------------------
# Deterministic CLI Entry Point
# ---------------------------------------------------------------------------

def _dump_json(obj: Any, *, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(obj, indent=2, ensure_ascii=False)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="pol_60_40_sim.py",
        description="Exact-integer/rational 0-Custody 60/40 POL CLMM & 16-Slot TWAP Guard Simulator.",
    )
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)

    s_p = sub.add_parser("stress-suite", help="Run full side-by-side regime stress suite")
    s_p.add_argument("--fee-bps", type=int, default=DEFAULT_FEE_BPS)
    s_p.add_argument("--band-ratio-bps", type=int, default=DEFAULT_BAND_RATIO_BPS)
    s_p.add_argument("--shock-u-a-bps", type=int, default=5_000)
    s_p.add_argument("--shock-u-b-bps", type=int, default=0)
    s_p.add_argument("--chop-amp-bps", type=int, default=500)
    s_p.add_argument("--chop-cycles", type=int, default=6)

    c_p = sub.add_parser("chop", help="Run mean-reverting chop regime")
    c_p.add_argument("--fee-bps", type=int, default=DEFAULT_FEE_BPS)
    c_p.add_argument("--chop-amp-bps", type=int, default=500)
    c_p.add_argument("--chop-cycles", type=int, default=6)

    t_p = sub.add_parser("trending-shock", help="Run permanent trending shock (|u_a - u_b| > 8f)")
    t_p.add_argument("--fee-bps", type=int, default=DEFAULT_FEE_BPS)
    t_p.add_argument("--shock-u-a-bps", type=int, default=5_000)
    t_p.add_argument("--shock-u-b-bps", type=int, default=0)

    f_p = sub.add_parser("flash-loan", help="Run guarded vs unguarded flash-loan recenter attack")
    f_p.add_argument("--fee-bps", type=int, default=DEFAULT_FEE_BPS)
    f_p.add_argument("--band-ratio-bps", type=int, default=DEFAULT_BAND_RATIO_BPS)

    l_p = sub.add_parser("lvr-bound", help="Evaluate exact cascades-lean |u_a - u_b| > 8f bound")
    l_p.add_argument("--u-a-bps", type=int, required=True)
    l_p.add_argument("--u-b-bps", type=int, default=0)
    l_p.add_argument("--fee-bps", type=int, default=DEFAULT_FEE_BPS)

    m_p = sub.add_parser("mid-thought", help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> transcript")
    m_p.add_argument("--text", required=True)
    m_p.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    adapter = Pol6040ToolAdapter()

    if args.cmd == "stress-suite":
        res = run_full_stress_suite(
            fee_bps=args.fee_bps,
            band_ratio_bps=args.band_ratio_bps,
            shock_u_a_bps=args.shock_u_a_bps,
            shock_u_b_bps=args.shock_u_b_bps,
            chop_amplitude_bps=args.chop_amp_bps,
            chop_cycles=args.chop_cycles,
        )
    elif args.cmd == "chop":
        res = run_mean_reverting_chop_stress(
            fee_bps=args.fee_bps,
            chop_amplitude_bps=args.chop_amp_bps,
            chop_cycles=args.chop_cycles,
        )
    elif args.cmd == "trending-shock":
        res = run_permanent_trending_shock_stress(
            fee_bps=args.fee_bps,
            shock_u_a_bps=args.shock_u_a_bps,
            shock_u_b_bps=args.shock_u_b_bps,
        )
    elif args.cmd == "flash-loan":
        res = run_flash_loan_attack_stress(
            fee_bps=args.fee_bps,
            band_ratio_bps=args.band_ratio_bps,
        )
    elif args.cmd == "lvr-bound":
        res = evaluate_cascades_lvr_bound(args.u_a_bps, args.u_b_bps, args.fee_bps)
    elif args.cmd == "mid-thought":
        res = adapter.execute_mid_thought_trace(args.text, dialect=args.dialect)
    else:
        parser.error(f"unknown command: {args.cmd}")
        return 2

    print(_dump_json(res, pretty=args.pretty))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
