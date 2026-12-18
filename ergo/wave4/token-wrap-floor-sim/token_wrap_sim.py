#!/usr/bin/env python3
"""Exact-Integer PR #694 Monotonic Share-Wrapper & Anti-ERC4626-Drain Simulator.

Pure Python standard library implementation using 100% exact arbitrary-precision
integers and `fractions.Fraction` rational math (ZERO floating-point operations,
ZERO `/` true-division operators).

Core components:
  1. Exact Integer & Rational Accounting Primitives:
     - Strict `int` validation (rejects `bool` and `float`)
     - Exact floor (`div_floor`) and ceiling (`div_ceil`) integer division
     - Exact rational formatting (`format_fraction_decimal`) with zero float use
  2. PR #694 Monotonic Share-Wrapper (`MonotonicShareWrapper`):
     - Exact `escrow / wrapped_supply` NAV accounting (`fractions.Fraction`)
     - Floor-only rounding on BOTH `wrap` (mint) and `redeem`, proving NAV is
       monotonically non-decreasing on every mint, redeem, harvest, and burn
     - `min_initial_wrap` anti-inflation-attack bootstrap guard + minimum active
       supply guard + optional permanent dead-share lock (`dead_shares`)
     - Permissionless harvest-and-burn cranks (`harvest_fees_to_escrow`,
       `crank_burn_fee_shares`, `crank_dutch_auction_burn`)
     - Self-calibrating Dutch fee auction (`DutchFeeAuction`) with exact linear
       per-slot ask decay and automatic fast-fill upward / slow-fill downward
       start-price self-calibration
     - Exact reserve conservation verified after every state transition:
       `(S_0 - B_burned) * NAV == R_0` plus closed-system underlying conservation
  3. Contrasting Anti-ERC4626-Drain Experiments (`NaiveERC4626Vault` vs
     `MonotonicShareWrapper`):
     - Experiment A: Demonstrates classic unprotected ERC-4626 first-depositor
       donation attack draining a naive vault (100% full drain when 0-share
       mints are allowed, and ~25% partial drain even when 0-share mints revert)
     - Experiment B: Proves `min_initial_wrap` + floor-only rounding + minimum
       active supply / dead-share lock blocks classic and funded attacks with
       `0` victim loss and strictly non-positive attacker profit
  4. Recursive Multi-Layer Wrapping (`RecursiveWrapStack`: `base -> wrap1 -> wrap2`):
     - Independent share wrappers stacked cleanly (`BASE -> w1BASE -> w2BASE`)
     - Verifies exact composite NAV (`NAV_2 * NAV_1`), monotonic non-dilution
       across 2-layer wrap/unwind round-trips, backing solvency
       (`wrap2.escrow <= wrap1.wrapped_supply`), and multi-layer conservation
  5. Mid-Thought Tool Adapter (`TokenWrapMidThoughtAdapter`, `simulate_token_wrap`):
     - Native Ergo `<ctrl3>{...}<ctrl4>` (`CodeExecutor<ctrl0>...<ctrl100>` and
       inline `<ctrl5>...<ctrl6>`) and Qwen `<tool_call>` (JSON & XML ->
       `<tool_response>`) mid-thought execution

Accounting scope disclosure:
  Experimental research simulator modeling pure unit-accounting of escrow
  reserves per wrapped share. Provides no USD market price, liquidity, yield,
  or investment return guarantee.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Any

# ---------------------------------------------------------------------------
# Constants & Mandatory Plain-English Accounting Disclosure
# ---------------------------------------------------------------------------

BPS_SCALE: int = 10_000
DEFAULT_BASE_UNITS: int = 100_000_000  # 10^8 atomic units per token
DEFAULT_MIN_INITIAL_WRAP: int = 1_000_000
DEFAULT_DEAD_SHARES: int = 1_000
DEAD_LOCK_ACCOUNT: str = "DEAD_LOCK"
MAX_TOOL_OUTPUT_CHARS: int = 32_768

ACCOUNTING_DISCLOSURE: dict[str, Any] = {
    "scope": "experimental_accounting_simulator",
    "unit_basis": "underlying_reserve_per_wrapped_share_only",
    "usd_price_guarantee": False,
    "return_or_yield_guarantee": False,
    "liquidity_guarantee": False,
    "closed_system_conservation": (
        "Reserve conservation (S_0 - B_burned) * NAV == R_0 holds identically; "
        "burning shares concentrates existing escrow units across fewer shares "
        "without creating external value, USD market price, or liquidity."
    ),
}


# ---------------------------------------------------------------------------
# Custom Exceptions
# ---------------------------------------------------------------------------

class WrapperError(Exception):
    """Base error for exact-integer share-wrapper operations."""


class ValidationError(WrapperError):
    """Raised on invalid input types, non-integers, or out-of-range parameters."""


class MinInitialWrapError(WrapperError):
    """Raised when bootstrap wrap is strictly below `min_initial_wrap`."""


class MinActiveSupplyError(WrapperError):
    """Raised when a redeem or burn would drop active supply below minimum floor."""


class ZeroSharesError(WrapperError):
    """Raised when floor-only rounding mints 0 shares for a non-zero deposit."""


class ZeroOutputError(WrapperError):
    """Raised when floor-only rounding redeems 0 underlying units."""


class EmptyWrapperError(WrapperError):
    """Raised on operations requiring an already-initialized non-empty wrapper."""


class InsufficientBalanceError(WrapperError):
    """Raised when an account lacks underlying or wrapped share balance."""


class InvariantViolationError(WrapperError):
    """Raised if any conservation or monotonicity invariant ever fails."""


class ToolRefusalError(WrapperError):
    """Raised by the mid-thought tool adapter on invalid or disallowed requests."""


# ---------------------------------------------------------------------------
# Exact Integer & Rational Math Helpers (ZERO floats, ZERO `/` true-div)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(f"{name} must be an exact int, got {type(value).__name__}: {value!r}")
    return value


def require_positive_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v <= 0:
        raise ValidationError(f"{name} must be > 0, got {v}")
    return v


def require_non_negative_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v < 0:
        raise ValidationError(f"{name} must be >= 0, got {v}")
    return v


def div_floor(num: int, den: int) -> int:
    """Exact floor division toward -infinity."""
    require_int(num, "num")
    require_positive_int(den, "den")
    return num // den


def div_ceil(num: int, den: int) -> int:
    """Exact ceiling division toward +infinity."""
    require_int(num, "num")
    require_positive_int(den, "den")
    return -((-num) // den)


def frac_div(a: Fraction, b: Fraction) -> Fraction:
    """Exact rational division `a / b` without using the `/` AST operator."""
    if not isinstance(a, Fraction) or not isinstance(b, Fraction):
        raise ValidationError("frac_div requires Fraction arguments")
    if b.numerator == 0:
        raise ValidationError("division by zero Fraction")
    return a * Fraction(b.denominator, b.numerator)


def format_fraction_decimal(value: Fraction, decimals: int = 8) -> str:
    """Format an exact `Fraction` as a truncated fixed-point decimal string (zero float)."""
    require_non_negative_int(decimals, "decimals")
    sign = "-" if value.numerator < 0 else ""
    num = -value.numerator if value.numerator < 0 else value.numerator
    den = value.denominator
    scale = 10 ** decimals
    scaled = (num * scale) // den
    whole = scaled // scale
    if decimals == 0:
        return f"{sign}{whole}"
    frac_part = scaled % scale
    return f"{sign}{whole}.{frac_part:0{decimals}d}"


def fraction_to_dict(value: Fraction, decimals: int = 8) -> dict[str, Any]:
    """Serialize an exact `Fraction` into lossless JSON-safe integer fields."""
    return {
        "num": value.numerator,
        "den": value.denominator,
        "ratio": f"{value.numerator}:{value.denominator}",
        "decimal_8dp": format_fraction_decimal(value, decimals),
    }


def assert_no_floats_in_payload(obj: Any, path: str = "root") -> None:
    """Recursively verify a parsed JSON payload contains zero `float` values."""
    if isinstance(obj, float):
        raise ValidationError(f"float value prohibited at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats_in_payload(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            assert_no_floats_in_payload(item, f"{path}[{idx}]")


# ---------------------------------------------------------------------------
# Self-Calibrating Dutch Fee Auction (Exact Integer / Slot Decay)
# ---------------------------------------------------------------------------

@dataclass
class DutchFeeAuction:
    """Self-calibrating linear-decay Dutch fee auction for permissionless burn cranks.

    Each epoch begins at `start_price_bps` (relative to par NAV = 10_000 bps) and
    decays linearly over `duration_slots` down to `floor_price_bps`:
      `ask_bps(elapsed) = start_price_bps - ((start_price_bps - floor_price_bps) * min(elapsed, duration_slots)) // duration_slots`

    Self-calibration rule upon fill at `elapsed = now_slot - epoch_start_slot`:
      - Fast fill (`elapsed < target_fill_slots`): next epoch's `start_price_bps`
        ratchets UP by `ratchet_up_bps / 10_000` (capped at `max_start_price_bps`).
      - Slow fill (`elapsed > target_fill_slots`): next epoch's `start_price_bps`
        ratchets DOWN by `ratchet_down_bps / 10_000` (floored at `floor_price_bps + min_spread_bps`).
      - Exact target fill (`elapsed == target_fill_slots`): `start_price_bps` holds steady.
    """

    start_price_bps: int = 15_000
    floor_price_bps: int = 5_000
    max_start_price_bps: int = 40_000
    min_spread_bps: int = 500
    duration_slots: int = 100
    target_fill_slots: int = 50
    ratchet_up_bps: int = 12_000    # +20% on fast fills
    ratchet_down_bps: int = 8_500   # -15% on slow fills
    epoch_start_slot: int = 0
    epoch: int = 1
    history: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        require_positive_int(self.start_price_bps, "start_price_bps")
        require_positive_int(self.floor_price_bps, "floor_price_bps")
        require_positive_int(self.max_start_price_bps, "max_start_price_bps")
        require_positive_int(self.min_spread_bps, "min_spread_bps")
        require_positive_int(self.duration_slots, "duration_slots")
        require_non_negative_int(self.target_fill_slots, "target_fill_slots")
        require_positive_int(self.ratchet_up_bps, "ratchet_up_bps")
        require_positive_int(self.ratchet_down_bps, "ratchet_down_bps")
        require_non_negative_int(self.epoch_start_slot, "epoch_start_slot")
        require_positive_int(self.epoch, "epoch")
        if self.floor_price_bps + self.min_spread_bps > self.max_start_price_bps:
            raise ValidationError("floor_price_bps + min_spread_bps must be <= max_start_price_bps")
        if self.start_price_bps < self.floor_price_bps + self.min_spread_bps:
            raise ValidationError("start_price_bps must be >= floor_price_bps + min_spread_bps")
        if self.start_price_bps > self.max_start_price_bps:
            raise ValidationError("start_price_bps must be <= max_start_price_bps")
        if self.target_fill_slots > self.duration_slots:
            raise ValidationError("target_fill_slots must be <= duration_slots")
        if self.ratchet_up_bps <= BPS_SCALE:
            raise ValidationError("ratchet_up_bps must be > BPS_SCALE")
        if self.ratchet_down_bps >= BPS_SCALE:
            raise ValidationError("ratchet_down_bps must be < BPS_SCALE")

    def current_ask_bps(self, now_slot: int) -> int:
        """Return exact integer ask price in bps of par NAV at `now_slot`."""
        require_non_negative_int(now_slot, "now_slot")
        if now_slot < self.epoch_start_slot:
            raise ValidationError(f"now_slot ({now_slot}) precedes epoch_start_slot ({self.epoch_start_slot})")
        elapsed = now_slot - self.epoch_start_slot
        clamped = elapsed if elapsed <= self.duration_slots else self.duration_slots
        span = self.start_price_bps - self.floor_price_bps
        decay = div_floor(span * clamped, self.duration_slots)
        return self.start_price_bps - decay

    def current_ask_fraction(self, now_slot: int) -> Fraction:
        """Return exact rational ask multiplier (`ask_bps / BPS_SCALE`) at `now_slot`."""
        return Fraction(self.current_ask_bps(now_slot), BPS_SCALE)

    def quote_burn_shares_required(
        self,
        now_slot: int,
        fee_pot_underlying: int,
        escrow: int,
        wrapped_supply: int,
    ) -> tuple[int, int]:
        """Quote `(shares_to_burn, ask_bps)` required to claim `fee_pot_underlying`.

        At `NAV = escrow / wrapped_supply`, par shares for `fee_pot_underlying` is
        `(fee_pot_underlying * wrapped_supply) / escrow`. Multiplied by `ask_bps / BPS_SCALE`
        and rounded UP (`div_ceil`) so rounding always protects the wrapper.
        """
        require_positive_int(fee_pot_underlying, "fee_pot_underlying")
        require_positive_int(escrow, "escrow")
        require_positive_int(wrapped_supply, "wrapped_supply")
        ask_bps = self.current_ask_bps(now_slot)
        num = fee_pot_underlying * wrapped_supply * ask_bps
        den = escrow * BPS_SCALE
        shares_req = div_ceil(num, den)
        return shares_req, ask_bps

    def record_fill_and_recalibrate(
        self,
        now_slot: int,
        cleared_bps: int,
        fee_claimed: int,
        shares_burned: int,
    ) -> dict[str, Any]:
        """Advance epoch and self-calibrate next `start_price_bps` from fill latency."""
        require_non_negative_int(now_slot, "now_slot")
        elapsed = now_slot - self.epoch_start_slot
        prev_start = self.start_price_bps
        min_start = self.floor_price_bps + self.min_spread_bps

        if elapsed < self.target_fill_slots:
            scaled_up = div_floor(prev_start * self.ratchet_up_bps, BPS_SCALE)
            candidate = max(scaled_up, cleared_bps + self.min_spread_bps)
            next_start = min(self.max_start_price_bps, candidate)
            direction = "ratchet_up"
        elif elapsed > self.target_fill_slots:
            scaled_down = div_floor(prev_start * self.ratchet_down_bps, BPS_SCALE)
            next_start = max(min_start, scaled_down)
            direction = "ratchet_down"
        else:
            next_start = prev_start
            direction = "hold_target"

        rec = {
            "epoch": self.epoch,
            "epoch_start_slot": self.epoch_start_slot,
            "fill_slot": now_slot,
            "elapsed_slots": elapsed,
            "target_fill_slots": self.target_fill_slots,
            "prev_start_price_bps": prev_start,
            "cleared_ask_bps": cleared_bps,
            "next_start_price_bps": next_start,
            "calibration": direction,
            "fee_claimed_underlying": fee_claimed,
            "shares_burned": shares_burned,
        }
        self.history.append(rec)
        self.epoch += 1
        self.epoch_start_slot = now_slot
        self.start_price_bps = next_start
        return rec


# ---------------------------------------------------------------------------
# Hardened PR #694 Monotonic Share-Wrapper (Exact Integer / Fraction Ledger)
# ---------------------------------------------------------------------------

class MonotonicShareWrapper:
    """PR #694 monotonic `escrow / wrapped_supply` share-wrapper with exact accounting.

    Guarantees enforced after EVERY state transition:
      1. Exact Share Ledger:
         `wrapped_supply == total_minted_shares - total_redeemed_shares - total_burned_shares`
         and `wrapped_supply == sum(share_balances.values()) + pending_burn_shares`.
      2. Exact Reserve Conservation (`(S_0 - B_burned) * NAV == R_0`):
         Let `S_0_net = total_minted_shares - total_redeemed_shares`.
         Then `S_0_net - total_burned_shares == wrapped_supply`, and whenever
         `wrapped_supply > 0`:
         `(S_0_net - total_burned_shares) * NAV == Fraction(escrow, 1)`.
      3. Exact NAV Monotonicity:
         Floor-only rounding on mint (`(amount * S) // R`) and redeem
         (`(shares * R) // S`), combined with fee harvests and burns, ensures
         `NAV_after >= NAV_before` on every operation while initialized.
      4. Closed-System Underlying Conservation:
         `sum(underlying_balances.values()) + escrow + pending_fee_underlying == total_system_underlying`.
      5. Anti-ERC4626 First-Depositor Inflation Defense:
         - Bootstrap requires `amount_in >= min_initial_wrap` (`MinInitialWrapError`).
         - Optional permanent `dead_shares` locked to `DEAD_LOCK` on bootstrap.
         - Partial redeem/burn cannot leave `0 < remaining_supply < min_active_supply`.
         - Zero-share mints and zero-output redeems are strictly rejected.
    """

    def __init__(
        self,
        wrapper_id: str,
        underlying_asset: str,
        wrapped_asset: str,
        *,
        min_initial_wrap: int = DEFAULT_MIN_INITIAL_WRAP,
        dead_shares: int = DEFAULT_DEAD_SHARES,
        wrap_fee_bps: int = 0,
        redeem_fee_bps: int = 0,
        initial_underlying_balances: dict[str, int] | None = None,
        auction: DutchFeeAuction | None = None,
    ) -> None:
        if not isinstance(wrapper_id, str) or not wrapper_id.strip():
            raise ValidationError("wrapper_id must be a non-empty string")
        if not isinstance(underlying_asset, str) or not underlying_asset.strip():
            raise ValidationError("underlying_asset must be a non-empty string")
        if not isinstance(wrapped_asset, str) or not wrapped_asset.strip():
            raise ValidationError("wrapped_asset must be a non-empty string")
        if underlying_asset == wrapped_asset:
            raise ValidationError("underlying_asset and wrapped_asset must differ")

        self.wrapper_id: str = wrapper_id
        self.underlying_asset: str = underlying_asset
        self.wrapped_asset: str = wrapped_asset
        self.min_initial_wrap: int = require_positive_int(min_initial_wrap, "min_initial_wrap")
        self.dead_shares: int = require_non_negative_int(dead_shares, "dead_shares")
        if self.dead_shares >= self.min_initial_wrap:
            raise ValidationError("dead_shares must be strictly less than min_initial_wrap")
        self.wrap_fee_bps: int = require_non_negative_int(wrap_fee_bps, "wrap_fee_bps")
        self.redeem_fee_bps: int = require_non_negative_int(redeem_fee_bps, "redeem_fee_bps")
        if self.wrap_fee_bps >= BPS_SCALE or self.redeem_fee_bps >= BPS_SCALE:
            raise ValidationError("fee bps must be < BPS_SCALE")

        # Minimum supply that must remain live if the wrapper is non-empty.
        self.min_active_supply: int = self.min_initial_wrap if self.dead_shares == 0 else self.dead_shares

        # Core vault accounting state
        self.escrow: int = 0
        self.wrapped_supply: int = 0
        self.pending_fee_underlying: int = 0
        self.pending_burn_shares: int = 0

        # Cumulative accounting counters
        self.total_minted_shares: int = 0
        self.total_redeemed_shares: int = 0
        self.total_burned_shares: int = 0
        self.total_wrapped_in: int = 0
        self.total_harvested_to_escrow: int = 0
        self.total_redeemed_out: int = 0
        self.op_count: int = 0

        # Account balances
        self.underlying_balances: dict[str, int] = {}
        self.share_balances: dict[str, int] = {}
        if initial_underlying_balances:
            for acct, amt in initial_underlying_balances.items():
                self.underlying_balances[acct] = require_non_negative_int(amt, f"balance[{acct}]")
        self.total_system_underlying: int = sum(self.underlying_balances.values())

        self.auction: DutchFeeAuction = auction if auction is not None else DutchFeeAuction()
        self.nav_high_water: Fraction | None = None
        self.audit_log: list[dict[str, Any]] = []

        self.verify_invariants(context="init")

    # --- Balances & Exact Rational Views ---

    def underlying_of(self, account: str) -> int:
        return self.underlying_balances.get(account, 0)

    def shares_of(self, account: str) -> int:
        return self.share_balances.get(account, 0)

    def credit_underlying(self, account: str, amount: int) -> None:
        """Mint external underlying into `account` (explicitly updates closed-system total)."""
        require_positive_int(amount, "amount")
        self.underlying_balances[account] = self.underlying_of(account) + amount
        self.total_system_underlying += amount
        self.verify_invariants(context="credit_underlying")

    def nav(self) -> Fraction:
        """Exact rational underlying per wrapped share (`escrow / wrapped_supply`)."""
        if self.wrapped_supply == 0:
            return Fraction(1, 1)
        return Fraction(self.escrow, self.wrapped_supply)

    def net_unburned_supply_basis(self) -> int:
        """Return `S_0_net = total_minted_shares - total_redeemed_shares`."""
        return self.total_minted_shares - self.total_redeemed_shares

    def quote_wrap(self, amount_in: int) -> tuple[int, int, int]:
        """Quote `(net_to_escrow, fee_to_pot, shares_out)` using floor-only rounding."""
        require_positive_int(amount_in, "amount_in")
        fee = div_floor(amount_in * self.wrap_fee_bps, BPS_SCALE) if self.wrap_fee_bps > 0 else 0
        net = amount_in - fee
        if net <= 0:
            raise ZeroSharesError("net deposit after fee is 0")
        if self.wrapped_supply == 0:
            if net < self.min_initial_wrap:
                raise MinInitialWrapError(
                    f"initial net wrap {net} is below min_initial_wrap {self.min_initial_wrap}"
                )
            return net, fee, net
        shares_out = div_floor(net * self.wrapped_supply, self.escrow)
        if shares_out <= 0:
            raise ZeroSharesError(
                f"deposit {net} mints 0 shares at escrow={self.escrow}, supply={self.wrapped_supply}"
            )
        return net, fee, shares_out

    def quote_redeem(self, shares_in: int) -> tuple[int, int, int]:
        """Quote `(gross_underlying, fee_to_pot, net_underlying)` using floor-only rounding."""
        require_positive_int(shares_in, "shares_in")
        if self.wrapped_supply == 0:
            raise EmptyWrapperError("cannot redeem from empty wrapper")
        if shares_in > self.wrapped_supply:
            raise InsufficientBalanceError("shares_in exceeds total wrapped_supply")
        gross_out = div_floor(shares_in * self.escrow, self.wrapped_supply)
        if gross_out <= 0:
            raise ZeroOutputError(
                f"redeem of {shares_in} shares yields 0 underlying at escrow={self.escrow}, supply={self.wrapped_supply}"
            )
        fee = div_floor(gross_out * self.redeem_fee_bps, BPS_SCALE) if self.redeem_fee_bps > 0 else 0
        net_out = gross_out - fee
        if net_out <= 0:
            raise ZeroOutputError("net underlying output after redeem fee is 0")
        return gross_out, fee, net_out

    # --- Core State Transitions ---

    def wrap(self, account: str, amount_in: int) -> dict[str, Any]:
        """Deposit `amount_in` underlying and mint floor-rounded wrapped shares."""
        require_positive_int(amount_in, "amount_in")
        if account == DEAD_LOCK_ACCOUNT:
            raise ValidationError("DEAD_LOCK_ACCOUNT cannot invoke wrap")
        bal = self.underlying_of(account)
        if bal < amount_in:
            raise InsufficientBalanceError(f"{account} underlying balance {bal} < {amount_in}")

        is_bootstrap = self.wrapped_supply == 0
        nav_before = self.nav() if not is_bootstrap else Fraction(1, 1)
        net_in, fee_in, total_shares_minted = self.quote_wrap(amount_in)

        # Deduct underlying from user; credit escrow and fee pot
        self.underlying_balances[account] = bal - amount_in
        self.escrow += net_in
        self.pending_fee_underlying += fee_in
        self.total_wrapped_in += net_in

        # Mint shares (with optional permanent dead-share lock on bootstrap)
        locked_dead = 0
        if is_bootstrap and self.dead_shares > 0:
            locked_dead = self.dead_shares
            user_shares = total_shares_minted - locked_dead
            self.share_balances[DEAD_LOCK_ACCOUNT] = self.shares_of(DEAD_LOCK_ACCOUNT) + locked_dead
        else:
            user_shares = total_shares_minted

        self.share_balances[account] = self.shares_of(account) + user_shares
        self.wrapped_supply += total_shares_minted
        self.total_minted_shares += total_shares_minted
        self.op_count += 1

        nav_after = self.nav()
        if not is_bootstrap and nav_after < nav_before:
            raise InvariantViolationError(f"NAV decreased on wrap: {nav_before} -> {nav_after}")
        self._update_nav_high_water(nav_after)

        receipt = self._record_op(
            op="wrap",
            actor=account,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "amount_in": amount_in,
                "net_to_escrow": net_in,
                "fee_to_pot": fee_in,
                "total_shares_minted": total_shares_minted,
                "user_shares_minted": user_shares,
                "dead_shares_locked": locked_dead,
                "is_bootstrap": is_bootstrap,
            },
        )
        return receipt

    def redeem(self, account: str, shares_in: int) -> dict[str, Any]:
        """Burn redeemed shares from `account` and return floor-rounded underlying."""
        require_positive_int(shares_in, "shares_in")
        if account == DEAD_LOCK_ACCOUNT:
            raise ValidationError("DEAD_LOCK_ACCOUNT shares are permanently locked")
        s_bal = self.shares_of(account)
        if s_bal < shares_in:
            raise InsufficientBalanceError(f"{account} share balance {s_bal} < {shares_in}")

        remaining_supply = self.wrapped_supply - shares_in
        if 0 < remaining_supply < self.min_active_supply:
            raise MinActiveSupplyError(
                f"redeem would leave active supply {remaining_supply} < min_active_supply {self.min_active_supply}"
            )

        nav_before = self.nav()
        gross_out, fee_out, net_out = self.quote_redeem(shares_in)

        self.share_balances[account] = s_bal - shares_in
        self.wrapped_supply = remaining_supply
        self.total_redeemed_shares += shares_in

        self.escrow -= gross_out
        self.pending_fee_underlying += fee_out
        self.underlying_balances[account] = self.underlying_of(account) + net_out
        self.total_redeemed_out += gross_out
        self.op_count += 1

        nav_after = self.nav() if self.wrapped_supply > 0 else Fraction(1, 1)
        if self.wrapped_supply > 0:
            if nav_after < nav_before:
                raise InvariantViolationError(f"NAV decreased on redeem: {nav_before} -> {nav_after}")
            self._update_nav_high_water(nav_after)
        else:
            # Fully unwound back to zero shares & zero escrow
            self.nav_high_water = None

        return self._record_op(
            op="redeem",
            actor=account,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "shares_in": shares_in,
                "gross_underlying_out": gross_out,
                "fee_to_pot": fee_out,
                "net_underlying_out": net_out,
            },
        )

    def transfer_shares(self, sender: str, recipient: str, shares: int, *, fee_bps: int = 0) -> dict[str, Any]:
        """Transfer wrapped shares between accounts, optionally routing fee shares to burn queue."""
        require_positive_int(shares, "shares")
        require_non_negative_int(fee_bps, "fee_bps")
        if fee_bps >= BPS_SCALE:
            raise ValidationError("fee_bps must be < BPS_SCALE")
        if sender == DEAD_LOCK_ACCOUNT:
            raise ValidationError("DEAD_LOCK_ACCOUNT shares cannot be transferred")
        s_bal = self.shares_of(sender)
        if s_bal < shares:
            raise InsufficientBalanceError(f"{sender} share balance {s_bal} < {shares}")

        fee_shares = div_floor(shares * fee_bps, BPS_SCALE) if fee_bps > 0 else 0
        net_shares = shares - fee_shares

        nav_before = self.nav()
        self.share_balances[sender] = s_bal - shares
        self.share_balances[recipient] = self.shares_of(recipient) + net_shares
        self.pending_burn_shares += fee_shares
        self.op_count += 1

        nav_after = self.nav()
        return self._record_op(
            op="transfer_shares",
            actor=sender,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "recipient": recipient,
                "gross_shares": shares,
                "net_shares": net_shares,
                "fee_shares_queued_for_burn": fee_shares,
            },
        )

    def deposit_external_fee_to_pot(self, payer: str, amount: int) -> dict[str, Any]:
        """Route protocol/swap fees from `payer` into `pending_fee_underlying` (strictly conserved)."""
        require_positive_int(amount, "amount")
        bal = self.underlying_of(payer)
        if bal < amount:
            raise InsufficientBalanceError(f"{payer} underlying balance {bal} < {amount}")
        nav_before = self.nav()
        self.underlying_balances[payer] = bal - amount
        self.pending_fee_underlying += amount
        self.op_count += 1
        nav_after = self.nav()
        return self._record_op(
            op="deposit_fee_to_pot",
            actor=payer,
            nav_before=nav_before,
            nav_after=nav_after,
            details={"amount": amount},
        )

    def direct_donate_to_escrow(self, donor: str, amount: int) -> dict[str, Any]:
        """Direct underlying transfer into escrow (used to stress-test donation attack resistance).

        Rejected when `wrapped_supply == 0` so an uninitialized vault cannot be pre-poisoned.
        """
        require_positive_int(amount, "amount")
        if self.wrapped_supply == 0:
            raise EmptyWrapperError("cannot donate to uninitialized wrapper")
        bal = self.underlying_of(donor)
        if bal < amount:
            raise InsufficientBalanceError(f"{donor} underlying balance {bal} < {amount}")

        nav_before = self.nav()
        self.underlying_balances[donor] = bal - amount
        self.escrow += amount
        self.total_harvested_to_escrow += amount
        self.op_count += 1

        nav_after = self.nav()
        if nav_after < nav_before:
            raise InvariantViolationError("NAV decreased on escrow donation")
        self._update_nav_high_water(nav_after)
        return self._record_op(
            op="direct_donate_to_escrow",
            actor=donor,
            nav_before=nav_before,
            nav_after=nav_after,
            details={"amount": amount},
        )

    def crank_harvest_fees_to_escrow(
        self,
        caller: str,
        *,
        caller_bounty_bps: int = 0,
    ) -> dict[str, Any]:
        """Permissionless crank: sweep `pending_fee_underlying` into `escrow` (with optional capped bounty)."""
        require_non_negative_int(caller_bounty_bps, "caller_bounty_bps")
        if caller_bounty_bps >= BPS_SCALE:
            raise ValidationError("caller_bounty_bps must be < BPS_SCALE")
        if self.wrapped_supply == 0:
            raise EmptyWrapperError("cannot harvest fees into uninitialized wrapper")
        pot = self.pending_fee_underlying
        if pot <= 0:
            raise ValidationError("pending_fee_underlying is 0")

        nav_before = self.nav()
        bounty = div_floor(pot * caller_bounty_bps, BPS_SCALE) if caller_bounty_bps > 0 else 0
        to_escrow = pot - bounty

        self.pending_fee_underlying = 0
        self.underlying_balances[caller] = self.underlying_of(caller) + bounty
        self.escrow += to_escrow
        self.total_harvested_to_escrow += to_escrow
        self.op_count += 1

        nav_after = self.nav()
        if nav_after < nav_before:
            raise InvariantViolationError("NAV decreased on harvest_fees_to_escrow")
        self._update_nav_high_water(nav_after)
        return self._record_op(
            op="crank_harvest_fees_to_escrow",
            actor=caller,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "pot_swept": pot,
                "to_escrow": to_escrow,
                "caller_bounty": bounty,
            },
        )

    def crank_burn_queued_shares(self, caller: str) -> dict[str, Any]:
        """Permissionless harvest-and-burn crank: permanently burn `pending_burn_shares`.

        Escrow `R_0` is unchanged while supply shrinks `S_0 -> S_0 - b`, verifying
        step-exact `(S_0 - b) * NAV_after == R_0`.
        """
        if self.wrapped_supply == 0:
            raise EmptyWrapperError("cannot burn shares in empty wrapper")
        to_burn = self.pending_burn_shares
        if to_burn <= 0:
            raise ValidationError("pending_burn_shares is 0")

        remaining_supply = self.wrapped_supply - to_burn
        if remaining_supply < self.min_active_supply:
            raise MinActiveSupplyError(
                f"burn of {to_burn} would leave supply {remaining_supply} < min_active_supply {self.min_active_supply}"
            )

        s_before = self.wrapped_supply
        r_before = self.escrow
        nav_before = self.nav()

        self.pending_burn_shares = 0
        self.wrapped_supply = remaining_supply
        self.total_burned_shares += to_burn
        self.op_count += 1

        nav_after = self.nav()
        if (s_before - to_burn) * nav_after != Fraction(r_before, 1):
            raise InvariantViolationError("step burn conservation (S_0 - b) * NAV == R_0 failed")
        if nav_after < nav_before:
            raise InvariantViolationError("NAV decreased on burn")
        self._update_nav_high_water(nav_after)
        return self._record_op(
            op="crank_burn_queued_shares",
            actor=caller,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "shares_burned": to_burn,
                "step_conservation_exact": True,
            },
        )

    def crank_dutch_auction_burn(self, caller: str, now_slot: int) -> dict[str, Any]:
        """Permissionless Dutch fee auction crank: caller burns ask shares to claim `pending_fee_underlying`.

        - Ask price decays linearly per slot from `auction.start_price_bps` to `floor_price_bps`.
        - Caller burns `shares_req` from their wrapped share balance -> `escrow` stays `R_0`,
          `wrapped_supply` drops `S_0 -> S_0 - shares_req`, and `(S_0 - shares_req) * NAV_after == R_0`.
        - Caller receives `pending_fee_underlying` (from fee pot, NOT from escrow).
        - Auction automatically self-calibrates next epoch's starting price from fill speed.
        """
        require_non_negative_int(now_slot, "now_slot")
        if caller == DEAD_LOCK_ACCOUNT:
            raise ValidationError("DEAD_LOCK_ACCOUNT cannot crank Dutch auction")
        if self.wrapped_supply == 0:
            raise EmptyWrapperError("cannot run Dutch auction on empty wrapper")
        pot = self.pending_fee_underlying
        if pot <= 0:
            raise ValidationError("pending_fee_underlying is 0")

        shares_req, ask_bps = self.auction.quote_burn_shares_required(
            now_slot=now_slot,
            fee_pot_underlying=pot,
            escrow=self.escrow,
            wrapped_supply=self.wrapped_supply,
        )
        caller_shares = self.shares_of(caller)
        if caller_shares < shares_req:
            raise InsufficientBalanceError(
                f"{caller} share balance {caller_shares} < Dutch ask {shares_req} shares"
            )
        remaining_supply = self.wrapped_supply - shares_req
        if remaining_supply < self.min_active_supply:
            raise MinActiveSupplyError(
                f"Dutch burn of {shares_req} would leave supply {remaining_supply} < min_active_supply {self.min_active_supply}"
            )

        s_before = self.wrapped_supply
        r_before = self.escrow
        nav_before = self.nav()

        self.share_balances[caller] = caller_shares - shares_req
        self.wrapped_supply = remaining_supply
        self.total_burned_shares += shares_req

        self.pending_fee_underlying = 0
        self.underlying_balances[caller] = self.underlying_of(caller) + pot
        self.op_count += 1

        cal_rec = self.auction.record_fill_and_recalibrate(
            now_slot=now_slot,
            cleared_bps=ask_bps,
            fee_claimed=pot,
            shares_burned=shares_req,
        )

        nav_after = self.nav()
        if (s_before - shares_req) * nav_after != Fraction(r_before, 1):
            raise InvariantViolationError("Dutch burn conservation (S_0 - b) * NAV == R_0 failed")
        if nav_after < nav_before:
            raise InvariantViolationError("NAV decreased on Dutch auction burn")
        self._update_nav_high_water(nav_after)
        return self._record_op(
            op="crank_dutch_auction_burn",
            actor=caller,
            nav_before=nav_before,
            nav_after=nav_after,
            details={
                "now_slot": now_slot,
                "ask_bps": ask_bps,
                "shares_burned": shares_req,
                "fee_claimed_underlying": pot,
                "calibration": cal_rec,
                "step_conservation_exact": True,
            },
        )

    # --- Invariant Enforcement & Snapshots ---

    def _update_nav_high_water(self, nav_after: Fraction) -> None:
        if self.nav_high_water is not None and nav_after < self.nav_high_water:
            raise InvariantViolationError(
                f"NAV broke high-water monotonicity: {nav_after} < {self.nav_high_water}"
            )
        self.nav_high_water = nav_after

    def verify_invariants(self, *, context: str = "check") -> dict[str, Any]:
        """Verify ALL exact share, reserve-NAV, monotonicity, and closed-system invariants."""
        if self.escrow < 0 or self.wrapped_supply < 0 or self.pending_fee_underlying < 0 or self.pending_burn_shares < 0:
            raise InvariantViolationError(f"[{context}] negative core balance detected")

        # 1. Share supply identity: (S_0_net - B_burned) == wrapped_supply == sum(holder shares) + pending_burn_shares
        s0_net = self.net_unburned_supply_basis()
        if s0_net - self.total_burned_shares != self.wrapped_supply:
            raise InvariantViolationError(
                f"[{context}] share supply mismatch: {s0_net} - {self.total_burned_shares} != {self.wrapped_supply}"
            )
        held_shares = sum(self.share_balances.values()) + self.pending_burn_shares
        if held_shares != self.wrapped_supply:
            raise InvariantViolationError(
                f"[{context}] holder share sum {held_shares} != wrapped_supply {self.wrapped_supply}"
            )

        # 2. Escrow ledger identity
        expected_escrow = self.total_wrapped_in + self.total_harvested_to_escrow - self.total_redeemed_out
        if self.escrow != expected_escrow:
            raise InvariantViolationError(
                f"[{context}] escrow {self.escrow} != expected {expected_escrow}"
            )

        # 3. Exact reserve conservation: (S_0_net - B_burned) * NAV == R_0
        if self.wrapped_supply > 0:
            if self.escrow <= 0:
                raise InvariantViolationError(f"[{context}] positive supply with zero escrow")
            if self.wrapped_supply < self.min_active_supply:
                raise InvariantViolationError(
                    f"[{context}] wrapped_supply {self.wrapped_supply} < min_active_supply {self.min_active_supply}"
                )
            cur_nav = Fraction(self.escrow, self.wrapped_supply)
            lhs = Fraction(s0_net - self.total_burned_shares, 1) * cur_nav
            rhs = Fraction(self.escrow, 1)
            if lhs != rhs:
                raise InvariantViolationError(f"[{context}] reserve conservation failed: {lhs} != {rhs}")
        else:
            if self.escrow != 0:
                raise InvariantViolationError(f"[{context}] zero supply with residual escrow {self.escrow}")
            cur_nav = Fraction(1, 1)

        # 4. Closed-system underlying conservation
        user_underlying = sum(self.underlying_balances.values())
        total_now = user_underlying + self.escrow + self.pending_fee_underlying
        if total_now != self.total_system_underlying:
            raise InvariantViolationError(
                f"[{context}] closed-system underlying drift: {total_now} != {self.total_system_underlying}"
            )

        return {
            "ok": True,
            "context": context,
            "escrow": self.escrow,
            "wrapped_supply": self.wrapped_supply,
            "s0_net": s0_net,
            "total_burned_shares": self.total_burned_shares,
            "reserve_conservation_exact": True,
            "closed_system_underlying_exact": True,
            "nav": fraction_to_dict(cur_nav),
        }

    def _record_op(
        self,
        *,
        op: str,
        actor: str,
        nav_before: Fraction,
        nav_after: Fraction,
        details: dict[str, Any],
    ) -> dict[str, Any]:
        inv = self.verify_invariants(context=f"op#{self.op_count}:{op}")
        rec = {
            "op_index": self.op_count,
            "op": op,
            "actor": actor,
            "nav_before": fraction_to_dict(nav_before),
            "nav_after": fraction_to_dict(nav_after),
            "nav_non_decreasing": (self.wrapped_supply == 0) or (nav_after >= nav_before),
            "escrow_after": self.escrow,
            "wrapped_supply_after": self.wrapped_supply,
            "total_burned_shares": self.total_burned_shares,
            "invariants": inv,
            "details": details,
        }
        self.audit_log.append(rec)
        return rec

    def snapshot(self) -> dict[str, Any]:
        inv = self.verify_invariants(context="snapshot")
        return {
            "wrapper_id": self.wrapper_id,
            "underlying_asset": self.underlying_asset,
            "wrapped_asset": self.wrapped_asset,
            "min_initial_wrap": self.min_initial_wrap,
            "dead_shares": self.dead_shares,
            "min_active_supply": self.min_active_supply,
            "escrow": self.escrow,
            "wrapped_supply": self.wrapped_supply,
            "pending_fee_underlying": self.pending_fee_underlying,
            "pending_burn_shares": self.pending_burn_shares,
            "total_minted_shares": self.total_minted_shares,
            "total_redeemed_shares": self.total_redeemed_shares,
            "total_burned_shares": self.total_burned_shares,
            "op_count": self.op_count,
            "nav": fraction_to_dict(self.nav()),
            "auction": {
                "epoch": self.auction.epoch,
                "epoch_start_slot": self.auction.epoch_start_slot,
                "start_price_bps": self.auction.start_price_bps,
                "floor_price_bps": self.auction.floor_price_bps,
                "duration_slots": self.auction.duration_slots,
                "target_fill_slots": self.auction.target_fill_slots,
            },
            "invariants": inv,
            "accounting_disclosure": ACCOUNTING_DISCLOSURE,
        }


# ---------------------------------------------------------------------------
# Unprotected Naive ERC-4626 Baseline (For Contrasting Attack Experiment A)
# ---------------------------------------------------------------------------

class NaiveERC4626Vault:
    """Deliberately unprotected naive ERC-4626 vault baseline for Experiment A.

    Missing `min_initial_wrap`, missing dead-share lock, and accepts direct
    escrow donations at `wrapped_supply == 1`. Demonstrates why naive vaults
    suffer classic first-depositor inflation/donation drain attacks.
    """

    def __init__(
        self,
        initial_balances: dict[str, int],
        *,
        reject_zero_shares: bool = False,
    ) -> None:
        self.reject_zero_shares: bool = reject_zero_shares
        self.underlying_balances: dict[str, int] = {
            k: require_non_negative_int(v, f"naive_bal[{k}]")
            for k, v in initial_balances.items()
        }
        self.share_balances: dict[str, int] = {}
        self.escrow: int = 0
        self.wrapped_supply: int = 0
        self.total_system_underlying: int = sum(self.underlying_balances.values())

    def underlying_of(self, account: str) -> int:
        return self.underlying_balances.get(account, 0)

    def shares_of(self, account: str) -> int:
        return self.share_balances.get(account, 0)

    def deposit(self, account: str, amount_in: int) -> int:
        require_positive_int(amount_in, "amount_in")
        bal = self.underlying_of(account)
        if bal < amount_in:
            raise InsufficientBalanceError(f"{account} balance {bal} < {amount_in}")
        if self.wrapped_supply == 0:
            shares_out = amount_in
        else:
            shares_out = div_floor(amount_in * self.wrapped_supply, self.escrow)
            if self.reject_zero_shares and shares_out <= 0:
                raise ZeroSharesError("naive vault rejected 0 shares")
        self.underlying_balances[account] = bal - amount_in
        self.escrow += amount_in
        self.share_balances[account] = self.shares_of(account) + shares_out
        self.wrapped_supply += shares_out
        self._assert_conservation()
        return shares_out

    def direct_donate(self, account: str, amount: int) -> None:
        require_positive_int(amount, "amount")
        bal = self.underlying_of(account)
        if bal < amount:
            raise InsufficientBalanceError(f"{account} balance {bal} < {amount}")
        self.underlying_balances[account] = bal - amount
        self.escrow += amount
        self._assert_conservation()

    def redeem(self, account: str, shares_in: int) -> int:
        require_positive_int(shares_in, "shares_in")
        s_bal = self.shares_of(account)
        if s_bal < shares_in:
            raise InsufficientBalanceError(f"{account} shares {s_bal} < {shares_in}")
        amount_out = div_floor(shares_in * self.escrow, self.wrapped_supply)
        self.share_balances[account] = s_bal - shares_in
        self.wrapped_supply -= shares_in
        self.escrow -= amount_out
        self.underlying_balances[account] = self.underlying_of(account) + amount_out
        self._assert_conservation()
        return amount_out

    def _assert_conservation(self) -> None:
        total = sum(self.underlying_balances.values()) + self.escrow
        if total != self.total_system_underlying:
            raise InvariantViolationError("naive vault closed-system underlying conservation failed")


# ---------------------------------------------------------------------------
# Recursive Multi-Layer Wrapper Stack (`base -> wrap1 -> wrap2`)
# ---------------------------------------------------------------------------

class RecursiveWrapStack:
    """Two-layer recursive monotonic share-wrapper stack: `BASE -> w1BASE -> w2BASE`.

    Layer 1 (`wrap1`) escrows `BASE` and mints `w1BASE`.
    Layer 2 (`wrap2`) escrows `w1BASE` (strictly transferred out of `wrap1` share
    balances!) and mints `w2BASE`.

    Enforces exact cross-layer invariants on every action:
      1. Individual conservation on both layers:
         `(S1_0 - B1) * NAV_1 == R1` and `(S2_0 - B2) * NAV_2 == R2`.
      2. Exact cross-layer backing solvency:
         `wrap2.escrow + wrap2.pending_fee_underlying + sum(user w1 balances) + wrap1.pending_burn_shares == wrap1.wrapped_supply`.
         Hence `wrap2.escrow <= wrap1.wrapped_supply` ALWAYS.
      3. Composite NAV exactness & monotonicity:
         `effective_nav_2 == NAV_2 * NAV_1`, monotonically non-decreasing across
         operations on BOTH layers.
      4. Composite reserve conservation:
         `wrap2.wrapped_supply * effective_nav_2 == Fraction(wrap2.escrow, 1) * NAV_1 <= Fraction(wrap1.escrow, 1)`.
    """

    LAYER2_CUSTODY_ACCOUNT: str = "__WRAP2_ESCROW_AND_POT__"

    def __init__(
        self,
        *,
        base_asset: str = "BASE",
        w1_asset: str = "w1BASE",
        w2_asset: str = "w2BASE",
        min_initial_wrap_1: int = DEFAULT_MIN_INITIAL_WRAP,
        dead_shares_1: int = DEFAULT_DEAD_SHARES,
        min_initial_wrap_2: int = 100_000,
        dead_shares_2: int = 100,
        initial_base_balances: dict[str, int] | None = None,
    ) -> None:
        self.wrap1 = MonotonicShareWrapper(
            wrapper_id="layer1",
            underlying_asset=base_asset,
            wrapped_asset=w1_asset,
            min_initial_wrap=min_initial_wrap_1,
            dead_shares=dead_shares_1,
            initial_underlying_balances=initial_base_balances or {},
        )
        # Layer 2's underlying token IS Layer 1's wrapped share (`w1BASE`).
        # We synchronize Layer 2's user underlying balances directly with `wrap1.share_balances`.
        self.wrap2 = MonotonicShareWrapper(
            wrapper_id="layer2",
            underlying_asset=w1_asset,
            wrapped_asset=w2_asset,
            min_initial_wrap=min_initial_wrap_2,
            dead_shares=dead_shares_2,
            initial_underlying_balances={},
        )
        self.composite_nav_high_water: Fraction | None = None
        self.verify_stack_invariants(context="stack_init")

    def _sync_layer2_underlying_from_layer1(self) -> None:
        """Mirror all non-custody user `w1BASE` balances from `wrap1` into `wrap2`."""
        custody = self.wrap2.escrow + self.wrap2.pending_fee_underlying
        new_u: dict[str, int] = {}
        for acct, bal in self.wrap1.share_balances.items():
            if acct == self.LAYER2_CUSTODY_ACCOUNT:
                continue
            if bal > 0:
                new_u[acct] = bal
        self.wrap2.underlying_balances = new_u
        self.wrap2.total_system_underlying = sum(new_u.values()) + custody

    def _sync_layer1_custody_from_layer2(self) -> None:
        """Mirror `wrap2`'s user `w1BASE` balances + custody back into `wrap1.share_balances`."""
        custody = self.wrap2.escrow + self.wrap2.pending_fee_underlying
        updated: dict[str, int] = {}
        for acct, bal in self.wrap2.underlying_balances.items():
            if bal > 0:
                updated[acct] = bal
        if custody > 0:
            updated[self.LAYER2_CUSTODY_ACCOUNT] = custody
        self.wrap1.share_balances = updated

    def wrap_layer1(self, account: str, base_amount: int) -> dict[str, Any]:
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        rec = self.wrap1.wrap(account, base_amount)
        self._sync_layer2_underlying_from_layer1()
        self._check_composite_monotonicity(prev_comp, context="wrap_layer1")
        inv = self.verify_stack_invariants(context="wrap_layer1")
        return {"layer": 1, "receipt": rec, "stack_invariants": inv}

    def wrap_layer2(self, account: str, w1_amount: int) -> dict[str, Any]:
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        self._sync_layer2_underlying_from_layer1()
        rec = self.wrap2.wrap(account, w1_amount)
        self._sync_layer1_custody_from_layer2()
        self._check_composite_monotonicity(prev_comp, context="wrap_layer2")
        inv = self.verify_stack_invariants(context="wrap_layer2")
        return {"layer": 2, "receipt": rec, "stack_invariants": inv}

    def wrap_base_to_layer2(self, account: str, base_amount: int) -> dict[str, Any]:
        """Atomic 2-layer wrap: `BASE -> w1BASE -> w2BASE`."""
        r1 = self.wrap_layer1(account, base_amount)
        w1_minted = r1["receipt"]["details"]["user_shares_minted"]
        r2 = self.wrap_layer2(account, w1_minted)
        return {
            "base_in": base_amount,
            "w1_minted": w1_minted,
            "w2_minted": r2["receipt"]["details"]["user_shares_minted"],
            "layer1_receipt": r1["receipt"],
            "layer2_receipt": r2["receipt"],
            "stack_invariants": r2["stack_invariants"],
        }

    def redeem_layer2(self, account: str, w2_shares: int) -> dict[str, Any]:
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        self._sync_layer2_underlying_from_layer1()
        rec = self.wrap2.redeem(account, w2_shares)
        self._sync_layer1_custody_from_layer2()
        if self.wrap2.wrapped_supply > 0:
            self._check_composite_monotonicity(prev_comp, context="redeem_layer2")
        else:
            self.composite_nav_high_water = None
        inv = self.verify_stack_invariants(context="redeem_layer2")
        return {"layer": 2, "receipt": rec, "stack_invariants": inv}

    def redeem_layer1(self, account: str, w1_shares: int) -> dict[str, Any]:
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        rec = self.wrap1.redeem(account, w1_shares)
        self._sync_layer2_underlying_from_layer1()
        if self.wrap2.wrapped_supply > 0:
            self._check_composite_monotonicity(prev_comp, context="redeem_layer1")
        inv = self.verify_stack_invariants(context="redeem_layer1")
        return {"layer": 1, "receipt": rec, "stack_invariants": inv}

    def redeem_layer2_to_base(self, account: str, w2_shares: int) -> dict[str, Any]:
        """Atomic 2-layer unwind: `w2BASE -> w1BASE -> BASE`."""
        r2 = self.redeem_layer2(account, w2_shares)
        w1_out = r2["receipt"]["details"]["net_underlying_out"]
        r1 = self.redeem_layer1(account, w1_out)
        return {
            "w2_in": w2_shares,
            "w1_out": w1_out,
            "base_out": r1["receipt"]["details"]["net_underlying_out"],
            "layer2_receipt": r2["receipt"],
            "layer1_receipt": r1["receipt"],
            "stack_invariants": r1["stack_invariants"],
        }

    def burn_layer1_via_transfer_crank(
        self,
        sender: str,
        recipient: str,
        w1_amount: int,
        fee_bps: int,
        cranker: str,
    ) -> dict[str, Any]:
        """Collect `w1BASE` transfer fee shares and execute permissionless Layer-1 burn crank."""
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        t_rec = self.wrap1.transfer_shares(sender, recipient, w1_amount, fee_bps=fee_bps)
        b_rec = self.wrap1.crank_burn_queued_shares(cranker)
        self._sync_layer2_underlying_from_layer1()
        if self.wrap2.wrapped_supply > 0:
            self._check_composite_monotonicity(prev_comp, context="burn_layer1")
        inv = self.verify_stack_invariants(context="burn_layer1")
        return {"transfer": t_rec, "burn": b_rec, "stack_invariants": inv}

    def burn_layer2_via_transfer_crank(
        self,
        sender: str,
        recipient: str,
        w2_amount: int,
        fee_bps: int,
        cranker: str,
    ) -> dict[str, Any]:
        """Collect `w2BASE` transfer fee shares and execute permissionless Layer-2 burn crank."""
        prev_comp = self.effective_nav_layer2() if self.wrap2.wrapped_supply > 0 else None
        t_rec = self.wrap2.transfer_shares(sender, recipient, w2_amount, fee_bps=fee_bps)
        b_rec = self.wrap2.crank_burn_queued_shares(cranker)
        if self.wrap2.wrapped_supply > 0:
            self._check_composite_monotonicity(prev_comp, context="burn_layer2")
        inv = self.verify_stack_invariants(context="burn_layer2")
        return {"transfer": t_rec, "burn": b_rec, "stack_invariants": inv}

    def effective_nav_layer2(self) -> Fraction:
        """Exact rational `BASE` backing per `w2BASE` share (`NAV_2 * NAV_1`)."""
        return self.wrap2.nav() * self.wrap1.nav()

    def _check_composite_monotonicity(self, prev_comp: Fraction | None, *, context: str) -> None:
        if self.wrap2.wrapped_supply == 0:
            return
        cur = self.effective_nav_layer2()
        if prev_comp is not None and cur < prev_comp:
            raise InvariantViolationError(f"[{context}] composite NAV decreased: {prev_comp} -> {cur}")
        if self.composite_nav_high_water is not None and cur < self.composite_nav_high_water:
            raise InvariantViolationError(
                f"[{context}] composite NAV broke high-water: {cur} < {self.composite_nav_high_water}"
            )
        self.composite_nav_high_water = cur

    def verify_stack_invariants(self, *, context: str = "stack_check") -> dict[str, Any]:
        inv1 = self.wrap1.verify_invariants(context=f"{context}:L1")
        inv2 = self.wrap2.verify_invariants(context=f"{context}:L2")

        # Cross-layer backing check: wrap2 escrow + fee pot MUST equal wrap1 custody balance
        custody_expected = self.wrap2.escrow + self.wrap2.pending_fee_underlying
        custody_actual = self.wrap1.shares_of(self.LAYER2_CUSTODY_ACCOUNT)
        if custody_actual != custody_expected:
            raise InvariantViolationError(
                f"[{context}] cross-layer custody mismatch: L1 holds {custody_actual} != L2 custody {custody_expected}"
            )
        if self.wrap2.escrow > self.wrap1.wrapped_supply:
            raise InvariantViolationError(
                f"[{context}] wrap2.escrow ({self.wrap2.escrow}) > wrap1.wrapped_supply ({self.wrap1.wrapped_supply})"
            )

        # Total w1 shares held across L2 users + L2 custody + L1 pending burns == wrap1.wrapped_supply
        if self.wrap2.total_system_underlying + self.wrap1.pending_burn_shares != self.wrap1.wrapped_supply:
            raise InvariantViolationError(
                f"[{context}] cross-layer w1 conservation failed: "
                f"{self.wrap2.total_system_underlying} + {self.wrap1.pending_burn_shares} != {self.wrap1.wrapped_supply}"
            )

        # Composite reserve conservation in BASE units
        nav1 = self.wrap1.nav()
        nav2 = self.wrap2.nav()
        eff_nav2 = nav2 * nav1
        if self.wrap2.wrapped_supply > 0:
            s2_basis = self.wrap2.net_unburned_supply_basis() - self.wrap2.total_burned_shares
            lhs_base = Fraction(s2_basis, 1) * eff_nav2
            rhs_base = Fraction(self.wrap2.escrow, 1) * nav1
            if lhs_base != rhs_base:
                raise InvariantViolationError(
                    f"[{context}] composite reserve conservation failed: {lhs_base} != {rhs_base}"
                )
            if rhs_base > Fraction(self.wrap1.escrow, 1):
                raise InvariantViolationError(
                    f"[{context}] L2 BASE claim {rhs_base} exceeds L1 escrow {self.wrap1.escrow}"
                )
            backing_base_claim = rhs_base
        else:
            backing_base_claim = Fraction(0, 1)

        return {
            "ok": True,
            "context": context,
            "nav_layer1": fraction_to_dict(nav1),
            "nav_layer2": fraction_to_dict(nav2),
            "effective_nav_layer2": fraction_to_dict(eff_nav2),
            "wrap2_escrow_in_w1": self.wrap2.escrow,
            "wrap1_supply_in_w1": self.wrap1.wrapped_supply,
            "wrap2_backing_claim_in_base": fraction_to_dict(backing_base_claim),
            "wrap1_escrow_in_base": self.wrap1.escrow,
            "backing_solvency_ok": self.wrap2.escrow <= self.wrap1.wrapped_supply,
            "composite_conservation_exact": True,
            "layer1_invariants": inv1,
            "layer2_invariants": inv2,
        }


# ---------------------------------------------------------------------------
# Built-In Verification Experiments (Contrasting Anti-ERC4626, Stress, Stack)
# ---------------------------------------------------------------------------

def run_erc4626_drain_comparison(
    *,
    donation_amount: int = 100_000_000,
    victim_deposit: int = 100_000_000,
    min_initial_wrap: int = DEFAULT_MIN_INITIAL_WRAP,
    dead_shares: int = DEFAULT_DEAD_SHARES,
) -> dict[str, Any]:
    """Run contrasting Experiments (a) vulnerable naive ERC-4626 vs (b) hardened PR #694 wrapper."""
    require_positive_int(donation_amount, "donation_amount")
    require_positive_int(victim_deposit, "victim_deposit")
    require_positive_int(min_initial_wrap, "min_initial_wrap")
    require_positive_int(dead_shares, "dead_shares")

    # -----------------------------------------------------------------------
    # Experiment A1: Unprotected Naive ERC-4626 (allows 0-share mint) -> 100% Drain
    # -----------------------------------------------------------------------
    naive_full = NaiveERC4626Vault(
        {"attacker": 1 + donation_amount, "victim": victim_deposit},
        reject_zero_shares=False,
    )
    naive_full.deposit("attacker", 1)
    naive_full.direct_donate("attacker", donation_amount)
    victim_shares_a1 = naive_full.deposit("victim", victim_deposit)
    attacker_out_a1 = naive_full.redeem("attacker", 1)
    attacker_profit_a1 = attacker_out_a1 - (1 + donation_amount)
    victim_loss_a1 = victim_deposit - naive_full.underlying_of("victim")  # victim has 0 shares left

    # -----------------------------------------------------------------------
    # Experiment A2: Naive ERC-4626 WITH `reject_zero_shares=True` (still NO `min_initial_wrap`)
    # Victim deposits `2 * donation_amount + 1` (just below 2 shares -> gets 1 share, loses ~25%)
    # -----------------------------------------------------------------------
    victim_deposit_a2 = 2 * donation_amount + 1
    naive_partial = NaiveERC4626Vault(
        {"attacker": 1 + donation_amount, "victim": victim_deposit_a2},
        reject_zero_shares=True,
    )
    naive_partial.deposit("attacker", 1)
    naive_partial.direct_donate("attacker", donation_amount)
    victim_shares_a2 = naive_partial.deposit("victim", victim_deposit_a2)
    attacker_out_a2 = naive_partial.redeem("attacker", 1)
    victim_out_a2 = naive_partial.redeem("victim", victim_shares_a2)
    attacker_profit_a2 = attacker_out_a2 - (1 + donation_amount)
    victim_loss_a2 = victim_deposit_a2 - victim_out_a2

    # -----------------------------------------------------------------------
    # Experiment B1: Hardened PR #694 Wrapper — Classic 1-unit Seed Attack Blocked
    # -----------------------------------------------------------------------
    hardened_b1 = MonotonicShareWrapper(
        wrapper_id="hardened_b1",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=dead_shares,
        initial_underlying_balances={
            "attacker": 1 + donation_amount,
            "victim": victim_deposit,
        },
    )
    b1_seed_blocked = False
    b1_seed_error = ""
    try:
        hardened_b1.wrap("attacker", 1)
    except MinInitialWrapError as exc:
        b1_seed_blocked = True
        b1_seed_error = str(exc)

    b1_pre_donate_blocked = False
    try:
        hardened_b1.direct_donate_to_escrow("attacker", donation_amount)
    except EmptyWrapperError:
        b1_pre_donate_blocked = True

    # Victim initializes cleanly, OR another user initializes and victim wraps & redeems
    # To measure exact victim loss on full round-trip, bootstrap with treasury then victim wraps & redeems
    hardened_b1.credit_underlying("bootstrapper", min_initial_wrap)
    hardened_b1.wrap("bootstrapper", min_initial_wrap)
    v_wrap_b1 = hardened_b1.wrap("victim", victim_deposit)
    v_shares_b1 = v_wrap_b1["details"]["user_shares_minted"]
    v_redeem_b1 = hardened_b1.redeem("victim", v_shares_b1)
    victim_out_b1 = v_redeem_b1["details"]["net_underlying_out"]
    victim_loss_b1 = max(0, victim_deposit - victim_out_b1)
    attacker_profit_b1 = hardened_b1.underlying_of("attacker") - (1 + donation_amount)

    # -----------------------------------------------------------------------
    # Experiment B2a: Apples-to-Apples Mirror of A2 (`victim_deposit_a2 = 2*D + 1`)
    # Funded Attacker Wraps `min_initial_wrap` (dead_shares=0), Tries Shrinking
    # Supply to 1 (Blocked) AND Donates `donation_amount`
    # -----------------------------------------------------------------------
    hardened_b2_pure = MonotonicShareWrapper(
        wrapper_id="hardened_b2_pure",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=0,
        initial_underlying_balances={
            "attacker": min_initial_wrap + donation_amount,
            "victim": victim_deposit_a2,
        },
    )
    a_wrap_pure = hardened_b2_pure.wrap("attacker", min_initial_wrap)
    a_shares_pure = a_wrap_pure["details"]["user_shares_minted"]

    shrink_to_1_blocked = False
    try:
        hardened_b2_pure.redeem("attacker", min_initial_wrap - 1)
    except MinActiveSupplyError:
        shrink_to_1_blocked = True

    hardened_b2_pure.direct_donate_to_escrow("attacker", donation_amount)
    v_wrap_pure = hardened_b2_pure.wrap("victim", victim_deposit_a2)
    v_shares_pure = v_wrap_pure["details"]["user_shares_minted"]
    a_out_pure = hardened_b2_pure.redeem("attacker", a_shares_pure)["details"]["net_underlying_out"]
    v_out_pure = hardened_b2_pure.redeem("victim", v_shares_pure)["details"]["net_underlying_out"]
    attacker_profit_pure = a_out_pure - (min_initial_wrap + donation_amount)
    victim_loss_pure = max(0, victim_deposit_a2 - v_out_pure)

    # -----------------------------------------------------------------------
    # Experiment B2b: Funded Attacker With Permanent `dead_shares` Lock
    # Universally proves `attacker_profit < 0` for ANY finite donation `D`.
    # Any 1-unit floor-rounding dust stays inside `DEAD_LOCK` escrow (0 stolen).
    # -----------------------------------------------------------------------
    hardened_b2 = MonotonicShareWrapper(
        wrapper_id="hardened_b2_dead_lock",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=dead_shares,
        initial_underlying_balances={
            "attacker": min_initial_wrap + donation_amount,
            "victim": victim_deposit,
        },
    )
    a_wrap_b2 = hardened_b2.wrap("attacker", min_initial_wrap)
    attacker_shares_b2 = a_wrap_b2["details"]["user_shares_minted"]

    hardened_b2.direct_donate_to_escrow("attacker", donation_amount)
    v_wrap_b2 = hardened_b2.wrap("victim", victim_deposit)
    v_shares_b2 = v_wrap_b2["details"]["user_shares_minted"]
    a_redeem_b2 = hardened_b2.redeem("attacker", attacker_shares_b2)
    v_redeem_b2 = hardened_b2.redeem("victim", v_shares_b2)

    attacker_out_b2 = a_redeem_b2["details"]["net_underlying_out"]
    victim_out_b2 = v_redeem_b2["details"]["net_underlying_out"]
    attacker_profit_b2 = attacker_out_b2 - (min_initial_wrap + donation_amount)
    victim_floor_dust_b2 = max(0, victim_deposit - victim_out_b2)
    attacker_theft_b2 = max(0, attacker_profit_b2)

    # -----------------------------------------------------------------------
    # Experiment B3: Astronomical Donation Attempting 0-Share Mint -> Rejected Cleanly (0 Loss)
    # -----------------------------------------------------------------------
    huge_donation = victim_deposit * min_initial_wrap + min_initial_wrap
    hardened_b3 = MonotonicShareWrapper(
        wrapper_id="hardened_b3",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=dead_shares,
        initial_underlying_balances={
            "attacker": min_initial_wrap + huge_donation,
            "victim": victim_deposit,
        },
    )
    hardened_b3.wrap("attacker", min_initial_wrap)
    hardened_b3.direct_donate_to_escrow("attacker", huge_donation)
    b3_zero_share_rejected = False
    try:
        hardened_b3.wrap("victim", victim_deposit)
    except ZeroSharesError:
        b3_zero_share_rejected = True
    victim_loss_b3 = victim_deposit - hardened_b3.underlying_of("victim")

    return {
        "experiment": "erc4626_drain_comparison",
        "parameters": {
            "donation_amount": donation_amount,
            "victim_deposit": victim_deposit,
            "min_initial_wrap": min_initial_wrap,
            "dead_shares": dead_shares,
        },
        "experiment_a_naive_vulnerable": {
            "full_drain_zero_share_allowed": {
                "attack_succeeded": victim_loss_a1 == victim_deposit and attacker_profit_a1 > 0,
                "victim_deposit": victim_deposit,
                "victim_shares_received": victim_shares_a1,
                "victim_loss": victim_loss_a1,
                "attacker_profit": attacker_profit_a1,
            },
            "partial_drain_nonzero_share_guard_only": {
                "attack_succeeded": victim_loss_a2 > 0 and attacker_profit_a2 > 0,
                "victim_deposit": victim_deposit_a2,
                "victim_shares_received": victim_shares_a2,
                "victim_redeemed": victim_out_a2,
                "victim_loss": victim_loss_a2,
                "attacker_profit": attacker_profit_a2,
            },
        },
        "experiment_b_hardened_pr694": {
            "classic_1_unit_seed_attack": {
                "seed_attack_blocked": b1_seed_blocked,
                "pre_bootstrap_donation_blocked": b1_pre_donate_blocked,
                "error": b1_seed_error,
                "victim_deposit": victim_deposit,
                "victim_redeemed": victim_out_b1,
                "victim_loss": victim_loss_b1,
                "attacker_profit": attacker_profit_b1,
            },
            "funded_min_initial_wrap_pure_floor": {
                "shrink_supply_to_1_blocked": shrink_to_1_blocked,
                "attacker_spend": min_initial_wrap + donation_amount,
                "attacker_redeemed": a_out_pure,
                "attacker_profit": attacker_profit_pure,
                "victim_deposit": victim_deposit_a2,
                "victim_shares_received": v_shares_pure,
                "victim_redeemed": v_out_pure,
                "victim_loss": victim_loss_pure,
                "drain_reduction_vs_naive_a2": (
                    div_floor(victim_loss_a2, max(1, victim_loss_pure))
                ),
                "note": (
                    "Without dead_shares >= 1, a 100x-capital funded donation can still extract "
                    "O(D / (M + s_v)) rounding dust (1 unit vs 50,000,000 in naive A2); pairing "
                    "min_initial_wrap with dead_shares >= 1 closes even that 1-unit residual."
                ),
                "final_invariants_ok": hardened_b2_pure.verify_invariants(context="exp_b2_pure_end")["ok"],
            },
            "funded_min_initial_wrap_with_dead_lock": {
                "attacker_spend": min_initial_wrap + donation_amount,
                "attacker_redeemed": attacker_out_b2,
                "attacker_profit": attacker_profit_b2,
                "attacker_theft_from_victim": attacker_theft_b2,
                "attacker_strictly_unprofitable": attacker_profit_b2 < 0,
                "victim_deposit": victim_deposit,
                "victim_shares_received": v_shares_b2,
                "victim_redeemed": victim_out_b2,
                "victim_floor_rounding_dust_retained_in_escrow": victim_floor_dust_b2,
                "final_invariants_ok": hardened_b2.verify_invariants(context="exp_b2_dead_end")["ok"],
            },
            "astronomical_donation_zero_share_attack": {
                "zero_share_mint_rejected": b3_zero_share_rejected,
                "victim_loss": victim_loss_b3,
            },
        },
        "verdict": {
            "naive_vault_drained": (victim_loss_a1 > 0) and (victim_loss_a2 > 0),
            "classic_attack_blocked_zero_loss": (
                b1_seed_blocked
                and b1_pre_donate_blocked
                and victim_loss_b1 == 0
                and attacker_profit_b1 == 0
                and b3_zero_share_rejected
                and victim_loss_b3 == 0
            ),
            "funded_attack_zero_attacker_theft": (
                shrink_to_1_blocked
                and attacker_profit_b2 < 0
                and attacker_theft_b2 == 0
            ),
            "hardened_wrapper_zero_victim_loss": (
                b1_seed_blocked
                and b1_pre_donate_blocked
                and shrink_to_1_blocked
                and victim_loss_b1 == 0
                and victim_loss_b3 == 0
                and attacker_profit_b2 < 0
                and attacker_theft_b2 == 0
            ),
        },
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


def run_conservation_stress_test(
    *,
    num_ops: int = 120,
    min_initial_wrap: int = DEFAULT_MIN_INITIAL_WRAP,
    dead_shares: int = DEFAULT_DEAD_SHARES,
) -> dict[str, Any]:
    """Execute `num_ops` (>= 100) deterministic mixed operations verifying exact conservation at every step."""
    require_positive_int(num_ops, "num_ops")
    users = ["alice", "bob", "carol", "dave", "keeper"]
    init_bals = {u: 500_000_000_000 for u in users}
    wrapper = MonotonicShareWrapper(
        wrapper_id="stress_wrapper",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=dead_shares,
        wrap_fee_bps=25,
        redeem_fee_bps=25,
        initial_underlying_balances=init_bals,
        auction=DutchFeeAuction(
            start_price_bps=15_000,
            floor_price_bps=5_000,
            duration_slots=100,
            target_fill_slots=50,
            epoch_start_slot=0,
        ),
    )

    # Initial bootstrap wraps by all 5 accounts
    for idx, u in enumerate(users):
        wrapper.wrap(u, 20_000_000 + idx * 5_000_000)

    slot = 0
    nav_start = wrapper.nav()
    op_counts: dict[str, int] = {"wrap": len(users)}

    # Deterministic LCG state for varied integer amounts (zero floats, zero RNG instability)
    lcg = 1_337_421
    while wrapper.op_count < num_ops:
        lcg = (lcg * 1_103_515_245 + 12_345) % 2_147_483_648
        actor = users[lcg % len(users)]
        other = users[(lcg + 1) % len(users)]
        kind = wrapper.op_count % 7

        if kind in (0, 1):
            amt = 500_000 + (lcg % 15_000_000)
            rec = wrapper.wrap(actor, amt)
        elif kind == 2:
            s_bal = wrapper.shares_of(actor)
            max_safe = wrapper.wrapped_supply - wrapper.min_active_supply
            redeem_amt = min(div_floor(s_bal, 5), max_safe)
            if redeem_amt > 0:
                rec = wrapper.redeem(actor, redeem_amt)
            else:
                rec = wrapper.wrap(actor, 2_000_000)
        elif kind == 3:
            s_bal = wrapper.shares_of(actor)
            xfer_amt = div_floor(s_bal, 10)
            if xfer_amt >= 1_000:
                rec = wrapper.transfer_shares(actor, other, xfer_amt, fee_bps=100)
            else:
                rec = wrapper.wrap(actor, 2_000_000)
        elif kind == 4:
            if wrapper.pending_burn_shares > 0 and (
                wrapper.wrapped_supply - wrapper.pending_burn_shares >= wrapper.min_active_supply
            ):
                rec = wrapper.crank_burn_queued_shares("keeper")
            else:
                rec = wrapper.deposit_external_fee_to_pot(actor, 250_000 + (lcg % 500_000))
        elif kind == 5:
            if wrapper.pending_fee_underlying > 0:
                rec = wrapper.crank_harvest_fees_to_escrow("keeper", caller_bounty_bps=100)
            else:
                rec = wrapper.deposit_external_fee_to_pot(actor, 400_000)
        else:
            if wrapper.pending_fee_underlying == 0:
                wrapper.deposit_external_fee_to_pot(actor, 600_000)
                op_counts["deposit_fee_to_pot"] = op_counts.get("deposit_fee_to_pot", 0) + 1
                if wrapper.op_count >= num_ops:
                    break
            # Alternate fast fills (dt=25) and slow fills (dt=75) to exercise self-calibration
            dt = 25 if (wrapper.auction.epoch % 2 == 1) else 75
            slot = wrapper.auction.epoch_start_slot + dt
            shares_req, _ = wrapper.auction.quote_burn_shares_required(
                slot, wrapper.pending_fee_underlying, wrapper.escrow, wrapper.wrapped_supply
            )
            if wrapper.shares_of("keeper") < shares_req:
                # Keeper wraps enough shares to execute the permissionless burn crank
                needed_u = div_ceil(shares_req * wrapper.escrow, wrapper.wrapped_supply) * 2
                wrapper.wrap("keeper", max(needed_u, 2_000_000))
                op_counts["wrap"] = op_counts.get("wrap", 0) + 1
                if wrapper.op_count >= num_ops:
                    break
            rec = wrapper.crank_dutch_auction_burn("keeper", slot)

        op_name = rec["op"]
        op_counts[op_name] = op_counts.get(op_name, 0) + 1

    nav_end = wrapper.nav()
    all_monotonic = all(entry["nav_non_decreasing"] for entry in wrapper.audit_log)
    all_conserved = all(
        entry["invariants"]["reserve_conservation_exact"]
        and entry["invariants"]["closed_system_underlying_exact"]
        for entry in wrapper.audit_log
    )

    return {
        "experiment": "conservation_stress",
        "operations_executed": wrapper.op_count,
        "operation_breakdown": op_counts,
        "all_steps_nav_monotonic": all_monotonic,
        "all_steps_reserve_conserved": all_conserved,
        "nav_start": fraction_to_dict(nav_start),
        "nav_end": fraction_to_dict(nav_end),
        "nav_strictly_increased": nav_end > nav_start,
        "total_burned_shares": wrapper.total_burned_shares,
        "dutch_auction_epochs_cleared": len(wrapper.auction.history),
        "final_snapshot": wrapper.snapshot(),
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


def run_recursive_wrap_experiment() -> dict[str, Any]:
    """Demonstrate 2-layer recursive wrapping (`BASE -> w1BASE -> w2BASE`) invariants."""
    stack = RecursiveWrapStack(
        base_asset="BASE",
        w1_asset="w1BASE",
        w2_asset="w2BASE",
        min_initial_wrap_1=1_000_000,
        dead_shares_1=1_000,
        min_initial_wrap_2=100_000,
        dead_shares_2=100,
        initial_base_balances={
            "alice": 500_000_000,
            "bob": 300_000_000,
            "carol": 200_000_000,
        },
    )

    # 1. Alice & Bob wrap into Layer 1, then wrap part into Layer 2
    stack.wrap_layer1("alice", 100_000_000)
    stack.wrap_layer1("bob", 80_000_000)
    stack.wrap_layer2("alice", 50_000_000)
    stack.wrap_layer2("bob", 40_000_000)
    nav_after_bootstrap = {
        "nav1": fraction_to_dict(stack.wrap1.nav()),
        "nav2": fraction_to_dict(stack.wrap2.nav()),
        "effective_nav2": fraction_to_dict(stack.effective_nav_layer2()),
    }

    # 2. Layer-1 burn crank raises NAV_1 (and propagates multiplicatively into effective_nav2!)
    comp_before_b1 = stack.effective_nav_layer2()
    stack.burn_layer1_via_transfer_crank("alice", "bob", 20_000_000, fee_bps=500, cranker="carol")
    comp_after_b1 = stack.effective_nav_layer2()

    # 3. Layer-2 burn crank raises NAV_2 (and compounds multiplicatively with NAV_1!)
    stack.burn_layer2_via_transfer_crank("alice", "bob", 10_000_000, fee_bps=500, cranker="carol")
    comp_after_b2 = stack.effective_nav_layer2()

    # 4. Carol does an atomic 2-layer round-trip (`BASE -> w1 -> w2 -> w1 -> BASE`) -> zero free-money profit!
    carol_base_before = stack.wrap1.underlying_of("carol")
    rt_wrap = stack.wrap_base_to_layer2("carol", 50_000_000)
    rt_unwind = stack.redeem_layer2_to_base("carol", rt_wrap["w2_minted"])
    carol_base_after = stack.wrap1.underlying_of("carol")
    roundtrip_profit = carol_base_after - carol_base_before

    final_inv = stack.verify_stack_invariants(context="recursive_final")
    return {
        "experiment": "recursive_wrap",
        "layers": ["BASE", "w1BASE", "w2BASE"],
        "nav_after_bootstrap": nav_after_bootstrap,
        "effective_nav2_before_burns": fraction_to_dict(comp_before_b1),
        "effective_nav2_after_layer1_burn": fraction_to_dict(comp_after_b1),
        "effective_nav2_after_layer2_burn": fraction_to_dict(comp_after_b2),
        "multiplicative_compounding_verified": (comp_after_b2 > comp_after_b1 > comp_before_b1),
        "roundtrip_base_in": 50_000_000,
        "roundtrip_w1_minted": rt_wrap["w1_minted"],
        "roundtrip_w2_minted": rt_wrap["w2_minted"],
        "roundtrip_base_out": rt_unwind["base_out"],
        "roundtrip_non_dilutive_ok": roundtrip_profit <= 0,
        "roundtrip_delta_base": roundtrip_profit,
        "final_stack_invariants": final_inv,
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


def run_dutch_auction_calibration_experiment() -> dict[str, Any]:
    """Demonstrate linear slot decay + fast/slow/target self-calibration across multiple epochs."""
    wrapper = MonotonicShareWrapper(
        wrapper_id="dutch_calibration",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=1_000_000,
        dead_shares=1_000,
        initial_underlying_balances={"treasury": 500_000_000, "keeper": 500_000_000},
        auction=DutchFeeAuction(
            start_price_bps=15_000,
            floor_price_bps=5_000,
            duration_slots=100,
            target_fill_slots=50,
            ratchet_up_bps=12_000,
            ratchet_down_bps=8_500,
            epoch_start_slot=0,
        ),
    )
    wrapper.wrap("treasury", 100_000_000)
    wrapper.wrap("keeper", 100_000_000)

    # Sample decay curve during epoch 1 (slots 0, 25, 50, 75, 100, 120)
    decay_curve = [
        {"slot": s, "ask_bps": wrapper.auction.current_ask_bps(s)}
        for s in (0, 25, 50, 75, 100, 120)
    ]

    # Execute 4 epochs: fast (dt=20 -> up), fast (dt=15 -> up), slow (dt=80 -> down), exact target (dt=50 -> hold)
    schedule = [
        ("fast_fill_1", 20, 2_000_000),
        ("fast_fill_2", 15, 2_000_000),
        ("slow_fill_1", 80, 2_000_000),
        ("target_fill", 50, 2_000_000),
    ]
    epoch_results: list[dict[str, Any]] = []
    for label, dt, fee_amt in schedule:
        wrapper.deposit_external_fee_to_pot("treasury", fee_amt)
        fill_slot = wrapper.auction.epoch_start_slot + dt
        rec = wrapper.crank_dutch_auction_burn("keeper", fill_slot)
        epoch_results.append(
            {
                "label": label,
                "fill_slot": fill_slot,
                "elapsed_slots": dt,
                "ask_bps": rec["details"]["ask_bps"],
                "shares_burned": rec["details"]["shares_burned"],
                "calibration": rec["details"]["calibration"]["calibration"],
                "prev_start_price_bps": rec["details"]["calibration"]["prev_start_price_bps"],
                "next_start_price_bps": rec["details"]["calibration"]["next_start_price_bps"],
                "nav_after": rec["nav_after"],
            }
        )

    return {
        "experiment": "dutch_auction_calibration",
        "epoch1_decay_curve": decay_curve,
        "epochs": epoch_results,
        "final_invariants": wrapper.verify_invariants(context="dutch_final"),
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


def run_custom_sequence(
    *,
    min_initial_wrap: int = DEFAULT_MIN_INITIAL_WRAP,
    dead_shares: int = DEFAULT_DEAD_SHARES,
    initial_balances: dict[str, int] | None = None,
    operations: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Execute a caller-supplied deterministic operation sequence with invariant verification."""
    bals = initial_balances if initial_balances is not None else {"alice": 100_000_000, "bob": 100_000_000}
    wrapper = MonotonicShareWrapper(
        wrapper_id="custom_seq",
        underlying_asset="BASE",
        wrapped_asset="wBASE",
        min_initial_wrap=min_initial_wrap,
        dead_shares=dead_shares,
        initial_underlying_balances=bals,
    )
    results: list[dict[str, Any]] = []
    for step in operations or []:
        op = step.get("op")
        if op == "wrap":
            results.append(wrapper.wrap(str(step["actor"]), require_positive_int(step["amount"], "amount")))
        elif op == "redeem":
            results.append(wrapper.redeem(str(step["actor"]), require_positive_int(step["shares"], "shares")))
        elif op == "deposit_fee":
            results.append(wrapper.deposit_external_fee_to_pot(str(step["actor"]), require_positive_int(step["amount"], "amount")))
        elif op == "harvest":
            bounty = require_non_negative_int(step.get("caller_bounty_bps", 0), "caller_bounty_bps")
            results.append(wrapper.crank_harvest_fees_to_escrow(str(step["actor"]), caller_bounty_bps=bounty))
        elif op == "transfer_shares":
            fee_bps = require_non_negative_int(step.get("fee_bps", 0), "fee_bps")
            results.append(
                wrapper.transfer_shares(
                    str(step["actor"]),
                    str(step["recipient"]),
                    require_positive_int(step["shares"], "shares"),
                    fee_bps=fee_bps,
                )
            )
        elif op == "burn_queued":
            results.append(wrapper.crank_burn_queued_shares(str(step["actor"])))
        elif op == "dutch_burn":
            results.append(
                wrapper.crank_dutch_auction_burn(str(step["actor"]), require_non_negative_int(step["now_slot"], "now_slot"))
            )
        else:
            raise ValidationError(f"unsupported custom operation {op!r}")

    return {
        "experiment": "custom_sequence",
        "steps_executed": len(results),
        "steps": results,
        "final_snapshot": wrapper.snapshot(),
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


def run_full_audit() -> dict[str, Any]:
    """Run all four PR #694 verification experiments in one deterministic receipt."""
    exp_drain = run_erc4626_drain_comparison()
    exp_stress = run_conservation_stress_test(num_ops=120)
    exp_recursive = run_recursive_wrap_experiment()
    exp_dutch = run_dutch_auction_calibration_experiment()

    all_pass = (
        exp_drain["verdict"]["naive_vault_drained"]
        and exp_drain["verdict"]["hardened_wrapper_zero_victim_loss"]
        and exp_stress["all_steps_nav_monotonic"]
        and exp_stress["all_steps_reserve_conserved"]
        and exp_recursive["multiplicative_compounding_verified"]
        and exp_recursive["roundtrip_non_dilutive_ok"]
        and exp_dutch["final_invariants"]["ok"]
    )
    return {
        "audit": "pr694_monotonic_share_wrapper_full_audit",
        "all_verified": all_pass,
        "erc4626_drain_comparison": exp_drain,
        "conservation_stress": exp_stress,
        "recursive_wrap": exp_recursive,
        "dutch_auction_calibration": exp_dutch,
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }


# ---------------------------------------------------------------------------
# Mid-Thought Tool Adapter (Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>`)
# ---------------------------------------------------------------------------

TOKEN_WRAP_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "simulate_token_wrap",
            "description": (
                "Exact-integer PR #694 monotonic share-wrapper simulator & anti-ERC4626-drain "
                "verifier (zero floats). Supports actions: 'full_audit', 'erc4626_drain_comparison', "
                "'conservation_stress', 'recursive_wrap', 'dutch_auction_calibration', and 'custom_sequence'."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "full_audit",
                            "erc4626_drain_comparison",
                            "conservation_stress",
                            "recursive_wrap",
                            "dutch_auction_calibration",
                            "custom_sequence",
                        ],
                    },
                    "num_ops": {"type": "integer", "description": "Operations for conservation_stress (default 120)."},
                    "donation_amount": {"type": "integer", "description": "Donation size for erc4626_drain_comparison."},
                    "victim_deposit": {"type": "integer", "description": "Victim deposit for erc4626_drain_comparison."},
                    "min_initial_wrap": {"type": "integer", "description": "Bootstrap floor threshold."},
                    "dead_shares": {"type": "integer", "description": "Permanent dead-share lock on bootstrap."},
                    "initial_balances": {"type": "object", "description": "Account balances for custom_sequence."},
                    "operations": {"type": "array", "description": "Operation list for custom_sequence."},
                },
                "required": [],
            },
        },
    }
]


@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    dialect: str
    raw_span: tuple[int, int]


_ERGO_CALL_RE = re.compile(r"<ctrl3>(.*?)<ctrl4>", re.DOTALL)
_QWEN_CALL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([A-Za-z0-9_.-]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([A-Za-z0-9_.-]+)>(.*?)</parameter>", re.DOTALL)


def _coerce_xml_scalar(raw: str) -> Any:
    text = raw.strip()
    if text == "true":
        return True
    if text == "false":
        return False
    if re.fullmatch(r"-?[0-9]+", text):
        return int(text)
    if (text.startswith("{") and text.endswith("}")) or (text.startswith("[") and text.endswith("]")):
        parsed = json.loads(text)
        assert_no_floats_in_payload(parsed)
        return parsed
    return text


def parse_ergo_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse all Ergo `<ctrl3>{...}<ctrl4>` tool call blocks in `text`."""
    out: list[ParsedToolCall] = []
    for match in _ERGO_CALL_RE.finditer(text):
        body = match.group(1).strip()
        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            out.append(
                ParsedToolCall(
                    name="__parse_error__",
                    arguments={"error": f"invalid JSON in <ctrl3>: {exc}"},
                    dialect="ergo",
                    raw_span=match.span(),
                )
            )
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("name"), str):
            out.append(
                ParsedToolCall(
                    name="__parse_error__",
                    arguments={"error": "Ergo tool call payload must be JSON object with string 'name'"},
                    dialect="ergo",
                    raw_span=match.span(),
                )
            )
            continue
        args = payload.get("arguments", {})
        if not isinstance(args, dict):
            args = {"__invalid_arguments__": args}
        out.append(
            ParsedToolCall(
                name=payload["name"],
                arguments=args,
                dialect="ergo",
                raw_span=match.span(),
            )
        )
    return out


def parse_qwen_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse all Qwen `<tool_call>...</tool_call>` blocks (both JSON and XML forms)."""
    out: list[ParsedToolCall] = []
    for match in _QWEN_CALL_RE.finditer(text):
        body = match.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(body)
        if xml_m is not None:
            fn_name = xml_m.group(1).strip()
            inner = xml_m.group(2)
            args: dict[str, Any] = {}
            parse_err: str | None = None
            for pm in _QWEN_XML_PARAM_RE.finditer(inner):
                try:
                    args[pm.group(1).strip()] = _coerce_xml_scalar(pm.group(2))
                except (ValidationError, json.JSONDecodeError) as exc:
                    parse_err = str(exc)
                    break
            if parse_err is not None:
                out.append(
                    ParsedToolCall(
                        name="__parse_error__",
                        arguments={"error": parse_err},
                        dialect="qwen_xml",
                        raw_span=match.span(),
                    )
                )
            else:
                out.append(
                    ParsedToolCall(
                        name=fn_name,
                        arguments=args,
                        dialect="qwen_xml",
                        raw_span=match.span(),
                    )
                )
            continue

        try:
            payload = json.loads(body)
        except json.JSONDecodeError as exc:
            out.append(
                ParsedToolCall(
                    name="__parse_error__",
                    arguments={"error": f"invalid JSON in <tool_call>: {exc}"},
                    dialect="qwen_json",
                    raw_span=match.span(),
                )
            )
            continue
        if not isinstance(payload, dict) or not isinstance(payload.get("name"), str):
            out.append(
                ParsedToolCall(
                    name="__parse_error__",
                    arguments={"error": "Qwen tool_call JSON must be object with string 'name'"},
                    dialect="qwen_json",
                    raw_span=match.span(),
                )
            )
            continue
        args_obj = payload.get("arguments", {})
        if not isinstance(args_obj, dict):
            args_obj = {"__invalid_arguments__": args_obj}
        out.append(
            ParsedToolCall(
                name=payload["name"],
                arguments=args_obj,
                dialect="qwen_json",
                raw_span=match.span(),
            )
        )
    return out


def fit_tool_output(payload: dict[str, Any], max_chars: int = MAX_TOOL_OUTPUT_CHARS) -> str:
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    if len(encoded) <= max_chars:
        return encoded
    summary = {
        "truncated": True,
        "original_chars": len(encoded),
        "keys": sorted(payload.keys()),
        "accounting_disclosure": ACCOUNTING_DISCLOSURE,
    }
    return json.dumps(summary, separators=(",", ":"), sort_keys=True)


def format_ergo_tool_response(payload: dict[str, Any], *, inline_mid_thought: bool = False) -> str:
    body = fit_tool_output(payload)
    if inline_mid_thought:
        return f"<ctrl5>{body}<ctrl6>"
    return f"CodeExecutor<ctrl0>{body}<ctrl100>"


def format_qwen_tool_response(payload: dict[str, Any]) -> str:
    body = fit_tool_output(payload)
    return f"<tool_response>\n{body}\n</tool_response>"


class TokenWrapMidThoughtAdapter:
    """Mid-thought tool adapter exposing `simulate_token_wrap` to Ergo & Qwen runners."""

    def __init__(self) -> None:
        self.call_history: list[dict[str, Any]] = []

    def execute(self, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        raw_args = args if args is not None else {}
        try:
            if name == "__parse_error__":
                raise ToolRefusalError(str(raw_args.get("error", "malformed tool call")))
            if name != "simulate_token_wrap":
                raise ToolRefusalError(f"unknown tool {name!r}; allowed: ['simulate_token_wrap']")
            if not isinstance(raw_args, dict) or "__invalid_arguments__" in raw_args:
                raise ToolRefusalError("tool arguments must be a JSON object")
            assert_no_floats_in_payload(raw_args, "arguments")

            action = str(raw_args.get("action", "full_audit"))
            if action == "full_audit":
                result = run_full_audit()
            elif action == "erc4626_drain_comparison":
                result = run_erc4626_drain_comparison(
                    donation_amount=require_positive_int(raw_args.get("donation_amount", 100_000_000), "donation_amount"),
                    victim_deposit=require_positive_int(raw_args.get("victim_deposit", 100_000_000), "victim_deposit"),
                    min_initial_wrap=require_positive_int(
                        raw_args.get("min_initial_wrap", DEFAULT_MIN_INITIAL_WRAP), "min_initial_wrap"
                    ),
                    dead_shares=require_positive_int(
                        raw_args.get("dead_shares", DEFAULT_DEAD_SHARES), "dead_shares"
                    ),
                )
            elif action == "conservation_stress":
                result = run_conservation_stress_test(
                    num_ops=require_positive_int(raw_args.get("num_ops", 120), "num_ops"),
                    min_initial_wrap=require_positive_int(
                        raw_args.get("min_initial_wrap", DEFAULT_MIN_INITIAL_WRAP), "min_initial_wrap"
                    ),
                    dead_shares=require_non_negative_int(
                        raw_args.get("dead_shares", DEFAULT_DEAD_SHARES), "dead_shares"
                    ),
                )
            elif action == "recursive_wrap":
                result = run_recursive_wrap_experiment()
            elif action == "dutch_auction_calibration":
                result = run_dutch_auction_calibration_experiment()
            elif action == "custom_sequence":
                result = run_custom_sequence(
                    min_initial_wrap=require_positive_int(
                        raw_args.get("min_initial_wrap", DEFAULT_MIN_INITIAL_WRAP), "min_initial_wrap"
                    ),
                    dead_shares=require_non_negative_int(
                        raw_args.get("dead_shares", DEFAULT_DEAD_SHARES), "dead_shares"
                    ),
                    initial_balances=raw_args.get("initial_balances"),
                    operations=raw_args.get("operations"),
                )
            else:
                raise ToolRefusalError(f"unsupported simulate_token_wrap action {action!r}")

            self.call_history.append({"name": name, "arguments": raw_args, "ok": True})
            return result
        except (WrapperError, ToolRefusalError) as exc:
            err = {"error": str(exc), "tool": name}
            self.call_history.append({"name": name, "arguments": raw_args, "ok": False, "error": str(exc)})
            return err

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
        """Inject live tool responses directly after mid-thought calls."""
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


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact-integer PR #694 monotonic share-wrapper & anti-ERC4626-drain simulator."
    )
    sub = parser.add_subparsers(dest="cmd")

    sub.add_parser("audit", help="Run all 4 verification experiments.")

    p_erc = sub.add_parser("erc4626-experiment", help="Compare naive ERC-4626 vs hardened PR #694 wrapper.")
    p_erc.add_argument("--donation", type=int, default=100_000_000)
    p_erc.add_argument("--victim", type=int, default=100_000_000)
    p_erc.add_argument("--min-initial-wrap", type=int, default=DEFAULT_MIN_INITIAL_WRAP)
    p_erc.add_argument("--dead-shares", type=int, default=DEFAULT_DEAD_SHARES)

    p_stress = sub.add_parser("conservation-stress", help="Run N mixed operations verifying exact conservation.")
    p_stress.add_argument("--ops", type=int, default=120)

    sub.add_parser("recursive-wrap", help="Run 2-layer recursive wrap experiment (base -> wrap1 -> wrap2).")
    sub.add_parser("dutch-auction", help="Run self-calibrating Dutch fee auction experiment.")

    p_mt = sub.add_parser("mid-thought", help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> trace.")
    p_mt.add_argument("--text", required=True, help="Mid-thought trace text.")
    p_mt.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")
    p_mt.add_argument("--ergo-inline", action="store_true")

    ns = parser.parse_args(argv)
    cmd = ns.cmd or "audit"

    if cmd == "audit":
        out = run_full_audit()
    elif cmd == "erc4626-experiment":
        out = run_erc4626_drain_comparison(
            donation_amount=ns.donation,
            victim_deposit=ns.victim,
            min_initial_wrap=ns.min_initial_wrap,
            dead_shares=ns.dead_shares,
        )
    elif cmd == "conservation-stress":
        out = run_conservation_stress_test(num_ops=ns.ops)
    elif cmd == "recursive-wrap":
        out = run_recursive_wrap_experiment()
    elif cmd == "dutch-auction":
        out = run_dutch_auction_calibration_experiment()
    elif cmd == "mid-thought":
        adapter = TokenWrapMidThoughtAdapter()
        out = adapter.execute_mid_thought_trace(ns.text, dialect=ns.dialect, ergo_inline=ns.ergo_inline)
    else:
        raise ValidationError(f"unknown command {cmd!r}")

    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
