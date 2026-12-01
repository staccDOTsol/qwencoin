#!/usr/bin/env python3
"""EIP-8429 / Stale-Quote Shield & Anti-JIT AMM Hook Simulator.

Pure Python standard library implementation using 100% exact arbitrary-precision
integer / basis-point math (ZERO floating-point literals, divisions, or calls).

Mechanisms modeled:
  1. **Stale-Quote Shield (Oracle / Multi-Block TWAP Dynamic Fee)**:
     Compares pre-swap AMM spot price against an external reference oracle
     (with automatic fallback to an on-chain multi-block cumulative-price TWAP
     oracle, or blended mode). Computes the exact no-arbitrage break-even
     divergence `abs(ref - spot) * BPS_DENOM // max(ref, spot)` and levies a
     directional surcharge ONLY when (a) divergence exceeds `deadband_bps` AND
     (b) the swap trades in the stale-picking (LVR-extracting) direction.
     Aligned and pool-helping human swaps incur 0 bps stale surcharge.
  2. **EIP-8429 / `SlotReferenceFee` Quadratic Same-Slot Ratchet**:
     Maintains transient per-slot interaction state (`slot_call_count` and
     same-slot LP share accounting, reset automatically on slot advance).
     First interaction in any slot (`n = 0`) incurs EXACTLY `0 bps` extra fee;
     subsequent same-slot interactions escalate quadratically:
     `min(ratchet_max_bps, ratchet_step_bps * n * n)`.
     Same-slot JIT liquidity withdrawals (`remove_liquidity` burning shares
     minted in the same slot) incur the quadratic exit surcharge retained for
     remaining passive LPs; multi-block LPs exit at `0 bps`.
  3. **Benchmark Replay Suite (4 Scenarios)**:
     Compares an unprotected constant-product AMM against the shielded AMM on:
       - `casual_human_swap` (exact 0 bps extra fee, bit-identical output)
       - `stale_quote_latency_arb` (fixed replay + adaptive optimal-sizing bot)
       - `same_slot_jit_sandwich` (combined frontrun + JIT LP + victim + JIT exit + backrun)
       - `legitimate_multiblock_repricing` (12-block gradual drift, 0 bps ratchet, tight convergence)
  4. **Mid-Thought Tool Adapter (`simulate_stale_quote_shield`)**:
     Supports Amazon Ergo (`<ctrl3>..<ctrl4>` -> `CodeExecutor<ctrl0>..<ctrl100>`
     and inline `<ctrl5>..<ctrl6>`) and Qwen / Inkling (`<tool_call>` XML & JSON
     -> `<tool_response>`).

Note: This is a deterministic discrete-event simulation for mechanism-design
analysis. It makes no return promises and abstracts away gas fees, mempool
ordering auctions, and concentrated-liquidity tick mechanics.
"""
from __future__ import annotations

import argparse
import copy
import json
import math
import re
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Exact Integer Scale Constants & Strict Validation Helpers (ZERO floats!)
# ---------------------------------------------------------------------------

COIN: int = 100_000_000          # 10^8 atomic base/quote units per token
PRICE_SCALE: int = 100_000_000   # 10^8 quote units per 1.0 base token
BPS_DENOM: int = 10_000          # 1 bps = 0.01%; 10_000 bps = 100%
PPM_DENOM: int = 1_000_000       # 1 ppm = 0.01 bps

VALID_DIRECTIONS = ("quote_to_base", "base_to_quote")
VALID_FEE_MODES = ("retained", "extracted")
VALID_ORACLE_MODES = ("external_with_twap_fallback", "twap_only", "blended")
VALID_SCENARIOS = (
    "casual_human_swap",
    "stale_quote_latency_arb",
    "same_slot_jit_sandwich",
    "legitimate_multiblock_repricing",
)

METHODOLOGICAL_LIMITS: dict[str, Any] = {
    "purpose": (
        "Deterministic exact-integer mechanism-design simulator comparing an "
        "unprotected constant-product AMM against a Stale-Quote Shield + "
        "EIP-8429 SlotReferenceFee quadratic ratchet hook."
    ),
    "no_return_promises": (
        "Simulation outputs illustrate fee-capture and extraction mechanics "
        "under explicit synthetic replay assumptions; they are not financial "
        "advice and make zero guarantees regarding live LP returns or MEV immunity."
    ),
    "abstractions": [
        "Constant-product x*y=k reserves (no concentrated tick ranges).",
        "Zero gas or priority-fee costs modeled for attackers or honest users.",
        "External reference oracle assumed timely and unmanipulated at slot boundary.",
        "Single-pool isolation without cross-pool routing or off-chain RFQ competition.",
    ],
}


class ValidationError(ValueError):
    """Raised when inputs violate strict integer or domain invariants."""


def require_int(value: Any, name: str) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(
            f"{name} must be an exact int, got {type(value).__name__}: {value!r}"
        )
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


def div_ceil(num: int, den: int) -> int:
    """Exact integer ceiling division (supports signed `num`, requires `den > 0`)."""
    require_int(num, "num")
    require_positive_int(den, "den")
    return -((-num) // den)


def clamp_int(value: int, lo: int, hi: int) -> int:
    require_int(value, "value")
    require_int(lo, "lo")
    require_int(hi, "hi")
    if lo > hi:
        raise ValidationError(f"Invalid clamp bounds: {lo} > {hi}")
    if value < lo:
        return lo
    if value > hi:
        return hi
    return value


def format_units(amount: int, decimals: int = 8, trim: bool = True) -> str:
    """Format an exact scaled integer as a decimal string without using float."""
    require_int(amount, "amount")
    require_non_negative_int(decimals, "decimals")
    sign = "-" if amount < 0 else ""
    mag = -amount if amount < 0 else amount
    if decimals == 0:
        return f"{sign}{mag}"
    scale = 10 ** decimals
    whole = mag // scale
    frac = str(mag % scale).rjust(decimals, "0")
    if trim:
        frac = frac.rstrip("0")
        if not frac:
            return f"{sign}{whole}"
    return f"{sign}{whole}.{frac}"


def format_bps(bps: int) -> str:
    """Format integer basis points as percentage string (e.g. 347 -> '3.47%')."""
    require_int(bps, "bps")
    return f"{format_units(bps, decimals=2, trim=False)}%"


def mark_to_market_quote(base_units: int, quote_units: int, ref_price: int) -> int:
    """Exact floor mark-to-market value in quote units at `ref_price`."""
    require_int(base_units, "base_units")
    require_int(quote_units, "quote_units")
    require_positive_int(ref_price, "ref_price")
    # Symmetric floor toward 0 for negative balances? Standard floor:
    return quote_units + (base_units * ref_price) // PRICE_SCALE


def parse_strict_int_token(raw: Any, name: str) -> int:
    """Parse an exact int or base-10 integer string (strictly rejects floats/decimals)."""
    if isinstance(raw, bool):
        raise ValidationError(f"{name} must be an integer, got bool")
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str):
        s = raw.strip()
        if re.fullmatch(r"[+-]?[0-9]+", s):
            return int(s)
        raise ValidationError(f"{name} must be an integer string (no decimals/floats), got {raw!r}")
    raise ValidationError(f"{name} must be an exact int, got {type(raw).__name__}")


# ---------------------------------------------------------------------------
# Hook Configuration & Fee Breakdown Dataclasses
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HookConfig:
    """Configuration for the Stale-Quote Shield & EIP-8429 SlotReferenceFee Hook."""

    base_fee_bps: int = 30                # 0.30% baseline taker fee
    enable_stale_shield: bool = True      # Toggle (a) Stale-Quote Shield
    enable_slot_ratchet: bool = True      # Toggle (b) EIP-8429 Quadratic Same-Slot Ratchet
    deadband_bps: int = 10                # 0.10% aligned-market tolerance (0 stale surcharge)
    stale_slope_bps: int = 8_500          # 85.00% of excess break-even divergence captured
    stale_max_surcharge_bps: int = 2_500  # 25.00% cap on stale-quote surcharge
    ratchet_step_bps: int = 40            # 0.40% * n^2 quadratic same-slot surcharge
    ratchet_max_bps: int = 2_500          # 25.00% cap on quadratic slot ratchet
    max_total_fee_bps: int = 5_000        # 50.00% hard ceiling on combined total fee
    fee_mode: str = "retained"            # "retained" (LP reserves) or "extracted" (fee vault)
    oracle_mode: str = "external_with_twap_fallback"
    twap_window_slots: int = 12           # Multi-block TWAP window in slots
    blended_external_weight_bps: int = 7_500  # 75% external / 25% TWAP when oracle_mode == "blended"

    def __post_init__(self) -> None:
        require_non_negative_int(self.base_fee_bps, "base_fee_bps")
        require_non_negative_int(self.deadband_bps, "deadband_bps")
        require_non_negative_int(self.stale_slope_bps, "stale_slope_bps")
        require_non_negative_int(self.stale_max_surcharge_bps, "stale_max_surcharge_bps")
        require_non_negative_int(self.ratchet_step_bps, "ratchet_step_bps")
        require_non_negative_int(self.ratchet_max_bps, "ratchet_max_bps")
        require_positive_int(self.max_total_fee_bps, "max_total_fee_bps")
        require_positive_int(self.twap_window_slots, "twap_window_slots")
        require_non_negative_int(self.blended_external_weight_bps, "blended_external_weight_bps")
        if self.max_total_fee_bps >= BPS_DENOM:
            raise ValidationError("max_total_fee_bps must be < 10_000")
        if self.base_fee_bps > self.max_total_fee_bps:
            raise ValidationError("base_fee_bps must be <= max_total_fee_bps")
        if self.blended_external_weight_bps > BPS_DENOM:
            raise ValidationError("blended_external_weight_bps must be <= 10_000")
        if self.fee_mode not in VALID_FEE_MODES:
            raise ValidationError(f"fee_mode must be one of {VALID_FEE_MODES}, got {self.fee_mode!r}")
        if self.oracle_mode not in VALID_ORACLE_MODES:
            raise ValidationError(f"oracle_mode must be one of {VALID_ORACLE_MODES}, got {self.oracle_mode!r}")

    @classmethod
    def unprotected(cls, base_fee_bps: int = 30, fee_mode: str = "retained") -> "HookConfig":
        """Baseline constant-product AMM with zero dynamic hooks."""
        return cls(
            base_fee_bps=base_fee_bps,
            enable_stale_shield=False,
            enable_slot_ratchet=False,
            fee_mode=fee_mode,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "base_fee_bps": self.base_fee_bps,
            "enable_stale_shield": self.enable_stale_shield,
            "enable_slot_ratchet": self.enable_slot_ratchet,
            "deadband_bps": self.deadband_bps,
            "stale_slope_bps": self.stale_slope_bps,
            "stale_max_surcharge_bps": self.stale_max_surcharge_bps,
            "ratchet_step_bps": self.ratchet_step_bps,
            "ratchet_max_bps": self.ratchet_max_bps,
            "max_total_fee_bps": self.max_total_fee_bps,
            "fee_mode": self.fee_mode,
            "oracle_mode": self.oracle_mode,
            "twap_window_slots": self.twap_window_slots,
            "blended_external_weight_bps": self.blended_external_weight_bps,
        }


@dataclass(frozen=True)
class FeeQuote:
    """Exact integer breakdown of dynamic hook fees for a single swap."""

    slot: int
    slot_call_index: int
    direction: str
    spot_price: int
    twap_price: int
    external_reference_price: int | None
    effective_reference_price: int
    divergence_bps: int
    is_stale_picking_direction: bool
    base_fee_bps: int
    stale_surcharge_bps: int
    slot_ratchet_bps: int
    extra_fee_bps: int
    total_fee_bps: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot": self.slot,
            "slot_call_index": self.slot_call_index,
            "direction": self.direction,
            "spot_price": self.spot_price,
            "spot_price_display": format_units(self.spot_price),
            "twap_price": self.twap_price,
            "external_reference_price": self.external_reference_price,
            "effective_reference_price": self.effective_reference_price,
            "divergence_bps": self.divergence_bps,
            "is_stale_picking_direction": self.is_stale_picking_direction,
            "base_fee_bps": self.base_fee_bps,
            "stale_surcharge_bps": self.stale_surcharge_bps,
            "slot_ratchet_bps": self.slot_ratchet_bps,
            "extra_fee_bps": self.extra_fee_bps,
            "total_fee_bps": self.total_fee_bps,
        }


@dataclass(frozen=True)
class ActionReceipt:
    """Immutable audit receipt for every pool state transition."""

    step_index: int
    slot: int
    action: str
    actor: str
    label: str
    slot_call_index_before: int
    slot_call_index_after: int
    direction: str | None
    amount_in: int
    amount_out: int
    fee_amount_in: int
    base_fee_amount: int
    stale_fee_amount: int
    ratchet_fee_amount: int
    base_fee_bps: int
    stale_surcharge_bps: int
    slot_ratchet_bps: int
    extra_fee_bps: int
    total_fee_bps: int
    jit_exit_fee_bps: int
    jit_exit_fee_base: int
    jit_exit_fee_quote: int
    shares_delta: int
    spot_price_before: int
    spot_price_after: int
    twap_price: int
    external_reference_price: int | None
    k_before: int
    k_after: int
    k_non_decreasing: bool
    conservation_ok: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "step_index": self.step_index,
            "slot": self.slot,
            "action": self.action,
            "actor": self.actor,
            "label": self.label,
            "slot_call_index_before": self.slot_call_index_before,
            "slot_call_index_after": self.slot_call_index_after,
            "direction": self.direction,
            "amount_in": self.amount_in,
            "amount_out": self.amount_out,
            "fee_amount_in": self.fee_amount_in,
            "base_fee_amount": self.base_fee_amount,
            "stale_fee_amount": self.stale_fee_amount,
            "ratchet_fee_amount": self.ratchet_fee_amount,
            "base_fee_bps": self.base_fee_bps,
            "stale_surcharge_bps": self.stale_surcharge_bps,
            "slot_ratchet_bps": self.slot_ratchet_bps,
            "extra_fee_bps": self.extra_fee_bps,
            "total_fee_bps": self.total_fee_bps,
            "jit_exit_fee_bps": self.jit_exit_fee_bps,
            "jit_exit_fee_base": self.jit_exit_fee_base,
            "jit_exit_fee_quote": self.jit_exit_fee_quote,
            "shares_delta": self.shares_delta,
            "spot_price_before": self.spot_price_before,
            "spot_price_after": self.spot_price_after,
            "twap_price": self.twap_price,
            "external_reference_price": self.external_reference_price,
            "k_non_decreasing": self.k_non_decreasing,
            "conservation_ok": self.conservation_ok,
        }


# ---------------------------------------------------------------------------
# Pure Fee-Policy Math Functions (Exact Integer / BPS)
# ---------------------------------------------------------------------------


def compute_break_even_divergence_bps(spot_price: int, ref_price: int) -> int:
    """Exact no-arbitrage break-even fee in bps between `spot_price` and `ref_price`.

    - If `spot < ref` (buying BASE with QUOTE): break-even input fee is `(ref - spot) / ref`.
    - If `spot > ref` (selling BASE for QUOTE): break-even input fee is `(spot - ref) / spot`.
    In both cases: `abs(ref - spot) * BPS_DENOM // max(ref, spot)`, always in `[0, BPS_DENOM)`.
    """
    require_positive_int(spot_price, "spot_price")
    require_positive_int(ref_price, "ref_price")
    if spot_price == ref_price:
        return 0
    diff = ref_price - spot_price if ref_price > spot_price else spot_price - ref_price
    denom = ref_price if ref_price > spot_price else spot_price
    return (diff * BPS_DENOM) // denom


def is_stale_picking(direction: str, spot_price: int, ref_price: int) -> bool:
    """Return True iff `direction` exploits a stale AMM quote against `ref_price`.

    - `spot < ref`: AMM underprices BASE -> buying BASE (`quote_to_base`) is stale-picking.
    - `spot > ref`: AMM overprices BASE  -> selling BASE (`base_to_quote`) is stale-picking.
    - `spot == ref`: aligned -> False for both directions.
    """
    if direction not in VALID_DIRECTIONS:
        raise ValidationError(f"Invalid direction: {direction!r}")
    require_positive_int(spot_price, "spot_price")
    require_positive_int(ref_price, "ref_price")
    if spot_price < ref_price:
        return direction == "quote_to_base"
    if spot_price > ref_price:
        return direction == "base_to_quote"
    return False


def compute_slot_ratchet_bps(slot_call_index: int, config: HookConfig) -> int:
    """EIP-8429 `SlotReferenceFee` quadratic same-slot ratchet.

    `slot_call_index == 0` -> EXACTLY `0 bps`.
    `slot_call_index == n` -> `min(ratchet_max_bps, ratchet_step_bps * n * n)`.
    """
    require_non_negative_int(slot_call_index, "slot_call_index")
    if not config.enable_slot_ratchet or slot_call_index == 0:
        return 0
    raw = config.ratchet_step_bps * slot_call_index * slot_call_index
    return config.ratchet_max_bps if raw > config.ratchet_max_bps else raw


def split_fee_amount(
    fee_amount_in: int,
    base_bps: int,
    stale_bps: int,
    ratchet_bps: int,
    total_bps: int,
) -> tuple[int, int, int]:
    """Partition `fee_amount_in` into exact `(base, stale, ratchet)` sums with zero leak.

    Guarantees:
      - `base + stale + ratchet == fee_amount_in`
      - Any component with `0 bps` receives strictly `0` units.
    """
    require_non_negative_int(fee_amount_in, "fee_amount_in")
    if fee_amount_in == 0 or total_bps == 0:
        return (0, 0, 0)
    if stale_bps == 0 and ratchet_bps == 0:
        return (fee_amount_in, 0, 0)
    if ratchet_bps == 0:
        base_amt = (fee_amount_in * base_bps) // total_bps
        return (base_amt, fee_amount_in - base_amt, 0)
    if stale_bps == 0:
        base_amt = (fee_amount_in * base_bps) // total_bps
        return (base_amt, 0, fee_amount_in - base_amt)
    base_amt = (fee_amount_in * base_bps) // total_bps
    stale_amt = (fee_amount_in * stale_bps) // total_bps
    ratchet_amt = fee_amount_in - base_amt - stale_amt
    return (base_amt, stale_amt, ratchet_amt)


def compute_optimal_arb_swap(
    reserve_base: int,
    reserve_quote: int,
    ref_price: int,
    fee_bps: int,
) -> dict[str, Any]:
    """Exact closed-form (`math.isqrt`) + local-neighborhood optimal single-swap arb.

    Computes the exact integer swap `(direction, amount_in)` that maximizes
    mark-to-market quote profit against `ref_price` under constant fee `fee_bps`.
    """
    require_positive_int(reserve_base, "reserve_base")
    require_positive_int(reserve_quote, "reserve_quote")
    require_positive_int(ref_price, "ref_price")
    require_non_negative_int(fee_bps, "fee_bps")
    if fee_bps >= BPS_DENOM:
        return {"direction": None, "amount_in": 0, "amount_out": 0, "profit_quote": 0}

    spot = (reserve_quote * PRICE_SCALE) // reserve_base
    if spot == ref_price:
        return {"direction": None, "amount_in": 0, "amount_out": 0, "profit_quote": 0}

    gamma = BPS_DENOM - fee_bps
    if spot < ref_price:
        direction = "quote_to_base"
        r_in, r_out = reserve_quote, reserve_base
        radicand = (gamma * r_in * r_out * ref_price) // (BPS_DENOM * PRICE_SCALE)
    else:
        direction = "base_to_quote"
        r_in, r_out = reserve_base, reserve_quote
        radicand = (gamma * r_in * r_out * PRICE_SCALE) // (BPS_DENOM * ref_price)

    root = math.isqrt(radicand)
    if root <= r_in:
        return {"direction": direction, "amount_in": 0, "amount_out": 0, "profit_quote": 0}

    net_star = root - r_in
    dx_star = (net_star * BPS_DENOM) // gamma

    def _eval_dx(dx: int) -> tuple[int, int]:
        if dx <= 0:
            return (0, 0)
        fee = div_ceil(dx * fee_bps, BPS_DENOM) if fee_bps > 0 else 0
        net = dx - fee
        if net <= 0:
            return (0, -dx if direction == "quote_to_base" else -((dx * ref_price) // PRICE_SCALE))
        dy = (net * r_out) // (r_in + net)
        if direction == "quote_to_base":
            pnl = (dy * ref_price) // PRICE_SCALE - dx
        else:
            pnl = dy - (dx * ref_price) // PRICE_SCALE
        return (dy, pnl)

    best_dx = 0
    best_dy = 0
    best_pnl = 0
    # Check exact integer neighborhood around closed-form isqrt root
    lo = max(1, dx_star - 16)
    hi = dx_star + 16
    for cand in range(lo, hi + 1):
        dy, pnl = _eval_dx(cand)
        if pnl > best_pnl:
            best_dx = cand
            best_dy = dy
            best_pnl = pnl

    return {
        "direction": direction,
        "amount_in": best_dx,
        "amount_out": best_dy,
        "profit_quote": best_pnl,
    }


# ---------------------------------------------------------------------------
# Constant-Product AMM Pool with Stale-Quote Shield & EIP-8429 Hook
# ---------------------------------------------------------------------------


@dataclass
class ActorAccount:
    """Exact integer token ledger for a simulation participant."""

    base_balance: int
    quote_balance: int
    initial_base: int
    initial_quote: int


class ShieldedAMMPool:
    """Exact-integer constant-product AMM with Stale-Quote Shield & EIP-8429 Hook.

    Enforces exact global token conservation across all actor balances, active
    pool reserves, and extracted fee vaults at every single state transition.
    """

    def __init__(
        self,
        *,
        base_symbol: str = "ETH",
        quote_symbol: str = "USDC",
        initial_reserve_base: int,
        initial_reserve_quote: int,
        initial_slot: int = 0,
        config: HookConfig | None = None,
        initial_lp_actor: str = "passive_lp",
        actor_balances: dict[str, tuple[int, int]] | None = None,
    ) -> None:
        require_positive_int(initial_reserve_base, "initial_reserve_base")
        require_positive_int(initial_reserve_quote, "initial_reserve_quote")
        require_non_negative_int(initial_slot, "initial_slot")

        self.base_symbol = base_symbol
        self.quote_symbol = quote_symbol
        self.config = config if config is not None else HookConfig()
        self.initial_lp_actor = initial_lp_actor

        # Core AMM reserves & extracted fee vault
        self.reserve_base: int = initial_reserve_base
        self.reserve_quote: int = initial_reserve_quote
        self.fee_vault_base: int = 0
        self.fee_vault_quote: int = 0

        # Cumulative fee accounting (tracks both retained & extracted modes)
        self.fees_base_by_kind: dict[str, int] = {
            "base": 0,
            "stale": 0,
            "ratchet": 0,
            "jit_exit": 0,
        }
        self.fees_quote_by_kind: dict[str, int] = {
            "base": 0,
            "stale": 0,
            "ratchet": 0,
            "jit_exit": 0,
        }

        # LP share accounting (prior-slot vs same-slot transient tracking)
        initial_shares = math.isqrt(initial_reserve_base * initial_reserve_quote)
        require_positive_int(initial_shares, "initial_shares")
        self.total_shares: int = initial_shares
        self.prior_slot_shares: dict[str, int] = {initial_lp_actor: initial_shares}
        self.same_slot_shares: dict[str, int] = {}

        # Slot & multi-block TWAP oracle state
        self.initial_slot: int = initial_slot
        self.current_slot: int = initial_slot
        self.slot_call_count: int = 0
        self.price_cumulative: int = 0
        self.twap_observations: list[tuple[int, int]] = [(initial_slot, 0)]
        self.initial_spot_price: int = self.spot_price()
        self.external_reference_price: int | None = self.initial_spot_price

        # Actor balance ledgers (for exact end-to-end conservation verification)
        self.actors: dict[str, ActorAccount] = {}
        self.register_actor(initial_lp_actor, 0, 0)
        if actor_balances:
            for actor_id, (b_amt, q_amt) in actor_balances.items():
                self.register_actor(actor_id, b_amt, q_amt)

        # Immutable genesis supply invariants (pool reserves + all actor balances)
        self.total_base_supply: int = self.reserve_base + sum(
            a.base_balance for a in self.actors.values()
        )
        self.total_quote_supply: int = self.reserve_quote + sum(
            a.quote_balance for a in self.actors.values()
        )

        self.receipts: list[ActionReceipt] = []

    def register_actor(self, actor: str, base_balance: int, quote_balance: int) -> None:
        require_non_negative_int(base_balance, f"{actor}.base_balance")
        require_non_negative_int(quote_balance, f"{actor}.quote_balance")
        if actor in self.actors:
            acc = self.actors[actor]
            acc.base_balance += base_balance
            acc.quote_balance += quote_balance
            acc.initial_base += base_balance
            acc.initial_quote += quote_balance
        else:
            self.actors[actor] = ActorAccount(
                base_balance=base_balance,
                quote_balance=quote_balance,
                initial_base=base_balance,
                initial_quote=quote_balance,
            )
        if hasattr(self, "total_base_supply"):
            self.total_base_supply += base_balance
            self.total_quote_supply += quote_balance

    def spot_price(self) -> int:
        """Exact integer spot price: quote units per `PRICE_SCALE` base units."""
        return (self.reserve_quote * PRICE_SCALE) // self.reserve_base

    def invariant_k(self) -> int:
        return self.reserve_base * self.reserve_quote

    def actor_total_shares(self, actor: str) -> int:
        return self.prior_slot_shares.get(actor, 0) + self.same_slot_shares.get(actor, 0)

    def check_conservation(self) -> dict[str, Any]:
        """Verify exact global conservation of base, quote, and LP shares."""
        actor_base = sum(a.base_balance for a in self.actors.values())
        actor_quote = sum(a.quote_balance for a in self.actors.values())
        tracked_base = actor_base + self.reserve_base + self.fee_vault_base
        tracked_quote = actor_quote + self.reserve_quote + self.fee_vault_quote
        tracked_shares = sum(self.prior_slot_shares.values()) + sum(
            self.same_slot_shares.values()
        )
        base_ok = tracked_base == self.total_base_supply
        quote_ok = tracked_quote == self.total_quote_supply
        shares_ok = tracked_shares == self.total_shares
        return {
            "ok": base_ok and quote_ok and shares_ok,
            "base_ok": base_ok,
            "quote_ok": quote_ok,
            "shares_ok": shares_ok,
            "tracked_base": tracked_base,
            "expected_base": self.total_base_supply,
            "tracked_quote": tracked_quote,
            "expected_quote": self.total_quote_supply,
            "tracked_shares": tracked_shares,
            "expected_shares": self.total_shares,
        }

    def _cumulative_at_slot(self, target_slot: int) -> int:
        """Exact integer cumulative price at `target_slot` via piecewise-linear lookup."""
        obs = self.twap_observations
        if target_slot <= obs[0][0]:
            return obs[0][1]
        if target_slot >= obs[-1][0]:
            return obs[-1][1]
        # Binary search for bracketing observations obs[lo][0] <= target_slot <= obs[lo+1][0]
        lo, hi = 0, len(obs) - 1
        while lo + 1 < hi:
            mid = (lo + hi) // 2
            if obs[mid][0] <= target_slot:
                lo = mid
            else:
                hi = mid
        s0, c0 = obs[lo]
        s1, c1 = obs[lo + 1]
        if s0 == s1:
            return c0
        return c0 + ((c1 - c0) * (target_slot - s0)) // (s1 - s0)

    def twap_price(self, window_slots: int | None = None) -> int:
        """Exact integer multi-block TWAP over completed slots in `[slot - window, slot]`."""
        w = self.config.twap_window_slots if window_slots is None else require_positive_int(window_slots, "window_slots")
        if self.current_slot <= self.initial_slot:
            return self.initial_spot_price
        target_slot = self.current_slot - w
        if target_slot < self.initial_slot:
            target_slot = self.initial_slot
        span = self.current_slot - target_slot
        if span <= 0:
            return self.initial_spot_price
        c_start = self._cumulative_at_slot(target_slot)
        return (self.price_cumulative - c_start) // span

    def effective_reference_price(self, external_reference_price: int | None = None) -> int:
        """Resolve active reference oracle price per `config.oracle_mode`."""
        ext = (
            self.external_reference_price
            if external_reference_price is None
            else require_positive_int(external_reference_price, "external_reference_price")
        )
        twap = self.twap_price()
        if self.config.oracle_mode == "twap_only" or ext is None:
            return twap
        if self.config.oracle_mode == "blended":
            w_ext = self.config.blended_external_weight_bps
            w_twap = BPS_DENOM - w_ext
            return (ext * w_ext + twap * w_twap) // BPS_DENOM
        # Default: external_with_twap_fallback
        return ext

    def advance_slot(
        self,
        new_slot: int,
        external_reference_price: int | None = None,
    ) -> None:
        """Advance block/slot height, accumulate TWAP, and clear EIP-8429 transient state."""
        require_non_negative_int(new_slot, "new_slot")
        if new_slot < self.current_slot:
            raise ValidationError(f"Slot cannot move backward: {new_slot} < {self.current_slot}")
        if new_slot > self.current_slot:
            delta_slots = new_slot - self.current_slot
            closing_spot = self.spot_price()
            self.price_cumulative += closing_spot * delta_slots
            self.current_slot = new_slot
            self.twap_observations.append((new_slot, self.price_cumulative))
            # Clear EIP-8429 transient per-slot state
            self.slot_call_count = 0
            for actor, sh in self.same_slot_shares.items():
                if sh > 0:
                    self.prior_slot_shares[actor] = self.prior_slot_shares.get(actor, 0) + sh
            self.same_slot_shares.clear()
        if external_reference_price is not None:
            self.external_reference_price = require_positive_int(
                external_reference_price, "external_reference_price"
            )

    def set_external_reference_price(self, price: int | None) -> None:
        if price is None:
            self.external_reference_price = None
        else:
            self.external_reference_price = require_positive_int(price, "price")

    def quote_swap_fee(
        self,
        direction: str,
        external_reference_price: int | None = None,
    ) -> FeeQuote:
        """Compute exact integer fee breakdown for a swap in the current slot."""
        if direction not in VALID_DIRECTIONS:
            raise ValidationError(f"Invalid direction: {direction!r}")
        spot = self.spot_price()
        twap = self.twap_price()
        ext = (
            self.external_reference_price
            if external_reference_price is None
            else require_positive_int(external_reference_price, "external_reference_price")
        )
        ref = self.effective_reference_price(ext)
        div_bps = compute_break_even_divergence_bps(spot, ref)
        picking = is_stale_picking(direction, spot, ref)

        raw_stale_bps = 0
        if self.config.enable_stale_shield and picking and div_bps > self.config.deadband_bps:
            excess_bps = div_bps - self.config.deadband_bps
            scaled = (excess_bps * self.config.stale_slope_bps) // BPS_DENOM
            raw_stale_bps = (
                self.config.stale_max_surcharge_bps
                if scaled > self.config.stale_max_surcharge_bps
                else scaled
            )

        raw_ratchet_bps = compute_slot_ratchet_bps(self.slot_call_count, self.config)

        # Enforce hard total cap while preserving exact component additivity
        base_bps = self.config.base_fee_bps
        raw_total = base_bps + raw_stale_bps + raw_ratchet_bps
        total_bps = (
            self.config.max_total_fee_bps
            if raw_total > self.config.max_total_fee_bps
            else raw_total
        )
        eff_base = base_bps if base_bps <= total_bps else total_bps
        rem = total_bps - eff_base
        eff_stale = raw_stale_bps if raw_stale_bps <= rem else rem
        eff_ratchet = rem - eff_stale
        extra_bps = eff_stale + eff_ratchet

        return FeeQuote(
            slot=self.current_slot,
            slot_call_index=self.slot_call_count,
            direction=direction,
            spot_price=spot,
            twap_price=twap,
            external_reference_price=ext,
            effective_reference_price=ref,
            divergence_bps=div_bps,
            is_stale_picking_direction=picking,
            base_fee_bps=eff_base,
            stale_surcharge_bps=eff_stale,
            slot_ratchet_bps=eff_ratchet,
            extra_fee_bps=extra_bps,
            total_fee_bps=total_bps,
        )

    def swap(
        self,
        *,
        actor: str,
        direction: str,
        amount_in: int,
        label: str = "",
        external_reference_price: int | None = None,
    ) -> ActionReceipt:
        """Execute an exact-integer swap with Stale-Quote Shield & SlotReferenceFee hook."""
        require_positive_int(amount_in, "amount_in")
        if actor not in self.actors:
            raise ValidationError(f"Unknown actor: {actor!r}")
        if direction not in VALID_DIRECTIONS:
            raise ValidationError(f"Invalid direction: {direction!r}")

        acc = self.actors[actor]
        if direction == "quote_to_base":
            if acc.quote_balance < amount_in:
                raise ValidationError(
                    f"Actor {actor!r} insufficient quote balance: {acc.quote_balance} < {amount_in}"
                )
        else:
            if acc.base_balance < amount_in:
                raise ValidationError(
                    f"Actor {actor!r} insufficient base balance: {acc.base_balance} < {amount_in}"
                )

        fq = self.quote_swap_fee(direction, external_reference_price=external_reference_price)
        k_before = self.invariant_k()
        spot_before = fq.spot_price
        call_idx_before = self.slot_call_count

        fee_amount_in = (
            div_ceil(amount_in * fq.total_fee_bps, BPS_DENOM)
            if fq.total_fee_bps > 0
            else 0
        )
        if fee_amount_in > amount_in:
            fee_amount_in = amount_in
        net_in = amount_in - fee_amount_in
        base_fee_amt, stale_fee_amt, ratchet_fee_amt = split_fee_amount(
            fee_amount_in,
            fq.base_fee_bps,
            fq.stale_surcharge_bps,
            fq.slot_ratchet_bps,
            fq.total_fee_bps,
        )

        if direction == "quote_to_base":
            amount_out = (net_in * self.reserve_base) // (self.reserve_quote + net_in)
            acc.quote_balance -= amount_in
            acc.base_balance += amount_out
            if self.config.fee_mode == "retained":
                self.reserve_quote += amount_in
            else:
                self.reserve_quote += net_in
                self.fee_vault_quote += fee_amount_in
            self.reserve_base -= amount_out
            self.fees_quote_by_kind["base"] += base_fee_amt
            self.fees_quote_by_kind["stale"] += stale_fee_amt
            self.fees_quote_by_kind["ratchet"] += ratchet_fee_amt
        else:
            amount_out = (net_in * self.reserve_quote) // (self.reserve_base + net_in)
            acc.base_balance -= amount_in
            acc.quote_balance += amount_out
            if self.config.fee_mode == "retained":
                self.reserve_base += amount_in
            else:
                self.reserve_base += net_in
                self.fee_vault_base += fee_amount_in
            self.reserve_quote -= amount_out
            self.fees_base_by_kind["base"] += base_fee_amt
            self.fees_base_by_kind["stale"] += stale_fee_amt
            self.fees_base_by_kind["ratchet"] += ratchet_fee_amt

        self.slot_call_count += 1
        k_after = self.invariant_k()
        spot_after = self.spot_price()
        cons = self.check_conservation()

        receipt = ActionReceipt(
            step_index=len(self.receipts),
            slot=self.current_slot,
            action="swap",
            actor=actor,
            label=label or f"swap_{direction}",
            slot_call_index_before=call_idx_before,
            slot_call_index_after=self.slot_call_count,
            direction=direction,
            amount_in=amount_in,
            amount_out=amount_out,
            fee_amount_in=fee_amount_in,
            base_fee_amount=base_fee_amt,
            stale_fee_amount=stale_fee_amt,
            ratchet_fee_amount=ratchet_fee_amt,
            base_fee_bps=fq.base_fee_bps,
            stale_surcharge_bps=fq.stale_surcharge_bps,
            slot_ratchet_bps=fq.slot_ratchet_bps,
            extra_fee_bps=fq.extra_fee_bps,
            total_fee_bps=fq.total_fee_bps,
            jit_exit_fee_bps=0,
            jit_exit_fee_base=0,
            jit_exit_fee_quote=0,
            shares_delta=0,
            spot_price_before=spot_before,
            spot_price_after=spot_after,
            twap_price=fq.twap_price,
            external_reference_price=fq.external_reference_price,
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=k_after >= k_before,
            conservation_ok=cons["ok"],
        )
        self.receipts.append(receipt)
        return receipt

    def add_liquidity(
        self,
        *,
        actor: str,
        max_base: int,
        max_quote: int,
        label: str = "",
    ) -> ActionReceipt:
        """Deposit proportional liquidity, tagging newly minted shares as same-slot."""
        require_positive_int(max_base, "max_base")
        require_positive_int(max_quote, "max_quote")
        if actor not in self.actors:
            raise ValidationError(f"Unknown actor: {actor!r}")

        acc = self.actors[actor]
        if acc.base_balance < max_base or acc.quote_balance < max_quote:
            raise ValidationError(f"Actor {actor!r} insufficient balance for add_liquidity")

        k_before = self.invariant_k()
        spot_before = self.spot_price()
        call_idx_before = self.slot_call_count

        shares_from_base = (max_base * self.total_shares) // self.reserve_base
        shares_from_quote = (max_quote * self.total_shares) // self.reserve_quote
        shares_minted = (
            shares_from_base if shares_from_base <= shares_from_quote else shares_from_quote
        )
        if shares_minted <= 0:
            raise ValidationError("Deposit too small to mint >= 1 LP share")

        # Round required deposits UP so existing LPs are never diluted
        used_base = div_ceil(shares_minted * self.reserve_base, self.total_shares)
        used_quote = div_ceil(shares_minted * self.reserve_quote, self.total_shares)

        acc.base_balance -= used_base
        acc.quote_balance -= used_quote
        self.reserve_base += used_base
        self.reserve_quote += used_quote
        self.total_shares += shares_minted
        self.same_slot_shares[actor] = self.same_slot_shares.get(actor, 0) + shares_minted

        self.slot_call_count += 1
        k_after = self.invariant_k()
        spot_after = self.spot_price()
        cons = self.check_conservation()

        receipt = ActionReceipt(
            step_index=len(self.receipts),
            slot=self.current_slot,
            action="add_liquidity",
            actor=actor,
            label=label or "add_liquidity",
            slot_call_index_before=call_idx_before,
            slot_call_index_after=self.slot_call_count,
            direction=None,
            amount_in=used_quote,
            amount_out=used_base,
            fee_amount_in=0,
            base_fee_amount=0,
            stale_fee_amount=0,
            ratchet_fee_amount=0,
            base_fee_bps=0,
            stale_surcharge_bps=0,
            slot_ratchet_bps=0,
            extra_fee_bps=0,
            total_fee_bps=0,
            jit_exit_fee_bps=0,
            jit_exit_fee_base=0,
            jit_exit_fee_quote=0,
            shares_delta=shares_minted,
            spot_price_before=spot_before,
            spot_price_after=spot_after,
            twap_price=self.twap_price(),
            external_reference_price=self.external_reference_price,
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=k_after >= k_before,
            conservation_ok=cons["ok"],
        )
        self.receipts.append(receipt)
        return receipt

    def remove_liquidity(
        self,
        *,
        actor: str,
        shares_to_burn: int | None = None,
        label: str = "",
    ) -> ActionReceipt:
        """Burn LP shares; levies EIP-8429 quadratic exit surcharge on same-slot JIT shares."""
        if actor not in self.actors:
            raise ValidationError(f"Unknown actor: {actor!r}")
        total_owned = self.actor_total_shares(actor)
        burn = total_owned if shares_to_burn is None else require_positive_int(shares_to_burn, "shares_to_burn")
        if burn > total_owned:
            raise ValidationError(f"Actor {actor!r} owns {total_owned} shares, cannot burn {burn}")
        if burn >= self.total_shares:
            raise ValidationError("Cannot burn 100% of total pool shares (pool must stay initialized)")

        acc = self.actors[actor]
        k_before = self.invariant_k()
        spot_before = self.spot_price()
        call_idx_before = self.slot_call_count

        gross_base = (self.reserve_base * burn) // self.total_shares
        gross_quote = (self.reserve_quote * burn) // self.total_shares

        # LIFO against same-slot shares to prevent JIT fee sniping
        actor_same = self.same_slot_shares.get(actor, 0)
        jit_burned = burn if burn <= actor_same else actor_same
        prior_burned = burn - jit_burned

        jit_exit_fee_bps = 0
        exit_fee_base = 0
        exit_fee_quote = 0
        if jit_burned > 0 and self.config.enable_slot_ratchet:
            ratchet_bps = compute_slot_ratchet_bps(self.slot_call_count, self.config)
            if ratchet_bps > 0:
                scaled_jit = div_ceil(ratchet_bps * jit_burned, burn)
                jit_exit_fee_bps = (
                    self.config.ratchet_max_bps
                    if scaled_jit > self.config.ratchet_max_bps
                    else scaled_jit
                )
                exit_fee_base = div_ceil(gross_base * jit_exit_fee_bps, BPS_DENOM)
                exit_fee_quote = div_ceil(gross_quote * jit_exit_fee_bps, BPS_DENOM)
                if exit_fee_base > gross_base:
                    exit_fee_base = gross_base
                if exit_fee_quote > gross_quote:
                    exit_fee_quote = gross_quote

        net_base = gross_base - exit_fee_base
        net_quote = gross_quote - exit_fee_quote

        # Update balances, reserves, and share registry
        acc.base_balance += net_base
        acc.quote_balance += net_quote
        if self.config.fee_mode == "retained":
            self.reserve_base -= net_base
            self.reserve_quote -= net_quote
        else:
            self.reserve_base -= gross_base
            self.reserve_quote -= gross_quote
            self.fee_vault_base += exit_fee_base
            self.fee_vault_quote += exit_fee_quote

        self.fees_base_by_kind["jit_exit"] += exit_fee_base
        self.fees_quote_by_kind["jit_exit"] += exit_fee_quote

        self.same_slot_shares[actor] = actor_same - jit_burned
        if self.same_slot_shares[actor] == 0:
            self.same_slot_shares.pop(actor, None)
        if prior_burned > 0:
            self.prior_slot_shares[actor] = self.prior_slot_shares.get(actor, 0) - prior_burned
            if self.prior_slot_shares[actor] == 0:
                self.prior_slot_shares.pop(actor, None)
        self.total_shares -= burn

        self.slot_call_count += 1
        k_after = self.invariant_k()
        spot_after = self.spot_price()
        cons = self.check_conservation()

        receipt = ActionReceipt(
            step_index=len(self.receipts),
            slot=self.current_slot,
            action="remove_liquidity",
            actor=actor,
            label=label or "remove_liquidity",
            slot_call_index_before=call_idx_before,
            slot_call_index_after=self.slot_call_count,
            direction=None,
            amount_in=burn,
            amount_out=net_quote,
            fee_amount_in=0,
            base_fee_amount=0,
            stale_fee_amount=0,
            ratchet_fee_amount=0,
            base_fee_bps=0,
            stale_surcharge_bps=0,
            slot_ratchet_bps=jit_exit_fee_bps,
            extra_fee_bps=jit_exit_fee_bps,
            total_fee_bps=jit_exit_fee_bps,
            jit_exit_fee_bps=jit_exit_fee_bps,
            jit_exit_fee_base=exit_fee_base,
            jit_exit_fee_quote=exit_fee_quote,
            shares_delta=-burn,
            spot_price_before=spot_before,
            spot_price_after=spot_after,
            twap_price=self.twap_price(),
            external_reference_price=self.external_reference_price,
            k_before=k_before,
            k_after=k_after,
            k_non_decreasing=True,  # Liquidity removal shrinks k proportionally by design
            conservation_ok=cons["ok"],
        )
        self.receipts.append(receipt)
        return receipt

    def actor_claim_on_pool(self, actor: str) -> tuple[int, int]:
        """Actor's pro-rata claim on pool reserves + extracted fee vault."""
        sh = self.actor_total_shares(actor)
        if sh == 0 or self.total_shares == 0:
            return (0, 0)
        claim_base = ((self.reserve_base + self.fee_vault_base) * sh) // self.total_shares
        claim_quote = ((self.reserve_quote + self.fee_vault_quote) * sh) // self.total_shares
        return (claim_base, claim_quote)

    def actor_pnl_quote(
        self,
        actor: str,
        ref_price: int,
        initial_pool_base: int = 0,
        initial_pool_quote: int = 0,
    ) -> dict[str, int]:
        """Mark-to-market actor wealth & PnL vs HODL at `ref_price`."""
        acc = self.actors[actor]
        claim_b, claim_q = self.actor_claim_on_pool(actor)
        final_b = acc.base_balance + claim_b
        final_q = acc.quote_balance + claim_q
        hodl_b = acc.initial_base + initial_pool_base
        hodl_q = acc.initial_quote + initial_pool_quote
        final_val = mark_to_market_quote(final_b, final_q, ref_price)
        hodl_val = mark_to_market_quote(hodl_b, hodl_q, ref_price)
        return {
            "final_base": final_b,
            "final_quote": final_q,
            "final_value_quote": final_val,
            "hodl_value_quote": hodl_val,
            "pnl_vs_hodl_quote": final_val - hodl_val,
        }


# ---------------------------------------------------------------------------
# Replay Engine & 4 Canonical Benchmark Scenarios
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReplayEvent:
    """Single deterministic event in a scenario replay script."""

    slot: int
    action: str  # "advance_slot", "swap", "add_liquidity", "remove_liquidity"
    actor: str = ""
    label: str = ""
    external_reference_price: int | None = None
    direction: str | None = None
    amount_in: int = 0
    amount_in_from_step: int | None = None  # Reuse exact `amount_out` from an earlier receipt
    max_base: int = 0
    max_quote: int = 0
    pool_fraction_bps: int | None = None    # Deposit exact fraction of current pool reserves
    shares_to_burn: int | None = None       # None -> burn all actor shares


def run_replay(
    *,
    initial_reserve_base: int,
    initial_reserve_quote: int,
    initial_slot: int,
    actor_balances: dict[str, tuple[int, int]],
    events: list[ReplayEvent],
    config: HookConfig,
) -> dict[str, Any]:
    """Execute a deterministic replay on a fresh `ShieldedAMMPool` and return metrics."""
    pool = ShieldedAMMPool(
        initial_reserve_base=initial_reserve_base,
        initial_reserve_quote=initial_reserve_quote,
        initial_slot=initial_slot,
        config=config,
        actor_balances=actor_balances,
    )

    for ev in events:
        if ev.slot > pool.current_slot or ev.action == "advance_slot":
            pool.advance_slot(ev.slot, external_reference_price=ev.external_reference_price)
            if ev.action == "advance_slot":
                continue
        elif ev.external_reference_price is not None:
            pool.set_external_reference_price(ev.external_reference_price)

        if ev.action == "swap":
            amt = (
                pool.receipts[ev.amount_in_from_step].amount_out
                if ev.amount_in_from_step is not None
                else ev.amount_in
            )
            pool.swap(
                actor=ev.actor,
                direction=ev.direction or "quote_to_base",
                amount_in=amt,
                label=ev.label,
                external_reference_price=ev.external_reference_price,
            )
        elif ev.action == "add_liquidity":
            if ev.pool_fraction_bps is not None:
                require_positive_int(ev.pool_fraction_bps, "pool_fraction_bps")
                dep_base = div_ceil(pool.reserve_base * ev.pool_fraction_bps, BPS_DENOM)
                dep_quote = div_ceil(pool.reserve_quote * ev.pool_fraction_bps, BPS_DENOM)
            else:
                dep_base = ev.max_base
                dep_quote = ev.max_quote
            pool.add_liquidity(
                actor=ev.actor,
                max_base=dep_base,
                max_quote=dep_quote,
                label=ev.label,
            )
        elif ev.action == "remove_liquidity":
            pool.remove_liquidity(
                actor=ev.actor,
                shares_to_burn=ev.shares_to_burn,
                label=ev.label,
            )
        else:
            raise ValidationError(f"Unsupported replay action: {ev.action!r}")

    final_ref = pool.external_reference_price or pool.spot_price()
    final_spot = pool.spot_price()
    cons = pool.check_conservation()

    actor_summaries: dict[str, dict[str, int]] = {}
    for actor_id in pool.actors:
        init_pb = initial_reserve_base if actor_id == pool.initial_lp_actor else 0
        init_pq = initial_reserve_quote if actor_id == pool.initial_lp_actor else 0
        actor_summaries[actor_id] = pool.actor_pnl_quote(
            actor_id,
            final_ref,
            initial_pool_base=init_pb,
            initial_pool_quote=init_pq,
        )

    swap_receipts = [r for r in pool.receipts if r.action == "swap"]
    total_extra_fee_bps_sum = sum(r.extra_fee_bps for r in swap_receipts)
    avg_extra_fee_bps = (
        total_extra_fee_bps_sum // len(swap_receipts) if swap_receipts else 0
    )
    max_total_fee_bps = max((r.total_fee_bps for r in pool.receipts), default=0)
    total_fees_quote_equiv = (
        sum(pool.fees_quote_by_kind.values())
        + (sum(pool.fees_base_by_kind.values()) * final_ref) // PRICE_SCALE
    )
    extra_fees_quote_equiv = (
        pool.fees_quote_by_kind["stale"]
        + pool.fees_quote_by_kind["ratchet"]
        + pool.fees_quote_by_kind["jit_exit"]
        + (
            (
                pool.fees_base_by_kind["stale"]
                + pool.fees_base_by_kind["ratchet"]
                + pool.fees_base_by_kind["jit_exit"]
            )
            * final_ref
        )
        // PRICE_SCALE
    )

    all_k_ok = all(r.k_non_decreasing for r in pool.receipts)
    all_cons_ok = cons["ok"] and all(r.conservation_ok for r in pool.receipts)

    return {
        "config": config.to_dict(),
        "final_slot": pool.current_slot,
        "final_reserve_base": pool.reserve_base,
        "final_reserve_quote": pool.reserve_quote,
        "fee_vault_base": pool.fee_vault_base,
        "fee_vault_quote": pool.fee_vault_quote,
        "final_spot_price": final_spot,
        "final_spot_price_display": format_units(final_spot),
        "final_twap_price": pool.twap_price(),
        "final_reference_price": final_ref,
        "final_reference_price_display": format_units(final_ref),
        "final_tracking_error_bps": compute_break_even_divergence_bps(final_spot, final_ref),
        "swap_count": len(swap_receipts),
        "avg_swap_extra_fee_bps": avg_extra_fee_bps,
        "max_action_total_fee_bps": max_total_fee_bps,
        "fees_base_by_kind": copy.deepcopy(pool.fees_base_by_kind),
        "fees_quote_by_kind": copy.deepcopy(pool.fees_quote_by_kind),
        "total_fees_quote_equiv": total_fees_quote_equiv,
        "extra_fees_quote_equiv": extra_fees_quote_equiv,
        "actors": actor_summaries,
        "invariants": {
            "conservation_ok": all_cons_ok,
            "k_non_decreasing_all_swaps": all_k_ok,
            "conservation_detail": cons,
        },
        "receipts": [r.to_dict() for r in pool.receipts],
    }


def _build_scenario_spec(scenario: str) -> dict[str, Any]:
    """Build deterministic initial reserves, balances, and replay script for each scenario."""
    init_base = 1_000 * COIN         # 1,000 ETH
    init_quote = 2_000_000 * COIN    # 2,000,000 USDC (spot = 2,000.00 USDC/ETH)
    base_price = 2_000 * PRICE_SCALE

    if scenario == "casual_human_swap":
        return {
            "scenario": scenario,
            "description": (
                "Single casual human swap on an aligned pool (spot == reference, "
                "first call in slot). Verifies exact 0 bps extra fee and bit-identical execution."
            ),
            "initial_reserve_base": init_base,
            "initial_reserve_quote": init_quote,
            "initial_slot": 0,
            "actor_balances": {
                "human_trader": (50 * COIN, 100_000 * COIN),
            },
            "events": [
                ReplayEvent(
                    slot=10,
                    action="swap",
                    actor="human_trader",
                    label="casual_human_buy_eth",
                    external_reference_price=base_price,
                    direction="quote_to_base",
                    amount_in=10_000 * COIN,
                ),
            ],
            "primary_attacker": None,
        }

    if scenario == "stale_quote_latency_arb":
        # External reference jumps +400 bps (2,000 -> 2,080 USDC/ETH) in 1 slot while AMM is stale.
        shocked_ref = 2_080 * PRICE_SCALE
        # Compute exact optimal sweep size on unprotected 30 bps AMM
        opt_unprot = compute_optimal_arb_swap(init_base, init_quote, shocked_ref, 30)
        return {
            "scenario": scenario,
            "description": (
                "Sudden +400 bps external oracle jump (2,000 -> 2,080 USDC/ETH) while AMM spot "
                "remains stale at 2,000. Benchmarks fixed-size optimal-unprotected sweep AND "
                "shield-aware adaptive optimal arb sizing."
            ),
            "initial_reserve_base": init_base,
            "initial_reserve_quote": init_quote,
            "initial_slot": 0,
            "actor_balances": {
                "arb_bot": (500 * COIN, 500_000 * COIN),
            },
            "events": [
                ReplayEvent(
                    slot=12,
                    action="swap",
                    actor="arb_bot",
                    label="stale_quote_arb_sweep",
                    external_reference_price=shocked_ref,
                    direction="quote_to_base",
                    amount_in=opt_unprot["amount_in"],
                ),
            ],
            "primary_attacker": "arb_bot",
            "shocked_ref": shocked_ref,
        }

    if scenario == "same_slot_jit_sandwich":
        # All 5 interactions occur inside slot 15:
        #   n=0: bot frontrun swap (120,000 USDC -> ETH)
        #   n=1: bot same-slot JIT add_liquidity (50% of current pool reserves)
        #   n=2: victim swap (250,000 USDC -> ETH)
        #   n=3: bot same-slot JIT remove_liquidity (yanks all JIT shares + sniped fee share)
        #   n=4: bot backrun swap (sells exact frontrun ETH back to USDC)
        return {
            "scenario": scenario,
            "description": (
                "Same-slot combined MEV sandwich + JIT liquidity snipe inside slot 15: "
                "frontrun -> JIT LP add -> victim swap -> JIT LP exit -> backrun swap."
            ),
            "initial_reserve_base": init_base,
            "initial_reserve_quote": init_quote,
            "initial_slot": 0,
            "actor_balances": {
                "jit_bot": (2_000 * COIN, 4_000_000 * COIN),
                "victim": (100 * COIN, 500_000 * COIN),
            },
            "events": [
                ReplayEvent(
                    slot=15,
                    action="swap",
                    actor="jit_bot",
                    label="bot_frontrun_buy",
                    external_reference_price=base_price,
                    direction="quote_to_base",
                    amount_in=120_000 * COIN,
                ),
                ReplayEvent(
                    slot=15,
                    action="add_liquidity",
                    actor="jit_bot",
                    label="bot_jit_lp_add",
                    pool_fraction_bps=5_000,  # 50% of current pool depth
                ),
                ReplayEvent(
                    slot=15,
                    action="swap",
                    actor="victim",
                    label="victim_buy_eth",
                    direction="quote_to_base",
                    amount_in=250_000 * COIN,
                ),
                ReplayEvent(
                    slot=15,
                    action="remove_liquidity",
                    actor="jit_bot",
                    label="bot_jit_lp_remove",
                    shares_to_burn=None,  # burn all bot JIT shares in same slot
                ),
                ReplayEvent(
                    slot=15,
                    action="swap",
                    actor="jit_bot",
                    label="bot_backrun_sell",
                    direction="base_to_quote",
                    amount_in_from_step=0,  # exact ETH bought in frontrun
                ),
            ],
            "primary_attacker": "jit_bot",
        }

    if scenario == "legitimate_multiblock_repricing":
        # 12 consecutive blocks (slots 21..32): external price drifts +20 bps/block
        # (cumulative +242 bps), with 1 organic rebalancing swap per block (n=0 each slot).
        events: list[ReplayEvent] = []
        ref = base_price
        for i in range(1, 13):
            ref = (ref * 10_020) // BPS_DENOM
            events.append(
                ReplayEvent(
                    slot=20 + i,
                    action="swap",
                    actor="rebalancer",
                    label=f"reprice_block_{i}",
                    external_reference_price=ref,
                    direction="quote_to_base",
                    amount_in=2_000 * COIN,
                )
            )
        return {
            "scenario": scenario,
            "description": (
                "Legitimate 12-block gradual market repricing (+20 bps/block, +242 bps cumulative) "
                "with 1 swap per block. Verifies 0 bps slot ratchet on every block and smooth tracking."
            ),
            "initial_reserve_base": init_base,
            "initial_reserve_quote": init_quote,
            "initial_slot": 20,
            "actor_balances": {
                "rebalancer": (100 * COIN, 200_000 * COIN),
            },
            "events": events,
            "primary_attacker": None,
        }

    raise ValidationError(f"Unknown scenario {scenario!r}; expected one of {VALID_SCENARIOS}")


def benchmark_scenario(
    scenario: str,
    shield_config: HookConfig | None = None,
) -> dict[str, Any]:
    """Compare unprotected constant-product AMM vs shielded AMM on one canonical scenario."""
    spec = _build_scenario_spec(scenario)
    s_cfg = shield_config if shield_config is not None else HookConfig()
    u_cfg = HookConfig.unprotected(base_fee_bps=s_cfg.base_fee_bps, fee_mode=s_cfg.fee_mode)

    unprot = run_replay(
        initial_reserve_base=spec["initial_reserve_base"],
        initial_reserve_quote=spec["initial_reserve_quote"],
        initial_slot=spec["initial_slot"],
        actor_balances=spec["actor_balances"],
        events=spec["events"],
        config=u_cfg,
    )
    shield = run_replay(
        initial_reserve_base=spec["initial_reserve_base"],
        initial_reserve_quote=spec["initial_reserve_quote"],
        initial_slot=spec["initial_slot"],
        actor_balances=spec["actor_balances"],
        events=spec["events"],
        config=s_cfg,
    )

    u_lp_pnl = unprot["actors"]["passive_lp"]["pnl_vs_hodl_quote"]
    s_lp_pnl = shield["actors"]["passive_lp"]["pnl_vs_hodl_quote"]
    lp_improvement_quote = s_lp_pnl - u_lp_pnl

    comparison: dict[str, Any] = {
        "unprotected_lp_pnl_quote": u_lp_pnl,
        "shielded_lp_pnl_quote": s_lp_pnl,
        "lp_pnl_improvement_quote": lp_improvement_quote,
        "lp_pnl_improvement_display": format_units(lp_improvement_quote),
        "unprotected_total_fees_quote": unprot["total_fees_quote_equiv"],
        "shielded_total_fees_quote": shield["total_fees_quote_equiv"],
        "shielded_extra_fees_quote": shield["extra_fees_quote_equiv"],
        "shielded_avg_swap_extra_fee_bps": shield["avg_swap_extra_fee_bps"],
        "shielded_max_total_fee_bps": shield["max_action_total_fee_bps"],
        "unprotected_tracking_error_bps": unprot["final_tracking_error_bps"],
        "shielded_tracking_error_bps": shield["final_tracking_error_bps"],
        "all_invariants_ok": (
            unprot["invariants"]["conservation_ok"]
            and shield["invariants"]["conservation_ok"]
            and unprot["invariants"]["k_non_decreasing_all_swaps"]
            and shield["invariants"]["k_non_decreasing_all_swaps"]
        ),
    }

    attacker = spec["primary_attacker"]
    if attacker is not None:
        u_att = unprot["actors"][attacker]["pnl_vs_hodl_quote"]
        s_att = shield["actors"][attacker]["pnl_vs_hodl_quote"]
        reduction_quote = u_att - s_att
        reduction_bps = (
            (reduction_quote * BPS_DENOM) // u_att if u_att > 0 else 0
        )
        comparison["attacker"] = attacker
        comparison["unprotected_attacker_pnl_quote"] = u_att
        comparison["unprotected_attacker_pnl_display"] = format_units(u_att)
        comparison["shielded_attacker_pnl_quote"] = s_att
        comparison["shielded_attacker_pnl_display"] = format_units(s_att)
        comparison["extraction_reduction_quote"] = reduction_quote
        comparison["extraction_reduction_display"] = format_units(reduction_quote)
        comparison["extraction_reduction_bps"] = reduction_bps
        comparison["attack_made_unprofitable"] = s_att <= 0

    # For stale-quote arb, ALSO evaluate a shield-aware optimal-sizing adaptive bot!
    if scenario == "stale_quote_latency_arb":
        shocked_ref = spec["shocked_ref"]
        probe_pool = ShieldedAMMPool(
            initial_reserve_base=spec["initial_reserve_base"],
            initial_reserve_quote=spec["initial_reserve_quote"],
            initial_slot=spec["initial_slot"],
            config=s_cfg,
        )
        probe_pool.advance_slot(12, external_reference_price=shocked_ref)
        shield_fee = probe_pool.quote_swap_fee("quote_to_base", external_reference_price=shocked_ref)
        opt_u = compute_optimal_arb_swap(
            spec["initial_reserve_base"], spec["initial_reserve_quote"], shocked_ref, u_cfg.base_fee_bps
        )
        opt_s = compute_optimal_arb_swap(
            spec["initial_reserve_base"], spec["initial_reserve_quote"], shocked_ref, shield_fee.total_fee_bps
        )
        adapt_red_bps = (
            ((opt_u["profit_quote"] - opt_s["profit_quote"]) * BPS_DENOM) // opt_u["profit_quote"]
            if opt_u["profit_quote"] > 0
            else 0
        )
        comparison["adaptive_optimal_bot"] = {
            "unprotected_fee_bps": u_cfg.base_fee_bps,
            "shielded_fee_bps": shield_fee.total_fee_bps,
            "unprotected_optimal_in": opt_u["amount_in"],
            "shielded_optimal_in": opt_s["amount_in"],
            "unprotected_max_profit_quote": opt_u["profit_quote"],
            "unprotected_max_profit_display": format_units(opt_u["profit_quote"]),
            "shielded_max_profit_quote": opt_s["profit_quote"],
            "shielded_max_profit_display": format_units(opt_s["profit_quote"]),
            "max_extractable_reduction_bps": adapt_red_bps,
        }

    return {
        "scenario": scenario,
        "description": spec["description"],
        "comparison": comparison,
        "unprotected": unprot,
        "shielded": shield,
    }


def run_all_benchmarks(shield_config: HookConfig | None = None) -> dict[str, Any]:
    """Run unprotected vs shielded benchmarks across all 4 realistic replay scenarios."""
    cfg = shield_config if shield_config is not None else HookConfig()
    results = {name: benchmark_scenario(name, cfg) for name in VALID_SCENARIOS}
    summary_rows = {}
    for name, res in results.items():
        comp = res["comparison"]
        row: dict[str, Any] = {
            "shielded_avg_swap_extra_fee_bps": comp["shielded_avg_swap_extra_fee_bps"],
            "shielded_max_total_fee_bps": comp["shielded_max_total_fee_bps"],
            "lp_pnl_improvement_quote": comp["lp_pnl_improvement_quote"],
            "lp_pnl_improvement_display": comp["lp_pnl_improvement_display"],
            "shielded_tracking_error_bps": comp["shielded_tracking_error_bps"],
            "all_invariants_ok": comp["all_invariants_ok"],
        }
        if "attacker" in comp:
            row["unprotected_attacker_pnl_display"] = comp["unprotected_attacker_pnl_display"]
            row["shielded_attacker_pnl_display"] = comp["shielded_attacker_pnl_display"]
            row["extraction_reduction_bps"] = comp["extraction_reduction_bps"]
            row["attack_made_unprofitable"] = comp["attack_made_unprofitable"]
        if "adaptive_optimal_bot" in comp:
            row["adaptive_max_extractable_reduction_bps"] = comp["adaptive_optimal_bot"][
                "max_extractable_reduction_bps"
            ]
        summary_rows[name] = row

    return {
        "ok": True,
        "hook_config": cfg.to_dict(),
        "scenario_count": len(VALID_SCENARIOS),
        "all_invariants_ok": all(r["comparison"]["all_invariants_ok"] for r in results.values()),
        "summary": summary_rows,
        "scenarios": results,
        "methodological_limits": METHODOLOGICAL_LIMITS,
    }


# ---------------------------------------------------------------------------
# Mid-Thought Tool Adapter: Ergo (<ctrl3>..<ctrl4>) & Qwen (<tool_call>)
# ---------------------------------------------------------------------------

SHIELD_TOOLS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "simulate_stale_quote_shield",
            "description": (
                "Run deterministic exact-integer AMM simulations comparing an unprotected "
                "constant-product AMM against the Stale-Quote Shield + EIP-8429 "
                "SlotReferenceFee quadratic same-slot ratchet hook."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "scenario": {
                        "type": "string",
                        "enum": [
                            "all",
                            "casual_human_swap",
                            "stale_quote_latency_arb",
                            "same_slot_jit_sandwich",
                            "legitimate_multiblock_repricing",
                        ],
                        "description": "Benchmark scenario to run (default: 'all').",
                    },
                    "base_fee_bps": {"type": "integer", "description": "Baseline fee in bps (default 30)."},
                    "deadband_bps": {"type": "integer", "description": "Aligned deadband in bps (default 10)."},
                    "stale_slope_bps": {"type": "integer", "description": "Stale surcharge slope in bps (default 8500)."},
                    "stale_max_surcharge_bps": {"type": "integer", "description": "Max stale surcharge bps (default 2500)."},
                    "ratchet_step_bps": {"type": "integer", "description": "Quadratic slot ratchet step bps (default 40)."},
                    "ratchet_max_bps": {"type": "integer", "description": "Max slot ratchet bps (default 2500)."},
                    "max_total_fee_bps": {"type": "integer", "description": "Hard total fee cap bps (default 5000)."},
                    "fee_mode": {"type": "string", "enum": ["retained", "extracted"]},
                    "oracle_mode": {
                        "type": "string",
                        "enum": ["external_with_twap_fallback", "twap_only", "blended"],
                    },
                    "twap_window_slots": {"type": "integer", "description": "TWAP window length in slots (default 12)."},
                    "include_receipts": {
                        "type": "boolean",
                        "description": "Whether to include per-step receipts (default true).",
                    },
                },
                "required": [],
            },
        },
    }
]

_QWEN_TOOL_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([A-Za-z0-9_.-]+)>\s*(.*?)\s*</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([A-Za-z0-9_.-]+)>(.*?)</parameter>", re.DOTALL)

_INT_CONFIG_KEYS = (
    "base_fee_bps",
    "deadband_bps",
    "stale_slope_bps",
    "stale_max_surcharge_bps",
    "ratchet_step_bps",
    "ratchet_max_bps",
    "max_total_fee_bps",
    "twap_window_slots",
    "blended_external_weight_bps",
)
_BOOL_CONFIG_KEYS = ("enable_stale_shield", "enable_slot_ratchet")
_STR_CONFIG_KEYS = ("fee_mode", "oracle_mode")


def _parse_bool_arg(raw: Any, name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low == "true":
            return True
        if low == "false":
            return False
    raise ValidationError(f"{name} must be a boolean, got {raw!r}")


def _extract_balanced_ergo_calls(text: str) -> list[tuple[int, int, str]]:
    """Find all `<ctrl3>...<ctrl4>` tool-call spans with balanced braces."""
    spans: list[tuple[int, int, str]] = []
    pos = 0
    open_tag = "<ctrl3>"
    close_tag = "<ctrl4>"
    while True:
        start = text.find(open_tag, pos)
        if start == -1:
            break
        end = text.find(close_tag, start + len(open_tag))
        if end == -1:
            break
        payload = text[start + len(open_tag) : end].strip()
        spans.append((start, end + len(close_tag), payload))
        pos = end + len(close_tag)
    return spans


def _parse_qwen_xml_value(key: str, raw_val: str) -> Any:
    val = raw_val.strip()
    if key in _INT_CONFIG_KEYS:
        return parse_strict_int_token(val, key)
    if key in _BOOL_CONFIG_KEYS or key == "include_receipts":
        return _parse_bool_arg(val, key)
    if val.startswith("{") or val.startswith("["):
        return json.loads(val)
    return val


def _strip_receipts(payload: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(payload)
    if "scenarios" in out and isinstance(out["scenarios"], dict):
        for sc in out["scenarios"].values():
            if isinstance(sc, dict):
                sc.get("unprotected", {}).pop("receipts", None)
                sc.get("shielded", {}).pop("receipts", None)
    else:
        out.get("unprotected", {}).pop("receipts", None)
        out.get("shielded", {}).pop("receipts", None)
    return out


class StaleQuoteShieldToolAdapter:
    """Native Amazon Ergo (`<ctrl3>..<ctrl4>`) and Qwen (`<tool_call>`) tool adapter."""

    def __init__(self, default_config: HookConfig | None = None) -> None:
        self.default_config = default_config if default_config is not None else HookConfig()

    def _build_config_from_args(self, arguments: dict[str, Any]) -> HookConfig:
        base = self.default_config.to_dict()
        for k in _INT_CONFIG_KEYS:
            if k in arguments and arguments[k] is not None:
                base[k] = require_int(arguments[k], k)
        for k in _BOOL_CONFIG_KEYS:
            if k in arguments and arguments[k] is not None:
                base[k] = _parse_bool_arg(arguments[k], k)
        for k in _STR_CONFIG_KEYS:
            if k in arguments and arguments[k] is not None:
                if not isinstance(arguments[k], str):
                    raise ValidationError(f"{k} must be a string")
                base[k] = arguments[k]
        return HookConfig(**base)

    def execute(self, name: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Execute a registered tool strictly with zero-float validation."""
        if name != "simulate_stale_quote_shield":
            return {"ok": False, "error": f"Unknown tool: {name!r}"}
        args = arguments if arguments is not None else {}
        if not isinstance(args, dict):
            return {"ok": False, "error": "Tool arguments must be a JSON object"}

        try:
            scenario = args.get("scenario", "all")
            if not isinstance(scenario, str):
                raise ValidationError("scenario must be a string")
            include_receipts = _parse_bool_arg(args.get("include_receipts", True), "include_receipts")
            cfg = self._build_config_from_args(args)
            if scenario == "all":
                result = run_all_benchmarks(cfg)
            else:
                bench = benchmark_scenario(scenario, cfg)
                result = {
                    "ok": True,
                    "hook_config": cfg.to_dict(),
                    "methodological_limits": METHODOLOGICAL_LIMITS,
                    **bench,
                }
            if not include_receipts:
                result = _strip_receipts(result)
            return result
        except (ValidationError, ValueError, TypeError) as exc:
            return {"ok": False, "error": str(exc)}

    def handle_ergo_tool_calls(
        self,
        text: str,
        *,
        inline_mid_thought: bool = False,
    ) -> list[dict[str, Any]]:
        """Parse and execute all Ergo `<ctrl3>..<ctrl4>` calls in `text`."""
        results: list[dict[str, Any]] = []
        for start, end, payload in _extract_balanced_ergo_calls(text):
            try:
                parsed = json.loads(payload)
                if not isinstance(parsed, dict) or "name" not in parsed:
                    raise ValidationError("Ergo tool call must be JSON object with 'name'")
                tool_name = str(parsed["name"])
                tool_args = parsed.get("arguments", {})
                res = self.execute(tool_name, tool_args)
            except (json.JSONDecodeError, ValidationError) as exc:
                tool_name = "<invalid>"
                tool_args = {}
                res = {"ok": False, "error": f"Invalid Ergo tool payload: {exc}"}

            encoded = json.dumps(res, separators=(",", ":"), sort_keys=True)
            wire = (
                f"<ctrl5>{encoded}<ctrl6>"
                if inline_mid_thought
                else f"CodeExecutor<ctrl0>{encoded}<ctrl100>"
            )
            results.append(
                {
                    "dialect": "ergo",
                    "name": tool_name,
                    "arguments": tool_args,
                    "span": [start, end],
                    "result": res,
                    "ergo_response": wire,
                }
            )
        return results

    def handle_qwen_tool_calls(self, text: str) -> list[dict[str, Any]]:
        """Parse and execute all Qwen `<tool_call>` (XML or JSON) blocks in `text`."""
        results: list[dict[str, Any]] = []
        for match in _QWEN_TOOL_CALL_RE.finditer(text):
            body = match.group(1).strip()
            start, end = match.start(), match.end()
            dialect = "qwen_json"
            try:
                xml_match = _QWEN_XML_FN_RE.search(body)
                if xml_match:
                    dialect = "qwen_xml"
                    tool_name = xml_match.group(1).strip()
                    params_block = xml_match.group(2)
                    tool_args: dict[str, Any] = {}
                    for pm in _QWEN_XML_PARAM_RE.finditer(params_block):
                        pk = pm.group(1).strip()
                        tool_args[pk] = _parse_qwen_xml_value(pk, pm.group(2))
                    res = self.execute(tool_name, tool_args)
                else:
                    parsed = json.loads(body)
                    if not isinstance(parsed, dict) or "name" not in parsed:
                        raise ValidationError("Qwen JSON tool call must contain 'name'")
                    tool_name = str(parsed["name"])
                    tool_args = parsed.get("arguments", {})
                    res = self.execute(tool_name, tool_args)
            except (json.JSONDecodeError, ValidationError, ValueError) as exc:
                tool_name = "<invalid>"
                tool_args = {}
                res = {"ok": False, "error": f"Invalid Qwen tool payload: {exc}"}

            encoded = json.dumps(res, separators=(",", ":"), sort_keys=True)
            wire = f"<tool_response>\n{encoded}\n</tool_response>"
            results.append(
                {
                    "dialect": dialect,
                    "name": tool_name,
                    "arguments": tool_args,
                    "span": [start, end],
                    "result": res,
                    "qwen_response": wire,
                }
            )
        return results

    def execute_mid_thought_trace(
        self,
        text: str,
        *,
        dialect: str = "auto",
        ergo_inline: bool = True,
    ) -> dict[str, Any]:
        """Auto-detect Ergo or Qwen dialect, execute all tool calls, and inject responses."""
        detected = dialect
        if dialect == "auto":
            if "<ctrl3>" in text:
                detected = "ergo"
            elif "<tool_call>" in text:
                detected = "qwen"
            else:
                detected = "none"

        if detected == "ergo":
            calls = self.handle_ergo_tool_calls(text, inline_mid_thought=ergo_inline)
            out_parts: list[str] = []
            cursor = 0
            for c in calls:
                _, end = c["span"]
                out_parts.append(text[cursor:end])
                out_parts.append(c["ergo_response"])
                cursor = end
            out_parts.append(text[cursor:])
            return {
                "dialect": "ergo",
                "calls": calls,
                "augmented_transcript": "".join(out_parts),
            }

        if detected == "qwen":
            calls = self.handle_qwen_tool_calls(text)
            out_parts = []
            cursor = 0
            for c in calls:
                _, end = c["span"]
                out_parts.append(text[cursor:end])
                out_parts.append("\n" + c["qwen_response"])
                cursor = end
            out_parts.append(text[cursor:])
            return {
                "dialect": "qwen",
                "calls": calls,
                "augmented_transcript": "".join(out_parts),
            }

        return {
            "dialect": "none",
            "calls": [],
            "augmented_transcript": text,
        }


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def _add_config_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--base-fee-bps", type=int, default=30)
    parser.add_argument("--deadband-bps", type=int, default=10)
    parser.add_argument("--stale-slope-bps", type=int, default=8_500)
    parser.add_argument("--stale-max-surcharge-bps", type=int, default=2_500)
    parser.add_argument("--ratchet-step-bps", type=int, default=40)
    parser.add_argument("--ratchet-max-bps", type=int, default=2_500)
    parser.add_argument("--max-total-fee-bps", type=int, default=5_000)
    parser.add_argument("--fee-mode", choices=VALID_FEE_MODES, default="retained")
    parser.add_argument("--oracle-mode", choices=VALID_ORACLE_MODES, default="external_with_twap_fallback")
    parser.add_argument("--twap-window-slots", type=int, default=12)


def _config_from_ns(ns: argparse.Namespace) -> HookConfig:
    return HookConfig(
        base_fee_bps=ns.base_fee_bps,
        deadband_bps=ns.deadband_bps,
        stale_slope_bps=ns.stale_slope_bps,
        stale_max_surcharge_bps=ns.stale_max_surcharge_bps,
        ratchet_step_bps=ns.ratchet_step_bps,
        ratchet_max_bps=ns.ratchet_max_bps,
        max_total_fee_bps=ns.max_total_fee_bps,
        fee_mode=ns.fee_mode,
        oracle_mode=ns.oracle_mode,
        twap_window_slots=ns.twap_window_slots,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stale_quote_shield",
        description="EIP-8429 / Stale-Quote Shield & Anti-JIT AMM Hook Simulator (exact integer math).",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_bench = sub.add_parser("benchmark", help="Run all 4 unprotected-vs-shielded scenarios.")
    _add_config_flags(p_bench)
    p_bench.add_argument("--no-receipts", action="store_true", help="Omit per-step receipts.")

    p_sc = sub.add_parser("scenario", help="Run a single canonical benchmark scenario.")
    p_sc.add_argument("--name", choices=VALID_SCENARIOS, required=True)
    _add_config_flags(p_sc)
    p_sc.add_argument("--no-receipts", action="store_true", help="Omit per-step receipts.")

    p_mt = sub.add_parser("mid-thought", help="Execute Ergo or Qwen mid-thought tool trace.")
    p_mt.add_argument("--text", required=True, help="Raw trace containing <ctrl3> or <tool_call>.")
    p_mt.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")
    p_mt.add_argument("--ergo-mode-a", action="store_true", help="Emit CodeExecutor<ctrl0>..<ctrl100>.")
    _add_config_flags(p_mt)

    sub.add_parser("schema", help="Print JSON schema for simulate_stale_quote_shield.")

    args = parser.parse_args(argv)
    indent = 2 if args.pretty else None

    if args.cmd == "benchmark":
        out = run_all_benchmarks(_config_from_ns(args))
        if args.no_receipts:
            out = _strip_receipts(out)
    elif args.cmd == "scenario":
        out = {
            "ok": True,
            "methodological_limits": METHODOLOGICAL_LIMITS,
            **benchmark_scenario(args.name, _config_from_ns(args)),
        }
        if args.no_receipts:
            out = _strip_receipts(out)
    elif args.cmd == "mid-thought":
        adapter = StaleQuoteShieldToolAdapter(_config_from_ns(args))
        out = adapter.execute_mid_thought_trace(
            args.text,
            dialect=args.dialect,
            ergo_inline=not args.ergo_mode_a,
        )
    elif args.cmd == "schema":
        out = {"tools": SHIELD_TOOLS}
    else:
        raise ValidationError(f"Unknown command: {args.cmd}")

    print(json.dumps(out, indent=indent, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
