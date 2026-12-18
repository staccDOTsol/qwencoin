#!/usr/bin/env python3
"""On-Chain Forensics & Quadratic Bot-Defense Mid-Thought Tooling for Qwencoin.

Pure Python standard library, 100% deterministic exact arbitrary-precision integer /
basis-point (`bps`) / parts-per-million (`ppm`) math with ZERO floating-point drift.

Public open-source counter-design references (experimental research specifications /
proposals — not claimed as mainnet-merged defaults):
  - `the-book`: forensic detection patterns for 50%-98% fee-trap pools, empty-pool
    artificial price ladders, Block-0 bundled launches, identical curve-shape
    fingerprints, and same-slot JIT sandwich ordering.
  - `SlotReferenceFee`: Solana Token-2022 quadratic per-slot repetition fee ratchet
    charging `0 bps` extra fee for a single swap in a slot and scaling quadratically
    for serial same-slot bot repetitions.
  - `EIP-8429` / `stacc-ladder`: EVM quadratic escalating slot/window fee ratchet
    and stale-quote shield.

Descriptive measurement ethos:
  "A measurement that argues for nothing cannot be dismissed as advocacy."
  Every forensic output reports reproducible exact-integer metrics, conservative
  exact-integer Wilson 95% confidence intervals, and an explicit methodological
  boundary noting that public addresses do not establish operator identity.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Constants, Thresholds & Explicit Methodological Boundaries
# ---------------------------------------------------------------------------

SCHEMA_VERSION: str = "forensics-bot-shield/1.0"
BPS_SCALE: int = 10_000          # 1 bps = 0.01%; 10_000 bps = 100.00%
PPM_SCALE: int = 1_000_000       # 1 ppm = 0.0001%; 100 ppm = 1 bps

# Exact rational z = 1.96 = 196 / 100 for 95% Wilson score confidence intervals
WILSON_Z95_NUM: int = 196
WILSON_Z95_DEN: int = 100

# Forensic thresholds (all exact integer bps)
FEE_TRAP_THRESHOLD_BPS: int = 5_000       # 50.00%: minimum threshold for fee-trap classification
FEE_TRAP_SEVERE_BPS: int = 7_000          # 70.00%: lower bound of 70%-98% severe fee-trap band
FEE_TRAP_BOOK_UPPER_BPS: int = 9_800      # 98.00%: upper bound of 70%-98% classic fee-trap band
FEE_TRAP_EXTREME_BPS: int = 9_000         # 90.00%: extreme extraction tier

HOLLOW_DEPTH_THRESHOLD_BPS: int = 7_500   # >= 75.00% hollow vs peak uniform backing
HOLLOW_CLIFF_DROP_BPS: int = 8_000        # >= 80.00% sharp liquidity cliff drop
HOLLOW_EMPTY_BIN_RATIO_BPS: int = 6_000   # >= 60.00% empty or dust bins
HOLLOW_VOID_PRICE_GAP_BPS: int = 2_500    # >= 25.00% price jump across an empty interior void

BLOCK0_VOLUME_SHARE_THRESHOLD_BPS: int = 3_500  # >= 35.00% buy volume in creation slot
CURVE_COSINE_MATCH_BPS: int = 9_700             # >= 97.00% cosine similarity
CURVE_L1_MATCH_BPS: int = 9_000                 # >= 90.00% L1 similarity

# Default quadratic bot-defense parameters
DEFAULT_BASE_BPS: int = 50               # 0.50% base quadratic coefficient
DEFAULT_MAX_BPS: int = 5_000             # 50.00% surcharge cap
DEFAULT_FLAT_COMPARISON_BPS: int = 100   # 1.00% flat extractive comparison baseline
DEFAULT_WINDOW_SLOTS: int = 1            # 1 slot = strict same-slot SlotReferenceFee mode
DEFAULT_MAX_QUOTE_AGE_SLOTS: int = 2
DEFAULT_MAX_PRICE_DEVIATION_BPS: int = 200  # 2.00% stale-quote price deviation ceiling

NON_ATTRIBUTION_NOTICE: str = (
    "Methodological boundary: public addresses do not establish operator identity, "
    "beneficial ownership, coordination intent, or real-world attribution without "
    "external KYC or verified off-chain evidence. All metrics reported here are "
    "strictly descriptive on-chain statistical observations."
)

DESCRIPTIVE_ETHOS_NOTICE: str = (
    "A measurement that argues for nothing cannot be dismissed as advocacy. "
    "Outputs provide reproducible exact-integer statistics, Wilson 95% confidence "
    "intervals, and explicit methodological limits rather than advocacy or financial advice."
)

PUBLIC_STANDARDS_SCOPE_NOTICE: str = (
    "References to `the-book`, `SlotReferenceFee`, `EIP-8429`, and `stacc-ladder` "
    "describe open-source technical counter-design research and standards proposals "
    "(not claimed as mainnet-merged protocol defaults). This software is an "
    "experimental analytical simulator, not investment or legal advice."
)


# ---------------------------------------------------------------------------
# Exact Integer Arithmetic & Exact-Integer Wilson 95% Confidence Intervals
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int, got {type(value).__name__}: {value!r}")
    return value


def require_non_negative_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v < 0:
        raise ValueError(f"{name} must be >= 0, got {v}")
    return v


def require_positive_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v <= 0:
        raise ValueError(f"{name} must be > 0, got {v}")
    return v


def div_floor(num: int, den: int) -> int:
    require_int(num, "num")
    require_positive_int(den, "den")
    return num // den


def div_ceil(num: int, den: int) -> int:
    require_int(num, "num")
    require_positive_int(den, "den")
    return -((-num) // den)


def div_round_half_up(num: int, den: int) -> int:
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
        raise ValueError(f"invalid clamp bounds: {lo} > {hi}")
    if val < lo:
        return lo
    if val > hi:
        return hi
    return val


def isqrt_ceil(n: int) -> int:
    """Exact integer ceiling square root: smallest integer r >= 0 with r*r >= n."""
    require_non_negative_int(n, "n")
    r = math.isqrt(n)
    return r if r * r == n else r + 1


def format_bps(bps: int) -> str:
    """Format exact integer basis points as a percentage string (e.g. `7525` -> `'75.25%'`)."""
    v = require_int(bps, "bps")
    sign = "-" if v < 0 else ""
    av = abs(v)
    return f"{sign}{av // 100}.{av % 100:02d}%"


def format_ppm(ppm: int) -> str:
    """Format exact integer parts-per-million as a percentage string (e.g. `403832` -> `'40.3832%'`)."""
    v = require_int(ppm, "ppm")
    sign = "-" if v < 0 else ""
    av = abs(v)
    return f"{sign}{av // 10_000}.{av % 10_000:04d}%"


@dataclass(frozen=True)
class WilsonInterval:
    """Exact integer-computed Wilson 95% score confidence interval (conservative outer enclosure)."""

    successes: int
    trials: int
    defined: bool
    point_bps: int | None
    lower_bps: int
    upper_bps: int
    width_bps: int
    point_ppm: int | None
    lower_ppm: int
    upper_ppm: int
    point_pct: str | None
    interval_pct: str
    z_rational: str = f"{WILSON_Z95_NUM}/{WILSON_Z95_DEN}"

    def to_dict(self) -> dict[str, Any]:
        return {
            "successes": self.successes,
            "trials": self.trials,
            "defined": self.defined,
            "point_bps": self.point_bps,
            "lower_bps": self.lower_bps,
            "upper_bps": self.upper_bps,
            "width_bps": self.width_bps,
            "point_ppm": self.point_ppm,
            "lower_ppm": self.lower_ppm,
            "upper_ppm": self.upper_ppm,
            "point_pct": self.point_pct,
            "interval_pct": self.interval_pct,
            "z_rational": self.z_rational,
        }


def wilson_interval_95(
    successes: int,
    trials: int,
    *,
    z_num: int = WILSON_Z95_NUM,
    z_den: int = WILSON_Z95_DEN,
) -> WilsonInterval:
    """Compute exact integer Wilson 95% confidence interval with zero floating-point arithmetic.

    For exact rational z = z_num / z_den, let Z = z_num and D = z_den:
        center = (n * (2 * k * D^2 + Z^2)) / (2 * n * (n * D^2 + Z^2))
        margin = (Z * sqrt(4 * n * D^2 * k * (n - k) + n^2 * Z^2)) / (2 * n * (n * D^2 + Z^2))

    To guarantee conservative coverage of the true real Wilson interval at integer scale S:
        margin_ceil = isqrt_ceil(S^2 * Z^2 * (4 * n * D^2 * k * (n - k) + n^2 * Z^2))
        lower = clamp(floor((S * center_num - margin_ceil) / den), 0, S)
        upper = clamp(ceil ((S * center_num + margin_ceil) / den), 0, S)
    """
    k = require_non_negative_int(successes, "successes")
    n = require_non_negative_int(trials, "trials")
    z_n = require_positive_int(z_num, "z_num")
    z_d = require_positive_int(z_den, "z_den")
    if k > n:
        raise ValueError(f"successes ({k}) cannot exceed trials ({n})")

    z_rat = f"{z_n}/{z_d}"
    if n == 0:
        return WilsonInterval(
            successes=0,
            trials=0,
            defined=False,
            point_bps=None,
            lower_bps=0,
            upper_bps=BPS_SCALE,
            width_bps=BPS_SCALE,
            point_ppm=None,
            lower_ppm=0,
            upper_ppm=PPM_SCALE,
            point_pct=None,
            interval_pct="[0.00%, 100.00%]",
            z_rational=z_rat,
        )

    z2 = z_n * z_n
    d2 = z_d * z_d
    den = 2 * n * (n * d2 + z2)
    center_num = n * (2 * k * d2 + z2)
    radicand_core = z2 * (4 * n * d2 * k * (n - k) + n * n * z2)

    def _bounds(scale: int) -> tuple[int, int]:
        margin_ceil = isqrt_ceil(scale * scale * radicand_core)
        lo = clamp_int(div_floor(scale * center_num - margin_ceil, den), 0, scale)
        hi = clamp_int(div_ceil(scale * center_num + margin_ceil, den), 0, scale)
        return lo, hi

    lo_bps, hi_bps = _bounds(BPS_SCALE)
    lo_ppm, hi_ppm = _bounds(PPM_SCALE)
    pt_bps = div_round_half_up(k * BPS_SCALE, n)
    pt_ppm = div_round_half_up(k * PPM_SCALE, n)

    return WilsonInterval(
        successes=k,
        trials=n,
        defined=True,
        point_bps=pt_bps,
        lower_bps=lo_bps,
        upper_bps=hi_bps,
        width_bps=hi_bps - lo_bps,
        point_ppm=pt_ppm,
        lower_ppm=lo_ppm,
        upper_ppm=hi_ppm,
        point_pct=format_bps(pt_bps),
        interval_pct=f"[{format_bps(lo_bps)}, {format_bps(hi_bps)}]",
        z_rational=z_rat,
    )


def _median_int(values: list[int]) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    m = len(ordered)
    mid = m // 2
    if m % 2 == 1:
        return ordered[mid]
    return div_round_half_up(ordered[mid - 1] + ordered[mid], 2)


# ---------------------------------------------------------------------------
# 1. Pool & Launch Forensics Analyzer (`audit_launch_forensics`)
# ---------------------------------------------------------------------------

def _compound_fee_bps(fees_bps: list[int]) -> int:
    """Exact compounded effective fee in bps for sequential fee/tax legs."""
    retention_num = BPS_SCALE
    for f in fees_bps:
        clamped = clamp_int(require_non_negative_int(f, "fee_bps"), 0, BPS_SCALE)
        # Floor retained amount so effective fee is never understated
        retention_num = (retention_num * (BPS_SCALE - clamped)) // BPS_SCALE
    return clamp_int(BPS_SCALE - retention_num, 0, BPS_SCALE)


def analyze_fee_trap(
    *,
    declared_fee_bps: int = 0,
    protocol_fee_bps: int = 0,
    transfer_tax_bps: int = 0,
    dynamic_fee_bps: int = 0,
    swap_samples: list[dict[str, Any]] | None = None,
    trap_threshold_bps: int = FEE_TRAP_THRESHOLD_BPS,
) -> dict[str, Any]:
    """(a) Detect fee-trap pools (effective fee >= 5000 bps, highlighting 70%-98% traps)."""
    d_fee = clamp_int(require_non_negative_int(declared_fee_bps, "declared_fee_bps"), 0, BPS_SCALE)
    p_fee = clamp_int(require_non_negative_int(protocol_fee_bps, "protocol_fee_bps"), 0, BPS_SCALE)
    t_tax = clamp_int(require_non_negative_int(transfer_tax_bps, "transfer_tax_bps"), 0, BPS_SCALE)
    dyn_fee = clamp_int(require_non_negative_int(dynamic_fee_bps, "dynamic_fee_bps"), 0, BPS_SCALE)
    thresh = clamp_int(require_positive_int(trap_threshold_bps, "trap_threshold_bps"), 1, BPS_SCALE)

    declared_total_bps = _compound_fee_bps([d_fee, p_fee, t_tax, dyn_fee])

    samples = list(swap_samples or [])
    per_swap_fee_bps: list[int] = []
    buy_fee_bps: list[int] = []
    sell_fee_bps: list[int] = []
    total_gross = 0
    total_fee_taken = 0
    trap_swap_count = 0

    for idx, sample in enumerate(samples):
        if not isinstance(sample, dict):
            raise TypeError(f"swap_samples[{idx}] must be a dict")
        side = str(sample.get("side", "SWAP")).upper()
        if "expected_out_zero_fee" in sample and "actual_out" in sample:
            gross = require_positive_int(sample["expected_out_zero_fee"], f"swap_samples[{idx}].expected_out_zero_fee")
            actual = require_non_negative_int(sample["actual_out"], f"swap_samples[{idx}].actual_out")
            fee_taken = max(0, gross - actual)
        elif "amount_in" in sample and "fee_taken" in sample:
            gross = require_positive_int(sample["amount_in"], f"swap_samples[{idx}].amount_in")
            fee_taken = require_non_negative_int(sample["fee_taken"], f"swap_samples[{idx}].fee_taken")
            if fee_taken > gross:
                fee_taken = gross
        elif "effective_fee_bps" in sample:
            fb = clamp_int(require_non_negative_int(sample["effective_fee_bps"], f"swap_samples[{idx}].effective_fee_bps"), 0, BPS_SCALE)
            gross = require_positive_int(sample.get("amount_in", BPS_SCALE), f"swap_samples[{idx}].amount_in")
            fee_taken = div_round_half_up(gross * fb, BPS_SCALE)
        else:
            raise ValueError(
                f"swap_samples[{idx}] requires (expected_out_zero_fee, actual_out), "
                "(amount_in, fee_taken), or effective_fee_bps"
            )
        swap_bps = clamp_int(div_round_half_up(fee_taken * BPS_SCALE, gross), 0, BPS_SCALE)
        per_swap_fee_bps.append(swap_bps)
        if side == "BUY":
            buy_fee_bps.append(swap_bps)
        elif side == "SELL":
            sell_fee_bps.append(swap_bps)
        total_gross += gross
        total_fee_taken += fee_taken
        if swap_bps >= thresh:
            trap_swap_count += 1

    realized_weighted_bps: int | None = (
        clamp_int(div_round_half_up(total_fee_taken * BPS_SCALE, total_gross), 0, BPS_SCALE)
        if total_gross > 0
        else None
    )
    realized_median_bps = _median_int(per_swap_fee_bps)
    realized_min_bps = min(per_swap_fee_bps) if per_swap_fee_bps else None
    realized_max_bps = max(per_swap_fee_bps) if per_swap_fee_bps else None
    asymmetric_spread_bps = (
        (realized_max_bps - realized_min_bps)
        if (realized_max_bps is not None and realized_min_bps is not None)
        else 0
    )

    candidates = [declared_total_bps]
    if realized_weighted_bps is not None:
        candidates.append(realized_weighted_bps)
    if realized_max_bps is not None:
        candidates.append(realized_max_bps)
    effective_fee_bps = max(candidates)
    hidden_fee_discrepancy_bps = max(0, effective_fee_bps - declared_total_bps)

    fee_trap_detected = effective_fee_bps >= thresh
    in_70_to_98_band = FEE_TRAP_SEVERE_BPS <= effective_fee_bps <= FEE_TRAP_BOOK_UPPER_BPS

    if effective_fee_bps >= BPS_SCALE:
        tier = "FEE_TRAP_TOTAL_100_PCT"
    elif effective_fee_bps >= FEE_TRAP_EXTREME_BPS:
        tier = "FEE_TRAP_EXTREME_90_99"
    elif effective_fee_bps >= FEE_TRAP_SEVERE_BPS:
        tier = "FEE_TRAP_SEVERE_70_89"
    elif effective_fee_bps >= thresh:
        tier = "FEE_TRAP_50_69"
    elif effective_fee_bps >= 1_000:
        tier = "ELEVATED_FEE_10_49"
    elif effective_fee_bps >= 300:
        tier = "MODERATE_FEE_3_9"
    else:
        tier = "STANDARD_FEE_UNDER_3"

    trap_ci = wilson_interval_95(trap_swap_count, len(per_swap_fee_bps))

    return {
        "fee_trap_detected": fee_trap_detected,
        "in_book_70_98_band": in_70_to_98_band,
        "classification": tier,
        "threshold_bps": thresh,
        "declared_components_bps": {
            "declared_fee_bps": d_fee,
            "protocol_fee_bps": p_fee,
            "transfer_tax_bps": t_tax,
            "dynamic_fee_bps": dyn_fee,
        },
        "declared_total_fee_bps": declared_total_bps,
        "declared_total_fee_pct": format_bps(declared_total_bps),
        "realized_weighted_fee_bps": realized_weighted_bps,
        "realized_median_fee_bps": realized_median_bps,
        "realized_min_fee_bps": realized_min_bps,
        "realized_max_fee_bps": realized_max_bps,
        "buy_side_max_fee_bps": max(buy_fee_bps) if buy_fee_bps else None,
        "sell_side_max_fee_bps": max(sell_fee_bps) if sell_fee_bps else None,
        "asymmetric_fee_spread_bps": asymmetric_spread_bps,
        "effective_fee_bps": effective_fee_bps,
        "effective_fee_pct": format_bps(effective_fee_bps),
        "hidden_fee_discrepancy_bps": hidden_fee_discrepancy_bps,
        "swap_samples_analyzed": len(per_swap_fee_bps),
        "trap_swap_count": trap_swap_count,
        "fee_trap_swap_rate_ci_95": trap_ci.to_dict(),
    }


def analyze_price_ladder(
    price_ladder: list[dict[str, Any]] | None,
    *,
    dust_liquidity_bps_of_peak: int = 100,
    hollow_depth_threshold_bps: int = HOLLOW_DEPTH_THRESHOLD_BPS,
    cliff_drop_threshold_bps: int = HOLLOW_CLIFF_DROP_BPS,
    void_price_gap_threshold_bps: int = HOLLOW_VOID_PRICE_GAP_BPS,
    empty_bin_ratio_threshold_bps: int = HOLLOW_EMPTY_BIN_RATIO_BPS,
) -> dict[str, Any]:
    """(b) Detect empty-pool artificial price ladders via liquidity cliffs & hollow depth ratios."""
    dust_bps = clamp_int(require_non_negative_int(dust_liquidity_bps_of_peak, "dust_liquidity_bps_of_peak"), 0, BPS_SCALE)
    if not price_ladder:
        return {
            "analyzed": False,
            "hollow_ladder_detected": False,
            "classification": "NO_LADDER_DATA",
            "level_count": 0,
            "empty_or_dust_level_count": 0,
            "interior_void_count": 0,
            "total_liquidity_units": 0,
            "peak_level_liquidity_units": 0,
            "dust_threshold_units": 0,
            "backing_ratio_bps": None,
            "hollow_depth_ratio_bps": None,
            "empty_bin_ratio_bps": None,
            "max_price_gap_bps": 0,
            "price_span_bps": 0,
            "liquidity_cliff_drop_bps": 0,
            "displayed_vs_weighted_price_premium_bps": 0,
            "empty_bin_rate_ci_95": wilson_interval_95(0, 0).to_dict(),
            "triggers": [],
        }

    # Aggregate & sort bins by ascending price_units
    agg: dict[int, int] = {}
    for idx, entry in enumerate(price_ladder):
        if not isinstance(entry, dict):
            raise TypeError(f"price_ladder[{idx}] must be a dict")
        p = require_positive_int(entry["price_units"], f"price_ladder[{idx}].price_units")
        liq = require_non_negative_int(entry["liquidity_units"], f"price_ladder[{idx}].liquidity_units")
        agg[p] = agg.get(p, 0) + liq

    levels = sorted(agg.items(), key=lambda kv: kv[0])
    n = len(levels)
    total_liq = sum(liq for _, liq in levels)
    peak_liq = max(liq for _, liq in levels)
    dust_threshold = (peak_liq * dust_bps) // BPS_SCALE if peak_liq > 0 else 0

    populated_indices: list[int] = []
    nonzero_indices: list[int] = []
    empty_or_dust_count = 0
    for i, (_, liq) in enumerate(levels):
        if liq > 0:
            nonzero_indices.append(i)
        if liq == 0 or (peak_liq > 0 and liq <= dust_threshold):
            empty_or_dust_count += 1
        else:
            populated_indices.append(i)

    # Active ladder span uses all non-zero bins (so even a thin dust top quote above empty ticks is caught)
    if len(nonzero_indices) >= 2:
        lo_nz = nonzero_indices[0]
        hi_nz = nonzero_indices[-1]
        interior_void_count = sum(
            1 for i in range(lo_nz + 1, hi_nz)
            if levels[i][1] == 0 or (peak_liq > 0 and levels[i][1] <= dust_threshold)
        )
    else:
        interior_void_count = 0

    # Price span & largest jump between consecutive non-zero liquidity levels
    min_price = levels[0][0]
    max_price = levels[-1][0]
    price_span_bps = div_round_half_up((max_price - min_price) * BPS_SCALE, min_price) if n >= 2 else 0

    max_price_gap_bps = 0
    for a, b in zip(nonzero_indices, nonzero_indices[1:]):
        p_a = levels[a][0]
        p_b = levels[b][0]
        gap_bps = div_round_half_up((p_b - p_a) * BPS_SCALE, p_a)
        if gap_bps > max_price_gap_bps:
            max_price_gap_bps = gap_bps

    # Liquidity cliff: maximum drop-off from any populated bin to a subsequent higher-price bin
    # (or adjacent step drop)
    max_cliff_drop_bps = 0
    running_peak_liq = 0
    for _, liq in levels:
        if liq > running_peak_liq:
            running_peak_liq = liq
        elif running_peak_liq > 0:
            drop_bps = div_round_half_up((running_peak_liq - liq) * BPS_SCALE, running_peak_liq)
            if drop_bps > max_cliff_drop_bps:
                max_cliff_drop_bps = drop_bps

    # Hollow depth ratio: actual total liquidity vs uniform-peak backing across all n levels
    if peak_liq == 0:
        backing_ratio_bps = 0
        hollow_depth_ratio_bps = BPS_SCALE
    else:
        uniform_peak_total = peak_liq * n
        backing_ratio_bps = clamp_int(div_round_half_up(total_liq * BPS_SCALE, uniform_peak_total), 0, BPS_SCALE)
        hollow_depth_ratio_bps = BPS_SCALE - backing_ratio_bps

    empty_bin_ratio_bps = clamp_int(div_round_half_up(empty_or_dust_count * BPS_SCALE, n), 0, BPS_SCALE)
    empty_bin_ci = wilson_interval_95(empty_or_dust_count, n)

    # Displayed top non-zero price vs liquidity-weighted average price
    if total_liq > 0 and nonzero_indices:
        weighted_price_num = sum(p * liq for p, liq in levels)
        weighted_avg_price = max(1, div_round_half_up(weighted_price_num, total_liq))
        top_active_price = levels[nonzero_indices[-1]][0]
        displayed_premium_bps = (
            div_round_half_up((top_active_price - weighted_avg_price) * BPS_SCALE, weighted_avg_price)
            if top_active_price > weighted_avg_price
            else 0
        )
    else:
        weighted_avg_price = 0
        displayed_premium_bps = 0

    triggers: list[str] = []
    if peak_liq == 0:
        triggers.append("EMPTY_POOL_ZERO_LIQUIDITY")
    if interior_void_count >= 1 and max_price_gap_bps >= void_price_gap_threshold_bps:
        triggers.append("INTERIOR_VOID_PRICE_JUMP")
    if hollow_depth_ratio_bps >= hollow_depth_threshold_bps and (
        max_cliff_drop_bps >= cliff_drop_threshold_bps or empty_bin_ratio_bps >= 5_000
    ):
        triggers.append("HOLLOW_DEPTH_WITH_CLIFF")
    if empty_bin_ratio_bps >= empty_bin_ratio_threshold_bps and n >= 3:
        triggers.append("MAJORITY_EMPTY_OR_DUST_BINS")

    hollow_detected = len(triggers) > 0
    if peak_liq == 0:
        classification = "EMPTY_POOL_LADDER"
    elif hollow_detected and interior_void_count >= 1:
        classification = "HOLLOW_ARTIFICIAL_PRICE_LADDER"
    elif hollow_detected:
        classification = "LIQUIDITY_CLIFF_THIN_LADDER"
    else:
        classification = "CONTINUOUS_DEPTH_LADDER"

    return {
        "analyzed": True,
        "hollow_ladder_detected": hollow_detected,
        "classification": classification,
        "level_count": n,
        "nonzero_level_count": len(nonzero_indices),
        "populated_level_count": len(populated_indices),
        "empty_or_dust_level_count": empty_or_dust_count,
        "interior_void_count": interior_void_count,
        "total_liquidity_units": total_liq,
        "peak_level_liquidity_units": peak_liq,
        "dust_threshold_units": dust_threshold,
        "backing_ratio_bps": backing_ratio_bps,
        "backing_ratio_pct": format_bps(backing_ratio_bps),
        "hollow_depth_ratio_bps": hollow_depth_ratio_bps,
        "hollow_depth_ratio_pct": format_bps(hollow_depth_ratio_bps),
        "empty_bin_ratio_bps": empty_bin_ratio_bps,
        "empty_bin_ratio_pct": format_bps(empty_bin_ratio_bps),
        "max_price_gap_bps": max_price_gap_bps,
        "price_span_bps": price_span_bps,
        "liquidity_cliff_drop_bps": max_cliff_drop_bps,
        "liquidity_weighted_avg_price": weighted_avg_price,
        "displayed_vs_weighted_price_premium_bps": displayed_premium_bps,
        "empty_bin_rate_ci_95": empty_bin_ci.to_dict(),
        "triggers": triggers,
    }


def _normalize_trades(trades: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    """Validate and chronologically sort trade/liquidity events by `(slot, tx_index, input_idx)`."""
    if not trades:
        return []
    out: list[dict[str, Any]] = []
    for idx, t in enumerate(trades):
        if not isinstance(t, dict):
            raise TypeError(f"trades[{idx}] must be a dict")
        slot = require_non_negative_int(t["slot"], f"trades[{idx}].slot")
        tx_index = require_non_negative_int(t.get("tx_index", idx), f"trades[{idx}].tx_index")
        trader = str(t.get("trader", "")).strip()
        if not trader:
            raise ValueError(f"trades[{idx}].trader must be a non-empty public address string")
        side = str(t["side"]).strip().upper()
        if side not in {"BUY", "SELL", "ADD_LIQ", "REMOVE_LIQ"}:
            raise ValueError(f"trades[{idx}].side unsupported: {side!r}")
        amount_quote = require_non_negative_int(t.get("amount_quote", 0), f"trades[{idx}].amount_quote")
        amount_base = require_non_negative_int(t.get("amount_base", 0), f"trades[{idx}].amount_base")
        price_units = t.get("price_units")
        if price_units is not None:
            price_units = require_positive_int(price_units, f"trades[{idx}].price_units")
        elif amount_base > 0 and amount_quote > 0:
            price_units = max(1, div_round_half_up(amount_quote * BPS_SCALE, amount_base))
        bundle_id_raw = t.get("bundle_id")
        bundle_id = str(bundle_id_raw).strip() if bundle_id_raw is not None and str(bundle_id_raw).strip() else None
        out.append(
            {
                "input_idx": idx,
                "slot": slot,
                "tx_index": tx_index,
                "trader": trader,
                "side": side,
                "amount_quote": amount_quote,
                "amount_base": amount_base,
                "price_units": price_units,
                "bundle_id": bundle_id,
            }
        )
    out.sort(key=lambda r: (r["slot"], r["tx_index"], r["input_idx"]))
    return out


def compute_curve_shape_vector(
    trades: list[dict[str, Any]],
    *,
    num_quantiles: int = 8,
) -> dict[str, Any]:
    """Compute a deterministic, scale-invariant integer curve-shape fingerprint vector (bps).

    Components (`shape_score_vector_bps`, length `num_quantiles + 4` = 12 by default):
      - `normalized_price_profile_bps` (`num_quantiles` entries in `0..10_000`):
        Exact integer linear-interpolated price silhouette normalized onto `[0, 10_000]`.
      - `structural_vector_bps` (4 entries in `0..10_000`):
        [time_to_peak_bps, peak_to_end_drawdown_bps, early_volume_frontload_bps, buy_sell_shift_bps]
    """
    q_count = require_positive_int(num_quantiles, "num_quantiles")
    if q_count < 2:
        raise ValueError("num_quantiles must be >= 2")

    swaps = [t for t in trades if t["side"] in {"BUY", "SELL"}]
    priced = [t for t in swaps if t["price_units"] is not None]
    if not priced:
        return {
            "defined": False,
            "priced_swap_count": 0,
            "normalized_price_profile_bps": [],
            "structural_vector_bps": [],
            "shape_score_vector_bps": [],
            "shape_fingerprint_sha256": None,
        }

    prices = [int(t["price_units"]) for t in priced]
    m = len(prices)
    p_min = min(prices)
    p_max = max(prices)

    # Exact integer linear interpolation at q / (q_count - 1) across indices 0..(m-1)
    profile_bps: list[int] = []
    if m == 1 or p_max == p_min:
        profile_bps = [5_000] * q_count
    else:
        span = p_max - p_min
        denom_q = q_count - 1
        for q in range(q_count):
            # Position = q * (m - 1) / denom_q
            pos_num = q * (m - 1)
            lo_idx = pos_num // denom_q
            rem = pos_num % denom_q
            if rem == 0 or lo_idx >= m - 1:
                interp_num = prices[lo_idx] * denom_q
            else:
                interp_num = prices[lo_idx] * (denom_q - rem) + prices[lo_idx + 1] * rem
            # Normalize: ((interp_num / denom_q) - p_min) * BPS_SCALE / span
            norm_bps = div_round_half_up((interp_num - p_min * denom_q) * BPS_SCALE, span * denom_q)
            profile_bps.append(clamp_int(norm_bps, 0, BPS_SCALE))

    # Structural descriptors (all exact integer bps in 0..10_000)
    peak_idx = 0
    for i, p in enumerate(prices):
        if p == p_max:
            peak_idx = i
            break
    time_to_peak_bps = div_round_half_up(peak_idx * BPS_SCALE, m - 1) if m > 1 else 0
    end_price = prices[-1]
    peak_to_end_drawdown_bps = (
        clamp_int(div_round_half_up((p_max - end_price) * BPS_SCALE, p_max), 0, BPS_SCALE)
        if p_max > 0
        else 0
    )

    total_vol = sum(t["amount_quote"] for t in swaps)
    early_cutoff = max(1, div_ceil(len(swaps), 4))
    early_vol = sum(t["amount_quote"] for t in swaps[:early_cutoff])
    early_frontload_bps = (
        clamp_int(div_round_half_up(early_vol * BPS_SCALE, total_vol), 0, BPS_SCALE)
        if total_vol > 0
        else 0
    )

    half_cut = max(1, len(swaps) // 2)
    first_half = swaps[:half_cut]
    second_half = swaps[half_cut:]
    fh_vol = sum(t["amount_quote"] for t in first_half)
    sh_vol = sum(t["amount_quote"] for t in second_half)
    fh_buy_bps = (
        div_round_half_up(sum(t["amount_quote"] for t in first_half if t["side"] == "BUY") * BPS_SCALE, fh_vol)
        if fh_vol > 0
        else 5_000
    )
    sh_buy_bps = (
        div_round_half_up(sum(t["amount_quote"] for t in second_half if t["side"] == "BUY") * BPS_SCALE, sh_vol)
        if sh_vol > 0
        else 5_000
    )
    buy_sell_shift_bps = clamp_int(fh_buy_bps - sh_buy_bps, 0, BPS_SCALE)

    structural = [time_to_peak_bps, peak_to_end_drawdown_bps, early_frontload_bps, buy_sell_shift_bps]
    combined = profile_bps + structural
    canonical_bytes = json.dumps(combined, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(canonical_bytes).hexdigest()

    return {
        "defined": True,
        "priced_swap_count": m,
        "normalized_price_profile_bps": profile_bps,
        "structural_vector_bps": structural,
        "structural_labels": [
            "time_to_peak_bps",
            "peak_to_end_drawdown_bps",
            "early_volume_frontload_bps",
            "buy_sell_shift_bps",
        ],
        "shape_score_vector_bps": combined,
        "shape_fingerprint_sha256": digest,
    }


def compare_curve_shape_vectors(vec_a: list[int], vec_b: list[int]) -> dict[str, int]:
    """Exact integer L1 & cosine similarity (in bps `0..10_000`) between two curve shape vectors."""
    if len(vec_a) != len(vec_b) or not vec_a:
        raise ValueError(f"shape vectors must be non-empty and equal length, got {len(vec_a)} vs {len(vec_b)}")
    a = [require_non_negative_int(v, "vec_a") for v in vec_a]
    b = [require_non_negative_int(v, "vec_b") for v in vec_b]

    mean_abs_diff = div_round_half_up(sum(abs(x - y) for x, y in zip(a, b)), len(a))
    l1_sim_bps = clamp_int(BPS_SCALE - mean_abs_diff, 0, BPS_SCALE)

    dot = sum(x * y for x, y in zip(a, b))
    norm2_a = sum(x * x for x in a)
    norm2_b = sum(y * y for y in b)
    if norm2_a == 0 and norm2_b == 0:
        cos_sim_bps = BPS_SCALE
    elif norm2_a == 0 or norm2_b == 0:
        cos_sim_bps = 0
    else:
        # Exact floor/round of (dot * BPS_SCALE) / sqrt(norm2_a * norm2_b)
        prod_norm2 = norm2_a * norm2_b
        denom_int = math.isqrt(prod_norm2)
        if denom_int == 0:
            cos_sim_bps = 0
        else:
            # High-precision scaled integer sqrt so rounding is exact to 1 bps
            scaled_radicand = prod_norm2 * (BPS_SCALE * BPS_SCALE)
            scaled_denom = math.isqrt(scaled_radicand)
            cos_sim_bps = clamp_int(div_round_half_up(dot * BPS_SCALE * BPS_SCALE, scaled_denom), 0, BPS_SCALE)

    return {
        "l1_similarity_bps": l1_sim_bps,
        "cosine_similarity_bps": cos_sim_bps,
        "mean_abs_diff_bps": mean_abs_diff,
    }


def analyze_block0_and_curve_shape(
    creation_slot: int,
    trades: list[dict[str, Any]] | None,
    *,
    early_window_slots: int = 2,
    reference_curve_fingerprints: list[dict[str, Any]] | None = None,
    block0_volume_threshold_bps: int = BLOCK0_VOLUME_SHARE_THRESHOLD_BPS,
    cosine_match_threshold_bps: int = CURVE_COSINE_MATCH_BPS,
    l1_match_threshold_bps: int = CURVE_L1_MATCH_BPS,
) -> dict[str, Any]:
    """(c) Detect Block-0 bundled early buying & identical curve-shape fingerprints."""
    c_slot = require_non_negative_int(creation_slot, "creation_slot")
    early_win = require_non_negative_int(early_window_slots, "early_window_slots")
    norm_trades = _normalize_trades(trades)
    swaps = [t for t in norm_trades if t["side"] in {"BUY", "SELL"}]
    buys = [t for t in swaps if t["side"] == "BUY"]

    block0_buys = [t for t in buys if t["slot"] == c_slot]
    early_buys = [t for t in buys if c_slot <= t["slot"] <= c_slot + early_win]

    total_buy_count = len(buys)
    block0_buy_count = len(block0_buys)
    early_buy_count = len(early_buys)

    total_buy_vol = sum(t["amount_quote"] for t in buys)
    block0_buy_vol = sum(t["amount_quote"] for t in block0_buys)
    early_buy_vol = sum(t["amount_quote"] for t in early_buys)

    block0_vol_share_bps = (
        clamp_int(div_round_half_up(block0_buy_vol * BPS_SCALE, total_buy_vol), 0, BPS_SCALE)
        if total_buy_vol > 0
        else 0
    )
    early_vol_share_bps = (
        clamp_int(div_round_half_up(early_buy_vol * BPS_SCALE, total_buy_vol), 0, BPS_SCALE)
        if total_buy_vol > 0
        else 0
    )

    # Bundled Block-0 buys: explicit shared bundle_id OR contiguous tx_index cluster (gap <= 1) of >= 2 buys
    bundle_groups: dict[str, int] = {}
    for b in block0_buys:
        if b["bundle_id"] is not None:
            bundle_groups[b["bundle_id"]] = bundle_groups.get(b["bundle_id"], 0) + 1

    contiguous_flags = [False] * len(block0_buys)
    for i in range(len(block0_buys) - 1):
        if block0_buys[i + 1]["tx_index"] - block0_buys[i]["tx_index"] <= 1:
            contiguous_flags[i] = True
            contiguous_flags[i + 1] = True

    bundled_buy_count = 0
    bundled_buy_vol = 0
    for i, b in enumerate(block0_buys):
        in_named_bundle = b["bundle_id"] is not None and bundle_groups.get(b["bundle_id"], 0) >= 2
        if in_named_bundle or contiguous_flags[i]:
            bundled_buy_count += 1
            bundled_buy_vol += b["amount_quote"]

    # Concentration across distinct public addresses in Block-0 (strictly non-attributed!)
    addr_vol: dict[str, int] = {}
    for b in block0_buys:
        addr_vol[b["trader"]] = addr_vol.get(b["trader"], 0) + b["amount_quote"]

    if block0_buy_vol > 0:
        top_addr_share_bps = clamp_int(
            div_round_half_up(max(addr_vol.values()) * BPS_SCALE, block0_buy_vol), 0, BPS_SCALE
        )
        # HHI = sum(s_i^2) scaled to 0..10_000 bps: sum(v_i^2) * 10_000 / V^2
        hhi_bps = clamp_int(
            div_round_half_up(sum(v * v for v in addr_vol.values()) * BPS_SCALE, block0_buy_vol * block0_buy_vol),
            0,
            BPS_SCALE,
        )
    else:
        top_addr_share_bps = 0
        hhi_bps = 0

    block0_buyers = set(addr_vol.keys())
    early_sellers = {
        t["trader"] for t in swaps
        if t["side"] == "SELL" and c_slot <= t["slot"] <= c_slot + early_win
    }
    early_flip_addresses_count = len(block0_buyers & early_sellers)

    block0_buy_rate_ci = wilson_interval_95(block0_buy_count, total_buy_count)
    block0_bundled_rate_ci = wilson_interval_95(bundled_buy_count, block0_buy_count)

    block0_bundle_detected = block0_buy_count >= 2 and (
        block0_vol_share_bps >= block0_volume_threshold_bps or bundled_buy_count >= 2
    )

    # Deterministic curve-shape fingerprinting & reference comparison
    curve = compute_curve_shape_vector(norm_trades)
    shape_matches: list[dict[str, Any]] = []
    if curve["defined"] and reference_curve_fingerprints:
        vec = curve["shape_score_vector_bps"]
        for idx, ref in enumerate(reference_curve_fingerprints):
            if not isinstance(ref, dict):
                raise TypeError(f"reference_curve_fingerprints[{idx}] must be a dict")
            ref_id = str(ref.get("launch_id", f"ref-{idx}"))
            ref_vec = ref.get("shape_score_vector_bps") or ref.get("shape_vector_bps")
            if not isinstance(ref_vec, list) or len(ref_vec) != len(vec):
                raise ValueError(
                    f"reference_curve_fingerprints[{idx}] requires list of length {len(vec)}"
                )
            sim = compare_curve_shape_vectors(vec, ref_vec)
            matched = (
                sim["cosine_similarity_bps"] >= cosine_match_threshold_bps
                and sim["l1_similarity_bps"] >= l1_match_threshold_bps
            )
            shape_matches.append(
                {
                    "launch_id": ref_id,
                    "cosine_similarity_bps": sim["cosine_similarity_bps"],
                    "l1_similarity_bps": sim["l1_similarity_bps"],
                    "mean_abs_diff_bps": sim["mean_abs_diff_bps"],
                    "identical_shape_match": matched,
                }
            )
        shape_matches.sort(key=lambda r: (r["cosine_similarity_bps"], r["l1_similarity_bps"]), reverse=True)

    matched_refs = [m for m in shape_matches if m["identical_shape_match"]]
    identical_curve_detected = len(matched_refs) > 0

    return {
        "analyzed": len(swaps) > 0,
        "creation_slot": c_slot,
        "early_window_slots": early_win,
        "block0_bundle_detected": block0_bundle_detected,
        "identical_curve_shape_detected": identical_curve_detected,
        "total_buy_count": total_buy_count,
        "block0_buy_count": block0_buy_count,
        "early_window_buy_count": early_buy_count,
        "block0_bundled_buy_count": bundled_buy_count,
        "block0_distinct_addresses": len(block0_buyers),
        "early_buy_and_sell_address_overlap_count": early_flip_addresses_count,
        "total_buy_quote_volume": total_buy_vol,
        "block0_buy_quote_volume": block0_buy_vol,
        "block0_bundled_quote_volume": bundled_buy_vol,
        "block0_volume_share_bps": block0_vol_share_bps,
        "block0_volume_share_pct": format_bps(block0_vol_share_bps),
        "early_window_volume_share_bps": early_vol_share_bps,
        "top_address_block0_share_bps": top_addr_share_bps,
        "block0_address_hhi_bps": hhi_bps,
        "block0_buy_rate_ci_95": block0_buy_rate_ci.to_dict(),
        "block0_bundled_rate_ci_95": block0_bundled_rate_ci.to_dict(),
        "curve_shape": curve,
        "curve_shape_comparisons": shape_matches,
        "matched_reference_launches": [m["launch_id"] for m in matched_refs],
        "attribution_limit": (
            "Distinct address counts, HHI concentration, and curve-shape similarity are "
            "strictly descriptive metrics; public addresses do not establish operator identity."
        ),
    }


def analyze_jit_sandwich(trades: list[dict[str, Any]] | None) -> dict[str, Any]:
    """(d) Detect same-slot JIT sandwich patterns (swap sandwiches & JIT liquidity brackets)."""
    norm_trades = _normalize_trades(trades)
    swaps = [t for t in norm_trades if t["side"] in {"BUY", "SELL"}]
    if not norm_trades:
        return {
            "analyzed": False,
            "jit_sandwich_detected": False,
            "total_swaps_analyzed": 0,
            "active_slots_count": 0,
            "affected_slots_count": 0,
            "swap_sandwich_count": 0,
            "jit_liquidity_sandwich_count": 0,
            "sandwiched_victim_swap_count": 0,
            "total_estimated_gross_spread_quote": 0,
            "sandwiched_swap_rate_ci_95": wilson_interval_95(0, 0).to_dict(),
            "affected_slot_rate_ci_95": wilson_interval_95(0, 0).to_dict(),
            "patterns": [],
        }

    # Group events by slot (already sorted by tx_index)
    by_slot: dict[int, list[dict[str, Any]]] = {}
    for ev in norm_trades:
        by_slot.setdefault(ev["slot"], []).append(ev)

    swap_slots = {t["slot"] for t in swaps}
    affected_slots: set[int] = set()
    sandwiched_victim_ids: set[int] = set()
    patterns: list[dict[str, Any]] = []
    swap_sandwich_count = 0
    jit_liq_sandwich_count = 0
    total_gross_spread = 0

    for slot, events in sorted(by_slot.items()):
        # 1. Swap sandwich: BUY -> victim BUY(s) -> SELL or SELL -> victim SELL(s) -> BUY
        #    by the same bracketing public address within the same slot.
        used_legs: set[int] = set()
        for i in range(len(events)):
            front = events[i]
            if i in used_legs or front["side"] not in {"BUY", "SELL"}:
                continue
            expected_back_side = "SELL" if front["side"] == "BUY" else "BUY"
            for j in range(i + 2, len(events)):
                back = events[j]
                if j in used_legs or back["side"] != expected_back_side:
                    continue
                if back["trader"] != front["trader"]:
                    continue
                victims = [
                    events[m]
                    for m in range(i + 1, j)
                    if events[m]["side"] == front["side"] and events[m]["trader"] != front["trader"]
                ]
                if not victims:
                    continue
                used_legs.add(i)
                used_legs.add(j)
                swap_sandwich_count += 1
                affected_slots.add(slot)
                for v in victims:
                    sandwiched_victim_ids.add(v["input_idx"])

                if front["side"] == "BUY":
                    gross_spread = back["amount_quote"] - front["amount_quote"]
                else:
                    gross_spread = front["amount_quote"] - back["amount_quote"]
                total_gross_spread += max(0, gross_spread)

                # Victim price impact relative to front-run execution price
                impact_bps_list: list[int] = []
                if front["price_units"] is not None:
                    fp = front["price_units"]
                    for v in victims:
                        if v["price_units"] is not None:
                            delta = (v["price_units"] - fp) if front["side"] == "BUY" else (fp - v["price_units"])
                            impact_bps_list.append(div_round_half_up(delta * BPS_SCALE, fp))
                max_victim_impact_bps = max(impact_bps_list) if impact_bps_list else None

                patterns.append(
                    {
                        "pattern_type": "SWAP_SANDWICH_LONG" if front["side"] == "BUY" else "SWAP_SANDWICH_REVERSE",
                        "slot": slot,
                        "front_tx_index": front["tx_index"],
                        "back_tx_index": back["tx_index"],
                        "victim_count": len(victims),
                        "victim_tx_indices": [v["tx_index"] for v in victims],
                        "bracketing_address_tag": hashlib.sha256(front["trader"].encode("utf-8")).hexdigest()[:12],
                        "front_quote": front["amount_quote"],
                        "back_quote": back["amount_quote"],
                        "estimated_gross_spread_quote": gross_spread,
                        "positive_gross_spread": gross_spread > 0,
                        "max_victim_price_impact_bps": max_victim_impact_bps,
                    }
                )
                break

        # 2. JIT Liquidity bracket: ADD_LIQ -> victim swap(s) -> REMOVE_LIQ by same address in same slot
        used_liq_legs: set[int] = set()
        for i in range(len(events)):
            add_ev = events[i]
            if i in used_liq_legs or add_ev["side"] != "ADD_LIQ":
                continue
            for j in range(i + 2, len(events)):
                rem_ev = events[j]
                if j in used_liq_legs or rem_ev["side"] != "REMOVE_LIQ":
                    continue
                if rem_ev["trader"] != add_ev["trader"]:
                    continue
                victims = [
                    events[m]
                    for m in range(i + 1, j)
                    if events[m]["side"] in {"BUY", "SELL"} and events[m]["trader"] != add_ev["trader"]
                ]
                if not victims:
                    continue
                used_liq_legs.add(i)
                used_liq_legs.add(j)
                jit_liq_sandwich_count += 1
                affected_slots.add(slot)
                for v in victims:
                    sandwiched_victim_ids.add(v["input_idx"])
                gross_spread = rem_ev["amount_quote"] - add_ev["amount_quote"]
                total_gross_spread += max(0, gross_spread)
                patterns.append(
                    {
                        "pattern_type": "JIT_LIQUIDITY_BRACKET",
                        "slot": slot,
                        "front_tx_index": add_ev["tx_index"],
                        "back_tx_index": rem_ev["tx_index"],
                        "victim_count": len(victims),
                        "victim_tx_indices": [v["tx_index"] for v in victims],
                        "bracketing_address_tag": hashlib.sha256(add_ev["trader"].encode("utf-8")).hexdigest()[:12],
                        "front_quote": add_ev["amount_quote"],
                        "back_quote": rem_ev["amount_quote"],
                        "estimated_gross_spread_quote": gross_spread,
                        "positive_gross_spread": gross_spread > 0,
                        "max_victim_price_impact_bps": None,
                    }
                )
                break

    sandwiched_count = len(sandwiched_victim_ids)
    sandwiched_ci = wilson_interval_95(sandwiched_count, len(swaps))
    affected_slot_ci = wilson_interval_95(len(affected_slots), len(swap_slots))

    return {
        "analyzed": True,
        "jit_sandwich_detected": (swap_sandwich_count + jit_liq_sandwich_count) > 0,
        "total_swaps_analyzed": len(swaps),
        "active_slots_count": len(swap_slots),
        "affected_slots_count": len(affected_slots),
        "swap_sandwich_count": swap_sandwich_count,
        "jit_liquidity_sandwich_count": jit_liq_sandwich_count,
        "sandwiched_victim_swap_count": sandwiched_count,
        "total_estimated_gross_spread_quote": total_gross_spread,
        "sandwiched_swap_rate_ci_95": sandwiched_ci.to_dict(),
        "affected_slot_rate_ci_95": affected_slot_ci.to_dict(),
        "patterns": patterns,
    }


def audit_launch_forensics(
    *,
    pool_id: str = "unspecified-pool",
    creation_slot: int = 0,
    declared_fee_bps: int = 0,
    protocol_fee_bps: int = 0,
    transfer_tax_bps: int = 0,
    dynamic_fee_bps: int = 0,
    swap_samples: list[dict[str, Any]] | None = None,
    price_ladder: list[dict[str, Any]] | None = None,
    trades: list[dict[str, Any]] | None = None,
    early_window_slots: int = 2,
    reference_curve_fingerprints: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run all 4 descriptive on-chain pool & launch forensic measurements.

    Detects:
      (a) Fee-trap pools (effective fee >= 5000 bps / 50%-98%)
      (b) Empty-pool artificial price ladders (liquidity cliffs / hollow depth ratios)
      (c) Block-0 creation-slot bundled early buying & identical curve-shape fingerprinting
      (d) Same-slot JIT sandwich ordering patterns

    Emits strictly descriptive quantitative metrics, Wilson 95% confidence intervals,
    and an explicit non-attribution notice.
    """
    pid = str(pool_id).strip() or "unspecified-pool"
    fee_res = analyze_fee_trap(
        declared_fee_bps=declared_fee_bps,
        protocol_fee_bps=protocol_fee_bps,
        transfer_tax_bps=transfer_tax_bps,
        dynamic_fee_bps=dynamic_fee_bps,
        swap_samples=swap_samples,
    )
    ladder_res = analyze_price_ladder(price_ladder)
    block0_res = analyze_block0_and_curve_shape(
        creation_slot=creation_slot,
        trades=trades,
        early_window_slots=early_window_slots,
        reference_curve_fingerprints=reference_curve_fingerprints,
    )
    jit_res = analyze_jit_sandwich(trades)

    signals: list[str] = []
    if fee_res["fee_trap_detected"]:
        signals.append("FEE_TRAP_GE_5000_BPS")
    if fee_res["in_book_70_98_band"]:
        signals.append("FEE_TRAP_70_TO_98_PCT_BAND")
    if fee_res["hidden_fee_discrepancy_bps"] >= 500:
        signals.append("HIDDEN_REALIZED_FEE_GAP")
    if ladder_res["hollow_ladder_detected"]:
        signals.append("HOLLOW_PRICE_LADDER")
    if block0_res["block0_bundle_detected"]:
        signals.append("BLOCK0_BUNDLED_EARLY_BUYING")
    if block0_res["identical_curve_shape_detected"]:
        signals.append("IDENTICAL_CURVE_SHAPE_MATCH")
    if jit_res["jit_sandwich_detected"]:
        signals.append("SAME_SLOT_JIT_SANDWICH")

    summary_parts = [
        f"Pool `{pid}` effective fee measured at {fee_res['effective_fee_pct']} "
        f"({fee_res['effective_fee_bps']} bps, tier={fee_res['classification']}).",
    ]
    if ladder_res["analyzed"]:
        summary_parts.append(
            f"Price ladder ({ladder_res['level_count']} bins) hollow depth ratio="
            f"{ladder_res['hollow_depth_ratio_pct']}, interior voids={ladder_res['interior_void_count']}, "
            f"empty-bin Wilson 95% CI={ladder_res['empty_bin_rate_ci_95']['interval_pct']}."
        )
    if block0_res["analyzed"]:
        summary_parts.append(
            f"Creation-slot ({block0_res['creation_slot']}) buys={block0_res['block0_buy_count']}/"
            f"{block0_res['total_buy_count']} (Wilson 95% CI={block0_res['block0_buy_rate_ci_95']['interval_pct']}), "
            f"volume share={block0_res['block0_volume_share_pct']}, "
            f"bundled={block0_res['block0_bundled_buy_count']}."
        )
    if jit_res["analyzed"]:
        summary_parts.append(
            f"Same-slot JIT patterns={jit_res['swap_sandwich_count']} swap sandwiches + "
            f"{jit_res['jit_liquidity_sandwich_count']} JIT liquidity brackets "
            f"(sandwiched-swap Wilson 95% CI={jit_res['sandwiched_swap_rate_ci_95']['interval_pct']})."
        )
    summary_parts.append("Public addresses do not establish operator identity.")

    return {
        "schema_version": SCHEMA_VERSION,
        "pool_id": pid,
        "ethos_mode": "descriptive_measurement_only",
        "non_attribution_notice": NON_ATTRIBUTION_NOTICE,
        "descriptive_ethos": DESCRIPTIVE_ETHOS_NOTICE,
        "public_standards_scope": PUBLIC_STANDARDS_SCOPE_NOTICE,
        "public_standards_referenced": ["the-book", "SlotReferenceFee", "EIP-8429", "stacc-ladder"],
        "signals_triggered": signals,
        "signal_count": len(signals),
        "fee_trap": fee_res,
        "price_ladder": ladder_res,
        "block0_and_curve_shape": block0_res,
        "jit_sandwich": jit_res,
        "descriptive_summary": " ".join(summary_parts),
    }


# ---------------------------------------------------------------------------
# 2. Quadratic `SlotReferenceFee` / `EIP-8429` Bot-Defense Simulator
# ---------------------------------------------------------------------------

def compute_quadratic_surcharge_bps(
    call_index_k: int,
    *,
    base_bps: int = DEFAULT_BASE_BPS,
    max_bps: int = DEFAULT_MAX_BPS,
) -> int:
    """Exact integer quadratic repetition fee surcharge:
        k = 1           -> 0 bps (human single swap in slot/window pays ZERO surcharge)
        k = 2, 3, ...   -> min(max_bps, base_bps * (k - 1)^2)
    """
    k = require_positive_int(call_index_k, "call_index_k")
    b = require_non_negative_int(base_bps, "base_bps")
    m = clamp_int(require_non_negative_int(max_bps, "max_bps"), 0, BPS_SCALE)
    if k == 1:
        return 0
    raw = b * (k - 1) * (k - 1)
    return m if raw > m else raw


def build_quadratic_schedule(
    *,
    max_k: int = 12,
    base_bps: int = DEFAULT_BASE_BPS,
    max_bps: int = DEFAULT_MAX_BPS,
) -> list[dict[str, Any]]:
    """Build an exact table of quadratic surcharges for call index `k = 1..max_k`."""
    mk = require_positive_int(max_k, "max_k")
    b = require_non_negative_int(base_bps, "base_bps")
    m = clamp_int(require_non_negative_int(max_bps, "max_bps"), 0, BPS_SCALE)
    rows: list[dict[str, Any]] = []
    for k in range(1, mk + 1):
        uncapped = b * (k - 1) * (k - 1)
        surcharge = m if uncapped > m else uncapped
        rows.append(
            {
                "k": k,
                "uncapped_bps": uncapped,
                "surcharge_bps": surcharge,
                "surcharge_pct": format_bps(surcharge),
                "capped": uncapped > m,
            }
        )
    return rows


def check_stale_quote_shield(
    *,
    current_slot: int,
    quote_slot: int | None = None,
    quoted_price_units: int | None = None,
    reference_price_units: int | None = None,
    max_quote_age_slots: int = DEFAULT_MAX_QUOTE_AGE_SLOTS,
    max_price_deviation_bps: int = DEFAULT_MAX_PRICE_DEVIATION_BPS,
) -> dict[str, Any]:
    """Evaluate `stacc-ladder` / `EIP-8429` stale-quote shield bounds in exact integer arithmetic."""
    cur_slot = require_non_negative_int(current_slot, "current_slot")
    max_age = require_non_negative_int(max_quote_age_slots, "max_quote_age_slots")
    max_dev = clamp_int(require_non_negative_int(max_price_deviation_bps, "max_price_deviation_bps"), 0, BPS_SCALE)

    reasons: list[str] = []
    quote_age_slots: int | None = None
    price_deviation_bps: int | None = None

    if quote_slot is not None:
        q_slot = require_non_negative_int(quote_slot, "quote_slot")
        quote_age_slots = cur_slot - q_slot
        if quote_age_slots < 0:
            reasons.append("INVALID_FUTURE_QUOTE_SLOT")
        elif quote_age_slots > max_age:
            reasons.append("QUOTE_AGE_EXCEEDED")

    if quoted_price_units is not None and reference_price_units is not None:
        qp = require_positive_int(quoted_price_units, "quoted_price_units")
        rp = require_positive_int(reference_price_units, "reference_price_units")
        price_deviation_bps = div_round_half_up(abs(qp - rp) * BPS_SCALE, rp)
        if price_deviation_bps > max_dev:
            reasons.append("PRICE_DEVIATION_EXCEEDED")

    return {
        "passed": len(reasons) == 0,
        "rejected": len(reasons) > 0,
        "reasons": reasons,
        "quote_age_slots": quote_age_slots,
        "max_quote_age_slots": max_age,
        "price_deviation_bps": price_deviation_bps,
        "max_price_deviation_bps": max_dev,
    }


def simulate_quadratic_bot_ratchet(
    swaps: list[dict[str, Any]],
    *,
    base_bps: int = DEFAULT_BASE_BPS,
    max_bps: int = DEFAULT_MAX_BPS,
    protocol_base_fee_bps: int = 0,
    window_slots: int = DEFAULT_WINDOW_SLOTS,
    counter_scope: str = "pool",
    flat_comparison_bps: int = DEFAULT_FLAT_COMPARISON_BPS,
    max_quote_age_slots: int = DEFAULT_MAX_QUOTE_AGE_SLOTS,
    max_price_deviation_bps: int = DEFAULT_MAX_PRICE_DEVIATION_BPS,
    enforce_stale_quote_shield: bool = True,
) -> dict[str, Any]:
    """Simulate `SlotReferenceFee` / `EIP-8429` quadratic bot-defense fee ratchet vs flat fee replay.

    Formula:
      - Swap #1 in a slot/window (`k = 1`): `0 bps` extra surcharge (human user = `0 bps` surcharge!)
      - Repeated calls in same slot/window (`k = 2, 3, ...`): `min(max_bps, base_bps * (k - 1)^2)`

    `counter_scope`:
      - `"pool"` (default): pool-wide slot/window counter — Sybil-resistant against splitting
        a serial bot loop across multiple fresh addresses in the same slot.
      - `"actor"`: per-address slot/window counter.

    Replay cohorts (`actor_type`: `"human" | "bot" | "unknown"`) are scenario labels for
    comparative simulation only, not on-chain operator attributions.
    """
    b_bps = require_non_negative_int(base_bps, "base_bps")
    m_bps = clamp_int(require_non_negative_int(max_bps, "max_bps"), 0, BPS_SCALE)
    proto_bps = clamp_int(require_non_negative_int(protocol_base_fee_bps, "protocol_base_fee_bps"), 0, BPS_SCALE)
    win_slots = require_positive_int(window_slots, "window_slots")
    flat_bps = clamp_int(require_non_negative_int(flat_comparison_bps, "flat_comparison_bps"), 0, BPS_SCALE)
    max_age = require_non_negative_int(max_quote_age_slots, "max_quote_age_slots")
    max_dev = clamp_int(require_non_negative_int(max_price_deviation_bps, "max_price_deviation_bps"), 0, BPS_SCALE)
    scope = str(counter_scope).strip().lower()
    if scope not in {"pool", "actor"}:
        raise ValueError(f"counter_scope must be 'pool' or 'actor', got {counter_scope!r}")

    if not isinstance(swaps, list):
        raise TypeError("swaps must be a list of swap dicts")

    # Normalize & preserve chronological order by (slot, tx_index, input_idx)
    normalized: list[dict[str, Any]] = []
    for idx, sw in enumerate(swaps):
        if not isinstance(sw, dict):
            raise TypeError(f"swaps[{idx}] must be a dict")
        slot = require_non_negative_int(sw["slot"], f"swaps[{idx}].slot")
        tx_index = require_non_negative_int(sw.get("tx_index", idx), f"swaps[{idx}].tx_index")
        amount_in = require_positive_int(sw["amount_in"], f"swaps[{idx}].amount_in")
        actor = str(sw.get("actor", f"addr-{idx}")).strip() or f"addr-{idx}"
        cohort = str(sw.get("actor_type", "unknown")).strip().lower()
        if cohort not in {"human", "bot", "unknown"}:
            raise ValueError(f"swaps[{idx}].actor_type must be human/bot/unknown, got {cohort!r}")
        normalized.append(
            {
                "input_idx": idx,
                "slot": slot,
                "tx_index": tx_index,
                "actor": actor,
                "actor_type": cohort,
                "amount_in": amount_in,
                "quote_slot": sw.get("quote_slot"),
                "quoted_price_units": sw.get("quoted_price_units"),
                "reference_price_units": sw.get("reference_price_units"),
                "max_price_deviation_bps": sw.get("max_price_deviation_bps"),
            }
        )
    normalized.sort(key=lambda r: (r["slot"], r["tx_index"], r["input_idx"]))

    # Sliding window execution history keyed by scope
    slot_history: dict[str, list[int]] = {}
    events_out: list[dict[str, Any]] = []

    cohorts = ("human", "bot", "unknown")
    vol_by = {c: 0 for c in cohorts}
    count_by = {c: 0 for c in cohorts}
    quad_surcharge_by = {c: 0 for c in cohorts}
    quad_total_fee_by = {c: 0 for c in cohorts}
    flat_fee_by = {c: 0 for c in cohorts}

    human_zero_surcharge_count = 0
    bot_surcharged_count = 0
    stale_blocked_count = 0
    stale_blocked_volume = 0

    for sw in normalized:
        slot = sw["slot"]
        cohort = sw["actor_type"]
        amt = sw["amount_in"]
        eff_max_dev = (
            clamp_int(require_non_negative_int(sw["max_price_deviation_bps"], "max_price_deviation_bps"), 0, BPS_SCALE)
            if sw["max_price_deviation_bps"] is not None
            else max_dev
        )

        shield = check_stale_quote_shield(
            current_slot=slot,
            quote_slot=sw["quote_slot"],
            quoted_price_units=sw["quoted_price_units"],
            reference_price_units=sw["reference_price_units"],
            max_quote_age_slots=max_age,
            max_price_deviation_bps=eff_max_dev,
        )

        if enforce_stale_quote_shield and shield["rejected"]:
            stale_blocked_count += 1
            stale_blocked_volume += amt
            events_out.append(
                {
                    "slot": slot,
                    "tx_index": sw["tx_index"],
                    "actor_type": cohort,
                    "amount_in": amt,
                    "executed": False,
                    "blocked_by_stale_quote_shield": True,
                    "stale_quote_check": shield,
                    "window_call_index_k": None,
                    "quadratic_surcharge_bps": None,
                    "quadratic_total_fee_bps": None,
                    "quadratic_surcharge_units": 0,
                    "quadratic_total_fee_units": 0,
                    "flat_comparison_fee_bps": flat_bps,
                    "flat_comparison_fee_units": 0,
                }
            )
            continue

        key = "__pool__" if scope == "pool" else sw["actor"]
        window_floor = slot - win_slots + 1
        hist = [s for s in slot_history.get(key, []) if s >= window_floor]
        k = len(hist) + 1
        hist.append(slot)
        slot_history[key] = hist

        surcharge_bps = compute_quadratic_surcharge_bps(k, base_bps=b_bps, max_bps=m_bps)
        total_quad_bps = clamp_int(proto_bps + surcharge_bps, 0, BPS_SCALE)

        # Conservative ceiling for non-zero surcharge prevents dust-splitting fee evasion;
        # for surcharge_bps == 0 (human swap #1), exact fee is strictly 0.
        surcharge_units = div_ceil(amt * surcharge_bps, BPS_SCALE) if surcharge_bps > 0 else 0
        total_quad_units = div_ceil(amt * total_quad_bps, BPS_SCALE) if total_quad_bps > 0 else 0
        flat_units = div_ceil(amt * flat_bps, BPS_SCALE) if flat_bps > 0 else 0

        vol_by[cohort] += amt
        count_by[cohort] += 1
        quad_surcharge_by[cohort] += surcharge_units
        quad_total_fee_by[cohort] += total_quad_units
        flat_fee_by[cohort] += flat_units

        if cohort == "human" and surcharge_bps == 0:
            human_zero_surcharge_count += 1
        if cohort == "bot" and surcharge_bps > 0:
            bot_surcharged_count += 1

        events_out.append(
            {
                "slot": slot,
                "tx_index": sw["tx_index"],
                "actor_type": cohort,
                "amount_in": amt,
                "executed": True,
                "blocked_by_stale_quote_shield": False,
                "stale_quote_check": shield,
                "window_call_index_k": k,
                "quadratic_surcharge_bps": surcharge_bps,
                "quadratic_total_fee_bps": total_quad_bps,
                "quadratic_surcharge_units": surcharge_units,
                "quadratic_total_fee_units": total_quad_units,
                "flat_comparison_fee_bps": flat_bps,
                "flat_comparison_fee_units": flat_units,
            }
        )

    total_executed = sum(count_by.values())
    total_vol = sum(vol_by.values())
    total_quad_surcharge = sum(quad_surcharge_by.values())
    total_quad_fee = sum(quad_total_fee_by.values())
    total_flat_fee = sum(flat_fee_by.values())

    def _eff_bps(fee_u: int, vol_u: int) -> int | None:
        if vol_u <= 0:
            return None
        return clamp_int(div_round_half_up(fee_u * BPS_SCALE, vol_u), 0, BPS_SCALE)

    def _share_bps(part: int, whole: int) -> int | None:
        if whole <= 0:
            return None
        return clamp_int(div_round_half_up(part * BPS_SCALE, whole), 0, BPS_SCALE)

    human_fee_savings_units = flat_fee_by["human"] - quad_total_fee_by["human"]
    human_fee_reduction_bps = (
        div_round_half_up(human_fee_savings_units * BPS_SCALE, flat_fee_by["human"])
        if flat_fee_by["human"] > 0
        else None
    )
    bot_fee_delta_units = quad_total_fee_by["bot"] - flat_fee_by["bot"]
    bot_fee_delta_bps = (
        div_round_half_up(bot_fee_delta_units * BPS_SCALE, flat_fee_by["bot"])
        if flat_fee_by["bot"] > 0
        else None
    )

    human_zero_ci = wilson_interval_95(human_zero_surcharge_count, count_by["human"])
    bot_surcharged_ci = wilson_interval_95(bot_surcharged_count, count_by["bot"])

    return {
        "schema_version": SCHEMA_VERSION,
        "standards_model": "SlotReferenceFee / EIP-8429 / stacc-ladder",
        "non_attribution_notice": NON_ATTRIBUTION_NOTICE,
        "public_standards_scope": PUBLIC_STANDARDS_SCOPE_NOTICE,
        "parameters": {
            "base_bps": b_bps,
            "max_bps": m_bps,
            "protocol_base_fee_bps": proto_bps,
            "window_slots": win_slots,
            "counter_scope": scope,
            "flat_comparison_bps": flat_bps,
            "max_quote_age_slots": max_age,
            "max_price_deviation_bps": max_dev,
            "enforce_stale_quote_shield": enforce_stale_quote_shield,
            "formula": "surcharge_bps(k) = 0 if k == 1 else min(max_bps, base_bps * (k - 1)^2)",
        },
        "ratchet_schedule": build_quadratic_schedule(max_k=12, base_bps=b_bps, max_bps=m_bps),
        "totals": {
            "submitted_swaps": len(normalized),
            "executed_swaps": total_executed,
            "stale_quotes_blocked_count": stale_blocked_count,
            "stale_quote_volume_shielded": stale_blocked_volume,
            "total_executed_volume": total_vol,
            "human_executed_swaps": count_by["human"],
            "bot_executed_swaps": count_by["bot"],
            "unknown_executed_swaps": count_by["unknown"],
            "human_volume": vol_by["human"],
            "bot_volume": vol_by["bot"],
            "unknown_volume": vol_by["unknown"],
        },
        "comparative_extraction_replay": {
            "flat_extractive_regime": {
                "flat_fee_bps": flat_bps,
                "flat_fee_pct": format_bps(flat_bps),
                "total_fee_units": total_flat_fee,
                "human_fee_units": flat_fee_by["human"],
                "bot_fee_units": flat_fee_by["bot"],
                "overall_effective_bps": _eff_bps(total_flat_fee, total_vol),
                "human_effective_bps": _eff_bps(flat_fee_by["human"], vol_by["human"]),
                "bot_effective_bps": _eff_bps(flat_fee_by["bot"], vol_by["bot"]),
                "human_fee_burden_share_bps": _share_bps(flat_fee_by["human"], total_flat_fee),
                "bot_fee_burden_share_bps": _share_bps(flat_fee_by["bot"], total_flat_fee),
            },
            "quadratic_ratchet_regime": {
                "total_surcharge_units": total_quad_surcharge,
                "total_fee_units": total_quad_fee,
                "human_surcharge_units": quad_surcharge_by["human"],
                "human_fee_units": quad_total_fee_by["human"],
                "bot_surcharge_units": quad_surcharge_by["bot"],
                "bot_fee_units": quad_total_fee_by["bot"],
                "overall_effective_bps": _eff_bps(total_quad_fee, total_vol),
                "human_effective_bps": _eff_bps(quad_total_fee_by["human"], vol_by["human"]),
                "bot_effective_bps": _eff_bps(quad_total_fee_by["bot"], vol_by["bot"]),
                "human_fee_burden_share_bps": _share_bps(quad_total_fee_by["human"], total_quad_fee),
                "bot_fee_burden_share_bps": _share_bps(quad_total_fee_by["bot"], total_quad_fee),
            },
            "delta_quadratic_vs_flat": {
                "human_fee_savings_units": human_fee_savings_units,
                "human_fee_reduction_bps": human_fee_reduction_bps,
                "human_fee_reduction_pct": (
                    format_bps(human_fee_reduction_bps) if human_fee_reduction_bps is not None else None
                ),
                "bot_fee_delta_units": bot_fee_delta_units,
                "bot_fee_delta_bps": bot_fee_delta_bps,
                "bot_fee_delta_pct": format_bps(bot_fee_delta_bps) if bot_fee_delta_bps is not None else None,
            },
            "cohort_statistics_ci_95": {
                "human_zero_surcharge_rate": human_zero_ci.to_dict(),
                "bot_surcharged_rate": bot_surcharged_ci.to_dict(),
            },
        },
        "events": events_out,
    }


# ---------------------------------------------------------------------------
# 3. Native Amazon Ergo (<ctrl3>..<ctrl4>) & Qwen/Inkling (<tool_call>) Adapter
# ---------------------------------------------------------------------------

TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "audit_pool_forensics": {
        "name": "audit_pool_forensics",
        "access": "read_only",
        "description": (
            "Run strictly descriptive on-chain pool & launch forensics detecting fee-trap pools "
            "(>= 5000 bps / 50%-98%), empty-pool hollow price ladders, Block-0 bundled buying, "
            "identical curve-shape fingerprints, and same-slot JIT sandwich ordering with exact "
            "integer Wilson 95% confidence intervals and an explicit non-attribution notice."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "pool_id": {"type": "string"},
                "creation_slot": {"type": "integer"},
                "declared_fee_bps": {"type": "integer"},
                "protocol_fee_bps": {"type": "integer"},
                "transfer_tax_bps": {"type": "integer"},
                "dynamic_fee_bps": {"type": "integer"},
                "swap_samples": {"type": "array"},
                "price_ladder": {"type": "array"},
                "trades": {"type": "array"},
                "early_window_slots": {"type": "integer"},
                "reference_curve_fingerprints": {"type": "array"},
            },
        },
    },
    "simulate_slot_ref_fee": {
        "name": "simulate_slot_ref_fee",
        "access": "read_only",
        "description": (
            "Simulate the exact-integer SlotReferenceFee / EIP-8429 quadratic same-slot bot-defense "
            "ratchet (0 bps extra fee on swap #1, min(max_bps, base_bps * (k - 1)^2) for k >= 2), "
            "stale-quote shield checks, and comparative replay vs a flat 1% extractive fee."
        ),
        "parameters": {
            "type": "object",
            "required": ["swaps"],
            "properties": {
                "swaps": {"type": "array"},
                "base_bps": {"type": "integer"},
                "max_bps": {"type": "integer"},
                "protocol_base_fee_bps": {"type": "integer"},
                "window_slots": {"type": "integer"},
                "counter_scope": {"type": "string", "enum": ["pool", "actor"]},
                "flat_comparison_bps": {"type": "integer"},
                "max_quote_age_slots": {"type": "integer"},
                "max_price_deviation_bps": {"type": "integer"},
                "enforce_stale_quote_shield": {"type": "boolean"},
            },
        },
    },
}


@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    raw_span: tuple[int, int] = (0, 0)
    dialect: str = ""


@dataclass
class MidThoughtHop:
    hop_index: int
    dialect: str
    thinking_segment: str
    calls: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class MidThoughtTrace:
    dialect: str
    final_answer: str
    full_transcript: str
    thinking_segments: list[str]
    hops: list[MidThoughtHop]
    total_calls: int
    successful_calls: int
    error_calls: int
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
                    raw = text[idx : pos + 1]
                    try:
                        obj = json.loads(raw)
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_tool_calls(text: str) -> list[ParsedToolCall]:
    """Extract Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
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
            raw_inner = text[body_start:e].strip()
            try:
                parsed = json.loads(raw_inner)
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
                    raw_span=(s, e + len(close_tok)),
                    dialect="ergo",
                )
            )
        pos = e + len(close_tok)
    return calls


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def parse_qwen_tool_calls(text: str) -> list[ParsedToolCall]:
    """Extract Qwen / Inkling `<tool_call>` blocks (both JSON and XML `<function=...>`)."""
    calls: list[ParsedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                k = pm.group(1).strip()
                v = pm.group(2).strip("\n")
                args[k] = v
            calls.append(ParsedToolCall(name=name, arguments=args, raw_span=m.span(), dialect="qwen_xml"))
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
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]),
                    arguments=raw_args,
                    raw_span=m.span(),
                    dialect="qwen_json",
                )
            )
    return calls


def _coerce_xml_arg(value: Any, expected_type: str, key: str) -> Any:
    """Strictly parse stringified XML parameter values without allowing floats for integers."""
    if not isinstance(value, str):
        return value
    s = value.strip()
    if expected_type == "integer":
        if not re.fullmatch(r"[+-]?[0-9]+", s):
            raise TypeError(f"XML parameter {key!r} must be an exact integer string, got {value!r}")
        return int(s)
    if expected_type == "boolean":
        low = s.lower()
        if low == "true":
            return True
        if low == "false":
            return False
        raise TypeError(f"XML parameter {key!r} must be 'true' or 'false', got {value!r}")
    if expected_type == "array":
        parsed = json.loads(s)
        if not isinstance(parsed, list):
            raise TypeError(f"XML parameter {key!r} must decode to a JSON list")
        return parsed
    return value


class ForensicsBotShieldAdapter:
    """Native mid-thought tool adapter for Amazon Ergo and Qwen/Inkling models.

    Exposes two 100% read-only local exact-integer tools:
      - `audit_pool_forensics`
      - `simulate_slot_ref_fee`
    """

    def __init__(self, *, max_hops: int = 8) -> None:
        self.max_hops = require_positive_int(max_hops, "max_hops")

    @staticmethod
    def tool_schemas() -> list[dict[str, Any]]:
        """Return OpenAI / Ergo / Qwen compatible tool declarations."""
        return [
            {
                "type": "function",
                "function": {
                    "name": meta["name"],
                    "description": meta["description"],
                    "parameters": meta["parameters"],
                },
            }
            for meta in TOOL_SCHEMAS.values()
        ]

    def execute_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        from_xml: bool = False,
    ) -> dict[str, Any]:
        """Validate schema and execute a read-only forensics/bot-defense tool."""
        if name not in TOOL_SCHEMAS:
            return {
                "ok": False,
                "tool": name,
                "access": "read_only",
                "error": f"unknown_tool:{name}",
                "supported_tools": sorted(TOOL_SCHEMAS.keys()),
            }
        if not isinstance(arguments, dict):
            return {
                "ok": False,
                "tool": name,
                "access": "read_only",
                "error": "schema_validation_failed:arguments must be a dict",
            }

        schema = TOOL_SCHEMAS[name]["parameters"]
        props = schema.get("properties", {})
        required = schema.get("required", [])
        clean_args: dict[str, Any] = {}

        try:
            for req_key in required:
                if req_key not in arguments:
                    raise ValueError(f"missing required parameter: {req_key}")
            for k, v in arguments.items():
                if k not in props:
                    raise ValueError(f"unexpected parameter: {k}")
                expected_type = props[k].get("type", "string")
                coerced = _coerce_xml_arg(v, expected_type, k) if from_xml else v
                if expected_type == "integer":
                    require_int(coerced, k)
                elif expected_type == "boolean":
                    if not isinstance(coerced, bool):
                        raise TypeError(f"{k} must be a bool, got {type(coerced).__name__}")
                elif expected_type == "array":
                    if not isinstance(coerced, list):
                        raise TypeError(f"{k} must be a list, got {type(coerced).__name__}")
                elif expected_type == "string":
                    if not isinstance(coerced, str):
                        raise TypeError(f"{k} must be a str, got {type(coerced).__name__}")
                clean_args[k] = coerced

            if name == "audit_pool_forensics":
                result = audit_launch_forensics(**clean_args)
            elif name == "simulate_slot_ref_fee":
                result = simulate_quadratic_bot_ratchet(**clean_args)
            else:  # pragma: no cover - guarded above
                raise ValueError(f"unhandled tool: {name}")

            return {
                "ok": True,
                "tool": name,
                "access": "read_only",
                "source": "local_exact_forensics_engine",
                "result": result,
            }
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            return {
                "ok": False,
                "tool": name,
                "access": "read_only",
                "error": f"schema_validation_failed:{exc}",
            }

    def _run_calls(self, parsed: list[ParsedToolCall]) -> tuple[list[dict[str, Any]], int, int]:
        recs: list[dict[str, Any]] = []
        ok_count = 0
        err_count = 0
        for c in parsed:
            res = self.execute_tool(c.name, c.arguments, from_xml=(c.dialect == "qwen_xml"))
            if res.get("ok"):
                ok_count += 1
            else:
                err_count += 1
            recs.append({"name": c.name, "arguments": c.arguments, "dialect": c.dialect, "response": res})
        return recs, ok_count, err_count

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
        total_calls = ok_calls = err_calls = 0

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
                    total_calls=total_calls,
                    successful_calls=ok_calls,
                    error_calls=err_calls,
                )
            recs, ok_n, err_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            err_calls += err_n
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
            total_calls=total_calls,
            successful_calls=ok_calls,
            error_calls=err_calls,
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
        total_calls = ok_calls = err_calls = 0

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
                    total_calls=total_calls,
                    successful_calls=ok_calls,
                    error_calls=err_calls,
                )
            recs, ok_n, err_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            err_calls += err_n
            hops.append(MidThoughtHop(hop_idx, "ergo_multiturn", thought_part, recs))
            resume = (
                "".join(
                    f"\nCodeExecutor<ctrl0>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl100>"
                    for r in recs
                )
                + "\nAssistant<ctrl0><ctrl1>"
            )
            stream += resume
            transcript += resume

        return MidThoughtTrace(
            dialect="ergo_multiturn",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=thinking,
            hops=hops,
            total_calls=total_calls,
            successful_calls=ok_calls,
            error_calls=err_calls,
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
        total_calls = ok_calls = err_calls = 0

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
                    total_calls=total_calls,
                    successful_calls=ok_calls,
                    error_calls=err_calls,
                )
            recs, ok_n, err_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            err_calls += err_n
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
            total_calls=total_calls,
            successful_calls=ok_calls,
            error_calls=err_calls,
            stopped_reason="max_hops_exceeded",
        )


# ---------------------------------------------------------------------------
# 4. Deterministic Offline Demonstration & CLI
# ---------------------------------------------------------------------------

def run_offline_demo() -> dict[str, Any]:
    """Run a self-contained deterministic offline demo covering both analyzers."""
    forensics_sample = audit_launch_forensics(
        pool_id="demo-pool-001",
        creation_slot=1_000,
        declared_fee_bps=30,
        swap_samples=[
            {"side": "BUY", "expected_out_zero_fee": 100_000, "actual_out": 20_000},
            {"side": "SELL", "expected_out_zero_fee": 100_000, "actual_out": 5_000},
            {"side": "SELL", "expected_out_zero_fee": 200_000, "actual_out": 20_000},
        ],
        price_ladder=[
            {"price_units": 100, "liquidity_units": 1_000_000},
            {"price_units": 150, "liquidity_units": 0},
            {"price_units": 200, "liquidity_units": 0},
            {"price_units": 300, "liquidity_units": 0},
            {"price_units": 400, "liquidity_units": 0},
            {"price_units": 500, "liquidity_units": 500},
        ],
        trades=[
            {"slot": 1_000, "tx_index": 0, "trader": "addr_a", "side": "BUY", "amount_quote": 50_000, "price_units": 100, "bundle_id": "b0"},
            {"slot": 1_000, "tx_index": 1, "trader": "addr_b", "side": "BUY", "amount_quote": 45_000, "price_units": 140, "bundle_id": "b0"},
            {"slot": 1_000, "tx_index": 2, "trader": "addr_c", "side": "BUY", "amount_quote": 40_000, "price_units": 220, "bundle_id": "b0"},
            {"slot": 1_001, "tx_index": 0, "trader": "addr_arb", "side": "BUY", "amount_quote": 20_000, "price_units": 225},
            {"slot": 1_001, "tx_index": 1, "trader": "addr_user1", "side": "BUY", "amount_quote": 15_000, "price_units": 250},
            {"slot": 1_001, "tx_index": 2, "trader": "addr_arb", "side": "SELL", "amount_quote": 21_400, "price_units": 248},
            {"slot": 1_002, "tx_index": 0, "trader": "addr_a", "side": "SELL", "amount_quote": 60_000, "price_units": 160},
            {"slot": 1_003, "tx_index": 0, "trader": "addr_b", "side": "SELL", "amount_quote": 30_000, "price_units": 110},
        ],
    )

    ratchet_sample = simulate_quadratic_bot_ratchet(
        swaps=[
            # Single-swap human slots (k = 1 -> 0 bps surcharge)
            {"slot": 2_000, "tx_index": 0, "actor": "human_1", "actor_type": "human", "amount_in": 100_000, "quote_slot": 1_999, "quoted_price_units": 1_000, "reference_price_units": 1_005},
            {"slot": 2_001, "tx_index": 0, "actor": "human_2", "actor_type": "human", "amount_in": 100_000, "quote_slot": 2_001, "quoted_price_units": 1_005, "reference_price_units": 1_005},
            {"slot": 2_002, "tx_index": 0, "actor": "human_3", "actor_type": "human", "amount_in": 100_000, "quote_slot": 2_001, "quoted_price_units": 1_010, "reference_price_units": 1_012},
            # Serial same-slot bot burst (k = 1..5 -> 0, 50, 200, 450, 800 bps)
            {"slot": 2_003, "tx_index": 0, "actor": "bot_1", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 2_003, "quoted_price_units": 1_012, "reference_price_units": 1_012},
            {"slot": 2_003, "tx_index": 1, "actor": "bot_2", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 2_003, "quoted_price_units": 1_012, "reference_price_units": 1_012},
            {"slot": 2_003, "tx_index": 2, "actor": "bot_3", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 2_003, "quoted_price_units": 1_012, "reference_price_units": 1_012},
            {"slot": 2_003, "tx_index": 3, "actor": "bot_4", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 2_003, "quoted_price_units": 1_012, "reference_price_units": 1_012},
            {"slot": 2_003, "tx_index": 4, "actor": "bot_5", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 2_003, "quoted_price_units": 1_012, "reference_price_units": 1_012},
            # Stale quote blocked by shield
            {"slot": 2_004, "tx_index": 0, "actor": "bot_stale", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 1_990, "quoted_price_units": 900, "reference_price_units": 1_012},
        ],
        base_bps=50,
        max_bps=5_000,
        flat_comparison_bps=100,
    )

    return {
        "engine": "forensics-bot-shield",
        "schema_version": SCHEMA_VERSION,
        "tools_registered": sorted(TOOL_SCHEMAS.keys()),
        "forensics_demo": forensics_sample,
        "quadratic_ratchet_demo": ratchet_sample,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Exact-integer On-Chain Forensics & Quadratic Bot-Defense Mid-Thought Tooling"
    )
    parser.add_argument("--demo", action="store_true", help="Print deterministic offline demo JSON")
    parser.add_argument("--audit-json", type=str, help="Path to JSON payload for audit_launch_forensics")
    parser.add_argument("--simulate-json", type=str, help="Path to JSON payload for simulate_quadratic_bot_ratchet")
    args = parser.parse_args(argv)

    if args.audit_json:
        payload = json.loads(Path(args.audit_json).read_text(encoding="utf-8"))
        print(json.dumps(audit_launch_forensics(**payload), indent=2))
        return 0
    if args.simulate_json:
        payload = json.loads(Path(args.simulate_json).read_text(encoding="utf-8"))
        print(json.dumps(simulate_quadratic_bot_ratchet(**payload), indent=2))
        return 0

    print(json.dumps(run_offline_demo(), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
