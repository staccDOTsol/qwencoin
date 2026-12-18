#!/usr/bin/env python3
"""Exact-Integer Provider Farm ROI, Pricing & Verifier-Bounty Equilibrium Calculator.

Pure Python standard library with 100% exact integer, basis-point, and rational
(`fractions.Fraction`) arithmetic (ZERO floats in AST, ZERO `hashlib`, ZERO external deps).

Models `p4i/v2` verifiable-inference provider farms (default: 4-slot
`Inkling-2-Mini-QWork-IQ4` consensus farm, generalized to arbitrary `N`-slot fleets):
  1. Worker vs Verifier slot allocation optimizer (`W + V == N`), explicitly modeling
     ~10x cheaper prefill teacher-forcing verification vs autoregressive decode generation.
  2. Exact-integer zero-sum settlement accounting proving:
       - Honest settlement: `escrow_in == worker_payout + verifier_payout + burn`
       - Fraud slashing:    `escrow_in + bond_in == buyer_refund + worker_payout
                             + verifier_bounty + burn + bond_returned`
       - Multi-job epoch:   `supply_drift_sats == 0`
  3. Verifier-bounty equilibrium calculator deriving the exact basis-point fee `f_v*`
     where Worker and Verifier slots earn identical satoshis per GPU-hour.
  4. Game-theoretic minimum slashable bond calculator solving exact integer bounds so:
       - Absolute cheating EV is strictly negative (`EV_cheat < 0`)
       - Honest execution strictly dominates cheating (`EV_cheat < EV_honest`)
       - Verifier/challenger fraud bounty strictly exceeds verification cost
  5. Sober exact-integer farm breakeven pricing & modeled margin calculator.

Research & Candor Non-Claim Notice:
  Experimental, unaudited open-source modeling math for engineering analysis only.
  Not financial, investment, trading, or legal advice, and makes zero promise of
  revenue, profitability, token price, liquidity, yield, or return.
  Valid QWork hashes prove deterministic work-function outputs, not which GPU ran chat;
  valid signatures prove key possession only and do not prove distinct human operators
  or real-world identity.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from fractions import Fraction
import json
import sys
from typing import Any, Sequence


# ---------------------------------------------------------------------------
# Explicit Non-Claim & Modeling Scope Notice
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "p4i-farm-economics/1"

NON_CLAIM_NOTICE = (
    "Experimental, unaudited open-source research modeling tool only — not financial, "
    "investment, trading, or legal advice, and makes zero promise of revenue, profit, "
    "token price, liquidity, yield, or return. Modeled figures depend entirely on "
    "user-supplied utilization, hardware power/hosting costs, and market prices (which "
    "can fall to zero). Explicit cryptographic non-claims: a valid QWork hash proves "
    "the work-function output, not which GPU ran chat; valid signatures do not prove "
    "distinct human operators; public addresses do not prove real-world identity."
)


# ---------------------------------------------------------------------------
# Exact Integer Scale & Protocol Constants (ZERO Float)
# ---------------------------------------------------------------------------

BPS_SCALE = 10_000          # 100.00% = 10,000 basis points
MILLI_SCALE = 1_000         # 1.000 = 1,000 milli-units (milli-tok/s, milli-ratio)
MS_PER_SECOND = 1_000
MS_PER_HOUR = 3_600_000
MS_PER_DAY = 86_400_000
DAYS_PER_MONTH = 30

# Default p4i/v2 protocol accounting constants (exact integers)
DEFAULT_ESCROW_IN_SATS = 1_000
DEFAULT_VERIFIER_FEE_BPS = 1_500        # 15.00% of escrow to verifier(s)
DEFAULT_BURN_BPS = 200                  # 2.00% protocol burn
DEFAULT_SLASH_BPS = 10_000              # 100.00% of worker bond slashed on proven fraud
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000   # 50.00% of slashed bond to honest challenger/verifier
DEFAULT_AUDIT_PROBABILITY_BPS = 10_000  # 100.00% deterministic verification per job
DEFAULT_UTILIZATION_BPS = 8_000         # 80.00% modeled active slot utilization
DEFAULT_FARM_SLOTS = 4                  # 4-slot Inkling-2-Mini-QWork-IQ4 consensus farm
DEFAULT_GPU_VRAM_MIB = 80_067           # ~78.19 GiB Win-HIP VRAM envelope (illustrative)
DEFAULT_DAILY_OPEX_SATS = 50_000        # Illustrative modeled daily power/hosting opex in sats
DEFAULT_HARDWARE_CAPEX_SATS = 5_000_000 # Illustrative modeled hardware capital outlay in sats

VALID_VERIFICATION_MODES: tuple[str, ...] = (
    "teacher_forcing",
    "full_reexec",
    "bisection_spot",
)


# ---------------------------------------------------------------------------
# Exact Integer Validation & Formatting Primitives (ZERO Float)
# ---------------------------------------------------------------------------


def require_exact_int(
    value: Any,
    name: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Validate that `value` is a strict integer (rejecting `bool`, `float`, etc.)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact integer (no float/bool), got {type(value).__name__}")
    if min_val is not None and value < min_val:
        raise ValueError(f"{name} must be >= {min_val}, got {value}")
    if max_val is not None and value > max_val:
        raise ValueError(f"{name} must be <= {max_val}, got {value}")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for non-negative numerator and positive denominator."""
    require_exact_int(numerator, "numerator", min_val=0)
    require_exact_int(denominator, "denominator", min_val=1)
    return (numerator + denominator - 1) // denominator


def round_half_up_div(numerator: int, denominator: int) -> int:
    """Exact integer round-half-up division for non-negative numerator and positive denominator."""
    require_exact_int(numerator, "numerator", min_val=0)
    require_exact_int(denominator, "denominator", min_val=1)
    return (numerator * 2 + denominator) // (denominator * 2)


def bps_mul_floor(amount: int, bps: int) -> int:
    """Exact integer floor of `(amount * bps) / 10_000`."""
    require_exact_int(amount, "amount", min_val=0)
    require_exact_int(bps, "bps", min_val=0)
    return (amount * bps) // BPS_SCALE


def bps_mul_ceil(amount: int, bps: int) -> int:
    """Exact integer ceiling of `(amount * bps) / 10_000`."""
    require_exact_int(amount, "amount", min_val=0)
    require_exact_int(bps, "bps", min_val=0)
    return ceil_div(amount * bps, BPS_SCALE)


def format_bps_pct(bps: int) -> str:
    """Format integer basis points as an exact percentage string (e.g. 1250 -> '12.50%')."""
    require_exact_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    mag = -bps if bps < 0 else bps
    whole, frac = divmod(mag, 100)
    return f"{sign}{whole}.{frac:02d}%"


def format_milli(millis: int) -> str:
    """Format milli-scaled integer as exact 3-decimal string (e.g. 10313 -> '10.313')."""
    require_exact_int(millis, "millis")
    sign = "-" if millis < 0 else ""
    mag = -millis if millis < 0 else millis
    whole, frac = divmod(mag, MILLI_SCALE)
    return f"{sign}{whole}.{frac:03d}"


def format_fraction_decimal(value: Fraction, decimals: int = 3) -> str:
    """Format an exact `Fraction` to a rounded decimal string using pure integer math."""
    require_exact_int(decimals, "decimals", min_val=0, max_val=9)
    sign = "-" if value < 0 else ""
    mag = -value if value < 0 else value
    scale = 10 ** decimals
    scaled = round_half_up_div(mag.numerator * scale, mag.denominator)
    if decimals == 0:
        return f"{sign}{scaled}"
    whole, frac = divmod(scaled, scale)
    return f"{sign}{whole}.{frac:0{decimals}d}"


def conservative_int_split(total: int, parts: int) -> tuple[int, ...]:
    """Split `total` across `parts` recipients with exact zero-sum conservation.

    The first `remainder` recipients receive `quotient + 1` and the rest receive
    `quotient`, proving `sum(result) == total` and `max(result) - min(result) <= 1`.
    """
    require_exact_int(total, "total", min_val=0)
    require_exact_int(parts, "parts", min_val=1)
    q, r = divmod(total, parts)
    return tuple(q + 1 if i < r else q for i in range(parts))


# ---------------------------------------------------------------------------
# Model & Workload Profiles (Exact Integer Hardware / Throughput Specs)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ModelComputeProfile:
    """Exact-integer compute & VRAM specification for a single inference slot."""

    model_id: str
    quant: str
    slot_vram_mib: int
    decode_tok_s_milli: int
    prefill_tok_s_milli: int
    description: str

    def __post_init__(self) -> None:
        require_exact_int(self.slot_vram_mib, "slot_vram_mib", min_val=1)
        require_exact_int(self.decode_tok_s_milli, "decode_tok_s_milli", min_val=1)
        require_exact_int(self.prefill_tok_s_milli, "prefill_tok_s_milli", min_val=1)

    @property
    def prefill_to_decode_ratio_exact(self) -> Fraction:
        return Fraction(self.prefill_tok_s_milli, self.decode_tok_s_milli)

    @property
    def prefill_to_decode_ratio_milli(self) -> int:
        return round_half_up_div(self.prefill_tok_s_milli * MILLI_SCALE, self.decode_tok_s_milli)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "quant": self.quant,
            "slot_vram_mib": self.slot_vram_mib,
            "decode_tok_s_milli": self.decode_tok_s_milli,
            "decode_tok_s_str": format_milli(self.decode_tok_s_milli),
            "prefill_tok_s_milli": self.prefill_tok_s_milli,
            "prefill_tok_s_str": format_milli(self.prefill_tok_s_milli),
            "prefill_to_decode_ratio_milli": self.prefill_to_decode_ratio_milli,
            "prefill_to_decode_ratio_str": f"{format_milli(self.prefill_to_decode_ratio_milli)}x",
            "description": self.description,
        }


MODEL_PRESETS: dict[str, ModelComputeProfile] = {
    "Inkling-2-Mini-QWork-IQ4": ModelComputeProfile(
        model_id="Inkling-2-Mini-QWork-IQ4",
        quant="IQ4_NL",
        slot_vram_mib=18_424,
        decode_tok_s_milli=13_900,
        prefill_tok_s_milli=143_350,
        description=(
            "26.07B/3.14B active sparse model in IQ4_NL (~17.99 GiB/slot; 4 slots fit in "
            "78-102 GiB unified VRAM; ~10.313x prefill vs decode ratio)."
        ),
    ),
    "Canonical-10x-Reference": ModelComputeProfile(
        model_id="Canonical-10x-Reference",
        quant="IQ4_NL",
        slot_vram_mib=18_432,
        decode_tok_s_milli=14_000,
        prefill_tok_s_milli=140_000,
        description=(
            "Exact 10.000x reference profile (14.000 tok/s decode vs 140.000 tok/s prefill) "
            "for analytical verification-vs-generation sensitivity studies."
        ),
    ),
    "Qwen3-4B-Instruct-2507-Qwencoin": ModelComputeProfile(
        model_id="Qwen3-4B-Instruct-2507-Qwencoin",
        quant="BF16",
        slot_vram_mib=10_070,
        decode_tok_s_milli=19_420,
        prefill_tok_s_milli=194_830,
        description=(
            "4.02B dense BF16 model (~9.83 GiB/slot; up to 7-8 slots in 78-102 GiB VRAM; "
            "~10.032x prefill vs decode ratio)."
        ),
    ),
}


def get_model_preset(model_id: str) -> ModelComputeProfile:
    """Resolve a named model compute preset."""
    if model_id not in MODEL_PRESETS:
        valid = ", ".join(sorted(MODEL_PRESETS))
        raise ValueError(f"Unknown model preset '{model_id}'; expected one of: {valid}")
    return MODEL_PRESETS[model_id]


@dataclass(frozen=True)
class JobWorkloadSpec:
    """Exact-integer inference & verification workload parameters per job."""

    prompt_tokens: int = 512
    output_tokens: int = 512
    verifiers_per_job: int = 1
    audit_probability_bps: int = DEFAULT_AUDIT_PROBABILITY_BPS
    verification_mode: str = "teacher_forcing"
    protocol_overhead_ms: int = 0

    def __post_init__(self) -> None:
        require_exact_int(self.prompt_tokens, "prompt_tokens", min_val=1)
        require_exact_int(self.output_tokens, "output_tokens", min_val=1)
        require_exact_int(self.verifiers_per_job, "verifiers_per_job", min_val=1, max_val=64)
        require_exact_int(self.audit_probability_bps, "audit_probability_bps", min_val=1, max_val=BPS_SCALE)
        require_exact_int(self.protocol_overhead_ms, "protocol_overhead_ms", min_val=0)
        if self.verification_mode not in VALID_VERIFICATION_MODES:
            valid = ", ".join(VALID_VERIFICATION_MODES)
            raise ValueError(
                f"verification_mode must be one of ({valid}), got {self.verification_mode!r}"
            )


@dataclass(frozen=True)
class JobTimingProfile:
    """Exact millisecond timing breakdown for Worker generation vs Verifier validation."""

    model_id: str
    verification_mode: str
    prompt_tokens: int
    output_tokens: int
    worker_prefill_ms: int
    worker_decode_ms: int
    worker_total_ms: int
    output_teacher_forcing_ms: int
    verifier_compute_ms: int
    verifier_total_ms: int
    full_reexec_total_ms: int
    token_verify_speedup_milli: int
    job_verify_speedup_milli: int
    verifier_compute_savings_vs_reexec_bps: int

    @property
    def token_verify_speedup_exact(self) -> Fraction:
        return Fraction(self.worker_decode_ms, self.output_teacher_forcing_ms)

    @property
    def job_verify_speedup_exact(self) -> Fraction:
        return Fraction(self.worker_total_ms, self.verifier_total_ms)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["token_verify_speedup_str"] = f"{format_milli(self.token_verify_speedup_milli)}x"
        d["job_verify_speedup_str"] = f"{format_milli(self.job_verify_speedup_milli)}x"
        d["verifier_compute_savings_vs_reexec_pct"] = format_bps_pct(
            self.verifier_compute_savings_vs_reexec_bps
        )
        return d


def compute_job_timing(
    model: ModelComputeProfile,
    workload: JobWorkloadSpec,
) -> JobTimingProfile:
    """Compute exact integer millisecond timings for Worker vs Verifier execution.

    Under `teacher_forcing`, the verifier evaluates `(prompt_tokens + output_tokens)` in
    a single parallel prefill forward pass to verify greedy argmax and logprob margins
    across all output positions instead of running slow autoregressive token-by-token decode.
    """
    token_ms_scale = MILLI_SCALE * MS_PER_SECOND  # 1_000_000 (tokens -> ms given milli-tok/s)

    worker_prefill_ms = ceil_div(workload.prompt_tokens * token_ms_scale, model.prefill_tok_s_milli)
    worker_decode_ms = ceil_div(workload.output_tokens * token_ms_scale, model.decode_tok_s_milli)
    worker_total_ms = worker_prefill_ms + worker_decode_ms + workload.protocol_overhead_ms

    output_tf_ms = ceil_div(workload.output_tokens * token_ms_scale, model.prefill_tok_s_milli)
    full_reexec_total_ms = worker_total_ms

    if workload.verification_mode == "teacher_forcing":
        total_seq_tokens = workload.prompt_tokens + workload.output_tokens
        verifier_compute_ms = ceil_div(total_seq_tokens * token_ms_scale, model.prefill_tok_s_milli)
    elif workload.verification_mode == "full_reexec":
        verifier_compute_ms = worker_prefill_ms + worker_decode_ms
    else:  # bisection_spot: prefill prompt + midpoint output prefix + 1 checked token
        bisect_out = min(workload.output_tokens, ceil_div(workload.output_tokens, 2) + 1)
        bisect_tokens = workload.prompt_tokens + bisect_out
        verifier_compute_ms = ceil_div(bisect_tokens * token_ms_scale, model.prefill_tok_s_milli)

    verifier_total_ms = verifier_compute_ms + workload.protocol_overhead_ms

    token_speedup_milli = round_half_up_div(
        model.prefill_tok_s_milli * MILLI_SCALE,
        model.decode_tok_s_milli,
    )
    job_speedup_milli = round_half_up_div(
        worker_total_ms * MILLI_SCALE,
        verifier_total_ms,
    )
    saved_ms = full_reexec_total_ms - verifier_total_ms
    savings_bps = (
        (saved_ms * BPS_SCALE) // full_reexec_total_ms
        if saved_ms >= 0
        else -((-saved_ms * BPS_SCALE) // full_reexec_total_ms)
    )

    return JobTimingProfile(
        model_id=model.model_id,
        verification_mode=workload.verification_mode,
        prompt_tokens=workload.prompt_tokens,
        output_tokens=workload.output_tokens,
        worker_prefill_ms=worker_prefill_ms,
        worker_decode_ms=worker_decode_ms,
        worker_total_ms=worker_total_ms,
        output_teacher_forcing_ms=output_tf_ms,
        verifier_compute_ms=verifier_compute_ms,
        verifier_total_ms=verifier_total_ms,
        full_reexec_total_ms=full_reexec_total_ms,
        token_verify_speedup_milli=token_speedup_milli,
        job_verify_speedup_milli=job_speedup_milli,
        verifier_compute_savings_vs_reexec_bps=savings_bps,
    )


# ---------------------------------------------------------------------------
# Exact-Integer Zero-Sum Settlement & Slashing Accounting
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HonestSettlementReceipt:
    """Exact-integer zero-sum settlement proving `escrow_in == worker + verifier + burn`."""

    verdict: str
    escrow_in_sats: int
    worker_payout_sats: int
    verifier_payout_sats: int
    burn_sats: int
    verifiers_count: int
    per_verifier_payouts_sats: tuple[int, ...]
    verifier_fee_bps: int
    burn_bps: int
    supply_drift_sats: int
    zero_sum_verified: bool

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["per_verifier_payouts_sats"] = list(self.per_verifier_payouts_sats)
        d["verifier_fee_pct"] = format_bps_pct(self.verifier_fee_bps)
        d["burn_pct"] = format_bps_pct(self.burn_bps)
        return d


def settle_job_zero_sum(
    escrow_in_sats: int,
    *,
    verifier_fee_bps: int = DEFAULT_VERIFIER_FEE_BPS,
    burn_bps: int = DEFAULT_BURN_BPS,
    verifiers_count: int = 1,
) -> HonestSettlementReceipt:
    """Settle an honest verified job with exact integer zero-sum conservation.

    Guarantees:
      `escrow_in_sats == worker_payout_sats + verifier_payout_sats + burn_sats`
      `sum(per_verifier_payouts_sats) == verifier_payout_sats`
      `supply_drift_sats == 0`
    """
    escrow = require_exact_int(escrow_in_sats, "escrow_in_sats", min_val=0)
    v_bps = require_exact_int(verifier_fee_bps, "verifier_fee_bps", min_val=0, max_val=BPS_SCALE)
    b_bps = require_exact_int(burn_bps, "burn_bps", min_val=0, max_val=BPS_SCALE)
    v_cnt = require_exact_int(verifiers_count, "verifiers_count", min_val=1, max_val=64)
    if v_bps + b_bps > BPS_SCALE:
        raise ValueError(
            f"verifier_fee_bps ({v_bps}) + burn_bps ({b_bps}) exceeds {BPS_SCALE}"
        )

    verifier_payout = bps_mul_floor(escrow, v_bps)
    burn = bps_mul_floor(escrow, b_bps)
    worker_payout = escrow - verifier_payout - burn
    per_verifier = conservative_int_split(verifier_payout, v_cnt)

    # Strict closed-system conservation check
    total_out = worker_payout + verifier_payout + burn
    drift = escrow - total_out
    if drift != 0 or worker_payout < 0 or sum(per_verifier) != verifier_payout:
        raise AssertionError(f"Zero-sum conservation invariant violated: drift={drift}")

    return HonestSettlementReceipt(
        verdict="VERIFIED_SETTLE",
        escrow_in_sats=escrow,
        worker_payout_sats=worker_payout,
        verifier_payout_sats=verifier_payout,
        burn_sats=burn,
        verifiers_count=v_cnt,
        per_verifier_payouts_sats=per_verifier,
        verifier_fee_bps=v_bps,
        burn_bps=b_bps,
        supply_drift_sats=drift,
        zero_sum_verified=(drift == 0),
    )


@dataclass(frozen=True)
class SlashSettlementReceipt:
    """Exact-integer zero-sum fraud slashing receipt with 100% buyer refund."""

    verdict: str
    escrow_in_sats: int
    worker_bond_in_sats: int
    buyer_refund_sats: int
    worker_payout_sats: int
    slashed_bond_sats: int
    verifier_bounty_sats: int
    burn_sats: int
    bond_returned_sats: int
    challengers_count: int
    per_challenger_bounties_sats: tuple[int, ...]
    slash_bps: int
    challenger_bounty_bps: int
    supply_drift_sats: int
    zero_sum_verified: bool

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["per_challenger_bounties_sats"] = list(self.per_challenger_bounties_sats)
        d["slash_pct"] = format_bps_pct(self.slash_bps)
        d["challenger_bounty_pct"] = format_bps_pct(self.challenger_bounty_bps)
        return d


def settle_slash_zero_sum(
    escrow_in_sats: int,
    worker_bond_sats: int,
    *,
    slash_bps: int = DEFAULT_SLASH_BPS,
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
    challengers_count: int = 1,
) -> SlashSettlementReceipt:
    """Settle a proven fraud dispute with 100% buyer refund and exact conservation.

    Guarantees:
      - Buyer refund equals `escrow_in_sats` (100% buyer protection).
      - `slashed_bond_sats == verifier_bounty_sats + burn_sats`.
      - `escrow_in_sats + worker_bond_sats == buyer_refund_sats + worker_payout_sats
         + verifier_bounty_sats + burn_sats + bond_returned_sats` (`supply_drift_sats == 0`).
    """
    escrow = require_exact_int(escrow_in_sats, "escrow_in_sats", min_val=0)
    bond = require_exact_int(worker_bond_sats, "worker_bond_sats", min_val=0)
    s_bps = require_exact_int(slash_bps, "slash_bps", min_val=1, max_val=BPS_SCALE)
    c_bps = require_exact_int(challenger_bounty_bps, "challenger_bounty_bps", min_val=0, max_val=BPS_SCALE)
    c_cnt = require_exact_int(challengers_count, "challengers_count", min_val=1, max_val=64)

    buyer_refund = escrow
    worker_payout = 0
    slashed_bond = bps_mul_floor(bond, s_bps)
    bond_returned = bond - slashed_bond
    verifier_bounty = bps_mul_floor(slashed_bond, c_bps)
    burn = slashed_bond - verifier_bounty
    per_challenger = conservative_int_split(verifier_bounty, c_cnt)

    total_in = escrow + bond
    total_out = buyer_refund + worker_payout + verifier_bounty + burn + bond_returned
    drift = total_in - total_out
    if drift != 0 or sum(per_challenger) != verifier_bounty:
        raise AssertionError(f"Slash zero-sum conservation invariant violated: drift={drift}")

    return SlashSettlementReceipt(
        verdict="SLASHED_FRAUD",
        escrow_in_sats=escrow,
        worker_bond_in_sats=bond,
        buyer_refund_sats=buyer_refund,
        worker_payout_sats=worker_payout,
        slashed_bond_sats=slashed_bond,
        verifier_bounty_sats=verifier_bounty,
        burn_sats=burn,
        bond_returned_sats=bond_returned,
        challengers_count=c_cnt,
        per_challenger_bounties_sats=per_challenger,
        slash_bps=s_bps,
        challenger_bounty_bps=c_bps,
        supply_drift_sats=drift,
        zero_sum_verified=(drift == 0),
    )


@dataclass(frozen=True)
class EpochLedgerSummary:
    """Closed-system zero-sum accounting across a batch of honest and slashed jobs."""

    honest_job_count: int
    slashed_job_count: int
    total_escrow_in_sats: int
    total_bonds_in_sats: int
    total_inflow_sats: int
    total_worker_payout_sats: int
    total_verifier_payout_sats: int
    total_buyer_refund_sats: int
    total_burn_sats: int
    total_bond_returned_sats: int
    total_outflow_sats: int
    supply_drift_sats: int
    zero_sum_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def aggregate_epoch_ledger(
    honest_receipts: Sequence[HonestSettlementReceipt],
    slash_receipts: Sequence[SlashSettlementReceipt] = (),
) -> EpochLedgerSummary:
    """Aggregate settlement and slash receipts and prove `supply_drift_sats == 0`."""
    escrow_in = sum(r.escrow_in_sats for r in honest_receipts) + sum(r.escrow_in_sats for r in slash_receipts)
    bonds_in = sum(r.worker_bond_in_sats for r in slash_receipts)
    total_in = escrow_in + bonds_in

    worker_out = sum(r.worker_payout_sats for r in honest_receipts) + sum(r.worker_payout_sats for r in slash_receipts)
    verifier_out = sum(r.verifier_payout_sats for r in honest_receipts) + sum(r.verifier_bounty_sats for r in slash_receipts)
    buyer_refund_out = sum(r.buyer_refund_sats for r in slash_receipts)
    burn_out = sum(r.burn_sats for r in honest_receipts) + sum(r.burn_sats for r in slash_receipts)
    bond_ret_out = sum(r.bond_returned_sats for r in slash_receipts)
    total_out = worker_out + verifier_out + buyer_refund_out + burn_out + bond_ret_out

    drift = total_in - total_out
    if drift != 0:
        raise AssertionError(f"Epoch ledger conservation invariant violated: drift={drift}")

    return EpochLedgerSummary(
        honest_job_count=len(honest_receipts),
        slashed_job_count=len(slash_receipts),
        total_escrow_in_sats=escrow_in,
        total_bonds_in_sats=bonds_in,
        total_inflow_sats=total_in,
        total_worker_payout_sats=worker_out,
        total_verifier_payout_sats=verifier_out,
        total_buyer_refund_sats=buyer_refund_out,
        total_burn_sats=burn_out,
        total_bond_returned_sats=bond_ret_out,
        total_outflow_sats=total_out,
        supply_drift_sats=drift,
        zero_sum_verified=(drift == 0),
    )


# ---------------------------------------------------------------------------
# Verifier-Bounty Equilibrium Calculator (Worker vs Verifier Slot Parity)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifierBountyEquilibrium:
    """Exact verifier fee equilibrium where Worker & Verifier slots earn equal sat/hr."""

    model_id: str
    verification_mode: str
    escrow_in_sats: int
    burn_bps: int
    verifiers_per_job: int
    audit_probability_bps: int
    worker_job_ms: int
    verifier_job_ms: int
    equilibrium_verifier_fee_bps_floor: int
    equilibrium_verifier_fee_bps_ceil: int
    equilibrium_verifier_fee_bps_rounded: int
    equilibrium_verifier_fee_num: int
    equilibrium_verifier_fee_den: int
    full_reexec_equilibrium_bps_rounded: int
    fee_reduction_vs_full_reexec_bps: int
    worker_sat_per_hour_at_eq_milli: int
    verifier_sat_per_hour_at_eq_milli: int
    worker_verifier_rate_gap_bps: int
    settlement_at_equilibrium: HonestSettlementReceipt

    @property
    def equilibrium_verifier_fee_exact(self) -> Fraction:
        return Fraction(self.equilibrium_verifier_fee_num, self.equilibrium_verifier_fee_den)

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_id": self.model_id,
            "verification_mode": self.verification_mode,
            "escrow_in_sats": self.escrow_in_sats,
            "burn_bps": self.burn_bps,
            "verifiers_per_job": self.verifiers_per_job,
            "audit_probability_bps": self.audit_probability_bps,
            "worker_job_ms": self.worker_job_ms,
            "verifier_job_ms": self.verifier_job_ms,
            "equilibrium_verifier_fee_bps_floor": self.equilibrium_verifier_fee_bps_floor,
            "equilibrium_verifier_fee_bps_ceil": self.equilibrium_verifier_fee_bps_ceil,
            "equilibrium_verifier_fee_bps_rounded": self.equilibrium_verifier_fee_bps_rounded,
            "equilibrium_verifier_fee_pct": format_bps_pct(self.equilibrium_verifier_fee_bps_rounded),
            "equilibrium_verifier_fee_exact_pct": (
                format_fraction_decimal(self.equilibrium_verifier_fee_exact * Fraction(1, 100), 4) + "%"
            ),
            "full_reexec_equilibrium_bps_rounded": self.full_reexec_equilibrium_bps_rounded,
            "full_reexec_equilibrium_pct": format_bps_pct(self.full_reexec_equilibrium_bps_rounded),
            "fee_reduction_vs_full_reexec_bps": self.fee_reduction_vs_full_reexec_bps,
            "fee_reduction_vs_full_reexec_pct": format_bps_pct(self.fee_reduction_vs_full_reexec_bps),
            "worker_sat_per_hour_at_eq_milli": self.worker_sat_per_hour_at_eq_milli,
            "worker_sat_per_hour_at_eq_str": format_milli(self.worker_sat_per_hour_at_eq_milli),
            "verifier_sat_per_hour_at_eq_milli": self.verifier_sat_per_hour_at_eq_milli,
            "verifier_sat_per_hour_at_eq_str": format_milli(self.verifier_sat_per_hour_at_eq_milli),
            "worker_verifier_rate_gap_bps": self.worker_verifier_rate_gap_bps,
            "settlement_at_equilibrium": self.settlement_at_equilibrium.to_dict(),
        }


def compute_verifier_bounty_equilibrium(
    model: ModelComputeProfile,
    workload: JobWorkloadSpec,
    *,
    escrow_in_sats: int = DEFAULT_ESCROW_IN_SATS,
    burn_bps: int = DEFAULT_BURN_BPS,
) -> VerifierBountyEquilibrium:
    """Derive exact verifier fee `f_v*` equating Worker and Verifier sat/GPU-hour.

    Derivation (exact rational):
      Let `T_w = worker_total_ms`, `T_v = verifier_total_ms`, `k = verifiers_per_job`,
      `p = audit_probability_bps / 10_000`, `f_b = burn_bps / 10_000`.
      Worker GPU time per job = `T_w`; expected verifier GPU time per job = `k * p * T_v`.
      Equal sat/GPU-hour requires:
        `(1 - f_b - f_v) / T_w == f_v / (k * p * T_v)`
      Solving exactly:
        `f_v* = (1 - f_b) * (k * p * T_v) / (T_w + k * p * T_v)`.
    """
    escrow = require_exact_int(escrow_in_sats, "escrow_in_sats", min_val=1)
    b_bps = require_exact_int(burn_bps, "burn_bps", min_val=0, max_val=BPS_SCALE - 1)
    timing = compute_job_timing(model, workload)

    net_bps = BPS_SCALE - b_bps
    eff_v_ms_scaled = workload.verifiers_per_job * workload.audit_probability_bps * timing.verifier_total_ms
    worker_ms_scaled = BPS_SCALE * timing.worker_total_ms

    eq_num = net_bps * eff_v_ms_scaled
    eq_den = worker_ms_scaled + eff_v_ms_scaled
    eq_floor = eq_num // eq_den
    eq_ceil = ceil_div(eq_num, eq_den)
    eq_rounded = round_half_up_div(eq_num, eq_den)
    if eq_rounded + b_bps > BPS_SCALE:
        eq_rounded = BPS_SCALE - b_bps

    # Compare against baseline full re-execution equilibrium (T_v = T_w)
    reexec_v_scaled = workload.verifiers_per_job * workload.audit_probability_bps * timing.full_reexec_total_ms
    reexec_eq_rounded = round_half_up_div(
        net_bps * reexec_v_scaled,
        worker_ms_scaled + reexec_v_scaled,
    )
    fee_reduction = reexec_eq_rounded - eq_rounded

    # Evaluate actual integer settlement & sat/hour rates at rounded equilibrium bps
    settlement = settle_job_zero_sum(
        escrow,
        verifier_fee_bps=eq_rounded,
        burn_bps=b_bps,
        verifiers_count=workload.verifiers_per_job,
    )
    # Worker sat/hr (milli-sats/hr): worker_payout * MS_PER_HOUR * MILLI_SCALE / T_w
    w_rate_milli = round_half_up_div(
        settlement.worker_payout_sats * MS_PER_HOUR * MILLI_SCALE,
        timing.worker_total_ms,
    )
    # Verifier sat/hr (milli-sats/hr): pooled verifier payout per pass = verifier_payout / (k * p)
    # = (verifier_payout * BPS_SCALE) / (k * audit_probability_bps) earned in T_v ms
    v_rate_milli = round_half_up_div(
        settlement.verifier_payout_sats * BPS_SCALE * MS_PER_HOUR * MILLI_SCALE,
        workload.verifiers_per_job * workload.audit_probability_bps * timing.verifier_total_ms,
    )
    max_rate = max(w_rate_milli, v_rate_milli)
    gap_bps = (
        round_half_up_div(abs(w_rate_milli - v_rate_milli) * BPS_SCALE, max_rate)
        if max_rate > 0
        else 0
    )

    return VerifierBountyEquilibrium(
        model_id=model.model_id,
        verification_mode=workload.verification_mode,
        escrow_in_sats=escrow,
        burn_bps=b_bps,
        verifiers_per_job=workload.verifiers_per_job,
        audit_probability_bps=workload.audit_probability_bps,
        worker_job_ms=timing.worker_total_ms,
        verifier_job_ms=timing.verifier_total_ms,
        equilibrium_verifier_fee_bps_floor=eq_floor,
        equilibrium_verifier_fee_bps_ceil=eq_ceil,
        equilibrium_verifier_fee_bps_rounded=eq_rounded,
        equilibrium_verifier_fee_num=eq_num,
        equilibrium_verifier_fee_den=eq_den,
        full_reexec_equilibrium_bps_rounded=reexec_eq_rounded,
        fee_reduction_vs_full_reexec_bps=fee_reduction,
        worker_sat_per_hour_at_eq_milli=w_rate_milli,
        verifier_sat_per_hour_at_eq_milli=v_rate_milli,
        worker_verifier_rate_gap_bps=gap_bps,
        settlement_at_equilibrium=settlement,
    )


# ---------------------------------------------------------------------------
# Game-Theoretic Minimum Slashable Bond Calculator (Strictly Negative Cheat EV)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SlashableBondEquilibrium:
    """Exact minimum slashable bond bounds ensuring cheating has strictly negative EV."""

    escrow_in_sats: int
    worker_payout_sats: int
    honest_compute_cost_sats: int
    cheat_compute_cost_sats: int
    verifier_compute_cost_sats: int
    external_bribe_gain_sats: int
    detection_probability_bps: int
    slash_bps: int
    challenger_bounty_bps: int
    concurrent_jobs_at_risk: int
    safety_margin_bps: int
    min_bond_negative_abs_ev_sats: int
    min_bond_incentive_compatible_sats: int
    min_bond_challenger_viable_sats: int
    min_bond_strict_floor_sats: int
    recommended_bond_sats: int
    honest_ev_exact_num: int
    honest_ev_exact_den: int
    cheat_ev_at_floor_num: int
    cheat_ev_at_floor_den: int
    cheat_ev_at_recommended_num: int
    cheat_ev_at_recommended_den: int
    challenger_net_ev_at_recommended_sats: int
    min_reveal_bond_sats: int
    cheating_strictly_negative_at_floor: bool
    honest_strictly_dominates_at_floor: bool

    @property
    def honest_ev_exact(self) -> Fraction:
        return Fraction(self.honest_ev_exact_num, self.honest_ev_exact_den)

    @property
    def cheat_ev_at_floor_exact(self) -> Fraction:
        return Fraction(self.cheat_ev_at_floor_num, self.cheat_ev_at_floor_den)

    @property
    def cheat_ev_at_recommended_exact(self) -> Fraction:
        return Fraction(self.cheat_ev_at_recommended_num, self.cheat_ev_at_recommended_den)

    def to_dict(self) -> dict[str, Any]:
        return {
            "escrow_in_sats": self.escrow_in_sats,
            "worker_payout_sats": self.worker_payout_sats,
            "honest_compute_cost_sats": self.honest_compute_cost_sats,
            "cheat_compute_cost_sats": self.cheat_compute_cost_sats,
            "verifier_compute_cost_sats": self.verifier_compute_cost_sats,
            "external_bribe_gain_sats": self.external_bribe_gain_sats,
            "detection_probability_bps": self.detection_probability_bps,
            "detection_probability_pct": format_bps_pct(self.detection_probability_bps),
            "slash_bps": self.slash_bps,
            "slash_pct": format_bps_pct(self.slash_bps),
            "challenger_bounty_bps": self.challenger_bounty_bps,
            "challenger_bounty_pct": format_bps_pct(self.challenger_bounty_bps),
            "concurrent_jobs_at_risk": self.concurrent_jobs_at_risk,
            "safety_margin_bps": self.safety_margin_bps,
            "min_bond_negative_abs_ev_sats": self.min_bond_negative_abs_ev_sats,
            "min_bond_incentive_compatible_sats": self.min_bond_incentive_compatible_sats,
            "min_bond_challenger_viable_sats": self.min_bond_challenger_viable_sats,
            "min_bond_strict_floor_sats": self.min_bond_strict_floor_sats,
            "recommended_bond_sats": self.recommended_bond_sats,
            "honest_ev_sats_str": format_fraction_decimal(self.honest_ev_exact, 3),
            "cheat_ev_at_floor_sats_str": format_fraction_decimal(self.cheat_ev_at_floor_exact, 3),
            "cheat_ev_at_recommended_sats_str": format_fraction_decimal(
                self.cheat_ev_at_recommended_exact, 3
            ),
            "challenger_net_ev_at_recommended_sats": self.challenger_net_ev_at_recommended_sats,
            "min_reveal_bond_sats": self.min_reveal_bond_sats,
            "cheating_strictly_negative_at_floor": self.cheating_strictly_negative_at_floor,
            "honest_strictly_dominates_at_floor": self.honest_strictly_dominates_at_floor,
        }


def evaluate_cheating_ev_exact(
    bond_sats: int,
    *,
    worker_payout_sats: int,
    cheat_compute_cost_sats: int,
    detection_probability_bps: int,
    slash_bps: int = DEFAULT_SLASH_BPS,
    external_bribe_gain_sats: int = 0,
    concurrent_jobs_at_risk: int = 1,
) -> Fraction:
    """Compute exact rational expected value (in sats) of a cheating attack given `bond_sats`.

    Attack model over `K = concurrent_jobs_at_risk` jobs backed by one bond `B`:
      - With probability `1 - p`, cheating evades detection and yields
        `K * (worker_payout + external_bribe_gain)`.
      - With probability `p`, fraud is caught, escrow is refunded 100% to buyer(s),
        and `slashed = floor(bond_sats * slash_bps / 10_000)` is confiscated.
      - In both outcomes, the attacker spends `K * cheat_compute_cost`.
    """
    b = require_exact_int(bond_sats, "bond_sats", min_val=0)
    w_pay = require_exact_int(worker_payout_sats, "worker_payout_sats", min_val=0)
    c_cheat = require_exact_int(cheat_compute_cost_sats, "cheat_compute_cost_sats", min_val=0)
    p_bps = require_exact_int(detection_probability_bps, "detection_probability_bps", min_val=1, max_val=BPS_SCALE)
    s_bps = require_exact_int(slash_bps, "slash_bps", min_val=1, max_val=BPS_SCALE)
    bribe = require_exact_int(external_bribe_gain_sats, "external_bribe_gain_sats", min_val=0)
    k_jobs = require_exact_int(concurrent_jobs_at_risk, "concurrent_jobs_at_risk", min_val=1)

    slashed = bps_mul_floor(b, s_bps)
    # EV = ((10_000 - p) * K * (w_pay + bribe) - p * slashed - 10_000 * K * c_cheat) / 10_000
    ev_num = (
        (BPS_SCALE - p_bps) * k_jobs * (w_pay + bribe)
        - p_bps * slashed
        - BPS_SCALE * k_jobs * c_cheat
    )
    return Fraction(ev_num, BPS_SCALE)


def calculate_minimum_slashable_bond(
    escrow_in_sats: int,
    *,
    verifier_fee_bps: int = DEFAULT_VERIFIER_FEE_BPS,
    burn_bps: int = DEFAULT_BURN_BPS,
    honest_compute_cost_sats: int = 100,
    cheat_compute_cost_sats: int = 0,
    verifier_compute_cost_sats: int = 15,
    external_bribe_gain_sats: int = 0,
    detection_probability_bps: int = 5_000,
    slash_bps: int = DEFAULT_SLASH_BPS,
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
    concurrent_jobs_at_risk: int = 1,
    safety_margin_bps: int = 15_000,
    reveal_option_value_sats: int = 0,
) -> SlashableBondEquilibrium:
    """Solve exact tight integer minimum slashable bonds for negative cheating EV.

    Computes three independent exact-integer tight lower bounds (accounting for integer
    floor truncation in `slashed = floor(B * slash_bps / 10_000)`):
      1. `min_bond_negative_abs_ev_sats`: smallest `B >= 0` with `EV_cheat(B) < 0`.
      2. `min_bond_incentive_compatible_sats`: smallest `B >= 0` with `EV_cheat(B) < EV_honest`.
      3. `min_bond_challenger_viable_sats`: smallest `B >= 0` so challenger bounty
         `floor(slashed * challenger_bounty_bps / 10_000) > verifier_compute_cost_sats`
         (when `challenger_bounty_bps > 0`).
    """
    settlement = settle_job_zero_sum(
        escrow_in_sats,
        verifier_fee_bps=verifier_fee_bps,
        burn_bps=burn_bps,
        verifiers_count=1,
    )
    w_pay = settlement.worker_payout_sats
    c_hon = require_exact_int(honest_compute_cost_sats, "honest_compute_cost_sats", min_val=0)
    c_cheat = require_exact_int(cheat_compute_cost_sats, "cheat_compute_cost_sats", min_val=0)
    c_ver = require_exact_int(verifier_compute_cost_sats, "verifier_compute_cost_sats", min_val=0)
    bribe = require_exact_int(external_bribe_gain_sats, "external_bribe_gain_sats", min_val=0)
    p_bps = require_exact_int(detection_probability_bps, "detection_probability_bps", min_val=1, max_val=BPS_SCALE)
    s_bps = require_exact_int(slash_bps, "slash_bps", min_val=1, max_val=BPS_SCALE)
    cb_bps = require_exact_int(challenger_bounty_bps, "challenger_bounty_bps", min_val=0, max_val=BPS_SCALE)
    k_jobs = require_exact_int(concurrent_jobs_at_risk, "concurrent_jobs_at_risk", min_val=1)
    margin_bps = require_exact_int(safety_margin_bps, "safety_margin_bps", min_val=BPS_SCALE)
    rev_opt = require_exact_int(reveal_option_value_sats, "reveal_option_value_sats", min_val=0)

    if c_cheat > c_hon:
        raise ValueError(
            f"cheat_compute_cost_sats ({c_cheat}) cannot exceed honest_compute_cost_sats ({c_hon})"
        )

    def _bond_for_min_slashed(min_slashed: int) -> int:
        if min_slashed <= 0:
            return 0
        # floor(B * s_bps / BPS_SCALE) >= min_slashed  <=>  B >= ceil(min_slashed * BPS_SCALE / s_bps)
        return ceil_div(min_slashed * BPS_SCALE, s_bps)

    # 1. Strictly negative absolute cheating EV: EV_cheat(B) < 0
    # Need: p_bps * slashed > (BPS_SCALE - p_bps) * K * (w_pay + bribe) - BPS_SCALE * K * c_cheat
    abs_rhs = (BPS_SCALE - p_bps) * k_jobs * (w_pay + bribe) - BPS_SCALE * k_jobs * c_cheat
    if abs_rhs < 0:
        min_slashed_abs = 0
    else:
        min_slashed_abs = (abs_rhs // p_bps) + 1
    min_bond_abs = _bond_for_min_slashed(min_slashed_abs)

    # 2. Strict incentive compatibility: EV_cheat(B) < EV_honest = K * (w_pay - c_hon)
    # EV_cheat(B) - EV_honest < 0  <=>  p_bps * slashed > rhs_ic
    ic_rhs = (
        BPS_SCALE * k_jobs * (c_hon - c_cheat)
        + (BPS_SCALE - p_bps) * k_jobs * bribe
        - p_bps * k_jobs * w_pay
    )
    if ic_rhs < 0:
        min_slashed_ic = 0
    else:
        min_slashed_ic = (ic_rhs // p_bps) + 1
    min_bond_ic = _bond_for_min_slashed(min_slashed_ic)

    # 3. Challenger economic viability: floor(slashed * cb_bps / 10_000) >= c_ver + 1
    if cb_bps == 0:
        min_bond_challenger = 0
    else:
        min_slashed_challenger = ceil_div((c_ver + 1) * BPS_SCALE, cb_bps)
        min_bond_challenger = _bond_for_min_slashed(min_slashed_challenger)

    strict_floor = max(min_bond_abs, min_bond_ic, min_bond_challenger)
    recommended = bps_mul_ceil(strict_floor, margin_bps) if strict_floor > 0 else 1

    honest_ev = Fraction(k_jobs * (w_pay - c_hon), 1)
    cheat_ev_floor = evaluate_cheating_ev_exact(
        strict_floor,
        worker_payout_sats=w_pay,
        cheat_compute_cost_sats=c_cheat,
        detection_probability_bps=p_bps,
        slash_bps=s_bps,
        external_bribe_gain_sats=bribe,
        concurrent_jobs_at_risk=k_jobs,
    )
    cheat_ev_rec = evaluate_cheating_ev_exact(
        recommended,
        worker_payout_sats=w_pay,
        cheat_compute_cost_sats=c_cheat,
        detection_probability_bps=p_bps,
        slash_bps=s_bps,
        external_bribe_gain_sats=bribe,
        concurrent_jobs_at_risk=k_jobs,
    )

    slashed_rec = bps_mul_floor(recommended, s_bps)
    bounty_rec = bps_mul_floor(slashed_rec, cb_bps)
    challenger_net_rec = bounty_rec - c_ver

    # Commit-without-reveal griefing deterrent: forfeiting reveal bond must cost strictly
    # more than any option value gained from withholding after observing peers' reveals.
    min_reveal_bond = max(rev_opt + 1, c_ver + 1)

    return SlashableBondEquilibrium(
        escrow_in_sats=settlement.escrow_in_sats,
        worker_payout_sats=w_pay,
        honest_compute_cost_sats=c_hon,
        cheat_compute_cost_sats=c_cheat,
        verifier_compute_cost_sats=c_ver,
        external_bribe_gain_sats=bribe,
        detection_probability_bps=p_bps,
        slash_bps=s_bps,
        challenger_bounty_bps=cb_bps,
        concurrent_jobs_at_risk=k_jobs,
        safety_margin_bps=margin_bps,
        min_bond_negative_abs_ev_sats=min_bond_abs,
        min_bond_incentive_compatible_sats=min_bond_ic,
        min_bond_challenger_viable_sats=min_bond_challenger,
        min_bond_strict_floor_sats=strict_floor,
        recommended_bond_sats=recommended,
        honest_ev_exact_num=honest_ev.numerator,
        honest_ev_exact_den=honest_ev.denominator,
        cheat_ev_at_floor_num=cheat_ev_floor.numerator,
        cheat_ev_at_floor_den=cheat_ev_floor.denominator,
        cheat_ev_at_recommended_num=cheat_ev_rec.numerator,
        cheat_ev_at_recommended_den=cheat_ev_rec.denominator,
        challenger_net_ev_at_recommended_sats=challenger_net_rec,
        min_reveal_bond_sats=min_reveal_bond,
        cheating_strictly_negative_at_floor=(cheat_ev_floor < 0),
        honest_strictly_dominates_at_floor=(cheat_ev_floor < honest_ev),
    )


DEFAULT_BOND_SENSITIVITY_DETECT_BPS: tuple[int, ...] = (10_000, 5_000, 2_500, 1_000)


def compute_bond_sensitivity_curve(
    escrow_in_sats: int,
    *,
    detect_bps_levels: Sequence[int] = DEFAULT_BOND_SENSITIVITY_DETECT_BPS,
    verifier_fee_bps: int = DEFAULT_VERIFIER_FEE_BPS,
    burn_bps: int = DEFAULT_BURN_BPS,
    honest_compute_cost_sats: int = 100,
    cheat_compute_cost_sats: int = 0,
    verifier_compute_cost_sats: int = 15,
    external_bribe_gain_sats: int = 0,
    slash_bps: int = DEFAULT_SLASH_BPS,
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
    concurrent_jobs_at_risk: int = 1,
    safety_margin_bps: int = 15_000,
) -> tuple[SlashableBondEquilibrium, ...]:
    """Compute exact minimum slashable bond bounds across multiple detection probabilities."""
    if not detect_bps_levels:
        raise ValueError("detect_bps_levels must be non-empty")
    return tuple(
        calculate_minimum_slashable_bond(
            escrow_in_sats,
            verifier_fee_bps=verifier_fee_bps,
            burn_bps=burn_bps,
            honest_compute_cost_sats=honest_compute_cost_sats,
            cheat_compute_cost_sats=cheat_compute_cost_sats,
            verifier_compute_cost_sats=verifier_compute_cost_sats,
            external_bribe_gain_sats=external_bribe_gain_sats,
            detection_probability_bps=p_bps,
            slash_bps=slash_bps,
            challenger_bounty_bps=challenger_bounty_bps,
            concurrent_jobs_at_risk=concurrent_jobs_at_risk,
            safety_margin_bps=safety_margin_bps,
        )
        for p_bps in detect_bps_levels
    )


# ---------------------------------------------------------------------------
# N-Slot Farm Allocation Optimizer & Modeled ROI / Breakeven Calculator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SlotAllocationPoint:
    """Exact daily throughput, revenue, and modeled margin for one `(W, V)` slot split."""

    total_slots: int
    worker_slots: int
    verifier_slots: int
    worker_jobs_per_day: int
    verifier_capacity_passes_per_day: int
    required_passes_for_workers_per_day: int
    balanced_verified_jobs_per_day: int
    verifier_surplus_passes_per_day: int
    network_self_balancing: bool
    open_market_worker_rev_sats_day: int
    open_market_verifier_rev_sats_day: int
    open_market_gross_rev_sats_day: int
    balanced_verifier_rev_sats_day: int
    balanced_gross_rev_sats_day: int
    daily_opex_sats: int
    open_market_net_margin_sats_day: int
    balanced_net_margin_sats_day: int
    modeled_open_payback_days: int | None
    modeled_balanced_payback_days: int | None
    open_margin_status: str
    balanced_margin_status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class FarmEconomicsReport:
    """Complete exact-integer economic analysis for an N-slot consensus farm."""

    schema_version: str
    is_financial_advice: bool
    non_claim_notice: str
    model: ModelComputeProfile
    total_slots: int
    gpu_vram_budget_mib: int
    total_vram_required_mib: int
    vram_headroom_mib: int
    vram_fits: bool
    max_feasible_slots_for_vram: int
    utilization_bps: int
    daily_opex_sats: int
    hardware_capex_sats: int
    timing: JobTimingProfile
    settlement: HonestSettlementReceipt
    equilibrium: VerifierBountyEquilibrium
    bond_equilibrium: SlashableBondEquilibrium
    bond_sensitivity: tuple[SlashableBondEquilibrium, ...]
    allocations: tuple[SlotAllocationPoint, ...]
    recommended_balanced_split: SlotAllocationPoint
    max_open_margin_split: SlotAllocationPoint
    min_breakeven_escrow_sats_balanced: int | None
    min_breakeven_escrow_sats_open: int | None
    pricing_floor_sats_per_1k_output_tokens: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "is_financial_advice": self.is_financial_advice,
            "non_claim_notice": self.non_claim_notice,
            "model": self.model.to_dict(),
            "total_slots": self.total_slots,
            "gpu_vram_budget_mib": self.gpu_vram_budget_mib,
            "total_vram_required_mib": self.total_vram_required_mib,
            "vram_headroom_mib": self.vram_headroom_mib,
            "vram_fits": self.vram_fits,
            "max_feasible_slots_for_vram": self.max_feasible_slots_for_vram,
            "utilization_bps": self.utilization_bps,
            "utilization_pct": format_bps_pct(self.utilization_bps),
            "daily_opex_sats": self.daily_opex_sats,
            "hardware_capex_sats": self.hardware_capex_sats,
            "timing": self.timing.to_dict(),
            "settlement": self.settlement.to_dict(),
            "equilibrium": self.equilibrium.to_dict(),
            "bond_equilibrium": self.bond_equilibrium.to_dict(),
            "bond_sensitivity": [b.to_dict() for b in self.bond_sensitivity],
            "allocations": [a.to_dict() for a in self.allocations],
            "recommended_balanced_split": self.recommended_balanced_split.to_dict(),
            "max_open_margin_split": self.max_open_margin_split.to_dict(),
            "min_breakeven_escrow_sats_balanced": self.min_breakeven_escrow_sats_balanced,
            "min_breakeven_escrow_sats_open": self.min_breakeven_escrow_sats_open,
            "pricing_floor_sats_per_1k_output_tokens": self.pricing_floor_sats_per_1k_output_tokens,
        }


def _daily_gross_for_escrow(
    escrow_in_sats: int,
    *,
    worker_jobs_day: int,
    verifier_passes_day: int,
    verifier_fee_bps: int,
    burn_bps: int,
    verifiers_per_job: int,
    audit_probability_bps: int = DEFAULT_AUDIT_PROBABILITY_BPS,
) -> int:
    """Exact integer daily gross satoshi revenue at candidate `escrow_in_sats`."""
    s = settle_job_zero_sum(
        escrow_in_sats,
        verifier_fee_bps=verifier_fee_bps,
        burn_bps=burn_bps,
        verifiers_count=verifiers_per_job,
    )
    per_verifier_pass = (s.verifier_payout_sats * BPS_SCALE) // (verifiers_per_job * audit_probability_bps)
    return worker_jobs_day * s.worker_payout_sats + verifier_passes_day * per_verifier_pass


def find_min_breakeven_escrow_sats(
    *,
    daily_opex_sats: int,
    worker_jobs_day: int,
    verifier_passes_day: int,
    verifier_fee_bps: int,
    burn_bps: int,
    verifiers_per_job: int,
    audit_probability_bps: int = DEFAULT_AUDIT_PROBABILITY_BPS,
) -> int | None:
    """Find the exact smallest integer `escrow_in_sats >= 0` covering `daily_opex_sats`.

    Guarantees:
      - If returned `E is not None`, `_daily_gross_for_escrow(E, ...) >= daily_opex_sats`.
      - If `E > 0`, `_daily_gross_for_escrow(E - 1, ...) < daily_opex_sats`.
    """
    opex = require_exact_int(daily_opex_sats, "daily_opex_sats", min_val=0)
    w_jobs = require_exact_int(worker_jobs_day, "worker_jobs_day", min_val=0)
    v_passes = require_exact_int(verifier_passes_day, "verifier_passes_day", min_val=0)
    v_bps = require_exact_int(verifier_fee_bps, "verifier_fee_bps", min_val=0, max_val=BPS_SCALE)
    b_bps = require_exact_int(burn_bps, "burn_bps", min_val=0, max_val=BPS_SCALE)
    k_ver = require_exact_int(verifiers_per_job, "verifiers_per_job", min_val=1)
    a_bps = require_exact_int(audit_probability_bps, "audit_probability_bps", min_val=1, max_val=BPS_SCALE)
    if v_bps + b_bps > BPS_SCALE:
        raise ValueError("verifier_fee_bps + burn_bps exceeds 10_000")

    if opex == 0:
        return 0

    # Check if revenue can ever grow with escrow
    rev_per_sat = (
        w_jobs * Fraction(BPS_SCALE - v_bps - b_bps, BPS_SCALE)
        + v_passes * Fraction(v_bps, k_ver * a_bps)
    )
    if rev_per_sat <= 0:
        return None

    # Exact rational continuous estimate (pure integer math, zero '/' operator),
    # then bracket & local exact scan
    est = ceil_div(opex * rev_per_sat.denominator, rev_per_sat.numerator)

    def _rev(e: int) -> int:
        return _daily_gross_for_escrow(
            e,
            worker_jobs_day=w_jobs,
            verifier_passes_day=v_passes,
            verifier_fee_bps=v_bps,
            burn_bps=b_bps,
            verifiers_per_job=k_ver,
            audit_probability_bps=a_bps,
        )

    hi = max(1, est)
    while _rev(hi) < opex:
        hi = hi * 2

    # Binary search rough upper/lower bound (with safe margin for integer-floor jitter)
    lo = 0
    left, right = 0, hi
    while left < right:
        mid = (left + right) // 2
        if _rev(mid) >= opex:
            right = mid
        else:
            left = mid + 1
    lo = max(0, left - 16)

    # Linear scan from `lo` upward guarantees the exact minimal integer solution
    for cand in range(lo, hi + 1):
        if _rev(cand) >= opex:
            return cand
    return hi


def evaluate_slot_allocations(
    model: ModelComputeProfile,
    workload: JobWorkloadSpec,
    *,
    total_slots: int = DEFAULT_FARM_SLOTS,
    escrow_in_sats: int = DEFAULT_ESCROW_IN_SATS,
    verifier_fee_bps: int = DEFAULT_VERIFIER_FEE_BPS,
    burn_bps: int = DEFAULT_BURN_BPS,
    utilization_bps: int = DEFAULT_UTILIZATION_BPS,
    daily_opex_sats: int = DEFAULT_DAILY_OPEX_SATS,
    hardware_capex_sats: int = DEFAULT_HARDWARE_CAPEX_SATS,
) -> tuple[SlotAllocationPoint, ...]:
    """Evaluate every `(W, V)` slot split (`W + V == total_slots`) using exact integer math."""
    n_slots = require_exact_int(total_slots, "total_slots", min_val=1, max_val=4_096)
    util_bps = require_exact_int(utilization_bps, "utilization_bps", min_val=1, max_val=BPS_SCALE)
    opex = require_exact_int(daily_opex_sats, "daily_opex_sats", min_val=0)
    capex = require_exact_int(hardware_capex_sats, "hardware_capex_sats", min_val=0)

    timing = compute_job_timing(model, workload)
    settlement = settle_job_zero_sum(
        escrow_in_sats,
        verifier_fee_bps=verifier_fee_bps,
        burn_bps=burn_bps,
        verifiers_count=workload.verifiers_per_job,
    )

    active_ms_per_day = (MS_PER_DAY * util_bps) // BPS_SCALE
    worker_jobs_per_slot_day = active_ms_per_day // timing.worker_total_ms
    verifier_passes_per_slot_day = active_ms_per_day // timing.verifier_total_ms
    per_verifier_pass_sats = (settlement.verifier_payout_sats * BPS_SCALE) // (
        workload.verifiers_per_job * workload.audit_probability_bps
    )

    points: list[SlotAllocationPoint] = []
    for w_slots in range(n_slots + 1):
        v_slots = n_slots - w_slots
        w_jobs_day = w_slots * worker_jobs_per_slot_day
        v_cap_day = v_slots * verifier_passes_per_slot_day

        req_passes = ceil_div(
            w_jobs_day * workload.verifiers_per_job * workload.audit_probability_bps,
            BPS_SCALE,
        )
        max_supported_w_jobs = (
            (v_cap_day * BPS_SCALE) // (workload.verifiers_per_job * workload.audit_probability_bps)
        )
        balanced_jobs = min(w_jobs_day, max_supported_w_jobs)
        surplus_passes = v_cap_day - req_passes
        self_balancing = (w_slots > 0 and v_cap_day >= req_passes)

        open_w_rev = w_jobs_day * settlement.worker_payout_sats
        open_v_rev = v_cap_day * per_verifier_pass_sats
        open_gross = open_w_rev + open_v_rev

        balanced_passes = ceil_div(
            balanced_jobs * workload.verifiers_per_job * workload.audit_probability_bps,
            BPS_SCALE,
        )
        balanced_v_rev = balanced_passes * per_verifier_pass_sats
        balanced_gross = balanced_jobs * settlement.worker_payout_sats + balanced_v_rev

        open_net = open_gross - opex
        balanced_net = balanced_gross - opex

        open_payback = ceil_div(capex, open_net) if (capex > 0 and open_net > 0) else (0 if capex == 0 and open_net >= 0 else None)
        balanced_payback = (
            ceil_div(capex, balanced_net)
            if (capex > 0 and balanced_net > 0)
            else (0 if capex == 0 and balanced_net >= 0 else None)
        )

        open_status = "POSITIVE_MODELED_MARGIN" if open_net > 0 else ("BREAKEVEN" if open_net == 0 else "UNPROFITABLE_AT_MODELED_INPUTS")
        bal_status = "POSITIVE_MODELED_MARGIN" if balanced_net > 0 else ("BREAKEVEN" if balanced_net == 0 else "UNPROFITABLE_AT_MODELED_INPUTS")

        points.append(
            SlotAllocationPoint(
                total_slots=n_slots,
                worker_slots=w_slots,
                verifier_slots=v_slots,
                worker_jobs_per_day=w_jobs_day,
                verifier_capacity_passes_per_day=v_cap_day,
                required_passes_for_workers_per_day=req_passes,
                balanced_verified_jobs_per_day=balanced_jobs,
                verifier_surplus_passes_per_day=surplus_passes,
                network_self_balancing=self_balancing,
                open_market_worker_rev_sats_day=open_w_rev,
                open_market_verifier_rev_sats_day=open_v_rev,
                open_market_gross_rev_sats_day=open_gross,
                balanced_verifier_rev_sats_day=balanced_v_rev,
                balanced_gross_rev_sats_day=balanced_gross,
                daily_opex_sats=opex,
                open_market_net_margin_sats_day=open_net,
                balanced_net_margin_sats_day=balanced_net,
                modeled_open_payback_days=open_payback,
                modeled_balanced_payback_days=balanced_payback,
                open_margin_status=open_status,
                balanced_margin_status=bal_status,
            )
        )

    return tuple(points)


def analyze_farm_economics(
    *,
    model: ModelComputeProfile | str = "Inkling-2-Mini-QWork-IQ4",
    workload: JobWorkloadSpec | None = None,
    total_slots: int = DEFAULT_FARM_SLOTS,
    gpu_vram_budget_mib: int = DEFAULT_GPU_VRAM_MIB,
    escrow_in_sats: int = DEFAULT_ESCROW_IN_SATS,
    verifier_fee_bps: int | None = None,
    burn_bps: int = DEFAULT_BURN_BPS,
    utilization_bps: int = DEFAULT_UTILIZATION_BPS,
    daily_opex_sats: int = DEFAULT_DAILY_OPEX_SATS,
    hardware_capex_sats: int = DEFAULT_HARDWARE_CAPEX_SATS,
    cheat_compute_cost_sats: int = 0,
    external_bribe_gain_sats: int = 0,
    detection_probability_bps: int | None = None,
    slash_bps: int = DEFAULT_SLASH_BPS,
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS,
    concurrent_jobs_at_risk: int | None = None,
    safety_margin_bps: int = 15_000,
) -> FarmEconomicsReport:
    """Run full exact-integer farm ROI, equilibrium pricing, slot split & bond analysis.

    If `verifier_fee_bps` is omitted (`None`), automatically uses the derived exact
    slot-parity equilibrium `equilibrium_verifier_fee_bps_rounded`.
    """
    profile = get_model_preset(model) if isinstance(model, str) else model
    wl = workload if workload is not None else JobWorkloadSpec()
    n_slots = require_exact_int(total_slots, "total_slots", min_val=1, max_val=4_096)
    vram_budget = require_exact_int(gpu_vram_budget_mib, "gpu_vram_budget_mib", min_val=1)
    escrow = require_exact_int(escrow_in_sats, "escrow_in_sats", min_val=1)
    b_bps = require_exact_int(burn_bps, "burn_bps", min_val=0, max_val=BPS_SCALE - 1)
    util_bps = require_exact_int(utilization_bps, "utilization_bps", min_val=1, max_val=BPS_SCALE)
    opex = require_exact_int(daily_opex_sats, "daily_opex_sats", min_val=0)
    capex = require_exact_int(hardware_capex_sats, "hardware_capex_sats", min_val=0)

    timing = compute_job_timing(profile, wl)
    eq = compute_verifier_bounty_equilibrium(
        profile,
        wl,
        escrow_in_sats=escrow,
        burn_bps=b_bps,
    )
    chosen_v_bps = eq.equilibrium_verifier_fee_bps_rounded if verifier_fee_bps is None else require_exact_int(
        verifier_fee_bps, "verifier_fee_bps", min_val=0, max_val=BPS_SCALE - b_bps
    )
    settlement = settle_job_zero_sum(
        escrow,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        verifiers_count=wl.verifiers_per_job,
    )

    allocations = evaluate_slot_allocations(
        profile,
        wl,
        total_slots=n_slots,
        escrow_in_sats=escrow,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        utilization_bps=util_bps,
        daily_opex_sats=opex,
        hardware_capex_sats=capex,
    )

    # Pick best balanced split: maximize balanced verified jobs/day, breaking ties by
    # higher balanced net margin and then higher verifier surplus.
    recommended_balanced = max(
        allocations,
        key=lambda a: (
            a.balanced_verified_jobs_per_day,
            a.balanced_net_margin_sats_day,
            a.verifier_surplus_passes_per_day,
        ),
    )
    max_open_margin = max(
        allocations,
        key=lambda a: (
            a.open_market_net_margin_sats_day,
            a.balanced_verified_jobs_per_day,
        ),
    )

    # Derive exact modeled per-job honest worker & verifier compute cost in sats from opex
    # Per-slot daily opex = ceil_div(opex, n_slots); cost per job = opex_per_slot / jobs_per_slot
    active_ms_day = (MS_PER_DAY * util_bps) // BPS_SCALE
    w_jobs_slot = max(1, active_ms_day // timing.worker_total_ms)
    v_jobs_slot = max(1, active_ms_day // timing.verifier_total_ms)
    opex_per_slot = ceil_div(opex, n_slots) if opex > 0 else 0
    honest_job_cost = ceil_div(opex_per_slot, w_jobs_slot) if opex_per_slot > 0 else 0
    verify_job_cost = ceil_div(opex_per_slot, v_jobs_slot) if opex_per_slot > 0 else 0
    c_cheat = require_exact_int(cheat_compute_cost_sats, "cheat_compute_cost_sats", min_val=0)
    if c_cheat > honest_job_cost:
        honest_job_cost = c_cheat

    eff_detect_bps = wl.audit_probability_bps if detection_probability_bps is None else detection_probability_bps
    jobs_at_risk = (
        max(1, recommended_balanced.worker_slots)
        if concurrent_jobs_at_risk is None
        else concurrent_jobs_at_risk
    )
    bond_eq = calculate_minimum_slashable_bond(
        escrow,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        honest_compute_cost_sats=honest_job_cost,
        cheat_compute_cost_sats=c_cheat,
        verifier_compute_cost_sats=verify_job_cost,
        external_bribe_gain_sats=external_bribe_gain_sats,
        detection_probability_bps=eff_detect_bps,
        slash_bps=slash_bps,
        challenger_bounty_bps=challenger_bounty_bps,
        concurrent_jobs_at_risk=jobs_at_risk,
        safety_margin_bps=safety_margin_bps,
    )
    bond_sensitivity = compute_bond_sensitivity_curve(
        escrow,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        honest_compute_cost_sats=honest_job_cost,
        cheat_compute_cost_sats=c_cheat,
        verifier_compute_cost_sats=verify_job_cost,
        external_bribe_gain_sats=external_bribe_gain_sats,
        slash_bps=slash_bps,
        challenger_bounty_bps=challenger_bounty_bps,
        concurrent_jobs_at_risk=jobs_at_risk,
        safety_margin_bps=safety_margin_bps,
    )

    # Exact breakeven escrow prices
    bal_passes = ceil_div(
        recommended_balanced.balanced_verified_jobs_per_day
        * wl.verifiers_per_job
        * wl.audit_probability_bps,
        BPS_SCALE,
    )
    be_balanced = find_min_breakeven_escrow_sats(
        daily_opex_sats=opex,
        worker_jobs_day=recommended_balanced.balanced_verified_jobs_per_day,
        verifier_passes_day=bal_passes,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        verifiers_per_job=wl.verifiers_per_job,
        audit_probability_bps=wl.audit_probability_bps,
    )
    be_open = find_min_breakeven_escrow_sats(
        daily_opex_sats=opex,
        worker_jobs_day=max_open_margin.worker_jobs_per_day,
        verifier_passes_day=max_open_margin.verifier_capacity_passes_per_day,
        verifier_fee_bps=chosen_v_bps,
        burn_bps=b_bps,
        verifiers_per_job=wl.verifiers_per_job,
        audit_probability_bps=wl.audit_probability_bps,
    )
    pricing_floor_1k = (
        ceil_div(be_balanced * 1_000, wl.output_tokens)
        if be_balanced is not None
        else None
    )

    total_vram = n_slots * profile.slot_vram_mib
    vram_headroom = vram_budget - total_vram
    max_feasible = vram_budget // profile.slot_vram_mib

    return FarmEconomicsReport(
        schema_version=SCHEMA_VERSION,
        is_financial_advice=False,
        non_claim_notice=NON_CLAIM_NOTICE,
        model=profile,
        total_slots=n_slots,
        gpu_vram_budget_mib=vram_budget,
        total_vram_required_mib=total_vram,
        vram_headroom_mib=vram_headroom,
        vram_fits=(total_vram <= vram_budget),
        max_feasible_slots_for_vram=max_feasible,
        utilization_bps=util_bps,
        daily_opex_sats=opex,
        hardware_capex_sats=capex,
        timing=timing,
        settlement=settlement,
        equilibrium=eq,
        bond_equilibrium=bond_eq,
        bond_sensitivity=bond_sensitivity,
        allocations=allocations,
        recommended_balanced_split=recommended_balanced,
        max_open_margin_split=max_open_margin,
        min_breakeven_escrow_sats_balanced=be_balanced,
        min_breakeven_escrow_sats_open=be_open,
        pricing_floor_sats_per_1k_output_tokens=pricing_floor_1k,
    )


# ---------------------------------------------------------------------------
# Human-Readable Report Renderer & CLI
# ---------------------------------------------------------------------------


def render_text_report(report: FarmEconomicsReport) -> str:
    """Render an exact-integer plain-text modeling summary."""
    t = report.timing
    s = report.settlement
    eq = report.equilibrium
    b = report.bond_equilibrium
    rec = report.recommended_balanced_split

    lines = [
        f"=== p4i/v2 Exact-Integer Provider Farm Economics ({report.schema_version}) ===",
        f"NOTICE: {report.non_claim_notice}",
        "",
        f"Model: {report.model.model_id} ({report.model.quant}) | Slots: {report.total_slots} | "
        f"VRAM: {report.total_vram_required_mib} / {report.gpu_vram_budget_mib} MiB "
        f"(fits={report.vram_fits}, max_feasible={report.max_feasible_slots_for_vram})",
        f"Throughput: decode={format_milli(report.model.decode_tok_s_milli)} tok/s, "
        f"prefill={format_milli(report.model.prefill_tok_s_milli)} tok/s "
        f"({format_milli(t.token_verify_speedup_milli)}x token verify speedup)",
        f"Workload ({t.verification_mode}): prompt={t.prompt_tokens} tok, output={t.output_tokens} tok -> "
        f"worker={t.worker_total_ms} ms, verifier={t.verifier_total_ms} ms "
        f"({format_milli(t.job_verify_speedup_milli)}x end-to-end speedup; "
        f"{format_bps_pct(t.verifier_compute_savings_vs_reexec_bps)} faster than full re-exec)",
        "",
        f"Zero-Sum Settlement (escrow={s.escrow_in_sats} sats, drift={s.supply_drift_sats}): "
        f"worker={s.worker_payout_sats} + verifier={s.verifier_payout_sats} ({format_bps_pct(s.verifier_fee_bps)}) "
        f"+ burn={s.burn_sats} ({format_bps_pct(s.burn_bps)})",
        f"Verifier-Bounty Equilibrium: f_v*={format_bps_pct(eq.equilibrium_verifier_fee_bps_rounded)} "
        f"(vs {format_bps_pct(eq.full_reexec_equilibrium_bps_rounded)} under 1x full re-exec; "
        f"saves {format_bps_pct(eq.fee_reduction_vs_full_reexec_bps)} of escrow)",
        "",
        f"Minimum Slashable Bond (detect={format_bps_pct(b.detection_probability_bps)}, "
        f"slash={format_bps_pct(b.slash_bps)}, concurrent_jobs={b.concurrent_jobs_at_risk}):",
        f"  min_negative_abs_ev={b.min_bond_negative_abs_ev_sats} sats | "
        f"min_incentive_compat={b.min_bond_incentive_compatible_sats} sats | "
        f"min_challenger_viable={b.min_bond_challenger_viable_sats} sats",
        f"  strict_floor={b.min_bond_strict_floor_sats} sats (cheat EV="
        f"{format_fraction_decimal(b.cheat_ev_at_floor_exact, 3)} sats < 0) | "
        f"recommended ({format_bps_pct(b.safety_margin_bps)})={b.recommended_bond_sats} sats",
        "  detection_sensitivity: "
        + ", ".join(
            f"{format_bps_pct(item.detection_probability_bps)}->floor:{item.min_bond_strict_floor_sats}sats/rec:{item.recommended_bond_sats}sats"
            for item in report.bond_sensitivity
        ),
        "",
        f"Slot Allocation Matrix (utilization={format_bps_pct(report.utilization_bps)}, opex={report.daily_opex_sats} sats/day):",
        "  Split  | WorkerJobs/d | VerifierCap/d | BalancedJobs/d | OpenNet/d | BalancedNet/d | SelfBal",
    ]
    for a in report.allocations:
        lines.append(
            f"  {a.worker_slots:2d}W/{a.verifier_slots:2d}V | "
            f"{a.worker_jobs_per_day:12d} | "
            f"{a.verifier_capacity_passes_per_day:13d} | "
            f"{a.balanced_verified_jobs_per_day:14d} | "
            f"{a.open_market_net_margin_sats_day:9d} | "
            f"{a.balanced_net_margin_sats_day:13d} | "
            f"{str(a.network_self_balancing)}"
        )
    lines.extend(
        [
            "",
            f"Recommended Balanced Split: {rec.worker_slots}W/{rec.verifier_slots}V "
            f"({rec.balanced_verified_jobs_per_day} verified jobs/day, "
            f"modeled balanced net={rec.balanced_net_margin_sats_day} sats/day, "
            f"status={rec.balanced_margin_status})",
            f"Breakeven Escrow Floor (balanced): {report.min_breakeven_escrow_sats_balanced} sats/job "
            f"(~{report.pricing_floor_sats_per_1k_output_tokens} sats per 1k output tokens)",
        ]
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Exact-integer p4i/v2 provider farm ROI, pricing, slot-split & bond calculator (ZERO float)."
    )
    parser.add_argument("--model", default="Inkling-2-Mini-QWork-IQ4", choices=sorted(MODEL_PRESETS))
    parser.add_argument("--slots", type=int, default=DEFAULT_FARM_SLOTS)
    parser.add_argument("--vram-mib", type=int, default=DEFAULT_GPU_VRAM_MIB)
    parser.add_argument("--prompt-tokens", type=int, default=512)
    parser.add_argument("--output-tokens", type=int, default=512)
    parser.add_argument("--verifiers-per-job", type=int, default=1)
    parser.add_argument("--audit-bps", type=int, default=DEFAULT_AUDIT_PROBABILITY_BPS)
    parser.add_argument("--verification-mode", default="teacher_forcing", choices=VALID_VERIFICATION_MODES)
    parser.add_argument("--escrow-sats", type=int, default=DEFAULT_ESCROW_IN_SATS)
    parser.add_argument("--verifier-fee-bps", type=int, default=None)
    parser.add_argument("--burn-bps", type=int, default=DEFAULT_BURN_BPS)
    parser.add_argument("--utilization-bps", type=int, default=DEFAULT_UTILIZATION_BPS)
    parser.add_argument("--daily-opex-sats", type=int, default=DEFAULT_DAILY_OPEX_SATS)
    parser.add_argument("--capex-sats", type=int, default=DEFAULT_HARDWARE_CAPEX_SATS)
    parser.add_argument("--detect-bps", type=int, default=None)
    parser.add_argument("--slash-bps", type=int, default=DEFAULT_SLASH_BPS)
    parser.add_argument("--challenger-bounty-bps", type=int, default=DEFAULT_CHALLENGER_BOUNTY_BPS)
    parser.add_argument("--json", action="store_true", help="Emit deterministic exact-integer JSON.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    workload = JobWorkloadSpec(
        prompt_tokens=args.prompt_tokens,
        output_tokens=args.output_tokens,
        verifiers_per_job=args.verifiers_per_job,
        audit_probability_bps=args.audit_bps,
        verification_mode=args.verification_mode,
    )
    report = analyze_farm_economics(
        model=args.model,
        workload=workload,
        total_slots=args.slots,
        gpu_vram_budget_mib=args.vram_mib,
        escrow_in_sats=args.escrow_sats,
        verifier_fee_bps=args.verifier_fee_bps,
        burn_bps=args.burn_bps,
        utilization_bps=args.utilization_bps,
        daily_opex_sats=args.daily_opex_sats,
        hardware_capex_sats=args.capex_sats,
        detection_probability_bps=args.detect_bps,
        slash_bps=args.slash_bps,
        challenger_bounty_bps=args.challenger_bounty_bps,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(render_text_report(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
