#!/usr/bin/env python3
"""TowerSync Multi-Slot Vote-Batching Economics x Autonomous Mind-Fleet & Graph Merkle Batching.

Pure Python stdlib, 100% exact integer / basis-point / Fraction arithmetic (ZERO float).

Cross-pollinates multi-slot validator vote batching (`N = 1..32` amortization solving
small-operator fixed-fee bleed) directly with:
  1. `taproot_op_return_merkle`: Qwencoin PoGT / Graph Merkle root anchored in a single
     BIP-141/BIP-341 P2TR key-path `OP_RETURN` commitment (38B single -> 44B batched).
  2. `towersync_vote_batch`: Multi-slot TowerSync vote commitment with 48B header +
     1B/slot lockout delta fitting exactly inside the 80B standard `OP_RETURN` relay cap
     for all `N = 1..32`, with optional protocol base signature fee modeling.
  3. `taproot_witness_graph`: Qwencoin Graph posts batched into a shared P2TR commit +
     Tapscript script-path witness reveal envelope (75% BIP-141 witness discount).
  4. `hybrid_pogt_witness_bundle`: Combined L1 `OP_RETURN` PoGT Merkle root + Taproot
     witness archive of per-trace leaf receipts.

Also provides:
  - Validator-slot epoch economics & exact conservation accounting (bytes, weight units,
    vsize, fees, and per-item integer fee allocation with zero rounding leakage).
  - Exact 2D Pareto frontier & Pareto-optimal batch size derivation balancing
    confirmation latency against per-item fee savings.
  - `AdaptiveBatchScheduler` for `ergo_fleet_router` with dynamic fee-regime adaptation,
    low-volume deadline flushes, byte-cap guards, and anti-equivocation epoch checks.
  - Mid-thought tool adapter (`optimize_batch_schedule`) supporting Amazon Ergo
    (`<ctrl3>{...}<ctrl4>` -> `<ctrl5>...</ctrl6>`) and Qwen/Inkling
    (`<tool_call>` XML & JSON -> `<tool_response>...</tool_response>`).
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
from fractions import Fraction
import json
import re
import sys
from typing import Any, Iterable, Sequence

# ---------------------------------------------------------------------------
# Exact Integer Protocol Constants (BIP-141 / BIP-341 / Qwencoin / TowerSync)
# ---------------------------------------------------------------------------

BPS_SCALE = 10_000
MILLI_SCALE = 1_000

MIN_BATCH_SIZE = 1
MAX_TOWERSYNC_BATCH = 32
DEFAULT_BATCH_SIZES: tuple[int, ...] = (1, 2, 4, 8, 16, 31, 32)
DEFAULT_FEE_REGIMES_SAT_VB: tuple[int, ...] = (1, 5, 20, 100)

# Bitcoin / Qwencoin relay and Tapscript exact byte limits
MAX_OP_RETURN_RELAY_BYTES = 80
MAX_SCRIPT_ELEMENT_SIZE = 520
QWENCOIN_MAX_WITNESS_BYTES = 24_000

# Exact BIP-141 / BIP-341 P2TR wire sizes
TX_VERSION_BYTES = 4
TX_LOCKTIME_BYTES = 4
SEGWIT_MARKER_FLAG_BYTES = 2
P2TR_INPUT_BASE_BYTES = 41  # 32 txid + 4 vout + 1 empty scriptSig + 4 nSequence
P2TR_OUTPUT_BASE_BYTES = 43  # 8 value + 1 scriptLen(34) + 34 scriptPubKey (OP_1 PUSH32 xonly)
P2TR_KEYPATH_WITNESS_BYTES = 66  # 1 stackCount + 1 sigLen + 64 Schnorr sig
SCHNORR_SIG_BYTES = 64
TAPSCRIPT_CONTROL_BLOCK_BASE = 33  # 1 leafVer|parity + 32 internal x-only pubkey
TAPSCRIPT_PUBKEY_CHECKSIG_BYTES = 34  # 1 push32 + 32 xonly pubkey + 1 OP_CHECKSIG

# Qwencoin PoGT & TowerSync commitment payload constants
POGT_SINGLE_OP_RETURN_BYTES = 38  # 5B magic ("QPOG\x01") + 1B verdict + 32B Merkle root
POGT_BATCH_OP_RETURN_BYTES = 44  # 5B magic ("QWTS\x01") + 1B verdict + 2B count + 4B bitmap + 32B root
TOWERSYNC_HEADER_BYTES = 48  # 4B magic + 4B epoch + 4B root_slot + 4B 32-slot bitmap + 32B root
TOWERSYNC_PER_SLOT_DELTA_BYTES = 1  # 1B lockout delta/count per slot (48 + 32 = 80B max OP_RETURN)

# Graph witness envelope framing constants
GRAPH_ENVELOPE_FIXED_TAPSCRIPT_BYTES = 16  # OP_FALSE OP_IF push("qwg") tag("qwg/b") OP_0 ... OP_ENDIF
GRAPH_BATCH_WITNESS_HEADER_BYTES = 38  # 32B batch Merkle root + 4B slot bitmap + 2B item count
DEFAULT_GRAPH_POST_PAYLOAD_BYTES = 64  # 32B digest + 16B mind/slot header + 16B compact metadata
DEFAULT_HYBRID_LEAF_WITNESS_BYTES = 36  # 32B PoGT leaf root + 4B step/check digest

# Default scheduler & fleet router alignment constants
DEFAULT_MIND_STEP_FEE_CAP_SATS = 100_000_000
DEFAULT_LATENCY_SHADOW_PRICE_MILLISATS = 5_000  # 5.000 sats per average slot of wait
DEFAULT_INCLUSION_SLOTS = 1

TOOL_NAME = "optimize_batch_schedule"


# ---------------------------------------------------------------------------
# Exact Integer Validation & Wire Arithmetic Helpers (ZERO Float)
# ---------------------------------------------------------------------------


def require_exact_int(
    value: Any,
    name: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Validate that `value` is an exact integer (rejecting bool and non-int types)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact integer, got {type(value).__name__}")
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


def compact_size_len(count: int) -> int:
    """Exact Bitcoin/Qwencoin CompactSize VarInt byte length."""
    require_exact_int(count, "count", min_val=0)
    if count < 0xFD:
        return 1
    if count <= 0xFFFF:
        return 3
    if count <= 0xFFFFFFFF:
        return 5
    return 9


def pushdata_len(payload_bytes: int) -> int:
    """Exact Bitcoin/Qwencoin Script pushdata byte length (opcode + length prefix + payload)."""
    require_exact_int(payload_bytes, "payload_bytes", min_val=0)
    if payload_bytes == 0:
        return 1  # OP_0
    if payload_bytes <= 75:
        return 1 + payload_bytes
    if payload_bytes <= 255:
        return 2 + payload_bytes  # OP_PUSHDATA1
    if payload_bytes <= 65_535:
        return 3 + payload_bytes  # OP_PUSHDATA2
    return 5 + payload_bytes  # OP_PUSHDATA4


def op_return_output_bytes(payload_bytes: int) -> int:
    """Exact serialized transaction output bytes for an OP_RETURN output."""
    require_exact_int(payload_bytes, "payload_bytes", min_val=1)
    script_bytes = 1 + pushdata_len(payload_bytes)  # OP_RETURN (0x6a) + pushdata
    return 8 + compact_size_len(script_bytes) + script_bytes


def tapscript_chunked_push_bytes(payload_bytes: int) -> int:
    """Exact Tapscript serialized bytes for payload split into <=520-byte chunks."""
    require_exact_int(payload_bytes, "payload_bytes", min_val=0)
    if payload_bytes == 0:
        return 0
    full_chunks, remainder = divmod(payload_bytes, MAX_SCRIPT_ELEMENT_SIZE)
    total = full_chunks * pushdata_len(MAX_SCRIPT_ELEMENT_SIZE)
    if remainder > 0:
        total += pushdata_len(remainder)
    return total


def format_bps_pct(bps: int) -> str:
    """Format integer basis points as exact percentage string (e.g. 9676 -> '96.76%')."""
    require_exact_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    mag = -bps if bps < 0 else bps
    whole, frac = divmod(mag, 100)
    return f"{sign}{whole}.{frac:02d}%"


def format_milli(millis: int) -> str:
    """Format milli-scaled integer as exact 3-decimal string (e.g. 10375 -> '10.375')."""
    require_exact_int(millis, "millis")
    sign = "-" if millis < 0 else ""
    mag = -millis if millis < 0 else millis
    whole, frac = divmod(mag, MILLI_SCALE)
    return f"{sign}{whole}.{frac:03d}"


def allocate_fee_conservatively(total_fee_sats: int, batch_size: int) -> tuple[int, ...]:
    """Split `total_fee_sats` across `batch_size` items with exact integer conservation.

    The first `remainder` items receive `quotient + 1` sats and the remaining receive
    `quotient` sats, guaranteeing `sum(allocation) == total_fee_sats` and max spread <= 1 sat.
    """
    require_exact_int(total_fee_sats, "total_fee_sats", min_val=0)
    require_exact_int(batch_size, "batch_size", min_val=1)
    quotient, remainder = divmod(total_fee_sats, batch_size)
    return tuple(quotient + 1 if i < remainder else quotient for i in range(batch_size))


# ---------------------------------------------------------------------------
# Commitment Channel Specifications & BIP-141/BIP-341 Wire Breakdown
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ChannelSpec:
    """Exact wire-serialization specification for a batchable commitment rail."""

    name: str
    description: str
    mode: str  # "op_return_only" | "taproot_witness" | "hybrid_op_return_witness"
    single_op_return_bytes: int
    batch_op_return_header_bytes: int
    per_item_op_return_bytes: int
    default_per_item_witness_bytes: int
    batch_witness_header_bytes: int
    merkle_depth: int = 0
    max_batch_size: int = MAX_TOWERSYNC_BATCH


CHANNELS: dict[str, ChannelSpec] = {
    "taproot_op_return_merkle": ChannelSpec(
        name="taproot_op_return_merkle",
        description=(
            "Qwencoin Graph / PoGT Merkle root committed via single P2TR key-path OP_RETURN "
            "(38B single QPOG -> 44B batched QWTS with 32-slot bitmap + Merkle root)."
        ),
        mode="op_return_only",
        single_op_return_bytes=POGT_SINGLE_OP_RETURN_BYTES,
        batch_op_return_header_bytes=POGT_BATCH_OP_RETURN_BYTES,
        per_item_op_return_bytes=0,
        default_per_item_witness_bytes=0,
        batch_witness_header_bytes=0,
    ),
    "towersync_vote_batch": ChannelSpec(
        name="towersync_vote_batch",
        description=(
            "TowerSync multi-slot vote batching anchored in P2TR OP_RETURN: "
            "48B tower root/epoch/bitmap header + 1B/slot lockout delta (49B..80B for N=1..32)."
        ),
        mode="op_return_only",
        single_op_return_bytes=TOWERSYNC_HEADER_BYTES + TOWERSYNC_PER_SLOT_DELTA_BYTES,
        batch_op_return_header_bytes=TOWERSYNC_HEADER_BYTES,
        per_item_op_return_bytes=TOWERSYNC_PER_SLOT_DELTA_BYTES,
        default_per_item_witness_bytes=0,
        batch_witness_header_bytes=0,
    ),
    "taproot_witness_graph": ChannelSpec(
        name="taproot_witness_graph",
        description=(
            "Qwencoin Graph posts & autonomous mind records batched into a shared P2TR "
            "commit + Tapscript script-path witness reveal envelope (75% witness discount)."
        ),
        mode="taproot_witness",
        single_op_return_bytes=0,
        batch_op_return_header_bytes=0,
        per_item_op_return_bytes=0,
        default_per_item_witness_bytes=DEFAULT_GRAPH_POST_PAYLOAD_BYTES,
        batch_witness_header_bytes=GRAPH_BATCH_WITNESS_HEADER_BYTES,
    ),
    "hybrid_pogt_witness_bundle": ChannelSpec(
        name="hybrid_pogt_witness_bundle",
        description=(
            "Hybrid L1 OP_RETURN PoGT Merkle root (light-client anchor) + Taproot witness "
            "archive of per-trace PoGT leaf receipts (full-indexer auditability)."
        ),
        mode="hybrid_op_return_witness",
        single_op_return_bytes=POGT_SINGLE_OP_RETURN_BYTES,
        batch_op_return_header_bytes=POGT_BATCH_OP_RETURN_BYTES,
        per_item_op_return_bytes=0,
        default_per_item_witness_bytes=DEFAULT_HYBRID_LEAF_WITNESS_BYTES,
        batch_witness_header_bytes=GRAPH_BATCH_WITNESS_HEADER_BYTES,
    ),
}


@dataclass(frozen=True)
class TxWireBreakdown:
    """Exact conserved BIP-141/BIP-341 byte, weight-unit, and vsize breakdown."""

    tx_count: int
    commit_base_bytes: int
    commit_witness_bytes: int
    commit_weight_units: int
    commit_vsize: int
    reveal_base_bytes: int
    reveal_witness_bytes: int
    reveal_weight_units: int
    reveal_vsize: int
    op_return_payload_bytes: int
    witness_payload_bytes: int
    tapscript_bytes: int
    base_bytes: int
    witness_bytes: int
    total_bytes: int
    weight_units: int
    vsize: int


def get_channel_spec(channel: str) -> ChannelSpec:
    """Resolve a canonical commitment channel name."""
    if channel not in CHANNELS:
        valid = ", ".join(sorted(CHANNELS))
        raise ValueError(f"Unknown channel '{channel}'; expected one of: {valid}")
    return CHANNELS[channel]


def compute_wire_breakdown(
    channel: str,
    batch_size: int,
    *,
    per_item_payload_bytes: int | None = None,
    total_witness_items_bytes: int | None = None,
    num_funding_inputs: int = 1,
    has_change_output: bool = True,
) -> TxWireBreakdown:
    """Compute exact BIP-141/BIP-341 base/witness/weight/vsize for a batch of size `N`."""
    spec = get_channel_spec(channel)
    require_exact_int(batch_size, "batch_size", min_val=MIN_BATCH_SIZE, max_val=spec.max_batch_size)
    require_exact_int(num_funding_inputs, "num_funding_inputs", min_val=1, max_val=64)

    # OP_RETURN payload size (if channel emits OP_RETURN)
    if spec.mode in ("op_return_only", "hybrid_op_return_witness"):
        if batch_size == 1 and spec.per_item_op_return_bytes == 0:
            op_ret_payload = spec.single_op_return_bytes
        else:
            op_ret_payload = spec.batch_op_return_header_bytes + batch_size * spec.per_item_op_return_bytes
        if op_ret_payload > MAX_OP_RETURN_RELAY_BYTES:
            raise ValueError(
                f"OP_RETURN payload {op_ret_payload}B exceeds relay cap {MAX_OP_RETURN_RELAY_BYTES}B"
            )
    else:
        op_ret_payload = 0

    if spec.mode == "op_return_only":
        # Single P2TR key-path tx: funding input(s) -> optional change + OP_RETURN output
        num_outputs = (1 if has_change_output else 0) + 1
        base = (
            TX_VERSION_BYTES
            + compact_size_len(num_funding_inputs)
            + num_funding_inputs * P2TR_INPUT_BASE_BYTES
            + compact_size_len(num_outputs)
            + (P2TR_OUTPUT_BASE_BYTES if has_change_output else 0)
            + op_return_output_bytes(op_ret_payload)
            + TX_LOCKTIME_BYTES
        )
        witness = SEGWIT_MARKER_FLAG_BYTES + num_funding_inputs * P2TR_KEYPATH_WITNESS_BYTES
        wu = base * 4 + witness
        vsize = ceil_div(wu, 4)
        return TxWireBreakdown(
            tx_count=1,
            commit_base_bytes=base,
            commit_witness_bytes=witness,
            commit_weight_units=wu,
            commit_vsize=vsize,
            reveal_base_bytes=0,
            reveal_witness_bytes=0,
            reveal_weight_units=0,
            reveal_vsize=0,
            op_return_payload_bytes=op_ret_payload,
            witness_payload_bytes=0,
            tapscript_bytes=0,
            base_bytes=base,
            witness_bytes=witness,
            total_bytes=base + witness,
            weight_units=wu,
            vsize=vsize,
        )

    # Two-tx Taproot commit + script-path reveal (witness graph or hybrid PoGT bundle)
    if total_witness_items_bytes is not None:
        items_payload_total = require_exact_int(
            total_witness_items_bytes,
            "total_witness_items_bytes",
            min_val=batch_size,
            max_val=QWENCOIN_MAX_WITNESS_BYTES,
        )
    else:
        item_bytes = (
            spec.default_per_item_witness_bytes
            if per_item_payload_bytes is None
            else require_exact_int(per_item_payload_bytes, "per_item_payload_bytes", min_val=1, max_val=4_096)
        )
        items_payload_total = batch_size * item_bytes
    witness_payload = (spec.batch_witness_header_bytes if batch_size > 1 else 0) + items_payload_total
    if witness_payload > QWENCOIN_MAX_WITNESS_BYTES:
        raise ValueError(
            f"Witness payload {witness_payload}B exceeds cap {QWENCOIN_MAX_WITNESS_BYTES}B"
        )

    # Commit tx: P2TR key-path spend -> P2TR Tapscript output + optional P2TR change output
    commit_outputs = 1 + (1 if has_change_output else 0)
    commit_base = (
        TX_VERSION_BYTES
        + compact_size_len(num_funding_inputs)
        + num_funding_inputs * P2TR_INPUT_BASE_BYTES
        + compact_size_len(commit_outputs)
        + commit_outputs * P2TR_OUTPUT_BASE_BYTES
        + TX_LOCKTIME_BYTES
    )
    commit_witness = SEGWIT_MARKER_FLAG_BYTES + num_funding_inputs * P2TR_KEYPATH_WITNESS_BYTES
    commit_wu = commit_base * 4 + commit_witness
    commit_vsize = ceil_div(commit_wu, 4)

    # Reveal tx: 1 Tapscript script-path input -> 1 P2TR postage output (+ optional OP_RETURN)
    reveal_outputs = 1 + (1 if op_ret_payload > 0 else 0)
    reveal_base = (
        TX_VERSION_BYTES
        + 1  # vin count = 1
        + P2TR_INPUT_BASE_BYTES
        + compact_size_len(reveal_outputs)
        + P2TR_OUTPUT_BASE_BYTES
        + (op_return_output_bytes(op_ret_payload) if op_ret_payload > 0 else 0)
        + TX_LOCKTIME_BYTES
    )

    tapscript_bytes = (
        TAPSCRIPT_PUBKEY_CHECKSIG_BYTES
        + GRAPH_ENVELOPE_FIXED_TAPSCRIPT_BYTES
        + tapscript_chunked_push_bytes(witness_payload)
    )
    control_block_bytes = TAPSCRIPT_CONTROL_BLOCK_BASE + 32 * spec.merkle_depth
    # Reveal witness: marker(1)+flag(1)+stack_count(1=3)+sig(1+64)+tapscript+control_block
    reveal_witness = (
        SEGWIT_MARKER_FLAG_BYTES
        + 1
        + compact_size_len(SCHNORR_SIG_BYTES)
        + SCHNORR_SIG_BYTES
        + compact_size_len(tapscript_bytes)
        + tapscript_bytes
        + compact_size_len(control_block_bytes)
        + control_block_bytes
    )
    reveal_wu = reveal_base * 4 + reveal_witness
    reveal_vsize = ceil_div(reveal_wu, 4)

    total_base = commit_base + reveal_base
    total_witness = commit_witness + reveal_witness
    total_wu = commit_wu + reveal_wu
    # Each transaction rounds its own vsize independently on Bitcoin/Qwencoin L1
    total_vsize = commit_vsize + reveal_vsize

    return TxWireBreakdown(
        tx_count=2,
        commit_base_bytes=commit_base,
        commit_witness_bytes=commit_witness,
        commit_weight_units=commit_wu,
        commit_vsize=commit_vsize,
        reveal_base_bytes=reveal_base,
        reveal_witness_bytes=reveal_witness,
        reveal_weight_units=reveal_wu,
        reveal_vsize=reveal_vsize,
        op_return_payload_bytes=op_ret_payload,
        witness_payload_bytes=witness_payload,
        tapscript_bytes=tapscript_bytes,
        base_bytes=total_base,
        witness_bytes=total_witness,
        total_bytes=total_base + total_witness,
        weight_units=total_wu,
        vsize=total_vsize,
    )


# ---------------------------------------------------------------------------
# Batch Fee & Vsize Curve Computation
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BatchEconomicsPoint:
    """Exact fee, vsize, latency, and amortization metrics for batch size `N`."""

    channel: str
    batch_size: int
    fee_rate_sat_vb: int
    protocol_base_fee_sats: int
    wire: TxWireBreakdown
    fee_sats: int
    unbatched_single_vsize: int
    unbatched_single_fee_sats: int
    unbatched_total_vsize: int
    unbatched_total_fee_sats: int
    saved_vsize: int
    saved_fee_sats: int
    per_item_vsize_milli: int
    per_item_fee_millisats: int
    vsize_savings_bps: int
    fee_savings_bps: int
    max_wait_slots: int
    avg_wait_slots_x2: int
    inclusion_slots: int
    max_confirmation_slots: int

    @property
    def per_item_fee_exact(self) -> Fraction:
        return Fraction(self.fee_sats, self.batch_size)

    @property
    def per_item_vsize_exact(self) -> Fraction:
        return Fraction(self.wire.vsize, self.batch_size)

    @property
    def avg_wait_slots_exact(self) -> Fraction:
        return Fraction(self.avg_wait_slots_x2, 2)

    def to_dict(self) -> dict[str, Any]:
        return {
            "channel": self.channel,
            "batch_size": self.batch_size,
            "fee_rate_sat_vb": self.fee_rate_sat_vb,
            "protocol_base_fee_sats": self.protocol_base_fee_sats,
            "wire": asdict(self.wire),
            "fee_sats": self.fee_sats,
            "unbatched_single_vsize": self.unbatched_single_vsize,
            "unbatched_single_fee_sats": self.unbatched_single_fee_sats,
            "unbatched_total_vsize": self.unbatched_total_vsize,
            "unbatched_total_fee_sats": self.unbatched_total_fee_sats,
            "saved_vsize": self.saved_vsize,
            "saved_fee_sats": self.saved_fee_sats,
            "per_item_vsize_milli": self.per_item_vsize_milli,
            "per_item_vsize_str": format_milli(self.per_item_vsize_milli),
            "per_item_fee_millisats": self.per_item_fee_millisats,
            "per_item_fee_sats_str": format_milli(self.per_item_fee_millisats),
            "vsize_savings_bps": self.vsize_savings_bps,
            "vsize_savings_pct": format_bps_pct(self.vsize_savings_bps),
            "fee_savings_bps": self.fee_savings_bps,
            "fee_savings_pct": format_bps_pct(self.fee_savings_bps),
            "max_wait_slots": self.max_wait_slots,
            "avg_wait_slots_x2": self.avg_wait_slots_x2,
            "inclusion_slots": self.inclusion_slots,
            "max_confirmation_slots": self.max_confirmation_slots,
        }


def compute_batch_point(
    channel: str,
    batch_size: int,
    fee_rate_sat_vb: int,
    *,
    per_item_payload_bytes: int | None = None,
    item_payload_sizes: Sequence[int] | None = None,
    protocol_base_fee_sats: int = 0,
    inclusion_slots: int = DEFAULT_INCLUSION_SLOTS,
    num_funding_inputs: int = 1,
    has_change_output: bool = True,
) -> BatchEconomicsPoint:
    """Compute exact fee, vsize, and latency metrics for one `(channel, N, fee_rate)` point."""
    require_exact_int(fee_rate_sat_vb, "fee_rate_sat_vb", min_val=1)
    require_exact_int(protocol_base_fee_sats, "protocol_base_fee_sats", min_val=0)
    require_exact_int(inclusion_slots, "inclusion_slots", min_val=1)

    if item_payload_sizes is not None:
        if len(item_payload_sizes) != batch_size:
            raise ValueError(
                f"item_payload_sizes length ({len(item_payload_sizes)}) must equal batch_size ({batch_size})"
            )
        validated_sizes = tuple(
            require_exact_int(sz, "item_payload_size", min_val=1, max_val=4_096)
            for sz in item_payload_sizes
        )
        batch_wire = compute_wire_breakdown(
            channel,
            batch_size,
            total_witness_items_bytes=sum(validated_sizes),
            num_funding_inputs=num_funding_inputs,
            has_change_output=has_change_output,
        )
        unbatched_total_vsize = 0
        unbatched_total_fee = 0
        for sz in validated_sizes:
            w1 = compute_wire_breakdown(
                channel,
                1,
                per_item_payload_bytes=sz,
                num_funding_inputs=num_funding_inputs,
                has_change_output=has_change_output,
            )
            unbatched_total_vsize += w1.vsize
            unbatched_total_fee += w1.vsize * fee_rate_sat_vb + protocol_base_fee_sats
        single_vsize_ref = round_half_up_div(unbatched_total_vsize, batch_size)
        single_fee_ref = round_half_up_div(unbatched_total_fee, batch_size)
    else:
        single_wire = compute_wire_breakdown(
            channel,
            1,
            per_item_payload_bytes=per_item_payload_bytes,
            num_funding_inputs=num_funding_inputs,
            has_change_output=has_change_output,
        )
        batch_wire = (
            single_wire
            if batch_size == 1
            else compute_wire_breakdown(
                channel,
                batch_size,
                per_item_payload_bytes=per_item_payload_bytes,
                num_funding_inputs=num_funding_inputs,
                has_change_output=has_change_output,
            )
        )
        single_vsize_ref = single_wire.vsize
        single_fee_ref = single_wire.vsize * fee_rate_sat_vb + protocol_base_fee_sats
        unbatched_total_vsize = batch_size * single_vsize_ref
        unbatched_total_fee = batch_size * single_fee_ref

    batch_fee = batch_wire.vsize * fee_rate_sat_vb + protocol_base_fee_sats

    saved_vsize = unbatched_total_vsize - batch_wire.vsize
    saved_fee = unbatched_total_fee - batch_fee

    per_item_vsize_milli = round_half_up_div(batch_wire.vsize * MILLI_SCALE, batch_size)
    per_item_fee_millisats = round_half_up_div(batch_fee * MILLI_SCALE, batch_size)

    vsize_savings_bps = (saved_vsize * BPS_SCALE) // unbatched_total_vsize
    fee_savings_bps = (saved_fee * BPS_SCALE) // unbatched_total_fee

    max_wait = batch_size - 1
    return BatchEconomicsPoint(
        channel=channel,
        batch_size=batch_size,
        fee_rate_sat_vb=fee_rate_sat_vb,
        protocol_base_fee_sats=protocol_base_fee_sats,
        wire=batch_wire,
        fee_sats=batch_fee,
        unbatched_single_vsize=single_vsize_ref,
        unbatched_single_fee_sats=single_fee_ref,
        unbatched_total_vsize=unbatched_total_vsize,
        unbatched_total_fee_sats=unbatched_total_fee,
        saved_vsize=saved_vsize,
        saved_fee_sats=saved_fee,
        per_item_vsize_milli=per_item_vsize_milli,
        per_item_fee_millisats=per_item_fee_millisats,
        vsize_savings_bps=vsize_savings_bps,
        fee_savings_bps=fee_savings_bps,
        max_wait_slots=max_wait,
        avg_wait_slots_x2=max_wait,
        inclusion_slots=inclusion_slots,
        max_confirmation_slots=max_wait + inclusion_slots,
    )


def compute_fee_curve(
    channel: str,
    fee_rate_sat_vb: int,
    batch_sizes: Sequence[int] = DEFAULT_BATCH_SIZES,
    *,
    per_item_payload_bytes: int | None = None,
    protocol_base_fee_sats: int = 0,
    inclusion_slots: int = DEFAULT_INCLUSION_SLOTS,
) -> list[BatchEconomicsPoint]:
    """Compute exact fee & vsize curves over `batch_sizes` for a given fee regime."""
    if not batch_sizes:
        raise ValueError("batch_sizes must be non-empty")
    seen: set[int] = set()
    ordered: list[int] = []
    for n in batch_sizes:
        nv = require_exact_int(n, "batch_size", min_val=MIN_BATCH_SIZE, max_val=MAX_TOWERSYNC_BATCH)
        if nv not in seen:
            seen.add(nv)
            ordered.append(nv)
    ordered.sort()
    return [
        compute_batch_point(
            channel,
            n,
            fee_rate_sat_vb,
            per_item_payload_bytes=per_item_payload_bytes,
            protocol_base_fee_sats=protocol_base_fee_sats,
            inclusion_slots=inclusion_slots,
        )
        for n in ordered
    ]


def compute_regime_matrix(
    channel: str,
    fee_regimes: Sequence[int] = DEFAULT_FEE_REGIMES_SAT_VB,
    batch_sizes: Sequence[int] = DEFAULT_BATCH_SIZES,
    *,
    per_item_payload_bytes: int | None = None,
    protocol_base_fee_sats: int = 0,
    inclusion_slots: int = DEFAULT_INCLUSION_SLOTS,
) -> dict[int, list[BatchEconomicsPoint]]:
    """Compute curves across all requested fee regimes (`1, 5, 20, 100 sat/vB`)."""
    if not fee_regimes:
        raise ValueError("fee_regimes must be non-empty")
    matrix: dict[int, list[BatchEconomicsPoint]] = {}
    for rate in fee_regimes:
        r = require_exact_int(rate, "fee_rate_sat_vb", min_val=1)
        matrix[r] = compute_fee_curve(
            channel,
            r,
            batch_sizes=batch_sizes,
            per_item_payload_bytes=per_item_payload_bytes,
            protocol_base_fee_sats=protocol_base_fee_sats,
            inclusion_slots=inclusion_slots,
        )
    return matrix


# ---------------------------------------------------------------------------
# Validator-Slot Epoch Economics & Exact Conservation Accounting
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class EpochEconomics:
    """Exact conserved byte, vsize, fee, and small-operator fee-bleed summary over one epoch."""

    channel: str
    batch_size: int
    fee_rate_sat_vb: int
    slots_per_epoch: int
    items_per_epoch: int
    operator_epoch_revenue_sats: int
    full_batch_count: int
    remainder_item_count: int
    total_batch_tx_groups: int
    total_base_bytes: int
    total_witness_bytes: int
    total_bytes: int
    total_weight_units: int
    total_vsize: int
    total_fee_sats: int
    unbatched_total_bytes: int
    unbatched_total_vsize: int
    unbatched_total_fee_sats: int
    saved_vsize: int
    saved_fee_sats: int
    epoch_fee_savings_bps: int
    unbatched_fee_bleed_bps: int
    batched_fee_bleed_bps: int
    bleed_reduction_bps: int
    unbatched_net_margin_sats: int
    batched_net_margin_sats: int

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["epoch_fee_savings_pct"] = format_bps_pct(self.epoch_fee_savings_bps)
        d["unbatched_fee_bleed_pct"] = format_bps_pct(self.unbatched_fee_bleed_bps)
        d["batched_fee_bleed_pct"] = format_bps_pct(self.batched_fee_bleed_bps)
        d["bleed_reduction_pct"] = format_bps_pct(self.bleed_reduction_bps)
        return d


def compute_epoch_economics(
    channel: str,
    batch_size: int,
    fee_rate_sat_vb: int,
    *,
    slots_per_epoch: int = 1_440,
    items_per_epoch: int = 1_440,
    operator_epoch_revenue_sats: int = 500_000,
    per_item_payload_bytes: int | None = None,
    protocol_base_fee_sats: int = 0,
) -> EpochEconomics:
    """Compute exact conserved epoch accounting including any partial tail batch (`M % N`)."""
    require_exact_int(slots_per_epoch, "slots_per_epoch", min_val=1)
    require_exact_int(items_per_epoch, "items_per_epoch", min_val=1)
    require_exact_int(operator_epoch_revenue_sats, "operator_epoch_revenue_sats", min_val=1)
    require_exact_int(batch_size, "batch_size", min_val=MIN_BATCH_SIZE, max_val=MAX_TOWERSYNC_BATCH)

    single = compute_batch_point(
        channel,
        1,
        fee_rate_sat_vb,
        per_item_payload_bytes=per_item_payload_bytes,
        protocol_base_fee_sats=protocol_base_fee_sats,
    )
    full_batches, remainder = divmod(items_per_epoch, batch_size)

    total_base = 0
    total_witness = 0
    total_bytes = 0
    total_wu = 0
    total_vsize = 0
    total_fee = 0
    tx_groups = full_batches + (1 if remainder > 0 else 0)

    if full_batches > 0:
        full_pt = compute_batch_point(
            channel,
            batch_size,
            fee_rate_sat_vb,
            per_item_payload_bytes=per_item_payload_bytes,
            protocol_base_fee_sats=protocol_base_fee_sats,
        )
        total_base += full_batches * full_pt.wire.base_bytes
        total_witness += full_batches * full_pt.wire.witness_bytes
        total_bytes += full_batches * full_pt.wire.total_bytes
        total_wu += full_batches * full_pt.wire.weight_units
        total_vsize += full_batches * full_pt.wire.vsize
        total_fee += full_batches * full_pt.fee_sats

    if remainder > 0:
        rem_pt = compute_batch_point(
            channel,
            remainder,
            fee_rate_sat_vb,
            per_item_payload_bytes=per_item_payload_bytes,
            protocol_base_fee_sats=protocol_base_fee_sats,
        )
        total_base += rem_pt.wire.base_bytes
        total_witness += rem_pt.wire.witness_bytes
        total_bytes += rem_pt.wire.total_bytes
        total_wu += rem_pt.wire.weight_units
        total_vsize += rem_pt.wire.vsize
        total_fee += rem_pt.fee_sats

    unbatched_bytes = items_per_epoch * single.wire.total_bytes
    unbatched_vsize = items_per_epoch * single.wire.vsize
    unbatched_fee = items_per_epoch * single.fee_sats

    saved_vsize = unbatched_vsize - total_vsize
    saved_fee = unbatched_fee - total_fee
    epoch_savings_bps = (saved_fee * BPS_SCALE) // unbatched_fee

    unbatched_bleed_bps = (unbatched_fee * BPS_SCALE) // operator_epoch_revenue_sats
    batched_bleed_bps = (total_fee * BPS_SCALE) // operator_epoch_revenue_sats
    bleed_reduction_bps = unbatched_bleed_bps - batched_bleed_bps

    return EpochEconomics(
        channel=channel,
        batch_size=batch_size,
        fee_rate_sat_vb=fee_rate_sat_vb,
        slots_per_epoch=slots_per_epoch,
        items_per_epoch=items_per_epoch,
        operator_epoch_revenue_sats=operator_epoch_revenue_sats,
        full_batch_count=full_batches,
        remainder_item_count=remainder,
        total_batch_tx_groups=tx_groups,
        total_base_bytes=total_base,
        total_witness_bytes=total_witness,
        total_bytes=total_bytes,
        total_weight_units=total_wu,
        total_vsize=total_vsize,
        total_fee_sats=total_fee,
        unbatched_total_bytes=unbatched_bytes,
        unbatched_total_vsize=unbatched_vsize,
        unbatched_total_fee_sats=unbatched_fee,
        saved_vsize=saved_vsize,
        saved_fee_sats=saved_fee,
        epoch_fee_savings_bps=epoch_savings_bps,
        unbatched_fee_bleed_bps=unbatched_bleed_bps,
        batched_fee_bleed_bps=batched_bleed_bps,
        bleed_reduction_bps=bleed_reduction_bps,
        unbatched_net_margin_sats=operator_epoch_revenue_sats - unbatched_fee,
        batched_net_margin_sats=operator_epoch_revenue_sats - total_fee,
    )


# ---------------------------------------------------------------------------
# Exact Pareto Frontier & Pareto-Optimal Batch Size Selector (ZERO Float)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ParetoAnalysis:
    """Exact Pareto frontier and optimal operating point balancing latency vs fee."""

    frontier: tuple[BatchEconomicsPoint, ...]
    dominated_batch_sizes: tuple[int, ...]
    infeasible_batch_sizes: tuple[int, ...]
    optimal_by_utility: BatchEconomicsPoint
    optimal_by_utopia_knee: BatchEconomicsPoint
    latency_shadow_price_millisats_per_slot: int
    max_latency_slots: int
    utility_total_cost_millisats: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "frontier_batch_sizes": [p.batch_size for p in self.frontier],
            "dominated_batch_sizes": list(self.dominated_batch_sizes),
            "infeasible_batch_sizes": list(self.infeasible_batch_sizes),
            "optimal_by_utility": {
                "batch_size": self.optimal_by_utility.batch_size,
                "fee_sats": self.optimal_by_utility.fee_sats,
                "per_item_fee_millisats": self.optimal_by_utility.per_item_fee_millisats,
                "per_item_fee_sats_str": format_milli(self.optimal_by_utility.per_item_fee_millisats),
                "fee_savings_bps": self.optimal_by_utility.fee_savings_bps,
                "fee_savings_pct": format_bps_pct(self.optimal_by_utility.fee_savings_bps),
                "max_wait_slots": self.optimal_by_utility.max_wait_slots,
                "max_confirmation_slots": self.optimal_by_utility.max_confirmation_slots,
                "utility_total_cost_millisats": self.utility_total_cost_millisats,
            },
            "optimal_by_utopia_knee": {
                "batch_size": self.optimal_by_utopia_knee.batch_size,
                "fee_sats": self.optimal_by_utopia_knee.fee_sats,
                "per_item_fee_millisats": self.optimal_by_utopia_knee.per_item_fee_millisats,
                "per_item_fee_sats_str": format_milli(self.optimal_by_utopia_knee.per_item_fee_millisats),
                "fee_savings_bps": self.optimal_by_utopia_knee.fee_savings_bps,
                "fee_savings_pct": format_bps_pct(self.optimal_by_utopia_knee.fee_savings_bps),
                "max_wait_slots": self.optimal_by_utopia_knee.max_wait_slots,
                "max_confirmation_slots": self.optimal_by_utopia_knee.max_confirmation_slots,
            },
            "latency_shadow_price_millisats_per_slot": self.latency_shadow_price_millisats_per_slot,
            "max_latency_slots": self.max_latency_slots,
        }


def _dominates(a: BatchEconomicsPoint, b: BatchEconomicsPoint) -> bool:
    """Return True iff point `a` strictly Pareto-dominates `b` on (per-item fee, latency)."""
    fee_le = a.fee_sats * b.batch_size <= b.fee_sats * a.batch_size
    lat_le = a.max_confirmation_slots <= b.max_confirmation_slots
    fee_lt = a.fee_sats * b.batch_size < b.fee_sats * a.batch_size
    lat_lt = a.max_confirmation_slots < b.max_confirmation_slots
    return fee_le and lat_le and (fee_lt or lat_lt)


def compute_pareto_frontier(
    points: Sequence[BatchEconomicsPoint],
) -> tuple[list[BatchEconomicsPoint], list[int]]:
    """Compute the exact non-dominated 2D Pareto frontier minimizing (per-item fee, latency)."""
    if not points:
        raise ValueError("points must be non-empty")
    ordered = sorted(points, key=lambda p: (p.max_confirmation_slots, p.batch_size))
    frontier: list[BatchEconomicsPoint] = []
    dominated: list[int] = []

    for candidate in ordered:
        is_dom = False
        for other in ordered:
            if other is candidate:
                continue
            if _dominates(other, candidate):
                is_dom = True
                break
        if is_dom:
            dominated.append(candidate.batch_size)
        else:
            frontier.append(candidate)

    frontier.sort(key=lambda p: p.batch_size)
    dominated.sort()
    return frontier, dominated


def generalized_cost_exact(
    point: BatchEconomicsPoint,
    latency_shadow_price_millisats_per_slot: int,
) -> Fraction:
    """Exact rational generalized per-item cost in milli-sats:
    `per_item_fee_millisats + latency_shadow_price * avg_wait_slots`.
    """
    require_exact_int(
        latency_shadow_price_millisats_per_slot,
        "latency_shadow_price_millisats_per_slot",
        min_val=0,
    )
    fee_term = Fraction(point.fee_sats * MILLI_SCALE, point.batch_size)
    latency_term = Fraction(latency_shadow_price_millisats_per_slot * point.avg_wait_slots_x2, 2)
    return fee_term + latency_term


def select_pareto_optimal(
    points: Sequence[BatchEconomicsPoint],
    *,
    max_latency_slots: int = MAX_TOWERSYNC_BATCH,
    latency_shadow_price_millisats_per_slot: int = DEFAULT_LATENCY_SHADOW_PRICE_MILLISATS,
) -> ParetoAnalysis:
    """Derive exact Pareto frontier and optimal batch size balancing latency vs fee savings."""
    if not points:
        raise ValueError("points must be non-empty")
    require_exact_int(max_latency_slots, "max_latency_slots", min_val=1)
    require_exact_int(
        latency_shadow_price_millisats_per_slot,
        "latency_shadow_price_millisats_per_slot",
        min_val=0,
    )

    feasible = [p for p in points if p.max_confirmation_slots <= max_latency_slots]
    infeasible = sorted(p.batch_size for p in points if p.max_confirmation_slots > max_latency_slots)
    if not feasible:
        raise ValueError(
            f"No candidate batch size satisfies max_latency_slots={max_latency_slots}"
        )

    frontier, dominated = compute_pareto_frontier(feasible)

    # 1. Exact rational utility optimum (shadow-price scalarization on the Pareto frontier)
    best_utility_pt = frontier[0]
    best_utility_cost = generalized_cost_exact(
        best_utility_pt, latency_shadow_price_millisats_per_slot
    )
    for pt in frontier[1:]:
        c = generalized_cost_exact(pt, latency_shadow_price_millisats_per_slot)
        if c < best_utility_cost:
            best_utility_cost = c
            best_utility_pt = pt

    # 2. Exact integer normalized utopia-knee on [0, 10_000] bps in both objectives
    if len(frontier) == 1:
        knee_pt = frontier[0]
    else:
        min_fee_exact = min(p.per_item_fee_exact for p in frontier)
        max_fee_exact = max(p.per_item_fee_exact for p in frontier)
        fee_span = max_fee_exact - min_fee_exact

        min_lat = min(p.max_confirmation_slots for p in frontier)
        max_lat = max(p.max_confirmation_slots for p in frontier)
        lat_span = max_lat - min_lat

        knee_pt = frontier[0]
        best_dist_sq: int | None = None
        for pt in frontier:
            if fee_span == 0:
                norm_fee = 0
            else:
                ratio_fee = (pt.per_item_fee_exact - min_fee_exact) * BPS_SCALE
                # Exact integer ratio using cross-multiplied numerator/denominator
                norm_fee = (ratio_fee.numerator * fee_span.denominator) // (
                    ratio_fee.denominator * fee_span.numerator
                )
            if lat_span == 0:
                norm_lat = 0
            else:
                norm_lat = ((pt.max_confirmation_slots - min_lat) * BPS_SCALE) // lat_span
            dist_sq = norm_fee * norm_fee + norm_lat * norm_lat
            if best_dist_sq is None or dist_sq < best_dist_sq:
                best_dist_sq = dist_sq
                knee_pt = pt

    utility_millisats = round_half_up_div(best_utility_cost.numerator, best_utility_cost.denominator)
    return ParetoAnalysis(
        frontier=tuple(frontier),
        dominated_batch_sizes=tuple(dominated),
        infeasible_batch_sizes=tuple(infeasible),
        optimal_by_utility=best_utility_pt,
        optimal_by_utopia_knee=knee_pt,
        latency_shadow_price_millisats_per_slot=latency_shadow_price_millisats_per_slot,
        max_latency_slots=max_latency_slots,
        utility_total_cost_millisats=utility_millisats,
    )


# ---------------------------------------------------------------------------
# Adaptive Batch Scheduler for `ergo_fleet_router`
# ---------------------------------------------------------------------------


class BatchEquivocationError(RuntimeError):
    """Raised when a mind attempts to batch two conflicting digests for the same (mind, epoch, kind)."""


class EpochHeadLedger:
    """Lightweight anti-equivocation lock matching `ergo_fleet_router.EpochHeadGuard` semantics."""

    def __init__(self) -> None:
        self._heads: dict[tuple[str, int, str], str] = {}

    def record(self, mind_id: str, epoch: int, kind: str, digest_hex: str) -> str:
        key = (mind_id, epoch, kind)
        existing = self._heads.get(key)
        if existing is None:
            self._heads[key] = digest_hex
            return "recorded"
        if existing == digest_hex:
            return "idempotent"
        raise BatchEquivocationError(
            f"Equivocation blocked for ({mind_id}, epoch={epoch}, kind={kind}): "
            f"existing={existing[:12]}.. != candidate={digest_hex[:12]}.."
        )


@dataclass(frozen=True)
class FleetBatchItem:
    """Single pending commitment item submitted by an autonomous mind via `ergo_fleet_router`."""

    item_id: str
    mind_id: str
    kind: str  # "graph_post" | "pogt_root" | "tower_vote" | "witness_receipt"
    digest_hex: str
    payload_bytes: int
    enqueue_slot: int
    epoch: int = 0
    priority: str = "normal"  # "normal" | "high" | "urgent"
    singleton_epoch_head: bool = False


@dataclass(frozen=True)
class SchedulerConfig:
    """Configuration for `AdaptiveBatchScheduler` integrated with `ergo_fleet_router`."""

    channel: str = "taproot_witness_graph"
    fee_rate_sat_vb: int = 20
    max_batch_size: int = MAX_TOWERSYNC_BATCH
    max_wait_slots: int = 16
    max_latency_slots: int = MAX_TOWERSYNC_BATCH
    latency_shadow_price_millisats_per_slot: int = DEFAULT_LATENCY_SHADOW_PRICE_MILLISATS
    protocol_base_fee_sats: int = 0
    max_witness_bytes: int = QWENCOIN_MAX_WITNESS_BYTES
    mind_step_fee_cap_sats: int = DEFAULT_MIND_STEP_FEE_CAP_SATS
    flush_on_epoch_boundary: bool = True
    enforce_epoch_head_guard: bool = True


@dataclass(frozen=True)
class ScheduledBatch:
    """Immutable flushed batch with exact conserved accounting and fleet-router dispatch."""

    batch_id: int
    channel: str
    epoch: int
    flush_slot: int
    flush_reason: str
    target_batch_size_at_flush: int
    fee_rate_sat_vb: int
    items: tuple[FleetBatchItem, ...]
    item_count: int
    oldest_item_wait_slots: int
    avg_wait_slots_x2: int
    economics: BatchEconomicsPoint
    per_item_fee_allocation_sats: tuple[int, ...]
    fleet_router_dispatch: dict[str, Any]


class AdaptiveBatchScheduler:
    """Adaptive multi-slot batch scheduler for `ergo_fleet_router`.

    Balances confirmation latency and L1 fee amortization dynamically:
      - Adapts target batch size `N*` to live fee regimes (`1..100+ sat/vB`) and
        observed arrival cadence using exact integer EWMA arithmetic (ZERO float).
      - Guarantees bounded confirmation delay under low volume via strict deadline flush.
      - Enforces witness/OP_RETURN relay caps, `MIND_STEP` fee caps, epoch boundaries,
        and `EpochHeadLedger` anti-equivocation checks.
    """

    def __init__(self, config: SchedulerConfig | None = None) -> None:
        cfg = config if config is not None else SchedulerConfig()
        get_channel_spec(cfg.channel)
        require_exact_int(cfg.fee_rate_sat_vb, "fee_rate_sat_vb", min_val=1)
        require_exact_int(cfg.max_batch_size, "max_batch_size", min_val=1, max_val=MAX_TOWERSYNC_BATCH)
        require_exact_int(cfg.max_wait_slots, "max_wait_slots", min_val=1)
        require_exact_int(cfg.max_latency_slots, "max_latency_slots", min_val=1)
        require_exact_int(
            cfg.latency_shadow_price_millisats_per_slot,
            "latency_shadow_price_millisats_per_slot",
            min_val=0,
        )
        require_exact_int(cfg.protocol_base_fee_sats, "protocol_base_fee_sats", min_val=0)
        require_exact_int(cfg.max_witness_bytes, "max_witness_bytes", min_val=64)
        require_exact_int(cfg.mind_step_fee_cap_sats, "mind_step_fee_cap_sats", min_val=1)

        self.config = cfg
        self.fee_rate_sat_vb: int = cfg.fee_rate_sat_vb
        self._queue: list[FleetBatchItem] = []
        self._flushed: list[ScheduledBatch] = []
        self._next_batch_id: int = 1
        self._last_enqueue_slot: int | None = None
        # Exact integer EWMA of inter-arrival slots scaled by MILLI_SCALE (initial 1.000 slot)
        self._ewma_inter_arrival_milli: int = MILLI_SCALE
        self._head_ledger = EpochHeadLedger()

    @property
    def pending_count(self) -> int:
        return len(self._queue)

    @property
    def flushed_batches(self) -> tuple[ScheduledBatch, ...]:
        return tuple(self._flushed)

    def update_fee_regime(self, new_fee_rate_sat_vb: int) -> int:
        """Update live mempool fee rate and return the updated Pareto-optimal target `N*`."""
        self.fee_rate_sat_vb = require_exact_int(new_fee_rate_sat_vb, "new_fee_rate_sat_vb", min_val=1)
        return self.current_target_batch_size()

    def effective_shadow_price_millisats(self) -> int:
        """Scale latency shadow price by observed inter-arrival cadence (exact integer math).

        When arrivals are sparse (inter-arrival > 1 slot), waiting for one more item costs
        proportionally more wall-clock slots, so the effective shadow price per item rises
        and shifts `N*` down naturally without waiting unnecessarily.
        """
        base = self.config.latency_shadow_price_millisats_per_slot
        return ceil_div(base * self._ewma_inter_arrival_milli, MILLI_SCALE)

    def current_target_batch_size(self) -> int:
        """Derive current Pareto-optimal target batch size `N*` under live fee & cadence."""
        spec = get_channel_spec(self.config.channel)
        cap = min(self.config.max_batch_size, spec.max_batch_size)
        candidate_sizes = tuple(range(1, cap + 1))
        avg_payload = self._queue_effective_item_payload_bytes()
        curve = compute_fee_curve(
            self.config.channel,
            self.fee_rate_sat_vb,
            batch_sizes=candidate_sizes,
            per_item_payload_bytes=avg_payload,
            protocol_base_fee_sats=self.config.protocol_base_fee_sats,
        )
        # Ensure target respects the scheduler's hard wait-slot deadline under current cadence
        max_wait_allowed = self.config.max_wait_slots
        effective_max_lat = min(self.config.max_latency_slots, max_wait_allowed + DEFAULT_INCLUSION_SLOTS)
        analysis = select_pareto_optimal(
            curve,
            max_latency_slots=max(1, effective_max_lat),
            latency_shadow_price_millisats_per_slot=self.effective_shadow_price_millisats(),
        )
        return analysis.optimal_by_utility.batch_size

    def _queue_effective_item_payload_bytes(self) -> int | None:
        spec = get_channel_spec(self.config.channel)
        if spec.mode == "op_return_only":
            return None
        if not self._queue:
            return spec.default_per_item_witness_bytes
        total_p = sum(item.payload_bytes for item in self._queue)
        return max(1, ceil_div(total_p, len(self._queue)))

    def _would_exceed_witness_cap(self, extra_item: FleetBatchItem) -> bool:
        spec = get_channel_spec(self.config.channel)
        if spec.mode == "op_return_only":
            return False
        next_count = len(self._queue) + 1
        header = spec.batch_witness_header_bytes if next_count > 1 else 0
        projected = header + sum(it.payload_bytes for it in self._queue) + extra_item.payload_bytes
        return projected > self.config.max_witness_bytes

    def _effective_deadline_slots(self) -> int:
        """Compute active flush deadline in slots for the current queue."""
        base_deadline = self.config.max_wait_slots
        if any(it.priority == "high" for it in self._queue):
            return max(1, base_deadline // 2)
        return base_deadline

    def _flush_queue(self, flush_slot: int, reason: str) -> ScheduledBatch:
        if not self._queue:
            raise ValueError("Cannot flush an empty batch queue")
        items = tuple(self._queue)
        n = len(items)
        target_n = self.current_target_batch_size()
        spec = get_channel_spec(self.config.channel)

        if spec.mode == "op_return_only":
            econ = compute_batch_point(
                self.config.channel,
                n,
                self.fee_rate_sat_vb,
                protocol_base_fee_sats=self.config.protocol_base_fee_sats,
            )
        else:
            econ = compute_batch_point(
                self.config.channel,
                n,
                self.fee_rate_sat_vb,
                item_payload_sizes=tuple(it.payload_bytes for it in items),
                protocol_base_fee_sats=self.config.protocol_base_fee_sats,
            )
        if econ.fee_sats > self.config.mind_step_fee_cap_sats:
            raise ValueError(
                f"Batch fee {econ.fee_sats} sats exceeds mind_step_fee_cap_sats "
                f"{self.config.mind_step_fee_cap_sats}"
            )

        alloc = allocate_fee_conservatively(econ.fee_sats, n)
        waits = [max(0, flush_slot - it.enqueue_slot) for it in items]
        oldest_wait = max(waits)
        # Exact average wait scaled by 2*n -> store avg_wait_slots_x2 = (2 * sum(waits)) // n
        avg_wait_x2 = round_half_up_div(2 * sum(waits), n)
        epoch = items[0].epoch

        tool_map = {
            "taproot_op_return_merkle": "graph_post",
            "towersync_vote_batch": "graph_audit",
            "taproot_witness_graph": "ord_inscribe",
            "hybrid_pogt_witness_bundle": "ord_inscribe",
        }
        dispatch = {
            "router": "ergo_fleet_router",
            "tool_name": tool_map[self.config.channel],
            "channel": self.config.channel,
            "batch_id": self._next_batch_id,
            "epoch": epoch,
            "item_ids": [it.item_id for it in items],
            "mind_ids": sorted({it.mind_id for it in items}),
            "spend_sats": econ.fee_sats,
            "within_mind_step_cap": econ.fee_sats <= self.config.mind_step_fee_cap_sats,
            "vsize": econ.wire.vsize,
            "fee_savings_bps": econ.fee_savings_bps,
            "flush_reason": reason,
        }

        batch = ScheduledBatch(
            batch_id=self._next_batch_id,
            channel=self.config.channel,
            epoch=epoch,
            flush_slot=flush_slot,
            flush_reason=reason,
            target_batch_size_at_flush=target_n,
            fee_rate_sat_vb=self.fee_rate_sat_vb,
            items=items,
            item_count=n,
            oldest_item_wait_slots=oldest_wait,
            avg_wait_slots_x2=avg_wait_x2,
            economics=econ,
            per_item_fee_allocation_sats=alloc,
            fleet_router_dispatch=dispatch,
        )
        self._next_batch_id += 1
        self._queue.clear()
        self._flushed.append(batch)
        return batch

    def enqueue(self, item: FleetBatchItem) -> list[ScheduledBatch]:
        """Enqueue one item and return any batches triggered (0, 1, or 2 flushes)."""
        require_exact_int(item.payload_bytes, "payload_bytes", min_val=1)
        require_exact_int(item.enqueue_slot, "enqueue_slot", min_val=0)
        require_exact_int(item.epoch, "epoch", min_val=0)
        if item.priority not in ("normal", "high", "urgent"):
            raise ValueError(f"Unsupported priority '{item.priority}'")

        if self.config.enforce_epoch_head_guard and item.singleton_epoch_head:
            self._head_ledger.record(item.mind_id, item.epoch, item.kind, item.digest_hex)

        # Update exact integer EWMA of inter-arrival slots (alpha = 1/4: 250/1000)
        if self._last_enqueue_slot is not None:
            delta_slots = max(1, item.enqueue_slot - self._last_enqueue_slot)
            self._ewma_inter_arrival_milli = (
                3 * self._ewma_inter_arrival_milli + delta_slots * MILLI_SCALE
            ) // 4
        self._last_enqueue_slot = item.enqueue_slot

        emitted: list[ScheduledBatch] = []

        # 1. Epoch boundary flush before mixing epochs
        if (
            self._queue
            and self.config.flush_on_epoch_boundary
            and item.epoch != self._queue[0].epoch
        ):
            emitted.append(self._flush_queue(item.enqueue_slot, "epoch_boundary_flush"))

        # 2. If existing items already strictly exceeded deadline before this arrival, flush them first
        if self._queue:
            oldest_slot = self._queue[0].enqueue_slot
            if item.enqueue_slot - oldest_slot > self._effective_deadline_slots():
                emitted.append(self._flush_queue(item.enqueue_slot, "deadline_flush"))

        # 3. Check witness byte cap before appending
        if self._queue and self._would_exceed_witness_cap(item):
            emitted.append(self._flush_queue(item.enqueue_slot, "byte_cap_flush"))

        self._queue.append(item)

        # 4. Immediate post-append flush triggers
        if item.priority == "urgent":
            emitted.append(self._flush_queue(item.enqueue_slot, "urgent_priority"))
            return emitted

        spec = get_channel_spec(self.config.channel)
        hard_cap = min(self.config.max_batch_size, spec.max_batch_size)
        if len(self._queue) >= hard_cap:
            emitted.append(self._flush_queue(item.enqueue_slot, "max_batch_cap"))
            return emitted

        target_n = self.current_target_batch_size()
        if len(self._queue) >= target_n:
            emitted.append(self._flush_queue(item.enqueue_slot, "target_batch_reached"))
            return emitted

        # 5. If this arrival landed right on the deadline boundary, flush including this item
        if item.enqueue_slot - self._queue[0].enqueue_slot >= self._effective_deadline_slots():
            emitted.append(self._flush_queue(item.enqueue_slot, "deadline_flush"))
            return emitted

        return emitted

    def tick(self, current_slot: int) -> ScheduledBatch | None:
        """Advance scheduler clock to `current_slot`; flushes on deadline or lowered target."""
        require_exact_int(current_slot, "current_slot", min_val=0)
        if not self._queue:
            return None
        oldest_slot = self._queue[0].enqueue_slot
        if current_slot - oldest_slot >= self._effective_deadline_slots():
            return self._flush_queue(current_slot, "deadline_flush")
        if len(self._queue) >= self.current_target_batch_size():
            return self._flush_queue(current_slot, "target_batch_reached")
        return None

    def force_flush(self, current_slot: int, reason: str = "manual_flush") -> ScheduledBatch | None:
        """Force-flush any remaining queued items."""
        require_exact_int(current_slot, "current_slot", min_val=0)
        if not self._queue:
            return None
        return self._flush_queue(current_slot, reason)

    def summary(self) -> dict[str, Any]:
        """Exact conserved summary across all flushed batches."""
        total_items = sum(b.item_count for b in self._flushed)
        total_base_bytes = sum(b.economics.wire.base_bytes for b in self._flushed)
        total_witness_bytes = sum(b.economics.wire.witness_bytes for b in self._flushed)
        total_bytes = sum(b.economics.wire.total_bytes for b in self._flushed)
        total_wu = sum(b.economics.wire.weight_units for b in self._flushed)
        total_vsize = sum(b.economics.wire.vsize for b in self._flushed)
        total_fee = sum(b.economics.fee_sats for b in self._flushed)
        total_unbatched_vsize = sum(b.economics.unbatched_total_vsize for b in self._flushed)
        total_unbatched_fee = sum(b.economics.unbatched_total_fee_sats for b in self._flushed)
        total_saved_vsize = total_unbatched_vsize - total_vsize
        total_saved_fee = total_unbatched_fee - total_fee
        savings_bps = (
            (total_saved_fee * BPS_SCALE) // total_unbatched_fee if total_unbatched_fee > 0 else 0
        )
        reasons: dict[str, int] = {}
        for b in self._flushed:
            reasons[b.flush_reason] = reasons.get(b.flush_reason, 0) + 1
        return {
            "channel": self.config.channel,
            "flushed_batch_count": len(self._flushed),
            "pending_items": len(self._queue),
            "total_items_flushed": total_items,
            "total_base_bytes": total_base_bytes,
            "total_witness_bytes": total_witness_bytes,
            "total_bytes": total_bytes,
            "total_weight_units": total_wu,
            "total_vsize": total_vsize,
            "total_fee_sats": total_fee,
            "total_unbatched_vsize": total_unbatched_vsize,
            "total_unbatched_fee_sats": total_unbatched_fee,
            "total_saved_vsize": total_saved_vsize,
            "total_saved_fee_sats": total_saved_fee,
            "aggregate_fee_savings_bps": savings_bps,
            "aggregate_fee_savings_pct": format_bps_pct(savings_bps),
            "flush_reasons": reasons,
        }


# ---------------------------------------------------------------------------
# Ergo `<ctrl3>..<ctrl4>` & Qwen `<tool_call>` Mid-Thought Tool Adapter
# ---------------------------------------------------------------------------

_QWEN_TOOL_BLOCK_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def _reject_any_non_int_numbers(obj: Any, path: str = "root") -> None:
    """Recursively reject non-integer numeric values (such as JSON decimals) cleanly."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            _reject_any_non_int_numbers(v, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, v in enumerate(obj):
            _reject_any_non_int_numbers(v, f"{path}[{idx}]")
    elif isinstance(obj, (str, bool)) or obj is None or isinstance(obj, int):
        return
    else:
        raise ValueError(f"Non-integer numeric value disallowed at {path}: {type(obj).__name__}")


def _parse_int_arg(raw: Any, name: str, default: int, *, min_val: int | None = None, max_val: int | None = None) -> int:
    if raw is None:
        return default
    if isinstance(raw, str):
        stripped = raw.strip()
        if not re.fullmatch(r"-?[0-9]+", stripped):
            raise ValueError(f"{name} must be an exact base-10 integer string, got {raw!r}")
        val = int(stripped)
    else:
        val = raw
    return require_exact_int(val, name, min_val=min_val, max_val=max_val)


def _parse_int_list_arg(
    raw: Any,
    name: str,
    default: Sequence[int],
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> tuple[int, ...]:
    if raw is None:
        return tuple(default)
    if isinstance(raw, str):
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            parsed = json.loads(s)
            _reject_any_non_int_numbers(parsed, name)
            items = parsed
        else:
            items = [tok.strip() for tok in s.split(",") if tok.strip()]
    elif isinstance(raw, (list, tuple)):
        _reject_any_non_int_numbers(list(raw), name)
        items = list(raw)
    else:
        raise ValueError(f"{name} must be a list of exact integers")
    out: list[int] = []
    for idx, elem in enumerate(items):
        out.append(_parse_int_arg(elem, f"{name}[{idx}]", 0, min_val=min_val, max_val=max_val))
    if not out:
        raise ValueError(f"{name} must be non-empty")
    return tuple(out)


def optimize_batch_schedule(arguments: dict[str, Any]) -> dict[str, Any]:
    """Read-only mid-thought tool computing Pareto-optimal batch schedule & flush advice."""
    if not isinstance(arguments, dict):
        raise ValueError("arguments must be a JSON object")
    _reject_any_non_int_numbers(arguments, "arguments")

    channel = str(arguments.get("channel", "taproot_witness_graph")).strip()
    get_channel_spec(channel)

    fee_rate = _parse_int_arg(arguments.get("fee_rate_sat_vb"), "fee_rate_sat_vb", 20, min_val=1)
    batch_sizes = _parse_int_list_arg(
        arguments.get("batch_sizes"),
        "batch_sizes",
        DEFAULT_BATCH_SIZES,
        min_val=MIN_BATCH_SIZE,
        max_val=MAX_TOWERSYNC_BATCH,
    )
    fee_regimes = _parse_int_list_arg(
        arguments.get("fee_regimes"),
        "fee_regimes",
        DEFAULT_FEE_REGIMES_SAT_VB,
        min_val=1,
    )
    max_latency_slots = _parse_int_arg(
        arguments.get("max_latency_slots"), "max_latency_slots", MAX_TOWERSYNC_BATCH, min_val=1
    )
    shadow_price = _parse_int_arg(
        arguments.get("latency_shadow_price_millisats_per_slot"),
        "latency_shadow_price_millisats_per_slot",
        DEFAULT_LATENCY_SHADOW_PRICE_MILLISATS,
        min_val=0,
    )
    protocol_base_fee = _parse_int_arg(
        arguments.get("protocol_base_fee_sats"), "protocol_base_fee_sats", 0, min_val=0
    )
    per_item_payload = (
        _parse_int_arg(
            arguments.get("per_item_payload_bytes"),
            "per_item_payload_bytes",
            DEFAULT_GRAPH_POST_PAYLOAD_BYTES,
            min_val=1,
            max_val=4_096,
        )
        if arguments.get("per_item_payload_bytes") is not None
        else None
    )
    items_per_epoch = _parse_int_arg(
        arguments.get("items_per_epoch"), "items_per_epoch", 1_440, min_val=1
    )
    slots_per_epoch = _parse_int_arg(
        arguments.get("slots_per_epoch"), "slots_per_epoch", 1_440, min_val=1
    )
    revenue_sats = _parse_int_arg(
        arguments.get("operator_epoch_revenue_sats"),
        "operator_epoch_revenue_sats",
        500_000,
        min_val=1,
    )

    curve = compute_fee_curve(
        channel,
        fee_rate,
        batch_sizes=batch_sizes,
        per_item_payload_bytes=per_item_payload,
        protocol_base_fee_sats=protocol_base_fee,
    )
    pareto = select_pareto_optimal(
        curve,
        max_latency_slots=max_latency_slots,
        latency_shadow_price_millisats_per_slot=shadow_price,
    )
    opt_n = pareto.optimal_by_utility.batch_size
    epoch_econ = compute_epoch_economics(
        channel,
        opt_n,
        fee_rate,
        slots_per_epoch=slots_per_epoch,
        items_per_epoch=items_per_epoch,
        operator_epoch_revenue_sats=revenue_sats,
        per_item_payload_bytes=per_item_payload,
        protocol_base_fee_sats=protocol_base_fee,
    )

    # Regime summary across requested fee regimes
    regime_optima: dict[str, dict[str, Any]] = {}
    for rate in fee_regimes:
        rcurve = compute_fee_curve(
            channel,
            rate,
            batch_sizes=batch_sizes,
            per_item_payload_bytes=per_item_payload,
            protocol_base_fee_sats=protocol_base_fee,
        )
        rp = select_pareto_optimal(
            rcurve,
            max_latency_slots=max_latency_slots,
            latency_shadow_price_millisats_per_slot=shadow_price,
        )
        regime_optima[str(rate)] = {
            "optimal_batch_size": rp.optimal_by_utility.batch_size,
            "utopia_knee_batch_size": rp.optimal_by_utopia_knee.batch_size,
            "fee_savings_bps": rp.optimal_by_utility.fee_savings_bps,
            "fee_savings_pct": format_bps_pct(rp.optimal_by_utility.fee_savings_bps),
            "per_item_fee_millisats": rp.optimal_by_utility.per_item_fee_millisats,
        }

    result: dict[str, Any] = {
        "tool": TOOL_NAME,
        "access": "read_only",
        "exact_integer_math": True,
        "channel": channel,
        "fee_rate_sat_vb": fee_rate,
        "recommended_batch_size": opt_n,
        "utopia_knee_batch_size": pareto.optimal_by_utopia_knee.batch_size,
        "recommended_fee_savings_bps": pareto.optimal_by_utility.fee_savings_bps,
        "recommended_fee_savings_pct": format_bps_pct(pareto.optimal_by_utility.fee_savings_bps),
        "pareto": pareto.to_dict(),
        "epoch_economics": epoch_econ.to_dict(),
        "regime_optima": regime_optima,
        "curve": [pt.to_dict() for pt in curve],
    }

    # Optional live fleet-queue flush recommendation for `ergo_fleet_router`
    if "pending_items" in arguments:
        pending = _parse_int_arg(arguments.get("pending_items"), "pending_items", 0, min_val=0)
        oldest_wait = _parse_int_arg(
            arguments.get("oldest_wait_slots"), "oldest_wait_slots", 0, min_val=0
        )
        max_wait = _parse_int_arg(arguments.get("max_wait_slots"), "max_wait_slots", 16, min_val=1)
        if pending == 0:
            flush_now, reason = False, "queue_empty"
        elif pending >= opt_n:
            flush_now, reason = True, "target_batch_reached"
        elif oldest_wait >= max_wait:
            flush_now, reason = True, "deadline_flush"
        else:
            flush_now, reason = False, "accumulate"
        result["scheduler_advice"] = {
            "router": "ergo_fleet_router",
            "pending_items": pending,
            "oldest_wait_slots": oldest_wait,
            "max_wait_slots": max_wait,
            "target_batch_size": opt_n,
            "flush_now": flush_now,
            "reason": reason,
        }

    return result


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    """Extract balanced JSON object starting at first `{` at or after `start`."""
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


def parse_mid_thought_calls(text: str) -> list[dict[str, Any]]:
    """Parse Ergo `<ctrl3>{...}<ctrl4>` and Qwen `<tool_call>` (XML & JSON) invocations."""
    calls: list[dict[str, Any]] = []

    # 1. Amazon Ergo `<ctrl3>{...}<ctrl4>`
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
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                args = json.loads(args)
            calls.append(
                {
                    "dialect": "ergo_ctrl3",
                    "name": str(obj["name"]),
                    "arguments": args if isinstance(args, dict) else {},
                    "span": (s, e + len(close_tok)),
                }
            )
        pos = e + len(close_tok)

    # 2. Qwen / Inkling `<tool_call>` (XML `<function=...>` or JSON `{...}`)
    for m in _QWEN_TOOL_BLOCK_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            fn_name = xml_m.group(1).strip()
            params: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                params[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(
                {
                    "dialect": "qwen_xml",
                    "name": fn_name,
                    "arguments": params,
                    "span": m.span(),
                }
            )
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                args = json.loads(args)
            calls.append(
                {
                    "dialect": "qwen_json",
                    "name": str(obj["name"]),
                    "arguments": args if isinstance(args, dict) else {},
                    "span": m.span(),
                }
            )

    calls.sort(key=lambda c: c["span"][0])
    return calls


def execute_mid_thought_block(text: str) -> dict[str, Any]:
    """Execute all `optimize_batch_schedule` mid-thought tool calls found in `text`."""
    parsed = parse_mid_thought_calls(text)
    executions: list[dict[str, Any]] = []
    injected_fragments: list[str] = []

    for call in parsed:
        dialect = call["dialect"]
        name = call["name"]
        if name != TOOL_NAME:
            payload: dict[str, Any] = {
                "ok": False,
                "error": f"Unsupported tool '{name}'; only '{TOOL_NAME}' is authorized",
            }
        else:
            try:
                payload = {"ok": True, "result": optimize_batch_schedule(call["arguments"])}
            except ValueError as exc:
                payload = {"ok": False, "error": str(exc)}

        encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
        if dialect == "ergo_ctrl3":
            wire_response = f"<ctrl5>{encoded}<ctrl6>"
        else:
            wire_response = f"<tool_response>{encoded}</tool_response>"
        injected_fragments.append(wire_response)
        executions.append(
            {
                "dialect": dialect,
                "name": name,
                "ok": payload["ok"],
                "payload": payload,
                "wire_response": wire_response,
            }
        )

    return {
        "call_count": len(executions),
        "executions": executions,
        "injected_responses": injected_fragments,
    }


# ---------------------------------------------------------------------------
# Deterministic Markdown Table Renderer & CLI
# ---------------------------------------------------------------------------


def render_fee_savings_table(
    channel: str,
    fee_regimes: Sequence[int] = DEFAULT_FEE_REGIMES_SAT_VB,
    batch_sizes: Sequence[int] = DEFAULT_BATCH_SIZES,
    *,
    protocol_base_fee_sats: int = 0,
) -> str:
    """Render exact integer fee & vsize savings table across batch sizes and fee regimes."""
    matrix = compute_regime_matrix(
        channel,
        fee_regimes=fee_regimes,
        batch_sizes=batch_sizes,
        protocol_base_fee_sats=protocol_base_fee_sats,
    )
    first_rate = fee_regimes[0]
    header_cols = ["N", "vsize (vB)", "vB/item", "vsize save"] + [
        f"{r} sat/vB (sat/item, save)" for r in fee_regimes
    ]
    lines = [
        f"### Channel: `{channel}`",
        "| " + " | ".join(header_cols) + " |",
        "| " + " | ".join("---:" for _ in header_cols) + " |",
    ]
    for idx, pt in enumerate(matrix[first_rate]):
        row = [
            str(pt.batch_size),
            str(pt.wire.vsize),
            format_milli(pt.per_item_vsize_milli),
            format_bps_pct(pt.vsize_savings_bps),
        ]
        for r in fee_regimes:
            rp = matrix[r][idx]
            row.append(
                f"{format_milli(rp.per_item_fee_millisats)} ({format_bps_pct(rp.fee_savings_bps)})"
            )
        lines.append("| " + " | ".join(row) + " |")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="TowerSync Multi-Slot Vote-Batching x Qwencoin Graph/PoGT Economics Model"
    )
    parser.add_argument(
        "--channel",
        default="all",
        choices=("all", *tuple(CHANNELS.keys())),
        help="Commitment channel to evaluate",
    )
    parser.add_argument(
        "--fee-regimes",
        default="1,5,20,100",
        help="Comma-separated exact integer sat/vB regimes",
    )
    parser.add_argument(
        "--batch-sizes",
        default="1,2,4,8,16,31,32",
        help="Comma-separated exact integer batch sizes",
    )
    parser.add_argument(
        "--protocol-base-fee",
        type=int,
        default=0,
        help="Optional fixed per-tx protocol base fee in sats",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    args = parser.parse_args(argv)

    regimes = _parse_int_list_arg(args.fee_regimes, "fee_regimes", DEFAULT_FEE_REGIMES_SAT_VB, min_val=1)
    sizes = _parse_int_list_arg(
        args.batch_sizes,
        "batch_sizes",
        DEFAULT_BATCH_SIZES,
        min_val=MIN_BATCH_SIZE,
        max_val=MAX_TOWERSYNC_BATCH,
    )
    selected = tuple(CHANNELS.keys()) if args.channel == "all" else (args.channel,)

    if args.json:
        out: dict[str, Any] = {}
        for ch in selected:
            out[ch] = {
                str(r): {
                    "pareto": select_pareto_optimal(pts).to_dict(),
                    "curve": [p.to_dict() for p in pts],
                }
                for r, pts in compute_regime_matrix(
                    ch,
                    fee_regimes=regimes,
                    batch_sizes=sizes,
                    protocol_base_fee_sats=args.protocol_base_fee,
                ).items()
            }
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        for ch in selected:
            print(
                render_fee_savings_table(
                    ch,
                    fee_regimes=regimes,
                    batch_sizes=sizes,
                    protocol_base_fee_sats=args.protocol_base_fee,
                )
            )
            print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
