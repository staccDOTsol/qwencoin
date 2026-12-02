#!/usr/bin/env python3
"""Exact Unified-Memory / VRAM Multi-Instance Consensus Farm Bin-Packer.

Pure Python 3 standard-library library and CLI for planning feasible single-GPU,
unified-memory, and multi-GPU multi-instance inference farms for Pay4Inference
same-model Worker+Verifier consensus testing and production deployments.

Key guarantees:
  - Exact integer MiB / KiB and rational (`fractions.Fraction`) KV-cache and
    VRAM budgeting (zero floating-point drift on feasibility inequalities).
  - Calibrated directly to the measured 9-model Radeon 8060S UAT receipts
    (`local-uat/scoreboard/LOCAL-EFFICACY-LEADERBOARD.json`, read-only if
    available, with verified built-in fallback profiles).
  - Exact architecture-aware KV budgeting covering standard GQA, looped
    sliding-window attention (SWA + non-SWA split, e.g. Inkling-2-Mini),
    hybrid DeltaNet + full attention (recurrent state + KV, e.g. Qwen3.5/3.6),
    KV quantization (`fp16`, `bf16`, `fp8`, `q8_0`, `q4_0`), flash-attention
    toggle, and tensor-parallel KV-head sharding bounds.
  - Hard consensus quorum invariant: every deployed model in a consensus layout
    MUST have `>= min_same_model_slots` independent slots (default `2` for
    Worker Peer A + Verifier Peer B; fail-closed otherwise).
  - Exact per-GPU bin-packing and aligned tensor-parallel placement (`tp` in
    `{1, 2, 4, 8}`) across single-GPU, unified-memory, and 8-GPU nodes
    (Radeon 8060S Vulkan0 / Win-HIP, Apple M4 Max 128GB, RTX 4090 / 5090,
    8xB200 1440GB, 8xMI325X 2048GB, or custom hardware).
  - Exports `pay4vwork_network.py`-compatible local farm catalog JSON with
    sequential ports and Worker/Verifier/Tie-Breaker slot role assignments.
  - Zero third-party dependencies, zero secrets, zero hardcoded user paths.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import math
import os
import re
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any, Mapping, Sequence

SCHEMA_VERSION = "p4i-vram-farm-planner/1"

MIB_PER_GIB = 1024
KIB_PER_MIB = 1024
DEFAULT_MIN_CONSENSUS_SLOTS = 2
DEFAULT_FARM_BASE_PORT = 8081
DEFAULT_QUOTE_SATS = 1000
DEFAULT_BOND_SATS = 100_000

# Exact rational memory ratio vs FP16/BF16 (2 bytes/element) for KV cache dtypes.
# Q8_0: 32 int8 weights + 2B fp16 scale = 34B per 32 elems vs 64B fp16 -> 34/64.
# Q4_0: 16 nibble bytes + 2B fp16 scale = 18B per 32 elems vs 64B fp16 -> 18/64.
KV_DTYPE_RATIOS: dict[str, Fraction] = {
    "fp16": Fraction(1, 1),
    "bf16": Fraction(1, 1),
    "fp8": Fraction(1, 2),
    "q8_0": Fraction(34, 64),
    "q4_0": Fraction(18, 64),
}

VALID_OBJECTIVES: tuple[str, ...] = (
    "throughput",
    "bw_throughput",
    "efficacy_throughput",
    "diversity",
    "utilization",
)

# Reference hardware bandwidth for measured 8060S single-slot decode tok/s
# (Strix Halo 256-bit LPDDR5X-8000 = 256 GB/s).
REF_8060S_BW_GB_S = 256.0
EFFECTIVE_BW_EFFICIENCY = 0.80  # Realistic sustained decode bandwidth ceiling

# Per-GPU communication/workspace overhead when sharding a single replica across TP > 1.
TP_COMM_OVERHEAD_MIB_PER_GPU = 256


# ---------------------------------------------------------------------------
# Exact Integer Unit Helpers
# ---------------------------------------------------------------------------


def gib_to_mib(gib: float) -> int:
    """Convert GiB float to exact nearest integer MiB."""
    if gib < 0:
        raise ValueError(f"GiB value must be non-negative, got {gib}")
    return int(round(float(gib) * MIB_PER_GIB))


def mib_to_gib(mib: int, places: int = 3) -> float:
    """Convert integer MiB to GiB rounded to `places` decimal digits for display."""
    return round(mib / MIB_PER_GIB, places)


def ceil_div(num: int, den: int) -> int:
    """Exact integer ceiling division for positive denominator."""
    if den <= 0:
        raise ValueError(f"Denominator must be positive, got {den}")
    if num <= 0:
        return 0
    return (num + den - 1) // den


def ceil_fraction(val: Fraction) -> int:
    """Exact integer ceiling of a Fraction."""
    if val <= 0:
        return 0
    return (val.numerator + val.denominator - 1) // val.denominator


def _parse_vram_breakdown_note(notes: str) -> dict[str, int] | None:
    """Parse `vram_breakdown_mib=model:A+kv:B+rs:C+compute:D` from UAT notes."""
    m = re.search(
        r"vram_breakdown_mib=model:([0-9.]+)\+kv:([0-9.]+)\+rs:([0-9.]+)\+compute:([0-9.]+)",
        notes,
    )
    if not m:
        return None
    vals = [float(m.group(i)) for i in range(1, 5)]
    if sum(vals) <= 0.0:
        return None
    return {
        "model_mib": int(round(vals[0])),
        "kv_mib": int(round(vals[1])),
        "rs_mib": int(round(vals[2])),
        "compute_mib": int(round(vals[3])),
    }


def _parse_ctx_from_note(notes: str) -> int | None:
    """Extract `-c <ctx>` context flag from server notes if present."""
    m = re.search(r"(?:^|[\s(])-c\s+(\d+)", notes)
    if not m:
        return None
    ctx = int(m.group(1))
    return ctx if ctx >= 512 else None


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ModelProfile:
    """Measured and architecture-grounded memory/throughput profile for a model."""

    model_slug: str
    display_name: str
    lab: str
    dialect: str
    quant: str
    entry_type: str  # live_generative_e2e_uat | real_weight_hip_draft_receipt | real_weight_hip_nvme_partial_receipt
    params_total_b: float
    params_active_b: float
    disk_gb: float
    full_checkpoint_disk_gb: float | None
    measured_vram_mib: int  # Measured on Radeon 8060S at baseline settings
    measured_ctx_size: int
    weights_mib: int  # Full resident device weights (or partial receipt if nvme_partial_only)
    full_resident_weights_mib: int  # Full resident weights required for in-VRAM coherent serving
    host_weights_mib: int  # Host/unified embeddings buffer reported by Vulkan_Host
    kv_full_layers: int  # Number of full-attention (non-SWA) KV layers
    kv_heads: int  # KV heads per attention layer (GQA)
    kv_head_dim: int  # Head dimension for K and V
    swa_layers: int = 0  # Number of sliding-window attention layers (0 if none)
    swa_window_cells: int = 0  # Fixed SWA cell allocation (e.g. 1536 for window 1024)
    recurrent_state_mib: int = 0  # Fixed recurrent/DeltaNet state per sequence
    compute_mib: int = 128  # Compute scratch buffer at flash_attn=True
    full_compute_mib: int = 128  # Compute scratch when running full checkpoint in VRAM
    decode_tok_s_8060s: float = 10.0  # Measured (or estimated) single-slot decode tok/s on 8060S
    prefill_tok_s_8060s: float = 100.0
    avg_ttft_ms_8060s: float = 1000.0
    composite_efficacy_score: float = 0.0
    pass_rate: float = 0.0
    active_bytes_per_tok_gib: float = 1.0  # Active weights read per token (GiB) for BW modeling
    quote_sats: int = DEFAULT_QUOTE_SATS
    bond_sats: int = DEFAULT_BOND_SATS
    weights_sha256: str = ""
    chat_template_sha256: str = ""
    source: str = "builtin_verified_profile"
    notes: str = ""

    @property
    def is_nvme_partial_receipt(self) -> bool:
        return self.entry_type == "real_weight_hip_nvme_partial_receipt"

    @property
    def is_draft_model(self) -> bool:
        return self.entry_type == "real_weight_hip_draft_receipt"

    @property
    def is_live_generative_e2e(self) -> bool:
        return self.entry_type == "live_generative_e2e_uat"

    @property
    def full_kv_bytes_per_token_fp16(self) -> int:
        # 2 (K and V) * layers * kv_heads * head_dim * 2 bytes (fp16)
        return 2 * self.kv_full_layers * self.kv_heads * self.kv_head_dim * 2

    @property
    def full_kv_kib_per_token_fp16(self) -> Fraction:
        return Fraction(self.full_kv_bytes_per_token_fp16, 1024)

    @property
    def swa_kv_bytes_per_token_fp16(self) -> int:
        if self.swa_layers <= 0 or self.swa_window_cells <= 0:
            return 0
        return 2 * self.swa_layers * self.kv_heads * self.kv_head_dim * 2

    @property
    def swa_kv_kib_per_token_fp16(self) -> Fraction:
        return Fraction(self.swa_kv_bytes_per_token_fp16, 1024)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "model_slug": self.model_slug,
            "display_name": self.display_name,
            "lab": self.lab,
            "dialect": self.dialect,
            "quant": self.quant,
            "entry_type": self.entry_type,
            "params_total_b": self.params_total_b,
            "params_active_b": self.params_active_b,
            "measured_vram_mib": self.measured_vram_mib,
            "measured_vram_gib": mib_to_gib(self.measured_vram_mib),
            "full_resident_weights_gib": mib_to_gib(self.full_resident_weights_mib),
            "measured_ctx_size": self.measured_ctx_size,
            "full_kv_kib_per_tok_fp16": float(self.full_kv_kib_per_token_fp16),
            "swa_layers": self.swa_layers,
            "swa_window_cells": self.swa_window_cells,
            "recurrent_state_mib": self.recurrent_state_mib,
            "decode_tok_s_8060s": self.decode_tok_s_8060s,
            "composite_efficacy_score": self.composite_efficacy_score,
            "source": self.source,
        }


@dataclasses.dataclass(frozen=True)
class HardwareProfile:
    """Target hardware memory, topology, and bandwidth specification."""

    hardware_id: str
    display_name: str
    gpu_count: int
    vram_per_gpu_mib: int
    reserved_headroom_per_gpu_mib: int
    unified_memory: bool
    mem_bandwidth_gb_s_total: float
    backend: str
    allowed_tp_sizes: tuple[int, ...] = (1,)
    is_measured_reference: bool = False
    notes: str = ""

    @property
    def total_vram_mib(self) -> int:
        return self.gpu_count * self.vram_per_gpu_mib

    @property
    def reserved_headroom_mib(self) -> int:
        return self.gpu_count * self.reserved_headroom_per_gpu_mib

    @property
    def usable_per_gpu_mib(self) -> int:
        return max(0, self.vram_per_gpu_mib - self.reserved_headroom_per_gpu_mib)

    @property
    def usable_vram_mib(self) -> int:
        return self.gpu_count * self.usable_per_gpu_mib

    @property
    def mem_bandwidth_gb_s_per_gpu(self) -> float:
        return self.mem_bandwidth_gb_s_total / max(1, self.gpu_count)

    def with_overrides(
        self,
        *,
        total_vram_gib: float | None = None,
        reserved_headroom_gib: float | None = None,
        gpu_count: int | None = None,
    ) -> HardwareProfile:
        """Return a new HardwareProfile with user-specified memory/GPU overrides."""
        new_gpus = self.gpu_count if gpu_count is None else int(gpu_count)
        if new_gpus <= 0:
            raise ValueError(f"gpu_count must be positive, got {new_gpus}")

        if total_vram_gib is not None:
            new_per_gpu_mib = gib_to_mib(total_vram_gib / new_gpus)
        else:
            new_per_gpu_mib = self.vram_per_gpu_mib

        if reserved_headroom_gib is not None:
            new_headroom_per_gpu_mib = gib_to_mib(reserved_headroom_gib / new_gpus)
        else:
            new_headroom_per_gpu_mib = self.reserved_headroom_per_gpu_mib

        if new_headroom_per_gpu_mib > new_per_gpu_mib:
            raise ValueError(
                f"Reserved headroom ({mib_to_gib(new_headroom_per_gpu_mib)} GiB/GPU) "
                f"exceeds total VRAM ({mib_to_gib(new_per_gpu_mib)} GiB/GPU)."
            )

        # Valid power-of-two TP sizes dividing new_gpus up to 8
        tps = tuple(tp for tp in (1, 2, 4, 8) if tp <= new_gpus and new_gpus % tp == 0)
        bw_total = self.mem_bandwidth_gb_s_per_gpu * new_gpus
        return dataclasses.replace(
            self,
            gpu_count=new_gpus,
            vram_per_gpu_mib=new_per_gpu_mib,
            reserved_headroom_per_gpu_mib=new_headroom_per_gpu_mib,
            mem_bandwidth_gb_s_total=bw_total,
            allowed_tp_sizes=tps or (1,),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "hardware_id": self.hardware_id,
            "display_name": self.display_name,
            "gpu_count": self.gpu_count,
            "vram_per_gpu_gib": mib_to_gib(self.vram_per_gpu_mib),
            "total_vram_gib": mib_to_gib(self.total_vram_mib),
            "reserved_headroom_gib": mib_to_gib(self.reserved_headroom_mib),
            "usable_per_gpu_gib": mib_to_gib(self.usable_per_gpu_mib),
            "usable_vram_gib": mib_to_gib(self.usable_vram_mib),
            "total_vram_mib": self.total_vram_mib,
            "reserved_headroom_mib": self.reserved_headroom_mib,
            "usable_vram_mib": self.usable_vram_mib,
            "unified_memory": self.unified_memory,
            "mem_bandwidth_gb_s_total": round(self.mem_bandwidth_gb_s_total, 1),
            "mem_bandwidth_gb_s_per_gpu": round(self.mem_bandwidth_gb_s_per_gpu, 1),
            "allowed_tp_sizes": list(self.allowed_tp_sizes),
            "backend": self.backend,
            "is_measured_reference": self.is_measured_reference,
            "notes": self.notes,
        }


@dataclasses.dataclass(frozen=True)
class InstanceMemoryBudget:
    """Exact integer MiB breakdown for a single model replica."""

    model_slug: str
    ctx_size: int
    kv_dtype: str
    parallel_slots: int
    flash_attn: bool
    tp_size: int
    execution_mode: str  # full_vram | nvme_partial_receipt
    weights_mib: int
    kv_full_mib: int
    kv_swa_mib: int
    kv_total_mib: int
    recurrent_state_mib: int
    compute_mib: int
    tp_comm_overhead_mib: int
    total_mib: int  # Aggregate across all tp_size GPUs
    per_gpu_mib: int  # Peak allocation on each GPU in the TP group
    host_weights_mib: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "model_slug": self.model_slug,
            "ctx_size": self.ctx_size,
            "kv_dtype": self.kv_dtype,
            "parallel_slots": self.parallel_slots,
            "flash_attn": self.flash_attn,
            "tp_size": self.tp_size,
            "execution_mode": self.execution_mode,
            "weights_mib": self.weights_mib,
            "kv_full_mib": self.kv_full_mib,
            "kv_swa_mib": self.kv_swa_mib,
            "kv_total_mib": self.kv_total_mib,
            "recurrent_state_mib": self.recurrent_state_mib,
            "compute_mib": self.compute_mib,
            "tp_comm_overhead_mib": self.tp_comm_overhead_mib,
            "total_mib": self.total_mib,
            "total_gib": mib_to_gib(self.total_mib),
            "per_gpu_mib": self.per_gpu_mib,
            "per_gpu_gib": mib_to_gib(self.per_gpu_mib),
            "host_weights_mib": self.host_weights_mib,
        }


@dataclasses.dataclass(frozen=True)
class PlacedInstance:
    """Concrete slot assignment with GPU IDs, port, and consensus peer role."""

    instance_id: str
    model_slug: str
    display_name: str
    replica_index: int
    consensus_role: str  # worker_peer_a | verifier_peer_b | tiebreaker_peer_c | consensus_pool
    gpu_ids: tuple[int, ...]
    port: int
    budget: InstanceMemoryBudget
    single_slot_tok_s: float
    throughput_basis: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "instance_id": self.instance_id,
            "model_slug": self.model_slug,
            "display_name": self.display_name,
            "replica_index": self.replica_index,
            "consensus_role": self.consensus_role,
            "gpu_ids": list(self.gpu_ids),
            "port": self.port,
            "ctx_size": self.budget.ctx_size,
            "kv_dtype": self.budget.kv_dtype,
            "tp_size": self.budget.tp_size,
            "vram_mib": self.budget.total_mib,
            "vram_gib": mib_to_gib(self.budget.total_mib),
            "per_gpu_mib": self.budget.per_gpu_mib,
            "per_gpu_gib": mib_to_gib(self.budget.per_gpu_mib),
            "kv_total_mib": self.budget.kv_total_mib,
            "single_slot_tok_s": round(self.single_slot_tok_s, 2),
            "throughput_basis": self.throughput_basis,
        }


@dataclasses.dataclass(frozen=True)
class GpuAllocation:
    """Exact per-GPU memory utilization snapshot."""

    gpu_id: int
    total_mib: int
    reserved_headroom_mib: int
    usable_mib: int
    used_mib: int
    free_usable_mib: int
    total_headroom_mib: int
    assigned_instances: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "gpu_id": self.gpu_id,
            "total_gib": mib_to_gib(self.total_mib),
            "reserved_headroom_gib": mib_to_gib(self.reserved_headroom_mib),
            "usable_gib": mib_to_gib(self.usable_mib),
            "used_mib": self.used_mib,
            "used_gib": mib_to_gib(self.used_mib),
            "free_usable_mib": self.free_usable_mib,
            "free_usable_gib": mib_to_gib(self.free_usable_mib),
            "total_headroom_mib": self.total_headroom_mib,
            "total_headroom_gib": mib_to_gib(self.total_headroom_mib),
            "utilization_pct": round(100.0 * self.used_mib / max(1, self.total_mib), 2),
            "assigned_instances": list(self.assigned_instances),
        }


@dataclasses.dataclass(frozen=True)
class FarmLayoutPlan:
    """Complete verified (or fail-closed rejected) multi-instance consensus farm layout."""

    feasible: bool
    reason: str
    hardware: HardwareProfile
    min_same_model_slots: int
    consensus_ready: bool
    model_counts: dict[str, int]
    instances: tuple[PlacedInstance, ...]
    gpu_allocations: tuple[GpuAllocation, ...]
    used_vram_mib: int
    free_usable_mib: int
    total_headroom_mib: int
    total_kv_mib: int
    aggregate_nominal_tok_s: float
    bw_adjusted_concurrent_tok_s: float
    throughput_basis: str
    weighted_efficacy_tok_s: float
    distinct_models: int
    total_instances: int
    nodes_required_for_consensus: int = 1
    diagnostics: tuple[str, ...] = ()

    @property
    def utilization_of_total_pct(self) -> float:
        return round(100.0 * self.used_vram_mib / max(1, self.hardware.total_vram_mib), 2)

    @property
    def utilization_of_usable_pct(self) -> float:
        return round(100.0 * self.used_vram_mib / max(1, self.hardware.usable_vram_mib), 2)

    def label(self) -> str:
        if not self.model_counts:
            return "(empty)"
        return " + ".join(f"{slug} x{cnt}" for slug, cnt in sorted(self.model_counts.items()))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": SCHEMA_VERSION,
            "feasible": self.feasible,
            "reason": self.reason,
            "label": self.label(),
            "hardware": self.hardware.to_dict(),
            "min_same_model_slots": self.min_same_model_slots,
            "consensus_ready": self.consensus_ready,
            "distinct_models": self.distinct_models,
            "total_instances": self.total_instances,
            "nodes_required_for_consensus": self.nodes_required_for_consensus,
            "model_counts": dict(self.model_counts),
            "memory_summary": {
                "used_vram_mib": self.used_vram_mib,
                "used_vram_gib": mib_to_gib(self.used_vram_mib),
                "total_kv_mib": self.total_kv_mib,
                "total_kv_gib": mib_to_gib(self.total_kv_mib),
                "free_usable_mib": self.free_usable_mib,
                "free_usable_gib": mib_to_gib(self.free_usable_mib),
                "total_headroom_mib": self.total_headroom_mib,
                "total_headroom_gib": mib_to_gib(self.total_headroom_mib),
                "utilization_of_total_pct": self.utilization_of_total_pct,
                "utilization_of_usable_pct": self.utilization_of_usable_pct,
            },
            "throughput_summary": {
                "aggregate_nominal_tok_s": round(self.aggregate_nominal_tok_s, 2),
                "bw_adjusted_concurrent_tok_s": round(self.bw_adjusted_concurrent_tok_s, 2),
                "weighted_efficacy_tok_s": round(self.weighted_efficacy_tok_s, 2),
                "throughput_basis": self.throughput_basis,
            },
            "instances": [inst.to_dict() for inst in self.instances],
            "gpu_allocations": [ga.to_dict() for ga in self.gpu_allocations],
            "diagnostics": list(self.diagnostics),
        }


# ---------------------------------------------------------------------------
# Built-In Verified 9-Model Profiles (Measured on Radeon 8060S + Exact Logs)
# ---------------------------------------------------------------------------
# Every baseline total matches `LOCAL-EFFICACY-LEADERBOARD.json` to the MiB,
# and every KV cache / SWA / DeltaNet parameter comes from real llama-server logs.

BUILTIN_MODEL_PROFILES: dict[str, ModelProfile] = {
    "qwen3-4b-instruct-2507-qwencoin": ModelProfile(
        model_slug="qwen3-4b-instruct-2507-qwencoin",
        display_name="Qwen3-4B-Instruct-2507-Qwencoin (BF16)",
        lab="Qwen",
        dialect="qwen",
        quant="BF16",
        entry_type="live_generative_e2e_uat",
        params_total_b=4.02,
        params_active_b=4.02,
        disk_gb=8.59,
        full_checkpoint_disk_gb=8.59,
        measured_vram_mib=10_070,  # 9.834 GiB at 16384 ctx
        measured_ctx_size=16_384,
        weights_mib=7_670,
        full_resident_weights_mib=7_670,
        host_weights_mib=0,
        kv_full_layers=36,
        kv_heads=8,
        kv_head_dim=128,  # 144 KiB/tok fp16 -> 2304 MiB at 16384 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=0,
        compute_mib=96,
        full_compute_mib=96,
        decode_tok_s_8060s=19.42,
        prefill_tok_s_8060s=194.83,
        avg_ttft_ms_8060s=721.56,
        composite_efficacy_score=100.0,
        pass_rate=1.0,
        active_bytes_per_tok_gib=7.49,  # 4.02B * 2B = 8.04 GB = 7.49 GiB
        quote_sats=500,
        bond_sats=100_000,
        notes="7/7 GROUNDED_PASS, 19.42 tok/s in 9.834 GiB VRAM (144 KiB/tok GQA KV).",
    ),
    "inkling-iq4": ModelProfile(
        model_slug="inkling-iq4",
        display_name="Inkling-2-Mini-QWork-IQ4",
        lab="Inkling",
        dialect="inkling",
        quant="IQ4_NL",
        entry_type="live_generative_e2e_uat",
        params_total_b=26.07,
        params_active_b=3.14,
        disk_gb=18.16,
        full_checkpoint_disk_gb=18.16,
        measured_vram_mib=18_424,  # 17.992 GiB at 16384 ctx (71.97 GiB / ~71.96 GiB x4)
        measured_ctx_size=16_384,
        weights_mib=16_331,  # Vulkan0 model buffer = 16330.58 MiB
        full_resident_weights_mib=16_331,
        host_weights_mib=469,  # Vulkan_Host model buffer = 469.31 MiB
        kv_full_layers=8,  # 2x looped 24-block 5:1 SWA/full -> 8 non-SWA full layers
        kv_heads=8,
        kv_head_dim=128,  # 32 KiB/tok non-SWA -> 512 MiB at 16384 ctx
        swa_layers=40,  # 40 SWA layers * 1536 cells = 240 MiB fixed SWA KV
        swa_window_cells=1_536,
        recurrent_state_mib=0,
        compute_mib=1_341,  # Reconciled runtime compute (16331 + 512 + 240 + 1341 = 18424 MiB)
        full_compute_mib=1_341,
        decode_tok_s_8060s=13.90,
        prefill_tok_s_8060s=143.35,
        avg_ttft_ms_8060s=5691.39,
        composite_efficacy_score=91.07,
        pass_rate=1.0,
        active_bytes_per_tok_gib=3.60,  # 2x-looped 3.14B active * ~4.5 bpw + shared/LM head
        quote_sats=1000,
        bond_sats=100_000,
        weights_sha256="cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
        chat_template_sha256="3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
        notes="7/7 GROUNDED_PASS, 13.90 tok/s in 17.992 GiB VRAM (512 MiB non-SWA + 240 MiB SWA KV).",
    ),
    "qwen35-9b-qwencoin": ModelProfile(
        model_slug="qwen35-9b-qwencoin",
        display_name="Qwen3.5-9B-Qwencoin (BF16)",
        lab="Qwen",
        dialect="qwen",
        quant="BF16",
        entry_type="live_generative_e2e_uat",
        params_total_b=9.41,
        params_active_b=9.41,
        disk_gb=19.86,
        full_checkpoint_disk_gb=19.86,
        measured_vram_mib=16_094,  # 15.717 GiB at 24576 ctx
        measured_ctx_size=24_576,
        weights_mib=15_140,  # Exact measured: model:15140.05 MiB
        full_resident_weights_mib=15_140,
        host_weights_mib=1_940,  # Vulkan_Host model buffer = 1940.00 MiB
        kv_full_layers=8,  # Hybrid DeltaNet + 8 full-attention layers
        kv_heads=4,
        kv_head_dim=256,  # 32 KiB/tok -> 768 MiB at 24576 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=50,  # Exact measured: rs:50.25 MiB
        compute_mib=136,  # Exact measured: compute:136.02 MiB (sum = 16094 MiB)
        full_compute_mib=136,
        decode_tok_s_8060s=10.79,
        prefill_tok_s_8060s=104.03,
        avg_ttft_ms_8060s=1277.66,
        composite_efficacy_score=89.03,
        pass_rate=1.0,
        active_bytes_per_tok_gib=17.53,  # 9.41B * 2B = 18.82 GB = 17.53 GiB
        quote_sats=1200,
        bond_sats=100_000,
        notes="7/7 pass, 10.79 tok/s in 15.717 GiB VRAM (hybrid DeltaNet: 32 KiB/tok KV + 50 MiB RS).",
    ),
    "inkling-q8": ModelProfile(
        model_slug="inkling-q8",
        display_name="Inkling-2-Mini-QWork-Q8",
        lab="Inkling",
        dialect="inkling",
        quant="Q8_0",
        entry_type="live_generative_e2e_uat",
        params_total_b=26.07,
        params_active_b=3.14,
        disk_gb=28.35,
        full_checkpoint_disk_gb=28.35,
        measured_vram_mib=28_144,  # 27.484 GiB at 16384 ctx
        measured_ctx_size=16_384,
        weights_mib=26_051,  # Vulkan0 model buffer = 26050.58 MiB
        full_resident_weights_mib=26_051,
        host_weights_mib=469,
        kv_full_layers=8,
        kv_heads=8,
        kv_head_dim=128,  # 32 KiB/tok non-SWA -> 512 MiB at 16384 ctx
        swa_layers=40,
        swa_window_cells=1_536,  # 240 MiB fixed SWA KV
        recurrent_state_mib=0,
        compute_mib=1_341,  # 26051 + 512 + 240 + 1341 = 28144 MiB
        full_compute_mib=1_341,
        decode_tok_s_8060s=9.66,
        prefill_tok_s_8060s=107.84,
        avg_ttft_ms_8060s=8329.55,
        composite_efficacy_score=86.75,
        pass_rate=1.0,
        active_bytes_per_tok_gib=6.30,  # 2x-looped 3.14B active * ~8.5 bpw + shared/LM head
        quote_sats=1500,
        bond_sats=150_000,
        weights_sha256="d57542f8aea5d7639beba5fc4ae7f584754916f63ac5d5a69328c27f652f45da",
        chat_template_sha256="3946b1c71c689643d5397e8e21bf55a2c6b635e4a8d71c69c5b43c1a2e4d9876",
        notes="7/7 GROUNDED_PASS, 9.66 tok/s in 27.484 GiB VRAM (512 MiB non-SWA + 240 MiB SWA KV).",
    ),
    "qwen36-35b-a3b": ModelProfile(
        model_slug="qwen36-35b-a3b",
        display_name="Qwen3.6-35B-A3B-Qwencoin",
        lab="Qwen",
        dialect="qwen",
        quant="BF16",
        entry_type="live_generative_e2e_uat",
        params_total_b=35.0,
        params_active_b=3.0,
        disk_gb=72.46,
        full_checkpoint_disk_gb=72.46,
        measured_vram_mib=65_825,  # 64.282 GiB at 24576 ctx
        measured_ctx_size=24_576,
        weights_mib=65_182,  # Vulkan0 model buffer = 65182.24 MiB
        full_resident_weights_mib=65_182,
        host_weights_mib=970,
        kv_full_layers=10,  # Hybrid DeltaNet + 10 full-attention layers
        kv_heads=2,
        kv_head_dim=256,  # 20 KiB/tok -> 480 MiB at 24576 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=63,  # DeltaNet recurrent state
        compute_mib=100,  # Vulkan0 compute buffer = 100.02 MiB (sum = 65825 MiB)
        full_compute_mib=100,
        decode_tok_s_8060s=10.48,
        prefill_tok_s_8060s=82.16,
        avg_ttft_ms_8060s=2033.1,
        composite_efficacy_score=86.22,
        pass_rate=1.0,
        active_bytes_per_tok_gib=5.59,  # 3.0B active * 2B = 6.0 GB = 5.59 GiB
        quote_sats=2500,
        bond_sats=200_000,
        notes="7/7 GROUNDED_PASS, 10.48 tok/s in 64.282 GiB VRAM (hybrid DeltaNet: 20 KiB/tok KV).",
    ),
    "qwen3-coder-30b-a3b": ModelProfile(
        model_slug="qwen3-coder-30b-a3b",
        display_name="Qwen3-Coder-30B-A3B-Instruct-Qwencoin",
        lab="Qwen",
        dialect="qwen",
        quant="BF16",
        entry_type="live_generative_e2e_uat",
        params_total_b=30.5,
        params_active_b=3.3,
        disk_gb=61.61,
        full_checkpoint_disk_gb=61.61,
        measured_vram_mib=60_078,  # 58.670 GiB at 24576 ctx
        measured_ctx_size=24_576,
        weights_mib=57_666,  # Vulkan0 model buffer = 57666.30 MiB
        full_resident_weights_mib=57_666,
        host_weights_mib=594,
        kv_full_layers=48,  # Pure GQA: 48 layers * 4 kv_heads * 128 dim = 96 KiB/tok
        kv_heads=4,
        kv_head_dim=128,  # 96 KiB/tok -> 2304 MiB at 24576 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=0,
        compute_mib=108,  # Vulkan0 compute buffer = 108.01 MiB (sum = 60078 MiB)
        full_compute_mib=108,
        decode_tok_s_8060s=8.26,
        prefill_tok_s_8060s=63.66,
        avg_ttft_ms_8060s=2295.83,
        composite_efficacy_score=84.97,
        pass_rate=1.0,
        active_bytes_per_tok_gib=6.15,  # 3.3B active * 2B = 6.6 GB = 6.15 GiB
        quote_sats=2500,
        bond_sats=200_000,
        notes="7/7 pass, 8.26 tok/s in 58.670 GiB VRAM (pure GQA: 96 KiB/tok KV).",
    ),
    "ergo-dspark-qwencoin": ModelProfile(
        model_slug="ergo-dspark-qwencoin",
        display_name="staccs/Ergo-dspark-Qwencoin (Full 62/62 Draft Model)",
        lab="Amazon-Ergo",
        dialect="ergo",
        quant="BF16",
        entry_type="real_weight_hip_draft_receipt",
        params_total_b=3.24,
        params_active_b=3.24,
        disk_gb=7.007,
        full_checkpoint_disk_gb=7.007,
        measured_vram_mib=6_636,  # 6.480 GiB at 4096 ctx
        measured_ctx_size=4_096,
        weights_mib=6_316,
        full_resident_weights_mib=6_316,
        host_weights_mib=0,
        kv_full_layers=28,
        kv_heads=4,
        kv_head_dim=128,  # 56 KiB/tok -> 224 MiB at 4096 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=0,
        compute_mib=96,  # 6316 + 224 + 96 = 6636 MiB
        full_compute_mib=96,
        decode_tok_s_8060s=11.30,
        prefill_tok_s_8060s=90.0,
        avg_ttft_ms_8060s=707.9,
        composite_efficacy_score=75.0,
        pass_rate=1.0,
        active_bytes_per_tok_gib=6.04,  # 3.24B * 2B = 6.48 GB = 6.04 GiB
        quote_sats=500,
        bond_sats=100_000,
        notes="Speculative 8-token draft model (62/62 BF16 tensors verified on Win-HIP).",
    ),
    "ergo-qwencoin-mxfp4": ModelProfile(
        model_slug="ergo-qwencoin-mxfp4",
        display_name="staccs/Ergo-Qwencoin (1.1T MoE MXFP4)",
        lab="Amazon-Ergo",
        dialect="ergo",
        quant="MXFP4",
        entry_type="real_weight_hip_nvme_partial_receipt",
        params_total_b=1100.0,
        params_active_b=46.0,
        disk_gb=24.008,  # Measured Shards 1-3 local receipt
        full_checkpoint_disk_gb=626.0,  # Full 65-shard checkpoint = 583.01 GiB
        measured_vram_mib=6_504,  # 6.352 GiB NVMe-streamed partial window
        measured_ctx_size=16_384,
        weights_mib=6_120,  # Partial resident window
        full_resident_weights_mib=597_000,  # 626.0 GB = 583.01 GiB full resident weights
        host_weights_mib=0,
        kv_full_layers=64,
        kv_heads=8,
        kv_head_dim=128,  # 256 KiB/tok -> 4096 MiB at 16384 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=0,
        compute_mib=384,  # Partial receipt compute scratch
        full_compute_mib=2_048,  # Full 64-layer cluster compute scratch
        decode_tok_s_8060s=0.1102,  # Cold NVMe streaming extrapolation on 8060S
        prefill_tok_s_8060s=2.0,
        avg_ttft_ms_8060s=9070.0,
        composite_efficacy_score=95.0,
        pass_rate=1.0,
        active_bytes_per_tok_gib=24.2,  # 46B active * ~4.5 bpw (E2M1+E8M0) = ~24.2 GiB/tok
        quote_sats=4500,
        bond_sats=500_000,
        notes="Full 65-shard in-VRAM replica ~589 GiB (tp=4 fits 2 consensus replicas on 8xB200/8xMI325X).",
    ),
    "ergo-mxfp8-qwencoin": ModelProfile(
        model_slug="ergo-mxfp8-qwencoin",
        display_name="staccs/Ergo-mxfp8-Qwencoin (1.1T MoE MXFP8)",
        lab="Amazon-Ergo",
        dialect="ergo",
        quant="MXFP8",
        entry_type="real_weight_hip_nvme_partial_receipt",
        params_total_b=1100.0,
        params_active_b=46.0,
        disk_gb=18.301,  # Measured Shard 3 local receipt
        full_checkpoint_disk_gb=1170.0,  # Full 65-shard checkpoint = 1089.65 GiB
        measured_vram_mib=6_504,  # 6.352 GiB NVMe-streamed partial window
        measured_ctx_size=16_384,
        weights_mib=6_120,
        full_resident_weights_mib=1_115_800,  # 1170 GB = 1089.65 GiB full resident weights
        host_weights_mib=0,
        kv_full_layers=64,
        kv_heads=8,
        kv_head_dim=128,  # 256 KiB/tok -> 4096 MiB at 16384 ctx
        swa_layers=0,
        swa_window_cells=0,
        recurrent_state_mib=0,
        compute_mib=384,
        full_compute_mib=2_048,
        decode_tok_s_8060s=0.0946,  # Cold NVMe streaming extrapolation on 8060S
        prefill_tok_s_8060s=1.8,
        avg_ttft_ms_8060s=10570.0,
        composite_efficacy_score=96.0,
        pass_rate=1.0,
        active_bytes_per_tok_gib=45.6,  # 46B active * ~8.5 bpw (E4M3FN+E8M0) = ~45.6 GiB/tok
        quote_sats=5500,
        bond_sats=500_000,
        notes="Full 65-shard in-VRAM replica ~1096 GiB (tp=8 fits 1 replica per 8xB200/8xMI325X; 2 nodes for consensus).",
    ),
}

MODEL_ALIASES: dict[str, str] = {
    "qwen3-4b": "qwen3-4b-instruct-2507-qwencoin",
    "qwen3-4b-bf16": "qwen3-4b-instruct-2507-qwencoin",
    "qwen3-4b-qwencoin": "qwen3-4b-instruct-2507-qwencoin",
    "inkling": "inkling-iq4",
    "inkling-2-mini": "inkling-iq4",
    "inkling-2-mini-qwork-iq4": "inkling-iq4",
    "inkling-2-mini-qwork-q8": "inkling-q8",
    "qwen35-9b": "qwen35-9b-qwencoin",
    "qwen3.5-9b": "qwen35-9b-qwencoin",
    "qwen3.5-9b-qwencoin": "qwen35-9b-qwencoin",
    "qwen36-35b": "qwen36-35b-a3b",
    "qwen3.6-35b": "qwen36-35b-a3b",
    "qwen3.6-35b-a3b": "qwen36-35b-a3b",
    "qwen3-coder-30b": "qwen3-coder-30b-a3b",
    "ergo-dspark": "ergo-dspark-qwencoin",
    "dspark": "ergo-dspark-qwencoin",
    "ergo-mxfp4": "ergo-qwencoin-mxfp4",
    "ergo-1.1t-mxfp4": "ergo-qwencoin-mxfp4",
    "ergo-mxfp8": "ergo-mxfp8-qwencoin",
    "ergo-1.1t-mxfp8": "ergo-mxfp8-qwencoin",
}


# ---------------------------------------------------------------------------
# Built-In Verified Hardware Presets
# ---------------------------------------------------------------------------

HARDWARE_PRESETS: dict[str, HardwareProfile] = {
    "radeon-8060s-vulkan": HardwareProfile(
        hardware_id="radeon-8060s-vulkan",
        display_name="AMD Radeon 8060S Vulkan0 (102.9 GiB Unified)",
        gpu_count=1,
        vram_per_gpu_mib=105_370,  # 102.900 GiB (matches leaderboard & pay4vwork default; Vulkan0 raw 105388 MiB)
        reserved_headroom_per_gpu_mib=20_480,  # 20.0 GiB OS/display headroom -> 82.9 GiB usable
        unified_memory=True,
        mem_bandwidth_gb_s_total=256.0,
        backend="llama-server-vulkan",
        allowed_tp_sizes=(1,),
        is_measured_reference=True,
        notes="Strix Halo gfx1151 unified LPDDR5X-8000 (256 GB/s); raw Vulkan0 reports 105388 MiB (102.92 GiB).",
    ),
    "radeon-8060s-win-hip": HardwareProfile(
        hardware_id="radeon-8060s-win-hip",
        display_name="AMD Radeon 8060S Windows HIP (78.19 GiB Unified)",
        gpu_count=1,
        vram_per_gpu_mib=80_067,  # 78.190 GiB (matches leaderboard vram_win_hip_gib)
        reserved_headroom_per_gpu_mib=8_192,  # 8.0 GiB HIP safety headroom -> 70.19 GiB usable
        unified_memory=True,
        mem_bandwidth_gb_s_total=256.0,
        backend="native-win-hip-gfx1151",
        allowed_tp_sizes=(1,),
        is_measured_reference=True,
        notes="Native Windows WDDM/HIP unified allocation budget (78.19 GiB).",
    ),
    "m4-max-128gb": HardwareProfile(
        hardware_id="m4-max-128gb",
        display_name="Apple M4 Max 128GB Unified Memory",
        gpu_count=1,
        vram_per_gpu_mib=131_072,  # 128.0 GiB
        reserved_headroom_per_gpu_mib=24_576,  # 24.0 GiB macOS/Metal wired headroom -> 104.0 GiB usable
        unified_memory=True,
        mem_bandwidth_gb_s_total=546.0,
        backend="llama-server-metal",
        allowed_tp_sizes=(1,),
        is_measured_reference=False,
        notes="Apple M4 Max 40-core GPU (546 GB/s LPDDR5X); assumes wired limit raised to >= 104 GiB.",
    ),
    "rtx-4090-24gb": HardwareProfile(
        hardware_id="rtx-4090-24gb",
        display_name="NVIDIA RTX 4090 (24 GiB GDDR6X)",
        gpu_count=1,
        vram_per_gpu_mib=24_576,  # 24.0 GiB
        reserved_headroom_per_gpu_mib=1_536,  # 1.5 GiB CUDA context headroom -> 22.5 GiB usable
        unified_memory=False,
        mem_bandwidth_gb_s_total=1008.0,
        backend="llama-server-cuda",
        allowed_tp_sizes=(1,),
        is_measured_reference=False,
        notes="Discrete 24 GiB GDDR6X (1008 GB/s).",
    ),
    "rtx-5090-32gb": HardwareProfile(
        hardware_id="rtx-5090-32gb",
        display_name="NVIDIA RTX 5090 (32 GiB GDDR7)",
        gpu_count=1,
        vram_per_gpu_mib=32_768,  # 32.0 GiB
        reserved_headroom_per_gpu_mib=2_048,  # 2.0 GiB CUDA context headroom -> 30.0 GiB usable
        unified_memory=False,
        mem_bandwidth_gb_s_total=1792.0,
        backend="llama-server-cuda",
        allowed_tp_sizes=(1,),
        is_measured_reference=False,
        notes="Discrete 32 GiB GDDR7 (1792 GB/s).",
    ),
    "8x-b200-1440gb": HardwareProfile(
        hardware_id="8x-b200-1440gb",
        display_name="NVIDIA HGX 8xB200 (1440 GiB HBM3e)",
        gpu_count=8,
        vram_per_gpu_mib=184_320,  # 180.0 GiB per B200
        reserved_headroom_per_gpu_mib=8_192,  # 8.0 GiB/GPU CUDA/NCCL headroom -> 172.0 GiB/GPU (1376 GiB total)
        unified_memory=False,
        mem_bandwidth_gb_s_total=64_000.0,  # 8 * 8000 GB/s HBM3e
        backend="vllm-cuda",
        allowed_tp_sizes=(1, 2, 4, 8),
        is_measured_reference=False,
        notes="8x180 GiB HBM3e NVLink node; supports TP=1/2/4/8 aligned replica groups.",
    ),
    "8x-mi325x-2048gb": HardwareProfile(
        hardware_id="8x-mi325x-2048gb",
        display_name="AMD Instinct 8xMI325X (2048 GiB HBM3e)",
        gpu_count=8,
        vram_per_gpu_mib=262_144,  # 256.0 GiB per MI325X
        reserved_headroom_per_gpu_mib=8_192,  # 8.0 GiB/GPU ROCm/RCCL headroom -> 248.0 GiB/GPU (1984 GiB total)
        unified_memory=False,
        mem_bandwidth_gb_s_total=48_000.0,  # 8 * 6000 GB/s HBM3e
        backend="vllm-rocm",
        allowed_tp_sizes=(1, 2, 4, 8),
        is_measured_reference=False,
        notes="8x256 GiB HBM3e Infinity Fabric node; supports TP=1/2/4/8 aligned replica groups.",
    ),
}

HARDWARE_ALIASES: dict[str, str] = {
    "8060s": "radeon-8060s-vulkan",
    "8060s-vulkan": "radeon-8060s-vulkan",
    "vulkan0": "radeon-8060s-vulkan",
    "8060s-hip": "radeon-8060s-win-hip",
    "win-hip": "radeon-8060s-win-hip",
    "m4-max": "m4-max-128gb",
    "m4max": "m4-max-128gb",
    "4090": "rtx-4090-24gb",
    "rtx4090": "rtx-4090-24gb",
    "rtx-4090": "rtx-4090-24gb",
    "5090": "rtx-5090-32gb",
    "rtx5090": "rtx-5090-32gb",
    "rtx-5090": "rtx-5090-32gb",
    "8xb200": "8x-b200-1440gb",
    "b200": "8x-b200-1440gb",
    "8x-b200": "8x-b200-1440gb",
    "8xmi325x": "8x-mi325x-2048gb",
    "mi325x": "8x-mi325x-2048gb",
    "8x-mi325x": "8x-mi325x-2048gb",
}


# ---------------------------------------------------------------------------
# Repo-Relative Read-Only Leaderboard Discovery & Loader
# ---------------------------------------------------------------------------


def discover_leaderboard_path(explicit_path: Path | str | None = None) -> Path | None:
    """Locate `local-uat/scoreboard/LOCAL-EFFICACY-LEADERBOARD.json` read-only.

    Checks explicit CLI argument, `P4I_LEADERBOARD_JSON` env var, and portable
    ancestor-directory traversal (zero hardcoded workstation paths).
    """
    if explicit_path is not None:
        p = Path(explicit_path)
        return p if p.is_file() else None

    env_path = os.environ.get("P4I_LEADERBOARD_JSON", "").strip()
    if env_path:
        p = Path(env_path)
        if p.is_file():
            return p

    rel = Path("local-uat") / "scoreboard" / "LOCAL-EFFICACY-LEADERBOARD.json"
    here = Path(__file__).resolve().parent
    for base in (Path.cwd(), here, *here.parents[:5]):
        cand = base / rel
        if cand.is_file():
            return cand
    return None


def _reconcile_model_from_leaderboard(
    base: ModelProfile | None,
    entry: Mapping[str, Any],
    source_label: str,
) -> ModelProfile:
    """Build or update a ModelProfile strictly from a leaderboard JSON entry."""
    slug = str(entry.get("model_slug") or "").strip()
    if not slug:
        raise ValueError("Leaderboard entry missing `model_slug`")

    notes = str(entry.get("notes") or entry.get("scope_note") or "")
    vram_gib = float(entry.get("vram_gib") or (mib_to_gib(base.measured_vram_mib) if base else 16.0))
    measured_vram_mib = gib_to_mib(vram_gib)
    ctx_from_note = _parse_ctx_from_note(notes)
    measured_ctx = ctx_from_note or (base.measured_ctx_size if base else 16_384)
    entry_type = str(entry.get("entry_type") or (base.entry_type if base else "live_generative_e2e_uat"))

    decode_tok_s = float(
        entry.get("avg_decode_tok_s")
        if entry.get("avg_decode_tok_s") is not None
        else (
            entry.get("decode_tok_s_est")
            if entry.get("decode_tok_s_est") is not None
            else (base.decode_tok_s_8060s if base else 10.0)
        )
    )
    prefill_tok_s = float(
        entry.get("avg_prefill_tok_s")
        if entry.get("avg_prefill_tok_s") is not None
        else (base.prefill_tok_s_8060s if base else 100.0)
    )
    avg_ttft_ms = float(
        entry.get("avg_ttft_ms")
        if entry.get("avg_ttft_ms") is not None
        else (base.avg_ttft_ms_8060s if base else 1000.0)
    )
    score = float(
        entry.get("composite_efficacy_score")
        if entry.get("composite_efficacy_score") is not None
        else (base.composite_efficacy_score if base else 75.0)
    )
    pass_rate = float(
        entry.get("pass_rate")
        if entry.get("pass_rate") is not None
        else (base.pass_rate if base else 1.0)
    )
    disk_gb = float(entry.get("disk_gb") or (base.disk_gb if base else vram_gib))
    full_disk_raw = entry.get("full_checkpoint_disk_gb")
    full_disk_gb = (
        float(full_disk_raw)
        if full_disk_raw is not None
        else (base.full_checkpoint_disk_gb if base else disk_gb)
    )

    if base is not None:
        weights_mib = base.weights_mib
        rs_mib = base.recurrent_state_mib
        compute_mib = base.compute_mib
        parsed_bd = _parse_vram_breakdown_note(notes)
        if parsed_bd is not None:
            weights_mib = parsed_bd["model_mib"]
            rs_mib = parsed_bd["rs_mib"]
            compute_mib = parsed_bd["compute_mib"]
            measured_vram_mib = (
                parsed_bd["model_mib"]
                + parsed_bd["kv_mib"]
                + parsed_bd["rs_mib"]
                + parsed_bd["compute_mib"]
            )
        else:
            # Reconcile weights_mib if receipt measured_vram_mib changed
            baseline_kv_mib = compute_kv_cache_mib(
                kv_full_layers=base.kv_full_layers,
                kv_heads=base.kv_heads,
                kv_head_dim=base.kv_head_dim,
                swa_layers=base.swa_layers,
                swa_window_cells=base.swa_window_cells,
                ctx_size=measured_ctx,
                kv_dtype="fp16",
                parallel_slots=1,
            )[2]
            if not base.is_nvme_partial_receipt:
                expected_total = weights_mib + baseline_kv_mib + rs_mib + compute_mib
                if expected_total != measured_vram_mib:
                    adjusted_w = measured_vram_mib - baseline_kv_mib - rs_mib - compute_mib
                    if adjusted_w >= 256:
                        weights_mib = adjusted_w

        full_res_weights_mib = (
            base.full_resident_weights_mib
            if base.is_nvme_partial_receipt
            else weights_mib
        )
        if base.is_nvme_partial_receipt and full_disk_raw is not None:
            # Decimal GB -> GiB -> MiB (1e9 / 2^20)
            full_res_weights_mib = int(round(float(full_disk_raw) * 1_000_000_000 / (1024 * 1024)))

        return dataclasses.replace(
            base,
            display_name=str(entry.get("display_name") or base.display_name),
            quant=str(entry.get("quant") or base.quant),
            entry_type=entry_type,
            params_total_b=float(entry.get("params_total_b") or base.params_total_b),
            params_active_b=float(entry.get("params_active_b") or base.params_active_b),
            disk_gb=disk_gb,
            full_checkpoint_disk_gb=full_disk_gb,
            measured_vram_mib=measured_vram_mib,
            measured_ctx_size=measured_ctx,
            weights_mib=weights_mib,
            full_resident_weights_mib=full_res_weights_mib,
            recurrent_state_mib=rs_mib,
            compute_mib=compute_mib,
            decode_tok_s_8060s=decode_tok_s,
            prefill_tok_s_8060s=prefill_tok_s,
            avg_ttft_ms_8060s=avg_ttft_ms,
            composite_efficacy_score=score,
            pass_rate=pass_rate,
            source=source_label,
            notes=notes or base.notes,
        )

    # Unknown custom model entry in a user-supplied leaderboard: conservative GQA defaults
    kv_full_layers = 32
    kv_heads = 8
    kv_head_dim = 128
    baseline_kv = compute_kv_cache_mib(
        kv_full_layers=kv_full_layers,
        kv_heads=kv_heads,
        kv_head_dim=kv_head_dim,
        swa_layers=0,
        swa_window_cells=0,
        ctx_size=measured_ctx,
        kv_dtype="fp16",
        parallel_slots=1,
    )[2]
    compute_mib = 128
    weights_mib = max(256, measured_vram_mib - baseline_kv - compute_mib)
    is_partial = entry_type == "real_weight_hip_nvme_partial_receipt"
    full_res_w = (
        int(round(full_disk_gb * 1_000_000_000 / (1024 * 1024)))
        if (is_partial and full_disk_gb)
        else weights_mib
    )
    params_active = float(entry.get("params_active_b") or entry.get("params_total_b") or 4.0)
    return ModelProfile(
        model_slug=slug,
        display_name=str(entry.get("display_name") or slug),
        lab=str(entry.get("lab") or "custom"),
        dialect=str(entry.get("dialect") or "openai"),
        quant=str(entry.get("quant") or "BF16"),
        entry_type=entry_type,
        params_total_b=float(entry.get("params_total_b") or params_active),
        params_active_b=params_active,
        disk_gb=disk_gb,
        full_checkpoint_disk_gb=full_disk_gb,
        measured_vram_mib=measured_vram_mib,
        measured_ctx_size=measured_ctx,
        weights_mib=weights_mib,
        full_resident_weights_mib=full_res_w,
        host_weights_mib=0,
        kv_full_layers=kv_full_layers,
        kv_heads=kv_heads,
        kv_head_dim=kv_head_dim,
        compute_mib=compute_mib,
        full_compute_mib=compute_mib,
        decode_tok_s_8060s=decode_tok_s,
        prefill_tok_s_8060s=prefill_tok_s,
        avg_ttft_ms_8060s=avg_ttft_ms,
        composite_efficacy_score=score,
        pass_rate=pass_rate,
        active_bytes_per_tok_gib=max(0.5, params_active * 1.0),
        source=source_label,
        notes=notes,
    )


def load_model_profiles(
    leaderboard_path: Path | str | None = None,
    *,
    auto_discover: bool = True,
) -> tuple[dict[str, ModelProfile], dict[str, Any]]:
    """Load verified built-in 9-model profiles overlaid with live leaderboard receipts.

    Strictly read-only. Returns `(profiles_by_slug, metadata)`.
    """
    profiles: dict[str, ModelProfile] = dict(BUILTIN_MODEL_PROFILES)
    meta: dict[str, Any] = {
        "leaderboard_loaded": False,
        "leaderboard_schema": None,
        "receipts_reconciled": 0,
        "hardware_receipt": {},
    }

    lb_path: Path | None = None
    if leaderboard_path is not None:
        lb_path = Path(leaderboard_path)
        if not lb_path.is_file():
            raise FileNotFoundError(f"Leaderboard file not found: {lb_path.name}")
    elif auto_discover:
        lb_path = discover_leaderboard_path()

    if lb_path is not None and lb_path.is_file():
        raw = json.loads(lb_path.read_text(encoding="utf-8"))
        entries: list[Mapping[str, Any]] = []
        for section in ("live_generative_e2e_models", "ergo_real_weight_hip_receipts"):
            sec_items = raw.get(section)
            if isinstance(sec_items, list):
                entries.extend(item for item in sec_items if isinstance(item, Mapping))

        source_label = f"leaderboard:{lb_path.name}"
        reconciled = 0
        for entry in entries:
            slug = str(entry.get("model_slug") or "").strip()
            if not slug:
                continue
            profiles[slug] = _reconcile_model_from_leaderboard(
                profiles.get(slug),
                entry,
                source_label=source_label,
            )
            reconciled += 1

        hw_raw = raw.get("hardware") if isinstance(raw.get("hardware"), Mapping) else {}
        meta["leaderboard_loaded"] = True
        meta["leaderboard_schema"] = raw.get("schema")
        meta["receipts_reconciled"] = reconciled
        meta["hardware_receipt"] = {
            "gpu": hw_raw.get("gpu"),
            "vram_win_hip_gib": hw_raw.get("vram_win_hip_gib"),
            "vram_vulkan_wsl2_rocm_gib": hw_raw.get("vram_vulkan_wsl2_rocm_gib"),
        }

    return profiles, meta


def resolve_model_slug(name: str, profiles: Mapping[str, ModelProfile]) -> str:
    """Resolve exact slug or known alias deterministically."""
    key = name.strip().lower()
    if key in profiles:
        return key
    for slug in profiles:
        if slug.lower() == key:
            return slug
    if key in MODEL_ALIASES and MODEL_ALIASES[key] in profiles:
        return MODEL_ALIASES[key]
    raise KeyError(
        f"Unknown model '{name}'. Available models: {', '.join(sorted(profiles))}"
    )


def resolve_hardware(
    name: str,
    *,
    vram_gib: float | None = None,
    headroom_gib: float | None = None,
    gpus: int | None = None,
) -> HardwareProfile:
    """Resolve hardware preset (or alias) and apply optional overrides."""
    key = name.strip().lower()
    preset_key = HARDWARE_ALIASES.get(key, key)
    if preset_key not in HARDWARE_PRESETS:
        raise KeyError(
            f"Unknown hardware preset '{name}'. Available presets: {', '.join(HARDWARE_PRESETS)}"
        )
    hw = HARDWARE_PRESETS[preset_key]
    if vram_gib is not None or headroom_gib is not None or gpus is not None:
        hw = hw.with_overrides(
            total_vram_gib=vram_gib,
            reserved_headroom_gib=headroom_gib,
            gpu_count=gpus,
        )
    return hw


# ---------------------------------------------------------------------------
# Exact KV Cache & Per-Instance Memory Budgeting
# ---------------------------------------------------------------------------


def compute_kv_cache_mib(
    *,
    kv_full_layers: int,
    kv_heads: int,
    kv_head_dim: int,
    swa_layers: int,
    swa_window_cells: int,
    ctx_size: int,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
) -> tuple[int, int, int]:
    """Return exact `(kv_full_mib, kv_swa_mib, kv_total_mib)` using rational math.

    Uses exact bytes-per-token from attention geometry and exact rational scaling
    for quantized KV caches (`fp16`, `bf16`, `fp8`, `q8_0`, `q4_0`).
    """
    dtype = kv_dtype.strip().lower()
    if dtype not in KV_DTYPE_RATIOS:
        raise ValueError(
            f"Unsupported kv_dtype '{kv_dtype}'. Valid: {', '.join(KV_DTYPE_RATIOS)}"
        )
    if ctx_size <= 0:
        raise ValueError(f"ctx_size must be positive, got {ctx_size}")
    if parallel_slots <= 0:
        raise ValueError(f"parallel_slots must be positive, got {parallel_slots}")

    ratio = KV_DTYPE_RATIOS[dtype]
    total_cells = ctx_size * parallel_slots

    # Full-attention (non-SWA) KV bytes: 2 (K,V) * layers * kv_heads * head_dim * 2B (fp16)
    full_bytes_fp16 = 2 * kv_full_layers * kv_heads * kv_head_dim * 2 * total_cells
    kv_full_mib = ceil_fraction(Fraction(full_bytes_fp16, 1024 * 1024) * ratio)

    # Sliding-window attention (SWA) KV bytes: bounded at swa_window_cells per parallel slot
    if swa_layers > 0 and swa_window_cells > 0:
        effective_swa_cells = min(ctx_size, swa_window_cells) * parallel_slots
        swa_bytes_fp16 = 2 * swa_layers * kv_heads * kv_head_dim * 2 * effective_swa_cells
        kv_swa_mib = ceil_fraction(Fraction(swa_bytes_fp16, 1024 * 1024) * ratio)
    else:
        kv_swa_mib = 0

    return kv_full_mib, kv_swa_mib, kv_full_mib + kv_swa_mib


def compute_instance_memory_budget(
    model: ModelProfile,
    *,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    tp_size: int = 1,
    allow_nvme_partial: bool = False,
) -> InstanceMemoryBudget:
    """Compute exact MiB breakdown for one serving instance of `model`."""
    if tp_size <= 0 or (tp_size & (tp_size - 1)) != 0:
        raise ValueError(f"tp_size must be a positive power of two, got {tp_size}")

    eff_ctx = model.measured_ctx_size if ctx_size is None else int(ctx_size)
    dtype = kv_dtype.strip().lower()

    if model.is_nvme_partial_receipt and allow_nvme_partial:
        weights_mib = model.weights_mib
        base_compute_mib = model.compute_mib
        exec_mode = "nvme_partial_receipt"
        # Partial receipt uses minimal layer-window KV (3 shards / 2 layers)
        kv_full_mib = 0
        kv_swa_mib = 0
        kv_total_mib = 0
    else:
        weights_mib = model.full_resident_weights_mib
        base_compute_mib = (
            model.full_compute_mib if model.is_nvme_partial_receipt else model.compute_mib
        )
        exec_mode = "full_vram"
        kv_full_mib, kv_swa_mib, kv_total_mib = compute_kv_cache_mib(
            kv_full_layers=model.kv_full_layers,
            kv_heads=model.kv_heads,
            kv_head_dim=model.kv_head_dim,
            swa_layers=model.swa_layers,
            swa_window_cells=model.swa_window_cells,
            ctx_size=eff_ctx,
            kv_dtype=dtype,
            parallel_slots=parallel_slots,
        )

    rs_mib = model.recurrent_state_mib * parallel_slots

    # Without flash attention, attention score materialization adds compute scratch.
    non_fa_extra = 0 if flash_attn else max(256, ceil_div(eff_ctx * parallel_slots, 32))
    compute_mib = base_compute_mib + non_fa_extra

    if tp_size == 1:
        tp_comm_total = 0
        total_mib = weights_mib + kv_total_mib + rs_mib + compute_mib
        per_gpu_mib = total_mib
    else:
        # Exact TP sharding: weights shard evenly across TP ranks; KV heads shard
        # only up to `min(tp_size, kv_heads)` (cannot split a single KV head).
        per_gpu_weights = ceil_div(weights_mib, tp_size)
        kv_shard_div = max(1, min(tp_size, model.kv_heads))
        per_gpu_kv = ceil_div(kv_total_mib, kv_shard_div)
        per_gpu_rs = ceil_div(rs_mib, tp_size)
        per_gpu_compute = ceil_div(compute_mib, tp_size) + TP_COMM_OVERHEAD_MIB_PER_GPU
        per_gpu_mib = per_gpu_weights + per_gpu_kv + per_gpu_rs + per_gpu_compute
        tp_comm_total = TP_COMM_OVERHEAD_MIB_PER_GPU * tp_size
        total_mib = per_gpu_mib * tp_size

    return InstanceMemoryBudget(
        model_slug=model.model_slug,
        ctx_size=eff_ctx,
        kv_dtype=dtype,
        parallel_slots=parallel_slots,
        flash_attn=flash_attn,
        tp_size=tp_size,
        execution_mode=exec_mode,
        weights_mib=weights_mib,
        kv_full_mib=kv_full_mib,
        kv_swa_mib=kv_swa_mib,
        kv_total_mib=kv_total_mib,
        recurrent_state_mib=rs_mib,
        compute_mib=compute_mib,
        tp_comm_overhead_mib=tp_comm_total,
        total_mib=total_mib,
        per_gpu_mib=per_gpu_mib,
        host_weights_mib=model.host_weights_mib,
    )


def select_min_tp_budget(
    model: ModelProfile,
    hardware: HardwareProfile,
    *,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    explicit_tp: int | None = None,
    allow_nvme_partial: bool = False,
) -> InstanceMemoryBudget | None:
    """Return the smallest valid TP budget that fits per-GPU usable VRAM, or None."""
    if explicit_tp is not None:
        if explicit_tp not in hardware.allowed_tp_sizes:
            raise ValueError(
                f"tp_size={explicit_tp} is not valid for {hardware.hardware_id} "
                f"(allowed: {hardware.allowed_tp_sizes})"
            )
        candidates = (explicit_tp,)
    else:
        candidates = tuple(sorted(hardware.allowed_tp_sizes))

    for tp in candidates:
        budget = compute_instance_memory_budget(
            model,
            ctx_size=ctx_size,
            kv_dtype=kv_dtype,
            parallel_slots=parallel_slots,
            flash_attn=flash_attn,
            tp_size=tp,
            allow_nvme_partial=allow_nvme_partial,
        )
        if budget.per_gpu_mib <= hardware.usable_per_gpu_mib:
            return budget
    return None


# ---------------------------------------------------------------------------
# Throughput Modeling (Measured 8060S + Bandwidth-Bounded Candor Estimates)
# ---------------------------------------------------------------------------


def estimate_single_slot_tok_s(
    model: ModelProfile,
    hardware: HardwareProfile,
    tp_size: int,
) -> tuple[float, str]:
    """Estimate single-slot decode tok/s and return `(tok_s, throughput_basis)`.

    On Radeon 8060S reference hardware, returns the exact measured receipt rate.
    On other hardware targets (or full-VRAM clusters for 1.1T models), computes
    a conservative memory-bandwidth-scaled estimate clearly tagged as estimated.
    """
    if hardware.is_measured_reference and not model.is_nvme_partial_receipt:
        return model.decode_tok_s_8060s, "measured_radeon_8060s"

    eff_bw_gb_s = hardware.mem_bandwidth_gb_s_per_gpu * tp_size * EFFECTIVE_BW_EFFICIENCY
    if model.is_nvme_partial_receipt:
        # Full in-VRAM HBM3e decode rate bounded by active bytes read per token.
        # Apply conservative 0.65 efficiency factor for MoE routing + TP all-reduce.
        tp_eff = 1.0 if tp_size == 1 else max(0.68, 1.0 - 0.05 * math.log2(tp_size))
        bytes_gb = max(1.0, model.active_bytes_per_tok_gib * 1.073741824)
        tok_s = (eff_bw_gb_s / bytes_gb) * 0.65 * tp_eff
        return round(tok_s, 2), "hbm_bandwidth_estimate"

    # Scale measured 8060S rate sub-linearly with per-replica memory bandwidth
    bw_ratio = (hardware.mem_bandwidth_gb_s_per_gpu * tp_size) / REF_8060S_BW_GB_S
    # Account for launch/kernel overhead preventing perfect linear speedup on huge GPUs
    effective_scale = min(bw_ratio, 1.0 + (bw_ratio - 1.0) * 0.72) if bw_ratio > 1.0 else bw_ratio
    tp_penalty = 1.0 if tp_size == 1 else max(0.75, 1.0 - 0.05 * math.log2(tp_size))
    est = model.decode_tok_s_8060s * max(0.1, effective_scale) * tp_penalty
    return round(est, 2), "bandwidth_scaled_estimate"


def compute_bw_adjusted_throughput(
    instances: Sequence[PlacedInstance],
    profiles: Mapping[str, ModelProfile],
    hardware: HardwareProfile,
) -> float:
    """Compute realistic simultaneous-decode aggregate tok/s bounded per GPU.

    When multiple instances share the same physical GPU (or unified memory bus),
    simultaneous decode is bounded by that GPU's effective memory bandwidth.
    Independent GPUs on multi-GPU nodes scale independently.
    """
    if not instances:
        return 0.0

    # Group bandwidth demand by each GPU
    gpu_nominal_tok_s: dict[int, float] = {g: 0.0 for g in range(hardware.gpu_count)}
    gpu_demand_gb_s: dict[int, float] = {g: 0.0 for g in range(hardware.gpu_count)}

    for inst in instances:
        model = profiles[inst.model_slug]
        tp = max(1, len(inst.gpu_ids))
        # Each GPU in a TP group reads 1/tp of active weights per token
        active_gb_per_tok_per_gpu = (model.active_bytes_per_tok_gib * 1.073741824) / tp
        tok_share_per_gpu = inst.single_slot_tok_s / tp
        for gid in inst.gpu_ids:
            gpu_nominal_tok_s[gid] += tok_share_per_gpu
            gpu_demand_gb_s[gid] += inst.single_slot_tok_s * active_gb_per_tok_per_gpu

    eff_gpu_bw = hardware.mem_bandwidth_gb_s_per_gpu * EFFECTIVE_BW_EFFICIENCY
    total_bw_adj = 0.0
    for gid in range(hardware.gpu_count):
        nom = gpu_nominal_tok_s[gid]
        dem = gpu_demand_gb_s[gid]
        if nom <= 0.0 or dem <= 0.0:
            continue
        throttle = min(1.0, eff_gpu_bw / dem)
        total_bw_adj += nom * throttle

    return round(total_bw_adj, 2)


# ---------------------------------------------------------------------------
# Exact Multi-GPU Placement & Consensus Role Assignment
# ---------------------------------------------------------------------------


def _consensus_role_for_index(idx: int) -> str:
    if idx == 0:
        return "worker_peer_a"
    if idx == 1:
        return "verifier_peer_b"
    if idx == 2:
        return "tiebreaker_peer_c"
    return "consensus_pool"


def _aligned_tp_blocks(gpu_count: int, tp_size: int) -> list[tuple[int, ...]]:
    """Return aligned contiguous GPU ranges of size `tp_size`."""
    if tp_size <= 0 or gpu_count % tp_size != 0:
        return []
    return [
        tuple(range(start, start + tp_size))
        for start in range(0, gpu_count, tp_size)
    ]


def place_instances_on_hardware(
    items: Sequence[tuple[ModelProfile, InstanceMemoryBudget, int]],
    hardware: HardwareProfile,
    *,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
) -> tuple[bool, tuple[PlacedInstance, ...], tuple[GpuAllocation, ...], str]:
    """Exact per-GPU bin-packer for homogeneous or mixed multi-GPU farm layouts.

    Each item is `(model_profile, instance_budget, replica_index)`.
    Algorithm:
      1. Sort items deterministically by `(tp_size desc, per_gpu_mib desc, model_slug, replica_index)`.
      2. Place `tp_size > 1` items onto aligned contiguous GPU blocks preferring
         blocks that maximize replica isolation across distinct GPUs for the same
         model (anti-co-location for Worker/Verifier fault isolation) and tightest
         feasible remaining headroom (best-fit).
      3. Place `tp_size == 1` items using best-fit with same-model GPU spread
         preference; if greedy fails on multi-GPU, run exact bounded backtracking
         so feasibility is never missed by a greedy ordering artifact.
    """
    if not items:
        empty_gpus = tuple(
            GpuAllocation(
                gpu_id=g,
                total_mib=hardware.vram_per_gpu_mib,
                reserved_headroom_mib=hardware.reserved_headroom_per_gpu_mib,
                usable_mib=hardware.usable_per_gpu_mib,
                used_mib=0,
                free_usable_mib=hardware.usable_per_gpu_mib,
                total_headroom_mib=hardware.vram_per_gpu_mib,
                assigned_instances=(),
            )
            for g in range(hardware.gpu_count)
        )
        return True, (), empty_gpus, "ok"

    # Fast exact necessary check on aggregate usable VRAM
    total_required_mib = sum(b.total_mib for _, b, _ in items)
    if total_required_mib > hardware.usable_vram_mib:
        return False, (), (), (
            f"total_vram_exceeded: required {mib_to_gib(total_required_mib)} GiB "
            f"> usable {mib_to_gib(hardware.usable_vram_mib)} GiB"
        )

    ordered = sorted(
        items,
        key=lambda x: (-x[1].tp_size, -x[1].per_gpu_mib, x[0].model_slug, x[2]),
    )

    usable_per_gpu = hardware.usable_per_gpu_mib
    for model, budget, _ in ordered:
        if budget.tp_size not in hardware.allowed_tp_sizes:
            return False, (), (), (
                f"invalid_tp_size: {model.model_slug} tp={budget.tp_size} "
                f"not in {hardware.allowed_tp_sizes}"
            )
        if budget.per_gpu_mib > usable_per_gpu:
            return False, (), (), (
                f"per_gpu_vram_exceeded: {model.model_slug} requires "
                f"{mib_to_gib(budget.per_gpu_mib)} GiB/GPU > usable "
                f"{mib_to_gib(usable_per_gpu)} GiB/GPU"
            )

    # Attempt 1: Deterministic spread-aware best-fit placement
    gpu_used = [0] * hardware.gpu_count
    gpu_models: list[list[str]] = [[] for _ in range(hardware.gpu_count)]
    assignments: list[tuple[int, ...]] = []
    greedy_ok = True

    for model, budget, _ in ordered:
        blocks = _aligned_tp_blocks(hardware.gpu_count, budget.tp_size)
        feasible_blocks = [
            blk
            for blk in blocks
            if all(gpu_used[g] + budget.per_gpu_mib <= usable_per_gpu for g in blk)
        ]
        if not feasible_blocks:
            greedy_ok = False
            break

        # Score candidate blocks:
        # 1. Prefer blocks with fewer existing replicas of the SAME model (fault/peer spread)
        # 2. For tp == 1, best-fit (least remaining slack after placement) preserves large gaps
        # 3. Deterministic lowest GPU IDs tie-break
        def _block_key(blk: tuple[int, ...]) -> tuple[int, int, tuple[int, ...]]:
            same_model_overlap = sum(gpu_models[g].count(model.model_slug) for g in blk)
            remaining_after = sum(
                usable_per_gpu - (gpu_used[g] + budget.per_gpu_mib) for g in blk
            )
            return (same_model_overlap, remaining_after, blk)

        chosen = min(feasible_blocks, key=_block_key)
        for g in chosen:
            gpu_used[g] += budget.per_gpu_mib
            gpu_models[g].append(model.model_slug)
        assignments.append(chosen)

    # Attempt 2: Exact DFS backtracking fallback (only if multi-GPU greedy failed)
    if not greedy_ok and hardware.gpu_count > 1:
        gpu_used = [0] * hardware.gpu_count
        bt_assignments: list[tuple[int, ...]] = [() for _ in ordered]
        nodes_visited = 0
        max_bt_nodes = 20_000

        def _backtrack(idx: int) -> bool:
            nonlocal nodes_visited
            if idx == len(ordered):
                return True
            nodes_visited += 1
            if nodes_visited > max_bt_nodes:
                return False
            _, budget, _ = ordered[idx]
            blocks = _aligned_tp_blocks(hardware.gpu_count, budget.tp_size)
            seen_states: set[tuple[int, ...]] = set()
            for blk in blocks:
                if all(gpu_used[g] + budget.per_gpu_mib <= usable_per_gpu for g in blk):
                    sig = tuple(sorted(gpu_used[g] for g in blk))
                    if sig in seen_states:
                        continue
                    seen_states.add(sig)
                    for g in blk:
                        gpu_used[g] += budget.per_gpu_mib
                    bt_assignments[idx] = blk
                    if _backtrack(idx + 1):
                        return True
                    for g in blk:
                        gpu_used[g] -= budget.per_gpu_mib
            return False

        if _backtrack(0):
            assignments = bt_assignments
            greedy_ok = True

    if not greedy_ok:
        return False, (), (), (
            f"per_gpu_fragmentation_infeasible: items cannot pack onto "
            f"{hardware.gpu_count}x{mib_to_gib(usable_per_gpu)} GiB usable GPUs"
        )

    # Build final PlacedInstance objects in deterministic (model_slug, replica_index) order
    paired = list(zip(ordered, assignments))
    paired.sort(key=lambda pair: (pair[0][0].model_slug, pair[0][2]))

    placed: list[PlacedInstance] = []
    gpu_inst_ids: list[list[str]] = [[] for _ in range(hardware.gpu_count)]
    gpu_used_final = [0] * hardware.gpu_count

    for port_offset, ((model, budget, replica_idx), gpu_ids) in enumerate(paired):
        inst_id = f"{model.model_slug}-slot-{replica_idx}"
        tok_s, basis = estimate_single_slot_tok_s(model, hardware, budget.tp_size)
        inst = PlacedInstance(
            instance_id=inst_id,
            model_slug=model.model_slug,
            display_name=model.display_name,
            replica_index=replica_idx,
            consensus_role=_consensus_role_for_index(replica_idx),
            gpu_ids=gpu_ids,
            port=farm_base_port + port_offset,
            budget=budget,
            single_slot_tok_s=tok_s,
            throughput_basis=basis,
        )
        placed.append(inst)
        for g in gpu_ids:
            gpu_used_final[g] += budget.per_gpu_mib
            gpu_inst_ids[g].append(inst_id)

    gpu_allocs = tuple(
        GpuAllocation(
            gpu_id=g,
            total_mib=hardware.vram_per_gpu_mib,
            reserved_headroom_mib=hardware.reserved_headroom_per_gpu_mib,
            usable_mib=hardware.usable_per_gpu_mib,
            used_mib=gpu_used_final[g],
            free_usable_mib=hardware.usable_per_gpu_mib - gpu_used_final[g],
            total_headroom_mib=hardware.vram_per_gpu_mib - gpu_used_final[g],
            assigned_instances=tuple(gpu_inst_ids[g]),
        )
        for g in range(hardware.gpu_count)
    )
    return True, tuple(placed), gpu_allocs, "ok"


# ---------------------------------------------------------------------------
# High-Level Planning & Verification APIs
# ---------------------------------------------------------------------------


def max_feasible_slots_for_model(
    model: ModelProfile,
    hardware: HardwareProfile,
    *,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    explicit_tp: int | None = None,
    allow_nvme_partial: bool = False,
) -> tuple[int, InstanceMemoryBudget | None]:
    """Exact maximum feasible homogeneous slot count on `hardware`.

    Accounts for exact per-GPU floor (`gpu_count * floor(usable_per_gpu / per_gpu)`
    for `tp=1`, or `(gpu_count // tp) * floor(usable_per_gpu / per_gpu)` for
    aligned multi-GPU TP groups).
    """
    budget = select_min_tp_budget(
        model,
        hardware,
        ctx_size=ctx_size,
        kv_dtype=kv_dtype,
        parallel_slots=parallel_slots,
        flash_attn=flash_attn,
        explicit_tp=explicit_tp,
        allow_nvme_partial=allow_nvme_partial,
    )
    if budget is None or budget.per_gpu_mib <= 0:
        return 0, None

    tp_blocks = hardware.gpu_count // budget.tp_size
    replicas_per_block = hardware.usable_per_gpu_mib // budget.per_gpu_mib
    return tp_blocks * replicas_per_block, budget


def _build_rejected_plan(
    *,
    reason: str,
    hardware: HardwareProfile,
    min_same_model_slots: int,
    model_counts: Mapping[str, int],
    nodes_required: int = 1,
    diagnostics: Sequence[str] = (),
) -> FarmLayoutPlan:
    empty_gpus = tuple(
        GpuAllocation(
            gpu_id=g,
            total_mib=hardware.vram_per_gpu_mib,
            reserved_headroom_mib=hardware.reserved_headroom_per_gpu_mib,
            usable_mib=hardware.usable_per_gpu_mib,
            used_mib=0,
            free_usable_mib=hardware.usable_per_gpu_mib,
            total_headroom_mib=hardware.vram_per_gpu_mib,
            assigned_instances=(),
        )
        for g in range(hardware.gpu_count)
    )
    return FarmLayoutPlan(
        feasible=False,
        reason=reason,
        hardware=hardware,
        min_same_model_slots=min_same_model_slots,
        consensus_ready=False,
        model_counts=dict(model_counts),
        instances=(),
        gpu_allocations=empty_gpus,
        used_vram_mib=0,
        free_usable_mib=hardware.usable_vram_mib,
        total_headroom_mib=hardware.total_vram_mib,
        total_kv_mib=0,
        aggregate_nominal_tok_s=0.0,
        bw_adjusted_concurrent_tok_s=0.0,
        throughput_basis="none",
        weighted_efficacy_tok_s=0.0,
        distinct_models=len(model_counts),
        total_instances=0,
        nodes_required_for_consensus=nodes_required,
        diagnostics=tuple(diagnostics),
    )


def plan_mixed_layout(
    requested_counts: Mapping[str, int],
    hardware: HardwareProfile,
    profiles: Mapping[str, ModelProfile],
    *,
    ctx_size: int | None = None,
    ctx_by_model: Mapping[str, int] | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    min_same_model_slots: int = DEFAULT_MIN_CONSENSUS_SLOTS,
    explicit_tp_by_model: Mapping[str, int] | None = None,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
    allow_nvme_partial: bool = False,
) -> FarmLayoutPlan:
    """Validate, budget, and place an explicit homogeneous or mixed farm layout.

    Enforces:
      - `min_same_model_slots` per included model (fail-closed if violated).
      - Exact per-GPU and aggregate usable VRAM budgets (preserving reserved headroom).
      - Exact KV cache budgeting per model.
    """
    if min_same_model_slots < 1:
        raise ValueError(f"min_same_model_slots must be >= 1, got {min_same_model_slots}")

    normalized: dict[str, int] = {}
    for raw_name, cnt in requested_counts.items():
        slug = resolve_model_slug(raw_name, profiles)
        c = int(cnt)
        if c < 0:
            raise ValueError(f"Instance count for {slug} must be >= 0, got {c}")
        if c > 0:
            normalized[slug] = normalized.get(slug, 0) + c

    if not normalized:
        return _build_rejected_plan(
            reason="empty_layout_requested",
            hardware=hardware,
            min_same_model_slots=min_same_model_slots,
            model_counts={},
            diagnostics=("At least one model with count >= 1 is required.",),
        )

    diagnostics: list[str] = []

    # 1. Enforce consensus quorum invariant per model (fail-closed)
    under_quorum = [
        (slug, cnt) for slug, cnt in sorted(normalized.items()) if cnt < min_same_model_slots
    ]
    if under_quorum:
        detail = ", ".join(
            f"{slug}={cnt} (< {min_same_model_slots})" for slug, cnt in under_quorum
        )
        diagnostics.append(
            f"Same-model consensus requires >= {min_same_model_slots} independent slots per model "
            f"(Worker + Verifier); violated by: {detail}."
        )
        return _build_rejected_plan(
            reason="consensus_quorum_not_met",
            hardware=hardware,
            min_same_model_slots=min_same_model_slots,
            model_counts=normalized,
            diagnostics=diagnostics,
        )

    # 2. Compute exact per-instance memory budgets & TP selection
    items: list[tuple[ModelProfile, InstanceMemoryBudget, int]] = []
    nodes_needed = 1
    for slug, cnt in sorted(normalized.items()):
        model = profiles[slug]
        m_ctx = (
            ctx_by_model[slug]
            if (ctx_by_model is not None and slug in ctx_by_model)
            else ctx_size
        )
        m_tp = (
            explicit_tp_by_model[slug]
            if (explicit_tp_by_model is not None and slug in explicit_tp_by_model)
            else None
        )
        budget = select_min_tp_budget(
            model,
            hardware,
            ctx_size=m_ctx,
            kv_dtype=kv_dtype,
            parallel_slots=parallel_slots,
            flash_attn=flash_attn,
            explicit_tp=m_tp,
            allow_nvme_partial=allow_nvme_partial,
        )
        if budget is None:
            single_ref = compute_instance_memory_budget(
                model,
                ctx_size=m_ctx,
                kv_dtype=kv_dtype,
                parallel_slots=parallel_slots,
                flash_attn=flash_attn,
                tp_size=max(hardware.allowed_tp_sizes),
                allow_nvme_partial=allow_nvme_partial,
            )
            diagnostics.append(
                f"{slug} needs {mib_to_gib(single_ref.per_gpu_mib)} GiB/GPU "
                f"(even at max tp={single_ref.tp_size}), exceeding "
                f"{hardware.hardware_id} usable {mib_to_gib(hardware.usable_per_gpu_mib)} GiB/GPU."
            )
            nodes_per_replica = max(1, ceil_div(single_ref.total_mib, max(1, hardware.usable_vram_mib)))
            nodes_needed = max(nodes_needed, nodes_per_replica * min_same_model_slots)
            return _build_rejected_plan(
                reason="model_exceeds_node_vram",
                hardware=hardware,
                min_same_model_slots=min_same_model_slots,
                model_counts=normalized,
                nodes_required=nodes_needed,
                diagnostics=diagnostics,
            )

        max_single, _ = max_feasible_slots_for_model(
            model,
            hardware,
            ctx_size=m_ctx,
            kv_dtype=kv_dtype,
            parallel_slots=parallel_slots,
            flash_attn=flash_attn,
            explicit_tp=m_tp,
            allow_nvme_partial=allow_nvme_partial,
        )
        if max_single > 0 and cnt > max_single:
            nodes_needed = max(nodes_needed, ceil_div(cnt, max_single))

        for replica_idx in range(cnt):
            items.append((model, budget, replica_idx))

    # 3. Exact per-GPU bin-packing & placement
    ok, placed, gpu_allocs, place_reason = place_instances_on_hardware(
        items, hardware, farm_base_port=farm_base_port
    )
    if not ok:
        total_req = sum(b.total_mib for _, b, _ in items)
        deficit_mib = max(0, total_req - hardware.usable_vram_mib)
        diagnostics.append(
            f"Layout {normalized} requires {mib_to_gib(total_req)} GiB vs "
            f"{mib_to_gib(hardware.usable_vram_mib)} GiB usable "
            f"(deficit {mib_to_gib(deficit_mib)} GiB; reserved headroom "
            f"{mib_to_gib(hardware.reserved_headroom_mib)} GiB)."
        )
        if kv_dtype in ("fp16", "bf16"):
            diagnostics.append(
                "Tip: try `--kv-dtype q8_0` or smaller `--ctx-size` (e.g. 8192) to reduce KV footprint."
            )
        if nodes_needed == 1 and hardware.usable_vram_mib > 0:
            nodes_needed = max(2, ceil_div(total_req, hardware.usable_vram_mib))
        return _build_rejected_plan(
            reason=place_reason,
            hardware=hardware,
            min_same_model_slots=min_same_model_slots,
            model_counts=normalized,
            nodes_required=nodes_needed,
            diagnostics=diagnostics,
        )

    used_vram_mib = sum(ga.used_mib for ga in gpu_allocs)
    free_usable_mib = hardware.usable_vram_mib - used_vram_mib
    total_headroom_mib = hardware.total_vram_mib - used_vram_mib
    total_kv_mib = sum(inst.budget.kv_total_mib for inst in placed)

    agg_nominal = round(sum(inst.single_slot_tok_s for inst in placed), 2)
    bw_adj = compute_bw_adjusted_throughput(placed, profiles, hardware)
    weighted_eff = round(
        sum(
            inst.single_slot_tok_s * (profiles[inst.model_slug].composite_efficacy_score / 100.0)
            for inst in placed
        ),
        2,
    )

    bases = {inst.throughput_basis for inst in placed}
    if len(bases) == 1:
        basis_str = next(iter(bases))
    else:
        basis_str = "mixed_" + "_".join(sorted(bases))

    # Add candid unified-memory host buffer advisory if applicable
    total_host_mib = sum(inst.budget.host_weights_mib for inst in placed)
    if hardware.unified_memory and total_host_mib > 0:
        diagnostics.append(
            f"Unified-memory note: Vulkan_Host embeddings add ~{mib_to_gib(total_host_mib, 2)} GiB "
            f"across {len(placed)} slots (covered within {mib_to_gib(total_headroom_mib, 2)} GiB total headroom)."
        )
    if hardware.gpu_count == 1 and len(placed) >= 2 and bw_adj < agg_nominal:
        diagnostics.append(
            f"Single-GPU bandwidth candor: {agg_nominal:.2f} tok/s nominal sum vs "
            f"{bw_adj:.2f} tok/s simultaneous-decode ceiling at {hardware.mem_bandwidth_gb_s_total:.0f} GB/s."
        )

    return FarmLayoutPlan(
        feasible=True,
        reason="ok",
        hardware=hardware,
        min_same_model_slots=min_same_model_slots,
        consensus_ready=all(c >= 2 for c in normalized.values()),
        model_counts=normalized,
        instances=placed,
        gpu_allocations=gpu_allocs,
        used_vram_mib=used_vram_mib,
        free_usable_mib=free_usable_mib,
        total_headroom_mib=total_headroom_mib,
        total_kv_mib=total_kv_mib,
        aggregate_nominal_tok_s=agg_nominal,
        bw_adjusted_concurrent_tok_s=bw_adj,
        throughput_basis=basis_str,
        weighted_efficacy_tok_s=weighted_eff,
        distinct_models=len(normalized),
        total_instances=len(placed),
        nodes_required_for_consensus=1,
        diagnostics=tuple(diagnostics),
    )


def plan_homogeneous_layout(
    model_name: str,
    hardware: HardwareProfile,
    profiles: Mapping[str, ModelProfile],
    *,
    count: int | None = None,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    min_same_model_slots: int = DEFAULT_MIN_CONSENSUS_SLOTS,
    explicit_tp: int | None = None,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
    allow_nvme_partial: bool = False,
) -> FarmLayoutPlan:
    """Plan an exact homogeneous consensus farm for a single model.

    If `count` is None, automatically packs the maximum feasible number of slots
    (and fails closed if `max_feasible < min_same_model_slots`).
    """
    slug = resolve_model_slug(model_name, profiles)
    model = profiles[slug]
    max_slots, budget = max_feasible_slots_for_model(
        model,
        hardware,
        ctx_size=ctx_size,
        kv_dtype=kv_dtype,
        parallel_slots=parallel_slots,
        flash_attn=flash_attn,
        explicit_tp=explicit_tp,
        allow_nvme_partial=allow_nvme_partial,
    )

    if count is None:
        if max_slots < min_same_model_slots:
            if budget is None:
                single_ref = compute_instance_memory_budget(
                    model,
                    ctx_size=ctx_size,
                    kv_dtype=kv_dtype,
                    parallel_slots=parallel_slots,
                    flash_attn=flash_attn,
                    tp_size=max(hardware.allowed_tp_sizes),
                    allow_nvme_partial=allow_nvme_partial,
                )
                nodes_req = max(
                    min_same_model_slots,
                    ceil_div(single_ref.total_mib, max(1, hardware.usable_vram_mib))
                    * min_same_model_slots,
                )
                diag = (
                    f"{slug} requires {mib_to_gib(single_ref.per_gpu_mib)} GiB/GPU "
                    f"(total {mib_to_gib(single_ref.total_mib)} GiB at tp={single_ref.tp_size}), "
                    f"fitting 0 replicas on {hardware.hardware_id} "
                    f"(usable {mib_to_gib(hardware.usable_vram_mib)} GiB).",
                )
            else:
                deficit_mib = budget.total_mib * min_same_model_slots - hardware.usable_vram_mib
                nodes_req = ceil_div(min_same_model_slots, max(1, max_slots))
                diag = (
                    f"{slug} fits only {max_slots} replica(s) on {hardware.hardware_id} "
                    f"({mib_to_gib(budget.total_mib)} GiB/replica, tp={budget.tp_size}), "
                    f"below consensus minimum {min_same_model_slots} "
                    f"(deficit {mib_to_gib(max(0, deficit_mib))} GiB; requires {nodes_req} nodes).",
                )
            return _build_rejected_plan(
                reason="insufficient_vram_for_consensus_quorum",
                hardware=hardware,
                min_same_model_slots=min_same_model_slots,
                model_counts={slug: max_slots},
                nodes_required=nodes_req,
                diagnostics=diag,
            )
        target_count = max_slots
    else:
        target_count = int(count)

    tp_map = {slug: explicit_tp} if explicit_tp is not None else None
    return plan_mixed_layout(
        {slug: target_count},
        hardware,
        profiles,
        ctx_size=ctx_size,
        kv_dtype=kv_dtype,
        parallel_slots=parallel_slots,
        flash_attn=flash_attn,
        min_same_model_slots=min_same_model_slots,
        explicit_tp_by_model=tp_map,
        farm_base_port=farm_base_port,
        allow_nvme_partial=allow_nvme_partial,
    )


# ---------------------------------------------------------------------------
# Exact Branch-and-Bound Mixed & Homogeneous Farm Optimizer
# ---------------------------------------------------------------------------


def _score_plan(plan: FarmLayoutPlan, objective: str) -> tuple[float, ...]:
    """Deterministic maximization key for ranking feasible farm layouts."""
    if objective == "throughput":
        return (
            plan.aggregate_nominal_tok_s,
            plan.bw_adjusted_concurrent_tok_s,
            plan.weighted_efficacy_tok_s,
            float(plan.used_vram_mib),
        )
    if objective == "bw_throughput":
        return (
            plan.bw_adjusted_concurrent_tok_s,
            plan.aggregate_nominal_tok_s,
            plan.weighted_efficacy_tok_s,
            float(plan.used_vram_mib),
        )
    if objective == "efficacy_throughput":
        return (
            plan.weighted_efficacy_tok_s,
            plan.aggregate_nominal_tok_s,
            float(plan.distinct_models),
            float(plan.used_vram_mib),
        )
    if objective == "diversity":
        return (
            float(plan.distinct_models),
            plan.weighted_efficacy_tok_s,
            plan.aggregate_nominal_tok_s,
            float(plan.used_vram_mib),
        )
    if objective == "utilization":
        return (
            float(plan.used_vram_mib),
            plan.weighted_efficacy_tok_s,
            plan.aggregate_nominal_tok_s,
            float(plan.distinct_models),
        )
    raise ValueError(f"Unknown objective '{objective}'. Valid: {', '.join(VALID_OBJECTIVES)}")


def search_optimal_layouts(
    hardware: HardwareProfile,
    profiles: Mapping[str, ModelProfile],
    *,
    candidate_models: Sequence[str] | None = None,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    parallel_slots: int = 1,
    flash_attn: bool = True,
    min_same_model_slots: int = DEFAULT_MIN_CONSENSUS_SLOTS,
    max_distinct_models: int = 3,
    objective: str = "throughput",
    top_k: int = 8,
    include_draft_models: bool = False,
    include_1t_models: bool = True,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
) -> list[FarmLayoutPlan]:
    """Exact bounded search over feasible homogeneous and mixed consensus layouts.

    Every returned layout is verified through `plan_mixed_layout`, guaranteeing:
      - `count >= min_same_model_slots` for every active model in the layout.
      - Exact per-GPU and aggregate VRAM feasibility with full reserved headroom.
    """
    if objective not in VALID_OBJECTIVES:
        raise ValueError(f"Unknown objective '{objective}'. Valid: {', '.join(VALID_OBJECTIVES)}")
    if min_same_model_slots < 1:
        raise ValueError(f"min_same_model_slots must be >= 1, got {min_same_model_slots}")
    if max_distinct_models < 1:
        raise ValueError(f"max_distinct_models must be >= 1, got {max_distinct_models}")

    if candidate_models is not None:
        slugs = [resolve_model_slug(m, profiles) for m in candidate_models]
    else:
        slugs = []
        for slug, m in sorted(profiles.items()):
            if m.is_draft_model and not include_draft_models:
                continue
            if m.is_nvme_partial_receipt and not include_1t_models:
                continue
            slugs.append(slug)

    # Filter strictly to models that can individually satisfy min_same_model_slots
    eligible: list[tuple[str, ModelProfile, InstanceMemoryBudget, int]] = []
    for slug in slugs:
        model = profiles[slug]
        max_slots, budget = max_feasible_slots_for_model(
            model,
            hardware,
            ctx_size=ctx_size,
            kv_dtype=kv_dtype,
            parallel_slots=parallel_slots,
            flash_attn=flash_attn,
        )
        if budget is not None and max_slots >= min_same_model_slots:
            eligible.append((slug, model, budget, max_slots))

    if not eligible:
        return []

    # Order largest VRAM first for fast pruning in branch-and-bound
    eligible.sort(key=lambda item: (-item[2].total_mib, item[0]))
    usable_total = hardware.usable_vram_mib

    # Enumerate maximal / near-maximal integer count vectors.
    # For huge cluster nodes (e.g. 8xMI325X where Qwen3-4B fits 200 slots),
    # keep search exact on single-node workstations and smartly prune dominated
    # intermediate step counts on massive clusters (using exact boundary values).
    candidate_vectors: list[dict[str, int]] = []
    max_vectors = 4000

    def _allowed_counts(max_c: int, rem_mib: int, unit_mib: int) -> list[int]:
        bound = min(max_c, rem_mib // unit_mib)
        if bound < min_same_model_slots:
            return [0]
        if bound <= 12:
            # Exhaustive exact enumeration for workstations / realistic counts
            return [0] + list(range(bound, min_same_model_slots - 1, -1))
        # Large HBM cluster: exact endpoints + multiples of gpu_count + half/quarter steps
        pts = {
            min_same_model_slots,
            bound,
            max(min_same_model_slots, bound - 1),
            max(min_same_model_slots, bound // 2),
            max(min_same_model_slots, bound // 4),
            max(min_same_model_slots, (3 * bound) // 4),
        }
        g = hardware.gpu_count
        if g > 1:
            for mult in range(g, bound + 1, g):
                if mult >= min_same_model_slots:
                    pts.add(mult)
        return [0] + sorted(pts, reverse=True)

    current: dict[str, int] = {}

    def _dfs(idx: int, rem_mib: int, active_models: int) -> None:
        if len(candidate_vectors) >= max_vectors:
            return
        if idx == len(eligible):
            if active_models > 0:
                # Prune strictly dominated non-maximal layouts where another slot of an
                # already-selected model trivially fits with zero fragmentation risk.
                can_bump = False
                for s_slug, _, s_budget, s_max in eligible:
                    if s_slug in current and current[s_slug] < s_max:
                        if s_budget.total_mib <= rem_mib and hardware.gpu_count == 1:
                            can_bump = True
                            break
                if not can_bump:
                    candidate_vectors.append(dict(current))
            return

        slug, _, budget, max_c = eligible[idx]
        if active_models >= max_distinct_models:
            _dfs(idx + 1, rem_mib, active_models)
            return

        for cnt in _allowed_counts(max_c, rem_mib, budget.total_mib):
            if cnt == 0:
                _dfs(idx + 1, rem_mib, active_models)
            else:
                current[slug] = cnt
                _dfs(idx + 1, rem_mib - cnt * budget.total_mib, active_models + 1)
                del current[slug]

    _dfs(0, usable_total, 0)

    # Always guarantee every eligible homogeneous max-feasible layout is evaluated
    seen_sigs: set[tuple[tuple[str, int], ...]] = {
        tuple(sorted(v.items())) for v in candidate_vectors
    }
    for slug, _, _, max_c in eligible:
        sig = ((slug, max_c),)
        if sig not in seen_sigs:
            candidate_vectors.append({slug: max_c})
            seen_sigs.add(sig)

    feasible_plans: list[FarmLayoutPlan] = []
    for vec in candidate_vectors:
        plan = plan_mixed_layout(
            vec,
            hardware,
            profiles,
            ctx_size=ctx_size,
            kv_dtype=kv_dtype,
            parallel_slots=parallel_slots,
            flash_attn=flash_attn,
            min_same_model_slots=min_same_model_slots,
            farm_base_port=farm_base_port,
        )
        if plan.feasible:
            feasible_plans.append(plan)

    feasible_plans.sort(
        key=lambda p: (_score_plan(p, objective), p.label()),
        reverse=True,
    )
    return feasible_plans[: max(1, top_k)]


def build_cross_hardware_matrix(
    profiles: Mapping[str, ModelProfile],
    *,
    hardware_ids: Sequence[str] | None = None,
    ctx_size: int | None = None,
    kv_dtype: str = "fp16",
    min_same_model_slots: int = DEFAULT_MIN_CONSENSUS_SLOTS,
) -> dict[str, Any]:
    """Build exact feasibility matrix across all target hardware presets."""
    hw_keys = list(hardware_ids) if hardware_ids is not None else list(HARDWARE_PRESETS.keys())
    matrix: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "min_same_model_slots": min_same_model_slots,
        "kv_dtype": kv_dtype,
        "ctx_size_override": ctx_size,
        "targets": {},
    }

    for hw_key in hw_keys:
        hw = resolve_hardware(hw_key)
        per_model: dict[str, Any] = {}
        for slug, model in sorted(profiles.items()):
            max_slots, budget = max_feasible_slots_for_model(
                model,
                hw,
                ctx_size=ctx_size,
                kv_dtype=kv_dtype,
            )
            consensus_ok = max_slots >= min_same_model_slots
            if budget is not None and max_slots > 0:
                tok_s, basis = estimate_single_slot_tok_s(model, hw, budget.tp_size)
                used_mib = budget.total_mib * max_slots
                # Exact BW-adjusted simultaneous ceiling for homogeneous max_slots
                slots_per_tp_group = max(1, hw.usable_per_gpu_mib // budget.per_gpu_mib)
                eff_bw_per_group = hw.mem_bandwidth_gb_s_per_gpu * budget.tp_size * EFFECTIVE_BW_EFFICIENCY
                active_gb_per_tok = max(0.01, model.active_bytes_per_tok_gib * 1.073741824)
                group_nom = tok_s * slots_per_tp_group
                group_dem = group_nom * active_gb_per_tok
                group_adj = group_nom * min(1.0, eff_bw_per_group / group_dem)
                bw_adj_total = round(group_adj * (hw.gpu_count // budget.tp_size), 2)
                per_model[slug] = {
                    "max_slots": max_slots,
                    "consensus_ready": consensus_ok,
                    "tp_size": budget.tp_size,
                    "per_slot_gib": mib_to_gib(budget.total_mib),
                    "total_used_gib": mib_to_gib(used_mib),
                    "total_headroom_gib": mib_to_gib(hw.total_vram_mib - used_mib),
                    "aggregate_nominal_tok_s": round(tok_s * max_slots, 2),
                    "bw_adjusted_concurrent_tok_s": bw_adj_total,
                    "throughput_basis": basis,
                }
            else:
                per_model[slug] = {
                    "max_slots": 0,
                    "consensus_ready": False,
                    "tp_size": None,
                    "per_slot_gib": None,
                    "total_used_gib": 0.0,
                    "total_headroom_gib": mib_to_gib(hw.total_vram_mib),
                    "aggregate_nominal_tok_s": 0.0,
                    "bw_adjusted_concurrent_tok_s": 0.0,
                    "throughput_basis": "none",
                }

        matrix["targets"][hw.hardware_id] = {
            "hardware": hw.to_dict(),
            "models": per_model,
        }

    return matrix


# ---------------------------------------------------------------------------
# Pay4Inference / `pay4vwork_network.py` Farm Catalog Exporter
# ---------------------------------------------------------------------------


def export_pay4vwork_farm_catalog(
    plan: FarmLayoutPlan,
    profiles: Mapping[str, ModelProfile],
    *,
    farm_base_port: int = DEFAULT_FARM_BASE_PORT,
) -> dict[str, Any]:
    """Export a zero-local-path farm catalog JSON directly compatible with `pay4vwork_network.py`.

    Emits top-level `vram_budget_gib`, `reserved_headroom_gib`, `farm_base_port`,
    `models` catalog entries, and `planned_slots` (Worker Peer A / Verifier Peer B
    / Tie-Breaker Peer C pairings + exact launch flag templates).
    """
    if not plan.feasible:
        raise ValueError(f"Cannot export catalog for infeasible layout: {plan.reason}")

    catalog_models: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()
    for inst in plan.instances:
        if inst.model_slug in seen_slugs:
            continue
        seen_slugs.add(inst.model_slug)
        model = profiles[inst.model_slug]
        budget_8k = compute_instance_memory_budget(
            model,
            ctx_size=8_192,
            kv_dtype=inst.budget.kv_dtype,
            parallel_slots=inst.budget.parallel_slots,
            flash_attn=inst.budget.flash_attn,
            tp_size=inst.budget.tp_size,
        )
        entry: dict[str, Any] = {
            "model_id": model.model_slug,
            "display_name": model.display_name,
            "lab": model.lab,
            "dialect": model.dialect,
            "gguf_path": f"<MODELS_DIR>/{model.model_slug}.gguf",
            "ctx_size": inst.budget.ctx_size,
            "kv_dtype": inst.budget.kv_dtype,
            "n_gpu_layers": 999,
            "vram_gib": mib_to_gib(inst.budget.total_mib, 2),
            "vram_gib_at_8k": mib_to_gib(budget_8k.total_mib, 2),
            "quant": model.quant,
            "decode_tok_s": round(inst.single_slot_tok_s, 2),
            "quote_sats": model.quote_sats,
            "bond_sats": model.bond_sats,
            "planned_count": plan.model_counts[model.model_slug],
            "tp_size": inst.budget.tp_size,
        }
        if model.weights_sha256:
            entry["model_weights_sha256"] = model.weights_sha256
        if model.chat_template_sha256:
            entry["chat_template_sha256"] = model.chat_template_sha256
        catalog_models.append(entry)

    planned_slots: list[dict[str, Any]] = []
    for inst in plan.instances:
        launch_args = [
            "--host", "127.0.0.1",
            "--port", str(inst.port),
            "-ngl", "999",
            "-c", str(inst.budget.ctx_size),
            "-np", str(inst.budget.parallel_slots),
            "--jinja",
        ]
        if inst.budget.flash_attn:
            launch_args.extend(["-fa", "on"])
        if inst.budget.kv_dtype in ("q8_0", "q4_0"):
            launch_args.extend(["-ctk", inst.budget.kv_dtype, "-ctv", inst.budget.kv_dtype])
        if inst.budget.tp_size > 1:
            launch_args.extend(["--tensor-parallel-size", str(inst.budget.tp_size)])

        planned_slots.append(
            {
                "instance_id": inst.instance_id,
                "model_id": inst.model_slug,
                "consensus_role": inst.consensus_role,
                "port": inst.port,
                "gpu_ids": list(inst.gpu_ids),
                "vram_gib": mib_to_gib(inst.budget.total_mib, 2),
                "launch_args": launch_args,
            }
        )

    return {
        "schema": SCHEMA_VERSION,
        "hardware_id": plan.hardware.hardware_id,
        "vram_budget_gib": mib_to_gib(plan.hardware.total_vram_mib, 2),
        "reserved_headroom_gib": mib_to_gib(plan.hardware.reserved_headroom_mib, 2),
        "farm_base_port": farm_base_port,
        "min_same_model_slots": plan.min_same_model_slots,
        "consensus_ready": plan.consensus_ready,
        "models": catalog_models,
        "planned_slots": planned_slots,
    }


# ---------------------------------------------------------------------------
# Human-Readable Rendering & CLI
# ---------------------------------------------------------------------------


def parse_mix_spec(spec: str) -> dict[str, int]:
    """Parse `model_a:2,model_b:2` mix specification into `{name: count}`."""
    result: dict[str, int] = {}
    for raw_part in spec.split(","):
        part = raw_part.strip()
        if not part:
            continue
        if ":" in part:
            name, cnt_str = part.rsplit(":", 1)
            cnt = int(cnt_str.strip())
        elif "x" in part.lower() and part.lower().rsplit("x", 1)[1].isdigit():
            name, cnt_str = part.rsplit("x", 1)
            cnt = int(cnt_str.strip())
        else:
            raise ValueError(
                f"Invalid mix entry '{part}'. Expected 'model_slug:count', e.g. 'inkling-iq4:2,qwen35-9b:2'."
            )
        name = name.strip()
        if not name or cnt <= 0:
            raise ValueError(f"Invalid mix entry '{part}': model name non-empty and count > 0 required.")
        result[name] = result.get(name, 0) + cnt
    if not result:
        raise ValueError("Empty mix specification.")
    return result


def format_plan_text(plan: FarmLayoutPlan) -> str:
    """Render a crisp plain-text summary of a FarmLayoutPlan."""
    hw = plan.hardware
    lines = [
        f"Hardware : {hw.display_name} ({hw.hardware_id})",
        (
            f"Memory   : {mib_to_gib(hw.total_vram_mib, 2)} GiB total | "
            f"{mib_to_gib(hw.reserved_headroom_mib, 2)} GiB reserved headroom | "
            f"{mib_to_gib(hw.usable_vram_mib, 2)} GiB usable "
            f"({hw.gpu_count} GPU{'s' if hw.gpu_count > 1 else ''})"
        ),
        f"Layout   : {plan.label()}",
        (
            f"Status   : {'FEASIBLE' if plan.feasible else 'INFEASIBLE'} ({plan.reason}) | "
            f"consensus_ready={plan.consensus_ready} (min_slots={plan.min_same_model_slots})"
        ),
    ]
    if plan.feasible:
        lines.extend(
            [
                (
                    f"VRAM Use : {mib_to_gib(plan.used_vram_mib, 2)} GiB used "
                    f"(KV={mib_to_gib(plan.total_kv_mib, 2)} GiB) | "
                    f"{mib_to_gib(plan.total_headroom_mib, 2)} GiB total headroom | "
                    f"{mib_to_gib(plan.free_usable_mib, 2)} GiB usable slack "
                    f"({plan.utilization_of_usable_pct:.1f}% of usable)"
                ),
                (
                    f"Decode   : {plan.aggregate_nominal_tok_s:.2f} tok/s nominal aggregate | "
                    f"{plan.bw_adjusted_concurrent_tok_s:.2f} tok/s BW-adjusted simultaneous "
                    f"[{plan.throughput_basis}]"
                ),
                "Slots    :",
            ]
        )
        for inst in plan.instances:
            lines.append(
                f"  - {inst.instance_id:38s} role={inst.consensus_role:17s} "
                f"port={inst.port} gpus={list(inst.gpu_ids)} "
                f"vram={mib_to_gib(inst.budget.total_mib, 2):6.2f} GiB "
                f"(kv={inst.budget.kv_total_mib:4d} MiB @ {inst.budget.ctx_size}/{inst.budget.kv_dtype}) "
                f"~{inst.single_slot_tok_s:.2f} tok/s"
            )
    for diag in plan.diagnostics:
        lines.append(f"Note     : {diag}")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=(
            "Exact Unified-Memory / VRAM Multi-Instance Consensus Farm Bin-Packer "
            "(pure Python stdlib, calibrated to 9-model Radeon 8060S receipts)."
        )
    )
    p.add_argument(
        "--hardware",
        default="radeon-8060s-vulkan",
        help="Target hardware preset or alias (default: radeon-8060s-vulkan).",
    )
    p.add_argument("--vram-gib", type=float, default=None, help="Override total VRAM in GiB.")
    p.add_argument("--headroom-gib", type=float, default=None, help="Override reserved headroom in GiB.")
    p.add_argument("--gpus", type=int, default=None, help="Override GPU count.")
    p.add_argument("--leaderboard", default=None, help="Optional path to LOCAL-EFFICACY-LEADERBOARD.json.")
    p.add_argument("--no-auto-leaderboard", action="store_true", help="Use built-in verified profiles only.")
    p.add_argument("--ctx-size", type=int, default=None, help="Override per-slot context window tokens.")
    p.add_argument(
        "--kv-dtype",
        choices=tuple(KV_DTYPE_RATIOS.keys()),
        default="fp16",
        help="KV cache precision (default: fp16).",
    )
    p.add_argument("--parallel-slots", type=int, default=1, help="Parallel slots (-np) per server (default: 1).")
    p.add_argument("--no-flash-attn", action="store_true", help="Disable flash attention (adds compute scratch).")
    p.add_argument(
        "--min-slots",
        type=int,
        default=DEFAULT_MIN_CONSENSUS_SLOTS,
        help="Minimum same-model slots required for consensus (default: 2).",
    )
    p.add_argument("--tp-size", type=int, default=None, help="Optional explicit tensor-parallel size.")
    p.add_argument("--base-port", type=int, default=DEFAULT_FARM_BASE_PORT, help="Starting port (default: 8081).")

    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--list-hardware", action="store_true", help="List all built-in hardware presets.")
    mode.add_argument("--list-models", action="store_true", help="List all loaded 9-model receipts & KV specs.")
    mode.add_argument("--plan-model", default=None, help="Plan homogeneous consensus farm for a single model.")
    mode.add_argument("--plan-mix", default=None, help="Plan explicit mixed layout, e.g. 'inkling-iq4:2,qwen35-9b:2'.")
    mode.add_argument("--optimize", action="store_true", help="Search globally optimal homogeneous & mixed layouts.")
    mode.add_argument("--matrix", action="store_true", help="Print cross-hardware consensus feasibility matrix.")

    p.add_argument("--count", type=int, default=None, help="Explicit instance count for --plan-model.")
    p.add_argument(
        "--objective",
        choices=VALID_OBJECTIVES,
        default="throughput",
        help="Optimization objective for --optimize (default: throughput).",
    )
    p.add_argument("--max-models", type=int, default=3, help="Max distinct models for --optimize (default: 3).")
    p.add_argument("--top-k", type=int, default=5, help="Number of ranked layouts for --optimize (default: 5).")
    p.add_argument("--export-catalog", action="store_true", help="Export pay4vwork-compatible farm catalog JSON.")
    p.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    profiles, lb_meta = load_model_profiles(
        leaderboard_path=args.leaderboard,
        auto_discover=not args.no_auto_leaderboard,
    )
    flash_attn = not args.no_flash_attn

    if args.list_hardware:
        payload = {
            "schema": SCHEMA_VERSION,
            "hardware_presets": [hw.to_dict() for hw in HARDWARE_PRESETS.values()],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            for hw in HARDWARE_PRESETS.values():
                print(
                    f"{hw.hardware_id:22s} | {hw.gpu_count}x{mib_to_gib(hw.vram_per_gpu_mib, 1):5.1f} GiB "
                    f"(usable {mib_to_gib(hw.usable_vram_mib, 1):6.1f} GiB, "
                    f"BW {hw.mem_bandwidth_gb_s_total:7.1f} GB/s) | {hw.display_name}"
                )
        return 0

    if args.list_models:
        payload = {
            "schema": SCHEMA_VERSION,
            "leaderboard": lb_meta,
            "models": [m.to_summary_dict() for m in profiles.values()],
        }
        if args.json:
            print(json.dumps(payload, indent=2))
        else:
            print(f"Loaded {len(profiles)} models (leaderboard_loaded={lb_meta['leaderboard_loaded']}):")
            for m in profiles.values():
                print(
                    f"  {m.model_slug:32s} | {m.quant:6s} | "
                    f"meas={mib_to_gib(m.measured_vram_mib, 2):6.2f} GiB @ {m.measured_ctx_size:5d} | "
                    f"kv={float(m.full_kv_kib_per_token_fp16):5.1f} KiB/tok | "
                    f"{m.decode_tok_s_8060s:6.2f} tok/s | {m.source}"
                )
        return 0

    if args.matrix:
        mat = build_cross_hardware_matrix(
            profiles,
            ctx_size=args.ctx_size,
            kv_dtype=args.kv_dtype,
            min_same_model_slots=args.min_slots,
        )
        if args.json:
            print(json.dumps(mat, indent=2))
        else:
            for hw_id, info in mat["targets"].items():
                hw_d = info["hardware"]
                print(
                    f"\n=== {hw_d['display_name']} "
                    f"(usable {hw_d['usable_vram_gib']:.2f} / {hw_d['total_vram_gib']:.2f} GiB) ==="
                )
                for slug, ms in info["models"].items():
                    tag = "CONSENSUS_OK" if ms["consensus_ready"] else "NO_QUORUM"
                    print(
                        f"  {slug:32s} | max={ms['max_slots']:3d} | {tag:12s} | "
                        f"used={ms['total_used_gib']:7.2f} GiB | "
                        f"nom={ms['aggregate_nominal_tok_s']:7.2f} | "
                        f"bw={ms['bw_adjusted_concurrent_tok_s']:7.2f} tok/s"
                    )
        return 0

    hw = resolve_hardware(
        args.hardware,
        vram_gib=args.vram_gib,
        headroom_gib=args.headroom_gib,
        gpus=args.gpus,
    )

    if args.plan_model is not None:
        plan = plan_homogeneous_layout(
            args.plan_model,
            hw,
            profiles,
            count=args.count,
            ctx_size=args.ctx_size,
            kv_dtype=args.kv_dtype,
            parallel_slots=args.parallel_slots,
            flash_attn=flash_attn,
            min_same_model_slots=args.min_slots,
            explicit_tp=args.tp_size,
            farm_base_port=args.base_port,
        )
        if args.export_catalog:
            if not plan.feasible:
                print(json.dumps(plan.to_dict(), indent=2), file=sys.stderr)
                return 1
            print(json.dumps(export_pay4vwork_farm_catalog(plan, profiles, farm_base_port=args.base_port), indent=2))
            return 0
        if args.json:
            print(json.dumps(plan.to_dict(), indent=2))
        else:
            print(format_plan_text(plan))
        return 0 if plan.feasible else 1

    if args.plan_mix is not None:
        counts = parse_mix_spec(args.plan_mix)
        plan = plan_mixed_layout(
            counts,
            hw,
            profiles,
            ctx_size=args.ctx_size,
            kv_dtype=args.kv_dtype,
            parallel_slots=args.parallel_slots,
            flash_attn=flash_attn,
            min_same_model_slots=args.min_slots,
            farm_base_port=args.base_port,
        )
        if args.export_catalog:
            if not plan.feasible:
                print(json.dumps(plan.to_dict(), indent=2), file=sys.stderr)
                return 1
            print(json.dumps(export_pay4vwork_farm_catalog(plan, profiles, farm_base_port=args.base_port), indent=2))
            return 0
        if args.json:
            print(json.dumps(plan.to_dict(), indent=2))
        else:
            print(format_plan_text(plan))
        return 0 if plan.feasible else 1

    # Default or --optimize: search top-K optimal layouts
    plans = search_optimal_layouts(
        hw,
        profiles,
        ctx_size=args.ctx_size,
        kv_dtype=args.kv_dtype,
        parallel_slots=args.parallel_slots,
        flash_attn=flash_attn,
        min_same_model_slots=args.min_slots,
        max_distinct_models=args.max_models,
        objective=args.objective,
        top_k=args.top_k,
        farm_base_port=args.base_port,
    )
    if args.export_catalog:
        if not plans:
            print(json.dumps({"feasible": False, "reason": "no_feasible_consensus_layout"}, indent=2), file=sys.stderr)
            return 1
        print(json.dumps(export_pay4vwork_farm_catalog(plans[0], profiles, farm_base_port=args.base_port), indent=2))
        return 0

    if args.json:
        print(
            json.dumps(
                {
                    "schema": SCHEMA_VERSION,
                    "hardware": hw.to_dict(),
                    "objective": args.objective,
                    "min_same_model_slots": args.min_slots,
                    "leaderboard": lb_meta,
                    "layouts": [p.to_dict() for p in plans],
                },
                indent=2,
            )
        )
    else:
        if not plans:
            print(f"No feasible consensus layout found on {hw.display_name} (min_slots={args.min_slots}).")
            return 1
        print(
            f"Top {len(plans)} consensus layouts on {hw.display_name} "
            f"(objective={args.objective}, min_slots={args.min_slots}, kv={args.kv_dtype}):"
        )
        for rank, plan in enumerate(plans, start=1):
            print(f"\n--- #{rank}: {plan.label()} ---")
            print(format_plan_text(plan))
    return 0 if plans else 1


if __name__ == "__main__":
    raise SystemExit(main())
