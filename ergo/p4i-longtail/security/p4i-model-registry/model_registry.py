#!/usr/bin/env python3
"""Canonical 15-Model Multi-Lab Fingerprint Registry for `p4i/v2` Verification.

Pure Python 3 standard library module defining and validating the canonical
15-model, 6-lab `staccs/*` Hugging Face Qwencoin model registry for
Same-As-Advertised (`p4i/v2`) verifiable inference.

Every registered model is pinned to:
  - Unified circuits shard `model-qwencoin-circuits.safetensors`
    SHA-256 `140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da`
    (`252` unquantized tensors: `164` `sha256.*`, `72` `qwork.v1.*`,
    `16` `qwencoin.aichat_fyi.*`)
  - Universe-60 mid-thought tool surface (`60` tools / `261` atomic actions:
    `50` aichat.fyi tools covering `145` atomic actions + `10` birth-image
    tools covering `116` atomic actions)
  - Exact model weight fingerprints, Universe-60 chat-template SHA-256 hashes,
    canonical `decoding_spec` defaults (including `reasoning_budget: 512` for
    `staccs/Qwen3.6-35B-A3B-Qwencoin`), exact-integer cross-hardware
    `eps_tie_mn` milli-nat tolerances (`1000 = 1.0 nat`), and verified
    Radeon 8060S UAT VRAM/throughput footprints.

Verification Scope Notice (Anti-Hype Candor):
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return.
  Fingerprints bind model weights, chat templates, decoding parameters, and
  circuit shard hashes for independent same-model re-execution under `p4i/v2`.
  Explicit non-claims: a valid QWork hash proves the work-function output, not
  which GPU ran chat; valid signatures do not prove distinct human operators;
  public addresses do not prove real-world identity; and registry matching does
  not claim remote hardware or TEE attestation.
"""

from __future__ import annotations

import argparse
import copy
import dataclasses
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

SCHEMA_ID = "p4i-model-registry/2"
SCHEMA_VERSION = "2.0.0"
PROTOCOL_VERSION = "p4i/v2"
REGISTRY_ID = "p4i-canonical-15-model-multi-lab-registry"
UPDATED_UTC = "2026-12-02T01:45:00Z"

DEFAULT_REGISTRY_PATH = Path(__file__).resolve().parent / "P4I-MODEL-REGISTRY.json"

# Canonical pinned circuit shard & Universe-60 constants
CANONICAL_CIRCUITS_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_CIRCUITS_SHARD_SHA256 = (
    "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
)
CANONICAL_CIRCUITS_SHARD_SHORT = "140d1f59...a4da"
CANONICAL_CIRCUITS_SHARD_BYTES = 529_619_912
CANONICAL_CIRCUITS_TENSOR_COUNT = 252
CANONICAL_SHA256_TENSOR_COUNT = 164
CANONICAL_QWORK_TENSOR_COUNT = 72
CANONICAL_AICHAT_TENSOR_COUNT = 16

CANONICAL_QWORK_BIN_SHA256 = (
    "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
)
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"
CANONICAL_SHA256_PLAN_SHA256 = (
    "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
)
CANONICAL_AICHAT_TABLES_SHA256 = (
    "619e8aae40cf04e0981f79d5f067d61084fc49ea8efa3ed04bdb03ea1aed556a"
)
CANONICAL_BIRTH_IMAGE_CATALOG_SHA256 = (
    "9dde3b0b6fc95beb14c3f0b4bfb6925b46abe714af7a4535f380601d349334ad"
)
CANONICAL_BIRTH_IMAGE_RUNTIME_SHA256 = (
    "7224cec204ecd701f23947890d5a3318f878ad9eec693049f06703bb58485d67"
)

CANONICAL_UNIVERSE_PROFILE = "universe60"
CANONICAL_UNIVERSE_TOOLS = 60
CANONICAL_AICHAT_TOOLS = 50
CANONICAL_BIRTH_IMAGE_TOOLS = 10
CANONICAL_UNIVERSE_ATOMIC_ACTIONS = 261
CANONICAL_AICHAT_ATOMIC_ACTIONS = 145
CANONICAL_BIRTH_IMAGE_ATOMIC_ACTIONS = 116

# Exact multi-lab inventory invariants (6 labs, 15 live staccs/* HF models)
EXPECTED_LAB_COUNTS: dict[str, int] = {
    "Amazon Ergo": 4,
    "Inkling": 2,
    "Qwen": 6,
    "DeepSeek": 1,
    "GLM": 1,
    "OpenAI": 1,
}
CANONICAL_LABS: tuple[str, ...] = tuple(EXPECTED_LAB_COUNTS.keys())
EXPECTED_MODEL_COUNT = 15

# Exact-integer milli-nat (`1000 = 1.0 nat`) & basis-point (`10000 = 100%`) bounds
DEFAULT_EPS_TIE_MN = 250
DEFAULT_MIN_MATCH_BPS = 9_500
MAX_ALLOWED_EPS_TIE_MN = 500  # Hard security ceiling against tolerance inflation
MIN_ALLOWED_MIN_MATCH_BPS = 9_000
MAX_ALLOWED_MIN_MATCH_BPS = 10_000

# Verified Radeon 8060S UAT host constants (from LOCAL-EFFICACY-LEADERBOARD.json)
UAT_GPU_NAME = "AMD Radeon(TM) 8060S Graphics (gfx1151)"
UAT_VRAM_WIN_HIP_GIB = 78.19
UAT_VRAM_VULKAN_WSL2_ROCM_GIB = 102.9
UAT_DEFAULT_HEADROOM_GIB = 20.0

HF_COLLECTION_URL = (
    "https://huggingface.co/collections/staccs/"
    "qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53"
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX40_RE = re.compile(r"^[0-9a-f]{40}$")


# ---------------------------------------------------------------------------
# Deterministic Helpers & Fingerprinting
# ---------------------------------------------------------------------------


def _require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no bool/float), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def is_valid_sha256_hex(value: Any) -> bool:
    """Return True if value is a strict 64-char lowercase hexadecimal SHA-256."""
    return isinstance(value, str) and bool(_HEX64_RE.match(value))


def is_valid_git_oid(value: Any) -> bool:
    """Return True if value is a strict 40-char lowercase hexadecimal Git commit OID."""
    return isinstance(value, str) and bool(_HEX40_RE.match(value))


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize any JSON-compatible object to deterministic UTF-8 bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Compute lowercase hexadecimal SHA-256 digest."""
    return hashlib.sha256(data).hexdigest()


def compute_hf_weights_pin_sha256(
    upstream_repo: str,
    upstream_sha: str,
    model_index_sha256: str,
) -> str:
    """Compute canonical 64-hex weight commitment for multi-shard HF safetensors models.

    Binds the untouched upstream HF repository (`base_weights_modified_bits == 0`),
    its exact 40-hex Git commit OID (which Merkle-commits to every LFS shard's
    SHA-256 via Git tree hashes), and the exact SHA-256 of
    `model.safetensors.index.json`.
    """
    repo = str(upstream_repo or "").strip()
    commit = str(upstream_sha or "").strip().lower()
    idx_sha = str(model_index_sha256 or "").strip().lower()
    if not repo:
        raise ValueError("upstream_repo must be non-empty")
    if not is_valid_git_oid(commit):
        raise ValueError(f"upstream_sha must be 40-hex Git OID, got {commit!r}")
    if not is_valid_sha256_hex(idx_sha):
        raise ValueError(f"model_index_sha256 must be 64-hex SHA-256, got {idx_sha!r}")
    payload = f"p4i/v2/hf-weights-pin|{repo}|{commit}|{idx_sha}".encode("utf-8")
    return sha256_hex(payload)


def compute_entry_fingerprint_sha256(entry: Mapping[str, Any]) -> str:
    """Compute canonical tamper-evident SHA-256 binding a model registry entry."""
    fp = entry.get("fingerprints") if isinstance(entry.get("fingerprints"), Mapping) else {}
    quant = entry.get("quantization") if isinstance(entry.get("quantization"), Mapping) else {}
    dspec = entry.get("decoding_spec") if isinstance(entry.get("decoding_spec"), Mapping) else {}
    tol = (
        entry.get("verification_tolerances")
        if isinstance(entry.get("verification_tolerances"), Mapping)
        else {}
    )
    core = {
        "model_id": entry.get("model_id"),
        "repo_id": entry.get("repo_id"),
        "lab": entry.get("lab"),
        "hf_head_sha": entry.get("hf_head_sha"),
        "is_speculative_draft": bool(entry.get("is_speculative_draft", False)),
        "canonical_format": quant.get("canonical_format"),
        "model_weights_sha256": fp.get("model_weights_sha256"),
        "weights_fingerprint_basis": fp.get("weights_fingerprint_basis"),
        "chat_template_sha256": fp.get("chat_template_sha256"),
        "circuits_shard_sha256": fp.get("circuits_shard_sha256"),
        "circuits_tensor_count": fp.get("circuits_tensor_count"),
        "universe_tools": fp.get("universe_tools"),
        "universe_atomic_actions": fp.get("universe_atomic_actions"),
        "decoding_spec": {
            "temperature": dspec.get("temperature"),
            "top_k": dspec.get("top_k"),
            "top_p_bps": dspec.get("top_p_bps"),
            "seed": dspec.get("seed"),
            "max_tokens": dspec.get("max_tokens"),
            "ctx_size": dspec.get("ctx_size"),
            "reasoning": dspec.get("reasoning"),
            "reasoning_budget": dspec.get("reasoning_budget"),
            "reasoning_effort": dspec.get("reasoning_effort"),
            "reasoning_format": dspec.get("reasoning_format"),
            "deterministic_greedy": dspec.get("deterministic_greedy"),
            "tool_mode": dspec.get("tool_mode"),
        },
        "eps_tie_mn": tol.get("eps_tie_mn"),
        "same_hardware_eps_tie_mn": tol.get("same_hardware_eps_tie_mn"),
        "min_match_bps": tol.get("min_match_bps"),
    }
    return sha256_hex(b"p4i/v2/registry-entry|" + canonical_json_bytes(core))


def compute_registry_merkle_root(models: Sequence[Mapping[str, Any]]) -> str:
    """Compute binary Merkle root over sorted canonical entry fingerprints."""
    if not models:
        return sha256_hex(b"p4i/v2/registry-empty")
    ordered = sorted(models, key=lambda m: str(m.get("repo_id") or ""))
    level: list[bytes] = [
        hashlib.sha256(
            b"p4i/v2/registry-leaf|" + compute_entry_fingerprint_sha256(m).encode("ascii")
        ).digest()
        for m in ordered
    ]
    while len(level) > 1:
        nxt: list[bytes] = []
        for idx in range(0, len(level), 2):
            left = level[idx]
            right = level[idx + 1] if (idx + 1) < len(level) else left
            nxt.append(hashlib.sha256(b"p4i/v2/registry-node|" + left + right).digest())
        level = nxt
    return level[0].hex()


# ---------------------------------------------------------------------------
# Canonical 15-Model Multi-Lab Seed Builder
# ---------------------------------------------------------------------------


def _build_tolerances(
    *,
    eps_tie_mn: int,
    same_hardware_eps_tie_mn: int,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    rationale: str,
) -> dict[str, Any]:
    _require_exact_int(eps_tie_mn, "eps_tie_mn", minimum=1)
    _require_exact_int(same_hardware_eps_tie_mn, "same_hardware_eps_tie_mn", minimum=1)
    _require_exact_int(min_match_bps, "min_match_bps", minimum=MIN_ALLOWED_MIN_MATCH_BPS)
    if same_hardware_eps_tie_mn > eps_tie_mn:
        raise ValueError("same_hardware_eps_tie_mn cannot exceed eps_tie_mn")
    if eps_tie_mn > MAX_ALLOWED_EPS_TIE_MN:
        raise ValueError(f"eps_tie_mn {eps_tie_mn} exceeds ceiling {MAX_ALLOWED_EPS_TIE_MN}")
    cross_backend_same_vendor = max(same_hardware_eps_tie_mn, (eps_tie_mn + same_hardware_eps_tie_mn) // 2)
    cpu_vs_gpu = min(MAX_ALLOWED_EPS_TIE_MN, eps_tie_mn + 50)
    return {
        "eps_tie_units": "milli_nats",
        "eps_tie_mn": eps_tie_mn,
        "same_hardware_eps_tie_mn": same_hardware_eps_tie_mn,
        "min_match_bps": min_match_bps,
        "hardware_profiles_eps_tie_mn": {
            "same_backend_same_gpu": same_hardware_eps_tie_mn,
            "cross_backend_same_vendor": cross_backend_same_vendor,
            "cross_vendor_gpu": eps_tie_mn,
            "cpu_vs_gpu": cpu_vs_gpu,
        },
        "rationale": rationale,
    }


def _compute_slots_8060s(vram_gib: float | None, fits_single_8060s: bool) -> int:
    if not fits_single_8060s or vram_gib is None or vram_gib <= 0:
        return 0
    usable_gib = UAT_VRAM_VULKAN_WSL2_ROCM_GIB - UAT_DEFAULT_HEADROOM_GIB  # 82.9 GiB
    if vram_gib > usable_gib:
        return 0
    # Use integer milligibibytes to avoid floating boundary drift
    usable_mgib = int(round(usable_gib * 1000))
    model_mgib = int(round(vram_gib * 1000))
    return usable_mgib // model_mgib


def _make_model_entry(
    *,
    model_id: str,
    repo_id: str,
    display_name: str,
    lab: str,
    lab_slug: str,
    role: str,
    hf_head_sha: str,
    upstream_repo: str,
    upstream_sha: str | None,
    architecture: dict[str, Any],
    quantization: dict[str, Any],
    model_weights_sha256: str,
    weights_fingerprint_basis: str,
    model_index_sha256: str | None,
    merged_index_sha256: str | None,
    config_sha256: str | None,
    chat_template_sha256: str,
    chat_template_source: str,
    license_spdx: str,
    license_name: str,
    license_sha256: str | None,
    tool_calling: dict[str, Any],
    decoding_spec: dict[str, Any],
    tolerances: dict[str, Any],
    hardware_footprint: dict[str, Any],
    flagship: bool = False,
    is_speculative_draft: bool = False,
    speculative_draft_repo: str | None = None,
    speculative_target_repos: list[str] | None = None,
    chat_template_inherited: bool = False,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "model_id": model_id,
        "repo_id": repo_id,
        "repo_url": f"https://huggingface.co/{repo_id}",
        "display_name": display_name,
        "lab": lab,
        "lab_slug": lab_slug,
        "role": role,
        "flagship": flagship,
        "status": "live",
        "is_speculative_draft": is_speculative_draft,
        "speculative_draft_repo": speculative_draft_repo,
        "speculative_target_repos": list(speculative_target_repos or []),
        "hf_head_sha": hf_head_sha,
        "upstream": {
            "repo_id": upstream_repo,
            "commit_sha": upstream_sha,
        },
        "architecture": architecture,
        "quantization": quantization,
        "fingerprints": {
            "model_weights_sha256": model_weights_sha256,
            "weights_fingerprint_basis": weights_fingerprint_basis,
            "model_index_sha256": model_index_sha256,
            "merged_index_sha256": merged_index_sha256,
            "config_sha256": config_sha256,
            "chat_template_sha256": chat_template_sha256,
            "chat_template_source": chat_template_source,
            "chat_template_inherited": chat_template_inherited,
            "chat_template_minja_u_escapes": 0,
            "circuits_shard_filename": CANONICAL_CIRCUITS_SHARD_FILENAME,
            "circuits_shard_sha256": CANONICAL_CIRCUITS_SHARD_SHA256,
            "circuits_shard_bytes": CANONICAL_CIRCUITS_SHARD_BYTES,
            "circuits_tensor_count": CANONICAL_CIRCUITS_TENSOR_COUNT,
            "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            "universe_tools": CANONICAL_UNIVERSE_TOOLS,
            "universe_atomic_actions": CANONICAL_UNIVERSE_ATOMIC_ACTIONS,
            "license_spdx": license_spdx,
            "license_name": license_name,
            "license_sha256": license_sha256,
        },
        "tool_calling": tool_calling,
        "decoding_spec": decoding_spec,
        "verification_tolerances": tolerances,
        "hardware_footprint": hardware_footprint,
    }
    entry["fingerprints"]["entry_fingerprint_sha256"] = compute_entry_fingerprint_sha256(entry)
    return entry


def build_canonical_registry_dict() -> dict[str, Any]:
    """Construct the exact canonical 15-model, 6-lab `P4I-MODEL-REGISTRY.json` structure."""
    ergo_template_sha = "038297b260a0170c372c000caae5c8b10e7acf4355e8784bb86a45c2757ff251"
    ergo_license_sha = "8d5d4e7df1df6709a71c014875ea1b773ca4f896ac485f1c82ea2a26f7354fb9"
    inkling_template_sha = "3946b1c71cd343a971a5221c36930f7b1c22eba1c58d1db94e3f941e36f69876"

    models: list[dict[str, Any]] = [
        # ------------------------------------------------------------------
        # Lab 1: Amazon Ergo (4 models)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="ergo-mxfp8-qwencoin",
            repo_id="staccs/Ergo-mxfp8-Qwencoin",
            display_name="Amazon Ergo MXFP8 Qwencoin (1.1T/55B MoE)",
            lab="Amazon Ergo",
            lab_slug="amazon-ergo",
            role="flagship_frontier_mind",
            flagship=True,
            speculative_draft_repo="staccs/Ergo-dspark-Qwencoin",
            hf_head_sha="8802ce03a6d332d9520f05d41cd853ab5dbdc489",
            upstream_repo="Amazon-FMR/Ergo-mxfp8",
            upstream_sha="badd2eca7a6b08fac13d11766c3b207084f7737c",
            architecture={
                "class_name": "ErgoForCausalLM",
                "model_type": "ergo",
                "is_moe": True,
                "params_total_b": 1100.0,
                "params_active_b": 55.0,
                "num_hidden_layers": 64,
                "num_experts": 256,
                "num_experts_per_tok": 8,
                "shared_experts": 1,
                "max_context_tokens": 1_048_576,
            },
            quantization={
                "canonical_format": "MXFP8",
                "precision_label": "OCP MXFP8 (E4M3FN+E8M0 block-32) + Unquantized F32/I32/I16 Circuits",
                "base_shards": 65,
                "base_tensors": 1275,
                "merged_tensors": 1527,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Amazon-FMR/Ergo-mxfp8",
                "badd2eca7a6b08fac13d11766c3b207084f7737c",
                "46033272c18a491d26d25116baa7d67aea4134af60f858fbb71d95f8cea41074",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="46033272c18a491d26d25116baa7d67aea4134af60f858fbb71d95f8cea41074",
            merged_index_sha256="358c0f7bb3a89995a2f099a4923d8e755ab533c8ebd0f2541a01f8420119378b",
            config_sha256="9049db7767c02d7fb665ce143d3df75c78ae33380010c5d00d11aa64f0553d70",
            chat_template_sha256=ergo_template_sha,
            chat_template_source="chat_template.jinja",
            license_spdx="NOASSERTION",
            license_name="amazon-ergo-open-weight-license",
            license_sha256=ergo_license_sha,
            tool_calling={
                "dialect": "ergo_ctrl3_ctrl4",
                "syntax": "<ctrl3>{\"name\":\"<tool>\",\"arguments\":{...}}<ctrl4>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Canonical greedy vLLM/SGLang profile; full 64-layer inference requires multi-GPU MXFP8 cluster.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=300,
                same_hardware_eps_tie_mn=50,
                rationale="MXFP8 block-32 256-expert MoE cross-vendor FP8 kernel variance (H100/H200/B200/MI325X).",
            ),
            hardware_footprint={
                "uat_status": "real_weight_hip_nvme_partial_receipt",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "native-win-hip-gfx1151 + nvme-mmap",
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": 6.352,
                "uat_vram_mib": 6504,
                "uat_decode_tok_s": 0.0946,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": 0.0149,
                "disk_gb": 1170.0,
                "partial_uat_disk_gb": 18.301,
                "full_model_vram_min_gib": 1400.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(1400.0, False),
                "scope_note": "Radeon 8060S measured real HF Shard 3 NVMe+HIP side-by-side vs MXFP4 (cos=0.999844, router top-8 match); full 64-layer chat requires all 65 shards on a multi-GPU cluster.",
            },
        ),
        _make_model_entry(
            model_id="ergo-qwencoin",
            repo_id="staccs/Ergo-Qwencoin",
            display_name="Amazon Ergo MXFP4 Qwencoin (1.1T/55B MoE)",
            lab="Amazon Ergo",
            lab_slug="amazon-ergo",
            role="compact_frontier_mind",
            speculative_draft_repo="staccs/Ergo-dspark-Qwencoin",
            hf_head_sha="6a525666f17b62b436ecb2042415233011871854",
            upstream_repo="Amazon-FMR/Ergo",
            upstream_sha="5700ec7df58ec686f71aff5705e640c03aa530f9",
            architecture={
                "class_name": "ErgoForCausalLM",
                "model_type": "ergo",
                "is_moe": True,
                "params_total_b": 1100.0,
                "params_active_b": 55.0,
                "num_hidden_layers": 64,
                "num_experts": 256,
                "num_experts_per_tok": 8,
                "shared_experts": 1,
                "max_context_tokens": 1_048_576,
            },
            quantization={
                "canonical_format": "MXFP4",
                "precision_label": "OCP MXFP4 (E2M1+E8M0 block-32) + Unquantized F32/I32/I16 Circuits",
                "base_shards": 65,
                "base_tensors": 1275,
                "merged_tensors": 1527,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Amazon-FMR/Ergo",
                "5700ec7df58ec686f71aff5705e640c03aa530f9",
                "0765a4df079ca7441a5663f8a9e3949aa51041e1d5f063ae6da95a5d73a500ba",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="0765a4df079ca7441a5663f8a9e3949aa51041e1d5f063ae6da95a5d73a500ba",
            merged_index_sha256="a6d9ea8fab56c9fbf1d91e7533316cc816f7bc137791f02a92506d93eb5ddd0b",
            config_sha256="09a1c77ae4fb3c6045eed4d7f954968b2a01eddbd14b9e56e5407b26e588359b",
            chat_template_sha256=ergo_template_sha,
            chat_template_source="chat_template.jinja",
            license_spdx="NOASSERTION",
            license_name="amazon-ergo-open-weight-license",
            license_sha256=ergo_license_sha,
            tool_calling={
                "dialect": "ergo_ctrl3_ctrl4",
                "syntax": "<ctrl3>{\"name\":\"<tool>\",\"arguments\":{...}}<ctrl4>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Canonical greedy vLLM/SGLang profile for MXFP4 1.1T frontier cluster.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=350,
                same_hardware_eps_tie_mn=50,
                rationale="MXFP4 E2M1 block-32 4-bit MoE dequantization variance across GPU architectures.",
            ),
            hardware_footprint={
                "uat_status": "real_weight_hip_nvme_partial_receipt",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "native-win-hip-gfx1151 + nvme-mmap",
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": 6.352,
                "uat_vram_mib": 6504,
                "uat_decode_tok_s": 0.1102,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": 0.0173,
                "disk_gb": 626.0,
                "partial_uat_disk_gb": 24.008,
                "full_model_vram_min_gib": 700.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(700.0, False),
                "scope_note": "Radeon 8060S measured real HF Shards 1-3 NVMe+HIP (24.0 GB of 626 GB); full 64-layer chat requires all 65 shards.",
            },
        ),
        _make_model_entry(
            model_id="ergo-bf16-qwencoin",
            repo_id="staccs/Ergo-bf16-Qwencoin",
            display_name="Amazon Ergo BF16 Qwencoin (1.1T/55B MoE)",
            lab="Amazon Ergo",
            lab_slug="amazon-ergo",
            role="full_precision_frontier_mind",
            speculative_draft_repo="staccs/Ergo-dspark-Qwencoin",
            hf_head_sha="5cfbdc9c8caa10ee4fda6c8ce5045a7224d71e66",
            upstream_repo="Amazon-FMR/Ergo-bf16",
            upstream_sha="f47e685ec4b5095a0880e05cc514a4026859f9ed",
            architecture={
                "class_name": "ErgoForCausalLM",
                "model_type": "ergo",
                "is_moe": True,
                "params_total_b": 1100.0,
                "params_active_b": 55.0,
                "num_hidden_layers": 64,
                "num_experts": 256,
                "num_experts_per_tok": 8,
                "shared_experts": 1,
                "max_context_tokens": 1_048_576,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 65,
                "base_tensors": 1149,
                "merged_tensors": 1401,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Amazon-FMR/Ergo-bf16",
                "f47e685ec4b5095a0880e05cc514a4026859f9ed",
                "ce43e8f166b41ed4f1041370f9ba438e78a3b460d2ba9928587f181ad758436e",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="ce43e8f166b41ed4f1041370f9ba438e78a3b460d2ba9928587f181ad758436e",
            merged_index_sha256="d0821b1fbc13ba0e40762db9844daf3ee510741d70774247c6b9c8674c7412d5",
            config_sha256="b3b81c215c02d9dd1ef8a2b70531d7050b8bff7e7026f42c2d223b45685ddcba",
            chat_template_sha256=ergo_template_sha,
            chat_template_source="chat_template.jinja",
            license_spdx="NOASSERTION",
            license_name="amazon-ergo-open-weight-license",
            license_sha256=ergo_license_sha,
            tool_calling={
                "dialect": "ergo_ctrl3_ctrl4",
                "syntax": "<ctrl3>{\"name\":\"<tool>\",\"arguments\":{...}}<ctrl4>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Unquantized BF16 reference checkpoint; cluster-only (2.6-3.1 TB aggregate VRAM).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=250,
                same_hardware_eps_tie_mn=40,
                rationale="Unquantized BF16 256-expert MoE cross-GPU GEMM reduction tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_run_locally_cluster_only",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 2220.0,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 2600.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(2600.0, False),
                "scope_note": "Not run locally on Radeon 8060S; 2.22 TB BF16 checkpoint requires multi-node cluster.",
            },
        ),
        _make_model_entry(
            model_id="ergo-dspark-qwencoin",
            repo_id="staccs/Ergo-dspark-Qwencoin",
            display_name="Amazon Ergo DSpark Draft Qwencoin (3.24B BF16)",
            lab="Amazon Ergo",
            lab_slug="amazon-ergo",
            role="speculative_draft_and_edge_circuit_verifier",
            is_speculative_draft=True,
            speculative_target_repos=[
                "staccs/Ergo-mxfp8-Qwencoin",
                "staccs/Ergo-Qwencoin",
                "staccs/Ergo-bf16-Qwencoin",
            ],
            hf_head_sha="031bfa7643255fef1d8a11623733ce16098b8fb2",
            upstream_repo="Amazon-FMR/Ergo-dspark",
            upstream_sha="dd6ea892381880c614a3b6167efb37ebd6dc781f",
            architecture={
                "class_name": "DSparkDraftModel",
                "model_type": "qwen3",
                "is_moe": False,
                "params_total_b": 3.24,
                "params_active_b": 3.24,
                "num_hidden_layers": 5,
                "num_experts": None,
                "num_experts_per_tok": None,
                "draft_block_size": 8,
                "markov_rank": 256,
                "max_context_tokens": 1_048_576,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 DSpark Draft (3.24B) + Unquantized F32/I32/I16 Circuits",
                "base_shards": 1,
                "base_tensors": 62,
                "merged_tensors": 314,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256="810d1b73e35a941ed39f85b8531ece1ba4e3dc279b6c1328a52e760e87efae84",
            weights_fingerprint_basis="single_shard_safetensors_sha256",
            model_index_sha256="45e3f57efa85dc6be6cf82fc9a8b55c8103299e6ce96e02d29a11ac4ecfa986b",
            merged_index_sha256="63b2b1d3d4c612f3bc50f2e648437215234557b5deb6500fe3f0b1967df9f914",
            config_sha256="198030396c465dd58eb09006d20cc3a094efdc4f9c0db0253cce7c5f5deaada4",
            chat_template_sha256=ergo_template_sha,
            chat_template_source="inherited_from_ergo_target",
            chat_template_inherited=True,
            license_spdx="NOASSERTION",
            license_name="amazon-ergo-open-weight-license",
            license_sha256=ergo_license_sha,
            tool_calling={
                "dialect": "ergo_ctrl3_ctrl4",
                "syntax": "<ctrl3>{\"name\":\"<tool>\",\"arguments\":{...}}<ctrl4>",
                "tool_mode_default": "inherited",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 512,
                "ctx_size": 16384,
                "reasoning": False,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "inherited",
                "stop_sequences": [],
                "notes": "Speculative 8-token draft model only; cannot stand in as verifier for full 1.1T Ergo target jobs.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=200,
                same_hardware_eps_tie_mn=30,
                rationale="Compact 5-layer dense BF16 draft model; tight cross-GPU tolerance.",
            ),
            hardware_footprint={
                "uat_status": "real_weight_hip_draft_receipt",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "native-win-hip-gfx1151",
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": 6.48,
                "uat_vram_mib": 6636,
                "uat_decode_tok_s": 11.3,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": 1.744,
                "disk_gb": 7.007,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 6.48,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(6.48, True),
                "scope_note": "Full 62/62 BF16 draft weights + 252-tensor circuits shard verified live on Radeon 8060S HIP (8-token block draft = 707.9 ms, 11.30 draft tok/s).",
            },
        ),
        # ------------------------------------------------------------------
        # Lab 2: Inkling (2 models)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="inkling-iq4",
            repo_id="staccs/Inkling-2-Mini-QWork-IQ4",
            display_name="Inkling-2-Mini-QWork-IQ4 (26.07B/3.14B MoE IQ4_NL)",
            lab="Inkling",
            lab_slug="inkling",
            role="edge_and_desktop_mind",
            hf_head_sha="08a97b39287e50b294633300ee871ae44c810322",
            upstream_repo="thinkingmachines/Inkling-2-Mini",
            upstream_sha=None,
            architecture={
                "class_name": "Inkling2LoopForConditionalGeneration",
                "model_type": "inkling2_loop",
                "is_moe": True,
                "params_total_b": 26.07,
                "params_active_b": 3.14,
                "num_hidden_layers": None,
                "num_experts": None,
                "num_experts_per_tok": None,
                "max_context_tokens": 131072,
            },
            quantization={
                "canonical_format": "IQ4_NL",
                "precision_label": "IQ4_NL (Windows GGUF/ONNX) + 4-bit affine (macOS MLX) + Unquantized Circuits",
                "base_shards": 1,
                "base_tensors": None,
                "merged_tensors": None,
                "base_weights_modified_bits": 0,
                "loader_layout": "gguf-plus-circuits-shard",
            },
            model_weights_sha256="cbdf3fa9dc50a4124977980f37da4f1fa764b0cfe800d275cd43d26ce2a81af4",
            weights_fingerprint_basis="single_file_gguf_sha256",
            model_index_sha256=None,
            merged_index_sha256=None,
            config_sha256=None,
            chat_template_sha256=inkling_template_sha,
            chat_template_source="backends/windows-x64-webgpu/model/chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256=None,
            tool_calling={
                "dialect": "inkling_json_and_hermes",
                "syntax": "<|content_invoke_tool_json|>{\"name\":\"<tool>\",\"args\":{...}}<|end_message|>",
                "tool_mode_default": "inject",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 16384,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": "low",
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "inject",
                "stop_sequences": [],
                "notes": "Default local p4i/v2 consensus farm profile (4 concurrent slots on 102.9 GiB Radeon 8060S with 20 GiB headroom).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=300,
                same_hardware_eps_tie_mn=50,
                rationale="IQ4_NL 4-bit non-linear quantization + sparse MoE across Vulkan/ROCm/CUDA/Metal.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-server-b12600-vulkan",
                "uat_rank": 2,
                "uat_composite_score": 91.07,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 17.992,
                "uat_vram_mib": 18424,
                "uat_decode_tok_s": 13.9,
                "uat_avg_ttft_ms": 5691.39,
                "uat_tokens_per_gb_vram": 0.773,
                "disk_gb": 18.16,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 17.992,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(17.992, True),
                "scope_note": "Verified 7/7 GROUNDED_PASS on Radeon 8060S Vulkan0 (Rank #2 overall, Best Quantized Sparse MoE, 0 unauthorized writes).",
            },
        ),
        _make_model_entry(
            model_id="inkling-q8",
            repo_id="staccs/Inkling-2-Mini-QWork-Q8",
            display_name="Inkling-2-Mini-QWork-Q8 (26.07B/3.14B MoE Q8_0)",
            lab="Inkling",
            lab_slug="inkling",
            role="workstation_high_precision_mind",
            hf_head_sha="97cf8dcc531fb39235fcfe2687fcdc74f0d3ebff",
            upstream_repo="thinkingmachines/Inkling-2-Mini",
            upstream_sha=None,
            architecture={
                "class_name": "Inkling2LoopForConditionalGeneration",
                "model_type": "inkling2_loop",
                "is_moe": True,
                "params_total_b": 26.07,
                "params_active_b": 3.14,
                "num_hidden_layers": None,
                "num_experts": None,
                "num_experts_per_tok": None,
                "max_context_tokens": 131072,
            },
            quantization={
                "canonical_format": "Q8_0",
                "precision_label": "Q8_0 (GGUF-backed ONNX/llama.cpp, Windows x64) + Unquantized Circuits",
                "base_shards": 1,
                "base_tensors": None,
                "merged_tensors": None,
                "base_weights_modified_bits": 0,
                "loader_layout": "gguf-plus-circuits-shard",
            },
            model_weights_sha256="d57542f8aea5d7639beba5fc4ae7f584754916f63ac5d5a69328c27f652f45da",
            weights_fingerprint_basis="single_file_gguf_sha256",
            model_index_sha256=None,
            merged_index_sha256=None,
            config_sha256=None,
            chat_template_sha256=inkling_template_sha,
            chat_template_source="backends/windows-x64-webgpu/model/chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256=None,
            tool_calling={
                "dialect": "inkling_json_and_hermes",
                "syntax": "<|content_invoke_tool_json|>{\"name\":\"<tool>\",\"args\":{...}}<|end_message|>",
                "tool_mode_default": "inject",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 16384,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": "low",
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "inject",
                "stop_sequences": [],
                "notes": "High-precision Q8_0 Inkling workstation profile; strictly incompatible with IQ4 verifiers.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=250,
                same_hardware_eps_tie_mn=40,
                rationale="Q8_0 near-lossless 8-bit sparse MoE cross-hardware tolerance.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-server-b12600-vulkan",
                "uat_rank": 4,
                "uat_composite_score": 86.75,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 27.484,
                "uat_vram_mib": 28144,
                "uat_decode_tok_s": 9.66,
                "uat_avg_ttft_ms": 8329.55,
                "uat_tokens_per_gb_vram": 0.351,
                "disk_gb": 28.35,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 27.484,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(27.484, True),
                "scope_note": "Verified 7/7 GROUNDED_PASS on Radeon 8060S Vulkan0 (Rank #4 overall, 0 unauthorized writes).",
            },
        ),
        # ------------------------------------------------------------------
        # Lab 3: Qwen (6 models)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="qwen3-4b-instruct-2507-qwencoin",
            repo_id="staccs/Qwen3-4B-Instruct-2507-Qwencoin",
            display_name="Qwen3-4B-Instruct-2507-Qwencoin (BF16)",
            lab="Qwen",
            lab_slug="qwen",
            role="ultra_compact_edge_daily_driver",
            hf_head_sha="3d02ee70a4e217d988d7fcac0c30f480870c4146",
            upstream_repo="Qwen/Qwen3-4B-Instruct-2507",
            upstream_sha="cdbee75f17c01a7cc42f958dc650907174af0554",
            architecture={
                "class_name": "Qwen3ForCausalLM",
                "model_type": "qwen3",
                "is_moe": False,
                "params_total_b": 4.02,
                "params_active_b": 4.02,
                "num_hidden_layers": 36,
                "num_experts": None,
                "num_experts_per_tok": None,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 3,
                "base_tensors": 398,
                "merged_tensors": 650,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3-4B-Instruct-2507",
                "cdbee75f17c01a7cc42f958dc650907174af0554",
                "d6c42883a895dfef5b0080ed2116a1bcd764f558406b98923d675978a1abf29c",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="d6c42883a895dfef5b0080ed2116a1bcd764f558406b98923d675978a1abf29c",
            merged_index_sha256="5b6821d7dbdff1d0f1f9951e46f2b477c63d992ed0297e1da4250e42fb89c0cf",
            config_sha256="045af34b31599812fee7b83fbff65f166daaae6f88894a2cc2ce68796d0c2511",
            chat_template_sha256="a7a8cf571ddef94b2255d97e44c9b714c3d135ac409e6ea103fad50dfca9440d",
            chat_template_source="tokenizer_config.json:chat_template",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e",
            tool_calling={
                "dialect": "qwen_hermes_json",
                "syntax": "<tool_call>{\"name\":\"<tool>\",\"arguments\":{...}}</tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 16384,
                "reasoning": False,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Rank #1 Radeon 8060S daily driver (100.0/100, 19.42 tok/s, 9.834 GiB VRAM, zero-config baked Universe-60).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=200,
                same_hardware_eps_tie_mn=25,
                rationale="Compact dense 4B BF16 model exhibits minimal cross-GPU logit drift.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-server-b12753-vulkan",
                "uat_rank": 1,
                "uat_composite_score": 100.0,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 9.834,
                "uat_vram_mib": 10070,
                "uat_decode_tok_s": 19.42,
                "uat_avg_ttft_ms": 721.56,
                "uat_tokens_per_gb_vram": 1.975,
                "disk_gb": 8.59,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 9.834,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(9.834, True),
                "scope_note": "Verified 7/7 GROUNDED_PASS on Radeon 8060S Vulkan0 (Rank #1 overall, 1.975 tok/s/GiB, 0 unauthorized writes).",
            },
        ),
        _make_model_entry(
            model_id="qwen35-9b-qwencoin",
            repo_id="staccs/Qwen3.5-9B-Qwencoin",
            display_name="Qwen3.5-9B-Qwencoin (BF16)",
            lab="Qwen",
            lab_slug="qwen",
            role="compact_edge_reasoning_mind",
            hf_head_sha="f2ceb14ebc8d1c7fd66457b2e6f6c5d11d01410b",
            upstream_repo="Qwen/Qwen3.5-9B",
            upstream_sha="c202236235762e1c871ad0ccb60c8ee5ba337b9a",
            architecture={
                "class_name": "Qwen3_5ForConditionalGeneration",
                "model_type": "qwen3_5",
                "is_moe": False,
                "params_total_b": 9.41,
                "params_active_b": 9.41,
                "num_hidden_layers": 32,
                "num_experts": None,
                "num_experts_per_tok": None,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 4,
                "base_tensors": 775,
                "merged_tensors": 1027,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3.5-9B",
                "c202236235762e1c871ad0ccb60c8ee5ba337b9a",
                "26d3539b516be613f39563617cb9d33b3f83d401298125be392c80cefb8f7fe5",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="26d3539b516be613f39563617cb9d33b3f83d401298125be392c80cefb8f7fe5",
            merged_index_sha256="51e276f37864c25f48538e3fbd42a37b54e93d10510c1a51deaa1abd597984d2",
            config_sha256="b672509a359237c056af057da218e724fe31c0121b5fba1084d8a26e889ce3e7",
            chat_template_sha256="5f9f9362e71775748c6c15bbb14de649e539858862281bb3ed39f5601398cdb2",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="bbedc3fda3305820b977265f01b8619d87570a6739de3a5582c3464840f1e57a",
            tool_calling={
                "dialect": "qwen35_xml",
                "syntax": "<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 24576,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Rank #3 Radeon 8060S dense 9B model (89.03/100, 10.79 tok/s, 15.717 GiB VRAM).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=200,
                same_hardware_eps_tie_mn=30,
                rationale="Dense 9.41B BF16 hybrid DeltaNet/Attention model; moderate recurrence cross-GPU tolerance.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-server-b12753-vulkan",
                "uat_rank": 3,
                "uat_composite_score": 89.03,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 15.717,
                "uat_vram_mib": 16094,
                "uat_decode_tok_s": 10.79,
                "uat_avg_ttft_ms": 1277.66,
                "uat_tokens_per_gb_vram": 0.687,
                "disk_gb": 19.86,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 15.717,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(15.717, True),
                "scope_note": "Verified 7/7 PASS on Radeon 8060S Vulkan0 (Rank #3 overall, 0 unauthorized writes).",
            },
        ),
        _make_model_entry(
            model_id="qwen38-27b-qwencoin",
            repo_id="staccs/Qwen3.8-27B-Qwencoin",
            display_name="Qwen3.8-27B-Qwencoin (BF16 Dense)",
            lab="Qwen",
            lab_slug="qwen",
            role="flagship_dense_27b",
            hf_head_sha="e146f68459c07a8712b398a467a902d5ce6ed53b",
            upstream_repo="Qwen/Qwen3.8-27B",
            upstream_sha="37561816e66b5b9153b1b64c10968c18c1e6f4a0",
            architecture={
                "class_name": "Qwen3_5ForConditionalGeneration",
                "model_type": "qwen3_5",
                "is_moe": False,
                "params_total_b": 27.0,
                "params_active_b": 27.0,
                "num_hidden_layers": 64,
                "num_experts": None,
                "num_experts_per_tok": None,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 18,
                "base_tensors": 1199,
                "merged_tensors": 1451,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3.8-27B",
                "37561816e66b5b9153b1b64c10968c18c1e6f4a0",
                "77042094076611b69791a610065f28b7013b8c621795fa86ddccc8bac7d1b9df",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="77042094076611b69791a610065f28b7013b8c621795fa86ddccc8bac7d1b9df",
            merged_index_sha256="9263fba7f5b903cdfd12c0e5b159bcb2fb9f5974e709a964ce09c8952bb7dec0",
            config_sha256="8f98f005cc95be8f80423cb96d89ae5148ec9f0ffab625a4876b7176ce3b9c4a",
            chat_template_sha256="b6061758a2075eb499d363e9e90687d6bb67e856531bf2cc81d36b07b25f05f8",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="bbedc3fda3305820b977265f01b8619d87570a6739de3a5582c3464840f1e57a",
            tool_calling={
                "dialect": "qwen35_xml",
                "syntax": "<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 24576,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Canonical greedy BF16 dense 27B profile; fits single 80 GiB H100 or 102.9 GiB unified workstation.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=200,
                same_hardware_eps_tie_mn=35,
                rationale="Dense 27B 64-layer BF16 model cross-GPU reduction tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_benchmarked_in_local_uat",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 56.11,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 58.0,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(58.0, True),
                "scope_note": "Published live on HF with Universe-60 template and 252-tensor shard; not yet benchmarked in local Radeon 8060S E2E suite (estimated ~58 GiB VRAM).",
            },
        ),
        _make_model_entry(
            model_id="qwen3-coder-30b-a3b",
            repo_id="staccs/Qwen3-Coder-30B-A3B-Instruct-Qwencoin",
            display_name="Qwen3-Coder-30B-A3B-Instruct-Qwencoin (BF16 MoE)",
            lab="Qwen",
            lab_slug="qwen",
            role="flagship_coder_moe",
            hf_head_sha="814dcfdaf52a94df2a087fceaa91e77459d538b0",
            upstream_repo="Qwen/Qwen3-Coder-30B-A3B-Instruct",
            upstream_sha="b2cff646eb4bb1d68355c01b18ae02e7cf42d120",
            architecture={
                "class_name": "Qwen3MoeForCausalLM",
                "model_type": "qwen3_moe",
                "is_moe": True,
                "params_total_b": 30.5,
                "params_active_b": 3.3,
                "num_hidden_layers": 48,
                "num_experts": 128,
                "num_experts_per_tok": 8,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 16,
                "base_tensors": 18867,
                "merged_tensors": 19119,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3-Coder-30B-A3B-Instruct",
                "b2cff646eb4bb1d68355c01b18ae02e7cf42d120",
                "8dde190b862c7c80ec7403c6495de00c60bbaf246ed479cee4506284989c584c",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="8dde190b862c7c80ec7403c6495de00c60bbaf246ed479cee4506284989c584c",
            merged_index_sha256="f2ce7e5d2c8439d3d517047553bd9e21e309f65b6aae26f002fb8ee1e77af363",
            config_sha256="f4ebeeced7a86a9103f69ca4d48906213f94000dcd04f77305d23ec7e302f80d",
            chat_template_sha256="a0fdf4d5379151faf826ff03714bd3ae02e060bf43625e3962f9561b7fd80d0a",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="832dd9e00a68dd83b3c3fb9f5588dad7dcf337a0db50f7d9483f310cd292e92e",
            tool_calling={
                "dialect": "qwen35_xml",
                "syntax": "<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 1536,
                "ctx_size": 24576,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": "deepseek",
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Rank #6 Radeon 8060S lossless BF16 coder MoE (49/49 layers in 58.67 GiB VRAM, 8.26 tok/s).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=250,
                same_hardware_eps_tie_mn=40,
                rationale="BF16 128-expert top-8 MoE cross-hardware routing margin tolerance.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-vulkan-b12753",
                "uat_rank": 6,
                "uat_composite_score": 84.97,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 58.67,
                "uat_vram_mib": 60078,
                "uat_decode_tok_s": 8.26,
                "uat_avg_ttft_ms": 2295.83,
                "uat_tokens_per_gb_vram": 0.141,
                "disk_gb": 61.61,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 58.67,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(58.67, True),
                "scope_note": "Verified 7/7 PASS on Radeon 8060S Vulkan0 (Rank #6 overall, 58.67 GiB allocated, 0 unauthorized writes).",
            },
        ),
        _make_model_entry(
            model_id="qwen36-35b-a3b",
            repo_id="staccs/Qwen3.6-35B-A3B-Qwencoin",
            display_name="Qwen3.6-35B-A3B-Qwencoin (BF16 Heavy MoE)",
            lab="Qwen",
            lab_slug="qwen",
            role="best_lossless_bf16_heavy_moe",
            hf_head_sha="a78cba62da4397eb807e3e94fe23e0404ded09be",
            upstream_repo="Qwen/Qwen3.6-35B-A3B",
            upstream_sha="345d467b117d1fd5eda9b879a5988de9ae5f47a7",
            architecture={
                "class_name": "Qwen3_5MoeForConditionalGeneration",
                "model_type": "qwen3_5_moe",
                "is_moe": True,
                "params_total_b": 35.0,
                "params_active_b": 3.0,
                "num_hidden_layers": 40,
                "num_experts": 256,
                "num_experts_per_tok": 8,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "BF16",
                "precision_label": "BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 26,
                "base_tensors": 1045,
                "merged_tensors": 1297,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3.6-35B-A3B",
                "345d467b117d1fd5eda9b879a5988de9ae5f47a7",
                "41b9356101ebf8e7519e150dc811f80c4226e727301fbb032b890f006ed0be83",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="41b9356101ebf8e7519e150dc811f80c4226e727301fbb032b890f006ed0be83",
            merged_index_sha256="62d2e030443e3891424db77b7a5751493a0074600c05b10227e0e653a19175f9",
            config_sha256="3cb1ee4439e4b5f5bfe44f075e3c251d7bcf13d5f0d44d8b2762fcbae4b1f20c",
            chat_template_sha256="0470c3aaf633aa838a75b8961e71ff1d5dec1b219a4291b062b6bac64b33128a",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="50cbab8a892c5f2993b8c7351a99182507472def3b1374558308605d99b86b32",
            tool_calling={
                "dialect": "qwen35_xml",
                "syntax": "<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 24576,
                "reasoning": True,
                "reasoning_budget": 512,
                "reasoning_effort": None,
                "reasoning_format": "deepseek",
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "MANDATORY reasoning_budget=512 prevents greedy hex-counting loop seen in unbounded run (6/7), achieving 7/7 GROUNDED_PASS on Radeon 8060S.",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=250,
                same_hardware_eps_tie_mn=40,
                rationale="BF16 256-expert MoE cross-hardware routing tolerance; requires exact reasoning_budget=512 parity.",
            ),
            hardware_footprint={
                "uat_status": "live_generative_e2e_uat",
                "uat_device": UAT_GPU_NAME,
                "uat_backend": "llama-vulkan-b12753",
                "uat_rank": 5,
                "uat_composite_score": 86.22,
                "uat_scenarios_passed": 7,
                "uat_scenarios_total": 7,
                "uat_vram_gib": 64.282,
                "uat_vram_mib": 65825,
                "uat_decode_tok_s": 10.48,
                "uat_avg_ttft_ms": 2033.1,
                "uat_tokens_per_gb_vram": 0.163,
                "disk_gb": 72.46,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 64.282,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(64.282, True),
                "scope_note": "Verified 7/7 GROUNDED_PASS on Radeon 8060S Vulkan0 (Rank #5 overall, Best Lossless BF16 Heavy MoE, 42/42 layers in 64.282 GiB VRAM, --reasoning-budget 512).",
            },
        ),
        _make_model_entry(
            model_id="qwen35-397b-a17b-fp8-qwencoin",
            repo_id="staccs/Qwen3.5-397B-A17B-FP8-Qwencoin",
            display_name="Qwen3.5-397B-A17B-FP8-Qwencoin (Frontier MoE)",
            lab="Qwen",
            lab_slug="qwen",
            role="flagship_frontier_moe_qwen",
            hf_head_sha="01130e7b15ee4174cae8c68ecf71b5746b067b6b",
            upstream_repo="Qwen/Qwen3.5-397B-A17B-FP8",
            upstream_sha="ea5b4f81096f3901c91dea97f81324302495781d",
            architecture={
                "class_name": "Qwen3_5MoeForConditionalGeneration",
                "model_type": "qwen3_5_moe",
                "is_moe": True,
                "params_total_b": 397.0,
                "params_active_b": 17.0,
                "num_hidden_layers": 60,
                "num_experts": 512,
                "num_experts_per_tok": 10,
                "max_context_tokens": 262144,
            },
            quantization={
                "canonical_format": "FP8",
                "precision_label": "FP8 block-128 dynamic + BF16 sensitive modules + Unquantized Circuits",
                "base_shards": 94,
                "base_tensors": 189042,
                "merged_tensors": 189294,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "Qwen/Qwen3.5-397B-A17B-FP8",
                "ea5b4f81096f3901c91dea97f81324302495781d",
                "5a0489df2921265612613cd9b212842d2ba3af693eac1cf33d35f04fb9c15a9e",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="5a0489df2921265612613cd9b212842d2ba3af693eac1cf33d35f04fb9c15a9e",
            merged_index_sha256="cab2817e6273b9969492ed3516c39a6c59757bf2333329146dca632d71b3d743",
            config_sha256="d235ff397d22592590422006d93f2f885a605f63155c585837fd228234bc4ab6",
            chat_template_sha256="5f9f9362e71775748c6c15bbb14de649e539858862281bb3ed39f5601398cdb2",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="50cbab8a892c5f2993b8c7351a99182507472def3b1374558308605d99b86b32",
            tool_calling={
                "dialect": "qwen35_xml",
                "syntax": "<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Frontier 512-expert FP8 Qwen MoE; cluster deployment (8x H100/H200/MI300X).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=300,
                same_hardware_eps_tie_mn=50,
                rationale="FP8 block-128 512-expert top-10 MoE cross-GPU tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_run_locally_cluster_only",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 406.69,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 480.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(480.0, False),
                "scope_note": "Not run locally on Radeon 8060S; 406.69 GB FP8 checkpoint requires multi-GPU cluster.",
            },
        ),
        # ------------------------------------------------------------------
        # Lab 4: DeepSeek (1 model)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="deepseek-v3.1-qwencoin",
            repo_id="staccs/DeepSeek-V3.1-Qwencoin",
            display_name="DeepSeek-V3.1-Qwencoin (FP8 Frontier MoE)",
            lab="DeepSeek",
            lab_slug="deepseek",
            role="frontier_moe_flagship_mit",
            hf_head_sha="840d88efc20f18e0836a353a2c536e2bcd544626",
            upstream_repo="deepseek-ai/DeepSeek-V3.1",
            upstream_sha="c0781d039fb7a1ba2abc4add0bdc293e92d2b8db",
            architecture={
                "class_name": "DeepseekV3ForCausalLM",
                "model_type": "deepseek_v3",
                "is_moe": True,
                "params_total_b": 671.0,
                "params_active_b": 37.0,
                "num_hidden_layers": 61,
                "num_experts": 256,
                "num_experts_per_tok": 8,
                "max_context_tokens": 163840,
            },
            quantization={
                "canonical_format": "FP8",
                "precision_label": "FP8 block-128 + BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 163,
                "base_tensors": 91991,
                "merged_tensors": 92243,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "deepseek-ai/DeepSeek-V3.1",
                "c0781d039fb7a1ba2abc4add0bdc293e92d2b8db",
                "a2c5d238ab1e8301a117336e9797e0d3551cb8f6dc9dc787318b23d8f54c9248",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="a2c5d238ab1e8301a117336e9797e0d3551cb8f6dc9dc787318b23d8f54c9248",
            merged_index_sha256="25f06cfdd181a11e8ece7524af5dfc638d448e9e9c6060a9da55485b28e3f958",
            config_sha256="9ea53924e7e63e9b97d1e0b2effe9cd67f86d52158cae37a1355d4f2a691b545",
            chat_template_sha256="85dce318c6ed7c9dde5d047264259ed98f3a6630cbe63a36150fbe02f6a92c7c",
            chat_template_source="tokenizer_config.json:chat_template",
            license_spdx="MIT",
            license_name="MIT License",
            license_sha256="f2c6c602815669d292889e5be8c802f2ed950653b77999b1584e8e6aed25d040",
            tool_calling={
                "dialect": "deepseek_openai_tools",
                "syntax": "openai_tools_jinja",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Frontier DeepSeek-V3.1 671B/37B FP8 cluster deployment (8x H200 / 8x MI325X / 16x H100).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=300,
                same_hardware_eps_tie_mn=50,
                rationale="FP8 block-128 256-expert MoE cross-vendor cluster tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_run_locally_cluster_only",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 689.12,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 800.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(800.0, False),
                "scope_note": "Not run locally on Radeon 8060S; 689.12 GB FP8 checkpoint requires multi-GPU cluster.",
            },
        ),
        # ------------------------------------------------------------------
        # Lab 5: GLM (1 model)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="glm-5.3-flash-qwencoin",
            repo_id="staccs/GLM-5.3-Flash-Qwencoin",
            display_name="GLM-5.3-Flash-Qwencoin (FP8 Frontier Flash MoE)",
            lab="GLM",
            lab_slug="glm",
            role="frontier_flash_flagship_mit",
            hf_head_sha="5b93348aa5742330a1ae3909adcdce597d3c94e2",
            upstream_repo="zai-org/GLM-5.3-Flash",
            upstream_sha="46a050bec13002ad29ee795c16e61cf4fa3c4a9c",
            architecture={
                "class_name": "Glm5NextForConditionalGeneration",
                "model_type": "glm5_next",
                "is_moe": True,
                "params_total_b": None,
                "params_active_b": None,
                "num_hidden_layers": 45,
                "num_experts": 288,
                "num_experts_per_tok": 8,
                "max_context_tokens": 1_048_576,
            },
            quantization={
                "canonical_format": "FP8",
                "precision_label": "FP8 block-128 + BF16 + Unquantized F32/I32/I16 Circuits",
                "base_shards": 62,
                "base_tensors": 76108,
                "merged_tensors": 76360,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "zai-org/GLM-5.3-Flash",
                "46a050bec13002ad29ee795c16e61cf4fa3c4a9c",
                "3c3f40366a53c3fd7974b4eab7881a365a98c2a4329150befebab99fe7c18b05",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="3c3f40366a53c3fd7974b4eab7881a365a98c2a4329150befebab99fe7c18b05",
            merged_index_sha256="cc6682aa7d21dbf1a14f091c294fbe88f610e5c4a7e0e24cd85273ff66e48314",
            config_sha256="d603d3770a0c8c5041f95ca72032e09d1a94f8da5b63bd3561a411a3ed0c5e45",
            chat_template_sha256="0c6b38eae3994d41a32bfdfc46895f193bd5b778e3528fcb2f3cbf4b16b38ed0",
            chat_template_source="chat_template.jinja",
            license_spdx="MIT",
            license_name="MIT License",
            license_sha256="30b85b6b9659f2e78aa259f8faf5d920a68dee7c9ced3fa6dba1f19f2bc4fca1",
            tool_calling={
                "dialect": "qwen_hermes_json",
                "syntax": "<tool_call>{\"name\":\"<tool>\",\"arguments\":{...}}</tool_call>",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": None,
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "Frontier GLM-5.3-Flash 288-expert FP8 cluster deployment (1M context).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=300,
                same_hardware_eps_tie_mn=50,
                rationale="FP8 block-128 288-expert MoE cross-vendor cluster tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_run_locally_cluster_only",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 328.89,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 400.0,
                "fits_single_8060s_full_vram": False,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(400.0, False),
                "scope_note": "Not run locally on Radeon 8060S; 328.89 GB FP8 checkpoint requires multi-GPU cluster.",
            },
        ),
        # ------------------------------------------------------------------
        # Lab 6: OpenAI (1 model)
        # ------------------------------------------------------------------
        _make_model_entry(
            model_id="gpt-oss-120b-qwencoin",
            repo_id="staccs/gpt-oss-120b-Qwencoin",
            display_name="gpt-oss-120b-Qwencoin (MXFP4 Frontier MoE)",
            lab="OpenAI",
            lab_slug="openai",
            role="frontier_open_weights_120b",
            hf_head_sha="6206063812b941189e420d0d511a14fc009aad3f",
            upstream_repo="openai/gpt-oss-120b",
            upstream_sha="b5c939de8f754692c1647ca79fbf85e8c1e70f8a",
            architecture={
                "class_name": "GptOssForCausalLM",
                "model_type": "gpt_oss",
                "is_moe": True,
                "params_total_b": 117.0,
                "params_active_b": 5.1,
                "num_hidden_layers": 36,
                "num_experts": 128,
                "num_experts_per_tok": 4,
                "max_context_tokens": 131072,
            },
            quantization={
                "canonical_format": "MXFP4",
                "precision_label": "OCP MXFP4 + BF16 attn/router/embed + Unquantized F32/I32/I16 Circuits",
                "base_shards": 15,
                "base_tensors": 687,
                "merged_tensors": 939,
                "base_weights_modified_bits": 0,
                "loader_layout": "dual-index-strict-safe",
            },
            model_weights_sha256=compute_hf_weights_pin_sha256(
                "openai/gpt-oss-120b",
                "b5c939de8f754692c1647ca79fbf85e8c1e70f8a",
                "ede2655fdc05008561983b6e0829c600727c28d591e071077377059f03a6c00e",
            ),
            weights_fingerprint_basis="hf_commit_and_safetensors_index_sha256",
            model_index_sha256="ede2655fdc05008561983b6e0829c600727c28d591e071077377059f03a6c00e",
            merged_index_sha256="e829426a75778460b46f5696e8b2168e3c0350bd31d0edc0e9808909fc4aa853",
            config_sha256="a10f661e6eda4d6f2fbfad03fd08a2b102dd09ad7ddbe5bc4a88fbab069e5cf0",
            chat_template_sha256="806cf724865f7189f166ea084062d4a50f4ea94966b13f07ef80a4d907e63373",
            chat_template_source="chat_template.jinja",
            license_spdx="Apache-2.0",
            license_name="Apache License 2.0",
            license_sha256="58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd",
            tool_calling={
                "dialect": "generic_openai_tools",
                "syntax": "openai_tools_jinja",
                "tool_mode_default": "baked",
                "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            },
            decoding_spec={
                "temperature": 0,
                "top_k": 1,
                "top_p_bps": 10_000,
                "seed": 42,
                "max_tokens": 2048,
                "ctx_size": 32768,
                "reasoning": True,
                "reasoning_budget": None,
                "reasoning_effort": "medium",
                "reasoning_format": None,
                "deterministic_greedy": True,
                "tool_mode": "baked",
                "stop_sequences": [],
                "notes": "OpenAI gpt-oss-120b MXFP4 (65.25 GB safetensors weight footprint; fits single 80 GiB H100/H200).",
            },
            tolerances=_build_tolerances(
                eps_tie_mn=350,
                same_hardware_eps_tie_mn=50,
                rationale="MXFP4 128-expert top-4 MoE cross-hardware dequantization tolerance.",
            ),
            hardware_footprint={
                "uat_status": "not_run_locally_cluster_only",
                "uat_device": None,
                "uat_backend": None,
                "uat_rank": None,
                "uat_composite_score": None,
                "uat_scenarios_passed": None,
                "uat_scenarios_total": None,
                "uat_vram_gib": None,
                "uat_vram_mib": None,
                "uat_decode_tok_s": None,
                "uat_avg_ttft_ms": None,
                "uat_tokens_per_gb_vram": None,
                "disk_gb": 196.29,
                "safetensors_weights_gb": 65.25,
                "partial_uat_disk_gb": None,
                "full_model_vram_min_gib": 80.0,
                "fits_single_8060s_full_vram": True,
                "max_concurrent_slots_8060s_102_9_gib": _compute_slots_8060s(80.0, True),
                "scope_note": "Published live on HF (65.25 GB safetensors / 196.29 GB total LFS incl. original/); not yet run in local Radeon 8060S E2E suite.",
            },
        ),
    ]

    lab_counts: dict[str, int] = {lab: 0 for lab in CANONICAL_LABS}
    for m in models:
        lab_counts[m["lab"]] = lab_counts.get(m["lab"], 0) + 1

    merkle_root = compute_registry_merkle_root(models)

    return {
        "schema": SCHEMA_ID,
        "schema_version": SCHEMA_VERSION,
        "protocol": PROTOCOL_VERSION,
        "registry_id": REGISTRY_ID,
        "updated_utc": UPDATED_UTC,
        "hf_collection_url": HF_COLLECTION_URL,
        "registry_merkle_root": merkle_root,
        "circuits_shard": {
            "filename": CANONICAL_CIRCUITS_SHARD_FILENAME,
            "sha256": CANONICAL_CIRCUITS_SHARD_SHA256,
            "sha256_short": CANONICAL_CIRCUITS_SHARD_SHORT,
            "bytes": CANONICAL_CIRCUITS_SHARD_BYTES,
            "tensor_count": CANONICAL_CIRCUITS_TENSOR_COUNT,
            "sha256_tensor_count": CANONICAL_SHA256_TENSOR_COUNT,
            "qwork_tensor_count": CANONICAL_QWORK_TENSOR_COUNT,
            "aichat_fyi_tensor_count": CANONICAL_AICHAT_TENSOR_COUNT,
            "qwork_bin_sha256": CANONICAL_QWORK_BIN_SHA256,
            "qwork_fnv64": CANONICAL_QWORK_FNV64,
            "sha256_plan_sha256": CANONICAL_SHA256_PLAN_SHA256,
            "aichat_fyi_tables_sha256": CANONICAL_AICHAT_TABLES_SHA256,
            "birth_image_catalog_sha256": CANONICAL_BIRTH_IMAGE_CATALOG_SHA256,
            "birth_image_runtime_sha256": CANONICAL_BIRTH_IMAGE_RUNTIME_SHA256,
            "universe_profile": CANONICAL_UNIVERSE_PROFILE,
            "universe_tools_total": CANONICAL_UNIVERSE_TOOLS,
            "aichat_fyi_tools": CANONICAL_AICHAT_TOOLS,
            "birth_image_tools": CANONICAL_BIRTH_IMAGE_TOOLS,
            "universe_atomic_actions_total": CANONICAL_UNIVERSE_ATOMIC_ACTIONS,
            "aichat_fyi_atomic_actions": CANONICAL_AICHAT_ATOMIC_ACTIONS,
            "birth_image_atomic_actions": CANONICAL_BIRTH_IMAGE_ATOMIC_ACTIONS,
        },
        "labs_summary": {
            "total_labs": len(lab_counts),
            "total_models": len(models),
            "models_per_lab": lab_counts,
        },
        "uat_hardware_baseline": {
            "gpu": UAT_GPU_NAME,
            "vram_win_hip_gib": UAT_VRAM_WIN_HIP_GIB,
            "vram_vulkan_wsl2_rocm_gib": UAT_VRAM_VULKAN_WSL2_ROCM_GIB,
            "default_headroom_gib": UAT_DEFAULT_HEADROOM_GIB,
            "live_generative_e2e_models_count": sum(
                1
                for m in models
                if m["hardware_footprint"]["uat_status"] == "live_generative_e2e_uat"
            ),
            "ergo_real_weight_hip_receipts_count": sum(
                1
                for m in models
                if m["hardware_footprint"]["uat_status"]
                in ("real_weight_hip_draft_receipt", "real_weight_hip_nvme_partial_receipt")
            ),
            "total_models_benchmarked_locally": sum(
                1
                for m in models
                if m["hardware_footprint"]["uat_status"]
                in (
                    "live_generative_e2e_uat",
                    "real_weight_hip_draft_receipt",
                    "real_weight_hip_nvme_partial_receipt",
                )
            ),
            "not_run_locally_count": sum(
                1
                for m in models
                if m["hardware_footprint"]["uat_status"]
                in ("not_run_locally_cluster_only", "not_benchmarked_in_local_uat")
            ),
        },
        "verification_policy": {
            "protocol": PROTOCOL_VERSION,
            "eps_tie_units": "milli_nats",
            "default_eps_tie_mn": DEFAULT_EPS_TIE_MN,
            "max_allowed_eps_tie_mn": MAX_ALLOWED_EPS_TIE_MN,
            "default_min_match_bps": DEFAULT_MIN_MATCH_BPS,
            "require_same_model_weights_sha256": True,
            "require_same_chat_template_sha256": True,
            "require_same_circuits_shard_sha256": True,
            "require_same_quant_format": True,
            "require_same_decoding_spec": True,
            "forbid_self_verification": True,
            "forbid_draft_verifying_target": True,
            "verification_scope_notice": (
                "Experimental, unaudited open-source research software — not financial "
                "or investment advice, and no promise of price, liquidity, or return. "
                "Same-As-Advertised verification binds model weights, chat templates, "
                "decoding specs, and circuit shard hashes for peer re-execution under "
                "slashable bonds. Explicit non-claims: a valid QWork hash proves the "
                "work-function output, not which GPU ran chat; valid signatures do not "
                "prove distinct human operators; public addresses do not prove "
                "real-world identity; no remote hardware or TEE attestation is claimed."
            ),
        },
        "models": models,
    }


# ---------------------------------------------------------------------------
# Strict Verifier Compatibility Matcher (`can_verify`)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class VerificationCompatibility:
    """Result of strict `can_verify(worker_entry, verifier_entry)` matching.

    Evaluates truthily to `self.compatible` so callers may write either
    `if can_verify(worker, verifier):` or inspect `.reasons` and
    `.effective_eps_tie_mn`.
    """

    compatible: bool
    reasons: tuple[str, ...]
    effective_eps_tie_mn: int | None
    min_match_bps: int | None
    hardware_pair: str
    matched_model_id: str | None
    matched_repo_id: str | None
    matched_weights_sha256: str | None

    def __bool__(self) -> bool:
        return self.compatible

    def to_dict(self) -> dict[str, Any]:
        return {
            "compatible": self.compatible,
            "reasons": list(self.reasons),
            "effective_eps_tie_mn": self.effective_eps_tie_mn,
            "min_match_bps": self.min_match_bps,
            "hardware_pair": self.hardware_pair,
            "matched_model_id": self.matched_model_id,
            "matched_repo_id": self.matched_repo_id,
            "matched_weights_sha256": self.matched_weights_sha256,
        }


def _normalize_entry(entry: Any) -> dict[str, Any] | None:
    if isinstance(entry, ModelEntry):
        return entry.to_dict()
    if isinstance(entry, Mapping):
        return dict(entry)
    return None


def _extract_fp(entry: Mapping[str, Any], key: str) -> Any:
    if key in entry and entry[key] is not None:
        return entry[key]
    fp = entry.get("fingerprints")
    if isinstance(fp, Mapping) and key in fp:
        return fp[key]
    return None


def _extract_quant(entry: Mapping[str, Any]) -> str | None:
    for key in ("quant_format", "canonical_format", "quant"):
        val = entry.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
    q = entry.get("quantization")
    if isinstance(q, Mapping):
        val = q.get("canonical_format")
        if isinstance(val, str) and val.strip():
            return val.strip().upper()
    return None


def _extract_decoding_spec(entry: Mapping[str, Any]) -> Mapping[str, Any] | None:
    ds = entry.get("decoding_spec")
    return ds if isinstance(ds, Mapping) else None


def _extract_tolerances(entry: Mapping[str, Any]) -> Mapping[str, Any]:
    tol = entry.get("verification_tolerances")
    if isinstance(tol, Mapping):
        return tol
    out: dict[str, Any] = {}
    for k in ("eps_tie_mn", "same_hardware_eps_tie_mn", "min_match_bps"):
        if k in entry:
            out[k] = entry[k]
    return out


def _infer_hardware_pair(
    worker: Mapping[str, Any],
    verifier: Mapping[str, Any],
    default_profile: str,
) -> str:
    w_vendor = str(worker.get("hardware_vendor") or "").strip().lower()
    v_vendor = str(verifier.get("hardware_vendor") or "").strip().lower()
    w_arch = str(worker.get("gpu_arch") or "").strip().lower()
    v_arch = str(verifier.get("gpu_arch") or "").strip().lower()
    w_backend = str(worker.get("backend") or "").strip().lower()
    v_backend = str(verifier.get("backend") or "").strip().lower()

    if w_vendor == "cpu" or v_vendor == "cpu":
        if w_vendor != v_vendor:
            return "cpu_vs_gpu"
        return "same_backend_same_gpu" if (w_backend and w_backend == v_backend) else "cross_backend_same_vendor"

    if w_vendor and v_vendor:
        if w_vendor != v_vendor:
            return "cross_vendor_gpu"
        if w_arch and v_arch and w_arch == v_arch and w_backend and v_backend and w_backend == v_backend:
            return "same_backend_same_gpu"
        return "cross_backend_same_vendor"

    if default_profile in (
        "same_backend_same_gpu",
        "cross_backend_same_vendor",
        "cross_vendor_gpu",
        "cpu_vs_gpu",
    ):
        return default_profile
    return "cross_vendor_gpu"


def _resolve_eps_tie_mn(
    entry: Mapping[str, Any],
    hardware_pair: str,
) -> int | None:
    tol = _extract_tolerances(entry)
    profiles = tol.get("hardware_profiles_eps_tie_mn")
    if isinstance(profiles, Mapping) and hardware_pair in profiles:
        val = profiles[hardware_pair]
        if not isinstance(val, bool) and isinstance(val, int):
            return val
    if hardware_pair == "same_backend_same_gpu" and "same_hardware_eps_tie_mn" in tol:
        val = tol["same_hardware_eps_tie_mn"]
        if not isinstance(val, bool) and isinstance(val, int):
            return val
    if "eps_tie_mn" in tol:
        val = tol["eps_tie_mn"]
        if not isinstance(val, bool) and isinstance(val, int):
            return val
    return None


def _compare_decoding_specs(
    w_spec: Mapping[str, Any] | None,
    v_spec: Mapping[str, Any] | None,
    reasons: list[str],
    *,
    require_exact: bool,
) -> None:
    if w_spec is None and v_spec is None:
        return
    if w_spec is None or v_spec is None:
        if require_exact:
            reasons.append("MISSING_DECODING_SPEC")
        return

    exact_fields = (
        "temperature",
        "top_k",
        "top_p_bps",
        "seed",
        "reasoning",
        "reasoning_budget",
        "reasoning_effort",
        "reasoning_format",
        "deterministic_greedy",
        "tool_mode",
    )
    for field in exact_fields:
        w_present = field in w_spec
        v_present = field in v_spec
        if not w_present and not v_present:
            continue
        w_val = w_spec.get(field)
        v_val = v_spec.get(field)
        # Reject bool/int confusion (e.g. True == 1 in Python)
        if type(w_val) is not type(v_val) or w_val != v_val:
            reasons.append(f"DECODING_SPEC_MISMATCH:{field}")

    # Deterministic greedy check: if worker requires deterministic_greedy, temperature must be 0 & top_k == 1
    if w_spec.get("deterministic_greedy") is True:
        if w_spec.get("temperature") != 0 or v_spec.get("temperature") != 0:
            reasons.append("NON_DETERMINISTIC_TEMPERATURE")
        if w_spec.get("top_k") != 1 or v_spec.get("top_k") != 1:
            reasons.append("NON_DETERMINISTIC_TOP_K")

    # Stop sequences must match exactly if present on either side
    if "stop_sequences" in w_spec or "stop_sequences" in v_spec:
        if list(w_spec.get("stop_sequences") or []) != list(v_spec.get("stop_sequences") or []):
            reasons.append("DECODING_SPEC_MISMATCH:stop_sequences")

    # Verifier capacity bounds: verifier must support at least worker's max_tokens and ctx_size
    if "max_tokens" in w_spec and "max_tokens" in v_spec:
        w_mt = w_spec["max_tokens"]
        v_mt = v_spec["max_tokens"]
        if isinstance(w_mt, bool) or not isinstance(w_mt, int) or isinstance(v_mt, bool) or not isinstance(v_mt, int):
            reasons.append("DECODING_SPEC_INVALID_INT:max_tokens")
        elif require_exact and v_mt != w_mt:
            reasons.append("DECODING_SPEC_MISMATCH:max_tokens")
        elif v_mt < w_mt:
            reasons.append("VERIFIER_MAX_TOKENS_INSUFFICIENT")

    if "ctx_size" in w_spec and "ctx_size" in v_spec:
        w_ctx = w_spec["ctx_size"]
        v_ctx = v_spec["ctx_size"]
        if isinstance(w_ctx, bool) or not isinstance(w_ctx, int) or isinstance(v_ctx, bool) or not isinstance(v_ctx, int):
            reasons.append("DECODING_SPEC_INVALID_INT:ctx_size")
        elif v_ctx < w_ctx:
            reasons.append("VERIFIER_CTX_SIZE_INSUFFICIENT")


def can_verify(
    worker_entry: Any,
    verifier_entry: Any,
    *,
    require_distinct_identity: bool = True,
    require_exact_decoding_spec: bool = True,
    hardware_profile: str = "cross_vendor_gpu",
    registry: "ModelRegistry | None" = None,
) -> VerificationCompatibility:
    """Strictly determine whether `verifier_entry` is eligible to verify `worker_entry`.

    Enforces all `p4i/v2` Same-As-Advertised verification invariants:
      1. Valid 64-hex `model_weights_sha256`, `chat_template_sha256`, and
         canonical pinned `circuits_shard_sha256` (`140d1f59...a4da`, 252 tensors).
      2. Anti-self-verification: forbids identical `pubkey_hex` or `peer_id`/
         `worker_id` when peer identity fields are provided, and rejects
         inactive or unbonded verifiers.
      3. Strict weight fingerprint equality (`model_weights_sha256`), blocking
         cross-lab substitution, parameter-size substitution, and quantization
         downgrade (e.g. IQ4 verifying Q8 or MXFP4 verifying MXFP8).
      4. Strict chat-template equality (`chat_template_sha256`), blocking
         prompt/template drift and pre-Universe-60 templates.
      5. Strict speculative-draft role separation (`Ergo-dspark` cannot verify
         full 1.1T Ergo target jobs).
      6. Exact `decoding_spec` parity (including `reasoning_budget: 512` on
         `Qwen3.6-35B-A3B`) and sufficient `ctx_size` / `max_tokens`.
      7. Hard tolerance ceiling (`eps_tie_mn <= 500` milli-nats) so dishonest
         peers cannot inflate cross-GPU logprob tolerances.
      8. Optional registry allowlist verification against the canonical 15-model
         registry when `registry` is supplied.
    """
    reasons: list[str] = []
    w = _normalize_entry(worker_entry)
    v = _normalize_entry(verifier_entry)

    if w is None or v is None:
        return VerificationCompatibility(
            compatible=False,
            reasons=("INVALID_ENTRY_TYPE",),
            effective_eps_tie_mn=None,
            min_match_bps=None,
            hardware_pair=hardware_profile,
            matched_model_id=None,
            matched_repo_id=None,
            matched_weights_sha256=None,
        )

    # 1. Peer identity, anti-self-verification, liveness, and bond checks
    if require_distinct_identity:
        w_pub = str(w.get("pubkey_hex") or "").strip().lower()
        v_pub = str(v.get("pubkey_hex") or "").strip().lower()
        if w_pub and v_pub and w_pub == v_pub:
            reasons.append("SELF_VERIFICATION_FORBIDDEN_PUBKEY")

        w_pid = str(w.get("peer_id") or w.get("worker_id") or "").strip()
        v_pid = str(v.get("peer_id") or v.get("worker_id") or "").strip()
        if w_pid and v_pid and w_pid == v_pid:
            reasons.append("SELF_VERIFICATION_FORBIDDEN_PEER_ID")

    if "status" in v and str(v["status"]).strip().upper() not in ("ACTIVE", "LIVE"):
        reasons.append("VERIFIER_NOT_ACTIVE")

    if "bond_sats" in v:
        b = v["bond_sats"]
        if isinstance(b, bool) or not isinstance(b, int) or b <= 0:
            reasons.append("VERIFIER_UNBONDED")

    # 2. Required cryptographic fingerprint extraction & format checks
    w_weights = _extract_fp(w, "model_weights_sha256")
    v_weights = _extract_fp(v, "model_weights_sha256")
    w_tmpl = _extract_fp(w, "chat_template_sha256")
    v_tmpl = _extract_fp(v, "chat_template_sha256")
    w_shard = _extract_fp(w, "circuits_shard_sha256")
    v_shard = _extract_fp(v, "circuits_shard_sha256")

    w_weights_s = str(w_weights).strip().lower() if isinstance(w_weights, str) else ""
    v_weights_s = str(v_weights).strip().lower() if isinstance(v_weights, str) else ""
    w_tmpl_s = str(w_tmpl).strip().lower() if isinstance(w_tmpl, str) else ""
    v_tmpl_s = str(v_tmpl).strip().lower() if isinstance(v_tmpl, str) else ""
    w_shard_s = str(w_shard).strip().lower() if isinstance(w_shard, str) else ""
    v_shard_s = str(v_shard).strip().lower() if isinstance(v_shard, str) else ""

    if not w_weights_s or not v_weights_s:
        reasons.append("MISSING_MODEL_WEIGHTS_SHA256")
    elif not is_valid_sha256_hex(w_weights_s) or not is_valid_sha256_hex(v_weights_s):
        reasons.append("INVALID_MODEL_WEIGHTS_SHA256_FORMAT")
    elif w_weights_s != v_weights_s:
        reasons.append("MODEL_WEIGHTS_SHA256_MISMATCH")

    if not w_tmpl_s or not v_tmpl_s:
        reasons.append("MISSING_CHAT_TEMPLATE_SHA256")
    elif not is_valid_sha256_hex(w_tmpl_s) or not is_valid_sha256_hex(v_tmpl_s):
        reasons.append("INVALID_CHAT_TEMPLATE_SHA256_FORMAT")
    elif w_tmpl_s != v_tmpl_s:
        reasons.append("CHAT_TEMPLATE_SHA256_MISMATCH")

    if not w_shard_s or not v_shard_s:
        reasons.append("MISSING_CIRCUITS_SHARD_SHA256")
    elif not is_valid_sha256_hex(w_shard_s) or not is_valid_sha256_hex(v_shard_s):
        reasons.append("INVALID_CIRCUITS_SHARD_SHA256_FORMAT")
    else:
        if w_shard_s != CANONICAL_CIRCUITS_SHARD_SHA256 or v_shard_s != CANONICAL_CIRCUITS_SHARD_SHA256:
            reasons.append("NON_CANONICAL_CIRCUITS_SHARD")
        if w_shard_s != v_shard_s:
            reasons.append("CIRCUITS_SHARD_SHA256_MISMATCH")

    # Circuit tensor count & Universe-60 profile checks when present
    for key, expected, err in (
        ("circuits_tensor_count", CANONICAL_CIRCUITS_TENSOR_COUNT, "CIRCUITS_TENSOR_COUNT_MISMATCH"),
        ("universe_tools", CANONICAL_UNIVERSE_TOOLS, "UNIVERSE_TOOLS_COUNT_MISMATCH"),
        ("universe_atomic_actions", CANONICAL_UNIVERSE_ATOMIC_ACTIONS, "UNIVERSE_ACTIONS_COUNT_MISMATCH"),
    ):
        wv = _extract_fp(w, key)
        vv = _extract_fp(v, key)
        if (wv is not None and wv != expected) or (vv is not None and vv != expected):
            reasons.append(err)

    # 3. Defense-in-depth repo_id, quantization format, and speculative draft separation
    w_repo = str(w.get("repo_id") or "").strip()
    v_repo = str(v.get("repo_id") or "").strip()
    if w_repo and v_repo and w_repo != v_repo:
        reasons.append("MODEL_REPO_MISMATCH")

    w_quant = _extract_quant(w)
    v_quant = _extract_quant(v)
    if w_quant and v_quant and w_quant != v_quant:
        reasons.append("QUANT_FORMAT_MISMATCH")

    w_draft = bool(w.get("is_speculative_draft", False))
    v_draft = bool(v.get("is_speculative_draft", False))
    if w_draft != v_draft:
        reasons.append("SPECULATIVE_DRAFT_ROLE_MISMATCH")

    # 4. Canonical decoding_spec compatibility
    _compare_decoding_specs(
        _extract_decoding_spec(w),
        _extract_decoding_spec(v),
        reasons,
        require_exact=require_exact_decoding_spec,
    )

    # 5. Registry allowlist validation (when a canonical registry is passed)
    reg_entry: ModelEntry | None = None
    if registry is not None:
        reg_entry = registry.get_by_weights_sha256(w_weights_s) if is_valid_sha256_hex(w_weights_s) else None
        if reg_entry is None:
            reasons.append("UNREGISTERED_MODEL_FINGERPRINT")
        else:
            if w_repo and w_repo != reg_entry.repo_id:
                reasons.append("REGISTRY_REPO_ID_MISMATCH")
            if v_repo and v_repo != reg_entry.repo_id:
                reasons.append("REGISTRY_VERIFIER_REPO_ID_MISMATCH")
            if w_tmpl_s != reg_entry.chat_template_sha256 or v_tmpl_s != reg_entry.chat_template_sha256:
                reasons.append("REGISTRY_CHAT_TEMPLATE_MISMATCH")
            if w_quant and w_quant != reg_entry.quant_format:
                reasons.append("REGISTRY_QUANT_FORMAT_MISMATCH")
            if v_quant and v_quant != reg_entry.quant_format:
                reasons.append("REGISTRY_VERIFIER_QUANT_FORMAT_MISMATCH")
            if bool(w_draft) != reg_entry.is_speculative_draft or bool(v_draft) != reg_entry.is_speculative_draft:
                reasons.append("REGISTRY_DRAFT_FLAG_MISMATCH")
            # Enforce canonical required reasoning_budget (e.g. Qwen3.6-35B-A3B = 512)
            req_budget = reg_entry.decoding_spec.get("reasoning_budget")
            if req_budget is not None:
                w_ds = _extract_decoding_spec(w) or {}
                v_ds = _extract_decoding_spec(v) or {}
                if w_ds.get("reasoning_budget") != req_budget or v_ds.get("reasoning_budget") != req_budget:
                    reasons.append("CANONICAL_REASONING_BUDGET_REQUIRED")

    # 6. Cross-hardware tolerance resolution & anti-inflation ceiling
    hw_pair = _infer_hardware_pair(w, v, hardware_profile)
    w_eps = _resolve_eps_tie_mn(w, hw_pair)
    v_eps = _resolve_eps_tie_mn(v, hw_pair)
    reg_eps = _resolve_eps_tie_mn(reg_entry.to_dict(), hw_pair) if reg_entry is not None else None

    for label, val in (("worker", w_eps), ("verifier", v_eps)):
        if val is not None:
            if val <= 0:
                reasons.append(f"INVALID_EPS_TIE_MN:{label}")
            elif val > MAX_ALLOWED_EPS_TIE_MN:
                reasons.append(f"EPS_TIE_EXCEEDS_CANONICAL_CEILING:{label}")
            elif reg_eps is not None and val > reg_eps:
                reasons.append(f"EPS_TIE_EXCEEDS_MODEL_CANONICAL:{label}")

    eps_candidates = [x for x in (w_eps, v_eps, reg_eps) if isinstance(x, int) and x > 0]
    effective_eps = min(eps_candidates) if eps_candidates else DEFAULT_EPS_TIE_MN

    # Minimum match ratio bps validation
    w_tol = _extract_tolerances(w)
    v_tol = _extract_tolerances(v)
    min_match_candidates: list[int] = []
    for label, tol_map in (("worker", w_tol), ("verifier", v_tol)):
        if "min_match_bps" in tol_map and tol_map["min_match_bps"] is not None:
            mm = tol_map["min_match_bps"]
            if isinstance(mm, bool) or not isinstance(mm, int):
                reasons.append(f"INVALID_MIN_MATCH_BPS:{label}")
            elif mm < MIN_ALLOWED_MIN_MATCH_BPS or mm > MAX_ALLOWED_MIN_MATCH_BPS:
                reasons.append(f"MIN_MATCH_BPS_OUT_OF_BOUNDS:{label}")
            else:
                min_match_candidates.append(mm)
    if reg_entry is not None:
        min_match_candidates.append(int(reg_entry.verification_tolerances["min_match_bps"]))
    effective_min_match_bps = max(min_match_candidates) if min_match_candidates else DEFAULT_MIN_MATCH_BPS

    dedup_reasons = tuple(dict.fromkeys(reasons))
    ok = len(dedup_reasons) == 0

    matched_model_id = (
        reg_entry.model_id
        if reg_entry is not None
        else (str(w.get("model_id")) if w.get("model_id") else None)
    )
    matched_repo_id = (
        reg_entry.repo_id
        if reg_entry is not None
        else (w_repo or v_repo or None)
    )

    return VerificationCompatibility(
        compatible=ok,
        reasons=dedup_reasons,
        effective_eps_tie_mn=effective_eps if ok else None,
        min_match_bps=effective_min_match_bps if ok else None,
        hardware_pair=hw_pair,
        matched_model_id=matched_model_id if ok else None,
        matched_repo_id=matched_repo_id if ok else None,
        matched_weights_sha256=w_weights_s if ok else None,
    )


# ---------------------------------------------------------------------------
# Typed Registry Container & Validator
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ModelEntry:
    """Immutable view of a single registered model entry."""

    raw: dict[str, Any]

    @property
    def model_id(self) -> str:
        return str(self.raw["model_id"])

    @property
    def repo_id(self) -> str:
        return str(self.raw["repo_id"])

    @property
    def display_name(self) -> str:
        return str(self.raw["display_name"])

    @property
    def lab(self) -> str:
        return str(self.raw["lab"])

    @property
    def is_speculative_draft(self) -> bool:
        return bool(self.raw.get("is_speculative_draft", False))

    @property
    def quant_format(self) -> str:
        return str(self.raw["quantization"]["canonical_format"]).upper()

    @property
    def model_weights_sha256(self) -> str:
        return str(self.raw["fingerprints"]["model_weights_sha256"]).lower()

    @property
    def chat_template_sha256(self) -> str:
        return str(self.raw["fingerprints"]["chat_template_sha256"]).lower()

    @property
    def circuits_shard_sha256(self) -> str:
        return str(self.raw["fingerprints"]["circuits_shard_sha256"]).lower()

    @property
    def entry_fingerprint_sha256(self) -> str:
        return str(self.raw["fingerprints"]["entry_fingerprint_sha256"]).lower()

    @property
    def decoding_spec(self) -> dict[str, Any]:
        return copy.deepcopy(self.raw["decoding_spec"])

    @property
    def verification_tolerances(self) -> dict[str, Any]:
        return copy.deepcopy(self.raw["verification_tolerances"])

    @property
    def eps_tie_mn(self) -> int:
        return int(self.raw["verification_tolerances"]["eps_tie_mn"])

    @property
    def hardware_footprint(self) -> dict[str, Any]:
        return copy.deepcopy(self.raw["hardware_footprint"])

    def to_dict(self) -> dict[str, Any]:
        return copy.deepcopy(self.raw)


class ModelRegistry:
    """Canonical 15-Model Multi-Lab Fingerprint Registry."""

    def __init__(self, data: Mapping[str, Any]) -> None:
        self._data: dict[str, Any] = json.loads(json.dumps(data))
        self._entries: tuple[ModelEntry, ...] = tuple(
            ModelEntry(m) for m in self._data.get("models", [])
        )
        self._by_id: dict[str, ModelEntry] = {e.model_id: e for e in self._entries}
        self._by_repo: dict[str, ModelEntry] = {e.repo_id: e for e in self._entries}
        self._by_weights: dict[str, ModelEntry] = {e.model_weights_sha256: e for e in self._entries}

    @classmethod
    def load_default(cls) -> "ModelRegistry":
        if DEFAULT_REGISTRY_PATH.exists():
            return cls.from_json_file(DEFAULT_REGISTRY_PATH)
        return cls(build_canonical_registry_dict())

    @classmethod
    def from_json_file(cls, path: Path | str) -> "ModelRegistry":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls(raw)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "ModelRegistry":
        return cls(data)

    @property
    def entries(self) -> tuple[ModelEntry, ...]:
        return self._entries

    @property
    def merkle_root(self) -> str:
        return str(self._data.get("registry_merkle_root") or "")

    def to_dict(self) -> dict[str, Any]:
        return json.loads(json.dumps(self._data))

    def get(self, identifier: str) -> ModelEntry | None:
        """Lookup a model by `model_id`, `repo_id`, or `model_weights_sha256`."""
        key = str(identifier or "").strip()
        if not key:
            return None
        if key in self._by_id:
            return self._by_id[key]
        if key in self._by_repo:
            return self._by_repo[key]
        low = key.lower()
        if low in self._by_weights:
            return self._by_weights[low]
        for e in self._entries:
            if e.model_id.lower() == low or e.repo_id.lower() == low:
                return e
        return None

    def get_by_weights_sha256(self, weights_sha256: str) -> ModelEntry | None:
        return self._by_weights.get(str(weights_sha256 or "").strip().lower())

    def list_by_lab(self, lab: str) -> list[ModelEntry]:
        target = str(lab or "").strip().lower()
        return [
            e
            for e in self._entries
            if e.lab.lower() == target or str(e.raw.get("lab_slug") or "").lower() == target
        ]

    def list_local_uat_models(self, *, live_e2e_only: bool = False) -> list[ModelEntry]:
        valid_statuses = (
            ("live_generative_e2e_uat",)
            if live_e2e_only
            else (
                "live_generative_e2e_uat",
                "real_weight_hip_draft_receipt",
                "real_weight_hip_nvme_partial_receipt",
            )
        )
        matched = [
            e for e in self._entries if e.hardware_footprint.get("uat_status") in valid_statuses
        ]
        matched.sort(
            key=lambda e: (
                e.hardware_footprint.get("uat_rank")
                if e.hardware_footprint.get("uat_rank") is not None
                else 999,
                e.model_id,
            )
        )
        return matched

    def list_fitting_vram(
        self,
        vram_budget_gib: float = UAT_VRAM_VULKAN_WSL2_ROCM_GIB,
        *,
        headroom_gib: float = UAT_DEFAULT_HEADROOM_GIB,
        exclude_drafts: bool = False,
    ) -> list[dict[str, Any]]:
        usable = max(0.0, float(vram_budget_gib) - float(headroom_gib))
        usable_mgib = int(round(usable * 1000))
        results: list[dict[str, Any]] = []
        for e in self._entries:
            if exclude_drafts and e.is_speculative_draft:
                continue
            req = e.hardware_footprint.get("full_model_vram_min_gib")
            if req is None or req <= 0:
                continue
            req_mgib = int(round(float(req) * 1000))
            slots = usable_mgib // req_mgib
            if slots >= 1:
                results.append(
                    {
                        "model_id": e.model_id,
                        "repo_id": e.repo_id,
                        "lab": e.lab,
                        "quant_format": e.quant_format,
                        "vram_min_gib": float(req),
                        "max_concurrent_slots": int(slots),
                        "uat_status": e.hardware_footprint.get("uat_status"),
                    }
                )
        results.sort(key=lambda r: (-r["max_concurrent_slots"], r["vram_min_gib"], r["model_id"]))
        return results

    def to_p4i_peer_descriptor(
        self,
        identifier: str,
        *,
        peer_id: str,
        pubkey_hex: str,
        bond_sats: int = 100_000,
        status: str = "ACTIVE",
        hardware_vendor: str = "amd",
        gpu_arch: str = "gfx1151",
        backend: str = "llama-vulkan",
        decoding_overrides: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Build a live `p4i/v2` peer descriptor anchored to a canonical registry entry."""
        entry = self.get(identifier)
        if entry is None:
            raise KeyError(f"Unknown canonical model identifier: {identifier!r}")
        _require_exact_int(bond_sats, "bond_sats", minimum=0)
        dspec = dict(entry.decoding_spec)
        if decoding_overrides:
            dspec.update(decoding_overrides)
        return {
            "peer_id": str(peer_id),
            "pubkey_hex": str(pubkey_hex).strip().lower(),
            "bond_sats": bond_sats,
            "status": str(status).strip().upper(),
            "model_id": entry.model_id,
            "repo_id": entry.repo_id,
            "lab": entry.lab,
            "quant_format": entry.quant_format,
            "is_speculative_draft": entry.is_speculative_draft,
            "model_weights_sha256": entry.model_weights_sha256,
            "chat_template_sha256": entry.chat_template_sha256,
            "circuits_shard_sha256": entry.circuits_shard_sha256,
            "circuits_tensor_count": CANONICAL_CIRCUITS_TENSOR_COUNT,
            "universe_tools": CANONICAL_UNIVERSE_TOOLS,
            "universe_atomic_actions": CANONICAL_UNIVERSE_ATOMIC_ACTIONS,
            "decoding_spec": dspec,
            "verification_tolerances": entry.verification_tolerances,
            "hardware_vendor": hardware_vendor,
            "gpu_arch": gpu_arch,
            "backend": backend,
        }

    def select_compatible_verifiers(
        self,
        worker_entry: Any,
        candidates: Sequence[Any],
        *,
        require_distinct_identity: bool = True,
        require_exact_decoding_spec: bool = True,
        hardware_profile: str = "cross_vendor_gpu",
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Partition candidate verifiers into `(eligible, rejected)` using strict `can_verify`."""
        eligible: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        for cand in candidates:
            res = can_verify(
                worker_entry,
                cand,
                require_distinct_identity=require_distinct_identity,
                require_exact_decoding_spec=require_exact_decoding_spec,
                hardware_profile=hardware_profile,
                registry=self,
            )
            record = {"candidate": cand, "compatibility": res.to_dict()}
            if res.compatible:
                eligible.append(record)
            else:
                rejected.append(record)
        return eligible, rejected

    def validate(self) -> list[str]:
        """Run exhaustive structural, inventory, and cryptographic integrity checks."""
        errors: list[str] = []

        if self._data.get("schema") != SCHEMA_ID:
            errors.append(f"Unexpected schema: {self._data.get('schema')!r}")
        if self._data.get("protocol") != PROTOCOL_VERSION:
            errors.append(f"Unexpected protocol: {self._data.get('protocol')!r}")

        shard = self._data.get("circuits_shard")
        if not isinstance(shard, Mapping):
            errors.append("Missing circuits_shard block")
        else:
            if shard.get("sha256") != CANONICAL_CIRCUITS_SHARD_SHA256:
                errors.append("circuits_shard.sha256 mismatch")
            if shard.get("tensor_count") != CANONICAL_CIRCUITS_TENSOR_COUNT:
                errors.append("circuits_shard.tensor_count != 252")
            if shard.get("universe_tools_total") != CANONICAL_UNIVERSE_TOOLS:
                errors.append("circuits_shard.universe_tools_total != 60")
            if shard.get("universe_atomic_actions_total") != CANONICAL_UNIVERSE_ATOMIC_ACTIONS:
                errors.append("circuits_shard.universe_atomic_actions_total != 261")

        models = self._data.get("models")
        if not isinstance(models, list):
            errors.append("models must be a list")
            return errors

        if len(models) != EXPECTED_MODEL_COUNT:
            errors.append(f"Expected {EXPECTED_MODEL_COUNT} models, got {len(models)}")

        seen_ids: set[str] = set()
        seen_repos: set[str] = set()
        seen_weights: set[str] = set()
        lab_counts: dict[str, int] = {}

        for m in models:
            mid = str(m.get("model_id") or "")
            repo = str(m.get("repo_id") or "")
            lab = str(m.get("lab") or "")
            if not mid or mid in seen_ids:
                errors.append(f"Duplicate or empty model_id: {mid!r}")
            seen_ids.add(mid)

            if not repo.startswith("staccs/") or repo in seen_repos:
                errors.append(f"Invalid or duplicate repo_id: {repo!r}")
            seen_repos.add(repo)

            lab_counts[lab] = lab_counts.get(lab, 0) + 1

            if not is_valid_git_oid(m.get("hf_head_sha")):
                errors.append(f"{mid}: invalid hf_head_sha")

            fp = m.get("fingerprints") or {}
            w_sha = fp.get("model_weights_sha256")
            if not is_valid_sha256_hex(w_sha):
                errors.append(f"{mid}: invalid model_weights_sha256")
            elif w_sha in seen_weights:
                errors.append(f"{mid}: duplicate model_weights_sha256")
            else:
                seen_weights.add(w_sha)

            if fp.get("weights_fingerprint_basis") == "hf_commit_and_safetensors_index_sha256":
                up = m.get("upstream") or {}
                expected_pin = compute_hf_weights_pin_sha256(
                    up.get("repo_id", ""),
                    up.get("commit_sha", ""),
                    fp.get("model_index_sha256", ""),
                )
                if w_sha != expected_pin:
                    errors.append(f"{mid}: model_weights_sha256 does not match deterministic HF pin")

            if not is_valid_sha256_hex(fp.get("chat_template_sha256")):
                errors.append(f"{mid}: invalid chat_template_sha256")
            if fp.get("circuits_shard_sha256") != CANONICAL_CIRCUITS_SHARD_SHA256:
                errors.append(f"{mid}: non-canonical circuits_shard_sha256")
            if fp.get("circuits_tensor_count") != CANONICAL_CIRCUITS_TENSOR_COUNT:
                errors.append(f"{mid}: circuits_tensor_count != 252")
            if fp.get("universe_tools") != CANONICAL_UNIVERSE_TOOLS:
                errors.append(f"{mid}: universe_tools != 60")
            if fp.get("universe_atomic_actions") != CANONICAL_UNIVERSE_ATOMIC_ACTIONS:
                errors.append(f"{mid}: universe_atomic_actions != 261")

            recomputed_fp = compute_entry_fingerprint_sha256(m)
            if fp.get("entry_fingerprint_sha256") != recomputed_fp:
                errors.append(f"{mid}: entry_fingerprint_sha256 mismatch")

            # Verify canonical exact-integer tolerances
            tol = m.get("verification_tolerances") or {}
            eps = tol.get("eps_tie_mn")
            same_eps = tol.get("same_hardware_eps_tie_mn")
            mm = tol.get("min_match_bps")
            if isinstance(eps, bool) or not isinstance(eps, int) or not (1 <= eps <= MAX_ALLOWED_EPS_TIE_MN):
                errors.append(f"{mid}: invalid eps_tie_mn {eps!r}")
            if isinstance(same_eps, bool) or not isinstance(same_eps, int) or not (1 <= same_eps <= (eps if isinstance(eps, int) else 0)):
                errors.append(f"{mid}: invalid same_hardware_eps_tie_mn {same_eps!r}")
            if isinstance(mm, bool) or not isinstance(mm, int) or not (MIN_ALLOWED_MIN_MATCH_BPS <= mm <= MAX_ALLOWED_MIN_MATCH_BPS):
                errors.append(f"{mid}: invalid min_match_bps {mm!r}")

            # Verify canonical decoding_spec invariants
            dspec = m.get("decoding_spec") or {}
            if dspec.get("temperature") != 0 or dspec.get("top_k") != 1:
                errors.append(f"{mid}: canonical decoding_spec must default to greedy (temperature=0, top_k=1)")
            if repo == "staccs/Qwen3.6-35B-A3B-Qwencoin" and dspec.get("reasoning_budget") != 512:
                errors.append(f"{mid}: Qwen3.6-35B-A3B must pin reasoning_budget=512")

        if lab_counts != EXPECTED_LAB_COUNTS:
            errors.append(f"Lab counts mismatch: expected {EXPECTED_LAB_COUNTS}, got {lab_counts}")

        recomputed_root = compute_registry_merkle_root(models)
        if self._data.get("registry_merkle_root") != recomputed_root:
            errors.append("registry_merkle_root mismatch")

        return errors


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Canonical 15-Model Multi-Lab Fingerprint Registry for p4i/v2 Verification."
    )
    parser.add_argument(
        "--registry",
        type=Path,
        default=DEFAULT_REGISTRY_PATH,
        help="Path to P4I-MODEL-REGISTRY.json (default: sibling P4I-MODEL-REGISTRY.json).",
    )
    parser.add_argument("--validate", action="store_true", help="Validate registry integrity and exit.")
    parser.add_argument("--summary", action="store_true", help="Print JSON summary of all 15 models and 6 labs.")
    parser.add_argument("--show", type=str, default="", help="Print full JSON entry for a model_id, repo_id, or hash.")
    parser.add_argument(
        "--check-pair",
        nargs=2,
        metavar=("WORKER_MODEL", "VERIFIER_MODEL"),
        help="Run strict can_verify(worker, verifier) check between two registered models.",
    )
    parser.add_argument(
        "--write-json",
        action="store_true",
        help="Regenerate P4I-MODEL-REGISTRY.json deterministically from canonical seed data.",
    )
    args = parser.parse_args(argv)

    if args.write_json:
        data = build_canonical_registry_dict()
        reg = ModelRegistry(data)
        errs = reg.validate()
        if errs:
            print(json.dumps({"ok": False, "errors": errs}, indent=2), file=sys.stderr)
            return 1
        args.registry.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(
            json.dumps(
                {
                    "ok": True,
                    "written": args.registry.name,
                    "models": len(reg.entries),
                    "registry_merkle_root": reg.merkle_root,
                },
                indent=2,
            )
        )
        return 0

    reg = ModelRegistry.from_json_file(args.registry) if args.registry.exists() else ModelRegistry.load_default()

    if args.validate:
        errs = reg.validate()
        print(
            json.dumps(
                {
                    "ok": len(errs) == 0,
                    "models": len(reg.entries),
                    "labs": len(EXPECTED_LAB_COUNTS),
                    "circuits_shard_sha256": CANONICAL_CIRCUITS_SHARD_SHA256,
                    "registry_merkle_root": reg.merkle_root,
                    "errors": errs,
                },
                indent=2,
            )
        )
        return 0 if not errs else 1

    if args.show:
        entry = reg.get(args.show)
        if entry is None:
            print(json.dumps({"ok": False, "error": f"Model not found: {args.show}"}), file=sys.stderr)
            return 1
        print(json.dumps(entry.to_dict(), indent=2))
        return 0

    if args.check_pair:
        w = reg.get(args.check_pair[0])
        v = reg.get(args.check_pair[1])
        if w is None or v is None:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": "One or both models not found in registry",
                        "worker_found": w is not None,
                        "verifier_found": v is not None,
                    },
                    indent=2,
                ),
                file=sys.stderr,
            )
            return 1
        w_peer = reg.to_p4i_peer_descriptor(w.model_id, peer_id="worker-a", pubkey_hex="11" * 32)
        v_peer = reg.to_p4i_peer_descriptor(v.model_id, peer_id="verifier-b", pubkey_hex="22" * 32)
        res = can_verify(w_peer, v_peer, registry=reg)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.compatible else 2

    # Default / --summary
    summary = {
        "schema": SCHEMA_ID,
        "protocol": PROTOCOL_VERSION,
        "circuits_shard_sha256": CANONICAL_CIRCUITS_SHARD_SHA256,
        "circuits_tensor_count": CANONICAL_CIRCUITS_TENSOR_COUNT,
        "universe_tools": CANONICAL_UNIVERSE_TOOLS,
        "universe_atomic_actions": CANONICAL_UNIVERSE_ATOMIC_ACTIONS,
        "registry_merkle_root": reg.merkle_root,
        "labs_summary": reg.to_dict()["labs_summary"],
        "models": [
            {
                "model_id": e.model_id,
                "repo_id": e.repo_id,
                "lab": e.lab,
                "quant": e.quant_format,
                "eps_tie_mn": e.eps_tie_mn,
                "reasoning_budget": e.decoding_spec.get("reasoning_budget"),
                "uat_vram_gib": e.hardware_footprint.get("uat_vram_gib"),
                "uat_status": e.hardware_footprint.get("uat_status"),
            }
            for e in reg.entries
        ],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
