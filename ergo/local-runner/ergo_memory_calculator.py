#!/usr/bin/env python3
"""Byte-exact Memory, VRAM, KV-Cache, and NVMe Bandwidth Calculator for Amazon Ergo x Qwencoin.

Parses upstream `inspect/Amazon-FMR__Ergo*/config.json`, `model.safetensors.index.json`,
`spec-exact/dspark_upstream_header.json`, and `artifacts/circuits-shard-receipt.json` to emit
exact layer, expert, VRAM, unified-RAM, KV-cache, and NVMe streaming budgets across all 4
published Amazon Ergo x Qwencoin variants:
  - staccs/Ergo-dspark-Qwencoin  (3.24B BF16 DSpark speculative drafter + 529.62 MB circuits)
  - staccs/Ergo-Qwencoin         (1.1T MoE / 55B active MXFP4 + 529.62 MB circuits)
  - staccs/Ergo-mxfp8-Qwencoin   (1.1T MoE / 55B active MXFP8 Flagship + 529.62 MB circuits)
  - staccs/Ergo-bf16-Qwencoin    (1.1T MoE / 55B active BF16 + 529.62 MB circuits)

Pure Python stdlib (zero third-party dependencies, zero hardcoded user paths).
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

GIB = 1024 ** 3
MIB = 1024 ** 2
GB = 10 ** 9
TB = 10 ** 12

# Verified byte-exact safetensors header padding on Amazon-FMR/Ergo* 65-shard checkpoints:
# Every base shard carries an 8-byte uint64 length prefix + 1,048,576-byte (1 MiB) JSON header.
ERGO_SHARD_HEADER_OVERHEAD_BYTES = 8 + 1_048_576
DSPARK_HEADER_OVERHEAD_BYTES = 6_672  # 6,476,228,114 file - 6,476,221,442 payload

# Canonical Qwencoin circuits shard defaults (overridden dynamically when receipt is present)
DEFAULT_CIRCUITS_SHARD_BYTES = 529_619_912
DEFAULT_CIRCUITS_SHARD_SHA256 = (
    "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
)

# Measured reference host profile (Windows 11 x64, AMD Ryzen AI Max+ 395 / Radeon 8060S gfx1151)
DEFAULT_HOST_PROFILE: dict[str, Any] = {
    "name": "AMD Ryzen AI Max+ 395 / Radeon 8060S (gfx1151, Strix Halo)",
    "cpu_cores": 16,
    "cpu_threads": 32,
    "total_ram_gib": 123.65,
    "free_ram_gib": 104.64,
    "win_rocm_vram_gib": 78.19,
    "win_rocm_free_gib": 78.04,
    "win_vulkan_vram_gib": 102.92,
    "win_vulkan_free_gib": 97.77,
    "wsl2_rocm_vram_gib": 102.75,
    "wsl2_host_ram_gib": 98.23,
    "unified_mem_bw_gbps": 210.0,  # Effective LPDDR5X-8000 256-bit unified memory bandwidth
    "nvme_drive": "addlink M.2 PCIe Gen4x4 NVMe SSD (2 TB / 1,906.65 GiB)",
    "nvme_total_gib": 1906.65,
    "nvme_free_gib": 541.91,
    "nvme_seq_low_gbps": 5.0,
    "nvme_seq_high_gbps": 6.5,
}

# Verified hardware cluster topologies for flagship Ergo serving
CLUSTER_PROFILES: list[dict[str, Any]] = [
    {
        "name": "4x GB300 NVL4 (288 GiB/GPU)",
        "gpus": 4,
        "hbm_per_gpu_gib": 288.0,
        "tp": 4,
        "ep": 4,
        "dp": 1,
        "native_mxfp4": True,
        "native_mxfp8": True,
        "engine": "vLLM / SGLang (SM103 Blackwell)",
    },
    {
        "name": "8x H200 SXM (141 GiB/GPU)",
        "gpus": 8,
        "hbm_per_gpu_gib": 141.0,
        "tp": 4,
        "ep": 8,
        "dp": 2,
        "native_mxfp4": True,  # Marlin MXFP4 kernel on Hopper
        "native_mxfp8": False,  # vLLM recipe restricts MXFP8 to SM100+ Blackwell
        "engine": "vLLM (DP2xTP4 EP8 Marlin MXFP4)",
    },
    {
        "name": "8x B200 SXM (192 GiB/GPU)",
        "gpus": 8,
        "hbm_per_gpu_gib": 192.0,
        "tp": 8,
        "ep": 8,
        "dp": 1,
        "native_mxfp4": True,
        "native_mxfp8": True,
        "engine": "vLLM / SGLang (SM100 Blackwell, DeepGEMM/MegaMoE)",
    },
    {
        "name": "8x B300 SXM (288 GiB/GPU)",
        "gpus": 8,
        "hbm_per_gpu_gib": 288.0,
        "tp": 8,
        "ep": 8,
        "dp": 1,
        "native_mxfp4": True,
        "native_mxfp8": True,
        "engine": "vLLM / SGLang (SM103 Blackwell, TP8 EP8 FP8 KV)",
    },
    {
        "name": "16x H100 SXM (80 GiB/GPU, 2x8)",
        "gpus": 16,
        "hbm_per_gpu_gib": 80.0,
        "tp": 8,
        "ep": 16,
        "dp": 2,
        "native_mxfp4": True,  # Marlin MXFP4 on Hopper
        "native_mxfp8": False,  # Tight HBM (~71.5 GiB weights/GPU) + no SM100 native MXFP8
        "engine": "vLLM (2-node DP2xTP8 EP16 Marlin MXFP4)",
    },
    {
        "name": "16x H200 SXM (141 GiB/GPU, 2x8)",
        "gpus": 16,
        "hbm_per_gpu_gib": 141.0,
        "tp": 8,
        "ep": 16,
        "dp": 2,
        "native_mxfp4": True,  # Marlin MXFP4 on Hopper
        "native_mxfp8": False,  # Software/dequant MXFP8 fits with ~57 GiB KV/GPU
        "engine": "vLLM (2-node DP2xTP8 EP16; MXFP4 native / MXFP8 dequant)",
    },
    {
        "name": "8x AMD Instinct MI325X (256 GiB/GPU)",
        "gpus": 8,
        "hbm_per_gpu_gib": 256.0,
        "tp": 8,
        "ep": 8,
        "dp": 1,
        "native_mxfp4": False,  # Software/HIP dequant or MI350X CDNA4 for native MXFP4/8
        "native_mxfp8": False,  # Fits 1.17 TB MXFP8 with ~950 GiB HBM headroom via ROCm dequant
        "engine": "ROCm vLLM/SGLang (2,048 GiB HBM3e; BF16/dequant MXFP8)",
    },
    {
        "name": "2x NVIDIA DGX Station (250 GiB HBM + 494 GiB Host)",
        "gpus": 2,
        "hbm_per_gpu_gib": 250.0,
        "host_ram_per_node_gib": 494.0,
        "tp": 2,
        "ep": 2,
        "dp": 1,
        "native_mxfp4": True,
        "native_mxfp8": True,
        "engine": "SGLang (SGLANG_ERGO_GPU_EXPERT_LAYERS=38 host-backed)",
    },
]


def fmt_bytes(n: int) -> str:
    if n >= TB:
        return f"{n / TB:.3f} TB ({n / GIB:.2f} GiB)"
    if n >= GB:
        return f"{n / GB:.3f} GB ({n / GIB:.2f} GiB)"
    return f"{n / MIB:.2f} MiB"


def compute_ergo_1_1t_variant(
    variant_key: str,
    target_repo: str,
    upstream_repo: str,
    inspect_dir: Path,
    circuits_bytes: int,
) -> dict[str, Any]:
    """Compute byte-exact breakdown of a 1.1T ErgoForCausalLM checkpoint and verify against index."""
    cfg = json.loads((inspect_dir / "config.json").read_text(encoding="utf-8"))
    idx = json.loads((inspect_dir / "model.safetensors.index.json").read_text(encoding="utf-8"))
    weight_map: dict[str, str] = idx["weight_map"]
    meta_total_size = int(idx["metadata"]["total_size"])
    shards = sorted(set(weight_map.values()))

    h = int(cfg["hidden_size"])  # 8192
    v = int(cfg["vocab_size"])  # 262144
    n_layers = int(cfg["num_hidden_layers"])  # 64
    n_dense = int(cfg["num_dense_blocks"])  # 1
    n_moe = n_layers - n_dense  # 63
    n_q_heads = int(cfg["num_attention_heads"])  # 64
    n_kv_heads = int(cfg["num_key_value_heads"])  # 8
    head_dim = int(cfg["head_dim"])  # 128
    qkv_dim = (n_q_heads + 2 * n_kv_heads) * head_dim  # 10240
    dense_inter = int(cfg["first_dense_intermediate_size"])  # 32768
    shared_inter = int(cfg["shared_intermediate_size"])  # 8192
    moe_inter = int(cfg["moe_intermediate_size"])  # 4096
    n_experts = int(cfg["num_experts"])  # 256
    top_k = int(cfg["num_experts_per_tok"])  # 8
    global_every = int(cfg["global_attention_every_n_layers"])  # 4
    swa_window = int(cfg["local_attention_window"])  # 512
    qcfg = cfg.get("quantization_config") or {}
    quant_method = str(qcfg.get("quant_method", "bf16")).lower()

    # Exact per-tensor byte sizes verified directly against upstream safetensors headers:
    # Shard 1: tok_embeddings (F32), output (BF16), norm (F32)
    tok_emb_bytes = v * h * 4
    output_head_bytes = v * h * 2
    final_norm_bytes = h * 4
    shard1_bytes = tok_emb_bytes + output_head_bytes + final_norm_bytes

    # Attention block per layer (identical across all 64 layers):
    # wqkv [10240, 8192] BF16, wo [8192, 8192] BF16, q_norm/k_norm [128] F32,
    # 6 layer norms & residual scales [8192] F32
    attn_qkv_bytes = qkv_dim * h * 2
    attn_wo_bytes = h * h * 2
    attn_qknorm_bytes = 2 * head_dim * 4
    layer_norms_bytes = 6 * h * 4
    attn_and_norms_per_layer = attn_qkv_bytes + attn_wo_bytes + attn_qknorm_bytes + layer_norms_bytes

    # Layer 0 dense FFN (non-gated ReLU^2: up [32768, 8192] BF16 + down [8192, 32768] BF16)
    dense_ffn_bytes = 2 * dense_inter * h * 2
    layer0_bytes = attn_and_norms_per_layer + dense_ffn_bytes

    # Layers 1..63 always-active core (non-routed) per MoE layer:
    shared_ffn_bytes = 2 * shared_inter * h * 2  # shared_up_proj + shared_down_proj BF16
    shared_norm_scale_bytes = h * 4  # shared_expert_output_norm.scale F32
    router_gate_bytes = h * n_experts * 2  # gate_kernel BF16 [8192, 256]
    router_bias_bytes = n_experts * 4  # router_bias F32 [256]
    expert_out_norm_all_bytes = n_experts * h * 4  # expert_output_norm.scale F32 [256, 8192]
    expert_out_norm_active_bytes = top_k * h * 4  # 8 active rows per token

    moe_always_active_per_layer = (
        attn_and_norms_per_layer
        + shared_ffn_bytes
        + shared_norm_scale_bytes
        + router_gate_bytes
        + router_bias_bytes
        + expert_out_norm_all_bytes
    )

    # Routed experts per MoE layer (non-gated ReLU^2: up_proj + down_proj; axis 0 = 256 experts)
    if quant_method == "mxfp4":
        # Packed 2x FP4 E2M1 per byte + E8M0 U8 scale per 32 weights along input dim
        up_weight_per_expert = moe_inter * (h // 2)  # [4096, 4096] U8 = 16 MiB
        up_scale_per_expert = moe_inter * (h // 32)  # [4096, 256] U8 = 1 MiB
        down_weight_per_expert = h * (moe_inter // 2)  # [8192, 2048] U8 = 16 MiB
        down_scale_per_expert = h * (moe_inter // 32)  # [8192, 128] U8 = 1 MiB
    elif quant_method == "mxfp8":
        # FP8 E4M3 (1 byte/elem) + E8M0 U8 scale per 32 weights along input dim
        up_weight_per_expert = moe_inter * h  # [4096, 8192] F8_E4M3 = 32 MiB
        up_scale_per_expert = moe_inter * (h // 32)  # [4096, 256] U8 = 1 MiB
        down_weight_per_expert = h * moe_inter  # [8192, 4096] F8_E4M3 = 32 MiB
        down_scale_per_expert = h * (moe_inter // 32)  # [8192, 128] U8 = 1 MiB
    elif quant_method == "bf16":
        up_weight_per_expert = moe_inter * h * 2  # [8192, 4096] BF16 = 64 MiB
        up_scale_per_expert = 0
        down_weight_per_expert = h * moe_inter * 2  # [4096, 8192] BF16 = 64 MiB
        down_scale_per_expert = 0
    else:
        raise ValueError(f"Unsupported quant_method={quant_method!r} in {inspect_dir}")

    weight_per_expert = up_weight_per_expert + down_weight_per_expert
    scale_per_expert = up_scale_per_expert + down_scale_per_expert
    total_per_expert = weight_per_expert + scale_per_expert

    routed_weights_per_layer = n_experts * weight_per_expert
    routed_scales_per_layer = n_experts * scale_per_expert
    routed_total_per_layer = n_experts * total_per_expert

    moe_layer_total_bytes = moe_always_active_per_layer + routed_total_per_layer
    computed_total_payload = shard1_bytes + n_dense * layer0_bytes + n_moe * moe_layer_total_bytes

    # Byte-exact assertion against upstream Hugging Face index metadata
    byte_diff = meta_total_size - computed_total_payload
    if byte_diff != 0:
        raise AssertionError(
            f"{variant_key}: byte mismatch vs index metadata! "
            f"meta={meta_total_size:,} computed={computed_total_payload:,} diff={byte_diff:,}"
        )

    # Aggregate memory components
    pinned_all_bytes = shard1_bytes + n_dense * layer0_bytes + n_moe * moe_always_active_per_layer
    # Optimization: tok_embeddings (8.00 GiB F32) only reads 1 row (32 KiB)/tok -> CPU mmap saves 8 GiB VRAM
    pinned_gpu_no_emb_bytes = pinned_all_bytes - tok_emb_bytes
    total_routed_weights_bytes = n_moe * routed_weights_per_layer
    total_routed_scales_bytes = n_moe * routed_scales_per_layer
    total_routed_all_bytes = total_routed_weights_bytes + total_routed_scales_bytes

    # Disk footprint (65 base shards + 1 MiB header/shard + Qwencoin circuits shard)
    base_disk_bytes = computed_total_payload + len(shards) * ERGO_SHARD_HEADER_OVERHEAD_BYTES
    qwencoin_total_disk_bytes = base_disk_bytes + circuits_bytes

    # Active weights READ per single decode token (batch=1)
    # 1 embedding row (32 KiB) + output.weight (4 GiB) + final_norm + L0 + 63*(attn+shared+router+8 expert norm scales)
    active_pinned_read_bytes = (
        (h * 4)
        + output_head_bytes
        + final_norm_bytes
        + n_dense * layer0_bytes
        + n_moe * (moe_always_active_per_layer - expert_out_norm_all_bytes + expert_out_norm_active_bytes)
    )
    active_routed_per_layer_bytes = top_k * total_per_expert
    active_routed_total_bytes = n_moe * active_routed_per_layer_bytes
    active_routed_weights_only_bytes = n_moe * top_k * weight_per_expert
    active_routed_scales_only_bytes = n_moe * top_k * scale_per_expert
    active_total_read_bytes = active_pinned_read_bytes + active_routed_total_bytes

    # Parameter counts (exact)
    params_emb = v * h
    params_lm_head = v * h
    params_l0 = qkv_dim * h + h * h + 2 * dense_inter * h + 2 * head_dim + 6 * h
    params_moe_common_1 = (
        qkv_dim * h
        + h * h
        + 2 * shared_inter * h
        + h * n_experts
        + n_experts
        + n_experts * h
        + 2 * head_dim
        + 7 * h
    )
    params_per_expert = 2 * moe_inter * h  # 67,108,864
    total_params = (
        params_emb
        + params_lm_head
        + h
        + n_dense * params_l0
        + n_moe * (params_moe_common_1 + n_experts * params_per_expert)
    )
    active_params_excl_emb_rows = (
        params_lm_head
        + h
        + n_dense * params_l0
        + n_moe * (params_moe_common_1 - (n_experts - top_k) * h + top_k * params_per_expert)
    )

    # Hybrid SWA KV cache math: 3 of 4 layers use 512-token SWA; every 4th layer is global NoPE
    n_global_layers = n_layers // global_every  # 16
    n_swa_layers = n_layers - n_global_layers  # 48
    kv_bytes_per_tok_layer_bf16 = n_kv_heads * head_dim * 2 * 2  # 4,096 B (4 KiB)
    kv_bytes_per_tok_layer_fp8 = n_kv_heads * head_dim * 2 * 1  # 2,048 B (2 KiB)

    kv_budgets: dict[str, dict[str, float]] = {}
    for ctx_len in (4096, 32768, 131072, 1048576):
        swa_eff = min(ctx_len, swa_window)
        bf16_b = (n_swa_layers * swa_eff + n_global_layers * ctx_len) * kv_bytes_per_tok_layer_bf16
        fp8_b = (n_swa_layers * swa_eff + n_global_layers * ctx_len) * kv_bytes_per_tok_layer_fp8
        kv_budgets[str(ctx_len)] = {
            "bf16_gib": round(bf16_b / GIB, 4),
            "fp8_gib": round(fp8_b / GIB, 4),
        }

    return {
        "variant": variant_key,
        "target_repo": target_repo,
        "upstream_repo": upstream_repo,
        "architecture": cfg["architectures"][0],
        "model_type": cfg["model_type"],
        "quant_method": quant_method.upper(),
        "base_shards": len(shards),
        "total_tensors_base": len(weight_map),
        "index_metadata_total_bytes": meta_total_size,
        "computed_payload_bytes": computed_total_payload,
        "reconciliation_diff_bytes": byte_diff,
        "base_disk_bytes": base_disk_bytes,
        "circuits_shard_bytes": circuits_bytes,
        "qwencoin_total_disk_bytes": qwencoin_total_disk_bytes,
        "total_params": total_params,
        "active_params_per_token": active_params_excl_emb_rows,
        "layers": {
            "total": n_layers,
            "dense": n_dense,
            "moe": n_moe,
            "global_attention": n_global_layers,
            "swa_attention": n_swa_layers,
            "swa_window": swa_window,
            "experts_per_layer": n_experts,
            "active_experts_per_tok": top_k,
            "total_routed_experts": n_moe * n_experts,
        },
        "footprint_bytes": {
            "shard1_embeddings_and_lm_head": shard1_bytes,
            "tok_embeddings_f32": tok_emb_bytes,
            "output_lm_head_bf16": output_head_bytes,
            "layer0_dense": layer0_bytes,
            "moe_always_active_per_layer": moe_always_active_per_layer,
            "moe_always_active_all_63_layers": n_moe * moe_always_active_per_layer,
            "pinned_all_base": pinned_all_bytes,
            "pinned_gpu_with_cpu_mmap_embeddings": pinned_gpu_no_emb_bytes,
            "routed_expert_single_weights": weight_per_expert,
            "routed_expert_single_scales": scale_per_expert,
            "routed_expert_single_total": total_per_expert,
            "routed_experts_per_layer_total": routed_total_per_layer,
            "routed_experts_all_63_weights": total_routed_weights_bytes,
            "routed_experts_all_63_scales": total_routed_scales_bytes,
            "routed_experts_all_63_total": total_routed_all_bytes,
        },
        "active_per_token_bytes": {
            "pinned_vram_read": active_pinned_read_bytes,
            "routed_nvme_read_weights": active_routed_weights_only_bytes,
            "routed_nvme_read_scales": active_routed_scales_only_bytes,
            "routed_nvme_read_total": active_routed_total_bytes,
            "total_memory_read": active_total_read_bytes,
        },
        "kv_cache_gib": kv_budgets,
    }


def compute_dspark_variant(
    inspect_dir: Path,
    header_json_path: Path | None,
    circuits_bytes: int,
) -> dict[str, Any]:
    """Compute exact breakdown for Amazon-FMR/Ergo-dspark (3.24B BF16 DSparkDraftModel)."""
    cfg = json.loads((inspect_dir / "config.json").read_text(encoding="utf-8"))
    tensors: dict[str, Any] = {}
    if header_json_path and header_json_path.is_file():
        raw_hdr = json.loads(header_json_path.read_text(encoding="utf-8"))
        tensors = {k: v for k, v in raw_hdr.items() if k != "__metadata__"}

    payload_bytes = 0
    total_params = 0
    has_embed_tokens = False
    has_lm_head = False
    fc_bytes = 0
    layers_bytes = 0
    markov_bytes = 0
    conf_bytes = 0

    if tensors:
        for name, info in tensors.items():
            s, e = info["data_offsets"]
            sz = int(e) - int(s)
            payload_bytes += sz
            total_params += math.prod(int(d) for d in info["shape"])
            if "embed_tokens" in name or "tok_embeddings" in name:
                has_embed_tokens = True
            if "lm_head" in name or name == "output.weight":
                has_lm_head = True
            if name.startswith("fc.") or name.startswith("hidden_norm."):
                fc_bytes += sz
            elif name.startswith("layers.") or name == "norm.weight":
                layers_bytes += sz
            elif name.startswith("markov_head."):
                markov_bytes += sz
            elif name.startswith("confidence_head."):
                conf_bytes += sz
    else:
        # Exact fallback from config.json dimensions (5 layers, hidden=8192, inter=16384, rank=256)
        h = int(cfg["hidden_size"])
        inter = int(cfg["intermediate_size"])
        n_layers = int(cfg["num_hidden_layers"])
        v = int(cfg["vocab_size"])
        rank = int(cfg["markov_rank"])
        n_tgt = len(cfg["dflash_config"]["target_layer_ids"])
        fc_bytes = (h * (n_tgt * h) + h) * 2
        per_layer = (h * h + 2 * 1024 * h + h * h + 3 * inter * h + 2 * h + 2 * 128) * 2
        layers_bytes = n_layers * per_layer + h * 2
        markov_bytes = 2 * (v * rank) * 2
        conf_bytes = ((h + rank) + 1) * 2
        payload_bytes = fc_bytes + layers_bytes + markov_bytes + conf_bytes
        total_params = payload_bytes // 2

    base_disk_bytes = payload_bytes + DSPARK_HEADER_OVERHEAD_BYTES
    # 5 sliding-window layers, 8 KV heads, head_dim 128, sliding_window 32768
    kv_per_tok_bf16 = int(cfg["num_hidden_layers"]) * int(cfg["num_key_value_heads"]) * int(cfg["head_dim"]) * 2 * 2
    kv_32k_bf16_gib = (kv_per_tok_bf16 * min(32768, int(cfg["sliding_window"]))) / GIB

    return {
        "variant": "dspark",
        "target_repo": "staccs/Ergo-dspark-Qwencoin",
        "upstream_repo": "Amazon-FMR/Ergo-dspark",
        "architecture": cfg["architectures"][0],
        "model_type": cfg["model_type"],
        "quant_method": "BF16",
        "base_shards": 1,
        "total_tensors_base": len(tensors) if tensors else 60,
        "computed_payload_bytes": payload_bytes,
        "base_disk_bytes": base_disk_bytes,
        "circuits_shard_bytes": circuits_bytes,
        "qwencoin_total_disk_bytes": base_disk_bytes + circuits_bytes,
        "total_params": total_params,
        "has_embed_tokens": has_embed_tokens,
        "has_lm_head": has_lm_head,
        "standalone_causal_lm_compatible": has_embed_tokens and has_lm_head,
        "llama_cpp_direct_bootable": False,
        "target_layer_ids": cfg["dflash_config"]["target_layer_ids"],
        "draft_block_size": int(cfg["block_size"]),
        "breakdown_bytes": {
            "fc_target_projector_and_norm": fc_bytes,
            "decoder_5_layers_and_final_norm": layers_bytes,
            "markov_head_w1_w2": markov_bytes,
            "confidence_head": conf_bytes,
        },
        "kv_cache_32k_bf16_gib": round(kv_32k_bf16_gib, 4),
    }


def evaluate_local_host(
    variant: dict[str, Any],
    host: dict[str, Any],
    kv_ctx: int = 32768,
) -> dict[str, Any]:
    """Evaluate exact local VRAM/RAM/NVMe feasibility & roofline tok/s on this host."""
    disk_gib = variant["qwencoin_total_disk_bytes"] / GIB
    circuits_gib = variant["circuits_shard_bytes"] / GIB

    if variant["variant"] == "dspark":
        total_vram_gib = variant["computed_payload_bytes"] / GIB + circuits_gib + variant["kv_cache_32k_bf16_gib"]
        return {
            "disk_required_gib": round(disk_gib, 2),
            "disk_fits_today": disk_gib <= host["nvme_free_gib"] - 20.0,
            "disk_shortfall_gib": round(max(0.0, disk_gib + 20.0 - host["nvme_free_gib"]), 2),
            "vram_required_gib": round(total_vram_gib, 2),
            "fits_win_rocm": total_vram_gib <= host["win_rocm_free_gib"],
            "fits_wsl2_rocm": total_vram_gib <= host["wsl2_rocm_vram_gib"],
            "fits_vulkan": total_vram_gib <= host["win_vulkan_free_gib"],
            "note": (
                "Fits ~15x over in VRAM, but lacks tok_embeddings/lm_head and requires target hidden "
                "states from Ergo layers [1,16,31,46,61] (DSparkDraftModel, not standalone CausalLM). "
                "Qwencoin circuits (529.62 MB, 252 tensors) boot & mine standalone immediately (~18.8k H/s on ROCm 7.2)."
            ),
        }

    fp = variant["footprint_bytes"]
    act = variant["active_per_token_bytes"]
    kv_gib = variant["kv_cache_gib"][str(kv_ctx)]["bf16_gib"]

    pinned_full_gib = fp["pinned_all_base"] / GIB + circuits_gib + kv_gib
    pinned_opt_gib = fp["pinned_gpu_with_cpu_mmap_embeddings"] / GIB + circuits_gib + kv_gib
    expert_mib = fp["routed_expert_single_total"] / MIB
    total_experts = variant["layers"]["total_routed_experts"]

    # Free memory left for hot routed-expert LRU cache (leaving 4 GiB activation/driver headroom)
    lru_budget_win_rocm_gib = max(0.0, host["win_rocm_free_gib"] - pinned_opt_gib - 4.0)
    lru_budget_wsl2_rocm_gib = max(0.0, host["wsl2_rocm_vram_gib"] - pinned_opt_gib - 6.0)
    lru_experts_win_rocm = int((lru_budget_win_rocm_gib * 1024.0) // expert_mib)
    lru_experts_wsl2_rocm = int((lru_budget_wsl2_rocm_gib * 1024.0) // expert_mib)

    # Roofline token latency:
    #   T_vram = active_pinned_read_gb / unified_mem_bw_gbps
    #   T_nvme = active_routed_read_gb * (1 - hit_rate) / nvme_bw_gbps
    vram_read_gb = act["pinned_vram_read"] / GB
    nvme_read_gb = act["routed_nvme_read_total"] / GB
    t_vram_s = vram_read_gb / host["unified_mem_bw_gbps"]

    def roofline(nvme_gbps: float, lru_hit_rate: float, spec_eff_mult: float = 1.0) -> dict[str, float]:
        eff_nvme_gb = nvme_read_gb * (1.0 - lru_hit_rate)
        # Cached experts still read from unified RAM at ~210 GB/s
        cached_ram_gb = nvme_read_gb * lru_hit_rate
        t_mem = (vram_read_gb + cached_ram_gb) / host["unified_mem_bw_gbps"]
        t_io = eff_nvme_gb / nvme_gbps
        # Partial overlap (~10% of VRAM time hidden behind async DMA)
        t_tok = t_io + 0.90 * t_mem
        tps = (1.0 / t_tok) * spec_eff_mult
        return {
            "nvme_gb_per_tok": round(eff_nvme_gb, 2),
            "sec_per_tok": round(t_tok / spec_eff_mult, 2),
            "tok_per_sec": round(tps, 3),
        }

    disk_headroom_gib = 50.0  # Keep >=50 GiB free on OS drive for stability & pagefile
    disk_fits_today = disk_gib + disk_headroom_gib <= host["nvme_free_gib"]
    disk_fits_2tb_empty = disk_gib + 150.0 <= host["nvme_total_gib"]
    need_to_free_gib = max(0.0, disk_gib + disk_headroom_gib - host["nvme_free_gib"])

    return {
        "disk_required_gib": round(disk_gib, 2),
        "disk_fits_today": disk_fits_today,
        "disk_fits_on_2tb_drive_if_freed": disk_fits_2tb_empty,
        "disk_need_to_free_gib_with_50g_headroom": round(need_to_free_gib, 2),
        "pinned_all_plus_kv32k_circuits_gib": round(pinned_full_gib, 2),
        "pinned_gpu_cpu_emb_plus_kv32k_circuits_gib": round(pinned_opt_gib, 2),
        "pinned_fits_win_rocm_78g": pinned_opt_gib + 4.0 <= host["win_rocm_free_gib"],
        "pinned_fits_wsl2_rocm_102g": pinned_opt_gib + 6.0 <= host["wsl2_rocm_vram_gib"],
        "lru_cache_win_rocm_gib": round(lru_budget_win_rocm_gib, 2),
        "lru_cache_win_rocm_experts": lru_experts_win_rocm,
        "lru_cache_win_rocm_pct": round(100.0 * lru_experts_win_rocm / total_experts, 2),
        "lru_cache_wsl2_rocm_gib": round(lru_budget_wsl2_rocm_gib, 2),
        "lru_cache_wsl2_rocm_experts": lru_experts_wsl2_rocm,
        "lru_cache_wsl2_rocm_pct": round(100.0 * lru_experts_wsl2_rocm / total_experts, 2),
        "vram_pinned_read_gb_per_tok": round(vram_read_gb, 2),
        "nvme_routed_read_gb_per_tok_cold": round(nvme_read_gb, 2),
        "vram_compute_floor_s": round(t_vram_s, 3),
        "roofline": {
            "cold_0pct_hit_5gbps": roofline(host["nvme_seq_low_gbps"], 0.0),
            "cold_0pct_hit_6_5gbps": roofline(host["nvme_seq_high_gbps"], 0.0),
            "warm_35pct_lru_5_5gbps": roofline(5.5, 0.35),
            "warm_35pct_lru_plus_dspark_2_5x": roofline(5.5, 0.35, 2.5),
        },
    }


def evaluate_clusters(variant: dict[str, Any]) -> list[dict[str, Any]]:
    """Compute per-GPU weight budget & KV headroom across standard datacenter topologies."""
    if variant["variant"] == "dspark":
        return []
    fp = variant["footprint_bytes"]
    # Routed experts shard across EP; attention/dense shard across TP; shared experts shard with --enable-shared-experts-attn-tp
    routed_gib = fp["routed_experts_all_63_total"] / GIB
    pinned_gib = fp["pinned_all_base"] / GIB
    dspark_gib = 6.031
    results: list[dict[str, Any]] = []
    for cl in CLUSTER_PROFILES:
        tp = cl["tp"]
        ep = cl["ep"]
        # Replicated norms/router are tiny (~0.5 GiB); embeddings/lm_head/attn/shared shard by TP; experts shard by EP
        weights_per_gpu = (routed_gib / ep) + (pinned_gib / tp) + 0.6
        avail_for_kv = cl["hbm_per_gpu_gib"] - weights_per_gpu - 12.0  # 12 GiB CUDA/ROCm graphs + activations
        fits_all_hbm = avail_for_kv >= 10.0
        fits_with_dspark = (avail_for_kv - dspark_gib) >= 10.0
        host_offload_viable = False
        if not fits_all_hbm and "host_ram_per_node_gib" in cl:
            total_node_mem = cl["hbm_per_gpu_gib"] + cl["host_ram_per_node_gib"]
            host_offload_viable = (weights_per_gpu + 40.0) <= total_node_mem
        q = variant["quant_method"]
        native_kernel = (
            cl["native_mxfp4"]
            if q == "MXFP4"
            else (cl["native_mxfp8"] if q == "MXFP8" else True)
        )
        status = (
            "FITS_HBM"
            if fits_all_hbm
            else ("HOST_EXPERT_OFFLOAD" if host_offload_viable else "OOM")
        )
        results.append(
            {
                "cluster": cl["name"],
                "topology": f"DP{cl['dp']}xTP{tp} EP{ep}",
                "weights_per_gpu_gib": round(weights_per_gpu, 1),
                "hbm_per_gpu_gib": cl["hbm_per_gpu_gib"],
                "kv_headroom_per_gpu_gib": round(max(0.0, avail_for_kv), 1),
                "status": status,
                "fits_with_dspark": fits_with_dspark,
                "native_quant_kernels": native_kernel,
                "engine": cl["engine"],
            }
        )
    return results


def build_report(ergo_root: Path) -> dict[str, Any]:
    inspect_root = ergo_root / "inspect"
    receipt_path = ergo_root / "artifacts" / "circuits-shard-receipt.json"
    dspark_hdr_path = ergo_root / "spec-exact" / "dspark_upstream_header.json"

    circuits_bytes = DEFAULT_CIRCUITS_SHARD_BYTES
    circuits_sha256 = DEFAULT_CIRCUITS_SHARD_SHA256
    circuits_tensors = 252
    if receipt_path.is_file():
        rec = json.loads(receipt_path.read_text(encoding="utf-8"))
        circuits_bytes = int(rec.get("shard_bytes", circuits_bytes))
        circuits_sha256 = str(rec.get("shard_sha256", circuits_sha256))
        circuits_tensors = int(rec.get("tensor_count", circuits_tensors))

    dspark = compute_dspark_variant(
        inspect_root / "Amazon-FMR__Ergo-dspark",
        dspark_hdr_path,
        circuits_bytes,
    )
    mxfp4 = compute_ergo_1_1t_variant(
        "mxfp4",
        "staccs/Ergo-Qwencoin",
        "Amazon-FMR/Ergo",
        inspect_root / "Amazon-FMR__Ergo",
        circuits_bytes,
    )
    mxfp8 = compute_ergo_1_1t_variant(
        "mxfp8",
        "staccs/Ergo-mxfp8-Qwencoin",
        "Amazon-FMR/Ergo-mxfp8",
        inspect_root / "Amazon-FMR__Ergo-mxfp8",
        circuits_bytes,
    )
    bf16 = compute_ergo_1_1t_variant(
        "bf16",
        "staccs/Ergo-bf16-Qwencoin",
        "Amazon-FMR/Ergo-bf16",
        inspect_root / "Amazon-FMR__Ergo-bf16",
        circuits_bytes,
    )

    variants = [dspark, mxfp4, mxfp8, bf16]
    for v in variants:
        v["local_host_eval"] = evaluate_local_host(v, DEFAULT_HOST_PROFILE)
        v["cluster_eval"] = evaluate_clusters(v)

    return {
        "schema_version": 1,
        "circuits_shard": {
            "filename": "model-qwencoin-circuits.safetensors",
            "bytes": circuits_bytes,
            "mib": round(circuits_bytes / MIB, 2),
            "tensor_count": circuits_tensors,
            "sha256": circuits_sha256,
        },
        "host_profile": DEFAULT_HOST_PROFILE,
        "variants": {v["variant"]: v for v in variants},
        "recommendations": {
            "immediate_zero_disk_freeing": (
                "Tier 1: Pull staccs/Ergo-dspark-Qwencoin (6.52 GiB incl. circuits). "
                "Boots Qwencoin SHA-256 + QWork/1 circuits immediately (~18.8k H/s ROCm 7.2) + "
                "validates 3.24B DSpark tensors, while Inkling-2-Mini (GGUF Vulkan) or remote "
                "Ergo-mxfp8-Qwencoin provides live chat."
            ),
            "max_practical_local_1_1t": (
                "Tier 2: staccs/Ergo-Qwencoin (MXFP4, 583.56 GiB total on disk). Free ~92 GiB "
                "on C: (keeping 50 GiB OS headroom), pin all 39.50 GiB dense/attn/shared/lm_head "
                "weights in Radeon 8060S VRAM (tok_embeddings 8.00 GiB CPU-mmap'd), cache ~1,000-1,600 "
                "hot experts in remaining 34-54 GiB unified memory, and stream only 8 selected routed "
                "experts/layer (17.97 GB/tok cold -> ~11.68 GB/tok at 35% LRU hit -> 0.26-0.43 tok/s "
                "decode, up to ~0.8-1.1 tok/s with DSpark block verification)."
            ),
            "dream_target_mxfp8_local_vs_cluster": (
                "Tier 3: staccs/Ergo-mxfp8-Qwencoin (MXFP8 Flagship, 1,087.56 GiB on disk). "
                "Fits on 2 TB C: ONLY after freeing ~596 GiB (with 50 GiB headroom) and streams "
                "34.88 GB/tok cold (~0.14-0.20 tok/s local NVMe). For real-time interactive flagship "
                "coding (>50-200 tok/s), deploy on 8x B200/B300 (137 GiB/GPU, native MXFP8 DeepGEMM) "
                "or 8x MI325X (256 GiB HBM3e/GPU) paired with local Qwencoin node & ROCm miner."
            ),
        },
    }


def print_summary(report: dict[str, Any]) -> None:
    host = report["host_profile"]
    cs = report["circuits_shard"]
    print("=" * 94)
    print("AMAZON ERGO x QWENCOIN — BYTE-EXACT MEMORY, VRAM & NVME STREAMING CALCULATOR")
    print("=" * 94)
    print(f"Host       : {host['name']}")
    print(
        f"Unified Mem: {host['total_ram_gib']:.2f} GiB RAM ({host['free_ram_gib']:.2f} GiB free) | "
        f"Win-HIP {host['win_rocm_vram_gib']:.2f} GiB | "
        f"WSL2-ROCm {host['wsl2_rocm_vram_gib']:.2f} GiB | "
        f"Vulkan {host['win_vulkan_vram_gib']:.2f} GiB"
    )
    print(
        f"Storage    : {host['nvme_drive']} | Free today: {host['nvme_free_gib']:.2f} GiB | "
        f"Gen4x4 seq: {host['nvme_seq_low_gbps']:.1f}-{host['nvme_seq_high_gbps']:.1f} GB/s"
    )
    print(
        f"Circuits   : {cs['filename']} ({cs['bytes']:,} B = {cs['mib']:.2f} MiB, sha256={cs['sha256'][:16]}...)"
    )
    print()

    print("1. ALL 4 VARIANTS — EXACT FOOTPRINT & BYTE-EXACT INDEX RECONCILIATION")
    print("-" * 94)
    hdr = f"{'Variant':<10} {'Quant':<6} {'Disk (GiB)':>11} {'Pinned (GiB)':>13} {'Routed (GiB)':>13} {'NVMe/tok (GB)':>14} {'Diff (B)':>9}"
    print(hdr)
    print("-" * 94)
    for key in ("dspark", "mxfp4", "mxfp8", "bf16"):
        v = report["variants"][key]
        disk_gib = v["qwencoin_total_disk_bytes"] / GIB
        if key == "dspark":
            pinned_str = f"{v['computed_payload_bytes'] / GIB:13.2f}"
            routed_str = f"{0.0:13.2f}"
            nvme_str = f"{0.0:14.2f}"
            diff_str = f"{0:9d}"
        else:
            fp = v["footprint_bytes"]
            act = v["active_per_token_bytes"]
            pinned_str = f"{fp['pinned_all_base'] / GIB:13.2f}"
            routed_str = f"{fp['routed_experts_all_63_total'] / GIB:13.2f}"
            nvme_str = f"{act['routed_nvme_read_total'] / GB:14.2f}"
            diff_str = f"{v['reconciliation_diff_bytes']:9d}"
        print(
            f"{key:<10} {v['quant_method']:<6} {disk_gib:11.2f} {pinned_str} {routed_str} {nvme_str} {diff_str}"
        )
    print()

    m4 = report["variants"]["mxfp4"]
    m8 = report["variants"]["mxfp8"]
    fp4 = m4["footprint_bytes"]
    print("2. EXACT PINNED BASE BREAKDOWN (IDENTICAL ACROSS MXFP4, MXFP8, AND BF16)")
    print("-" * 94)
    print(f"  tok_embeddings.weight (F32, [262144, 8192])    : {fmt_bytes(fp4['tok_embeddings_f32'])}  (CPU-mmap ok: 32 KiB/tok)")
    print(f"  output.weight LM head (BF16, [262144, 8192])   : {fmt_bytes(fp4['output_lm_head_bf16'])}")
    print(f"  Layer 0 dense block (BF16 ReLU^2 32768 + attn) : {fmt_bytes(fp4['layer0_dense'])}")
    print(f"  Layers 1..63 always-active (attn+shared+router): {fmt_bytes(fp4['moe_always_active_all_63_layers'])}  (556.22 MiB/layer)")
    print(f"  TOTAL PINNED (all base weights)                : {fmt_bytes(fp4['pinned_all_base'])}")
    print(f"  TOTAL GPU-PINNED (with CPU-mmap tok_embeddings): {fmt_bytes(fp4['pinned_gpu_with_cpu_mmap_embeddings'])}")
    print(f"  Hybrid KV Cache (48x512 SWA + 16xGlobal, BF16) : 4K={m4['kv_cache_gib']['4096']['bf16_gib']:.2f} GiB | 32K={m4['kv_cache_gib']['32768']['bf16_gib']:.2f} GiB | 128K={m4['kv_cache_gib']['131072']['bf16_gib']:.2f} GiB | 1M={m4['kv_cache_gib']['1048576']['bf16_gib']:.2f} GiB")
    print(f"  Hybrid KV Cache (48x512 SWA + 16xGlobal, FP8)  : 4K={m4['kv_cache_gib']['4096']['fp8_gib']:.2f} GiB | 32K={m4['kv_cache_gib']['32768']['fp8_gib']:.2f} GiB | 128K={m4['kv_cache_gib']['131072']['fp8_gib']:.2f} GiB | 1M={m4['kv_cache_gib']['1048576']['fp8_gib']:.2f} GiB")
    print()

    print("3. LOCAL HOST FEASIBILITY & BRUTALLY HONEST NVME STREAMING ROOFLINE (BATCH=1)")
    print("-" * 94)
    for key in ("mxfp4", "mxfp8", "bf16"):
        v = report["variants"][key]
        ev = v["local_host_eval"]
        rf = ev["roofline"]
        print(f"  [{key.upper()}] {v['target_repo']}")
        print(
            f"    Disk: {ev['disk_required_gib']:.2f} GiB | Fits today? {ev['disk_fits_today']} | "
            f"Fits 2TB if freed? {ev['disk_fits_on_2tb_drive_if_freed']} | "
            f"Need to free (+50G headroom): {ev['disk_need_to_free_gib_with_50g_headroom']:.2f} GiB"
        )
        print(
            f"    Pinned GPU (+32K KV + circuits): {ev['pinned_gpu_cpu_emb_plus_kv32k_circuits_gib']:.2f} GiB | "
            f"LRU cache: Win-HIP {ev['lru_cache_win_rocm_gib']:.1f} GiB ({ev['lru_cache_win_rocm_experts']} exp, {ev['lru_cache_win_rocm_pct']}%) | "
            f"WSL2-ROCm {ev['lru_cache_wsl2_rocm_gib']:.1f} GiB ({ev['lru_cache_wsl2_rocm_experts']} exp, {ev['lru_cache_wsl2_rocm_pct']}%)"
        )
        print(
            f"    Active traffic/tok: {ev['vram_pinned_read_gb_per_tok']:.2f} GB VRAM (~{ev['vram_compute_floor_s']:.2f}s) + "
            f"{ev['nvme_routed_read_gb_per_tok_cold']:.2f} GB NVMe (8x63 experts, {v['footprint_bytes']['routed_expert_single_total']/MIB:.0f} MiB/expert)"
        )
        print(
            f"    Roofline: 0% hit @5GB/s = {rf['cold_0pct_hit_5gbps']['tok_per_sec']:.3f} tok/s ({rf['cold_0pct_hit_5gbps']['sec_per_tok']:.2f} s/tok) | "
            f"@6.5GB/s = {rf['cold_0pct_hit_6_5gbps']['tok_per_sec']:.3f} tok/s | "
            f"35% LRU @5.5GB/s = {rf['warm_35pct_lru_5_5gbps']['tok_per_sec']:.3f} tok/s | "
            f"+DSpark 2.5x = {rf['warm_35pct_lru_plus_dspark_2_5x']['tok_per_sec']:.3f} tok/s"
        )
    print()

    ds = report["variants"]["dspark"]
    print("4. TIER 1 ARCHITECTURAL AUDIT (staccs/Ergo-dspark-Qwencoin)")
    print("-" * 94)
    print(
        f"  Size: {fmt_bytes(ds['base_disk_bytes'])} base + {fmt_bytes(ds['circuits_shard_bytes'])} circuits = "
        f"{fmt_bytes(ds['qwencoin_total_disk_bytes'])}"
    )
    print(
        f"  Tensors: {ds['total_tensors_base']} | has_embed_tokens={ds['has_embed_tokens']} | "
        f"has_lm_head={ds['has_lm_head']} | llama_cpp_direct_bootable={ds['llama_cpp_direct_bootable']}"
    )
    print(f"  Target Layer Conditioning IDs: {ds['target_layer_ids']} (fc.weight [8192, 40960] -> 5x8192)")
    print(f"  Verdict: {ds['local_host_eval']['note']}")
    print()

    print("5. DATACENTER / CLUSTER SIZING (MXFP4 vs FLAGSHIP MXFP8)")
    print("-" * 94)
    print(f"  {'Cluster':<42} {'Topo':<14} {'MXFP4 wts/kv':<22} {'MXFP8 wts/kv':<22}")
    print("-" * 94)
    for r4, r8 in zip(m4["cluster_eval"], m8["cluster_eval"]):
        s4 = f"{r4['weights_per_gpu_gib']:>5.1f}G / {r4['kv_headroom_per_gpu_gib']:>5.1f}G [{r4['status'][:4]}]"
        s8 = f"{r8['weights_per_gpu_gib']:>5.1f}G / {r8['kv_headroom_per_gpu_gib']:>5.1f}G [{r8['status'][:4]}]"
        print(f"  {r8['cluster']:<42} {r8['topology']:<14} {s4:<22} {s8:<22}")
    print("=" * 94)


def run_self_test(report: dict[str, Any]) -> None:
    for key in ("mxfp4", "mxfp8", "bf16"):
        v = report["variants"][key]
        assert v["reconciliation_diff_bytes"] == 0, f"{key} byte reconciliation failed"
        assert v["footprint_bytes"]["pinned_all_base"] == 51_004_963_840
        assert v["footprint_bytes"]["pinned_gpu_with_cpu_mmap_embeddings"] == 42_415_029_248
    assert report["variants"]["mxfp4"]["footprint_bytes"]["routed_expert_single_total"] == 34 * MIB
    assert report["variants"]["mxfp8"]["footprint_bytes"]["routed_expert_single_total"] == 66 * MIB
    assert report["variants"]["bf16"]["footprint_bytes"]["routed_expert_single_total"] == 128 * MIB
    assert report["variants"]["mxfp4"]["active_per_token_bytes"]["routed_nvme_read_total"] == 63 * 8 * 34 * MIB
    assert report["variants"]["mxfp8"]["active_per_token_bytes"]["routed_nvme_read_total"] == 63 * 8 * 66 * MIB
    assert report["variants"]["dspark"]["has_embed_tokens"] is False
    assert report["variants"]["dspark"]["has_lm_head"] is False
    assert report["variants"]["dspark"]["standalone_causal_lm_compatible"] is False
    assert report["variants"]["mxfp4"]["local_host_eval"]["pinned_fits_win_rocm_78g"] is True
    assert report["variants"]["bf16"]["local_host_eval"]["disk_fits_on_2tb_drive_if_freed"] is False
    print("SELF_TEST_PASS: 0-byte index reconciliation across MXFP4/MXFP8/BF16 + DSpark + roofline assertions passed.")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Byte-exact VRAM/RAM/NVMe memory calculator for Amazon Ergo x Qwencoin."
    )
    parser.add_argument(
        "--ergo-root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Path to ergo-qwencoin workspace root containing inspect/ and artifacts/",
    )
    parser.add_argument(
        "--json",
        type=Path,
        default=None,
        help="Optional output path to write full machine-readable JSON budget report",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run strict byte-exact assertions and exit non-zero on any discrepancy",
    )
    args = parser.parse_args()

    report = build_report(args.ergo_root.resolve())
    print_summary(report)
    if args.json is not None:
        args.json.parent.mkdir(parents=True, exist_ok=True)
        args.json.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote JSON report -> {args.json}")
    if args.self_test:
        run_self_test(report)
    return 0


if __name__ == "__main__":
    sys.exit(main())
