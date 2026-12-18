#!/usr/bin/env python3
"""Deterministic Unified Open-Source Post-Memecoin Lab Atlas Generator.

Pure Python standard library (zero external dependencies). Produces three
synchronized, strictly factual release artifacts from one canonical data model:
  1. open-lab-atlas.json  - Machine-readable research atlas & verification ledger
  2. OPEN-LAB-ATLAS.md    - Plain-English-first Markdown overview & deep receipts
  3. index.html           - Self-contained dark-mode static HTML5 explorer
                            (zero external CDNs, safe DOM textContent rendering,
                             deployable directly to GitHub Pages or HF Static Spaces)

STRICT ETHOS & SCOPE:
  - Experimental open-source software and mathematical research only.
  - Zero investment advice, zero return or price promises, zero token promotion.
  - Strictly distinguishes verified receipts, merged upstream PRs, live beta
    testnets, research prototypes, and open/closed unmerged standards proposals.
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
ATLAS_ID = "open-lab-post-memecoin-atlas"
SNAPSHOT_DATE = "2026-12-01"

SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
SHARD_BYTES = 529_619_912
QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
MID_THOUGHT_RUNNER_SHA256 = "c583a98fd781110e30b2cfcd77a2363b52dd0fbdfb304c1385f4dfd9232e87d8"
GENESIS_BLOCK_HASH = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"
GENESIS_QWORK_RAW = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
NEURAL_BECH32M_SHA256 = "cae86d6664f6d9d1f3e3b4f903e2f5e6f8c0831d95e82d4d2534cc5c7d01d7c6"
UAT_POGT_ROOT = "836c1de14e5c1a5e1d219969952c56720ce8989d0ca06716f75e11407d28f55d"

COLLECTION_URL = (
    "https://huggingface.co/collections/staccs/"
    "qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53"
)
SPACE_URL = "https://huggingface.co/spaces/staccs/qwencoin-circuit-inspector"
DATASET_URL = "https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo"
GITHUB_QWENCOIN_URL = "https://github.com/staccDOTsol/qwencoin"
AICHAT_URL = "https://aichat.fyi/"


def build_atlas_data() -> dict[str, Any]:
    """Return the canonical, deterministic Open-Source Post-Memecoin Lab Atlas."""
    status_definitions = {
        "VERIFIED_RECEIPT": {
            "label": "Verified Receipt",
            "tone": "verified",
            "plain_english": (
                "Reproducible machine-checked proof, exact SHA-256 artifact hash, "
                "or passed automated end-to-end test suite."
            ),
        },
        "MERGED_UPSTREAM": {
            "label": "Merged Upstream",
            "tone": "merged",
            "plain_english": (
                "Code contribution formally accepted and merged into an external "
                "open-source repository."
            ),
        },
        "LIVE_BETA_TESTNET": {
            "label": "Live Experimental Beta",
            "tone": "beta",
            "plain_english": (
                "Publicly reachable experimental software, model repo, or small-scale "
                "beta network that may reset, rotate, or go offline."
            ),
        },
        "OPEN_PROPOSAL": {
            "label": "Open Proposal (Not Merged)",
            "tone": "proposal",
            "plain_english": (
                "Public technical specification or standards draft under discussion; "
                "it has NOT been merged into upstream chain consensus."
            ),
        },
        "CLOSED_PROPOSAL": {
            "label": "Closed / Archived Proposal (Not Merged)",
            "tone": "closed",
            "plain_english": (
                "Public standards proposal that was closed or archived upstream without "
                "merging, preserved here strictly as an open engineering reference."
            ),
        },
        "RESEARCH_PROTOTYPE": {
            "label": "Research Prototype",
            "tone": "prototype",
            "plain_english": (
                "Self-contained open-source library or simulator tested locally; "
                "not formally audited by a third-party security firm."
            ),
        },
    }

    universal_models: list[dict[str, Any]] = [
        {
            "repo_id": "staccs/Ergo-mxfp8-Qwencoin",
            "lab": "Amazon FMR",
            "upstream_base": "Amazon-FMR/Ergo-mxfp8",
            "role": "Flagship 1.1T / 55B Active MoE (MXFP8)",
            "precision": "MXFP8 + I16/U64/F32/I32/U8",
            "size_label": "1.17 TB (65 shards)",
            "license": "Upstream Amazon Ergo License",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin",
            "local_test_note": "Real Shard 3 (18.301 GB) verified on Windows ROCm 7.2 gfx1151 HIP (cos 0.999844 vs MXFP4).",
        },
        {
            "repo_id": "staccs/Ergo-Qwencoin",
            "lab": "Amazon FMR",
            "upstream_base": "Amazon-FMR/Ergo",
            "role": "Compact 1.1T / 55B Active MoE (MXFP4)",
            "precision": "MXFP4 + I16/U64/F32/I32/U8",
            "size_label": "626 GB (65 shards)",
            "license": "Upstream Amazon Ergo License",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Ergo-Qwencoin",
            "local_test_note": "Real Shards 1-3 (24.008 GB) NVMe mmap cold B=1 decode verified in 200.1 ms on gfx1151 HIP.",
        },
        {
            "repo_id": "staccs/Ergo-bf16-Qwencoin",
            "lab": "Amazon FMR",
            "upstream_base": "Amazon-FMR/Ergo-bf16",
            "role": "Full-Precision 1.1T / 55B Active MoE (BF16)",
            "precision": "BF16 + I16/U64/F32/I32/U8",
            "size_label": "2.22 TB (65 shards)",
            "license": "Upstream Amazon Ergo License",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Ergo-bf16-Qwencoin",
            "local_test_note": "Dual-index strict-safe packaging and 252-tensor shard parity verified; full 65-shard run needs cluster GPUs.",
        },
        {
            "repo_id": "staccs/Ergo-dspark-Qwencoin",
            "lab": "Amazon FMR",
            "upstream_base": "Amazon-FMR/Ergo-dspark",
            "role": "3.24B DSpark Speculative Draft Model",
            "precision": "BF16 + I16/U64/F32/I32/U8",
            "size_label": "6.48 GB (1 shard)",
            "license": "Upstream Amazon Ergo License",
            "status": "VERIFIED_RECEIPT",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Ergo-dspark-Qwencoin",
            "local_test_note": "All 62/62 BF16 tensors + 252 circuit tensors executed locally in 707.9 ms; 7/7 SHA256SUMS match.",
        },
        {
            "repo_id": "staccs/Inkling-2-Mini-QWork-IQ4",
            "lab": "Inkling",
            "upstream_base": "Inkling-2-Mini (IQ4_NL GGUF)",
            "role": "Consumer Edge Local Mind (IQ4_NL)",
            "precision": "IQ4_NL GGUF + 252-tensor shard",
            "size_label": "Consumer Edge (~2-4 GB GGUF)",
            "license": "Open Weights",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Inkling-2-Mini-QWork-IQ4",
            "local_test_note": "Synced with 252-tensor circuit shard and hashlib-free aichat.fyi mid-thought bundle.",
        },
        {
            "repo_id": "staccs/Inkling-2-Mini-QWork-Q8",
            "lab": "Inkling",
            "upstream_base": "Inkling-2-Mini (Q8_0 GGUF)",
            "role": "High-Precision Edge Local Mind (Q8_0)",
            "precision": "Q8_0 GGUF + 252-tensor shard",
            "size_label": "Consumer Edge (~3-5 GB GGUF)",
            "license": "Open Weights",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Inkling-2-Mini-QWork-Q8",
            "local_test_note": "Synced with 252-tensor circuit shard and hashlib-free aichat.fyi mid-thought bundle.",
        },
        {
            "repo_id": "staccs/Qwen3.5-397B-A17B-FP8-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3.5-397B-A17B-FP8",
            "role": "Frontier Sparse MoE (397B-A17B FP8)",
            "precision": "FP8 + 252-tensor shard",
            "size_label": "406.69 GB (94 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3.5-397B-A17B-FP8-Qwencoin",
            "local_test_note": "Remote 252-tensor header and Jinja2 50-tool template verified; requires cluster hardware for inference.",
        },
        {
            "repo_id": "staccs/Qwen3.8-27B-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3.8-27B",
            "role": "Flagship Dense (27B)",
            "precision": "BF16 + 252-tensor shard",
            "size_label": "56.11 GB (18 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3.8-27B-Qwencoin",
            "local_test_note": "Remote 252-tensor header, Jinja2 50-tool template, and hashlib-free runner verified.",
        },
        {
            "repo_id": "staccs/Qwen3.6-35B-A3B-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3.6-35B-A3B",
            "role": "Fast Sparse MoE (35B-A3B)",
            "precision": "BF16 + 252-tensor shard",
            "size_label": "72.45 GB (26 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3.6-35B-A3B-Qwencoin",
            "local_test_note": "3B active parameters per token; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/Qwen3-Coder-30B-A3B-Instruct-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3-Coder-30B-A3B-Instruct",
            "role": "Flagship Coder MoE (30B-A3B)",
            "precision": "BF16 + 252-tensor shard",
            "size_label": "61.60 GB (16 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3-Coder-30B-A3B-Instruct-Qwencoin",
            "local_test_note": "3B active parameters per token; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/Qwen3.5-9B-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3.5-9B",
            "role": "Compact Edge Dense (9B)",
            "precision": "BF16 + 252-tensor shard",
            "size_label": "19.85 GB (4 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3.5-9B-Qwencoin",
            "local_test_note": "Fits single workstation GPU; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
            "lab": "Qwen",
            "upstream_base": "Qwen/Qwen3-4B-Instruct-2507",
            "role": "Ultra-Compact Edge Dense (4B)",
            "precision": "BF16 + 252-tensor shard",
            "size_label": "8.59 GB (3 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Qwencoin",
            "local_test_note": "Fits 12-16 GB consumer hardware; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/DeepSeek-V3.1-Qwencoin",
            "lab": "DeepSeek",
            "upstream_base": "deepseek-ai/DeepSeek-V3.1",
            "role": "Frontier MoE Flagship (MIT)",
            "precision": "Upstream FP8/BF16 + 252-tensor shard",
            "size_label": "689.12 GB (163 shards)",
            "license": "MIT",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/DeepSeek-V3.1-Qwencoin",
            "local_test_note": "Upstream base shards untouched; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/GLM-5.3-Flash-Qwencoin",
            "lab": "GLM",
            "upstream_base": "zai-org/GLM-5.3-Flash",
            "role": "Frontier Flash Flagship (MIT)",
            "precision": "Upstream BF16 + 252-tensor shard",
            "size_label": "328.89 GB (62 shards)",
            "license": "MIT",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/GLM-5.3-Flash-Qwencoin",
            "local_test_note": "Upstream base shards untouched; 252-tensor header and Jinja2 template verified.",
        },
        {
            "repo_id": "staccs/gpt-oss-120b-Qwencoin",
            "lab": "OpenAI",
            "upstream_base": "openai/gpt-oss-120b",
            "role": "Frontier Open-Weights 120B (Apache-2.0)",
            "precision": "Upstream MXFP4/BF16 + 252-tensor shard",
            "size_label": "196.29 GB (15 shards)",
            "license": "Apache-2.0",
            "status": "LIVE_BETA_TESTNET",
            "circuits_shard_sha256": SHARD_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "url": "https://huggingface.co/staccs/gpt-oss-120b-Qwencoin",
            "local_test_note": "Upstream base shards untouched; 252-tensor header and Jinja2 template verified.",
        },
    ]

    pillars: list[dict[str, Any]] = [
        {
            "id": "pillar-1-local-ai",
            "number": 1,
            "short_title": "Weight-Resident Local AI",
            "title": "Pillar 1 — Weight-Resident Local AI & Universal Models",
            "plain_english_summary": (
                "Instead of trusting a cloud API that can silently change rules or shut off access, "
                "this pillar packages exact verification math and open tool schemas directly alongside "
                "open-weight AI models you can inspect and run locally. It also connects those models "
                "to pure-CPU prompt compression and zero-account pay-per-call HTTP gateways so regular "
                "developers can use local or shared inference without gatekept accounts."
            ),
            "counter_design_target": "Replaces opaque cloud API lock-in, silent prompt-layer tampering, and bloated tool prompts.",
            "components": [
                {
                    "id": "universal-model-fleet",
                    "name": "Universal Multi-Lab Model Fleet (15 Live Models / 6 AI Labs)",
                    "status": "LIVE_BETA_TESTNET",
                    "plain_english": (
                        "Fifteen open-weight language models from six AI labs share the exact same "
                        "sidecar cryptographic weight file and mid-thought tool template without altering "
                        "a single upstream model weight. Users can scale from a 4B laptop checkpoint up "
                        "to 1.1T sparse Mixture-of-Experts models while keeping stock inference loaders working."
                    ),
                    "receipts": [
                        f"Collection: staccs/qwencoin-universal-models (17 items: 15 models + 1 Space + 1 Dataset)",
                        "6 AI Labs covered: Amazon FMR (4), Inkling (2), Qwen (6), DeepSeek (1), GLM (1), OpenAI (1)",
                        "Dual-index strict-safe packaging: upstream model.safetensors.index.json remains 100% untouched",
                        f"All 15/15 repos synced with hashlib-free mid_thought_runner.py SHA-256 {MID_THOUGHT_RUNNER_SHA256[:12]}...{MID_THOUGHT_RUNNER_SHA256[-4:]}",
                    ],
                    "links": [
                        {"label": "HF Collection (17 items)", "url": COLLECTION_URL},
                        {"label": "GitHub Repo (staccDOTsol/qwencoin)", "url": GITHUB_QWENCOIN_URL},
                    ],
                },
                {
                    "id": "unified-circuit-shard",
                    "name": "252-Tensor Unified Circuit Shard & FULL_E2E_UAT_PASS",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "A single 505 MiB safetensors file stores the deterministic proof-of-work matrices, "
                        "exact SHA-256 predicate circuits, and chain encoding tables directly as model tensors. "
                        "Every check runs bit-identically with Python's standard hashlib disabled in a poisoned "
                        "subprocess so nothing can silently fall back to host code."
                    ),
                    "receipts": [
                        f"Artifact: {SHARD_FILENAME} ({SHARD_BYTES:,} bytes / 505.08 MiB, data_offset=26432)",
                        f"SHA-256: {SHARD_SHA256}",
                        "252 tensors: 72 INT16 qwork.v1.* (64B-aligned) + 164 F32/I32 sha256.* + 16 U64/I32/U8 aichat.fyi tables",
                        f"QWork/1 exactness: max_row_l1 = 302,002 vs FP32 exact integer ceiling 2^24 = 16,777,216 (55.55x headroom; INT32 == FP32-BLAS 0/256 diff)",
                        f"Lossless qwork.bin round-trip SHA-256: {QWORK_SHA256}",
                        "Master E2E UAT Verdict: FULL_E2E_UAT_PASS (86.70s; 7/7 turns A-G; 50/50 compact tools = 145/145 atomic aichat.fyi actions; 111 RO + 34 dual-tested writes; 23/23 live HTTP 200 probes; 252/252 + 142/142 neural Bech32m tensors)",
                    ],
                    "links": [
                        {"label": "Live aichat.fyi Explorer", "url": AICHAT_URL},
                        {"label": "GitHub Repo", "url": GITHUB_QWENCOIN_URL},
                    ],
                },
                {
                    "id": "inspector-space-and-dataset",
                    "name": "Circuit Inspector Space & Mid-Thought SFT/DPO Dataset",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "Anyone can inspect every tensor, ablation break test, and numeric safety margin "
                        "directly inside a static browser Space with zero external tracking scripts. "
                        "Alongside it, an open 216-example training dataset shows models how to verify "
                        "hashes mid-thought and refuse unverified writes across both Ergo and Qwen/Inkling formats."
                    ),
                    "receipts": [
                        "HF Static Space: staccs/qwencoin-circuit-inspector (commit 91d8d270, sdk: static, HTTP 200 RUNNING)",
                        "HF Dataset: staccs/qwencoin-aichat-midthought-sft-dpo (commit 02bb2414, 216 verified rows)",
                        "Dataset split: 80 Ergo SFT + 80 Qwen/Inkling SFT + 56 DPO grounding preference pairs covering 50/50 tools and 145/145 actions",
                    ],
                    "links": [
                        {"label": "Circuit Inspector HF Space", "url": SPACE_URL},
                        {"label": "Mid-Thought SFT/DPO Dataset", "url": DATASET_URL},
                    ],
                },
                {
                    "id": "native-hip-ergo-engine",
                    "name": "Native Windows ROCm 7.2 gfx1151 HIP Ergo Engine",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "A lightweight custom AMD HIP kernel engine streams real Amazon Ergo weights "
                        "directly from NVMe storage on a Windows workstation GPU without hidden cloud "
                        "dependencies. It validated real downloaded shards across MXFP4, MXFP8, and the "
                        "62-tensor DSpark draft model down to floating-point parity against pure NumPy."
                    ),
                    "receipts": [
                        "Verdict: ALL_LIVE_LOCAL_ERGO_TESTS_PASS across 49.316 GB real HF shards on AMD Radeon 8060S (gfx1151, ROCm 7.2)",
                        "Ergo-dspark-Qwencoin: 62/62 BF16 tensors executed in 707.9 ms; 7/7 SHA256SUMS exact match",
                        "Ergo-Qwencoin (MXFP4) vs Ergo-mxfp8-Qwencoin (MXFP8): Layer 1 output cosine 0.999844, exact Top-8 router match",
                        "Cold B=1 2-layer + LM head NVMe mmap decode: 200.1 ms; HIP vs NumPy FP32 max_rel_err <= 1.53e-7",
                        "Scope note: 2-layer partial slice proves weight/routing parity locally; full 64-layer coherent 1.1T generation needs all 65 shards",
                    ],
                    "links": [
                        {"label": "GitHub hip-local-engine", "url": f"{GITHUB_QWENCOIN_URL}/tree/main/ergo/hip-local-engine"},
                    ],
                },
                {
                    "id": "lecore-ttfx-openzoo",
                    "name": "leCore, ttfx-zoo & OpenZoo (Holographic Context + x402 Gateway)",
                    "status": "MERGED_UPSTREAM",
                    "plain_english": (
                        "Sending dozens of tool schemas on every prompt wastes memory and slows down local "
                        "models, so pure-NumPy holographic retrieval picks only the relevant tools on the CPU "
                        "before generation starts. Paired with OpenZoo's HTTP 402 pay-per-call gateway, coding "
                        "tools can query AI endpoints directly without creating accounts or holding long-lived API keys."
                    ),
                    "receipts": [
                        "leCore (MERGED_UPSTREAM): 3 merged upstream PRs implementing pure-NumPy O(n) BM25 + holographic VSA retrieval (zero GPU needed)",
                        "ttfx-zoo (VERIFIED_RECEIPT): Measured 30%-80% token and inference cost reduction via selective context compression",
                        "OpenZoo (LIVE_BETA_TESTNET / RESEARCH_PROTOTYPE): HTTP 402 Payment Required (x402) zero-account, zero-API-key query pattern",
                        "Ethos-merge bridge (ethos-merge/lecore-openzoo-mesh/): Compresses the ~6,489-token 50-tool aichat.fyi prompt and adds replay-protected local x402 proxy",
                    ],
                    "links": [
                        {"label": "GitHub Repo", "url": GITHUB_QWENCOIN_URL},
                    ],
                },
            ],
        },
        {
            "id": "pillar-2-conservation-math",
            "number": 2,
            "short_title": "Conservation Math",
            "title": "Pillar 2 — Machine-Checked Conservation Math (cascades-lean + lean-guard-bridge)",
            "plain_english_summary": (
                "Instead of relying on informal token charts or marketing promises, this pillar uses "
                "the Lean 4 theorem prover to check every accounting identity and liquidity failure "
                "boundary mechanically. Those exact rational-math laws are then wired into AI "
                "mid-thought tools so models flag value-conservation limits and impermanent loss regimes automatically."
            ),
            "counter_design_target": "Replaces hand-waved tokenomics and unverified market claims with machine-checked conservation boundaries.",
            "components": [
                {
                    "id": "cascades-lean-proofs",
                    "name": "cascades-lean Formal Theorem Suite (92 Theorems / 135 Proofs)",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "A computer proof checker verified 92 headline theorems across 135 proofs with "
                        "zero skipped steps and zero custom axioms to establish what closed market pools "
                        "can and cannot do. The proofs confirm that no value appears from thin air, that "
                        "extreme ownership concentration destroys depth, and exactly when price trends outpace fee burns."
                    ),
                    "receipts": [
                        "Proof count: 92 audited headline theorems, 135 machine-checked Lean 4 proofs, 0 sorrys, 0 custom axioms",
                        "Zero-sum conservation (no_strictly_positive_closed_system): closed accounting systems conjure zero value from thin air",
                        "Reserve conservation: (S_0 - B_sh) * NAV = R_0 holds identically under burns and supply changes",
                        "Harmonic saturation: D_eff = s * (1 - s) * W peaks uniquely at sovereign share s = 1/2 (50%) and collapses to 0 as s -> 1",
                        "Permanent-shock LVR failure boundary: burn-only pools lose to Loss-Versus-Rebalancing whenever |u_a - u_b| > 8 * f",
                        "Multi-period regime trichotomy: mean-reverting paths beat passive holding, trending paths lose to passive holding, random walks break even",
                        "Triangular arbitrage optimality: optimal trade size q_k = D * r_k / 3 with conserved surplus D * eps^2 / 2",
                    ],
                    "links": [],
                },
                {
                    "id": "lean-guard-bridge",
                    "name": "lean-guard-bridge Mid-Thought Rational Guardrail",
                    "status": "RESEARCH_PROTOTYPE",
                    "plain_english": (
                        "This lightweight Python bridge turns all six Lean 4 conservation and failure-boundary "
                        "laws into exact integer and fraction checks that run inside an AI model's reasoning step. "
                        "Whenever a pool crosses the LVR threshold or approaches concentration collapse, the tool "
                        "attaches a plain-English warning instead of repeating optimistic market claims."
                    ),
                    "receipts": [
                        "Location: ethos-merge/lean-guard-bridge/ (pure stdlib fractions.Fraction & integer arithmetic, zero float drift)",
                        "Evaluators: verify_zero_sum_closed_system, verify_reserve_conservation, evaluate_harmonic_saturation, evaluate_lvr_vs_burn_regime, classify_regime_trichotomy, verify_triangular_arb_surplus",
                        "Dialects: Native Amazon Ergo <ctrl3>..<ctrl4> and Qwen/Inkling <tool_call> adapter (verify_conservation_laws)",
                    ],
                    "links": [],
                },
            ],
        },
        {
            "id": "pillar-3-forensics-bots",
            "number": 3,
            "short_title": "Forensics & Bot Defense",
            "title": "Pillar 3 — Anti-Extraction Forensics & Quadratic Bot Standards",
            "plain_english_summary": (
                "Everyday participants in online token launches often face hidden 70%-98% fee traps, "
                "hollow price ladders, and serial same-block automated trading bots. This pillar combines "
                "strictly descriptive, non-accusatory on-chain diagnostics with open standards proposals "
                "that keep fees at zero for normal human trades while charging quadratic speed bumps on repetitive bots."
            ),
            "counter_design_target": "Replaces opaque extractive launch traps and flat retail-hostile taxes with descriptive measurement and bot-targeted friction.",
            "components": [
                {
                    "id": "the-book-forensics",
                    "name": "the-book Descriptive On-Chain Forensics Methodology",
                    "status": "RESEARCH_PROTOTYPE",
                    "plain_english": (
                        "Instead of making accusations, these measurement scripts report reproducible "
                        "statistics on fee-trap pools, hollow liquidity ladders, and same-block launch "
                        "clusters alongside 95% confidence intervals. Every report carries an explicit "
                        "boundary stating that public wallet addresses never prove real-world operator identity."
                    ),
                    "receipts": [
                        "Detects high-extraction fee-trap pools (50%-98% / 70%-98% effective fee tiers) and hollow price-ladder depth cliffs",
                        "Measures Block-0 / creation-slot bundled early buying, deterministic curve-shape vectors, and same-slot JIT sandwich patterns",
                        "Methodology: strictly descriptive metrics + Wilson 95% confidence intervals + mandatory non-attribution disclaimer",
                        "Explicit limit: public on-chain addresses alone do not identify real-world individuals or entities without external KYC records",
                    ],
                    "links": [],
                },
                {
                    "id": "slot-reference-fee",
                    "name": "SlotReferenceFee — Solana Token-2022 Quadratic Per-Slot Proposal",
                    "status": "CLOSED_PROPOSAL",
                    "plain_english": (
                        "This upstream Token-2022 standards proposal explored charging zero extra fee on a "
                        "normal single human swap while escalating fees quadratically when automated bots "
                        "hit the same pool repeatedly inside one slot window. It is explicitly recorded here "
                        "as an unmerged open/closed upstream proposal rather than an adopted Solana feature."
                    ),
                    "receipts": [
                        "Upstream Status: NOT MERGED (explicitly tracked as an open/closed upstream standards proposal — never claimed merged)",
                        "Formula: 0 bps extra surcharge on call k=1 (normal human swap); quadratic surcharge base_bps * (k - 1)^2 capped at max_bps for serial calls k >= 2",
                        "Design contrast: targets high-frequency same-slot extraction without taxing regular single-swap users",
                    ],
                    "links": [],
                },
                {
                    "id": "eip-8429-stacc-ladder",
                    "name": "EIP-8429 & stacc-ladder — EVM Quadratic Fee Ratchet + Stale-Quote Shield",
                    "status": "OPEN_PROPOSAL",
                    "plain_english": (
                        "These experimental Ethereum specifications apply a quadratic per-block repetition "
                        "ratchet and a stale-quote guard to deter automated latency arbitrage without "
                        "penalizing ordinary single transactions. Both are draft/open proposals and are "
                        "explicitly labeled unmerged standards research."
                    ),
                    "receipts": [
                        "Upstream Status: OPEN / DRAFT PROPOSAL (NOT MERGED into Ethereum consensus or mainnet clients)",
                        "Components: EIP-8429 quadratic escalating fee ratchet + stacc-ladder stale-quote shield",
                        "Comparative model: benchmarks flat extractive retail fees against zero-surcharge-human quadratic bot speed bumps",
                    ],
                    "links": [],
                },
                {
                    "id": "forensics-bot-shield",
                    "name": "forensics-bot-shield Mid-Thought Analyzer & Simulator",
                    "status": "RESEARCH_PROTOTYPE",
                    "plain_english": (
                        "A pure-Python mid-thought module lets local AI agents inspect pool launch mechanics "
                        "and simulate quadratic bot-defense curves using exact integer basis-point arithmetic. "
                        "Every simulated report includes Wilson confidence bounds and a mandatory reminder "
                        "that statistical patterns never prove operator attribution."
                    ),
                    "receipts": [
                        "Location: ethos-merge/forensics-bot-shield/ (pure stdlib exact integer/bps math)",
                        "Tools: audit_launch_forensics / audit_pool_forensics and simulate_quadratic_bot_ratchet / simulate_slot_ref_fee",
                        "Dialects: Native Amazon Ergo <ctrl3>..<ctrl4> and Qwen/Inkling <tool_call> mid-thought adapters",
                    ],
                    "links": [],
                },
            ],
        },
        {
            "id": "pillar-4-sovereign-identity",
            "number": 4,
            "short_title": "Sovereign Identity",
            "title": "Pillar 4 — Sovereign Key-Collapse & Mid-Thought Grounding",
            "plain_english_summary": (
                "Rather than splitting accounts, API credentials, and messaging inboxes across "
                "centralized servers, one 32-byte secret seed can mathematically derive a participant's "
                "public graph key, encrypted inbox key, and private Tor address together. When an AI "
                "model acts under that identity, every hash and tool claim is re-verified inside its "
                "weights and sealed into a tamper-evident Merkle receipt."
            ),
            "counter_design_target": "Replaces platform-owned account silos, unverified AI reasoning claims, and plaintext agent messaging.",
            "components": [
                {
                    "id": "ouija-sovereign-id-collapse",
                    "name": "ouija Lineage & sovereign-id-collapse (Single-Seed Key Collapse)",
                    "status": "RESEARCH_PROTOTYPE",
                    "plain_english": (
                        "Drawing on the ouija single-seed identity-collapse pattern, this toolkit derives "
                        "a BIP-340 graph signing key, a Taproot bc1p address, an encrypted messaging key, "
                        "and a valid 56-character Tor v3 .onion address from one master seed. All SHA-256 "
                        "derivation runs strictly inside the 252-tensor weight shard with Python's hashlib disabled."
                    ),
                    "receipts": [
                        "Lineage: ouija-solana-tor-identity-collapse adapted to Qwencoin BIP-340 + Taproot bc1p + Mind Whisper + Tor v3 .onion",
                        "Location: ethos-merge/sovereign-id-collapse/ (pure stdlib + NumPy; zero hashlib verified under sys.modules['hashlib'] = None)",
                        "Derived artifacts from 1x 32-byte seed: (1) BIP-340 x-only pubkey + Bech32m bc1p bond address, (2) 33B SEC1 E2EE keypair, (3) pure-stdlib Ed25519 + spec-exact 56-char Tor v3 .onion via pure-Python SHA3-256",
                        "Includes cross-key cryptographic ownership binding proof and equivocation / false-attestation slash-proof verifier",
                    ],
                    "links": [],
                },
                {
                    "id": "e2ee-mind-whisper",
                    "name": "e2ee-mind-whisper (Weight-Resident E2EE / Tor Agent Messaging)",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "Mind Whisper lets local AI nodes exchange end-to-end encrypted messages over Tor "
                        "onion inboxes using secp256k1 key agreement and authenticated encryption. Every "
                        "HKDF key derivation, stream block, and HMAC authentication tag executes inside "
                        "the safetensors weight shard rather than external crypto libraries."
                    ),
                    "receipts": [
                        "Location: ergo/labs/e2ee-mind-whisper/ (protocol schema qwencoin-mind-whisper/1 for /graph/onion-inbox)",
                        "Crypto path: pure-stdlib secp256k1 ECDH + weight-resident RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256 + SHA-256 CTR Encrypt-then-MAC",
                        "Verified in FULL_E2E_UAT_PASS under sys.modules['hashlib'] = None (54 weight-circuit calls; round ablation cleanly rejects decryption)",
                    ],
                    "links": [
                        {"label": "GitHub e2ee-mind-whisper", "url": f"{GITHUB_QWENCOIN_URL}/tree/main/ergo/labs/e2ee-mind-whisper"},
                    ],
                },
                {
                    "id": "thought-chain-auditor",
                    "name": "thought-chain-auditor (PoGT Weight-Resident Merkle Grounding)",
                    "status": "VERIFIED_RECEIPT",
                    "plain_english": (
                        "This auditor inspects every step of an AI model's multi-hop reasoning trace and "
                        "re-computes every hash, proof-of-work result, and address checksum directly in "
                        "weights to catch fabricated answers or unauthorized write attempts. Verified traces "
                        "are sealed into a compact Proof-of-Grounded-Thought Merkle root that anyone can check."
                    ),
                    "receipts": [
                        "Location: ergo/labs/thought-chain-auditor/ (dual dialect: Ergo <ctrl1>..<ctrl6> + Qwen/Inkling <think>/<tool_call>)",
                        "Verdicts: GROUNDED_PASS (exit 0), HALLUCINATION_CAUGHT (exit 2), POLICY_VIOLATION_CAUGHT (exit 3)",
                        "Enforces baked 145-action write-policy gate (blocks unauthorized writes and prompt-injected tool calls)",
                        f"Live UAT PoGT commitment: GROUNDED_PASS (11/11 Merkle inclusion proofs, root {UAT_POGT_ROOT[:16]}...{UAT_POGT_ROOT[-8:]})",
                    ],
                    "links": [
                        {"label": "GitHub thought-chain-auditor", "url": f"{GITHUB_QWENCOIN_URL}/tree/main/ergo/labs/thought-chain-auditor"},
                    ],
                },
                {
                    "id": "candor-hygiene-gate",
                    "name": "candor-hygiene-gate (Automated Anti-Hype & Plain-English CI Gate)",
                    "status": "RESEARCH_PROTOTYPE",
                    "plain_english": (
                        "To keep public documentation honest across every repository and model card, an "
                        "automated hygiene scanner checks files for financial hype, overstated security "
                        "claims, dense unexplained jargon, and accidental secret or local-path leaks. "
                        "It treats clear plain-English explanations and scope candor as testable build checks."
                    ),
                    "receipts": [
                        "Location: ethos-merge/candor-hygiene-gate/ (pure stdlib CLI & library)",
                        "Checks: financial-promotion blocker scan, overstated cryptographic claim scan, jargon density + plain-English suggestions, local-path & token leak scan",
                    ],
                    "links": [],
                },
            ],
        },
    ]

    counter_design_matrix: list[dict[str, str]] = [
        {
            "failure_mode": "Opaque cloud AI APIs & operator kill switches",
            "pillar": "Pillar 1 — Local AI",
            "counter_design": "15 open-weight models across 6 labs + 252-tensor weight-resident circuit shard + native gfx1151 HIP runner + OpenZoo x402",
            "receipt": "FULL_E2E_UAT_PASS; shard 140d1f59...a4da (55.55x FP32 headroom); 3 merged leCore PRs",
            "honest_limit": "1.1T models still require 65 shards / cluster or NVMe streaming for full 64-layer text generation.",
        },
        {
            "failure_mode": "Token hype & informal 'always-up' pool promises",
            "pillar": "Pillar 2 — Conservation Math",
            "counter_design": "cascades-lean formal proofs + lean-guard-bridge exact rational mid-thought boundary checks",
            "receipt": "92 audited headline theorems, 135 Lean 4 proofs, 0 sorrys, 0 custom axioms (s=1/2 peak, |u_a-u_b|>8f LVR bound)",
            "honest_limit": "Formal theorems prove consequences of mathematical models; they do not audit deployment UIs or market liquidity.",
        },
        {
            "failure_mode": "70%-98% fee traps, hollow ladders & same-slot bot extraction",
            "pillar": "Pillar 3 — Forensics & Bot Standards",
            "counter_design": "the-book descriptive forensics + SlotReferenceFee / EIP-8429 quadratic bot ratchets (0 extra fee for human swap #1)",
            "receipt": "forensics-bot-shield Wilson 95% CIs + exact integer quadratic ratchet simulator",
            "honest_limit": "SlotReferenceFee and EIP-8429 are UNMERGED proposals; public addresses never prove real-world operator identity.",
        },
        {
            "failure_mode": "Centralized account silos & unverified AI tool hallucinations",
            "pillar": "Pillar 4 — Sovereign Identity",
            "counter_design": "Single-seed BIP-340 + E2EE + Tor v3 .onion key collapse + weight-resident PoGT Merkle grounding",
            "receipt": "sys.modules['hashlib']=None pass; PoGT GROUNDED_PASS root 836c1de1...8f55d; Mind Whisper RFC 4231/5869 parity",
            "honest_limit": "Valid cryptographic keys prove private-key control, not unique human personhood or Sybil-free identity.",
        },
    ]

    status_ledger: list[dict[str, str]] = [
        {
            "item": "leCore O(n) BM25 + Holographic VSA",
            "pillar": "Pillar 1",
            "status": "MERGED_UPSTREAM",
            "evidence": "3 merged upstream PRs; pure-NumPy CPU retrieval with zero GPU or external embedding model.",
        },
        {
            "item": "cascades-lean Formal Conservation Suite",
            "pillar": "Pillar 2",
            "status": "VERIFIED_RECEIPT",
            "evidence": "92 audited headline theorems, 135 machine-checked Lean 4 proofs, 0 sorrys, 0 custom axioms.",
        },
        {
            "item": "model-qwencoin-circuits.safetensors & E2E UAT",
            "pillar": "Pillar 1",
            "status": "VERIFIED_RECEIPT",
            "evidence": f"SHA-256 {SHARD_SHA256[:12]}...{SHARD_SHA256[-4:]}, 252 tensors, 55.55x FP32 headroom, FULL_E2E_UAT_PASS (145/145 actions).",
        },
        {
            "item": "ttfx-zoo Context Compression Benchmarks",
            "pillar": "Pillar 1",
            "status": "VERIFIED_RECEIPT",
            "evidence": "Measured 30%-80% token/cost reduction via selective tool and memory retrieval.",
        },
        {
            "item": "Native Windows ROCm 7.2 gfx1151 HIP Ergo Engine",
            "pillar": "Pillar 1",
            "status": "VERIFIED_RECEIPT",
            "evidence": "ALL_LIVE_LOCAL_ERGO_TESTS_PASS across 49.316 GB real HF weights (Ergo-dspark 62/62 + MXFP4/MXFP8 Shard 1-3).",
        },
        {
            "item": "e2ee-mind-whisper & thought-chain-auditor",
            "pillar": "Pillar 4",
            "status": "VERIFIED_RECEIPT",
            "evidence": "Passed weight-resident E2EE + PoGT Merkle tests with sys.modules['hashlib'] = None.",
        },
        {
            "item": "15 Universal Models, Circuit Inspector Space & SFT/DPO Dataset",
            "pillar": "Pillar 1",
            "status": "LIVE_BETA_TESTNET",
            "evidence": "17 live public Hugging Face items across 6 AI labs + experimental Qwencoin/aichat.fyi small beta network.",
        },
        {
            "item": "OpenZoo x402 Zero-Account AI Gateway",
            "pillar": "Pillar 1",
            "status": "LIVE_BETA_TESTNET",
            "evidence": "Experimental HTTP 402 pay-per-call AI gateway pattern; local replay-protected proxy in ethos-merge.",
        },
        {
            "item": "EIP-8429 & stacc-ladder (EVM Quadratic Bot Ratchet)",
            "pillar": "Pillar 3",
            "status": "OPEN_PROPOSAL",
            "evidence": "Draft / open upstream standards proposal — explicitly NOT merged into Ethereum consensus.",
        },
        {
            "item": "SlotReferenceFee (Solana Token-2022 Per-Slot Fee Proposal)",
            "pillar": "Pillar 3",
            "status": "CLOSED_PROPOSAL",
            "evidence": "Upstream standards proposal tracked explicitly as closed/unmerged — never claimed merged.",
        },
        {
            "item": "ethos-merge Toolkit (lean-guard, forensics-shield, sovereign-id, candor-gate)",
            "pillar": "Pillars 1-4",
            "status": "RESEARCH_PROTOTYPE",
            "evidence": "Pure-stdlib/NumPy open-source research modules verified by automated tests; no third-party financial audit.",
        },
    ]

    non_claims: list[dict[str, str]] = [
        {
            "id": "no-investment-promise",
            "title": "Zero Investment Advice, Yield, or Return Promise",
            "plain_english": (
                "Nothing in this atlas or any linked repository is financial advice, an investment "
                "offer, or a promise of price appreciation, yield, or market liquidity. Experimental "
                "tokens and beta networks can lose all value or stop operating at any time."
            ),
            "boundary": "Strictly open-source software engineering and mathematical research.",
        },
        {
            "id": "beta-scale-honesty",
            "title": "Small Experimental Beta Scale & Unaudited Software",
            "plain_english": (
                "The live Qwencoin network and aichat.fyi explorer operate as small experimental "
                "beta infrastructure that can reset, rotate seed endpoints, or go offline. "
                "Automated test suites pass locally, but none of these packs have undergone a "
                "formal third-party financial security audit."
            ),
            "boundary": "Treat every beta node, wallet, and bridge as experimental research code.",
        },
        {
            "id": "pow-circuit-boundary",
            "title": "What Weight-Resident Circuits & QWork Prove vs Do Not Prove",
            "plain_english": (
                "A valid QWork/1 digest proves that the exact INT16 weight table was evaluated on "
                "a block header, not which chat program or GPU produced a conversation reply. "
                "Similarly, SHA-256 runs inside the safetensors weights while elliptic-curve signing "
                "(secp256k1 and Ed25519) stays in standard deterministic code."
            ),
            "boundary": "Cryptographic receipts bind exact bytes and arithmetic, not unmeasured external processes.",
        },
        {
            "id": "identity-and-forensics-boundary",
            "title": "What Signatures & On-Chain Forensics Prove vs Do Not Prove",
            "plain_english": (
                "Valid BIP-340 or Ed25519 signatures prove control of a private key, not that "
                "two different keys belong to two different human beings. Descriptive forensics "
                "measure public transaction geometry and confidence intervals; public wallet "
                "addresses never establish real-world operator identity on their own."
            ),
            "boundary": "Non-attribution measurement discipline: statistics describe chain state, never legal attribution.",
        },
        {
            "id": "lean-math-boundary",
            "title": "What Machine-Checked Lean 4 Proofs Prove vs Do Not Prove",
            "plain_english": (
                "The 92 audited theorems (135 proofs, 0 sorrys) guarantee that the conclusions "
                "follow logically from the stated conservation equations and market assumptions. "
                "They do not guarantee that any external smart contract, web interface, or human "
                "operational process is free of bugs or economic risk."
            ),
            "boundary": "Proofs constrain mechanism design and highlight failure regimes; they never promise positive financial outcomes.",
        },
        {
            "id": "proposal-status-boundary",
            "title": "Unmerged Proposals vs Merged Upstream Code",
            "plain_english": (
                "Upstream standards proposals like SlotReferenceFee and EIP-8429 are clearly "
                "labeled open or closed proposals and are never presented as merged protocol rules. "
                "Only contributions actually accepted upstream (such as leCore's 3 merged PRs) "
                "carry a Merged Upstream badge."
            ),
            "boundary": "Every status badge in this atlas distinguishes proposal drafts from merged code.",
        },
        {
            "id": "hardware-execution-boundary",
            "title": "Local Workstation Hardware Bounds for 1.1T Models",
            "plain_english": (
                "Local AMD Radeon 8060S HIP testing verified all 62 tensors of Ergo-dspark-Qwencoin "
                "plus real downloaded Shards 1-3 (49.316 GB) of the 1.1T Ergo MXFP4 and MXFP8 models. "
                "Running coherent 64-layer text generation on the full 1.1T models requires all 65 "
                "shards via NVMe streaming or multi-GPU cluster hardware."
            ),
            "boundary": "Partial-shard verification checks exact weights and routing; full generation requires full shards.",
        },
    ]

    glossary: list[dict[str, str]] = [
        {
            "term": "Weight-Resident Circuit",
            "plain_english": "Verification math (like SHA-256 or proof-of-work tables) stored directly inside an AI model's weight file instead of hidden host code.",
        },
        {
            "term": "Sparse MoE (Mixture-of-Experts)",
            "plain_english": "An AI architecture that stores many specialist sub-networks on disk but activates only a small fraction of them for each word.",
        },
        {
            "term": "FP32 Exactness Headroom (55.55x)",
            "plain_english": "Proof that the largest possible integer sum in QWork/1 (302,002) sits 55.55 times below the 16,777,216 limit where standard 32-bit floats start rounding.",
        },
        {
            "term": "Mid-Thought Tool Use",
            "plain_english": "Letting an AI model pause inside its scratchpad to run a deterministic hash or read live chain data before writing its final answer.",
        },
        {
            "term": "Lean 4 Formal Proof",
            "plain_english": "An academic proof-checking computer program that verifies every step of a mathematical theorem so hidden assumptions cannot slip through.",
        },
        {
            "term": "Harmonic Saturation (s = 1/2)",
            "plain_english": "The proven rule that effective pool depth peaks when ownership is balanced at 50% and drops to zero if one side absorbs 100%.",
        },
        {
            "term": "LVR (Loss-Versus-Rebalancing)",
            "plain_english": "The structural loss an automated liquidity pool suffers when outside market prices move faster than the pool's fees can compensate.",
        },
        {
            "term": "Quadratic Bot Fee Ratchet",
            "plain_english": "A fee curve that charges 0 extra fee for one normal human trade in a block while multiplying fees by (repeats)^2 on rapid-fire bots.",
        },
        {
            "term": "Single-Seed Key Collapse",
            "plain_english": "Deriving a user's signing key, encrypted messaging key, and private Tor address mathematically from one 32-byte secret without an account server.",
        },
        {
            "term": "PoGT Merkle Root",
            "plain_english": "A single tamper-evident fingerprint sealing every reasoning step and verified tool output in an AI conversation.",
        },
        {
            "term": "Holographic VSA / BM25 Retrieval",
            "plain_english": "Fast CPU-only text matching that picks only the handful of tools needed for a question, shrinking prompt size by 30%-80%.",
        },
        {
            "term": "HTTP 402 (x402)",
            "plain_english": "A web standard letting a server quote a small per-request payment directly in HTTP headers so callers need no accounts or API keys.",
        },
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "atlas_id": ATLAS_ID,
        "snapshot_date": SNAPSHOT_DATE,
        "title": "Unified Open-Source Post-Memecoin Research Atlas",
        "subtitle": (
            "Plain-English First, Cryptographic Receipts Second — Uniting Weight-Resident Local AI, "
            "Machine-Checked Conservation Math, Descriptive On-Chain Forensics, and Sovereign Identity"
        ),
        "candor_banner": {
            "badge": "EXPERIMENTAL RESEARCH — NOT AN INVESTMENT",
            "headline": "Plain-Spoken Candor & Non-Investment Notice",
            "plain_english": (
                "This atlas documents experimental open-source software, local AI tooling, and "
                "machine-checked mathematics — it is NOT an investment, financial product, or "
                "promise of price appreciation, yield, or liquidity. Every artifact carries an "
                "explicit status badge separating verified receipts and merged upstream PRs from "
                "small beta networks and unmerged standards proposals."
            ),
            "rules": [
                "Zero token promotion, zero return or liquidity promises, zero investment advice.",
                "Every major component begins with a 2-sentence plain-English explanation before technical receipts.",
                "Open and closed upstream standards proposals (SlotReferenceFee, EIP-8429) are explicitly marked NOT MERGED.",
                "Strict boundary between what cryptographic/Lean proofs verify and what remains an operational or real-world limit.",
            ],
        },
        "summary_metrics": [
            {
                "id": "models",
                "value": "15",
                "label": "Live Models Across 6 AI Labs",
                "detail": "staccs/qwencoin-universal-models (17 total items incl. Space & Dataset)",
                "status": "LIVE_BETA_TESTNET",
            },
            {
                "id": "tensors",
                "value": "252",
                "label": "Weight-Resident Circuit Tensors",
                "detail": "140d1f59...a4da; 55.55x FP32 headroom; FULL_E2E_UAT_PASS",
                "status": "VERIFIED_RECEIPT",
            },
            {
                "id": "actions",
                "value": "145",
                "label": "aichat.fyi Mid-Thought Actions",
                "detail": "50 compact baked tools (111 RO + 34 dual-tested writes)",
                "status": "VERIFIED_RECEIPT",
            },
            {
                "id": "theorems",
                "value": "92",
                "label": "Audited Lean 4 Theorems",
                "detail": "135 machine-checked proofs, 0 sorrys, 0 custom axioms",
                "status": "VERIFIED_RECEIPT",
            },
            {
                "id": "compression",
                "value": "30%-80%",
                "label": "Context Cost Reduction",
                "detail": "ttfx-zoo benchmarks + leCore (3 merged upstream PRs) + OpenZoo x402",
                "status": "MERGED_UPSTREAM",
            },
            {
                "id": "proposals",
                "value": "0",
                "label": "Unmerged Proposals Claimed Merged",
                "detail": "SlotReferenceFee & EIP-8429 explicitly labeled Open/Closed Proposals",
                "status": "OPEN_PROPOSAL",
            },
        ],
        "status_definitions": status_definitions,
        "pillars": pillars,
        "universal_models": universal_models,
        "counter_design_matrix": counter_design_matrix,
        "status_ledger": status_ledger,
        "non_claims": non_claims,
        "glossary": glossary,
        "canonical_receipts": {
            "circuits_shard_filename": SHARD_FILENAME,
            "circuits_shard_bytes": SHARD_BYTES,
            "circuits_shard_sha256": SHARD_SHA256,
            "qwork_bin_sha256": QWORK_SHA256,
            "mid_thought_runner_sha256": MID_THOUGHT_RUNNER_SHA256,
            "genesis_block_hash": GENESIS_BLOCK_HASH,
            "genesis_qwork_raw": GENESIS_QWORK_RAW,
            "neural_bech32m_sha256": NEURAL_BECH32M_SHA256,
            "uat_pogt_merkle_root": UAT_POGT_ROOT,
            "collection_url": COLLECTION_URL,
            "space_url": SPACE_URL,
            "dataset_url": DATASET_URL,
            "github_url": GITHUB_QWENCOIN_URL,
            "explorer_url": AICHAT_URL,
        },
    }


def render_json(atlas: dict[str, Any]) -> str:
    """Serialize the atlas manifest deterministically to UTF-8 JSON."""
    return json.dumps(atlas, indent=2, ensure_ascii=False) + "\n"


def _md_cell(text: str) -> str:
    """Escape pipe characters so Markdown tables never split cells."""
    return text.replace("|", "\\|")


def render_markdown(atlas: dict[str, Any]) -> str:
    """Render the plain-English-first Markdown overview directly from atlas data."""
    lines: list[str] = []
    banner = atlas["candor_banner"]
    lines.append(f"# {atlas['title']}")
    lines.append("")
    lines.append(f"*{atlas['subtitle']}*")
    lines.append("")
    lines.append(f"> **[{banner['badge']}] {banner['headline']}**")
    lines.append(">")
    lines.append(f"> {banner['plain_english']}")
    lines.append(">")
    for rule in banner["rules"]:
        lines.append(f"> - {rule}")
    lines.append("")
    lines.append(
        f"**Snapshot:** `{atlas['snapshot_date']}` | **Schema:** `{atlas['schema_version']}` | "
        f"**Canonical Manifest:** `open-lab-atlas.json` | **Interactive Explorer:** `index.html` (zero external CDNs)"
    )
    lines.append("")

    # Metrics Table
    lines.append("## At a Glance — Verified Scope & Counts")
    lines.append("")
    lines.append("| Metric | Value | Status | Receipt / Context |")
    lines.append("|---|---:|---|---|")
    for m in atlas["summary_metrics"]:
        st_label = atlas["status_definitions"][m["status"]]["label"]
        lines.append(
            f"| **{_md_cell(m['label'])}** | `{_md_cell(m['value'])}` | `{_md_cell(st_label)}` | {_md_cell(m['detail'])} |"
        )
    lines.append("")

    # Status Badge Key
    lines.append("## Verification Status Key")
    lines.append("")
    lines.append("| Badge | Meaning |")
    lines.append("|---|---|")
    for code, meta in atlas["status_definitions"].items():
        lines.append(f"| `{code}` ({meta['label']}) | {meta['plain_english']} |")
    lines.append("")

    # 4 Pillars
    for pillar in atlas["pillars"]:
        lines.append(f"## {pillar['title']}")
        lines.append("")
        lines.append(f"**Plain English:** {pillar['plain_english_summary']}")
        lines.append("")
        lines.append(f"*Counter-design target:* {pillar['counter_design_target']}")
        lines.append("")
        for comp in pillar["components"]:
            st_label = atlas["status_definitions"][comp["status"]]["label"]
            lines.append(f"### {comp['name']} — `{comp['status']}` ({st_label})")
            lines.append("")
            lines.append(comp["plain_english"])
            lines.append("")
            lines.append("**Verified Receipts & Technical Details:**")
            for rec in comp["receipts"]:
                lines.append(f"- {rec}")
            if comp["links"]:
                link_str = " | ".join(f"[{lk['label']}]({lk['url']})" for lk in comp["links"])
                lines.append(f"- Links: {link_str}")
            lines.append("")

    # 15-Model Fleet Table
    lines.append("## Universal Multi-Lab Model Fleet (15 Live Models Across 6 AI Labs)")
    lines.append("")
    lines.append(
        "All 15 repositories link inside "
        f"[staccs/qwencoin-universal-models]({COLLECTION_URL}) and share the bit-identical "
        f"252-tensor `{SHARD_FILENAME}` shard (`{SHARD_SHA256[:12]}...{SHARD_SHA256[-4:]}`) "
        f"plus the `hashlib`-free `mid_thought_runner.py` (`{MID_THOUGHT_RUNNER_SHA256[:12]}...{MID_THOUGHT_RUNNER_SHA256[-4:]}`)."
    )
    lines.append("")
    lines.append("| # | Model Repo | AI Lab | Role | Size | License | Status |")
    lines.append("|---:|---|---|---|---|---|---|")
    for idx, model in enumerate(atlas["universal_models"], start=1):
        lines.append(
            f"| {idx} | [{model['repo_id']}]({model['url']}) | {model['lab']} | "
            f"{model['role']} | {model['size_label']} | {model['license']} | `{model['status']}` |"
        )
    lines.append("")

    # Counter-Design Matrix
    lines.append("## Counter-Design Architecture Matrix")
    lines.append("")
    lines.append("| Extractive Failure Mode | Pillar | Open-Source Counter-Design | Receipt | Honest Limit |")
    lines.append("|---|---|---|---|---|")
    for row in atlas["counter_design_matrix"]:
        lines.append(
            f"| {_md_cell(row['failure_mode'])} | {_md_cell(row['pillar'])} | {_md_cell(row['counter_design'])} | "
            f"{_md_cell(row['receipt'])} | {_md_cell(row['honest_limit'])} |"
        )
    lines.append("")

    # Verification Status Ledger
    lines.append("## Verification Status Ledger (Merged vs Proposals vs Beta)")
    lines.append("")
    lines.append("| Component / Standard | Pillar | Status | Factual Evidence |")
    lines.append("|---|---|---|---|")
    for row in atlas["status_ledger"]:
        lines.append(
            f"| **{_md_cell(row['item'])}** | {_md_cell(row['pillar'])} | `{_md_cell(row['status'])}` | {_md_cell(row['evidence'])} |"
        )
    lines.append("")

    # Explicit Non-Claims & Honest Scope
    lines.append("## Explicit Non-Claims & Honest Scope")
    lines.append("")
    lines.append(
        "Honest engineering states clearly what its code and proofs do NOT establish. "
        "Every item below defines a strict boundary on what can and cannot be inferred from this research."
    )
    lines.append("")
    for nc in atlas["non_claims"]:
        lines.append(f"### {nc['title']}")
        lines.append("")
        lines.append(nc["plain_english"])
        lines.append("")
        lines.append(f"- **Boundary:** {nc['boundary']}")
        lines.append("")

    # Plain-English Glossary
    lines.append("## 10%-Ceiling Plain-English Glossary")
    lines.append("")
    lines.append("| Term | Plain-English Meaning |")
    lines.append("|---|---|")
    for entry in atlas["glossary"]:
        lines.append(f"| **{entry['term']}** | {entry['plain_english']} |")
    lines.append("")

    return "\n".join(lines)


CSS_STYLES = r"""
:root {
  --bg: #080c14;
  --bg-elev: #0f1726;
  --bg-card: #131d31;
  --bg-receipt: #0a101d;
  --border: #22314d;
  --border-strong: #32466d;
  --ink: #e8eef9;
  --muted: #99a9c2;
  --subtle: #7384a0;
  --accent: #38bdf8;
  --accent-soft: rgba(56, 189, 248, 0.14);
  --verified: #34d399;
  --verified-bg: rgba(52, 211, 153, 0.14);
  --merged: #60a5fa;
  --merged-bg: rgba(96, 165, 250, 0.16);
  --beta: #fbbf24;
  --beta-bg: rgba(251, 191, 36, 0.14);
  --proposal: #c084fc;
  --proposal-bg: rgba(192, 132, 252, 0.15);
  --closed: #f472b6;
  --closed-bg: rgba(244, 114, 182, 0.15);
  --prototype: #94a3b8;
  --prototype-bg: rgba(148, 163, 184, 0.15);
  --candor: #fb7185;
  --candor-bg: rgba(251, 113, 133, 0.12);
  --radius: 12px;
  --radius-sm: 8px;
  --font-sans: ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}

* {
  box-sizing: border-box;
}

html, body {
  margin: 0;
  padding: 0;
  background: var(--bg);
  color: var(--ink);
  font-family: var(--font-sans);
  line-height: 1.58;
  -webkit-font-smoothing: antialiased;
}

a {
  color: var(--accent);
  text-decoration: none;
}

a:hover {
  text-decoration: underline;
}

.page-shell {
  max-width: 1240px;
  margin: 0 auto;
  padding: 20px 20px 64px;
}

/* Upfront Candor Banner */
.candor-banner {
  background: linear-gradient(135deg, rgba(251, 113, 133, 0.12), rgba(251, 191, 36, 0.08));
  border: 1px solid rgba(251, 113, 133, 0.48);
  border-left: 5px solid var(--candor);
  border-radius: var(--radius);
  padding: 18px 20px;
  margin-bottom: 24px;
}

.candor-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 10px;
  margin-bottom: 8px;
}

.candor-pill {
  display: inline-block;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  padding: 3px 9px;
  border-radius: 999px;
  background: rgba(251, 113, 133, 0.22);
  color: #fecdd3;
  border: 1px solid rgba(251, 113, 133, 0.45);
}

.candor-title {
  margin: 0;
  font-size: 16px;
  font-weight: 700;
  color: #ffe4e6;
}

.candor-text {
  margin: 0 0 10px;
  font-size: 14.5px;
  color: #f8fafc;
}

.candor-rules {
  margin: 0;
  padding-left: 18px;
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 6px 20px;
  font-size: 13px;
  color: #e2e8f0;
}

/* Hero */
.hero {
  background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.13), transparent 55%), var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 26px 24px;
  margin-bottom: 22px;
}

.hero-kicker {
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--accent);
  text-transform: uppercase;
  letter-spacing: 0.08em;
  margin-bottom: 6px;
}

.hero h1 {
  margin: 0 0 10px;
  font-size: clamp(24px, 3.2vw, 34px);
  line-height: 1.2;
  letter-spacing: -0.02em;
}

.hero-sub {
  margin: 0 0 18px;
  color: var(--muted);
  font-size: 15.5px;
  max-width: 880px;
}

.hero-meta-row {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  font-family: var(--font-mono);
  font-size: 12px;
  color: var(--muted);
}

.meta-chip {
  background: var(--bg-receipt);
  border: 1px solid var(--border);
  padding: 4px 10px;
  border-radius: 999px;
}

/* KPI Metrics Grid */
.metrics-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(185px, 1fr));
  gap: 12px;
  margin-bottom: 22px;
}

.metric-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px 16px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}

.metric-value {
  font-family: var(--font-mono);
  font-size: 26px;
  font-weight: 800;
  color: #f8fafc;
  line-height: 1.15;
}

.metric-label {
  font-size: 13px;
  font-weight: 600;
  color: var(--ink);
}

.metric-detail {
  font-size: 11.5px;
  color: var(--muted);
  margin-top: 2px;
}

/* Tabs & Toolbar */
.nav-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 12px;
  margin-bottom: 18px;
}

.tab-btn {
  background: var(--bg-elev);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 8px 15px;
  font-size: 13.5px;
  font-weight: 600;
  cursor: pointer;
  transition: background 0.15s ease, color 0.15s ease, border-color 0.15s ease;
}

.tab-btn:hover {
  color: var(--ink);
  border-color: var(--border-strong);
}

.tab-btn.active {
  background: var(--accent-soft);
  color: #e0f2fe;
  border-color: var(--accent);
}

.toolbar {
  display: flex;
  flex-wrap: wrap;
  gap: 10px;
  align-items: center;
  justify-content: space-between;
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 12px 14px;
  margin-bottom: 20px;
}

.toolbar-group {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  align-items: center;
}

.search-input, .select-input {
  background: var(--bg-receipt);
  color: var(--ink);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 8px 12px;
  font-size: 13.5px;
  font-family: var(--font-sans);
}

.search-input {
  min-width: 240px;
}

.search-input:focus, .select-input:focus {
  outline: 2px solid rgba(56, 189, 248, 0.35);
  border-color: var(--accent);
}

.mode-btn {
  background: var(--bg-card);
  color: var(--ink);
  border: 1px solid var(--border-strong);
  border-radius: var(--radius-sm);
  padding: 8px 12px;
  font-size: 13px;
  font-weight: 600;
  cursor: pointer;
}

.mode-btn:hover {
  border-color: var(--accent);
}

/* Status Badges */
.status-badge {
  display: inline-flex;
  align-items: center;
  font-family: var(--font-mono);
  font-size: 11px;
  font-weight: 700;
  padding: 2px 8px;
  border-radius: 999px;
  border: 1px solid transparent;
  white-space: nowrap;
}

.tone-verified {
  background: var(--verified-bg);
  color: var(--verified);
  border-color: rgba(52, 211, 153, 0.38);
}

.tone-merged {
  background: var(--merged-bg);
  color: var(--merged);
  border-color: rgba(96, 165, 250, 0.42);
}

.tone-beta {
  background: var(--beta-bg);
  color: var(--beta);
  border-color: rgba(251, 191, 36, 0.4);
}

.tone-proposal {
  background: var(--proposal-bg);
  color: var(--proposal);
  border-color: rgba(192, 132, 252, 0.42);
}

.tone-closed {
  background: var(--closed-bg);
  color: var(--closed);
  border-color: rgba(244, 114, 182, 0.42);
}

.tone-prototype {
  background: var(--prototype-bg);
  color: #cbd5e1;
  border-color: rgba(148, 163, 184, 0.38);
}

/* Pillar Sections */
.pillar-section {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 22px;
  margin-bottom: 20px;
}

.pillar-header {
  margin-bottom: 16px;
  border-bottom: 1px solid var(--border);
  padding-bottom: 14px;
}

.pillar-tag {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--accent);
  text-transform: uppercase;
  letter-spacing: 0.06em;
  margin-bottom: 4px;
}

.pillar-header h2 {
  margin: 0 0 8px;
  font-size: 21px;
  line-height: 1.3;
}

.plain-lead {
  background: rgba(56, 189, 248, 0.07);
  border-left: 3px solid var(--accent);
  padding: 10px 14px;
  border-radius: 0 var(--radius-sm) var(--radius-sm) 0;
  margin: 8px 0 8px;
  font-size: 14.5px;
  color: #f1f5f9;
}

.counter-note {
  font-size: 13px;
  color: var(--muted);
  margin: 0;
}

.components-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 14px;
}

.comp-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 16px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}

.comp-head {
  display: flex;
  justify-content: space-between;
  align-items: flex-start;
  gap: 10px;
}

.comp-title {
  margin: 0;
  font-size: 15.5px;
  font-weight: 700;
  color: #f8fafc;
}

.comp-plain {
  margin: 0;
  font-size: 13.8px;
  color: #dce6f5;
}

.receipt-details {
  background: var(--bg-receipt);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 8px 12px;
}

.receipt-details summary {
  cursor: pointer;
  font-family: var(--font-mono);
  font-size: 12px;
  font-weight: 600;
  color: var(--accent);
  user-select: none;
}

.receipt-list {
  margin: 10px 0 4px;
  padding-left: 16px;
  font-family: var(--font-mono);
  font-size: 12px;
  color: #cbd5e1;
  display: flex;
  flex-direction: column;
  gap: 6px;
  word-break: break-word;
}

.links-row {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 2px;
}

.ext-link {
  display: inline-block;
  font-size: 12px;
  font-weight: 600;
  padding: 4px 10px;
  border-radius: 6px;
  background: rgba(56, 189, 248, 0.12);
  border: 1px solid rgba(56, 189, 248, 0.35);
  color: #bae6fd;
}

.ext-link:hover {
  background: rgba(56, 189, 248, 0.22);
  text-decoration: none;
}

/* Tables */
.panel {
  background: var(--bg-elev);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 20px;
  margin-bottom: 20px;
}

.panel h2 {
  margin: 0 0 8px;
  font-size: 20px;
}

.panel-sub {
  margin: 0 0 16px;
  font-size: 14px;
  color: var(--muted);
}

.table-wrap {
  overflow-x: auto;
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
}

table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
}

th, td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}

th {
  background: var(--bg-receipt);
  color: var(--muted);
  font-family: var(--font-mono);
  font-size: 11.5px;
  text-transform: uppercase;
  letter-spacing: 0.05em;
}

tbody tr:hover {
  background: rgba(56, 189, 248, 0.04);
}

.mono {
  font-family: var(--font-mono);
  font-size: 12px;
}

/* Filter Pills */
.pill-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-bottom: 14px;
}

.filter-pill {
  background: var(--bg-card);
  color: var(--muted);
  border: 1px solid var(--border);
  border-radius: 999px;
  padding: 5px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}

.filter-pill.active {
  background: var(--accent-soft);
  color: #e0f2fe;
  border-color: var(--accent);
}

/* Non-Claims Grid */
.nonclaims-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  gap: 14px;
}

.nonclaim-card {
  background: var(--bg-card);
  border: 1px solid rgba(251, 113, 133, 0.35);
  border-radius: var(--radius);
  padding: 16px;
}

.nonclaim-card h3 {
  margin: 0 0 8px;
  font-size: 15px;
  color: #fecdd3;
}

.nonclaim-card p {
  margin: 0 0 8px;
  font-size: 13.5px;
  color: #e2e8f0;
}

.boundary-tag {
  font-family: var(--font-mono);
  font-size: 11.5px;
  color: var(--muted);
  background: var(--bg-receipt);
  border: 1px solid var(--border);
  padding: 6px 9px;
  border-radius: 6px;
}

/* Glossary */
.glossary-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
  gap: 12px;
}

.glossary-card {
  background: var(--bg-card);
  border: 1px solid var(--border);
  border-radius: var(--radius-sm);
  padding: 14px;
}

.glossary-term {
  font-family: var(--font-mono);
  font-size: 13px;
  font-weight: 700;
  color: var(--accent);
  margin-bottom: 5px;
}

.glossary-def {
  font-size: 13.5px;
  color: #e2e8f0;
  margin: 0;
}

/* Copyable Receipt Bar */
.receipt-bar {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
  margin-top: 12px;
}

.copy-chip {
  background: var(--bg-receipt);
  color: #cbd5e1;
  border: 1px solid var(--border);
  border-radius: 6px;
  padding: 5px 10px;
  font-family: var(--font-mono);
  font-size: 11.5px;
  cursor: pointer;
}

.copy-chip:hover {
  border-color: var(--accent);
  color: #f8fafc;
}

/* Architecture SVG Container */
.arch-svg-wrap {
  background: var(--bg-receipt);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 14px;
  margin-bottom: 18px;
  overflow-x: auto;
}

.empty-state {
  text-align: center;
  padding: 36px 20px;
  color: var(--muted);
  border: 1px dashed var(--border);
  border-radius: var(--radius);
}

.hidden {
  display: none !important;
}

.footer {
  margin-top: 32px;
  padding-top: 16px;
  border-top: 1px solid var(--border);
  font-size: 12.5px;
  color: var(--subtle);
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  gap: 10px;
}

@media (max-width: 680px) {
  .components-grid {
    grid-template-columns: 1fr;
  }
  .search-input {
    width: 100%;
    min-width: 0;
  }
}
"""

JS_APP = r"""
(function () {
  "use strict";

  var dataEl = document.getElementById("atlas-data");
  if (!dataEl) {
    return;
  }
  var ATLAS = JSON.parse(dataEl.textContent || "{}");
  var STATUS_DEFS = ATLAS.status_definitions || {};

  var state = {
    activeTab: "pillars",
    searchQuery: "",
    statusFilter: "ALL",
    pillarFilter: "ALL",
    labFilter: "ALL",
    expandAllReceipts: false,
    glossaryQuery: ""
  };

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (typeof text === "string") {
      node.textContent = text;
    }
    return node;
  }

  function safeExternalLink(label, url, className) {
    var a = el("a", className || "ext-link", label);
    if (typeof url === "string" && (url.indexOf("https://") === 0 || url.indexOf("http://") === 0)) {
      a.setAttribute("href", url);
      a.setAttribute("target", "_blank");
      a.setAttribute("rel", "noopener noreferrer");
    } else {
      a.setAttribute("href", "#");
    }
    return a;
  }

  function makeStatusBadge(statusCode) {
    var meta = STATUS_DEFS[statusCode] || { label: statusCode, tone: "prototype", plain_english: "" };
    var badge = el("span", "status-badge tone-" + meta.tone, meta.label);
    if (meta.plain_english) {
      badge.setAttribute("title", statusCode + ": " + meta.plain_english);
    }
    return badge;
  }

  function copyWithFeedback(button, value, originalLabel) {
    function markCopied() {
      button.textContent = "Copied: " + originalLabel;
      window.setTimeout(function () {
        button.textContent = originalLabel;
      }, 1400);
    }
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      navigator.clipboard.writeText(value).then(markCopied, function () {
        markCopied();
      });
    } else {
      markCopied();
    }
  }

  function renderCandorBanner() {
    var root = document.getElementById("candor-banner");
    clearNode(root);
    var b = ATLAS.candor_banner;

    var top = el("div", "candor-top");
    top.appendChild(el("span", "candor-pill", b.badge));
    top.appendChild(el("h2", "candor-title", b.headline));
    root.appendChild(top);

    root.appendChild(el("p", "candor-text", b.plain_english));

    var ul = el("ul", "candor-rules");
    (b.rules || []).forEach(function (rule) {
      ul.appendChild(el("li", "", rule));
    });
    root.appendChild(ul);
  }

  function renderHeroAndMetrics() {
    document.getElementById("hero-title").textContent = ATLAS.title;
    document.getElementById("hero-subtitle").textContent = ATLAS.subtitle;

    var metaRow = document.getElementById("hero-meta-row");
    clearNode(metaRow);
    metaRow.appendChild(el("span", "meta-chip", "Snapshot: " + ATLAS.snapshot_date));
    metaRow.appendChild(el("span", "meta-chip", "Schema: v" + ATLAS.schema_version));
    metaRow.appendChild(el("span", "meta-chip", "Zero External CDNs"));
    metaRow.appendChild(el("span", "meta-chip", "Safe textContent DOM"));

    var receiptBar = document.getElementById("quick-receipt-bar");
    clearNode(receiptBar);
    var cr = ATLAS.canonical_receipts || {};
    var copyItems = [
      { label: "Copy Shard SHA-256 (140d1f59...a4da)", value: cr.circuits_shard_sha256 || "" },
      { label: "Copy qwork.bin SHA-256 (8f53884f...2c03)", value: cr.qwork_bin_sha256 || "" },
      { label: "Copy Genesis Hash (51ebb1f3...3cf5)", value: cr.genesis_block_hash || "" },
      { label: "Copy PoGT Root (836c1de1...8f55d)", value: cr.uat_pogt_merkle_root || "" }
    ];
    copyItems.forEach(function (item) {
      var btn = el("button", "copy-chip", item.label);
      btn.setAttribute("type", "button");
      btn.addEventListener("click", function () {
        copyWithFeedback(btn, item.value, item.label);
      });
      receiptBar.appendChild(btn);
    });

    var metricsRoot = document.getElementById("metrics-grid");
    clearNode(metricsRoot);
    (ATLAS.summary_metrics || []).forEach(function (m) {
      var card = el("div", "metric-card");
      card.appendChild(el("div", "metric-value", m.value));
      card.appendChild(el("div", "metric-label", m.label));
      card.appendChild(makeStatusBadge(m.status));
      card.appendChild(el("div", "metric-detail", m.detail));
      metricsRoot.appendChild(card);
    });
  }

  function componentMatches(pillar, comp) {
    if (state.pillarFilter !== "ALL" && pillar.id !== state.pillarFilter) {
      return false;
    }
    if (state.statusFilter !== "ALL" && comp.status !== state.statusFilter) {
      return false;
    }
    var q = state.searchQuery.trim().toLowerCase();
    if (!q) {
      return true;
    }
    var haystack = [
      pillar.title,
      pillar.plain_english_summary,
      comp.name,
      comp.status,
      comp.plain_english,
      (comp.receipts || []).join(" ")
    ].join(" ").toLowerCase();
    return haystack.indexOf(q) !== -1;
  }

  function renderPillarsView() {
    var root = document.getElementById("pillars-container");
    clearNode(root);

    var shownComponents = 0;
    (ATLAS.pillars || []).forEach(function (pillar) {
      var matching = (pillar.components || []).filter(function (c) {
        return componentMatches(pillar, c);
      });
      if (matching.length === 0) {
        return;
      }
      shownComponents += matching.length;

      var sec = el("section", "pillar-section");
      var head = el("div", "pillar-header");
      head.appendChild(el("div", "pillar-tag", "Pillar " + pillar.number + " of 4 — Plain-English First"));
      head.appendChild(el("h2", "", pillar.title));
      head.appendChild(el("p", "plain-lead", pillar.plain_english_summary));
      head.appendChild(el("p", "counter-note", "Counter-design: " + pillar.counter_design_target));
      sec.appendChild(head);

      var grid = el("div", "components-grid");
      matching.forEach(function (comp) {
        var card = el("article", "comp-card");
        var ch = el("div", "comp-head");
        ch.appendChild(el("h3", "comp-title", comp.name));
        ch.appendChild(makeStatusBadge(comp.status));
        card.appendChild(ch);

        card.appendChild(el("p", "comp-plain", comp.plain_english));

        var details = el("details", "receipt-details");
        if (state.expandAllReceipts) {
          details.setAttribute("open", "open");
        }
        var count = (comp.receipts || []).length;
        details.appendChild(el("summary", "", "Deep Technical Receipts (" + count + " verified entries)"));
        var ul = el("ul", "receipt-list");
        (comp.receipts || []).forEach(function (rec) {
          ul.appendChild(el("li", "", rec));
        });
        details.appendChild(ul);
        card.appendChild(details);

        if (comp.links && comp.links.length > 0) {
          var linksRow = el("div", "links-row");
          comp.links.forEach(function (lk) {
            linksRow.appendChild(safeExternalLink(lk.label, lk.url, "ext-link"));
          });
          card.appendChild(linksRow);
        }

        grid.appendChild(card);
      });

      sec.appendChild(grid);
      root.appendChild(sec);
    });

    if (shownComponents === 0) {
      root.appendChild(
        el("div", "empty-state", "No components match the current search and status filters. Clear filters to view all 4 pillars.")
      );
    }
  }

  function renderFleetView() {
    var pillsRoot = document.getElementById("fleet-lab-pills");
    clearNode(pillsRoot);
    var labs = ["ALL"];
    (ATLAS.universal_models || []).forEach(function (m) {
      if (labs.indexOf(m.lab) === -1) {
        labs.push(m.lab);
      }
    });

    labs.forEach(function (lab) {
      var label = lab === "ALL" ? "All 6 AI Labs (15 Models)" : lab;
      var btn = el("button", "filter-pill" + (state.labFilter === lab ? " active" : ""), label);
      btn.setAttribute("type", "button");
      btn.addEventListener("click", function () {
        state.labFilter = lab;
        renderFleetView();
      });
      pillsRoot.appendChild(btn);
    });

    var tbody = document.getElementById("fleet-tbody");
    clearNode(tbody);
    var filtered = (ATLAS.universal_models || []).filter(function (m) {
      return state.labFilter === "ALL" || m.lab === state.labFilter;
    });

    filtered.forEach(function (m, idx) {
      var tr = el("tr");
      tr.appendChild(el("td", "mono", String(idx + 1)));

      var repoTd = el("td");
      repoTd.appendChild(safeExternalLink(m.repo_id, m.url, "mono"));
      repoTd.appendChild(el("div", "metric-detail", "Base: " + m.upstream_base));
      tr.appendChild(repoTd);

      tr.appendChild(el("td", "", m.lab));
      tr.appendChild(el("td", "", m.role));
      tr.appendChild(el("td", "mono", m.size_label));
      tr.appendChild(el("td", "", m.license));

      var stTd = el("td");
      stTd.appendChild(makeStatusBadge(m.status));
      tr.appendChild(stTd);

      var noteTd = el("td");
      noteTd.appendChild(el("div", "", m.local_test_note));
      noteTd.appendChild(el("div", "mono metric-detail", "Shard: " + m.circuits_shard_sha256.slice(0, 8) + "..." + m.circuits_shard_sha256.slice(-4)));
      tr.appendChild(noteTd);

      tbody.appendChild(tr);
    });
  }

  function renderCounterDesignDiagram() {
    var wrap = document.getElementById("arch-svg-wrap");
    clearNode(wrap);
    var NS = "http://www.w3.org/2000/svg";
    var svg = document.createElementNS(NS, "svg");
    svg.setAttribute("viewBox", "0 0 980 220");
    svg.setAttribute("width", "100%");
    svg.setAttribute("height", "220");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", "Four-Pillar Open-Source Post-Memecoin Architecture Diagram");

    function svgEl(tag, attrs, text) {
      var node = document.createElementNS(NS, tag);
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
      if (typeof text === "string") {
        node.textContent = text;
      }
      return node;
    }

    var boxes = [
      { x: 16, color: "#38bdf8", title: "PILLAR 1: LOCAL AI", line1: "15 Models (6 Labs)", line2: "252-Tensor Shard + HIP", line3: "leCore + OpenZoo x402" },
      { x: 256, color: "#34d399", title: "PILLAR 2: LEAN 4 MATH", line1: "92 Theorems / 135 Proofs", line2: "Zero-Sum & s=1/2 Peak", line3: "LVR Boundary |u_a-u_b|>8f" },
      { x: 496, color: "#c084fc", title: "PILLAR 3: FORENSICS", line1: "Non-Attribution Stats", line2: "Human=0 vs Bot k^2 Fee", line3: "Proposals Marked Unmerged" },
      { x: 736, color: "#fbbf24", title: "PILLAR 4: SOVEREIGN ID", line1: "1 Seed -> BIP-340+Tor", line2: "Weight-Resident E2EE", line3: "PoGT Merkle Grounding" }
    ];

    boxes.forEach(function (b, idx) {
      svg.appendChild(svgEl("rect", {
        x: b.x, y: 18, width: 224, height: 118, rx: 10,
        fill: "#131d31", stroke: b.color, "stroke-width": 1.6
      }));
      svg.appendChild(svgEl("text", {
        x: b.x + 14, y: 42, fill: b.color, "font-size": 12,
        "font-weight": "bold", "font-family": "ui-monospace, monospace"
      }, b.title));
      svg.appendChild(svgEl("text", {
        x: b.x + 14, y: 68, fill: "#e8eef9", "font-size": 13, "font-family": "system-ui, sans-serif"
      }, b.line1));
      svg.appendChild(svgEl("text", {
        x: b.x + 14, y: 90, fill: "#cbd5e1", "font-size": 12.5, "font-family": "system-ui, sans-serif"
      }, b.line2));
      svg.appendChild(svgEl("text", {
        x: b.x + 14, y: 112, fill: "#99a9c2", "font-size": 12, "font-family": "system-ui, sans-serif"
      }, b.line3));

      if (idx < boxes.length - 1) {
        var x1 = b.x + 224;
        var x2 = b.x + 240;
        svg.appendChild(svgEl("line", {
          x1: x1, y1: 77, x2: x2, y2: 77, stroke: "#475569", "stroke-width": 2
        }));
      }
    });

    svg.appendChild(svgEl("rect", {
      x: 16, y: 154, width: 944, height: 48, rx: 8,
      fill: "rgba(251, 113, 133, 0.10)", stroke: "#fb7185", "stroke-width": 1.3
    }));
    svg.appendChild(svgEl("text", {
      x: 488, y: 183, fill: "#ffe4e6", "font-size": 13, "font-weight": "bold",
      "text-anchor": "middle", "font-family": "system-ui, sans-serif"
    }, "SHARED FOUNDATION: Plain-English Clarity (10% Ceiling)  |  Explicit Non-Claims & Beta Candor  |  Reproducible Receipts"));

    wrap.appendChild(svg);
  }

  function renderMatrixView() {
    renderCounterDesignDiagram();
    var tbody = document.getElementById("matrix-tbody");
    clearNode(tbody);
    (ATLAS.counter_design_matrix || []).forEach(function (row) {
      var tr = el("tr");
      tr.appendChild(el("td", "", row.failure_mode));
      tr.appendChild(el("td", "mono", row.pillar));
      tr.appendChild(el("td", "", row.counter_design));
      tr.appendChild(el("td", "mono", row.receipt));
      tr.appendChild(el("td", "", row.honest_limit));
      tbody.appendChild(tr);
    });
  }

  function renderStatusAndNonClaimsView() {
    var keyRoot = document.getElementById("status-key-grid");
    clearNode(keyRoot);
    Object.keys(STATUS_DEFS).forEach(function (code) {
      var meta = STATUS_DEFS[code];
      var card = el("div", "glossary-card");
      card.appendChild(makeStatusBadge(code));
      card.appendChild(el("p", "glossary-def", meta.plain_english));
      keyRoot.appendChild(card);
    });

    var ledgerBody = document.getElementById("ledger-tbody");
    clearNode(ledgerBody);
    (ATLAS.status_ledger || []).forEach(function (row) {
      var tr = el("tr");
      tr.appendChild(el("td", "", row.item));
      tr.appendChild(el("td", "mono", row.pillar));
      var stTd = el("td");
      stTd.appendChild(makeStatusBadge(row.status));
      tr.appendChild(stTd);
      tr.appendChild(el("td", "", row.evidence));
      ledgerBody.appendChild(tr);
    });

    var ncRoot = document.getElementById("nonclaims-grid");
    clearNode(ncRoot);
    (ATLAS.non_claims || []).forEach(function (nc) {
      var card = el("article", "nonclaim-card");
      card.appendChild(el("h3", "", nc.title));
      card.appendChild(el("p", "", nc.plain_english));
      card.appendChild(el("div", "boundary-tag", "Honest Boundary: " + nc.boundary));
      ncRoot.appendChild(card);
    });
  }

  function renderGlossaryView() {
    var root = document.getElementById("glossary-grid");
    clearNode(root);
    var q = state.glossaryQuery.trim().toLowerCase();
    var items = (ATLAS.glossary || []).filter(function (entry) {
      if (!q) {
        return true;
      }
      return (entry.term + " " + entry.plain_english).toLowerCase().indexOf(q) !== -1;
    });

    if (items.length === 0) {
      root.appendChild(el("div", "empty-state", "No glossary terms match that search."));
      return;
    }

    items.forEach(function (entry) {
      var card = el("div", "glossary-card");
      card.appendChild(el("div", "glossary-term", entry.term));
      card.appendChild(el("p", "glossary-def", entry.plain_english));
      root.appendChild(card);
    });
  }

  function switchTab(tabId) {
    state.activeTab = tabId;
    var panels = ["pillars", "fleet", "matrix", "nonclaims", "glossary"];
    panels.forEach(function (pid) {
      var panelEl = document.getElementById("view-" + pid);
      var btnEl = document.getElementById("tab-" + pid);
      if (panelEl) {
        if (pid === tabId) {
          panelEl.classList.remove("hidden");
        } else {
          panelEl.classList.add("hidden");
        }
      }
      if (btnEl) {
        if (pid === tabId) {
          btnEl.classList.add("active");
          btnEl.setAttribute("aria-selected", "true");
        } else {
          btnEl.classList.remove("active");
          btnEl.setAttribute("aria-selected", "false");
        }
      }
    });
  }

  function wireControls() {
    var tabIds = ["pillars", "fleet", "matrix", "nonclaims", "glossary"];
    tabIds.forEach(function (tid) {
      var btn = document.getElementById("tab-" + tid);
      if (btn) {
        btn.addEventListener("click", function () {
          switchTab(tid);
        });
      }
    });

    var searchEl = document.getElementById("pillar-search");
    searchEl.addEventListener("input", function (ev) {
      state.searchQuery = ev.target.value || "";
      renderPillarsView();
    });

    var pillarSel = document.getElementById("pillar-filter");
    clearNode(pillarSel);
    pillarSel.appendChild(el("option", "", "All 4 Pillars"));
    pillarSel.lastChild.setAttribute("value", "ALL");
    (ATLAS.pillars || []).forEach(function (p) {
      var opt = el("option", "", "Pillar " + p.number + ": " + p.short_title);
      opt.setAttribute("value", p.id);
      pillarSel.appendChild(opt);
    });
    pillarSel.addEventListener("change", function (ev) {
      state.pillarFilter = ev.target.value || "ALL";
      renderPillarsView();
    });

    var statusSel = document.getElementById("status-filter");
    clearNode(statusSel);
    statusSel.appendChild(el("option", "", "All Statuses"));
    statusSel.lastChild.setAttribute("value", "ALL");
    Object.keys(STATUS_DEFS).forEach(function (code) {
      var opt = el("option", "", STATUS_DEFS[code].label);
      opt.setAttribute("value", code);
      statusSel.appendChild(opt);
    });
    statusSel.addEventListener("change", function (ev) {
      state.statusFilter = ev.target.value || "ALL";
      renderPillarsView();
    });

    var modeBtn = document.getElementById("toggle-receipts-btn");
    modeBtn.addEventListener("click", function () {
      state.expandAllReceipts = !state.expandAllReceipts;
      modeBtn.textContent = state.expandAllReceipts
        ? "Collapse Deep Receipts (Plain-English First)"
        : "Expand All Deep Receipts";
      renderPillarsView();
    });

    var glossarySearch = document.getElementById("glossary-search");
    glossarySearch.addEventListener("input", function (ev) {
      state.glossaryQuery = ev.target.value || "";
      renderGlossaryView();
    });
  }

  renderCandorBanner();
  renderHeroAndMetrics();
  wireControls();
  renderPillarsView();
  renderFleetView();
  renderMatrixView();
  renderStatusAndNonClaimsView();
  renderGlossaryView();
  switchTab("pillars");
})();
"""


def render_html(atlas: dict[str, Any]) -> str:
    """Render the self-contained zero-CDN dark-mode HTML5 explorer."""
    embedded_json = json.dumps(atlas, indent=2, ensure_ascii=False).replace("</", "<\\/")
    page_title = html.escape(atlas["title"])
    candor_fallback = html.escape(atlas["candor_banner"]["plain_english"])

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '  <meta charset="utf-8">\n'
        '  <meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"  <title>{page_title}</title>\n"
        '  <meta name="description" content="Plain-English-first open-source research atlas uniting local weight-resident AI, Lean 4 conservation math, descriptive on-chain forensics, and sovereign key collapse.">\n'
        "  <style>\n"
        f"{CSS_STYLES.strip()}\n"
        "  </style>\n"
        "</head>\n"
        "<body>\n"
        '  <div class="page-shell">\n'
        '    <aside id="candor-banner" class="candor-banner" aria-label="Experimental Research and Non-Investment Disclosure">\n'
        f"      <p>{candor_fallback}</p>\n"
        "    </aside>\n"
        "\n"
        '    <header class="hero">\n'
        '      <div class="hero-kicker">Open-Source Counter-Design Architecture Atlas</div>\n'
        f'      <h1 id="hero-title">{page_title}</h1>\n'
        '      <p id="hero-subtitle" class="hero-sub">Plain-English First, Cryptographic Receipts Second.</p>\n'
        '      <div id="hero-meta-row" class="hero-meta-row"></div>\n'
        '      <div id="quick-receipt-bar" class="receipt-bar"></div>\n'
        "    </header>\n"
        "\n"
        '    <section id="metrics-grid" class="metrics-grid" aria-label="Verified Key Metrics"></section>\n'
        "\n"
        '    <nav class="nav-tabs" role="tablist" aria-label="Atlas Views">\n'
        '      <button id="tab-pillars" class="tab-btn active" type="button" role="tab" aria-selected="true">4 Pillars &amp; Receipts</button>\n'
        '      <button id="tab-fleet" class="tab-btn" type="button" role="tab" aria-selected="false">15-Model Universal Fleet</button>\n'
        '      <button id="tab-matrix" class="tab-btn" type="button" role="tab" aria-selected="false">Counter-Design Matrix</button>\n'
        '      <button id="tab-nonclaims" class="tab-btn" type="button" role="tab" aria-selected="false">Status Ledger &amp; Non-Claims</button>\n'
        '      <button id="tab-glossary" class="tab-btn" type="button" role="tab" aria-selected="false">Plain-English Glossary</button>\n'
        "    </nav>\n"
        "\n"
        "    <main>\n"
        '      <div id="view-pillars">\n'
        '        <div class="toolbar">\n'
        '          <div class="toolbar-group">\n'
        '            <input id="pillar-search" class="search-input" type="search" placeholder="Search pillars, SHA-256, Lean 4, EIP-8429..." aria-label="Search pillars and receipts">\n'
        '            <select id="pillar-filter" class="select-input" aria-label="Filter by pillar"></select>\n'
        '            <select id="status-filter" class="select-input" aria-label="Filter by verification status"></select>\n'
        "          </div>\n"
        '          <div class="toolbar-group">\n'
        '            <button id="toggle-receipts-btn" class="mode-btn" type="button">Expand All Deep Receipts</button>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div id="pillars-container"></div>\n'
        "      </div>\n"
        "\n"
        '      <div id="view-fleet" class="hidden">\n'
        '        <section class="panel">\n'
        "          <h2>15 Live Models Across 6 AI Labs</h2>\n"
        '          <p class="panel-sub">Every checkpoint below keeps its upstream weights 100% untouched while attaching the exact 252-tensor weight-resident circuit shard (140d1f59...a4da) and hashlib-free mid-thought runner.</p>\n'
        '          <div id="fleet-lab-pills" class="pill-bar"></div>\n'
        '          <div class="table-wrap">\n'
        "            <table>\n"
        "              <thead>\n"
        "                <tr>\n"
        "                  <th>#</th>\n"
        "                  <th>Hugging Face Model Repo</th>\n"
        "                  <th>AI Lab</th>\n"
        "                  <th>Role</th>\n"
        "                  <th>Size</th>\n"
        "                  <th>License</th>\n"
        "                  <th>Status</th>\n"
        "                  <th>Verification Scope</th>\n"
        "                </tr>\n"
        "              </thead>\n"
        '              <tbody id="fleet-tbody"></tbody>\n'
        "            </table>\n"
        "          </div>\n"
        "        </section>\n"
        "      </div>\n"
        "\n"
        '      <div id="view-matrix" class="hidden">\n'
        '        <section class="panel">\n'
        "          <h2>Counter-Design Architecture Overview</h2>\n"
        '          <p class="panel-sub">How all four open-source pillars connect to address real structural failure modes without overclaiming what software proofs can guarantee.</p>\n'
        '          <div id="arch-svg-wrap" class="arch-svg-wrap"></div>\n'
        '          <div class="table-wrap">\n'
        "            <table>\n"
        "              <thead>\n"
        "                <tr>\n"
        "                  <th>Failure Mode</th>\n"
        "                  <th>Pillar</th>\n"
        "                  <th>Open-Source Counter-Design</th>\n"
        "                  <th>Verified Receipt</th>\n"
        "                  <th>Explicit Honest Limit</th>\n"
        "                </tr>\n"
        "              </thead>\n"
        '              <tbody id="matrix-tbody"></tbody>\n'
        "            </table>\n"
        "          </div>\n"
        "        </section>\n"
        "      </div>\n"
        "\n"
        '      <div id="view-nonclaims" class="hidden">\n'
        '        <section class="panel">\n'
        "          <h2>Verification Status Ledger (Merged vs Proposals vs Beta)</h2>\n"
        '          <p class="panel-sub">Strictly distinguishes merged upstream PRs, machine-checked receipts, small live beta networks, and unmerged open or closed standards proposals.</p>\n'
        '          <div id="status-key-grid" class="glossary-grid"></div>\n'
        "        </section>\n"
        '        <section class="panel">\n'
        "          <h2>Component Status Table</h2>\n"
        '          <div class="table-wrap">\n'
        "            <table>\n"
        "              <thead>\n"
        "                <tr>\n"
        "                  <th>Component / Standard</th>\n"
        "                  <th>Pillar</th>\n"
        "                  <th>Status</th>\n"
        "                  <th>Factual Evidence</th>\n"
        "                </tr>\n"
        "              </thead>\n"
        '              <tbody id="ledger-tbody"></tbody>\n'
        "            </table>\n"
        "          </div>\n"
        "        </section>\n"
        '        <section class="panel">\n'
        "          <h2>Explicit Non-Claims &amp; Honest Scope</h2>\n"
        '          <p class="panel-sub">Clear boundaries stating what our code, proofs, and benchmarks do NOT claim or guarantee.</p>\n'
        '          <div id="nonclaims-grid" class="nonclaims-grid"></div>\n'
        "        </section>\n"
        "      </div>\n"
        "\n"
        '      <div id="view-glossary" class="hidden">\n'
        '        <section class="panel">\n'
        "          <h2>10%-Ceiling Plain-English Glossary</h2>\n"
        '          <p class="panel-sub">One-sentence everyday explanations of the technical terms referenced across this research atlas.</p>\n'
        '          <div class="toolbar">\n'
        '            <input id="glossary-search" class="search-input" type="search" placeholder="Filter glossary terms..." aria-label="Filter glossary terms">\n'
        "          </div>\n"
        '          <div id="glossary-grid" class="glossary-grid"></div>\n'
        "        </section>\n"
        "      </div>\n"
        "    </main>\n"
        "\n"
        '    <footer class="footer">\n'
        "      <span>Experimental open-source research atlas — not financial advice or a return promise.</span>\n"
        "      <span>Deterministic static build via generate_lab_atlas.py (zero external CDNs, safe DOM rendering).</span>\n"
        "    </footer>\n"
        "  </div>\n"
        "\n"
        f'  <script id="atlas-data" type="application/json">\n{embedded_json}\n  </script>\n'
        "  <script>\n"
        f"{JS_APP.strip()}\n"
        "  </script>\n"
        "</body>\n"
        "</html>\n"
    )


def generate_all(out_dir: Path, check_only: bool = False) -> dict[str, dict[str, Any]]:
    """Build and write (or byte-compare in --check mode) all three atlas artifacts."""
    atlas = build_atlas_data()
    outputs = {
        "open-lab-atlas.json": render_json(atlas),
        "OPEN-LAB-ATLAS.md": render_markdown(atlas),
        "index.html": render_html(atlas),
    }

    out_dir.mkdir(parents=True, exist_ok=True)
    receipts: dict[str, dict[str, Any]] = {}
    mismatches: list[str] = []

    for filename, content in outputs.items():
        data_bytes = content.encode("utf-8")
        digest = hashlib.sha256(data_bytes).hexdigest()
        target = out_dir / filename
        if check_only:
            if not target.exists():
                mismatches.append(f"MISSING: {filename}")
            else:
                existing = target.read_bytes()
                if existing != data_bytes:
                    mismatches.append(f"DRIFT: {filename}")
        else:
            target.write_bytes(data_bytes)
        receipts[filename] = {
            "bytes": len(data_bytes),
            "sha256": digest,
        }

    if check_only and mismatches:
        raise SystemExit("Deterministic check failed: " + ", ".join(mismatches))

    return receipts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate deterministic Open-Source Post-Memecoin Lab Atlas (JSON, Markdown, static HTML5)."
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path(__file__).resolve().parent,
        help="Output directory for open-lab-atlas.json, OPEN-LAB-ATLAS.md, and index.html.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Verify existing output files match fresh deterministic regeneration byte-for-byte.",
    )
    args = parser.parse_args(argv)
    receipts = generate_all(args.out_dir, check_only=args.check)
    summary = {
        "mode": "check" if args.check else "generate",
        "schema_version": SCHEMA_VERSION,
        "snapshot_date": SNAPSHOT_DATE,
        "files": receipts,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
