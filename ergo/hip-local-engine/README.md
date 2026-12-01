# Amazon Ergo x Qwencoin — Local Native HIP & Zero-Copy NVMe Inference Engine

Spec-exact local execution engine for the published **Amazon Ergo x Qwencoin** model family (`ErgoForCausalLM` 1.1T MoE / 55B active in **MXFP4**, **MXFP8**, and **BF16**, plus `DSparkDraftModel` 3.24B BF16 speculative drafter) on AMD ROCm (`gfx1151` Strix Halo / RDNA 3.5) and CPU NumPy.

## Architectural Fidelity (100% Official Amazon Ergo & DSpark Spec)
- **`ErgoForCausalLM` (`ergo_nvme_runner.py`):**
  - Zero-copy `mmap` F32 `tok_embeddings.weight` lookup (`32 KiB`/token — avoids pinning 8 GiB in VRAM)
  - GQA `64Q / 8KV`, `head_dim = 128`, per-head F32 QK-RMSNorm (`eps = 1e-12`)
  - Hybrid Attention: local 512-token sliding-window with **interleaved RoPE** (`(layer + 1) % 4 != 0`, `rope_theta = 1e6`) interleaved with global **NoPE** full-causal attention every 4th layer
  - Learned FP32 spherical residual blend (`ErgoResidual`: $\sigma(s)\cdot\text{branch} + \sqrt{1-\sigma(s)^2}\cdot\text{residual}$)
  - Layer 0 dense non-gated $\text{ReLU}^2$ MLP (`32,768` intermediate)
  - Layers 1..63 MoE: sigmoid top-8 router with DeepSeek `router_bias` and `moe_routed_scaling_factor = 2*sqrt(2)`, **zero-copy axis-0 NVMe `mmap` slicing** of ONLY the active experts (`34 MiB`/expert in MXFP4, `66 MiB`/expert in MXFP8), fused HIP OCP MXFP4 (E2M1 + E8M0 block-32) & OCP MXFP8 (E4M3FN + E8M0 block-32) kernels, per-expert `expert_output_norm.scale`, shared $\text{ReLU}^2$ expert + `shared_expert_output_norm.scale`
  - Admission-filtered LFU / LRU hot-expert cache in unified RAM/VRAM + full 64-layer hybrid SWA/NoPE KV cache
- **`DSparkDraftModel` (`ergo_dspark_runner.py`):**
  - Full 62-tensor BF16 forward pass: `fc.weight [8192, 40960]` -> `hidden_norm` -> 5-layer Qwen3 SWA/GQA backbone with context-KV precomputation, QK-norm, NeoX split-half RoPE, and SwiGLU MLP -> `norm` -> sequential rank-256 `markov_head` (`markov_w1`, `markov_w2`) -> `confidence_head` (`[1, 8448]` -> sigmoid acceptance probability)
- **Exact Pure-Python BPE Tokenizer (`ergo_tokenizer.py`):**
  - Loads `tokenizer.json` (`262,144` vocab, `549,662` merges, byte-fallback `<0xXX>`, control framing tokens `<bos>`, `<ctrl0>`..`<ctrl100>`, `<mask>`) with exact decode round-trip and zero third-party native dependencies.

## Quickstart

```powershell
# 1. Compile native gfx1151 HIP kernels (optional; auto-falls back to NumPy CPU if absent)
.\build_hip_kernels.ps1 -Arch gfx1151

# 2. Run unit & HIP-vs-NumPy numerical parity self-tests
python -B self_test_suite.py

# 3. Execute full 62-tensor DSpark draft model + bundled 252-tensor Qwencoin circuits verifier
python -B ergo_dspark_runner.py --model-dir models/Ergo-dspark-Qwencoin --backend auto --verify-circuits

# 4. Execute ErgoForCausalLM partial shards (Shards 1-3) OR full 65-shard 64-layer generation
python -B ergo_nvme_runner.py --model-dir models/Ergo-Qwencoin-partial --max-layers 2 --backend auto

# Full 65-shard scale-up (MXFP4 staccs/Ergo-Qwencoin or MXFP8 staccs/Ergo-mxfp8-Qwencoin):
python -B ergo_nvme_runner.py --model-dir <full_65_shard_dir> --quant auto --backend hip --cache-gib 32 --cache-policy lfu --generate 64
```

See `LIVE-LOCAL-TEST-REPORT.md` and `LIVE-LOCAL-TEST-RECEIPT.json` for complete real-weight execution measurements on this machine.
