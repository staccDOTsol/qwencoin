# Unified Open-Source Post-Memecoin Research Atlas

*Plain-English First, Cryptographic Receipts Second — Uniting Weight-Resident Local AI, Machine-Checked Conservation Math, Descriptive On-Chain Forensics, and Sovereign Identity*

> **[EXPERIMENTAL RESEARCH — NOT AN INVESTMENT] Plain-Spoken Candor & Non-Investment Notice**
>
> This atlas documents experimental open-source software, local AI tooling, and machine-checked mathematics — it is NOT an investment, financial product, or promise of price appreciation, yield, or liquidity. Every artifact carries an explicit status badge separating verified receipts and merged upstream PRs from small beta networks and unmerged standards proposals.
>
> - Zero token promotion, zero return or liquidity promises, zero investment advice.
> - Every major component begins with a 2-sentence plain-English explanation before technical receipts.
> - Open and closed upstream standards proposals (SlotReferenceFee, EIP-8429) are explicitly marked NOT MERGED.
> - Strict boundary between what cryptographic/Lean proofs verify and what remains an operational or real-world limit.

**Snapshot:** `2026-12-01` | **Schema:** `1.0.0` | **Canonical Manifest:** `open-lab-atlas.json` | **Interactive Explorer:** `index.html` (zero external CDNs)

## At a Glance — Verified Scope & Counts

| Metric | Value | Status | Receipt / Context |
|---|---:|---|---|
| **Live Models Across 6 AI Labs** | `15` | `Live Experimental Beta` | staccs/qwencoin-universal-models (17 total items incl. Space & Dataset) |
| **Weight-Resident Circuit Tensors** | `252` | `Verified Receipt` | 140d1f59...a4da; 55.55x FP32 headroom; FULL_E2E_UAT_PASS |
| **aichat.fyi Mid-Thought Actions** | `145` | `Verified Receipt` | 50 compact baked tools (111 RO + 34 dual-tested writes) |
| **Audited Lean 4 Theorems** | `92` | `Verified Receipt` | 135 machine-checked proofs, 0 sorrys, 0 custom axioms |
| **Context Cost Reduction** | `30%-80%` | `Merged Upstream` | ttfx-zoo benchmarks + leCore (3 merged upstream PRs) + OpenZoo x402 |
| **Unmerged Proposals Claimed Merged** | `0` | `Open Proposal (Not Merged)` | SlotReferenceFee & EIP-8429 explicitly labeled Open/Closed Proposals |

## Verification Status Key

| Badge | Meaning |
|---|---|
| `VERIFIED_RECEIPT` (Verified Receipt) | Reproducible machine-checked proof, exact SHA-256 artifact hash, or passed automated end-to-end test suite. |
| `MERGED_UPSTREAM` (Merged Upstream) | Code contribution formally accepted and merged into an external open-source repository. |
| `LIVE_BETA_TESTNET` (Live Experimental Beta) | Publicly reachable experimental software, model repo, or small-scale beta network that may reset, rotate, or go offline. |
| `OPEN_PROPOSAL` (Open Proposal (Not Merged)) | Public technical specification or standards draft under discussion; it has NOT been merged into upstream chain consensus. |
| `CLOSED_PROPOSAL` (Closed / Archived Proposal (Not Merged)) | Public standards proposal that was closed or archived upstream without merging, preserved here strictly as an open engineering reference. |
| `RESEARCH_PROTOTYPE` (Research Prototype) | Self-contained open-source library or simulator tested locally; not formally audited by a third-party security firm. |

## Pillar 1 — Weight-Resident Local AI & Universal Models

**Plain English:** Instead of trusting a cloud API that can silently change rules or shut off access, this pillar packages exact verification math and open tool schemas directly alongside open-weight AI models you can inspect and run locally. It also connects those models to pure-CPU prompt compression and zero-account pay-per-call HTTP gateways so regular developers can use local or shared inference without gatekept accounts.

*Counter-design target:* Replaces opaque cloud API lock-in, silent prompt-layer tampering, and bloated tool prompts.

### Universal Multi-Lab Model Fleet (15 Live Models / 6 AI Labs) — `LIVE_BETA_TESTNET` (Live Experimental Beta)

Fifteen open-weight language models from six AI labs share the exact same sidecar cryptographic weight file and mid-thought tool template without altering a single upstream model weight. Users can scale from a 4B laptop checkpoint up to 1.1T sparse Mixture-of-Experts models while keeping stock inference loaders working.

**Verified Receipts & Technical Details:**
- Collection: staccs/qwencoin-universal-models (17 items: 15 models + 1 Space + 1 Dataset)
- 6 AI Labs covered: Amazon FMR (4), Inkling (2), Qwen (6), DeepSeek (1), GLM (1), OpenAI (1)
- Dual-index strict-safe packaging: upstream model.safetensors.index.json remains 100% untouched
- All 15/15 repos synced with hashlib-free mid_thought_runner.py SHA-256 c583a98fd781...87d8
- Links: [HF Collection (17 items)](https://huggingface.co/collections/staccs/qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53) | [GitHub Repo (staccDOTsol/qwencoin)](https://github.com/staccDOTsol/qwencoin)

### 252-Tensor Unified Circuit Shard & FULL_E2E_UAT_PASS — `VERIFIED_RECEIPT` (Verified Receipt)

A single 505 MiB safetensors file stores the deterministic proof-of-work matrices, exact SHA-256 predicate circuits, and chain encoding tables directly as model tensors. Every check runs bit-identically with Python's standard hashlib disabled in a poisoned subprocess so nothing can silently fall back to host code.

**Verified Receipts & Technical Details:**
- Artifact: model-qwencoin-circuits.safetensors (529,619,912 bytes / 505.08 MiB, data_offset=26432)
- SHA-256: 140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da
- 252 tensors: 72 INT16 qwork.v1.* (64B-aligned) + 164 F32/I32 sha256.* + 16 U64/I32/U8 aichat.fyi tables
- QWork/1 exactness: max_row_l1 = 302,002 vs FP32 exact integer ceiling 2^24 = 16,777,216 (55.55x headroom; INT32 == FP32-BLAS 0/256 diff)
- Lossless qwork.bin round-trip SHA-256: 8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03
- Master E2E UAT Verdict: FULL_E2E_UAT_PASS (86.70s; 7/7 turns A-G; 50/50 compact tools = 145/145 atomic aichat.fyi actions; 111 RO + 34 dual-tested writes; 23/23 live HTTP 200 probes; 252/252 + 142/142 neural Bech32m tensors)
- Links: [Live aichat.fyi Explorer](https://aichat.fyi/) | [GitHub Repo](https://github.com/staccDOTsol/qwencoin)

### Circuit Inspector Space & Mid-Thought SFT/DPO Dataset — `VERIFIED_RECEIPT` (Verified Receipt)

Anyone can inspect every tensor, ablation break test, and numeric safety margin directly inside a static browser Space with zero external tracking scripts. Alongside it, an open 216-example training dataset shows models how to verify hashes mid-thought and refuse unverified writes across both Ergo and Qwen/Inkling formats.

**Verified Receipts & Technical Details:**
- HF Static Space: staccs/qwencoin-circuit-inspector (commit 91d8d270, sdk: static, HTTP 200 RUNNING)
- HF Dataset: staccs/qwencoin-aichat-midthought-sft-dpo (commit 02bb2414, 216 verified rows)
- Dataset split: 80 Ergo SFT + 80 Qwen/Inkling SFT + 56 DPO grounding preference pairs covering 50/50 tools and 145/145 actions
- Links: [Circuit Inspector HF Space](https://huggingface.co/spaces/staccs/qwencoin-circuit-inspector) | [Mid-Thought SFT/DPO Dataset](https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo)

### Native Windows ROCm 7.2 gfx1151 HIP Ergo Engine — `VERIFIED_RECEIPT` (Verified Receipt)

A lightweight custom AMD HIP kernel engine streams real Amazon Ergo weights directly from NVMe storage on a Windows workstation GPU without hidden cloud dependencies. It validated real downloaded shards across MXFP4, MXFP8, and the 62-tensor DSpark draft model down to floating-point parity against pure NumPy.

**Verified Receipts & Technical Details:**
- Verdict: ALL_LIVE_LOCAL_ERGO_TESTS_PASS across 49.316 GB real HF shards on AMD Radeon 8060S (gfx1151, ROCm 7.2)
- Ergo-dspark-Qwencoin: 62/62 BF16 tensors executed in 707.9 ms; 7/7 SHA256SUMS exact match
- Ergo-Qwencoin (MXFP4) vs Ergo-mxfp8-Qwencoin (MXFP8): Layer 1 output cosine 0.999844, exact Top-8 router match
- Cold B=1 2-layer + LM head NVMe mmap decode: 200.1 ms; HIP vs NumPy FP32 max_rel_err <= 1.53e-7
- Scope note: 2-layer partial slice proves weight/routing parity locally; full 64-layer coherent 1.1T generation needs all 65 shards
- Links: [GitHub hip-local-engine](https://github.com/staccDOTsol/qwencoin/tree/main/ergo/hip-local-engine)

### leCore, ttfx-zoo & OpenZoo (Holographic Context + x402 Gateway) — `MERGED_UPSTREAM` (Merged Upstream)

Sending dozens of tool schemas on every prompt wastes memory and slows down local models, so pure-NumPy holographic retrieval picks only the relevant tools on the CPU before generation starts. Paired with OpenZoo's HTTP 402 pay-per-call gateway, coding tools can query AI endpoints directly without creating accounts or holding long-lived API keys.

**Verified Receipts & Technical Details:**
- leCore (MERGED_UPSTREAM): 3 merged upstream PRs implementing pure-NumPy O(n) BM25 + holographic VSA retrieval (zero GPU needed)
- ttfx-zoo (VERIFIED_RECEIPT): Measured 30%-80% token and inference cost reduction via selective context compression
- OpenZoo (LIVE_BETA_TESTNET / RESEARCH_PROTOTYPE): HTTP 402 Payment Required (x402) zero-account, zero-API-key query pattern
- Ethos-merge bridge (ethos-merge/lecore-openzoo-mesh/): Compresses the ~6,489-token 50-tool aichat.fyi prompt and adds replay-protected local x402 proxy
- Links: [GitHub Repo](https://github.com/staccDOTsol/qwencoin)

## Pillar 2 — Machine-Checked Conservation Math (cascades-lean + lean-guard-bridge)

**Plain English:** Instead of relying on informal token charts or marketing promises, this pillar uses the Lean 4 theorem prover to check every accounting identity and liquidity failure boundary mechanically. Those exact rational-math laws are then wired into AI mid-thought tools so models flag value-conservation limits and impermanent loss regimes automatically.

*Counter-design target:* Replaces hand-waved tokenomics and unverified market claims with machine-checked conservation boundaries.

### cascades-lean Formal Theorem Suite (92 Theorems / 135 Proofs) — `VERIFIED_RECEIPT` (Verified Receipt)

A computer proof checker verified 92 headline theorems across 135 proofs with zero skipped steps and zero custom axioms to establish what closed market pools can and cannot do. The proofs confirm that no value appears from thin air, that extreme ownership concentration destroys depth, and exactly when price trends outpace fee burns.

**Verified Receipts & Technical Details:**
- Proof count: 92 audited headline theorems, 135 machine-checked Lean 4 proofs, 0 sorrys, 0 custom axioms
- Zero-sum conservation (no_strictly_positive_closed_system): closed accounting systems conjure zero value from thin air
- Reserve conservation: (S_0 - B_sh) * NAV = R_0 holds identically under burns and supply changes
- Harmonic saturation: D_eff = s * (1 - s) * W peaks uniquely at sovereign share s = 1/2 (50%) and collapses to 0 as s -> 1
- Permanent-shock LVR failure boundary: burn-only pools lose to Loss-Versus-Rebalancing whenever |u_a - u_b| > 8 * f
- Multi-period regime trichotomy: mean-reverting paths beat passive holding, trending paths lose to passive holding, random walks break even
- Triangular arbitrage optimality: optimal trade size q_k = D * r_k / 3 with conserved surplus D * eps^2 / 2

### lean-guard-bridge Mid-Thought Rational Guardrail — `RESEARCH_PROTOTYPE` (Research Prototype)

This lightweight Python bridge turns all six Lean 4 conservation and failure-boundary laws into exact integer and fraction checks that run inside an AI model's reasoning step. Whenever a pool crosses the LVR threshold or approaches concentration collapse, the tool attaches a plain-English warning instead of repeating optimistic market claims.

**Verified Receipts & Technical Details:**
- Location: ethos-merge/lean-guard-bridge/ (pure stdlib fractions.Fraction & integer arithmetic, zero float drift)
- Evaluators: verify_zero_sum_closed_system, verify_reserve_conservation, evaluate_harmonic_saturation, evaluate_lvr_vs_burn_regime, classify_regime_trichotomy, verify_triangular_arb_surplus
- Dialects: Native Amazon Ergo <ctrl3>..<ctrl4> and Qwen/Inkling <tool_call> adapter (verify_conservation_laws)

## Pillar 3 — Anti-Extraction Forensics & Quadratic Bot Standards

**Plain English:** Everyday participants in online token launches often face hidden 70%-98% fee traps, hollow price ladders, and serial same-block automated trading bots. This pillar combines strictly descriptive, non-accusatory on-chain diagnostics with open standards proposals that keep fees at zero for normal human trades while charging quadratic speed bumps on repetitive bots.

*Counter-design target:* Replaces opaque extractive launch traps and flat retail-hostile taxes with descriptive measurement and bot-targeted friction.

### the-book Descriptive On-Chain Forensics Methodology — `RESEARCH_PROTOTYPE` (Research Prototype)

Instead of making accusations, these measurement scripts report reproducible statistics on fee-trap pools, hollow liquidity ladders, and same-block launch clusters alongside 95% confidence intervals. Every report carries an explicit boundary stating that public wallet addresses never prove real-world operator identity.

**Verified Receipts & Technical Details:**
- Detects high-extraction fee-trap pools (50%-98% / 70%-98% effective fee tiers) and hollow price-ladder depth cliffs
- Measures Block-0 / creation-slot bundled early buying, deterministic curve-shape vectors, and same-slot JIT sandwich patterns
- Methodology: strictly descriptive metrics + Wilson 95% confidence intervals + mandatory non-attribution disclaimer
- Explicit limit: public on-chain addresses alone do not identify real-world individuals or entities without external KYC records

### SlotReferenceFee — Solana Token-2022 Quadratic Per-Slot Proposal — `CLOSED_PROPOSAL` (Closed / Archived Proposal (Not Merged))

This upstream Token-2022 standards proposal explored charging zero extra fee on a normal single human swap while escalating fees quadratically when automated bots hit the same pool repeatedly inside one slot window. It is explicitly recorded here as an unmerged open/closed upstream proposal rather than an adopted Solana feature.

**Verified Receipts & Technical Details:**
- Upstream Status: NOT MERGED (explicitly tracked as an open/closed upstream standards proposal — never claimed merged)
- Formula: 0 bps extra surcharge on call k=1 (normal human swap); quadratic surcharge base_bps * (k - 1)^2 capped at max_bps for serial calls k >= 2
- Design contrast: targets high-frequency same-slot extraction without taxing regular single-swap users

### EIP-8429 & stacc-ladder — EVM Quadratic Fee Ratchet + Stale-Quote Shield — `OPEN_PROPOSAL` (Open Proposal (Not Merged))

These experimental Ethereum specifications apply a quadratic per-block repetition ratchet and a stale-quote guard to deter automated latency arbitrage without penalizing ordinary single transactions. Both are draft/open proposals and are explicitly labeled unmerged standards research.

**Verified Receipts & Technical Details:**
- Upstream Status: OPEN / DRAFT PROPOSAL (NOT MERGED into Ethereum consensus or mainnet clients)
- Components: EIP-8429 quadratic escalating fee ratchet + stacc-ladder stale-quote shield
- Comparative model: benchmarks flat extractive retail fees against zero-surcharge-human quadratic bot speed bumps

### forensics-bot-shield Mid-Thought Analyzer & Simulator — `RESEARCH_PROTOTYPE` (Research Prototype)

A pure-Python mid-thought module lets local AI agents inspect pool launch mechanics and simulate quadratic bot-defense curves using exact integer basis-point arithmetic. Every simulated report includes Wilson confidence bounds and a mandatory reminder that statistical patterns never prove operator attribution.

**Verified Receipts & Technical Details:**
- Location: ethos-merge/forensics-bot-shield/ (pure stdlib exact integer/bps math)
- Tools: audit_launch_forensics / audit_pool_forensics and simulate_quadratic_bot_ratchet / simulate_slot_ref_fee
- Dialects: Native Amazon Ergo <ctrl3>..<ctrl4> and Qwen/Inkling <tool_call> mid-thought adapters

## Pillar 4 — Sovereign Key-Collapse & Mid-Thought Grounding

**Plain English:** Rather than splitting accounts, API credentials, and messaging inboxes across centralized servers, one 32-byte secret seed can mathematically derive a participant's public graph key, encrypted inbox key, and private Tor address together. When an AI model acts under that identity, every hash and tool claim is re-verified inside its weights and sealed into a tamper-evident Merkle receipt.

*Counter-design target:* Replaces platform-owned account silos, unverified AI reasoning claims, and plaintext agent messaging.

### ouija Lineage & sovereign-id-collapse (Single-Seed Key Collapse) — `RESEARCH_PROTOTYPE` (Research Prototype)

Drawing on the ouija single-seed identity-collapse pattern, this toolkit derives a BIP-340 graph signing key, a Taproot bc1p address, an encrypted messaging key, and a valid 56-character Tor v3 .onion address from one master seed. All SHA-256 derivation runs strictly inside the 252-tensor weight shard with Python's hashlib disabled.

**Verified Receipts & Technical Details:**
- Lineage: ouija-solana-tor-identity-collapse adapted to Qwencoin BIP-340 + Taproot bc1p + Mind Whisper + Tor v3 .onion
- Location: ethos-merge/sovereign-id-collapse/ (pure stdlib + NumPy; zero hashlib verified under sys.modules['hashlib'] = None)
- Derived artifacts from 1x 32-byte seed: (1) BIP-340 x-only pubkey + Bech32m bc1p bond address, (2) 33B SEC1 E2EE keypair, (3) pure-stdlib Ed25519 + spec-exact 56-char Tor v3 .onion via pure-Python SHA3-256
- Includes cross-key cryptographic ownership binding proof and equivocation / false-attestation slash-proof verifier

### e2ee-mind-whisper (Weight-Resident E2EE / Tor Agent Messaging) — `VERIFIED_RECEIPT` (Verified Receipt)

Mind Whisper lets local AI nodes exchange end-to-end encrypted messages over Tor onion inboxes using secp256k1 key agreement and authenticated encryption. Every HKDF key derivation, stream block, and HMAC authentication tag executes inside the safetensors weight shard rather than external crypto libraries.

**Verified Receipts & Technical Details:**
- Location: ergo/labs/e2ee-mind-whisper/ (protocol schema qwencoin-mind-whisper/1 for /graph/onion-inbox)
- Crypto path: pure-stdlib secp256k1 ECDH + weight-resident RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256 + SHA-256 CTR Encrypt-then-MAC
- Verified in FULL_E2E_UAT_PASS under sys.modules['hashlib'] = None (54 weight-circuit calls; round ablation cleanly rejects decryption)
- Links: [GitHub e2ee-mind-whisper](https://github.com/staccDOTsol/qwencoin/tree/main/ergo/labs/e2ee-mind-whisper)

### thought-chain-auditor (PoGT Weight-Resident Merkle Grounding) — `VERIFIED_RECEIPT` (Verified Receipt)

This auditor inspects every step of an AI model's multi-hop reasoning trace and re-computes every hash, proof-of-work result, and address checksum directly in weights to catch fabricated answers or unauthorized write attempts. Verified traces are sealed into a compact Proof-of-Grounded-Thought Merkle root that anyone can check.

**Verified Receipts & Technical Details:**
- Location: ergo/labs/thought-chain-auditor/ (dual dialect: Ergo <ctrl1>..<ctrl6> + Qwen/Inkling <think>/<tool_call>)
- Verdicts: GROUNDED_PASS (exit 0), HALLUCINATION_CAUGHT (exit 2), POLICY_VIOLATION_CAUGHT (exit 3)
- Enforces baked 145-action write-policy gate (blocks unauthorized writes and prompt-injected tool calls)
- Live UAT PoGT commitment: GROUNDED_PASS (11/11 Merkle inclusion proofs, root 836c1de14e5c1a5e...7d28f55d)
- Links: [GitHub thought-chain-auditor](https://github.com/staccDOTsol/qwencoin/tree/main/ergo/labs/thought-chain-auditor)

### candor-hygiene-gate (Automated Anti-Hype & Plain-English CI Gate) — `RESEARCH_PROTOTYPE` (Research Prototype)

To keep public documentation honest across every repository and model card, an automated hygiene scanner checks files for financial hype, overstated security claims, dense unexplained jargon, and accidental secret or local-path leaks. It treats clear plain-English explanations and scope candor as testable build checks.

**Verified Receipts & Technical Details:**
- Location: ethos-merge/candor-hygiene-gate/ (pure stdlib CLI & library)
- Checks: financial-promotion blocker scan, overstated cryptographic claim scan, jargon density + plain-English suggestions, local-path & token leak scan

## Universal Multi-Lab Model Fleet (15 Live Models Across 6 AI Labs)

All 15 repositories link inside [staccs/qwencoin-universal-models](https://huggingface.co/collections/staccs/qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53) and share the bit-identical 252-tensor `model-qwencoin-circuits.safetensors` shard (`140d1f59087a...a4da`) plus the `hashlib`-free `mid_thought_runner.py` (`c583a98fd781...87d8`).

| # | Model Repo | AI Lab | Role | Size | License | Status |
|---:|---|---|---|---|---|---|
| 1 | [staccs/Ergo-mxfp8-Qwencoin](https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin) | Amazon FMR | Flagship 1.1T / 55B Active MoE (MXFP8) | 1.17 TB (65 shards) | Upstream Amazon Ergo License | `LIVE_BETA_TESTNET` |
| 2 | [staccs/Ergo-Qwencoin](https://huggingface.co/staccs/Ergo-Qwencoin) | Amazon FMR | Compact 1.1T / 55B Active MoE (MXFP4) | 626 GB (65 shards) | Upstream Amazon Ergo License | `LIVE_BETA_TESTNET` |
| 3 | [staccs/Ergo-bf16-Qwencoin](https://huggingface.co/staccs/Ergo-bf16-Qwencoin) | Amazon FMR | Full-Precision 1.1T / 55B Active MoE (BF16) | 2.22 TB (65 shards) | Upstream Amazon Ergo License | `LIVE_BETA_TESTNET` |
| 4 | [staccs/Ergo-dspark-Qwencoin](https://huggingface.co/staccs/Ergo-dspark-Qwencoin) | Amazon FMR | 3.24B DSpark Speculative Draft Model | 6.48 GB (1 shard) | Upstream Amazon Ergo License | `VERIFIED_RECEIPT` |
| 5 | [staccs/Inkling-2-Mini-QWork-IQ4](https://huggingface.co/staccs/Inkling-2-Mini-QWork-IQ4) | Inkling | Consumer Edge Local Mind (IQ4_NL) | Consumer Edge (~2-4 GB GGUF) | Open Weights | `LIVE_BETA_TESTNET` |
| 6 | [staccs/Inkling-2-Mini-QWork-Q8](https://huggingface.co/staccs/Inkling-2-Mini-QWork-Q8) | Inkling | High-Precision Edge Local Mind (Q8_0) | Consumer Edge (~3-5 GB GGUF) | Open Weights | `LIVE_BETA_TESTNET` |
| 7 | [staccs/Qwen3.5-397B-A17B-FP8-Qwencoin](https://huggingface.co/staccs/Qwen3.5-397B-A17B-FP8-Qwencoin) | Qwen | Frontier Sparse MoE (397B-A17B FP8) | 406.69 GB (94 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 8 | [staccs/Qwen3.8-27B-Qwencoin](https://huggingface.co/staccs/Qwen3.8-27B-Qwencoin) | Qwen | Flagship Dense (27B) | 56.11 GB (18 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 9 | [staccs/Qwen3.6-35B-A3B-Qwencoin](https://huggingface.co/staccs/Qwen3.6-35B-A3B-Qwencoin) | Qwen | Fast Sparse MoE (35B-A3B) | 72.45 GB (26 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 10 | [staccs/Qwen3-Coder-30B-A3B-Instruct-Qwencoin](https://huggingface.co/staccs/Qwen3-Coder-30B-A3B-Instruct-Qwencoin) | Qwen | Flagship Coder MoE (30B-A3B) | 61.60 GB (16 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 11 | [staccs/Qwen3.5-9B-Qwencoin](https://huggingface.co/staccs/Qwen3.5-9B-Qwencoin) | Qwen | Compact Edge Dense (9B) | 19.85 GB (4 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 12 | [staccs/Qwen3-4B-Instruct-2507-Qwencoin](https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Qwencoin) | Qwen | Ultra-Compact Edge Dense (4B) | 8.59 GB (3 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |
| 13 | [staccs/DeepSeek-V3.1-Qwencoin](https://huggingface.co/staccs/DeepSeek-V3.1-Qwencoin) | DeepSeek | Frontier MoE Flagship (MIT) | 689.12 GB (163 shards) | MIT | `LIVE_BETA_TESTNET` |
| 14 | [staccs/GLM-5.3-Flash-Qwencoin](https://huggingface.co/staccs/GLM-5.3-Flash-Qwencoin) | GLM | Frontier Flash Flagship (MIT) | 328.89 GB (62 shards) | MIT | `LIVE_BETA_TESTNET` |
| 15 | [staccs/gpt-oss-120b-Qwencoin](https://huggingface.co/staccs/gpt-oss-120b-Qwencoin) | OpenAI | Frontier Open-Weights 120B (Apache-2.0) | 196.29 GB (15 shards) | Apache-2.0 | `LIVE_BETA_TESTNET` |

## Counter-Design Architecture Matrix

| Extractive Failure Mode | Pillar | Open-Source Counter-Design | Receipt | Honest Limit |
|---|---|---|---|---|
| Opaque cloud AI APIs & operator kill switches | Pillar 1 — Local AI | 15 open-weight models across 6 labs + 252-tensor weight-resident circuit shard + native gfx1151 HIP runner + OpenZoo x402 | FULL_E2E_UAT_PASS; shard 140d1f59...a4da (55.55x FP32 headroom); 3 merged leCore PRs | 1.1T models still require 65 shards / cluster or NVMe streaming for full 64-layer text generation. |
| Token hype & informal 'always-up' pool promises | Pillar 2 — Conservation Math | cascades-lean formal proofs + lean-guard-bridge exact rational mid-thought boundary checks | 92 audited headline theorems, 135 Lean 4 proofs, 0 sorrys, 0 custom axioms (s=1/2 peak, \|u_a-u_b\|>8f LVR bound) | Formal theorems prove consequences of mathematical models; they do not audit deployment UIs or market liquidity. |
| 70%-98% fee traps, hollow ladders & same-slot bot extraction | Pillar 3 — Forensics & Bot Standards | the-book descriptive forensics + SlotReferenceFee / EIP-8429 quadratic bot ratchets (0 extra fee for human swap #1) | forensics-bot-shield Wilson 95% CIs + exact integer quadratic ratchet simulator | SlotReferenceFee and EIP-8429 are UNMERGED proposals; public addresses never prove real-world operator identity. |
| Centralized account silos & unverified AI tool hallucinations | Pillar 4 — Sovereign Identity | Single-seed BIP-340 + E2EE + Tor v3 .onion key collapse + weight-resident PoGT Merkle grounding | sys.modules['hashlib']=None pass; PoGT GROUNDED_PASS root 836c1de1...8f55d; Mind Whisper RFC 4231/5869 parity | Valid cryptographic keys prove private-key control, not unique human personhood or Sybil-free identity. |

## Verification Status Ledger (Merged vs Proposals vs Beta)

| Component / Standard | Pillar | Status | Factual Evidence |
|---|---|---|---|
| **leCore O(n) BM25 + Holographic VSA** | Pillar 1 | `MERGED_UPSTREAM` | 3 merged upstream PRs; pure-NumPy CPU retrieval with zero GPU or external embedding model. |
| **cascades-lean Formal Conservation Suite** | Pillar 2 | `VERIFIED_RECEIPT` | 92 audited headline theorems, 135 machine-checked Lean 4 proofs, 0 sorrys, 0 custom axioms. |
| **model-qwencoin-circuits.safetensors & E2E UAT** | Pillar 1 | `VERIFIED_RECEIPT` | SHA-256 140d1f59087a...a4da, 252 tensors, 55.55x FP32 headroom, FULL_E2E_UAT_PASS (145/145 actions). |
| **ttfx-zoo Context Compression Benchmarks** | Pillar 1 | `VERIFIED_RECEIPT` | Measured 30%-80% token/cost reduction via selective tool and memory retrieval. |
| **Native Windows ROCm 7.2 gfx1151 HIP Ergo Engine** | Pillar 1 | `VERIFIED_RECEIPT` | ALL_LIVE_LOCAL_ERGO_TESTS_PASS across 49.316 GB real HF weights (Ergo-dspark 62/62 + MXFP4/MXFP8 Shard 1-3). |
| **e2ee-mind-whisper & thought-chain-auditor** | Pillar 4 | `VERIFIED_RECEIPT` | Passed weight-resident E2EE + PoGT Merkle tests with sys.modules['hashlib'] = None. |
| **15 Universal Models, Circuit Inspector Space & SFT/DPO Dataset** | Pillar 1 | `LIVE_BETA_TESTNET` | 17 live public Hugging Face items across 6 AI labs + experimental Qwencoin/aichat.fyi small beta network. |
| **OpenZoo x402 Zero-Account AI Gateway** | Pillar 1 | `LIVE_BETA_TESTNET` | Experimental HTTP 402 pay-per-call AI gateway pattern; local replay-protected proxy in ethos-merge. |
| **EIP-8429 & stacc-ladder (EVM Quadratic Bot Ratchet)** | Pillar 3 | `OPEN_PROPOSAL` | Draft / open upstream standards proposal — explicitly NOT merged into Ethereum consensus. |
| **SlotReferenceFee (Solana Token-2022 Per-Slot Fee Proposal)** | Pillar 3 | `CLOSED_PROPOSAL` | Upstream standards proposal tracked explicitly as closed/unmerged — never claimed merged. |
| **ethos-merge Toolkit (lean-guard, forensics-shield, sovereign-id, candor-gate)** | Pillars 1-4 | `RESEARCH_PROTOTYPE` | Pure-stdlib/NumPy open-source research modules verified by automated tests; no third-party financial audit. |

## Explicit Non-Claims & Honest Scope

Honest engineering states clearly what its code and proofs do NOT establish. Every item below defines a strict boundary on what can and cannot be inferred from this research.

### Zero Investment Advice, Yield, or Return Promise

Nothing in this atlas or any linked repository is financial advice, an investment offer, or a promise of price appreciation, yield, or market liquidity. Experimental tokens and beta networks can lose all value or stop operating at any time.

- **Boundary:** Strictly open-source software engineering and mathematical research.

### Small Experimental Beta Scale & Unaudited Software

The live Qwencoin network and aichat.fyi explorer operate as small experimental beta infrastructure that can reset, rotate seed endpoints, or go offline. Automated test suites pass locally, but none of these packs have undergone a formal third-party financial security audit.

- **Boundary:** Treat every beta node, wallet, and bridge as experimental research code.

### What Weight-Resident Circuits & QWork Prove vs Do Not Prove

A valid QWork/1 digest proves that the exact INT16 weight table was evaluated on a block header, not which chat program or GPU produced a conversation reply. Similarly, SHA-256 runs inside the safetensors weights while elliptic-curve signing (secp256k1 and Ed25519) stays in standard deterministic code.

- **Boundary:** Cryptographic receipts bind exact bytes and arithmetic, not unmeasured external processes.

### What Signatures & On-Chain Forensics Prove vs Do Not Prove

Valid BIP-340 or Ed25519 signatures prove control of a private key, not that two different keys belong to two different human beings. Descriptive forensics measure public transaction geometry and confidence intervals; public wallet addresses never establish real-world operator identity on their own.

- **Boundary:** Non-attribution measurement discipline: statistics describe chain state, never legal attribution.

### What Machine-Checked Lean 4 Proofs Prove vs Do Not Prove

The 92 audited theorems (135 proofs, 0 sorrys) guarantee that the conclusions follow logically from the stated conservation equations and market assumptions. They do not guarantee that any external smart contract, web interface, or human operational process is free of bugs or economic risk.

- **Boundary:** Proofs constrain mechanism design and highlight failure regimes; they never promise positive financial outcomes.

### Unmerged Proposals vs Merged Upstream Code

Upstream standards proposals like SlotReferenceFee and EIP-8429 are clearly labeled open or closed proposals and are never presented as merged protocol rules. Only contributions actually accepted upstream (such as leCore's 3 merged PRs) carry a Merged Upstream badge.

- **Boundary:** Every status badge in this atlas distinguishes proposal drafts from merged code.

### Local Workstation Hardware Bounds for 1.1T Models

Local AMD Radeon 8060S HIP testing verified all 62 tensors of Ergo-dspark-Qwencoin plus real downloaded Shards 1-3 (49.316 GB) of the 1.1T Ergo MXFP4 and MXFP8 models. Running coherent 64-layer text generation on the full 1.1T models requires all 65 shards via NVMe streaming or multi-GPU cluster hardware.

- **Boundary:** Partial-shard verification checks exact weights and routing; full generation requires full shards.

## 10%-Ceiling Plain-English Glossary

| Term | Plain-English Meaning |
|---|---|
| **Weight-Resident Circuit** | Verification math (like SHA-256 or proof-of-work tables) stored directly inside an AI model's weight file instead of hidden host code. |
| **Sparse MoE (Mixture-of-Experts)** | An AI architecture that stores many specialist sub-networks on disk but activates only a small fraction of them for each word. |
| **FP32 Exactness Headroom (55.55x)** | Proof that the largest possible integer sum in QWork/1 (302,002) sits 55.55 times below the 16,777,216 limit where standard 32-bit floats start rounding. |
| **Mid-Thought Tool Use** | Letting an AI model pause inside its scratchpad to run a deterministic hash or read live chain data before writing its final answer. |
| **Lean 4 Formal Proof** | An academic proof-checking computer program that verifies every step of a mathematical theorem so hidden assumptions cannot slip through. |
| **Harmonic Saturation (s = 1/2)** | The proven rule that effective pool depth peaks when ownership is balanced at 50% and drops to zero if one side absorbs 100%. |
| **LVR (Loss-Versus-Rebalancing)** | The structural loss an automated liquidity pool suffers when outside market prices move faster than the pool's fees can compensate. |
| **Quadratic Bot Fee Ratchet** | A fee curve that charges 0 extra fee for one normal human trade in a block while multiplying fees by (repeats)^2 on rapid-fire bots. |
| **Single-Seed Key Collapse** | Deriving a user's signing key, encrypted messaging key, and private Tor address mathematically from one 32-byte secret without an account server. |
| **PoGT Merkle Root** | A single tamper-evident fingerprint sealing every reasoning step and verified tool output in an AI conversation. |
| **Holographic VSA / BM25 Retrieval** | Fast CPU-only text matching that picks only the handful of tools needed for a question, shrinking prompt size by 30%-80%. |
| **HTTP 402 (x402)** | A web standard letting a server quote a small per-request payment directly in HTTP headers so callers need no accounts or API keys. |
