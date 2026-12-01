# Radical-Candor, Plain-English (10% Ceiling) & Anti-Hype Audit Report

> **In Plain English:** This automated gate checks public documentation, model cards, and scripts for token-hype or return promises, overstated crypto/decentralization claims, leaked secrets or workstation paths, missing experimental/non-investment notices, and specialist jargon density above a 10% ceiling.

## Executive Summary

| Metric | Value |
|---|---:|
| Gate Verdict | **`BLOCKED`** |
| On-Disk Files Scanned (Read-Only) | `50` |
| Live Bookended Virtual Cards Audited | `7` |
| Total `BLOCKER` Findings | **`5`** |
| Total `WARN` Findings | `53` |
| Total `INFO` Suggestions | `4` |
| Plain-English Jargon Ceiling | `10.0%` |
| Generated (UTC) | `2026-12-01T21:48:12Z` |

### Findings by Category

| Category | BLOCKER | WARN | INFO |
|---|---:|---:|---:|
| `disclosure` | `0` | `40` | `0` |
| `hype` | `1` | `0` | `0` |
| `jargon` | `0` | `13` | `4` |
| `overclaim` | `4` | `0` | `0` |

## 1. BLOCKER Findings (Action Required Before Republish)

### B1. `overclaim_sybil_proof_absolute` — `publish/qwencoin-main-push/README.md:99`
- **Category:** `overclaim` | **Severity:** `BLOCKER`
- **Matched Line:** `5. **A sybil-proof slashing social graph on ordinals.** Identities bond coins into covenant outputs (CTV, CSFS and OP_CAT are consensus from genesis). Vouching locks your own co...`
- **Why Flagged:** Overstated decentralization/identity claim ('sybil-proof'): stake-bonded slashing raises economic cost per identity, but valid signatures do not prove distinct human operators.
- **Clean Replacement:** Replace 'sybil-proof' with 'stake-weighted (economically Sybil-resistant)' and note that valid signatures do not prove distinct human operators.

### B2. `overclaim_unqualified_immutability_or_decentralization` — `publish/qwencoin-main-push/README.md:166`
- **Category:** `overclaim` | **Severity:** `BLOCKER`
- **Matched Line:** `Bitcoin runs at home, full chain, and can serve as an immutable unfuckable-with record of messages and/or value. In the end-of-the-world framing: the only useful crypto left is ...`
- **Why Flagged:** Overstated decentralization/immutability boast (or unprofessional phrasing) incompatible with an experimental small-scale beta network.
- **Clean Replacement:** Use measured engineering phrasing: 'tamper-evident local ledger design (note: this small-scale experimental beta network currently relies on limited peer hashpower and hosted seed/explorer infrastructure)'.

### B3. `overclaim_no_operator_off_switch` — `publish/qwencoin-main-push/README.md:168`
- **Category:** `overclaim` | **Severity:** `BLOCKER`
- **Matched Line:** `Local models remove the kill switch. There are no API keys. No account to terminate. No operator-held off switch. The foreverchain design takes the one thing a human operator al...`
- **Why Flagged:** Overstated operator-independence claim: local open weights have no remote API kill switch, but beta seed nodes, explorers, and distribution hosts still have operator dependencies.
- **Clean Replacement:** Distinguish local weights from hosted infra: 'Downloaded open weights run offline with no remote API kill switch; however, the beta seed node, public explorer, and package hosts remain operator-run infrastructure.'

### B4. `hype_paying_holders` — `publish/qwencoin-main-push/README.md:180`
- **Category:** `hype` | **Severity:** `BLOCKER`
- **Matched Line:** `Memecoins that are each their own Bitcoin fork: mined, priced in BTC and in QWEN, paying their holders. Every coin puts a node and a local model on more machines.`
- **Why Flagged:** Forbidden yield/dividend-like holder-payout marketing phrase ('paying their holders').
- **Clean Replacement:** Replace with neutral mechanism wording: 'protocol-defined block-reward routing proven on-chain (experimental; not a yield, dividend, or return promise)'.

### B5. `overclaim_decentralized_with_beta_keys` — `publish/qwencoin-main-push/README.md:166`
- **Category:** `overclaim` | **Severity:** `BLOCKER`
- **Matched Line:** `Bitcoin runs at home, full chain, and can serve as an immutable unfuckable-with record of messages and/or value. In the end-of-the-world framing: the only useful crypto left is ...`
- **Why Flagged:** Document claims 'immutable' while also referencing operator/beta infrastructure ('rented pod') without qualifying experimental/unaudited beta scope.
- **Clean Replacement:** Qualify clearly as an unaudited, small-scale experimental beta network and explicitly list remaining operator/key dependencies.

## 2. WARN Findings (Candor Disclosures & 10%-Ceiling Plain-English)

| File / Card | Jargon Density | Warnings | Top Action |
|---|---:|---|---|
| `artifacts/spec/Ergo-Qwencoin/README.md` | `11.55%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `artifacts/spec/Ergo-bf16-Qwencoin/README.md` | `10.92%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `artifacts/spec/Ergo-dspark-Qwencoin/README.md` | `14.81%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `artifacts/spec/Ergo-mxfp8-Qwencoin/README.md` | `12.10%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `card-bookender/README.md` | `2.89%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `global-ecosystem/MULTI-MODEL-FLEET-SPEC.md` | `5.76%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `global-ecosystem/QWENCOIN-REPO-ERGO-SECTION.md` | `11.31%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `aichat-fyi/README.md` | `8.80%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `local-runner/LOCAL-ERGO-RUNBOOK.md` | `10.25%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `publish/qwencoin-main-push/README.md` | `2.55%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/model/staccs/Ergo-mxfp8-Qwencoin/README.md` | `11.69%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/model/staccs/Ergo-Qwencoin/README.md` | `11.34%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/model/staccs/Ergo-bf16-Qwencoin/README.md` | `10.93%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/model/staccs/Ergo-dspark-Qwencoin/README.md` | `13.38%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/model/staccs/Qwen3.8-27B-Qwencoin/README.md` | `10.51%` | `missing_non_investment_disclosure`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/dataset/staccs/qwencoin-aichat-midthought-sft-dpo/README.md` | `12.04%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |
| `virtual-bookend/space/staccs/qwencoin-circuit-inspector/README.md` | `10.39%` | `missing_non_investment_disclosure`, `missing_beta_scope_candor`, `missing_explicit_non_claims`, `jargon_above_10pct_ceiling` | Add a crisp notice: '> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, an... |

## 3. 10%-Ceiling Plain-English Readability Scorecard

| Document | Prose Words | Jargon Words | Density | >10% Ceiling? | Plain-English Block? | Top Glossary Terms |
|---|---:|---:|---:|:---:|:---:|---|
| `artifacts/spec/Ergo-dspark-Qwencoin/README.md` | 594 | 88 | **14.81%** | YES | no | `speculative decoding (DSpark)` (24), `safetensors` (14), `MXFP4 / MXFP8 / BF16` (12) |
| `virtual-bookend/model/staccs/Ergo-dspark-Qwencoin/README.md` | 1046 | 140 | **13.38%** | YES | no | `speculative decoding (DSpark)` (29), `MXFP4 / MXFP8 / BF16` (21), `safetensors` (16) |
| `artifacts/spec/Ergo-mxfp8-Qwencoin/README.md` | 810 | 98 | **12.10%** | YES | no | `MXFP4 / MXFP8 / BF16` (17), `QWork/1` (10), `safetensors` (10) |
| `virtual-bookend/dataset/staccs/qwencoin-aichat-midthought-sft-dpo/README.md` | 789 | 95 | **12.04%** | YES | no | `SFT / DPO` (37), `MXFP4 / MXFP8 / BF16` (8), `Bech32m / Base58Check` (7) |
| `virtual-bookend/model/staccs/Ergo-mxfp8-Qwencoin/README.md` | 1266 | 148 | **11.69%** | YES | no | `MXFP4 / MXFP8 / BF16` (26), `sparse MoE` (15), `QWork/1` (14) |
| `artifacts/spec/Ergo-Qwencoin/README.md` | 779 | 90 | **11.55%** | YES | no | `MXFP4 / MXFP8 / BF16` (17), `QWork/1` (10), `safetensors` (10) |
| `virtual-bookend/model/staccs/Ergo-Qwencoin/README.md` | 1226 | 139 | **11.34%** | YES | no | `MXFP4 / MXFP8 / BF16` (25), `QWork/1` (14), `sparse MoE` (14) |
| `global-ecosystem/QWENCOIN-REPO-ERGO-SECTION.md` | 628 | 71 | **11.31%** | YES | no | `MXFP4 / MXFP8 / BF16` (12), `QWork/1` (9), `speculative decoding (DSpark)` (7) |
| `virtual-bookend/model/staccs/Ergo-bf16-Qwencoin/README.md` | 1208 | 132 | **10.93%** | YES | no | `MXFP4 / MXFP8 / BF16` (24), `QWork/1` (13), `sparse MoE` (13) |
| `artifacts/spec/Ergo-bf16-Qwencoin/README.md` | 760 | 83 | **10.92%** | YES | no | `MXFP4 / MXFP8 / BF16` (16), `safetensors` (10), `speculative decoding (DSpark)` (10) |
| `virtual-bookend/model/staccs/Qwen3.8-27B-Qwencoin/README.md` | 790 | 83 | **10.51%** | YES | no | `safetensors` (13), `MXFP4 / MXFP8 / BF16` (9), `QWork/1` (9) |
| `virtual-bookend/space/staccs/qwencoin-circuit-inspector/README.md` | 818 | 85 | **10.39%** | YES | no | `MXFP4 / MXFP8 / BF16` (18), `QWork/1` (9), `safetensors` (7) |
| `local-runner/LOCAL-ERGO-RUNBOOK.md` | 1414 | 145 | **10.25%** | YES | no | `MXFP4 / MXFP8 / BF16` (41), `ROCm / HIP / WMMA` (22), `speculative decoding (DSpark)` (18) |
| `aichat-fyi/README.md` | 432 | 38 | **8.80%** | no | no | `safetensors` (7), `BIP-340 / Schnorr` (4), `weight-resident circuit` (4) |
| `global-ecosystem/MULTI-MODEL-FLEET-SPEC.md` | 1094 | 63 | **5.76%** | no | no | `QWork/1` (15), `safetensors` (8), `equivocation / slashing` (6) |
| `aichat-fyi/mid_thought_system_prompt.md` | 390 | 17 | **4.36%** | no | no | `Bech32m / Base58Check` (4), `AMM / liquidity pool` (2), `CLOB / perps` (2) |
| `card-bookender/README.md` | 173 | 5 | **2.89%** | no | no | `QWork/1` (2), `ablation` (1), `MXFP4 / MXFP8 / BF16` (1) |
| `publish/qwencoin-main-push/README.md` | 4269 | 109 | **2.55%** | no | no | `covenant (CTV / CSFS / OP_CAT)` (10), `MXFP4 / MXFP8 / BF16` (10), `ordinals / inscriptions` (9) |
| `artifacts/spec/Ergo-Qwencoin/LICENSE.md` | 984 | 0 | **0.00%** | no | no | - |
| `artifacts/spec/Ergo-bf16-Qwencoin/LICENSE.md` | 984 | 0 | **0.00%** | no | no | - |
| `artifacts/spec/Ergo-dspark-Qwencoin/LICENSE.md` | 984 | 0 | **0.00%** | no | no | - |
| `artifacts/spec/Ergo-mxfp8-Qwencoin/LICENSE.md` | 984 | 0 | **0.00%** | no | no | - |

## 4. Drop-In Plain-English Glossary & Radical-Candor Notice

Ready-to-paste notice for `card-bookender/bookend_hf_cards.py` (covers all 25 HF cards) and top-level `README.md`:

```markdown
> **In Plain English:** This open-weight AI checkpoint bundles verification math directly inside its weight files (a *weight-resident circuit*) alongside a *sparse MoE* model (an AI that activates only a small fraction of specialists per word) so users can verify hashes and proof-of-work math locally without trusting a remote API.
>
> **Research & Candor Notice:** Experimental, unaudited open-source research software on a small-scale beta network — **not financial or investment advice**, and no promise of price, liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.
```

### Automated Plain-English Glossary (Most Frequent Terms Detected)

| Term | Mentions | 1-Sentence Plain-English Translation |
|---|---:|---|
| **MXFP4 / MXFP8 / BF16** | 264 | compact number formats trading numeric precision for lower GPU memory use |
| **speculative decoding (DSpark)** | 164 | a smaller helper model that drafts several words ahead for the large model to check in one pass |
| **QWork/1** | 156 | a proof-of-work puzzle computed by running fixed neural-network weight matrices on a block header |
| **safetensors** | 154 | a safe file format that stores AI weight arrays without runnable code |
| **sparse MoE** | 107 | an AI model activating only a small fraction of specialist sub-networks per word |
| **SFT / DPO** | 66 | fine-tuning examples teaching step-by-step habits (SFT) and preferred vs rejected replies (DPO) |
| **weight-resident circuit** | 58 | verification math stored directly inside the model's weight file instead of external helper code |
| **ablation** | 41 | intentionally corrupting one part of a model or circuit to prove the output truly depends on it |
| **Bech32m / Base58Check** | 40 | error-detecting address encodings that catch typos before a transfer is broadcast |
| **ROCm / HIP / WMMA** | 40 | GPU math libraries that accelerate matrix operations far faster than a CPU |
| **CLOB / perps** | 37 | an order-book exchange matching buyers and sellers, and price-tracking contracts with no expiry date |
| **sparse CSR / predicate-step** | 32 | a compact table representing binary logic gates as simple threshold math inside weights |
| **AMM / liquidity pool** | 29 | an automated swap pool pricing trades from token reserves instead of a traditional order book |
| **dual-index layout** | 24 | separate file maps so standard AI loaders read only base weights while verifiers load circuit tensors |
| **E2EE / Tor v3** | 19 | end-to-end encrypted messaging and onion routing that conceals network locations |

## 5. Live Bookended Card Summary (Automated Template Polish)

Audited `7` live bookended card render(s). Because the shared top/bottom bookend template wraps every published Hugging Face card, adding the 2-line **In Plain English** + **Research & Candor Notice** block above directly into the shared card bookender template clears disclosure, non-claim, and 10%-ceiling warnings across the entire Hugging Face fleet in one idempotent republish.

| Virtual Bookended Card | Blockers | Warnings | Jargon Density |
|---|---:|---:|---:|
| `virtual-bookend/model/staccs/Ergo-mxfp8-Qwencoin/README.md` | `0` | `3` | `11.69%` |
| `virtual-bookend/model/staccs/Ergo-Qwencoin/README.md` | `0` | `3` | `11.34%` |
| `virtual-bookend/model/staccs/Ergo-bf16-Qwencoin/README.md` | `0` | `3` | `10.93%` |
| `virtual-bookend/model/staccs/Ergo-dspark-Qwencoin/README.md` | `0` | `3` | `13.38%` |
| `virtual-bookend/model/staccs/Qwen3.8-27B-Qwencoin/README.md` | `0` | `3` | `10.51%` |
| `virtual-bookend/dataset/staccs/qwencoin-aichat-midthought-sft-dpo/README.md` | `0` | `4` | `12.04%` |
| `virtual-bookend/space/staccs/qwencoin-circuit-inspector/README.md` | `0` | `4` | `10.39%` |
