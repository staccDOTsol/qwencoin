# Track F — Lean 4 Formal Proof Kernel Verification Audit Report (`lean4-proofs/`)

> **In Plain English:** Every mathematical safety claim across all six Track F proof files was independently compiled from source by the real Lean 4 proof checker in Linux (WSL2). A proof only passes if Lean's trusted kernel accepts every theorem with zero placeholders (`sorry`/`admit`), zero custom assumptions (`axiom`), zero compiler shortcuts (`native_decide`), and zero documentation hygiene or privacy findings.
>
> **Research & Candor Notice:** Experimental, unaudited open-source research artifacts — **not financial or investment advice**, and no promise of price, liquidity, or return. **Explicit non-claims:** Machine-checked Lean 4 proofs verify the stated mathematical models inside Lean's kernel; they do not by themselves audit external Python, Rust, C++, GPU driver, or hardware implementations unless formally linked, and they do not verify real-world operator identities or network liveness beyond the explicit theorem hypotheses.

## Executive Summary

| Metric | Value |
|---|---|
| Overall Audit Verdict | **`PASS`** (6/6 modules verified) |
| Generated (UTC) | `2026-12-02T01:55:37.798138+00:00` |
| Lean 4 Compiler | `Lean (version 4.36.0, x86_64-unknown-linux-gnu, commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9, Release)` |
| Lake Version | `Lake version 5.0.0-src+611c117 (Lean version 4.36.0)` |
| Total Kernel-Checked Theorems & Lemmas | `146` (`34` required headline theorems) |
| Distinct Kernel Axioms Used | `Classical.choice`, `Quot.sound`, `propext` (strictly within standard kernel axioms) |
| Total Verified Files | `12` files (`188,438` bytes) |
| Global Hygiene Gate (`candor_hygiene_gate.py --fail-on warn`) | **`PASS`** (`0` BLOCKER / `0` WARN) |
| Forbidden Constructs (`sorry`, `admit`, `axiom`, `unsafe`, `implemented_by`, `native_decide`, `Float`) | **`0`** across all 6 modules |
| OPSEC & Clutter Scan (secrets, local paths, `__pycache__`, `.olean`) | **`0`** violations |

## Module Verification Matrix

| # | Module (`lean4-proofs/<id>`) | Lean Source | Verdict | Checks | Theorems | Compile (s) | Axioms Used | Files |
|---:|---|---|---|---:|---:|---:|---|---:|
| 1 | `qwork-fp32` | `QWorkFP32Exact.lean` | **PASS** | 7/7 | 32 | 1.50 | `Classical.choice, Quot.sound, propext` | 2 |
| 2 | `p4i-escrow` | `P4IEscrowConservation.lean` | **PASS** | 7/7 | 19 | 2.10 | `Quot.sound, propext` | 2 |
| 3 | `cartel-game` | `CartelDeterrence.lean` | **PASS** | 7/7 | 18 | 1.13 | `Quot.sound, propext` | 2 |
| 4 | `bisection` | `BisectionCompleteness.lean` | **PASS** | 7/7 | 26 | 1.68 | `Quot.sound, propext` | 2 |
| 5 | `slot-fee` | `SlotReferenceFee.lean` | **PASS** | 7/7 | 19 | 1.17 | `propext` | 2 |
| 6 | `bft-quorum` | `BFTQuorumSafety.lean` | **PASS** | 7/7 | 32 | 2.32 | `Classical.choice, Quot.sound, propext` | 2 |

## Per-Module Kernel & Axiom Audit Details

### `qwork-fp32` — IEEE-754 FP32 Bit-Exactness for QWork/1 int16 MLP vs BF16/FP16 Impossibility

- **Source:** `lean4-proofs/qwork-fp32/QWorkFP32Exact.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `32` total (`5` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `1.495s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `qwork_fp32_exact_bound` | `qwork_fp32_exact_bound` | `(none — pure kernel)` | **PASS** |
| `int_sum_within_fp32_exact` | `int_sum_within_fp32_exact` | `propext, Quot.sound` | **PASS** |
| `fp32_preserves_qwork_sign` | `fp32_preserves_qwork_sign` | `(none — pure kernel)` | **PASS** |
| `bf16_fp16_insufficient` | `bf16_fp16_insufficient` | `propext, Quot.sound` | **PASS** |
| `two_layer_exact_chain` | `two_layer_exact_chain` | `propext, Quot.sound` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/qwork-fp32/QWorkFP32Exact.lean` | `35,013` | `f6af9c95d6c624c6870d2a8a533dad8705092690551ff512a05d4b0a890d430d` |
| `lean4-proofs/qwork-fp32/README.md` | `5,306` | `d4ccdeb17461b0b4cb1693a2c8a080df65716f027e1b960f603aacebc587d418` |

### `p4i-escrow` — Closed-System Zero-Sum Conservation & Bond Solvency for p4i/v2

- **Source:** `lean4-proofs/p4i-escrow/P4IEscrowConservation.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `19` total (`7` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `2.103s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `fund_escrow_conserves` | `P4IEscrow.fund_escrow_conserves` | `propext, Quot.sound` | **PASS** |
| `coop_settle_conserves` | `P4IEscrow.coop_settle_conserves` | `propext, Quot.sound` | **PASS** |
| `timeout_refund_conserves` | `P4IEscrow.timeout_refund_conserves` | `propext, Quot.sound` | **PASS** |
| `single_slash_conserves_and_refunds` | `P4IEscrow.single_slash_conserves_and_refunds` | `propext, Quot.sound` | **PASS** |
| `cartel_double_slash_conserves` | `P4IEscrow.cartel_double_slash_conserves` | `propext, Quot.sound` | **PASS** |
| `reveal_grief_forfeit_conserves` | `P4IEscrow.reveal_grief_forfeit_conserves` | `propext, Quot.sound` | **PASS** |
| `trace_inductive_conservation` | `P4IEscrow.trace_inductive_conservation` | `propext, Quot.sound` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/p4i-escrow/P4IEscrowConservation.lean` | `27,165` | `e9c51f676c0eceb8d3db44b40237265d9276b8d27d8f1fcba3b9326751c2bc50` |
| `lean4-proofs/p4i-escrow/README.md` | `5,934` | `b22f04d11ffef9bd73555a3a9adbc2cf4d7a9ff11dec6b0301eaea1a2b6ce803` |

### `cartel-game` — p4i/v2 Collusion Deterrence & Whistleblower Dominance

- **Source:** `lean4-proofs/cartel-game/CartelDeterrence.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `18` total (`5` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `1.130s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `single_cheater_negative_ev` | `P4I.CartelGame.single_cheater_negative_ev` | `propext, Quot.sound` | **PASS** |
| `min_bond_sufficiency` | `P4I.CartelGame.min_bond_sufficiency` | `propext, Quot.sound` | **PASS** |
| `cartel_joint_ev_negative` | `P4I.CartelGame.cartel_joint_ev_negative` | `propext, Quot.sound` | **PASS** |
| `whistleblower_defection_dominates` | `P4I.CartelGame.whistleblower_defection_dominates` | `propext, Quot.sound` | **PASS** |
| `copycat_fails_commit_binding` | `P4I.CartelGame.copycat_fails_commit_binding` | `propext, Quot.sound` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/cartel-game/CartelDeterrence.lean` | `23,823` | `9dd1ff7b13ee670911977503dbcc919970d50426efe2994fdf1f7e3017136d49` |
| `lean4-proofs/cartel-game/README.md` | `5,041` | `8afbef96ca5b0de3135e574f9d04f7e1f565da92deba4a8cd066f9b3a36379c9` |

### `bisection` — Interactive Log-N Token Bisection & Logprob Margin Soundness

- **Source:** `lean4-proofs/bisection/BisectionCompleteness.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `26` total (`5` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `1.678s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `first_divergent_index_exists_unique` | `first_divergent_index_exists_unique` | `propext, Quot.sound` | **PASS** |
| `bisection_step_preserves_invariant` | `bisection_step_preserves_invariant` | `propext, Quot.sound` | **PASS** |
| `bisection_terminates_exact_first_divergence` | `bisection_terminates_exact_first_divergence` | `propext, Quot.sound` | **PASS** |
| `bisection_round_bound_4096` | `bisection_round_bound_4096` | `propext, Quot.sound` | **PASS** |
| `logprob_margin_soundness` | `logprob_margin_soundness` | `propext` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/bisection/BisectionCompleteness.lean` | `24,915` | `e252c28ac23fdaeed1076b7e7e5e8d96e4b206318c6c5161b5b499468a4e28fd` |
| `lean4-proofs/bisection/README.md` | `4,542` | `166c416faa83d03027032fabe47558907273b0d573e956ff23df3d86942038bb` |

### `slot-fee` — SlotReferenceFee Quadratic Spam Shield & token-wrap #694 Monotonic Share Floor

- **Source:** `lean4-proofs/slot-fee/SlotReferenceFee.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `19` total (`7` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `1.167s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `casual_human_zero_surcharge` | `casual_human_zero_surcharge` | `(none — pure kernel)` | **PASS** |
| `burst_strictly_increasing` | `burst_strictly_increasing` | `propext` | **PASS** |
| `discrete_second_difference_constant_convex` | `discrete_second_difference_constant_convex` | `propext` | **PASS** |
| `cumulative_burst_cubic_lower_bound` | `cumulative_burst_cubic_lower_bound` | `propext` | **PASS** |
| `token_wrap_burn_monotonic_floor` | `token_wrap_burn_monotonic_floor` | `propext` | **PASS** |
| `token_wrap_fee_inflow_monotonic` | `token_wrap_fee_inflow_monotonic` | `propext` | **PASS** |
| `token_wrap_combined_burn_and_fee` | `token_wrap_combined_burn_and_fee` | `propext` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/slot-fee/README.md` | `4,458` | `d51c6357673720d980ef994272ebd7715b7d67dd2ee542793dbc2f6bd0e9a176` |
| `lean4-proofs/slot-fee/SlotReferenceFee.lean` | `20,621` | `5f5d1ee76db422e0460ba12a330405582ad4d437d6c4a0c99b55eeb1efa2b1ef` |

### `bft-quorum` — Multi-Lab >= 2/3 Quorum Intersection & Anti-Self-Verification Safety

- **Source:** `lean4-proofs/bft-quorum/BFTQuorumSafety.lean` | **Verdict:** **PASS** (7/7 checks)
- **Theorems & Lemmas Verified:** `32` total (`5` headline theorems)
- **Compile Time (Real Lean 4 Kernel):** `2.321s` (exit code `0`, `0` errors, `0` warnings)

#### Required Headline Theorems (`#print axioms`)

| Headline Theorem | Qualified Name | Kernel Axioms | Status |
|---|---|---|---|
| `quorum_intersection_pigeonhole` | `BFTQuorumSafety.quorum_intersection_pigeonhole` | `propext, Quot.sound` | **PASS** |
| `quorum_intersection_has_honest_peer` | `BFTQuorumSafety.quorum_intersection_has_honest_peer` | `propext, Quot.sound` | **PASS** |
| `no_conflicting_finalization` | `BFTQuorumSafety.no_conflicting_finalization` | `propext, Quot.sound` | **PASS** |
| `three_peer_tiebreaker_safety` | `BFTQuorumSafety.three_peer_tiebreaker_safety` | `propext, Classical.choice, Quot.sound` | **PASS** |
| `anti_self_verification_safety` | `BFTQuorumSafety.anti_self_verification_safety` | `propext, Classical.choice, Quot.sound` | **PASS** |

#### Verified File SHA-256 Fingerprints

| File | Bytes | SHA-256 |
|---|---:|---|
| `lean4-proofs/bft-quorum/BFTQuorumSafety.lean` | `26,620` | `0d51dfab92a008ac8faa7a88a493532934fe3b6ba321e41143b7fe7d3d6797cf` |
| `lean4-proofs/bft-quorum/README.md` | `5,000` | `ee461a97032a9794613425eebb7e013cb95e13c9a35abfa0858466ba01ce37a9` |

## Reproducibility

Re-run the independent verification harness from the repository root with zero bytecode side effects:

```bash
python -B verifier-lean4/audit_lean4.py --all
```
