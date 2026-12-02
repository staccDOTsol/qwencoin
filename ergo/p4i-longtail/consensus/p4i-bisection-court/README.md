# `p4i-bisection-court` — Interactive Binary-Search Token Bisection & Single-Step Fraud Proof Engine

Track A (Consensus 4/6) module for `p4i/v2` implementing interactive binary-search token dispute resolution and compact `p4i_dispute_step` fraud proofs strictly inside the `sha256.*` sparse weight tensors of `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`, 252 tensors) with zero `hashlib` imports.

## In Plain English

When two AI nodes disagree about a long 4,096-word reply, asking three referees to regenerate all 4,096 words from scratch is slow and expensive. Instead, the worker and challenger play a fast game of "20 questions" (at most 12 rounds for 4,096 tokens): each round cuts the disputed reply in half until both sides pinpoint the single first word where their answers split apart. Once that exact spot is isolated, the court bundles a small self-contained receipt showing every word up to the split matches, and three independent peers check just that one next word in a single fast reading pass. If either side stalls past its block deadline or cheats mid-game, it automatically forfeits its deposit under exact whole-number accounting.

## Key Capabilities

- **Prefix-State Commitments in Weights (`PrefixMerkleTree`):** Commits every token index and token ID across `T = 4096` tokens strictly via `sha256.*` tensors in `model-qwencoin-circuits.safetensors` (passes 9-module strict crypto poisoning with `hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, and `hmac` set to `None`).
- **Interactive `O(log2 T)` Binary Search (`BisectionCourt`):** Converges in at most `12` rounds for `T = 4096` tokens, enforcing parent-hash integrity, digital signature checks on every round, and a strict left-first rule so the court always isolates the exact first divergent token index `t*` even when later tokens also diverge.
- **Compact `p4i_dispute_step` Fraud Proof (`DisputeStepProof`):** Emits `(job_id, t_star, prefix_sha256, claimed_token, challenger_token, margin_gap_mn)` together with 12-hash inclusion paths and agreed left-prefix hashes (< 4 KB serialized).
- **3-Peer Single-Prefill Tie-Breaker (`adjudicate_dispute_step_committee`):** Three independent peers running the advertised weights and chat template verify the proof and raw prefix commitment, then execute exactly `1` forward prefill step (`0` decode steps) at `t*`. Exact integer milli-nat margins (`margin_gap_mn <= eps_tie_mn`, default `250`) accept benign cross-hardware near-ties with zero false penalties while catching genuine model substitution under 2-of-3 quorum.
- **Timeout-Forfeit & Exact-Integer Accounting:** Enforces per-round block deadlines and immediate mid-round cheat forfeits with exact integer closed-system conservation (`supply_drift == 0`, zero floats in settlement math).
- **Causal Weight Proof (`--ablate=round`):** Corroborates that corrupting `sha256.round` tensors breaks the known-answer check, prefix commitment, dispute proof verification, and signature verification simultaneously.

## Quick Start

```bash
# Run the full test suite (zero __pycache__)
python -B test_bisection_court.py

# Run the causal --ablate=round weight-dependency proof
python -B bisection_court.py --ablate=round

# Run an end-to-end interactive bisection + 3-peer tie-breaker demo
python -B bisection_court.py --demo --tokens 64 --diverge-at 27
```

## Verification Scope & Candor

- **Experimental Research Software:** This package is experimental, unaudited open-source research software for educational and engineering evaluation. It is not financial or investment advice and makes no promise of price, liquidity, return, or yield.
- **What Is Proved Locally:** Deterministic execution of `sha256.*` circuits inside `model-qwencoin-circuits.safetensors` under 9-module crypto poisoning, causal `--ablate=round` failure, binary-search isolation of the exact first divergent token `t*` over `T = 4096` tokens, 1-step tie-breaker adjudication logic, and exact-integer zero-sum deposit conservation (`supply_drift == 0`).
- **What It Does Not Claim:** Valid signatures prove key possession only, not distinct human operators, and public addresses do not prove real-world identity. Cryptographic proofs verify deterministic circuit outputs and committed token indices; they are not LLM inference in consensus and do not prove remote hardware or trusted-enclave attestation.
