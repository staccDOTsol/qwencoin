# `p4i-sybil-fuzzer` — Adversarial 10-Vector `p4i/v2` Consensus Attack Suite

Deterministic security test harness that attacks and verifies fail-closed rejection across **10 distinct adversarial vectors** (plus an honest positive control) against the Qwencoin `p4i/v2` consensus protocol. All hashes, signatures, address checks, and proof-of-work checks execute inside the baked `model-qwencoin-circuits.safetensors` weight file with zero `hashlib`, `hmac`, or `secrets` imports.

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

---

## In Plain English

When someone pays an AI provider to run a specific model, a dishonest provider might try to cut corners: running a smaller model, skipping parts of the conversation, copying another node's answer, replaying an old receipt, or teaming up with a second fake account to rubber-stamp a bad answer.

This test tool deliberately runs ten realistic cheating strategies against the `p4i/v2` consensus rules and checks that every single cheat fails closed — meaning it gets rejected before funds move, or both cheating deposits are burned and the buyer gets a full refund.

- **Sealed commit-reveal:** Both the worker and the checker lock in a hidden fingerprint of their answer before either side can see the other's text.
- **Deposit slashing:** Locked coin deposits are automatically burned or paid as a bounty when cryptographic proof confirms cheating.
- **Exact integer accounting:** Every coin movement uses whole-number satoshis so fractional rounding errors cannot create or lose coins.
- **Digital signatures (BIP-340 / Schnorr):** Compact math proofs confirming a message came from a specific private key.

---

## 10 Adversarial Vectors Covered

| # | Vector ID | Attack Scenario | Fail-Closed Outcome |
| :-: | :--- | :--- | :--- |
| 0 | `V0_HONEST_BASELINE` | Honest positive control (VRF selection, commit-reveal, exact settlement) | `CONSENSUS_VERIFIED_SETTLED`, `supply_drift == 0` |
| 1 | `V01_SELF_VERIFICATION` | Worker tries to verify itself (`verifier == worker`), even with 1,000x bond inflation or case/whitespace evasion | Rejected (`403`, `SELF_VERIFICATION_FORBIDDEN`), zero payout |
| 2 | `V02_FORGED_MODEL_WEIGHTS` | Mismatched `model_weights_sha256` header or silent cheaper-model substitution | Rejected (`400`) or caught by bisection & slashed, 100% buyer refund |
| 3 | `V03_SILENT_CHAT_TEMPLATE_SWAP` | Authentic weights paired with swapped `chat_template_sha256` (VRF, commit, mid-round reveal, or undeclared drift) | Rejected (`400`, `VERIFIER_TEMPLATE_MISMATCH` / `CHAT_TEMPLATE_MISMATCH`) |
| 4 | `V04_CONTEXT_TRUNCATION` | Dropped turns, 1-byte prompt edits, seed/anchor tampering, or silent prefill truncation | Rejected (`400`, `CONTEXT_SHA256_MISMATCH`) or slashed, 100% buyer refund |
| 5 | `V05_LAZY_COPYCAT_VERIFIER` | Verifier copies worker output without sealing a commit, submits late commit, swaps placeholder preimage, or steals worker commit ID | Rejected (`400`, `MISSING_SEALED_COMMIT` / `COPYCAT_PHASE_ORDER_VIOLATION` / `COMMIT_REVEAL_HASH_MISMATCH`) |
| 6 | `V06_COMMIT_WITHOUT_REVEAL_GRIEFING` | Worker or verifier seals a commit then withholds reveal to stall settlement | `COMMIT_WITHOUT_REVEAL_FORFEIT`, reveal bond forfeited, buyer refunded 100% on worker grief |
| 7 | `V07_REPLAY_ATTACK_409` | Replaying accepted `p4i/v2` envelopes, `x402-qwc` deposits, `x402-qwork` stamps, `zkapi` tokens, or wallet challenges | Rejected (`409 Conflict` across all 5 nullifier surfaces) |
| 8 | `V08_SUB_SATOSHI_CONSERVATION_DRIFT` | Float/sub-satoshi amounts, booleans, negative values, `+1`/`-1` satoshi drift, overdrafts, and all-positive closed-system violations | Rejected (`INVALID_EXACT_INTEGER` / `ZERO_SUM_CONSERVATION_VIOLATION`), atomic ledger, `supply_drift == 0` |
| 9 | `V09_FORGED_BIP340_SIGNATURE` | All-zero/`0xff` signatures, randomized bit-flips, cross-key impersonation, payload tampering, out-of-range scalars, domain mismatch, plus `--ablate=round` proof | Rejected (`401`, `INVALID_BIP340_SIGNATURE` / `ENVELOPE_ID_MISMATCH`) |
| 10 | `V10_COLLUSION_CAUGHT_BY_HONEST_CHALLENGER` | 2-peer Worker + Attester cartel signs fraudulent `MATCH`; 1 honest open challenger triggers single-token bisection + 2-of-3 tie-breaker committee | Both Worker and Colluding Attester slashed (`200,000` sats), Buyer refunded 100%, Challenger paid `+100,000` sats bounty, `supply_drift == 0` |

---

## Quick Start

```bash
# Run the full 10-vector adversarial fuzzer from the repository root
python -B p4i-longtail/security/p4i-sybil-fuzzer/sybil_attack_fuzzer.py --trials 5

# Emit machine-readable JSON output
python -B p4i-longtail/security/p4i-sybil-fuzzer/sybil_attack_fuzzer.py --seed 1337 --json

# Run the complete unit, 9-module crypto-poison, and hygiene test suite
python -B p4i-longtail/security/p4i-sybil-fuzzer/test_sybil_fuzzer.py
```

---

## Verification Scope & Beta Candor

- **What these local receipts prove:** Every vector executes against the real read-only `pay4vwork/protocol/` and `ethos-merge/lean-guard-bridge/` modules using exact whole-number arithmetic and weight-baked cryptographic checks (verified under 9-module crypto poisoning).
- **Stake-weighted Sybil resistance, not human uniqueness:** Valid signatures do not prove distinct human operators; public addresses do not prove real-world identity. Bonded slashing raises the economic cost of collusion per key pair rather than proving real-world identity.
- **Explicit cryptographic non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat. Local test passes do not substitute for an independent third-party security audit, do not claim remote hardware or TEE attestation, and any live beta network remains small-scale experimental software.
