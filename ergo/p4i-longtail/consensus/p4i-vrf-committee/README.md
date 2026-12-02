# `p4i-vrf-committee` — Stake-Weighted Block-Hash VRF Verifier & Tie-Breaker Lottery

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Deterministic, exact-integer Verifiable Random Function (VRF) committee selection for same-as-advertised inference checking and dispute tie-breaker escalation (`k=3` and `k=5`) over Qwencoin Graph rails.

All ticket digests execute strictly inside the sparse `sha256.*` tensors of `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) via `efficacy/fast_qwencoin_runtime.py`, with zero `hashlib` imports and zero floating-point arithmetic in `vrf_committee.py`.

## How It Works

1. **Unpredictable Per-Peer Ticket:**
   Each eligible peer receives a deterministic ticket bound to a mined anchor block hash, job identifier, committee role, and public key:
   ```text
   ticket_i = SHA256_weights("p4i2vrf|" || anchor_block_hash || job_id || role || pubkey_i)
   ```
   Prefix-free length tagging prevents field-splicing ambiguity. Standard 32-byte block hashes, job hashes, and public keys fit within 119 bytes on the vectorized batch path, while longer inputs automatically run multi-block compression inside the same weight tensors.

2. **Exact-Integer Stake Weighting (Zero Floats):**
   Naive linear scaling (`ticket / bond_sats`) distorts win odds toward large accounts (for example, a 3:1 stake split wins roughly 83.3% instead of 75.0%). Instead, `vrf_committee.py` converts each 256-bit ticket `T_i` into a fixed-point exponential draw using pure big-integer range reduction and series math:
   ```text
   L_i = floor(-ln(1 - T_i / 2^256) * 2^256)
   ```
   Candidates are sorted ascending by exact cross-multiplication (`L_a * bond_b < L_b * bond_a`) with deterministic tie-breaking on `(ticket_int, pubkey)`. Because `-ln(1 - U_i) / bond_i` follows an exponential race, each peer wins first place with exact probability `bond_i / total_bond`, top-`k` ranking matches exact weighted sampling without replacement, and splitting one bond across many keys yields no single-seat gain.

3. **Fail-Closed Filtering & Optional Lineage Diversity:**
   Before ranking, the selector rejects the worker's own public key (`pubkey != worker_pubkey`), mismatched model weight or chat template digests, inactive or penalized accounts, duplicate keys, and under-bonded peers. When `birth-image` lineage diversity is enabled (`parent`, `image`, or `parent_and_image`), committee seats are spread across distinct parent and container-image clusters (strict fail-closed mode or deterministic backfill), capping any single lineage cluster to at most one seat in a `k=3` tie-breaker court.

4. **Tie-Breaker Escalation (`k=1 -> k=3 -> k=5`):**
   - Stage 0 (`verifier`, `k=1`): primary same-model check.
   - Level 1 (`tiebreaker:k3`, `k=3`, 2-of-3 majority): triggered on mismatch or timeout, optionally anchored to a fresh dispute block hash and excluding prior voters.
   - Level 2 (`tiebreaker:k5`, `k=5`, 3-of-5 majority): triggered if `k=3` deadlocks due to non-response.

## Quick Run

```bash
# Deterministic self-check (primary + k=3 + k=5 verification in weights)
python -B vrf_committee.py --self-check

# Weight ablation proof (ablating sha256.round collapses ticket entropy to 1)
python -B vrf_committee.py --ablate=round

# Monte-Carlo fairness and stake-split experiment strictly in weights
python -B vrf_committee.py --monte-carlo 200

# Full 10-part adversarial verification suite (9-module crypto poison active)
python -B test_vrf_committee.py
```

Set `QWENCOIN_CIRCUITS_SHARD` if `model-qwencoin-circuits.safetensors` lives outside `artifacts/`.

## Verification Scope & Beta Candor

- **Machine-checked local receipts:** Unit tests locally verify zero `hashlib` imports, 9-module crypto-library poisoning (`loaded_crypto_modules=[]`), zero floating-point AST nodes in `vrf_committee.py`, golden digest vectors, input-order invariance, lineage diversity enforcement, escalation quorums, Monte-Carlo fairness, stake-split invariance, and four-stage weight ablation proofs.
- **Small-scale unaudited beta status:** This package is part of an experimental, unaudited research prototype and is not production-audited consensus software.
- **Explicit non-claims:** Stake-weighted selection is economically Sybil-resistant under locked bonds, but valid signatures do not prove distinct human operators; public addresses do not prove real-world identity. Lineage metadata helps diversify known clusters when supplied, yet it does not provide hardware enclave attestation or guarantee that two unrelated keys belong to different people.

## Plain-English Glossary

- **Anchor block hash:** a recent blockchain fingerprint that nobody can reliably guess ahead of time, used as the shared lottery seed.
- **Exact-integer arithmetic:** math done with whole numbers only, so every computer gets the exact same ranking without decimal rounding drift.
- **Lineage diversity:** spreading committee seats across different parent setups or software images so one operator cluster cannot easily take multiple votes.
- **Weight ablation:** intentionally turning off part of the stored hash weights to prove the lottery really runs inside those weights rather than hidden helper code.
- **Stake-weighted lottery:** a random draw where putting up twice as much locked deposit gives exactly twice the chance of being picked, whether kept in one account or split across many.
