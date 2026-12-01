# Weight-Resident Merkle-Sum Tree Proof of Solvency

Pure Python (`stdlib` + `numpy`, **zero `hashlib`**, **zero `float`**) implementation of a **Maxwell-style Merkle-Sum Tree Proof of Solvency** paired with exact rational (`fractions.Fraction`) reserve-backed Net Asset Value (NAV) accounting.

Every leaf, padding leaf, internal node, and solvency statement digest is computed **strictly inside the model's own sparse SHA-256 weight tensors** (`ErgoQwencoinWeights.sha256_bytes()` on `artifacts/model-qwencoin-circuits.safetensors`), with every preimage bounded to `<= 120` bytes.

## Cryptographic & Accounting Specification

All preimages are domain-separated (`16`-byte ASCII prefixes) and strictly `<= 120 B`:

| Commitment | Preimage Layout | Byte Length |
|---|---|---|
| Inline Leaf (`len(id) <= 72`) | `QWC_MST_LEAF_V1:` \|\| `0x00` \|\| `uint16(len)` \|\| `account_id` \|\| `nonce16` \|\| `uint64(balance)` | `<= 115 B` |
| Long-ID Leaf (`len(id) > 72`) | `QWC_MST_LEAF_V1:` \|\| `0x01` \|\| `H_acct(account_id)` \|\| `nonce16` \|\| `uint64(balance)` | `73 B` |
| Pad Leaf (zero balance) | `QWC_MST_PAD0_V1:` \|\| `uint32(leaf_index)` \|\| `uint64(0)` | `28 B` |
| Internal Node | `QWC_MST_NODE_V1:` \|\| `left_hash` \|\| `right_hash` \|\| `uint64(total_sum)` \|\| `uint64(left_sum)` \|\| `uint64(right_sum)` | `104 B` |
| Solvency Statement | `QWC_MST_STMT_V1:` \|\| `root_hash` \|\| `H_rsrv(reserves, nav_floor)` \|\| `uint64(root_sum)` \|\| `uint64(reported_supply)` | `96 B` |

### Exact Solvency Invariants (`int` & `fractions.Fraction` only)
1. **Supply Conservation**: `supply_drift = root_sum - reported_total_supply == 0`.
2. **Reserve-Backed NAV Floor**: `backing_reserves >= Fraction(root_sum, 1) * nav_floor` (catches shortfalls down to arbitrary rational precision, including sub-float64 shortfalls such as `1 / 10^18`).
3. **Offline Holder Inclusion**: `verify_inclusion(account_id, balance, proof, root_hash, root_sum)` recomputes the full authentication path strictly in weights and verifies both `computed_root_sum == root_sum` and `computed_root_hash == root_hash`.
4. **Adversarial Hardening**:
   - Rejects negative balances, negative sibling sums, booleans, floats, duplicate `account_id`s, and `uint64` wrap-around.
   - Binding `left_sum` and `right_sum` alongside `total_sum` inside the 104 B internal node preimage defeats Maxwell split-tree / sibling-sum equivocation.
   - `--ablate=feed` disables the `sha256.feed` sparse stage in `ErgoQwencoinWeights`, proving causally that the compiled weight tensors are required for solvency proof verification.

## Files

- `merkle_sum_solvency.py` — Weight-resident Merkle-Sum Tree builder, exact `Fraction` NAV auditor, offline `verify_inclusion()` / `verify_solvency_attestation()`, causal `--ablate=feed` proof runner, and CLI.
- `test_solvency_proof.py` — Full verification suite (`sys.modules['hashlib'] = None` poison pass, AST zero-hashlib/zero-float check, 64-holder tree & all 64 inclusion proofs, 1-satoshi inflation & under-collateralization checks, negative-balance/overflow/split-tree attacks, `--ablate=feed` break proof, and OPSEC/hygiene scan).

## Usage

Run from `wave5/merkle-solvency-proof/` with `-B` (`PYTHONDONTWRITEBYTECODE=1`) to keep zero `__pycache__` clutter:

```bash
# Run full 64-holder weight-resident solvency proof & verify all 64 inclusion proofs
python -B merkle_sum_solvency.py

# Prove ablating sha256.feed weights breaks solvency verification
python -B merkle_sum_solvency.py --ablate=feed

# Verify a single offline JSON inclusion proof (exits 0 if valid, 1 if invalid/ablated)
python -B merkle_sum_solvency.py verify-inclusion --proof proof.json
python -B merkle_sum_solvency.py verify-inclusion --proof proof.json --ablate=feed

# Run the complete adversarial test suite
python -B test_solvency_proof.py
```
