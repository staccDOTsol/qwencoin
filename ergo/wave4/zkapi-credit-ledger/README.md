# Weight-Resident Hash-Chained Anonymous API Credit Ledger (`zkapi-credit-ledger`)

Zero-account prepaid API micropayment vouchers where **every** PayWord hash-chain step, blinding commitment, Merkle inclusion node, blinded spend nullifier, and settlement receipt is computed strictly through `ErgoQwencoinWeights.sha256_bytes()` on `artifacts/model-qwencoin-circuits.safetensors` — with **ZERO `hashlib`** (passes `sys.modules['hashlib'] = None`) and every preimage strictly `<= 120` bytes.

## Architecture & Cryptographic Primitives (`<= 120 B`)

All hashing executes exclusively through the 164 sparse predicate-step `sha256.*` tensors of `model-qwencoin-circuits.safetensors`:

| Primitive | Preimage Layout | Size |
|---|---|---:|
| PayWord hash-chain step (`h_{i-1} = H(h_i)`) | `node32` | `32 B` |
| Blinded mint commitment (`secret_commit`) | `"zkapi/v1/blnd\0" \|\| blinding_secret \|\| h_0` | `78 B` |
| Issuance Merkle leaf (`leaf_hash`) | `"zkapi/v1/leaf\0" \|\| secret_commit \|\| u64(deposit) \|\| u64(unit_cost) \|\| u32(epoch)` | `66 B` |
| Merkle internal node | `"zkapi/v1/node\0" \|\| left32 \|\| right32` | `78 B` |
| Blinded voucher nullifier (`voucher_nullifier`) | `"zkapi/v1/null\0" \|\| blinding_secret \|\| leaf_hash \|\| u32(epoch)` | `82 B` |
| Token replay nullifier (`token_nullifier`) | `"zkapi/v1/tokn\0" \|\| voucher_nullifier \|\| token` | `78 B` |
| Per-step spend nullifier (`step_nullifier`) | `"zkapi/v1/step\0" \|\| voucher_nullifier \|\| token \|\| u64(prev) \|\| u64(new)` | `94 B` |
| Settlement receipt hash (`receipt_hash`) | `"zkapi/v1/rcpt\0" \|\| step_nullifier \|\| merkle_root \|\| u64(k) \|\| u64(spent) \|\| u64(rem)` | `102 B` |

## Protocol Properties

1. **PayWord Hash-Chain Micro-Credits (`h_0 = H^N(seed)`)**: Clients generate a 32-byte `seed` and 32-byte `blinding_secret` offline and iterate `ErgoQwencoinWeights.sha256_bytes()` `N` times to form `chain[0..N]` with root anchor `h_0`.
2. **Blinded Merkle Issuance (Zero Accounts / Zero PII)**: Clients submit only `(secret_commit, deposit, unit_cost_sats, epoch)` to the issuer — never exposing `seed`, `h_0`, `blinding_secret`, `voucher_nullifier`, emails, or accounts. The issuer commits the batch into a weight-resident Merkle tree and returns a `MerkleInclusionProof`.
3. **Stateless O(1)-per-Credit Incremental Redemption**: After first activation via `VoucherOpening`, each `k`-credit redemption requires only `k` applications of `ErgoQwencoinWeights.sha256_bytes()` (`H^k(token) == current_anchor`) plus nullifier and receipt commitments (`k + 3` calls total, independent of chain length `N`), enforcing exact conservation `total_spent + remaining == deposit`.
4. **Double-Spend, Replay & Tamper Immunity**: Tracks blinded `voucher_nullifier`, `token_nullifier`, `step_nullifier`, and exhausted nullifiers without retaining `blinding_secret` or `seed`. Any replay, skipped-token reset, overdraft, or 1-bit tamper is rejected atomically with zero state mutation.
5. **Live Weight-Ablation Proof (`--ablate=round`)**: Ablating the `sha256.round` weight tensors breaks Merkle inclusion, PayWord hash-chain steps, nullifier derivation, and ledger redemption.

## Usage

```bash
# Run the live weight-ablation break proof (zero hashlib)
python -B zkapi_ledger.py --ablate=round

# Run the end-to-end anonymous mint -> redeem -> replay/tamper demo
python -B zkapi_ledger.py --demo --deposit 10

# Run the full verification suite (including sys.modules['hashlib'] = None subprocess test)
python -B test_zkapi_ledger.py
```

Set `QWENCOIN_CIRCUITS_SHARD` or pass `--shard <path>` to override the default relative shard path (`../../artifacts/model-qwencoin-circuits.safetensors`).
