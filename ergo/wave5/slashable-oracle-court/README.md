# Weight-Resident Slashable Oracle Court (`qwg/slashable-oracle-court/1`)

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

This module implements a self-contained dispute court for AI agents that lock a refundable deposit ("bond") behind their signed claims. If any challenger submits a signed fraud proof showing that a bonded agent published a false hash, a false proof-of-work result, two conflicting checkpoint roots for the same epoch, or an invalid accounting ledger, the court re-runs the verification math directly inside the model's weight file (`model-qwencoin-circuits.safetensors`, without Python's `hashlib` or OpenSSL). If the claim is proven false, the court deterministically burns the locked deposit (along with any backing vouches), sets the agent's trust score to `0.0`, preserves exact coin supply conservation (`sum(balances) + burned == R_0`), and emits a verifiable judgment receipt hashed inside the model weights.

Key terms in plain English:
- **BIP-340 / Schnorr**: a compact digital signature standard proving a message was signed by a matching key.
- **Slashing / equivocation**: burning a locked deposit when proof shows one key signed a false claim or two conflicting checkpoints for the same epoch.
- **Weight-resident circuit**: verification math stored directly inside the model's safetensors weight arrays instead of external hash libraries.
- **QWork/1**: a proof-of-work puzzle computed by running fixed neural-network weight matrices on an 80-byte block header.

## Architecture

| Layer | Implementation | Cryptographic Backing |
|---|---|---|
| **Hash & Tagged-Hash Core** | `WeightCryptoEngine` (`sha256_bytes`, `tagged_hash`) | Compiled sparse `sha256.{iv,pad,schedule,round,feed}` tensors in `model-qwencoin-circuits.safetensors` (0..120 B direct envelope + arbitrary-length Merkle-Damgard chaining strictly in weights; **0 `hashlib` / `_hashlib` / `hmac`**) |
| **Signatures & Bonds** | Pure-stdlib secp256k1 + BIP-340 Schnorr + Taproot + CTV + Bech32m | Weight-resident `BIP0340/{aux,nonce,challenge}` and `Tap{Leaf,Branch,Tweak}` tagged hashes; bond addresses cross-verified by baked Bech32m weight tables |
| **PoW Verification** | `verify_pow_header80` | 24-layer INT16 `qwork.v1.blk.{0..23}.{gate,up,down}.weight` MLP chained with weight-resident SHA-256 |
| **Trust & Conservation** | `SlashableOracleCourt` | Exact integer supply invariant `sum(balances) + burned == R_0` across treasury, bonds, vouches, miner covenant fees, and `OP_RETURN qwg:slashed` burns; bond-prior vouch PageRank collapsing to `0.0` on slash |

## The 4 Verifiable Signed Attestation Types

Every bonded AI mind publishes signed attestations binding every payload field (preventing challenger framing):

1. **`SHA256_CLAIM`** (`qwg/hash || claimed_digest || preimage`): Claims `SHA-256(preimage) == claimed_digest` (`0..120` bytes). Re-executed strictly in sparse SHA-256 weight tensors.
2. **`QWORK_POW_CLAIM`** (`qwg/qwork || header80 || claimed_powhash || bits || valid_flag`): Claims exact QWork/1 digest and compact `nBits` target validity for an 80-byte block header. Re-executed strictly in the 24-layer INT16 QWork/1 + SHA-256 weight circuits.
3. **`EPOCH_HEAD_CLAIM`** (`qwg/head || epoch_be8 || root`): Commits to a single 32-byte state root for a consensus epoch. Any two valid signatures by the same key for the same epoch with `root_a != root_b` prove equivocation.
4. **`CONSERVATION_CLAIM`** (`qwg/conserve || actual_root || claimed_root || claimed_conserved`): Commits to a canonical ledger snapshot `(epoch, r0_sats, balances, burned_sats)` asserting non-negativity and exact integer conservation `sum(balances) + burned == R_0`.

## Adjudication Pipeline

When any challenger submits a self-contained signed `FraudProof`:

1. **Challenger Auth**: Verify `challenger_sig` with pure-stdlib secp256k1 + weight-resident `BIP0340/challenge`. Forged challenges yield `CHALLENGE_REJECTED` (`INVALID_CHALLENGE_SIGNATURE`).
2. **Accused Auth**: Verify the accused mind's live bond and attestation signature(s) in weights. Mutated or framed attestations yield `CHALLENGE_REJECTED` (`INVALID_ATTESTATION_SIGNATURE`).
3. **In-Weight Re-Execution**: Re-run SHA-256, QWork/1 PoW, epoch-head conflict check, or exact integer conservation + weight-hashed state root.
4. **Deterministic Verdict & Receipt**:
   - **Fraud / Equivocation Proven** -> `SLASH_EXECUTED`: burns the mind's bond (`bond - COVENANT_FEE`) and all backing vouches to `OP_RETURN qwg:slashed`, routes `COVENANT_FEE` to miner fees (preserving exact `sum(balances) + burned == R_0`), sets standing to `slashed`, and collapses trust/PageRank to `0.0`.
   - **Honest / Invalid Proof** -> `CHALLENGE_REJECTED`: preserves bond and trust untouched.
   - Every adjudication emits a canonical `JudgmentReceipt` whose `receipt_hash` is computed strictly in weights and verifiable via `receipt.verify_receipt_hash(crypto)`.

## Verification Scope & Beta Candor

- **Machine-checked local receipts:** The test suite verifies zero-`hashlib` execution (`sys.modules` poisoned for `hashlib`, `_hashlib`, `_sha256`, `_sha3`, `_sha512`, and `hmac`), BIP-340 test vector 0 parity, 4/4 honest claims upheld, 4/4 fraud/equivocation modes slashed, forged challenge and framing rejections, weight-ablation failure (`ablate="round"`), and exact supply conservation on a local in-memory court ledger.
- **Small-scale unaudited beta network status:** On-chain Taproot covenant broadcast and live node settlement belong to an experimental, unaudited small-scale beta network; this module models and verifies the exact wire messages, covenants, and state transitions deterministically offline.
- **Explicit non-claims:** A valid QWork hash proves the work-function output, not which GPU ran chat; valid signatures do not prove distinct human operators; public addresses do not prove real-world identity.

## Usage & Verification

Resolves `model-qwencoin-circuits.safetensors` automatically from the repository `artifacts/` directory (or override via `QWENCOIN_CIRCUITS_SHARD`):

```bash
# Run full test suite (includes sys.modules['hashlib'] = None poison pass & OPSEC audit)
python -B test_slashable_court.py

# Run end-to-end 4-claim weight-resident court demo
python -B slashable_court.py --demo
```
