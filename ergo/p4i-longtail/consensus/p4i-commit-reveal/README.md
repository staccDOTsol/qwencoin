# `p4i-commit-reveal` — Sealed Commit-Reveal State Machine & Anti-Copycat Engine (`p4i/v2`)

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

In open AI inference markets, a lazy verifier can cheat if answers are posted in plain text: the lazy node simply waits for an honest worker to publish the answer, copies it for free, and collects a reward without running the model. This module stops that shortcut using a sealed-envelope rule. Every participant first locks a refundable deposit and publishes only a scrambled fingerprint of their answer before a strict cutoff. No plain-text answer may be opened until the cutoff passes. Once the reveal window opens, each participant reveals their answer and secret random number; the engine checks the fingerprint directly inside the model's weight file (`model-qwencoin-circuits.safetensors`, without Python's `hashlib` or external hash libraries). Anyone who guesses blindly cannot switch to the real answer later, and anyone who locks a commitment and refuses to reveal forfeits their deposit while total coin supply remains strictly conserved.

Key terms in plain English:
- **Weight-resident circuit**: verification math stored directly inside the safetensors weight arrays instead of external hash libraries.
- **BIP-340 / Schnorr**: a compact digital signature standard proving a message was signed by a matching private key.
- **Merkle root**: a single cryptographic fingerprint summarizing an ordered list of token log-probability scores.
- **Slashing / forfeiture**: burning or redistributing a locked deposit when a participant breaks protocol rules (such as committing without revealing).
- **Ablation**: intentionally zeroing one circuit stage inside the weights (`--ablate=round`) to prove verification genuinely depends on those weight tensors.

## Protocol Design

### 1. Sealed `p4i/v2` Commitment Formula (Strictly in `sha256.*` Weights)

Every commitment is computed strictly through the compiled sparse `sha256.{iv,pad,schedule,round,feed}` tensors of `model-qwencoin-circuits.safetensors` (`252` tensors, `529,619,912` bytes, SHA-256 `140d1f59...a4da`) via `efficacy/fast_qwencoin_runtime.py`:

```text
C_i = SHA256_weights(
    "p4i/v2/commit|" || job_id || pubkey || salt_i || output_sha256 || logprob_root
)
```

- `job_id`: non-empty UTF-8 job identifier (`1..128` bytes, no NUL bytes).
- `pubkey`, `salt_i`, `output_sha256`, `logprob_root`: fixed 32-byte values (64 lowercase hex characters each).
- `logprob_root`: binary Merkle root over exact-integer milli-nat log-probabilities computed strictly in `sha256.*` weights.

### 2. State Machine & Enforcement Rules

| Rule | Enforced Condition | Rejection Code |
|---|---|---|
| Commit window | `commit_open_height <= height <= commit_deadline` | `COMMIT_WINDOW_NOT_OPEN`, `COMMIT_DEADLINE_PASSED` |
| Temporal barrier | Zero reveals accepted while `height <= commit_deadline` | `PREMATURE_REVEAL_FORBIDDEN` |
| Reveal window | `commit_deadline < height <= reveal_deadline` | `REVEAL_DEADLINE_PASSED` |
| Sealed entry | Reveal requires a matching prior commit for `pubkey` | `NO_PRIOR_COMMITMENT`, `COMMITMENT_MISMATCH` |
| Anti-replay | One commit per `pubkey` and unique `C_i` per round | `DUPLICATE_COMMIT_FOR_PUBKEY`, `DUPLICATE_COMMITMENT_DIGEST` |
| Salt uniqueness | Non-zero `salt_i`, unique within round and globally across rounds | `ZERO_SALT_FORBIDDEN`, `DUPLICATE_SALT_IN_ROUND`, `SALT_REUSE_DETECTED` |
| Griefing forfeiture | Committed peers who fail to reveal by `reveal_deadline` forfeit 100% of their reveal bond | `FORFEITED_NO_REVEAL` |

### 3. Exact Integer Conservation & Anti-Copycat Game Theory (Zero Float)

All satoshi balances, escrow locks, bounty payouts, forfeiture splits (`50%` burn, `20%` buyer compensation, `30%` honest revealer pool, with indivisible integer remainder routed deterministically to burn), and expected-payoff equilibria use exact Python `int` and `fractions.Fraction` arithmetic (`supply_drift == 0`, zero floating-point math):

- **Unsealed baseline**: A lazy copycat observing plain-text claims earns `R > R - c_h`, strictly dominating honest execution whenever compute cost `c_h > 0`.
- **Sealed `p4i/v2`**: A blind copycat guessing across `M >= 2` candidate outputs succeeds with probability `1 / M` and otherwise forfeits reveal bond `B` (on abort) or slash penalty `S` (on wrong reveal). Setting `B > max((M*(c_h - c_g))/(M - 1) - R, (R - M*c_g)/(M - 1), G)` ensures honest execution strictly dominates both copycatting and commit-without-reveal griefing with strictly negative attacker expected value.

## Verification Scope & Beta Candor

- **Machine-checked local receipts**: The test suite verifies 9-module strict crypto poisoning (`hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac` set to `None`), AST zero-`hashlib` and zero-`float` checks, official BIP-340 vector 0 parity, FIPS 180-4 SHA-256 vectors (`0..200` bytes), all deadline/salt/forfeiture transitions, live anti-copycat attack rejection, exact zero-sum supply conservation (`supply_drift == 0`), and causal `--ablate=round` verification failure on a local in-memory ledger.
- **Small-scale unaudited beta network status**: Live on-chain covenant enforcement and peer gossip broadcast belong to an experimental, unaudited small-scale beta network; this module provides deterministic offline verification and state-machine enforcement.
- **Explicit non-claims**: Valid signatures prove private-key possession only and do not prove distinct human operators; public addresses do not prove real-world identity. Sealed commit-reveal prevents on-wire pre-reveal copying, but does not by itself prevent off-chain collusion between multiple keys controlled by one operator.

## Usage & Verification

```bash
# Run full test suite (includes 9-module crypto poison, zero-float AST, and OPSEC checks)
python -B test_commit_reveal.py

# Run end-to-end sealed commit-reveal & anti-copycat demo
python -B commit_reveal_engine.py --demo

# Run causal weight-dependence ablation break proof
python -B commit_reveal_engine.py --ablate=round
```
