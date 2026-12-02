# Taproot Optimistic Escrow & Slashable Covenant Script Builder (`p4i/v2`)

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

## In Plain English

This tool builds deterministic Bitcoin-style escrow locks (`bc1p...` addresses) for verifiable AI inference jobs without a trusted middleman holding user funds. Before a job runs, the buyer locks the job payment and verification fee alongside the worker's refundable safety deposit inside one shared lock with four clear exit rules:

1. **Cooperative settle (fastest path):** When the worker completes the job and an independent verifier gets the same result, both parties sign together to release the payment, verifier fee, and safety deposit in one compact transaction.
2. **Optimistic timeout settle:** If the worker delivers the secret proof of work and nobody challenges it within the waiting window, the worker can claim the payment and safety deposit while any unused verification fee returns to the buyer.
3. **Buyer refund timeout:** If the job never settles before the longer refund deadline expires, the buyer can reclaim 100 percent of their locked deposit.
4. **Two-of-three fraud-proof penalty:** If the worker cheats by running a cheaper substitute model instead of the advertised model, any two members of the three-party dispute panel (buyer, verifier, and tie-breaker) can trigger an immediate penalty spend that returns 100 percent of the buyer's deposit, pays a reward to the honest challenger, and permanently burns the rest of the worker's deposit.

Every coin amount is tracked with exact whole-number math (zero floating-point rounding), so total satoshis going in always equal total satoshis going out (`supply_drift == 0`). Every hash and address check runs directly inside the model's weight file (`model-qwencoin-circuits.safetensors`) without external cryptographic libraries.

Key terms in plain English:
- **Taproot (`BIP-341`):** A Bitcoin lock format that lets honest participants settle with one small combined signature while keeping backup dispute rules hidden until needed.
- **CSV timeout (`BIP-112`):** A block-count waiting timer that stops a backup rule from being used too early.
- **Bech32m (`bc1p...`):** An error-detecting address format that catches typing mistakes before funds are sent.
- **Exact zero-sum accounting:** Checking that input coins equal every payout, refund, burn, and miner fee down to the last satoshi.

## Four Spend Paths & Zero-Sum Accounting

Given `total_locked_sats = job_bounty_sats + verifier_bounty_sats + worker_bond_sats`:

| Path | Trigger | Spend Outputs (`supply_drift == 0`) |
|---|---|---|
| **1a. Cooperative Key-Path (`coop_musig_keypath`)** | Worker + Verifier combined signature | Worker bounty + bond minus miner fee; Verifier fee; Miner fee |
| **1b. Leaf 0 (`coop_musig_settle`)** | Worker + Verifier 2-of-2 script backup | Identical split to Key-Path |
| **2. Leaf 1 (`optimistic_csv_settle`)** | Delivery secret + waiting timer + Worker signature | Worker bounty + bond minus miner fee; unused Verifier fee back to Buyer; Miner fee |
| **3. Leaf 2 (`buyer_refund_timeout`)** | Longer refund timer + Buyer signature | 100% Buyer deposit refunded; remaining Worker bond minus miner fee; Miner fee |
| **4. Leaf 3 (`fraud_proof_slash_2of3`)** | Immediate 2-of-3 panel `{Buyer, Verifier, Tie-Breaker}` + verified output mismatch | 100% Buyer deposit refunded; Challenger reward from bond; permanent `OP_RETURN` burn of remaining bond; Miner fee |

## Mainnet Script-Activation Assumptions

This module exposes two explicit script profiles so callers never confuse what runs on Bitcoin mainnet today with rules that require a consensus soft fork:

- **`bitcoin_mainnet_compat` (Active on Bitcoin mainnet today):** Uses only rules already active on Bitcoin mainnet (`BIP-340`, `BIP-341`, `BIP-342`, `BIP-350`, `BIP-112`, `OP_SHA256`, `OP_RETURN`, and off-chain `BIP-327` key aggregation). Because standard Bitcoin script cannot inspect transaction output addresses or amounts on its own, enforcing exact payout splits on Bitcoin mainnet today relies on pre-signed spending transactions exchanged before funding or honest two-of-three panel signing.
- **`qwencoin_covenant_ctv` (Requires soft-fork activation):** Adds `BIP-119` (`OP_CHECKTEMPLATEVERIFY`, opcode `0xb3`) to lock exact payout, refund, and burn outputs inside each script leaf. **`BIP-119` is not active on Bitcoin mainnet**, where opcode `0xb3` behaves as an upgradable no-op and fails standard node relay rules unless activated by a soft fork (as modeled on Qwencoin rails).
- **`OP_RETURN` burn relay note:** Sending non-zero satoshis to an `OP_RETURN` output is valid under Bitcoin consensus and permanently destroys those coins, but default Bitcoin Core mempool policy treats non-zero `OP_RETURN` outputs as non-standard for relay. Standard Bitcoin mainnet relay therefore requires direct miner inclusion or sending burned coins to an unspendable Taproot key instead.

## Verification Scope & Beta Candor

- **Verified locally:** The test suite checks zero external hash imports (with all nine standard hash modules poisoned to `None`), zero floating-point AST nodes, official standard test vectors inside model weights, deterministic `bc1p...` address generation and verification through baked address lookup tables, all four signature parity cases, all five spend routes, adversarial attacks (early timers, wrong secrets, fake fraud proofs, one-of-three attempts, and 1-satoshi refund theft), and causal weight-corruption failure (`--ablate=round`).
- **Beta status:** On-chain funding and live settlement belong to an experimental, unaudited small-scale beta network. This package builds and verifies scripts, addresses, and witnesses deterministically offline.
- **Explicit non-claims:** Offline verification does not broadcast transactions to any live network; a valid QWork hash proves the work-function output, not which GPU ran chat; signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity; and escrow locks do not constitute remote hardware or GPU attestation.

## Usage

Run from this directory with `-B` to avoid bytecode cache folders:

```bash
# Run full cryptographic, adversarial, and hygiene test suite
python -B test_htlc_covenant.py

# Build and verify a deterministic demo escrow (CTV covenant profile)
python -B htlc_covenant.py --demo --profile qwencoin_covenant_ctv

# Build using Bitcoin-mainnet-active opcodes only
python -B htlc_covenant.py --demo --profile bitcoin_mainnet_compat
```
