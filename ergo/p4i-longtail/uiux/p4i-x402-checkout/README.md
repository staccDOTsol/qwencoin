# p4i-x402-checkout

Unified Retail Buyer Multi-Rail Checkout Flow Engine for Pay4Inference (`x402-qwork`, `x402-qwc`, and `zkapi`).

## In Plain English

When an everyday buyer sends a prompt to an open model provider, this checkout engine picks the cheapest or fastest way to pay without forcing account sign-ups or subscriptions. A casual buyer can pay with zero wallet setup by solving a tiny local math puzzle, spend a prepaid anonymous credit pack for instant speed, or lock exact satoshi escrow from a connected wallet so honest providers and independent checkers get paid while dishonest providers trigger a full buyer refund. If one payment option is busy, unavailable, or too expensive during heavy traffic, the checkout flow automatically switches to the next eligible option.

## Payment Rails & State Machine

1. **Walletless Compute Pay (`x402-qwork`)**: Solves a small proof-of-work stamp bound to the prompt digest using fixed local weight matrices in `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`). Costs zero satoshis for casual traffic.
2. **Wallet Escrow (`x402-qwc`)**: Connects a standard taproot or segwit wallet address checked locally against baked address tables, locking exact whole-number satoshi escrow split cleanly into worker pay, independent checker bounty (`verifier_bounty_sats`), and any burst surcharge (`supply_drift == 0`).
3. **Anonymous Credit Pack (`zkapi`)**: Uses a prepaid blinded hash-chain voucher verified strictly inside local hash weight tables, allowing fast per-prompt redemption with zero accounts and zero personal data.

### Exact Quotes, Automatic Fallback & Replay Protection

- **Exact Quote Preview**: Shows exact whole-number costs and estimated wait times across all three payment rails before spending. Single casual buyers (`k = 1`) pay zero extra surcharge (`SlotReferenceFee` surcharge equals `0` at `k = 1`, scaling quadratically as `(k - 1)^2` only during rapid bursts).
- **Automatic Fallback**: Tracks every checkout step through an explicit state machine (`IDLE -> CHALLENGE_REQUESTED -> QUOTED -> RAIL_SELECTED -> PREPARING_PROOF -> SUBMITTING_PAYMENT -> FALLBACK_SWITCHING -> VERIFYING_SETTLEMENT -> COMPLETED`). Uncommitted local credits are preserved whenever a fallback switches rails.
- **Replay Protection**: Every settled stamp, escrow deposit, coin outpoint, and voucher step records a one-time nullifier so replayed payment proofs are refused with HTTP `409 Conflict` and are never masked by fallback.

## Quick Usage

```bash
# Exact SlotReferenceFee and escrow split quote table (zero stdlib hashlib)
python -B x402_checkout.py quote --steps 5

# Verify canonical 252-tensor circuits shard layout locally
python -B x402_checkout.py verify-shard

# Run live 3-rail checkout and replay-protection demo
python -B x402_checkout.py demo

# Run full 9-module crypto-poisoned verification suite
python -B test_x402_checkout.py
```

## Verification Scope & Candor

- **Research & Candor Notice**: This package is experimental, unaudited open-source research software on a small-scale beta network — **not financial or investment advice**, with no guarantee of price, liquidity, or return.
- **What is verified locally**: Exact whole-number escrow conservation (`supply_drift == 0`), local weight-file hash and stamp evaluation with all nine Python standard-library hash modules disabled, automatic multi-rail fallback, HTTP `409` replay rejection, and failure under intentional circuit damage.
- **Explicit non-claims**: A valid work hash proves the work-function output for a specific header and nonce, not which GPU or program ran chat. Valid signatures do not prove distinct human operators, and public addresses do not prove real-world identity.
