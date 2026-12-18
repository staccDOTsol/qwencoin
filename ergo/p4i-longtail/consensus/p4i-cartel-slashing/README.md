# `p4i-cartel-slashing` — Collusion & Bribery Deterrence Game-Theory Simulator

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

Pure Python standard-library, 100% exact-integer and `fractions.Fraction` game-theory and conservation simulator for `p4i/v2` verifiable inference (`0` floating-point literals, `0` `float()` calls, `0` `/` true-division operators, `0` third-party dependencies, `0` `hashlib` usage).

## In Plain English

When a buyer pays a worker to run a strong AI model and pays an attester to check the work, two risks exist:

1. **Bribery between two separate operators:** The worker runs a cheap fake model and offers the attester a side-payment to sign off on the lie. This package proves the exact deposit size where betraying the worker and reporting the lie pays the attester strictly more than any bribe the worker can afford.
2. **One operator controlling both keys:** Because cryptographic signatures prove key possession only (not distinct human operators), one operator could run both the worker key and the attester key and never betray themselves. To stop this, an open challenge window lets **any single honest outside watcher** prove the lie, forfeit **both** deposits, return 100% of the buyer's locked payment, pay the watcher a bounty, and permanently burn the rest so cheaters cannot profitably report themselves.

## Exact Conservation Invariant (`supply_drift == 0`)

Across all five modeled job paths (honest settlement, solo cheat caught by a whistleblower, uncaught collusion, cartel caught by an open challenger, and penalized false dispute), every satoshi is conserved with exact integer arithmetic:

```text
Cartel caught by ANY honest open challenger:
  escrow_in + slash_A + slash_B == buyer_refund + challenger_bounty + burn
  buyer_refund == escrow_in (100% Buyer refund)
  supply_drift == 0
```

Because `challenger_bounty = floor((slash_A + slash_B) * challenger_bounty_bps / 10_000)` and `burn = (slash_A + slash_B) - challenger_bounty`, integer truncation never leaks coins and any `challenger_bounty_bps < 10_000` guarantees `burn > 0`, making self-reporting strictly lose money (`-burn - compute_costs - dispute_cost < 0`).

## Reference Equilibrium Results (Default Market Profile)

Default exact-integer profile: `escrow_in = 10,000` sats (`worker_fee = 8,000`, `verifier_bounty = 2,000`), `cost_honest_worker = 4,000`, `cost_cheap_model = 400`, `cost_honest_verify = 1,000`, `cost_rubber_stamp = 50`, `cost_dispute_proof = 1,200`, `bond_A = bond_B = 25,000`, `challenger_bounty_bps = 5,000` (`50.00%` bounty, `50.00%` burned).

| Metric | Exact Value | Meaning |
| :--- | ---: | :--- |
| Cartel catch inflows (`escrow_in + slash_A + slash_B`) | `60,000` sats | `10,000 + 25,000 + 25,000` |
| Cartel catch outflows (`buyer_refund + bounty + burn`) | `60,000` sats | `10,000 + 25,000 + 25,000` (`supply_drift = 0`) |
| Honest challenger net profit | `+23,800` sats | `25,000 - 1,200` (rational watchtowers exist) |
| Self-report net payoff (cartel acting as own challenger) | `-26,650` sats | Burn strictly defeats wash-bounty extraction |
| Minimum `bond_A` (watchtower viability) | `2,402` sats | Bounty strictly exceeds dispute cost |
| Minimum `bond_A` (whistleblower beats marginal bribe at `p = 0`) | `13,502` sats | No bribe beats betrayal even with zero outside watchers |
| Minimum `bond_A` (whistleblower beats 100%-revenue bribe at `p = 0`) | `21,502` sats | Holds even if worker gives away 100% of net revenue |
| Exact `bond / challenger_bounty` ratio | `2/1` (`2.000x`) | Inverse of `5,000 / 10,000` bounty share |
| Minimum `bond_A / verifier_bounty` ratio | `10751/1000` (`10.751x`) | Exact ratio for full-revenue bribery impossibility |
| Minimum `bond_A / escrow_in` ratio | `10751/5000` (`2.150x`) | Exact ratio against total locked job payment |
| Critical open-watcher rate `p_crit` (honest dominates cartel) | `91/1200` (`7.58%`) | Any detection rate above `7.58%` makes honesty dominate |
| Critical open-watcher rate `p_crit` (cartel strictly negative EV) | `191/1200` (`15.92%`) | Even GPU-less fake providers lose money above `15.92%` |
| Unique strict equilibrium (`commit_reveal_enforced=True`) | `(HONEST, HONEST_VERIFY_WHISTLEBLOW)` | Honest verification strictly dominates collusion |

## Verification Scope & Beta Candor

- **Verified locally (machine-checked):** All exact-integer conservation equations (`supply_drift == 0`), 1-satoshi sharp minimum bond bounds, normal-form dominance and equilibrium checks, multi-challenger probability amplification `1 - (1 - q)^M`, multi-round campaign conservation, AST zero-float and pure-stdlib checks, and 9-module crypto-poisoned subprocess execution are verified locally via `test_cartel_slashing.py`.
- **Network & model boundary:** This package is a standalone mathematical simulator for an experimental, unaudited small-scale beta protocol. Economic deterrence assumes rational agents, an operational challenge window, and live fraud-proof adjudication.
- **Explicit non-claims:** Valid signatures prove key possession only, not distinct human operators, and public addresses do not prove real-world identity. This simulator does not provide hardware or remote GPU execution attestation and does not prove which physical machine ran inference.

## Usage & Verification

```bash
python -B cartel_slashing.py
python -B cartel_slashing.py --sweep
python -B cartel_slashing.py --json --sweep
python -B test_cartel_slashing.py
```
