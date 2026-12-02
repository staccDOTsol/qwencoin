# `p4i/v2` Escrow Conservation & Bond Solvency (`P4IEscrowConservation.lean`)

Machine-checked Lean 4 proofs (pure Lean 4 core, zero external libraries) verifying closed-system integer conservation (`supply_drift = 0`), 100% buyer escrow refunds on timeout or proven fraud, fail-closed bond solvency, and irreversible burn accounting for the `p4i/v2` verifiable inference settlement model.

## In Plain English

When someone pays for an AI answer in `p4i/v2`, their payment is locked in a temporary holding box (escrow) while the worker and checker lock safety deposits (bonds). Every transaction moves whole-number units between eight buckets: buyer, worker, verifier, challenger, locked escrow, worker bond, verifier bond, and permanently destroyed units (burned total).

This proof file checks the bookkeeping math with Lean 4 (an academic math proof checker that verifies formal statements mechanically) so that no single step — and no finite chain of steps of any length — can ever create units out of thin air, lose a unit to rounding, pay out more than a locked bond actually holds, or let a dishonest worker pull out their deposit while an order is still open.

## Ledger State & Conservation Invariant

`P4IEscrow.Ledger` models all eight accounts using exact non-negative integers (`Nat`, representing integer satoshis with zero floating-point arithmetic):

```lean
structure Ledger where
  buyerBal      : Nat
  workerBal     : Nat
  verifierBal   : Nat
  challengerBal : Nat
  escrowLocked  : Nat
  bondA         : Nat
  bondB         : Nat
  burnedTotal   : Nat
```

The closed-system invariant is:

```lean
def totalSupply (s : Ledger) : Nat :=
  s.buyerBal + s.workerBal + s.verifierBal + s.challengerBal +
  s.escrowLocked + s.bondA + s.bondB + s.burnedTotal
```

Signed drift between any pre-state `s` and post-state `s'` is `supplyDrift s s' := (totalSupply s' : Int) - (totalSupply s : Int)`. Every transition in `P4ITx` fails closed (leaves `s` unchanged) whenever a balance, escrow partition, or bond-solvency guard is violated.

## Machine-Checked Theorems

All 15 checked theorems compile cleanly with Lean `4.36.0` (exit code `0`, zero warnings, zero placeholder proofs, zero custom axioms):

| Theorem | Property Proven | Kernel Axioms (`#print axioms`) |
| --- | --- | --- |
| `fund_escrow_conserves` | Buyer funding `amount <= s.buyerBal` moves `amount` to `escrowLocked` with `supplyDrift = 0` | `[propext, Quot.sound]` |
| `coop_settle_conserves` | Cooperative settle (`workerPay + verifierPay + burn = escrowLocked`) clears `escrowLocked = 0` and preserves `totalSupply` | `[propext, Quot.sound]` |
| `timeout_refund_conserves` | Non-delivery timeout refunds 100% of `escrowLocked` to buyer and preserves `totalSupply` | `[propext, Quot.sound]` |
| `single_slash_conserves_and_refunds` | Single-cheater slash (`bondA >= slashA`, `challengerBounty <= slashA`) refunds buyer 100%, pays `challengerBounty`, burns `slashA - challengerBounty`, and keeps `supplyDrift = 0` | `[propext, Quot.sound]` |
| `cartel_double_slash_conserves` | Colluding Worker A + Attester B double-slash refunds buyer 100%, slashes both bonds, pays challenger, burns remainder, and preserves `totalSupply` | `[propext, Quot.sound]` |
| `reveal_grief_forfeit_conserves` | Sealed commit-without-reveal forfeiture on Worker A or Verifier B deducts from the offender's bond and preserves `totalSupply` and `escrowLocked` | `[propext, Quot.sound]` |
| `trace_inductive_conservation` | Structural induction over any arbitrary finite trace `txs : List P4ITx` proving `totalSupply (applyTrace s txs) = totalSupply s` | `[propext, Quot.sound]` |
| `trace_zero_supply_drift` | Universal `supplyDrift s (applyTrace s txs) = 0` over any finite trace | `[propext, Quot.sound]` |
| `single_slash_bond_solvency` | Exact bond coverage (`bondA' + slashA = bondA`) plus fail-closed rejection on insolvent inputs | `[propext, Quot.sound]` |
| `cartel_double_slash_bond_solvency` | Exact combined bond coverage plus fail-closed rejection on insolvent inputs | `[propext, Quot.sound]` |
| `bps_bounty_solvent` | Integer basis-point bounty split `bountyBps <= 10000` satisfies `(slashTotal * bountyBps) / 10000 <= slashTotal` | `[propext]` |
| `unbond_blocked_while_escrow_locked` | While `escrowLocked > 0`, neither `unbondA` nor `unbondB` can withdraw collateral | `[propext, Quot.sound]` |
| `trace_burned_monotone` | `burnedTotal` is monotonically non-decreasing across every finite trace | `[propext, Quot.sound]` |
| `trace_active_supply_bounded` | Active supply plus burned total equals initial `totalSupply` (zero inflation) | `[propext, Quot.sound]` |
| `sample_lifecycle_conserves` | Concrete 7-step lifecycle trace verified by kernel `decide` (non-vacuity check) | none (empty set) |

## Reproducing Locally

Run the standalone Lean 4 checker from this directory (no Lake or external packages required):

```bash
lean P4IEscrowConservation.lean
```

Expected result: exit code `0`, zero errors or warnings, and clean `#print axioms` lines for all 15 theorems.

## Verification Scope & Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

- **What is verified locally:** Exact integer arithmetic conservation, fail-closed bond solvency, unbond locking while escrow is open, and inductive trace conservation for the abstract state machine defined in `P4IEscrowConservation.lean`, checked directly by the Lean `4.36.0` kernel.
- **Explicit non-claims:** This proof covers the abstract ledger transition model only. It does not audit network transport, runtime code outside Lean, remote hardware or enclave attestation, or small-scale unaudited beta network deployments. Valid cryptographic signatures prove key possession only, not distinct human operators, and public addresses do not prove real-world identity.
