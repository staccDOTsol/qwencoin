# `p4i-lean-invariants`: Formal Conservation & Slashing Invariant Bridge for `p4i/v2`

## In Plain English

When buyers pay for verifiable AI inference on a peer network, every locked coin and security deposit must follow strict accounting rules. This small pure-Python library pairs six formal math rules (written in `p4i_invariants.lean`) with live runtime checks in Python (`lean_p4i_invariants.py`) using exact whole-number arithmetic and zero floating-point rounding. If a buggy update ever mints even one extra unit, drives an account negative, slashes more than a peer's locked bond, lets a worker verify its own work, skips a required lifecycle step, or shortchanges a buyer after proven fraud, the guard stops the transition immediately and reports the exact rule that broke.

- **Exact whole-number math:** All balances, escrows, and deposits are tracked as whole units (`int`) so rounding errors never leak or invent value.
- **Slashing:** Burning or redistributing a locked deposit when a peer submits fraudulent work.
- **Lean 4 spec skeleton:** A readable formal math file (`p4i_invariants.lean`) that mirrors the exact six runtime rules checked in Python.

## The 6 Core `p4i/v2` Invariants

| # | Runtime Theorem ID (`lean_p4i_invariants.py`) | Lean 4 Theorem (`p4i_invariants.lean`) | Enforced Property |
|---|---|---|---|
| 1 | `P4I.Conservation.exact_escrow_bond_zero_sum` | `exact_escrow_bond_zero_sum` | `supply_drift == 0` across liquid balances, escrow, bonds, and burn sink; exact zero-leak slash split |
| 2 | `P4I.Balances.non_negative_account_and_bond_balances` | `non_negative_account_and_bond_balances` | All liquid accounts, staked bonds, escrow pool, burn sink, and payouts remain `>= 0` |
| 3 | `P4I.Slashing.bond_solvency_bound` | `bond_solvency_bound` | Per-role and aggregate bond solvency (`bond >= slash_amount`) and exact post-slash bond deduction |
| 4 | `P4I.Identity.distinct_role_identity_set` | `distinct_role_identity_set` | Worker, verifier, and tie-breaker pubkeys are non-empty and pairwise distinct (no self-verification) |
| 5 | `P4I.Lifecycle.monotonic_phase_transition` | `monotonic_phase_transition` | Strict monotonic `created -> commit -> reveal -> reexec -> [dispute ->] settle` steps with terminal finality |
| 6 | `P4I.Settlement.buyer_full_refund_on_proven_fraud` | `buyer_full_refund_on_proven_fraud` | On proven fraud, buyer receives 100% of locked escrow, dishonest worker gets `0`, `total_slash > 0`, and `3 * fraud_votes >= 2 * committee_size` |

## Quick Usage

Run the CLI and test suite with pure Python standard library (`-B` avoids writing `__pycache__`):

```bash
python -B lean_p4i_invariants.py --summary
python -B lean_p4i_invariants.py --export-ir
python -B lean_p4i_invariants.py --fuzz --trials 1000 --bug-trials 100
python -B test_lean_p4i_invariants.py
```

Wrap custom `p4i/v2` transitions with `@enforce_p4i_invariants`:

```python
from lean_p4i_invariants import P4ITransitionReceipt, enforce_p4i_invariants

@enforce_p4i_invariants(strict_missing=True)
def guarded_transition(receipt: P4ITransitionReceipt) -> P4ITransitionReceipt:
    return receipt
```

## Verification Summary

- **Runtime Invariants:** `6/6` compiled exact-integer predicates via a safe AST compiler (zero `eval()`, zero `float` literals, zero `float()`, zero `/` true division).
- **1,000-Trial Randomized Fuzzer (seed `20261202`):** `1,000/1,000` full lifecycles pass (`4,750` guarded transitions across honest settlement, worker fraud, colluding-verifier fraud, and false-dispute vindication, including `50` high-magnitude `> 2^53` trials), `0` invariant violations, `max_abs_supply_drift == 0`.
- **Intentional Bug-Injection Audit (`6/6` classes, `600/600` trials = `100%` catch rate):**
  - `BUG_1_SUPPLY_DRIFT_MINT` -> `P4I.Conservation.exact_escrow_bond_zero_sum` (`100/100`)
  - `BUG_2_NEGATIVE_BALANCE_OVERDRAW` -> `P4I.Balances.non_negative_account_and_bond_balances` (`100/100`)
  - `BUG_3_INSOLVENT_BOND_SLASH` -> `P4I.Slashing.bond_solvency_bound` (`100/100`)
  - `BUG_4_DUPLICATE_ROLE_IDENTITY` -> `P4I.Identity.distinct_role_identity_set` (`100/100`)
  - `BUG_5_NON_MONOTONIC_PHASE_SKIP` -> `P4I.Lifecycle.monotonic_phase_transition` (`100/100`)
  - `BUG_6_PARTIAL_BUYER_REFUND_ON_FRAUD` -> `P4I.Settlement.buyer_full_refund_on_proven_fraud` (`100/100`)

## Verification Scope & Candor

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return.

- **Verified locally:** Python AST zero-float audit, all unit tests, the 1,000-trial randomized state-machine fuzzer, and the 6/6 intentional bug-injection suite were executed locally with pure Python stdlib.
- **Formal spec boundary:** `p4i_invariants.lean` is a standalone Lean 4 specification skeleton mirroring the six runtime theorems; it was not compiled with a local Lean 4 toolchain in this environment and is not a claim of third-party security auditing.
- **Explicit non-claims:** Valid cryptographic signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. Distinct role pubkeys raise economic cost under bonded deposits, rather than proving separate human operators behind keys.
