# `SlotReferenceFee` Quadratic Spam Shield & `token-wrap #694` Share Floor Proofs

> **Research & Candor Notice:** Experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return. `SlotReferenceFee` (closed) and `EIP-8429` (open draft) are unmerged mechanism-design proposals. These proofs verify exact natural-number arithmetic identities of the modeled formulas only; they do not audit external smart contracts, runtimes, or market prices.

## In Plain English

This directory contains one self-contained proof file, `SlotReferenceFee.lean`, checked mechanically by Lean 4 (a mathematical proof checker) using only its built-in standard library and zero external packages. It checks two everyday integer rules:

1. **Zero penalty for normal users, steep cubic barrier for rapid spam bursts:** Under the quadratic repetition surcharge `surcharge base k = if k <= 1 then 0 else base * (k - 1)^2`, a person making zero or one call in a window pays `0` extra cost. Each repeat call in the same window grows strictly faster, with a constant positive second step `2 * base`, and the total surcharge across `n` rapid calls satisfies an exact sum-of-squares formula that grows cubically with `n`.
2. **Integer share backing never drops on burn or fee inflow:** In the `token-wrap #694` accounting model, each share's exact integer floor backing is `E / S` (escrow balance divided by circulating shares, rounded down). Reducing circulating shares `S` by a burn `b` (while leaving `S - b > 0`), adding a transfer fee `f` to escrow `E`, doing both together, or redeeming `b` shares at their exact pro-rata floor `(b * E) / S` never reduces that modeled integer quotient `E / S`. This is a mathematical property of integer division on escrow accounting, not a market-price floor or return promise.

## Verified Theorems (`SlotReferenceFee.lean`)

All `7` headline theorems and `7` supporting conservation corollaries compile cleanly with zero unproven placeholders, zero custom postulates, and zero compiler-trusted evaluation (`#print axioms` reports only empty dependencies or the standard core axiom `propext`):

| # | Theorem | Formal Statement | Kernel Axioms |
| --- | --- | --- | --- |
| 1 | `casual_human_zero_surcharge` | `surcharge base 0 = 0 ∧ surcharge base 1 = 0` | none |
| 2 | `burst_strictly_increasing` | `base > 0 → k >= 1 → surcharge base (k + 1) > surcharge base k` | `[propext]` |
| 3 | `discrete_second_difference_constant_convex` | `k >= 1 → surcharge base (k + 2) + surcharge base k = 2 * surcharge base (k + 1) + 2 * base` | `[propext]` |
| 4 | `cumulative_burst_cubic_lower_bound` | `n >= 1 → 6 * sumSurcharge base n = base * (n - 1) * n * (2 * n - 1)` | `[propext]` |
| 5 | `token_wrap_burn_monotonic_floor` | `0 < S - b → b <= S → shareFloor E (S - b) >= shareFloor E S` | `[propext]` |
| 6 | `token_wrap_fee_inflow_monotonic` | `shareFloor (E + f) S >= shareFloor E S` | `[propext]` |
| 7 | `token_wrap_combined_burn_and_fee` | `0 < S - b → b <= S → shareFloor (E + f) (S - b) >= shareFloor E S` | `[propext]` |

Additional checked corollaries in `SlotReferenceFee.lean`:
- `discrete_second_difference_strictly_positive` (`base > 0`, `k >= 1` implies strict discrete convexity `Δ² > 0`)
- `cumulative_burst_cubic_inequality` (`3 * sumSurcharge base n >= base * (n - 1)^3` for `n >= 1`)
- `surcharge_monotone_in_k` and `capped_surcharge_human_zero`
- `token_wrap_floor_redeem_preserves_floor` and `token_wrap_pro_rata_redeem_preserves_floor` (exact pro-rata integer redemption `(b * E) / S` also preserves `shareFloor`)
- `token_wrap_strict_fee_step` (fee inflow `f >= S - b` strictly increases `shareFloor` by at least `1`)

## Verification Scope & Reproduction

Run the standalone kernel check from this directory with Lean 4 installed (verified locally with `v4.36.0`):

```bash
lean SlotReferenceFee.lean
```

Expected result: exit code `0`, zero errors, zero warnings, and clean `#print axioms` output for all `14` theorems.

### Verification Boundary
- **Verified locally:** All algebraic identities and inequalities in `SlotReferenceFee.lean` are mechanically type-checked over natural numbers (`Nat`).
- **Not claimed:** This file does not verify off-chain rate-limiter networking, on-chain contract deployment, overflow behavior in fixed-width machine integers outside `Nat`, or secondary-market token prices (which can fall to zero).
