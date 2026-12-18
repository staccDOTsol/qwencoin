# Exact-Integer PR #694 Monotonic Share-Wrapper & Anti-ERC4626-Drain Verifier

Pure Python standard-library simulator and invariant verifier for the monotonic `escrow / wrapped_supply` share-wrapper specification, built with 100% exact arbitrary-precision integers and `fractions.Fraction` math (zero floats, zero `/` true-division operators).

> **Accounting & Scope Disclosure:** This is an experimental unit-accounting research simulator. It models underlying reserve units per wrapped share inside a closed ledger (`(S_0 - B_burned) * NAV == R_0`). Burning shares concentrates existing escrow reserves across fewer remaining shares without creating external value, USD market price, liquidity, yield, or investment returns.

## Plain-English Overview

A share-wrapper holds an underlying token inside an escrow vault and issues wrapped shares representing fractional claims on that escrow. By rounding both mints and redemptions strictly downward (floor-only) and enforcing a minimum bootstrap deposit (`min_initial_wrap`) with an optional permanent dead-share lock, the wrapper preserves exact reserve conservation and eliminates the classic ERC-4626 first-depositor donation drain attack.

## Key Components (`token_wrap_sim.py`)

- **`MonotonicShareWrapper`**:
  - Exact rational NAV `Fraction(escrow, wrapped_supply)` with floor-only rounding on both `wrap` (`(net * S) // R`) and `redeem` (`(shares * R) // S`).
  - `min_initial_wrap` bootstrap floor, `min_active_supply` floor guard, `ZeroSharesError` / `ZeroOutputError` rejection, and optional permanent `DEAD_LOCK` dead-share bootstrap lock.
  - Permissionless harvest-and-burn cranks (`crank_harvest_fees_to_escrow`, `crank_burn_queued_shares`, `crank_dutch_auction_burn`).
  - Enforces exact reserve conservation `(S_0 - B_burned) * NAV == R_0`, closed-system underlying conservation, and non-decreasing NAV after every state transition.
- **`DutchFeeAuction`**:
  - Exact integer linear per-slot ask decay from `start_price_bps` down to `floor_price_bps` over `duration_slots`.
  - Self-calibrates the next epoch's `start_price_bps` upward on fast fills (`elapsed < target_fill_slots`), downward on slow fills (`elapsed > target_fill_slots`), and holds steady at target.
- **Contrasting Anti-ERC4626-Drain Experiments (`NaiveERC4626Vault` vs `MonotonicShareWrapper`)**:
  - **Experiment A (Vulnerable Naive ERC-4626)**: Proves a 1-unit seed + direct donation drains 100% of a victim deposit when 0-share mints are allowed, and ~25% even when 0-share mints revert.
  - **Experiment B (Hardened PR #694 Wrapper)**: Proves `min_initial_wrap` blocks the 1-unit seed and pre-bootstrap donation with `0` victim loss, `min_active_supply` blocks shrinking supply back to 1, `ZeroSharesError` blocks extreme-donation zero-share mints with `0` victim loss, and pairing `min_initial_wrap` with `dead_shares >= 1` renders even a 100x-capital funded donation strictly unprofitable (`attacker_profit = -101,000 < 0`, `0` attacker theft; at most 1 atomic floor-rounding unit retained inside escrow).
- **`RecursiveWrapStack` (`BASE -> w1BASE -> w2BASE`)**:
  - Verifies exact composite NAV (`NAV_2 * NAV_1`), cross-layer custody & backing solvency (`wrap2.escrow <= wrap1.wrapped_supply`), independent burn compounding across layers, and non-dilutive 2-layer round-trip unwinds.
- **Mid-Thought Tool Adapter (`TokenWrapMidThoughtAdapter`, `simulate_token_wrap`)**:
  - Supports native Amazon Ergo (`<ctrl3>{...}<ctrl4>` -> `CodeExecutor<ctrl0>...<ctrl100>` or inline `<ctrl5>...<ctrl6>`) and Qwen (`<tool_call>` JSON & XML -> `<tool_response>`).

## Usage & Verification

Run all verification experiments via CLI:

```bash
python -B token_wrap_sim.py audit
python -B token_wrap_sim.py erc4626-experiment
python -B token_wrap_sim.py conservation-stress --ops 150
python -B token_wrap_sim.py recursive-wrap
python -B token_wrap_sim.py dutch-auction
```

Run the full test suite (exact conservation across 150+ operations, anti-ERC4626-drain proof + 36-point parametric grid, 2-layer recursive wrap invariants, Dutch auction decay & self-calibration, Ergo/Qwen mid-thought adapter, and AST zero-float & hygiene checks):

```bash
python -B test_token_wrap_sim.py
```
