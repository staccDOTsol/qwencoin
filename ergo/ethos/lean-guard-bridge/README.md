# `lean-guard-bridge` — Conservation-Math & Anti-Hype Mid-Thought Guardrail

**Plain-English Summary:** Before an autonomous Qwencoin model recommends or evaluates a liquidity pool, bonding curve, or arbitrage trade, `lean-guard-bridge` checks the exact integer and rational accounting identities proven in `cascades-lean` (92 headline theorems, 135 machine-checked proofs, 0 `sorry`s). It catches value-conjuring bugs, liquidity-collapse saturation, and adverse-selection failure regimes with zero floating-point drift, refuses promotional slogans, and attaches a mandatory plain-English summary of where the math breaks.

> **Experimental Research Disclosure & Non-Claims:** This package is open-source mathematical verification software, not financial advice, an audit certificate, or a promise of liquidity or return. Passing an arithmetic conservation check confirms accounting consistency only; it does not forecast future prices or remove smart-contract, custody, or market risk.

---

## Six Exact Conservation & Failure-Boundary Evaluators

All functions live in [`lean_conservation_guard.py`](lean_conservation_guard.py), use pure Python standard library only (`int` and `fractions.Fraction`, zero `float` literals or calls, zero `hashlib` dependency), and return immutable dataclasses with lossless `.to_dict()` JSON serialization:

| # | Function | Exact Law / Boundary | What It Catches |
|---|----------|----------------------|-----------------|
| 1 | `verify_zero_sum_closed_system(balances_before, balances_after, fees_burned=0)` | `sum(after) + fees_burned == sum(before)` (`no_strictly_positive_closed_system`) | Value conjured from thin air, unaccounted leaks, or impossible all-winner states |
| 2 | `verify_reserve_conservation(supply0, burned, nav_num, nav_den, reserve0)` | `(S_0 - B_sh) * NAV == R_0` | Overclaimed or underclaimed NAV; shows burns split the same reserve across fewer shares |
| 3 | `evaluate_harmonic_saturation(sovereign_share_bps, total_depth)` | `D_eff = s * (1 - s) * W = W/4 - W * (s - 1/2)^2` | Proves unique maximum at `s = 5000 bps` (`1/2`) and collapse to `0` as `s -> 10000 bps` |
| 4 | `evaluate_lvr_vs_burn_regime(shock_u_a_bps, shock_u_b_bps, fee_bps)` | Flags `LVR_EXCEEDS_BURN` whenever `\|u_a - u_b\| > 8 * f` | Exact boundary where permanent relative shocks overwhelm burn-only fee capture |
| 5 | `classify_regime_trichotomy(price_series_sats)` | Exact 50/50 rebalancing vs HODL multiplier decomposition | Strictly descriptive history: `MEAN_REVERTING_BEATS_HODL`, `TRENDING_LOSES_TO_HODL`, or `RANDOM_WALK_BREAK_EVEN` |
| 6 | `verify_triangular_arb_surplus(depth_sats, spread_bps)` | `q = D * r / 3`, surplus ceiling `D * eps^2 / 2`, max arb profit `D * eps^2 / 6` | Exact optimal leg size, optimality loss for over-trading, and surplus ceiling violations |

---

## Mid-Thought Tool Adapter (`verify_conservation_laws`)

`LeanGuardToolAdapter` executes `verify_conservation_laws` directly inside mid-thought reasoning loops for both supported model dialects:

- **Amazon Ergo inline & multi-turn:** parses `<ctrl3>{"name":"verify_conservation_laws","arguments":{...}}<ctrl4>` and injects `<ctrl5>{...}<ctrl6>` (inline) or `CodeExecutor<ctrl0>{...}<ctrl100>` (multi-turn).
- **Qwen / Inkling XML & JSON:** parses `<tool_call><function=verify_conservation_laws>...</function></tool_call>` and `<tool_call>{"name":...}</tool_call>` and injects `<tool_response>...</tool_response>`.

Every tool response unconditionally includes:
- `plain_english_summary` — concise, jargon-free explanation of exact results.
- `failure_boundaries` — concrete mathematical thresholds where the evaluated mechanism loses value or collapses.
- `non_claims` — explicit scope limits separating arithmetic checks from price predictions.
- `hype_claim_refused` — automatic refusal of promotional upward-only floor claims, return/yield promises, or zero-loss payout slogans.

---

## Quick Usage

```bash
# Run the built-in 6-law exact verification demo (zero __pycache__)
python -B lean_conservation_guard.py --pretty demo

# Check the exact LVR boundary flip at 8f vs 8f+1 (fee_bps=30 -> 8f=240 bps)
python -B lean_conservation_guard.py --pretty lvr --u-a-bps 240 --u-b-bps 0 --fee-bps 30
python -B lean_conservation_guard.py --pretty lvr --u-a-bps 241 --u-b-bps 0 --fee-bps 30

# Evaluate harmonic saturation peak at s = 5000 bps vs collapse at s = 10000 bps
python -B lean_conservation_guard.py --pretty harmonic --share-bps 5000 --total-depth 400000000
python -B lean_conservation_guard.py --pretty harmonic --share-bps 10000 --total-depth 400000000

# Run full test suite (all 6 laws, anti-hype refusal, Ergo+Qwen mid-thought, AST zero-float, OPSEC)
python -B test_lean_guard.py
```

---

## Files

- `lean_conservation_guard.py` — Pure-stdlib exact integer/rational evaluator library, anti-hype claim guard, Ergo/Qwen mid-thought adapter, and CLI.
- `test_lean_guard.py` — Unit and integration test suite covering all 6 laws, boundary flips, mid-thought dialects, AST zero-float audit, `hashlib`-free purity, and OPSEC/path hygiene.
- `README.md` — Plain-English overview, formulas, non-claims, and usage instructions.
