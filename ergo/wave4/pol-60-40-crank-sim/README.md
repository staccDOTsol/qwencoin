# 0-Custody 60/40 Program-Owned Liquidity (POL) & 16-Slot TWAP Guard Simulator

Pure Python standard-library, exact integer and `fractions.Fraction` simulator (**zero floats**, **zero `/` division operators**) modeling a PDA-owned concentrated-liquidity (CLMM) position with zero creator withdrawal authority, a permissionless `crank_60_40` fee harvester, and a 16-slot TWAP flash-loan recentering guard.

## Files

- `pol_60_40_sim.py` — Core CLMM vault (`ZeroCustodyPolVault`), 16-slot TWAP ring-buffer oracle (`TwapOracle16`), `cascades-lean` analytical LVR bound evaluator (`evaluate_cascades_lvr_bound`), side-by-side regime stress suite, CLI, and native Ergo (`<ctrl3>..<ctrl4>`) / Qwen (`<tool_call>`) mid-thought adapter (`simulate_pol_60_40`).
- `test_pol_60_40_sim.py` — Deterministic unittest suite verifying 0-custody withdrawal refusal, exact 60/40 conservation, 16-slot TWAP flash-loan defense vs unguarded drain, honest trending-shock LVR loss regime (`|u_a - u_b| > 8f`), mid-thought adapters, AST zero-float, and hygiene.

## Core Mechanisms

1. **0-Custody PDA CLMM Position (`ZeroCustodyPolVault`)**
   - Liquidity is permanently owned by an immutable PDA (`lp_withdrawal_authority = None`, `zero_custody_locked = True`).
   - All five prohibited custody actions (`attempt_withdraw_lp`, `attempt_close_position`, `attempt_claim_fees_to_wallet`, `attempt_transfer_pda_authority`, `attempt_force_recenter_spot`) deterministically raise `CustodyViolationError` with zero state mutation for any caller (creator, admin, or third party).
2. **Permissionless `crank_60_40`**
   - Callable by any address with zero custody rights or fee kickbacks.
   - Splits accrued PDA fee escrow in exact 5-unit atomic chunks (`3/5 = 60%` burn, `2/5 = 40%` compound) so ratios equal exact `Fraction(3, 5)` and `Fraction(2, 5)` with remainder `< 5` carried cleanly in escrow.
   - Base fees: 60% burned directly from circulating supply, 40% compounded into locked PDA base reserves.
   - Quote fees: 60% executes a 0%-fee internal buyback-and-burn against pool reserves (deferred cleanly if sub-1-base-unit dust), 40% compounds into locked PDA quote reserves, strictly growing locked CLMM depth `L`.
3. **16-Slot TWAP Flash-Loan Recentering Guard (`TwapOracle16`)**
   - Enforces at most one finalized checkpoint per strictly increasing slot (preventing same-slot oracle stuffing).
   - Blocks recentering on underfilled history (`< 16` slots), recenter cooldown, intra-slot price jumps (`INTRA_SLOT_MANIPULATION_DETECTED`), spot-vs-TWAP16 divergence (`SPOT_TWAP_DIVERGENCE_EXCEEDED`), or sub-threshold drift.
   - Allows recentering around `TWAP_16` after a legitimate sustained 16-slot repricing, deploying 100% of reserves with exact spot-price continuity (`0 bps` jump).

## Honest Regime Boundaries (`cascades-lean` Parity)

Closed-system conservation holds identically at every step (`base_drift == 0`, `quote_drift == 0`, `circulating_supply + burned == initial_supply`). No mechanism creates value from thin air, and 0-custody eliminates creator LP rug-pull authority rather than market price risk or Loss-Versus-Rebalancing (LVR):

| Regime | Default Benchmark (`fee_bps=30`, `band_ratio=1.25`) | Outcome |
| --- | --- | --- |
| **Mean-reverting chop** | `±500 bps` oscillation across 6 cycles returning to `P0` | Outperforms HODL (`+42 bps` gross POL+burn, `+16 bps` PDA NAV, supply burned, locked `L` grows) |
| **Permanent trending shock (`|u_a - u_b| > 8f`)** | `+5000 bps` (`5000 > 240 bps = 8f`) or `-4000 bps` permanent shift | **Net P&L loss vs HODL** (`-999 bps` gross POL+burn, `-1007 bps` PDA NAV on `+50%` shock): quadratic LVR (`1013 bps`) strictly exceeds fee/burn capture (`14 bps`) |
| **Flash-loan recenter attack (Guarded vs Unguarded)** | Atomic same-slot dump & 1-slot closing spike to lower tick | **Blocked** by 16-slot TWAP guard (attacker loses swap fees, PDA `+33 bps`); unguarded spot-recenter baseline gets drained (`-471 bps` PDA loss) |
| **Sustained 16-slot repricing** | `+2000 bps` held for 16 consecutive slots | Early recenter blocked; post-16-slot recenter executes with `0 bps` spot discontinuity |

*Descriptive mechanism analysis only — zero return or price-floor guarantees.*

## Quick Usage

Run the full test suite (bytecode-free):

```bash
python -B test_pol_60_40_sim.py
```

Run the side-by-side CLI stress suite or individual regimes:

```bash
python -B pol_60_40_sim.py --pretty stress-suite
python -B pol_60_40_sim.py --pretty trending-shock --fee-bps 30 --shock-u-a-bps 5000
python -B pol_60_40_sim.py --pretty flash-loan --fee-bps 30
python -B pol_60_40_sim.py --pretty lvr-bound --u-a-bps 801 --u-b-bps 0 --fee-bps 100
```

Mid-thought tool invocation (Ergo `<ctrl3>..<ctrl4>` or Qwen `<tool_call>`):

```bash
python -B pol_60_40_sim.py mid-thought --text '<ctrl1><ctrl3>{"name":"simulate_pol_60_40","arguments":{"scenario":"permanent_trending_shock","fee_bps":30,"shock_u_a_bps":5000}}<ctrl4><ctrl2>'
```
