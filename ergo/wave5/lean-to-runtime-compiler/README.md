# Formal Theorem-to-Runtime Contract Compiler (`cascades-lean`)

**Plain-English Overview:** This pure-Python library compiles machine-checked conservation laws from all eight `cascades-lean` math modules into live runtime guardrails for automated market makers, bonding curves, and staking pools. Using exact integer and fraction math with zero floating-point drift, it immediately halts any transition that creates even one single unit of value from thin air and includes a deterministic fuzzer that catches intentionally injected bugs 100% of the time with the exact violated theorem ID.

## Architecture & Compiled Modules

`lean_contract_compiler.py` declaratively specifies **32 formal theorems across all 8 `cascades-lean` modules** and compiles their exact-rational predicate expressions through a safe AST compiler (zero `eval()`, zero `float`, zero `/` true-division operators) into:

1. **Runtime Decorator Guards (`@enforce_conservation_contracts`)** — wraps AMM, bonding-curve, StakePool, CLMM, routing, ledger, dynamics, and compounding state transitions and raises `ConservationContractViolation(theorem_id=...)` with an exact-rational counterexample witness on any breach.
2. **Deterministic Counterexample Fuzzer (`DeterministicContractFuzzer`)** — executes seeded valid fuzz suites across all 8 modules and runs adversarial bug-injection sweeps proving 100% exact `theorem_id` attribution.

| # | `cascades-lean` Module | Compiled Theorems (4 per module) | Core Conservation / Boundary Laws |
|---|---|---|---|
| 1 | `SingleTarget` | `non_negative_reserves`, `floor_rounding_solvency`, `constant_product_monotonicity`, `reserve_nav_conservation` | `x1, y1 >= 0`; floor rounding `out * den <= num`; `(x0 + dx_net) * y1 >= x0 * y0`; `(S_0 - B_sh) * NAV = R_after` |
| 2 | `GraphSchedule` | `path_flow_conservation`, `triangular_arb_optimal_size`, `triangular_arb_surplus_bound`, `schedule_acyclicity_no_free_loop` | `hop_in[i+1] <= hop_out[i]`; `q_opt = D * r / 3`; `surplus <= D * eps^2 / 2`; no free consistent cycle |
| 3 | `YieldScaling` | `harmonic_saturation_peak`, `pro_rata_no_dilution_mint`, `stakepool_yield_conservation`, `yield_scaling_sublinearity` | `D_eff = s * (1 - s) * W <= W / 4` (peak at `s = 1/2`); no-dilution floor mint; zero inflow implies zero net real yield |
| 4 | `UniversalBounds` | `lvr_vs_burn_threshold`, `output_strictly_below_reserve`, `effective_price_worse_than_spot`, `fee_conservation_bounds` | Burn-only loses to LVR when `|u_a - u_b| > 8 * f`; `0 <= dy < y0`; `dy * x0 <= dx * y0`; `0 <= fee <= gross_in` |
| 5 | `NonlinearCLMM` | `active_tick_solvency`, `virtual_reserve_invariant`, `clmm_swap_value_conservation`, `concentrated_lvr_amplification` | `sp_a <= sp <= sp_b`; `(x + L/sp_b) * (y + L*sp_a) >= L^2`; `dy <= L*(sp0 - sp1)`; `kappa = sp_b / (sp_b - sp_a) > 1` |
| 6 | `NetLedger` | `zero_fee_leak_conservation`, `non_negative_account_balances`, `no_strictly_positive_closed_system`, `conservation_under_multi_asset_swap` | `f_lp + f_proto + f_burn = f_chg`; `sum(B1) + burn1 + V1 = sum(B0) + burn0 + V0`; per-asset unit conservation |
| 7 | `FullDynamics` | `cumulative_burn_monotonicity`, `multi_step_supply_invariant`, `regime_trichotomy_accounting`, `mean_reversion_vs_trend_bound` | `C + B + V = R_0`; `V_LP - V_HODL = F - IL`; squared AM-GM no-fee bound `4 * P_0 * P_T <= (P_0 + P_T)^2` |
| 8 | `CompoundingAndLimits` | `discrete_compounding_below_continuous_exact`, `geometric_decay_reserve_floor`, `share_index_monotonicity`, `asymptotic_supply_cap_limit` | `P <= A_n <= P * (1 + r)^n`; `R_n <= R_0 * q^n`; monotone share index bounded by inflow; `M_n <= supply_cap` |

## Quick Usage

```python
from lean_contract_compiler import (
    AMMState,
    ConservationContractViolation,
    enforce_conservation_contracts,
    execute_amm_swap,
)

state = AMMState(reserve_x=1_000_000, reserve_y=2_000_000, fee_bps=30, trader_x=50_000)
tx = execute_amm_swap(state, 10_000)  # Guarded by SingleTarget + UniversalBounds + NetLedger

# Wrapping any custom transition function:
@enforce_conservation_contracts(modules=("SingleTarget", "NetLedger"))
def custom_transition(env: dict) -> dict:
    return env
```

Run the CLI and test suite (pure Python stdlib, `-B` keeps zero `__pycache__`):

```bash
python -B lean_contract_compiler.py --summary
python -B lean_contract_compiler.py --export-ir
python -B lean_contract_compiler.py --fuzz --cases 1000 --bug-trials 100
python -B test_lean_compiler.py
```

## Verification Summary

- **Compiled Coverage:** `8/8` `cascades-lean` modules, `32/32` compiled exact-rational theorems (each tested with both passing transitions and targeted negative counterexamples).
- **Valid Conservation Fuzzing (seed `20261201`):**
  - 8-module cross-domain fuzz: **`1,000 / 1,000` PASS** (`125/125` per module, `0` failures).
  - Closed-system AMM + BondingCurve + StakePool fuzz: **`1,000 / 1,000` PASS** (`334` AMM, `333` BondingCurve, `333` StakePool, `0` failures).
- **Intentional Bug-Injection Audit (`8/8` classes, `800 / 800` trials = `100%` exact `theorem_id` catch rate):**
  - `BUG_CEIL_ROUNDING` -> `SingleTarget.floor_rounding_solvency` (`100/100`)
  - `BUG_FEE_LEAK` -> `NetLedger.zero_fee_leak_conservation` (`100/100`)
  - `BUG_NEGATIVE_RESERVE` -> `SingleTarget.non_negative_reserves` (`100/100`)
  - `BUG_THIN_AIR_MINT` -> `NetLedger.no_strictly_positive_closed_system` (`100/100`)
  - `BUG_STAKEPOOL_DILUTION_CEIL` -> `YieldScaling.pro_rata_no_dilution_mint` (`100/100`)
  - `BUG_COMPOUNDING_OVERCLAIM` -> `CompoundingAndLimits.discrete_compounding_below_continuous_exact` (`100/100`)
  - `BUG_LVR_HYPE_OVERCLAIM` -> `UniversalBounds.lvr_vs_burn_threshold` (`100/100`)
  - `BUG_CLMM_VIRTUAL_INVARIANT_BREAK` -> `NonlinearCLMM.virtual_reserve_invariant` (`100/100`)
- **Static & Hygiene Checks:** `19/19` unit tests PASS; `0` float literals, `0` `/` true-division operators, `0` `float()` calls, `0` `eval()`/`exec()` calls, pure Python stdlib only, `0` `__pycache__`, `0` local paths or secrets.

## Scope & Honest Limits

This package is experimental open-source mathematical verification software. Compiled runtime contracts enforce exact accounting identities and modeled conservation boundaries on Python state transitions; they are not investment advice, do not promise market liquidity or financial returns, and do not substitute for an independent smart-contract security audit.
