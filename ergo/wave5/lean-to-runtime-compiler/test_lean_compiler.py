#!/usr/bin/env python3
"""Comprehensive Test Suite for the `cascades-lean` Theorem-to-Runtime Contract Compiler.

Covers:
  1. Compiler IR integrity, custom spec compilation, & unsafe/float IR rejection
  2. All 8 `cascades-lean` module contract suites (32/32 compiled theorems, each
     verified with both valid passing cases AND targeted violating counterexamples)
  3. `@enforce_conservation_contracts` runtime decorator guard (bare, parameterized,
     `env_builder`, `audit_sink`, >2^53 exact integers, and runtime float rejection)
  4. 1,000-case cross-module fuzz (125 x 8 = 1,000/1,000 PASS) + 1,000-case
     closed-system conservation fuzz (AMM + BondingCurve + StakePool = 1,000/1,000 PASS)
     + bit-exact seed determinism
  5. 8 intentional bug-injection catches (800/800 adversarial trials = 100% exact
     `theorem_id` attribution across ceil rounding, fee leak, negative reserve,
     1-unit thin-air mint, StakePool dilution, compounding overclaim, LVR overclaim,
     and CLMM virtual-invariant break)
  6. Subprocess CLI execution (`--summary`, `--export-ir`, `--fuzz`)
  7. Static AST zero-float, zero-`/`, pure-stdlib, and strict hygiene audit
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unittest
from fractions import Fraction
from pathlib import Path
from typing import Any

PACK_DIR = Path(__file__).resolve().parent
if str(PACK_DIR) not in sys.path:
    sys.path.insert(0, str(PACK_DIR))

import lean_contract_compiler as lcc  # noqa: E402


def assert_no_floats(obj: Any, path: str = "root") -> None:
    """Recursively assert zero Python `float` instances exist in any output."""
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(k, f"{path}.<key:{k!r}>")
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple, set)):
        for idx, item in enumerate(obj):
            assert_no_floats(item, f"{path}[{idx}]")


class TestCompilerAndDecoratorEngine(unittest.TestCase):
    """Test declarative IR compilation, safety validation, and decorator mechanics."""

    def test_all_eight_modules_and_32_theorems_compiled(self) -> None:
        expected_modules = (
            "SingleTarget",
            "GraphSchedule",
            "YieldScaling",
            "UniversalBounds",
            "NonlinearCLMM",
            "NetLedger",
            "FullDynamics",
            "CompoundingAndLimits",
        )
        self.assertEqual(lcc.CASCADES_LEAN_MODULES, expected_modules)
        self.assertEqual(lcc.DEFAULT_SUITE.modules, expected_modules)
        self.assertEqual(len(lcc.DEFAULT_SUITE.theorems), 32)
        for mod in expected_modules:
            theorems = lcc.DEFAULT_SUITE.get_module_theorems(mod)
            self.assertEqual(len(theorems), 4, f"Expected 4 theorems in {mod}")
            for ct in theorems:
                self.assertEqual(ct.spec.module, mod)
                self.assertTrue(ct.spec.theorem_id.startswith(f"{mod}."))

    def test_declarative_ir_export_json_and_zero_float(self) -> None:
        ir = lcc.DEFAULT_COMPILER.export_declarative_ir()
        assert_no_floats(ir)
        self.assertEqual(ir["module_count"], 8)
        self.assertEqual(ir["theorem_count"], 32)
        encoded = json.dumps(ir, sort_keys=True)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["theorem_count"], 32)
        assert_no_floats(decoded)

    def test_compiler_rejects_unsafe_or_float_ir(self) -> None:
        bad_specs = [
            ("float_literal", "x <= 0.5", ("x",)),
            ("true_division", "x / y <= 1", ("x", "y")),
            ("undeclared_var", "x <= secret_var", ("x",)),
            ("non_whitelisted_call", "eval(x)", ("x",)),
            ("attribute_access", "x.__class__ == 1", ("x",)),
            ("syntax_error", "x <=", ("x",)),
        ]
        for label, expr, req_vars in bad_specs:
            spec = lcc.TheoremSpec(
                theorem_id=f"Custom.{label}",
                module="SingleTarget",
                lean_signature="invalid",
                predicate_expr=expr,
                domain="AMM",
                required_vars=req_vars,
                plain_english="Invalid test spec",
            )
            with self.assertRaises(lcc.ContractCompilationError, msg=f"Should reject {label}"):
                lcc.DEFAULT_COMPILER.compile_spec(spec)

    def test_custom_spec_compilation_and_decorator_modes(self) -> None:
        custom_spec = lcc.TheoremSpec(
            theorem_id="Custom.exact_sum_invariant",
            module="NetLedger",
            lean_signature="forall a0 b0 a1 b1, a1 + b1 = a0 + b0",
            predicate_expr="a_after >= 0 and b_after >= 0 and a_after + b_after == a_before + b_before",
            domain="LEDGER",
            required_vars=("a_before", "b_before", "a_after", "b_after"),
            plain_english="Two-account sum stays conserved.",
        )
        custom_suite = lcc.LeanContractCompiler((custom_spec,)).compile_all()
        audit_log: list[list[lcc.TheoremCheckResult]] = []

        @lcc.enforce_conservation_contracts(
            suite=custom_suite,
            env_builder=lambda res, a0, b0, amt: {
                "a_before": a0,
                "b_before": b0,
                "a_after": res[0],
                "b_after": res[1],
            },
            audit_sink=audit_log,
        )
        def transfer(a0: int, b0: int, amt: int) -> tuple[int, int]:
            return (a0 - amt, b0 + amt)

        self.assertEqual(transfer(100, 50, 25), (75, 75))
        self.assertEqual(len(audit_log), 1)
        self.assertTrue(audit_log[0][0].passed)

        @lcc.enforce_conservation_contracts(suite=custom_suite)
        def bare_dict_mint() -> dict[str, int]:
            return {"a_before": 100, "b_before": 50, "a_after": 75, "b_after": 76}

        with self.assertRaises(lcc.ConservationContractViolation) as ctx:
            bare_dict_mint()
        self.assertEqual(ctx.exception.theorem_id, "Custom.exact_sum_invariant")
        assert_no_floats(ctx.exception.to_dict())

    def test_bare_decorator_and_runtime_float_rejection(self) -> None:
        @lcc.enforce_conservation_contracts
        def clean_swap(state: lcc.AMMState, dx: int) -> lcc.AMMTransition:
            return lcc.execute_amm_swap(state, dx)

        state = lcc.AMMState(
            reserve_x=10**18 + 7,
            reserve_y=10**18 + 13,
            fee_bps=30,
            trader_x=10**16,
            trader_y=0,
        )
        # > 2^53 precision test where IEEE 754 float64 fails exact conservation
        tx = clean_swap(state, 10**15 + 3)
        self.assertGreater(tx.dy, 0)
        self.assertEqual(
            tx.after.reserve_x + tx.after.trader_x + tx.after.fee_vault_x + tx.after.burned_x,
            state.reserve_x + state.trader_x + state.fee_vault_x + state.burned_x,
        )

        # Runtime float smuggling must raise ConservationContractViolation
        @lcc.enforce_conservation_contracts(theorem_ids=("NetLedger.no_strictly_positive_closed_system",))
        def smuggle_float() -> dict[str, Any]:
            return {
                "balances_before": (100, 200),
                "balances_after": (100, float("200")),
                "burned_before": 0,
                "burned_after": 0,
                "fees_vault_before": 0,
                "fees_vault_after": 0,
            }

        with self.assertRaises(lcc.ConservationContractViolation) as ctx:
            smuggle_float()
        self.assertEqual(ctx.exception.theorem_id, "NetLedger.no_strictly_positive_closed_system")
        self.assertIn("Float value rejected", str(ctx.exception))


class TestAllEightCascadesLeanModules(unittest.TestCase):
    """Dedicated positive + targeted negative counterexample tests for all 8 modules (32/32 theorems)."""

    def _assert_violates(
        self,
        module: str,
        theorem_id: str,
        env: dict[str, Any],
    ) -> lcc.ConservationContractViolation:
        with self.assertRaises(lcc.ConservationContractViolation) as ctx:
            lcc.DEFAULT_SUITE.enforce(env, theorem_ids=(theorem_id,), strict_missing=True)
        self.assertEqual(ctx.exception.theorem_id, theorem_id)
        self.assertEqual(ctx.exception.module, module)
        assert_no_floats(ctx.exception.to_dict())
        return ctx.exception

    # --- Module 1: SingleTarget ---
    def test_module1_single_target_suite(self) -> None:
        # Valid AMM swap + bonding curve buy + SingleTarget burn-only & burn-redeem
        amm = lcc.AMMState(reserve_x=1_000_000, reserve_y=2_000_000, fee_bps=30, trader_x=50_000)
        tx = lcc.execute_amm_swap(amm, 10_000, protocol_fee_share_bps=2_000, burn_fee_share_bps=1_000)
        self.assertGreater(tx.dy, 0)

        curve = lcc.BondingCurveState(
            virtual_x=500_000,
            virtual_y=1_000_000,
            real_x=250_000,
            real_y=1_000_000,
            supply=1_000_000,
            burned_supply=0,
            fee_bps=30,
            trader_x=100_000,
            trader_tokens=200_000,
        )
        buy_tx = lcc.execute_bonding_curve_buy(curve, 25_000)
        self.assertGreater(buy_tx.dy, 0)

        burn_only = lcc.execute_single_target_burn(curve, 100_000, redeem_pro_rata=False)
        self.assertEqual(burn_only.after.supply * burn_only.nav_after, curve.real_x)

        burn_redeem = lcc.execute_single_target_burn(curve, 100_000, redeem_pro_rata=True)
        self.assertEqual(
            burn_redeem.after.supply * burn_redeem.nav_after + burn_redeem.redeemed_out,
            curve.real_x,
        )

        # Negative counterexamples for all 4 SingleTarget theorems
        self._assert_violates(
            "SingleTarget",
            "SingleTarget.non_negative_reserves",
            {
                "reserve_x_after": 100,
                "reserve_y_after": -1,
                "supply_after": 100,
                "burned_before": 0,
                "burned_after": 0,
            },
        )
        self._assert_violates(
            "SingleTarget",
            "SingleTarget.floor_rounding_solvency",
            {"actual_out": 4, "exact_out_num": 10, "exact_out_den": 3},
        )
        self._assert_violates(
            "SingleTarget",
            "SingleTarget.constant_product_monotonicity",
            {
                "is_constant_product": True,
                "reserve_x_before": 1_000,
                "reserve_y_before": 1_000,
                "reserve_x_after": 1_100,
                "reserve_y_after": 909,  # 1100 * 909 = 999,900 < 1,000,000
                "dx_net": 100,
            },
        )
        self._assert_violates(
            "SingleTarget",
            "SingleTarget.reserve_nav_conservation",
            {
                "has_nav_backing": True,
                "supply_before": 1_000,
                "supply_after": 900,
                "burned_delta": 100,
                "reserve_backing_before": 9_000,
                "reserve_backing_after": 9_000,
                "redeemed_out": 0,
                "nav_after": Fraction(11, 1),  # 900 * 11 = 9900 != 9000
            },
        )

    # --- Module 2: GraphSchedule ---
    def test_module2_graph_schedule_suite(self) -> None:
        valid_arb = lcc.execute_graph_triangular_arb(depth=3_000_000, spread_bps=100, fee_bps=10)
        self.assertEqual(valid_arb.q_opt, Fraction(10_000, 1))
        self.assertEqual(valid_arb.surplus_bound, Fraction(150, 1))

        valid_zero = lcc.execute_graph_triangular_arb(depth=3_000_000, spread_bps=0, fee_bps=30)
        self.assertLessEqual(valid_zero.amount_out, valid_zero.amount_in)

        # Negative counterexamples for all 4 GraphSchedule theorems
        self._assert_violates(
            "GraphSchedule",
            "GraphSchedule.path_flow_conservation",
            {"hop_ins": (100, 101), "hop_outs": (100, 99)},
        )
        self._assert_violates(
            "GraphSchedule",
            "GraphSchedule.triangular_arb_optimal_size",
            {
                "is_triangular_arb": True,
                "depth": 3_000_000,
                "spread_frac": Fraction(1, 100),
                "q_opt": Fraction(10_000, 1),
                "q_exec": Fraction(10_001, 1),  # exceeds D*r/3
            },
        )
        self._assert_violates(
            "GraphSchedule",
            "GraphSchedule.triangular_arb_surplus_bound",
            {
                "is_triangular_arb": True,
                "depth": 2_000_000,
                "spread_frac": Fraction(1, 100),
                "surplus_bound": Fraction(100, 1),
                "realized_surplus": Fraction(101, 1),  # exceeds D*eps^2/2 = 100
                "aggregate_pool_delta": Fraction(-101, 1),
                "total_fees": Fraction(0, 1),
            },
        )
        self._assert_violates(
            "GraphSchedule",
            "GraphSchedule.schedule_acyclicity_no_free_loop",
            {
                "is_closed_cycle": True,
                "cycle_price_product": Fraction(1, 1),
                "all_fees_nonneg": True,
                "amount_in": 1_000,
                "amount_out": 1_001,
            },
        )

    # --- Module 3: YieldScaling ---
    def test_module3_yield_scaling_suite(self) -> None:
        # Harmonic saturation peak at s = 1/2 (5000 bps) and collapse at 0 & 1
        total_w = 10_000_000
        d_peak = Fraction(5_000, 10_000) * Fraction(5_000, 10_000) * total_w
        d_near = Fraction(4_999, 10_000) * Fraction(5_001, 10_000) * total_w
        d_zero = Fraction(0, 1)
        self.assertEqual(d_peak, Fraction(2_500_000, 1))
        self.assertGreater(d_peak, d_near)
        for s_bps, eff in ((5_000, d_peak), (4_999, d_near), (0, d_zero), (10_000, d_zero)):
            lcc.DEFAULT_SUITE.enforce(
                {
                    "sovereign_share": Fraction(s_bps, 10_000),
                    "total_depth": total_w,
                    "effective_depth": eff,
                },
                theorem_ids=("YieldScaling.harmonic_saturation_peak",),
                strict_missing=True,
            )

        sp = lcc.StakePoolState(
            reserve=100_000,
            total_shares=100_000,
            staker_shares=(("alice", 60_000), ("bob", 40_000)),
            staker_balances=(("alice", 50_000), ("bob", 50_000)),
            total_depth=1_000_000,
            sovereign_share_bps=5_000,
        )
        dep_tx = lcc.execute_stakepool_deposit(sp, "alice", 12_345)
        self.assertEqual(dep_tx.minted_shares, 12_345)
        rew_tx = lcc.execute_stakepool_reward_distribution(dep_tx.after, 9_999)
        self.assertEqual(sum(rew_tx.staker_payouts) + rew_tx.after.undistributed_dust, 9_999)

        # Negative counterexamples for all 4 YieldScaling theorems
        self._assert_violates(
            "YieldScaling",
            "YieldScaling.harmonic_saturation_peak",
            {
                "sovereign_share": Fraction(1, 2),
                "total_depth": 1_000,
                "effective_depth": Fraction(251, 1),  # exceeds W/4 = 250
            },
        )
        self._assert_violates(
            "YieldScaling",
            "YieldScaling.pro_rata_no_dilution_mint",
            {
                "is_deposit": True,
                "reserve_before": 300,
                "reserve_after": 400,
                "shares_before": 100,
                "shares_after": 134,  # ceil(100*100/300) = 34 > floor 33 -> dilutes!
                "deposit_amount": 100,
                "minted_shares": 34,
            },
        )
        self._assert_violates(
            "YieldScaling",
            "YieldScaling.stakepool_yield_conservation",
            {
                "staker_payouts": (51, 50),  # sums to 101 > inflow 100
                "staker_shares": (50, 50),
                "total_shares": 100,
                "distributable_reward": 100,
                "undistributed_dust": 0,
                "external_reward_inflow": 100,
                "pool_reserve_before": 1_000,
                "pool_reserve_after": 1_000,
            },
        )
        self._assert_violates(
            "YieldScaling",
            "YieldScaling.yield_scaling_sublinearity",
            {
                "external_reward_inflow": 0,
                "staker_payouts": (1, 0),
                "pool_reserve_before": 1_000,
                "pool_reserve_after": 1_000,
            },
        )

    # --- Module 4: UniversalBounds ---
    def test_module4_universal_bounds_suite(self) -> None:
        # Exact LVR boundary flip at 8*f vs 8*f + 1
        eq_res = lcc.evaluate_lvr_vs_burn_contract(800, 0, 100)
        self.assertEqual(eq_res.burn_minus_lvr_margin, Fraction(0, 1))
        self.assertTrue(eq_res.claimed_burn_beats_lvr)

        gt_res = lcc.evaluate_lvr_vs_burn_contract(801, 0, 100)
        self.assertLess(gt_res.burn_minus_lvr_margin, 0)
        self.assertFalse(gt_res.claimed_burn_beats_lvr)

        # Negative counterexamples for all 4 UniversalBounds theorems
        self._assert_violates(
            "UniversalBounds",
            "UniversalBounds.lvr_vs_burn_threshold",
            {
                "shock_u_a": Fraction(801, 10_000),
                "shock_u_b": Fraction(0, 10_000),
                "fee_frac": Fraction(100, 10_000),
                "burn_minus_lvr_margin": Fraction(-1, 10_000),
                "claimed_burn_beats_lvr": True,
            },
        )
        self._assert_violates(
            "UniversalBounds",
            "UniversalBounds.output_strictly_below_reserve",
            {
                "is_constant_product": True,
                "reserve_y_before": 1_000,
                "dx": 500,
                "dy": 1_000,  # cannot drain 100% of reserve
            },
        )
        self._assert_violates(
            "UniversalBounds",
            "UniversalBounds.effective_price_worse_than_spot",
            {
                "is_constant_product": True,
                "reserve_x_before": 1_000,
                "reserve_y_before": 2_000,
                "dx": 100,
                "dy": 201,  # beats spot rate 2:1
            },
        )
        self._assert_violates(
            "UniversalBounds",
            "UniversalBounds.fee_conservation_bounds",
            {"fee_bps": 10_000, "fee_charged": 100, "gross_input": 100},
        )

    # --- Module 5: NonlinearCLMM ---
    def test_module5_nonlinear_clmm_suite(self) -> None:
        sp_a = Fraction(9, 10)
        sp_0 = Fraction(1, 1)
        sp_b = Fraction(11, 10)
        liq = 1_000_000
        clmm = lcc.CLMMState(
            sp_lower=sp_a,
            sp_upper=sp_b,
            sp_current=sp_0,
            liquidity=liq,
            x_real=liq * (lcc.rat(1, sp_0) - lcc.rat(1, sp_b)),
            y_real=liq * (sp_0 - sp_a),
            fee_bps=30,
            trader_x=50_000,
        )
        tx = lcc.execute_clmm_swap(clmm, 10_000)
        self.assertGreater(tx.dy, 0)
        self.assertEqual(tx.kappa, Fraction(11, 2))

        # Negative counterexamples for all 4 NonlinearCLMM theorems
        self._assert_violates(
            "NonlinearCLMM",
            "NonlinearCLMM.active_tick_solvency",
            {
                "sp_lower": sp_a,
                "sp_upper": sp_b,
                "sp_before": sp_0,
                "sp_after": Fraction(8, 10),  # below sp_lower
                "x_real_after": Fraction(100, 1),
                "y_real_after": Fraction(100, 1),
                "liquidity_after": liq,
            },
        )
        self._assert_violates(
            "NonlinearCLMM",
            "NonlinearCLMM.virtual_reserve_invariant",
            {
                "x_real_after": tx.after.x_real,
                "y_real_after": tx.after.y_real - 1,  # -1 unit breaks L^2
                "liquidity_after": liq,
                "sp_lower": sp_a,
                "sp_upper": sp_b,
            },
        )
        self._assert_violates(
            "NonlinearCLMM",
            "NonlinearCLMM.clmm_swap_value_conservation",
            {
                "x_real_before": clmm.x_real,
                "x_real_after": tx.after.x_real,
                "y_real_before": clmm.y_real,
                "y_real_after": tx.after.y_real,
                "dx": tx.dx,
                "dy": tx.dy + 1,  # mismatch vs reserve delta
                "fee_x_extracted": tx.fee_x_extracted,
                "liquidity_after": liq,
                "sp_before": clmm.sp_current,
                "sp_after": tx.after.sp_current,
            },
        )
        self._assert_violates(
            "NonlinearCLMM",
            "NonlinearCLMM.concentrated_lvr_amplification",
            {
                "sp_lower": sp_a,
                "sp_upper": sp_b,
                "kappa": Fraction(11, 2),
                "base_lvr": Fraction(1, 100),
                "amplified_lvr": Fraction(1, 100),  # claims range narrowing avoided LVR amplification
            },
        )

    # --- Module 6: NetLedger ---
    def test_module6_net_ledger_suite(self) -> None:
        ledger = lcc.NetLedgerState(
            balances=(("alice", 500_000), ("bob", 250_000), ("carol", 100_000)),
            burned=5_000,
            fees_vault=2_000,
        )
        tx = lcc.execute_net_ledger_transfer(ledger, "alice", "bob", 100_000, fee_bps=30, burn_share_bps=5_000)
        self.assertEqual(tx.fee_charged, 300)
        self.assertEqual(tx.fee_burned, 150)
        self.assertEqual(tx.fee_to_protocol, 150)

        # Negative counterexamples for all 4 NetLedger theorems
        self._assert_violates(
            "NetLedger",
            "NetLedger.zero_fee_leak_conservation",
            {"fee_charged": 300, "fee_to_lp": 100, "fee_to_protocol": 100, "fee_burned": 99},
        )
        self._assert_violates(
            "NetLedger",
            "NetLedger.non_negative_account_balances",
            {
                "balances_after": (100, -1),
                "burned_before": 0,
                "burned_after": 0,
                "fees_vault_after": 0,
            },
        )
        self._assert_violates(
            "NetLedger",
            "NetLedger.no_strictly_positive_closed_system",
            {
                "balances_before": (100, 100),
                "balances_after": (101, 100),  # +1 unit created from thin air
                "burned_before": 0,
                "burned_after": 0,
                "fees_vault_before": 0,
                "fees_vault_after": 0,
            },
        )
        self._assert_violates(
            "NetLedger",
            "NetLedger.conservation_under_multi_asset_swap",
            {
                "asset_x_before": (1_000, 500, 0, 0),
                "asset_x_after": (1_100, 400, 0, 0),
                "asset_y_before": (2_000, 0, 0, 0),
                "asset_y_after": (1_820, 181, 0, 0),  # +1 Y created
            },
        )

    # --- Module 7: FullDynamics ---
    def test_module7_full_dynamics_suite(self) -> None:
        # Mean reversion beats HODL
        mr = lcc.execute_dynamics_trajectory(
            initial_total_supply=1_000_000,
            burned_before=1_000,
            step_burn=500,
            vault_after=2_000,
            p_initial=Fraction(100, 1),
            p_terminal=Fraction(100, 1),
            cumulative_fees_before=Fraction(10, 1),
            step_fees=Fraction(5, 1),
        )
        self.assertGreater(mr.v_lp_after, mr.v_hodl_after)

        # Pure zero-fee trend loses to HODL
        tr = lcc.execute_dynamics_trajectory(
            initial_total_supply=1_000_000,
            burned_before=1_500,
            step_burn=0,
            vault_after=2_000,
            p_initial=Fraction(100, 1),
            p_terminal=Fraction(200, 1),
            cumulative_fees_before=Fraction(0, 1),
            step_fees=Fraction(0, 1),
        )
        self.assertLess(tr.v_lp_after, tr.v_hodl_after)

        # 20-step sequential supply invariance
        r0 = 10_000_000
        burned = 0
        cum_fees = Fraction(0, 1)
        for step in range(1, 21):
            step_tx = lcc.execute_dynamics_trajectory(
                initial_total_supply=r0,
                burned_before=burned,
                step_burn=1_000 * step,
                vault_after=50_000,
                p_initial=Fraction(100, 1),
                p_terminal=Fraction(100 + (step % 5) * 10, 1),
                cumulative_fees_before=cum_fees,
                step_fees=Fraction(step, 2),
            )
            burned = step_tx.burned_after
            cum_fees = step_tx.cumulative_fees_after
            self.assertEqual(step_tx.circulating_after + step_tx.burned_after + step_tx.vault_after, r0)

        # Negative counterexamples for all 4 FullDynamics theorems
        self._assert_violates(
            "FullDynamics",
            "FullDynamics.cumulative_burn_monotonicity",
            {
                "burned_before": 100,
                "burned_after": 99,  # un-burning forbidden
                "cumulative_fees_before": Fraction(10, 1),
                "cumulative_fees_after": Fraction(10, 1),
            },
        )
        self._assert_violates(
            "FullDynamics",
            "FullDynamics.multi_step_supply_invariant",
            {
                "circulating_after": 900,
                "burned_after": 50,
                "vault_after": 51,  # sums to 1001 != 1000
                "initial_total_supply": 1_000,
            },
        )
        self._assert_violates(
            "FullDynamics",
            "FullDynamics.regime_trichotomy_accounting",
            {
                "v_lp_after": Fraction(305, 1),
                "v_hodl_after": Fraction(300, 1),
                "cumulative_fees_after": Fraction(0, 1),
                "cumulative_il_lvr_loss": Fraction(0, 1),
                "p_initial": Fraction(100, 1),
                "p_terminal": Fraction(200, 1),
            },
        )
        self._assert_violates(
            "FullDynamics",
            "FullDynamics.mean_reversion_vs_trend_bound",
            {
                "p_initial": Fraction(100, 1),
                "p_terminal": Fraction(200, 1),
                "cumulative_fees_after": Fraction(0, 1),
                "cumulative_il_lvr_loss": Fraction(0, 1),
                "v_lp_after": Fraction(300, 1),  # trend with 0 fees cannot equal HODL
                "v_hodl_after": Fraction(300, 1),
            },
        )

    # --- Module 8: CompoundingAndLimits ---
    def test_module8_compounding_and_limits_suite(self) -> None:
        comp = lcc.execute_compounding_schedule(
            principal=100_000,
            rate_bps=50,
            epochs=10,
            initial_reserve=1_000_000,
            retain_bps=9_500,
            shares=500_000,
            reward_inflow=25_000,
            initial_emission=50_000,
            decay_bps=5_000,
        )
        self.assertGreaterEqual(comp.amount_after, comp.principal)
        self.assertLessEqual(comp.cumulative_minted, comp.supply_cap)

        # Negative counterexamples for all 4 CompoundingAndLimits theorems
        self._assert_violates(
            "CompoundingAndLimits",
            "CompoundingAndLimits.discrete_compounding_below_continuous_exact",
            {
                "principal": 1_001,
                "rate_frac": Fraction(30, 10_000),
                "epochs": 1,
                "amount_after": 1_005,  # exact is 1004.003; 1005 exceeds P*(1+r)
            },
        )
        self._assert_violates(
            "CompoundingAndLimits",
            "CompoundingAndLimits.geometric_decay_reserve_floor",
            {
                "initial_reserve": 1_000,
                "retain_frac": Fraction(9, 10),
                "epochs": 2,
                "remaining_reserve": 811,  # exceeds 1000 * 0.81 = 810
                "drained_total": 189,
            },
        )
        self._assert_violates(
            "CompoundingAndLimits",
            "CompoundingAndLimits.share_index_monotonicity",
            {
                "reserve_before": 1_000,
                "reserve_after": 1_101,  # phantom +1 above inflow 100
                "shares_before": 100,
                "shares_after": 100,
                "reward_inflow": 100,
            },
        )
        self._assert_violates(
            "CompoundingAndLimits",
            "CompoundingAndLimits.asymptotic_supply_cap_limit",
            {
                "initial_emission": 1_000,
                "decay_frac": Fraction(1, 2),
                "epochs": 3,
                "supply_cap": 2_000,
                "cumulative_minted": 1_751,  # 1000 + 500 + 250 = 1750 max
            },
        )


class TestFuzzerAndIntentionalBugCatches(unittest.TestCase):
    """Test 1,000-case valid fuzzing, determinism, and 100% intentional bug catches."""

    def test_1000_case_eight_module_fuzz_and_determinism(self) -> None:
        fuzzer_a = lcc.DeterministicContractFuzzer(seed=20261201)
        fuzzer_b = lcc.DeterministicContractFuzzer(seed=20261201)
        rep_a = fuzzer_a.fuzz_all_modules(cases_per_module=125)
        rep_b = fuzzer_b.fuzz_all_modules(cases_per_module=125)
        assert_no_floats(rep_a)
        self.assertEqual(rep_a, rep_b, "Deterministic fuzzer must be reproducible")
        self.assertEqual(rep_a["modules_tested"], 8)
        self.assertEqual(rep_a["total_cases"], 1_000)
        self.assertEqual(rep_a["total_passed"], 1_000)
        self.assertEqual(rep_a["total_failed"], 0)
        for mod_rep in rep_a["per_module"]:
            self.assertEqual(mod_rep["cases_passed"], 125, f"Module failed: {mod_rep}")
            self.assertEqual(mod_rep["cases_failed"], 0)

    def test_1000_case_closed_system_conservation_fuzz(self) -> None:
        fuzzer = lcc.DeterministicContractFuzzer(seed=20261201)
        rep = fuzzer.fuzz_closed_system_conservation(cases=1_000)
        assert_no_floats(rep)
        self.assertEqual(rep["total_cases"], 1_000)
        self.assertEqual(rep["passed"], 1_000)
        self.assertEqual(rep["failed"], 0)
        self.assertEqual(
            rep["by_family"]["AMM"] + rep["by_family"]["BONDING_CURVE"] + rep["by_family"]["STAKE_POOL"],
            1_000,
        )

    def test_intentional_bug_injections_100_percent_caught(self) -> None:
        fuzzer = lcc.DeterministicContractFuzzer(seed=20261201)
        rep = fuzzer.fuzz_bug_injections(trials_per_bug=100)
        assert_no_floats(rep)
        # Mission requires >= 6 intentional bug-injection catches; we verify 8 distinct bug classes (800/800)
        self.assertGreaterEqual(rep["bug_classes_tested"], 6)
        self.assertEqual(rep["bug_classes_tested"], 8)
        self.assertTrue(rep["all_100_pct_exact"])
        self.assertEqual(rep["total_trials"], 800)
        self.assertEqual(rep["total_caught_exact"], 800)
        self.assertEqual(rep["total_missed"], 0)

        caught_map = {b["bug_id"]: b for b in rep["bugs"]}
        required_bugs = {
            "BUG_CEIL_ROUNDING": "SingleTarget.floor_rounding_solvency",
            "BUG_FEE_LEAK": "NetLedger.zero_fee_leak_conservation",
            "BUG_NEGATIVE_RESERVE": "SingleTarget.non_negative_reserves",
            "BUG_THIN_AIR_MINT": "NetLedger.no_strictly_positive_closed_system",
            "BUG_STAKEPOOL_DILUTION_CEIL": "YieldScaling.pro_rata_no_dilution_mint",
            "BUG_COMPOUNDING_OVERCLAIM": "CompoundingAndLimits.discrete_compounding_below_continuous_exact",
            "BUG_LVR_HYPE_OVERCLAIM": "UniversalBounds.lvr_vs_burn_threshold",
            "BUG_CLMM_VIRTUAL_INVARIANT_BREAK": "NonlinearCLMM.virtual_reserve_invariant",
        }
        for bug_id, expected_tid in required_bugs.items():
            self.assertIn(bug_id, caught_map)
            entry = caught_map[bug_id]
            self.assertEqual(entry["expected_theorem_id"], expected_tid)
            self.assertEqual(entry["caught_exact"], 100)
            self.assertEqual(entry["missed"], 0)
            self.assertEqual(entry["sample_witness"]["theorem_id"], expected_tid)


class TestCLIAndStaticHygieneAudit(unittest.TestCase):
    """Test CLI execution, AST zero-float purity, stdlib-only discipline, and strict hygiene."""

    def test_cli_summary_export_and_fuzz(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        script = PACK_DIR.joinpath("lean_contract_compiler.py")

        for flag in ("--summary", "--export-ir"):
            proc = subprocess.run(
                [sys.executable, "-B", str(script), flag],
                cwd=str(PACK_DIR),
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            payload = json.loads(proc.stdout)
            assert_no_floats(payload)

        fuzz_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--fuzz", "--cases", "1000", "--bug-trials", "50"],
            cwd=str(PACK_DIR),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(fuzz_proc.returncode, 0, fuzz_proc.stderr)
        fuzz_json = json.loads(fuzz_proc.stdout)
        assert_no_floats(fuzz_json)
        self.assertEqual(fuzz_json["eight_module_fuzz"]["total_passed"], 1_000)
        self.assertEqual(fuzz_json["closed_system_conservation_fuzz"]["passed"], 1_000)
        self.assertTrue(fuzz_json["bug_injection_audit"]["all_100_pct_exact"])

    def test_ast_zero_float_and_pure_stdlib_in_compiler(self) -> None:
        src_path = PACK_DIR.joinpath("lean_contract_compiler.py")
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(src_path))

        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        float_literals: list[int] = []
        true_divs: list[int] = []
        float_calls: list[int] = []
        eval_calls: list[int] = []
        non_stdlib: list[str] = []
        forbidden_math_attrs = {"sqrt", "log", "log10", "log2", "exp", "pow", "floor", "ceil", "sin", "cos", "tan"}
        float_math_calls: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib:
                        non_stdlib.append(f"L{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                top = node.module.split(".")[0]
                if top not in stdlib:
                    non_stdlib.append(f"L{node.lineno}: from {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_literals.append(node.lineno)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                true_divs.append(node.lineno)
            elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
                true_divs.append(node.lineno)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "float":
                    float_calls.append(node.lineno)
                elif node.func.id in ("eval", "exec"):
                    eval_calls.append(node.lineno)
            elif (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Name)
                and node.value.id == "math"
                and node.attr in forbidden_math_attrs
            ):
                float_math_calls.append(f"L{node.lineno}: math.{node.attr}")

        self.assertEqual(non_stdlib, [], f"Non-stdlib imports: {non_stdlib}")
        self.assertEqual(float_literals, [], f"Float literals at lines: {float_literals}")
        self.assertEqual(true_divs, [], f"True `/` divisions at lines: {true_divs}")
        self.assertEqual(float_calls, [], f"float() calls at lines: {float_calls}")
        self.assertEqual(eval_calls, [], f"eval/exec calls at lines: {eval_calls}")
        self.assertEqual(float_math_calls, [], f"Float math.* calls: {float_math_calls}")

    def test_pack_hygiene_zero_local_paths_secrets_and_pycache(self) -> None:
        local_path_patterns = (
            re.compile(r"[A-Za-z]:" + r"[\\/]+" + "Us" + "ers" + r"[\\/]", re.I),
            re.compile(r"/Us" + r"ers/[A-Za-z0-9._-]+/"),
            re.compile(r"/ho" + r"me/[A-Za-z0-9._-]+/"),
            re.compile(r"\.gem" + r"ini[\\/]anti" + r"gravity", re.I),
            re.compile("inkling-foundry-" + "priv" + "ate-qa", re.I),
        )
        secret_patterns = (
            re.compile(r"\bhf_" + r"[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bgh[pousr]_" + r"[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:AKIA|ASIA)" + r"[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"\bsk-(?:proj-|ant-)?" + r"[A-Za-z0-9_-]{24,}\b"),
        )
        for path in sorted(PACK_DIR.rglob("*")):
            self.assertNotEqual(path.name, "__pycache__", f"Unexpected __pycache__: {path}")
            self.assertNotIn(path.suffix.lower(), (".pyc", ".pyo"), f"Unexpected bytecode: {path}")
            if path.is_file() and path.suffix.lower() in (".py", ".md", ".json", ".txt"):
                txt = path.read_text(encoding="utf-8")
                for rx in local_path_patterns:
                    self.assertIsNone(rx.search(txt), f"Local path pattern matched in {path.name}")
                for rx in secret_patterns:
                    self.assertIsNone(rx.search(txt), f"Secret pattern matched in {path.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
