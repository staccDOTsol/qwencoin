#!/usr/bin/env python3
"""Deterministic verification suite for `pol_60_40_sim.py`.

Covers:
  1. Static AST zero-float, zero-`/`, pure-stdlib, OPSEC/anti-hype, and zero-local-path hygiene.
  2. Strict 0-custody withdrawal, close, fee-claim, authority-transfer, and spot-recenter refusal.
  3. Exact 60/40 accounting conservation, 5-unit dust carry, buyback-and-burn, and LP depth growth.
  4. 16-slot TWAP flash-loan attack blocking (same-slot + 1-slot spike) vs unguarded baseline drain,
     plus legitimate 16-slot sustained repricing recenter & cooldown enforcement.
  5. Honest side-by-side regime stress tests matching `cascades-lean`: mean-reverting chop vs
     permanent upward & downward trending shocks (`|u_a - u_b| > 8f` loss regime + exact `8f` boundary).
  6. Native Ergo (`<ctrl3>..<ctrl4>`) and Qwen (`<tool_call>` XML & JSON) mid-thought tool adapter
     (`simulate_pol_60_40`), zero-float JSON tree verification, refusal handling, and CLI smoke tests.
"""
from __future__ import annotations

import ast
import io
import json
import re
import sys
import unittest
from contextlib import redirect_stdout
from fractions import Fraction
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pol_60_40_sim as sim  # noqa: E402
from pol_60_40_sim import (  # noqa: E402
    BURN_RATIO,
    COIN,
    COMPOUND_RATIO,
    CustodyViolationError,
    FlashLoanGuardError,
    HONEST_DISCLOSURE,
    InsufficientLiquidityError,
    POL_TOOLS,
    Pol6040ToolAdapter,
    TwapOracle16,
    ValidationError,
    ZeroCustodyPolVault,
    ceil_div,
    evaluate_cascades_lvr_bound,
    frac_div,
    frac_inv,
    frac_sqrt,
    frac_to_decimal_str,
    main,
    recenter_band_exact_continuity,
    run_flash_loan_attack_stress,
    run_full_stress_suite,
    run_mean_reverting_chop_stress,
    run_permanent_trending_shock_stress,
    run_sustained_recenter_stress,
    run_zero_custody_audit,
    solve_clmm_liquidity,
)


def _assert_no_floats_in_json_tree(obj: Any, path: str = "$") -> None:
    """Recursively assert that no Python `float` exists anywhere in a JSON-ready structure."""
    if isinstance(obj, float):
        raise AssertionError(f"float value {obj!r} found at {path}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_floats_in_json_tree(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_floats_in_json_tree(item, f"{path}[{idx}]")


class TestAstZeroFloatAndHygiene(unittest.TestCase):
    """Static AST zero-float / zero-div / pure-stdlib / OPSEC & path hygiene audits."""

    def test_ast_zero_float_zero_div_and_pure_stdlib(self) -> None:
        stdlib_names = set(getattr(sys, "stdlib_module_names", ()))
        allowed_local = {"pol_60_40_sim"}
        for fname in ("pol_60_40_sim.py", "test_pol_60_40_sim.py"):
            fpath = HERE.joinpath(fname)
            src = fpath.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(fpath))

            float_lits: list[int] = []
            div_ops: list[int] = []
            float_calls: list[int] = []
            non_stdlib_imports: list[str] = []

            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    float_lits.append(node.lineno)
                elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    div_ops.append(node.lineno)
                elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
                    div_ops.append(node.lineno)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                    float_calls.append(node.lineno)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if stdlib_names and top not in stdlib_names and top not in allowed_local:
                            non_stdlib_imports.append(f"{fname}:L{node.lineno}:{top}")
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if stdlib_names and top not in stdlib_names and top not in allowed_local:
                        non_stdlib_imports.append(f"{fname}:L{node.lineno}:{top}")

            self.assertEqual(float_lits, [], f"{fname}: float literals at lines {float_lits}")
            self.assertEqual(div_ops, [], f"{fname}: `/` operators at lines {div_ops}")
            self.assertEqual(float_calls, [], f"{fname}: float() calls at lines {float_calls}")
            self.assertEqual(non_stdlib_imports, [], f"non-stdlib imports: {non_stdlib_imports}")

    def test_no_local_paths_secrets_hype_or_pycache(self) -> None:
        # Check for zero __pycache__ / .pyc / .pyo clutter in pack directory
        clutter = [
            p.name
            for p in HERE.rglob("*")
            if (p.is_dir() and p.name == "__pycache__")
            or (p.is_file() and p.suffix.lower() in (".pyc", ".pyo"))
        ]
        self.assertEqual(clutter, [], f"bytecode clutter present: {clutter}")

        # Construct hygiene patterns cleanly so the test itself contains zero banned literals
        win_users_re = re.compile(r"[a-zA-Z]:[/\\]+u" + r"sers[/\\]", re.IGNORECASE)
        mac_users_re = re.compile(r"/U" + r"sers/[a-zA-Z0-9._-]+/")
        secret_res = (
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
        )
        hype_res = (
            re.compile(r"\bguaranteed\s+(?:return|profit|yield|apy)\b", re.IGNORECASE),
            re.compile(r"\brisk-free\s+(?:yield|return|apy)\b", re.IGNORECASE),
            re.compile(r"\bfloor\s+only\s+goes\s+up\b", re.IGNORECASE),
        )

        for fpath in sorted(HERE.iterdir()):
            if not fpath.is_file() or fpath.suffix.lower() not in (".py", ".md", ".json"):
                continue
            text = fpath.read_text(encoding="utf-8")
            self.assertIsNone(win_users_re.search(text), f"local Windows path in {fpath.name}")
            self.assertIsNone(mac_users_re.search(text), f"local macOS path in {fpath.name}")
            for s_re in secret_res:
                self.assertIsNone(s_re.search(text), f"secret pattern {s_re.pattern} in {fpath.name}")
            for h_re in hype_res:
                self.assertIsNone(h_re.search(text), f"hype phrase {h_re.pattern} in {fpath.name}")

    def test_exact_math_helpers(self) -> None:
        self.assertEqual(ceil_div(0, 5), 0)
        self.assertEqual(ceil_div(1, 5), 1)
        self.assertEqual(ceil_div(5, 5), 1)
        self.assertEqual(ceil_div(6, 5), 2)
        self.assertEqual(frac_div(Fraction(3, 4), Fraction(5, 8)), Fraction(6, 5))
        self.assertEqual(frac_inv(Fraction(4, 9)), Fraction(9, 4))
        self.assertEqual(frac_sqrt(Fraction(100, 1)), Fraction(10, 1))
        self.assertEqual(frac_sqrt(Fraction(121, 100)), Fraction(11, 10))
        self.assertEqual(frac_to_decimal_str(Fraction(-123456, 10000), places=4), "-12.3456")

        # Verify CLMM closed-form quadratic solver recovers exact L and s
        liq, sqrt_p = solve_clmm_liquidity(1_000, 100_000, Fraction(8, 1), Fraction(25, 2))
        self.assertEqual(liq, Fraction(50_000, 1))
        self.assertEqual(sqrt_p, Fraction(10, 1))

        # Verify recentering deploys 100% of reserves with exact spot continuity across all skew regimes
        for x, y, s_t in (
            (1_000, 100_000, Fraction(10, 1)),  # balanced
            (2_000, 40_000, Fraction(10, 1)),  # base-heavy
            (400, 160_000, Fraction(10, 1)),  # quote-heavy
            (1_500, 0, Fraction(8, 1)),  # 100% base single-sided
            (0, 150_000, Fraction(12, 1)),  # 100% quote single-sided
        ):
            s_a, s_b, l_val = recenter_band_exact_continuity(x, y, s_t, Fraction(5, 4))
            x_tot = Fraction(x, 1) + frac_div(l_val, s_b)
            y_tot = Fraction(y, 1) + l_val * s_a
            self.assertEqual(frac_div(y_tot, x_tot), s_t * s_t)


class TestZeroCustodyWithdrawalRefusal(unittest.TestCase):
    """Verify creator, admin, and arbitrary actors have zero LP custody or withdrawal rights."""

    def test_all_five_custody_vectors_refused_with_zero_mutation(self) -> None:
        audit = run_zero_custody_audit()
        self.assertTrue(audit["all_custody_attempts_refused"])
        self.assertTrue(audit["state_unchanged"])
        self.assertIsNone(audit["lp_withdrawal_authority"])
        self.assertEqual(len(audit["attempts"]), 5)
        self.assertTrue(audit["conservation"]["all_ok"])
        _assert_no_floats_in_json_tree(audit)

    def test_non_creator_and_admin_callers_equally_refused(self) -> None:
        vault = ZeroCustodyPolVault(pool_id="custody_hardened", creator_authority="founder_key")
        vault.swap("quote_to_base", 20 * COIN)
        before_reserves = (vault.reserve_base, vault.reserve_quote, vault.fee_escrow_quote)

        for caller in ("founder_key", "protocol_admin", "multisig_root", vault.pda_authority):
            with self.assertRaises(CustodyViolationError):
                vault.attempt_withdraw_lp(caller, 1)
            with self.assertRaises(CustodyViolationError):
                vault.attempt_close_position(caller)
            with self.assertRaises(CustodyViolationError):
                vault.attempt_claim_fees_to_wallet(caller, "attacker_wallet")
            with self.assertRaises(CustodyViolationError):
                vault.attempt_transfer_pda_authority(caller, "attacker_key")
            with self.assertRaises(CustodyViolationError):
                vault.attempt_force_recenter_spot(caller, Fraction(75, 1))

        self.assertEqual((vault.reserve_base, vault.reserve_quote, vault.fee_escrow_quote), before_reserves)
        self.assertEqual(vault.creator_withdrawn_base, 0)
        self.assertEqual(vault.creator_withdrawn_quote, 0)
        self.assertEqual(len(vault.custody_refusals), 20)
        self.assertTrue(vault.verify_conservation()["all_ok"])


class TestExact6040CrankAccountingConservation(unittest.TestCase):
    """Verify exact 60/40 split, dust carry, buyback-and-burn, LP growth, and zero drift."""

    def test_exact_60_40_split_dust_carry_and_liquidity_compounding(self) -> None:
        vault = ZeroCustodyPolVault(
            pool_id="crank_accounting",
            initial_base=10 * COIN,
            initial_quote=1_000 * COIN,
            fee_bps=100,  # 1.00%
        )
        # Swap both directions with odd sizes to produce non-multiple-of-5 fee escrow amounts
        s1 = vault.swap("base_to_quote", 1_000_003, trader="alice")  # fee = ceil(10000.03) = 10001 -> carry 1
        s2 = vault.swap("quote_to_base", 50_000_017, trader="bob")  # fee = ceil(500000.17) = 500001 -> carry 1
        self.assertTrue(s1.k_non_decreasing)
        self.assertTrue(s2.k_non_decreasing)
        self.assertEqual(vault.fee_escrow_base % 5, 1)
        self.assertEqual(vault.fee_escrow_quote % 5, 1)

        # Permissionless crank by arbitrary caller
        c1 = vault.crank_60_40(caller="random_public_cranker_99")
        self.assertTrue(c1.conservation_ok)
        self.assertTrue(c1.base_split_exact_60_40)
        self.assertTrue(c1.quote_split_exact_60_40)
        self.assertFalse(c1.quote_crank_deferred)

        # Verify exact 3/5 burn and 2/5 compound ratios with zero rounding bias
        self.assertEqual(Fraction(c1.burn_base_direct, c1.burn_base_direct + c1.compound_base), BURN_RATIO)
        self.assertEqual(Fraction(c1.compound_base, c1.burn_base_direct + c1.compound_base), COMPOUND_RATIO)
        self.assertEqual(Fraction(c1.buyback_quote, c1.buyback_quote + c1.compound_quote), BURN_RATIO)
        self.assertEqual(Fraction(c1.compound_quote, c1.buyback_quote + c1.compound_quote), COMPOUND_RATIO)

        # Dust carried cleanly in escrow (not lost!)
        self.assertEqual(c1.carry_base, 1)
        self.assertEqual(c1.carry_quote, 1)
        self.assertEqual(vault.fee_escrow_base, 1)
        self.assertEqual(vault.fee_escrow_quote, 1)

        # Supply permanently burned & locked LP depth strictly grew
        self.assertGreater(c1.burned_base_from_buyback, 0)
        self.assertEqual(c1.total_base_burned, c1.burn_base_direct + c1.burned_base_from_buyback)
        self.assertEqual(vault.circulating_base_supply + vault.burned_base_total, vault.initial_total_supply)
        self.assertGreater(c1.liquidity_after, c1.liquidity_before)

        # Second small swap whose fee brings carried dust across next 5-unit boundary
        vault.swap("base_to_quote", 400, trader="carol")  # fee = 4 -> 1 + 4 = 5 -> exact 3 burn + 2 compound, 0 carry!
        c2 = vault.crank_60_40(caller="another_keeper")
        self.assertEqual(c2.burn_base_direct, 3)
        self.assertEqual(c2.compound_base, 2)
        self.assertEqual(c2.carry_base, 0)
        self.assertTrue(c2.conservation_ok)

        cons = vault.verify_conservation()
        self.assertTrue(cons["all_ok"])
        self.assertEqual(cons["base_drift"], 0)
        self.assertEqual(cons["quote_drift"], 0)
        _assert_no_floats_in_json_tree(c1.to_dict())

    def test_sub_unit_quote_buyback_dust_deferred_cleanly(self) -> None:
        # At P=100 quote per base, 3 quote units cannot buy 1 base unit -> deferred cleanly in escrow
        vault = ZeroCustodyPolVault(pool_id="dust_defer", fee_bps=100)
        vault.swap("quote_to_base", 500, trader="tiny")  # fee = 5 quote -> 3 buyback < 100 needed for 1 base
        c = vault.crank_60_40(caller="keeper")
        self.assertTrue(c.quote_crank_deferred)
        self.assertEqual(c.buyback_quote, 0)
        self.assertEqual(c.compound_quote, 0)
        self.assertEqual(vault.fee_escrow_quote, 5)
        self.assertTrue(vault.verify_conservation()["all_ok"])

    def test_range_edge_clamping_and_partial_flag(self) -> None:
        vault = ZeroCustodyPolVault(pool_id="range_edge", initial_base=10_000, initial_quote=1_000_000, fee_bps=30)
        # Massive sell exceeding range boundary raises InsufficientLiquidityError when allow_partial=False
        with self.assertRaises(InsufficientLiquidityError):
            vault.swap("base_to_quote", 10_000_000, allow_partial=False)

        # With allow_partial=True, drains real quote reserve cleanly and refunds excess base
        rec = vault.swap("base_to_quote", 10_000_000, allow_partial=True)
        self.assertTrue(rec.hit_range_edge)
        self.assertEqual(vault.reserve_quote, 0)
        self.assertEqual(rec.consumed_in + rec.refund_in, 10_000_000)
        self.assertGreater(rec.refund_in, 0)
        self.assertTrue(vault.verify_conservation()["all_ok"])


class TestTwap16FlashLoanGuard(unittest.TestCase):
    """Verify 16-slot TWAP oracle blocks same-slot & single-slot flash-loan attacks."""

    def test_oracle_rejects_underfilled_history_and_same_slot_stuffing(self) -> None:
        vault = ZeroCustodyPolVault(
            pool_id="underfilled_twap",
            seed_twap_slots=15,  # 1 slot short of 16!
        )
        self.assertIsNone(vault.oracle.twap())
        with self.assertRaises(FlashLoanGuardError):
            vault.recenter_position(caller="keeper", raise_on_block=True)

        # Attacker cannot write two observations into the same slot to fake 16 slots
        oracle = TwapOracle16(window_slots=16)
        oracle.record_slot_close(10, Fraction(100, 1))
        with self.assertRaises(ValidationError):
            oracle.record_slot_close(10, Fraction(50, 1))
        with self.assertRaises(ValidationError):
            oracle.record_slot_close(9, Fraction(50, 1))

    def test_flash_loan_same_slot_and_single_slot_blocked_vs_unguarded_drained(self) -> None:
        report = run_flash_loan_attack_stress(fee_bps=30, band_ratio_bps=12_500)
        self.assertEqual(report["regime_verdict"], "FLASH_LOAN_ATTACK_BLOCKED")
        self.assertTrue(report["guard_effective"])
        self.assertGreater(report["exploit_prevented_quote"], 0)

        # 1. Atomic same-slot flash loan blocked
        same = report["guarded_same_slot"]
        self.assertTrue(same["recenter_blocked"])
        self.assertFalse(same["recenter_executed"])
        self.assertEqual(same["guard_reason"], "INTRA_SLOT_MANIPULATION_DETECTED")
        self.assertFalse(same["attacker_profitable"])
        self.assertLess(same["attacker_net_quote_profit"], 0)
        self.assertGreater(same["pda_pnl_vs_initial_bps"], 0)
        self.assertTrue(same["pda_protected"])
        self.assertTrue(same["conservation"]["all_ok"])

        # 2. 1-slot closing spike blocked by 16-slot TWAP divergence check
        one = report["guarded_single_slot_spike"]
        self.assertTrue(one["recenter_blocked"])
        self.assertFalse(one["recenter_executed"])
        self.assertEqual(one["guard_reason"], "SPOT_TWAP_DIVERGENCE_EXCEEDED")
        self.assertEqual(one["intra_slot_jump_bps"], 0)
        self.assertGreater(one["spot_twap_divergence_bps"], 3_000)
        self.assertFalse(one["attacker_profitable"])
        self.assertTrue(one["pda_protected"])
        self.assertTrue(one["conservation"]["all_ok"])

        # 3. Unguarded naive spot-recenter baseline gets drained in a single slot!
        ung = report["unguarded_spot_baseline"]
        self.assertFalse(ung["recenter_blocked"])
        self.assertTrue(ung["recenter_executed"])
        self.assertTrue(ung["attacker_profitable"])
        self.assertGreater(ung["attacker_net_quote_profit"], 0)
        self.assertLess(ung["pda_pnl_vs_initial_bps"], 0)
        self.assertTrue(ung["conservation"]["all_ok"])
        _assert_no_floats_in_json_tree(report)

    def test_legitimate_16_slot_sustained_repricing_recenter_and_cooldown(self) -> None:
        res = run_sustained_recenter_stress(shift_bps=2_000)
        self.assertTrue(res["early_attempt_blocked"])
        self.assertEqual(res["early_block_reason"], "INTRA_SLOT_MANIPULATION_DETECTED")
        self.assertTrue(res["sustained_attempt_executed"])
        self.assertEqual(res["sustained_reason"], "TWAP16_GUARD_PASSED")
        self.assertEqual(res["spot_continuity_diff_bps"], 0)
        self.assertTrue(res["conservation"]["all_ok"])

        # Verify cooldown blocks immediate repeat recenter
        vault = ZeroCustodyPolVault(pool_id="cooldown_test", fee_bps=30)
        p_new = vault.initial_price * Fraction(12_000, 10_000)
        for _ in range(17):
            vault.arbitrage_to_external_price(p_new)
            vault.advance_slot()
        r1 = vault.recenter_position(caller="k1")
        self.assertTrue(r1.executed)
        r2 = vault.recenter_position(caller="k2")
        self.assertTrue(r2.blocked)
        self.assertEqual(r2.guard_decision.reason, "RECENTER_COOLDOWN_ACTIVE")


class TestHonestRegimesAndCascadesLeanBound(unittest.TestCase):
    """Verify exact `cascades-lean` `|u_a - u_b| > 8f` flip and honest chop vs trending stress tests."""

    def test_cascades_lean_exact_8f_boundary_flip(self) -> None:
        # fee = 100 bps -> 8f = 800 bps
        b_zero = evaluate_cascades_lvr_bound(0, 0, 100)
        self.assertEqual(b_zero["regime"], "ZERO_SHOCK")
        self.assertFalse(b_zero["lvr_exceeds_burn_8f"])

        b_below = evaluate_cascades_lvr_bound(799, 0, 100)
        self.assertEqual(b_below["regime"], "WITHIN_FEE_ENVELOPE")
        self.assertFalse(b_below["lvr_exceeds_burn_8f"])
        self.assertGreater(b_below["net_full_fee_minus_lvr"]["num"], 0)

        b_exact = evaluate_cascades_lvr_bound(800, 0, 100)
        self.assertEqual(b_exact["regime"], "BREAK_EVEN_BOUNDARY")
        self.assertFalse(b_exact["lvr_exceeds_burn_8f"])
        self.assertEqual(b_exact["net_full_fee_minus_lvr"]["num"], 0)
        # Note: 60%-burn alone already loses at 800 bps (> 480 bps = 4.8f)!
        self.assertTrue(b_exact["lvr_exceeds_60pct_burn"])
        self.assertLess(b_exact["net_burn_60_minus_lvr"]["num"], 0)

        b_above = evaluate_cascades_lvr_bound(801, 0, 100)
        self.assertEqual(b_above["regime"], "LVR_EXCEEDS_BURN")
        self.assertTrue(b_above["lvr_exceeds_burn_8f"])
        self.assertLess(b_above["net_full_fee_minus_lvr"]["num"], 0)

        # Cross-asset negative differential shock u_a=1000, u_b=4000 -> |u_a - u_b| = 3000 > 800
        b_rel = evaluate_cascades_lvr_bound(1_000, 4_000, 100)
        self.assertEqual(b_rel["abs_relative_shock_bps"], 3_000)
        self.assertTrue(b_rel["lvr_exceeds_burn_8f"])
        self.assertEqual(b_rel["regime"], "LVR_EXCEEDS_BURN")

    def test_mean_reverting_chop_beats_hodl_with_exact_conservation(self) -> None:
        chop = run_mean_reverting_chop_stress(fee_bps=30, chop_amplitude_bps=500, chop_cycles=6)
        self.assertEqual(chop["regime_verdict"], "OUTPERFORMS_HODL_MEAN_REVERSION")
        self.assertGreater(chop["valuation"]["gross_pol_pnl_vs_hodl_bps"], 0)
        self.assertGreater(chop["valuation"]["pda_nav_pnl_vs_hodl_bps"], 0)
        self.assertGreater(chop["burned_base_total"], 0)
        self.assertTrue(chop["liquidity_grew"])
        self.assertTrue(chop["conservation"]["all_ok"])
        _assert_no_floats_in_json_tree(chop)

    def test_permanent_trending_shock_up_and_down_report_honest_lvr_loss(self) -> None:
        # Upward permanent shock (+5000 bps >> 8f = 240 bps)
        up = run_permanent_trending_shock_stress(fee_bps=30, shock_u_a_bps=5_000, shock_u_b_bps=0)
        self.assertEqual(up["regime_verdict"], "LOSS_VS_HODL_LVR_EXCEEDS_BURN")
        self.assertTrue(up["cascades_lean_bound"]["lvr_exceeds_burn_8f"])
        self.assertTrue(up["net_loss_vs_hodl"])
        self.assertTrue(up["pda_loss_vs_hodl"])
        self.assertTrue(up["lvr_exceeds_burn_and_fees"])
        self.assertLess(up["valuation"]["gross_pol_pnl_vs_hodl_bps"], 0)
        self.assertLess(up["valuation"]["pda_nav_pnl_vs_hodl_bps"], 0)
        self.assertGreater(up["valuation"]["implied_lvr_bps"], up["valuation"]["fee_capture_bps"])
        self.assertTrue(up["conservation"]["all_ok"])

        # Downward permanent shock (-4000 bps, |u| = 4000 bps >> 8f = 240 bps)
        down = run_permanent_trending_shock_stress(fee_bps=30, shock_u_a_bps=-4_000, shock_u_b_bps=0)
        self.assertEqual(down["regime_verdict"], "LOSS_VS_HODL_LVR_EXCEEDS_BURN")
        self.assertTrue(down["cascades_lean_bound"]["lvr_exceeds_burn_8f"])
        self.assertTrue(down["net_loss_vs_hodl"])
        self.assertTrue(down["pda_loss_vs_hodl"])
        self.assertTrue(down["lvr_exceeds_burn_and_fees"])
        self.assertLess(down["valuation"]["gross_pol_pnl_vs_hodl_bps"], 0)
        self.assertLess(down["valuation"]["pda_nav_pnl_vs_hodl_bps"], 0)
        self.assertTrue(down["conservation"]["all_ok"])

        _assert_no_floats_in_json_tree(up)
        _assert_no_floats_in_json_tree(down)

    def test_full_stress_suite_determinism_and_honest_disclosure(self) -> None:
        s1 = run_full_stress_suite()
        s2 = run_full_stress_suite()
        self.assertEqual(s1, s2)
        self.assertTrue(s1["all_conserved"])
        self.assertTrue(s1["summary"]["zero_custody_all_refused"])
        self.assertGreater(s1["summary"]["chop_pnl_vs_hodl_bps"], 0)
        self.assertLess(s1["summary"]["trending_shock_pnl_vs_hodl_bps"], 0)
        self.assertEqual(s1["summary"]["trending_shock_verdict"], "LOSS_VS_HODL_LVR_EXCEEDS_BURN")
        self.assertTrue(s1["summary"]["flash_loan_same_slot_blocked"])
        self.assertTrue(s1["summary"]["flash_loan_1slot_blocked"])
        self.assertTrue(s1["summary"]["flash_loan_unguarded_drained"])
        self.assertTrue(s1["summary"]["sustained_16slot_recenter_executed"])
        self.assertEqual(s1["honest_disclosure"], HONEST_DISCLOSURE)
        _assert_no_floats_in_json_tree(s1)


class TestErgoAndQwenMidThoughtAdapter(unittest.TestCase):
    """Verify native Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` execution for `simulate_pol_60_40`."""

    def setUp(self) -> None:
        self.adapter = Pol6040ToolAdapter()

    def test_tool_schema_declares_simulate_pol_60_40(self) -> None:
        names = [t["function"]["name"] for t in POL_TOOLS]
        self.assertEqual(names, ["simulate_pol_60_40"])

    def test_ergo_mode_a_and_inline_mid_thought_execution(self) -> None:
        ergo_trace = (
            "<ctrl1>Let me verify chop vs trending shock and flash-loan guard behavior.\n"
            '<ctrl3>{"name":"simulate_pol_60_40","arguments":{"scenario":"mean_reverting_chop","fee_bps":30}}<ctrl4>\n'
            '<ctrl3>{"name":"simulate_pol_60_40","arguments":{"scenario":"permanent_trending_shock","fee_bps":30,"shock_u_a_bps":5000}}<ctrl4>\n'
            '<ctrl3>{"name":"simulate_pol_60_40","arguments":{"scenario":"flash_loan_attack","fee_bps":30}}<ctrl4>\n'
            "<ctrl2>Reporting exact regime results."
        )

        # Mode A: CodeExecutor<ctrl0>...<ctrl100>
        res_a = self.adapter.handle_ergo_tool_calls(ergo_trace, inline_mid_thought=False)
        self.assertEqual(len(res_a), 3)
        for item in res_a:
            self.assertEqual(item["name"], "simulate_pol_60_40")
            self.assertTrue(item["ergo_response"].startswith("CodeExecutor<ctrl0>"))
            self.assertTrue(item["ergo_response"].endswith("<ctrl100>"))
            payload = item["ergo_response"][len("CodeExecutor<ctrl0>") : -len("<ctrl100>")]
            decoded = json.loads(payload)
            self.assertNotIn("error", decoded)
            self.assertIn("honest_disclosure", decoded)
            _assert_no_floats_in_json_tree(decoded)

        self.assertEqual(res_a[0]["result"]["regime_verdict"], "OUTPERFORMS_HODL_MEAN_REVERSION")
        self.assertEqual(res_a[1]["result"]["regime_verdict"], "LOSS_VS_HODL_LVR_EXCEEDS_BURN")
        self.assertEqual(res_a[2]["result"]["regime_verdict"], "FLASH_LOAN_ATTACK_BLOCKED")

        # Mode B: inline <ctrl5>...<ctrl6>
        traced = self.adapter.execute_mid_thought_trace(ergo_trace, dialect="auto", ergo_inline=True)
        self.assertEqual(traced["dialect"], "ergo")
        self.assertEqual(len(traced["calls"]), 3)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl5>"), 3)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl6>"), 3)

    def test_qwen_xml_and_json_mid_thought_execution(self) -> None:
        qwen_trace = (
            "<think>Evaluate the 8f LVR bound and full POL 60/40 stress suite.\n"
            "<tool_call>\n"
            "<function=simulate_pol_60_40>\n"
            "<parameter=scenario>lvr_bound</parameter>\n"
            "<parameter=shock_u_a_bps>900</parameter>\n"
            "<parameter=shock_u_b_bps>0</parameter>\n"
            "<parameter=fee_bps>100</parameter>\n"
            "</function>\n"
            "</tool_call>\n"
            "<tool_call>\n"
            '{"name":"simulate_pol_60_40","arguments":{"scenario":"all","fee_bps":30}}\n'
            "</tool_call>\n"
            "</think>"
        )

        calls = self.adapter.handle_qwen_tool_calls(qwen_trace)
        self.assertEqual(len(calls), 2)
        self.assertEqual([c["dialect"] for c in calls], ["qwen_xml", "qwen_json"])
        for item in calls:
            self.assertTrue(item["qwen_response"].startswith("<tool_response>\n"))
            self.assertTrue(item["qwen_response"].endswith("\n</tool_response>"))
            inner = item["qwen_response"][len("<tool_response>\n") : -len("\n</tool_response>")]
            decoded = json.loads(inner)
            self.assertNotIn("error", decoded)
            self.assertIn("honest_disclosure", decoded)
            _assert_no_floats_in_json_tree(decoded)

        self.assertTrue(calls[0]["result"]["cascades_lean_bound"]["lvr_exceeds_burn_8f"])
        self.assertTrue(calls[1]["result"]["all_conserved"])

        traced = self.adapter.execute_mid_thought_trace(qwen_trace, dialect="auto")
        self.assertEqual(traced["dialect"], "qwen")
        self.assertEqual(traced["augmented_transcript"].count("<tool_response>"), 2)

    def test_adapter_refuses_floats_and_invalid_inputs(self) -> None:
        r_unknown = self.adapter.execute("unknown_tool", {})
        self.assertIn("error", r_unknown)

        r_float_str = self.adapter.execute("simulate_pol_60_40", {"fee_bps": "30.5"})
        self.assertIn("error", r_float_str)

        # Construct a float value via json.loads so this test file itself stays zero-float in AST
        float_val = json.loads("30.5")
        r_float_obj = self.adapter.execute("simulate_pol_60_40", {"fee_bps": float_val})
        self.assertIn("error", r_float_obj)

        r_bad_scenario = self.adapter.execute("simulate_pol_60_40", {"scenario": "magic_yield"})
        self.assertIn("error", r_bad_scenario)

        r_bad_param = self.adapter.execute("simulate_pol_60_40", {"withdraw_to_creator": 1})
        self.assertIn("error", r_bad_param)

    def test_cli_smoke(self) -> None:
        for argv in (
            ["stress-suite"],
            ["chop", "--fee-bps", "30", "--chop-amp-bps", "500", "--chop-cycles", "3"],
            ["trending-shock", "--fee-bps", "30", "--shock-u-a-bps", "4000"],
            ["flash-loan", "--fee-bps", "30"],
            ["lvr-bound", "--u-a-bps", "801", "--u-b-bps", "0", "--fee-bps", "100"],
            [
                "mid-thought",
                "--text",
                '<ctrl1><ctrl3>{"name":"simulate_pol_60_40","arguments":{"scenario":"zero_custody_audit"}}<ctrl4><ctrl2>',
            ],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                code = main(argv)
            self.assertEqual(code, 0)
            parsed = json.loads(buf.getvalue())
            _assert_no_floats_in_json_tree(parsed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
