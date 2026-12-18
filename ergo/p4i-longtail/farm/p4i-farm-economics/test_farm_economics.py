#!/usr/bin/env python3
"""Comprehensive exact-integer verification suite for `p4i-farm-economics`.

Pure Python stdlib, 100% exact integer / Fraction arithmetic (ZERO float in AST):
  1. Zero-sum settlement conservation (`escrow_in == worker_payout + verifier_payout + burn`),
     fraud slashing with 100% buyer refund, multi-verifier conservative splits, and
     epoch-ledger aggregation (`supply_drift_sats == 0`).
  2. Teacher-forcing (~10x prefill vs decode) verification speedup & verifier-bounty
     equilibrium parity (`f_v*`) vs naive 1x full re-execution.
  3. 4-slot `Inkling-2-Mini-QWork-IQ4` consensus farm + arbitrary N-slot (N=1..32)
     Worker vs Verifier slot allocation optimization and VRAM envelope checks.
  4. Game-theoretic minimum slashable bond exact tightness proofs:
       - `EV_cheat(B) < 0` at `min_bond_negative_abs_ev_sats` and `>= 0` at `B - 1`
       - `EV_cheat(B) < EV_honest` at `min_bond_incentive_compatible_sats` and `>=` at `B - 1`
       - `challenger_bounty(B) > C_verify` at `min_bond_challenger_viable_sats` and `<=` at `B - 1`
  5. Exact breakeven escrow pricing floor tightness, unprofitable regime handling,
     explicit non-claim notice presence, and strict non-integer rejection.
  6. AST zero-float audit (0 floats, 0 `float` refs, 0 `/` true-div ops, 0 forbidden imports),
     9-module crypto-poisoned subprocess run, CLI JSON zero-float verification, and
     strict OPSEC / zero-`__pycache__` hygiene check.
"""
from __future__ import annotations

import ast
from fractions import Fraction
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import farm_economics as fe  # noqa: E402


class TestZeroSumSettlementConservation(unittest.TestCase):
    """Prove exact-integer zero-sum conservation across honest and slashed settlements."""

    def test_honest_settlement_exhaustive_zero_sum_sweep(self) -> None:
        escrows = (0, 1, 2, 7, 13, 97, 997, 1_000, 10_001, 123_457, 999_999_999)
        fee_pairs = (
            (0, 0),
            (1, 0),
            (1_500, 200),
            (1_639, 200),
            (4_900, 200),
            (5_000, 5_000),
            (9_999, 1),
            (0, 10_000),
            (10_000, 0),
        )
        for escrow in escrows:
            for v_bps, b_bps in fee_pairs:
                for k in (1, 2, 3, 5, 7):
                    r = fe.settle_job_zero_sum(
                        escrow,
                        verifier_fee_bps=v_bps,
                        burn_bps=b_bps,
                        verifiers_count=k,
                    )
                    self.assertTrue(r.zero_sum_verified)
                    self.assertEqual(r.supply_drift_sats, 0)
                    self.assertEqual(
                        r.escrow_in_sats,
                        r.worker_payout_sats + r.verifier_payout_sats + r.burn_sats,
                    )
                    self.assertGreaterEqual(r.worker_payout_sats, 0)
                    self.assertGreaterEqual(r.verifier_payout_sats, 0)
                    self.assertGreaterEqual(r.burn_sats, 0)
                    self.assertEqual(len(r.per_verifier_payouts_sats), k)
                    self.assertEqual(sum(r.per_verifier_payouts_sats), r.verifier_payout_sats)
                    self.assertLessEqual(
                        max(r.per_verifier_payouts_sats) - min(r.per_verifier_payouts_sats),
                        1,
                    )

    def test_slash_settlement_100pct_buyer_refund_and_zero_sum(self) -> None:
        for escrow in (0, 1, 1_000, 77_777):
            for bond in (0, 1, 999, 50_000, 1_000_003):
                for s_bps in (1, 2_500, 5_000, 10_000):
                    for cb_bps in (0, 3_333, 5_000, 10_000):
                        for c_cnt in (1, 3):
                            r = fe.settle_slash_zero_sum(
                                escrow,
                                bond,
                                slash_bps=s_bps,
                                challenger_bounty_bps=cb_bps,
                                challengers_count=c_cnt,
                            )
                            self.assertTrue(r.zero_sum_verified)
                            self.assertEqual(r.supply_drift_sats, 0)
                            self.assertEqual(r.buyer_refund_sats, escrow)
                            self.assertEqual(r.worker_payout_sats, 0)
                            self.assertEqual(
                                r.slashed_bond_sats,
                                r.verifier_bounty_sats + r.burn_sats,
                            )
                            self.assertEqual(
                                r.slashed_bond_sats + r.bond_returned_sats,
                                bond,
                            )
                            self.assertEqual(
                                escrow + bond,
                                r.buyer_refund_sats
                                + r.worker_payout_sats
                                + r.verifier_bounty_sats
                                + r.burn_sats
                                + r.bond_returned_sats,
                            )
                            self.assertEqual(sum(r.per_challenger_bounties_sats), r.verifier_bounty_sats)

    def test_epoch_ledger_mixed_conservation(self) -> None:
        honest = [
            fe.settle_job_zero_sum(1_000 + i * 37, verifier_fee_bps=1_467, burn_bps=200, verifiers_count=2)
            for i in range(25)
        ]
        slashed = [
            fe.settle_slash_zero_sum(1_000 + i * 111, 25_000 + i * 73, slash_bps=7_500, challenger_bounty_bps=5_000)
            for i in range(5)
        ]
        summary = fe.aggregate_epoch_ledger(honest, slashed)
        self.assertTrue(summary.zero_sum_verified)
        self.assertEqual(summary.supply_drift_sats, 0)
        self.assertEqual(summary.honest_job_count, 25)
        self.assertEqual(summary.slashed_job_count, 5)
        self.assertEqual(summary.total_inflow_sats, summary.total_outflow_sats)

    def test_rejects_invalid_and_non_integer_inputs(self) -> None:
        with self.assertRaises(ValueError):
            fe.settle_job_zero_sum(1_000, verifier_fee_bps=8_000, burn_bps=2_001)
        with self.assertRaises(ValueError):
            fe.settle_job_zero_sum(-1)
        with self.assertRaises(ValueError):
            fe.require_exact_int(True, "flag")
        with self.assertRaises(ValueError):
            fe.require_exact_int("100", "text")
        with self.assertRaises(ValueError):
            fe.require_exact_int(json.loads("12.5"), "parsed_non_int")


class TestTeacherForcingAndBountyEquilibrium(unittest.TestCase):
    """Verify ~10x prefill teacher-forcing advantage and exact verifier-bounty equilibrium."""

    def test_inkling_and_canonical_10x_prefill_vs_decode_ratios(self) -> None:
        inkling = fe.get_model_preset("Inkling-2-Mini-QWork-IQ4")
        canonical = fe.get_model_preset("Canonical-10x-Reference")
        qwen4b = fe.get_model_preset("Qwen3-4B-Instruct-2507-Qwencoin")

        self.assertGreater(inkling.prefill_to_decode_ratio_exact, Fraction(10, 1))
        self.assertEqual(inkling.prefill_to_decode_ratio_milli, 10_313)
        self.assertEqual(canonical.prefill_to_decode_ratio_exact, Fraction(10, 1))
        self.assertGreater(qwen4b.prefill_to_decode_ratio_exact, Fraction(10, 1))

        # Decode-dominant job approaches full 10x end-to-end speedup
        wl_decode_heavy = fe.JobWorkloadSpec(prompt_tokens=64, output_tokens=1_024, verification_mode="teacher_forcing")
        t_tf = fe.compute_job_timing(canonical, wl_decode_heavy)
        self.assertEqual(t_tf.token_verify_speedup_milli, 10_000)
        self.assertGreater(t_tf.job_verify_speedup_milli, 9_000)
        self.assertGreater(t_tf.verifier_compute_savings_vs_reexec_bps, 8_900)

        # Full re-execution has exactly 1.000x speedup and 0 savings
        wl_reexec = fe.JobWorkloadSpec(prompt_tokens=512, output_tokens=512, verification_mode="full_reexec")
        t_re = fe.compute_job_timing(inkling, wl_reexec)
        self.assertEqual(t_re.worker_total_ms, t_re.verifier_total_ms)
        self.assertEqual(t_re.job_verify_speedup_milli, 1_000)
        self.assertEqual(t_re.verifier_compute_savings_vs_reexec_bps, 0)

        # Bisection spot check clamps cleanly even for 1-token output
        wl_b1 = fe.JobWorkloadSpec(prompt_tokens=128, output_tokens=1, verification_mode="bisection_spot")
        wl_tf1 = fe.JobWorkloadSpec(prompt_tokens=128, output_tokens=1, verification_mode="teacher_forcing")
        t_b1 = fe.compute_job_timing(inkling, wl_b1)
        t_tf1 = fe.compute_job_timing(inkling, wl_tf1)
        self.assertLessEqual(t_b1.verifier_total_ms, t_tf1.verifier_total_ms)

    def test_equilibrium_verifier_fee_drops_dramatically_vs_full_reexec(self) -> None:
        inkling = fe.get_model_preset("Inkling-2-Mini-QWork-IQ4")
        wl_tf = fe.JobWorkloadSpec(prompt_tokens=512, output_tokens=512, verifiers_per_job=1)
        wl_re = fe.JobWorkloadSpec(prompt_tokens=512, output_tokens=512, verification_mode="full_reexec")

        eq_tf = fe.compute_verifier_bounty_equilibrium(inkling, wl_tf, escrow_in_sats=10_000, burn_bps=200)
        eq_re = fe.compute_verifier_bounty_equilibrium(inkling, wl_re, escrow_in_sats=10_000, burn_bps=200)

        # Full re-exec needs 49.00% of escrow (half of 98% net after 2% burn)
        self.assertEqual(eq_re.equilibrium_verifier_fee_bps_rounded, 4_900)
        # Teacher-forcing slashes required verifier share well below 20%
        self.assertLess(eq_tf.equilibrium_verifier_fee_bps_rounded, 1_600)
        self.assertEqual(
            eq_tf.fee_reduction_vs_full_reexec_bps,
            eq_re.equilibrium_verifier_fee_bps_rounded - eq_tf.equilibrium_verifier_fee_bps_rounded,
        )
        self.assertGreater(eq_tf.fee_reduction_vs_full_reexec_bps, 3_300)

        # Verify exact slot-earnings parity at equilibrium (within discretization tolerance)
        self.assertLessEqual(eq_tf.worker_verifier_rate_gap_bps, 20)
        self.assertTrue(eq_tf.settlement_at_equilibrium.zero_sum_verified)

        # Exact algebraic check: (1 - f_b - f_v*) / T_w == f_v* / (k * p * T_v)
        f_v = eq_tf.equilibrium_verifier_fee_exact
        net_bps = Fraction(fe.BPS_SCALE - 200, 1)
        lhs = (net_bps - f_v) * Fraction(1, eq_tf.worker_job_ms)
        rhs = f_v * Fraction(1, eq_tf.verifier_job_ms)
        self.assertEqual(lhs, rhs)


class TestFarmSlotAllocationAndArbitraryN(unittest.TestCase):
    """Verify 4-slot Inkling-2-Mini-QWork-IQ4 farm and arbitrary N-slot scaling."""

    def test_4slot_inkling_teacher_forcing_beats_full_reexec_3w1v_vs_2w2v(self) -> None:
        report_tf = fe.analyze_farm_economics(
            model="Inkling-2-Mini-QWork-IQ4",
            workload=fe.JobWorkloadSpec(prompt_tokens=512, output_tokens=512, verification_mode="teacher_forcing"),
            total_slots=4,
            gpu_vram_budget_mib=80_067,
        )
        report_re = fe.analyze_farm_economics(
            model="Inkling-2-Mini-QWork-IQ4",
            workload=fe.JobWorkloadSpec(prompt_tokens=512, output_tokens=512, verification_mode="full_reexec"),
            total_slots=4,
            gpu_vram_budget_mib=80_067,
        )

        # 4 slots of Inkling-IQ4 fit inside 80,067 MiB (4 * 18,424 = 73,696 MiB)
        self.assertTrue(report_tf.vram_fits)
        self.assertEqual(report_tf.total_vram_required_mib, 73_696)
        self.assertEqual(report_tf.max_feasible_slots_for_vram, 4)

        # Teacher-forcing selects 3W/1V because 1 prefill verifier easily covers 3 workers!
        self.assertEqual(report_tf.recommended_balanced_split.worker_slots, 3)
        self.assertEqual(report_tf.recommended_balanced_split.verifier_slots, 1)
        self.assertTrue(report_tf.recommended_balanced_split.network_self_balancing)
        self.assertGreater(report_tf.recommended_balanced_split.verifier_surplus_passes_per_day, 0)

        # Naive 1x full re-exec is forced down to 2W/2V -> 33% less verified inference output!
        self.assertEqual(report_re.recommended_balanced_split.worker_slots, 2)
        self.assertEqual(report_re.recommended_balanced_split.verifier_slots, 2)
        self.assertEqual(
            report_tf.recommended_balanced_split.balanced_verified_jobs_per_day * 2,
            report_re.recommended_balanced_split.balanced_verified_jobs_per_day * 3,
        )

    def test_arbitrary_n_slot_farms_and_vram_guard(self) -> None:
        prev_balanced = 0
        for n_slots in (1, 2, 4, 8, 12, 32):
            rep = fe.analyze_farm_economics(
                model="Inkling-2-Mini-QWork-IQ4",
                total_slots=n_slots,
                gpu_vram_budget_mib=80_067,
            )
            self.assertEqual(len(rep.allocations), n_slots + 1)
            for a in rep.allocations:
                self.assertEqual(a.worker_slots + a.verifier_slots, n_slots)
            self.assertEqual(rep.vram_fits, n_slots <= 4)
            if n_slots >= 2:
                self.assertGreaterEqual(
                    rep.recommended_balanced_split.balanced_verified_jobs_per_day,
                    prev_balanced,
                )
                prev_balanced = rep.recommended_balanced_split.balanced_verified_jobs_per_day
            self.assertFalse(rep.is_financial_advice)
            self.assertIn("not financial", rep.non_claim_notice.lower())


    def test_probabilistic_audit_preserves_slot_parity_and_bond_sensitivity(self) -> None:
        rep = fe.analyze_farm_economics(
            model="Inkling-2-Mini-QWork-IQ4",
            workload=fe.JobWorkloadSpec(
                prompt_tokens=512,
                output_tokens=512,
                verifiers_per_job=1,
                audit_probability_bps=2_500,
                verification_mode="teacher_forcing",
            ),
            total_slots=4,
            escrow_in_sats=10_000,
        )
        # Under 25% spot-check at equilibrium f_v*, all 5 splits earn nearly identical open gross revenue
        revs = [a.open_market_gross_rev_sats_day for a in rep.allocations]
        spread_bps = ((max(revs) - min(revs)) * fe.BPS_SCALE) // max(revs)
        self.assertLessEqual(spread_bps, 100)

        # Bond sensitivity strictly increases as detection probability drops (100% -> 50% -> 25% -> 10%)
        sens = rep.bond_sensitivity
        self.assertEqual(len(sens), 4)
        for i in range(len(sens) - 1):
            self.assertLessEqual(sens[i].min_bond_strict_floor_sats, sens[i + 1].min_bond_strict_floor_sats)
            self.assertTrue(sens[i].cheating_strictly_negative_at_floor)
        self.assertTrue(sens[-1].cheating_strictly_negative_at_floor)
        self.assertGreater(sens[-1].min_bond_strict_floor_sats, sens[0].min_bond_strict_floor_sats)


class TestMinimumSlashableBondTightness(unittest.TestCase):
    """Prove exact negative cheating EV and +/- 1 sat tightness across attack regimes."""

    def test_exact_tightness_across_detection_slash_bounty_and_concurrent_regimes(self) -> None:
        for p_bps in (500, 1_000, 2_500, 5_000, 7_500, 9_500, 10_000):
            for s_bps in (2_500, 5_000, 10_000):
                for cb_bps in (0, 2_500, 5_000, 8_000):
                    for k_jobs in (1, 4):
                        res = fe.calculate_minimum_slashable_bond(
                            escrow_in_sats=1_000,
                            verifier_fee_bps=1_500,
                            burn_bps=200,
                            honest_compute_cost_sats=120,
                            cheat_compute_cost_sats=10,
                            verifier_compute_cost_sats=15,
                            external_bribe_gain_sats=250,
                            detection_probability_bps=p_bps,
                            slash_bps=s_bps,
                            challenger_bounty_bps=cb_bps,
                            concurrent_jobs_at_risk=k_jobs,
                            safety_margin_bps=15_000,
                        )
                        # 1. Tightness of min_bond_negative_abs_ev_sats (EV_cheat < 0)
                        b_abs = res.min_bond_negative_abs_ev_sats
                        ev_at_abs = fe.evaluate_cheating_ev_exact(
                            b_abs,
                            worker_payout_sats=res.worker_payout_sats,
                            cheat_compute_cost_sats=res.cheat_compute_cost_sats,
                            detection_probability_bps=p_bps,
                            slash_bps=s_bps,
                            external_bribe_gain_sats=res.external_bribe_gain_sats,
                            concurrent_jobs_at_risk=k_jobs,
                        )
                        self.assertLess(ev_at_abs, 0)
                        if b_abs > 0:
                            ev_below_abs = fe.evaluate_cheating_ev_exact(
                                b_abs - 1,
                                worker_payout_sats=res.worker_payout_sats,
                                cheat_compute_cost_sats=res.cheat_compute_cost_sats,
                                detection_probability_bps=p_bps,
                                slash_bps=s_bps,
                                external_bribe_gain_sats=res.external_bribe_gain_sats,
                                concurrent_jobs_at_risk=k_jobs,
                            )
                            self.assertGreaterEqual(ev_below_abs, 0)

                        # 2. Tightness of min_bond_incentive_compatible_sats (EV_cheat < EV_honest)
                        b_ic = res.min_bond_incentive_compatible_sats
                        ev_at_ic = fe.evaluate_cheating_ev_exact(
                            b_ic,
                            worker_payout_sats=res.worker_payout_sats,
                            cheat_compute_cost_sats=res.cheat_compute_cost_sats,
                            detection_probability_bps=p_bps,
                            slash_bps=s_bps,
                            external_bribe_gain_sats=res.external_bribe_gain_sats,
                            concurrent_jobs_at_risk=k_jobs,
                        )
                        self.assertLess(ev_at_ic, res.honest_ev_exact)
                        if b_ic > 0:
                            ev_below_ic = fe.evaluate_cheating_ev_exact(
                                b_ic - 1,
                                worker_payout_sats=res.worker_payout_sats,
                                cheat_compute_cost_sats=res.cheat_compute_cost_sats,
                                detection_probability_bps=p_bps,
                                slash_bps=s_bps,
                                external_bribe_gain_sats=res.external_bribe_gain_sats,
                                concurrent_jobs_at_risk=k_jobs,
                            )
                            self.assertGreaterEqual(ev_below_ic, res.honest_ev_exact)

                        # 3. Tightness of min_bond_challenger_viable_sats (bounty > C_verify)
                        if cb_bps > 0:
                            b_ch = res.min_bond_challenger_viable_sats
                            bounty_at = fe.bps_mul_floor(fe.bps_mul_floor(b_ch, s_bps), cb_bps)
                            self.assertGreater(bounty_at, res.verifier_compute_cost_sats)
                            if b_ch > 0:
                                bounty_below = fe.bps_mul_floor(
                                    fe.bps_mul_floor(b_ch - 1, s_bps),
                                    cb_bps,
                                )
                                self.assertLessEqual(bounty_below, res.verifier_compute_cost_sats)

                        # 4. Strict floor & recommended guarantees
                        self.assertTrue(res.cheating_strictly_negative_at_floor)
                        self.assertTrue(res.honest_strictly_dominates_at_floor)
                        self.assertLess(res.cheat_ev_at_recommended_exact, 0)
                        self.assertGreaterEqual(res.recommended_bond_sats, res.min_bond_strict_floor_sats)

    def test_bond_monotonicity_with_detection_and_concurrency(self) -> None:
        high_detect = fe.calculate_minimum_slashable_bond(1_000, detection_probability_bps=8_000)
        low_detect = fe.calculate_minimum_slashable_bond(1_000, detection_probability_bps=1_000)
        self.assertGreater(low_detect.min_bond_negative_abs_ev_sats, high_detect.min_bond_negative_abs_ev_sats)

        single_job = fe.calculate_minimum_slashable_bond(1_000, detection_probability_bps=2_500, concurrent_jobs_at_risk=1)
        quad_job = fe.calculate_minimum_slashable_bond(1_000, detection_probability_bps=2_500, concurrent_jobs_at_risk=4)
        self.assertGreater(quad_job.min_bond_negative_abs_ev_sats, single_job.min_bond_negative_abs_ev_sats)


class TestBreakevenAndUnprofitableRegimes(unittest.TestCase):
    """Verify exact breakeven escrow tightness and candid unprofitable reporting."""

    def test_breakeven_escrow_is_exact_tight_threshold(self) -> None:
        for opex in (0, 1, 7_777, 50_000, 1_234_567):
            e_star = fe.find_min_breakeven_escrow_sats(
                daily_opex_sats=opex,
                worker_jobs_day=5_130,
                verifier_passes_day=5_130,
                verifier_fee_bps=1_467,
                burn_bps=200,
                verifiers_per_job=1,
            )
            self.assertIsNotNone(e_star)
            assert e_star is not None
            rev_at = fe._daily_gross_for_escrow(
                e_star,
                worker_jobs_day=5_130,
                verifier_passes_day=5_130,
                verifier_fee_bps=1_467,
                burn_bps=200,
                verifiers_per_job=1,
            )
            self.assertGreaterEqual(rev_at, opex)
            if e_star > 0:
                rev_below = fe._daily_gross_for_escrow(
                    e_star - 1,
                    worker_jobs_day=5_130,
                    verifier_passes_day=5_130,
                    verifier_fee_bps=1_467,
                    burn_bps=200,
                    verifiers_per_job=1,
                )
                self.assertLess(rev_below, opex)

    def test_unprofitable_regime_reports_none_payback_cleanly(self) -> None:
        rep = fe.analyze_farm_economics(
            escrow_in_sats=5,
            daily_opex_sats=500_000,
            hardware_capex_sats=10_000_000,
        )
        rec = rep.recommended_balanced_split
        self.assertLess(rec.balanced_net_margin_sats_day, 0)
        self.assertIsNone(rec.modeled_balanced_payback_days)
        self.assertEqual(rec.balanced_margin_status, "UNPROFITABLE_AT_MODELED_INPUTS")


class TestASTZeroFloatCLIAndHygiene(unittest.TestCase):
    """Enforce zero-float AST purity, zero crypto-module deps, CLI JSON, and OPSEC."""

    def test_ast_zero_float_purity_across_all_python_files(self) -> None:
        py_files = sorted(HERE.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 2)
        forbidden_modules = {
            "math",
            "cmath",
            "statistics",
            "decimal",
            "numpy",
            "scipy",
            "hashlib",
            "hmac",
        }
        for py_path in py_files:
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant):
                    self.assertNotEqual(
                        type(node.value).__name__,
                        "float",
                        f"Float literal in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, ast.Name):
                    self.assertNotEqual(
                        node.id,
                        "float",
                        f"Identifier 'float' in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
                    self.fail(
                        f"True division operator '/' in {py_path.name}:{getattr(node, 'lineno', '?')}"
                    )
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {top} in {py_path.name}")
                if isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden from-import {top} in {py_path.name}")

    def test_poisoned_9_crypto_modules_subprocess(self) -> None:
        code = (
            "import sys; "
            "mods = ('hashlib','_hashlib','_sha256','_sha512','_sha3','_blake2','_md5','_sha1','hmac'); "
            "[sys.modules.__setitem__(m, None) for m in mods]; "
            "import farm_economics as fe; "
            "rep = fe.analyze_farm_economics(total_slots=4); "
            "assert rep.settlement.supply_drift_sats == 0; "
            "assert rep.recommended_balanced_split.worker_slots == 3; "
            "assert rep.bond_equilibrium.cheating_strictly_negative_at_floor is True; "
            "print('POISONED_STDLIB_OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("POISONED_STDLIB_OK", proc.stdout)

    def test_cli_json_has_zero_floats_and_text_has_non_claim_notice(self) -> None:
        script = str(HERE.joinpath("farm_economics.py"))
        proc_json = subprocess.run(
            [sys.executable, "-B", script, "--slots", "4", "--model", "Inkling-2-Mini-QWork-IQ4", "--json"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_json.returncode, 0, msg=proc_json.stderr)

        def _reject_float(token: str) -> Any:
            raise AssertionError(f"Unexpected JSON float token emitted: {token}")

        parsed = json.loads(proc_json.stdout, parse_float=_reject_float)
        self.assertFalse(parsed["is_financial_advice"])
        self.assertEqual(parsed["settlement"]["supply_drift_sats"], 0)
        self.assertEqual(parsed["recommended_balanced_split"]["worker_slots"], 3)
        self.assertEqual(parsed["recommended_balanced_split"]["verifier_slots"], 1)

        proc_txt = subprocess.run(
            [sys.executable, "-B", script, "--slots", "4"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_txt.returncode, 0, msg=proc_txt.stderr)
        self.assertIn("NOTICE:", proc_txt.stdout)
        self.assertIn("drift=0", proc_txt.stdout)

    def test_opsec_zero_pycache_and_no_local_paths_or_secrets(self) -> None:
        caches = list(HERE.rglob("__pycache__"))
        pycs = list(HERE.rglob("*.pyc"))
        self.assertEqual(caches, [], f"Unexpected __pycache__: {caches}")
        self.assertEqual(pycs, [], f"Unexpected .pyc files: {pycs}")

        # Construct regex fragments dynamically so this test contains no literal path strings
        local_path_patterns = (
            re.compile(r"[A-Za-z]:" + r"\\" + "Us" + "ers" + r"\\"),
            re.compile(r"[A-Za-z]:/" + "Us" + "ers/"),
            re.compile("/" + "Us" + "ers/"),
            re.compile("/" + "ho" + "me/"),
        )
        secret_patterns = (
            re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        )
        for path in sorted(HERE.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pat in local_path_patterns:
                self.assertIsNone(pat.search(text), f"Local path leaked in {path.name}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(text), f"Secret-like token leaked in {path.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
