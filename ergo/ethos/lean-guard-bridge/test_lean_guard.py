#!/usr/bin/env python3
"""Comprehensive verification suite for `lean_conservation_guard.py`.

Covers:
  1. Closed-system zero-sum conservation (`no_strictly_positive_closed_system`)
  2. Reserve & NAV conservation (`(S_0 - B_sh) * NAV == R_0`, including exact rationals)
  3. Harmonic saturation unique peak at `s = 1/2` (`5000 bps`) & collapse as `s -> 1`
  4. Permanent-shock LVR vs burn boundary flip at `8f` vs `8f + 1`
  5. Multi-period regime trichotomy (strictly descriptive: mean-reverting, trending, random-walk)
  6. Optimal triangular arbitrage (`q = D*r/3`) and conserved surplus ceiling (`D*eps^2/2`)
  7. Anti-hype claim refusal & mandatory plain-English honesty / failure-boundary summaries
  8. Native Amazon Ergo (`<ctrl3>..<ctrl4>`) & Qwen/Inkling (`<tool_call>`) mid-thought execution
  9. CLI subcommands, zero-float AST audit, `hashlib`-free import purity, and OPSEC/path hygiene
"""
from __future__ import annotations

import ast
import io
import json
import re
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from fractions import Fraction
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lean_conservation_guard as lcg  # noqa: E402


class TestLaw1ZeroSumClosedSystem(unittest.TestCase):
    def test_exact_conservation_mapping_with_burned_fees(self) -> None:
        rep = lcg.verify_zero_sum_closed_system(
            {"alice": 100_000_000, "bob": 200_000_000, "pool": 700_000_000},
            {"alice": 125_000_000, "bob": 170_000_000, "pool": 704_000_000},
            fees_burned=1_000_000,
        )
        self.assertTrue(rep.conserved)
        self.assertEqual(rep.status, "CONSERVED")
        self.assertEqual(rep.total_before, 1_000_000_000)
        self.assertEqual(rep.total_after, 999_000_000)
        self.assertEqual(rep.net_discrepancy, 0)
        self.assertFalse(rep.all_strictly_positive)
        self.assertEqual(rep.strict_winners, 2)
        self.assertEqual(rep.strict_losers, 1)
        self.assertEqual(rep.total_gains + rep.fees_burned, rep.total_losses)

    def test_exact_conservation_sequence_and_zero_burn(self) -> None:
        rep = lcg.verify_zero_sum_closed_system([500, 300, 200], [400, 450, 150], 0)
        self.assertTrue(rep.conserved)
        self.assertEqual(rep.net_discrepancy, 0)
        self.assertEqual(rep.total_gains, 150)
        self.assertEqual(rep.total_losses, 150)

    def test_detects_value_conjured_and_all_positive_violation(self) -> None:
        rep = lcg.verify_zero_sum_closed_system(
            {"alice": 1_000, "bob": 1_000},
            {"alice": 1_100, "bob": 1_050},
            fees_burned=0,
        )
        self.assertFalse(rep.conserved)
        self.assertEqual(rep.status, "VIOLATION_VALUE_CONJURED")
        self.assertEqual(rep.net_discrepancy, 150)
        self.assertTrue(rep.all_strictly_positive)
        self.assertIn("no_strictly_positive_closed_system", rep.honesty_summary)

    def test_detects_unaccounted_leak(self) -> None:
        rep = lcg.verify_zero_sum_closed_system(
            {"alice": 1_000, "bob": 1_000},
            {"alice": 900, "bob": 1_000},
            fees_burned=50,
        )
        self.assertFalse(rep.conserved)
        self.assertEqual(rep.status, "VIOLATION_UNACCOUNTED_LEAK")
        self.assertEqual(rep.net_discrepancy, -50)

    def test_rejects_float_bool_and_negative_inputs(self) -> None:
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_zero_sum_closed_system({"a": 100.0}, {"a": 100}, 0)  # type: ignore[dict-item]
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_zero_sum_closed_system({"a": True}, {"a": 1}, 0)
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_zero_sum_closed_system({"a": 100}, {"a": 100}, -1)
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_zero_sum_closed_system({"a": -5}, {"a": 0}, 0)


class TestLaw2ReserveConservation(unittest.TestCase):
    def test_exact_rational_conservation_non_terminating_decimals(self) -> None:
        # (10^18 + 1 - 1) * (1 / 3) == (10^18 / 3) would drift in IEEE-754 float64!
        supply0 = 3 * (10 ** 18) + 7
        burned = 7
        reserve0 = 10 ** 18 + 1
        # Remaining supply = 3 * 10^18 -> exact NAV = (10^18 + 1) / (3 * 10^18)
        rep = lcg.verify_reserve_conservation(supply0, burned, reserve0, 3 * (10 ** 18), reserve0)
        self.assertTrue(rep.conserved)
        self.assertEqual(rep.status, "CONSERVED")
        self.assertEqual(rep.reserve_discrepancy, Fraction(0, 1))
        self.assertEqual(rep.nav_discrepancy, Fraction(0, 1))
        self.assertEqual(rep.remaining_supply, 3 * (10 ** 18))

    def test_burn_uplift_conserves_total_reserve(self) -> None:
        # S_0 = 1_000, B_sh = 250 -> remaining = 750; R_0 = 1_500 -> exact NAV = 2/1
        rep = lcg.verify_reserve_conservation(1_000, 250, 2, 1, 1_500)
        self.assertTrue(rep.conserved)
        self.assertEqual(rep.initial_nav, Fraction(3, 2))
        self.assertEqual(rep.exact_nav, Fraction(2, 1))
        self.assertEqual(rep.nav_uplift_factor, Fraction(4, 3))
        self.assertEqual(rep.implied_reserve, Fraction(1_500, 1))

    def test_detects_overclaimed_and_underclaimed_nav(self) -> None:
        over = lcg.verify_reserve_conservation(1_000, 200, 10_001, 8_000, 1_000)
        self.assertFalse(over.conserved)
        self.assertEqual(over.status, "VIOLATION_OVERCLAIMED_NAV")
        self.assertGreater(over.reserve_discrepancy, 0)
        self.assertEqual(over.exact_nav, Fraction(5, 4))

        under = lcg.verify_reserve_conservation(1_000, 200, 9_999, 8_000, 1_000)
        self.assertFalse(under.conserved)
        self.assertEqual(under.status, "VIOLATION_UNDERCLAIMED_NAV")
        self.assertLess(under.reserve_discrepancy, 0)

    def test_full_burn_with_nonzero_reserve_violates(self) -> None:
        rep = lcg.verify_reserve_conservation(1_000, 1_000, 1, 1, 500)
        self.assertFalse(rep.conserved)
        self.assertEqual(rep.status, "VIOLATION_ZERO_REMAINING_SUPPLY")
        self.assertIsNone(rep.exact_nav)

    def test_domain_validation(self) -> None:
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_reserve_conservation(1_000, 1_001, 1, 1, 1_000)
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_reserve_conservation(1_000, 0, 1, 0, 1_000)
        with self.assertRaises(lcg.ValidationError):
            lcg.verify_reserve_conservation(0, 0, 1, 1, 0)


class TestLaw3HarmonicSaturation(unittest.TestCase):
    def test_exhaustive_unique_peak_at_half_and_symmetry(self) -> None:
        w = 400_000_000
        peak = lcg.evaluate_harmonic_saturation(5_000, w)
        self.assertTrue(peak.is_unique_peak)
        self.assertFalse(peak.is_collapsed)
        self.assertEqual(peak.regime, "OPTIMAL_PEAK")
        self.assertEqual(peak.effective_depth, Fraction(w, 4))
        self.assertEqual(peak.peak_deficit, Fraction(0, 1))
        self.assertEqual(peak.efficiency_ratio, Fraction(1, 1))
        self.assertGreater(peak.effective_depth, peak.left_neighbor_depth)
        self.assertGreater(peak.effective_depth, peak.right_neighbor_depth)

        # Exhaustive check across all 10,001 discrete basis-point shares:
        prev_d = Fraction(-1, 1)
        for bps in range(0, 5_001):
            r = lcg.evaluate_harmonic_saturation(bps, w)
            self.assertTrue(r.algebraic_identity_verified)
            self.assertEqual(r.effective_depth + r.peak_deficit, r.peak_depth)
            self.assertGreater(r.effective_depth, prev_d)
            if bps != 5_000:
                self.assertFalse(r.is_unique_peak)
                self.assertLess(r.effective_depth, peak.effective_depth)
            prev_d = r.effective_depth

            # Exact symmetry D_eff(s) == D_eff(1 - s)
            mirror = lcg.evaluate_harmonic_saturation(10_000 - bps, w)
            self.assertEqual(r.effective_depth, mirror.effective_depth)
            self.assertEqual(r.efficiency_ratio, mirror.efficiency_ratio)

    def test_collapse_to_zero_as_s_approaches_one(self) -> None:
        w = 100_000_000
        shares = [5_000, 7_500, 9_000, 9_500, 9_900, 9_999, 10_000]
        depths = [lcg.evaluate_harmonic_saturation(s, w).effective_depth for s in shares]
        for d_hi, d_lo in zip(depths, depths[1:]):
            self.assertGreater(d_hi, d_lo)

        monopoly = lcg.evaluate_harmonic_saturation(10_000, w)
        self.assertTrue(monopoly.is_collapsed)
        self.assertEqual(monopoly.effective_depth, Fraction(0, 1))
        self.assertEqual(monopoly.regime, "COLLAPSED_MONOPOLY_SATURATION")

        zero_sov = lcg.evaluate_harmonic_saturation(0, w)
        self.assertTrue(zero_sov.is_collapsed)
        self.assertEqual(zero_sov.effective_depth, Fraction(0, 1))
        self.assertEqual(zero_sov.regime, "COLLAPSED_ZERO_SOVEREIGN")

    def test_bounds_validation(self) -> None:
        with self.assertRaises(lcg.ValidationError):
            lcg.evaluate_harmonic_saturation(-1, 100)
        with self.assertRaises(lcg.ValidationError):
            lcg.evaluate_harmonic_saturation(10_001, 100)
        with self.assertRaises(lcg.ValidationError):
            lcg.evaluate_harmonic_saturation(5_000, -1)


class TestLaw4LvrVsBurnBoundary(unittest.TestCase):
    def test_exact_boundary_flip_at_8f_vs_8f_plus_1(self) -> None:
        for fee_bps in (1, 5, 10, 30, 100, 300, 1_000):
            thresh = 8 * fee_bps

            below = lcg.evaluate_lvr_vs_burn_regime(thresh - 1, 0, fee_bps)
            self.assertFalse(below.lvr_exceeds_burn)
            self.assertEqual(below.regime, "BURN_COVERS_LVR")
            self.assertGreater(below.net_burn_minus_lvr, 0)
            self.assertEqual(below.margin_to_boundary_bps, 1)
            self.assertNotIn("LVR_EXCEEDS_BURN", below.flags)

            at_edge = lcg.evaluate_lvr_vs_burn_regime(thresh, 0, fee_bps)
            self.assertFalse(at_edge.lvr_exceeds_burn)
            self.assertEqual(at_edge.regime, "BOUNDARY_BREAK_EVEN")
            self.assertEqual(at_edge.net_burn_minus_lvr, Fraction(0, 1))
            self.assertEqual(at_edge.margin_to_boundary_bps, 0)
            self.assertNotIn("LVR_EXCEEDS_BURN", at_edge.flags)

            above = lcg.evaluate_lvr_vs_burn_regime(thresh + 1, 0, fee_bps)
            self.assertTrue(above.lvr_exceeds_burn)
            self.assertEqual(above.regime, "LVR_EXCEEDS_BURN")
            self.assertLess(above.net_burn_minus_lvr, 0)
            self.assertEqual(above.margin_to_boundary_bps, -1)
            self.assertIn("LVR_EXCEEDS_BURN", above.flags)

    def test_signed_opposing_shocks_comoving_shocks_and_zero_fee(self) -> None:
        # Opposite shocks: |-120 - 121| = 241 > 8 * 30 = 240 -> LVR_EXCEEDS_BURN
        opp = lcg.evaluate_lvr_vs_burn_regime(-120, 121, 30)
        self.assertTrue(opp.lvr_exceeds_burn)
        self.assertEqual(opp.relative_shock_bps, 241)

        # Co-moving shocks: |5000 - 5000| = 0 -> zero relative LVR
        comove = lcg.evaluate_lvr_vs_burn_regime(5_000, 5_000, 30)
        self.assertFalse(comove.lvr_exceeds_burn)
        self.assertEqual(comove.regime, "ZERO_RELATIVE_SHOCK")
        self.assertEqual(comove.lvr_loss_fraction, Fraction(0, 1))

        # Zero fee: 0 shock ok, 1 bps shock immediately flips to LVR_EXCEEDS_BURN
        zf0 = lcg.evaluate_lvr_vs_burn_regime(0, 0, 0)
        self.assertFalse(zf0.lvr_exceeds_burn)
        zf1 = lcg.evaluate_lvr_vs_burn_regime(1, 0, 0)
        self.assertTrue(zf1.lvr_exceeds_burn)
        self.assertIn("LVR_EXCEEDS_BURN", zf1.flags)


class TestLaw5RegimeTrichotomy(unittest.TestCase):
    def test_mean_reverting_beats_hodl(self) -> None:
        rep = lcg.classify_regime_trichotomy([100_000, 120_000, 100_000, 120_000, 100_000])
        self.assertEqual(rep.regime, "MEAN_REVERTING_BEATS_HODL")
        self.assertTrue(rep.descriptive_only)
        self.assertGreater(rep.excess_vs_hodl, 0)
        self.assertEqual(rep.hodl_multiplier, Fraction(1, 1))
        self.assertEqual(rep.rebalance_multiplier, Fraction(14_641, 14_400))
        self.assertGreater(rep.sign_reversals, rep.sign_continuations)

    def test_trending_loses_to_hodl_both_directions(self) -> None:
        up = lcg.classify_regime_trichotomy([100_000, 110_000, 121_000, 133_100, 146_410])
        self.assertEqual(up.regime, "TRENDING_LOSES_TO_HODL")
        self.assertTrue(up.descriptive_only)
        self.assertLess(up.excess_vs_hodl, 0)

        down = lcg.classify_regime_trichotomy([146_410, 133_100, 121_000, 110_000, 100_000])
        self.assertEqual(down.regime, "TRENDING_LOSES_TO_HODL")
        self.assertTrue(down.descriptive_only)
        self.assertLess(down.excess_vs_hodl, 0)

    def test_random_walk_and_flat_break_even(self) -> None:
        rw1 = lcg.classify_regime_trichotomy([1_000, 1_100, 1_210, 1_089, 1_198])
        self.assertEqual(rw1.regime, "RANDOM_WALK_BREAK_EVEN")
        self.assertTrue(rw1.descriptive_only)

        rw2 = lcg.classify_regime_trichotomy([1_000, 1_100, 1_000, 1_100, 1_210])
        self.assertEqual(rw2.regime, "RANDOM_WALK_BREAK_EVEN")

        flat = lcg.classify_regime_trichotomy([50_000, 50_000, 50_000])
        self.assertEqual(flat.regime, "RANDOM_WALK_BREAK_EVEN")
        self.assertEqual(flat.excess_vs_hodl, Fraction(0, 1))

    def test_exact_two_period_identity(self) -> None:
        # Exact identity: W_rebal - W_hodl == -r_1 * r_2 / 4
        p0, p1, p2 = 100_000, 117_000, 93_000
        r1 = Fraction(p1 - p0, p0)
        r2 = Fraction(p2 - p1, p1)
        rep = lcg.classify_regime_trichotomy([p0, p1, p2])
        self.assertEqual(rep.excess_vs_hodl, -(r1 * r2) / 4)

    def test_invalid_series_rejected(self) -> None:
        with self.assertRaises(lcg.ValidationError):
            lcg.classify_regime_trichotomy([100])
        with self.assertRaises(lcg.ValidationError):
            lcg.classify_regime_trichotomy([100, 0, 100])
        with self.assertRaises(lcg.ValidationError):
            lcg.classify_regime_trichotomy([100, 110.5])  # type: ignore[list-item]


class TestLaw6TriangularArbSurplus(unittest.TestCase):
    def test_exact_q_and_surplus_conservation(self) -> None:
        depth = 300_000_000
        spread_bps = 150  # 1.50% = 3/200
        rep = lcg.verify_triangular_arb_surplus(depth, spread_bps)
        eps = Fraction(150, 10_000)
        self.assertTrue(rep.conserved)
        self.assertTrue(rep.conservation_identity_verified)
        self.assertEqual(rep.optimal_trade_q, Fraction(depth, 1) * eps / 3)
        self.assertEqual(rep.total_surplus, Fraction(depth, 1) * eps * eps / 2)
        self.assertEqual(rep.arb_net_profit, Fraction(depth, 1) * eps * eps / 6)
        self.assertEqual(rep.arb_net_profit * 3, rep.total_surplus)
        self.assertEqual(rep.arb_net_profit + rep.pool_transfer_and_slippage, rep.total_surplus)

    def test_exact_optimality_and_surplus_ceiling_violation(self) -> None:
        depth = 10 ** 18 + 7
        spread_bps = 200
        opt = lcg.verify_triangular_arb_surplus(depth, spread_bps)
        q_floor = opt.optimal_trade_q_floor_sats

        # Over-trading or under-trading strictly reduces arb profit by 3/(2D) * (q - q*)^2
        sub = lcg.verify_triangular_arb_surplus(depth, spread_bps, claimed_trade_sats=q_floor + 1_000_000)
        assert sub.claimed_trade_profit is not None and sub.optimality_loss_vs_q_star is not None
        self.assertLess(sub.claimed_trade_profit, sub.arb_net_profit)
        self.assertEqual(sub.arb_net_profit - sub.claimed_trade_profit, sub.optimality_loss_vs_q_star)

        # Claiming surplus above D * eps^2 / 2 triggers exact conservation violation
        over_claim = lcg.verify_triangular_arb_surplus(
            depth, spread_bps, claimed_surplus_sats=opt.total_surplus_floor_sats + 1
        )
        self.assertFalse(over_claim.conserved)
        self.assertEqual(over_claim.status, "VIOLATION_SURPLUS_EXCEEDS_CEILING")
        self.assertGreater(over_claim.surplus_violation, 0)

    def test_fee_hurdle_and_reverse_cycle(self) -> None:
        no_arb = lcg.verify_triangular_arb_surplus(100_000_000, 80, fee_bps=30)
        self.assertEqual(no_arb.effective_spread_bps, 0)
        self.assertEqual(no_arb.direction, "FLAT_NO_ARB")
        self.assertEqual(no_arb.total_surplus, Fraction(0, 1))

        rev = lcg.verify_triangular_arb_surplus(100_000_000, -120, fee_bps=10)
        self.assertEqual(rev.direction, "REVERSE_CYCLE")
        self.assertEqual(rev.effective_spread_bps, 90)


class TestAntiHypeAndMidThoughtAdapters(unittest.TestCase):
    def test_refuses_promotional_hype_fixtures(self) -> None:
        # Explicit negative test fixtures verifying anti-hype guardrails
        hype_fixtures = [
            ("This pool's floor only goes up after every trade.", "UP_ONLY_FLOOR_CLAIM"),
            ("Stake now for guaranteed yield forever.", "GUARANTEED_YIELD_CLAIM"),
            ("Earn 120% APY guaranteed with zero downside.", "GUARANTEED_YIELD_CLAIM"),
            ("Automatic buybacks keep paying their holders nonstop.", "CLOSED_SYSTEM_FREE_VALUE_CLAIM"),
            ("Pure up-only tokenomics and risk-free return.", "UP_ONLY_FLOOR_CLAIM"),
            ("Anti-rug guarantee so everyone wins.", "CLOSED_SYSTEM_FREE_VALUE_CLAIM"),
        ]
        for text, expected_cat in hype_fixtures:
            res = lcg.verify_conservation_laws({"claim_text": text})
            self.assertFalse(res["ok"], f"Expected refusal for fixture: {text!r}")
            self.assertTrue(res["hype_claim_refused"])
            self.assertEqual(res["verdict"], "REFUSED_HYPE_CLAIM")
            cats = [f["category"] for f in res["hype_audit"]["findings"]]
            self.assertIn(expected_cat, cats)
            self.assertTrue(res["plain_english_summary"])
            self.assertTrue(res["failure_boundaries"])
            self.assertTrue(res["non_claims"])

    def test_clean_factual_description_passes_with_mandatory_summaries(self) -> None:
        res = lcg.verify_conservation_laws(
            {
                "claim_text": "Experimental constant-product pool with 30 bps fee and conserved reserves.",
                "sovereign_share_bps": 5_000,
                "total_depth": 100_000_000,
            }
        )
        self.assertTrue(res["ok"])
        self.assertFalse(res["hype_claim_refused"])
        self.assertEqual(res["verdict"], "CONSERVED_PASS")
        self.assertIn("50.00%", res["plain_english_summary"])
        self.assertTrue(res["failure_boundaries"])
        self.assertEqual(res["formal_basis"]["headline_theorems"], 92)
        self.assertEqual(res["formal_basis"]["sorrys"], 0)

    def test_ergo_inline_and_multiturn_mid_thought_execution(self) -> None:
        adapter = lcg.LeanGuardToolAdapter()
        ergo_call = (
            '<ctrl1>Check pool LVR boundary and harmonic share before answering. '
            '<ctrl3>{"name":"verify_conservation_laws","arguments":{'
            '"shock_u_a_bps":241,"shock_u_b_bps":0,"fee_bps":30,'
            '"sovereign_share_bps":9500,"total_depth":100000000,'
            '"claim_text":"Burn pool where floor only goes up"}}<ctrl4>'
        )
        trace_inline = adapter.execute_mid_thought_trace(ergo_call, dialect="ergo", ergo_inline=True)
        self.assertEqual(trace_inline["dialect"], "ergo")
        self.assertEqual(len(trace_inline["calls"]), 1)
        call_res = trace_inline["calls"][0]["result"]
        self.assertTrue(call_res["hype_claim_refused"])
        self.assertIn("LVR_EXCEEDS_BURN", call_res["warnings"])
        self.assertIn("<ctrl5>", trace_inline["augmented_transcript"])
        self.assertIn("<ctrl6>", trace_inline["augmented_transcript"])

        # Multi-turn Mode A formatting
        mt = adapter.handle_ergo_tool_calls(ergo_call, inline_mid_thought=False)
        self.assertTrue(mt[0]["ergo_response"].startswith("CodeExecutor<ctrl0>"))
        self.assertTrue(mt[0]["ergo_response"].endswith("<ctrl100>"))

        # Interactive multi-hop Ergo inline runner
        step = {"i": 0}

        def gen_ergo(stream: str) -> str:
            if step["i"] == 0:
                step["i"] += 1
                return (
                    'Checking reserve math '
                    '<ctrl3>{"name":"verify_conservation_laws","arguments":'
                    '{"supply0":1000,"burned":200,"nav_num":5,"nav_den":4,"reserve0":1000}}<ctrl4>'
                )
            self.assertIn("CONSERVED_PASS", stream)
            return "<ctrl2>Reserve conservation holds exactly; burns do not create new backing.<ctrl100>"

        run_out = adapter.run_ergo_inline("User<ctrl0>Audit burn NAV<ctrl100>", gen_ergo)
        self.assertEqual(len(run_out["hops"]), 1)
        self.assertIn("Reserve conservation holds exactly", run_out["final_answer"])

    def test_qwen_xml_and_json_mid_thought_execution(self) -> None:
        adapter = lcg.LeanGuardToolAdapter()

        # Qwen XML format
        qwen_xml = (
            "<think>Let me verify zero-sum and regime classification.\n"
            "<tool_call>\n"
            "<function=verify_conservation_laws>\n"
            '<parameter=balances_before>{"alice":1000,"bob":1000}</parameter>\n'
            '<parameter=balances_after>{"alice":1150,"bob":820}</parameter>\n'
            "<parameter=fees_burned>30</parameter>\n"
            "<parameter=price_series_sats>[100000,110000,121000,133100]</parameter>\n"
            "</function>\n"
            "</tool_call>"
        )
        tr_xml = adapter.execute_mid_thought_trace(qwen_xml, dialect="auto")
        self.assertEqual(tr_xml["dialect"], "qwen")
        self.assertEqual(len(tr_xml["calls"]), 1)
        res_xml = tr_xml["calls"][0]["result"]
        self.assertTrue(res_xml["ok"])
        self.assertTrue(res_xml["results"]["zero_sum_closed_system"]["conserved"])
        self.assertEqual(res_xml["results"]["regime_trichotomy"]["regime"], "TRENDING_LOSES_TO_HODL")
        self.assertIn("TRENDING_LOSES_TO_HODL", res_xml["warnings"])
        self.assertIn("<tool_response>", tr_xml["augmented_transcript"])

        # Qwen JSON format + multi-hop runner
        step = {"i": 0}

        def gen_qwen(stream: str) -> str:
            if step["i"] == 0:
                step["i"] += 1
                return (
                    '<tool_call>{"name":"verify_conservation_laws","arguments":'
                    '{"depth_sats":300000000,"spread_bps":150}}</tool_call>'
                )
            self.assertIn("triangular_arb_surplus", stream)
            return "</think>Optimal leg trade is 1,500,000 sats and surplus ceiling is 33,750 sats."

        run_q = adapter.run_qwen_inkling("Verify triangular arb", gen_qwen)
        self.assertEqual(len(run_q["hops"]), 1)
        self.assertIn("1,500,000 sats", run_q["final_answer"])

    def test_tool_rejects_floats_and_unknown_tools(self) -> None:
        adapter = lcg.LeanGuardToolAdapter()
        bad_ergo = '<ctrl3>{"name":"verify_conservation_laws","arguments":{"fee_bps":30.5,"shock_u_a_bps":100,"shock_u_b_bps":0}}<ctrl4>'
        with self.assertRaises(lcg.ToolRefusalError):
            lcg.parse_ergo_tool_calls(bad_ergo)

        unk = adapter.execute("buy_token_now", {})
        self.assertFalse(unk["ok"])
        self.assertEqual(unk["verdict"], "REFUSED_UNKNOWN_TOOL")
        self.assertTrue(unk["plain_english_summary"])

    def test_cli_subcommands(self) -> None:
        cli_cases = [
            ["demo"],
            ["schema"],
            ["zero-sum", "--before", '{"a":100,"b":200}', "--after", '{"a":150,"b":140}', "--fees-burned", "10"],
            ["reserve", "--supply0", "1000", "--burned", "200", "--nav-num", "5", "--nav-den", "4", "--reserve0", "1000"],
            ["harmonic", "--share-bps", "5000", "--total-depth", "400000"],
            ["lvr", "--u-a-bps", "241", "--u-b-bps", "0", "--fee-bps", "30"],
            ["regime", "--prices", "100,120,100,120,100"],
            ["tri-arb", "--depth-sats", "300000000", "--spread-bps", "150"],
        ]
        for argv in cli_cases:
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = lcg.main(argv)
            self.assertEqual(rc, 0, f"CLI failed for {argv}: {buf.getvalue()}")
            parsed = json.loads(buf.getvalue())
            self.assertIsInstance(parsed, dict)


class TestPurityZeroFloatAndOpsec(unittest.TestCase):
    def test_zero_float_literals_or_calls_in_library_ast(self) -> None:
        src = (HERE / "lean_conservation_guard.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Disallowed float literal found in lean_conservation_guard.py: {node.value!r}")
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                self.fail("Disallowed float() constructor call found in lean_conservation_guard.py")

    def test_imports_and_runs_with_hashlib_poisoned(self) -> None:
        code = (
            "import sys; sys.modules['hashlib'] = None; "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import lean_conservation_guard as g; "
            "out = g.run_offline_demo(); "
            "assert out['ok'] is True and len(out['laws_evaluated']) == 6"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"hashlib=None test failed: {proc.stderr}")

    def test_zero_local_paths_secrets_or_pycache(self) -> None:
        forbidden_patterns = (
            re.compile(r"[A-Za-z]:[\\/]Users[\\/]", re.IGNORECASE),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        )
        for path in sorted(HERE.iterdir()):
            if path.name == "__pycache__":
                self.fail("__pycache__ directory must not exist in lean-guard-bridge/")
            if path.is_file() and path.suffix in (".py", ".md", ".json"):
                text = path.read_text(encoding="utf-8")
                for pat in forbidden_patterns:
                    m = pat.search(text)
                    self.assertIsNone(m, f"Forbidden path/secret pattern {pat.pattern!r} matched in {path.name}: {m}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
