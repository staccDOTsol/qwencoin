#!/usr/bin/env python3
"""Comprehensive exact-integer & game-theoretic verification suite for `cartel_slashing.py`."""
from __future__ import annotations

import ast
from fractions import Fraction
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import cartel_slashing as cs  # noqa: E402


class TestExactIntegerAndAstPurity(unittest.TestCase):
    """Verify ZERO float AST, ZERO `/` division, ZERO crypto imports, and pure stdlib."""

    def test_core_module_zero_float_and_zero_truediv_ast(self) -> None:
        core_path = HERE / "cartel_slashing.py"
        src = core_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(core_path))

        float_literals: list[str] = []
        float_names_or_calls: list[str] = []
        truediv_ops: list[str] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_literals.append(f"L{node.lineno}: {node.value!r}")
            elif isinstance(node, ast.Name) and node.id == "float":
                float_names_or_calls.append(f"L{node.lineno}: float")
            elif isinstance(node, ast.Div):
                truediv_ops.append(f"L{getattr(node, 'lineno', 0)}: /")

        self.assertEqual(float_literals, [], f"Float literals forbidden: {float_literals}")
        self.assertEqual(float_names_or_calls, [], f"float refs forbidden: {float_names_or_calls}")
        self.assertEqual(truediv_ops, [], f"True division '/' forbidden: {truediv_ops}")

    def test_core_module_pure_stdlib_and_zero_crypto_imports(self) -> None:
        core_path = HERE / "cartel_slashing.py"
        src = core_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(core_path))

        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        forbidden_crypto = {
            "hashlib",
            "_hashlib",
            "_sha256",
            "_sha512",
            "_sha3",
            "_blake2",
            "_md5",
            "_sha1",
            "hmac",
            "ssl",
            "secrets",
            "numpy",
        }
        non_stdlib: list[str] = []
        crypto_hits: list[str] = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    if top not in stdlib:
                        non_stdlib.append(f"L{node.lineno}: import {alias.name}")
                    if top in forbidden_crypto:
                        crypto_hits.append(f"L{node.lineno}: import {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                if top not in stdlib:
                    non_stdlib.append(f"L{node.lineno}: from {node.module}")
                if top in forbidden_crypto:
                    crypto_hits.append(f"L{node.lineno}: from {node.module}")

        self.assertEqual(non_stdlib, [], f"Non-stdlib imports found: {non_stdlib}")
        self.assertEqual(crypto_hits, [], f"Forbidden crypto/3p imports found: {crypto_hits}")

    def test_poisoned_9_crypto_modules_subprocess_clean(self) -> None:
        code = (
            "import sys\n"
            "POISON = ('hashlib','_hashlib','_sha256','_sha512','_sha3','_blake2','_md5','_sha1','hmac')\n"
            "for m in POISON:\n"
            "    sys.modules[m] = None\n"
            f"sys.path.insert(0, {str(HERE)!r})\n"
            "import cartel_slashing as cs\n"
            "cert = cs.certify_protocol_equilibrium(cs.MarketParams())\n"
            "assert cert['all_checks_pass'] is True\n"
            "assert cert['conservation']['outcomes']['cartel_slashed']['supply_drift'] == 0\n"
            "loaded = [m for m in POISON if sys.modules.get(m) is not None]\n"
            "assert loaded == [], loaded\n"
            "print('POISON_OK')\n"
        )
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
        self.assertIn("POISON_OK", proc.stdout)

    def test_input_validation_rejects_floats_bools_and_invalid_bounds(self) -> None:
        with self.assertRaises(ValueError):
            cs.MarketParams(bond_A=25000.0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cs.MarketParams(bond_A=True)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            cs.MarketParams(cost_honest_worker=1000, cost_cheap_model=1500)
        with self.assertRaises(ValueError):
            cs.MarketParams(cost_honest_verify=500, cost_rubber_stamp=600)
        with self.assertRaises(ValueError):
            cs.MarketParams(challenger_bounty_bps=0)
        with self.assertRaises(ValueError):
            cs.MarketParams(challenger_bounty_bps=10_001)
        with self.assertRaises(ValueError):
            cs.analyze_bribery_and_whistleblower(cs.MarketParams(), p_open=0.5)  # type: ignore[arg-type]


class TestConservationAndSlashing(unittest.TestCase):
    """Prove exact conservation `escrow_in + slash_A + slash_B == buyer_refund + challenger_bounty + burn`."""

    def test_cartel_slashed_exact_conservation_and_full_buyer_refund(self) -> None:
        params = cs.MarketParams()
        out = cs.settle_cartel_slashed(params)

        self.assertEqual(out.verdict, cs.SettlementVerdict.CARTEL_COLLUSION_SLASHED)
        self.assertEqual(out.slash_A, params.bond_A)
        self.assertEqual(out.slash_B, params.bond_B)
        self.assertEqual(out.buyer_refund, params.escrow_in)
        self.assertTrue(out.buyer_refunded_100_pct)
        self.assertEqual(out.payoff_buyer_net_transfer, 0)
        self.assertEqual(out.worker_payout, 0)
        self.assertEqual(out.verifier_payout, 0)
        self.assertEqual(
            out.escrow_in + out.slash_A + out.slash_B,
            out.buyer_refund + out.challenger_bounty + out.burn,
        )
        self.assertTrue(out.slash_conservation_exact)
        self.assertEqual(out.supply_drift, 0)
        self.assertGreater(out.payoff_C, 0)
        self.assertLess(out.payoff_A, 0)
        self.assertLess(out.payoff_B, 0)
        self.assertGreater(out.burn, 0)

    def test_conservation_across_odd_prime_bonds_and_bounty_bps_zero_rounding_leak(self) -> None:
        # Stress odd/prime numbers where integer division truncates — burn absorbs exact remainder!
        for bond_a in (1, 7, 999, 13_501, 100_003):
            for bond_b in (1, 11, 3_331, 49_999):
                for bps in (1, 333, 3_333, 5_000, 6_667, 9_999, 10_000):
                    params = cs.MarketParams(
                        worker_fee=7_777,
                        verifier_bounty=1_999,
                        cost_honest_worker=3_000,
                        cost_cheap_model=250,
                        cost_honest_verify=800,
                        cost_rubber_stamp=10,
                        cost_dispute_proof=900,
                        bond_A=bond_a,
                        bond_B=bond_b,
                        challenger_bounty_bps=bps,
                        challenger_bond=1_234,
                    )
                    report = cs.verify_all_conservation_laws(params, bribe=500)
                    self.assertTrue(report["all_supply_drift_zero"])
                    self.assertTrue(report["cartel_slash_equation_exact"])
                    self.assertTrue(report["solo_slash_equation_exact"])
                    self.assertTrue(report["cartel_buyer_refund_100_pct"])
                    self.assertTrue(report["solo_buyer_refund_100_pct"])

    def test_anti_self_slashing_burn_prevents_wash_bounty_extraction(self) -> None:
        # With burn > 0 (50% bounty, 50% burned), even with ZERO compute/dispute costs,
        # Sybil self-slashing strictly loses `burn_cartel > 0`!
        zero_cost = cs.MarketParams(
            worker_fee=8_000,
            verifier_bounty=2_000,
            cost_honest_worker=0,
            cost_cheap_model=0,
            cost_honest_verify=0,
            cost_rubber_stamp=0,
            cost_dispute_proof=0,
            bond_A=25_000,
            bond_B=25_000,
            challenger_bounty_bps=5_000,
        )
        self.assertEqual(cs.compute_sybil_self_slash_payoff(zero_cost), -25_000)

        # Contrast: if challenger_bounty_bps == 10_000 (0% burn) and 0 costs, self-slashing loses 0!
        no_burn = zero_cost.with_overrides(challenger_bounty_bps=10_000)
        self.assertEqual(no_burn.burn_cartel, 0)
        self.assertEqual(cs.compute_sybil_self_slash_payoff(no_burn), 0)
        cert_no_burn = cs.certify_protocol_equilibrium(no_burn)
        self.assertFalse(cert_no_burn["checks"]["anti_self_slashing_burn_positive"])

    def test_false_challenge_griefing_strictly_penalized_with_zero_drift(self) -> None:
        params = cs.MarketParams(challenger_bond=3_000)
        out = cs.settle_false_challenge(params)
        self.assertEqual(out.verdict, cs.SettlementVerdict.FALSE_CHALLENGE_PENALIZED)
        self.assertEqual(out.supply_drift, 0)
        self.assertEqual(out.worker_payout, params.worker_fee)
        self.assertEqual(out.verifier_payout, params.verifier_bounty)
        self.assertEqual(out.burn, 3_000)
        self.assertEqual(out.payoff_C, -(3_000 + params.cost_dispute_proof))


class TestWhistleblowerAndMinimumBondSharpness(unittest.TestCase):
    """Prove exact 1-satoshi sharp minimum bond-to-bounty & whistleblower thresholds."""

    def test_whistleblower_marginal_threshold_exact_1_sat_sharp_at_p0(self) -> None:
        base = cs.MarketParams()
        th = cs.compute_minimum_bond_thresholds(base, p_open=Fraction(0, 1))
        b_star = th.min_bond_A_whistleblower_marginal_p0
        # Default: savings_A=3600, verifier_bounty=2000, dispute=1200, rubber=50 -> target_bounty=6751 -> bond=13502
        self.assertEqual(b_star, 13_502)

        # AT exact b_star: whistleblower strictly beats max marginal bribe even at p_open = 0!
        at_star = base.with_overrides(bond_A=b_star)
        wb_at = cs.analyze_bribery_and_whistleblower(at_star, p_open=Fraction(0, 1))
        self.assertFalse(wb_at.bribery_feasible_marginal)
        self.assertTrue(wb_at.whistleblower_strictly_dominates_marginal)
        self.assertGreaterEqual(wb_at.whistleblower_margin_marginal, Fraction(1, 1))
        game_at = cs.solve_normal_form_game(at_star, bribe=at_star.compute_savings_A, p_open=Fraction(0, 1))
        self.assertTrue(game_at.honest_verify_strictly_dominates_for_B)
        self.assertTrue(game_at.unique_strict_honest_equilibrium)

        # AT b_star - 1: strict dominance at the break-even bribe breaks!
        below_star = base.with_overrides(bond_A=b_star - 1)
        wb_below = cs.analyze_bribery_and_whistleblower(below_star, p_open=Fraction(0, 1))
        self.assertLessEqual(wb_below.whistleblower_margin_marginal, Fraction(0, 1))
        game_below = cs.solve_normal_form_game(
            below_star, bribe=below_star.compute_savings_A, p_open=Fraction(0, 1)
        )
        self.assertFalse(game_below.honest_verify_strictly_dominates_for_B)

        # AT b_star - 3 (13,499 -> floor(13499/2) = 6749 < 6750): strict rational bribe interval opens!
        three_below = base.with_overrides(bond_A=b_star - 3)
        wb_three_below = cs.analyze_bribery_and_whistleblower(three_below, p_open=Fraction(0, 1))
        self.assertTrue(wb_three_below.bribery_feasible_marginal)

        # AT b_star - 5 (13,497 -> bounty = 6748): explicit integer-satoshi bribe b=3599 beats both!
        five_below = base.with_overrides(bond_A=b_star - 5)
        honest_5 = cs.settle_honest(five_below)
        wb_5 = cs.settle_solo_cheat_slashed(five_below)
        collude_5 = cs.settle_cartel_uncaught(five_below, bribe=3_599)
        self.assertGreater(collude_5.payoff_A, honest_5.payoff_A)
        self.assertGreater(collude_5.payoff_B, wb_5.payoff_B)

    def test_whistleblower_absolute_full_revenue_threshold_exact_1_sat_sharp(self) -> None:
        base = cs.MarketParams()
        th = cs.compute_minimum_bond_thresholds(base, p_open=Fraction(0, 1))
        b_abs = th.min_bond_A_whistleblower_absolute_p0
        # escrow=10000 - cheap=400 - rubber=50 + dispute=1200 + 1 = 10751 -> bond = 21502
        self.assertEqual(b_abs, 21_502)

        at_abs = base.with_overrides(bond_A=b_abs)
        wb_at = cs.analyze_bribery_and_whistleblower(at_abs, p_open=Fraction(0, 1))
        self.assertFalse(wb_at.bribery_feasible_absolute)
        self.assertGreaterEqual(wb_at.whistleblower_margin_absolute, Fraction(1, 1))

        # Even if Worker A offers 100% of worker_fee - cost_cheap_model as bribe (7,600 sats),
        # Attester B STILL strictly prefers whistleblowing over accepting the bribe!
        max_abs_bribe = at_abs.worker_fee - at_abs.cost_cheap_model
        game_abs = cs.solve_normal_form_game(at_abs, bribe=max_abs_bribe, p_open=Fraction(0, 1))
        self.assertTrue(game_abs.honest_verify_strictly_dominates_for_B)
        self.assertTrue(game_abs.unique_strict_honest_equilibrium)

        # AT b_abs - 1 (21,501 -> bounty=10750): strict dominance breaks at break-even bribe!
        one_below = base.with_overrides(bond_A=b_abs - 1)
        self.assertLessEqual(
            cs.analyze_bribery_and_whistleblower(one_below, p_open=Fraction(0, 1)).whistleblower_margin_absolute,
            Fraction(0, 1),
        )

        # AT b_abs - 3 (21,499 -> bounty=10749): strict rational absolute bribe opens at p_open = 0!
        three_below = base.with_overrides(bond_A=b_abs - 3)
        wb_below = cs.analyze_bribery_and_whistleblower(three_below, p_open=Fraction(0, 1))
        self.assertTrue(wb_below.bribery_feasible_absolute)

        # AT b_abs - 5 (21,497 -> bounty=10748): integer bribe b=7599 strictly beats 0 for A and WB for B!
        five_below = base.with_overrides(bond_A=b_abs - 5)
        wb_5 = cs.settle_solo_cheat_slashed(five_below)
        collude_5 = cs.settle_cartel_uncaught(five_below, bribe=7_599)
        self.assertGreater(collude_5.payoff_A, 0)
        self.assertGreater(collude_5.payoff_B, wb_5.payoff_B)

    def test_open_challenger_joint_bond_threshold_exact_1_sat_sharp(self) -> None:
        base = cs.MarketParams()
        p_5pct = Fraction(1, 20)
        th = cs.compute_minimum_bond_thresholds(base, p_open=p_5pct)
        # cartel_compute_savings = 4550; 4550 * 20 - 10000 = 81000 -> strict min = 81001
        self.assertEqual(th.min_joint_bond_cartel_vs_honest, 81_001)

        # At joint_bond = 81_001: honest strictly dominates Sybil cartel collusion!
        at_min = base.with_overrides(bond_A=40_501, bond_B=40_500)
        gm_at = cs.solve_normal_form_game(at_min, bribe=0, p_open=p_5pct)
        self.assertTrue(gm_at.coalition_honest_strictly_dominates_cartel)
        self.assertGreater(gm_at.cartel_deterrence_margin, Fraction(0, 1))

        # At joint_bond = 81_000 (1 sat below!): exact indifference -> NOT strictly deterred!
        below_min = base.with_overrides(bond_A=40_500, bond_B=40_500)
        gm_below = cs.solve_normal_form_game(below_min, bribe=0, p_open=p_5pct)
        self.assertFalse(gm_below.coalition_honest_strictly_dominates_cartel)
        self.assertEqual(gm_below.cartel_deterrence_margin, Fraction(0, 1))

    def test_bond_to_bounty_ratios_and_zero_verifier_bounty_edge_case(self) -> None:
        base = cs.MarketParams()
        th = cs.compute_minimum_bond_thresholds(base, p_open=Fraction(1, 1))
        self.assertEqual(th.bond_to_challenger_bounty_ratio, Fraction(2, 1))
        self.assertEqual(th.actual_bond_A_to_verifier_bounty_ratio, Fraction(25_000, 2_000))
        self.assertEqual(th.min_bond_A_to_verifier_bounty_ratio, Fraction(21_502, 2_000))
        self.assertEqual(th.min_bond_A_to_escrow_ratio, Fraction(21_502, 10_000))

        # Zero verifier_bounty (e.g., x402-qwork mode) must not divide by zero
        zero_vb = base.with_overrides(verifier_bounty=0)
        th0 = cs.compute_minimum_bond_thresholds(zero_vb, p_open=Fraction(1, 1))
        self.assertIsNone(th0.min_bond_A_to_verifier_bounty_ratio)
        self.assertIsNone(th0.actual_bond_A_to_verifier_bounty_ratio)
        self.assertGreater(th0.recommended_min_bond_A, 0)


class TestMultiChallengerAndGameEquilibrium(unittest.TestCase):
    """Verify multi-challenger amplification, commit-reveal necessity, and campaign conservation."""

    def test_multi_challenger_amplification_exact_fractions(self) -> None:
        # 1 dedicated honest open challenger (100% audit rate) -> exact probability 1
        self.assertEqual(cs.compute_open_challenger_detection_prob(1, 10_000), Fraction(1, 1))
        # 2 challengers each spot-checking 50% -> 1 - (1/2)^2 = 3/4
        self.assertEqual(cs.compute_open_challenger_detection_prob(2, 5_000), Fraction(3, 4))
        # 10 challengers each spot-checking 10% -> 1 - (9/10)^10
        p10 = cs.compute_open_challenger_detection_prob(10, 1_000)
        self.assertEqual(p10, Fraction(1, 1) - Fraction(9, 10) ** 10)

        params = cs.MarketParams()  # p_crit_vs_honest = 4550/60000 = 7.583%, p_crit_unprof = 15.917%
        m_honest = cs.compute_min_challengers_for_deterrence(params, 500, mode="vs_honest")
        m_unprof = cs.compute_min_challengers_for_deterrence(params, 500, mode="unprofitable")
        # At q=5%, M=1 -> 5.00% < 7.58%; M=2 -> 9.75% > 7.58%!
        self.assertEqual(m_honest, 2)
        # At q=5%, M=3 -> 14.2625% < 15.92%; M=4 -> 18.549% > 15.92%!
        self.assertEqual(m_unprof, 4)

    def test_commit_reveal_required_to_make_honest_verify_dominant_when_A_is_honest(self) -> None:
        params = cs.MarketParams()
        # With p4i/v2 sealed commit-reveal: (HONEST, HONEST_VERIFY_WHISTLEBLOW) is unique strict Nash!
        gm_cr = cs.solve_normal_form_game(
            params, bribe=params.compute_savings_A, p_open=Fraction(1, 1), commit_reveal_enforced=True
        )
        self.assertTrue(gm_cr.honest_verify_strictly_dominates_for_B)
        self.assertTrue(gm_cr.unique_strict_honest_equilibrium)

        # Without commit-reveal: lazy copycat B prefers copying honest A's plaintext output!
        gm_naive = cs.solve_normal_form_game(
            params, bribe=params.compute_savings_A, p_open=Fraction(1, 1), commit_reveal_enforced=False
        )
        self.assertFalse(gm_naive.honest_verify_strictly_dominates_for_B)
        self.assertFalse(gm_naive.unique_strict_honest_equilibrium)
        self.assertIn(
            (cs.WorkerStrategy.HONEST.value, cs.AttesterStrategy.COLLUDE_OR_LAZY.value),
            gm_naive.nash_equilibria,
        )

    def test_default_params_certify_airtight_and_underbonded_fails(self) -> None:
        airtight = cs.certify_protocol_equilibrium(cs.MarketParams(), p_open=Fraction(1, 1))
        self.assertEqual(airtight["regime_verdict"], "AIRTIGHT_HONEST_DOMINANT")
        self.assertTrue(airtight["all_checks_pass"])

        # Underbonded params at p_open = 5% must be caught as COLLUSION_VULNERABLE!
        underbonded = cs.MarketParams(bond_A=2_500, bond_B=2_500)
        vuln = cs.certify_protocol_equilibrium(underbonded, p_open=Fraction(500, 10_000))
        self.assertEqual(vuln["regime_verdict"], "COLLUSION_VULNERABLE")
        self.assertFalse(vuln["all_checks_pass"])
        self.assertFalse(vuln["checks"]["whistleblower_dominates_bribery_at_p0"])
        self.assertFalse(vuln["checks"]["open_challenger_deters_sybil_cartel"])

    def test_multi_round_campaigns_exact_cumulative_conservation(self) -> None:
        params = cs.MarketParams()

        # 1. Cartel vs active open challenger (caught every round, replenishing Sybil bonds)
        c_repl = cs.simulate_campaign(
            params, rounds=20, strategy="cartel_vs_challenger", catch_every_k=1, replenish_bonds=True
        )
        self.assertEqual(c_repl["rounds_executed"], 20)
        self.assertEqual(c_repl["slashed_rounds"], 20)
        self.assertEqual(c_repl["cumulative"]["supply_drift"], 0)
        self.assertEqual(c_repl["cumulative"]["buyer_net_transfer"], 0)
        self.assertEqual(c_repl["cumulative"]["buyer_refund"], 20 * params.escrow_in)
        self.assertLess(c_repl["cumulative"]["joint_cartel_payoff"], 0)
        self.assertGreater(c_repl["cumulative"]["payoff_C"], 0)

        # 2. Cartel without bond replenishment: knocked out immediately on round 1!
        c_ko = cs.simulate_campaign(
            params, rounds=20, strategy="cartel_vs_challenger", catch_every_k=1, replenish_bonds=False
        )
        self.assertEqual(c_ko["rounds_executed"], 1)
        self.assertEqual(c_ko["slashed_rounds"], 1)
        self.assertEqual(c_ko["cumulative"]["supply_drift"], 0)

        # 3. Periodic 1-in-5 spot-checking challenger (20% rate > 15.92% p_crit_unprofitable):
        #    Cartel STILL suffers strictly negative cumulative payoff over 20 rounds!
        c_spot = cs.simulate_campaign(
            params, rounds=20, strategy="cartel_vs_challenger", catch_every_k=5, replenish_bonds=True
        )
        self.assertEqual(c_spot["slashed_rounds"], 4)
        self.assertEqual(c_spot["cumulative"]["supply_drift"], 0)
        self.assertLess(c_spot["cumulative"]["joint_cartel_payoff"], 0)

        # 4. Honest campaign earns positive cumulative payoffs for both A and B with 0 drift!
        c_hon = cs.simulate_campaign(params, rounds=15, strategy="honest")
        self.assertEqual(c_hon["cumulative"]["supply_drift"], 0)
        self.assertGreater(c_hon["cumulative"]["payoff_A"], 0)
        self.assertGreater(c_hon["cumulative"]["payoff_B"], 0)

    def test_regime_sweep_and_cli_json_zero_float_output(self) -> None:
        params = cs.MarketParams()
        rows = cs.sweep_bond_and_detection_regimes(
            params, bond_multiples_of_escrow=(1, 3), detection_probs_bps=(0, 1_000, 10_000)
        )
        self.assertEqual(len(rows), 6)
        self.assertTrue(all(r["supply_drift"] == 0 for r in rows))
        # At 3x escrow (30,000 sats each) and p_open=100% -> AIRTIGHT
        row_3x_100 = [r for r in rows if r["bond_multiple_of_escrow"] == 3 and r["p_open_bps"] == 10_000][0]
        self.assertEqual(row_3x_100["regime_verdict"], "AIRTIGHT_HONEST_DOMINANT")

        # Subprocess CLI --json smoke check & recursive zero-float JSON assertion
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "cartel_slashing.py"), "--json", "--sweep"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"stderr: {proc.stderr}")
        parsed = json.loads(proc.stdout)
        self.assertEqual(parsed["regime_verdict"], "AIRTIGHT_HONEST_DOMINANT")

        def assert_no_json_floats(obj: object, path: str = "$") -> None:
            if isinstance(obj, float):
                self.fail(f"Float found in JSON output at {path}: {obj!r}")
            elif isinstance(obj, dict):
                for k, v in obj.items():
                    assert_no_json_floats(v, f"{path}.{k}")
            elif isinstance(obj, list):
                for idx, v in enumerate(obj):
                    assert_no_json_floats(v, f"{path}[{idx}]")

        assert_no_json_floats(parsed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
