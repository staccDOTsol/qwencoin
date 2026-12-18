#!/usr/bin/env python3
"""Comprehensive deterministic test suite for `stale_quote_shield.py`.

Verifies:
  1. AST zero-float, pure-stdlib, zero-hashlib, OPSEC/hygiene, and anti-hype audits.
  2. Exact 0 bps extra fee and bit-identical output for casual single human swaps
     (both aligned markets, within-deadband jitter, and non-exploitative directions).
  3. Stale-Quote Shield LVR reduction across fixed-size replay, shield-aware adaptive
     optimal-sizing arb bots, downward & upward shocks, and TWAP-only / blended modes.
  4. EIP-8429 `SlotReferenceFee` quadratic same-slot ratchet (`0, s, 4s, 9s, 16s...`),
     transient slot reset, combined JIT + MEV sandwich deterrence, pure swap sandwich,
     pure JIT LP snipe deterrence, and 0 bps exit fee for honest multi-block LPs.
  5. Legitimate 12-block market repricing (0 bps slot ratchet on every block, low extra
     fee, tight final tracking convergence).
  6. Exact conservation of global token supply (`actors + reserves + fee_vault`),
     LP share conservation, fee partition additivity, and `k` monotonicity across
     both `"retained"` and `"extracted"` fee modes and extreme trade sizes.
  7. Amazon Ergo (`<ctrl3>..<ctrl4>`) and Qwen (`<tool_call>` XML & JSON) mid-thought
     tool execution (`simulate_stale_quote_shield`) + strict float rejection + CLI.
"""
from __future__ import annotations

import ast
import io
import json
import re
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from stale_quote_shield import (  # noqa: E402
    COIN,
    HookConfig,
    PRICE_SCALE,
    ReplayEvent,
    SHIELD_TOOLS,
    ShieldedAMMPool,
    StaleQuoteShieldToolAdapter,
    VALID_SCENARIOS,
    ValidationError,
    benchmark_scenario,
    compute_break_even_divergence_bps,
    compute_optimal_arb_swap,
    compute_slot_ratchet_bps,
    div_ceil,
    format_bps,
    format_units,
    is_stale_picking,
    main,
    require_int,
    run_all_benchmarks,
    run_replay,
    split_fee_amount,
)


class TestStaticASTZeroFloatAndHygiene(unittest.TestCase):
    """Static AST zero-float, pure stdlib, OPSEC path/secret, and anti-hype audit."""

    def test_ast_zero_float_and_pure_stdlib(self) -> None:
        stdlib_names = set(sys.stdlib_module_names)
        forbidden_crypto = {"hashlib", "ssl", "_hashlib", "_sha256", "Crypto", "cryptography"}
        for fname in ("stale_quote_shield.py", "test_stale_quote_shield.py"):
            fpath = HERE.joinpath(fname)
            src = fpath.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=str(fpath))

            float_literals: list[int] = []
            true_divs: list[int] = []
            float_calls: list[int] = []
            non_stdlib_imports: list[str] = []
            forbidden_imports: list[str] = []

            for node in ast.walk(tree):
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    float_literals.append(node.lineno)
                elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                    true_divs.append(node.lineno)
                elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
                    true_divs.append(node.lineno)
                elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                    float_calls.append(node.lineno)
                elif isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        if top in forbidden_crypto:
                            forbidden_imports.append(top)
                        if top not in stdlib_names and top != "stale_quote_shield":
                            non_stdlib_imports.append(top)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    if top in forbidden_crypto:
                        forbidden_imports.append(top)
                    if top not in stdlib_names and top != "stale_quote_shield":
                        non_stdlib_imports.append(top)

            self.assertEqual(float_literals, [], f"{fname}: float literals at {float_literals}")
            self.assertEqual(true_divs, [], f"{fname}: `/` divisions at {true_divs}")
            self.assertEqual(float_calls, [], f"{fname}: float() calls at {float_calls}")
            self.assertEqual(non_stdlib_imports, [], f"{fname}: non-stdlib imports {non_stdlib_imports}")
            self.assertEqual(forbidden_imports, [], f"{fname}: forbidden imports {forbidden_imports}")

    def test_zero_hardcoded_local_paths_secrets_and_hype(self) -> None:
        win_users_re = re.compile(r"[A-Za-z]:[\\/]+Users[\\/]", re.I)
        mac_users_re = re.compile(r"/Users/[A-Za-z0-9._-]+/")
        secret_res = [
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
            re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
        ]
        hype_re = re.compile(
            r"\b(?:guaranteed\s+(?:profit|returns?|apy|yield)|risk[-\s]?free\s+apy|100x\s+moon)\b",
            re.I,
        )

        checked = 0
        for p in sorted(HERE.iterdir()):
            if p.is_file() and p.suffix in (".py", ".md", ".json"):
                checked += 1
                text = p.read_text(encoding="utf-8")
                self.assertIsNone(win_users_re.search(text), f"Local Windows path in {p.name}")
                self.assertIsNone(mac_users_re.search(text), f"Local macOS path in {p.name}")
                for s_re in secret_res:
                    self.assertIsNone(s_re.search(text), f"Secret pattern matched in {p.name}")
                if p.name != "test_stale_quote_shield.py":
                    self.assertIsNone(hype_re.search(text), f"Hype wording matched in {p.name}")
        self.assertGreaterEqual(checked, 2)


class TestExactMathHelpers(unittest.TestCase):
    """Verify exact integer helpers and fee-policy math primitives."""

    def test_integer_helpers_and_float_rejection(self) -> None:
        self.assertEqual(require_int(0, "x"), 0)
        self.assertEqual(require_int(-42, "x"), -42)
        with self.assertRaises(ValidationError):
            require_int(True, "x")
        with self.assertRaises(ValidationError):
            require_int(json.loads("1.5"), "x")

        self.assertEqual(div_ceil(0, 10), 0)
        self.assertEqual(div_ceil(1, 10), 1)
        self.assertEqual(div_ceil(10, 10), 1)
        self.assertEqual(div_ceil(11, 10), 2)
        self.assertEqual(format_units(2_080 * COIN), "2080")
        self.assertEqual(format_units(-125_000_000, trim=False), "-1.25000000")
        self.assertEqual(format_bps(347), "3.47%")

    def test_symmetric_break_even_divergence_and_directionality(self) -> None:
        p0 = 2_000 * PRICE_SCALE
        p_up = 2_080 * PRICE_SCALE
        p_dn = 1_920 * PRICE_SCALE

        self.assertEqual(compute_break_even_divergence_bps(p0, p0), 0)
        # Upward shock: (2080 - 2000) / 2080 = 384.615... -> 384 bps
        self.assertEqual(compute_break_even_divergence_bps(p0, p_up), 384)
        # Downward shock: (2000 - 1920) / 2000 = 400 bps exact
        self.assertEqual(compute_break_even_divergence_bps(p0, p_dn), 400)

        # Directionality:
        self.assertFalse(is_stale_picking("quote_to_base", p0, p0))
        self.assertFalse(is_stale_picking("base_to_quote", p0, p0))
        self.assertTrue(is_stale_picking("quote_to_base", p0, p_up))
        self.assertFalse(is_stale_picking("base_to_quote", p0, p_up))
        self.assertTrue(is_stale_picking("base_to_quote", p0, p_dn))
        self.assertFalse(is_stale_picking("quote_to_base", p0, p_dn))

    def test_quadratic_slot_ratchet_curve_and_fee_partition(self) -> None:
        cfg = HookConfig(ratchet_step_bps=40, ratchet_max_bps=1_000)
        expected = [0, 40, 160, 360, 640, 1_000, 1_000]
        for n, exp_bps in enumerate(expected):
            self.assertEqual(compute_slot_ratchet_bps(n, cfg), exp_bps)

        # Disabled ratchet always yields 0
        cfg_off = HookConfig(enable_slot_ratchet=False)
        for n in range(6):
            self.assertEqual(compute_slot_ratchet_bps(n, cfg_off), 0)

        # Exact fee partition additivity & zero-bps strictness
        for fee_amt in (0, 1, 7, 999, 123_456_789):
            b, s, r = split_fee_amount(fee_amt, 30, 0, 0, 30)
            self.assertEqual((b, s, r), (fee_amt, 0, 0))
            b2, s2, r2 = split_fee_amount(fee_amt, 30, 317, 0, 347)
            self.assertEqual(b2 + s2 + r2, fee_amt)
            self.assertEqual(r2, 0)
            b3, s3, r3 = split_fee_amount(fee_amt, 30, 0, 160, 190)
            self.assertEqual(b3 + s3 + r3, fee_amt)
            self.assertEqual(s3, 0)
            b4, s4, r4 = split_fee_amount(fee_amt, 30, 200, 160, 390)
            self.assertEqual(b4 + s4 + r4, fee_amt)


class TestCasualHumanSwapZeroExtraFee(unittest.TestCase):
    """Verify EXACT 0 bps extra fee on casual human flow."""

    def test_scenario1_casual_human_swap_exact_zero_extra_fee(self) -> None:
        res = benchmark_scenario("casual_human_swap")
        comp = res["comparison"]
        self.assertTrue(comp["all_invariants_ok"])
        self.assertEqual(comp["shielded_avg_swap_extra_fee_bps"], 0)
        self.assertEqual(comp["shielded_extra_fees_quote"], 0)
        self.assertEqual(comp["shielded_max_total_fee_bps"], 30)
        self.assertEqual(comp["lp_pnl_improvement_quote"], 0)

        u_rec = res["unprotected"]["receipts"][0]
        s_rec = res["shielded"]["receipts"][0]
        self.assertEqual(s_rec["stale_surcharge_bps"], 0)
        self.assertEqual(s_rec["slot_ratchet_bps"], 0)
        self.assertEqual(s_rec["extra_fee_bps"], 0)
        self.assertEqual(s_rec["total_fee_bps"], 30)
        self.assertEqual(s_rec["stale_fee_amount"], 0)
        self.assertEqual(s_rec["ratchet_fee_amount"], 0)
        # Bit-for-bit identical output to unprotected constant-product AMM
        self.assertEqual(s_rec["amount_out"], u_rec["amount_out"])
        self.assertEqual(s_rec["fee_amount_in"], u_rec["fee_amount_in"])

    def test_within_deadband_and_pool_helping_human_swaps_pay_zero_extra(self) -> None:
        cfg = HookConfig(base_fee_bps=30, deadband_bps=10)
        pool = ShieldedAMMPool(
            initial_reserve_base=1_000 * COIN,
            initial_reserve_quote=2_000_000 * COIN,
            initial_slot=1,
            config=cfg,
            actor_balances={"alice": (100 * COIN, 100_000 * COIN)},
        )
        # 1) Small 8 bps jitter (<= 10 bps deadband): 0 bps extra in BOTH directions
        jitter_ref = 2_001_6000_0000  # 2001.60 USDC/ETH (~8 bps)
        pool.advance_slot(2, external_reference_price=jitter_ref)
        q_buy = pool.quote_swap_fee("quote_to_base")
        q_sell = pool.quote_swap_fee("base_to_quote")
        self.assertLessEqual(q_buy.divergence_bps, 10)
        self.assertEqual(q_buy.extra_fee_bps, 0)
        self.assertEqual(q_sell.extra_fee_bps, 0)

        # 2) Large +500 bps upward shock (spot 2,000 < ref 2,100), human sells BASE (pool-helping!)
        pool.advance_slot(3, external_reference_price=2_100 * PRICE_SCALE)
        r_help = pool.swap(actor="alice", direction="base_to_quote", amount_in=1 * COIN)
        self.assertEqual(r_help.stale_surcharge_bps, 0)
        self.assertEqual(r_help.slot_ratchet_bps, 0)
        self.assertEqual(r_help.extra_fee_bps, 0)
        self.assertEqual(r_help.total_fee_bps, 30)
        self.assertTrue(r_help.conservation_ok)

        # 3) Large -500 bps downward shock (spot ~1996 > ref 1,900), human buys BASE (pool-helping!)
        pool.advance_slot(4, external_reference_price=1_900 * PRICE_SCALE)
        r_help2 = pool.swap(actor="alice", direction="quote_to_base", amount_in=2_000 * COIN)
        self.assertEqual(r_help2.stale_surcharge_bps, 0)
        self.assertEqual(r_help2.slot_ratchet_bps, 0)
        self.assertEqual(r_help2.extra_fee_bps, 0)
        self.assertEqual(r_help2.total_fee_bps, 30)
        self.assertTrue(r_help2.conservation_ok)


class TestStaleQuoteAndAntiJitExtractionReduction(unittest.TestCase):
    """Verify measurable bot extraction reduction on stale-quote arb & same-slot JIT sandwiches."""

    def test_scenario2_stale_quote_latency_arb(self) -> None:
        res = benchmark_scenario("stale_quote_latency_arb")
        comp = res["comparison"]
        self.assertTrue(comp["all_invariants_ok"])

        # Unprotected bot extracts positive LVR profit; shielded replay flips it negative
        self.assertGreater(comp["unprotected_attacker_pnl_quote"], 0)
        self.assertLess(comp["shielded_attacker_pnl_quote"], 0)
        self.assertTrue(comp["attack_made_unprofitable"])
        self.assertGreater(comp["lp_pnl_improvement_quote"], 0)

        # Stale shield alone triggers (n = 0 -> slot_ratchet_bps == 0)
        s_rec = res["shielded"]["receipts"][0]
        self.assertEqual(s_rec["slot_ratchet_bps"], 0)
        self.assertGreater(s_rec["stale_surcharge_bps"], 250)
        self.assertGreater(s_rec["stale_fee_amount"], 0)

        # Even against a shield-aware optimal-sizing bot, max extractable LVR drops > 95%
        adapt = comp["adaptive_optimal_bot"]
        self.assertGreater(adapt["unprotected_max_profit_quote"], 0)
        self.assertLess(adapt["shielded_max_profit_quote"], adapt["unprotected_max_profit_quote"])
        self.assertGreaterEqual(adapt["max_extractable_reduction_bps"], 9_500)

    def test_downward_stale_shock_and_twap_only_mode(self) -> None:
        # Downward -500 bps shock: AMM bids 2,000 when fair is 1,900 -> bot dumps BASE
        init_b, init_q = 1_000 * COIN, 2_000_000 * COIN
        ref_dn = 1_900 * PRICE_SCALE
        opt_u = compute_optimal_arb_swap(init_b, init_q, ref_dn, 30)
        self.assertEqual(opt_u["direction"], "base_to_quote")
        self.assertGreater(opt_u["profit_quote"], 0)

        events = [
            ReplayEvent(
                slot=10,
                action="swap",
                actor="bot",
                external_reference_price=ref_dn,
                direction="base_to_quote",
                amount_in=opt_u["amount_in"],
            )
        ]
        u = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"bot": (500 * COIN, 500_000 * COIN)},
            events=events,
            config=HookConfig.unprotected(),
        )
        s = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"bot": (500 * COIN, 500_000 * COIN)},
            events=events,
            config=HookConfig(),
        )
        self.assertGreater(u["actors"]["bot"]["pnl_vs_hodl_quote"], 0)
        self.assertLess(s["actors"]["bot"]["pnl_vs_hodl_quote"], 0)
        self.assertTrue(s["invariants"]["conservation_ok"])

        # Pure on-chain TWAP-only mode: same-slot spot manipulation cannot corrupt multi-block TWAP
        pool_twap = ShieldedAMMPool(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            config=HookConfig(oracle_mode="twap_only", twap_window_slots=10),
            actor_balances={"manipulator": (500 * COIN, 1_000_000 * COIN)},
        )
        pool_twap.advance_slot(10)
        twap_before = pool_twap.twap_price()
        self.assertEqual(twap_before, 2_000 * PRICE_SCALE)
        # First swap manipulates spot upward inside slot 10
        pool_twap.swap(actor="manipulator", direction="quote_to_base", amount_in=200_000 * COIN)
        # TWAP inside slot 10 stays anchored at 2,000 while spot jumped > 2,400!
        self.assertEqual(pool_twap.twap_price(), twap_before)
        self.assertGreater(pool_twap.spot_price(), 2_400 * PRICE_SCALE)
        # Backrun sell in same slot sees BOTH stale divergence vs TWAP AND slot ratchet
        fq_back = pool_twap.quote_swap_fee("base_to_quote")
        self.assertTrue(fq_back.is_stale_picking_direction)
        self.assertGreater(fq_back.stale_surcharge_bps, 1_000)
        self.assertEqual(fq_back.slot_ratchet_bps, 40)

    def test_scenario3_same_slot_jit_sandwich(self) -> None:
        res = benchmark_scenario("same_slot_jit_sandwich")
        comp = res["comparison"]
        self.assertTrue(comp["all_invariants_ok"])

        # Unprotected JIT sandwich is highly profitable; shielded flips it deeply negative
        self.assertGreater(comp["unprotected_attacker_pnl_quote"], 0)
        self.assertLess(comp["shielded_attacker_pnl_quote"], 0)
        self.assertTrue(comp["attack_made_unprofitable"])
        self.assertGreater(comp["lp_pnl_improvement_quote"], 0)

        # Verify slot call progression 0 -> 1 -> 2 -> 3 -> 4 inside slot 15
        s_recs = res["shielded"]["receipts"]
        self.assertEqual([r["slot"] for r in s_recs], [15, 15, 15, 15, 15])
        self.assertEqual([r["slot_call_index_before"] for r in s_recs], [0, 1, 2, 3, 4])
        # Step 3 is JIT LP remove at n=3 -> 3^2 * 40 = 360 bps exit penalty
        self.assertEqual(s_recs[3]["action"], "remove_liquidity")
        self.assertEqual(s_recs[3]["jit_exit_fee_bps"], 360)
        self.assertGreater(s_recs[3]["jit_exit_fee_base"], 0)
        self.assertGreater(s_recs[3]["jit_exit_fee_quote"], 0)
        # Step 4 is bot backrun at n=4 -> 4^2 * 40 = 640 bps ratchet + stale surcharge
        self.assertEqual(s_recs[4]["action"], "swap")
        self.assertEqual(s_recs[4]["slot_ratchet_bps"], 640)
        self.assertGreater(s_recs[4]["stale_surcharge_bps"], 1_000)

    def test_pure_swap_sandwich_and_pure_jit_snipe_and_honest_multiblock_lp(self) -> None:
        init_b, init_q = 1_000 * COIN, 2_000_000 * COIN
        ref = 2_000 * PRICE_SCALE

        # 1) Pure 3-tx swap sandwich (no JIT LP)
        swap_sandwich = [
            ReplayEvent(slot=5, action="swap", actor="bot", external_reference_price=ref, direction="quote_to_base", amount_in=150_000 * COIN),
            ReplayEvent(slot=5, action="swap", actor="victim", direction="quote_to_base", amount_in=200_000 * COIN),
            ReplayEvent(slot=5, action="swap", actor="bot", direction="base_to_quote", amount_in_from_step=0),
        ]
        u_sw = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"bot": (500 * COIN, 500_000 * COIN), "victim": (100 * COIN, 500_000 * COIN)},
            events=swap_sandwich,
            config=HookConfig.unprotected(),
        )
        s_sw = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"bot": (500 * COIN, 500_000 * COIN), "victim": (100 * COIN, 500_000 * COIN)},
            events=swap_sandwich,
            config=HookConfig(),
        )
        self.assertGreater(u_sw["actors"]["bot"]["pnl_vs_hodl_quote"], 0)
        self.assertLess(s_sw["actors"]["bot"]["pnl_vs_hodl_quote"], 0)
        self.assertTrue(s_sw["invariants"]["conservation_ok"])

        # 2) Pure 3-tx JIT LP snipe (jit_add -> victim swap -> jit_remove in same slot)
        pure_jit = [
            ReplayEvent(slot=8, action="add_liquidity", actor="jit_lp", external_reference_price=ref, pool_fraction_bps=40_000),  # 4x pool!
            ReplayEvent(slot=8, action="swap", actor="victim", direction="quote_to_base", amount_in=200_000 * COIN),
            ReplayEvent(slot=8, action="remove_liquidity", actor="jit_lp", shares_to_burn=None),
        ]
        u_jit = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"jit_lp": (5_000 * COIN, 10_000_000 * COIN), "victim": (100 * COIN, 500_000 * COIN)},
            events=pure_jit,
            config=HookConfig.unprotected(),
        )
        s_jit = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"jit_lp": (5_000 * COIN, 10_000_000 * COIN), "victim": (100 * COIN, 500_000 * COIN)},
            events=pure_jit,
            config=HookConfig(),
        )
        # Unprotected JIT LP captures positive fee profit in 0 blocks; shielded flips strongly negative
        self.assertGreater(u_jit["actors"]["jit_lp"]["pnl_vs_hodl_quote"], 0)
        self.assertLess(s_jit["actors"]["jit_lp"]["pnl_vs_hodl_quote"], 0)
        self.assertGreater(
            s_jit["actors"]["passive_lp"]["pnl_vs_hodl_quote"],
            u_jit["actors"]["passive_lp"]["pnl_vs_hodl_quote"],
        )

        # 3) Honest multi-block LP (adds in slot 8, removes in slot 9): 0 bps exit fee!
        honest_lp_events = [
            ReplayEvent(slot=8, action="add_liquidity", actor="honest_lp", external_reference_price=ref, pool_fraction_bps=5_000),
            ReplayEvent(slot=9, action="remove_liquidity", actor="honest_lp", shares_to_burn=None),
        ]
        s_honest = run_replay(
            initial_reserve_base=init_b,
            initial_reserve_quote=init_q,
            initial_slot=0,
            actor_balances={"honest_lp": (1_000 * COIN, 2_000_000 * COIN)},
            events=honest_lp_events,
            config=HookConfig(),
        )
        rm_rec = s_honest["receipts"][1]
        self.assertEqual(rm_rec["jit_exit_fee_bps"], 0)
        self.assertEqual(rm_rec["jit_exit_fee_base"], 0)
        self.assertEqual(rm_rec["jit_exit_fee_quote"], 0)
        self.assertTrue(s_honest["invariants"]["conservation_ok"])


class TestLegitimateMultiblockRepricing(unittest.TestCase):
    """Verify Scenario 4 preserves price discovery with 0 bps slot ratchet."""

    def test_scenario4_multiblock_repricing_zero_ratchet_and_tight_tracking(self) -> None:
        res = benchmark_scenario("legitimate_multiblock_repricing")
        comp = res["comparison"]
        self.assertTrue(comp["all_invariants_ok"])

        s_recs = res["shielded"]["receipts"]
        self.assertEqual(len(s_recs), 12)
        # Every single block is first call in its slot -> EXACTLY 0 bps slot ratchet!
        for rec in s_recs:
            self.assertEqual(rec["slot_call_index_before"], 0)
            self.assertEqual(rec["slot_ratchet_bps"], 0)
            self.assertEqual(rec["ratchet_fee_amount"], 0)
        self.assertEqual(res["shielded"]["fees_quote_by_kind"]["ratchet"], 0)

        # Extra fee remains very modest (< 15 bps avg) and final spot tracks reference tightly (<= 10 bps)
        self.assertLessEqual(comp["shielded_avg_swap_extra_fee_bps"], 15)
        self.assertLessEqual(comp["shielded_tracking_error_bps"], 10)
        self.assertGreater(comp["lp_pnl_improvement_quote"], 0)


class TestExactConservationAcrossModesAndExtremes(unittest.TestCase):
    """Verify exact conservation of reserves + fees + actor balances under stress."""

    def test_all_scenarios_retained_and_extracted_modes_conserve_exact_units(self) -> None:
        for fee_mode in ("retained", "extracted"):
            for oracle_mode in ("external_with_twap_fallback", "twap_only", "blended"):
                cfg = HookConfig(fee_mode=fee_mode, oracle_mode=oracle_mode)
                bench = run_all_benchmarks(cfg)
                self.assertTrue(bench["ok"])
                self.assertTrue(bench["all_invariants_ok"])
                self.assertIn("methodological_limits", bench)
                for name in VALID_SCENARIOS:
                    sc = bench["scenarios"][name]
                    self.assertTrue(sc["unprotected"]["invariants"]["conservation_ok"])
                    self.assertTrue(sc["shielded"]["invariants"]["conservation_ok"])
                    self.assertTrue(sc["unprotected"]["invariants"]["k_non_decreasing_all_swaps"])
                    self.assertTrue(sc["shielded"]["invariants"]["k_non_decreasing_all_swaps"])
                    # Check exact fee partition on every swap receipt
                    for side in ("unprotected", "shielded"):
                        for rec in sc[side]["receipts"]:
                            if rec["action"] == "swap":
                                self.assertEqual(
                                    rec["base_fee_amount"] + rec["stale_fee_amount"] + rec["ratchet_fee_amount"],
                                    rec["fee_amount_in"],
                                )

    def test_dust_whale_and_fee_cap_conservation_stress(self) -> None:
        for fee_mode in ("retained", "extracted"):
            cfg = HookConfig(
                base_fee_bps=50,
                stale_slope_bps=10_000,
                stale_max_surcharge_bps=4_000,
                ratchet_step_bps=500,
                ratchet_max_bps=4_000,
                max_total_fee_bps=5_000,  # Forces cap enforcement
                fee_mode=fee_mode,
            )
            pool = ShieldedAMMPool(
                initial_reserve_base=500 * COIN,
                initial_reserve_quote=1_000_000 * COIN,
                initial_slot=0,
                config=cfg,
                actor_balances={
                    "t1": (10_000 * COIN, 10_000_000 * COIN),
                    "t2": (10_000 * COIN, 10_000_000 * COIN),
                },
            )
            # Trigger huge stale shock + multiple same-slot calls including dust (1 unit) and whale
            pool.advance_slot(5, external_reference_price=4_000 * PRICE_SCALE)
            for idx, (actor, direction, amt) in enumerate(
                [
                    ("t1", "quote_to_base", 1),
                    ("t1", "quote_to_base", 546),
                    ("t2", "quote_to_base", 100_000 * COIN),
                    ("t1", "base_to_quote", 50 * COIN),
                    ("t2", "quote_to_base", 500_000 * COIN),
                    ("t1", "base_to_quote", 1),
                ]
            ):
                rec = pool.swap(actor=actor, direction=direction, amount_in=amt, label=f"stress_{idx}")
                self.assertTrue(rec.conservation_ok)
                self.assertTrue(rec.k_non_decreasing)
                self.assertLessEqual(rec.total_fee_bps, cfg.max_total_fee_bps)
                self.assertEqual(
                    rec.base_fee_bps + rec.stale_surcharge_bps + rec.slot_ratchet_bps,
                    rec.total_fee_bps,
                )
                self.assertEqual(
                    rec.base_fee_amount + rec.stale_fee_amount + rec.ratchet_fee_amount,
                    rec.fee_amount_in,
                )
                self.assertGreaterEqual(pool.reserve_base, 1)
                self.assertGreaterEqual(pool.reserve_quote, 1)

            # Verify extracted mode actually populates fee vault while keeping exact supply conservation
            if fee_mode == "extracted":
                self.assertGreater(pool.fee_vault_base + pool.fee_vault_quote, 0)
            self.assertTrue(pool.check_conservation()["ok"])


class TestErgoAndQwenMidThoughtAdapterAndCLI(unittest.TestCase):
    """Verify native Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` adapters & CLI."""

    def setUp(self) -> None:
        self.adapter = StaleQuoteShieldToolAdapter()

    def test_tool_schema_declared(self) -> None:
        names = [t["function"]["name"] for t in SHIELD_TOOLS]
        self.assertEqual(names, ["simulate_stale_quote_shield"])

    def test_ergo_mode_a_and_inline_mid_thought_execution(self) -> None:
        ergo_trace = (
            "<ctrl1>Let me simulate both the casual human swap and the full 4-scenario benchmark.\n"
            '<ctrl3>{"name":"simulate_stale_quote_shield","arguments":{"scenario":"casual_human_swap","include_receipts":false}}<ctrl4>\n'
            '<ctrl3>{"name":"simulate_stale_quote_shield","arguments":{"scenario":"all","ratchet_step_bps":50,"include_receipts":false}}<ctrl4>\n'
            "<ctrl2>Summarizing simulation findings."
        )

        # Mode A: CodeExecutor<ctrl0>...<ctrl100>
        res_a = self.adapter.handle_ergo_tool_calls(ergo_trace, inline_mid_thought=False)
        self.assertEqual(len(res_a), 2)
        for item in res_a:
            self.assertEqual(item["name"], "simulate_stale_quote_shield")
            self.assertTrue(item["ergo_response"].startswith("CodeExecutor<ctrl0>"))
            self.assertTrue(item["ergo_response"].endswith("<ctrl100>"))
            payload = item["ergo_response"][len("CodeExecutor<ctrl0>") : -len("<ctrl100>")]
            decoded = json.loads(payload)
            self.assertTrue(decoded["ok"])
        self.assertEqual(res_a[0]["result"]["comparison"]["shielded_avg_swap_extra_fee_bps"], 0)
        self.assertEqual(res_a[1]["result"]["hook_config"]["ratchet_step_bps"], 50)
        self.assertTrue(res_a[1]["result"]["all_invariants_ok"])

        # Mode B: inline <ctrl5>...<ctrl6>
        traced = self.adapter.execute_mid_thought_trace(ergo_trace, dialect="auto", ergo_inline=True)
        self.assertEqual(traced["dialect"], "ergo")
        self.assertEqual(len(traced["calls"]), 2)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl5>"), 2)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl6>"), 2)

    def test_qwen_xml_and_json_mid_thought_execution(self) -> None:
        qwen_trace = (
            "<think>Testing both Qwen XML and Qwen JSON tool invocations.\n"
            "<tool_call>\n"
            "<function=simulate_stale_quote_shield>\n"
            "<parameter=scenario>stale_quote_latency_arb</parameter>\n"
            "<parameter=base_fee_bps>30</parameter>\n"
            "<parameter=include_receipts>false</parameter>\n"
            "</function>\n"
            "</tool_call>\n"
            "<tool_call>\n"
            '{"name": "simulate_stale_quote_shield", "arguments": {"scenario": "same_slot_jit_sandwich", "include_receipts": false}}\n'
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
            self.assertTrue(decoded["ok"])
            self.assertTrue(decoded["comparison"]["attack_made_unprofitable"])

        traced = self.adapter.execute_mid_thought_trace(qwen_trace, dialect="auto")
        self.assertEqual(traced["dialect"], "qwen")
        self.assertEqual(traced["augmented_transcript"].count("<tool_response>"), 2)

    def test_adapter_strict_refusals(self) -> None:
        r_unknown = self.adapter.execute("unknown_tool", {})
        self.assertFalse(r_unknown["ok"])
        self.assertIn("error", r_unknown)

        # Float argument rejected cleanly
        r_float = self.adapter.execute(
            "simulate_stale_quote_shield",
            {"scenario": "casual_human_swap", "base_fee_bps": json.loads("30.5")},
        )
        self.assertFalse(r_float["ok"])
        self.assertIn("error", r_float)

        # Decimal string in Qwen XML parameter rejected cleanly
        qwen_bad = (
            "<tool_call><function=simulate_stale_quote_shield>"
            "<parameter=base_fee_bps>30.5</parameter>"
            "</function></tool_call>"
        )
        bad_calls = self.adapter.handle_qwen_tool_calls(qwen_bad)
        self.assertEqual(len(bad_calls), 1)
        self.assertFalse(bad_calls[0]["result"]["ok"])

        # Invalid scenario rejected
        r_bad_sc = self.adapter.execute("simulate_stale_quote_shield", {"scenario": "nonexistent"})
        self.assertFalse(r_bad_sc["ok"])

    def test_cli_smoke(self) -> None:
        for argv in (
            ["benchmark", "--no-receipts"],
            ["scenario", "--name", "casual_human_swap", "--no-receipts"],
            ["scenario", "--name", "legitimate_multiblock_repricing", "--fee-mode", "extracted", "--no-receipts"],
            ["schema"],
            [
                "mid-thought",
                "--text",
                '<ctrl1><ctrl3>{"name":"simulate_stale_quote_shield","arguments":{"scenario":"casual_human_swap","include_receipts":false}}<ctrl4><ctrl2>',
            ],
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = main(argv)
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertIsInstance(parsed, dict)


if __name__ == "__main__":
    unittest.main(verbosity=2)
