#!/usr/bin/env python3
"""Comprehensive offline verification suite for `forensics_bot_shield.py`.

Verifies:
  1. Pure-stdlib, AST zero-float, zero-local-path, zero-secret, anti-hype & non-attribution hygiene
  2. Exact integer arithmetic & Wilson 95% confidence intervals (cross-checked vs 40-digit Decimal)
  3. Fee-trap pool detection (50%-98%+, `the-book` 70%-98% band, hidden & asymmetric sell traps)
  4. Empty-pool artificial price ladder detection (interior voids, liquidity cliffs, hollow depth)
  5. Block-0 bundled buying stats, Wilson intervals, scale-invariant curve-shape fingerprinting,
     and same-slot JIT swap & liquidity sandwich patterns
  6. Exact `SlotReferenceFee` / `EIP-8429` quadratic bot ratchet (human k=1 == 0 bps vs serial bot
     `min(max_bps, base_bps * (k - 1)^2)`), stale-quote shield, and flat 1% vs quadratic replay
  7. Native Amazon Ergo (`<ctrl3>..<ctrl4>` inline & multi-turn) and Qwen/Inkling (`<tool_call>`
     JSON & XML) mid-thought tool execution for `audit_pool_forensics` & `simulate_slot_ref_fee`
"""
from __future__ import annotations

import ast
import decimal
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import forensics_bot_shield as FBS  # noqa: E402


def assert_no_floats(obj: Any, path: str = "root") -> None:
    """Recursively assert that zero Python `float` instances appear anywhere in an output object."""
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            assert_no_floats(v, f"{path}[{i}]")


def decimal_wilson_95(k: int, n: int) -> tuple[decimal.Decimal, decimal.Decimal]:
    """Independent 40-digit Decimal reference implementation of Wilson 95% CI (z = 1.96)."""
    with decimal.localcontext() as ctx:
        ctx.prec = 40
        z = decimal.Decimal("1.96")
        z2 = z * z
        dn = decimal.Decimal(n)
        dk = decimal.Decimal(k)
        p = dk / dn
        den = dn + z2
        center = (dk + z2 / decimal.Decimal(2)) / den
        rad = (dn * p * (decimal.Decimal(1) - p) + z2 / decimal.Decimal(4)).sqrt()
        margin = (z * rad) / den
        lo = max(decimal.Decimal(0), center - margin)
        hi = min(decimal.Decimal(1), center + margin)
        return lo, hi


class TestHygieneAndOpsec(unittest.TestCase):
    """Audit pure-stdlib imports, zero floats, zero local paths/secrets, anti-hype & non-attribution."""

    def test_pure_stdlib_and_zero_float_ast(self) -> None:
        src = (HERE / "forensics_bot_shield.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        stdlib = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"Non-stdlib import: {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Float literal at line {node.lineno}: {node.value!r}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                self.fail(f"float() call at line {node.lineno}")

    def test_zero_local_paths_secrets_or_hype_slogans(self) -> None:
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"hf_[A-Za-z0-9]{20,}"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"AKIA[0-9A-Z]{16}"),
            re.compile(r"floor only goes up", re.IGNORECASE),
            re.compile(r"paying their holders", re.IGNORECASE),
            re.compile(r"anti-rug guarantee", re.IGNORECASE),
            re.compile(r"guaranteed return", re.IGNORECASE),
        ]
        for fname in ("forensics_bot_shield.py", "test_forensics_shield.py", "README.md"):
            fpath = HERE / fname
            if not fpath.is_file():
                continue
            text = fpath.read_text(encoding="utf-8")
            if fname == "test_forensics_shield.py":
                text = "\n".join(ln for ln in text.splitlines() if "re.compile(" not in ln)
            for pat in forbidden_patterns:
                self.assertIsNone(pat.search(text), f"Forbidden pattern {pat.pattern!r} matched in {fname}")

    def test_explicit_non_attribution_boundary_and_demo_zero_floats(self) -> None:
        demo = FBS.run_offline_demo()
        assert_no_floats(demo)
        notice_f = demo["forensics_demo"]["non_attribution_notice"]
        notice_r = demo["quadratic_ratchet_demo"]["non_attribution_notice"]
        self.assertIn("public addresses do not establish operator identity", notice_f.lower())
        self.assertIn("public addresses do not establish operator identity", notice_r.lower())
        self.assertEqual(demo["forensics_demo"]["ethos_mode"], "descriptive_measurement_only")


class TestExactIntegerMathAndWilson(unittest.TestCase):
    """Verify exact integer rounding, large-int precision, and exact-integer Wilson 95% CIs."""

    def test_strict_int_validation_and_rounding(self) -> None:
        self.assertEqual(FBS.div_floor(7, 2), 3)
        self.assertEqual(FBS.div_floor(-7, 2), -4)
        self.assertEqual(FBS.div_ceil(7, 2), 4)
        self.assertEqual(FBS.div_ceil(-7, 2), -3)
        self.assertEqual(FBS.div_round_half_up(5, 2), 3)
        self.assertEqual(FBS.isqrt_ceil(0), 0)
        self.assertEqual(FBS.isqrt_ceil(9), 3)
        self.assertEqual(FBS.isqrt_ceil(10), 4)

        with self.assertRaises(TypeError):
            FBS.require_int(1.25, "x")
        with self.assertRaises(TypeError):
            FBS.require_int(True, "x")

    def test_wilson_interval_exact_enclosure_and_symmetry(self) -> None:
        vacuous = FBS.wilson_interval_95(0, 0)
        self.assertFalse(vacuous.defined)
        self.assertIsNone(vacuous.point_bps)
        self.assertEqual((vacuous.lower_bps, vacuous.upper_bps), (0, 10_000))

        cases = [
            (0, 10),
            (10, 10),
            (5, 10),
            (3, 3),
            (1, 50),
            (50, 100),
            (73, 100),
            (1, 1_000),
            (999, 1_000),
            (42_000, 100_000),
        ]
        bps_scale = decimal.Decimal(FBS.BPS_SCALE)
        ppm_scale = decimal.Decimal(FBS.PPM_SCALE)
        for k, n in cases:
            ci = FBS.wilson_interval_95(k, n)
            assert_no_floats(ci.to_dict())
            self.assertTrue(ci.defined)
            ref_lo, ref_hi = decimal_wilson_95(k, n)

            # Conservative outer enclosure: integer bounds always contain the true real interval
            self.assertLessEqual(decimal.Decimal(ci.lower_bps) / bps_scale, ref_lo)
            self.assertGreaterEqual(decimal.Decimal(ci.upper_bps) / bps_scale, ref_hi)
            # Tight within 1 bps (0.0001)
            self.assertLessEqual(ref_lo - decimal.Decimal(ci.lower_bps) / bps_scale, decimal.Decimal("0.0001"))
            self.assertLessEqual(decimal.Decimal(ci.upper_bps) / bps_scale - ref_hi, decimal.Decimal("0.0001"))

            # PPM precision tight within 1 ppm (0.000001)
            self.assertLessEqual(decimal.Decimal(ci.lower_ppm) / ppm_scale, ref_lo)
            self.assertGreaterEqual(decimal.Decimal(ci.upper_ppm) / ppm_scale, ref_hi)
            self.assertLessEqual(ref_lo - decimal.Decimal(ci.lower_ppm) / ppm_scale, decimal.Decimal("0.000001"))
            self.assertLessEqual(decimal.Decimal(ci.upper_ppm) / ppm_scale - ref_hi, decimal.Decimal("0.000001"))

            # Exact symmetry: lower(k, n) + upper(n - k, n) == 10_000
            mirror = FBS.wilson_interval_95(n - k, n)
            self.assertEqual(ci.lower_bps + mirror.upper_bps, FBS.BPS_SCALE)
            self.assertEqual(ci.upper_bps + mirror.lower_bps, FBS.BPS_SCALE)

        # Narrowing with larger N at fixed 50% proportion
        w_small = FBS.wilson_interval_95(5, 10)
        w_large = FBS.wilson_interval_95(500, 1_000)
        self.assertLess(w_large.width_bps, w_small.width_bps)

        with self.assertRaises(ValueError):
            FBS.wilson_interval_95(11, 10)


class TestFeeTrapForensics(unittest.TestCase):
    """Test fee-trap pool detection across 50%-98% bands, hidden fees & asymmetric traps."""

    def test_standard_pool_and_5000_bps_threshold(self) -> None:
        clean = FBS.analyze_fee_trap(
            declared_fee_bps=30,
            swap_samples=[
                {"side": "BUY", "expected_out_zero_fee": 100_000, "actual_out": 99_700},
                {"side": "SELL", "expected_out_zero_fee": 100_000, "actual_out": 99_700},
            ],
        )
        assert_no_floats(clean)
        self.assertFalse(clean["fee_trap_detected"])
        self.assertFalse(clean["in_book_70_98_band"])
        self.assertEqual(clean["effective_fee_bps"], 30)
        self.assertEqual(clean["classification"], "STANDARD_FEE_UNDER_3")

        just_below = FBS.analyze_fee_trap(declared_fee_bps=4_999)
        self.assertFalse(just_below["fee_trap_detected"])
        self.assertEqual(just_below["classification"], "ELEVATED_FEE_10_49")

        at_threshold = FBS.analyze_fee_trap(declared_fee_bps=5_000)
        self.assertTrue(at_threshold["fee_trap_detected"])
        self.assertFalse(at_threshold["in_book_70_98_band"])
        self.assertEqual(at_threshold["classification"], "FEE_TRAP_50_69")

    def test_book_70_to_98_percent_fee_traps(self) -> None:
        for fee_bps, expected_tier in [
            (7_000, "FEE_TRAP_SEVERE_70_89"),
            (8_500, "FEE_TRAP_SEVERE_70_89"),
            (9_200, "FEE_TRAP_EXTREME_90_99"),
            (9_800, "FEE_TRAP_EXTREME_90_99"),
        ]:
            res = FBS.analyze_fee_trap(declared_fee_bps=fee_bps)
            assert_no_floats(res)
            self.assertTrue(res["fee_trap_detected"])
            self.assertTrue(res["in_book_70_98_band"])
            self.assertEqual(res["effective_fee_bps"], fee_bps)
            self.assertEqual(res["classification"], expected_tier)

    def test_hidden_asymmetric_sell_trap_and_compounded_taxes(self) -> None:
        # Pool declares 0.30% fee, charges 1% on buys, 97% on sells
        res = FBS.analyze_fee_trap(
            declared_fee_bps=30,
            swap_samples=[
                {"side": "BUY", "expected_out_zero_fee": 100_000, "actual_out": 99_000},
                {"side": "SELL", "expected_out_zero_fee": 100_000, "actual_out": 3_000},
                {"side": "SELL", "expected_out_zero_fee": 100_000, "actual_out": 4_000},
            ],
        )
        assert_no_floats(res)
        self.assertTrue(res["fee_trap_detected"])
        self.assertTrue(res["in_book_70_98_band"])
        self.assertEqual(res["buy_side_max_fee_bps"], 100)
        self.assertEqual(res["sell_side_max_fee_bps"], 9_700)
        self.assertEqual(res["effective_fee_bps"], 9_700)
        self.assertEqual(res["hidden_fee_discrepancy_bps"], 9_670)
        self.assertEqual(res["asymmetric_fee_spread_bps"], 9_600)
        self.assertEqual(res["trap_swap_count"], 2)
        self.assertEqual(res["fee_trap_swap_rate_ci_95"]["trials"], 3)
        self.assertEqual(res["fee_trap_swap_rate_ci_95"]["successes"], 2)

        # Compounded 50% pool fee + 50% transfer tax = exact 75% (7500 bps), never > 100%
        comp = FBS.analyze_fee_trap(declared_fee_bps=5_000, transfer_tax_bps=5_000)
        self.assertEqual(comp["declared_total_fee_bps"], 7_500)
        self.assertTrue(comp["in_book_70_98_band"])


class TestHollowPriceLadderForensics(unittest.TestCase):
    """Test empty-pool artificial price ladder & liquidity cliff detection."""

    def test_healthy_continuous_ladder_not_flagged(self) -> None:
        ladder = [{"price_units": 100 + i * 2, "liquidity_units": 100_000} for i in range(10)]
        res = FBS.analyze_price_ladder(ladder)
        assert_no_floats(res)
        self.assertTrue(res["analyzed"])
        self.assertFalse(res["hollow_ladder_detected"])
        self.assertEqual(res["classification"], "CONTINUOUS_DEPTH_LADDER")
        self.assertEqual(res["hollow_depth_ratio_bps"], 0)
        self.assertEqual(res["interior_void_count"], 0)
        self.assertEqual(res["liquidity_cliff_drop_bps"], 0)

    def test_artificial_empty_pool_price_ladder_detected(self) -> None:
        ladder = [
            {"price_units": 100, "liquidity_units": 1_000_000},
            {"price_units": 150, "liquidity_units": 0},
            {"price_units": 200, "liquidity_units": 0},
            {"price_units": 300, "liquidity_units": 0},
            {"price_units": 400, "liquidity_units": 0},
            {"price_units": 500, "liquidity_units": 500},
        ]
        res = FBS.analyze_price_ladder(ladder)
        assert_no_floats(res)
        self.assertTrue(res["hollow_ladder_detected"])
        self.assertEqual(res["classification"], "HOLLOW_ARTIFICIAL_PRICE_LADDER")
        self.assertEqual(res["nonzero_level_count"], 2)
        self.assertEqual(res["interior_void_count"], 4)
        self.assertEqual(res["max_price_gap_bps"], 40_000)
        self.assertEqual(res["displayed_vs_weighted_price_premium_bps"], 40_000)
        self.assertEqual(res["liquidity_cliff_drop_bps"], 10_000)
        self.assertGreaterEqual(res["hollow_depth_ratio_bps"], 8_000)
        self.assertIn("INTERIOR_VOID_PRICE_JUMP", res["triggers"])
        self.assertEqual(res["empty_bin_rate_ci_95"]["successes"], 5)
        self.assertEqual(res["empty_bin_rate_ci_95"]["trials"], 6)

    def test_zero_liquidity_and_empty_input(self) -> None:
        empty_pool = FBS.analyze_price_ladder(
            [{"price_units": 100, "liquidity_units": 0}, {"price_units": 200, "liquidity_units": 0}]
        )
        self.assertTrue(empty_pool["hollow_ladder_detected"])
        self.assertEqual(empty_pool["classification"], "EMPTY_POOL_LADDER")
        self.assertEqual(empty_pool["hollow_depth_ratio_bps"], 10_000)

        no_data = FBS.analyze_price_ladder([])
        self.assertFalse(no_data["analyzed"])
        self.assertFalse(no_data["hollow_ladder_detected"])


class TestBlock0CurveAndJitForensics(unittest.TestCase):
    """Test Block-0 bundled buying, Wilson CIs, curve-shape fingerprinting & JIT sandwiches."""

    def test_block0_cluster_stats_and_scale_invariant_curve_fingerprint(self) -> None:
        base_trades = [
            {"slot": 500, "tx_index": 0, "trader": "addr_1", "side": "BUY", "amount_quote": 40_000, "price_units": 100, "bundle_id": "bndl_a"},
            {"slot": 500, "tx_index": 1, "trader": "addr_2", "side": "BUY", "amount_quote": 35_000, "price_units": 180, "bundle_id": "bndl_a"},
            {"slot": 500, "tx_index": 2, "trader": "addr_3", "side": "BUY", "amount_quote": 25_000, "price_units": 300, "bundle_id": "bndl_a"},
            {"slot": 501, "tx_index": 0, "trader": "addr_4", "side": "BUY", "amount_quote": 15_000, "price_units": 320},
            {"slot": 502, "tx_index": 0, "trader": "addr_1", "side": "SELL", "amount_quote": 55_000, "price_units": 240},
            {"slot": 503, "tx_index": 0, "trader": "addr_2", "side": "SELL", "amount_quote": 42_000, "price_units": 170},
            {"slot": 504, "tx_index": 0, "trader": "addr_3", "side": "SELL", "amount_quote": 22_000, "price_units": 115},
            {"slot": 505, "tx_index": 0, "trader": "addr_5", "side": "BUY", "amount_quote": 5_000, "price_units": 105},
        ]
        res1 = FBS.analyze_block0_and_curve_shape(500, base_trades)
        assert_no_floats(res1)
        self.assertTrue(res1["block0_bundle_detected"])
        self.assertEqual(res1["block0_buy_count"], 3)
        self.assertEqual(res1["total_buy_count"], 5)
        self.assertEqual(res1["block0_bundled_buy_count"], 3)
        self.assertEqual(res1["block0_distinct_addresses"], 3)
        self.assertEqual(res1["block0_volume_share_bps"], 8_333)  # 100_000 / 120_000
        # Exact HHI = (0.40^2 + 0.35^2 + 0.25^2) = 0.16 + 0.1225 + 0.0625 = 0.3450 -> 3450 bps
        self.assertEqual(res1["block0_address_hhi_bps"], 3_450)
        self.assertEqual(res1["block0_buy_rate_ci_95"]["point_bps"], 6_000)
        self.assertIn("public addresses do not establish operator identity", res1["attribution_limit"].lower())

        # Scale invariance: 777x prices and 13x volumes produce bit-exact identical curve fingerprint
        scaled_trades = [
            {
                **t,
                "slot": t["slot"] + 9_000,
                "amount_quote": t["amount_quote"] * 13,
                "price_units": t["price_units"] * 777,
            }
            for t in base_trades
        ]
        ref_fp = [{"launch_id": "template-launch-001", "shape_score_vector_bps": res1["curve_shape"]["shape_score_vector_bps"]}]
        res_scaled = FBS.analyze_block0_and_curve_shape(9_500, scaled_trades, reference_curve_fingerprints=ref_fp)
        assert_no_floats(res_scaled)
        self.assertEqual(
            res_scaled["curve_shape"]["shape_score_vector_bps"],
            res1["curve_shape"]["shape_score_vector_bps"],
        )
        self.assertEqual(
            res_scaled["curve_shape"]["shape_fingerprint_sha256"],
            res1["curve_shape"]["shape_fingerprint_sha256"],
        )
        self.assertTrue(res_scaled["identical_curve_shape_detected"])
        self.assertEqual(res_scaled["curve_shape_comparisons"][0]["cosine_similarity_bps"], 10_000)
        self.assertEqual(res_scaled["curve_shape_comparisons"][0]["l1_similarity_bps"], 10_000)

        # Contrasting organic monotonic accumulation curve does NOT match template
        organic_trades = [
            {"slot": 700 + i, "tx_index": 0, "trader": f"org_{i}", "side": "BUY", "amount_quote": 10_000, "price_units": 100 + i * 15}
            for i in range(8)
        ]
        res_org = FBS.analyze_block0_and_curve_shape(700, organic_trades, reference_curve_fingerprints=ref_fp)
        self.assertFalse(res_org["block0_bundle_detected"])
        self.assertFalse(res_org["identical_curve_shape_detected"])

    def test_jit_swap_and_liquidity_sandwich_detection(self) -> None:
        trades = [
            # Slot 800: Long swap sandwich (BUY -> victim BUY -> SELL by same bracketing address)
            {"slot": 800, "tx_index": 0, "trader": "mev_a", "side": "BUY", "amount_quote": 50_000, "price_units": 1_000},
            {"slot": 800, "tx_index": 1, "trader": "victim_1", "side": "BUY", "amount_quote": 30_000, "price_units": 1_060},
            {"slot": 800, "tx_index": 2, "trader": "mev_a", "side": "SELL", "amount_quote": 52_500, "price_units": 1_050},
            # Slot 801: JIT Liquidity bracket (ADD_LIQ -> victim SELL -> REMOVE_LIQ)
            {"slot": 801, "tx_index": 0, "trader": "jit_lp", "side": "ADD_LIQ", "amount_quote": 100_000},
            {"slot": 801, "tx_index": 1, "trader": "victim_2", "side": "SELL", "amount_quote": 25_000, "price_units": 1_040},
            {"slot": 801, "tx_index": 2, "trader": "jit_lp", "side": "REMOVE_LIQ", "amount_quote": 100_450},
            # Slot 802 & 803: Cross-slot normal trade (NOT a same-slot JIT sandwich)
            {"slot": 802, "tx_index": 0, "trader": "swing_trader", "side": "BUY", "amount_quote": 20_000, "price_units": 1_040},
            {"slot": 802, "tx_index": 1, "trader": "other_user", "side": "BUY", "amount_quote": 10_000, "price_units": 1_045},
            {"slot": 803, "tx_index": 0, "trader": "swing_trader", "side": "SELL", "amount_quote": 21_000, "price_units": 1_055},
        ]
        res = FBS.analyze_jit_sandwich(trades)
        assert_no_floats(res)
        self.assertTrue(res["jit_sandwich_detected"])
        self.assertEqual(res["swap_sandwich_count"], 1)
        self.assertEqual(res["jit_liquidity_sandwich_count"], 1)
        self.assertEqual(res["sandwiched_victim_swap_count"], 2)
        self.assertEqual(res["affected_slots_count"], 2)
        self.assertEqual(res["total_estimated_gross_spread_quote"], 2_950)
        swap_pat = [p for p in res["patterns"] if p["pattern_type"] == "SWAP_SANDWICH_LONG"][0]
        self.assertEqual(swap_pat["max_victim_price_impact_bps"], 600)
        self.assertTrue(swap_pat["positive_gross_spread"])
        self.assertEqual(res["sandwiched_swap_rate_ci_95"]["successes"], 2)


class TestQuadraticBotRatchet(unittest.TestCase):
    """Test exact SlotReferenceFee / EIP-8429 quadratic math, stale-quote shield & flat vs quadratic replay."""

    def test_exact_quadratic_formula_human_zero_and_cap(self) -> None:
        # base_bps = 50, max_bps = 5000
        expected = [
            (1, 0),      # Human swap #1 in slot: strictly 0 bps surcharge
            (2, 50),     # 50 * 1^2
            (3, 200),    # 50 * 2^2
            (4, 450),    # 50 * 3^2
            (5, 800),    # 50 * 4^2
            (6, 1_250),  # 50 * 5^2
            (10, 4_050), # 50 * 9^2
            (11, 5_000), # 50 * 10^2 == cap
            (12, 5_000), # capped at 5000
            (25, 5_000), # capped at 5000
        ]
        for k, exp in expected:
            self.assertEqual(
                FBS.compute_quadratic_surcharge_bps(k, base_bps=50, max_bps=5_000),
                exp,
                f"Mismatch at k={k}",
            )

    def test_comparative_extraction_replay_flat_1pct_vs_quadratic_ratchet(self) -> None:
        swaps = [
            # 3 normal single-swap-per-slot human swaps (100_000 each -> 300_000 total)
            {"slot": 100, "tx_index": 0, "actor": "h1", "actor_type": "human", "amount_in": 100_000, "quote_slot": 99, "quoted_price_units": 1_000, "reference_price_units": 1_005},
            {"slot": 101, "tx_index": 0, "actor": "h2", "actor_type": "human", "amount_in": 100_000, "quote_slot": 101, "quoted_price_units": 1_005, "reference_price_units": 1_005},
            {"slot": 102, "tx_index": 0, "actor": "h3", "actor_type": "human", "amount_in": 100_000, "quote_slot": 101, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            # 5 serial same-slot bot swaps across 5 Sybil addresses (pool-scope STILL escalates!)
            {"slot": 103, "tx_index": 0, "actor": "sybil_b1", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 103, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            {"slot": 103, "tx_index": 1, "actor": "sybil_b2", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 103, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            {"slot": 103, "tx_index": 2, "actor": "sybil_b3", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 103, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            {"slot": 103, "tx_index": 3, "actor": "sybil_b4", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 103, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            {"slot": 103, "tx_index": 4, "actor": "sybil_b5", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 103, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            # 2 stale-quote attempts blocked before execution
            {"slot": 104, "tx_index": 0, "actor": "stale_age", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 95, "quoted_price_units": 1_010, "reference_price_units": 1_010},
            {"slot": 104, "tx_index": 1, "actor": "stale_px", "actor_type": "bot", "amount_in": 100_000, "quote_slot": 104, "quoted_price_units": 900, "reference_price_units": 1_010},
        ]
        res = FBS.simulate_quadratic_bot_ratchet(
            swaps,
            base_bps=50,
            max_bps=5_000,
            flat_comparison_bps=100,
            window_slots=1,
            counter_scope="pool",
            max_quote_age_slots=2,
            max_price_deviation_bps=200,
        )
        assert_no_floats(res)

        totals = res["totals"]
        self.assertEqual(totals["submitted_swaps"], 10)
        self.assertEqual(totals["executed_swaps"], 8)
        self.assertEqual(totals["stale_quotes_blocked_count"], 2)
        self.assertEqual(totals["stale_quote_volume_shielded"], 200_000)

        comp = res["comparative_extraction_replay"]
        flat = comp["flat_extractive_regime"]
        quad = comp["quadratic_ratchet_regime"]
        delta = comp["delta_quadratic_vs_flat"]

        # Flat 1%: humans pay 3,000 (100 bps), bots pay 5,000 (100 bps)
        self.assertEqual(flat["human_fee_units"], 3_000)
        self.assertEqual(flat["bot_fee_units"], 5_000)
        self.assertEqual(flat["human_effective_bps"], 100)

        # Quadratic ratchet: humans pay EXACTLY 0 (0 bps), bots pay 0+500+2000+4500+8000 = 15,000 (300 bps)
        self.assertEqual(quad["human_fee_units"], 0)
        self.assertEqual(quad["human_effective_bps"], 0)
        self.assertEqual(quad["bot_fee_units"], 15_000)
        self.assertEqual(quad["bot_effective_bps"], 300)
        self.assertEqual(quad["human_fee_burden_share_bps"], 0)
        self.assertEqual(quad["bot_fee_burden_share_bps"], 10_000)

        # 100.00% human fee reduction vs flat 1%; +200.00% bot fee increase vs flat 1%
        self.assertEqual(delta["human_fee_savings_units"], 3_000)
        self.assertEqual(delta["human_fee_reduction_bps"], 10_000)
        self.assertEqual(delta["bot_fee_delta_units"], 10_000)
        self.assertEqual(delta["bot_fee_delta_bps"], 20_000)

        # Stale quote rejection reasons verified
        blocked = [e for e in res["events"] if e["blocked_by_stale_quote_shield"]]
        self.assertEqual(len(blocked), 2)
        self.assertIn("QUOTE_AGE_EXCEEDED", blocked[0]["stale_quote_check"]["reasons"])
        self.assertIn("PRICE_DEVIATION_EXCEEDED", blocked[1]["stale_quote_check"]["reasons"])

    def test_rolling_window_eip8429_and_future_quote_rejection(self) -> None:
        # 3-slot sliding window: slots 10, 11, 12 escalate k=1,2,3; slot 15 resets to k=1 (0 bps)
        swaps = [
            {"slot": 10, "actor": "a", "actor_type": "bot", "amount_in": 10_000},
            {"slot": 11, "actor": "b", "actor_type": "bot", "amount_in": 10_000},
            {"slot": 12, "actor": "c", "actor_type": "bot", "amount_in": 10_000},
            {"slot": 15, "actor": "h", "actor_type": "human", "amount_in": 10_000},
            # Future-dated quote must be rejected
            {"slot": 16, "actor": "bad", "actor_type": "bot", "amount_in": 10_000, "quote_slot": 20},
        ]
        res = FBS.simulate_quadratic_bot_ratchet(swaps, base_bps=40, max_bps=2_000, window_slots=3)
        assert_no_floats(res)
        exec_events = [e for e in res["events"] if e["executed"]]
        self.assertEqual([e["window_call_index_k"] for e in exec_events], [1, 2, 3, 1])
        self.assertEqual([e["quadratic_surcharge_bps"] for e in exec_events], [0, 40, 160, 0])
        self.assertIn("INVALID_FUTURE_QUOTE_SLOT", res["events"][-1]["stale_quote_check"]["reasons"])


class TestMidThoughtToolAdapter(unittest.TestCase):
    """Test native Amazon Ergo (<ctrl3>..<ctrl4>) and Qwen/Inkling (<tool_call>) adapters."""

    def test_ergo_inline_and_multiturn_midthought_traces(self) -> None:
        adapter = FBS.ForensicsBotShieldAdapter()

        # Verify tool schema exports both required tools
        schema_names = {t["function"]["name"] for t in adapter.tool_schemas()}
        self.assertEqual(schema_names, {"audit_pool_forensics", "simulate_slot_ref_fee"})

        # 1. Ergo inline multi-hop calling BOTH audit_pool_forensics and simulate_slot_ref_fee
        audit_call = json.dumps(
            {
                "name": "audit_pool_forensics",
                "arguments": {
                    "pool_id": "ergo-pool-77",
                    "creation_slot": 100,
                    "declared_fee_bps": 8_200,
                    "price_ladder": [
                        {"price_units": 100, "liquidity_units": 500_000},
                        {"price_units": 200, "liquidity_units": 0},
                        {"price_units": 400, "liquidity_units": 100},
                    ],
                },
            },
            separators=(",", ":"),
        )
        sim_call = json.dumps(
            {
                "name": "simulate_slot_ref_fee",
                "arguments": {
                    "base_bps": 50,
                    "max_bps": 5_000,
                    "swaps": [
                        {"slot": 10, "actor_type": "human", "amount_in": 100_000},
                        {"slot": 11, "actor_type": "bot", "amount_in": 100_000},
                        {"slot": 11, "actor_type": "bot", "amount_in": 100_000},
                        {"slot": 11, "actor_type": "bot", "amount_in": 100_000},
                    ],
                },
            },
            separators=(",", ":"),
        )
        inline_chunks = iter(
            [
                f"Checking pool fees and ladder first.<ctrl3>{audit_call}<ctrl4>",
                f"Fee trap detected (82.00%). Running SlotReferenceFee replay.<ctrl3>{sim_call}<ctrl4>",
                "Verified exact quadratic ratchet.<ctrl2>Audit complete: 8200 bps fee trap; human surcharge=0 bps.<ctrl100>",
            ]
        )
        trace = adapter.run_ergo_inline("User<ctrl0>Audit pool and simulate defense<ctrl100>", lambda _s: next(inline_chunks))
        self.assertEqual(trace.dialect, "ergo_inline")
        self.assertEqual(trace.total_calls, 2)
        self.assertEqual(trace.successful_calls, 2)
        self.assertEqual(trace.error_calls, 0)
        self.assertIn("<ctrl5>", trace.full_transcript)
        self.assertIn("<ctrl6>", trace.full_transcript)
        self.assertTrue(trace.hops[0].calls[0]["response"]["result"]["fee_trap"]["in_book_70_98_band"])
        self.assertEqual(
            trace.hops[1].calls[0]["response"]["result"]["comparative_extraction_replay"]["quadratic_ratchet_regime"]["human_fee_units"],
            0,
        )
        assert_no_floats(trace.hops[0].calls[0]["response"])
        assert_no_floats(trace.hops[1].calls[0]["response"])

        # 2. Ergo native multi-turn (CodeExecutor<ctrl0>...<ctrl100>)
        mt_turns = iter(
            [
                f"Inspecting pool.<ctrl2><ctrl3>{audit_call}<ctrl4><ctrl100>",
                "Done.<ctrl2>Verified 82% fee trap and hollow ladder.<ctrl100>",
            ]
        )
        mt_trace = adapter.run_ergo_multiturn("User<ctrl0>Audit pool<ctrl100>", lambda _s: next(mt_turns))
        self.assertEqual(mt_trace.dialect, "ergo_multiturn")
        self.assertEqual(mt_trace.successful_calls, 1)
        self.assertIn("CodeExecutor<ctrl0>", mt_trace.full_transcript)

    def test_qwen_inkling_json_and_xml_midthought_traces(self) -> None:
        adapter = FBS.ForensicsBotShieldAdapter()

        # Hop 1 uses Qwen JSON <tool_call>, Hop 2 uses Qwen XML <tool_call><function=...>
        qwen_json = json.dumps(
            {
                "name": "audit_pool_forensics",
                "arguments": {"pool_id": "qwen-pool-95", "declared_fee_bps": 9_500},
            },
            separators=(",", ":"),
        )
        swaps_json = json.dumps(
            [
                {"slot": 50, "actor_type": "human", "amount_in": 10_000},
                {"slot": 51, "actor_type": "bot", "amount_in": 10_000},
                {"slot": 51, "actor_type": "bot", "amount_in": 10_000},
            ],
            separators=(",", ":"),
        )
        qwen_xml = (
            "<tool_call>\n"
            "<function=simulate_slot_ref_fee>\n"
            f"<parameter=swaps>{swaps_json}</parameter>\n"
            "<parameter=base_bps>50</parameter>\n"
            "<parameter=max_bps>5000</parameter>\n"
            "<parameter=enforce_stale_quote_shield>true</parameter>\n"
            "</function>\n"
            "</tool_call>"
        )
        chunks = iter(
            [
                f"Auditing pool fee structure.\n<tool_call>\n{qwen_json}\n</tool_call>",
                f"95% fee trap confirmed. Simulating SlotReferenceFee ratchet.\n{qwen_xml}",
                "Both measurements grounded.\n</think>\nPool exhibits 95.00% fee trap; quadratic ratchet keeps human surcharge at 0 bps.",
            ]
        )
        trace = adapter.run_qwen_inkling("Audit qwen-pool-95 and compare ratchet", lambda _s: next(chunks))
        self.assertEqual(trace.dialect, "qwen_inkling")
        self.assertEqual(trace.total_calls, 2)
        self.assertEqual(trace.successful_calls, 2)
        self.assertEqual(trace.error_calls, 0)
        self.assertEqual(trace.hops[0].calls[0]["dialect"], "qwen_json")
        self.assertEqual(trace.hops[1].calls[0]["dialect"], "qwen_xml")
        self.assertIn("<tool_response>", trace.full_transcript)
        self.assertIn("public addresses do not establish operator identity", trace.full_transcript.lower())

    def test_adapter_strict_schema_validation(self) -> None:
        adapter = FBS.ForensicsBotShieldAdapter()

        unknown = adapter.execute_tool("nonexistent_tool", {})
        self.assertFalse(unknown["ok"])
        self.assertIn("unknown_tool", unknown["error"])

        missing_req = adapter.execute_tool("simulate_slot_ref_fee", {"base_bps": 50})
        self.assertFalse(missing_req["ok"])
        self.assertIn("missing required parameter", missing_req["error"])

        float_rejected = adapter.execute_tool("audit_pool_forensics", {"declared_fee_bps": 75.5})
        self.assertFalse(float_rejected["ok"])
        self.assertIn("schema_validation_failed", float_rejected["error"])

        xml_float_rejected = adapter.execute_tool(
            "audit_pool_forensics", {"declared_fee_bps": "75.5"}, from_xml=True
        )
        self.assertFalse(xml_float_rejected["ok"])
        self.assertIn("schema_validation_failed", xml_float_rejected["error"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
