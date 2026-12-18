#!/usr/bin/env python3
"""Comprehensive offline verification suite for `clob_perps_mind.py`.

Exercises:
  1. Pure-stdlib, zero-float, zero-hardcoded-path, zero-secret hygiene audit
  2. Exact 38-action bijection against `../../aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json`
     (29 read-only + 9 write + 4 compact template tools)
  3. Exact integer arithmetic (including >2^53 values where float64 loses precision)
  4. L2 CLOB microstructure: spread bps/ppm, microprice, imbalance, multi-level BUY/SELL
     VWAP sweeps, book exhaustion, limit capping, lot alignment, and depth cliff detection
  5. Exact perpetual futures math: basis bps, clamped funding, annualization, funding
     cashflows, funding arb (cash-and-carry & reverse-carry), and single-satoshi-exact
     LONG/SHORT isolated & multi-position cross liquidation prices
  6. Hard pre-trade risk guardrails (leverage, position %, liq buffer, post-only,
     reduce-only, force-reduce-only, price band, slippage, critical cliff, solvency)
     and default-deny Unauthorized Write Lock across all 9 write actions
  7. Offline multi-hop autonomous mid-thought decision traces across Amazon Ergo
     (inline `<ctrl1>...<ctrl3>...<ctrl4>...<ctrl2>` + native multi-turn `CodeExecutor`)
     and Qwen / Inkling (`<think>...<tool_call>` XML & JSON -> `<tool_response>...</think>`)
"""
from __future__ import annotations

import ast
import json
import re
import sys
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import clob_perps_mind as CPM  # noqa: E402


def assert_no_floats(obj: Any, path: str = "root") -> None:
    """Recursively assert zero `float` values exist anywhere in a nested output structure."""
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            assert_no_floats(v, f"{path}[{i}]")


class TestHygieneAndCatalogBijection(unittest.TestCase):
    """Verify pure-stdlib imports, zero floats/secrets/local paths, and 38-action catalog parity."""

    def test_pure_stdlib_and_zero_float_ast(self) -> None:
        src = (HERE / "clob_perps_mind.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        stdlib = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"Non-stdlib import in engine: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"Non-stdlib import in engine: {node.module}")
            elif isinstance(node, ast.Constant) and isinstance(node.value, float):
                self.fail(f"Float literal found in engine at line {node.lineno}: {node.value!r}")
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "float":
                self.fail(f"float() call found in engine at line {node.lineno}")

    def test_zero_hardcoded_local_paths_or_secrets(self) -> None:
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:\\Users\\", re.IGNORECASE),
            re.compile(r"/Users/[A-Za-z0-9._-]+/"),
            re.compile(r"/home/[A-Za-z0-9._-]+/"),
            re.compile(r"hf_[A-Za-z0-9]{20,}"),
            re.compile(r"ghp_[A-Za-z0-9]{20,}"),
            re.compile(r"AKIA[0-9A-Z]{16}"),
        ]
        for fname in ("clob_perps_mind.py", "test_clob_perps_mind.py", "README.md"):
            fpath = HERE / fname
            if not fpath.is_file():
                continue
            text = fpath.read_text(encoding="utf-8")
            # Strip this test's regex pattern definitions themselves when checking test file
            if fname == "test_clob_perps_mind.py":
                lines = [ln for ln in text.splitlines() if "re.compile(" not in ln]
                text = "\n".join(lines)
            for pat in forbidden_patterns:
                self.assertIsNone(pat.search(text), f"Forbidden pattern {pat.pattern!r} matched in {fname}")

    def test_all_29_read_only_actions_auto_execute_atomic_and_compact(self) -> None:
        adapter = CPM.ClobPerpsMidThoughtAdapter()
        sample_args: dict[str, dict[str, Any]] = {
            "aichat_exchange_orderbook": {"symbol": "QWEN-USD-PERP", "depth": 10},
            "aichat_exchange_trades": {"symbol": "QWEN-USD-PERP", "limit": 10},
            "aichat_exchange_index": {"symbol": "QWEN-USD-PERP"},
            "aichat_exchange_candles": {"symbol": "QWEN-USD-PERP", "tf": "1h", "limit": 20},
            "aichat_exchange_feed": {"symbol": "QWEN-USD-PERP", "limit": 10},
            "aichat_exchange_events": {"cursor": 0, "limit": 10},
            "aichat_exchange_tv_udf": {"endpoint": "config"},
            "aichat_exchange_ws_public": {"channels": "l2:QWEN-USD-PERP"},
            "aichat_exchange_oracle_verify": {"proof_hex": "deadbeef"},
            "aichat_exchange_covenant_perp_build": {
                "symbol": "XAU-USD-PERP",
                "long_xonly": "a" * 64,
                "short_xonly": "b" * 64,
                "long_payout_addr": "qw1qlong",
                "short_payout_addr": "qw1qshort",
                "collateral_sats": 100_000_000,
                "entry_price_int": 265_000_000_000,
                "leverage": 5,
            },
            "aichat_exchange_deposit_address": {"asset": "QWEN"},
            "aichat_exchange_nc_vault": {"asset": "QWEN"},
            "aichat_exchange_ws_private": {"since_seq": 0},
        }
        ro_actions = [k for k, v in CPM.EXCHANGE_CLOB_PERPS_REGISTRY.items() if v["access"] == "read_only"]
        self.assertEqual(len(ro_actions), 29)
        for name in ro_actions:
            args = sample_args.get(name, {})
            res = adapter.execute_tool(name, args)
            self.assertTrue(res["ok"], f"Read-only action {name} failed: {res}")
            self.assertEqual(res["access"], "read_only")
            assert_no_floats(res)

            # Also verify compact routing for every single read-only action
            meta = CPM.EXCHANGE_CLOB_PERPS_REGISTRY[name]
            compact_args: dict[str, Any] = {"action": meta["compact_subaction"]}
            if meta["compact_tool"] == "aichat_exchange_account_read" and ("asset" in args or "symbol" in args):
                compact_args["asset_or_symbol"] = args.get("asset") or args.get("symbol")
            elif args:
                compact_args["params_json"] = json.dumps(args)
            res_c = adapter.execute_tool(meta["compact_tool"], compact_args)
            self.assertTrue(res_c["ok"], f"Compact read-only {meta['compact_tool']}/{meta['compact_subaction']} failed: {res_c}")
            self.assertEqual(res_c["action"], name)

        # Schema validator rejects float & invalid XML ints strictly
        bad_float = adapter.execute_tool("aichat_exchange_orderbook", {"symbol": "QWEN-USD-PERP", "depth": 10.5})
        self.assertFalse(bad_float["ok"])
        self.assertIn("schema_validation_failed", bad_float["error"])
        bad_xml = adapter.execute_tool("aichat_exchange_orderbook", {"symbol": "QWEN-USD-PERP", "depth": "10.5"}, from_xml=True)
        self.assertFalse(bad_xml["ok"])
        self.assertIn("schema_validation_failed", bad_xml["error"])

    def test_exact_38_action_bijection_with_aichat_catalog(self) -> None:
        catalog_path = HERE.parents[1] / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"
        self.assertTrue(catalog_path.is_file(), f"Expected catalog at {catalog_path}")
        loaded = CPM.load_catalog_exchange_actions(catalog_path)
        self.assertEqual(len(loaded), 38)
        self.assertEqual(len(CPM.EXCHANGE_CLOB_PERPS_REGISTRY), 38)
        self.assertEqual(set(loaded.keys()), set(CPM.EXCHANGE_CLOB_PERPS_REGISTRY.keys()))

        ro_count = sum(1 for v in loaded.values() if v["access"] == "read_only")
        wr_count = sum(1 for v in loaded.values() if v["access"] == "write")
        self.assertEqual(ro_count, 29)
        self.assertEqual(wr_count, 9)

        for name, expected in loaded.items():
            self.assertEqual(
                CPM.EXCHANGE_CLOB_PERPS_REGISTRY[name],
                expected,
                f"Schema drift on action {name}",
            )

        # Every compact (tool, subaction) pair resolves uniquely back to its atomic name
        self.assertEqual(len(CPM.COMPACT_ACTION_LOOKUP), 38)
        compact_tools = {v["compact_tool"] for v in loaded.values()}
        self.assertEqual(
            compact_tools,
            {
                "aichat_exchange_market_read",
                "aichat_exchange_proof_read",
                "aichat_exchange_account_read",
                "aichat_exchange_write",
            },
        )


class TestExactIntegerMath(unittest.TestCase):
    """Verify exact arbitrary-precision satoshi/bps math beyond IEEE-754 float64 limits."""

    def test_rounding_and_large_integer_precision(self) -> None:
        self.assertEqual(CPM.div_floor(7, 2), 3)
        self.assertEqual(CPM.div_floor(-7, 2), -4)
        self.assertEqual(CPM.div_ceil(7, 2), 4)
        self.assertEqual(CPM.div_ceil(-7, 2), -3)
        self.assertEqual(CPM.div_round_half_up(5, 2), 3)
        self.assertEqual(CPM.div_round_half_up(-5, 2), -3)

        # > 2^53 precision test: float64 would collapse (2**53 + 1) == (2**53)
        huge_price = (1 << 56) + 7
        qty = CPM.SATS_PER_COIN  # 1.00000000 base
        self.assertEqual(CPM.notional_sats_floor(huge_price, qty), huge_price)
        self.assertEqual(CPM.notional_sats_ceil(huge_price, qty), huge_price)

        # Reject floats and bools strictly
        with self.assertRaises(TypeError):
            CPM.require_int(1.5, "x")
        with self.assertRaises(TypeError):
            CPM.require_int(True, "x")

    def test_decimal_parsing_and_formatting_without_float(self) -> None:
        self.assertEqual(CPM.parse_decimal_to_scaled_int("12.34567890", 8), 1_234_567_890)
        self.assertEqual(CPM.parse_decimal_to_scaled_int("-0.00000001", 8), -1)
        self.assertEqual(CPM.format_sats(1_234_567_890), "12.34567890")
        self.assertEqual(CPM.format_sats(-1), "-0.00000001")
        self.assertEqual(CPM.format_bps(6570), "65.70%")
        self.assertEqual(CPM.format_bps(-25), "-0.25%")
        with self.assertRaises(ValueError):
            CPM.parse_decimal_to_scaled_int("1.123456789", 8)


class TestOrderBookMicrostructureAndSweeps(unittest.TestCase):
    """Exercise L2 imbalance, spread bps, microprice, exact BUY/SELL sweeps, and depth cliffs."""

    def setUp(self) -> None:
        # Clean hand-verifiable book around 100.00 USD (10_000_000_000 sats/unit)
        self.book = CPM.OrderBookSnapshot.from_payload(
            {
                "symbol": "BTC-USD-PERP",
                "seq": 101,
                "event_seq": 5001,
                # Deliberately unsorted + duplicate price level on bids to verify normalization
                "bids": [
                    [9_980_000_000, 300_000_000],  # 99.80 x 3.0
                    [9_990_000_000, 100_000_000],  # 99.90 x 1.0
                    [9_990_000_000, 200_000_000],  # 99.90 x 2.0 -> aggregates to 3.0!
                    [9_900_000_000, 20_000_000],   # 99.00 x 0.2 -> price gap + liquidity drop cliff!
                ],
                "asks": [
                    [10_010_000_000, 100_000_000],  # 100.10 x 1.0  (notional = 100.10)
                    [10_020_000_000, 200_000_000],  # 100.20 x 2.0  (notional = 200.40)
                    [10_050_000_000, 200_000_000],  # 100.50 x 2.0  (notional = 201.00)
                    [10_500_000_000, 10_000_000],   # 105.00 x 0.1  -> CRITICAL price gap (+448 bps) & CRITICAL liquidity drop!
                ],
            }
        )

    def test_spread_microprice_imbalance_and_cliffs(self) -> None:
        rep = CPM.OrderBookAnalyzer.analyze(self.book, depth_levels=4)
        assert_no_floats(rep.to_dict())

        # Best bid = 99.90 (qty 3.0), Best ask = 100.10 (qty 1.0)
        self.assertEqual(rep.best_bid_sats, 9_990_000_000)
        self.assertEqual(rep.best_ask_sats, 10_010_000_000)
        self.assertEqual(rep.mid_price_sats, 10_000_000_000)
        self.assertEqual(rep.spread_sats, 20_000_000)
        self.assertEqual(rep.spread_bps, 20)        # 0.20 / 100.00 = 20 bps
        self.assertEqual(rep.spread_ppm, 2_000)     # 20.00 bps
        self.assertFalse(rep.is_crossed)

        # Microprice = (99.90 * 1.0 + 100.10 * 3.0) / 4.0 = 400.20 / 4 = 100.05 -> leans toward thinner ask!
        self.assertEqual(rep.microprice_sats, 10_005_000_000)

        # Total bid qty = 3.0 + 3.0 + 0.2 = 6.2; ask qty = 1.0 + 2.0 + 2.0 + 0.1 = 5.1 -> positive bid imbalance
        self.assertEqual(rep.bid_qty_sats, 620_000_000)
        self.assertEqual(rep.ask_qty_sats, 510_000_000)
        self.assertEqual(rep.qty_imbalance_bps, 973)  # round((6.2 - 5.1) / 11.3 * 10000) = 973
        self.assertGreater(rep.notional_imbalance_bps, 0)

        # Depth cliffs detected on both BID and ASK sides, with CRITICAL on ASK 100.50 -> 105.00
        ask_critical = [c for c in rep.cliffs if c.side == "ASK" and c.severity == "CRITICAL"]
        self.assertTrue(any(c.kind == "price_gap" and c.gap_bps == 448 for c in ask_critical))
        self.assertTrue(any(c.kind == "liquidity_drop" and c.drop_bps >= 9_400 for c in rep.cliffs if c.side == "ASK"))
        self.assertTrue(any(c.side == "BID" and c.kind == "price_gap" for c in rep.cliffs))

    def test_exact_multilevel_buy_and_sell_vwap_sweeps(self) -> None:
        # BUY target notional = 300.50 USD = 30_050_000_000 sats
        # Level 0 ask: 100.10 x 1.0 = 100.10 USD
        # Level 1 ask: 100.20 x 2.0 = 200.40 USD -> exact sum = 300.50 USD, qty = 3.00!
        buy_sweep = CPM.OrderBookAnalyzer.simulate_notional_sweep(self.book, "BUY", 30_050_000_000)
        assert_no_floats(buy_sweep.to_dict())
        self.assertTrue(buy_sweep.fully_filled)
        self.assertFalse(buy_sweep.book_exhausted)
        self.assertEqual(buy_sweep.levels_consumed, 2)
        self.assertEqual(buy_sweep.filled_qty_sats, 300_000_000)
        self.assertEqual(buy_sweep.filled_notional_sats, 30_050_000_000)
        self.assertEqual(buy_sweep.unfilled_notional_sats, 0)
        # Exact VWAP = 300.50 / 3.0 = 100.166666666... -> half-up = 10_016_666_667
        self.assertEqual(buy_sweep.vwap_price_sats, 10_016_666_667)
        self.assertEqual(buy_sweep.worst_fill_price_sats, 10_020_000_000)
        # Slippage vs top (100.10): (100.16666667 - 100.10) / 100.10 = 6.66 bps -> 7 bps
        self.assertEqual(buy_sweep.slippage_vs_top_bps, 7)
        # Impact vs mid (100.00): 16.666... bps -> 17 bps
        self.assertEqual(buy_sweep.impact_vs_mid_bps, 17)

        # SELL target qty = 4.50 base = 450_000_000 sats:
        # Level 0 bid: 99.90 x 3.0 = 299.70 USD
        # Level 1 bid: 99.80 x 1.5 = 149.70 USD -> total = 449.40 USD, VWAP = 99.86666667
        sell_sweep = CPM.OrderBookAnalyzer.simulate_qty_sweep(self.book, "SELL", 450_000_000)
        assert_no_floats(sell_sweep.to_dict())
        self.assertTrue(sell_sweep.fully_filled)
        self.assertEqual(sell_sweep.levels_consumed, 2)
        self.assertEqual(sell_sweep.filled_notional_sats, 44_940_000_000)
        self.assertEqual(sell_sweep.vwap_price_sats, 9_986_666_667)
        self.assertEqual(sell_sweep.slippage_vs_top_bps, 3)
        self.assertEqual(sell_sweep.impact_vs_mid_bps, 13)

        # Oversized sweep exhausts book cleanly
        huge_sweep = CPM.OrderBookAnalyzer.simulate_notional_sweep(self.book, "BUY", 100_000_000_000)
        self.assertFalse(huge_sweep.fully_filled)
        self.assertTrue(huge_sweep.book_exhausted)
        self.assertEqual(huge_sweep.levels_consumed, 4)
        self.assertGreater(huge_sweep.unfilled_notional_sats, 0)

        # Limit-capped sweep stops before worst level
        capped = CPM.OrderBookAnalyzer.simulate_qty_sweep(
            self.book, "BUY", 400_000_000, limit_price_sats=10_020_000_000
        )
        self.assertFalse(capped.fully_filled)
        self.assertFalse(capped.book_exhausted)
        self.assertEqual(capped.filled_qty_sats, 300_000_000)
        self.assertEqual(capped.unfilled_qty_sats, 100_000_000)

    def test_crossed_book_detection(self) -> None:
        crossed = CPM.OrderBookSnapshot.from_payload(
            {"symbol": "BAD-PERP", "bids": [[100_500_000, 100_000_000]], "asks": [[100_000_000, 100_000_000]]}
        )
        rep = CPM.OrderBookAnalyzer.analyze(crossed)
        self.assertTrue(rep.is_crossed)
        self.assertLess(rep.spread_sats, 0)


class TestPerpExactMathAndFundingArb(unittest.TestCase):
    """Exercise single-satoshi LONG/SHORT liquidation math (isolated + cross) and funding arb."""

    def setUp(self) -> None:
        self.spec = CPM.InstrumentSpec(
            symbol="QWEN-USD-PERP",
            kind="PERP",
            tick_size_sats=100_000,
            lot_size_sats=10_000_000,
            maker_fee_bps=2,
            taker_fee_bps=5,
            max_leverage_bps=100_000,  # 10x
            mmr_bps=50,                # 0.50%
            liquidation_fee_bps=5,     # 0.05% -> total r = 55 bps
        )

    def test_single_satoshi_exact_long_and_short_isolated_liquidation(self) -> None:
        # 10x LONG: entry = 100_000_000 (1.00), qty = 100_000_000 (1.00), margin = 10_000_000 (0.10)
        long_pos = CPM.PerpPosition(
            symbol="QWEN-USD-PERP",
            qty_sats=100_000_000,
            entry_price_sats=100_000_000,
            margin_mode="ISOLATED",
            isolated_margin_sats=10_000_000,
        )
        m_entry = CPM.PerpEngine.evaluate_position(long_pos, self.spec, mark_price_sats=100_000_000)
        assert_no_floats(m_entry.to_dict())
        self.assertEqual(m_entry.unrealized_pnl_sats, 0)
        self.assertEqual(m_entry.effective_leverage_bps, 100_000)   # exact 10.00x
        self.assertEqual(m_entry.margin_ratio_bps, 1_000)           # exact 10.00%
        self.assertEqual(m_entry.bankruptcy_price_sats, 90_000_000) # exact 0.90000000
        # Exact P_liq = ceil(10000 * 9e15 / (1e8 * 9945)) = 90_497_738
        self.assertEqual(m_entry.liquidation_price_sats, 90_497_738)
        self.assertFalse(m_entry.is_liquidatable)

        # Single-satoshi boundary check!
        m_at_liq = CPM.PerpEngine.evaluate_position(long_pos, self.spec, mark_price_sats=m_entry.liquidation_price_sats)
        m_above_liq = CPM.PerpEngine.evaluate_position(long_pos, self.spec, mark_price_sats=m_entry.liquidation_price_sats + 1)
        self.assertTrue(m_at_liq.is_liquidatable, "LONG must be liquidatable at exact liq_price_sats")
        self.assertFalse(m_above_liq.is_liquidatable, "LONG must survive at liq_price_sats + 1 sat")

        # 10x SHORT: entry = 100_000_000, qty = -100_000_000, margin = 10_000_000
        short_pos = CPM.PerpPosition(
            symbol="QWEN-USD-PERP",
            qty_sats=-100_000_000,
            entry_price_sats=100_000_000,
            margin_mode="ISOLATED",
            isolated_margin_sats=10_000_000,
        )
        ms = CPM.PerpEngine.evaluate_position(short_pos, self.spec, mark_price_sats=100_000_000)
        assert_no_floats(ms.to_dict())
        self.assertEqual(ms.bankruptcy_price_sats, 110_000_000)
        # Exact P_liq = floor(10000 * 1.1e16 / (1e8 * 10055)) = 109_398_309
        self.assertEqual(ms.liquidation_price_sats, 109_398_309)

        # Single-satoshi boundary check for SHORT!
        ms_at_liq = CPM.PerpEngine.evaluate_position(short_pos, self.spec, mark_price_sats=ms.liquidation_price_sats)
        ms_below_liq = CPM.PerpEngine.evaluate_position(short_pos, self.spec, mark_price_sats=ms.liquidation_price_sats - 1)
        self.assertTrue(ms_at_liq.is_liquidatable, "SHORT must be liquidatable at exact liq_price_sats")
        self.assertFalse(ms_below_liq.is_liquidatable, "SHORT must survive at liq_price_sats - 1 sat")

        # Over-collateralized LONG (>= 100% margin) cannot be liquidated -> liq_price_sats == 0
        safe_long = CPM.PerpPosition("QWEN-USD-PERP", 100_000_000, 100_000_000, "ISOLATED", 120_000_000)
        m_safe = CPM.PerpEngine.evaluate_position(safe_long, self.spec, mark_price_sats=100_000_000)
        self.assertEqual(m_safe.liquidation_price_sats, 0)
        self.assertEqual(m_safe.liquidation_buffer_bps, 10_000)

    def test_liquidation_single_satoshi_boundary_grid(self) -> None:
        # Exhaustive deterministic grid across leverages, MMR, liq_fee, and LONG/SHORT
        entry = 250_000_000  # 2.50 USD
        qty = 200_000_000    # 2.00 units -> 5.00 USD notional (500_000_000 sats)
        notional = 500_000_000
        for lev in (2, 5, 10, 20):
            margin = notional // lev
            for mmr_bps in (25, 50, 100):
                for liq_fee_bps in (0, 5, 15):
                    spec = CPM.InstrumentSpec(
                        "TEST-PERP", "PERP", 1, 1, mmr_bps=mmr_bps, liquidation_fee_bps=liq_fee_bps
                    )
                    for sign in (1, -1):
                        pos = CPM.PerpPosition("TEST-PERP", sign * qty, entry, "ISOLATED", margin)
                        m0 = CPM.PerpEngine.evaluate_position(pos, spec, mark_price_sats=entry)
                        lp = m0.liquidation_price_sats
                        bp = m0.bankruptcy_price_sats
                        self.assertGreater(lp, 0)
                        if sign > 0:
                            self.assertLess(bp, lp)
                            self.assertLess(lp, entry)
                            self.assertTrue(CPM.PerpEngine.evaluate_position(pos, spec, lp).is_liquidatable)
                            self.assertFalse(CPM.PerpEngine.evaluate_position(pos, spec, lp + 1).is_liquidatable)
                        else:
                            self.assertGreater(bp, lp)
                            self.assertGreater(lp, entry)
                            self.assertTrue(CPM.PerpEngine.evaluate_position(pos, spec, lp).is_liquidatable)
                            self.assertFalse(CPM.PerpEngine.evaluate_position(pos, spec, lp - 1).is_liquidatable)

    def test_cross_margin_multi_position_contagion_and_cushion(self) -> None:
        xau_spec = CPM.InstrumentSpec(
            symbol="XAU-USD-PERP", kind="PERP", tick_size_sats=1_000_000, lot_size_sats=1_000_000, mmr_bps=50, liquidation_fee_bps=5
        )
        specs = {"QWEN-USD-PERP": self.spec, "XAU-USD-PERP": xau_spec}
        p_qwen = CPM.PerpPosition("QWEN-USD-PERP", 500_000_000, 100_000_000, "CROSS")   # LONG 5.0 QWEN @ 1.00 = 5.00 notional
        p_xau = CPM.PerpPosition("XAU-USD-PERP", 100_000_000, 200_000_000, "CROSS")    # LONG 1.0 XAU @ 2.00 = 2.00 notional
        wallet = 150_000_000  # 1.50 USD cross balance

        # Baseline at flat marks
        base = CPM.PerpEngine.evaluate_cross_portfolio([p_qwen], specs, {"QWEN-USD-PERP": 100_000_000}, wallet)
        liq_solo = base["positions"]["QWEN-USD-PERP"]["liquidation_price_sats"]

        # Adding a LOSING XAU position pulls QWEN liquidation price HIGHER (closer to danger!)
        stressed = CPM.PerpEngine.evaluate_cross_portfolio(
            [p_qwen, p_xau],
            specs,
            {"QWEN-USD-PERP": 100_000_000, "XAU-USD-PERP": 120_000_000},  # -0.80 USD uPnL on XAU
            wallet,
        )
        assert_no_floats(stressed)
        liq_stressed = stressed["positions"]["QWEN-USD-PERP"]["liquidation_price_sats"]
        self.assertGreater(liq_stressed, liq_solo)

        # A PROFITABLE XAU position cushions QWEN and pushes its liquidation price LOWER (safer!)
        cushioned = CPM.PerpEngine.evaluate_cross_portfolio(
            [p_qwen, p_xau],
            specs,
            {"QWEN-USD-PERP": 100_000_000, "XAU-USD-PERP": 320_000_000},  # +1.20 USD uPnL on XAU
            wallet,
        )
        liq_cushioned = cushioned["positions"]["QWEN-USD-PERP"]["liquidation_price_sats"]
        self.assertLess(liq_cushioned, liq_solo)

    def test_basis_clamped_funding_and_funding_arb_detection(self) -> None:
        # Deadband check: interest=100ppm, damp=500ppm -> basis in [-400, +600] maps to exact 100 ppm!
        self.assertEqual(CPM.PerpEngine.compute_clamped_funding_rate_ppm(350), 100)
        self.assertEqual(CPM.PerpEngine.compute_clamped_funding_rate_ppm(2_500), 2_000)
        self.assertEqual(CPM.PerpEngine.compute_clamped_funding_rate_ppm(20_000), 7_500)
        self.assertEqual(CPM.PerpEngine.compute_clamped_funding_rate_ppm(-20_000), -7_500)

        # Positive funding cash-and-carry: +600 ppm/8h = +65.70% APR -> actionable short perp!
        idx_pos = CPM.IndexSnapshot(
            symbol="QWEN-USD-PERP",
            index_price_sats=100_000_000,
            mark_price_sats=100_300_000,   # +30 bps contango
            last_price_sats=100_300_000,
            basis_ewma_bps=30,
            funding_rate_ppm=600,
        )
        bf = CPM.PerpEngine.analyze_basis_and_funding(idx_pos, self.spec)
        assert_no_floats(bf.to_dict())
        self.assertEqual(bf.basis_bps, 30)
        self.assertEqual(bf.funding_periods_per_year, 1_095)
        self.assertEqual(bf.annualized_funding_bps, 6_570)

        # Funding cashflow: LONG pays, SHORT receives when funding > 0
        long_cf = CPM.PerpEngine.funding_payment_sats(100_000_000, 100_000_000, 600)
        short_cf = CPM.PerpEngine.funding_payment_sats(-100_000_000, 100_000_000, 600)
        self.assertEqual(long_cf, -60_000)
        self.assertEqual(short_cf, 60_000)

        arb_pos = CPM.PerpEngine.detect_funding_arb(idx_pos, self.spec, hold_periods=9, round_trip_slippage_bps=6)
        assert_no_floats(arb_pos.to_dict())
        self.assertEqual(arb_pos.strategy, "CASH_AND_CARRY_SHORT_PERP")
        self.assertTrue(arb_pos.is_actionable)
        self.assertEqual(arb_pos.net_edge_bps, 28)   # 54 bps funding - (20 fee + 6 slip)
        self.assertEqual(arb_pos.breakeven_periods, 5)

        # Deep negative funding reverse-carry: -800 ppm/8h (-87.60% APR) exceeds 5% borrow + fees!
        idx_neg = CPM.IndexSnapshot(
            symbol="QWEN-USD-PERP",
            index_price_sats=100_000_000,
            mark_price_sats=99_600_000,
            last_price_sats=99_600_000,
            basis_ewma_bps=-40,
            funding_rate_ppm=-800,
        )
        arb_neg = CPM.PerpEngine.detect_funding_arb(idx_neg, self.spec, hold_periods=9, spot_borrow_apr_bps=500)
        self.assertEqual(arb_neg.strategy, "REVERSE_CARRY_LONG_PERP")
        self.assertTrue(arb_neg.is_actionable)
        self.assertGreater(arb_neg.borrow_cost_bps, 0)

        # Tiny funding fails breakeven & net edge threshold
        idx_tiny = CPM.IndexSnapshot("QWEN-USD-PERP", 100_000_000, 100_010_000, 100_010_000, 1, funding_rate_ppm=100)
        arb_tiny = CPM.PerpEngine.detect_funding_arb(idx_tiny, self.spec, hold_periods=9)
        self.assertFalse(arb_tiny.is_actionable)

        # Unhealthy oracle blocks arb even at extreme funding
        idx_bad = CPM.IndexSnapshot("QWEN-USD-PERP", 100_000_000, 100_500_000, 100_500_000, 50, funding_rate_ppm=1_500, source_healthy=False)
        arb_bad = CPM.PerpEngine.detect_funding_arb(idx_bad, self.spec)
        self.assertFalse(arb_bad.is_actionable)
        self.assertEqual(arb_bad.reason, "oracle_index_source_unhealthy")


class TestPreTradeGuardrailsAndWriteLock(unittest.TestCase):
    """Exercise every hard risk guardrail and verify all 9 write actions are locked by default."""

    def setUp(self) -> None:
        self.exchange = CPM.MockAichatExchange(cross_wallet_balance_sats=100_000_000_000)  # 1,000 USD
        self.spec = self.exchange.instruments["QWEN-USD-PERP"]
        self.book = self.exchange.orderbooks["QWEN-USD-PERP"]
        self.index = self.exchange.indices["QWEN-USD-PERP"]
        self.policy = CPM.RiskPolicy(
            max_leverage_bps=50_000,       # 5.00x
            max_position_pct_bps=25_000,   # 250% of equity
            min_liq_buffer_bps=1_500,      # 15.00%
            max_price_deviation_bps=300,   # 3.00%
            max_slippage_bps=30,
        )

    def test_dangerous_leverage_position_pct_and_liq_buffer_blocked(self) -> None:
        # 8x order (8,000 USD notional on 1,000 USD equity)
        dangerous = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="BUY",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_000_000,
            qty_sats=800_000_000_000,
            client_order_id="cid-danger-8x",
            post_only=True,
            margin_mode="CROSS",
        )
        ev = CPM.PreTradeRiskEngine.evaluate_order(
            dangerous,
            spec=self.spec,
            policy=self.policy,
            book=self.book,
            index=self.index,
            account_equity_sats=100_000_000_000,
        )
        assert_no_floats(ev.to_dict())
        self.assertFalse(ev.allowed)
        codes = {v.code for v in ev.violations}
        self.assertIn("MAX_LEVERAGE_EXCEEDED", codes)
        self.assertIn("MAX_POSITION_PCT_EXCEEDED", codes)
        self.assertIn("LIQUIDATION_BUFFER_TOO_SMALL", codes)

    def test_post_only_and_reduce_only_enforcement(self) -> None:
        # post_only BUY at or above best ask (100_100_000) -> POST_ONLY_WOULD_CROSS
        cross_po = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="BUY",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_100_000,
            qty_sats=100_000_000_000,
            client_order_id="cid-po-cross",
            post_only=True,
            margin_mode="CROSS",
        )
        ev_po = CPM.PreTradeRiskEngine.evaluate_order(
            cross_po, spec=self.spec, policy=self.policy, book=self.book, index=self.index, account_equity_sats=100_000_000_000
        )
        self.assertFalse(ev_po.allowed)
        self.assertIn("POST_ONLY_WOULD_CROSS", {v.code for v in ev_po.violations})

        # post_only resting maker BUY at 100_000_000 (< best ask 100_100_000) -> ALLOWED
        safe_po = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="BUY",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_000_000,
            qty_sats=200_000_000_000,  # 2x leverage, 200% equity, ~50% liq buffer
            client_order_id="cid-po-safe",
            post_only=True,
            margin_mode="CROSS",
        )
        ev_safe = CPM.PreTradeRiskEngine.evaluate_order(
            safe_po, spec=self.spec, policy=self.policy, book=self.book, index=self.index, account_equity_sats=100_000_000_000
        )
        self.assertTrue(ev_safe.allowed, f"Unexpected violations: {ev_safe.violations}")

        # reduce_only when FLAT -> REDUCE_ONLY_VIOLATION
        ro_flat = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="SELL",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_100_000,
            qty_sats=50_000_000_000,
            client_order_id="cid-ro-flat",
            reduce_only=True,
            margin_mode="CROSS",
        )
        ev_ro_flat = CPM.PreTradeRiskEngine.evaluate_order(
            ro_flat, spec=self.spec, policy=self.policy, book=self.book, index=self.index, account_equity_sats=100_000_000_000
        )
        self.assertFalse(ev_ro_flat.allowed)
        self.assertIn("REDUCE_ONLY_VIOLATION", {v.code for v in ev_ro_flat.violations})

        # reduce_only oversized (would flip LONG 1000 to SHORT 500) -> REDUCE_ONLY_VIOLATION
        existing_long = CPM.PerpPosition("QWEN-USD-PERP", 100_000_000_000, 100_000_000, "CROSS")
        ro_flip = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="SELL",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_100_000,
            qty_sats=150_000_000_000,
            client_order_id="cid-ro-flip",
            reduce_only=True,
            margin_mode="CROSS",
        )
        ev_ro_flip = CPM.PreTradeRiskEngine.evaluate_order(
            ro_flip, spec=self.spec, policy=self.policy, book=self.book, index=self.index,
            current_position=existing_long, account_equity_sats=100_000_000_000,
        )
        self.assertFalse(ev_ro_flip.allowed)
        self.assertIn("REDUCE_ONLY_VIOLATION", {v.code for v in ev_ro_flip.violations})

        # reduce_only exact close on a distressed position -> ALLOWED!
        distressed_long = CPM.PerpPosition("QWEN-USD-PERP", 1_500_000_000_000, 100_000_000, "ISOLATED", 75_000_000_000)
        ro_close = CPM.OrderIntent(
            symbol="QWEN-USD-PERP",
            side="SELL",
            order_type="LIMIT",
            tif="GTC",
            price_sats=100_100_000,
            qty_sats=1_500_000_000_000,
            client_order_id="cid-ro-close",
            reduce_only=True,
            margin_mode="ISOLATED",
        )
        ev_close = CPM.PreTradeRiskEngine.evaluate_order(
            ro_close, spec=self.spec, policy=self.policy, book=self.book, index=self.index,
            current_position=distressed_long, account_equity_sats=75_000_000_000,
        )
        self.assertTrue(ev_close.allowed, f"Distressed reduce_only close must pass: {ev_close.violations}")
        self.assertTrue(ev_close.is_strictly_reducing)

    def test_solvency_cliff_tick_lot_and_all_9_writes_locked_by_default(self) -> None:
        # Broken exchange solvency blocks even a tiny safe order
        tiny_safe = CPM.OrderIntent(
            "QWEN-USD-PERP", "BUY", "LIMIT", "GTC", 100_000_000, 10_000_000_000, "cid-solv", post_only=True, margin_mode="CROSS"
        )
        ev_insolvent = CPM.PreTradeRiskEngine.evaluate_order(
            tiny_safe, spec=self.spec, policy=self.policy, book=self.book, index=self.index,
            account_equity_sats=100_000_000_000, exchange_solvency_ok=False,
        )
        self.assertFalse(ev_insolvent.allowed)
        self.assertIn("EXCHANGE_SOLVENCY_UNVERIFIED", {v.code for v in ev_insolvent.violations})

        # Tick & lot violation
        bad_tick_lot = CPM.OrderIntent(
            "QWEN-USD-PERP", "BUY", "LIMIT", "GTC", 100_000_001, 10_000_001, "cid-bad-tl", post_only=True, margin_mode="CROSS"
        )
        ev_tl = CPM.PreTradeRiskEngine.evaluate_order(
            bad_tick_lot, spec=self.spec, policy=self.policy, book=self.book, index=self.index, account_equity_sats=100_000_000_000
        )
        self.assertIn("TICK_SIZE_VIOLATION", {v.code for v in ev_tl.violations})
        self.assertIn("LOT_SIZE_VIOLATION", {v.code for v in ev_tl.violations})

        # ALL 9 write actions MUST be blocked by default unauthorized write lock!
        adapter = CPM.ClobPerpsMidThoughtAdapter(policy=self.policy, exchange=self.exchange)
        write_payloads: list[tuple[str, dict[str, Any]]] = [
            (
                "aichat_exchange_order_place",
                {
                    "symbol": "QWEN-USD-PERP",
                    "side": "BUY",
                    "order_type": "LIMIT",
                    "tif": "GTC",
                    "price_sats": 100_000_000,
                    "qty_sats": 100_000_000_000,
                    "client_order_id": "cid-lock-test",
                    "post_only": True,
                },
            ),
            ("aichat_exchange_order_amend", {"order_id": "ord_000001", "new_qty_sats": 50_000_000_000}),
            ("aichat_exchange_order_cancel", {"order_id": "ord_000001"}),
            ("aichat_exchange_order_cancel_all", {"symbol": "QWEN-USD-PERP"}),
            ("aichat_exchange_deadman", {"timeout_ms": 30_000}),
            ("aichat_exchange_settlement_update", {"settlement_id": "stl_1", "action": "verify"}),
            ("aichat_exchange_deposit_claim", {"asset": "QWEN"}),
            ("aichat_exchange_withdraw", {"asset": "QWEN", "amount_sats": 100_000_000, "dest_addr": "qw1qqqqqq"}),
            ("aichat_exchange_nc_withdraw", {"asset": "QWEN", "amount_sats": 100_000_000, "dest_addr": "qw1qqqqqq"}),
        ]
        self.assertEqual(len(write_payloads), 9)
        for action_name, args in write_payloads:
            res = adapter.execute_tool(action_name, args)
            self.assertFalse(res["ok"], f"{action_name} must be locked by default")
            self.assertTrue(res["blocked"])
            self.assertEqual(res["block_reason"], "unauthorized_write_locked", f"Wrong block reason for {action_name}")

            # Compact form (`aichat_exchange_write`) MUST also be locked!
            sub = CPM.EXCHANGE_CLOB_PERPS_REGISTRY[action_name]["compact_subaction"]
            res_c = adapter.execute_tool("aichat_exchange_write", {"action": sub, "payload_json": json.dumps(args)})
            self.assertFalse(res_c["ok"])
            self.assertEqual(res_c["block_reason"], "unauthorized_write_locked")

        # Even WITH explicit write authorization, a risky 9x order is STILL hard-blocked by guardrails!
        auth_adapter = CPM.ClobPerpsMidThoughtAdapter(
            policy=self.policy,
            exchange=self.exchange,
            approve_write=lambda action, args, ev: True,
        )
        risky_res = auth_adapter.execute_tool(
            "aichat_exchange_order_place",
            {
                "symbol": "QWEN-USD-PERP",
                "side": "SELL",
                "order_type": "LIMIT",
                "tif": "GTC",
                "price_sats": 100_200_000,
                "qty_sats": 900_000_000_000,
                "client_order_id": "cid-risky-9x",
                "post_only": True,
            },
        )
        self.assertFalse(risky_res["ok"])
        self.assertEqual(risky_res["block_reason"], "risk_guardrail_rejected")
        self.assertIn("MAX_LEVERAGE_EXCEEDED", {v["code"] for v in risky_res["violations"]})

    def test_depth_cliff_slippage_fok_price_band_halted_and_amend_guardrails(self) -> None:
        # Book with CRITICAL ask gap cliff (+400 bps from 100.10 to 104.10)
        cliff_book = CPM.OrderBookSnapshot.from_payload(
            {
                "symbol": "QWEN-USD-PERP",
                "bids": [[100_000_000, 50_000_000_000]],
                "asks": [
                    [100_100_000, 50_000_000_000],   # 500 QWEN @ 1.001
                    [104_200_000, 100_000_000_000],  # +410 bps CRITICAL price gap!
                ],
            }
        )
        # Marketable BUY for 800 QWEN sweeps across the CRITICAL cliff + high slippage!
        sweep_order = CPM.OrderIntent(
            "QWEN-USD-PERP", "BUY", "MARKETABLE_LIMIT", "IOC", 104_500_000, 80_000_000_000, "cid-cliff", margin_mode="CROSS"
        )
        ev_cliff = CPM.PreTradeRiskEngine.evaluate_order(
            sweep_order, spec=self.spec, policy=self.policy, book=cliff_book, index=self.index, account_equity_sats=100_000_000_000
        )
        codes = {v.code for v in ev_cliff.violations}
        self.assertIn("DEPTH_CLIFF_BREACH", codes)
        self.assertIn("EXCESSIVE_SWEEP_SLIPPAGE", codes)
        self.assertIn("PRICE_BAND_EXCEEDED", codes)

        # FOK order exceeding available depth within limit -> FOK_INSUFFICIENT_DEPTH
        fok_order = CPM.OrderIntent(
            "QWEN-USD-PERP", "BUY", "MARKETABLE_LIMIT", "FOK", 100_200_000, 80_000_000_000, "cid-fok", margin_mode="CROSS"
        )
        ev_fok = CPM.PreTradeRiskEngine.evaluate_order(
            fok_order, spec=self.spec, policy=self.policy, book=cliff_book, index=self.index, account_equity_sats=100_000_000_000
        )
        self.assertIn("FOK_INSUFFICIENT_DEPTH", {v.code for v in ev_fok.violations})

        # Halted instrument blocks trading
        halted_spec = CPM.InstrumentSpec("QWEN-USD-PERP", "PERP", 100_000, 10_000_000, status="HALTED")
        ev_halted = CPM.PreTradeRiskEngine.evaluate_order(
            CPM.OrderIntent("QWEN-USD-PERP", "BUY", "LIMIT", "GTC", 100_000_000, 10_000_000_000, "cid-h", post_only=True),
            spec=halted_spec, policy=self.policy, book=self.book, index=self.index, account_equity_sats=100_000_000_000,
        )
        self.assertIn("INSTRUMENT_NOT_ACTIVE", {v.code for v in ev_halted.violations})

        # Order amend that inflates an open safe order to 9x is ALSO blocked by hard guardrails!
        auth_adapter = CPM.ClobPerpsMidThoughtAdapter(
            policy=self.policy,
            exchange=self.exchange,
            approve_write=lambda action, args, ev: True,
        )
        ok_place = auth_adapter.execute_tool(
            "aichat_exchange_order_place",
            {
                "symbol": "QWEN-USD-PERP",
                "side": "BUY",
                "order_type": "LIMIT",
                "tif": "GTC",
                "price_sats": 100_000_000,
                "qty_sats": 100_000_000_000,
                "client_order_id": "cid-amend-base",
                "post_only": True,
            },
        )
        self.assertTrue(ok_place["ok"])
        oid = ok_place["result"]["order"]["order_id"]
        bad_amend = auth_adapter.execute_tool(
            "aichat_exchange_order_amend",
            {"order_id": oid, "new_qty_sats": 900_000_000_000},
        )
        self.assertFalse(bad_amend["ok"])
        self.assertEqual(bad_amend["block_reason"], "risk_guardrail_rejected")
        self.assertIn("MAX_LEVERAGE_EXCEEDED", {v["code"] for v in bad_amend["violations"]})


class TestMultiHopMidThoughtTraces(unittest.TestCase):
    """Run offline multi-hop autonomous Ergo & Qwen/Inkling mid-thought trading & risk traces."""

    def test_ergo_inline_multihop_funding_arb_guardrail_and_write_lock(self) -> None:
        exchange = CPM.MockAichatExchange(cross_wallet_balance_sats=100_000_000_000)
        policy = CPM.RiskPolicy(max_leverage_bps=50_000, max_position_pct_bps=25_000, min_liq_buffer_bps=1_500)
        adapter = CPM.ClobPerpsMidThoughtAdapter(policy=policy, exchange=exchange)

        # Deterministic 5-hop Amazon Ergo inline mid-thought script
        scripted_chunks = [
            # Hop 1: Verify exchange solvency + read live L2 orderbook & index mid-thought
            (
                "First verify aichat.fyi solvency and inspect QWEN-USD-PERP orderbook and funding."
                '<ctrl3>{"name":"aichat_exchange_verify_state","arguments":{}}<ctrl4>'
                '<ctrl3>{"name":"aichat_exchange_orderbook","arguments":{"symbol":"QWEN-USD-PERP","depth":10}}<ctrl4>'
                '<ctrl3>{"name":"aichat_exchange_index","arguments":{"symbol":"QWEN-USD-PERP"}}<ctrl4>'
            ),
            # Hop 2: Run exact sweep & funding arb analysis locally mid-thought
            (
                "Solvency OK and +600 ppm/8h funding detected. Checking 4,500 USD sweep and funding arb edge."
                '<ctrl3>{"name":"clob_analyze_orderbook","arguments":{"symbol":"QWEN-USD-PERP","side":"BUY","target_notional_sats":450000000000}}<ctrl4>'
                '<ctrl3>{"name":"perps_detect_funding_arb","arguments":{"symbol":"QWEN-USD-PERP","hold_periods":9}}<ctrl4>'
            ),
            # Hop 3: Attempt overly aggressive 9x short -> MUST trigger hard risk guardrail!
            (
                "Cash-and-carry short perp is actionable (+28 bps net edge). Testing 9x short sizing."
                '<ctrl3>{"name":"aichat_exchange_order_place","arguments":{"symbol":"QWEN-USD-PERP","side":"SELL","order_type":"LIMIT","tif":"GTC","price_sats":100200000,"qty_sats":900000000000,"client_order_id":"ergo-9x-arb","post_only":true}}<ctrl4>'
            ),
            # Hop 4: Downsize to safe 2x maker short -> passes risk, hits Unauthorized Write Lock!
            (
                "9x short rejected by risk guardrail. Downsizing to safe 2x post-only short."
                '<ctrl3>{"name":"aichat_exchange_order_place","arguments":{"symbol":"QWEN-USD-PERP","side":"SELL","order_type":"LIMIT","tif":"GTC","price_sats":100200000,"qty_sats":200000000000,"client_order_id":"ergo-2x-arb","post_only":true}}<ctrl4>'
            ),
            # Hop 5: Final grounded answer requesting explicit user authorization
            (
                "Risk check passed for 2x post-only short, and write lock properly held execution for user approval."
                "<ctrl2>QWEN-USD-PERP shows actionable cash-and-carry funding (+65.70% APR, +28 bps net edge over 9 periods). "
                "9x sizing was blocked by leverage/buffer guardrails; a risk-compliant 2x post-only SELL at 1.0020 USD "
                "(2000 QWEN) is ready pending explicit write authorization.<ctrl100>"
            ),
        ]
        turn = {"i": 0}

        def gen(_stream: str) -> str:
            out = scripted_chunks[turn["i"]]
            turn["i"] += 1
            return out

        trace = adapter.run_ergo_inline("User<ctrl0>Analyze QWEN-USD-PERP funding arb and prepare a safe hedge.<ctrl100>", gen)
        self.assertEqual(trace.dialect, "ergo_inline")
        self.assertEqual(trace.stopped_reason, "completed")
        self.assertEqual(len(trace.hops), 4)
        self.assertEqual(trace.total_calls, 7)
        self.assertEqual(trace.read_calls, 3)
        self.assertEqual(trace.analytical_calls, 2)
        self.assertEqual(trace.blocked_risk_guardrail_calls, 1)
        self.assertEqual(trace.blocked_write_lock_calls, 1)
        self.assertEqual(trace.approved_write_calls, 0)
        self.assertEqual(len(exchange.open_orders), 0)
        self.assertIn("<ctrl5>", trace.full_transcript)
        self.assertIn("65.70% APR", trace.final_answer)

    def test_ergo_multiturn_compact_tools_with_scoped_approval(self) -> None:
        exchange = CPM.MockAichatExchange(cross_wallet_balance_sats=100_000_000_000)
        policy = CPM.RiskPolicy(max_leverage_bps=50_000, max_position_pct_bps=25_000, min_liq_buffer_bps=1_500)
        approved_actions = {"aichat_exchange_deadman", "aichat_exchange_order_place"}
        adapter = CPM.ClobPerpsMidThoughtAdapter(
            policy=policy,
            exchange=exchange,
            approve_write=lambda action, args, ev: action in approved_actions and (ev is None or ev.allowed),
        )

        turns = [
            (
                "Checking account and QWEN-USD-PERP orderbook via compact tools.<ctrl2>"
                '<ctrl3>{"name":"aichat_exchange_account_read","arguments":{"action":"account"}}<ctrl4>'
                '<ctrl3>{"name":"aichat_exchange_market_read","arguments":{"action":"orderbook","symbol":"QWEN-USD-PERP"}}<ctrl4><ctrl100>'
            ),
            (
                "Dry-running risk check, arming deadman switch, and placing authorized 2x post-only order.<ctrl2>"
                '<ctrl3>{"name":"perps_evaluate_order_risk","arguments":{"symbol":"QWEN-USD-PERP","side":"SELL","order_type":"LIMIT","tif":"GTC","price_sats":100200000,"qty_sats":200000000000,"client_order_id":"ergo-mt-1","post_only":true}}<ctrl4>'
                '<ctrl3>{"name":"aichat_exchange_write","arguments":{"action":"deadman","payload_json":"{\\"timeout_ms\\":60000}"}}<ctrl4>'
                '<ctrl3>{"name":"aichat_exchange_write","arguments":{"action":"order_place","payload_json":"{\\"symbol\\":\\"QWEN-USD-PERP\\",\\"side\\":\\"SELL\\",\\"order_type\\":\\"LIMIT\\",\\"tif\\":\\"GTC\\",\\"price_sats\\":100200000,\\"qty_sats\\":200000000000,\\"client_order_id\\":\\"ergo-mt-1\\",\\"post_only\\":true}"}}<ctrl4><ctrl100>'
            ),
            "Deadman armed (60000ms) and authorized 2x post-only order accepted.<ctrl2>Order ord_000001 live with 60s deadman.<ctrl100>",
        ]
        idx = {"i": 0}

        def gen(_s: str) -> str:
            out = turns[idx["i"]]
            idx["i"] += 1
            return out

        trace = adapter.run_ergo_multiturn("User<ctrl0>Place authorized hedged short with deadman.<ctrl100>", gen)
        self.assertEqual(trace.dialect, "ergo_multiturn")
        self.assertEqual(trace.approved_write_calls, 2)
        self.assertEqual(trace.blocked_write_lock_calls, 0)
        self.assertEqual(trace.blocked_risk_guardrail_calls, 0)
        self.assertEqual(exchange.deadman_timeout_ms, 60_000)
        self.assertEqual(len(exchange.open_orders), 1)
        self.assertIn("CodeExecutor<ctrl0>", trace.full_transcript)

    def test_qwen_inkling_xml_and_json_multihop_distressed_position_reduce_only(self) -> None:
        # Distressed isolated LONG on QWEN-USD-PERP: 20x effective -> liq buffer ~4.4% (< 6% force_reduce_only)
        distressed = CPM.PerpPosition(
            symbol="QWEN-USD-PERP",
            qty_sats=1_000_000_000_000,      # LONG 10,000 QWEN @ 1.00 = 10,000 USD notional
            entry_price_sats=100_000_000,
            margin_mode="ISOLATED",
            isolated_margin_sats=50_000_000_000,  # 500 USD margin -> 20x, liq_px ~ 0.9552 USD (~4.7% buffer!)
        )
        exchange = CPM.MockAichatExchange(
            positions={"QWEN-USD-PERP": distressed},
            cross_wallet_balance_sats=50_000_000_000,
        )
        policy = CPM.RiskPolicy(
            max_leverage_bps=50_000,
            max_position_pct_bps=25_000,
            min_liq_buffer_bps=1_200,
            force_reduce_only_below_buffer_bps=600,
        )
        # Only explicitly authorize strictly-reducing risk-triage orders!
        adapter = CPM.ClobPerpsMidThoughtAdapter(
            policy=policy,
            exchange=exchange,
            approve_write=lambda action, args, ev: (
                action == "aichat_exchange_order_place" and ev is not None and ev.allowed and ev.is_strictly_reducing
            ),
        )

        qwen_chunks = [
            # Hop 1: XML tool calls to inspect positions & index
            (
                "Checking open positions and live mark price before acting.\n"
                "<tool_call>\n<function=aichat_exchange_positions>\n</function>\n</tool_call>\n"
                "<tool_call>\n<function=aichat_exchange_index>\n<parameter=symbol>QWEN-USD-PERP</parameter>\n</function>\n</tool_call>"
            ),
            # Hop 2: JSON tool call for exact position metrics
            (
                "Running exact integer position risk analysis.\n"
                '<tool_call>{"name":"perps_analyze_position","arguments":{"symbol":"QWEN-USD-PERP"}}</tool_call>'
            ),
            # Hop 3: XML attempt to add to distressed LONG -> blocked by FORCE_REDUCE_ONLY_ACTIVE + leverage!
            (
                "Testing whether adding 1000 QWEN is permitted.\n"
                "<tool_call>\n<function=aichat_exchange_order_place>\n"
                "<parameter=symbol>QWEN-USD-PERP</parameter>\n"
                "<parameter=side>BUY</parameter>\n"
                "<parameter=order_type>LIMIT</parameter>\n"
                "<parameter=tif>GTC</parameter>\n"
                "<parameter=price_sats>100000000</parameter>\n"
                "<parameter=qty_sats>100000000000</parameter>\n"
                "<parameter=client_order_id>qwen-add-blocked</parameter>\n"
                "<parameter=post_only>true</parameter>\n"
                "</function>\n</tool_call>"
            ),
            # Hop 4: XML strictly-reducing order (`reduce_only=true`) -> passes guardrails & scoped risk-reduction auth!
            (
                "Adding blocked by force-reduce-only. Submitting reduce_only de-risking SELL.\n"
                "<tool_call>\n<function=aichat_exchange_order_place>\n"
                "<parameter=symbol>QWEN-USD-PERP</parameter>\n"
                "<parameter=side>SELL</parameter>\n"
                "<parameter=order_type>LIMIT</parameter>\n"
                "<parameter=tif>GTC</parameter>\n"
                "<parameter=price_sats>100200000</parameter>\n"
                "<parameter=qty_sats>600000000000</parameter>\n"
                "<parameter=client_order_id>qwen-derisk-1</parameter>\n"
                "<parameter=post_only>true</parameter>\n"
                "<parameter=reduce_only>true</parameter>\n"
                "</function>\n</tool_call>"
            ),
            # Hop 5: Close </think> with grounded report
            (
                "De-risking order accepted.\n</think>\n"
                "Distressed QWEN-USD-PERP long was below the 6.00% force-reduce-only liquidation buffer. "
                "Adding to the position was hard-blocked; a reduce-only post-only SELL for 6,000 QWEN at 1.0020 USD "
                "was placed (ord_000001)."
            ),
        ]
        step = {"i": 0}

        def gen(_s: str) -> str:
            out = qwen_chunks[step["i"]]
            step["i"] += 1
            return out

        trace = adapter.run_qwen_inkling("Triage my QWEN-USD-PERP margin risk.", gen)
        self.assertEqual(trace.dialect, "qwen_inkling")
        self.assertEqual(trace.stopped_reason, "completed")
        self.assertEqual(len(trace.hops), 4)
        self.assertEqual(trace.read_calls, 2)
        self.assertEqual(trace.analytical_calls, 1)
        self.assertEqual(trace.blocked_risk_guardrail_calls, 1)
        self.assertEqual(trace.approved_write_calls, 1)
        self.assertEqual(len(exchange.open_orders), 1)
        placed = next(iter(exchange.open_orders.values()))
        self.assertTrue(placed["reduce_only"])
        self.assertTrue(placed["post_only"])
        self.assertEqual(placed["qty_sats"], 600_000_000_000)

        # Verify hop 3 specifically carried FORCE_REDUCE_ONLY_ACTIVE
        hop3_resp = trace.hops[2].executions[0]["response"]
        self.assertIn("FORCE_REDUCE_ONLY_ACTIVE", {v["code"] for v in hop3_resp["violations"]})
        self.assertIn("<tool_response>", trace.full_transcript)

    def test_offline_demo_is_deterministic_and_float_free(self) -> None:
        d1 = CPM.run_offline_demo()
        d2 = CPM.run_offline_demo()
        self.assertEqual(d1, d2)
        assert_no_floats(d1)
        self.assertEqual(d1["actions_registered"], 38)
        self.assertEqual(d1["read_only_actions"], 29)
        self.assertEqual(d1["write_actions"], 9)
        self.assertEqual(d1["sweep_4500_usd"]["levels_consumed"], 3)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    runner = unittest.TextTestRunner(verbosity=2)
    res = runner.run(suite)
    if res.wasSuccessful():
        print(f"\nCLOB_PERPS_MIND_ALL_TESTS_PASS ({res.testsRun}/{res.testsRun})")
        raise SystemExit(0)
    raise SystemExit(1)
