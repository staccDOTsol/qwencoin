#!/usr/bin/env python3
"""Comprehensive deterministic test suite for `token_wrap_sim.py`.

Verifies:
  1. Static AST zero-float & zero-`/` audit, pure-stdlib check, and anti-hype / OPSEC hygiene.
  2. Exact integer & `fractions.Fraction` primitives and strict type enforcement.
  3. Exact reserve conservation `(S_0 - B_burned) * NAV == R_0`, closed-system underlying
     conservation, and NAV monotonicity across 150+ mixed operations.
  4. Contrasting anti-ERC4626-drain experiments: vulnerable naive vault drained (100% full
     drain & ~25% partial drain) vs hardened PR #694 wrapper (`min_initial_wrap` + floor-only
     rounding + dead-share lock) achieving `0` victim loss and strictly negative attacker profit.
  5. Recursive 2-layer wrapping (`BASE -> w1BASE -> w2BASE`): composite NAV multiplication,
     cross-layer custody & backing solvency, independent layer burns, and non-dilutive unwind.
  6. Self-calibrating Dutch fee auction: exact linear per-slot decay, ceiling share quotes,
     fast-fill upward ratchet, slow-fill downward ratchet, and target-fill stability.
  7. Native Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` (JSON & XML) mid-thought tool
     adapter (`simulate_token_wrap`) and CLI smoke tests.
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

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import token_wrap_sim as tws  # noqa: E402
from token_wrap_sim import (  # noqa: E402
    ACCOUNTING_DISCLOSURE,
    BPS_SCALE,
    DEAD_LOCK_ACCOUNT,
    DutchFeeAuction,
    EmptyWrapperError,
    InsufficientBalanceError,
    MinActiveSupplyError,
    MinInitialWrapError,
    MonotonicShareWrapper,
    NaiveERC4626Vault,
    RecursiveWrapStack,
    TOKEN_WRAP_TOOLS,
    TokenWrapMidThoughtAdapter,
    ValidationError,
    ZeroOutputError,
    ZeroSharesError,
    assert_no_floats_in_payload,
    div_ceil,
    div_floor,
    format_fraction_decimal,
    frac_div,
    fraction_to_dict,
    main,
    require_int,
    require_non_negative_int,
    require_positive_int,
    run_conservation_stress_test,
    run_custom_sequence,
    run_dutch_auction_calibration_experiment,
    run_erc4626_drain_comparison,
    run_full_audit,
    run_recursive_wrap_experiment,
)


class TestStaticAstZeroFloatAndHygiene(unittest.TestCase):
    """Audit AST zero-float discipline, pure stdlib imports, and anti-hype / OPSEC hygiene."""

    def _audit_ast_zero_float(self, path: Path) -> None:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
        float_literals: list[int] = []
        true_divs: list[int] = []
        aug_true_divs: list[int] = []
        float_calls: list[int] = []
        round_calls: list[int] = []

        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, float):
                float_literals.append(node.lineno)
            elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
                true_divs.append(node.lineno)
            elif isinstance(node, ast.AugAssign) and isinstance(node.op, ast.Div):
                aug_true_divs.append(node.lineno)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "float":
                    float_calls.append(node.lineno)
                elif node.func.id == "round":
                    round_calls.append(node.lineno)

        self.assertEqual(float_literals, [], f"{path.name}: float literals at {float_literals}")
        self.assertEqual(true_divs, [], f"{path.name}: `/` BinOp at {true_divs}")
        self.assertEqual(aug_true_divs, [], f"{path.name}: `/=` AugAssign at {aug_true_divs}")
        self.assertEqual(float_calls, [], f"{path.name}: float() calls at {float_calls}")
        self.assertEqual(round_calls, [], f"{path.name}: round() calls at {round_calls}")

    def test_ast_zero_float_on_simulator_and_tests(self) -> None:
        self._audit_ast_zero_float(HERE.joinpath("token_wrap_sim.py"))
        self._audit_ast_zero_float(HERE.joinpath("test_token_wrap_sim.py"))

    def test_pure_stdlib_imports_only(self) -> None:
        src_path = HERE.joinpath("token_wrap_sim.py")
        tree = ast.parse(src_path.read_text(encoding="utf-8"), filename=str(src_path))
        stdlib = sys.stdlib_module_names
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib, f"non-stdlib import: {alias.name}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib, f"non-stdlib from-import: {node.module}")

    def test_hygiene_zero_local_paths_secrets_or_hype_slogans(self) -> None:
        files_to_scan = [HERE.joinpath("token_wrap_sim.py")]
        readme = HERE.joinpath("README.md")
        if readme.is_file():
            files_to_scan.append(readme)

        local_path_patterns = [
            re.compile(r"[A-Za-z]:[\\/]+u" + r"sers[\\/]", re.IGNORECASE),
            re.compile(r"/U" + r"sers/[A-Za-z0-9._-]+/"),
            re.compile(r"inkling-foundry-" + r"private-qa", re.IGNORECASE),
            re.compile(r"\.gemini[\\/]anti" + r"gravity", re.IGNORECASE),
        ]
        secret_patterns = [
            re.compile(r"\bhf" + r"_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bgh" + r"[pousr]_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAK" + r"IA[0-9A-Z]{16}\b"),
            re.compile(r"\bsk-" + r"[A-Za-z0-9_-]{24,}\b"),
        ]
        # Construct anti-hype patterns dynamically from short fragments
        hype_patterns = [
            re.compile("floor " + "only goes up", re.IGNORECASE),
            re.compile("paying " + "holders", re.IGNORECASE),
            re.compile("paying their " + "holders", re.IGNORECASE),
            re.compile("guaranteed " + "apr", re.IGNORECASE),
            re.compile("guaranteed " + "apy", re.IGNORECASE),
            re.compile("up-" + "only", re.IGNORECASE),
            re.compile("buy " + "now", re.IGNORECASE),
        ]

        for fpath in files_to_scan:
            text = fpath.read_text(encoding="utf-8")
            for pat in local_path_patterns + secret_patterns + hype_patterns:
                self.assertIsNone(pat.search(text), f"{fpath.name} matched forbidden pattern {pat.pattern!r}")

    def test_mandatory_accounting_disclosure_present(self) -> None:
        self.assertFalse(ACCOUNTING_DISCLOSURE["usd_price_guarantee"])
        self.assertFalse(ACCOUNTING_DISCLOSURE["return_or_yield_guarantee"])
        self.assertFalse(ACCOUNTING_DISCLOSURE["liquidity_guarantee"])
        self.assertIn("(S_0 - B_burned) * NAV == R_0", ACCOUNTING_DISCLOSURE["closed_system_conservation"])


class TestExactPrimitives(unittest.TestCase):
    """Verify exact integer and Fraction helpers reject bools and floats."""

    def test_require_int_rejects_bool_and_float(self) -> None:
        self.assertEqual(require_int(0, "x"), 0)
        self.assertEqual(require_positive_int(5, "x"), 5)
        self.assertEqual(require_non_negative_int(0, "x"), 0)
        for bad in (True, False, "5", None):
            with self.assertRaises(ValidationError):
                require_int(bad, "x")
        with self.assertRaises(ValidationError):
            require_int(json.loads("1.5"), "x")
        with self.assertRaises(ValidationError):
            require_positive_int(0, "x")
        with self.assertRaises(ValidationError):
            require_non_negative_int(-1, "x")

    def test_div_floor_ceil_and_fraction_formatting(self) -> None:
        self.assertEqual(div_floor(7, 3), 2)
        self.assertEqual(div_ceil(7, 3), 3)
        self.assertEqual(div_ceil(6, 3), 2)
        self.assertEqual(div_ceil(0, 3), 0)
        self.assertEqual(frac_div(Fraction(3, 4), Fraction(5, 8)), Fraction(6, 5))
        self.assertEqual(format_fraction_decimal(Fraction(1, 8), 4), "0.1250")
        self.assertEqual(format_fraction_decimal(Fraction(10, 3), 6), "3.333333")
        d = fraction_to_dict(Fraction(12, 8))
        self.assertEqual(d["num"], 3)
        self.assertEqual(d["den"], 2)
        self.assertEqual(d["ratio"], "3:2")
        self.assertEqual(d["decimal_8dp"], "1.50000000")
        with self.assertRaises(ValidationError):
            assert_no_floats_in_payload({"a": [1, json.loads("2.25")]})


class TestConservationAndMonotonicity(unittest.TestCase):
    """Verify exact `(S_0 - B_burned) * NAV == R_0` conservation and monotonicity across 150+ ops."""

    def test_pure_burn_step_exact_conservation(self) -> None:
        w = MonotonicShareWrapper(
            wrapper_id="burn_exact",
            underlying_asset="BASE",
            wrapped_asset="wBASE",
            min_initial_wrap=1_000_000,
            dead_shares=0,
            initial_underlying_balances={"alice": 100_000_000, "bob": 50_000_000},
        )
        w.wrap("alice", 100_000_000)
        s0 = w.wrapped_supply
        r0 = w.escrow
        self.assertEqual(s0, 100_000_000)
        self.assertEqual(r0, 100_000_000)

        # Transfer with 10% share fee queued for burn -> burn 5,000,000 shares
        w.transfer_shares("alice", "bob", 50_000_000, fee_bps=1_000)
        rec = w.crank_burn_queued_shares("bob")
        b_burned = rec["details"]["shares_burned"]
        self.assertEqual(b_burned, 5_000_000)
        self.assertEqual(w.escrow, r0)
        self.assertEqual(w.wrapped_supply, s0 - b_burned)

        # Exact conservation: (S_0 - B_burned) * NAV == R_0
        nav = w.nav()
        self.assertEqual(nav, Fraction(100_000_000, 95_000_000))
        self.assertEqual(Fraction(s0 - b_burned, 1) * nav, Fraction(r0, 1))
        self.assertGreater(nav, Fraction(1, 1))

    def test_floor_rounding_roundtrip_non_dilutive_and_full_unwind(self) -> None:
        w = MonotonicShareWrapper(
            wrapper_id="roundtrip",
            underlying_asset="BASE",
            wrapped_asset="wBASE",
            min_initial_wrap=1_000_000,
            dead_shares=0,
            initial_underlying_balances={"alice": 100_000_000, "bob": 100_000_000},
        )
        w.wrap("alice", 10_000_000)
        # Donate odd prime amount to create non-integer NAV = 10_000_007 / 10_000_000
        w.direct_donate_to_escrow("alice", 7)
        nav_before = w.nav()
        bob_before = w.underlying_of("bob")

        # Bob wraps odd amount & immediately redeems -> floor rounding leaves residual in escrow
        w_rec = w.wrap("bob", 3_333_333)
        bob_shares = w_rec["details"]["user_shares_minted"]
        self.assertGreaterEqual(w.nav(), nav_before)

        r_rec = w.redeem("bob", bob_shares)
        bob_after = w.underlying_of("bob")
        self.assertLessEqual(bob_after, bob_before)
        self.assertGreaterEqual(w.nav(), nav_before)
        self.assertTrue(r_rec["invariants"]["reserve_conservation_exact"])

        # Alice full-unwinds remaining supply -> exact 0 escrow, 0 supply
        w.redeem("alice", w.shares_of("alice"))
        self.assertEqual(w.wrapped_supply, 0)
        self.assertEqual(w.escrow, 0)
        self.assertEqual(
            w.underlying_of("alice") + w.underlying_of("bob"),
            200_000_000,
        )

    def test_dead_lock_account_unredeemable_and_untransferable(self) -> None:
        w = MonotonicShareWrapper(
            wrapper_id="dead_guard",
            underlying_asset="BASE",
            wrapped_asset="wBASE",
            min_initial_wrap=1_000_000,
            dead_shares=1_000,
            initial_underlying_balances={"alice": 5_000_000},
        )
        w.wrap("alice", 2_000_000)
        self.assertEqual(w.shares_of(DEAD_LOCK_ACCOUNT), 1_000)
        self.assertEqual(w.shares_of("alice"), 1_999_000)
        with self.assertRaises(ValidationError):
            w.redeem(DEAD_LOCK_ACCOUNT, 1)
        with self.assertRaises(ValidationError):
            w.transfer_shares(DEAD_LOCK_ACCOUNT, "alice", 1)
        with self.assertRaises(ValidationError):
            w.wrap(DEAD_LOCK_ACCOUNT, 1)

    def test_exact_conservation_across_150_mixed_operations(self) -> None:
        report = run_conservation_stress_test(num_ops=150)
        self.assertGreaterEqual(report["operations_executed"], 150)
        self.assertTrue(report["all_steps_nav_monotonic"])
        self.assertTrue(report["all_steps_reserve_conserved"])
        self.assertTrue(report["nav_strictly_increased"])
        self.assertGreater(report["total_burned_shares"], 0)
        self.assertGreater(report["dutch_auction_epochs_cleared"], 0)
        snap = report["final_snapshot"]
        self.assertTrue(snap["invariants"]["ok"])
        self.assertTrue(snap["invariants"]["reserve_conservation_exact"])
        self.assertTrue(snap["invariants"]["closed_system_underlying_exact"])

        # Verify all core op types were actually exercised
        ops = report["operation_breakdown"]
        for expected_op in (
            "wrap",
            "redeem",
            "transfer_shares",
            "crank_burn_queued_shares",
            "crank_harvest_fees_to_escrow",
            "crank_dutch_auction_burn",
        ):
            self.assertGreater(ops.get(expected_op, 0), 0, f"expected op {expected_op} to run")


class TestAntiErc4626DrainExperiments(unittest.TestCase):
    """Verify contrasting naive ERC-4626 drain vs hardened PR #694 zero-loss protection."""

    def test_contrasting_naive_vs_hardened_experiment(self) -> None:
        res = run_erc4626_drain_comparison(
            donation_amount=100_000_000,
            victim_deposit=100_000_000,
            min_initial_wrap=1_000_000,
            dead_shares=1_000,
        )
        # Experiment A: Naive ERC-4626 vault IS drained in BOTH variants
        a1 = res["experiment_a_naive_vulnerable"]["full_drain_zero_share_allowed"]
        self.assertTrue(a1["attack_succeeded"])
        self.assertEqual(a1["victim_shares_received"], 0)
        self.assertEqual(a1["victim_loss"], 100_000_000)
        self.assertEqual(a1["attacker_profit"], 100_000_000)

        a2 = res["experiment_a_naive_vulnerable"]["partial_drain_nonzero_share_guard_only"]
        self.assertTrue(a2["attack_succeeded"])
        self.assertEqual(a2["victim_shares_received"], 1)
        self.assertGreater(a2["victim_loss"], 49_000_000)
        self.assertEqual(a2["attacker_profit"], a2["victim_loss"])

        # Experiment B: Hardened PR #694 wrapper blocks ALL attack vectors with 0 victim loss
        b1 = res["experiment_b_hardened_pr694"]["classic_1_unit_seed_attack"]
        self.assertTrue(b1["seed_attack_blocked"])
        self.assertTrue(b1["pre_bootstrap_donation_blocked"])
        self.assertEqual(b1["victim_loss"], 0)
        self.assertEqual(b1["attacker_profit"], 0)

        b2_pure = res["experiment_b_hardened_pr694"]["funded_min_initial_wrap_pure_floor"]
        self.assertTrue(b2_pure["shrink_supply_to_1_blocked"])
        self.assertLessEqual(b2_pure["victim_loss"], 1)
        self.assertGreaterEqual(b2_pure["drain_reduction_vs_naive_a2"], 50_000_000)
        self.assertTrue(b2_pure["final_invariants_ok"])

        b2_dead = res["experiment_b_hardened_pr694"]["funded_min_initial_wrap_with_dead_lock"]
        self.assertTrue(b2_dead["attacker_strictly_unprofitable"])
        self.assertLess(b2_dead["attacker_profit"], 0)
        self.assertEqual(b2_dead["attacker_theft_from_victim"], 0)
        self.assertLessEqual(b2_dead["victim_floor_rounding_dust_retained_in_escrow"], 1)
        self.assertTrue(b2_dead["final_invariants_ok"])

        b3 = res["experiment_b_hardened_pr694"]["astronomical_donation_zero_share_attack"]
        self.assertTrue(b3["zero_share_mint_rejected"])
        self.assertEqual(b3["victim_loss"], 0)

        self.assertTrue(res["verdict"]["naive_vault_drained"])
        self.assertTrue(res["verdict"]["classic_attack_blocked_zero_loss"])
        self.assertTrue(res["verdict"]["funded_attack_zero_attacker_theft"])
        self.assertTrue(res["verdict"]["hardened_wrapper_zero_victim_loss"])

    def test_universal_parametric_donation_unprofitability_proof(self) -> None:
        """Across 36 parameter grids `(M, d, D, V)`, attacker profit is ALWAYS strictly negative."""
        for m_init in (1_000, 100_000):
            for d_dead in (1, 100):
                for donation in (10_000, 10_000_000, 500_000_000):
                    for victim_dep in (50_000, 10_000_000, 999_999_999):
                        w = MonotonicShareWrapper(
                            wrapper_id="grid",
                            underlying_asset="BASE",
                            wrapped_asset="wBASE",
                            min_initial_wrap=m_init,
                            dead_shares=d_dead,
                            initial_underlying_balances={
                                "attacker": m_init + donation,
                                "victim": victim_dep,
                            },
                        )
                        a_rec = w.wrap("attacker", m_init)
                        a_shares = a_rec["details"]["user_shares_minted"]
                        w.direct_donate_to_escrow("attacker", donation)

                        try:
                            v_rec = w.wrap("victim", victim_dep)
                        except ZeroSharesError:
                            # Victim deposit reverted cleanly -> 0 victim loss!
                            self.assertEqual(w.underlying_of("victim"), victim_dep)
                            a_out = w.redeem("attacker", a_shares)["details"]["net_underlying_out"]
                            self.assertLess(a_out - (m_init + donation), 0)
                            continue

                        v_shares = v_rec["details"]["user_shares_minted"]
                        a_out = w.redeem("attacker", a_shares)["details"]["net_underlying_out"]
                        attacker_profit = a_out - (m_init + donation)
                        self.assertLess(
                            attacker_profit,
                            0,
                            f"attacker made profit {attacker_profit} for M={m_init}, d={d_dead}, D={donation}, V={victim_dep}",
                        )
                        # Victim redeems after attacker; invariants remain exact
                        w.redeem("victim", v_shares)
                        self.assertTrue(w.verify_invariants(context="grid_end")["ok"])


class TestRecursiveTwoLayerWrap(unittest.TestCase):
    """Verify recursive 2-layer wrapping (`BASE -> w1BASE -> w2BASE`) exact invariants."""

    def test_recursive_wrap_experiment_and_compounding(self) -> None:
        res = run_recursive_wrap_experiment()
        self.assertEqual(res["layers"], ["BASE", "w1BASE", "w2BASE"])
        self.assertTrue(res["multiplicative_compounding_verified"])
        self.assertTrue(res["roundtrip_non_dilutive_ok"])
        self.assertLessEqual(res["roundtrip_delta_base"], 0)
        inv = res["final_stack_invariants"]
        self.assertTrue(inv["ok"])
        self.assertTrue(inv["backing_solvency_ok"])
        self.assertTrue(inv["composite_conservation_exact"])
        self.assertLessEqual(inv["wrap2_escrow_in_w1"], inv["wrap1_supply_in_w1"])

    def test_recursive_stack_exact_product_and_layer_guards(self) -> None:
        stack = RecursiveWrapStack(
            min_initial_wrap_1=1_000_000,
            dead_shares_1=1_000,
            min_initial_wrap_2=100_000,
            dead_shares_2=100,
            initial_base_balances={"alice": 50_000_000, "bob": 50_000_000},
        )
        # Layer 1 enforces min_initial_wrap_1
        with self.assertRaises(MinInitialWrapError):
            stack.wrap_layer1("alice", 999_999)

        stack.wrap_layer1("alice", 10_000_000)

        # Layer 2 independently enforces min_initial_wrap_2
        with self.assertRaises(MinInitialWrapError):
            stack.wrap_layer2("alice", 99_999)

        stack.wrap_layer2("alice", 5_000_000)
        self.assertEqual(stack.effective_nav_layer2(), stack.wrap2.nav() * stack.wrap1.nav())
        self.assertEqual(stack.wrap2.escrow, 5_000_000)
        self.assertEqual(stack.wrap1.shares_of(stack.LAYER2_CUSTODY_ACCOUNT), 5_000_000)

        # Layer-1 burn increases NAV_1 -> effective_nav_layer2 == NAV_2 * NAV_1 increases identically
        nav1_before = stack.wrap1.nav()
        eff_before = stack.effective_nav_layer2()
        stack.burn_layer1_via_transfer_crank("alice", "bob", 2_000_000, fee_bps=1_000, cranker="bob")
        self.assertGreater(stack.wrap1.nav(), nav1_before)
        self.assertEqual(stack.effective_nav_layer2(), stack.wrap2.nav() * stack.wrap1.nav())
        self.assertGreater(stack.effective_nav_layer2(), eff_before)

        # Layer-2 burn compounds on top while preserving exact composite conservation
        eff_mid = stack.effective_nav_layer2()
        stack.burn_layer2_via_transfer_crank("alice", "bob", 1_000_000, fee_bps=1_000, cranker="bob")
        self.assertGreater(stack.effective_nav_layer2(), eff_mid)
        self.assertEqual(stack.effective_nav_layer2(), stack.wrap2.nav() * stack.wrap1.nav())

        # Bob wraps BASE -> w1 -> w2 and unwinds w2 -> w1 -> BASE cleanly without dilution
        bob_before = stack.wrap1.underlying_of("bob")
        wrap_res = stack.wrap_base_to_layer2("bob", 10_000_000)
        unwind_res = stack.redeem_layer2_to_base("bob", wrap_res["w2_minted"])
        self.assertLessEqual(stack.wrap1.underlying_of("bob"), bob_before)
        self.assertLessEqual(unwind_res["base_out"], 10_000_000)
        self.assertTrue(stack.verify_stack_invariants(context="post_unwind")["ok"])


class TestDutchFeeAuction(unittest.TestCase):
    """Verify exact linear per-slot decay and fast/slow self-calibration."""

    def test_linear_decay_and_self_calibration(self) -> None:
        res = run_dutch_auction_calibration_experiment()
        curve = {pt["slot"]: pt["ask_bps"] for pt in res["epoch1_decay_curve"]}
        self.assertEqual(curve[0], 15_000)
        self.assertEqual(curve[25], 12_500)
        self.assertEqual(curve[50], 10_000)
        self.assertEqual(curve[75], 7_500)
        self.assertEqual(curve[100], 5_000)
        self.assertEqual(curve[120], 5_000)  # clamped at floor beyond duration

        epochs = res["epochs"]
        self.assertEqual(len(epochs), 4)
        # Fast fill #1 (dt=20 < 50): ratchet_up (15_000 * 12_000 // 10_000 = 18_000)
        self.assertEqual(epochs[0]["calibration"], "ratchet_up")
        self.assertEqual(epochs[0]["prev_start_price_bps"], 15_000)
        self.assertEqual(epochs[0]["next_start_price_bps"], 18_000)

        # Fast fill #2 (dt=15 < 50): ratchet_up (18_000 * 12_000 // 10_000 = 21_600)
        self.assertEqual(epochs[1]["calibration"], "ratchet_up")
        self.assertEqual(epochs[1]["next_start_price_bps"], 21_600)

        # Slow fill #1 (dt=80 > 50): ratchet_down (21_600 * 8_500 // 10_000 = 18_360)
        self.assertEqual(epochs[2]["calibration"], "ratchet_down")
        self.assertEqual(epochs[2]["next_start_price_bps"], 18_360)

        # Target fill (dt=50 == 50): hold_target
        self.assertEqual(epochs[3]["calibration"], "hold_target")
        self.assertEqual(epochs[3]["next_start_price_bps"], 18_360)

        self.assertTrue(res["final_invariants"]["ok"])

    def test_dutch_auction_edge_guards(self) -> None:
        auc = DutchFeeAuction(
            start_price_bps=12_000,
            floor_price_bps=5_000,
            duration_slots=100,
            target_fill_slots=50,
            epoch_start_slot=50,
        )
        with self.assertRaises(ValidationError):
            auc.current_ask_bps(49)

        # Ceiling share quote strictly rounds up when non-exact
        shares_req, ask_bps = auc.quote_burn_shares_required(
            now_slot=50,
            fee_pot_underlying=1,
            escrow=10_000,
            wrapped_supply=10_000,
        )
        self.assertEqual(ask_bps, 12_000)
        # 1 * 10_000 * 12_000 / (10_000 * 10_000) = 1.2 -> div_ceil = 2
        self.assertEqual(shares_req, 2)


class TestErgoAndQwenMidThoughtAdapter(unittest.TestCase):
    """Verify native Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` mid-thought tool execution."""

    def setUp(self) -> None:
        self.adapter = TokenWrapMidThoughtAdapter()

    def test_tool_schema_declared(self) -> None:
        names = [t["function"]["name"] for t in TOKEN_WRAP_TOOLS]
        self.assertEqual(names, ["simulate_token_wrap"])

    def test_ergo_mode_a_and_inline_mid_thought(self) -> None:
        ergo_trace = (
            "<ctrl1>Let me verify ERC-4626 drain protection and recursive 2-layer wrapping.\n"
            '<ctrl3>{"name":"simulate_token_wrap","arguments":{"action":"erc4626_drain_comparison"}}<ctrl4>\n'
            '<ctrl3>{"name":"simulate_token_wrap","arguments":{"action":"recursive_wrap"}}<ctrl4>\n'
            "<ctrl2>Done."
        )
        # Mode A: CodeExecutor<ctrl0>...<ctrl100>
        res_a = self.adapter.handle_ergo_tool_calls(ergo_trace, inline_mid_thought=False)
        self.assertEqual(len(res_a), 2)
        for item in res_a:
            self.assertTrue(item["ergo_response"].startswith("CodeExecutor<ctrl0>"))
            self.assertTrue(item["ergo_response"].endswith("<ctrl100>"))
            payload = item["ergo_response"][len("CodeExecutor<ctrl0>") : -len("<ctrl100>")]
            decoded = json.loads(payload)
            self.assertNotIn("error", decoded)

        self.assertTrue(res_a[0]["result"]["verdict"]["naive_vault_drained"])
        self.assertTrue(res_a[0]["result"]["verdict"]["hardened_wrapper_zero_victim_loss"])
        self.assertTrue(res_a[1]["result"]["multiplicative_compounding_verified"])

        # Mode B: inline <ctrl5>...<ctrl6>
        traced = self.adapter.execute_mid_thought_trace(ergo_trace, dialect="auto", ergo_inline=True)
        self.assertEqual(traced["dialect"], "ergo")
        self.assertEqual(len(traced["calls"]), 2)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl5>"), 2)
        self.assertEqual(traced["augmented_transcript"].count("<ctrl6>"), 2)

    def test_qwen_xml_and_json_mid_thought(self) -> None:
        qwen_trace = (
            "<think>Verify conservation across 110 ops and Dutch auction decay.\n"
            "<tool_call>\n"
            "<function=simulate_token_wrap>\n"
            "<parameter=action>conservation_stress</parameter>\n"
            "<parameter=num_ops>110</parameter>\n"
            "</function>\n"
            "</tool_call>\n"
            "<tool_call>\n"
            '{"name": "simulate_token_wrap", "arguments": {"action": "dutch_auction_calibration"}}\n'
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

        self.assertGreaterEqual(calls[0]["result"]["operations_executed"], 110)
        self.assertTrue(calls[0]["result"]["all_steps_reserve_conserved"])
        self.assertTrue(calls[1]["result"]["final_invariants"]["ok"])

        traced = self.adapter.execute_mid_thought_trace(qwen_trace, dialect="auto")
        self.assertEqual(traced["dialect"], "qwen")
        self.assertEqual(traced["augmented_transcript"].count("<tool_response>"), 2)

    def test_adapter_custom_sequence_and_refusals(self) -> None:
        custom = self.adapter.execute(
            "simulate_token_wrap",
            {
                "action": "custom_sequence",
                "min_initial_wrap": 1_000_000,
                "dead_shares": 1_000,
                "initial_balances": {"alice": 50_000_000, "bob": 50_000_000},
                "operations": [
                    {"op": "wrap", "actor": "alice", "amount": 10_000_000},
                    {"op": "deposit_fee", "actor": "bob", "amount": 500_000},
                    {"op": "dutch_burn", "actor": "alice", "now_slot": 50},
                ],
            },
        )
        self.assertNotIn("error", custom)
        self.assertEqual(custom["steps_executed"], 3)
        self.assertTrue(custom["final_snapshot"]["invariants"]["ok"])

        # Refusals
        self.assertIn("error", self.adapter.execute("unknown_tool", {}))
        self.assertIn("error", self.adapter.execute("simulate_token_wrap", {"action": "bad_action"}))
        self.assertIn(
            "error",
            self.adapter.execute("simulate_token_wrap", {"action": "conservation_stress", "num_ops": json.loads("10.5")}),
        )
        bad_ergo = self.adapter.handle_ergo_tool_calls("<ctrl3>{broken json<ctrl4>")
        self.assertEqual(len(bad_ergo), 1)
        self.assertIn("error", bad_ergo[0]["result"])

    def test_cli_smoke_all_subcommands(self) -> None:
        for argv in (
            ["audit"],
            ["erc4626-experiment"],
            ["conservation-stress", "--ops", "105"],
            ["recursive-wrap"],
            ["dutch-auction"],
            [
                "mid-thought",
                "--text",
                '<ctrl1><ctrl3>{"name":"simulate_token_wrap","arguments":{"action":"recursive_wrap"}}<ctrl4><ctrl2>',
                "--ergo-inline",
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
