#!/usr/bin/env python3
"""Comprehensive Test Suite for the `p4i/v2` Lean-Style Conservation & Slashing Bridge.

Covers:
  1. Compiler IR integrity, custom spec compilation, and unsafe/float IR rejection
  2. Lean 4 specification correspondence (`p4i_invariants.lean` declares all 6 theorems
     plus algebraic & inductive soundness lemmas with zero `sorry` stubs)
  3. Dedicated positive & negative counterexample tests for all 6 core `p4i/v2` invariants
  4. `@enforce_p4i_invariants` runtime decorator guard (bare, parameterized, `env_builder`,
     `audit_sink`, `> 2^53` arbitrary-precision integers, and runtime float rejection)
  5. End-to-end guarded lifecycles (honest direct, proven worker fraud, colluding
     verifier fraud, and false dispute with worker vindication)
  6. 1,000-trial randomized state-machine fuzzer proving `0` invariant violations,
     `max_abs_supply_drift == 0`, and bit-exact seed determinism
  7. 6/6 intentional bug-injection audit (600/600 trials = 100% exact `theorem_id`
     and surgical single-violation attribution)
  8. Subprocess CLI checks (`--summary`, `--export-ir`, `--fuzz`)
  9. Static AST zero-float, zero-`/`, pure-stdlib, and strict pack hygiene audits
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from typing import Any

PACK_DIR = Path(__file__).resolve().parent
if str(PACK_DIR) not in sys.path:
    sys.path.insert(0, str(PACK_DIR))

import lean_p4i_invariants as lpi  # noqa: E402


def assert_no_floats(obj: Any, path: str = "root") -> None:
    """Recursively verify zero Python `float` values exist in any output payload."""
    if isinstance(obj, float):
        raise AssertionError(f"Unexpected float at {path}: {obj!r}")
    if isinstance(obj, dict):
        for k, v in obj.items():
            assert_no_floats(k, f"{path}.<key:{k!r}>")
            assert_no_floats(v, f"{path}.{k}")
    elif isinstance(obj, (list, tuple, set)):
        for idx, item in enumerate(obj):
            assert_no_floats(item, f"{path}[{idx}]")


def _sample_job(
    *,
    worker_bounty: int = 10_000,
    verifier_bounty: int = 2_500,
    worker_bond: int = 100_000,
    verifier_bond: int = 100_000,
    buyer_init: int = 50_000,
) -> lpi.P4IJobState:
    ids = lpi.P4IIdentitySet(
        worker_pubkey="11" * 32,
        verifier_pubkey="22" * 32,
        tiebreaker_pubkeys=("33" * 32, "44" * 32, "55" * 32),
        challenger_pubkey="66" * 32,
    )
    return lpi.create_p4i_job(
        job_id="p4i-unit-0001",
        identities=ids,
        buyer_initial_balance=buyer_init,
        worker_balance=25_000,
        verifier_balance=25_000,
        challenger_balance=80_000,
        tiebreaker_balances=(10_000, 10_000, 10_000),
        worker_bounty_sats=worker_bounty,
        verifier_bounty_sats=verifier_bounty,
        worker_bond_sats=worker_bond,
        verifier_bond_sats=verifier_bond,
        tiebreaker_bonds=(50_000, 50_000, 50_000),
        burned_sats=1_000,
    )


class TestCompilerLeanBridgeAndDecorator(unittest.TestCase):
    """Test AST compiler safety, Lean 4 correspondence, and decorator behavior."""

    def test_six_invariants_compiled_and_ir_zero_float(self) -> None:
        self.assertEqual(len(lpi.P4I_V2_INVARIANT_SPECS), 6)
        self.assertEqual(len(lpi.DEFAULT_SUITE.invariants), 6)
        numbers = [ci.spec.invariant_number for ci in lpi.DEFAULT_SUITE.invariants]
        self.assertEqual(numbers, [1, 2, 3, 4, 5, 6])

        ir = lpi.DEFAULT_COMPILER.export_declarative_ir()
        assert_no_floats(ir)
        self.assertEqual(ir["protocol"], "p4i/v2")
        self.assertEqual(ir["invariant_count"], 6)
        decoded = json.loads(json.dumps(ir, sort_keys=True))
        assert_no_floats(decoded)

    def test_lean4_spec_correspondence_and_zero_sorry(self) -> None:
        lean_path = PACK_DIR.joinpath("p4i_invariants.lean")
        self.assertTrue(lean_path.is_file(), "p4i_invariants.lean must exist")
        lean_src = lean_path.read_text(encoding="utf-8")

        self.assertIn("namespace P4I", lean_src)
        self.assertIn("end P4I", lean_src)
        self.assertIsNone(re.search(r"\bsorry\b", lean_src), "p4i_invariants.lean should contain zero `sorry` stubs")

        declared_theorems = set(re.findall(r"^\s*theorem\s+([A-Za-z0-9_]+)\b", lean_src, flags=re.MULTILINE))
        for ci in lpi.DEFAULT_SUITE.invariants:
            self.assertIn(
                ci.spec.lean_theorem,
                declared_theorems,
                f"Lean 4 spec missing theorem {ci.spec.lean_theorem!r}",
            )

        for extra_thm in (
            "settle_is_terminal",
            "honest_settle_zero_drift",
            "fraud_slash_zero_drift",
            "multi_step_supply_invariant",
        ):
            self.assertIn(extra_thm, declared_theorems)

    def test_compiler_rejects_unsafe_and_float_predicates(self) -> None:
        bad_cases = [
            ("float_literal", "x <= 1.5", ("x",)),
            ("true_division", "x / y == 1", ("x", "y")),
            ("undeclared_var", "x == ghost", ("x",)),
            ("non_whitelisted_call", "eval(x)", ("x",)),
            ("attribute_access", "x.__class__ == 0", ("x",)),
            ("subscript_access", "x[0] == 0", ("x",)),
            ("syntax_error", "x ==", ("x",)),
        ]
        for label, expr, req_vars in bad_cases:
            spec = lpi.InvariantSpec(
                invariant_number=99,
                theorem_id=f"P4I.Bad.{label}",
                module="Bad",
                lean_theorem=f"bad_{label}",
                lean_signature="invalid",
                predicate_expr=expr,
                required_vars=req_vars,
                plain_english="Invalid test spec",
            )
            with self.assertRaises(lpi.InvariantCompilationError, msg=f"Should reject {label}"):
                lpi.DEFAULT_COMPILER.compile_spec(spec)

    def test_decorator_modes_gt_2p53_and_runtime_float_rejection(self) -> None:
        audit_log: list[list[lpi.InvariantCheckResult]] = []

        @lpi.enforce_p4i_invariants(audit_sink=audit_log)
        def audited_commit(st: lpi.P4IJobState) -> lpi.P4ITransitionReceipt:
            return lpi.step_commit(st, worker_commit_digest="aa" * 32, verifier_commit_digest="bb" * 32)

        # > 2^53 satoshis where float64 loses exact integer precision
        big = 10**18 + 7
        st_big = _sample_job(
            worker_bounty=big,
            verifier_bounty=10**17 + 13,
            worker_bond=10**19 + 29,
            verifier_bond=10**19 + 31,
            buyer_init=big + 10**17 + 13 + 999,
        )
        r1 = audited_commit(st_big)
        self.assertEqual(r1.supply_drift, 0)
        self.assertEqual(len(audit_log), 1)
        self.assertEqual(len(audit_log[0]), 6)
        self.assertTrue(all(res.passed and not res.skipped for res in audit_log[0]))

        # Bare decorator form on a clean transition
        @lpi.enforce_p4i_invariants
        def bare_reveal(st: lpi.P4IJobState) -> lpi.P4ITransitionReceipt:
            return lpi.step_reveal(st, worker_output_digest="cc" * 32, verifier_output_digest="cc" * 32)

        r2 = bare_reveal(r1.after)
        self.assertEqual(r2.after.phase, lpi.PHASE_REVEAL)
        self.assertEqual(r2.supply_drift, 0)

        # Custom env_builder + runtime float smuggling rejection
        custom_spec = lpi.InvariantSpec(
            invariant_number=1,
            theorem_id="P4I.Custom.exact_pair",
            module="Custom",
            lean_theorem="exact_pair",
            lean_signature="a + b = total",
            predicate_expr="a + b == total",
            required_vars=("a", "b", "total"),
            plain_english="a + b == total",
        )
        custom_suite = lpi.P4IInvariantCompiler((custom_spec,)).compile_all()

        @lpi.enforce_p4i_invariants(
            suite=custom_suite,
            env_builder=lambda res, _a, _b, _t: {"a": res[0], "b": res[1], "total": res[2]},
        )
        def emit_triple(a: Any, b: Any, total: Any) -> tuple[Any, Any, Any]:
            return (a, b, total)

        self.assertEqual(emit_triple(10, 20, 30), (10, 20, 30))

        with self.assertRaises(lpi.P4IInvariantViolation) as ctx:
            emit_triple(10, float("20"), 30)
        self.assertIn("Float value rejected", str(ctx.exception))


class TestSixCoreInvariantsAndLifecycles(unittest.TestCase):
    """Positive lifecycle proofs and targeted negative counterexamples for all 6 invariants."""

    def _assert_violates(
        self,
        expected_tid: str,
        receipt: lpi.P4ITransitionReceipt,
        *,
        sole: bool = False,
    ) -> lpi.P4IInvariantViolation:
        with self.assertRaises(lpi.P4IInvariantViolation) as ctx:
            lpi.DEFAULT_SUITE.enforce(receipt.to_contract_env(), strict_missing=True)
        self.assertIn(expected_tid, ctx.exception.all_violated_theorem_ids)
        if sole:
            self.assertEqual(ctx.exception.theorem_id, expected_tid)
            self.assertEqual(ctx.exception.all_violated_theorem_ids, (expected_tid,))
        assert_no_floats(ctx.exception.to_dict())
        return ctx.exception

    def test_all_four_valid_lifecycles_pass_all_six_invariants(self) -> None:
        # 1. Honest direct settlement
        s0 = _sample_job()
        init_supply = s0.total_supply()
        r1 = lpi.step_commit(s0, worker_commit_digest="a1" * 32, verifier_commit_digest="b1" * 32)
        r2 = lpi.step_reveal(r1.after, worker_output_digest="c1" * 32, verifier_output_digest="c1" * 32)
        r3 = lpi.step_reexec(r2.after, reexec_verdict="MATCH")
        r4 = lpi.step_settle_honest(r3.after)
        self.assertEqual(r4.after.phase, lpi.PHASE_SETTLE)
        self.assertEqual(r4.after.escrow_sats, 0)
        self.assertEqual(r4.after.total_supply(), init_supply)
        self.assertEqual(r4.after.worker_balance, s0.worker_balance + s0.worker_bounty_sats)
        self.assertEqual(r4.after.verifier_balance, s0.verifier_balance + s0.verifier_bounty_sats)

        # 2. Proven worker fraud -> 100% buyer refund + worker slash
        s0 = _sample_job()
        init_supply = s0.total_supply()
        r1 = lpi.step_commit(s0, worker_commit_digest="a2" * 32, verifier_commit_digest="b2" * 32)
        r2 = lpi.step_reveal(r1.after, worker_output_digest="c2" * 32, verifier_output_digest="d2" * 32)
        r3 = lpi.step_reexec(r2.after, reexec_verdict="MISMATCH")
        r4 = lpi.step_open_dispute(r3.after, dispute_bond_sats=15_000)
        r5 = lpi.step_settle_fraud(
            r4.after,
            worker_slash_bps=5_000,
            challenger_bounty_bps=5_000,
            tiebreaker_share_bps=2_000,
            committee_size=3,
            fraud_votes=2,  # 3 * 2 = 6 >= 2 * 3 = 6 exact 2/3 supermajority
        )
        self.assertEqual(r5.after.total_supply(), init_supply)
        self.assertEqual(r5.buyer_refund_sats, s0.initial_escrow_sats)
        self.assertEqual(r5.after.buyer_balance, s0.buyer_balance + s0.initial_escrow_sats)
        self.assertEqual(r5.worker_bounty_paid_sats, 0)
        self.assertEqual(r5.worker_slash_sats, 50_000)
        self.assertEqual(r5.after.worker_bond_sats, 50_000)

        # 3. Proven colluding worker + verifier fraud -> both slashed, 100% buyer refund
        s0 = _sample_job()
        init_supply = s0.total_supply()
        r1 = lpi.step_commit(s0, worker_commit_digest="a3" * 32, verifier_commit_digest="b3" * 32)
        r2 = lpi.step_reveal(r1.after, worker_output_digest="c3" * 32, verifier_output_digest="c3" * 32)
        r3 = lpi.step_reexec(r2.after, reexec_verdict="MATCH")
        r4 = lpi.step_open_dispute(r3.after, dispute_bond_sats=20_000, colluding_verifier=True)
        r5 = lpi.step_settle_fraud(
            r4.after,
            worker_slash_bps=6_000,
            verifier_slash_bps=4_000,
            challenger_bounty_bps=5_000,
            tiebreaker_share_bps=2_000,
            committee_size=3,
            fraud_votes=3,
        )
        self.assertEqual(r5.after.total_supply(), init_supply)
        self.assertEqual(r5.worker_slash_sats, 60_000)
        self.assertEqual(r5.verifier_slash_sats, 40_000)
        self.assertEqual(r5.buyer_refund_sats, s0.initial_escrow_sats)
        self.assertEqual(r5.after.settled_verdict, "FRAUD_SLASHED_COLLUSION")

        # 4. False dispute -> worker vindicated, challenger bond slashed zero-sum
        s0 = _sample_job()
        init_supply = s0.total_supply()
        r1 = lpi.step_commit(s0, worker_commit_digest="a4" * 32, verifier_commit_digest="b4" * 32)
        r2 = lpi.step_reveal(r1.after, worker_output_digest="c4" * 32, verifier_output_digest="d4" * 32)
        r3 = lpi.step_reexec(r2.after, reexec_verdict="MISMATCH")
        r4 = lpi.step_open_dispute(r3.after, dispute_bond_sats=15_000)
        r5 = lpi.step_settle_honest(r4.after, committee_size=3, fraud_votes=1, challenger_slash_bps=6_000)
        self.assertEqual(r5.after.total_supply(), init_supply)
        self.assertEqual(r5.challenger_slash_sats, 9_000)
        self.assertEqual(r5.after.challenger_bond_sats, 0)
        self.assertEqual(r5.after.settled_verdict, "HONEST_VINDICATED")

    def test_targeted_counterexamples_for_all_six_invariants(self) -> None:
        s0 = _sample_job()
        r1 = lpi.step_commit(s0, worker_commit_digest="a1" * 32, verifier_commit_digest="b1" * 32)
        r2 = lpi.step_reveal(r1.after, worker_output_digest="c1" * 32, verifier_output_digest="c1" * 32)
        r3 = lpi.step_reexec(r2.after, reexec_verdict="MATCH")
        clean_honest = lpi.step_settle_honest(r3.after)

        # Inv 1: +1 satoshi thin-air mint
        bad_inv1 = replace(clean_honest, after=replace(clean_honest.after, worker_balance=clean_honest.after.worker_balance + 1))
        self._assert_violates("P4I.Conservation.exact_escrow_bond_zero_sum", bad_inv1, sole=True)

        # Inv 2: zero-sum negative balance overdraw
        over = clean_honest.after.buyer_balance + 1
        bad_inv2 = replace(
            clean_honest,
            after=replace(
                clean_honest.after,
                buyer_balance=clean_honest.after.buyer_balance - over,
                worker_balance=clean_honest.after.worker_balance + over,
            ),
        )
        self._assert_violates("P4I.Balances.non_negative_account_and_bond_balances", bad_inv2, sole=True)

        # Inv 3: insolvent bond slash (both surgical AND uncompensated negative bond)
        r3_m = lpi.step_reexec(r2.after, reexec_verdict="MISMATCH")
        r4_d = lpi.step_open_dispute(r3_m.after, dispute_bond_sats=10_000)
        clean_fraud = lpi.step_settle_fraud(
            r4_d.after,
            worker_slash_bps=10_000,
            challenger_bounty_bps=5_000,
            tiebreaker_share_bps=2_000,
            committee_size=3,
            fraud_votes=3,
        )
        bad_inv3_surgical = replace(
            clean_fraud,
            after=replace(
                clean_fraud.after,
                worker_balance=clean_fraud.after.worker_balance - 1,
                burned_sats=clean_fraud.after.burned_sats + 1,
            ),
            worker_slash_sats=clean_fraud.worker_slash_sats + 1,
            slash_burn_delta=clean_fraud.slash_burn_delta + 1,
        )
        self._assert_violates("P4I.Slashing.bond_solvency_bound", bad_inv3_surgical, sole=True)

        bad_inv3_neg_bond = replace(
            clean_fraud,
            after=replace(
                clean_fraud.after,
                worker_bond_sats=-1,
                burned_sats=clean_fraud.after.burned_sats + 1,
            ),
            worker_slash_sats=clean_fraud.worker_slash_sats + 1,
            slash_burn_delta=clean_fraud.slash_burn_delta + 1,
        )
        self._assert_violates("P4I.Slashing.bond_solvency_bound", bad_inv3_neg_bond, sole=False)
        self._assert_violates("P4I.Balances.non_negative_account_and_bond_balances", bad_inv3_neg_bond, sole=False)

        # Inv 4: duplicate worker/verifier/tie-breaker identity set
        ids = r3.after.identities
        for bad_ids in (
            replace(ids, verifier_pubkey=ids.worker_pubkey),
            replace(ids, tiebreaker_pubkeys=(ids.worker_pubkey, ids.tiebreaker_pubkeys[1], ids.tiebreaker_pubkeys[2])),
            replace(ids, tiebreaker_pubkeys=(ids.verifier_pubkey, ids.tiebreaker_pubkeys[1], ids.tiebreaker_pubkeys[2])),
            replace(ids, tiebreaker_pubkeys=(ids.tiebreaker_pubkeys[0], ids.tiebreaker_pubkeys[0], ids.tiebreaker_pubkeys[2])),
            replace(ids, challenger_pubkey=ids.worker_pubkey),
        ):
            bad_inv4 = replace(r3, after=replace(r3.after, identities=bad_ids))
            self._assert_violates("P4I.Identity.distinct_role_identity_set", bad_inv4, sole=True)

        # Inv 5: non-monotonic transitions (skip, regress, replay, post-settle)
        bad_skip = lpi.P4ITransitionReceipt(
            op_name="skip",
            before=r1.after,
            after=replace(r1.after, phase=lpi.PHASE_SETTLE, phase_seq=r1.after.phase_seq + 1),
        )
        self._assert_violates("P4I.Lifecycle.monotonic_phase_transition", bad_skip, sole=True)

        bad_regress = lpi.P4ITransitionReceipt(
            op_name="regress",
            before=r2.after,
            after=replace(r2.after, phase=lpi.PHASE_COMMIT, phase_seq=r2.after.phase_seq + 1),
        )
        self._assert_violates("P4I.Lifecycle.monotonic_phase_transition", bad_regress, sole=True)

        bad_post_settle = lpi.P4ITransitionReceipt(
            op_name="post_settle",
            before=clean_honest.after,
            after=replace(clean_honest.after, phase=lpi.PHASE_SETTLE, phase_seq=clean_honest.after.phase_seq + 1),
        )
        self._assert_violates("P4I.Lifecycle.monotonic_phase_transition", bad_post_settle, sole=True)

        # Inv 6: partial buyer refund on proven fraud AND insufficient committee supermajority
        bad_inv6_refund = replace(
            clean_fraud,
            after=replace(
                clean_fraud.after,
                buyer_balance=clean_fraud.after.buyer_balance - 1,
                verifier_balance=clean_fraud.after.verifier_balance + 1,
            ),
            buyer_refund_sats=clean_fraud.buyer_refund_sats - 1,
        )
        self._assert_violates("P4I.Settlement.buyer_full_refund_on_proven_fraud", bad_inv6_refund, sole=True)

        bad_inv6_quorum = replace(
            clean_fraud,
            after=replace(clean_fraud.after, committee_size=3, fraud_votes=1),
        )
        self._assert_violates("P4I.Settlement.buyer_full_refund_on_proven_fraud", bad_inv6_quorum, sole=True)


class TestThousandTrialFuzzerAndSixBugCatches(unittest.TestCase):
    """Test 1,000-trial randomized state-machine fuzzer and 6/6 intentional-bug catches."""

    def test_1000_trial_valid_fuzzer_zero_violations_and_determinism(self) -> None:
        rep_a = lpi.P4IStateMachineFuzzer(seed=20261202).fuzz_valid_lifecycles(trials=1_000)
        rep_b = lpi.P4IStateMachineFuzzer(seed=20261202).fuzz_valid_lifecycles(trials=1_000)
        assert_no_floats(rep_a)
        self.assertEqual(rep_a, rep_b, "Fuzzer must be bit-exact deterministic for the same seed")
        self.assertEqual(rep_a["total_trials"], 1_000)
        self.assertEqual(rep_a["passed_trials"], 1_000)
        self.assertEqual(rep_a["failed_trials"], 0)
        self.assertEqual(rep_a["invariant_violations"], 0)
        self.assertEqual(rep_a["max_abs_supply_drift"], 0)
        self.assertGreaterEqual(rep_a["total_guarded_transitions"], 4_750)
        self.assertEqual(rep_a["high_precision_gt_2p53_trials"], 50)
        for scenario, cnt in rep_a["scenarios"].items():
            self.assertEqual(cnt, 250, f"Scenario {scenario} expected 250 trials")

    def test_6_of_6_intentional_bug_catches_100_percent(self) -> None:
        rep = lpi.P4IStateMachineFuzzer(seed=20261202).fuzz_intentional_bugs(trials_per_bug=100)
        assert_no_floats(rep)
        self.assertEqual(rep["bug_classes_tested"], 6)
        self.assertEqual(rep["bug_classes_caught_100_pct"], 6)
        self.assertTrue(rep["all_6_of_6_caught"])
        self.assertEqual(rep["total_trials"], 600)
        self.assertEqual(rep["total_caught_exact"], 600)
        self.assertEqual(rep["total_missed"], 0)

        expected_map = {
            "BUG_1_SUPPLY_DRIFT_MINT": "P4I.Conservation.exact_escrow_bond_zero_sum",
            "BUG_2_NEGATIVE_BALANCE_OVERDRAW": "P4I.Balances.non_negative_account_and_bond_balances",
            "BUG_3_INSOLVENT_BOND_SLASH": "P4I.Slashing.bond_solvency_bound",
            "BUG_4_DUPLICATE_ROLE_IDENTITY": "P4I.Identity.distinct_role_identity_set",
            "BUG_5_NON_MONOTONIC_PHASE_SKIP": "P4I.Lifecycle.monotonic_phase_transition",
            "BUG_6_PARTIAL_BUYER_REFUND_ON_FRAUD": "P4I.Settlement.buyer_full_refund_on_proven_fraud",
        }
        seen = {b["bug_id"]: b for b in rep["bugs"]}
        for bug_id, tid in expected_map.items():
            self.assertIn(bug_id, seen)
            entry = seen[bug_id]
            self.assertEqual(entry["expected_theorem_id"], tid)
            self.assertEqual(entry["caught_exact"], 100)
            self.assertEqual(entry["caught_sole_violation"], 100)
            self.assertEqual(entry["missed"], 0)
            self.assertEqual(entry["sample_witness"]["theorem_id"], tid)


class TestCLIAndStaticAstHygieneAudit(unittest.TestCase):
    """Test CLI execution, static zero-float AST purity, pure-stdlib, and strict hygiene."""

    def test_cli_summary_export_ir_and_fuzz(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        script = PACK_DIR.joinpath("lean_p4i_invariants.py")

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
            self.assertEqual(payload["invariant_count"], 6)

        fuzz_proc = subprocess.run(
            [sys.executable, "-B", str(script), "--fuzz", "--trials", "1000", "--bug-trials", "50"],
            cwd=str(PACK_DIR),
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        self.assertEqual(fuzz_proc.returncode, 0, fuzz_proc.stderr)
        fuzz_out = json.loads(fuzz_proc.stdout)
        assert_no_floats(fuzz_out)
        self.assertEqual(fuzz_out["valid_lifecycle_fuzz"]["invariant_violations"], 0)
        self.assertEqual(fuzz_out["valid_lifecycle_fuzz"]["passed_trials"], 1_000)
        self.assertTrue(fuzz_out["intentional_bug_audit"]["all_6_of_6_caught"])

    def test_ast_exact_integer_zero_float_and_pure_stdlib(self) -> None:
        src_path = PACK_DIR.joinpath("lean_p4i_invariants.py")
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(src_path))

        stdlib = set(sys.stdlib_module_names) | {"__future__"}
        float_literals: list[int] = []
        true_divs: list[int] = []
        float_calls: list[int] = []
        eval_calls: list[int] = []
        non_stdlib: list[str] = []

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

        self.assertEqual(non_stdlib, [], f"Non-stdlib imports: {non_stdlib}")
        self.assertEqual(float_literals, [], f"Float literals at lines: {float_literals}")
        self.assertEqual(true_divs, [], f"True `/` divisions at lines: {true_divs}")
        self.assertEqual(float_calls, [], f"float() calls at lines: {float_calls}")
        self.assertEqual(eval_calls, [], f"eval/exec calls at lines: {eval_calls}")

    def test_pack_hygiene_zero_local_paths_secrets_and_pycache(self) -> None:
        local_path_patterns = (
            re.compile(r"[A-Za-z]:" + r"[\\/]+" + "Us" + "ers" + r"[\\/]", re.I),
            re.compile(r"/Us" + r"ers/[A-Za-z0-9._-]+/"),
            re.compile(r"/ho" + r"me/[A-Za-z0-9._-]+/"),
            re.compile(r"/mnt/[a-z]/Us" + r"ers/[A-Za-z0-9._-]+"),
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
            if path.is_file() and path.suffix.lower() in (".py", ".lean", ".md", ".json", ".txt"):
                txt = path.read_text(encoding="utf-8")
                for rx in local_path_patterns:
                    self.assertIsNone(rx.search(txt), f"Local path pattern matched in {path.name}")
                for rx in secret_patterns:
                    self.assertIsNone(rx.search(txt), f"Secret pattern matched in {path.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
