"""Comprehensive test suite for `spec/07`: Amendment Linting, 4-Tier Provenance, and Audit Receipts."""
from __future__ import annotations

import ast
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from leanify.lint import (  # noqa: E402
    FAULT_CLASS_BY_KIND,
    PROVENANCE_TIERS,
    AmendmentOp,
    AuditReceipt,
    Corpus,
    CorpusNode,
    CrossRef,
    FaultKind,
    FaultStrength,
    LintFinding,
    ProvenanceTier,
    RuleCard,
    RuleKind,
    build_hr930_fixture,
    build_qwencoin_amendment_fixture,
    enters_claim_channel,
    lint_amendment,
    lint_corpus,
    lint_lkb_records,
    lint_qwencoin_stack,
    verify_lean_lint_module,
)
from leanify.rails import (  # noqa: E402
    CLEARNET_SEED_ADDR,
    KNOWN_CLEARNET_SEEDS,
    PUBLIC_CLEARNET_SEED,
    ClaimChannel,
    LedgerError,
    TraceViolation,
    VerdictLedger,
    check_custody_gate,
    check_position_gate,
    check_vote_gate,
    parse_verdict_line,
    validate_trace,
)
from qwencoin_runner import cli as qcli  # noqa: E402
from rails import tools as rails_tools  # noqa: E402


class TestProvenanceNonEscalation(unittest.TestCase):
    def test_only_proved_in_lean_enters_claim_channel(self):
        self.assertTrue(enters_claim_channel(ProvenanceTier.PROVED_IN_LEAN))
        self.assertFalse(enters_claim_channel(ProvenanceTier.OFFICIAL_RECORD))
        self.assertFalse(enters_claim_channel(ProvenanceTier.MECHANICAL_CHECK))
        self.assertFalse(enters_claim_channel(ProvenanceTier.DUAL_READING))

    def test_claim_channel_segregates_non_proved_findings(self):
        ch = ClaimChannel()
        base, orig_ops, _ = build_hr930_fixture()
        rep = lint_amendment(base, orig_ops, current_epoch=2025)
        mech = next(f for f in rep.findings if f.provenance == ProvenanceTier.MECHANICAL_CHECK)
        dual = next(f for f in rep.findings if f.provenance == ProvenanceTier.DUAL_READING)
        off = {
            "kind": FaultKind.SPENT,
            "site": "SEEDS",
            "provenance": ProvenanceTier.OFFICIAL_RECORD,
            "strength": FaultStrength.SLIP,
        }

        self.assertFalse(ch.submit_claim(mech))
        self.assertFalse(ch.submit_claim(dual))
        self.assertFalse(ch.submit_claim(off))
        self.assertEqual(len(ch.trusted), 0)
        self.assertEqual(ch.trusted_sentences(), frozenset())
        self.assertEqual(len(ch.mechanical_findings), 1)
        self.assertEqual(len(ch.dual_readings), 1)
        self.assertEqual(len(ch.official_records), 1)
        self.assertEqual(len(ch.dropped), 3)

        # Kernel Verdict(kind="derived") enters trusted and carries proved_in_lean provenance
        v = parse_verdict_line("1 ok_thm derived[]").with_canonical("Eq Nat 2 2")
        self.assertEqual(v.provenance, ProvenanceTier.PROVED_IN_LEAN)
        self.assertTrue(ch.submit_claim(v))
        self.assertEqual(ch.trusted_sentences(), frozenset({"Eq Nat 2 2"}))

        # admitted[S] has None provenance and never enters trusted
        v_adm = parse_verdict_line("2 ax admitted[Ax]")
        self.assertIsNone(v_adm.provenance)
        self.assertFalse(ch.submit_claim(v_adm))

        # record_non_trust_finding rejects proved_in_lean bypass attempts
        with self.assertRaises(TraceViolation):
            ch.record_non_trust_finding({"provenance": ProvenanceTier.PROVED_IN_LEAN, "kind": "dangling_ref"})


class TestAmendmentFixtures(unittest.TestCase):
    def test_hr930_original_vs_revised(self):
        base, orig_ops, rev_ops = build_hr930_fixture()
        self.assertTrue(lint_corpus(base, current_epoch=2025).clean)

        rep_orig = lint_amendment(base, orig_ops, current_epoch=2025)
        self.assertFalse(rep_orig.ok)
        kinds = {f.kind for f in rep_orig.findings}
        self.assertIn(FaultKind.DANGLING_REF, kinds)
        self.assertIn(FaultKind.MISSING_WORD, kinds)
        self.assertIn(FaultKind.WRONG_LEVEL_WORD, kinds)
        self.assertIn(FaultKind.WRONG_REFERENCE, kinds)
        self.assertIn(FaultKind.DUPLICATE_DESIGNATION, kinds)
        self.assertIn(FaultKind.CONFLICTING_RULES, kinds)

        # The 2029 phase-out / repeal overlap is tagged dual_reading, not proved_in_lean
        clash = next(f for f in rep_orig.findings if f.kind == FaultKind.CONFLICTING_RULES)
        self.assertEqual(clash.provenance, ProvenanceTier.DUAL_READING)
        self.assertFalse(clash.to_dict()["enters_claim_channel"])

        # Every finding carries a complete hand-replayable AuditReceipt
        for f in rep_orig.findings:
            r = f.receipt.to_dict()
            for req in ("rule_applied", "site", "proposed_excerpt", "official_target", "what_changed", "plain_explanation", "how_to_challenge"):
                self.assertTrue(bool(r[req]), f"missing {req} on {f.kind}")

        rep_rev = lint_amendment(base, rev_ops, current_epoch=2025)
        self.assertTrue(rep_rev.clean, rep_rev.to_dict())
        self.assertEqual(rep_rev.findings, [])

    def test_qwencoin_protocol_amendment_broken_vs_fixed(self):
        base, broken_ops, fixed_ops = build_qwencoin_amendment_fixture()
        self.assertTrue(lint_corpus(base, current_epoch=100).clean)

        rep_bad = lint_amendment(base, broken_ops, current_epoch=100)
        kinds = {f.kind for f in rep_bad.findings}
        self.assertEqual(
            kinds,
            {
                FaultKind.WRONG_REFERENCE,
                FaultKind.DESIGNATION_GAP,
                FaultKind.CONFLICTING_RULES,
                FaultKind.PAST_AT_ENACTMENT,
            },
        )
        rep_ok = lint_amendment(base, fixed_ops, current_epoch=100)
        self.assertTrue(rep_ok.clean, rep_ok.to_dict())

    def test_semantic_structural_temporal_and_text_faults(self):
        corpus = Corpus(
            name="edge_cases",
            nodes=[
                CorpusNode(
                    id="sec_self",
                    title="Self",
                    text="This section applies to the the fee.",
                    refs=[
                        CrossRef("sec_self:1", "this section", "sec_self", "self"),
                        CrossRef("sec_self:2", "such paragraph", "sec_missing", "x", antecedent_present=False),
                        CrossRef("sec_self:3", "old seed", "sec_spent", "legacy"),
                    ],
                ),
                CorpusNode(id="sec_spent", title="Spent", concept="legacy", active=True, spent=True),
            ],
            rules=[
                RuleCard("fig_a", RuleKind.DUTY, "dummy", "38.0 mm (1.50 in)", subject="chest_deflection", modality="figure", value=1.50, unit="in"),
                RuleCard("fig_b", RuleKind.DUTY, "dummy", "38.0 mm (1.46 in)", subject="chest_deflection", modality="figure", value=1.46, unit="in"),
                RuleCard("def_a1", RuleKind.DEFINITION, "scope1", "A means X", term="A", definition_text="X", depends_on=["B"]),
                RuleCard("def_b", RuleKind.DEFINITION, "scope1", "B means A", term="B", definition_text="A", depends_on=["A"]),
                RuleCard("def_a2", RuleKind.DEFINITION, "scope1", "A means Y", term="A", definition_text="Y"),
                RuleCard("vac_1", RuleKind.PERMISSION, "scope1", "min 10 max 5", subject="s", guard_min=10, guard_max=5),
            ],
        )
        rep = lint_corpus(corpus, current_epoch=2026)
        kinds = {f.kind for f in rep.findings}
        self.assertIn(FaultKind.EXTRA_WORD, kinds)
        self.assertIn(FaultKind.SELF_REFERENCE, kinds)
        self.assertIn(FaultKind.NO_ANTECEDENT, kinds)
        self.assertIn(FaultKind.SPENT, kinds)
        self.assertIn(FaultKind.CONFLICTING_FIGURES, kinds)
        self.assertIn(FaultKind.CIRCULAR_DEFINITION, kinds)
        self.assertIn(FaultKind.CONFLICTING_DEFINITIONS, kinds)
        self.assertIn(FaultKind.VACUOUS_CONDITION, kinds)

        # Conflicting figure conversion is classified as a slip, circular def is strong
        fig_f = next(f for f in rep.findings if f.kind == FaultKind.CONFLICTING_FIGURES)
        self.assertEqual(fig_f.strength, FaultStrength.SLIP)
        cyc_f = next(f for f in rep.findings if f.kind == FaultKind.CIRCULAR_DEFINITION)
        self.assertEqual(cyc_f.strength, FaultStrength.STRONG)


class TestRailsAuditReceiptsAndRollbackLint(unittest.TestCase):
    def test_ledger_shadowing_and_rollback_impact_lint(self):
        led = VerdictLedger()
        v1 = parse_verdict_line("1 two_two derived[]").with_canonical("Eq Nat (Nat.add 2 2) 4")
        v2 = parse_verdict_line("2 perm_mono derived[Permitted]").with_canonical("Permitted a -> Permitted b")
        led.extend(v1)
        led.extend(v2)

        # Silent shadowing of active declaration with different canonical_type caught by lint_extension & strict_lint
        v_shadow = parse_verdict_line("3 two_two derived[]").with_canonical("Eq Nat (Nat.add 2 2) 5")
        ext_findings = led.lint_extension(v_shadow)
        self.assertEqual(len(ext_findings), 1)
        self.assertEqual(ext_findings[0]["kind"], FaultKind.CONFLICTING_DEFINITIONS)
        with self.assertRaises(LedgerError):
            led.extend(v_shadow, strict_lint=True)
        self.assertTrue(bool(led.rejected_extensions[-1]["audit_receipt"]["how_to_challenge"]))

        # Pre-enactment rollback impact check flags dangling external references before mutating ledger
        rb_preview = led.lint_rollback(
            1,
            external_refs=[
                {"site": "escrow_policy:rule_2", "target_name": "perm_mono"},
                {"site": "math_check:rule_1", "target_name": "two_two"},
            ],
        )
        self.assertFalse(rb_preview["ok"])
        self.assertEqual(rb_preview["retracted_names"], ["perm_mono"])
        self.assertEqual(len(rb_preview["findings"]), 1)
        self.assertEqual(rb_preview["findings"][0]["site"], "escrow_policy:rule_2")
        self.assertEqual(len(led.entries), 2)  # lint_rollback did not mutate ledger!

    def test_trace_and_gate_refusals_emit_audit_receipts_and_active_clearnet_seed(self):
        bad_trace = validate_trace([
            {"kind": "verdict", "verdict": "23 wrong_add reject(thm_type_mismatch,e494)"},
            {"kind": "rely", "name": "wrong_add"},
        ])
        self.assertFalse(bad_trace["valid"])
        rcpt = bad_trace["violations"][0]["audit_receipt"]
        self.assertEqual(rcpt["rule_applied"], "spec/00:reject_not_premise")
        self.assertTrue(bool(rcpt["how_to_challenge"]))

        # Both active seed 157.157.221.30:21561 and legacy 157.157.221.29:56877 enforce transport=clearnet
        self.assertIn(PUBLIC_CLEARNET_SEED, KNOWN_CLEARNET_SEEDS)
        self.assertIn(CLEARNET_SEED_ADDR, KNOWN_CLEARNET_SEEDS)
        for seed in KNOWN_CLEARNET_SEEDS:
            bad_pos = check_position_gate(
                {
                    "channel": {"transport": "tor", "kind": "seed_fetch", "addr": seed},
                    "collapse": {"wallet_bip340": "node_1"},
                    "intensity": "Hold",
                },
                use_games_module=False,
            )
            self.assertFalse(bad_pos.allowed)
            self.assertIsNotNone(bad_pos.audit_receipt)
            self.assertEqual(bad_pos.audit_receipt["rule_applied"], "spec/06:clearnet_move_stamps_clearnet")
            self.assertIn("audit_receipt", bad_pos.to_dict())

        bad_custody = check_custody_gate(
            signed_bytes=b"NO_WARRANT",
            warrant_hash="aa" * 32,
            sig_trace_ok=True,
            permitted_trace_ok=True,
            use_custody_module=False,
        )
        self.assertFalse(bad_custody.allowed)
        self.assertEqual(bad_custody.audit_receipt["rule_applied"], "spec/02:warrant_hash_bound_in_signed_bytes")

        bad_vote = check_vote_gate(vote={"height": 1}, use_custody_module=False)
        self.assertFalse(bad_vote.allowed)
        self.assertEqual(bad_vote.audit_receipt["rule_applied"], "spec/02:valid_vote_derived")

    def test_node_t_leanify_lint_mode_and_lkb_records(self):
        ndjson = "\n".join([
            json.dumps({"in": {"id": 1, "str": {"pre": 0, "str": "Foo"}}}),
            json.dumps({"axiom": {"name": 1, "type": 0, "levelParams": []}}),
            json.dumps({"axiom": {"name": 1, "type": 0, "levelParams": []}}),
            json.dumps({"expr": {"const": {"name": 999, "us": []}}}),
        ])
        node = rails_tools.Node(1)
        res = node.t_leanify(ndjson, mode="lint")
        self.assertFalse(res["ok"])
        self.assertFalse(res["enters_claim_channel"])
        self.assertEqual(res["trusted_count"], 0)
        self.assertEqual(res["mechanical_findings_count"], 2)
        kinds = {f["kind"] for f in res["report"]["findings"]}
        self.assertEqual(kinds, {FaultKind.DUPLICATE_DESIGNATION, FaultKind.DANGLING_REF})


class TestLiveRepoSelfLintLeanAndCli(unittest.TestCase):
    def test_lint_engine_uses_no_hashlib(self):
        src = (ROOT / "leanify" / "lint" / "engine.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    self.assertNotEqual(a.name, "hashlib")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "hashlib")

    def test_live_qwencoin_stack_self_lint_is_clean(self):
        rep = lint_qwencoin_stack(ROOT)
        self.assertTrue(rep.ok, json.dumps(rep.to_dict(), indent=2))
        self.assertEqual(rep.strong_count, 0, json.dumps(rep.to_dict(), indent=2))

    def test_lean4_amendment_lint_and_channels_compile_clean_zero_sorry(self):
        res = verify_lean_lint_module()
        if not res.get("available"):
            self.skipTest("lean binary not installed on host")
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["provenance"], ProvenanceTier.PROVED_IN_LEAN)

        # Verify #print axioms shows zero sorryAx / zero native_decide (ofReduceBool)
        src = (ROOT / "leanify" / "lint" / "AmendmentLint.lean").read_text(encoding="utf-8")
        probe = src + (
            "\n#print axioms Leanify.Lint.entersClaimChannel_iff_proved\n"
            "#print axioms Leanify.Lint.hr930_original_has_expected_fault_kinds\n"
            "#print axioms Leanify.Lint.hr930_revised_clean\n"
            "#print axioms Leanify.Lint.qwencoin_broken_amendment_caught\n"
            "#print axioms Leanify.Lint.qwencoin_fixed_amendment_clean\n"
        )
        with tempfile.NamedTemporaryFile("w", suffix=".lean", delete=False) as tf:
            tf.write(probe)
            tp = Path(tf.name)
        try:
            proc = subprocess.run(["lean", str(tp)], capture_output=True, text=True, timeout=60)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertNotIn("sorryAx", proc.stdout)
            self.assertNotIn("ofReduceBool", proc.stdout)
        finally:
            tp.unlink(missing_ok=True)

        # Also verify Channels.lean (with activeClearnetSeed) compiles cleanly against Sha256.olean + Core.olean
        import os

        with tempfile.TemporaryDirectory() as td:
            td_p = Path(td)
            games_dir = ROOT / "leanify" / "games"
            env = dict(os.environ)
            env["LEAN_PATH"] = f"{td_p}:{env.get('LEAN_PATH', '')}".rstrip(":")
            for dep in ("Sha256", "Core"):
                p_dep = subprocess.run(
                    ["lean", "-o", str(td_p / f"{dep}.olean"), str(games_dir / f"{dep}.lean")],
                    capture_output=True,
                    text=True,
                    env=env,
                    timeout=60,
                )
                self.assertEqual(p_dep.returncode, 0, p_dep.stdout + p_dep.stderr)
            p_ch = subprocess.run(
                ["lean", str(games_dir / "Channels.lean")],
                capture_output=True,
                text=True,
                env=env,
                timeout=60,
            )
            self.assertEqual(p_ch.returncode, 0, p_ch.stdout + p_ch.stderr)

    def test_qwencoin_lint_cli(self):
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc_repo = qcli.main(["lint", "--json"])
            rc_hr = qcli.main(["lint", "--demo-hr930", "--json"])
            rc_qw = qcli.main(["lint", "--demo-qwencoin", "--json"])
        self.assertEqual(rc_repo, 0)
        self.assertEqual(rc_hr, 0)
        self.assertEqual(rc_qw, 0)

        # Custom amendment JSON file via --amendment
        bundle = {
            "current_epoch": 2026,
            "corpus": {
                "name": "cli_test",
                "nodes": [
                    {"id": "a", "title": "A", "concept": "foo", "refs": [{"from_site": "a->b", "quoted_text": "sec b", "target_id": "b", "intended_concept": "bar"}]},
                    {"id": "b", "title": "B", "concept": "bar"},
                ],
                "rules": [],
            },
            "ops": [{"op": "delete_node", "site": "del_b", "target_id": "b"}],
        }
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
            json.dump(bundle, tf)
            p = Path(tf.name)
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                rc_bad = qcli.main(["lint", "--amendment", str(p), "--json"])
            self.assertEqual(rc_bad, 1)
        finally:
            p.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
