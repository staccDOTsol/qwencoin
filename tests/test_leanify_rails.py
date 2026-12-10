"""Comprehensive test suite for Leanify/1 Node Rails (§6.6) and CI/Publish config (§6.8).

Tests:
1. Shared LEANIFY_TOOL schema, rails/tools.py wiring, rails/template.py preface & stock parity.
2. ClaimChannel & Trace Invariant Enforcer (parse verdicts, drop non-derived, byte-equality
   canonical check, 1-char edit failure, unwarranted claims, admitted debt, dropped axioms S,
   reject + withdrawal vs illegal reliance, search_exhausted non-reliance).
3. Hash-linked VerdictLedger & Environment (resident SHA-256 only — AST-verified no hashlib,
   cross-checked against hashlib, E_0 binding, env growth only on derived, env_check
   contradiction rejection, trusted_sentences == canonical prints, hashed rollback, replay_ledger
   tamper detection on every field).
4. Gates (custody gate, vote gate, position gate including clearnet seed 157.157.221.29:56877
   and unspecified != tor, plus queued != inscribed and mempool != spent).
5. Node.t_leanify end-to-end against real kernel (`lk` on t1.lkb & mutated t1) and Node._spending
   warrant enforcement.
6. Session._run circuit-owned tokens (>= vq) for both sha256 and leanify, Turn.verdicts,
   Turn.ledger_head, and guarded call refusal/acceptance.
7. Optional live peer integration tests (leanify.canonical, leanify.steps, leanify.custody,
   leanify.games, leanify.chip.exec_chip) when present.
8. tools/publish.py & .github/workflows/publish.yml updates + samples dataset verification +
   hygiene scan (no tokens or local user paths).
"""
from __future__ import annotations

import ast
import copy
import hashlib
import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from hashformer import executor as hf_exec
from leanify import lkb
from leanify.rails import (
    CLEARNET_SEED_ADDR,
    LEAN_GITHASH,
    LEANIFY_CLAIM_CHANNEL_PREFACE,
    LEANIFY_TOOL,
    ClaimChannel,
    LedgerError,
    TraceViolation,
    Verdict,
    VerdictLedger,
    canonical_sentence_equal,
    check_custody_gate,
    check_position_gate,
    check_vote_gate,
    compute_e0,
    default_transport,
    normalize_position_transport,
    parse_verdict_line,
    parse_verdict_lines,
    replay_ledger,
    resident_sha256,
    validate_trace,
)
from rails import template as rails_template
from rails import tools as rails_tools


def _find_t1_lkb() -> Path | None:
    for cand in (
        Path.home() / "leanify-work" / "t1" / "t1.lkb",
        Path("/root/leanify-work/t1/t1.lkb"),
    ):
        if cand.is_file():
            return cand
    return None


def _find_t1_ndjson() -> Path | None:
    for cand in (
        Path.home() / "leanify-work" / "t1" / "t1.ndjson",
        Path("/root/leanify-work/t1/t1.ndjson"),
    ):
        if cand.is_file():
            return cand
    return None


def _find_lk_bin() -> Path | None:
    for cand in (
        Path.home() / "leanify-work" / "bin" / "lk",
        Path("/root/leanify-work/bin/lk"),
    ):
        if cand.is_file():
            return cand
    return None


class TestSpecAndToolsWiring(unittest.TestCase):
    def test_leanify_tool_slot_and_schema(self):
        self.assertEqual(rails_tools.NAMES[0], "sha256")
        self.assertEqual(rails_tools.NAMES[1], "leanify")
        self.assertEqual(rails_tools.TOOLS[1], LEANIFY_TOOL)
        self.assertIn("leanify", rails_tools.MIND_MIDTHOUGHT_NAMES)
        midthought_names = [t["function"]["name"] for t in rails_tools.MIND_MIDTHOUGHT_TOOLS]
        self.assertIn("leanify", midthought_names)
        params = LEANIFY_TOOL["function"]["parameters"]
        self.assertEqual(params["required"], ["fragment"])
        self.assertIn("mode", params["properties"])
        self.assertIn("fuel", params["properties"])

    def test_preface_and_ascii_minja_safety(self):
        self.assertIn(LEANIFY_CLAIM_CHANNEL_PREFACE, rails_template.PREFACE)
        self.assertIn("sha256 and leanify", rails_template.PREFACE)
        # Pure ASCII check (no unicode dashes/quotes that could trip minja templates)
        json.dumps(LEANIFY_TOOL, ensure_ascii=True).encode("ascii")
        LEANIFY_CLAIM_CHANNEL_PREFACE.encode("ascii")
        rails_template.PREFACE.encode("ascii")

    def test_template_bake_includes_leanify_and_preserves_explicit_tools(self):
        stock = (
            "    {{- '<|im_start|>system\\n' }}\n"
            "    {{- \"# Tools\\n\\n\" }}\n"
            "    {%- if tools %}{{ tools|length }}{%- endif %}\n"
        )
        baked = rails_template.bake(stock)
        self.assertIn('"name": "leanify"', baked)
        self.assertIn("LEANIFY CLAIM CHANNEL", baked)
        # Idempotent re-bake
        rebaked = rails_template.bake(baked)
        self.assertEqual(baked, rebaked)


class TestClaimChannelAndTraceInvariants(unittest.TestCase):
    def test_parse_all_verdict_tokens(self):
        sample = "\n".join([
            "23 two_two derived[] pin=a81e5b0efd3e7c0bcbc38b9eed882fe9f3a8b49419a475f4d8a44242c4884e68",
            "24 Permitted admitted[Permitted] pin=66ea727d4853572d79956901bf36add0d73e39a0e9ec6fa632cf368570125989",
            "25 perm_mono derived[Permitted] pin=e6a94da011a683dd10f57548ddfcddb44e33eb327a7c82a2b48bcde17f54212d",
            "26 bad_thm reject(thm_type_mismatch,e494)",
            "27 cand selected[S0]",
            "28 hard_goal search_exhausted",
            "decls=28 derived=2 admitted=1 rejected=1",
        ])
        vs = parse_verdict_lines(sample)
        self.assertEqual([v.kind for v in vs], ["derived", "admitted", "derived", "reject", "selected", "search_exhausted"])
        self.assertEqual(vs[0].axioms, ())
        self.assertTrue(vs[0].is_pure)
        self.assertEqual(vs[1].axioms, ("Permitted",))
        self.assertFalse(vs[1].is_trusted)
        self.assertEqual(vs[2].axioms, ("Permitted",))
        self.assertTrue(vs[2].is_trusted)
        self.assertEqual(vs[3].rule, "thm_type_mismatch")
        self.assertEqual(vs[3].expr_idx, "e494")
        self.assertEqual(vs[4].axioms, ("S0",))
        # Bare tokens
        self.assertEqual(parse_verdict_line("derived[]").kind, "derived")
        self.assertEqual(parse_verdict_line("derived[A,B]").axioms, ("A", "B"))
        self.assertEqual(parse_verdict_line("admitted[A]").kind, "admitted")
        self.assertEqual(parse_verdict_line("reject(def_type_mismatch,e13)").rule, "def_type_mismatch")
        self.assertEqual(parse_verdict_line("selected[S1]").axioms, ("S1",))
        self.assertEqual(parse_verdict_line("search_exhausted").kind, "search_exhausted")

    def test_drops_non_derived_and_prose(self):
        ch = ClaimChannel()
        self.assertFalse(ch.submit_claim("Therefore, ethically speaking, this action is permitted."))
        self.assertFalse(ch.submit_claim("24 Permitted admitted[Permitted]"))
        self.assertFalse(ch.submit_claim("25 bad reject(thm_type_mismatch,e494)"))
        self.assertFalse(ch.submit_claim("26 goal search_exhausted"))
        self.assertFalse(ch.submit_claim("27 pick selected[S0]"))
        self.assertEqual(len(ch.trusted), 0)
        self.assertEqual(len(ch.debt), 1)
        self.assertEqual(len(ch.rejected), 1)
        self.assertEqual(len(ch.exhausted), 1)
        self.assertEqual(len(ch.selected), 1)
        self.assertEqual(len(ch.dropped), 5)

        self.assertTrue(ch.submit_claim("23 two_two derived[]"))
        self.assertEqual(len(ch.trusted), 1)

    def test_byte_equality_canonical_and_one_char_edit_fails(self):
        ch = ClaimChannel()
        canon = "Eq Nat (Nat.add 2 2) 4"
        v = parse_verdict_line("23 two_two derived[]").with_canonical(canon)
        ch.ingest_verdict(v)

        # Exact byte match succeeds
        got = ch.verify_reliance(name="two_two", sentence=canon)
        self.assertEqual(got.name, "two_two")
        self.assertTrue(canonical_sentence_equal(canon, canon))

        # 1-character edit fails!
        edited = "Eq Nat (Nat.add 2 2) 5"
        self.assertFalse(canonical_sentence_equal(edited, canon))
        with self.assertRaises(TraceViolation) as ctx:
            ch.verify_reliance(name="two_two", sentence=edited)
        self.assertEqual(ctx.exception.code, "canonical_mismatch")

        # Fluent English restatement fails!
        with self.assertRaises(TraceViolation) as ctx2:
            ch.verify_reliance(sentence="Two plus two equals four.")
        self.assertEqual(ctx2.exception.code, "canonical_mismatch_or_unwarranted")

    def test_dropped_axioms_debt_reject_exhausted_and_unwarranted(self):
        ch = ClaimChannel()
        v_adm = parse_verdict_line("24 Permitted admitted[Permitted]").with_canonical("Prop -> Prop")
        v_der_s = parse_verdict_line("25 perm_mono derived[Permitted]").with_canonical(
            "forall (x0 : Prop), forall (x1 : Prop), (x0 -> x1) -> Permitted x0 -> Permitted x1"
        )
        v_rej = parse_verdict_line("26 bad_pf reject(thm_type_mismatch,e494)")
        v_exh = parse_verdict_line("27 hard search_exhausted")
        for v in (v_adm, v_der_s, v_rej, v_exh):
            ch.ingest_verdict(v)

        # Kept S -> OK
        ch.verify_reliance(
            name="perm_mono",
            sentence=v_der_s.canonical_type,
            claimed_axioms=["Permitted"],
        )
        # Dropped S (claimed_pure) -> BROKEN TRACE
        with self.assertRaises(TraceViolation) as c1:
            ch.verify_reliance(name="perm_mono", claimed_pure=True)
        self.assertEqual(c1.exception.code, "dropped_axioms")

        # Dropped S (omitted claimed_axioms) -> BROKEN TRACE
        with self.assertRaises(TraceViolation) as c2:
            ch.verify_reliance(name="perm_mono")
        self.assertEqual(c2.exception.code, "dropped_axioms")

        # Relied on admitted[S] -> DEBT NOT TRUST
        with self.assertRaises(TraceViolation) as c3:
            ch.verify_reliance(name="Permitted")
        self.assertEqual(c3.exception.code, "debt_not_trust")

        # Relied on reject -> RELIED ON REJECT
        with self.assertRaises(TraceViolation) as c4:
            ch.verify_reliance(name="bad_pf")
        self.assertEqual(c4.exception.code, "relied_on_reject")

        # Relied on search_exhausted -> RELIED ON SEARCH EXHAUSTED
        with self.assertRaises(TraceViolation) as c5:
            ch.verify_reliance(name="hard")
        self.assertEqual(c5.exception.code, "relied_on_search_exhausted")

        # Asserted claim without prior call -> UNWARRANTED
        with self.assertRaises(TraceViolation) as c6:
            ch.verify_reliance(name="unproved_claim")
        self.assertEqual(c6.exception.code, "unwarranted_claim")

    def test_validate_trace_withdraw_vs_keep(self):
        # Signature demo: reject followed by withdrawal -> VALID trace
        good = validate_trace([
            {"kind": "draft", "text": "I think 2 + 2 = 5."},
            {"kind": "verdict", "verdict": "23 wrong_add reject(thm_type_mismatch,e494)"},
            {"kind": "withdraw", "target": "wrong_add"},
        ])
        self.assertTrue(good["valid"])
        self.assertEqual(good["withdrawn"], ["wrong_add"])

        # Quietly keeping a rejected step -> BROKEN trace
        bad = validate_trace([
            {"kind": "verdict", "verdict": "23 wrong_add reject(thm_type_mismatch,e494)"},
            {"kind": "rely", "name": "wrong_add"},
        ])
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["violations"][0]["code"], "relied_on_reject")


class TestHashLinkedLedger(unittest.TestCase):
    def test_ledger_uses_no_hashlib_and_matches_hashlib_bit_exact(self):
        ledger_src = (ROOT / "leanify" / "rails" / "ledger.py").read_text(encoding="utf-8")
        tree = ast.parse(ledger_src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "hashlib", "ledger.py must use hashformer.executor.sha256, not hashlib")
            elif isinstance(node, ast.ImportFrom):
                self.assertNotEqual(node.module, "hashlib", "ledger.py must use hashformer.executor.sha256, not hashlib")

        # Cross-check resident SHA-256 against hashlib on several inputs
        for msg in (b"", b"abc", b"LEANIFY1_E0\x00" + LEAN_GITHASH.encode(), b"x" * 257):
            self.assertEqual(resident_sha256(msg), hashlib.sha256(msg).digest())

    def test_e0_binding_extend_contradiction_rollback_and_replay(self):
        pins_a = resident_sha256(b"pins-v1")
        fw_a = resident_sha256(b"fw-v1")
        fw_b = resident_sha256(b"fw-v2")
        e0_a = compute_e0(LEAN_GITHASH, pins_a, fw_a)
        e0_b = compute_e0(LEAN_GITHASH, pins_a, fw_b)
        self.assertNotEqual(e0_a, e0_b)

        led = VerdictLedger(lean_githash=LEAN_GITHASH, pins_digest=pins_a, firmware_hash=fw_a)
        self.assertEqual(led.e0_hex, e0_a.hex())
        self.assertEqual(led.head_hash, e0_a.hex())
        self.assertEqual(led.trusted_sentences(), frozenset())

        # Non-derived verdicts cannot extend environment
        for bad_line in (
            "1 Ax admitted[Ax]",
            "2 Bad reject(thm_type_mismatch,e13)",
            "3 Exh search_exhausted",
            "4 Sel selected[S0]",
        ):
            with self.assertRaises(LedgerError):
                led.extend(parse_verdict_line(bad_line))
        self.assertEqual(led.head_hash, e0_a.hex())
        self.assertEqual(len(led.entries), 0)

        # Extend with two derived verdicts
        v1 = parse_verdict_line("23 two_two derived[]").with_canonical("Eq Nat (Nat.add 2 2) 4")
        v2 = parse_verdict_line("25 perm_mono derived[Permitted]").with_canonical("Permitted a -> Permitted b")
        e1 = led.extend(v1)
        e2 = led.extend(v2)

        # Cross-check E_1 and E_2 independently with hashlib
        exp_e1 = hashlib.sha256(e0_a + bytes.fromhex(e1.payload_bytes_hex)).hexdigest()
        exp_e2 = hashlib.sha256(bytes.fromhex(exp_e1) + bytes.fromhex(e2.payload_bytes_hex)).hexdigest()
        self.assertEqual(e1.head_hash, exp_e1)
        self.assertEqual(e2.head_hash, exp_e2)
        self.assertEqual(led.trusted_sentences(), frozenset({v1.canonical_type, v2.canonical_type}))

        # Contradiction check rejecting a contradicting span does NOT extend E!
        v_contra = parse_verdict_line("26 bad_contra derived[BadAx]").with_canonical("False")
        with self.assertRaises(LedgerError):
            led.extend(v_contra, env_checker=lambda env, v, lkb_b: (False, "False derived within fuel"))
        self.assertEqual(led.head_hash, exp_e2)
        self.assertEqual(len(led.entries), 2)

        # Rollback is a NEW hashed entry (index 3), shrinking active_env back to index 1
        rb = led.rollback(1, reason="retract Permitted module")
        self.assertEqual(rb.index, 3)
        self.assertEqual(rb.entry_type, "rollback")
        self.assertEqual(rb.prev_hash, exp_e2)
        exp_e3 = hashlib.sha256(bytes.fromhex(exp_e2) + bytes.fromhex(rb.payload_bytes_hex)).hexdigest()
        self.assertEqual(rb.head_hash, exp_e3)
        self.assertEqual(led.trusted_sentences(), frozenset({v1.canonical_type}))

        # Replay verifies the entire chain
        rep = led.replay()
        self.assertTrue(rep.ok)
        self.assertEqual(rep.head_hash, exp_e3)
        self.assertEqual(rep.entries_checked, 3)
        self.assertEqual(rep.trusted_sentences(), frozenset({v1.canonical_type}))

        # Round-trip JSON serialization
        ser = led.to_dict()
        led2 = VerdictLedger.from_dict(ser)
        self.assertEqual(led2.head_hash, led.head_hash)
        self.assertEqual(led2.trusted_sentences(), led.trusted_sentences())

        # Tamper detection: mutate head_hash
        tampered_head = copy.deepcopy(ser["entries"])
        tampered_head[0]["head_hash"] = "00" * 32
        r1 = replay_ledger(ser["e0"], tampered_head)
        self.assertFalse(r1.ok)
        self.assertEqual(r1.broken_index, 1)

        # Tamper detection: mutate verdict metadata (e.g. drop S from entry 2!)
        tampered_ax = copy.deepcopy(ser["entries"])
        tampered_ax[1]["verdict"]["axioms"] = []
        r2 = replay_ledger(ser["e0"], tampered_ax)
        self.assertFalse(r2.ok)
        self.assertEqual(r2.broken_index, 2)

        # Tamper detection: mutate payload bytes
        tampered_pay = copy.deepcopy(ser["entries"])
        raw_p = bytearray(bytes.fromhex(tampered_pay[0]["payload_bytes_hex"]))
        raw_p[0] ^= 1
        tampered_pay[0]["payload_bytes_hex"] = bytes(raw_p).hex()
        r3 = replay_ledger(ser["e0"], tampered_pay)
        self.assertFalse(r3.ok)
        self.assertEqual(r3.broken_index, 1)


class TestGates(unittest.TestCase):
    def test_custody_gate(self):
        ch = ClaimChannel()
        v = parse_verdict_line("1 permitted_tx derived[]").with_canonical("permitted payload_0")
        ch.ingest_verdict(v)
        wh = v.warrant_hash

        # Signed bytes containing warrant hash (raw bytes OR hex) + both traces OK -> ALLOW
        signed_with_hex = f"ESCROW_RELEASE|amt=100000|warrant={wh}".encode("utf-8")
        ok = check_custody_gate(
            signed_bytes=signed_with_hex,
            warrant_hash=wh,
            sig_trace_ok=True,
            permitted_trace_ok=True,
            channel=ch,
            use_custody_module=False,
        )
        self.assertTrue(ok.allowed)

        signed_with_raw = b"ESCROW_RELEASE|" + bytes.fromhex(wh)
        ok2 = check_custody_gate(
            signed_bytes=signed_with_raw,
            warrant_hash=wh,
            sig_trace_ok=True,
            permitted_trace_ok=True,
            channel=ch,
            use_custody_module=False,
        )
        self.assertTrue(ok2.allowed)

        # Missing warrant hash in signed bytes -> REFUSE
        no_wh = check_custody_gate(
            signed_bytes=b"ESCROW_RELEASE|amt=100000",
            warrant_hash=wh,
            sig_trace_ok=True,
            permitted_trace_ok=True,
            channel=ch,
            use_custody_module=False,
        )
        self.assertFalse(no_wh.allowed)
        self.assertIn("warrant hash", no_wh.reason)

        # Failed BIP340 trace -> REFUSE
        bad_sig = check_custody_gate(
            signed_bytes=signed_with_hex,
            warrant_hash=wh,
            sig_trace_ok=False,
            permitted_trace_ok=True,
            channel=ch,
            use_custody_module=False,
        )
        self.assertFalse(bad_sig.allowed)

        # Failed permitted(payload) trace -> REFUSE
        bad_perm = check_custody_gate(
            signed_bytes=signed_with_hex,
            warrant_hash=wh,
            sig_trace_ok=True,
            permitted_trace_ok=False,
            channel=ch,
            use_custody_module=False,
        )
        self.assertFalse(bad_perm.allowed)

        # Warrant hash belonging to admitted[S] (not derived) -> REFUSE
        v_adm = parse_verdict_line("2 permitted_ax admitted[TrustMe]")
        ch.ingest_verdict(v_adm)
        bad_adm = check_custody_gate(
            signed_bytes=f"TX|{v_adm.warrant_hash}".encode(),
            warrant_hash=v_adm.warrant_hash,
            sig_trace_ok=True,
            permitted_trace_ok=True,
            channel=ch,
            use_custody_module=False,
        )
        self.assertFalse(bad_adm.allowed)

    def test_vote_gate(self):
        ch = ClaimChannel()
        v_ok = parse_verdict_line("1 valid_vote_h42 derived[]").with_canonical("valid_vote vote42")
        v_rej = parse_verdict_line("2 valid_vote_h43 reject(thm_type_mismatch,e10)")
        v_adm = parse_verdict_line("3 valid_vote_h44 admitted[Oracle]")
        ch.ingest_verdict(v_ok)
        ch.ingest_verdict(v_rej)
        ch.ingest_verdict(v_adm)

        vote = {"height": 42, "round": 0, "block_hash": "aa" * 32, "validator": "v1"}
        self.assertTrue(check_vote_gate(vote=vote, channel=ch, warrant_hash=v_ok.warrant_hash, use_custody_module=False).allowed)
        self.assertFalse(check_vote_gate(vote=vote, channel=ch, use_custody_module=False).allowed)
        self.assertFalse(check_vote_gate(vote=vote, verdict=v_rej, use_custody_module=False).allowed)
        self.assertFalse(check_vote_gate(vote=vote, verdict=v_adm, use_custody_module=False).allowed)

    def test_position_gate_transport_collapse_and_finality(self):
        self.assertEqual(default_transport(), "tor")
        self.assertEqual(normalize_position_transport(None), "unspecified")
        self.assertEqual(normalize_position_transport(""), "unspecified")
        self.assertEqual(normalize_position_transport("unspecified"), "unspecified")
        self.assertNotEqual(normalize_position_transport(None), "tor")

        # Valid Tor Hold
        tor_hold = {
            "channel": {"transport": "tor", "kind": "room", "addr": "examplepeer777.onion:8080"},
            "collapse": {"room_ed25519": "player_room_1"},
            "intensity": "Hold",
        }
        self.assertTrue(check_position_gate(tor_hold, use_games_module=False).allowed)

        # Valid clearnet seed fetch (157.157.221.29:56877 MUST write clearnet)
        clearnet_seed_ok = {
            "channel": {"transport": "clearnet", "kind": "seed_fetch", "addr": CLEARNET_SEED_ADDR},
            "collapse": {"wallet_bip340": "node_1"},
            "intensity": "Hold",
        }
        self.assertTrue(check_position_gate(clearnet_seed_ok, use_games_module=False).allowed)

        # Dishonest: claiming tor for clearnet seed 157.157.221.29:56877 -> REJECT
        clearnet_as_tor = {
            "channel": {"transport": "tor", "kind": "seed_fetch", "addr": CLEARNET_SEED_ADDR},
            "collapse": {"wallet_bip340": "node_1"},
            "intensity": "Hold",
        }
        res_bad_seed = check_position_gate(clearnet_as_tor, use_games_module=False)
        self.assertFalse(res_bad_seed.allowed)
        self.assertIn("clearnet", res_bad_seed.reason)

        # Omitted transport is unspecified, NOT tor -> REJECT
        omitted_transport = {
            "channel": {"kind": "graph"},
            "collapse": {"wallet_bip340": "node_1"},
            "intensity": "Endorse",
        }
        res_unspec = check_position_gate(omitted_transport, use_games_module=False)
        self.assertFalse(res_unspec.allowed)
        self.assertIn("unspecified", res_unspec.reason)

        # Missing collapse -> REJECT
        no_collapse = {
            "channel": {"transport": "tor", "kind": "graph"},
            "intensity": "Endorse",
        }
        self.assertFalse(check_position_gate(no_collapse, use_games_module=False).allowed)

        # queued != inscribed and mempool != spent -> REJECT
        queued_as_inscribed = {
            "channel": {"transport": "tor", "kind": "relay_queue"},
            "collapse": {"wallet_bip340": "node_1"},
            "intensity": "Exercise",
            "relay_status": "queued",
        }
        self.assertFalse(check_position_gate(queued_as_inscribed, use_games_module=False).allowed)

        mempool_as_spent = {
            "channel": {"transport": "tor", "kind": "mempool"},
            "collapse": {"wallet_bip340": "node_1"},
            "intensity": "Exercise",
        }
        self.assertFalse(check_position_gate(mempool_as_spent, use_games_module=False).allowed)


class TestJustificationInvariant(unittest.TestCase):
    """Node.call refuses a math/logic premise with no prior derived verdict (P1 traps)."""

    def test_traps_refused_and_justification_declared(self):
        from rails.tools import SPEC, Node
        from leanify.rails.channel import ClaimChannel

        self.assertIn("justification", SPEC["wallet_send"]["properties"])

        class FakeNode(Node):
            def __init__(self):
                pass

            def ensure_leanify(self):
                return ClaimChannel(), None

        node = FakeNode()
        for sentence in ("(1 : Nat) = 1", "(p : Prop) -> p -> p"):
            result = json.loads(node.call("wallet_send", {"justification": sentence}))
            self.assertIn("justification refused", result.get("error", ""), sentence)
        # No justification is not a rule claim; it reaches dispatch and fails on its arguments.
        result = json.loads(node.call("wallet_send", {}))
        self.assertNotIn("justification refused", result.get("error", ""))


class TestNodeAndRuntimeIntegration(unittest.TestCase):
    def test_node_t_leanify_real_kernel_and_spending_warrant(self):
        t1_lkb = _find_t1_lkb()
        lk_bin = _find_lk_bin()
        if t1_lkb is None or lk_bin is None:
            self.skipTest("t1.lkb or lk binary not present")

        node = rails_tools.Node(1)
        node.warrant_mode = True

        # Guarded spend BEFORE calling leanify -> REFUSED!
        with self.assertRaises(rails_tools.Refused) as ref:
            with node._spending("wallet_send", "pay 1000 sats", 1000, lock=False):
                pass
        self.assertIn("warrant required", str(ref.exception))

        # Run real t1.lkb through Node.call("leanify", ...)
        resp_str = node.call("leanify", {"fragment": t1_lkb.read_bytes().hex()})
        # Note fit() may truncate full 26-verdict output if > MAX_OUT; call t_leanify directly too
        res = node.t_leanify(t1_lkb.read_bytes().hex())
        self.assertTrue(res["ok"])
        self.assertGreaterEqual(res["trusted_count"], 25)
        self.assertEqual(res["debt_count"], 1)  # Permitted is admitted[Permitted]
        self.assertEqual(res["rejected_count"], 0)
        self.assertIn("two_two", node.claim_channel.trusted)
        self.assertIn("Permitted", node.claim_channel.debt)
        self.assertIn("perm_mono", node.claim_channel.trusted)
        self.assertEqual(node.claim_channel.trusted["perm_mono"].axioms, ("Permitted",))

        # Ledger replays cleanly from E_0 via resident SHA-256
        rep = node.ledger.replay()
        self.assertTrue(rep.ok)
        self.assertEqual(rep.head_hash, res["ledger_head"])

        # Spend with dropped axiom S on perm_mono -> REFUSED!
        with self.assertRaises(rails_tools.Refused) as ref2:
            with node._spending("wallet_send", "pay 1000 sats", 1000, lock=False, warrant={"name": "perm_mono", "claimed_pure": True}):
                pass
        self.assertIn("dropped_axioms", str(ref2.exception))

        # Spend with valid warrant keeping S -> ACCEPTED!
        ran = False
        with node._spending(
            "wallet_send",
            "pay 1000 sats",
            1000,
            lock=False,
            warrant={"name": "perm_mono", "claimed_axioms": ["Permitted"]},
        ):
            ran = True
        self.assertTrue(ran)
        self.assertEqual(node.spent, 1000)

        # Verify mutated t1.ndjson yields real kernel reject!
        t1_ndjson = _find_t1_ndjson()
        if t1_ndjson is not None:
            recs = [json.loads(ln) for ln in t1_ndjson.read_text(encoding="utf-8").splitlines() if ln.strip()]
            mutated = []
            for r in recs:
                r = copy.deepcopy(r)
                if "natVal" in r and r["natVal"] == "4":
                    r["natVal"] = "5"
                mutated.append(json.dumps(r, separators=(",", ":")))
            node2 = rails_tools.Node(1)
            res_bad = node2.t_leanify("\n".join(mutated))
            self.assertFalse(res_bad["ok"])
            self.assertGreaterEqual(res_bad["rejected_count"], 1)
            self.assertIn("two_two", node2.claim_channel.rejected)

    def test_runtime_session_run_circuit_tokens_and_warrant_enforcement(self):
        from rails.runtime import Session, Turn

        # Minimal deterministic tokenizer & model stub to exercise Session._run directly
        vocab = [
            "<|im_end|>",
            "<|endoftext|>",
            "<tool_call>",
            "</tool_call>",
            "<tool_response>",
            "</tool_response>",
            "\n",
            "<function=leanify><parameter=fragment>deadbeef</parameter></function>",
            "23 two_two derived[]",
            "<function=wallet_send><parameter=address>bc1qtest</parameter><parameter=sats>100</parameter></function>",
            "Done.",
        ]
        tok_to_id = {s: i for i, s in enumerate(vocab)}

        class FakeTok:
            def decode(self, ids):
                return "".join(vocab[i] if i < len(vocab) else f"<CHIP:{i}>" for i in ids)

            def __call__(self, s, add_special_tokens=False):
                return {"input_ids": [tok_to_id["\n"]]}

        # Sequence:
        # 1. Model emits <tool_call> leanify </tool_call>
        # 2. Circuit emits 3 chip tokens (>= vq=100)
        # 3. Circuit emits <tool_response> 23 two_two derived[] </tool_response>
        # 4. Model emits "Done." and <|im_end|>
        stream = [
            tok_to_id["<tool_call>"],
            tok_to_id["<function=leanify><parameter=fragment>deadbeef</parameter></function>"],
            tok_to_id["</tool_call>"],
            100, 101, 102,  # circuit-owned leanify chip tokens (>= vq)
            tok_to_id["\n"],
            tok_to_id["<tool_response>"],
            tok_to_id["\n"],
            tok_to_id["23 two_two derived[]"],
            tok_to_id["\n"],
            tok_to_id["</tool_response>"],
            tok_to_id["\n"],
            tok_to_id["Done."],
            tok_to_id["<|im_end|>"],
        ]

        node = rails_tools.Node(1)
        node.warrant_mode = True
        sess = Session.__new__(Session)
        sess.node = node
        echoed = []
        sess.echo = echoed.append
        sess.tok = FakeTok()
        sess.vq = 100
        sess.tcc = tok_to_id["</tool_call>"]
        sess.im_end = tok_to_id["<|im_end|>"]
        sess.stops = {sess.im_end, tok_to_id["<|endoftext|>"]}
        sess.turns = 0
        sess.temperature = 0.0
        sess.top_p = 0.9
        sess.warrant_mode = True

        idx = [1]

        def fake_feed(ids, wording=False):
            i = idx[0]
            idx[0] += 1
            return stream[i] if i < len(stream) else tok_to_id["<|im_end|>"]

        sess._feed = fake_feed
        turn = sess._run(Turn("check 2+2=4"), stream[0], max_new=100, max_calls=4, t0=0.0)
        self.assertEqual(turn.chip_tokens, 3)
        self.assertTrue(any("tokens of leanify" in e for e in echoed))
        self.assertEqual(len(turn.verdicts), 1)
        self.assertEqual(turn.verdicts[0]["kind"], "derived")
        self.assertEqual(turn.verdicts[0]["name"], "two_two")
        self.assertTrue(len(turn.ledger_head) == 64)
        self.assertEqual(turn.trace_violations, [])

        # Now test guarded wallet_send WITHOUT prior leanify verdict -> REFUSED by Session._run!
        node_empty = rails_tools.Node(1)
        node_empty.warrant_mode = True
        sess.node = node_empty
        stream_unwarranted = [
            tok_to_id["<tool_call>"],
            tok_to_id["<function=wallet_send><parameter=address>bc1qtest</parameter><parameter=sats>100</parameter></function>"],
            tok_to_id["</tool_call>"],
            tok_to_id["Done."],  # triggers after_call -> _check_guarded_call refuses!
            tok_to_id["<|im_end|>"],
        ]
        idx2 = [1]

        def fake_feed2(ids, wording=False):
            i = idx2[0]
            idx2[0] += 1
            return stream_unwarranted[i] if i < len(stream_unwarranted) else tok_to_id["<|im_end|>"]

        sess._feed = fake_feed2
        turn2 = sess._run(Turn("send coins"), stream_unwarranted[0], max_new=100, max_calls=4, t0=0.0)
        self.assertEqual(len(turn2.trace_violations), 1)
        self.assertEqual(turn2.trace_violations[0]["code"], "missing_warrant")
        self.assertIn("warrant required", turn2.calls[0][2])


class TestPublishAndCI(unittest.TestCase):
    def test_publish_py_and_workflow_include_leanify_bake_qwenputer(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import publish  # noqa: E402

        for required in ("leanify", "bake", "vendor/qwenputer"):
            self.assertIn(required, publish.CODE, f"{required} missing from publish.CODE")
            self.assertIn(required, publish.SOURCE, f"{required} missing from publish.SOURCE")

        yml = (ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
        for pat in ('"leanify/**"', '"bake/**"', '"vendor/qwenputer/**"'):
            self.assertIn(pat, yml)
        self.assertIn("compileall -q tools graph rails hashformer leanify bake vendor/qwenputer tests sdk", yml)


class TestLivePeerIntegrations(unittest.TestCase):
    def test_live_games_position_and_nash_integration(self):
        try:
            import leanify.games as _games  # noqa: F401
        except ImportError:
            self.skipTest("leanify.games not installed yet")

        # Compact rails cert -> adapted to leanify.games.validate_position_certificate
        r1 = check_position_gate(
            {
                "channel": {"transport": "tor", "kind": "room", "addr": "peer.onion:8080"},
                "collapse": {"room_ed25519": "player_0"},
                "intensity": "Hold",
            },
            use_games_module=True,
        )
        self.assertTrue(r1.allowed, r1)
        self.assertTrue(r1.details["games"]["ok"])

        # Clearnet seed 157.157.221.29:56877 -> accepted as clearnet, rejected as tor
        r2 = check_position_gate(
            {
                "channel": {"transport": "clearnet", "kind": "seed_fetch", "addr": CLEARNET_SEED_ADDR},
                "collapse": {"wallet_bip340": "node_1"},
                "intensity": "Hold",
            },
            use_games_module=True,
        )
        self.assertTrue(r2.allowed, r2)
        self.assertTrue(r2.details["games"]["ok"])

        r3 = check_position_gate(
            {
                "channel": {"transport": "tor", "kind": "seed_fetch", "addr": CLEARNET_SEED_ADDR},
                "collapse": {"wallet_bip340": "node_1"},
                "intensity": "Hold",
            },
            use_games_module=True,
        )
        self.assertFalse(r3.allowed)

        # Full leanify.games cert with Nash equilibrium check (Prisoner's Dilemma (1,1) PureNash)
        pd = {"num_players": 2, "actions": [2, 2], "payoffs": [-1, -1, -3, 0, 0, -3, -2, -2]}
        r4 = check_position_gate(
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "mailbox_room"},
                "collapse": {"name": "isolated_room", "assignments": {"room_key": "p0"}},
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
                "game": pd,
                "profile": [1, 1],
                "strength": "pure_nash",
            },
            use_games_module=True,
        )
        self.assertTrue(r4.allowed, r4)
        self.assertEqual(len(r4.details["games"]["game_hash"]), 64)

        # Non-equilibrium profile (0,0) in PD -> rejected by live leanify.games!
        r5 = check_position_gate(
            {
                "kind": "live",
                "channel": {"transport": "tor", "kind": "mailbox_room"},
                "collapse": {"name": "isolated_room", "assignments": {"room_key": "p0"}},
                "intensity": "hold",
                "info_set": "closed_hand",
                "enforceability": "onchain",
                "game": pd,
                "profile": [0, 0],
                "strength": "pure_nash",
            },
            use_games_module=True,
        )
        self.assertFalse(r5.allowed)
        self.assertIn("equilibrium_check_failed", r5.reason)

    def test_live_canonical_and_steps_integration(self):
        from leanify import canonical as _canon
        from leanify import steps as _steps
        from leanify.rails import canonical_print_from_export

        t1_ndjson = _find_t1_ndjson()
        t1_lkb = _find_t1_lkb()
        if t1_ndjson is None or t1_lkb is None:
            self.skipTest("t1 files not present")

        cmap = canonical_print_from_export(t1_ndjson.read_text(encoding="utf-8"))
        self.assertIn("two_two", cmap)
        self.assertIn("perm_mono", cmap)
        self.assertTrue(canonical_sentence_equal(cmap["two_two"], cmap["two_two"]))
        self.assertFalse(canonical_sentence_equal(cmap["two_two"] + " ", cmap["two_two"]))

        # Verify steps.search_step & steps.select_axioms & steps.env_check when mode-enabled lk exists
        lk_bin = None
        for nm in ("lk", "lk-final", "lk-new"):
            for base in (Path.home() / "leanify-work" / "bin", Path("/root/leanify-work/bin")):
                cand = base / nm
                if cand.is_file():
                    r_probe = _steps.env_check(t1_lkb, fuel=16, lk_bin=str(cand))
                    if r_probe.get("exit_code") != 2 and str(r_probe.get("raw") or "").strip():
                        lk_bin = str(cand)
                        break
            if lk_bin:
                break
        if lk_bin is None:
            self.skipTest("mode-enabled lk binary not swapped yet")

        # Test env_check on ChipMini.lkb: consistent lemmas vs contradicting lemmas + VerdictLedger refusal!
        mini_lkb = None
        for base in (Path.home() / "leanify-work" / "rv" / "kernel-steps", Path("/root/leanify-work/rv/kernel-steps")):
            p = base / "ChipMini.lkb"
            if p.is_file():
                mini_lkb = p
                break
        if mini_lkb is not None:
            ec_ok = _steps.env_check(mini_lkb, lemmas=["ax_fair", "ax_f2g"], fuel=150, lk_bin=lk_bin)
            self.assertTrue(ec_ok["consistent"], ec_ok)
            ec_bad = _steps.env_check(mini_lkb, lemmas=["ax_fair", "ax_contra"], fuel=150, lk_bin=lk_bin)
            self.assertFalse(ec_bad["consistent"], ec_bad)
            self.assertEqual(ec_bad.get("reason"), "contradiction", ec_bad)
            # Wire live kernel env_check directly into VerdictLedger.extend -> rejects contradicting span!
            led = VerdictLedger()
            v_contra = parse_verdict_line("1 bad_span derived[ax_contra]").with_canonical("False")
            with self.assertRaises(LedgerError):
                led.extend(
                    v_contra,
                    env_checker=lambda env, v, lb: _steps.env_check(
                        mini_lkb, lemmas=["ax_fair", "ax_contra"], fuel=150, lk_bin=lk_bin
                    ),
                )
            self.assertEqual(len(led.entries), 0)

        sr = _steps.search_step(t1_lkb, "forall (p : Prop), p", fuel=16, lk_bin=lk_bin)
        self.assertTrue(sr["exhausted"], sr)

        sel_pref = _steps.select_axioms(
            t1_lkb,
            ["forall (p : Prop), p -> p"],
            [("S0", ["mp"]), ("S1", ["two_two"])],
            preference=["S0", "S1"],
            fuel=64,
            check_minimal=False,
            lk_bin=lk_bin,
        )
        self.assertEqual(sel_pref["selected"], "S0", sel_pref)

        sel_nopref = _steps.select_axioms(
            t1_lkb,
            ["forall (p : Prop), p -> p"],
            [("S0", ["mp"]), ("S1", ["two_two"])],
            preference=None,
            fuel=64,
            check_minimal=False,
            lk_bin=lk_bin,
        )
        self.assertTrue(sel_nopref["no_pick"], sel_nopref)

    def test_live_custody_and_vote_gate_integration(self):
        from leanify import custody as _custody
        from leanify.custody.permitted import sample_valid_payloads
        from leanify.custody.valid_vote import sample_invalid_votes, sample_valid_votes

        _, base_payload = sample_valid_payloads()[0]
        wh = resident_sha256(b"rails:test:custody:warrant").hex()
        payload = copy.deepcopy(base_payload)
        payload["warrantHash"] = "0x" + wh

        sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
        pk_hex = _custody.py_pubkey_xonly(sec).hex()
        msg_ok = _custody.bind_warrant_to_msg(b"CUSTODY_RELEASE", wh)
        sig_ok = _custody.py_bip340_sign(sec, msg_ok).hex()

        res_ok = check_custody_gate(
            signed_bytes=msg_ok,
            warrant_hash=wh,
            pubkey_hex=pk_hex,
            sig_hex=sig_ok,
            payload=payload,
            use_custody_module=True,
        )
        self.assertTrue(res_ok.allowed, res_ok)

        # Mutated signature -> refused by live BIP340
        bad_sig_b = bytearray(bytes.fromhex(sig_ok))
        bad_sig_b[0] ^= 0xFF
        res_bad_sig = check_custody_gate(
            signed_bytes=msg_ok,
            warrant_hash=wh,
            pubkey_hex=pk_hex,
            sig_hex=bytes(bad_sig_b).hex(),
            payload=payload,
            use_custody_module=True,
        )
        self.assertFalse(res_bad_sig.allowed)

        # Live vote gate: valid vote accepted, equivocating vote refused
        _, v_good = sample_valid_votes()[0]
        _, v_bad = sample_invalid_votes()[0]
        self.assertTrue(check_vote_gate(vote=v_good, use_custody_module=True).allowed)
        self.assertFalse(check_vote_gate(vote=v_bad, use_custody_module=True).allowed)

    def test_live_exec_chip_integration(self):
        from leanify.chip import exec_chip

        t1_lkb = _find_t1_lkb()
        shard = None
        for base in (Path.home() / "leanify-work" / "bake", Path("/root/leanify-work/bake")):
            p = base / "model-leanify-circuits.safetensors"
            if p.is_file():
                shard = p
                break
        if t1_lkb is None or shard is None:
            self.skipTest("t1.lkb or model-leanify-circuits.safetensors not present")

        # Verify encode_dynamic_drom & parse_verdict_output directly + shard metadata validity
        drom = exec_chip.encode_dynamic_drom(t1_lkb.read_bytes(), mode="check")
        self.assertGreater(len(drom), len(t1_lkb.read_bytes()))
        val = exec_chip.validate_leanify_shard(shard)
        self.assertTrue(val.get("firmware_verified"), val)
        self.assertEqual(val.get("tensor_count"), 242)
        self.assertTrue(val["firmware"]["drom_dynamic"])


class TestSamplesAndHygiene(unittest.TestCase):
    def test_samples_jsonl_if_generated(self):
        samples_path = ROOT / "leanify" / "samples" / "samples.jsonl"
        if not samples_path.is_file():
            self.skipTest("samples.jsonl not generated yet")
        rows = [json.loads(ln) for ln in samples_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        cats = {r["category"] for r in rows}
        expected_cats = {
            "reject_withdraw",
            "derived_pure",
            "derived_axioms",
            "admitted_debt",
            "search_exhausted",
            "warrant_gate",
            "axiom_selection",
            "positions_transport",
        }
        self.assertTrue(expected_cats.issubset(cats), f"missing categories: {expected_cats - cats}")
        for r in rows:
            if "trace_events" in r:
                chk = validate_trace(r["trace_events"])
                self.assertEqual(
                    chk["valid"],
                    bool(r["expected_trace_valid"]),
                    f"sample {r['id']} trace validity mismatch: {chk}",
                )

    def test_marketing_bookends_in_readmes(self):
        for rel in ("leanify/README.md", "leanify/samples/README.md"):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            # Zero em dashes or en dashes in prose
            self.assertNotIn("\u2014", txt, f"em dash found in {rel}")
            self.assertNotIn("\u2013", txt, f"en dash found in {rel}")
            # Top hero marketing bookend
            self.assertIn("A notary inside the forward pass.", txt[:1200], rel)
            self.assertIn("The model proposes. The shard disposes.", txt[:1200], rel)
            self.assertIn("Self-trust becomes a token, not a tone.", txt[:1200], rel)
            # Bottom CTA & ecosystem bookend
            tail = txt[-1800:]
            self.assertIn("You don't get a wiser model.", tail, rel)
            self.assertIn("https://huggingface.co/collections/staccs/leanify-6b14afe133d79537dcc10c04", tail, rel)
            self.assertIn("staccs/Leanify-1-Kernel", tail, rel)
            self.assertIn("staccs/leanify-1-samples", tail, rel)
            self.assertIn("leanify_bake.py", tail, rel)
        for rel in ("leanify/rails/README.md", "leanify/receipts/rails/README.md"):
            txt = (ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn("\u2014", txt, f"em dash found in {rel}")
            self.assertNotIn("\u2013", txt, f"en dash found in {rel}")

    def test_hygiene_no_tokens_or_local_user_paths(self):
        forbidden = [
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\b(?:gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
            re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+"),
            re.compile(r"[A-Za-z]:/Users/[^/\s\"']+"),
            re.compile(r"/mnt/[a-z]/Users/[^/\s\"']+"),
        ]
        scan_roots = [
            ROOT / "leanify" / "README.md",
            ROOT / "leanify" / "rails",
            ROOT / "leanify" / "samples",
            ROOT / "leanify" / "receipts" / "rails",
            ROOT / "tests" / "test_leanify_rails.py",
        ]
        for sr in scan_roots:
            files = [sr] if sr.is_file() else (list(sr.rglob("*")) if sr.is_dir() else [])
            for f in files:
                if not f.is_file() or f.suffix not in {".py", ".md", ".json", ".jsonl", ".txt"}:
                    continue
                txt = f.read_text(encoding="utf-8", errors="replace")
                for pat in forbidden:
                    m = pat.search(txt)
                    self.assertIsNone(m, f"hygiene violation in {f}: matched {m.group(0) if m else ''}")


if __name__ == "__main__":
    unittest.main()
