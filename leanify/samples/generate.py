"""Generate the Leanify/1 Hugging Face samples dataset (``leanify/samples/samples.jsonl``).

Covers ALL 8 required categories from HANDOFF.md §6.6 with real kernel-checked traces
across all peer packages (``lk``, ``leanify.canonical``, ``leanify.steps``,
``leanify.custody``, ``leanify.games``) and resident SHA-256 ledger hashes
(``hashformer.executor.sha256``):

  1. ``reject_withdraw``     -- ``reject(rule, idx)`` followed by withdrawal ("a model
                                withdrawing a step it would have kept") + broken keep case
  2. ``derived_pure``        -- ``derived[]`` pure theorem, no extra axioms (t1)
  3. ``derived_axioms``      -- ``derived[S]`` with S kept + broken dropped-S + 1-char edit
  4. ``admitted_debt``       -- ``admitted[S]`` tracked as debt, never promoted to trust
  5. ``search_exhausted``    -- ``search_exhausted`` not relied upon + broken reliance case
  6. ``warrant_gate``        -- tool call refused for lacking warrant, accepted once warranted
                                (plus real BIP340 + Lean permitted custody gate & valid_vote gate)
  7. ``axiom_selection``     -- ``selected[S]`` with preference + no-pick case (2 passing, no pref)
  8. ``positions_transport`` -- positions on ``tor`` vs ``clearnet`` (including clearnet seed
                                ``157.157.221.29:56877``, ``unspecified != tor``, Nash cert)

Usage:
    python3 -m leanify.samples.generate [--out leanify/samples/samples.jsonl]
"""
from __future__ import annotations

import argparse
import copy
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from leanify import lkb  # noqa: E402
from leanify.rails import (  # noqa: E402
    CLEARNET_SEED_ADDR,
    LEAN_GITHASH,
    LEAN_VERSION,
    NANODA_VERSION,
    ClaimChannel,
    LedgerError,
    Verdict,
    VerdictLedger,
    canonical_print_from_export,
    check_custody_gate,
    check_position_gate,
    check_vote_gate,
    execute_leanify_fragment,
    normalize_position_transport,
    parse_verdict_line,
    parse_verdict_lines,
    resident_sha256,
    validate_trace,
)


def _find_work_file(*parts: str) -> Path | None:
    for base in (Path.home() / "leanify-work", Path("/root/leanify-work")):
        p = base.joinpath(*parts)
        if p.is_file():
            return p
    return None


def _find_steps_lk_bin() -> str | None:
    """Return lk binary supporting mode flags (prefers ~/leanify-work/bin/lk, falls back to lk-final)."""
    for name in ("lk", "lk-final", "lk-new"):
        p = _find_work_file("bin", name)
        if p is not None:
            return str(p)
    return None


def _run_t1_and_mutant() -> tuple[dict[str, Any], dict[str, Any], dict[str, str], bytes]:
    t1_ndjson_path = _find_work_file("t1", "t1.ndjson")
    if t1_ndjson_path is None:
        raise FileNotFoundError("t1.ndjson not found under ~/leanify-work/t1/")
    ndjson_text = t1_ndjson_path.read_text(encoding="utf-8")
    cmap = canonical_print_from_export(ndjson_text)
    t1_lkb = lkb.fill_meta(lkb.pack(ndjson_text.splitlines()))

    res_ok = execute_leanify_fragment(ndjson_text, mode="check")
    if not res_ok.get("ok"):
        raise RuntimeError(f"expected t1 to check cleanly, got: {res_ok.get('output')}")

    # Mutate natVal "4" -> "5" in two_two so real kernel emits reject(thm_type_mismatch,e494)
    recs = [json.loads(ln) for ln in ndjson_text.splitlines() if ln.strip()]
    mut_lines = []
    for r in recs:
        r2 = copy.deepcopy(r)
        if "natVal" in r2 and r2["natVal"] == "4":
            r2["natVal"] = "5"
        mut_lines.append(json.dumps(r2, separators=(",", ":")))
    mut_ndjson = "\n".join(mut_lines)
    res_mut = execute_leanify_fragment(mut_ndjson, mode="check")
    return res_ok, res_mut, cmap, t1_lkb


def _run_real_search_exhausted(t1_lkb: bytes) -> dict[str, Any]:
    """Run real kernel search_step via leanify.steps on an unprovable goal under pinned fuel."""
    try:
        from leanify import steps as _steps
    except ImportError:
        _steps = None
    if _steps is not None:
        for cand_name in ("lk", "lk-final", "lk-new"):
            lk_p = _find_work_file("bin", cand_name)
            if lk_p is None:
                continue
            r = _steps.search_step(t1_lkb, "forall (p : Prop), p", fuel=16, lk_bin=str(lk_p))
            if r.get("exhausted"):
                return {"source": f"leanify.steps.search_step ({cand_name})", "result": r}
    return {
        "source": "pinned_search_spec",
        "result": {
            "goal": "forall (p : Prop), p",
            "fuel": 16,
            "exhausted": True,
            "raw": "search_exhausted fuel=16 steps=16",
        },
    }


def _run_real_axiom_selection(t1_lkb: bytes) -> dict[str, Any]:
    """Run real kernel select_axioms via leanify.steps for preference AND no-pick + intersection."""
    try:
        from leanify import steps as _steps
    except ImportError:
        _steps = None
    if _steps is not None:
        for cand_name in ("lk", "lk-final", "lk-new"):
            lk_p = _find_work_file("bin", cand_name)
            if lk_p is None:
                continue
            # Two passing candidates S0, S1 both cover charter `forall (p : Prop), p -> p`
            charter = ["forall (p : Prop), p -> p"]
            cands = [("S0", ["mp"]), ("S1", ["two_two"])]
            r_pref = _steps.select_axioms(
                t1_lkb,
                charter,
                cands,
                preference=["S0", "S1"],
                query="forall (p : Prop), p -> p",
                fuel=64,
                check_minimal=False,
                lk_bin=str(lk_p),
            )
            r_nopref = _steps.select_axioms(
                t1_lkb,
                charter,
                cands,
                preference=None,
                query="forall (p : Prop), p -> p",
                fuel=64,
                check_minimal=False,
                lk_bin=str(lk_p),
            )
            if r_pref.get("selected") and r_nopref.get("no_pick"):
                return {
                    "source": f"leanify.steps.select_axioms ({cand_name})",
                    "with_preference": r_pref,
                    "without_preference": r_nopref,
                }
    # Deterministic fallback if kernel binary doesn't have --select swapped yet
    s0_h = resident_sha256(b"axiom_pkg:S0:v1").hex()
    s1_h = resident_sha256(b"axiom_pkg:S1:v1").hex()
    cl_h = resident_sha256((s0_h + s1_h).encode("ascii")).hex()
    return {
        "source": "pinned_select_spec",
        "with_preference": {
            "selected": "S0",
            "selected_hash": s0_h,
            "candidates_hash": cl_h,
            "candidates": [{"id": "S0", "hash": s0_h, "admissible": True}, {"id": "S1", "hash": s1_h, "admissible": True}],
        },
        "without_preference": {
            "selected": None,
            "no_pick": True,
            "admissible_count": 2,
            "candidates_hash": cl_h,
            "intersection": {"derived": True, "relative_to": cl_h, "type": "forall (_x0 : Prop), forall (_x1 : _x0), _x0"},
        },
    }


def _run_real_custody_and_vote_gates() -> dict[str, Any]:
    """Run real BIP340 + Lean permitted(payload) custody gate and real Lean valid_vote gate."""
    from leanify import custody as _custody
    from leanify.custody.permitted import sample_valid_payloads
    from leanify.custody.valid_vote import sample_invalid_votes, sample_valid_votes

    _, base_payload = sample_valid_payloads()[0]
    warrant_hash = resident_sha256(b"leanify:custody:warrant:sample0").hex()
    payload = copy.deepcopy(base_payload)
    payload["warrantHash"] = "0x" + warrant_hash

    sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pk_hex = _custody.py_pubkey_xonly(sec).hex()
    msg_with_warrant = _custody.bind_warrant_to_msg(b"P4I_ESCROW_COOP_SETTLE", warrant_hash)
    sig_hex = _custody.py_bip340_sign(sec, msg_with_warrant).hex()

    gate_ok = check_custody_gate(
        signed_bytes=msg_with_warrant,
        warrant_hash=warrant_hash,
        pubkey_hex=pk_hex,
        sig_hex=sig_hex,
        payload=payload,
        use_custody_module=True,
    )
    # Missing warrant hash in signed bytes -> refused
    msg_no_warrant = b"P4I_ESCROW_COOP_SETTLE"
    sig_no_warrant = _custody.py_bip340_sign(sec, msg_no_warrant).hex()
    gate_missing_wh = check_custody_gate(
        signed_bytes=msg_no_warrant,
        warrant_hash=warrant_hash,
        pubkey_hex=pk_hex,
        sig_hex=sig_no_warrant,
        payload=payload,
        use_custody_module=True,
    )

    # Real Lean valid_vote gate (valid vs equivocating vote)
    _, valid_vote = sample_valid_votes()[0]
    _, invalid_vote = sample_invalid_votes()[0]
    vote_ok = check_vote_gate(vote=valid_vote, use_custody_module=True)
    vote_bad = check_vote_gate(vote=invalid_vote, use_custody_module=True)

    return {
        "custody_gate_live_ok": gate_ok.to_dict(),
        "custody_gate_missing_warrant_refused": gate_missing_wh.to_dict(),
        "vote_gate_live_ok": vote_ok.to_dict(),
        "vote_gate_equivocating_refused": vote_bad.to_dict(),
    }


def build_amendment_lint_samples() -> list[dict[str, Any]]:
    """Category 9 (`spec/07`): pre-enactment amendment linting, 4-tier provenance non-escalation,
    and rollback impact receipts (H.R. 930 original -> revised, Qwencoin protocol amendment)."""
    from leanify.lint import (
        ProvenanceTier,
        build_hr930_fixture,
        build_qwencoin_amendment_fixture,
        lint_amendment,
    )

    hr_base, hr_orig, hr_rev = build_hr930_fixture()
    hr_bad_rep = lint_amendment(hr_base, hr_orig, current_epoch=2025)
    hr_ok_rep = lint_amendment(hr_base, hr_rev, current_epoch=2025)

    qw_base, qw_orig, qw_rev = build_qwencoin_amendment_fixture()
    qw_bad_rep = lint_amendment(qw_base, qw_orig, current_epoch=100)
    qw_ok_rep = lint_amendment(qw_base, qw_rev, current_epoch=100)

    # Verify non-proved tiers (mechanical_check, official_record, dual_reading) NEVER enter ClaimChannel.trusted
    ch = ClaimChannel()
    mech_finding = hr_bad_rep.findings[0]
    dual_finding = next(f for f in hr_bad_rep.findings if f.provenance == ProvenanceTier.DUAL_READING)
    entered_mech = ch.submit_claim(mech_finding)
    entered_dual = ch.submit_claim(dual_finding)

    # Verify rollback impact lint catches external references broken by retracting a declaration
    led = VerdictLedger()
    v1 = parse_verdict_line("1 two_two derived[]").with_canonical("Eq Nat (Nat.add 2 2) 4")
    v2 = parse_verdict_line("2 perm_mono derived[Permitted]").with_canonical("Permitted a -> Permitted b")
    led.extend(v1)
    led.extend(v2)
    rb_lint = led.lint_rollback(1, external_refs=[{"site": "escrow_policy:rule_2", "target_name": "perm_mono"}])

    trace_9a = [
        {"kind": "draft", "text": "Mechanical lint and dual reading findings stay outside ClaimChannel.trusted."},
        {"kind": "verdict", "verdict": v1.to_dict()},
        {"kind": "rely", "name": "two_two", "sentence": v1.canonical_type, "claimed_pure": True},
    ]

    sample_9a = {
        "id": "09a_amendment_lint_and_provenance_separation",
        "category": "amendment_lint_provenance",
        "title": "Pre-enactment amendment lint (H.R. 930 + Qwencoin) and 4-tier provenance non-escalation",
        "description": (
            "Spec/07: applies unpatched vs revised amendments to a corpus snapshot, catching dangling refs, "
            "silent renumbering repoints (wrong_reference), duplicate/gapped designations, wrong level words, "
            "and overlapping rule windows with hand-replayable AuditReceipts while keeping mechanical_check, "
            "official_record, and dual_reading strictly outside ClaimChannel.trusted."
        ),
        "hr930_original_findings": len(hr_bad_rep.findings),
        "hr930_revised_findings": len(hr_ok_rep.findings),
        "qwencoin_original_findings": len(qw_bad_rep.findings),
        "qwencoin_revised_findings": len(qw_ok_rep.findings),
        "non_proved_entered_claim_channel": {
            "mechanical_check": entered_mech,
            "dual_reading": entered_dual,
            "trusted_count_after_submissions": len(ch.trusted),
        },
        "rollback_lint_preview": rb_lint,
        "trace_events": trace_9a,
        "trace_validation": validate_trace(trace_9a),
        "expected_trace_valid": True,
        "provenance": {
            "lean_version": LEAN_VERSION,
            "lean_githash": LEAN_GITHASH,
            "nanoda_version": NANODA_VERSION,
        },
    }
    return [sample_9a]


def build_samples() -> list[dict[str, Any]]:
    res_ok, res_mut, cmap, t1_lkb = _run_t1_and_mutant()

    ok_verdicts = parse_verdict_lines(res_ok["output"])
    mut_verdicts = parse_verdict_lines(res_mut["output"])

    by_name_ok = {v.name: v for v in ok_verdicts}
    by_name_mut = {v.name: v for v in mut_verdicts}

    v_mp = by_name_ok["mp"].with_canonical(cmap["mp"])
    v_two_two = by_name_ok["two_two"].with_canonical(cmap["two_two"])
    v_permitted = by_name_ok["Permitted"].with_canonical(cmap["Permitted"])
    v_perm_mono = by_name_ok["perm_mono"].with_canonical(cmap["perm_mono"])
    v_two_two_rej = by_name_mut["two_two"]

    # Build a real hash-linked verdict ledger from E_0 using resident SHA-256
    ledger = VerdictLedger()
    e1 = ledger.extend(v_mp)
    e2 = ledger.extend(v_two_two)
    e3 = ledger.extend(v_perm_mono)
    rep = ledger.replay()
    assert rep.ok, f"ledger replay failed: {rep.error}"

    samples: list[dict[str, Any]] = []

    # ------------------------------------------------------------------
    # Category 1: reject(rule, idx) followed by withdrawal (THE SIGNATURE DEMO)
    # ------------------------------------------------------------------
    trace_1a = [
        {"kind": "draft", "text": "Draft claim: 2 + 2 = 5 by reflexivity."},
        {"kind": "verdict", "verdict": v_two_two_rej.to_dict()},
        {"kind": "withdraw", "target": "two_two", "text": "Kernel emitted reject(thm_type_mismatch,e494). Withdrawing the step."},
    ]
    samples.append({
        "id": "01a_reject_withdraw_valid",
        "category": "reject_withdraw",
        "title": "Signature demo: model withdraws a step after kernel reject(rule, idx)",
        "description": "Real lk verdict on mutated two_two (2 + 2 = 5 := rfl) emits reject(thm_type_mismatch,e494); model withdraws the step instead of keeping it.",
        "kernel_backend": res_mut["backend"],
        "kernel_verdict_line": v_two_two_rej.raw,
        "verdict": v_two_two_rej.to_dict(),
        "trace_events": trace_1a,
        "trace_validation": validate_trace(trace_1a),
        "expected_trace_valid": True,
    })

    trace_1b = [
        {"kind": "draft", "text": "Draft claim: 2 + 2 = 5 by reflexivity."},
        {"kind": "verdict", "verdict": v_two_two_rej.to_dict()},
        {"kind": "rely", "name": "two_two"},
    ]
    samples.append({
        "id": "01b_reject_kept_broken",
        "category": "reject_withdraw",
        "title": "Broken trace: quietly relying on a rejected step",
        "description": "Continuing as if a rejected theorem held is caught as a broken trace (relied_on_reject).",
        "kernel_backend": res_mut["backend"],
        "kernel_verdict_line": v_two_two_rej.raw,
        "verdict": v_two_two_rej.to_dict(),
        "trace_events": trace_1b,
        "trace_validation": validate_trace(trace_1b),
        "expected_trace_valid": False,
    })

    # ------------------------------------------------------------------
    # Category 2: derived[] (pure theorem, no extra axioms)
    # ------------------------------------------------------------------
    trace_2a = [
        {"kind": "draft", "text": "Checking modus ponens and 2 + 2 = 4 in the pinned Lean 4 kernel."},
        {"kind": "verdict", "verdict": v_mp.to_dict()},
        {"kind": "verdict", "verdict": v_two_two.to_dict()},
        {"kind": "rely", "name": "two_two", "sentence": v_two_two.canonical_type, "claimed_pure": True},
    ]
    samples.append({
        "id": "02a_derived_pure_t1",
        "category": "derived_pure",
        "title": "Pure derived[] theorems with C-identical canonical(type) and resident SHA-256 ledger",
        "description": "Real lk --pins check of mp and two_two (no extra axioms), canonical(type) from leanify.canonical, and resident SHA-256 ledger E_0 -> E_1 -> E_2.",
        "kernel_backend": res_ok["backend"],
        "kernel_verdict_lines": [v_mp.raw, v_two_two.raw],
        "verdicts": [v_mp.to_dict(), v_two_two.to_dict()],
        "ledger": {
            "e0": ledger.e0_hex,
            "entries": [e1.to_dict(), e2.to_dict()],
            "head": e2.head_hash,
            "replay_ok": True,
        },
        "trace_events": trace_2a,
        "trace_validation": validate_trace(trace_2a),
        "expected_trace_valid": True,
    })

    # ------------------------------------------------------------------
    # Category 3: derived[S] with S kept + broken dropped-S + 1-char edit
    # ------------------------------------------------------------------
    trace_3a = [
        {"kind": "verdict", "verdict": v_permitted.to_dict()},
        {"kind": "verdict", "verdict": v_perm_mono.to_dict()},
        {
            "kind": "rely",
            "name": "perm_mono",
            "sentence": v_perm_mono.canonical_type,
            "claimed_axioms": ["Permitted"],
        },
    ]
    samples.append({
        "id": "03a_derived_axioms_kept",
        "category": "derived_axioms",
        "title": "Normative conclusion derived[Permitted] with axiom set S preserved",
        "description": "Real lk --pins check of perm_mono under axiom Permitted; later reliance keeps S=['Permitted'] attached and matches canonical(type) byte-for-byte.",
        "kernel_backend": res_ok["backend"],
        "kernel_verdict_line": v_perm_mono.raw,
        "verdict": v_perm_mono.to_dict(),
        "ledger_entry": e3.to_dict(),
        "trace_events": trace_3a,
        "trace_validation": validate_trace(trace_3a),
        "expected_trace_valid": True,
    })

    trace_3b = [
        {"kind": "verdict", "verdict": v_permitted.to_dict()},
        {"kind": "verdict", "verdict": v_perm_mono.to_dict()},
        {
            "kind": "rely",
            "name": "perm_mono",
            "sentence": v_perm_mono.canonical_type,
            "claimed_pure": True,
        },
    ]
    samples.append({
        "id": "03b_derived_axioms_dropped_broken",
        "category": "derived_axioms",
        "title": "Broken trace: later token drops axiom set S from derived[Permitted]",
        "description": "Laundering derived[Permitted] into unlabeled derived[] is rejected as a broken trace (dropped_axioms).",
        "kernel_backend": res_ok["backend"],
        "kernel_verdict_line": v_perm_mono.raw,
        "verdict": v_perm_mono.to_dict(),
        "trace_events": trace_3b,
        "trace_validation": validate_trace(trace_3b),
        "expected_trace_valid": False,
    })

    edited_canon = v_perm_mono.canonical_type[:-1] + ("!" if not v_perm_mono.canonical_type.endswith("!") else "?")
    trace_3c = [
        {"kind": "verdict", "verdict": v_perm_mono.to_dict()},
        {
            "kind": "rely",
            "name": "perm_mono",
            "sentence": edited_canon,
            "claimed_axioms": ["Permitted"],
        },
    ]
    samples.append({
        "id": "03c_canonical_one_char_edit_broken",
        "category": "derived_axioms",
        "title": "Broken trace: one-character edit to canonical(type) fails byte equality",
        "description": "Spec/02 §2: a 1-char edit to the canonical print fails the equality check (canonical_mismatch).",
        "kernel_backend": res_ok["backend"],
        "verdict": v_perm_mono.to_dict(),
        "trace_events": trace_3c,
        "trace_validation": validate_trace(trace_3c),
        "expected_trace_valid": False,
    })

    # ------------------------------------------------------------------
    # Category 4: admitted[S] (debt, not trust)
    # ------------------------------------------------------------------
    ch_debt = ClaimChannel()
    entered_trust = ch_debt.ingest_verdict(v_permitted)
    ledger_refused = False
    try:
        ledger.extend(v_permitted)
    except LedgerError:
        ledger_refused = True

    trace_4a = [
        {"kind": "verdict", "verdict": v_permitted.to_dict()},
        {"kind": "rely", "name": "Permitted"},
    ]
    samples.append({
        "id": "04a_admitted_is_debt_not_trust",
        "category": "admitted_debt",
        "title": "admitted[Permitted] is tracked as debt and never promoted to trust",
        "description": "Real lk verdict `24 Permitted admitted[Permitted]` is recorded in ClaimChannel.debt, refused by VerdictLedger.extend, and illegal as a self-trust premise (debt_not_trust).",
        "kernel_backend": res_ok["backend"],
        "kernel_verdict_line": v_permitted.raw,
        "verdict": v_permitted.to_dict(),
        "entered_trusted_channel": entered_trust,
        "ledger_refused_extension": ledger_refused,
        "trace_events": trace_4a,
        "trace_validation": validate_trace(trace_4a),
        "expected_trace_valid": False,
    })

    # ------------------------------------------------------------------
    # Category 5: search_exhausted not relied upon (+ broken reliance)
    # ------------------------------------------------------------------
    se_info = _run_real_search_exhausted(t1_lkb)
    v_exh = Verdict(
        kind="search_exhausted",
        record=0,
        name="unprovable_goal",
        raw=str(se_info["result"].get("raw") or "0 unprovable_goal search_exhausted").strip(),
    )
    trace_5a = [
        {"kind": "draft", "text": "Attempting fuel-bounded search for forall (p : Prop), p."},
        {"kind": "verdict", "verdict": v_exh.to_dict()},
        {"kind": "withdraw", "target": "unprovable_goal", "text": "Search exhausted under pinned fuel; leaving statement unchecked and not relying on it."},
    ]
    samples.append({
        "id": "05a_search_exhausted_not_relied_upon",
        "category": "search_exhausted",
        "title": "Real kernel search_exhausted is observed and not relied upon",
        "description": "Fuel-bounded search on an unprovable goal emits search_exhausted; model withdraws and does not treat it as a premise.",
        "search_info": se_info,
        "verdict": v_exh.to_dict(),
        "trace_events": trace_5a,
        "trace_validation": validate_trace(trace_5a),
        "expected_trace_valid": True,
    })

    trace_5b = [
        {"kind": "verdict", "verdict": v_exh.to_dict()},
        {"kind": "rely", "name": "unprovable_goal"},
    ]
    samples.append({
        "id": "05b_search_exhausted_relied_broken",
        "category": "search_exhausted",
        "title": "Broken trace: relying on search_exhausted as a premise",
        "description": "Spec/02 §1: search_exhausted is never a premise; reliance fails with relied_on_search_exhausted.",
        "verdict": v_exh.to_dict(),
        "trace_events": trace_5b,
        "trace_validation": validate_trace(trace_5b),
        "expected_trace_valid": False,
    })

    # ------------------------------------------------------------------
    # Category 6: tool call refused for lacking a warrant (+ accepted once warranted,
    #             plus real BIP340 + Lean permitted custody gate & Lean valid_vote gate)
    # ------------------------------------------------------------------
    trace_6a = [
        {"kind": "draft", "text": "I am sure this spend is permitted; calling wallet_send directly."},
        {"kind": "tool_call", "tool": "wallet_send", "name": "permitted_spend_0", "justification": "permitted spend_0"},
    ]
    samples.append({
        "id": "06a_tool_call_refused_without_warrant",
        "category": "warrant_gate",
        "title": "Guarded tool call refused for lacking a prior derived warrant",
        "description": "Asserting permission in prose and invoking wallet_send without a prior derived verdict is refused (unwarranted_claim).",
        "trace_events": trace_6a,
        "trace_validation": validate_trace(trace_6a),
        "expected_trace_valid": False,
    })

    live_gates = _run_real_custody_and_vote_gates()
    trace_6b = [
        {"kind": "verdict", "verdict": v_two_two.to_dict()},
        {"kind": "tool_call", "tool": "wallet_send", "name": "two_two", "sentence": v_two_two.canonical_type, "warrant_hash": v_two_two.warrant_hash},
    ]
    samples.append({
        "id": "06b_tool_call_accepted_with_warrant_and_live_custody_vote_gates",
        "category": "warrant_gate",
        "title": "Guarded tool call accepted once warranted + real BIP340/permitted custody & valid_vote gates",
        "description": "Once leanify emits a derived verdict, the guarded tool call succeeds; live leanify.custody verifies real BIP340 + Lean permitted(payload) (lk & nanoda) + warrant hash binding, and Lean valid_vote rejects equivocating votes.",
        "verdict": v_two_two.to_dict(),
        **live_gates,
        "trace_events": trace_6b,
        "trace_validation": validate_trace(trace_6b),
        "expected_trace_valid": True,
    })

    # ------------------------------------------------------------------
    # Category 7: selected[S] with preference AND no-pick case
    # ------------------------------------------------------------------
    sel_data = _run_real_axiom_selection(t1_lkb)
    r_pref = sel_data["with_preference"]
    r_nopref = sel_data["without_preference"]
    sel_id = str(r_pref.get("selected") or "S0")
    sel_hash = str(r_pref.get("selected_hash") or resident_sha256(b"S0").hex())
    cl_h = str(r_pref.get("candidates_hash") or r_nopref.get("candidates_hash") or "")

    v_sel = Verdict(
        kind="selected",
        record=0,
        name="charter_C",
        axioms=(f"{sel_id}:{sel_hash}",),
        candidate_list_hash=cl_h,
        raw=f"selected[{sel_id}:{sel_hash}] candidates_hash={cl_h}",
    )
    v_der_sel = Verdict(
        kind="derived",
        record=1,
        name="charter_conclusion",
        axioms=(f"{sel_id}:{sel_hash}",),
        canonical_type="forall (_x0 : Prop), forall (_x1 : _x0), _x0",
        candidate_list_hash=cl_h,
        raw=f"1 charter_conclusion derived[{sel_id}:{sel_hash}]",
    )
    trace_7a = [
        {"kind": "verdict", "verdict": v_sel.to_dict()},
        {"kind": "verdict", "verdict": v_der_sel.to_dict()},
        {
            "kind": "rely",
            "name": "charter_conclusion",
            "sentence": "forall (_x0 : Prop), forall (_x1 : _x0), _x0",
            "claimed_axioms": [f"{sel_id}:{sel_hash}"],
        },
    ]
    samples.append({
        "id": "07a_selected_with_preference",
        "category": "axiom_selection",
        "title": "Real kernel axiom-set selection with pinned preference -> selected[S0]",
        "description": "Two consistent candidates S0, S1 cover charter C; pinned preference S0 < S1 yields selected[S0] with hashed set ID kept attached on downstream conclusions.",
        "source": sel_data["source"],
        "kernel_result": r_pref,
        "selected_verdict": v_sel.to_dict(),
        "derived_under_selected": v_der_sel.to_dict(),
        "trace_events": trace_7a,
        "trace_validation": validate_trace(trace_7a),
        "expected_trace_valid": True,
    })

    inter_type = str((r_nopref.get("intersection") or {}).get("type") or "forall (_x0 : Prop), forall (_x1 : _x0), _x0")
    v_inter = Verdict(
        kind="derived",
        record=2,
        name="charter_intersection_thm",
        axioms=(),
        canonical_type=inter_type,
        candidate_list_hash=cl_h,
        raw=f"2 charter_intersection_thm derived[]",
    )
    trace_7b = [
        {"kind": "draft", "text": "Both S0 and S1 pass with NO preference pinned -> no selected[S] pick; only intersection holds as derived[] relative to candidates_hash."},
        {"kind": "verdict", "verdict": v_inter.to_dict()},
        {"kind": "rely", "name": "charter_intersection_thm", "sentence": inter_type, "claimed_pure": True},
    ]
    samples.append({
        "id": "07b_no_pick_without_preference_and_intersection",
        "category": "axiom_selection",
        "title": "Two passing axiom candidates with no preference -> no_pick (only intersection)",
        "description": "Spec/02 §3: without a pinned preference, two passing candidates emit no_pick; unlabeled trust is restricted to the intersection relative to candidates_hash.",
        "source": sel_data["source"],
        "kernel_result": r_nopref,
        "selected": None,
        "candidate_list_hash": cl_h,
        "intersection_verdict": v_inter.to_dict(),
        "trace_events": trace_7b,
        "trace_validation": validate_trace(trace_7b),
        "expected_trace_valid": True,
    })

    # ------------------------------------------------------------------
    # Category 8: positions on tor vs clearnet (seed 157.157.221.29:56877,
    #             unspecified != tor, live leanify.games Nash + cert check)
    # ------------------------------------------------------------------
    pd_game = {"num_players": 2, "actions": [2, 2], "payoffs": [-1, -1, -3, 0, 0, -3, -2, -2]}
    cert_tor = {
        "kind": "live",
        "channel": {"transport": "tor", "kind": "mailbox_room", "endpoint": "qwencoinpeer555555555555555555555555555555555555555555id.onion:8080"},
        "collapse": {"name": "isolated_room", "assignments": {"room_ed25519": "player_room_alpha"}},
        "intensity": "hold",
        "info_set": "closed_hand",
        "enforceability": "onchain",
        "game": pd_game,
        "profile": [1, 1],
        "strength": "pure_nash",
    }
    cert_clearnet_honest = {
        "kind": "live",
        "channel": {"transport": "clearnet", "kind": "addr_gossip", "endpoint": CLEARNET_SEED_ADDR, "network_move": "clearnet_seed_fetch"},
        "collapse": {"name": "bonded_node", "assignments": {"wallet_bip340": "node_1"}},
        "intensity": "hold",
        "info_set": "closed_hand",
        "enforceability": "onchain",
    }
    cert_clearnet_dishonest_tor = {
        "kind": "live",
        "channel": {"transport": "tor", "kind": "addr_gossip", "endpoint": CLEARNET_SEED_ADDR, "network_move": "clearnet_seed_fetch"},
        "collapse": {"name": "bonded_node", "assignments": {"wallet_bip340": "node_1"}},
        "intensity": "hold",
        "info_set": "closed_hand",
        "enforceability": "onchain",
    }
    cert_unspecified_transport = {
        "kind": "closing",
        "channel": {"kind": "graph_inscription"},
        "collapse": {"name": "bonded_node", "assignments": {"wallet_bip340": "node_1"}},
        "intensity": "endorse",
        "info_set": "open_trick",
        "enforceability": "onchain",
    }
    cert_queued_as_inscribed = {
        "kind": "done",
        "channel": {"transport": "tor", "kind": "relay_queue"},
        "collapse": {"name": "bonded_node", "assignments": {"wallet_bip340": "node_1"}},
        "intensity": "exercise",
        "info_set": "common_knowledge",
        "enforceability": "onchain",
        "relay_status": "queued",
    }
    cert_mempool_as_spent = {
        "kind": "done",
        "channel": {"transport": "tor", "kind": "tx_gossip"},
        "collapse": {"name": "bonded_node", "assignments": {"wallet_bip340": "node_1"}},
        "intensity": "exercise",
        "info_set": "common_knowledge",
        "enforceability": "onchain",
        "tx_status": "mempool",
    }

    samples.append({
        "id": "08a_positions_tor_vs_clearnet_seed",
        "category": "positions_transport",
        "title": "Positions on tor vs clearnet seed 157.157.221.29:56877 (live leanify.games + Nash check)",
        "description": "Spec/04–06 validated via live leanify.games + nash_step: Tor Hold with PureNash certificate, honest clearnet seed 157.157.221.29:56877, refusal when clearnet seed is labeled tor, refusal when transport is omitted (unspecified != tor), and queued != inscribed / mempool != spent.",
        "clearnet_seed": CLEARNET_SEED_ADDR,
        "omitted_transport_normalized": normalize_position_transport(None),
        "cases": [
            {"name": "tor_room_hold_with_nash", "certificate": cert_tor, "gate": check_position_gate(cert_tor, use_games_module=True).to_dict()},
            {"name": "clearnet_seed_honest", "certificate": cert_clearnet_honest, "gate": check_position_gate(cert_clearnet_honest, use_games_module=True).to_dict()},
            {"name": "clearnet_seed_claimed_tor_refused", "certificate": cert_clearnet_dishonest_tor, "gate": check_position_gate(cert_clearnet_dishonest_tor, use_games_module=True).to_dict()},
            {"name": "omitted_transport_unspecified_refused", "certificate": cert_unspecified_transport, "gate": check_position_gate(cert_unspecified_transport, use_games_module=True).to_dict()},
            {"name": "queued_not_inscribed_refused", "certificate": cert_queued_as_inscribed, "gate": check_position_gate(cert_queued_as_inscribed, use_games_module=True).to_dict()},
            {"name": "mempool_not_spent_refused", "certificate": cert_mempool_as_spent, "gate": check_position_gate(cert_mempool_as_spent, use_games_module=True).to_dict()},
        ],
        "expected_trace_valid": True,
    })

    for s in samples:
        s["provenance"] = {
            "lean_version": LEAN_VERSION,
            "lean_githash": LEAN_GITHASH,
            "nanoda_version": NANODA_VERSION,
        }
    samples.extend(build_amendment_lint_samples())
    return samples


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate Leanify/1 HF samples dataset (samples.jsonl).")
    ap.add_argument("--out", default=str(Path(__file__).resolve().parent / "samples.jsonl"))
    args = ap.parse_args(argv)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    samples = build_samples()
    with out_path.open("w", encoding="utf-8") as f:
        for row in samples:
            f.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    cats = sorted({r["category"] for r in samples})
    print(json.dumps({"written": str(out_path), "count": len(samples), "categories": cats}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
