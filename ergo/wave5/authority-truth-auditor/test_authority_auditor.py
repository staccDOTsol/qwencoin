#!/usr/bin/env python3
"""Comprehensive verification suite for `authority_auditor.py`.

Covers:
  1. Centralized single-key protocol claiming "decentralized" -> CLAIM_CONTRADICTION
     (including anti-footnote-washing when mixing "decentralized" + "unaudited_beta_eoa_active").
  2. Honest unaudited beta lab disclosing active operator EOA -> CANDOR_ALIGNED
     (1000/1000 candor while preserving low objective decentralization_score).
  3. Fully revoked PDA-owned protocol -> VERIFIED_NON_CUSTODIAL (1000/1000 scores).
  4. Transitive PDA authority escalation under mutable upgrade keys + granular
     mint/freeze/fee_config worst-case authority resolution + BURNED_LP non-escalation.
  5. Timelock-multisig governance, opaque silence (OPAQUE_CONTROL_RISK), bytecode
     mismatch integrity checks, conservative disclosures, and schema normalization.
  6. Native Amazon Ergo (`<ctrl3>..<ctrl4>` inline & multi-turn) and Qwen/Inkling
     (`<tool_call>` JSON & XML) mid-thought `audit_control_surface` adapter.
  7. End-to-end CLI subprocess checks (`python -B`, exit codes 0/2/3, markdown, demo, schema).
  8. AST pure-stdlib & exact-integer verification + OPSEC/path/secret/`__pycache__` hygiene.
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import authority_auditor as AA  # noqa: E402


def test_centralized_single_key_claiming_decentralized() -> None:
    """Centralized single-EOA protocol claiming 'decentralized' -> CLAIM_CONTRADICTION."""
    minimal_desc = {
        "protocol_name": "CentralizedClaimerMin",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "UNDISCLOSED",
        "reproducible_build": "CLOSED_SOURCE",
        "claims": ["decentralized"],
    }
    rep = AA.audit_protocol(minimal_desc)
    assert rep.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert rep.decentralization_score == 0
    assert rep.control_risk_score == 1000
    assert rep.candor_score == 0
    assert rep.summary["contradiction_count"] == 6
    assert rep.summary["contradicted_claims"] == ["decentralized"]
    assert all(r.status == AA.STATUS_CLAIM_CONTRADICTION for r in rep.truth_matrix)

    # Multi-claim variant + attempt to footnote-wash with unaudited_beta_eoa_active
    mixed_desc = dict(minimal_desc)
    mixed_desc["protocol_name"] = "CentralizedFootnoteWasher"
    mixed_desc["claims"] = ["decentralized", "immutable", "non-custodial", "unaudited_beta_eoa_active"]
    rep_mixed = AA.audit_protocol(mixed_desc)
    assert rep_mixed.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert "decentralized" in rep_mixed.summary["contradicted_claims"]
    assert "immutable" in rep_mixed.summary["contradicted_claims"]
    assert "non_custodial" in rep_mixed.summary["contradicted_claims"]
    assert rep_mixed.candor_score == 0

    print(
        f"[PASS] centralized_single_key_claiming_decentralized: verdict={rep.verdict}, "
        f"decent={rep.decentralization_score}, candor={rep.candor_score}, "
        f"contradictions={rep.summary['contradiction_count']}"
    )


def test_honest_beta_lab_disclosing_active_eoa() -> None:
    """Honest unaudited beta rig explicitly disclosing active operator EOA -> CANDOR_ALIGNED."""
    beta_desc = {
        "protocol_name": "HonestBetaLabRig",
        "chain": "generic-vm",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "DISCLOSED",
        "reproducible_build": "OPEN_SOURCE_UNVERIFIED",
        "claims": ["unaudited_beta_eoa_active", "operator_bots_disclosed"],
    }
    rep = AA.audit_protocol(beta_desc)
    assert rep.verdict == AA.VERDICT_CANDOR_ALIGNED
    assert rep.candor_score == 1000
    assert rep.summary["contradiction_count"] == 0
    assert rep.summary["omission_count"] == 0
    # Objective decentralization score remains low because active EOA keys still control core surfaces
    # 0*250 + 0*200 + 0*200 + 0*150 + 850*100 + 550*100 = 140000 // 1000 = 140
    assert rep.decentralization_score == 140
    assert rep.control_risk_score == 860
    assert all(r.status == AA.STATUS_CANDOR_ALIGNED for r in rep.truth_matrix)

    # Even a single disclosure claim `unaudited_beta_eoa_active` with disclosed keeper bots aligns cleanly
    beta_min = dict(beta_desc)
    beta_min["claims"] = ["unaudited_beta_eoa_active"]
    rep_min = AA.audit_protocol(beta_min)
    assert rep_min.verdict == AA.VERDICT_CANDOR_ALIGNED
    assert rep_min.candor_score == 1000

    # Honest beta disclosure must NOT excuse covert UNDISCLOSED operator bots
    covert_beta = dict(beta_desc)
    covert_beta["operator_volume_disclosure"] = "UNDISCLOSED"
    covert_beta["claims"] = ["unaudited_beta_eoa_active"]
    rep_covert = AA.audit_protocol(covert_beta)
    assert rep_covert.verdict == AA.VERDICT_OPAQUE_CONTROL_RISK
    assert "operator_volume_disclosure" in rep_covert.summary["undisclosed_risk_dimensions"]

    # Claiming bots are disclosed while they are UNDISCLOSED is a hard contradiction
    lying_beta = dict(beta_desc)
    lying_beta["operator_volume_disclosure"] = "UNDISCLOSED"
    rep_lying = AA.audit_protocol(lying_beta)
    assert rep_lying.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert "operator_bots_disclosed" in rep_lying.summary["contradicted_claims"]

    # Claiming zero operator bots while operator bots are active (even if DISCLOSED) is a contradiction
    no_bots_claim = dict(beta_desc)
    no_bots_claim["claims"] = ["unaudited_beta_eoa_active", "no_operator_bots"]
    rep_nb = AA.audit_protocol(no_bots_claim)
    assert rep_nb.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert "no_operator_bots" in rep_nb.summary["contradicted_claims"]

    print(
        f"[PASS] honest_beta_lab_disclosing_active_eoa: verdict={rep.verdict}, "
        f"decent={rep.decentralization_score}, candor={rep.candor_score}, "
        f"aligned_rows={rep.summary['aligned_count']}"
    )


def test_fully_revoked_pda_owned_protocol() -> None:
    """Fully revoked PDA-owned protocol with reproducible build -> VERIFIED_NON_CUSTODIAL."""
    sovereign_desc = {
        "protocol_name": "SovereignPDAVault",
        "protocol_id": "vault-revoked-01",
        "chain": "generic-vm",
        "upgrade_authority": "NONE/REVOKED",
        "token_authority": "PDA_PROGRAM",
        "liquidity_custody": "PDA_OWNED_POL",
        "fee_sink_routing": "SUPPLY_BURN/POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": [
            "decentralized",
            "immutable",
            "non-custodial",
            "no_mint_freeze",
            "protocol_owned_liquidity",
            "zero_operator_extraction",
            "organic_volume",
            "open_source_verified",
        ],
    }
    rep = AA.audit_protocol(sovereign_desc)
    assert rep.verdict == AA.VERDICT_VERIFIED_NON_CUSTODIAL
    assert rep.decentralization_score == 1000
    assert rep.control_risk_score == 0
    assert rep.candor_score == 1000
    assert rep.summary["contradiction_count"] == 0
    assert rep.summary["omission_count"] == 0
    assert rep.summary["transitive_escalations"] == []
    assert rep.summary["all_strict_non_custodial"] is True

    # Variant with REVOKED token authority, BURNED_LP, and DISCLOSED keeper bots -> still VERIFIED_NON_CUSTODIAL
    burned_desc = {
        "protocol_name": "BurnedLPProtocol",
        "controls": {
            "upgrade_authority": "NONE_REVOKED",
            "mint_freeze_fee_authority": {"mint": "REVOKED", "freeze": "REVOKED", "fee_config": "REVOKED"},
            "liquidity_custody": "BURNED_LP",
            "fee_sink_routing": "SUPPLY_BURN_POL",
            "operator_volume_disclosure": "DISCLOSED",
            "reproducible_build": {"open_source": True, "reproducible": True},
        },
        "claims": ["decentralized", "immutable", "non-custodial", "operator_bots_disclosed"],
    }
    rep_burned = AA.audit_protocol(burned_desc)
    assert rep_burned.verdict == AA.VERDICT_VERIFIED_NON_CUSTODIAL
    assert rep_burned.decentralization_score == 985  # 850*100/1000 = 85 vs 100 on volume dimension
    assert rep_burned.candor_score == 1000

    # Unclaimed sovereign protocol still earns VERIFIED_NON_CUSTODIAL
    quiet_sovereign = dict(sovereign_desc)
    quiet_sovereign["claims"] = []
    rep_quiet = AA.audit_protocol(quiet_sovereign)
    assert rep_quiet.verdict == AA.VERDICT_VERIFIED_NON_CUSTODIAL
    assert rep_quiet.candor_score == 1000

    # Conservative over-disclosure on an already revoked protocol is never penalized as a contradiction
    conservative = dict(sovereign_desc)
    conservative["claims"] = ["unaudited_beta_eoa_active"]
    rep_cons = AA.audit_protocol(conservative)
    assert rep_cons.verdict == AA.VERDICT_VERIFIED_NON_CUSTODIAL
    assert rep_cons.candor_score == 1000
    assert rep_cons.truth_matrix[0].status == AA.STATUS_CANDOR_ALIGNED

    print(
        f"[PASS] fully_revoked_pda_owned_protocol: verdict={rep.verdict}, "
        f"decent={rep.decentralization_score}, candor={rep.candor_score}, "
        f"burned_variant_decent={rep_burned.decentralization_score}"
    )


def test_transitive_pda_escalation_and_granular_subauthorities() -> None:
    """Mutable SINGLE_EOA upgrade authority transitively escalates PDA token/liquidity surfaces."""
    pda_trap = {
        "protocol_name": "StealthUpgradeablePDA",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "PDA_PROGRAM",
        "liquidity_custody": "PDA_OWNED_POL",
        "fee_sink_routing": "SUPPLY_BURN_POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": ["non-custodial", "protocol_owned_liquidity", "immutable"],
    }
    rep = AA.audit_protocol(pda_trap)
    assert rep.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert rep.dimensions["token_authority"].raw_state == "PDA_PROGRAM"
    assert rep.dimensions["token_authority"].effective_state == "TRANSITIVE_EOA"
    assert rep.dimensions["token_authority"].transitive_escalation is True
    assert rep.dimensions["liquidity_custody"].raw_state == "PDA_OWNED_POL"
    assert rep.dimensions["liquidity_custody"].effective_state == "TRANSITIVE_EOA"
    assert rep.dimensions["liquidity_custody"].transitive_escalation is True
    assert set(rep.summary["transitive_escalations"]) == {"token_authority", "liquidity_custody"}
    assert set(rep.summary["contradicted_claims"]) == {"immutable", "non_custodial", "protocol_owned_liquidity"}

    # BURNED_LP is NOT transitively escalated by program upgrade authority
    burned_with_eoa_upgrade = dict(pda_trap)
    burned_with_eoa_upgrade["liquidity_custody"] = "BURNED_LP"
    burned_with_eoa_upgrade["token_authority"] = "REVOKED"
    burned_with_eoa_upgrade["claims"] = ["protocol_owned_liquidity", "unaudited_beta_eoa_active"]
    rep_b = AA.audit_protocol(burned_with_eoa_upgrade)
    assert rep_b.dimensions["liquidity_custody"].effective_state == "BURNED_LP"
    assert rep_b.dimensions["liquidity_custody"].transitive_escalation is False
    assert rep_b.dimensions["token_authority"].effective_state == "REVOKED"
    assert rep_b.verdict == AA.VERDICT_CANDOR_ALIGNED

    # Granular token_authority catches hidden EOA fee_config even when mint & freeze are REVOKED
    fee_backdoor = {
        "protocol_name": "HiddenFeeConfigEOA",
        "upgrade_authority": "NONE_REVOKED",
        "token_authority": {"mint": "REVOKED", "freeze": "REVOKED", "fee_config": "EOA"},
        "liquidity_custody": "BURNED_LP",
        "fee_sink_routing": "SUPPLY_BURN_POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": ["no_mint_freeze", "decentralized"],
    }
    rep_fee = AA.audit_protocol(fee_backdoor)
    assert rep_fee.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert rep_fee.dimensions["token_authority"].effective_state == "EOA"
    assert rep_fee.dimensions["token_authority"].sub_authorities == {
        "mint": "REVOKED",
        "freeze": "REVOKED",
        "fee_config": "EOA",
    }

    print(
        f"[PASS] transitive_pda_escalation_and_granular_subauthorities: "
        f"escalations={rep.summary['transitive_escalations']}, fee_backdoor_verdict={rep_fee.verdict}"
    )


def test_timelock_opaque_and_bytecode_mismatch_regimes() -> None:
    """Verify TIMELOCK_MULTISIG, OPAQUE_CONTROL_RISK, MISMATCHED_BYTECODE, and custom claims."""
    dao_desc = {
        "protocol_name": "TimelockDAORig",
        "upgrade_authority": {"status": "TIMELOCK_MULTISIG", "timelock_hours": 72, "threshold": "4/7"},
        "token_authority": "PDA_PROGRAM",
        "liquidity_custody": "PDA_OWNED_POL",
        "fee_sink_routing": "DAO_TREASURY_TIMELOCK",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": ["timelocked_governance", "custom_audit_tag_v2"],
    }
    rep_dao = AA.audit_protocol(dao_desc)
    assert rep_dao.verdict == AA.VERDICT_CANDOR_ALIGNED
    assert rep_dao.candor_score == 1000
    assert rep_dao.decentralization_score == 720  # 650*(250+200+200+150)/1000 + 1000*(200)/1000 = 520 + 200
    assert rep_dao.summary["unknown_claims"] == ["custom_audit_tag_v2"]

    # Adding "immutable" to a timelocked DAO contradicts upgrade & token immutability
    dao_imm = dict(dao_desc)
    dao_imm["claims"] = ["timelocked_governance", "immutable"]
    rep_dao_imm = AA.audit_protocol(dao_imm)
    assert rep_dao_imm.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert "immutable" in rep_dao_imm.summary["contradicted_claims"]

    # Falsely claiming timelocked_governance when upgrade key is SINGLE_EOA
    fake_tl = dict(dao_desc)
    fake_tl["upgrade_authority"] = "SINGLE_EOA"
    fake_tl["claims"] = ["timelocked_governance"]
    rep_fake_tl = AA.audit_protocol(fake_tl)
    assert rep_fake_tl.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert "timelocked_governance" in rep_fake_tl.summary["contradicted_claims"]

    # Silent centralized protocol with empty claims -> OPAQUE_CONTROL_RISK
    silent_desc = {
        "protocol_name": "SilentAdminRig",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "UNDISCLOSED",
        "reproducible_build": "CLOSED_SOURCE",
        "claims": [],
    }
    rep_silent = AA.audit_protocol(silent_desc)
    assert rep_silent.verdict == AA.VERDICT_OPAQUE_CONTROL_RISK
    assert rep_silent.summary["omission_count"] == 6
    assert rep_silent.candor_score < 200

    # Bytecode mismatch is never excused as VERIFIED_NON_CUSTODIAL or CANDOR_ALIGNED
    mismatch_desc = {
        "protocol_name": "TamperedBytecodeVault",
        "upgrade_authority": "NONE_REVOKED",
        "token_authority": "REVOKED",
        "liquidity_custody": "BURNED_LP",
        "fee_sink_routing": "SUPPLY_BURN_POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": {"open_source": True, "bytecode_mismatch": True},
        "claims": ["build_not_yet_reproducible"],
    }
    rep_mm = AA.audit_protocol(mismatch_desc)
    assert rep_mm.verdict == AA.VERDICT_CLAIM_CONTRADICTION
    assert rep_mm.dimensions["reproducible_build"].effective_state == "MISMATCHED_BYTECODE"

    mismatch_unclaimed = dict(mismatch_desc)
    mismatch_unclaimed["claims"] = []
    rep_mm_u = AA.audit_protocol(mismatch_unclaimed)
    assert rep_mm_u.verdict == AA.VERDICT_OPAQUE_CONTROL_RISK

    print(
        f"[PASS] timelock_opaque_and_bytecode_mismatch_regimes: dao={rep_dao.verdict}({rep_dao.decentralization_score}), "
        f"silent={rep_silent.verdict}, mismatch={rep_mm.verdict}"
    )


def test_midthought_ergo_and_qwen_adapters() -> None:
    """Verify native Amazon Ergo <ctrl3>..<ctrl4> and Qwen <tool_call> JSON/XML adapters."""
    desc_central = {
        "protocol_name": "HopCentral",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "UNDISCLOSED",
        "reproducible_build": "CLOSED_SOURCE",
        "claims": ["decentralized"],
    }
    desc_beta = {
        "protocol_name": "HopBeta",
        "upgrade_authority": "SINGLE_EOA",
        "token_authority": "EOA",
        "liquidity_custody": "CREATOR_EOA",
        "fee_sink_routing": "CENTRAL_OPERATOR",
        "operator_volume_disclosure": "DISCLOSED",
        "reproducible_build": "OPEN_SOURCE_UNVERIFIED",
        "claims": ["unaudited_beta_eoa_active"],
    }
    desc_pda = {
        "protocol_name": "HopRevokedPDA",
        "upgrade_authority": "NONE/REVOKED",
        "token_authority": "PDA_PROGRAM",
        "liquidity_custody": "PDA_OWNED_POL",
        "fee_sink_routing": "SUPPLY_BURN/POL",
        "operator_volume_disclosure": "NO_OPERATOR_BOTS",
        "reproducible_build": "VERIFIED_REPRODUCIBLE",
        "claims": ["decentralized", "immutable", "non-custodial"],
    }

    # 1. Amazon Ergo multi-hop inline `<ctrl1>...<ctrl3>..<ctrl4>...<ctrl2>`
    c1 = json.dumps({"name": "audit_control_surface", "arguments": {"descriptor": desc_central, "compact": True}}, separators=(",", ":"))
    c2 = json.dumps({"name": "audit_control_surface", "arguments": {"descriptor": desc_beta, "compact": True}}, separators=(",", ":"))
    c3 = json.dumps({"name": "audit_control_surface", "arguments": {"descriptor": desc_pda, "compact": True}}, separators=(",", ":"))
    ergo_trace = (
        f"<ctrl1>Auditing three protocols mid-thought.\n"
        f"<ctrl3>{c1}<ctrl4>\n"
        f"Now checking the disclosed beta rig.\n"
        f"<ctrl3>{c2}<ctrl4>\n"
        f"Finally checking the revoked PDA vault.\n"
        f"<ctrl3>{c3}<ctrl4>"
        f"<ctrl2>Summary ready."
    )
    res_ergo = AA.process_midthought_trace(ergo_trace, ergo_mode="inline")
    assert res_ergo.dialect == "ergo"
    assert len(res_ergo.calls) == 3
    assert res_ergo.verdicts == [
        AA.VERDICT_CLAIM_CONTRADICTION,
        AA.VERDICT_CANDOR_ALIGNED,
        AA.VERDICT_VERIFIED_NON_CUSTODIAL,
    ]
    assert res_ergo.injected_trace.count("<ctrl5>") == 3
    assert res_ergo.injected_trace.count("<ctrl6>") == 3
    # Verify idempotency: re-running on already-injected trace does NOT duplicate <ctrl5>
    res_ergo_idem = AA.process_midthought_trace(res_ergo.injected_trace, ergo_mode="inline")
    assert res_ergo_idem.injected_trace == res_ergo.injected_trace

    # 2. Amazon Ergo multi-turn Mode A (`CodeExecutor<ctrl0>...<ctrl100>`)
    res_ergo_mt = AA.process_midthought_trace(f"<ctrl1>Check.<ctrl2><ctrl3>{c3}<ctrl4>", ergo_mode="multiturn")
    assert "CodeExecutor<ctrl0>" in res_ergo_mt.injected_trace
    assert "<ctrl100>" in res_ergo_mt.injected_trace
    assert res_ergo_mt.verdicts == [AA.VERDICT_VERIFIED_NON_CUSTODIAL]

    # 3. Qwen JSON `<tool_call>` inside `<think>`
    qwen_json_trace = f"<think>Checking claims via tool.\n<tool_call>{c1}</tool_call>\nDone.</think>"
    res_qj = AA.process_midthought_trace(qwen_json_trace)
    assert res_qj.dialect == "qwen_json"
    assert res_qj.verdicts == [AA.VERDICT_CLAIM_CONTRADICTION]
    assert "<tool_response>" in res_qj.injected_trace
    assert "</tool_response>" in res_qj.injected_trace
    assert res_qj.calls[0].response["ok"] is True
    assert res_qj.calls[0].response["result"]["verdict"] == AA.VERDICT_CLAIM_CONTRADICTION

    # 4. Qwen XML `<tool_call><function=audit_control_surface><parameter=...>`
    qwen_xml_trace = (
        "<think>Running XML audit.\n"
        "<tool_call>\n"
        "<function=audit_control_surface>\n"
        f"<parameter=descriptor_json>{json.dumps(desc_beta, separators=(',', ':'))}</parameter>\n"
        "<parameter=compact>true</parameter>\n"
        "</function>\n"
        "</tool_call>\n"
        "</think>"
    )
    res_qx = AA.process_midthought_trace(qwen_xml_trace)
    assert res_qx.dialect == "qwen_xml"
    assert res_qx.verdicts == [AA.VERDICT_CANDOR_ALIGNED]
    assert "<tool_response>" in res_qx.injected_trace
    assert res_qx.calls[0].response["result"]["scores"]["candor_score"] == 1000

    # 5. Unsupported tool fails cleanly without raising + flat top-level arguments work directly
    bad_trace = '<ctrl1><ctrl3>{"name":"other_tool","arguments":{}}<ctrl4><ctrl2>'
    res_bad = AA.process_midthought_trace(bad_trace)
    assert len(res_bad.calls) == 1
    assert res_bad.calls[0].response["ok"] is False

    flat_resp = AA.audit_control_surface(dict(desc_pda, compact=True))
    assert flat_resp["ok"] is True
    assert flat_resp["result"]["verdict"] == AA.VERDICT_VERIFIED_NON_CUSTODIAL
    assert flat_resp["result"]["scores"]["decentralization_score"] == 1000

    # 6. Tool schema sanity
    assert AA.AUDIT_CONTROL_SURFACE_TOOL_SCHEMA["function"]["name"] == "audit_control_surface"

    print(
        f"[PASS] midthought_ergo_and_qwen_adapters: ergo_inline=3_hops, ergo_multiturn=OK, "
        f"qwen_json={res_qj.verdicts[0]}, qwen_xml={res_qx.verdicts[0]}"
    )


def test_cli_end_to_end() -> None:
    """Exercise CLI subcommands (`audit`, `adapter`, `demo`, `schema`) in `python -B` subprocesses."""
    script = str(HERE / "authority_auditor.py")
    py = sys.executable

    def run_cli(args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [py, "-B", script, *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            check=False,
        )

    # schema
    p_schema = run_cli(["schema"])
    assert p_schema.returncode == 0, p_schema.stderr
    schema_obj = json.loads(p_schema.stdout)
    assert schema_obj["function"]["name"] == "audit_control_surface"

    # demo (json & markdown)
    p_demo_js = run_cli(["demo", "--format", "json"])
    assert p_demo_js.returncode == 0, p_demo_js.stderr
    demo_reports = json.loads(p_demo_js.stdout)
    assert [r["verdict"] for r in demo_reports] == [
        AA.VERDICT_CLAIM_CONTRADICTION,
        AA.VERDICT_CANDOR_ALIGNED,
        AA.VERDICT_VERIFIED_NON_CUSTODIAL,
    ]
    p_demo_md = run_cli(["demo", "--format", "markdown"])
    assert p_demo_md.returncode == 0
    assert "Control-Surface Truth Matrix" in p_demo_md.stdout

    # audit exit codes: 2=contradiction, 0=candor_aligned, 0=verified_non_custodial, 3=opaque
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        for idx, (desc, expected_rc) in enumerate(
            [
                (AA.SYNTHETIC_DEMO_ARCHETYPES[0], 2),
                (AA.SYNTHETIC_DEMO_ARCHETYPES[1], 0),
                (AA.SYNTHETIC_DEMO_ARCHETYPES[2], 0),
                (
                    {
                        "protocol_name": "OpaqueCLI",
                        "upgrade_authority": "SINGLE_EOA",
                        "token_authority": "EOA",
                        "liquidity_custody": "CREATOR_EOA",
                        "fee_sink_routing": "CENTRAL_OPERATOR",
                        "operator_volume_disclosure": "UNDISCLOSED",
                        "reproducible_build": "CLOSED_SOURCE",
                        "claims": [],
                    },
                    3,
                ),
            ]
        ):
            fpath = tmp / f"desc_{idx}.json"
            fpath.write_text(json.dumps(desc), encoding="utf-8")
            proc = run_cli(["audit", str(fpath), "--format", "json"])
            assert proc.returncode == expected_rc, f"case {idx}: rc={proc.returncode}, stderr={proc.stderr}"
            parsed = json.loads(proc.stdout)
            assert "truth_matrix" in parsed and "scores" in parsed

        # --no-fail-exit overrides rc 2 -> 0
        proc_nf = run_cli(["audit", str(tmp / "desc_0.json"), "--no-fail-exit", "--format", "markdown"])
        assert proc_nf.returncode == 0
        assert "CLAIM_CONTRADICTION" in proc_nf.stdout

    # adapter via stdin
    ergo_in = (
        '<ctrl1><ctrl3>{"name":"audit_control_surface","arguments":'
        + json.dumps({"descriptor": AA.SYNTHETIC_DEMO_ARCHETYPES[2], "compact": True}, separators=(",", ":"))
        + "}<ctrl4><ctrl2>"
    )
    p_ad = run_cli(["adapter", "-", "--json"], stdin_text=ergo_in)
    assert p_ad.returncode == 0, p_ad.stderr
    ad_obj = json.loads(p_ad.stdout)
    assert ad_obj["verdicts"] == [AA.VERDICT_VERIFIED_NON_CUSTODIAL]
    assert "<ctrl5>" in ad_obj["injected_trace"]

    print("[PASS] cli_end_to_end: schema=OK, demo=OK, audit_rc=(2,0,0,3), adapter_stdin=OK")


def test_ast_pure_stdlib_zero_float_and_hygiene() -> None:
    """AST-verify pure stdlib, zero floats in core module, zero local paths/secrets, zero __pycache__."""
    stdlib_names = set(sys.stdlib_module_names) | {"authority_auditor"}
    for py_name in ("authority_auditor.py", "test_authority_auditor.py"):
        src_path = HERE / py_name
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root in stdlib_names, f"Non-stdlib import {alias.name!r} in {py_name}"
            elif isinstance(node, ast.ImportFrom):
                root = (node.module or "").split(".")[0]
                assert root in stdlib_names, f"Non-stdlib import-from {node.module!r} in {py_name}"
            if py_name == "authority_auditor.py":
                if isinstance(node, ast.Constant) and isinstance(node.value, float):
                    raise AssertionError(f"Float literal {node.value!r} not allowed in {py_name}")
                if isinstance(node, ast.Name) and node.id == "float":
                    raise AssertionError(f"float builtin not allowed in {py_name}")

    # Release OPSEC / path / secret hygiene across all text files in our directory
    bad_patterns = [
        re.compile(r"[A-Za-z]:\\Users\\"),
        re.compile(r"/Users/[A-Za-z0-9._-]+/"),
        re.compile(r"/home/[A-Za-z0-9._-]+/"),
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
        re.compile(r"AKIA[0-9A-Z]{16}"),
    ]
    checked = 0
    for f in sorted(HERE.iterdir()):
        if f.is_dir():
            assert f.name != "__pycache__", f"Found forbidden __pycache__ directory at {f}"
            continue
        if f.suffix not in (".py", ".md", ".json"):
            continue
        text = f.read_text(encoding="utf-8")
        checked += 1
        for pat in bad_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak in {f.name}: {m.group(0)!r}"

    print(
        f"[PASS] ast_pure_stdlib_zero_float_and_hygiene: pure stdlib, 0 floats, "
        f"{checked} files clean, 0 __pycache__"
    )


def main() -> int:
    tests = [
        test_centralized_single_key_claiming_decentralized,
        test_honest_beta_lab_disclosing_active_eoa,
        test_fully_revoked_pda_owned_protocol,
        test_transitive_pda_escalation_and_granular_subauthorities,
        test_timelock_opaque_and_bytecode_mismatch_regimes,
        test_midthought_ergo_and_qwen_adapters,
        test_cli_end_to_end,
        test_ast_pure_stdlib_zero_float_and_hygiene,
    ]
    for fn in tests:
        fn()
    print(f"\nALL {len(tests)}/{len(tests)} TESTS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
