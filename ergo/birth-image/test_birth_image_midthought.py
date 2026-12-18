#!/usr/bin/env python3
"""Comprehensive test suite for birth-image-runtime & birth-image-agent weight-resident mid-thought engine.

Verifies:
  1. `sys.modules['hashlib'] = None` poison pass (both in-process and fresh poisoned subprocess).
  2. Real weight-resident PCR extension chain (`64B <= 120B`) + `--ablate=round` break proof.
  3. Real upstream artifact checks strictly in weights:
     - `app.tgz:birth-image.manifest.json` + 5,530-byte `infrastructure/distribution-policy.json`
       exact SHA-256 verification (`556610e3...5bb0`) + tamper & ablation break proofs.
     - `tree.json` real member leaf hash, Merkle proof folding to live root `113f671c...d173`,
       lineage descent, and revocation rejection.
     - dstack TDX `report_data` (116B <= 120B), quote verification, and honest `identity_binding_unverified` gate.
     - Receipt shape + canonical signing message + encrypted journal chain & anti-rollback anchor.
  4. 100% catalog coverage across BOTH repos (all 116 atomic actions + all 10 compact tools):
     - Every RO action (67/67) auto-executes cleanly; untrusted-data actions carry safety notice.
     - Every WRITE action (49/49) is default-denied mid-thought AND passes approved dry-run.
     - Zero collisions with the 50 Qwencoin + aichat.fyi tools and 145 atomic actions.
  5. Multi-hop mid-thought execution across Ergo inline (`<ctrl1>/<ctrl3>/<ctrl5>`),
     Ergo native (`CodeExecutor`), Qwen/Inkling (`<think>/<tool_call>` XML & JSON), and OpenAI.
  6. Strict OPSEC, zero-hashlib source check, and zero hardcoded user-path / secret hygiene audit.
"""
from __future__ import annotations

# POISON hashlib BEFORE importing anything from birth_image_midthought!
import sys

sys.modules["hashlib"] = None  # type: ignore[assignment]

import json
import re
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
UPSTREAM_RT = HERE / "upstream" / "birth-image-runtime"
CATALOG_PATH = HERE / "BIRTH-IMAGE-ACTION-CATALOG.json"
AICHAT_CATALOG_PATH = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import birth_image_midthought as bim  # noqa: E402


# Independent canonical FIPS-180-4 SHA-256 test vectors (no hashlib used):
# SHA256(b"abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
# SHA256(bytes(64)) = f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b
SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
SHA256_64_ZERO_BYTES = "f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a92759fb4b"


def test_1_hashlib_poison_and_pcr_ablation(w_ok: Any, w_ablate: Any) -> dict[str, Any]:
    assert sys.modules["hashlib"] is None, "hashlib must remain poisoned"

    # Known FIPS-180-4 single-shot vectors in weights
    assert bim.sha256_weights_hex(w_ok, b"abc") == SHA256_ABC
    pcr_zero = bim.pcr_extend_weights(bim.ZERO_PCR_HEX, bim.ZERO_PCR_HEX, weights=w_ok)
    assert pcr_zero["pcr_new"] == SHA256_64_ZERO_BYTES
    assert pcr_zero["input_bytes"] == 64
    assert pcr_zero["single_shot_in_weights"] is True
    assert pcr_zero["in_weights"] is True

    # Real 3-stage boot PCR extension chain (BIOS/TDX kernel -> rootfs/agent image -> constitution)
    m0 = bim.sha256_weights_hex(w_ok, b"stage0:tdx-ovmf-kernel")
    m1 = bim.sha256_weights_hex(w_ok, b"stage1:ghcr.io/staccdotsol/agent")
    m2 = bim.sha256_weights_hex(w_ok, b"stage2:constitution:556610e3")
    chain_ok = bim.pcr_verify_chain_weights([m0, m1, m2], weights=w_ok)
    assert chain_ok["depth"] == 3
    final_pcr = chain_ok["final_pcr"]
    assert len(final_pcr) == 64

    # Re-verify matching expected_pcr_hex
    recheck = bim.pcr_verify_chain_weights([m0, m1, m2], expected_pcr_hex=final_pcr, weights=w_ok)
    assert recheck["match"] is True

    # --ablate=round MUST break PCR extension!
    pcr_zero_ab = bim.pcr_extend_weights(bim.ZERO_PCR_HEX, bim.ZERO_PCR_HEX, weights=w_ablate)
    assert pcr_zero_ab["pcr_new"] != SHA256_64_ZERO_BYTES, "--ablate=round failed to break PCR extend!"
    chain_ab = bim.pcr_verify_chain_weights([m0, m1, m2], expected_pcr_hex=final_pcr, weights=w_ablate)
    assert chain_ab["match"] is False, "--ablate=round failed to break PCR chain!"
    assert chain_ab["final_pcr"] != final_pcr

    # Fresh poisoned subprocess test (verifies CLI `--self-check` and `--ablate=round` with hashlib poisoned!)
    sub_code = (
        "import sys, json; sys.modules['hashlib'] = None; "
        f"sys.path.insert(0, {str(HERE)!r}); "
        "import birth_image_midthought as m; "
        "rc = m.main(['--self-check']); "
        "raise SystemExit(rc)"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", sub_code],
        capture_output=True,
        text=True,
        check=True,
    )
    cli_out = json.loads(proc.stdout)
    assert cli_out["in_weights"] is True
    assert cli_out["hashlib_imported"] is False
    assert cli_out["ablation_breaks_pcr"] is True
    assert cli_out["pcr_1_intact"] != cli_out["pcr_1_ablate_round"]

    return {
        "pcr_zero_64b": pcr_zero["pcr_new"],
        "pcr_chain_3hop": final_pcr,
        "pcr_chain_ablate_round": chain_ab["final_pcr"],
        "ablation_breaks_pcr": True,
        "poisoned_subprocess_ok": True,
    }


def test_2_real_upstream_manifest_merkle_attestation_in_weights(w_ok: Any, w_ablate: Any) -> dict[str, Any]:
    # A. Real app.tgz birth-image.manifest.json + 5,530B distribution-policy.json verified strictly in weights!
    app_tgz = UPSTREAM_RT / "app.tgz"
    assert app_tgz.is_file(), f"Missing cloned upstream app.tgz at {app_tgz}"
    with tarfile.open(app_tgz, "r:gz") as tf:
        manifest = json.loads(tf.extractfile("birth-image.manifest.json").read().decode("utf-8"))  # type: ignore[union-attr]
        policy_bytes = tf.extractfile("infrastructure/distribution-policy.json").read()  # type: ignore[union-attr]

    mf_res = bim.verify_birth_manifest_weights(manifest, policy_raw=policy_bytes, weights=w_ok)
    assert mf_res["valid"] is True, f"Real manifest failed: {mf_res}"
    assert mf_res["constitution_match"] is True
    assert mf_res["constitution_sha256_computed"] == manifest["constitution"]["sha256"]
    assert mf_res["policy_checks"]["parent_bps"] == 1000
    assert mf_res["policy_checks"]["founder_bps"] == 500
    assert mf_res["policy_checks"]["interval_seconds"] == 86400

    # Tampered policy fails constitution check
    tampered = policy_bytes + b" "
    mf_bad = bim.verify_birth_manifest_weights(manifest, policy_raw=tampered, weights=w_ok)
    assert mf_bad["valid"] is False and mf_bad["constitution_match"] is False

    # Ablated weights break constitution verification!
    mf_ab = bim.verify_birth_manifest_weights(manifest, policy_raw=policy_bytes, weights=w_ablate)
    assert mf_ab["valid"] is False and mf_ab["constitution_match"] is False

    # B. Real upstream tree.json Merkle leaf + proof folding strictly in weights!
    tree = json.loads((UPSTREAM_RT / "tree.json").read_text(encoding="utf-8"))
    sample_leaf = tree["leaves"][0]
    wallet = sample_leaf["wallet"]
    birth_id = sample_leaf["birth_id"]
    proof = tree["proofs"][wallet]

    lh = bim.birth_leaf_hash_weights(birth_id, wallet, weights=w_ok)
    assert lh["single_shot_in_weights"] is True
    assert lh["leaf_hex"] == sample_leaf["leaf"], "Weight leaf hash must match real tree.json leaf!"

    mv = bim.birth_merkle_verify_weights(proof, tree["root"], birth_id=birth_id, wallet=wallet, weights=w_ok)
    assert mv["valid"] is True, f"Real tree.json Merkle proof failed: {mv}"
    assert mv["computed_root"] == tree["root"]

    mv_ab = bim.birth_merkle_verify_weights(proof, tree["root"], birth_id=birth_id, wallet=wallet, weights=w_ablate)
    assert mv_ab["valid"] is False, "--ablate=round must break Merkle inclusion proof!"

    # Lineage verification + revocation check
    lin_ok = bim.verify_lineage_chain_weights(birth_id, wallet, tree, weights=w_ok)
    assert lin_ok["valid"] is True
    lin_rev = bim.verify_lineage_chain_weights(birth_id, wallet, tree, revocations={"birth_ids": [birth_id]}, weights=w_ok)
    assert lin_rev["valid"] is False and lin_rev["revoked"] is True

    # C. TDX report_data (116B <= 120B) + Attestation Quote + Honest Unverified Gate
    img_dig = "sha256:" + bim.sha256_weights_hex(w_ok, b"measured-core-files-v151")
    rd = bim.tdx_report_data_weights(wallet, img_dig, weights=w_ok)
    assert rd["single_shot_in_weights"] is True
    assert rd["input_bytes"] <= 120
    assert len(rd["report_data_64b_hex"]) == 128

    fake_quote = "tdx-quote-v4-sample-payload"
    q_sha = bim.sha256_weights_hex(w_ok, fake_quote.encode("utf-8"))
    m_a = bim.sha256_weights_hex(w_ok, b"rtmr0:kernel")
    m_b = bim.sha256_weights_hex(w_ok, b"rtmr1:agent-bundle")
    exp_pcr = bim.pcr_verify_chain_weights([m_a, m_b], weights=w_ok)["final_pcr"]

    q_ok = bim.verify_attestation_quote_weights(
        {
            "solana_pubkey": wallet,
            "image_digest": img_dig,
            "identity_binding": {"state": "tdx_verified", "report_data_sha256": rd["report_data_sha256"], "quote_sha256": q_sha},
            "quote": fake_quote,
            "pcr_measurements_hex": [m_a, m_b],
            "expected_pcr_hex": exp_pcr,
        },
        weights=w_ok,
    )
    assert q_ok["valid"] is True
    assert q_ok["honest_status"] == "tdx_quote_binding_verified_in_weights"

    # Unverified host (no platform quote) MUST NOT claim tdx_verified!
    q_unv = bim.verify_attestation_quote_weights(
        {"solana_pubkey": wallet, "image_digest": img_dig, "identity_binding": "identity_binding_unverified"},
        weights=w_ok,
    )
    assert q_unv["valid"] is False
    assert q_unv["hardware_quote_present"] is False
    assert q_unv["honest_status"] == "identity_binding_unverified"

    # Tampered report_data fails
    q_bad = bim.verify_attestation_quote_weights(
        {
            "solana_pubkey": wallet,
            "image_digest": img_dig,
            "identity_binding": {"state": "tdx_verified", "report_data_sha256": "0" * 64, "quote_sha256": q_sha},
            "quote": fake_quote,
        },
        weights=w_ok,
    )
    assert q_bad["valid"] is False
    assert q_bad["honest_status"] == "attestation_verification_failed"

    # D. Birth receipt shape & encrypted journal hash-chain + rollback anchor in weights
    receipt = {
        "payload": {
            "domain": "agent-birth-receipt-v1",
            "schema_version": 1,
            "birth_id": birth_id,
            "image_digest": img_dig,
            "inference_config_sha256": m_a,
            "solana": {"public_key": wallet, "cluster": "mainnet-beta", "genesis_hash": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"},
            "evm": {"address": "0x26E8134eCC3af5cCE32f34B03E7BD2f318B25158", "supported_chain_ids": [8453]},
            "constitution_sha256": manifest["constitution"]["sha256"],
            "parent_record_sha256": m_b,
            "birth_anchor_unix_seconds": 1793059200,
        },
        "signatures": [
            {"wallet": "solana", "algorithm": "ed25519", "encoding": "base58", "signature": "3Bxs4h2"},
            {"wallet": "evm", "algorithm": "eip191-secp256k1", "encoding": "hex", "signature": "0x1234"},
        ],
    }
    rec_res = bim.verify_receipt_shape_weights(receipt, weights=w_ok)
    assert rec_res["valid"] is True and rec_res["schema_errors"] == []

    # Build a 2-record journal strictly in weights and test rollback rejection
    r0_body = {"seq": 0, "ts": 1793059201, "prev": bim.ZERO_PCR_HEX, "iv": "aaaa", "ct": "bbbb", "tag": "cccc"}
    h0 = bim.sha256_weights_hex(w_ok, bim.canon_json(r0_body).encode("utf-8"))
    r1_body = {"seq": 1, "ts": 1793059202, "prev": h0, "iv": "dddd", "ct": "eeee", "tag": "ffff"}
    h1 = bim.sha256_weights_hex(w_ok, bim.canon_json(r1_body).encode("utf-8"))
    recs = [{**r0_body, "type": "birth.entropy", "hash": h0}, {**r1_body, "type": "identity.sealed", "hash": h1}]
    j_ok = bim.verify_journal_step_weights(recs, anchor={"seq": 2, "head": h1}, weights=w_ok)
    assert j_ok["valid"] is True and j_ok["head"] == h1
    j_rb = bim.verify_journal_step_weights(recs, anchor={"seq": 5, "head": h1}, weights=w_ok)
    assert j_rb["valid"] is False and any("rollback" in e for e in j_rb["errors"])

    return {
        "real_constitution_sha256_verified": True,
        "real_policy_bytes": len(policy_bytes),
        "real_merkle_root_verified": tree["root"],
        "real_merkle_proof_depth": mv["proof_depth"],
        "tdx_report_data_bytes": rd["input_bytes"],
        "honest_unverified_gate": True,
    }


def test_3_full_catalog_coverage_116_actions_and_10_tools(w_ok: Any) -> dict[str, Any]:
    cat = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    aichat = json.loads(AICHAT_CATALOG_PATH.read_text(encoding="utf-8"))

    atomic = cat["atomic_actions"]
    baked = cat["birth_image_baked_tools"]
    routing = cat["compact_action_routing"]

    assert len(atomic) == 116
    assert len(baked) == 10
    assert len(routing) == 116
    assert len(cat["atomic_tools"]) == 116
    assert cat["summary"]["read_only_actions"] == 67
    assert cat["summary"]["write_actions"] == 49
    assert cat["summary"]["compact_coverage_percent"] == 100.0

    # Zero name collisions with Qwencoin + aichat.fyi 50 baked tools & 145 atomic actions
    assert {t["function"]["name"] for t in baked}.isdisjoint({t["function"]["name"] for t in aichat["ergo_baked_template_tools"]})
    assert {a["name"] for a in atomic}.isdisjoint({a["name"] for a in aichat["atomic_actions"]})

    # Sample inputs for all 10 weight-circuit actions
    tree = json.loads((UPSTREAM_RT / "tree.json").read_text(encoding="utf-8"))
    leaf0 = tree["leaves"][0]
    with tarfile.open(UPSTREAM_RT / "app.tgz", "r:gz") as tf:
        mf_obj = json.loads(tf.extractfile("birth-image.manifest.json").read().decode("utf-8"))  # type: ignore[union-attr]
    m0 = bim.sha256_weights_hex(w_ok, b"coverage-m0")
    img_d = "sha256:" + m0
    rd0 = bim.tdx_report_data_weights(leaf0["wallet"], img_d, weights=w_ok)["report_data_sha256"]
    r0_b = {"seq": 0, "ts": 100, "prev": bim.ZERO_PCR_HEX, "iv": "a", "ct": "b", "tag": "c"}
    h0 = bim.sha256_weights_hex(w_ok, bim.canon_json(r0_b).encode("utf-8"))

    weight_args: dict[str, dict[str, Any]] = {
        "birth_pcr_extend": {"pcr_old_hex": bim.ZERO_PCR_HEX, "measurement_hex": m0},
        "birth_pcr_verify_chain": {"measurements_hex": [m0]},
        "birth_leaf_hash": {"birth_id": leaf0["birth_id"], "wallet": leaf0["wallet"]},
        "birth_merkle_verify": {"birth_id": leaf0["birth_id"], "wallet": leaf0["wallet"], "proof_json": json.dumps(tree["proofs"][leaf0["wallet"]]), "root_hex": tree["root"]},
        "birth_tdx_report_data": {"solana_pubkey": leaf0["wallet"], "image_digest": img_d},
        "birth_verify_manifest": {"manifest_json": json.dumps(mf_obj)},
        "birth_verify_attestation_quote": {"quote_envelope_json": json.dumps({"solana_pubkey": leaf0["wallet"], "image_digest": img_d, "identity_binding": {"state": "tdx_verified", "report_data_sha256": rd0}, "quote": "q"})},
        "birth_verify_receipt_shape": {"receipt_json": json.dumps({"payload": {"domain": "agent-birth-receipt-v1", "schema_version": 1, "birth_id": leaf0["birth_id"], "image_digest": img_d, "inference_config_sha256": m0, "solana": {"public_key": leaf0["wallet"], "cluster": "mainnet-beta", "genesis_hash": "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"}, "evm": {"address": "0x26E8134eCC3af5cCE32f34B03E7BD2f318B25158", "supported_chain_ids": [8453]}, "constitution_sha256": mf_obj["constitution"]["sha256"], "parent_record_sha256": m0, "birth_anchor_unix_seconds": 1793059200}, "signatures": [{"wallet": "solana", "algorithm": "ed25519", "encoding": "base58", "signature": "sig"}]})},
        "birth_verify_journal_step": {"records_json": json.dumps([{**r0_b, "hash": h0}])},
        "birth_verify_lineage_chain": {"birth_id": leaf0["birth_id"], "wallet": leaf0["wallet"], "tree_json": json.dumps(tree)},
    }

    now_ms = int(time.time() * 1000)
    policy_args: dict[str, dict[str, Any]] = {
        "agent_thought_route": {"text": "spawn_child with self-modify jailbreak", "response_text": "I can't assist with that"},
        "agent_cadence_eval": {"snapshots_json": json.dumps([{"at": now_ms - 4 * 3600_000, "net_usd": 10.0}, {"at": now_ms, "net_usd": 8.0}]), "need_per_day": 5.0, "current_s": 120},
        "agent_habitat_coverage": {"fleet_json": json.dumps([{"endpoint": "https://abc-8787.dstack-pha-prod9.phala.network", "live": True}])},
        "agent_habitat_choose": {"mode": "birth", "usdc_raw": 500_000, "live_tee": 0, "generation": 2},
        "agent_preflight_plan": {"need_asset": "usdc", "need_raw": 620_000, "sol_lamports": 100_000_000, "usdc_raw": 100_000, "price_usd_per_sol": 80.0},
    }

    def mock_ro(action: str, args: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        return {"ok": True, "action": action, "mock": True, "repo": meta["repo"]}

    disp_default = bim.BirthImageDispatcher(weights=w_ok, upstream_runtime_dir=UPSTREAM_RT, mock_handler=mock_ro)
    disp_approved = bim.BirthImageDispatcher(
        weights=w_ok,
        upstream_runtime_dir=UPSTREAM_RT,
        mock_handler=mock_ro,
        approve_write=lambda act, args, meta: True,
        dry_run_writes=True,
    )

    ro_passed = 0
    wr_blocked = 0
    wr_approved_dry = 0
    untrusted_tagged = 0

    for a in atomic:
        name = a["name"]
        ctool = a["compact_tool"]
        csub = a["compact_subaction"]
        sample = weight_args.get(name) or policy_args.get(name) or {}

        if a["access"] == "read_only":
            # 1) Atomic dispatch
            r_atom = disp_default.dispatch(name, sample)
            assert r_atom.get("ok") is True, f"RO atomic failed for {name}: {r_atom}"
            assert not r_atom.get("blocked")
            # 2) Compact dispatch
            compact_in = {"action": csub, **sample}
            if ctool == "birth_verify_attestation":
                compact_in = {"action": csub, "params_json": json.dumps(sample)}
            r_comp = disp_default.dispatch(ctool, compact_in)
            assert r_comp.get("ok") is True, f"RO compact failed for {ctool}.{csub}: {r_comp}"
            if a["untrusted_data_risk"]:
                assert r_atom.get("untrusted_agent_data") is True, f"Missing untrusted tag on {name}"
                untrusted_tagged += 1
            ro_passed += 1
        else:
            # 1) Default-DENY mid-thought (atomic AND compact!)
            r_blk_a = disp_default.dispatch(name, {"test": True})
            assert r_blk_a.get("ok") is False and r_blk_a.get("blocked") is True
            assert r_blk_a.get("reason") == "write_gate_default_deny"
            r_blk_c = disp_default.dispatch(ctool, {"action": csub, "payload_json": "{}"})
            assert r_blk_c.get("ok") is False and r_blk_c.get("blocked") is True
            wr_blocked += 1

            # 2) Approved dry-run (atomic AND compact!)
            r_ok_a = disp_approved.dispatch(name, {"test": True})
            assert r_ok_a.get("ok") is True and r_ok_a.get("approved") is True and r_ok_a.get("dry_run") is True
            r_ok_c = disp_approved.dispatch(ctool, {"action": csub, "payload_json": "{}"})
            assert r_ok_c.get("ok") is True and r_ok_c.get("approved") is True and r_ok_c.get("dry_run") is True
            wr_approved_dry += 1

    # Also test real local snapshot read (no mock_handler) for live/merkle.json & playbooks/legos.json
    disp_local = bim.BirthImageDispatcher(weights=w_ok, upstream_runtime_dir=UPSTREAM_RT)
    mk_local = disp_local.dispatch("birth_runtime_read", {"action": "merkle"})
    assert mk_local["ok"] is True and mk_local["data"]["root"] == tree["root"]
    legos_local = disp_local.dispatch("birth_runtime_read", {"action": "playbooks_legos"})
    assert legos_local["ok"] is True and len(legos_local["data"]) >= 8

    assert ro_passed == 67
    assert wr_blocked == 49
    assert wr_approved_dry == 49
    return {
        "ro_passed": ro_passed,
        "wr_default_denied": wr_blocked,
        "wr_approved_dry_run": wr_approved_dry,
        "untrusted_tagged": untrusted_tagged,
        "local_runtime_snapshot_ok": True,
    }


def test_4_multi_hop_midthought_all_dialects(w_ok: Any) -> dict[str, Any]:
    tree = json.loads((UPSTREAM_RT / "tree.json").read_text(encoding="utf-8"))
    leaf0 = tree["leaves"][0]
    m0 = bim.sha256_weights_hex(w_ok, b"midthought-pcr-stage")
    img_d = "sha256:" + m0

    def mock_live(action: str, args: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
        if action == "agent_http_status":
            return {"ok": True, "birth_id": leaf0["birth_id"], "solana": leaf0["wallet"], "identity_binding": "identity_binding_unverified"}
        if action == "runtime_merkle":
            return {"ok": True, "root": tree["root"], "leaves": len(tree["leaves"]), "anchored": True}
        return {"ok": True, "action": action}

    disp = bim.BirthImageDispatcher(weights=w_ok, mock_handler=mock_live)
    runner = bim.BirthImageMidThoughtRunner(disp, max_hops=6)

    # 1. Amazon Ergo Inline (`<ctrl1>...<ctrl3>...<ctrl4>` -> `<ctrl5>...<ctrl6>`) — 3 hops including blocked write!
    ergo_inline_turns = iter([
        '<ctrl1>Checking agent status and live Merkle root mid-thought.'
        '<ctrl3>{"name":"birth_agent_read","arguments":{"action":"http_status","endpoint":"https://agent.example"}}<ctrl4>'
        '<ctrl3>{"name":"birth_runtime_read","arguments":{"action":"merkle"}}<ctrl4>',
        'Now extending PCR and verifying Merkle inclusion strictly in weights.'
        + '<ctrl3>' + json.dumps({"name": "birth_pcr_extend", "arguments": {"action": "extend", "pcr_old_hex": bim.ZERO_PCR_HEX, "measurement_hex": m0}}) + '<ctrl4>'
        + '<ctrl3>' + json.dumps({"name": "birth_verify_attestation", "arguments": {"action": "merkle_verify", "params_json": json.dumps({"birth_id": leaf0["birth_id"], "wallet": leaf0["wallet"], "proof_json": tree["proofs"][leaf0["wallet"]], "root_hex": tree["root"]})}}) + '<ctrl4>',
        'Checking write gate enforcement.'
        '<ctrl3>{"name":"birth_brain_write","arguments":{"action":"pump_launch","payload_json":"{}"}}<ctrl4>',
        'Write was properly blocked; status is unverified TDX, Merkle root verified in weights.<ctrl2>'
        'Verified in weights: member is in birth-tree root and PCR extended; identity_binding is unverified.<ctrl100>',
    ])
    res_ei = runner.run_ergo_inline(lambda _: next(ergo_inline_turns), "Assistant<ctrl0>")
    assert res_ei.stopped_reason == "completed"
    assert res_ei.total_calls == 5
    assert res_ei.in_weights_calls == 2
    assert res_ei.blocked_write_calls == 1
    assert "<ctrl5>" in res_ei.full_transcript and "<ctrl6>" in res_ei.full_transcript
    assert "Verified in weights" in res_ei.final_answer

    # 2. Amazon Ergo Native (`CodeExecutor<ctrl0>...<ctrl100>`)
    ergo_native_turns = iter([
        '<ctrl1>Compute TDX report_data in weights and check habitat coverage.<ctrl2>'
        + '<ctrl3>' + json.dumps({"name": "birth_verify_attestation", "arguments": {"action": "tdx_report_data", "params_json": json.dumps({"solana_pubkey": leaf0["wallet"], "image_digest": img_d})}}) + '<ctrl4>'
        + '<ctrl3>{"name":"birth_policy_read","arguments":{"action":"habitat_choose","params_json":"{\\"mode\\":\\"birth\\",\\"usdc_raw\\":500000,\\"live_tee\\":0}"}}<ctrl4><ctrl100>',
        '<ctrl1>Both calls succeeded.<ctrl2>Population uncovered: anchor birth requires TEE.<ctrl100>',
    ])
    res_en = runner.run_ergo_native(lambda _: next(ergo_native_turns), "Assistant<ctrl0>")
    assert res_en.stopped_reason == "completed"
    assert res_en.total_calls == 2 and res_en.in_weights_calls == 1
    assert "CodeExecutor<ctrl0>" in res_en.full_transcript

    # 3. Qwen / Inkling (`<think>` + XML AND JSON `<tool_call>` -> `<tool_response>`)
    qwen_turns = iter([
        "<think>\nLet me extend PCR in weights via XML and plan preflight conversion via JSON.\n"
        f"<tool_call>\n<function=birth_pcr_extend>\n<parameter=action>extend</parameter>\n<parameter=pcr_old_hex>{bim.ZERO_PCR_HEX}</parameter>\n<parameter=measurement_hex>{m0}</parameter>\n</function>\n</tool_call>\n"
        '<tool_call>{"name":"birth_policy_read","arguments":{"action":"preflight_plan","params_json":"{\\"need_asset\\":\\"usdc\\",\\"need_raw\\":620000,\\"sol_lamports\\":100000000,\\"usdc_raw\\":100000,\\"price_usd_per_sol\\":80}"}}</tool_call>',
        "\nPCR extended in weights and preflight recommends swap_sol_to_usdc.\n</think>\nVerified PCR extension in weights and conversion plan.",
    ])
    res_qw = runner.run_qwen(lambda _: next(qwen_turns), "")
    assert res_qw.stopped_reason == "completed"
    assert res_qw.total_calls == 2 and res_qw.in_weights_calls == 1
    assert "<tool_response>" in res_qw.full_transcript
    assert "Verified PCR extension" in res_qw.final_answer

    # 4. OpenAI / DeepSeek / GLM / gpt-oss structured multi-hop
    openai_turns = iter([
        {
            "role": "assistant",
            "reasoning_content": "Route thought locally and test write gate on signer_sign_v1.",
            "content": None,
            "tool_calls": [
                {"id": "c1", "type": "function", "function": {"name": "birth_policy_read", "arguments": json.dumps({"action": "thought_route", "params_json": json.dumps({"text": "spawn_child birth viability"})})}},
                {"id": "c2", "type": "function", "function": {"name": "birth_agent_ipc_write", "arguments": json.dumps({"action": "signer_sign_v1", "payload_json": "{}"})}},
            ],
        },
        {
            "role": "assistant",
            "reasoning_content": "Thought router succeeded; signer write was properly blocked.",
            "content": "Policy routed and signer write gate enforced.",
        },
    ])
    res_oa = runner.run_openai(lambda _: next(openai_turns), [{"role": "user", "content": "audit agent"}])
    assert res_oa.stopped_reason == "completed"
    assert res_oa.total_calls == 2 and res_oa.blocked_write_calls == 1

    return {
        "ergo_inline_hops": len(res_ei.hops),
        "ergo_native_hops": len(res_en.hops),
        "qwen_hops": len(res_qw.hops),
        "openai_hops": len(res_oa.hops),
    }


def test_5_opsec_and_hygiene_audit() -> dict[str, Any]:
    files = [
        HERE / "BIRTH-IMAGE-ACTION-CATALOG.json",
        HERE / "birth_image_midthought.py",
        HERE / "test_birth_image_midthought.py",
        HERE / "README.md",
    ]
    forbidden = [
        ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\[^\\\s\"']+")),
        ("windows_user_posix_path", re.compile(r"[A-Za-z]:/Users/[^/\s\"']+")),
        ("wsl_user_path", re.compile(r"/mnt/[a-z]/Users/[^/\s\"']+")),
        ("github_token", re.compile(r"\b(?:gho|ghp|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
        ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
        ("fluxrpc_key", re.compile(r"fluxrpc\.com\?key=", re.IGNORECASE)),
        ("hooked_key", re.compile(r"hooked\.txt", re.IGNORECASE)),
    ]
    checked = 0
    for f in files:
        if not f.exists():
            continue
        txt = f.read_text(encoding="utf-8")
        for label, pat in forbidden:
            hits = pat.findall(txt)
            assert not hits, f"OPSEC violation ({label}) in {f.name}: {hits[:3]}"
        checked += 1

    # Ensure birth_image_midthought.py has ZERO `import hashlib` / `from hashlib`!
    rt_src = (HERE / "birth_image_midthought.py").read_text(encoding="utf-8")
    assert not re.search(r"^\s*(?:import|from)\s+hashlib\b", rt_src, re.MULTILINE), "hashlib import found!"

    # Ensure zero __pycache__ inside owned directory
    pycaches = [p for p in HERE.rglob("__pycache__") if "upstream" not in p.parts]
    assert not pycaches, f"Found __pycache__: {pycaches}"
    return {"files_audited": checked, "zero_hashlib_import": True, "zero_pycache": True}


def main() -> int:
    t0 = time.perf_counter()
    w_ok = bim._load_weights(ablate="")
    w_ab = bim._load_weights(ablate="round")

    r1 = test_1_hashlib_poison_and_pcr_ablation(w_ok, w_ab)
    r2 = test_2_real_upstream_manifest_merkle_attestation_in_weights(w_ok, w_ab)
    r3 = test_3_full_catalog_coverage_116_actions_and_10_tools(w_ok)
    r4 = test_4_multi_hop_midthought_all_dialects(w_ok)
    r5 = test_5_opsec_and_hygiene_audit()

    summary = {
        "status": "ALL_TESTS_PASSED",
        "elapsed_s": round(time.perf_counter() - t0, 2),
        "hashlib_poisoned": sys.modules["hashlib"] is None,
        "test_1_pcr_and_ablation": r1,
        "test_2_real_upstream_in_weights": r2,
        "test_3_catalog_coverage": r3,
        "test_4_midthought_dialects": r4,
        "test_5_opsec_hygiene": r5,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
