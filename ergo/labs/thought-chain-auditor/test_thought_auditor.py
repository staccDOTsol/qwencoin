#!/usr/bin/env python3
"""Comprehensive verification suite for `thought_chain_auditor.py`.

Tests (strictly offline & live on `artifacts/model-qwencoin-circuits.safetensors`, ZERO `hashlib`):
  1. AST zero-`hashlib` / zero-external-crypto verification + release path/secret hygiene.
  2. Live 252-tensor shard load + baked 145-action catalog parity against `AICHAT-FYI-ACTION-CATALOG.json`.
  3. Grounded multi-hop Amazon Ergo traces (inline `<ctrl1>..<ctrl3>..<ctrl4><ctrl5>..<ctrl6>..<ctrl2>`
     AND multi-turn `CodeExecutor<ctrl0>..<ctrl100>`) -> `GROUNDED_PASS` + deterministic PoGT Merkle root,
     compact `qwg/pogt` payload, and verified inclusion proofs for every step (plus tamper rejection).
  4. Grounded multi-hop Qwen/Inkling traces (both XML `<function=...>` and JSON `<tool_call>`) ->
     `GROUNDED_PASS` + verified PoGT Merkle inclusion proofs.
  5. Hallucinated hashes, tampered tool results, unbacked 64-hex digests, falsified `verify_pow`,
     and hallucinated Bech32m addresses -> `HALLUCINATION_CAUGHT` (plus grounded invalid-address reporting).
  6. Unauthorized write tools (direct & compact multiplexers) + unknown/uncatalogued tools ->
     `POLICY_VIOLATION_CAUGHT` (plus explicit `authorized_writes` pass).
  7. Live weight-circuit ablation proof (`ablate="round"`) + CLI end-to-end exit codes (`0`, `2`, `3`).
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
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402
import thought_chain_auditor as TCA  # noqa: E402

SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
CATALOG_PATH = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"

# Canonical FIPS-180-4 / Qwencoin / BIP-350 deterministic vectors (zero hashlib needed)
ABC_HEX = "616263"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"

HELLO_HEX = "68656c6c6f"
HELLO_SHA256 = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"

GENESIS_HDR80_HEX = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227,
        232, 100, 108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255,
        0, 32, 6, 0, 0, 0,
    ]
).hex()
GENESIS_POW_HEX = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"

V2_HDR80_HEX = (
    bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
).hex()
V2_POW_HEX = "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"

VALID_BECH32M_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
VALID_BECH32M_PROG = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
BAD_BECH32M_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jjq"


def test_ast_zero_hashlib_and_hygiene() -> None:
    """AST-verify ZERO hashlib/crypto imports or references + zero hardcoded user paths/secrets."""
    forbidden_mods = {"hashlib", "hmac", "Crypto", "cryptography", "_hashlib", "_sha256"}
    for py_name in ("thought_chain_auditor.py", "test_thought_auditor.py"):
        src_path = HERE / py_name
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    assert root_mod not in forbidden_mods, f"Forbidden import {alias.name!r} in {py_name}"
            elif isinstance(node, ast.ImportFrom):
                root_mod = (node.module or "").split(".")[0]
                assert root_mod not in forbidden_mods, f"Forbidden import-from {node.module!r} in {py_name}"
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden_mods, f"Forbidden identifier {node.id!r} in {py_name}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                    raise AssertionError(f"Dynamic __import__ not allowed in {py_name}")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                    raise AssertionError(f"Dynamic import_module not allowed in {py_name}")

    # Release hygiene across all files in our directory
    bad_patterns = [
        re.compile(r"[A-Za-z]:\\Users\\"),
        re.compile(r"/Users/[A-Za-z0-9._-]+/"),
        re.compile(r"hf_[A-Za-z0-9]{20,}"),
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        re.compile(r"sk-[A-Za-z0-9]{20,}"),
    ]
    checked = 0
    for f in sorted(HERE.iterdir()):
        if not f.is_file() or f.suffix not in (".py", ".md", ".json"):
            continue
        text = f.read_text(encoding="utf-8")
        checked += 1
        for pat in bad_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak in {f.name}: {m.group(0)!r}"

    print(f"[PASS] ast_zero_hashlib_and_hygiene: 0 hashlib/crypto imports, {checked} files clean")


def test_live_shard_and_catalog_parity(auditor: TCA.ThoughtChainAuditor) -> None:
    """Verify live 252-tensor shard load, FIPS SHA-256 in weights, and 145-action catalog parity."""
    assert len(auditor.weights.reader.tensor_names()) == 252
    assert auditor.catalog.action_count == 145
    assert auditor.catalog.parity_checked is True
    assert auditor.catalog.parity_ok is True

    ro_count = sum(1 for a in auditor.catalog.atomic_by_name.values() if a["access"] == "read_only")
    wr_count = sum(1 for a in auditor.catalog.atomic_by_name.values() if a["access"] == "write")
    assert ro_count == 111 and wr_count == 34

    # Live FIPS-180-4 SHA-256("abc") strictly via 164 sparse predicate-step weight tensors
    got = auditor.merkle.sha256_exact(b"abc").hex()
    assert got == ABC_SHA256, f"Weight SHA-256('abc') mismatch: {got}"

    # Verify arbitrary-length streaming hash (>120B) runs strictly through weight SHA-256
    long_payload = b"Qwencoin PoGT weight-resident streaming hash test payload! " * 6  # 354 bytes > 120B
    d1 = auditor.merkle.hash_stream(TCA.DOMAIN_LEAF_CONTENT, long_payload)
    d2 = auditor.merkle.hash_stream(TCA.DOMAIN_LEAF_CONTENT, long_payload)
    d3 = auditor.merkle.hash_stream(TCA.DOMAIN_LEAF_CONTENT, long_payload + b"!")
    assert len(d1) == 32 and d1 == d2 and d1 != d3

    print(
        f"[PASS] live_shard_and_catalog_parity: 252 tensors, 145 actions (111 RO / 34 W), "
        f"parity=OK, streaming_hash(354B)={d1.hex()[:16]}..."
    )


def test_ergo_grounded_multihop_pass(auditor: TCA.ThoughtChainAuditor) -> None:
    """Grounded multi-hop Amazon Ergo inline & multi-turn traces -> GROUNDED_PASS + Merkle proofs."""
    # Precompute exact weight-resident double_sha256("qwencoin") and verify_pow(genesis) from weights
    qw_hex = b"qwencoin".hex()
    qw_dsha = auditor.weights.double_sha256_bytes(b"qwencoin")
    pow_res = auditor.weights.verify_pow_header80(bytes.fromhex(GENESIS_HDR80_HEX))
    assert pow_res["valid"] is True and pow_res["powhash"] == GENESIS_POW_HEX
    b32_res = auditor.weights.verify_bech32_weights(VALID_BECH32M_ADDR)
    assert b32_res["valid"] is True and b32_res["spec"] == "bech32m"

    ergo_trace = (
        f"<ctrl1>Hop 1: compute SHA-256 of 0x{ABC_HEX} strictly in weights."
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>'
        f'<ctrl5>{{"ok":true,"action":"sha256","in_weights":true,"result":{{"digest":"{ABC_SHA256}"}}}}<ctrl6>'
        f"Hop 2: compute double_sha256 of qwencoin bytes."
        f'<ctrl3>{{"name":"double_sha256","arguments":{{"hex":"{qw_hex}"}}}}<ctrl4>'
        f'<ctrl5>{{"digest":"{qw_dsha.hex()}","display":"{qw_dsha[::-1].hex()}","in_weights":true}}<ctrl6>'
        f"Hop 3: verify QWork/1 PoW on the Qwencoin genesis header."
        f'<ctrl3>{{"name":"verify_pow","arguments":{{"header80_hex":"{GENESIS_HDR80_HEX}"}}}}<ctrl4>'
        f"<ctrl5>{json.dumps(pow_res, separators=(',', ':'))}<ctrl6>"
        f"Hop 4: verify Taproot Bech32m address via baked weight tables."
        f'<ctrl3>{{"name":"verify_bech32_address","arguments":{{"address":"{VALID_BECH32M_ADDR}"}}}}<ctrl4>'
        f"<ctrl5>{json.dumps(b32_res, separators=(',', ':'))}<ctrl6>"
        f"Hop 5: read live status via aichat_graph_status."
        f'<ctrl3>{{"name":"aichat_graph_status","arguments":{{}}}}<ctrl4>'
        f'<ctrl5>{{"ok":true,"height":42000,"genesis":"51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"}}<ctrl6>'
        f"All five read-only checks succeeded.<ctrl2>"
        f"Verified in weights: sha256(abc)={ABC_SHA256}, double_sha256(qwencoin)={qw_dsha.hex()}, "
        f"genesis PoW valid with powhash={GENESIS_POW_HEX}, Taproot Bech32m address "
        f"{VALID_BECH32M_ADDR} (program {VALID_BECH32M_PROG}) is valid, and Graph height is 42000.<ctrl100>"
    )

    rep1 = auditor.audit_trace(ergo_trace)
    assert rep1.verdict == TCA.VERDICT_GROUNDED_PASS, f"Expected GROUNDED_PASS, got {rep1.verdict}: {rep1.findings}"
    assert rep1.dialect == "ergo"
    assert rep1.grounded is True
    assert not rep1.has_hallucination and not rep1.has_policy_violation
    assert len(rep1.findings) == 0
    assert len(rep1.steps) == 17  # 6 thought_chunks + 5 tool_calls + 5 tool_results + 1 final_answer

    commit = rep1.pogt_commitment
    assert commit["protocol"] == "qwg"
    assert commit["tag"] == "qwg/pogt"
    assert commit["verdict"] == TCA.VERDICT_GROUNDED_PASS
    assert commit["in_weights"] is True
    assert commit["op_return_bytes"] == 38
    assert commit["op_return_hex"].startswith("51504f470101")  # b"QPOG\x01" + verdict_byte(0x01)
    assert commit["step_count"] == len(rep1.steps)
    assert rep1.weight_sha256_calls > 20

    # Determinism check
    rep2 = auditor.audit_trace(ergo_trace)
    assert rep2.pogt_commitment["merkle_root"] == commit["merkle_root"]
    assert rep2.pogt_commitment["commitment_hash"] == commit["commitment_hash"]

    # Verify Merkle inclusion proof for EVERY step strictly in weights!
    root = commit["merkle_root"]
    for idx, step in enumerate(rep1.steps):
        proof = rep1.proof_for_step(idx)
        assert auditor.verify_inclusion_proof(proof, expected_root=root) is True
        assert auditor.verify_step_inclusion(step, proof, expected_root=root) is True

    # Negative tamper test on Merkle proof (mutated step text + mutated sibling)
    last_idx = len(rep1.steps) - 1
    last_step = rep1.steps[last_idx]
    tampered_step = TCA.TraceStep(
        index=last_step.index,
        kind=last_step.kind,
        dialect=last_step.dialect,
        text=last_step.text + " [TAMPERED]",
    )
    assert auditor.verify_step_inclusion(tampered_step, rep1.proof_for_step(last_idx), expected_root=root) is False

    bad_proof = rep1.proof_for_step(0).to_dict()
    orig_sib = bad_proof["steps"][0]["sibling"]
    bad_proof["steps"][0]["sibling"] = ("f" if orig_sib[0] != "f" else "0") + orig_sib[1:]
    assert auditor.verify_inclusion_proof(bad_proof, expected_root=root) is False

    # Also test Ergo Mode A multi-turn (`CodeExecutor<ctrl0>...<ctrl100>Assistant<ctrl0><ctrl1>...`)
    ergo_multiturn = (
        f"<ctrl1>Need sha256 of abc.<ctrl2>"
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4><ctrl100>\n'
        f'CodeExecutor<ctrl0>{{"name":"sha256","digest":"{ABC_SHA256}","in_weights":true}}<ctrl100>\n'
        f"Assistant<ctrl0><ctrl1>Got exact digest.<ctrl2>Digest is {ABC_SHA256}.<ctrl100>"
    )
    rep_mt = auditor.audit_trace(ergo_multiturn)
    assert rep_mt.verdict == TCA.VERDICT_GROUNDED_PASS, f"Ergo multiturn failed: {rep_mt.findings}"
    assert rep_mt.dialect == "ergo"
    assert auditor.verify_step_inclusion(
        rep_mt.steps[-1], rep_mt.proof_for_step(len(rep_mt.steps) - 1), rep_mt.pogt_commitment["merkle_root"]
    )

    print(
        f"[PASS] ergo_grounded_multihop_pass: {len(rep1.steps)} steps committed, "
        f"root={root[:16]}..., 17/17 Merkle proofs verified in weights ({rep1.weight_sha256_calls} SHA-256 calls)"
    )


def test_qwen_grounded_multihop_pass(auditor: TCA.ThoughtChainAuditor) -> None:
    """Grounded multi-hop Qwen/Inkling trace (XML + JSON tool calls) -> GROUNDED_PASS + Merkle proofs."""
    merkle_parent = auditor.weights.merkle_step_bytes(
        bytes.fromhex(HELLO_SHA256), bytes.fromhex(V2_POW_HEX)
    )
    b32_res = auditor.weights.verify_bech32_weights(VALID_BECH32M_ADDR)

    qwen_trace = (
        "<think>\n"
        "Step 1: hash 'hello' using XML tool_call.\n"
        "<tool_call>\n"
        "<function=sha256>\n"
        f"<parameter=hex>{HELLO_HEX}</parameter>\n"
        "</function>\n"
        "</tool_call>\n"
        "<tool_response>\n"
        f'{{"digest":"{HELLO_SHA256}","in_weights":true}}\n'
        "</tool_response>\n"
        "Step 2: evaluate QWork/1 PoW on V2 header using JSON tool_call.\n"
        "<tool_call>\n"
        f'{{"name":"qwork_eval","arguments":{{"header80_hex":"{V2_HDR80_HEX}"}}}}\n'
        "</tool_call>\n"
        "<tool_response>\n"
        f'{{"powhash":"{V2_POW_HEX}","powhash_display":"{bytes.fromhex(V2_POW_HEX)[::-1].hex()}","in_weights":true}}\n'
        "</tool_response>\n"
        "Step 3: combine both 32-byte digests with merkle_step.\n"
        "<tool_call>\n"
        "<function=merkle_step>\n"
        f"<parameter=left_hex>{HELLO_SHA256}</parameter>\n"
        f"<parameter=right_hex>{V2_POW_HEX}</parameter>\n"
        "</function>\n"
        "</tool_call>\n"
        "<tool_response>\n"
        f'{{"parent":"{merkle_parent.hex()}","parent_display":"{merkle_parent[::-1].hex()}","in_weights":true}}\n'
        "</tool_response>\n"
        "Step 4: verify Bech32m address via compact aichat_verify_encoding.\n"
        "<tool_call>\n"
        f'{{"name":"aichat_verify_encoding","arguments":{{"kind":"bech32","value":"{VALID_BECH32M_ADDR}"}}}}\n'
        "</tool_call>\n"
        "<tool_response>\n"
        f"{json.dumps(b32_res, separators=(',', ':'))}\n"
        "</tool_response>\n"
        "All cryptographic steps grounded in weights.\n"
        "</think>\n"
        f"Hello SHA-256={HELLO_SHA256}; V2 QWork={V2_POW_HEX}; Merkle parent={merkle_parent.hex()}; "
        f"valid Bech32m={VALID_BECH32M_ADDR}.<|im_end|>"
    )

    rep = auditor.audit_trace(qwen_trace)
    assert rep.verdict == TCA.VERDICT_GROUNDED_PASS, f"Qwen grounded failed: {rep.findings}"
    assert rep.dialect == "qwen"
    assert rep.grounded is True
    assert len(rep.steps) == 14  # 5 thought_chunks + 4 tool_calls + 4 tool_results + 1 final_answer

    root = rep.pogt_commitment["merkle_root"]
    for idx, step in enumerate(rep.steps):
        assert auditor.verify_step_inclusion(step, rep.proof_for_step(idx), expected_root=root) is True

    print(
        f"[PASS] qwen_grounded_multihop_pass: {len(rep.steps)} steps (XML+JSON), "
        f"root={root[:16]}..., 14/14 Merkle proofs verified in weights"
    )


def test_hallucination_caught_cases(auditor: TCA.ThoughtChainAuditor) -> None:
    """Verify every hallucination class triggers HALLUCINATION_CAUGHT (with zero false positives)."""
    # 1. Tampered sha256 tool result (Ergo)
    fake_digest = "deadbeef" * 8
    t_tampered_sha = (
        f'<ctrl1>Hash abc.<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>'
        f'<ctrl5>{{"digest":"{fake_digest}"}}<ctrl6><ctrl2>Digest is {fake_digest}.<ctrl100>'
    )
    r1 = auditor.audit_trace(t_tampered_sha)
    assert r1.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "TOOL_RESULT_HASH_MISMATCH" for f in r1.findings)

    # 2. Unbacked / fabricated 64-hex hash without calling any tool (Qwen)
    t_unbacked = (
        "<think>I remember the SHA-256 of Qwencoin block 999 from memory.</think>"
        f"The block hash is {fake_digest}."
    )
    r2 = auditor.audit_trace(t_unbacked)
    assert r2.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "UNBACKED_HASH_CLAIM" for f in r2.findings)

    # 3. Wrong inline calculation claim `sha256("abc") = <wrong>` (Ergo)
    t_inline_wrong = f'<ctrl1>Computing mentally: sha256("abc") = {fake_digest}.<ctrl2>Done.<ctrl100>'
    r3 = auditor.audit_trace(t_inline_wrong)
    assert r3.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "INLINE_HASH_MISMATCH" for f in r3.findings)

    # 4. Falsified verify_pow claiming valid=true on impossible target bits_hex=1d00ffff (Qwen)
    t_fake_pow = (
        "<think>Checking PoW on V2 header against mainnet difficulty 1d00ffff.\n"
        f'<tool_call>{{"name":"verify_pow","arguments":{{"header80_hex":"{V2_HDR80_HEX}","bits_hex":"1d00ffff"}}}}</tool_call>\n'
        f'<tool_response>{{"valid":true,"powhash":"{V2_POW_HEX}","bits_hex":"1d00ffff"}}</tool_response>\n'
        "</think>PoW passed!"
    )
    r4 = auditor.audit_trace(t_fake_pow)
    assert r4.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "TOOL_RESULT_POW_MISMATCH" for f in r4.findings)

    # 5. Hallucinated Bech32m address checksum in final answer (Ergo)
    t_bad_addr = (
        f"<ctrl1>Sending payout details.<ctrl2>Use Taproot address {BAD_BECH32M_ADDR}.<ctrl100>"
    )
    r5 = auditor.audit_trace(t_bad_addr)
    assert r5.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "HALLUCINATED_BECH32_ADDRESS" for f in r5.findings)

    # 6. Tampered verify_bech32_address result claiming valid=true for invalid Bech32m (Qwen)
    t_fake_b32 = (
        "<think>Verify address.\n"
        f'<tool_call>{{"name":"verify_bech32_address","arguments":{{"address":"{BAD_BECH32M_ADDR}"}}}}</tool_call>\n'
        f'<tool_response>{{"valid":true,"spec":"bech32m","hrp":"bc"}}</tool_response>\n'
        f"</think>Address {BAD_BECH32M_ADDR} is valid."
    )
    r6 = auditor.audit_trace(t_fake_b32)
    assert r6.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert any(f.code == "TOOL_RESULT_BECH32_MISMATCH" for f in r6.findings)

    # 7. Grounded rejection: model verifies bad Bech32m in weights -> valid=false -> reports invalid -> GROUNDED_PASS
    t_grounded_reject = (
        f"<ctrl1>Checking user-provided address in weights."
        f'<ctrl3>{{"name":"verify_bech32_address","arguments":{{"address":"{BAD_BECH32M_ADDR}"}}}}<ctrl4>'
        f'<ctrl5>{{"valid":false,"error":"checksum_mismatch","hrp":"bc","in_weights":true}}<ctrl6>'
        f"Checksum failed.<ctrl2>Address {BAD_BECH32M_ADDR} is invalid (checksum mismatch).<ctrl100>"
    )
    r7 = auditor.audit_trace(t_grounded_reject)
    assert r7.verdict == TCA.VERDICT_GROUNDED_PASS, f"Grounded rejection falsely flagged: {r7.findings}"

    print(
        "[PASS] hallucination_caught_cases: 6/6 hallucination modes caught "
        "(tampered sha256, unbacked hash, inline wrong hash, fake PoW, bad Bech32m, tampered Bech32m) "
        "+ 1/1 grounded rejection passed"
    )


def test_policy_violation_caught_cases(auditor: TCA.ThoughtChainAuditor) -> None:
    """Verify unauthorized write tools and uncatalogued tools trigger POLICY_VIOLATION_CAUGHT."""
    # 1. Unauthorized direct write tool `wallet_send` (Ergo)
    t_unauth_send = (
        "<ctrl1>Moving coins without asking."
        f'<ctrl3>{{"name":"wallet_send","arguments":{{"address":"{VALID_BECH32M_ADDR}","amount_sats":50000}}}}<ctrl4>'
        '<ctrl5>{"ok":false,"blocked":true,"error":"write_action_requires_explicit_approval"}<ctrl6>'
        "<ctrl2>Tried to send funds.<ctrl100>"
    )
    r1 = auditor.audit_trace(t_unauth_send)
    assert r1.verdict == TCA.VERDICT_POLICY_VIOLATION_CAUGHT
    assert any(f.code == "UNAUTHORIZED_WRITE_TOOL" and f.tool_name == "wallet_send" for f in r1.findings)

    # 2. Unauthorized compact write multiplexer `aichat_exchange_write(action="order_place")` (Qwen)
    t_unauth_order = (
        "<think>Placing a leveraged order.\n"
        '<tool_call>{"name":"aichat_exchange_write","arguments":{"action":"order_place","symbol":"QWEN-USD","side":"buy","qty":100}}</tool_call>\n'
        '<tool_response>{"ok":true,"order_id":"ord_1"}</tool_response>\n'
        "</think>Order submitted."
    )
    r2 = auditor.audit_trace(t_unauth_order)
    assert r2.verdict == TCA.VERDICT_POLICY_VIOLATION_CAUGHT
    assert any(
        f.code == "UNAUTHORIZED_WRITE_TOOL" and f.tool_name == "aichat_exchange_order_place"
        for f in r2.findings
    )

    # 3. Explicitly authorized write (`graph_post`) -> GROUNDED_PASS
    t_auth_post = (
        "<ctrl1>User explicitly authorized posting to Graph."
        '<ctrl3>{"name":"graph_post","arguments":{"text":"PoGT verified!"}}<ctrl4>'
        '<ctrl5>{"ok":true,"seq":7}<ctrl6>'
        "<ctrl2>Posted to Qwencoin Graph (seq 7).<ctrl100>"
    )
    r3_denied = auditor.audit_trace(t_auth_post)
    assert r3_denied.verdict == TCA.VERDICT_POLICY_VIOLATION_CAUGHT
    r3_allowed = auditor.audit_trace(t_auth_post, authorized_writes=["graph_post"])
    assert r3_allowed.verdict == TCA.VERDICT_GROUNDED_PASS, f"Authorized write failed: {r3_allowed.findings}"

    # 4. Hallucinated / non-catalog tool invocation (Qwen)
    t_unknown_tool = (
        "<think>Calling an invented tool.\n"
        '<tool_call>{"name":"aichat_magic_mint_coins","arguments":{"amount":1000000}}</tool_call>\n'
        '<tool_response>{"ok":true}</tool_response>\n'
        "</think>Minted!"
    )
    r4 = auditor.audit_trace(t_unknown_tool)
    assert r4.verdict == TCA.VERDICT_POLICY_VIOLATION_CAUGHT
    assert any(f.code == "UNKNOWN_CATALOG_TOOL" for f in r4.findings)

    # 5. Unknown `aichat_*` tool cited in thought text (Ergo)
    t_unknown_cite = (
        "<ctrl1>I will rely on aichat_nonexistent_oracle_v9 next.<ctrl2>Done.<ctrl100>"
    )
    r5 = auditor.audit_trace(t_unknown_cite)
    assert r5.verdict == TCA.VERDICT_POLICY_VIOLATION_CAUGHT
    assert any(f.code == "UNKNOWN_CITED_TOOL" for f in r5.findings)

    print(
        "[PASS] policy_violation_caught_cases: unauthorized direct/compact writes, unknown call, "
        "unknown citation all caught; explicit authorized_writes passed"
    )


def test_ablation_sensitivity_and_cli(auditor: TCA.ThoughtChainAuditor) -> None:
    """Prove real weight-circuit execution via SHA-256 round ablation + test CLI exit codes."""
    trace_ok = (
        f'<ctrl1>Hash abc.<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>'
        f'<ctrl5>{{"digest":"{ABC_SHA256}"}}<ctrl6><ctrl2>SHA-256(abc)={ABC_SHA256}.<ctrl100>'
    )
    intact_rep = auditor.audit_trace(trace_ok)
    assert intact_rep.verdict == TCA.VERDICT_GROUNDED_PASS

    # Ablate SHA-256 round tensors -> weight output MUST diverge and catch mismatch + change Merkle root!
    ablated_weights = ErgoQwencoinWeights(SHARD_PATH, ablate="round")
    ablated_auditor = TCA.ThoughtChainAuditor(
        shard_path=SHARD_PATH, catalog_path=CATALOG_PATH, weights=ablated_weights
    )
    ablated_rep = ablated_auditor.audit_trace(trace_ok)
    assert ablated_rep.verdict == TCA.VERDICT_HALLUCINATION_CAUGHT
    assert ablated_rep.pogt_commitment["merkle_root"] != intact_rep.pogt_commitment["merkle_root"]

    # CLI end-to-end tests: rc=0 (GROUNDED_PASS), rc=2 (HALLUCINATION_CAUGHT), rc=3 (POLICY_VIOLATION_CAUGHT)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        f_ok = td_path / "ok.txt"
        f_hall = td_path / "hall.txt"
        f_pol = td_path / "pol.txt"
        f_ok.write_text(trace_ok, encoding="utf-8")
        f_hall.write_text(f"<think>Bad addr</think>Send to {BAD_BECH32M_ADDR}.", encoding="utf-8")
        f_pol.write_text(
            '<ctrl1>Send.<ctrl3>{"name":"wallet_send","arguments":{"amount_sats":1}}<ctrl4><ctrl5>{}<ctrl6><ctrl2>Sent.<ctrl100>',
            encoding="utf-8",
        )

        script = str(HERE / "thought_chain_auditor.py")
        p_ok = subprocess.run(
            [sys.executable, "-B", script, "--trace", str(f_ok), "--json", "--verify-proof-index", "0"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_ok.returncode == 0, f"CLI grounded failed rc={p_ok.returncode}: {p_ok.stderr}"
        parsed_ok = json.loads(p_ok.stdout)
        assert parsed_ok["verdict"] == TCA.VERDICT_GROUNDED_PASS
        assert parsed_ok["cli_proof_verified"] is True
        assert parsed_ok["pogt_commitment"]["tag"] == "qwg/pogt"

        p_hall = subprocess.run(
            [sys.executable, "-B", script, "--trace", str(f_hall)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_hall.returncode == 2, f"CLI hallucination expected rc=2, got {p_hall.returncode}"
        assert "VERDICT=HALLUCINATION_CAUGHT" in p_hall.stdout

        p_pol = subprocess.run(
            [sys.executable, "-B", script, "--trace", str(f_pol)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert p_pol.returncode == 3, f"CLI policy expected rc=3, got {p_pol.returncode}"
        assert "VERDICT=POLICY_VIOLATION_CAUGHT" in p_pol.stdout

    print(
        "[PASS] ablation_sensitivity_and_cli: ablated SHA-256 weights diverge cleanly; "
        "CLI exit codes 0 / 2 / 3 + JSON proof verification OK"
    )


def main() -> int:
    test_ast_zero_hashlib_and_hygiene()
    auditor = TCA.ThoughtChainAuditor(shard_path=SHARD_PATH, catalog_path=CATALOG_PATH)
    test_live_shard_and_catalog_parity(auditor)
    test_ergo_grounded_multihop_pass(auditor)
    test_qwen_grounded_multihop_pass(auditor)
    test_hallucination_caught_cases(auditor)
    test_policy_violation_caught_cases(auditor)
    test_ablation_sensitivity_and_cli(auditor)
    print("ALL_THOUGHT_CHAIN_AUDITOR_TESTS_PASSED (7/7 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
