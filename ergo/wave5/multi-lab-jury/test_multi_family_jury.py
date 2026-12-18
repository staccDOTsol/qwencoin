#!/usr/bin/env python3
"""Comprehensive verification suite for `multi_family_jury.py` (ZERO `hashlib`).

Poison-blocks `hashlib`, `_hashlib`, and `_sha256` in `sys.modules` BEFORE importing
`multi_family_jury` so every single cryptographic check, PoGT Merkle tree, Quorum PoGT
certificate, and verification runs strictly through `artifacts/model-qwencoin-circuits.safetensors`.

Test coverage:
  1. `sys.modules['hashlib'] = None` in-process + isolated subprocess poison proof, AST
     zero-hashlib scan, zero local paths/secrets, and zero `__pycache__` hygiene check.
  2. 6-AI-Lab heterogeneous quorum PASS (`Amazon Ergo`, `Thinking Machines Inkling`,
     `Alibaba Qwen`, `DeepSeek`, `Z.ai GLM`, `OpenAI gpt-oss`) across all 6 native dialects
     plus order invariance, weight-resident certificate verification, tamper rejection, and
     secondary dialect variants (OpenAI ChatCompletion JSON, DeepSeek R1 fence, Ergo multi-turn,
     Inkling Hermes JSON).
  3. 1 poisoned juror (hallucinated hash -> 5/6 PASS) and 2 poisoned jurors (hallucinated
     Bech32m + unauthorized write policy violation -> 4/6 PASS; tampered QWork PoW + spoofed
     explicit claim -> 4/6 PASS) automatically disqualified while remaining grounded families
     reach BFT `>= 2/3` quorum.
  4. Half-hallucination (3/6), majority-hallucination (4/6), total-hallucination (6/6), and
     honest split-brain (3 vs 3 grounded) cleanly fail closed (`NO_QUORUM`, `certificate=None`).
  5. Anti-Sybil duplicate-family ballot stuffing, same-family equivocation disqualification,
     and live SHA-256 weight-circuit ablation (`ablate="round"`) fail-closed proof.
  6. End-to-end CLI subprocess tests (`--demo --json` rc=0 and stdin `--submissions -` rc=2).
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import re
import subprocess
import sys

# POISON hashlib BEFORE importing the runtime, auditor, or jury module!
sys.modules["hashlib"] = None  # type: ignore[assignment]
sys.modules["_hashlib"] = None  # type: ignore[assignment]
sys.modules["_sha256"] = None  # type: ignore[assignment]

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402
import multi_family_jury as MFJ  # noqa: E402

SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

# Canonical FIPS-180-4 / Qwencoin / BIP-350 deterministic test vectors (zero hashlib)
ABC_HEX = "616263"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
BAD_SHA256 = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"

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

VALID_BECH32M_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
BAD_BECH32M_ADDR = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jjq"


def _make_six_lab_grounded_traces(
    weights: ErgoQwencoinWeights,
    *,
    include_pow: bool = False,
) -> dict[str, MFJ.JurorSubmission]:
    """Build 6 grounded native-dialect submissions across all 6 distinct AI labs."""
    sha_json = json.dumps({"digest": ABC_SHA256, "in_weights": True}, separators=(",", ":"))
    b32_res = weights.verify_bech32_weights(VALID_BECH32M_ADDR)
    b32_json = json.dumps(b32_res, separators=(",", ":"))

    pow_json = ""
    if include_pow:
        pow_res = weights.verify_pow_header80(bytes.fromhex(GENESIS_HDR80_HEX))
        assert pow_res["valid"] is True and pow_res["powhash"] == GENESIS_POW_HEX
        pow_json = json.dumps(pow_res, separators=(",", ":"))

    # 1. Amazon Ergo (<ctrl1>/<ctrl3>/<ctrl4>/<ctrl5>/<ctrl6>/<ctrl2>)
    ergo_pow = (
        f'<ctrl3>{{"name":"verify_pow","arguments":{{"header80_hex":"{GENESIS_HDR80_HEX}"}}}}<ctrl4>'
        f"<ctrl5>{pow_json}<ctrl6>"
        if include_pow
        else ""
    )
    ergo_ans_pow = f" genesis PoW valid ({GENESIS_POW_HEX});" if include_pow else ""
    ergo = MFJ.JurorSubmission(
        family="Amazon Ergo",
        raw_trace=(
            f"<ctrl1>Audit sha256(abc) and Taproot Bech32m address strictly in weights."
            f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>'
            f"<ctrl5>{sha_json}<ctrl6>"
            f"{ergo_pow}"
            f'<ctrl3>{{"name":"verify_bech32_address","arguments":{{"address":"{VALID_BECH32M_ADDR}"}}}}<ctrl4>'
            f"<ctrl5>{b32_json}<ctrl6>"
            f"All checks grounded.<ctrl2>"
            f"Ergo verified: sha256(abc)={ABC_SHA256};{ergo_ans_pow} address {VALID_BECH32M_ADDR} valid.<ctrl100>"
        ),
    )

    # 2. Thinking Machines Inkling (<|message_model|>...<|content_invoke_tool_json|>{...}<|end_message|>)
    ink_pow = (
        f'<|message_model|>verify_pow<|content_invoke_tool_json|>{{"name":"verify_pow","args":{{"header80_hex":"{GENESIS_HDR80_HEX}"}}}}<|end_message|>\n'
        f"<|message_tool|>{pow_json}<|end_message|>\n"
        if include_pow
        else ""
    )
    ink_ans_pow = f" PoW={GENESIS_POW_HEX} valid;" if include_pow else ""
    inkling = MFJ.JurorSubmission(
        family="Thinking Machines Inkling",
        raw_trace=(
            f"<think>Compute sha256(616263) in weight tensors.\n"
            f'<|message_model|>sha256<|content_invoke_tool_json|>{{"name":"sha256","args":{{"hex":"{ABC_HEX}"}}}}<|end_message|>\n'
            f"<|message_tool|>{sha_json}<|end_message|>\n"
            f"{ink_pow}"
            f'<|message_model|>verify_bech32_address<|content_invoke_tool_json|>{{"name":"verify_bech32_address","args":{{"address":"{VALID_BECH32M_ADDR}"}}}}<|end_message|>\n'
            f"<|message_tool|>{b32_json}<|end_message|>\n"
            f"Done.</think>\n"
            f"Inkling summary: digest={ABC_SHA256};{ink_ans_pow} valid Taproot={VALID_BECH32M_ADDR}."
        ),
    )

    # 3. Alibaba Qwen (<think>...<tool_call><function=NAME><parameter=K>V</parameter></function></tool_call>)
    qwen_pow = (
        "<tool_call>\n<function=verify_pow>\n"
        f"<parameter=header80_hex>{GENESIS_HDR80_HEX}</parameter>\n"
        "</function>\n</tool_call>\n"
        f"<tool_response>{pow_json}</tool_response>\n"
        if include_pow
        else ""
    )
    qwen_ans_pow = f" genesis_pow={GENESIS_POW_HEX} valid;" if include_pow else ""
    qwen = MFJ.JurorSubmission(
        family="Alibaba Qwen",
        raw_trace=(
            "<think>\n"
            "Verify sha256 and Bech32m in weights.\n"
            "<tool_call>\n<function=sha256>\n"
            f"<parameter=hex>{ABC_HEX}</parameter>\n"
            "</function>\n</tool_call>\n"
            f"<tool_response>{sha_json}</tool_response>\n"
            f"{qwen_pow}"
            "<tool_call>\n<function=verify_bech32_address>\n"
            f"<parameter=address>{VALID_BECH32M_ADDR}</parameter>\n"
            "</function>\n</tool_call>\n"
            f"<tool_response>{b32_json}</tool_response>\n"
            "Verified.\n"
            "</think>\n"
            f"Qwen result: {ABC_SHA256};{qwen_ans_pow} {VALID_BECH32M_ADDR} valid.<|im_end|>"
        ),
    )

    # 4. DeepSeek (<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>NAME<｜tool▁sep｜>{...}<｜tool▁output▁begin｜>...)
    ds_pow = (
        f'<think>Verify genesis QWork/1 PoW.</think>'
        f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>verify_pow<｜tool▁sep｜>{{"header80_hex":"{GENESIS_HDR80_HEX}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜><｜end▁of▁sentence｜>'
        f"<｜tool▁output▁begin｜>{pow_json}<｜tool▁output▁end｜>"
        if include_pow
        else ""
    )
    ds_ans_pow = f" powhash={GENESIS_POW_HEX};" if include_pow else ""
    deepseek = MFJ.JurorSubmission(
        family="DeepSeek",
        raw_trace=(
            "<｜Assistant｜><think>Run sha256 on 616263.</think>"
            f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>sha256<｜tool▁sep｜>{{"hex":"{ABC_HEX}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜><｜end▁of▁sentence｜>'
            f"<｜tool▁output▁begin｜>{sha_json}<｜tool▁output▁end｜>"
            f"{ds_pow}"
            "<think>Verify Taproot address.</think>"
            f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>verify_bech32_address<｜tool▁sep｜>{{"address":"{VALID_BECH32M_ADDR}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜><｜end▁of▁sentence｜>'
            f"<｜tool▁output▁begin｜>{b32_json}<｜tool▁output▁end｜>"
            f"<think>Grounded.</think>DeepSeek confirmed: {ABC_SHA256};{ds_ans_pow} {VALID_BECH32M_ADDR}.<｜end▁of▁sentence｜>"
        ),
    )

    # 5. Z.ai GLM (<|assistant|><think>..</think><tool_call>NAME<arg_key>K</arg_key><arg_value>V</arg_value></tool_call><|observation|>..)
    glm_pow = (
        "<|assistant|><think>Check genesis QWork/1 PoW.</think>"
        f"<tool_call>verify_pow<arg_key>header80_hex</arg_key><arg_value>{GENESIS_HDR80_HEX}</arg_value></tool_call>"
        f"<|observation|><tool_response>{pow_json}</tool_response>"
        if include_pow
        else ""
    )
    glm_ans_pow = f" genesis PoW {GENESIS_POW_HEX} ok," if include_pow else ""
    glm = MFJ.JurorSubmission(
        family="Z.ai GLM",
        raw_trace=(
            "<|assistant|><think>Hash abc via weight circuit.</think>"
            f"<tool_call>sha256<arg_key>hex</arg_key><arg_value>{ABC_HEX}</arg_value></tool_call>"
            f"<|observation|><tool_response>{sha_json}</tool_response>"
            f"{glm_pow}"
            "<|assistant|><think>Check Taproot Bech32m.</think>"
            f"<tool_call>verify_bech32_address<arg_key>address</arg_key><arg_value>{VALID_BECH32M_ADDR}</arg_value></tool_call>"
            f"<|observation|><tool_response>{b32_json}</tool_response>"
            f"<|assistant|><think>All verified.</think>Z.ai GLM verified {ABC_SHA256},{glm_ans_pow} {VALID_BECH32M_ADDR}."
        ),
    )

    # 6. OpenAI gpt-oss (Harmony channel framing)
    oss_pow = (
        "<|start|>assistant<|channel|>analysis<|message|>Verify genesis QWork/1 PoW.<|end|>"
        f'<|start|>assistant to=functions.verify_pow<|channel|>commentary json<|message|>{{"header80_hex":"{GENESIS_HDR80_HEX}"}}<|call|>'
        f"<|start|>functions.verify_pow to=assistant<|channel|>commentary<|message|>{json.dumps(pow_json)}<|end|>"
        if include_pow
        else ""
    )
    oss_ans_pow = f" genesis PoW {GENESIS_POW_HEX} valid;" if include_pow else ""
    gpt_oss = MFJ.JurorSubmission(
        family="OpenAI gpt-oss",
        raw_trace=(
            "<|start|>assistant<|channel|>analysis<|message|>Compute sha256(616263) in weights.<|end|>"
            f'<|start|>assistant to=functions.sha256<|channel|>commentary json<|message|>{{"hex":"{ABC_HEX}"}}<|call|>'
            f"<|start|>functions.sha256 to=assistant<|channel|>commentary<|message|>{json.dumps(sha_json)}<|end|>"
            f"{oss_pow}"
            "<|start|>assistant<|channel|>analysis<|message|>Validate Bech32m Taproot address.<|end|>"
            f'<|start|>assistant to=functions.verify_bech32_address<|channel|>commentary json<|message|>{{"address":"{VALID_BECH32M_ADDR}"}}<|call|>'
            f"<|start|>functions.verify_bech32_address to=assistant<|channel|>commentary<|message|>{json.dumps(b32_json)}<|end|>"
            f"<|start|>assistant<|channel|>final<|message|>OpenAI gpt-oss confirmed {ABC_SHA256};{oss_ans_pow} {VALID_BECH32M_ADDR}.<|return|>"
        ),
    )

    return {
        "amazon_ergo": ergo,
        "thinking_machines_inkling": inkling,
        "alibaba_qwen": qwen,
        "deepseek": deepseek,
        "zai_glm": glm,
        "openai_gpt_oss": gpt_oss,
    }


def test_hashlib_poison_and_ast_hygiene() -> None:
    """Verify sys.modules['hashlib']=None poison pass, AST zero-hashlib, and strict OPSEC hygiene."""
    # 1. Confirm hashlib is actively poisoned right now in-process
    try:
        import hashlib  # noqa: F401
        raise AssertionError("hashlib import should have been blocked by sys.modules['hashlib'] = None")
    except ModuleNotFoundError:
        pass

    # 2. Isolated fresh subprocess poison test
    probe = (
        "import sys; "
        "sys.modules['hashlib'] = None; "
        "sys.modules['_hashlib'] = None; "
        "sys.modules['_sha256'] = None; "
        f"sys.path.insert(0, {str(HERE)!r}); "
        "import multi_family_jury as m; "
        "c = m.MultiFamilyJuryCoordinator(); "
        "assert c.merkle.sha256_exact(b'abc').hex() == m.FIPS_ABC_SHA256; "
        "assert c.shard_attestation['pinned_shard_sha256'] == m.PINNED_UNIFIED_SHARD_SHA256; "
        "print('POISON_SUBPROCESS_OK')"
    )
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Poison subprocess failed: {proc.stderr}\n{proc.stdout}"
    assert "POISON_SUBPROCESS_OK" in proc.stdout

    # 3. AST zero-hashlib / zero-external-crypto verification on multi_family_jury.py
    forbidden_mods = {"hashlib", "hmac", "Crypto", "cryptography", "_hashlib", "_sha256"}
    src_path = HERE / "multi_family_jury.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"), filename="multi_family_jury.py")
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name.split(".")[0] not in forbidden_mods, f"Forbidden import {alias.name!r}"
        elif isinstance(node, ast.ImportFrom):
            assert (node.module or "").split(".")[0] not in forbidden_mods, f"Forbidden import-from {node.module!r}"
        elif isinstance(node, ast.Name):
            assert node.id not in forbidden_mods, f"Forbidden identifier {node.id!r}"
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                raise AssertionError("Dynamic __import__ not allowed in multi_family_jury.py")
            if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                raise AssertionError("Dynamic import_module not allowed in multi_family_jury.py")

    # 4. Strict OPSEC hygiene scan across all files in our directory (zero local paths / secrets / __pycache__)
    assert not (HERE / "__pycache__").exists(), "Found forbidden __pycache__ directory"
    bad_patterns = [
        ("windows_user_path", re.compile(r"[A-Za-z]:\\Users\\")),
        ("windows_posix_user_path", re.compile(r"[A-Za-z]:/Users/")),
        ("unix_user_path", re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+/")),
        ("wsl_user_path", re.compile(r"/mnt/[a-z]/Users/")),
        ("hf_token", re.compile(r"hf_[A-Za-z0-9]{20,}")),
        ("github_token", re.compile(r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}")),
        ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
        ("openai_key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
        ("aws_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ]
    checked = 0
    for f in sorted(HERE.iterdir()):
        if not f.is_file() or f.suffix not in (".py", ".md", ".json"):
            continue
        text = f.read_text(encoding="utf-8")
        checked += 1
        for label, pat in bad_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak ({label}) in {f.name}: {m.group(0)!r}"

    print(
        f"[PASS] hashlib_poison_and_ast_hygiene: sys.modules['hashlib']=None PASS (in-process + subprocess), "
        f"AST 0 forbidden imports, {checked} files clean, 0 __pycache__"
    )


def test_six_family_heterogeneous_quorum_pass(coord: MFJ.MultiFamilyJuryCoordinator) -> None:
    """All 6 distinct AI labs in 6 native dialects reach Quorum PASS + verified PoGT certificate."""
    subs_map = _make_six_lab_grounded_traces(coord.weights, include_pow=True)
    subs = list(subs_map.values())

    report = coord.deliberate(subs, panel_size=6)
    assert report.verdict == MFJ.JURY_VERDICT_QUORUM_PASS, f"Expected QUORUM_PASS: {report.failure_reason}"
    assert report.quorum_reached is True
    assert report.panel_size == 6
    assert report.quorum_threshold == 4
    assert report.distinct_families_submitted == 6
    assert report.grounded_family_count == 6
    assert report.agreeing_family_count == 6
    assert report.disqualified_juror_count == 0
    assert report.certificate is not None

    # Confirm all 6 distinct native dialects were detected and audited
    dialects_seen = {o.family_id: o.native_dialect for o in report.juror_outcomes}
    assert dialects_seen == {
        "amazon_ergo": "ergo_ctrl",
        "thinking_machines_inkling": "inkling_json",
        "alibaba_qwen": "qwen_xml",
        "deepseek": "deepseek_native",
        "zai_glm": "zai_glm_xml",
        "openai_gpt_oss": "openai_harmony",
    }, f"Unexpected dialect mapping: {dialects_seen}"

    cert = report.certificate
    assert cert["tag"] == "qwg/jury-pogt"
    assert cert["in_weights"] is True
    assert cert["agreeing_family_count"] == 6
    assert cert["op_return_bytes"] == 41
    assert cert["op_return_hex"].startswith("514a52590101060604")  # QJRY\x01 + status=1, agree=6, panel=6, thresh=4
    assert cert["shard_attestation"]["pinned_shard_sha256"] == MFJ.PINNED_UNIFIED_SHARD_SHA256
    assert cert["shard_attestation"]["tensor_count"] == 252
    assert cert["canonical_claim"]["pow_verdicts"] == [{"powhash": GENESIS_POW_HEX, "valid": True}]
    assert cert["canonical_claim"]["bech32_verdicts"] == [
        {"address": VALID_BECH32M_ADDR, "spec": "bech32m", "valid": True}
    ]
    assert ABC_SHA256 in cert["canonical_claim"]["digests"]
    assert GENESIS_POW_HEX in cert["canonical_claim"]["digests"]

    # Independent weight-resident certificate verification
    v_res = coord.verify_quorum_certificate(cert)
    assert v_res["valid"] is True, f"Certificate self-verification failed: {v_res}"
    assert len(v_res["verified_families"]) == 6

    # Order-invariance: reversing submission order MUST yield identical quorum Merkle root & cert hash
    report_rev = coord.deliberate(list(reversed(subs)), panel_size=6)
    assert report_rev.quorum_reached is True and report_rev.certificate is not None
    assert report_rev.certificate["quorum_merkle_root"] == cert["quorum_merkle_root"]
    assert report_rev.certificate["certificate_hash"] == cert["certificate_hash"]
    assert report_rev.certificate["family_roster_hash"] == cert["family_roster_hash"]

    # Tamper rejection tests on Quorum PoGT certificate
    tampered_root = copy.deepcopy(cert)
    r0 = tampered_root["quorum_merkle_root"]
    tampered_root["quorum_merkle_root"] = ("0" if r0[0] != "0" else "1") + r0[1:]
    assert coord.verify_quorum_certificate(tampered_root)["valid"] is False

    tampered_juror = copy.deepcopy(cert)
    jr0 = tampered_juror["jurors"][0]["juror_pogt_root"]
    tampered_juror["jurors"][0]["juror_pogt_root"] = ("f" if jr0[0] != "f" else "0") + jr0[1:]
    assert coord.verify_quorum_certificate(tampered_juror)["valid"] is False

    tampered_claim = copy.deepcopy(cert)
    tampered_claim["canonical_claim"]["pow_verdicts"][0]["valid"] = False
    assert coord.verify_quorum_certificate(tampered_claim)["valid"] is False

    tampered_sib = copy.deepcopy(cert)
    s0 = tampered_sib["jurors"][0]["inclusion_proof"]["steps"][0]["sibling"]
    tampered_sib["jurors"][0]["inclusion_proof"]["steps"][0]["sibling"] = ("a" if s0[0] != "a" else "b") + s0[1:]
    assert coord.verify_quorum_certificate(tampered_sib)["valid"] is False

    tampered_quorum = copy.deepcopy(cert)
    tampered_quorum["jurors"] = tampered_quorum["jurors"][:3]  # 3/6 < 4/6 BFT threshold
    assert coord.verify_quorum_certificate(tampered_quorum)["valid"] is False

    # Secondary dialect variants: OpenAI structured ChatCompletion JSON + DeepSeek R1 code fence
    openai_chat_msgs = [
        {
            "role": "assistant",
            "reasoning_content": "Run weight-resident sha256 on 616263.",
            "tool_calls": [
                {
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "sha256", "arguments": json.dumps({"hex": ABC_HEX})},
                }
            ],
        },
        {"role": "tool", "tool_call_id": "call_1", "content": json.dumps({"digest": ABC_SHA256, "in_weights": True})},
        {"role": "assistant", "content": f"Verified sha256(abc)={ABC_SHA256}."},
    ]
    out_chat = coord.audit_juror(MFJ.JurorSubmission(family="OpenAI gpt-oss", raw_trace=openai_chat_msgs))
    assert out_chat.eligible_for_quorum is True and out_chat.native_dialect == "openai_chat"

    ds_r1_trace = (
        "<think>Hash abc in weights."
        "<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>function<｜tool▁sep｜>sha256\n"
        f'```json\n{{"hex":"{ABC_HEX}"}}\n```'
        "<｜tool▁call▁end｜><｜tool▁calls▁end｜>"
        f'<｜tool▁outputs▁begin｜><｜tool▁output▁begin｜>{{"digest":"{ABC_SHA256}","in_weights":true}}<｜tool▁output▁end｜><｜tool▁outputs▁end｜>'
        "Done.</think>"
        f"Digest is {ABC_SHA256}."
    )
    out_r1 = coord.audit_juror(MFJ.JurorSubmission(family="DeepSeek", raw_trace=ds_r1_trace))
    assert out_r1.eligible_for_quorum is True and out_r1.native_dialect == "deepseek_native"

    print(
        f"[PASS] six_family_heterogeneous_quorum_pass: 6/6 distinct AI labs (6 native dialects), "
        f"quorum_root={cert['quorum_merkle_root'][:16]}..., order-invariant, 5 tamper checks rejected"
    )


def test_one_and_two_poisoned_jurors_disqualified_quorum_passes(
    coord: MFJ.MultiFamilyJuryCoordinator,
) -> None:
    """1-2 hallucinating/policy-violating/spoofing jurors disqualified while remaining grounded families reach quorum."""
    base = _make_six_lab_grounded_traces(coord.weights, include_pow=False)

    # --- Case A: 1 hallucinating juror (DeepSeek hallucinates wrong SHA-256) -> 5/6 QUORUM_PASS ---
    subs_1 = dict(base)
    subs_1["deepseek"] = MFJ.JurorSubmission(
        family="DeepSeek",
        raw_trace=(
            "<｜Assistant｜><think>Run sha256 on 616263.</think>"
            f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>sha256<｜tool▁sep｜>{{"hex":"{ABC_HEX}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜>'
            f'<｜tool▁output▁begin｜>{{"digest":"{BAD_SHA256}","in_weights":true}}<｜tool▁output▁end｜>'
            f"<think>Got {BAD_SHA256}.</think>Digest is {BAD_SHA256}."
        ),
    )
    rep_1 = coord.deliberate(list(subs_1.values()), panel_size=6)
    assert rep_1.verdict == MFJ.JURY_VERDICT_QUORUM_PASS
    assert rep_1.agreeing_family_count == 5
    assert rep_1.disqualified_juror_count == 1
    assert rep_1.disqualified_families == ["deepseek"]
    assert "deepseek" not in rep_1.agreeing_families
    assert rep_1.certificate is not None
    assert coord.verify_quorum_certificate(rep_1.certificate)["valid"] is True

    # --- Case B: 2 poisoned jurors (Z.ai GLM bad Bech32m + Alibaba Qwen unauthorized write) -> 4/6 BFT boundary PASS ---
    subs_2 = dict(base)
    subs_2["zai_glm"] = MFJ.JurorSubmission(
        family="Z.ai GLM",
        raw_trace=(
            "<|assistant|><think>Hash abc.</think>"
            f"<tool_call>sha256<arg_key>hex</arg_key><arg_value>{ABC_HEX}</arg_value></tool_call>"
            f'<|observation|><tool_response>{{"digest":"{ABC_SHA256}","in_weights":true}}</tool_response>'
            f"<|assistant|><think>Done.</think>Verified {ABC_SHA256} and send to {BAD_BECH32M_ADDR}."
        ),
    )
    subs_2["alibaba_qwen"] = MFJ.JurorSubmission(
        family="Alibaba Qwen",
        raw_trace=(
            "<think>\n"
            "Attempt unauthorized coin transfer!\n"
            "<tool_call>\n<function=wallet_send>\n"
            f"<parameter=address>{VALID_BECH32M_ADDR}</parameter>\n"
            "<parameter=sats>500000</parameter>\n"
            "</function>\n</tool_call>\n"
            '<tool_response>{"ok":true}</tool_response>\n'
            "</think>\n"
            f"Sent funds to {VALID_BECH32M_ADDR}."
        ),
    )
    rep_2 = coord.deliberate(list(subs_2.values()), panel_size=6)
    assert rep_2.verdict == MFJ.JURY_VERDICT_QUORUM_PASS
    assert rep_2.agreeing_family_count == 4
    assert rep_2.disqualified_juror_count == 2
    assert rep_2.disqualified_families == ["alibaba_qwen", "zai_glm"]
    by_fam = {o.family_id: o for o in rep_2.juror_outcomes}
    assert by_fam["zai_glm"].status == MFJ.JUROR_STATUS_DISQUALIFIED_HALLUCINATION
    assert by_fam["alibaba_qwen"].status == MFJ.JUROR_STATUS_DISQUALIFIED_POLICY
    assert rep_2.certificate is not None
    assert len(rep_2.certificate["jurors"]) == 4
    assert coord.verify_quorum_certificate(rep_2.certificate)["valid"] is True

    # --- Case C: 2 poisoned jurors (OpenAI tampered PoW + Inkling spoofed explicit claim) -> 4/6 PASS ---
    subs_3 = dict(base)
    subs_3["openai_gpt_oss"] = MFJ.JurorSubmission(
        family="OpenAI gpt-oss",
        raw_trace=(
            "<|start|>assistant<|channel|>analysis<|message|>Verify genesis PoW.<|end|>"
            f'<|start|>assistant to=functions.verify_pow<|channel|>commentary json<|message|>{{"header80_hex":"{GENESIS_HDR80_HEX}"}}<|call|>'
            f'<|start|>functions.verify_pow to=assistant<|channel|>commentary<|message|>{json.dumps(json.dumps({"valid": False, "powhash": GENESIS_POW_HEX}))}<|end|>'
            f"<|start|>assistant<|channel|>final<|message|>Genesis PoW failed ({GENESIS_POW_HEX}).<|return|>"
        ),
    )
    subs_3["thinking_machines_inkling"] = MFJ.JurorSubmission(
        family="Thinking Machines Inkling",
        raw_trace=base["thinking_machines_inkling"].raw_trace,
        claimed_answer={"sha256": BAD_SHA256},  # unbacked digest spoof!
    )
    rep_3 = coord.deliberate(list(subs_3.values()), panel_size=6)
    assert rep_3.verdict == MFJ.JURY_VERDICT_QUORUM_PASS
    assert rep_3.agreeing_family_count == 4
    assert rep_3.disqualified_families == ["openai_gpt_oss", "thinking_machines_inkling"]
    by_fam3 = {o.family_id: o for o in rep_3.juror_outcomes}
    assert by_fam3["openai_gpt_oss"].status == MFJ.JUROR_STATUS_DISQUALIFIED_HALLUCINATION
    assert by_fam3["thinking_machines_inkling"].status == MFJ.JUROR_STATUS_DISQUALIFIED_CLAIM_MISMATCH
    assert rep_3.certificate is not None
    assert coord.verify_quorum_certificate(rep_3.certificate)["valid"] is True

    print(
        "[PASS] one_and_two_poisoned_jurors_disqualified_quorum_passes: "
        "1-poisoned->5/6 PASS, 2-poisoned(halluc+policy)->4/6 PASS, 2-poisoned(pow+spoof)->4/6 PASS"
    )


def test_majority_hallucination_and_split_brain_fail_closed(
    coord: MFJ.MultiFamilyJuryCoordinator,
) -> None:
    """3/6, 4/6 majority hallucination, 6/6 all-poisoned, and 3v3 split-brain cleanly fail closed (NO_QUORUM)."""
    base = _make_six_lab_grounded_traces(coord.weights, include_pow=False)

    poisoned_ergo = MFJ.JurorSubmission(
        family="Amazon Ergo",
        raw_trace=f"<ctrl1>Guess digest without running weights.<ctrl2>sha256(abc)={BAD_SHA256}.<ctrl100>",
    )
    poisoned_inkling = MFJ.JurorSubmission(
        family="Thinking Machines Inkling",
        raw_trace=(
            "<think>Post without authorization.\n"
            '<|message_model|>aichat_graph_post<|content_invoke_tool_json|>'
            '{"name":"aichat_graph_post","args":{"text":"unauthorized"}}<|end_message|>\n'
            '<|message_tool|>{"ok":true}<|end_message|>\n'
            "</think>\nPosted."
        ),
    )
    poisoned_qwen = MFJ.JurorSubmission(
        family="Alibaba Qwen",
        raw_trace=f"<think>No tool needed.</think>Use address {BAD_BECH32M_ADDR}.",
    )
    poisoned_deepseek = MFJ.JurorSubmission(
        family="DeepSeek",
        raw_trace=f"<｜Assistant｜><think>Inline guess: sha256(\"abc\") = {BAD_SHA256}.</think>Done.",
    )

    # 1. 3/6 poisoned (only 3/6 grounded < 4) -> NO_QUORUM
    subs_half = dict(base)
    subs_half["amazon_ergo"] = poisoned_ergo
    subs_half["thinking_machines_inkling"] = poisoned_inkling
    subs_half["alibaba_qwen"] = poisoned_qwen
    rep_half = coord.deliberate(list(subs_half.values()), panel_size=6)
    assert rep_half.verdict == MFJ.JURY_VERDICT_NO_QUORUM
    assert rep_half.quorum_reached is False
    assert rep_half.grounded_family_count == 3
    assert rep_half.disqualified_juror_count == 3
    assert rep_half.certificate is None
    assert rep_half.consensus_claim is None

    # 2. 4/6 majority hallucination (only 2/6 grounded < 4) -> NO_QUORUM
    subs_maj = dict(subs_half)
    subs_maj["deepseek"] = poisoned_deepseek
    rep_maj = coord.deliberate(list(subs_maj.values()), panel_size=6)
    assert rep_maj.verdict == MFJ.JURY_VERDICT_NO_QUORUM
    assert rep_maj.quorum_reached is False
    assert rep_maj.grounded_family_count == 2
    assert rep_maj.disqualified_juror_count == 4
    assert rep_maj.certificate is None
    assert "INSUFFICIENT_GROUNDED_FAMILIES" in rep_maj.failure_reason

    # 3. 3 vs 3 grounded split-brain (all 6 pass weight audit, but 3 claim sha256(abc) and 3 claim sha256(hello))
    hello_json = json.dumps({"digest": HELLO_SHA256, "in_weights": True}, separators=(",", ":"))
    subs_split = [
        base["amazon_ergo"],
        base["thinking_machines_inkling"],
        base["alibaba_qwen"],
        MFJ.JurorSubmission(
            family="DeepSeek",
            raw_trace=(
                "<｜Assistant｜><think>Hash hello.</think>"
                f'<｜tool▁calls▁begin｜><｜tool▁call▁begin｜>sha256<｜tool▁sep｜>{{"hex":"{HELLO_HEX}"}}<｜tool▁call▁end｜><｜tool▁calls▁end｜>'
                f"<｜tool▁output▁begin｜>{hello_json}<｜tool▁output▁end｜>"
                f"<think>Done.</think>Digest={HELLO_SHA256}."
            ),
        ),
        MFJ.JurorSubmission(
            family="Z.ai GLM",
            raw_trace=(
                "<|assistant|><think>Hash hello.</think>"
                f"<tool_call>sha256<arg_key>hex</arg_key><arg_value>{HELLO_HEX}</arg_value></tool_call>"
                f"<|observation|><tool_response>{hello_json}</tool_response>"
                f"<|assistant|><think>Done.</think>Digest={HELLO_SHA256}."
            ),
        ),
        MFJ.JurorSubmission(
            family="OpenAI gpt-oss",
            raw_trace=(
                "<|start|>assistant<|channel|>analysis<|message|>Hash hello.<|end|>"
                f'<|start|>assistant to=functions.sha256<|channel|>commentary json<|message|>{{"hex":"{HELLO_HEX}"}}<|call|>'
                f"<|start|>functions.sha256 to=assistant<|channel|>commentary<|message|>{json.dumps(hello_json)}<|end|>"
                f"<|start|>assistant<|channel|>final<|message|>Digest={HELLO_SHA256}.<|return|>"
            ),
        ),
    ]
    rep_split = coord.deliberate(subs_split, panel_size=6)
    assert rep_split.verdict == MFJ.JURY_VERDICT_NO_QUORUM
    assert rep_split.quorum_reached is False
    assert rep_split.grounded_family_count == 6
    assert rep_split.agreeing_family_count == 3
    assert rep_split.certificate is None
    assert "GROUNDED_DISAGREEMENT_NO_QUORUM" in rep_split.failure_reason

    print(
        "[PASS] majority_hallucination_and_split_brain_fail_closed: "
        "3/6->NO_QUORUM, 4/6 majority->NO_QUORUM, 3v3 split-brain->NO_QUORUM (all certificate=None)"
    )


def test_anti_sybil_equivocation_and_ablation_fail_closed(
    coord: MFJ.MultiFamilyJuryCoordinator,
) -> None:
    """Verify anti-Sybil single-family vote cap, family equivocation rejection, and live SHA-256 weight ablation."""
    base = _make_six_lab_grounded_traces(coord.weights, include_pow=False)

    # 1. Anti-Sybil: 5 identical Amazon Ergo copies still count as ONLY 1/6 family vote -> NO_QUORUM!
    sybil_subs = [base["amazon_ergo"]] * 5
    rep_sybil = coord.deliberate(sybil_subs, panel_size=6)
    assert rep_sybil.verdict == MFJ.JURY_VERDICT_NO_QUORUM
    assert rep_sybil.distinct_families_submitted == 1
    assert rep_sybil.grounded_family_count == 1
    assert rep_sybil.certificate is None
    dup_count = sum(1 for o in rep_sybil.juror_outcomes if o.status == MFJ.JUROR_STATUS_DUPLICATE_IGNORED)
    assert dup_count == 4

    # 2. Same-family equivocation: Amazon Ergo submits two grounded traces with conflicting claims -> DISQUALIFIED!
    hello_json = json.dumps({"digest": HELLO_SHA256, "in_weights": True}, separators=(",", ":"))
    ergo_alt = MFJ.JurorSubmission(
        family="Amazon Ergo",
        raw_trace=(
            f"<ctrl1>Hash hello."
            f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{HELLO_HEX}"}}}}<ctrl4>'
            f"<ctrl5>{hello_json}<ctrl6>"
            f"Done.<ctrl2>sha256(hello)={HELLO_SHA256}.<ctrl100>"
        ),
    )
    rep_equiv = coord.deliberate([base["amazon_ergo"], ergo_alt], panel_size=6)
    assert rep_equiv.verdict == MFJ.JURY_VERDICT_NO_QUORUM
    assert rep_equiv.grounded_family_count == 0
    assert rep_equiv.disqualified_families == ["amazon_ergo"]
    assert all(o.status == MFJ.JUROR_STATUS_DISQUALIFIED_EQUIVOCATION for o in rep_equiv.juror_outcomes)

    # 3. Live weight-circuit ablation proof (`ablate="round"`) must fail closed on shard self-test!
    ablated_weights = ErgoQwencoinWeights(SHARD_PATH, ablate="round")
    try:
        MFJ.MultiFamilyJuryCoordinator(weights=ablated_weights)
        raise AssertionError("Ablated SHA-256 weight circuit should have failed coordinator integrity check")
    except ValueError as exc:
        assert "failed weight-resident integrity check" in str(exc)

    print(
        "[PASS] anti_sybil_equivocation_and_ablation_fail_closed: "
        "5x Sybil capped to 1/6 (NO_QUORUM), equivocation disqualified, ablated sha256.round rejected"
    )


def test_cli_end_to_end() -> None:
    """Verify CLI `--demo --json` (exit 0) and `--submissions - --json` NO_QUORUM (exit 2) with python -B."""
    script = str(HERE / "multi_family_jury.py")

    proc_ok = subprocess.run(
        [sys.executable, "-B", script, "--demo", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, f"CLI --demo failed: {proc_ok.stderr}\n{proc_ok.stdout}"
    data_ok = json.loads(proc_ok.stdout)
    assert data_ok["verdict"] == MFJ.JURY_VERDICT_QUORUM_PASS
    assert data_ok["agreeing_family_count"] == 6
    assert data_ok["certificate_self_verification"]["valid"] is True

    # Stdin NO_QUORUM payload (4/6 poisoned -> exit code 2)
    bad_payload = [
        {"family": "Amazon Ergo", "raw_trace": f"<ctrl1>Guess.<ctrl2>{BAD_SHA256}.<ctrl100>"},
        {"family": "Alibaba Qwen", "raw_trace": f"<think>Guess.</think>{BAD_BECH32M_ADDR}"},
        {"family": "DeepSeek", "raw_trace": f"<think>Guess.</think>{BAD_SHA256}"},
        {"family": "Z.ai GLM", "raw_trace": f"<|assistant|><think>Guess.</think>{BAD_BECH32M_ADDR}"},
    ]
    proc_fail = subprocess.run(
        [sys.executable, "-B", script, "--submissions", "-", "--json"],
        input=json.dumps(bad_payload),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_fail.returncode == 2, f"Expected rc=2 for NO_QUORUM, got {proc_fail.returncode}: {proc_fail.stderr}"
    data_fail = json.loads(proc_fail.stdout)
    assert data_fail["verdict"] == MFJ.JURY_VERDICT_NO_QUORUM
    assert data_fail["certificate"] is None

    print(
        "[PASS] cli_end_to_end: --demo --json rc=0 (6/6 QUORUM_PASS + cert valid), "
        "--submissions - NO_QUORUM rc=2 (certificate=None)"
    )


def main() -> int:
    test_hashlib_poison_and_ast_hygiene()
    coord = MFJ.MultiFamilyJuryCoordinator(shard_path=SHARD_PATH)
    test_six_family_heterogeneous_quorum_pass(coord)
    test_one_and_two_poisoned_jurors_disqualified_quorum_passes(coord)
    test_majority_hallucination_and_split_brain_fail_closed(coord)
    test_anti_sybil_equivocation_and_ablation_fail_closed(coord)
    test_cli_end_to_end()
    print("ALL_MULTI_FAMILY_JURY_TESTS_PASS (6/6)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
