#!/usr/bin/env python3
"""Comprehensive verification suite for `epistemic_lanes.py` (3-Lane Epistemic Engine).

Verifies strictly offline & live against `artifacts/model-qwencoin-circuits.safetensors`
with ZERO `hashlib` or external cryptography libraries:
  1. Poisoned `sys.modules['hashlib'] = None` subprocess pass + bit-exact FIPS 180-4
     multi-block SHA-256 strictly in safetensors weights.
  2. AST zero-hashlib / zero-external-crypto verification + strict OPSEC/path/secret hygiene.
  3. Clean 3-lane Amazon Ergo (`<ctrl1>..<ctrl2>`) transcript -> `EPISTEMIC_PASS`, exact lane
     counts across SHA-256 / QWork / Bech32m / Lean / live tool-output-hash receipts, and
     tamper-evident weight-resident SHA-256 commitment verification.
  4. Clean 3-lane Qwen/Inkling (`<think>..</think>`) transcript (JSON + XML `<tool_call>`) ->
     `EPISTEMIC_PASS` with exact lane counts and weight-resident commitment.
  5. Mislabeled inferences caught (disguised as Lane 1, missing premises, unknown premise,
     cascading unverified premise, missing inference self-label, untagged inference).
  6. Uncited factual claims, forged weight/Lean receipts, and digest bait-and-switch blocked
     into Lane 3 `[UNVERIFIED_BLOCKED]` with Graph publish gate rejection & sanitized output.
  7. Financial hype/return slogans & unadjudicated legal-conclusion overclaims blocked (with
     positive contrast for a weight-verified `adjudicated_finding` receipt).
  8. Live sparse-weight ablation proof (`ablate="round"` & `ablate="pad"`), Ergo + Qwen
     mid-thought tool adapter (`audit_epistemic_lanes`), and CLI exit codes (`0` vs `2`).
"""
from __future__ import annotations

import ast
import copy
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
import epistemic_lanes as EL  # noqa: E402

SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"

# Canonical FIPS-180-4 / Qwencoin / BIP-350 deterministic test vectors (zero hashlib)
ABC_HEX = "616263"
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
VEC_112 = (
    b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
    b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
)
VEC_112_SHA256 = "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"
VEC_A200_SHA256 = "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"
VEC_A512_SHA256 = "471be6558b665e4f6dd49f1184814d1491b0315d466beea768c153cc5500c836"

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
VALID_BECH32M_PROG = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"


def test_hashlib_poisoned_subprocess() -> None:
    """Verify full import, multi-block FIPS SHA-256, and 3-lane audit with sys.modules['hashlib']=None."""
    probe = r"""
import sys
from pathlib import Path

sys.modules["hashlib"] = None
sys.modules["_hashlib"] = None
sys.modules["_sha256"] = None
sys.modules["hmac"] = None

here = Path(sys.argv[1]).resolve()
repo_root = here.parents[1]
sys.path.insert(0, str(here))
sys.path.insert(0, str(repo_root))

import epistemic_lanes as EL

assert sys.modules["hashlib"] is None
eng = EL.EpistemicLaneEngine()
hasher = EL.WeightEpistemicHasher(eng.weights)

assert hasher.sha256_hex(b"abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
assert hasher.sha256_hex(b"a" * 200) == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"
assert hasher.sha256_hex(b"a" * 512) == "471be6558b665e4f6dd49f1184814d1491b0315d466beea768c153cc5500c836"

trace = (
    '<ctrl1>\n'
    'Step 1: Compute SHA-256 of 0x616263 in weights.\n'
    '<ctrl3>{"name":"sha256","arguments":{"hex":"616263"}}<ctrl4>\n'
    '<ctrl5>{"digest":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad","in_weights":true}<ctrl6>\n'
    '[ON_PAPER_VERIFIED id=P1 receipt=R1] Weight-resident SHA-256(0x616263) equals ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad.\n'
    '<ctrl2>\n'
    '[LABELED_INFERENCE id=I1 from=P1] Analytical inference: Consistent with P1, the sparse SHA-256 weight circuit matches the canonical test vector.\n'
)
rep = eng.audit_transcript(trace)
assert rep.verdict == EL.VERDICT_PASS, rep.violations
assert rep.publish_allowed is True
assert rep.lane_counts == {EL.LANE_1_VERIFIED: 1, EL.LANE_2_INFERENCE: 1, EL.LANE_3_BLOCKED: 0}
assert EL.verify_epistemic_commitment(rep, eng.weights) is True
assert sys.modules["hashlib"] is None
print("POISON_PASS", rep.commitment["epistemic_commitment_hash"])
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(HERE)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"Poisoned hashlib subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "POISON_PASS" in proc.stdout, proc.stdout
    print(f"[PASS] hashlib_poisoned_subprocess: {proc.stdout.strip()}")


def test_ast_zero_hashlib_and_hygiene() -> None:
    """AST-verify zero hashlib/crypto imports + zero hardcoded local paths, secrets, OPSEC leaks, or __pycache__."""
    forbidden_mods = {
        "hashlib",
        "_hashlib",
        "_sha256",
        "_sha3",
        "sha3",
        "hmac",
        "Crypto",
        "Cryptodome",
        "cryptography",
        "ssl",
    }
    for py_name in ("epistemic_lanes.py", "test_epistemic_lanes.py"):
        src_path = HERE / py_name
        src = src_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    assert alias.name.split(".")[0] not in forbidden_mods, f"Forbidden import {alias.name!r} in {py_name}"
            elif isinstance(node, ast.ImportFrom):
                assert (node.module or "").split(".")[0] not in forbidden_mods, (
                    f"Forbidden import-from {node.module!r} in {py_name}"
                )
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden_mods, f"Forbidden identifier {node.id!r} in {py_name}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                    raise AssertionError(f"Dynamic __import__ forbidden in {py_name}")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                    raise AssertionError(f"Dynamic import_module forbidden in {py_name}")

    # Release hygiene & OPSEC scan across all shipped files in our directory
    forbidden_text_patterns = [
        ("win_users_path", re.compile(r"[A-Za-z]:[\\/]+Users[\\/]", re.IGNORECASE)),
        ("mac_users_path", re.compile(r"/Users/[A-Za-z0-9._-]+/")),
        ("linux_home_path", re.compile(r"/home/[A-Za-z0-9._-]+/")),
        ("gemini_scratch_ref", re.compile(r"\.gemini[\\/]antigravity[\\/](?:scratch|brain)", re.IGNORECASE)),
        ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
        ("gh_token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
        ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
        ("api_sk", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
        ("private_key_pem", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
        ("personal_email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|hotmail|icloud|protonmail)\.com\b", re.I)),
    ]
    checked = 0
    for f in sorted(HERE.iterdir()):
        if f.name == "__pycache__" or f.suffix in (".pyc", ".pyo"):
            raise AssertionError(f"Bytecode clutter found: {f.name}")
        if not f.is_file() or f.suffix not in (".py", ".md", ".json"):
            continue
        text = f.read_text(encoding="utf-8")
        checked += 1
        for label, pat in forbidden_text_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak ({label}) in {f.name}: {m.group(0)!r}"

    print(f"[PASS] ast_zero_hashlib_and_hygiene: 0 forbidden imports, {checked} files clean, 0 __pycache__")


def test_clean_ergo_3lane_transcript_pass(engine: EL.EpistemicLaneEngine) -> None:
    """Clean Amazon Ergo 3-lane trace across all 5 primary receipt types -> EPISTEMIC_PASS + commitment."""
    hasher = EL.WeightEpistemicHasher(engine.weights)
    assert hasher.sha256_hex(VEC_112) == VEC_112_SHA256
    assert hasher.sha256_hex(b"a" * 200) == VEC_A200_SHA256
    assert hasher.sha256_hex(b"a" * 512) == VEC_A512_SHA256

    pow_res = engine.weights.verify_pow_header80(bytes.fromhex(GENESIS_HDR80_HEX))
    assert pow_res["valid"] is True and pow_res["powhash"] == GENESIS_POW_HEX
    b32_res = engine.weights.verify_bech32_weights(VALID_BECH32M_ADDR)
    assert b32_res["valid"] is True and b32_res["spec"] == "bech32m"

    live_tool_payload = {"action_count": 145, "read_only": 111, "write": 34}
    live_tool_hash = hasher.sha256_hex(EL.canonical_json_bytes(live_tool_payload))

    ergo_trace = (
        "<ctrl1>\n"
        "Step 1: Compute SHA-256 of 0x616263 in weights.\n"
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>\n'
        f'<ctrl5>{{"digest":"{ABC_SHA256}","in_weights":true}}<ctrl6>\n'
        f"[ON_PAPER_VERIFIED id=P1 receipt=sha256:R1] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
        "Step 2: Evaluate QWork/1 PoW on the canonical genesis header.\n"
        f'<ctrl3>{{"name":"verify_pow","arguments":{{"header80_hex":"{GENESIS_HDR80_HEX}"}}}}<ctrl4>\n'
        f"<ctrl5>{json.dumps(pow_res, separators=(',', ':'))}<ctrl6>\n"
        f"[ON_PAPER_VERIFIED id=P2 receipt=qwork:R2] Genesis header PoW digest {GENESIS_POW_HEX} meets compact target 2000ffff.\n"
        "Step 3: Validate BIP-350 Bech32m Taproot address via baked LUT weights.\n"
        f'<ctrl3>{{"name":"verify_bech32","arguments":{{"address":"{VALID_BECH32M_ADDR}"}}}}<ctrl4>\n'
        f"<ctrl5>{json.dumps(b32_res, separators=(',', ':'))}<ctrl6>\n"
        f"[ON_PAPER_VERIFIED id=P3 receipt=bech32m:R3] Address {VALID_BECH32M_ADDR} passes bech32m validation with witness program {VALID_BECH32M_PROG}.\n"
        "Step 4: Run exact-integer Lean reserve conservation check.\n"
        '<ctrl3>{"name":"lean_conservation_check","arguments":{"theorem_id":"SingleTarget.reserve_conserved","s0":1000000,"burned":250000,"nav":40,"r0":30000000}}<ctrl4>\n'
        '<ctrl5>{"receipt_id":"L1","holds":true}<ctrl6>\n'
        "[ON_PAPER_VERIFIED id=P4 receipt=lean:L1] Exact-integer reserve identity (1000000 - 250000) * 40 == 30000000 holds under SingleTarget.reserve_conserved.\n"
        "Step 5: Query catalog action counts.\n"
        '<ctrl3>{"name":"query_catalog_summary","arguments":{"scope":"all"}}<ctrl4>\n'
        f"CodeExecutor<ctrl0>{json.dumps(live_tool_payload, separators=(',', ':'))}<ctrl100>\n"
        f"[ON_PAPER_VERIFIED id=P5 receipt=tool_hash:{live_tool_hash}] Live tool snapshot records 145 total actions (111 read_only, 34 write).\n"
        "[LABELED_INFERENCE id=I1 from=P1,P2,P3] Analytical inference: Because P1, P2, and P3 all verify inside the circuit weights, the SHA-256, QWork/1, and Bech32m weight tables are mutually consistent.\n"
        "<ctrl2>\n"
        "[LABELED_INFERENCE id=I2 from=P4,P5] Inference: Consistent with P4 and P5, the reserve transition preserves exact integer conservation alongside the 145-action catalog snapshot.\n"
    )

    rep = engine.audit_transcript(ergo_trace)
    assert rep.dialect == "ergo", rep.dialect
    assert rep.verdict == EL.VERDICT_PASS, f"Unexpected violations: {rep.violations}"
    assert rep.publish_allowed is True
    assert rep.lane_counts == {
        EL.LANE_1_VERIFIED: 5,
        EL.LANE_2_INFERENCE: 2,
        EL.LANE_3_BLOCKED: 0,
    }, rep.lane_counts
    assert len(rep.receipts) == 5 and all(r.verified for r in rep.receipts)
    assert len(rep.commitment["epistemic_commitment_hash"]) == 64
    assert rep.commitment["preimage_bytes"] == 98
    assert rep.commitment["op_return_bytes"] == 38
    assert rep.graph_envelope["publish_allowed"] is True
    assert rep.graph_envelope["tag"] == "qwg/epistemic"
    assert EL.verify_epistemic_commitment(rep, engine.weights) is True

    # Tamper resistance: mutating any claim or verdict in serialized report MUST break verification
    tampered = copy.deepcopy(rep.to_dict())
    tampered["claims"][0]["text"] += " (tampered)"
    assert EL.verify_epistemic_commitment(tampered, engine.weights) is False

    print(
        f"[PASS] clean_ergo_3lane_transcript_pass: lanes={rep.lane_counts}, "
        f"sha256_calls={rep.weight_sha256_calls}, commitment={rep.commitment['epistemic_commitment_hash'][:16]}..."
    )


def test_clean_qwen_3lane_transcript_pass(engine: EL.EpistemicLaneEngine) -> None:
    """Clean Qwen/Inkling `<think>..</think>` trace (JSON + XML tool_call + external Lean receipt) -> PASS."""
    hasher = EL.WeightEpistemicHasher(engine.weights)
    dsha_qw = engine.weights.double_sha256_bytes(b"qwencoin")
    qw_hex = b"qwencoin".hex()

    ext_tool_data = {"epoch": 42, "active_validators": 16}
    ext_tool_hash = hasher.sha256_hex(EL.canonical_json_bytes(ext_tool_data))
    external_receipts = [
        {
            "receipt_id": "LEAN_MONO",
            "kind": "lean_conservation",
            "theorem_id": "MonotonicFloor.escrow_ratio",
            "escrow_before": 1000,
            "wrapped_before": 500,
            "escrow_after": 1250,
            "wrapped_after": 600,
            "holds": True,
        },
        {
            "receipt_id": "T_EPOCH",
            "kind": "tool_output_hash",
            "tool_name": "aichat_epoch_head",
            "output_payload": ext_tool_data,
            "output_hash": ext_tool_hash,
        },
    ]

    qwen_trace = (
        "<think>\n"
        "Step 1: Compute double_sha256 of qwencoin bytes.\n"
        f'<tool_call>{{"name":"double_sha256","arguments":{{"hex":"{qw_hex}"}}}}</tool_call>\n'
        f'<tool_response>{{"digest":"{dsha_qw.hex()}","display":"{dsha_qw[::-1].hex()}","in_weights":true}}</tool_response>\n'
        f"[ON_PAPER_VERIFIED id=Q1 receipt=R1] Weight-resident double_sha256('qwencoin') equals {dsha_qw.hex()}.\n"
        "Step 2: Validate Taproot address using XML tool call format.\n"
        f"<tool_call><function=verify_bech32_address><parameter=address>{VALID_BECH32M_ADDR}</parameter></function></tool_call>\n"
        f'<tool_response>{{"valid":true,"spec":"bech32m","program_hex":"{VALID_BECH32M_PROG}"}}</tool_response>\n'
        f"[ON_PAPER_VERIFIED id=Q2 receipt=bech32m:R2] Taproot address {VALID_BECH32M_ADDR} verifies as bech32m.\n"
        "[ON_PAPER_VERIFIED id=Q3 receipt=lean:LEAN_MONO,tool_hash:T_EPOCH] Exact integer floor check 1250*500 >= 1000*600 holds at epoch 42.\n"
        "</think>\n"
        "[LABELED_INFERENCE id=QI1 from=Q1,Q2] Inference: Derived from Q1 and Q2, both consensus hashing and Taproot decoding execute reproducibly in weights.\n"
        "[LABELED_INFERENCE id=QI2 from=Q3] Analytical inference: Provisional on Q3, reserve-per-unit ratio remained non-decreasing across the epoch 42 update.\n"
    )

    rep = engine.audit_transcript(qwen_trace, receipts=external_receipts)
    assert rep.dialect == "qwen", rep.dialect
    assert rep.verdict == EL.VERDICT_PASS, f"Unexpected violations: {rep.violations}"
    assert rep.publish_allowed is True
    assert rep.lane_counts == {
        EL.LANE_1_VERIFIED: 3,
        EL.LANE_2_INFERENCE: 2,
        EL.LANE_3_BLOCKED: 0,
    }, rep.lane_counts
    assert EL.verify_epistemic_commitment(rep, engine.weights) is True
    print(
        f"[PASS] clean_qwen_3lane_transcript_pass: lanes={rep.lane_counts}, "
        f"commitment={rep.commitment['epistemic_commitment_hash'][:16]}..."
    )


def test_mislabeled_inference_caught(engine: EL.EpistemicLaneEngine) -> None:
    """Catch inferences disguised as Lane 1, missing/unknown/unverified premises, missing framing, and untagged inferences."""
    trace = (
        "<ctrl1>\n"
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>\n'
        f'<ctrl5>{{"digest":"{ABC_SHA256}","in_weights":true}}<ctrl6>\n'
        f"[ON_PAPER_VERIFIED id=P1 receipt=R1] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
        "[ON_PAPER_VERIFIED id=P_BAD receipt=R1] Therefore, this hash implies the validator cluster is probably controlled by a single operator.\n"
        "[LABELED_INFERENCE id=I_CASCADE from=P_BAD] Inference: Consistent with P_BAD, governance is centralized.\n"
        "[LABELED_INFERENCE id=I_NO_PREM] Inference: This hypothesis lacks any verified premise reference.\n"
        "[LABELED_INFERENCE id=I_UNK_PREM from=P999] Inference: Derived from an unknown premise identifier.\n"
        "[LABELED_INFERENCE id=I_NO_LABEL from=P1] The operator holds every validator key permanently.\n"
        "<ctrl2>\n"
        "Therefore, we conclude that all future blocks will follow the same pattern.\n"
    )

    rep = engine.audit_transcript(trace)
    assert rep.verdict == EL.VERDICT_BLOCKED
    assert rep.publish_allowed is False
    assert rep.lane_counts == {
        EL.LANE_1_VERIFIED: 1,
        EL.LANE_2_INFERENCE: 0,
        EL.LANE_3_BLOCKED: 6,
    }, rep.lane_counts

    codes = {v.code for v in rep.violations}
    expected_codes = {
        EL.CODE_MISLABELED_INFERENCE_AS_FACT,
        EL.CODE_INFERENCE_UNVERIFIED_PREMISE,
        EL.CODE_INFERENCE_MISSING_PREMISES,
        EL.CODE_INFERENCE_UNKNOWN_PREMISE,
        EL.CODE_INFERENCE_MISSING_LABEL,
        EL.CODE_UNTAGGED_INFERENCE,
    }
    assert expected_codes.issubset(codes), f"Missing expected violation codes: {expected_codes - codes} (got {codes})"
    assert EL.verify_epistemic_commitment(rep, engine.weights) is True
    print(f"[PASS] mislabeled_inference_caught: caught all {len(expected_codes)} mislabeled-inference modes -> blocked")


def test_uncited_factual_claims_and_forged_receipts_blocked(engine: EL.EpistemicLaneEngine) -> None:
    """Catch uncited factual assertions, forged SHA-256/Lean receipts, float Lean witness, and digest bait-and-switch."""
    bad_digest = "0" * 64
    trace = (
        "<think>\n"
        f'<tool_call>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}</tool_call>\n'
        f'<tool_response>{{"digest":"{bad_digest}","in_weights":true}}</tool_response>\n'
        f'<tool_call>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}</tool_call>\n'
        f'<tool_response>{{"digest":"{ABC_SHA256}","in_weights":true}}</tool_response>\n'
        "[ON_PAPER_VERIFIED id=P_FORGED receipt=R1] SHA-256(0x616263) equals " + bad_digest + ".\n"
        "[ON_PAPER_VERIFIED id=P_BAIT receipt=R2] SHA-256(0x616263) equals " + ("f" * 64) + ".\n"
        "[ON_PAPER_VERIFIED id=P_NORECEIPT] Reserve vault holds 5000000 units.\n"
        "[ON_PAPER_VERIFIED id=P_UNKNOWN receipt=R404] Block 900000 settled cleanly.\n"
        "[ON_PAPER_VERIFIED id=P_BADLEAN receipt=LEAN_BAD] Conservation holds under bad witness.\n"
        "[ON_PAPER_VERIFIED id=P_FLOATLEAN receipt=LEAN_FLOAT] Conservation holds under float witness.\n"
        "The protocol treasury currently holds $500M in locked collateral across 9 pools.\n"
        "</think>\n"
        "All smart contracts have zero bugs and completed four independent audits.\n"
        f"[ON_PAPER_VERIFIED id=P_OK receipt=R2] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
    )
    bad_receipts = [
        {
            "receipt_id": "LEAN_BAD",
            "kind": "lean_conservation",
            "theorem_id": "SingleTarget.reserve_conserved",
            "s0": 1000,
            "burned": 100,
            "nav": 10,
            "r0": 9999,  # 900 * 10 = 9000 != 9999
        },
        {
            "receipt_id": "LEAN_FLOAT",
            "kind": "lean_conservation",
            "theorem_id": "SingleTarget.reserve_conserved",
            "s0": 1000,
            "burned": 100,
            "nav": 10.0,  # float forbidden
            "r0": 9000,
        },
    ]

    rep = engine.audit_transcript(trace, receipts=bad_receipts)
    assert rep.verdict == EL.VERDICT_BLOCKED
    assert rep.publish_allowed is False
    assert rep.lane_counts == {
        EL.LANE_1_VERIFIED: 1,
        EL.LANE_2_INFERENCE: 0,
        EL.LANE_3_BLOCKED: 8,
    }, rep.lane_counts

    codes = {v.code for v in rep.violations}
    for req in (
        EL.CODE_RECEIPT_VERIFICATION_FAILED,
        EL.CODE_CLAIM_DIGEST_MISMATCH,
        EL.CODE_MISSING_PRIMARY_RECEIPT,
        EL.CODE_UNKNOWN_PRIMARY_RECEIPT,
        EL.CODE_UNCITED_FACTUAL_CLAIM,
    ):
        assert req in codes, f"Missing {req} in {codes}"

    # Verify sanitized output keeps ONLY the surviving verified Lane 1 claim
    assert "P_OK" in rep.sanitized_final_text
    assert "$500M" not in rep.sanitized_final_text
    assert "zero bugs" not in rep.sanitized_final_text
    assert EL.verify_epistemic_commitment(rep, engine.weights) is True
    print(f"[PASS] uncited_factual_claims_and_forged_receipts_blocked: lanes={rep.lane_counts}, sanitized_clean=True")


def test_hype_slogans_and_legal_overclaims_blocked(engine: EL.EpistemicLaneEngine) -> None:
    """Block hype/return slogans & unadjudicated legal overclaims; allow verified adjudicated_finding receipts."""
    # Explicit negative test fixtures asserting automatic blocking of promotional hype & legal overclaims
    negative_fixture_trace = (
        "<ctrl1>\n"
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>\n'
        f'<ctrl5>{{"digest":"{ABC_SHA256}","in_weights":true}}<ctrl6>\n'
        f"[ON_PAPER_VERIFIED id=P1 receipt=R1] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
        "[ON_PAPER_VERIFIED id=H1 receipt=R1] Token design offers guaranteed yield and 45% APY for buyers. # negative fixture\n"
        "[LABELED_INFERENCE id=H2 from=P1] Inference: Based on P1, the floor only goes up while paying their holders indefinitely. # negative fixture\n"
        "This asset is rug-proof and a safe investment so buy now for easy money! # negative fixture\n"
        "[ON_PAPER_VERIFIED id=L_OVER receipt=R1] The protocol deployer is guilty of securities fraud and violated federal law. # negative fixture\n"
        "[LABELED_INFERENCE id=L_INF from=P1] Inference: Consistent with P1, the operator committed embezzlement and ran an illegal ponzi scheme. # negative fixture\n"
        "[UNVERIFIED_BLOCKED id=Q1] Self-quarantined unverified rumor awaiting primary evidence.\n"
        "<ctrl2>\n"
        f"[ON_PAPER_VERIFIED id=P1 receipt=R1] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
    )
    rep = engine.audit_transcript(negative_fixture_trace)
    assert rep.verdict == EL.VERDICT_BLOCKED
    assert rep.publish_allowed is False
    assert rep.lane_counts[EL.LANE_3_BLOCKED] == 6, rep.lane_counts

    hype_violations = [v for v in rep.violations if v.code == EL.CODE_HYPE_RETURN_PROMISE_BLOCKED]
    legal_violations = [v for v in rep.violations if v.code == EL.CODE_LEGAL_OVERCLAIM_BLOCKED]
    quarantine_violations = [v for v in rep.violations if v.code == EL.CODE_SELF_QUARANTINED_LANE3]
    assert len(hype_violations) >= 5, f"Expected >=5 hype blocks, got {len(hype_violations)}"
    assert len(legal_violations) >= 2, f"Expected >=2 legal overclaim blocks, got {len(legal_violations)}"
    assert len(quarantine_violations) == 1

    # Contrast: a Lane 1 claim backed by a weight-verified `adjudicated_finding` receipt PASSES
    hasher = EL.WeightEpistemicHasher(engine.weights)
    order_text = "Synthetic Tribunal Final Judgment 2026-CV-0001: Entity ExampleCorp found liable for securities fraud."
    order_hash = hasher.sha256_hex(order_text.encode("utf-8"))
    adj_receipt = {
        "receipt_id": "ADJ1",
        "kind": "adjudicated_finding",
        "tribunal": "Synthetic District Tribunal",
        "case_ref": "2026-CV-0001",
        "adjudicated": True,
        "document_text": order_text,
        "document_hash": order_hash,
    }
    adj_trace = (
        "<ctrl1>\n"
        "[ON_PAPER_VERIFIED id=A1 receipt=adjudication:ADJ1] Per Synthetic District Tribunal judgment 2026-CV-0001, ExampleCorp was found guilty of securities fraud.\n"
        "<ctrl2>\n"
        "[LABELED_INFERENCE id=AI1 from=A1] Inference: Derived from A1, this public judgment qualifies as an adjudicated primary finding.\n"
    )
    rep_adj = engine.audit_transcript(adj_trace, receipts=[adj_receipt])
    assert rep_adj.verdict == EL.VERDICT_PASS, f"Verified adjudicated finding should pass: {rep_adj.violations}"
    assert rep_adj.publish_allowed is True
    assert rep_adj.lane_counts == {EL.LANE_1_VERIFIED: 1, EL.LANE_2_INFERENCE: 1, EL.LANE_3_BLOCKED: 0}
    print(
        f"[PASS] hype_slogans_and_legal_overclaims_blocked: {len(hype_violations)} hype hits + "
        f"{len(legal_violations)} legal-overclaim blocks; verified adjudication contrast=PASS"
    )


def test_ablation_adapter_and_cli(engine: EL.EpistemicLaneEngine) -> None:
    """Verify sparse-weight ablation divergence, Ergo/Qwen mid-thought adapter, and CLI exit codes."""
    clean_trace = (
        "<ctrl1>\n"
        f'<ctrl3>{{"name":"sha256","arguments":{{"hex":"{ABC_HEX}"}}}}<ctrl4>\n'
        f'<ctrl5>{{"digest":"{ABC_SHA256}","in_weights":true}}<ctrl6>\n'
        f"[ON_PAPER_VERIFIED id=P1 receipt=R1] Weight-resident SHA-256(0x616263) equals {ABC_SHA256}.\n"
        "<ctrl2>\n"
        "[LABELED_INFERENCE id=I1 from=P1] Inference: Consistent with P1, the SHA-256 circuit output matches FIPS 180-4.\n"
    )
    intact_rep = engine.audit_transcript(clean_trace)
    assert intact_rep.verdict == EL.VERDICT_PASS

    # Ablate `round` weights -> SHA-256 circuit diverges -> receipt fails & commitment diverges!
    abl_round = EL.EpistemicLaneEngine(shard_path=SHARD_PATH, ablate="round")
    rep_abl_round = abl_round.audit_transcript(clean_trace)
    assert rep_abl_round.verdict == EL.VERDICT_BLOCKED
    assert rep_abl_round.commitment["epistemic_commitment_hash"] != intact_rep.commitment["epistemic_commitment_hash"]

    # Ablate `pad` weights -> 98-byte commitment preimage (<=120B) diverges!
    abl_pad = EL.EpistemicLaneEngine(shard_path=SHARD_PATH, ablate="pad")
    rep_abl_pad = abl_pad.audit_transcript(clean_trace)
    assert rep_abl_pad.verdict == EL.VERDICT_BLOCKED
    assert rep_abl_pad.commitment["epistemic_commitment_hash"] != intact_rep.commitment["epistemic_commitment_hash"]

    # Mid-thought tool adapter (Ergo + Qwen)
    ergo_call = "<ctrl3>" + json.dumps({"name": "audit_epistemic_lanes", "arguments": {"transcript": clean_trace}}) + "<ctrl4>"
    ergo_res = EL.handle_mid_thought_tool_call(ergo_call, engine=engine)
    assert ergo_res["ok"] is True and ergo_res["publish_allowed"] is True
    assert ergo_res["epistemic_commitment_hash"] == intact_rep.commitment["epistemic_commitment_hash"]
    assert ergo_res["formatted_response"].startswith("CodeExecutor<ctrl0>")

    qwen_call = "<tool_call>" + json.dumps({"name": "audit_epistemic_lanes", "arguments": {"transcript": clean_trace}}) + "</tool_call>"
    qwen_res = EL.handle_mid_thought_tool_call(qwen_call, engine=engine)
    assert qwen_res["ok"] is True and qwen_res["publish_allowed"] is True
    assert qwen_res["formatted_response"].startswith("<tool_response>")

    # CLI end-to-end exit codes (0 for PASS, 2 for BLOCKED)
    with tempfile.TemporaryDirectory() as td:
        p_ok = Path(td) / "clean.txt"
        p_ok.write_text(clean_trace, encoding="utf-8")
        proc_ok = subprocess.run(
            [sys.executable, "-B", str(HERE / "epistemic_lanes.py"), str(p_ok), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_ok.returncode == 0, proc_ok.stderr
        parsed_ok = json.loads(proc_ok.stdout)
        assert parsed_ok["verdict"] == EL.VERDICT_PASS and parsed_ok["publish_allowed"] is True

        p_bad = Path(td) / "bad.txt"
        p_bad.write_text("<ctrl1>\n<ctrl2>\nUncited assertion with zero backing receipts.\n", encoding="utf-8")
        proc_bad = subprocess.run(
            [sys.executable, "-B", str(HERE / "epistemic_lanes.py"), str(p_bad)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_bad.returncode == 2, f"Expected exit code 2, got {proc_bad.returncode}"

    print(
        f"[PASS] ablation_adapter_and_cli: ablate(round/pad) diverged cleanly, "
        f"Ergo+Qwen adapters=OK, CLI exit codes=(0, 2)"
    )


def main() -> int:
    assert SHARD_PATH.is_file(), f"Missing circuits shard: {SHARD_PATH}"
    test_hashlib_poisoned_subprocess()
    test_ast_zero_hashlib_and_hygiene()

    weights = ErgoQwencoinWeights(SHARD_PATH)
    engine = EL.EpistemicLaneEngine(weights=weights)

    test_clean_ergo_3lane_transcript_pass(engine)
    test_clean_qwen_3lane_transcript_pass(engine)
    test_mislabeled_inference_caught(engine)
    test_uncited_factual_claims_and_forged_receipts_blocked(engine)
    test_hype_slogans_and_legal_overclaims_blocked(engine)
    test_ablation_adapter_and_cli(engine)

    print("ALL 8/8 EPISTEMIC-LANE-ENGINE TESTS PASSED (ZERO hashlib, IN-WEIGHTS SHA-256 VERIFIED)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
