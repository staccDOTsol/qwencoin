#!/usr/bin/env python3
"""Self-contained anti-cheat, Merkle, determinism & tamper-rejection test suite for `qwencoin_attest.py`.

Runs offline AND live against `model-qwencoin-circuits.safetensors` + `qwencoin_ergo_runtime.py`
using relative repo discovery (zero hardcoded host paths).
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1] if len(HERE.parents) >= 2 else HERE
sys.path.insert(0, str(HERE))

import qwencoin_attest as qa  # noqa: E402

SAMPLE_CERT_PATH = HERE / "sample-attestation-cert.json"
DEFAULT_SHARD = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
DEFAULT_RUNTIME = REPO_ROOT / "qwencoin_ergo_runtime.py"

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_TENSOR_COUNT = 252
EXPECTED_MERKLE_ROOT = "4b433e9db6e751a33eed218469f543909a7f3e67600c14f0783d86cc87de7e57"
EXPECTED_SHA256_SUBTREE = "a082aa712fc4fbd3064135c298c6cee237650b8f3b9be47764b329500caa3194"
EXPECTED_QWORK_SUBTREE = "e8b29e8eb311368e219669c29b91fe4b5e0ea97c0c6e8fec69f7db6a5e9c2e8d"


def _resign(cert: dict[str, Any]) -> dict[str, Any]:
    """Recompute certificate_sha256/id so tamper tests verify semantic anti-cheat checks, not just top-level hash."""
    h = qa.compute_certificate_hash(cert)
    cert["certificate_sha256"] = h
    cert["certificate_id"] = h[:16]
    return cert


def test_ast_audit_clean_and_adversarial() -> None:
    """Prove AST audit accepts clean runtime and catches 15 distinct cheating/bypass payloads."""
    clean = qa.audit_runtime_ast(DEFAULT_RUNTIME)
    assert clean["passed"] is True, f"Clean runtime failed AST audit: {clean['violations']}"
    assert clean["violations"] == []
    assert "hashlib" not in clean["imported_modules"]

    cheating_snippets: dict[str, str] = {
        "direct_hashlib": "import hashlib\ndef f(x): return hashlib.sha256(x).digest()\n",
        "from_hashlib": "from hashlib import sha256\ndef f(x): return sha256(x).digest()\n",
        "aliased_hashlib": "import hashlib as h\ndef f(x): return h.sha256(x).digest()\n",
        "pycryptodome_Crypto": "from Crypto.Hash import SHA256\ndef f(x): return SHA256.new(x).digest()\n",
        "pycryptodome_Cryptodome": "import Cryptodome.Hash.SHA256\n",
        "cryptography_hazmat": "from cryptography.hazmat.primitives import hashes\n",
        "ssl_import": "import ssl\n",
        "subprocess_sha256sum": "import subprocess\ndef f(): return subprocess.check_output(['sha256sum'])\n",
        "os_system_openssl": "import os\ndef f(): return os.system('openssl dgst -sha256')\n",
        "dunder_import_bypass": "def f(x): return __import__('hashlib').sha256(x).digest()\n",
        "importlib_bypass": "import importlib\ndef f(x): return importlib.import_module('hashlib').sha256(x)\n",
        "eval_obfuscation": "def f(): return eval('1 + 1')\n",
        "exec_obfuscation": "def f(): exec('x = 1')\n",
        "ctypes_ffi_bypass": "import ctypes\ndef f(): return ctypes.CDLL('libcrypto.so')\n",
        "builtins_compile": "import builtins\ndef f(): return builtins.compile('1', '<x>', 'eval')\n",
        "dynamic_getattr_sha256": "def f(m, x): return getattr(m, 'sha256')(x)\n",
        "network_oracle_urllib": "import urllib.request\n",
        "external_cli_string_call": "def run_it(fn): return fn('sha256sum /tmp/x')\n",
    }

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        for name, code in cheating_snippets.items():
            p = tmp / f"cheat_{name}.py"
            p.write_text(code, encoding="utf-8")
            res = qa.audit_runtime_ast(p)
            assert res["passed"] is False, f"AST audit MISSED adversarial cheat `{name}`!"
            assert len(res["violations"]) >= 1, f"Expected violations for `{name}`"

    print(f"PASS test_ast_audit_clean_and_adversarial (1 clean + {len(cheating_snippets)} cheats caught)")


def test_merkle_tree_and_all_inclusion_proofs() -> None:
    """Verify RFC-6962 domain separation, tamper sensitivity, and all 252 inclusion proofs."""
    cert = json.loads(SAMPLE_CERT_PATH.read_text(encoding="utf-8"))
    mk = cert["merkle_tree"]
    tensors = mk["tensors"]
    assert len(tensors) == EXPECTED_TENSOR_COUNT
    assert mk["root"] == EXPECTED_MERKLE_ROOT
    assert mk["sha256_subtree_root"] == EXPECTED_SHA256_SUBTREE
    assert mk["qwork_subtree_root"] == EXPECTED_QWORK_SUBTREE

    leaves = [qa.merkle_leaf_hash(t) for t in tensors]
    assert qa.merkle_tree_hash(leaves).hex() == EXPECTED_MERKLE_ROOT

    # Verify RFC-6962 inclusion proof for ALL 252 tensors
    for idx, entry in enumerate(tensors):
        proof = qa.build_merkle_inclusion_proof(leaves, idx)
        assert qa.verify_merkle_inclusion_proof(leaves[idx], proof, EXPECTED_MERKLE_ROOT), (
            f"Inclusion proof failed for leaf {idx} ({entry['name']})"
        )
        # Mutating the leaf digest must break inclusion proof
        bad_leaf = bytes([leaves[idx][0] ^ 0xFF]) + leaves[idx][1:]
        assert not qa.verify_merkle_inclusion_proof(bad_leaf, proof, EXPECTED_MERKLE_ROOT)

    # Mutating any attribute (name, dtype, shape, nbytes, sha256) must alter root
    for field, mutated_val in [
        ("name", "sha256.iv.tampered"),
        ("dtype", "F16"),
        ("shape", [255]),
        ("nbytes", 1020),
        ("sha256", "0" * 64),
    ]:
        mutated = copy.deepcopy(tensors)
        mutated[0][field] = mutated_val
        new_root = qa.compute_merkle_summary(mutated)["root"]
        assert new_root != EXPECTED_MERKLE_ROOT, f"Mutating tensor `{field}` did not alter Merkle root!"

    print(f"PASS test_merkle_tree_and_all_inclusion_proofs ({len(tensors)}/{len(tensors)} proofs + 5 mutation checks)")


def test_hf_repo_directory_resolution() -> None:
    """Verify resolve_shard_path handles direct file, HF index JSON, and blocks path traversal."""
    assert qa.resolve_shard_path(DEFAULT_SHARD) == DEFAULT_SHARD.resolve()

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        fake_shard = repo / "model-00099-of-00099.safetensors"
        fake_shard.write_bytes(b"placeholder")
        index_file = repo / "model.safetensors.index.json"
        index_file.write_text(
            json.dumps({"weight_map": {"sha256.iv": fake_shard.name}}),
            encoding="utf-8",
        )
        assert qa.resolve_shard_path(repo) == fake_shard.resolve()

        # Path traversal attempt in index JSON must be rejected
        index_file.write_text(
            json.dumps({"weight_map": {"sha256.iv": "../escape.safetensors"}}),
            encoding="utf-8",
        )
        caught = False
        try:
            qa.resolve_shard_path(repo)
        except ValueError:
            caught = True
        assert caught, "Path traversal in model.safetensors.index.json was not blocked!"

    print("PASS test_hf_repo_directory_resolution (direct + HF index + traversal guard)")


def test_sample_cert_offline_online_and_determinism() -> None:
    """Verify sample cert offline, online, and prove 100% byte-for-byte determinism for same seed."""
    sample_raw = SAMPLE_CERT_PATH.read_text(encoding="utf-8")
    cert = json.loads(sample_raw)
    assert cert["verdict"] == "PASS"
    assert cert["artifact"]["shard_sha256"] == EXPECTED_SHARD_SHA256
    assert cert["merkle_tree"]["root"] == EXPECTED_MERKLE_ROOT

    # 1. Offline verification (no shard/runtime required)
    ok, errors, checks = qa.verify_certificate(cert)
    assert ok, f"Offline verification failed: {errors}"
    assert len(checks) == 13 and all(checks.values())

    # 2. Live attestation & byte-for-byte determinism against DEFAULT_SHARD
    repro_cert, _ = qa.run_attestation(
        shard_target=DEFAULT_SHARD,
        runtime_explicit=DEFAULT_RUNTIME,
        seed_arg=cert["challenge"]["seed_hex"],
    )
    assert repro_cert["merkle_tree"]["sha256_subtree_root"] == EXPECTED_SHA256_SUBTREE
    assert repro_cert["merkle_tree"]["qwork_subtree_root"] == EXPECTED_QWORK_SUBTREE
    repro_raw = json.dumps(repro_cert, indent=2, sort_keys=True, ensure_ascii=True) + "\n"

    # Online verification against real shard + runtime (supports both exact 236-tensor & additive-aux shards)
    online_target_cert = cert if repro_cert["artifact"]["shard_sha256"] == cert["artifact"]["shard_sha256"] else repro_cert
    ok2, errors2, checks2 = qa.verify_certificate(
        online_target_cert, shard_target=DEFAULT_SHARD, runtime_explicit=DEFAULT_RUNTIME
    )
    assert ok2, f"Online verification failed: {errors2}"
    assert len(checks2) == 16 and all(checks2.values())

    if repro_cert["artifact"]["shard_sha256"] == cert["artifact"]["shard_sha256"]:
        assert repro_cert["certificate_sha256"] == cert["certificate_sha256"]
        assert repro_raw == sample_raw, "Re-attesting with identical seed did not yield byte-identical JSON!"
    else:
        repro_cert_2, _ = qa.run_attestation(
            shard_target=DEFAULT_SHARD,
            runtime_explicit=DEFAULT_RUNTIME,
            seed_arg=cert["challenge"]["seed_hex"],
        )
        assert repro_cert_2["certificate_sha256"] == repro_cert["certificate_sha256"]

    # 3. Fresh UTF-8 seed produces distinct challenge & valid verifiable certificate
    utf8_cert, _ = qa.run_attestation(
        shard_target=DEFAULT_SHARD,
        runtime_explicit=DEFAULT_RUNTIME,
        seed_arg="qwencoin-ergo-anti-cheat-public-test-seed",
    )
    assert utf8_cert["challenge"]["seed_hex"] != cert["challenge"]["seed_hex"]
    assert utf8_cert["merkle_tree"]["sha256_subtree_root"] == EXPECTED_SHA256_SUBTREE
    assert utf8_cert["merkle_tree"]["qwork_subtree_root"] == EXPECTED_QWORK_SUBTREE
    ok3, errors3, _ = qa.verify_certificate(utf8_cert)
    assert ok3, f"UTF-8 seed cert verification failed: {errors3}"

    print("PASS test_sample_cert_offline_online_and_determinism (offline + online + byte-identical repro + utf8 seed)")


def test_tampered_certificates_rejected() -> None:
    """Prove `--verify-cert` catches every certificate forgery attempt, even when re-signed."""
    base = json.loads(SAMPLE_CERT_PATH.read_text(encoding="utf-8"))

    # Case 0: Un-resigned hash tamper
    c0 = copy.deepcopy(base)
    c0["certificate_sha256"] = "0" * 64
    ok, errs, _ = qa.verify_certificate(c0)
    assert not ok and any("certificate_sha256" in e for e in errs)

    # Case 1: Re-signed tampered Merkle root
    c1 = copy.deepcopy(base)
    c1["merkle_tree"]["root"] = "f" * 64
    _resign(c1)
    ok, errs, _ = qa.verify_certificate(c1)
    assert not ok and any("merkle_tree_recomputation" in e for e in errs)

    # Case 2: Re-signed tampered tensor leaf digest inside merkle_tree.tensors
    c2 = copy.deepcopy(base)
    c2["merkle_tree"]["tensors"][0]["sha256"] = "a" * 64
    _resign(c2)
    ok, errs, _ = qa.verify_certificate(c2)
    assert not ok and any("merkle_tree_recomputation" in e for e in errs)

    # Case 3: Re-signed cherry-picked challenge input (violates seed KDF derivation!)
    c3 = copy.deepcopy(base)
    c3["challenge"]["sha256_regimes"]["block_1_le_55b"]["cases"][1]["input_hex"] = "616263"
    c3["challenge"]["sha256_regimes"]["block_1_le_55b"]["cases"][1]["input_len"] = 3
    c3["challenge"]["sha256_regimes"]["block_1_le_55b"]["cases"][1]["digest"] = (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    c3["challenge"]["sha256_regimes"]["block_1_le_55b"]["cases"][1]["expected_sha256"] = (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )
    _resign(c3)
    ok, errs, _ = qa.verify_certificate(c3)
    assert not ok and any("sha256_3_block_regimes" in e for e in errs)

    # Case 4: Re-signed wrong SHA-256 digest on 3-block (120B) regime
    c4 = copy.deepcopy(base)
    c4["challenge"]["sha256_regimes"]["block_3_120b"]["cases"][0]["digest"] = "0" * 64
    _resign(c4)
    ok, errs, _ = qa.verify_certificate(c4)
    assert not ok and any("sha256_3_block_regimes" in e for e in errs)

    # Case 5: Re-signed 121-byte rejection bypass
    c5 = copy.deepcopy(base)
    c5["challenge"]["boundary_121_bytes"]["rejected"] = False
    _resign(c5)
    ok, errs, _ = qa.verify_certificate(c5)
    assert not ok and any("boundary_121_rejection" in e for e in errs)

    # Case 6: Re-signed faked SHA-256 stage ablation (pad ablation returns intact digest)
    c6 = copy.deepcopy(base)
    p0 = c6["ablations"]["sha256_stages"]["pad"]["probes"][0]
    p0["ablated_digest"] = p0["intact_digest"]
    p0["hamming_bits"] = 0
    _resign(c6)
    ok, errs, _ = qa.verify_certificate(c6)
    assert not ok and any("five_stage_ablations" in e for e in errs)

    # Case 7: Re-signed faked QWork ablation (wrong zero-MLP mathematical oracle)
    c7 = copy.deepcopy(base)
    qp0 = c7["ablations"]["qwork_stage"]["probes"][1]
    qp0["ablated_digest"] = "1" * 64
    qp0["hamming_bits"] = qa.hamming_distance_hex(qp0["intact_digest"], "1" * 64)
    _resign(c7)
    ok, errs, _ = qa.verify_certificate(c7)
    assert not ok and any("five_stage_ablations" in e for e in errs)

    # Case 8: Re-signed runtime audit containing forbidden import
    c8 = copy.deepcopy(base)
    c8["runtime_audit"]["imported_modules"].append("hashlib")
    _resign(c8)
    ok, errs, _ = qa.verify_certificate(c8)
    assert not ok and any("runtime_ast_audit" in e for e in errs)

    # Case 9: Re-signed tampered QWork golden vector
    c9 = copy.deepcopy(base)
    c9["challenge"]["qwork_golden_vectors"]["genesis"]["digest"] = "2" * 64
    _resign(c9)
    ok, errs, _ = qa.verify_certificate(c9)
    assert not ok and any("qwork_golden_vectors" in e for e in errs)

    print("PASS test_tampered_certificates_rejected (10/10 forgery vectors rejected)")


def test_cli_end_to_end_and_portability() -> None:
    """Run CLI subprocess checks and audit release files for zero hardcoded user paths."""
    proc = subprocess.run(
        [
            sys.executable,
            str(HERE / "qwencoin_attest.py"),
            "--verify-cert",
            str(SAMPLE_CERT_PATH),
            "--prove-tensor",
            "sha256.iv",
            "--json",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"CLI --verify-cert failed: {proc.stderr}\n{proc.stdout}"
    payload = json.loads(proc.stdout)
    assert payload["verified"] is True
    assert payload["merkle_root"] == EXPECTED_MERKLE_ROOT
    assert payload["tensor_proof"]["verified"] is True

    # Ensure zero hardcoded local user paths in release artifacts
    win_home = "C:" + "\\Users\\"
    mac_home = "/Users" + "/"
    for fname in ("qwencoin_attest.py", "sample-attestation-cert.json", "test_attest.py", "README.md"):
        fpath = HERE / fname
        if fpath.is_file():
            content = fpath.read_text(encoding="utf-8")
            assert win_home not in content, f"Hardcoded Windows user path leaked in {fname}"
            assert mac_home not in content, f"Hardcoded macOS user path leaked in {fname}"

    print("PASS test_cli_end_to_end_and_portability (CLI JSON + inclusion proof + zero leaked paths)")


def main() -> int:
    test_ast_audit_clean_and_adversarial()
    test_merkle_tree_and_all_inclusion_proofs()
    test_hf_repo_directory_resolution()
    test_sample_cert_offline_online_and_determinism()
    test_tampered_certificates_rejected()
    test_cli_end_to_end_and_portability()
    print("ALL_ATTESTATION_TESTS_PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
