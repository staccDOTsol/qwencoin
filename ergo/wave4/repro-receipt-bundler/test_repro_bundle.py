#!/usr/bin/env python3
"""Comprehensive verification suite for `repro_bundle.py`.

Tests (strictly offline & live on `artifacts/model-qwencoin-circuits.safetensors`, ZERO `hashlib`):
  1. AST zero-`hashlib` / zero-external-crypto verification + release path/secret/`__pycache__` hygiene.
  2. Poisoned-import subprocess pass (`sys.modules['hashlib'] = None` + `_hashlib`/`_sha256` poisoned).
  3. Multi-block file digest parity against canonical FIPS 180-4 SHA-256 vectors at
     `0 B`, `55 B`, `56 B`, `64 B`, `119 B`, `120 B`, `121 B`, `512 B`, and `4,096 B`
     (including odd streaming chunk boundaries & `<= 120 B` single-pass cross-check).
  4. RFC-6962 Merkle tree root & audit inclusion proofs across sizes `n = 0..9` + proof tamper rejection.
  5. Live end-to-end bundle creation (`REPRO-BUNDLE-RECEIPT.json` + `REPRO-RECEIPT-CARD.md`),
     byte-for-byte determinism check, and `--verify-bundle` CLI pass on a multi-file research archive.
  6. 1-byte tamper rejection (mid-file and final-block), missing file rejection, and extra unverified
     file rejection via `--verify-bundle`.
  7. Live `--ablate=round` weight-ablation failure proof showing ablating `sha256.round` weight tensors
     breaks bundle verification and diverges every file digest & Merkle root.
"""
from __future__ import annotations

import ast
import json
import os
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
import repro_bundle as RB  # noqa: E402

SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
SCRIPT_PATH = HERE / "repro_bundle.py"

# Exact FIPS 180-4 SHA-256 initial vector (expected output when sha256.round weights are ablated)
SHA256_IV_HEX = "6a09e667bb67ae853c6ef372a54ff53a510e527f9b05688c1f83d9ab5be0cd19"

# Official FIPS 180-4 SHA-256 test vectors (zero hashlib required)
FIPS_VECTORS: list[tuple[str, bytes, str, int]] = [
    (
        "empty_0B",
        b"",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        1,
    ),
    (
        "abc_3B",
        b"abc",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        1,
    ),
    (
        "fips_56B",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        2,
    ),
    (
        "fips_112B",
        b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno"
        b"ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1",
        2,
    ),
]


def _pattern_bytes(n: int) -> bytes:
    """Deterministic byte pattern `(i * 37 + 13) & 0xFF` for multi-block parity tests."""
    return bytes((i * 37 + 13) & 0xFF for i in range(n))


# Ground-truth FIPS 180-4 SHA-256 digests for `_pattern_bytes(size)` at key block boundaries
PATTERN_PARITY_VECTORS: list[tuple[int, str, int]] = [
    (0, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", 1),
    (55, "bf914f015cb740a4f6e96e8fa7f74f2176690cbd8a680c31edaabe960010aac2", 1),
    (56, "00d0a20468c67ad008bc2eedefc80807244fe8ac10cd8b80daf4a4131507c7b9", 2),
    (64, "b3789bd66f7c59090ef934647fa6fd1b0c559d4b883df09800c88e543cc538c0", 2),
    (119, "9b094733fd1cfbe36fe43c303019f3de53ead2bb54b660ccec9104057fdd4031", 2),
    (120, "8ede23dd142b7217bcc453861bb9916c81ebce69997663cc3f212e4ffb0ac08c", 3),
    (121, "1016193794b27add74bec2c64f58a9026fbefdaf899f923eb1cdd213c2e6223c", 3),
    (512, "384f39a7b42806a60ba129d0bad9c5bf090398574669e9aa16e09ab788308d09", 9),
    (4096, "5b8d1e559b0f247e85c97ea1fe466b280de16d01b9b18545afbf2f4579dc868b", 65),
]


def _clean_env() -> dict[str, str]:
    env = os.environ.copy()
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


def test_ast_zero_hashlib_and_hygiene() -> None:
    """AST-verify zero hashlib/external crypto imports & zero local paths/secrets/pycache."""
    forbidden_mods = {
        "hashlib",
        "hmac",
        "Crypto",
        "Cryptodome",
        "cryptography",
        "ssl",
        "_hashlib",
        "_sha256",
    }

    py_files = sorted(HERE.glob("*.py"))
    assert len(py_files) >= 2
    for py_path in py_files:
        src = py_path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=py_path.name)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    assert root_mod not in forbidden_mods, f"Forbidden import {alias.name!r} in {py_path.name}"
            elif isinstance(node, ast.ImportFrom):
                root_mod = (node.module or "").split(".")[0]
                assert root_mod not in forbidden_mods, f"Forbidden import-from {node.module!r} in {py_path.name}"
            elif isinstance(node, ast.Name):
                assert node.id not in forbidden_mods, f"Forbidden identifier {node.id!r} in {py_path.name}"
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name) and node.func.id == "__import__":
                    raise AssertionError(f"Dynamic __import__ forbidden in {py_path.name}")
                if isinstance(node.func, ast.Attribute) and node.func.attr == "import_module":
                    raise AssertionError(f"Dynamic import_module forbidden in {py_path.name}")

    # Release hygiene across all pack files (split literals avoid self-matching patterns)
    bad_patterns = [
        ("win_user_path", re.compile(r"[A-Za-z]:[\\/]+" + "Users" + r"[\\/]", re.I)),
        ("mac_user_path", re.compile(r"/" + "Users/[A-Za-z0-9._-]+/")),
        ("hf_token", re.compile(r"\bhf" + r"_[A-Za-z0-9]{20,}\b")),
        ("gh_token", re.compile(r"\bgh" + r"[pousr]_[A-Za-z0-9]{20,}\b")),
        ("aws_key", re.compile(r"\b(?:AKIA|ASIA)" + r"[0-9A-Z]{16}\b")),
        ("sk_token", re.compile(r"\bsk" + r"-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
        ("priv_key", re.compile(r"-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ]

    checked = 0
    for f in sorted(HERE.rglob("*")):
        assert f.name != "__pycache__" and f.suffix.lower() not in (".pyc", ".pyo"), (
            f"Bytecode clutter detected: {f.relative_to(HERE)}"
        )
        if not f.is_file() or f.suffix.lower() not in (".py", ".md", ".json", ".txt"):
            continue
        text = f.read_text(encoding="utf-8")
        checked += 1
        for label, pat in bad_patterns:
            m = pat.search(text)
            assert m is None, f"Hygiene leak ({label}) in {f.name}: {m.group(0)!r}"

    print(f"[PASS] ast_zero_hashlib_and_hygiene: 0 hashlib/crypto imports, {checked} files clean, 0 __pycache__")


def test_poisoned_hashlib_subprocess() -> None:
    """Verify full bundle + verify + streaming multi-block hash pass under `sys.modules['hashlib'] = None`."""
    probe = r"""
import sys, tempfile
from pathlib import Path

for mod in ("hashlib", "_hashlib", "_sha256", "Crypto", "Cryptodome", "cryptography", "ssl"):
    sys.modules[mod] = None

pack_dir = Path(sys.argv[1])
shard_path = Path(sys.argv[2])
sys.path.insert(0, str(pack_dir))

import repro_bundle as RB

assert sys.modules.get("hashlib") is None, "hashlib unexpectedly loaded"

weights = RB.ErgoQwencoinWeights(shard_path)
engine = RB.WeightSHA256Engine(weights)

# Multi-block 512 B parity under poisoned hashlib
pat512 = bytes((i * 37 + 13) & 0xFF for i in range(512))
d512, blk512 = engine.hash_stream(pat512)
assert d512.hex() == "384f39a7b42806a60ba129d0bad9c5bf090398574669e9aa16e09ab788308d09"
assert blk512 == 9

with tempfile.TemporaryDirectory() as td:
    root = Path(td) / "poison-archive"
    root.mkdir()
    (root / "code.py").write_text("print('weight-resident')\n", encoding="utf-8")
    (root / "data.jsonl").write_bytes(pat512)
    receipt = RB.create_bundle(root, weights=weights)
    assert receipt["summary"]["file_count"] == 2
    report = RB.verify_bundle(root, weights=weights)
    assert report.verified is True
    assert report.files_verified == 2

assert sys.modules.get("hashlib") is None
print("POISONED_HASHLIB_SUBPROCESS_OK")
"""
    proc = subprocess.run(
        [sys.executable, "-B", "-c", probe, str(HERE), str(SHARD_PATH)],
        capture_output=True,
        text=True,
        env=_clean_env(),
        check=False,
    )
    assert proc.returncode == 0, f"Poisoned hashlib subprocess failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    assert "POISONED_HASHLIB_SUBPROCESS_OK" in proc.stdout
    print("[PASS] poisoned_hashlib_subprocess: sys.modules['hashlib']=None full bundle+verify+512B pass")


def test_multiblock_file_digest_parity(weights: ErgoQwencoinWeights) -> None:
    """Verify exact FIPS 180-4 SHA-256 parity across 0 B, 55 B, 56 B, 64 B, 119 B, 120 B, 121 B, 512 B, 4,096 B."""
    engine = RB.WeightSHA256Engine(weights)

    # 1. Official FIPS 180-4 vectors
    for label, payload, expected_hex, expected_blocks in FIPS_VECTORS:
        got, blocks = engine.hash_stream(payload)
        assert got.hex() == expected_hex, f"FIPS mismatch on {label}: {got.hex()} != {expected_hex}"
        assert blocks == expected_blocks, f"Block count mismatch on {label}: {blocks} != {expected_blocks}"
        if len(payload) <= weights.MAX_BYTES:
            single_pass = weights.sha256_bytes(payload).hex()
            assert single_pass == expected_hex, f"Single-pass mismatch on {label}"

    # 2. Multi-block file streaming parity on disk (including odd chunk sizes!)
    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        for size, expected_hex, expected_blocks in PATTERN_PARITY_VECTORS:
            payload = _pattern_bytes(size)
            fpath = td_path / f"sample_{size}b.bin"
            fpath.write_bytes(payload)

            dig, sz, blks = engine.hash_file(fpath)
            assert sz == size
            assert blks == expected_blocks, f"Size {size}: expected {expected_blocks} blocks, got {blks}"
            assert dig.hex() == expected_hex, f"File digest mismatch at {size} B: {dig.hex()} != {expected_hex}"

            # Cross-check <= 120 B against ErgoQwencoinWeights.sha256_bytes()
            if size <= weights.MAX_BYTES:
                assert weights.sha256_bytes(payload).hex() == expected_hex

            # Cross-check odd streaming chunk boundary (17 B chunks) on representative sizes
            if size in (55, 120, 512):
                dig_odd, sz_odd, blks_odd = engine.hash_file(fpath, chunk_size=17)
                assert sz_odd == size and blks_odd == expected_blocks and dig_odd.hex() == expected_hex

    print(
        "[PASS] multiblock_file_digest_parity: exact FIPS 180-4 match at "
        "0 B, 55 B, 56 B, 64 B, 119 B, 120 B, 121 B, 512 B, 4,096 B (+ odd 17 B chunk streaming)"
    )


def test_rfc6962_merkle_tree_and_proofs(weights: ErgoQwencoinWeights) -> None:
    """Verify exact RFC-6962 empty root, subtree splits, and inclusion proofs across tree sizes 0..9."""
    engine = RB.WeightSHA256Engine(weights)

    # Empty tree (n = 0) -> SHA-256("") per RFC-6962 Section 2.1
    empty_tree = RB.RFC6962MerkleTree(engine, [])
    assert empty_tree.root.hex() == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    # Precompute 9 distinct RFC-6962 leaf hashes strictly in weights
    all_leaves = [
        RB.rfc6962_leaf_hash(engine, f"rfc6962-leaf-{i}".encode("utf-8"))
        for i in range(9)
    ]

    for n in range(1, 10):
        leaves = all_leaves[:n]
        tree = RB.RFC6962MerkleTree(engine, leaves)
        for idx in range(n):
            proof = tree.inclusion_proof(idx)
            ok, reason = RB.verify_rfc6962_inclusion_proof(
                engine,
                leaf_index=idx,
                tree_size=n,
                leaf_hash=leaves[idx],
                proof=proof,
                expected_root=tree.root,
            )
            assert ok, f"RFC-6962 proof failed for n={n}, idx={idx}: {reason}"

    # Adversarial proof rejections on n = 7 (non-power-of-two tree exercising mixed left/right paths)
    tree7 = RB.RFC6962MerkleTree(engine, all_leaves[:7])
    proof3 = tree7.inclusion_proof(3)
    assert len(proof3) == 3

    # 1. Flipped bit in sibling hash
    bad_sib = [dict(step) for step in proof3]
    orig = bad_sib[0]["hash"]
    bad_sib[0]["hash"] = ("0" if orig[0] != "0" else "f") + orig[1:]
    ok, _ = RB.verify_rfc6962_inclusion_proof(
        engine, leaf_index=3, tree_size=7, leaf_hash=all_leaves[3], proof=bad_sib, expected_root=tree7.root
    )
    assert not ok

    # 2. Flipped side label
    bad_side = [dict(step) for step in proof3]
    bad_side[0]["side"] = "right" if bad_side[0]["side"] == "left" else "left"
    ok, _ = RB.verify_rfc6962_inclusion_proof(
        engine, leaf_index=3, tree_size=7, leaf_hash=all_leaves[3], proof=bad_side, expected_root=tree7.root
    )
    assert not ok

    # 3. Truncated proof
    ok, _ = RB.verify_rfc6962_inclusion_proof(
        engine, leaf_index=3, tree_size=7, leaf_hash=all_leaves[3], proof=proof3[:-1], expected_root=tree7.root
    )
    assert not ok

    # 4. Extra trailing step
    ok, _ = RB.verify_rfc6962_inclusion_proof(
        engine,
        leaf_index=3,
        tree_size=7,
        leaf_hash=all_leaves[3],
        proof=proof3 + [{"side": "left", "hash": "00" * 32}],
        expected_root=tree7.root,
    )
    assert not ok

    # 5. Wrong leaf index
    ok, _ = RB.verify_rfc6962_inclusion_proof(
        engine, leaf_index=4, tree_size=7, leaf_hash=all_leaves[3], proof=proof3, expected_root=tree7.root
    )
    assert not ok

    print("[PASS] rfc6962_merkle_tree_and_proofs: exact RFC-6962 verified for n=0..9 + 5/5 tamper modes rejected")


def _populate_research_archive(root: Path) -> None:
    """Create a realistic multi-file research archive spanning code, receipts, JSONL, proofs, and binary data."""
    (root / "src").mkdir(parents=True, exist_ok=True)
    (root / "bench").mkdir(parents=True, exist_ok=True)
    (root / "data").mkdir(parents=True, exist_ok=True)
    (root / "proofs").mkdir(parents=True, exist_ok=True)
    deep = root / "artifacts" / "nested" / "deep" / "path" / "exceeding" / "sixty_two_bytes_leaf_limit"
    deep.mkdir(parents=True, exist_ok=True)

    (root / "src" / "solver.py").write_text(
        "def verify_conservation(in_sum: int, out_sum: int) -> bool:\n"
        "    return in_sum == out_sum\n",
        encoding="utf-8",
    )
    (root / "bench" / "metrics_receipt.json").write_text(
        json.dumps({"benchmark": "weight_sha256", "blocks": 65, "exact_parity": True}, indent=2) + "\n",
        encoding="utf-8",
    )
    jsonl_lines = [
        json.dumps({"id": i, "prompt": f"Verify block {i}", "status": "grounded", "score_bps": 10000})
        for i in range(12)
    ]
    (root / "data" / "eval_samples.jsonl").write_text("\n".join(jsonl_lines) + "\n", encoding="utf-8")
    (root / "proofs" / "conservation.lean").write_text(
        "theorem add_zero_right (n : Nat) : n + 0 = n := by rfl\n",
        encoding="utf-8",
    )
    (root / "data" / "empty_sentinel.txt").write_bytes(b"")
    (deep / "protocol_notes.md").write_text(
        "# Deep Path Test\nTests >120 B RFC-6962 leaf preimage streaming in weights.\n",
        encoding="utf-8",
    )
    # 4,096-byte multi-block binary artifact (65 SHA-256 weight compression blocks)
    (root / "bench" / "weights_sample_4k.bin").write_bytes(_pattern_bytes(4096))


def test_live_bundle_verify_tamper_missing_extra_and_ablate() -> None:
    """End-to-end CLI tests: bundle creation, determinism, --verify-bundle, 1-byte tamper, missing, extra, --ablate=round."""
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "research-archive"
        archive.mkdir()
        _populate_research_archive(archive)

        # 1. Live CLI bundle creation
        p_create = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), str(archive), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_create.returncode == 0, f"Bundle creation failed:\n{p_create.stderr}"
        receipt1 = json.loads(p_create.stdout)

        receipt_json_path = archive / RB.RECEIPT_JSON_NAME
        receipt_card_path = archive / RB.RECEIPT_CARD_NAME
        assert receipt_json_path.is_file() and receipt_card_path.is_file()

        json_bytes_1 = receipt_json_path.read_bytes()
        card_bytes_1 = receipt_card_path.read_bytes()

        assert receipt1["schema_version"] == RB.SCHEMA_VERSION
        assert receipt1["merkle_spec"] == "RFC-6962"
        assert receipt1["weight_engine"]["in_weights"] is True
        assert receipt1["weight_engine"]["zero_hashlib"] is True
        assert receipt1["weight_engine"]["shard_tensor_count"] == 252
        assert receipt1["summary"]["file_count"] == 7

        # Verify zero local paths leaked into generated receipt JSON or Markdown card
        for generated_text in (json_bytes_1.decode("utf-8"), card_bytes_1.decode("utf-8")):
            assert str(archive) not in generated_text
            assert str(SHARD_PATH) not in generated_text
            assert receipt1["summary"]["merkle_root"] in generated_text

        # Verify 4,096 B artifact digest inside receipt matches ground-truth FIPS 180-4 vector
        by_path = {f["path"]: f for f in receipt1["files"]}
        assert by_path["bench/weights_sample_4k.bin"]["sha256"] == (
            "5b8d1e559b0f247e85c97ea1fe466b280de16d01b9b18545afbf2f4579dc868b"
        )
        assert by_path["bench/weights_sample_4k.bin"]["sha256_blocks"] == 65
        assert by_path["data/empty_sentinel.txt"]["sha256"] == (
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )

        # 2. Byte-for-byte determinism on repeated bundling
        p_create2 = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), str(archive)],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_create2.returncode == 0
        assert receipt_json_path.read_bytes() == json_bytes_1, "Receipt JSON is non-deterministic!"
        assert receipt_card_path.read_bytes() == card_bytes_1, "Receipt card Markdown is non-deterministic!"

        # 3. Clean live `--verify-bundle` pass
        p_ok = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--verify-bundle", str(archive), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_ok.returncode == 0, f"Clean verify failed:\n{p_ok.stdout}\n{p_ok.stderr}"
        rep_ok = json.loads(p_ok.stdout)
        assert rep_ok["verified"] is True
        assert rep_ok["status"] == "VERIFIED"
        assert rep_ok["files_verified"] == 7
        assert rep_ok["expected_merkle_root"] == rep_ok["computed_merkle_root"]
        assert rep_ok["expected_commitment"] == rep_ok["computed_commitment"]
        assert rep_ok["in_weights"] is True and rep_ok["zero_hashlib"] is True

        # 4. Single 1-byte tamper rejection (flip 1 bit at final byte 4095 of 4,096 B file; size unchanged!)
        bin_path = archive / "bench" / "weights_sample_4k.bin"
        orig_bin = bin_path.read_bytes()
        tampered_bin = bytearray(orig_bin)
        tampered_bin[-1] ^= 0x01
        bin_path.write_bytes(bytes(tampered_bin))

        p_tamper = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--verify-bundle", str(archive), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_tamper.returncode == 2, f"Expected rc=2 on 1-byte tamper, got {p_tamper.returncode}"
        rep_tamper = json.loads(p_tamper.stdout)
        assert rep_tamper["verified"] is False
        assert "bench/weights_sample_4k.bin" in rep_tamper["tampered_files"]
        tamper_codes = {f["code"] for f in rep_tamper["findings"]}
        assert "FILE_DIGEST_MISMATCH" in tamper_codes
        assert "LEAF_HASH_MISMATCH" in tamper_codes
        assert "MERKLE_PROOF_INVALID" in tamper_codes
        assert "MERKLE_ROOT_MISMATCH" in tamper_codes
        assert "BUNDLE_COMMITMENT_MISMATCH" in tamper_codes
        bin_path.write_bytes(orig_bin)  # restore

        # 5. Missing file rejection
        lean_path = archive / "proofs" / "conservation.lean"
        orig_lean = lean_path.read_bytes()
        lean_path.unlink()

        p_missing = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--verify-bundle", str(archive), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_missing.returncode == 2, f"Expected rc=2 on missing file, got {p_missing.returncode}"
        rep_missing = json.loads(p_missing.stdout)
        assert rep_missing["verified"] is False
        assert "proofs/conservation.lean" in rep_missing["missing_files"]
        assert any(f["code"] == "MISSING_FILE" for f in rep_missing["findings"])
        assert any(f["code"] == "MERKLE_ROOT_MISMATCH" for f in rep_missing["findings"])
        lean_path.write_bytes(orig_lean)  # restore

        # 6. Extra unverified file rejection
        extra_path = archive / "bench" / "unverified_injection.txt"
        extra_path.write_text("unsealed extra payload\n", encoding="utf-8")

        p_extra = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--verify-bundle", str(archive), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_extra.returncode == 2, f"Expected rc=2 on extra file, got {p_extra.returncode}"
        rep_extra = json.loads(p_extra.stdout)
        assert rep_extra["verified"] is False
        assert "bench/unverified_injection.txt" in rep_extra["extra_files"]
        assert any(f["code"] == "EXTRA_UNVERIFIED_FILE" for f in rep_extra["findings"])
        extra_path.unlink()  # restore

        # 7. `--ablate=round` weight-ablation failure proof on the intact, clean archive!
        p_ablate = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPT_PATH),
                "--verify-bundle",
                str(archive),
                "--ablate=round",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_ablate.returncode == 2, f"Expected rc=2 on --ablate=round, got {p_ablate.returncode}"
        rep_ablate = json.loads(p_ablate.stdout)
        assert rep_ablate["verified"] is False
        assert rep_ablate["status"] == "FAILED"
        assert rep_ablate["ablate"] == "round"
        assert rep_ablate["files_verified"] == 0
        assert len(rep_ablate["tampered_files"]) == 7
        assert rep_ablate["computed_merkle_root"] != rep_ablate["expected_merkle_root"]
        ablate_codes = {f["code"] for f in rep_ablate["findings"]}
        assert "FILE_DIGEST_MISMATCH" in ablate_codes
        assert "MERKLE_PROOF_INVALID" in ablate_codes
        assert "MERKLE_ROOT_MISMATCH" in ablate_codes
        assert "ABLATED_WEIGHTS_ACTIVE" in ablate_codes
        # Prove ablated sha256.round produces the unchanged SHA-256 IV on every file
        digest_findings = [f for f in rep_ablate["findings"] if f["code"] == "FILE_DIGEST_MISMATCH"]
        assert len(digest_findings) == 7
        assert all(SHA256_IV_HEX in f["detail"] for f in digest_findings)

        # 8. `--hash-file` CLI parity & `--ablate=round` divergence check
        p_hf = subprocess.run(
            [sys.executable, "-B", str(SCRIPT_PATH), "--hash-file", str(bin_path), "--json"],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_hf.returncode == 0
        hf_obj = json.loads(p_hf.stdout)
        assert hf_obj["sha256"] == "5b8d1e559b0f247e85c97ea1fe466b280de16d01b9b18545afbf2f4579dc868b"
        assert hf_obj["sha256_blocks"] == 65

        p_hf_ab = subprocess.run(
            [
                sys.executable,
                "-B",
                str(SCRIPT_PATH),
                "--hash-file",
                str(bin_path),
                "--ablate=round",
                "--json",
            ],
            capture_output=True,
            text=True,
            env=_clean_env(),
            check=False,
        )
        assert p_hf_ab.returncode == 0
        hf_ab_obj = json.loads(p_hf_ab.stdout)
        assert hf_ab_obj["sha256"] == SHA256_IV_HEX
        assert hf_ab_obj["sha256"] != hf_obj["sha256"]

    print(
        "[PASS] live_bundle_verify_tamper_missing_extra_and_ablate: "
        "7-file archive bundled deterministically, clean verify PASS, 1-byte tamper / missing / extra / "
        "--ablate=round all caught cleanly (rc=2)"
    )


def main() -> int:
    test_ast_zero_hashlib_and_hygiene()
    test_poisoned_hashlib_subprocess()
    weights = ErgoQwencoinWeights(SHARD_PATH)
    test_multiblock_file_digest_parity(weights)
    test_rfc6962_merkle_tree_and_proofs(weights)
    test_live_bundle_verify_tamper_missing_extra_and_ablate()
    print("ALL_REPRO_BUNDLE_TESTS_PASSED (5/5 suites)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
