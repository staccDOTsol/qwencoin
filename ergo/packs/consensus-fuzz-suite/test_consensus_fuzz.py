#!/usr/bin/env python3
"""Self-test and hygiene verification suite for `consensus-fuzz-suite`.

Verifies:
  1. Strict zero-`hashlib` AST audit on `qwork_precision_engine.py` and `qwencoin_ergo_runtime.py`.
  2. Zero hardcoded local home/user paths and zero secret token patterns across all release files.
  3. Full structural and mathematical validation of `CONSENSUS-FUZZ-REPORT.json` & `.md`.
  4. Live subprocess smoke execution of `fuzz_qwencoin_circuits.py --quick` into a temporary
     directory (verifying CLI portability, zero shard mutation, and clean exit status 0).
"""
from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import fuzz_qwencoin_circuits as fuzzer  # noqa: E402
import qwork_precision_engine as engine  # noqa: E402


def check_hygiene() -> None:
    """Confirm zero hardcoded local paths or leaked credential prefixes in release files."""
    # Constructed dynamically to avoid self-matching substring scanners.
    forbidden_substrings = [
        "C:" + "\\" + "Users" + "\\",
        "C:/" + "Users" + "/",
        "/home" + "/",
        "/Users" + "/",
        "hf" + "_token",
        "ghp" + "_",
        "github" + "_pat_",
        "AKIA" + "0",
    ]
    checked = 0
    for path in sorted(HERE.iterdir()):
        if not path.is_file():
            continue
        if path.suffix not in (".py", ".md", ".json"):
            continue
        text = path.read_text(encoding="utf-8")
        checked += 1
        for pat in forbidden_substrings:
            assert pat not in text, f"Hygiene failure: forbidden pattern found in {path.name}"
        if path.suffix == ".py":
            compile(text, path.name, "exec")
    assert checked >= 5, f"Expected at least 5 release files, checked {checked}"
    print(f"[TEST] Hygiene & syntax check PASS ({checked} release files clean)", flush=True)


def check_zero_hashlib_ast() -> None:
    """Verify weight-resident execution modules never import or call hashlib."""
    rdir = engine.resolve_runtime_dir()
    fuzzer.audit_zero_hashlib(rdir / "qwencoin_ergo_runtime.py")
    fuzzer.audit_zero_hashlib(HERE / "qwork_precision_engine.py")
    print("[TEST] Zero-hashlib AST audit PASS (qwencoin_ergo_runtime.py + qwork_precision_engine.py)", flush=True)


def check_full_report() -> None:
    """Validate all required claims and exact invariants in CONSENSUS-FUZZ-REPORT.json and .md."""
    json_path = HERE / "CONSENSUS-FUZZ-REPORT.json"
    md_path = HERE / "CONSENSUS-FUZZ-REPORT.md"
    assert json_path.is_file(), f"Missing {json_path.name}"
    assert md_path.is_file(), f"Missing {md_path.name}"

    report = json.loads(json_path.read_text(encoding="utf-8"))
    md_text = md_path.read_text(encoding="utf-8")
    assert report["verdict"] == "PASS"
    assert report["quick_mode"] is False, "Canonical report must be from full (non-quick) run"
    assert report["shard_on_disk_immutable"] is True
    assert report["shard_sha256_before"] == report["shard_sha256_after"]
    assert report["shard_sha256_before"] == fuzzer.EXPECTED_CANONICAL_SHARD_SHA256
    assert report["shard_matches_canonical_reference"] is True
    assert report["tensor_inventory"]["sha256_tensors"] == 164
    assert report["tensor_inventory"]["qwork_tensors"] == 72
    assert report["tensor_inventory"]["aichat_fyi_tensors"] == 16
    assert report["tensor_inventory"]["total_tensors"] == 252

    # Suite 1 assertions
    s1 = report["suite_1_sha256_exhaustive"]
    assert s1["lengths_tested"] == 121
    assert s1["length_range"] == [0, 120]
    assert s1["length_sweep_mismatches"] == 0
    assert s1["edge_pattern_mismatches"] == 0
    assert s1["edge_patterns_tested"] >= 40
    assert s1["bitcoin_genesis_double_sha256_match"] is True
    assert s1["out_of_range_lengths_tested"] == [121, 122, 128, 256]
    assert s1["out_of_range_rejected_count"] == 4
    assert s1["out_of_range_rejection_rate_pct"] == 100.0

    # Suite 2 assertions
    s2 = report["suite_2_precision_differential_curve"]
    assert s2["golden_headers"] == 3
    assert s2["random_headers"] == 32
    assert s2["headers_tested"] == 35
    assert len(s2["golden_verifications"]) == 3
    assert all(g["match"] for g in s2["golden_verifications"])

    by_fmt = {row["format"]: row for row in s2["formats"]}
    assert set(by_fmt.keys()) == {"INT64", "INT32", "FP64", "FP32", "TF32", "FP16", "BF16"}
    for safe in ("INT64", "INT32", "FP64", "FP32"):
        assert by_fmt[safe]["consensus_failure_rate_pct"] == 0.0
        assert by_fmt[safe]["total_consensus_failures"] == 0
        assert by_fmt[safe]["genesis_match"] is True
    for unsafe in ("TF32", "FP16", "BF16"):
        assert by_fmt[unsafe]["consensus_failure_rate_pct"] > 0.0
        assert by_fmt[unsafe]["total_consensus_failures"] > 0
    assert s2["adversarial_l1_overflow_witness"]["fp16_overflowed_to_inf"] is True

    # Suite 3 assertions
    s3 = report["suite_3_single_bit_sensitivity"]
    assert s3["in_memory_only"] is True
    assert s3["state_restored_cleanly"] is True
    assert set(s3["sha256_stages_detected"]) == {"pad", "schedule", "round", "feed"}
    assert s3["sha256_cases_detected"] == s3["sha256_cases_tested"] == 8
    assert s3["qwork_msb_layers_detected"] == [0, 11, 23]
    assert s3["qwork_msb_cases_detected"] == s3["qwork_msb_cases_tested"] == 9
    assert s3["qwork_lsb_1ulp_layers_detected"] == [0, 11, 23]
    assert s3["qwork_lsb_1ulp_cases_detected"] == s3["qwork_lsb_1ulp_cases_tested"] == 3

    for marker in ("INT64", "INT32", "FP64", "FP32", "TF32", "FP16", "BF16", "pad", "schedule", "round", "feed"):
        assert marker in md_text, f"Expected section/label {marker!r} in CONSENSUS-FUZZ-REPORT.md"

    print(
        "[TEST] Full CONSENSUS-FUZZ-REPORT.json/.md schema & invariants PASS "
        f"(SHA-256 121/121 + {s1['edge_patterns_tested']} edges + 4/4 reject; "
        f"QWork 7 formats x 35 hdrs; Tamper 8/8 SHA-256 + 12/12 QWork)",
        flush=True,
    )


def check_live_quick_cli() -> None:
    """Run live CLI smoke test (`--quick`) into a temp dir to confirm clean end-to-end execution."""
    with tempfile.TemporaryDirectory(prefix="qwencoin_fuzz_smoke_") as tmpdir:
        cmd = [
            sys.executable,
            "-B",
            str(HERE / "fuzz_qwencoin_circuits.py"),
            "--quick",
            "--out-dir",
            tmpdir,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        assert proc.returncode == 0, f"CLI --quick failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
        tmp_json = Path(tmpdir) / "CONSENSUS-FUZZ-REPORT.json"
        tmp_md = Path(tmpdir) / "CONSENSUS-FUZZ-REPORT.md"
        assert tmp_json.is_file() and tmp_md.is_file()
        data = json.loads(tmp_json.read_text(encoding="utf-8"))
        assert data["verdict"] == "PASS"
        assert data["shard_on_disk_immutable"] is True
        assert data["suite_1_sha256_exhaustive"]["length_sweep_mismatches"] == 0
        assert data["suite_3_single_bit_sensitivity"]["qwork_lsb_1ulp_cases_detected"] == 3
    print("[TEST] Live CLI --quick end-to-end smoke run PASS", flush=True)


def main() -> int:
    check_zero_hashlib_ast()
    check_hygiene()
    check_full_report()
    check_live_quick_cli()
    print("CONSENSUS_FUZZ_SELF_TEST_PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
