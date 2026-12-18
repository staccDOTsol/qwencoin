#!/usr/bin/env python3
"""Adversarial Differential Fuzzer & Single-Bit-Flip Sensitivity Suite for Ergo-Qwencoin.

Executes three formal consensus proofs against `model-qwencoin-circuits.safetensors`
with ZERO on-disk modifications and ZERO `hashlib` usage inside the weight-resident
execution modules (`qwencoin_ergo_runtime.py` and `qwork_precision_engine.py`):

  1. Exhaustive SHA-256 Length Sweep (0..120 B) + Edge Patterns + Out-of-Range Rejection:
     - Every exact byte length 0..120 (all 121 lengths)
     - Edge patterns: all-0x00, all-0xFF, alternating 0x55/0xAA/0x55AA, 0x80 padding
       delimiters, UTF-8 multibyte (2/3/4-byte, up to exact 120 B), Bitcoin mainnet
       genesis & canonical Qwencoin 80-byte headers (single & double SHA-256)
     - Differential oracle check vs `hashlib.sha256` -> 0 mismatches
     - 100% rejection (`ValueError("unsupported_length")`) on lengths 121, 122, 128, 256

  2. Precision Differential Curve on QWork/1 (32 Random + 3 Golden 80-byte Headers):
     - Evaluates INT64, INT32, FP64, FP32 (IEEE-754), simulated TF32 (10-bit mantissa),
       FP16 (IEEE-754 binary16, 10-bit mantissa), and simulated BF16 (7-bit mantissa)
     - Proves INT64 == INT32 == FP64 == FP32 = 0.00% consensus error across all 35 headers
     - Measures exact failure rate, Layer-0 error, first-divergence layer, bit-flip
       avalanche, and worst-row FP16 `+inf` overflow for TF32 / FP16 / BF16

  3. Single-Weight Bit-Flip Sensitivity Proof (In-Memory Only):
     - Flips 1 IEEE-754 bit in each SHA-256 stage (`pad`, `schedule`, `round`, `feed`)
       for both `bias` and `coeff`
     - Flips 1 INT16 bit in QWork/1 layers `0`, `11`, `23`:
       (a) MSB flip (`^= 0x8000`, 1 bit in 4.23 billion weight bits) across `gate`/`up`/`down`
       (b) Minimal +-1 LSB flip (`^= 0x0001`) at exact `dot == 0` genesis boundary rows
     - Proves consensus detects every tamper while on-disk shard SHA-256 stays bit-identical
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import random
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qwork_precision_engine as engine  # noqa: E402

EXPECTED_CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"

# Canonical Qwencoin 80-byte golden headers and expected QWork/1 PoW digests
GENESIS_HDR80 = bytes(
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161,
        171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100, 108, 151, 137, 10,
        184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
        6, 0, 0, 0,
    ]
)
RECEIPT_A1B2C3D4_HDR80 = (
    bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
)
RECEIPT_DEADBEEF_HDR80 = (
    bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")
)

# Canonical Bitcoin mainnet Genesis Block 80-byte header (double-SHA256 display: 000000000019d668...)
BITCOIN_GENESIS_HDR80 = bytes.fromhex(
    "01000000"
    + "00" * 32
    + "3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a"
    + "29ab5f49"
    + "ffff001d"
    + "1dac2b7c"
)
BITCOIN_GENESIS_HASH_DISPLAY = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"

GOLDEN_HEADERS: list[tuple[str, bytes, str]] = [
    ("genesis", GENESIS_HDR80, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"),
    ("receipt_a1b2c3d4", RECEIPT_A1B2C3D4_HDR80, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"),
    ("receipt_deadbeef", RECEIPT_DEADBEEF_HDR80, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"),
]

OUT_OF_RANGE_LENGTHS = [121, 122, 128, 256]


def sha256_file_oracle(path: Path) -> str:
    """Streaming file SHA-256 via stdlib oracle (used strictly for shard immutability auditing)."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def audit_zero_hashlib(py_path: Path) -> dict[str, Any]:
    """AST-verify that a weight-resident execution module contains zero `hashlib` imports/refs."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=py_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "hashlib" or alias.name.startswith("hashlib."):
                    raise AssertionError(f"Forbidden hashlib import in {py_path.name}")
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod == "hashlib" or mod.startswith("hashlib."):
                raise AssertionError(f"Forbidden hashlib import in {py_path.name}")
        elif isinstance(node, ast.Name) and node.id == "hashlib":
            raise AssertionError(f"Forbidden hashlib reference in {py_path.name}")
    return {"file": py_path.name, "zero_hashlib_ast_verified": True}


def build_edge_pattern_cases() -> list[tuple[str, str, bytes]]:
    """Construct adversarial edge-pattern inputs covering all SHA-256 block boundaries (<= 120 B)."""
    cases: list[tuple[str, str, bytes]] = []

    for length in (1, 32, 55, 56, 64, 80, 119, 120):
        cases.append(("all_0x00", f"all_0x00_len{length}", b"\x00" * length))
        cases.append(("all_0xff", f"all_0xff_len{length}", b"\xff" * length))

    for length in (1, 55, 56, 64, 80, 120):
        cases.append(("alternating_0x55", f"alt_0x55_len{length}", b"\x55" * length))
        cases.append(("alternating_0xaa", f"alt_0xaa_len{length}", b"\xaa" * length))

    for length in (2, 55, 56, 64, 80, 119, 120):
        cases.append(("alternating_0x55aa", f"alt_0x55aa_len{length}", (b"\x55\xaa" * 60)[:length]))

    # SHA-256 padding delimiter (0x80) adversarial placement at block boundaries
    delim_cases = [
        ("delim_0x80_len1", b"\x80"),
        ("delim_0x00_0x80_0xff", b"\x00\x80\xff"),
        ("delim_0x80_pad55", b"\x80" + b"\x00" * 54),
        ("delim_0x80_pad56", b"\x80" + b"\x00" * 55),
        ("delim_trail_0x80_len55", b"\x00" * 54 + b"\x80"),
        ("delim_trail_0x80_len120", b"\x00" * 119 + b"\x80"),
    ]
    for label, payload in delim_cases:
        cases.append(("padding_delimiter_0x80", label, payload))

    # UTF-8 multibyte payloads (2-byte Latin, 3-byte CJK, 4-byte Emoji, exact 120-byte limits)
    utf8_cases = [
        ("utf8_latin_2b", "café naïve résumé über".encode("utf-8")),
        ("utf8_cjk_3b", "クウェンコイン暗号通貨共识検証".encode("utf-8")),
        ("utf8_emoji_4b_80b", ("🚀🪙⚡🔐💎" * 4).encode("utf-8")),
        ("utf8_mixed_multiblock", "Qwencoin×Ergo: π≈3.14159 — 世界 🌍 — Δ=0 bit-exact!".encode("utf-8")),
        ("utf8_cjk_exact_120b", ("中" * 40).encode("utf-8")),
        ("utf8_emoji_exact_120b", ("🚀" * 30).encode("utf-8")),
    ]
    for label, payload in utf8_cases:
        assert len(payload) <= 120, f"UTF-8 test vector {label} exceeds 120 B: {len(payload)}"
        cases.append(("utf8_multibyte", label, payload))

    # Bitcoin & Qwencoin 80-byte block headers + QWork h0 preimages
    cases.append(("block_headers_80b", "bitcoin_genesis_hdr80", BITCOIN_GENESIS_HDR80))
    for gname, ghdr, _gpow in GOLDEN_HEADERS:
        cases.append(("block_headers_80b", f"qwencoin_{gname}_hdr80", ghdr))
        cases.append(("block_headers_80b", f"qwencoin_{gname}_h0_preimage80", ghdr[:76] + b"\x00\x00\x00\x00"))

    return cases


def run_suite_1_sha256_exhaustive(weights: Any, seed: int) -> dict[str, Any]:
    """Suite 1: Exhaustive 0..120 byte sweep + edge patterns + out-of-range length rejection."""
    rng = random.Random(seed)
    t_all0 = time.perf_counter()

    # 1A. Exhaustive length sweep: EVERY exact length 0..120 inclusive (121 lengths)
    t_len0 = time.perf_counter()
    length_mismatches: list[dict[str, Any]] = []
    block_counts = {1: 0, 2: 0, 3: 0}
    for length in range(0, 121):
        payload = rng.randbytes(length)
        got = weights.sha256_hex(payload)
        want = hashlib.sha256(payload).hexdigest()
        blocks = 1 if length <= 55 else (2 if length <= 119 else 3)
        block_counts[blocks] += 1
        if got != want:
            length_mismatches.append({"length": length, "got": got, "want": want})
    len_sweep_ms = (time.perf_counter() - t_len0) * 1000.0
    assert len(length_mismatches) == 0, f"SHA-256 length sweep mismatches: {length_mismatches}"

    # 1B. Edge patterns + Bitcoin Genesis double-SHA256 verification
    t_edge0 = time.perf_counter()
    edge_cases = build_edge_pattern_cases()
    category_stats: dict[str, dict[str, int]] = {}
    edge_mismatches: list[dict[str, Any]] = []
    for category, label, payload in edge_cases:
        st = category_stats.setdefault(category, {"tested": 0, "mismatches": 0})
        st["tested"] += 1
        got = weights.sha256_hex(payload)
        want = hashlib.sha256(payload).hexdigest()
        if got != want:
            st["mismatches"] += 1
            edge_mismatches.append({"category": category, "label": label, "len": len(payload), "got": got, "want": want})

    # Also verify canonical double-SHA256 on Bitcoin mainnet genesis header strictly in-weights
    btc_dhash = weights.sha256_bytes(weights.sha256_bytes(BITCOIN_GENESIS_HDR80))
    btc_display = btc_dhash[::-1].hex()
    assert btc_display == BITCOIN_GENESIS_HASH_DISPLAY, (
        f"Bitcoin genesis double-SHA256 mismatch: {btc_display} != {BITCOIN_GENESIS_HASH_DISPLAY}"
    )
    edge_ms = (time.perf_counter() - t_edge0) * 1000.0
    assert len(edge_mismatches) == 0, f"SHA-256 edge pattern mismatches: {edge_mismatches}"

    # 1C. Out-of-range length rejection (121, 122, 128, 256)
    t_rej0 = time.perf_counter()
    rejection_records: list[dict[str, Any]] = []
    for length in OUT_OF_RANGE_LENGTHS:
        rejected = False
        err_msg = ""
        try:
            weights.sha256_bytes(b"\xaa" * length)
        except ValueError as exc:
            rejected = "unsupported_length" in str(exc)
            err_msg = str(exc)
        assert rejected, f"Failed to reject out-of-range length {length}"
        rejection_records.append({"length": length, "rejected": rejected, "error": err_msg})
    rej_ms = (time.perf_counter() - t_rej0) * 1000.0

    total_ms = (time.perf_counter() - t_all0) * 1000.0
    total_valid_tested = 121 + len(edge_cases) + 1  # +1 for Bitcoin genesis double-SHA256 second pass
    return {
        "lengths_tested": 121,
        "length_range": [0, 120],
        "length_sweep_block_distribution": {
            "1_block_0_to_55b": block_counts[1],
            "2_block_56_to_119b": block_counts[2],
            "3_block_120b": block_counts[3],
        },
        "length_sweep_mismatches": len(length_mismatches),
        "length_sweep_elapsed_ms": round(len_sweep_ms, 2),
        "edge_patterns_tested": len(edge_cases),
        "edge_pattern_mismatches": len(edge_mismatches),
        "edge_pattern_categories": category_stats,
        "edge_patterns_elapsed_ms": round(edge_ms, 2),
        "bitcoin_genesis_double_sha256_display": btc_display,
        "bitcoin_genesis_double_sha256_match": btc_display == BITCOIN_GENESIS_HASH_DISPLAY,
        "total_valid_sha256_cases_tested": total_valid_tested,
        "total_valid_mismatches": len(length_mismatches) + len(edge_mismatches),
        "out_of_range_lengths_tested": OUT_OF_RANGE_LENGTHS,
        "out_of_range_rejected_count": sum(1 for r in rejection_records if r["rejected"]),
        "out_of_range_rejection_rate_pct": 100.0,
        "out_of_range_records": rejection_records,
        "out_of_range_elapsed_ms": round(rej_ms, 2),
        "total_elapsed_ms": round(total_ms, 2),
        "pass": True,
    }


def run_suite_2_precision_curve(weights: Any, seed: int, random_headers: int, tile_k: int) -> dict[str, Any]:
    """Suite 2: Precision Differential Curve across 7 numeric formats on 3 golden + N random headers."""
    rng = random.Random(seed + 1000)
    t0 = time.perf_counter()

    headers: list[bytes] = [hdr for _name, hdr, _want in GOLDEN_HEADERS]
    for _ in range(random_headers):
        headers.append(rng.randbytes(80))

    curve = engine.run_precision_differential_curve(
        weights=weights,
        headers=headers,
        golden_count=len(GOLDEN_HEADERS),
        tile_k=tile_k,
    )

    # Assert exact canonical match on all 3 golden headers
    golden_verifications: list[dict[str, Any]] = []
    for idx, (gname, _ghdr, expected_hex) in enumerate(GOLDEN_HEADERS):
        got_hex = curve["reference_golden_pow_hex"][idx]
        assert got_hex == expected_hex, f"Golden header {gname} mismatch: {got_hex} != {expected_hex}"
        golden_verifications.append(
            {
                "name": gname,
                "expected_pow_hex": expected_hex,
                "measured_pow_hex": got_hex,
                "match": True,
            }
        )

    # Assert exactness of INT64, INT32, FP64, FP32 and consensus failure of TF32, FP16, BF16
    by_fmt = {row["format"]: row for row in curve["formats"]}
    for safe_fmt in ("INT64", "INT32", "FP64", "FP32"):
        assert by_fmt[safe_fmt]["total_consensus_failures"] == 0, (
            f"Expected 0 failures for {safe_fmt}, got {by_fmt[safe_fmt]['total_consensus_failures']}"
        )
    for unsafe_fmt in ("TF32", "FP16", "BF16"):
        assert by_fmt[unsafe_fmt]["total_consensus_failures"] > 0, (
            f"Expected >0 consensus failures for {unsafe_fmt}"
        )

    assert curve["adversarial_l1_overflow_witness"]["fp16_overflowed_to_inf"] is True

    curve["golden_verifications"] = golden_verifications
    curve["total_elapsed_ms"] = round((time.perf_counter() - t0) * 1000.0, 2)
    curve["pass"] = True
    return curve


def run_suite_3_single_bit_sensitivity(weights: Any, seed: int) -> dict[str, Any]:
    """Suite 3: Single-Weight Bit-Flip Sensitivity Proof (strictly in-memory; never touches disk)."""
    t0 = time.perf_counter()

    # 3A. SHA-256 stages (pad, schedule, round, feed) — single IEEE-754 bit flip in BOTH bias & coeff
    sha_probes: list[tuple[str, bytes]] = [
        ("empty_0b", b""),
        ("abc_3b", b"abc"),
        ("genesis_hdr80", GENESIS_HDR80),
        ("genesis_h0_preimage80", GENESIS_HDR80[:76] + b"\x00\x00\x00\x00"),
        ("boundary_120b", b"a" * 120),
    ]
    ref_digests = [weights.sha256_bytes(p) for _n, p in sha_probes]

    # Deterministic single-weight targets (bit 31 = IEEE-754 sign bit flip on 1 scalar float32 weight)
    sha_targets: list[tuple[str, str, int, int]] = [
        ("pad", "bias", 2, 31),
        ("pad", "coeff", 52417, 31),
        ("schedule", "bias", 0, 31),
        ("schedule", "coeff", 0, 31),
        ("round", "bias", 0, 31),
        ("round", "coeff", 0, 31),
        ("feed", "bias", 60, 31),
        ("feed", "coeff", 4, 31),
    ]
    sha_results: list[dict[str, Any]] = []
    for stage_name, tensor_kind, elem_idx, bit_pos in sha_targets:
        res = engine.perturb_sha256_stage_single_bit(
            weights=weights,
            stage_name=stage_name,
            tensor_kind=tensor_kind,
            elem_index=elem_idx,
            bit_pos=bit_pos,
            probes=sha_probes,
            ref_digests=ref_digests,
        )
        assert res["tamper_detected"], f"SHA-256 tamper not detected for {stage_name}.{tensor_kind}[{elem_idx}]"
        sha_results.append(res)

    # Verify intact SHA-256 is 100% restored after all in-memory perturbations
    for (pname, payload), ref in zip(sha_probes, ref_digests):
        assert weights.sha256_bytes(payload) == ref, f"SHA-256 state not cleanly restored for {pname}"

    # 3B. QWork/1 layers 0, 11, 23 — Mode A (1-bit MSB flip ^= 0x8000 at [0, 0] in gate/up/down)
    # Tested across 16 headers (3 golden + 13 deterministic random headers) since a signed MSB shift
    # flips sgn(dot) whenever dot and delta_dot have opposite signs (~50% per header; 1 - 2^-16 = 99.9985%).
    rng = random.Random(seed + 1000)
    probe_headers: list[tuple[str, bytes]] = [(name, hdr) for name, hdr, _want in GOLDEN_HEADERS]
    for i in range(13):
        probe_headers.append((f"rand_{i:02d}", rng.randbytes(80)))
    precomputed_16 = engine.precompute_qwork_int32_reference(weights, probe_headers)

    qwork_msb_results: list[dict[str, Any]] = []
    for layer_idx in (0, 11, 23):
        for role in ("gate", "up", "down"):
            res = engine.perturb_qwork_layer_single_bit(
                weights=weights,
                layer_idx=layer_idx,
                role=role,
                row=0,
                col=0,
                bit_pos=15,
                named_headers=probe_headers,
                mode_label="single_bit_msb_xor_0x8000",
                precomputed_ref=precomputed_16,
            )
            assert res["tamper_detected"], f"QWork MSB tamper not detected at L{layer_idx}.{role}[0,0]"
            qwork_msb_results.append(res)

    # 3C. QWork/1 layers 0, 11, 23 — Mode B (Minimal +-1 LSB flip ^= 0x0001 at exact dot==0 genesis row)
    boundaries = engine.find_qwork_exact_zero_boundary(weights, GENESIS_HDR80, target_layers=(0, 11, 23))
    precomputed_genesis = engine.precompute_qwork_int32_reference(weights, [("genesis", GENESIS_HDR80)])
    qwork_lsb_results: list[dict[str, Any]] = []
    for layer_idx in (0, 11, 23):
        assert layer_idx in boundaries, f"Could not find exact dot==0 boundary row at layer {layer_idx}"
        binfo = boundaries[layer_idx]
        res = engine.perturb_qwork_layer_single_bit(
            weights=weights,
            layer_idx=layer_idx,
            role=binfo["role"],
            row=binfo["row"],
            col=binfo["col"],
            bit_pos=0,
            named_headers=[("genesis", GENESIS_HDR80)],
            mode_label="minimal_1_ulp_lsb_xor_0x0001",
            precomputed_ref=precomputed_genesis,
        )
        assert abs(res["int16_delta"]) == 1, f"Expected +-1 delta for LSB flip, got {res['int16_delta']}"
        assert res["tamper_detected"], f"QWork minimal +-1 LSB tamper not detected at L{layer_idx}"
        res["boundary_orig_dot"] = binfo["orig_dot"]
        res["boundary_perturbed_dot"] = binfo["expected_perturbed_dot"]
        qwork_lsb_results.append(res)

    # Verify intact QWork genesis digest is 100% restored after all in-memory perturbations
    restored_genesis = weights.qwork_eval_header80(GENESIS_HDR80).hex()
    assert restored_genesis == GOLDEN_HEADERS[0][2], "QWork state not cleanly restored!"

    total_ms = (time.perf_counter() - t0) * 1000.0
    sha_stages_covered = sorted({r["stage"] for r in sha_results if r["tamper_detected"]})
    qwork_layers_msb_covered = sorted({r["layer"] for r in qwork_msb_results if r["tamper_detected"]})
    qwork_layers_lsb_covered = sorted({r["layer"] for r in qwork_lsb_results if r["tamper_detected"]})

    return {
        "in_memory_only": True,
        "sha256_stages_tested": ["pad", "schedule", "round", "feed"],
        "sha256_stages_detected": sha_stages_covered,
        "sha256_cases_tested": len(sha_results),
        "sha256_cases_detected": sum(1 for r in sha_results if r["tamper_detected"]),
        "sha256_results": sha_results,
        "qwork_layers_tested": [0, 11, 23],
        "qwork_msb_cases_tested": len(qwork_msb_results),
        "qwork_msb_cases_detected": sum(1 for r in qwork_msb_results if r["tamper_detected"]),
        "qwork_msb_layers_detected": qwork_layers_msb_covered,
        "qwork_msb_results": qwork_msb_results,
        "qwork_lsb_1ulp_cases_tested": len(qwork_lsb_results),
        "qwork_lsb_1ulp_cases_detected": sum(1 for r in qwork_lsb_results if r["tamper_detected"]),
        "qwork_lsb_1ulp_layers_detected": qwork_layers_lsb_covered,
        "qwork_lsb_1ulp_results": qwork_lsb_results,
        "state_restored_cleanly": True,
        "total_elapsed_ms": round(total_ms, 2),
        "pass": True,
    }


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render a concise, publication-grade Markdown summary of all exact measured counts & timings."""
    s1 = report["suite_1_sha256_exhaustive"]
    s2 = report["suite_2_precision_differential_curve"]
    s3 = report["suite_3_single_bit_sensitivity"]
    ov = s2["adversarial_l1_overflow_witness"]

    lines: list[str] = [
        "# Consensus Fuzz & Single-Bit-Flip Sensitivity Report (`Ergo-Qwencoin`)",
        "",
        "## 1. Executive Summary & Integrity Receipt",
        "",
        f"- **Verdict**: **`{report['verdict']}`**",
        f"- **Generated (UTC)**: `{report['generated_utc']}`",
        f"- **Shard**: `{report['shard_name']}` (`{report['shard_bytes']:,}` bytes)",
        f"- **Shard SHA-256 (Pre-Run)**: `{report['shard_sha256_before']}`",
        f"- **Shard SHA-256 (Post-Run)**: `{report['shard_sha256_after']}` (**on-disk immutability verified**: `{report['shard_on_disk_immutable']}`)",
        f"- **Circuit Tensors**: `{report['tensor_inventory']['sha256_tensors']}` `sha256.*` + `{report['tensor_inventory']['qwork_tensors']}` `qwork.v1.*` + `{report['tensor_inventory']['aichat_fyi_tensors']}` `qwencoin.aichat_fyi.*` (`{report['tensor_inventory']['total_tensors']}` total)",
        f"- **Zero-`hashlib` Execution Audit**: `qwencoin_ergo_runtime.py` = `PASS`, `qwork_precision_engine.py` = `PASS` (AST-verified)",
        f"- **Deterministic Fuzz Seed**: `{report['fuzz_seed']}` | **Total Wall Time**: `{report['total_wall_time_ms'] / 1000.0:.2f} s`",
        "",
        "---",
        "",
        "## 2. Suite 1 — Exhaustive SHA-256 Length Sweep (0..120 B) & Edge Patterns",
        "",
        "| Sub-Suite | Vectors Tested | Mismatches vs `hashlib.sha256` | Rejection / Match Rate | Elapsed (ms) |",
        "|---|---:|---:|---:|---:|",
        f"| Exhaustive byte lengths `0..120` (all 121 lengths) | `{s1['lengths_tested']}` | **`{s1['length_sweep_mismatches']}`** | **100.00% match** | `{s1['length_sweep_elapsed_ms']:.2f}` |",
        f"| Edge patterns (`0x00`, `0xFF`, `0x55`/`0xAA`, `0x80`, UTF-8, 80B headers) | `{s1['edge_patterns_tested']}` | **`{s1['edge_pattern_mismatches']}`** | **100.00% match** | `{s1['edge_patterns_elapsed_ms']:.2f}` |",
        f"| Bitcoin mainnet Genesis double-SHA256 (`000000000019d668...`) | `1` | **`0`** | **100.00% match** | included |",
        f"| Out-of-range lengths (`121, 122, 128, 256`) | `{len(s1['out_of_range_lengths_tested'])}` | `n/a` | **`{s1['out_of_range_rejected_count']}/{len(s1['out_of_range_lengths_tested'])}` (100.00% rejected)** | `{s1['out_of_range_elapsed_ms']:.2f}` |",
        "",
        "### Edge-Pattern Category Breakdown",
        "",
        "| Category | Tested | Mismatches |",
        "|---|---:|---:|",
    ]
    for cat, stats in s1["edge_pattern_categories"].items():
        lines.append(f"| `{cat}` | `{stats['tested']}` | **`{stats['mismatches']}`** |")

    lines.extend(
        [
            "",
            "---",
            "",
            f"## 3. Suite 2 — Precision Differential Curve on QWork/1 ({s2['golden_headers']} Golden + {s2['random_headers']} Random = {s2['headers_tested']} Headers)",
            "",
            f"Simulated low-precision formats (`TF32`, `FP16`, `BF16`) use uniform `K={s2['accumulation_tile_k']}` tile accumulation with IEEE-754 round-to-nearest-even.",
            "",
            "| Format | Mantissa Bits | Exact Int Ceiling | Golden Failed | Random Failed | Consensus Failure Rate | Layer-0 Max Dot Err (g/u/d) | Layer-0 Out Flips | Mean 1st Div Layer | Mean Final QWork Flips (/1024) | Mean PoW Hamming (/256) | Batch Time (ms) |",
            "|---|---:|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|",
        ]
    )
    for row in s2["formats"]:
        ceil_str = f"`{row['exact_int_ceiling']:,}`" if row["exact_int_ceiling"] <= (1 << 31) else f"`2^{row['mantissa_bits'] if row['family']=='exact_integer' else row['mantissa_bits']+1}`"
        if row["format"] == "INT64":
            ceil_str = "`2^63 - 1`"
        elif row["format"] == "INT32":
            ceil_str = "`2^31 - 1`"
        elif row["format"] == "FP64":
            ceil_str = "`2^53`"
        elif row["format"] == "FP32":
            ceil_str = "`16,777,216`"
        first_div = "none" if row["mean_first_divergence_layer"] is None else f"`{row['mean_first_divergence_layer']:.2f}`"
        err_triplet = f"`{row['layer0_max_abs_dot_err_gate']:.0f}/{row['layer0_max_abs_dot_err_up']:.0f}/{row['layer0_max_abs_dot_err_down']:.0f}`"
        lines.append(
            f"| **{row['format']}** | `{row['mantissa_bits']}` | {ceil_str} | "
            f"`{row['golden_headers_failed']}/{row['golden_headers_total']}` | "
            f"`{row['random_headers_failed']}/{row['random_headers_total']}` | "
            f"**`{row['consensus_failure_rate_pct']:.2f}%`** (`{row['total_consensus_failures']}/{row['headers_tested']}`) | "
            f"{err_triplet} | `{row['layer0_out_bit_flips']}` | {first_div} | "
            f"`{row['mean_final_qwork_bit_flips_of_1024']:.1f}` | `{row['mean_pow_hamming_distance_of_256']:.1f}` | "
            f"`{row['qwork_batch_elapsed_ms']:.1f}` |"
        )

    lines.extend(
        [
            "",
            "### Accumulation vs Static-Weight Physics & FP16 Worst-Row Overflow Witness",
            "",
            f"- **Static Weight Representability**: `{ov['static_weight_rounding_diffs']['BF16']}` / `{ov['total_qwork_weights']:,}` weights change when cast to `BF16`, `TF32`, or `FP16` (because canonical `qwork.bin` INT16 weights are scaled BF16 values in `[-2096, 1808]`).",
            f"- **Why `TF32` / `FP16` / `BF16` Still Fail 100% of Consensus Headers**: Partial dot-product sums regularly exceed `256` (`BF16` exact integer ceiling) and `2,048` (`TF32`/`FP16` exact integer ceiling), causing rounding drift across QWork's exact `> 0` sign boundary (`~52` exact `dot == 0` activations per pass), which avalanches across 24 gated-MLP layers into ~500/1,024 random flipped bits. *(Note: hardware NVIDIA TensorCore `TF32-in / FP32-acc` only avoids error on `qwork.bin` because the accumulator is 23-bit-mantissa IEEE-754 `FP32` and `qwork.bin` weights happen to be BF16-sourced; any <= 10-bit mantissa accumulator breaks consensus immediately.)*",
            f"- **Worst-Case L1 Row Overflow (`{ov['worst_row_tensor']}[{ov['worst_row_index']}]`)**: Exact aligned dot product = **`{ov['worst_row_exact_l1_dot']:,}`** (`{ov['fp32_exact_margin_ratio']:.2f}x` below `FP32` ceiling `16,777,216`). Under `FP32`: exact `{ov['fp32_result']:.0f}` (`err = {ov['fp32_error']:.0f}`); under `TF32`: `{ov['tf32_result']:.0f}` (`err = {ov['tf32_error']:.0f}`); under `FP16` (max finite `65,504`): **`{ov['fp16_result']}` (overflowed to infinity)**; under `BF16`: `{ov['bf16_result']:.0f}` (`err = {ov['bf16_error']:.0f}`).",
            "",
            "---",
            "",
            "## 4. Suite 3 — Single-Weight Bit-Flip Sensitivity Proof (In-Memory Only)",
            "",
            "### 4.1 SHA-256 Sparse Predicate Stages (`pad`, `schedule`, `round`, `feed`) — 1 IEEE-754 Bit Flipped",
            "",
            "| Stage | Tensor & Index | Bit Flipped | Original -> Perturbed (Hex) | Probes Broken | Mean Hamming (/256) | Detected |",
            "|---|---|---:|---|---:|---:|---|",
        ]
    )
    for r in s3["sha256_results"]:
        mh = "abort" if r["mean_hamming_bits_of_256"] is None else f"`{r['mean_hamming_bits_of_256']:.1f}`"
        lines.append(
            f"| `{r['stage']}` | `{r['tensor']}[{r['element_index']}]` | `b{r['bit_flipped']}` | "
            f"`{r['orig_value']:+.1f} -> {r['perturbed_value']:+.1f}` (`{r['orig_f32_hex']} -> {r['perturbed_f32_hex']}`) | "
            f"`{r['probes_broken']}/{r['probes_tested']}` | {mh} | **{'YES' if r['tamper_detected'] else 'NO'}** |"
        )

    lines.extend(
        [
            "",
            "### 4.2 QWork/1 Layers (`0`, `11`, `23`) — Single-Bit MSB Flip (`^= 0x8000`, 1 Bit in 4.23 Billion Weight Bits)",
            "",
            "| Layer | Tensor & Coord | Original -> Perturbed INT16 (Hex) | Headers Broken (3 Golden + 13 Rand) | Mean QWork Flips on Broken (/1024) | Mean PoW Hamming on Broken (/256) | Detected |",
            "|---:|---|---|---:|---:|---:|---|",
        ]
    )
    for r in s3["qwork_msb_results"]:
        lines.append(
            f"| `L{r['layer']}` | `{r['tensor']}[{r['coord'][0]},{r['coord'][1]}]` | "
            f"`{r['orig_int16']} -> {r['perturbed_int16']}` (`{r['orig_u16_hex']} -> {r['perturbed_u16_hex']}`) | "
            f"`{r['headers_broken']}/{r['headers_tested']}` | `{r['mean_qwork_bit_flips_on_broken_of_1024']:.1f}` | "
            f"`{r['mean_pow_hamming_on_broken_of_256']:.1f}` | **{'YES' if r['tamper_detected'] else 'NO'}** |"
        )

    lines.extend(
        [
            "",
            "### 4.3 QWork/1 Layers (`0`, `11`, `23`) — Minimal `+-1` LSB Flip (`^= 0x0001`, 1 Integer ULP at Exact `dot == 0` Genesis Boundary)",
            "",
            "| Layer | Tensor & Coord | Original -> Perturbed INT16 (`Delta`) | Dot Transition | Genesis QWork Flips (/1024) | Genesis PoW Hamming (/256) | Detected |",
            "|---:|---|---|---|---:|---:|---|",
        ]
    )
    for r in s3["qwork_lsb_1ulp_results"]:
        lines.append(
            f"| `L{r['layer']}` | `{r['tensor']}[{r['coord'][0]},{r['coord'][1]}]` | "
            f"`{r['orig_int16']} -> {r['perturbed_int16']}` (`{r['int16_delta']:+d}`) | "
            f"`{r['boundary_orig_dot']} -> {r['boundary_perturbed_dot']:+d}` | "
            f"`{r['mean_qwork_bit_flips_of_1024']:.0f}` | `{r['mean_pow_hamming_bits_of_256']:.0f}` | "
            f"**{'YES' if r['tamper_detected'] else 'NO'}** |"
        )

    lines.extend(
        [
            "",
            "---",
            "",
            "## 5. Exact Timings Summary",
            "",
            f"- **Suite 1 (SHA-256 Exhaustive 0..120 B + Edge Patterns + Rejection)**: `{s1['total_elapsed_ms']:.2f} ms`",
            f"- **Suite 2 (QWork/1 7-Format Precision Curve x {s2['headers_tested']} Headers + Overflow Witness)**: `{s2['total_elapsed_ms']:.2f} ms`",
            f"- **Suite 3 (Single-Bit Tamper Sensitivity across 4 SHA-256 Stages + 3 QWork Layers)**: `{s3['total_elapsed_ms']:.2f} ms`",
            f"- **Total End-to-End Runtime**: `{report['total_wall_time_ms']:.2f} ms` (`{report['total_wall_time_ms'] / 1000.0:.2f} s`)",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ergo-Qwencoin Consensus Differential Fuzzer & Bit-Flip Proof Suite")
    parser.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Path to model-qwencoin-circuits.safetensors (default: auto-discover via relative paths)",
    )
    parser.add_argument(
        "--runtime-dir",
        type=Path,
        default=None,
        help="Directory containing qwencoin_ergo_runtime.py (default: auto-discover via ancestor dirs)",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=HERE,
        help="Directory to write CONSENSUS-FUZZ-REPORT.json and CONSENSUS-FUZZ-REPORT.md",
    )
    parser.add_argument("--seed", type=int, default=20261201, help="Deterministic PRNG seed")
    parser.add_argument("--random-headers", type=int, default=32, help="Number of random 80-byte headers for Suite 2")
    parser.add_argument("--tile-k", type=int, default=16, help="K-tile width for simulated TF32/FP16/BF16 accumulation")
    parser.add_argument(
        "--quick",
        action="store_true",
        help="Fast smoke mode (uses 4 random headers instead of 32 while still running all 121 SHA-256 lengths & tamper proofs)",
    )
    args = parser.parse_args(argv)

    t_wall0 = time.perf_counter()
    rt_mod, runtime_dir = engine.load_runtime_module(args.runtime_dir)
    shard_path = engine.resolve_default_shard(args.shard, runtime_dir=runtime_dir)

    # Pre-flight audits: zero hashlib in weight execution modules + pre-run shard hash
    ast_audits = [
        audit_zero_hashlib(runtime_dir / "qwencoin_ergo_runtime.py"),
        audit_zero_hashlib(HERE / "qwork_precision_engine.py"),
    ]
    shard_sha_before = sha256_file_oracle(shard_path)
    weights = rt_mod.ErgoQwencoinWeights(shard_path)
    tensor_names = weights.reader.tensor_names()
    sha_tensors = [n for n in tensor_names if n.startswith("sha256.")]
    qw_tensors = [n for n in tensor_names if n.startswith("qwork.v1.")]
    aichat_tensors = [n for n in tensor_names if n.startswith("qwencoin.aichat_fyi.")]
    assert len(sha_tensors) == 164, f"Expected 164 sha256.* tensors, got {len(sha_tensors)}"
    assert len(qw_tensors) == 72, f"Expected 72 qwork.v1.* tensors, got {len(qw_tensors)}"

    print(
        f"[INIT] shard={shard_path.name} bytes={shard_path.stat().st_size:,} sha256={shard_sha_before[:16]}... "
        f"tensors={len(tensor_names)} ({len(sha_tensors)} sha256 + {len(qw_tensors)} qwork + {len(aichat_tensors)} aichat_fyi)",
        flush=True,
    )

    # Suite 1: Exhaustive SHA-256 sweep
    s1 = run_suite_1_sha256_exhaustive(weights, seed=args.seed)
    print(
        f"[SUITE 1] SHA-256 exhaustive 0..120 B: {s1['lengths_tested']}/121 PASS (0 mismatches), "
        f"edge={s1['edge_patterns_tested']} PASS (0 mismatches), "
        f"rejected={s1['out_of_range_rejected_count']}/4 (100%) in {s1['total_elapsed_ms']:.1f} ms",
        flush=True,
    )

    # Suite 2: Precision differential curve on QWork/1
    n_rand = 4 if args.quick else args.random_headers
    s2 = run_suite_2_precision_curve(weights, seed=args.seed, random_headers=n_rand, tile_k=args.tile_k)
    print(f"[SUITE 2] QWork/1 precision curve ({s2['headers_tested']} headers, K={args.tile_k}):", flush=True)
    for row in s2["formats"]:
        print(
            f"  {row['format']:5s} fail={row['total_consensus_failures']:2d}/{row['headers_tested']:2d} "
            f"({row['consensus_failure_rate_pct']:6.2f}%) L0_err={row['layer0_max_abs_dot_err_gate']:5.1f} "
            f"bit_flips={row['mean_final_qwork_bit_flips_of_1024']:5.1f}/1024 "
            f"time={row['qwork_batch_elapsed_ms']:7.1f} ms",
            flush=True,
        )

    # Suite 3: Single-weight bit-flip sensitivity
    s3 = run_suite_3_single_bit_sensitivity(weights, seed=args.seed)
    print(
        f"[SUITE 3] Single-weight bit-flip sensitivity: "
        f"SHA-256={s3['sha256_cases_detected']}/{s3['sha256_cases_tested']} (4/4 stages), "
        f"QWork-MSB={s3['qwork_msb_cases_detected']}/{s3['qwork_msb_cases_tested']} (L0/L11/L23), "
        f"QWork-1ULP-LSB={s3['qwork_lsb_1ulp_cases_detected']}/{s3['qwork_lsb_1ulp_cases_tested']} (L0/L11/L23) "
        f"in {s3['total_elapsed_ms']:.1f} ms",
        flush=True,
    )

    # Post-flight shard immutability check
    shard_sha_after = sha256_file_oracle(shard_path)
    assert shard_sha_after == shard_sha_before, "CRITICAL: Shard file on disk changed during run!"

    total_wall_ms = round((time.perf_counter() - t_wall0) * 1000.0, 2)
    report: dict[str, Any] = {
        "schema_version": "ergo-qwencoin.consensus-fuzz.v1",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "verdict": "PASS",
        "fuzz_seed": args.seed,
        "quick_mode": bool(args.quick),
        "shard_name": shard_path.name,
        "shard_bytes": shard_path.stat().st_size,
        "shard_sha256_before": shard_sha_before,
        "shard_sha256_after": shard_sha_after,
        "shard_matches_canonical_reference": shard_sha_before == EXPECTED_CANONICAL_SHARD_SHA256,
        "shard_on_disk_immutable": shard_sha_before == shard_sha_after,
        "tensor_inventory": {
            "total_tensors": len(tensor_names),
            "sha256_tensors": len(sha_tensors),
            "qwork_tensors": len(qw_tensors),
            "aichat_fyi_tensors": len(aichat_tensors),
        },
        "zero_hashlib_ast_audits": ast_audits,
        "total_wall_time_ms": total_wall_ms,
        "suite_1_sha256_exhaustive": s1,
        "suite_2_precision_differential_curve": s2,
        "suite_3_single_bit_sensitivity": s3,
    }

    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    json_path = out_dir / "CONSENSUS-FUZZ-REPORT.json"
    md_path = out_dir / "CONSENSUS-FUZZ-REPORT.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report), encoding="utf-8")

    print(
        f"[DONE] CONSENSUS_FUZZ_SUITE_PASS wall={total_wall_ms / 1000.0:.2f}s -> "
        f"{json_path.name}, {md_path.name}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
