#!/usr/bin/env python3
"""Live end-to-end verification suite for `pow_arena.py` (<= 15s total runtime).

Verifies directly on `model-qwencoin-circuits.safetensors` with ZERO `hashlib`:
  1. AST audit: `pow_arena.py` contains zero `hashlib` imports/calls and zero hardcoded user paths.
  2. Live 5-backend QWork/1 mining duel: `exact-int32-single`, `exact-fp32-blas-single`,
     `exact-fp32-blas-batch64`, `exact-fp32-blas-batch256`, and `ablated-control`.
  3. 0-bit exact parity between canonical INT32 (`ErgoQwencoinWeights.qwork_eval_header80`)
     and single/batched FP32-BLAS on EVERY winning low-hash nonce and shared nonce windows.
  4. Canonical Qwencoin genesis winning nonce (`nonce=6`, 8 LZB) exact match.
  5. 100% divergence proof for `ablated-control` (disqualified from trophy podium).
  6. Clean pixel-aligned ASCII Trophy Leaderboard & `ARENA-LEADERBOARD.json` roundtrip export.
"""
from __future__ import annotations

import ast
import json
import struct
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import pow_arena  # noqa: E402
from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

FORBIDDEN_HASHLIB = "hash" + "lib"
FORBIDDEN_USER_PATH = "C:\\" + "Users\\"


def assert_zero_hashlib_and_portable(py_path: Path) -> None:
    """AST-verify that `py_path` never imports or calls hashlib and has no hardcoded local user paths."""
    src = py_path.read_text(encoding="utf-8")
    assert FORBIDDEN_USER_PATH.lower() not in src.lower(), f"Hardcoded local user path found in {py_path.name}"
    tree = ast.parse(src, filename=py_path.name)
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != FORBIDDEN_HASHLIB and not alias.name.startswith(
                    f"{FORBIDDEN_HASHLIB}."
                ), f"Forbidden `{FORBIDDEN_HASHLIB}` import in {py_path.name}"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            assert mod != FORBIDDEN_HASHLIB and not mod.startswith(
                f"{FORBIDDEN_HASHLIB}."
            ), f"Forbidden `{FORBIDDEN_HASHLIB}` from-import in {py_path.name}"
        elif isinstance(node, ast.Name):
            assert node.id != FORBIDDEN_HASHLIB, f"Forbidden `{FORBIDDEN_HASHLIB}` identifier in {py_path.name}"


def run_tests() -> None:
    t0 = time.perf_counter()

    # 1. Static hygiene & zero-hashlib AST audit
    arena_py = HERE / "pow_arena.py"
    assert_zero_hashlib_and_portable(arena_py)
    assert_zero_hashlib_and_portable(Path(__file__).resolve())
    print("[PASS] AST audit: zero hashlib imports/references and zero hardcoded local paths")

    # 2. Live 5-backend timed duel directly on model-qwencoin-circuits.safetensors
    shard = pow_arena.default_shard_path()
    report = pow_arena.run_arena_duel(
        shard_path=shard,
        preset="genesis",
        start_nonce=0,
        duration_s=0.55,
        fp32_mode="fp32_cached",
        ablate_mode="all",
        min_single_nonces=3,
        verify_bounds=False,
    )

    assert report["verdict"] == "PASS", f"Arena verdict failed: {report['verdict']}"
    assert report["zero_hashlib_weight_resident"] is True
    assert report["shard"]["tensor_count"] == 252
    assert report["shard"]["sha256_tensors"] == 164
    assert report["shard"]["qwork_tensors"] == 72

    # 3. Verify all 5 contestants are present and metrics are real & valid
    board = report["leaderboard"]
    by_name = {row["name"]: row for row in board}
    assert set(by_name.keys()) == set(pow_arena.CONTESTANT_ORDER), f"Unexpected contestants: {set(by_name.keys())}"

    intact_names = [n for n in pow_arena.CONTESTANT_ORDER if n != "ablated-control"]
    for cname in intact_names:
        row = by_name[cname]
        assert row["hashes_evaluated"] >= (3 if row["batch_size"] == 1 else row["batch_size"])
        assert row["hashes_per_sec"] > 0.0
        assert row["speedup_vs_int32"] > 0.0
        assert row["peak_rss_delta_mib"] >= 0.0
        assert row["int32_parity_exact"] is True, f"{cname} failed INT32 parity!"
        assert row["int32_parity_bit_errors"] == 0, f"{cname} had non-zero bit errors!"
        assert row["h0_bit_errors"] == 0, f"{cname} had h0 mismatch!"
        assert row["disqualified"] is False
        assert row["rank"] is not None

    # Throughput scaling sanity: batched FP32-BLAS must dramatically outperform INT32 single
    b256 = by_name["exact-fp32-blas-batch256"]
    b64 = by_name["exact-fp32-blas-batch64"]
    s_fp32 = by_name["exact-fp32-blas-single"]
    s_int32 = by_name["exact-int32-single"]
    assert b256["hashes_per_sec"] > s_int32["hashes_per_sec"] * 10.0, (
        f"Expected >10x batch256 speedup vs INT32, got {b256['speedup_vs_int32']}x"
    )
    assert b64["hashes_per_sec"] > s_int32["hashes_per_sec"] * 5.0
    assert s_fp32["hashes_per_sec"] > s_int32["hashes_per_sec"] * 2.0
    print(
        f"[PASS] Live 5-backend duel: int32={s_int32['hashes_per_sec']:.2f} H/s | "
        f"fp32-single={s_fp32['hashes_per_sec']:.2f} H/s ({s_fp32['speedup_vs_int32']:.2f}x) | "
        f"batch64={b64['hashes_per_sec']:.2f} H/s ({b64['speedup_vs_int32']:.2f}x) | "
        f"batch256={b256['hashes_per_sec']:.2f} H/s ({b256['speedup_vs_int32']:.2f}x)"
    )

    # 4. Cross-backend 0-bit parity audit + independent canonical INT32 verification on jackpot winner
    audit = report["parity_audit"]
    assert audit["all_intact_zero_bit_parity"] is True

    sw = audit["shared_intact_window"]
    assert sw["nonce_count"] >= 3
    assert sw["mismatches"] == 0
    assert sw["total_bit_errors"] == 0
    assert sw["all_intact_same_winner"] is True

    bo = audit["batch64_vs_batch256_overlap"]
    assert bo["nonce_count"] >= 64
    assert bo["mismatches"] == 0
    assert bo["total_bit_errors"] == 0
    assert bo["same_winning_nonce"] is True
    assert bo["exact_int32_bit_errors"] == 0

    jw = report["champions"]["lottery_jackpot_winner"]
    assert jw["int32_parity_bit_errors"] == 0
    assert jw["leading_zero_bits"] >= 8
    assert jw["meets_target"] is True

    # Independent direct verification of jackpot winner with canonical ErgoQwencoinWeights
    ref = ErgoQwencoinWeights(shard)
    win_hdr80 = pow_arena.GENESIS_HDR76 + struct.pack("<I", int(jw["winning_nonce"]))
    ref_dig = ref.qwork_eval_header80(win_hdr80)
    assert ref_dig.hex() == jw["powhash"], "Jackpot winner digest mismatch vs direct ErgoQwencoinWeights!"
    assert pow_arena.digest_display_hex(ref_dig) == jw["powhash_display"]
    assert pow_arena.leading_zero_bits(ref_dig) == jw["leading_zero_bits"]

    gc_info = audit["canonical_genesis_nonce_check"]
    assert gc_info is not None and gc_info["exact_match"] is True
    assert gc_info["leading_zero_bits"] == 8
    print(
        f"[PASS] 0-bit exact parity verified: jackpot nonce={jw['winning_nonce']} "
        f"({jw['leading_zero_bits']} LZB, {jw['powhash_display'][:20]}...) + genesis nonce=6 exact"
    )

    # 5. Ablated-control 100% divergence proof
    abl_row = by_name["ablated-control"]
    abl_proof = audit["ablated_control_proof"]
    assert abl_row["is_ablated"] is True
    assert abl_row["disqualified"] is True
    assert abl_row["rank"] is None
    assert abl_row["medal"] == "DQ"
    assert abl_row["int32_parity_exact"] is False
    assert abl_row["int32_parity_bit_errors"] > 0
    assert abl_proof["diverged_100_percent"] is True
    assert abl_proof["divergence_pct"] == 100.0
    assert abl_proof["compared_nonces"] >= 64
    assert abl_proof["divergent_nonces"] == abl_proof["compared_nonces"]
    assert abl_proof["direct_int32_divergent"] == abl_proof["direct_int32_compared"] >= 3
    assert 80.0 <= abl_proof["mean_hamming_bits"] <= 176.0
    print(
        f"[PASS] Ablated control 100.0% diverged ({abl_proof['divergent_nonces']}/{abl_proof['compared_nonces']}, "
        f"mean Hamming={abl_proof['mean_hamming_bits']:.1f}/256 bits, DQ enforced)"
    )

    # 6. Clean pixel-aligned ASCII Trophy Leaderboard & JSON export roundtrip
    ascii_board = pow_arena.render_ascii_leaderboard(report)
    lines = ascii_board.splitlines()
    assert len(lines) >= 20
    widths = {len(line) for line in lines}
    assert len(widths) == 1, f"Misaligned ASCII leaderboard widths: {widths}"
    for cname in pow_arena.CONTESTANT_ORDER:
        assert cname in ascii_board, f"Missing contestant {cname} in ASCII leaderboard"
    assert "EXACT 0/256 bits" in ascii_board
    assert "100.0%" in ascii_board
    assert jw["powhash_display"] in ascii_board

    with tempfile.TemporaryDirectory() as tmpdir:
        out_json = Path(tmpdir) / "ARENA-LEADERBOARD.json"
        written = pow_arena.write_leaderboard_json(report, out_json)
        raw_text = written.read_text(encoding="utf-8")
        assert FORBIDDEN_USER_PATH.lower() not in raw_text.lower(), "Hardcoded user path leaked into JSON!"
        parsed = json.loads(raw_text)
        assert parsed["verdict"] == "PASS"
        assert parsed["champions"]["lottery_jackpot_winner"]["winning_nonce"] == jw["winning_nonce"]
        assert len(parsed["leaderboard"]) == 5
    print(f"[PASS] Pixel-aligned ASCII Trophy Leaderboard ({next(iter(widths))} cols) & clean JSON export verified")

    elapsed = time.perf_counter() - t0
    assert elapsed <= 15.0, f"Test runtime exceeded 15s budget: {elapsed:.2f}s"
    print(f"[ALL PASS] test_pow_arena.py completed in {elapsed:.2f}s (budget <= 15.0s)")


if __name__ == "__main__":
    run_tests()
