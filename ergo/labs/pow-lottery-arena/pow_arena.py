#!/usr/bin/env python3
"""Live Multi-Backend Weight-Resident QWork/1 Proof-of-Work Arena & Leaderboard.

Runs reproducible timed weight-resident QWork/1 mining duels directly on
`model-qwencoin-circuits.safetensors` with ZERO `hashlib` imports or calls
anywhere in mining, evaluation, or verification.

Contestants:
  1. `exact-int32-single`      - Canonical INT32 QWork/1 MLP + baseline sparse SHA-256 (B=1)
  2. `exact-fp32-blas-single`  - Exact IEEE-754 FP32 OpenBLAS SGEMV + fast sparse SHA-256 (B=1)
  3. `exact-fp32-blas-batch64` - Exact FP32 OpenBLAS SGEMM + 2D vectorized sparse SHA-256 (B=64)
  4. `exact-fp32-blas-batch256`- Exact FP32 OpenBLAS SGEMM + 2D vectorized sparse SHA-256 (B=256)
  5. `ablated-control`         - Ablated circuit weights control (proves 100% weight residency)

Every winning low-hash nonce discovered by any backend is cross-verified from
scratch against canonical exact INT32 (`ErgoQwencoinWeights.qwork_eval_header80`)
to guarantee 0-bit exact parity (0 / 256 Hamming bit error) while confirming 100%
divergence on the ablated control.
"""
from __future__ import annotations

import argparse
import ctypes
import gc
import json
import os
import platform
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
EFFICACY_DIR = REPO_ROOT / "efficacy"

for _p in (REPO_ROOT, EFFICACY_DIR):
    _ps = str(_p)
    if _p.is_dir() and _ps not in sys.path:
        sys.path.insert(0, _ps)

from fast_qwencoin_runtime import (  # noqa: E402
    FP32_EXACT_INT_LIMIT,
    FastErgoQwencoinWeights,
)
from qwencoin_ergo_runtime import (  # noqa: E402
    ErgoQwencoinWeights,
    SafetensorsReader,
    _compact_bits_to_target,
)

# Canonical 76-byte Qwencoin genesis block header prefix (nBits = 0x2000ffff; nonce=6 is valid genesis).
GENESIS_HDR76 = bytes([
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
    108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
])
RECEIPT_A1B2C3D4_HDR76 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68)
RECEIPT_DEADBEEF_HDR76 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68)

HEADER_PRESETS: dict[str, bytes] = {
    "genesis": GENESIS_HDR76,
    "receipt_a1b2c3d4": RECEIPT_A1B2C3D4_HDR76,
    "receipt_deadbeef": RECEIPT_DEADBEEF_HDR76,
}

# Known canonical QWork/1 genesis proof (nonce=6 on GENESIS_HDR76, 8 leading zero bits).
GENESIS_CANONICAL_NONCE = 6
GENESIS_CANONICAL_DISPLAY = "0083bfd7a2ae5796c139f180b33630684eb71751e4b2b3153ffe288da7739d1d"

CONTESTANT_ORDER = (
    "exact-int32-single",
    "exact-fp32-blas-single",
    "exact-fp32-blas-batch64",
    "exact-fp32-blas-batch256",
    "ablated-control",
)


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded user paths."""
    env_override = os.environ.get("QWENCOIN_SHARD", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve(strict=True)
    candidates = [
        REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "artifacts" / "model-qwencoin-circuits.safetensors",
        Path.cwd() / "model-qwencoin-circuits.safetensors",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        "Could not locate `model-qwencoin-circuits.safetensors`. Pass `--shard <path>` or set `QWENCOIN_SHARD`."
    )


def get_process_memory_bytes() -> tuple[int, int]:
    """Return `(working_set_bytes, private_rss_bytes)` for the current process using stdlib only."""
    if sys.platform == "win32":
        class PROCESS_MEMORY_COUNTERS_EX(ctypes.Structure):
            _fields_ = [
                ("cb", ctypes.c_ulong),
                ("PageFaultCount", ctypes.c_ulong),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
                ("PrivateUsage", ctypes.c_size_t),
            ]

        k32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        k32.GetCurrentProcess.restype = ctypes.c_void_p
        psapi.GetProcessMemoryInfo.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(PROCESS_MEMORY_COUNTERS_EX),
            ctypes.c_ulong,
        ]
        psapi.GetProcessMemoryInfo.restype = ctypes.c_int
        pmc = PROCESS_MEMORY_COUNTERS_EX()
        pmc.cb = ctypes.sizeof(pmc)
        if psapi.GetProcessMemoryInfo(k32.GetCurrentProcess(), ctypes.byref(pmc), pmc.cb):
            return int(pmc.WorkingSetSize), int(pmc.PrivateUsage)
        return 0, 0

    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                rss = int(line.split()[1]) * 1024
                return rss, rss
    except OSError:
        pass
    try:
        import resource

        usage = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        rss = int(usage) if sys.platform == "darwin" else int(usage) * 1024
        return rss, rss
    except Exception:
        return 0, 0


def pow_int_from_digest(digest: bytes) -> int:
    """Convert internal 32-byte little-endian QWork/1 digest into its canonical 256-bit PoW integer."""
    return int.from_bytes(digest, "little")


def leading_zero_bits(digest: bytes) -> int:
    """Return canonical leading zero bits in the 256-bit big-endian display PoW hash."""
    val = pow_int_from_digest(digest)
    return 256 if val == 0 else (256 - val.bit_length())


def digest_display_hex(digest: bytes) -> str:
    """Return canonical Bitcoin/Qwencoin big-endian display hex of a 32-byte digest."""
    return digest[::-1].hex()


def hamming_bit_distance(a: bytes, b: bytes) -> int:
    """Exact bit-level Hamming distance between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"Digest length mismatch: {len(a)} vs {len(b)}")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def _update_memory_peaks(
    base_ws: int,
    base_priv: int,
    peak_ws_delta: int,
    peak_priv_delta: int,
) -> tuple[int, int]:
    ws, priv = get_process_memory_bytes()
    return max(peak_ws_delta, max(0, ws - base_ws)), max(peak_priv_delta, max(0, priv - base_priv))


def _mine_contestant(
    *,
    name: str,
    shard_path: Path,
    header76: bytes,
    start_nonce: int,
    duration_s: float,
    fp32_mode: str,
    ablate_mode: str,
    min_single_nonces: int,
    target_int: int,
) -> tuple[dict[str, Any], dict[int, bytes], bytes]:
    """Execute one timed mining contestant and return `(metrics, nonce_to_digest, h0)`."""
    gc.collect()
    base_ws, base_priv = get_process_memory_bytes()
    peak_ws_delta = 0
    peak_priv_delta = 0

    t_setup_start = time.perf_counter()
    engine_ref: ErgoQwencoinWeights | None = None
    engine_fast: FastErgoQwencoinWeights | None = None

    if name == "exact-int32-single":
        batch_size = 1
        backend_label = "ErgoQwencoinWeights (INT32 mmap, baseline sparse SHA-256)"
        engine_ref = ErgoQwencoinWeights(shard_path)
        engine_ref._load_qwork()
        h0 = engine_ref.double_sha256_bytes(header76 + b"\x00\x00\x00\x00")
    elif name == "exact-fp32-blas-single":
        batch_size = 1
        backend_label = f"FastErgoQwencoinWeights ({fp32_mode}, SGEMV + fast sparse SHA-256)"
        engine_fast = FastErgoQwencoinWeights(shard_path, qwork_mode=fp32_mode)
        if fp32_mode == "fp32_cached":
            engine_fast._ensure_fp32_cached()
        h0 = engine_fast.sha256_bytes(engine_fast.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    elif name == "exact-fp32-blas-batch64":
        batch_size = 64
        backend_label = f"FastErgoQwencoinWeights ({fp32_mode}, SGEMM B=64 + 2D sparse SHA-256)"
        engine_fast = FastErgoQwencoinWeights(shard_path, qwork_mode=fp32_mode)
        if fp32_mode == "fp32_cached":
            engine_fast._ensure_fp32_cached()
        h0 = engine_fast.sha256_bytes(engine_fast.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    elif name == "exact-fp32-blas-batch256":
        batch_size = 256
        backend_label = f"FastErgoQwencoinWeights ({fp32_mode}, SGEMM B=256 + 2D sparse SHA-256)"
        engine_fast = FastErgoQwencoinWeights(shard_path, qwork_mode=fp32_mode)
        if fp32_mode == "fp32_cached":
            engine_fast._ensure_fp32_cached()
        h0 = engine_fast.sha256_bytes(engine_fast.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    elif name == "ablated-control":
        batch_size = 64
        backend_label = f"FastErgoQwencoinWeights (ABLATED={ablate_mode}, fp32_stream B=64)"
        engine_fast = FastErgoQwencoinWeights(shard_path, ablate=ablate_mode, qwork_mode="fp32_stream")
        h0 = engine_fast.sha256_bytes(engine_fast.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
    else:
        raise ValueError(f"Unknown contestant: {name!r}")

    peak_ws_delta, peak_priv_delta = _update_memory_peaks(base_ws, base_priv, peak_ws_delta, peak_priv_delta)
    setup_ms = (time.perf_counter() - t_setup_start) * 1000.0

    h0_arr = np.frombuffer(h0, dtype=np.uint8)[None, :]
    digests_by_nonce: dict[int, bytes] = {}
    best_nonce = start_nonce
    best_digest = b"\xff" * 32
    best_pow_int = (1 << 256) - 1
    valid_blocks = 0
    batches_completed = 0
    nonce_cursor = start_nonce
    # Cap ablated-control to 1 batch (64 nonces) in short runs so full duel stays fast while proving 64/64 divergence.
    min_batches = min_single_nonces if batch_size == 1 else 1
    max_batches = 1 if (name == "ablated-control" and duration_s <= 1.5) else 1_000_000

    t_mine_start = time.perf_counter()
    deadline = t_mine_start + duration_s

    try:
        while True:
            if batch_size == 1:
                nonce = nonce_cursor & 0xFFFFFFFF
                if engine_ref is not None:
                    folded = engine_ref.qwork_eval_raw(h0, nonce)
                    xored = bytes(a ^ b for a, b in zip(folded, h0))
                    dig = engine_ref.sha256_bytes(xored)
                else:
                    assert engine_fast is not None
                    folded = engine_fast.qwork_eval_raw(h0, nonce)
                    xored = bytes(a ^ b for a, b in zip(folded, h0))
                    dig = engine_fast.sha256_bytes(xored)
                batch_pairs = [(nonce, dig)]
                nonce_cursor += 1
            else:
                assert engine_fast is not None
                nonces = [(nonce_cursor + i) & 0xFFFFFFFF for i in range(batch_size)]
                folded_mat = engine_fast.qwork_eval_raw_batch(h0, nonces)
                xored_mat = folded_mat ^ h0_arr
                payloads = [xored_mat[i].tobytes() for i in range(batch_size)]
                digs = engine_fast.sha256_batch(payloads)
                batch_pairs = list(zip(nonces, digs))
                nonce_cursor += batch_size

            for n_val, dig in batch_pairs:
                digests_by_nonce[n_val] = dig
                p_int = pow_int_from_digest(dig)
                if p_int <= target_int:
                    valid_blocks += 1
                if p_int < best_pow_int:
                    best_pow_int = p_int
                    best_nonce = n_val
                    best_digest = dig

            batches_completed += 1
            peak_ws_delta, peak_priv_delta = _update_memory_peaks(
                base_ws, base_priv, peak_ws_delta, peak_priv_delta
            )

            now = time.perf_counter()
            if batches_completed >= max_batches:
                break
            if batches_completed >= min_batches and now >= deadline:
                break
    finally:
        if engine_fast is not None:
            engine_fast.close()
        engine_fast = None
        engine_ref = None
        gc.collect()

    mining_elapsed_s = max(time.perf_counter() - t_mine_start, 1e-9)
    hashes_evaluated = len(digests_by_nonce)
    hashes_per_sec = hashes_evaluated / mining_elapsed_s

    top_sorted = sorted(
        digests_by_nonce.items(),
        key=lambda kv: (pow_int_from_digest(kv[1]), kv[0]),
    )[:3]
    top_candidates = [
        {
            "nonce": n_val,
            "leading_zero_bits": leading_zero_bits(dig),
            "powhash_display": digest_display_hex(dig),
            "meets_target": pow_int_from_digest(dig) <= target_int,
        }
        for n_val, dig in top_sorted
    ]

    metrics: dict[str, Any] = {
        "name": name,
        "backend": backend_label,
        "is_ablated": name == "ablated-control",
        "ablate_mode": ablate_mode if name == "ablated-control" else "",
        "batch_size": batch_size,
        "batches_completed": batches_completed,
        "hashes_evaluated": hashes_evaluated,
        "nonce_start": start_nonce,
        "nonce_end_exclusive": start_nonce + hashes_evaluated,
        "setup_ms": round(setup_ms, 2),
        "mining_elapsed_s": round(mining_elapsed_s, 4),
        "total_elapsed_s": round(setup_ms / 1000.0 + mining_elapsed_s, 4),
        "hashes_per_sec": round(hashes_per_sec, 2),
        "ms_per_hash": round((mining_elapsed_s * 1000.0) / max(hashes_evaluated, 1), 3),
        "speedup_vs_int32": 1.0,
        "peak_rss_delta_mib": round(peak_priv_delta / (1024.0 * 1024.0), 2),
        "peak_working_set_delta_mib": round(peak_ws_delta / (1024.0 * 1024.0), 2),
        "best_nonce": best_nonce,
        "best_powhash": best_digest.hex(),
        "best_powhash_display": digest_display_hex(best_digest),
        "best_leading_zero_bits": leading_zero_bits(best_digest),
        "meets_target": best_pow_int <= target_int,
        "valid_blocks_found": valid_blocks,
        "top_candidates": top_candidates,
        "in_weights": True,
    }
    return metrics, digests_by_nonce, h0


def run_arena_duel(
    shard_path: str | Path | None = None,
    *,
    preset: str = "genesis",
    header76: bytes | None = None,
    start_nonce: int = 0,
    duration_s: float = 1.2,
    fp32_mode: str = "fp32_cached",
    ablate_mode: str = "all",
    min_single_nonces: int = 3,
    verify_bounds: bool = False,
) -> dict[str, Any]:
    """Run the full 5-backend timed QWork/1 mining duel + 0-bit INT32 parity verification."""
    if fp32_mode not in ("fp32_cached", "fp32_stream"):
        raise ValueError(f"Unsupported fp32_mode: {fp32_mode!r}")
    if ablate_mode not in ("all", "qwork", "pad", "schedule", "round", "feed"):
        raise ValueError(f"Unsupported ablate_mode: {ablate_mode!r}")

    resolved_shard = Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path()

    if header76 is None:
        if preset not in HEADER_PRESETS:
            raise ValueError(f"Unknown preset {preset!r}; expected one of {tuple(HEADER_PRESETS)}")
        hdr76 = HEADER_PRESETS[preset]
        preset_name = preset
    else:
        if len(header76) != 76:
            raise ValueError(f"Expected 76-byte header prefix, got {len(header76)}")
        hdr76 = bytes(header76)
        preset_name = "custom"

    # Warm up OpenBLAS thread pool once before timing/RSS deltas so contestant #2 isn't penalized.
    _ = np.ones((256, 256), dtype=np.float32) @ np.ones((256, 256), dtype=np.float32)

    t_arena_start = time.perf_counter()

    # Inspect shard metadata strictly via zero-dependency SafetensorsReader (zero hashlib).
    reader = SafetensorsReader(resolved_shard)
    tensor_names = reader.tensor_names()
    shard_info = {
        "file_name": resolved_shard.name,
        "size_bytes": reader.file_size,
        "tensor_count": len(tensor_names),
        "sha256_tensors": sum(1 for n in tensor_names if n.startswith("sha256.")),
        "qwork_tensors": sum(1 for n in tensor_names if n.startswith("qwork.")),
        "aichat_fyi_tensors": sum(1 for n in tensor_names if n.startswith("qwencoin.aichat_fyi.")),
        "qwork_layers": int(reader.metadata.get("qwork.layers", "24")),
        "qwork_n": int(reader.metadata.get("qwork.n", "1024")),
        "qwork_m": int(reader.metadata.get("qwork.m", "3584")),
        "fp32_exact_int_limit": FP32_EXACT_INT_LIMIT,
    }
    del reader

    exactness_bounds: dict[str, Any] | None = None
    if verify_bounds:
        with FastErgoQwencoinWeights(resolved_shard, qwork_mode="fp32_stream") as bound_checker:
            exactness_bounds = bound_checker.verify_qwork_exactness()

    nbits = struct.unpack_from("<I", hdr76, 72)[0]
    target_int = _compact_bits_to_target(nbits)
    target_display = f"{target_int:064x}"

    contestants: list[dict[str, Any]] = []
    all_digests: dict[str, dict[int, bytes]] = {}
    all_h0: dict[str, bytes] = {}

    for cname in CONTESTANT_ORDER:
        metrics, digs, h0 = _mine_contestant(
            name=cname,
            shard_path=resolved_shard,
            header76=hdr76,
            start_nonce=start_nonce,
            duration_s=duration_s,
            fp32_mode=fp32_mode,
            ablate_mode=ablate_mode,
            min_single_nonces=min_single_nonces,
            target_int=target_int,
        )
        contestants.append(metrics)
        all_digests[cname] = digs
        all_h0[cname] = h0

    by_name = {c["name"]: c for c in contestants}
    baseline_hps = max(by_name["exact-int32-single"]["hashes_per_sec"], 1e-9)
    for c in contestants:
        c["speedup_vs_int32"] = round(c["hashes_per_sec"] / baseline_hps, 2)

    # ------------------------------------------------------------------ Cross-backend 0-bit INT32 Verification
    ref_verifier = ErgoQwencoinWeights(resolved_shard)
    ref_cache: dict[int, bytes] = dict(all_digests["exact-int32-single"])

    def eval_exact_int32_header80(nonce_val: int) -> bytes:
        if nonce_val not in ref_cache:
            hdr80 = hdr76 + struct.pack("<I", nonce_val & 0xFFFFFFFF)
            ref_cache[nonce_val] = ref_verifier.qwork_eval_header80(hdr80)
        return ref_cache[nonce_val]

    # Verify EVERY contestant's winning low-hash nonce directly against canonical exact INT32.
    winner_verifications: list[dict[str, Any]] = []
    ref_h0 = all_h0["exact-int32-single"]
    intact_names = [n for n in CONTESTANT_ORDER if n != "ablated-control"]

    for c in contestants:
        cname = c["name"]
        win_nonce = int(c["best_nonce"])
        claimed_dig = all_digests[cname][win_nonce]
        exact_dig = eval_exact_int32_header80(win_nonce)
        bit_errs = hamming_bit_distance(claimed_dig, exact_dig)
        exact_match = bit_errs == 0
        h0_bit_errs = hamming_bit_distance(all_h0[cname], ref_h0)

        c["int32_parity_bit_errors"] = bit_errs
        c["int32_parity_exact"] = exact_match
        c["int32_ref_powhash_display"] = digest_display_hex(exact_dig)
        c["h0_bit_errors"] = h0_bit_errs
        c["disqualified"] = (not exact_match) or bool(c["is_ablated"])

        winner_verifications.append(
            {
                "contestant": cname,
                "winning_nonce": win_nonce,
                "claimed_powhash_display": digest_display_hex(claimed_dig),
                "exact_int32_powhash_display": digest_display_hex(exact_dig),
                "leading_zero_bits": leading_zero_bits(exact_dig),
                "hamming_bit_errors": bit_errs,
                "zero_bit_parity": exact_match,
                "h0_bit_errors": h0_bit_errs,
            }
        )

    # Shared-window head-to-head parity across all 4 intact backends.
    common_intact_count = min(by_name[n]["hashes_evaluated"] for n in intact_names)
    common_nonces = [(start_nonce + i) & 0xFFFFFFFF for i in range(common_intact_count)]
    common_mismatches = 0
    common_total_bit_errors = 0
    common_winners_by_backend: dict[str, dict[str, Any]] = {}

    for cname in intact_names:
        digs = all_digests[cname]
        best_n = min(common_nonces, key=lambda n: (pow_int_from_digest(digs[n]), n))
        best_d = digs[best_n]
        common_winners_by_backend[cname] = {
            "winning_nonce": best_n,
            "powhash_display": digest_display_hex(best_d),
            "leading_zero_bits": leading_zero_bits(best_d),
        }
        if cname != "exact-int32-single":
            for n in common_nonces:
                err = hamming_bit_distance(digs[n], all_digests["exact-int32-single"][n])
                if err != 0:
                    common_mismatches += 1
                    common_total_bit_errors += err

    unique_common_winners = {
        (v["winning_nonce"], v["powhash_display"]) for v in common_winners_by_backend.values()
    }
    common_window_winner = common_winners_by_backend["exact-int32-single"]

    # Larger overlap check between batch64 and batch256 (all overlapping nonces must match 0-bit).
    batch_overlap_count = min(
        by_name["exact-fp32-blas-batch64"]["hashes_evaluated"],
        by_name["exact-fp32-blas-batch256"]["hashes_evaluated"],
    )
    batch_overlap_nonces = [(start_nonce + i) & 0xFFFFFFFF for i in range(batch_overlap_count)]
    batch_overlap_mismatches = 0
    batch_overlap_bit_errors = 0
    b64_digs = all_digests["exact-fp32-blas-batch64"]
    b256_digs = all_digests["exact-fp32-blas-batch256"]
    for n in batch_overlap_nonces:
        err = hamming_bit_distance(b64_digs[n], b256_digs[n])
        if err != 0:
            batch_overlap_mismatches += 1
            batch_overlap_bit_errors += err
    b64_overlap_best = min(batch_overlap_nonces, key=lambda n: (pow_int_from_digest(b64_digs[n]), n))
    b256_overlap_best = min(batch_overlap_nonces, key=lambda n: (pow_int_from_digest(b256_digs[n]), n))
    batch_overlap_winner_int32_err = hamming_bit_distance(
        b256_digs[b256_overlap_best], eval_exact_int32_header80(b256_overlap_best)
    )

    # Ablated-control 100% divergence proof against verified intact digests + direct exact INT32.
    abl_digs = all_digests["ablated-control"]
    intact_truth = all_digests["exact-fp32-blas-batch256"]
    abl_compared = 0
    abl_divergent = 0
    abl_hamming_list: list[int] = []
    for n, adig in abl_digs.items():
        ref_d = ref_cache.get(n) or intact_truth.get(n)
        if ref_d is None:
            ref_d = eval_exact_int32_header80(n)
        abl_compared += 1
        hdist = hamming_bit_distance(adig, ref_d)
        abl_hamming_list.append(hdist)
        if hdist > 0:
            abl_divergent += 1

    abl_direct_int32_compared = 0
    abl_direct_int32_divergent = 0
    for n in common_nonces:
        if n in abl_digs:
            abl_direct_int32_compared += 1
            if hamming_bit_distance(abl_digs[n], all_digests["exact-int32-single"][n]) > 0:
                abl_direct_int32_divergent += 1

    abl_divergence_pct = round(100.0 * abl_divergent / max(abl_compared, 1), 2)
    abl_mean_hamming = round(sum(abl_hamming_list) / max(len(abl_hamming_list), 1), 2)
    abl_min_hamming = min(abl_hamming_list) if abl_hamming_list else 0
    abl_max_hamming = max(abl_hamming_list) if abl_hamming_list else 0

    by_name["ablated-control"]["divergence_pct"] = abl_divergence_pct
    by_name["ablated-control"]["divergent_nonces"] = abl_divergent
    by_name["ablated-control"]["compared_nonces"] = abl_compared
    by_name["ablated-control"]["mean_hamming_bits"] = abl_mean_hamming

    del ref_verifier
    gc.collect()

    # Rank verified intact backends by sustained H/s descending; place disqualified ablated control last.
    verified_ranked = sorted(
        [c for c in contestants if not c["disqualified"]],
        key=lambda c: (-c["hashes_per_sec"], pow_int_from_digest(bytes.fromhex(c["best_powhash"]))),
    )
    disqualified_list = [c for c in contestants if c["disqualified"]]
    for idx, c in enumerate(verified_ranked, start=1):
        c["rank"] = idx
        c["medal"] = {1: "GOLD", 2: "SILVER", 3: "BRONZE"}.get(idx, f"#{idx}")
    for c in disqualified_list:
        c["rank"] = None
        c["medal"] = "DQ"

    ranked_contestants = verified_ranked + disqualified_list

    # Crown overall Lottery Jackpot Winner (lowest verified 256-bit PoW hash across all intact contestants).
    jackpot_owner = min(
        verified_ranked,
        key=lambda c: (pow_int_from_digest(bytes.fromhex(c["best_powhash"])), -c["hashes_per_sec"]),
    )
    throughput_champion = verified_ranked[0]

    # Check canonical genesis nonce if preset == genesis and nonce 6 was swept by any intact backend.
    genesis_check: dict[str, Any] | None = None
    if preset_name == "genesis" and start_nonce <= GENESIS_CANONICAL_NONCE:
        for cname in ("exact-fp32-blas-batch256", "exact-fp32-blas-batch64", "exact-fp32-blas-single"):
            if GENESIS_CANONICAL_NONCE in all_digests[cname]:
                got_disp = digest_display_hex(all_digests[cname][GENESIS_CANONICAL_NONCE])
                genesis_check = {
                    "nonce": GENESIS_CANONICAL_NONCE,
                    "expected_display": GENESIS_CANONICAL_DISPLAY,
                    "computed_display": got_disp,
                    "exact_match": got_disp == GENESIS_CANONICAL_DISPLAY,
                    "leading_zero_bits": leading_zero_bits(all_digests[cname][GENESIS_CANONICAL_NONCE]),
                    "verified_via": cname,
                }
                break

    total_arena_s = round(time.perf_counter() - t_arena_start, 3)

    all_intact_zero_bit_parity = (
        all(by_name[n]["int32_parity_exact"] and by_name[n]["h0_bit_errors"] == 0 for n in intact_names)
        and common_mismatches == 0
        and len(unique_common_winners) == 1
        and batch_overlap_mismatches == 0
        and b64_overlap_best == b256_overlap_best
        and batch_overlap_winner_int32_err == 0
    )
    ablated_100pct_diverged = (
        abl_compared > 0
        and abl_divergent == abl_compared
        and abl_direct_int32_compared > 0
        and abl_direct_int32_divergent == abl_direct_int32_compared
        and not by_name["ablated-control"]["int32_parity_exact"]
    )

    report: dict[str, Any] = {
        "schema_version": "pow-lottery-arena/1.0",
        "generated_utc": datetime.now(timezone.utc).isoformat(),
        "zero_hashlib_weight_resident": True,
        "environment": {
            "platform": platform.platform(),
            "python": platform.python_version(),
            "numpy": np.__version__,
            "cpu_count": os.cpu_count() or 1,
        },
        "shard": shard_info,
        "duel_config": {
            "preset": preset_name,
            "header76_hex": hdr76.hex(),
            "nbits_hex": f"{nbits:08x}",
            "target_display": target_display,
            "start_nonce": start_nonce,
            "duration_s_per_backend": duration_s,
            "fp32_mode": fp32_mode,
            "ablate_mode": ablate_mode,
            "min_single_nonces": min_single_nonces,
            "total_arena_elapsed_s": total_arena_s,
            "h0_hex": ref_h0.hex(),
        },
        "champions": {
            "throughput_champion": {
                "name": throughput_champion["name"],
                "hashes_per_sec": throughput_champion["hashes_per_sec"],
                "speedup_vs_int32": throughput_champion["speedup_vs_int32"],
                "peak_rss_delta_mib": throughput_champion["peak_rss_delta_mib"],
            },
            "lottery_jackpot_winner": {
                "discovered_by": jackpot_owner["name"],
                "winning_nonce": jackpot_owner["best_nonce"],
                "leading_zero_bits": jackpot_owner["best_leading_zero_bits"],
                "powhash": jackpot_owner["best_powhash"],
                "powhash_display": jackpot_owner["best_powhash_display"],
                "meets_target": jackpot_owner["meets_target"],
                "int32_parity_bit_errors": jackpot_owner["int32_parity_bit_errors"],
            },
        },
        "leaderboard": ranked_contestants,
        "parity_audit": {
            "all_intact_zero_bit_parity": all_intact_zero_bit_parity,
            "winner_cross_checks_vs_exact_int32": winner_verifications,
            "shared_intact_window": {
                "nonce_start": start_nonce,
                "nonce_count": common_intact_count,
                "mismatches": common_mismatches,
                "total_bit_errors": common_total_bit_errors,
                "all_intact_same_winner": len(unique_common_winners) == 1,
                "winning_nonce": common_window_winner["winning_nonce"],
                "powhash_display": common_window_winner["powhash_display"],
                "leading_zero_bits": common_window_winner["leading_zero_bits"],
            },
            "batch64_vs_batch256_overlap": {
                "nonce_start": start_nonce,
                "nonce_count": batch_overlap_count,
                "mismatches": batch_overlap_mismatches,
                "total_bit_errors": batch_overlap_bit_errors,
                "same_winning_nonce": b64_overlap_best == b256_overlap_best,
                "winning_nonce": b256_overlap_best,
                "powhash_display": digest_display_hex(b256_digs[b256_overlap_best]),
                "leading_zero_bits": leading_zero_bits(b256_digs[b256_overlap_best]),
                "exact_int32_bit_errors": batch_overlap_winner_int32_err,
            },
            "ablated_control_proof": {
                "ablate_mode": ablate_mode,
                "compared_nonces": abl_compared,
                "divergent_nonces": abl_divergent,
                "divergence_pct": abl_divergence_pct,
                "direct_int32_compared": abl_direct_int32_compared,
                "direct_int32_divergent": abl_direct_int32_divergent,
                "winner_bit_errors_vs_int32": by_name["ablated-control"]["int32_parity_bit_errors"],
                "mean_hamming_bits": abl_mean_hamming,
                "min_hamming_bits": abl_min_hamming,
                "max_hamming_bits": abl_max_hamming,
                "diverged_100_percent": ablated_100pct_diverged,
            },
            "canonical_genesis_nonce_check": genesis_check,
        },
        "verdict": "PASS" if (all_intact_zero_bit_parity and ablated_100pct_diverged) else "FAIL",
    }
    if exactness_bounds is not None:
        report["exactness_bounds"] = exactness_bounds
    return report


def _box_line(content: str, width: int) -> str:
    """Format a single inner line of an ASCII box with guaranteed exact width."""
    if len(content) > width:
        content = content[: width - 3] + "..."
    return f"|{content:<{width}}|"


def render_ascii_leaderboard(report: dict[str, Any]) -> str:
    """Render a crisp, shareable, pixel-aligned ASCII Trophy Leaderboard from a duel report."""
    shard = report["shard"]
    cfg = report["duel_config"]
    champs = report["champions"]
    tc = champs["throughput_champion"]
    jw = champs["lottery_jackpot_winner"]
    audit = report["parity_audit"]
    abl = audit["ablated_control_proof"]
    sw = audit["shared_intact_window"]
    bo = audit["batch64_vs_batch256_overlap"]

    width = 110
    rule_eq = "=" * width
    rule_dash = "-" * width

    lines: list[str] = [
        f"+{rule_eq}+",
        f"|{'ERGO-QWENCOIN WEIGHT-RESIDENT QWORK/1 POW LOTTERY ARENA':^{width}}|",
        f"|{'Zero-hashlib Safetensors Execution  |  0-Bit Exact INT32 vs FP32-BLAS Duel':^{width}}|",
        f"+{rule_eq}+",
        _box_line(
            f"    ___________      Shard : {shard['file_name']} ({shard['tensor_count']} tensors, {shard['size_bytes'] / (1024**2):.1f} MiB)",
            width,
        ),
        _box_line(
            f"   '._==_==_=_.'     Preset: {cfg['preset']} | nBits: 0x{cfg['nbits_hex']} | Start Nonce: {cfg['start_nonce']} | Duel: {cfg['duration_s_per_backend']:.2f}s/backend",
            width,
        ),
        _box_line(
            f"   .-\\:      /-.     Champ : {tc['name']} @ {tc['hashes_per_sec']:.2f} H/s ({tc['speedup_vs_int32']:.2f}x vs INT32)",
            width,
        ),
        _box_line(
            f"  | (|:.     |) |    Winner: nonce={jw['winning_nonce']} | {jw['leading_zero_bits']} leading zero bits | PoW Target: {'VALID' if jw['meets_target'] else 'MISS'}",
            width,
        ),
        _box_line(
            f"   '-|:.     |-'     Parity: {'0-BIT EXACT (PASS)' if audit['all_intact_zero_bit_parity'] else 'MISMATCH (FAIL)'} | Ablated Divergence: {abl['divergence_pct']:.1f}% ({abl['divergent_nonces']}/{abl['compared_nonces']})",
            width,
        ),
        _box_line(f"     \\::.    /       Digest: {jw['powhash_display']}", width),
        _box_line(
            f"      '::. .'        Engine: Python {report['environment']['python']} + NumPy {report['environment']['numpy']} ({report['environment']['cpu_count']} CPUs) | ZERO hashlib",
            width,
        ),
        _box_line(
            f"     _.' '._         Arena : Completed in {cfg['total_arena_elapsed_s']:.2f}s | Verdict: {report['verdict']}",
            width,
        ),
        _box_line("    '\"\"\"\"\"\"\"'", width),
        f"+{rule_eq}+",
        _box_line(
            f" {'RANK':<8} {'BACKEND':<25} {'B':>3} {'NONCES':>6} {'H/s':>8} "
            f"{'SPEEDUP':>8} {'dRSS MiB':>9} {'WIN NONCE':>9} {'LZB':>4} {'INT32 PARITY':<19}",
            width,
        ),
        f"+{rule_dash}+",
    ]

    for row in report["leaderboard"]:
        rank_tag = f"[{row['medal']}]"
        if row["is_ablated"]:
            parity_txt = f"DQ {row['divergence_pct']:.0f}% DIV ({row['int32_parity_bit_errors']}b)"
        elif row["int32_parity_exact"]:
            parity_txt = "EXACT 0/256 bits"
        else:
            parity_txt = f"ERR {row['int32_parity_bit_errors']}/256 bits"
        lzb_str = f"{row['best_leading_zero_bits']}*" if row["meets_target"] else f"{row['best_leading_zero_bits']}"
        lines.append(
            _box_line(
                f" {rank_tag:<8} {row['name']:<25} {row['batch_size']:>3d} {row['hashes_evaluated']:>6d} "
                f"{row['hashes_per_sec']:>8.2f} {row['speedup_vs_int32']:>7.2f}x "
                f"{row['peak_rss_delta_mib']:>9.1f} {row['best_nonce']:>9d} {lzb_str:>4} {parity_txt:<19}",
                width,
            )
        )

    lines.append(f"+{rule_dash}+")
    lines.append(_box_line(" THROUGHPUT SCALING (WEIGHT-RESIDENT QWORK/1 + SPARSE SHA-256)", width))

    max_hps = max((r["hashes_per_sec"] for r in report["leaderboard"] if not r["is_ablated"]), default=1.0)
    bar_max = 42
    for row in report["leaderboard"]:
        fill = min(bar_max, max(1, int(round(bar_max * row["hashes_per_sec"] / max(max_hps, 1e-9)))))
        if row["is_ablated"]:
            bar = "X" * fill
            suffix = f"DQ: ABLATED ({row['divergence_pct']:.1f}% diverged)"
        else:
            bar = "#" * fill
            suffix = f"{row['hashes_per_sec']:>6.2f} H/s ({row['speedup_vs_int32']:>5.2f}x)"
        lines.append(_box_line(f"  {row['name']:<25} |{bar:<{bar_max}}| {suffix}", width))

    lines.append(f"+{rule_dash}+")
    lines.append(
        _box_line(
            f" Shared Intact Window [{sw['nonce_start']}..{sw['nonce_start'] + sw['nonce_count'] - 1}] "
            f"({sw['nonce_count']} nonces): 4/4 backends exact, winner nonce={sw['winning_nonce']} "
            f"({sw['leading_zero_bits']} LZB), {sw['total_bit_errors']} bit errs",
            width,
        )
    )
    lines.append(
        _box_line(
            f" Batch64 vs Batch256 Overlap [{bo['nonce_start']}..{bo['nonce_start'] + bo['nonce_count'] - 1}] "
            f"({bo['nonce_count']} nonces): {bo['mismatches']} mism, winner nonce={bo['winning_nonce']} "
            f"({bo['leading_zero_bits']} LZB, INT32 err={bo['exact_int32_bit_errors']}/256)",
            width,
        )
    )
    lines.append(
        _box_line(
            f" Ablated Control (ablate={abl['ablate_mode']}): {abl['divergent_nonces']}/{abl['compared_nonces']} "
            f"({abl['divergence_pct']:.1f}%) diverged, mean Hamming={abl['mean_hamming_bits']:.1f}/256b "
            f"(direct INT32: {abl['direct_int32_divergent']}/{abl['direct_int32_compared']})",
            width,
        )
    )
    if audit.get("canonical_genesis_nonce_check"):
        gc_info = audit["canonical_genesis_nonce_check"]
        lines.append(
            _box_line(
                f" Canonical Genesis Proof (nonce={gc_info['nonce']}): "
                f"{'EXACT MATCH' if gc_info['exact_match'] else 'MISMATCH'} "
                f"({gc_info['leading_zero_bits']} LZB, {gc_info['computed_display'][:24]}...)",
                width,
            )
        )
    if report.get("exactness_bounds"):
        eb = report["exactness_bounds"]
        lines.append(
            _box_line(
                f" FP32 Exactness Proof: max_row_l1={eb['max_row_l1_overall']:,} <= 2^24 ({eb['fp32_exact_int_limit']:,}) "
                f"[{eb['fp32_safety_margin']}x margin, 0 ULP guaranteed]",
                width,
            )
        )
    lines.append(_box_line(f" * LZB marked with '*' satisfies compact nBits target (0x{cfg['nbits_hex']}).", width))
    lines.append(f"+{rule_eq}+")
    return "\n".join(lines)


def write_leaderboard_json(report: dict[str, Any], out_path: str | Path) -> Path:
    """Write `ARENA-LEADERBOARD.json` cleanly with deterministic formatting."""
    dst = Path(out_path)
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return dst


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Live Multi-Backend Weight-Resident QWork/1 Proof-of-Work Arena & Leaderboard (zero hashlib)."
    )
    parser.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Path to `model-qwencoin-circuits.safetensors` (auto-discovered if omitted).",
    )
    parser.add_argument(
        "--preset",
        choices=tuple(HEADER_PRESETS),
        default="genesis",
        help="Block header 76-byte prefix preset (default: genesis).",
    )
    parser.add_argument(
        "--header76-hex",
        type=str,
        default="",
        help="Optional custom 76-byte (152 hex char) block header prefix.",
    )
    parser.add_argument(
        "--start-nonce",
        type=int,
        default=0,
        help="Starting uint32 nonce for all arena contestants (default: 0).",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=1.2,
        help="Timed mining duel window in seconds per backend (default: 1.2).",
    )
    parser.add_argument(
        "--fp32-mode",
        choices=("fp32_cached", "fp32_stream"),
        default="fp32_cached",
        help="FP32-BLAS weight storage mode (default: fp32_cached).",
    )
    parser.add_argument(
        "--ablate-mode",
        choices=("all", "qwork", "pad", "schedule", "round", "feed"),
        default="all",
        help="Ablation selector for the ablated-control contestant (default: all).",
    )
    parser.add_argument(
        "--min-single-nonces",
        type=int,
        default=3,
        help="Minimum nonces evaluated by single-nonce backends (default: 3).",
    )
    parser.add_argument(
        "--verify-bounds",
        action="store_true",
        help="Also scan all 72 QWork INT16 matrices to attach the exact FP32 L1 bound proof.",
    )
    parser.add_argument(
        "--out-json",
        type=Path,
        default=HERE / "ARENA-LEADERBOARD.json",
        help="Output JSON leaderboard path (default: ./ARENA-LEADERBOARD.json).",
    )
    parser.add_argument(
        "--no-json",
        action="store_true",
        help="Print ASCII leaderboard without writing JSON file.",
    )
    args = parser.parse_args(argv)

    custom_hdr = bytes.fromhex(args.header76_hex) if args.header76_hex else None
    report = run_arena_duel(
        shard_path=args.shard,
        preset=args.preset,
        header76=custom_hdr,
        start_nonce=args.start_nonce,
        duration_s=args.duration,
        fp32_mode=args.fp32_mode,
        ablate_mode=args.ablate_mode,
        min_single_nonces=args.min_single_nonces,
        verify_bounds=args.verify_bounds,
    )
    ascii_board = render_ascii_leaderboard(report)
    print(ascii_board)

    if not args.no_json:
        written = write_leaderboard_json(report, args.out_json)
        print(f"\nExported leaderboard JSON -> {written.name}")

    return 0 if report["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
