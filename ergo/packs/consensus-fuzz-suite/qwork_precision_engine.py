#!/usr/bin/env python3
"""Weight-resident QWork/1 precision differential & single-bit perturbation engine.

STRICT ISOLATION GUARANTEE:
  - Contains ZERO `hashlib` imports or references (AST-verified by the test suite).
  - Never opens any safetensors shard in write mode; all weight perturbations operate
    strictly on transient in-memory numpy copies and restore state in `finally` blocks.
  - All SHA-256 and QWork/1 evaluations execute exclusively through the loaded weights
    in `model-qwencoin-circuits.safetensors` via `qwencoin_ergo_runtime.py`.
"""
from __future__ import annotations

import struct
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np


def resolve_runtime_dir(explicit_dir: Path | None = None) -> Path:
    """Locate `qwencoin_ergo_runtime.py` using relative ancestor search (no hardcoded user paths)."""
    candidates: list[Path] = []
    if explicit_dir is not None:
        candidates.append(explicit_dir.resolve())
    here = Path(__file__).resolve().parent
    candidates.extend([here, here.parent, here.parent.parent, here.parent.parent.parent, Path.cwd()])
    for cand in candidates:
        if (cand / "qwencoin_ergo_runtime.py").is_file():
            return cand
    raise FileNotFoundError(
        "Could not locate qwencoin_ergo_runtime.py in current or ancestor directories; pass --runtime-dir."
    )


def resolve_default_shard(explicit_shard: Path | None = None, runtime_dir: Path | None = None) -> Path:
    """Locate `model-qwencoin-circuits.safetensors` using relative discovery (no hardcoded user paths)."""
    if explicit_shard is not None:
        return explicit_shard.resolve(strict=True)
    here = Path(__file__).resolve().parent
    roots = [Path.cwd(), here, here.parent, here.parent.parent]
    if runtime_dir is not None:
        roots.insert(0, runtime_dir)
    for root in roots:
        for rel in (
            Path("model-qwencoin-circuits.safetensors"),
            Path("artifacts") / "model-qwencoin-circuits.safetensors",
        ):
            cand = root / rel
            if cand.is_file():
                return cand.resolve()
    raise FileNotFoundError(
        "Could not locate model-qwencoin-circuits.safetensors; pass --shard <path>."
    )


def load_runtime_module(runtime_dir: Path | None = None):
    """Import and return `qwencoin_ergo_runtime` cleanly."""
    rdir = resolve_runtime_dir(runtime_dir)
    rdir_str = str(rdir)
    if rdir_str not in sys.path:
        sys.path.insert(0, rdir_str)
    import qwencoin_ergo_runtime  # type: ignore

    return qwencoin_ergo_runtime, rdir


def hamming_distance_bytes(a: bytes, b: bytes) -> int:
    """Exact bit-level Hamming distance between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"Length mismatch: {len(a)} != {len(b)}")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


def round_mantissa_f32_inplace(arr: np.ndarray, keep_mantissa_bits: int) -> np.ndarray:
    """IEEE-754 round-to-nearest-even truncation of float32 explicit mantissa bits in place.

    - `keep_mantissa_bits=10` models TF32 (1 sign, 8 exponent, 10 explicit mantissa bits).
    - `keep_mantissa_bits=7`  models BF16 (1 sign, 8 exponent,  7 explicit mantissa bits).
    NaN and Inf bit patterns are preserved verbatim without wrapping.
    """
    if arr.dtype != np.float32:
        raise TypeError(f"Expected float32 array, got {arr.dtype}")
    shift = 23 - keep_mantissa_bits
    if shift <= 0:
        return arr
    u = arr.view(np.uint32)
    finite_mask = (u & np.uint32(0x7F800000)) != np.uint32(0x7F800000)
    shift_u = np.uint32(shift)
    lsb = (u >> shift_u) & np.uint32(1)
    bias = np.uint32((1 << (shift - 1)) - 1)
    trunc_mask = np.uint32(0xFFFFFFFF ^ ((1 << shift) - 1))
    rounded = (u + bias + lsb) & trunc_mask
    np.copyto(u, rounded, where=finite_mask)
    return arr


def _matmul_low_precision_tiled(
    w_f32: np.ndarray,
    x_f32: np.ndarray,
    fmt: str,
    tile_k: int = 16,
) -> np.ndarray:
    """Simulate tiled hardware low-precision GEMM accumulation in TF32, FP16, or BF16.

    Each K-tile product and running accumulator is rounded to the target format's exact
    mantissa/exponent representation (IEEE-754 round-to-nearest-even):
      - `TF32`: 10-bit explicit mantissa, 8-bit exponent (exact integer ceiling = 2,048).
      - `FP16`: IEEE-754 binary16 (10-bit explicit mantissa, 5-bit exponent, max finite 65,504).
      - `BF16`:  7-bit explicit mantissa, 8-bit exponent (exact integer ceiling = 256).
    """
    r_dim, c_dim = w_f32.shape
    batch = x_f32.shape[1]
    if fmt == "FP16":
        w16 = w_f32.astype(np.float16)
        x16 = x_f32.astype(np.float16)
        acc = np.zeros((r_dim, batch), dtype=np.float16)
        with np.errstate(over="ignore", invalid="ignore"):
            for k in range(0, c_dim, tile_k):
                part = (
                    w16[:, k : k + tile_k].astype(np.float32)
                    @ x16[k : k + tile_k, :].astype(np.float32)
                ).astype(np.float16)
                acc = (acc + part).astype(np.float16)
        return acc.astype(np.float32)

    keep_bits = 10 if fmt == "TF32" else 7
    w_q = round_mantissa_f32_inplace(w_f32.copy(), keep_bits)
    x_q = round_mantissa_f32_inplace(x_f32.copy(), keep_bits)
    acc = np.zeros((r_dim, batch), dtype=np.float32)
    for k in range(0, c_dim, tile_k):
        part = w_q[:, k : k + tile_k] @ x_q[k : k + tile_k, :]
        round_mantissa_f32_inplace(part, keep_bits)
        acc += part
        round_mantissa_f32_inplace(acc, keep_bits)
    return acc


def _pack_and_fold_qwork_bits(x_col_gt_zero: np.ndarray) -> bytes:
    """Pack 1024 boolean activations little-endian and XOR-fold 4x32 bytes (matches `exec/qwork.c`)."""
    bits = x_col_gt_zero.astype(np.uint8)
    packed = np.packbits(bits, bitorder="little")
    folded = np.bitwise_xor.reduce(packed.reshape(-1, 32), axis=0)
    return bytes(folded)


PRECISION_SPECS: list[dict[str, Any]] = [
    {
        "format": "INT64",
        "family": "exact_integer",
        "mantissa_bits": 63,
        "exponent_bits": 0,
        "exact_int_ceiling": (1 << 63) - 1,
        "consensus_safe": True,
    },
    {
        "format": "INT32",
        "family": "exact_integer",
        "mantissa_bits": 31,
        "exponent_bits": 0,
        "exact_int_ceiling": (1 << 31) - 1,
        "consensus_safe": True,
    },
    {
        "format": "FP64",
        "family": "ieee754_exact",
        "mantissa_bits": 52,
        "exponent_bits": 11,
        "exact_int_ceiling": 1 << 53,
        "consensus_safe": True,
    },
    {
        "format": "FP32",
        "family": "ieee754_exact",
        "mantissa_bits": 23,
        "exponent_bits": 8,
        "exact_int_ceiling": 1 << 24,
        "consensus_safe": True,
    },
    {
        "format": "TF32",
        "family": "simulated_low_precision",
        "mantissa_bits": 10,
        "exponent_bits": 8,
        "exact_int_ceiling": 1 << 11,
        "consensus_safe": False,
    },
    {
        "format": "FP16",
        "family": "ieee754_low_precision",
        "mantissa_bits": 10,
        "exponent_bits": 5,
        "exact_int_ceiling": 1 << 11,
        "max_finite": 65504.0,
        "consensus_safe": False,
    },
    {
        "format": "BF16",
        "family": "simulated_low_precision",
        "mantissa_bits": 7,
        "exponent_bits": 8,
        "exact_int_ceiling": 1 << 8,
        "consensus_safe": False,
    },
]


def prepare_header_batch(weights: Any, headers: list[bytes]) -> tuple[list[bytes], list[int], np.ndarray]:
    """Compute canonical weight-resident `h0 = SHA256d(hdr[:76] + 0x00000000)` and expanded X0 matrix."""
    n_dim = int(weights.reader.metadata.get("qwork.n", "1024"))
    h0_list: list[bytes] = []
    nonces: list[int] = []
    x0 = np.empty((n_dim, len(headers)), dtype=np.int32)
    for idx, hdr in enumerate(headers):
        if len(hdr) != 80:
            raise ValueError(f"Expected 80-byte header at index {idx}, got {len(hdr)}")
        h0 = weights.sha256_bytes(weights.sha256_bytes(hdr[:76] + b"\x00\x00\x00\x00"))
        nonce = struct.unpack("<I", hdr[76:80])[0]
        h0_list.append(h0)
        nonces.append(nonce)
        x0[:, idx] = weights._xoshiro256ss_expand(h0, nonce, n=n_dim)
    return h0_list, nonces, x0


def run_precision_differential_curve(
    weights: Any,
    headers: list[bytes],
    golden_count: int,
    tile_k: int = 16,
) -> dict[str, Any]:
    """Evaluate all 7 numeric formats across the header batch strictly from loaded QWork + SHA-256 weights."""
    t_prep0 = time.perf_counter()
    h0_list, _nonces, x0 = prepare_header_batch(weights, headers)
    prep_ms = (time.perf_counter() - t_prep0) * 1000.0
    layers = weights._load_qwork()
    n_headers = len(headers)
    n_dim = x0.shape[0]

    # Step 1: Compute INT64 exact per-layer reference trajectory (all 24 layers + Layer-0 dots).
    t_ref0 = time.perf_counter()
    x_ref = x0.astype(np.int64)
    ref_layer_states: list[np.ndarray] = []
    ref_l0_dg: np.ndarray | None = None
    ref_l0_du: np.ndarray | None = None
    ref_l0_dd: np.ndarray | None = None
    for l_idx, (g, u, d) in enumerate(layers):
        dg = g.astype(np.int64) @ x_ref
        du = u.astype(np.int64) @ x_ref
        ag = np.where(dg > 0, 1, -1).astype(np.int64)
        au = np.where(du > 0, 1, -1).astype(np.int64)
        dd = d.astype(np.int64) @ (ag * au)
        if l_idx == 0:
            ref_l0_dg = dg
            ref_l0_du = du
            ref_l0_dd = dd
        x_ref = np.where(dd > 0, 1, -1).astype(np.int64)
        ref_layer_states.append(x_ref > 0)
    int64_qwork_ms = (time.perf_counter() - t_ref0) * 1000.0

    ref_final_bits = ref_layer_states[-1]
    ref_folded = [_pack_and_fold_qwork_bits(ref_final_bits[:, i]) for i in range(n_headers)]
    ref_pow = [
        weights.sha256_bytes(bytes(ref_folded[i][j] ^ h0_list[i][j] for j in range(32)))
        for i in range(n_headers)
    ]

    assert ref_l0_dg is not None and ref_l0_du is not None and ref_l0_dd is not None

    format_results: list[dict[str, Any]] = []
    exact_dtype_map = {
        "INT64": np.int64,
        "INT32": np.int32,
        "FP64": np.float64,
        "FP32": np.float32,
    }

    for spec in PRECISION_SPECS:
        fmt = spec["format"]
        if fmt == "INT64":
            elapsed_ms = int64_qwork_ms
            final_bits = ref_final_bits
            l0_max_err_g = 0.0
            l0_max_err_u = 0.0
            l0_max_err_d = 0.0
            l0_gate_flips = 0
            l0_up_flips = 0
            l0_out_flips = 0
            first_div = [-1] * n_headers
            fmt_pow = list(ref_pow)
        else:
            t0 = time.perf_counter()
            first_div = [-1] * n_headers
            l0_max_err_g = 0.0
            l0_max_err_u = 0.0
            l0_max_err_d = 0.0
            l0_gate_flips = 0
            l0_up_flips = 0
            l0_out_flips = 0

            if fmt in exact_dtype_map:
                dt = exact_dtype_map[fmt]
                x = x0.astype(dt)
                one = dt(1)
                neg_one = dt(-1)
                for l_idx, (g, u, d) in enumerate(layers):
                    dg = g.astype(dt) @ x
                    du = u.astype(dt) @ x
                    ag = np.where(dg > 0, one, neg_one).astype(dt)
                    au = np.where(du > 0, one, neg_one).astype(dt)
                    dd = d.astype(dt) @ (ag * au)
                    if l_idx == 0:
                        l0_max_err_g = float(np.max(np.abs(dg.astype(np.float64) - ref_l0_dg)))
                        l0_max_err_u = float(np.max(np.abs(du.astype(np.float64) - ref_l0_du)))
                        l0_max_err_d = float(np.max(np.abs(dd.astype(np.float64) - ref_l0_dd)))
                        l0_gate_flips = int(np.count_nonzero((dg > 0) != (ref_l0_dg > 0)))
                        l0_up_flips = int(np.count_nonzero((du > 0) != (ref_l0_du > 0)))
                        l0_out_flips = int(np.count_nonzero((dd > 0) != ref_layer_states[0]))
                    x = np.where(dd > 0, one, neg_one).astype(dt)
                    cur_bits = x > 0
                    for h_idx in range(n_headers):
                        if first_div[h_idx] == -1 and np.any(cur_bits[:, h_idx] != ref_layer_states[l_idx][:, h_idx]):
                            first_div[h_idx] = l_idx
                final_bits = x > 0
            else:
                x = x0.astype(np.float32)
                for l_idx, (g, u, d) in enumerate(layers):
                    dg = _matmul_low_precision_tiled(g.astype(np.float32), x, fmt, tile_k=tile_k)
                    du = _matmul_low_precision_tiled(u.astype(np.float32), x, fmt, tile_k=tile_k)
                    ag = np.where(dg > 0.0, 1.0, -1.0).astype(np.float32)
                    au = np.where(du > 0.0, 1.0, -1.0).astype(np.float32)
                    dd = _matmul_low_precision_tiled(d.astype(np.float32), ag * au, fmt, tile_k=tile_k)
                    if l_idx == 0:
                        l0_max_err_g = float(np.max(np.abs(dg.astype(np.float64) - ref_l0_dg)))
                        l0_max_err_u = float(np.max(np.abs(du.astype(np.float64) - ref_l0_du)))
                        l0_max_err_d = float(np.max(np.abs(dd.astype(np.float64) - ref_l0_dd)))
                        l0_gate_flips = int(np.count_nonzero((dg > 0.0) != (ref_l0_dg > 0)))
                        l0_up_flips = int(np.count_nonzero((du > 0.0) != (ref_l0_du > 0)))
                        l0_out_flips = int(np.count_nonzero((dd > 0.0) != ref_layer_states[0]))
                    x = np.where(dd > 0.0, 1.0, -1.0).astype(np.float32)
                    cur_bits = x > 0.0
                    for h_idx in range(n_headers):
                        if first_div[h_idx] == -1 and np.any(cur_bits[:, h_idx] != ref_layer_states[l_idx][:, h_idx]):
                            first_div[h_idx] = l_idx
                final_bits = x > 0.0

            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            fmt_folded = [_pack_and_fold_qwork_bits(final_bits[:, i]) for i in range(n_headers)]
            fmt_pow = [
                weights.sha256_bytes(bytes(fmt_folded[i][j] ^ h0_list[i][j] for j in range(32)))
                for i in range(n_headers)
            ]

        raw_bit_flips = [int(np.count_nonzero(final_bits[:, i] != ref_final_bits[:, i])) for i in range(n_headers)]
        pow_hamming = [hamming_distance_bytes(fmt_pow[i], ref_pow[i]) for i in range(n_headers)]
        pow_mismatches = [fmt_pow[i] != ref_pow[i] for i in range(n_headers)]
        golden_failures = sum(1 for m in pow_mismatches[:golden_count] if m)
        random_failures = sum(1 for m in pow_mismatches[golden_count:] if m)
        total_failures = golden_failures + random_failures
        diverged_layers = [d for d in first_div if d >= 0]

        format_results.append(
            {
                **spec,
                "accumulation_tile_k": tile_k if fmt in ("TF32", "FP16", "BF16") else None,
                "headers_tested": n_headers,
                "golden_headers_failed": golden_failures,
                "golden_headers_total": golden_count,
                "random_headers_failed": random_failures,
                "random_headers_total": n_headers - golden_count,
                "total_consensus_failures": total_failures,
                "consensus_failure_rate_pct": round((total_failures / n_headers) * 100.0, 2),
                "layer0_max_abs_dot_err_gate": round(l0_max_err_g, 3),
                "layer0_max_abs_dot_err_up": round(l0_max_err_u, 3),
                "layer0_max_abs_dot_err_down": round(l0_max_err_d, 3),
                "layer0_gate_sign_flips": l0_gate_flips,
                "layer0_up_sign_flips": l0_up_flips,
                "layer0_out_bit_flips": l0_out_flips,
                "headers_diverged_at_layer0": sum(1 for d in first_div if d == 0),
                "mean_first_divergence_layer": (
                    round(sum(diverged_layers) / len(diverged_layers), 2) if diverged_layers else None
                ),
                "mean_final_qwork_bit_flips_of_1024": round(sum(raw_bit_flips) / n_headers, 2),
                "max_final_qwork_bit_flips_of_1024": max(raw_bit_flips),
                "mean_pow_hamming_distance_of_256": round(sum(pow_hamming) / n_headers, 2),
                "qwork_batch_elapsed_ms": round(elapsed_ms, 2),
                "ms_per_header": round(elapsed_ms / n_headers, 2),
                "genesis_pow_hex": fmt_pow[0].hex(),
                "genesis_match": fmt_pow[0] == ref_pow[0],
            }
        )

    overflow_witness = check_fp16_adversarial_overflow(weights, tile_k=tile_k)

    return {
        "headers_tested": n_headers,
        "golden_headers": golden_count,
        "random_headers": n_headers - golden_count,
        "accumulation_tile_k": tile_k,
        "header_prep_sha256d_ms": round(prep_ms, 2),
        "reference_golden_pow_hex": [ref_pow[i].hex() for i in range(golden_count)],
        "formats": format_results,
        "adversarial_l1_overflow_witness": overflow_witness,
    }


def check_fp16_adversarial_overflow(weights: Any, tile_k: int = 16) -> dict[str, Any]:
    """Measure exact vs low-precision behavior on QWork's worst-case L1-norm row (`blk.2.down[0]`, L1=302,002).

    Also confirms whether individual weights in `qwork.bin` suffer rounding in TF32/FP16/BF16,
    separating static storage representability from dynamic dot-product accumulation failure.
    """
    layers = weights._load_qwork()
    # Check static weight representability across all 72 matrices
    total_weights = 0
    bf16_weight_diffs = 0
    tf32_weight_diffs = 0
    fp16_weight_diffs = 0
    worst_l1 = 0
    worst_loc = (0, "down", 0)
    for l_idx, (g, u, d) in enumerate(layers):
        for role, mat in (("gate", g), ("up", u), ("down", d)):
            total_weights += int(mat.size)
            f = mat.astype(np.float32)
            bf16_weight_diffs += int(np.count_nonzero(f != round_mantissa_f32_inplace(f.copy(), 7)))
            tf32_weight_diffs += int(np.count_nonzero(f != round_mantissa_f32_inplace(f.copy(), 10)))
            fp16_weight_diffs += int(np.count_nonzero(f != f.astype(np.float16).astype(np.float32)))
            row_l1 = np.sum(np.abs(mat.astype(np.int64)), axis=1)
            r_max = int(np.argmax(row_l1))
            val = int(row_l1[r_max])
            if val > worst_l1:
                worst_l1 = val
                worst_loc = (l_idx, role, r_max)

    wl, wrole, wrow = worst_loc
    role_idx = {"gate": 0, "up": 1, "down": 2}[wrole]
    row_vec = layers[wl][role_idx][wrow].astype(np.int64)
    # Adversarial input x in {-1, +1} aligned with row signs maximizes exact dot product = L1 norm
    x_adv = np.where(row_vec >= 0, 1, -1).astype(np.int64).reshape(-1, 1)
    w_row = row_vec.reshape(1, -1)

    exact_dot = int((w_row @ x_adv)[0, 0])
    fp32_dot = float((w_row.astype(np.float32) @ x_adv.astype(np.float32))[0, 0])
    tf32_dot = float(_matmul_low_precision_tiled(w_row.astype(np.float32), x_adv.astype(np.float32), "TF32", tile_k)[0, 0])
    fp16_dot = float(_matmul_low_precision_tiled(w_row.astype(np.float32), x_adv.astype(np.float32), "FP16", tile_k)[0, 0])
    bf16_dot = float(_matmul_low_precision_tiled(w_row.astype(np.float32), x_adv.astype(np.float32), "BF16", tile_k)[0, 0])

    return {
        "total_qwork_weights": total_weights,
        "static_weight_rounding_diffs": {
            "BF16": bf16_weight_diffs,
            "TF32": tf32_weight_diffs,
            "FP16": fp16_weight_diffs,
        },
        "worst_row_tensor": f"qwork.v1.blk.{wl}.{wrole}.weight",
        "worst_row_index": wrow,
        "worst_row_exact_l1_dot": exact_dot,
        "fp32_exact_margin_ratio": round((1 << 24) / exact_dot, 2),
        "fp32_result": fp32_dot,
        "fp32_error": abs(fp32_dot - exact_dot),
        "tf32_result": tf32_dot,
        "tf32_error": abs(tf32_dot - exact_dot),
        "fp16_result": "inf" if np.isinf(fp16_dot) else fp16_dot,
        "fp16_overflowed_to_inf": bool(np.isinf(fp16_dot)),
        "bf16_result": bf16_dot,
        "bf16_error": abs(bf16_dot - exact_dot),
    }


def _flip_f32_single_bit(val: np.float32, bit_pos: int) -> tuple[np.float32, str, str]:
    orig_u32 = int(np.array([val], dtype=np.float32).view(np.uint32)[0])
    pert_u32 = orig_u32 ^ (1 << bit_pos)
    pert_f32 = np.array([pert_u32], dtype=np.uint32).view(np.float32)[0]
    return pert_f32, f"0x{orig_u32:08x}", f"0x{pert_u32:08x}"


def _flip_i16_single_bit(val: np.int16, bit_pos: int) -> tuple[np.int16, str, str]:
    orig_u16 = int(np.array([val], dtype=np.int16).view(np.uint16)[0])
    pert_u16 = orig_u16 ^ (1 << bit_pos)
    pert_i16 = np.array([pert_u16], dtype=np.uint16).view(np.int16)[0]
    return pert_i16, f"0x{orig_u16:04x}", f"0x{pert_u16:04x}"


def perturb_sha256_stage_single_bit(
    weights: Any,
    stage_name: str,
    tensor_kind: str,
    elem_index: int,
    bit_pos: int,
    probes: list[tuple[str, bytes]],
    ref_digests: list[bytes],
    layer_idx: int = 0,
) -> dict[str, Any]:
    """Flip ONE IEEE-754 bit of ONE weight in a SHA-256 stage strictly in memory and verify tamper detection."""
    if stage_name not in ("pad", "schedule", "round", "feed"):
        raise ValueError(f"Unknown SHA-256 stage: {stage_name}")
    if tensor_kind not in ("coeff", "bias"):
        raise ValueError(f"Unsupported tensor_kind: {tensor_kind}")

    stage = getattr(weights, stage_name)
    orig_tuple = stage.layers[layer_idx]
    ix, pr, cf, bs, ds = orig_tuple

    target_arr = cf.copy() if tensor_kind == "coeff" else bs.copy()
    orig_val = np.float32(target_arr[elem_index])
    pert_val, orig_hex, pert_hex = _flip_f32_single_bit(orig_val, bit_pos)
    target_arr[elem_index] = pert_val

    pert_tuple = (ix, pr, target_arr, bs, ds) if tensor_kind == "coeff" else (ix, pr, cf, target_arr, ds)
    stage.layers[layer_idx] = pert_tuple

    t0 = time.perf_counter()
    broken = 0
    non_binary_exceptions = 0
    hamming_dists: list[int] = []
    probe_details: list[dict[str, Any]] = []
    try:
        for (pname, payload), ref in zip(probes, ref_digests):
            try:
                got = weights.sha256_bytes(payload)
                if got != ref:
                    broken += 1
                    hd = hamming_distance_bytes(got, ref)
                    hamming_dists.append(hd)
                    probe_details.append({"probe": pname, "status": "DIGEST_MISMATCH", "hamming_bits": hd})
                else:
                    probe_details.append({"probe": pname, "status": "UNCHANGED", "hamming_bits": 0})
            except RuntimeError as exc:
                broken += 1
                non_binary_exceptions += 1
                probe_details.append({"probe": pname, "status": "NON_BINARY_ABORT", "error": str(exc)})
    finally:
        stage.layers[layer_idx] = orig_tuple
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "circuit": "sha256",
        "stage": stage_name,
        "tensor": f"sha256.{stage_name}.layer{layer_idx}.{tensor_kind}",
        "element_index": elem_index,
        "bit_flipped": bit_pos,
        "bits_flipped_total": 1,
        "orig_value": float(orig_val),
        "perturbed_value": float(pert_val),
        "orig_f32_hex": orig_hex,
        "perturbed_f32_hex": pert_hex,
        "probes_tested": len(probes),
        "probes_broken": broken,
        "non_binary_aborts": non_binary_exceptions,
        "mean_hamming_bits_of_256": (
            round(sum(hamming_dists) / len(hamming_dists), 2) if hamming_dists else None
        ),
        "max_hamming_bits_of_256": max(hamming_dists) if hamming_dists else 0,
        "tamper_detected": broken > 0,
        "elapsed_ms": round(elapsed_ms, 2),
        "probe_details": probe_details,
    }


def find_qwork_exact_zero_boundary(
    weights: Any,
    header80: bytes,
    target_layers: tuple[int, ...] = (0, 11, 23),
) -> dict[int, dict[str, Any]]:
    """Locate an exact `dot == 0` boundary row in each target QWork layer on `header80`.

    At a `dot == 0` boundary, a literal +-1 (1-bit LSB) change to a single weight that pushes
    `dot` from `0` to `+1` flips `sgn(dot)` from `-1` to `+1`, proving 1-ULP tamper sensitivity.
    """
    h0 = weights.sha256_bytes(weights.sha256_bytes(header80[:76] + b"\x00\x00\x00\x00"))
    nonce = struct.unpack("<I", header80[76:80])[0]
    n_dim = int(weights.reader.metadata.get("qwork.n", "1024"))
    x = weights._xoshiro256ss_expand(h0, nonce, n=n_dim)
    layers = weights._load_qwork()
    found: dict[int, dict[str, Any]] = {}

    for l_idx, (g, u, d) in enumerate(layers):
        dg = g.astype(np.int32) @ x
        du = u.astype(np.int32) @ x
        ag = np.where(dg > 0, 1, -1).astype(np.int32)
        au = np.where(du > 0, 1, -1).astype(np.int32)
        a = ag * au
        dd = d.astype(np.int32) @ a

        if l_idx in target_layers:
            # Prefer `down` (direct layer output) or `gate`/`up` where an exact dot==0 row exists.
            for role, mat, dot_vec, inp_vec in (
                ("down", d, dd, a),
                ("gate", g, dg, x),
                ("up", u, du, x),
            ):
                zero_rows = np.where(dot_vec == 0)[0]
                if len(zero_rows) == 0:
                    continue
                row = int(zero_rows[0])
                # Choose column c where flipping bit 0 (val ^ 1) moves dot from 0 -> +1:
                # If val is even, val ^ 1 = val + 1 (delta_w = +1), need inp_vec[c] == +1.
                # If val is odd,  val ^ 1 = val - 1 (delta_w = -1), need inp_vec[c] == -1.
                row_vals = mat[row]
                chosen_col = -1
                for col in range(len(row_vals)):
                    w_i16 = int(row_vals[col])
                    w_u16 = w_i16 & 0xFFFF
                    pert_u16 = w_u16 ^ 1
                    pert_i16 = pert_u16 - 0x10000 if pert_u16 >= 0x8000 else pert_u16
                    delta_dot = (pert_i16 - w_i16) * int(inp_vec[col])
                    if delta_dot == 1:
                        chosen_col = col
                        break
                if chosen_col >= 0:
                    found[l_idx] = {
                        "layer": l_idx,
                        "role": role,
                        "row": row,
                        "col": chosen_col,
                        "orig_dot": 0,
                        "expected_perturbed_dot": 1,
                    }
                    break
        x = np.where(dd > 0, 1, -1).astype(np.int32)

    return found


def precompute_qwork_int32_reference(
    weights: Any,
    named_headers: list[tuple[str, bytes]],
) -> dict[str, Any]:
    """Precompute canonical INT32 QWork + weight-resident SHA-256 outputs for a batch of headers."""
    headers = [h for _, h in named_headers]
    h0_list, _nonces, x0 = prepare_header_batch(weights, headers)
    layers = weights._load_qwork()
    x = x0.astype(np.int32)
    for g, u, d in layers:
        ag = np.where((g.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
        au = np.where((u.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
        x = np.where((d.astype(np.int32) @ (ag * au)) > 0, 1, -1).astype(np.int32)
    bits = x > 0
    pows: list[bytes] = []
    for i in range(len(headers)):
        folded = _pack_and_fold_qwork_bits(bits[:, i])
        xored = bytes(folded[j] ^ h0_list[i][j] for j in range(32))
        pows.append(weights.sha256_bytes(xored))
    return {"h0_list": h0_list, "x0": x0, "ref_bits": bits, "ref_pows": pows}


def perturb_qwork_layer_single_bit(
    weights: Any,
    layer_idx: int,
    role: str,
    row: int,
    col: int,
    bit_pos: int,
    named_headers: list[tuple[str, bytes]],
    mode_label: str,
    precomputed_ref: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Flip ONE bit of ONE INT16 QWork weight strictly in memory and measure consensus divergence."""
    role_idx = {"gate": 0, "up": 1, "down": 2}[role]
    layers = weights._load_qwork()
    orig_layer = layers[layer_idx]
    orig_mat = orig_layer[role_idx]

    ref_cache = (
        precomputed_ref
        if precomputed_ref is not None
        else precompute_qwork_int32_reference(weights, named_headers)
    )
    h0_list = ref_cache["h0_list"]
    x0 = ref_cache["x0"]
    ref_bits = ref_cache["ref_bits"]
    ref_pows = ref_cache["ref_pows"]
    n_headers = len(named_headers)

    def _eval_batch_int32(active_layers) -> tuple[np.ndarray, list[bytes]]:
        x = x0.astype(np.int32)
        for g, u, d in active_layers:
            ag = np.where((g.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
            au = np.where((u.astype(np.int32) @ x) > 0, 1, -1).astype(np.int32)
            x = np.where((d.astype(np.int32) @ (ag * au)) > 0, 1, -1).astype(np.int32)
        bits = x > 0
        pows = []
        for i in range(n_headers):
            folded = _pack_and_fold_qwork_bits(bits[:, i])
            xored = bytes(folded[j] ^ h0_list[i][j] for j in range(32))
            pows.append(weights.sha256_bytes(xored))
        return bits, pows

    # Copy ONLY the single target matrix into RAM and flip ONE bit
    pert_mat = np.array(orig_mat, dtype=np.int16, copy=True)
    orig_val = np.int16(pert_mat[row, col])
    pert_val, orig_hex, pert_hex = _flip_i16_single_bit(orig_val, bit_pos)
    pert_mat[row, col] = pert_val

    pert_layer_list = list(orig_layer)
    pert_layer_list[role_idx] = pert_mat
    layers[layer_idx] = tuple(pert_layer_list)  # type: ignore[assignment]

    t0 = time.perf_counter()
    try:
        pert_bits, pert_pows = _eval_batch_int32(layers)
    finally:
        layers[layer_idx] = orig_layer
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    broken = 0
    qwork_bit_flips: list[int] = []
    pow_hammings: list[int] = []
    broken_qflips: list[int] = []
    broken_hammings: list[int] = []
    header_results: list[dict[str, Any]] = []
    for idx, (hname, _hdr) in enumerate(named_headers):
        q_flips = int(np.count_nonzero(pert_bits[:, idx] != ref_bits[:, idx]))
        p_hd = hamming_distance_bytes(pert_pows[idx], ref_pows[idx])
        changed = pert_pows[idx] != ref_pows[idx]
        if changed:
            broken += 1
            broken_qflips.append(q_flips)
            broken_hammings.append(p_hd)
        qwork_bit_flips.append(q_flips)
        pow_hammings.append(p_hd)
        header_results.append(
            {
                "header": hname,
                "qwork_bit_flips_of_1024": q_flips,
                "pow_hamming_bits_of_256": p_hd,
                "tamper_detected": changed,
                "perturbed_pow_hex": pert_pows[idx].hex(),
            }
        )

    total_qwork_bits = sum(g.size + u.size + d.size for g, u, d in layers) * 16
    return {
        "circuit": "qwork_v1",
        "mode": mode_label,
        "layer": layer_idx,
        "role": role,
        "tensor": f"qwork.v1.blk.{layer_idx}.{role}.weight",
        "coord": [row, col],
        "bit_flipped": bit_pos,
        "bits_flipped_total": 1,
        "total_qwork_weight_bits": total_qwork_bits,
        "orig_int16": int(orig_val),
        "perturbed_int16": int(pert_val),
        "int16_delta": int(pert_val) - int(orig_val),
        "orig_u16_hex": orig_hex,
        "perturbed_u16_hex": pert_hex,
        "headers_tested": n_headers,
        "headers_broken": broken,
        "mean_qwork_bit_flips_of_1024": round(sum(qwork_bit_flips) / n_headers, 2),
        "mean_qwork_bit_flips_on_broken_of_1024": (
            round(sum(broken_qflips) / len(broken_qflips), 2) if broken_qflips else 0.0
        ),
        "mean_pow_hamming_bits_of_256": round(sum(pow_hammings) / n_headers, 2),
        "mean_pow_hamming_on_broken_of_256": (
            round(sum(broken_hammings) / len(broken_hammings), 2) if broken_hammings else 0.0
        ),
        "tamper_detected": broken > 0,
        "elapsed_ms": round(elapsed_ms, 2),
        "header_results": header_results,
    }
