#!/usr/bin/env python3
"""Bit-Exact Multi-Backend GPU Kernel Math Simulator & Conformance Verifier.

Pure-NumPy (+ stdlib) verification suite that directly consumes
`model-qwencoin-circuits.safetensors` and proves 100% bit-exact parity across:
  1. Safetensors structural layout (72 contiguous 64-byte-aligned INT16 QWork
     matrices at `data_offset=23872`, exact weight & row-L1 norm bounds).
  2. Exhaustive INT16-packed-in-u32 unpacking (all 65,536 INT16 values + live
     safetensors bytes) matching `qwork_webgpu.wgsl`.
  3. Exact 32-bit-only `U64{lo, hi}` emulation of SplitMix64 + xoshiro256**
     (`qwork_expand`) and `u32` fold + `bswap32` + SHA-256 matching WGSL 1.0.
  4. Tiled GEMM reduction simulators for all 4 GPU backends:
       - `ref_exact_i32`              (canonical exact int32 reference)
       - `wgsl_u32_packed_tiled_i32`  (WebGPU u32-packed INT16, TILE_K=64, i32)
       - `hip_cuda_tiled_i32`         (HIP/CUDA tiled INT32, TILE_K=64)
       - `ieee_f32_tiled_forward`     (CUDA/HIP/Triton IEEE FP32, BLOCK_K=64)
       - `ieee_f32_splitk_tree`       (order-invariance proof, BLOCK_K=128 tree)
  5. All 3 canonical golden QWork/1 vectors (`genesis`, `receipt_a1b2c3d4`,
     `receipt_deadbeef`) + 10 deterministic random 80-byte headers + 16-nonce
     contiguous mining batch.
  6. Negative / boundary proofs showing why strict `v > 0` (`0 -> -1`) and
     `allow_tf32=False` / `input_precision="ieee"` (no TF32/BF16) are mandatory.
  7. Optional live GPU cross-check (`--hip-exe <compiled_hip_binary>`).
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import mmap
import re
import struct
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

QWORK_LAYERS = 24
QWORK_N = 1024
QWORK_M = 3584
QWORK_MAT_ELEMS = QWORK_M * QWORK_N
QWORK_TOTAL_ELEMS = QWORK_LAYERS * 3 * QWORK_MAT_ELEMS
QWORK_TOTAL_BYTES = QWORK_TOTAL_ELEMS * 2

_M32 = 0xFFFFFFFF
_M64 = 0xFFFFFFFFFFFFFFFF

GENESIS_HDR80 = bytes([
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    168,128,224,112,190,31,67,161,171,219,0,54,219,41,228,197,141,227,232,100,
    108,151,137,10,184,130,25,156,249,155,220,35,96,73,245,106,255,255,0,32,6,0,0,0,
])
V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
V3_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")

GOLDEN_VECTORS: list[tuple[str, bytes, str]] = [
    ("genesis", GENESIS_HDR80, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"),
    ("receipt_a1b2c3d4", V2_HDR80, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"),
    ("receipt_deadbeef", V3_HDR80, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"),
]

SHA256_K = [
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
]


# -----------------------------------------------------------------------------
# Reference 64-bit SplitMix64 & Header Helpers
# -----------------------------------------------------------------------------
def rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & _M64


def mix64(z: int) -> int:
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return z ^ (z >> 31)


def make_random_header(index: int) -> bytes:
    """Deterministic 80-byte header matching `qwork_rocm_hip.hip`, `qwork_cuda.cu`, `qwork_triton.py`."""
    out = bytearray(80)
    seed = (0x51574F524B313030 + index) & _M64
    for w in range(10):
        seed = (seed + 0x9E3779B97F4A7C15) & _M64
        z = mix64(seed)
        out[w * 8 : (w + 1) * 8] = struct.pack("<Q", z)
    return bytes(out)


def header80_to_h0_nonce(hdr80: bytes) -> tuple[bytes, int]:
    h0 = hashlib.sha256(hashlib.sha256(hdr80[:76] + b"\x00\x00\x00\x00").digest()).digest()
    nonce = struct.unpack("<I", hdr80[76:80])[0]
    return h0, nonce


def qwork_expand_ref64(h0: bytes, nonce: int) -> np.ndarray:
    w0, w1, w2, w3 = struct.unpack("<4Q", h0)
    n32 = nonce & _M32
    a = w0 ^ ((n32 << 32) | n32)
    s0 = mix64(a)
    s1 = mix64((w1 + a) & _M64)
    s2 = mix64(w2 ^ rotl64(a, 21))
    s3 = mix64((w3 + rotl64(a, 42)) & _M64)
    if not (s0 | s1 | s2 | s3):
        s0 = 1
    x = np.empty(QWORK_N, dtype=np.int32)
    for word in range(16):
        r = (rotl64((s1 * 5) & _M64, 7) * 9) & _M64
        t = (s1 << 17) & _M64
        s2 ^= s0
        s3 ^= s1
        s1 ^= s2
        s0 ^= s3
        s2 ^= t
        s3 = rotl64(s3, 45)
        base = word * 64
        for bit in range(64):
            x[base + bit] = 1 if ((r >> bit) & 1) else -1
    return x


# -----------------------------------------------------------------------------
# Exact WGSL 1.0 Simulation (Pure 32-Bit u32/i32 Operations!)
# -----------------------------------------------------------------------------
def wgsl_u64_add(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    lo = (a[0] + b[0]) & _M32
    carry = 1 if lo < a[0] else 0
    hi = (a[1] + b[1] + carry) & _M32
    return (lo, hi)


def wgsl_u64_xor(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    return ((a[0] ^ b[0]) & _M32, (a[1] ^ b[1]) & _M32)


def wgsl_u64_shl(a: tuple[int, int], k: int) -> tuple[int, int]:
    if k == 0:
        return a
    if k < 32:
        return ((a[0] << k) & _M32, (((a[1] << k) & _M32) | (a[0] >> (32 - k))) & _M32)
    if k == 32:
        return (0, a[0] & _M32)
    return (0, (a[0] << (k - 32)) & _M32)


def wgsl_u64_shr(a: tuple[int, int], k: int) -> tuple[int, int]:
    if k == 0:
        return a
    if k < 32:
        return (((a[0] >> k) | ((a[1] << (32 - k)) & _M32)) & _M32, (a[1] >> k) & _M32)
    if k == 32:
        return (a[1] & _M32, 0)
    return ((a[1] >> (k - 32)) & _M32, 0)


def wgsl_u64_rotl(a: tuple[int, int], k: int) -> tuple[int, int]:
    if k == 0:
        return a
    if k < 32:
        rk = 32 - k
        return (
            (((a[0] << k) & _M32) | (a[1] >> rk)) & _M32,
            (((a[1] << k) & _M32) | (a[0] >> rk)) & _M32,
        )
    if k == 32:
        return (a[1] & _M32, a[0] & _M32)
    lk = k - 32
    rk = 64 - k
    return (
        (((a[1] << lk) & _M32) | (a[0] >> rk)) & _M32,
        (((a[0] << lk) & _M32) | (a[1] >> rk)) & _M32,
    )


def wgsl_u64_mul(a: tuple[int, int], b: tuple[int, int]) -> tuple[int, int]:
    a0 = a[0] & 0xFFFF
    a1 = a[0] >> 16
    b0 = b[0] & 0xFFFF
    b1 = b[0] >> 16

    p00 = (a0 * b0) & _M32
    p01 = (a0 * b1) & _M32
    p10 = (a1 * b0) & _M32
    p11 = (a1 * b1) & _M32

    mid = ((p00 >> 16) + (p01 & 0xFFFF) + (p10 & 0xFFFF)) & _M32
    lo = ((p00 & 0xFFFF) | ((mid & 0xFFFF) << 16)) & _M32
    carry_hi = (p11 + (p01 >> 16) + (p10 >> 16) + (mid >> 16)) & _M32
    assert p11 + (p01 >> 16) + (p10 >> 16) + (mid >> 16) <= _M32, "Unexpected carry_hi overflow!"
    hi = (carry_hi + ((a[0] * b[1]) & _M32) + ((a[1] * b[0]) & _M32)) & _M32
    return (lo, hi)


def wgsl_mix64(z_in: tuple[int, int]) -> tuple[int, int]:
    z = wgsl_u64_mul(wgsl_u64_xor(z_in, wgsl_u64_shr(z_in, 30)), (0x1CE4E5B9, 0xBF58476D))
    z = wgsl_u64_mul(wgsl_u64_xor(z, wgsl_u64_shr(z, 27)), (0x133111EB, 0x94D049BB))
    return wgsl_u64_xor(z, wgsl_u64_shr(z, 31))


def wgsl_expand_u32(h0: bytes, nonce: int) -> np.ndarray:
    """Line-for-line mirror of `qwork_expand` in `qwork_webgpu.wgsl`."""
    h = struct.unpack("<8I", h0)
    w0, w1, w2, w3 = (h[0], h[1]), (h[2], h[3]), (h[4], h[5]), (h[6], h[7])
    n32 = nonce & _M32
    a = wgsl_u64_xor(w0, (n32, n32))
    s0 = wgsl_mix64(a)
    s1 = wgsl_mix64(wgsl_u64_add(w1, a))
    s2 = wgsl_mix64(wgsl_u64_xor(w2, wgsl_u64_rotl(a, 21)))
    s3 = wgsl_mix64(wgsl_u64_add(w3, wgsl_u64_rotl(a, 42)))
    if (s0[0] | s0[1] | s1[0] | s1[1] | s2[0] | s2[1] | s3[0] | s3[1]) == 0:
        s0 = (1, 0)
    x = np.empty(QWORK_N, dtype=np.int32)
    for word in range(16):
        r = wgsl_u64_mul(wgsl_u64_rotl(wgsl_u64_mul(s1, (5, 0)), 7), (9, 0))
        t = wgsl_u64_shl(s1, 17)
        s2 = wgsl_u64_xor(s2, s0)
        s3 = wgsl_u64_xor(s3, s1)
        s1 = wgsl_u64_xor(s1, s2)
        s0 = wgsl_u64_xor(s0, s3)
        s2 = wgsl_u64_xor(s2, t)
        s3 = wgsl_u64_rotl(s3, 45)
        base = word * 64
        for bit in range(32):
            x[base + bit] = 1 if ((r[0] >> bit) & 1) else -1
            x[base + 32 + bit] = 1 if ((r[1] >> bit) & 1) else -1
    return x


def wgsl_unpack_u32_to_i16_pair_np(packed_u32: np.ndarray) -> np.ndarray:
    """Exact NumPy simulation of WGSL `extractBits(bitcast<i32>(packed), 0/16, 16)` via shifts.

    Input shape `(..., K_u32)` uint32 -> Output shape `(..., K_u32 * 2)` int32.
    """
    # Arithmetic right shift on int32 is exact WGSL `extractBits(..., 16)` / `>> 16u`
    p_u32 = packed_u32.astype(np.uint32, copy=False)
    lo = (p_u32 << np.uint32(16)).view(np.int32) >> np.int32(16)
    hi = p_u32.view(np.int32) >> np.int32(16)
    out = np.empty(p_u32.shape[:-1] + (p_u32.shape[-1] * 2,), dtype=np.int32)
    out[..., 0::2] = lo
    out[..., 1::2] = hi
    return out


def wgsl_rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32


def wgsl_bswap32(x: int) -> int:
    return (
        ((x & 0x000000FF) << 24)
        | ((x & 0x0000FF00) << 8)
        | ((x & 0x00FF0000) >> 8)
        | ((x & 0xFF000000) >> 24)
    ) & _M32


def wgsl_fold_sha256_u32(x_final: np.ndarray, h0: bytes) -> bytes:
    """Line-for-line mirror of `qwork_fold_sha256` in `qwork_webgpu.wgsl`."""
    h0_words = struct.unpack("<8I", h0)

    def pack32_le(base: int) -> int:
        acc = 0
        for bit in range(32):
            if int(x_final[base + bit]) > 0:
                acc |= 1 << bit
        return acc

    w = [0] * 64
    for i in range(8):
        f = (
            pack32_le(i * 32)
            ^ pack32_le(256 + i * 32)
            ^ pack32_le(512 + i * 32)
            ^ pack32_le(768 + i * 32)
        )
        w[i] = wgsl_bswap32((f ^ h0_words[i]) & _M32)
    w[8] = 0x80000000
    w[15] = 256
    for i in range(16, 64):
        s0 = wgsl_rotr32(w[i - 15], 7) ^ wgsl_rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = wgsl_rotr32(w[i - 2], 17) ^ wgsl_rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & _M32

    a, bv, c, d = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
    e, f, g, h = 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    for i in range(64):
        S1 = wgsl_rotr32(e, 6) ^ wgsl_rotr32(e, 11) ^ wgsl_rotr32(e, 25)
        ch = (e & f) ^ ((~e & _M32) & g)
        t1 = (h + S1 + ch + SHA256_K[i] + w[i]) & _M32
        S0 = wgsl_rotr32(a, 2) ^ wgsl_rotr32(a, 13) ^ wgsl_rotr32(a, 22)
        maj = (a & bv) ^ (a & c) ^ (bv & c)
        t2 = (S0 + maj) & _M32
        h, g, f, e = g, f, e, (d + t1) & _M32
        d, c, bv, a = c, bv, a, (t1 + t2) & _M32

    out_words = [
        wgsl_bswap32((0x6A09E667 + a) & _M32),
        wgsl_bswap32((0xBB67AE85 + bv) & _M32),
        wgsl_bswap32((0x3C6EF372 + c) & _M32),
        wgsl_bswap32((0xA54FF53A + d) & _M32),
        wgsl_bswap32((0x510E527F + e) & _M32),
        wgsl_bswap32((0x9B05688C + f) & _M32),
        wgsl_bswap32((0x1F83D9AB + g) & _M32),
        wgsl_bswap32((0x5BE0CD19 + h) & _M32),
    ]
    # Matches reading WebGPU `out_digest` buffer as `new Uint8Array(buf)` on LE host
    return struct.pack("<8I", *out_words)


def fold_and_sha256_ref(x_batch: np.ndarray, h0_list: list[bytes]) -> list[bytes]:
    B = x_batch.shape[0]
    bits = (x_batch > 0).astype(np.uint8)
    packed = np.packbits(bits, axis=1, bitorder="little")
    folded = np.bitwise_xor.reduce(packed.reshape(B, 4, 32), axis=1)
    out: list[bytes] = []
    for b in range(B):
        fb = bytes(folded[b].tolist())
        h0 = h0_list[b]
        xored = bytes(fb[i] ^ h0[i] for i in range(32))
        out.append(hashlib.sha256(xored).digest())
    return out


# -----------------------------------------------------------------------------
# Precision Truncation Simulators (For Negative Exactness Proofs)
# -----------------------------------------------------------------------------
def round_to_tf32(arr_f32: np.ndarray) -> np.ndarray:
    """Truncate FP32 mantissa from 23 bits to TF32's 10 bits (RNE approximation)."""
    u = arr_f32.astype(np.float32).view(np.uint32)
    # Round-to-nearest-even at bit 13 (TF32 keeps top 10 mantissa bits)
    round_bias = np.uint32(0x00000FFF) + ((u >> np.uint32(13)) & np.uint32(1))
    u_tf32 = (u + round_bias) & np.uint32(0xFFFFE000)
    return u_tf32.view(np.float32)


def round_to_bf16(arr_f32: np.ndarray) -> np.ndarray:
    """Truncate FP32 mantissa from 23 bits to BF16's 7 bits (RNE)."""
    u = arr_f32.astype(np.float32).view(np.uint32)
    round_bias = np.uint32(0x00007FFF) + ((u >> np.uint32(16)) & np.uint32(1))
    u_bf16 = (u + round_bias) & np.uint32(0xFFFF0000)
    return u_bf16.view(np.float32)


# -----------------------------------------------------------------------------
# Direct Safetensors Loader + Structural Audit
# -----------------------------------------------------------------------------
def load_and_audit_safetensors(shard_path: Path) -> tuple[dict[str, Any], list[tuple[np.ndarray, np.ndarray, np.ndarray]], list[tuple[np.ndarray, np.ndarray, np.ndarray]]]:
    with shard_path.open("rb") as f:
        hdr_len = struct.unpack("<Q", f.read(8))[0]
        header = json.loads(f.read(hdr_len).decode("utf-8"))
    data_offset = 8 + hdr_len
    assert data_offset % 64 == 0, f"data_offset={data_offset} is not 64-byte aligned!"

    cursor = 0
    for layer in range(QWORK_LAYERS):
        for role, shape in (("gate", [QWORK_M, QWORK_N]), ("up", [QWORK_M, QWORK_N]), ("down", [QWORK_N, QWORK_M])):
            name = f"qwork.v1.blk.{layer}.{role}.weight"
            info = header[name]
            assert info["dtype"] == "I16", f"{name} dtype != I16"
            assert info["shape"] == shape, f"{name} shape mismatch"
            s, e = info["data_offsets"]
            assert s == cursor, f"{name} non-contiguous offset {s} != {cursor}"
            assert (data_offset + s) % 64 == 0, f"{name} not 64-byte aligned"
            assert e - s == QWORK_MAT_ELEMS * 2
            cursor = e
    assert cursor == QWORK_TOTAL_BYTES

    # Read raw bytes once, expose BOTH `<i2` views and `<u4` packed-pair views directly!
    with shard_path.open("rb") as f:
        mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
        try:
            raw_bytes = mm[data_offset : data_offset + QWORK_TOTAL_BYTES]
        finally:
            mm.close()

    all_i16 = np.frombuffer(raw_bytes, dtype="<i2").reshape(QWORK_LAYERS, 3, QWORK_MAT_ELEMS)
    all_u32 = np.frombuffer(raw_bytes, dtype="<u4").reshape(QWORK_LAYERS, 3, QWORK_MAT_ELEMS // 2)

    layers_i16: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
    layers_u32: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
    max_abs_w = 0
    max_row_l1 = 0
    for l in range(QWORK_LAYERS):
        g16 = all_i16[l, 0].reshape(QWORK_M, QWORK_N)
        u16 = all_i16[l, 1].reshape(QWORK_M, QWORK_N)
        d16 = all_i16[l, 2].reshape(QWORK_N, QWORK_M)
        layers_i16.append((g16, u16, d16))
        layers_u32.append((
            all_u32[l, 0].reshape(QWORK_M, QWORK_N // 2),
            all_u32[l, 1].reshape(QWORK_M, QWORK_N // 2),
            all_u32[l, 2].reshape(QWORK_N, QWORK_M // 2),
        ))
        for mat in (g16, u16, d16):
            mw = int(np.max(np.abs(mat.astype(np.int32))))
            if mw > max_abs_w:
                max_abs_w = mw
            ml1 = int(np.max(np.sum(np.abs(mat.astype(np.int32)), axis=1)))
            if ml1 > max_row_l1:
                max_row_l1 = ml1

    assert max_abs_w == 2096, f"Expected max(|w|)=2096, got {max_abs_w}"
    assert max_row_l1 == 302002, f"Expected max(|dot|)=302002, got {max_row_l1}"
    assert max_row_l1 < (1 << 24), "FP32 exactness bound violated!"

    audit = {
        "data_offset": data_offset,
        "qwork_tensors": QWORK_LAYERS * 3,
        "contiguous_bytes": QWORK_TOTAL_BYTES,
        "all_64b_aligned": True,
        "max_abs_weight": max_abs_w,
        "max_row_l1_norm": max_row_l1,
        "fp32_headroom_ratio": round((1 << 24) / max_row_l1, 2),
    }
    return audit, layers_i16, layers_u32


# -----------------------------------------------------------------------------
# Unit Proofs: WGSL u32->i16 Unpack & 32-Bit U64 Emulation
# -----------------------------------------------------------------------------
def test_wgsl_unpack_exhaustive(layers_i16: list[Any], layers_u32: list[Any]) -> None:
    # 1. Exhaustive test over ALL 65,536 int16 values in both lo and hi positions
    all_vals = np.arange(-32768, 32768, dtype="<i2")
    rev_vals = all_vals[::-1].copy()
    interleaved = np.empty(65536 * 2, dtype="<i2")
    interleaved[0::2] = all_vals
    interleaved[1::2] = rev_vals
    packed = interleaved.view("<u4")
    unpacked = wgsl_unpack_u32_to_i16_pair_np(packed)
    assert np.array_equal(unpacked, interleaved.astype(np.int32)), "Exhaustive INT16-in-u32 unpack mismatch!"

    # 2. Verify live safetensors packed u32 unpacks identically to INT16 on layers 0, 12, 23
    for l in (0, 12, 23):
        for role_idx in range(3):
            got = wgsl_unpack_u32_to_i16_pair_np(layers_u32[l][role_idx])
            want = layers_i16[l][role_idx].astype(np.int32)
            assert np.array_equal(got, want), f"Safetensors u32 unpack mismatch at layer {l} role {role_idx}"


def test_wgsl_u64_emulation(h0_list: list[bytes], nonces: list[int]) -> None:
    # 1. Edge cases + 500 deterministic random 64-bit pairs for mul, add, xor, shl, shr, rotl, mix64
    edges = [
        0, 1, 2, 5, 9, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF,
        0x100000000, 0xFFFFFFFF00000000, 0xFFFFFFFFFFFFFFFF,
        0xBF58476D1CE4E5B9, 0x94D049BB133111EB, 0x9E3779B97F4A7C15,
    ]
    seed = 0x123456789ABCDEF0
    vals = list(edges)
    for _ in range(500):
        seed = (seed + 0x9E3779B97F4A7C15) & _M64
        vals.append(mix64(seed))

    def to_pair(v: int) -> tuple[int, int]:
        return (v & _M32, (v >> 32) & _M32)

    def from_pair(p: tuple[int, int]) -> int:
        return (p[0] & _M32) | ((p[1] & _M32) << 32)

    for i in range(len(vals)):
        a = vals[i]
        b = vals[(i * 7 + 3) % len(vals)]
        pa, pb = to_pair(a), to_pair(b)
        assert from_pair(wgsl_u64_add(pa, pb)) == ((a + b) & _M64)
        assert from_pair(wgsl_u64_xor(pa, pb)) == (a ^ b)
        assert from_pair(wgsl_u64_mul(pa, pb)) == ((a * b) & _M64)
        assert from_pair(wgsl_mix64(pa)) == mix64(a)
        for k in (0, 1, 7, 17, 21, 27, 30, 31, 32, 42, 45, 63):
            assert from_pair(wgsl_u64_shl(pa, k)) == ((a << k) & _M64)
            assert from_pair(wgsl_u64_shr(pa, k)) == (a >> k)
            if k > 0:
                assert from_pair(wgsl_u64_rotl(pa, k)) == rotl64(a, k)

    # 2. Full `qwork_expand` parity on all test headers + all-zero seed
    for h0, nonce in list(zip(h0_list, nonces)) + [(b"\x00" * 32, 0), (b"\xff" * 32, 0xFFFFFFFF)]:
        ref_x = qwork_expand_ref64(h0, nonce)
        wgsl_x = wgsl_expand_u32(h0, nonce)
        assert np.array_equal(ref_x, wgsl_x), "WGSL U64 qwork_expand mismatch!"


# -----------------------------------------------------------------------------
# Multi-Backend Tiled GEMM Simulators
# -----------------------------------------------------------------------------
def run_ref_exact_i32(
    layers_i16: list[tuple[np.ndarray, np.ndarray, np.ndarray]],
    x0: np.ndarray,
    h0_list: list[bytes],
    *,
    strict_gt: bool = True,
) -> tuple[list[bytes], int, int]:
    """Reference exact INT32 pass; returns (digests, exact_zero_count, max_abs_dot)."""
    x = x0.astype(np.int32).copy()  # (B, 1024)
    zero_hits = 0
    max_abs_dot = 0
    for g, u, d in layers_i16:
        # Exact int64 matmul -> exact int32 check (matches int32 accumulation identically)
        yg = (x.astype(np.int64) @ g.astype(np.int64).T).astype(np.int32)
        yu = (x.astype(np.int64) @ u.astype(np.int64).T).astype(np.int32)
        zero_hits += int(np.count_nonzero(yg == 0)) + int(np.count_nonzero(yu == 0))
        max_abs_dot = max(max_abs_dot, int(np.max(np.abs(yg))), int(np.max(np.abs(yu))))
        if strict_gt:
            a = np.where((yg > 0) == (yu > 0), 1, -1).astype(np.int32)
        else:
            a = np.where((yg >= 0) == (yu >= 0), 1, -1).astype(np.int32)

        yd = (a.astype(np.int64) @ d.astype(np.int64).T).astype(np.int32)
        zero_hits += int(np.count_nonzero(yd == 0))
        max_abs_dot = max(max_abs_dot, int(np.max(np.abs(yd))))
        if strict_gt:
            x = np.where(yd > 0, 1, -1).astype(np.int32)
        else:
            x = np.where(yd >= 0, 1, -1).astype(np.int32)
    return fold_and_sha256_ref(x, h0_list), zero_hits, max_abs_dot


def run_wgsl_u32_tiled_i32(
    layers_u32: list[tuple[np.ndarray, np.ndarray, np.ndarray]],
    h0_list: list[bytes],
    nonces: list[int],
    tile_k: int = 64,
) -> list[bytes]:
    """Exact simulator of `qwork_webgpu.wgsl`:
      - WGSL U64(lo,hi) expansion
      - Direct u32-packed INT16 unpacking per K-tile (`tile_k=64` = 32 u32 words)
      - Exact i32 tile accumulation (matching workgroup tile order)
      - Strict `> 0` fused gate+up & down
      - WGSL u32 bit-pack + 4-way XOR fold + bswap32 + u32 SHA-256
    """
    B = len(nonces)
    x = np.stack([wgsl_expand_u32(h0_list[b], nonces[b]) for b in range(B)], axis=0)  # (B, 1024) int32
    tile_k_u32 = tile_k // 2

    for g_u32, u_u32, d_u32 in layers_u32:
        acc_g = np.zeros((B, QWORK_M), dtype=np.int32)
        acc_u = np.zeros((B, QWORK_M), dtype=np.int32)
        for k0 in range(0, QWORK_N, tile_k):
            ku = k0 // 2
            g_tile = wgsl_unpack_u32_to_i16_pair_np(g_u32[:, ku : ku + tile_k_u32])  # (3584, 64) int32
            u_tile = wgsl_unpack_u32_to_i16_pair_np(u_u32[:, ku : ku + tile_k_u32])  # (3584, 64) int32
            x_tile = x[:, k0 : k0 + tile_k]  # (B, 64) int32
            # Exact int32 accumulation tile-by-tile
            acc_g = (acc_g + (x_tile @ g_tile.T)).astype(np.int32)
            acc_u = (acc_u + (x_tile @ u_tile.T)).astype(np.int32)
        a = np.where((acc_g > 0) == (acc_u > 0), 1, -1).astype(np.int32)

        acc_d = np.zeros((B, QWORK_N), dtype=np.int32)
        for k0 in range(0, QWORK_M, tile_k):
            ku = k0 // 2
            d_tile = wgsl_unpack_u32_to_i16_pair_np(d_u32[:, ku : ku + tile_k_u32])  # (1024, 64) int32
            a_tile = a[:, k0 : k0 + tile_k]
            acc_d = (acc_d + (a_tile @ d_tile.T)).astype(np.int32)
        x = np.where(acc_d > 0, 1, -1).astype(np.int32)

    return [wgsl_fold_sha256_u32(x[b], h0_list[b]) for b in range(B)]


def run_hip_cuda_tiled_i32(
    layers_i16: list[tuple[np.ndarray, np.ndarray, np.ndarray]],
    x0: np.ndarray,
    h0_list: list[bytes],
    tile_k: int = 64,
) -> list[bytes]:
    """Exact simulator of `qwork_rocm_hip.hip` & `qwork_cuda.cu` tiled INT32 kernels (`TILE_K=64`)."""
    B = x0.shape[0]
    x = x0.astype(np.int8).copy()
    for g, u, d in layers_i16:
        acc_g = np.zeros((B, QWORK_M), dtype=np.int32)
        acc_u = np.zeros((B, QWORK_M), dtype=np.int32)
        for k0 in range(0, QWORK_N, tile_k):
            xt = x[:, k0 : k0 + tile_k].astype(np.int32)
            acc_g = (acc_g + xt @ g[:, k0 : k0 + tile_k].astype(np.int32).T).astype(np.int32)
            acc_u = (acc_u + xt @ u[:, k0 : k0 + tile_k].astype(np.int32).T).astype(np.int32)
        a = np.where((acc_g > 0) == (acc_u > 0), 1, -1).astype(np.int8)

        acc_d = np.zeros((B, QWORK_N), dtype=np.int32)
        for k0 in range(0, QWORK_M, tile_k):
            at = a[:, k0 : k0 + tile_k].astype(np.int32)
            acc_d = (acc_d + at @ d[:, k0 : k0 + tile_k].astype(np.int32).T).astype(np.int32)
        x = np.where(acc_d > 0, 1, -1).astype(np.int8)
    return fold_and_sha256_ref(x, h0_list)


def run_ieee_f32_tiled(
    layers_i16: list[tuple[np.ndarray, np.ndarray, np.ndarray]],
    x0: np.ndarray,
    h0_list: list[bytes],
    *,
    tile_k: int = 64,
    splitk_tree: bool = False,
    precision_bug: str = "",
) -> list[bytes]:
    """Exact simulator of CUDA/HIP/Triton strict IEEE-754 FP32 (`input_precision='ieee'`, `allow_tf32=False`).

    Optionally runs split-K pairwise tree reduction (proving order-invariance) or injects
    `tf32` / `bf16` rounding to prove why lower precisions break QWork/1 consensus.
    """
    B = x0.shape[0]
    x = x0.astype(np.float32).copy()

    def quant(arr: np.ndarray) -> np.ndarray:
        if precision_bug == "tf32":
            return round_to_tf32(arr)
        if precision_bug == "bf16":
            return round_to_bf16(arr)
        return arr

    def tiled_matmul_f32(act: np.ndarray, w: np.ndarray, K: int) -> np.ndarray:
        partials: list[np.ndarray] = []
        if not splitk_tree:
            acc = np.zeros((B, w.shape[0]), dtype=np.float32)
            for k0 in range(0, K, tile_k):
                at = quant(act[:, k0 : k0 + tile_k])
                wt = quant(w[:, k0 : k0 + tile_k].astype(np.float32))
                tile_p = (at @ wt.T).astype(np.float32)
                acc = quant(acc + tile_p).astype(np.float32)
            return acc
        # Reverse-order split-K tree reduction: proves exact associativity in [-302002, +302002]
        for k0 in range(K - tile_k, -1, -tile_k):
            at = quant(act[:, k0 : k0 + tile_k])
            wt = quant(w[:, k0 : k0 + tile_k].astype(np.float32))
            partials.append((at @ wt.T).astype(np.float32))
        while len(partials) > 1:
            nxt: list[np.ndarray] = []
            for i in range(0, len(partials), 2):
                if i + 1 < len(partials):
                    nxt.append(quant(partials[i] + partials[i + 1]).astype(np.float32))
                else:
                    nxt.append(partials[i])
            partials = nxt
        return partials[0]

    for g, u, d in layers_i16:
        yg = tiled_matmul_f32(x, g, QWORK_N)
        yu = tiled_matmul_f32(x, u, QWORK_N)
        a = np.where((yg > 0.0) == (yu > 0.0), 1.0, -1.0).astype(np.float32)
        yd = tiled_matmul_f32(a, d, QWORK_M)
        x = np.where(yd > 0.0, 1.0, -1.0).astype(np.float32)
    return fold_and_sha256_ref(x, h0_list)


def _default_shard() -> Path:
    candidates = [
        HERE / "model-qwencoin-circuits.safetensors",
        HERE.parent.parent / "artifacts" / "model-qwencoin-circuits.safetensors",
        HERE.parent.parent / "model-qwencoin-circuits.safetensors",
    ]
    for c in candidates:
        if c.is_file():
            return c
    return candidates[1]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--hip-exe", type=Path, default=None, help="Optional compiled qwork_rocm_hip executable for live GPU parity check")
    args = parser.parse_args(argv)

    t_start = time.perf_counter()
    shard = (args.shard or _default_shard()).resolve(strict=True)

    # 1. Safetensors direct-consumption audit
    audit, layers_i16, layers_u32 = load_and_audit_safetensors(shard)
    print(
        f"[1/7] SAFETENSORS OK: data_offset={audit['data_offset']} tensors={audit['qwork_tensors']} "
        f"aligned64={audit['all_64b_aligned']} max(|w|)={audit['max_abs_weight']} "
        f"max(|dot|)={audit['max_row_l1_norm']} fp32_headroom={audit['fp32_headroom_ratio']}x",
        flush=True,
    )

    # Build the 13 test cases (3 canonical golden vectors + 10 deterministic random headers)
    names: list[str] = [n for n, _, _ in GOLDEN_VECTORS] + [f"random_{i}" for i in range(10)]
    headers: list[bytes] = [h for _, h, _ in GOLDEN_VECTORS] + [make_random_header(i) for i in range(10)]
    h0_list: list[bytes] = []
    nonces: list[int] = []
    for hdr in headers:
        h0, nonce = header80_to_h0_nonce(hdr)
        h0_list.append(h0)
        nonces.append(nonce)

    # 2. Exhaustive INT16-packed-in-u32 unpacking + WGSL U64 emulation checks
    test_wgsl_unpack_exhaustive(layers_i16, layers_u32)
    test_wgsl_u64_emulation(h0_list, nonces)
    print("[2/7] WGSL PRIMITIVES OK: 65,536/65,536 INT16-in-u32 unpack + 514-case U64/SplitMix64/xoshiro256** parity", flush=True)

    # 3. Verify `qwork_triton.py` zero-hashlib AST, loader, pure SHA-256, & expand helpers
    tr_tree = ast.parse((HERE / "qwork_triton.py").read_text(encoding="utf-8"), filename="qwork_triton.py")
    for node in ast.walk(tr_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name != "hashlib" and not alias.name.startswith("hashlib."), "hashlib forbidden in qwork_triton.py"
        elif isinstance(node, ast.ImportFrom):
            assert node.module != "hashlib" and not (node.module or "").startswith("hashlib."), "hashlib forbidden in qwork_triton.py"
        elif isinstance(node, ast.Name) and node.id == "hashlib":
            raise AssertionError("hashlib reference forbidden in qwork_triton.py")

    import qwork_triton

    for sample in (b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, GENESIS_HDR80):
        assert qwork_triton._sha256_pure(sample) == hashlib.sha256(sample).digest(), "qwork_triton._sha256_pure mismatch!"
    for idx_h, hdr in enumerate(headers):
        h0_tr, n_tr = qwork_triton.header80_to_h0_nonce(hdr)
        assert h0_tr == h0_list[idx_h] and n_tr == nonces[idx_h], "qwork_triton header80_to_h0_nonce mismatch!"
    tr_loader = qwork_triton.SafetensorsQWorkLoader(shard)
    assert tr_loader.data_offset == audit["data_offset"] and tr_loader.contiguous and tr_loader.all_64b_aligned
    x0_triton = qwork_triton.qwork_expand_batch_np(h0_list, nonces)
    x0_ref = np.stack([qwork_expand_ref64(h0_list[b], nonces[b]) for b in range(len(headers))], axis=0)
    assert np.array_equal(x0_triton.astype(np.int32), x0_ref), "qwork_triton expand mismatch!"
    print("[3/7] TRITON MODULE LOADER, ZERO-HASHLIB SHA256 & EXPAND OK: exact match + AST clean", flush=True)

    # 4. Run all 5 backend math simulators across all 13 vectors
    dig_ref, zero_hits, obs_max_dot = run_ref_exact_i32(layers_i16, x0_ref, h0_list, strict_gt=True)
    dig_wgsl = run_wgsl_u32_tiled_i32(layers_u32, h0_list, nonces, tile_k=64)
    dig_hip_i32 = run_hip_cuda_tiled_i32(layers_i16, x0_ref, h0_list, tile_k=64)
    dig_f32_fwd = run_ieee_f32_tiled(layers_i16, x0_ref, h0_list, tile_k=64, splitk_tree=False)
    dig_f32_tree = run_ieee_f32_tiled(layers_i16, x0_ref, h0_list, tile_k=128, splitk_tree=True)

    for idx, name in enumerate(names):
        h_ref = dig_ref[idx].hex()
        assert dig_wgsl[idx].hex() == h_ref, f"WGSL mismatch on {name}"
        assert dig_hip_i32[idx].hex() == h_ref, f"HIP/CUDA i32 mismatch on {name}"
        assert dig_f32_fwd[idx].hex() == h_ref, f"IEEE FP32 fwd mismatch on {name}"
        assert dig_f32_tree[idx].hex() == h_ref, f"IEEE FP32 split-K tree mismatch on {name}"
        if idx < len(GOLDEN_VECTORS):
            want = GOLDEN_VECTORS[idx][2]
            assert h_ref == want, f"Golden vector {name} mismatch: {h_ref} != {want}"
        print(f"      MATCH {name:16s} {h_ref}", flush=True)
    print(
        f"[4/7] ALL 5 BACKEND SIMULATORS 13/13 BIT-EXACT "
        f"(observed exact-zero dots={zero_hits}, observed max|dot|={obs_max_dot})",
        flush=True,
    )

    # 5. Contiguous 16-nonce mining batch test (genesis nonces 6..21 with broadcast h0)
    h0_gen, base_nonce = header80_to_h0_nonce(GENESIS_HDR80)
    batch_h0 = [h0_gen] * 16
    batch_nonces = [base_nonce + i for i in range(16)]
    x_mine = np.stack([qwork_expand_ref64(h0_gen, n) for n in batch_nonces], axis=0)
    mine_ref, _, _ = run_ref_exact_i32(layers_i16, x_mine, batch_h0)
    mine_wgsl = run_wgsl_u32_tiled_i32(layers_u32, batch_h0, batch_nonces, tile_k=64)
    mine_f32 = run_ieee_f32_tiled(layers_i16, x_mine, batch_h0, tile_k=64)
    assert mine_ref == mine_wgsl == mine_f32, "16-nonce mining batch mismatch!"
    assert mine_ref[0].hex() == GOLDEN_VECTORS[0][2], "Mining batch nonce[0] != genesis!"
    print("[5/7] 16-NONCE MINING BATCH OK: 16/16 exact parity across ref_i32, wgsl_u32_i32, ieee_f32", flush=True)

    # 6. Negative / boundary proofs: `>= 0` fails, TF32 fails, BF16 fails
    dig_ge, _, _ = run_ref_exact_i32(layers_i16, x0_ref[:3], h0_list[:3], strict_gt=False)
    ge_broken = sum(1 for i in range(3) if dig_ge[i] != dig_ref[i])
    assert ge_broken == 3, f"Expected >=0 bug to break 3/3 golden vectors, broke {ge_broken}"

    dig_tf32 = run_ieee_f32_tiled(layers_i16, x0_ref[:3], h0_list[:3], tile_k=64, precision_bug="tf32")
    tf32_broken = sum(1 for i in range(3) if dig_tf32[i] != dig_ref[i])
    assert tf32_broken > 0, "Expected TF32 rounding to break golden vectors!"

    dig_bf16 = run_ieee_f32_tiled(layers_i16, x0_ref[:3], h0_list[:3], tile_k=64, precision_bug="bf16")
    bf16_broken = sum(1 for i in range(3) if dig_bf16[i] != dig_ref[i])
    assert bf16_broken == 3, f"Expected BF16 rounding to break 3/3 golden vectors, broke {bf16_broken}"
    print(
        f"[6/7] NEGATIVE BOUNDARY PROOFS OK: buggy(v>=0) broke {ge_broken}/3, "
        f"TF32 broke {tf32_broken}/3, BF16 broke {bf16_broken}/3 golden vectors",
        flush=True,
    )

    # 7. Optional live GPU cross-check via compiled HIP binary
    if args.hip_exe is not None:
        proc = subprocess.run(
            [str(args.hip_exe), "--shard", str(shard), "--self-test", "--dump-digests"],
            capture_output=True,
            text=True,
            check=True,
        )
        gpu_digests: dict[str, str] = {}
        for line in proc.stdout.splitlines():
            m = re.match(r"^PASS\s+(\S+)\s+([0-9a-f]{64})$", line.strip())
            if m:
                gpu_digests[m.group(1)] = m.group(2)
        assert len(gpu_digests) == len(names), f"Expected {len(names)} GPU digests, got {len(gpu_digests)}"
        for idx, name in enumerate(names):
            assert gpu_digests[name] == dig_ref[idx].hex(), f"Live GPU mismatch on {name}!"
        print(f"[7/7] LIVE AMD GPU SILICON CROSS-CHECK OK: 13/13 digests bit-exact vs NumPy simulators!", flush=True)
    else:
        print("[7/7] LIVE GPU CROSS-CHECK SKIPPED (pass --hip-exe <path> to cross-check compiled HIP binary)", flush=True)

    dt = time.perf_counter() - t_start
    print(f"VERIFY_KERNEL_MATH_PASS elapsed={dt:.2f}s", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
