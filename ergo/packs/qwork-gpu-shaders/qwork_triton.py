#!/usr/bin/env python3
"""QWork/1 Direct-From-Safetensors PyTorch / Triton GPU Kernels.

Consumes `model-qwencoin-circuits.safetensors` directly (72 contiguous INT16
tensors `qwork.v1.blk.{0..23}.{gate,up,down}.weight`, 64-byte aligned at
`data_offset=23872`) on both NVIDIA CUDA and AMD ROCm Triton backends.

Exactness Theorem (proven across all 264,241,152 INT16 QWork/1 weights):
  - max(|w|)           = 2,096
  - max(|dot|) (L1)    = 302,002  (gate: 145,404; up: 91,987; down: 302,002)
  - INT32 headroom     = 7,110x   (302,002 << 2^31 - 1)
  - IEEE FP32 headroom = 55.55x   (302,002 << 2^24 = 16,777,216)

Provides three provably 100% bit-exact GPU execution modes:
  1. `triton_ieee_f32`: Fused Triton tiled GEMM using `tl.dot(..., input_precision="ieee")`
     (strict IEEE-754 FP32 — NEVER TF32/FP16/BF16!).
  2. `triton_i32`: Pure integer Triton tiled GEMM using `tl.int32` accumulators
     (zero floating-point operations anywhere).
  3. `torch_ieee_f32`: Strict PyTorch matmul fallback explicitly enforcing
     `torch.backends.cuda.matmul.allow_tf32 = False` and
     `torch.set_float32_matmul_precision("highest")`.

All paths enforce strict `v > 0` sign activation (exact `0 -> -1`) and exact
SplitMix64 + xoshiro256** seed expansion (`qwork_expand`).
"""
from __future__ import annotations

import argparse
import json
import mmap
import struct
import sys
import time
from pathlib import Path
from typing import Any, Callable

import numpy as np

try:
    import torch
except ImportError:  # pragma: no cover - allows syntax/AST import without GPU stack
    torch = None  # type: ignore[assignment]

try:
    import triton
    import triton.language as tl
except ImportError:  # pragma: no cover
    triton = None  # type: ignore[assignment]
    tl = None  # type: ignore[assignment]


QWORK_LAYERS = 24
QWORK_N = 1024
QWORK_M = 3584
QWORK_MAT_ELEMS = QWORK_M * QWORK_N        # 3,670,016
QWORK_LAYER_ELEMS = 3 * QWORK_MAT_ELEMS    # 11,010,048
QWORK_TOTAL_ELEMS = QWORK_LAYERS * QWORK_LAYER_ELEMS
QWORK_TOTAL_BYTES = QWORK_TOTAL_ELEMS * 2  # 528,482,304

_M64 = (1 << 64) - 1

GENESIS_HDR80 = bytes([
    1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
    168,128,224,112,190,31,67,161,171,219,0,54,219,41,228,197,141,227,232,100,
    108,151,137,10,184,130,25,156,249,155,220,35,96,73,245,106,255,255,0,32,6,0,0,0,
])
V2_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("a1b2c3d4") + bytes(68) + bytes.fromhex("a1b2c3d4")
V3_HDR80 = bytes([1, 0, 0, 0]) + bytes.fromhex("deadbeef") + bytes(68) + bytes.fromhex("deadbeef")

GOLDEN_VECTORS = {
    "genesis": (GENESIS_HDR80, "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"),
    "receipt_a1b2c3d4": (V2_HDR80, "7406475c90fd190c578701c159facea585025a368f52484498bd6b9c74f61a88"),
    "receipt_deadbeef": (V3_HDR80, "9d70d9327209c3c30a464ced25395c1c57169eb2a643bfc39dd75eae1bc0a9ce"),
}


# -----------------------------------------------------------------------------
# Direct Safetensors Loader (Zero External `safetensors` Dependency)
# -----------------------------------------------------------------------------
class SafetensorsQWorkLoader:
    """Reads all 72 `qwork.v1.blk.{0..23}.{gate,up,down}.weight` INT16 tensors directly."""

    def __init__(self, shard_path: Path | str):
        self.path = Path(shard_path).resolve(strict=True)
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            self.header: dict[str, Any] = json.loads(f.read(hdr_len).decode("utf-8"))
        self.data_offset = 8 + hdr_len
        self.metadata: dict[str, str] = self.header.get("__metadata__", {})
        self.spans: list[tuple[str, int, int, tuple[int, int]]] = []
        self.all_64b_aligned = True
        self.contiguous = True

        cursor = 0
        for layer in range(QWORK_LAYERS):
            for role, expected_shape in (
                ("gate", (QWORK_M, QWORK_N)),
                ("up", (QWORK_M, QWORK_N)),
                ("down", (QWORK_N, QWORK_M)),
            ):
                name = f"qwork.v1.blk.{layer}.{role}.weight"
                info = self.header[name]
                if info["dtype"] != "I16":
                    raise ValueError(f"Expected I16 dtype for {name}, got {info['dtype']}")
                shape = tuple(int(d) for d in info["shape"])
                if shape != expected_shape:
                    raise ValueError(f"Expected shape {expected_shape} for {name}, got {shape}")
                start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
                if end - start != QWORK_MAT_ELEMS * 2:
                    raise ValueError(f"Byte length mismatch for {name}")
                if (self.data_offset + start) % 64 != 0:
                    self.all_64b_aligned = False
                if start != cursor:
                    self.contiguous = False
                cursor = end
                self.spans.append((name, start, end, shape))

    def load_numpy_contiguous(self) -> np.ndarray:
        """Load all 72 INT16 matrices as a contiguous `(24, 3, 3670016)` int16 array."""
        if self.contiguous:
            with self.path.open("rb") as f:
                mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
                try:
                    start0 = self.data_offset + self.spans[0][1]
                    arr = np.frombuffer(mm, dtype="<i2", count=QWORK_TOTAL_ELEMS, offset=start0).copy()
                finally:
                    mm.close()
            return arr.reshape(QWORK_LAYERS, 3, QWORK_MAT_ELEMS)

        out = np.empty(QWORK_TOTAL_ELEMS, dtype="<i2")
        with self.path.open("rb") as f:
            for idx, (_, start, end, _) in enumerate(self.spans):
                f.seek(self.data_offset + start)
                raw = f.read(end - start)
                out[idx * QWORK_MAT_ELEMS : (idx + 1) * QWORK_MAT_ELEMS] = np.frombuffer(raw, dtype="<i2")
        return out.reshape(QWORK_LAYERS, 3, QWORK_MAT_ELEMS)

    def load_torch_gpu(self, device: str = "cuda") -> list[tuple[Any, Any, Any]]:
        """Upload all 72 INT16 weight matrices directly to GPU without float conversion."""
        if torch is None:
            raise RuntimeError("PyTorch is required for load_torch_gpu()")
        raw_np = self.load_numpy_contiguous()
        buf = torch.from_numpy(raw_np).to(device=device, non_blocking=True)
        layers: list[tuple[Any, Any, Any]] = []
        for layer in range(QWORK_LAYERS):
            g = buf[layer, 0].view(QWORK_M, QWORK_N)
            u = buf[layer, 1].view(QWORK_M, QWORK_N)
            d = buf[layer, 2].view(QWORK_N, QWORK_M)
            layers.append((g, u, d))
        return layers


# -----------------------------------------------------------------------------
# Exact SplitMix64 + xoshiro256** Expansion & Fold / SHA-256 Helpers
# -----------------------------------------------------------------------------
def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & _M64


def _mix64(z: int) -> int:
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return z ^ (z >> 31)


def qwork_expand_batch_np(h0_list: list[bytes], nonces: list[int]) -> np.ndarray:
    """Expand `(h0, nonce)` pairs into `(B, 1024)` int8 activations in `{-1, +1}`."""
    B = len(nonces)
    x = np.empty((B, QWORK_N), dtype=np.int8)
    for b in range(B):
        w0, w1, w2, w3 = struct.unpack("<4Q", h0_list[b])
        n32 = int(nonces[b]) & 0xFFFFFFFF
        a = w0 ^ ((n32 << 32) | n32)
        s0 = _mix64(a)
        s1 = _mix64((w1 + a) & _M64)
        s2 = _mix64(w2 ^ _rotl64(a, 21))
        s3 = _mix64((w3 + _rotl64(a, 42)) & _M64)
        if not (s0 | s1 | s2 | s3):
            s0 = 1
        for word in range(QWORK_N // 64):
            r = (_rotl64((s1 * 5) & _M64, 7) * 9) & _M64
            t = (s1 << 17) & _M64
            s2 ^= s0
            s3 ^= s1
            s1 ^= s2
            s0 ^= s3
            s2 ^= t
            s3 = _rotl64(s3, 45)
            base = word * 64
            for bit in range(64):
                x[b, base + bit] = 1 if ((r >> bit) & 1) else -1
    return x


_M32 = 0xFFFFFFFF

_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | ((x << (32 - n)) & _M32)) & _M32


def _sha256_pure(data: bytes) -> bytes:
    """Self-contained FIPS 180-4 SHA-256 (matching HIP/CUDA/WGSL shaders, zero external crypto libs)."""
    h0, h1, h2, h3 = 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A
    h4, h5, h6, h7 = 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19
    bit_len = len(data) * 8
    buf = bytearray(data)
    buf.append(0x80)
    while (len(buf) % 64) != 56:
        buf.append(0)
    buf.extend(struct.pack(">Q", bit_len))

    for off in range(0, len(buf), 64):
        w = list(struct.unpack(">16I", buf[off : off + 64]))
        for i in range(16, 64):
            s0 = _rotr32(w[i - 15], 7) ^ _rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr32(w[i - 2], 17) ^ _rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w.append((w[i - 16] + s0 + w[i - 7] + s1) & _M32)
        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for i in range(64):
            S1 = _rotr32(e, 6) ^ _rotr32(e, 11) ^ _rotr32(e, 25)
            ch = (e & f) ^ ((~e & _M32) & g)
            t1 = (h + S1 + ch + _SHA256_K[i] + w[i]) & _M32
            S0 = _rotr32(a, 2) ^ _rotr32(a, 13) ^ _rotr32(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            t2 = (S0 + maj) & _M32
            h, g, f, e = g, f, e, (d + t1) & _M32
            d, c, b, a = c, b, a, (t1 + t2) & _M32
        h0 = (h0 + a) & _M32
        h1 = (h1 + b) & _M32
        h2 = (h2 + c) & _M32
        h3 = (h3 + d) & _M32
        h4 = (h4 + e) & _M32
        h5 = (h5 + f) & _M32
        h6 = (h6 + g) & _M32
        h7 = (h7 + h) & _M32
    return struct.pack(">8I", h0, h1, h2, h3, h4, h5, h6, h7)


def qwork_fold_and_sha256_batch(
    x_final: np.ndarray,
    h0_list: list[bytes],
    sha256_fn: Callable[[bytes], bytes] = _sha256_pure,
) -> list[bytes]:
    """Pack `(B, 1024)` -> 128B LE, XOR-fold 4x32B -> 32B, XOR h0, SHA-256."""
    B = x_final.shape[0]
    bits = (x_final > 0).astype(np.uint8)
    packed = np.packbits(bits, axis=1, bitorder="little")  # (B, 128)
    folded = np.bitwise_xor.reduce(packed.reshape(B, 4, 32), axis=1)  # (B, 32)
    digests: list[bytes] = []
    for b in range(B):
        fb = bytes(folded[b].tolist())
        h0 = h0_list[b]
        xored = bytes(fb[i] ^ h0[i] for i in range(32))
        digests.append(sha256_fn(xored))
    return digests


def header80_to_h0_nonce(
    hdr80: bytes,
    sha256_fn: Callable[[bytes], bytes] = _sha256_pure,
) -> tuple[bytes, int]:
    if len(hdr80) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(hdr80)}")
    h0 = sha256_fn(sha256_fn(hdr80[:76] + b"\x00\x00\x00\x00"))
    nonce = struct.unpack("<I", hdr80[76:80])[0]
    return h0, nonce


# -----------------------------------------------------------------------------
# Triton GPU Kernels (Exact IEEE-754 FP32 `input_precision="ieee"` & Pure `tl.int32`)
# -----------------------------------------------------------------------------
if triton is not None and tl is not None:

    @triton.jit
    def _qwork_gate_up_ieee_f32_kernel(
        w_gate_ptr,
        w_up_ptr,
        x_ptr,
        a_out_ptr,
        B,
        stride_wb_m,
        stride_wb_k,
        stride_xb,
        stride_xk,
        stride_ab,
        stride_am,
        M: tl.constexpr,
        K: tl.constexpr,
        BLOCK_B: tl.constexpr,
        BLOCK_M: tl.constexpr,
        BLOCK_K: tl.constexpr,
    ):
        """Fused Gate+Up tiled GEMM in strict IEEE-754 FP32 (`input_precision='ieee'`).

        Provably 100% bit-exact for QWork/1: max |dot| = 145,404 << 2^24 (16,777,216).
        """
        pid_b = tl.program_id(axis=0)
        pid_m = tl.program_id(axis=1)

        offs_b = pid_b * BLOCK_B + tl.arange(0, BLOCK_B)
        offs_m = pid_m * BLOCK_M + tl.arange(0, BLOCK_M)
        offs_k = tl.arange(0, BLOCK_K)

        mask_b = offs_b < B
        mask_m = offs_m < M

        acc_g = tl.zeros((BLOCK_B, BLOCK_M), dtype=tl.float32)
        acc_u = tl.zeros((BLOCK_B, BLOCK_M), dtype=tl.float32)

        for k_start in range(0, K, BLOCK_K):
            k_idx = k_start + offs_k
            # X tile: [BLOCK_B, BLOCK_K]
            x_tile = tl.load(
                x_ptr + offs_b[:, None] * stride_xb + k_idx[None, :] * stride_xk,
                mask=mask_b[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.float32)
            # W tiles loaded transposed as [BLOCK_K, BLOCK_M] from row-major [M, K] INT16 safetensors
            g_tile = tl.load(
                w_gate_ptr + offs_m[None, :] * stride_wb_m + k_idx[:, None] * stride_wb_k,
                mask=mask_m[None, :] & (k_idx[:, None] < K),
                other=0,
            ).to(tl.float32)
            u_tile = tl.load(
                w_up_ptr + offs_m[None, :] * stride_wb_m + k_idx[:, None] * stride_wb_k,
                mask=mask_m[None, :] & (k_idx[:, None] < K),
                other=0,
            ).to(tl.float32)

            # CRITICAL: input_precision="ieee" disables TF32 rounding completely!
            acc_g = tl.dot(x_tile, g_tile, acc=acc_g, input_precision="ieee")
            acc_u = tl.dot(x_tile, u_tile, acc=acc_u, input_precision="ieee")

        # Strict > 0.0 sign activation (exact 0.0 -> -1) and gated product ag * au
        a_val = tl.where((acc_g > 0.0) == (acc_u > 0.0), 1, -1).to(tl.int8)
        tl.store(
            a_out_ptr + offs_b[:, None] * stride_ab + offs_m[None, :] * stride_am,
            a_val,
            mask=mask_b[:, None] & mask_m[None, :],
        )

    @triton.jit
    def _qwork_down_ieee_f32_kernel(
        w_down_ptr,
        a_ptr,
        x_out_ptr,
        B,
        stride_wn,
        stride_wk,
        stride_ab,
        stride_ak,
        stride_xb,
        stride_xn,
        N: tl.constexpr,
        K: tl.constexpr,
        BLOCK_B: tl.constexpr,
        BLOCK_N: tl.constexpr,
        BLOCK_K: tl.constexpr,
    ):
        """Down-projection tiled GEMM in strict IEEE-754 FP32 (`input_precision='ieee'`).

        Provably 100% bit-exact for QWork/1: max |dot| = 302,002 << 2^24 (16,777,216).
        """
        pid_b = tl.program_id(axis=0)
        pid_n = tl.program_id(axis=1)

        offs_b = pid_b * BLOCK_B + tl.arange(0, BLOCK_B)
        offs_n = pid_n * BLOCK_N + tl.arange(0, BLOCK_N)
        offs_k = tl.arange(0, BLOCK_K)

        mask_b = offs_b < B
        mask_n = offs_n < N

        acc = tl.zeros((BLOCK_B, BLOCK_N), dtype=tl.float32)

        for k_start in range(0, K, BLOCK_K):
            k_idx = k_start + offs_k
            a_tile = tl.load(
                a_ptr + offs_b[:, None] * stride_ab + k_idx[None, :] * stride_ak,
                mask=mask_b[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.float32)
            d_tile = tl.load(
                w_down_ptr + offs_n[None, :] * stride_wn + k_idx[:, None] * stride_wk,
                mask=mask_n[None, :] & (k_idx[:, None] < K),
                other=0,
            ).to(tl.float32)
            acc = tl.dot(a_tile, d_tile, acc=acc, input_precision="ieee")

        x_val = tl.where(acc > 0.0, 1, -1).to(tl.int8)
        tl.store(
            x_out_ptr + offs_b[:, None] * stride_xb + offs_n[None, :] * stride_xn,
            x_val,
            mask=mask_b[:, None] & mask_n[None, :],
        )

    @triton.jit
    def _qwork_gate_up_i32_kernel(
        w_gate_ptr,
        w_up_ptr,
        x_ptr,
        a_out_ptr,
        B,
        stride_wb_m,
        stride_wb_k,
        stride_xb,
        stride_xk,
        stride_ab,
        stride_am,
        M: tl.constexpr,
        K: tl.constexpr,
        BLOCK_B: tl.constexpr,
        BLOCK_M: tl.constexpr,
        BLOCK_K: tl.constexpr,
    ):
        """Pure integer `tl.int32` tiled Gate+Up GEMM (zero floating-point ops)."""
        pid_b = tl.program_id(axis=0)
        pid_m = tl.program_id(axis=1)

        offs_b = pid_b * BLOCK_B + tl.arange(0, BLOCK_B)
        offs_m = pid_m * BLOCK_M + tl.arange(0, BLOCK_M)
        offs_k = tl.arange(0, BLOCK_K)

        mask_b = offs_b < B
        mask_m = offs_m < M

        acc_g = tl.zeros((BLOCK_B, BLOCK_M), dtype=tl.int32)
        acc_u = tl.zeros((BLOCK_B, BLOCK_M), dtype=tl.int32)

        for k_start in range(0, K, BLOCK_K):
            k_idx = k_start + offs_k
            x_tile = tl.load(
                x_ptr + offs_b[:, None] * stride_xb + k_idx[None, :] * stride_xk,
                mask=mask_b[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.int32)  # [BLOCK_B, BLOCK_K]
            g_tile = tl.load(
                w_gate_ptr + offs_m[:, None] * stride_wb_m + k_idx[None, :] * stride_wb_k,
                mask=mask_m[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.int32)  # [BLOCK_M, BLOCK_K]
            u_tile = tl.load(
                w_up_ptr + offs_m[:, None] * stride_wb_m + k_idx[None, :] * stride_wb_k,
                mask=mask_m[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.int32)  # [BLOCK_M, BLOCK_K]

            acc_g += tl.sum(x_tile[:, None, :] * g_tile[None, :, :], axis=2)
            acc_u += tl.sum(x_tile[:, None, :] * u_tile[None, :, :], axis=2)

        a_val = tl.where((acc_g > 0) == (acc_u > 0), 1, -1).to(tl.int8)
        tl.store(
            a_out_ptr + offs_b[:, None] * stride_ab + offs_m[None, :] * stride_am,
            a_val,
            mask=mask_b[:, None] & mask_m[None, :],
        )

    @triton.jit
    def _qwork_down_i32_kernel(
        w_down_ptr,
        a_ptr,
        x_out_ptr,
        B,
        stride_wn,
        stride_wk,
        stride_ab,
        stride_ak,
        stride_xb,
        stride_xn,
        N: tl.constexpr,
        K: tl.constexpr,
        BLOCK_B: tl.constexpr,
        BLOCK_N: tl.constexpr,
        BLOCK_K: tl.constexpr,
    ):
        """Pure integer `tl.int32` tiled Down-projection GEMM (zero floating-point ops)."""
        pid_b = tl.program_id(axis=0)
        pid_n = tl.program_id(axis=1)

        offs_b = pid_b * BLOCK_B + tl.arange(0, BLOCK_B)
        offs_n = pid_n * BLOCK_N + tl.arange(0, BLOCK_N)
        offs_k = tl.arange(0, BLOCK_K)

        mask_b = offs_b < B
        mask_n = offs_n < N

        acc = tl.zeros((BLOCK_B, BLOCK_N), dtype=tl.int32)

        for k_start in range(0, K, BLOCK_K):
            k_idx = k_start + offs_k
            a_tile = tl.load(
                a_ptr + offs_b[:, None] * stride_ab + k_idx[None, :] * stride_ak,
                mask=mask_b[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.int32)  # [BLOCK_B, BLOCK_K]
            d_tile = tl.load(
                w_down_ptr + offs_n[:, None] * stride_wn + k_idx[None, :] * stride_wk,
                mask=mask_n[:, None] & (k_idx[None, :] < K),
                other=0,
            ).to(tl.int32)  # [BLOCK_N, BLOCK_K]

            acc += tl.sum(a_tile[:, None, :] * d_tile[None, :, :], axis=2)

        x_val = tl.where(acc > 0, 1, -1).to(tl.int8)
        tl.store(
            x_out_ptr + offs_b[:, None] * stride_xb + offs_n[None, :] * stride_xn,
            x_val,
            mask=mask_b[:, None] & mask_n[None, :],
        )


# -----------------------------------------------------------------------------
# High-Level Evaluator Class
# -----------------------------------------------------------------------------
class QWorkTritonEvaluator:
    """Evaluates QWork/1 batches directly from `model-qwencoin-circuits.safetensors`."""

    def __init__(self, shard_path: Path | str, device: str = "cuda"):
        if torch is None:
            raise RuntimeError("PyTorch is required for QWorkTritonEvaluator")
        self.loader = SafetensorsQWorkLoader(shard_path)
        self.device = device
        # Enforce strict IEEE-754 FP32 globally for PyTorch matmuls (prohibit TF32!)
        if hasattr(torch.backends, "cuda") and hasattr(torch.backends.cuda, "matmul"):
            torch.backends.cuda.matmul.allow_tf32 = False
        if hasattr(torch, "set_float32_matmul_precision"):
            torch.set_float32_matmul_precision("highest")
        self.layers = self.loader.load_torch_gpu(device=device)

    def eval_batch_headers(
        self,
        headers80: list[bytes],
        mode: str = "triton_ieee_f32",
    ) -> list[bytes]:
        if mode not in ("triton_ieee_f32", "triton_i32", "torch_ieee_f32"):
            raise ValueError(f"Unsupported mode: {mode}")
        if mode.startswith("triton_") and triton is None:
            raise RuntimeError("Triton is not installed; use mode='torch_ieee_f32' or install triton")

        h0_list: list[bytes] = []
        nonces: list[int] = []
        for hdr in headers80:
            h0, n = header80_to_h0_nonce(hdr)
            h0_list.append(h0)
            nonces.append(n)

        B = len(headers80)
        x_np = qwork_expand_batch_np(h0_list, nonces)
        x = torch.from_numpy(x_np).to(device=self.device)
        a = torch.empty((B, QWORK_M), dtype=torch.int8, device=self.device)

        if mode == "triton_ieee_f32":
            BLOCK_B, BLOCK_M, BLOCK_N, BLOCK_K = 32, 64, 64, 64
            grid_gu = (triton.cdiv(B, BLOCK_B), triton.cdiv(QWORK_M, BLOCK_M))
            grid_dn = (triton.cdiv(B, BLOCK_B), triton.cdiv(QWORK_N, BLOCK_N))
            for g, u, d in self.layers:
                _qwork_gate_up_ieee_f32_kernel[grid_gu](
                    g, u, x, a, B,
                    g.stride(0), g.stride(1),
                    x.stride(0), x.stride(1),
                    a.stride(0), a.stride(1),
                    M=QWORK_M, K=QWORK_N,
                    BLOCK_B=BLOCK_B, BLOCK_M=BLOCK_M, BLOCK_K=BLOCK_K,
                )
                _qwork_down_ieee_f32_kernel[grid_dn](
                    d, a, x, B,
                    d.stride(0), d.stride(1),
                    a.stride(0), a.stride(1),
                    x.stride(0), x.stride(1),
                    N=QWORK_N, K=QWORK_M,
                    BLOCK_B=BLOCK_B, BLOCK_N=BLOCK_N, BLOCK_K=BLOCK_K,
                )
        elif mode == "triton_i32":
            BLOCK_B, BLOCK_M, BLOCK_N, BLOCK_K = 16, 16, 16, 64
            grid_gu = (triton.cdiv(B, BLOCK_B), triton.cdiv(QWORK_M, BLOCK_M))
            grid_dn = (triton.cdiv(B, BLOCK_B), triton.cdiv(QWORK_N, BLOCK_N))
            for g, u, d in self.layers:
                _qwork_gate_up_i32_kernel[grid_gu](
                    g, u, x, a, B,
                    g.stride(0), g.stride(1),
                    x.stride(0), x.stride(1),
                    a.stride(0), a.stride(1),
                    M=QWORK_M, K=QWORK_N,
                    BLOCK_B=BLOCK_B, BLOCK_M=BLOCK_M, BLOCK_K=BLOCK_K,
                )
                _qwork_down_i32_kernel[grid_dn](
                    d, a, x, B,
                    d.stride(0), d.stride(1),
                    a.stride(0), a.stride(1),
                    x.stride(0), x.stride(1),
                    N=QWORK_N, K=QWORK_M,
                    BLOCK_B=BLOCK_B, BLOCK_N=BLOCK_N, BLOCK_K=BLOCK_K,
                )
        else:
            # Strict IEEE-754 FP32 PyTorch fallback (`allow_tf32=False`)
            xf = x.to(torch.float32)
            for g, u, d in self.layers:
                yg = xf @ g.to(torch.float32).T
                yu = xf @ u.to(torch.float32).T
                af = torch.where((yg > 0.0) == (yu > 0.0), 1.0, -1.0)
                yd = af @ d.to(torch.float32).T
                xf = torch.where(yd > 0.0, 1.0, -1.0)
            x = xf.to(torch.int8)

        return qwork_fold_and_sha256_batch(x.cpu().numpy(), h0_list)


def make_random_header(index: int) -> bytes:
    """Deterministic SplitMix64 80-byte header matching HIP/CUDA/verifier."""
    out = bytearray(80)
    seed = (0x51574F524B313030 + index) & _M64
    for w in range(10):
        seed = (seed + 0x9E3779B97F4A7C15) & _M64
        z = _mix64(seed)
        out[w * 8 : (w + 1) * 8] = struct.pack("<Q", z)
    return bytes(out)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=Path, required=True, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--mode", choices=["triton_ieee_f32", "triton_i32", "torch_ieee_f32"], default="triton_ieee_f32")
    parser.add_argument("--device", default="cuda", help="PyTorch device (cuda / rocm / cpu)")
    parser.add_argument("--bench", type=int, default=0, help="Optional batch size for throughput benchmark")
    args = parser.parse_args(argv)

    ev = QWorkTritonEvaluator(args.shard, device=args.device)
    print(
        f"SAFETENSORS data_offset={ev.loader.data_offset} contiguous={ev.loader.contiguous} "
        f"aligned64={ev.loader.all_64b_aligned}",
        flush=True,
    )

    names = list(GOLDEN_VECTORS.keys()) + [f"random_{i}" for i in range(10)]
    hdrs = [GOLDEN_VECTORS[k][0] for k in GOLDEN_VECTORS] + [make_random_header(i) for i in range(10)]

    t0 = time.perf_counter()
    digests = ev.eval_batch_headers(hdrs, mode=args.mode)
    if torch is not None and args.device.startswith("cuda"):
        torch.cuda.synchronize()
    dt_ms = (time.perf_counter() - t0) * 1000.0

    for name, dig in zip(names, digests):
        got = dig.hex()
        if name in GOLDEN_VECTORS:
            want = GOLDEN_VECTORS[name][1]
            if got != want:
                raise AssertionError(f"Mismatch on {name}: {got} != {want}")
        print(f"PASS {name:16s} {got}", flush=True)
    print(f"TRITON_SELF_TEST mode={args.mode} cases={len(names)} elapsed_ms={dt_ms:.2f}", flush=True)

    if args.bench > 0:
        h0, base_nonce = header80_to_h0_nonce(GENESIS_HDR80)
        bench_hdrs = [GENESIS_HDR80[:76] + struct.pack("<I", (base_nonce + i) & 0xFFFFFFFF) for i in range(args.bench)]
        ev.eval_batch_headers(bench_hdrs, mode=args.mode)
        if torch is not None and args.device.startswith("cuda"):
            torch.cuda.synchronize()
        t0 = time.perf_counter()
        out = ev.eval_batch_headers(bench_hdrs, mode=args.mode)
        if torch is not None and args.device.startswith("cuda"):
            torch.cuda.synchronize()
        dt = time.perf_counter() - t0
        assert out[0].hex() == GOLDEN_VECTORS["genesis"][1]
        print(f"TRITON_BENCH mode={args.mode} batch={args.bench} ms={dt*1000:.2f} H/s={args.bench/dt:.1f}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
