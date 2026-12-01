#!/usr/bin/env python3
"""Shared native-HIP (gfx1151) + pure-NumPy compute & zero-copy safetensors mmap backend
for Amazon Ergo (`ErgoForCausalLM`) and DSpark (`DSparkDraftModel`).

Implements 100% official spec-exact operations:
  - OCP MXFP4 (E2M1 + E8M0 block-32) and OCP MXFP8 (E4M3FN + E8M0 block-32) fused linear & dequant
  - BF16 fused linear (FP32 accumulation, zero FP32 weight expansion on GPU)
  - Ergo spherical residual blend: sigmoid(s) * branch + sqrt(1 - sigmoid(s)^2) * residual
  - Interleaved RoPE (Ergo local SWA layers) & NeoX split-half RoPE (DSpark Qwen3 layers)
  - GQA causal/sliding-window attention (64Q / 8KV, head_dim=128)
"""
from __future__ import annotations

import ctypes
import json
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

# ---------------------------------------------------------------------------
# OCP MXFP4 & MXFP8 Exact Lookup Tables
# ---------------------------------------------------------------------------
_FP4_E2M1_MAG = np.array([0.0, 0.5, 1.0, 1.5, 2.0, 3.0, 4.0, 6.0], dtype=np.float32)
FP4_E2M1_LUT = np.concatenate([_FP4_E2M1_MAG, -_FP4_E2M1_MAG]).astype(np.float32)


def _build_fp8_e4m3_lut() -> np.ndarray:
    lut = np.zeros(256, dtype=np.float32)
    for b in range(256):
        sign = -1.0 if (b & 0x80) else 1.0
        exp = (b >> 3) & 0x0F
        mant = b & 0x07
        if exp == 0:
            val = (mant / 8.0) * (2.0 ** -6)
        elif exp == 15 and mant == 7:
            val = float("nan")
        else:
            val = (1.0 + mant / 8.0) * (2.0 ** (exp - 7))
        lut[b] = sign * val
    return lut


FP8_E4M3_LUT = _build_fp8_e4m3_lut()


def e8m0_to_f32(scales_u8: np.ndarray) -> np.ndarray:
    """OCP E8M0 unsigned 8-bit exponent scale -> float32 (2^(u8 - 127); 0 -> 2^-127; 255 -> NaN)."""
    u32 = scales_u8.astype(np.uint32) << np.uint32(23)
    out = u32.view(np.float32)
    if np.any(scales_u8 == 0):
        out = np.where(scales_u8 == 0, np.float32(2.0 ** -127), out)
    if np.any(scales_u8 == 255):
        out = np.where(scales_u8 == 255, np.float32("nan"), out)
    return out


def bf16_to_f32(u16: np.ndarray) -> np.ndarray:
    return (u16.astype(np.uint32) << np.uint32(16)).view(np.float32)


def round_to_bf16_f32(x: np.ndarray) -> np.ndarray:
    """Round float32 tensor to IEEE BF16 precision (round-to-nearest-even), returned as float32."""
    x32 = np.ascontiguousarray(x, dtype=np.float32)
    u = x32.view(np.uint32)
    # Round-to-nearest-even on lower 16 bits
    lsb = (u >> np.uint32(16)) & np.uint32(1)
    bias = np.uint32(0x7FFF) + lsb
    rounded = (u + bias) & np.uint32(0xFFFF0000)
    return rounded.view(np.float32)


def dequant_mxfp4_block32(
    packed_u8: np.ndarray, scales_u8: np.ndarray, hi_first: bool = False
) -> np.ndarray:
    """Dequantize OCP MXFP4 `[N, K//2]` + E8M0 `[N, K//32]` -> float32 `[N, K]`."""
    rows, half_cols = packed_u8.shape
    cols = half_cols * 2
    lo = packed_u8 & np.uint8(0x0F)
    hi = (packed_u8 >> np.uint8(4)) & np.uint8(0x0F)
    unpacked = np.empty((rows, cols), dtype=np.float32)
    if not hi_first:
        unpacked[:, 0::2] = FP4_E2M1_LUT[lo]
        unpacked[:, 1::2] = FP4_E2M1_LUT[hi]
    else:
        unpacked[:, 0::2] = FP4_E2M1_LUT[hi]
        unpacked[:, 1::2] = FP4_E2M1_LUT[lo]
    scales = e8m0_to_f32(scales_u8)
    return (unpacked.reshape(rows, cols // 32, 32) * scales[:, :, None]).reshape(rows, cols)


def dequant_mxfp8_block32(fp8_u8: np.ndarray, scales_u8: np.ndarray) -> np.ndarray:
    """Dequantize OCP MXFP8 E4M3FN `[N, K]` + E8M0 `[N, K//32]` -> float32 `[N, K]`."""
    rows, cols = fp8_u8.shape
    vals = FP8_E4M3_LUT[fp8_u8]
    scales = e8m0_to_f32(scales_u8)
    return (vals.reshape(rows, cols // 32, 32) * scales[:, :, None]).reshape(rows, cols)


# ---------------------------------------------------------------------------
# Exact Architectural Math Helpers (Ergo & DSpark)
# ---------------------------------------------------------------------------
def rms_norm(x: np.ndarray, weight: np.ndarray, eps: float = 1e-12) -> np.ndarray:
    x32 = x.astype(np.float32, copy=False)
    w32 = weight.astype(np.float32, copy=False)
    rms = np.sqrt(np.mean(x32 * x32, axis=-1, keepdims=True) + np.float32(eps))
    return (x32 / rms) * w32


def relu2(x: np.ndarray) -> np.ndarray:
    r = np.maximum(x.astype(np.float32, copy=False), np.float32(0.0))
    return r * r


def silu(x: np.ndarray) -> np.ndarray:
    x32 = x.astype(np.float32, copy=False)
    return x32 / (np.float32(1.0) + np.exp(-np.clip(x32, -40.0, 40.0)))


def sigmoid(x: np.ndarray) -> np.ndarray:
    x32 = x.astype(np.float32, copy=False)
    return np.float32(1.0) / (np.float32(1.0) + np.exp(-np.clip(x32, -40.0, 40.0)))


def ergo_residual_blend(
    branch: np.ndarray, residual: np.ndarray, scale: np.ndarray
) -> np.ndarray:
    """Official Amazon Ergo learned FP32 spherical residual blend (`ErgoResidual`).

    y = sigmoid(s) * branch + sqrt(1 - sigmoid(s)^2) * residual
    using the numerically stable branch for s >= 1 to avoid 1 - sigmoid^2 cancellation.
    """
    s = scale.astype(np.float32, copy=False)
    sig = sigmoid(s)
    res_coeff = np.where(
        s < np.float32(1.0),
        np.sqrt(np.maximum(np.float32(1.0) - sig * sig, np.float32(0.0))),
        sig * np.sqrt(np.float32(2.0) * np.exp(-np.clip(s, -40.0, 40.0))
                      + np.exp(-np.float32(2.0) * np.clip(s, -40.0, 40.0))),
    )
    return sig * branch.astype(np.float32, copy=False) + res_coeff * residual.astype(np.float32, copy=False)


def apply_rope_interleaved(
    x: np.ndarray, positions: np.ndarray, rope_theta: float = 1_000_000.0
) -> np.ndarray:
    """Ergo local-layer RoPE: interleaved pairs (is_neox_style=False). x: [S, H, D]."""
    d = x.shape[-1]
    inv_freq = 1.0 / (rope_theta ** (np.arange(0, d, 2, dtype=np.float64) / d))
    angles = positions[:, None].astype(np.float64) * inv_freq[None, :]
    cos = np.cos(angles).astype(np.float32)[:, None, :]
    sin = np.sin(angles).astype(np.float32)[:, None, :]
    x32 = x.astype(np.float32, copy=False)
    x1 = x32[..., 0::2]
    x2 = x32[..., 1::2]
    out = np.empty_like(x32)
    out[..., 0::2] = x1 * cos - x2 * sin
    out[..., 1::2] = x1 * sin + x2 * cos
    return out


def apply_rope_neox(
    x: np.ndarray, positions: np.ndarray, rope_theta: float = 1_000_000.0
) -> np.ndarray:
    """Qwen3 / DSpark RoPE: split-half NeoX style (is_neox_style=True). x: [S, H, D]."""
    d = x.shape[-1]
    half = d // 2
    inv_freq = 1.0 / (rope_theta ** (np.arange(0, d, 2, dtype=np.float64) / d))
    angles = positions[:, None].astype(np.float64) * inv_freq[None, :]
    cos = np.cos(angles).astype(np.float32)[:, None, :]
    sin = np.sin(angles).astype(np.float32)[:, None, :]
    x32 = x.astype(np.float32, copy=False)
    x1 = x32[..., :half]
    x2 = x32[..., half:]
    out = np.empty_like(x32)
    out[..., :half] = x1 * cos - x2 * sin
    out[..., half:] = x1 * sin + x2 * cos
    return out


def gqa_attention(
    q: np.ndarray,
    k: np.ndarray,
    v: np.ndarray,
    positions_q: np.ndarray,
    positions_kv: np.ndarray,
    sliding_window: int | None = None,
    causal: bool = True,
) -> np.ndarray:
    """Exact FP32 Grouped-Query Attention.
    q: [Sq, Hq, D], k: [Skv, Hkv, D], v: [Skv, Hkv, D] -> [Sq, Hq * D].
    """
    sq, hq, d = q.shape
    skv, hkv, _ = k.shape
    rep = hq // hkv
    scale = np.float32(d ** -0.5)

    # [Hq, Sq, D] and [Hq, Skv, D]
    qh = np.transpose(q.astype(np.float32, copy=False), (1, 0, 2))
    kh = np.repeat(np.transpose(k.astype(np.float32, copy=False), (1, 0, 2)), rep, axis=0)
    vh = np.repeat(np.transpose(v.astype(np.float32, copy=False), (1, 0, 2)), rep, axis=0)

    scores = np.matmul(qh, np.transpose(kh, (0, 2, 1))) * scale  # [Hq, Sq, Skv]

    # Build mask [Sq, Skv]
    rows = positions_q[:, None]
    cols = positions_kv[None, :]
    allowed = np.ones((sq, skv), dtype=bool)
    if causal:
        allowed &= cols <= rows
    if sliding_window is not None:
        allowed &= cols > rows - sliding_window

    scores = np.where(allowed[None, :, :], scores, np.float32(-1e30))
    m = np.max(scores, axis=-1, keepdims=True)
    ex = np.exp(scores - m)
    probs = ex / np.sum(ex, axis=-1, keepdims=True)
    out = np.matmul(probs, vh)  # [Hq, Sq, D]
    return np.transpose(out, (1, 0, 2)).reshape(sq, hq * d)


# ---------------------------------------------------------------------------
# Zero-Copy Safetensors Memory-Mapped Reader
# ---------------------------------------------------------------------------
_SAFETENSORS_DTYPE_INFO = {
    "F32": (np.float32, 4),
    "F16": (np.float16, 2),
    "BF16": (np.uint16, 2),
    "U8": (np.uint8, 1),
    "F8_E4M3": (np.uint8, 1),
    "I32": (np.int32, 4),
    "I16": (np.int16, 2),
    "I64": (np.int64, 8),
    "U64": (np.uint64, 8),
}


@dataclass(frozen=True)
class TensorInfo:
    name: str
    dtype: str
    shape: tuple[int, ...]
    offset: int
    nbytes: int


class SafetensorsMmap:
    """Zero-copy read-only mmap reader for multi-GB safetensors shards."""

    def __init__(self, path: Path):
        self.path = Path(path).resolve(strict=True)
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            raw_hdr = json.loads(f.read(hdr_len).decode("utf-8"))
        self.header_bytes = int(hdr_len)
        self.data_offset = 8 + hdr_len
        self.metadata: dict[str, Any] = raw_hdr.pop("__metadata__", {})
        self.tensors: dict[str, TensorInfo] = {}
        for name, info in raw_hdr.items():
            start, end = info["data_offsets"]
            self.tensors[name] = TensorInfo(
                name=name,
                dtype=str(info["dtype"]),
                shape=tuple(int(d) for d in info["shape"]),
                offset=self.data_offset + int(start),
                nbytes=int(end - start),
            )
        self._mm = np.memmap(self.path, dtype=np.uint8, mode="r")

    def close(self) -> None:
        mm = getattr(self._mm, "_mmap", None)
        self._mm = None
        if mm is not None:
            mm.close()

    def __enter__(self) -> "SafetensorsMmap":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def raw_view(self, name: str) -> tuple[np.ndarray, TensorInfo]:
        """Return a zero-copy memmap view of `name` in its native storage dtype (BF16 -> uint16)."""
        ti = self.tensors[name]
        np_dt, _ = _SAFETENSORS_DTYPE_INFO[ti.dtype]
        buf = self._mm[ti.offset : ti.offset + ti.nbytes]
        return buf.view(np_dt).reshape(ti.shape), ti

    def read_f32(self, name: str) -> np.ndarray:
        """Read tensor into a contiguous float32 array (converts BF16/F16 cleanly)."""
        view, ti = self.raw_view(name)
        if ti.dtype == "F32":
            return np.array(view, dtype=np.float32, copy=True)
        if ti.dtype == "BF16":
            return bf16_to_f32(np.array(view, dtype=np.uint16, copy=True))
        if ti.dtype == "F16":
            return np.array(view, dtype=np.float32, copy=True)
        raise ValueError(f"Cannot read_f32 dtype={ti.dtype} for {name}")

    def read_axis0_slice(self, name: str, idx: int) -> tuple[np.ndarray, int, int]:
        """Zero-copy NVMe page-in of ONLY `tensor[idx]` along axis 0.
        Returns `(contiguous_array, absolute_file_offset, nbytes)`.
        """
        ti = self.tensors[name]
        np_dt, _ = _SAFETENSORS_DTYPE_INFO[ti.dtype]
        n0 = ti.shape[0]
        if not (0 <= idx < n0):
            raise IndexError(f"{name}: idx={idx} out of range [0, {n0})")
        per_slice = ti.nbytes // n0
        abs_off = ti.offset + idx * per_slice
        raw = np.array(self._mm[abs_off : abs_off + per_slice], copy=True)
        return raw.view(np_dt).reshape(ti.shape[1:]), abs_off, per_slice


# ---------------------------------------------------------------------------
# Compute Backend: Native Windows/Linux ROCm HIP (`gfx1151`) + Pure NumPy Fallback
# ---------------------------------------------------------------------------
class ComputeEngine:
    """Unified linear compute backend (`hip` on Radeon 8060S gfx1151, or `numpy` CPU)."""

    def __init__(self, backend: str = "auto", dll_path: Path | None = None):
        self.requested_backend = backend
        self.backend = "numpy"
        self.device_name = "CPU (NumPy)"
        self.vram_free_bytes = 0
        self.vram_total_bytes = 0
        self._dll = None
        # Reusable scratch device buffers to avoid per-call hipMalloc/hipFree overhead
        self._scratch: dict[str, tuple[int, int]] = {}  # key -> (dev_ptr, capacity_bytes)
        self._pinned: dict[str, tuple[int, int]] = {}   # key -> (dev_ptr, nbytes)

        if backend in ("auto", "hip"):
            cand = dll_path or (Path(__file__).resolve().parent / "ergo_hip_kernels.dll")
            if not cand.exists():
                cand = Path(__file__).resolve().parent / "libergo_hip_kernels.so"
            if cand.exists():
                try:
                    self._init_hip(cand)
                except Exception as exc:
                    if backend == "hip":
                        raise RuntimeError(f"Requested --backend hip failed: {exc}") from exc
            elif backend == "hip":
                raise FileNotFoundError(f"HIP DLL not found at {cand}")

    def _init_hip(self, dll_path: Path) -> None:
        if os.name == "nt":
            hip_root = os.environ.get("HIP_PATH") or r"C:\Program Files\AMD\ROCm\7.2"
            hip_bin = Path(hip_root) / "bin"
            if hip_bin.is_dir():
                os.add_dll_directory(str(hip_bin))
        dll = ctypes.CDLL(str(dll_path))
        dll.ergo_hip_init.argtypes = [
            ctypes.c_char_p, ctypes.c_int,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
        ]
        dll.ergo_hip_init.restype = ctypes.c_int
        dll.ergo_hip_malloc.argtypes = [ctypes.c_size_t]
        dll.ergo_hip_malloc.restype = ctypes.c_void_p
        dll.ergo_hip_free.argtypes = [ctypes.c_void_p]
        dll.ergo_hip_free.restype = ctypes.c_int
        dll.ergo_hip_h2d.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        dll.ergo_hip_h2d.restype = ctypes.c_int
        dll.ergo_hip_d2h.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
        dll.ergo_hip_d2h.restype = ctypes.c_int
        dll.ergo_hip_sync.argtypes = []
        dll.ergo_hip_sync.restype = ctypes.c_int
        dll.ergo_hip_bf16_linear.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ]
        dll.ergo_hip_bf16_linear.restype = ctypes.c_int
        dll.ergo_hip_bf16_linear_kn.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ]
        dll.ergo_hip_bf16_linear_kn.restype = ctypes.c_int
        dll.ergo_hip_mxfp4_linear.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ]
        dll.ergo_hip_mxfp4_linear.restype = ctypes.c_int
        dll.ergo_hip_mxfp8_linear.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
            ctypes.c_int, ctypes.c_int, ctypes.c_int,
        ]
        dll.ergo_hip_mxfp8_linear.restype = ctypes.c_int

        name_buf = ctypes.create_string_buffer(256)
        fb, tb = ctypes.c_uint64(0), ctypes.c_uint64(0)
        rc = dll.ergo_hip_init(name_buf, 256, ctypes.byref(fb), ctypes.byref(tb))
        if rc != 0:
            raise RuntimeError(f"ergo_hip_init returned {rc}")
        self._dll = dll
        self.backend = "hip"
        self.device_name = name_buf.value.decode("utf-8", errors="replace")
        self.vram_free_bytes = int(fb.value)
        self.vram_total_bytes = int(tb.value)

    def _ensure_scratch(self, key: str, nbytes: int) -> int:
        assert self._dll is not None
        ptr, cap = self._scratch.get(key, (0, 0))
        if cap >= nbytes and ptr:
            return ptr
        if ptr:
            self._dll.ergo_hip_free(ptr)
        alloc_size = max(nbytes, 64 * 1024)
        new_ptr = self._dll.ergo_hip_malloc(alloc_size)
        if not new_ptr:
            raise MemoryError(f"hipMalloc({alloc_size:,} B) failed for scratch '{key}'")
        self._scratch[key] = (new_ptr, alloc_size)
        return new_ptr

    def _get_or_pin(self, pin_key: str, host_arr: np.ndarray) -> int:
        assert self._dll is not None
        hit = self._pinned.get(pin_key)
        if hit is not None:
            return hit[0]
        arr_c = np.ascontiguousarray(host_arr)
        ptr = self._dll.ergo_hip_malloc(arr_c.nbytes)
        if not ptr:
            raise MemoryError(f"hipMalloc({arr_c.nbytes:,} B) failed pinning '{pin_key}'")
        if self._dll.ergo_hip_h2d(ptr, arr_c.ctypes.data, arr_c.nbytes) != 0:
            self._dll.ergo_hip_free(ptr)
            raise RuntimeError(f"hipMemcpy H2D failed pinning '{pin_key}'")
        self._pinned[pin_key] = (ptr, arr_c.nbytes)
        return ptr

    def pinned_vram_bytes(self) -> int:
        return sum(nb for _, nb in self._pinned.values())

    def close(self) -> None:
        if self._dll is not None:
            for ptr, _ in list(self._scratch.values()):
                if ptr:
                    self._dll.ergo_hip_free(ptr)
            for ptr, _ in list(self._pinned.values()):
                if ptr:
                    self._dll.ergo_hip_free(ptr)
            self._scratch.clear()
            self._pinned.clear()

    def bf16_linear(
        self,
        x: np.ndarray,
        w_bf16_nk: np.ndarray,
        chunk_rows: int = 32768,
        pin_key: str | None = None,
    ) -> np.ndarray:
        """Compute Y[M, N] = X[M, K] @ bf16(W[N, K])^T in float32.
        Automatically chunks tall matrices (e.g. LM head N=262144 in 512 MiB chunks) and
        optionally pins chunks directly in Radeon 8060S VRAM via `pin_key`.
        """
        x2d = np.ascontiguousarray(x, dtype=np.float32)
        squeeze = x2d.ndim == 1
        if squeeze:
            x2d = x2d[None, :]
        m, k = x2d.shape
        n, wk = w_bf16_nk.shape
        assert wk == k, f"bf16_linear dim mismatch: X=[{m},{k}] vs W=[{n},{wk}]"

        if self.backend == "hip":
            assert self._dll is not None
            dX = self._ensure_scratch("X", x2d.nbytes)
            assert self._dll.ergo_hip_h2d(dX, x2d.ctypes.data, x2d.nbytes) == 0
            out = np.empty((m, n), dtype=np.float32)
            for ci, r0 in enumerate(range(0, n, chunk_rows)):
                r1 = min(r0 + chunk_rows, n)
                nr = r1 - r0
                if pin_key is not None:
                    ckey = f"{pin_key}#{ci}"
                    if ckey in self._pinned:
                        dW = self._pinned[ckey][0]
                    else:
                        dW = self._get_or_pin(ckey, np.ascontiguousarray(w_bf16_nk[r0:r1], dtype=np.uint16))
                else:
                    w_chunk = np.ascontiguousarray(w_bf16_nk[r0:r1], dtype=np.uint16)
                    dW = self._ensure_scratch("W", w_chunk.nbytes)
                    assert self._dll.ergo_hip_h2d(dW, w_chunk.ctypes.data, w_chunk.nbytes) == 0
                dY = self._ensure_scratch("Y", m * nr * 4)
                assert self._dll.ergo_hip_bf16_linear(dW, dX, dY, m, nr, k) == 0
                assert self._dll.ergo_hip_sync() == 0
                y_chunk = np.empty((m, nr), dtype=np.float32)
                assert self._dll.ergo_hip_d2h(y_chunk.ctypes.data, dY, y_chunk.nbytes) == 0
                out[:, r0:r1] = y_chunk
            return out[0] if squeeze else out

        # Pure NumPy chunked path (avoids giant 8.5 GB FP32 allocation on LM head!)
        out = np.empty((m, n), dtype=np.float32)
        for r0 in range(0, n, chunk_rows):
            r1 = min(r0 + chunk_rows, n)
            w_f32 = bf16_to_f32(np.ascontiguousarray(w_bf16_nk[r0:r1], dtype=np.uint16))
            out[:, r0:r1] = x2d @ w_f32.T
        return out[0] if squeeze else out

    def bf16_linear_kn(
        self,
        x: np.ndarray,
        w_bf16_kn: np.ndarray,
        pin_key: str | None = None,
    ) -> np.ndarray:
        """Compute Y[M, N] = X[M, K] @ bf16(W[K, N]) in float32 (for checkpoint [in, out] tensors)."""
        x2d = np.ascontiguousarray(x, dtype=np.float32)
        squeeze = x2d.ndim == 1
        if squeeze:
            x2d = x2d[None, :]
        m, k = x2d.shape
        wk, n = w_bf16_kn.shape
        assert wk == k, f"bf16_linear_kn dim mismatch: X=[{m},{k}] vs W=[{wk},{n}]"

        if self.backend == "hip":
            assert self._dll is not None
            dX = self._ensure_scratch("X", x2d.nbytes)
            assert self._dll.ergo_hip_h2d(dX, x2d.ctypes.data, x2d.nbytes) == 0
            if pin_key is not None:
                if pin_key in self._pinned:
                    dW = self._pinned[pin_key][0]
                else:
                    dW = self._get_or_pin(pin_key, np.ascontiguousarray(w_bf16_kn, dtype=np.uint16))
            else:
                w_c = np.ascontiguousarray(w_bf16_kn, dtype=np.uint16)
                dW = self._ensure_scratch("W", w_c.nbytes)
                assert self._dll.ergo_hip_h2d(dW, w_c.ctypes.data, w_c.nbytes) == 0
            dY = self._ensure_scratch("Y", m * n * 4)
            assert self._dll.ergo_hip_bf16_linear_kn(dW, dX, dY, m, n, k) == 0
            assert self._dll.ergo_hip_sync() == 0
            out = np.empty((m, n), dtype=np.float32)
            assert self._dll.ergo_hip_d2h(out.ctypes.data, dY, out.nbytes) == 0
            return out[0] if squeeze else out

        w_f32 = bf16_to_f32(np.ascontiguousarray(w_bf16_kn, dtype=np.uint16))
        out = x2d @ w_f32
        return out[0] if squeeze else out

    def mxfp4_linear(
        self,
        x: np.ndarray,
        w_packed_u8: np.ndarray,
        s_e8m0_u8: np.ndarray,
        hi_first: bool = False,
    ) -> np.ndarray:
        """Compute Y[M, N] = X[M, K] @ dequant_mxfp4(W[N, K//2], S[N, K//32])^T."""
        x2d = np.ascontiguousarray(x, dtype=np.float32)
        squeeze = x2d.ndim == 1
        if squeeze:
            x2d = x2d[None, :]
        m, k = x2d.shape
        n, half_k = w_packed_u8.shape
        assert half_k * 2 == k, f"mxfp4_linear dim mismatch: X=[{m},{k}] vs W=[{n},{half_k}]"

        if self.backend == "hip":
            assert self._dll is not None
            w_c = np.ascontiguousarray(w_packed_u8, dtype=np.uint8)
            s_c = np.ascontiguousarray(s_e8m0_u8, dtype=np.uint8)
            dX = self._ensure_scratch("X", x2d.nbytes)
            dW = self._ensure_scratch("W", w_c.nbytes)
            dS = self._ensure_scratch("S", s_c.nbytes)
            dY = self._ensure_scratch("Y", m * n * 4)
            assert self._dll.ergo_hip_h2d(dX, x2d.ctypes.data, x2d.nbytes) == 0
            assert self._dll.ergo_hip_h2d(dW, w_c.ctypes.data, w_c.nbytes) == 0
            assert self._dll.ergo_hip_h2d(dS, s_c.ctypes.data, s_c.nbytes) == 0
            assert self._dll.ergo_hip_mxfp4_linear(dW, dS, dX, dY, m, n, k, 1 if hi_first else 0) == 0
            assert self._dll.ergo_hip_sync() == 0
            out = np.empty((m, n), dtype=np.float32)
            assert self._dll.ergo_hip_d2h(out.ctypes.data, dY, out.nbytes) == 0
            return out[0] if squeeze else out

        w_f32 = dequant_mxfp4_block32(w_packed_u8, s_e8m0_u8, hi_first=hi_first)
        out = x2d @ w_f32.T
        return out[0] if squeeze else out

    def mxfp8_linear(
        self,
        x: np.ndarray,
        w_fp8_u8: np.ndarray,
        s_e8m0_u8: np.ndarray,
    ) -> np.ndarray:
        """Compute Y[M, N] = X[M, K] @ dequant_mxfp8(W[N, K], S[N, K//32])^T."""
        x2d = np.ascontiguousarray(x, dtype=np.float32)
        squeeze = x2d.ndim == 1
        if squeeze:
            x2d = x2d[None, :]
        m, k = x2d.shape
        n, wk = w_fp8_u8.shape
        assert wk == k, f"mxfp8_linear dim mismatch: X=[{m},{k}] vs W=[{n},{wk}]"

        if self.backend == "hip":
            assert self._dll is not None
            w_c = np.ascontiguousarray(w_fp8_u8, dtype=np.uint8)
            s_c = np.ascontiguousarray(s_e8m0_u8, dtype=np.uint8)
            dX = self._ensure_scratch("X", x2d.nbytes)
            dW = self._ensure_scratch("W", w_c.nbytes)
            dS = self._ensure_scratch("S", s_c.nbytes)
            dY = self._ensure_scratch("Y", m * n * 4)
            assert self._dll.ergo_hip_h2d(dX, x2d.ctypes.data, x2d.nbytes) == 0
            assert self._dll.ergo_hip_h2d(dW, w_c.ctypes.data, w_c.nbytes) == 0
            assert self._dll.ergo_hip_h2d(dS, s_c.ctypes.data, s_c.nbytes) == 0
            assert self._dll.ergo_hip_mxfp8_linear(dW, dS, dX, dY, m, n, k) == 0
            assert self._dll.ergo_hip_sync() == 0
            out = np.empty((m, n), dtype=np.float32)
            assert self._dll.ergo_hip_d2h(out.ctypes.data, dY, out.nbytes) == 0
            return out[0] if squeeze else out

        w_f32 = dequant_mxfp8_block32(w_fp8_u8, s_e8m0_u8)
        out = x2d @ w_f32.T
        return out[0] if squeeze else out


def now_ms() -> float:
    return time.perf_counter() * 1000.0
