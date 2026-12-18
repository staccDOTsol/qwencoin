#!/usr/bin/env python3
"""Spec-Exact OCP Microscaling (MX v1.0) Codec & Precision-Floor Quantizers.

Pure NumPy + Python stdlib implementation (zero external ML frameworks) of the
Open Compute Project (OCP) Microscaling Formats (MX) Specification v1.0:

  - MXFP4 (`E2M1` element + shared `E8M0` scale, block size 32)  -> Amazon Ergo (`Ergo`)
  - MXFP8 (`E4M3` element + shared `E8M0` scale, block size 32)  -> Amazon Ergo (`Ergo-mxfp8`)
  - MXFP8 (`E5M2` element + shared `E8M0` scale, block size 32)  -> IEEE-style FP8 variant

Also supports:
  - Arbitrary microscaling block sizes (e.g. `B = 4, 8, 16, 32, 64`)
  - Scale format comparison: OCP `E8M0` power-of-2 (both Section 6.3 `ocp_floor` and
    non-clipping `ceil` exponent selection) vs symmetric `FP16` affine scale
  - Rounding modes: IEEE-754 `rne` (round-to-nearest-even, OCP MX v1.0 default) and
    `rnaz` (round-half-away-from-zero)
  - Bit-packed MXFP4 nibble storage (`4.25 bits/weight` at `B=32`) and MXFP8 byte
    storage (`8.25 bits/weight` at `B=32`)
  - Precision-floor reference quantizers (`BF16`, `FP16`, `TF32`, per-block signed `INT`,
    unscaled clamping signed `INT_b`, and variable-mantissa IEEE-754 sweeps)
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal

import numpy as np

FormatName = Literal["e2m1", "mxfp4", "e4m3", "mxfp8_e4m3", "e5m2", "mxfp8_e5m2"]
ScaleFormat = Literal["e8m0", "fp16"]
RoundingMode = Literal["rne", "rnaz"]
ScaleMode = Literal["ocp_floor", "ceil"]


@dataclass(frozen=True)
class FloatFormatSpec:
    """Bit-level definition of an OCP MX element format."""

    name: str
    ebits: int
    mbits: int
    exp_bias: int
    emax: int
    max_normal: float
    min_positive_subnormal: float
    min_positive_normal: float
    has_inf: bool
    has_nan: bool
    code_bits: int


FP4_E2M1 = FloatFormatSpec(
    name="e2m1",
    ebits=2,
    mbits=1,
    exp_bias=1,
    emax=2,
    max_normal=6.0,
    min_positive_subnormal=0.5,
    min_positive_normal=1.0,
    has_inf=False,
    has_nan=False,
    code_bits=4,
)

FP8_E4M3 = FloatFormatSpec(
    name="e4m3",
    ebits=4,
    mbits=3,
    exp_bias=7,
    emax=8,
    max_normal=448.0,
    min_positive_subnormal=2.0**-9,
    min_positive_normal=2.0**-6,
    has_inf=False,
    has_nan=True,
    code_bits=8,
)

FP8_E5M2 = FloatFormatSpec(
    name="e5m2",
    ebits=5,
    mbits=2,
    exp_bias=15,
    emax=15,
    max_normal=57344.0,
    min_positive_subnormal=2.0**-16,
    min_positive_normal=2.0**-14,
    has_inf=True,
    has_nan=True,
    code_bits=8,
)

_FORMAT_ALIASES: dict[str, FloatFormatSpec] = {
    "e2m1": FP4_E2M1,
    "fp4_e2m1": FP4_E2M1,
    "mxfp4": FP4_E2M1,
    "mxfp4_e2m1": FP4_E2M1,
    "e4m3": FP8_E4M3,
    "fp8_e4m3": FP8_E4M3,
    "e4m3fn": FP8_E4M3,
    "mxfp8": FP8_E4M3,
    "mxfp8_e4m3": FP8_E4M3,
    "e5m2": FP8_E5M2,
    "fp8_e5m2": FP8_E5M2,
    "mxfp8_e5m2": FP8_E5M2,
}


def resolve_format(fmt: str | FloatFormatSpec) -> FloatFormatSpec:
    """Resolve a format name or spec alias into a canonical `FloatFormatSpec`."""
    if isinstance(fmt, FloatFormatSpec):
        return fmt
    key = fmt.strip().lower().replace("-", "_")
    if key not in _FORMAT_ALIASES:
        raise ValueError(f"Unsupported MX element format: {fmt!r}")
    return _FORMAT_ALIASES[key]


# ---------------------------------------------------------------------------
# Exact OCP MX v1.0 Bit-Decode Lookup Tables
# ---------------------------------------------------------------------------
def _build_e2m1_decode_table() -> np.ndarray:
    """Build exact 16-entry FP4 E2M1 decode table (OCP MX v1.0 Table 5)."""
    tbl = np.empty(16, dtype=np.float32)
    for code in range(16):
        s = (code >> 3) & 1
        e = (code >> 1) & 3
        m = code & 1
        mag = (0.5 * m) if e == 0 else ((1.0 + 0.5 * m) * (2.0 ** (e - 1)))
        tbl[code] = np.float32(-mag if s else mag)
    return tbl


def _build_e4m3_decode_table() -> np.ndarray:
    """Build exact 256-entry FP8 E4M3 (E4M3FN) decode table (OCP MX v1.0 Table 5)."""
    tbl = np.empty(256, dtype=np.float32)
    for code in range(256):
        s = (code >> 7) & 1
        e = (code >> 3) & 0xF
        m = code & 0x7
        if e == 15 and m == 7:
            tbl[code] = np.float32(np.nan)
        elif e == 0:
            mag = (m / 8.0) * (2.0 ** (1 - 7))
            tbl[code] = np.float32(-mag if s else mag)
        else:
            mag = (1.0 + m / 8.0) * (2.0 ** (e - 7))
            tbl[code] = np.float32(-mag if s else mag)
    return tbl


def _build_e5m2_decode_table() -> np.ndarray:
    """Build exact 256-entry FP8 E5M2 decode table (OCP MX v1.0 Table 5)."""
    tbl = np.empty(256, dtype=np.float32)
    for code in range(256):
        s = (code >> 7) & 1
        e = (code >> 2) & 0x1F
        m = code & 0x3
        if e == 31:
            if m == 0:
                tbl[code] = np.float32(-np.inf if s else np.inf)
            else:
                tbl[code] = np.float32(np.nan)
        elif e == 0:
            mag = (m / 4.0) * (2.0 ** (1 - 15))
            tbl[code] = np.float32(-mag if s else mag)
        else:
            mag = (1.0 + m / 4.0) * (2.0 ** (e - 15))
            tbl[code] = np.float32(-mag if s else mag)
    return tbl


def _build_e8m0_decode_tables() -> tuple[np.ndarray, np.ndarray]:
    """Build exact 256-entry E8M0 scale decode tables (`2^(u-127)` for `u<255`, `NaN` for `255`)."""
    f64 = np.empty(256, dtype=np.float64)
    f32 = np.empty(256, dtype=np.float32)
    for u in range(255):
        v = float(np.ldexp(1.0, u - 127))
        f64[u] = v
        f32[u] = np.float32(v)
    f64[255] = np.nan
    f32[255] = np.float32(np.nan)
    return f32, f64


E2M1_DECODE_TABLE: np.ndarray = _build_e2m1_decode_table()
E4M3_DECODE_TABLE: np.ndarray = _build_e4m3_decode_table()
E5M2_DECODE_TABLE: np.ndarray = _build_e5m2_decode_table()
E8M0_DECODE_TABLE_F32, E8M0_DECODE_TABLE_F64 = _build_e8m0_decode_tables()

# Make LUTs read-only to prevent accidental mutation.
for _tbl in (
    E2M1_DECODE_TABLE,
    E4M3_DECODE_TABLE,
    E5M2_DECODE_TABLE,
    E8M0_DECODE_TABLE_F32,
    E8M0_DECODE_TABLE_F64,
):
    _tbl.setflags(write=False)


# ---------------------------------------------------------------------------
# E8M0 Shared Scale Helpers
# ---------------------------------------------------------------------------
def encode_e8m0(exp_unbiased: np.ndarray | int) -> np.ndarray:
    """Encode unbiased integer exponents in `[-127, 127]` to E8M0 `uint8` codes (`0..254`)."""
    arr = np.asarray(exp_unbiased)
    if np.issubdtype(arr.dtype, np.floating):
        is_nan = np.isnan(arr)
        clipped = np.clip(np.where(is_nan, 0.0, arr), -127.0, 127.0).astype(np.int32)
        out = (clipped + 127).astype(np.uint8)
        out = np.where(is_nan, np.uint8(255), out)
        return out
    clipped = np.clip(arr.astype(np.int32), -127, 127)
    return (clipped + 127).astype(np.uint8)


def decode_e8m0(codes: np.ndarray, *, dtype: np.dtype | type = np.float32) -> np.ndarray:
    """Decode E8M0 `uint8` codes (`0..255`) to exact power-of-two float scales (`255 -> NaN`)."""
    idx = np.asarray(codes, dtype=np.uint8)
    if np.dtype(dtype) == np.float64:
        return E8M0_DECODE_TABLE_F64[idx]
    return E8M0_DECODE_TABLE_F32[idx]


# ---------------------------------------------------------------------------
# Scalar Element Encode / Decode (Exact IEEE-754 RNE & RNAZ)
# ---------------------------------------------------------------------------
def decode_e2m1(codes: np.ndarray) -> np.ndarray:
    """Decode 4-bit E2M1 codes (`0..15` in `uint8`) to `float32`."""
    return E2M1_DECODE_TABLE[np.asarray(codes, dtype=np.uint8) & np.uint8(0x0F)]


def decode_e4m3(codes: np.ndarray) -> np.ndarray:
    """Decode 8-bit E4M3 codes (`0..255` in `uint8`) to `float32`."""
    return E4M3_DECODE_TABLE[np.asarray(codes, dtype=np.uint8)]


def decode_e5m2(codes: np.ndarray) -> np.ndarray:
    """Decode 8-bit E5M2 codes (`0..255` in `uint8`) to `float32`."""
    return E5M2_DECODE_TABLE[np.asarray(codes, dtype=np.uint8)]


def encode_e2m1(x: np.ndarray, *, rounding: RoundingMode = "rne") -> np.ndarray:
    """Quantize `float32` array to 4-bit OCP FP4 E2M1 codes (`0..15` stored in `uint8`).

    All finite values saturate to `±6.0` (codes `0x7` / `0xF`). Midpoints between
    consecutive representable magnitudes `{0, 0.5, 1, 1.5, 2, 3, 4, 6}` are
    `{0.25, 0.75, 1.25, 1.75, 2.5, 3.5, 5.0}`.
    """
    if rounding not in ("rne", "rnaz"):
        raise ValueError(f"Unsupported rounding mode: {rounding!r}")
    xf = np.asarray(x, dtype=np.float32)
    sign = (np.signbit(xf).astype(np.uint8)) << np.uint8(3)
    a = np.abs(xf)
    if rounding == "rne":
        # Codes 0,2,4,6 are even; 1,3,5,7 are odd -> ties break toward even code.
        mag = (
            (a > np.float32(0.25)).astype(np.uint8)
            + (a >= np.float32(0.75)).astype(np.uint8)
            + (a > np.float32(1.25)).astype(np.uint8)
            + (a >= np.float32(1.75)).astype(np.uint8)
            + (a > np.float32(2.50)).astype(np.uint8)
            + (a >= np.float32(3.50)).astype(np.uint8)
            + (a > np.float32(5.00)).astype(np.uint8)
        )
    else:
        mag = (
            (a >= np.float32(0.25)).astype(np.uint8)
            + (a >= np.float32(0.75)).astype(np.uint8)
            + (a >= np.float32(1.25)).astype(np.uint8)
            + (a >= np.float32(1.75)).astype(np.uint8)
            + (a >= np.float32(2.50)).astype(np.uint8)
            + (a >= np.float32(3.50)).astype(np.uint8)
            + (a >= np.float32(5.00)).astype(np.uint8)
        )
    return sign | mag


def encode_e4m3(
    x: np.ndarray,
    *,
    rounding: RoundingMode = "rne",
    saturate: bool = True,
) -> np.ndarray:
    """Quantize `float32` array to 8-bit OCP FP8 E4M3 (E4M3FN) `uint8` codes.

    Exact IEEE-754 bit-level rounding matching OCP FP8 / MX v1.0 Table 5:
      - No Inf; `0x7F`/`0xFF` are NaN.
      - Max finite normal is `±448.0` (`0x7E`/`0xFE`).
      - Subnormal step is `2^-9` (`0x01..0x07`), seamlessly meeting min normal `2^-6` (`0x08`).
    """
    if rounding not in ("rne", "rnaz"):
        raise ValueError(f"Unsupported rounding mode: {rounding!r}")
    xf = np.asarray(x, dtype=np.float32)
    u = xf.view(np.uint32)
    sign = ((u >> np.uint32(24)) & np.uint32(0x80)).astype(np.uint8)
    au = u & np.uint32(0x7FFFFFFF)

    is_nan = au > np.uint32(0x7F800000)
    is_inf = au == np.uint32(0x7F800000)
    # 2^-6 = 0x3C800000; 448.0 = 0x43E00000
    is_sub = au < np.uint32(0x3C800000)

    # Subnormal regime: exact multiples of 2^-9 -> scale by 2^9 = 512.0 (exact exponent shift)
    a_sub = np.where(is_sub, np.abs(xf), np.float32(0.0))
    scaled_sub = a_sub * np.float32(512.0)
    if rounding == "rne":
        sub_code = np.rint(scaled_sub).astype(np.uint8)
    else:
        fl = np.floor(scaled_sub)
        sub_code = (fl + ((scaled_sub - fl) >= np.float32(0.5))).astype(np.uint8)

    # Normal regime: rebias from 127 to 7 -> subtract (120 << 23) = 0x3C000000, drop 20 mantissa bits
    au_safe = np.where(is_sub | is_nan | is_inf, np.uint32(0x3C800000), au)
    if saturate:
        au_norm = np.minimum(au_safe, np.uint32(0x43E00000))
    else:
        au_norm = au_safe
    rebiased = au_norm - np.uint32(0x3C000000)
    if rounding == "rne":
        lsb = (rebiased >> np.uint32(20)) & np.uint32(1)
        rounded = rebiased + np.uint32(0x7FFFF) + lsb
    else:
        rounded = rebiased + np.uint32(0x80000)
    norm_shifted = rounded >> np.uint32(20)
    if saturate:
        norm_code = np.minimum(norm_shifted, np.uint32(0x7E)).astype(np.uint8)
        mag = np.where(is_sub, sub_code, norm_code)
        mag = np.where(is_inf, np.uint8(0x7E), mag)
    else:
        # Overflow above 464.0 (midpoint above 448.0 before NaN slot) maps to NaN (0x7F)
        norm_code = np.where(norm_shifted >= np.uint32(0x7F), np.uint8(0x7F), norm_shifted.astype(np.uint8))
        mag = np.where(is_sub, sub_code, norm_code)
        mag = np.where(is_inf, np.uint8(0x7F), mag)

    mag = np.where(is_nan, np.uint8(0x7F), mag)
    return sign | mag


def encode_e5m2(
    x: np.ndarray,
    *,
    rounding: RoundingMode = "rne",
    saturate: bool = True,
) -> np.ndarray:
    """Quantize `float32` array to 8-bit OCP FP8 E5M2 `uint8` codes.

    Exact IEEE-754 bit-level rounding matching OCP FP8 / MX v1.0 Table 5:
      - `0x7C`/`0xFC` are `±Inf`; `0x7D..0x7F`/`0xFD..0xFF` are NaN.
      - Max finite normal is `±57344.0` (`0x7B`/`0xFB`).
      - Subnormal step is `2^-16` (`0x01..0x03`), seamlessly meeting min normal `2^-14` (`0x04`).
    """
    if rounding not in ("rne", "rnaz"):
        raise ValueError(f"Unsupported rounding mode: {rounding!r}")
    xf = np.asarray(x, dtype=np.float32)
    u = xf.view(np.uint32)
    sign = ((u >> np.uint32(24)) & np.uint32(0x80)).astype(np.uint8)
    au = u & np.uint32(0x7FFFFFFF)

    is_nan = au > np.uint32(0x7F800000)
    is_inf = au == np.uint32(0x7F800000)
    # 2^-14 = 0x38800000; 57344.0 = 0x47600000
    is_sub = au < np.uint32(0x38800000)

    a_sub = np.where(is_sub, np.abs(xf), np.float32(0.0))
    scaled_sub = a_sub * np.float32(65536.0)
    if rounding == "rne":
        sub_code = np.rint(scaled_sub).astype(np.uint8)
    else:
        fl = np.floor(scaled_sub)
        sub_code = (fl + ((scaled_sub - fl) >= np.float32(0.5))).astype(np.uint8)

    # Normal regime: rebias from 127 to 15 -> subtract (112 << 23) = 0x38000000, drop 21 mantissa bits
    au_safe = np.where(is_sub | is_nan | is_inf, np.uint32(0x38800000), au)
    if saturate:
        au_norm = np.minimum(au_safe, np.uint32(0x47600000))
    else:
        au_norm = au_safe
    rebiased = au_norm - np.uint32(0x38000000)
    if rounding == "rne":
        lsb = (rebiased >> np.uint32(21)) & np.uint32(1)
        rounded = rebiased + np.uint32(0xFFFFF) + lsb
    else:
        rounded = rebiased + np.uint32(0x100000)
    norm_shifted = rounded >> np.uint32(21)
    if saturate:
        norm_code = np.minimum(norm_shifted, np.uint32(0x7B)).astype(np.uint8)
        mag = np.where(is_sub, sub_code, norm_code)
        mag = np.where(is_inf, np.uint8(0x7C), mag)
    else:
        norm_code = np.where(norm_shifted >= np.uint32(0x7C), np.uint8(0x7C), norm_shifted.astype(np.uint8))
        mag = np.where(is_sub, sub_code, norm_code)
        mag = np.where(is_inf, np.uint8(0x7C), mag)

    mag = np.where(is_nan, np.uint8(0x7E), mag)
    return sign | mag


# ---------------------------------------------------------------------------
# MXFP4 Nibble Packing (2 elements per byte, OCP / Ergo packed layout)
# ---------------------------------------------------------------------------
def pack_fp4_nibbles(codes: np.ndarray) -> np.ndarray:
    """Pack 4-bit E2M1 codes (`0..15` in `uint8`) along the last axis: low=even, high=odd."""
    c = np.asarray(codes, dtype=np.uint8) & np.uint8(0x0F)
    if c.shape[-1] % 2 != 0:
        pad_width = [(0, 0)] * c.ndim
        pad_width[-1] = (0, 1)
        c = np.pad(c, pad_width, mode="constant", constant_values=0)
    low = c[..., 0::2]
    high = c[..., 1::2]
    return (low | (high << np.uint8(4))).astype(np.uint8)


def unpack_fp4_nibbles(packed: np.ndarray, orig_last_dim: int) -> np.ndarray:
    """Unpack byte-packed 4-bit E2M1 nibbles back to `uint8` codes of last dim `orig_last_dim`."""
    p = np.asarray(packed, dtype=np.uint8)
    out = np.empty(p.shape[:-1] + (p.shape[-1] * 2,), dtype=np.uint8)
    out[..., 0::2] = p & np.uint8(0x0F)
    out[..., 1::2] = (p >> np.uint8(4)) & np.uint8(0x0F)
    return out[..., :orig_last_dim]


# ---------------------------------------------------------------------------
# OCP MX v1.0 Microscaling Block Codec
# ---------------------------------------------------------------------------
@dataclass
class MXQuantizedTensor:
    """Packed microscaling tensor with shared per-block scales and element payloads."""

    fmt: FloatFormatSpec
    block_size: int
    scale_fmt: ScaleFormat
    rounding: RoundingMode
    scale_mode: ScaleMode
    orig_shape: tuple[int, ...]
    padded_last_dim: int
    scales: np.ndarray  # uint8 (E8M0) or float16 (affine), shape = orig_shape[:-1] + (n_blocks,)
    payload: np.ndarray  # uint8 packed nibbles (E2M1) or uint8 codes (E4M3 / E5M2)

    @property
    def nbytes(self) -> int:
        return int(self.scales.nbytes + self.payload.nbytes)

    @property
    def bits_per_element(self) -> float:
        elems = int(np.prod(self.orig_shape)) if self.orig_shape else 1
        return (self.nbytes * 8.0) / max(elems, 1)


def _compute_e8m0_scales(
    blocks: np.ndarray,
    spec: FloatFormatSpec,
    scale_mode: ScaleMode,
) -> np.ndarray:
    """Compute OCP MX v1.0 shared E8M0 `uint8` scales for blocks shaped `(..., n_blocks, B)`."""
    has_nan_or_inf = np.any(~np.isfinite(blocks), axis=-1)
    safe = np.where(np.isfinite(blocks), np.abs(blocks), np.float32(0.0))
    max_abs = np.max(safe, axis=-1)  # float32, >= 0

    is_zero = (max_abs == np.float32(0.0)) & (~has_nan_or_inf)
    nz_max = np.where(is_zero | has_nan_or_inf, np.float32(1.0), max_abs)

    if scale_mode == "ocp_floor":
        # OCP MX v1.0 Section 6.3: shared_exp = floor(log2(max_abs)) - emax_elem
        # Exact IEEE-754 exponent extraction via frexp: floor(log2(x)) == frexp(x)[1] - 1.
        _, exp2 = np.frexp(nz_max)
        shared_exp = (exp2.astype(np.int32) - 1) - spec.emax
    elif scale_mode == "ceil":
        # Non-clipping power-of-2 variant: smallest 2^k >= max_abs / max_normal
        ratio = nz_max.astype(np.float64) / float(spec.max_normal)
        mant, exp2 = np.frexp(ratio)
        # ratio = mant * 2^exp2 with 0.5 <= mant < 1.0:
        #   if mant == 0.5 -> ratio == 2^(exp2 - 1) exactly -> ceil(log2) = exp2 - 1
        #   if mant >  0.5 -> 2^(exp2 - 1) < ratio < 2^exp2 -> ceil(log2) = exp2
        shared_exp = np.where(mant == 0.5, exp2 - 1, exp2).astype(np.int32)
    else:
        raise ValueError(f"Unsupported scale_mode: {scale_mode!r}")

    shared_exp = np.where(is_zero, 0, shared_exp)  # unbiased 0 -> scale = 1.0 (u=127)
    codes = encode_e8m0(shared_exp)
    codes = np.where(has_nan_or_inf, np.uint8(255), codes)
    return codes


def _compute_fp16_affine_scales(blocks: np.ndarray, spec: FloatFormatSpec) -> np.ndarray:
    """Compute symmetric FP16 affine per-block scales `fp16(max_abs / max_normal)`."""
    has_nan_or_inf = np.any(~np.isfinite(blocks), axis=-1)
    safe = np.where(np.isfinite(blocks), np.abs(blocks), np.float32(0.0))
    max_abs = np.max(safe, axis=-1).astype(np.float64)
    raw = max_abs / float(spec.max_normal)
    # Clamp tiny positive scales to min positive FP16 subnormal (2^-24) and zero blocks to 1.0
    min_fp16_pos = 2.0**-24
    raw = np.where(max_abs == 0.0, 1.0, np.maximum(raw, min_fp16_pos))
    scales = raw.astype(np.float16)
    scales = np.where(has_nan_or_inf, np.float16(np.nan), scales)
    return scales


def quantize_mxfp(
    x: np.ndarray,
    fmt: str | FloatFormatSpec = "e4m3",
    *,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "e8m0",
    rounding: RoundingMode = "rne",
    scale_mode: ScaleMode = "ocp_floor",
) -> MXQuantizedTensor:
    """Quantize a NumPy tensor into OCP MX v1.0 microscaling format along the last axis."""
    spec = resolve_format(fmt)
    if block_size <= 0:
        raise ValueError(f"block_size must be positive, got {block_size}")
    if scale_fmt not in ("e8m0", "fp16"):
        raise ValueError(f"Unsupported scale_fmt: {scale_fmt!r}")

    xf = np.asarray(x, dtype=np.float32)
    orig_shape = xf.shape
    if xf.ndim == 0:
        xf = xf.reshape(1)

    last_dim = xf.shape[-1]
    rem = last_dim % block_size
    pad_len = (block_size - rem) if rem else 0
    if pad_len:
        pad_width = [(0, 0)] * xf.ndim
        pad_width[-1] = (0, pad_len)
        xf_pad = np.pad(xf, pad_width, mode="constant", constant_values=np.float32(0.0))
    else:
        xf_pad = xf

    padded_last_dim = xf_pad.shape[-1]
    n_blocks = padded_last_dim // block_size
    blocks = xf_pad.reshape(xf_pad.shape[:-1] + (n_blocks, block_size))

    if scale_fmt == "e8m0":
        scales = _compute_e8m0_scales(blocks, spec, scale_mode)
        # Exact power-of-2 inverse scaling via ldexp (zero rounding error in exponent shift).
        # NaN blocks (scale == 255) are mapped to NaN in scaled values.
        is_nan_blk = scales == np.uint8(255)
        exp_shift = -(scales.astype(np.int32) - 127)
        exp_shift = np.where(is_nan_blk, 0, exp_shift)
        scaled = np.ldexp(blocks, exp_shift[..., None]).astype(np.float32)
        if np.any(is_nan_blk):
            scaled = np.where(is_nan_blk[..., None], np.float32(np.nan), scaled)
    else:
        scales = _compute_fp16_affine_scales(blocks, spec)
        scale_f32 = scales.astype(np.float32)[..., None]
        is_nan_blk = ~np.isfinite(scales)
        safe_scale = np.where(is_nan_blk[..., None], np.float32(1.0), scale_f32)
        scaled = (blocks / safe_scale).astype(np.float32)
        if np.any(is_nan_blk):
            scaled = np.where(is_nan_blk[..., None], np.float32(np.nan), scaled)

    if spec is FP4_E2M1:
        codes = encode_e2m1(scaled, rounding=rounding)
        payload = pack_fp4_nibbles(codes.reshape(xf_pad.shape))
    elif spec is FP8_E4M3:
        payload = encode_e4m3(scaled, rounding=rounding, saturate=True).reshape(xf_pad.shape)
    elif spec is FP8_E5M2:
        payload = encode_e5m2(scaled, rounding=rounding, saturate=True).reshape(xf_pad.shape)
    else:
        raise ValueError(f"Unsupported format spec: {spec}")

    return MXQuantizedTensor(
        fmt=spec,
        block_size=block_size,
        scale_fmt=scale_fmt,
        rounding=rounding,
        scale_mode=scale_mode,
        orig_shape=orig_shape,
        padded_last_dim=padded_last_dim,
        scales=scales,
        payload=payload,
    )


def dequantize_mxfp(q: MXQuantizedTensor) -> np.ndarray:
    """Dequantize an `MXQuantizedTensor` back to `float32` in its original shape."""
    if q.fmt is FP4_E2M1:
        codes = unpack_fp4_nibbles(q.payload, q.padded_last_dim)
        elem_f32 = decode_e2m1(codes)
    elif q.fmt is FP8_E4M3:
        elem_f32 = decode_e4m3(q.payload)
    elif q.fmt is FP8_E5M2:
        elem_f32 = decode_e5m2(q.payload)
    else:
        raise ValueError(f"Unsupported format spec: {q.fmt}")

    n_blocks = q.padded_last_dim // q.block_size
    blocks = elem_f32.reshape(elem_f32.shape[:-1] + (n_blocks, q.block_size))

    if q.scale_fmt == "e8m0":
        is_nan_blk = q.scales == np.uint8(255)
        exp_shift = np.where(is_nan_blk, 0, q.scales.astype(np.int32) - 127)
        recon = np.ldexp(blocks, exp_shift[..., None]).astype(np.float32)
        if np.any(is_nan_blk):
            recon = np.where(is_nan_blk[..., None], np.float32(np.nan), recon)
    else:
        recon = (blocks * q.scales.astype(np.float32)[..., None]).astype(np.float32)

    recon_flat_last = recon.reshape(elem_f32.shape)
    if q.orig_shape == ():
        return recon_flat_last.reshape(())
    return recon_flat_last[..., : q.orig_shape[-1]].copy()


def quantize_dequantize_mxfp(
    x: np.ndarray,
    fmt: str | FloatFormatSpec = "e4m3",
    *,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "e8m0",
    rounding: RoundingMode = "rne",
    scale_mode: ScaleMode = "ocp_floor",
) -> np.ndarray:
    """Round-trip quantize + dequantize through OCP MX v1.0."""
    return dequantize_mxfp(
        quantize_mxfp(
            x,
            fmt,
            block_size=block_size,
            scale_fmt=scale_fmt,
            rounding=rounding,
            scale_mode=scale_mode,
        )
    )


# ---------------------------------------------------------------------------
# Named Amazon Ergo Convenience Wrappers
# ---------------------------------------------------------------------------
def quantize_mxfp4(
    x: np.ndarray,
    *,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "e8m0",
    rounding: RoundingMode = "rne",
    scale_mode: ScaleMode = "ocp_floor",
) -> MXQuantizedTensor:
    """Quantize to Amazon Ergo native MXFP4 (`E2M1` + shared `E8M0`, default `B=32`)."""
    return quantize_mxfp(
        x,
        FP4_E2M1,
        block_size=block_size,
        scale_fmt=scale_fmt,
        rounding=rounding,
        scale_mode=scale_mode,
    )


def dequantize_mxfp4(q: MXQuantizedTensor) -> np.ndarray:
    """Dequantize MXFP4 tensor to `float32`."""
    if q.fmt is not FP4_E2M1:
        raise ValueError(f"Expected FP4_E2M1 tensor, got {q.fmt.name}")
    return dequantize_mxfp(q)


def quantize_mxfp8_e4m3(
    x: np.ndarray,
    *,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "e8m0",
    rounding: RoundingMode = "rne",
    scale_mode: ScaleMode = "ocp_floor",
) -> MXQuantizedTensor:
    """Quantize to Amazon Ergo-mxfp8 native MXFP8 (`E4M3` + shared `E8M0`, default `B=32`)."""
    return quantize_mxfp(
        x,
        FP8_E4M3,
        block_size=block_size,
        scale_fmt=scale_fmt,
        rounding=rounding,
        scale_mode=scale_mode,
    )


def dequantize_mxfp8_e4m3(q: MXQuantizedTensor) -> np.ndarray:
    """Dequantize MXFP8-E4M3 tensor to `float32`."""
    if q.fmt is not FP8_E4M3:
        raise ValueError(f"Expected FP8_E4M3 tensor, got {q.fmt.name}")
    return dequantize_mxfp(q)


def quantize_mxfp8_e5m2(
    x: np.ndarray,
    *,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "e8m0",
    rounding: RoundingMode = "rne",
    scale_mode: ScaleMode = "ocp_floor",
) -> MXQuantizedTensor:
    """Quantize to OCP MXFP8 (`E5M2` + shared `E8M0`, default `B=32`)."""
    return quantize_mxfp(
        x,
        FP8_E5M2,
        block_size=block_size,
        scale_fmt=scale_fmt,
        rounding=rounding,
        scale_mode=scale_mode,
    )


def dequantize_mxfp8_e5m2(q: MXQuantizedTensor) -> np.ndarray:
    """Dequantize MXFP8-E5M2 tensor to `float32`."""
    if q.fmt is not FP8_E5M2:
        raise ValueError(f"Expected FP8_E5M2 tensor, got {q.fmt.name}")
    return dequantize_mxfp(q)


# ---------------------------------------------------------------------------
# Reference Precision-Floor Quantizers (BF16, FP16, TF32, INT_b, Mantissa Sweep)
# ---------------------------------------------------------------------------
def quantize_dequantize_fp_mantissa(x: np.ndarray, mbits: int) -> np.ndarray:
    """Round `float32` values to an IEEE-754 8-bit exponent + `mbits` explicit mantissa bits (RNE).

    Notable special cases:
      - `mbits = 7`  -> exact `BF16`
      - `mbits = 10` -> exact NVIDIA `TF32`
      - `mbits = 23` -> exact `FP32` (identity)
    """
    if not (1 <= mbits <= 23):
        raise ValueError(f"mbits must be in [1, 23], got {mbits}")
    xf = np.asarray(x, dtype=np.float32).copy()
    if mbits == 23:
        return xf
    shift = np.uint32(23 - mbits)
    mask = np.uint32(0xFFFFFFFF) << shift
    half_minus_1 = (np.uint32(1) << (shift - np.uint32(1))) - np.uint32(1)
    u = xf.view(np.uint32)
    is_special = (u & np.uint32(0x7F800000)) == np.uint32(0x7F800000)
    lsb = (u >> shift) & np.uint32(1)
    rounded = (u + half_minus_1 + lsb) & mask
    out_u = np.where(is_special, u, rounded)
    return out_u.view(np.float32)


def quantize_dequantize_bf16(x: np.ndarray) -> np.ndarray:
    """Exact IEEE-754 RNE BFloat16 round-trip (`float32` container)."""
    return quantize_dequantize_fp_mantissa(x, mbits=7)


def quantize_dequantize_tf32(x: np.ndarray) -> np.ndarray:
    """Exact IEEE-754 RNE TF32 round-trip (8-bit exp + 10-bit mantissa)."""
    return quantize_dequantize_fp_mantissa(x, mbits=10)


def quantize_dequantize_fp16(x: np.ndarray) -> np.ndarray:
    """Exact IEEE-754 binary16 round-trip (`float32` container)."""
    return np.asarray(x, dtype=np.float32).astype(np.float16).astype(np.float32)


def quantize_dequantize_int_block(
    x: np.ndarray,
    *,
    bits: int = 8,
    block_size: int = 32,
    scale_fmt: ScaleFormat = "fp16",
) -> np.ndarray:
    """Symmetric per-block signed integer quantization (`[-qmax, +qmax]` with `qmax = 2^(bits-1) - 1`)."""
    if not (2 <= bits <= 16):
        raise ValueError(f"bits must be in [2, 16], got {bits}")
    if block_size <= 0:
        raise ValueError(f"block_size must be positive, got {block_size}")

    xf = np.asarray(x, dtype=np.float32)
    orig_shape = xf.shape
    if xf.ndim == 0:
        xf = xf.reshape(1)
    last_dim = xf.shape[-1]
    rem = last_dim % block_size
    pad_len = (block_size - rem) if rem else 0
    if pad_len:
        pad_width = [(0, 0)] * xf.ndim
        pad_width[-1] = (0, pad_len)
        xf_pad = np.pad(xf, pad_width, mode="constant", constant_values=np.float32(0.0))
    else:
        xf_pad = xf

    n_blocks = xf_pad.shape[-1] // block_size
    blocks = xf_pad.reshape(xf_pad.shape[:-1] + (n_blocks, block_size))
    qmax = float((1 << (bits - 1)) - 1)
    max_abs = np.max(np.abs(blocks), axis=-1).astype(np.float64)

    if scale_fmt == "e8m0":
        ratio = np.where(max_abs == 0.0, 1.0, max_abs / qmax)
        mant, exp2 = np.frexp(ratio)
        shared_exp = np.where(max_abs == 0.0, 0, np.where(mant == 0.5, exp2 - 1, exp2))
        s_codes = encode_e8m0(shared_exp)
        scale = decode_e8m0(s_codes, dtype=np.float64)[..., None]
    else:
        raw = np.where(max_abs == 0.0, 1.0, np.maximum(max_abs / qmax, 2.0**-24))
        scale = raw.astype(np.float16).astype(np.float64)[..., None]

    q = np.clip(np.rint(blocks.astype(np.float64) / scale), -qmax, qmax)
    recon = (q * scale).astype(np.float32).reshape(xf_pad.shape)
    if orig_shape == ():
        return recon.reshape(())
    return recon[..., :last_dim].copy()


def quantize_dequantize_raw_signed_int(x: np.ndarray, *, bits: int) -> np.ndarray:
    """Unscaled saturating signed `INT_b` storage (`[-2^(b-1), 2^(b-1) - 1]`)."""
    if not (2 <= bits <= 31):
        raise ValueError(f"bits must be in [2, 31], got {bits}")
    lo = -(1 << (bits - 1))
    hi = (1 << (bits - 1)) - 1
    return np.clip(np.rint(np.asarray(x, dtype=np.float64)), lo, hi).astype(np.float32)


# ---------------------------------------------------------------------------
# Signal & Weight Distortion Metrics
# ---------------------------------------------------------------------------
def compute_quantization_metrics(orig: np.ndarray, recon: np.ndarray) -> dict[str, float | int]:
    """Compute exact `float64` SNR (dB), RMSE, MAE, max abs error, and weight alteration %."""
    o = np.asarray(orig, dtype=np.float64)
    r = np.asarray(recon, dtype=np.float64)
    if o.shape != r.shape:
        raise ValueError(f"Shape mismatch: {o.shape} vs {r.shape}")
    diff = r - o
    sig_pow = float(np.sum(o * o))
    err_pow = float(np.sum(diff * diff))
    total = int(o.size)
    altered = int(np.count_nonzero(diff != 0.0))
    if err_pow == 0.0:
        snr_db = float("inf")
    elif sig_pow == 0.0:
        snr_db = float("-inf")
    else:
        snr_db = float(10.0 * np.log10(sig_pow / err_pow))
    return {
        "total_count": total,
        "altered_count": altered,
        "altered_pct": (100.0 * altered / total) if total else 0.0,
        "snr_db": snr_db,
        "rmse": float(np.sqrt(err_pow / total)) if total else 0.0,
        "mae": float(np.mean(np.abs(diff))) if total else 0.0,
        "max_abs_err": float(np.max(np.abs(diff))) if total else 0.0,
        "signal_power": sig_pow,
        "error_power": err_pow,
    }
