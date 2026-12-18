#!/usr/bin/env python3
"""High-Efficacy Weight-Resident Qwencoin Runtime for Amazon Ergo (`Ergo-Qwencoin`).

Zero-loss, bit-exact accelerated executor for BOTH consensus circuits stored in
`model-qwencoin-circuits.safetensors` with ZERO `hashlib` imports or calls:

  1. Zero-Copy Safetensors Reader (`MmapSafetensorsReader`):
     Uses read-only `np.memmap` views directly over the safetensors file (~0 MB
     upfront weight RAM, instant cold start) instead of seeking + copying +
     upcasting all 72 QWork INT16 matrices to INT32 (~1.06 GB RAM).

  2. Mathematically Bit-Exact FP32 OpenBLAS QWork/1 Execution:
     For every INT16 matrix W in canonical `qwork.bin` (72 matrices across 24
     layers, 264,241,152 weights):
       - min(w) = -2,096, max(w) = +1,808, max(|w|) = 2,096
       - worst-case row L1 norm max_i sum_j |w_ij| = 302,002  (layer 2 down, row 0)
       - IEEE-754 binary32 exact integer limit = 2^24 = 16,777,216 (55.55x margin)
     Because every weight w_ij is an exact integer, every activation x_j is in
     {-1, +1}, and every partial sum in ANY reduction order is bounded in
     magnitude by 302,002 < 2^24, IEEE-754 FP32 OpenBLAS SGEMV/SGEMM computes
     the EXACT same integer dot products with 0 ULP rounding error while running
     far faster than NumPy integer matmul. Supports streaming (44 MB peak scratch),
     cached (~1.01 GiB RAM), exact FP64 fallback (exact up to 2^53), exact
     INT32 reference mode, and batched SGEMM (`qwork_eval_batch`).

  3. Optimized Pure-NumPy Sparse Weight-Resident SHA-256 (Single + Batch):
     - Single-message (`1D`): Preallocated float64 zero-cast state buffers +
       shifted tight-slice `np.bincount` (eliminating float32<->float64 churn and
       full-width state allocations) + 2-wide parallel message schedule
       (computing W[t], W[t+1] together since min lag is t-2 -> 24 calls vs 48).
     - Batch (`2D`, `sha256_batch`): Precompiled ELLPACK gather + unique-destination
       gather-add with reusable scratch buffers and 2-wide schedule batching,
       vectorized across all messages in the batch simultaneously.
"""
from __future__ import annotations

import json
import math
import re
import struct
from pathlib import Path
from typing import Any, Sequence

import numpy as np

ST_DTYPE_TO_NP: dict[str, np.dtype[Any]] = {
    "F32": np.dtype("<f4"),
    "I64": np.dtype("<i8"),
    "U64": np.dtype("<u8"),
    "I32": np.dtype("<i4"),
    "I16": np.dtype("<i2"),
    "U8": np.dtype("u1"),
}

QWORK_MAGIC = b"QWRK1\x00\x00\x00"
FP32_EXACT_INT_LIMIT = 1 << 24  # 16,777,216
FP64_EXACT_INT_LIMIT = 1 << 53  # 9,007,199,254,740,992
INT32_MAX = (1 << 31) - 1
M64 = (1 << 64) - 1

ERGO_TOOL_CALL_RE = re.compile(r"<ctrl3>(\{.*?\})<ctrl4>", re.DOTALL)


class MmapSafetensorsReader:
    """Zero-dependency, zero-copy `np.memmap` reader for standard `.safetensors` files."""

    def __init__(self, path: str | Path):
        self.path = Path(path).resolve(strict=True)
        self.file_size = self.path.stat().st_size
        if self.file_size < 8:
            raise ValueError(f"Truncated safetensors file: {self.path.name}")
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            if 8 + hdr_len > self.file_size:
                raise ValueError(f"Safetensors header exceeds file size: {hdr_len}")
            self.header: dict[str, Any] = json.loads(f.read(hdr_len).decode("utf-8"))
        self.header_len = hdr_len
        self.data_offset: int = 8 + hdr_len
        self.data_bytes: int = self.file_size - self.data_offset
        self.metadata: dict[str, str] = self.header.get("__metadata__", {})
        self._mm: np.memmap | None = np.memmap(self.path, dtype=np.uint8, mode="r")

    def close(self) -> None:
        if self._mm is not None:
            mm = getattr(self._mm, "_mmap", None)
            self._mm = None
            if mm is not None:
                mm.close()

    def __enter__(self) -> MmapSafetensorsReader:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def tensor_names(self) -> list[str]:
        return [k for k in self.header.keys() if k != "__metadata__"]

    def read_raw(self, name: str) -> bytes:
        if self._mm is None:
            raise RuntimeError("MmapSafetensorsReader is closed")
        info = self.header[name]
        start, end = info["data_offsets"]
        if start < 0 or end < start or end > self.data_bytes:
            raise ValueError(f"Out-of-bounds offsets for tensor {name}: [{start}, {end}]")
        return bytes(self._mm[self.data_offset + start : self.data_offset + end])

    def view(self, name: str) -> np.ndarray:
        """Return a zero-copy read-only NumPy view directly backed by the file mmap."""
        if self._mm is None:
            raise RuntimeError("MmapSafetensorsReader is closed")
        info = self.header[name]
        dt = ST_DTYPE_TO_NP[info["dtype"]]
        start, end = info["data_offsets"]
        shape = tuple(int(d) for d in info["shape"])
        expected = math.prod(shape) * dt.itemsize
        if start < 0 or end - start != expected or end > self.data_bytes:
            raise ValueError(f"Invalid offsets/size for tensor {name}")
        return np.frombuffer(
            self._mm,
            dtype=dt,
            count=expected // dt.itemsize,
            offset=self.data_offset + start,
        ).reshape(shape)

    def read(self, name: str) -> np.ndarray:
        """Return an owned contiguous copy of the named tensor."""
        return np.array(self.view(name), copy=True)


class _CompiledSparseLayer:
    """Compiled view of one sparse predicate-step layer loaded directly from safetensors weights."""

    __slots__ = (
        "n_pred",
        "max_deg",
        # 1D fast path (float64 zero-cast bincount into tight destination slice)
        "ix_1d",
        "pr_1d",
        "cf_64",
        "bs_64",
        "ds_rel",
        "ds_lo",
        "ds_hi",
        "ds_span",
        # 2D batch path (ELLPACK gather / CSR reduceat + unique-dest gather-add)
        "ix_cols",
        "cf_cols_2d",
        "ix_flat",
        "cf_flat_2d",
        "starts",
        "bs_2d",
        "dst_2d",
        "src_cols",
        "max_fanin",
    )

    def __init__(
        self,
        width: int,
        rp: np.ndarray,
        ix: np.ndarray,
        cf: np.ndarray,
        bs: np.ndarray,
        ds: np.ndarray,
    ) -> None:
        n_pred = int(bs.shape[0])
        self.n_pred = n_pred
        counts = np.diff(rp)
        max_deg = int(counts.max()) if n_pred > 0 else 0
        min_deg = int(counts.min()) if n_pred > 0 else 0
        self.max_deg = max_deg

        # 1D zero-cast float64 bincount fields
        row_ids = np.repeat(np.arange(n_pred, dtype=np.int32), counts)
        self.ix_1d = np.ascontiguousarray(ix, dtype=np.int32)
        self.pr_1d = np.ascontiguousarray(row_ids, dtype=np.int32)
        self.cf_64 = np.ascontiguousarray(cf, dtype=np.float64)
        self.bs_64 = np.ascontiguousarray(bs, dtype=np.float64)

        ds_lo = int(ds.min())
        ds_hi = int(ds.max()) + 1
        self.ds_lo = ds_lo
        self.ds_hi = ds_hi
        self.ds_span = ds_hi - ds_lo
        self.ds_rel = np.ascontiguousarray(ds - ds_lo, dtype=np.int32)

        # 2D batch ELLPACK / CSR fields
        bs_32 = np.ascontiguousarray(bs, dtype=np.float32)
        self.bs_2d = bs_32[:, None]

        if 0 < max_deg <= 3:
            ix_mat = np.full((n_pred, max_deg), width, dtype=np.int32)
            cf_mat = np.zeros((n_pred, max_deg), dtype=np.float32)
            col_ids = np.arange(ix.shape[0], dtype=np.int32) - rp[row_ids]
            ix_mat[row_ids, col_ids] = ix
            cf_mat[row_ids, col_ids] = cf
            self.ix_cols: tuple[np.ndarray, ...] = tuple(
                np.ascontiguousarray(ix_mat[:, k]) for k in range(max_deg)
            )
            self.cf_cols_2d: tuple[np.ndarray, ...] = tuple(
                np.ascontiguousarray(cf_mat[:, k])[:, None] for k in range(max_deg)
            )
            self.ix_flat = None
            self.cf_flat_2d = None
            self.starts = None
        else:
            if min_deg <= 0:
                raise ValueError("Empty predicate row in sparse SHA-256 layer")
            self.ix_cols = ()
            self.cf_cols_2d = ()
            self.ix_flat = self.ix_1d
            self.cf_flat_2d = np.ascontiguousarray(cf, dtype=np.float32)[:, None]
            self.starts = np.ascontiguousarray(rp[:-1], dtype=np.int32)

        # Unique-destination gather-add for 2D batches
        order = np.argsort(ds, kind="stable")
        ds_sorted = ds[order]
        u_ds, first_pos, ds_counts = np.unique(
            ds_sorted, return_index=True, return_counts=True
        )
        max_fanin = int(ds_counts.max()) if u_ds.shape[0] > 0 else 0
        self.max_fanin = max_fanin
        is_contig = (u_ds.shape[0] == (int(u_ds[-1]) - int(u_ds[0]) + 1)) if u_ds.shape[0] > 0 else False
        self.dst_2d: slice | np.ndarray = (
            slice(int(u_ds[0]), int(u_ds[-1]) + 1) if is_contig else np.ascontiguousarray(u_ds, dtype=np.int32)
        )

        src_mat = np.full((u_ds.shape[0], max_fanin), n_pred, dtype=np.int32)
        group_ids = np.repeat(np.arange(u_ds.shape[0], dtype=np.int32), ds_counts)
        slot_ids = np.arange(ds_sorted.shape[0], dtype=np.int32) - first_pos[group_ids]
        src_mat[group_ids, slot_ids] = order.astype(np.int32)
        self.src_cols: tuple[np.ndarray, ...] = tuple(
            np.ascontiguousarray(src_mat[:, k]) for k in range(max_fanin)
        )

    def apply_1d(self, s64: np.ndarray) -> None:
        pred_sum = np.bincount(
            self.pr_1d, weights=s64[self.ix_1d] * self.cf_64, minlength=self.n_pred
        )
        s64[self.ds_lo : self.ds_hi] += np.bincount(
            self.ds_rel, weights=(pred_sum + self.bs_64 > 0.0), minlength=self.ds_span
        )

    def apply_2d(self, S: np.ndarray, tb: np.ndarray, tmp: np.ndarray) -> None:
        """Apply layer across batch S `(width + 1, B)` with sentinel `S[width, :] == 0`."""
        n_pred = self.n_pred
        ps = tmp[:n_pred]
        if self.max_deg == 3:
            ix0, ix1, ix2 = self.ix_cols
            cf0, cf1, cf2 = self.cf_cols_2d
            np.multiply(S[ix0], cf0, out=ps)
            ps += S[ix1] * cf1
            ps += S[ix2] * cf2
        elif self.max_deg == 2:
            ix0, ix1 = self.ix_cols
            cf0, cf1 = self.cf_cols_2d
            np.multiply(S[ix0], cf0, out=ps)
            ps += S[ix1] * cf1
        elif self.max_deg == 1:
            np.multiply(S[self.ix_cols[0]], self.cf_cols_2d[0], out=ps)
        else:
            prod = S[self.ix_flat] * self.cf_flat_2d
            ps = np.add.reduceat(prod, self.starts, axis=0)

        ps += self.bs_2d
        np.greater(ps, 0.0, out=tb[:n_pred])
        tb[n_pred].fill(0.0)

        mf = self.max_fanin
        sc = self.src_cols
        dst = self.dst_2d
        if mf == 2:
            S[dst] += tb[sc[0]] + tb[sc[1]]
        elif mf == 4:
            S[dst] += (tb[sc[0]] + tb[sc[1]]) + (tb[sc[2]] + tb[sc[3]])
        elif mf == 5:
            S[dst] += (tb[sc[0]] + tb[sc[1]]) + (tb[sc[2]] + tb[sc[3]]) + tb[sc[4]]
        elif mf == 1:
            S[dst] += tb[sc[0]]
        else:
            acc = tb[sc[0]].copy()
            for k in range(1, mf):
                acc += tb[sc[k]]
            S[dst] += acc


class _FastSparseStage:
    """Weight-resident sparse predicate-step stage supporting zero-cast 1D and vectorized 2D batches."""

    def __init__(self, reader: MmapSafetensorsReader, stage: str, ablate: bool = False):
        prefix = f"sha256.{stage}"
        self.constants32 = np.ascontiguousarray(reader.view(f"{prefix}.constants"), dtype=np.float32)
        self.constants64 = np.ascontiguousarray(self.constants32, dtype=np.float64)
        self.read_idx = np.ascontiguousarray(reader.view(f"{prefix}.read"), dtype=np.int32)
        self.width = int(self.constants32.shape[0])
        n_layers = int(reader.metadata[f"{prefix}.layers"])
        self.layers: list[_CompiledSparseLayer] = []
        max_pred = 0
        for i in range(n_layers):
            key = f"{prefix}.layer{i}"
            rp = reader.view(f"{key}.rowptr")
            ix = reader.view(f"{key}.index")
            cf = reader.read(f"{key}.coeff")
            bs = reader.read(f"{key}.bias")
            ds = reader.view(f"{key}.dest")
            if ablate:
                cf.fill(0.0)
                bs.fill(-0.5)
            layer = _CompiledSparseLayer(self.width, rp, ix, cf, bs, ds)
            self.layers.append(layer)
            if layer.n_pred > max_pred:
                max_pred = layer.n_pred
        self.max_pred = max_pred
        self._s64 = np.empty(self.width, dtype=np.float64)

    def prep_1d(self) -> np.ndarray:
        s = self._s64
        s[:] = self.constants64
        return s

    def exec_1d(self) -> np.ndarray:
        s = self._s64
        for layer in self.layers:
            layer.apply_1d(s)
        return s[self.read_idx]

    def run(self, prefix_input: np.ndarray) -> np.ndarray:
        s = self.prep_1d()
        s[: prefix_input.shape[0]] = prefix_input
        return self.exec_1d()

    def alloc_batch_buffers(self, batch_size: int) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        S = np.zeros((self.width + 1, batch_size), dtype=np.float32)
        tb = np.zeros((self.max_pred + 1, batch_size), dtype=np.float32)
        tmp = np.empty((self.max_pred, batch_size), dtype=np.float32)
        return S, tb, tmp

    def prep_2d(self, S: np.ndarray) -> np.ndarray:
        S[: self.width] = self.constants32[:, None]
        S[self.width].fill(0.0)
        return S

    def exec_2d(self, S: np.ndarray, tb: np.ndarray, tmp: np.ndarray) -> np.ndarray:
        for layer in self.layers:
            layer.apply_2d(S, tb, tmp)
        return S[self.read_idx]


def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & M64


def _mix64(z: int) -> int:
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9 & M64
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB & M64
    return z ^ (z >> 31)


def _rotl64_vec(x: np.ndarray, k: int) -> np.ndarray:
    return (x << np.uint64(k)) | (x >> np.uint64(64 - k))


def _mix64_vec(z: np.ndarray) -> np.ndarray:
    z = (z ^ (z >> np.uint64(30))) * np.uint64(0xBF58476D1CE4E5B9)
    z = (z ^ (z >> np.uint64(27))) * np.uint64(0x94D049BB133111EB)
    return z ^ (z >> np.uint64(31))


def qwork_expand_single(h0: bytes, nonce: int, n: int = 1024, dtype: Any = np.float32) -> np.ndarray:
    """Canonical `qwork_expand` matching `exec/qwork.c` and `hashformer/work.py` bit-for-bit."""
    w0, w1, w2, w3 = struct.unpack("<4Q", h0)
    nonce32 = nonce & 0xFFFFFFFF
    a = w0 ^ ((nonce32 << 32) | nonce32)
    s0 = _mix64(a)
    s1 = _mix64((w1 + a) & M64)
    s2 = _mix64(w2 ^ _rotl64(a, 21))
    s3 = _mix64((w3 + _rotl64(a, 42)) & M64)
    if not (s0 | s1 | s2 | s3):
        s0 = 1
    n_words = n // 64
    words = np.empty(n_words, dtype="<u8")
    for i in range(n_words):
        r = (_rotl64((s1 * 5) & M64, 7) * 9) & M64
        t = (s1 << 17) & M64
        s2 ^= s0
        s3 ^= s1
        s1 ^= s2
        s0 ^= s3
        s2 ^= t
        s3 = _rotl64(s3, 45)
        words[i] = r
    bits = np.unpackbits(words.view(np.uint8), bitorder="little")
    if dtype == np.float32:
        return np.where(bits, np.float32(1.0), np.float32(-1.0))
    if dtype == np.float64:
        return np.where(bits, np.float64(1.0), np.float64(-1.0))
    return np.where(bits, np.int32(1), np.int32(-1))


def qwork_expand_batch(
    h0: bytes | Sequence[bytes],
    nonces: Sequence[int] | np.ndarray,
    n: int = 1024,
    dtype: Any = np.float32,
) -> np.ndarray:
    """Vectorized NumPy `uint64` implementation of canonical `qwork_expand`.

    Returns matrix `X` of shape `(B, n)` with entries in `{-1, +1}` of requested `dtype`.
    """
    nonces_u64 = np.asarray(nonces, dtype=np.uint64) & np.uint64(0xFFFFFFFF)
    batch_size = int(nonces_u64.shape[0])
    if isinstance(h0, (bytes, bytearray, memoryview)):
        w0, w1, w2, w3 = struct.unpack("<4Q", h0)
        v0, v1, v2, v3 = np.uint64(w0), np.uint64(w1), np.uint64(w2), np.uint64(w3)
    else:
        if len(h0) != batch_size:
            raise ValueError(f"h0 batch len {len(h0)} != nonces len {batch_size}")
        u64 = np.frombuffer(b"".join(h0), dtype="<u8").reshape(batch_size, 4)
        v0, v1, v2, v3 = u64[:, 0], u64[:, 1], u64[:, 2], u64[:, 3]

    n_words = n // 64
    out_words = np.empty((batch_size, n_words), dtype="<u8")
    with np.errstate(over="ignore"):
        a = v0 ^ ((nonces_u64 << np.uint64(32)) | nonces_u64)
        s0 = _mix64_vec(a)
        s1 = _mix64_vec(v1 + a)
        s2 = _mix64_vec(v2 ^ _rotl64_vec(a, 21))
        s3 = _mix64_vec(v3 + _rotl64_vec(a, 42))
        zero_mask = (s0 | s1 | s2 | s3) == np.uint64(0)
        if np.any(zero_mask):
            s0 = np.where(zero_mask, np.uint64(1), s0)
        u5, u9, u17 = np.uint64(5), np.uint64(9), np.uint64(17)
        for i in range(n_words):
            out_words[:, i] = _rotl64_vec(s1 * u5, 7) * u9
            t = s1 << u17
            s2 = s2 ^ s0
            s3 = s3 ^ s1
            s1 = s1 ^ s2
            s0 = s0 ^ s3
            s2 = s2 ^ t
            s3 = _rotl64_vec(s3, 45)

    bits = np.unpackbits(
        out_words.view(np.uint8).reshape(batch_size, n // 8), axis=1, bitorder="little"
    )
    if dtype == np.float32:
        return (bits.astype(np.float32) * np.float32(2.0)) - np.float32(1.0)
    if dtype == np.float64:
        return (bits.astype(np.float64) * np.float64(2.0)) - np.float64(1.0)
    return (bits.astype(np.int32) * np.int32(2)) - np.int32(1)


class FastErgoQwencoinWeights:
    """High-efficacy weight-resident SHA-256 + QWork/1 engine loaded from safetensors.

    Supported `qwork_mode` backends (all mathematically bit-exact on canonical `qwork.bin`):
      - `"fp32_stream"` (default): Zero-copy INT16 mmap + 44 MB reusable FP32 layer scratch
        + fused `[G; U]` OpenBLAS SGEMV/SGEMM. Best cold start & memory efficiency (~50 MB RSS).
      - `"fp32_cached"`: Pre-materializes all 24 layers as fused FP32 `[G; U]` + `D` (~1.01 GiB RAM).
        Peak sustained H/s for repeated verification or batched nonce sweeps.
      - `"fp64_stream"`: Zero-copy INT16 mmap + 88 MB FP64 layer scratch + DGEMV/DGEMM (exact up to 2^53).
      - `"int32_stream"`: Exact INT32 matmul from mmap layer-by-layer (44 MB scratch, zero FP).
      - `"int32_cached"`: Exact INT32 cached (mirrors naive upfront-copy memory layout for benchmarking).
    """

    ENVELOPE_WIDTH = 1081
    MAX_BYTES = 120
    VALID_MODES = ("fp32_stream", "fp32_cached", "fp64_stream", "int32_stream", "int32_cached")

    def __init__(
        self,
        shard_path: str | Path,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
        verify_fp32_bounds: bool = False,
    ) -> None:
        if ablate not in ("", "all", "pad", "schedule", "round", "feed", "qwork"):
            raise ValueError(f"Invalid ablation selector: {ablate!r}")
        if qwork_mode not in self.VALID_MODES:
            raise ValueError(f"Unsupported qwork_mode {qwork_mode!r}; expected one of {self.VALID_MODES}")
        self.shard_path = Path(shard_path).resolve(strict=True)
        self.reader = MmapSafetensorsReader(self.shard_path)
        self.ablate = ablate
        self.qwork_mode = qwork_mode

        # SHA-256 weight circuit (164 sparse tensors, <1 MB total)
        self.iv32 = np.ascontiguousarray(self.reader.view("sha256.iv"), dtype=np.float32)
        self.iv64 = np.ascontiguousarray(self.iv32, dtype=np.float64)
        self.pad = _FastSparseStage(self.reader, "pad", ablate in ("all", "pad"))
        self.schedule = _FastSparseStage(self.reader, "schedule", ablate in ("all", "schedule"))
        self.round = _FastSparseStage(self.reader, "round", ablate in ("all", "round"))
        self.feed = _FastSparseStage(self.reader, "feed", ablate in ("all", "feed"))
        self._rev = np.array([(i // 32) * 32 + 31 - (i % 32) for i in range(512)], dtype=np.int32)
        self._env64 = np.zeros(self.ENVELOPE_WIDTH, dtype=np.float64)

        # QWork/1 metadata & lazy mmap views (zero upfront weight RAM)
        self.qwork_layers_count = int(self.reader.metadata.get("qwork.layers", "24"))
        self.qwork_n = int(self.reader.metadata.get("qwork.n", "1024"))
        self.qwork_m = int(self.reader.metadata.get("qwork.m", "3584"))
        self._qwork_i16_views: list[tuple[np.ndarray, np.ndarray, np.ndarray]] | None = None
        self._qwork_cached: list[tuple[np.ndarray, np.ndarray]] | None = None
        self._qwork_int32_cached: list[tuple[np.ndarray, np.ndarray, np.ndarray]] | None = None
        self._scratch_gu: np.ndarray | None = None
        self._scratch_d: np.ndarray | None = None

        if verify_fp32_bounds and qwork_mode.startswith("fp32"):
            bounds = self.verify_qwork_exactness()
            if not bounds["fp32_exact_guaranteed"]:
                self.qwork_mode = "fp64_stream"

    def close(self) -> None:
        self._qwork_i16_views = None
        self._qwork_cached = None
        self._qwork_int32_cached = None
        self._scratch_gu = None
        self._scratch_d = None
        self.reader.close()

    def __enter__(self) -> FastErgoQwencoinWeights:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ SHA-256 (weight-resident)
    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 (0..120 bytes) strictly via the 164 sparse weight tensors."""
        n = len(data)
        if n > self.MAX_BYTES:
            raise ValueError(f"unsupported_length: {n} > {self.MAX_BYTES}")

        env = self._env64
        env.fill(0.0)
        if n:
            env[: n * 8] = np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big")
        env[self.MAX_BYTES * 8 + n] = 1.0

        chain = self.iv64.copy()
        rev = self._rev
        pad_stage = self.pad
        sched_stage = self.schedule
        round_stage = self.round
        feed_stage = self.feed

        for blk_idx in range(3):
            ps = pad_stage.prep_1d()
            ps[: self.ENVELOPE_WIDTH] = env
            ps[self.ENVELOPE_WIDTH : self.ENVELOPE_WIDTH + 3] = 0.0
            ps[self.ENVELOPE_WIDTH + blk_idx] = 1.0
            pbits = pad_stage.exec_1d()
            valid = float(pbits[512])
            if valid == 0.0:
                continue

            reversed_bits = pbits[:512][rev]
            words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    ss = sched_stage.prep_1d()
                    ss[0:32] = words[t - 16]
                    ss[32:64] = words[t - 15]
                    ss[64:96] = words[t - 7]
                    ss[96:128] = words[t - 2]
                    words.append(sched_stage.exec_1d())
                rs = round_stage.prep_1d()
                rs[0:256] = work
                rs[256:288] = words[t]
                rs[288:352] = 0.0
                rs[288 + t] = 1.0
                work = round_stage.exec_1d()

            fs = feed_stage.prep_1d()
            fs[0:256] = chain
            fs[256:512] = work
            cand = feed_stage.exec_1d()
            chain = chain + (cand - chain) * valid

        if self.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")

        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def sha256_batch(self, items: Sequence[bytes]) -> list[bytes]:
        """Vectorized batch SHA-256 (0..120 bytes each) strictly via the 164 sparse weight tensors."""
        batch_size = len(items)
        if batch_size == 0:
            return []
        if batch_size == 1:
            return [self.sha256_bytes(items[0])]

        env = np.zeros((self.ENVELOPE_WIDTH, batch_size), dtype=np.float32)
        for idx, data in enumerate(items):
            n = len(data)
            if n > self.MAX_BYTES:
                raise ValueError(f"unsupported_length: {n} > {self.MAX_BYTES} at batch index {idx}")
            if n:
                env[: n * 8, idx] = np.unpackbits(
                    np.frombuffer(data, dtype=np.uint8), bitorder="big"
                )
            env[self.MAX_BYTES * 8 + n, idx] = 1.0

        chain = np.broadcast_to(self.iv32[:, None], (256, batch_size)).copy()
        rev = self._rev
        pad_S, pad_tb, pad_tmp = self.pad.alloc_batch_buffers(batch_size)

        cached_active_size = -1
        sched_S = sched_tb = sched_tmp = None
        round_S = round_tb = round_tmp = None
        feed_S = feed_tb = feed_tmp = None

        for blk_idx in range(3):
            self.pad.prep_2d(pad_S)
            pad_S[: self.ENVELOPE_WIDTH] = env
            pad_S[self.ENVELOPE_WIDTH : self.ENVELOPE_WIDTH + 3].fill(0.0)
            pad_S[self.ENVELOPE_WIDTH + blk_idx].fill(1.0)
            pbits = self.pad.exec_2d(pad_S, pad_tb, pad_tmp)

            valid = pbits[512]
            active = np.flatnonzero(valid > 0.5)
            n_act = int(active.shape[0])
            if n_act == 0:
                continue

            if n_act != cached_active_size:
                # 2-wide schedule batching: 2 * n_act columns -> 24 schedule calls instead of 48
                sched_S, sched_tb, sched_tmp = self.schedule.alloc_batch_buffers(2 * n_act)
                round_S, round_tb, round_tmp = self.round.alloc_batch_buffers(n_act)
                feed_S, feed_tb, feed_tmp = self.feed.alloc_batch_buffers(n_act)
                cached_active_size = n_act

            act_pbits = pbits[:512, active] if n_act < batch_size else pbits[:512]
            reversed_bits = act_pbits[rev]
            words: list[np.ndarray] = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]

            for t in range(16, 64, 2):
                self.schedule.prep_2d(sched_S)
                sched_S[0:32, :n_act] = words[t - 16]
                sched_S[32:64, :n_act] = words[t - 15]
                sched_S[64:96, :n_act] = words[t - 7]
                sched_S[96:128, :n_act] = words[t - 2]
                sched_S[0:32, n_act:] = words[t - 15]
                sched_S[32:64, n_act:] = words[t - 14]
                sched_S[64:96, n_act:] = words[t - 6]
                sched_S[96:128, n_act:] = words[t - 1]
                pair = self.schedule.exec_2d(sched_S, sched_tb, sched_tmp)
                words.append(pair[:, :n_act])
                words.append(pair[:, n_act:])

            act_chain = chain[:, active] if n_act < batch_size else chain
            work = act_chain
            for t in range(64):
                self.round.prep_2d(round_S)
                round_S[0:256] = work
                round_S[256:288] = words[t]
                round_S[288:352].fill(0.0)
                round_S[288 + t].fill(1.0)
                work = self.round.exec_2d(round_S, round_tb, round_tmp)

            self.feed.prep_2d(feed_S)
            feed_S[0:256] = act_chain
            feed_S[256:512] = work
            cand = self.feed.exec_2d(feed_S, feed_tb, feed_tmp)

            if n_act == batch_size:
                chain = chain + (cand - chain) * valid[None, :]
            else:
                chain[:, active] = act_chain + (cand - act_chain) * valid[active][None, :]

        if self.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact batch SHA-256 weight circuit")

        bits = chain.T.reshape(batch_size, 8, 32)[:, :, ::-1] > 0.5
        packed = np.packbits(bits, axis=2, bitorder="big").reshape(batch_size, 32)
        return [packed[i].tobytes() for i in range(batch_size)]

    # ------------------------------------------------------------------ QWork/1 (weight-resident)
    def _ensure_i16_views(self) -> list[tuple[np.ndarray, np.ndarray, np.ndarray]]:
        if self._qwork_i16_views is not None:
            return self._qwork_i16_views
        views = []
        for l in range(self.qwork_layers_count):
            g = self.reader.view(f"qwork.v1.blk.{l}.gate.weight")
            u = self.reader.view(f"qwork.v1.blk.{l}.up.weight")
            d = self.reader.view(f"qwork.v1.blk.{l}.down.weight")
            views.append((g, u, d))
        self._qwork_i16_views = views
        return views

    def verify_qwork_exactness(self) -> dict[str, Any]:
        """Compute exact min/max weights and worst-case row L1 norms across all 72 QWork matrices."""
        views = self._ensure_i16_views()
        min_w = 1 << 30
        max_w = -(1 << 30)
        max_abs_w = 0
        max_l1_by_role = {"gate": 0, "up": 0, "down": 0}
        max_l1_all = 0
        max_l1_loc = (0, "gate", 0)

        for l, (g, u, d) in enumerate(views):
            for role, w in (("gate", g), ("up", u), ("down", d)):
                wmin = int(w.min())
                wmax = int(w.max())
                if wmin < min_w:
                    min_w = wmin
                if wmax > max_w:
                    max_w = wmax
                absm = max(abs(wmin), abs(wmax))
                if absm > max_abs_w:
                    max_abs_w = absm
                row_l1 = np.abs(w.astype(np.int64)).sum(axis=1)
                rl1 = int(row_l1.max())
                if rl1 > max_l1_by_role[role]:
                    max_l1_by_role[role] = rl1
                if rl1 > max_l1_all:
                    max_l1_all = rl1
                    max_l1_loc = (l, role, int(row_l1.argmax()))

        uniform_bound = max_abs_w * max(self.qwork_n, self.qwork_m)
        return {
            "layers": self.qwork_layers_count,
            "n": self.qwork_n,
            "m": self.qwork_m,
            "min_w": min_w,
            "max_w": max_w,
            "max_abs_w": max_abs_w,
            "max_row_l1_gate": max_l1_by_role["gate"],
            "max_row_l1_up": max_l1_by_role["up"],
            "max_row_l1_down": max_l1_by_role["down"],
            "max_row_l1_overall": max_l1_all,
            "max_row_l1_location": {"layer": max_l1_loc[0], "role": max_l1_loc[1], "row": max_l1_loc[2]},
            "uniform_worst_case_bound": uniform_bound,
            "fp32_exact_int_limit": FP32_EXACT_INT_LIMIT,
            "fp32_exact_guaranteed": max_l1_all <= FP32_EXACT_INT_LIMIT,
            "fp32_safety_margin": round(FP32_EXACT_INT_LIMIT / max(max_l1_all, 1), 2),
            "fp64_exact_guaranteed": max_l1_all <= FP64_EXACT_INT_LIMIT,
            "int32_exact_guaranteed": max_l1_all <= INT32_MAX,
        }

    def _ensure_fp32_cached(self) -> list[tuple[np.ndarray, np.ndarray]]:
        if self._qwork_cached is not None:
            return self._qwork_cached
        ablate_qw = self.ablate in ("all", "qwork")
        m, n = self.qwork_m, self.qwork_n
        layers: list[tuple[np.ndarray, np.ndarray]] = []
        for g_i16, u_i16, d_i16 in self._ensure_i16_views():
            gu = np.empty((2 * m, n), dtype=np.float32)
            d = np.empty((n, m), dtype=np.float32)
            if ablate_qw:
                gu.fill(0.0)
                d.fill(0.0)
            else:
                np.copyto(gu[:m], g_i16, casting="unsafe")
                np.copyto(gu[m:], u_i16, casting="unsafe")
                np.copyto(d, d_i16, casting="unsafe")
            layers.append((gu, d))
        self._qwork_cached = layers
        return layers

    def _ensure_int32_cached(self) -> list[tuple[np.ndarray, np.ndarray, np.ndarray]]:
        if self._qwork_int32_cached is not None:
            return self._qwork_int32_cached
        ablate_qw = self.ablate in ("all", "qwork")
        layers: list[tuple[np.ndarray, np.ndarray, np.ndarray]] = []
        for g_i16, u_i16, d_i16 in self._ensure_i16_views():
            if ablate_qw:
                g = np.zeros_like(g_i16, dtype=np.int32)
                u = np.zeros_like(u_i16, dtype=np.int32)
                d = np.zeros_like(d_i16, dtype=np.int32)
            else:
                g = g_i16.astype(np.int32)
                u = u_i16.astype(np.int32)
                d = d_i16.astype(np.int32)
            layers.append((g, u, d))
        self._qwork_int32_cached = layers
        return layers

    def _ensure_stream_scratch(self, dtype: Any) -> tuple[np.ndarray, np.ndarray]:
        m, n = self.qwork_m, self.qwork_n
        if self._scratch_gu is None or self._scratch_gu.dtype != dtype:
            self._scratch_gu = np.empty((2 * m, n), dtype=dtype)
            self._scratch_d = np.empty((n, m), dtype=dtype)
        return self._scratch_gu, self._scratch_d

    def qwork_eval_raw(self, h0: bytes, nonce: int) -> bytes:
        """Evaluate the 24-layer QWork/1 MLP pass -> 32 folded bytes (bit-identical to `exec/qwork.c`)."""
        mode = self.qwork_mode
        ablate_qw = self.ablate in ("all", "qwork")
        m, n = self.qwork_m, self.qwork_n

        if mode == "fp32_cached":
            x = qwork_expand_single(h0, nonce, n, np.float32)
            p1, m1, z0 = np.float32(1.0), np.float32(-1.0), np.float32(0.0)
            for gu, d in self._ensure_fp32_cached():
                y = gu @ x
                a = np.where((y[:m] > z0) == (y[m:] > z0), p1, m1)
                x = np.where((d @ a) > z0, p1, m1)
        elif mode == "fp32_stream":
            x = qwork_expand_single(h0, nonce, n, np.float32)
            buf_gu, buf_d = self._ensure_stream_scratch(np.float32)
            p1, m1, z0 = np.float32(1.0), np.float32(-1.0), np.float32(0.0)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(z0)
                    buf_d.fill(z0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                y = buf_gu @ x
                a = np.where((y[:m] > z0) == (y[m:] > z0), p1, m1)
                x = np.where((buf_d @ a) > z0, p1, m1)
        elif mode == "fp64_stream":
            x = qwork_expand_single(h0, nonce, n, np.float64)
            buf_gu, buf_d = self._ensure_stream_scratch(np.float64)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(0.0)
                    buf_d.fill(0.0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                y = buf_gu @ x
                a = np.where((y[:m] > 0.0) == (y[m:] > 0.0), 1.0, -1.0)
                x = np.where((buf_d @ a) > 0.0, 1.0, -1.0)
        elif mode == "int32_cached":
            x = qwork_expand_single(h0, nonce, n, np.int32)
            for g, u, d in self._ensure_int32_cached():
                a = np.where((g @ x > 0) == (u @ x > 0), np.int32(1), np.int32(-1))
                x = np.where((d @ a) > 0, np.int32(1), np.int32(-1))
        else:  # int32_stream
            x = qwork_expand_single(h0, nonce, n, np.int32)
            buf_gu, buf_d = self._ensure_stream_scratch(np.int32)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(0)
                    buf_d.fill(0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                y = buf_gu @ x
                a = np.where((y[:m] > 0) == (y[m:] > 0), np.int32(1), np.int32(-1))
                x = np.where((buf_d @ a) > 0, np.int32(1), np.int32(-1))

        bits = np.packbits((x > 0).astype(np.uint8), bitorder="little")
        return bytes(np.bitwise_xor.reduce(bits.reshape(4, 32), axis=0))

    def qwork_eval_raw_batch(self, h0: bytes | Sequence[bytes], nonces: Sequence[int] | np.ndarray) -> np.ndarray:
        """Evaluate QWork/1 24-layer MLP on a batch of `B` nonces. Returns `(B, 32)` `uint8` folded outputs."""
        mode = self.qwork_mode
        ablate_qw = self.ablate in ("all", "qwork")
        m, n = self.qwork_m, self.qwork_n

        if mode == "fp32_cached":
            X = qwork_expand_batch(h0, nonces, n, np.float32)  # (B, N)
            p1, m1, z0 = np.float32(1.0), np.float32(-1.0), np.float32(0.0)
            for gu, d in self._ensure_fp32_cached():
                Y = X @ gu.T  # (B, 2*M) via OpenBLAS SGEMM
                A = np.where((Y[:, :m] > z0) == (Y[:, m:] > z0), p1, m1)
                X = np.where((A @ d.T) > z0, p1, m1)
        elif mode == "fp32_stream":
            X = qwork_expand_batch(h0, nonces, n, np.float32)
            buf_gu, buf_d = self._ensure_stream_scratch(np.float32)
            p1, m1, z0 = np.float32(1.0), np.float32(-1.0), np.float32(0.0)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(z0)
                    buf_d.fill(z0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                Y = X @ buf_gu.T
                A = np.where((Y[:, :m] > z0) == (Y[:, m:] > z0), p1, m1)
                X = np.where((A @ buf_d.T) > z0, p1, m1)
        elif mode == "fp64_stream":
            X = qwork_expand_batch(h0, nonces, n, np.float64)
            buf_gu, buf_d = self._ensure_stream_scratch(np.float64)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(0.0)
                    buf_d.fill(0.0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                Y = X @ buf_gu.T
                A = np.where((Y[:, :m] > 0.0) == (Y[:, m:] > 0.0), 1.0, -1.0)
                X = np.where((A @ buf_d.T) > 0.0, 1.0, -1.0)
        elif mode == "int32_cached":
            X = qwork_expand_batch(h0, nonces, n, np.int32)
            for g, u, d in self._ensure_int32_cached():
                A = np.where((X @ g.T > 0) == (X @ u.T > 0), np.int32(1), np.int32(-1))
                X = np.where((A @ d.T) > 0, np.int32(1), np.int32(-1))
        else:  # int32_stream
            X = qwork_expand_batch(h0, nonces, n, np.int32)
            buf_gu, buf_d = self._ensure_stream_scratch(np.int32)
            for g_i16, u_i16, d_i16 in self._ensure_i16_views():
                if ablate_qw:
                    buf_gu.fill(0)
                    buf_d.fill(0)
                else:
                    np.copyto(buf_gu[:m], g_i16, casting="unsafe")
                    np.copyto(buf_gu[m:], u_i16, casting="unsafe")
                    np.copyto(buf_d, d_i16, casting="unsafe")
                Y = X @ buf_gu.T
                A = np.where((Y[:, :m] > 0) == (Y[:, m:] > 0), np.int32(1), np.int32(-1))
                X = np.where((A @ buf_d.T) > 0, np.int32(1), np.int32(-1))

        packed = np.packbits((X > 0).astype(np.uint8), axis=1, bitorder="little")  # (B, 128)
        return np.bitwise_xor.reduce(packed.reshape(-1, 4, 32), axis=1)  # (B, 32)

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        """Evaluate canonical Qwencoin PoW digest strictly using weight-resident SHA-256 + QWork/1."""
        if len(header80) != 80:
            raise ValueError(f"Expected 80-byte header, got {len(header80)}")
        h0 = self.sha256_bytes(self.sha256_bytes(header80[:76] + b"\x00\x00\x00\x00"))
        nonce = struct.unpack("<I", header80[76:80])[0]
        folded = self.qwork_eval_raw(h0, nonce)
        xored = bytes(a ^ b for a, b in zip(folded, h0))
        return self.sha256_bytes(xored)

    def qwork_eval_batch(self, header76: bytes, nonces: Sequence[int] | np.ndarray) -> list[bytes]:
        """Evaluate canonical Qwencoin PoW across a batch of nonces for one 76-byte header prefix."""
        if len(header76) != 76:
            raise ValueError(f"Expected 76-byte header prefix, got {len(header76)}")
        batch_size = len(nonces)
        if batch_size == 0:
            return []
        h0 = self.sha256_bytes(self.sha256_bytes(header76 + b"\x00\x00\x00\x00"))
        folded = self.qwork_eval_raw_batch(h0, nonces)
        h0_arr = np.frombuffer(h0, dtype=np.uint8)[None, :]
        xored = folded ^ h0_arr
        payloads = [xored[i].tobytes() for i in range(batch_size)]
        return self.sha256_batch(payloads)

    def qwork_eval_headers_batch(self, headers80: Sequence[bytes]) -> list[bytes]:
        """Evaluate canonical Qwencoin PoW across a batch of arbitrary 80-byte headers."""
        batch_size = len(headers80)
        if batch_size == 0:
            return []
        for idx, hdr in enumerate(headers80):
            if len(hdr) != 80:
                raise ValueError(f"Expected 80-byte header at index {idx}, got {len(hdr)}")
        zero_headers = [hdr[:76] + b"\x00\x00\x00\x00" for hdr in headers80]
        h0_list = self.sha256_batch(self.sha256_batch(zero_headers))
        nonces = [struct.unpack("<I", hdr[76:80])[0] for hdr in headers80]
        folded = self.qwork_eval_raw_batch(h0_list, nonces)
        h0_arr = np.frombuffer(b"".join(h0_list), dtype=np.uint8).reshape(batch_size, 32)
        xored = folded ^ h0_arr
        payloads = [xored[i].tobytes() for i in range(batch_size)]
        return self.sha256_batch(payloads)

    def reconstruct_qwork_bin(self) -> bytes:
        """Losslessly reconstruct canonical `qwork.bin` byte-for-byte from the safetensors shard."""
        out = bytearray(
            struct.pack("<8s4I", QWORK_MAGIC, self.qwork_layers_count, self.qwork_n, self.qwork_m, 0)
        )
        for layer in range(self.qwork_layers_count):
            for role in ("gate", "up", "down"):
                out.extend(self.reader.read_raw(f"qwork.v1.blk.{layer}.{role}.weight"))
        return bytes(out)

    @staticmethod
    def format_ergo_tool_response(result: dict[str, Any]) -> str:
        """Format a tool execution result into Ergo's native `CodeExecutor<ctrl0>...<ctrl100>` turn."""
        payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        return f"CodeExecutor<ctrl0>{payload}<ctrl100>"

    def handle_ergo_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse Ergo `<ctrl3>{...}<ctrl4>` tool calls and execute weight-resident sha256/qwork calls."""
        results: list[dict[str, Any]] = []
        for m in ERGO_TOOL_CALL_RE.finditer(assistant_text):
            call = json.loads(m.group(1))
            name = call.get("name")
            args = call.get("arguments") or {}
            if name == "sha256":
                raw = bytes.fromhex(str(args["hex"]))
                results.append({"name": "sha256", "digest": self.sha256_hex(raw), "in_weights": True})
            elif name == "qwork_eval":
                hdr = bytes.fromhex(str(args["header80_hex"]))
                dig = self.qwork_eval_header80(hdr)
                results.append(
                    {
                        "name": "qwork_eval",
                        "powhash": dig.hex(),
                        "powhash_display": dig[::-1].hex(),
                        "in_weights": True,
                    }
                )
        return results
