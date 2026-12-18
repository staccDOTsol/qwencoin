#!/usr/bin/env python3
"""Bidirectional Safetensors <-> GGUF Circuit Compiler & Universal GGUF v3 Injector.

Zero external dependencies beyond Python stdlib + NumPy.

Compiles, injects, extracts, and cryptographically audits Qwencoin weight-resident
circuits across Hugging Face `.safetensors`, standalone `qwork.bin`, standalone
`sha256-plan.gguf`, and ANY valid GGUF v3 model (Llama, Qwen3, Inkling, Ergo-dspark,
DeepSeek, etc.) while preserving alignment and all original model tensors & metadata.

CLI subcommands:
  - `safetensors-to-qwork-bin`   : Extract `qwork.v1.*` -> exact `qwork.bin`
  - `safetensors-to-sha256-gguf` : Export all 164 `sha256.*` tensors -> exact `sha256-plan.gguf`
  - `inject-gguf`                : Inject `sha256.*` (and optional `qwork.v1.*`) into any GGUF v3 model
  - `inspect-gguf`               : Audit any GGUF v3 file for Qwencoin circuits & exact SHA-256 digests
  - `gguf-to-safetensors`        : Reverse-compile GGUF (+ optional `qwork.bin`) -> `.safetensors`
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import stat
import struct
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO, Callable

import numpy as np

# Canonical upstream receipts (used for optional verification & inspect-gguf audit reporting).
EXPECTED_SAFETENSORS_SHA256 = "8d6cf33fe88387bf9a999e7808e31f21e74245c14b8a6ae7e5572867dc255ca4"
EXPECTED_UNIFIED_SAFETENSORS_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
KNOWN_CANONICAL_SAFETENSORS_SHA256 = (EXPECTED_SAFETENSORS_SHA256, EXPECTED_UNIFIED_SAFETENSORS_SHA256)
EXPECTED_PLAN_GGUF_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_QWORK_FNV64 = 0x33A548A33925D201

QWORK_MAGIC = b"QWRK1\x00\x00\x00"
QWORK_HEADER_BYTES = 24
SAFETENSORS_DATA_ALIGNMENT = 64
GGUF_MAGIC = b"GGUF"
GGUF_VERSION = 3
GGUF_DEFAULT_ALIGNMENT = 32
STREAM_CHUNK_BYTES = 8 << 20  # 8 MiB streaming copy chunk

DEFAULT_PLAN_ARCH = "inkling_sha256_sparse"
DEFAULT_PLAN_NAME = "Inkling research SHA-256 sparse tensor plan"

# Canonical stage order matching upstream sha256-plan.gguf byte-for-byte.
SHA256_STAGES: tuple[tuple[str, int], ...] = (
    ("pad", 1),
    ("schedule", 10),
    ("round", 13),
    ("feed", 7),
)

# GGUF v3 metadata value type enum (gguf_metadata_value_type).
GGUF_TYPE_UINT8 = 0
GGUF_TYPE_INT8 = 1
GGUF_TYPE_UINT16 = 2
GGUF_TYPE_INT16 = 3
GGUF_TYPE_UINT32 = 4
GGUF_TYPE_INT32 = 5
GGUF_TYPE_FLOAT32 = 6
GGUF_TYPE_BOOL = 7
GGUF_TYPE_STRING = 8
GGUF_TYPE_ARRAY = 9
GGUF_TYPE_UINT64 = 10
GGUF_TYPE_INT64 = 11
GGUF_TYPE_FLOAT64 = 12

GGUF_SCALAR_FMTS: dict[int, tuple[str, int]] = {
    GGUF_TYPE_UINT8: ("<B", 1),
    GGUF_TYPE_INT8: ("<b", 1),
    GGUF_TYPE_UINT16: ("<H", 2),
    GGUF_TYPE_INT16: ("<h", 2),
    GGUF_TYPE_UINT32: ("<I", 4),
    GGUF_TYPE_INT32: ("<i", 4),
    GGUF_TYPE_FLOAT32: ("<f", 4),
    GGUF_TYPE_BOOL: ("<?", 1),
    GGUF_TYPE_UINT64: ("<Q", 8),
    GGUF_TYPE_INT64: ("<q", 8),
    GGUF_TYPE_FLOAT64: ("<d", 8),
}

GGUF_VALUE_TYPE_NAMES: dict[int, str] = {
    0: "UINT8",
    1: "INT8",
    2: "UINT16",
    3: "INT16",
    4: "UINT32",
    5: "INT32",
    6: "FLOAT32",
    7: "BOOL",
    8: "STRING",
    9: "ARRAY",
    10: "UINT64",
    11: "INT64",
    12: "FLOAT64",
}

# Complete GGML tensor type table: ggml_type -> (name, block_size, bytes_per_block).
GGML_TYPES: dict[int, tuple[str, int, int]] = {
    0: ("F32", 1, 4),
    1: ("F16", 1, 2),
    2: ("Q4_0", 32, 18),
    3: ("Q4_1", 32, 20),
    6: ("Q5_0", 32, 22),
    7: ("Q5_1", 32, 24),
    8: ("Q8_0", 32, 34),
    9: ("Q8_1", 32, 36),
    10: ("Q2_K", 256, 84),
    11: ("Q3_K", 256, 110),
    12: ("Q4_K", 256, 144),
    13: ("Q5_K", 256, 176),
    14: ("Q6_K", 256, 210),
    15: ("Q8_K", 256, 292),
    16: ("IQ2_XXS", 256, 66),
    17: ("IQ2_XS", 256, 74),
    18: ("IQ3_XXS", 256, 98),
    19: ("IQ1_S", 256, 50),
    20: ("IQ4_NL", 32, 18),
    21: ("IQ3_S", 256, 110),
    22: ("IQ2_S", 256, 82),
    23: ("IQ4_XS", 256, 136),
    24: ("I8", 1, 1),
    25: ("I16", 1, 2),
    26: ("I32", 1, 4),
    27: ("I64", 1, 8),
    28: ("F64", 1, 8),
    29: ("IQ1_M", 256, 56),
    30: ("BF16", 1, 2),
    34: ("TQ1_0", 256, 54),
    35: ("TQ2_0", 256, 66),
    39: ("MXFP4", 32, 17),
}

GGML_TYPE_F32 = 0
GGML_TYPE_I16 = 25
GGML_TYPE_I32 = 26

ST_DTYPE_TO_GGML: dict[str, int] = {
    "F32": 0,
    "F16": 1,
    "I8": 24,
    "I16": 25,
    "I32": 26,
    "I64": 27,
    "F64": 28,
    "BF16": 30,
}

GGML_TO_ST_DTYPE: dict[int, str] = {v: k for k, v in ST_DTYPE_TO_GGML.items()}

ST_DTYPE_ITEMSIZE: dict[str, int] = {
    "BOOL": 1,
    "U8": 1,
    "I8": 1,
    "F8_E4M3": 1,
    "F8_E5M2": 1,
    "U16": 2,
    "I16": 2,
    "F16": 2,
    "BF16": 2,
    "U32": 4,
    "I32": 4,
    "F32": 4,
    "U64": 8,
    "I64": 8,
    "F64": 8,
}

GGML_TO_NUMPY_DTYPE: dict[int, np.dtype] = {
    0: np.dtype("<f4"),
    1: np.dtype("<f2"),
    24: np.dtype("<i1"),
    25: np.dtype("<i2"),
    26: np.dtype("<i4"),
    27: np.dtype("<i8"),
    28: np.dtype("<f8"),
}

ST_TO_NUMPY_DTYPE: dict[str, np.dtype] = {
    "F32": np.dtype("<f4"),
    "F16": np.dtype("<f2"),
    "I8": np.dtype("<i1"),
    "U8": np.dtype("<u1"),
    "I16": np.dtype("<i2"),
    "U16": np.dtype("<u2"),
    "I32": np.dtype("<i4"),
    "U32": np.dtype("<u4"),
    "I64": np.dtype("<i8"),
    "U64": np.dtype("<u8"),
    "F64": np.dtype("<f8"),
}


def require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def align_up(n: int, alignment: int) -> int:
    require(alignment > 0 and (alignment & (alignment - 1)) == 0, f"Alignment must be a power of 2, got {alignment}")
    return (n + alignment - 1) & -alignment


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _atomic_write(out_path: Path, writer_fn: Callable[[BinaryIO], Any]) -> Any:
    """Write output atomically via sibling temp file + os.replace."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".qwencoin-gguf-", suffix=".partial", dir=out_path.parent)
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb", buffering=1 << 20) as dst:
            result = writer_fn(dst)
            dst.flush()
            os.fsync(dst.fileno())
        os.replace(tmp_path, out_path)
        return result
    except BaseException:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _stream_copy_range(
    src: BinaryIO,
    dst: BinaryIO,
    offset: int,
    length: int,
    hasher: Any | None = None,
    chunk_size: int = STREAM_CHUNK_BYTES,
) -> None:
    src.seek(offset)
    remaining = length
    while remaining > 0:
        chunk = src.read(min(chunk_size, remaining))
        require(bool(chunk), f"Unexpected EOF during streaming copy ({remaining} bytes remaining)")
        dst.write(chunk)
        if hasher is not None:
            hasher.update(chunk)
        remaining -= len(chunk)


# ---------------------------------------------------------------------------
# GGUF v3 wire encoding helpers
# ---------------------------------------------------------------------------

def encode_gguf_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("<Q", len(raw)) + raw


def encode_gguf_value(kind: int, value: Any) -> bytes:
    if kind == GGUF_TYPE_STRING:
        require(isinstance(value, str), f"Expected str for GGUF STRING, got {type(value).__name__}")
        return encode_gguf_string(value)
    if kind == GGUF_TYPE_ARRAY:
        elem_kind, items = value
        out = bytearray(struct.pack("<IQ", elem_kind, len(items)))
        for item in items:
            out.extend(encode_gguf_value(elem_kind, item))
        return bytes(out)
    require(kind in GGUF_SCALAR_FMTS, f"Unsupported GGUF value type: {kind}")
    fmt, _ = GGUF_SCALAR_FMTS[kind]
    return struct.pack(fmt, value)


def encode_gguf_kv(key: str, kind: int, value: Any) -> bytes:
    return encode_gguf_string(key) + struct.pack("<I", kind) + encode_gguf_value(kind, value)


def encode_gguf_tensor_info_prefix(name: str, dims: tuple[int, ...], kind: int) -> bytes:
    require(1 <= len(dims) <= 4 and all(d > 0 for d in dims), f"Invalid GGUF dims {dims} for {name}")
    parts = [encode_gguf_string(name), struct.pack("<I", len(dims))]
    for d in dims:
        parts.append(struct.pack("<Q", int(d)))
    parts.append(struct.pack("<I", kind))
    return b"".join(parts)


# ---------------------------------------------------------------------------
# Universal GGUF v3 parser (zero external deps, arbitrary header size)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GGUFArraySummary:
    elem_type: int
    count: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "elem_type": GGUF_VALUE_TYPE_NAMES.get(self.elem_type, str(self.elem_type)),
            "count": self.count,
        }


@dataclass(frozen=True)
class GGUFMetadataEntry:
    key: str
    kind: int
    value: Any
    raw_value: bytes
    raw_entry: bytes


@dataclass(frozen=True)
class GGUFTensorInfo:
    name: str
    dims: tuple[int, ...]  # GGML inner-first order (ne0, ne1, ...)
    kind: int
    type_name: str
    offset: int            # Relative to GGUFFile.data_offset
    size: int              # Byte size of raw tensor payload
    raw_dir_prefix: bytes  # Encoded name + rank + dims + kind (everything before uint64 offset)

    @property
    def shape_row_major(self) -> tuple[int, ...]:
        """Standard PyTorch/NumPy/Safetensors row-major shape (outer-first)."""
        return tuple(reversed(self.dims))


@dataclass(frozen=True)
class GGUFFile:
    version: int
    meta: dict[str, GGUFMetadataEntry]
    tensors: dict[str, GGUFTensorInfo]
    alignment: int
    header_end: int
    data_offset: int
    file_size: int

    @property
    def data_size(self) -> int:
        return self.file_size - self.data_offset

    def meta_u32(self, key: str) -> int:
        entry = self.meta.get(key)
        require(entry is not None and entry.kind == GGUF_TYPE_UINT32, f"Missing or non-U32 GGUF metadata: {key}")
        return int(entry.value)

    def meta_str(self, key: str, default: str | None = None) -> str | None:
        entry = self.meta.get(key)
        if entry is None:
            return default
        require(entry.kind == GGUF_TYPE_STRING, f"Non-STRING GGUF metadata: {key}")
        return str(entry.value)

    def read_tensor_raw(self, f: BinaryIO, name: str) -> bytes:
        t = self.tensors[name]
        f.seek(self.data_offset + t.offset)
        raw = f.read(t.size)
        require(len(raw) == t.size, f"Short read for GGUF tensor {name}: got {len(raw)}, expected {t.size}")
        return raw

    def read_tensor_numpy(self, f: BinaryIO, name: str) -> np.ndarray:
        """Read an uncompressed GGUF tensor into a NumPy array in row-major shape."""
        t = self.tensors[name]
        require(
            t.kind in GGML_TO_NUMPY_DTYPE,
            f"Tensor {name} has type {t.type_name} (id={t.kind}), which is quantized or non-native to NumPy; use read_tensor_raw()",
        )
        raw = self.read_tensor_raw(f, name)
        dt = GGML_TO_NUMPY_DTYPE[t.kind]
        return np.frombuffer(raw, dtype=dt).reshape(t.shape_row_major).copy()


class _GGUFStreamReader:
    """Buffered binary stream reader capturing exact wire bytes for lossless re-emission."""

    def __init__(self, f: BinaryIO, file_size: int):
        self.f = f
        self.file_size = file_size
        self.pos = 0
        self._capture: bytearray | None = None

    def start_capture(self) -> None:
        self._capture = bytearray()

    def take_capture(self) -> bytes:
        assert self._capture is not None
        out = bytes(self._capture)
        self._capture = None
        return out

    def read_exact(self, n: int) -> bytes:
        require(0 <= n <= self.file_size - self.pos, f"Truncated GGUF header (wanted {n} bytes at offset {self.pos})")
        data = self.f.read(n)
        require(len(data) == n, f"Short read in GGUF header at offset {self.pos}")
        self.pos += n
        if self._capture is not None:
            self._capture.extend(data)
        return data

    def read_struct(self, fmt: str) -> tuple[Any, ...]:
        size = struct.calcsize(fmt)
        return struct.unpack(fmt, self.read_exact(size))

    def read_string(self, decode: bool = True) -> str | bytes:
        (n,) = self.read_struct("<Q")
        raw = self.read_exact(n)
        if not decode:
            return raw
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"Invalid UTF-8 string in GGUF header at offset {self.pos - n}") from exc

    def read_value(self, kind: int, *, decode_array_limit: int = 256, depth: int = 0) -> Any:
        require(depth <= 8, "Excessively nested GGUF metadata array")
        if kind == GGUF_TYPE_STRING:
            return self.read_string(decode=True)
        if kind == GGUF_TYPE_ARRAY:
            elem_kind, count = self.read_struct("<IQ")
            require(count <= (self.file_size - self.pos), f"Truncated GGUF array (count={count})")
            if elem_kind in GGUF_SCALAR_FMTS:
                fmt, item_size = GGUF_SCALAR_FMTS[elem_kind]
                total = count * item_size
                raw = self.read_exact(total)
                if count <= decode_array_limit:
                    return [struct.unpack_from(fmt, raw, i * item_size)[0] for i in range(count)]
                return GGUFArraySummary(elem_type=elem_kind, count=count)
            if elem_kind == GGUF_TYPE_STRING:
                if count <= decode_array_limit:
                    return [self.read_string(decode=True) for _ in range(count)]
                for _ in range(count):
                    self.read_string(decode=False)
                return GGUFArraySummary(elem_type=elem_kind, count=count)
            if elem_kind == GGUF_TYPE_ARRAY:
                if count <= decode_array_limit:
                    return [
                        self.read_value(GGUF_TYPE_ARRAY, decode_array_limit=decode_array_limit, depth=depth + 1)
                        for _ in range(count)
                    ]
                for _ in range(count):
                    self.read_value(GGUF_TYPE_ARRAY, decode_array_limit=0, depth=depth + 1)
                return GGUFArraySummary(elem_type=elem_kind, count=count)
            raise ValueError(f"Unsupported GGUF array element type: {elem_kind}")
        require(kind in GGUF_SCALAR_FMTS, f"Unsupported GGUF metadata type: {kind}")
        fmt, _ = GGUF_SCALAR_FMTS[kind]
        return self.read_struct(fmt)[0]


def parse_gguf(source: Path | str | BinaryIO) -> GGUFFile:
    """Parse and structurally validate ANY little-endian GGUF v3 file."""
    if isinstance(source, (str, Path)):
        path = Path(source)
        with path.open("rb", buffering=1 << 20) as f:
            return parse_gguf(f)

    f = source
    st = os.fstat(f.fileno())
    require(stat.S_ISREG(st.st_mode), "Expected a regular GGUF file")
    file_size = st.st_size
    f.seek(0)

    r = _GGUFStreamReader(f, file_size)
    magic = r.read_exact(4)
    require(magic == GGUF_MAGIC, f"Not a GGUF file (magic={magic!r})")
    (version,) = r.read_struct("<I")
    require(version == GGUF_VERSION, f"Expected little-endian GGUF v3, got version {version}")
    tensor_count, meta_count = r.read_struct("<QQ")
    require(tensor_count <= 1_000_000 and meta_count <= 1_000_000, "Implausible GGUF record counts")

    meta: dict[str, GGUFMetadataEntry] = {}
    for _ in range(meta_count):
        r.start_capture()
        key = str(r.read_string(decode=True))
        require(bool(key) and key not in meta, f"Empty or duplicate GGUF metadata key: {key!r}")
        kind_offset = len(r._capture)  # type: ignore[arg-type]
        (kind,) = r.read_struct("<I")
        val = r.read_value(kind)
        raw_entry = r.take_capture()
        raw_value = raw_entry[kind_offset + 4 :]
        meta[key] = GGUFMetadataEntry(key=key, kind=kind, value=val, raw_value=raw_value, raw_entry=raw_entry)

    alignment = GGUF_DEFAULT_ALIGNMENT
    if "general.alignment" in meta:
        ae = meta["general.alignment"]
        require(ae.kind == GGUF_TYPE_UINT32, "general.alignment must be UINT32")
        alignment = int(ae.value)
    require(
        1 <= alignment <= 65536 and (alignment & (alignment - 1)) == 0,
        f"Invalid GGUF general.alignment: {alignment}",
    )

    raw_tensors: list[tuple[str, tuple[int, ...], int, str, int, int | None, bytes]] = []
    seen_names: set[str] = set()
    for _ in range(tensor_count):
        r.start_capture()
        name = str(r.read_string(decode=True))
        require(bool(name) and name not in seen_names, f"Empty or duplicate GGUF tensor name: {name!r}")
        seen_names.add(name)
        (rank,) = r.read_struct("<I")
        require(1 <= rank <= 4, f"Invalid GGUF tensor rank {rank} for {name}")
        dims = tuple(r.read_struct("<Q")[0] for _ in range(rank))
        require(all(d > 0 for d in dims), f"Zero dimension in GGUF tensor {name}: {dims}")
        (kind,) = r.read_struct("<I")
        raw_dir_prefix = r.take_capture()
        (offset,) = r.read_struct("<Q")

        if kind in GGML_TYPES:
            type_name, block_size, bytes_per_block = GGML_TYPES[kind]
            require(
                dims[0] % block_size == 0,
                f"Fractional quantization block for {name}: ne0={dims[0]} not divisible by {block_size} ({type_name})",
            )
            size: int | None = (math.prod(dims) // block_size) * bytes_per_block
        else:
            type_name = f"UNKNOWN_{kind}"
            size = None
        raw_tensors.append((name, dims, kind, type_name, offset, size, raw_dir_prefix))

    header_end = r.pos
    data_offset = align_up(header_end, alignment)
    require(data_offset <= file_size, "GGUF header alignment padding exceeds file size")
    pad = r.read_exact(data_offset - header_end)
    require(not any(pad), "Non-zero bytes in GGUF header alignment padding")

    data_size = file_size - data_offset

    # Resolve unknown tensor sizes (if any) and validate alignment, bounds, and non-overlap.
    order_by_offset = sorted(range(len(raw_tensors)), key=lambda idx: raw_tensors[idx][4])
    resolved_sizes: dict[int, int] = {}
    for pos_in_sorted, idx in enumerate(order_by_offset):
        name, dims, kind, type_name, offset, size, _ = raw_tensors[idx]
        require(offset % alignment == 0, f"Tensor {name} offset {offset} not aligned to {alignment}")
        if size is None:
            next_end = raw_tensors[order_by_offset[pos_in_sorted + 1]][4] if pos_in_sorted + 1 < len(order_by_offset) else data_size
            require(next_end >= offset, f"Invalid offset ordering for unknown tensor {name}")
            size = next_end - offset
        require(offset + size <= data_size, f"Tensor {name} [{offset}, {offset + size}) exceeds data section ({data_size})")
        if pos_in_sorted + 1 < len(order_by_offset):
            next_name = raw_tensors[order_by_offset[pos_in_sorted + 1]][0]
            next_off = raw_tensors[order_by_offset[pos_in_sorted + 1]][4]
            require(
                offset + size <= next_off,
                f"Overlapping GGUF tensors: {name} ends at {offset + size} > {next_name} starts at {next_off}",
            )
        resolved_sizes[idx] = size

    tensors: dict[str, GGUFTensorInfo] = {}
    for idx, (name, dims, kind, type_name, offset, _, raw_dir_prefix) in enumerate(raw_tensors):
        tensors[name] = GGUFTensorInfo(
            name=name,
            dims=dims,
            kind=kind,
            type_name=type_name,
            offset=offset,
            size=resolved_sizes[idx],
            raw_dir_prefix=raw_dir_prefix,
        )

    return GGUFFile(
        version=version,
        meta=meta,
        tensors=tensors,
        alignment=alignment,
        header_end=header_end,
        data_offset=data_offset,
        file_size=file_size,
    )


# ---------------------------------------------------------------------------
# Safetensors reader (zero external deps)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class SafetensorsTensorInfo:
    name: str
    dtype: str
    shape: tuple[int, ...]
    start: int
    end: int

    @property
    def nbytes(self) -> int:
        return self.end - self.start


class SafetensorsFile:
    """Zero-dependency Hugging Face `.safetensors` reader with strict validation."""

    def __init__(self, path: Path | str):
        self.path = Path(path).resolve(strict=True)
        self.file_size = self.path.stat().st_size
        require(self.file_size >= 8, f"Truncated safetensors file: {self.path.name}")
        with self.path.open("rb") as f:
            (header_len,) = struct.unpack("<Q", f.read(8))
            require(header_len > 0 and 8 + header_len <= self.file_size, f"Invalid safetensors header length: {header_len}")
            header_raw = f.read(header_len)
            require(len(header_raw) == header_len, "Truncated safetensors header")
        header = json.loads(header_raw.decode("utf-8"))
        require(isinstance(header, dict), "Safetensors header must be a JSON object")

        self.header_len = header_len
        self.data_offset = 8 + header_len
        self.data_size = self.file_size - self.data_offset
        raw_meta = header.get("__metadata__", {})
        require(isinstance(raw_meta, dict), "__metadata__ must be an object")
        self.metadata: dict[str, str] = {str(k): str(v) for k, v in raw_meta.items()}

        self.tensors: dict[str, SafetensorsTensorInfo] = {}
        for name, info in header.items():
            if name == "__metadata__":
                continue
            require(isinstance(info, dict), f"Invalid tensor entry for {name}")
            dtype = str(info["dtype"])
            shape = tuple(int(d) for d in info["shape"])
            start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
            require(0 <= start <= end <= self.data_size, f"Out-of-bounds offsets for {name}: [{start}, {end}]")
            if dtype in ST_DTYPE_ITEMSIZE:
                expected = math.prod(shape) * ST_DTYPE_ITEMSIZE[dtype]
                require(end - start == expected, f"Byte size mismatch for {name}: {end - start} != {expected}")
            self.tensors[name] = SafetensorsTensorInfo(name=name, dtype=dtype, shape=shape, start=start, end=end)

    def read_raw(self, name: str) -> bytes:
        t = self.tensors[name]
        with self.path.open("rb") as f:
            f.seek(self.data_offset + t.start)
            raw = f.read(t.nbytes)
        require(len(raw) == t.nbytes, f"Short read for safetensors tensor {name}")
        return raw

    def read_numpy(self, name: str) -> np.ndarray:
        t = self.tensors[name]
        require(t.dtype in ST_TO_NUMPY_DTYPE, f"Unsupported NumPy dtype for {name}: {t.dtype}")
        raw = self.read_raw(name)
        return np.frombuffer(raw, dtype=ST_TO_NUMPY_DTYPE[t.dtype]).reshape(t.shape).copy()


# ---------------------------------------------------------------------------
# Canonical circuit definitions & validation helpers
# ---------------------------------------------------------------------------

def canonical_sha256_tensor_specs() -> list[tuple[str, int]]:
    """Return all 164 canonical `sha256.*` (name, ggml_type) pairs in upstream GGUF order."""
    specs: list[tuple[str, int]] = []
    for stage, n_layers in SHA256_STAGES:
        pre = f"sha256.{stage}"
        specs.append((f"{pre}.constants", GGML_TYPE_F32))
        specs.append((f"{pre}.read", GGML_TYPE_I32))
        for i in range(n_layers):
            specs.append((f"{pre}.layer{i}.rowptr", GGML_TYPE_I32))
            specs.append((f"{pre}.layer{i}.index", GGML_TYPE_I32))
            specs.append((f"{pre}.layer{i}.coeff", GGML_TYPE_F32))
            specs.append((f"{pre}.layer{i}.bias", GGML_TYPE_F32))
            specs.append((f"{pre}.layer{i}.dest", GGML_TYPE_I32))
    specs.append(("sha256.iv", GGML_TYPE_F32))
    return specs


def canonical_qwork_tensor_specs(layers: int = 24, n_dim: int = 1024, m_dim: int = 3584) -> list[tuple[str, tuple[int, int]]]:
    """Return canonical `qwork.v1.*` (name, row_major_shape) pairs in canonical order."""
    specs: list[tuple[str, tuple[int, int]]] = []
    for blk in range(layers):
        specs.append((f"qwork.v1.blk.{blk}.gate.weight", (m_dim, n_dim)))
        specs.append((f"qwork.v1.blk.{blk}.up.weight", (m_dim, n_dim)))
        specs.append((f"qwork.v1.blk.{blk}.down.weight", (n_dim, m_dim)))
    return specs


def _extract_sha256_meta_from_safetensors(st: SafetensorsFile) -> tuple[str, str, list[tuple[str, int]]]:
    meta = st.metadata
    arch = meta.get("general.architecture", DEFAULT_PLAN_ARCH)
    name = meta.get("general.name", DEFAULT_PLAN_NAME)
    u32_keys = [
        "sha256.plan_version",
        "sha256.max_bytes",
        "sha256.max_blocks",
    ]
    for stage, _ in SHA256_STAGES:
        u32_keys.append(f"sha256.{stage}.width")
        u32_keys.append(f"sha256.{stage}.layers")
    u32_entries: list[tuple[str, int]] = []
    for k in u32_keys:
        require(k in meta, f"Missing required safetensors metadata key: {k}")
        val = int(meta[k])
        require(0 <= val <= 0xFFFFFFFF, f"Metadata {k}={val} out of U32 range")
        u32_entries.append((k, val))
    for stage, expected_layers in SHA256_STAGES:
        got = int(meta[f"sha256.{stage}.layers"])
        require(got == expected_layers, f"Unexpected {stage} layer count: {got} != {expected_layers}")
    return arch, name, u32_entries


def _extract_sha256_meta_from_gguf(g: GGUFFile) -> tuple[str, str, list[tuple[str, int]]]:
    arch = g.meta_str("general.architecture", DEFAULT_PLAN_ARCH) or DEFAULT_PLAN_ARCH
    name = g.meta_str("general.name", DEFAULT_PLAN_NAME) or DEFAULT_PLAN_NAME
    u32_keys = [
        "sha256.plan_version",
        "sha256.max_bytes",
        "sha256.max_blocks",
    ]
    for stage, _ in SHA256_STAGES:
        u32_keys.append(f"sha256.{stage}.width")
        u32_keys.append(f"sha256.{stage}.layers")
    u32_entries = [(k, g.meta_u32(k)) for k in u32_keys]
    for stage, expected_layers in SHA256_STAGES:
        got = g.meta_u32(f"sha256.{stage}.layers")
        require(got == expected_layers, f"Unexpected {stage} layer count: {got} != {expected_layers}")
    return arch, name, u32_entries


def _extract_qwork_params_from_safetensors(st: SafetensorsFile) -> dict[str, Any]:
    meta = st.metadata
    layers = int(meta.get("qwork.layers", "24"))
    n_dim = int(meta.get("qwork.n", "1024"))
    m_dim = int(meta.get("qwork.m", "3584"))
    magic_str = meta.get("qwork.magic", "QWRK1")
    magic8 = magic_str.encode("ascii").ljust(8, b"\x00")
    require(len(magic8) == 8, f"Invalid qwork.magic: {magic_str!r}")
    require(layers > 0 and n_dim > 0 and m_dim > 0, "Invalid QWork dimensions")
    return {
        "version": int(meta.get("qwork.version", "1")),
        "layers": layers,
        "n": n_dim,
        "m": m_dim,
        "magic": magic_str,
        "magic8": magic8,
        "scale": int(meta.get("qwork.scale", "4096")),
        "max_abs_weight": int(meta["qwork.max_abs_weight"]) if "qwork.max_abs_weight" in meta else None,
        "max_abs_dot_bound": int(meta["qwork.max_abs_dot_bound"]) if "qwork.max_abs_dot_bound" in meta else None,
        "circuit_version": int(meta.get("qwencoin.circuit_version", "1")),
        "qwork_bin_sha256": meta.get("qwencoin.qwork_bin_sha256"),
        "qwork_fnv64": meta.get("qwencoin.qwork_fnv64"),
    }


def _parse_qwork_bin_header(qwork_bin_path: Path) -> tuple[bytes, int, int, int, int]:
    file_size = qwork_bin_path.stat().st_size
    require(file_size >= QWORK_HEADER_BYTES, f"Truncated qwork.bin: {file_size} bytes")
    with qwork_bin_path.open("rb") as f:
        hdr = f.read(QWORK_HEADER_BYTES)
    magic8, layers, n_dim, m_dim, reserved = struct.unpack("<8s4I", hdr)
    require(magic8 == QWORK_MAGIC and reserved == 0, f"Unexpected qwork.bin header: magic={magic8!r} rsv={reserved}")
    require(layers > 0 and n_dim > 0 and m_dim > 0, f"Invalid qwork.bin dims: L={layers} N={n_dim} M={m_dim}")
    expected_size = QWORK_HEADER_BYTES + layers * 3 * (n_dim * m_dim * 2)
    require(file_size == expected_size, f"qwork.bin size mismatch: {file_size} != {expected_size}")
    return magic8, layers, n_dim, m_dim, reserved


def _build_canonical_sha256_plan_gguf_bytes(
    *,
    arch: str,
    plan_name: str,
    u32_entries: list[tuple[str, int]],
    tensor_dims_and_bytes: list[tuple[str, tuple[int, ...], int, bytes]],
    alignment: int = GGUF_DEFAULT_ALIGNMENT,
) -> bytes:
    """Serialize the 164 SHA-256 sparse circuit tensors into canonical GGUF v3 bytes."""
    kv_chunks = [
        encode_gguf_kv("general.architecture", GGUF_TYPE_STRING, arch),
        encode_gguf_kv("general.name", GGUF_TYPE_STRING, plan_name),
    ]
    if alignment != GGUF_DEFAULT_ALIGNMENT:
        kv_chunks.append(encode_gguf_kv("general.alignment", GGUF_TYPE_UINT32, alignment))
    for k, v in u32_entries:
        kv_chunks.append(encode_gguf_kv(k, GGUF_TYPE_UINT32, v))

    dir_chunks: list[bytes] = []
    payload_chunks: list[bytes] = []
    rel_offset = 0
    for name, dims, ggml_kind, raw in tensor_dims_and_bytes:
        dir_chunks.append(encode_gguf_tensor_info_prefix(name, dims, ggml_kind) + struct.pack("<Q", rel_offset))
        padded = align_up(len(raw), alignment)
        payload_chunks.append(raw)
        if padded > len(raw):
            payload_chunks.append(b"\x00" * (padded - len(raw)))
        rel_offset += padded

    header = (
        GGUF_MAGIC
        + struct.pack("<IQQ", GGUF_VERSION, len(tensor_dims_and_bytes), len(kv_chunks))
        + b"".join(kv_chunks)
        + b"".join(dir_chunks)
    )
    header_padded = header.ljust(align_up(len(header), alignment), b"\x00")
    return header_padded + b"".join(payload_chunks)


# ---------------------------------------------------------------------------
# Subcommand 1: safetensors-to-qwork-bin
# ---------------------------------------------------------------------------

def safetensors_to_qwork_bin(
    safetensors_path: Path | str,
    out_path: Path | str,
    *,
    verify_digest: bool = True,
) -> dict[str, Any]:
    """Extract `qwork.v1.*` INT16 matrices from safetensors -> byte-exact `qwork.bin`."""
    st = SafetensorsFile(safetensors_path)
    out = Path(out_path)
    qp = _extract_qwork_params_from_safetensors(st)
    layers, n_dim, m_dim = qp["layers"], qp["n"], qp["m"]
    specs = canonical_qwork_tensor_specs(layers=layers, n_dim=n_dim, m_dim=m_dim)

    for name, expected_shape in specs:
        require(name in st.tensors, f"Missing QWork tensor in safetensors: {name}")
        t = st.tensors[name]
        require(t.dtype == "I16", f"Expected I16 dtype for {name}, got {t.dtype}")
        require(t.shape == expected_shape, f"Unexpected shape for {name}: {t.shape} != {expected_shape}")

    qwork_header = struct.pack("<8s4I", qp["magic8"], layers, n_dim, m_dim, 0)

    def _emit(dst: BinaryIO) -> tuple[str, int]:
        h = hashlib.sha256()
        dst.write(qwork_header)
        h.update(qwork_header)
        written = len(qwork_header)
        with st.path.open("rb", buffering=1 << 20) as src:
            for name, _ in specs:
                t = st.tensors[name]
                _stream_copy_range(src, dst, st.data_offset + t.start, t.nbytes, hasher=h)
                written += t.nbytes
        return h.hexdigest(), written

    digest, total_bytes = _atomic_write(out, _emit)

    expected_meta_sha = qp.get("qwork_bin_sha256")
    verified_against_meta: bool | None = None
    if expected_meta_sha is not None:
        verified_against_meta = digest == expected_meta_sha
        if verify_digest:
            require(
                verified_against_meta,
                f"Extracted qwork.bin SHA-256 mismatch: got {digest}, metadata expected {expected_meta_sha}",
            )

    return {
        "command": "safetensors-to-qwork-bin",
        "output_path": str(out),
        "bytes": total_bytes,
        "sha256": digest,
        "layers": layers,
        "n": n_dim,
        "m": m_dim,
        "tensor_count": len(specs),
        "verified_against_metadata": verified_against_meta,
        "matches_canonical_qwork_sha256": digest == EXPECTED_QWORK_BIN_SHA256,
    }


# ---------------------------------------------------------------------------
# Subcommand 2: safetensors-to-sha256-gguf
# ---------------------------------------------------------------------------

def safetensors_to_sha256_gguf(
    safetensors_path: Path | str,
    out_path: Path | str,
    *,
    alignment: int = GGUF_DEFAULT_ALIGNMENT,
    verify_digest: bool = True,
) -> dict[str, Any]:
    """Export all 164 `sha256.*` tensors + GGUF v3 metadata -> canonical `sha256-plan.gguf`."""
    require(1 <= alignment <= 65536 and (alignment & (alignment - 1)) == 0, f"Invalid alignment: {alignment}")
    st = SafetensorsFile(safetensors_path)
    out = Path(out_path)
    arch, plan_name, u32_entries = _extract_sha256_meta_from_safetensors(st)
    specs = canonical_sha256_tensor_specs()

    tensor_rows: list[tuple[str, tuple[int, ...], int, bytes]] = []
    with st.path.open("rb", buffering=1 << 20) as src:
        for name, expected_ggml_kind in specs:
            require(name in st.tensors, f"Missing SHA-256 tensor in safetensors: {name}")
            t = st.tensors[name]
            expected_st_dtype = GGML_TO_ST_DTYPE[expected_ggml_kind]
            require(t.dtype == expected_st_dtype, f"Expected dtype {expected_st_dtype} for {name}, got {t.dtype}")
            require(len(t.shape) == 1, f"Expected 1D tensor for {name}, got shape {t.shape}")
            if name == "sha256.iv":
                require(t.shape == (256,), f"Expected sha256.iv shape (256,), got {t.shape}")
            src.seek(st.data_offset + t.start)
            raw = src.read(t.nbytes)
            require(len(raw) == t.nbytes, f"Short read for {name}")
            dims_ggml = tuple(reversed(t.shape))
            tensor_rows.append((name, dims_ggml, expected_ggml_kind, raw))

    gguf_bytes = _build_canonical_sha256_plan_gguf_bytes(
        arch=arch,
        plan_name=plan_name,
        u32_entries=u32_entries,
        tensor_dims_and_bytes=tensor_rows,
        alignment=alignment,
    )
    digest = hashlib.sha256(gguf_bytes).hexdigest()

    expected_meta_sha = st.metadata.get("qwencoin.sha256_plan_sha256")
    verified_against_meta: bool | None = None
    if expected_meta_sha is not None and alignment == GGUF_DEFAULT_ALIGNMENT:
        verified_against_meta = digest == expected_meta_sha
        if verify_digest:
            require(
                verified_against_meta,
                f"Exported sha256-plan.gguf SHA-256 mismatch: got {digest}, metadata expected {expected_meta_sha}",
            )

    def _emit(dst: BinaryIO) -> None:
        dst.write(gguf_bytes)

    _atomic_write(out, _emit)

    return {
        "command": "safetensors-to-sha256-gguf",
        "output_path": str(out),
        "bytes": len(gguf_bytes),
        "sha256": digest,
        "tensor_count": len(tensor_rows),
        "metadata_count": 2 + len(u32_entries) + (1 if alignment != GGUF_DEFAULT_ALIGNMENT else 0),
        "alignment": alignment,
        "verified_against_metadata": verified_against_meta,
        "matches_canonical_plan_sha256": digest == EXPECTED_PLAN_GGUF_SHA256,
    }


# ---------------------------------------------------------------------------
# Subcommand 3: inject-gguf (Universal GGUF v3 circuit injector)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _StreamTensorSource:
    name: str
    dims: tuple[int, ...]  # GGML inner-first order
    kind: int
    src_path: Path
    src_offset: int
    nbytes: int


def _prepare_circuit_payloads(
    *,
    circuits_safetensors: Path | None,
    plan_gguf: Path | None,
    qwork_bin: Path | None,
    include_qwork: bool,
) -> tuple[list[tuple[str, bytes]], list[_StreamTensorSource], int, int]:
    """Gather metadata entries and streaming tensor descriptors for SHA-256 (+ optional QWork/1)."""
    require(
        (circuits_safetensors is not None) or (plan_gguf is not None),
        "Provide either --circuits <model-qwencoin-circuits.safetensors> or --plan-gguf <sha256-plan.gguf>",
    )

    extra_kv: list[tuple[str, bytes]] = []
    extra_tensors: list[_StreamTensorSource] = []
    sha_count = 0
    qw_count = 0

    st: SafetensorsFile | None = SafetensorsFile(circuits_safetensors) if circuits_safetensors is not None else None

    # 1. Load the 164 SHA-256 sparse circuit tensors + 11 sha256.* metadata fields.
    if st is not None and plan_gguf is None:
        _, _, u32_entries = _extract_sha256_meta_from_safetensors(st)
        for k, v in u32_entries:
            extra_kv.append((k, encode_gguf_kv(k, GGUF_TYPE_UINT32, v)))
        for name, expected_kind in canonical_sha256_tensor_specs():
            require(name in st.tensors, f"Missing SHA-256 tensor in safetensors: {name}")
            t = st.tensors[name]
            require(t.dtype == GGML_TO_ST_DTYPE[expected_kind], f"Dtype mismatch for {name}")
            require(len(t.shape) == 1, f"Expected 1D tensor for {name}")
            extra_tensors.append(
                _StreamTensorSource(
                    name=name,
                    dims=tuple(reversed(t.shape)),
                    kind=expected_kind,
                    src_path=st.path,
                    src_offset=st.data_offset + t.start,
                    nbytes=t.nbytes,
                )
            )
            sha_count += 1
    else:
        assert plan_gguf is not None
        plan_path = plan_gguf.resolve(strict=True)
        g_plan = parse_gguf(plan_path)
        _, _, u32_entries = _extract_sha256_meta_from_gguf(g_plan)
        for k, v in u32_entries:
            extra_kv.append((k, encode_gguf_kv(k, GGUF_TYPE_UINT32, v)))
        for name, expected_kind in canonical_sha256_tensor_specs():
            require(name in g_plan.tensors, f"Missing SHA-256 tensor in plan GGUF: {name}")
            gt = g_plan.tensors[name]
            require(gt.kind == expected_kind and len(gt.dims) == 1, f"Type/rank mismatch for {name}")
            extra_tensors.append(
                _StreamTensorSource(
                    name=name,
                    dims=gt.dims,
                    kind=gt.kind,
                    src_path=plan_path,
                    src_offset=g_plan.data_offset + gt.offset,
                    nbytes=gt.size,
                )
            )
            sha_count += 1

    # 2. Optionally load the 72 QWork/1 INT16 consensus tensors + qwork.* metadata.
    if include_qwork:
        if qwork_bin is not None:
            qb_path = qwork_bin.resolve(strict=True)
            _, layers, n_dim, m_dim, _ = _parse_qwork_bin_header(qb_path)
            extra_kv.extend([
                ("qwork.version", encode_gguf_kv("qwork.version", GGUF_TYPE_UINT32, 1)),
                ("qwork.layers", encode_gguf_kv("qwork.layers", GGUF_TYPE_UINT32, layers)),
                ("qwork.n", encode_gguf_kv("qwork.n", GGUF_TYPE_UINT32, n_dim)),
                ("qwork.m", encode_gguf_kv("qwork.m", GGUF_TYPE_UINT32, m_dim)),
                ("qwork.magic", encode_gguf_kv("qwork.magic", GGUF_TYPE_STRING, "QWRK1")),
                ("qwork.scale", encode_gguf_kv("qwork.scale", GGUF_TYPE_UINT32, 4096)),
            ])
            cursor = QWORK_HEADER_BYTES
            for name, shape in canonical_qwork_tensor_specs(layers=layers, n_dim=n_dim, m_dim=m_dim):
                nbytes = shape[0] * shape[1] * 2
                extra_tensors.append(
                    _StreamTensorSource(
                        name=name,
                        dims=tuple(reversed(shape)),  # GGML inner-first (ne0, ne1)
                        kind=GGML_TYPE_I16,
                        src_path=qb_path,
                        src_offset=cursor,
                        nbytes=nbytes,
                    )
                )
                cursor += nbytes
                qw_count += 1
        else:
            require(
                st is not None,
                "Cannot include QWork tensors without --circuits <safetensors> or --qwork-bin <qwork.bin>",
            )
            assert st is not None
            qp = _extract_qwork_params_from_safetensors(st)
            layers, n_dim, m_dim = qp["layers"], qp["n"], qp["m"]
            extra_kv.extend([
                ("qwork.version", encode_gguf_kv("qwork.version", GGUF_TYPE_UINT32, qp["version"])),
                ("qwork.layers", encode_gguf_kv("qwork.layers", GGUF_TYPE_UINT32, layers)),
                ("qwork.n", encode_gguf_kv("qwork.n", GGUF_TYPE_UINT32, n_dim)),
                ("qwork.m", encode_gguf_kv("qwork.m", GGUF_TYPE_UINT32, m_dim)),
                ("qwork.magic", encode_gguf_kv("qwork.magic", GGUF_TYPE_STRING, qp["magic"])),
                ("qwork.scale", encode_gguf_kv("qwork.scale", GGUF_TYPE_UINT32, qp["scale"])),
            ])
            if qp["max_abs_weight"] is not None:
                extra_kv.append(("qwork.max_abs_weight", encode_gguf_kv("qwork.max_abs_weight", GGUF_TYPE_UINT32, qp["max_abs_weight"])))
            if qp["max_abs_dot_bound"] is not None:
                extra_kv.append(("qwork.max_abs_dot_bound", encode_gguf_kv("qwork.max_abs_dot_bound", GGUF_TYPE_UINT32, qp["max_abs_dot_bound"])))
            extra_kv.append(("qwencoin.circuit_version", encode_gguf_kv("qwencoin.circuit_version", GGUF_TYPE_UINT32, qp["circuit_version"])))
            if qp["qwork_bin_sha256"]:
                extra_kv.append(("qwencoin.qwork_bin_sha256", encode_gguf_kv("qwencoin.qwork_bin_sha256", GGUF_TYPE_STRING, qp["qwork_bin_sha256"])))
            if qp["qwork_fnv64"]:
                extra_kv.append(("qwencoin.qwork_fnv64", encode_gguf_kv("qwencoin.qwork_fnv64", GGUF_TYPE_STRING, qp["qwork_fnv64"])))

            for name, expected_shape in canonical_qwork_tensor_specs(layers=layers, n_dim=n_dim, m_dim=m_dim):
                require(name in st.tensors, f"Missing QWork tensor in safetensors: {name}")
                t = st.tensors[name]
                require(t.dtype == "I16" and t.shape == expected_shape, f"QWork tensor mismatch for {name}")
                extra_tensors.append(
                    _StreamTensorSource(
                        name=name,
                        dims=tuple(reversed(t.shape)),
                        kind=GGML_TYPE_I16,
                        src_path=st.path,
                        src_offset=st.data_offset + t.start,
                        nbytes=t.nbytes,
                    )
                )
                qw_count += 1

    return extra_kv, extra_tensors, sha_count, qw_count


def inject_gguf(
    base_gguf_path: Path | str,
    out_path: Path | str,
    *,
    circuits_safetensors: Path | str | None = None,
    plan_gguf: Path | str | None = None,
    qwork_bin: Path | str | None = None,
    include_qwork: bool = False,
) -> dict[str, Any]:
    """Inject Qwencoin SHA-256 (+ optional QWork/1) circuits into ANY valid GGUF v3 model."""
    base_path = Path(base_gguf_path).resolve(strict=True)
    out = Path(out_path)
    base = parse_gguf(base_path)

    # Guard against split multi-file GGUF shards and duplicate injection.
    require(
        not any(k.startswith("split.") for k in base.meta),
        "Split GGUF shards (split.* metadata) are not supported for direct injection; merge shards first",
    )
    require(
        not any(k.startswith("sha256.") for k in (*base.meta, *base.tensors)),
        "Base GGUF already contains sha256.* metadata or tensors",
    )
    if include_qwork:
        require(
            not any(k.startswith("qwork.") for k in (*base.meta, *base.tensors)),
            "Base GGUF already contains qwork.* metadata or tensors",
        )

    extra_kv, extra_tensors, sha_count, qw_count = _prepare_circuit_payloads(
        circuits_safetensors=Path(circuits_safetensors) if circuits_safetensors is not None else None,
        plan_gguf=Path(plan_gguf) if plan_gguf is not None else None,
        qwork_bin=Path(qwork_bin) if qwork_bin is not None else None,
        include_qwork=include_qwork,
    )

    for k, _ in extra_kv:
        require(k not in base.meta, f"Metadata key collision with base GGUF: {k}")
    for ts in extra_tensors:
        require(ts.name not in base.tensors, f"Tensor name collision with base GGUF: {ts.name}")

    alignment = base.alignment
    base_data_size = base.data_size
    base_tail_pad = align_up(base_data_size, alignment) - base_data_size
    shift = base_data_size + base_tail_pad

    # Assemble combined metadata (all original base KV verbatim + injected circuit KV).
    all_kv_raw = [entry.raw_entry for entry in base.meta.values()]
    all_kv_raw.extend(raw for _, raw in extra_kv)

    # Assemble combined tensor directory (all original base tensors verbatim + shifted injected tensors).
    all_dir_raw = [t.raw_dir_prefix + struct.pack("<Q", t.offset) for t in base.tensors.values()]
    rel_offset = 0
    tensor_paddings: list[int] = []
    for ts in extra_tensors:
        all_dir_raw.append(encode_gguf_tensor_info_prefix(ts.name, ts.dims, ts.kind) + struct.pack("<Q", shift + rel_offset))
        padded = align_up(ts.nbytes, alignment)
        tensor_paddings.append(padded - ts.nbytes)
        rel_offset += padded

    header_raw = (
        GGUF_MAGIC
        + struct.pack("<IQQ", GGUF_VERSION, len(all_dir_raw), len(all_kv_raw))
        + b"".join(all_kv_raw)
        + b"".join(all_dir_raw)
    )
    prefix = header_raw.ljust(align_up(len(header_raw), alignment), b"\x00")
    expected_total_size = len(prefix) + shift + rel_offset

    def _emit(dst: BinaryIO) -> str:
        h = hashlib.sha256()
        dst.write(prefix)
        h.update(prefix)

        # Stream original base tensor data section verbatim.
        with base_path.open("rb", buffering=1 << 20) as base_f:
            _stream_copy_range(base_f, dst, base.data_offset, base_data_size, hasher=h)
        if base_tail_pad:
            z = b"\x00" * base_tail_pad
            dst.write(z)
            h.update(z)

        # Stream injected circuit tensors, keeping source file handles open by path for efficiency.
        open_handles: dict[Path, BinaryIO] = {}
        try:
            for ts, pad_len in zip(extra_tensors, tensor_paddings):
                src_f = open_handles.get(ts.src_path)
                if src_f is None:
                    src_f = ts.src_path.open("rb", buffering=1 << 20)
                    open_handles[ts.src_path] = src_f
                _stream_copy_range(src_f, dst, ts.src_offset, ts.nbytes, hasher=h)
                if pad_len:
                    z = b"\x00" * pad_len
                    dst.write(z)
                    h.update(z)
        finally:
            for fh in open_handles.values():
                fh.close()
        return h.hexdigest()

    out_sha = _atomic_write(out, _emit)
    actual_size = out.stat().st_size
    require(actual_size == expected_total_size, f"Unexpected injected GGUF size: {actual_size} != {expected_total_size}")

    return {
        "command": "inject-gguf",
        "output_path": str(out),
        "bytes": actual_size,
        "sha256": out_sha,
        "base_architecture": base.meta_str("general.architecture", "<unspecified>"),
        "base_name": base.meta_str("general.name", "<unspecified>"),
        "alignment": alignment,
        "base_tensor_count": len(base.tensors),
        "injected_sha256_tensors": sha_count,
        "injected_qwork_tensors": qw_count,
        "total_tensor_count": len(all_dir_raw),
        "total_metadata_count": len(all_kv_raw),
        "base_tail_pad_bytes": base_tail_pad,
    }


# ---------------------------------------------------------------------------
# Subcommand 4: inspect-gguf (Audit GGUF for Qwencoin circuits & digests)
# ---------------------------------------------------------------------------

def inspect_gguf(
    gguf_path: Path | str,
    *,
    compute_file_sha256: bool = True,
    include_tensor_digests: bool = False,
) -> dict[str, Any]:
    """Audit any GGUF v3 file for Qwencoin SHA-256 & QWork/1 circuit tensors and exact SHA-256 digests."""
    path = Path(gguf_path).resolve(strict=True)
    g = parse_gguf(path)

    dtype_histogram: dict[str, int] = {}
    for t in g.tensors.values():
        dtype_histogram[t.type_name] = dtype_histogram.get(t.type_name, 0) + 1

    # Audit SHA-256 circuit namespace.
    canonical_sha_specs = canonical_sha256_tensor_specs()
    present_sha = [name for name in g.tensors if name.startswith("sha256.")]
    missing_sha = [name for name, _ in canonical_sha_specs if name not in g.tensors]
    sha_type_errors: list[str] = []
    for name, expected_kind in canonical_sha_specs:
        if name in g.tensors:
            t = g.tensors[name]
            if t.kind != expected_kind or len(t.dims) != 1:
                sha_type_errors.append(f"{name}: got kind={t.type_name} dims={t.dims}")
            if name == "sha256.iv" and t.dims != (256,):
                sha_type_errors.append(f"sha256.iv: expected dims (256,), got {t.dims}")

    sha_meta_keys = [
        "sha256.plan_version",
        "sha256.max_bytes",
        "sha256.max_blocks",
        *(f"sha256.{st}.{k}" for st, _ in SHA256_STAGES for k in ("width", "layers")),
    ]
    missing_sha_meta = [k for k in sha_meta_keys if k not in g.meta]
    sha_meta_values = {k: g.meta[k].value for k in sha_meta_keys if k in g.meta}
    for k in sha_meta_keys:
        if k in g.meta and g.meta[k].kind != GGUF_TYPE_UINT32:
            sha_type_errors.append(
                f"metadata {k}: expected UINT32, got {GGUF_VALUE_TYPE_NAMES.get(g.meta[k].kind, g.meta[k].kind)}"
            )
    for st_name, expected_layers in SHA256_STAGES:
        lk = f"sha256.{st_name}.layers"
        if lk in g.meta and g.meta[lk].kind == GGUF_TYPE_UINT32 and int(g.meta[lk].value) != expected_layers:
            sha_type_errors.append(f"metadata {lk}: expected {expected_layers}, got {g.meta[lk].value}")

    sha_complete = (not missing_sha) and (not missing_sha_meta) and (not sha_type_errors)

    # Audit QWork/1 circuit namespace.
    def _u32_meta_or(key: str, default: int) -> int:
        entry = g.meta.get(key)
        if entry is not None and entry.kind == GGUF_TYPE_UINT32:
            return int(entry.value)
        return default

    qw_layers = _u32_meta_or("qwork.layers", 24)
    qw_n = _u32_meta_or("qwork.n", 1024)
    qw_m = _u32_meta_or("qwork.m", 3584)
    canonical_qw_specs = canonical_qwork_tensor_specs(layers=qw_layers, n_dim=qw_n, m_dim=qw_m)
    present_qw = [name for name in g.tensors if name.startswith("qwork.v1.")]
    missing_qw = [name for name, _ in canonical_qw_specs if name not in g.tensors]
    qw_type_errors: list[str] = []
    for name, expected_shape in canonical_qw_specs:
        if name in g.tensors:
            t = g.tensors[name]
            expected_dims = tuple(reversed(expected_shape))
            if t.kind != GGML_TYPE_I16 or t.dims != expected_dims:
                qw_type_errors.append(f"{name}: got kind={t.type_name} dims={t.dims}, expected I16 {expected_dims}")
    qw_complete = (not missing_qw) and (not qw_type_errors)

    sha_canonical_plan_digest: str | None = None
    sha_bundle_digest: str | None = None
    qw_reconstructed_bin_digest: str | None = None
    qw_bundle_digest: str | None = None
    tensor_digests: dict[str, str] = {}

    with path.open("rb", buffering=1 << 20) as f:
        if present_sha:
            h_bundle = hashlib.sha256()
            tensor_rows_for_plan: list[tuple[str, tuple[int, ...], int, bytes]] = []
            for name, expected_kind in canonical_sha_specs:
                if name not in g.tensors:
                    continue
                t = g.tensors[name]
                raw = g.read_tensor_raw(f, name)
                td = hashlib.sha256(raw).hexdigest()
                if include_tensor_digests:
                    tensor_digests[name] = td
                h_bundle.update(f"{name}:{t.type_name}:{t.dims}:".encode("utf-8"))
                h_bundle.update(raw)
                if sha_complete:
                    tensor_rows_for_plan.append((name, t.dims, expected_kind, raw))
            sha_bundle_digest = h_bundle.hexdigest()
            if sha_complete:
                u32_entries = [(k, int(g.meta[k].value)) for k in sha_meta_keys]
                plan_bytes = _build_canonical_sha256_plan_gguf_bytes(
                    arch=DEFAULT_PLAN_ARCH,
                    plan_name=DEFAULT_PLAN_NAME,
                    u32_entries=u32_entries,
                    tensor_dims_and_bytes=tensor_rows_for_plan,
                    alignment=GGUF_DEFAULT_ALIGNMENT,
                )
                sha_canonical_plan_digest = hashlib.sha256(plan_bytes).hexdigest()

        if present_qw:
            h_qw_bundle = hashlib.sha256()
            h_qw_bin = hashlib.sha256()
            if qw_complete:
                h_qw_bin.update(struct.pack("<8s4I", QWORK_MAGIC, qw_layers, qw_n, qw_m, 0))
            for name, _ in canonical_qw_specs:
                if name not in g.tensors:
                    continue
                t = g.tensors[name]
                h_t = hashlib.sha256()
                f.seek(g.data_offset + t.offset)
                rem = t.size
                h_qw_bundle.update(f"{name}:{t.type_name}:{t.dims}:".encode("utf-8"))
                while rem > 0:
                    chunk = f.read(min(STREAM_CHUNK_BYTES, rem))
                    require(bool(chunk), f"Short read hashing {name}")
                    h_t.update(chunk)
                    h_qw_bundle.update(chunk)
                    if qw_complete:
                        h_qw_bin.update(chunk)
                    rem -= len(chunk)
                if include_tensor_digests:
                    tensor_digests[name] = h_t.hexdigest()
            qw_bundle_digest = h_qw_bundle.hexdigest()
            if qw_complete:
                qw_reconstructed_bin_digest = h_qw_bin.hexdigest()

    file_sha = sha256_file(path) if compute_file_sha256 else None

    report: dict[str, Any] = {
        "command": "inspect-gguf",
        "path": str(path),
        "file_size": g.file_size,
        "file_sha256": file_sha,
        "gguf_version": g.version,
        "alignment": g.alignment,
        "data_offset": g.data_offset,
        "general_architecture": g.meta_str("general.architecture"),
        "general_name": g.meta_str("general.name"),
        "metadata_count": len(g.meta),
        "tensor_count": len(g.tensors),
        "dtype_histogram": dtype_histogram,
        "alignment_and_bounds_valid": True,
        "sha256_circuit": {
            "complete": sha_complete,
            "present_tensors": len(present_sha),
            "expected_tensors": len(canonical_sha_specs),
            "missing_tensors": missing_sha,
            "missing_metadata": missing_sha_meta,
            "type_or_shape_errors": sha_type_errors,
            "metadata": sha_meta_values,
            "tensors_bundle_sha256": sha_bundle_digest,
            "canonical_plan_gguf_sha256": sha_canonical_plan_digest,
            "matches_canonical_plan_sha256": sha_canonical_plan_digest == EXPECTED_PLAN_GGUF_SHA256,
        },
        "qwork_circuit": {
            "complete": qw_complete,
            "present_tensors": len(present_qw),
            "expected_tensors": len(canonical_qw_specs),
            "missing_tensors": missing_qw,
            "type_or_shape_errors": qw_type_errors,
            "layers": qw_layers if present_qw else None,
            "n": qw_n if present_qw else None,
            "m": qw_m if present_qw else None,
            "tensors_bundle_sha256": qw_bundle_digest,
            "reconstructed_qwork_bin_sha256": qw_reconstructed_bin_digest,
            "matches_canonical_qwork_sha256": qw_reconstructed_bin_digest == EXPECTED_QWORK_BIN_SHA256,
        },
    }
    if include_tensor_digests:
        report["circuit_tensor_digests"] = tensor_digests
    return report


# ---------------------------------------------------------------------------
# Subcommand 5 (Bidirectional reverse compiler): gguf-to-safetensors
# ---------------------------------------------------------------------------

def gguf_to_safetensors(
    gguf_path: Path | str,
    out_path: Path | str,
    *,
    qwork_bin_path: Path | str | None = None,
    include_qwork: bool = True,
) -> dict[str, Any]:
    """Reverse-compile GGUF (`sha256-plan.gguf` or circuit-injected model) + optional `qwork.bin` -> `.safetensors`.

    When given canonical `sha256-plan.gguf` + `qwork.bin` (or an injected GGUF containing both
    circuits), reproduces canonical `model-qwencoin-circuits.safetensors` byte-for-byte
    (64-byte aligned header, matching SHA `8d6cf33f...5ca4`).
    """
    src_gguf_path = Path(gguf_path).resolve(strict=True)
    out = Path(out_path)
    g = parse_gguf(src_gguf_path)

    _, _, u32_entries = _extract_sha256_meta_from_gguf(g)
    sha_specs = canonical_sha256_tensor_specs()
    for name, expected_kind in sha_specs:
        require(name in g.tensors, f"GGUF missing required SHA-256 tensor: {name}")
        t = g.tensors[name]
        require(t.kind == expected_kind and len(t.dims) == 1, f"Type/rank mismatch for {name}")

    # Read SHA-256 tensors and compute exact canonical plan SHA-256.
    sha_raw_by_name: dict[str, tuple[str, tuple[int, ...], bytes]] = {}
    plan_rows: list[tuple[str, tuple[int, ...], int, bytes]] = []
    with src_gguf_path.open("rb", buffering=1 << 20) as gf:
        for name, expected_kind in sha_specs:
            t = g.tensors[name]
            raw = g.read_tensor_raw(gf, name)
            sha_raw_by_name[name] = (GGML_TO_ST_DTYPE[expected_kind], t.shape_row_major, raw)
            plan_rows.append((name, t.dims, expected_kind, raw))

    canonical_plan_bytes = _build_canonical_sha256_plan_gguf_bytes(
        arch=DEFAULT_PLAN_ARCH,
        plan_name=DEFAULT_PLAN_NAME,
        u32_entries=u32_entries,
        tensor_dims_and_bytes=plan_rows,
        alignment=GGUF_DEFAULT_ALIGNMENT,
    )
    plan_sha = hashlib.sha256(canonical_plan_bytes).hexdigest()

    # Determine QWork tensor source (explicit --qwork-bin OR embedded qwork.v1.* inside GGUF).
    qwork_sources: list[tuple[str, tuple[int, ...], Path, int, int]] = []
    qwork_sha: str | None = None
    qwork_fnv64_str: str | None = None
    qw_layers = 24
    qw_n = 1024
    qw_m = 3584
    max_abs_w: int | None = None
    max_abs_dot: int | None = None

    if include_qwork:
        if qwork_bin_path is not None:
            qb_path = Path(qwork_bin_path).resolve(strict=True)
            _, qw_layers, qw_n, qw_m, _ = _parse_qwork_bin_header(qb_path)
            qwork_sha = sha256_file(qb_path)
            cursor = QWORK_HEADER_BYTES
            for name, shape in canonical_qwork_tensor_specs(layers=qw_layers, n_dim=qw_n, m_dim=qw_m):
                nbytes = shape[0] * shape[1] * 2
                qwork_sources.append((name, shape, qb_path, cursor, nbytes))
                cursor += nbytes
        elif any(n.startswith("qwork.v1.") for n in g.tensors):
            qw_layers = int(g.meta["qwork.layers"].value) if "qwork.layers" in g.meta else 24
            qw_n = int(g.meta["qwork.n"].value) if "qwork.n" in g.meta else 1024
            qw_m = int(g.meta["qwork.m"].value) if "qwork.m" in g.meta else 3584
            hq = hashlib.sha256(struct.pack("<8s4I", QWORK_MAGIC, qw_layers, qw_n, qw_m, 0))
            with src_gguf_path.open("rb", buffering=1 << 20) as gf:
                for name, shape in canonical_qwork_tensor_specs(layers=qw_layers, n_dim=qw_n, m_dim=qw_m):
                    require(name in g.tensors, f"GGUF missing QWork tensor: {name}")
                    gt = g.tensors[name]
                    require(gt.kind == GGML_TYPE_I16 and gt.shape_row_major == shape, f"QWork shape/type mismatch: {name}")
                    qwork_sources.append((name, shape, src_gguf_path, g.data_offset + gt.offset, gt.size))
                    gf.seek(g.data_offset + gt.offset)
                    rem = gt.size
                    while rem > 0:
                        chunk = gf.read(min(STREAM_CHUNK_BYTES, rem))
                        hq.update(chunk)
                        rem -= len(chunk)
            qwork_sha = hq.hexdigest()
            if "qwencoin.qwork_fnv64" in g.meta:
                qwork_fnv64_str = str(g.meta["qwencoin.qwork_fnv64"].value)
        else:
            raise ValueError(
                "QWork tensors not found in GGUF; pass --qwork-bin <qwork.bin> or use --sha256-only"
            )

        # Compute exact QWork numeric bounds (max_|w|, max_row_L1) over the 72 matrices.
        if (
            "qwork.max_abs_weight" in g.meta
            and "qwork.max_abs_dot_bound" in g.meta
            and qwork_bin_path is None
        ):
            max_abs_w = int(g.meta["qwork.max_abs_weight"].value)
            max_abs_dot = int(g.meta["qwork.max_abs_dot_bound"].value)
        else:
            mw = 0
            md = 0
            for _, shape, spath, soff, snbytes in qwork_sources:
                arr = np.memmap(spath, dtype="<i2", mode="r", offset=soff, shape=shape)
                mw = max(mw, int(np.max(np.abs(arr.astype(np.int32)))))
                md = max(md, int(np.abs(arr.astype(np.int64)).sum(axis=1).max()))
                del arr
            max_abs_w = mw
            max_abs_dot = md

        if qwork_fnv64_str is None and qwork_sha == EXPECTED_QWORK_BIN_SHA256:
            qwork_fnv64_str = f"{EXPECTED_QWORK_FNV64:#018x}"

    # Build canonical safetensors metadata matching `build_qwencoin_circuits_shard.py`.
    meta_out: dict[str, str] = {
        "format": "pt",
        "qwencoin.circuit_version": "1",
        "qwencoin.sha256_plan_sha256": plan_sha,
    }
    if qwork_sha is not None:
        meta_out["qwencoin.qwork_bin_sha256"] = qwork_sha
    if qwork_fnv64_str is not None:
        meta_out["qwencoin.qwork_fnv64"] = qwork_fnv64_str
    if include_qwork:
        meta_out["qwork.version"] = "1"
        meta_out["qwork.layers"] = str(qw_layers)
        meta_out["qwork.n"] = str(qw_n)
        meta_out["qwork.m"] = str(qw_m)
        meta_out["qwork.magic"] = "QWRK1"
        meta_out["qwork.scale"] = "4096"
        if max_abs_w is not None:
            meta_out["qwork.max_abs_weight"] = str(max_abs_w)
        if max_abs_dot is not None:
            meta_out["qwork.max_abs_dot_bound"] = str(max_abs_dot)

    sha_meta_map: dict[str, str] = {
        "general.architecture": DEFAULT_PLAN_ARCH,
        "general.name": DEFAULT_PLAN_NAME,
    }
    for k, v in u32_entries:
        sha_meta_map[k] = str(v)
    for k in sorted(sha_meta_map.keys()):
        meta_out[k] = sha_meta_map[k]

    # Build header (QWork tensors first for 64-byte alignment, then sorted SHA-256 tensors).
    header: dict[str, Any] = {"__metadata__": meta_out}
    cursor = 0
    for name, shape, _, _, nbytes in qwork_sources:
        header[name] = {"dtype": "I16", "shape": list(shape), "data_offsets": [cursor, cursor + nbytes]}
        cursor += nbytes

    sorted_sha_names = sorted(sha_raw_by_name.keys())
    for name in sorted_sha_names:
        st_dtype, shape, raw = sha_raw_by_name[name]
        header[name] = {"dtype": st_dtype, "shape": list(shape), "data_offsets": [cursor, cursor + len(raw)]}
        cursor += len(raw)

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (-(8 + len(header_bytes))) % SAFETENSORS_DATA_ALIGNMENT
    if pad:
        header_bytes += b" " * pad

    def _emit(dst: BinaryIO) -> tuple[str, int]:
        h = hashlib.sha256()
        prefix_len = struct.pack("<Q", len(header_bytes))
        dst.write(prefix_len)
        dst.write(header_bytes)
        h.update(prefix_len)
        h.update(header_bytes)
        written = 8 + len(header_bytes)

        open_handles: dict[Path, BinaryIO] = {}
        try:
            for _, _, spath, soff, snbytes in qwork_sources:
                fh = open_handles.get(spath)
                if fh is None:
                    fh = spath.open("rb", buffering=1 << 20)
                    open_handles[spath] = fh
                _stream_copy_range(fh, dst, soff, snbytes, hasher=h)
                written += snbytes
        finally:
            for fh in open_handles.values():
                fh.close()

        for name in sorted_sha_names:
            _, _, raw = sha_raw_by_name[name]
            dst.write(raw)
            h.update(raw)
            written += len(raw)

        return h.hexdigest(), written

    out_sha, out_bytes = _atomic_write(out, _emit)

    return {
        "command": "gguf-to-safetensors",
        "output_path": str(out),
        "bytes": out_bytes,
        "sha256": out_sha,
        "data_offset": 8 + len(header_bytes),
        "tensor_count": len(qwork_sources) + len(sorted_sha_names),
        "qwork_tensor_count": len(qwork_sources),
        "sha256_tensor_count": len(sorted_sha_names),
        "matches_canonical_safetensors_sha256": out_sha == EXPECTED_SAFETENSORS_SHA256,
    }


# ---------------------------------------------------------------------------
# CLI formatting & entrypoint
# ---------------------------------------------------------------------------

def _print_inspect_report(report: dict[str, Any]) -> None:
    print(f"GGUF v{report['gguf_version']} Audit: {Path(report['path']).name}")
    print(f"  File size     : {report['file_size']:,} bytes")
    if report["file_sha256"]:
        print(f"  File SHA-256  : {report['file_sha256']}")
    print(f"  Architecture  : {report['general_architecture']}")
    print(f"  Name          : {report['general_name']}")
    print(f"  Alignment     : {report['alignment']} bytes (data_offset={report['data_offset']:,})")
    print(f"  Metadata / T  : {report['metadata_count']} KV entries, {report['tensor_count']} tensors")
    dtypes = ", ".join(f"{k}={v}" for k, v in sorted(report["dtype_histogram"].items()))
    print(f"  Dtype counts  : {dtypes or '(none)'}")

    sha = report["sha256_circuit"]
    sha_status = "COMPLETE" if sha["complete"] else ("PARTIAL" if sha["present_tensors"] else "ABSENT")
    print(f"  SHA-256 circuit : {sha_status} ({sha['present_tensors']}/{sha['expected_tensors']} tensors)")
    if sha["canonical_plan_gguf_sha256"]:
        match_tag = "CANONICAL MATCH" if sha["matches_canonical_plan_sha256"] else "CUSTOM"
        print(f"    plan GGUF SHA : {sha['canonical_plan_gguf_sha256']} [{match_tag}]")
    if sha["tensors_bundle_sha256"]:
        print(f"    bundle SHA    : {sha['tensors_bundle_sha256']}")

    qw = report["qwork_circuit"]
    qw_status = "COMPLETE" if qw["complete"] else ("PARTIAL" if qw["present_tensors"] else "ABSENT")
    print(f"  QWork/1 circuit : {qw_status} ({qw['present_tensors']}/{qw['expected_tensors']} tensors)")
    if qw["reconstructed_qwork_bin_sha256"]:
        match_tag = "CANONICAL MATCH" if qw["matches_canonical_qwork_sha256"] else "CUSTOM"
        print(f"    qwork.bin SHA : {qw['reconstructed_qwork_bin_sha256']} [{match_tag}]")
    if qw["tensors_bundle_sha256"]:
        print(f"    bundle SHA    : {qw['tensors_bundle_sha256']}")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="qwencoin_gguf_circuits",
        description="Bidirectional Safetensors <-> GGUF Circuit Compiler & Universal GGUF v3 Injector",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_qwork = sub.add_parser(
        "safetensors-to-qwork-bin",
        help="Extract qwork.v1.* INT16 weights from safetensors into canonical qwork.bin",
    )
    p_qwork.add_argument("safetensors", type=Path, help="Input model-qwencoin-circuits.safetensors")
    p_qwork.add_argument("-o", "--out", type=Path, required=True, help="Output qwork.bin path")
    p_qwork.add_argument("--no-verify-digest", action="store_true", help="Skip verification against __metadata__ SHA-256")
    p_qwork.add_argument("--json", action="store_true", help="Print JSON receipt")

    p_sha = sub.add_parser(
        "safetensors-to-sha256-gguf",
        help="Export all 164 sha256.* tensors + GGUF v3 metadata into sha256-plan.gguf",
    )
    p_sha.add_argument("safetensors", type=Path, help="Input model-qwencoin-circuits.safetensors")
    p_sha.add_argument("-o", "--out", type=Path, required=True, help="Output sha256-plan.gguf path")
    p_sha.add_argument("--alignment", type=int, default=GGUF_DEFAULT_ALIGNMENT, help="GGUF alignment in bytes (default: 32)")
    p_sha.add_argument("--no-verify-digest", action="store_true", help="Skip verification against __metadata__ SHA-256")
    p_sha.add_argument("--json", action="store_true", help="Print JSON receipt")

    p_inj = sub.add_parser(
        "inject-gguf",
        help="Inject 164 sha256.* tensors (and optional 72 qwork.v1.* tensors) into ANY GGUF v3 model",
    )
    p_inj.add_argument("--base", type=Path, required=True, help="Input base GGUF v3 model")
    p_inj.add_argument("--circuits", type=Path, default=None, help="Input model-qwencoin-circuits.safetensors")
    p_inj.add_argument("--plan-gguf", type=Path, default=None, help="Alternative SHA-256 source: sha256-plan.gguf")
    p_inj.add_argument("--qwork-bin", type=Path, default=None, help="Alternative QWork/1 source: qwork.bin")
    p_inj.add_argument("--include-qwork", action="store_true", help="Also inject all 72 qwork.v1.* INT16 tensors")
    p_inj.add_argument("-o", "--out", type=Path, required=True, help="Output injected GGUF v3 path")
    p_inj.add_argument("--json", action="store_true", help="Print JSON receipt")

    p_insp = sub.add_parser(
        "inspect-gguf",
        help="Audit any GGUF v3 file for Qwencoin circuit presence, alignment, and exact SHA-256 digests",
    )
    p_insp.add_argument("gguf", type=Path, help="GGUF v3 file to audit")
    p_insp.add_argument("--no-file-sha256", action="store_true", help="Skip hashing entire base file (faster on huge models)")
    p_insp.add_argument("--tensor-digests", action="store_true", help="Include per-tensor SHA-256 digests for circuit tensors")
    p_insp.add_argument("--json", action="store_true", help="Print JSON audit report")

    p_rev = sub.add_parser(
        "gguf-to-safetensors",
        help="Reverse-compile GGUF (+ optional qwork.bin) back into 64-byte-aligned .safetensors",
    )
    p_rev.add_argument("gguf", type=Path, help="Input GGUF containing sha256.* (and optionally qwork.v1.*)")
    p_rev.add_argument("--qwork-bin", type=Path, default=None, help="Optional qwork.bin when GGUF has only sha256.*")
    p_rev.add_argument("--sha256-only", action="store_true", help="Export only the 164 sha256.* tensors")
    p_rev.add_argument("-o", "--out", type=Path, required=True, help="Output .safetensors path")
    p_rev.add_argument("--json", action="store_true", help="Print JSON receipt")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "safetensors-to-qwork-bin":
            res = safetensors_to_qwork_bin(
                args.safetensors,
                args.out,
                verify_digest=not args.no_verify_digest,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"OK safetensors-to-qwork-bin | bytes={res['bytes']:,} | sha256={res['sha256']} | out={res['output_path']}")
            return 0

        if args.command == "safetensors-to-sha256-gguf":
            res = safetensors_to_sha256_gguf(
                args.safetensors,
                args.out,
                alignment=args.alignment,
                verify_digest=not args.no_verify_digest,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"OK safetensors-to-sha256-gguf | bytes={res['bytes']:,} | tensors={res['tensor_count']} "
                    f"| sha256={res['sha256']} | out={res['output_path']}"
                )
            return 0

        if args.command == "inject-gguf":
            res = inject_gguf(
                args.base,
                args.out,
                circuits_safetensors=args.circuits,
                plan_gguf=args.plan_gguf,
                qwork_bin=args.qwork_bin,
                include_qwork=args.include_qwork,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"OK inject-gguf | arch={res['base_architecture']} | tensors={res['base_tensor_count']} + "
                    f"{res['injected_sha256_tensors']} sha256 + {res['injected_qwork_tensors']} qwork = "
                    f"{res['total_tensor_count']} | bytes={res['bytes']:,} | sha256={res['sha256']}"
                )
            return 0

        if args.command == "inspect-gguf":
            res = inspect_gguf(
                args.gguf,
                compute_file_sha256=not args.no_file_sha256,
                include_tensor_digests=args.tensor_digests,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                _print_inspect_report(res)
            return 0

        if args.command == "gguf-to-safetensors":
            res = gguf_to_safetensors(
                args.gguf,
                args.out,
                qwork_bin_path=args.qwork_bin,
                include_qwork=not args.sha256_only,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(
                    f"OK gguf-to-safetensors | bytes={res['bytes']:,} | tensors={res['tensor_count']} "
                    f"| sha256={res['sha256']} | out={res['output_path']}"
                )
            return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    return 2


if __name__ == "__main__":
    sys.exit(main())
