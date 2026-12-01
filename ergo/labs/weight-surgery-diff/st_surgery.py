#!/usr/bin/env python3
"""Universal Safetensors Power-Tool: Remote Range Header Peek, Diff, Alignment Audit & Surgical Namespace Patcher.

Zero external dependencies (pure Python stdlib, optional numpy array helper).

Subcommands:
  peek         Read local (.safetensors / .index.json) header in <1 ms OR remote HF/HTTP
               .safetensors header via 2 tiny HTTP Range requests (8 B + header JSON).
  audit-align  Verify 64-byte SIMD data alignment, natural dtype alignment, zero overlapping
               offsets, contiguous byte coverage, and shape/dtype byte-size integrity.
  diff         Structured diff between two .safetensors files or .safetensors.index.json
               manifests (added/removed/changed shapes, dtypes, sizes, shard assignments,
               and optional byte-level SHA-256 parity).
  extract      Surgically extract a tensor namespace prefix/glob (e.g. qwencoin.aichat_fyi.*,
               sha256.*, qwork.v1.*) into a standalone 64-byte aligned .safetensors shard.
  graft        Surgically graft two or more disjoint .safetensors shards together preserving
               64-byte alignment, contiguous layout, and exact byte-for-byte tensor parity.

CLI Exit Codes:
  0  Success (audit passed / diff completed / extract or graft succeeded)
  1  Check or invariant failure (alignment audit failed, --fail-on-diff saw changes,
     graft name conflict under --on-conflict error, or empty extract selection)
  2  Usage, I/O, corrupt format, or network error
"""

from __future__ import annotations

import argparse
import contextlib
import dataclasses
import fnmatch
import hashlib
import json
import math
import os
import re
import struct
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, BinaryIO, Iterable, Sequence

try:
    import numpy as _np  # Optional accelerator / array helper
except ImportError:  # pragma: no cover - stdlib-only environments
    _np = None


VERSION = "1.0.0"
DEFAULT_ALIGN = 64
DEFAULT_TIMEOUT = 15.0
MAX_HEADER_BYTES = 100 * 1024 * 1024  # 100 MiB safety cap for header JSON
COPY_CHUNK_BYTES = 4 * 1024 * 1024  # 4 MiB streaming copy buffer

# Safetensors dtype -> (itemsize_bytes, natural_align_bytes)
DTYPE_INFO: dict[str, tuple[int, int]] = {
    "BOOL": (1, 1),
    "U8": (1, 1),
    "I8": (1, 1),
    "F8_E5M2": (1, 1),
    "F8_E4M3": (1, 1),
    "F8_E8M0": (1, 1),
    "I16": (2, 2),
    "U16": (2, 2),
    "F16": (2, 2),
    "BF16": (2, 2),
    "I32": (4, 4),
    "U32": (4, 4),
    "F32": (4, 4),
    "I64": (8, 8),
    "U64": (8, 8),
    "F64": (8, 8),
    "C64": (8, 4),
}

# Optional numpy dtype lookup (only used by load_tensor_numpy helper)
_NUMPY_DTYPES: dict[str, str] = {
    "BOOL": "bool",
    "U8": "uint8",
    "I8": "int8",
    "I16": "<i2",
    "U16": "<u2",
    "F16": "<f2",
    "I32": "<i4",
    "U32": "<u4",
    "F32": "<f4",
    "I64": "<i8",
    "U64": "<u8",
    "F64": "<f8",
    "C64": "<c8",
}

_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_HF_URI_RE = re.compile(r"^hf://([^/@]+/[^/@]+?)(?:@([^/]+))?/(.+)$")
_DIGIT_SEG_RE = re.compile(r"(?<=\.)\d+(?=\.|$)")


class SurgeryError(Exception):
    """Operational, I/O, format, or network error (CLI exit code 2)."""

    def __init__(self, message: str, exit_code: int = 2) -> None:
        super().__init__(message)
        self.exit_code = exit_code


class SurgeryCheckFailure(SurgeryError):
    """Invariant or policy check failure (CLI exit code 1)."""

    def __init__(self, message: str) -> None:
        super().__init__(message, exit_code=1)


@dataclasses.dataclass(frozen=True)
class TensorMeta:
    name: str
    dtype: str
    shape: tuple[int, ...]
    start: int
    end: int
    nbytes: int
    numel: int
    abs_start: int
    abs_end: int
    dtype_itemsize: int | None
    dtype_align: int
    expected_nbytes: int | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "dtype": self.dtype,
            "shape": list(self.shape),
            "data_offsets": [self.start, self.end],
            "nbytes": self.nbytes,
            "numel": self.numel,
            "abs_offsets": [self.abs_start, self.abs_end],
            "dtype_align": self.dtype_align,
        }


@dataclasses.dataclass(frozen=True)
class HeaderInfo:
    source: str
    resolved_url: str | None
    is_remote: bool
    header_len: int
    data_offset: int
    file_size: int | None
    header_padding_bytes: int
    metadata: dict[str, str]
    tensors: dict[str, TensorMeta]
    bytes_transferred: int
    requests_made: int
    elapsed_ms: float

    @property
    def tensor_count(self) -> int:
        return len(self.tensors)

    @property
    def total_tensor_bytes(self) -> int:
        return sum(t.nbytes for t in self.tensors.values())

    @property
    def total_numel(self) -> int:
        return sum(t.numel for t in self.tensors.values())


@dataclasses.dataclass(frozen=True)
class IndexInfo:
    source: str
    metadata: dict[str, Any]
    weight_map: dict[str, str]
    shards: tuple[str, ...]
    elapsed_ms: float


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def get_dtype_info(dtype: str) -> tuple[int | None, int]:
    """Return (itemsize_bytes_or_None, natural_align_bytes) for a safetensors dtype."""
    info = DTYPE_INFO.get(dtype)
    if info is not None:
        return info
    return (None, 1)


def is_remote_target(target: str) -> bool:
    low = target.lower()
    return low.startswith("http://") or low.startswith("https://") or low.startswith("hf://")


def resolve_remote_url(target: str) -> str:
    """Resolve an HTTP(S) URL or `hf://owner/repo[@rev]/path` URI to an HTTPS URL."""
    low = target.lower()
    if low.startswith("http://") or low.startswith("https://"):
        return target
    if low.startswith("hf://"):
        m = _HF_URI_RE.match(target)
        if not m:
            raise SurgeryError(
                f"Malformed hf:// URI: {target!r}. Expected hf://owner/repo[@revision]/path/to/file.safetensors"
            )
        repo_id, revision, subpath = m.group(1), m.group(2) or "main", m.group(3)
        return f"https://huggingface.co/{repo_id}/resolve/{revision}/{subpath}"
    raise SurgeryError(f"Unsupported remote target: {target!r}")


def format_bytes(n: int) -> str:
    """Human-readable IEC byte size."""
    sign = "-" if n < 0 else ""
    val = float(abs(n))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB", "PiB"):
        if val < 1024.0 or unit == "PiB":
            if unit == "B":
                return f"{sign}{int(val):,} B"
            return f"{sign}{val:.2f} {unit}"
        val /= 1024.0
    return f"{sign}{int(abs(n)):,} B"


def infer_namespace(name: str) -> str:
    """Derive a compact, informative namespace prefix from a tensor name."""
    parts = name.split(".")
    if len(parts) == 1:
        return parts[0]
    if len(parts) >= 3 and parts[0] in ("qwencoin", "qwork", "model", "transformer"):
        return f"{parts[0]}.{parts[1]}"
    if len(parts) >= 2 and parts[1].isdigit():
        return f"{parts[0]}.*"
    return parts[0]


def normalize_tensor_pattern(name: str) -> str:
    """Collapse numeric layer/block indices for compact diff summaries."""
    return _DIGIT_SEG_RE.sub("<N>", name)


def match_tensor_pattern(name: str, pattern: str) -> bool:
    """Match tensor name against either a glob (`foo.*`) or plain prefix (`foo.`)."""
    if any(ch in pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatchcase(name, pattern)
    return name.startswith(pattern)


def validate_alignment_value(align: int) -> None:
    if align <= 0 or (align & (align - 1)) != 0:
        raise SurgeryError(f"Alignment must be a positive power of 2, got {align}")


def is_index_json_target(target: str) -> bool:
    low = target.lower().split("?", 1)[0]
    if low.endswith(".index.json") or low.endswith(".json"):
        return True
    if not is_remote_target(target):
        p = Path(target)
        if p.is_file() and p.suffix.lower() == ".json":
            return True
    return False


# ---------------------------------------------------------------------------
# Header & Index Reading (Local + Remote HTTP Range)
# ---------------------------------------------------------------------------


def _parse_header_bytes(
    raw_header: bytes,
    *,
    source: str,
    resolved_url: str | None,
    is_remote: bool,
    file_size: int | None,
    bytes_transferred: int,
    requests_made: int,
    elapsed_ms: float,
) -> HeaderInfo:
    header_len = len(raw_header)
    data_offset = 8 + header_len
    trimmed = raw_header.rstrip(b" ")
    padding_bytes = header_len - len(trimmed)

    try:
        parsed = json.loads(raw_header.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SurgeryError(f"Invalid safetensors UTF-8 JSON header in {source}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise SurgeryError(f"Safetensors header root must be a JSON object in {source}")

    metadata: dict[str, str] = {}
    tensors: dict[str, TensorMeta] = {}

    for key, val in parsed.items():
        if key == "__metadata__":
            if val is None:
                continue
            if not isinstance(val, dict):
                raise SurgeryError(f"__metadata__ must be an object in {source}")
            metadata = {str(mk): str(mv) for mk, mv in val.items()}
            continue

        if not isinstance(val, dict):
            raise SurgeryError(f"Tensor entry {key!r} must be an object in {source}")
        try:
            dtype = str(val["dtype"])
            shape_raw = val["shape"]
            offsets_raw = val["data_offsets"]
        except KeyError as exc:
            raise SurgeryError(f"Tensor entry {key!r} missing required field {exc} in {source}") from exc

        if not isinstance(shape_raw, list) or not all(isinstance(d, int) and d >= 0 for d in shape_raw):
            raise SurgeryError(f"Tensor entry {key!r} has invalid shape {shape_raw!r} in {source}")
        if (
            not isinstance(offsets_raw, list)
            or len(offsets_raw) != 2
            or not all(isinstance(x, int) for x in offsets_raw)
        ):
            raise SurgeryError(f"Tensor entry {key!r} has invalid data_offsets {offsets_raw!r} in {source}")

        shape = tuple(shape_raw)
        start, end = offsets_raw[0], offsets_raw[1]
        nbytes = end - start
        numel = math.prod(shape) if shape else 1
        itemsize, nat_align = get_dtype_info(dtype)
        expected_nbytes = (numel * itemsize) if itemsize is not None else None

        tensors[key] = TensorMeta(
            name=key,
            dtype=dtype,
            shape=shape,
            start=start,
            end=end,
            nbytes=nbytes,
            numel=numel,
            abs_start=data_offset + start,
            abs_end=data_offset + end,
            dtype_itemsize=itemsize,
            dtype_align=nat_align,
            expected_nbytes=expected_nbytes,
        )

    return HeaderInfo(
        source=source,
        resolved_url=resolved_url,
        is_remote=is_remote,
        header_len=header_len,
        data_offset=data_offset,
        file_size=file_size,
        header_padding_bytes=padding_bytes,
        metadata=metadata,
        tensors=tensors,
        bytes_transferred=bytes_transferred,
        requests_made=requests_made,
        elapsed_ms=elapsed_ms,
    )


def read_local_header(path: str | Path, *, max_header_bytes: int = MAX_HEADER_BYTES) -> HeaderInfo:
    """Read only the 8-byte length prefix + JSON header of a local .safetensors file."""
    t0 = time.perf_counter()
    p = Path(path)
    if not p.is_file():
        raise SurgeryError(f"File not found: {p}")

    file_size = p.stat().st_size
    if file_size < 8:
        raise SurgeryError(f"File too small ({file_size} B) to be a valid safetensors file: {p}")

    try:
        with p.open("rb") as f:
            len_bytes = f.read(8)
            if len(len_bytes) != 8:
                raise SurgeryError(f"Failed to read 8-byte header length from {p}")
            (header_len,) = struct.unpack("<Q", len_bytes)
            if header_len == 0:
                raise SurgeryError(f"Safetensors header length is 0 in {p}")
            if header_len > max_header_bytes:
                raise SurgeryError(
                    f"Header length {header_len:,} B exceeds safety cap {max_header_bytes:,} B in {p}"
                )
            if 8 + header_len > file_size:
                raise SurgeryError(
                    f"Truncated safetensors file {p}: header claims {8 + header_len:,} B but file is {file_size:,} B"
                )
            raw_header = f.read(header_len)
            if len(raw_header) != header_len:
                raise SurgeryError(f"Short read on header in {p}: expected {header_len}, got {len(raw_header)}")
    except OSError as exc:
        raise SurgeryError(f"I/O error reading {p}: {exc}") from exc

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return _parse_header_bytes(
        raw_header,
        source=str(p),
        resolved_url=None,
        is_remote=False,
        file_size=file_size,
        bytes_transferred=8 + header_len,
        requests_made=0,
        elapsed_ms=elapsed_ms,
    )


class _SafeRangeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Preserve Range headers on 301/302/307/308 redirects while stripping Authorization cross-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_host = urllib.parse.urlsplit(req.full_url).hostname or ""
        new_host = urllib.parse.urlsplit(new_req.full_url).hostname or ""
        if old_host.lower() != new_host.lower():
            new_req.remove_header("Authorization")
            new_req.unredirected_hdrs.pop("Authorization", None)
        range_val = req.get_header("Range")
        if range_val:
            new_req.add_header("Range", range_val)
        return new_req


_RANGE_OPENER = urllib.request.build_opener(_SafeRangeRedirectHandler())


def _http_range_fetch(
    url: str,
    start: int,
    end: int,
    *,
    timeout: float,
    token: str | None,
    max_fallback_bytes: int,
) -> tuple[bytes, int | None]:
    """Fetch exact inclusive byte range [start, end] via HTTP Range request.

    Never downloads a large body if the server ignores Range and replies HTTP 200.
    Returns (data_bytes, total_file_size_or_None).
    """
    expected_len = end - start + 1
    headers = {
        "Range": f"bytes={start}-{end}",
        "User-Agent": f"st-surgery/{VERSION}",
        "Accept-Encoding": "identity",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with _RANGE_OPENER.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", resp.getcode())
            content_range = resp.headers.get("Content-Range")
            content_length_hdr = resp.headers.get("Content-Length")
            total_size: int | None = None

            if content_range:
                m = _CONTENT_RANGE_RE.match(content_range.strip())
                if m:
                    cr_start, cr_end, cr_total = int(m.group(1)), int(m.group(2)), m.group(3)
                    if cr_start != start or cr_end < end:
                        raise SurgeryError(
                            f"Remote server returned unexpected Content-Range {content_range!r} "
                            f"for requested bytes={start}-{end}"
                        )
                    if cr_total != "*":
                        total_size = int(cr_total)

            if status == 206:
                data = resp.read(expected_len)
                if len(data) != expected_len:
                    raise SurgeryError(
                        f"Short HTTP 206 Range read from {url}: expected {expected_len} B, got {len(data)} B"
                    )
                return data, total_size

            if status == 200:
                cl = int(content_length_hdr) if (content_length_hdr and content_length_hdr.isdigit()) else None
                if cl is None or cl > max_fallback_bytes:
                    raise SurgeryError(
                        f"Remote server ignored Range header (HTTP 200, Content-Length={content_length_hdr!r}); "
                        "aborting immediately to avoid downloading the full shard"
                    )
                body = resp.read(cl)
                if len(body) < end + 1:
                    raise SurgeryError(
                        f"Remote HTTP 200 payload too small ({len(body)} B) for range {start}-{end}"
                    )
                return body[start : end + 1], len(body)

            raise SurgeryError(f"Unexpected HTTP status {status} from {url}")
    except urllib.error.HTTPError as exc:
        raise SurgeryError(f"HTTP error {exc.code} fetching Range bytes={start}-{end} from {url}: {exc.reason}") from exc
    except urllib.error.URLError as exc:
        raise SurgeryError(f"Network error fetching {url}: {exc.reason}") from exc
    except TimeoutError as exc:
        raise SurgeryError(f"Timeout ({timeout}s) fetching {url}") from exc


def read_remote_header(
    target: str,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_header_bytes: int = MAX_HEADER_BYTES,
    token: str | None = None,
) -> HeaderInfo:
    """Read a remote .safetensors header via exactly 2 tiny HTTP Range requests (8 B + header JSON)."""
    t0 = time.perf_counter()
    url = resolve_remote_url(target)

    effective_token = token
    if effective_token is None and "huggingface.co" in url.lower():
        effective_token = os.environ.get("HF_TOKEN") or None

    # Request 1: first 8 bytes -> little-endian uint64 header length
    len_bytes, total_size_1 = _http_range_fetch(
        url,
        0,
        7,
        timeout=timeout,
        token=effective_token,
        max_fallback_bytes=min(max_header_bytes, 1024 * 1024),
    )
    (header_len,) = struct.unpack("<Q", len_bytes)
    if header_len == 0:
        raise SurgeryError(f"Remote safetensors header length is 0 at {url}")
    if header_len > max_header_bytes:
        raise SurgeryError(
            f"Remote header length {header_len:,} B exceeds safety cap {max_header_bytes:,} B "
            f"(response may not be a safetensors binary): {url}"
        )
    if total_size_1 is not None and 8 + header_len > total_size_1:
        raise SurgeryError(
            f"Remote header length {header_len:,} B exceeds Content-Range file size {total_size_1:,} B: {url}"
        )

    # Request 2: exact header JSON bytes [8 .. 7 + header_len]
    raw_header, total_size_2 = _http_range_fetch(
        url,
        8,
        8 + header_len - 1,
        timeout=timeout,
        token=effective_token,
        max_fallback_bytes=max_header_bytes,
    )
    total_size = total_size_2 if total_size_2 is not None else total_size_1
    elapsed_ms = (time.perf_counter() - t0) * 1000.0

    return _parse_header_bytes(
        raw_header,
        source=target,
        resolved_url=url,
        is_remote=True,
        file_size=total_size,
        bytes_transferred=8 + header_len,
        requests_made=2,
        elapsed_ms=elapsed_ms,
    )


def read_header(
    target: str | Path,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    max_header_bytes: int = MAX_HEADER_BYTES,
    token: str | None = None,
) -> HeaderInfo:
    """Read a local or remote .safetensors header."""
    s = str(target)
    if is_remote_target(s):
        return read_remote_header(s, timeout=timeout, max_header_bytes=max_header_bytes, token=token)
    return read_local_header(s, max_header_bytes=max_header_bytes)


def read_index_json(target: str | Path, *, timeout: float = DEFAULT_TIMEOUT, token: str | None = None) -> IndexInfo:
    """Read a local or remote `.safetensors.index.json` manifest."""
    t0 = time.perf_counter()
    s = str(target)
    if is_remote_target(s):
        url = resolve_remote_url(s)
        headers = {"User-Agent": f"st-surgery/{VERSION}"}
        eff_token = token or (os.environ.get("HF_TOKEN") if "huggingface.co" in url.lower() else None)
        if eff_token:
            headers["Authorization"] = f"Bearer {eff_token}"
        req = urllib.request.Request(url, headers=headers, method="GET")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read(MAX_HEADER_BYTES + 1)
                if len(raw) > MAX_HEADER_BYTES:
                    raise SurgeryError(f"Index JSON exceeds {MAX_HEADER_BYTES:,} B safety cap: {url}")
        except (urllib.error.URLError, TimeoutError) as exc:
            raise SurgeryError(f"Failed to fetch index JSON {url}: {exc}") from exc
    else:
        p = Path(s)
        if not p.is_file():
            raise SurgeryError(f"Index file not found: {p}")
        try:
            raw = p.read_bytes()
        except OSError as exc:
            raise SurgeryError(f"I/O error reading index {p}: {exc}") from exc

    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SurgeryError(f"Invalid JSON in index {s}: {exc}") from exc

    if not isinstance(obj, dict) or not isinstance(obj.get("weight_map"), dict):
        raise SurgeryError(f"File is not a valid safetensors index JSON (missing weight_map): {s}")

    weight_map = {str(k): str(v) for k, v in obj["weight_map"].items()}
    metadata = obj.get("metadata") if isinstance(obj.get("metadata"), dict) else {}
    shards = tuple(sorted(set(weight_map.values())))
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return IndexInfo(source=s, metadata=metadata, weight_map=weight_map, shards=shards, elapsed_ms=elapsed_ms)


def load_tensor_numpy(path: str | Path, tensor_name: str) -> Any:
    """Optional numpy helper: zero-copy/sliced load of a single tensor from a local safetensors file."""
    if _np is None:
        raise SurgeryError("numpy is not installed; load_tensor_numpy requires optional numpy")
    hdr = read_local_header(path)
    if tensor_name not in hdr.tensors:
        raise SurgeryError(f"Tensor {tensor_name!r} not found in {path}")
    t = hdr.tensors[tensor_name]
    np_dt = _NUMPY_DTYPES.get(t.dtype)
    if np_dt is None:
        raise SurgeryError(f"Dtype {t.dtype!r} has no direct numpy mapping")
    with Path(path).open("rb") as f:
        f.seek(t.abs_start)
        buf = f.read(t.nbytes)
    return _np.frombuffer(buf, dtype=_np.dtype(np_dt)).reshape(t.shape)


# ---------------------------------------------------------------------------
# Peek Summary
# ---------------------------------------------------------------------------


def build_peek_summary(header: HeaderInfo, *, simd_align: int = DEFAULT_ALIGN) -> dict[str, Any]:
    """Compute structured summary statistics for a safetensors HeaderInfo."""
    validate_alignment_value(simd_align)
    dtype_stats: dict[str, dict[str, int]] = {}
    ns_stats: dict[str, dict[str, int]] = {}
    simd_aligned_count = 0
    simd_aligned_bytes = 0
    natural_aligned_count = 0

    for t in header.tensors.values():
        ds = dtype_stats.setdefault(t.dtype, {"count": 0, "numel": 0, "bytes": 0})
        ds["count"] += 1
        ds["numel"] += t.numel
        ds["bytes"] += t.nbytes

        ns = infer_namespace(t.name)
        ns_entry = ns_stats.setdefault(ns, {"count": 0, "bytes": 0, "simd_aligned": 0})
        ns_entry["count"] += 1
        ns_entry["bytes"] += t.nbytes

        if t.abs_start % simd_align == 0:
            simd_aligned_count += 1
            simd_aligned_bytes += t.nbytes
            ns_entry["simd_aligned"] += 1
        if t.abs_start % t.dtype_align == 0 and t.start % t.dtype_align == 0:
            natural_aligned_count += 1

    total_bytes = header.total_tensor_bytes
    return {
        "kind": "safetensors",
        "source": header.source,
        "resolved_url": header.resolved_url,
        "mode": "remote-range" if header.is_remote else "local",
        "requests_made": header.requests_made,
        "bytes_transferred": header.bytes_transferred,
        "elapsed_ms": round(header.elapsed_ms, 3),
        "file_size": header.file_size,
        "header_len": header.header_len,
        "header_padding_bytes": header.header_padding_bytes,
        "data_offset": header.data_offset,
        "data_offset_aligned": (header.data_offset % simd_align == 0),
        "simd_align": simd_align,
        "tensor_count": header.tensor_count,
        "total_numel": header.total_numel,
        "total_tensor_bytes": total_bytes,
        "alignment": {
            "simd_align": simd_align,
            "data_offset_mod": header.data_offset % simd_align,
            "data_offset_aligned": (header.data_offset % simd_align == 0),
            "natural_aligned_tensors": natural_aligned_count,
            "simd_aligned_tensors": simd_aligned_count,
            "simd_aligned_bytes": simd_aligned_bytes,
            "simd_aligned_byte_pct": round((simd_aligned_bytes / total_bytes * 100.0) if total_bytes else 100.0, 2),
        },
        "dtypes": dict(sorted(dtype_stats.items(), key=lambda kv: (-kv[1]["bytes"], kv[0]))),
        "namespaces": dict(sorted(ns_stats.items(), key=lambda kv: (-kv[1]["bytes"], kv[0]))),
        "metadata_count": len(header.metadata),
        "metadata": header.metadata,
    }


def build_index_peek_summary(index: IndexInfo) -> dict[str, Any]:
    ns_counts: dict[str, int] = {}
    shard_counts: dict[str, int] = {}
    for name, shard in index.weight_map.items():
        ns = infer_namespace(name)
        ns_counts[ns] = ns_counts.get(ns, 0) + 1
        shard_counts[shard] = shard_counts.get(shard, 0) + 1

    return {
        "kind": "safetensors_index",
        "source": index.source,
        "elapsed_ms": round(index.elapsed_ms, 3),
        "tensor_count": len(index.weight_map),
        "shard_count": len(index.shards),
        "metadata": index.metadata,
        "namespaces": dict(sorted(ns_counts.items(), key=lambda kv: (-kv[1], kv[0]))),
        "shards": list(index.shards),
        "tensors_per_shard": {
            "min": min(shard_counts.values()) if shard_counts else 0,
            "max": max(shard_counts.values()) if shard_counts else 0,
        },
    }


# ---------------------------------------------------------------------------
# Alignment Audit
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class AuditReport:
    source: str
    simd_align: int
    tensor_count: int
    file_size: int | None
    header_len: int
    data_offset: int
    total_tensor_bytes: int
    data_offset_aligned: bool
    natural_dtype_aligned: bool
    size_integrity_ok: bool
    zero_overlaps: bool
    contiguous_coverage: bool
    all_tensors_simd_aligned: bool
    required_prefixes_ok: bool
    strict_all_tensors: bool
    passed: bool
    simd_aligned_tensor_count: int
    simd_aligned_bytes: int
    simd_multiple_tensor_count: int
    simd_multiple_aligned_count: int
    unaligned_natural: list[dict[str, Any]]
    size_mismatches: list[dict[str, Any]]
    overlaps: list[dict[str, Any]]
    gaps: list[dict[str, Any]]
    eof_delta_bytes: int | None
    failed_prefix_checks: list[dict[str, Any]]
    namespace_alignment: dict[str, dict[str, int]]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def audit_alignment(
    header: HeaderInfo,
    *,
    simd_align: int = DEFAULT_ALIGN,
    strict_all_tensors: bool = False,
    require_simd_prefixes: Sequence[str] | None = None,
) -> AuditReport:
    """Audit SIMD alignment, natural dtype alignment, overlaps, contiguous coverage, and size integrity."""
    validate_alignment_value(simd_align)
    req_prefixes = list(require_simd_prefixes or [])

    data_offset_aligned = (header.data_offset % simd_align) == 0
    unaligned_natural: list[dict[str, Any]] = []
    size_mismatches: list[dict[str, Any]] = []
    overlaps: list[dict[str, Any]] = []
    gaps: list[dict[str, Any]] = []
    failed_prefix_checks: list[dict[str, Any]] = []
    ns_align: dict[str, dict[str, int]] = {}

    simd_aligned_count = 0
    simd_aligned_bytes = 0
    simd_mult_count = 0
    simd_mult_aligned = 0

    sorted_tensors = sorted(header.tensors.values(), key=lambda t: (t.start, t.end, t.name))

    for t in sorted_tensors:
        is_simd = (t.abs_start % simd_align) == 0
        is_nat = (t.abs_start % t.dtype_align == 0) and (t.start % t.dtype_align == 0)

        ns = infer_namespace(t.name)
        nse = ns_align.setdefault(
            ns,
            {"count": 0, "natural_aligned": 0, "simd_aligned": 0, "bytes": 0, "simd_aligned_bytes": 0},
        )
        nse["count"] += 1
        nse["bytes"] += t.nbytes

        if is_simd:
            simd_aligned_count += 1
            simd_aligned_bytes += t.nbytes
            nse["simd_aligned"] += 1
            nse["simd_aligned_bytes"] += t.nbytes

        if t.nbytes > 0 and (t.nbytes % simd_align == 0):
            simd_mult_count += 1
            if is_simd:
                simd_mult_aligned += 1

        if is_nat:
            nse["natural_aligned"] += 1
        else:
            unaligned_natural.append(
                {
                    "name": t.name,
                    "dtype": t.dtype,
                    "dtype_align": t.dtype_align,
                    "start": t.start,
                    "abs_start": t.abs_start,
                    "mod_align": t.abs_start % t.dtype_align,
                }
            )

        if t.start < 0 or t.end < t.start:
            size_mismatches.append(
                {
                    "name": t.name,
                    "reason": "negative_or_inverted_offsets",
                    "offsets": [t.start, t.end],
                }
            )
        elif t.expected_nbytes is not None and t.nbytes != t.expected_nbytes:
            size_mismatches.append(
                {
                    "name": t.name,
                    "dtype": t.dtype,
                    "shape": list(t.shape),
                    "actual_nbytes": t.nbytes,
                    "expected_nbytes": t.expected_nbytes,
                }
            )

        if req_prefixes and not is_simd:
            for pfx in req_prefixes:
                if match_tensor_pattern(t.name, pfx):
                    failed_prefix_checks.append(
                        {
                            "name": t.name,
                            "prefix": pfx,
                            "abs_start": t.abs_start,
                            "mod_simd": t.abs_start % simd_align,
                        }
                    )
                    break

    # Overlap & gap sweep
    prev_end = 0
    prev_name: str | None = None
    for idx, t in enumerate(sorted_tensors):
        if idx == 0 and t.start > 0:
            gaps.append({"after": "<data_offset>", "before": t.name, "gap_start": 0, "gap_end": t.start, "gap_bytes": t.start})
        elif idx > 0:
            if t.start < prev_end:
                overlaps.append(
                    {
                        "prev_tensor": prev_name,
                        "tensor": t.name,
                        "prev_end": prev_end,
                        "start": t.start,
                        "overlap_bytes": prev_end - t.start,
                    }
                )
            elif t.start > prev_end:
                gaps.append(
                    {
                        "after": prev_name,
                        "before": t.name,
                        "gap_start": prev_end,
                        "gap_end": t.start,
                        "gap_bytes": t.start - prev_end,
                    }
                )
        if t.end > prev_end:
            prev_end = t.end
            prev_name = t.name

    eof_delta_bytes: int | None = None
    if header.file_size is not None:
        expected_data_bytes = header.file_size - header.data_offset
        eof_delta_bytes = expected_data_bytes - prev_end
        if eof_delta_bytes != 0:
            gaps.append(
                {
                    "after": prev_name or "<data_offset>",
                    "before": "<EOF>",
                    "gap_start": prev_end,
                    "gap_end": expected_data_bytes,
                    "gap_bytes": eof_delta_bytes,
                }
            )

    natural_ok = len(unaligned_natural) == 0
    size_ok = len(size_mismatches) == 0
    overlaps_ok = len(overlaps) == 0
    contiguous_ok = len(gaps) == 0 and (eof_delta_bytes in (None, 0))
    all_simd_ok = simd_aligned_count == header.tensor_count
    req_prefixes_ok = len(failed_prefix_checks) == 0

    passed = (
        data_offset_aligned
        and natural_ok
        and size_ok
        and overlaps_ok
        and contiguous_ok
        and req_prefixes_ok
        and (all_simd_ok if strict_all_tensors else True)
    )

    return AuditReport(
        source=header.source,
        simd_align=simd_align,
        tensor_count=header.tensor_count,
        file_size=header.file_size,
        header_len=header.header_len,
        data_offset=header.data_offset,
        total_tensor_bytes=header.total_tensor_bytes,
        data_offset_aligned=data_offset_aligned,
        natural_dtype_aligned=natural_ok,
        size_integrity_ok=size_ok,
        zero_overlaps=overlaps_ok,
        contiguous_coverage=contiguous_ok,
        all_tensors_simd_aligned=all_simd_ok,
        required_prefixes_ok=req_prefixes_ok,
        strict_all_tensors=strict_all_tensors,
        passed=passed,
        simd_aligned_tensor_count=simd_aligned_count,
        simd_aligned_bytes=simd_aligned_bytes,
        simd_multiple_tensor_count=simd_mult_count,
        simd_multiple_aligned_count=simd_mult_aligned,
        unaligned_natural=unaligned_natural,
        size_mismatches=size_mismatches,
        overlaps=overlaps,
        gaps=gaps,
        eof_delta_bytes=eof_delta_bytes,
        failed_prefix_checks=failed_prefix_checks,
        namespace_alignment=ns_align,
    )


# ---------------------------------------------------------------------------
# Diff Engine (Safetensors <-> Safetensors, Index <-> Index, Cross)
# ---------------------------------------------------------------------------


def _hash_tensor_range(fh: BinaryIO, abs_start: int, nbytes: int) -> str:
    h = hashlib.sha256()
    fh.seek(abs_start)
    remaining = nbytes
    while remaining > 0:
        chunk = fh.read(min(COPY_CHUNK_BYTES, remaining))
        if not chunk:
            raise SurgeryError(f"Unexpected EOF while hashing tensor at offset {abs_start}")
        h.update(chunk)
        remaining -= len(chunk)
    return h.hexdigest()


def _summarize_patterns(names: Iterable[str]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for name in names:
        pat = normalize_tensor_pattern(name)
        counts[pat] = counts.get(pat, 0) + 1
    return [{"pattern": pat, "count": cnt} for pat, cnt in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]


def _diff_metadata(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    lkeys, rkeys = set(left), set(right)
    added = {k: right[k] for k in sorted(rkeys - lkeys)}
    removed = {k: left[k] for k in sorted(lkeys - rkeys)}
    changed = {
        k: {"left": left[k], "right": right[k]}
        for k in sorted(lkeys & rkeys)
        if left[k] != right[k]
    }
    return {"added": added, "removed": removed, "changed": changed}


def diff_safetensors(
    left: HeaderInfo,
    right: HeaderInfo,
    *,
    prefix: str | None = None,
    hash_data: bool = False,
    ignore_metadata: bool = False,
) -> dict[str, Any]:
    """Compute a structured diff between two safetensors files."""
    if hash_data and (left.is_remote or right.is_remote):
        raise SurgeryError("--hash-data requires local safetensors files")

    lt = {k: v for k, v in left.tensors.items() if not prefix or match_tensor_pattern(k, prefix)}
    rt = {k: v for k, v in right.tensors.items() if not prefix or match_tensor_pattern(k, prefix)}

    lkeys, rkeys = set(lt), set(rt)
    added_names = sorted(rkeys - lkeys)
    removed_names = sorted(lkeys - rkeys)
    common_names = sorted(lkeys & rkeys)

    added = [
        {"name": k, "dtype": rt[k].dtype, "shape": list(rt[k].shape), "nbytes": rt[k].nbytes}
        for k in added_names
    ]
    removed = [
        {"name": k, "dtype": lt[k].dtype, "shape": list(lt[k].shape), "nbytes": lt[k].nbytes}
        for k in removed_names
    ]

    changed: list[dict[str, Any]] = []
    unchanged_names: list[str] = []

    with contextlib.ExitStack() as stack:
        lfh = stack.enter_context(Path(left.source).open("rb")) if hash_data else None
        rfh = stack.enter_context(Path(right.source).open("rb")) if hash_data else None

        for k in common_names:
            a, b = lt[k], rt[k]
            diffs: dict[str, Any] = {}
            if a.dtype != b.dtype:
                diffs["dtype"] = {"left": a.dtype, "right": b.dtype}
            if a.shape != b.shape:
                diffs["shape"] = {"left": list(a.shape), "right": list(b.shape)}
            if a.nbytes != b.nbytes:
                diffs["nbytes"] = {"left": a.nbytes, "right": b.nbytes, "delta": b.nbytes - a.nbytes}
            if hash_data and lfh is not None and rfh is not None:
                ha = _hash_tensor_range(lfh, a.abs_start, a.nbytes)
                hb = _hash_tensor_range(rfh, b.abs_start, b.nbytes)
                if ha != hb:
                    diffs["sha256"] = {"left": ha, "right": hb}
            if diffs:
                changed.append({"name": k, "changes": diffs})
            else:
                unchanged_names.append(k)

    left_bytes = sum(t.nbytes for t in lt.values())
    right_bytes = sum(t.nbytes for t in rt.values())
    meta_diff = _diff_metadata(left.metadata, right.metadata)
    has_tensor_diff = bool(added or removed or changed)
    has_meta_diff = bool(meta_diff["added"] or meta_diff["removed"] or meta_diff["changed"])
    has_differences = has_tensor_diff or (False if ignore_metadata else has_meta_diff)

    return {
        "mode": "safetensors",
        "left": left.source,
        "right": right.source,
        "prefix": prefix,
        "hash_data": hash_data,
        "has_differences": has_differences,
        "has_tensor_differences": has_tensor_diff,
        "has_metadata_differences": has_meta_diff,
        "summary": {
            "left_tensors": len(lt),
            "right_tensors": len(rt),
            "added": len(added),
            "removed": len(removed),
            "changed": len(changed),
            "unchanged": len(unchanged_names),
            "left_bytes": left_bytes,
            "right_bytes": right_bytes,
            "byte_delta": right_bytes - left_bytes,
            "size_ratio": round(right_bytes / left_bytes, 4) if left_bytes else None,
        },
        "added": added,
        "removed": removed,
        "changed": changed,
        "added_patterns": _summarize_patterns(added_names),
        "removed_patterns": _summarize_patterns(removed_names),
        "metadata_diff": meta_diff,
    }


def diff_indices(
    left: IndexInfo,
    right: IndexInfo,
    *,
    prefix: str | None = None,
    ignore_metadata: bool = False,
) -> dict[str, Any]:
    """Compute a structured diff between two `.safetensors.index.json` manifests."""
    lw = {k: v for k, v in left.weight_map.items() if not prefix or match_tensor_pattern(k, prefix)}
    rw = {k: v for k, v in right.weight_map.items() if not prefix or match_tensor_pattern(k, prefix)}

    lkeys, rkeys = set(lw), set(rw)
    added_names = sorted(rkeys - lkeys)
    removed_names = sorted(lkeys - rkeys)
    common_names = sorted(lkeys & rkeys)

    added = [{"name": k, "shard": rw[k]} for k in added_names]
    removed = [{"name": k, "shard": lw[k]} for k in removed_names]
    shard_changed = [
        {"name": k, "left_shard": lw[k], "right_shard": rw[k]}
        for k in common_names
        if lw[k] != rw[k]
    ]
    unchanged_count = len(common_names) - len(shard_changed)

    lshards, rshards = set(lw.values()), set(rw.values())
    l_total = left.metadata.get("total_size") if isinstance(left.metadata.get("total_size"), int) else None
    r_total = right.metadata.get("total_size") if isinstance(right.metadata.get("total_size"), int) else None
    byte_delta = (r_total - l_total) if (l_total is not None and r_total is not None) else None
    size_ratio = round(r_total / l_total, 4) if (l_total and r_total is not None) else None
    meta_diff = _diff_metadata(left.metadata, right.metadata)
    has_tensor_diff = bool(added or removed or shard_changed)
    has_meta_diff = bool(meta_diff["added"] or meta_diff["removed"] or meta_diff["changed"])
    has_differences = has_tensor_diff or (False if ignore_metadata else has_meta_diff)

    return {
        "mode": "index",
        "left": left.source,
        "right": right.source,
        "prefix": prefix,
        "has_differences": has_differences,
        "has_tensor_differences": has_tensor_diff,
        "has_metadata_differences": has_meta_diff,
        "summary": {
            "left_tensors": len(lw),
            "right_tensors": len(rw),
            "added": len(added),
            "removed": len(removed),
            "shard_changed": len(shard_changed),
            "unchanged": unchanged_count,
            "left_shards": len(lshards),
            "right_shards": len(rshards),
            "added_shards": sorted(rshards - lshards),
            "removed_shards": sorted(lshards - rshards),
            "left_total_size": l_total,
            "right_total_size": r_total,
            "byte_delta": byte_delta,
            "size_ratio": size_ratio,
        },
        "added": added,
        "removed": removed,
        "shard_changed": shard_changed,
        "added_patterns": _summarize_patterns(added_names),
        "removed_patterns": _summarize_patterns(removed_names),
        "metadata_diff": meta_diff,
    }


def diff_targets(
    left_target: str | Path,
    right_target: str | Path,
    *,
    prefix: str | None = None,
    hash_data: bool = False,
    ignore_metadata: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    token: str | None = None,
) -> dict[str, Any]:
    """Auto-detect safetensors vs index JSON targets and produce a structured diff."""
    ls, rs = str(left_target), str(right_target)
    l_idx, r_idx = is_index_json_target(ls), is_index_json_target(rs)

    if l_idx and r_idx:
        return diff_indices(
            read_index_json(ls, timeout=timeout, token=token),
            read_index_json(rs, timeout=timeout, token=token),
            prefix=prefix,
            ignore_metadata=ignore_metadata,
        )
    if not l_idx and not r_idx:
        return diff_safetensors(
            read_header(ls, timeout=timeout, token=token),
            read_header(rs, timeout=timeout, token=token),
            prefix=prefix,
            hash_data=hash_data,
            ignore_metadata=ignore_metadata,
        )

    # Cross-mode: compare tensor names cleanly between a shard and an index manifest
    if l_idx:
        li = read_index_json(ls, timeout=timeout, token=token)
        rh = read_header(rs, timeout=timeout, token=token)
        lkeys = {k for k in li.weight_map if not prefix or match_tensor_pattern(k, prefix)}
        rkeys = {k for k in rh.tensors if not prefix or match_tensor_pattern(k, prefix)}
    else:
        lh = read_header(ls, timeout=timeout, token=token)
        ri = read_index_json(rs, timeout=timeout, token=token)
        lkeys = {k for k in lh.tensors if not prefix or match_tensor_pattern(k, prefix)}
        rkeys = {k for k in ri.weight_map if not prefix or match_tensor_pattern(k, prefix)}

    added_names = sorted(rkeys - lkeys)
    removed_names = sorted(lkeys - rkeys)
    common_names = sorted(lkeys & rkeys)
    return {
        "mode": "cross",
        "left": ls,
        "right": rs,
        "prefix": prefix,
        "has_differences": bool(added_names or removed_names),
        "summary": {
            "left_tensors": len(lkeys),
            "right_tensors": len(rkeys),
            "added": len(added_names),
            "removed": len(removed_names),
            "common": len(common_names),
        },
        "added": [{"name": k} for k in added_names],
        "removed": [{"name": k} for k in removed_names],
        "added_patterns": _summarize_patterns(added_names),
        "removed_patterns": _summarize_patterns(removed_names),
    }


# ---------------------------------------------------------------------------
# Surgical Extractor & Grafter (Streaming, Zero-Gap, 64-Byte Aligned)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class _TensorSourceSpec:
    name: str
    dtype: str
    shape: tuple[int, ...]
    nbytes: int
    source_path: Path
    source_abs_start: int


def _order_tensors_for_alignment(
    specs: Sequence[_TensorSourceSpec],
    *,
    align: int,
    preserve_order: bool,
) -> list[_TensorSourceSpec]:
    """Order tensors so 64B-multiple tensors land on 64B SIMD boundaries and all tensors are naturally aligned."""
    if preserve_order:
        return list(specs)

    def _sort_key(idx_spec: tuple[int, _TensorSourceSpec]) -> tuple[int, int]:
        idx, spec = idx_spec
        _, nat_align = get_dtype_info(spec.dtype)
        if spec.nbytes > 0 and (spec.nbytes % align == 0):
            tier = 0
        elif spec.nbytes == 0:
            tier = 5
        elif nat_align >= 8:
            tier = 1
        elif nat_align >= 4:
            tier = 2
        elif nat_align >= 2:
            tier = 3
        else:
            tier = 4
        return (tier, idx)

    return [spec for _, spec in sorted(enumerate(specs), key=_sort_key)]


def _copy_range(src_fh: BinaryIO, dst_fh: BinaryIO, abs_start: int, nbytes: int) -> None:
    src_fh.seek(abs_start)
    remaining = nbytes
    while remaining > 0:
        chunk = src_fh.read(min(COPY_CHUNK_BYTES, remaining))
        if not chunk:
            raise SurgeryError(f"Unexpected EOF while copying {nbytes} B from offset {abs_start}")
        dst_fh.write(chunk)
        remaining -= len(chunk)


def _write_safetensors_streaming(
    output_path: Path,
    specs: Sequence[_TensorSourceSpec],
    metadata: dict[str, str],
    *,
    align: int = DEFAULT_ALIGN,
    preserve_order: bool = False,
    verify: bool = False,
) -> dict[str, Any]:
    """Stream tensors into a new 64-byte aligned, contiguous safetensors file."""
    validate_alignment_value(align)
    t0 = time.perf_counter()

    out_resolved = output_path.resolve()
    for sp in specs:
        if sp.source_path.resolve() == out_resolved:
            raise SurgeryError(f"Refusing to overwrite input shard in place: {output_path}")

    ordered = _order_tensors_for_alignment(specs, align=align, preserve_order=preserve_order)

    header_obj: dict[str, Any] = {}
    if metadata:
        header_obj["__metadata__"] = {str(k): str(v) for k, v in metadata.items()}

    cursor = 0
    out_offsets: dict[str, tuple[int, int]] = {}
    for sp in ordered:
        start = cursor
        end = cursor + sp.nbytes
        header_obj[sp.name] = {
            "dtype": sp.dtype,
            "shape": list(sp.shape),
            "data_offsets": [start, end],
        }
        out_offsets[sp.name] = (start, end)
        cursor = end

    raw_header = json.dumps(header_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (align - ((8 + len(raw_header)) % align)) % align
    padded_header = raw_header + (b" " * pad)
    header_len = len(padded_header)
    data_offset = 8 + header_len

    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(prefix=".st_surgery_", suffix=".tmp", dir=str(output_path.parent))
    tmp_path = Path(tmp_name)

    try:
        with os.fdopen(tmp_fd, "wb") as out_fh, contextlib.ExitStack() as stack:
            src_handles: dict[Path, BinaryIO] = {}
            out_fh.write(struct.pack("<Q", header_len))
            out_fh.write(padded_header)

            for sp in ordered:
                src_p = sp.source_path.resolve()
                sfh = src_handles.get(src_p)
                if sfh is None:
                    sfh = stack.enter_context(src_p.open("rb"))
                    src_handles[src_p] = sfh
                _copy_range(sfh, out_fh, sp.source_abs_start, sp.nbytes)

            out_fh.flush()
        os.replace(tmp_path, output_path)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink()
        raise

    verified_parity: bool | None = None
    if verify:
        with contextlib.ExitStack() as stack:
            out_fh = stack.enter_context(output_path.open("rb"))
            src_handles_v: dict[Path, BinaryIO] = {}
            for sp in ordered:
                src_p = sp.source_path.resolve()
                sfh = src_handles_v.get(src_p)
                if sfh is None:
                    sfh = stack.enter_context(src_p.open("rb"))
                    src_handles_v[src_p] = sfh
                o_start, _ = out_offsets[sp.name]
                h_src = _hash_tensor_range(sfh, sp.source_abs_start, sp.nbytes)
                h_dst = _hash_tensor_range(out_fh, data_offset + o_start, sp.nbytes)
                if h_src != h_dst:
                    raise SurgeryCheckFailure(
                        f"Byte parity mismatch after write for tensor {sp.name!r}: {h_src} != {h_dst}"
                    )
        verified_parity = True

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    out_header = read_local_header(output_path)
    audit = audit_alignment(out_header, simd_align=align)

    return {
        "output": str(output_path),
        "tensor_count": len(ordered),
        "header_len": header_len,
        "header_padding_bytes": pad,
        "data_offset": data_offset,
        "data_bytes": cursor,
        "file_size": data_offset + cursor,
        "simd_align": align,
        "data_offset_aligned": audit.data_offset_aligned,
        "natural_dtype_aligned": audit.natural_dtype_aligned,
        "simd_aligned_tensors": audit.simd_aligned_tensor_count,
        "simd_multiple_tensors": audit.simd_multiple_tensor_count,
        "simd_multiple_aligned": audit.simd_multiple_aligned_count,
        "audit_passed": audit.passed,
        "verified_parity": verified_parity,
        "elapsed_ms": round(elapsed_ms, 3),
    }


def extract_tensors(
    source: str | Path,
    output: str | Path,
    *,
    prefixes: Sequence[str] = (),
    exclude_prefixes: Sequence[str] = (),
    align: int = DEFAULT_ALIGN,
    preserve_order: bool = False,
    drop_metadata: bool = False,
    allow_empty: bool = False,
    verify: bool = False,
) -> dict[str, Any]:
    """Surgically extract matching tensor namespaces from a local .safetensors shard."""
    if is_remote_target(str(source)):
        raise SurgeryError("extract requires a local .safetensors file")

    src_path = Path(source)
    hdr = read_local_header(src_path)

    # Preserve original offset order as deterministic tie-breaker
    ordered_src = sorted(hdr.tensors.values(), key=lambda t: (t.start, t.name))
    selected: list[_TensorSourceSpec] = []

    for t in ordered_src:
        if prefixes and not any(match_tensor_pattern(t.name, p) for p in prefixes):
            continue
        if exclude_prefixes and any(match_tensor_pattern(t.name, p) for p in exclude_prefixes):
            continue
        selected.append(
            _TensorSourceSpec(
                name=t.name,
                dtype=t.dtype,
                shape=t.shape,
                nbytes=t.nbytes,
                source_path=src_path,
                source_abs_start=t.abs_start,
            )
        )

    if not selected and not allow_empty:
        raise SurgeryCheckFailure(
            f"No tensors matched filters prefixes={list(prefixes)!r} exclude={list(exclude_prefixes)!r} in {source}"
        )

    meta = {} if drop_metadata else dict(hdr.metadata)
    result = _write_safetensors_streaming(
        Path(output),
        selected,
        meta,
        align=align,
        preserve_order=preserve_order,
        verify=verify,
    )
    result["operation"] = "extract"
    result["source"] = str(src_path)
    result["source_tensor_count"] = hdr.tensor_count
    result["prefixes"] = list(prefixes)
    result["exclude_prefixes"] = list(exclude_prefixes)
    return result


def graft_shards(
    sources: Sequence[str | Path],
    output: str | Path,
    *,
    align: int = DEFAULT_ALIGN,
    on_conflict: str = "error",
    preserve_order: bool = False,
    drop_metadata: bool = False,
    verify: bool = False,
) -> dict[str, Any]:
    """Surgically graft two or more .safetensors shards together preserving alignment & byte parity."""
    if len(sources) < 2:
        raise SurgeryError("graft requires at least 2 input .safetensors files")
    if on_conflict not in ("error", "left", "right"):
        raise SurgeryError(f"Invalid --on-conflict policy: {on_conflict!r} (expected error|left|right)")

    for src in sources:
        if is_remote_target(str(src)):
            raise SurgeryError(f"graft requires local .safetensors files, got remote target: {src}")

    merged_meta: dict[str, str] = {}
    tensor_map: dict[str, _TensorSourceSpec] = {}
    insertion_order: list[str] = []
    conflicts: list[str] = []
    input_counts: dict[str, int] = {}

    for src in sources:
        src_path = Path(src)
        hdr = read_local_header(src_path)
        input_counts[str(src_path)] = hdr.tensor_count
        if not drop_metadata:
            for mk, mv in hdr.metadata.items():
                if on_conflict == "left" and mk in merged_meta:
                    continue
                merged_meta[mk] = mv

        for t in sorted(hdr.tensors.values(), key=lambda x: (x.start, x.name)):
            spec = _TensorSourceSpec(
                name=t.name,
                dtype=t.dtype,
                shape=t.shape,
                nbytes=t.nbytes,
                source_path=src_path,
                source_abs_start=t.abs_start,
            )
            if t.name in tensor_map:
                conflicts.append(t.name)
                if on_conflict == "right":
                    tensor_map[t.name] = spec
                elif on_conflict == "left":
                    continue
            else:
                tensor_map[t.name] = spec
                insertion_order.append(t.name)

    if conflicts and on_conflict == "error":
        sample = ", ".join(sorted(set(conflicts))[:8])
        extra = f" (+{len(set(conflicts)) - 8} more)" if len(set(conflicts)) > 8 else ""
        raise SurgeryCheckFailure(
            f"Graft conflict: {len(set(conflicts))} overlapping tensor name(s): {sample}{extra}"
        )

    ordered_specs = [tensor_map[name] for name in insertion_order]
    result = _write_safetensors_streaming(
        Path(output),
        ordered_specs,
        merged_meta,
        align=align,
        preserve_order=preserve_order,
        verify=verify,
    )
    result["operation"] = "graft"
    result["inputs"] = [str(s) for s in sources]
    result["input_tensor_counts"] = input_counts
    result["conflicts_resolved"] = len(set(conflicts))
    result["on_conflict"] = on_conflict
    return result


# ---------------------------------------------------------------------------
# Human-Readable Renderers
# ---------------------------------------------------------------------------


def _render_peek(summary: dict[str, Any], header: HeaderInfo | None, args: argparse.Namespace) -> str:
    lines: list[str] = []
    if summary["kind"] == "safetensors_index":
        lines.append(f"Index Peek: {summary['source']}")
        lines.append(
            f"  Tensors: {summary['tensor_count']:,} | Shards: {summary['shard_count']:,} | "
            f"Read time: {summary['elapsed_ms']:.2f} ms"
        )
        total_sz = summary["metadata"].get("total_size")
        if isinstance(total_sz, int):
            lines.append(f"  Total Size: {format_bytes(total_sz)} ({total_sz:,} B)")
        if summary["namespaces"]:
            lines.append("  Namespaces:")
            for ns, cnt in list(summary["namespaces"].items())[:12]:
                lines.append(f"    {ns:32s} {cnt:6,d} tensors")
        return "\n".join(lines)

    al = summary["alignment"]
    lines.append(f"Safetensors Peek: {summary['source']}")
    if summary["resolved_url"] and summary["resolved_url"] != summary["source"]:
        lines.append(f"  URL:       {summary['resolved_url']}")
    mode_extra = f", {summary['requests_made']} HTTP Range reqs" if summary["mode"] == "remote-range" else ""
    lines.append(
        f"  Mode:      {summary['mode']}{mode_extra} | Read: {format_bytes(summary['bytes_transferred'])} "
        f"in {summary['elapsed_ms']:.2f} ms"
    )
    fsize_str = f"{format_bytes(summary['file_size'])} ({summary['file_size']:,} B)" if summary["file_size"] is not None else "unknown"
    lines.append(f"  File Size: {fsize_str}")
    lines.append(
        f"  Header:    {summary['header_len']:,} B (pad={summary['header_padding_bytes']} B) | "
        f"data_offset={summary['data_offset']:,} "
        f"[mod {al['simd_align']}={al['data_offset_mod']} {'OK' if al['data_offset_aligned'] else 'MISALIGNED'}]"
    )
    lines.append(
        f"  Tensors:   {summary['tensor_count']:,} | Elements: {summary['total_numel']:,} | "
        f"Payload: {format_bytes(summary['total_tensor_bytes'])} ({summary['total_tensor_bytes']:,} B)"
    )
    lines.append(
        f"  Alignment: natural={al['natural_aligned_tensors']}/{summary['tensor_count']} | "
        f"{al['simd_align']}B-SIMD={al['simd_aligned_tensors']}/{summary['tensor_count']} "
        f"({al['simd_aligned_byte_pct']:.2f}% of payload bytes)"
    )
    lines.append("  Dtypes:")
    total_b = max(summary["total_tensor_bytes"], 1)
    for dt, info in summary["dtypes"].items():
        pct = info["bytes"] / total_b * 100.0
        lines.append(
            f"    {dt:10s} {info['count']:5,d} tensors | {info['numel']:14,d} elems | "
            f"{format_bytes(info['bytes']):>12s} ({pct:5.1f}%)"
        )
    lines.append("  Namespaces:")
    for ns, info in list(summary["namespaces"].items())[:15]:
        lines.append(
            f"    {ns:28s} {info['count']:5,d} tensors | {format_bytes(info['bytes']):>12s} | "
            f"{al['simd_align']}B-aligned: {info['simd_aligned']}/{info['count']}"
        )
    if summary["metadata_count"]:
        lines.append(f"  Metadata ({summary['metadata_count']} keys):")
        for mk, mv in list(summary["metadata"].items())[:8]:
            mv_short = mv if len(mv) <= 72 else (mv[:69] + "...")
            lines.append(f"    {mk}: {mv_short}")
        if summary["metadata_count"] > 8:
            lines.append(f"    ... (+{summary['metadata_count'] - 8} more)")

    if args.tensors and header is not None:
        lines.append("  Tensor Listing:")
        items = sorted(header.tensors.values(), key=lambda t: t.start)
        if args.prefix:
            items = [t for t in items if match_tensor_pattern(t.name, args.prefix)]
        shown = items[: args.limit] if args.limit > 0 else items
        for t in shown:
            lines.append(
                f"    {t.name:44s} {t.dtype:6s} {str(list(t.shape)):16s} "
                f"{t.nbytes:10,d} B  abs={t.abs_start:10,d} mod{al['simd_align']}={t.abs_start % al['simd_align']:2d}"
            )
        if args.limit > 0 and len(items) > args.limit:
            lines.append(f"    ... (+{len(items) - args.limit} more; pass --limit 0 to show all)")
    return "\n".join(lines)


def _render_audit(report: AuditReport) -> str:
    def _tag(ok: bool) -> str:
        return "PASS" if ok else "FAIL"

    status = "PASS" if report.passed else "FAIL"
    lines = [
        f"Alignment Audit [{status}]: {report.source}",
        f"  Tensors: {report.tensor_count:,} | data_offset: {report.data_offset:,} | "
        f"Payload: {format_bytes(report.total_tensor_bytes)}",
        f"  [{_tag(report.data_offset_aligned)}] {report.simd_align}-byte SIMD data_offset alignment "
        f"(data_offset % {report.simd_align} == {report.data_offset % report.simd_align})",
        f"  [{_tag(report.natural_dtype_aligned)}] Natural dtype alignment "
        f"({report.tensor_count - len(report.unaligned_natural)}/{report.tensor_count} tensors)",
        f"  [{_tag(report.zero_overlaps)}] Zero overlapping offsets (overlaps={len(report.overlaps)})",
        f"  [{_tag(report.contiguous_coverage)}] Contiguous byte coverage "
        f"(gaps={len(report.gaps)}, eof_delta={report.eof_delta_bytes})",
        f"  [{_tag(report.size_integrity_ok)}] Shape/dtype byte-size integrity (mismatches={len(report.size_mismatches)})",
    ]
    pct_b = (report.simd_aligned_bytes / report.total_tensor_bytes * 100.0) if report.total_tensor_bytes else 100.0
    lines.append(
        f"  [INFO] Per-tensor {report.simd_align}B SIMD alignment: "
        f"{report.simd_aligned_tensor_count}/{report.tensor_count} tensors ({pct_b:.2f}% of payload bytes); "
        f"{report.simd_align}B-multiple tensors aligned: "
        f"{report.simd_multiple_aligned_count}/{report.simd_multiple_tensor_count}"
    )
    if report.strict_all_tensors:
        lines.append(
            f"  [{_tag(report.all_tensors_simd_aligned)}] Strict all-tensors {report.simd_align}B SIMD alignment"
        )
    if report.failed_prefix_checks:
        lines.append(
            f"  [FAIL] Required {report.simd_align}B prefix alignment failures: {len(report.failed_prefix_checks)}"
        )
    if report.namespace_alignment:
        lines.append("  Namespace Breakdown:")
        for ns, stats in sorted(report.namespace_alignment.items(), key=lambda kv: (-kv[1]["bytes"], kv[0])):
            lines.append(
                f"    {ns:28s} natural={stats['natural_aligned']}/{stats['count']} | "
                f"{report.simd_align}B-SIMD={stats['simd_aligned']}/{stats['count']} | "
                f"{format_bytes(stats['bytes'])}"
            )
    if report.unaligned_natural:
        lines.append(f"  Unaligned natural-dtype sample ({len(report.unaligned_natural)} total):")
        for item in report.unaligned_natural[:5]:
            lines.append(f"    {item['name']} ({item['dtype']}, abs={item['abs_start']}, align={item['dtype_align']})")
    if report.overlaps:
        lines.append(f"  Overlap sample ({len(report.overlaps)} total):")
        for item in report.overlaps[:5]:
            lines.append(f"    {item['prev_tensor']} <-> {item['tensor']} ({item['overlap_bytes']} B overlap)")
    if report.gaps:
        lines.append(f"  Gap / EOF sample ({len(report.gaps)} total):")
        for item in report.gaps[:5]:
            lines.append(f"    {item['after']} -> {item['before']} (delta={item['gap_bytes']} B)")
    return "\n".join(lines)


def _render_diff(result: dict[str, Any], *, limit: int) -> str:
    def _signed_bytes(n: int) -> str:
        return ("+" if n > 0 else "") + format_bytes(n)

    s = result["summary"]
    lines = [
        f"Safetensors Diff ({result['mode']}):",
        f"  Left:  {result['left']}",
        f"  Right: {result['right']}",
    ]
    if result["mode"] == "index":
        lines.append(
            f"  Tensors: left={s['left_tensors']:,}, right={s['right_tensors']:,} | "
            f"+{s['added']:,} added, -{s['removed']:,} removed, ~{s['shard_changed']:,} shard-moved, "
            f"={s['unchanged']:,} unchanged"
        )
        lines.append(f"  Shards:  left={s['left_shards']:,}, right={s['right_shards']:,}")
        if s["left_total_size"] is not None and s["right_total_size"] is not None:
            ratio_str = f" ({s['size_ratio']:.2f}x)" if s["size_ratio"] is not None else ""
            lines.append(
                f"  Size:    {format_bytes(s['left_total_size'])} -> {format_bytes(s['right_total_size'])} "
                f"[delta {_signed_bytes(s['byte_delta'])}{ratio_str}]"
            )
    elif result["mode"] == "safetensors":
        ratio_str = f" ({s['size_ratio']:.2f}x)" if s["size_ratio"] is not None else ""
        lines.append(
            f"  Tensors: left={s['left_tensors']:,}, right={s['right_tensors']:,} | "
            f"+{s['added']:,} added, -{s['removed']:,} removed, ~{s['changed']:,} changed, "
            f"={s['unchanged']:,} unchanged"
        )
        lines.append(
            f"  Bytes:   {format_bytes(s['left_bytes'])} -> {format_bytes(s['right_bytes'])} "
            f"[delta {_signed_bytes(s['byte_delta'])}{ratio_str}]"
        )
    else:
        lines.append(
            f"  Tensors: left={s['left_tensors']:,}, right={s['right_tensors']:,} | "
            f"+{s['added']:,} added, -{s['removed']:,} removed, ={s['common']:,} common"
        )

    if result.get("removed_patterns"):
        lines.append("  Removed Patterns:")
        for p in result["removed_patterns"][:10]:
            lines.append(f"    - {p['count']:5,d}x {p['pattern']}")
    if result.get("added_patterns"):
        lines.append("  Added Patterns:")
        for p in result["added_patterns"][:10]:
            lines.append(f"    + {p['count']:5,d}x {p['pattern']}")

    if result.get("changed"):
        lines.append(f"  Changed Tensors ({len(result['changed'])}):")
        shown = result["changed"][:limit] if limit > 0 else result["changed"]
        for item in shown:
            parts = []
            for field, delta in item["changes"].items():
                parts.append(f"{field}: {delta['left']} -> {delta['right']}")
            lines.append(f"    ~ {item['name']} ({'; '.join(parts)})")
        if limit > 0 and len(result["changed"]) > limit:
            lines.append(f"    ... (+{len(result['changed']) - limit} more)")

    if result.get("shard_changed"):
        lines.append(f"  Shard Reassignments ({len(result['shard_changed'])}):")
        shown = result["shard_changed"][:limit] if limit > 0 else result["shard_changed"]
        for item in shown:
            lines.append(f"    ~ {item['name']}: {item['left_shard']} -> {item['right_shard']}")
        if limit > 0 and len(result["shard_changed"]) > limit:
            lines.append(f"    ... (+{len(result['shard_changed']) - limit} more)")

    md = result.get("metadata_diff") or {}
    if md.get("added") or md.get("removed") or md.get("changed"):
        lines.append("  Metadata Changes:")
        for k, v in md.get("added", {}).items():
            lines.append(f"    + {k}: {v}")
        for k, v in md.get("removed", {}).items():
            lines.append(f"    - {k}: {v}")
        for k, pair in md.get("changed", {}).items():
            lines.append(f"    ~ {k}: {pair['left']} -> {pair['right']}")

    return "\n".join(lines)


def _render_write_result(res: dict[str, Any]) -> str:
    op = res["operation"].capitalize()
    lines = [
        f"{op} Complete: {res['output']}",
        f"  Tensors:     {res['tensor_count']:,} | File Size: {format_bytes(res['file_size'])} ({res['file_size']:,} B)",
        f"  Header:      {res['header_len']:,} B (pad={res['header_padding_bytes']} B) | "
        f"data_offset={res['data_offset']:,} (mod {res['simd_align']}={res['data_offset'] % res['simd_align']})",
        f"  Alignment:   audit={'PASS' if res['audit_passed'] else 'FAIL'} | "
        f"{res['simd_align']}B-SIMD={res['simd_aligned_tensors']}/{res['tensor_count']} | "
        f"{res['simd_align']}B-multiples={res['simd_multiple_aligned']}/{res['simd_multiple_tensors']}",
        f"  Elapsed:     {res['elapsed_ms']:.2f} ms"
        + (f" | Byte parity verified: {res['verified_parity']}" if res["verified_parity"] is not None else ""),
    ]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="st_surgery.py",
        description=(
            "Universal Safetensors Power-Tool: Remote Range Header Peek, Alignment Audit, "
            "Structured Diff & Surgical Namespace Extract/Graft."
        ),
    )
    parser.add_argument("--version", action="version", version=f"st_surgery {VERSION}")
    sub = parser.add_subparsers(dest="command", required=True)

    # peek
    p_peek = sub.add_parser("peek", help="Inspect local or remote .safetensors header (or .index.json) without full download")
    p_peek.add_argument("target", help="Local path, HTTP(S) URL, or hf://owner/repo[@rev]/file.safetensors")
    p_peek.add_argument("--align", type=int, default=DEFAULT_ALIGN, help=f"SIMD alignment boundary in bytes (default: {DEFAULT_ALIGN})")
    p_peek.add_argument("--tensors", action="store_true", help="Include individual tensor listing")
    p_peek.add_argument("--prefix", default=None, help="Filter tensor listing by prefix or glob (e.g. qwencoin.aichat_fyi.*)")
    p_peek.add_argument("--limit", type=int, default=30, help="Max tensors to display with --tensors (0 = all)")
    p_peek.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout seconds for remote targets")
    p_peek.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    # audit-align
    p_audit = sub.add_parser("audit-align", help="Verify SIMD alignment, natural dtype alignment, zero overlaps & contiguous coverage")
    p_audit.add_argument("target", help="Local path, HTTP(S) URL, or hf:// URI of a .safetensors file")
    p_audit.add_argument("--align", type=int, default=DEFAULT_ALIGN, help=f"SIMD alignment boundary in bytes (default: {DEFAULT_ALIGN})")
    p_audit.add_argument("--strict-all-tensors", action="store_true", help="Fail unless EVERY tensor starts on an --align boundary")
    p_audit.add_argument(
        "--require-64b-prefix",
        action="append",
        default=[],
        help="Require every tensor matching prefix/glob (e.g. qwork.v1.*) to be --align aligned (repeatable)",
    )
    p_audit.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout seconds for remote targets")
    p_audit.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    # diff
    p_diff = sub.add_parser("diff", help="Structured diff between two .safetensors files or .safetensors.index.json manifests")
    p_diff.add_argument("left", help="Left .safetensors file, remote URL, or .index.json manifest")
    p_diff.add_argument("right", help="Right .safetensors file, remote URL, or .index.json manifest")
    p_diff.add_argument("--prefix", default=None, help="Restrict diff to tensors matching prefix or glob")
    p_diff.add_argument("--hash-data", action="store_true", help="Also compare per-tensor SHA-256 bytes (local safetensors only)")
    p_diff.add_argument("--ignore-metadata", action="store_true", help="Ignore __metadata__ differences when setting has_differences / --fail-on-diff")
    p_diff.add_argument("--fail-on-diff", action="store_true", help="Exit with code 1 if any differences are detected")
    p_diff.add_argument("--limit", type=int, default=25, help="Max changed entries to print in text mode (0 = all)")
    p_diff.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="HTTP timeout seconds for remote targets")
    p_diff.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    # extract
    p_ext = sub.add_parser("extract", help="Surgically extract a tensor namespace prefix/glob into a standalone 64B-aligned shard")
    p_ext.add_argument("source", help="Input local .safetensors file")
    p_ext.add_argument("-o", "--output", required=True, help="Output .safetensors file path")
    p_ext.add_argument("--prefix", action="append", default=[], help="Include tensors matching prefix or glob (repeatable)")
    p_ext.add_argument("--exclude-prefix", action="append", default=[], help="Exclude tensors matching prefix or glob (repeatable)")
    p_ext.add_argument("--align", type=int, default=DEFAULT_ALIGN, help=f"Header/SIMD alignment in bytes (default: {DEFAULT_ALIGN})")
    p_ext.add_argument("--preserve-order", action="store_true", help="Keep source tensor offset order instead of alignment-optimal layout")
    p_ext.add_argument("--drop-metadata", action="store_true", help="Omit source __metadata__ from extracted shard")
    p_ext.add_argument("--allow-empty", action="store_true", help="Allow writing a 0-tensor shard if nothing matches")
    p_ext.add_argument("--verify", action="store_true", help="Verify exact SHA-256 byte parity of every extracted tensor")
    p_ext.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    # graft
    p_graft = sub.add_parser("graft", help="Surgically graft 2+ disjoint .safetensors shards preserving alignment and byte parity")
    p_graft.add_argument("sources", nargs="+", help="Two or more local .safetensors input files")
    p_graft.add_argument("-o", "--output", required=True, help="Output .safetensors file path")
    p_graft.add_argument("--align", type=int, default=DEFAULT_ALIGN, help=f"Header/SIMD alignment in bytes (default: {DEFAULT_ALIGN})")
    p_graft.add_argument("--on-conflict", choices=("error", "left", "right"), default="error", help="Policy on duplicate tensor names")
    p_graft.add_argument("--preserve-order", action="store_true", help="Keep input tensor order instead of alignment-optimal layout")
    p_graft.add_argument("--drop-metadata", action="store_true", help="Omit __metadata__ from grafted output")
    p_graft.add_argument("--verify", action="store_true", help="Verify exact SHA-256 byte parity of every grafted tensor")
    p_graft.add_argument("--json", action="store_true", help="Emit machine-readable JSON")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "peek":
            if is_index_json_target(args.target):
                idx = read_index_json(args.target, timeout=args.timeout)
                summary = build_index_peek_summary(idx)
                header = None
            else:
                header = read_header(args.target, timeout=args.timeout)
                summary = build_peek_summary(header, simd_align=args.align)
                if args.tensors:
                    items = sorted(header.tensors.values(), key=lambda t: t.start)
                    if args.prefix:
                        items = [t for t in items if match_tensor_pattern(t.name, args.prefix)]
                    shown = items[: args.limit] if args.limit > 0 else items
                    summary["tensors"] = [t.to_dict() for t in shown]
            if args.json:
                print(json.dumps(summary, indent=2))
            else:
                print(_render_peek(summary, header, args))
            return 0

        if args.command == "audit-align":
            header = read_header(args.target, timeout=args.timeout)
            report = audit_alignment(
                header,
                simd_align=args.align,
                strict_all_tensors=args.strict_all_tensors,
                require_simd_prefixes=args.require_64b_prefix,
            )
            if args.json:
                print(json.dumps(report.to_dict(), indent=2))
            else:
                print(_render_audit(report))
            return 0 if report.passed else 1

        if args.command == "diff":
            result = diff_targets(
                args.left,
                args.right,
                prefix=args.prefix,
                hash_data=args.hash_data,
                ignore_metadata=args.ignore_metadata,
                timeout=args.timeout,
            )
            if args.json:
                print(json.dumps(result, indent=2))
            else:
                print(_render_diff(result, limit=args.limit))
            if args.fail_on_diff and result["has_differences"]:
                return 1
            return 0

        if args.command == "extract":
            res = extract_tensors(
                args.source,
                args.output,
                prefixes=args.prefix,
                exclude_prefixes=args.exclude_prefix,
                align=args.align,
                preserve_order=args.preserve_order,
                drop_metadata=args.drop_metadata,
                allow_empty=args.allow_empty,
                verify=args.verify,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(_render_write_result(res))
            return 0

        if args.command == "graft":
            res = graft_shards(
                args.sources,
                args.output,
                align=args.align,
                on_conflict=args.on_conflict,
                preserve_order=args.preserve_order,
                drop_metadata=args.drop_metadata,
                verify=args.verify,
            )
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(_render_write_result(res))
            return 0

        parser.error(f"Unknown command: {args.command}")
        return 2
    except SurgeryError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code


if __name__ == "__main__":
    raise SystemExit(main())
