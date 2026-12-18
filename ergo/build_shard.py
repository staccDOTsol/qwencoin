#!/usr/bin/env python3
"""Compile Qwencoin weight-resident SHA-256 (164 sparse tensors) + QWork/1 (72 INT16 matrices)
+ optional `aichat.fyi` deterministic tables (16 U64/I32/U8 tensors) into one standard
Hugging Face safetensors shard (`model-qwencoin-circuits.safetensors`).

Zero external ML dependencies — uses only Python stdlib + NumPy, with a built-in strict
GGUF v3 parser, natural element alignment (64B QWork -> 8B U64/I64 -> 4B F32/I32 -> 1B U8),
and automatic byte-for-byte round-trip verification of `qwork.bin`.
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
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

EXPECTED_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_QWORK_FNV64 = 0x33A548A33925D201
QWORK_MAGIC = b"QWRK1\x00\x00\x00"
QWORK_HEADER_BYTES = 24
HEADER_DATA_ALIGNMENT = 64  # Ensures every 7.34 MB QWork INT16 matrix is 64-byte (AVX-512) aligned

GGML_TO_ST = {
    0: ("F32", 4),
    26: ("I32", 4),
}
ST_DTYPE_BYTES = {
    "U64": 8,
    "I64": 8,
    "F32": 4,
    "I32": 4,
    "I16": 2,
    "U8": 1,
}
GGUF_SCALARS = {0: 1, 1: 1, 2: 2, 3: 2, 4: 4, 5: 4, 6: 4, 7: 1, 10: 8, 11: 8, 12: 8}
SHA256_STAGES = {"pad": 1, "schedule": 10, "round": 13, "feed": 7}


@dataclass(frozen=True)
class _GGUFTensor:
    dims: tuple[int, ...]
    kind: int
    offset: int
    size: int


@dataclass(frozen=True)
class _GGUFFile:
    meta: dict[str, tuple[int, bytes]]
    tensors: dict[str, _GGUFTensor]
    alignment: int
    data_offset: int
    file_size: int


def _align(n: int, a: int) -> int:
    return (n + a - 1) & -a


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


def _parse_gguf_v3(f) -> _GGUFFile:
    """Strict minimal GGUF v3 parser for canonical sha256-plan.gguf (F32 + I32 tensors)."""
    st = os.fstat(f.fileno())
    _require(stat.S_ISREG(st.st_mode), "expected a regular GGUF file")
    f.seek(0)
    buf = f.read(min(st.st_size, 32 << 20))
    pos = 0

    def take(n: int) -> int:
        nonlocal pos
        _require(0 <= n <= len(buf) - pos, "truncated or oversized GGUF header")
        old = pos
        pos += n
        return old

    def num(fmt: str) -> int:
        return struct.unpack_from("<" + fmt, buf, take(struct.calcsize("<" + fmt)))[0]

    def read_str(decode: bool = False) -> str | None:
        n = num("Q")
        s = take(n)
        return buf[s : s + n].decode("utf-8") if decode else None

    def skip_val(kind: int) -> None:
        if kind == 8:
            read_str()
        elif kind == 9:
            elem, count = num("I"), num("Q")
            if elem == 8:
                _require(count <= (len(buf) - pos) // 8, "truncated GGUF string array")
                for _ in range(count):
                    read_str()
            else:
                _require(elem in GGUF_SCALARS, f"unsupported GGUF array element type {elem}")
                take(count * GGUF_SCALARS[elem])
        else:
            _require(kind in GGUF_SCALARS, f"unsupported GGUF metadata type {kind}")
            take(GGUF_SCALARS[kind])

    _require(buf[:8] == b"GGUF\x03\x00\x00\x00", "expected little-endian GGUF v3")
    pos = 8
    nt, nm = num("Q"), num("Q")
    _require(0 < nt <= 4096 and 0 < nm <= 4096, "unexpected GGUF record counts")

    meta: dict[str, tuple[int, bytes]] = {}
    for _ in range(nm):
        key = read_str(True)
        val_start = pos
        kind = num("I")
        skip_val(kind)
        _require(bool(key) and key not in meta, f"duplicate or empty GGUF key: {key!r}")
        meta[key] = (kind, buf[val_start + 4 : pos])

    alignment = 32
    if "general.alignment" in meta:
        kind, raw = meta["general.alignment"]
        _require(kind == 4, "general.alignment must be U32")
        (alignment,) = struct.unpack("<I", raw)
    _require(1 <= alignment <= 4096 and (alignment & (alignment - 1)) == 0, "invalid GGUF alignment")

    tensors: dict[str, _GGUFTensor] = {}
    tail = 0
    for _ in range(nt):
        name = read_str(True)
        _require(bool(name) and name not in tensors, f"duplicate or empty tensor name: {name!r}")
        rank = num("I")
        _require(1 <= rank <= 4, f"invalid rank {rank} for {name}")
        dims = tuple(num("Q") for _ in range(rank))
        kind = num("I")
        offset = num("Q")
        _require(kind in GGML_TO_ST and all(dims), f"unsupported tensor type {kind} or shape {dims} for {name}")
        _, elem_bytes = GGML_TO_ST[kind]
        size = math.prod(dims) * elem_bytes
        _require(offset == tail and size <= st.st_size, f"invalid offset/size for {name}")
        tail = _align(offset + size, alignment)
        tensors[name] = _GGUFTensor(dims=dims, kind=kind, offset=offset, size=size)

    data_offset = _align(pos, alignment)
    _require(data_offset <= len(buf) and not any(buf[pos:data_offset]), "invalid GGUF header padding")
    _require(data_offset + tail == st.st_size, "truncated or trailing GGUF tensor data")
    return _GGUFFile(meta=meta, tensors=tensors, alignment=alignment, data_offset=data_offset, file_size=st.st_size)


def _read_aichat_tables_safetensors(
    path: Path,
) -> tuple[list[tuple[str, str, tuple[int, ...], bytes]], dict[str, str]]:
    """Read validated `qwencoin.aichat_fyi.*` tensors and metadata from a safetensors table pack."""
    with path.open("rb") as f:
        hdr_len = struct.unpack("<Q", f.read(8))[0]
        hdr = json.loads(f.read(hdr_len).decode("utf-8"))
        data_offset = 8 + hdr_len
        meta_in = hdr.get("__metadata__", {})
        meta_out: dict[str, str] = {}
        for k, v in sorted(meta_in.items()):
            if k.startswith("qwencoin.aichat_fyi."):
                meta_out[k] = str(v)

        out_tensors: list[tuple[str, str, tuple[int, ...], bytes]] = []
        for name, info in hdr.items():
            if name == "__metadata__":
                continue
            _require(name.startswith("qwencoin.aichat_fyi."), f"Unexpected auxiliary tensor namespace: {name}")
            dtype = info["dtype"]
            _require(dtype in ("U64", "I64", "I32", "U8"), f"Unsupported auxiliary dtype {dtype} for {name}")
            shape = tuple(int(d) for d in info["shape"])
            start, end = info["data_offsets"]
            expected = math.prod(shape) * ST_DTYPE_BYTES[dtype]
            _require(end - start == expected, f"Byte size mismatch for {name}")
            f.seek(data_offset + start)
            raw = f.read(expected)
            _require(len(raw) == expected, f"Short read for {name}")
            out_tensors.append((name, dtype, shape, raw))

    _require(len(out_tensors) > 0, "No qwencoin.aichat_fyi.* tensors found in tables file")
    return out_tensors, meta_out


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_sha256_plan(g: _GGUFFile) -> None:
    _require(len(g.tensors) == 164, f"expected 164 SHA-256 tensors, got {len(g.tensors)}")
    expected: dict[str, int] = {"sha256.iv": 0}
    for stage, n_layers in SHA256_STAGES.items():
        pre = f"sha256.{stage}"
        _require(pre + ".layers" in g.meta and g.meta[pre + ".layers"][0] == 4, f"missing {pre}.layers")
        got_layers = struct.unpack("<I", g.meta[pre + ".layers"][1])[0]
        _require(got_layers == n_layers, f"stage {stage} layers {got_layers} != {n_layers}")
        expected[f"{pre}.constants"] = 0
        expected[f"{pre}.read"] = 26
        for i in range(n_layers):
            for suffix, kind in (("rowptr", 26), ("index", 26), ("coeff", 0), ("bias", 0), ("dest", 26)):
                expected[f"{pre}.layer{i}.{suffix}"] = kind
    _require(set(g.tensors.keys()) == set(expected.keys()), "unexpected SHA-256 tensor namespace")
    for name, kind in expected.items():
        t = g.tensors[name]
        _require(t.kind == kind and len(t.dims) == 1, f"tensor {name} mismatch kind/rank")
    _require(g.tensors["sha256.iv"].dims == (256,), "unexpected sha256.iv shape")


def _verify_roundtrip_and_alignment(shard_path: Path, expected_sha256: str) -> None:
    """Verify exact byte-for-byte qwork.bin round-trip and natural alignment of every tensor."""
    with shard_path.open("rb") as f:
        hdr_len = struct.unpack("<Q", f.read(8))[0]
        header = json.loads(f.read(hdr_len).decode("utf-8"))
        data_offset = 8 + hdr_len
        _require(data_offset % HEADER_DATA_ALIGNMENT == 0, f"Unaligned data_offset: {data_offset}")

        for name, info in header.items():
            if name == "__metadata__":
                continue
            abs_off = data_offset + info["data_offsets"][0]
            dtype = info["dtype"]
            if name.startswith("qwork.v1."):
                _require(abs_off % HEADER_DATA_ALIGNMENT == 0, f"Unaligned QWork tensor {name} @ {abs_off}")
            elif dtype in ("U64", "I64"):
                _require(abs_off % 8 == 0, f"Unaligned 64-bit tensor {name} @ {abs_off}")
            elif dtype in ("F32", "I32"):
                _require(abs_off % 4 == 0, f"Unaligned 32-bit tensor {name} @ {abs_off}")

        meta = header["__metadata__"]
        layers = int(meta["qwork.layers"])
        n_dim = int(meta["qwork.n"])
        m_dim = int(meta["qwork.m"])
        h = hashlib.sha256()
        h.update(struct.pack("<8s4I", QWORK_MAGIC, layers, n_dim, m_dim, 0))
        for layer in range(layers):
            for role in ("gate", "up", "down"):
                info = header[f"qwork.v1.blk.{layer}.{role}.weight"]
                start, end = info["data_offsets"]
                f.seek(data_offset + start)
                h.update(f.read(end - start))
    got = h.hexdigest()
    _require(got == expected_sha256, f"qwork.bin round-trip SHA-256 mismatch: {got} != {expected_sha256}")


def build_shard(
    plan_gguf: Path,
    qwork_bin: Path,
    out_path: Path,
    *,
    aichat_tables: Path | None = None,
) -> dict[str, Any]:
    plan_sha = sha256_file(plan_gguf)
    _require(plan_sha == EXPECTED_PLAN_SHA256, f"sha256-plan.gguf SHA mismatch: {plan_sha}")
    qwork_sha = sha256_file(qwork_bin)
    _require(qwork_sha == EXPECTED_QWORK_SHA256, f"qwork.bin SHA mismatch: {qwork_sha}")

    qwork_tensors: list[tuple[str, str, tuple[int, ...], bytes]] = []
    sha256_tensors: list[tuple[str, str, tuple[int, ...], bytes]] = []
    aichat_u64: list[tuple[str, str, tuple[int, ...], bytes]] = []
    aichat_i32: list[tuple[str, str, tuple[int, ...], bytes]] = []
    aichat_u8: list[tuple[str, str, tuple[int, ...], bytes]] = []

    meta_out: dict[str, str] = {
        "format": "pt",
        "qwencoin.circuit_version": "1",
        "qwencoin.sha256_plan_sha256": plan_sha,
        "qwencoin.qwork_bin_sha256": qwork_sha,
        "qwencoin.qwork_fnv64": f"{EXPECTED_QWORK_FNV64:#018x}",
    }

    # 1. Extract all 72 canonical INT16 QWork/1 consensus matrices FIRST (each is 7,340,032 B = 1792 * 4096 B)
    #    so every matrix is 64-byte aligned for zero-copy mmap SIMD kernels.
    qw_raw = qwork_bin.read_bytes()
    magic8, layers, n_dim, m_dim, reserved = struct.unpack_from("<8s4I", qw_raw, 0)
    _require(
        magic8 == QWORK_MAGIC and layers == 24 and n_dim == 1024 and m_dim == 3584 and reserved == 0,
        f"Unexpected qwork.bin header: {magic8!r} L={layers} N={n_dim} M={m_dim} rsv={reserved}",
    )
    meta_out["qwork.version"] = "1"
    meta_out["qwork.layers"] = str(layers)
    meta_out["qwork.n"] = str(n_dim)
    meta_out["qwork.m"] = str(m_dim)
    meta_out["qwork.magic"] = "QWRK1"
    meta_out["qwork.scale"] = "4096"

    off = QWORK_HEADER_BYTES
    gate_bytes = m_dim * n_dim * 2
    down_bytes = n_dim * m_dim * 2
    max_abs_w = 0
    max_abs_dot = 0
    for layer in range(layers):
        for role, shape, nbytes in (
            ("gate", (m_dim, n_dim), gate_bytes),
            ("up", (m_dim, n_dim), gate_bytes),
            ("down", (n_dim, m_dim), down_bytes),
        ):
            chunk = qw_raw[off : off + nbytes]
            _require(len(chunk) == nbytes, f"Short read in qwork.bin layer {layer} {role}")
            off += nbytes
            arr = np.frombuffer(chunk, dtype="<i2").reshape(shape)
            max_abs_w = max(max_abs_w, int(np.max(np.abs(arr.astype(np.int32)))))
            max_abs_dot = max(max_abs_dot, int(np.abs(arr.astype(np.int64)).sum(axis=1).max()))
            qwork_tensors.append((f"qwork.v1.blk.{layer}.{role}.weight", "I16", shape, chunk))
    _require(off == len(qw_raw), f"Unconsumed trailing bytes in qwork.bin: {len(qw_raw) - off}")
    _require(max_abs_dot < (1 << 31), f"QWork max row L1 norm {max_abs_dot} could overflow int32")
    meta_out["qwork.max_abs_weight"] = str(max_abs_w)
    meta_out["qwork.max_abs_dot_bound"] = str(max_abs_dot)

    # 2. Extract all 164 exact sparse SHA-256 circuit tensors from sha256-plan.gguf (4-byte aligned F32/I32)
    with plan_gguf.open("rb") as f:
        g = _parse_gguf_v3(f)
        _validate_sha256_plan(g)
        for k, (kind, raw) in sorted(g.meta.items()):
            if kind == 4:
                meta_out[k] = str(struct.unpack("<I", raw)[0])
            elif kind == 8:
                n = struct.unpack("<Q", raw[:8])[0]
                meta_out[k] = raw[8 : 8 + n].decode("utf-8")
        for name in sorted(g.tensors.keys()):
            t = g.tensors[name]
            st_dtype, _ = GGML_TO_ST[t.kind]
            f.seek(g.data_offset + t.offset)
            raw = f.read(t.size)
            _require(len(raw) == t.size, f"Short read for {name}")
            shape = tuple(int(d) for d in reversed(t.dims))
            sha256_tensors.append((name, st_dtype, shape, raw))

    # 3. Optional deterministic aichat.fyi weight-baked tables (split by element width for exact natural alignment)
    aichat_sha: str | None = None
    aichat_count = 0
    if aichat_tables is not None:
        aichat_sha = sha256_file(aichat_tables)
        aux_tensors, aux_meta = _read_aichat_tables_safetensors(aichat_tables)
        for item in aux_tensors:
            _, dt, _, _ = item
            if dt in ("U64", "I64"):
                aichat_u64.append(item)
            elif dt == "I32":
                aichat_i32.append(item)
            else:
                aichat_u8.append(item)
        aichat_count = len(aux_tensors)
        meta_out.update(aux_meta)
        meta_out["qwencoin.aichat_fyi_tables_sha256"] = aichat_sha

    # Natural hardware alignment order (zero gaps, zero padding inside data section):
    #   [64B] 72 qwork I16 (528,482,304 B = multiple of 4096)
    #   [8B]  aichat U64/I64 (multiple of 8)
    #   [4B]  164 sha256 F32/I32 (987,676 B = multiple of 4)
    #   [4B]  aichat I32 (multiple of 4)
    #   [1B]  aichat U8 (contiguous tail)
    tensors = qwork_tensors + aichat_u64 + sha256_tensors + aichat_i32 + aichat_u8

    # 4. Write standard safetensors binary (8-byte LE header len + UTF-8 JSON header + contiguous tensor data)
    #    Pad header JSON with ASCII spaces so (8 + len(header_bytes)) % 64 == 0.
    header: dict[str, Any] = {"__metadata__": meta_out}
    cursor = 0
    for name, st_dtype, shape, raw in tensors:
        end = cursor + len(raw)
        header[name] = {"dtype": st_dtype, "shape": list(shape), "data_offsets": [cursor, end]}
        cursor = end

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (-(8 + len(header_bytes))) % HEADER_DATA_ALIGNMENT
    if pad:
        header_bytes += b" " * pad

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(f".{out_path.name}.{os.getpid()}.tmp")
    try:
        with tmp_path.open("wb") as out_f:
            out_f.write(struct.pack("<Q", len(header_bytes)))
            out_f.write(header_bytes)
            for _, _, _, raw in tensors:
                out_f.write(raw)
        # 5. Immediate self-check on temp file BEFORE atomic replace:
        #    byte-for-byte qwork.bin reconstruction + natural alignment of every tensor
        _verify_roundtrip_and_alignment(tmp_path, EXPECTED_QWORK_SHA256)
        shard_sha = sha256_file(tmp_path)
        shard_bytes = tmp_path.stat().st_size
        os.replace(tmp_path, out_path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass

    receipt: dict[str, Any] = {
        "shard_filename": out_path.name,
        "shard_bytes": shard_bytes,
        "shard_sha256": shard_sha,
        "header_bytes": len(header_bytes),
        "data_offset": 8 + len(header_bytes),
        "qwork_data_alignment_bytes": HEADER_DATA_ALIGNMENT,
        "natural_element_alignment_verified": True,
        "tensor_bytes": cursor,
        "tensor_count": len(tensors),
        "sha256_tensor_count": 164,
        "qwork_tensor_count": 72,
        "aichat_fyi_tensor_count": aichat_count,
        "aichat_fyi_tables_sha256": aichat_sha,
        "qwork_roundtrip_verified": True,
        "qwork_numeric_bounds": {
            "max_abs_weight": max_abs_w,
            "max_abs_dot_bound": max_abs_dot,
            "fp32_exact_integer_ceiling": 1 << 24,
            "int32_signed_ceiling": (1 << 31) - 1,
            "fp32_exact_matvec_safe": max_abs_dot <= (1 << 24),
            "int32_exact_matvec_safe": max_abs_dot < (1 << 31),
        },
        "tensor_names": [t[0] for t in tensors],
        "metadata": meta_out,
    }
    print(
        f"BUILT_CIRCUITS_SHARD: {out_path.name} | bytes={receipt['shard_bytes']:,} "
        f"| tensors={receipt['tensor_count']} (72 qwork + 164 sha256 + {aichat_count} aichat_fyi) "
        f"| max_|w|={max_abs_w} | max_|dot|={max_abs_dot:,} | sha256={shard_sha}"
    )
    return receipt


def main(argv: list[str] | None = None) -> int:
    here = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--plan-gguf",
        type=Path,
        default=Path(os.environ["QWENCOIN_PLAN_GGUF"]) if "QWENCOIN_PLAN_GGUF" in os.environ else None,
        help="Path to canonical sha256-plan.gguf (or set QWENCOIN_PLAN_GGUF)",
    )
    parser.add_argument(
        "--qwork-bin",
        type=Path,
        default=Path(os.environ["QWENCOIN_QWORK_BIN"]) if "QWENCOIN_QWORK_BIN" in os.environ else None,
        help="Path to canonical qwork.bin (or set QWENCOIN_QWORK_BIN)",
    )
    parser.add_argument(
        "--aichat-tables",
        type=Path,
        default=Path(os.environ["QWENCOIN_AICHAT_TABLES"]) if "QWENCOIN_AICHAT_TABLES" in os.environ else None,
        help="Optional path to aichat-fyi-baked-tables.safetensors (16 deterministic qwencoin.aichat_fyi.* tensors)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=here / "artifacts" / "model-qwencoin-circuits.safetensors",
        help="Output safetensors path",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Optional receipt JSON output path (defaults to <out-dir>/circuits-shard-receipt.json)",
    )
    args = parser.parse_args(argv)
    if args.plan_gguf is None or args.qwork_bin is None:
        parser.error("Provide --plan-gguf and --qwork-bin (or set QWENCOIN_PLAN_GGUF and QWENCOIN_QWORK_BIN)")

    rec = build_shard(args.plan_gguf, args.qwork_bin, args.out, aichat_tables=args.aichat_tables)
    receipt_path = args.receipt if args.receipt is not None else (args.out.parent / "circuits-shard-receipt.json")
    receipt_path.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
