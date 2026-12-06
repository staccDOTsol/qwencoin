"""Compile and validate the Leanify/1 weight-resident side shard (`model-leanify-circuits.safetensors`).

    python -m leanify.chip.shard build --firmware ~/leanify-work/rv/lk_dyn.elf --out-dir ~/leanify-work/bake
    python -m leanify.chip.shard validate ~/leanify-work/bake/model-leanify-circuits.safetensors

The side shard packages:
  1. The 128 KB-RAM RV32IM+Zba chip layers emitted via vendored `q35/emit.py:emit_layers`
     plus `rv/tiny.py` embedding matrix and final RMSNorm, all prefixed `leanify.chip.` (BF16).
     Every circuit weight is an exact coefficient times a power of two (verified by `check_bf16`).
  2. The resident Lean 4 kernel firmware image (`leanify.fw.elf` as U8 bytes and `leanify.fw.rom`
     as U32 little-endian ROM instruction words).
  3. Complete `__metadata__` JSON: memory map, circuit stats (17 layers, 2679 dims, 195 heads,
     42014 FFN units), firmware SHA-256, pins table digest, LKB version (2), pinned Lean 4
     githash (`611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9`), nanoda version (`0.4.17`), and the
     stock `Qwen3_5TextConfig` parameters required to load the chip into `Qwen3_5ForCausalLM`.

Companion files emitted alongside the shard:
  - `leanify-circuits.safetensors.index.json` (strict-loader-safe side index)
  - `leanify-shard-receipt.json` (verifiable build receipt)
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import struct
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
FW_DIR = REPO_ROOT / "leanify" / "fw"
DEFAULT_PINS_HEADER = FW_DIR / "lk_pins.h"

SHARD_FILENAME = "model-leanify-circuits.safetensors"
INDEX_FILENAME = "leanify-circuits.safetensors.index.json"
RECEIPT_FILENAME = "leanify-shard-receipt.json"
CHIP_PREFIX = "leanify.chip."
FW_PREFIX = "leanify.fw."
HEADER_DATA_ALIGNMENT = 64

LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
LEAN_VERSION = "v4.36.0"
NANODA_VERSION = "0.4.17"
LKB_VERSION = 2

_DTYPE_BYTES = {
    "BF16": 2,
    "F16": 2,
    "F32": 4,
    "F64": 8,
    "I8": 1,
    "U8": 1,
    "I16": 2,
    "U16": 2,
    "I32": 4,
    "U32": 4,
    "I64": 8,
    "U64": 8,
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def compute_pins_digests(pins_header: Path | None = None) -> dict[str, Any]:
    """Compute SHA-256 digests of `leanify/fw/lk_pins.h` and its 27 pinned builtin entries."""
    p = pins_header or DEFAULT_PINS_HEADER
    raw = p.read_bytes()
    header_sha256 = sha256_bytes(raw)
    text = raw.decode("utf-8")
    # Parse `{1, {0x..., ...}}` entries from pin_tab[NB]
    entry_re = re.compile(
        r"\{\s*([01])\s*,\s*\{([^}]*)\}\s*\}",
        re.MULTILINE,
    )
    pinned_blobs: list[bytes] = []
    pinned_count = 0
    total_entries = 0
    for m in entry_re.finditer(text):
        total_entries += 1
        on = int(m.group(1))
        if on == 1:
            words = [int(w.strip().rstrip("uU"), 16) for w in m.group(2).split(",") if w.strip()]
            if len(words) != 8:
                raise ValueError(f"Expected 8 u32 words in pin_tab entry {total_entries}, got {len(words)}")
            pinned_blobs.append(struct.pack(">8I", *words))
            pinned_count += 1
    digests_sha256 = sha256_bytes(b"".join(pinned_blobs))
    return {
        "pins_header_file": p.name,
        "pins_table_sha256": header_sha256,
        "pins_digests_sha256": digests_sha256,
        "pinned_builtins_count": pinned_count,
        "total_builtins_count": total_entries,
    }


def read_safetensors_header(path: Path) -> tuple[dict[str, Any], int]:
    """Read the safetensors JSON header and return `(header_dict, data_offset)`."""
    with path.open("rb") as f:
        raw_len = f.read(8)
        if len(raw_len) != 8:
            raise ValueError(f"Truncated safetensors file: {path.name}")
        (hdr_len,) = struct.unpack("<Q", raw_len)
        if not (0 < hdr_len <= 128 << 20):
            raise ValueError(f"Invalid safetensors header length: {hdr_len}")
        hdr_bytes = f.read(hdr_len)
        if len(hdr_bytes) != hdr_len:
            raise ValueError(f"Truncated safetensors header: {path.name}")
    header = json.loads(hdr_bytes.decode("utf-8"))
    return header, 8 + hdr_len


def _tensor_raw_bytes(t: Any, st_dtype: str) -> bytes:
    """Return contiguous little-endian raw bytes for a PyTorch tensor."""
    import torch

    if st_dtype == "BF16":
        return t.detach().to(dtype=torch.bfloat16, device="cpu").contiguous().view(torch.uint8).numpy().tobytes()
    if st_dtype == "F32":
        return t.detach().to(dtype=torch.float32, device="cpu").contiguous().numpy().tobytes()
    raise ValueError(f"Unsupported torch tensor dtype {st_dtype}")


def build_leanify_index(receipt: dict[str, Any]) -> dict[str, Any]:
    """Build standard HF safetensors index JSON for `model-leanify-circuits.safetensors`."""
    shard_name = str(receipt.get("shard_filename", SHARD_FILENAME))
    fw = receipt.get("firmware") or {}
    return {
        "metadata": {
            "total_size": int(receipt["tensor_bytes"]),
            "shard_bytes": int(receipt["shard_bytes"]),
            "shard_sha256": str(receipt["shard_sha256"]),
            "chip_tensors": int(receipt["chip_tensor_count"]),
            "fw_tensors": int(receipt["fw_tensor_count"]),
            "firmware_filename": fw.get("filename"),
            "firmware_sha256": fw.get("elf_sha256"),
            "firmware_rom_sha256": fw.get("rom_sha256"),
            "firmware_drom_dynamic": bool(fw.get("drom_dynamic", False)),
            "pins_table_sha256": receipt.get("pins_table_sha256"),
            "pins_digests_sha256": receipt.get("pins_digests_sha256"),
            "lkb_version": int(receipt.get("lkb_version", LKB_VERSION)),
            "lean_githash": str(receipt.get("lean_githash", LEAN_GITHASH)),
            "nanoda_version": str(receipt.get("nanoda_version", NANODA_VERSION)),
            "circuit_stats": receipt.get("circuit_stats"),
            "memory_map": receipt.get("memory_map"),
        },
        "weight_map": {name: shard_name for name in receipt["tensor_names"]},
    }


def build_leanify_shard(
    firmware_elf: Path,
    out_dir: Path,
    *,
    shard_name: str = SHARD_FILENAME,
    slot_share: bool = True,
    drom_dynamic: bool | None = None,
    pins_header: Path | None = None,
) -> dict[str, Any]:
    """Compile the 128 KB-RAM RV32 Leanify chip + kernel firmware ELF into a safetensors shard."""
    import torch

    from leanify import chip

    t0 = time.time()
    firmware_elf = Path(firmware_elf).resolve()
    if not firmware_elf.is_file():
        raise FileNotFoundError(f"Kernel firmware ELF not found: {firmware_elf}")
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    shard_path = out_dir / shard_name

    # 1. Build 128 KB-RAM RV32 circuit via vendored chipformer
    S, core, ref, elf, ir = chip.modules()
    from chipformer.q35.emit import allocate, check_bf16, emit_layers
    from chipformer.q35.tiny import BASE, CODE_GAIN, pick_layout
    from chipformer.rv.tiny import embedding_matrix

    c = core.build()
    keep = set(c.keep)
    alloc = None
    if slot_share:
        alloc = allocate(c, None, keep, c.target.intermediate)
        lay = pick_layout(alloc.n_slots + 1)
        lay.slots = alloc.slots
    else:
        lay = pick_layout(len(c.dims))

    n_chip = c.n_layers()
    n_vocab = -(-(S.VOCAB + 1) // 64) * 64
    tc: dict[str, Any] = dict(
        BASE,
        hidden_size=lay.hidden,
        vocab_size=n_vocab,
        num_hidden_layers=n_chip + 1,
        layer_types=["linear_attention"] * n_chip + ["full_attention"],
        linear_num_key_heads=c.target.key_heads,
        linear_num_value_heads=c.target.value_heads,
        intermediate_size=c.target.intermediate,
        eos_token_id=S.tok("HALT"),
        pad_token_id=S.VOCAB,
        bos_token_id=S.VOCAB,
    )

    # 2. Emit chip layers + embedding + final norm (prefixed leanify.chip.)
    sd_chip = emit_layers(c, lay, tc, 0, CHIP_PREFIX, alloc, keep)
    sd_chip[CHIP_PREFIX + "embed_tokens.weight"] = embedding_matrix(c, lay, n_vocab)
    norm = torch.full((lay.hidden,), -1.0, dtype=torch.float32)
    for d in c.keep:
        norm[lay.dim(d)] = CODE_GAIN
    check_bf16("final norm", norm)
    sd_chip[CHIP_PREFIX + "norm.weight"] = norm

    # 3. Parse kernel firmware ELF & ROM words
    elf_bytes = firmware_elf.read_bytes()
    elf_sha256 = sha256_bytes(elf_bytes)
    prog = elf.program(firmware_elf)
    rom_words = list(prog.text)
    rom_bytes = struct.pack(f"<{len(rom_words)}I", *rom_words)
    rom_sha256 = sha256_bytes(rom_bytes)
    entry_pc = int(prog.entry)
    if drom_dynamic is None:
        # Heuristic: dynamic DROM firmware either has "dyn" in its filename or empty static DROM
        drom_dynamic = ("dyn" in firmware_elf.stem.lower()) or (len(prog.rodata) == 0)

    # 4. Collect metadata (memory map, circuit stats, pins, firmware, versions)
    pins_info = compute_pins_digests(pins_header)
    raw_stats = dict(c.stats())
    circuit_stats: dict[str, Any] = {
        **raw_stats,
        "ram_kb": 4 * S.RAM_WORDS // 1024,
        "hidden_size": lay.hidden,
        "ballast_dims": lay.m,
        "log2_ballast": lay.log2_ballast,
        "slot_shared": bool(slot_share),
        "n_slots": alloc.n_slots if alloc is not None else len(c.dims) - 1,
        "vocab_size": S.VOCAB,
        "n_vocab": n_vocab,
        "pad_token_id": S.VOCAB,
        "eos_token_id": S.tok("HALT"),
        "go_token_id": S.tok("GO"),
        "dtype": "BF16",
    }
    memory_map: dict[str, Any] = {
        "arch": "RV32IM+Zba",
        "ram_base": S.RAM_BASE,
        "ram_words": S.RAM_WORDS,
        "ram_bytes": 4 * S.RAM_WORDS,
        "data_base": S.DATA_BASE,
        "sp_init": S.SP_INIT,
        "stack_bytes": 0x4000,
        "drom_base": S.DROM_BASE,
        "drom_words": S.DROM_WORDS,
        "drom_bytes": 4 * S.DROM_WORDS,
        "rom_base": S.ROM_BASE,
        "rom_words": S.ROM_WORDS,
        "rom_bytes": 4 * S.ROM_WORDS,
    }
    firmware_info: dict[str, Any] = {
        "filename": firmware_elf.name,
        "elf_bytes": len(elf_bytes),
        "elf_sha256": elf_sha256,
        "rom_words": len(rom_words),
        "rom_bytes": len(rom_bytes),
        "rom_sha256": rom_sha256,
        "ram_init_bytes": len(prog.data),
        "static_drom_bytes": len(prog.rodata),
        "entry_pc": entry_pc,
        "entry_pc_hex": f"{entry_pc:#010x}",
        "drom_dynamic": bool(drom_dynamic),
    }

    unified_meta: dict[str, Any] = {
        "schema_version": "1.0",
        "machine": "RV32IM+Zba",
        "memory_map": memory_map,
        "circuit_stats": circuit_stats,
        "firmware": firmware_info,
        "pins": pins_info,
        "lkb_version": LKB_VERSION,
        "lean_version": LEAN_VERSION,
        "lean_githash": LEAN_GITHASH,
        "nanoda_version": NANODA_VERSION,
        "qwen35_config": tc,
    }

    meta_strings: dict[str, str] = {
        "format": "pt",
        "leanify.schema_version": "1.0",
        "leanify.circuit_version": "1",
        "leanify.chip_prefix": CHIP_PREFIX,
        "leanify.fw_prefix": FW_PREFIX,
        "leanify.layout": "rv32im_zba_128kb_alloc" if slot_share else "rv32im_zba_128kb_full",
        "leanify.lkb_version": str(LKB_VERSION),
        "leanify.lean_version": LEAN_VERSION,
        "leanify.lean_githash": LEAN_GITHASH,
        "leanify.nanoda_version": NANODA_VERSION,
        "leanify.pins_table_sha256": pins_info["pins_table_sha256"],
        "leanify.pins_digests_sha256": pins_info["pins_digests_sha256"],
        "leanify.fw.filename": firmware_info["filename"],
        "leanify.fw.elf_sha256": elf_sha256,
        "leanify.fw.elf_bytes": str(len(elf_bytes)),
        "leanify.fw.rom_sha256": rom_sha256,
        "leanify.fw.rom_words": str(len(rom_words)),
        "leanify.fw.entry_pc": firmware_info["entry_pc_hex"],
        "leanify.fw.drom_dynamic": "true" if drom_dynamic else "false",
        "leanify.memory_map_json": json.dumps(memory_map, separators=(",", ":")),
        "leanify.circuit_stats_json": json.dumps(circuit_stats, separators=(",", ":")),
        "leanify.qwen35_config_json": json.dumps(tc, separators=(",", ":")),
        "leanify.meta_json": json.dumps(unified_meta, separators=(",", ":")),
    }

    # 5. Order tensors for natural alignment (BF16 chip weights, then U32 ROM, then U8 ELF)
    #    Note: all BF16 tensors have even element counts (hidden=1280/2816, nv=32, HD=128),
    #    and 4-byte aligned U32 ROM follows naturally; pad nothing between tensors so offsets are contiguous.
    chip_names = sorted(sd_chip.keys())
    header: dict[str, Any] = {"__metadata__": meta_strings}
    ordered_specs: list[tuple[str, str, list[int], int]] = []
    cursor = 0
    for name in chip_names:
        t = sd_chip[name]
        shape = [int(d) for d in t.shape]
        nbytes = int(t.numel()) * 2  # BF16
        header[name] = {"dtype": "BF16", "shape": shape, "data_offsets": [cursor, cursor + nbytes]}
        ordered_specs.append((name, "BF16", shape, nbytes))
        cursor += nbytes

    # Ensure U32 ROM tensor starts on a 4-byte boundary (always true since every BF16 tensor has even numel)
    if cursor % 4 != 0:
        raise ValueError(f"Expected 4-byte aligned cursor before leanify.fw.rom, got {cursor}")
    rom_name = FW_PREFIX + "rom"
    header[rom_name] = {"dtype": "U32", "shape": [len(rom_words)], "data_offsets": [cursor, cursor + len(rom_bytes)]}
    ordered_specs.append((rom_name, "U32", [len(rom_words)], len(rom_bytes)))
    cursor += len(rom_bytes)

    elf_name = FW_PREFIX + "elf"
    header[elf_name] = {"dtype": "U8", "shape": [len(elf_bytes)], "data_offsets": [cursor, cursor + len(elf_bytes)]}
    ordered_specs.append((elf_name, "U8", [len(elf_bytes)], len(elf_bytes)))
    cursor += len(elf_bytes)

    header_bytes = json.dumps(header, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    pad = (-(8 + len(header_bytes))) % HEADER_DATA_ALIGNMENT
    if pad:
        header_bytes += b" " * pad

    # 6. Stream tensors directly to disk while computing shard SHA-256 (low peak memory)
    hasher = hashlib.sha256()
    len_prefix = struct.pack("<Q", len(header_bytes))
    with shard_path.open("wb") as out_f:
        out_f.write(len_prefix)
        out_f.write(header_bytes)
        hasher.update(len_prefix)
        hasher.update(header_bytes)
        for name in chip_names:
            raw = _tensor_raw_bytes(sd_chip.pop(name), "BF16")
            out_f.write(raw)
            hasher.update(raw)
        out_f.write(rom_bytes)
        hasher.update(rom_bytes)
        out_f.write(elf_bytes)
        hasher.update(elf_bytes)

    shard_sha256 = hasher.hexdigest()
    del sd_chip

    # 7. Validate written shard and emit index + receipt
    receipt = validate_leanify_shard(shard_path, expected_sha256=shard_sha256)
    receipt["build_secs"] = round(time.time() - t0, 2)
    receipt["generated_utc"] = datetime.now(timezone.utc).isoformat()

    index_obj = build_leanify_index(receipt)
    (out_dir / INDEX_FILENAME).write_text(
        json.dumps(index_obj, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    (out_dir / RECEIPT_FILENAME).write_text(
        json.dumps(receipt, indent=2) + "\n", encoding="utf-8", newline="\n"
    )
    return receipt


def validate_leanify_shard(
    shard_path: Path,
    *,
    expected_sha256: str | None = None,
) -> dict[str, Any]:
    """Validate `model-leanify-circuits.safetensors` structure, alignment, firmware digests, and metadata (stdlib only)."""
    shard_path = Path(shard_path)
    if not shard_path.is_file():
        raise FileNotFoundError(f"Leanify shard not found: {shard_path}")

    file_size = shard_path.stat().st_size
    header, data_offset = read_safetensors_header(shard_path)
    header_bytes_len = data_offset - 8
    meta = dict(header.get("__metadata__", {}))
    tensors = {k: v for k, v in header.items() if k != "__metadata__"}

    if data_offset % HEADER_DATA_ALIGNMENT != 0:
        raise ValueError(f"Shard data_offset {data_offset} is not {HEADER_DATA_ALIGNMENT}-byte aligned")

    chip_names = [k for k in tensors if k.startswith(CHIP_PREFIX)]
    fw_names = [k for k in tensors if k.startswith(FW_PREFIX)]
    other_names = [k for k in tensors if not k.startswith((CHIP_PREFIX, FW_PREFIX))]
    if other_names:
        raise ValueError(f"Unexpected tensor namespace in Leanify shard: {other_names[:5]}")
    if not chip_names:
        raise ValueError("Leanify shard contains no leanify.chip.* tensors")
    if (FW_PREFIX + "elf") not in tensors or (FW_PREFIX + "rom") not in tensors:
        raise ValueError("Leanify shard missing leanify.fw.elf or leanify.fw.rom")

    # Required metadata keys
    for req_key in (
        "leanify.lkb_version",
        "leanify.lean_githash",
        "leanify.nanoda_version",
        "leanify.pins_table_sha256",
        "leanify.fw.elf_sha256",
        "leanify.fw.rom_sha256",
        "leanify.memory_map_json",
        "leanify.circuit_stats_json",
        "leanify.qwen35_config_json",
    ):
        if req_key not in meta:
            raise ValueError(f"Missing required metadata key in Leanify shard: {req_key}")

    # Check contiguous offsets and exact byte counts per shape/dtype
    ordered = sorted(tensors.items(), key=lambda kv: int(kv[1]["data_offsets"][0]))
    cursor = 0
    for name, info in ordered:
        start, end = int(info["data_offsets"][0]), int(info["data_offsets"][1])
        dt = str(info["dtype"])
        if dt not in _DTYPE_BYTES:
            raise ValueError(f"Unsupported dtype {dt} for {name}")
        numel = 1
        for d in info["shape"]:
            numel *= int(d)
        expected_len = numel * _DTYPE_BYTES[dt]
        if start != cursor or (end - start) != expected_len:
            raise ValueError(
                f"Offset/size mismatch for {name}: [{start}, {end}] vs cursor={cursor}, expected_len={expected_len}"
            )
        if dt == "U32" and (data_offset + start) % 4 != 0:
            raise ValueError(f"U32 tensor {name} is not 4-byte aligned")
        if dt == "BF16" and (data_offset + start) % 2 != 0:
            raise ValueError(f"BF16 tensor {name} is not 2-byte aligned")
        cursor = end

    if data_offset + cursor != file_size:
        raise ValueError(f"Shard file size mismatch: {data_offset + cursor} != {file_size}")

    # Verify embedded firmware ELF and ROM SHA-256 digests against __metadata__
    with shard_path.open("rb") as f:
        elf_info = tensors[FW_PREFIX + "elf"]
        e0, e1 = int(elf_info["data_offsets"][0]), int(elf_info["data_offsets"][1])
        f.seek(data_offset + e0)
        elf_raw = f.read(e1 - e0)
        got_elf_sha = sha256_bytes(elf_raw)
        if got_elf_sha != meta["leanify.fw.elf_sha256"]:
            raise ValueError(f"Embedded ELF SHA-256 mismatch: {got_elf_sha} != {meta['leanify.fw.elf_sha256']}")
        if elf_raw[:4] != b"\x7fELF":
            raise ValueError("Embedded leanify.fw.elf does not start with ELF magic")

        rom_info = tensors[FW_PREFIX + "rom"]
        r0, r1 = int(rom_info["data_offsets"][0]), int(rom_info["data_offsets"][1])
        f.seek(data_offset + r0)
        rom_raw = f.read(r1 - r0)
        got_rom_sha = sha256_bytes(rom_raw)
        if got_rom_sha != meta["leanify.fw.rom_sha256"]:
            raise ValueError(f"Embedded ROM SHA-256 mismatch: {got_rom_sha} != {meta['leanify.fw.rom_sha256']}")

    shard_sha = sha256_file(shard_path)
    if expected_sha256 is not None and shard_sha != expected_sha256:
        raise ValueError(f"Leanify shard SHA-256 mismatch: {shard_sha} != {expected_sha256}")

    memory_map = json.loads(meta["leanify.memory_map_json"])
    circuit_stats = json.loads(meta["leanify.circuit_stats_json"])
    qwen35_config = json.loads(meta["leanify.qwen35_config_json"])
    unified = json.loads(meta["leanify.meta_json"]) if "leanify.meta_json" in meta else {}
    firmware_info = unified.get("firmware") or {
        "filename": meta.get("leanify.fw.filename", "unknown.elf"),
        "elf_bytes": len(elf_raw),
        "elf_sha256": got_elf_sha,
        "rom_words": int(meta.get("leanify.fw.rom_words", len(rom_raw) // 4)),
        "rom_bytes": len(rom_raw),
        "rom_sha256": got_rom_sha,
        "entry_pc_hex": meta.get("leanify.fw.entry_pc", "0x00040000"),
        "drom_dynamic": meta.get("leanify.fw.drom_dynamic") == "true",
    }

    tensor_names = [k for k in header.keys() if k != "__metadata__"]
    return {
        "schema_version": "1.0",
        "shard_filename": shard_path.name,
        "shard_bytes": file_size,
        "shard_sha256": shard_sha,
        "header_bytes": header_bytes_len,
        "data_offset": data_offset,
        "data_alignment_bytes": HEADER_DATA_ALIGNMENT,
        "tensor_bytes": cursor,
        "tensor_count": len(tensor_names),
        "chip_tensor_count": len(chip_names),
        "fw_tensor_count": len(fw_names),
        "layout": meta.get("leanify.layout", "rv32im_zba_128kb_alloc"),
        "lkb_version": int(meta["leanify.lkb_version"]),
        "lean_version": meta.get("leanify.lean_version", LEAN_VERSION),
        "lean_githash": meta["leanify.lean_githash"],
        "nanoda_version": meta["leanify.nanoda_version"],
        "pins_table_sha256": meta["leanify.pins_table_sha256"],
        "pins_digests_sha256": meta.get("leanify.pins_digests_sha256"),
        "firmware": firmware_info,
        "firmware_verified": True,
        "memory_map": memory_map,
        "circuit_stats": circuit_stats,
        "qwen35_config": qwen35_config,
        "tensor_names": tensor_names,
        "metadata": meta,
    }


def extract_firmware_elf(shard_path: Path) -> bytes:
    """Read the embedded `leanify.fw.elf` bytes directly from `model-leanify-circuits.safetensors`."""
    header, data_offset = read_safetensors_header(shard_path)
    info = header.get(FW_PREFIX + "elf")
    if info is None:
        raise ValueError(f"{shard_path} does not contain {FW_PREFIX}elf")
    s0, s1 = int(info["data_offsets"][0]), int(info["data_offsets"][1])
    with shard_path.open("rb") as f:
        f.seek(data_offset + s0)
        raw = f.read(s1 - s0)
    expected = header.get("__metadata__", {}).get("leanify.fw.elf_sha256")
    if expected and sha256_bytes(raw) != expected:
        raise ValueError(f"Embedded ELF SHA-256 verification failed for {shard_path}")
    return raw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build or validate model-leanify-circuits.safetensors")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_build = sub.add_parser("build", help="Compile 128 KB-RAM RV32 chip + firmware into safetensors shard")
    p_build.add_argument("--firmware", type=Path, required=True, help="RV32 firmware ELF (e.g. lk_dyn.elf or t1.elf)")
    p_build.add_argument("--out-dir", type=Path, required=True, help="Directory to write shard, index, and receipt")
    p_build.add_argument("--shard-name", default=SHARD_FILENAME)
    p_build.add_argument("--no-slot-share", action="store_true", help="Disable residual slot sharing (hidden=2816 instead of 1280)")
    p_build.add_argument("--drom-dynamic", action="store_true", default=None, help="Force metadata drom_dynamic=true")
    p_build.add_argument("--pins-header", type=Path, default=None, help="Path to lk_pins.h (default: leanify/fw/lk_pins.h)")

    p_val = sub.add_parser("validate", help="Validate an existing model-leanify-circuits.safetensors shard")
    p_val.add_argument("shard", type=Path)
    p_val.add_argument("--expected-sha256", default=None)
    p_val.add_argument("--receipt", type=Path, default=None, help="Optional path to write validated receipt JSON")

    args = ap.parse_args(argv)
    if args.cmd == "build":
        rec = build_leanify_shard(
            args.firmware,
            args.out_dir,
            shard_name=args.shard_name,
            slot_share=not args.no_slot_share,
            drom_dynamic=args.drom_dynamic,
            pins_header=args.pins_header,
        )
        print(
            f"BUILT_LEANIFY_SHARD: {rec['shard_filename']} | bytes={rec['shard_bytes']:,} "
            f"| tensors={rec['tensor_count']} (chip={rec['chip_tensor_count']}, fw={rec['fw_tensor_count']}) "
            f"| hidden={rec['circuit_stats']['hidden_size']} | fw={rec['firmware']['filename']} "
            f"| sha256={rec['shard_sha256']}"
        )
        return 0

    rec = validate_leanify_shard(args.shard, expected_sha256=args.expected_sha256)
    if args.receipt is not None:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(
        f"VALIDATED_LEANIFY_SHARD: {rec['shard_filename']} | bytes={rec['shard_bytes']:,} "
        f"| tensors={rec['tensor_count']} | sha256={rec['shard_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
