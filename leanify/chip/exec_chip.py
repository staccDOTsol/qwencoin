"""Leanify/1 chip executor: execute Lean 4 LKB spans on the compiled RV32 chip weights.

Mirrors `hashformer.executor.sha256` for `Node.t_leanify` on ANY Hugging Face model:
  1. Loads `model-leanify-circuits.safetensors` (`leanify.chip.*` Qwen3.5 layers + embedded
     `leanify.fw.elf` kernel firmware).
  2. Writes the span's LKB bytes into the 128 KB DROM state (`0x20000`) using the kernel's
     dynamic DROM framing (or runs a static firmware ELF directly).
  3. Executes via:
       - `backend="ref"`    : exact RV32 chip reference machine (`chipformer.rv.ref.Machine`),
                              optionally cross-checking the first N tokens against the actual
                              stock `Qwen3_5ForCausalLM` loaded from the shard (`verify_prefix_tokens`).
       - `backend="fastir"` : exact `leanify.chip.fastir.evaluate(..., check=True)` replay of the trace.
       - `backend="hf"`     : direct greedy decoding on stock `Qwen3_5ForCausalLM` loaded from
                              `model-leanify-circuits.safetensors` (`core.snapshot` -> `rv.hf.inject`).
  4. Returns exact verdict lines, parsed verdicts, summary line, exit code, and trace stats.

CLI:
    python -m leanify.chip.exec_chip --shard ~/leanify-work/bake/model-leanify-circuits.safetensors \\
        --lkb ~/leanify-work/t1/t1.lkb --verify-prefix 12
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import struct
import time
from pathlib import Path
from typing import Any

from leanify import chip
from leanify.chip.shard import (
    CHIP_PREFIX,
    FW_PREFIX,
    extract_firmware_elf,
    read_safetensors_header,
    sha256_bytes,
    validate_leanify_shard,
)

DROM_MAGIC = 0x4D444B4C  # 'LKDM' little-endian (extended dynamic DROM header)
DROM_MODES: dict[str, int] = {
    "check": 0,
    "canonical": 1,
    "search": 2,
    "tactic": 3,
    "elab": 4,
    "select": 5,
    "env_check": 6,
}

_VERDICT_LINE_RE = re.compile(
    r"^(?:(\d+)\s+(\S+)\s+)?(derived\[[^\]]*\]|admitted\[[^\]]*\]|reject\([^)]*\)|selected\[[^\]]*\]|search_exhausted)(.*)$"
)
_SUMMARY_RE = re.compile(r"^decls=\d+\s+derived=\d+\s+admitted=\d+\s+rejected=\d+")

_MODEL_CACHE: dict[tuple[str, str], tuple[Any, Any, Any, dict[str, Any]]] = {}


def encode_dynamic_drom(
    lkb_bytes: bytes,
    *,
    mode: str = "check",
    flags: int = 0,
    fuel: int = 0,
    aux: bytes = b"",
) -> bytes:
    """Encode an LKB span into the 128 KB DROM framing expected by `lk_dyn.elf` (`-DLK_DROM_DYNAMIC`)."""
    S, _, _, _, _ = chip.modules()
    if len(lkb_bytes) % 4 != 0:
        raise ValueError(f"LKB length must be a multiple of 4 bytes, got {len(lkb_bytes)}")
    if mode not in DROM_MODES:
        raise ValueError(f"Unsupported Leanify kernel mode {mode!r}; expected one of {sorted(DROM_MODES)}")
    n_words = len(lkb_bytes) // 4
    if mode == "check" and flags == 0 and fuel == 0 and not aux:
        drom = struct.pack("<I", n_words) + lkb_bytes
    else:
        drom = (
            struct.pack("<6I", DROM_MAGIC, DROM_MODES[mode], int(flags), int(fuel), n_words, len(aux))
            + lkb_bytes
            + aux
        )
    max_bytes = 4 * S.DROM_WORDS
    if len(drom) > max_bytes:
        raise ValueError(f"Encoded DROM span ({len(drom)} B) exceeds 128 KB chip DROM capacity ({max_bytes} B)")
    return drom


def _elf_segments_from_bytes(elf_bytes: bytes) -> tuple[int, list[tuple[int, bytes]]]:
    if len(elf_bytes) < 0x34 or elf_bytes[:4] != b"\x7fELF" or elf_bytes[4] != 1:
        raise ValueError("Expected RV32 ELF32 firmware bytes")
    entry, phoff = struct.unpack_from("<II", elf_bytes, 0x18)
    phentsize, phnum = struct.unpack_from("<HH", elf_bytes, 0x2A)
    segs: list[tuple[int, bytes]] = []
    for i in range(phnum):
        p_type, off, vaddr, _, filesz, memsz, _, _ = struct.unpack_from("<8I", elf_bytes, phoff + i * phentsize)
        if p_type == 1 and memsz:
            segs.append((vaddr, elf_bytes[off : off + filesz] + bytes(memsz - filesz)))
    return entry, segs


def program_from_elf_bytes(elf_bytes: bytes, *, drom_override: bytes | None = None):
    """Parse RV32 ELF32 bytes into a `chipformer.rv.asm.Program`, optionally overriding DROM."""
    S, _, _, _, _ = chip.modules()
    from chipformer.rv.asm import Program

    entry, segs = _elf_segments_from_bytes(elf_bytes)
    regions = {
        "rom": (S.ROM_BASE, 4 * S.ROM_WORDS),
        "drom": (S.DROM_BASE, 4 * S.DROM_WORDS),
        "ram": (S.RAM_BASE, 4 * S.RAM_WORDS),
    }
    bufs = {k: bytearray() for k in regions}
    for vaddr, blob in segs:
        for k, (base, size) in regions.items():
            if base <= vaddr and vaddr + len(blob) <= base + size:
                b = bufs[k]
                end = vaddr - base + len(blob)
                b += bytes(max(0, end - len(b)))
                b[vaddr - base : end] = blob
                break
        else:
            raise ValueError(f"ELF segment at {vaddr:#x} (+{len(blob)}) outside ROM/DROM/RAM")

    text = bufs["rom"] + bytes(-len(bufs["rom"]) % 4)
    words = [int.from_bytes(text[i : i + 4], "little") for i in range(0, len(text), 4)]
    rodata = bytes(drom_override) if drom_override is not None else bytes(bufs["drom"])
    return Program(words, bytes(bufs["ram"]), {"_start": entry}, data_base=S.RAM_BASE, rodata=rodata)


def load_chip_model(
    shard_path: Path | str,
    *,
    device: str = "cpu",
    use_cache: bool = True,
):
    """Load stock `Qwen3_5ForCausalLM` + IR circuit directly from `model-leanify-circuits.safetensors`."""
    import torch
    from safetensors.torch import safe_open
    from transformers import GenerationConfig, Qwen3_5ForCausalLM, Qwen3_5TextConfig

    shard_p = Path(shard_path).resolve()
    cache_key = (str(shard_p), str(device))
    if use_cache and cache_key in _MODEL_CACHE:
        return _MODEL_CACHE[cache_key]

    S, core, _, _, _ = chip.modules()
    from chipformer.q35.emit import allocate
    from chipformer.q35.tiny import pick_layout

    header, _ = read_safetensors_header(shard_p)
    meta = header.get("__metadata__", {})
    tc = json.loads(meta["leanify.qwen35_config_json"])
    cstats = json.loads(meta["leanify.circuit_stats_json"])
    n_chip = int(cstats["layers"])

    c = core.build()
    if cstats.get("slot_shared", True):
        alloc = allocate(c, None, set(c.keep), c.target.intermediate)
        lay = pick_layout(alloc.n_slots + 1)
        lay.slots = alloc.slots
    else:
        lay = pick_layout(len(c.dims))
    if lay.hidden != int(tc["hidden_size"]):
        raise ValueError(f"Shard hidden_size {tc['hidden_size']} != rebuilt circuit layout {lay.hidden}")

    sd: dict[str, torch.Tensor] = {}
    with safe_open(str(shard_p), framework="pt", device="cpu") as fh:
        for key in fh.keys():
            if key.startswith(CHIP_PREFIX):
                sd["model." + key[len(CHIP_PREFIX) :]] = fh.get_tensor(key)

    with torch.device("meta"):
        model = Qwen3_5ForCausalLM(Qwen3_5TextConfig(**tc))
    model = model.to_empty(device="cpu").to(torch.bfloat16)
    for p in model.parameters():
        p.data.zero_()
    missing, unexpected = model.load_state_dict(sd, strict=False)
    if unexpected:
        raise ValueError(f"Unexpected weights in Leanify shard: {unexpected[:5]}")
    bad_missing = [k for k in missing if not (k.startswith(f"model.layers.{n_chip}.") or k == "lm_head.weight")]
    if bad_missing:
        raise ValueError(f"Missing required chip weights in Leanify shard: {bad_missing[:5]}")
    model.tie_weights()
    model.generation_config = GenerationConfig(
        eos_token_id=S.tok("HALT"),
        pad_token_id=S.VOCAB,
        do_sample=False,
    )
    model = model.to(device).eval()
    model.layout = lay

    res = (model, c, lay, meta)
    if use_cache:
        _MODEL_CACHE[cache_key] = res
    return res


def verify_hf_prefix(
    model: Any,
    c: Any,
    machine_initial: Any,
    ref_tokens: list[int],
    n_tokens: int = 16,
) -> dict[str, Any]:
    """Snapshot `machine_initial` into stock `Qwen3_5ForCausalLM` via `rv.hf.inject` and check N greedy tokens."""
    import torch

    S, core, _, _, _ = chip.modules()
    from chipformer.rv import hf

    dev = next(model.parameters()).device
    core.snapshot(c, machine_initial)
    check_len = min(int(n_tokens), max(0, len(ref_tokens) - 1))
    with torch.no_grad():
        out = model(input_ids=torch.tensor([[S.VOCAB]], device=dev), use_cache=True)
        cache = out.past_key_values
        hf.inject(c, cache)
        tok = S.tok("GO")
        got = [tok]
        for _ in range(check_len):
            o = model(input_ids=torch.tensor([[tok]], device=dev), past_key_values=cache, use_cache=True)
            tok = int(o.logits[0, -1].argmax())
            got.append(tok)

    want = ref_tokens[: len(got)]
    wrong = sum(1 for a, b in zip(want, got) if a != b)
    return {
        "backend": "Qwen3_5ForCausalLM",
        "tokens_checked": len(got) - 1,
        "wrong": wrong,
        "want_sample": [S.name(x) for x in want[:8]],
        "got_sample": [S.name(x) for x in got[:8]],
    }


def parse_verdict_output(output: str) -> dict[str, Any]:
    """Parse Leanify kernel stdout into verdict lines, structured verdicts, and summary line."""
    lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
    verdicts: list[str] = []
    parsed: list[dict[str, Any]] = []
    summary: str | None = None
    extra_lines: list[str] = []

    for ln in lines:
        if _SUMMARY_RE.match(ln):
            summary = ln
            continue
        m = _VERDICT_LINE_RE.match(ln)
        if m:
            verdicts.append(ln)
            rec_idx = int(m.group(1)) if m.group(1) is not None else None
            decl_name = m.group(2)
            token = m.group(3)
            tail = m.group(4).strip()
            if token.startswith("derived["):
                kind = "derived"
                axioms = [a for a in token[8:-1].split(",") if a]
            elif token.startswith("admitted["):
                kind = "admitted"
                axioms = [a for a in token[9:-1].split(",") if a]
            elif token.startswith("selected["):
                kind = "selected"
                axioms = [a for a in token[9:-1].split(",") if a]
            elif token.startswith("reject("):
                kind = "reject"
                axioms = []
            else:
                kind = "search_exhausted"
                axioms = []
            parsed.append(
                {
                    "record": rec_idx,
                    "name": decl_name,
                    "kind": kind,
                    "token": token,
                    "axioms": axioms,
                    "tail": tail,
                    "line": ln,
                }
            )
        else:
            extra_lines.append(ln)

    return {
        "verdicts": verdicts,
        "parsed": parsed,
        "summary": summary,
        "extra_lines": extra_lines,
    }


def _resolve_firmware_source(
    shard_path: Path | str | None,
    elf_path: Path | str | None,
) -> tuple[bytes, str | None, Path | None]:
    """Return `(elf_bytes, shard_sha256, resolved_shard_path)`."""
    sp = Path(shard_path).resolve() if shard_path else None
    if sp is None and os.environ.get("LEANIFY_SHARD"):
        cand = Path(os.environ["LEANIFY_SHARD"]).expanduser().resolve()
        if cand.is_file():
            sp = cand

    ep = Path(elf_path).resolve() if elf_path else None
    if ep is None and sp is None and os.environ.get("LEANIFY_FIRMWARE_ELF"):
        cand = Path(os.environ["LEANIFY_FIRMWARE_ELF"]).expanduser().resolve()
        if cand.is_file():
            ep = cand

    if ep is not None:
        if not ep.is_file():
            raise FileNotFoundError(f"Firmware ELF not found: {ep}")
        return ep.read_bytes(), None, sp

    if sp is not None:
        if not sp.is_file():
            raise FileNotFoundError(f"Leanify shard not found: {sp}")
        elf_bytes = extract_firmware_elf(sp)
        header, _ = read_safetensors_header(sp)
        meta = header.get("__metadata__", {})
        # Fast metadata check (full file hash computed only when explicitly requested)
        return elf_bytes, meta.get("leanify.fw.elf_sha256"), sp

    raise FileNotFoundError(
        "Provide shard_path (model-leanify-circuits.safetensors) or elf_path (lk_dyn.elf / t1.elf), "
        "or set LEANIFY_SHARD / LEANIFY_FIRMWARE_ELF."
    )


def exec_lkb(
    lkb_bytes: bytes | None = None,
    *,
    shard_path: Path | str | None = None,
    elf_path: Path | str | None = None,
    mode: str = "check",
    flags: int = 0,
    fuel: int = 0,
    aux: bytes = b"",
    backend: str = "ref",
    verify_prefix_tokens: int = 0,
    max_records: int = 20_000_000,
    max_hf_tokens: int = 4096,
    device: str = "cpu",
) -> dict[str, Any]:
    """Execute an LKB v2 span on the Leanify RV32 chip weights and return verdict lines + trace stats."""
    if backend not in ("ref", "fastir", "hf"):
        raise ValueError(f"Unsupported backend {backend!r}; expected 'ref', 'fastir', or 'hf'")

    t0 = time.time()
    S, core, ref, _, _ = chip.modules()
    elf_bytes, _, resolved_shard = _resolve_firmware_source(shard_path, elf_path)
    fw_sha256 = sha256_bytes(elf_bytes)

    base_prog = program_from_elf_bytes(elf_bytes)
    is_dynamic = len(base_prog.rodata) == 0

    if lkb_bytes is not None:
        if is_dynamic:
            drom = encode_dynamic_drom(lkb_bytes, mode=mode, flags=flags, fuel=fuel, aux=aux)
            prog = program_from_elf_bytes(elf_bytes, drom_override=drom)
        else:
            if mode != "check" or flags != 0 or fuel != 0 or aux:
                raise ValueError(
                    "Firmware ELF has static DROM (non-dynamic); rebuild with -DLK_DROM_DYNAMIC (lk_dyn.elf) "
                    "to run dynamic modes/flags/fuel."
                )
            if lkb_bytes not in base_prog.rodata:
                raise ValueError(
                    "Firmware ELF has static DROM containing a different LKB; use dynamic lk_dyn.elf "
                    "to inject arbitrary LKB spans."
                )
            prog = base_prog
    else:
        if is_dynamic:
            raise ValueError("lkb_bytes is required when executing dynamic DROM firmware (lk_dyn.elf)")
        prog = base_prog

    prefix_verified: dict[str, Any] | None = None
    fastir_wrong: int | None = None

    if backend == "hf":
        if resolved_shard is None:
            raise ValueError("backend='hf' requires shard_path (model-leanify-circuits.safetensors)")
        from chipformer.rv import firmware as rv_fw

        model, c, _, _ = load_chip_model(resolved_shard, device=device)
        m0 = ref.Machine.from_program(prog)
        gen_toks = rv_fw.run(model, c, m0, max_new=max_hf_tokens)
        output = rv_fw.output_text(gen_toks)
        halted = bool(gen_toks and gen_toks[-1] == S.tok("HALT"))
        exit_code = 0 if halted else -1
        fault = None if halted else "max_hf_tokens_reached"
        instructions = sum(1 for t in gen_toks if t < S.VOCAB and S.is_final(t))
        n_tokens = len(gen_toks) + 1  # +GO
    else:
        m = ref.Machine.from_program(prog)
        collect_tokens = (backend == "fastir") or (verify_prefix_tokens > 0)
        toks: list[int] = [S.tok("GO")] if collect_tokens else []
        n_tokens = 1
        while not m.halted and m.steps < max_records:
            rec = m.record()
            n_tokens += len(rec)
            if collect_tokens:
                if backend == "fastir" or len(toks) < verify_prefix_tokens + 4:
                    toks.extend(rec)

        output = bytes(m.out).decode("latin-1")
        exit_code = int(m.exit_code) if m.exit_code is not None else -1
        fault = m.fault
        instructions = int(m.steps)

        if backend == "fastir":
            from leanify.chip import fastir

            c = core.build()
            m0 = ref.Machine.from_program(prog)
            core.snapshot(c, m0)
            carry: dict[str, Any] = {}
            wrong = 0
            sub = 8192
            for lo in range(0, len(toks) - 1, sub):
                piece = toks[lo : lo + sub]
                mat = fastir.evaluate(c, piece, check=True, carry=carry)
                pred = core.predictions(c, mat)
                for i, p in enumerate(pred):
                    j = lo + i + 1
                    if j < len(toks) and p != toks[j]:
                        wrong += 1
            fastir_wrong = wrong
            if wrong != 0:
                raise RuntimeError(f"fastir chip verification failed: {wrong} wrong predictions")

        if verify_prefix_tokens > 0:
            if resolved_shard is None:
                raise ValueError("verify_prefix_tokens > 0 requires shard_path")
            model, c, _, _ = load_chip_model(resolved_shard, device=device)
            m0 = ref.Machine.from_program(prog)
            prefix_verified = verify_hf_prefix(model, c, m0, toks, n_tokens=verify_prefix_tokens)
            if prefix_verified["wrong"] != 0:
                raise RuntimeError(f"HF Qwen3_5ForCausalLM prefix mismatch: {prefix_verified}")

    parsed_out = parse_verdict_output(output)
    ok = (exit_code == 0) and (fault is None)
    return {
        "ok": ok,
        "exit_code": exit_code,
        "fault": fault,
        "mode": mode,
        "fuel": int(fuel),
        "flags": int(flags),
        "drom_dynamic": is_dynamic,
        "output": output,
        "verdicts": parsed_out["verdicts"],
        "parsed_verdicts": parsed_out["parsed"],
        "summary": parsed_out["summary"],
        "instructions": instructions,
        "tokens": n_tokens,
        "backend": backend,
        "fastir_wrong": fastir_wrong,
        "prefix_verified": prefix_verified,
        "firmware_sha256": fw_sha256,
        "shard_path": str(resolved_shard) if resolved_shard is not None else None,
        "secs": round(time.time() - t0, 3),
    }


def fragment_to_lkb(fragment: str) -> bytes:
    """Convert either hex-encoded LKB v2 or Lean 4 export 3.1.0 NDJSON text into LKB v2 bytes."""
    s = fragment.strip()
    if not s:
        raise ValueError("Empty Leanify fragment")
    compact = "".join(s.split())
    hex_candidate = compact[2:] if compact.lower().startswith("0x") else compact
    if (
        len(hex_candidate) >= 16
        and len(hex_candidate) % 2 == 0
        and all(ch in "0123456789abcdefABCDEF" for ch in hex_candidate)
    ):
        raw = bytes.fromhex(hex_candidate)
        if raw[:4] == b"LKB1":
            return raw

    from leanify import lkb

    return lkb.fill_meta(lkb.pack(io.StringIO(s)))


def exec_fragment(
    fragment: str,
    *,
    shard_path: Path | str | None = None,
    elf_path: Path | str | None = None,
    mode: str = "check",
    flags: int = 0,
    fuel: int = 0,
    aux: bytes = b"",
    backend: str = "ref",
    verify_prefix_tokens: int = 0,
    max_records: int = 20_000_000,
    device: str = "cpu",
) -> dict[str, Any]:
    """Execute a Lean 4 NDJSON export 3.1.0 or hex-encoded LKB v2 span on the Leanify chip."""
    lkb_bytes = fragment_to_lkb(fragment)
    return exec_lkb(
        lkb_bytes,
        shard_path=shard_path,
        elf_path=elf_path,
        mode=mode,
        flags=flags,
        fuel=fuel,
        aux=aux,
        backend=backend,
        verify_prefix_tokens=verify_prefix_tokens,
        max_records=max_records,
        device=device,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Execute a Lean 4 LKB/NDJSON span on the Leanify RV32 chip shard.")
    ap.add_argument("--shard", type=Path, default=None, help="Path to model-leanify-circuits.safetensors")
    ap.add_argument("--elf", type=Path, default=None, help="Optional direct RV32 firmware ELF path")
    ap.add_argument("--lkb", type=Path, default=None, help="Path to LKB v2 binary file")
    ap.add_argument("--ndjson", type=Path, default=None, help="Path to Lean 4 export 3.1.0 NDJSON file")
    ap.add_argument("--mode", choices=sorted(DROM_MODES), default="check")
    ap.add_argument("--flags", type=int, default=0)
    ap.add_argument("--fuel", type=int, default=0)
    ap.add_argument("--backend", choices=["ref", "fastir", "hf"], default="ref")
    ap.add_argument("--verify-prefix", type=int, default=0, help="Verify first N tokens via stock Qwen3_5ForCausalLM loaded from shard")
    ap.add_argument("--out", type=Path, default=None, help="Optional path to write JSON execution receipt")
    args = ap.parse_args(argv)

    lkb_bytes: bytes | None = None
    if args.lkb is not None:
        lkb_bytes = args.lkb.read_bytes()
    elif args.ndjson is not None:
        lkb_bytes = fragment_to_lkb(args.ndjson.read_text(encoding="utf-8"))

    res = exec_lkb(
        lkb_bytes,
        shard_path=args.shard,
        elf_path=args.elf,
        mode=args.mode,
        flags=args.flags,
        fuel=args.fuel,
        backend=args.backend,
        verify_prefix_tokens=args.verify_prefix,
    )
    text = json.dumps(res, indent=2)
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
