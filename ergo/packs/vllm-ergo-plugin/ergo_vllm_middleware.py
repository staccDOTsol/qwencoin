#!/usr/bin/env python3
"""Zero-Dependency Transparent Weight-Resident OpenAI Proxy for Amazon Ergo + Qwencoin.

Sits transparently in front of vLLM or SGLang serving `staccs/Ergo-mxfp8-Qwencoin`
(or any Ergo variant: `Ergo-Qwencoin`, `Ergo-bf16-Qwencoin`, `Ergo-dspark-Qwencoin`).

What it does:
  1. Parses Amazon Ergo native control tokens (`<ctrl1>..<ctrl2>` reasoning,
     `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls, `<ctrl100>`) on BOTH
     streaming (`stream: true` SSE) and non-streaming (`stream: false`) responses —
     working seamlessly whether upstream vLLM/SGLang already has `--tool-call-parser ergo`
     enabled or emits raw control tokens in `content`.
  2. Intercepts `sha256` and `qwork_eval` tool calls and executes them STRICTLY
     in-weights from `model-qwencoin-circuits.safetensors` (ZERO `hashlib` imports
     or calls anywhere!).
  3. Injects exact tool responses back into the multi-turn OpenAI chat loop (or
     Ergo native `CodeExecutor<ctrl0>...<ctrl100>` turns on `/v1/completions`) and
     streams / returns the grounded final answer cleanly to the client.
  4. Passes through all external tool calls (e.g., `chain_status`, `wallet_*`,
     `graph_*`, `fun_*`) and auxiliary endpoints (`/v1/models`, etc.) transparently.

Dependencies: Python standard library + NumPy only.
"""
from __future__ import annotations

import argparse
import http.client
import importlib.util
import json
import math
import os
import struct
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import numpy as np

# Ensure sibling module `ergo_tool_parser.py` is importable regardless of cwd
_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from ergo_tool_parser import (  # noqa: E402
    ERGO_ASSISTANT_ANCHOR,
    ERGO_REASONING_END,
    ERGO_REASONING_START,
    ERGO_TURN_END,
    DeltaFunctionCall,
    DeltaToolCall,
    ErgoStreamParser,
    FunctionCall,
    ToolCall,
    default_tool_call_id,
    format_ergo_inline_tool_response,
    format_ergo_tool_response,
    parse_ergo_output,
)

CORE_WEIGHT_TOOLS: frozenset[str] = frozenset(
    {
        "sha256",
        "qwork_eval",
        "double_sha256",
        "merkle_step",
        "block_header_hash",
        "verify_pow",
    }
)
WEIGHT_RESIDENT_TOOLS: frozenset[str] = CORE_WEIGHT_TOOLS

_ST_DTYPE_TO_NP: dict[str, np.dtype[Any]] = {
    "F32": np.dtype("<f4"),
    "I32": np.dtype("<i4"),
    "I16": np.dtype("<i2"),
    "U8": np.dtype("u1"),
}
_M64 = (1 << 64) - 1


# ---------------------------------------------------------------------------
# Shard & Runtime Discovery (100% portable — zero hardcoded user paths)
# ---------------------------------------------------------------------------
def discover_circuits_shard(explicit: str | Path | None = None) -> Path:
    """Locate `model-qwencoin-circuits.safetensors` via CLI arg, env var, or relative walk."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve(strict=True)

    env_path = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_path:
        return Path(env_path).expanduser().resolve(strict=True)

    search_roots = [_THIS_DIR, *_THIS_DIR.parents[:5], Path.cwd()]
    seen: set[Path] = set()
    for root in search_roots:
        if root in seen:
            continue
        seen.add(root)
        for rel in (
            Path("model-qwencoin-circuits.safetensors"),
            Path("artifacts") / "model-qwencoin-circuits.safetensors",
        ):
            cand = root / rel
            if cand.is_file():
                return cand.resolve(strict=True)

    raise FileNotFoundError(
        "Could not locate model-qwencoin-circuits.safetensors. "
        "Pass --shard <path> or set QWENCOIN_CIRCUITS_SHARD."
    )


def _load_external_runtime_class(prefer_fast: bool = False) -> tuple[type[Any] | None, str]:
    """Attempt to import `ErgoQwencoinWeights` (or `FastErgoQwencoinWeights`) from workspace."""
    candidates: list[tuple[Path, str, str]] = []
    search_roots = [_THIS_DIR, *_THIS_DIR.parents[:4], Path.cwd()]
    seen: set[Path] = set()
    for root in search_roots:
        if root in seen:
            continue
        seen.add(root)
        if prefer_fast:
            candidates.append((root / "efficacy" / "fast_qwencoin_runtime.py", "FastErgoQwencoinWeights", "fast_qwencoin_runtime"))
            candidates.append((root / "fast_qwencoin_runtime.py", "FastErgoQwencoinWeights", "fast_qwencoin_runtime"))
        candidates.append((root / "qwencoin_ergo_runtime.py", "ErgoQwencoinWeights", "qwencoin_ergo_runtime"))
        if not prefer_fast:
            candidates.append((root / "efficacy" / "fast_qwencoin_runtime.py", "FastErgoQwencoinWeights", "fast_qwencoin_runtime"))

    for mod_path, cls_name, label in candidates:
        if not mod_path.is_file():
            continue
        try:
            spec = importlib.util.spec_from_file_location(f"_qwencoin_dyn_{label}", mod_path)
            if spec is None or spec.loader is None:
                continue
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            cls = getattr(mod, cls_name, None)
            if cls is not None:
                return cls, f"{label}.{cls_name}"
        except Exception:
            continue
    return None, "standalone"


def _load_aichat_baked_registry(
    shard_path: Path,
    tables_path: str | Path | None = None,
) -> tuple[Any | None, str | None]:
    """Optionally load `WeightBakedAichatRegistry` for Tier-1 `aichat.fyi` baked weight tools."""
    search_roots = [_THIS_DIR, *_THIS_DIR.parents[:4], Path.cwd()]
    seen: set[Path] = set()
    reg_file: Path | None = None
    tables_file: Path | None = Path(tables_path).expanduser().resolve() if tables_path else None

    for root in search_roots:
        if root in seen:
            continue
        seen.add(root)
        if reg_file is None:
            for cand in (root / "aichat-fyi" / "weight_baked_registry.py", root / "weight_baked_registry.py"):
                if cand.is_file():
                    reg_file = cand
                    break
        if tables_file is None:
            for cand in (
                root / "aichat-fyi" / "aichat-fyi-baked-tables.safetensors",
                root / "aichat-fyi-baked-tables.safetensors",
            ):
                if cand.is_file():
                    tables_file = cand
                    break

    if reg_file is None:
        return None, None
    try:
        spec = importlib.util.spec_from_file_location("_qwencoin_dyn_aichat_registry", reg_file)
        if spec is None or spec.loader is None:
            return None, None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cls = getattr(mod, "WeightBakedAichatRegistry", None)
        if cls is None:
            return None, None
        reg = cls(shard_path, tables_shard=tables_file)
        src_label = shard_path.name if getattr(reg, "unified_shard", False) else (tables_file.name if tables_file else "baked")
        return reg, src_label
    except Exception:
        return None, None


def _compact_bits_to_target(bits: int) -> int:
    exp = (bits >> 24) & 0xFF
    mant = bits & 0x007FFFFF
    if bits & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


# ---------------------------------------------------------------------------
# Self-Contained Fallback Weight-Resident Engine (ZERO hashlib, pure NumPy)
# ---------------------------------------------------------------------------
def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & _M64


def _mix64(z: int) -> int:
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return z ^ (z >> 31)


class _StandaloneSafetensorsReader:
    """Minimal zero-dependency safetensors reader with read-only mmap view support."""

    def __init__(self, path: Path) -> None:
        self.path = path.resolve(strict=True)
        self.file_size = self.path.stat().st_size
        if self.file_size < 8:
            raise ValueError(f"Truncated safetensors file: {self.path.name}")
        with self.path.open("rb") as f:
            hdr_len = struct.unpack("<Q", f.read(8))[0]
            if 8 + hdr_len > self.file_size:
                raise ValueError(f"Safetensors header exceeds file size: {hdr_len}")
            self.header: dict[str, Any] = json.loads(f.read(hdr_len).decode("utf-8"))
        self.data_offset = 8 + hdr_len
        self.data_bytes = self.file_size - self.data_offset
        self.metadata: dict[str, str] = self.header.get("__metadata__", {})

    def read(self, name: str) -> np.ndarray:
        info = self.header[name]
        dt = _ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        start, end = info["data_offsets"]
        expected = math.prod(shape) * dt.itemsize
        if start < 0 or end - start != expected or end > self.data_bytes:
            raise ValueError(f"Invalid tensor span for {name}")
        with self.path.open("rb") as f:
            f.seek(self.data_offset + start)
            raw = f.read(expected)
        return np.frombuffer(raw, dtype=dt).reshape(shape).copy()

    def view(self, name: str) -> np.memmap:
        info = self.header[name]
        dt = _ST_DTYPE_TO_NP[info["dtype"]]
        shape = tuple(int(d) for d in info["shape"])
        start, end = info["data_offsets"]
        expected = math.prod(shape) * dt.itemsize
        if start < 0 or end - start != expected or end > self.data_bytes:
            raise ValueError(f"Invalid memmap span for {name}")
        return np.memmap(self.path, dtype=dt, mode="r", offset=self.data_offset + start, shape=shape)


class _StandaloneSparseStage:
    def __init__(self, reader: _StandaloneSafetensorsReader, stage: str) -> None:
        prefix = f"sha256.{stage}"
        self.constants = reader.read(f"{prefix}.constants")
        self.read_idx = reader.read(f"{prefix}.read")
        self.width = int(self.constants.shape[0])
        n_layers = int(reader.metadata[f"{prefix}.layers"])
        self.layers: list[tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray, np.ndarray]] = []
        for i in range(n_layers):
            key = f"{prefix}.layer{i}"
            rp = reader.read(f"{key}.rowptr")
            ix = reader.read(f"{key}.index")
            cf = reader.read(f"{key}.coeff")
            bs = reader.read(f"{key}.bias")
            ds = reader.read(f"{key}.dest")
            pr = np.repeat(np.arange(bs.shape[0], dtype=np.int32), np.diff(rp))
            self.layers.append((ix, pr, cf, bs, ds))

    def run(self, prefix_input: np.ndarray) -> np.ndarray:
        s = self.constants.copy()
        s[: prefix_input.shape[0]] = prefix_input
        for ix, pr, cf, bs, ds in self.layers:
            pred_sum = np.bincount(pr, weights=s[ix] * cf, minlength=bs.shape[0]).astype(np.float32)
            truth = (pred_sum + bs > 0.0).astype(np.float32)
            delta = np.bincount(ds, weights=truth, minlength=self.width).astype(np.float32)
            s = s + delta
        return s[self.read_idx]


class _StandaloneWeightEngine:
    """Self-contained weight-resident SHA-256 + QWork/1 engine (zero external runtime files, zero hashlib)."""

    ENVELOPE_WIDTH = 1081
    MAX_BYTES = 120

    def __init__(self, shard_path: Path) -> None:
        self.reader = _StandaloneSafetensorsReader(shard_path)
        self.iv = self.reader.read("sha256.iv")
        self.pad = _StandaloneSparseStage(self.reader, "pad")
        self.schedule = _StandaloneSparseStage(self.reader, "schedule")
        self.round = _StandaloneSparseStage(self.reader, "round")
        self.feed = _StandaloneSparseStage(self.reader, "feed")
        self._rev = np.array([(i // 32) * 32 + 31 - (i % 32) for i in range(512)], dtype=np.int32)
        self._blocks = [np.eye(3, dtype=np.float32)[i] for i in range(3)]
        self._select = [np.eye(64, dtype=np.float32)[i] for i in range(64)]
        self._qwork_layers: list[tuple[np.memmap, np.memmap, np.memmap]] | None = None

    def sha256_bytes(self, data: bytes) -> bytes:
        n = len(data)
        if n > self.MAX_BYTES:
            raise ValueError(f"unsupported_length: {n} > {self.MAX_BYTES}")
        env = np.zeros(self.ENVELOPE_WIDTH, dtype=np.float32)
        if n:
            env[: n * 8] = np.unpackbits(np.frombuffer(data, dtype=np.uint8), bitorder="big")
        env[self.MAX_BYTES * 8 + n] = 1.0

        chain = self.iv.copy()
        for blk_sel in self._blocks:
            pbits = self.pad.run(np.concatenate([env, blk_sel]))
            valid = float(pbits[512])
            if valid == 0.0:
                continue
            rev_bits = pbits[:512][self._rev]
            words = [rev_bits[t * 32 : (t + 1) * 32] for t in range(16)]
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(self.schedule.run(w_in))
                work = self.round.run(np.concatenate([work, words[t], self._select[t]]))
            cand = self.feed.run(np.concatenate([chain, work]))
            chain = chain + (cand - chain) * valid

        bits = chain.reshape(8, 32)[:, ::-1] > 0.5
        return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def _load_qwork(self) -> list[tuple[np.memmap, np.memmap, np.memmap]]:
        if self._qwork_layers is not None:
            return self._qwork_layers
        n_layers = int(self.reader.metadata.get("qwork.layers", "24"))
        layers = [
            (
                self.reader.view(f"qwork.v1.blk.{l}.gate.weight"),
                self.reader.view(f"qwork.v1.blk.{l}.up.weight"),
                self.reader.view(f"qwork.v1.blk.{l}.down.weight"),
            )
            for l in range(n_layers)
        ]
        self._qwork_layers = layers
        return layers

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        if len(header80) != 80:
            raise ValueError(f"Expected 80-byte header, got {len(header80)}")
        h0 = self.sha256_bytes(self.sha256_bytes(header80[:76] + b"\x00\x00\x00\x00"))
        nonce = struct.unpack("<I", header80[76:80])[0]
        n_dim = int(self.reader.metadata.get("qwork.n", "1024"))
        w = struct.unpack("<4Q", h0)
        nonce32 = nonce & 0xFFFFFFFF
        a0 = w[0] ^ ((nonce32 << 32) | nonce32)
        s = [
            _mix64(a0),
            _mix64((w[1] + a0) & _M64),
            _mix64(w[2] ^ _rotl64(a0, 21)),
            _mix64((w[3] + _rotl64(a0, 42)) & _M64),
        ]
        if not (s[0] | s[1] | s[2] | s[3]):
            s[0] = 1
        words = np.empty(n_dim // 64, dtype="<u8")
        for idx in range(n_dim // 64):
            words[idx] = (_rotl64((s[1] * 5) & _M64, 7) * 9) & _M64
            t = (s[1] << 17) & _M64
            s[2] ^= s[0]
            s[3] ^= s[1]
            s[1] ^= s[2]
            s[0] ^= s[3]
            s[2] ^= t
            s[3] = _rotl64(s[3], 45)
        bits = np.unpackbits(words.view(np.uint8), bitorder="little")
        x = np.where(bits, np.int32(1), np.int32(-1))
        for g, u, d in self._load_qwork():
            ag = np.where((g.astype(np.int32) @ x) > 0, np.int32(1), np.int32(-1))
            au = np.where((u.astype(np.int32) @ x) > 0, np.int32(1), np.int32(-1))
            x = np.where((d.astype(np.int32) @ (ag * au)) > 0, np.int32(1), np.int32(-1))
        packed = np.packbits((x > 0).astype(np.uint8), bitorder="little")
        folded = bytes(np.bitwise_xor.reduce(packed.reshape(-1, 32), axis=0))
        xored = bytes(folded[i] ^ h0[i] for i in range(32))
        return self.sha256_bytes(xored)


# ---------------------------------------------------------------------------
# Thread-Safe Weight-Resident Tool Executor
# ---------------------------------------------------------------------------
@dataclass
class ExecutorStats:
    sha256_calls: int = 0
    qwork_eval_calls: int = 0
    other_weight_calls: int = 0
    errors: int = 0
    rounds_intercepted: int = 0
    requests_served: int = 0

    def to_dict(self) -> dict[str, int]:
        return {
            "sha256_calls": self.sha256_calls,
            "qwork_eval_calls": self.qwork_eval_calls,
            "other_weight_calls": self.other_weight_calls,
            "errors": self.errors,
            "rounds_intercepted": self.rounds_intercepted,
            "requests_served": self.requests_served,
        }


class WeightResidentToolExecutor:
    """Thread-safe executor dispatching weight-resident Qwencoin & `aichat.fyi` tools strictly via safetensors weights."""

    def __init__(
        self,
        shard_path: str | Path | None = None,
        *,
        prefer_fast: bool = False,
        engine: Any = None,
        aichat_tables_path: str | Path | None = None,
        enable_aichat_baked: bool = True,
    ) -> None:
        self.shard_path = discover_circuits_shard(shard_path)
        self._lock = threading.Lock()
        self.stats = ExecutorStats()

        if engine is not None:
            self._engine = engine
            self.backend = type(engine).__name__
        else:
            cls, label = _load_external_runtime_class(prefer_fast=prefer_fast)
            if cls is not None:
                self._engine = cls(self.shard_path)
                self.backend = label
            else:
                self._engine = _StandaloneWeightEngine(self.shard_path)
                self.backend = "standalone._StandaloneWeightEngine"

        self._aichat_registry: Any | None = None
        self.aichat_tables_source: str | None = None
        tools = set(CORE_WEIGHT_TOOLS)
        if enable_aichat_baked:
            reg, src_label = _load_aichat_baked_registry(self.shard_path, aichat_tables_path)
            if reg is not None:
                self._aichat_registry = reg
                self.aichat_tables_source = src_label
                tools.update(getattr(reg, "WEIGHT_TOOL_NAMES", ()))
        self.weight_tools: frozenset[str] = frozenset(tools)

    def close(self) -> None:
        closer = getattr(self._engine, "close", None)
        if callable(closer):
            closer()

    def is_weight_tool(self, name: str) -> bool:
        return name in self.weight_tools

    @staticmethod
    def _parse_hex_arg(raw_value: Any, field_name: str) -> bytes:
        if not isinstance(raw_value, str):
            raise ValueError(f"Expected hex string for '{field_name}', got {type(raw_value).__name__}")
        cleaned = raw_value.strip()
        if cleaned.startswith(("0x", "0X")):
            cleaned = cleaned[2:]
        cleaned = "".join(cleaned.split())
        try:
            return bytes.fromhex(cleaned)
        except ValueError as exc:
            raise ValueError(f"Invalid hex in '{field_name}': {exc}") from exc

    def execute_tool(self, name: str, arguments: dict[str, Any] | str) -> dict[str, Any]:
        """Execute a weight-resident tool call strictly in-weights (zero hashlib)."""
        if isinstance(arguments, str):
            try:
                args_obj = json.loads(arguments) if arguments.strip() else {}
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": name, "error": f"invalid_arguments_json: {exc}", "in_weights": True}
        elif isinstance(arguments, dict):
            args_obj = arguments
        else:
            with self._lock:
                self.stats.errors += 1
            return {"name": name, "error": "arguments_must_be_object", "in_weights": True}

        if not isinstance(args_obj, dict):
            with self._lock:
                self.stats.errors += 1
            return {"name": name, "error": "arguments_must_be_object", "in_weights": True}

        if name == "sha256":
            try:
                if "hex" not in args_obj:
                    raise ValueError("Missing required parameter 'hex'")
                raw = self._parse_hex_arg(args_obj["hex"], "hex")
                with self._lock:
                    digest = self._engine.sha256_hex(raw)
                    self.stats.sha256_calls += 1
                return {
                    "name": "sha256",
                    "digest": digest,
                    "byte_length": len(raw),
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "sha256", "error": str(exc), "in_weights": True}

        if name == "qwork_eval":
            try:
                if "header80_hex" not in args_obj:
                    raise ValueError("Missing required parameter 'header80_hex'")
                hdr = self._parse_hex_arg(args_obj["header80_hex"], "header80_hex")
                with self._lock:
                    dig = self._engine.qwork_eval_header80(hdr)
                    self.stats.qwork_eval_calls += 1
                return {
                    "name": "qwork_eval",
                    "powhash": dig.hex(),
                    "powhash_display": dig[::-1].hex(),
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "qwork_eval", "error": str(exc), "in_weights": True}

        if name == "double_sha256":
            try:
                mode = str(args_obj.get("mode", "double_sha256"))
                if mode == "merkle_step" or ("left_hex" in args_obj and "right_hex" in args_obj):
                    return self.execute_tool("merkle_step", args_obj)
                if mode == "block_header_hash":
                    hdr_val = args_obj.get("header80_hex", args_obj.get("hex"))
                    return self.execute_tool("block_header_hash", {"header80_hex": hdr_val})
                if "hex" not in args_obj:
                    raise ValueError("Missing required parameter 'hex'")
                raw = self._parse_hex_arg(args_obj["hex"], "hex")
                with self._lock:
                    h2 = self._engine.sha256_bytes(self._engine.sha256_bytes(raw))
                    self.stats.other_weight_calls += 1
                return {
                    "name": "double_sha256",
                    "digest": h2.hex(),
                    "display": h2[::-1].hex(),
                    "byte_length": len(raw),
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "double_sha256", "error": str(exc), "in_weights": True}

        if name == "merkle_step":
            try:
                left = self._parse_hex_arg(args_obj.get("left_hex"), "left_hex")
                right = self._parse_hex_arg(args_obj.get("right_hex"), "right_hex")
                if len(left) != 32 or len(right) != 32:
                    raise ValueError(f"merkle_step requires two 32-byte hashes, got {len(left)} and {len(right)}")
                with self._lock:
                    h2 = self._engine.sha256_bytes(self._engine.sha256_bytes(left + right))
                    self.stats.other_weight_calls += 1
                return {
                    "name": "merkle_step",
                    "parent": h2.hex(),
                    "parent_display": h2[::-1].hex(),
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "merkle_step", "error": str(exc), "in_weights": True}

        if name == "block_header_hash":
            try:
                hdr = self._parse_hex_arg(args_obj.get("header80_hex"), "header80_hex")
                if len(hdr) != 80:
                    raise ValueError(f"Expected 80-byte header, got {len(hdr)}")
                with self._lock:
                    h2 = self._engine.sha256_bytes(self._engine.sha256_bytes(hdr))
                    self.stats.other_weight_calls += 1
                return {
                    "name": "block_header_hash",
                    "header_hash": h2.hex(),
                    "header_hash_display": h2[::-1].hex(),
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "block_header_hash", "error": str(exc), "in_weights": True}

        if name == "verify_pow":
            try:
                hdr = self._parse_hex_arg(args_obj.get("header80_hex"), "header80_hex")
                if len(hdr) != 80:
                    raise ValueError(f"Expected 80-byte header, got {len(hdr)}")
                bits_hex = str(args_obj.get("bits_hex") or "").strip()
                bits = int(bits_hex, 16) if bits_hex else struct.unpack_from("<I", hdr, 72)[0]
                target = _compact_bits_to_target(bits)
                with self._lock:
                    dig = self._engine.qwork_eval_header80(hdr)
                    self.stats.qwork_eval_calls += 1
                pow_int = int.from_bytes(dig, "little")
                return {
                    "name": "verify_pow",
                    "valid": pow_int <= target,
                    "bits_hex": f"{bits:08x}",
                    "powhash": dig.hex(),
                    "powhash_display": dig[::-1].hex(),
                    "target_display": f"{target:064x}",
                    "in_weights": True,
                }
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": "verify_pow", "error": str(exc), "in_weights": True}

        if self._aichat_registry is not None and self._aichat_registry.can_execute_in_weights(name):
            try:
                with self._lock:
                    res = self._aichat_registry.dispatch(name, args_obj)
                    self.stats.other_weight_calls += 1
                if isinstance(res, dict):
                    res.setdefault("name", name)
                    res.setdefault("in_weights", True)
                    return res
                return {"name": name, "result": res, "in_weights": True}
            except Exception as exc:
                with self._lock:
                    self.stats.errors += 1
                return {"name": name, "error": str(exc), "in_weights": True}

        with self._lock:
            self.stats.errors += 1
        return {"name": name, "error": f"unsupported_weight_tool: {name}", "in_weights": False}


# ---------------------------------------------------------------------------
# Upstream HTTP Transport (pure stdlib `http.client`)
# ---------------------------------------------------------------------------
@dataclass
class ProxyConfig:
    upstream_url: str = "http://127.0.0.1:8000"
    host: str = "127.0.0.1"
    port: int = 8080
    max_tool_rounds: int = 8
    upstream_timeout: float = 120.0
    auto_execute_weights: bool = True
    upstream_api_key: str | None = None
    in_reasoning_at_start: bool = False
    include_trace_by_default: bool = False
    inline_mid_thought: bool = False


def _open_upstream_connection(
    upstream_url: str,
    timeout: float,
) -> tuple[http.client.HTTPConnection, str]:
    parsed = urllib.parse.urlsplit(upstream_url)
    scheme = (parsed.scheme or "http").lower()
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    if scheme == "https":
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=timeout)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    return conn, base_path


def _build_upstream_headers(
    incoming_headers: dict[str, str],
    config: ProxyConfig,
    *,
    content_type: str | None = None,
) -> dict[str, str]:
    headers: dict[str, str] = {"Connection": "close"}
    if content_type:
        headers["Content-Type"] = content_type
    auth = incoming_headers.get("authorization")
    if auth:
        headers["Authorization"] = auth
    elif config.upstream_api_key:
        headers["Authorization"] = f"Bearer {config.upstream_api_key}"
    accept = incoming_headers.get("accept")
    if accept:
        headers["Accept"] = accept
    return headers


def _upstream_json_post(
    config: ProxyConfig,
    path: str,
    payload: dict[str, Any],
    incoming_headers: dict[str, str],
) -> tuple[int, dict[str, str], bytes]:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    conn, base_path = _open_upstream_connection(config.upstream_url, config.upstream_timeout)
    try:
        headers = _build_upstream_headers(
            incoming_headers,
            config,
            content_type="application/json",
        )
        headers["Content-Length"] = str(len(body))
        conn.request("POST", base_path + path, body=body, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read()
        resp_headers = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_headers, resp_body
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# Response Normalization & Multi-Turn Interception Core
# ---------------------------------------------------------------------------
def _normalize_existing_tool_calls(raw_calls: Any) -> list[ToolCall]:
    out: list[ToolCall] = []
    if not isinstance(raw_calls, list):
        return out
    for idx, item in enumerate(raw_calls):
        if not isinstance(item, dict):
            continue
        fn = item.get("function") or {}
        name = fn.get("name")
        if not isinstance(name, str) or not name.strip():
            continue
        args = fn.get("arguments", "{}")
        if not isinstance(args, str):
            args = json.dumps(args, separators=(",", ":"), ensure_ascii=False)
        cid = item.get("id") or default_tool_call_id(idx)
        out.append(
            ToolCall(
                id=str(cid),
                type=str(item.get("type") or "function"),
                function=FunctionCall(name=name.strip(), arguments=args),
            )
        )
    return out


def _normalize_assistant_choice(
    choice: dict[str, Any],
    *,
    in_reasoning_at_start: bool = False,
) -> tuple[str | None, str | None, list[ToolCall]]:
    """Extract clean `(content, reasoning_content, tool_calls)` from a ChatCompletion choice."""
    msg = choice.get("message") or {}
    raw_content = msg.get("content")
    existing_reasoning = msg.get("reasoning_content")
    existing_calls = _normalize_existing_tool_calls(msg.get("tool_calls"))

    parsed_content: str | None = raw_content if isinstance(raw_content, str) else None
    parsed_reasoning: str | None = existing_reasoning if isinstance(existing_reasoning, str) else None
    parsed_calls: list[ToolCall] = list(existing_calls)

    if isinstance(raw_content, str) and raw_content:
        parsed = parse_ergo_output(
            raw_content,
            in_reasoning_at_start=True if in_reasoning_at_start else None,
        )
        parsed_content = parsed.content
        if parsed.reasoning_content:
            if parsed_reasoning:
                parsed_reasoning = parsed_reasoning + parsed.reasoning_content
            else:
                parsed_reasoning = parsed.reasoning_content
        if parsed.tool_calls:
            # Offset generated IDs if upstream already produced structured calls
            base_len = len(parsed_calls)
            for idx, tc in enumerate(parsed.tool_calls):
                if base_len > 0:
                    tc = ToolCall(
                        id=default_tool_call_id(base_len + idx),
                        type=tc.type,
                        function=tc.function,
                    )
                parsed_calls.append(tc)

    return parsed_content, parsed_reasoning, parsed_calls


def _accumulate_usage(total: dict[str, int], chunk_usage: Any) -> None:
    if not isinstance(chunk_usage, dict):
        return
    for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
        val = chunk_usage.get(key)
        if isinstance(val, int):
            total[key] = total.get(key, 0) + val


@dataclass
class _UpstreamStreamCallAcc:
    """Accumulator for structured `delta.tool_calls` emitted directly by an upstream parser."""

    index: int
    id: str
    name: str = ""
    args_parts: list[str] = field(default_factory=list)
    buffered_deltas: list[DeltaToolCall] = field(default_factory=list)
    forwarded: bool = False

    def to_tool_call(self) -> ToolCall | None:
        if not self.name:
            return None
        args_str = "".join(self.args_parts).strip() or "{}"
        return ToolCall(id=self.id, function=FunctionCall(name=self.name, arguments=args_str))


class ErgoWeightProxyEngine:
    """Stateless protocol engine handling `/v1/chat/completions` & `/v1/completions` loops."""

    def __init__(self, executor: WeightResidentToolExecutor, config: ProxyConfig) -> None:
        self.executor = executor
        self.config = config

    def handle_chat_completion_sync(
        self,
        request_payload: dict[str, Any],
        incoming_headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        """Run non-streaming `/v1/chat/completions` with automatic weight-resident tool loop."""
        with self.executor._lock:
            self.executor.stats.requests_served += 1

        working = dict(request_payload)
        working["stream"] = False
        messages = list(working.get("messages") or [])
        working["messages"] = messages

        include_trace = (
            self.config.include_trace_by_default
            or incoming_headers.get("x-qwencoin-include-trace", "").strip() in ("1", "true", "yes")
        )
        trace: list[dict[str, Any]] = []
        usage_total: dict[str, int] = {}
        weight_call_count = 0
        rounds_intercepted = 0

        last_status = 200
        last_body = b"{}"
        last_resp_obj: dict[str, Any] | None = None

        for round_idx in range(self.config.max_tool_rounds + 1):
            status, _, body = _upstream_json_post(
                self.config,
                "/v1/chat/completions",
                working,
                incoming_headers,
            )
            last_status = status
            last_body = body
            if status != 200:
                return status, {"Content-Type": "application/json"}, body

            resp_obj = json.loads(body.decode("utf-8"))
            last_resp_obj = resp_obj
            _accumulate_usage(usage_total, resp_obj.get("usage"))

            choices = resp_obj.get("choices") or []
            if not choices:
                break

            choice = choices[0]
            clean_content, merged_reasoning, all_calls = _normalize_assistant_choice(
                choice,
                in_reasoning_at_start=self.config.in_reasoning_at_start,
            )

            weight_calls = [tc for tc in all_calls if self.executor.is_weight_tool(tc.function.name)]
            external_calls = [tc for tc in all_calls if not self.executor.is_weight_tool(tc.function.name)]

            # Case 1: Pure weight-resident tool call turn -> execute in-weights and loop transparently
            if (
                self.config.auto_execute_weights
                and weight_calls
                and not external_calls
                and round_idx < self.config.max_tool_rounds
            ):
                rounds_intercepted += 1
                with self.executor._lock:
                    self.executor.stats.rounds_intercepted += 1

                assistant_msg: dict[str, Any] = {
                    "role": "assistant",
                    "content": clean_content,
                    "tool_calls": [tc.to_dict() for tc in weight_calls],
                }
                if merged_reasoning is not None:
                    assistant_msg["reasoning_content"] = merged_reasoning
                messages.append(assistant_msg)

                for tc in weight_calls:
                    res = self.executor.execute_tool(tc.function.name, tc.function.arguments)
                    weight_call_count += 1
                    trace.append(
                        {
                            "round": round_idx,
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                            "result": res,
                        }
                    )
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "content": json.dumps(res, separators=(",", ":"), ensure_ascii=False),
                        }
                    )
                continue

            # Case 2: Final turn, external calls, or mixed turn -> emit normalized OpenAI response
            final_msg: dict[str, Any] = {
                "role": "assistant",
                "content": clean_content,
            }
            if merged_reasoning is not None:
                final_msg["reasoning_content"] = merged_reasoning
            if all_calls:
                final_msg["tool_calls"] = [tc.to_dict() for tc in all_calls]
                choice["finish_reason"] = "tool_calls"
            else:
                choice["finish_reason"] = choice.get("finish_reason") or "stop"
            choice["message"] = final_msg

            # Mixed turn: pre-evaluate weight tools without breaking 1:1 tool_call_id protocol
            if self.config.auto_execute_weights and weight_calls and external_calls:
                precomputed: dict[str, Any] = {}
                for tc in weight_calls:
                    res = self.executor.execute_tool(tc.function.name, tc.function.arguments)
                    weight_call_count += 1
                    precomputed[tc.id] = res
                    trace.append(
                        {
                            "round": round_idx,
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "arguments": tc.function.arguments,
                            "result": res,
                            "mixed_turn": True,
                        }
                    )
                resp_obj["x_qwencoin_weight_results"] = precomputed

            if usage_total:
                resp_obj["usage"] = usage_total
            if include_trace:
                resp_obj["x_qwencoin_trace"] = trace

            encoded = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
            extra_headers = {
                "Content-Type": "application/json",
                "X-Qwencoin-Weight-Calls": str(weight_call_count),
                "X-Qwencoin-Tool-Rounds": str(rounds_intercepted),
            }
            return 200, extra_headers, encoded

        if last_resp_obj is not None:
            encoded = json.dumps(last_resp_obj, ensure_ascii=False).encode("utf-8")
            return last_status, {"Content-Type": "application/json"}, encoded
        return last_status, {"Content-Type": "application/json"}, last_body

    def handle_chat_completion_stream(
        self,
        request_payload: dict[str, Any],
        incoming_headers: dict[str, str],
        write_sse: Any,
    ) -> None:
        """Stream `/v1/chat/completions` SSE while seamlessly resolving weight-resident tool loops."""
        with self.executor._lock:
            self.executor.stats.requests_served += 1

        working = dict(request_payload)
        working["stream"] = True
        messages = list(working.get("messages") or [])
        working["messages"] = messages

        stream_id = f"chatcmpl-ergo-{uuid.uuid4().hex[:12]}"
        created = int(time.time())
        model_name = str(working.get("model") or "staccs/Ergo-mxfp8-Qwencoin")
        sent_role = False

        def emit_chunk(delta_dict: dict[str, Any], finish_reason: str | None = None) -> None:
            nonlocal sent_role
            payload_delta = dict(delta_dict)
            if not sent_role and finish_reason is None:
                payload_delta.setdefault("role", "assistant")
                sent_role = True
            chunk_obj = {
                "id": stream_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model_name,
                "choices": [
                    {
                        "index": 0,
                        "delta": payload_delta,
                        "logprobs": None,
                        "finish_reason": finish_reason,
                    }
                ],
            }
            write_sse(f"data: {json.dumps(chunk_obj, separators=(',', ':'), ensure_ascii=False)}\n\n")

        for round_idx in range(self.config.max_tool_rounds + 1):
            conn, base_path = _open_upstream_connection(self.config.upstream_url, self.config.upstream_timeout)
            parser = ErgoStreamParser(in_reasoning_at_start=self.config.in_reasoning_at_start)
            buffered_parser_weight_deltas: list[DeltaToolCall] = []
            parser_tool_names: dict[int, str] = {}
            upstream_calls: dict[int, _UpstreamStreamCallAcc] = {}
            direct_reasoning_parts: list[str] = []
            last_finish_reason: str | None = None
            upstream_error: str | None = None

            def dispatch_parser_delta(delta: Any) -> None:
                if delta is None:
                    return
                if delta.reasoning_content:
                    emit_chunk({"reasoning_content": delta.reasoning_content})
                if delta.content:
                    emit_chunk({"content": delta.content})
                for dtc in delta.tool_calls:
                    if dtc.function and dtc.function.name:
                        parser_tool_names[dtc.index] = dtc.function.name
                    tname = parser_tool_names.get(dtc.index, "")
                    if self.config.auto_execute_weights and self.executor.is_weight_tool(tname):
                        buffered_parser_weight_deltas.append(dtc)
                    else:
                        emit_chunk({"tool_calls": [dtc.to_dict(exclude_none=True)]})

            try:
                body = json.dumps(working, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                headers = _build_upstream_headers(
                    incoming_headers,
                    self.config,
                    content_type="application/json",
                )
                headers["Content-Length"] = str(len(body))
                conn.request("POST", base_path + "/v1/chat/completions", body=body, headers=headers)
                resp = conn.getresponse()
                if resp.status != 200:
                    err_text = resp.read().decode("utf-8", errors="replace")
                    upstream_error = f"upstream status {resp.status}: {err_text}"
                else:
                    while True:
                        raw_line = resp.readline()
                        if not raw_line:
                            break
                        line = raw_line.decode("utf-8", errors="replace").strip()
                        if not line or line.startswith(":"):
                            continue
                        if not line.startswith("data:"):
                            continue
                        data_str = line[5:].strip()
                        if data_str == "[DONE]":
                            break
                        try:
                            evt = json.loads(data_str)
                        except Exception:
                            continue

                        if isinstance(evt.get("model"), str):
                            model_name = evt["model"]
                        choices = evt.get("choices") or []
                        if not choices:
                            continue
                        c0 = choices[0]
                        if c0.get("finish_reason") is not None:
                            last_finish_reason = str(c0["finish_reason"])
                        delta_obj = c0.get("delta") or {}

                        # 1. Upstream reasoning_content (already separated by upstream)
                        r_chunk = delta_obj.get("reasoning_content")
                        if isinstance(r_chunk, str) and r_chunk:
                            direct_reasoning_parts.append(r_chunk)
                            emit_chunk({"reasoning_content": r_chunk})

                        # 2. Upstream content (may contain raw Ergo <ctrl1>..<ctrl4> tokens!)
                        c_chunk = delta_obj.get("content")
                        if isinstance(c_chunk, str) and c_chunk:
                            dispatch_parser_delta(parser.feed(c_chunk))

                        # 3. Upstream structured delta.tool_calls (if upstream already ran a tool parser)
                        u_tcs = delta_obj.get("tool_calls")
                        if isinstance(u_tcs, list):
                            for raw_dtc in u_tcs:
                                if not isinstance(raw_dtc, dict):
                                    continue
                                t_idx = int(raw_dtc.get("index", 0))
                                acc = upstream_calls.get(t_idx)
                                if acc is None:
                                    acc = _UpstreamStreamCallAcc(
                                        index=t_idx,
                                        id=str(raw_dtc.get("id") or default_tool_call_id(t_idx)),
                                    )
                                    upstream_calls[t_idx] = acc
                                fn = raw_dtc.get("function") or {}
                                fname = fn.get("name")
                                fargs = fn.get("arguments")
                                if isinstance(fname, str) and fname:
                                    acc.name = fname.strip()
                                if isinstance(fargs, str) and fargs:
                                    acc.args_parts.append(fargs)
                                dtc_obj = DeltaToolCall(
                                    index=t_idx,
                                    id=raw_dtc.get("id"),
                                    type=raw_dtc.get("type"),
                                    function=DeltaFunctionCall(
                                        name=fname if isinstance(fname, str) else None,
                                        arguments=fargs if isinstance(fargs, str) else None,
                                    ),
                                )
                                if self.config.auto_execute_weights and (
                                    not acc.name or self.executor.is_weight_tool(acc.name)
                                ):
                                    acc.buffered_deltas.append(dtc_obj)
                                else:
                                    if acc.buffered_deltas:
                                        for prev in acc.buffered_deltas:
                                            emit_chunk({"tool_calls": [prev.to_dict(exclude_none=True)]})
                                        acc.buffered_deltas.clear()
                                    acc.forwarded = True
                                    emit_chunk({"tool_calls": [dtc_obj.to_dict(exclude_none=True)]})
            finally:
                conn.close()

            if upstream_error is not None:
                write_sse(
                    f"data: {json.dumps({'error': {'message': upstream_error}}, separators=(',', ':'))}\n\n"
                )
                write_sse("data: [DONE]\n\n")
                return

            # Flush end-of-round parser state
            dispatch_parser_delta(parser.finish())
            parsed_round = parser.result()

            all_round_calls: list[ToolCall] = []
            for idx in sorted(upstream_calls.keys()):
                tc = upstream_calls[idx].to_tool_call()
                if tc is not None:
                    all_round_calls.append(tc)
            all_round_calls.extend(parsed_round.tool_calls)

            weight_calls = [tc for tc in all_round_calls if self.executor.is_weight_tool(tc.function.name)]
            external_calls = [tc for tc in all_round_calls if not self.executor.is_weight_tool(tc.function.name)]

            if (
                self.config.auto_execute_weights
                and weight_calls
                and not external_calls
                and round_idx < self.config.max_tool_rounds
            ):
                with self.executor._lock:
                    self.executor.stats.rounds_intercepted += 1

                merged_reasoning = "".join(direct_reasoning_parts)
                if parsed_round.reasoning_content:
                    merged_reasoning += parsed_round.reasoning_content
                assistant_msg: dict[str, Any] = {
                    "role": "assistant",
                    "content": parsed_round.content,
                    "tool_calls": [tc.to_dict() for tc in weight_calls],
                }
                if merged_reasoning:
                    assistant_msg["reasoning_content"] = merged_reasoning
                messages.append(assistant_msg)

                for tc in weight_calls:
                    res = self.executor.execute_tool(tc.function.name, tc.function.arguments)
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": tc.id,
                            "name": tc.function.name,
                            "content": json.dumps(res, separators=(",", ":"), ensure_ascii=False),
                        }
                    )
                continue

            # Mixed or final round: flush any buffered weight tool deltas so client gets complete calls
            if weight_calls and external_calls:
                for dtc in buffered_parser_weight_deltas:
                    emit_chunk({"tool_calls": [dtc.to_dict(exclude_none=True)]})
                for idx in sorted(upstream_calls.keys()):
                    acc = upstream_calls[idx]
                    if acc.buffered_deltas:
                        for dtc in acc.buffered_deltas:
                            emit_chunk({"tool_calls": [dtc.to_dict(exclude_none=True)]})
                        acc.buffered_deltas.clear()

            final_reason = "tool_calls" if all_round_calls else (last_finish_reason or "stop")
            emit_chunk({}, finish_reason=final_reason)
            write_sse("data: [DONE]\n\n")
            return

        emit_chunk({}, finish_reason="length")
        write_sse("data: [DONE]\n\n")

    def handle_completions_sync(
        self,
        request_payload: dict[str, Any],
        incoming_headers: dict[str, str],
    ) -> tuple[int, dict[str, str], bytes]:
        """Run raw `/v1/completions` loop injecting Ergo `CodeExecutor<ctrl0>...<ctrl100>` turns."""
        with self.executor._lock:
            self.executor.stats.requests_served += 1

        working = dict(request_payload)
        working["stream"] = False
        prompt = working.get("prompt")
        if not isinstance(prompt, str):
            status, headers, body = _upstream_json_post(self.config, "/v1/completions", working, incoming_headers)
            return status, {"Content-Type": headers.get("content-type", "application/json")}, body

        weight_call_count = 0
        rounds_intercepted = 0
        usage_total: dict[str, int] = {}

        for round_idx in range(self.config.max_tool_rounds + 1):
            working["prompt"] = prompt
            status, _, body = _upstream_json_post(self.config, "/v1/completions", working, incoming_headers)
            if status != 200:
                return status, {"Content-Type": "application/json"}, body

            resp_obj = json.loads(body.decode("utf-8"))
            _accumulate_usage(usage_total, resp_obj.get("usage"))
            choices = resp_obj.get("choices") or []
            if not choices:
                return 200, {"Content-Type": "application/json"}, body

            raw_text = str(choices[0].get("text") or "")
            parsed = parse_ergo_output(raw_text)
            weight_calls = [tc for tc in parsed.tool_calls if self.executor.is_weight_tool(tc.function.name)]
            external_calls = [tc for tc in parsed.tool_calls if not self.executor.is_weight_tool(tc.function.name)]

            if (
                self.config.auto_execute_weights
                and weight_calls
                and not external_calls
                and round_idx < self.config.max_tool_rounds
            ):
                rounds_intercepted += 1
                with self.executor._lock:
                    self.executor.stats.rounds_intercepted += 1

                # Inline mid-thought mode (<ctrl5>...<ctrl6>) when tool call occurred before <ctrl2>
                if self.config.inline_mid_thought and ERGO_REASONING_END not in raw_text:
                    inline_results: list[str] = []
                    for tc in weight_calls:
                        res = self.executor.execute_tool(tc.function.name, tc.function.arguments)
                        weight_call_count += 1
                        inline_results.append(format_ergo_inline_tool_response(res))
                    prompt = f"{prompt}{raw_text}" + "".join(inline_results)
                    continue

                turn_text = raw_text
                if not turn_text.endswith(ERGO_TURN_END):
                    turn_text += ERGO_TURN_END
                tool_turns: list[str] = []
                for tc in weight_calls:
                    res = self.executor.execute_tool(tc.function.name, tc.function.arguments)
                    weight_call_count += 1
                    tool_turns.append(format_ergo_tool_response(res))
                prompt = (
                    f"{prompt}{turn_text}\n"
                    + "\n".join(tool_turns)
                    + f"\n{ERGO_ASSISTANT_ANCHOR}{ERGO_REASONING_START}"
                )
                continue

            if usage_total:
                resp_obj["usage"] = usage_total
            encoded = json.dumps(resp_obj, ensure_ascii=False).encode("utf-8")
            return (
                200,
                {
                    "Content-Type": "application/json",
                    "X-Qwencoin-Weight-Calls": str(weight_call_count),
                    "X-Qwencoin-Tool-Rounds": str(rounds_intercepted),
                },
                encoded,
            )

        return 200, {"Content-Type": "application/json"}, b"{}"


# ---------------------------------------------------------------------------
# HTTP Server (`ThreadingHTTPServer`)
# ---------------------------------------------------------------------------
class ErgoVLLMProxyServer(ThreadingHTTPServer):
    """Multi-threaded zero-dependency HTTP proxy server wrapping `ErgoWeightProxyEngine`."""

    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        config: ProxyConfig,
        executor: WeightResidentToolExecutor,
    ) -> None:
        self.config = config
        self.executor = executor
        self.engine = ErgoWeightProxyEngine(executor, config)
        super().__init__((config.host, config.port), _ErgoProxyRequestHandler)

    @property
    def bound_url(self) -> str:
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class _ErgoProxyRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        if os.environ.get("ERGO_PROXY_VERBOSE", "").strip() in ("1", "true"):
            super().log_message(format, *args)

    def _lower_headers(self) -> dict[str, str]:
        return {k.lower(): v for k, v in self.headers.items()}

    def _send_bytes(self, status: int, headers: dict[str, str], body: bytes) -> None:
        self.send_response(status)
        sent_ct = False
        for k, v in headers.items():
            if k.lower() in ("transfer-encoding", "connection", "content-length"):
                continue
            if k.lower() == "content-type":
                sent_ct = True
            self.send_header(k, v)
        if not sent_ct:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        if body:
            self.wfile.write(body)
        self.wfile.flush()

    def _passthrough(self, method: str, body: bytes = b"") -> None:
        server: ErgoVLLMProxyServer = self.server  # type: ignore[assignment]
        conn, base_path = _open_upstream_connection(server.config.upstream_url, server.config.upstream_timeout)
        try:
            headers = _build_upstream_headers(
                self._lower_headers(),
                server.config,
                content_type=self.headers.get("Content-Type"),
            )
            if body:
                headers["Content-Length"] = str(len(body))
            conn.request(method, base_path + self.path, body=body or None, headers=headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {k: v for k, v in resp.getheaders()}
            self._send_bytes(resp.status, resp_headers, resp_body)
        except Exception as exc:
            err = json.dumps({"error": {"message": f"upstream_proxy_error: {exc}"}}).encode("utf-8")
            self._send_bytes(502, {"Content-Type": "application/json"}, err)
        finally:
            conn.close()

    def do_GET(self) -> None:  # noqa: N802
        server: ErgoVLLMProxyServer = self.server  # type: ignore[assignment]
        path = urllib.parse.urlsplit(self.path).path
        if path in ("/health", "/v1/qwencoin/status"):
            payload = {
                "status": "ok",
                "proxy": "ergo-qwencoin-vllm-middleware",
                "upstream": server.config.upstream_url,
                "shard": server.executor.shard_path.name,
                "backend": server.executor.backend,
                "aichat_tables": server.executor.aichat_tables_source,
                "weight_tools": sorted(server.executor.weight_tools),
                "auto_execute_weights": server.config.auto_execute_weights,
                "inline_mid_thought": server.config.inline_mid_thought,
                "max_tool_rounds": server.config.max_tool_rounds,
                "stats": server.executor.stats.to_dict(),
            }
            self._send_bytes(200, {"Content-Type": "application/json"}, json.dumps(payload).encode("utf-8"))
            return
        self._passthrough("GET")

    def do_POST(self) -> None:  # noqa: N802
        server: ErgoVLLMProxyServer = self.server  # type: ignore[assignment]
        content_len = int(self.headers.get("Content-Length") or "0")
        raw_body = self.rfile.read(content_len) if content_len > 0 else b""
        path = urllib.parse.urlsplit(self.path).path
        incoming_headers = self._lower_headers()

        if path == "/v1/chat/completions":
            try:
                req_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except Exception as exc:
                err = json.dumps({"error": {"message": f"invalid_json_request: {exc}"}}).encode("utf-8")
                self._send_bytes(400, {"Content-Type": "application/json"}, err)
                return

            if bool(req_obj.get("stream", False)):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("X-Accel-Buffering", "no")
                self.send_header("Connection", "close")
                self.end_headers()

                def write_sse(text: str) -> None:
                    self.wfile.write(text.encode("utf-8"))
                    self.wfile.flush()

                try:
                    server.engine.handle_chat_completion_stream(req_obj, incoming_headers, write_sse)
                except BrokenPipeError:
                    return
                return

            try:
                status, headers, body = server.engine.handle_chat_completion_sync(req_obj, incoming_headers)
                self._send_bytes(status, headers, body)
            except Exception as exc:
                err = json.dumps({"error": {"message": f"proxy_error: {exc}"}}).encode("utf-8")
                self._send_bytes(502, {"Content-Type": "application/json"}, err)
            return

        if path == "/v1/completions":
            try:
                req_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
            except Exception as exc:
                err = json.dumps({"error": {"message": f"invalid_json_request: {exc}"}}).encode("utf-8")
                self._send_bytes(400, {"Content-Type": "application/json"}, err)
                return

            if not bool(req_obj.get("stream", False)):
                try:
                    status, headers, body = server.engine.handle_completions_sync(req_obj, incoming_headers)
                    self._send_bytes(status, headers, body)
                except Exception as exc:
                    err = json.dumps({"error": {"message": f"proxy_error: {exc}"}}).encode("utf-8")
                    self._send_bytes(502, {"Content-Type": "application/json"}, err)
                return

        self._passthrough("POST", raw_body)


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------
def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Transparent OpenAI-compatible weight-resident proxy for Amazon Ergo + Qwencoin on vLLM/SGLang."
    )
    p.add_argument(
        "--upstream",
        default=os.environ.get("ERGO_UPSTREAM_URL", "http://127.0.0.1:8000"),
        help="Upstream vLLM or SGLang OpenAI base URL (default: http://127.0.0.1:8000)",
    )
    p.add_argument(
        "--host",
        default=os.environ.get("ERGO_PROXY_HOST", "127.0.0.1"),
        help="Listen host (default: 127.0.0.1)",
    )
    p.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("ERGO_PROXY_PORT", "8080")),
        help="Listen port (default: 8080)",
    )
    p.add_argument(
        "--shard",
        type=Path,
        default=None,
        help="Path to model-qwencoin-circuits.safetensors (auto-discovered if omitted)",
    )
    p.add_argument(
        "--aichat-tables",
        type=Path,
        default=None,
        help="Optional path to aichat-fyi-baked-tables.safetensors (auto-discovered if omitted)",
    )
    p.add_argument(
        "--inline-mid-thought",
        action="store_true",
        help="Inject <ctrl5>...<ctrl6> inline mid-thought responses on /v1/completions when calls precede <ctrl2>",
    )
    p.add_argument(
        "--max-tool-rounds",
        type=int,
        default=8,
        help="Maximum weight-resident tool rounds per chat completion (default: 8)",
    )
    p.add_argument(
        "--timeout",
        type=float,
        default=120.0,
        help="Upstream HTTP timeout in seconds (default: 120.0)",
    )
    p.add_argument(
        "--fast",
        action="store_true",
        help="Prefer accelerated FP32-BLAS streaming runtime if available alongside the shard",
    )
    p.add_argument(
        "--in-reasoning-at-start",
        action="store_true",
        help="Assume upstream completions begin inside an already-opened <ctrl1> reasoning block",
    )
    p.add_argument(
        "--no-auto-execute",
        action="store_true",
        help="Parse Ergo control tokens only; do not auto-execute weight-resident tools",
    )
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    executor = WeightResidentToolExecutor(
        args.shard,
        prefer_fast=args.fast,
        aichat_tables_path=args.aichat_tables,
    )
    config = ProxyConfig(
        upstream_url=args.upstream,
        host=args.host,
        port=args.port,
        max_tool_rounds=args.max_tool_rounds,
        upstream_timeout=args.timeout,
        auto_execute_weights=not args.no_auto_execute,
        upstream_api_key=os.environ.get("ERGO_UPSTREAM_API_KEY") or None,
        in_reasoning_at_start=args.in_reasoning_at_start,
        inline_mid_thought=args.inline_mid_thought,
    )
    server = ErgoVLLMProxyServer(config, executor)
    print(
        f"[ergo-vllm-proxy] listening on {server.bound_url} -> upstream {config.upstream_url} "
        f"| shard={executor.shard_path.name} | backend={executor.backend}",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        executor.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
