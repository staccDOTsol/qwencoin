#!/usr/bin/env python3
"""Content-Addressed Chunked Context Merkle Store (`p4i-context-cas`).

Computes EVERY chunk content ID (`chunk_cid`), leaf hash, padding leaf hash,
internal binary Merkle node, and final 32-byte `context_sha256` root strictly
inside the model's own sparse `sha256.*` weight tensors loaded from
`artifacts/model-qwencoin-circuits.safetensors` — ZERO `hashlib`, ZERO `hmac`,
and ZERO external cryptographic libraries (passes strict 9-module crypto
poisoning).

Design Overview:
  1. Canonical Context Framing:
     Deterministically serializes arbitrary 32K+ token conversations, system
     prompts, pinned tool transcripts, and decoding specs into compact UTF-8
     JSON (`sort_keys=True`, `allow_nan=False`), or accepts raw byte payloads.
  2. Deterministic Fixed-Size Chunking & Content Addressing:
     Splits canonical bytes into deterministic `chunk_size` slices (default
     1024 B) and computes each chunk's exact FIPS 180-4 SHA-256 (`chunk_cid`)
     in a 2D vectorized batch strictly inside `sha256.{iv,schedule,round,feed}`
     weights. Identical prefix chunks across multi-turn conversations share
     the same `chunk_cid` and deduplicate automatically in the CAS store.
  3. Domain-Separated Binary Merkle Tree (`<= 120 B` preimages):
     - Leaf (`64 B`): `P4I_CAS_LEAF_V1:` || `uint32(idx)` || `uint64(offset)`
       || `uint32(len)` || `chunk_cid`
     - Pad  (`20 B`): `P4I_CAS_PAD0_V1:` || `uint32(idx)`
     - Node (`85 B`): `P4I_CAS_NODE_V1:` || `uint8(level)` || `uint32(pos)`
       || `left32` || `right32`
     - Root (`64 B`): `P4I_CAS_ROOT_V1:` || `uint64(total_bytes)` ||
       `uint32(chunk_count)` || `uint32(chunk_size)` || `merkle_root`
  4. Compact L1 Commitment & Fail-Closed Verifier Peer B Reassembly:
     L1 `p4i_job` inscriptions commit ONLY to the 32-byte `context_sha256`.
     Verifier Peer B fetches every chunk from any untrusted CAS mirror,
     verifies every byte and the full Merkle tree strictly in `sha256.*`
     weights, and rejects 1-byte truncation, 1-byte bit flips, chunk swaps,
     or manifest tampering before running same-as-advertised re-execution.
  5. Causal Weight-Dependence Proof (`--ablate=round`):
     Disabling `sha256.round` sparse weights causes NIST FIPS 180-4 vectors,
     chunk inclusion proofs, and Verifier Peer B reassembly to fail.

Honesty & Verification Boundary:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return.
  `context_sha256` proves exact byte-for-byte integrity and chunk inclusion of
  canonical conversation and tool-transcript context strictly inside `sha256.*`
  weights. It does not by itself prove remote GPU/TEE execution; independent
  bonded peers running matching model weights must rerun the verified context.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
from typing import Any, Callable, Sequence

import numpy as np


# ---------------------------------------------------------------------------
# Portable Repo & Circuits Shard Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

_THIS_DIR = Path(__file__).resolve().parent


def _discover_repo_root() -> Path:
    for candidate in (_THIS_DIR, *_THIS_DIR.parents):
        if (candidate / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return candidate
        if (candidate / "qwencoin_ergo_runtime.py").is_file():
            return candidate
    return _THIS_DIR.parents[2] if len(_THIS_DIR.parents) >= 3 else _THIS_DIR


_REPO_ROOT = _discover_repo_root()
for _cand_dir in (_REPO_ROOT / "efficacy", _REPO_ROOT):
    _cand_str = str(_cand_dir)
    if _cand_dir.is_dir() and _cand_str not in sys.path:
        sys.path.insert(0, _cand_str)

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


# ---------------------------------------------------------------------------
# Protocol Constants & Domain Separation Tags (Every Merkle preimage <= 120 B)
# ---------------------------------------------------------------------------

CAS_VERSION = "p4i-cas/v1"
CONTEXT_SCHEMA = "p4i-context/v1"
PROOF_BINARY_MAGIC = b"P4IP"
PROOF_BINARY_VERSION = 1

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252

SHA256_MAX_BOUNDED_BYTES = 120
DEFAULT_CHUNK_SIZE = 1024
MIN_CHUNK_SIZE = 64
MAX_CHUNK_SIZE = 65_536
MAX_UINT32 = (1 << 32) - 1
MAX_UINT64 = (1 << 64) - 1

LEAF_DOMAIN = b"P4I_CAS_LEAF_V1:"   # 16 B -> leaf preimage = 64 B <= 120 B
PAD_DOMAIN = b"P4I_CAS_PAD0_V1:"    # 16 B -> pad  preimage = 20 B <= 120 B
NODE_DOMAIN = b"P4I_CAS_NODE_V1:"   # 16 B -> node preimage = 85 B <= 120 B
ROOT_DOMAIN = b"P4I_CAS_ROOT_V1:"   # 16 B -> root preimage = 64 B <= 120 B

VALID_ABLATIONS: tuple[str, ...] = ("", "round", "feed", "schedule", "pad", "all")

# Official NIST FIPS 180-4 reference vectors (hex constants; zero external crypto)
NIST_VECTORS: tuple[tuple[str, bytes, str], ...] = (
    ("empty", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("abc", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (
        "nist_56b_2blk",
        b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
    ),
    (
        "a200_4blk",
        b"a" * 200,
        "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5",
    ),
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_ATOMIC_COUNTER_LOCK = threading.Lock()
_ATOMIC_COUNTER = 0


# ---------------------------------------------------------------------------
# Strict Validation & Constant-Time Helpers
# ---------------------------------------------------------------------------

def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    for env_key in ("QWENCOIN_SHARD", "ERGO_QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            cand = Path(raw).expanduser()
            if cand.is_file():
                return cand.resolve(strict=True)
    candidates = (
        _REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
        _REPO_ROOT / CANONICAL_SHARD_FILENAME,
        _THIS_DIR / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


def _ct_bytes_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison without external cryptographic libraries."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def _require_exact_int(value: Any, name: str, *, minimum: int = 0, maximum: int = MAX_UINT64) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int (bool and float forbidden), got {type(value).__name__}")
    if value < minimum or value > maximum:
        raise ValueError(f"{name} out of range [{minimum}, {maximum}]: {value}")
    return value


def _require_hex32(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a 64-char hex string, got {type(value).__name__}")
    norm = value.strip().lower()
    if not _HEX64_RE.match(norm):
        raise ValueError(f"{name} must be a valid 64-character lowercase hex digest")
    return norm


def _validate_chunk_size(chunk_size: Any) -> int:
    return _require_exact_int(chunk_size, "chunk_size", minimum=MIN_CHUNK_SIZE, maximum=MAX_CHUNK_SIZE)


def _next_power_of_two(n: int) -> int:
    if n <= 1:
        return 1
    return 1 << (n - 1).bit_length()


def _pad_fips180_4(data: bytes) -> bytes:
    """Apply exact FIPS 180-4 SHA-256 64-byte block padding."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    rem = len(padded) % 64
    pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
    if pad_zeros:
        padded.extend(b"\x00" * pad_zeros)
    padded.extend(struct.pack(">Q", bit_len))
    return bytes(padded)


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    """Atomically write immutable CAS payloads via temp-file + `os.replace`."""
    global _ATOMIC_COUNTER
    target.parent.mkdir(parents=True, exist_ok=True)
    with _ATOMIC_COUNTER_LOCK:
        _ATOMIC_COUNTER += 1
        seq = _ATOMIC_COUNTER
    tmp = target.parent / f".{target.name}.tmp.{os.getpid()}.{seq}"
    try:
        with tmp.open("wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 Engine (Single + 2D Vectorized Arbitrary-Length)
# ---------------------------------------------------------------------------

class WeightSHA256Engine:
    """Thread-safe weight-resident FIPS 180-4 SHA-256 engine backed strictly by `sha256.*` weights.

    - Preimages `0..120 B` execute the full 164-tensor `sha256.{pad,schedule,round,feed}`
      circuit (`sha256_bounded` and `sha256_batch_bounded`).
    - Arbitrary-length chunk payloads (`> 120 B`) apply standard FIPS 180-4 64-byte
      padding and compress every block in 2D vectorized batches strictly through
      `sha256.{iv,schedule,round,feed}` (`sha256_full` and `sha256_batch_full`).
    - Supports causal ablation (`ablate="round"`, `"feed"`, `"schedule"`, `"pad"`, `"all"`).
    """

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> None:
        if ablate not in VALID_ABLATIONS:
            raise ValueError(f"Unsupported ablation selector {ablate!r}; expected one of {VALID_ABLATIONS}")
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path()
        self.ablate = ablate
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(
            self.shard_path,
            ablate=ablate,
            qwork_mode="fp32_stream",
            verify_fp32_bounds=False,
        )
        self.bounded_hash_calls = 0
        self.batch_calls = 0
        self.compression_blocks = 0

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightSHA256Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    @property
    def tensor_count(self) -> int:
        return len(self._weights.reader.tensor_names())

    def shard_info(self) -> dict[str, Any]:
        meta = self._weights.reader.metadata
        return {
            "shard_filename": self.shard_path.name,
            "tensor_count": self.tensor_count,
            "canonical_tensor_count_match": self.tensor_count == CANONICAL_SHARD_TENSORS,
            "expected_canonical_sha256": CANONICAL_SHARD_SHA256,
            "ablate": self.ablate,
            "sha256_round_layers": int(meta.get("sha256.round.layers", "0")),
            "sha256_schedule_layers": int(meta.get("sha256.schedule.layers", "0")),
            "sha256_feed_layers": int(meta.get("sha256.feed.layers", "0")),
            "sha256_pad_layers": int(meta.get("sha256.pad.layers", "0")),
        }

    def sha256_bounded(self, data: bytes) -> bytes:
        """Compute exact SHA-256 for `0..120 B` strictly via `sha256.{pad,schedule,round,feed}`."""
        if len(data) > SHA256_MAX_BOUNDED_BYTES:
            raise ValueError(f"Bounded weight SHA-256 preimage exceeds {SHA256_MAX_BOUNDED_BYTES} B: {len(data)} B")
        with self._lock:
            self.bounded_hash_calls += 1
            self.compression_blocks += 1 if len(data) <= 55 else (2 if len(data) <= 119 else 3)
            return self._weights.sha256_bytes(data)

    def sha256_batch_bounded(self, items: Sequence[bytes]) -> list[bytes]:
        """Compute vectorized batch SHA-256 for items `0..120 B` via `sha256.*` weights."""
        if not items:
            return []
        for idx, item in enumerate(items):
            if len(item) > SHA256_MAX_BOUNDED_BYTES:
                raise ValueError(
                    f"Item {idx} exceeds {SHA256_MAX_BOUNDED_BYTES} B bounded circuit limit: {len(item)} B"
                )
        with self._lock:
            self.batch_calls += 1
            self.bounded_hash_calls += len(items)
            for item in items:
                self.compression_blocks += 1 if len(item) <= 55 else (2 if len(item) <= 119 else 3)
            return self._weights.sha256_batch(items)

    def sha256_full(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 for ANY byte length strictly via `sha256.*` weights."""
        if len(data) <= SHA256_MAX_BOUNDED_BYTES:
            return self.sha256_bounded(data)
        return self.sha256_batch_full([data])[0]

    def sha256_batch_full(self, items: Sequence[bytes]) -> list[bytes]:
        """Vectorized 2D batch FIPS 180-4 SHA-256 for arbitrary-length byte chunks strictly in weights."""
        batch_size = len(items)
        if batch_size == 0:
            return []
        if all(len(x) <= SHA256_MAX_BOUNDED_BYTES for x in items):
            return self.sha256_batch_bounded(items)

        padded_items = [_pad_fips180_4(item) for item in items]
        block_counts = [len(p) // 64 for p in padded_items]
        max_blocks = max(block_counts)

        with self._lock:
            w = self._weights
            self.batch_calls += 1
            self.compression_blocks += sum(block_counts)

            chain = np.broadcast_to(w.iv32[:, None], (256, batch_size)).copy()
            rev = w._rev
            cached_active = -1
            sched_S = sched_tb = sched_tmp = None
            round_S = round_tb = round_tmp = None
            feed_S = feed_tb = feed_tmp = None

            for blk_idx in range(max_blocks):
                active = [i for i in range(batch_size) if blk_idx < block_counts[i]]
                n_act = len(active)
                if n_act == 0:
                    continue

                if n_act != cached_active:
                    sched_S, sched_tb, sched_tmp = w.schedule.alloc_batch_buffers(2 * n_act)
                    round_S, round_tb, round_tmp = w.round.alloc_batch_buffers(n_act)
                    feed_S, feed_tb, feed_tmp = w.feed.alloc_batch_buffers(n_act)
                    cached_active = n_act

                raw_blk = np.empty((n_act, 64), dtype=np.uint8)
                offset = blk_idx * 64
                for col, item_idx in enumerate(active):
                    raw_blk[col] = np.frombuffer(
                        padded_items[item_idx], dtype=np.uint8, count=64, offset=offset
                    )

                bits512 = np.unpackbits(raw_blk, axis=1, bitorder="big").astype(np.float32).T
                reversed_bits = bits512[rev]
                words: list[np.ndarray] = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]

                for t in range(16, 64, 2):
                    w.schedule.prep_2d(sched_S)
                    sched_S[0:32, :n_act] = words[t - 16]
                    sched_S[32:64, :n_act] = words[t - 15]
                    sched_S[64:96, :n_act] = words[t - 7]
                    sched_S[96:128, :n_act] = words[t - 2]
                    sched_S[0:32, n_act:] = words[t - 15]
                    sched_S[32:64, n_act:] = words[t - 14]
                    sched_S[64:96, n_act:] = words[t - 6]
                    sched_S[96:128, n_act:] = words[t - 1]
                    pair = w.schedule.exec_2d(sched_S, sched_tb, sched_tmp)
                    words.append(pair[:, :n_act])
                    words.append(pair[:, n_act:])

                act_chain = chain[:, active] if n_act < batch_size else chain
                work = act_chain
                for t in range(64):
                    w.round.prep_2d(round_S)
                    round_S[0:256] = work
                    round_S[256:288] = words[t]
                    round_S[288:352].fill(0.0)
                    round_S[288 + t].fill(1.0)
                    work = w.round.exec_2d(round_S, round_tb, round_tmp)

                w.feed.prep_2d(feed_S)
                feed_S[0:256] = act_chain
                feed_S[256:512] = work
                cand = w.feed.exec_2d(feed_S, feed_tb, feed_tmp)

                if n_act == batch_size:
                    chain = cand
                else:
                    chain[:, active] = cand

            if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
                raise RuntimeError("Non-binary output bit in intact batch SHA-256 weight circuit")

            bits = chain.T.reshape(batch_size, 8, 32)[:, :, ::-1] > 0.5
            packed = np.packbits(bits, axis=2, bitorder="big").reshape(batch_size, 32)
            return [packed[i].tobytes() for i in range(batch_size)]

    def self_test(self) -> dict[str, Any]:
        """Verify all embedded NIST FIPS 180-4 single- and multi-block vectors strictly in weights."""
        batch_digests = self.sha256_batch_full([payload for _, payload, _ in NIST_VECTORS])
        checks: dict[str, dict[str, Any]] = {}
        all_ok = True
        for (label, _, expected_hex), got_bytes in zip(NIST_VECTORS, batch_digests):
            got_hex = got_bytes.hex()
            matched = _ct_bytes_equal(got_bytes, bytes.fromhex(expected_hex))
            checks[label] = {
                "expected": expected_hex,
                "computed": got_hex,
                "matched": matched,
            }
            if not matched:
                all_ok = False
        return {
            "passed": all_ok,
            "ablate": self.ablate,
            "hashlib_loaded": "hashlib" in sys.modules and sys.modules["hashlib"] is not None,
            "vectors": checks,
        }


# ---------------------------------------------------------------------------
# Canonical Context Serialization & Deterministic Chunking
# ---------------------------------------------------------------------------

def _validate_json_value(obj: Any, path: str = "$") -> Any:
    """Validate JSON-serializable object strictly (reject non-finite floats and non-str keys)."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        if obj != obj or obj in (float("inf"), float("-inf")):
            raise ValueError(f"Non-finite float forbidden in canonical context at {path}")
        return obj
    if isinstance(obj, (list, tuple)):
        return [_validate_json_value(v, f"{path}[{i}]") for i, v in enumerate(obj)]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON object key at {path} must be str, got {type(k).__name__}")
            out[k] = _validate_json_value(v, f"{path}.{k}")
        return out
    raise TypeError(f"Unsupported non-JSON value at {path}: {type(obj).__name__}")


def canonicalize_context(
    messages: Sequence[dict[str, Any]],
    *,
    tool_transcript: Sequence[dict[str, Any]] | str | None = None,
    decoding_spec: dict[str, Any] | None = None,
    metadata: dict[str, Any] | None = None,
) -> bytes:
    """Serialize a conversation + optional tool transcript & decoding spec into canonical UTF-8 bytes.

    Key ordering is deterministic (`sort_keys=True`, compact separators, UTF-8, `allow_nan=False`).
    Every message preserves all extra fields (e.g., `tool_calls`, `tool_call_id`, `name`) while
    requiring `role` and `content` keys to be canonical strings (or explicit None for tool-call
    assistant turns).
    """
    if isinstance(messages, (str, bytes, bytearray)) or not isinstance(messages, Sequence):
        raise TypeError("messages must be a sequence of message dicts")

    norm_messages: list[dict[str, Any]] = []
    for idx, msg in enumerate(messages):
        if not isinstance(msg, dict):
            raise TypeError(f"messages[{idx}] must be a dict, got {type(msg).__name__}")
        role = msg.get("role")
        if not isinstance(role, str) or not role.strip():
            raise ValueError(f"messages[{idx}].role must be a non-empty string")
        entry = _validate_json_value(msg, f"$.messages[{idx}]")
        entry["role"] = role.strip()
        if "content" not in entry:
            entry["content"] = ""
        elif entry["content"] is not None and not isinstance(entry["content"], str):
            raise TypeError(f"messages[{idx}].content must be str or None")
        norm_messages.append(entry)

    doc: dict[str, Any] = {
        "schema": CONTEXT_SCHEMA,
        "messages": norm_messages,
    }
    if tool_transcript is not None:
        if isinstance(tool_transcript, str):
            doc["tool_transcript"] = tool_transcript
        elif isinstance(tool_transcript, Sequence):
            doc["tool_transcript"] = _validate_json_value(list(tool_transcript), "$.tool_transcript")
        else:
            raise TypeError("tool_transcript must be a sequence of records, str, or None")
    if decoding_spec is not None:
        if not isinstance(decoding_spec, dict):
            raise TypeError("decoding_spec must be a dict or None")
        doc["decoding_spec"] = _validate_json_value(decoding_spec, "$.decoding_spec")
    if metadata is not None:
        if not isinstance(metadata, dict):
            raise TypeError("metadata must be a dict or None")
        doc["metadata"] = _validate_json_value(metadata, "$.metadata")

    return json.dumps(
        doc,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def parse_canonical_context(canonical_bytes: bytes) -> dict[str, Any]:
    """Decode and validate canonical UTF-8 context bytes produced by `canonicalize_context`."""
    try:
        text = canonical_bytes.decode("utf-8")
        obj = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid canonical context JSON: {exc}") from exc
    if not isinstance(obj, dict) or obj.get("schema") != CONTEXT_SCHEMA:
        raise ValueError(f"Unexpected canonical context schema: expected {CONTEXT_SCHEMA!r}")
    if not isinstance(obj.get("messages"), list):
        raise ValueError("Canonical context missing 'messages' list")
    return obj


def estimate_token_count(payload: str | bytes) -> int:
    """Deterministic lexical token estimate (exact integer count over UTF-8 text)."""
    text = payload.decode("utf-8", errors="replace") if isinstance(payload, (bytes, bytearray)) else str(payload)
    return len(_TOKEN_RE.findall(text))


def split_canonical_chunks(
    data: bytes | bytearray | memoryview,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> list[tuple[int, int, bytes]]:
    """Split arbitrary canonical bytes into deterministic `(chunk_index, byte_offset, chunk_bytes)` slices.

    Empty inputs (`len == 0`) produce one canonical 0-byte chunk `(0, 0, b"")` so empty
    contexts remain representable with a valid Merkle tree and verifiable root.
    """
    cs = _validate_chunk_size(chunk_size)
    raw = bytes(data)
    if len(raw) == 0:
        return [(0, 0, b"")]
    chunks: list[tuple[int, int, bytes]] = []
    idx = 0
    for offset in range(0, len(raw), cs):
        chunks.append((idx, offset, raw[offset : offset + cs]))
        idx += 1
    return chunks


# ---------------------------------------------------------------------------
# Weight-Resident Preimage Builders (ALL Merkle preimages <= 120 B)
# ---------------------------------------------------------------------------

def build_leaf_preimage(chunk_index: int, byte_offset: int, chunk_len: int, chunk_cid: bytes) -> bytes:
    """Build 64-byte leaf preimage binding `(index, offset, length, chunk_cid)` (`<= 120 B`)."""
    idx = _require_exact_int(chunk_index, "chunk_index", minimum=0, maximum=MAX_UINT32)
    off = _require_exact_int(byte_offset, "byte_offset", minimum=0, maximum=MAX_UINT64)
    clen = _require_exact_int(chunk_len, "chunk_len", minimum=0, maximum=MAX_UINT32)
    if not isinstance(chunk_cid, (bytes, bytearray)) or len(chunk_cid) != 32:
        raise ValueError("chunk_cid must be exactly 32 bytes")
    # 16 B domain + 4 B idx + 8 B offset + 4 B len + 32 B chunk_cid = 64 B <= 120 B
    return LEAF_DOMAIN + struct.pack(">IQI", idx, off, clen) + bytes(chunk_cid)


def build_pad_preimage(pad_index: int) -> bytes:
    """Build 20-byte domain-separated padding leaf preimage (`<= 120 B`)."""
    idx = _require_exact_int(pad_index, "pad_index", minimum=0, maximum=MAX_UINT32)
    return PAD_DOMAIN + struct.pack(">I", idx)


def build_node_preimage(level: int, position: int, left_hash: bytes, right_hash: bytes) -> bytes:
    """Build 85-byte domain-separated internal node preimage (`<= 120 B`)."""
    lvl = _require_exact_int(level, "level", minimum=1, maximum=255)
    pos = _require_exact_int(position, "position", minimum=0, maximum=MAX_UINT32)
    if len(left_hash) != 32 or len(right_hash) != 32:
        raise ValueError("Internal node children must be exactly 32 bytes each")
    # 16 B domain + 1 B level + 4 B pos + 32 B left + 32 B right = 85 B <= 120 B
    return NODE_DOMAIN + struct.pack(">BI", lvl, pos) + left_hash + right_hash


def build_root_preimage(total_bytes: int, chunk_count: int, chunk_size: int, merkle_root: bytes) -> bytes:
    """Build 64-byte final `context_sha256` root preimage (`<= 120 B`)."""
    tb = _require_exact_int(total_bytes, "total_bytes", minimum=0, maximum=MAX_UINT64)
    cc = _require_exact_int(chunk_count, "chunk_count", minimum=1, maximum=MAX_UINT32)
    cs = _validate_chunk_size(chunk_size)
    if len(merkle_root) != 32:
        raise ValueError("merkle_root must be exactly 32 bytes")
    # 16 B domain + 8 B total_bytes + 4 B chunk_count + 4 B chunk_size + 32 B merkle_root = 64 B <= 120 B
    return ROOT_DOMAIN + struct.pack(">QII", tb, cc, cs) + merkle_root


# ---------------------------------------------------------------------------
# Core Data Models (Manifest, Proof, Verification Results)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ChunkRecord:
    chunk_index: int
    byte_offset: int
    byte_length: int
    chunk_cid: str
    leaf_hash: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_index": self.chunk_index,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
            "chunk_cid": self.chunk_cid,
            "leaf_hash": self.leaf_hash,
        }

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> ChunkRecord:
        if not isinstance(obj, dict):
            raise TypeError("ChunkRecord must be a dict")
        return cls(
            chunk_index=_require_exact_int(obj.get("chunk_index"), "chunk_index", minimum=0, maximum=MAX_UINT32),
            byte_offset=_require_exact_int(obj.get("byte_offset"), "byte_offset", minimum=0, maximum=MAX_UINT64),
            byte_length=_require_exact_int(obj.get("byte_length"), "byte_length", minimum=0, maximum=MAX_UINT32),
            chunk_cid=_require_hex32(obj.get("chunk_cid"), "chunk_cid"),
            leaf_hash=_require_hex32(obj.get("leaf_hash"), "leaf_hash"),
        )


@dataclass(frozen=True)
class ProofStep:
    level: int
    sibling_hash: str
    side: str  # "L" if sibling is left child, "R" if sibling is right child

    def to_dict(self) -> dict[str, Any]:
        return {
            "level": self.level,
            "sibling_hash": self.sibling_hash,
            "side": self.side,
        }

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> ProofStep:
        if not isinstance(obj, dict):
            raise TypeError("ProofStep must be a dict")
        side = str(obj.get("side", ""))
        if side not in ("L", "R"):
            raise ValueError(f"ProofStep side must be 'L' or 'R', got {side!r}")
        return cls(
            level=_require_exact_int(obj.get("level"), "level", minimum=1, maximum=255),
            sibling_hash=_require_hex32(obj.get("sibling_hash"), "sibling_hash"),
            side=side,
        )


@dataclass(frozen=True)
class ChunkInclusionProof:
    context_sha256: str
    merkle_root: str
    total_bytes: int
    chunk_count: int
    chunk_size: int
    chunk_index: int
    byte_offset: int
    byte_length: int
    chunk_cid: str
    leaf_hash: str
    steps: tuple[ProofStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": CAS_VERSION,
            "context_sha256": self.context_sha256,
            "merkle_root": self.merkle_root,
            "total_bytes": self.total_bytes,
            "chunk_count": self.chunk_count,
            "chunk_size": self.chunk_size,
            "chunk_index": self.chunk_index,
            "byte_offset": self.byte_offset,
            "byte_length": self.byte_length,
            "chunk_cid": self.chunk_cid,
            "leaf_hash": self.leaf_hash,
            "steps": [s.to_dict() for s in self.steps],
        }

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> ChunkInclusionProof:
        if not isinstance(obj, dict):
            raise TypeError("ChunkInclusionProof must be a dict")
        raw_steps = obj.get("steps")
        if not isinstance(raw_steps, list):
            raise TypeError("steps must be a list")
        return cls(
            context_sha256=_require_hex32(obj.get("context_sha256"), "context_sha256"),
            merkle_root=_require_hex32(obj.get("merkle_root"), "merkle_root"),
            total_bytes=_require_exact_int(obj.get("total_bytes"), "total_bytes", minimum=0, maximum=MAX_UINT64),
            chunk_count=_require_exact_int(obj.get("chunk_count"), "chunk_count", minimum=1, maximum=MAX_UINT32),
            chunk_size=_validate_chunk_size(obj.get("chunk_size")),
            chunk_index=_require_exact_int(obj.get("chunk_index"), "chunk_index", minimum=0, maximum=MAX_UINT32),
            byte_offset=_require_exact_int(obj.get("byte_offset"), "byte_offset", minimum=0, maximum=MAX_UINT64),
            byte_length=_require_exact_int(obj.get("byte_length"), "byte_length", minimum=0, maximum=MAX_UINT32),
            chunk_cid=_require_hex32(obj.get("chunk_cid"), "chunk_cid"),
            leaf_hash=_require_hex32(obj.get("leaf_hash"), "leaf_hash"),
            steps=tuple(ProofStep.from_dict(s) for s in raw_steps),
        )

    def to_bytes(self) -> bytes:
        """Compact lossless binary proof serialization (4 B magic + header + 34 B per step)."""
        out = bytearray()
        out.extend(PROOF_BINARY_MAGIC)
        out.extend(
            struct.pack(
                ">BQQIIIIB",
                PROOF_BINARY_VERSION,
                self.total_bytes,
                self.byte_offset,
                self.chunk_count,
                self.chunk_size,
                self.chunk_index,
                self.byte_length,
                len(self.steps),
            )
        )
        out.extend(bytes.fromhex(self.context_sha256))
        out.extend(bytes.fromhex(self.merkle_root))
        out.extend(bytes.fromhex(self.chunk_cid))
        out.extend(bytes.fromhex(self.leaf_hash))
        for step in self.steps:
            side_byte = 0 if step.side == "L" else 1
            out.extend(struct.pack(">BB", step.level, side_byte))
            out.extend(bytes.fromhex(step.sibling_hash))
        return bytes(out)

    @classmethod
    def from_bytes(cls, raw: bytes) -> ChunkInclusionProof:
        """Decode compact binary proof serialized by `to_bytes()`."""
        header_fmt = ">BQQIIIIB"
        header_len = 4 + struct.calcsize(header_fmt) + 128
        if len(raw) < header_len:
            raise ValueError(f"Truncated binary proof: {len(raw)} < {header_len}")
        if raw[:4] != PROOF_BINARY_MAGIC:
            raise ValueError("Invalid binary proof magic")
        pos = 4
        ver, total_bytes, byte_offset, chunk_count, chunk_size, chunk_index, byte_length, n_steps = struct.unpack(
            header_fmt, raw[pos : pos + struct.calcsize(header_fmt)]
        )
        if ver != PROOF_BINARY_VERSION:
            raise ValueError(f"Unsupported binary proof version: {ver}")
        pos += struct.calcsize(header_fmt)
        ctx_sha = raw[pos : pos + 32].hex()
        pos += 32
        m_root = raw[pos : pos + 32].hex()
        pos += 32
        c_cid = raw[pos : pos + 32].hex()
        pos += 32
        l_hash = raw[pos : pos + 32].hex()
        pos += 32
        expected_len = pos + n_steps * 34
        if len(raw) != expected_len:
            raise ValueError(f"Binary proof length mismatch: {len(raw)} != {expected_len}")
        steps: list[ProofStep] = []
        for _ in range(n_steps):
            lvl, side_b = struct.unpack(">BB", raw[pos : pos + 2])
            pos += 2
            if side_b not in (0, 1):
                raise ValueError(f"Invalid binary proof side byte: {side_b}")
            sib = raw[pos : pos + 32].hex()
            pos += 32
            steps.append(ProofStep(level=lvl, sibling_hash=sib, side="L" if side_b == 0 else "R"))
        return cls(
            context_sha256=ctx_sha,
            merkle_root=m_root,
            total_bytes=total_bytes,
            chunk_count=chunk_count,
            chunk_size=_validate_chunk_size(chunk_size),
            chunk_index=chunk_index,
            byte_offset=byte_offset,
            byte_length=byte_length,
            chunk_cid=c_cid,
            leaf_hash=l_hash,
            steps=tuple(steps),
        )

    @property
    def compact_byte_size(self) -> int:
        return len(self.to_bytes())


@dataclass(frozen=True)
class ContextManifest:
    version: str
    context_sha256: str
    merkle_root: str
    total_bytes: int
    chunk_size: int
    chunk_count: int
    padded_leaf_count: int
    tree_depth: int
    content_encoding: str
    estimated_tokens: int
    chunks: tuple[ChunkRecord, ...]

    def l1_commitment(self, *, cas_uri: str | None = None) -> dict[str, Any]:
        """Minimal L1 `p4i_job` commitment payload storing only the 32-byte `context_sha256` root."""
        ref: dict[str, Any] = {
            "context_sha256": self.context_sha256,
            "l1_root_bytes": 32,
            "offchain_bytes": self.total_bytes,
            "chunk_count": self.chunk_count,
            "chunk_size": self.chunk_size,
        }
        if cas_uri is not None:
            ref["cas_uri"] = str(cas_uri)
        return ref

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "context_sha256": self.context_sha256,
            "merkle_root": self.merkle_root,
            "total_bytes": self.total_bytes,
            "chunk_size": self.chunk_size,
            "chunk_count": self.chunk_count,
            "padded_leaf_count": self.padded_leaf_count,
            "tree_depth": self.tree_depth,
            "content_encoding": self.content_encoding,
            "estimated_tokens": self.estimated_tokens,
            "chunks": [c.to_dict() for c in self.chunks],
        }

    @classmethod
    def from_dict(cls, obj: dict[str, Any]) -> ContextManifest:
        if not isinstance(obj, dict):
            raise TypeError("ContextManifest must be a dict")
        ver = str(obj.get("version", ""))
        if ver != CAS_VERSION:
            raise ValueError(f"Unsupported manifest version: {ver!r}")
        raw_chunks = obj.get("chunks")
        if not isinstance(raw_chunks, list) or not raw_chunks:
            raise ValueError("ContextManifest must include a non-empty chunks list")
        return cls(
            version=ver,
            context_sha256=_require_hex32(obj.get("context_sha256"), "context_sha256"),
            merkle_root=_require_hex32(obj.get("merkle_root"), "merkle_root"),
            total_bytes=_require_exact_int(obj.get("total_bytes"), "total_bytes", minimum=0, maximum=MAX_UINT64),
            chunk_size=_validate_chunk_size(obj.get("chunk_size")),
            chunk_count=_require_exact_int(obj.get("chunk_count"), "chunk_count", minimum=1, maximum=MAX_UINT32),
            padded_leaf_count=_require_exact_int(
                obj.get("padded_leaf_count"), "padded_leaf_count", minimum=1, maximum=MAX_UINT32
            ),
            tree_depth=_require_exact_int(obj.get("tree_depth"), "tree_depth", minimum=0, maximum=32),
            content_encoding=str(obj.get("content_encoding", "raw-bytes")),
            estimated_tokens=_require_exact_int(
                obj.get("estimated_tokens", 0), "estimated_tokens", minimum=0, maximum=MAX_UINT64
            ),
            chunks=tuple(ChunkRecord.from_dict(c) for c in raw_chunks),
        )


@dataclass(frozen=True)
class ChunkVerificationResult:
    valid: bool
    error: str
    computed_chunk_cid: str
    computed_leaf_hash: str
    computed_merkle_root: str
    computed_context_sha256: str
    steps_verified: int
    in_weights: bool
    ablate_mode: str

    def __bool__(self) -> bool:
        return self.valid

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "error": self.error,
            "computed_chunk_cid": self.computed_chunk_cid,
            "computed_leaf_hash": self.computed_leaf_hash,
            "computed_merkle_root": self.computed_merkle_root,
            "computed_context_sha256": self.computed_context_sha256,
            "steps_verified": self.steps_verified,
            "in_weights": self.in_weights,
            "ablate_mode": self.ablate_mode,
        }


@dataclass(frozen=True)
class PeerBVerificationResult:
    verified: bool
    error: str
    expected_context_sha256: str
    computed_context_sha256: str
    computed_merkle_root: str
    chunks_verified: int
    total_bytes_verified: int
    bad_chunk_indices: tuple[int, ...]
    in_weights: bool
    ablate_mode: str
    canonical_bytes: bytes | None = None
    parsed_context: dict[str, Any] | None = None

    def __bool__(self) -> bool:
        return self.verified

    def to_dict(self, *, include_context: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "verified": self.verified,
            "error": self.error,
            "expected_context_sha256": self.expected_context_sha256,
            "computed_context_sha256": self.computed_context_sha256,
            "computed_merkle_root": self.computed_merkle_root,
            "chunks_verified": self.chunks_verified,
            "total_bytes_verified": self.total_bytes_verified,
            "bad_chunk_indices": list(self.bad_chunk_indices),
            "in_weights": self.in_weights,
            "ablate_mode": self.ablate_mode,
        }
        if include_context and self.parsed_context is not None:
            out["parsed_context"] = self.parsed_context
        return out


# ---------------------------------------------------------------------------
# Weight-Resident Binary Context Merkle Tree Builder & Offline Verifier
# ---------------------------------------------------------------------------

class ContextMerkleTree:
    """Canonical chunked binary Merkle tree computed strictly inside `sha256.*` weights."""

    def __init__(
        self,
        *,
        manifest: ContextManifest,
        chunks_bytes: tuple[bytes, ...],
        levels: tuple[tuple[bytes, ...], ...],
        ablate_mode: str,
    ) -> None:
        self.manifest = manifest
        self.chunks_bytes = chunks_bytes
        self.levels = levels
        self.ablate_mode = ablate_mode

    @property
    def context_sha256(self) -> str:
        return self.manifest.context_sha256

    @property
    def context_sha256_bytes(self) -> bytes:
        return bytes.fromhex(self.manifest.context_sha256)

    @property
    def merkle_root(self) -> str:
        return self.manifest.merkle_root

    @property
    def chunk_count(self) -> int:
        return self.manifest.chunk_count

    @property
    def depth(self) -> int:
        return self.manifest.tree_depth

    @property
    def total_bytes(self) -> int:
        return self.manifest.total_bytes

    @classmethod
    def build(
        cls,
        canonical_bytes: bytes | bytearray | memoryview,
        engine: WeightSHA256Engine,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        content_encoding: str = "raw-bytes",
    ) -> ContextMerkleTree:
        """Split canonical bytes into deterministic chunks and compute Merkle root strictly in weights."""
        cs = _validate_chunk_size(chunk_size)
        raw = bytes(canonical_bytes)
        sliced = split_canonical_chunks(raw, cs)
        chunk_count = len(sliced)
        padded_leaf_count = _next_power_of_two(chunk_count)
        depth = padded_leaf_count.bit_length() - 1

        chunk_payloads = tuple(item[2] for item in sliced)
        chunk_cids = engine.sha256_batch_full(chunk_payloads)

        leaf_preimages = [
            build_leaf_preimage(idx, off, len(payload), cid)
            for (idx, off, payload), cid in zip(sliced, chunk_cids)
        ]
        pad_preimages = [build_pad_preimage(j) for j in range(chunk_count, padded_leaf_count)]
        level0_hashes = engine.sha256_batch_bounded(leaf_preimages + pad_preimages)

        levels: list[tuple[bytes, ...]] = [tuple(level0_hashes)]
        cur = level0_hashes
        level_num = 1
        while len(cur) > 1:
            node_preimages = [
                build_node_preimage(level_num, pos, cur[2 * pos], cur[2 * pos + 1])
                for pos in range(len(cur) // 2)
            ]
            cur = engine.sha256_batch_bounded(node_preimages)
            levels.append(tuple(cur))
            level_num += 1

        merkle_root_b = cur[0]
        root_preimage = build_root_preimage(len(raw), chunk_count, cs, merkle_root_b)
        context_sha256_b = engine.sha256_bounded(root_preimage)

        chunk_records = tuple(
            ChunkRecord(
                chunk_index=idx,
                byte_offset=off,
                byte_length=len(payload),
                chunk_cid=cid.hex(),
                leaf_hash=lh.hex(),
            )
            for (idx, off, payload), cid, lh in zip(sliced, chunk_cids, level0_hashes[:chunk_count])
        )
        est_tokens = estimate_token_count(raw)
        manifest = ContextManifest(
            version=CAS_VERSION,
            context_sha256=context_sha256_b.hex(),
            merkle_root=merkle_root_b.hex(),
            total_bytes=len(raw),
            chunk_size=cs,
            chunk_count=chunk_count,
            padded_leaf_count=padded_leaf_count,
            tree_depth=depth,
            content_encoding=content_encoding,
            estimated_tokens=est_tokens,
            chunks=chunk_records,
        )
        return cls(
            manifest=manifest,
            chunks_bytes=chunk_payloads,
            levels=tuple(levels),
            ablate_mode=engine.ablate,
        )

    def get_proof(self, chunk_index: int) -> ChunkInclusionProof:
        """Generate a compact `O(log2 K)` inclusion proof for `chunk_index`."""
        idx = _require_exact_int(chunk_index, "chunk_index", minimum=0, maximum=self.chunk_count - 1)
        rec = self.manifest.chunks[idx]
        steps: list[ProofStep] = []
        pos = idx
        for lvl_idx in range(self.depth):
            level_nodes = self.levels[lvl_idx]
            if pos % 2 == 0:
                sib_hash = level_nodes[pos + 1]
                side = "R"
            else:
                sib_hash = level_nodes[pos - 1]
                side = "L"
            steps.append(ProofStep(level=lvl_idx + 1, sibling_hash=sib_hash.hex(), side=side))
            pos //= 2
        return ChunkInclusionProof(
            context_sha256=self.manifest.context_sha256,
            merkle_root=self.manifest.merkle_root,
            total_bytes=self.manifest.total_bytes,
            chunk_count=self.manifest.chunk_count,
            chunk_size=self.manifest.chunk_size,
            chunk_index=rec.chunk_index,
            byte_offset=rec.byte_offset,
            byte_length=rec.byte_length,
            chunk_cid=rec.chunk_cid,
            leaf_hash=rec.leaf_hash,
            steps=tuple(steps),
        )

    def all_proofs(self) -> list[ChunkInclusionProof]:
        return [self.get_proof(i) for i in range(self.chunk_count)]


def _validate_chunk_geometry(
    *,
    total_bytes: int,
    chunk_count: int,
    chunk_size: int,
    chunk_index: int,
    byte_offset: int,
    byte_length: int,
) -> str | None:
    """Validate deterministic chunk boundary geometry (catches truncation/padding/offset lies)."""
    if chunk_index < 0 or chunk_index >= chunk_count:
        return "chunk_index_out_of_range"
    expected_count = 1 if total_bytes == 0 else ((total_bytes + chunk_size - 1) // chunk_size)
    if chunk_count != expected_count:
        return "chunk_count_geometry_mismatch"
    expected_offset = chunk_index * chunk_size
    if byte_offset != expected_offset:
        return "byte_offset_mismatch"
    if total_bytes == 0:
        expected_len = 0
    elif chunk_index < chunk_count - 1:
        expected_len = chunk_size
    else:
        expected_len = total_bytes - expected_offset
    if byte_length != expected_len:
        return "chunk_length_geometry_mismatch"
    return None


def verify_chunk_inclusion(
    chunk_bytes: bytes | bytearray,
    proof: ChunkInclusionProof | dict[str, Any],
    expected_context_sha256: str | bytes,
    engine: WeightSHA256Engine,
) -> ChunkVerificationResult:
    """Verify a single chunk and its compact inclusion proof against an L1 32-byte `context_sha256`."""
    try:
        pr = ChunkInclusionProof.from_dict(proof) if isinstance(proof, dict) else proof
        if not isinstance(pr, ChunkInclusionProof):
            raise TypeError("proof must be ChunkInclusionProof or dict")
        if isinstance(expected_context_sha256, (bytes, bytearray)):
            if len(expected_context_sha256) != 32:
                raise ValueError("expected_context_sha256 bytes must be 32 bytes")
            exp_root_hex = bytes(expected_context_sha256).hex()
        else:
            exp_root_hex = _require_hex32(expected_context_sha256, "expected_context_sha256")
    except (TypeError, ValueError) as exc:
        return ChunkVerificationResult(
            valid=False,
            error=f"malformed_proof:{exc}",
            computed_chunk_cid="",
            computed_leaf_hash="",
            computed_merkle_root="",
            computed_context_sha256="",
            steps_verified=0,
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    raw_chunk = bytes(chunk_bytes)
    geom_err = _validate_chunk_geometry(
        total_bytes=pr.total_bytes,
        chunk_count=pr.chunk_count,
        chunk_size=pr.chunk_size,
        chunk_index=pr.chunk_index,
        byte_offset=pr.byte_offset,
        byte_length=pr.byte_length,
    )
    if geom_err is not None:
        return ChunkVerificationResult(
            valid=False,
            error=geom_err,
            computed_chunk_cid="",
            computed_leaf_hash="",
            computed_merkle_root="",
            computed_context_sha256="",
            steps_verified=0,
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    if len(raw_chunk) != pr.byte_length:
        return ChunkVerificationResult(
            valid=False,
            error="chunk_byte_length_mismatch",
            computed_chunk_cid="",
            computed_leaf_hash="",
            computed_merkle_root="",
            computed_context_sha256="",
            steps_verified=0,
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    padded_leaves = _next_power_of_two(pr.chunk_count)
    expected_depth = padded_leaves.bit_length() - 1
    if len(pr.steps) != expected_depth:
        return ChunkVerificationResult(
            valid=False,
            error="proof_depth_mismatch",
            computed_chunk_cid="",
            computed_leaf_hash="",
            computed_merkle_root="",
            computed_context_sha256="",
            steps_verified=0,
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    # 1. Recompute chunk_cid & leaf_hash strictly in sha256.* weights
    cid_b = engine.sha256_full(raw_chunk)
    leaf_b = engine.sha256_bounded(
        build_leaf_preimage(pr.chunk_index, pr.byte_offset, len(raw_chunk), cid_b)
    )

    # 2. Walk binary Merkle authentication path strictly in sha256.* weights
    cur = leaf_b
    pos = pr.chunk_index
    for step_idx, step in enumerate(pr.steps):
        expected_lvl = step_idx + 1
        if step.level != expected_lvl:
            return ChunkVerificationResult(
                valid=False,
                error="proof_level_sequence_mismatch",
                computed_chunk_cid=cid_b.hex(),
                computed_leaf_hash=leaf_b.hex(),
                computed_merkle_root="",
                computed_context_sha256="",
                steps_verified=step_idx,
                in_weights=True,
                ablate_mode=engine.ablate,
            )
        expected_side = "R" if (pos % 2 == 0) else "L"
        if step.side != expected_side:
            return ChunkVerificationResult(
                valid=False,
                error="proof_side_parity_mismatch",
                computed_chunk_cid=cid_b.hex(),
                computed_leaf_hash=leaf_b.hex(),
                computed_merkle_root="",
                computed_context_sha256="",
                steps_verified=step_idx,
                in_weights=True,
                ablate_mode=engine.ablate,
            )
        sib_b = bytes.fromhex(step.sibling_hash)
        parent_pos = pos // 2
        left_b, right_b = (cur, sib_b) if step.side == "R" else (sib_b, cur)
        cur = engine.sha256_bounded(build_node_preimage(expected_lvl, parent_pos, left_b, right_b))
        pos = parent_pos

    computed_merkle_root_b = cur
    computed_ctx_sha_b = engine.sha256_bounded(
        build_root_preimage(pr.total_bytes, pr.chunk_count, pr.chunk_size, computed_merkle_root_b)
    )

    exp_root_b = bytes.fromhex(exp_root_hex)
    if not _ct_bytes_equal(cid_b, bytes.fromhex(pr.chunk_cid)):
        err = "chunk_cid_mismatch"
    elif not _ct_bytes_equal(leaf_b, bytes.fromhex(pr.leaf_hash)):
        err = "leaf_hash_mismatch"
    elif not _ct_bytes_equal(computed_merkle_root_b, bytes.fromhex(pr.merkle_root)):
        err = "merkle_root_mismatch"
    elif not _ct_bytes_equal(computed_ctx_sha_b, exp_root_b):
        err = "context_sha256_mismatch"
    else:
        err = ""

    return ChunkVerificationResult(
        valid=(err == ""),
        error=err,
        computed_chunk_cid=cid_b.hex(),
        computed_leaf_hash=leaf_b.hex(),
        computed_merkle_root=computed_merkle_root_b.hex(),
        computed_context_sha256=computed_ctx_sha_b.hex(),
        steps_verified=len(pr.steps),
        in_weights=True,
        ablate_mode=engine.ablate,
    )


# ---------------------------------------------------------------------------
# Content-Addressed Chunked Context Store (In-Memory or Atomic Disk-Backed)
# ---------------------------------------------------------------------------

class ContextCASStore:
    """Content-Addressed Chunked Context Merkle Store with cross-turn chunk deduplication.

    Chunks are stored strictly by `chunk_cid = SHA256_weights(chunk_bytes)`.
    Manifests are indexed by `context_sha256` (32-byte L1 root).
    """

    def __init__(
        self,
        engine: WeightSHA256Engine,
        *,
        store_dir: Path | str | None = None,
    ) -> None:
        self.engine = engine
        self.store_dir = Path(store_dir).resolve() if store_dir is not None else None
        self._chunks: dict[str, bytes] = {}
        self._manifests: dict[str, ContextManifest] = {}
        self._trees: dict[str, ContextMerkleTree] = {}
        self._dedup_chunk_hits = 0
        self._dedup_bytes_saved = 0
        if self.store_dir is not None:
            (self.store_dir / "chunks").mkdir(parents=True, exist_ok=True)
            (self.store_dir / "manifests").mkdir(parents=True, exist_ok=True)

    def _chunk_path(self, chunk_cid: str) -> Path:
        assert self.store_dir is not None
        return self.store_dir / "chunks" / chunk_cid[:2] / f"{chunk_cid}.bin"

    def _manifest_path(self, context_sha256: str) -> Path:
        assert self.store_dir is not None
        return self.store_dir / "manifests" / f"{context_sha256}.json"

    def _put_chunk_raw(self, chunk_cid: str, payload: bytes) -> bool:
        """Store immutable chunk by `chunk_cid`; returns True if newly inserted, False if deduplicated."""
        already_exists = chunk_cid in self._chunks
        if not already_exists and self.store_dir is not None:
            already_exists = self._chunk_path(chunk_cid).is_file()
        if already_exists:
            self._chunks[chunk_cid] = payload
            self._dedup_chunk_hits += 1
            self._dedup_bytes_saved += len(payload)
            return False
        self._chunks[chunk_cid] = payload
        if self.store_dir is not None:
            _atomic_write_bytes(self._chunk_path(chunk_cid), payload)
        return True

    def put_bytes(
        self,
        data: bytes | bytearray | memoryview,
        *,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        content_encoding: str = "raw-bytes",
    ) -> ContextMerkleTree:
        """Chunk, hash strictly in `sha256.*` weights, deduplicate, and store a byte payload."""
        tree = ContextMerkleTree.build(
            data,
            self.engine,
            chunk_size=chunk_size,
            content_encoding=content_encoding,
        )
        for rec, payload in zip(tree.manifest.chunks, tree.chunks_bytes):
            self._put_chunk_raw(rec.chunk_cid, payload)
        self._manifests[tree.context_sha256] = tree.manifest
        self._trees[tree.context_sha256] = tree
        if self.store_dir is not None:
            manifest_bytes = json.dumps(
                tree.manifest.to_dict(), sort_keys=True, separators=(",", ":"), ensure_ascii=False
            ).encode("utf-8")
            _atomic_write_bytes(self._manifest_path(tree.context_sha256), manifest_bytes)
        return tree

    def put_context(
        self,
        messages: Sequence[dict[str, Any]],
        *,
        tool_transcript: Sequence[dict[str, Any]] | str | None = None,
        decoding_spec: dict[str, Any] | None = None,
        metadata: dict[str, Any] | None = None,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> ContextMerkleTree:
        """Canonicalize a conversation + tool transcript, build its Merkle tree, and store in CAS."""
        canonical = canonicalize_context(
            messages,
            tool_transcript=tool_transcript,
            decoding_spec=decoding_spec,
            metadata=metadata,
        )
        return self.put_bytes(canonical, chunk_size=chunk_size, content_encoding="canonical-json-utf8")

    def has_chunk(self, chunk_cid: str) -> bool:
        cid = _require_hex32(chunk_cid, "chunk_cid")
        if cid in self._chunks:
            return True
        return self.store_dir is not None and self._chunk_path(cid).is_file()

    def get_chunk(self, chunk_cid: str) -> bytes:
        cid = _require_hex32(chunk_cid, "chunk_cid")
        if cid in self._chunks:
            return self._chunks[cid]
        if self.store_dir is not None:
            p = self._chunk_path(cid)
            if p.is_file():
                data = p.read_bytes()
                self._chunks[cid] = data
                return data
        raise KeyError(f"chunk_not_found:{cid}")

    def has_manifest(self, context_sha256: str) -> bool:
        root = _require_hex32(context_sha256, "context_sha256")
        if root in self._manifests:
            return True
        return self.store_dir is not None and self._manifest_path(root).is_file()

    def get_manifest(self, context_sha256: str) -> ContextManifest:
        root = _require_hex32(context_sha256, "context_sha256")
        if root in self._manifests:
            return self._manifests[root]
        if self.store_dir is not None:
            p = self._manifest_path(root)
            if p.is_file():
                m = ContextManifest.from_dict(json.loads(p.read_text(encoding="utf-8")))
                self._manifests[root] = m
                return m
        raise KeyError(f"manifest_not_found:{root}")

    def get_proof(self, context_sha256: str, chunk_index: int) -> ChunkInclusionProof:
        """Fetch or reconstruct a chunk inclusion proof for a stored `context_sha256`."""
        root = _require_hex32(context_sha256, "context_sha256")
        tree = self._trees.get(root)
        if tree is None:
            manifest = self.get_manifest(root)
            raw = b"".join(self.get_chunk(c.chunk_cid) for c in manifest.chunks)
            tree = ContextMerkleTree.build(
                raw,
                self.engine,
                chunk_size=manifest.chunk_size,
                content_encoding=manifest.content_encoding,
            )
            self._trees[root] = tree
        return tree.get_proof(chunk_index)

    def stats(self) -> dict[str, int]:
        unique_chunks = len(self._chunks)
        unique_bytes = sum(len(v) for v in self._chunks.values())
        if self.store_dir is not None:
            disk_chunks = list((self.store_dir / "chunks").rglob("*.bin"))
            if len(disk_chunks) > unique_chunks:
                unique_chunks = len(disk_chunks)
                unique_bytes = sum(p.stat().st_size for p in disk_chunks)
        return {
            "unique_chunks": unique_chunks,
            "unique_chunk_bytes": unique_bytes,
            "manifests_stored": len(self._manifests),
            "dedup_chunk_hits": self._dedup_chunk_hits,
            "dedup_bytes_saved": self._dedup_bytes_saved,
        }


# ---------------------------------------------------------------------------
# Verifier Peer B Fail-Closed Fetch & Full-Context Reassembly Engine
# ---------------------------------------------------------------------------

def build_l1_p4i_job_commitment(
    manifest: ContextManifest,
    *,
    job_id: str,
    advertised_model_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    cas_uri: str | None = None,
) -> dict[str, Any]:
    """Construct a compact L1 `p4i_job` header storing ONLY the 32-byte `context_sha256` root."""
    w_sha = _require_hex32(model_weights_sha256, "model_weights_sha256")
    t_sha = _require_hex32(chat_template_sha256, "chat_template_sha256")
    l1_header = {
        "v": "p4i/v2",
        "op": "job",
        "job_id": str(job_id),
        "advertised_model_id": str(advertised_model_id),
        "model_weights_sha256": w_sha,
        "chat_template_sha256": t_sha,
        "context_sha256": manifest.context_sha256,
        "context_bytes": manifest.total_bytes,
        "context_chunk_count": manifest.chunk_count,
        "context_chunk_size": manifest.chunk_size,
    }
    if cas_uri is not None:
        l1_header["context_cas_uri"] = str(cas_uri)
    return l1_header


def verify_and_reassemble_for_reexec(
    l1_context_sha256: str | bytes,
    *,
    manifest: ContextManifest | dict[str, Any],
    chunk_fetcher: Callable[[str], bytes],
    engine: WeightSHA256Engine,
    parse_structured_context: bool = True,
) -> PeerBVerificationResult:
    """Verifier Peer B: fetch every chunk from an untrusted CAS provider and verify every byte in weights.

    Fail-closed guarantee:
      Returns `verified=True` and populated `canonical_bytes` / `parsed_context` ONLY if:
        1. Every chunk geometry field `(index, offset, byte_length, total_bytes, chunk_size)`
           matches canonical deterministic chunking with zero gaps or truncation.
        2. Every chunk is fetched and matches its exact `chunk_cid = SHA256_weights(chunk_bytes)`.
        3. Every leaf hash, padding leaf, binary Merkle node, `merkle_root`, and final
           `context_sha256` recomputed strictly inside `sha256.*` weights matches the
           L1 `p4i_job` 32-byte `l1_context_sha256` in constant time.
    """
    try:
        if isinstance(l1_context_sha256, (bytes, bytearray)):
            if len(l1_context_sha256) != 32:
                raise ValueError("l1_context_sha256 bytes must be 32 bytes")
            exp_root_hex = bytes(l1_context_sha256).hex()
        else:
            exp_root_hex = _require_hex32(l1_context_sha256, "l1_context_sha256")
        man = ContextManifest.from_dict(manifest) if isinstance(manifest, dict) else manifest
        if not isinstance(man, ContextManifest):
            raise TypeError("manifest must be ContextManifest or dict")
    except (TypeError, ValueError) as exc:
        return PeerBVerificationResult(
            verified=False,
            error=f"malformed_manifest:{exc}",
            expected_context_sha256="",
            computed_context_sha256="",
            computed_merkle_root="",
            chunks_verified=0,
            total_bytes_verified=0,
            bad_chunk_indices=(),
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    # 1. Validate manifest structural geometry before hashing
    if len(man.chunks) != man.chunk_count:
        return PeerBVerificationResult(
            verified=False,
            error="manifest_chunk_count_mismatch",
            expected_context_sha256=exp_root_hex,
            computed_context_sha256="",
            computed_merkle_root="",
            chunks_verified=0,
            total_bytes_verified=0,
            bad_chunk_indices=(),
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    expected_padded = _next_power_of_two(man.chunk_count)
    expected_depth = expected_padded.bit_length() - 1
    if man.padded_leaf_count != expected_padded or man.tree_depth != expected_depth:
        return PeerBVerificationResult(
            verified=False,
            error="manifest_tree_shape_mismatch",
            expected_context_sha256=exp_root_hex,
            computed_context_sha256="",
            computed_merkle_root="",
            chunks_verified=0,
            total_bytes_verified=0,
            bad_chunk_indices=(),
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    sum_lengths = 0
    for expected_idx, rec in enumerate(man.chunks):
        geom_err = _validate_chunk_geometry(
            total_bytes=man.total_bytes,
            chunk_count=man.chunk_count,
            chunk_size=man.chunk_size,
            chunk_index=rec.chunk_index,
            byte_offset=rec.byte_offset,
            byte_length=rec.byte_length,
        )
        if rec.chunk_index != expected_idx or geom_err is not None:
            return PeerBVerificationResult(
                verified=False,
                error=geom_err or "manifest_chunk_order_mismatch",
                expected_context_sha256=exp_root_hex,
                computed_context_sha256="",
                computed_merkle_root="",
                chunks_verified=0,
                total_bytes_verified=0,
                bad_chunk_indices=(expected_idx,),
                in_weights=True,
                ablate_mode=engine.ablate,
            )
        sum_lengths += rec.byte_length

    if sum_lengths != man.total_bytes:
        return PeerBVerificationResult(
            verified=False,
            error="manifest_total_bytes_mismatch",
            expected_context_sha256=exp_root_hex,
            computed_context_sha256="",
            computed_merkle_root="",
            chunks_verified=0,
            total_bytes_verified=0,
            bad_chunk_indices=(),
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    # 2. Fetch every chunk from untrusted provider and verify exact byte lengths
    fetched_chunks: list[bytes] = []
    bad_len_indices: list[int] = []
    for rec in man.chunks:
        try:
            payload = chunk_fetcher(rec.chunk_cid)
        except Exception:
            return PeerBVerificationResult(
                verified=False,
                error="missing_chunk",
                expected_context_sha256=exp_root_hex,
                computed_context_sha256="",
                computed_merkle_root="",
                chunks_verified=len(fetched_chunks),
                total_bytes_verified=sum(len(c) for c in fetched_chunks),
                bad_chunk_indices=(rec.chunk_index,),
                in_weights=True,
                ablate_mode=engine.ablate,
            )
        if not isinstance(payload, (bytes, bytearray)):
            return PeerBVerificationResult(
                verified=False,
                error="invalid_chunk_type",
                expected_context_sha256=exp_root_hex,
                computed_context_sha256="",
                computed_merkle_root="",
                chunks_verified=len(fetched_chunks),
                total_bytes_verified=sum(len(c) for c in fetched_chunks),
                bad_chunk_indices=(rec.chunk_index,),
                in_weights=True,
                ablate_mode=engine.ablate,
            )
        b_payload = bytes(payload)
        if len(b_payload) != rec.byte_length:
            bad_len_indices.append(rec.chunk_index)
        fetched_chunks.append(b_payload)

    if bad_len_indices:
        return PeerBVerificationResult(
            verified=False,
            error="chunk_byte_length_mismatch",
            expected_context_sha256=exp_root_hex,
            computed_context_sha256="",
            computed_merkle_root="",
            chunks_verified=man.chunk_count - len(bad_len_indices),
            total_bytes_verified=0,
            bad_chunk_indices=tuple(bad_len_indices),
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    # 3. Recompute EVERY chunk_cid, leaf_hash, Merkle node, and context_sha256 strictly in weights!
    computed_cids = engine.sha256_batch_full(fetched_chunks)
    bad_cid_indices = [
        rec.chunk_index
        for rec, got_cid in zip(man.chunks, computed_cids)
        if not _ct_bytes_equal(got_cid, bytes.fromhex(rec.chunk_cid))
    ]

    leaf_preimages = [
        build_leaf_preimage(rec.chunk_index, rec.byte_offset, len(payload), got_cid)
        for rec, payload, got_cid in zip(man.chunks, fetched_chunks, computed_cids)
    ]
    pad_preimages = [build_pad_preimage(j) for j in range(man.chunk_count, expected_padded)]
    level_nodes = engine.sha256_batch_bounded(leaf_preimages + pad_preimages)

    bad_leaf_indices = [
        rec.chunk_index
        for rec, got_leaf in zip(man.chunks, level_nodes[: man.chunk_count])
        if not _ct_bytes_equal(got_leaf, bytes.fromhex(rec.leaf_hash))
    ]

    cur = level_nodes
    lvl = 1
    while len(cur) > 1:
        node_preimages = [
            build_node_preimage(lvl, pos, cur[2 * pos], cur[2 * pos + 1])
            for pos in range(len(cur) // 2)
        ]
        cur = engine.sha256_batch_bounded(node_preimages)
        lvl += 1

    computed_merkle_b = cur[0]
    computed_ctx_b = engine.sha256_bounded(
        build_root_preimage(man.total_bytes, man.chunk_count, man.chunk_size, computed_merkle_b)
    )

    exp_root_b = bytes.fromhex(exp_root_hex)
    bad_all = tuple(sorted(set(bad_cid_indices) | set(bad_leaf_indices)))

    if bad_cid_indices:
        err = "chunk_cid_mismatch"
    elif bad_leaf_indices:
        err = "leaf_hash_mismatch"
    elif not _ct_bytes_equal(computed_merkle_b, bytes.fromhex(man.merkle_root)):
        err = "merkle_root_mismatch"
    elif not _ct_bytes_equal(computed_ctx_b, exp_root_b):
        err = "context_sha256_mismatch"
    else:
        err = ""

    if err:
        return PeerBVerificationResult(
            verified=False,
            error=err,
            expected_context_sha256=exp_root_hex,
            computed_context_sha256=computed_ctx_b.hex(),
            computed_merkle_root=computed_merkle_b.hex(),
            chunks_verified=man.chunk_count - len(bad_all),
            total_bytes_verified=0,
            bad_chunk_indices=bad_all,
            in_weights=True,
            ablate_mode=engine.ablate,
        )

    reassembled = b"".join(fetched_chunks)
    parsed: dict[str, Any] | None = None
    if parse_structured_context and man.content_encoding == "canonical-json-utf8":
        try:
            parsed = parse_canonical_context(reassembled)
        except ValueError as exc:
            return PeerBVerificationResult(
                verified=False,
                error=f"invalid_reassembled_json:{exc}",
                expected_context_sha256=exp_root_hex,
                computed_context_sha256=computed_ctx_b.hex(),
                computed_merkle_root=computed_merkle_b.hex(),
                chunks_verified=man.chunk_count,
                total_bytes_verified=len(reassembled),
                bad_chunk_indices=(),
                in_weights=True,
                ablate_mode=engine.ablate,
            )

    return PeerBVerificationResult(
        verified=True,
        error="",
        expected_context_sha256=exp_root_hex,
        computed_context_sha256=computed_ctx_b.hex(),
        computed_merkle_root=computed_merkle_b.hex(),
        chunks_verified=man.chunk_count,
        total_bytes_verified=len(reassembled),
        bad_chunk_indices=(),
        in_weights=True,
        ablate_mode=engine.ablate,
        canonical_bytes=reassembled,
        parsed_context=parsed,
    )


# ---------------------------------------------------------------------------
# Deterministic 32K+ Token Conversation Generator & `--ablate=round` Proof
# ---------------------------------------------------------------------------

def generate_large_context(
    *,
    target_tokens: int = 34_000,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Build a deterministic 32K+ token conversation + pinned tool transcript for testing & demos."""
    t_target = _require_exact_int(target_tokens, "target_tokens", minimum=100, maximum=250_000)
    messages: list[dict[str, Any]] = [
        {
            "role": "system",
            "content": (
                "You are a deterministic same-as-advertised verifier peer. "
                "Verify every byte of context and tool responses before producing output."
            ),
        }
    ]
    tool_transcript: list[dict[str, Any]] = []
    decoding_spec = {
        "temperature": 0,
        "top_k": 1,
        "seed": 42,
        "max_tokens": 256,
        "reasoning_budget": 512,
    }

    turn = 0
    approx_tokens = estimate_token_count(messages[0]["content"]) + 16
    while approx_tokens < t_target:
        turn += 1
        user_body = (
            f"Turn {turn:04d}: Inspect pinned ledger checkpoint height={100_000 + turn} "
            f"slot={turn % 16} epoch={turn // 16}. Confirm chunk boundary determinism across "
            f"multi-turn context windows and verify read-only tool transcript continuity "
            f"for audit record rec-{turn:05d} with deterministic payload segment "
            f"alpha-{turn:04d} beta-{turn * 3:05d} gamma-{turn * 7:05d} delta-{turn * 11:05d}."
        )
        asst_body = (
            f"Verified checkpoint height={100_000 + turn} for rec-{turn:05d}. "
            f"Observed consistent canonical framing, deterministic integer counters "
            f"(index={turn}, offset_hint={turn * 256}, parity={turn % 2}), and matching "
            f"read-only tool response anchoring with zero unauthorized mutations."
        )
        messages.append({"role": "user", "content": user_body})
        messages.append({"role": "assistant", "content": asst_body})
        approx_tokens += estimate_token_count(user_body) + estimate_token_count(asst_body) + 12
        if turn % 8 == 0:
            tool_rec = {
                "call_index": len(tool_transcript),
                "tool": "get_checkpoint_summary",
                "anchor_height": 100_000 + turn,
                "arguments": {"record": f"rec-{turn:05d}", "slot": turn % 16},
                "response": {
                    "status": "ok",
                    "record": f"rec-{turn:05d}",
                    "checksum_slot": (turn * 131) % 65_535,
                },
            }
            tool_transcript.append(tool_rec)
            approx_tokens += 48

    return messages, tool_transcript, decoding_spec


def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> dict[str, Any]:
    """Causally prove disabling `sha256.round` (or chosen stage) breaks CAS context verification."""
    if not ablate or ablate not in VALID_ABLATIONS:
        raise ValueError(f"ablate must be a non-empty stage in {VALID_ABLATIONS[1:]}, got {ablate!r}")

    msgs, tools, dspec = generate_large_context(target_tokens=1_200)
    canonical = canonicalize_context(msgs, tool_transcript=tools, decoding_spec=dspec)

    with WeightSHA256Engine(shard_path, ablate="") as intact_eng:
        nist_intact = intact_eng.self_test()
        store = ContextCASStore(intact_eng)
        tree = store.put_bytes(canonical, chunk_size=chunk_size, content_encoding="canonical-json-utf8")
        intact_peer_b = verify_and_reassemble_for_reexec(
            tree.context_sha256,
            manifest=tree.manifest,
            chunk_fetcher=store.get_chunk,
            engine=intact_eng,
        )
        proofs = tree.all_proofs()
        intact_proofs_passed = sum(
            1
            for pr, chunk_b in zip(proofs, tree.chunks_bytes)
            if verify_chunk_inclusion(chunk_b, pr, tree.context_sha256, intact_eng).valid
        )

    with WeightSHA256Engine(shard_path, ablate=ablate) as ablated_eng:
        nist_ablated = ablated_eng.self_test()
        ablated_peer_b = verify_and_reassemble_for_reexec(
            tree.context_sha256,
            manifest=tree.manifest,
            chunk_fetcher=store.get_chunk,
            engine=ablated_eng,
        )
        ablated_proofs_passed = sum(
            1
            for pr, chunk_b in zip(proofs, tree.chunks_bytes)
            if verify_chunk_inclusion(chunk_b, pr, tree.context_sha256, ablated_eng).valid
        )
        ablated_rebuilt = ContextMerkleTree.build(
            canonical,
            ablated_eng,
            chunk_size=chunk_size,
            content_encoding="canonical-json-utf8",
        )

    ablation_broke = (
        nist_intact["passed"]
        and not nist_ablated["passed"]
        and intact_peer_b.verified
        and not ablated_peer_b.verified
        and intact_proofs_passed == tree.chunk_count
        and ablated_proofs_passed == 0
        and tree.context_sha256 != ablated_rebuilt.context_sha256
    )

    return {
        "proof_passed": ablation_broke,
        "ablate": ablate,
        "chunk_count": tree.chunk_count,
        "total_bytes": tree.total_bytes,
        "intact_context_sha256": tree.context_sha256,
        "ablated_context_sha256": ablated_rebuilt.context_sha256,
        "nist_self_test_intact": nist_intact["passed"],
        "nist_self_test_ablated": nist_ablated["passed"],
        "peer_b_intact_verified": intact_peer_b.verified,
        "peer_b_ablated_verified": ablated_peer_b.verified,
        "peer_b_ablated_error": ablated_peer_b.error,
        "intact_inclusion_passed": intact_proofs_passed,
        "ablated_inclusion_passed": ablated_proofs_passed,
        "ablation_broke_verification": ablation_broke,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def _cli_demo(args: argparse.Namespace) -> int:
    if args.ablate:
        rep = run_ablation_proof(args.shard, ablate=args.ablate, chunk_size=args.chunk_size)
        print(json.dumps(rep, indent=2, sort_keys=True))
        return 0 if rep["proof_passed"] else 1

    msgs, tools, dspec = generate_large_context(target_tokens=args.target_tokens)
    with WeightSHA256Engine(args.shard, ablate="") as eng:
        st = eng.self_test()
        store = ContextCASStore(eng)
        tree = store.put_context(
            msgs,
            tool_transcript=tools,
            decoding_spec=dspec,
            chunk_size=args.chunk_size,
        )
        peer_b = verify_and_reassemble_for_reexec(
            tree.context_sha256,
            manifest=tree.manifest,
            chunk_fetcher=store.get_chunk,
            engine=eng,
        )
        sample_proof = tree.get_proof(tree.chunk_count // 2)
        sample_ver = verify_chunk_inclusion(
            tree.chunks_bytes[sample_proof.chunk_index],
            sample_proof,
            tree.context_sha256,
            eng,
        )
        l1_ref = tree.manifest.l1_commitment()
        report = {
            "mode": "demo",
            "nist_self_test_passed": st["passed"],
            "hashlib_loaded": st["hashlib_loaded"],
            "shard": eng.shard_info(),
            "context_sha256": tree.context_sha256,
            "merkle_root": tree.merkle_root,
            "total_bytes": tree.total_bytes,
            "estimated_tokens": tree.manifest.estimated_tokens,
            "chunk_size": tree.manifest.chunk_size,
            "chunk_count": tree.chunk_count,
            "tree_depth": tree.depth,
            "l1_commitment": l1_ref,
            "l1_compression_ratio_x": tree.total_bytes // 32,
            "sample_inclusion_proof_binary_bytes": sample_proof.compact_byte_size,
            "sample_inclusion_valid": sample_ver.valid,
            "peer_b_full_context_verified": peer_b.verified,
            "peer_b_chunks_verified": peer_b.chunks_verified,
            "weight_sha256_blocks": eng.compression_blocks,
        }
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if (st["passed"] and peer_b.verified and sample_ver.valid) else 1


def _cli_store(args: argparse.Namespace) -> int:
    raw = Path(args.input).read_bytes()
    with WeightSHA256Engine(args.shard, ablate="") as eng:
        store = ContextCASStore(eng, store_dir=args.store)
        tree = store.put_bytes(raw, chunk_size=args.chunk_size)
        out = {
            "stored": True,
            "context_sha256": tree.context_sha256,
            "merkle_root": tree.merkle_root,
            "total_bytes": tree.total_bytes,
            "chunk_count": tree.chunk_count,
            "chunk_size": tree.manifest.chunk_size,
            "tree_depth": tree.depth,
            "stats": store.stats(),
        }
        print(json.dumps(out, indent=2, sort_keys=True))
        return 0


def _cli_verify_context(args: argparse.Namespace) -> int:
    with WeightSHA256Engine(args.shard, ablate=args.ablate) as eng:
        store = ContextCASStore(eng, store_dir=args.store)
        manifest = store.get_manifest(args.root)
        res = verify_and_reassemble_for_reexec(
            args.root,
            manifest=manifest,
            chunk_fetcher=store.get_chunk,
            engine=eng,
            parse_structured_context=False,
        )
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return 0 if res.verified else 1


def _cli_verify_proof(args: argparse.Namespace) -> int:
    proof_obj = json.loads(Path(args.proof).read_text(encoding="utf-8"))
    chunk_bytes = Path(args.chunk).read_bytes()
    expected_root = args.root or proof_obj.get("context_sha256", "")
    with WeightSHA256Engine(args.shard, ablate=args.ablate) as eng:
        res = verify_chunk_inclusion(chunk_bytes, proof_obj, expected_root, eng)
        print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        return 0 if res.valid else 1


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Weight-resident Content-Addressed Chunked Context Merkle Store (p4i-context-cas)."
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--ablate",
        default="",
        choices=list(VALID_ABLATIONS),
        help="Optional SHA-256 weight ablation stage (e.g. --ablate=round for causal break proof)",
    )
    parser.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE, help="Canonical chunk size in bytes")
    parser.add_argument("--target-tokens", type=int, default=34_000, help="Target tokens for built-in demo context")

    sub = parser.add_subparsers(dest="command")

    p_store = sub.add_parser("store", help="Chunk and store an input file into a CAS directory")
    p_store.add_argument("--input", required=True, help="Path to input context file")
    p_store.add_argument("--store", required=True, help="Directory for CAS chunks and manifests")
    p_store.add_argument("--shard", default=None)
    p_store.add_argument("--chunk-size", type=int, default=DEFAULT_CHUNK_SIZE)

    p_vc = sub.add_parser("verify-context", help="Verifier Peer B full-context fetch and verify")
    p_vc.add_argument("--root", required=True, help="Expected 32-byte L1 context_sha256 hex")
    p_vc.add_argument("--store", required=True, help="Directory containing CAS chunks and manifests")
    p_vc.add_argument("--shard", default=None)
    p_vc.add_argument("--ablate", default="", choices=list(VALID_ABLATIONS))

    p_vp = sub.add_parser("verify-proof", help="Verify a single chunk against an inclusion proof JSON")
    p_vp.add_argument("--proof", required=True, help="Path to ChunkInclusionProof JSON")
    p_vp.add_argument("--chunk", required=True, help="Path to raw chunk bytes")
    p_vp.add_argument("--root", default="", help="Optional expected L1 context_sha256 hex")
    p_vp.add_argument("--shard", default=None)
    p_vp.add_argument("--ablate", default="", choices=list(VALID_ABLATIONS))

    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "store":
        return _cli_store(args)
    if args.command == "verify-context":
        return _cli_verify_context(args)
    if args.command == "verify-proof":
        return _cli_verify_proof(args)
    return _cli_demo(args)


if __name__ == "__main__":
    raise SystemExit(main())
