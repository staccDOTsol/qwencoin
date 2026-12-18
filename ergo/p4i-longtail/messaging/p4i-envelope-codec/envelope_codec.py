#!/usr/bin/env python3
"""Compact Binary (`P4I2`) + Canonical JSON `p4i/v2` Wire Codec & Taproot Witness Sizer.

Pure Python standard library + NumPy only, ZERO `hashlib` / `hmac` imports (passes
strict 9-module crypto module poisoning). Computes weight-resident `envelope_sha256`
strictly through `artifacts/model-qwencoin-circuits.safetensors` (`sha256.*` sparse
predicate-step weight tensors, 252 tensors, canonical SHA-256 `140d1f59...a4da`).

Supported `p4i/v2` consensus & messaging operations (all 8 ops):
  0x01 `job`          — Buyer inference request anchored to block height/hash & context root
  0x02 `commit`       — Sealed commit-reveal commitment + VRF selection ticket
  0x03 `reveal`       — Opening of sealed commit with salt, output/logprob/tool/prefix roots
  0x04 `reexec`       — Independent same-as-advertised peer re-execution verdict
  0x05 `dispute_step` — Interactive log2(T) token bisection & single-step fraud proof
  0x06 `settle`       — Exact-integer zero-sum settlement receipt (`supply_drift == 0`)
  0x07 `slash`        — Multi-party fraud-proof slash receipt (`supply_drift == 0`)
  0x08 `provider`     — Zero-tunnel provider model/shard/bond advertisement

Wire Framing (`P4I2`, zero malleability):
  Bytes 0..3 : ASCII magic `b"P4I2"`
  Byte  4    : wire version `0x02`
  Byte  5    : op code `0x01..0x08`
  Byte  6    : common_flags (`bit0=HAS_SIG`, `bit1=HAS_PARENT_INSCRIPTION`, `bits2..7=0`)
  Byte  7..  : canonical minimal LEB128 u64 `payload_len`
  Payload    : optional parent inscription (`32B txid + uvarint idx`)
               + op-specific bit-packed flags, minimal LEB128 varints, raw 32B hashes/pubkeys
               + optional trailing 64B raw BIP-340 Schnorr signature

Bijection & Format Parity:
  - `decode_binary(encode_binary(env)) == env` and `encode_binary(decode_binary(b)) == b`
  - `decode_json(encode_json(env)) == env` and `encode_json(decode_json(j)) == j`
  - `envelope_sha256` hashes `b"p4i/v2/env|" + encode_binary(env, include_signature=False)`
    strictly in `sha256.*` weights, giving identical 32-byte IDs for binary and JSON views.

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or investment
  advice, with no promise of price, liquidity, or return. Valid signatures prove key
  possession only, not distinct human operators or real-world identity.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, replace
from enum import IntEnum
import json
import os
from pathlib import Path
import re
import struct
import sys
import threading
from typing import Any, Sequence, Union

import numpy as np


# ---------------------------------------------------------------------------
# Protocol Constants & Wire Limits
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = "p4i/v2"
P4I2_MAGIC = b"P4I2"
WIRE_VERSION = 2
GRAPH_TEXT_PREFIX = "P4I/2:"

ENVELOPE_HASH_DOMAIN = b"p4i/v2/env|"
SIG_HASH_DOMAIN = b"p4i/v2/sig|"
JSON_HASH_DOMAIN = b"p4i/v2/json|"

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256_HEX = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_SHA256_BYTES = bytes.fromhex(CANONICAL_SHARD_SHA256_HEX)
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912

U64_MAX = (1 << 64) - 1
BPS_SCALE = 10_000

# Hard wire safety limits (DoS / oversized frame defense)
MAX_FRAME_BYTES = 65_536
MAX_PAYLOAD_BYTES = 65_500
MAX_JSON_BYTES = 131_072
MAX_MODEL_ID_BYTES = 128
MAX_OUTPUT_PREVIEW_BYTES = 4_096
MAX_TOKEN_TEXT_BYTES = 64
MAX_ADDRESS_BYTES = 90
MAX_MERKLE_DEPTH = 32
MAX_VERIFIER_PUBKEYS = 16
MAX_SLASHED_PUBKEYS = 16
MAX_BISECTION_ROUND = 32
MAX_CONCURRENT_SLOTS = 1_024
MAX_CONTEXT_TOKENS = 10_000_000
MAX_QUORUM_TOTAL = 64

# Canonical protocol defaults (elided in binary when equal to default)
DEFAULT_BOND_SATS = 100_000
DEFAULT_TEMPERATURE_MILLI = 0
DEFAULT_TOP_K = 1
DEFAULT_MIN_REEXEC_VERIFIERS = 1
DEFAULT_COMMIT_DEADLINE_BLOCKS = 6
DEFAULT_REVEAL_DEADLINE_BLOCKS = 6
DEFAULT_CHALLENGE_WINDOW_BLOCKS = 12
DEFAULT_EPS_TIE_MILLI = 250
DEFAULT_QUORUM_YES = 2
DEFAULT_QUORUM_TOTAL = 3

# Common header flag bits (byte 6)
COMMON_FLAG_HAS_SIG = 1 << 0
COMMON_FLAG_HAS_PARENT = 1 << 1
COMMON_FLAG_RESERVED_MASK = 0xFC

# Taproot / Ordinals witness sizing constants (BIP-141 / BIP-341)
MAX_SCRIPT_ELEMENT_SIZE = 520
P2TR_REVEAL_BASE_BYTES = 94  # 4 ver + 1 vin + 41 in + 1 vout + 43 p2tr out + 4 locktime
P2TR_SCHNORR_SIG_BYTES = 64
P2TR_PUBKEY_CHECKSIG_BYTES = 34  # 0x20 + 32B x-only pubkey + OP_CHECKSIG
P2TR_BASE_CONTROL_BLOCK_BYTES = 33
CONTENT_TYPE_JSON = b"application/json"
CONTENT_TYPE_P4I2 = b"p4i/2"

_HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")
_INSCRIPTION_ID_RE = re.compile(r"^([0-9a-f]{64})i(0|[1-9][0-9]*)$")


# ---------------------------------------------------------------------------
# Canonical Enums & Lookup Tables
# ---------------------------------------------------------------------------


class OpCode(IntEnum):
    """1-byte canonical `p4i/v2` operation codes."""

    JOB = 0x01
    COMMIT = 0x02
    REVEAL = 0x03
    REEXEC = 0x04
    DISPUTE_STEP = 0x05
    SETTLE = 0x06
    SLASH = 0x07
    PROVIDER = 0x08


OP_CODE_TO_NAME: dict[int, str] = {
    OpCode.JOB: "job",
    OpCode.COMMIT: "commit",
    OpCode.REVEAL: "reveal",
    OpCode.REEXEC: "reexec",
    OpCode.DISPUTE_STEP: "dispute_step",
    OpCode.SETTLE: "settle",
    OpCode.SLASH: "slash",
    OpCode.PROVIDER: "provider",
}
OP_NAME_TO_CODE: dict[str, OpCode] = {name: OpCode(code) for code, name in OP_CODE_TO_NAME.items()}
ALL_P4I_V2_OPS: tuple[str, ...] = tuple(OP_CODE_TO_NAME[c] for c in OpCode)

PEER_ROLES: tuple[str, ...] = ("worker", "verifier", "tiebreaker", "challenger")
PEER_ROLE_TO_ID: dict[str, int] = {v: i for i, v in enumerate(PEER_ROLES)}

REEXEC_VERDICTS: tuple[str, ...] = ("MATCH", "MISMATCH")
REEXEC_VERDICT_TO_ID: dict[str, int] = {v: i for i, v in enumerate(REEXEC_VERDICTS)}

REEXEC_MATCH_MODES: tuple[str, ...] = ("exact_greedy", "logprob_margin", "bisection_mismatch")
REEXEC_MATCH_MODE_TO_ID: dict[str, int] = {v: i for i, v in enumerate(REEXEC_MATCH_MODES)}

SETTLE_VERDICTS: tuple[str, ...] = (
    "CONSENSUS_VERIFIED_SETTLED",
    "OPTIMISTIC_TIMEOUT_SETTLED",
    "BUYER_TIMEOUT_REFUNDED",
    "MODEL_SUBSTITUTION_SLASHED",
)
SETTLE_VERDICT_TO_ID: dict[str, int] = {v: i for i, v in enumerate(SETTLE_VERDICTS)}

SLASH_REASONS: tuple[str, ...] = (
    "MODEL_SUBSTITUTION",
    "CONTEXT_TRUNCATION",
    "COLLUSION_FALSE_ATTEST",
    "COMMIT_NO_REVEAL",
    "DOUBLE_SIGN_EQUIVOCATION",
    "CRYPTO_TOOL_HALLUCINATION",
)
SLASH_REASON_TO_ID: dict[str, int] = {v: i for i, v in enumerate(SLASH_REASONS)}

PROVIDER_DIALECTS: tuple[str, ...] = ("ergo", "qwen", "inkling", "openai", "plain")
PROVIDER_DIALECT_TO_ID: dict[str, int] = {v: i for i, v in enumerate(PROVIDER_DIALECTS)}


# ---------------------------------------------------------------------------
# Typed Canonical Wire Error Hierarchy
# ---------------------------------------------------------------------------


class P4IWireError(ValueError):
    """Base error raised whenever a `p4i/v2` binary or JSON frame violates canonical rules."""

    code: str = "P4I_WIRE_ERROR"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        if code is not None:
            self.code = code
        super().__init__(f"[{self.code}] {message}")


class BadMagicError(P4IWireError):
    code = "BAD_MAGIC"


class UnsupportedVersionError(P4IWireError):
    code = "UNSUPPORTED_VERSION"


class UnknownOpError(P4IWireError):
    code = "UNKNOWN_OP"


class ReservedBitError(P4IWireError):
    code = "RESERVED_BIT_SET"


class OversizedFrameError(P4IWireError):
    code = "OVERSIZED_FRAME"


class TruncatedFrameError(P4IWireError):
    code = "TRUNCATED_FRAME"


class TrailingGarbageError(P4IWireError):
    code = "TRAILING_GARBAGE"


class NonMinimalVarIntError(P4IWireError):
    code = "NON_MINIMAL_VARINT"


class VarIntOverflowError(P4IWireError):
    code = "VARINT_OVERFLOW"


class NonCanonicalEncodingError(P4IWireError):
    code = "NON_CANONICAL_ENCODING"


class InvalidUtf8Error(P4IWireError):
    code = "INVALID_UTF8"


class InvalidEnvelopeValueError(P4IWireError):
    code = "INVALID_ENVELOPE_VALUE"


# ---------------------------------------------------------------------------
# Portable Weight-Resident SHA-256 Engine (ZERO hashlib, ZERO local paths)
# ---------------------------------------------------------------------------


def _discover_repo_root() -> Path:
    """Locate repository root portably by walking up from this module."""
    here = Path(__file__).resolve().parent
    for cand in (here, *here.parents):
        if (cand / "artifacts" / CANONICAL_SHARD_FILENAME).is_file():
            return cand
        if (cand / "efficacy" / "fast_qwencoin_runtime.py").is_file():
            return cand
    return here.parents[2] if len(here.parents) >= 3 else here


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably via env var or repo layout."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    root = _discover_repo_root()
    candidates = (
        root / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


def _import_fast_weights_cls() -> Any:
    """Import `FastErgoQwencoinWeights` portably from `efficacy/fast_qwencoin_runtime.py`."""
    root = _discover_repo_root()
    eff_dir = root / "efficacy"
    if eff_dir.is_dir() and str(eff_dir) not in sys.path:
        sys.path.insert(0, str(eff_dir))
    from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: PLC0415

    return FastErgoQwencoinWeights


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality without importing `hmac` or `hashlib`."""
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0


class WeightSha256Engine:
    """Thread-safe arbitrary-length FIPS 180-4 SHA-256 strictly in `sha256.*` weights.

    - Inputs `<= 120` bytes execute `sha256.{iv,pad,schedule,round,feed}` directly.
    - Inputs `> 120` bytes apply standard FIPS 180-4 64-byte block padding and compress
      every 64-byte block strictly through `sha256.{iv,schedule,round,feed}` weights.
    - Zero `hashlib` or C crypto library calls; supports `ablate="round"` break proofs.
    """

    MAX_SINGLE_SHOT_BYTES = 120

    def __init__(self, shard_path: Path | str | None = None, *, ablate: str = "") -> None:
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
        self.ablate = ablate
        self._lock = threading.RLock()
        fast_cls = _import_fast_weights_cls()
        self._weights = fast_cls(self.shard_path, ablate=ablate, qwork_mode="fp32_stream")
        self.sha256_block_calls = 0

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightSha256Engine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def shard_info(self) -> dict[str, Any]:
        reader = self._weights.reader
        names = reader.tensor_names()
        return {
            "shard_filename": self.shard_path.name,
            "tensor_count": len(names),
            "expected_tensor_count": CANONICAL_SHARD_TENSORS,
            "file_size_bytes": reader.file_size,
            "expected_file_size_bytes": CANONICAL_SHARD_BYTES,
            "canonical_shard_sha256": CANONICAL_SHARD_SHA256_HEX,
            "ablate": self.ablate,
            "sha256_block_calls": self.sha256_block_calls,
            "in_weights": True,
        }

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 for `0..120` bytes via `sha256.{pad,schedule,round,feed}`."""
        with self._lock:
            self.sha256_block_calls += 1
            return self._weights.sha256_bytes(data)

    def sha256_full(self, data: bytes) -> bytes:
        """Compute exact FIPS 180-4 SHA-256 for any byte length strictly in `sha256.*` weights."""
        if len(data) <= self.MAX_SINGLE_SHOT_BYTES:
            return self.sha256_bytes(data)

        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        rem = len(padded) % 64
        pad_zeros = (56 - rem) if rem <= 56 else (64 - rem + 56)
        if pad_zeros:
            padded.extend(b"\x00" * pad_zeros)
        padded.extend(struct.pack(">Q", bit_len))

        with self._lock:
            w = self._weights
            chain = w.iv64.copy()
            rev = w._rev
            sched_stage = w.schedule
            round_stage = w.round
            feed_stage = w.feed

            for off in range(0, len(padded), 64):
                blk = memoryview(padded)[off : off + 64]
                blk_bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8), bitorder="big").astype(
                    np.float64
                )
                reversed_bits = blk_bits[rev]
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
                chain = feed_stage.exec_1d()
                self.sha256_block_calls += 1

            if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
                raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")
            bits = chain.reshape(8, 32)[:, ::-1] > 0.5
            return np.packbits(bits, axis=1, bitorder="big").tobytes()

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_full(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_bytes(self.sha256_full(data))


# ---------------------------------------------------------------------------
# Strict Validation Helpers
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidEnvelopeValueError(f"{name} must be an exact int, got {type(value).__name__}")
    return value


def _require_u64(
    value: Any,
    name: str,
    *,
    minimum: int = 0,
    maximum: int = U64_MAX,
) -> int:
    v = _require_int(value, name)
    if v < minimum or v > maximum:
        raise InvalidEnvelopeValueError(f"{name} out of range [{minimum}, {maximum}]: {v}")
    return v


def _require_bool(value: Any, name: str) -> bool:
    if not isinstance(value, bool):
        raise InvalidEnvelopeValueError(f"{name} must be a bool, got {type(value).__name__}")
    return value


def _require_bytes_len(value: Any, expected_len: int, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise InvalidEnvelopeValueError(f"{name} must be bytes, got {type(value).__name__}")
    b = bytes(value)
    if len(b) != expected_len:
        raise InvalidEnvelopeValueError(f"{name} must be exactly {expected_len} bytes, got {len(b)}")
    return b


def _require_opt_bytes_len(value: Any, expected_len: int, name: str) -> bytes | None:
    if value is None:
        return None
    return _require_bytes_len(value, expected_len, name)


def _require_utf8_str(
    value: Any,
    name: str,
    *,
    min_bytes: int = 0,
    max_bytes: int,
    ascii_printable: bool = False,
) -> str:
    if not isinstance(value, str):
        raise InvalidEnvelopeValueError(f"{name} must be a str, got {type(value).__name__}")
    raw = value.encode("utf-8")
    if len(raw) < min_bytes:
        raise InvalidEnvelopeValueError(f"{name} must be at least {min_bytes} UTF-8 bytes")
    if len(raw) > max_bytes:
        raise OversizedFrameError(f"{name} length {len(raw)}B exceeds limit {max_bytes}B")
    if ascii_printable and any(b < 33 or b > 126 for b in raw):
        raise InvalidEnvelopeValueError(f"{name} must contain printable non-space ASCII only")
    return value


def _parse_hex_fixed(hex_str: Any, expected_bytes: int, name: str) -> bytes:
    if not isinstance(hex_str, str):
        raise InvalidEnvelopeValueError(f"{name} must be a lowercase hex string")
    if len(hex_str) != expected_bytes * 2 or not _HEX_LOWER_RE.match(hex_str):
        raise InvalidEnvelopeValueError(
            f"{name} must be exactly {expected_bytes * 2} lowercase hex chars"
        )
    return bytes.fromhex(hex_str)


def _parse_opt_hex_fixed(hex_str: Any, expected_bytes: int, name: str) -> bytes | None:
    if hex_str is None:
        return None
    return _parse_hex_fixed(hex_str, expected_bytes, name)


def parse_inscription_id(ins_id: str) -> tuple[bytes, int]:
    """Parse canonical `<64-lower-hex-txid>i<non-negative-int>` into `(txid32, index)`."""
    if not isinstance(ins_id, str):
        raise InvalidEnvelopeValueError("parent_inscription must be a str")
    m = _INSCRIPTION_ID_RE.match(ins_id)
    if not m:
        raise InvalidEnvelopeValueError(f"invalid canonical inscription ID: {ins_id!r}")
    txid = bytes.fromhex(m.group(1))
    idx = int(m.group(2))
    if idx > U64_MAX:
        raise InvalidEnvelopeValueError(f"inscription index exceeds u64: {idx}")
    return txid, idx


def format_inscription_id(txid: bytes, index: int) -> str:
    tx = _require_bytes_len(txid, 32, "txid")
    idx = _require_u64(index, "index")
    return f"{tx.hex()}i{idx}"


def _require_distinct_hash_tuple(
    items: Any,
    name: str,
    *,
    min_items: int,
    max_items: int,
    allow_duplicates: bool = False,
) -> tuple[bytes, ...]:
    if not isinstance(items, (tuple, list)):
        raise InvalidEnvelopeValueError(f"{name} must be a sequence of 32-byte hashes")
    if len(items) < min_items:
        raise InvalidEnvelopeValueError(f"{name} requires at least {min_items} item(s)")
    if len(items) > max_items:
        raise OversizedFrameError(f"{name} count {len(items)} exceeds limit {max_items}")
    out = tuple(_require_bytes_len(item, 32, f"{name}[{i}]") for i, item in enumerate(items))
    if not allow_duplicates and len(set(out)) != len(out):
        raise InvalidEnvelopeValueError(f"{name} must not contain duplicate entries")
    return out


# ---------------------------------------------------------------------------
# Strict Minimal Unsigned LEB128 & ZigZag VarInt Codecs
# ---------------------------------------------------------------------------


def encode_uvarint(value: int) -> bytes:
    """Encode unsigned 64-bit integer as canonical minimal LEB128 VarInt (1..10 bytes)."""
    n = _require_u64(value, "uvarint")
    out = bytearray()
    while True:
        byte = n & 0x7F
        n >>= 7
        if n:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def decode_uvarint(buf: bytes | memoryview, offset: int = 0) -> tuple[int, int]:
    """Decode canonical minimal LEB128 u64 VarInt, rejecting non-minimal or overflowing bytes."""
    view = memoryview(buf)
    n = len(view)
    if offset >= n:
        raise TruncatedFrameError("unexpected EOF reading uvarint")

    result = 0
    shift = 0
    pos = offset
    while True:
        if pos >= n:
            raise TruncatedFrameError("unterminated uvarint continuation at EOF")
        byte = view[pos]
        pos += 1
        byte_count = pos - offset

        if byte_count == 10:
            if byte == 0x00:
                raise NonMinimalVarIntError("non-minimal trailing 0x00 in 10-byte uvarint")
            if byte > 0x01:
                raise VarIntOverflowError(f"uvarint overflows u64 (10th byte=0x{byte:02x})")
            result |= byte << shift
            return result, pos

        if byte_count > 10:
            raise VarIntOverflowError("uvarint exceeds 10 bytes")

        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            if byte_count > 1 and byte == 0x00:
                raise NonMinimalVarIntError(
                    f"non-minimal uvarint encoding (trailing 0x00 in {byte_count}-byte sequence)"
                )
            return result, pos
        shift += 7


def encode_svarint(value: int) -> bytes:
    """Encode signed 64-bit integer via ZigZag + canonical minimal LEB128 VarInt."""
    n = _require_int(value, "svarint")
    if n < -(1 << 63) or n > (1 << 63) - 1:
        raise InvalidEnvelopeValueError(f"svarint out of i64 range: {n}")
    zz = (n << 1) if n >= 0 else ((-n) << 1) - 1
    return encode_uvarint(zz)


def decode_svarint(buf: bytes | memoryview, offset: int = 0) -> tuple[int, int]:
    """Decode ZigZag-encoded canonical signed 64-bit VarInt."""
    zz, pos = decode_uvarint(buf, offset)
    val = (zz >> 1) ^ -(zz & 1)
    return val, pos


# ---------------------------------------------------------------------------
# Strict Bounds-Checked Binary Cursor
# ---------------------------------------------------------------------------


class _Cursor:
    """Zero-copy bounds-checked reader over a frame payload slice."""

    __slots__ = ("_view", "pos", "end")

    def __init__(self, data: bytes | memoryview, start: int = 0, end: int | None = None) -> None:
        self._view = memoryview(data)
        self.pos = start
        self.end = len(self._view) if end is None else end

    @property
    def remaining(self) -> int:
        return self.end - self.pos

    def read_u8(self) -> int:
        if self.pos >= self.end:
            raise TruncatedFrameError("unexpected EOF reading uint8")
        val = self._view[self.pos]
        self.pos += 1
        return val

    def read_bytes(self, length: int) -> bytes:
        if length < 0:
            raise InvalidEnvelopeValueError(f"negative byte length: {length}")
        if self.pos + length > self.end:
            raise TruncatedFrameError(
                f"needed {length}B at offset {self.pos}, only {self.remaining}B remaining"
            )
        out = bytes(self._view[self.pos : self.pos + length])
        self.pos += length
        return out

    def read_uvarint(self) -> int:
        val, new_pos = decode_uvarint(self._view[: self.end], self.pos)
        self.pos = new_pos
        return val

    def read_utf8(self, *, min_bytes: int = 0, max_bytes: int) -> str:
        byte_len = self.read_uvarint()
        if byte_len < min_bytes:
            raise InvalidEnvelopeValueError(f"UTF-8 field {byte_len}B below minimum {min_bytes}B")
        if byte_len > max_bytes:
            raise OversizedFrameError(f"UTF-8 field {byte_len}B exceeds limit {max_bytes}B")
        raw = self.read_bytes(byte_len)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidUtf8Error(f"invalid UTF-8 sequence: {exc}") from exc

    def assert_eof(self) -> None:
        if self.pos < self.end:
            raise TrailingGarbageError(f"{self.remaining} unconsumed trailing byte(s) in payload")


def _encode_utf8(text: str, *, max_bytes: int) -> bytes:
    raw = text.encode("utf-8")
    if len(raw) > max_bytes:
        raise OversizedFrameError(f"UTF-8 field {len(raw)}B exceeds limit {max_bytes}B")
    return encode_uvarint(len(raw)) + raw


def _check_exact_json_keys(obj: dict[str, Any], expected: frozenset[str], op: str) -> None:
    keys = frozenset(obj.keys())
    if keys != expected:
        missing = sorted(expected - keys)
        extra = sorted(keys - expected)
        raise InvalidEnvelopeValueError(
            f"p4i/v2 {op!r} key mismatch (missing={missing}, extra={extra})"
        )


def _validate_common(parent_inscription: str | None, sig_bip340: bytes | None) -> tuple[str | None, bytes | None]:
    if parent_inscription is not None:
        parse_inscription_id(parent_inscription)
    sig = _require_opt_bytes_len(sig_bip340, 64, "sig_bip340")
    return parent_inscription, sig


# ---------------------------------------------------------------------------
# Op 0x01: `job` — Anchored Same-As-Advertised Inference Job Envelope
# ---------------------------------------------------------------------------

JOB_FLAG_CUSTOM_TEMP = 1 << 0
JOB_FLAG_CUSTOM_TOP_K = 1 << 1
JOB_FLAG_CUSTOM_MIN_VERIFIERS = 1 << 2
JOB_FLAG_CUSTOM_COMMIT_DEADLINE = 1 << 3
JOB_FLAG_CUSTOM_REVEAL_DEADLINE = 1 << 4
JOB_FLAG_CUSTOM_CHALLENGE_WINDOW = 1 << 5
JOB_FLAG_CUSTOM_EPS_TIE = 1 << 6
JOB_FLAG_RESERVED_MASK = 1 << 7

_JOB_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "buyer_pubkey",
        "advertised_model_id",
        "model_weights_sha256",
        "chat_template_sha256",
        "context_sha256",
        "anchor_block_height",
        "anchor_block_hash",
        "max_tokens",
        "seed",
        "temperature_milli",
        "top_k",
        "bounty_sats",
        "verifier_bounty_sats",
        "min_reexec_verifiers",
        "commit_deadline_blocks",
        "reveal_deadline_blocks",
        "challenge_window_blocks",
        "eps_tie_milli",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class JobEnvelope:
    """`p4i/v2` op `0x01` (`job`): Buyer inference request pinned to weights & block anchor."""

    job_id: bytes
    buyer_pubkey: bytes
    advertised_model_id: str
    model_weights_sha256: bytes
    chat_template_sha256: bytes
    context_sha256: bytes
    anchor_block_height: int
    anchor_block_hash: bytes
    max_tokens: int
    seed: int
    bounty_sats: int
    verifier_bounty_sats: int
    timestamp: int
    temperature_milli: int = DEFAULT_TEMPERATURE_MILLI
    top_k: int = DEFAULT_TOP_K
    min_reexec_verifiers: int = DEFAULT_MIN_REEXEC_VERIFIERS
    commit_deadline_blocks: int = DEFAULT_COMMIT_DEADLINE_BLOCKS
    reveal_deadline_blocks: int = DEFAULT_REVEAL_DEADLINE_BLOCKS
    challenge_window_blocks: int = DEFAULT_CHALLENGE_WINDOW_BLOCKS
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.JOB
    op_name: str = "job"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(self, "buyer_pubkey", _require_bytes_len(self.buyer_pubkey, 32, "buyer_pubkey"))
        _require_utf8_str(self.advertised_model_id, "advertised_model_id", min_bytes=1, max_bytes=MAX_MODEL_ID_BYTES)
        object.__setattr__(
            self, "model_weights_sha256", _require_bytes_len(self.model_weights_sha256, 32, "model_weights_sha256")
        )
        object.__setattr__(
            self, "chat_template_sha256", _require_bytes_len(self.chat_template_sha256, 32, "chat_template_sha256")
        )
        object.__setattr__(self, "context_sha256", _require_bytes_len(self.context_sha256, 32, "context_sha256"))
        _require_u64(self.anchor_block_height, "anchor_block_height")
        object.__setattr__(
            self, "anchor_block_hash", _require_bytes_len(self.anchor_block_hash, 32, "anchor_block_hash")
        )
        _require_u64(self.max_tokens, "max_tokens", minimum=1, maximum=MAX_CONTEXT_TOKENS)
        _require_u64(self.seed, "seed")
        _require_u64(self.temperature_milli, "temperature_milli", maximum=10_000)
        _require_u64(self.top_k, "top_k", minimum=1, maximum=1_000_000)
        _require_u64(self.bounty_sats, "bounty_sats")
        _require_u64(self.verifier_bounty_sats, "verifier_bounty_sats")
        _require_u64(self.min_reexec_verifiers, "min_reexec_verifiers", minimum=1, maximum=MAX_VERIFIER_PUBKEYS)
        _require_u64(self.commit_deadline_blocks, "commit_deadline_blocks", minimum=1, maximum=100_000)
        _require_u64(self.reveal_deadline_blocks, "reveal_deadline_blocks", minimum=1, maximum=100_000)
        _require_u64(self.challenge_window_blocks, "challenge_window_blocks", minimum=1, maximum=100_000)
        _require_u64(self.eps_tie_milli, "eps_tie_milli", maximum=100_000)
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "advertised_model_id": self.advertised_model_id,
            "anchor_block_hash": self.anchor_block_hash.hex(),
            "anchor_block_height": self.anchor_block_height,
            "bounty_sats": self.bounty_sats,
            "buyer_pubkey": self.buyer_pubkey.hex(),
            "challenge_window_blocks": self.challenge_window_blocks,
            "chat_template_sha256": self.chat_template_sha256.hex(),
            "commit_deadline_blocks": self.commit_deadline_blocks,
            "context_sha256": self.context_sha256.hex(),
            "eps_tie_milli": self.eps_tie_milli,
            "job_id": self.job_id.hex(),
            "max_tokens": self.max_tokens,
            "min_reexec_verifiers": self.min_reexec_verifiers,
            "model_weights_sha256": self.model_weights_sha256.hex(),
            "op": "job",
            "parent_inscription": self.parent_inscription,
            "reveal_deadline_blocks": self.reveal_deadline_blocks,
            "seed": self.seed,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "temperature_milli": self.temperature_milli,
            "timestamp": self.timestamp,
            "top_k": self.top_k,
            "v": PROTOCOL_VERSION,
            "verifier_bounty_sats": self.verifier_bounty_sats,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> JobEnvelope:
        _check_exact_json_keys(obj, _JOB_JSON_KEYS, "job")
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            buyer_pubkey=_parse_hex_fixed(obj["buyer_pubkey"], 32, "buyer_pubkey"),
            advertised_model_id=obj["advertised_model_id"],
            model_weights_sha256=_parse_hex_fixed(obj["model_weights_sha256"], 32, "model_weights_sha256"),
            chat_template_sha256=_parse_hex_fixed(obj["chat_template_sha256"], 32, "chat_template_sha256"),
            context_sha256=_parse_hex_fixed(obj["context_sha256"], 32, "context_sha256"),
            anchor_block_height=obj["anchor_block_height"],
            anchor_block_hash=_parse_hex_fixed(obj["anchor_block_hash"], 32, "anchor_block_hash"),
            max_tokens=obj["max_tokens"],
            seed=obj["seed"],
            temperature_milli=obj["temperature_milli"],
            top_k=obj["top_k"],
            bounty_sats=obj["bounty_sats"],
            verifier_bounty_sats=obj["verifier_bounty_sats"],
            min_reexec_verifiers=obj["min_reexec_verifiers"],
            commit_deadline_blocks=obj["commit_deadline_blocks"],
            reveal_deadline_blocks=obj["reveal_deadline_blocks"],
            challenge_window_blocks=obj["challenge_window_blocks"],
            eps_tie_milli=obj["eps_tie_milli"],
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_job_payload(env: JobEnvelope) -> bytes:
    flags = 0
    if env.temperature_milli != DEFAULT_TEMPERATURE_MILLI:
        flags |= JOB_FLAG_CUSTOM_TEMP
    if env.top_k != DEFAULT_TOP_K:
        flags |= JOB_FLAG_CUSTOM_TOP_K
    if env.min_reexec_verifiers != DEFAULT_MIN_REEXEC_VERIFIERS:
        flags |= JOB_FLAG_CUSTOM_MIN_VERIFIERS
    if env.commit_deadline_blocks != DEFAULT_COMMIT_DEADLINE_BLOCKS:
        flags |= JOB_FLAG_CUSTOM_COMMIT_DEADLINE
    if env.reveal_deadline_blocks != DEFAULT_REVEAL_DEADLINE_BLOCKS:
        flags |= JOB_FLAG_CUSTOM_REVEAL_DEADLINE
    if env.challenge_window_blocks != DEFAULT_CHALLENGE_WINDOW_BLOCKS:
        flags |= JOB_FLAG_CUSTOM_CHALLENGE_WINDOW
    if env.eps_tie_milli != DEFAULT_EPS_TIE_MILLI:
        flags |= JOB_FLAG_CUSTOM_EPS_TIE

    parts = [
        bytes([flags]),
        env.job_id,
        env.buyer_pubkey,
        _encode_utf8(env.advertised_model_id, max_bytes=MAX_MODEL_ID_BYTES),
        env.model_weights_sha256,
        env.chat_template_sha256,
        env.context_sha256,
        encode_uvarint(env.anchor_block_height),
        env.anchor_block_hash,
        encode_uvarint(env.max_tokens),
        encode_uvarint(env.seed),
    ]
    if flags & JOB_FLAG_CUSTOM_TEMP:
        parts.append(encode_uvarint(env.temperature_milli))
    if flags & JOB_FLAG_CUSTOM_TOP_K:
        parts.append(encode_uvarint(env.top_k))
    parts.append(encode_uvarint(env.bounty_sats))
    parts.append(encode_uvarint(env.verifier_bounty_sats))
    if flags & JOB_FLAG_CUSTOM_MIN_VERIFIERS:
        parts.append(encode_uvarint(env.min_reexec_verifiers))
    if flags & JOB_FLAG_CUSTOM_COMMIT_DEADLINE:
        parts.append(encode_uvarint(env.commit_deadline_blocks))
    if flags & JOB_FLAG_CUSTOM_REVEAL_DEADLINE:
        parts.append(encode_uvarint(env.reveal_deadline_blocks))
    if flags & JOB_FLAG_CUSTOM_CHALLENGE_WINDOW:
        parts.append(encode_uvarint(env.challenge_window_blocks))
    if flags & JOB_FLAG_CUSTOM_EPS_TIE:
        parts.append(encode_uvarint(env.eps_tie_milli))
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_job_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> JobEnvelope:
    flags = cur.read_u8()
    if flags & JOB_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"job reserved flag bit set: 0x{flags:02x}")
    job_id = cur.read_bytes(32)
    buyer_pubkey = cur.read_bytes(32)
    advertised_model_id = cur.read_utf8(min_bytes=1, max_bytes=MAX_MODEL_ID_BYTES)
    model_weights_sha256 = cur.read_bytes(32)
    chat_template_sha256 = cur.read_bytes(32)
    context_sha256 = cur.read_bytes(32)
    anchor_block_height = cur.read_uvarint()
    anchor_block_hash = cur.read_bytes(32)
    max_tokens = cur.read_uvarint()
    seed = cur.read_uvarint()

    if flags & JOB_FLAG_CUSTOM_TEMP:
        temperature_milli = cur.read_uvarint()
        if temperature_milli == DEFAULT_TEMPERATURE_MILLI:
            raise NonCanonicalEncodingError("job explicit default temperature_milli must be elided")
    else:
        temperature_milli = DEFAULT_TEMPERATURE_MILLI

    if flags & JOB_FLAG_CUSTOM_TOP_K:
        top_k = cur.read_uvarint()
        if top_k == DEFAULT_TOP_K:
            raise NonCanonicalEncodingError("job explicit default top_k must be elided")
    else:
        top_k = DEFAULT_TOP_K

    bounty_sats = cur.read_uvarint()
    verifier_bounty_sats = cur.read_uvarint()

    if flags & JOB_FLAG_CUSTOM_MIN_VERIFIERS:
        min_reexec_verifiers = cur.read_uvarint()
        if min_reexec_verifiers == DEFAULT_MIN_REEXEC_VERIFIERS:
            raise NonCanonicalEncodingError("job explicit default min_reexec_verifiers must be elided")
    else:
        min_reexec_verifiers = DEFAULT_MIN_REEXEC_VERIFIERS

    if flags & JOB_FLAG_CUSTOM_COMMIT_DEADLINE:
        commit_deadline_blocks = cur.read_uvarint()
        if commit_deadline_blocks == DEFAULT_COMMIT_DEADLINE_BLOCKS:
            raise NonCanonicalEncodingError("job explicit default commit_deadline_blocks must be elided")
    else:
        commit_deadline_blocks = DEFAULT_COMMIT_DEADLINE_BLOCKS

    if flags & JOB_FLAG_CUSTOM_REVEAL_DEADLINE:
        reveal_deadline_blocks = cur.read_uvarint()
        if reveal_deadline_blocks == DEFAULT_REVEAL_DEADLINE_BLOCKS:
            raise NonCanonicalEncodingError("job explicit default reveal_deadline_blocks must be elided")
    else:
        reveal_deadline_blocks = DEFAULT_REVEAL_DEADLINE_BLOCKS

    if flags & JOB_FLAG_CUSTOM_CHALLENGE_WINDOW:
        challenge_window_blocks = cur.read_uvarint()
        if challenge_window_blocks == DEFAULT_CHALLENGE_WINDOW_BLOCKS:
            raise NonCanonicalEncodingError("job explicit default challenge_window_blocks must be elided")
    else:
        challenge_window_blocks = DEFAULT_CHALLENGE_WINDOW_BLOCKS

    if flags & JOB_FLAG_CUSTOM_EPS_TIE:
        eps_tie_milli = cur.read_uvarint()
        if eps_tie_milli == DEFAULT_EPS_TIE_MILLI:
            raise NonCanonicalEncodingError("job explicit default eps_tie_milli must be elided")
    else:
        eps_tie_milli = DEFAULT_EPS_TIE_MILLI

    timestamp = cur.read_uvarint()
    return JobEnvelope(
        job_id=job_id,
        buyer_pubkey=buyer_pubkey,
        advertised_model_id=advertised_model_id,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        context_sha256=context_sha256,
        anchor_block_height=anchor_block_height,
        anchor_block_hash=anchor_block_hash,
        max_tokens=max_tokens,
        seed=seed,
        temperature_milli=temperature_milli,
        top_k=top_k,
        bounty_sats=bounty_sats,
        verifier_bounty_sats=verifier_bounty_sats,
        min_reexec_verifiers=min_reexec_verifiers,
        commit_deadline_blocks=commit_deadline_blocks,
        reveal_deadline_blocks=reveal_deadline_blocks,
        challenge_window_blocks=challenge_window_blocks,
        eps_tie_milli=eps_tie_milli,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x02: `commit` — Sealed Commit-Reveal + VRF Ticket Envelope
# ---------------------------------------------------------------------------

COMMIT_FLAG_ROLE_MASK = 0x03
COMMIT_FLAG_CUSTOM_BOND = 1 << 2
COMMIT_FLAG_RESERVED_MASK = 0xF8

_COMMIT_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "committer_pubkey",
        "role",
        "commitment_sha256",
        "vrf_ticket_sha256",
        "model_weights_sha256",
        "chat_template_sha256",
        "reveal_bond_sats",
        "anchor_block_height",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class CommitEnvelope:
    """`p4i/v2` op `0x02` (`commit`): Sealed commit defeating lazy/copycat verifiers."""

    job_id: bytes
    committer_pubkey: bytes
    role: str
    commitment_sha256: bytes
    vrf_ticket_sha256: bytes
    model_weights_sha256: bytes
    chat_template_sha256: bytes
    anchor_block_height: int
    timestamp: int
    reveal_bond_sats: int = DEFAULT_BOND_SATS
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.COMMIT
    op_name: str = "commit"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self, "committer_pubkey", _require_bytes_len(self.committer_pubkey, 32, "committer_pubkey")
        )
        if self.role not in PEER_ROLE_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported commit role: {self.role!r}")
        object.__setattr__(
            self, "commitment_sha256", _require_bytes_len(self.commitment_sha256, 32, "commitment_sha256")
        )
        object.__setattr__(
            self, "vrf_ticket_sha256", _require_bytes_len(self.vrf_ticket_sha256, 32, "vrf_ticket_sha256")
        )
        object.__setattr__(
            self, "model_weights_sha256", _require_bytes_len(self.model_weights_sha256, 32, "model_weights_sha256")
        )
        object.__setattr__(
            self, "chat_template_sha256", _require_bytes_len(self.chat_template_sha256, 32, "chat_template_sha256")
        )
        _require_u64(self.reveal_bond_sats, "reveal_bond_sats")
        _require_u64(self.anchor_block_height, "anchor_block_height")
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "anchor_block_height": self.anchor_block_height,
            "chat_template_sha256": self.chat_template_sha256.hex(),
            "commitment_sha256": self.commitment_sha256.hex(),
            "committer_pubkey": self.committer_pubkey.hex(),
            "job_id": self.job_id.hex(),
            "model_weights_sha256": self.model_weights_sha256.hex(),
            "op": "commit",
            "parent_inscription": self.parent_inscription,
            "reveal_bond_sats": self.reveal_bond_sats,
            "role": self.role,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "v": PROTOCOL_VERSION,
            "vrf_ticket_sha256": self.vrf_ticket_sha256.hex(),
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> CommitEnvelope:
        _check_exact_json_keys(obj, _COMMIT_JSON_KEYS, "commit")
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            committer_pubkey=_parse_hex_fixed(obj["committer_pubkey"], 32, "committer_pubkey"),
            role=obj["role"],
            commitment_sha256=_parse_hex_fixed(obj["commitment_sha256"], 32, "commitment_sha256"),
            vrf_ticket_sha256=_parse_hex_fixed(obj["vrf_ticket_sha256"], 32, "vrf_ticket_sha256"),
            model_weights_sha256=_parse_hex_fixed(obj["model_weights_sha256"], 32, "model_weights_sha256"),
            chat_template_sha256=_parse_hex_fixed(obj["chat_template_sha256"], 32, "chat_template_sha256"),
            reveal_bond_sats=obj["reveal_bond_sats"],
            anchor_block_height=obj["anchor_block_height"],
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_commit_payload(env: CommitEnvelope) -> bytes:
    flags = PEER_ROLE_TO_ID[env.role]
    if env.reveal_bond_sats != DEFAULT_BOND_SATS:
        flags |= COMMIT_FLAG_CUSTOM_BOND
    parts = [
        bytes([flags]),
        env.job_id,
        env.committer_pubkey,
        env.commitment_sha256,
        env.vrf_ticket_sha256,
        env.model_weights_sha256,
        env.chat_template_sha256,
    ]
    if flags & COMMIT_FLAG_CUSTOM_BOND:
        parts.append(encode_uvarint(env.reveal_bond_sats))
    parts.append(encode_uvarint(env.anchor_block_height))
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_commit_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> CommitEnvelope:
    flags = cur.read_u8()
    if flags & COMMIT_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"commit reserved flag bit set: 0x{flags:02x}")
    role = PEER_ROLES[flags & COMMIT_FLAG_ROLE_MASK]
    job_id = cur.read_bytes(32)
    committer_pubkey = cur.read_bytes(32)
    commitment_sha256 = cur.read_bytes(32)
    vrf_ticket_sha256 = cur.read_bytes(32)
    model_weights_sha256 = cur.read_bytes(32)
    chat_template_sha256 = cur.read_bytes(32)
    if flags & COMMIT_FLAG_CUSTOM_BOND:
        reveal_bond_sats = cur.read_uvarint()
        if reveal_bond_sats == DEFAULT_BOND_SATS:
            raise NonCanonicalEncodingError("commit explicit default reveal_bond_sats must be elided")
    else:
        reveal_bond_sats = DEFAULT_BOND_SATS
    anchor_block_height = cur.read_uvarint()
    timestamp = cur.read_uvarint()
    return CommitEnvelope(
        job_id=job_id,
        committer_pubkey=committer_pubkey,
        role=role,
        commitment_sha256=commitment_sha256,
        vrf_ticket_sha256=vrf_ticket_sha256,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        reveal_bond_sats=reveal_bond_sats,
        anchor_block_height=anchor_block_height,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x03: `reveal` — Opening of Sealed Commitment
# ---------------------------------------------------------------------------

REVEAL_FLAG_ROLE_MASK = 0x03
REVEAL_FLAG_HAS_PREVIEW = 1 << 2
REVEAL_FLAG_RESERVED_MASK = 0xF8

_REVEAL_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "committer_pubkey",
        "role",
        "salt",
        "output_sha256",
        "logprob_root",
        "tool_transcript_root",
        "prefix_merkle_root",
        "token_count",
        "output_preview",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class RevealEnvelope:
    """`p4i/v2` op `0x03` (`reveal`): Reveals salt + output, logprob, tool, and prefix roots."""

    job_id: bytes
    committer_pubkey: bytes
    role: str
    salt: bytes
    output_sha256: bytes
    logprob_root: bytes
    tool_transcript_root: bytes
    prefix_merkle_root: bytes
    token_count: int
    timestamp: int
    output_preview: str = ""
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.REVEAL
    op_name: str = "reveal"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self, "committer_pubkey", _require_bytes_len(self.committer_pubkey, 32, "committer_pubkey")
        )
        if self.role not in PEER_ROLE_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported reveal role: {self.role!r}")
        object.__setattr__(self, "salt", _require_bytes_len(self.salt, 32, "salt"))
        object.__setattr__(self, "output_sha256", _require_bytes_len(self.output_sha256, 32, "output_sha256"))
        object.__setattr__(self, "logprob_root", _require_bytes_len(self.logprob_root, 32, "logprob_root"))
        object.__setattr__(
            self, "tool_transcript_root", _require_bytes_len(self.tool_transcript_root, 32, "tool_transcript_root")
        )
        object.__setattr__(
            self, "prefix_merkle_root", _require_bytes_len(self.prefix_merkle_root, 32, "prefix_merkle_root")
        )
        _require_u64(self.token_count, "token_count", maximum=MAX_CONTEXT_TOKENS)
        _require_utf8_str(self.output_preview, "output_preview", min_bytes=0, max_bytes=MAX_OUTPUT_PREVIEW_BYTES)
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "committer_pubkey": self.committer_pubkey.hex(),
            "job_id": self.job_id.hex(),
            "logprob_root": self.logprob_root.hex(),
            "op": "reveal",
            "output_preview": self.output_preview,
            "output_sha256": self.output_sha256.hex(),
            "parent_inscription": self.parent_inscription,
            "prefix_merkle_root": self.prefix_merkle_root.hex(),
            "role": self.role,
            "salt": self.salt.hex(),
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "token_count": self.token_count,
            "tool_transcript_root": self.tool_transcript_root.hex(),
            "v": PROTOCOL_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> RevealEnvelope:
        _check_exact_json_keys(obj, _REVEAL_JSON_KEYS, "reveal")
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            committer_pubkey=_parse_hex_fixed(obj["committer_pubkey"], 32, "committer_pubkey"),
            role=obj["role"],
            salt=_parse_hex_fixed(obj["salt"], 32, "salt"),
            output_sha256=_parse_hex_fixed(obj["output_sha256"], 32, "output_sha256"),
            logprob_root=_parse_hex_fixed(obj["logprob_root"], 32, "logprob_root"),
            tool_transcript_root=_parse_hex_fixed(obj["tool_transcript_root"], 32, "tool_transcript_root"),
            prefix_merkle_root=_parse_hex_fixed(obj["prefix_merkle_root"], 32, "prefix_merkle_root"),
            token_count=obj["token_count"],
            output_preview=obj["output_preview"],
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_reveal_payload(env: RevealEnvelope) -> bytes:
    flags = PEER_ROLE_TO_ID[env.role]
    if env.output_preview:
        flags |= REVEAL_FLAG_HAS_PREVIEW
    parts = [
        bytes([flags]),
        env.job_id,
        env.committer_pubkey,
        env.salt,
        env.output_sha256,
        env.logprob_root,
        env.tool_transcript_root,
        env.prefix_merkle_root,
        encode_uvarint(env.token_count),
    ]
    if flags & REVEAL_FLAG_HAS_PREVIEW:
        parts.append(_encode_utf8(env.output_preview, max_bytes=MAX_OUTPUT_PREVIEW_BYTES))
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_reveal_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> RevealEnvelope:
    flags = cur.read_u8()
    if flags & REVEAL_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"reveal reserved flag bit set: 0x{flags:02x}")
    role = PEER_ROLES[flags & REVEAL_FLAG_ROLE_MASK]
    job_id = cur.read_bytes(32)
    committer_pubkey = cur.read_bytes(32)
    salt = cur.read_bytes(32)
    output_sha256 = cur.read_bytes(32)
    logprob_root = cur.read_bytes(32)
    tool_transcript_root = cur.read_bytes(32)
    prefix_merkle_root = cur.read_bytes(32)
    token_count = cur.read_uvarint()
    if flags & REVEAL_FLAG_HAS_PREVIEW:
        output_preview = cur.read_utf8(min_bytes=0, max_bytes=MAX_OUTPUT_PREVIEW_BYTES)
        if not output_preview:
            raise NonCanonicalEncodingError("reveal HAS_PREVIEW set with empty output_preview")
    else:
        output_preview = ""
    timestamp = cur.read_uvarint()
    return RevealEnvelope(
        job_id=job_id,
        committer_pubkey=committer_pubkey,
        role=role,
        salt=salt,
        output_sha256=output_sha256,
        logprob_root=logprob_root,
        tool_transcript_root=tool_transcript_root,
        prefix_merkle_root=prefix_merkle_root,
        token_count=token_count,
        output_preview=output_preview,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x04: `reexec` — Independent Same-As-Advertised Re-Execution Attestation
# ---------------------------------------------------------------------------

REEXEC_FLAG_VERDICT_MISMATCH = 1 << 0
REEXEC_FLAG_MODE_SHIFT = 1
REEXEC_FLAG_MODE_MASK = 0x06
REEXEC_FLAG_HAS_FIRST_DIV = 1 << 3
REEXEC_FLAG_NONZERO_GAP = 1 << 4
REEXEC_FLAG_NON_FULL_RATIO = 1 << 5
REEXEC_FLAG_RESERVED_MASK = 0xC0

_REEXEC_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "claim_envelope_sha256",
        "worker_pubkey",
        "verifier_pubkey",
        "model_weights_sha256",
        "chat_template_sha256",
        "verifier_output_sha256",
        "verdict",
        "match_mode",
        "match_ratio_bps",
        "max_logprob_gap_milli",
        "first_divergent_index",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class ReexecEnvelope:
    """`p4i/v2` op `0x04` (`reexec`): Independent same-model peer verification vote."""

    job_id: bytes
    claim_envelope_sha256: bytes
    worker_pubkey: bytes
    verifier_pubkey: bytes
    model_weights_sha256: bytes
    chat_template_sha256: bytes
    verifier_output_sha256: bytes
    verdict: str
    match_mode: str
    match_ratio_bps: int
    max_logprob_gap_milli: int
    timestamp: int
    first_divergent_index: int | None = None
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.REEXEC
    op_name: str = "reexec"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self, "claim_envelope_sha256", _require_bytes_len(self.claim_envelope_sha256, 32, "claim_envelope_sha256")
        )
        w_pk = _require_bytes_len(self.worker_pubkey, 32, "worker_pubkey")
        v_pk = _require_bytes_len(self.verifier_pubkey, 32, "verifier_pubkey")
        if w_pk == v_pk:
            raise InvalidEnvelopeValueError("reexec forbids self-verification (verifier_pubkey == worker_pubkey)")
        object.__setattr__(self, "worker_pubkey", w_pk)
        object.__setattr__(self, "verifier_pubkey", v_pk)
        object.__setattr__(
            self, "model_weights_sha256", _require_bytes_len(self.model_weights_sha256, 32, "model_weights_sha256")
        )
        object.__setattr__(
            self, "chat_template_sha256", _require_bytes_len(self.chat_template_sha256, 32, "chat_template_sha256")
        )
        object.__setattr__(
            self,
            "verifier_output_sha256",
            _require_bytes_len(self.verifier_output_sha256, 32, "verifier_output_sha256"),
        )
        if self.verdict not in REEXEC_VERDICT_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported reexec verdict: {self.verdict!r}")
        if self.match_mode not in REEXEC_MATCH_MODE_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported reexec match_mode: {self.match_mode!r}")
        _require_u64(self.match_ratio_bps, "match_ratio_bps", maximum=BPS_SCALE)
        _require_u64(self.max_logprob_gap_milli, "max_logprob_gap_milli")
        if self.first_divergent_index is not None:
            _require_u64(self.first_divergent_index, "first_divergent_index", maximum=MAX_CONTEXT_TOKENS)
        if self.verdict == "MISMATCH" and self.first_divergent_index is None:
            raise InvalidEnvelopeValueError("reexec MISMATCH requires non-null first_divergent_index")
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "chat_template_sha256": self.chat_template_sha256.hex(),
            "claim_envelope_sha256": self.claim_envelope_sha256.hex(),
            "first_divergent_index": self.first_divergent_index,
            "job_id": self.job_id.hex(),
            "match_mode": self.match_mode,
            "match_ratio_bps": self.match_ratio_bps,
            "max_logprob_gap_milli": self.max_logprob_gap_milli,
            "model_weights_sha256": self.model_weights_sha256.hex(),
            "op": "reexec",
            "parent_inscription": self.parent_inscription,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "v": PROTOCOL_VERSION,
            "verdict": self.verdict,
            "verifier_output_sha256": self.verifier_output_sha256.hex(),
            "verifier_pubkey": self.verifier_pubkey.hex(),
            "worker_pubkey": self.worker_pubkey.hex(),
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> ReexecEnvelope:
        _check_exact_json_keys(obj, _REEXEC_JSON_KEYS, "reexec")
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            claim_envelope_sha256=_parse_hex_fixed(obj["claim_envelope_sha256"], 32, "claim_envelope_sha256"),
            worker_pubkey=_parse_hex_fixed(obj["worker_pubkey"], 32, "worker_pubkey"),
            verifier_pubkey=_parse_hex_fixed(obj["verifier_pubkey"], 32, "verifier_pubkey"),
            model_weights_sha256=_parse_hex_fixed(obj["model_weights_sha256"], 32, "model_weights_sha256"),
            chat_template_sha256=_parse_hex_fixed(obj["chat_template_sha256"], 32, "chat_template_sha256"),
            verifier_output_sha256=_parse_hex_fixed(obj["verifier_output_sha256"], 32, "verifier_output_sha256"),
            verdict=obj["verdict"],
            match_mode=obj["match_mode"],
            match_ratio_bps=obj["match_ratio_bps"],
            max_logprob_gap_milli=obj["max_logprob_gap_milli"],
            first_divergent_index=obj["first_divergent_index"],
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_reexec_payload(env: ReexecEnvelope) -> bytes:
    flags = REEXEC_VERDICT_TO_ID[env.verdict]
    flags |= REEXEC_MATCH_MODE_TO_ID[env.match_mode] << REEXEC_FLAG_MODE_SHIFT
    if env.first_divergent_index is not None:
        flags |= REEXEC_FLAG_HAS_FIRST_DIV
    if env.max_logprob_gap_milli != 0:
        flags |= REEXEC_FLAG_NONZERO_GAP
    if env.match_ratio_bps != BPS_SCALE:
        flags |= REEXEC_FLAG_NON_FULL_RATIO

    parts = [
        bytes([flags]),
        env.job_id,
        env.claim_envelope_sha256,
        env.worker_pubkey,
        env.verifier_pubkey,
        env.model_weights_sha256,
        env.chat_template_sha256,
        env.verifier_output_sha256,
    ]
    if flags & REEXEC_FLAG_NON_FULL_RATIO:
        parts.append(encode_uvarint(env.match_ratio_bps))
    if flags & REEXEC_FLAG_NONZERO_GAP:
        parts.append(encode_uvarint(env.max_logprob_gap_milli))
    if flags & REEXEC_FLAG_HAS_FIRST_DIV:
        assert env.first_divergent_index is not None
        parts.append(encode_uvarint(env.first_divergent_index))
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_reexec_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> ReexecEnvelope:
    flags = cur.read_u8()
    if flags & REEXEC_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"reexec reserved flag bit set: 0x{flags:02x}")
    verdict = REEXEC_VERDICTS[flags & REEXEC_FLAG_VERDICT_MISMATCH]
    mode_id = (flags & REEXEC_FLAG_MODE_MASK) >> REEXEC_FLAG_MODE_SHIFT
    if mode_id >= len(REEXEC_MATCH_MODES):
        raise InvalidEnvelopeValueError(f"invalid reexec match_mode code: {mode_id}")
    match_mode = REEXEC_MATCH_MODES[mode_id]

    job_id = cur.read_bytes(32)
    claim_envelope_sha256 = cur.read_bytes(32)
    worker_pubkey = cur.read_bytes(32)
    verifier_pubkey = cur.read_bytes(32)
    model_weights_sha256 = cur.read_bytes(32)
    chat_template_sha256 = cur.read_bytes(32)
    verifier_output_sha256 = cur.read_bytes(32)

    if flags & REEXEC_FLAG_NON_FULL_RATIO:
        match_ratio_bps = cur.read_uvarint()
        if match_ratio_bps == BPS_SCALE:
            raise NonCanonicalEncodingError("reexec explicit 10000 match_ratio_bps must be elided")
    else:
        match_ratio_bps = BPS_SCALE

    if flags & REEXEC_FLAG_NONZERO_GAP:
        max_logprob_gap_milli = cur.read_uvarint()
        if max_logprob_gap_milli == 0:
            raise NonCanonicalEncodingError("reexec explicit zero max_logprob_gap_milli must be elided")
    else:
        max_logprob_gap_milli = 0

    first_divergent_index: int | None = None
    if flags & REEXEC_FLAG_HAS_FIRST_DIV:
        first_divergent_index = cur.read_uvarint()

    timestamp = cur.read_uvarint()
    return ReexecEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_envelope_sha256,
        worker_pubkey=worker_pubkey,
        verifier_pubkey=verifier_pubkey,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        verifier_output_sha256=verifier_output_sha256,
        verdict=verdict,
        match_mode=match_mode,
        match_ratio_bps=match_ratio_bps,
        max_logprob_gap_milli=max_logprob_gap_milli,
        first_divergent_index=first_divergent_index,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x05: `dispute_step` — Log2(T) Token Bisection & Single-Step Fraud Proof
# ---------------------------------------------------------------------------

DISPUTE_FLAG_CUSTOM_EPS = 1 << 0
DISPUTE_FLAG_HAS_MERKLE = 1 << 1
DISPUTE_FLAG_HAS_TOKEN_TEXT = 1 << 2
DISPUTE_FLAG_RESERVED_MASK = 0xF8

_DISPUTE_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "claim_envelope_sha256",
        "challenger_pubkey",
        "worker_pubkey",
        "round_index",
        "range_lo",
        "range_hi",
        "first_divergent_index",
        "prefix_sha256",
        "claimed_token_id",
        "true_top1_token_id",
        "claimed_token_text",
        "true_top1_token_text",
        "margin_gap_milli",
        "eps_tie_milli",
        "merkle_directions",
        "merkle_siblings",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class DisputeStepEnvelope:
    """`p4i/v2` op `0x05` (`dispute_step`): Single-token bisection fraud proof."""

    job_id: bytes
    claim_envelope_sha256: bytes
    challenger_pubkey: bytes
    worker_pubkey: bytes
    round_index: int
    range_lo: int
    range_hi: int
    first_divergent_index: int
    prefix_sha256: bytes
    claimed_token_id: int
    true_top1_token_id: int
    margin_gap_milli: int
    timestamp: int
    claimed_token_text: str = ""
    true_top1_token_text: str = ""
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI
    merkle_directions: tuple[str, ...] = ()
    merkle_siblings: tuple[bytes, ...] = ()
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.DISPUTE_STEP
    op_name: str = "dispute_step"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self, "claim_envelope_sha256", _require_bytes_len(self.claim_envelope_sha256, 32, "claim_envelope_sha256")
        )
        c_pk = _require_bytes_len(self.challenger_pubkey, 32, "challenger_pubkey")
        w_pk = _require_bytes_len(self.worker_pubkey, 32, "worker_pubkey")
        if c_pk == w_pk:
            raise InvalidEnvelopeValueError("dispute_step forbids challenger_pubkey == worker_pubkey")
        object.__setattr__(self, "challenger_pubkey", c_pk)
        object.__setattr__(self, "worker_pubkey", w_pk)
        _require_u64(self.round_index, "round_index", maximum=MAX_BISECTION_ROUND)
        lo = _require_u64(self.range_lo, "range_lo", maximum=MAX_CONTEXT_TOKENS)
        hi = _require_u64(self.range_hi, "range_hi", maximum=MAX_CONTEXT_TOKENS)
        t_star = _require_u64(self.first_divergent_index, "first_divergent_index", maximum=MAX_CONTEXT_TOKENS)
        if not (lo <= t_star <= hi):
            raise InvalidEnvelopeValueError(
                f"dispute_step requires range_lo <= first_divergent_index <= range_hi ({lo}, {t_star}, {hi})"
            )
        object.__setattr__(self, "prefix_sha256", _require_bytes_len(self.prefix_sha256, 32, "prefix_sha256"))
        _require_u64(self.claimed_token_id, "claimed_token_id")
        _require_u64(self.true_top1_token_id, "true_top1_token_id")
        _require_utf8_str(self.claimed_token_text, "claimed_token_text", max_bytes=MAX_TOKEN_TEXT_BYTES)
        _require_utf8_str(self.true_top1_token_text, "true_top1_token_text", max_bytes=MAX_TOKEN_TEXT_BYTES)
        _require_u64(self.margin_gap_milli, "margin_gap_milli")
        _require_u64(self.eps_tie_milli, "eps_tie_milli", maximum=100_000)

        sibs = _require_distinct_hash_tuple(
            self.merkle_siblings,
            "merkle_siblings",
            min_items=0,
            max_items=MAX_MERKLE_DEPTH,
            allow_duplicates=True,
        )
        if not isinstance(self.merkle_directions, (tuple, list)):
            raise InvalidEnvelopeValueError("merkle_directions must be a sequence of 'left'/'right'")
        dirs = tuple(self.merkle_directions)
        if len(dirs) != len(sibs):
            raise InvalidEnvelopeValueError("merkle_directions and merkle_siblings lengths must match")
        for d in dirs:
            if d not in ("left", "right"):
                raise InvalidEnvelopeValueError(f"invalid merkle direction: {d!r}")
        object.__setattr__(self, "merkle_directions", dirs)
        object.__setattr__(self, "merkle_siblings", sibs)
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "challenger_pubkey": self.challenger_pubkey.hex(),
            "claim_envelope_sha256": self.claim_envelope_sha256.hex(),
            "claimed_token_id": self.claimed_token_id,
            "claimed_token_text": self.claimed_token_text,
            "eps_tie_milli": self.eps_tie_milli,
            "first_divergent_index": self.first_divergent_index,
            "job_id": self.job_id.hex(),
            "margin_gap_milli": self.margin_gap_milli,
            "merkle_directions": list(self.merkle_directions),
            "merkle_siblings": [s.hex() for s in self.merkle_siblings],
            "op": "dispute_step",
            "parent_inscription": self.parent_inscription,
            "prefix_sha256": self.prefix_sha256.hex(),
            "range_hi": self.range_hi,
            "range_lo": self.range_lo,
            "round_index": self.round_index,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "true_top1_token_id": self.true_top1_token_id,
            "true_top1_token_text": self.true_top1_token_text,
            "v": PROTOCOL_VERSION,
            "worker_pubkey": self.worker_pubkey.hex(),
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> DisputeStepEnvelope:
        _check_exact_json_keys(obj, _DISPUTE_JSON_KEYS, "dispute_step")
        raw_sibs = obj["merkle_siblings"]
        if not isinstance(raw_sibs, list):
            raise InvalidEnvelopeValueError("merkle_siblings must be a list of hex strings")
        sibs = tuple(_parse_hex_fixed(h, 32, f"merkle_siblings[{i}]") for i, h in enumerate(raw_sibs))
        raw_dirs = obj["merkle_directions"]
        if not isinstance(raw_dirs, list):
            raise InvalidEnvelopeValueError("merkle_directions must be a list")
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            claim_envelope_sha256=_parse_hex_fixed(obj["claim_envelope_sha256"], 32, "claim_envelope_sha256"),
            challenger_pubkey=_parse_hex_fixed(obj["challenger_pubkey"], 32, "challenger_pubkey"),
            worker_pubkey=_parse_hex_fixed(obj["worker_pubkey"], 32, "worker_pubkey"),
            round_index=obj["round_index"],
            range_lo=obj["range_lo"],
            range_hi=obj["range_hi"],
            first_divergent_index=obj["first_divergent_index"],
            prefix_sha256=_parse_hex_fixed(obj["prefix_sha256"], 32, "prefix_sha256"),
            claimed_token_id=obj["claimed_token_id"],
            true_top1_token_id=obj["true_top1_token_id"],
            claimed_token_text=obj["claimed_token_text"],
            true_top1_token_text=obj["true_top1_token_text"],
            margin_gap_milli=obj["margin_gap_milli"],
            eps_tie_milli=obj["eps_tie_milli"],
            merkle_directions=tuple(raw_dirs),
            merkle_siblings=sibs,
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_dispute_payload(env: DisputeStepEnvelope) -> bytes:
    flags = 0
    if env.eps_tie_milli != DEFAULT_EPS_TIE_MILLI:
        flags |= DISPUTE_FLAG_CUSTOM_EPS
    if env.merkle_siblings:
        flags |= DISPUTE_FLAG_HAS_MERKLE
    if env.claimed_token_text or env.true_top1_token_text:
        flags |= DISPUTE_FLAG_HAS_TOKEN_TEXT

    parts = [
        bytes([flags]),
        env.job_id,
        env.claim_envelope_sha256,
        env.challenger_pubkey,
        env.worker_pubkey,
        encode_uvarint(env.round_index),
        encode_uvarint(env.range_lo),
        encode_uvarint(env.range_hi),
        encode_uvarint(env.first_divergent_index),
        env.prefix_sha256,
        encode_uvarint(env.claimed_token_id),
        encode_uvarint(env.true_top1_token_id),
    ]
    if flags & DISPUTE_FLAG_HAS_TOKEN_TEXT:
        parts.append(_encode_utf8(env.claimed_token_text, max_bytes=MAX_TOKEN_TEXT_BYTES))
        parts.append(_encode_utf8(env.true_top1_token_text, max_bytes=MAX_TOKEN_TEXT_BYTES))
    parts.append(encode_uvarint(env.margin_gap_milli))
    if flags & DISPUTE_FLAG_CUSTOM_EPS:
        parts.append(encode_uvarint(env.eps_tie_milli))
    if flags & DISPUTE_FLAG_HAS_MERKLE:
        depth = len(env.merkle_siblings)
        parts.append(encode_uvarint(depth))
        n_bmap = (depth + 7) // 8
        bmap = bytearray(n_bmap)
        for i, d in enumerate(env.merkle_directions):
            if d == "right":
                bmap[i // 8] |= 1 << (i % 8)
        parts.append(bytes(bmap))
        parts.extend(env.merkle_siblings)
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_dispute_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> DisputeStepEnvelope:
    flags = cur.read_u8()
    if flags & DISPUTE_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"dispute_step reserved flag bit set: 0x{flags:02x}")

    job_id = cur.read_bytes(32)
    claim_envelope_sha256 = cur.read_bytes(32)
    challenger_pubkey = cur.read_bytes(32)
    worker_pubkey = cur.read_bytes(32)
    round_index = cur.read_uvarint()
    range_lo = cur.read_uvarint()
    range_hi = cur.read_uvarint()
    first_divergent_index = cur.read_uvarint()
    prefix_sha256 = cur.read_bytes(32)
    claimed_token_id = cur.read_uvarint()
    true_top1_token_id = cur.read_uvarint()

    if flags & DISPUTE_FLAG_HAS_TOKEN_TEXT:
        claimed_token_text = cur.read_utf8(max_bytes=MAX_TOKEN_TEXT_BYTES)
        true_top1_token_text = cur.read_utf8(max_bytes=MAX_TOKEN_TEXT_BYTES)
        if not claimed_token_text and not true_top1_token_text:
            raise NonCanonicalEncodingError("dispute_step HAS_TOKEN_TEXT set with both strings empty")
    else:
        claimed_token_text = ""
        true_top1_token_text = ""

    margin_gap_milli = cur.read_uvarint()
    if flags & DISPUTE_FLAG_CUSTOM_EPS:
        eps_tie_milli = cur.read_uvarint()
        if eps_tie_milli == DEFAULT_EPS_TIE_MILLI:
            raise NonCanonicalEncodingError("dispute_step explicit default eps_tie_milli must be elided")
    else:
        eps_tie_milli = DEFAULT_EPS_TIE_MILLI

    merkle_directions: tuple[str, ...] = ()
    merkle_siblings: tuple[bytes, ...] = ()
    if flags & DISPUTE_FLAG_HAS_MERKLE:
        depth = cur.read_uvarint()
        if depth == 0:
            raise NonCanonicalEncodingError("dispute_step HAS_MERKLE set with depth=0")
        if depth > MAX_MERKLE_DEPTH:
            raise OversizedFrameError(f"dispute_step merkle depth {depth} exceeds limit {MAX_MERKLE_DEPTH}")
        n_bmap = (depth + 7) // 8
        bmap = cur.read_bytes(n_bmap)
        # Reject any non-zero padding bits beyond `depth` for strict zero malleability
        rem_bits = depth % 8
        if rem_bits != 0:
            pad_mask = (~((1 << rem_bits) - 1)) & 0xFF
            if bmap[-1] & pad_mask:
                raise ReservedBitError("dispute_step merkle bitmap has non-zero padding bits")
        dirs = tuple("right" if (bmap[i // 8] & (1 << (i % 8))) else "left" for i in range(depth))
        sibs = tuple(cur.read_bytes(32) for _ in range(depth))
        merkle_directions = dirs
        merkle_siblings = sibs

    timestamp = cur.read_uvarint()
    return DisputeStepEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_envelope_sha256,
        challenger_pubkey=challenger_pubkey,
        worker_pubkey=worker_pubkey,
        round_index=round_index,
        range_lo=range_lo,
        range_hi=range_hi,
        first_divergent_index=first_divergent_index,
        prefix_sha256=prefix_sha256,
        claimed_token_id=claimed_token_id,
        true_top1_token_id=true_top1_token_id,
        claimed_token_text=claimed_token_text,
        true_top1_token_text=true_top1_token_text,
        margin_gap_milli=margin_gap_milli,
        eps_tie_milli=eps_tie_milli,
        merkle_directions=merkle_directions,
        merkle_siblings=merkle_siblings,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x06: `settle` — Exact-Integer Zero-Sum Settlement Receipt
# ---------------------------------------------------------------------------

SETTLE_FLAG_VERDICT_MASK = 0x03
SETTLE_FLAG_HAS_TXID = 1 << 2
SETTLE_FLAG_HAS_REFUND = 1 << 3
SETTLE_FLAG_HAS_BURN = 1 << 4
SETTLE_FLAG_HAS_VERIFIERS = 1 << 5
SETTLE_FLAG_RESERVED_MASK = 0xC0

_SETTLE_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "claim_envelope_sha256",
        "settler_pubkey",
        "worker_pubkey",
        "verdict",
        "escrow_in_sats",
        "worker_payout_sats",
        "verifier_payout_sats",
        "buyer_refund_sats",
        "burn_sats",
        "verifier_pubkeys",
        "settlement_txid",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class SettleEnvelope:
    """`p4i/v2` op `0x06` (`settle`): Zero-sum exact-integer settlement receipt."""

    job_id: bytes
    claim_envelope_sha256: bytes
    settler_pubkey: bytes
    worker_pubkey: bytes
    verdict: str
    escrow_in_sats: int
    worker_payout_sats: int
    verifier_payout_sats: int
    timestamp: int
    buyer_refund_sats: int = 0
    burn_sats: int = 0
    verifier_pubkeys: tuple[bytes, ...] = ()
    settlement_txid: bytes | None = None
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.SETTLE
    op_name: str = "settle"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self, "claim_envelope_sha256", _require_bytes_len(self.claim_envelope_sha256, 32, "claim_envelope_sha256")
        )
        object.__setattr__(
            self, "settler_pubkey", _require_bytes_len(self.settler_pubkey, 32, "settler_pubkey")
        )
        object.__setattr__(
            self, "worker_pubkey", _require_bytes_len(self.worker_pubkey, 32, "worker_pubkey")
        )
        if self.verdict not in SETTLE_VERDICT_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported settle verdict: {self.verdict!r}")
        ein = _require_u64(self.escrow_in_sats, "escrow_in_sats")
        wp = _require_u64(self.worker_payout_sats, "worker_payout_sats")
        vp = _require_u64(self.verifier_payout_sats, "verifier_payout_sats")
        br = _require_u64(self.buyer_refund_sats, "buyer_refund_sats")
        bn = _require_u64(self.burn_sats, "burn_sats")
        if wp + vp + br + bn != ein:
            raise InvalidEnvelopeValueError(
                f"settle zero-sum violation: escrow_in={ein} != outflows={wp + vp + br + bn}"
            )
        vpks = _require_distinct_hash_tuple(
            self.verifier_pubkeys,
            "verifier_pubkeys",
            min_items=0,
            max_items=MAX_VERIFIER_PUBKEYS,
        )
        object.__setattr__(self, "verifier_pubkeys", vpks)
        object.__setattr__(
            self, "settlement_txid", _require_opt_bytes_len(self.settlement_txid, 32, "settlement_txid")
        )
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    @property
    def supply_drift(self) -> int:
        return self.escrow_in_sats - (
            self.worker_payout_sats + self.verifier_payout_sats + self.buyer_refund_sats + self.burn_sats
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "burn_sats": self.burn_sats,
            "buyer_refund_sats": self.buyer_refund_sats,
            "claim_envelope_sha256": self.claim_envelope_sha256.hex(),
            "escrow_in_sats": self.escrow_in_sats,
            "job_id": self.job_id.hex(),
            "op": "settle",
            "parent_inscription": self.parent_inscription,
            "settlement_txid": self.settlement_txid.hex() if self.settlement_txid is not None else None,
            "settler_pubkey": self.settler_pubkey.hex(),
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "v": PROTOCOL_VERSION,
            "verdict": self.verdict,
            "verifier_payout_sats": self.verifier_payout_sats,
            "verifier_pubkeys": [pk.hex() for pk in self.verifier_pubkeys],
            "worker_payout_sats": self.worker_payout_sats,
            "worker_pubkey": self.worker_pubkey.hex(),
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> SettleEnvelope:
        _check_exact_json_keys(obj, _SETTLE_JSON_KEYS, "settle")
        raw_vpks = obj["verifier_pubkeys"]
        if not isinstance(raw_vpks, list):
            raise InvalidEnvelopeValueError("verifier_pubkeys must be a list")
        vpks = tuple(_parse_hex_fixed(pk, 32, f"verifier_pubkeys[{i}]") for i, pk in enumerate(raw_vpks))
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            claim_envelope_sha256=_parse_hex_fixed(obj["claim_envelope_sha256"], 32, "claim_envelope_sha256"),
            settler_pubkey=_parse_hex_fixed(obj["settler_pubkey"], 32, "settler_pubkey"),
            worker_pubkey=_parse_hex_fixed(obj["worker_pubkey"], 32, "worker_pubkey"),
            verdict=obj["verdict"],
            escrow_in_sats=obj["escrow_in_sats"],
            worker_payout_sats=obj["worker_payout_sats"],
            verifier_payout_sats=obj["verifier_payout_sats"],
            buyer_refund_sats=obj["buyer_refund_sats"],
            burn_sats=obj["burn_sats"],
            verifier_pubkeys=vpks,
            settlement_txid=_parse_opt_hex_fixed(obj["settlement_txid"], 32, "settlement_txid"),
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_settle_payload(env: SettleEnvelope) -> bytes:
    flags = SETTLE_VERDICT_TO_ID[env.verdict]
    if env.settlement_txid is not None:
        flags |= SETTLE_FLAG_HAS_TXID
    if env.buyer_refund_sats != 0:
        flags |= SETTLE_FLAG_HAS_REFUND
    if env.burn_sats != 0:
        flags |= SETTLE_FLAG_HAS_BURN
    if env.verifier_pubkeys:
        flags |= SETTLE_FLAG_HAS_VERIFIERS

    parts = [
        bytes([flags]),
        env.job_id,
        env.claim_envelope_sha256,
        env.settler_pubkey,
        env.worker_pubkey,
        encode_uvarint(env.worker_payout_sats),
        encode_uvarint(env.verifier_payout_sats),
    ]
    if flags & SETTLE_FLAG_HAS_REFUND:
        parts.append(encode_uvarint(env.buyer_refund_sats))
    if flags & SETTLE_FLAG_HAS_BURN:
        parts.append(encode_uvarint(env.burn_sats))
    if flags & SETTLE_FLAG_HAS_VERIFIERS:
        parts.append(encode_uvarint(len(env.verifier_pubkeys)))
        parts.extend(env.verifier_pubkeys)
    if flags & SETTLE_FLAG_HAS_TXID:
        assert env.settlement_txid is not None
        parts.append(env.settlement_txid)
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_settle_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> SettleEnvelope:
    flags = cur.read_u8()
    if flags & SETTLE_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"settle reserved flag bit set: 0x{flags:02x}")
    verdict = SETTLE_VERDICTS[flags & SETTLE_FLAG_VERDICT_MASK]
    job_id = cur.read_bytes(32)
    claim_envelope_sha256 = cur.read_bytes(32)
    settler_pubkey = cur.read_bytes(32)
    worker_pubkey = cur.read_bytes(32)
    worker_payout_sats = cur.read_uvarint()
    verifier_payout_sats = cur.read_uvarint()

    if flags & SETTLE_FLAG_HAS_REFUND:
        buyer_refund_sats = cur.read_uvarint()
        if buyer_refund_sats == 0:
            raise NonCanonicalEncodingError("settle HAS_REFUND set with buyer_refund_sats=0")
    else:
        buyer_refund_sats = 0

    if flags & SETTLE_FLAG_HAS_BURN:
        burn_sats = cur.read_uvarint()
        if burn_sats == 0:
            raise NonCanonicalEncodingError("settle HAS_BURN set with burn_sats=0")
    else:
        burn_sats = 0

    verifier_pubkeys: tuple[bytes, ...] = ()
    if flags & SETTLE_FLAG_HAS_VERIFIERS:
        v_cnt = cur.read_uvarint()
        if v_cnt == 0:
            raise NonCanonicalEncodingError("settle HAS_VERIFIERS set with count=0")
        if v_cnt > MAX_VERIFIER_PUBKEYS:
            raise OversizedFrameError(f"settle verifier count {v_cnt} exceeds limit {MAX_VERIFIER_PUBKEYS}")
        verifier_pubkeys = tuple(cur.read_bytes(32) for _ in range(v_cnt))

    settlement_txid = cur.read_bytes(32) if (flags & SETTLE_FLAG_HAS_TXID) else None
    timestamp = cur.read_uvarint()

    escrow_in_sats = worker_payout_sats + verifier_payout_sats + buyer_refund_sats + burn_sats
    if escrow_in_sats > U64_MAX:
        raise InvalidEnvelopeValueError("settle derived escrow_in_sats overflows u64")

    return SettleEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_envelope_sha256,
        settler_pubkey=settler_pubkey,
        worker_pubkey=worker_pubkey,
        verdict=verdict,
        escrow_in_sats=escrow_in_sats,
        worker_payout_sats=worker_payout_sats,
        verifier_payout_sats=verifier_payout_sats,
        buyer_refund_sats=buyer_refund_sats,
        burn_sats=burn_sats,
        verifier_pubkeys=verifier_pubkeys,
        settlement_txid=settlement_txid,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x07: `slash` — Multi-Party Fraud-Proof Slashing Receipt
# ---------------------------------------------------------------------------

SLASH_FLAG_REASON_MASK = 0x07
SLASH_FLAG_HAS_FIRST_DIV = 1 << 3
SLASH_FLAG_CUSTOM_QUORUM = 1 << 4
SLASH_FLAG_RESERVED_MASK = 0xE0

_SLASH_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "job_id",
        "dispute_envelope_sha256",
        "challenger_pubkey",
        "slashed_pubkeys",
        "reason",
        "first_divergent_index",
        "escrow_in_sats",
        "slashed_bond_sats",
        "buyer_refund_sats",
        "challenger_bounty_sats",
        "burn_sats",
        "tiebreaker_quorum_yes",
        "tiebreaker_quorum_total",
        "burn_op_return_hash",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class SlashEnvelope:
    """`p4i/v2` op `0x07` (`slash`): Fraud-proof bond slashing receipt (`supply_drift == 0`)."""

    job_id: bytes
    dispute_envelope_sha256: bytes
    challenger_pubkey: bytes
    slashed_pubkeys: tuple[bytes, ...]
    reason: str
    escrow_in_sats: int
    slashed_bond_sats: int
    buyer_refund_sats: int
    challenger_bounty_sats: int
    burn_sats: int
    burn_op_return_hash: bytes
    timestamp: int
    first_divergent_index: int | None = None
    tiebreaker_quorum_yes: int = DEFAULT_QUORUM_YES
    tiebreaker_quorum_total: int = DEFAULT_QUORUM_TOTAL
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.SLASH
    op_name: str = "slash"

    def __post_init__(self) -> None:
        object.__setattr__(self, "job_id", _require_bytes_len(self.job_id, 32, "job_id"))
        object.__setattr__(
            self,
            "dispute_envelope_sha256",
            _require_bytes_len(self.dispute_envelope_sha256, 32, "dispute_envelope_sha256"),
        )
        c_pk = _require_bytes_len(self.challenger_pubkey, 32, "challenger_pubkey")
        object.__setattr__(self, "challenger_pubkey", c_pk)
        spks = _require_distinct_hash_tuple(
            self.slashed_pubkeys,
            "slashed_pubkeys",
            min_items=1,
            max_items=MAX_SLASHED_PUBKEYS,
        )
        if c_pk in spks:
            raise InvalidEnvelopeValueError("slash forbids challenger_pubkey inside slashed_pubkeys")
        object.__setattr__(self, "slashed_pubkeys", spks)
        if self.reason not in SLASH_REASON_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported slash reason: {self.reason!r}")
        if self.first_divergent_index is not None:
            _require_u64(self.first_divergent_index, "first_divergent_index", maximum=MAX_CONTEXT_TOKENS)
        ein = _require_u64(self.escrow_in_sats, "escrow_in_sats")
        sb = _require_u64(self.slashed_bond_sats, "slashed_bond_sats")
        br = _require_u64(self.buyer_refund_sats, "buyer_refund_sats")
        cb = _require_u64(self.challenger_bounty_sats, "challenger_bounty_sats")
        bn = _require_u64(self.burn_sats, "burn_sats")
        if ein + sb != br + cb + bn:
            raise InvalidEnvelopeValueError(
                f"slash zero-sum violation: inflows={ein + sb} != outflows={br + cb + bn}"
            )
        qy = _require_u64(self.tiebreaker_quorum_yes, "tiebreaker_quorum_yes", minimum=1, maximum=MAX_QUORUM_TOTAL)
        qt = _require_u64(self.tiebreaker_quorum_total, "tiebreaker_quorum_total", minimum=1, maximum=MAX_QUORUM_TOTAL)
        if qy > qt:
            raise InvalidEnvelopeValueError(f"slash quorum_yes ({qy}) > quorum_total ({qt})")
        object.__setattr__(
            self, "burn_op_return_hash", _require_bytes_len(self.burn_op_return_hash, 32, "burn_op_return_hash")
        )
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    @property
    def supply_drift(self) -> int:
        return (self.escrow_in_sats + self.slashed_bond_sats) - (
            self.buyer_refund_sats + self.challenger_bounty_sats + self.burn_sats
        )

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "burn_op_return_hash": self.burn_op_return_hash.hex(),
            "burn_sats": self.burn_sats,
            "buyer_refund_sats": self.buyer_refund_sats,
            "challenger_bounty_sats": self.challenger_bounty_sats,
            "challenger_pubkey": self.challenger_pubkey.hex(),
            "dispute_envelope_sha256": self.dispute_envelope_sha256.hex(),
            "escrow_in_sats": self.escrow_in_sats,
            "first_divergent_index": self.first_divergent_index,
            "job_id": self.job_id.hex(),
            "op": "slash",
            "parent_inscription": self.parent_inscription,
            "reason": self.reason,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "slashed_bond_sats": self.slashed_bond_sats,
            "slashed_pubkeys": [pk.hex() for pk in self.slashed_pubkeys],
            "tiebreaker_quorum_total": self.tiebreaker_quorum_total,
            "tiebreaker_quorum_yes": self.tiebreaker_quorum_yes,
            "timestamp": self.timestamp,
            "v": PROTOCOL_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> SlashEnvelope:
        _check_exact_json_keys(obj, _SLASH_JSON_KEYS, "slash")
        raw_spks = obj["slashed_pubkeys"]
        if not isinstance(raw_spks, list):
            raise InvalidEnvelopeValueError("slashed_pubkeys must be a list")
        spks = tuple(_parse_hex_fixed(pk, 32, f"slashed_pubkeys[{i}]") for i, pk in enumerate(raw_spks))
        return cls(
            job_id=_parse_hex_fixed(obj["job_id"], 32, "job_id"),
            dispute_envelope_sha256=_parse_hex_fixed(
                obj["dispute_envelope_sha256"], 32, "dispute_envelope_sha256"
            ),
            challenger_pubkey=_parse_hex_fixed(obj["challenger_pubkey"], 32, "challenger_pubkey"),
            slashed_pubkeys=spks,
            reason=obj["reason"],
            first_divergent_index=obj["first_divergent_index"],
            escrow_in_sats=obj["escrow_in_sats"],
            slashed_bond_sats=obj["slashed_bond_sats"],
            buyer_refund_sats=obj["buyer_refund_sats"],
            challenger_bounty_sats=obj["challenger_bounty_sats"],
            burn_sats=obj["burn_sats"],
            tiebreaker_quorum_yes=obj["tiebreaker_quorum_yes"],
            tiebreaker_quorum_total=obj["tiebreaker_quorum_total"],
            burn_op_return_hash=_parse_hex_fixed(obj["burn_op_return_hash"], 32, "burn_op_return_hash"),
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_slash_payload(env: SlashEnvelope) -> bytes:
    flags = SLASH_REASON_TO_ID[env.reason]
    if env.first_divergent_index is not None:
        flags |= SLASH_FLAG_HAS_FIRST_DIV
    if not (
        env.tiebreaker_quorum_yes == DEFAULT_QUORUM_YES
        and env.tiebreaker_quorum_total == DEFAULT_QUORUM_TOTAL
    ):
        flags |= SLASH_FLAG_CUSTOM_QUORUM

    parts = [
        bytes([flags]),
        env.job_id,
        env.dispute_envelope_sha256,
        env.challenger_pubkey,
        encode_uvarint(len(env.slashed_pubkeys)),
        *env.slashed_pubkeys,
    ]
    if flags & SLASH_FLAG_HAS_FIRST_DIV:
        assert env.first_divergent_index is not None
        parts.append(encode_uvarint(env.first_divergent_index))
    parts.extend(
        (
            encode_uvarint(env.escrow_in_sats),
            encode_uvarint(env.slashed_bond_sats),
            encode_uvarint(env.buyer_refund_sats),
            encode_uvarint(env.challenger_bounty_sats),
        )
    )
    if flags & SLASH_FLAG_CUSTOM_QUORUM:
        parts.append(encode_uvarint(env.tiebreaker_quorum_yes))
        parts.append(encode_uvarint(env.tiebreaker_quorum_total))
    parts.append(env.burn_op_return_hash)
    parts.append(encode_uvarint(env.timestamp))
    return b"".join(parts)


def _decode_slash_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> SlashEnvelope:
    flags = cur.read_u8()
    if flags & SLASH_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"slash reserved flag bit set: 0x{flags:02x}")
    reason_id = flags & SLASH_FLAG_REASON_MASK
    if reason_id >= len(SLASH_REASONS):
        raise InvalidEnvelopeValueError(f"invalid slash reason code: {reason_id}")
    reason = SLASH_REASONS[reason_id]

    job_id = cur.read_bytes(32)
    dispute_envelope_sha256 = cur.read_bytes(32)
    challenger_pubkey = cur.read_bytes(32)
    s_cnt = cur.read_uvarint()
    if s_cnt == 0:
        raise InvalidEnvelopeValueError("slash requires at least 1 slashed_pubkey")
    if s_cnt > MAX_SLASHED_PUBKEYS:
        raise OversizedFrameError(f"slash pubkey count {s_cnt} exceeds limit {MAX_SLASHED_PUBKEYS}")
    slashed_pubkeys = tuple(cur.read_bytes(32) for _ in range(s_cnt))

    first_divergent_index = cur.read_uvarint() if (flags & SLASH_FLAG_HAS_FIRST_DIV) else None
    escrow_in_sats = cur.read_uvarint()
    slashed_bond_sats = cur.read_uvarint()
    buyer_refund_sats = cur.read_uvarint()
    challenger_bounty_sats = cur.read_uvarint()

    inflows = escrow_in_sats + slashed_bond_sats
    paid = buyer_refund_sats + challenger_bounty_sats
    if paid > inflows:
        raise InvalidEnvelopeValueError(
            f"slash payouts ({paid}) exceed inflows ({inflows})"
        )
    burn_sats = inflows - paid
    if burn_sats > U64_MAX:
        raise InvalidEnvelopeValueError("slash derived burn_sats overflows u64")

    if flags & SLASH_FLAG_CUSTOM_QUORUM:
        qy = cur.read_uvarint()
        qt = cur.read_uvarint()
        if qy == DEFAULT_QUORUM_YES and qt == DEFAULT_QUORUM_TOTAL:
            raise NonCanonicalEncodingError("slash explicit default quorum (2/3) must be elided")
    else:
        qy = DEFAULT_QUORUM_YES
        qt = DEFAULT_QUORUM_TOTAL

    burn_op_return_hash = cur.read_bytes(32)
    timestamp = cur.read_uvarint()
    return SlashEnvelope(
        job_id=job_id,
        dispute_envelope_sha256=dispute_envelope_sha256,
        challenger_pubkey=challenger_pubkey,
        slashed_pubkeys=slashed_pubkeys,
        reason=reason,
        first_divergent_index=first_divergent_index,
        escrow_in_sats=escrow_in_sats,
        slashed_bond_sats=slashed_bond_sats,
        buyer_refund_sats=buyer_refund_sats,
        challenger_bounty_sats=challenger_bounty_sats,
        burn_sats=burn_sats,
        tiebreaker_quorum_yes=qy,
        tiebreaker_quorum_total=qt,
        burn_op_return_hash=burn_op_return_hash,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Op 0x08: `provider` — Zero-Tunnel Provider Capability & Bond Beacon
# ---------------------------------------------------------------------------

PROVIDER_FLAG_DIALECT_MASK = 0x07
PROVIDER_FLAG_CUSTOM_SHARD = 1 << 3
PROVIDER_FLAG_HAS_BIRTH_LINEAGE = 1 << 4
PROVIDER_FLAG_CUSTOM_BOND = 1 << 5
PROVIDER_FLAG_ACCEPTS_REEXEC = 1 << 6
PROVIDER_FLAG_ACCEPTS_TIEBREAK = 1 << 7

_PROVIDER_JSON_KEYS = frozenset(
    {
        "v",
        "op",
        "provider_pubkey",
        "model_id",
        "model_weights_sha256",
        "chat_template_sha256",
        "circuits_shard_sha256",
        "birth_lineage_sha256",
        "dialect",
        "bond_sats",
        "quote_sats_per_1k_tok",
        "max_context_tokens",
        "concurrent_slots",
        "accepts_reexec",
        "accepts_tiebreak",
        "payout_address",
        "timestamp",
        "parent_inscription",
        "sig_bip340",
    }
)


@dataclass(frozen=True)
class ProviderEnvelope:
    """`p4i/v2` op `0x08` (`provider`): Zero-tunnel provider model/shard/bond beacon."""

    provider_pubkey: bytes
    model_id: str
    model_weights_sha256: bytes
    chat_template_sha256: bytes
    dialect: str
    quote_sats_per_1k_tok: int
    max_context_tokens: int
    payout_address: str
    timestamp: int
    circuits_shard_sha256: bytes = CANONICAL_SHARD_SHA256_BYTES
    birth_lineage_sha256: bytes | None = None
    bond_sats: int = DEFAULT_BOND_SATS
    concurrent_slots: int = 1
    accepts_reexec: bool = True
    accepts_tiebreak: bool = True
    parent_inscription: str | None = None
    sig_bip340: bytes | None = None

    op_code: OpCode = OpCode.PROVIDER
    op_name: str = "provider"

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "provider_pubkey", _require_bytes_len(self.provider_pubkey, 32, "provider_pubkey")
        )
        _require_utf8_str(self.model_id, "model_id", min_bytes=1, max_bytes=MAX_MODEL_ID_BYTES)
        object.__setattr__(
            self, "model_weights_sha256", _require_bytes_len(self.model_weights_sha256, 32, "model_weights_sha256")
        )
        object.__setattr__(
            self, "chat_template_sha256", _require_bytes_len(self.chat_template_sha256, 32, "chat_template_sha256")
        )
        object.__setattr__(
            self, "circuits_shard_sha256", _require_bytes_len(self.circuits_shard_sha256, 32, "circuits_shard_sha256")
        )
        object.__setattr__(
            self,
            "birth_lineage_sha256",
            _require_opt_bytes_len(self.birth_lineage_sha256, 32, "birth_lineage_sha256"),
        )
        if self.dialect not in PROVIDER_DIALECT_TO_ID:
            raise InvalidEnvelopeValueError(f"unsupported provider dialect: {self.dialect!r}")
        _require_u64(self.bond_sats, "bond_sats")
        _require_u64(self.quote_sats_per_1k_tok, "quote_sats_per_1k_tok")
        _require_u64(self.max_context_tokens, "max_context_tokens", minimum=1, maximum=MAX_CONTEXT_TOKENS)
        _require_u64(self.concurrent_slots, "concurrent_slots", minimum=1, maximum=MAX_CONCURRENT_SLOTS)
        _require_bool(self.accepts_reexec, "accepts_reexec")
        _require_bool(self.accepts_tiebreak, "accepts_tiebreak")
        _require_utf8_str(
            self.payout_address,
            "payout_address",
            min_bytes=1,
            max_bytes=MAX_ADDRESS_BYTES,
            ascii_printable=True,
        )
        _require_u64(self.timestamp, "timestamp")
        parent, sig = _validate_common(self.parent_inscription, self.sig_bip340)
        object.__setattr__(self, "parent_inscription", parent)
        object.__setattr__(self, "sig_bip340", sig)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "accepts_reexec": self.accepts_reexec,
            "accepts_tiebreak": self.accepts_tiebreak,
            "birth_lineage_sha256": (
                self.birth_lineage_sha256.hex() if self.birth_lineage_sha256 is not None else None
            ),
            "bond_sats": self.bond_sats,
            "chat_template_sha256": self.chat_template_sha256.hex(),
            "circuits_shard_sha256": self.circuits_shard_sha256.hex(),
            "concurrent_slots": self.concurrent_slots,
            "dialect": self.dialect,
            "max_context_tokens": self.max_context_tokens,
            "model_id": self.model_id,
            "model_weights_sha256": self.model_weights_sha256.hex(),
            "op": "provider",
            "parent_inscription": self.parent_inscription,
            "payout_address": self.payout_address,
            "provider_pubkey": self.provider_pubkey.hex(),
            "quote_sats_per_1k_tok": self.quote_sats_per_1k_tok,
            "sig_bip340": self.sig_bip340.hex() if self.sig_bip340 is not None else None,
            "timestamp": self.timestamp,
            "v": PROTOCOL_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> ProviderEnvelope:
        _check_exact_json_keys(obj, _PROVIDER_JSON_KEYS, "provider")
        return cls(
            provider_pubkey=_parse_hex_fixed(obj["provider_pubkey"], 32, "provider_pubkey"),
            model_id=obj["model_id"],
            model_weights_sha256=_parse_hex_fixed(obj["model_weights_sha256"], 32, "model_weights_sha256"),
            chat_template_sha256=_parse_hex_fixed(obj["chat_template_sha256"], 32, "chat_template_sha256"),
            circuits_shard_sha256=_parse_hex_fixed(obj["circuits_shard_sha256"], 32, "circuits_shard_sha256"),
            birth_lineage_sha256=_parse_opt_hex_fixed(
                obj["birth_lineage_sha256"], 32, "birth_lineage_sha256"
            ),
            dialect=obj["dialect"],
            bond_sats=obj["bond_sats"],
            quote_sats_per_1k_tok=obj["quote_sats_per_1k_tok"],
            max_context_tokens=obj["max_context_tokens"],
            concurrent_slots=obj["concurrent_slots"],
            accepts_reexec=obj["accepts_reexec"],
            accepts_tiebreak=obj["accepts_tiebreak"],
            payout_address=obj["payout_address"],
            timestamp=obj["timestamp"],
            parent_inscription=obj["parent_inscription"],
            sig_bip340=_parse_opt_hex_fixed(obj["sig_bip340"], 64, "sig_bip340"),
        )


def _encode_provider_payload(env: ProviderEnvelope) -> bytes:
    flags = PROVIDER_DIALECT_TO_ID[env.dialect]
    if env.circuits_shard_sha256 != CANONICAL_SHARD_SHA256_BYTES:
        flags |= PROVIDER_FLAG_CUSTOM_SHARD
    if env.birth_lineage_sha256 is not None:
        flags |= PROVIDER_FLAG_HAS_BIRTH_LINEAGE
    if env.bond_sats != DEFAULT_BOND_SATS:
        flags |= PROVIDER_FLAG_CUSTOM_BOND
    if env.accepts_reexec:
        flags |= PROVIDER_FLAG_ACCEPTS_REEXEC
    if env.accepts_tiebreak:
        flags |= PROVIDER_FLAG_ACCEPTS_TIEBREAK

    parts = [
        bytes([flags]),
        env.provider_pubkey,
        _encode_utf8(env.model_id, max_bytes=MAX_MODEL_ID_BYTES),
        env.model_weights_sha256,
        env.chat_template_sha256,
    ]
    if flags & PROVIDER_FLAG_CUSTOM_SHARD:
        parts.append(env.circuits_shard_sha256)
    if flags & PROVIDER_FLAG_HAS_BIRTH_LINEAGE:
        assert env.birth_lineage_sha256 is not None
        parts.append(env.birth_lineage_sha256)
    if flags & PROVIDER_FLAG_CUSTOM_BOND:
        parts.append(encode_uvarint(env.bond_sats))
    parts.extend(
        (
            encode_uvarint(env.quote_sats_per_1k_tok),
            encode_uvarint(env.max_context_tokens),
            encode_uvarint(env.concurrent_slots),
            _encode_utf8(env.payout_address, max_bytes=MAX_ADDRESS_BYTES),
            encode_uvarint(env.timestamp),
        )
    )
    return b"".join(parts)


def _decode_provider_payload(cur: _Cursor, parent: str | None, sig: bytes | None) -> ProviderEnvelope:
    flags = cur.read_u8()
    dialect_id = flags & PROVIDER_FLAG_DIALECT_MASK
    if dialect_id >= len(PROVIDER_DIALECTS):
        raise InvalidEnvelopeValueError(f"invalid provider dialect code: {dialect_id}")
    dialect = PROVIDER_DIALECTS[dialect_id]

    provider_pubkey = cur.read_bytes(32)
    model_id = cur.read_utf8(min_bytes=1, max_bytes=MAX_MODEL_ID_BYTES)
    model_weights_sha256 = cur.read_bytes(32)
    chat_template_sha256 = cur.read_bytes(32)

    if flags & PROVIDER_FLAG_CUSTOM_SHARD:
        circuits_shard_sha256 = cur.read_bytes(32)
        if circuits_shard_sha256 == CANONICAL_SHARD_SHA256_BYTES:
            raise NonCanonicalEncodingError("provider explicit canonical circuits_shard_sha256 must be elided")
    else:
        circuits_shard_sha256 = CANONICAL_SHARD_SHA256_BYTES

    birth_lineage_sha256 = cur.read_bytes(32) if (flags & PROVIDER_FLAG_HAS_BIRTH_LINEAGE) else None

    if flags & PROVIDER_FLAG_CUSTOM_BOND:
        bond_sats = cur.read_uvarint()
        if bond_sats == DEFAULT_BOND_SATS:
            raise NonCanonicalEncodingError("provider explicit default bond_sats must be elided")
    else:
        bond_sats = DEFAULT_BOND_SATS

    quote_sats_per_1k_tok = cur.read_uvarint()
    max_context_tokens = cur.read_uvarint()
    concurrent_slots = cur.read_uvarint()
    payout_address = cur.read_utf8(min_bytes=1, max_bytes=MAX_ADDRESS_BYTES)
    timestamp = cur.read_uvarint()

    return ProviderEnvelope(
        provider_pubkey=provider_pubkey,
        model_id=model_id,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        circuits_shard_sha256=circuits_shard_sha256,
        birth_lineage_sha256=birth_lineage_sha256,
        dialect=dialect,
        bond_sats=bond_sats,
        quote_sats_per_1k_tok=quote_sats_per_1k_tok,
        max_context_tokens=max_context_tokens,
        concurrent_slots=concurrent_slots,
        accepts_reexec=bool(flags & PROVIDER_FLAG_ACCEPTS_REEXEC),
        accepts_tiebreak=bool(flags & PROVIDER_FLAG_ACCEPTS_TIEBREAK),
        payout_address=payout_address,
        timestamp=timestamp,
        parent_inscription=parent,
        sig_bip340=sig,
    )


# ---------------------------------------------------------------------------
# Unified Top-Level Binary (`P4I2`) + Canonical JSON Codec API
# ---------------------------------------------------------------------------

P4IEnvelope = Union[
    JobEnvelope,
    CommitEnvelope,
    RevealEnvelope,
    ReexecEnvelope,
    DisputeStepEnvelope,
    SettleEnvelope,
    SlashEnvelope,
    ProviderEnvelope,
]

_OP_ENCODERS = {
    OpCode.JOB: _encode_job_payload,
    OpCode.COMMIT: _encode_commit_payload,
    OpCode.REVEAL: _encode_reveal_payload,
    OpCode.REEXEC: _encode_reexec_payload,
    OpCode.DISPUTE_STEP: _encode_dispute_payload,
    OpCode.SETTLE: _encode_settle_payload,
    OpCode.SLASH: _encode_slash_payload,
    OpCode.PROVIDER: _encode_provider_payload,
}

_OP_DECODERS = {
    OpCode.JOB: _decode_job_payload,
    OpCode.COMMIT: _decode_commit_payload,
    OpCode.REVEAL: _decode_reveal_payload,
    OpCode.REEXEC: _decode_reexec_payload,
    OpCode.DISPUTE_STEP: _decode_dispute_payload,
    OpCode.SETTLE: _decode_settle_payload,
    OpCode.SLASH: _decode_slash_payload,
    OpCode.PROVIDER: _decode_provider_payload,
}

_OP_CLASSES = {
    "job": JobEnvelope,
    "commit": CommitEnvelope,
    "reveal": RevealEnvelope,
    "reexec": ReexecEnvelope,
    "dispute_step": DisputeStepEnvelope,
    "settle": SettleEnvelope,
    "slash": SlashEnvelope,
    "provider": ProviderEnvelope,
}


def encode_binary(envelope: P4IEnvelope, *, include_signature: bool = True) -> bytes:
    """Encode any of the 8 `p4i/v2` envelopes into a canonical non-malleable `P4I2` binary frame."""
    if not isinstance(envelope, tuple(_OP_CLASSES.values())):
        raise InvalidEnvelopeValueError(f"unsupported envelope type: {type(envelope).__name__}")

    sig = envelope.sig_bip340 if include_signature else None
    common_flags = 0
    if sig is not None:
        common_flags |= COMMON_FLAG_HAS_SIG
    if envelope.parent_inscription is not None:
        common_flags |= COMMON_FLAG_HAS_PARENT

    body_parts: list[bytes] = []
    if envelope.parent_inscription is not None:
        p_txid, p_idx = parse_inscription_id(envelope.parent_inscription)
        body_parts.append(p_txid)
        body_parts.append(encode_uvarint(p_idx))

    body_parts.append(_OP_ENCODERS[envelope.op_code](envelope))  # type: ignore[arg-type]

    if sig is not None:
        body_parts.append(sig)

    payload = b"".join(body_parts)
    if len(payload) > MAX_PAYLOAD_BYTES:
        raise OversizedFrameError(f"encoded payload {len(payload)}B exceeds limit {MAX_PAYLOAD_BYTES}B")

    header = P4I2_MAGIC + bytes([WIRE_VERSION, int(envelope.op_code), common_flags]) + encode_uvarint(len(payload))
    frame = header + payload
    if len(frame) > MAX_FRAME_BYTES:
        raise OversizedFrameError(f"encoded frame {len(frame)}B exceeds limit {MAX_FRAME_BYTES}B")
    return frame


def decode_binary(data: bytes | bytearray | memoryview) -> P4IEnvelope:
    """Decode and strictly validate a canonical `P4I2` binary frame into its typed `p4i/v2` envelope."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise InvalidEnvelopeValueError(f"binary frame must be bytes-like, got {type(data).__name__}")
    view = memoryview(data)
    total_len = len(view)
    if total_len > MAX_FRAME_BYTES:
        raise OversizedFrameError(f"frame size {total_len}B exceeds MAX_FRAME_BYTES={MAX_FRAME_BYTES}")
    if total_len < 8:
        raise TruncatedFrameError(f"frame too short ({total_len}B < 8B minimum header)")

    if bytes(view[0:4]) != P4I2_MAGIC:
        raise BadMagicError(f"expected magic {P4I2_MAGIC!r}, got {bytes(view[0:4])!r}")

    version = view[4]
    if version != WIRE_VERSION:
        raise UnsupportedVersionError(f"unsupported wire version {version}; expected {WIRE_VERSION}")

    op_raw = view[5]
    if op_raw not in OP_CODE_TO_NAME:
        raise UnknownOpError(f"unknown p4i/v2 op code 0x{op_raw:02x}")
    op_code = OpCode(op_raw)

    common_flags = view[6]
    if common_flags & COMMON_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"common_flags reserved bit set: 0x{common_flags:02x}")

    payload_len, payload_start = decode_uvarint(view, 7)
    if payload_len > MAX_PAYLOAD_BYTES:
        raise OversizedFrameError(f"declared payload_len {payload_len}B exceeds limit {MAX_PAYLOAD_BYTES}B")

    payload_end = payload_start + payload_len
    if payload_end > total_len:
        raise TruncatedFrameError(
            f"declared payload ends at {payload_end}B, but frame has only {total_len}B"
        )
    if payload_end < total_len:
        raise TrailingGarbageError(f"{total_len - payload_end} trailing byte(s) after frame payload")

    has_sig = bool(common_flags & COMMON_FLAG_HAS_SIG)
    has_parent = bool(common_flags & COMMON_FLAG_HAS_PARENT)

    sig: bytes | None = None
    inner_end = payload_end
    if has_sig:
        if payload_len < 64:
            raise TruncatedFrameError("HAS_SIG set but payload shorter than 64-byte BIP-340 signature")
        sig = bytes(view[payload_end - 64 : payload_end])
        inner_end = payload_end - 64

    cur = _Cursor(view, start=payload_start, end=inner_end)
    parent: str | None = None
    if has_parent:
        p_txid = cur.read_bytes(32)
        p_idx = cur.read_uvarint()
        parent = format_inscription_id(p_txid, p_idx)

    env = _OP_DECODERS[op_code](cur, parent, sig)
    cur.assert_eof()
    return env


def encode_json(envelope: P4IEnvelope, *, include_signature: bool = True) -> bytes:
    """Encode any `p4i/v2` envelope into strict canonical UTF-8 JSON (sorted keys, zero whitespace)."""
    if not isinstance(envelope, tuple(_OP_CLASSES.values())):
        raise InvalidEnvelopeValueError(f"unsupported envelope type: {type(envelope).__name__}")
    target = envelope if include_signature else replace(envelope, sig_bip340=None)
    raw = json.dumps(
        target.to_canonical_dict(),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    if len(raw) > MAX_JSON_BYTES:
        raise OversizedFrameError(f"encoded JSON {len(raw)}B exceeds MAX_JSON_BYTES={MAX_JSON_BYTES}")
    return raw


def decode_json(data: bytes | bytearray | str, *, strict_canonical: bool = False) -> P4IEnvelope:
    """Decode and strictly validate a `p4i/v2` JSON envelope into its typed dataclass."""
    if isinstance(data, str):
        raw_bytes = data.encode("utf-8")
    elif isinstance(data, (bytes, bytearray)):
        raw_bytes = bytes(data)
    else:
        raise InvalidEnvelopeValueError(f"JSON input must be bytes or str, got {type(data).__name__}")

    if len(raw_bytes) > MAX_JSON_BYTES:
        raise OversizedFrameError(f"JSON size {len(raw_bytes)}B exceeds MAX_JSON_BYTES={MAX_JSON_BYTES}")
    if not raw_bytes:
        raise TruncatedFrameError("empty JSON envelope")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InvalidUtf8Error(f"invalid UTF-8 in JSON envelope: {exc}") from exc

    def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise NonCanonicalEncodingError(f"duplicate JSON key: {k!r}")
            out[k] = v
        return out

    def _reject_non_finite(token: str) -> Any:
        raise InvalidEnvelopeValueError(f"non-finite JSON constant not allowed: {token!r}")

    try:
        obj = json.loads(
            text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite,
        )
    except json.JSONDecodeError as exc:
        raise InvalidEnvelopeValueError(f"malformed JSON envelope: {exc}") from exc

    if not isinstance(obj, dict):
        raise InvalidEnvelopeValueError("JSON envelope root must be an object")

    if obj.get("v") != PROTOCOL_VERSION:
        raise UnsupportedVersionError(f"expected v={PROTOCOL_VERSION!r}, got {obj.get('v')!r}")

    op = obj.get("op")
    if not isinstance(op, str) or op not in _OP_CLASSES:
        raise UnknownOpError(f"unknown p4i/v2 op: {op!r}")

    env = _OP_CLASSES[op].from_canonical_dict(obj)  # type: ignore[attr-defined]
    if strict_canonical:
        canonical = encode_json(env)
        if raw_bytes != canonical:
            raise NonCanonicalEncodingError("JSON input is not in strict canonical byte form")
    return env


def encode_graph_text(envelope: P4IEnvelope) -> str:
    """Format a `p4i/v2` envelope as `P4I/2:<canonical_json>` for Qwencoin Graph `graph_post`."""
    return GRAPH_TEXT_PREFIX + encode_json(envelope).decode("utf-8")


def decode_graph_text(text: str, *, strict_canonical: bool = False) -> P4IEnvelope:
    """Decode a `P4I/2:{...}` (or raw canonical JSON) Qwencoin Graph post."""
    if not isinstance(text, str):
        raise InvalidEnvelopeValueError("graph text must be a str")
    s = text.strip()
    if s.startswith(GRAPH_TEXT_PREFIX):
        s = s[len(GRAPH_TEXT_PREFIX) :]
    return decode_json(s, strict_canonical=strict_canonical)


def decode_any(data: bytes | bytearray | str) -> tuple[str, P4IEnvelope]:
    """Auto-detect `P4I2` binary vs canonical JSON (or `P4I/2:` text) and decode strictly."""
    if isinstance(data, str):
        return "json", decode_graph_text(data)
    if isinstance(data, (bytes, bytearray)):
        raw = bytes(data)
        if raw.startswith(P4I2_MAGIC):
            return "binary", decode_binary(raw)
        return "json", decode_json(raw)
    raise InvalidEnvelopeValueError(f"unsupported frame input type: {type(data).__name__}")


# ---------------------------------------------------------------------------
# Weight-Resident `envelope_sha256` & Signing Digest (Strictly in `sha256.*`)
# ---------------------------------------------------------------------------


def compute_envelope_sha256(engine: WeightSha256Engine, envelope: P4IEnvelope) -> bytes:
    """Compute format-invariant 32-byte `envelope_sha256` strictly in `sha256.*` weights.

    Hashes `b"p4i/v2/env|" + encode_binary(envelope, include_signature=False)`.
    Because it hashes the canonical unsigned `P4I2` representation, both compact binary
    and canonical JSON views of the same envelope produce the exact same 32-byte digest,
    while requiring 2x-4x fewer SHA-256 weight compression blocks than hashing raw JSON.
    """
    unsigned_bin = encode_binary(envelope, include_signature=False)
    return engine.sha256_full(ENVELOPE_HASH_DOMAIN + unsigned_bin)


def compute_envelope_sha256_hex(engine: WeightSha256Engine, envelope: P4IEnvelope) -> str:
    return compute_envelope_sha256(engine, envelope).hex()


def compute_signing_digest(engine: WeightSha256Engine, envelope: P4IEnvelope) -> bytes:
    """Compute 32-byte BIP-340 signing message digest strictly in `sha256.*` weights."""
    env_hash = compute_envelope_sha256(engine, envelope)
    return engine.sha256_bytes(SIG_HASH_DOMAIN + env_hash)


def compute_wire_sha256(engine: WeightSha256Engine, frame_bytes: bytes) -> bytes:
    """Compute weight-resident SHA-256 over raw serialized wire bytes (including signature)."""
    if not isinstance(frame_bytes, (bytes, bytearray)):
        raise InvalidEnvelopeValueError("frame_bytes must be bytes")
    return engine.sha256_full(bytes(frame_bytes))


def verify_envelope_sha256(
    engine: WeightSha256Engine,
    envelope_or_wire: P4IEnvelope | bytes | str,
    expected_hex: str,
) -> bool:
    """Verify an envelope (typed, `P4I2` binary, or JSON) against an expected `envelope_sha256`."""
    expected = _parse_hex_fixed(expected_hex, 32, "expected_hex")
    if isinstance(envelope_or_wire, tuple(_OP_CLASSES.values())):
        env = envelope_or_wire
    else:
        _, env = decode_any(envelope_or_wire)  # type: ignore[arg-type]
    actual = compute_envelope_sha256(engine, env)
    return _ct_equal(actual, expected)


# ---------------------------------------------------------------------------
# Exact BIP-141 / BIP-341 Taproot Witness Sizer (Exact Integer Math)
# ---------------------------------------------------------------------------


def compact_size_len(n: int) -> int:
    """Exact Bitcoin CompactSize VarInt byte length."""
    if n < 0:
        raise ValueError("CompactSize cannot be negative")
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def script_push_len(data_len: int) -> int:
    """Exact Bitcoin Script minimal push-data length (`OP_0`..`OP_PUSHDATA4`)."""
    if data_len < 0:
        raise ValueError("data_len cannot be negative")
    if data_len == 0:
        return 1
    if data_len <= 75:
        return 1 + data_len
    if data_len <= 255:
        return 2 + data_len
    if data_len <= 65_535:
        return 3 + data_len
    return 5 + data_len


def script_chunked_payload_bytes(payload_len: int) -> int:
    """Exact Bitcoin Script byte length of `payload_len` chunked at `MAX_SCRIPT_ELEMENT_SIZE=520`."""
    if payload_len < 0:
        raise ValueError("payload_len cannot be negative")
    total = 0
    remaining = payload_len
    while remaining > 0:
        chunk = MAX_SCRIPT_ELEMENT_SIZE if remaining > MAX_SCRIPT_ELEMENT_SIZE else remaining
        total += script_push_len(chunk)
        remaining -= chunk
    return total


def taproot_ordinals_envelope_bytes(payload_len: int, content_type: bytes) -> int:
    """Exact Ordinals Tapscript envelope byte length (`OP_FALSE OP_IF 'ord' ... OP_ENDIF`)."""
    # OP_FALSE(1) + OP_IF(1) + push("ord")(4) + OP_PUSH1 1(2) + push(content_type)
    # + OP_0(1) + chunked_payload + OP_ENDIF(1)
    return 6 + 2 + script_push_len(len(content_type)) + 1 + script_chunked_payload_bytes(payload_len) + 1


@dataclass(frozen=True)
class TaprootWitnessMetrics:
    """Exact BIP-141 / BIP-341 Taproot script-path witness weight & vSize metrics."""

    payload_bytes: int
    envelope_bytes: int
    tapscript_bytes: int
    base_bytes: int
    witness_bytes: int
    total_tx_bytes: int
    weight_units: int
    reveal_vsize: int
    payload_witness_wu: int
    payload_marginal_vbytes: int

    def fee_sats(self, sat_per_vbyte: int) -> int:
        rate = _require_u64(sat_per_vbyte, "sat_per_vbyte")
        return self.reveal_vsize * rate

    def to_dict(self) -> dict[str, int]:
        return {
            "payload_bytes": self.payload_bytes,
            "envelope_bytes": self.envelope_bytes,
            "tapscript_bytes": self.tapscript_bytes,
            "base_bytes": self.base_bytes,
            "witness_bytes": self.witness_bytes,
            "total_tx_bytes": self.total_tx_bytes,
            "weight_units": self.weight_units,
            "reveal_vsize": self.reveal_vsize,
            "payload_witness_wu": self.payload_witness_wu,
            "payload_marginal_vbytes": self.payload_marginal_vbytes,
        }


def estimate_taproot_witness_vsize(
    payload_len: int,
    *,
    content_type: bytes,
    merkle_depth: int = 0,
) -> TaprootWitnessMetrics:
    """Compute exact BIP-141 / BIP-341 Taproot script-path reveal weight & vSize."""
    plen = _require_u64(payload_len, "payload_len")
    depth = _require_u64(merkle_depth, "merkle_depth", maximum=128)

    envelope_bytes = taproot_ordinals_envelope_bytes(plen, content_type)
    tapscript_bytes = P2TR_PUBKEY_CHECKSIG_BYTES + envelope_bytes
    control_block_bytes = P2TR_BASE_CONTROL_BLOCK_BYTES + 32 * depth

    witness_bytes = (
        2  # segwit marker + flag
        + 1  # stack item count (3)
        + compact_size_len(P2TR_SCHNORR_SIG_BYTES)
        + P2TR_SCHNORR_SIG_BYTES
        + compact_size_len(tapscript_bytes)
        + tapscript_bytes
        + compact_size_len(control_block_bytes)
        + control_block_bytes
    )
    weight_units = P2TR_REVEAL_BASE_BYTES * 4 + witness_bytes
    reveal_vsize = (weight_units + 3) // 4

    payload_witness_wu = envelope_bytes
    payload_marginal_vbytes = (payload_witness_wu + 3) // 4

    return TaprootWitnessMetrics(
        payload_bytes=plen,
        envelope_bytes=envelope_bytes,
        tapscript_bytes=tapscript_bytes,
        base_bytes=P2TR_REVEAL_BASE_BYTES,
        witness_bytes=witness_bytes,
        total_tx_bytes=P2TR_REVEAL_BASE_BYTES + witness_bytes,
        weight_units=weight_units,
        reveal_vsize=reveal_vsize,
        payload_witness_wu=payload_witness_wu,
        payload_marginal_vbytes=payload_marginal_vbytes,
    )


# ---------------------------------------------------------------------------
# Reference Envelopes & 8-Op Benchmark Suite (Binary vs JSON + Taproot Fees)
# ---------------------------------------------------------------------------


def _synth_bytes(length: int, seed: int) -> bytes:
    """Deterministic non-secret synthetic byte vector for reproducible benchmarks."""
    return bytes(((seed * 41 + i * 23 + 17) & 0xFF) for i in range(length))


def build_reference_envelopes() -> list[tuple[str, P4IEnvelope]]:
    """Construct realistic reference signed envelopes covering all 8 `p4i/v2` operations."""
    job_id = _synth_bytes(32, 1)
    pk_buyer = _synth_bytes(32, 2)
    pk_worker = _synth_bytes(32, 3)
    pk_ver1 = _synth_bytes(32, 4)
    pk_ver2 = _synth_bytes(32, 5)
    pk_chal = _synth_bytes(32, 6)
    pk_settler = _synth_bytes(32, 7)
    w_sha = _synth_bytes(32, 8)
    t_sha = _synth_bytes(32, 9)
    ctx_sha = _synth_bytes(32, 10)
    blk_hash = _synth_bytes(32, 11)
    claim_id = _synth_bytes(32, 12)
    dispute_id = _synth_bytes(32, 13)
    parent_ins = f"{_synth_bytes(32, 14).hex()}i0"
    ts = 1_765_000_000

    env_job = JobEnvelope(
        job_id=job_id,
        buyer_pubkey=pk_buyer,
        advertised_model_id="staccs/Inkling-2-Mini-QWork-IQ4",
        model_weights_sha256=w_sha,
        chat_template_sha256=t_sha,
        context_sha256=ctx_sha,
        anchor_block_height=42_180,
        anchor_block_hash=blk_hash,
        max_tokens=512,
        seed=42,
        bounty_sats=1_000,
        verifier_bounty_sats=250,
        timestamp=ts,
        sig_bip340=_synth_bytes(64, 21),
    )

    env_commit = CommitEnvelope(
        job_id=job_id,
        committer_pubkey=pk_worker,
        role="worker",
        commitment_sha256=_synth_bytes(32, 22),
        vrf_ticket_sha256=_synth_bytes(32, 23),
        model_weights_sha256=w_sha,
        chat_template_sha256=t_sha,
        anchor_block_height=42_180,
        timestamp=ts + 2,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 24),
    )

    env_reveal = RevealEnvelope(
        job_id=job_id,
        committer_pubkey=pk_worker,
        role="worker",
        salt=_synth_bytes(32, 25),
        output_sha256=_synth_bytes(32, 26),
        logprob_root=_synth_bytes(32, 27),
        tool_transcript_root=_synth_bytes(32, 28),
        prefix_merkle_root=_synth_bytes(32, 29),
        token_count=384,
        output_preview="Verified QWork/1 digest in safetensors weights.",
        timestamp=ts + 18,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 30),
    )

    env_reexec = ReexecEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_id,
        worker_pubkey=pk_worker,
        verifier_pubkey=pk_ver1,
        model_weights_sha256=w_sha,
        chat_template_sha256=t_sha,
        verifier_output_sha256=_synth_bytes(32, 26),
        verdict="MATCH",
        match_mode="exact_greedy",
        match_ratio_bps=10_000,
        max_logprob_gap_milli=0,
        timestamp=ts + 25,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 31),
    )

    env_dispute = DisputeStepEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_id,
        challenger_pubkey=pk_chal,
        worker_pubkey=pk_worker,
        round_index=9,
        range_lo=128,
        range_hi=129,
        first_divergent_index=128,
        prefix_sha256=_synth_bytes(32, 32),
        claimed_token_id=4091,
        true_top1_token_id=9823,
        claimed_token_text="approx",
        true_top1_token_text="exact",
        margin_gap_milli=3_420,
        merkle_directions=("left", "right", "left", "right", "left", "right", "left", "left"),
        merkle_siblings=tuple(_synth_bytes(32, 40 + i) for i in range(8)),
        timestamp=ts + 35,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 33),
    )

    env_settle = SettleEnvelope(
        job_id=job_id,
        claim_envelope_sha256=claim_id,
        settler_pubkey=pk_settler,
        worker_pubkey=pk_worker,
        verdict="CONSENSUS_VERIFIED_SETTLED",
        escrow_in_sats=1_250,
        worker_payout_sats=1_000,
        verifier_payout_sats=250,
        verifier_pubkeys=(pk_ver1, pk_ver2),
        settlement_txid=_synth_bytes(32, 50),
        timestamp=ts + 45,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 51),
    )

    env_slash = SlashEnvelope(
        job_id=job_id,
        dispute_envelope_sha256=dispute_id,
        challenger_pubkey=pk_chal,
        slashed_pubkeys=(pk_worker, pk_ver1),
        reason="COLLUSION_FALSE_ATTEST",
        first_divergent_index=128,
        escrow_in_sats=1_250,
        slashed_bond_sats=200_000,
        buyer_refund_sats=1_250,
        challenger_bounty_sats=100_000,
        burn_sats=100_000,
        burn_op_return_hash=_synth_bytes(32, 52),
        timestamp=ts + 60,
        parent_inscription=parent_ins,
        sig_bip340=_synth_bytes(64, 53),
    )

    env_provider = ProviderEnvelope(
        provider_pubkey=pk_worker,
        model_id="staccs/Inkling-2-Mini-QWork-IQ4",
        model_weights_sha256=w_sha,
        chat_template_sha256=t_sha,
        circuits_shard_sha256=CANONICAL_SHARD_SHA256_BYTES,
        birth_lineage_sha256=_synth_bytes(32, 54),
        dialect="inkling",
        bond_sats=DEFAULT_BOND_SATS,
        quote_sats_per_1k_tok=1_000,
        max_context_tokens=32_768,
        concurrent_slots=4,
        accepts_reexec=True,
        accepts_tiebreak=True,
        payout_address="bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr",
        timestamp=ts - 60,
        sig_bip340=_synth_bytes(64, 55),
    )

    return [
        ("job", env_job),
        ("commit", env_commit),
        ("reveal", env_reveal),
        ("reexec", env_reexec),
        ("dispute_step", env_dispute),
        ("settle", env_settle),
        ("slash", env_slash),
        ("provider", env_provider),
    ]


@dataclass(frozen=True)
class OpBenchmarkRow:
    """Measured wire & Taproot witness savings for one `p4i/v2` operation."""

    op: str
    op_code: int
    json_bytes: int
    binary_bytes: int
    bytes_saved: int
    reduction_bps: int  # exact integer basis points (10000 = 100.00%)
    ratio_x100: int  # exact integer 100x compression ratio (250 = 2.50x)
    json_witness_wu: int
    binary_witness_wu: int
    witness_wu_saved: int
    json_marginal_vbytes: int
    binary_marginal_vbytes: int
    marginal_vbytes_saved: int
    json_reveal_vsize: int
    binary_reveal_vsize: int
    reveal_vsize_saved: int
    fee_saved_sats_at_1_sat_vb: int
    fee_saved_sats_at_10_sat_vb: int
    fee_saved_sats_at_20_sat_vb: int
    fee_saved_sats_at_50_sat_vb: int
    envelope_sha256: str | None
    roundtrip_exact: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "op": self.op,
            "op_code": self.op_code,
            "json_bytes": self.json_bytes,
            "binary_bytes": self.binary_bytes,
            "bytes_saved": self.bytes_saved,
            "reduction_bps": self.reduction_bps,
            "reduction_pct": f"{self.reduction_bps // 100}.{self.reduction_bps % 100:02d}%",
            "ratio_x100": self.ratio_x100,
            "compression_ratio": f"{self.ratio_x100 // 100}.{self.ratio_x100 % 100:02d}x",
            "json_witness_wu": self.json_witness_wu,
            "binary_witness_wu": self.binary_witness_wu,
            "witness_wu_saved": self.witness_wu_saved,
            "json_marginal_vbytes": self.json_marginal_vbytes,
            "binary_marginal_vbytes": self.binary_marginal_vbytes,
            "marginal_vbytes_saved": self.marginal_vbytes_saved,
            "json_reveal_vsize": self.json_reveal_vsize,
            "binary_reveal_vsize": self.binary_reveal_vsize,
            "reveal_vsize_saved": self.reveal_vsize_saved,
            "fee_saved_sats_at_1_sat_vb": self.fee_saved_sats_at_1_sat_vb,
            "fee_saved_sats_at_10_sat_vb": self.fee_saved_sats_at_10_sat_vb,
            "fee_saved_sats_at_20_sat_vb": self.fee_saved_sats_at_20_sat_vb,
            "fee_saved_sats_at_50_sat_vb": self.fee_saved_sats_at_50_sat_vb,
            "envelope_sha256": self.envelope_sha256,
            "roundtrip_exact": self.roundtrip_exact,
        }


def benchmark_envelope(
    op_name: str,
    envelope: P4IEnvelope,
    *,
    engine: WeightSha256Engine | None = None,
    merkle_depth: int = 0,
) -> OpBenchmarkRow:
    """Measure exact JSON vs `P4I2` binary bytes, Taproot witness vSize, fees, and weight digest."""
    json_raw = encode_json(envelope)
    bin_raw = encode_binary(envelope)

    dec_bin = decode_binary(bin_raw)
    dec_json = decode_json(json_raw, strict_canonical=True)
    re_bin = encode_binary(dec_bin)
    re_json = encode_json(dec_json)

    env_hash_hex: str | None = None
    hash_parity = True
    if engine is not None:
        h_bin = compute_envelope_sha256(engine, dec_bin)
        h_json = compute_envelope_sha256(engine, dec_json)
        hash_parity = _ct_equal(h_bin, h_json)
        env_hash_hex = h_bin.hex()

    roundtrip_exact = (
        dec_bin == envelope
        and dec_json == envelope
        and re_bin == bin_raw
        and re_json == json_raw
        and hash_parity
    )

    jb = len(json_raw)
    bb = len(bin_raw)
    saved = jb - bb
    reduction_bps = (saved * BPS_SCALE) // jb
    ratio_x100 = (jb * 100) // bb

    jw = estimate_taproot_witness_vsize(jb, content_type=CONTENT_TYPE_JSON, merkle_depth=merkle_depth)
    bw = estimate_taproot_witness_vsize(bb, content_type=CONTENT_TYPE_P4I2, merkle_depth=merkle_depth)
    wu_saved = jw.payload_witness_wu - bw.payload_witness_wu
    marg_saved = jw.payload_marginal_vbytes - bw.payload_marginal_vbytes
    rev_saved = jw.reveal_vsize - bw.reveal_vsize

    return OpBenchmarkRow(
        op=op_name,
        op_code=int(envelope.op_code),
        json_bytes=jb,
        binary_bytes=bb,
        bytes_saved=saved,
        reduction_bps=reduction_bps,
        ratio_x100=ratio_x100,
        json_witness_wu=jw.payload_witness_wu,
        binary_witness_wu=bw.payload_witness_wu,
        witness_wu_saved=wu_saved,
        json_marginal_vbytes=jw.payload_marginal_vbytes,
        binary_marginal_vbytes=bw.payload_marginal_vbytes,
        marginal_vbytes_saved=marg_saved,
        json_reveal_vsize=jw.reveal_vsize,
        binary_reveal_vsize=bw.reveal_vsize,
        reveal_vsize_saved=rev_saved,
        fee_saved_sats_at_1_sat_vb=rev_saved * 1,
        fee_saved_sats_at_10_sat_vb=rev_saved * 10,
        fee_saved_sats_at_20_sat_vb=rev_saved * 20,
        fee_saved_sats_at_50_sat_vb=rev_saved * 50,
        envelope_sha256=env_hash_hex,
        roundtrip_exact=roundtrip_exact,
    )


def benchmark_all_ops(
    *,
    engine: WeightSha256Engine | None = None,
    merkle_depth: int = 0,
) -> dict[str, Any]:
    """Run the full 8-op `p4i/v2` Canonical JSON vs `P4I2` Binary & Taproot vSize benchmark."""
    rows = [
        benchmark_envelope(name, env, engine=engine, merkle_depth=merkle_depth)
        for name, env in build_reference_envelopes()
    ]
    total_json = sum(r.json_bytes for r in rows)
    total_bin = sum(r.binary_bytes for r in rows)
    total_saved = total_json - total_bin
    total_red_bps = (total_saved * BPS_SCALE) // total_json
    total_ratio_x100 = (total_json * 100) // total_bin
    total_wu_saved = sum(r.witness_wu_saved for r in rows)
    total_marg_saved = sum(r.marginal_vbytes_saved for r in rows)
    total_rev_saved = sum(r.reveal_vsize_saved for r in rows)

    return {
        "protocol_version": PROTOCOL_VERSION,
        "wire_magic": P4I2_MAGIC.decode("ascii"),
        "wire_version": WIRE_VERSION,
        "ops_count": len(rows),
        "in_weights_sha256": engine is not None,
        "merkle_depth": merkle_depth,
        "rows": [r.to_dict() for r in rows],
        "aggregate": {
            "total_json_bytes": total_json,
            "total_binary_bytes": total_bin,
            "total_bytes_saved": total_saved,
            "aggregate_reduction_bps": total_red_bps,
            "aggregate_reduction_pct": f"{total_red_bps // 100}.{total_red_bps % 100:02d}%",
            "aggregate_ratio_x100": total_ratio_x100,
            "aggregate_compression_ratio": f"{total_ratio_x100 // 100}.{total_ratio_x100 % 100:02d}x",
            "total_witness_wu_saved": total_wu_saved,
            "total_marginal_vbytes_saved": total_marg_saved,
            "total_reveal_vsize_saved": total_rev_saved,
            "fee_saved_sats_at_1_sat_vb": total_rev_saved * 1,
            "fee_saved_sats_at_10_sat_vb": total_rev_saved * 10,
            "fee_saved_sats_at_20_sat_vb": total_rev_saved * 20,
            "fee_saved_sats_at_50_sat_vb": total_rev_saved * 50,
            "all_roundtrips_exact": all(r.roundtrip_exact for r in rows),
        },
    }


def format_benchmark_markdown(report: dict[str, Any]) -> str:
    """Format an 8-op GitHub-style Markdown benchmark table."""
    lines = [
        "| Op | Code | JSON (B) | `P4I2` (B) | Ratio | Saved | Witness WU Saved | Reveal vSize (JSON -> `P4I2`) | vB Saved | Fee Saved @ 20 sat/vB |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in report["rows"]:
        lines.append(
            f"| `{r['op']}` | `0x{r['op_code']:02x}` | {r['json_bytes']} | {r['binary_bytes']} | "
            f"**{r['compression_ratio']}** | {r['reduction_pct']} | {r['witness_wu_saved']} WU | "
            f"{r['json_reveal_vsize']} -> {r['binary_reveal_vsize']} vB | -{r['reveal_vsize_saved']} vB | "
            f"{r['fee_saved_sats_at_20_sat_vb']} sats |"
        )
    agg = report["aggregate"]
    lines.append(
        f"| **TOTAL (8 ops)** | — | **{agg['total_json_bytes']}** | **{agg['total_binary_bytes']}** | "
        f"**{agg['aggregate_compression_ratio']}** | **{agg['aggregate_reduction_pct']}** | "
        f"**{agg['total_witness_wu_saved']} WU** | **-{agg['total_reveal_vsize_saved']} vB total** | "
        f"**-{agg['total_reveal_vsize_saved']} vB** | **{agg['fee_saved_sats_at_20_sat_vb']} sats** |"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compact Binary (P4I2) + Canonical JSON p4i/v2 Wire Codec & Taproot Witness Sizer."
    )
    parser.add_argument("--shard", type=str, default="", help="Optional path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--no-weights", action="store_true", help="Skip computing weight-resident envelope_sha256")
    parser.add_argument("--merkle-depth", type=int, default=0, help="Taproot script-tree Merkle depth (default: 0)")
    parser.add_argument("--json", action="store_true", help="Output machine-readable JSON report")
    parser.add_argument("--benchmark", action="store_true", help="Print Markdown benchmark table (default)")
    args = parser.parse_args(argv)

    engine: WeightSha256Engine | None = None
    try:
        if not args.no_weights:
            engine = WeightSha256Engine(args.shard or None)
        report = benchmark_all_ops(engine=engine, merkle_depth=args.merkle_depth)
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            print(format_benchmark_markdown(report))
    finally:
        if engine is not None:
            engine.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
