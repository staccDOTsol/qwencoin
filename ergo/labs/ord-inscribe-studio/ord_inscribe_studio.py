#!/usr/bin/env python3
"""Qwencoin Ordinals, Runes & Weight-Residency Attestation Inscription Studio.

Pure Python stdlib + NumPy toolkit with ZERO `hashlib` (and zero external crypto
libraries) in weight-circuit execution: every cryptographic digest (SHA-256,
double-SHA-256, BIP-340/BIP-341 TapLeaf/TapBranch/TapTweak tagged hashes, and
Weight-Residency Circuit Receipt commitments) executes strictly through the 164
sparse predicate-step neural weight tensors (`sha256.*`) in
`model-qwencoin-circuits.safetensors`.

Core capabilities:
  1. Spec-exact Bitcoin/Qwencoin Taproot Ordinals inscription envelope
     serializer & parser (`OP_FALSE OP_IF "ord" OP_PUSH1 1 <content-type>
     ... OP_0 <520-byte chunks...> OP_ENDIF`) with cursed/flaw diagnostics and
     exact BIP-141/BIP-341 commit + reveal witness weight, vsize, and sat/vB
     integer fee math.
  2. Spec-exact Runes protocol LEB128 u128 VarInt encoder/decoder, bijective
     base-26 spaced Rune name codec, and `OP_RETURN OP_13` Runestone encoder,
     decoder, and full Cenotaph guard (etching, minting, delta-encoded edicts,
     pointer, flags, supply-overflow, and script/varint flaw detection).
  3. Signature Feature — Weight-Residency Circuit Receipt / Model Identity Card
     packer (linking `staccs/Ergo-mxfp8-Qwencoin`, unified 252-tensor shard
     SHA-256 `140d1f59...a4da`, baked genesis/QWork receipts, and live
     weight-resident SHA-256 commitments) into a verified Taproot inscription
     envelope + offline commit/reveal Tapscript & witness round-trip validator.
  4. Native Ergo (`<ctrl3>{...}<ctrl4>`) and Qwen/Inkling (`<tool_call>`)
     read-only mid-thought preview bridge grounded in the 29 `ord_explorer`
     actions from `AICHAT-FYI-ACTION-CATALOG.json` (24 read-only / 5 write with
     hard write-approval gates + offline dry-run previews).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from collections import deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

import numpy as np

# ---------------------------------------------------------------------------
# Relative Path Discovery (Zero Hardcoded Local Paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent

if (REPO_ROOT / "qwencoin_ergo_runtime.py").is_file() and str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Canonical Qwencoin, Ordinals & Runes Protocol Constants
# ---------------------------------------------------------------------------

DEFAULT_MODEL_ID = "staccs/Ergo-mxfp8-Qwencoin"
CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_TENSOR_COUNTS = {"total": 252, "sha256": 164, "qwork": 72, "aichat_fyi": 16}
CANONICAL_GENESIS_HASH = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"
WEIGHT_RESIDENCY_PROTOCOL = "qwencoin.weight-residency.v1"

# Bitcoin / Qwencoin Script opcodes
OP_0 = 0x00
OP_FALSE = 0x00
OP_PUSHDATA1 = 0x4C
OP_PUSHDATA2 = 0x4D
OP_PUSHDATA4 = 0x4E
OP_1NEGATE = 0x4F
OP_1 = 0x51
OP_13 = 0x5D
OP_16 = 0x60
OP_IF = 0x63
OP_ENDIF = 0x68
OP_RETURN = 0x6A
OP_CHECKSIG = 0xAC

# Tapscript & Ordinals limits
TAPSCRIPT_LEAF_VERSION = 0xC0
MAX_SCRIPT_ELEMENT_SIZE = 520
QWENCOIN_MAX_INSCRIBE_BYTES = 24_000
P2TR_DUST_SATS = 330
DEFAULT_POSTAGE_SATS = 10_000
ORD_PROTOCOL_ID = b"ord"

# Official Ordinals Envelope Field Tags
ORD_TAG_BODY = 0
ORD_TAG_CONTENT_TYPE = 1
ORD_TAG_POINTER = 2
ORD_TAG_PARENT = 3
ORD_TAG_METADATA = 5
ORD_TAG_METAPROTOCOL = 7
ORD_TAG_CONTENT_ENCODING = 9
ORD_TAG_DELEGATE = 11
ORD_TAG_RUNE = 13
ORD_TAG_PROPERTIES = 17

ORD_KNOWN_TAGS = {
    ORD_TAG_CONTENT_TYPE,
    ORD_TAG_POINTER,
    ORD_TAG_PARENT,
    ORD_TAG_METADATA,
    ORD_TAG_METAPROTOCOL,
    ORD_TAG_CONTENT_ENCODING,
    ORD_TAG_DELEGATE,
    ORD_TAG_RUNE,
    ORD_TAG_PROPERTIES,
}

# Official Runes Protocol Tags & Flags
U32_MAX = (1 << 32) - 1
U64_MAX = (1 << 64) - 1
U128_MAX = (1 << 128) - 1
RUNES_MAX_DIVISIBILITY = 38

RUNE_TAG_BODY = 0
RUNE_TAG_DIVISIBILITY = 1
RUNE_TAG_FLAGS = 2
RUNE_TAG_SPACERS = 3
RUNE_TAG_RUNE = 4
RUNE_TAG_SYMBOL = 5
RUNE_TAG_PREMINE = 6
RUNE_TAG_CAP = 8
RUNE_TAG_AMOUNT = 10
RUNE_TAG_HEIGHT_START = 12
RUNE_TAG_HEIGHT_END = 14
RUNE_TAG_OFFSET_START = 16
RUNE_TAG_OFFSET_END = 18
RUNE_TAG_MINT = 20
RUNE_TAG_POINTER = 22
RUNE_TAG_CENOTAPH = 126
RUNE_TAG_NOP = 127

RUNE_FLAG_ETCHING = 1 << 0
RUNE_FLAG_TERMS = 1 << 1
RUNE_FLAG_TURBO = 1 << 2
RUNE_FLAG_CENOTAPH = 1 << 127
RUNE_RECOGNIZED_FLAGS_MASK = RUNE_FLAG_ETCHING | RUNE_FLAG_TERMS | RUNE_FLAG_TURBO

# Deterministic secp256k1 generator G x-only pubkey (valid curve point for offline previews)
SECP256K1_G_XONLY_HEX = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"

# ---------------------------------------------------------------------------
# Path Resolution Helpers
# ---------------------------------------------------------------------------


def discover_shard_path(shard_path: Path | str | None = None) -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` via explicit arg, env var, or repo root."""
    candidates: list[Path] = []
    if shard_path is not None:
        candidates.append(Path(shard_path))
    env_shard = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_shard:
        candidates.append(Path(env_shard))
    candidates.extend(
        [
            REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
            HERE / CANONICAL_SHARD_FILENAME,
            Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
            Path.cwd() / CANONICAL_SHARD_FILENAME,
        ]
    )
    for p in candidates:
        if p.is_file():
            return p.resolve()
    raise FileNotFoundError(
        f"Unable to locate {CANONICAL_SHARD_FILENAME}; pass --shard or set QWENCOIN_CIRCUITS_SHARD"
    )


def discover_catalog_path(catalog_path: Path | str | None = None) -> Path | None:
    """Resolve `AICHAT-FYI-ACTION-CATALOG.json` via explicit arg, env var, or repo root."""
    candidates: list[Path] = []
    if catalog_path is not None:
        candidates.append(Path(catalog_path))
    env_cat = os.environ.get("QWENCOIN_CATALOG_PATH", "").strip()
    if env_cat:
        candidates.append(Path(env_cat))
    candidates.extend(
        [
            REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json",
            HERE / "AICHAT-FYI-ACTION-CATALOG.json",
        ]
    )
    for p in candidates:
        if p.is_file():
            return p.resolve()
    return None


# ---------------------------------------------------------------------------
# Weight-Resident Arbitrary-Length SHA-256 & BIP-340/341 Tagged Hasher
# (ZERO hashlib — strictly neural sparse predicate-step weight tensors!)
# ---------------------------------------------------------------------------


class WeightResidentHasher:
    """Computes exact FIPS 180-4 SHA-256, SHA-256d, and BIP-341 tagged hashes
    strictly through the 164 sparse predicate-step neural weight tensors
    (`sha256.*`) in `model-qwencoin-circuits.safetensors`.

    - Inputs of `0..120` bytes invoke `ErgoQwencoinWeights.sha256_bytes` directly
      (exercising all 4 sparse neural stages: `pad`, `schedule`, `round`, `feed`).
    - Inputs `> 120` bytes apply exact FIPS 180-4 64-byte Merkle-Damgard framing
      and compress every 64-byte block strictly through `weights.iv`,
      `weights.schedule.run`, `weights.round.run`, and `weights.feed.run`.
    """

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self._tag_hash_cache: dict[str, bytes] = {}
        self.calls_count: int = 0
        self.blocks_compressed: int = 0

    @classmethod
    def from_shard(cls, shard_path: Path | str | None = None, *, ablate: str = "") -> WeightResidentHasher:
        resolved = discover_shard_path(shard_path)
        return cls(ErgoQwencoinWeights(resolved, ablate=ablate))

    def _compress_blocks_in_weights(self, data: bytes) -> bytes:
        w = self.weights
        bit_len = len(data) * 8
        padded = bytearray(data)
        padded.append(0x80)
        while (len(padded) % 64) != 56:
            padded.append(0x00)
        padded.extend(struct.pack(">Q", bit_len))

        chain = w.iv.copy()
        num_blocks = len(padded) // 64
        for off in range(0, len(padded), 64):
            blk = padded[off : off + 64]
            words: list[np.ndarray] = []
            for t in range(16):
                val = struct.unpack_from(">I", blk, t * 4)[0]
                bits = np.array([(val >> b) & 1 for b in range(32)], dtype=np.float32)
                words.append(bits)
            work = chain
            for t in range(64):
                if t >= 16:
                    w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                    words.append(w.schedule.run(w_in))
                work = w.round.run(np.concatenate([work, words[t], w._select[t]]))
            chain = w.feed.run(np.concatenate([chain, work]))
        self.blocks_compressed += num_blocks

        if w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
            raise RuntimeError("Non-binary output bit in intact SHA-256 weight circuit")

        out = bytearray()
        for w_idx in range(8):
            word = 0
            seg = chain[w_idx * 32 : (w_idx + 1) * 32]
            for bit in range(32):
                if seg[bit] > 0.5:
                    word |= 1 << bit
            out.extend(word.to_bytes(4, "big"))
        return bytes(out)

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256 over arbitrary-length bytes strictly in neural weights."""
        self.calls_count += 1
        if len(data) <= self.weights.MAX_BYTES:
            self.blocks_compressed += (len(data) + 9 + 63) // 64
            return self.weights.sha256_bytes(data)
        return self._compress_blocks_in_weights(data)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256d strictly in neural weights."""
        return self.sha256_bytes(self.sha256_bytes(data))

    def double_sha256_hex(self, data: bytes) -> str:
        return self.double_sha256_bytes(data).hex()

    def tagged_hash(self, tag: str, payload: bytes) -> bytes:
        """Exact BIP-340/BIP-341 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || payload)."""
        tag_hash = self._tag_hash_cache.get(tag)
        if tag_hash is None:
            tag_hash = self.sha256_bytes(tag.encode("utf-8"))
            self._tag_hash_cache[tag] = tag_hash
        return self.sha256_bytes(tag_hash + tag_hash + payload)

    def tapleaf_hash(self, tapscript: bytes, leaf_version: int = TAPSCRIPT_LEAF_VERSION) -> bytes:
        """Exact BIP-341 TapLeaf hash: tagged_hash('TapLeaf', leaf_ver || compact_size(len) || script)."""
        if not (0 <= leaf_version <= 0xFF) or (leaf_version & 1) != 0:
            raise ValueError(f"Invalid Tapscript leaf_version: 0x{leaf_version:02x}")
        preimage = bytes([leaf_version]) + encode_compact_size(len(tapscript)) + tapscript
        return self.tagged_hash("TapLeaf", preimage)

    def tapbranch_hash(self, left32: bytes, right32: bytes) -> bytes:
        """Exact BIP-341 lexicographically sorted TapBranch hash."""
        if len(left32) != 32 or len(right32) != 32:
            raise ValueError("TapBranch hashes require two 32-byte inputs")
        a, b = (left32, right32) if left32 <= right32 else (right32, left32)
        return self.tagged_hash("TapBranch", a + b)

    def taptweak_hash(self, internal_pubkey32: bytes, merkle_root32: bytes = b"") -> bytes:
        """Exact BIP-341 TapTweak hash: tagged_hash('TapTweak', internal_key || merkle_root)."""
        if len(internal_pubkey32) != 32:
            raise ValueError(f"Expected 32-byte x-only pubkey, got {len(internal_pubkey32)}")
        if merkle_root32 and len(merkle_root32) != 32:
            raise ValueError(f"Expected 32-byte merkle root or empty, got {len(merkle_root32)}")
        return self.tagged_hash("TapTweak", internal_pubkey32 + merkle_root32)


# ---------------------------------------------------------------------------
# Bitcoin / Qwencoin CompactSize & Script Pushdata Primitives
# ---------------------------------------------------------------------------


def encode_compact_size(n: int) -> bytes:
    """Encode non-negative integer in Bitcoin CompactSize format."""
    if n < 0:
        raise ValueError(f"CompactSize cannot be negative: {n}")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    if n <= U64_MAX:
        return b"\xff" + struct.pack("<Q", n)
    raise ValueError(f"CompactSize overflow: {n}")


def compact_size_len(n: int) -> int:
    if n < 0xFD:
        return 1
    if n <= 0xFFFF:
        return 3
    if n <= 0xFFFFFFFF:
        return 5
    return 9


def push_bytes(data: bytes) -> bytes:
    """Encode raw byte vector using minimal Bitcoin Script data push opcodes
    (`OP_0`, `OP_PUSHBYTES_1..75`, `OP_PUSHDATA1`, `OP_PUSHDATA2`, `OP_PUSHDATA4`).

    Note: Per Ordinals/Runes conventions, 1-byte pushes like tag `1` (`0x01`)
    are encoded as `0x01 0x01` (`OP_PUSH1 1`), NOT `OP_1` (`0x51`).
    """
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([OP_PUSHDATA1, n]) + data
    if n <= 0xFFFF:
        return bytes([OP_PUSHDATA2]) + struct.pack("<H", n) + data
    if n <= 0xFFFFFFFF:
        return bytes([OP_PUSHDATA4]) + struct.pack("<I", n) + data
    raise ValueError(f"Data push too large: {n} bytes")


@dataclass
class ScriptInstruction:
    opcode: int
    data: bytes | None  # None for non-push opcodes; bytes (possibly b"") for data pushes
    offset: int
    end_offset: int
    is_push: bool


def parse_script_instructions(script: bytes) -> tuple[list[ScriptInstruction], str | None]:
    """Tokenize raw Bitcoin/Qwencoin Script into instructions.

    Returns `(instructions, error)`. If truncated pushdata occurs, `error` is
    set and parsing stops cleanly without raising.
    """
    insts: list[ScriptInstruction] = []
    pos = 0
    total = len(script)
    while pos < total:
        start = pos
        op = script[pos]
        pos += 1
        if op == OP_0:
            insts.append(ScriptInstruction(op, b"", start, pos, True))
        elif 1 <= op <= 75:
            if pos + op > total:
                return insts, f"truncated_pushbytes_{op}_at_{start}"
            data = script[pos : pos + op]
            pos += op
            insts.append(ScriptInstruction(op, data, start, pos, True))
        elif op == OP_PUSHDATA1:
            if pos + 1 > total:
                return insts, f"truncated_pushdata1_len_at_{start}"
            ln = script[pos]
            pos += 1
            if pos + ln > total:
                return insts, f"truncated_pushdata1_body_at_{start}"
            data = script[pos : pos + ln]
            pos += ln
            insts.append(ScriptInstruction(op, data, start, pos, True))
        elif op == OP_PUSHDATA2:
            if pos + 2 > total:
                return insts, f"truncated_pushdata2_len_at_{start}"
            ln = struct.unpack_from("<H", script, pos)[0]
            pos += 2
            if pos + ln > total:
                return insts, f"truncated_pushdata2_body_at_{start}"
            data = script[pos : pos + ln]
            pos += ln
            insts.append(ScriptInstruction(op, data, start, pos, True))
        elif op == OP_PUSHDATA4:
            if pos + 4 > total:
                return insts, f"truncated_pushdata4_len_at_{start}"
            ln = struct.unpack_from("<I", script, pos)[0]
            pos += 4
            if pos + ln > total:
                return insts, f"truncated_pushdata4_body_at_{start}"
            data = script[pos : pos + ln]
            pos += ln
            insts.append(ScriptInstruction(op, data, start, pos, True))
        else:
            insts.append(ScriptInstruction(op, None, start, pos, False))
    return insts, None


def _encode_le_trimmed(val: int) -> bytes:
    """Little-endian unsigned integer with trailing zero bytes omitted (Ordinals pointer/rune)."""
    if val < 0:
        raise ValueError(f"Expected non-negative integer, got {val}")
    if val == 0:
        return b""
    raw = val.to_bytes((val.bit_length() + 7) // 8, "little")
    return raw.rstrip(b"\x00")


def _decode_le_trimmed(raw: bytes) -> int:
    return int.from_bytes(raw, "little") if raw else 0


# ---------------------------------------------------------------------------
# 1. Spec-Exact Taproot Ordinals Inscription Envelope Serializer & Parser
# ---------------------------------------------------------------------------


@dataclass
class InscriptionEnvelope:
    content_type: str
    body: bytes
    metaprotocol: str | None = None
    content_encoding: str | None = None
    metadata: bytes | None = None
    pointer: int | None = None
    parent: bytes | None = None
    delegate: bytes | None = None
    rune_commitment: bytes | None = None
    extra_fields: dict[int, list[bytes]] = field(default_factory=dict)

    def chunk_count(self, max_chunk_bytes: int = MAX_SCRIPT_ELEMENT_SIZE) -> int:
        if not self.body:
            return 0
        return (len(self.body) + max_chunk_bytes - 1) // max_chunk_bytes


@dataclass
class ParsedEnvelope:
    envelope: InscriptionEnvelope
    raw_bytes: bytes
    chunk_sizes: list[int]
    cursed: bool
    flaws: list[str]
    script_offset: int
    script_end_offset: int

    def to_summary(self) -> dict[str, Any]:
        body_preview = ""
        try:
            decoded = self.envelope.body.decode("utf-8")
            body_preview = decoded[:240]
        except UnicodeDecodeError:
            body_preview = f"hex:{self.envelope.body[:64].hex()}"
        return {
            "content_type": self.envelope.content_type,
            "body_bytes": len(self.envelope.body),
            "chunk_count": len(self.chunk_sizes),
            "chunk_sizes": self.chunk_sizes,
            "metaprotocol": self.envelope.metaprotocol,
            "content_encoding": self.envelope.content_encoding,
            "pointer": self.envelope.pointer,
            "metadata_bytes": len(self.envelope.metadata) if self.envelope.metadata is not None else 0,
            "rune_commitment_hex": self.envelope.rune_commitment.hex() if self.envelope.rune_commitment is not None else None,
            "raw_envelope_bytes": len(self.raw_bytes),
            "cursed": self.cursed,
            "flaws": self.flaws,
            "body_preview": body_preview,
        }


def serialize_inscription_envelope(
    content_type: str,
    body: bytes,
    *,
    metaprotocol: str | None = None,
    content_encoding: str | None = None,
    metadata: bytes | None = None,
    pointer: int | None = None,
    parent: bytes | None = None,
    delegate: bytes | None = None,
    rune_commitment: bytes | None = None,
    chunk_size: int = MAX_SCRIPT_ELEMENT_SIZE,
    max_inscribe_bytes: int | None = QWENCOIN_MAX_INSCRIBE_BYTES,
) -> bytes:
    """Serialize a spec-exact Ordinals Taproot inscription envelope:

        OP_FALSE
        OP_IF
          "ord"
          OP_PUSH1 1 <content-type>
          [optional tag/value pairs]
          OP_0
          <chunk_0 (<=520 B)> ... <chunk_k (<=520 B)>
        OP_ENDIF
    """
    if not (1 <= chunk_size <= MAX_SCRIPT_ELEMENT_SIZE):
        raise ValueError(f"Tapscript chunk_size must be in 1..{MAX_SCRIPT_ELEMENT_SIZE}, got {chunk_size}")
    if max_inscribe_bytes is not None and len(body) > max_inscribe_bytes:
        raise ValueError(
            f"Inscription body {len(body)} bytes exceeds limit {max_inscribe_bytes} bytes"
        )
    ct_bytes = content_type.encode("utf-8")
    if len(ct_bytes) > MAX_SCRIPT_ELEMENT_SIZE:
        raise ValueError("content_type exceeds 520-byte Tapscript push limit")

    out = bytearray()
    out.append(OP_FALSE)
    out.append(OP_IF)
    out.extend(push_bytes(ORD_PROTOCOL_ID))

    # Tag 1: content-type -> explicit OP_PUSH1 1 (0x01 0x01) + <content-type>
    out.extend(push_bytes(bytes([ORD_TAG_CONTENT_TYPE])))
    out.extend(push_bytes(ct_bytes))

    # Optional fields (sorted by tag number for deterministic canonical output)
    if pointer is not None:
        out.extend(push_bytes(bytes([ORD_TAG_POINTER])))
        out.extend(push_bytes(_encode_le_trimmed(pointer)))
    if parent is not None:
        if len(parent) > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("parent field exceeds 520 bytes")
        out.extend(push_bytes(bytes([ORD_TAG_PARENT])))
        out.extend(push_bytes(parent))
    if metadata is not None:
        # Per Ordinals spec, metadata > 520 B splits across repeated Tag 5 pushes
        if len(metadata) == 0:
            out.extend(push_bytes(bytes([ORD_TAG_METADATA])))
            out.extend(push_bytes(b""))
        else:
            for off in range(0, len(metadata), chunk_size):
                out.extend(push_bytes(bytes([ORD_TAG_METADATA])))
                out.extend(push_bytes(metadata[off : off + chunk_size]))
    if metaprotocol is not None:
        mp_bytes = metaprotocol.encode("utf-8")
        if len(mp_bytes) > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("metaprotocol exceeds 520 bytes")
        out.extend(push_bytes(bytes([ORD_TAG_METAPROTOCOL])))
        out.extend(push_bytes(mp_bytes))
    if content_encoding is not None:
        ce_bytes = content_encoding.encode("utf-8")
        if len(ce_bytes) > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("content_encoding exceeds 520 bytes")
        out.extend(push_bytes(bytes([ORD_TAG_CONTENT_ENCODING])))
        out.extend(push_bytes(ce_bytes))
    if delegate is not None:
        if len(delegate) > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("delegate exceeds 520 bytes")
        out.extend(push_bytes(bytes([ORD_TAG_DELEGATE])))
        out.extend(push_bytes(delegate))
    if rune_commitment is not None:
        if len(rune_commitment) > MAX_SCRIPT_ELEMENT_SIZE:
            raise ValueError("rune_commitment exceeds 520 bytes")
        out.extend(push_bytes(bytes([ORD_TAG_RUNE])))
        out.extend(push_bytes(rune_commitment))

    # OP_0 body delimiter + <=520-byte chunks
    out.append(OP_0)
    for off in range(0, len(body), chunk_size):
        out.extend(push_bytes(body[off : off + chunk_size]))

    out.append(OP_ENDIF)
    return bytes(out)


def build_inscription_tapscript(
    reveal_pubkey_xonly: bytes,
    envelope_bytes: bytes,
) -> bytes:
    """Wrap an inscription envelope in a standard P2TR script-path reveal Tapscript:
    `<32-byte x-only pubkey> OP_CHECKSIG <envelope>`
    """
    if len(reveal_pubkey_xonly) != 32:
        raise ValueError(f"Expected 32-byte x-only Taproot pubkey, got {len(reveal_pubkey_xonly)}")
    return push_bytes(reveal_pubkey_xonly) + bytes([OP_CHECKSIG]) + envelope_bytes


def parse_inscription_envelopes(script: bytes) -> list[ParsedEnvelope]:
    """Scan a raw envelope or full Tapscript and parse all Ordinals envelopes.

    Tokenizes from byte 0 (preventing false matches inside pubkey/data pushes)
    and diagnoses cursed/malformed conditions:
      - `unterminated_envelope`
      - `non_push_opcode_in_envelope`
      - `chunk_exceeds_520_bytes`
      - `incomplete_field`
      - `duplicate_field_tag`
      - `unrecognized_even_tag`
      - `invalid_tag_length`
    """
    insts, parse_err = parse_script_instructions(script)
    if parse_err is not None:
        raise ValueError(f"Invalid Bitcoin Script: {parse_err}")

    envelopes: list[ParsedEnvelope] = []
    i = 0
    n = len(insts)
    while i < n:
        # Look for: OP_FALSE (0x00) OP_IF (0x63) PUSH("ord")
        if (
            i + 2 < n
            and insts[i].opcode == OP_FALSE
            and insts[i + 1].opcode == OP_IF
            and insts[i + 2].is_push
            and insts[i + 2].data == ORD_PROTOCOL_ID
        ):
            env_start_off = insts[i].offset
            j = i + 3
            flaws: list[str] = []
            payload_pushes: list[bytes] = []
            found_endif = False
            while j < n:
                ins = insts[j]
                if ins.opcode == OP_ENDIF:
                    found_endif = True
                    env_end_off = ins.end_offset
                    j += 1
                    break
                if not ins.is_push or ins.data is None:
                    flaws.append(f"non_push_opcode_0x{ins.opcode:02x}")
                    j += 1
                    continue
                if len(ins.data) > MAX_SCRIPT_ELEMENT_SIZE:
                    flaws.append(f"chunk_exceeds_520_bytes:{len(ins.data)}")
                payload_pushes.append(ins.data)
                j += 1

            if not found_endif:
                flaws.append("unterminated_envelope")
                env_end_off = len(script)

            # Parse header fields until empty push (OP_0) -> body chunks
            idx = 0
            fields: dict[int, list[bytes]] = {}
            in_body = False
            body_chunks: list[bytes] = []
            while idx < len(payload_pushes):
                item = payload_pushes[idx]
                if not in_body:
                    if item == b"":
                        in_body = True
                        idx += 1
                        continue
                    if len(item) != 1:
                        flaws.append(f"invalid_tag_length:{len(item)}")
                        idx += 2
                        continue
                    tag = item[0]
                    if idx + 1 >= len(payload_pushes):
                        flaws.append(f"incomplete_field_tag_{tag}")
                        idx += 1
                        break
                    val = payload_pushes[idx + 1]
                    # Tag 5 (metadata) and Tag 3 (parent) may repeat; others duplicate -> cursed
                    if tag in fields and tag not in (ORD_TAG_METADATA, ORD_TAG_PARENT):
                        flaws.append(f"duplicate_field_tag_{tag}")
                    if tag not in ORD_KNOWN_TAGS and (tag % 2 == 0):
                        flaws.append(f"unrecognized_even_tag_{tag}")
                    fields.setdefault(tag, []).append(val)
                    idx += 2
                else:
                    body_chunks.append(item)
                    idx += 1

            ct_raw = fields.get(ORD_TAG_CONTENT_TYPE, [b""])[0]
            content_type = ct_raw.decode("utf-8", errors="replace")
            metaprotocol = (
                fields[ORD_TAG_METAPROTOCOL][0].decode("utf-8", errors="replace")
                if ORD_TAG_METAPROTOCOL in fields
                else None
            )
            content_encoding = (
                fields[ORD_TAG_CONTENT_ENCODING][0].decode("utf-8", errors="replace")
                if ORD_TAG_CONTENT_ENCODING in fields
                else None
            )
            metadata = b"".join(fields[ORD_TAG_METADATA]) if ORD_TAG_METADATA in fields else None
            pointer = _decode_le_trimmed(fields[ORD_TAG_POINTER][0]) if ORD_TAG_POINTER in fields else None
            parent = fields[ORD_TAG_PARENT][0] if ORD_TAG_PARENT in fields else None
            delegate = fields[ORD_TAG_DELEGATE][0] if ORD_TAG_DELEGATE in fields else None
            rune_comm = fields[ORD_TAG_RUNE][0] if ORD_TAG_RUNE in fields else None
            extra = {k: v for k, v in fields.items() if k not in ORD_KNOWN_TAGS}

            env = InscriptionEnvelope(
                content_type=content_type,
                body=b"".join(body_chunks),
                metaprotocol=metaprotocol,
                content_encoding=content_encoding,
                metadata=metadata,
                pointer=pointer,
                parent=parent,
                delegate=delegate,
                rune_commitment=rune_comm,
                extra_fields=extra,
            )
            envelopes.append(
                ParsedEnvelope(
                    envelope=env,
                    raw_bytes=script[env_start_off:env_end_off],
                    chunk_sizes=[len(c) for c in body_chunks],
                    cursed=len(flaws) > 0,
                    flaws=flaws,
                    script_offset=env_start_off,
                    script_end_offset=env_end_off,
                )
            )
            i = j
        else:
            i += 1
    return envelopes


# ---------------------------------------------------------------------------
# Exact BIP-141 / BIP-341 Witness Weight, vSize & sat/vB Fee Calculator
# ---------------------------------------------------------------------------


@dataclass
class TxWeightEstimate:
    base_bytes: int
    witness_bytes: int
    total_bytes: int
    weight_units: int
    vsize: int
    fee_rate_sat_per_kvb: int
    fee_sats: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class InscriptionFeePlan:
    tapscript_bytes: int
    envelope_bytes: int
    payload_bytes: int
    chunk_count: int
    control_block_bytes: int
    postage_sats: int
    fee_rate_sat_vb: float
    commit_tx: TxWeightEstimate
    reveal_tx: TxWeightEstimate
    commit_output_sats: int
    total_miner_fee_sats: int
    total_funding_needed_sats: int
    witness_discount_saved_vbytes: int
    sat_per_payload_byte: float

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["commit_tx"] = self.commit_tx.to_dict()
        d["reveal_tx"] = self.reveal_tx.to_dict()
        return d


def _fee_for_vsize(vsize: int, fee_rate_sat_per_kvb: int) -> int:
    """Exact integer ceiling fee in sats for `vsize` vB at `sat/kvB` rate."""
    if fee_rate_sat_per_kvb < 0:
        raise ValueError("Fee rate cannot be negative")
    return (vsize * fee_rate_sat_per_kvb + 999) // 1000


def estimate_p2tr_commit_tx(
    *,
    num_inputs: int = 1,
    has_change_output: bool = True,
    extra_op_return_script: bytes = b"",
    fee_rate_sat_vb: int | float = 2,
) -> TxWeightEstimate:
    """Exact BIP-141/BIP-341 weight & vsize for a P2TR key-path commit transaction."""
    if num_inputs < 1:
        raise ValueError("Commit transaction requires at least 1 input")
    num_outputs = 1 + (1 if has_change_output else 0) + (1 if extra_op_return_script else 0)

    base = 4  # nVersion
    base += compact_size_len(num_inputs)
    base += num_inputs * 41  # 32 txid + 4 vout + 1 empty scriptSig + 4 nSequence
    base += compact_size_len(num_outputs)
    base += 43  # P2TR commit output (8 value + 1 len + 34 scriptPubKey)
    if has_change_output:
        base += 43  # P2TR change output
    if extra_op_return_script:
        base += 8 + compact_size_len(len(extra_op_return_script)) + len(extra_op_return_script)
    base += 4  # nLockTime

    # SegWit marker(1)+flag(1) + per P2TR key-path witness: count(1)+siglen(1)+sig(64) = 66
    witness = 2 + num_inputs * 66
    weight = base * 4 + witness
    vsize = (weight + 3) // 4
    sat_per_kvb = int(round(fee_rate_sat_vb * 1000))
    return TxWeightEstimate(
        base_bytes=base,
        witness_bytes=witness,
        total_bytes=base + witness,
        weight_units=weight,
        vsize=vsize,
        fee_rate_sat_per_kvb=sat_per_kvb,
        fee_sats=_fee_for_vsize(vsize, sat_per_kvb),
    )


def estimate_p2tr_reveal_tx(
    tapscript_bytes: int,
    *,
    merkle_depth: int = 0,
    sig_bytes: int = 64,
    op_return_script: bytes = b"",
    extra_p2tr_outputs: int = 0,
    fee_rate_sat_vb: int | float = 2,
) -> TxWeightEstimate:
    """Exact BIP-141/BIP-341 weight & vsize for a P2TR script-path reveal transaction."""
    if tapscript_bytes <= 0:
        raise ValueError("tapscript_bytes must be positive")
    if merkle_depth < 0 or merkle_depth > 128:
        raise ValueError(f"Invalid Taproot merkle_depth: {merkle_depth}")
    if sig_bytes not in (64, 65):
        raise ValueError(f"Schnorr signature must be 64 or 65 bytes, got {sig_bytes}")

    num_outputs = 1 + extra_p2tr_outputs + (1 if op_return_script else 0)
    base = 4  # nVersion
    base += 1  # vin count = 1
    base += 41  # 1 input (32 + 4 + 1 + 4)
    base += compact_size_len(num_outputs)
    base += (1 + extra_p2tr_outputs) * 43  # P2TR recipient (+ optional extra P2TR outputs)
    if op_return_script:
        base += 8 + compact_size_len(len(op_return_script)) + len(op_return_script)
    base += 4  # nLockTime

    control_block_bytes = 33 + 32 * merkle_depth
    # SegWit marker(1)+flag(1) + stack_count(1=0x03) + sig + tapscript + control_block
    witness = (
        2
        + 1
        + compact_size_len(sig_bytes)
        + sig_bytes
        + compact_size_len(tapscript_bytes)
        + tapscript_bytes
        + compact_size_len(control_block_bytes)
        + control_block_bytes
    )
    weight = base * 4 + witness
    vsize = (weight + 3) // 4
    sat_per_kvb = int(round(fee_rate_sat_vb * 1000))
    return TxWeightEstimate(
        base_bytes=base,
        witness_bytes=witness,
        total_bytes=base + witness,
        weight_units=weight,
        vsize=vsize,
        fee_rate_sat_per_kvb=sat_per_kvb,
        fee_sats=_fee_for_vsize(vsize, sat_per_kvb),
    )


def calculate_inscription_fee_plan(
    envelope_bytes: bytes,
    payload_bytes: int,
    chunk_count: int,
    *,
    fee_rate_sat_vb: int | float = 2,
    postage_sats: int = DEFAULT_POSTAGE_SATS,
    commit_inputs: int = 1,
    commit_has_change: bool = True,
    reveal_op_return_script: bytes = b"",
    merkle_depth: int = 0,
) -> InscriptionFeePlan:
    """Compute exact end-to-end Commit + Reveal weight, vsize, postage, and sat/vB fees."""
    if postage_sats < P2TR_DUST_SATS:
        raise ValueError(f"Postage {postage_sats} sats is below P2TR dust threshold ({P2TR_DUST_SATS} sats)")
    # Standard reveal Tapscript: 0x20 <32B pubkey> OP_CHECKSIG (34 bytes) + envelope
    tapscript_len = 34 + len(envelope_bytes)
    control_block_len = 33 + 32 * merkle_depth

    commit_est = estimate_p2tr_commit_tx(
        num_inputs=commit_inputs,
        has_change_output=commit_has_change,
        fee_rate_sat_vb=fee_rate_sat_vb,
    )
    reveal_est = estimate_p2tr_reveal_tx(
        tapscript_len,
        merkle_depth=merkle_depth,
        op_return_script=reveal_op_return_script,
        fee_rate_sat_vb=fee_rate_sat_vb,
    )
    commit_out_sats = postage_sats + reveal_est.fee_sats
    total_miner_fee = commit_est.fee_sats + reveal_est.fee_sats
    total_funding = commit_out_sats + commit_est.fee_sats

    # Witness bytes would cost 1 vB/byte if non-witness instead of 0.25 vB/byte
    no_discount_vsize = reveal_est.base_bytes + reveal_est.witness_bytes
    saved_vbytes = no_discount_vsize - reveal_est.vsize
    sat_per_payload = round(total_miner_fee / payload_bytes, 4) if payload_bytes > 0 else 0.0

    return InscriptionFeePlan(
        tapscript_bytes=tapscript_len,
        envelope_bytes=len(envelope_bytes),
        payload_bytes=payload_bytes,
        chunk_count=chunk_count,
        control_block_bytes=control_block_len,
        postage_sats=postage_sats,
        fee_rate_sat_vb=float(fee_rate_sat_vb),
        commit_tx=commit_est,
        reveal_tx=reveal_est,
        commit_output_sats=commit_out_sats,
        total_miner_fee_sats=total_miner_fee,
        total_funding_needed_sats=total_funding,
        witness_discount_saved_vbytes=saved_vbytes,
        sat_per_payload_byte=sat_per_payload,
    )


# ---------------------------------------------------------------------------
# 2. Spec-Exact Runes Protocol LEB128 VarInt, Base-26 Names & Runestone Codec
# ---------------------------------------------------------------------------


def encode_leb128_u128(n: int) -> bytes:
    """Encode unsigned 128-bit integer (`0 <= n < 2^128`) as Runes LEB128 VarInt."""
    if not isinstance(n, int) or isinstance(n, bool) or n < 0 or n > U128_MAX:
        raise ValueError(f"LEB128 u128 out of range: {n!r}")
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n & 0x7F)
    return bytes(out)


def decode_leb128_u128(buf: bytes, offset: int = 0) -> tuple[int, int, str | None]:
    """Decode one Runes LEB128 u128 VarInt starting at `offset`.

    Matches `ord` `varint::decode` exact bounds:
      - `i > 18` -> `varint_overlong`
      - `i == 18` and `(byte & 0x7F) > 0x03` -> `varint_overflow`
      - EOF before terminating byte (`byte & 0x80 == 0`) -> `varint_truncated`

    Returns `(value, next_offset, error_code)`.
    """
    n = 0
    pos = offset
    total = len(buf)
    i = 0
    while pos < total:
        if i > 18:
            return 0, pos, "varint_overlong"
        byte = buf[pos]
        pos += 1
        val = byte & 0x7F
        if i == 18 and (val & 0x7C) != 0:
            return 0, pos, "varint_overflow"
        n |= val << (7 * i)
        if (byte & 0x80) == 0:
            return n, pos, None
        i += 1
    return 0, pos, "varint_truncated"


def encode_rune_name(spaced_name: str) -> tuple[int, int]:
    """Encode a Runes spaced name (e.g. `'ERGO•QWENCOIN'` or `'UNCOMMON•GOODS'`)
    into `(rune_u128, spacers_bitmask)` using exact Runes bijective base-26.
    """
    s = spaced_name.strip().upper()
    if not s:
        raise ValueError("Rune name cannot be empty")
    letters: list[str] = []
    spacers = 0
    prev_was_spacer = True  # Disallow leading spacer
    for ch in s:
        if ch in ("•", ".", "-"):
            if prev_was_spacer:
                raise ValueError(f"Invalid leading or consecutive spacer in rune name: {spaced_name!r}")
            spacers |= 1 << (len(letters) - 1)
            prev_was_spacer = True
        elif "A" <= ch <= "Z":
            letters.append(ch)
            prev_was_spacer = False
        else:
            raise ValueError(f"Invalid Rune character {ch!r} in {spaced_name!r}")
    if prev_was_spacer or not letters:
        raise ValueError(f"Invalid trailing spacer or empty letters in rune name: {spaced_name!r}")
    if len(letters) > 28:
        raise ValueError(f"Rune name exceeds 28 letters: {len(letters)}")

    n = 0
    for idx, ch in enumerate(letters):
        if idx > 0:
            n += 1
        n = n * 26 + (ord(ch) - ord("A"))
    if n > U128_MAX:
        raise ValueError(f"Rune name exceeds u128 maximum: {spaced_name!r}")
    return n, spacers


def decode_rune_name(rune_u128: int, spacers: int = 0) -> str:
    """Decode `(rune_u128, spacers)` back into canonical `'A..Z'` with `'•'` spacers."""
    if rune_u128 < 0 or rune_u128 > U128_MAX:
        raise ValueError(f"Rune value out of u128 range: {rune_u128}")
    chars: list[str] = []
    x = rune_u128 + 1
    while x > 0:
        chars.append(chr(ord("A") + ((x - 1) % 26)))
        x = (x - 1) // 26
    letters = list(reversed(chars))
    out: list[str] = []
    for idx, ch in enumerate(letters):
        out.append(ch)
        if idx < len(letters) - 1 and ((spacers >> idx) & 1):
            out.append("•")
    return "".join(out)


def rune_commitment_bytes(spaced_name: str) -> bytes:
    """Exact Ordinals Tag-13 commitment bytes for a Rune name (trimmed LE u128)."""
    rune_val, _ = encode_rune_name(spaced_name)
    return _encode_le_trimmed(rune_val)


@dataclass(frozen=True, order=True)
class RuneId:
    block: int
    tx: int

    def __post_init__(self) -> None:
        if self.block < 0 or self.block > U64_MAX:
            raise ValueError(f"RuneId block out of u64 range: {self.block}")
        if self.tx < 0 or self.tx > U32_MAX:
            raise ValueError(f"RuneId tx out of u32 range: {self.tx}")
        if self.block == 0 and self.tx != 0:
            raise ValueError("Invalid RuneId: block=0 requires tx=0")

    def __str__(self) -> str:
        return f"{self.block}:{self.tx}"

    @classmethod
    def parse(cls, text: str) -> RuneId:
        parts = text.strip().split(":")
        if len(parts) != 2:
            raise ValueError(f"Invalid RuneId format (expected BLOCK:TX): {text!r}")
        return cls(int(parts[0]), int(parts[1]))


@dataclass
class RuneTerms:
    amount: int | None = None
    cap: int | None = None
    height_start: int | None = None
    height_end: int | None = None
    offset_start: int | None = None
    offset_end: int | None = None


@dataclass
class RuneEtching:
    rune: int | None = None
    spacers: int | None = None
    divisibility: int | None = None
    symbol: str | None = None
    premine: int | None = None
    terms: RuneTerms | None = None
    turbo: bool = False

    @property
    def spaced_name(self) -> str | None:
        if self.rune is None:
            return None
        return decode_rune_name(self.rune, self.spacers or 0)


@dataclass
class RuneEdict:
    rune_id: RuneId
    amount: int
    output: int


@dataclass
class Runestone:
    edicts: list[RuneEdict] = field(default_factory=list)
    etching: RuneEtching | None = None
    mint: RuneId | None = None
    pointer: int | None = None

    def to_dict(self) -> dict[str, Any]:
        etch = None
        if self.etching is not None:
            etch = {
                "rune_u128": self.etching.rune,
                "spaced_name": self.etching.spaced_name,
                "spacers": self.etching.spacers,
                "divisibility": self.etching.divisibility,
                "symbol": self.etching.symbol,
                "premine": self.etching.premine,
                "turbo": self.etching.turbo,
                "terms": asdict(self.etching.terms) if self.etching.terms is not None else None,
            }
        return {
            "kind": "runestone",
            "cenotaph": False,
            "etching": etch,
            "mint": str(self.mint) if self.mint is not None else None,
            "pointer": self.pointer,
            "edicts": [
                {"rune_id": str(e.rune_id), "amount": e.amount, "output": e.output}
                for e in self.edicts
            ],
        }


@dataclass
class Cenotaph:
    flaw: str
    etching_rune: int | None = None
    mint: RuneId | None = None
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": "cenotaph",
            "cenotaph": True,
            "flaw": self.flaw,
            "detail": self.detail,
            "etching_rune": self.etching_rune,
            "mint": str(self.mint) if self.mint is not None else None,
        }


def encode_runestone_payload(runestone: Runestone) -> bytes:
    """Encode a `Runestone` into its canonical Runes LEB128 byte payload (without OP_RETURN OP_13)."""
    ints: list[int] = []

    if runestone.etching is not None:
        et = runestone.etching
        flags = RUNE_FLAG_ETCHING
        if et.terms is not None:
            flags |= RUNE_FLAG_TERMS
        if et.turbo:
            flags |= RUNE_FLAG_TURBO
        ints.extend([RUNE_TAG_FLAGS, flags])

        if et.rune is not None:
            ints.extend([RUNE_TAG_RUNE, et.rune])
        if et.divisibility is not None:
            if not (0 <= et.divisibility <= RUNES_MAX_DIVISIBILITY):
                raise ValueError(f"divisibility must be 0..{RUNES_MAX_DIVISIBILITY}, got {et.divisibility}")
            ints.extend([RUNE_TAG_DIVISIBILITY, et.divisibility])
        if et.spacers is not None and et.spacers != 0:
            if et.spacers < 0 or et.spacers > U32_MAX:
                raise ValueError(f"spacers out of u32 range: {et.spacers}")
            ints.extend([RUNE_TAG_SPACERS, et.spacers])
        if et.symbol is not None:
            if len(et.symbol) != 1:
                raise ValueError(f"Rune symbol must be a single Unicode character, got {et.symbol!r}")
            ints.extend([RUNE_TAG_SYMBOL, ord(et.symbol)])
        if et.premine is not None:
            if et.premine < 0 or et.premine > U128_MAX:
                raise ValueError(f"premine out of u128 range: {et.premine}")
            ints.extend([RUNE_TAG_PREMINE, et.premine])

        # Validate total supply does not overflow u128 before encoding
        supply = et.premine or 0
        if et.terms is not None:
            tm = et.terms
            if tm.amount is not None:
                ints.extend([RUNE_TAG_AMOUNT, tm.amount])
            if tm.cap is not None:
                ints.extend([RUNE_TAG_CAP, tm.cap])
            if tm.height_start is not None:
                ints.extend([RUNE_TAG_HEIGHT_START, tm.height_start])
            if tm.height_end is not None:
                ints.extend([RUNE_TAG_HEIGHT_END, tm.height_end])
            if tm.offset_start is not None:
                ints.extend([RUNE_TAG_OFFSET_START, tm.offset_start])
            if tm.offset_end is not None:
                ints.extend([RUNE_TAG_OFFSET_END, tm.offset_end])
            if (tm.cap or 0) * (tm.amount or 0) + supply > U128_MAX:
                raise ValueError("Etching supply overflows u128 (would create a Cenotaph)")

    if runestone.mint is not None:
        # Tag 20 appears twice: (20, block), (20, tx) per Runes spec
        ints.extend([RUNE_TAG_MINT, runestone.mint.block, RUNE_TAG_MINT, runestone.mint.tx])

    if runestone.pointer is not None:
        if runestone.pointer < 0 or runestone.pointer > U32_MAX:
            raise ValueError(f"pointer out of u32 range: {runestone.pointer}")
        ints.extend([RUNE_TAG_POINTER, runestone.pointer])

    if runestone.edicts:
        ints.append(RUNE_TAG_BODY)
        sorted_edicts = sorted(runestone.edicts, key=lambda e: (e.rune_id.block, e.rune_id.tx))
        prev_block = 0
        prev_tx = 0
        for ed in sorted_edicts:
            if ed.amount < 0 or ed.amount > U128_MAX:
                raise ValueError(f"Edict amount out of u128 range: {ed.amount}")
            if ed.output < 0 or ed.output > U32_MAX:
                raise ValueError(f"Edict output out of u32 range: {ed.output}")
            d_block = ed.rune_id.block - prev_block
            d_tx = ed.rune_id.tx if d_block > 0 else (ed.rune_id.tx - prev_tx)
            ints.extend([d_block, d_tx, ed.amount, ed.output])
            prev_block = ed.rune_id.block
            prev_tx = ed.rune_id.tx

    buf = bytearray()
    for v in ints:
        buf.extend(encode_leb128_u128(v))
    return bytes(buf)


def encode_runestone_script(runestone: Runestone, *, chunk_size: int = MAX_SCRIPT_ELEMENT_SIZE) -> bytes:
    """Encode a `Runestone` into its complete `OP_RETURN OP_13 <push(es)>` scriptPubKey."""
    payload = encode_runestone_payload(runestone)
    out = bytearray([OP_RETURN, OP_13])
    for off in range(0, len(payload), chunk_size):
        out.extend(push_bytes(payload[off : off + chunk_size]))
    return bytes(out)


def decode_runestone_payload(
    payload: bytes,
    *,
    tx_num_outputs: int | None = None,
) -> Runestone | Cenotaph:
    """Decode raw Runestone LEB128 payload with full Runes Cenotaph guard."""
    ints: list[int] = []
    pos = 0
    while pos < len(payload):
        val, pos, err = decode_leb128_u128(payload, pos)
        if err is not None:
            return Cenotaph(flaw=err, detail=f"LEB128 decode error at byte {pos}")
        ints.append(val)

    # Split into Tag->Value fields and Body (Edicts after Tag.BODY == 0)
    fields: dict[int, deque[int]] = {}
    body_start: int | None = None
    i = 0
    while i < len(ints):
        tag = ints[i]
        if tag == RUNE_TAG_BODY:
            body_start = i + 1
            break
        if i + 1 >= len(ints):
            return Cenotaph(flaw="truncated_field", detail=f"Tag {tag} missing value")
        val = ints[i + 1]
        fields.setdefault(tag, deque()).append(val)
        i += 2

    def take_one(tag: int, validator: Callable[[int], bool] | None = None) -> int | None:
        dq = fields.get(tag)
        if not dq:
            return None
        cand = dq[0]
        if validator is not None and not validator(cand):
            return None
        dq.popleft()
        if not dq:
            del fields[tag]
        return cand

    def take_two(tag: int, validator: Callable[[int, int], bool] | None = None) -> tuple[int, int] | None:
        dq = fields.get(tag)
        if not dq or len(dq) < 2:
            return None
        a, b = dq[0], dq[1]
        if validator is not None and not validator(a, b):
            return None
        dq.popleft()
        dq.popleft()
        if not dq:
            del fields[tag]
        return a, b

    # Extract flags first
    flags = take_one(RUNE_TAG_FLAGS) or 0
    etching_flag = bool(flags & RUNE_FLAG_ETCHING)
    terms_flag = bool(flags & RUNE_FLAG_TERMS)
    turbo_flag = bool(flags & RUNE_FLAG_TURBO)
    unrecognized_flags = flags & (~RUNE_RECOGNIZED_FLAGS_MASK)

    flaw: str | None = None
    flaw_detail = ""
    etching: RuneEtching | None = None
    etching_rune_hint: int | None = None

    if etching_flag:
        divisibility = take_one(RUNE_TAG_DIVISIBILITY, lambda v: v <= RUNES_MAX_DIVISIBILITY)
        premine = take_one(RUNE_TAG_PREMINE)
        rune_val = take_one(RUNE_TAG_RUNE)
        etching_rune_hint = rune_val
        spacers = take_one(RUNE_TAG_SPACERS, lambda v: v <= U32_MAX)
        sym_cp = take_one(
            RUNE_TAG_SYMBOL,
            lambda v: v <= 0x10FFFF and not (0xD800 <= v <= 0xDFFF),
        )
        symbol = chr(sym_cp) if sym_cp is not None else None

        terms: RuneTerms | None = None
        if terms_flag:
            amount = take_one(RUNE_TAG_AMOUNT)
            cap = take_one(RUNE_TAG_CAP)
            h_start = take_one(RUNE_TAG_HEIGHT_START, lambda v: v <= U64_MAX)
            h_end = take_one(RUNE_TAG_HEIGHT_END, lambda v: v <= U64_MAX)
            o_start = take_one(RUNE_TAG_OFFSET_START, lambda v: v <= U64_MAX)
            o_end = take_one(RUNE_TAG_OFFSET_END, lambda v: v <= U64_MAX)
            terms = RuneTerms(
                amount=amount,
                cap=cap,
                height_start=h_start,
                height_end=h_end,
                offset_start=o_start,
                offset_end=o_end,
            )

        # Supply overflow guard: premine + cap * amount <= u128::MAX
        total_supply = (premine or 0) + ((terms.cap or 0) * (terms.amount or 0) if terms else 0)
        if total_supply > U128_MAX:
            flaw = "supply_overflow"
            flaw_detail = "Etching premine + cap * amount exceeds u128::MAX"

        etching = RuneEtching(
            rune=rune_val,
            spacers=spacers,
            divisibility=divisibility,
            symbol=symbol,
            premine=premine,
            terms=terms,
            turbo=turbo_flag,
        )

    mint_pair = take_two(
        RUNE_TAG_MINT,
        lambda blk, tx: blk <= U64_MAX and tx <= U32_MAX and not (blk == 0 and tx != 0),
    )
    mint_id = RuneId(mint_pair[0], mint_pair[1]) if mint_pair is not None else None

    pointer = take_one(RUNE_TAG_POINTER, lambda v: v <= U32_MAX)
    if pointer is not None and tx_num_outputs is not None and pointer >= tx_num_outputs:
        if flaw is None:
            flaw = "pointer_out_of_bounds"
            flaw_detail = f"pointer={pointer} >= tx_num_outputs={tx_num_outputs}"

    # Check unrecognized flags
    if unrecognized_flags != 0 and flaw is None:
        flaw = "unrecognized_flag"
        flaw_detail = f"Unrecognized flag bits: 0x{unrecognized_flags:x}"

    # Check remaining unconsumed EVEN tags (mandatory in Runes -> Cenotaph!)
    leftover_even = sorted(t for t, dq in fields.items() if (t % 2 == 0) and len(dq) > 0)
    if leftover_even and flaw is None:
        flaw = "unrecognized_even_tag"
        flaw_detail = f"Unconsumed even tag(s): {leftover_even}"

    # Parse Edicts after Tag.BODY (0)
    edicts: list[RuneEdict] = []
    if body_start is not None:
        body_ints = ints[body_start:]
        if len(body_ints) % 4 != 0:
            if flaw is None:
                flaw = "trailing_integers"
                flaw_detail = f"Body has {len(body_ints)} ints (not a multiple of 4)"
        else:
            prev_block = 0
            prev_tx = 0
            for idx in range(0, len(body_ints), 4):
                d_block, d_tx, amount, output = body_ints[idx : idx + 4]
                block = prev_block + d_block
                tx = d_tx if d_block > 0 else (prev_tx + d_tx)
                if block > U64_MAX or tx > U32_MAX or (block == 0 and tx != 0):
                    if flaw is None:
                        flaw = "edict_rune_id"
                        flaw_detail = f"Invalid delta RuneId ({block}:{tx})"
                    break
                if output > U32_MAX or (tx_num_outputs is not None and output > tx_num_outputs):
                    if flaw is None:
                        flaw = "edict_output"
                        flaw_detail = f"Edict output {output} out of bounds (tx_num_outputs={tx_num_outputs})"
                    break
                edicts.append(RuneEdict(RuneId(block, tx), amount, output))
                prev_block = block
                prev_tx = tx

    if flaw is not None:
        return Cenotaph(
            flaw=flaw,
            etching_rune=etching_rune_hint,
            mint=mint_id,
            detail=flaw_detail,
        )

    return Runestone(edicts=edicts, etching=etching, mint=mint_id, pointer=pointer)


def decode_runestone_script(
    script_pubkey: bytes,
    *,
    tx_num_outputs: int | None = None,
) -> Runestone | Cenotaph | None:
    """Decipher an `OP_RETURN OP_13` scriptPubKey into `Runestone`, `Cenotaph`, or `None`
    (if the output does not begin with `OP_RETURN OP_13`).
    """
    if len(script_pubkey) < 2 or script_pubkey[0] != OP_RETURN or script_pubkey[1] != OP_13:
        return None

    insts, err = parse_script_instructions(script_pubkey[2:])
    if err is not None:
        return Cenotaph(flaw="invalid_script", detail=err)

    payload = bytearray()
    for ins in insts:
        if not ins.is_push or ins.data is None:
            return Cenotaph(
                flaw="opcode",
                detail=f"Non-pushdata opcode 0x{ins.opcode:02x} in Runestone payload",
            )
        payload.extend(ins.data)
    return decode_runestone_payload(bytes(payload), tx_num_outputs=tx_num_outputs)


# ---------------------------------------------------------------------------
# 3. Signature Feature: Weight-Residency Circuit Receipt / Model Identity Card
#    & Offline Commit/Reveal Tapscript Round-Trip Validator
# ---------------------------------------------------------------------------


@dataclass
class WeightResidencyArtifact:
    receipt: dict[str, Any]
    receipt_json_bytes: bytes
    envelope_bytes: bytes
    tapscript_bytes: bytes
    reveal_pubkey_xonly_hex: str
    internal_pubkey_xonly_hex: str
    control_block_hex: str
    tapleaf_hash_hex: str
    taptweak_hash_hex: str
    fee_plan: InscriptionFeePlan
    runestone_script_hex: str | None = None
    recipient_address_check: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt": self.receipt,
            "receipt_bytes": len(self.receipt_json_bytes),
            "envelope_bytes": len(self.envelope_bytes),
            "envelope_hex": self.envelope_bytes.hex(),
            "tapscript_bytes": len(self.tapscript_bytes),
            "tapscript_hex": self.tapscript_bytes.hex(),
            "reveal_pubkey_xonly": self.reveal_pubkey_xonly_hex,
            "internal_pubkey_xonly": self.internal_pubkey_xonly_hex,
            "control_block_hex": self.control_block_hex,
            "tapleaf_hash": self.tapleaf_hash_hex,
            "taptweak_hash": self.taptweak_hash_hex,
            "runestone_script_hex": self.runestone_script_hex,
            "recipient_address_check": self.recipient_address_check,
            "fee_plan": self.fee_plan.to_dict(),
        }


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _extract_shard_identity(weights: ErgoQwencoinWeights) -> dict[str, Any]:
    """Read live safetensors header facts & canonical shard SHA-256 receipt."""
    r = weights.reader
    names = r.tensor_names()
    sha_cnt = sum(1 for k in names if k.startswith("sha256."))
    qwork_cnt = sum(1 for k in names if k.startswith("qwork."))
    aichat_cnt = sum(1 for k in names if k.startswith("qwencoin.aichat_fyi."))

    genesis_hex = (
        r.read_raw("qwencoin.aichat_fyi.genesis_hash.u8").hex()
        if r.has_tensor("qwencoin.aichat_fyi.genesis_hash.u8")
        else CANONICAL_GENESIS_HASH
    )

    # Check sibling circuits-shard-receipt.json if present for canonical shard SHA-256
    shard_sha = CANONICAL_SHARD_SHA256
    receipt_file = r.path.parent / "circuits-shard-receipt.json"
    if receipt_file.is_file():
        try:
            rc = json.loads(receipt_file.read_text(encoding="utf-8"))
            if int(rc.get("shard_bytes", -1)) == r.file_size and isinstance(rc.get("shard_sha256"), str):
                shard_sha = rc["shard_sha256"].lower()
        except (OSError, json.JSONDecodeError, ValueError):
            pass

    return {
        "shard_filename": r.path.name,
        "shard_bytes": r.file_size,
        "shard_sha256": shard_sha,
        "header_bytes": r.header_len,
        "data_offset": r.data_offset,
        "tensor_counts": {
            "total": len(names),
            "sha256": sha_cnt,
            "qwork": qwork_cnt,
            "aichat_fyi": aichat_cnt,
        },
        "genesis_hash": genesis_hex,
        "qwork_fnv64": r.metadata.get("qwencoin.qwork_fnv64", ""),
        "qwork_bin_sha256": r.metadata.get("qwencoin.qwork_bin_sha256", ""),
        "sha256_plan_sha256": r.metadata.get("qwencoin.sha256_plan_sha256", ""),
        "aichat_fyi_tables_sha256": r.metadata.get("qwencoin.aichat_fyi_tables_sha256", ""),
    }


def build_weight_residency_receipt(
    hasher: WeightResidentHasher,
    *,
    model_id: str = DEFAULT_MODEL_ID,
    challenge_nonce: str = "qwencoin-ord-attest-v1",
    expanded: bool = False,
    include_qwork_probe: bool = False,
) -> dict[str, Any]:
    """Construct a Weight-Residency Circuit Receipt / Model Identity Card with
    live SHA-256 & double-SHA-256 commitments executed strictly in neural weights.
    """
    info = _extract_shard_identity(hasher.weights)

    # Compact <=120-byte canonical probe exercising all 4 neural stages (pad/schedule/round/feed)
    probe_preimage = f"qwc-wr1|{model_id}|{info['shard_sha256'][:16]}|{challenge_nonce}".encode("utf-8")
    if len(probe_preimage) > hasher.weights.MAX_BYTES:
        raise ValueError(
            f"Challenge probe preimage ({len(probe_preimage)} B) exceeds 120-byte single-shot circuit window"
        )
    live_sha = hasher.sha256_hex(probe_preimage)
    live_dsha = hasher.double_sha256_hex(probe_preimage)

    # Hash the 32-byte big-endian SHA-256 IV directly from sha256.iv tensor in weights
    iv_bits = hasher.weights.iv
    iv_bytes = bytearray()
    for w_idx in range(8):
        word = 0
        seg = iv_bits[w_idx * 32 : (w_idx + 1) * 32]
        for bit in range(32):
            if seg[bit] > 0.5:
                word |= 1 << bit
        iv_bytes.extend(word.to_bytes(4, "big"))
    iv_commitment = hasher.sha256_hex(bytes(iv_bytes))

    receipt_body: dict[str, Any] = {
        "protocol": WEIGHT_RESIDENCY_PROTOCOL,
        "card_type": "model_identity_card",
        "model_id": model_id,
        "shard_filename": info["shard_filename"],
        "shard_bytes": info["shard_bytes"],
        "shard_sha256": info["shard_sha256"],
        "tensor_counts": info["tensor_counts"],
        "genesis_hash": info["genesis_hash"],
        "qwork_fnv64": info["qwork_fnv64"],
        "sha256_plan_sha256": info["sha256_plan_sha256"],
        "challenge_nonce": challenge_nonce,
        "probe_preimage_utf8": probe_preimage.decode("utf-8"),
        "live_weight_sha256": live_sha,
        "live_weight_double_sha256": live_dsha,
        "iv_weight_commitment": iv_commitment,
        "hash_engine": "model-qwencoin-circuits.safetensors:sha256.sparse_step_v1",
    }

    if include_qwork_probe:
        # Deterministic 80-byte synthetic header seeded from live_sha + genesis
        hdr80 = (
            struct.pack("<I", 0x20000000)
            + bytes.fromhex(info["genesis_hash"])
            + bytes.fromhex(live_sha)
            + struct.pack("<III", 1740000000, 0x1D00FFFF, 42)
        )
        qw_dig = hasher.weights.qwork_eval_header80(hdr80)
        receipt_body["live_qwork_probe"] = {
            "header80_sha256d": hasher.double_sha256_hex(hdr80),
            "qwork_powhash": qw_dig.hex(),
            "qwork_powhash_display": qw_dig[::-1].hex(),
        }

    if expanded:
        # Expanded multi-chunk (>520 B) identity card embedding full shard provenance & chain params
        receipt_body["aichat_fyi_tables_sha256"] = info["aichat_fyi_tables_sha256"]
        receipt_body["qwork_bin_sha256"] = info["qwork_bin_sha256"]
        receipt_body["header_bytes"] = info["header_bytes"]
        receipt_body["data_offset"] = info["data_offset"]
        if hasher.weights.has_aichat_fyi_tables():
            receipt_body["baked_chain_params"] = hasher.weights.aichat_fyi_chain_params()

    # Full-body commitment computed strictly via streaming neural SHA-256 weight circuit!
    commitment = hasher.sha256_hex(_canonical_json_bytes(receipt_body))
    receipt = dict(receipt_body)
    receipt["receipt_commitment"] = commitment
    return receipt


def pack_weight_residency_inscription(
    hasher: WeightResidentHasher,
    *,
    model_id: str = DEFAULT_MODEL_ID,
    challenge_nonce: str = "qwencoin-ord-attest-v1",
    reveal_pubkey_xonly: bytes | None = None,
    internal_pubkey_xonly: bytes | None = None,
    fee_rate_sat_vb: int | float = 2,
    postage_sats: int = DEFAULT_POSTAGE_SATS,
    rune_name: str | None = None,
    recipient_address: str | None = None,
    expanded: bool = False,
    include_qwork_probe: bool = False,
) -> WeightResidencyArtifact:
    """Pack a live Weight-Residency Circuit Receipt into a verified Taproot
    inscription envelope + reveal Tapscript + BIP-341 TapLeaf/TapTweak hashes
    + exact Commit/Reveal fee plan.
    """
    rev_pk = reveal_pubkey_xonly or bytes.fromhex(SECP256K1_G_XONLY_HEX)
    int_pk = internal_pubkey_xonly or rev_pk
    if len(rev_pk) != 32 or len(int_pk) != 32:
        raise ValueError("Taproot x-only pubkeys must be exactly 32 bytes")

    receipt = build_weight_residency_receipt(
        hasher,
        model_id=model_id,
        challenge_nonce=challenge_nonce,
        expanded=expanded,
        include_qwork_probe=include_qwork_probe,
    )
    body_bytes = _canonical_json_bytes(receipt)

    rune_comm = rune_commitment_bytes(rune_name) if rune_name else None
    runestone_script = b""
    if rune_name:
        r_val, r_spacers = encode_rune_name(rune_name)
        rs = Runestone(
            etching=RuneEtching(
                rune=r_val,
                spacers=r_spacers or None,
                divisibility=8,
                symbol="Q",
                premine=21_000_000 * 100_000_000,
                turbo=True,
            ),
            pointer=0,
        )
        runestone_script = encode_runestone_script(rs)

    max_bytes = QWENCOIN_MAX_INSCRIBE_BYTES
    if hasher.weights.has_aichat_fyi_tables():
        max_bytes = int(hasher.weights.aichat_fyi_chain_params().get("max_inscribe_bytes", max_bytes))

    envelope = serialize_inscription_envelope(
        content_type="application/json;charset=utf-8",
        body=body_bytes,
        metaprotocol=WEIGHT_RESIDENCY_PROTOCOL,
        rune_commitment=rune_comm,
        max_inscribe_bytes=max_bytes,
    )
    tapscript = build_inscription_tapscript(rev_pk, envelope)
    tapleaf = hasher.tapleaf_hash(tapscript, TAPSCRIPT_LEAF_VERSION)
    taptweak = hasher.taptweak_hash(int_pk, tapleaf)
    control_block = bytes([TAPSCRIPT_LEAF_VERSION]) + int_pk  # parity 0, depth 0 -> 33 B

    chunk_count = (len(body_bytes) + MAX_SCRIPT_ELEMENT_SIZE - 1) // MAX_SCRIPT_ELEMENT_SIZE if body_bytes else 0
    fee_plan = calculate_inscription_fee_plan(
        envelope,
        len(body_bytes),
        chunk_count,
        fee_rate_sat_vb=fee_rate_sat_vb,
        postage_sats=postage_sats,
        reveal_op_return_script=runestone_script,
    )

    addr_check: dict[str, Any] | None = None
    if recipient_address and hasher.weights.has_aichat_fyi_tables():
        addr_check = hasher.weights.verify_bech32_weights(recipient_address)

    return WeightResidencyArtifact(
        receipt=receipt,
        receipt_json_bytes=body_bytes,
        envelope_bytes=envelope,
        tapscript_bytes=tapscript,
        reveal_pubkey_xonly_hex=rev_pk.hex(),
        internal_pubkey_xonly_hex=int_pk.hex(),
        control_block_hex=control_block.hex(),
        tapleaf_hash_hex=tapleaf.hex(),
        taptweak_hash_hex=taptweak.hex(),
        fee_plan=fee_plan,
        runestone_script_hex=runestone_script.hex() if runestone_script else None,
        recipient_address_check=addr_check,
    )


def validate_commit_reveal_roundtrip(
    artifact: WeightResidencyArtifact,
    hasher: WeightResidentHasher,
    *,
    simulated_sig64: bytes | None = None,
) -> dict[str, Any]:
    """Offline Commit/Reveal Tapscript & Witness Round-Trip Validator.

    Reconstructs the 3-item Taproot reveal witness stack `[sig, tapscript,
    control_block]`, independently verifies:
      1. Control block structure (`33 + 32*k` bytes, leaf version `0xc0`).
      2. Exact BIP-341 TapLeaf and TapTweak hashes re-computed in weights.
      3. Tapscript prefix (`<32B pubkey> OP_CHECKSIG`) and Ordinals envelope
         parse round-trip with zero cursed flaws and `<= 520` B chunks.
      4. Live weight-resident SHA-256 & double-SHA-256 re-verification of both
         the challenge probe AND the full canonical JSON receipt commitment.
      5. Optional Runestone OP_RETURN script decipher + zero-cenotaph check.
      6. Commit output sats == `postage_sats + reveal_tx.fee_sats` balance invariant.
    """
    checks: dict[str, bool] = {}
    errors: list[str] = []

    sig = simulated_sig64 if simulated_sig64 is not None else (b"\x42" * 64)
    tapscript = artifact.tapscript_bytes
    control_block = bytes.fromhex(artifact.control_block_hex)
    witness_stack = [sig, tapscript, control_block]

    # 1. Witness stack & Control block structure
    cb_ok = (
        len(witness_stack) == 3
        and len(sig) in (64, 65)
        and len(control_block) >= 33
        and (len(control_block) - 33) % 32 == 0
        and (control_block[0] & 0xFE) == TAPSCRIPT_LEAF_VERSION
    )
    checks["control_block_and_witness_valid"] = cb_ok
    if not cb_ok:
        errors.append("Invalid Taproot witness stack or control block structure")

    # 2. BIP-341 TapLeaf & TapTweak hash parity strictly in weights
    leaf_ver = control_block[0] & 0xFE
    int_pk = control_block[1:33]
    recomputed_leaf = hasher.tapleaf_hash(tapscript, leaf_ver)
    # Fold any Merkle path nodes if depth > 0
    merkle_cur = recomputed_leaf
    for off in range(33, len(control_block), 32):
        merkle_cur = hasher.tapbranch_hash(merkle_cur, control_block[off : off + 32])
    recomputed_tweak = hasher.taptweak_hash(int_pk, merkle_cur)

    leaf_ok = recomputed_leaf.hex() == artifact.tapleaf_hash_hex
    tweak_ok = recomputed_tweak.hex() == artifact.taptweak_hash_hex
    checks["tapleaf_hash_parity_in_weights"] = leaf_ok
    checks["taptweak_hash_parity_in_weights"] = tweak_ok
    if not leaf_ok:
        errors.append(f"TapLeaf mismatch: {recomputed_leaf.hex()} != {artifact.tapleaf_hash_hex}")
    if not tweak_ok:
        errors.append(f"TapTweak mismatch: {recomputed_tweak.hex()} != {artifact.taptweak_hash_hex}")

    # 3. Tapscript prefix + Ordinals envelope round-trip
    insts, sc_err = parse_script_instructions(tapscript)
    prefix_ok = (
        sc_err is None
        and len(insts) >= 2
        and insts[0].is_push
        and insts[0].data is not None
        and len(insts[0].data) == 32
        and insts[0].data.hex() == artifact.reveal_pubkey_xonly_hex
        and insts[1].opcode == OP_CHECKSIG
    )
    checks["tapscript_p2pk_prefix_valid"] = prefix_ok
    if not prefix_ok:
        errors.append("Tapscript missing valid <32B x-only pubkey> OP_CHECKSIG prefix")

    parsed_list = parse_inscription_envelopes(tapscript) if sc_err is None else []
    env_ok = (
        len(parsed_list) == 1
        and not parsed_list[0].cursed
        and parsed_list[0].envelope.content_type == "application/json;charset=utf-8"
        and parsed_list[0].envelope.metaprotocol == WEIGHT_RESIDENCY_PROTOCOL
        and parsed_list[0].envelope.body == artifact.receipt_json_bytes
        and all(sz <= MAX_SCRIPT_ELEMENT_SIZE for sz in parsed_list[0].chunk_sizes)
    )
    checks["envelope_roundtrip_and_uncursed"] = env_ok
    if not env_ok:
        flaw_info = parsed_list[0].flaws if parsed_list else ["no_envelope_found"]
        errors.append(f"Envelope round-trip/uncursed check failed: {flaw_info}")

    # 4. Re-verify Weight-Residency Receipt commitments live through neural weights
    probe_ok = False
    dprobe_ok = False
    commit_ok = False
    if parsed_list:
        try:
            decoded_receipt = json.loads(parsed_list[0].envelope.body.decode("utf-8"))
            preimage = str(decoded_receipt["probe_preimage_utf8"]).encode("utf-8")
            got_sha = hasher.sha256_hex(preimage)
            got_dsha = hasher.double_sha256_hex(preimage)
            probe_ok = got_sha == decoded_receipt.get("live_weight_sha256")
            dprobe_ok = got_dsha == decoded_receipt.get("live_weight_double_sha256")

            body_without_commit = {k: v for k, v in decoded_receipt.items() if k != "receipt_commitment"}
            got_commit = hasher.sha256_hex(_canonical_json_bytes(body_without_commit))
            commit_ok = got_commit == decoded_receipt.get("receipt_commitment")

            if "live_qwork_probe" in decoded_receipt:
                qp = decoded_receipt["live_qwork_probe"]
                hdr80 = (
                    struct.pack("<I", 0x20000000)
                    + bytes.fromhex(str(decoded_receipt["genesis_hash"]))
                    + bytes.fromhex(str(decoded_receipt["live_weight_sha256"]))
                    + struct.pack("<III", 1740000000, 0x1D00FFFF, 42)
                )
                re_qw = hasher.weights.qwork_eval_header80(hdr80)
                qw_ok = (
                    re_qw.hex() == qp.get("qwork_powhash")
                    and re_qw[::-1].hex() == qp.get("qwork_powhash_display")
                )
                checks["live_qwork_probe_verified_in_weights"] = qw_ok
                if not qw_ok:
                    errors.append("Live QWork/1 probe mismatch in weights")
        except Exception as exc:
            errors.append(f"Receipt decode/verify error: {exc}")

    checks["live_weight_sha256_probe_verified"] = probe_ok
    checks["live_weight_double_sha256_verified"] = dprobe_ok
    checks["receipt_commitment_verified_in_weights"] = commit_ok
    if not probe_ok:
        errors.append("Live weight-resident SHA-256 probe mismatch (weights ablated or tampered)")
    if not dprobe_ok:
        errors.append("Live weight-resident double-SHA-256 probe mismatch")
    if not commit_ok:
        errors.append("Full receipt commitment mismatch in neural weights")

    # 5. Optional Runestone check
    if artifact.runestone_script_hex:
        rs_dec = decode_runestone_script(bytes.fromhex(artifact.runestone_script_hex), tx_num_outputs=2)
        rs_ok = isinstance(rs_dec, Runestone)
        checks["runestone_non_cenotaph"] = rs_ok
        if not rs_ok:
            errors.append(f"Runestone decoded as Cenotaph/None: {rs_dec}")

    # 6. Exact Commit/Reveal funding & fee balance invariant
    fp = artifact.fee_plan
    fee_ok = (
        fp.commit_output_sats == fp.postage_sats + fp.reveal_tx.fee_sats
        and fp.total_funding_needed_sats == fp.commit_output_sats + fp.commit_tx.fee_sats
        and fp.tapscript_bytes == len(tapscript)
        and fp.envelope_bytes == len(artifact.envelope_bytes)
    )
    checks["commit_reveal_fee_balance_exact"] = fee_ok
    if not fee_ok:
        errors.append("Commit/reveal fee or size accounting mismatch")

    return {
        "valid": all(checks.values()) and len(errors) == 0,
        "in_weights": True,
        "checks": checks,
        "errors": errors,
        "tapleaf_hash": recomputed_leaf.hex(),
        "taptweak_hash": recomputed_tweak.hex(),
        "chunk_sizes": parsed_list[0].chunk_sizes if parsed_list else [],
    }


# ---------------------------------------------------------------------------
# 4. Ergo `<ctrl3>` & Qwen `<tool_call>` Mid-Thought Read-Only Preview Bridge
# ---------------------------------------------------------------------------

_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[idx : pos + 1])
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def parse_ergo_tool_calls(text: str) -> list[dict[str, Any]]:
    """Parse Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    out: list[dict[str, Any]] = []
    pos = 0
    while True:
        s = text.find("<ctrl3>", pos)
        if s < 0:
            break
        body_start = s + len("<ctrl3>")
        obj, after = _extract_balanced_json(text, body_start)
        e = text.find("<ctrl4>", after if obj is not None else body_start)
        if e < 0:
            break
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            out.append({"name": str(obj["name"]), "arguments": args if isinstance(args, dict) else {}, "dialect": "ergo"})
        pos = e + len("<ctrl4>")
    return out


def parse_qwen_tool_calls(text: str) -> list[dict[str, Any]]:
    """Parse Qwen/Inkling `<tool_call>` blocks (both JSON and XML `<function=...>`)."""
    out: list[dict[str, Any]] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                k = pm.group(1).strip()
                raw_v = pm.group(2).strip("\n")
                # Attempt lightweight JSON coercion for ints/bools/lists
                try:
                    args[k] = json.loads(raw_v)
                except json.JSONDecodeError:
                    args[k] = raw_v
            out.append({"name": name, "arguments": args, "dialect": "qwen_xml"})
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            args = obj.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except json.JSONDecodeError:
                    args = {"raw": args}
            out.append({"name": str(obj["name"]), "arguments": args if isinstance(args, dict) else {}, "dialect": "qwen_json"})
    return out


def load_ord_explorer_catalog(
    *,
    catalog_path: Path | str | None = None,
    weights: ErgoQwencoinWeights | None = None,
) -> dict[str, Any]:
    """Load the 29 `ord_explorer` actions (24 read-only / 5 write) from either
    `AICHAT-FYI-ACTION-CATALOG.json` or baked `qwencoin.aichat_fyi.actions.utf8`.
    """
    cat_data: dict[str, Any] | None = None
    source = "none"
    resolved = discover_catalog_path(catalog_path)
    if resolved is not None:
        cat_data = json.loads(resolved.read_text(encoding="utf-8"))
        source = "catalog_json"
    elif weights is not None and weights.has_aichat_fyi_tables():
        cat_data = weights.aichat_fyi_actions()
        source = "baked_weight_table"

    actions: list[dict[str, Any]] = []
    if cat_data is not None:
        raw_list = cat_data.get("atomic_actions") or cat_data.get("actions") or []
        actions = [a for a in raw_list if a.get("category") == "ord_explorer"]

    ro = [a for a in actions if a.get("access") == "read_only"]
    wr = [a for a in actions if a.get("access") == "write"]
    return {
        "source": source,
        "total": len(actions),
        "read_only_count": len(ro),
        "write_count": len(wr),
        "read_only_names": [a["name"] for a in ro],
        "write_names": [a["name"] for a in wr],
        "actions_by_name": {a["name"]: a for a in actions},
    }


ORD_STUDIO_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "ord_preview_inscription",
            "description": "Read-only offline Taproot inscription envelope builder, chunker (<=520B), weight-resident TapLeaf hash, and exact commit/reveal vsize & sat/vB fee preview.",
            "parameters": {
                "type": "object",
                "properties": {
                    "content_type": {"type": "string", "description": "MIME type, e.g. text/plain;charset=utf-8"},
                    "text": {"type": "string", "description": "UTF-8 payload text"},
                    "body_hex": {"type": "string", "description": "Alternative raw hex payload"},
                    "metaprotocol": {"type": "string"},
                    "rune_name": {"type": "string", "description": "Optional Runes Tag-13 commitment name"},
                    "fee_rate_sat_vb": {"type": "number", "description": "Target sat/vB fee rate (default 2)"},
                    "postage_sats": {"type": "integer", "description": "Inscription output postage in sats (>=330)"},
                },
                "required": ["content_type"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ord_parse_envelope",
            "description": "Read-only parser for hex-encoded Ordinals Tapscript or raw envelope bytes, reporting fields, chunk sizes, and cursed flaws.",
            "parameters": {
                "type": "object",
                "properties": {"script_hex": {"type": "string", "description": "Hex Tapscript or raw envelope"}},
                "required": ["script_hex"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ord_preview_runestone",
            "description": "Read-only Runes OP_RETURN OP_13 LEB128 Runestone encoder/decoder with full Cenotaph guard.",
            "parameters": {
                "type": "object",
                "properties": {
                    "mode": {"type": "string", "enum": ["encode", "decode"]},
                    "script_hex": {"type": "string"},
                    "rune_name": {"type": "string"},
                    "divisibility": {"type": "integer"},
                    "symbol": {"type": "string"},
                    "premine": {"type": "integer"},
                    "cap": {"type": "integer"},
                    "amount": {"type": "integer"},
                    "mint": {"type": "string", "description": "RuneId BLOCK:TX"},
                    "pointer": {"type": "integer"},
                    "edicts": {"type": "array", "items": {"type": "object"}},
                    "tx_num_outputs": {"type": "integer"},
                },
                "required": ["mode"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ord_pack_weight_receipt",
            "description": "Read-only offline builder & round-trip validator packing a Weight-Residency Circuit Receipt / Model Identity Card into a Taproot inscription using live weight-resident SHA-256.",
            "parameters": {
                "type": "object",
                "properties": {
                    "model_id": {"type": "string"},
                    "challenge_nonce": {"type": "string"},
                    "fee_rate_sat_vb": {"type": "number"},
                    "postage_sats": {"type": "integer"},
                    "rune_name": {"type": "string"},
                    "recipient_address": {"type": "string"},
                    "expanded": {"type": "boolean"},
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "ord_catalog_info",
            "description": "Read-only introspection of all 29 aichat.fyi ord_explorer actions (24 RO / 5 W).",
            "parameters": {"type": "object", "properties": {}, "required": []},
        },
    },
]


class OrdInscribeToolBridge:
    """Mid-thought read-only preview & safety-gated tool bridge for Ergo `<ctrl3>`
    and Qwen/Inkling `<tool_call>` dialects.
    """

    def __init__(
        self,
        hasher: WeightResidentHasher,
        *,
        catalog_path: Path | str | None = None,
    ):
        self.hasher = hasher
        self.ord_catalog = load_ord_explorer_catalog(catalog_path=catalog_path, weights=hasher.weights)

    def execute_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        # 1. Local read-only Ord Studio preview tools
        if name == "ord_preview_inscription":
            ct = str(args.get("content_type", "text/plain;charset=utf-8"))
            if "body_hex" in args and args["body_hex"]:
                body = bytes.fromhex(str(args["body_hex"]))
            else:
                body = str(args.get("text", "")).encode("utf-8")
            rune_name = args.get("rune_name")
            rune_comm = rune_commitment_bytes(str(rune_name)) if rune_name else None
            env = serialize_inscription_envelope(
                ct,
                body,
                metaprotocol=str(args["metaprotocol"]) if args.get("metaprotocol") else None,
                rune_commitment=rune_comm,
            )
            pk = bytes.fromhex(str(args.get("reveal_pubkey_xonly") or SECP256K1_G_XONLY_HEX))
            tapscript = build_inscription_tapscript(pk, env)
            tapleaf = self.hasher.tapleaf_hash(tapscript)
            parsed = parse_inscription_envelopes(tapscript)
            fee_plan = calculate_inscription_fee_plan(
                env,
                len(body),
                len(parsed[0].chunk_sizes) if parsed else 0,
                fee_rate_sat_vb=float(args.get("fee_rate_sat_vb", 2)),
                postage_sats=int(args.get("postage_sats", DEFAULT_POSTAGE_SATS)),
            )
            return {
                "ok": True,
                "access": "read_only",
                "in_weights": True,
                "action": name,
                "tapleaf_hash": tapleaf.hex(),
                "envelope_hex": env.hex(),
                "tapscript_bytes": len(tapscript),
                "cursed": parsed[0].cursed if parsed else True,
                "chunk_sizes": parsed[0].chunk_sizes if parsed else [],
                "fee_plan": fee_plan.to_dict(),
            }

        if name == "ord_parse_envelope":
            raw = bytes.fromhex(str(args["script_hex"]))
            parsed = parse_inscription_envelopes(raw)
            return {
                "ok": True,
                "access": "read_only",
                "action": name,
                "untrusted_chain_data": True,
                "count": len(parsed),
                "envelopes": [p.to_summary() for p in parsed],
            }

        if name == "ord_preview_runestone":
            mode = str(args.get("mode", "decode"))
            if mode == "decode":
                raw = bytes.fromhex(str(args["script_hex"]))
                tx_outs = int(args["tx_num_outputs"]) if args.get("tx_num_outputs") is not None else None
                dec = decode_runestone_script(raw, tx_num_outputs=tx_outs)
                return {
                    "ok": True,
                    "access": "read_only",
                    "action": name,
                    "mode": "decode",
                    "result": dec.to_dict() if dec is not None else {"kind": "not_runestone"},
                }
            etching = None
            etch_keys = (
                "rune_name",
                "premine",
                "cap",
                "amount",
                "divisibility",
                "symbol",
                "height_start",
                "height_end",
                "offset_start",
                "offset_end",
            )
            if any(args.get(k) is not None for k in etch_keys) or bool(args.get("turbo", False)):
                r_val = None
                r_sp = None
                if args.get("rune_name"):
                    r_val, r_sp = encode_rune_name(str(args["rune_name"]))
                terms = None
                if any(args.get(k) is not None for k in ("amount", "cap", "height_start", "height_end", "offset_start", "offset_end")):
                    terms = RuneTerms(
                        amount=int(args["amount"]) if args.get("amount") is not None else None,
                        cap=int(args["cap"]) if args.get("cap") is not None else None,
                        height_start=int(args["height_start"]) if args.get("height_start") is not None else None,
                        height_end=int(args["height_end"]) if args.get("height_end") is not None else None,
                        offset_start=int(args["offset_start"]) if args.get("offset_start") is not None else None,
                        offset_end=int(args["offset_end"]) if args.get("offset_end") is not None else None,
                    )
                etching = RuneEtching(
                    rune=r_val,
                    spacers=r_sp or None,
                    divisibility=int(args["divisibility"]) if args.get("divisibility") is not None else None,
                    symbol=str(args["symbol"]) if args.get("symbol") else None,
                    premine=int(args["premine"]) if args.get("premine") is not None else None,
                    terms=terms,
                    turbo=bool(args.get("turbo", False)),
                )
            edicts = [
                RuneEdict(RuneId.parse(str(e["rune_id"])), int(e["amount"]), int(e["output"]))
                for e in (args.get("edicts") or [])
            ]
            mint_id = RuneId.parse(str(args["mint"])) if args.get("mint") else None
            ptr = int(args["pointer"]) if args.get("pointer") is not None else None
            rs = Runestone(edicts=edicts, etching=etching, mint=mint_id, pointer=ptr)
            sc = encode_runestone_script(rs)
            check = decode_runestone_script(sc)
            return {
                "ok": True,
                "access": "read_only",
                "action": name,
                "mode": "encode",
                "script_hex": sc.hex(),
                "script_bytes": len(sc),
                "decoded_roundtrip": check.to_dict() if check is not None else None,
            }

        if name == "ord_pack_weight_receipt":
            art = pack_weight_residency_inscription(
                self.hasher,
                model_id=str(args.get("model_id", DEFAULT_MODEL_ID)),
                challenge_nonce=str(args.get("challenge_nonce", "qwencoin-ord-attest-v1")),
                fee_rate_sat_vb=float(args.get("fee_rate_sat_vb", 2)),
                postage_sats=int(args.get("postage_sats", DEFAULT_POSTAGE_SATS)),
                rune_name=str(args["rune_name"]) if args.get("rune_name") else None,
                recipient_address=str(args["recipient_address"]) if args.get("recipient_address") else None,
                expanded=bool(args.get("expanded", False)),
            )
            validation = validate_commit_reveal_roundtrip(art, self.hasher)
            return {
                "ok": validation["valid"],
                "access": "read_only",
                "in_weights": True,
                "action": name,
                "artifact": art.to_dict(),
                "validation": validation,
            }

        if name == "ord_catalog_info":
            return {
                "ok": True,
                "access": "read_only",
                "action": name,
                "source": self.ord_catalog["source"],
                "total_ord_explorer_actions": self.ord_catalog["total"],
                "read_only_count": self.ord_catalog["read_only_count"],
                "write_count": self.ord_catalog["write_count"],
                "read_only_actions": self.ord_catalog["read_only_names"],
                "write_actions": self.ord_catalog["write_names"],
            }

        # 2. Catalog-backed `ord_explorer` actions (24 RO / 5 W safety gate)
        meta = self.ord_catalog["actions_by_name"].get(name)
        if meta is None and name == "aichat_ord_read":
            sub = str(args.get("action", "status"))
            for a in self.ord_catalog["actions_by_name"].values():
                if a.get("compact_tool") == "aichat_ord_read" and a.get("compact_subaction") == sub:
                    meta = a
                    break

        if meta is not None:
            if meta.get("access") == "write":
                resp: dict[str, Any] = {
                    "ok": False,
                    "blocked": True,
                    "access": "write",
                    "action": meta["name"],
                    "error": "write_action_requires_explicit_approval",
                }
                if meta["name"] == "ord_inscribe" and "text" in args:
                    resp["offline_dry_run_preview"] = self.execute_tool(
                        "ord_preview_inscription",
                        {"content_type": "text/plain;charset=utf-8", "text": str(args["text"])},
                    )
                return resp

            return {
                "ok": True,
                "access": "read_only",
                "offline_route_preview": True,
                "action": meta["name"],
                "surface": meta.get("surface"),
                "http_method": meta.get("http_method"),
                "endpoint": meta.get("endpoint") or meta.get("rails_tool"),
                "untrusted_chain_data": bool(meta.get("untrusted_data_risk")),
                "arguments": args,
            }

        return {"ok": False, "error": f"unknown_ord_tool:{name}"}

    def handle_ergo_text(self, assistant_text: str, *, inline: bool = False) -> tuple[list[dict[str, Any]], str]:
        """Parse & execute Ergo `<ctrl3>{...}<ctrl4>` calls and return formatted Ergo response."""
        calls = parse_ergo_tool_calls(assistant_text)
        results = [{"name": c["name"], "response": self.execute_tool(c["name"], c["arguments"])} for c in calls]
        if inline:
            formatted = "".join(
                f"<ctrl5>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl6>"
                for r in results
            )
        else:
            formatted = "".join(
                f"CodeExecutor<ctrl0>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl100>"
                for r in results
            )
        return results, formatted

    def handle_qwen_text(self, assistant_text: str) -> tuple[list[dict[str, Any]], str]:
        """Parse & execute Qwen/Inkling `<tool_call>` calls and return `<tool_response>` text."""
        calls = parse_qwen_tool_calls(assistant_text)
        results = [{"name": c["name"], "response": self.execute_tool(c["name"], c["arguments"])} for c in calls]
        formatted = "".join(
            f"<tool_response>\n{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}\n</tool_response>"
            for r in results
        )
        return results, formatted


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _build_cli() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ord_inscribe_studio.py",
        description="Qwencoin Ordinals, Runes & Weight-Residency Attestation Inscription Studio (zero hashlib)",
    )
    p.add_argument("--shard", type=str, default=None, help="Path to model-qwencoin-circuits.safetensors")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inscribe-preview", help="Build inscription envelope + exact fee plan")
    p_ins.add_argument("--content-type", default="text/plain;charset=utf-8")
    p_ins.add_argument("--text", default=None)
    p_ins.add_argument("--file", default=None)
    p_ins.add_argument("--metaprotocol", default=None)
    p_ins.add_argument("--rune", default=None)
    p_ins.add_argument("--fee-rate", type=float, default=2.0)
    p_ins.add_argument("--postage", type=int, default=DEFAULT_POSTAGE_SATS)
    p_ins.add_argument("--pubkey", default=SECP256K1_G_XONLY_HEX)

    p_parse = sub.add_parser("parse-envelope", help="Parse hex Tapscript or raw Ordinals envelope")
    p_parse.add_argument("--hex", required=True)

    p_re = sub.add_parser("runestone-encode", help="Encode OP_RETURN OP_13 Runestone")
    p_re.add_argument("--rune", default=None, help="Spaced Rune name, e.g. ERGO•QWENCOIN")
    p_re.add_argument("--divisibility", type=int, default=None)
    p_re.add_argument("--symbol", default=None)
    p_re.add_argument("--premine", type=int, default=None)
    p_re.add_argument("--cap", type=int, default=None)
    p_re.add_argument("--amount", type=int, default=None)
    p_re.add_argument("--mint", default=None, help="RuneId BLOCK:TX")
    p_re.add_argument("--edict", action="append", default=[], help="BLOCK:TX:AMOUNT:OUTPUT")
    p_re.add_argument("--pointer", type=int, default=None)
    p_re.add_argument("--turbo", action="store_true")

    p_rd = sub.add_parser("runestone-decode", help="Decode OP_RETURN OP_13 Runestone with Cenotaph guard")
    p_rd.add_argument("--hex", required=True)
    p_rd.add_argument("--tx-outputs", type=int, default=None)

    p_pack = sub.add_parser("pack-receipt", help="Pack & validate Weight-Residency Circuit Receipt inscription")
    p_pack.add_argument("--model-id", default=DEFAULT_MODEL_ID)
    p_pack.add_argument("--nonce", default="qwencoin-ord-attest-v1")
    p_pack.add_argument("--fee-rate", type=float, default=2.0)
    p_pack.add_argument("--postage", type=int, default=DEFAULT_POSTAGE_SATS)
    p_pack.add_argument("--rune", default=None)
    p_pack.add_argument("--recipient", default=None)
    p_pack.add_argument("--expanded", action="store_true")
    p_pack.add_argument("--qwork-probe", action="store_true")

    return p


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    ns = parser.parse_args(argv)

    if ns.cmd == "parse-envelope":
        parsed = parse_inscription_envelopes(bytes.fromhex(ns.hex))
        print(json.dumps({"count": len(parsed), "envelopes": [e.to_summary() for e in parsed]}, indent=2))
        return 0

    if ns.cmd == "runestone-decode":
        dec = decode_runestone_script(bytes.fromhex(ns.hex), tx_num_outputs=ns.tx_outputs)
        print(json.dumps(dec.to_dict() if dec is not None else {"kind": "not_runestone"}, indent=2))
        return 0

    if ns.cmd == "runestone-encode":
        etching = None
        if ns.rune or ns.premine is not None or ns.cap is not None:
            r_val, r_sp = encode_rune_name(ns.rune) if ns.rune else (None, None)
            terms = (
                RuneTerms(amount=ns.amount, cap=ns.cap)
                if (ns.amount is not None or ns.cap is not None)
                else None
            )
            etching = RuneEtching(
                rune=r_val,
                spacers=r_sp or None,
                divisibility=ns.divisibility,
                symbol=ns.symbol,
                premine=ns.premine,
                terms=terms,
                turbo=ns.turbo,
            )
        edicts: list[RuneEdict] = []
        for raw_ed in ns.edict:
            b_s, t_s, amt_s, out_s = raw_ed.split(":")
            edicts.append(RuneEdict(RuneId(int(b_s), int(t_s)), int(amt_s), int(out_s)))
        rs = Runestone(
            edicts=edicts,
            etching=etching,
            mint=RuneId.parse(ns.mint) if ns.mint else None,
            pointer=ns.pointer,
        )
        sc = encode_runestone_script(rs)
        dec = decode_runestone_script(sc)
        print(
            json.dumps(
                {
                    "script_hex": sc.hex(),
                    "script_bytes": len(sc),
                    "decoded": dec.to_dict() if dec is not None else None,
                },
                indent=2,
            )
        )
        return 0

    hasher = WeightResidentHasher.from_shard(ns.shard)

    if ns.cmd == "inscribe-preview":
        if ns.file:
            body = Path(ns.file).read_bytes()
        elif ns.text is not None:
            body = ns.text.encode("utf-8")
        else:
            body = b"Qwencoin Weight-Resident Inscription"
        rune_comm = rune_commitment_bytes(ns.rune) if ns.rune else None
        env = serialize_inscription_envelope(
            ns.content_type,
            body,
            metaprotocol=ns.metaprotocol,
            rune_commitment=rune_comm,
        )
        pk = bytes.fromhex(ns.pubkey)
        tapscript = build_inscription_tapscript(pk, env)
        tapleaf = hasher.tapleaf_hash(tapscript)
        parsed = parse_inscription_envelopes(tapscript)
        fee_plan = calculate_inscription_fee_plan(
            env,
            len(body),
            len(parsed[0].chunk_sizes),
            fee_rate_sat_vb=ns.fee_rate,
            postage_sats=ns.postage,
        )
        print(
            json.dumps(
                {
                    "tapleaf_hash": tapleaf.hex(),
                    "envelope_hex": env.hex(),
                    "parsed": parsed[0].to_summary(),
                    "fee_plan": fee_plan.to_dict(),
                },
                indent=2,
            )
        )
        return 0

    if ns.cmd == "pack-receipt":
        art = pack_weight_residency_inscription(
            hasher,
            model_id=ns.model_id,
            challenge_nonce=ns.nonce,
            fee_rate_sat_vb=ns.fee_rate,
            postage_sats=ns.postage,
            rune_name=ns.rune,
            recipient_address=ns.recipient,
            expanded=ns.expanded,
            include_qwork_probe=ns.qwork_probe,
        )
        val = validate_commit_reveal_roundtrip(art, hasher)
        print(json.dumps({"artifact": art.to_dict(), "validation": val}, indent=2))
        return 0 if val["valid"] else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
