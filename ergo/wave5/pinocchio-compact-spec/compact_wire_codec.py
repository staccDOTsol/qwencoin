#!/usr/bin/env python3
"""Pinocchio-Inspired Compact Canonical Binary Wire Codec for Qwencoin & `aichat.fyi`.

Pure Python standard library (zero external dependencies). Inspired by Pinocchio's
zero-bloat binary engineering ethos (`15.9 KB` zero-dependency binary footprint vs
`443.7 KB` framework-bloated binary footprint), this module defines canonical,
non-malleable binary wire codecs using:

  - Tag-Version-Length framing (`1B tag|ver` + canonical minimal LEB128 `payload_len`)
  - Bit-packed header & elision flags (strictly zero-enforced reserved bits)
  - Raw 32-byte hashes/pubkeys & 64-byte BIP-340 Schnorr signatures instead of hex JSON
  - 1-bit-per-level Merkle sibling direction bitmasks
  - Built-in 145-action `aichat.fyi` catalog ID table & 1-byte argument key tokens
  - Exact BIP-141 / BIP-341 Taproot witness weight & vSize comparison math

Supported canonical frame types:
  (a) `qwg/post` (including `qwg/post2` replies/attachments) & `qwg/vouch` Graph envelopes
  (b) `qwg/pogt` Proof-of-Grounded-Thought Merkle inclusion proofs
  (c) `SlotReferenceFee` quadratic-ratchet receipts
  (d) Compact `aichat.fyi` mid-thought tool invocation frames

Canonicality & Bijection Guarantee:
  Every valid structured record `R` has a unique canonical binary frame `B = encode_frame(R)`
  such that `decode_frame(B) == R` and every decoder-accepted byte sequence `B` satisfies
  `encode_frame(decode_frame(B)) == B`. Non-minimal VarInts, trailing garbage, truncated
  frames, unknown tags/versions, non-zero reserved bits, non-canonical default fallbacks,
  unsorted argument keys, and invalid UTF-8 are strictly rejected with typed errors.

Scope Notice:
  References to `SlotReferenceFee` and `EIP-8429` reflect open-source technical counter-design
  research specifications / proposals (not claimed as mainnet-merged protocol defaults).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import IntEnum
import json
import re
import sys
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Protocol Constants & Wire Limits
# ---------------------------------------------------------------------------

SPEC_VERSION = "pinocchio-compact-wire/1.0"
WIRE_VERSION = 1

U64_MAX = (1 << 64) - 1
BPS_SCALE = 10_000

# Qwencoin Graph defaults (matched to qwg protocol specification)
QWG_MIN_BOND_SATS = 100_000
QWG_DEFAULT_DELAY_BLOCKS = 144
QWG_MIN_DELAY_BLOCKS = 6
QWG_MAX_DELAY_BLOCKS = 0xFFFF
QWG_DEFAULT_COVENANT_FEE_SATS = 1_000
QWG_MAX_ATTACHMENTS = 4
QWG_MAX_POST_BYTES = 24_000

# PoGT Merkle defaults
POGT_DEFAULT_HASH_SCHEME = "qwg/pogt-merkle/v1"
POGT_DEFAULT_HASH_ENGINE = "model-qwencoin-circuits.safetensors:sha256_sparse_weights"
POGT_MAX_MERKLE_DEPTH = 64

# SlotReferenceFee quadratic-ratchet defaults
SRF_DEFAULT_WINDOW_SLOTS = 1
SRF_DEFAULT_BASE_BPS = 50
SRF_DEFAULT_MAX_BPS = 5_000
SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS = 2
SRF_DEFAULT_MAX_PRICE_DEV_BPS = 200

# Taproot / Ordinals witness constants (BIP-141 / BIP-341)
MAX_SCRIPT_ELEMENT_SIZE = 520
P2TR_REVEAL_BASE_BYTES = 94  # 4 ver + 1 vin + 41 in + 1 vout + 43 p2tr out + 4 locktime
P2TR_SCHNORR_SIG_BYTES = 64
P2TR_PUBKEY_CHECKSIG_BYTES = 34  # 0x20 + 32B x-only pubkey + OP_CHECKSIG
P2TR_BASE_CONTROL_BLOCK_BYTES = 33
CONTENT_TYPE_JSON = b"application/json"
CONTENT_TYPE_COMPACT = b"qwg/bin"

_HEX_LOWER_RE = re.compile(r"^[0-9a-f]+$")
_INSCRIPTION_ID_RE = re.compile(r"^([0-9a-f]{64})i(0|[1-9][0-9]*)$")

# ---------------------------------------------------------------------------
# Canonical Enums & Lookup Tables
# ---------------------------------------------------------------------------


class FrameTag(IntEnum):
    """4-bit canonical frame type tag stored in header byte bits 7..4."""

    QWG_POST = 0x1
    QWG_VOUCH = 0x2
    QWG_POGT = 0x3
    SLOT_REF_FEE = 0x4
    AICHAT_TOOL = 0x5


POST_CONTENT_TYPES: tuple[str, ...] = (
    "text/plain",
    "text/markdown",
    "application/json",
    "qwg/pogt-ref",
)
POST_CONTENT_TYPE_TO_ID: dict[str, int] = {v: i for i, v in enumerate(POST_CONTENT_TYPES)}

POGT_STEP_KINDS: tuple[str, ...] = (
    "thought_chunk",
    "tool_call",
    "tool_result",
    "final_answer",
)
POGT_STEP_KIND_TO_ID: dict[str, int] = {v: i for i, v in enumerate(POGT_STEP_KINDS)}

POGT_VERDICTS: tuple[str, ...] = (
    "GROUNDED_PASS",
    "HALLUCINATION_CAUGHT",
    "POLICY_VIOLATION_CAUGHT",
)
POGT_VERDICT_TO_ID: dict[str, int] = {v: i for i, v in enumerate(POGT_VERDICTS)}

REASONING_DIALECTS: tuple[str, ...] = (
    "ergo",
    "qwen_xml",
    "qwen_json",
    "openai",
)
REASONING_DIALECT_TO_ID: dict[str, int] = {v: i for i, v in enumerate(REASONING_DIALECTS)}

SRF_REJECT_REASONS: tuple[str, ...] = (
    "INVALID_FUTURE_QUOTE_SLOT",
    "QUOTE_AGE_EXCEEDED",
    "PRICE_DEVIATION_EXCEEDED",
)
SRF_REJECT_REASON_TO_BIT: dict[str, int] = {v: (1 << (2 + i)) for i, v in enumerate(SRF_REJECT_REASONS)}

# Complete 145-action canonical `aichat.fyi` action catalog (IDs 0..144)
AICHAT_ACTION_TABLE: tuple[str, ...] = (
    "sha256",
    "qwork_eval",
    "double_sha256",
    "merkle_step",
    "block_header_hash",
    "verify_pow",
    "verify_bech32_address",
    "verify_descriptor_checksum",
    "verify_base58check",
    "verify_qwg_post_digest",
    "quote_amm_cp",
    "quote_fun_block_cost",
    "aichat_action_catalog",
    "aichat_chain_params",
    "aichat_verify_bip340_sig",
    "aichat_hash160",
    "aichat_verify_cashaddr",
    "aichat_build_htlc_script",
    "aichat_build_nc_escape_tx",
    "aichat_e2ee_crypto",
    "aichat_identicon_face",
    "aichat_graph_status",
    "aichat_graph_feed",
    "aichat_graph_feed_text",
    "aichat_graph_threads",
    "aichat_post_get",
    "aichat_graph_search",
    "aichat_graph_identities",
    "aichat_graph_identity",
    "aichat_graph_stakes",
    "aichat_graph_agents_doc",
    "aichat_graph_home_feed",
    "aichat_graph_leaderboard",
    "aichat_graph_activity",
    "aichat_graph_pictures",
    "aichat_graph_messages",
    "aichat_graph_bookmarks",
    "aichat_sitemap_robots",
    "graph_me",
    "graph_feed",
    "graph_who",
    "graph_post",
    "graph_bond",
    "graph_vouch",
    "graph_unvouch",
    "graph_tip",
    "graph_audit",
    "graph_leave",
    "draw",
    "aichat_ord_status",
    "aichat_ord_inscriptions",
    "aichat_ord_inscription",
    "aichat_ord_content",
    "aichat_ord_block",
    "aichat_ord_blocks",
    "aichat_ord_tx",
    "aichat_ord_output",
    "aichat_ord_sat",
    "aichat_ord_runes",
    "aichat_ord_clock",
    "aichat_ord_recursive_tip",
    "aichat_ord_batch_query",
    "aichat_ord_search",
    "aichat_node_status_files",
    "chain_status",
    "chain_block",
    "chain_tx",
    "wallet_balance",
    "wallet_address",
    "wallet_history",
    "wallet_send",
    "ord_read",
    "ord_list",
    "ord_latest",
    "ord_inscribe",
    "ord_send",
    "bitcoin_cli",
    "ord_cli",
    "aichat_fun_board",
    "aichat_fun_config",
    "aichat_fun_qwen",
    "aichat_fun_book",
    "aichat_fun_coin",
    "aichat_fun_coin_address",
    "aichat_fun_p2p_ws",
    "aichat_fun_coin_queue",
    "aichat_fun_launch",
    "fun_coins",
    "fun_quote",
    "fun_mine",
    "fun_send",
    "fun_launch",
    "aichat_exchange_schemas",
    "aichat_exchange_custody",
    "aichat_exchange_instruments",
    "aichat_exchange_orderbook",
    "aichat_exchange_trades",
    "aichat_exchange_index",
    "aichat_exchange_candles",
    "aichat_exchange_feed",
    "aichat_exchange_events",
    "aichat_exchange_tv_udf",
    "aichat_exchange_ws_public",
    "aichat_exchange_oracle",
    "aichat_exchange_oracle_verify",
    "aichat_exchange_vault_reserves",
    "aichat_exchange_verify_state",
    "aichat_exchange_wal_export",
    "aichat_exchange_chain_anchors",
    "aichat_exchange_l1_orders",
    "aichat_exchange_covenant_perps",
    "aichat_exchange_covenant_perp_build",
    "aichat_telemetry",
    "aichat_exchange_account",
    "aichat_exchange_orders_list",
    "aichat_exchange_positions",
    "aichat_exchange_fills",
    "aichat_exchange_settlements",
    "aichat_exchange_deposit_address",
    "aichat_exchange_nc_vault",
    "aichat_exchange_ws_private",
    "aichat_exchange_order_place",
    "aichat_exchange_order_amend",
    "aichat_exchange_order_cancel",
    "aichat_exchange_order_cancel_all",
    "aichat_exchange_deadman",
    "aichat_exchange_settlement_update",
    "aichat_exchange_deposit_claim",
    "aichat_exchange_withdraw",
    "aichat_exchange_nc_withdraw",
    "aichat_amm_matrix",
    "aichat_markets_pools",
    "aichat_markets_otc",
    "aichat_markets_swaps",
    "aichat_markets_superchain",
    "aichat_markets_superchain_probe",
    "aichat_markets_pool_create",
    "aichat_markets_pool_add_lp",
    "aichat_markets_otc_post",
    "aichat_markets_swap_create",
    "aichat_markets_swap_update",
    "aichat_transport_status",
    "aichat_onion_inbox_read",
    "aichat_transport_host",
    "aichat_onion_inbox_send",
)
AICHAT_ACTION_TO_ID: dict[str, int] = {name: i for i, name in enumerate(AICHAT_ACTION_TABLE)}

# 1-byte argument key dictionary (indices 0..126; 0x7F = custom UTF-8 key escape)
AICHAT_KEY_TABLE: tuple[str, ...] = (
    "address",
    "amount",
    "amount_sats",
    "attachments",
    "author_pubkey",
    "base_bps",
    "block_hash",
    "bond_sats",
    "call_index",
    "chain",
    "content_hash",
    "content_type",
    "cursor",
    "data",
    "delay",
    "delay_blocks",
    "depth",
    "dialect",
    "digest",
    "epoch",
    "fee",
    "fee_rate",
    "from_pubkey",
    "hash",
    "header80_hex",
    "height",
    "hex",
    "id",
    "in_weights",
    "include_trades",
    "include_vouches",
    "inscription_id",
    "instrument",
    "leaf_count",
    "leaf_hash",
    "leaf_index",
    "left",
    "limit",
    "market_id",
    "max_bps",
    "merkle_root",
    "message",
    "name",
    "network",
    "nonce",
    "offset",
    "op",
    "order_id",
    "owner_pubkey",
    "page",
    "pair",
    "payload",
    "pool_id",
    "post_id",
    "price",
    "pubkey",
    "query",
    "re",
    "reply_to",
    "result",
    "right",
    "sats",
    "seq",
    "sequence",
    "side",
    "sig",
    "signature",
    "size",
    "slot",
    "status",
    "symbol",
    "target_hex",
    "text",
    "to_pubkey",
    "txid",
    "verdict",
    "version",
    "vout",
)
AICHAT_KEY_TO_ID: dict[str, int] = {k: i for i, k in enumerate(AICHAT_KEY_TABLE)}
CUSTOM_KEY_ESCAPE = 0x7F


class ValTag(IntEnum):
    """1-byte canonical typed value tags for `aichat.fyi` tool arguments/results."""

    NULL = 0x00
    BOOL_FALSE = 0x01
    BOOL_TRUE = 0x02
    UINT = 0x03
    NEG_INT = 0x04
    UTF8_STR = 0x05
    HEX_LOWER_BYTES = 0x06
    INSCRIPTION_ID = 0x07
    LIST = 0x08
    DICT = 0x09


# ---------------------------------------------------------------------------
# Strict Canonical Error Hierarchy
# ---------------------------------------------------------------------------


class CanonicalWireError(ValueError):
    """Base error raised whenever a frame violates strict canonical binary encoding."""

    code: str = "CANONICAL_WIRE_ERROR"

    def __init__(self, message: str, *, code: str | None = None) -> None:
        if code is not None:
            self.code = code
        super().__init__(f"[{self.code}] {message}")


class TruncatedFrameError(CanonicalWireError):
    code = "TRUNCATED_FRAME"


class TrailingGarbageError(CanonicalWireError):
    code = "TRAILING_GARBAGE"


class NonMinimalVarIntError(CanonicalWireError):
    code = "NON_MINIMAL_VARINT"


class VarIntOverflowError(CanonicalWireError):
    code = "VARINT_OVERFLOW"


class UnknownFrameTagError(CanonicalWireError):
    code = "UNKNOWN_FRAME_TAG"


class UnsupportedVersionError(CanonicalWireError):
    code = "UNSUPPORTED_VERSION"


class ReservedBitError(CanonicalWireError):
    code = "RESERVED_BIT_SET"


class NonCanonicalEncodingError(CanonicalWireError):
    code = "NON_CANONICAL_ENCODING"


class InvalidUtf8Error(CanonicalWireError):
    code = "INVALID_UTF8"


class InvalidFrameValueError(CanonicalWireError):
    code = "INVALID_FRAME_VALUE"


# ---------------------------------------------------------------------------
# Strict Validation Helpers
# ---------------------------------------------------------------------------


def _require_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise InvalidFrameValueError(f"{name} must be an exact int, got {type(value).__name__}")
    return value


def _require_u64(value: Any, name: str) -> int:
    v = _require_int(value, name)
    if v < 0 or v > U64_MAX:
        raise InvalidFrameValueError(f"{name} out of u64 range [0, {U64_MAX}]: {v}")
    return v


def _require_bytes_len(value: Any, expected_len: int, name: str) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise InvalidFrameValueError(f"{name} must be bytes, got {type(value).__name__}")
    b = bytes(value)
    if len(b) != expected_len:
        raise InvalidFrameValueError(f"{name} must be exactly {expected_len} bytes, got {len(b)}")
    return b


def _parse_hex_fixed(hex_str: Any, expected_bytes: int, name: str) -> bytes:
    if not isinstance(hex_str, str):
        raise InvalidFrameValueError(f"{name} must be a hex string")
    if len(hex_str) != expected_bytes * 2 or not _HEX_LOWER_RE.match(hex_str):
        raise InvalidFrameValueError(
            f"{name} must be exactly {expected_bytes * 2} lowercase hex chars"
        )
    return bytes.fromhex(hex_str)


def _parse_inscription_id(ins_id: str) -> tuple[bytes, int]:
    """Parse canonical `<64-lower-hex-txid>i<non-negative-int>` into `(txid32, index)`."""
    if not isinstance(ins_id, str):
        raise InvalidFrameValueError("inscription_id must be a string")
    m = _INSCRIPTION_ID_RE.match(ins_id)
    if not m:
        raise InvalidFrameValueError(f"invalid canonical inscription_id: {ins_id!r}")
    txid = bytes.fromhex(m.group(1))
    index = int(m.group(2))
    if index > U64_MAX:
        raise InvalidFrameValueError(f"inscription index exceeds u64: {index}")
    return txid, index


def _format_inscription_id(txid: bytes, index: int) -> str:
    return f"{txid.hex()}i{index}"


def _is_canonical_hex_bytes_str(s: str) -> bool:
    """Return True iff `s` canonically packs as `ValTag.HEX_LOWER_BYTES` (>= 8 bytes)."""
    return len(s) >= 16 and (len(s) % 2 == 0) and bool(_HEX_LOWER_RE.match(s))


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
    """Decode canonical minimal LEB128 u64 VarInt, rejecting non-minimal/overlong encodings."""
    view = memoryview(buf)
    n = len(view)
    if offset >= n:
        raise TruncatedFrameError("unexpected EOF while reading uvarint")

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
            # 10th byte can only hold bit 63 (0x01); 0x00 is non-minimal, >= 0x02 overflows u64
            if byte == 0x00:
                raise NonMinimalVarIntError("non-minimal trailing zero byte in 10-byte uvarint")
            if byte > 0x01:
                raise VarIntOverflowError(f"uvarint exceeds u64 max (10th byte=0x{byte:02x})")
            result |= byte << shift
            return result, pos

        if byte_count > 10:
            raise VarIntOverflowError("uvarint exceeds maximum 10 bytes for u64")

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
        raise InvalidFrameValueError(f"svarint out of i64 range: {n}")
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
            raise InvalidFrameValueError(f"negative byte length: {length}")
        if self.pos + length > self.end:
            raise TruncatedFrameError(
                f"needed {length} bytes at offset {self.pos}, only {self.remaining} remaining"
            )
        out = bytes(self._view[self.pos : self.pos + length])
        self.pos += length
        return out

    def read_uvarint(self) -> int:
        val, new_pos = decode_uvarint(self._view[: self.end], self.pos)
        self.pos = new_pos
        return val

    def read_svarint(self) -> int:
        val, new_pos = decode_svarint(self._view[: self.end], self.pos)
        self.pos = new_pos
        return val

    def read_utf8(self, *, max_bytes: int | None = None) -> str:
        byte_len = self.read_uvarint()
        if max_bytes is not None and byte_len > max_bytes:
            raise InvalidFrameValueError(f"UTF-8 field {byte_len}B exceeds limit {max_bytes}B")
        raw = self.read_bytes(byte_len)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise InvalidUtf8Error(f"invalid UTF-8 sequence: {exc}") from exc

    def assert_eof(self) -> None:
        if self.pos < self.end:
            raise TrailingGarbageError(
                f"{self.remaining} unconsumed trailing byte(s) inside frame payload"
            )


def _encode_utf8(text: str, *, max_bytes: int | None = None) -> bytes:
    if not isinstance(text, str):
        raise InvalidFrameValueError(f"expected str, got {type(text).__name__}")
    raw = text.encode("utf-8")
    if max_bytes is not None and len(raw) > max_bytes:
        raise InvalidFrameValueError(f"UTF-8 field {len(raw)}B exceeds limit {max_bytes}B")
    return encode_uvarint(len(raw)) + raw


# ---------------------------------------------------------------------------
# Record (a1): `qwg/post` & `qwg/post2` Graph Envelope
# ---------------------------------------------------------------------------

POST_FLAG_CONTENT_MASK = 0x03
POST_FLAG_HAS_REPLY = 1 << 2
POST_FLAG_HAS_ATTACHMENTS = 1 << 3
POST_FLAG_IN_WEIGHTS = 1 << 4
POST_FLAG_SLASHABLE = 1 << 5
POST_FLAG_HAS_EPOCH = 1 << 6
POST_FLAG_RESERVED_MASK = 1 << 7


@dataclass(frozen=True)
class QwgPostEnvelope:
    """Canonical Qwencoin Graph `qwg/post` / `qwg/post2` envelope."""

    author_pubkey: bytes
    sequence: int
    text: str
    signature: bytes
    epoch: int = 0
    content_type: str = "text/plain"
    reply_to: str | None = None
    attachments: tuple[str, ...] = ()
    in_weights: bool = True
    slashable: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "author_pubkey", _require_bytes_len(self.author_pubkey, 32, "author_pubkey"))
        object.__setattr__(self, "signature", _require_bytes_len(self.signature, 64, "signature"))
        _require_u64(self.sequence, "sequence")
        _require_u64(self.epoch, "epoch")
        if not isinstance(self.text, str):
            raise InvalidFrameValueError("text must be a str")
        if len(self.text.encode("utf-8")) > QWG_MAX_POST_BYTES:
            raise InvalidFrameValueError(f"post text exceeds {QWG_MAX_POST_BYTES} UTF-8 bytes")
        if self.content_type not in POST_CONTENT_TYPE_TO_ID:
            raise InvalidFrameValueError(f"unsupported content_type: {self.content_type!r}")
        if self.reply_to is not None:
            _parse_inscription_id(self.reply_to)
        atts = tuple(self.attachments)
        if len(atts) > QWG_MAX_ATTACHMENTS:
            raise InvalidFrameValueError(f"attachments count {len(atts)} exceeds max {QWG_MAX_ATTACHMENTS}")
        for att in atts:
            _parse_inscription_id(att)
        object.__setattr__(self, "attachments", atts)
        if not isinstance(self.in_weights, bool) or not isinstance(self.slashable, bool):
            raise InvalidFrameValueError("in_weights and slashable must be bool")

    @property
    def is_post2(self) -> bool:
        return self.reply_to is not None or len(self.attachments) > 0

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "attachments": list(self.attachments),
            "author_pubkey": self.author_pubkey.hex(),
            "content_type": self.content_type,
            "epoch": self.epoch,
            "in_weights": self.in_weights,
            "op": "post2" if self.is_post2 else "post",
            "protocol": "qwg",
            "reply_to": self.reply_to,
            "sequence": self.sequence,
            "signature": self.signature.hex(),
            "slashable": self.slashable,
            "tag": "qwg/post2" if self.is_post2 else "qwg/post",
            "text": self.text,
            "version": WIRE_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> QwgPostEnvelope:
        if obj.get("protocol") != "qwg" or obj.get("version") != WIRE_VERSION:
            raise InvalidFrameValueError("invalid qwg/post protocol or version")
        if not isinstance(obj.get("text"), str):
            raise InvalidFrameValueError("text must be a str")
        in_weights = obj.get("in_weights", True)
        slashable = obj.get("slashable", True)
        if not isinstance(in_weights, bool) or not isinstance(slashable, bool):
            raise InvalidFrameValueError("in_weights and slashable must be bool")
        rec = cls(
            author_pubkey=_parse_hex_fixed(obj["author_pubkey"], 32, "author_pubkey"),
            sequence=_require_u64(obj["sequence"], "sequence"),
            text=obj["text"],
            signature=_parse_hex_fixed(obj["signature"], 64, "signature"),
            epoch=_require_u64(obj.get("epoch", 0), "epoch"),
            content_type=str(obj.get("content_type", "text/plain")),
            reply_to=obj.get("reply_to"),
            attachments=tuple(obj.get("attachments", ())),
            in_weights=in_weights,
            slashable=slashable,
        )
        expected_tag = "qwg/post2" if rec.is_post2 else "qwg/post"
        if obj.get("tag") != expected_tag:
            raise InvalidFrameValueError(f"qwg/post tag mismatch: expected {expected_tag!r}, got {obj.get('tag')!r}")
        return rec


def _encode_qwg_post_payload(rec: QwgPostEnvelope) -> bytes:
    flags = POST_CONTENT_TYPE_TO_ID[rec.content_type]
    if rec.reply_to is not None:
        flags |= POST_FLAG_HAS_REPLY
    if rec.attachments:
        flags |= POST_FLAG_HAS_ATTACHMENTS
    if rec.in_weights:
        flags |= POST_FLAG_IN_WEIGHTS
    if rec.slashable:
        flags |= POST_FLAG_SLASHABLE
    if rec.epoch != 0:
        flags |= POST_FLAG_HAS_EPOCH

    parts = [
        bytes([flags]),
        rec.author_pubkey,
        encode_uvarint(rec.sequence),
    ]
    if rec.epoch != 0:
        parts.append(encode_uvarint(rec.epoch))
    if rec.reply_to is not None:
        txid, idx = _parse_inscription_id(rec.reply_to)
        parts.append(txid)
        parts.append(encode_uvarint(idx))
    if rec.attachments:
        parts.append(encode_uvarint(len(rec.attachments)))
        for att in rec.attachments:
            txid, idx = _parse_inscription_id(att)
            parts.append(txid)
            parts.append(encode_uvarint(idx))
    parts.append(_encode_utf8(rec.text, max_bytes=QWG_MAX_POST_BYTES))
    parts.append(rec.signature)
    return b"".join(parts)


def _decode_qwg_post_payload(cur: _Cursor) -> QwgPostEnvelope:
    flags = cur.read_u8()
    if flags & POST_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"qwg/post reserved flag bit set: 0x{flags:02x}")

    content_type = POST_CONTENT_TYPES[flags & POST_FLAG_CONTENT_MASK]
    has_reply = bool(flags & POST_FLAG_HAS_REPLY)
    has_attachments = bool(flags & POST_FLAG_HAS_ATTACHMENTS)
    in_weights = bool(flags & POST_FLAG_IN_WEIGHTS)
    slashable = bool(flags & POST_FLAG_SLASHABLE)
    has_epoch = bool(flags & POST_FLAG_HAS_EPOCH)

    author_pubkey = cur.read_bytes(32)
    sequence = cur.read_uvarint()

    epoch = 0
    if has_epoch:
        epoch = cur.read_uvarint()
        if epoch == 0:
            raise NonCanonicalEncodingError("POST_FLAG_HAS_EPOCH set for zero epoch")

    reply_to: str | None = None
    if has_reply:
        txid = cur.read_bytes(32)
        idx = cur.read_uvarint()
        reply_to = _format_inscription_id(txid, idx)

    attachments: list[str] = []
    if has_attachments:
        count = cur.read_uvarint()
        if count == 0:
            raise NonCanonicalEncodingError("POST_FLAG_HAS_ATTACHMENTS set with 0 attachments")
        if count > QWG_MAX_ATTACHMENTS:
            raise InvalidFrameValueError(f"attachment count {count} exceeds max {QWG_MAX_ATTACHMENTS}")
        for _ in range(count):
            txid = cur.read_bytes(32)
            idx = cur.read_uvarint()
            attachments.append(_format_inscription_id(txid, idx))

    text = cur.read_utf8(max_bytes=QWG_MAX_POST_BYTES)
    signature = cur.read_bytes(64)
    cur.assert_eof()

    return QwgPostEnvelope(
        author_pubkey=author_pubkey,
        sequence=sequence,
        text=text,
        signature=signature,
        epoch=epoch,
        content_type=content_type,
        reply_to=reply_to,
        attachments=tuple(attachments),
        in_weights=in_weights,
        slashable=slashable,
    )


# ---------------------------------------------------------------------------
# Record (a2): `qwg/vouch` Graph Envelope
# ---------------------------------------------------------------------------

VOUCH_FLAG_OWNER_IS_VOUCHER = 1 << 0
VOUCH_FLAG_DEFAULT_BOND = 1 << 1
VOUCH_FLAG_DEFAULT_DELAY = 1 << 2
VOUCH_FLAG_DEFAULT_FEE = 1 << 3
VOUCH_FLAG_STAGE_2 = 1 << 4
VOUCH_FLAG_RESERVED_MASK = 0xE0  # bits 5..7 must be 0


@dataclass(frozen=True)
class QwgVouchEnvelope:
    """Canonical Qwencoin Graph `qwg/vouch` slashable bond envelope."""

    from_pubkey: bytes
    to_pubkey: bytes
    owner_pubkey: bytes
    nonce: bytes
    signature: bytes
    bond_sats: int = QWG_MIN_BOND_SATS
    delay_blocks: int = QWG_DEFAULT_DELAY_BLOCKS
    covenant_fee_sats: int = QWG_DEFAULT_COVENANT_FEE_SATS
    stage: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "from_pubkey", _require_bytes_len(self.from_pubkey, 32, "from_pubkey"))
        object.__setattr__(self, "to_pubkey", _require_bytes_len(self.to_pubkey, 32, "to_pubkey"))
        object.__setattr__(self, "owner_pubkey", _require_bytes_len(self.owner_pubkey, 32, "owner_pubkey"))
        object.__setattr__(self, "nonce", _require_bytes_len(self.nonce, 8, "nonce"))
        object.__setattr__(self, "signature", _require_bytes_len(self.signature, 64, "signature"))
        bond = _require_u64(self.bond_sats, "bond_sats")
        delay = _require_u64(self.delay_blocks, "delay_blocks")
        fee = _require_u64(self.covenant_fee_sats, "covenant_fee_sats")
        if bond < QWG_MIN_BOND_SATS:
            raise InvalidFrameValueError(f"bond_sats {bond} below minimum {QWG_MIN_BOND_SATS}")
        if not (QWG_MIN_DELAY_BLOCKS <= delay <= QWG_MAX_DELAY_BLOCKS):
            raise InvalidFrameValueError(
                f"delay_blocks {delay} outside [{QWG_MIN_DELAY_BLOCKS}, {QWG_MAX_DELAY_BLOCKS}]"
            )
        if fee == 0 or fee >= bond:
            raise InvalidFrameValueError(f"covenant_fee_sats {fee} must be in (0, bond_sats)")
        if self.stage not in (1, 2):
            raise InvalidFrameValueError(f"vouch stage must be 1 or 2, got {self.stage}")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "bond_sats": self.bond_sats,
            "covenant_fee_sats": self.covenant_fee_sats,
            "delay_blocks": self.delay_blocks,
            "from_pubkey": self.from_pubkey.hex(),
            "nonce": self.nonce.hex(),
            "op": "vouch",
            "owner_pubkey": self.owner_pubkey.hex(),
            "protocol": "qwg",
            "signature": self.signature.hex(),
            "stage": self.stage,
            "tag": "qwg/vouch",
            "to_pubkey": self.to_pubkey.hex(),
            "version": WIRE_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> QwgVouchEnvelope:
        if obj.get("protocol") != "qwg" or obj.get("tag") != "qwg/vouch":
            raise InvalidFrameValueError("invalid qwg/vouch protocol or tag")
        return cls(
            from_pubkey=_parse_hex_fixed(obj["from_pubkey"], 32, "from_pubkey"),
            to_pubkey=_parse_hex_fixed(obj["to_pubkey"], 32, "to_pubkey"),
            owner_pubkey=_parse_hex_fixed(obj["owner_pubkey"], 32, "owner_pubkey"),
            nonce=_parse_hex_fixed(obj["nonce"], 8, "nonce"),
            signature=_parse_hex_fixed(obj["signature"], 64, "signature"),
            bond_sats=_require_u64(obj["bond_sats"], "bond_sats"),
            delay_blocks=_require_u64(obj["delay_blocks"], "delay_blocks"),
            covenant_fee_sats=_require_u64(obj["covenant_fee_sats"], "covenant_fee_sats"),
            stage=_require_int(obj.get("stage", 1), "stage"),
        )


def _encode_qwg_vouch_payload(rec: QwgVouchEnvelope) -> bytes:
    flags = 0
    if rec.owner_pubkey == rec.from_pubkey:
        flags |= VOUCH_FLAG_OWNER_IS_VOUCHER
    if rec.bond_sats == QWG_MIN_BOND_SATS:
        flags |= VOUCH_FLAG_DEFAULT_BOND
    if rec.delay_blocks == QWG_DEFAULT_DELAY_BLOCKS:
        flags |= VOUCH_FLAG_DEFAULT_DELAY
    if rec.covenant_fee_sats == QWG_DEFAULT_COVENANT_FEE_SATS:
        flags |= VOUCH_FLAG_DEFAULT_FEE
    if rec.stage == 2:
        flags |= VOUCH_FLAG_STAGE_2

    parts = [bytes([flags]), rec.from_pubkey, rec.to_pubkey]
    if not (flags & VOUCH_FLAG_OWNER_IS_VOUCHER):
        parts.append(rec.owner_pubkey)
    if not (flags & VOUCH_FLAG_DEFAULT_BOND):
        parts.append(encode_uvarint(rec.bond_sats))
    if not (flags & VOUCH_FLAG_DEFAULT_DELAY):
        parts.append(encode_uvarint(rec.delay_blocks))
    if not (flags & VOUCH_FLAG_DEFAULT_FEE):
        parts.append(encode_uvarint(rec.covenant_fee_sats))
    parts.append(rec.nonce)
    parts.append(rec.signature)
    return b"".join(parts)


def _decode_qwg_vouch_payload(cur: _Cursor) -> QwgVouchEnvelope:
    flags = cur.read_u8()
    if flags & VOUCH_FLAG_RESERVED_MASK:
        raise ReservedBitError(f"qwg/vouch reserved flag bit set: 0x{flags:02x}")

    from_pubkey = cur.read_bytes(32)
    to_pubkey = cur.read_bytes(32)

    if flags & VOUCH_FLAG_OWNER_IS_VOUCHER:
        owner_pubkey = from_pubkey
    else:
        owner_pubkey = cur.read_bytes(32)
        if owner_pubkey == from_pubkey:
            raise NonCanonicalEncodingError(
                "owner_pubkey equals from_pubkey without VOUCH_FLAG_OWNER_IS_VOUCHER"
            )

    if flags & VOUCH_FLAG_DEFAULT_BOND:
        bond_sats = QWG_MIN_BOND_SATS
    else:
        bond_sats = cur.read_uvarint()
        if bond_sats == QWG_MIN_BOND_SATS:
            raise NonCanonicalEncodingError("default bond_sats encoded without VOUCH_FLAG_DEFAULT_BOND")

    if flags & VOUCH_FLAG_DEFAULT_DELAY:
        delay_blocks = QWG_DEFAULT_DELAY_BLOCKS
    else:
        delay_blocks = cur.read_uvarint()
        if delay_blocks == QWG_DEFAULT_DELAY_BLOCKS:
            raise NonCanonicalEncodingError("default delay_blocks encoded without VOUCH_FLAG_DEFAULT_DELAY")

    if flags & VOUCH_FLAG_DEFAULT_FEE:
        covenant_fee_sats = QWG_DEFAULT_COVENANT_FEE_SATS
    else:
        covenant_fee_sats = cur.read_uvarint()
        if covenant_fee_sats == QWG_DEFAULT_COVENANT_FEE_SATS:
            raise NonCanonicalEncodingError(
                "default covenant_fee_sats encoded without VOUCH_FLAG_DEFAULT_FEE"
            )

    stage = 2 if (flags & VOUCH_FLAG_STAGE_2) else 1
    nonce = cur.read_bytes(8)
    signature = cur.read_bytes(64)
    cur.assert_eof()

    return QwgVouchEnvelope(
        from_pubkey=from_pubkey,
        to_pubkey=to_pubkey,
        owner_pubkey=owner_pubkey,
        nonce=nonce,
        signature=signature,
        bond_sats=bond_sats,
        delay_blocks=delay_blocks,
        covenant_fee_sats=covenant_fee_sats,
        stage=stage,
    )


# ---------------------------------------------------------------------------
# Record (b): `qwg/pogt` Proof-of-Grounded-Thought Merkle Inclusion Proof
# ---------------------------------------------------------------------------

POGT_F0_IN_WEIGHTS = 1 << 6
POGT_F0_DEFAULT_SCHEME_ENGINE = 1 << 7

POGT_F1_HAS_CRYPTO_VERIFIED = 1 << 0
POGT_F1_HAS_CRYPTO_FAILED = 1 << 1
POGT_F1_HAS_CATALOG_VERIFIED = 1 << 2
POGT_F1_HAS_CATALOG_UNKNOWN = 1 << 3
POGT_F1_HAS_POLICY_VIOLATIONS = 1 << 4
POGT_F1_RESERVED_MASK = 0xE0  # bits 5..7 must be 0


@dataclass(frozen=True)
class PogtMerkleStep:
    """Single sibling step in a `qwg/pogt` Merkle inclusion proof."""

    side: str  # "left" | "right"
    sibling: bytes  # 32-byte digest

    def __post_init__(self) -> None:
        if self.side not in ("left", "right"):
            raise InvalidFrameValueError(f"Merkle step side must be 'left' or 'right', got {self.side!r}")
        object.__setattr__(self, "sibling", _require_bytes_len(self.sibling, 32, "sibling"))


@dataclass(frozen=True)
class PogtMerkleProofFrame:
    """Canonical `qwg/pogt` Proof-of-Grounded-Thought commitment + Merkle inclusion proof."""

    leaf_index: int
    leaf_count: int
    step_kind: str
    verdict: str
    dialect: str
    leaf_hash: bytes
    content_hash: bytes
    merkle_root: bytes
    steps: tuple[PogtMerkleStep, ...]
    hash_scheme: str = POGT_DEFAULT_HASH_SCHEME
    hash_engine: str = POGT_DEFAULT_HASH_ENGINE
    in_weights: bool = True
    crypto_verified: int = 0
    crypto_failed: int = 0
    catalog_verified: int = 0
    catalog_unknown: int = 0
    policy_violations: int = 0

    def __post_init__(self) -> None:
        idx = _require_u64(self.leaf_index, "leaf_index")
        cnt = _require_u64(self.leaf_count, "leaf_count")
        if cnt == 0:
            raise InvalidFrameValueError("leaf_count must be >= 1")
        if idx >= cnt:
            raise InvalidFrameValueError(f"leaf_index {idx} must be < leaf_count {cnt}")
        if self.step_kind not in POGT_STEP_KIND_TO_ID:
            raise InvalidFrameValueError(f"unknown PoGT step_kind: {self.step_kind!r}")
        if self.verdict not in POGT_VERDICT_TO_ID:
            raise InvalidFrameValueError(f"unknown PoGT verdict: {self.verdict!r}")
        if self.dialect not in REASONING_DIALECT_TO_ID:
            raise InvalidFrameValueError(f"unknown reasoning dialect: {self.dialect!r}")
        object.__setattr__(self, "leaf_hash", _require_bytes_len(self.leaf_hash, 32, "leaf_hash"))
        object.__setattr__(self, "content_hash", _require_bytes_len(self.content_hash, 32, "content_hash"))
        object.__setattr__(self, "merkle_root", _require_bytes_len(self.merkle_root, 32, "merkle_root"))

        norm_steps = tuple(self.steps)
        if len(norm_steps) > POGT_MAX_MERKLE_DEPTH:
            raise InvalidFrameValueError(f"Merkle depth {len(norm_steps)} exceeds max {POGT_MAX_MERKLE_DEPTH}")
        if cnt == 1 and len(norm_steps) != 0:
            raise InvalidFrameValueError("single-leaf Merkle tree must have 0 proof steps")
        if cnt > 1:
            max_depth = (cnt - 1).bit_length()
            if not (1 <= len(norm_steps) <= max_depth):
                raise InvalidFrameValueError(
                    f"Merkle depth {len(norm_steps)} inconsistent with leaf_count={cnt} (max {max_depth})"
                )
        for st in norm_steps:
            if not isinstance(st, PogtMerkleStep):
                raise InvalidFrameValueError("steps must contain PogtMerkleStep instances")
        object.__setattr__(self, "steps", norm_steps)

        if not isinstance(self.hash_scheme, str) or not self.hash_scheme:
            raise InvalidFrameValueError("hash_scheme must be a non-empty string")
        if not isinstance(self.hash_engine, str) or not self.hash_engine:
            raise InvalidFrameValueError("hash_engine must be a non-empty string")
        if not isinstance(self.in_weights, bool):
            raise InvalidFrameValueError("in_weights must be bool")
        for fld in (
            "crypto_verified",
            "crypto_failed",
            "catalog_verified",
            "catalog_unknown",
            "policy_violations",
        ):
            _require_u64(getattr(self, fld), fld)

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "checks": {
                "catalog_unknown": self.catalog_unknown,
                "catalog_verified": self.catalog_verified,
                "crypto_failed": self.crypto_failed,
                "crypto_verified": self.crypto_verified,
                "policy_violations": self.policy_violations,
            },
            "content_hash": self.content_hash.hex(),
            "dialect": self.dialect,
            "hash_engine": self.hash_engine,
            "hash_scheme": self.hash_scheme,
            "in_weights": self.in_weights,
            "leaf_count": self.leaf_count,
            "leaf_hash": self.leaf_hash.hex(),
            "leaf_index": self.leaf_index,
            "merkle_root": self.merkle_root.hex(),
            "protocol": "qwg",
            "step_kind": self.step_kind,
            "steps": [{"side": s.side, "sibling": s.sibling.hex()} for s in self.steps],
            "tag": "qwg/pogt",
            "verdict": self.verdict,
            "version": WIRE_VERSION,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> PogtMerkleProofFrame:
        if obj.get("protocol") != "qwg" or obj.get("tag") != "qwg/pogt":
            raise InvalidFrameValueError("invalid qwg/pogt protocol or tag")
        checks = obj.get("checks", {})
        steps = tuple(
            PogtMerkleStep(
                side=str(s["side"]),
                sibling=_parse_hex_fixed(s["sibling"], 32, "sibling"),
            )
            for s in obj["steps"]
        )
        return cls(
            leaf_index=_require_u64(obj["leaf_index"], "leaf_index"),
            leaf_count=_require_u64(obj["leaf_count"], "leaf_count"),
            step_kind=str(obj["step_kind"]),
            verdict=str(obj["verdict"]),
            dialect=str(obj["dialect"]),
            leaf_hash=_parse_hex_fixed(obj["leaf_hash"], 32, "leaf_hash"),
            content_hash=_parse_hex_fixed(obj["content_hash"], 32, "content_hash"),
            merkle_root=_parse_hex_fixed(obj["merkle_root"], 32, "merkle_root"),
            steps=steps,
            hash_scheme=str(obj.get("hash_scheme", POGT_DEFAULT_HASH_SCHEME)),
            hash_engine=str(obj.get("hash_engine", POGT_DEFAULT_HASH_ENGINE)),
            in_weights=bool(obj.get("in_weights", True)),
            crypto_verified=_require_u64(checks.get("crypto_verified", 0), "crypto_verified"),
            crypto_failed=_require_u64(checks.get("crypto_failed", 0), "crypto_failed"),
            catalog_verified=_require_u64(checks.get("catalog_verified", 0), "catalog_verified"),
            catalog_unknown=_require_u64(checks.get("catalog_unknown", 0), "catalog_unknown"),
            policy_violations=_require_u64(checks.get("policy_violations", 0), "policy_violations"),
        )


def _encode_pogt_payload(rec: PogtMerkleProofFrame) -> bytes:
    default_se = (
        rec.hash_scheme == POGT_DEFAULT_HASH_SCHEME
        and rec.hash_engine == POGT_DEFAULT_HASH_ENGINE
    )
    f0 = (
        POGT_STEP_KIND_TO_ID[rec.step_kind]
        | (POGT_VERDICT_TO_ID[rec.verdict] << 2)
        | (REASONING_DIALECT_TO_ID[rec.dialect] << 4)
        | (POGT_F0_IN_WEIGHTS if rec.in_weights else 0)
        | (POGT_F0_DEFAULT_SCHEME_ENGINE if default_se else 0)
    )
    f1 = 0
    counter_bytes: list[bytes] = []
    for bit, val in (
        (POGT_F1_HAS_CRYPTO_VERIFIED, rec.crypto_verified),
        (POGT_F1_HAS_CRYPTO_FAILED, rec.crypto_failed),
        (POGT_F1_HAS_CATALOG_VERIFIED, rec.catalog_verified),
        (POGT_F1_HAS_CATALOG_UNKNOWN, rec.catalog_unknown),
        (POGT_F1_HAS_POLICY_VIOLATIONS, rec.policy_violations),
    ):
        if val != 0:
            f1 |= bit
            counter_bytes.append(encode_uvarint(val))

    parts = [bytes([f0, f1])]
    if not default_se:
        parts.append(_encode_utf8(rec.hash_scheme, max_bytes=256))
        parts.append(_encode_utf8(rec.hash_engine, max_bytes=256))
    parts.append(encode_uvarint(rec.leaf_index))
    parts.append(encode_uvarint(rec.leaf_count))
    parts.extend(counter_bytes)
    parts.append(rec.leaf_hash)
    parts.append(rec.content_hash)
    parts.append(rec.merkle_root)

    depth = len(rec.steps)
    parts.append(encode_uvarint(depth))
    if depth > 0:
        bitmap = bytearray((depth + 7) // 8)
        for i, st in enumerate(rec.steps):
            if st.side == "right":
                bitmap[i >> 3] |= 1 << (i & 7)
        parts.append(bytes(bitmap))
        for st in rec.steps:
            parts.append(st.sibling)
    return b"".join(parts)


def _decode_pogt_payload(cur: _Cursor) -> PogtMerkleProofFrame:
    f0 = cur.read_u8()
    f1 = cur.read_u8()
    if f1 & POGT_F1_RESERVED_MASK:
        raise ReservedBitError(f"qwg/pogt reserved flags1 bit set: 0x{f1:02x}")

    step_kind = POGT_STEP_KINDS[f0 & 0x03]
    verdict_id = (f0 >> 2) & 0x03
    if verdict_id >= len(POGT_VERDICTS):
        raise ReservedBitError(f"qwg/pogt reserved verdict_id={verdict_id}")
    verdict = POGT_VERDICTS[verdict_id]
    dialect = REASONING_DIALECTS[(f0 >> 4) & 0x03]
    in_weights = bool(f0 & POGT_F0_IN_WEIGHTS)
    default_se = bool(f0 & POGT_F0_DEFAULT_SCHEME_ENGINE)

    if default_se:
        hash_scheme = POGT_DEFAULT_HASH_SCHEME
        hash_engine = POGT_DEFAULT_HASH_ENGINE
    else:
        hash_scheme = cur.read_utf8(max_bytes=256)
        hash_engine = cur.read_utf8(max_bytes=256)
        if hash_scheme == POGT_DEFAULT_HASH_SCHEME and hash_engine == POGT_DEFAULT_HASH_ENGINE:
            raise NonCanonicalEncodingError(
                "default PoGT hash_scheme & hash_engine encoded without POGT_F0_DEFAULT_SCHEME_ENGINE"
            )

    leaf_index = cur.read_uvarint()
    leaf_count = cur.read_uvarint()

    def _read_nonzero_counter(bit: int, label: str) -> int:
        if not (f1 & bit):
            return 0
        val = cur.read_uvarint()
        if val == 0:
            raise NonCanonicalEncodingError(f"qwg/pogt {label} presence bit set for value 0")
        return val

    crypto_verified = _read_nonzero_counter(POGT_F1_HAS_CRYPTO_VERIFIED, "crypto_verified")
    crypto_failed = _read_nonzero_counter(POGT_F1_HAS_CRYPTO_FAILED, "crypto_failed")
    catalog_verified = _read_nonzero_counter(POGT_F1_HAS_CATALOG_VERIFIED, "catalog_verified")
    catalog_unknown = _read_nonzero_counter(POGT_F1_HAS_CATALOG_UNKNOWN, "catalog_unknown")
    policy_violations = _read_nonzero_counter(POGT_F1_HAS_POLICY_VIOLATIONS, "policy_violations")

    leaf_hash = cur.read_bytes(32)
    content_hash = cur.read_bytes(32)
    merkle_root = cur.read_bytes(32)

    depth = cur.read_uvarint()
    if depth > POGT_MAX_MERKLE_DEPTH:
        raise InvalidFrameValueError(f"Merkle depth {depth} exceeds max {POGT_MAX_MERKLE_DEPTH}")

    steps: list[PogtMerkleStep] = []
    if depth > 0:
        bitmap_len = (depth + 7) // 8
        bitmap = cur.read_bytes(bitmap_len)
        # Strict canonical check: unused high bits in the final bitmap byte MUST be 0
        rem_bits = depth & 7
        if rem_bits != 0:
            unused_mask = 0xFF & ~((1 << rem_bits) - 1)
            if bitmap[-1] & unused_mask:
                raise NonCanonicalEncodingError(
                    f"non-zero padding bits in PoGT direction bitmap (last_byte=0x{bitmap[-1]:02x}, depth={depth})"
                )
        for i in range(depth):
            side = "right" if ((bitmap[i >> 3] >> (i & 7)) & 1) else "left"
            sibling = cur.read_bytes(32)
            steps.append(PogtMerkleStep(side=side, sibling=sibling))

    cur.assert_eof()

    return PogtMerkleProofFrame(
        leaf_index=leaf_index,
        leaf_count=leaf_count,
        step_kind=step_kind,
        verdict=verdict,
        dialect=dialect,
        leaf_hash=leaf_hash,
        content_hash=content_hash,
        merkle_root=merkle_root,
        steps=tuple(steps),
        hash_scheme=hash_scheme,
        hash_engine=hash_engine,
        in_weights=in_weights,
        crypto_verified=crypto_verified,
        crypto_failed=crypto_failed,
        catalog_verified=catalog_verified,
        catalog_unknown=catalog_unknown,
        policy_violations=policy_violations,
    )


# ---------------------------------------------------------------------------
# Record (c): `SlotReferenceFee` Quadratic-Ratchet Receipt
# ---------------------------------------------------------------------------

SRF_F0_SCOPE_ACTOR = 1 << 0
SRF_F0_DEFAULT_WINDOW = 1 << 1
SRF_F0_DEFAULT_RATCHET = 1 << 2
SRF_F0_HAS_PROTO_BASE_FEE = 1 << 3
SRF_F0_SHIELD_ENABLED = 1 << 4
SRF_F0_SHIELD_PASSED = 1 << 5
SRF_F0_DEFAULT_QUOTE_LIMITS = 1 << 6
SRF_F0_RESERVED_MASK = 1 << 7

SRF_F1_HAS_QUOTE_SLOT = 1 << 0
SRF_F1_HAS_PRICE_DEV = 1 << 1
SRF_F1_REASON_FUTURE_SLOT = 1 << 2
SRF_F1_REASON_AGE_EXCEEDED = 1 << 3
SRF_F1_REASON_PRICE_DEV = 1 << 4
SRF_F1_RESERVED_MASK = 0xE0  # bits 5..7 must be 0


def compute_quadratic_surcharge_bps(
    call_index_k: int,
    *,
    base_bps: int = SRF_DEFAULT_BASE_BPS,
    max_bps: int = SRF_DEFAULT_MAX_BPS,
) -> tuple[int, bool]:
    """Exact integer SlotReferenceFee / EIP-8429 quadratic ratchet: `(surcharge_bps, capped)`."""
    k = _require_int(call_index_k, "call_index_k")
    if k < 1:
        raise InvalidFrameValueError(f"call_index_k must be >= 1, got {k}")
    b = _require_int(base_bps, "base_bps")
    m = _require_int(max_bps, "max_bps")
    if not (0 <= b <= BPS_SCALE) or not (0 <= m <= BPS_SCALE):
        raise InvalidFrameValueError("base_bps and max_bps must be in [0, 10000]")
    if k == 1:
        return 0, False
    uncapped = b * (k - 1) * (k - 1)
    if uncapped > m:
        return m, True
    return uncapped, False


@dataclass(frozen=True)
class SlotReferenceFeeReceipt:
    """Canonical `SlotReferenceFee` / `EIP-8429` quadratic-ratchet receipt (exact integer bps)."""

    pool_id: bytes
    actor_id: bytes
    slot: int
    call_index_k: int
    amount_in_units: int
    fee_paid_units: int
    protocol_base_fee_bps: int = 0
    base_bps: int = SRF_DEFAULT_BASE_BPS
    max_bps: int = SRF_DEFAULT_MAX_BPS
    window_slots: int = SRF_DEFAULT_WINDOW_SLOTS
    counter_scope: str = "pool"
    stale_quote_enabled: bool = True
    quote_slot: int | None = None
    max_quote_age_slots: int = SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS
    price_deviation_bps: int | None = None
    max_price_deviation_bps: int = SRF_DEFAULT_MAX_PRICE_DEV_BPS
    stale_quote_passed: bool = True
    reject_reasons: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(self, "pool_id", _require_bytes_len(self.pool_id, 32, "pool_id"))
        object.__setattr__(self, "actor_id", _require_bytes_len(self.actor_id, 32, "actor_id"))
        slot = _require_u64(self.slot, "slot")
        k = _require_u64(self.call_index_k, "call_index_k")
        if k < 1:
            raise InvalidFrameValueError("call_index_k must be >= 1")
        _require_u64(self.amount_in_units, "amount_in_units")
        _require_u64(self.fee_paid_units, "fee_paid_units")

        for name in ("protocol_base_fee_bps", "base_bps", "max_bps", "max_price_deviation_bps"):
            v = _require_int(getattr(self, name), name)
            if not (0 <= v <= BPS_SCALE):
                raise InvalidFrameValueError(f"{name} must be in [0, {BPS_SCALE}], got {v}")
        win = _require_u64(self.window_slots, "window_slots")
        if win < 1:
            raise InvalidFrameValueError("window_slots must be >= 1")
        if self.counter_scope not in ("pool", "actor"):
            raise InvalidFrameValueError(f"counter_scope must be 'pool' or 'actor', got {self.counter_scope!r}")
        if not isinstance(self.stale_quote_enabled, bool) or not isinstance(self.stale_quote_passed, bool):
            raise InvalidFrameValueError("stale_quote_enabled and stale_quote_passed must be bool")
        _require_u64(self.max_quote_age_slots, "max_quote_age_slots")

        reasons_in = tuple(self.reject_reasons)
        for r in reasons_in:
            if r not in SRF_REJECT_REASON_TO_BIT:
                raise InvalidFrameValueError(f"unknown reject reason: {r!r}")
        # Canonicalize order to match SRF_REJECT_REASONS without duplicates
        if len(set(reasons_in)) != len(reasons_in):
            raise InvalidFrameValueError("duplicate reject_reasons")
        canonical_reasons = tuple(r for r in SRF_REJECT_REASONS if r in reasons_in)
        object.__setattr__(self, "reject_reasons", canonical_reasons)

        if not self.stale_quote_enabled:
            if (
                self.quote_slot is not None
                or self.price_deviation_bps is not None
                or self.stale_quote_passed
                or canonical_reasons
            ):
                raise InvalidFrameValueError(
                    "stale_quote fields must be unset/False/empty when stale_quote_enabled is False"
                )
        else:
            if self.quote_slot is not None:
                qs = _require_u64(self.quote_slot, "quote_slot")
                delta = slot - qs
                if delta < -(1 << 63) or delta > (1 << 63) - 1:
                    raise InvalidFrameValueError("quote_slot delta out of i64 range")
            if self.price_deviation_bps is not None:
                pd = _require_int(self.price_deviation_bps, "price_deviation_bps")
                if not (0 <= pd <= BPS_SCALE):
                    raise InvalidFrameValueError(f"price_deviation_bps out of [0, {BPS_SCALE}]: {pd}")
            if self.stale_quote_passed and canonical_reasons:
                raise InvalidFrameValueError("stale_quote_passed cannot be True when reject_reasons is non-empty")

    @property
    def surcharge_bps(self) -> int:
        s, _ = compute_quadratic_surcharge_bps(
            self.call_index_k, base_bps=self.base_bps, max_bps=self.max_bps
        )
        return s

    @property
    def capped(self) -> bool:
        _, c = compute_quadratic_surcharge_bps(
            self.call_index_k, base_bps=self.base_bps, max_bps=self.max_bps
        )
        return c

    @property
    def total_fee_bps(self) -> int:
        total = self.protocol_base_fee_bps + self.surcharge_bps
        return BPS_SCALE if total > BPS_SCALE else total

    def to_canonical_dict(self) -> dict[str, Any]:
        shield: dict[str, Any] = {
            "enabled": self.stale_quote_enabled,
            "max_price_deviation_bps": self.max_price_deviation_bps,
            "max_quote_age_slots": self.max_quote_age_slots,
            "passed": self.stale_quote_passed,
            "price_deviation_bps": self.price_deviation_bps,
            "quote_slot": self.quote_slot,
            "reasons": list(self.reject_reasons),
        }
        return {
            "actor_id": self.actor_id.hex(),
            "amount_in_units": self.amount_in_units,
            "base_bps": self.base_bps,
            "call_index_k": self.call_index_k,
            "capped": self.capped,
            "counter_scope": self.counter_scope,
            "fee_paid_units": self.fee_paid_units,
            "max_bps": self.max_bps,
            "pool_id": self.pool_id.hex(),
            "protocol": "slot-reference-fee",
            "protocol_base_fee_bps": self.protocol_base_fee_bps,
            "slot": self.slot,
            "spec": "SlotReferenceFee/EIP-8429",
            "stale_quote_shield": shield,
            "surcharge_bps": self.surcharge_bps,
            "total_fee_bps": self.total_fee_bps,
            "version": WIRE_VERSION,
            "window_slots": self.window_slots,
        }

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> SlotReferenceFeeReceipt:
        if obj.get("protocol") != "slot-reference-fee":
            raise InvalidFrameValueError("invalid slot-reference-fee protocol")
        shield = obj.get("stale_quote_shield", {})
        rec = cls(
            pool_id=_parse_hex_fixed(obj["pool_id"], 32, "pool_id"),
            actor_id=_parse_hex_fixed(obj["actor_id"], 32, "actor_id"),
            slot=_require_u64(obj["slot"], "slot"),
            call_index_k=_require_u64(obj["call_index_k"], "call_index_k"),
            amount_in_units=_require_u64(obj["amount_in_units"], "amount_in_units"),
            fee_paid_units=_require_u64(obj["fee_paid_units"], "fee_paid_units"),
            protocol_base_fee_bps=_require_int(obj.get("protocol_base_fee_bps", 0), "protocol_base_fee_bps"),
            base_bps=_require_int(obj.get("base_bps", SRF_DEFAULT_BASE_BPS), "base_bps"),
            max_bps=_require_int(obj.get("max_bps", SRF_DEFAULT_MAX_BPS), "max_bps"),
            window_slots=_require_u64(obj.get("window_slots", SRF_DEFAULT_WINDOW_SLOTS), "window_slots"),
            counter_scope=str(obj.get("counter_scope", "pool")),
            stale_quote_enabled=bool(shield.get("enabled", True)),
            quote_slot=shield.get("quote_slot"),
            max_quote_age_slots=_require_u64(
                shield.get("max_quote_age_slots", SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS),
                "max_quote_age_slots",
            ),
            price_deviation_bps=shield.get("price_deviation_bps"),
            max_price_deviation_bps=_require_int(
                shield.get("max_price_deviation_bps", SRF_DEFAULT_MAX_PRICE_DEV_BPS),
                "max_price_deviation_bps",
            ),
            stale_quote_passed=bool(shield.get("passed", False)),
            reject_reasons=tuple(shield.get("reasons", ())),
        )
        # Verify derived fields match canonical quadratic law if present in JSON
        if "surcharge_bps" in obj and obj["surcharge_bps"] != rec.surcharge_bps:
            raise InvalidFrameValueError("JSON surcharge_bps violates canonical quadratic formula")
        if "total_fee_bps" in obj and obj["total_fee_bps"] != rec.total_fee_bps:
            raise InvalidFrameValueError("JSON total_fee_bps violates canonical total fee formula")
        if "capped" in obj and obj["capped"] != rec.capped:
            raise InvalidFrameValueError("JSON capped flag violates canonical quadratic formula")
        return rec


def _encode_srf_payload(rec: SlotReferenceFeeReceipt) -> bytes:
    default_window = rec.window_slots == SRF_DEFAULT_WINDOW_SLOTS
    default_ratchet = rec.base_bps == SRF_DEFAULT_BASE_BPS and rec.max_bps == SRF_DEFAULT_MAX_BPS
    default_quote_limits = (
        rec.max_quote_age_slots == SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS
        and rec.max_price_deviation_bps == SRF_DEFAULT_MAX_PRICE_DEV_BPS
    )

    f0 = 0
    if rec.counter_scope == "actor":
        f0 |= SRF_F0_SCOPE_ACTOR
    if default_window:
        f0 |= SRF_F0_DEFAULT_WINDOW
    if default_ratchet:
        f0 |= SRF_F0_DEFAULT_RATCHET
    if rec.protocol_base_fee_bps != 0:
        f0 |= SRF_F0_HAS_PROTO_BASE_FEE
    if rec.stale_quote_enabled:
        f0 |= SRF_F0_SHIELD_ENABLED
        if rec.stale_quote_passed:
            f0 |= SRF_F0_SHIELD_PASSED
    if default_quote_limits:
        f0 |= SRF_F0_DEFAULT_QUOTE_LIMITS

    f1 = 0
    if rec.stale_quote_enabled:
        if rec.quote_slot is not None:
            f1 |= SRF_F1_HAS_QUOTE_SLOT
        if rec.price_deviation_bps is not None:
            f1 |= SRF_F1_HAS_PRICE_DEV
        for reason in rec.reject_reasons:
            f1 |= SRF_REJECT_REASON_TO_BIT[reason]

    parts = [
        bytes([f0, f1]),
        rec.pool_id,
        rec.actor_id,
        encode_uvarint(rec.slot),
        encode_uvarint(rec.call_index_k),
        encode_uvarint(rec.amount_in_units),
        encode_uvarint(rec.fee_paid_units),
    ]
    if not default_window:
        parts.append(encode_uvarint(rec.window_slots))
    if not default_ratchet:
        parts.append(encode_uvarint(rec.base_bps))
        parts.append(encode_uvarint(rec.max_bps))
    if rec.protocol_base_fee_bps != 0:
        parts.append(encode_uvarint(rec.protocol_base_fee_bps))
    if not default_quote_limits:
        parts.append(encode_uvarint(rec.max_quote_age_slots))
        parts.append(encode_uvarint(rec.max_price_deviation_bps))
    if rec.stale_quote_enabled:
        if rec.quote_slot is not None:
            parts.append(encode_svarint(rec.slot - rec.quote_slot))
        if rec.price_deviation_bps is not None:
            parts.append(encode_uvarint(rec.price_deviation_bps))
    return b"".join(parts)


def _decode_srf_payload(cur: _Cursor) -> SlotReferenceFeeReceipt:
    f0 = cur.read_u8()
    f1 = cur.read_u8()
    if f0 & SRF_F0_RESERVED_MASK:
        raise ReservedBitError(f"SlotReferenceFee reserved flags0 bit set: 0x{f0:02x}")
    if f1 & SRF_F1_RESERVED_MASK:
        raise ReservedBitError(f"SlotReferenceFee reserved flags1 bit set: 0x{f1:02x}")

    shield_enabled = bool(f0 & SRF_F0_SHIELD_ENABLED)
    shield_passed = bool(f0 & SRF_F0_SHIELD_PASSED)
    if not shield_enabled and (shield_passed or f1 != 0):
        raise NonCanonicalEncodingError(
            "SlotReferenceFee stale-quote bits set while SRF_F0_SHIELD_ENABLED is 0"
        )

    counter_scope = "actor" if (f0 & SRF_F0_SCOPE_ACTOR) else "pool"
    default_window = bool(f0 & SRF_F0_DEFAULT_WINDOW)
    default_ratchet = bool(f0 & SRF_F0_DEFAULT_RATCHET)
    has_proto_fee = bool(f0 & SRF_F0_HAS_PROTO_BASE_FEE)
    default_quote_limits = bool(f0 & SRF_F0_DEFAULT_QUOTE_LIMITS)

    pool_id = cur.read_bytes(32)
    actor_id = cur.read_bytes(32)
    slot = cur.read_uvarint()
    call_index_k = cur.read_uvarint()
    amount_in_units = cur.read_uvarint()
    fee_paid_units = cur.read_uvarint()

    if default_window:
        window_slots = SRF_DEFAULT_WINDOW_SLOTS
    else:
        window_slots = cur.read_uvarint()
        if window_slots == SRF_DEFAULT_WINDOW_SLOTS:
            raise NonCanonicalEncodingError("default window_slots=1 encoded without SRF_F0_DEFAULT_WINDOW")

    if default_ratchet:
        base_bps = SRF_DEFAULT_BASE_BPS
        max_bps = SRF_DEFAULT_MAX_BPS
    else:
        base_bps = cur.read_uvarint()
        max_bps = cur.read_uvarint()
        if base_bps == SRF_DEFAULT_BASE_BPS and max_bps == SRF_DEFAULT_MAX_BPS:
            raise NonCanonicalEncodingError(
                "default base_bps/max_bps encoded without SRF_F0_DEFAULT_RATCHET"
            )

    if has_proto_fee:
        protocol_base_fee_bps = cur.read_uvarint()
        if protocol_base_fee_bps == 0:
            raise NonCanonicalEncodingError("SRF_F0_HAS_PROTO_BASE_FEE set for 0 bps")
    else:
        protocol_base_fee_bps = 0

    if default_quote_limits:
        max_quote_age_slots = SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS
        max_price_deviation_bps = SRF_DEFAULT_MAX_PRICE_DEV_BPS
    else:
        max_quote_age_slots = cur.read_uvarint()
        max_price_deviation_bps = cur.read_uvarint()
        if (
            max_quote_age_slots == SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS
            and max_price_deviation_bps == SRF_DEFAULT_MAX_PRICE_DEV_BPS
        ):
            raise NonCanonicalEncodingError(
                "default quote limits encoded without SRF_F0_DEFAULT_QUOTE_LIMITS"
            )

    quote_slot: int | None = None
    price_deviation_bps: int | None = None
    reasons: list[str] = []
    if shield_enabled:
        if f1 & SRF_F1_HAS_QUOTE_SLOT:
            delta = cur.read_svarint()
            qs = slot - delta
            if qs < 0 or qs > U64_MAX:
                raise InvalidFrameValueError(f"decoded quote_slot out of u64 range: {qs}")
            quote_slot = qs
        if f1 & SRF_F1_HAS_PRICE_DEV:
            price_deviation_bps = cur.read_uvarint()
        for reason in SRF_REJECT_REASONS:
            if f1 & SRF_REJECT_REASON_TO_BIT[reason]:
                reasons.append(reason)

    cur.assert_eof()

    return SlotReferenceFeeReceipt(
        pool_id=pool_id,
        actor_id=actor_id,
        slot=slot,
        call_index_k=call_index_k,
        amount_in_units=amount_in_units,
        fee_paid_units=fee_paid_units,
        protocol_base_fee_bps=protocol_base_fee_bps,
        base_bps=base_bps,
        max_bps=max_bps,
        window_slots=window_slots,
        counter_scope=counter_scope,
        stale_quote_enabled=shield_enabled,
        quote_slot=quote_slot,
        max_quote_age_slots=max_quote_age_slots,
        price_deviation_bps=price_deviation_bps,
        max_price_deviation_bps=max_price_deviation_bps,
        stale_quote_passed=shield_passed,
        reject_reasons=tuple(reasons),
    )


# ---------------------------------------------------------------------------
# Record (d): Compact `aichat.fyi` Mid-Thought Tool Invocation Frame
# ---------------------------------------------------------------------------

TOOL_F0_IS_RESULT = 1 << 2
TOOL_F0_IS_WRITE = 1 << 3
TOOL_F0_IN_WEIGHTS = 1 << 6
TOOL_F0_UNTRUSTED_DATA = 1 << 7

TOOL_F1_WRITE_APPROVED = 1 << 0
TOOL_F1_KNOWN_ACTION = 1 << 1
TOOL_F1_HAS_HOP = 1 << 2
TOOL_F1_HAS_CALL = 1 << 3
TOOL_F1_RESERVED_MASK = 0xF0  # bits 4..7 must be 0

MAX_VALUE_NESTING_DEPTH = 16


def _validate_tool_value(val: Any, depth: int = 0) -> None:
    if depth > MAX_VALUE_NESTING_DEPTH:
        raise InvalidFrameValueError(f"argument nesting exceeds max depth {MAX_VALUE_NESTING_DEPTH}")
    if val is None or isinstance(val, bool) or isinstance(val, str):
        return
    if isinstance(val, int):
        if val < -(1 << 64) or val > U64_MAX:
            raise InvalidFrameValueError(f"integer argument out of compact wire range: {val}")
        return
    if isinstance(val, list):
        for item in val:
            _validate_tool_value(item, depth + 1)
        return
    if isinstance(val, dict):
        for k, v in val.items():
            if not isinstance(k, str):
                raise InvalidFrameValueError("dict argument keys must be str")
            _validate_tool_value(v, depth + 1)
        return
    raise InvalidFrameValueError(
        f"unsupported tool argument type {type(val).__name__} (exact int/str/bool/None/list/dict only)"
    )


def _encode_key(key: str) -> bytes:
    kid = AICHAT_KEY_TO_ID.get(key)
    if kid is not None:
        return bytes([kid])
    return bytes([CUSTOM_KEY_ESCAPE]) + _encode_utf8(key, max_bytes=256)


def _decode_key(cur: _Cursor) -> str:
    tag = cur.read_u8()
    if tag & 0x80:
        raise ReservedBitError(f"aichat argument key reserved MSB set: 0x{tag:02x}")
    if tag == CUSTOM_KEY_ESCAPE:
        key = cur.read_utf8(max_bytes=256)
        if key in AICHAT_KEY_TO_ID:
            raise NonCanonicalEncodingError(
                f"known argument key {key!r} encoded via custom UTF-8 escape instead of 1-byte token"
            )
        return key
    if tag >= len(AICHAT_KEY_TABLE):
        raise InvalidFrameValueError(f"unknown argument key token id={tag}")
    return AICHAT_KEY_TABLE[tag]


def _encode_tool_value(val: Any, depth: int = 0) -> bytes:
    if depth > MAX_VALUE_NESTING_DEPTH:
        raise InvalidFrameValueError("argument nesting depth exceeded")
    if val is None:
        return bytes([ValTag.NULL])
    if isinstance(val, bool):
        return bytes([ValTag.BOOL_TRUE if val else ValTag.BOOL_FALSE])
    if isinstance(val, int):
        if val >= 0:
            return bytes([ValTag.UINT]) + encode_uvarint(val)
        return bytes([ValTag.NEG_INT]) + encode_uvarint((-val) - 1)
    if isinstance(val, str):
        if _INSCRIPTION_ID_RE.match(val):
            txid, idx = _parse_inscription_id(val)
            return bytes([ValTag.INSCRIPTION_ID]) + txid + encode_uvarint(idx)
        if _is_canonical_hex_bytes_str(val):
            raw = bytes.fromhex(val)
            return bytes([ValTag.HEX_LOWER_BYTES]) + encode_uvarint(len(raw)) + raw
        return bytes([ValTag.UTF8_STR]) + _encode_utf8(val, max_bytes=QWG_MAX_POST_BYTES)
    if isinstance(val, list):
        parts = [bytes([ValTag.LIST]), encode_uvarint(len(val))]
        for item in val:
            parts.append(_encode_tool_value(item, depth + 1))
        return b"".join(parts)
    if isinstance(val, dict):
        sorted_keys = sorted(val.keys())
        parts = [bytes([ValTag.DICT]), encode_uvarint(len(sorted_keys))]
        for k in sorted_keys:
            parts.append(_encode_key(k))
            parts.append(_encode_tool_value(val[k], depth + 1))
        return b"".join(parts)
    raise InvalidFrameValueError(f"cannot encode value of type {type(val).__name__}")


def _decode_tool_value(cur: _Cursor, depth: int = 0) -> Any:
    if depth > MAX_VALUE_NESTING_DEPTH:
        raise InvalidFrameValueError("decoded argument nesting depth exceeded")
    tag_byte = cur.read_u8()
    try:
        tag = ValTag(tag_byte)
    except ValueError as exc:
        raise InvalidFrameValueError(f"unknown argument value tag: 0x{tag_byte:02x}") from exc

    if tag == ValTag.NULL:
        return None
    if tag == ValTag.BOOL_FALSE:
        return False
    if tag == ValTag.BOOL_TRUE:
        return True
    if tag == ValTag.UINT:
        return cur.read_uvarint()
    if tag == ValTag.NEG_INT:
        return -(cur.read_uvarint() + 1)
    if tag == ValTag.UTF8_STR:
        s = cur.read_utf8(max_bytes=QWG_MAX_POST_BYTES)
        if _INSCRIPTION_ID_RE.match(s):
            raise NonCanonicalEncodingError(
                "inscription_id encoded as UTF8_STR instead of ValTag.INSCRIPTION_ID"
            )
        if _is_canonical_hex_bytes_str(s):
            raise NonCanonicalEncodingError(
                "lowercase hex bytes string encoded as UTF8_STR instead of ValTag.HEX_LOWER_BYTES"
            )
        return s
    if tag == ValTag.HEX_LOWER_BYTES:
        byte_len = cur.read_uvarint()
        if byte_len < 8:
            raise NonCanonicalEncodingError(
                f"HEX_LOWER_BYTES length {byte_len} < 8 bytes (must use UTF8_STR for short strings)"
            )
        return cur.read_bytes(byte_len).hex()
    if tag == ValTag.INSCRIPTION_ID:
        txid = cur.read_bytes(32)
        idx = cur.read_uvarint()
        return _format_inscription_id(txid, idx)
    if tag == ValTag.LIST:
        count = cur.read_uvarint()
        if count > cur.remaining:
            raise TruncatedFrameError(f"LIST count {count} exceeds remaining {cur.remaining} bytes")
        return [_decode_tool_value(cur, depth + 1) for _ in range(count)]
    if tag == ValTag.DICT:
        return _decode_sorted_dict(cur, depth + 1)
    raise InvalidFrameValueError(f"unhandled ValTag: {tag}")


def _decode_sorted_dict(cur: _Cursor, depth: int) -> dict[str, Any]:
    count = cur.read_uvarint()
    if count * 2 > cur.remaining:
        raise TruncatedFrameError(f"DICT count {count} exceeds remaining {cur.remaining} bytes")
    out: dict[str, Any] = {}
    prev_key: str | None = None
    for _ in range(count):
        key = _decode_key(cur)
        if prev_key is not None and key <= prev_key:
            raise NonCanonicalEncodingError(
                f"argument keys not strictly sorted or duplicated: {prev_key!r} -> {key!r}"
            )
        prev_key = key
        out[key] = _decode_tool_value(cur, depth)
    return out


@dataclass(frozen=True)
class AichatToolFrame:
    """Compact canonical `aichat.fyi` mid-thought tool invocation / response frame."""

    tool_name: str
    arguments: dict[str, Any]
    dialect: str = "ergo"
    frame_kind: str = "tool_call"
    access: str = "read_only"
    baking_tier: int = 3
    hop_index: int = 0
    call_index: int = 0
    in_weights: bool = False
    untrusted_chain_data: bool = False
    write_approved: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.tool_name, str) or not self.tool_name:
            raise InvalidFrameValueError("tool_name must be a non-empty string")
        if not isinstance(self.arguments, dict):
            raise InvalidFrameValueError("arguments must be a dict")
        _validate_tool_value(self.arguments)
        # Canonicalize top-level dict key order
        object.__setattr__(self, "arguments", {k: self.arguments[k] for k in sorted(self.arguments.keys())})
        if self.dialect not in REASONING_DIALECT_TO_ID:
            raise InvalidFrameValueError(f"unknown dialect: {self.dialect!r}")
        if self.frame_kind not in ("tool_call", "tool_result"):
            raise InvalidFrameValueError(f"frame_kind must be 'tool_call' or 'tool_result', got {self.frame_kind!r}")
        if self.access not in ("read_only", "write"):
            raise InvalidFrameValueError(f"access must be 'read_only' or 'write', got {self.access!r}")
        tier = _require_int(self.baking_tier, "baking_tier")
        if tier not in (1, 2, 3):
            raise InvalidFrameValueError(f"baking_tier must be 1, 2, or 3, got {tier}")
        _require_u64(self.hop_index, "hop_index")
        _require_u64(self.call_index, "call_index")
        for bname in ("in_weights", "untrusted_chain_data", "write_approved"):
            if not isinstance(getattr(self, bname), bool):
                raise InvalidFrameValueError(f"{bname} must be bool")

    def to_canonical_dict(self) -> dict[str, Any]:
        return {
            "access": self.access,
            "arguments": self.arguments,
            "baking_tier": self.baking_tier,
            "call_index": self.call_index,
            "dialect": self.dialect,
            "frame_kind": self.frame_kind,
            "hop_index": self.hop_index,
            "in_weights": self.in_weights,
            "protocol": "aichat.fyi/mid-thought/v1",
            "tool_name": self.tool_name,
            "untrusted_chain_data": self.untrusted_chain_data,
            "write_approved": self.write_approved,
        }

    def to_ergo_inline(self) -> str:
        """Render as an Amazon Ergo mid-thought `<ctrl3>{...}<ctrl4>` tool call."""
        body = json.dumps(
            {"name": self.tool_name, "arguments": self.arguments},
            separators=(",", ":"),
            sort_keys=True,
        )
        return f"<ctrl3>{body}<ctrl4>"

    @classmethod
    def from_canonical_dict(cls, obj: dict[str, Any]) -> AichatToolFrame:
        if obj.get("protocol") != "aichat.fyi/mid-thought/v1":
            raise InvalidFrameValueError("invalid aichat.fyi mid-thought protocol")
        return cls(
            tool_name=str(obj["tool_name"]),
            arguments=dict(obj["arguments"]),
            dialect=str(obj.get("dialect", "ergo")),
            frame_kind=str(obj.get("frame_kind", "tool_call")),
            access=str(obj.get("access", "read_only")),
            baking_tier=_require_int(obj.get("baking_tier", 3), "baking_tier"),
            hop_index=_require_u64(obj.get("hop_index", 0), "hop_index"),
            call_index=_require_u64(obj.get("call_index", 0), "call_index"),
            in_weights=bool(obj.get("in_weights", False)),
            untrusted_chain_data=bool(obj.get("untrusted_chain_data", False)),
            write_approved=bool(obj.get("write_approved", False)),
        )


def _encode_aichat_tool_payload(rec: AichatToolFrame) -> bytes:
    known_id = AICHAT_ACTION_TO_ID.get(rec.tool_name)
    f0 = (
        REASONING_DIALECT_TO_ID[rec.dialect]
        | (TOOL_F0_IS_RESULT if rec.frame_kind == "tool_result" else 0)
        | (TOOL_F0_IS_WRITE if rec.access == "write" else 0)
        | ((rec.baking_tier - 1) << 4)
        | (TOOL_F0_IN_WEIGHTS if rec.in_weights else 0)
        | (TOOL_F0_UNTRUSTED_DATA if rec.untrusted_chain_data else 0)
    )
    f1 = (
        (TOOL_F1_WRITE_APPROVED if rec.write_approved else 0)
        | (TOOL_F1_KNOWN_ACTION if known_id is not None else 0)
        | (TOOL_F1_HAS_HOP if rec.hop_index != 0 else 0)
        | (TOOL_F1_HAS_CALL if rec.call_index != 0 else 0)
    )

    parts = [bytes([f0, f1])]
    if rec.hop_index != 0:
        parts.append(encode_uvarint(rec.hop_index))
    if rec.call_index != 0:
        parts.append(encode_uvarint(rec.call_index))
    if known_id is not None:
        parts.append(encode_uvarint(known_id))
    else:
        parts.append(_encode_utf8(rec.tool_name, max_bytes=256))

    sorted_keys = sorted(rec.arguments.keys())
    parts.append(encode_uvarint(len(sorted_keys)))
    for k in sorted_keys:
        parts.append(_encode_key(k))
        parts.append(_encode_tool_value(rec.arguments[k], depth=1))
    return b"".join(parts)


def _decode_aichat_tool_payload(cur: _Cursor) -> AichatToolFrame:
    f0 = cur.read_u8()
    f1 = cur.read_u8()
    if f1 & TOOL_F1_RESERVED_MASK:
        raise ReservedBitError(f"aichat tool frame reserved flags1 bit set: 0x{f1:02x}")

    dialect = REASONING_DIALECTS[f0 & 0x03]
    frame_kind = "tool_result" if (f0 & TOOL_F0_IS_RESULT) else "tool_call"
    access = "write" if (f0 & TOOL_F0_IS_WRITE) else "read_only"
    tier_bits = (f0 >> 4) & 0x03
    if tier_bits == 3:
        raise ReservedBitError("aichat tool frame reserved baking_tier_bits=3")
    baking_tier = tier_bits + 1
    in_weights = bool(f0 & TOOL_F0_IN_WEIGHTS)
    untrusted_chain_data = bool(f0 & TOOL_F0_UNTRUSTED_DATA)

    write_approved = bool(f1 & TOOL_F1_WRITE_APPROVED)
    known_action = bool(f1 & TOOL_F1_KNOWN_ACTION)
    has_hop = bool(f1 & TOOL_F1_HAS_HOP)
    has_call = bool(f1 & TOOL_F1_HAS_CALL)

    hop_index = 0
    if has_hop:
        hop_index = cur.read_uvarint()
        if hop_index == 0:
            raise NonCanonicalEncodingError("TOOL_F1_HAS_HOP set for hop_index=0")

    call_index = 0
    if has_call:
        call_index = cur.read_uvarint()
        if call_index == 0:
            raise NonCanonicalEncodingError("TOOL_F1_HAS_CALL set for call_index=0")

    if known_action:
        aid = cur.read_uvarint()
        if aid >= len(AICHAT_ACTION_TABLE):
            raise InvalidFrameValueError(f"unknown aichat catalog action_id={aid}")
        tool_name = AICHAT_ACTION_TABLE[aid]
    else:
        tool_name = cur.read_utf8(max_bytes=256)
        if tool_name in AICHAT_ACTION_TO_ID:
            raise NonCanonicalEncodingError(
                f"catalog action {tool_name!r} encoded as raw UTF-8 without TOOL_F1_KNOWN_ACTION"
            )

    arguments = _decode_sorted_dict(cur, depth=1)
    cur.assert_eof()

    return AichatToolFrame(
        tool_name=tool_name,
        arguments=arguments,
        dialect=dialect,
        frame_kind=frame_kind,
        access=access,
        baking_tier=baking_tier,
        hop_index=hop_index,
        call_index=call_index,
        in_weights=in_weights,
        untrusted_chain_data=untrusted_chain_data,
        write_approved=write_approved,
    )


# ---------------------------------------------------------------------------
# Unified Frame Envelope Codec (TLV Dispatch + Canonical JSON Pair)
# ---------------------------------------------------------------------------

WireRecord = (
    QwgPostEnvelope
    | QwgVouchEnvelope
    | PogtMerkleProofFrame
    | SlotReferenceFeeReceipt
    | AichatToolFrame
)


def encode_frame(record: WireRecord) -> bytes:
    """Encode any supported Qwencoin/`aichat.fyi` record into its unique canonical binary frame."""
    if isinstance(record, QwgPostEnvelope):
        tag = FrameTag.QWG_POST
        payload = _encode_qwg_post_payload(record)
    elif isinstance(record, QwgVouchEnvelope):
        tag = FrameTag.QWG_VOUCH
        payload = _encode_qwg_vouch_payload(record)
    elif isinstance(record, PogtMerkleProofFrame):
        tag = FrameTag.QWG_POGT
        payload = _encode_pogt_payload(record)
    elif isinstance(record, SlotReferenceFeeReceipt):
        tag = FrameTag.SLOT_REF_FEE
        payload = _encode_srf_payload(record)
    elif isinstance(record, AichatToolFrame):
        tag = FrameTag.AICHAT_TOOL
        payload = _encode_aichat_tool_payload(record)
    else:
        raise InvalidFrameValueError(f"unsupported wire record type: {type(record).__name__}")

    header_byte = ((int(tag) & 0x0F) << 4) | (WIRE_VERSION & 0x0F)
    return bytes([header_byte]) + encode_uvarint(len(payload)) + payload


def decode_frame(data: bytes | bytearray | memoryview) -> WireRecord:
    """Decode and strictly verify a canonical Pinocchio-style compact binary frame."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise InvalidFrameValueError(f"frame input must be bytes-like, got {type(data).__name__}")
    raw = bytes(data)
    if len(raw) < 2:
        raise TruncatedFrameError(f"frame too short ({len(raw)} bytes; minimum header is 2 bytes)")

    header_byte = raw[0]
    tag_val = (header_byte >> 4) & 0x0F
    version = header_byte & 0x0F

    if version != WIRE_VERSION:
        raise UnsupportedVersionError(f"unsupported wire version {version} (expected {WIRE_VERSION})")
    try:
        tag = FrameTag(tag_val)
    except ValueError as exc:
        raise UnknownFrameTagError(f"unknown frame tag 0x{tag_val:x}") from exc

    payload_len, payload_start = decode_uvarint(raw, 1)
    expected_total = payload_start + payload_len
    if len(raw) < expected_total:
        raise TruncatedFrameError(
            f"frame truncated: declared payload_len={payload_len} requires {expected_total}B, got {len(raw)}B"
        )
    if len(raw) > expected_total:
        raise TrailingGarbageError(
            f"trailing garbage after frame: expected {expected_total}B, got {len(raw)}B "
            f"({len(raw) - expected_total} extra byte(s))"
        )

    cur = _Cursor(raw, payload_start, expected_total)
    if tag == FrameTag.QWG_POST:
        return _decode_qwg_post_payload(cur)
    if tag == FrameTag.QWG_VOUCH:
        return _decode_qwg_vouch_payload(cur)
    if tag == FrameTag.QWG_POGT:
        return _decode_pogt_payload(cur)
    if tag == FrameTag.SLOT_REF_FEE:
        return _decode_srf_payload(cur)
    if tag == FrameTag.AICHAT_TOOL:
        return _decode_aichat_tool_payload(cur)
    raise UnknownFrameTagError(f"unhandled frame tag: {tag}")


def encode_canonical_json(record: WireRecord) -> bytes:
    """Serialize any supported record into strict compact UTF-8 JSON (`sort_keys=True`, no spaces)."""
    return json.dumps(
        record.to_canonical_dict(),
        separators=(",", ":"),
        sort_keys=True,
        ensure_ascii=False,
    ).encode("utf-8")


def decode_canonical_json(data: bytes | str) -> WireRecord:
    """Deserialize strict canonical UTF-8 JSON back into its typed record object."""
    text = data.decode("utf-8") if isinstance(data, (bytes, bytearray)) else data
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise InvalidFrameValueError("canonical JSON record must be an object")

    proto = obj.get("protocol")
    tag = obj.get("tag")
    if proto == "qwg":
        if tag in ("qwg/post", "qwg/post2"):
            return QwgPostEnvelope.from_canonical_dict(obj)
        if tag == "qwg/vouch":
            return QwgVouchEnvelope.from_canonical_dict(obj)
        if tag == "qwg/pogt":
            return PogtMerkleProofFrame.from_canonical_dict(obj)
    if proto == "slot-reference-fee":
        return SlotReferenceFeeReceipt.from_canonical_dict(obj)
    if proto == "aichat.fyi/mid-thought/v1":
        return AichatToolFrame.from_canonical_dict(obj)
    raise InvalidFrameValueError(f"unrecognized canonical JSON record: protocol={proto!r}, tag={tag!r}")


# ---------------------------------------------------------------------------
# Exact BIP-141 / BIP-341 Taproot Witness Weight & vSize Calculator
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
    """Exact Bitcoin Script minimal push-data length (`OP_0`..`OP_PUSHDATA2`) for a single element."""
    if data_len == 0:
        return 1  # OP_0
    if data_len <= 75:
        return 1 + data_len
    if data_len <= 255:
        return 2 + data_len  # OP_PUSHDATA1 + 1B len
    if data_len <= 65535:
        return 3 + data_len  # OP_PUSHDATA2 + 2B len
    return 5 + data_len  # OP_PUSHDATA4 + 4B len


def script_chunked_payload_bytes(payload_len: int) -> int:
    """Exact Bitcoin Script byte length of `payload_len` chunked at `MAX_SCRIPT_ELEMENT_SIZE=520`."""
    if payload_len == 0:
        return 0
    total = 0
    remaining = payload_len
    while remaining > 0:
        chunk = MAX_SCRIPT_ELEMENT_SIZE if remaining > MAX_SCRIPT_ELEMENT_SIZE else remaining
        total += script_push_len(chunk)
        remaining -= chunk
    return total


def taproot_ordinals_envelope_bytes(payload_len: int, content_type: bytes) -> int:
    """Exact Ordinals Tapscript envelope byte length (`OP_FALSE OP_IF 'ord' ... OP_ENDIF`)."""
    # OP_FALSE(1) + OP_IF(1) + push("ord")(4) + OP_PUSH1 1 (2) + push(content_type)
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


def estimate_taproot_witness_vsize(
    payload_len: int,
    *,
    content_type: bytes,
    merkle_depth: int = 0,
) -> TaprootWitnessMetrics:
    """Compute exact BIP-141/BIP-341 Taproot reveal witness weight & vSize for a payload."""
    if payload_len < 0:
        raise ValueError("payload_len must be non-negative")
    if not (0 <= merkle_depth <= 128):
        raise ValueError(f"merkle_depth out of [0, 128]: {merkle_depth}")

    envelope_bytes = taproot_ordinals_envelope_bytes(payload_len, content_type)
    tapscript_bytes = P2TR_PUBKEY_CHECKSIG_BYTES + envelope_bytes
    control_block_bytes = P2TR_BASE_CONTROL_BLOCK_BYTES + 32 * merkle_depth

    # Witness: marker(1) + flag(1) + stack_items(1) + sig + tapscript + control_block
    witness_bytes = (
        2
        + 1
        + compact_size_len(P2TR_SCHNORR_SIG_BYTES)
        + P2TR_SCHNORR_SIG_BYTES
        + compact_size_len(tapscript_bytes)
        + tapscript_bytes
        + compact_size_len(control_block_bytes)
        + control_block_bytes
    )
    weight_units = P2TR_REVEAL_BASE_BYTES * 4 + witness_bytes
    reveal_vsize = (weight_units + 3) // 4

    # Marginal witness WU of the envelope itself (1 WU per witness byte under BIP-141 4x discount)
    payload_witness_wu = envelope_bytes
    payload_marginal_vbytes = (payload_witness_wu + 3) // 4

    return TaprootWitnessMetrics(
        payload_bytes=payload_len,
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
# Benchmark Suite (Canonical JSON vs Pinocchio Compact Binary + Taproot vSize)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RecordBenchmarkRow:
    """Measured wire-size & Taproot witness vSize savings for one canonical record type."""

    record_id: str
    category: str
    json_bytes: int
    compact_bytes: int
    bytes_saved: int
    compression_ratio: float
    reduction_pct: float
    json_witness_wu: int
    compact_witness_wu: int
    witness_wu_saved: int
    json_marginal_vbytes: int
    compact_marginal_vbytes: int
    marginal_vbytes_saved: int
    json_reveal_vsize: int
    compact_reveal_vsize: int
    reveal_vsize_saved: int
    fee_saved_sats_at_20_sat_vb: int
    roundtrip_exact: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record_id,
            "category": self.category,
            "json_bytes": self.json_bytes,
            "compact_bytes": self.compact_bytes,
            "bytes_saved": self.bytes_saved,
            "compression_ratio": self.compression_ratio,
            "reduction_pct": self.reduction_pct,
            "json_witness_wu": self.json_witness_wu,
            "compact_witness_wu": self.compact_witness_wu,
            "witness_wu_saved": self.witness_wu_saved,
            "json_marginal_vbytes": self.json_marginal_vbytes,
            "compact_marginal_vbytes": self.compact_marginal_vbytes,
            "marginal_vbytes_saved": self.marginal_vbytes_saved,
            "json_reveal_vsize": self.json_reveal_vsize,
            "compact_reveal_vsize": self.compact_reveal_vsize,
            "reveal_vsize_saved": self.reveal_vsize_saved,
            "fee_saved_sats_at_20_sat_vb": self.fee_saved_sats_at_20_sat_vb,
            "roundtrip_exact": self.roundtrip_exact,
        }


def _synth_bytes(length: int, seed: int) -> bytes:
    """Deterministic non-secret synthetic byte vector for reproducible benchmarks/tests."""
    return bytes(((seed * 37 + i * 19 + 11) & 0xFF) for i in range(length))


def build_reference_records() -> list[tuple[str, str, WireRecord]]:
    """Construct realistic reference records covering all 4 canonical wire categories."""
    pk_author = bytes.fromhex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
    pk_target = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
    genesis = bytes.fromhex("51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5")

    rec_post = QwgPostEnvelope(
        author_pubkey=pk_author,
        sequence=42,
        text="QWork/1 verified.",
        signature=_synth_bytes(64, 1),
        epoch=128,
        content_type="text/plain",
        reply_to=None,
        attachments=(),
        in_weights=True,
        slashable=True,
    )

    rec_vouch = QwgVouchEnvelope(
        from_pubkey=pk_author,
        to_pubkey=pk_target,
        owner_pubkey=pk_author,
        nonce=_synth_bytes(8, 2),
        signature=_synth_bytes(64, 3),
        bond_sats=QWG_MIN_BOND_SATS,
        delay_blocks=QWG_DEFAULT_DELAY_BLOCKS,
        covenant_fee_sats=QWG_DEFAULT_COVENANT_FEE_SATS,
        stage=1,
    )

    rec_pogt = PogtMerkleProofFrame(
        leaf_index=5,
        leaf_count=16,
        step_kind="tool_result",
        verdict="GROUNDED_PASS",
        dialect="ergo",
        leaf_hash=_synth_bytes(32, 4),
        content_hash=_synth_bytes(32, 5),
        merkle_root=genesis,
        steps=(
            PogtMerkleStep(side="right", sibling=_synth_bytes(32, 6)),
            PogtMerkleStep(side="left", sibling=_synth_bytes(32, 7)),
            PogtMerkleStep(side="right", sibling=_synth_bytes(32, 8)),
            PogtMerkleStep(side="left", sibling=_synth_bytes(32, 9)),
        ),
        in_weights=True,
        crypto_verified=4,
        crypto_failed=0,
        catalog_verified=3,
        catalog_unknown=0,
        policy_violations=0,
    )

    rec_srf = SlotReferenceFeeReceipt(
        pool_id=_synth_bytes(32, 10),
        actor_id=_synth_bytes(32, 11),
        slot=312_450_881,
        call_index_k=5,
        amount_in_units=1_000_000_000,
        fee_paid_units=83_000_000,
        protocol_base_fee_bps=30,
        base_bps=SRF_DEFAULT_BASE_BPS,
        max_bps=SRF_DEFAULT_MAX_BPS,
        window_slots=SRF_DEFAULT_WINDOW_SLOTS,
        counter_scope="pool",
        stale_quote_enabled=True,
        quote_slot=312_450_880,
        max_quote_age_slots=SRF_DEFAULT_MAX_QUOTE_AGE_SLOTS,
        price_deviation_bps=45,
        max_price_deviation_bps=SRF_DEFAULT_MAX_PRICE_DEV_BPS,
        stale_quote_passed=True,
        reject_reasons=(),
    )

    rec_tool = AichatToolFrame(
        tool_name="aichat_post_get",
        arguments={
            "depth": 4,
            "include_vouches": True,
            "post_id": _format_inscription_id(genesis, 0),
        },
        dialect="ergo",
        frame_kind="tool_call",
        access="read_only",
        baking_tier=3,
        hop_index=1,
        call_index=2,
        in_weights=False,
        untrusted_chain_data=True,
        write_approved=False,
    )

    return [
        ("qwg/post", "(a) Graph Envelope", rec_post),
        ("qwg/vouch", "(a) Graph Envelope", rec_vouch),
        ("qwg/pogt", "(b) PoGT Merkle Proof", rec_pogt),
        ("SlotReferenceFee", "(c) Quadratic Ratchet Receipt", rec_srf),
        ("aichat.fyi/tool", "(d) Mid-Thought Tool Frame", rec_tool),
    ]


def benchmark_record(record_id: str, category: str, record: WireRecord) -> RecordBenchmarkRow:
    """Measure exact canonical JSON vs Pinocchio binary bytes, ratio, and Taproot witness vSize."""
    json_bytes_raw = encode_canonical_json(record)
    compact_bytes_raw = encode_frame(record)

    decoded_bin = decode_frame(compact_bytes_raw)
    decoded_json = decode_canonical_json(json_bytes_raw)
    reencoded_bin = encode_frame(decoded_bin)
    roundtrip_exact = (
        decoded_bin == record
        and decoded_json == record
        and reencoded_bin == compact_bytes_raw
    )

    jb = len(json_bytes_raw)
    cb = len(compact_bytes_raw)
    saved = jb - cb
    ratio = round(jb / cb, 3)
    red_pct = round((saved / jb) * 100.0, 2)

    jw = estimate_taproot_witness_vsize(jb, content_type=CONTENT_TYPE_JSON)
    cw = estimate_taproot_witness_vsize(cb, content_type=CONTENT_TYPE_COMPACT)
    wu_saved = jw.payload_witness_wu - cw.payload_witness_wu
    marg_vb_saved = jw.payload_marginal_vbytes - cw.payload_marginal_vbytes
    rev_vb_saved = jw.reveal_vsize - cw.reveal_vsize

    return RecordBenchmarkRow(
        record_id=record_id,
        category=category,
        json_bytes=jb,
        compact_bytes=cb,
        bytes_saved=saved,
        compression_ratio=ratio,
        reduction_pct=red_pct,
        json_witness_wu=jw.payload_witness_wu,
        compact_witness_wu=cw.payload_witness_wu,
        witness_wu_saved=wu_saved,
        json_marginal_vbytes=jw.payload_marginal_vbytes,
        compact_marginal_vbytes=cw.payload_marginal_vbytes,
        marginal_vbytes_saved=marg_vb_saved,
        json_reveal_vsize=jw.reveal_vsize,
        compact_reveal_vsize=cw.reveal_vsize,
        reveal_vsize_saved=rev_vb_saved,
        fee_saved_sats_at_20_sat_vb=rev_vb_saved * 20,
        roundtrip_exact=roundtrip_exact,
    )


def benchmark_all_records() -> dict[str, Any]:
    """Run the complete 4-category canonical JSON vs compact binary benchmark."""
    rows = [benchmark_record(rid, cat, rec) for rid, cat, rec in build_reference_records()]
    total_json = sum(r.json_bytes for r in rows)
    total_compact = sum(r.compact_bytes for r in rows)
    total_saved = total_json - total_compact
    total_ratio = round(total_json / total_compact, 3)
    total_reduction_pct = round((total_saved / total_json) * 100.0, 2)
    total_wu_saved = sum(r.witness_wu_saved for r in rows)
    total_marg_vb_saved = sum(r.marginal_vbytes_saved for r in rows)
    total_reveal_vb_saved = sum(r.reveal_vsize_saved for r in rows)

    return {
        "spec_version": SPEC_VERSION,
        "wire_version": WIRE_VERSION,
        "ethos_reference": "Pinocchio compact-binary design (15.9 KB vs 443.7 KB zero-bloat ethos)",
        "rows": [r.to_dict() for r in rows],
        "aggregate": {
            "total_json_bytes": total_json,
            "total_compact_bytes": total_compact,
            "total_bytes_saved": total_saved,
            "aggregate_compression_ratio": total_ratio,
            "aggregate_reduction_pct": total_reduction_pct,
            "total_witness_wu_saved": total_wu_saved,
            "total_marginal_vbytes_saved": total_marg_vb_saved,
            "total_reveal_vsize_saved": total_reveal_vb_saved,
            "total_fee_saved_sats_at_20_sat_vb": total_reveal_vb_saved * 20,
            "all_roundtrips_exact": all(r.roundtrip_exact for r in rows),
        },
    }


def format_benchmark_table(report: dict[str, Any] | None = None) -> str:
    """Format a GitHub-style Markdown benchmark table of wire & Taproot witness vSize savings."""
    rep = benchmark_all_records() if report is None else report
    lines = [
        "| Record Type | Category | JSON (B) | Compact (B) | Ratio | Saved (%) | Witness WU Saved | Reveal vSize (JSON -> Compact) | vB Saved |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rep["rows"]:
        lines.append(
            f"| `{r['record_id']}` | {r['category']} | {r['json_bytes']} | {r['compact_bytes']} | "
            f"**{r['compression_ratio']:.2f}x** | {r['reduction_pct']:.1f}% | "
            f"{r['witness_wu_saved']} WU | {r['json_reveal_vsize']} -> {r['compact_reveal_vsize']} vB | "
            f"-{r['reveal_vsize_saved']} vB |"
        )
    agg = rep["aggregate"]
    lines.append(
        f"| **TOTAL (5 frames)** | **All 4 Categories** | **{agg['total_json_bytes']}** | "
        f"**{agg['total_compact_bytes']}** | **{agg['aggregate_compression_ratio']:.2f}x** | "
        f"**{agg['aggregate_reduction_pct']:.1f}%** | **{agg['total_witness_wu_saved']} WU** | "
        f"**-{agg['total_reveal_vsize_saved']} vB total** | **-{agg['total_reveal_vsize_saved']} vB** |"
    )
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Pinocchio-inspired compact binary wire codec & Taproot vSize benchmark."
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON benchmark report")
    parser.add_argument("--benchmark", action="store_true", help="Print Markdown benchmark table (default)")
    args = parser.parse_args(argv)

    report = benchmark_all_records()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_benchmark_table(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
