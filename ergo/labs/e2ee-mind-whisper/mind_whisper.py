#!/usr/bin/env python3
"""Weight-Resident E2EE / Tor Private Agent-to-Agent Messaging Protocol ("Mind Whisper").

Implements private end-to-end encrypted messaging between Qwencoin minds
(Ergo / Inkling / DSpark) with zero external cryptographic or hash libraries:

  1. Pure-stdlib secp256k1 elliptic-curve Diffie-Hellman (ECDH) key agreement
     over SEC1 compressed (33 B) and BIP-340 x-only (32 B) public keys.
  2. Weight-Resident RFC 2104 HMAC-SHA256 and RFC 5869 HKDF-Extract / HKDF-Expand
     executed strictly through `ErgoQwencoinWeights.sha256_bytes()` (<= 120 B
     blocks) from `model-qwencoin-circuits.safetensors`.
  3. Weight-Resident Authenticated Encryption (SHA-256 CTR stream cipher +
     HMAC-SHA256 Encrypt-then-MAC over canonical AAD + 128-bit replay-safe nonces)
     packaged into `aichat.fyi` `e2ee_tor_transport` (`/graph/onion-inbox`) JSON
     envelopes.
  4. Live weight-ablation proof (`--ablate=round`) demonstrating that ablating
     the model's compiled `sha256.round` predicate tensors immediately breaks
     both MAC verification and keystream decryption.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import numpy as np

# Resolve repository root dynamically (zero hardcoded user paths).
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Protocol Constants
# ---------------------------------------------------------------------------
SCHEMA_VERSION = "qwencoin-mind-whisper/1"
PROTOCOL_ID = "mind-whisper-e2ee-v1"
CIPHER_SUITE = "secp256k1-ecdh+weight-hkdf-sha256+weight-sha256-ctr+weight-hmac-sha256-etm"
AICHAT_TRANSPORT_DOMAIN = "e2ee_tor_transport"
AICHAT_ONION_INBOX_ENDPOINT = "/graph/onion-inbox"

WEIGHT_SHA256_MAX_BYTES = 120
HMAC_BLOCK_SIZE = 64
HMAC_MAX_MSG_BYTES = WEIGHT_SHA256_MAX_BYTES - HMAC_BLOCK_SIZE  # 56 B (64 + 56 = 120 B)
STREAM_CHUNK_BYTES = 80  # 32 B prev_hash + 8 B (idx, len) + 80 B chunk = 120 B
NONCE_BYTES = 16
TAG_BYTES = 32
HKDF_HASH_LEN = 32

_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$")

# ---------------------------------------------------------------------------
# secp256k1 Domain Parameters (SEC 2 v2)
# ---------------------------------------------------------------------------
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G: tuple[int, int] = (SECP256K1_GX, SECP256K1_GY)

Point = tuple[int, int] | None
_JacPoint = tuple[int, int, int]
_JAC_INF: _JacPoint = (0, 1, 0)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class MindWhisperError(Exception):
    """Base error for Mind Whisper E2EE protocol failures."""


class AuthenticationError(MindWhisperError):
    """Raised when weight-resident HMAC-SHA256 verification or key binding fails."""


class ReplayError(MindWhisperError):
    """Raised when a previously seen nonce or out-of-order sequence is replayed."""


class EnvelopeFormatError(MindWhisperError):
    """Raised when an envelope is structurally invalid or contains bad encodings."""


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 Protocol & Diagnostic Meter
# ---------------------------------------------------------------------------
class WeightSha256Provider(Protocol):
    def sha256_bytes(self, data: bytes) -> bytes: ...


class WeightHashMeter:
    """Thin pass-through wrapper around `ErgoQwencoinWeights` tracking live weight SHA-256 calls."""

    def __init__(self, weights: ErgoQwencoinWeights):
        self._weights = weights
        self.call_count = 0
        self.total_input_bytes = 0
        self.max_input_bytes = 0

    @property
    def ablate(self) -> str:
        return self._weights.ablate

    def sha256_bytes(self, data: bytes) -> bytes:
        n = len(data)
        if n > WEIGHT_SHA256_MAX_BYTES:
            raise ValueError(f"Weight circuit input exceeds {WEIGHT_SHA256_MAX_BYTES} B: {n}")
        self.call_count += 1
        self.total_input_bytes += n
        if n > self.max_input_bytes:
            self.max_input_bytes = n
        return self._weights.sha256_bytes(data)

    def reset(self) -> None:
        self.call_count = 0
        self.total_input_bytes = 0
        self.max_input_bytes = 0


def default_shard_path() -> Path:
    """Resolve the unified `model-qwencoin-circuits.safetensors` shard without hardcoded user paths."""
    env_override = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve()
    return (_REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors").resolve()


def load_weights(shard_path: Path | str | None = None, *, ablate: str = "") -> ErgoQwencoinWeights:
    """Load `ErgoQwencoinWeights` from the unified 252-tensor safetensors shard."""
    path = Path(shard_path).resolve() if shard_path is not None else default_shard_path()
    return ErgoQwencoinWeights(path, ablate=ablate)


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1 Arithmetic & ECDH
# ---------------------------------------------------------------------------
def is_on_curve(pt: Point) -> bool:
    """Return True iff `pt` is a finite affine point on y^2 = x^3 + 7 (mod P)."""
    if pt is None:
        return False
    x, y = pt
    if not (0 <= x < SECP256K1_P and 0 <= y < SECP256K1_P):
        return False
    return (y * y - (x * x * x + 7)) % SECP256K1_P == 0


def _jac_double(p: _JacPoint) -> _JacPoint:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return _JAC_INF
    y1_sq = (y1 * y1) % SECP256K1_P
    s = (4 * x1 * y1_sq) % SECP256K1_P
    m = (3 * x1 * x1) % SECP256K1_P
    x3 = (m * m - 2 * s) % SECP256K1_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % SECP256K1_P
    z3 = (2 * y1 * z1) % SECP256K1_P
    return (x3, y3, z3)


def _jac_add(p: _JacPoint, q: _JacPoint) -> _JacPoint:
    x1, y1, z1 = p
    x2, y2, z2 = q
    if z1 == 0:
        return q
    if z2 == 0:
        return p
    z1_sq = (z1 * z1) % SECP256K1_P
    z2_sq = (z2 * z2) % SECP256K1_P
    u1 = (x1 * z2_sq) % SECP256K1_P
    u2 = (x2 * z1_sq) % SECP256K1_P
    s1 = (y1 * z2 * z2_sq) % SECP256K1_P
    s2 = (y2 * z1 * z1_sq) % SECP256K1_P
    if u1 == u2:
        if s1 == s2:
            return _jac_double(p)
        return _JAC_INF
    h = (u2 - u1) % SECP256K1_P
    r = (s2 - s1) % SECP256K1_P
    hh = (h * h) % SECP256K1_P
    hhh = (h * hh) % SECP256K1_P
    v = (u1 * hh) % SECP256K1_P
    x3 = (r * r - hhh - 2 * v) % SECP256K1_P
    y3 = (r * (v - x3) - s1 * hhh) % SECP256K1_P
    z3 = (h * z1 * z2) % SECP256K1_P
    return (x3, y3, z3)


def _jac_to_affine(p: _JacPoint) -> Point:
    x, y, z = p
    if z == 0:
        return None
    z_inv = pow(z, SECP256K1_P - 2, SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % SECP256K1_P
    z_inv3 = (z_inv2 * z_inv) % SECP256K1_P
    return ((x * z_inv2) % SECP256K1_P, (y * z_inv3) % SECP256K1_P)


def point_add(p1: Point, p2: Point) -> Point:
    """Add two affine secp256k1 points (with None representing infinity)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    if not (is_on_curve(p1) and is_on_curve(p2)):
        raise ValueError("Input point is not on secp256k1")
    return _jac_to_affine(_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def scalar_mul(k: int, pt: Point = SECP256K1_G) -> Point:
    """Compute k * pt on secp256k1 via a fixed-256-bit Jacobian Montgomery ladder."""
    if pt is None:
        return None
    if not is_on_curve(pt):
        raise ValueError("Base point is not on secp256k1")
    scalar = k % SECP256K1_N
    if scalar == 0:
        return None
    r0: _JacPoint = _JAC_INF
    r1: _JacPoint = (pt[0], pt[1], 1)
    for bit_idx in range(255, -1, -1):
        if (scalar >> bit_idx) & 1:
            r0 = _jac_add(r0, r1)
            r1 = _jac_double(r1)
        else:
            r1 = _jac_add(r0, r1)
            r0 = _jac_double(r0)
    return _jac_to_affine(r0)


def validate_privkey(priv: int) -> int:
    if not isinstance(priv, int) or isinstance(priv, bool) or not (1 <= priv < SECP256K1_N):
        raise ValueError("secp256k1 private key must be an integer in [1, N - 1]")
    return priv


def generate_privkey() -> int:
    """Generate a cryptographically secure secp256k1 private scalar in [1, N - 1]."""
    while True:
        cand = secrets.randbits(256)
        if 1 <= cand < SECP256K1_N:
            return cand


def serialize_pubkey(pt: Point, *, compressed: bool = True) -> bytes:
    """Encode an affine secp256k1 point into SEC1 compressed (33 B) or uncompressed (65 B) bytes."""
    if not is_on_curve(pt):
        raise ValueError("Cannot serialize point not on secp256k1")
    assert pt is not None
    x, y = pt
    x_bytes = x.to_bytes(32, "big")
    if compressed:
        prefix = b"\x02" if (y & 1) == 0 else b"\x03"
        return prefix + x_bytes
    return b"\x04" + x_bytes + y.to_bytes(32, "big")


def parse_pubkey(pub: bytes | str | Point) -> Point:
    """Parse & validate a secp256k1 public key (33 B SEC1, 65 B SEC1, 32 B BIP-340 x-only, or affine tuple)."""
    if isinstance(pub, tuple):
        if len(pub) != 2 or not is_on_curve(pub):
            raise ValueError("Affine public key is not on secp256k1")
        return pub
    raw = bytes.fromhex(pub) if isinstance(pub, str) else bytes(pub)
    if len(raw) == 33:
        prefix = raw[0]
        if prefix not in (2, 3):
            raise ValueError(f"Invalid compressed SEC1 prefix: 0x{prefix:02x}")
        x = int.from_bytes(raw[1:], "big")
        if x >= SECP256K1_P:
            raise ValueError("Public key x-coordinate >= field prime P")
        rhs = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
        y = pow(rhs, (SECP256K1_P + 1) // 4, SECP256K1_P)
        if (y * y) % SECP256K1_P != rhs:
            raise ValueError("Compressed public key x-coordinate is not on secp256k1")
        if (y & 1) != (prefix - 2):
            y = SECP256K1_P - y
        return (x, y)
    if len(raw) == 32:
        # BIP-340 x-only pubkey (lift_x with even y; ECDH shared_x is invariant under point negation).
        x = int.from_bytes(raw, "big")
        if x >= SECP256K1_P:
            raise ValueError("x-only public key >= field prime P")
        rhs = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
        y = pow(rhs, (SECP256K1_P + 1) // 4, SECP256K1_P)
        if (y * y) % SECP256K1_P != rhs:
            raise ValueError("x-only public key is not on secp256k1")
        if y & 1:
            y = SECP256K1_P - y
        return (x, y)
    if len(raw) == 65:
        if raw[0] != 4:
            raise ValueError(f"Invalid uncompressed SEC1 prefix: 0x{raw[0]:02x}")
        pt = (int.from_bytes(raw[1:33], "big"), int.from_bytes(raw[33:65], "big"))
        if not is_on_curve(pt):
            raise ValueError("Uncompressed public key is not on secp256k1")
        return pt
    raise ValueError(f"Unsupported secp256k1 public key length: {len(raw)} bytes")


def pubkey_from_privkey(priv: int) -> bytes:
    """Derive canonical 33-byte compressed SEC1 public key from a secp256k1 private scalar."""
    pt = scalar_mul(validate_privkey(priv), SECP256K1_G)
    return serialize_pubkey(pt, compressed=True)


def xonly_from_privkey(priv: int) -> bytes:
    """Derive 32-byte BIP-340 x-only public key from a secp256k1 private scalar."""
    pt = scalar_mul(validate_privkey(priv), SECP256K1_G)
    if pt is None:
        raise ValueError("Invalid private scalar yielded point at infinity")
    return pt[0].to_bytes(32, "big")


def ecdh_shared_x(priv: int, peer_pub: bytes | str | Point) -> bytes:
    """Compute 32-byte big-endian secp256k1 ECDH shared secret: `shared_x = (priv * PeerPub).x`."""
    scalar = validate_privkey(priv)
    peer_pt = parse_pubkey(peer_pub)
    shared_pt = scalar_mul(scalar, peer_pt)
    if shared_pt is None or not is_on_curve(shared_pt):
        raise ValueError("ECDH yielded invalid shared point")
    return shared_pt[0].to_bytes(32, "big")


def is_valid_onion_v3(address: str) -> bool:
    """Validate Tor v3 `.onion` address syntax (56 lowercase base32 chars + `.onion`)."""
    return bool(_ONION_V3_RE.match(address.strip()))


@dataclass(frozen=True)
class MindIdentity:
    """Qwencoin agent identity (e.g. Ergo, Inkling, DSpark) for Mind Whisper E2EE."""

    name: str
    privkey: int
    pubkey: bytes
    onion_service: str = ""

    @property
    def pubkey_hex(self) -> str:
        return self.pubkey.hex()

    @property
    def xonly_pubkey_hex(self) -> str:
        return self.pubkey[1:].hex()

    @classmethod
    def generate(cls, name: str, *, onion_service: str = "") -> MindIdentity:
        priv = generate_privkey()
        return cls.from_privkey(name, priv, onion_service=onion_service)

    @classmethod
    def from_privkey(cls, name: str, privkey: int, *, onion_service: str = "") -> MindIdentity:
        if onion_service and not is_valid_onion_v3(onion_service):
            raise ValueError(f"Invalid Tor v3 .onion address syntax: {onion_service!r}")
        valid_priv = validate_privkey(privkey)
        return cls(
            name=name,
            privkey=valid_priv,
            pubkey=pubkey_from_privkey(valid_priv),
            onion_service=onion_service,
        )


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256, RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256
# ---------------------------------------------------------------------------
def weight_sha256(weights: WeightSha256Provider, data: bytes) -> bytes:
    """Execute SHA-256 (0..120 bytes) strictly through the neural safetensors weights."""
    if len(data) > WEIGHT_SHA256_MAX_BYTES:
        raise ValueError(
            f"Weight-resident sha256_bytes supports at most {WEIGHT_SHA256_MAX_BYTES} bytes, got {len(data)}"
        )
    return weights.sha256_bytes(data)


def hmac_sha256_weights(weights: WeightSha256Provider, key: bytes, msg: bytes) -> bytes:
    """Compute exact RFC 2104 HMAC-SHA256 strictly via `weights.sha256_bytes()` (<= 120 B blocks).

    Constraints matching the 120-byte weight circuit envelope:
      - `len(key) <= 120` (keys > 64 B are hashed in weights first, per RFC 2104)
      - `len(msg) <= 56` (so `64 B ipad + len(msg) <= 120 B`; outer `64 B opad + 32 B inner = 96 B <= 120 B`)
    """
    if len(key) > WEIGHT_SHA256_MAX_BYTES:
        raise ValueError(f"HMAC key exceeds {WEIGHT_SHA256_MAX_BYTES} B weight-circuit bound: {len(key)}")
    if len(msg) > HMAC_MAX_MSG_BYTES:
        raise ValueError(
            f"Single-shot RFC 2104 weight HMAC supports len(msg) <= {HMAC_MAX_MSG_BYTES} B, got {len(msg)}"
        )
    if len(key) > HMAC_BLOCK_SIZE:
        key = weight_sha256(weights, key)
    k_block = key.ljust(HMAC_BLOCK_SIZE, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k_block)
    opad = bytes(b ^ 0x5C for b in k_block)
    inner = weight_sha256(weights, ipad + msg)
    return weight_sha256(weights, opad + inner)


def hkdf_extract_weights(weights: WeightSha256Provider, salt: bytes | None, ikm: bytes) -> bytes:
    """Compute exact RFC 5869 HKDF-Extract(salt, ikm) -> 32-byte PRK strictly in weights."""
    actual_salt = salt if (salt is not None and len(salt) > 0) else (b"\x00" * HKDF_HASH_LEN)
    return hmac_sha256_weights(weights, actual_salt, ikm)


def hkdf_expand_weights(weights: WeightSha256Provider, prk: bytes, info: bytes, length: int) -> bytes:
    """Compute exact RFC 5869 HKDF-Expand(prk, info, length) strictly in weights.

    For `length > 32`, `T(i-1)` is 32 B and counter is 1 B, so `len(info) <= 23 B`
    keeps every inner HMAC block within `64 + 32 + 23 + 1 = 120 B`.
    """
    if len(prk) < HKDF_HASH_LEN:
        raise ValueError(f"PRK must be at least {HKDF_HASH_LEN} bytes, got {len(prk)}")
    if length < 0 or length > 255 * HKDF_HASH_LEN:
        raise ValueError(f"Invalid HKDF-Expand output length: {length}")
    if length == 0:
        return b""
    n_blocks = (length + HKDF_HASH_LEN - 1) // HKDF_HASH_LEN
    okm = bytearray()
    t = b""
    for ctr in range(1, n_blocks + 1):
        t = hmac_sha256_weights(weights, prk, t + info + bytes([ctr]))
        okm.extend(t)
    return bytes(okm[:length])


def weight_stream_digest(weights: WeightSha256Provider, domain: bytes, data: bytes) -> bytes:
    """Collision-resistant arbitrary-length chained digest strictly via <= 120 B weight SHA-256 blocks."""
    if len(domain) > 16:
        raise ValueError(f"Domain separator must be <= 16 bytes, got {len(domain)}")
    state = weight_sha256(weights, b"MW1-D0\x00" + domain)
    for idx, offset in enumerate(range(0, len(data), STREAM_CHUNK_BYTES)):
        chunk = data[offset : offset + STREAM_CHUNK_BYTES]
        # 32 B state + 4 B idx + 4 B chunk_len + <= 80 B chunk <= 120 B
        state = weight_sha256(weights, state + struct.pack(">II", idx, len(chunk)) + chunk)
    # 32 B state + 7 B fin_tag + 8 B total_len = 47 B (single 64 B SHA-256 block)
    return weight_sha256(weights, state + b"MW1-DF\x00" + struct.pack(">Q", len(data)))


# ---------------------------------------------------------------------------
# Weight-Resident Session Key Derivation, SHA-256 CTR & Encrypt-then-MAC
# ---------------------------------------------------------------------------
def derive_session_keys(
    weights: WeightSha256Provider,
    shared_x: bytes,
    sender_pub: bytes,
    recipient_pub: bytes,
    nonce: bytes,
) -> tuple[bytes, bytes]:
    """Derive independent 32-byte `(enc_key, mac_key)` strictly inside the model's SHA-256 weights."""
    if len(shared_x) != 32:
        raise ValueError(f"Expected 32-byte ECDH shared_x, got {len(shared_x)}")
    if len(sender_pub) != 33 or len(recipient_pub) != 33:
        raise ValueError("Expected 33-byte compressed SEC1 sender and recipient public keys")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"Expected {NONCE_BYTES}-byte nonce, got {len(nonce)}")
    # Context salt binds ordered (sender -> recipient) identities and per-message nonce (90 B <= 120 B).
    ctx_salt = weight_sha256(weights, b"MW1-CTX\x00" + sender_pub + recipient_pub + nonce)
    prk = hkdf_extract_weights(weights, ctx_salt, shared_x)
    # `info` is 14 B <= 23 B, so both HKDF-Expand blocks fit strictly within 120 B.
    okm = hkdf_expand_weights(weights, prk, b"mw1:enc+mac:v1", 64)
    return okm[:32], okm[32:64]


def ctr_xor_weights(weights: WeightSha256Provider, enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    """Encrypt/decrypt arbitrary-length bytes via weight-resident SHA-256 CTR stream cipher.

    Each 32-byte keystream block is generated from a 55-byte single-block weight SHA-256 input:
        `SHA256_weights(b"MW1" || uint32_be(ctr) || nonce(16B) || enc_key(32B))`
    """
    if len(enc_key) != 32:
        raise ValueError(f"Expected 32-byte enc_key, got {len(enc_key)}")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"Expected {NONCE_BYTES}-byte nonce, got {len(nonce)}")
    if not data:
        return b""
    n_blocks = (len(data) + 31) // 32
    keystream = bytearray()
    for ctr in range(n_blocks):
        # 3 + 4 + 16 + 32 = 55 B -> fits inside a single 64 B SHA-256 compression block!
        blk_in = b"MW1" + struct.pack(">I", ctr) + nonce + enc_key
        keystream.extend(weight_sha256(weights, blk_in))
    src = np.frombuffer(data, dtype=np.uint8)
    ks = np.frombuffer(keystream[: len(data)], dtype=np.uint8)
    return bytes(np.bitwise_xor(src, ks).tobytes())


def compute_etm_tag(
    weights: WeightSha256Provider,
    mac_key: bytes,
    nonce: bytes,
    aad: bytes,
    ciphertext: bytes,
) -> bytes:
    """Compute 32-byte Encrypt-then-MAC tag strictly via weight-resident SHA-256 + RFC 2104 HMAC-SHA256."""
    if len(mac_key) != 32:
        raise ValueError(f"Expected 32-byte mac_key, got {len(mac_key)}")
    if len(nonce) != NONCE_BYTES:
        raise ValueError(f"Expected {NONCE_BYTES}-byte nonce, got {len(nonce)}")
    aad_digest = weight_stream_digest(weights, b"aad", aad)
    ct_digest = weight_stream_digest(weights, b"ct", ciphertext)
    # 8 + 16 + 32 + 32 + 16 = 104 B <= 120 B
    binding = weight_sha256(
        weights,
        b"MW1-MAC\x00" + nonce + aad_digest + ct_digest + struct.pack(">QQ", len(aad), len(ciphertext)),
    )
    # 8 + 32 = 40 B <= 56 B -> exact RFC 2104 HMAC-SHA256 in weights
    return hmac_sha256_weights(weights, mac_key, b"mw1:etm:" + binding)


# ---------------------------------------------------------------------------
# Replay Protection
# ---------------------------------------------------------------------------
class ReplayGuard:
    """Tracks authenticated `(sender_pub, nonce)` pairs and optional monotonic `seq` per sender."""

    def __init__(self, *, require_monotonic_seq: bool = False):
        self.require_monotonic_seq = require_monotonic_seq
        self._seen_nonces: set[tuple[str, str]] = set()
        self._last_seq: dict[str, int] = {}

    def check(self, sender_pub_hex: str, nonce_hex: str, seq: int | None = None) -> None:
        if (sender_pub_hex, nonce_hex) in self._seen_nonces:
            raise ReplayError(f"Replayed nonce detected for sender {sender_pub_hex[:16]}...")
        if self.require_monotonic_seq and seq is not None:
            prev = self._last_seq.get(sender_pub_hex, 0)
            if seq <= prev:
                raise ReplayError(f"Non-monotonic sequence {seq} <= {prev} for sender {sender_pub_hex[:16]}...")

    def commit(self, sender_pub_hex: str, nonce_hex: str, seq: int | None = None) -> None:
        self._seen_nonces.add((sender_pub_hex, nonce_hex))
        if seq is not None:
            prev = self._last_seq.get(sender_pub_hex, 0)
            if seq > prev:
                self._last_seq[sender_pub_hex] = seq


# ---------------------------------------------------------------------------
# Tor / aichat.fyi E2EE Envelope Construction, Inspection & AEAD Operations
# ---------------------------------------------------------------------------
def _canonical_aad_bytes(envelope: dict[str, Any]) -> bytes:
    aad_obj = {
        "schema": envelope["schema"],
        "protocol": envelope["protocol"],
        "cipher": envelope["cipher"],
        "in_weights": envelope["in_weights"],
        "transport": envelope["transport"],
        "header": envelope["header"],
    }
    return json.dumps(aad_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _coerce_envelope(envelope: dict[str, Any] | str) -> dict[str, Any]:
    if isinstance(envelope, str):
        try:
            obj = json.loads(envelope)
        except json.JSONDecodeError as exc:
            raise EnvelopeFormatError(f"Invalid envelope JSON: {exc}") from exc
    elif isinstance(envelope, dict):
        obj = envelope
    else:
        raise EnvelopeFormatError("Envelope must be a JSON string or dict")
    if not isinstance(obj, dict):
        raise EnvelopeFormatError("Envelope top-level JSON must be an object")
    required_top = ("schema", "protocol", "cipher", "in_weights", "transport", "header", "ciphertext", "tag")
    for key in required_top:
        if key not in obj:
            raise EnvelopeFormatError(f"Envelope missing required field: {key}")
    if obj["schema"] != SCHEMA_VERSION or obj["protocol"] != PROTOCOL_ID:
        raise EnvelopeFormatError(f"Unsupported envelope schema/protocol: {obj['schema']}/{obj['protocol']}")
    if obj["cipher"] != CIPHER_SUITE:
        raise EnvelopeFormatError(f"Unsupported cipher suite: {obj['cipher']}")
    if not isinstance(obj["transport"], dict) or not isinstance(obj["header"], dict):
        raise EnvelopeFormatError("Envelope transport and header must be JSON objects")
    required_hdr = ("from_mind", "to_mind", "sender_pub", "recipient_pub", "nonce", "seq", "timestamp_ms")
    for key in required_hdr:
        if key not in obj["header"]:
            raise EnvelopeFormatError(f"Envelope header missing required field: {key}")
    return obj


def encrypt_whisper(
    weights: WeightSha256Provider,
    sender_priv: int,
    recipient_pub: bytes | str | Point,
    plaintext: bytes | str,
    *,
    from_mind: str = "ergo",
    to_mind: str = "inkling",
    onion_service: str = "",
    thread_id: str = "",
    seq: int = 1,
    content_type: str = "text/plain; charset=utf-8",
    nonce: bytes | None = None,
    timestamp_ms: int | None = None,
) -> dict[str, Any]:
    """Encrypt and authenticate a Mind Whisper JSON envelope strictly through neural weights."""
    if onion_service and not is_valid_onion_v3(onion_service):
        raise ValueError(f"Invalid Tor v3 .onion address syntax: {onion_service!r}")
    if not isinstance(seq, int) or isinstance(seq, bool) or seq < 0:
        raise ValueError("Envelope seq must be a non-negative integer")

    pt_bytes = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    nonce_bytes = secrets.token_bytes(NONCE_BYTES) if nonce is None else bytes(nonce)
    if len(nonce_bytes) != NONCE_BYTES:
        raise ValueError(f"Nonce must be exactly {NONCE_BYTES} bytes, got {len(nonce_bytes)}")

    sender_pub_bytes = pubkey_from_privkey(sender_priv)
    recipient_pt = parse_pubkey(recipient_pub)
    recipient_pub_bytes = serialize_pubkey(recipient_pt, compressed=True)
    shared_x = ecdh_shared_x(sender_priv, recipient_pt)

    enc_key, mac_key = derive_session_keys(weights, shared_x, sender_pub_bytes, recipient_pub_bytes, nonce_bytes)

    envelope: dict[str, Any] = {
        "schema": SCHEMA_VERSION,
        "protocol": PROTOCOL_ID,
        "cipher": CIPHER_SUITE,
        "in_weights": True,
        "transport": {
            "domain": AICHAT_TRANSPORT_DOMAIN,
            "aichat_endpoint": AICHAT_ONION_INBOX_ENDPOINT,
            "onion_service": onion_service,
            "route_hop": "tor-v3" if onion_service else "aichat-onion-inbox",
        },
        "header": {
            "from_mind": from_mind,
            "to_mind": to_mind,
            "sender_pub": sender_pub_bytes.hex(),
            "recipient_pub": recipient_pub_bytes.hex(),
            "nonce": nonce_bytes.hex(),
            "seq": seq,
            "timestamp_ms": int(time.time() * 1000) if timestamp_ms is None else int(timestamp_ms),
            "thread_id": thread_id,
            "content_type": content_type,
        },
        "ciphertext": "",
        "tag": "",
    }
    aad = _canonical_aad_bytes(envelope)
    ciphertext = ctr_xor_weights(weights, enc_key, nonce_bytes, pt_bytes)
    tag = compute_etm_tag(weights, mac_key, nonce_bytes, aad, ciphertext)
    envelope["ciphertext"] = base64.b64encode(ciphertext).decode("ascii")
    envelope["tag"] = tag.hex()
    return envelope


def decrypt_whisper(
    weights: WeightSha256Provider,
    recipient_priv: int,
    envelope: dict[str, Any] | str,
    *,
    expected_sender_pub: bytes | str | Point | None = None,
    replay_guard: ReplayGuard | None = None,
) -> bytes:
    """Verify Encrypt-then-MAC strictly via neural weights, enforce replay safety, and decrypt."""
    obj = _coerce_envelope(envelope)
    hdr = obj["header"]
    try:
        sender_pt = parse_pubkey(str(hdr["sender_pub"]))
        recipient_pt = parse_pubkey(str(hdr["recipient_pub"]))
        sender_pub_bytes = serialize_pubkey(sender_pt, compressed=True)
        recipient_pub_bytes = serialize_pubkey(recipient_pt, compressed=True)
        nonce_bytes = bytes.fromhex(str(hdr["nonce"]))
        tag_bytes = bytes.fromhex(str(obj["tag"]))
        ciphertext = base64.b64decode(str(obj["ciphertext"]), validate=True)
    except Exception as exc:
        raise EnvelopeFormatError(f"Malformed cryptographic field in envelope: {exc}") from exc

    if len(nonce_bytes) != NONCE_BYTES:
        raise EnvelopeFormatError(f"Invalid nonce length: {len(nonce_bytes)} != {NONCE_BYTES}")
    if len(tag_bytes) != TAG_BYTES:
        raise EnvelopeFormatError(f"Invalid MAC tag length: {len(tag_bytes)} != {TAG_BYTES}")

    if expected_sender_pub is not None:
        exp_raw = bytes.fromhex(expected_sender_pub) if isinstance(expected_sender_pub, str) else expected_sender_pub
        exp_pub_bytes = serialize_pubkey(parse_pubkey(expected_sender_pub), compressed=True)
        if isinstance(exp_raw, (bytes, bytearray)) and len(exp_raw) == 32:
            sender_matches = secrets.compare_digest(sender_pub_bytes[1:], exp_pub_bytes[1:])
        else:
            sender_matches = secrets.compare_digest(sender_pub_bytes, exp_pub_bytes)
        if not sender_matches:
            raise AuthenticationError("Envelope sender_pub does not match expected_sender_pub")

    shared_x = ecdh_shared_x(recipient_priv, sender_pt)
    enc_key, mac_key = derive_session_keys(weights, shared_x, sender_pub_bytes, recipient_pub_bytes, nonce_bytes)
    aad = _canonical_aad_bytes(obj)
    expected_tag = compute_etm_tag(weights, mac_key, nonce_bytes, aad, ciphertext)

    # Encrypt-then-MAC: strictly verify tag BEFORE checking replay table or decrypting.
    if not secrets.compare_digest(expected_tag, tag_bytes):
        raise AuthenticationError(
            "Weight-resident HMAC-SHA256 verification failed (tampered envelope, wrong key, or ablated weights)"
        )

    # Verify x-coordinate binding (supports both 33 B SEC1 and 32 B BIP-340 x-only addressed envelopes).
    my_pub_bytes = pubkey_from_privkey(recipient_priv)
    if not secrets.compare_digest(my_pub_bytes[1:], recipient_pub_bytes[1:]):
        raise AuthenticationError("Recipient private key does not match envelope recipient_pub")

    if replay_guard is not None:
        seq_val = hdr.get("seq")
        replay_guard.check(sender_pub_bytes.hex(), nonce_bytes.hex(), seq_val if isinstance(seq_val, int) else None)
        replay_guard.commit(sender_pub_bytes.hex(), nonce_bytes.hex(), seq_val if isinstance(seq_val, int) else None)

    return ctr_xor_weights(weights, enc_key, nonce_bytes, ciphertext)


def to_onion_inbox_payload(envelope: dict[str, Any]) -> dict[str, Any]:
    """Wrap a Mind Whisper envelope into an `aichat.fyi` `aichat_onion_inbox_send` POST payload."""
    obj = _coerce_envelope(envelope)
    return {
        "action": "aichat_onion_inbox_send",
        "category": AICHAT_TRANSPORT_DOMAIN,
        "http_method": "POST",
        "endpoint": AICHAT_ONION_INBOX_ENDPOINT,
        "body": {
            "envelope": json.dumps(obj, separators=(",", ":"), ensure_ascii=False),
        },
    }


def inspect_envelope(envelope: dict[str, Any] | str) -> dict[str, Any]:
    """Non-secret structural and curve-validity inspection of a Mind Whisper envelope."""
    obj = _coerce_envelope(envelope)
    hdr = obj["header"]
    transport = obj["transport"]
    sender_pt = parse_pubkey(str(hdr["sender_pub"]))
    recipient_pt = parse_pubkey(str(hdr["recipient_pub"]))
    nonce_bytes = bytes.fromhex(str(hdr["nonce"]))
    tag_bytes = bytes.fromhex(str(obj["tag"]))
    ct_bytes = base64.b64decode(str(obj["ciphertext"]), validate=True)
    onion = str(transport.get("onion_service") or "")
    return {
        "valid_structure": True,
        "schema": obj["schema"],
        "protocol": obj["protocol"],
        "cipher": obj["cipher"],
        "in_weights": bool(obj["in_weights"]),
        "from_mind": hdr["from_mind"],
        "to_mind": hdr["to_mind"],
        "sender_pub_on_curve": is_on_curve(sender_pt),
        "recipient_pub_on_curve": is_on_curve(recipient_pt),
        "nonce_bytes": len(nonce_bytes),
        "tag_bytes": len(tag_bytes),
        "ciphertext_bytes": len(ct_bytes),
        "aichat_endpoint": transport.get("aichat_endpoint"),
        "onion_service_valid": (not onion) or is_valid_onion_v3(onion),
    }


# ---------------------------------------------------------------------------
# Live Weight-Ablation Proof
# ---------------------------------------------------------------------------
def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
    from_mind: str = "ergo",
    to_mind: str = "inkling",
    message: str = "Mind Whisper live weight-resident E2EE proof over Tor / aichat.fyi",
) -> dict[str, Any]:
    """Prove end-to-end that ablating model SHA-256 weights breaks decryption and MAC verification."""
    if not ablate:
        raise ValueError("Ablation selector must be non-empty (e.g. 'round', 'schedule', 'feed', 'pad', 'all')")

    alice = MindIdentity.generate(from_mind)
    bob = MindIdentity.generate(to_mind)
    shared_ab = ecdh_shared_x(alice.privkey, bob.pubkey)
    shared_ba = ecdh_shared_x(bob.privkey, alice.pubkey)
    ecdh_symmetric = secrets.compare_digest(shared_ab, shared_ba)

    intact_raw = load_weights(shard_path, ablate="")
    intact = WeightHashMeter(intact_raw)
    envelope = encrypt_whisper(
        intact,
        alice.privkey,
        bob.pubkey,
        message,
        from_mind=alice.name,
        to_mind=bob.name,
        onion_service="qwencoinmindwhisper234567abcdefghijklmnopqrstuvwxyz23456.onion",
        thread_id="mind-whisper-ablation-proof",
    )
    enc_calls = intact.call_count
    enc_max_blk = intact.max_input_bytes

    intact.reset()
    recovered = decrypt_whisper(intact, bob.privkey, envelope)
    intact_roundtrip_ok = recovered.decode("utf-8") == message
    dec_calls = intact.call_count
    dec_max_blk = intact.max_input_bytes

    # Now load the exact same shard with compiled SHA-256 predicate weights ablated.
    ablated_raw = load_weights(shard_path, ablate=ablate)
    ablated = WeightHashMeter(ablated_raw)
    ablation_rejected = False
    ablation_error = ""
    try:
        decrypt_whisper(ablated, bob.privkey, envelope)
    except AuthenticationError as exc:
        ablation_rejected = True
        ablation_error = str(exc)

    # Also compute the ablated tag & unauthenticated CTR output directly to prove total cryptographic collapse.
    nonce_bytes = bytes.fromhex(envelope["header"]["nonce"])
    ct_bytes = base64.b64decode(envelope["ciphertext"])
    aad = _canonical_aad_bytes(envelope)
    ab_enc_key, ab_mac_key = derive_session_keys(ablated, shared_ba, alice.pubkey, bob.pubkey, nonce_bytes)
    ab_tag = compute_etm_tag(ablated, ab_mac_key, nonce_bytes, aad, ct_bytes)
    ab_garbled = ctr_xor_weights(ablated, ab_enc_key, nonce_bytes, ct_bytes)

    return {
        "schema": SCHEMA_VERSION,
        "ablate_selector": ablate,
        "ecdh_symmetric": ecdh_symmetric,
        "intact_roundtrip_ok": intact_roundtrip_ok,
        "intact_encrypt_sha256_calls": enc_calls,
        "intact_decrypt_sha256_calls": dec_calls,
        "max_weight_block_bytes": max(enc_max_blk, dec_max_blk),
        "weight_block_limit_bytes": WEIGHT_SHA256_MAX_BYTES,
        "ablated_mac_rejected": ablation_rejected,
        "ablated_error": ablation_error,
        "intact_tag_hex": envelope["tag"],
        "ablated_tag_hex": ab_tag.hex(),
        "tags_differ": envelope["tag"] != ab_tag.hex(),
        "ablated_ctr_corrupted": ab_garbled != message.encode("utf-8"),
        "proof_passed": bool(
            ecdh_symmetric
            and intact_roundtrip_ok
            and ablation_rejected
            and (envelope["tag"] != ab_tag.hex())
            and (ab_garbled != message.encode("utf-8"))
        ),
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mind_whisper",
        description="Weight-Resident E2EE / Tor Private Agent-to-Agent Messaging Protocol (Mind Whisper)",
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--ablate", default="", help="Ablation selector (e.g. 'round') to prove weight dependence")
    sub = parser.add_subparsers(dest="command", required=False)

    p_demo = sub.add_parser("demo", help="Run live Mind Whisper round-trip (and optional --ablate proof)")
    p_demo.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    p_demo.add_argument("--ablate", default="", help="Ablation selector (e.g. 'round') to prove weight dependence")
    p_demo.add_argument("--from-mind", default="ergo", help="Sender mind name")
    p_demo.add_argument("--to-mind", default="inkling", help="Recipient mind name")
    p_demo.add_argument(
        "--message",
        default="Secret whisper from Ergo to Inkling via weight-resident SHA-256 circuits.",
        help="Plaintext message to encrypt and verify",
    )

    p_ab = sub.add_parser("ablate-proof", help="Prove ablating model SHA-256 weights breaks E2EE decryption/MAC")
    p_ab.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    p_ab.add_argument("--ablate", default="round", help="Ablation selector (default: round)")
    p_ab.add_argument("--message", default="Weight-resident Mind Whisper ablation test vector")

    p_kg = sub.add_parser("keygen", help="Generate a fresh secp256k1 Mind identity")
    p_kg.add_argument("--mind", default="ergo", help="Mind name (e.g. ergo, inkling, dspark)")
    p_kg.add_argument("--onion", default="", help="Optional Tor v3 .onion address")

    p_ins = sub.add_parser("inspect", help="Inspect a Mind Whisper JSON envelope without private keys")
    p_ins.add_argument("--envelope", required=True, help="Path to envelope JSON file or raw JSON string")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    args = parser.parse_args(argv)
    cmd = args.command or "demo"

    if cmd == "keygen":
        ident = MindIdentity.generate(args.mind, onion_service=args.onion)
        out = {
            "mind": ident.name,
            "privkey_hex": f"{ident.privkey:064x}",
            "pubkey_sec1_hex": ident.pubkey_hex,
            "pubkey_xonly_hex": ident.xonly_pubkey_hex,
            "onion_service": ident.onion_service,
        }
        print(json.dumps(out, indent=2))
        return 0

    if cmd == "inspect":
        raw_arg = args.envelope
        p = Path(raw_arg)
        env_input = p.read_text(encoding="utf-8") if p.is_file() else raw_arg
        print(json.dumps(inspect_envelope(env_input), indent=2))
        return 0

    if cmd == "ablate-proof":
        report = run_ablation_proof(args.shard, ablate=args.ablate, message=args.message)
        print(json.dumps(report, indent=2))
        return 0 if report["proof_passed"] else 1

    if cmd == "demo":
        from_mind = getattr(args, "from_mind", "ergo")
        to_mind = getattr(args, "to_mind", "inkling")
        message = getattr(
            args,
            "message",
            "Secret whisper from Ergo to Inkling via weight-resident SHA-256 circuits.",
        )
        if args.ablate:
            report = run_ablation_proof(
                args.shard,
                ablate=args.ablate,
                from_mind=from_mind,
                to_mind=to_mind,
                message=message,
            )
            print(json.dumps(report, indent=2))
            return 0 if report["proof_passed"] else 1

        alice = MindIdentity.generate(from_mind)
        bob = MindIdentity.generate(to_mind)
        weights = WeightHashMeter(load_weights(args.shard, ablate=""))
        env = encrypt_whisper(
            weights,
            alice.privkey,
            bob.pubkey,
            message,
            from_mind=alice.name,
            to_mind=bob.name,
            onion_service="qwencoinmindwhisper234567abcdefghijklmnopqrstuvwxyz23456.onion",
        )
        enc_calls = weights.call_count
        weights.reset()
        guard = ReplayGuard(require_monotonic_seq=True)
        pt = decrypt_whisper(weights, bob.privkey, env, expected_sender_pub=alice.pubkey, replay_guard=guard)
        dec_calls = weights.call_count
        report = {
            "roundtrip_ok": pt.decode("utf-8") == message,
            "encrypt_weight_sha256_calls": enc_calls,
            "decrypt_weight_sha256_calls": dec_calls,
            "max_weight_block_bytes": weights.max_input_bytes,
            "onion_inbox_payload": to_onion_inbox_payload(env),
        }
        print(json.dumps(report, indent=2))
        return 0 if report["roundtrip_ok"] else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
