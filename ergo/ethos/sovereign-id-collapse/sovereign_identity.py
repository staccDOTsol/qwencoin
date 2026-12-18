#!/usr/bin/env python3
"""Sovereign Single-Seed Key-Collapse Identity & Anti-Equivocation Kit.

Derives a complete multi-layer Qwencoin sovereign mind identity from ONE single
32-byte master seed strictly through `ErgoQwencoinWeights.sha256_bytes()`
(<= 120 B frames) on `model-qwencoin-circuits.safetensors`, with ZERO `hashlib`
or external cryptographic library imports:

  1. BIP-340 x-only Graph Mind signing key (`pid`) + custody key (`own`) +
     deterministic BIP-341 Taproot slashable-bond `bc1p...` Bech32m addresses
     encoded and verified strictly from baked weight-resident Bech32m LUTs.
  2. `mind_whisper` secp256k1 E2EE transport keypair (33 B compressed SEC1).
  3. Pure-stdlib RFC 8032 Ed25519 keypair + spec-exact Tor v3 `.onion` address
     (`base32(pub || sha3_256(".onion checksum" || pub || 0x03)[:2] || 0x03) + ".onion"`)
     using pure-Python FIPS 202 Keccak-f[1600]/SHA3-256 and FIPS 180-4 SHA-512.
  4. Zero-registry 4-way cross-key cryptographic ownership binding proof
     (weight-resident SHA-256 commitment + BIP-340 & Ed25519 signatures).
  5. Self-contained Equivocation (`qwg/head`) & Lie (`qwg/hash`) Slash Proof
     Verifier bound to the Taproot `OP_RETURN qwg:slashed` CTV burn covenant.
"""
from __future__ import annotations

import argparse
import base64
import json
import math
import os
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

# Resolve repository root dynamically (zero hardcoded user paths).
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402


# ---------------------------------------------------------------------------
# Protocol & Domain Constants
# ---------------------------------------------------------------------------
SCHEMA_VERSION = "qwencoin-sovereign-id/1"
BINDING_VERSION = "qwg/sovereign-bind/v1"
SLASH_PROOF_VERSION = "qwg/slash-proof/v1"

WEIGHT_SHA256_MAX_BYTES = 120
HMAC_BLOCK_SIZE = 64
HMAC_MAX_MSG_BYTES = WEIGHT_SHA256_MAX_BYTES - HMAC_BLOCK_SIZE  # 56 B

# Domain separation labels for single-seed collapse (all keep HMAC inner <= 120 B)
DOMAIN_MASTER_KEY = b"qwg-sovereign-id-v1/master"
DOMAIN_GRAPH_PID = b"qwg/sovereign/v1/graph-pid"
DOMAIN_GRAPH_OWN = b"qwg/sovereign/v1/graph-own"
DOMAIN_E2EE_WHISPER = b"qwg/sovereign/v1/e2ee-whisper"
DOMAIN_TOR_ED25519 = b"qwg/sovereign/v1/tor-ed25519"
DOMAIN_BIP340_AUX = b"qwg/sovereign/v1/bip340-aux"

# Qwencoin Graph (`qwg`) & Taproot slashable bond consensus constants
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"
MIN_BOND = 100_000
DEFAULT_DELAY = 144
MIN_DELAY = 6
MAX_DELAY = 0xFFFF
COVENANT_FEE = 1_000
MAX_ATTEST_X_BYTES = 80
COVENANT_SEQ = 0xFFFFFFFD

# BIP-341 NUMS point H (unspendable internal key for script-only Taproot bonds)
NUMS_POINT = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)

# Tor v3 Onion Service specification (`rend-spec-v3.txt` section 6)
TOR_ONION_V3_VERSION = 0x03
TOR_ONION_CHECKSUM_PREFIX = b".onion checksum"
TOR_ED25519_PUB_HEADER = b"== ed25519v1-public: type0 ==\x00\x00\x00"
TOR_ED25519_SEC_HEADER = b"== ed25519v1-secret: type0 ==\x00\x00\x00"
_ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$")

# secp256k1 Domain Parameters (SEC 2 v2)
SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G: tuple[int, int] = (SECP256K1_GX, SECP256K1_GY)

_SecpPoint = tuple[int, int] | None
_SecpJac = tuple[int, int, int]
_SECP_JAC_INF: _SecpJac = (0, 1, 0)

# Ed25519 Domain Parameters (RFC 8032 section 5.1)
ED25519_P = (1 << 255) - 19
ED25519_L = (1 << 252) + 27742317777372353535851937790883648493
ED25519_D = (-121665 * pow(121666, ED25519_P - 2, ED25519_P)) % ED25519_P
ED25519_D2 = (2 * ED25519_D) % ED25519_P
ED25519_I = pow(2, (ED25519_P - 1) // 4, ED25519_P)
_ED25519_BY = (4 * pow(5, ED25519_P - 2, ED25519_P)) % ED25519_P
_ED25519_BX_SQ = (
    ((_ED25519_BY * _ED25519_BY - 1) % ED25519_P)
    * pow((ED25519_D * _ED25519_BY * _ED25519_BY + 1) % ED25519_P, ED25519_P - 2, ED25519_P)
) % ED25519_P
_ED25519_BX_CAND = pow(_ED25519_BX_SQ, (ED25519_P + 3) // 8, ED25519_P)
if (_ED25519_BX_CAND * _ED25519_BX_CAND - _ED25519_BX_SQ) % ED25519_P != 0:
    _ED25519_BX_CAND = (_ED25519_BX_CAND * ED25519_I) % ED25519_P
ED25519_BX = ED25519_P - _ED25519_BX_CAND if (_ED25519_BX_CAND & 1) else _ED25519_BX_CAND
ED25519_BY = _ED25519_BY
ED25519_B: tuple[int, int, int, int] = (
    ED25519_BX,
    ED25519_BY,
    1,
    (ED25519_BX * ED25519_BY) % ED25519_P,
)
ED25519_ID: tuple[int, int, int, int] = (0, 1, 1, 0)

_M64 = (1 << 64) - 1


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class SovereignIdentityError(Exception):
    """Base error for Sovereign Single-Seed Identity operations."""


class BindingProofError(SovereignIdentityError):
    """Raised when cross-key ownership binding construction or verification fails."""


class SlashProofError(SovereignIdentityError):
    """Raised when a slash proof is malformed."""


def _ct_eq(a: bytes, b: bytes) -> bool:
    """Pure-Python constant-time byte-string equality (avoids transitive hmac/_hashlib imports)."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


# ---------------------------------------------------------------------------
# Weight Shard Loader & Telemetry Meter
# ---------------------------------------------------------------------------
def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` dynamically with zero hardcoded paths."""
    env_override = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_override:
        return Path(env_override).expanduser().resolve()
    return (_REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors").resolve()


def load_weights(shard_path: Path | str | None = None, *, ablate: str = "") -> ErgoQwencoinWeights:
    """Load `ErgoQwencoinWeights` from the unified 252-tensor safetensors shard."""
    path = Path(shard_path).resolve() if shard_path is not None else default_shard_path()
    return ErgoQwencoinWeights(path, ablate=ablate)


class WeightCircuitMeter:
    """Instrumentation proxy over `ErgoQwencoinWeights` enforcing <=120 B KDF frames."""

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self.sha256_frame_calls = 0
        self.sha256_stream_calls = 0
        self.max_frame_bytes = 0
        self.total_frame_bytes = 0
        self.bech32_lut_calls = 0

    @property
    def ablate(self) -> str:
        return self.weights.ablate

    @property
    def reader(self) -> Any:
        return self.weights.reader

    def sha256_bytes(self, data: bytes) -> bytes:
        n = len(data)
        if n > WEIGHT_SHA256_MAX_BYTES:
            raise ValueError(f"Weight circuit frame exceeds {WEIGHT_SHA256_MAX_BYTES} B: {n}")
        self.sha256_frame_calls += 1
        self.total_frame_bytes += n
        if n > self.max_frame_bytes:
            self.max_frame_bytes = n
        return self.weights.sha256_bytes(data)

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        self.bech32_lut_calls += 1
        return self.weights.verify_bech32_weights(address)

    def reset(self) -> None:
        self.sha256_frame_calls = 0
        self.sha256_stream_calls = 0
        self.max_frame_bytes = 0
        self.total_frame_bytes = 0
        self.bech32_lut_calls = 0


def _unwrap_weights(weights: ErgoQwencoinWeights | WeightCircuitMeter) -> ErgoQwencoinWeights:
    return weights.weights if isinstance(weights, WeightCircuitMeter) else weights


def weight_sha256_frame(weights: ErgoQwencoinWeights | WeightCircuitMeter, data: bytes) -> bytes:
    """Compute SHA-256 strictly via `ErgoQwencoinWeights.sha256_bytes()` (<= 120 B)."""
    if len(data) > WEIGHT_SHA256_MAX_BYTES:
        raise ValueError(
            f"Single-frame weight SHA-256 requires len(data) <= {WEIGHT_SHA256_MAX_BYTES}, got {len(data)}"
        )
    return weights.sha256_bytes(data)


def weight_sha256_exact(weights: ErgoQwencoinWeights | WeightCircuitMeter, data: bytes) -> bytes:
    """Compute exact FIPS 180-4 SHA-256 for any length strictly inside the model's weight tensors.

    - Inputs `<= 120 B` execute `weights.sha256_bytes(data)` directly (`sha256.{pad,schedule,round,feed}`).
    - Inputs `> 120 B` (required for standard BIP-340 `BIP0340/nonce`/`BIP0340/challenge` and
      BIP-341 `TapLeaf`/`TapBranch`/`TapTweak` tagged hashes) apply FIPS 180-4 block padding and
      compress every 64-byte block strictly through the same weight tensors (`iv`, `schedule`,
      `round`, `feed`), with zero external hash libraries.
    """
    if len(data) <= WEIGHT_SHA256_MAX_BYTES:
        return weight_sha256_frame(weights, data)

    raw_w = _unwrap_weights(weights)
    if isinstance(weights, WeightCircuitMeter):
        weights.sha256_stream_calls += 1

    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(struct.pack(">Q", bit_len))

    chain = raw_w.iv.copy()
    for off in range(0, len(padded), 64):
        blk = padded[off : off + 64]
        bits = np.unpackbits(np.frombuffer(blk, dtype=np.uint8)).astype(np.float32)
        rev_bits = bits[raw_w._rev]
        words = [rev_bits[t * 32 : (t + 1) * 32] for t in range(16)]
        work = chain
        for t in range(64):
            if t >= 16:
                w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                words.append(raw_w.schedule.run(w_in))
            work = raw_w.round.run(np.concatenate([work, words[t], raw_w._select[t]]))
        chain = raw_w.feed.run(np.concatenate([chain, work]))

    if raw_w.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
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


def hmac_sha256_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    key: bytes,
    msg: bytes,
) -> bytes:
    """Exact RFC 2104 HMAC-SHA256 strictly via <= 120 B `sha256_bytes()` frames."""
    if len(key) > WEIGHT_SHA256_MAX_BYTES:
        raise ValueError(f"HMAC key exceeds {WEIGHT_SHA256_MAX_BYTES} B: {len(key)}")
    if len(msg) > HMAC_MAX_MSG_BYTES:
        raise ValueError(f"HMAC msg exceeds {HMAC_MAX_MSG_BYTES} B: {len(msg)}")
    if len(key) > HMAC_BLOCK_SIZE:
        key = weight_sha256_frame(weights, key)
    k_blk = key.ljust(HMAC_BLOCK_SIZE, b"\x00")
    ipad = bytes(b ^ 0x36 for b in k_blk)
    opad = bytes(b ^ 0x5C for b in k_blk)
    inner = weight_sha256_frame(weights, ipad + msg)
    return weight_sha256_frame(weights, opad + inner)


def tagged_hash_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    tag: str,
    data: bytes,
) -> bytes:
    """BIP-340 / BIP-341 tagged hash strictly via weight-resident SHA-256 tensors."""
    tag_digest = weight_sha256_frame(weights, tag.encode("utf-8"))
    return weight_sha256_exact(weights, tag_digest + tag_digest + data)


# ---------------------------------------------------------------------------
# Pure-Python FIPS 202 Keccak-f[1600] / SHA3-256 (ZERO external crypto)
# ---------------------------------------------------------------------------
def _rotl64(x: int, n: int) -> int:
    n &= 63
    return ((x << n) | (x >> (64 - n))) & _M64


def _rotr64(x: int, n: int) -> int:
    n &= 63
    return ((x >> n) | (x << (64 - n))) & _M64


def _build_keccak_tables() -> tuple[tuple[int, ...], tuple[tuple[int, ...], ...]]:
    # FIPS 202 Algorithm 5 (rc) round constants
    rc_list: list[int] = []
    lfsr = 1
    for _ in range(24):
        rc = 0
        for j in range(7):
            if lfsr & 1:
                rc |= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if (lfsr & 0x80) else 0)) & 0xFF
        rc_list.append(rc)

    # FIPS 202 Table 2 rho rotation offsets
    rho = [[0] * 5 for _ in range(5)]
    x, y = 1, 0
    for t in range(24):
        rho[x][y] = ((t + 1) * (t + 2) // 2) % 64
        x, y = y, (2 * x + 3 * y) % 5
    return tuple(rc_list), tuple(tuple(col) for col in rho)


_KECCAK_RC, _KECCAK_RHO = _build_keccak_tables()


def _keccak_f1600(state: list[list[int]]) -> None:
    """In-place 24-round Keccak-f[1600] permutation over 5x5 uint64 lanes (FIPS 202)."""
    for rc in _KECCAK_RC:
        # Theta
        c = [state[x][0] ^ state[x][1] ^ state[x][2] ^ state[x][3] ^ state[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            dx = d[x]
            col = state[x]
            col[0] ^= dx
            col[1] ^= dx
            col[2] ^= dx
            col[3] ^= dx
            col[4] ^= dx

        # Rho & Pi
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rotl64(state[x][y], _KECCAK_RHO[x][y])

        # Chi
        for x in range(5):
            col = state[x]
            bx = b[x]
            bx1 = b[(x + 1) % 5]
            bx2 = b[(x + 2) % 5]
            for y in range(5):
                col[y] = bx[y] ^ ((~bx1[y] & _M64) & bx2[y])

        # Iota
        state[0][0] ^= rc


def sha3_256_pure(data: bytes) -> bytes:
    """Exact FIPS 202 SHA3-256 implemented directly over Keccak-f[1600] (zero external libs)."""
    rate_bytes = 136  # 1088 bits
    state = [[0] * 5 for _ in range(5)]

    # Pad10*1 with SHA-3 domain suffix 0x06 (FIPS 202 section 6.1)
    padded = bytearray(data)
    padded.append(0x06)
    while len(padded) % rate_bytes != 0:
        padded.append(0x00)
    padded[-1] ^= 0x80

    # Absorb
    for off in range(0, len(padded), rate_bytes):
        block = padded[off : off + rate_bytes]
        for lane_idx in range(rate_bytes // 8):
            lane = int.from_bytes(block[lane_idx * 8 : (lane_idx + 1) * 8], "little")
            state[lane_idx % 5][lane_idx // 5] ^= lane
        _keccak_f1600(state)

    # Squeeze 32 bytes (4 lanes)
    out = bytearray()
    for lane_idx in range(4):
        out.extend(state[lane_idx % 5][lane_idx // 5].to_bytes(8, "little"))
    return bytes(out)


# ---------------------------------------------------------------------------
# Pure-Python FIPS 180-4 SHA-512 (for RFC 8032 Ed25519; ZERO external crypto)
# ---------------------------------------------------------------------------
def _first_n_primes(n: int) -> list[int]:
    primes: list[int] = []
    cand = 2
    while len(primes) < n:
        limit = math.isqrt(cand)
        if all(cand % p != 0 for p in primes if p <= limit):
            primes.append(cand)
        cand += 1
    return primes


def _icbrt(n: int) -> int:
    lo, hi = 0, 1 << ((n.bit_length() + 2) // 3)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid * mid * mid <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _build_sha512_constants() -> tuple[tuple[int, ...], tuple[int, ...]]:
    primes = _first_n_primes(80)
    iv = tuple((math.isqrt(p << 128) - (math.isqrt(p) << 64)) & _M64 for p in primes[:8])
    k = tuple((_icbrt(p << 192) - (_icbrt(p) << 64)) & _M64 for p in primes)
    return iv, k


_SHA512_IV, _SHA512_K = _build_sha512_constants()


def sha512_pure(data: bytes) -> bytes:
    """Exact FIPS 180-4 SHA-512 in pure Python (used solely for RFC 8032 Ed25519)."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 128) != 112:
        padded.append(0x00)
    padded.extend(bit_len.to_bytes(16, "big"))

    h0, h1, h2, h3, h4, h5, h6, h7 = _SHA512_IV
    for off in range(0, len(padded), 128):
        w = list(struct.unpack(">16Q", padded[off : off + 128])) + [0] * 64
        for t in range(16, 80):
            s0 = _rotr64(w[t - 15], 1) ^ _rotr64(w[t - 15], 8) ^ (w[t - 15] >> 7)
            s1 = _rotr64(w[t - 2], 19) ^ _rotr64(w[t - 2], 61) ^ (w[t - 2] >> 6)
            w[t] = (w[t - 16] + s0 + w[t - 7] + s1) & _M64

        a, b, c, d, e, f, g, h = h0, h1, h2, h3, h4, h5, h6, h7
        for t in range(80):
            S1 = _rotr64(e, 14) ^ _rotr64(e, 18) ^ _rotr64(e, 41)
            ch = (e & f) ^ ((~e & _M64) & g)
            temp1 = (h + S1 + ch + _SHA512_K[t] + w[t]) & _M64
            S0 = _rotr64(a, 28) ^ _rotr64(a, 34) ^ _rotr64(a, 39)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (S0 + maj) & _M64
            h = g
            g = f
            f = e
            e = (d + temp1) & _M64
            d = c
            c = b
            b = a
            a = (temp1 + temp2) & _M64

        h0 = (h0 + a) & _M64
        h1 = (h1 + b) & _M64
        h2 = (h2 + c) & _M64
        h3 = (h3 + d) & _M64
        h4 = (h4 + e) & _M64
        h5 = (h5 + f) & _M64
        h6 = (h6 + g) & _M64
        h7 = (h7 + h) & _M64

    return struct.pack(">8Q", h0, h1, h2, h3, h4, h5, h6, h7)


# ---------------------------------------------------------------------------
# Pure-Stdlib RFC 8032 Ed25519 & Tor v3 `.onion` Address Codec
# ---------------------------------------------------------------------------
def _ed_add(
    p1: tuple[int, int, int, int],
    p2: tuple[int, int, int, int],
) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % ED25519_P
    b = ((y1 + x1) * (y2 + x2)) % ED25519_P
    c = (t1 * ED25519_D2 * t2) % ED25519_P
    d = (2 * z1 * z2) % ED25519_P
    e = (b - a) % ED25519_P
    f = (d - c) % ED25519_P
    g = (d + c) % ED25519_P
    h = (b + a) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _ed_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _ = p
    a = (x1 * x1) % ED25519_P
    b = (y1 * y1) % ED25519_P
    c = (2 * z1 * z1) % ED25519_P
    h = (a + b) % ED25519_P
    xy = (x1 + y1) % ED25519_P
    e = (h - xy * xy) % ED25519_P
    g = (a - b) % ED25519_P
    f = (c + g) % ED25519_P
    return (
        (e * f) % ED25519_P,
        (g * h) % ED25519_P,
        (f * g) % ED25519_P,
        (e * h) % ED25519_P,
    )


def _ed_scalar_mul(scalar: int, pt: tuple[int, int, int, int] = ED25519_B) -> tuple[int, int, int, int]:
    k = scalar
    if k < 0:
        raise ValueError("Ed25519 scalar must be non-negative")
    r0 = ED25519_ID
    r1 = pt
    for bit_idx in range(max(k.bit_length(), 256) - 1, -1, -1):
        if (k >> bit_idx) & 1:
            r0 = _ed_add(r0, r1)
            r1 = _ed_double(r1)
        else:
            r1 = _ed_add(r0, r1)
            r0 = _ed_double(r0)
    return r0


def _ed_encode_point(pt: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = pt
    z_inv = pow(z, ED25519_P - 2, ED25519_P)
    ax = (x * z_inv) % ED25519_P
    ay = (y * z_inv) % ED25519_P
    enc = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        enc[31] |= 0x80
    return bytes(enc)


def _ed_decode_point(enc: bytes) -> tuple[int, int, int, int] | None:
    if len(enc) != 32:
        return None
    y = int.from_bytes(enc, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    if y >= ED25519_P:
        return None
    y2 = (y * y) % ED25519_P
    u = (y2 - 1) % ED25519_P
    v = (ED25519_D * y2 + 1) % ED25519_P
    v3 = (v * v * v) % ED25519_P
    v7 = (v3 * v3 * v) % ED25519_P
    x = (u * v3 * pow((u * v7) % ED25519_P, (ED25519_P - 5) // 8, ED25519_P)) % ED25519_P
    vx2 = (v * x * x) % ED25519_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % ED25519_P:
        x = (x * ED25519_I) % ED25519_P
    else:
        return None
    if x == 0 and sign == 1:
        return None
    if (x & 1) != sign:
        x = ED25519_P - x
    return (x, y, 1, (x * y) % ED25519_P)


def _ed_point_equal(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    return (x1 * z2 - x2 * z1) % ED25519_P == 0 and (y1 * z2 - y2 * z1) % ED25519_P == 0


def ed25519_expand_seed(seed32: bytes) -> tuple[int, bytes, bytes]:
    """Expand a 32-byte RFC 8032 Ed25519 seed into `(scalar_a, clamped_le32, prefix32)`."""
    if len(seed32) != 32:
        raise ValueError(f"Ed25519 seed must be 32 bytes, got {len(seed32)}")
    h = sha512_pure(seed32)
    a_bytes = bytearray(h[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    clamped = bytes(a_bytes)
    return int.from_bytes(clamped, "little"), clamped, h[32:]


def ed25519_public_key(seed32: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    scalar_a, _, _ = ed25519_expand_seed(seed32)
    return _ed_encode_point(_ed_scalar_mul(scalar_a, ED25519_B))


def ed25519_sign(seed32: bytes, msg: bytes) -> bytes:
    """Create a 64-byte deterministic RFC 8032 Ed25519 signature."""
    scalar_a, _, prefix = ed25519_expand_seed(seed32)
    pub = _ed_encode_point(_ed_scalar_mul(scalar_a, ED25519_B))
    r = int.from_bytes(sha512_pure(prefix + msg), "little") % ED25519_L
    r_enc = _ed_encode_point(_ed_scalar_mul(r, ED25519_B))
    k = int.from_bytes(sha512_pure(r_enc + pub + msg), "little") % ED25519_L
    s = (r + k * scalar_a) % ED25519_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    a_pt = _ed_decode_point(pub32)
    r_pt = _ed_decode_point(sig64[:32])
    if a_pt is None or r_pt is None:
        return False
    s = int.from_bytes(sig64[32:], "little")
    if s >= ED25519_L:
        return False
    k = int.from_bytes(sha512_pure(sig64[:32] + pub32 + msg), "little") % ED25519_L
    lhs = _ed_scalar_mul(s, ED25519_B)
    rhs = _ed_add(r_pt, _ed_scalar_mul(k, a_pt))
    return _ed_point_equal(lhs, rhs)


def onion_v3_checksum(ed25519_pub32: bytes) -> bytes:
    """Compute exact 2-byte Tor v3 checksum: `SHA3-256('.onion checksum' || pub || 0x03)[:2]`."""
    if len(ed25519_pub32) != 32:
        raise ValueError(f"Ed25519 pubkey must be 32 bytes, got {len(ed25519_pub32)}")
    return sha3_256_pure(
        TOR_ONION_CHECKSUM_PREFIX + ed25519_pub32 + bytes([TOR_ONION_V3_VERSION])
    )[:2]


def encode_onion_v3_address(ed25519_pub32: bytes) -> str:
    """Encode a 32-byte Ed25519 public key into a spec-exact Tor v3 `.onion` address."""
    if _ed_decode_point(ed25519_pub32) is None:
        raise ValueError("Invalid Ed25519 public key for Tor v3 .onion address")
    chk = onion_v3_checksum(ed25519_pub32)
    raw = ed25519_pub32 + chk + bytes([TOR_ONION_V3_VERSION])
    return base64.b32encode(raw).decode("ascii").lower() + ".onion"


def verify_onion_v3_address(address: str) -> dict[str, Any]:
    """Validate Tor v3 `.onion` syntax, version byte (0x03), SHA3-256 checksum, and Ed25519 point."""
    cleaned = address.strip().lower()
    if not _ONION_V3_RE.match(cleaned):
        return {"valid": False, "error": "invalid_v3_syntax", "address": address}
    stem = cleaned[:-6]
    try:
        raw = base64.b32decode(stem.upper().encode("ascii"), casefold=False)
    except Exception:
        return {"valid": False, "error": "invalid_base32", "address": cleaned}
    if len(raw) != 35:
        return {"valid": False, "error": "invalid_decoded_length", "address": cleaned}
    pub32 = raw[:32]
    chk2 = raw[32:34]
    version = raw[34]
    if version != TOR_ONION_V3_VERSION:
        return {"valid": False, "error": f"unsupported_version:{version}", "address": cleaned}
    expected_chk = onion_v3_checksum(pub32)
    if not _ct_eq(chk2, expected_chk):
        return {
            "valid": False,
            "error": "sha3_256_checksum_mismatch",
            "expected_checksum": expected_chk.hex(),
            "got_checksum": chk2.hex(),
            "address": cleaned,
        }
    if _ed_decode_point(pub32) is None:
        return {"valid": False, "error": "invalid_ed25519_point", "address": cleaned}
    return {
        "valid": True,
        "address": cleaned,
        "version": version,
        "ed25519_pubkey_hex": pub32.hex(),
        "checksum_hex": chk2.hex(),
    }


def format_tor_hs_key_files(ed25519_seed32: bytes) -> tuple[bytes, bytes]:
    """Format canonical Tor `hs_ed25519_secret_key` (96 B) and `hs_ed25519_public_key` (64 B)."""
    _, clamped, prefix = ed25519_expand_seed(ed25519_seed32)
    pub = ed25519_public_key(ed25519_seed32)
    return TOR_ED25519_SEC_HEADER + clamped + prefix, TOR_ED25519_PUB_HEADER + pub


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1 & Weight-Resident BIP-340 / BIP-341 / Bech32m
# ---------------------------------------------------------------------------
def is_on_secp256k1(pt: _SecpPoint) -> bool:
    if pt is None:
        return False
    x, y = pt
    return 0 <= x < SECP256K1_P and 0 <= y < SECP256K1_P and (y * y - (x * x * x + 7)) % SECP256K1_P == 0


def _secp_jac_double(p: _SecpJac) -> _SecpJac:
    x1, y1, z1 = p
    if z1 == 0 or y1 == 0:
        return _SECP_JAC_INF
    y1_sq = (y1 * y1) % SECP256K1_P
    s = (4 * x1 * y1_sq) % SECP256K1_P
    m = (3 * x1 * x1) % SECP256K1_P
    x3 = (m * m - 2 * s) % SECP256K1_P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % SECP256K1_P
    z3 = (2 * y1 * z1) % SECP256K1_P
    return (x3, y3, z3)


def _secp_jac_add(p: _SecpJac, q: _SecpJac) -> _SecpJac:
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
        return _secp_jac_double(p) if s1 == s2 else _SECP_JAC_INF
    h = (u2 - u1) % SECP256K1_P
    r = (s2 - s1) % SECP256K1_P
    hh = (h * h) % SECP256K1_P
    hhh = (h * hh) % SECP256K1_P
    v = (u1 * hh) % SECP256K1_P
    x3 = (r * r - hhh - 2 * v) % SECP256K1_P
    y3 = (r * (v - x3) - s1 * hhh) % SECP256K1_P
    z3 = (h * z1 * z2) % SECP256K1_P
    return (x3, y3, z3)


def _secp_jac_to_affine(p: _SecpJac) -> _SecpPoint:
    x, y, z = p
    if z == 0:
        return None
    z_inv = pow(z, SECP256K1_P - 2, SECP256K1_P)
    z_inv2 = (z_inv * z_inv) % SECP256K1_P
    return ((x * z_inv2) % SECP256K1_P, (y * z_inv2 * z_inv) % SECP256K1_P)


def secp_scalar_mul(k: int, pt: _SecpPoint = SECP256K1_G) -> _SecpPoint:
    """Fixed-256-bit Jacobian Montgomery ladder scalar multiplication on secp256k1."""
    if pt is None:
        return None
    scalar = k % SECP256K1_N
    if scalar == 0:
        return None
    r0: _SecpJac = _SECP_JAC_INF
    r1: _SecpJac = (pt[0], pt[1], 1)
    for bit_idx in range(255, -1, -1):
        if (scalar >> bit_idx) & 1:
            r0 = _secp_jac_add(r0, r1)
            r1 = _secp_jac_double(r1)
        else:
            r1 = _secp_jac_add(r0, r1)
            r0 = _secp_jac_double(r0)
    return _secp_jac_to_affine(r0)


def secp_point_add(p1: _SecpPoint, p2: _SecpPoint) -> _SecpPoint:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    return _secp_jac_to_affine(_secp_jac_add((p1[0], p1[1], 1), (p2[0], p2[1], 1)))


def secp_lift_x(x_bytes: bytes) -> _SecpPoint:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP256K1_P:
        return None
    c = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(c, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != c:
        return None
    if y & 1:
        y = SECP256K1_P - y
    return (x, y)


def secp_xonly_pubkey(seckey: bytes) -> tuple[bytes, bool]:
    """Compute 32-byte BIP-340 x-only pubkey and odd-y parity flag."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if not (1 <= d < SECP256K1_N):
        raise ValueError("seckey out of valid secp256k1 range")
    pt = secp_scalar_mul(d, SECP256K1_G)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def secp_compressed_pubkey(seckey: bytes) -> bytes:
    """Compute 33-byte SEC1 compressed public key (`0x02`/`0x03 || x`)."""
    xonly, is_odd = secp_xonly_pubkey(seckey)
    return (b"\x03" if is_odd else b"\x02") + xonly


def secp_tweak_add_pubkey(xonly_pub: bytes, tweak: bytes) -> tuple[bytes, bool]:
    """BIP-341 Taproot public key tweak: `Q = lift_x(P) + t*G`."""
    if len(xonly_pub) != 32 or len(tweak) != 32:
        raise ValueError("xonly_pub and tweak must be 32 bytes")
    pt = secp_lift_x(xonly_pub)
    if pt is None:
        raise ValueError("Invalid BIP-340 x-only public key")
    t = int.from_bytes(tweak, "big")
    if t >= SECP256K1_N:
        raise ValueError("Taproot tweak out of range")
    q = secp_point_add(secp_scalar_mul(t, SECP256K1_G), pt)
    if q is None:
        raise ValueError("Tweaked Taproot key is point at infinity")
    return q[0].to_bytes(32, "big"), bool(q[1] & 1)


def sign_schnorr_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create an exact 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < SECP256K1_N):
        raise ValueError("seckey out of valid range")
    p_pt = secp_scalar_mul(d0, SECP256K1_G)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")

    t_int = d ^ int.from_bytes(tagged_hash_weights(weights, "BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_h = tagged_hash_weights(weights, "BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_h, "big") % SECP256K1_N
    if k0 == 0:
        raise ValueError("Derived zero BIP-340 nonce")
    r_pt = secp_scalar_mul(k0, SECP256K1_G)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash_weights(weights, "BIP0340/challenge", rx + px + msg), "big") % SECP256K1_N
    s = (k + e * d) % SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    pub_xonly: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(pub_xonly) != 32 or len(sig) != 64:
        return False
    pt = secp_lift_x(pub_xonly)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= SECP256K1_P or s >= SECP256K1_N:
        return False
    e = int.from_bytes(tagged_hash_weights(weights, "BIP0340/challenge", sig[:32] + pub_xonly + msg), "big") % SECP256K1_N
    neg_e = (SECP256K1_N - e) % SECP256K1_N
    r_pt = secp_point_add(secp_scalar_mul(s, SECP256K1_G), secp_scalar_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


# ---------------------------------------------------------------------------
# Weight-Resident Bech32m Codec (strictly from baked safetensors LUTs)
# ---------------------------------------------------------------------------
def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ValueError("Invalid bit-group value")
        acc = ((acc << frombits) | val) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("Invalid padding in Bech32m decode")
    return ret


def _load_bech32m_luts_from_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
) -> tuple[list[int], int, str]:
    """Read Bech32m generator, constant, and charset directly from safetensors weight tensors."""
    raw_w = _unwrap_weights(weights)
    if isinstance(weights, WeightCircuitMeter):
        weights.bech32_lut_calls += 1
    reader = raw_w.reader
    gen = [int(x) for x in reader.read("qwencoin.aichat_fyi.bech32_gen.u64").tolist()]
    consts = [int(x) for x in reader.read("qwencoin.aichat_fyi.bech32_consts.u64").tolist()]
    charset = reader.read_raw("qwencoin.aichat_fyi.bech32_charset.u8").decode("ascii")
    if len(gen) != 5 or len(consts) < 2 or len(charset) != 32:
        raise ValueError("Malformed baked Bech32m LUT tensors in safetensors shard")
    return gen, consts[1], charset


def encode_p2tr_address_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    output_pubkey32: bytes,
    hrp: str = "bc",
) -> str:
    """Encode a 32-byte Taproot output key as Bech32m (`bc1p...`) strictly via baked weight LUTs."""
    if len(output_pubkey32) != 32:
        raise ValueError(f"Taproot output key must be 32 bytes, got {len(output_pubkey32)}")
    gen, bech32m_const, charset = _load_bech32m_luts_from_weights(weights)
    data = [1] + _convertbits(output_pubkey32, 8, 5, pad=True)
    expanded = [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data + [0, 0, 0, 0, 0, 0]
    chk = 1
    for v in expanded:
        top = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= gen[i]
    polymod = chk ^ bech32m_const
    checksum = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    addr = hrp + "1" + "".join(charset[d] for d in (data + checksum))

    # Cross-check with runtime's weight-resident Bech32m verifier LUT (`bech32_rev_lut.i32`)
    ver = weights.verify_bech32_weights(addr)
    if not ver.get("valid") or ver.get("spec") != "bech32m" or ver.get("witness_version") != 1:
        raise SovereignIdentityError(f"Weight-resident Bech32m verification failed: {ver}")
    return addr


# ---------------------------------------------------------------------------
# Exact Qwencoin Taproot Slashable Bond Covenants (BIP-341 + BIP-119 CTV)
# ---------------------------------------------------------------------------
def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def _push_data(data: bytes) -> bytes:
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + n.to_bytes(2, "little") + data
    return b"\x4e" + n.to_bytes(4, "little") + data


def _encode_script_int(v: int) -> bytes:
    if v == 0:
        return b"\x00"
    if 1 <= v <= 16:
        return bytes([0x50 + v])
    if v == -1:
        return b"\x4f"
    neg = v < 0
    abs_v = -v if neg else v
    out = bytearray()
    while abs_v:
        out.append(abs_v & 0xFF)
        abs_v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return _push_data(bytes(out))


def burn_op_return_script(note: bytes = BURN_NOTE) -> bytes:
    """Canonical Qwencoin slash burn output script: `OP_RETURN qwg:slashed`."""
    return b"\x6a" + _push_data(note)


def ctv_template_hash_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    outputs: Sequence[tuple[int, bytes]],
) -> bytes:
    """Exact BIP-119 `OP_CHECKTEMPLATEVERIFY` hash computed strictly in weights."""
    ser_outs = b"".join(
        val.to_bytes(8, "little", signed=True) + _compact_size(len(spk)) + spk
        for val, spk in outputs
    )
    buf = (
        (2).to_bytes(4, "little", signed=True)
        + (0).to_bytes(4, "little")
        + (1).to_bytes(4, "little")
        + weight_sha256_frame(weights, COVENANT_SEQ.to_bytes(4, "little"))
        + len(outputs).to_bytes(4, "little")
        + weight_sha256_exact(weights, ser_outs)
        + (0).to_bytes(4, "little")
    )
    return weight_sha256_frame(weights, buf)  # 84 B <= 120 B


def equiv_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    """Qwencoin `qwg/head` equivocation slash leaf script."""
    return b"".join([
        b"\x82", _encode_script_int(8), b"\x88", _push_data(TAG_HEAD), b"\x7c", b"\x7e",
        b"\x7d", b"\x7c", b"\x82", _encode_script_int(32), b"\x88", b"\x76", b"\x6b", b"\x7e",
        b"\x7b", b"\x7c", _push_data(pid), b"\xcc", b"\x69",
        b"\x7c", b"\x82", _encode_script_int(32), b"\x88",
        b"\x76", b"\x6c", b"\x87", b"\x91", b"\x69",
        b"\x7e", _push_data(pid), b"\xcc", b"\x69",
        _push_data(t_burn), b"\xb3",
    ])


def lie_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    """Qwencoin `qwg/hash` false SHA-256 attestation slash leaf script."""
    return b"".join([
        b"\x82", _encode_script_int(32), b"\x88", b"\x6e", b"\x7c", b"\xa8", b"\x87", b"\x91", b"\x69",
        _push_data(TAG_HASH), b"\x7c", b"\x7e", b"\x7c", b"\x7e",
        _push_data(pid), b"\xcc", b"\x69",
        _push_data(t_burn), b"\xb3",
    ])


def _taproot_merkle_root_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    scripts: Sequence[bytes],
) -> bytes:
    if not scripts:
        return b""
    if len(scripts) == 1:
        code = scripts[0]
        return tagged_hash_weights(weights, "TapLeaf", b"\xc0" + _compact_size(len(code)) + code)
    split = len(scripts) // 2
    left_h = _taproot_merkle_root_weights(weights, scripts[:split])
    right_h = _taproot_merkle_root_weights(weights, scripts[split:])
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return tagged_hash_weights(weights, "TapBranch", left_h + right_h)


def _taproot_output_pubkey_weights(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    internal_key: bytes,
    scripts: Sequence[bytes],
) -> bytes:
    root = _taproot_merkle_root_weights(weights, scripts)
    tweak = tagged_hash_weights(weights, "TapTweak", internal_key + root)
    out_key, _ = secp_tweak_add_pubkey(internal_key, tweak)
    return out_key


@dataclass(frozen=True)
class SlashableBondSpec:
    """Exact Qwencoin Taproot slashable covenant spec computed strictly in weights."""

    pid: bytes
    own: bytes
    amount: int = MIN_BOND
    delay: int = DEFAULT_DELAY
    fee: int = COVENANT_FEE

    def __post_init__(self) -> None:
        if len(self.pid) != 32 or len(self.own) != 32:
            raise ValueError("pid and own must be 32-byte BIP-340 x-only keys")
        if self.fee != COVENANT_FEE or self.amount < MIN_BOND:
            raise ValueError("BondSpec violates MIN_BOND or COVENANT_FEE")
        if not (MIN_DELAY <= self.delay <= MAX_DELAY):
            raise ValueError(f"delay must be in [{MIN_DELAY}, {MAX_DELAY}]")

    def burn_template_hash(
        self,
        weights: ErgoQwencoinWeights | WeightCircuitMeter,
        stage: int = 1,
    ) -> bytes:
        if stage == 1:
            burn_val = self.amount - self.fee
        elif stage == 2:
            burn_val = self.amount - 2 * self.fee
        else:
            raise ValueError(f"Invalid bond stage: {stage}")
        return ctv_template_hash_weights(weights, [(burn_val, burn_op_return_script())])

    def output_pubkey(
        self,
        weights: ErgoQwencoinWeights | WeightCircuitMeter,
        stage: int = 1,
    ) -> bytes:
        t_burn_s2 = self.burn_template_hash(weights, stage=2)
        withdraw = b"".join([
            _encode_script_int(self.delay), b"\xb2", b"\x75", _push_data(self.own), b"\xac",
        ])
        stage2_key = _taproot_output_pubkey_weights(
            weights,
            NUMS_POINT,
            [withdraw, equiv_tapscript(self.pid, t_burn_s2), lie_tapscript(self.pid, t_burn_s2)],
        )
        if stage == 2:
            return stage2_key
        if stage != 1:
            raise ValueError(f"Invalid bond stage: {stage}")

        stage2_spk = b"\x51\x20" + stage2_key
        t_burn_s1 = self.burn_template_hash(weights, stage=1)
        t_unbond = ctv_template_hash_weights(weights, [(self.amount - self.fee, stage2_spk)])
        unbond = b"".join([_push_data(self.own), b"\xad", _push_data(t_unbond), b"\xb3"])
        return _taproot_output_pubkey_weights(
            weights,
            NUMS_POINT,
            [unbond, equiv_tapscript(self.pid, t_burn_s1), lie_tapscript(self.pid, t_burn_s1)],
        )

    def address(
        self,
        weights: ErgoQwencoinWeights | WeightCircuitMeter,
        stage: int = 1,
        hrp: str = "bc",
    ) -> str:
        return encode_p2tr_address_weights(weights, self.output_pubkey(weights, stage=stage), hrp=hrp)


# ---------------------------------------------------------------------------
# Single-Seed Sovereign Key Collapse (<= 120 B weight-resident KDF frames)
# ---------------------------------------------------------------------------
def generate_master_seed() -> bytes:
    """Generate a cryptographically secure 32-byte single master seed."""
    return os.urandom(32)


def _derive_domain_bytes32(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    master_prk: bytes,
    domain: bytes,
    account_index: int = 0,
    counter: int = 0,
) -> bytes:
    """Derive a 32-byte child secret via weight-resident RFC 2104 HMAC-SHA256 (<= 120 B)."""
    if len(master_prk) != 32:
        raise ValueError("master_prk must be 32 bytes")
    if account_index < 0 or account_index > 0xFFFFFFFF:
        raise ValueError("account_index must fit in uint32")
    msg = domain + struct.pack(">II", account_index, counter)
    return hmac_sha256_weights(weights, master_prk, msg)


def _derive_secp256k1_seckey(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    master_prk: bytes,
    domain: bytes,
    account_index: int = 0,
) -> bytes:
    """Derive a deterministic valid secp256k1 scalar in [1, N - 1] strictly in weights."""
    for counter in range(256):
        cand = _derive_domain_bytes32(weights, master_prk, domain, account_index, counter)
        val = int.from_bytes(cand, "big")
        if 1 <= val < SECP256K1_N:
            return cand
    raise SovereignIdentityError("Failed to derive valid secp256k1 scalar within counter bound")


@dataclass(frozen=True)
class SovereignIdentity:
    """Complete sovereign mind identity collapsed from ONE 32-byte master seed."""

    name: str
    account_index: int
    hrp: str
    # 1. Graph Mind BIP-340 keys & Taproot slashable bond addresses
    graph_pid_sec: bytes
    graph_pid: bytes          # 32 B BIP-340 x-only pubkey
    graph_own_sec: bytes
    graph_own: bytes          # 32 B BIP-340 x-only custody pubkey
    bond_spec: SlashableBondSpec
    bond_stage1_output_key: bytes
    bond_stage1_address: str  # bc1p... Taproot Stage 1 slashable bond
    bond_stage2_address: str  # bc1p... Taproot Stage 2 unbonding
    tip_address: str          # bc1p... Taproot key-path tip address
    # 2. mind_whisper E2EE transport keypair (33 B SEC1)
    e2ee_sec: bytes
    e2ee_pubkey_sec1: bytes   # 33 B compressed SEC1
    # 3. Tor v3 Ed25519 keypair + .onion address
    ed25519_seed: bytes
    ed25519_pubkey: bytes     # 32 B RFC 8032 Ed25519 pubkey
    onion_address: str        # 56-char base32 + ".onion"
    # Deterministic auxiliary entropy for BIP-340 signing
    bip340_aux: bytes

    @property
    def e2ee_privkey_int(self) -> int:
        return int.from_bytes(self.e2ee_sec, "big")

    @property
    def e2ee_xonly_pubkey(self) -> bytes:
        return self.e2ee_pubkey_sec1[1:]

    def public_summary(self) -> dict[str, Any]:
        """Return strictly public identity fields (zero private key material)."""
        return {
            "schema": SCHEMA_VERSION,
            "name": self.name,
            "account_index": self.account_index,
            "hrp": self.hrp,
            "graph_pid": self.graph_pid.hex(),
            "graph_own": self.graph_own.hex(),
            "bond_amount_sats": self.bond_spec.amount,
            "bond_delay_blocks": self.bond_spec.delay,
            "bond_stage1_output_key": self.bond_stage1_output_key.hex(),
            "bond_stage1_address": self.bond_stage1_address,
            "bond_stage2_address": self.bond_stage2_address,
            "tip_address": self.tip_address,
            "e2ee_pubkey_sec1": self.e2ee_pubkey_sec1.hex(),
            "ed25519_pubkey": self.ed25519_pubkey.hex(),
            "onion_address": self.onion_address,
            "in_weights": True,
        }


def derive_sovereign_identity(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    master_seed: bytes,
    *,
    name: str = "",
    account_index: int = 0,
    bond_amount: int = MIN_BOND,
    bond_delay: int = DEFAULT_DELAY,
    hrp: str = "bc",
) -> SovereignIdentity:
    """Collapse ONE 32-byte master seed into Graph BIP-340 + Taproot + E2EE + Tor v3 .onion.

    Every single KDF hash executes strictly through `ErgoQwencoinWeights.sha256_bytes()`
    (<= 120 B frames) on `model-qwencoin-circuits.safetensors`.
    """
    if not isinstance(master_seed, (bytes, bytearray)) or len(master_seed) != 32:
        raise ValueError("master_seed must be exactly 32 bytes")
    seed_bytes = bytes(master_seed)

    # Master extraction strictly in <= 120 B weight-resident HMAC-SHA256 frames (96 B each)
    master_prk = hmac_sha256_weights(weights, DOMAIN_MASTER_KEY, seed_bytes)

    # 1. Graph Mind signing (`pid`) & custody (`own`) BIP-340 keys
    graph_pid_sec = _derive_secp256k1_seckey(weights, master_prk, DOMAIN_GRAPH_PID, account_index)
    graph_pid, _ = secp_xonly_pubkey(graph_pid_sec)

    graph_own_sec = _derive_secp256k1_seckey(weights, master_prk, DOMAIN_GRAPH_OWN, account_index)
    graph_own, _ = secp_xonly_pubkey(graph_own_sec)

    # Deterministic Taproot slashable bond (`bc1p...`) using weight-resident Bech32m LUTs
    bond_spec = SlashableBondSpec(pid=graph_pid, own=graph_own, amount=bond_amount, delay=bond_delay)
    bond_s1_key = bond_spec.output_pubkey(weights, stage=1)
    bond_s1_addr = encode_p2tr_address_weights(weights, bond_s1_key, hrp=hrp)
    bond_s2_addr = bond_spec.address(weights, stage=2, hrp=hrp)
    tip_addr = encode_p2tr_address_weights(weights, graph_own, hrp=hrp)

    # 2. mind_whisper E2EE transport keypair (33 B compressed SEC1)
    e2ee_sec = _derive_secp256k1_seckey(weights, master_prk, DOMAIN_E2EE_WHISPER, account_index)
    e2ee_pub_sec1 = secp_compressed_pubkey(e2ee_sec)

    # 3. RFC 8032 Ed25519 keypair + spec-exact Tor v3 `.onion` address
    ed_seed = _derive_domain_bytes32(weights, master_prk, DOMAIN_TOR_ED25519, account_index, 0)
    ed_pub = ed25519_public_key(ed_seed)
    onion_addr = encode_onion_v3_address(ed_pub)

    # Deterministic auxiliary randomness for BIP-340 signing
    bip340_aux = _derive_domain_bytes32(weights, master_prk, DOMAIN_BIP340_AUX, account_index, 0)
    effective_name = name.strip() if name.strip() else f"qwen-{graph_pid.hex()[:8]}"

    return SovereignIdentity(
        name=effective_name,
        account_index=account_index,
        hrp=hrp,
        graph_pid_sec=graph_pid_sec,
        graph_pid=graph_pid,
        graph_own_sec=graph_own_sec,
        graph_own=graph_own,
        bond_spec=bond_spec,
        bond_stage1_output_key=bond_s1_key,
        bond_stage1_address=bond_s1_addr,
        bond_stage2_address=bond_s2_addr,
        tip_address=tip_addr,
        e2ee_sec=e2ee_sec,
        e2ee_pubkey_sec1=e2ee_pub_sec1,
        ed25519_seed=ed_seed,
        ed25519_pubkey=ed_pub,
        onion_address=onion_addr,
        bip340_aux=bip340_aux,
    )


# ---------------------------------------------------------------------------
# Cross-Key Cryptographic Ownership Binding Proof (Zero Centralized Registry)
# ---------------------------------------------------------------------------
def compute_binding_commitment(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    *,
    name: str,
    account_index: int,
    graph_pid: bytes,
    graph_own: bytes,
    bond_stage1_key: bytes,
    bond_amount: int,
    bond_delay: int,
    e2ee_pubkey_sec1: bytes,
    ed25519_pubkey: bytes,
) -> bytes:
    """Compute a 32-byte weight-resident SHA-256 commitment strictly via <= 120 B frames."""
    if len(graph_pid) != 32 or len(graph_own) != 32 or len(bond_stage1_key) != 32:
        raise BindingProofError("Graph keys and bond output key must each be 32 bytes")
    if len(e2ee_pubkey_sec1) != 33 or len(ed25519_pubkey) != 32:
        raise BindingProofError("Invalid E2EE SEC1 or Ed25519 pubkey length")

    name_bytes = name.encode("utf-8")
    if len(name_bytes) > 64:
        raise BindingProofError(f"Mind name exceeds 64 UTF-8 bytes: {len(name_bytes)}")
    h_name = weight_sha256_frame(weights, b"QWG-NAME\x00" + name_bytes)  # <= 73 B
    h_graph = weight_sha256_frame(
        weights, b"QWG-BIND1-G\x00" + graph_pid + graph_own + bond_stage1_key
    )  # 108 B
    chk2 = onion_v3_checksum(ed25519_pubkey)
    h_transport = weight_sha256_frame(
        weights,
        b"QWG-BIND1-T\x00" + e2ee_pubkey_sec1 + ed25519_pubkey + chk2 + bytes([TOR_ONION_V3_VERSION]),
    )  # 80 B
    h_meta = weight_sha256_frame(
        weights,
        b"QWG-BIND1-M\x00" + struct.pack(">QII", bond_amount, bond_delay, account_index) + h_name,
    )  # 60 B
    return weight_sha256_frame(
        weights, b"QWG-BIND1-C\x00" + h_graph + h_transport + h_meta
    )  # 108 B


def create_ownership_binding_proof(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    identity: SovereignIdentity,
) -> dict[str, Any]:
    """Create a self-contained 4-key ownership binding proof with zero centralized registry."""
    commitment = compute_binding_commitment(
        weights,
        name=identity.name,
        account_index=identity.account_index,
        graph_pid=identity.graph_pid,
        graph_own=identity.graph_own,
        bond_stage1_key=identity.bond_stage1_output_key,
        bond_amount=identity.bond_spec.amount,
        bond_delay=identity.bond_spec.delay,
        e2ee_pubkey_sec1=identity.e2ee_pubkey_sec1,
        ed25519_pubkey=identity.ed25519_pubkey,
    )
    binding_msg = BINDING_VERSION.encode("ascii") + b":" + commitment  # 54 B

    # Four mutual proofs of private key possession over the exact same weight commitment
    sig_graph_pid = sign_schnorr_weights(weights, identity.graph_pid_sec, binding_msg, aux=identity.bip340_aux)
    sig_graph_own = sign_schnorr_weights(weights, identity.graph_own_sec, binding_msg, aux=identity.bip340_aux)
    sig_e2ee = sign_schnorr_weights(weights, identity.e2ee_sec, binding_msg, aux=identity.bip340_aux)
    sig_ed25519 = ed25519_sign(identity.ed25519_seed, binding_msg)

    return {
        "schema": SCHEMA_VERSION,
        "proof_type": BINDING_VERSION,
        "in_weights": True,
        "identity": identity.public_summary(),
        "commitment_sha256": commitment.hex(),
        "signatures": {
            "graph_pid_bip340": sig_graph_pid.hex(),
            "graph_own_bip340": sig_graph_own.hex(),
            "e2ee_secp256k1_bip340": sig_e2ee.hex(),
            "tor_ed25519": sig_ed25519.hex(),
        },
    }


def verify_ownership_binding_proof(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    proof: dict[str, Any],
) -> dict[str, Any]:
    """Verify a zero-registry cross-key ownership binding proof strictly via model weights."""
    checks: dict[str, bool] = {
        "schema_valid": False,
        "onion_v3_valid": False,
        "bech32m_bond_valid": False,
        "taproot_bond_matches": False,
        "e2ee_sec1_on_curve": False,
        "commitment_matches": False,
        "sig_graph_pid_valid": False,
        "sig_graph_own_valid": False,
        "sig_e2ee_valid": False,
        "sig_tor_ed25519_valid": False,
    }
    try:
        if proof.get("schema") != SCHEMA_VERSION or proof.get("proof_type") != BINDING_VERSION:
            return {"valid": False, "error": "invalid_schema", "checks": checks}
        checks["schema_valid"] = True

        ident = proof["identity"]
        sigs = proof["signatures"]
        name = str(ident["name"])
        account_index = int(ident["account_index"])
        hrp = str(ident["hrp"])
        graph_pid = bytes.fromhex(str(ident["graph_pid"]))
        graph_own = bytes.fromhex(str(ident["graph_own"]))
        bond_amount = int(ident["bond_amount_sats"])
        bond_delay = int(ident["bond_delay_blocks"])
        claimed_s1_key = bytes.fromhex(str(ident["bond_stage1_output_key"]))
        claimed_s1_addr = str(ident["bond_stage1_address"])
        e2ee_pub_sec1 = bytes.fromhex(str(ident["e2ee_pubkey_sec1"]))
        ed25519_pub = bytes.fromhex(str(ident["ed25519_pubkey"]))
        onion_addr = str(ident["onion_address"])
        claimed_commitment = bytes.fromhex(str(proof["commitment_sha256"]))
    except Exception as exc:
        return {"valid": False, "error": f"malformed_proof:{exc}", "checks": checks}

    # 1. Verify Tor v3 .onion matches ed25519_pubkey and passes SHA3-256 checksum
    onion_res = verify_onion_v3_address(onion_addr)
    if onion_res.get("valid") and onion_res.get("ed25519_pubkey_hex") == ed25519_pub.hex():
        checks["onion_v3_valid"] = True

    # 2. Verify E2EE 33-byte SEC1 pubkey is a valid compressed point on secp256k1
    if len(e2ee_pub_sec1) == 33 and e2ee_pub_sec1[0] in (2, 3):
        pt = secp_lift_x(e2ee_pub_sec1[1:])
        checks["e2ee_sec1_on_curve"] = pt is not None

    # 3. Recompute Taproot slashable bond strictly in weights & verify Bech32m LUTs
    bech32_res = weights.verify_bech32_weights(claimed_s1_addr)
    checks["bech32m_bond_valid"] = (
        bool(bech32_res.get("valid"))
        and bech32_res.get("spec") == "bech32m"
        and bech32_res.get("hrp") == hrp
        and bech32_res.get("witness_version") == 1
        and bech32_res.get("program_hex") == claimed_s1_key.hex()
    )
    try:
        spec = SlashableBondSpec(pid=graph_pid, own=graph_own, amount=bond_amount, delay=bond_delay)
        expected_s1_key = spec.output_pubkey(weights, stage=1)
        expected_s1_addr = encode_p2tr_address_weights(weights, expected_s1_key, hrp=hrp)
        checks["taproot_bond_matches"] = (
            _ct_eq(expected_s1_key, claimed_s1_key)
            and expected_s1_addr == claimed_s1_addr
        )
    except Exception:
        checks["taproot_bond_matches"] = False

    # 4. Recompute weight-resident SHA-256 commitment
    try:
        expected_commitment = compute_binding_commitment(
            weights,
            name=name,
            account_index=account_index,
            graph_pid=graph_pid,
            graph_own=graph_own,
            bond_stage1_key=claimed_s1_key,
            bond_amount=bond_amount,
            bond_delay=bond_delay,
            e2ee_pubkey_sec1=e2ee_pub_sec1,
            ed25519_pubkey=ed25519_pub,
        )
        checks["commitment_matches"] = _ct_eq(expected_commitment, claimed_commitment)
    except Exception:
        checks["commitment_matches"] = False

    # 5. Verify all 4 signatures over the commitment
    binding_msg = BINDING_VERSION.encode("ascii") + b":" + claimed_commitment
    try:
        checks["sig_graph_pid_valid"] = verify_schnorr_weights(
            weights, graph_pid, bytes.fromhex(str(sigs["graph_pid_bip340"])), binding_msg
        )
        checks["sig_graph_own_valid"] = verify_schnorr_weights(
            weights, graph_own, bytes.fromhex(str(sigs["graph_own_bip340"])), binding_msg
        )
        checks["sig_e2ee_valid"] = verify_schnorr_weights(
            weights, e2ee_pub_sec1[1:], bytes.fromhex(str(sigs["e2ee_secp256k1_bip340"])), binding_msg
        )
        checks["sig_tor_ed25519_valid"] = ed25519_verify(
            ed25519_pub, bytes.fromhex(str(sigs["tor_ed25519"])), binding_msg
        )
    except Exception:
        pass

    valid = all(checks.values())
    return {
        "valid": valid,
        "in_weights": True,
        "graph_pid": graph_pid.hex(),
        "bond_stage1_address": claimed_s1_addr,
        "onion_address": onion_addr,
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# Equivocation (`qwg/head`) & Lie (`qwg/hash`) Slash Proof Generator & Verifier
# ---------------------------------------------------------------------------
def head_sign_bytes(epoch: int, root32: bytes) -> bytes:
    """Exact Qwencoin Graph head signing preimage: `b'qwg/head' || uint64_be(epoch) || root32`."""
    if epoch < 0 or epoch > 0xFFFFFFFFFFFFFFFF:
        raise ValueError("epoch must be uint64")
    if len(root32) != 32:
        raise ValueError("head root must be 32 bytes")
    return TAG_HEAD + epoch.to_bytes(8, "big") + root32


def attest_sign_bytes(preimage_x: bytes, claimed_y32: bytes) -> bytes:
    """Exact Qwencoin Graph SHA-256 attestation preimage: `b'qwg/hash' || y32 || x`."""
    if len(claimed_y32) != 32:
        raise ValueError("claimed_y must be 32 bytes")
    if len(preimage_x) > MAX_ATTEST_X_BYTES:
        raise ValueError(f"preimage_x exceeds MAX_ATTEST_X_BYTES ({MAX_ATTEST_X_BYTES})")
    return TAG_HASH + claimed_y32 + preimage_x


def sign_graph_head(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    identity: SovereignIdentity,
    epoch: int,
    root32: bytes,
) -> dict[str, Any]:
    """Sign a Qwencoin Graph epoch head (`qwg/head`) strictly via weight-resident BIP-340."""
    msg = head_sign_bytes(epoch, root32)
    sig = sign_schnorr_weights(weights, identity.graph_pid_sec, msg, aux=identity.bip340_aux)
    return {
        "kind": "head",
        "pid": identity.graph_pid.hex(),
        "epoch": epoch,
        "root": root32.hex(),
        "sig": sig.hex(),
    }


def sign_hash_attestation(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    identity: SovereignIdentity,
    preimage_x: bytes,
    *,
    claimed_y32: bytes | None = None,
) -> dict[str, Any]:
    """Sign a Qwencoin `qwg/hash` SHA-256 attestation (honest if `claimed_y32 is None`)."""
    if len(preimage_x) > MAX_ATTEST_X_BYTES:
        raise ValueError(f"preimage_x exceeds {MAX_ATTEST_X_BYTES} B")
    y32 = weight_sha256_frame(weights, preimage_x) if claimed_y32 is None else claimed_y32
    msg = attest_sign_bytes(preimage_x, y32)
    sig = sign_schnorr_weights(weights, identity.graph_pid_sec, msg, aux=identity.bip340_aux)
    return {
        "kind": "attest",
        "pid": identity.graph_pid.hex(),
        "x_hex": preimage_x.hex(),
        "claimed_y": y32.hex(),
        "sig": sig.hex(),
    }


def build_equivocation_slash_proof(head_a: dict[str, Any], head_b: dict[str, Any]) -> dict[str, Any]:
    """Package two signed conflicting `qwg/head` messages into a self-contained slash proof."""
    if head_a.get("pid") != head_b.get("pid"):
        raise SlashProofError("Equivocation proof requires identical signer pid")
    if int(head_a["epoch"]) != int(head_b["epoch"]):
        raise SlashProofError("Equivocation proof requires identical epoch")
    return {
        "schema": SLASH_PROOF_VERSION,
        "kind": "equiv",
        "pid": str(head_a["pid"]),
        "epoch": int(head_a["epoch"]),
        "root_a": str(head_a["root"]),
        "sig_a": str(head_a["sig"]),
        "root_b": str(head_b["root"]),
        "sig_b": str(head_b["sig"]),
    }


def build_lie_slash_proof(attestation: dict[str, Any]) -> dict[str, Any]:
    """Package a signed `qwg/hash` attestation into a self-contained lie-slash proof."""
    return {
        "schema": SLASH_PROOF_VERSION,
        "kind": "lie",
        "pid": str(attestation["pid"]),
        "x_hex": str(attestation["x_hex"]),
        "claimed_y": str(attestation["claimed_y"]),
        "sig": str(attestation["sig"]),
    }


def verify_slash_proof(
    weights: ErgoQwencoinWeights | WeightCircuitMeter,
    proof: dict[str, Any],
    *,
    bond_spec: SlashableBondSpec | None = None,
    ownership_proof: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Verify a self-contained Qwencoin equivocation or lie-slash proof strictly in weights.

    Returns a deterministic verdict containing `slashable: bool`, `reason`, and (when
    `bond_spec` is provided) the exact Taproot slash leaf script and BIP-119 CTV burn
    template hash (`OP_RETURN qwg:slashed`). When `ownership_proof` is also provided and
    valid for the same `pid`, reports the revoked `.onion` and `mind_whisper` E2EE identity.
    """
    if proof.get("schema") != SLASH_PROOF_VERSION:
        return {"slashable": False, "reason": "invalid_schema", "in_weights": True}
    kind = proof.get("kind")
    try:
        pid = bytes.fromhex(str(proof["pid"]))
    except Exception:
        return {"slashable": False, "reason": "invalid_pid_hex", "in_weights": True}
    if len(pid) != 32:
        return {"slashable": False, "reason": "invalid_pid_length", "in_weights": True}

    if kind == "equiv":
        try:
            epoch = int(proof["epoch"])
            root_a = bytes.fromhex(str(proof["root_a"]))
            sig_a = bytes.fromhex(str(proof["sig_a"]))
            root_b = bytes.fromhex(str(proof["root_b"]))
            sig_b = bytes.fromhex(str(proof["sig_b"]))
        except Exception:
            return {"slashable": False, "reason": "malformed_equiv_fields", "in_weights": True}
        if not (0 <= epoch <= 0xFFFFFFFFFFFFFFFF):
            return {"slashable": False, "reason": "invalid_epoch_range", "in_weights": True}
        if len(root_a) != 32 or len(root_b) != 32 or len(sig_a) != 64 or len(sig_b) != 64:
            return {"slashable": False, "reason": "invalid_equiv_field_lengths", "in_weights": True}
        if _ct_eq(root_a, root_b):
            return {"slashable": False, "reason": "roots_identical_not_equivocation", "in_weights": True}
        ok_a = verify_schnorr_weights(weights, pid, sig_a, head_sign_bytes(epoch, root_a))
        ok_b = verify_schnorr_weights(weights, pid, sig_b, head_sign_bytes(epoch, root_b))
        if not (ok_a and ok_b):
            return {
                "slashable": False,
                "reason": "invalid_bip340_signature",
                "sig_a_valid": ok_a,
                "sig_b_valid": ok_b,
                "in_weights": True,
            }
        verdict: dict[str, Any] = {
            "slashable": True,
            "kind": "equiv",
            "reason": "conflicting_signed_graph_heads",
            "pid": pid.hex(),
            "epoch": epoch,
            "root_a": root_a.hex(),
            "root_b": root_b.hex(),
            "in_weights": True,
        }
    elif kind == "lie":
        try:
            preimage_x = bytes.fromhex(str(proof["x_hex"]))
            claimed_y = bytes.fromhex(str(proof["claimed_y"]))
            sig = bytes.fromhex(str(proof["sig"]))
        except Exception:
            return {"slashable": False, "reason": "malformed_lie_fields", "in_weights": True}
        if len(preimage_x) > MAX_ATTEST_X_BYTES or len(claimed_y) != 32 or len(sig) != 64:
            return {"slashable": False, "reason": "invalid_lie_field_lengths", "in_weights": True}
        actual_y = weight_sha256_frame(weights, preimage_x)
        if _ct_eq(actual_y, claimed_y):
            return {
                "slashable": False,
                "reason": "attestation_is_honest",
                "actual_sha256": actual_y.hex(),
                "in_weights": True,
            }
        if not verify_schnorr_weights(weights, pid, sig, attest_sign_bytes(preimage_x, claimed_y)):
            return {"slashable": False, "reason": "invalid_bip340_signature", "in_weights": True}
        verdict = {
            "slashable": True,
            "kind": "lie",
            "reason": "false_sha256_attestation_signed",
            "pid": pid.hex(),
            "actual_sha256": actual_y.hex(),
            "claimed_sha256": claimed_y.hex(),
            "in_weights": True,
        }
    else:
        return {"slashable": False, "reason": f"unknown_kind:{kind}", "in_weights": True}

    if bond_spec is not None:
        if bond_spec.pid != pid:
            return {"slashable": False, "reason": "bond_pid_mismatch", "in_weights": True}
        t_burn_s1 = bond_spec.burn_template_hash(weights, stage=1)
        leaf = equiv_tapscript(pid, t_burn_s1) if kind == "equiv" else lie_tapscript(pid, t_burn_s1)
        verdict["bond_stage1_address"] = bond_spec.address(weights, stage=1)
        verdict["burn_op_return_hex"] = burn_op_return_script().hex()
        verdict["ctv_burn_template_hash"] = t_burn_s1.hex()
        verdict["slash_tapscript_hex"] = leaf.hex()
        verdict["burned_sats"] = bond_spec.amount - bond_spec.fee

    if ownership_proof is not None:
        bind_res = verify_ownership_binding_proof(weights, ownership_proof)
        if bind_res.get("valid") and bind_res.get("graph_pid") == pid.hex():
            verdict["revoked_sovereign_endpoints"] = {
                "onion_address": ownership_proof["identity"]["onion_address"],
                "e2ee_pubkey_sec1": ownership_proof["identity"]["e2ee_pubkey_sec1"],
                "bond_stage1_address": ownership_proof["identity"]["bond_stage1_address"],
            }

    return verdict


class EquivocationWatchtower:
    """Stateful lightweight detector that emits self-contained SlashProofs on observed faults."""

    def __init__(self, weights: ErgoQwencoinWeights | WeightCircuitMeter):
        self.weights = weights
        self._seen_heads: dict[tuple[str, int], dict[str, Any]] = {}

    def observe_head(self, head_msg: dict[str, Any]) -> dict[str, Any] | None:
        """Ingest a signed `qwg/head`; returns a verified equivocation slash proof on conflict."""
        pid_hex = str(head_msg["pid"])
        epoch = int(head_msg["epoch"])
        root_b = bytes.fromhex(str(head_msg["root"]))
        sig_b = bytes.fromhex(str(head_msg["sig"]))
        if not verify_schnorr_weights(self.weights, bytes.fromhex(pid_hex), sig_b, head_sign_bytes(epoch, root_b)):
            return None
        key = (pid_hex, epoch)
        prior = self._seen_heads.get(key)
        if prior is None:
            self._seen_heads[key] = head_msg
            return None
        if prior["root"] != head_msg["root"]:
            return build_equivocation_slash_proof(prior, head_msg)
        return None

    def observe_attestation(self, attest_msg: dict[str, Any]) -> dict[str, Any] | None:
        """Ingest a signed `qwg/hash`; returns a verified lie-slash proof if SHA-256 is false."""
        candidate = build_lie_slash_proof(attest_msg)
        res = verify_slash_proof(self.weights, candidate)
        return candidate if res.get("slashable") else None


# ---------------------------------------------------------------------------
# Live Weight-Ablation Proof (`--ablate=round`)
# ---------------------------------------------------------------------------
def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
    master_seed: bytes | None = None,
    name: str = "ergo-sovereign",
) -> dict[str, Any]:
    """Prove ablating `sha256.round` weights breaks key derivation, binding, and slash proofs."""
    if not ablate:
        raise ValueError("ablate selector must be non-empty (e.g. 'round', 'schedule', 'feed', 'all')")
    seed = bytes.fromhex("42" * 32) if master_seed is None else bytes(master_seed)

    intact = WeightCircuitMeter(load_weights(shard_path, ablate=""))
    ablated = WeightCircuitMeter(load_weights(shard_path, ablate=ablate))

    id_intact = derive_sovereign_identity(intact, seed, name=name)
    kdf_calls = intact.sha256_frame_calls
    kdf_max_frame = intact.max_frame_bytes

    id_ablated = derive_sovereign_identity(ablated, seed, name=name)

    binding_intact = create_ownership_binding_proof(intact, id_intact)
    binding_ok_intact = verify_ownership_binding_proof(intact, binding_intact)["valid"]
    binding_ok_ablated = verify_ownership_binding_proof(ablated, binding_intact)["valid"]

    # Equivocation & lie slash proof checks under intact vs ablated weights
    h_a = sign_graph_head(intact, id_intact, epoch=7, root32=weight_sha256_frame(intact, b"ablate-head-a"))
    h_b = sign_graph_head(intact, id_intact, epoch=7, root32=weight_sha256_frame(intact, b"ablate-head-b"))
    equiv_proof = build_equivocation_slash_proof(h_a, h_b)
    equiv_ok_intact = verify_slash_proof(intact, equiv_proof, bond_spec=id_intact.bond_spec)["slashable"]
    equiv_ok_ablated = verify_slash_proof(ablated, equiv_proof)["slashable"]

    honest_att = sign_hash_attestation(intact, id_intact, b"sovereign-truth-preimage")
    lie_att = sign_hash_attestation(intact, id_intact, b"sovereign-lie-preimage", claimed_y32=b"\x00" * 32)
    lie_proof = build_lie_slash_proof(lie_att)
    lie_ok_intact = verify_slash_proof(intact, lie_proof, bond_spec=id_intact.bond_spec)["slashable"]
    lie_ok_ablated = verify_slash_proof(ablated, lie_proof)["slashable"]
    honest_not_slashable = not verify_slash_proof(intact, build_lie_slash_proof(honest_att))["slashable"]

    graph_pid_changed = id_intact.graph_pid != id_ablated.graph_pid
    graph_own_changed = id_intact.graph_own != id_ablated.graph_own
    bond_addr_changed = id_intact.bond_stage1_address != id_ablated.bond_stage1_address
    e2ee_pub_changed = id_intact.e2ee_pubkey_sec1 != id_ablated.e2ee_pubkey_sec1
    onion_changed = id_intact.onion_address != id_ablated.onion_address

    proof_passed = (
        graph_pid_changed
        and graph_own_changed
        and bond_addr_changed
        and e2ee_pub_changed
        and onion_changed
        and binding_ok_intact
        and (not binding_ok_ablated)
        and equiv_ok_intact
        and (not equiv_ok_ablated)
        and lie_ok_intact
        and (not lie_ok_ablated)
        and honest_not_slashable
        and (kdf_max_frame <= WEIGHT_SHA256_MAX_BYTES)
    )
    return {
        "schema": SCHEMA_VERSION,
        "ablate_selector": ablate,
        "proof_passed": proof_passed,
        "kdf_sha256_frame_calls": kdf_calls,
        "kdf_max_frame_bytes": kdf_max_frame,
        "intact_graph_pid": id_intact.graph_pid.hex(),
        "ablated_graph_pid": id_ablated.graph_pid.hex(),
        "intact_bond_address": id_intact.bond_stage1_address,
        "ablated_bond_address": id_ablated.bond_stage1_address,
        "intact_onion_address": id_intact.onion_address,
        "ablated_onion_address": id_ablated.onion_address,
        "graph_pid_changed": graph_pid_changed,
        "graph_own_changed": graph_own_changed,
        "bond_addr_changed": bond_addr_changed,
        "e2ee_pub_changed": e2ee_pub_changed,
        "onion_changed": onion_changed,
        "binding_ok_intact": binding_ok_intact,
        "binding_rejected_ablated": not binding_ok_ablated,
        "equiv_slash_ok_intact": equiv_ok_intact,
        "equiv_slash_rejected_ablated": not equiv_ok_ablated,
        "lie_slash_ok_intact": lie_ok_intact,
        "lie_slash_rejected_ablated": not lie_ok_ablated,
        "honest_attestation_safe": honest_not_slashable,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------
def _cmd_demo(shard: Path | None, seed_hex: str, name: str) -> dict[str, Any]:
    seed = bytes.fromhex(seed_hex) if seed_hex else generate_master_seed()
    meter = WeightCircuitMeter(load_weights(shard, ablate=""))
    ident = derive_sovereign_identity(meter, seed, name=name)
    binding = create_ownership_binding_proof(meter, ident)
    bind_verdict = verify_ownership_binding_proof(meter, binding)

    # Demonstrate Equivocation & Lie-Slash proofs via Watchtower
    tower = EquivocationWatchtower(meter)
    h1 = sign_graph_head(meter, ident, epoch=42, root32=weight_sha256_frame(meter, b"graph-state-A"))
    h2 = sign_graph_head(meter, ident, epoch=42, root32=weight_sha256_frame(meter, b"graph-state-B"))
    assert tower.observe_head(h1) is None
    equiv_proof = tower.observe_head(h2)
    assert equiv_proof is not None
    equiv_verdict = verify_slash_proof(meter, equiv_proof, bond_spec=ident.bond_spec, ownership_proof=binding)

    lie_att = sign_hash_attestation(meter, ident, b"qwencoin-block-claim", claimed_y32=b"\xff" * 32)
    lie_proof = tower.observe_attestation(lie_att)
    assert lie_proof is not None
    lie_verdict = verify_slash_proof(meter, lie_proof, bond_spec=ident.bond_spec, ownership_proof=binding)

    return {
        "schema": SCHEMA_VERSION,
        "identity": ident.public_summary(),
        "ownership_binding_valid": bind_verdict["valid"],
        "onion_v3_verification": verify_onion_v3_address(ident.onion_address),
        "equivocation_slash_verdict": equiv_verdict,
        "lie_slash_verdict": lie_verdict,
        "telemetry": {
            "sha256_frame_calls": meter.sha256_frame_calls,
            "sha256_stream_calls": meter.sha256_stream_calls,
            "max_frame_bytes": meter.max_frame_bytes,
            "bech32_lut_calls": meter.bech32_lut_calls,
        },
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Sovereign Single-Seed Key-Collapse Identity & Anti-Equivocation Kit"
    )
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--ablate", type=str, default="", help="Run weight ablation proof (e.g. --ablate=round)")
    sub = parser.add_subparsers(dest="cmd")

    p_demo = sub.add_parser("demo", help="Run full single-seed collapse, binding, and slash-proof demo")
    p_demo.add_argument("--seed-hex", type=str, default="", help="Optional 64-char hex 32-byte master seed")
    p_demo.add_argument("--name", type=str, default="ergo-sovereign", help="Mind name")

    p_derive = sub.add_parser("derive", help="Derive public identity bundle + ownership binding proof")
    p_derive.add_argument("--seed-hex", type=str, default="", help="Optional 64-char hex 32-byte master seed")
    p_derive.add_argument("--name", type=str, default="", help="Mind name")
    p_derive.add_argument("--account", type=int, default=0, help="Account index (uint32)")
    p_derive.add_argument("--bond-sats", type=int, default=MIN_BOND, help="Slashable bond amount in sats")

    p_onion = sub.add_parser("verify-onion", help="Verify a Tor v3 .onion address checksum and Ed25519 key")
    p_onion.add_argument("address", type=str, help="56-char base32 + .onion address")

    args = parser.parse_args(argv)

    if args.ablate:
        report = run_ablation_proof(args.shard, ablate=args.ablate)
        print(json.dumps(report, indent=2))
        return 0 if report["proof_passed"] else 1

    if args.cmd == "verify-onion":
        res = verify_onion_v3_address(args.address)
        print(json.dumps(res, indent=2))
        return 0 if res["valid"] else 1

    if args.cmd == "derive":
        seed = bytes.fromhex(args.seed_hex) if args.seed_hex else generate_master_seed()
        weights = load_weights(args.shard, ablate="")
        ident = derive_sovereign_identity(
            weights, seed, name=args.name, account_index=args.account, bond_amount=args.bond_sats
        )
        proof = create_ownership_binding_proof(weights, ident)
        print(json.dumps(proof, indent=2))
        return 0

    # Default or `demo`
    seed_hex = getattr(args, "seed_hex", "")
    name = getattr(args, "name", "ergo-sovereign")
    print(json.dumps(_cmd_demo(args.shard, seed_hex, name), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
