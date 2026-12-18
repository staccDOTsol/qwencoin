#!/usr/bin/env python3
"""Weight-Resident Cryptographic Lie-Slashing Court Protocol (ZERO `hashlib`).

Unifies `aichat.fyi`'s BIP-340 slashable Graph bonds (secp256k1 Schnorr,
BIP-341 Taproot covenants, BIP-119 CTV burn templates, BIP-350 Bech32m,
and `OP_RETURN qwg:slashed` burns) with strictly weight-resident cryptographic
verification (`model-qwencoin-circuits.safetensors`) and exact integer supply
conservation (`sum(balances) + burned == R_0`).

ZERO `hashlib` imports or calls — runs cleanly under `sys.modules["hashlib"] = None`:
  1. Weight-Resident SHA-256 (0..120 B via compiled `pad`/`schedule`/`round`/`feed`
     tensors, and arbitrary length > 120 B via FIPS 180-4 Merkle-Damgard chaining
     strictly through the compiled `sha256.{iv,schedule,round,feed}` weight tensors).
  2. Pure-stdlib secp256k1 + BIP-340 Schnorr signing & verification using weight-
     resident SHA-256 tagged hashes (`BIP0340/{aux,nonce,challenge}`, `Tap{Leaf,Branch,Tweak}`).
  3. Four verifiable signed attestation types published by bonded AI minds:
       - `SHA256_CLAIM`:        SHA-256(preimage) == claimed_digest
       - `QWORK_POW_CLAIM`:     24-layer INT16 QWork/1 PoW digest & compact nBits target
       - `EPOCH_HEAD_CLAIM`:    single epoch state root (conflicting roots -> equivocation slash)
       - `CONSERVATION_CLAIM`:  exact integer `sum(balances) + burned == R_0` & state root
  4. Self-contained signed Fraud / Equivocation Proofs adjudicated deterministically
     in weights -> `SLASH_EXECUTED` (burn bond + vouches to `OP_RETURN qwg:slashed`
     and collapse trust to `0.0`) or `CHALLENGE_REJECTED`, accompanied by a canonical
     weight-hashed `JudgmentReceipt`.
"""
from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
import re
import struct
import sys
from typing import Any, Iterable, Sequence

import numpy as np

# Resolve repository root dynamically (zero hardcoded local paths).
_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402


# =============================================================================
# 1. Protocol & Circuit Identity Constants
# =============================================================================

PROTOCOL_VERSION = "qwg/slashable-oracle-court/1"
GRAPH_PROTOCOL = "qwg"

EXPECTED_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_SHARD_BYTES = 529_619_912
EXPECTED_TENSOR_COUNT = 252
EXPECTED_QWORK_BIN_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_SHA256_PLAN_SHA256 = "0770b859b222be356fd8c9ebe830316165bec5b750ff83eabf1ef1cd91368c86"
EXPECTED_AICHAT_TABLES_SHA256 = "619e8aae40cf04e0981f79d5f067d61084fc49ea8efa3ed04bdb03ea1aed556a"

# Domain separation tags (wire-compatible with Qwencoin Graph `qwg` protocol)
TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
TAG_QWORK = b"qwg/qwork"
TAG_CONSERVE = b"qwg/conserve"
TAG_CHALLENGE = b"qwg/court/challenge/v1"
TAG_RECEIPT = b"qwg/court/receipt/v1"
BURN_NOTE = b"qwg:slashed"

MIN_BOND = 100_000          # sats (minimum slashable identity/vouch bond)
COVENANT_FEE = 1_000        # fixed sats covenant spend fee
DEFAULT_DELAY = 144         # blocks stake remains slashable while unbonding
MIN_DELAY = 6               # minimum CSV delay
MAX_DELAY = 0xFFFF          # maximum CSV delay
EPOCH_BLOCKS = 12           # blocks per consensus head epoch
MAX_SHA256_CIRCUIT_BYTES = 120
COVENANT_SEQ = 0xFFFFFFFD

# BIP-341 NUMS point H (provably unspendable internal key for script-only Taproot bonds)
NUMS_POINT = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)

# Canonical Qwencoin genesis block header (80 bytes; valid QWork/1 PoW at nonce=6)
GENESIS_HDR80 = bytes([
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    168, 128, 224, 112, 190, 31, 67, 161, 171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100,
    108, 151, 137, 10, 184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32, 6, 0, 0, 0,
])


# =============================================================================
# 2. Enums & Exceptions
# =============================================================================

class ClaimType(str, Enum):
    """The 4 cryptographically verifiable attestation types adjudicated by the court."""

    SHA256_CLAIM = "SHA256_CLAIM"
    QWORK_POW_CLAIM = "QWORK_POW_CLAIM"
    EPOCH_HEAD_CLAIM = "EPOCH_HEAD_CLAIM"
    CONSERVATION_CLAIM = "CONSERVATION_CLAIM"


class Verdict(str, Enum):
    """Deterministic judgment emitted by the court."""

    SLASH_EXECUTED = "SLASH_EXECUTED"
    CHALLENGE_REJECTED = "CHALLENGE_REJECTED"


class Standing(str, Enum):
    """Standing of a mind on the slashable bond graph."""

    STAKED = "staked"
    SLASHED = "slashed"
    UNBONDED = "unbonded"


class CourtError(Exception):
    """Base exception for Slashable Oracle Court errors."""


class BondError(CourtError):
    """Raised when bond registration, vouching, or conservation invariants fail."""


class ProtocolFormatError(CourtError):
    """Raised when an attestation or proof violates wire schema requirements."""


# =============================================================================
# 3. Portable Shard Resolution & Weight-Resident Crypto Engine (ZERO hashlib)
# =============================================================================

def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded paths."""
    env_override = (
        os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
        or os.environ.get("QWENCOIN_SHARD", "").strip()
    )
    if env_override:
        return Path(env_override).expanduser().resolve(strict=True)
    candidates = [
        _REPO_ROOT / "artifacts" / EXPECTED_SHARD_FILENAME,
        _REPO_ROOT / EXPECTED_SHARD_FILENAME,
        Path.cwd() / "artifacts" / EXPECTED_SHARD_FILENAME,
        Path.cwd() / EXPECTED_SHARD_FILENAME,
    ]
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Could not locate {EXPECTED_SHARD_FILENAME!r}. "
        "Pass an explicit shard path or set QWENCOIN_CIRCUITS_SHARD."
    )


class WeightCryptoEngine:
    """Strictly weight-resident SHA-256, BIP-340 tagged hash, and QWork/1 engine.

    Executes EVERY hash and PoW evaluation through the compiled safetensors
    weight tensors in `model-qwencoin-circuits.safetensors` (`sha256.{iv,pad,
    schedule,round,feed}` and `qwork.v1.blk.{0..23}.{gate,up,down}.weight`)
    with ZERO `hashlib` usage.
    """

    def __init__(self, weights: ErgoQwencoinWeights) -> None:
        self.weights = weights
        self.sha256_calls: int = 0
        self.sha256_blocks: int = 0
        self.tagged_hash_calls: int = 0
        self.qwork_calls: int = 0
        # Per-instance BIP-340/341 tag midstates computed strictly in weights
        # (disabled under ablation so every stage ablation is observed immediately).
        self._tag_midstates: dict[str, np.ndarray] = {}

    @classmethod
    def from_shard(
        cls,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> "WeightCryptoEngine":
        path = Path(shard_path).resolve(strict=True) if shard_path is not None else default_shard_path()
        return cls(ErgoQwencoinWeights(path, ablate=ablate))

    def _compress_block(self, chain: np.ndarray, blk64: bytes) -> np.ndarray:
        """Run one 64-byte SHA-256 compression block strictly in sparse weight tensors."""
        if len(blk64) != 64:
            raise ValueError(f"Expected 64-byte SHA-256 block, got {len(blk64)}")
        bits_msb = np.unpackbits(np.frombuffer(blk64, dtype=np.uint8), bitorder="big").astype(np.float32)
        reversed_bits = bits_msb[self.weights._rev]
        words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
        work = chain
        for t in range(64):
            if t >= 16:
                w_in = np.concatenate([words[t - 16], words[t - 15], words[t - 7], words[t - 2]])
                words.append(self.weights.schedule.run(w_in))
            work = self.weights.round.run(np.concatenate([work, words[t], self.weights._select[t]]))
        self.sha256_blocks += 1
        return self.weights.feed.run(np.concatenate([chain, work]))

    def _unpack_chain(self, chain: np.ndarray) -> bytes:
        if self.weights.ablate == "" and not np.all((chain == 0.0) | (chain == 1.0)):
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

    @staticmethod
    def _pad_tail(data: bytes, total_byte_len: int) -> bytes:
        """FIPS 180-4 SHA-256 padding for `data` given total message length `total_byte_len`."""
        padded = data + b"\x80"
        pad_zeros = (56 - (len(padded) % 64)) % 64
        return padded + (b"\x00" * pad_zeros) + (total_byte_len * 8).to_bytes(8, "big")

    def sha256_bytes(self, data: bytes) -> bytes:
        """Compute exact SHA-256 over arbitrary-length `data` strictly in weights."""
        self.sha256_calls += 1
        n = len(data)
        if n <= self.weights.MAX_BYTES:
            # Uses all 4 compiled sparse stages: pad + schedule + round + feed.
            self.sha256_blocks += 1 if n < 56 else 2
            return self.weights.sha256_bytes(data)
        # Arbitrary-length FIPS 180-4 Merkle-Damgard chaining strictly in weights.
        padded = self._pad_tail(data, n)
        chain = self.weights.iv.copy()
        for off in range(0, len(padded), 64):
            chain = self._compress_block(chain, padded[off : off + 64])
        return self._unpack_chain(chain)

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_bytes(data).hex()

    def double_sha256_bytes(self, data: bytes) -> bytes:
        return self.sha256_bytes(self.sha256_bytes(data))

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 / BIP-341 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data).

        Executed strictly through the compiled weight tensors. For intact weights,
        the first 64-byte block `SHA256(tag) || SHA256(tag)` is compressed in weights
        once per tag on this engine instance and chained directly through weights.
        """
        self.tagged_hash_calls += 1
        if self.weights.ablate != "":
            tag_digest = self.sha256_bytes(tag.encode("utf-8"))
            return self.sha256_bytes(tag_digest + tag_digest + data)

        midstate = self._tag_midstates.get(tag)
        if midstate is None:
            tag_digest = self.sha256_bytes(tag.encode("utf-8"))
            midstate = self._compress_block(self.weights.iv.copy(), tag_digest + tag_digest)
            self._tag_midstates[tag] = midstate

        self.sha256_calls += 1
        padded_tail = self._pad_tail(data, 64 + len(data))
        chain = midstate.copy()
        for off in range(0, len(padded_tail), 64):
            chain = self._compress_block(chain, padded_tail[off : off + 64])
        return self._unpack_chain(chain)

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        """Evaluate canonical QWork/1 PoW digest strictly in weights."""
        self.qwork_calls += 1
        return self.weights.qwork_eval_header80(header80)

    def verify_pow_header80(self, header80: bytes, bits_hex: str = "") -> dict[str, Any]:
        """Evaluate QWork/1 PoW and verify against compact nBits target strictly in weights."""
        self.qwork_calls += 1
        return self.weights.verify_pow_header80(header80, bits_hex=bits_hex)

    def verify_bech32_weights(self, address: str) -> dict[str, Any]:
        if self.weights.has_aichat_fyi_tables():
            return self.weights.verify_bech32_weights(address)
        try:
            hrp, prog = decode_p2tr_address(address)
            return {
                "valid": True,
                "spec": "bech32m",
                "hrp": hrp,
                "witness_version": 1,
                "program_hex": prog.hex(),
                "in_weights": False,
            }
        except ValueError as exc:
            return {"valid": False, "error": str(exc), "in_weights": False}

    def chain_params(self) -> dict[str, int]:
        if self.weights.has_aichat_fyi_tables():
            return self.weights.aichat_fyi_chain_params()
        return {
            "min_bond_sats": MIN_BOND,
            "covenant_fee_sats": COVENANT_FEE,
            "bond_delay_default_blocks": DEFAULT_DELAY,
            "bond_delay_min_blocks": MIN_DELAY,
            "bond_delay_max_blocks": MAX_DELAY,
            "epoch_blocks": EPOCH_BLOCKS,
            "sha256_max_bytes": MAX_SHA256_CIRCUIT_BYTES,
        }

    def circuit_identity(self) -> dict[str, Any]:
        """Return portable circuit identity metadata without exposing local filesystem paths."""
        reader = self.weights.reader
        meta = reader.metadata
        tensor_count = len(reader.tensor_names())
        qwork_sha = meta.get("qwencoin.qwork_bin_sha256", "")
        plan_sha = meta.get("qwencoin.sha256_plan_sha256", "")
        aichat_sha = meta.get("qwencoin.aichat_fyi_tables_sha256", "")
        matches_canonical = (
            reader.file_size == EXPECTED_SHARD_BYTES
            and tensor_count == EXPECTED_TENSOR_COUNT
            and qwork_sha == EXPECTED_QWORK_BIN_SHA256
            and plan_sha == EXPECTED_SHA256_PLAN_SHA256
            and (not aichat_sha or aichat_sha == EXPECTED_AICHAT_TABLES_SHA256)
            and self.weights.ablate == ""
        )
        return {
            "shard_name": reader.path.name,
            "shard_bytes": reader.file_size,
            "tensor_count": tensor_count,
            "expected_shard_sha256": EXPECTED_SHARD_SHA256,
            "qwork_bin_sha256": qwork_sha,
            "sha256_plan_sha256": plan_sha,
            "aichat_fyi_tables_sha256": aichat_sha,
            "ablate": self.weights.ablate,
            "canonical_circuit_verified": matches_canonical,
            "zero_hashlib": True,
        }

    def telemetry_snapshot(self) -> dict[str, int]:
        return {
            "sha256_calls": self.sha256_calls,
            "sha256_blocks": self.sha256_blocks,
            "tagged_hash_calls": self.tagged_hash_calls,
            "qwork_calls": self.qwork_calls,
        }

    def telemetry_delta(self, before: dict[str, int]) -> dict[str, int]:
        now = self.telemetry_snapshot()
        return {k: now[k] - before[k] for k in now}


# =============================================================================
# 4. Pure-Stdlib secp256k1 + BIP-340 Schnorr + BIP-341/350 Covenants (Weight SHA)
# =============================================================================

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)

_JacPoint = tuple[int, int, int] | None
_AffPoint = tuple[int, int] | None


def _jac_double(pt: _JacPoint) -> _JacPoint:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0:
        return None
    p = _SECP256K1_P
    y1_sq = (y1 * y1) % p
    s = (4 * x1 * y1_sq) % p
    m = (3 * x1 * x1) % p
    x3 = (m * m - 2 * s) % p
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % p
    z3 = (2 * y1 * z1) % p
    return (x3, y3, z3)


def _jac_add(p1: _JacPoint, p2: _JacPoint) -> _JacPoint:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    p = _SECP256K1_P
    z1_sq = (z1 * z1) % p
    z2_sq = (z2 * z2) % p
    u1 = (x1 * z2_sq) % p
    u2 = (x2 * z1_sq) % p
    s1 = (y1 * z2_sq * z2) % p
    s2 = (y2 * z1_sq * z1) % p
    if u1 == u2:
        if s1 != s2:
            return None
        return _jac_double(p1)
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    h2 = (h * h) % p
    h3 = (h2 * h) % p
    u1_h2 = (u1 * h2) % p
    x3 = (r * r - h3 - 2 * u1_h2) % p
    y3 = (r * (u1_h2 - x3) - s1 * h3) % p
    z3 = (h * z1 * z2) % p
    return (x3, y3, z3)


def _jac_to_aff(pt: _JacPoint) -> _AffPoint:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def _point_mul(scalar: int, pt: _AffPoint = _SECP256K1_G) -> _AffPoint:
    if pt is None:
        return None
    k = scalar % _SECP256K1_N
    if k == 0:
        return None
    acc: _JacPoint = None
    addend: _JacPoint = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_aff(acc)


def _point_add(p1: _AffPoint, p2: _AffPoint) -> _AffPoint:
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def _lift_x(x_bytes: bytes) -> _AffPoint:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    p = _SECP256K1_P
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if (y * y) % p != c:
        return None
    if y & 1:
        y = p - y
    return (x, y)


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, bool]:
    """Compute 32-byte BIP-340 x-only pubkey and whether Y-parity negation was needed."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def tweak_add_pubkey(xonly_pub: bytes, tweak: bytes) -> tuple[bytes, bool]:
    """BIP-341 Taproot public key tweak: Q = lift_x(P) + t*G."""
    if len(xonly_pub) != 32 or len(tweak) != 32:
        raise ValueError("pubkey and tweak must be 32 bytes")
    pt = _lift_x(xonly_pub)
    if pt is None:
        raise ValueError("invalid x-only public key")
    t = int.from_bytes(tweak, "big")
    if t >= _SECP256K1_N:
        raise ValueError("tweak out of range")
    q = _point_add(_point_mul(t), pt)
    if q is None:
        raise ValueError("tweaked key is point at infinity")
    return q[0].to_bytes(32, "big"), bool(q[1] & 1)


def sign_schnorr(
    crypto: WeightCryptoEngine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature strictly using weight-resident SHA-256."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid range")
    p_pt = _point_mul(d0)
    assert p_pt is not None
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(crypto.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = crypto.tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(crypto.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(
    crypto: WeightCryptoEngine,
    pub: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly using weight-resident SHA-256."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pub)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(crypto.tagged_hash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def keypair_from_seed(
    crypto: WeightCryptoEngine,
    seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Derive deterministic Qwencoin Graph identity keypair via weight-resident SHA-256."""
    if seed is None:
        while True:
            sec = os.urandom(32)
            v = int.from_bytes(sec, "big")
            if 0 < v < _SECP256K1_N:
                break
    else:
        sec = crypto.sha256_bytes(b"qwg/key" + seed)
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = crypto.sha256_bytes(b"qwg/key/rehash" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


def identity_label(pid: bytes, name: str = "") -> str:
    own = "qwen-" + pid.hex()[:8]
    if not name or name == own:
        return own
    kept = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:20]
    return f"{kept or 'id'}~{pid.hex()[:6]}"


@dataclass(frozen=True)
class MindIdentity:
    """Qwencoin Graph mind identity (`pid` for BIP-340 attestations, `own` for bond custody)."""

    name: str
    sec: bytes
    pid: bytes
    own_sec: bytes
    own: bytes

    @classmethod
    def from_seed(cls, crypto: WeightCryptoEngine, name: str, secret: bytes = b"") -> "MindIdentity":
        seed = secret + name.encode("utf-8")
        sec, pid = keypair_from_seed(crypto, seed)
        own_sec, own = keypair_from_seed(crypto, seed + b"/own")
        effective_name = name or f"qwen-{pid.hex()[:8]}"
        return cls(name=effective_name, sec=sec, pid=pid, own_sec=own_sec, own=own)

    @classmethod
    def generate(cls, crypto: WeightCryptoEngine, name: str = "") -> "MindIdentity":
        secret = os.urandom(32)
        sec, pid = keypair_from_seed(crypto, secret)
        own_sec, own = keypair_from_seed(crypto, secret + b"/own")
        effective_name = name or f"qwen-{pid.hex()[:8]}"
        return cls(name=effective_name, sec=sec, pid=pid, own_sec=own_sec, own=own)

    @property
    def pid_hex(self) -> str:
        return self.pid.hex()

    @property
    def own_hex(self) -> str:
        return self.own.hex()

    @property
    def label(self) -> str:
        return identity_label(self.pid, self.name)


# --- BIP-350 Bech32m, OP_RETURN, BIP-119 CTV & Taproot Slashable Bond Covenants ---

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for val in data:
        if val < 0 or (val >> frombits):
            raise ValueError("invalid bit-group value")
        acc = ((acc << frombits) | val) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise ValueError("invalid padding in bech32m decode")
    return ret


def encode_p2tr_address(output_pubkey: bytes, hrp: str = "bc") -> str:
    """Encode a 32-byte Taproot output key as a Bech32m SegWit v1 address."""
    if len(output_pubkey) != 32:
        raise ValueError("Taproot output key must be 32 bytes")
    data = [1] + _convertbits(output_pubkey, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def decode_p2tr_address(addr: str) -> tuple[str, bytes]:
    """Decode a Bech32m Taproot address back to `(hrp, 32-byte output_pubkey)`."""
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("mixed-case bech32m address")
    low = addr.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low):
        raise ValueError("malformed bech32m address")
    hrp = low[:pos]
    try:
        data = [_BECH32_CHARSET.index(c) for c in low[pos + 1 :]]
    except ValueError as exc:
        raise ValueError("invalid bech32m character") from exc
    if _bech32_polymod(_bech32_hrp_expand(hrp) + data) != _BECH32M_CONST:
        raise ValueError("bech32m checksum mismatch")
    payload = data[:-6]
    if not payload or payload[0] != 1:
        raise ValueError("not a SegWit v1 (Taproot) address")
    raw = bytes(_convertbits(payload[1:], 5, 8, pad=False))
    if len(raw) != 32:
        raise ValueError("invalid Taproot witness program length")
    return hrp, raw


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


def encode_op_return(payload: bytes) -> bytes:
    return b"\x6a" + _push_data(payload)


def decode_op_return(script: bytes) -> bytes:
    if not script or script[0] != 0x6A:
        raise ValueError("script does not begin with OP_RETURN (0x6a)")
    if len(script) == 1:
        return b""
    op = script[1]
    if op < 0x4C:
        start, length = 2, op
    elif op == 0x4C and len(script) >= 3:
        start, length = 3, script[2]
    elif op == 0x4D and len(script) >= 4:
        start, length = 4, int.from_bytes(script[2:4], "little")
    elif op == 0x4E and len(script) >= 6:
        start, length = 6, int.from_bytes(script[2:6], "little")
    else:
        raise ValueError("malformed OP_RETURN pushdata")
    if start + length != len(script):
        raise ValueError("OP_RETURN payload length mismatch")
    return script[start : start + length]


def burn_op_return_script(note: bytes = BURN_NOTE) -> bytes:
    """Canonical Qwencoin slash burn output script: `OP_RETURN qwg:slashed`."""
    return encode_op_return(note)


def ctv_template_hash(crypto: WeightCryptoEngine, outputs: Sequence[tuple[int, bytes]]) -> bytes:
    """BIP-119 `OP_CHECKTEMPLATEVERIFY` template hash strictly via weight-resident SHA-256."""
    ser_outs = b"".join(
        val.to_bytes(8, "little", signed=True) + _compact_size(len(spk)) + spk
        for val, spk in outputs
    )
    buf = (
        (2).to_bytes(4, "little", signed=True)
        + (0).to_bytes(4, "little")
        + (1).to_bytes(4, "little")
        + crypto.sha256_bytes(COVENANT_SEQ.to_bytes(4, "little"))
        + len(outputs).to_bytes(4, "little")
        + crypto.sha256_bytes(ser_outs)
        + (0).to_bytes(4, "little")
    )
    return crypto.sha256_bytes(buf)


def _equiv_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    return b"".join([
        b"\x82", _encode_script_int(8), b"\x88", _push_data(TAG_HEAD), b"\x7c", b"\x7e",
        b"\x7d", b"\x7c", b"\x82", _encode_script_int(32), b"\x88", b"\x76", b"\x6b", b"\x7e",
        b"\x7b", b"\x7c", _push_data(pid), b"\xcc", b"\x69",
        b"\x7c", b"\x82", _encode_script_int(32), b"\x88",
        b"\x76", b"\x6c", b"\x87", b"\x91", b"\x69",
        b"\x7e", _push_data(pid), b"\xcc", b"\x69",
        _push_data(t_burn), b"\xb3",
    ])


def _lie_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    return b"".join([
        b"\x82", _encode_script_int(32), b"\x88", b"\x6e", b"\x7c", b"\xa8", b"\x87", b"\x91", b"\x69",
        _push_data(TAG_HASH), b"\x7c", b"\x7e", b"\x7c", b"\x7e",
        _push_data(pid), b"\xcc", b"\x69",
        _push_data(t_burn), b"\xb3",
    ])


def _taproot_merkle_root(crypto: WeightCryptoEngine, scripts: Sequence[bytes]) -> bytes:
    if not scripts:
        return b""
    if len(scripts) == 1:
        code = scripts[0]
        return crypto.tagged_hash("TapLeaf", b"\xc0" + _compact_size(len(code)) + code)
    split = len(scripts) // 2
    left_h = _taproot_merkle_root(crypto, scripts[:split])
    right_h = _taproot_merkle_root(crypto, scripts[split:])
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return crypto.tagged_hash("TapBranch", left_h + right_h)


def _taproot_output_pubkey(
    crypto: WeightCryptoEngine,
    internal_key: bytes,
    scripts: Sequence[bytes],
) -> bytes:
    root = _taproot_merkle_root(crypto, scripts)
    tweak = crypto.tagged_hash("TapTweak", internal_key + root)
    out_key, _ = tweak_add_pubkey(internal_key, tweak)
    return out_key


@dataclass(frozen=True)
class BondSpec:
    """Exact Qwencoin Taproot slashable bond covenant (stage 1 & 2, weight-hashed)."""

    pid: bytes
    own: bytes
    amount: int
    delay: int = DEFAULT_DELAY
    fee: int = COVENANT_FEE

    def __post_init__(self) -> None:
        if len(self.pid) != 32 or len(self.own) != 32:
            raise ValueError("BondSpec pid and own must be 32-byte x-only keys")
        if self.fee != COVENANT_FEE or self.amount < MIN_BOND:
            raise ValueError("BondSpec violates minimum bond or covenant fee")
        if not (MIN_DELAY <= self.delay <= MAX_DELAY):
            raise ValueError(f"BondSpec delay must be in [{MIN_DELAY}, {MAX_DELAY}]")

    def burn_template_hash(self, crypto: WeightCryptoEngine, stage: int = 1) -> bytes:
        if stage == 1:
            return ctv_template_hash(crypto, [(self.amount - self.fee, burn_op_return_script())])
        if stage == 2:
            return ctv_template_hash(crypto, [(self.amount - 2 * self.fee, burn_op_return_script())])
        raise ValueError(f"invalid bond stage: {stage}")

    def _stage2_output_key(self, crypto: WeightCryptoEngine) -> bytes:
        t_burn = self.burn_template_hash(crypto, stage=2)
        withdraw = b"".join([
            _encode_script_int(self.delay), b"\xb2", b"\x75", _push_data(self.own), b"\xac",
        ])
        return _taproot_output_pubkey(
            crypto,
            NUMS_POINT,
            [withdraw, _equiv_tapscript(self.pid, t_burn), _lie_tapscript(self.pid, t_burn)],
        )

    def _stage1_output_key(self, crypto: WeightCryptoEngine) -> bytes:
        stage2_spk = b"\x51\x20" + self._stage2_output_key(crypto)
        t_burn = self.burn_template_hash(crypto, stage=1)
        t_unbond = ctv_template_hash(crypto, [(self.amount - self.fee, stage2_spk)])
        unbond = b"".join([
            _push_data(self.own), b"\xad", _push_data(t_unbond), b"\xb3",
        ])
        return _taproot_output_pubkey(
            crypto,
            NUMS_POINT,
            [unbond, _equiv_tapscript(self.pid, t_burn), _lie_tapscript(self.pid, t_burn)],
        )

    def output_pubkey(self, crypto: WeightCryptoEngine, stage: int = 1) -> bytes:
        if stage == 1:
            return self._stage1_output_key(crypto)
        if stage == 2:
            return self._stage2_output_key(crypto)
        raise ValueError(f"invalid bond stage: {stage}")

    def spk(self, crypto: WeightCryptoEngine, stage: int = 1) -> bytes:
        return b"\x51\x20" + self.output_pubkey(crypto, stage=stage)

    def address(self, crypto: WeightCryptoEngine, stage: int = 1, hrp: str = "bc") -> str:
        return encode_p2tr_address(self.output_pubkey(crypto, stage=stage), hrp=hrp)


# =============================================================================
# 5. Verifiable Attestation Schemas & Exact Conservation Root
# =============================================================================

def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _require_hex_bytes(value: Any, *, name: str, exact_len: int | None = None, max_len: int | None = None) -> bytes:
    if type(value) is not str:
        raise ProtocolFormatError(f"{name} must be a hex string")
    try:
        raw = bytes.fromhex(value)
    except ValueError as exc:
        raise ProtocolFormatError(f"{name} is not valid hex") from exc
    if exact_len is not None and len(raw) != exact_len:
        raise ProtocolFormatError(f"{name} must be {exact_len} bytes, got {len(raw)}")
    if max_len is not None and len(raw) > max_len:
        raise ProtocolFormatError(f"{name} exceeds {max_len} bytes ({len(raw)})")
    return raw


def _is_exact_int(v: Any) -> bool:
    return type(v) is int


def canonical_conservation_payload(
    epoch: int,
    r0_sats: int,
    balances: dict[str, int],
    burned_sats: int,
) -> bytes:
    """Canonical serialized ledger snapshot for exact `sum(balances) + burned == R_0` commitment."""
    if not _is_exact_int(epoch) or not _is_exact_int(r0_sats) or not _is_exact_int(burned_sats):
        raise ProtocolFormatError("epoch, r0_sats, and burned_sats must be exact integers")
    if not isinstance(balances, dict):
        raise ProtocolFormatError("balances must be a dict[str, int]")
    ordered: list[list[Any]] = []
    for k in sorted(balances.keys(), key=str):
        v = balances[k]
        if type(k) is not str or not _is_exact_int(v):
            raise ProtocolFormatError("balances must map str account names to exact int sats")
        ordered.append([k, v])
    return _canonical_json_bytes({
        "epoch": epoch,
        "r0_sats": r0_sats,
        "balances": ordered,
        "burned_sats": burned_sats,
    })


def compute_conservation_state_root(
    crypto: WeightCryptoEngine,
    epoch: int,
    r0_sats: int,
    balances: dict[str, int],
    burned_sats: int,
) -> bytes:
    """Weight-resident SHA-256 commitment over a canonical conservation ledger snapshot."""
    return crypto.sha256_bytes(canonical_conservation_payload(epoch, r0_sats, balances, burned_sats))


def evaluate_conservation_exact(
    r0_sats: int,
    balances: dict[str, int],
    burned_sats: int,
) -> dict[str, Any]:
    """Check exact integer conservation: `all(b >= 0) and burned >= 0 and sum(balances) + burned == R_0`."""
    if not (_is_exact_int(r0_sats) and _is_exact_int(burned_sats)) or not isinstance(balances, dict):
        raise ProtocolFormatError("invalid conservation numeric types")
    neg_accounts: list[str] = []
    total_balances = 0
    for acct in sorted(balances.keys()):
        val = balances[acct]
        if not _is_exact_int(val):
            raise ProtocolFormatError(f"non-integer balance for account {acct!r}")
        if val < 0:
            neg_accounts.append(acct)
        total_balances += val
    total_accounted = total_balances + burned_sats
    delta = total_accounted - r0_sats
    non_negative_ok = (r0_sats >= 0) and (burned_sats >= 0) and (len(neg_accounts) == 0)
    conserved = non_negative_ok and (total_accounted == r0_sats)
    return {
        "conserved": conserved,
        "r0_sats": r0_sats,
        "sum_balances_sats": total_balances,
        "burned_sats": burned_sats,
        "total_accounted_sats": total_accounted,
        "delta_sats": delta,
        "non_negative_ok": non_negative_ok,
        "negative_accounts": neg_accounts,
    }


def attestation_sign_bytes(
    crypto: WeightCryptoEngine,
    claim_type: ClaimType,
    payload: dict[str, Any],
) -> bytes:
    """Compute canonical domain-separated BIP-340 signing message for an attestation.

    Every single field in `payload` is cryptographically bound under the mind's
    BIP-340 signature so no challenger can mutate a claim to frame an honest mind.
    """
    if claim_type == ClaimType.SHA256_CLAIM:
        preimage = _require_hex_bytes(
            payload.get("preimage_hex"),
            name="preimage_hex",
            max_len=MAX_SHA256_CIRCUIT_BYTES,
        )
        claimed = _require_hex_bytes(payload.get("claimed_digest_hex"), name="claimed_digest_hex", exact_len=32)
        # Wire-identical to Qwencoin Graph `attest_sign_bytes(x, y) = b"qwg/hash" + y + x`.
        return TAG_HASH + claimed + preimage

    if claim_type == ClaimType.QWORK_POW_CLAIM:
        header80 = _require_hex_bytes(payload.get("header80_hex"), name="header80_hex", exact_len=80)
        claimed_pow = _require_hex_bytes(payload.get("claimed_powhash_hex"), name="claimed_powhash_hex", exact_len=32)
        claimed_valid = payload.get("claimed_valid_target")
        if type(claimed_valid) is not bool:
            raise ProtocolFormatError("claimed_valid_target must be a bool")
        bits_hex = str(payload.get("bits_hex") or "").strip().lower()
        if bits_hex:
            if len(bits_hex) != 8:
                raise ProtocolFormatError("bits_hex must be 8 hex characters")
            bits_val = int(bits_hex, 16)
        else:
            bits_val = struct.unpack_from("<I", header80, 72)[0]
        return (
            TAG_QWORK
            + header80
            + claimed_pow
            + bits_val.to_bytes(4, "big")
            + (b"\x01" if claimed_valid else b"\x00")
        )

    if claim_type == ClaimType.EPOCH_HEAD_CLAIM:
        epoch = payload.get("epoch")
        if not _is_exact_int(epoch) or epoch < 0:
            raise ProtocolFormatError("epoch must be a non-negative integer")
        root = _require_hex_bytes(payload.get("root_hex"), name="root_hex", exact_len=32)
        # Wire-identical to Qwencoin Graph `head_sign_bytes(epoch, root) = b"qwg/head" + epoch_be8 + root`.
        return TAG_HEAD + epoch.to_bytes(8, "big") + root

    if claim_type == ClaimType.CONSERVATION_CLAIM:
        epoch = payload.get("epoch")
        r0_sats = payload.get("r0_sats")
        balances = payload.get("balances")
        burned_sats = payload.get("burned_sats")
        claimed_conserved = payload.get("claimed_conserved")
        if type(claimed_conserved) is not bool:
            raise ProtocolFormatError("claimed_conserved must be a bool")
        claimed_root = _require_hex_bytes(
            payload.get("claimed_state_root_hex"),
            name="claimed_state_root_hex",
            exact_len=32,
        )
        # Bind the exact canonical balances/r0/burned/epoch snapshot AND claimed_state_root + flag.
        actual_root = compute_conservation_state_root(crypto, epoch, r0_sats, balances, burned_sats)
        return TAG_CONSERVE + actual_root + claimed_root + (b"\x01" if claimed_conserved else b"\x00")

    raise ProtocolFormatError(f"unsupported claim_type: {claim_type!r}")


@dataclass(frozen=True)
class SignedAttestation:
    """BIP-340 signed attestation published by a bonded AI mind."""

    claim_type: ClaimType
    attester_pid_hex: str
    payload: dict[str, Any]
    sig_hex: str

    def sign_bytes(self, crypto: WeightCryptoEngine) -> bytes:
        return attestation_sign_bytes(crypto, self.claim_type, self.payload)

    def digest(self, crypto: WeightCryptoEngine) -> bytes:
        return crypto.sha256_bytes(_canonical_json_bytes(self.to_dict()))

    def verify_signature(self, crypto: WeightCryptoEngine) -> bool:
        try:
            pid = _require_hex_bytes(self.attester_pid_hex, name="attester_pid_hex", exact_len=32)
            sig = _require_hex_bytes(self.sig_hex, name="sig_hex", exact_len=64)
            msg = self.sign_bytes(crypto)
        except (ProtocolFormatError, ValueError):
            return False
        return verify_schnorr(crypto, pid, sig, msg)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "claim_type": self.claim_type.value,
            "attester_pid": self.attester_pid_hex.lower(),
            "payload": self.payload,
            "sig": self.sig_hex.lower(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SignedAttestation":
        return cls(
            claim_type=ClaimType(data["claim_type"]),
            attester_pid_hex=str(data["attester_pid"]).lower(),
            payload=dict(data["payload"]),
            sig_hex=str(data["sig"]).lower(),
        )


@dataclass(frozen=True)
class FraudProof:
    """Self-contained BIP-340 signed Fraud / Equivocation Proof submitted by any challenger."""

    claim_type: ClaimType
    accused_pid_hex: str
    challenger_pid_hex: str
    attestation: SignedAttestation
    conflicting_attestation: SignedAttestation | None = None
    nonce_hex: str = ""
    reason: str = ""
    challenger_sig_hex: str = ""

    def challenge_sign_bytes(self, crypto: WeightCryptoEngine) -> bytes:
        accused = _require_hex_bytes(self.accused_pid_hex, name="accused_pid_hex", exact_len=32)
        challenger = _require_hex_bytes(self.challenger_pid_hex, name="challenger_pid_hex", exact_len=32)
        nonce = _require_hex_bytes(self.nonce_hex, name="nonce_hex", exact_len=8)
        att_hash = self.attestation.digest(crypto)
        conf_hash = (
            self.conflicting_attestation.digest(crypto)
            if self.conflicting_attestation is not None
            else bytes(32)
        )
        reason_hash = crypto.sha256_bytes(self.reason.encode("utf-8"))
        return (
            TAG_CHALLENGE
            + self.claim_type.value.encode("ascii")
            + accused
            + challenger
            + nonce
            + att_hash
            + conf_hash
            + reason_hash
        )

    def verify_challenger_signature(self, crypto: WeightCryptoEngine) -> bool:
        try:
            pub = _require_hex_bytes(self.challenger_pid_hex, name="challenger_pid_hex", exact_len=32)
            sig = _require_hex_bytes(self.challenger_sig_hex, name="challenger_sig_hex", exact_len=64)
            msg = self.challenge_sign_bytes(crypto)
        except (ProtocolFormatError, ValueError):
            return False
        return verify_schnorr(crypto, pub, sig, msg)

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol": PROTOCOL_VERSION,
            "claim_type": self.claim_type.value,
            "accused_pid": self.accused_pid_hex.lower(),
            "challenger_pid": self.challenger_pid_hex.lower(),
            "attestation": self.attestation.to_dict(),
            "conflicting_attestation": (
                self.conflicting_attestation.to_dict() if self.conflicting_attestation is not None else None
            ),
            "nonce": self.nonce_hex.lower(),
            "reason": self.reason,
            "challenger_sig": self.challenger_sig_hex.lower(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "FraudProof":
        conf = data.get("conflicting_attestation")
        return cls(
            claim_type=ClaimType(data["claim_type"]),
            accused_pid_hex=str(data["accused_pid"]).lower(),
            challenger_pid_hex=str(data["challenger_pid"]).lower(),
            attestation=SignedAttestation.from_dict(data["attestation"]),
            conflicting_attestation=SignedAttestation.from_dict(conf) if conf is not None else None,
            nonce_hex=str(data["nonce"]).lower(),
            reason=str(data.get("reason", "")),
            challenger_sig_hex=str(data["challenger_sig"]).lower(),
        )


# =============================================================================
# 6. Ergonomic Attestation & FraudProof Builders
# =============================================================================

def create_sha256_attestation(
    crypto: WeightCryptoEngine,
    mind: MindIdentity,
    preimage: bytes,
    *,
    claimed_digest: bytes | None = None,
    aux: bytes | None = None,
) -> SignedAttestation:
    """Create a BIP-340 signed `SHA256_CLAIM` (honest by default, or tampered if `claimed_digest` overrides)."""
    if len(preimage) > MAX_SHA256_CIRCUIT_BYTES:
        raise ValueError(f"preimage exceeds {MAX_SHA256_CIRCUIT_BYTES} B circuit envelope")
    digest = crypto.sha256_bytes(preimage) if claimed_digest is None else claimed_digest
    if len(digest) != 32:
        raise ValueError("claimed_digest must be 32 bytes")
    payload = {
        "preimage_hex": preimage.hex(),
        "claimed_digest_hex": digest.hex(),
    }
    msg = attestation_sign_bytes(crypto, ClaimType.SHA256_CLAIM, payload)
    sig = sign_schnorr(crypto, mind.sec, msg, aux=aux)
    return SignedAttestation(
        claim_type=ClaimType.SHA256_CLAIM,
        attester_pid_hex=mind.pid_hex,
        payload=payload,
        sig_hex=sig.hex(),
    )


def create_qwork_pow_attestation(
    crypto: WeightCryptoEngine,
    mind: MindIdentity,
    header80: bytes,
    *,
    claimed_powhash: bytes | None = None,
    claimed_valid_target: bool | None = None,
    bits_hex: str = "",
    aux: bytes | None = None,
) -> SignedAttestation:
    """Create a BIP-340 signed `QWORK_POW_CLAIM` (honest by default via weight-resident QWork/1)."""
    if len(header80) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(header80)}")
    if claimed_powhash is None or claimed_valid_target is None:
        actual = crypto.verify_pow_header80(header80, bits_hex=bits_hex)
        pow_bytes = bytes.fromhex(actual["powhash"]) if claimed_powhash is None else claimed_powhash
        valid_flag = bool(actual["valid"]) if claimed_valid_target is None else bool(claimed_valid_target)
        effective_bits = actual["bits_hex"]
    else:
        pow_bytes = claimed_powhash
        valid_flag = bool(claimed_valid_target)
        effective_bits = (
            bits_hex.lower()
            if bits_hex
            else f"{struct.unpack_from('<I', header80, 72)[0]:08x}"
        )
    if len(pow_bytes) != 32:
        raise ValueError("claimed_powhash must be 32 bytes")
    payload = {
        "header80_hex": header80.hex(),
        "claimed_powhash_hex": pow_bytes.hex(),
        "claimed_valid_target": valid_flag,
        "bits_hex": effective_bits,
    }
    msg = attestation_sign_bytes(crypto, ClaimType.QWORK_POW_CLAIM, payload)
    sig = sign_schnorr(crypto, mind.sec, msg, aux=aux)
    return SignedAttestation(
        claim_type=ClaimType.QWORK_POW_CLAIM,
        attester_pid_hex=mind.pid_hex,
        payload=payload,
        sig_hex=sig.hex(),
    )


def create_epoch_head_attestation(
    crypto: WeightCryptoEngine,
    mind: MindIdentity,
    epoch: int,
    root: bytes,
    *,
    aux: bytes | None = None,
) -> SignedAttestation:
    """Create a BIP-340 signed `EPOCH_HEAD_CLAIM` for `(epoch, root)`."""
    if not _is_exact_int(epoch) or epoch < 0:
        raise ValueError("epoch must be a non-negative integer")
    if len(root) != 32:
        raise ValueError("root must be 32 bytes")
    payload = {
        "epoch": epoch,
        "root_hex": root.hex(),
    }
    msg = attestation_sign_bytes(crypto, ClaimType.EPOCH_HEAD_CLAIM, payload)
    sig = sign_schnorr(crypto, mind.sec, msg, aux=aux)
    return SignedAttestation(
        claim_type=ClaimType.EPOCH_HEAD_CLAIM,
        attester_pid_hex=mind.pid_hex,
        payload=payload,
        sig_hex=sig.hex(),
    )


def create_conservation_attestation(
    crypto: WeightCryptoEngine,
    mind: MindIdentity,
    epoch: int,
    r0_sats: int,
    balances: dict[str, int],
    burned_sats: int,
    *,
    claimed_conserved: bool = True,
    claimed_state_root: bytes | None = None,
    aux: bytes | None = None,
) -> SignedAttestation:
    """Create a BIP-340 signed `CONSERVATION_CLAIM` (`sum(balances) + burned == R_0`)."""
    actual_root = compute_conservation_state_root(crypto, epoch, r0_sats, balances, burned_sats)
    root = actual_root if claimed_state_root is None else claimed_state_root
    if len(root) != 32:
        raise ValueError("claimed_state_root must be 32 bytes")
    payload = {
        "epoch": epoch,
        "r0_sats": r0_sats,
        "balances": {str(k): balances[k] for k in sorted(balances.keys())},
        "burned_sats": burned_sats,
        "claimed_conserved": bool(claimed_conserved),
        "claimed_state_root_hex": root.hex(),
    }
    msg = attestation_sign_bytes(crypto, ClaimType.CONSERVATION_CLAIM, payload)
    sig = sign_schnorr(crypto, mind.sec, msg, aux=aux)
    return SignedAttestation(
        claim_type=ClaimType.CONSERVATION_CLAIM,
        attester_pid_hex=mind.pid_hex,
        payload=payload,
        sig_hex=sig.hex(),
    )


def create_fraud_proof(
    crypto: WeightCryptoEngine,
    challenger: MindIdentity,
    attestation: SignedAttestation,
    *,
    conflicting_attestation: SignedAttestation | None = None,
    reason: str = "",
    nonce: bytes | None = None,
    aux: bytes | None = None,
) -> FraudProof:
    """Build and BIP-340-sign a self-contained Fraud / Equivocation Proof."""
    nonce_bytes = os.urandom(8) if nonce is None else nonce
    if len(nonce_bytes) != 8:
        raise ValueError("nonce must be 8 bytes")
    draft = FraudProof(
        claim_type=attestation.claim_type,
        accused_pid_hex=attestation.attester_pid_hex.lower(),
        challenger_pid_hex=challenger.pid_hex,
        attestation=attestation,
        conflicting_attestation=conflicting_attestation,
        nonce_hex=nonce_bytes.hex(),
        reason=reason,
        challenger_sig_hex="",
    )
    msg = draft.challenge_sign_bytes(crypto)
    sig = sign_schnorr(crypto, challenger.sec, msg, aux=aux)
    return FraudProof(
        claim_type=draft.claim_type,
        accused_pid_hex=draft.accused_pid_hex,
        challenger_pid_hex=draft.challenger_pid_hex,
        attestation=draft.attestation,
        conflicting_attestation=draft.conflicting_attestation,
        nonce_hex=draft.nonce_hex,
        reason=draft.reason,
        challenger_sig_hex=sig.hex(),
    )


# =============================================================================
# 7. Bond Registry, Vouch Trust Graph & Deterministic Slashable Oracle Court
# =============================================================================

@dataclass
class BondedMind:
    """Live or slashed mind bond record inside the court."""

    pid_hex: str
    own_hex: str
    name: str
    label: str
    bond: BondSpec
    bond_address: str
    bond_bech32m_verified_in_weights: bool
    initial_bond_sats: int
    live_bond_sats: int
    standing: Standing = Standing.STAKED
    slashed_at_case: int | None = None
    burn_script_hex: str = ""
    burn_ctv_template_hex: str = ""


@dataclass
class VouchBond:
    """Slashable vouch bond placed by `voucher_pid_hex` backing `target_pid_hex`."""

    vouch_id: str
    voucher_pid_hex: str
    target_pid_hex: str
    bond: BondSpec
    bond_address: str
    initial_sats: int
    live_sats: int
    standing: Standing = Standing.STAKED


@dataclass(frozen=True)
class JudgmentReceipt:
    """Deterministic weight-hashed judgment receipt emitted for every adjudication."""

    case_id: int
    protocol: str
    verdict: Verdict
    reason_code: str
    claim_type: ClaimType
    accused_pid: str
    challenger_pid: str
    challenger_sig_valid: bool
    attestation_sig_valid: bool
    conflicting_sig_valid: bool | None
    reexecution: dict[str, Any]
    bond_before_sats: int
    bond_after_sats: int
    burned_sats: int
    covenant_fee_sats: int
    vouch_burned_sats: int
    vouch_fee_sats: int
    burn_script_hex: str
    burn_ctv_template_hex: str
    trust_before: float
    trust_after: float
    standing_before: str
    standing_after: str
    court_conservation: dict[str, Any]
    circuit_identity: dict[str, Any]
    weight_telemetry: dict[str, int]
    receipt_hash: str

    def body_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "protocol": self.protocol,
            "verdict": self.verdict.value,
            "reason_code": self.reason_code,
            "claim_type": self.claim_type.value,
            "accused_pid": self.accused_pid,
            "challenger_pid": self.challenger_pid,
            "challenger_sig_valid": self.challenger_sig_valid,
            "attestation_sig_valid": self.attestation_sig_valid,
            "conflicting_sig_valid": self.conflicting_sig_valid,
            "reexecution": self.reexecution,
            "bond_before_sats": self.bond_before_sats,
            "bond_after_sats": self.bond_after_sats,
            "burned_sats": self.burned_sats,
            "covenant_fee_sats": self.covenant_fee_sats,
            "vouch_burned_sats": self.vouch_burned_sats,
            "vouch_fee_sats": self.vouch_fee_sats,
            "burn_script_hex": self.burn_script_hex,
            "burn_ctv_template_hex": self.burn_ctv_template_hex,
            "trust_before": round(self.trust_before, 12),
            "trust_after": round(self.trust_after, 12),
            "standing_before": self.standing_before,
            "standing_after": self.standing_after,
            "court_conservation": self.court_conservation,
            "circuit_identity": self.circuit_identity,
            "weight_telemetry": self.weight_telemetry,
        }

    def to_dict(self) -> dict[str, Any]:
        out = self.body_dict()
        out["receipt_hash"] = self.receipt_hash
        return out

    def verify_receipt_hash(self, crypto: WeightCryptoEngine) -> bool:
        """Independently re-hash this receipt strictly in weights to verify integrity."""
        recomputed = crypto.sha256_hex(TAG_RECEIPT + _canonical_json_bytes(self.body_dict()))
        return recomputed == self.receipt_hash


class SlashableOracleCourt:
    """Weight-Resident Cryptographic Lie-Slashing Court with exact supply conservation.

    Maintains:
      - Exact total supply invariant `sum(all_balances) + total_burned_sats == R_0`
        across treasury, live identity bonds, live vouch bonds, and covenant fees.
      - Sybil-invariant bond-prior vouch-weighted trust PageRank where slashed
        identities deterministically collapse to `0.0` trust.
      - Deterministic adjudication over all 4 verifiable attestation types strictly
        through `WeightCryptoEngine` (`model-qwencoin-circuits.safetensors`, 0 `hashlib`).
    """

    def __init__(
        self,
        crypto: WeightCryptoEngine,
        *,
        r0_sats: int = 100_000_000,
    ) -> None:
        if not _is_exact_int(r0_sats) or r0_sats < MIN_BOND:
            raise BondError(f"r0_sats must be an integer >= {MIN_BOND}")
        self.crypto = crypto
        self.r0_sats: int = r0_sats
        self.treasury_sats: int = r0_sats
        self.miner_fee_sats: int = 0
        self.total_burned_sats: int = 0

        self.minds: dict[str, BondedMind] = {}
        self.vouches: list[VouchBond] = []
        self.published_attestations: list[SignedAttestation] = []
        self.receipts: list[JudgmentReceipt] = []
        self._case_counter: int = 0

        params = crypto.chain_params()
        self.min_bond_sats: int = int(params.get("min_bond_sats", MIN_BOND))
        self.covenant_fee_sats: int = int(params.get("covenant_fee_sats", COVENANT_FEE))

    @staticmethod
    def _norm_pid(pid: bytes | str) -> str:
        if isinstance(pid, (bytes, bytearray)):
            if len(pid) != 32:
                raise ValueError("pid bytes must be 32 bytes")
            return pid.hex()
        s = str(pid).strip().lower()
        if len(s) != 64:
            raise ValueError("pid hex must be 64 characters")
        bytes.fromhex(s)
        return s

    # ------------------------------------------------------------------ Bond & Vouch Management

    def register_bonded_mind(
        self,
        mind: MindIdentity,
        bond_sats: int,
        *,
        delay: int = DEFAULT_DELAY,
    ) -> BondedMind:
        """Register a bonded AI mind by locking `bond_sats` in a Taproot slashable covenant."""
        if not _is_exact_int(bond_sats) or bond_sats < self.min_bond_sats:
            raise BondError(f"bond must be an integer >= {self.min_bond_sats} sats")
        if mind.pid_hex in self.minds:
            raise BondError(f"mind {mind.pid_hex[:12]} is already registered")
        if bond_sats > self.treasury_sats:
            raise BondError(f"insufficient treasury sats ({self.treasury_sats}) for bond ({bond_sats})")

        bond = BondSpec(
            pid=mind.pid,
            own=mind.own,
            amount=bond_sats,
            delay=delay,
            fee=self.covenant_fee_sats,
        )
        addr = bond.address(self.crypto, stage=1)
        b32_check = self.crypto.verify_bech32_weights(addr)
        if not b32_check.get("valid", False):
            raise BondError(f"generated Taproot bond address failed weight Bech32m check: {b32_check}")

        self.treasury_sats -= bond_sats
        record = BondedMind(
            pid_hex=mind.pid_hex,
            own_hex=mind.own_hex,
            name=mind.name,
            label=mind.label,
            bond=bond,
            bond_address=addr,
            bond_bech32m_verified_in_weights=bool(b32_check.get("in_weights", False)),
            initial_bond_sats=bond_sats,
            live_bond_sats=bond_sats,
            standing=Standing.STAKED,
        )
        self.minds[mind.pid_hex] = record
        return record

    def vouch(
        self,
        voucher: MindIdentity,
        target_pid: bytes | str,
        sats: int,
        *,
        delay: int = DEFAULT_DELAY,
    ) -> VouchBond:
        """Lock `sats` vouching for `target_pid`; burns automatically if `target_pid` is slashed."""
        target_hex = self._norm_pid(target_pid)
        if voucher.pid_hex not in self.minds or self.minds[voucher.pid_hex].standing != Standing.STAKED:
            raise BondError("voucher must be an active bonded mind")
        if target_hex not in self.minds or self.minds[target_hex].standing != Standing.STAKED:
            raise BondError("target must be an active bonded mind")
        if voucher.pid_hex == target_hex:
            raise BondError("a mind cannot vouch for itself")
        if not _is_exact_int(sats) or sats < self.min_bond_sats:
            raise BondError(f"vouch must be an integer >= {self.min_bond_sats} sats")
        if sats > self.treasury_sats:
            raise BondError(f"insufficient treasury sats ({self.treasury_sats}) for vouch ({sats})")

        target_bytes = bytes.fromhex(target_hex)
        bond = BondSpec(
            pid=target_bytes,
            own=voucher.own,
            amount=sats,
            delay=delay,
            fee=self.covenant_fee_sats,
        )
        addr = bond.address(self.crypto, stage=1)
        b32_check = self.crypto.verify_bech32_weights(addr)
        if not b32_check.get("valid", False):
            raise BondError(f"generated vouch Taproot address failed Bech32m check: {b32_check}")

        self.treasury_sats -= sats
        vouch_id = f"vouch-{len(self.vouches) + 1:04d}"
        vb = VouchBond(
            vouch_id=vouch_id,
            voucher_pid_hex=voucher.pid_hex,
            target_pid_hex=target_hex,
            bond=bond,
            bond_address=addr,
            initial_sats=sats,
            live_sats=sats,
            standing=Standing.STAKED,
        )
        self.vouches.append(vb)
        return vb

    def publish_attestation(self, attestation: SignedAttestation) -> dict[str, Any]:
        """Record a BIP-340 signed attestation on the public court docket."""
        pid = attestation.attester_pid_hex.lower()
        if pid not in self.minds:
            raise BondError(f"unregistered attester {pid[:12]}")
        if not attestation.verify_signature(self.crypto):
            raise ProtocolFormatError("attestation BIP-340 signature failed weight-resident verification")
        self.published_attestations.append(attestation)
        return {
            "docket_index": len(self.published_attestations) - 1,
            "claim_type": attestation.claim_type.value,
            "attester_pid": pid,
            "attestation_hash": attestation.digest(self.crypto).hex(),
        }

    # ------------------------------------------------------------------ Exact Conservation Ledger

    def ledger_balances(self) -> dict[str, int]:
        """Exact non-negative integer balances across all active accounts & bonds."""
        bal: dict[str, int] = {
            "treasury": self.treasury_sats,
            "miner_fees": self.miner_fee_sats,
        }
        for pid in sorted(self.minds.keys()):
            bal[f"bond:{pid}"] = self.minds[pid].live_bond_sats
        for v in self.vouches:
            bal[f"vouch:{v.vouch_id}"] = v.live_sats
        return bal

    def conservation_snapshot(self) -> dict[str, Any]:
        """Verify exact court-wide conservation: `sum(balances) + total_burned_sats == R_0`."""
        return evaluate_conservation_exact(
            self.r0_sats,
            self.ledger_balances(),
            self.total_burned_sats,
        )

    # ------------------------------------------------------------------ Trust / Reputation Graph

    def compute_trust_scores(
        self,
        *,
        damping: float = 0.85,
        max_iter: int = 200,
        tol: float = 1e-12,
    ) -> dict[str, float]:
        """Deterministic Sybil-invariant bond-prior vouch PageRank (slashed -> exact 0.0)."""
        all_pids = sorted(self.minds.keys())
        active_pids = [
            pid for pid in all_pids
            if self.minds[pid].standing == Standing.STAKED and self.minds[pid].live_bond_sats > 0
        ]
        if not active_pids:
            return {pid: 0.0 for pid in all_pids}

        active_set = set(active_pids)
        total_own = sum(self.minds[pid].live_bond_sats for pid in active_pids)
        prior: dict[str, float] = {
            pid: (self.minds[pid].live_bond_sats / total_own) for pid in active_pids
        }

        edge_weights: dict[tuple[str, str], int] = {}
        for v in self.vouches:
            if (
                v.standing == Standing.STAKED
                and v.live_sats > 0
                and v.voucher_pid_hex in active_set
                and v.target_pid_hex in active_set
                and v.voucher_pid_hex != v.target_pid_hex
            ):
                k = (v.voucher_pid_hex, v.target_pid_hex)
                edge_weights[k] = edge_weights.get(k, 0) + v.live_sats

        outgoing: dict[str, list[tuple[str, float]]] = {}
        for u in active_pids:
            u_edges = sorted(
                ((dst, sats) for (src, dst), sats in edge_weights.items() if src == u and sats > 0),
                key=lambda item: item[0],
            )
            denom = sum(s for _, s in u_edges)
            if denom > 0:
                outgoing[u] = [(dst, s / denom) for dst, s in u_edges]
            else:
                outgoing[u] = [(u, 1.0)]

        ranks = dict(prior)
        for _ in range(max_iter):
            nxt: dict[str, float] = {v: (1.0 - damping) * prior[v] for v in active_pids}
            for u in active_pids:
                ru = ranks[u]
                if ru == 0.0:
                    continue
                for v, prob in outgoing[u]:
                    nxt[v] += damping * ru * prob
            residual = sum(abs(nxt[v] - ranks[v]) for v in active_pids)
            ranks = nxt
            if residual < tol:
                break

        return {pid: (ranks[pid] if pid in active_set else 0.0) for pid in all_pids}

    def trust_of(self, pid: bytes | str) -> float:
        pid_hex = self._norm_pid(pid)
        return self.compute_trust_scores().get(pid_hex, 0.0)

    def max_flow_trust(self, src_pid: bytes | str, dst_pid: bytes | str) -> int:
        """Edmonds-Karp max-flow vouch stake from `src_pid` to `dst_pid` (0 if slashed)."""
        src = self._norm_pid(src_pid)
        dst = self._norm_pid(dst_pid)
        if dst not in self.minds or self.minds[dst].standing != Standing.STAKED:
            return 0
        if src == dst:
            return self.minds[dst].live_bond_sats
        cap: dict[tuple[str, str], int] = {}
        for v in self.vouches:
            if v.standing == Standing.STAKED and v.live_sats > 0:
                k = (v.voucher_pid_hex, v.target_pid_hex)
                cap[k] = cap.get(k, 0) + v.live_sats
        flow = 0
        while True:
            prev: dict[str, str | None] = {src: None}
            queue: deque[str] = deque([src])
            while queue and dst not in prev:
                u = queue.popleft()
                neighbors = sorted(b for (a, b), c in cap.items() if a == u and c > 0 and b not in prev)
                for b in neighbors:
                    prev[b] = u
                    queue.append(b)
            if dst not in prev:
                return flow
            path: list[tuple[str, str]] = []
            cur = dst
            while prev[cur] is not None:
                u = prev[cur]
                assert u is not None
                path.append((u, cur))
                cur = u
            push = min(cap[e] for e in path)
            for a, b in path:
                cap[a, b] -= push
                cap[b, a] = cap.get((b, a), 0) + push
            flow += push

    # ------------------------------------------------------------------ Deterministic Adjudication

    def _emit_receipt(
        self,
        *,
        case_id: int,
        verdict: Verdict,
        reason_code: str,
        claim_type: ClaimType,
        accused_pid: str,
        challenger_pid: str,
        challenger_sig_valid: bool,
        attestation_sig_valid: bool,
        conflicting_sig_valid: bool | None,
        reexecution: dict[str, Any],
        bond_before_sats: int,
        bond_after_sats: int,
        burned_sats: int,
        covenant_fee_sats: int,
        vouch_burned_sats: int,
        vouch_fee_sats: int,
        burn_script_hex: str,
        burn_ctv_template_hex: str,
        trust_before: float,
        trust_after: float,
        standing_before: str,
        standing_after: str,
        telemetry_before: dict[str, int],
    ) -> JudgmentReceipt:
        conservation = self.conservation_snapshot()
        circuit_id = self.crypto.circuit_identity()
        telemetry = self.crypto.telemetry_delta(telemetry_before)
        draft = JudgmentReceipt(
            case_id=case_id,
            protocol=PROTOCOL_VERSION,
            verdict=verdict,
            reason_code=reason_code,
            claim_type=claim_type,
            accused_pid=accused_pid,
            challenger_pid=challenger_pid,
            challenger_sig_valid=challenger_sig_valid,
            attestation_sig_valid=attestation_sig_valid,
            conflicting_sig_valid=conflicting_sig_valid,
            reexecution=reexecution,
            bond_before_sats=bond_before_sats,
            bond_after_sats=bond_after_sats,
            burned_sats=burned_sats,
            covenant_fee_sats=covenant_fee_sats,
            vouch_burned_sats=vouch_burned_sats,
            vouch_fee_sats=vouch_fee_sats,
            burn_script_hex=burn_script_hex,
            burn_ctv_template_hex=burn_ctv_template_hex,
            trust_before=trust_before,
            trust_after=trust_after,
            standing_before=standing_before,
            standing_after=standing_after,
            court_conservation=conservation,
            circuit_identity=circuit_id,
            weight_telemetry=telemetry,
            receipt_hash="",
        )
        receipt_hash = self.crypto.sha256_hex(TAG_RECEIPT + _canonical_json_bytes(draft.body_dict()))
        final_receipt = JudgmentReceipt(
            **{k: getattr(draft, k) for k in draft.__dataclass_fields__ if k != "receipt_hash"},
            receipt_hash=receipt_hash,
        )
        self.receipts.append(final_receipt)
        return final_receipt

    def _reexecute_claim(self, proof: FraudProof) -> tuple[bool, str, dict[str, Any]]:
        """Re-execute the challenged claim strictly in weights & exact conservation.

        Returns `(fraud_proven, reason_code, reexecution_evidence)`.
        """
        att = proof.attestation
        ctype = proof.claim_type
        payload = att.payload

        if ctype == ClaimType.SHA256_CLAIM:
            preimage = _require_hex_bytes(
                payload["preimage_hex"],
                name="preimage_hex",
                max_len=MAX_SHA256_CIRCUIT_BYTES,
            )
            claimed_hex = _require_hex_bytes(
                payload["claimed_digest_hex"],
                name="claimed_digest_hex",
                exact_len=32,
            ).hex()
            actual_hex = self.crypto.sha256_hex(preimage)
            honest = actual_hex == claimed_hex
            return (
                not honest,
                "CLAIM_VERIFIED_HONEST" if honest else "SHA256_MISMATCH",
                {
                    "in_weights": True,
                    "preimage_bytes": len(preimage),
                    "claimed_digest_hex": claimed_hex,
                    "actual_digest_hex": actual_hex,
                    "match": honest,
                },
            )

        if ctype == ClaimType.QWORK_POW_CLAIM:
            header80 = _require_hex_bytes(payload["header80_hex"], name="header80_hex", exact_len=80)
            claimed_pow = _require_hex_bytes(
                payload["claimed_powhash_hex"],
                name="claimed_powhash_hex",
                exact_len=32,
            ).hex()
            claimed_valid = bool(payload["claimed_valid_target"])
            bits_hex = str(payload.get("bits_hex") or "").strip().lower()
            actual = self.crypto.verify_pow_header80(header80, bits_hex=bits_hex)
            hash_ok = actual["powhash"] == claimed_pow
            target_ok = bool(actual["valid"]) == claimed_valid
            honest = hash_ok and target_ok
            if honest:
                code = "CLAIM_VERIFIED_HONEST"
            elif not hash_ok:
                code = "QWORK_POW_MISMATCH"
            else:
                code = "QWORK_TARGET_MISMATCH"
            return (
                not honest,
                code,
                {
                    "in_weights": True,
                    "bits_hex": actual["bits_hex"],
                    "claimed_powhash_hex": claimed_pow,
                    "actual_powhash_hex": actual["powhash"],
                    "actual_powhash_display": actual["powhash_display"],
                    "target_display": actual["target_display"],
                    "claimed_valid_target": claimed_valid,
                    "actual_valid_target": bool(actual["valid"]),
                    "hash_match": hash_ok,
                    "target_match": target_ok,
                },
            )

        if ctype == ClaimType.EPOCH_HEAD_CLAIM:
            conf = proof.conflicting_attestation
            if conf is None:
                return (
                    False,
                    "NO_CONFLICTING_HEAD_PROVIDED",
                    {
                        "in_weights": True,
                        "epoch": payload["epoch"],
                        "root_a_hex": payload["root_hex"].lower(),
                        "equivocation": False,
                    },
                )
            epoch_a = int(payload["epoch"])
            epoch_b = int(conf.payload["epoch"])
            root_a = _require_hex_bytes(payload["root_hex"], name="root_a", exact_len=32).hex()
            root_b = _require_hex_bytes(conf.payload["root_hex"], name="root_b", exact_len=32).hex()
            if epoch_a != epoch_b:
                return (
                    False,
                    "EPOCH_MISMATCH",
                    {
                        "in_weights": True,
                        "epoch_a": epoch_a,
                        "epoch_b": epoch_b,
                        "root_a_hex": root_a,
                        "root_b_hex": root_b,
                        "equivocation": False,
                    },
                )
            if root_a == root_b:
                return (
                    False,
                    "NO_EQUIVOCATION_IDENTICAL_ROOT",
                    {
                        "in_weights": True,
                        "epoch": epoch_a,
                        "root_a_hex": root_a,
                        "root_b_hex": root_b,
                        "equivocation": False,
                    },
                )
            return (
                True,
                "EPOCH_HEAD_EQUIVOCATION",
                {
                    "in_weights": True,
                    "epoch": epoch_a,
                    "root_a_hex": root_a,
                    "root_b_hex": root_b,
                    "equivocation": True,
                },
            )

        if ctype == ClaimType.CONSERVATION_CLAIM:
            epoch = payload["epoch"]
            r0_sats = payload["r0_sats"]
            balances = payload["balances"]
            burned_sats = payload["burned_sats"]
            claimed_conserved = bool(payload["claimed_conserved"])
            claimed_root = _require_hex_bytes(
                payload["claimed_state_root_hex"],
                name="claimed_state_root_hex",
                exact_len=32,
            ).hex()
            actual_root = compute_conservation_state_root(
                self.crypto, epoch, r0_sats, balances, burned_sats
            ).hex()
            ev = evaluate_conservation_exact(r0_sats, balances, burned_sats)
            root_ok = actual_root == claimed_root
            conserved_ok = bool(ev["conserved"]) == claimed_conserved
            honest = root_ok and conserved_ok
            if honest:
                code = "CLAIM_VERIFIED_HONEST"
            elif not conserved_ok:
                code = "CONSERVATION_VIOLATION"
            else:
                code = "CONSERVATION_STATE_ROOT_MISMATCH"
            return (
                not honest,
                code,
                {
                    "in_weights": True,
                    "epoch": epoch,
                    "claimed_conserved": claimed_conserved,
                    "actual_conserved": bool(ev["conserved"]),
                    "claimed_state_root_hex": claimed_root,
                    "actual_state_root_hex": actual_root,
                    "root_match": root_ok,
                    "r0_sats": ev["r0_sats"],
                    "sum_balances_sats": ev["sum_balances_sats"],
                    "burned_sats": ev["burned_sats"],
                    "total_accounted_sats": ev["total_accounted_sats"],
                    "delta_sats": ev["delta_sats"],
                    "non_negative_ok": ev["non_negative_ok"],
                    "negative_accounts": ev["negative_accounts"],
                },
            )

        raise ProtocolFormatError(f"unsupported claim type: {ctype!r}")

    def _execute_slash(self, accused: BondedMind, case_id: int) -> tuple[int, int, int, int, str, str]:
        """Burn accused mind's live bond and all live vouches on it to `OP_RETURN qwg:slashed`."""
        burn_script = burn_op_return_script()
        burn_script_hex = burn_script.hex()
        burn_ctv_hex = accused.bond.burn_template_hash(self.crypto, stage=1).hex()

        bond_fee = accused.bond.fee
        bond_burn = accused.live_bond_sats - bond_fee
        accused.live_bond_sats = 0
        accused.standing = Standing.SLASHED
        accused.slashed_at_case = case_id
        accused.burn_script_hex = burn_script_hex
        accused.burn_ctv_template_hex = burn_ctv_hex
        self.total_burned_sats += bond_burn
        self.miner_fee_sats += bond_fee

        vouch_burned = 0
        vouch_fees = 0
        for v in self.vouches:
            if v.target_pid_hex == accused.pid_hex and v.standing == Standing.STAKED and v.live_sats > 0:
                vf = v.bond.fee
                vb = v.live_sats - vf
                v.live_sats = 0
                v.standing = Standing.SLASHED
                vouch_burned += vb
                vouch_fees += vf
                self.total_burned_sats += vb
                self.miner_fee_sats += vf

        return bond_burn, bond_fee, vouch_burned, vouch_fees, burn_script_hex, burn_ctv_hex

    def adjudicate(self, proof: FraudProof) -> JudgmentReceipt:
        """Adjudicate a self-contained Fraud / Equivocation Proof strictly in weights.

        Pipeline:
          1. Verify challenger's BIP-340 signature strictly in weights.
          2. Check accused bond & live standing.
          3. Verify accused mind's BIP-340 attestation signature(s) strictly in weights.
          4. Re-execute the claim strictly in weights (`model-qwencoin-circuits.safetensors`)
             and exact integer conservation.
          5. Issue deterministic `SLASH_EXECUTED` (burn bond + collapse trust to `0.0`)
             or `CHALLENGE_REJECTED` + weight-hashed `JudgmentReceipt`.
        """
        self._case_counter += 1
        case_id = self._case_counter
        telemetry_before = self.crypto.telemetry_snapshot()

        accused_pid = proof.accused_pid_hex.lower()
        challenger_pid = proof.challenger_pid_hex.lower()
        accused = self.minds.get(accused_pid)
        bond_before = accused.live_bond_sats if accused is not None else 0
        standing_before = accused.standing.value if accused is not None else Standing.UNBONDED.value
        trust_before = self.compute_trust_scores().get(accused_pid, 0.0)

        def reject(
            reason_code: str,
            *,
            challenger_sig_valid: bool,
            attestation_sig_valid: bool,
            conflicting_sig_valid: bool | None = None,
            reexecution: dict[str, Any] | None = None,
        ) -> JudgmentReceipt:
            trust_now = self.compute_trust_scores().get(accused_pid, 0.0)
            return self._emit_receipt(
                case_id=case_id,
                verdict=Verdict.CHALLENGE_REJECTED,
                reason_code=reason_code,
                claim_type=proof.claim_type,
                accused_pid=accused_pid,
                challenger_pid=challenger_pid,
                challenger_sig_valid=challenger_sig_valid,
                attestation_sig_valid=attestation_sig_valid,
                conflicting_sig_valid=conflicting_sig_valid,
                reexecution=reexecution or {"in_weights": True},
                bond_before_sats=bond_before,
                bond_after_sats=bond_before,
                burned_sats=0,
                covenant_fee_sats=0,
                vouch_burned_sats=0,
                vouch_fee_sats=0,
                burn_script_hex="",
                burn_ctv_template_hex="",
                trust_before=trust_before,
                trust_after=trust_now,
                standing_before=standing_before,
                standing_after=standing_before,
                telemetry_before=telemetry_before,
            )

        # Step 1: Verify challenger BIP-340 signature (pure-stdlib secp256k1 + weight SHA-256)
        challenger_ok = proof.verify_challenger_signature(self.crypto)
        if not challenger_ok:
            return reject(
                "INVALID_CHALLENGE_SIGNATURE",
                challenger_sig_valid=False,
                attestation_sig_valid=False,
            )

        # Step 2: Validate accused existence, live bond, and structural claim binding
        if accused is None:
            return reject(
                "UNKNOWN_ACCUSED",
                challenger_sig_valid=True,
                attestation_sig_valid=False,
            )
        if accused.standing == Standing.SLASHED or accused.live_bond_sats <= 0:
            return reject(
                "ALREADY_SLASHED",
                challenger_sig_valid=True,
                attestation_sig_valid=False,
            )
        if proof.attestation.attester_pid_hex.lower() != accused_pid:
            return reject(
                "ATTESTER_PID_MISMATCH",
                challenger_sig_valid=True,
                attestation_sig_valid=False,
            )
        if proof.attestation.claim_type != proof.claim_type:
            return reject(
                "CLAIM_TYPE_MISMATCH",
                challenger_sig_valid=True,
                attestation_sig_valid=False,
            )

        # Step 3: Verify accused mind's BIP-340 attestation signature(s) strictly in weights
        att_ok = proof.attestation.verify_signature(self.crypto)
        if not att_ok:
            return reject(
                "INVALID_ATTESTATION_SIGNATURE",
                challenger_sig_valid=True,
                attestation_sig_valid=False,
            )

        conf_ok: bool | None = None
        if proof.claim_type == ClaimType.EPOCH_HEAD_CLAIM:
            if proof.conflicting_attestation is None:
                return reject(
                    "NO_CONFLICTING_HEAD_PROVIDED",
                    challenger_sig_valid=True,
                    attestation_sig_valid=True,
                    conflicting_sig_valid=None,
                )
            if (
                proof.conflicting_attestation.claim_type != ClaimType.EPOCH_HEAD_CLAIM
                or proof.conflicting_attestation.attester_pid_hex.lower() != accused_pid
            ):
                return reject(
                    "CONFLICTING_ATTESTATION_MISMATCH",
                    challenger_sig_valid=True,
                    attestation_sig_valid=True,
                    conflicting_sig_valid=False,
                )
            conf_ok = proof.conflicting_attestation.verify_signature(self.crypto)
            if not conf_ok:
                return reject(
                    "INVALID_CONFLICTING_SIGNATURE",
                    challenger_sig_valid=True,
                    attestation_sig_valid=True,
                    conflicting_sig_valid=False,
                )

        # Step 4: Re-execute the claim strictly in weights & exact conservation
        try:
            fraud_proven, reason_code, reexec = self._reexecute_claim(proof)
        except ProtocolFormatError as exc:
            return reject(
                "MALFORMED_CLAIM_PAYLOAD",
                challenger_sig_valid=True,
                attestation_sig_valid=True,
                conflicting_sig_valid=conf_ok,
                reexecution={"in_weights": True, "error": str(exc)},
            )

        if not fraud_proven:
            return reject(
                reason_code,
                challenger_sig_valid=True,
                attestation_sig_valid=True,
                conflicting_sig_valid=conf_ok,
                reexecution=reexec,
            )

        # Step 5: Execute Slash (burn bond + vouches to OP_RETURN qwg:slashed, collapse trust -> 0.0)
        (
            burned_sats,
            fee_sats,
            vouch_burned_sats,
            vouch_fee_sats,
            burn_script_hex,
            burn_ctv_hex,
        ) = self._execute_slash(accused, case_id)

        trust_after = self.compute_trust_scores().get(accused_pid, 0.0)
        assert trust_after == 0.0, "slashed mind trust must collapse strictly to 0.0"

        return self._emit_receipt(
            case_id=case_id,
            verdict=Verdict.SLASH_EXECUTED,
            reason_code=reason_code,
            claim_type=proof.claim_type,
            accused_pid=accused_pid,
            challenger_pid=challenger_pid,
            challenger_sig_valid=True,
            attestation_sig_valid=True,
            conflicting_sig_valid=conf_ok,
            reexecution=reexec,
            bond_before_sats=bond_before,
            bond_after_sats=accused.live_bond_sats,
            burned_sats=burned_sats,
            covenant_fee_sats=fee_sats,
            vouch_burned_sats=vouch_burned_sats,
            vouch_fee_sats=vouch_fee_sats,
            burn_script_hex=burn_script_hex,
            burn_ctv_template_hex=burn_ctv_hex,
            trust_before=trust_before,
            trust_after=trust_after,
            standing_before=standing_before,
            standing_after=accused.standing.value,
            telemetry_before=telemetry_before,
        )


# =============================================================================
# 8. CLI Demo Entrypoint
# =============================================================================

def run_demo(shard_path: Path | str | None = None) -> dict[str, Any]:
    """Run an end-to-end demonstration of all 4 claim types strictly in weights (0 hashlib)."""
    crypto = WeightCryptoEngine.from_shard(shard_path)
    court = SlashableOracleCourt(crypto, r0_sats=50_000_000)

    honest = MindIdentity.from_seed(crypto, "oracle-honest", b"demo-seed-v1")
    liar_sha = MindIdentity.from_seed(crypto, "oracle-liar-sha", b"demo-seed-v1")
    liar_pow = MindIdentity.from_seed(crypto, "oracle-liar-pow", b"demo-seed-v1")
    liar_eq = MindIdentity.from_seed(crypto, "oracle-liar-equiv", b"demo-seed-v1")
    liar_cons = MindIdentity.from_seed(crypto, "oracle-liar-conserve", b"demo-seed-v1")
    challenger = MindIdentity.from_seed(crypto, "challenger-auditor", b"demo-seed-v1")

    for mind in (honest, liar_sha, liar_pow, liar_eq, liar_cons, challenger):
        court.register_bonded_mind(mind, 1_000_000)

    results: list[dict[str, Any]] = []

    # 1. Honest SHA256 claim challenged -> CHALLENGE_REJECTED
    att_ok = create_sha256_attestation(crypto, honest, b"abc")
    r_ok = court.adjudicate(create_fraud_proof(crypto, challenger, att_ok, reason="audit-honest"))
    results.append({"case": "honest_sha256", "verdict": r_ok.verdict.value, "reason": r_ok.reason_code, "receipt_hash": r_ok.receipt_hash})

    # 2. Lying SHA256 claim -> SLASH_EXECUTED
    att_bad_sha = create_sha256_attestation(crypto, liar_sha, b"abc", claimed_digest=bytes(32))
    r_sha = court.adjudicate(create_fraud_proof(crypto, challenger, att_bad_sha, reason="false-sha256"))
    results.append({"case": "lying_sha256", "verdict": r_sha.verdict.value, "reason": r_sha.reason_code, "trust_after": r_sha.trust_after, "receipt_hash": r_sha.receipt_hash})

    # 3. Lying QWork PoW claim -> SLASH_EXECUTED
    att_bad_pow = create_qwork_pow_attestation(crypto, liar_pow, GENESIS_HDR80, claimed_powhash=bytes(32), claimed_valid_target=True)
    r_pow = court.adjudicate(create_fraud_proof(crypto, challenger, att_bad_pow, reason="false-qwork"))
    results.append({"case": "lying_qwork", "verdict": r_pow.verdict.value, "reason": r_pow.reason_code, "trust_after": r_pow.trust_after, "receipt_hash": r_pow.receipt_hash})

    # 4. Equivocating EPOCH_HEAD claim -> SLASH_EXECUTED
    h_a = create_epoch_head_attestation(crypto, liar_eq, 42, crypto.sha256_bytes(b"branch-a"))
    h_b = create_epoch_head_attestation(crypto, liar_eq, 42, crypto.sha256_bytes(b"branch-b"))
    r_eq = court.adjudicate(create_fraud_proof(crypto, challenger, h_a, conflicting_attestation=h_b, reason="equivocation"))
    results.append({"case": "equiv_epoch_head", "verdict": r_eq.verdict.value, "reason": r_eq.reason_code, "trust_after": r_eq.trust_after, "receipt_hash": r_eq.receipt_hash})

    # 5. Lying CONSERVATION claim -> SLASH_EXECUTED
    att_bad_cons = create_conservation_attestation(
        crypto,
        liar_cons,
        epoch=42,
        r0_sats=1_000_000,
        balances={"alice": 700_000, "bob": 400_000},
        burned_sats=0,
        claimed_conserved=True,
    )
    r_cons = court.adjudicate(create_fraud_proof(crypto, challenger, att_bad_cons, reason="inflation-lie"))
    results.append({"case": "lying_conservation", "verdict": r_cons.verdict.value, "reason": r_cons.reason_code, "trust_after": r_cons.trust_after, "receipt_hash": r_cons.receipt_hash})

    return {
        "protocol": PROTOCOL_VERSION,
        "circuit_identity": crypto.circuit_identity(),
        "court_conservation": court.conservation_snapshot(),
        "cases": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--shard", type=Path, default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument("--demo", action="store_true", help="Run end-to-end 4-claim weight-resident court demo")
    args = parser.parse_args(argv)
    summary = run_demo(args.shard)
    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
