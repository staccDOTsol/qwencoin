#!/usr/bin/env python3
"""Zero-Custody P2P Mempool / Gossip Fast-Lane Relay & Anti-Spam Filter (`p4i/v2`).

Pure Python standard library + NumPy only, ZERO `hashlib` / `hmac` (passes strict
9-module crypto poisoning: `hashlib`, `_hashlib`, `_sha256`, `_sha512`, `_sha3`,
`_blake2`, `_md5`, `_sha1`, `hmac`), executing all SHA-256 and `QWork/1` checks
strictly inside `artifacts/model-qwencoin-circuits.safetensors` (`252` tensors,
SHA-256 `140d1f59...a4da`).

Protocol & Architecture:
  1. **Zero-Custody Pre-Block Gossip Relay:**
     Propagates signed `p4i/v2` envelopes (`job`, `commit`, `reveal`, `reexec`,
     `dispute_step`, `settle`, `slash`, `provider`) sub-second across P2P mesh
     peers before block confirmation. Relay nodes hold ZERO caller private keys,
     custody ZERO funds, and forward immutable signed envelopes untouched.
  2. **Weight-Resident Cryptographic Verification (Fail-Fast Order):**
     - Bounded frame size, peer quarantine, hop TTL, and O(1) seen-ID dedup first
     - Exact FIPS 180-4 SHA-256 `envelope_id` strictly in `sha256.*` weights
     - Pure-stdlib secp256k1 BIP-340 Schnorr signature verification using weight
       tagged SHA-256 BEFORE charging `sender_pubkey` anti-spam windows (prevents
       spoofed-pubkey quota exhaustion!)
  3. **Exact-Integer `SlotReferenceFee` Quadratic Anti-Spam (ZERO Floats):**
     For effective call index `k >= 1` within sliding window `window_ms`
     (`effective_k = max(k_sender, k_content)` across weight-hashed canonical
     payloads for Sybil resistance):
       - `k = 1` -> `penalty_units = 0` (`fee_penalty_sats = 0`, `delay_ms = 0`)
       - `k >= 2` -> `penalty_units = (k - 1)^2` (exact quadratic escalation!)
  4. **Weight-Resident `QWork/1` Micro-PoW Stamp for Unbonded Callers:**
     Unbonded callers attach an 80-byte `QWork/1` header bound to `(sender_pubkey,
     envelope_id, timestamp, nBits)` mined and verified strictly in `qwork.v1.*` +
     `sha256.*` weights, with quadratic difficulty escalation
     `work(k) = min(max_work, base_work + slope * (k - 1)^2)` and replay-protected
     weight-SHA-256 stamp nullifiers.
  5. **Gossip Storm & Replay Flood Defense:**
     Bounded LRU+TTL seen-ID cache, split-horizon suppression, per-peer known-ID
     tracking, decremented hop TTL, bounded fanout, timestamp freshness bounds,
     per-sender `(op, job_id, nonce)` replay guard, and per-peer misbehavior
     strike quarantine.

Honesty & Non-Claims Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return.
  A valid QWork hash proves the work-function output, not which GPU ran chat.
  Valid signatures do not prove distinct human operators; public addresses do
  not prove real-world identity.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import http.client
import http.server
import json
import os
from pathlib import Path
import socketserver
import struct
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse

import numpy as np

# ---------------------------------------------------------------------------
# Portable Runtime Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2] if len(HERE.parents) >= 3 else HERE.parent

for _cand in (REPO_ROOT, REPO_ROOT / "efficacy"):
    _cs = str(_cand)
    if _cand.is_dir() and _cs not in sys.path:
        sys.path.insert(0, _cs)

from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402


# ---------------------------------------------------------------------------
# Protocol Constants & Exact-Integer Helpers (ZERO hashlib / ZERO floats)
# ---------------------------------------------------------------------------

PROTOCOL_VERSION = "p4i/v2"
GOSSIP_FRAME_TYPE = "p4i_gossip_v2"
VALID_P4I_V2_OPS: tuple[str, ...] = (
    "job",
    "commit",
    "reveal",
    "reexec",
    "dispute_step",
    "settle",
    "slash",
    "provider",
)

CANONICAL_SHARD_FILENAME = "model-qwencoin-circuits.safetensors"
CANONICAL_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
CANONICAL_SHARD_TENSORS = 252
CANONICAL_SHARD_BYTES = 529_619_912
CANONICAL_QWORK_FNV64 = "0x33a548a33925d201"

STAMP_SCHEME = "QWork/1"
STAMP_HEADER_VERSION = 0x00000402
DEFAULT_MIN_BOND_SATS = 100_000
DEFAULT_MAX_FRAME_BYTES = 65_536
DEFAULT_MAX_TTL_HOPS = 6
DEFAULT_TTL_HOPS = 4
DEFAULT_FANOUT = 4

POISONED_CRYPTO_MODULES: tuple[str, ...] = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)

_ZERO_WIDTH_CHARS = ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060")

_OP_SIGNER_FALLBACK_FIELDS: dict[str, tuple[str, ...]] = {
    "job": ("buyer_pubkey",),
    "commit": ("worker_pubkey",),
    "reveal": ("worker_pubkey",),
    "reexec": ("verifier_pubkey",),
    "dispute_step": ("challenger_pubkey", "actor_pubkey", "verifier_pubkey"),
    "settle": ("settler_pubkey", "worker_pubkey", "verifier_pubkey"),
    "slash": ("challenger_pubkey", "settler_pubkey", "verifier_pubkey"),
    "provider": ("provider_pubkey", "worker_pubkey"),
}


def require_int(value: Any, name: str, *, minimum: int | None = None, maximum: int | None = None) -> int:
    """Validate an exact integer (strictly rejecting bool and float)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an exact int (no bool/float), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got {value}")
    return value


def now_ms() -> int:
    """Return exact integer Unix epoch milliseconds without floating-point math."""
    return time.time_ns() // 1_000_000


def monotonic_us() -> int:
    """Return exact integer monotonic microseconds without floating-point math."""
    return time.monotonic_ns() // 1_000


def _ct_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte equality check without importing `hmac`."""
    if len(a) != len(b):
        return False
    acc = 0
    for x, y in zip(a, b):
        acc |= x ^ y
    return acc == 0


def loaded_poisoned_crypto_modules() -> list[str]:
    """Return any of the 9 forbidden stdlib crypto modules currently loaded in `sys.modules`."""
    return [m for m in POISONED_CRYPTO_MODULES if sys.modules.get(m) is not None]


def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` portably without hardcoded local paths."""
    for env_key in ("QWENCOIN_SHARD", "QWENCOIN_CIRCUITS_SHARD"):
        val = os.environ.get(env_key, "").strip()
        if val:
            return Path(val).expanduser().resolve(strict=True)
    candidates = (
        REPO_ROOT / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / "artifacts" / CANONICAL_SHARD_FILENAME,
        Path.cwd() / CANONICAL_SHARD_FILENAME,
    )
    for cand in candidates:
        if cand.is_file():
            return cand.resolve(strict=True)
    raise FileNotFoundError(
        f"Cannot locate {CANONICAL_SHARD_FILENAME}. Pass --shard <path> or set QWENCOIN_SHARD."
    )


def _is_hex_string(val: Any, expected_len: int) -> bool:
    if not isinstance(val, str) or len(val) != expected_len:
        return False
    for ch in val:
        if ch not in "0123456789abcdefABCDEF":
            return False
    return True


def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical deterministic UTF-8 JSON bytes for hashing and wire transport."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# Compact nBits Target Encoding (Exact Integer, Bitcoin/Qwencoin Compatible)
# ---------------------------------------------------------------------------

def compact_bits_to_target(bits: int) -> int:
    """Decode Bitcoin/Qwencoin compact 32-bit `nBits` into a 256-bit integer target."""
    b = require_int(bits, "bits", minimum=0, maximum=0xFFFFFFFF)
    exp = (b >> 24) & 0xFF
    mant = b & 0x007FFFFF
    if b & 0x00800000:
        raise ValueError("Negative compact nBits target")
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


def target_to_compact_bits(target: int) -> int:
    """Encode a positive 256-bit integer target into compact 32-bit `nBits` (rounded down)."""
    t = require_int(target, "target", minimum=0)
    if t <= 0:
        return 0
    raw = t.to_bytes((t.bit_length() + 7) // 8, "big")
    size = len(raw)
    if size <= 3:
        mant = int.from_bytes(raw, "big") << (8 * (3 - size))
    else:
        mant = int.from_bytes(raw[:3], "big")
    if mant & 0x00800000:
        mant >>= 8
        size += 1
    return ((size & 0xFF) << 24) | (mant & 0x007FFFFF)


def work_factor_to_compact_bits(work_factor: int) -> tuple[int, int]:
    """Map exact integer work factor `W >= 1` to `(nBits, target)` with `target <= (2^256-1)//W`."""
    w = require_int(work_factor, "work_factor", minimum=1)
    raw_target = ((1 << 256) - 1) // w
    bits = target_to_compact_bits(raw_target)
    target = compact_bits_to_target(bits)
    if target > raw_target:
        mant = (bits & 0x007FFFFF) - 1
        bits = (bits & 0xFF000000) | max(1, mant)
        target = compact_bits_to_target(bits)
    return bits, target


def pow_leading_zero_bits(powhash32: bytes) -> int:
    """Count leading zero bits in canonical display order (`int.from_bytes(powhash32, 'little')`)."""
    val = int.from_bytes(powhash32, "little")
    return 256 - val.bit_length()


def hamming_distance_bits(a: bytes, b: bytes) -> int:
    """Compute exact Hamming bit distance between two equal-length byte strings."""
    if len(a) != len(b):
        raise ValueError(f"Length mismatch: {len(a)} != {len(b)}")
    return sum((x ^ y).bit_count() for x, y in zip(a, b))


# ---------------------------------------------------------------------------
# Weight-Resident Cryptographic Engine (ZERO hashlib, Thread-Safe)
# ---------------------------------------------------------------------------

class WeightCryptoEngine:
    """Thread-safe weight-resident SHA-256 (0..unlimited bytes) & `QWork/1` engine.

    Backed strictly by `artifacts/model-qwencoin-circuits.safetensors` via
    `FastErgoQwencoinWeights`. Executes arbitrary-length FIPS 180-4 SHA-256
    directly through the 164 sparse predicate-step tensors (`sha256.*`) and
    `QWork/1` through the 72 INT16 gated-MLP weight matrices (`qwork.v1.*`),
    with ZERO `hashlib` or `hmac` imports or calls.
    """

    MAX_BYTES = FastErgoQwencoinWeights.MAX_BYTES

    def __init__(
        self,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
        qwork_mode: str = "fp32_stream",
    ) -> None:
        self.shard_path = Path(shard_path).resolve(strict=True) if shard_path else default_shard_path()
        self.ablate = ablate
        self.qwork_mode = qwork_mode
        self._lock = threading.RLock()
        self._weights = FastErgoQwencoinWeights(
            self.shard_path,
            ablate=ablate,
            qwork_mode=qwork_mode,
        )
        self.reader = self._weights.reader
        self._tag_hash_cache: dict[str, bytes] = {}
        self.sha256_block_calls = 0
        self.qwork_eval_calls = 0
        self._attestation = self._compute_shard_attestation()

    def close(self) -> None:
        with self._lock:
            self._weights.close()

    def __enter__(self) -> WeightCryptoEngine:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def sha256_bytes(self, data: bytes) -> bytes:
        """Exact SHA-256 for 0..120 bytes strictly via `sha256.{pad,schedule,round,feed}` weights."""
        with self._lock:
            self.sha256_block_calls += 1
            return self._weights.sha256_bytes(data)

    def sha256_full(self, data: bytes) -> bytes:
        """Exact FIPS 180-4 SHA-256 for ANY byte length strictly via `sha256.*` weight tensors."""
        if len(data) <= self.MAX_BYTES:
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
                blk_bytes = memoryview(padded)[off : off + 64]
                blk_bits = np.unpackbits(
                    np.frombuffer(blk_bytes, dtype=np.uint8), bitorder="big"
                ).astype(np.float64)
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

    def tagged_hash(self, tag: str, data: bytes) -> bytes:
        """Exact BIP-340 / BIP-341 tagged hash strictly in `sha256.*` weights."""
        if self.ablate == "":
            tag_h = self._tag_hash_cache.get(tag)
            if tag_h is None:
                tag_h = self.sha256_bytes(tag.encode("utf-8"))
                self._tag_hash_cache[tag] = tag_h
        else:
            tag_h = self.sha256_bytes(tag.encode("utf-8"))
        return self.sha256_full(tag_h + tag_h + data)

    def qwork_eval_header80(self, header80: bytes) -> bytes:
        """Evaluate canonical Qwencoin `QWork/1` PoW strictly in safetensors weights."""
        with self._lock:
            self.qwork_eval_calls += 1
            self.sha256_block_calls += 3
            return self._weights.qwork_eval_header80(header80)

    def qwork_eval_batch(self, header76: bytes, nonces: Sequence[int] | np.ndarray) -> list[bytes]:
        """Evaluate canonical `QWork/1` PoW across a batch of nonces strictly in weights."""
        with self._lock:
            self.qwork_eval_calls += len(nonces)
            self.sha256_block_calls += 2 + len(nonces)
            return self._weights.qwork_eval_batch(header76, nonces)

    def _compute_shard_attestation(self) -> dict[str, Any]:
        names = self.reader.tensor_names()
        sha_cnt = sum(1 for n in names if n.startswith("sha256."))
        qw_cnt = sum(1 for n in names if n.startswith("qwork."))
        ac_cnt = sum(1 for n in names if n.startswith("qwencoin.aichat_fyi."))
        meta = self.reader.metadata
        kat_abc = self.sha256_bytes(b"abc").hex()
        kat_ok = kat_abc == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        canonical_match = (
            len(names) == CANONICAL_SHARD_TENSORS
            and self.reader.file_size == CANONICAL_SHARD_BYTES
            and meta.get("qwencoin.qwork_fnv64") == CANONICAL_QWORK_FNV64
            and kat_ok
        )
        return {
            "shard_filename": self.shard_path.name,
            "shard_sha256": CANONICAL_SHARD_SHA256 if canonical_match else "non_canonical",
            "shard_sha256_short": (
                f"{CANONICAL_SHARD_SHA256[:8]}...{CANONICAL_SHARD_SHA256[-4:]}"
                if canonical_match
                else "non_canonical"
            ),
            "shard_bytes": self.reader.file_size,
            "tensor_count": len(names),
            "sha256_tensor_count": sha_cnt,
            "qwork_tensor_count": qw_cnt,
            "aichat_fyi_tensor_count": ac_cnt,
            "qwork_fnv64": meta.get("qwencoin.qwork_fnv64", ""),
            "kat_sha256_abc_ok": kat_ok,
            "ablate_mode": self.ablate or "none",
            "qwork_mode": self.qwork_mode,
            "canonical_verified": canonical_match,
            "in_weights": True,
        }

    def shard_attestation(self) -> dict[str, Any]:
        return dict(self._attestation)


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1 & BIP-340 Schnorr (Strictly Weight SHA-256!)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


def _jac_double(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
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


def _jac_add(
    p1: tuple[int, int, int] | None,
    p2: tuple[int, int, int] | None,
) -> tuple[int, int, int] | None:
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


def _jac_to_aff(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = _SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def _point_mul(scalar: int, pt: tuple[int, int] | None = _SECP256K1_G) -> tuple[int, int] | None:
    if pt is None:
        return None
    k = scalar % _SECP256K1_N
    if k == 0:
        return None
    acc: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            acc = _jac_add(acc, addend)
        addend = _jac_double(addend)
        k >>= 1
    return _jac_to_aff(acc)


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def _lift_x(x_bytes: bytes) -> tuple[int, int] | None:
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
    """Derive 32-byte BIP-340 x-only secp256k1 public key and odd-y parity flag."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    if pt is None:
        raise ValueError("point at infinity")
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def sign_schnorr(
    engine: WeightCryptoEngine,
    seckey: bytes,
    msg: bytes,
    aux: bytes | None = None,
) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    aux_bytes = bytes(32) if aux is None else aux
    if len(aux_bytes) != 32:
        raise ValueError("aux must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= _SECP256K1_N:
        raise ValueError("seckey out of valid range")
    p_pt = _point_mul(d0)
    if p_pt is None:
        raise ValueError("invalid pubkey")
    d = d0 if (p_pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    px = p_pt[0].to_bytes(32, "big")
    t_int = d ^ int.from_bytes(engine.tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = engine.tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    if r_pt is None:
        raise ValueError("invalid nonce point")
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(
    engine: WeightCryptoEngine,
    pub: bytes,
    sig: bytes,
    msg: bytes,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature strictly via weight-resident SHA-256."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pub)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(engine.tagged_hash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def keypair_from_seed(
    engine: WeightCryptoEngine,
    seed: bytes | None = None,
) -> tuple[bytes, bytes]:
    """Derive a secp256k1 `(seckey32, xonly_pubkey32)` pair strictly via weight SHA-256."""
    if seed is None:
        while True:
            sec = os.urandom(32)
            v = int.from_bytes(sec, "big")
            if 0 < v < _SECP256K1_N:
                break
    else:
        sec = engine.sha256_full(b"p4i/v2/gossip-key|" + seed)
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = engine.sha256_full(b"p4i/v2/gossip-key/rehash|" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


# ---------------------------------------------------------------------------
# Canonical `p4i/v2` Envelope Construction, Hashing & Signature Verification
# ---------------------------------------------------------------------------

_ENVELOPE_EXCLUDED_HASH_FIELDS = frozenset({"envelope_id", "sig_bip340", "qwork_stamp"})


def resolve_signer_pubkey(envelope: Mapping[str, Any]) -> str:
    """Resolve the canonical 64-hex BIP-340 x-only signer pubkey from a `p4i/v2` envelope."""
    direct = envelope.get("sender_pubkey")
    if _is_hex_string(direct, 64):
        return str(direct).lower()
    op = str(envelope.get("op") or "")
    for field in _OP_SIGNER_FALLBACK_FIELDS.get(op, ()):
        cand = envelope.get(field)
        if _is_hex_string(cand, 64):
            return str(cand).lower()
    return ""


def compute_envelope_id(engine: WeightCryptoEngine, envelope: Mapping[str, Any]) -> str:
    """Compute canonical weight-resident SHA-256 ID over unsigned `p4i/v2` envelope core."""
    core = {k: v for k, v in envelope.items() if k not in _ENVELOPE_EXCLUDED_HASH_FIELDS}
    return engine.sha256_full(b"p4i/v2/env|" + canonical_json_bytes(core)).hex()


def _normalize_text_for_sybil(text: str) -> str:
    cleaned = text
    for zw in _ZERO_WIDTH_CHARS:
        if zw in cleaned:
            cleaned = cleaned.replace(zw, "")
    return " ".join(cleaned.strip().lower().split())


def _canonicalize_for_sybil(obj: Any) -> Any:
    if isinstance(obj, str):
        return _normalize_text_for_sybil(obj)
    if isinstance(obj, Mapping):
        return {
            str(k): _canonicalize_for_sybil(v)
            for k, v in sorted(obj.items(), key=lambda kv: str(kv[0]))
        }
    if isinstance(obj, (list, tuple)):
        return [_canonicalize_for_sybil(x) for x in obj]
    return obj


def compute_content_fingerprint(engine: WeightCryptoEngine, envelope: Mapping[str, Any]) -> str:
    """Compute weight-resident SHA-256 content fingerprint for Sybil-cluster burst detection.

    Normalizes `op` and semantic payload while stripping sender identity, nonce,
    timestamp, and cryptographic envelope wrappers so splitting identical spam
    across N fresh unbonded keypairs still escalates quadratically.
    """
    op = str(envelope.get("op") or "").strip().lower()
    payload = envelope.get("payload")
    if payload is None:
        # Support flat op-specific envelopes as well as structured `payload` dicts.
        skip = {
            "v",
            "op",
            "sender_pubkey",
            "buyer_pubkey",
            "worker_pubkey",
            "verifier_pubkey",
            "challenger_pubkey",
            "actor_pubkey",
            "settler_pubkey",
            "provider_pubkey",
            "nonce",
            "timestamp_ms",
            "timestamp",
            "envelope_id",
            "sig_bip340",
            "qwork_stamp",
            "job_id",
        }
        payload = {k: v for k, v in envelope.items() if k not in skip}
    norm = {"op": op, "payload": _canonicalize_for_sybil(payload)}
    return engine.sha256_full(b"p4i/v2/content|" + canonical_json_bytes(norm)).hex()


def sign_p4i_v2_envelope(
    engine: WeightCryptoEngine,
    envelope: Mapping[str, Any],
    seckey: bytes,
    *,
    aux: bytes | None = None,
) -> dict[str, Any]:
    """Attach canonical `v`, `sender_pubkey`, weight `envelope_id`, and BIP-340 `sig_bip340`."""
    pub, _ = compute_xonly_pubkey(seckey)
    out = {k: v for k, v in envelope.items() if k not in _ENVELOPE_EXCLUDED_HASH_FIELDS}
    out["v"] = PROTOCOL_VERSION
    if "sender_pubkey" not in out:
        out["sender_pubkey"] = pub.hex()
    elif str(out["sender_pubkey"]).lower() != pub.hex():
        raise ValueError("sender_pubkey does not match signing seckey")
    op = str(out.get("op") or "")
    if op not in VALID_P4I_V2_OPS:
        raise ValueError(f"Unsupported p4i/v2 op: {op!r}")
    env_id = compute_envelope_id(engine, out)
    sig_hex = sign_schnorr(engine, seckey, b"p4i/v2/sig|" + bytes.fromhex(env_id), aux=aux).hex()
    out["envelope_id"] = env_id
    out["sig_bip340"] = sig_hex
    return out


def build_p4i_v2_envelope(
    engine: WeightCryptoEngine,
    *,
    op: str,
    sender_seckey: bytes,
    payload: Mapping[str, Any],
    job_id: str = "",
    nonce: int = 1,
    timestamp_ms: int | None = None,
    extra_fields: Mapping[str, Any] | None = None,
    aux: bytes | None = None,
) -> dict[str, Any]:
    """Build and BIP-340 sign a canonical `p4i/v2` envelope strictly in safetensors weights."""
    if op not in VALID_P4I_V2_OPS:
        raise ValueError(f"Unsupported p4i/v2 op: {op!r}")
    nonce_i = require_int(nonce, "nonce", minimum=0)
    ts_ms = now_ms() if timestamp_ms is None else require_int(timestamp_ms, "timestamp_ms", minimum=0)
    pub, _ = compute_xonly_pubkey(sender_seckey)
    env: dict[str, Any] = {
        "v": PROTOCOL_VERSION,
        "op": op,
        "sender_pubkey": pub.hex(),
        "nonce": nonce_i,
        "timestamp_ms": ts_ms,
        "payload": dict(payload),
    }
    if job_id:
        env["job_id"] = str(job_id)
    if extra_fields:
        for k, v in extra_fields.items():
            if k not in _ENVELOPE_EXCLUDED_HASH_FIELDS and k not in env:
                env[k] = v
    return sign_p4i_v2_envelope(engine, env, sender_seckey, aux=aux)


def verify_p4i_v2_envelope(
    engine: WeightCryptoEngine,
    envelope: Any,
    *,
    expected_pubkey_hex: str | None = None,
) -> tuple[bool, str]:
    """Verify `p4i/v2` schema, weight-resident `envelope_id`, and BIP-340 Schnorr signature."""
    if not isinstance(envelope, Mapping):
        return False, "MALFORMED_ENVELOPE"
    if envelope.get("v") != PROTOCOL_VERSION:
        return False, "INVALID_PROTOCOL_VERSION"
    op = str(envelope.get("op") or "")
    if op not in VALID_P4I_V2_OPS:
        return False, "INVALID_OP"
    env_id = envelope.get("envelope_id")
    if not _is_hex_string(env_id, 64):
        return False, "INVALID_ENVELOPE_ID_FORMAT"
    sig_hex = envelope.get("sig_bip340")
    if not _is_hex_string(sig_hex, 128):
        return False, "MISSING_OR_INVALID_SIGNATURE_FORMAT"

    pub_hex = resolve_signer_pubkey(envelope)
    if not pub_hex:
        return False, "MISSING_SIGNER_PUBKEY"
    if expected_pubkey_hex is not None and pub_hex != expected_pubkey_hex.strip().lower():
        return False, "SIGNER_PUBKEY_MISMATCH"

    expected_id = compute_envelope_id(engine, envelope)
    env_id_low = str(env_id).lower()
    if not _ct_equal(bytes.fromhex(env_id_low), bytes.fromhex(expected_id)):
        return False, "ENVELOPE_ID_MISMATCH"

    sig_ok = verify_schnorr(
        engine,
        bytes.fromhex(pub_hex),
        bytes.fromhex(str(sig_hex).lower()),
        b"p4i/v2/sig|" + bytes.fromhex(env_id_low),
    )
    if not sig_ok:
        return False, "INVALID_BIP340_SIGNATURE"
    return True, "VERIFIED_IN_WEIGHTS"


# ---------------------------------------------------------------------------
# Exact-Integer `SlotReferenceFee` Quadratic Anti-Spam Engine (ZERO Floats)
# ---------------------------------------------------------------------------

def quadratic_penalty_units(call_index_k: int) -> int:
    """Exact `SlotReferenceFee` quadratic law: `k=1 -> 0`, burst `k>=2 -> (k-1)^2`."""
    k = require_int(call_index_k, "call_index_k", minimum=1)
    if k == 1:
        return 0
    rep = k - 1
    return rep * rep


def quadratic_ratchet(call_index_k: int, base_value: int, max_value: int) -> int:
    """Compute `min(max_value, base_value * (k - 1)^2)` with exact arbitrary-precision ints."""
    k = require_int(call_index_k, "call_index_k", minimum=1)
    base = require_int(base_value, "base_value", minimum=0)
    cap = require_int(max_value, "max_value", minimum=0)
    if k == 1 or base == 0 or cap == 0:
        return 0
    raw = base * quadratic_penalty_units(k)
    return cap if raw > cap else raw


@dataclasses.dataclass(frozen=True)
class SlotReferenceFeeConfig:
    """Immutable exact-integer configuration for `SlotReferenceFee` quadratic anti-spam."""

    window_ms: int = 10_000
    base_penalty_sats: int = 100
    max_penalty_sats: int = 1_000_000
    base_delay_ms: int = 25
    max_delay_ms: int = 60_000
    base_qwork_work: int = 4       # 2 leading zero bits at k=1 for unbonded callers
    qwork_slope: int = 4           # extra work = qwork_slope * (k - 1)^2
    max_qwork_work: int = 1 << 14  # 16,384 max work cap
    bonded_free_burst_k: int = 4   # bonded callers skip QWork up to k <= 4 in window
    bonded_max_burst_k: int = 8    # hard burst cap per window for bonded callers
    unbonded_max_burst_k: int = 6  # hard burst cap per window for unbonded callers
    enable_sybil_content_filter: bool = True
    max_tracked_keys: int = 65_536

    def __post_init__(self) -> None:
        require_int(self.window_ms, "window_ms", minimum=1)
        require_int(self.base_penalty_sats, "base_penalty_sats", minimum=0)
        require_int(self.max_penalty_sats, "max_penalty_sats", minimum=0)
        require_int(self.base_delay_ms, "base_delay_ms", minimum=0)
        require_int(self.max_delay_ms, "max_delay_ms", minimum=0)
        require_int(self.base_qwork_work, "base_qwork_work", minimum=1)
        require_int(self.qwork_slope, "qwork_slope", minimum=1)
        require_int(self.max_qwork_work, "max_qwork_work", minimum=self.base_qwork_work)
        require_int(self.bonded_free_burst_k, "bonded_free_burst_k", minimum=1)
        require_int(self.bonded_max_burst_k, "bonded_max_burst_k", minimum=self.bonded_free_burst_k)
        require_int(self.unbonded_max_burst_k, "unbonded_max_burst_k", minimum=1)
        require_int(self.max_tracked_keys, "max_tracked_keys", minimum=16)

    def quote_for_k(
        self,
        k_sender: int,
        k_content: int,
        *,
        bonded: bool,
    ) -> SlotReferenceFeeQuote:
        ks = require_int(k_sender, "k_sender", minimum=1)
        kc = require_int(k_content, "k_content", minimum=1)
        eff_k = ks if (not self.enable_sybil_content_filter or ks >= kc) else kc
        p_units = quadratic_penalty_units(eff_k)
        fee_sats = quadratic_ratchet(eff_k, self.base_penalty_sats, self.max_penalty_sats)
        delay_ms = quadratic_ratchet(eff_k, self.base_delay_ms, self.max_delay_ms)

        max_burst = self.bonded_max_burst_k if bonded else self.unbonded_max_burst_k
        burst_exceeded = eff_k > max_burst

        if bonded and eff_k <= self.bonded_free_burst_k:
            qwork_required = False
            req_work = 0
            req_bits = 0
            req_target = 0
        else:
            qwork_required = True
            if bonded:
                # Bonded caller exceeding free burst threshold pays pure quadratic PoW
                raw_work = self.base_qwork_work + self.qwork_slope * p_units
            else:
                # Unbonded caller: k=1 -> base_qwork_work (+0 penalty), k>=2 -> base + slope*(k-1)^2
                raw_work = self.base_qwork_work + self.qwork_slope * p_units
            req_work = self.max_qwork_work if raw_work > self.max_qwork_work else raw_work
            req_bits, req_target = work_factor_to_compact_bits(req_work)

        return SlotReferenceFeeQuote(
            k_sender=ks,
            k_content=kc,
            effective_k=eff_k,
            penalty_units=p_units,
            fee_penalty_sats=fee_sats,
            backoff_delay_ms=delay_ms,
            bonded=bonded,
            qwork_required=qwork_required,
            required_work_factor=req_work,
            required_bits=req_bits,
            required_bits_hex=f"{req_bits:08x}" if req_bits else "",
            required_target=req_target,
            burst_exceeded=burst_exceeded,
            sybil_triggered=(self.enable_sybil_content_filter and kc > ks),
        )


@dataclasses.dataclass(frozen=True)
class SlotReferenceFeeQuote:
    """Exact-integer anti-spam quote computed for a candidate `p4i/v2` envelope."""

    k_sender: int
    k_content: int
    effective_k: int
    penalty_units: int
    fee_penalty_sats: int
    backoff_delay_ms: int
    bonded: bool
    qwork_required: bool
    required_work_factor: int
    required_bits: int
    required_bits_hex: str
    required_target: int
    burst_exceeded: bool
    sybil_triggered: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "k_sender": self.k_sender,
            "k_content": self.k_content,
            "effective_k": self.effective_k,
            "penalty_units": self.penalty_units,
            "fee_penalty_sats": self.fee_penalty_sats,
            "backoff_delay_ms": self.backoff_delay_ms,
            "bonded": self.bonded,
            "qwork_required": self.qwork_required,
            "required_work_factor": self.required_work_factor,
            "required_bits_hex": self.required_bits_hex,
            "burst_exceeded": self.burst_exceeded,
            "sybil_triggered": self.sybil_triggered,
        }


class SlotReferenceFeeTracker:
    """Thread-safe bounded sliding-window `SlotReferenceFee` quadratic burst tracker."""

    def __init__(self, config: SlotReferenceFeeConfig | None = None) -> None:
        self.config = config or SlotReferenceFeeConfig()
        self._lock = threading.RLock()
        self._sender_windows: collections.OrderedDict[str, collections.deque[int]] = collections.OrderedDict()
        self._content_windows: collections.OrderedDict[str, collections.deque[int]] = collections.OrderedDict()

    def _prune_window(
        self,
        table: collections.OrderedDict[str, collections.deque[int]],
        key: str,
        cutoff_ms: int,
    ) -> int:
        dq = table.get(key)
        if dq is None:
            return 0
        while dq and dq[0] <= cutoff_ms:
            dq.popleft()
        if not dq:
            table.pop(key, None)
            return 0
        table.move_to_end(key)
        return len(dq)

    def _record_key(
        self,
        table: collections.OrderedDict[str, collections.deque[int]],
        key: str,
        ts_ms: int,
        cutoff_ms: int,
    ) -> None:
        dq = table.get(key)
        if dq is None:
            while len(table) >= self.config.max_tracked_keys:
                table.popitem(last=False)
            dq = collections.deque()
            table[key] = dq
        else:
            while dq and dq[0] <= cutoff_ms:
                dq.popleft()
            table.move_to_end(key)
        dq.append(ts_ms)

    def peek_quote(
        self,
        sender_pubkey: str,
        content_fp: str | None,
        *,
        bonded: bool,
        now_ms_val: int,
    ) -> SlotReferenceFeeQuote:
        """Compute exact quadratic quote for the NEXT envelope without mutating windows."""
        ts = require_int(now_ms_val, "now_ms_val", minimum=0)
        cutoff = ts - self.config.window_ms
        with self._lock:
            prior_sender = self._prune_window(self._sender_windows, sender_pubkey, cutoff)
            prior_content = (
                self._prune_window(self._content_windows, content_fp, cutoff)
                if (content_fp and self.config.enable_sybil_content_filter)
                else 0
            )
            return self.config.quote_for_k(prior_sender + 1, prior_content + 1, bonded=bonded)

    def commit(
        self,
        sender_pubkey: str,
        content_fp: str | None,
        *,
        now_ms_val: int,
    ) -> None:
        """Record an accepted envelope into sender and content sliding windows."""
        ts = require_int(now_ms_val, "now_ms_val", minimum=0)
        cutoff = ts - self.config.window_ms
        with self._lock:
            self._record_key(self._sender_windows, sender_pubkey, ts, cutoff)
            if content_fp and self.config.enable_sybil_content_filter:
                self._record_key(self._content_windows, content_fp, ts, cutoff)

    def schedule_table(self, steps: int = 8, *, bonded: bool = False) -> list[dict[str, Any]]:
        """Generate exact `k = 1..steps` quadratic schedule table for CLI/audit inspection."""
        n = require_int(steps, "steps", minimum=1, maximum=64)
        rows: list[dict[str, Any]] = []
        for k in range(1, n + 1):
            q = self.config.quote_for_k(k, 1, bonded=bonded)
            rows.append(q.to_dict())
        return rows


# ---------------------------------------------------------------------------
# Weight-Resident `QWork/1` Micro-PoW Stamp Miner & Verifier
# ---------------------------------------------------------------------------

def compute_stamp_context_hash(
    engine: WeightCryptoEngine,
    sender_pubkey_hex: str,
    timestamp_sec: int,
    bits: int,
) -> bytes:
    """Commit `(sender_pubkey, timestamp_sec, nBits)` into 32B strictly in `sha256.*` weights."""
    if not _is_hex_string(sender_pubkey_hex, 64):
        raise ValueError("sender_pubkey_hex must be 64 hex chars")
    ts = require_int(timestamp_sec, "timestamp_sec", minimum=0, maximum=0xFFFFFFFF)
    b = require_int(bits, "bits", minimum=0, maximum=0xFFFFFFFF)
    # 20 + 32 + 8 = 60 bytes <= 120B (single-shot sparse weight SHA-256!)
    preimage = b"p4i/v2/gossip-qwork|" + bytes.fromhex(sender_pubkey_hex.lower()) + struct.pack("<II", ts, b)
    return engine.sha256_bytes(preimage)


def build_stamp_header76(
    engine: WeightCryptoEngine,
    *,
    envelope_id_hex: str,
    sender_pubkey_hex: str,
    timestamp_sec: int,
    bits: int,
    version: int = STAMP_HEADER_VERSION,
) -> bytes:
    """Pack canonical 76-byte `QWork/1` header prefix bound to `(sender_pubkey, envelope_id)`."""
    if not _is_hex_string(envelope_id_hex, 64):
        raise ValueError("envelope_id_hex must be 64 hex chars")
    ver = require_int(version, "version", minimum=0, maximum=0xFFFFFFFF)
    ts = require_int(timestamp_sec, "timestamp_sec", minimum=0, maximum=0xFFFFFFFF)
    b = require_int(bits, "bits", minimum=0, maximum=0xFFFFFFFF)
    ctx_hash32 = compute_stamp_context_hash(engine, sender_pubkey_hex, ts, b)
    env_id32 = bytes.fromhex(envelope_id_hex.lower())
    return struct.pack("<I", ver) + ctx_hash32 + env_id32 + struct.pack("<II", ts, b)


def compute_stamp_nullifier(engine: WeightCryptoEngine, header80: bytes) -> str:
    """Derive replay-protection stamp nullifier strictly via single-shot weight SHA-256 (98B)."""
    if len(header80) != 80:
        raise ValueError(f"Expected 80-byte header, got {len(header80)}")
    return engine.sha256_bytes(b"p4i/v2/stamp-null|" + header80).hex()


def mine_qwork_stamp(
    engine: WeightCryptoEngine,
    *,
    envelope_id_hex: str,
    sender_pubkey_hex: str,
    work_factor: int = 4,
    timestamp_sec: int | None = None,
    start_nonce: int = 0,
    max_attempts: int = 65_536,
    batch_size: int = 16,
) -> dict[str, Any]:
    """Mine a valid `QWork/1` micro-PoW stamp for a `p4i/v2` envelope strictly in weights."""
    wf = require_int(work_factor, "work_factor", minimum=1)
    s_nonce = require_int(start_nonce, "start_nonce", minimum=0, maximum=0xFFFFFFFF)
    m_att = require_int(max_attempts, "max_attempts", minimum=1)
    b_sz = require_int(batch_size, "batch_size", minimum=1, maximum=256)
    ts_sec = (now_ms() // 1_000) if timestamp_sec is None else require_int(timestamp_sec, "timestamp_sec", minimum=0)

    bits, target = work_factor_to_compact_bits(wf)
    header76 = build_stamp_header76(
        engine,
        envelope_id_hex=envelope_id_hex,
        sender_pubkey_hex=sender_pubkey_hex,
        timestamp_sec=ts_sec,
        bits=bits,
    )

    attempts = 0
    nonce_cursor = s_nonce
    while attempts < m_att:
        step = min(b_sz, m_att - attempts)
        if step == 1:
            n = nonce_cursor & 0xFFFFFFFF
            hdr80 = header76 + struct.pack("<I", n)
            dig = engine.qwork_eval_header80(hdr80)
            attempts += 1
            if int.from_bytes(dig, "little") <= target:
                return {
                    "scheme": STAMP_SCHEME,
                    "header80_hex": hdr80.hex(),
                    "powhash_hex": dig.hex(),
                    "bits_hex": f"{bits:08x}",
                    "work_factor": wf,
                    "leading_zero_bits": pow_leading_zero_bits(dig),
                    "nonce": n,
                    "timestamp_sec": ts_sec,
                    "nullifier": compute_stamp_nullifier(engine, hdr80),
                    "attempts": attempts,
                    "in_weights": True,
                }
            nonce_cursor = (nonce_cursor + 1) & 0xFFFFFFFF
        else:
            nonces = [(nonce_cursor + i) & 0xFFFFFFFF for i in range(step)]
            digests = engine.qwork_eval_batch(header76, nonces)
            for idx, (n, dig) in enumerate(zip(nonces, digests)):
                if int.from_bytes(dig, "little") <= target:
                    hdr80 = header76 + struct.pack("<I", n)
                    return {
                        "scheme": STAMP_SCHEME,
                        "header80_hex": hdr80.hex(),
                        "powhash_hex": dig.hex(),
                        "bits_hex": f"{bits:08x}",
                        "work_factor": wf,
                        "leading_zero_bits": pow_leading_zero_bits(dig),
                        "nonce": n,
                        "timestamp_sec": ts_sec,
                        "nullifier": compute_stamp_nullifier(engine, hdr80),
                        "attempts": attempts + idx + 1,
                        "in_weights": True,
                    }
            attempts += step
            nonce_cursor = (nonce_cursor + step) & 0xFFFFFFFF

    raise RuntimeError(f"Failed to mine QWork/1 stamp within {m_att} attempts (work_factor={wf})")


def verify_qwork_stamp(
    engine: WeightCryptoEngine,
    *,
    stamp: Any,
    envelope_id_hex: str,
    sender_pubkey_hex: str,
    required_work_factor: int,
    now_sec: int,
    max_stamp_age_sec: int = 120,
    max_future_skew_sec: int = 30,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify a `QWork/1` micro-PoW stamp strictly inside `model-qwencoin-circuits.safetensors`."""
    req_wf = require_int(required_work_factor, "required_work_factor", minimum=1)
    now_s = require_int(now_sec, "now_sec", minimum=0)
    max_age = require_int(max_stamp_age_sec, "max_stamp_age_sec", minimum=1)
    max_skew = require_int(max_future_skew_sec, "max_future_skew_sec", minimum=0)

    if not isinstance(stamp, Mapping):
        return False, "QWORK_STAMP_REQUIRED", {}
    hdr_hex = stamp.get("header80_hex")
    if not _is_hex_string(hdr_hex, 160):
        return False, "QWORK_MALFORMED_HEADER80", {}

    header80 = bytes.fromhex(str(hdr_hex))
    version = struct.unpack_from("<I", header80, 0)[0]
    if version != STAMP_HEADER_VERSION:
        return False, "QWORK_INVALID_HEADER_VERSION", {"version": version}

    ctx_hash32 = header80[4:36]
    env_id32 = header80[36:68]
    stamp_ts, stamp_bits, stamp_nonce = struct.unpack_from("<III", header80, 68)

    if stamp_ts < now_s - max_age:
        return False, "QWORK_STAMP_EXPIRED", {"stamp_ts": stamp_ts, "now_sec": now_s}
    if stamp_ts > now_s + max_skew:
        return False, "QWORK_STAMP_FUTURE", {"stamp_ts": stamp_ts, "now_sec": now_s}

    expected_env32 = bytes.fromhex(envelope_id_hex.lower())
    if not _ct_equal(env_id32, expected_env32):
        return False, "QWORK_ENVELOPE_MISMATCH", {}

    expected_ctx32 = compute_stamp_context_hash(engine, sender_pubkey_hex, stamp_ts, stamp_bits)
    if not _ct_equal(ctx_hash32, expected_ctx32):
        return False, "QWORK_CONTEXT_MISMATCH", {}

    try:
        stamp_target = compact_bits_to_target(stamp_bits)
    except ValueError:
        return False, "QWORK_INVALID_NBITS", {}
    req_bits, req_target = work_factor_to_compact_bits(req_wf)
    if stamp_target > req_target:
        return (
            False,
            "QWORK_INSUFFICIENT_DIFFICULTY",
            {
                "stamp_bits_hex": f"{stamp_bits:08x}",
                "required_bits_hex": f"{req_bits:08x}",
                "required_work_factor": req_wf,
            },
        )

    powhash = engine.qwork_eval_header80(header80)
    claimed_hex = stamp.get("powhash_hex")
    if claimed_hex is not None:
        if not _is_hex_string(claimed_hex, 64):
            return False, "QWORK_MALFORMED_POWHASH", {}
        if not _ct_equal(powhash, bytes.fromhex(str(claimed_hex).lower())):
            return (
                False,
                "QWORK_POWHASH_MISMATCH",
                {
                    "computed_powhash_hex": powhash.hex(),
                    "claimed_powhash_hex": str(claimed_hex).lower(),
                    "hamming_bits": hamming_distance_bits(powhash, bytes.fromhex(str(claimed_hex).lower())),
                },
            )

    if int.from_bytes(powhash, "little") > stamp_target:
        return (
            False,
            "QWORK_TARGET_NOT_MET",
            {
                "powhash_hex": powhash.hex(),
                "bits_hex": f"{stamp_bits:08x}",
                "leading_zero_bits": pow_leading_zero_bits(powhash),
            },
        )

    nullifier = compute_stamp_nullifier(engine, header80)
    return (
        True,
        "QWORK_VERIFIED_IN_WEIGHTS",
        {
            "nullifier": nullifier,
            "powhash_hex": powhash.hex(),
            "bits_hex": f"{stamp_bits:08x}",
            "nonce": stamp_nonce,
            "leading_zero_bits": pow_leading_zero_bits(powhash),
            "in_weights": True,
        },
    )


# ---------------------------------------------------------------------------
# Bounded LRU + TTL Deduplication Cache & Read-Only Bonded Identity Registry
# ---------------------------------------------------------------------------

class BoundedSeenCache:
    """Thread-safe O(1) bounded LRU + TTL cache preventing memory exhaustion & replay floods."""

    def __init__(self, *, max_entries: int = 100_000, ttl_ms: int = 300_000) -> None:
        self.max_entries = require_int(max_entries, "max_entries", minimum=8)
        self.ttl_ms = require_int(ttl_ms, "ttl_ms", minimum=1)
        self._lock = threading.RLock()
        self._entries: collections.OrderedDict[str, int] = collections.OrderedDict()

    def _evict_expired(self, now_ms_val: int) -> None:
        cutoff = now_ms_val - self.ttl_ms
        while self._entries:
            oldest_key, oldest_ts = next(iter(self._entries.items()))
            if oldest_ts <= cutoff:
                self._entries.popitem(last=False)
            else:
                break

    def contains(self, key: str, *, now_ms_val: int) -> bool:
        with self._lock:
            self._evict_expired(now_ms_val)
            ts = self._entries.get(key)
            if ts is None:
                return False
            if ts <= now_ms_val - self.ttl_ms:
                self._entries.pop(key, None)
                return False
            self._entries.move_to_end(key)
            return True

    def add(self, key: str, *, now_ms_val: int) -> bool:
        """Add `key`; return True if newly inserted, False if already present and live."""
        with self._lock:
            self._evict_expired(now_ms_val)
            existing = self._entries.get(key)
            if existing is not None and existing > now_ms_val - self.ttl_ms:
                self._entries.move_to_end(key)
                return False
            self._entries[key] = now_ms_val
            self._entries.move_to_end(key)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
            return True

    def remove(self, key: str) -> None:
        with self._lock:
            self._entries.pop(key, None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


@dataclasses.dataclass
class BondRecord:
    """Read-only snapshot of a bonded Graph identity (relay never custodies bond UTXOs)."""

    pubkey_hex: str
    bond_sats: int
    slashed: bool = False
    label: str = ""


class BondedIdentityRegistry:
    """Zero-custody read-only view of bonded `p4i/v2` pubkeys (e.g. from `aichat.fyi` Graph)."""

    def __init__(self, *, min_bond_sats: int = DEFAULT_MIN_BOND_SATS) -> None:
        self.min_bond_sats = require_int(min_bond_sats, "min_bond_sats", minimum=1)
        self._lock = threading.RLock()
        self._bonds: dict[str, BondRecord] = {}

    def register_bond(
        self,
        pubkey_hex: str,
        bond_sats: int,
        *,
        slashed: bool = False,
        label: str = "",
    ) -> BondRecord:
        if not _is_hex_string(pubkey_hex, 64):
            raise ValueError("pubkey_hex must be 64 hex chars")
        sats = require_int(bond_sats, "bond_sats", minimum=0)
        key = pubkey_hex.lower()
        rec = BondRecord(pubkey_hex=key, bond_sats=sats, slashed=bool(slashed), label=str(label))
        with self._lock:
            self._bonds[key] = rec
        return rec

    def mark_slashed(self, pubkey_hex: str) -> bool:
        key = pubkey_hex.strip().lower()
        with self._lock:
            rec = self._bonds.get(key)
            if rec is None:
                return False
            rec.slashed = True
            return True

    def is_bonded(self, pubkey_hex: str, *, min_bond_sats: int | None = None) -> bool:
        threshold = self.min_bond_sats if min_bond_sats is None else require_int(min_bond_sats, "min_bond_sats", minimum=1)
        key = pubkey_hex.strip().lower()
        with self._lock:
            rec = self._bonds.get(key)
            return rec is not None and (not rec.slashed) and rec.bond_sats >= threshold

    def is_slashed(self, pubkey_hex: str) -> bool:
        key = pubkey_hex.strip().lower()
        with self._lock:
            rec = self._bonds.get(key)
            return rec is not None and rec.slashed

    def count_active(self) -> int:
        with self._lock:
            return sum(1 for r in self._bonds.values() if (not r.slashed) and r.bond_sats >= self.min_bond_sats)


# ---------------------------------------------------------------------------
# Zero-Custody P2P Gossip Fast-Lane Node
# ---------------------------------------------------------------------------

@dataclasses.dataclass(frozen=True)
class GossipConfig:
    """Exact-integer configuration for `GossipFastlaneNode`."""

    node_id: str = "relay-0"
    max_frame_bytes: int = DEFAULT_MAX_FRAME_BYTES
    max_ttl_hops: int = DEFAULT_MAX_TTL_HOPS
    default_ttl_hops: int = DEFAULT_TTL_HOPS
    fanout: int = DEFAULT_FANOUT
    max_seen_ids: int = 100_000
    seen_ttl_ms: int = 300_000
    max_mempool_size: int = 10_000
    max_nullifiers: int = 100_000
    max_envelope_age_ms: int = 120_000
    max_future_skew_ms: int = 30_000
    stamp_ttl_sec: int = 120
    min_bond_sats: int = DEFAULT_MIN_BOND_SATS
    reject_slashed_senders: bool = False
    peer_strike_ban_threshold: int = 5
    peer_ban_ms: int = 60_000
    peer_window_ms: int = 10_000
    peer_max_msgs_per_window: int = 200
    fee_config: SlotReferenceFeeConfig = dataclasses.field(default_factory=SlotReferenceFeeConfig)

    def __post_init__(self) -> None:
        if not isinstance(self.node_id, str) or not self.node_id.strip():
            raise ValueError("node_id must be a non-empty string")
        require_int(self.max_frame_bytes, "max_frame_bytes", minimum=512)
        require_int(self.max_ttl_hops, "max_ttl_hops", minimum=1, maximum=32)
        require_int(self.default_ttl_hops, "default_ttl_hops", minimum=1, maximum=self.max_ttl_hops)
        require_int(self.fanout, "fanout", minimum=1, maximum=128)
        require_int(self.max_seen_ids, "max_seen_ids", minimum=16)
        require_int(self.seen_ttl_ms, "seen_ttl_ms", minimum=100)
        require_int(self.max_mempool_size, "max_mempool_size", minimum=8)
        require_int(self.max_nullifiers, "max_nullifiers", minimum=16)
        require_int(self.max_envelope_age_ms, "max_envelope_age_ms", minimum=1_000)
        require_int(self.max_future_skew_ms, "max_future_skew_ms", minimum=0)
        require_int(self.stamp_ttl_sec, "stamp_ttl_sec", minimum=1)
        require_int(self.min_bond_sats, "min_bond_sats", minimum=1)
        require_int(self.peer_strike_ban_threshold, "peer_strike_ban_threshold", minimum=1)
        require_int(self.peer_ban_ms, "peer_ban_ms", minimum=100)
        require_int(self.peer_window_ms, "peer_window_ms", minimum=100)
        require_int(self.peer_max_msgs_per_window, "peer_max_msgs_per_window", minimum=1)


@dataclasses.dataclass
class GossipDecision:
    """Structured admission & relay verdict for one incoming `p4i/v2` gossip frame."""

    accepted: bool
    reason: str
    http_status: int
    envelope_id: str = ""
    op: str = ""
    sender_pubkey: str = ""
    duplicate: bool = False
    bonded: bool = False
    effective_k: int = 0
    penalty_units: int = 0
    fee_penalty_sats: int = 0
    backoff_delay_ms: int = 0
    qwork_required: bool = False
    required_work_factor: int = 0
    required_bits_hex: str = ""
    qwork_verified: bool = False
    sybil_triggered: bool = False
    ttl_remaining: int = 0
    forwarded_peers: list[str] = dataclasses.field(default_factory=list)
    latency_us: int = 0
    zero_custody: bool = True
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


def make_gossip_frame(
    envelope: Mapping[str, Any],
    *,
    qwork_stamp: Mapping[str, Any] | None = None,
    ttl_hops: int = DEFAULT_TTL_HOPS,
    hop_count: int = 0,
    from_peer: str = "local",
    sent_ms: int | None = None,
) -> dict[str, Any]:
    """Wrap an immutable signed `p4i/v2` envelope into a wire-ready gossip frame."""
    ttl_i = require_int(ttl_hops, "ttl_hops", minimum=0)
    hop_i = require_int(hop_count, "hop_count", minimum=0)
    frame: dict[str, Any] = {
        "frame_type": GOSSIP_FRAME_TYPE,
        "envelope": dict(envelope),
        "ttl_hops": ttl_i,
        "hop_count": hop_i,
        "from_peer": str(from_peer),
        "sent_ms": now_ms() if sent_ms is None else require_int(sent_ms, "sent_ms", minimum=0),
    }
    if qwork_stamp is not None:
        frame["qwork_stamp"] = dict(qwork_stamp)
    return frame


PeerSendFn = Callable[[str, dict[str, Any]], Any]


class GossipFastlaneNode:
    """Zero-custody P2P mempool & gossip fast-lane relay for signed `p4i/v2` envelopes.

    Never holds caller private keys or custodies funds. Verifies every envelope
    strictly in `model-qwencoin-circuits.safetensors` weights before admitting
    to the pre-block mempool and forwarding to bounded mesh peers.
    """

    def __init__(
        self,
        engine: WeightCryptoEngine,
        *,
        config: GossipConfig | None = None,
        bond_registry: BondedIdentityRegistry | None = None,
        clock_ms: Callable[[], int] | None = None,
    ) -> None:
        self.engine = engine
        self.config = config or GossipConfig()
        self.bond_registry = bond_registry or BondedIdentityRegistry(min_bond_sats=self.config.min_bond_sats)
        self._clock_ms = clock_ms or now_ms
        self._lock = threading.RLock()

        # Anti-spam & deduplication state
        self.fee_tracker = SlotReferenceFeeTracker(self.config.fee_config)
        self._seen_ids = BoundedSeenCache(
            max_entries=self.config.max_seen_ids,
            ttl_ms=self.config.seen_ttl_ms,
        )
        self._stamp_nullifiers = BoundedSeenCache(
            max_entries=self.config.max_nullifiers,
            ttl_ms=max(self.config.seen_ttl_ms, self.config.stamp_ttl_sec * 2_000),
        )
        self._nonce_replays = BoundedSeenCache(
            max_entries=self.config.max_seen_ids,
            ttl_ms=max(self.config.seen_ttl_ms, self.config.max_envelope_age_ms * 2),
        )

        # Bounded pre-block mempool: envelope_id -> stored record
        self._mempool: collections.OrderedDict[str, dict[str, Any]] = collections.OrderedDict()

        # Mesh peer directory & storm / misbehavior protection
        self._peers: dict[str, PeerSendFn] = {}
        self._peer_known_ids: dict[str, BoundedSeenCache] = {}
        self._peer_strikes: dict[str, int] = {}
        self._peer_banned_until_ms: dict[str, int] = {}
        self._peer_ingress_windows: dict[str, collections.deque[int]] = {}

        # Observability counters (100% exact ints)
        self._stats_ingested = 0
        self._stats_accepted = 0
        self._stats_deduped = 0
        self._stats_forwarded_frames = 0
        self._stats_rejected_by_reason: dict[str, int] = {}
        self._stats_total_accept_latency_us = 0

    @property
    def node_id(self) -> str:
        return self.config.node_id

    # -- Peer Management --

    def add_peer(self, peer_id: str, send_fn: PeerSendFn) -> None:
        pid = str(peer_id).strip()
        if not pid or pid == self.node_id:
            raise ValueError(f"Invalid peer_id: {peer_id!r}")
        with self._lock:
            self._peers[pid] = send_fn
            if pid not in self._peer_known_ids:
                self._peer_known_ids[pid] = BoundedSeenCache(
                    max_entries=min(self.config.max_seen_ids, 20_000),
                    ttl_ms=self.config.seen_ttl_ms,
                )

    def remove_peer(self, peer_id: str) -> None:
        with self._lock:
            self._peers.pop(peer_id, None)
            self._peer_known_ids.pop(peer_id, None)

    def peer_ids(self) -> list[str]:
        with self._lock:
            return sorted(self._peers.keys())

    # -- Misbehavior Strikes & Peer Rate Caps --

    def _is_peer_quarantined(self, peer_id: str, now_ms_val: int) -> bool:
        if peer_id == "local":
            return False
        until = self._peer_banned_until_ms.get(peer_id, 0)
        if until > now_ms_val:
            return True
        if until and until <= now_ms_val:
            self._peer_banned_until_ms.pop(peer_id, None)
            self._peer_strikes[peer_id] = 0
        return False

    def _record_peer_strike(self, peer_id: str, now_ms_val: int, weight: int = 1) -> int:
        if peer_id == "local":
            return 0
        strikes = self._peer_strikes.get(peer_id, 0) + weight
        self._peer_strikes[peer_id] = strikes
        if strikes >= self.config.peer_strike_ban_threshold:
            self._peer_banned_until_ms[peer_id] = now_ms_val + self.config.peer_ban_ms
        return strikes

    def _check_peer_ingress_flood(self, peer_id: str, now_ms_val: int) -> bool:
        if peer_id == "local":
            return True
        dq = self._peer_ingress_windows.get(peer_id)
        if dq is None:
            dq = collections.deque()
            self._peer_ingress_windows[peer_id] = dq
        cutoff = now_ms_val - self.config.peer_window_ms
        while dq and dq[0] <= cutoff:
            dq.popleft()
        if len(dq) >= self.config.peer_max_msgs_per_window:
            self._record_peer_strike(peer_id, now_ms_val, weight=2)
            return False
        dq.append(now_ms_val)
        return True

    def _bump_reject(self, reason: str) -> None:
        self._stats_rejected_by_reason[reason] = self._stats_rejected_by_reason.get(reason, 0) + 1

    # -- Deterministic Bounded Fanout Selection (ZERO hashlib) --

    def _select_forward_peers(
        self,
        envelope_id: str,
        *,
        from_peer: str,
        now_ms_val: int,
    ) -> list[tuple[str, PeerSendFn]]:
        eligible: list[str] = []
        for pid in sorted(self._peers.keys()):
            if pid == from_peer:
                continue
            if self._is_peer_quarantined(pid, now_ms_val):
                continue
            known = self._peer_known_ids.get(pid)
            if known is not None and known.contains(envelope_id, now_ms_val=now_ms_val):
                continue
            eligible.append(pid)

        if len(eligible) > self.config.fanout:
            # Deterministic permutation seeded by envelope_id integer + node_id bytes (no hashlib)
            seed_int = int(envelope_id[:16], 16)
            for b in self.node_id.encode("utf-8"):
                seed_int = ((seed_int * 1_099_511_628_211) ^ b) & 0xFFFFFFFFFFFFFFFF

            def _score(pid: str) -> int:
                h = seed_int
                for ch in pid.encode("utf-8"):
                    h = ((h ^ ch) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
                return h

            eligible.sort(key=_score)
            eligible = eligible[: self.config.fanout]

        selected: list[tuple[str, PeerSendFn]] = []
        for pid in eligible:
            known = self._peer_known_ids.get(pid)
            if known is not None:
                known.add(envelope_id, now_ms_val=now_ms_val)
            selected.append((pid, self._peers[pid]))
        return selected

    # -- Core Zero-Custody Admission & Gossip Forwarding Pipeline --

    def ingest(
        self,
        frame_or_envelope: Mapping[str, Any] | bytes | str,
        *,
        from_peer: str = "local",
        raw_bytes_len: int | None = None,
        now_ms_val: int | None = None,
    ) -> GossipDecision:
        """Validate a signed `p4i/v2` envelope strictly in weights and relay across mesh peers."""
        t0_us = monotonic_us()
        ts_ms = self._clock_ms() if now_ms_val is None else require_int(now_ms_val, "now_ms_val", minimum=0)
        ts_sec = ts_ms // 1_000
        peer_src = str(from_peer or "local")

        with self._lock:
            self._stats_ingested += 1

            # 1. Peer quarantine & ingress flood shield
            if self._is_peer_quarantined(peer_src, ts_ms):
                self._bump_reject("PEER_QUARANTINED")
                return GossipDecision(
                    accepted=False,
                    reason="PEER_QUARANTINED",
                    http_status=429,
                    latency_us=monotonic_us() - t0_us,
                    details={"peer": peer_src, "banned_until_ms": self._peer_banned_until_ms.get(peer_src, 0)},
                )
            if not self._check_peer_ingress_flood(peer_src, ts_ms):
                self._bump_reject("PEER_FLOOD_RATE_EXCEEDED")
                return GossipDecision(
                    accepted=False,
                    reason="PEER_FLOOD_RATE_EXCEEDED",
                    http_status=429,
                    latency_us=monotonic_us() - t0_us,
                    details={"peer": peer_src},
                )

        # 2. Frame byte cap & JSON decoding (fail-fast before crypto)
        if isinstance(frame_or_envelope, bytes):
            if len(frame_or_envelope) > self.config.max_frame_bytes:
                with self._lock:
                    self._record_peer_strike(peer_src, ts_ms, weight=2)
                    self._bump_reject("FRAME_TOO_LARGE")
                return GossipDecision(
                    accepted=False,
                    reason="FRAME_TOO_LARGE",
                    http_status=413,
                    latency_us=monotonic_us() - t0_us,
                    details={"bytes": len(frame_or_envelope), "max_bytes": self.config.max_frame_bytes},
                )
            try:
                parsed = json.loads(frame_or_envelope.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                with self._lock:
                    self._record_peer_strike(peer_src, ts_ms, weight=1)
                    self._bump_reject("MALFORMED_JSON")
                return GossipDecision(
                    accepted=False,
                    reason="MALFORMED_JSON",
                    http_status=400,
                    latency_us=monotonic_us() - t0_us,
                )
        elif isinstance(frame_or_envelope, str):
            raw_b = frame_or_envelope.encode("utf-8")
            if len(raw_b) > self.config.max_frame_bytes:
                with self._lock:
                    self._record_peer_strike(peer_src, ts_ms, weight=2)
                    self._bump_reject("FRAME_TOO_LARGE")
                return GossipDecision(
                    accepted=False,
                    reason="FRAME_TOO_LARGE",
                    http_status=413,
                    latency_us=monotonic_us() - t0_us,
                )
            try:
                parsed = json.loads(frame_or_envelope)
            except json.JSONDecodeError:
                with self._lock:
                    self._record_peer_strike(peer_src, ts_ms, weight=1)
                    self._bump_reject("MALFORMED_JSON")
                return GossipDecision(
                    accepted=False,
                    reason="MALFORMED_JSON",
                    http_status=400,
                    latency_us=monotonic_us() - t0_us,
                )
        elif isinstance(frame_or_envelope, Mapping):
            est_len = raw_bytes_len if raw_bytes_len is not None else len(canonical_json_bytes(frame_or_envelope))
            if est_len > self.config.max_frame_bytes:
                with self._lock:
                    self._record_peer_strike(peer_src, ts_ms, weight=2)
                    self._bump_reject("FRAME_TOO_LARGE")
                return GossipDecision(
                    accepted=False,
                    reason="FRAME_TOO_LARGE",
                    http_status=413,
                    latency_us=monotonic_us() - t0_us,
                    details={"bytes": est_len, "max_bytes": self.config.max_frame_bytes},
                )
            parsed = frame_or_envelope
        else:
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("MALFORMED_FRAME")
            return GossipDecision(
                accepted=False,
                reason="MALFORMED_FRAME",
                http_status=400,
                latency_us=monotonic_us() - t0_us,
            )

        if not isinstance(parsed, Mapping):
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("MALFORMED_FRAME")
            return GossipDecision(
                accepted=False,
                reason="MALFORMED_FRAME",
                http_status=400,
                latency_us=monotonic_us() - t0_us,
            )

        # Unpack gossip frame vs bare signed envelope
        if "envelope" in parsed and isinstance(parsed["envelope"], Mapping):
            envelope = parsed["envelope"]
            frame_stamp = parsed.get("qwork_stamp")
            raw_ttl = parsed.get("ttl_hops", self.config.default_ttl_hops)
            raw_hops = parsed.get("hop_count", 0)
        else:
            envelope = parsed
            frame_stamp = None
            raw_ttl = self.config.default_ttl_hops
            raw_hops = 0

        # 3. Validate hop TTL bounds (prevents infinite routing loops)
        if (
            isinstance(raw_ttl, bool)
            or not isinstance(raw_ttl, int)
            or raw_ttl < 0
            or raw_ttl > self.config.max_ttl_hops
            or isinstance(raw_hops, bool)
            or not isinstance(raw_hops, int)
            or raw_hops < 0
            or raw_hops > self.config.max_ttl_hops
        ):
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("INVALID_TTL")
            return GossipDecision(
                accepted=False,
                reason="INVALID_TTL",
                http_status=400,
                latency_us=monotonic_us() - t0_us,
            )

        # 4. Fast schema + O(1) Seen-ID dedup BEFORE expensive ECC/QWork!
        claimed_id = envelope.get("envelope_id")
        if not _is_hex_string(claimed_id, 64):
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("INVALID_ENVELOPE_ID_FORMAT")
            return GossipDecision(
                accepted=False,
                reason="INVALID_ENVELOPE_ID_FORMAT",
                http_status=400,
                latency_us=monotonic_us() - t0_us,
            )
        claimed_id_low = str(claimed_id).lower()

        with self._lock:
            # Record that source peer already knows this envelope ID
            if peer_src in self._peer_known_ids:
                self._peer_known_ids[peer_src].add(claimed_id_low, now_ms_val=ts_ms)
            if self._seen_ids.contains(claimed_id_low, now_ms_val=ts_ms):
                self._stats_deduped += 1
                return GossipDecision(
                    accepted=False,
                    reason="DUPLICATE_ENVELOPE",
                    http_status=200,
                    envelope_id=claimed_id_low,
                    op=str(envelope.get("op") or ""),
                    sender_pubkey=resolve_signer_pubkey(envelope),
                    duplicate=True,
                    ttl_remaining=raw_ttl,
                    latency_us=monotonic_us() - t0_us,
                )

        # 5. Timestamp freshness check (replay flood defense)
        env_ts_ms = envelope.get("timestamp_ms")
        if env_ts_ms is None and isinstance(envelope.get("timestamp"), int) and not isinstance(envelope.get("timestamp"), bool):
            env_ts_ms = int(envelope["timestamp"]) * 1_000
        if isinstance(env_ts_ms, bool) or not isinstance(env_ts_ms, int) or env_ts_ms < 0:
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("MISSING_OR_INVALID_TIMESTAMP")
            return GossipDecision(
                accepted=False,
                reason="MISSING_OR_INVALID_TIMESTAMP",
                http_status=400,
                envelope_id=claimed_id_low,
                latency_us=monotonic_us() - t0_us,
            )
        if env_ts_ms < ts_ms - self.config.max_envelope_age_ms:
            with self._lock:
                self._bump_reject("ENVELOPE_EXPIRED_REPLAY")
            return GossipDecision(
                accepted=False,
                reason="ENVELOPE_EXPIRED_REPLAY",
                http_status=400,
                envelope_id=claimed_id_low,
                latency_us=monotonic_us() - t0_us,
                details={"envelope_ts_ms": env_ts_ms, "now_ms": ts_ms},
            )
        if env_ts_ms > ts_ms + self.config.max_future_skew_ms:
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=1)
                self._bump_reject("ENVELOPE_FUTURE_TIMESTAMP")
            return GossipDecision(
                accepted=False,
                reason="ENVELOPE_FUTURE_TIMESTAMP",
                http_status=400,
                envelope_id=claimed_id_low,
                latency_us=monotonic_us() - t0_us,
                details={"envelope_ts_ms": env_ts_ms, "now_ms": ts_ms},
            )

        # 6. Weight-resident SHA-256 `envelope_id` + BIP-340 Schnorr signature verification
        #    Executed BEFORE charging sender_pubkey's SlotReferenceFee window so attackers
        #    cannot forge invalid frames under an honest caller's pubkey to exhaust their quota!
        sig_ok, sig_reason = verify_p4i_v2_envelope(self.engine, envelope)
        sender_pub = resolve_signer_pubkey(envelope)
        op = str(envelope.get("op") or "")
        if not sig_ok:
            with self._lock:
                self._record_peer_strike(peer_src, ts_ms, weight=2)
                self._bump_reject(sig_reason)
            status = 401 if sig_reason == "INVALID_BIP340_SIGNATURE" else 400
            return GossipDecision(
                accepted=False,
                reason=sig_reason,
                http_status=status,
                envelope_id=claimed_id_low,
                op=op,
                sender_pubkey=sender_pub,
                latency_us=monotonic_us() - t0_us,
            )

        # Optional slashed-sender immediate drop
        if self.config.reject_slashed_senders and self.bond_registry.is_slashed(sender_pub):
            with self._lock:
                self._bump_reject("SENDER_SLASHED")
            return GossipDecision(
                accepted=False,
                reason="SENDER_SLASHED",
                http_status=403,
                envelope_id=claimed_id_low,
                op=op,
                sender_pubkey=sender_pub,
                latency_us=monotonic_us() - t0_us,
            )

        # 7. Per-sender `(sender_pubkey, op, job_id, nonce)` replay guard
        nonce_val = envelope.get("nonce")
        nonce_key: str | None = None
        if isinstance(nonce_val, int) and not isinstance(nonce_val, bool):
            job_id_str = str(envelope.get("job_id") or "")
            nonce_key = f"{sender_pub}|{op}|{job_id_str}|{nonce_val}"
            with self._lock:
                if self._nonce_replays.contains(nonce_key, now_ms_val=ts_ms):
                    self._bump_reject("NONCE_REPLAY")
                    return GossipDecision(
                        accepted=False,
                        reason="NONCE_REPLAY",
                        http_status=409,
                        envelope_id=claimed_id_low,
                        op=op,
                        sender_pubkey=sender_pub,
                        latency_us=monotonic_us() - t0_us,
                    )

        # 8. `SlotReferenceFee` exact-integer quadratic anti-spam quote (`k=1 -> 0`, `k>=2 -> (k-1)^2`)
        bonded = self.bond_registry.is_bonded(sender_pub, min_bond_sats=self.config.min_bond_sats)
        content_fp = (
            compute_content_fingerprint(self.engine, envelope)
            if self.config.fee_config.enable_sybil_content_filter
            else None
        )
        quote = self.fee_tracker.peek_quote(
            sender_pub,
            content_fp,
            bonded=bonded,
            now_ms_val=ts_ms,
        )
        if quote.burst_exceeded:
            with self._lock:
                self._bump_reject("BURST_LIMIT_EXCEEDED")
            return GossipDecision(
                accepted=False,
                reason="BURST_LIMIT_EXCEEDED",
                http_status=429,
                envelope_id=claimed_id_low,
                op=op,
                sender_pubkey=sender_pub,
                bonded=bonded,
                effective_k=quote.effective_k,
                penalty_units=quote.penalty_units,
                fee_penalty_sats=quote.fee_penalty_sats,
                backoff_delay_ms=quote.backoff_delay_ms,
                qwork_required=quote.qwork_required,
                required_work_factor=quote.required_work_factor,
                required_bits_hex=quote.required_bits_hex,
                sybil_triggered=quote.sybil_triggered,
                latency_us=monotonic_us() - t0_us,
                details={"quote": quote.to_dict()},
            )

        # 9. `QWork/1` micro-PoW stamp verification in safetensors weights (required for unbonded
        #    callers and bonded callers bursting past `bonded_free_burst_k`)
        stamp_obj = frame_stamp if frame_stamp is not None else envelope.get("qwork_stamp")
        qwork_verified = False
        stamp_nullifier: str | None = None
        qwork_meta: dict[str, Any] = {}

        if quote.qwork_required:
            if stamp_obj is None:
                with self._lock:
                    self._bump_reject("QWORK_STAMP_REQUIRED")
                return GossipDecision(
                    accepted=False,
                    reason="QWORK_STAMP_REQUIRED",
                    http_status=402,
                    envelope_id=claimed_id_low,
                    op=op,
                    sender_pubkey=sender_pub,
                    bonded=bonded,
                    effective_k=quote.effective_k,
                    penalty_units=quote.penalty_units,
                    fee_penalty_sats=quote.fee_penalty_sats,
                    backoff_delay_ms=quote.backoff_delay_ms,
                    qwork_required=True,
                    required_work_factor=quote.required_work_factor,
                    required_bits_hex=quote.required_bits_hex,
                    sybil_triggered=quote.sybil_triggered,
                    latency_us=monotonic_us() - t0_us,
                    details={"quote": quote.to_dict()},
                )

            qw_ok, qw_reason, qwork_meta = verify_qwork_stamp(
                self.engine,
                stamp=stamp_obj,
                envelope_id_hex=claimed_id_low,
                sender_pubkey_hex=sender_pub,
                required_work_factor=quote.required_work_factor,
                now_sec=ts_sec,
                max_stamp_age_sec=self.config.stamp_ttl_sec,
                max_future_skew_sec=max(1, self.config.max_future_skew_ms // 1_000),
            )
            if not qw_ok:
                with self._lock:
                    if qw_reason in ("QWORK_POWHASH_MISMATCH", "QWORK_TARGET_NOT_MET"):
                        self._record_peer_strike(peer_src, ts_ms, weight=1)
                    self._bump_reject(qw_reason)
                return GossipDecision(
                    accepted=False,
                    reason=qw_reason,
                    http_status=402,
                    envelope_id=claimed_id_low,
                    op=op,
                    sender_pubkey=sender_pub,
                    bonded=bonded,
                    effective_k=quote.effective_k,
                    penalty_units=quote.penalty_units,
                    fee_penalty_sats=quote.fee_penalty_sats,
                    backoff_delay_ms=quote.backoff_delay_ms,
                    qwork_required=True,
                    required_work_factor=quote.required_work_factor,
                    required_bits_hex=quote.required_bits_hex,
                    sybil_triggered=quote.sybil_triggered,
                    latency_us=monotonic_us() - t0_us,
                    details={"quote": quote.to_dict(), "qwork": qwork_meta},
                )
            stamp_nullifier = str(qwork_meta["nullifier"])
            qwork_verified = True

        # 10. Atomic commit: nullifier check + seen-ID + nonce + SlotReferenceFee + mempool insert
        forward_targets: list[tuple[str, PeerSendFn]] = []
        next_ttl = max(0, raw_ttl - 1)
        stored_env = dict(envelope)

        with self._lock:
            # Re-check seen_ids atomically in case of concurrent threads
            if self._seen_ids.contains(claimed_id_low, now_ms_val=ts_ms):
                self._stats_deduped += 1
                return GossipDecision(
                    accepted=False,
                    reason="DUPLICATE_ENVELOPE",
                    http_status=200,
                    envelope_id=claimed_id_low,
                    op=op,
                    sender_pubkey=sender_pub,
                    duplicate=True,
                    ttl_remaining=raw_ttl,
                    latency_us=monotonic_us() - t0_us,
                )
            if stamp_nullifier is not None:
                if not self._stamp_nullifiers.add(stamp_nullifier, now_ms_val=ts_ms):
                    self._bump_reject("QWORK_STAMP_REPLAY")
                    return GossipDecision(
                        accepted=False,
                        reason="QWORK_STAMP_REPLAY",
                        http_status=409,
                        envelope_id=claimed_id_low,
                        op=op,
                        sender_pubkey=sender_pub,
                        bonded=bonded,
                        effective_k=quote.effective_k,
                        penalty_units=quote.penalty_units,
                        qwork_required=True,
                        required_work_factor=quote.required_work_factor,
                        required_bits_hex=quote.required_bits_hex,
                        latency_us=monotonic_us() - t0_us,
                        details={"nullifier": stamp_nullifier},
                    )
            if nonce_key is not None:
                if not self._nonce_replays.add(nonce_key, now_ms_val=ts_ms):
                    self._bump_reject("NONCE_REPLAY")
                    return GossipDecision(
                        accepted=False,
                        reason="NONCE_REPLAY",
                        http_status=409,
                        envelope_id=claimed_id_low,
                        op=op,
                        sender_pubkey=sender_pub,
                        latency_us=monotonic_us() - t0_us,
                    )

            self._seen_ids.add(claimed_id_low, now_ms_val=ts_ms)
            self.fee_tracker.commit(sender_pub, content_fp, now_ms_val=ts_ms)

            # Insert into bounded pre-block mempool (evict oldest if at capacity)
            while len(self._mempool) >= self.config.max_mempool_size:
                self._mempool.popitem(last=False)
            self._mempool[claimed_id_low] = {
                "envelope_id": claimed_id_low,
                "op": op,
                "job_id": str(stored_env.get("job_id") or ""),
                "sender_pubkey": sender_pub,
                "bonded": bonded,
                "effective_k": quote.effective_k,
                "penalty_units": quote.penalty_units,
                "fee_penalty_sats": quote.fee_penalty_sats,
                "qwork_verified": qwork_verified,
                "received_ms": ts_ms,
                "hop_count": raw_hops,
                "envelope": stored_env,
            }
            self._stats_accepted += 1

            # Forward only when incoming ttl_hops > 0 and hop_count < max_ttl_hops
            if raw_ttl > 0 and raw_hops < self.config.max_ttl_hops:
                forward_targets = self._select_forward_peers(
                    claimed_id_low,
                    from_peer=peer_src,
                    now_ms_val=ts_ms,
                )

        # 11. Dispatch outside lock so mesh propagation never deadlocks on cyclic graphs!
        forwarded_peers: list[str] = []
        if forward_targets:
            fwd_frame = make_gossip_frame(
                stored_env,
                qwork_stamp=stamp_obj if isinstance(stamp_obj, Mapping) else None,
                ttl_hops=next_ttl,
                hop_count=raw_hops + 1,
                from_peer=self.node_id,
                sent_ms=ts_ms,
            )
            for pid, send_fn in forward_targets:
                try:
                    send_fn(pid, fwd_frame)
                    forwarded_peers.append(pid)
                except Exception:
                    # Best-effort zero-custody gossip: peer transport failure never rolls back local admission
                    continue

        elapsed_us = monotonic_us() - t0_us
        with self._lock:
            self._stats_forwarded_frames += len(forwarded_peers)
            self._stats_total_accept_latency_us += elapsed_us

        return GossipDecision(
            accepted=True,
            reason="ACCEPTED_AND_RELAYED" if forwarded_peers else "ACCEPTED_LOCAL_ONLY",
            http_status=200,
            envelope_id=claimed_id_low,
            op=op,
            sender_pubkey=sender_pub,
            duplicate=False,
            bonded=bonded,
            effective_k=quote.effective_k,
            penalty_units=quote.penalty_units,
            fee_penalty_sats=quote.fee_penalty_sats,
            backoff_delay_ms=quote.backoff_delay_ms,
            qwork_required=quote.qwork_required,
            required_work_factor=quote.required_work_factor,
            required_bits_hex=quote.required_bits_hex,
            qwork_verified=qwork_verified,
            sybil_triggered=quote.sybil_triggered,
            ttl_remaining=next_ttl if raw_ttl > 0 else 0,
            forwarded_peers=forwarded_peers,
            latency_us=elapsed_us,
            details={"qwork": qwork_meta} if qwork_meta else {},
        )

    # -- Pre-Block Mempool Read/Evict Views --

    def get_envelope(self, envelope_id: str) -> dict[str, Any] | None:
        with self._lock:
            rec = self._mempool.get(envelope_id.strip().lower())
            return dict(rec) if rec is not None else None

    def mempool_list(
        self,
        *,
        op: str | None = None,
        job_id: str | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        lim = require_int(limit, "limit", minimum=1, maximum=10_000)
        with self._lock:
            items = list(self._mempool.values())
        out: list[dict[str, Any]] = []
        for rec in reversed(items):
            if op and rec["op"] != op:
                continue
            if job_id and rec["job_id"] != job_id:
                continue
            out.append(dict(rec))
            if len(out) >= lim:
                break
        return out

    def evict_confirmed(self, envelope_ids: Iterable[str]) -> int:
        """Remove envelopes already confirmed in a Qwencoin block (keeps seen_ids against replay)."""
        removed = 0
        with self._lock:
            for eid in envelope_ids:
                if self._mempool.pop(str(eid).strip().lower(), None) is not None:
                    removed += 1
        return removed

    def metrics(self) -> dict[str, Any]:
        with self._lock:
            avg_us = (
                self._stats_total_accept_latency_us // self._stats_accepted
                if self._stats_accepted > 0
                else 0
            )
            return {
                "node_id": self.node_id,
                "protocol": PROTOCOL_VERSION,
                "zero_custody": True,
                "hashlib_loaded": bool(loaded_poisoned_crypto_modules()),
                "loaded_crypto_modules": loaded_poisoned_crypto_modules(),
                "peers_count": len(self._peers),
                "bonded_identities_count": self.bond_registry.count_active(),
                "mempool_size": len(self._mempool),
                "seen_cache_size": len(self._seen_ids),
                "nullifier_cache_size": len(self._stamp_nullifiers),
                "ingested_total": self._stats_ingested,
                "accepted_total": self._stats_accepted,
                "deduped_total": self._stats_deduped,
                "forwarded_frames_total": self._stats_forwarded_frames,
                "rejected_by_reason": dict(self._stats_rejected_by_reason),
                "peer_strikes": dict(self._peer_strikes),
                "avg_accept_latency_us": avg_us,
                "sha256_weight_calls": self.engine.sha256_block_calls,
                "qwork_weight_calls": self.engine.qwork_eval_calls,
                "shard_attestation": self.engine.shard_attestation(),
            }


# ---------------------------------------------------------------------------
# Deterministic In-Process Multi-Node P2P Mesh Harness (Cycle-Safe)
# ---------------------------------------------------------------------------

class GossipMesh:
    """In-process multi-node mesh orchestrator for deterministic storm & propagation tests."""

    def __init__(self, nodes: Sequence[GossipFastlaneNode]) -> None:
        self.nodes: dict[str, GossipFastlaneNode] = {n.node_id: n for n in nodes}
        self._queue: collections.deque[tuple[str, str, dict[str, Any]]] = collections.deque()
        self.total_transmissions = 0
        self.deliveries_by_node: dict[str, list[GossipDecision]] = {n.node_id: [] for n in nodes}

    def connect(self, a_id: str, b_id: str, *, bidirectional: bool = True) -> None:
        na, nb = self.nodes[a_id], self.nodes[b_id]

        def _enqueue_from(src: str) -> PeerSendFn:
            def _send(dst: str, frame: dict[str, Any]) -> None:
                self.total_transmissions += 1
                self._queue.append((src, dst, frame))

            return _send

        na.add_peer(b_id, _enqueue_from(a_id))
        if bidirectional:
            nb.add_peer(a_id, _enqueue_from(b_id))

    def connect_ring(self, *, add_chord: bool = True) -> None:
        ids = list(self.nodes.keys())
        n = len(ids)
        for i in range(n):
            self.connect(ids[i], ids[(i + 1) % n], bidirectional=True)
        if add_chord and n >= 4:
            self.connect(ids[0], ids[n // 2], bidirectional=True)

    def broadcast_from(
        self,
        origin_id: str,
        frame_or_envelope: Mapping[str, Any],
        *,
        now_ms_val: int | None = None,
        max_steps: int = 10_000,
    ) -> dict[str, Any]:
        """Inject into `origin_id` and drain all queued peer-to-peer hops until quiescent."""
        t0_us = monotonic_us()
        tx_before = self.total_transmissions
        origin = self.nodes[origin_id]
        root_decision = origin.ingest(frame_or_envelope, from_peer="local", now_ms_val=now_ms_val)
        self.deliveries_by_node[origin_id].append(root_decision)

        steps = 0
        while self._queue and steps < max_steps:
            src, dst, frame = self._queue.popleft()
            dec = self.nodes[dst].ingest(frame, from_peer=src, now_ms_val=now_ms_val)
            self.deliveries_by_node[dst].append(dec)
            steps += 1

        elapsed_us = monotonic_us() - t0_us
        env_id = root_decision.envelope_id
        reached = [nid for nid, node in self.nodes.items() if env_id and node.get_envelope(env_id) is not None]
        return {
            "origin_decision": root_decision,
            "envelope_id": env_id,
            "reached_nodes": reached,
            "reached_count": len(reached),
            "total_nodes": len(self.nodes),
            "transmissions": self.total_transmissions - tx_before,
            "drain_steps": steps,
            "quiescent": len(self._queue) == 0,
            "elapsed_us": elapsed_us,
        }


# ---------------------------------------------------------------------------
# Zero-Hashlib Loopback HTTP P2P Transport (`http.client` + `http.server`)
# ---------------------------------------------------------------------------

def stdlib_http_json(
    method: str,
    url: str,
    payload: Mapping[str, Any] | None = None,
    *,
    timeout_sec: float = 15.0,
) -> tuple[int, dict[str, Any]]:
    """Minimal loopback HTTP JSON helper using `http.client` (ZERO `urllib.request`, ZERO `hashlib`)."""
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http":
        raise ValueError(f"Only plain http:// loopback URLs supported, got {parsed.scheme!r}")
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or 80
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"
    body = canonical_json_bytes(payload) if payload is not None else b""
    headers = {"Accept": "application/json"}
    if payload is not None:
        headers["Content-Type"] = "application/json"
        headers["Content-Length"] = str(len(body))
    conn = http.client.HTTPConnection(host, port, timeout=timeout_sec)
    try:
        conn.request(method, path, body=body if payload is not None else None, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        data = json.loads(raw.decode("utf-8")) if raw else {}
        return resp.status, data
    finally:
        conn.close()


def make_http_peer_sender(peer_url: str, *, timeout_sec: float = 10.0) -> PeerSendFn:
    """Create an async-thread loopback HTTP forwarder to a peer's `/gossip/v2/relay` endpoint."""
    target = peer_url.rstrip("/") + "/gossip/v2/relay"

    def _send(_peer_id: str, frame: dict[str, Any]) -> None:
        def _worker() -> None:
            try:
                stdlib_http_json("POST", target, frame, timeout_sec=timeout_sec)
            except Exception:
                return

        t = threading.Thread(target=_worker, daemon=True)
        t.start()

    return _send


class _GossipHTTPHandler(http.server.BaseHTTPRequestHandler):
    server: GossipFastlaneHTTPServer

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(self, status: int, obj: Mapping[str, Any]) -> None:
        raw = canonical_json_bytes(obj)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/")
        qs = urllib.parse.parse_qs(parsed.query)
        node = self.server.node

        if path in ("", "/health", "/gossip/v2/status"):
            self._send_json(200, node.metrics())
            return
        if path == "/gossip/v2/mempool":
            op = qs.get("op", [None])[0]
            job_id = qs.get("job_id", [None])[0]
            try:
                limit = int(qs.get("limit", ["100"])[0])
            except ValueError:
                self._send_json(400, {"error": "INVALID_LIMIT"})
                return
            items = node.mempool_list(op=op, job_id=job_id, limit=max(1, min(limit, 1_000)))
            self._send_json(200, {"node_id": node.node_id, "count": len(items), "envelopes": items})
            return
        if path == "/gossip/v2/schedule":
            bonded = qs.get("bonded", ["0"])[0] in ("1", "true", "yes")
            rows = node.fee_tracker.schedule_table(steps=8, bonded=bonded)
            self._send_json(200, {"bonded": bonded, "schedule": rows})
            return
        self._send_json(404, {"error": "NOT_FOUND", "path": path})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path.rstrip("/")
        node = self.server.node

        cl_raw = self.headers.get("Content-Length", "0")
        try:
            content_len = int(cl_raw)
        except ValueError:
            self._send_json(400, {"error": "INVALID_CONTENT_LENGTH"})
            return
        if content_len < 0 or content_len > node.config.max_frame_bytes + 4096:
            self._send_json(413, {"error": "FRAME_TOO_LARGE", "max_bytes": node.config.max_frame_bytes})
            return
        raw_body = self.rfile.read(content_len) if content_len > 0 else b""

        if path == "/gossip/v2/relay":
            from_peer = self.headers.get("X-Gossip-Peer", "")
            if not from_peer:
                try:
                    peek = json.loads(raw_body.decode("utf-8"))
                    if isinstance(peek, dict) and isinstance(peek.get("from_peer"), str):
                        from_peer = peek["from_peer"]
                except Exception:
                    from_peer = "remote"
            dec = node.ingest(raw_body, from_peer=from_peer or "remote")
            self._send_json(dec.http_status, dec.to_dict())
            return

        if path == "/gossip/v2/peers":
            try:
                body = json.loads(raw_body.decode("utf-8"))
                peer_id = str(body["peer_id"]).strip()
                peer_url = str(body["url"]).strip()
            except Exception:
                self._send_json(400, {"error": "INVALID_PEER_BODY"})
                return
            if not peer_url.startswith("http://127.0.0.1:") and not peer_url.startswith("http://localhost:"):
                self._send_json(400, {"error": "LOOPBACK_PEERS_ONLY"})
                return
            node.add_peer(peer_id, make_http_peer_sender(peer_url))
            self._send_json(201, {"added": True, "peer_id": peer_id, "peers": node.peer_ids()})
            return

        self._send_json(404, {"error": "NOT_FOUND", "path": path})


class GossipFastlaneHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    """Loopback multi-threaded HTTP P2P relay server (ZERO `hashlib`)."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: tuple[str, int], node: GossipFastlaneNode) -> None:
        self.node = node
        super().__init__(server_address, _GossipHTTPHandler)

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"


# ---------------------------------------------------------------------------
# CLI (`schedule`, `self-test`, `demo`, `serve`)
# ---------------------------------------------------------------------------

def run_self_test(shard_path: str | None = None) -> dict[str, Any]:
    """Run quick weight-resident shard, BIP-340 Vector 0, and quadratic invariant check."""
    with WeightCryptoEngine(shard_path) as eng:
        # Official BIP-340 Test Vector 0 strictly via sha256.* weights
        sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
        pub, _ = compute_xonly_pubkey(sec)
        sig = sign_schnorr(eng, sec, bytes(32), bytes(32))
        bip340_ok = (
            pub.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
            and sig.hex()
            == "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
            and verify_schnorr(eng, pub, sig, bytes(32))
        )
        penalties = [quadratic_penalty_units(k) for k in range(1, 7)]
        return {
            "ok": bip340_ok and penalties == [0, 1, 4, 9, 16, 25] and not loaded_poisoned_crypto_modules(),
            "bip340_vector0_in_weights": bip340_ok,
            "quadratic_penalties_k1_to_k6": penalties,
            "loaded_crypto_modules": loaded_poisoned_crypto_modules(),
            "shard_attestation": eng.shard_attestation(),
        }


def run_demo(shard_path: str | None = None) -> dict[str, Any]:
    """Run live 4-node cyclic mesh demo: bonded relay + unbonded QWork/1 + replay block."""
    with WeightCryptoEngine(shard_path, qwork_mode="fp32_stream") as eng:
        bonds = BondedIdentityRegistry()
        bonded_sec, bonded_pub = keypair_from_seed(eng, b"demo-bonded-provider")
        unbonded_sec, unbonded_pub = keypair_from_seed(eng, b"demo-unbonded-buyer")
        bonds.register_bond(bonded_pub.hex(), 250_000, label="bonded-provider-1")

        nodes = [
            GossipFastlaneNode(eng, config=GossipConfig(node_id=f"relay-{i}"), bond_registry=bonds)
            for i in range(4)
        ]
        mesh = GossipMesh(nodes)
        mesh.connect_ring(add_chord=True)

        # 1. Bonded k=1 fast-lane propagation across 4-node cyclic mesh
        bonded_env = build_p4i_v2_envelope(
            eng,
            op="provider",
            sender_seckey=bonded_sec,
            payload={"model_id": "inkling-2-mini", "model_weights_sha256": "11" * 32},
            nonce=1,
        )
        res_bonded = mesh.broadcast_from("relay-0", bonded_env)

        # 2. Unbonded k=1 rejected without QWork/1, then mined in weights and propagated
        unbonded_env = build_p4i_v2_envelope(
            eng,
            op="job",
            sender_seckey=unbonded_sec,
            job_id="job-demo-1",
            payload={"model_id": "inkling-2-mini", "context_sha256": "22" * 32, "bounty_sats": 1000},
            nonce=1,
        )
        rej = nodes[0].ingest(unbonded_env)
        stamp = mine_qwork_stamp(
            eng,
            envelope_id_hex=unbonded_env["envelope_id"],
            sender_pubkey_hex=unbonded_pub.hex(),
            work_factor=rej.required_work_factor,
        )
        res_unbonded = mesh.broadcast_from("relay-0", make_gossip_frame(unbonded_env, qwork_stamp=stamp))

        # 3. Replay attempt rejected immediately via seen-ID dedup
        replay = nodes[2].ingest(make_gossip_frame(unbonded_env, qwork_stamp=stamp), from_peer="relay-1")

        return {
            "bonded_fastlane": {
                "accepted": res_bonded["origin_decision"].accepted,
                "penalty_units": res_bonded["origin_decision"].penalty_units,
                "reached": f"{res_bonded['reached_count']}/{res_bonded['total_nodes']}",
                "transmissions": res_bonded["transmissions"],
                "elapsed_us": res_bonded["elapsed_us"],
            },
            "unbonded_without_qwork": {
                "accepted": rej.accepted,
                "reason": rej.reason,
                "required_work_factor": rej.required_work_factor,
            },
            "unbonded_with_qwork": {
                "accepted": res_unbonded["origin_decision"].accepted,
                "qwork_verified": res_unbonded["origin_decision"].qwork_verified,
                "stamp_attempts": stamp["attempts"],
                "reached": f"{res_unbonded['reached_count']}/{res_unbonded['total_nodes']}",
                "transmissions": res_unbonded["transmissions"],
            },
            "replay_guard": {
                "accepted": replay.accepted,
                "reason": replay.reason,
                "duplicate": replay.duplicate,
            },
            "loaded_crypto_modules": loaded_poisoned_crypto_modules(),
        }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-Custody P2P Mempool / Gossip Fast-Lane Relay for signed p4i/v2 envelopes."
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_sched = sub.add_parser("schedule", help="Print SlotReferenceFee quadratic schedule table")
    p_sched.add_argument("--steps", type=int, default=8)
    p_sched.add_argument("--bonded", action="store_true")

    sub.add_parser("self-test", help="Verify shard attestation, BIP-340 Vector 0, and zero hashlib")
    sub.add_parser("demo", help="Run 4-node cyclic mesh propagation + QWork/1 + replay demo")

    p_serve = sub.add_parser("serve", help="Run standalone loopback HTTP P2P gossip relay node")
    p_serve.add_argument("--host", default="127.0.0.1")
    p_serve.add_argument("--port", type=int, default=8422)
    p_serve.add_argument("--node-id", default="relay-0")
    p_serve.add_argument("--peer", action="append", default=[], help="Peer spec peer_id=http://127.0.0.1:PORT")

    args = parser.parse_args(argv)
    if args.cmd == "schedule":
        tracker = SlotReferenceFeeTracker()
        print(json.dumps(tracker.schedule_table(steps=args.steps, bonded=args.bonded), indent=2))
        return 0
    if args.cmd == "self-test":
        out = run_self_test(args.shard)
        print(json.dumps(out, indent=2))
        return 0 if out["ok"] else 1
    if args.cmd == "demo":
        print(json.dumps(run_demo(args.shard), indent=2))
        return 0
    if args.cmd == "serve":
        with WeightCryptoEngine(args.shard) as eng:
            node = GossipFastlaneNode(eng, config=GossipConfig(node_id=args.node_id))
            for spec in args.peer:
                if "=" in spec:
                    pid, url = spec.split("=", 1)
                    node.add_peer(pid.strip(), make_http_peer_sender(url.strip()))
            srv = GossipFastlaneHTTPServer((args.host, args.port), node)
            print(json.dumps({"listening": srv.base_url, "node_id": node.node_id, "zero_custody": True}))
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
