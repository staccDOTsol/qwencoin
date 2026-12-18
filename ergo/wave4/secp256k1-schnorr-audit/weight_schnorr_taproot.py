#!/usr/bin/env python3
"""Weight-Resident BIP-340 Schnorr + BIP-341 Taproot + BIP-119 CTV Verifier (ZERO hashlib).

Executes ALL SHA-256 and BIP-340 / BIP-341 tagged-hash computations strictly inside
`model-qwencoin-circuits.safetensors` (`sha256.*` sparse predicate-step weight tensors)
with ZERO `hashlib`, `_hashlib`, `_sha256`, `hmac`, `secrets`, or external crypto imports:

  1. Weight-Resident SHA-256 & Tagged Hash Engine (`WeightSha256Engine`):
     - Single-pass frames (`<= 120 B`, including `tagged_hash(tag, msg)` for `len(msg) <= 56 B`)
       route directly through `ErgoQwencoinWeights.sha256_bytes()` (`pad`, `schedule`, `round`,
       `feed`, `iv`).
     - Arbitrarily long messages (`> 120 B`, including BIP-340 `BIP0340/nonce` and
       `BIP0340/challenge` frames, `TapBranch`, script-tree `TapTweak`, and multi-output
       BIP-119 CTV payloads) execute FIPS 180-4 Merkle-Damgard streaming compression strictly
       through the model's exact weight-resident `iv`, `schedule`, `round`, and `feed` stages.
  2. Pure-stdlib secp256k1 elliptic-curve arithmetic + BIP-340 Schnorr signing & verification
     over arbitrary-length messages (`0 B` to multi-KB).
  3. Weight-Resident BIP-341 Taproot key-path tweaking (`TapTweak`), `TapLeaf`, `TapBranch`,
     Merkle trees, script-path control block verification, and BIP-350 Bech32m (`bc1p...`).
  4. Weight-Resident BIP-119 `OP_CHECKTEMPLATEVERIFY` covenant hashing and Qwencoin Graph
     slashable-bond covenant verification (Stage-1 / Stage-2 P2TR derivation, `qwg/id`
     registration signatures, equivocation and lie slash fraud proofs).
  5. Live ablation proof (`--ablate=round`) proving that ablating `sha256.round` weights
     causes valid BIP-340 signatures, Taproot tweaks, and CTV covenants to fail verification.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Sequence

import numpy as np

# Resolve repository root dynamically (zero hardcoded local paths).
_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

# ---------------------------------------------------------------------------
# Protocol & Curve Constants
# ---------------------------------------------------------------------------
WEIGHT_SHA256_MAX_BYTES = 120
TAGGED_HASH_DIRECT_MAX_MSG = WEIGHT_SHA256_MAX_BYTES - 64  # 56 B (64 + 56 = 120 B)

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G: tuple[int, int] = (SECP256K1_GX, SECP256K1_GY)

# BIP-341 standardized NUMS point H (unspendable internal key for script-only outputs)
NUMS_POINT = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)
TAPLEAF_VERSION_TAPSCRIPT = 0xC0

# BIP-350 Bech32m constants
_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

# Qwencoin Graph (`qwg`) slashable-bond covenant constants
QWG_PROTOCOL = "qwg"
TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"
MIN_BOND = 100_000
DEFAULT_DELAY = 144
MIN_DELAY = 6
MAX_DELAY = 0xFFFF
COVENANT_FEE = 1_000
COVENANT_SEQ = 0xFFFFFFFD
MAX_X = 80

AffinePoint = tuple[int, int] | None
_JacPoint = tuple[int, int, int] | None


# ---------------------------------------------------------------------------
# Shard Discovery & Weight Loading
# ---------------------------------------------------------------------------
def default_shard_path() -> Path:
    """Resolve `model-qwencoin-circuits.safetensors` dynamically via env var or repo layout."""
    env_override = os.environ.get("QWENCOIN_CIRCUITS_SHARD", "").strip()
    if env_override:
        return Path(env_override)
    return _REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"


def load_weights(shard_path: Path | str | None = None, *, ablate: str = "") -> ErgoQwencoinWeights:
    """Load `ErgoQwencoinWeights` from the unified circuits safetensors shard."""
    resolved = Path(shard_path) if shard_path else default_shard_path()
    return ErgoQwencoinWeights(resolved, ablate=ablate)


# ---------------------------------------------------------------------------
# Weight-Resident SHA-256 & Tagged-Hash Engine (ZERO hashlib)
# ---------------------------------------------------------------------------
def _sha256_pad_blocks(data: bytes) -> list[bytes]:
    """Pad arbitrary-length bytes into 64-byte FIPS 180-4 SHA-256 message blocks."""
    bit_len = len(data) * 8
    padded = bytearray(data)
    padded.append(0x80)
    while (len(padded) % 64) != 56:
        padded.append(0x00)
    padded.extend(bit_len.to_bytes(8, "big"))
    return [bytes(padded[i : i + 64]) for i in range(0, len(padded), 64)]


class WeightSha256Engine:
    """Arbitrary-length SHA-256 and BIP-340/341 tagged-hash evaluator strictly in neural weights.

    - Inputs with `len(data) <= 120 B` execute directly via `weights.sha256_bytes(data)`
      (invoking all four weight stages: `pad`, `schedule`, `round`, `feed`).
    - Inputs with `len(data) > 120 B` execute streaming 64-byte FIPS 180-4 block compression
      using the exact weight-resident `iv`, `schedule`, `round`, and `feed` stages.
    """

    def __init__(self, weights: ErgoQwencoinWeights):
        self.weights = weights
        self.direct_calls = 0
        self.streaming_calls = 0
        self.streaming_blocks = 0
        self.tagged_hash_calls = 0
        self.tagged_direct_calls = 0
        self.tagged_streaming_calls = 0
        self.total_input_bytes = 0
        self.max_input_bytes = 0

    @property
    def ablate(self) -> str:
        return self.weights.ablate

    def reset_stats(self) -> None:
        self.direct_calls = 0
        self.streaming_calls = 0
        self.streaming_blocks = 0
        self.tagged_hash_calls = 0
        self.tagged_direct_calls = 0
        self.tagged_streaming_calls = 0
        self.total_input_bytes = 0
        self.max_input_bytes = 0

    def stats(self) -> dict[str, Any]:
        return {
            "ablate": self.ablate or "none",
            "direct_calls_le_120b": self.direct_calls,
            "streaming_calls_gt_120b": self.streaming_calls,
            "streaming_blocks_compressed": self.streaming_blocks,
            "tagged_hash_calls": self.tagged_hash_calls,
            "tagged_direct_le_56b_msg": self.tagged_direct_calls,
            "tagged_streaming_gt_56b_msg": self.tagged_streaming_calls,
            "total_input_bytes": self.total_input_bytes,
            "max_input_bytes": self.max_input_bytes,
        }

    def _compress_block(self, chain: np.ndarray, block64: bytes) -> np.ndarray:
        """Compress a single 64-byte SHA-256 block strictly through `schedule`/`round`/`feed`."""
        if len(block64) != 64:
            raise ValueError(f"Expected 64-byte SHA-256 block, got {len(block64)}")
        bits_msb = np.unpackbits(np.frombuffer(block64, dtype=np.uint8)).astype(np.float32)
        reversed_bits = bits_msb[self.weights._rev]
        words = [reversed_bits[t * 32 : (t + 1) * 32] for t in range(16)]
        work = chain
        for t in range(64):
            if t >= 16:
                w_in = np.concatenate(
                    [words[t - 16], words[t - 15], words[t - 7], words[t - 2]]
                )
                words.append(self.weights.schedule.run(w_in))
            work = self.weights.round.run(
                np.concatenate([work, words[t], self.weights._select[t]])
            )
        return self.weights.feed.run(np.concatenate([chain, work]))

    def _chain_to_bytes(self, chain: np.ndarray) -> bytes:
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

    def sha256_streaming(self, data: bytes) -> bytes:
        """Compute exact SHA-256 for any length via streaming weight-resident block compression."""
        blocks = _sha256_pad_blocks(data)
        chain = self.weights.iv.copy()
        for blk in blocks:
            chain = self._compress_block(chain, blk)
        self.streaming_calls += 1
        self.streaming_blocks += len(blocks)
        self.total_input_bytes += len(data)
        if len(data) > self.max_input_bytes:
            self.max_input_bytes = len(data)
        return self._chain_to_bytes(chain)

    def sha256(self, data: bytes) -> bytes:
        """Compute exact SHA-256 strictly in neural weights (`<=120 B` direct, `>120 B` streaming)."""
        raw = bytes(data)
        n = len(raw)
        if n <= self.weights.MAX_BYTES:
            digest = self.weights.sha256_bytes(raw)
            self.direct_calls += 1
            self.total_input_bytes += n
            if n > self.max_input_bytes:
                self.max_input_bytes = n
            return digest
        return self.sha256_streaming(raw)

    def double_sha256(self, data: bytes) -> bytes:
        """Compute SHA-256d strictly in neural weights."""
        return self.sha256(self.sha256(data))

    def tagged_hash(self, tag: str | bytes, msg: bytes) -> bytes:
        """BIP-340 / BIP-341 tagged hash: `SHA256(SHA256(tag) || SHA256(tag) || msg)` in weights."""
        tag_bytes = tag.encode("utf-8") if isinstance(tag, str) else bytes(tag)
        tag_digest = self.sha256(tag_bytes)
        frame = tag_digest + tag_digest + bytes(msg)
        self.tagged_hash_calls += 1
        if len(frame) <= self.weights.MAX_BYTES:
            self.tagged_direct_calls += 1
        else:
            self.tagged_streaming_calls += 1
        return self.sha256(frame)


# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1 Elliptic-Curve Arithmetic
# ---------------------------------------------------------------------------
def _jac_double(pt: _JacPoint) -> _JacPoint:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0:
        return None
    p = SECP256K1_P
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
    p = SECP256K1_P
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


def _jac_to_aff(pt: _JacPoint) -> AffinePoint:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    p = SECP256K1_P
    z_inv = pow(z, -1, p)
    z_inv2 = (z_inv * z_inv) % p
    return ((x * z_inv2) % p, (y * z_inv2 * z_inv) % p)


def point_mul(scalar: int, pt: AffinePoint = SECP256K1_G) -> AffinePoint:
    """Multiply a secp256k1 affine point by an integer scalar."""
    if pt is None:
        return None
    k = scalar % SECP256K1_N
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


def point_add(p1: AffinePoint, p2: AffinePoint) -> AffinePoint:
    """Add two secp256k1 affine points."""
    j1 = None if p1 is None else (p1[0], p1[1], 1)
    j2 = None if p2 is None else (p2[0], p2[1], 1)
    return _jac_to_aff(_jac_add(j1, j2))


def lift_x(x_bytes: bytes) -> AffinePoint:
    """BIP-340 `lift_x`: recover secp256k1 point with even Y from 32-byte x-coordinate."""
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    p = SECP256K1_P
    if x >= p:
        return None
    c = (pow(x, 3, p) + 7) % p
    y = pow(c, (p + 1) // 4, p)
    if (y * y) % p != c:
        return None
    if y & 1:
        y = p - y
    return (x, y)


def generate_seckey() -> bytes:
    """Generate a valid 32-byte secp256k1 secret key via OS CSPRNG (`os.urandom`)."""
    while True:
        raw = os.urandom(32)
        d = int.from_bytes(raw, "big")
        if 0 < d < SECP256K1_N:
            return raw


def generate_aux_rand() -> bytes:
    """Generate 32 bytes of fresh auxiliary randomness via `os.urandom`."""
    return os.urandom(32)


def compute_xonly_pubkey(seckey: bytes) -> tuple[bytes, bool]:
    """Compute 32-byte BIP-340 x-only pubkey and whether P.y was odd (requiring negation)."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = point_mul(d)
    if pt is None:
        raise ValueError("derived public key is point at infinity")
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def tweak_add_pubkey(xonly_pub: bytes, tweak: bytes) -> tuple[bytes, bool]:
    """BIP-341 Taproot public key tweak: `Q = lift_x(P) + t*G`, returning `(Q_x, Q_y_odd)`."""
    if len(xonly_pub) != 32 or len(tweak) != 32:
        raise ValueError("pubkey and tweak must be 32 bytes")
    pt = lift_x(xonly_pub)
    if pt is None:
        raise ValueError("invalid x-only public key")
    t = int.from_bytes(tweak, "big")
    if t >= SECP256K1_N:
        raise ValueError("tweak out of secp256k1 scalar range")
    q = point_add(point_mul(t), pt)
    if q is None:
        raise ValueError("tweaked key is point at infinity")
    return q[0].to_bytes(32, "big"), bool(q[1] & 1)


def tweak_add_seckey(seckey: bytes, tweak: bytes) -> bytes:
    """BIP-341 Taproot key-path private key tweak: negate d if P.y is odd, then `(d + t) mod N`."""
    if len(seckey) != 32 or len(tweak) != 32:
        raise ValueError("seckey and tweak must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if d0 == 0 or d0 >= SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    t = int.from_bytes(tweak, "big")
    if t >= SECP256K1_N:
        raise ValueError("tweak out of secp256k1 scalar range")
    p_pt = point_mul(d0)
    if p_pt is None:
        raise ValueError("invalid public key")
    d = d0 if (p_pt[1] & 1) == 0 else (SECP256K1_N - d0)
    tweaked = (d + t) % SECP256K1_N
    if tweaked == 0:
        raise ValueError("tweaked secret key is zero")
    return tweaked.to_bytes(32, "big")


# ---------------------------------------------------------------------------
# BIP-350 Bech32m & Bitcoin Script Primitives
# ---------------------------------------------------------------------------
def _bech32_polymod(values: Sequence[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= _BECH32_GEN[i]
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
    """Encode a 32-byte Taproot output key as a BIP-350 Bech32m SegWit v1 address."""
    if len(output_pubkey) != 32:
        raise ValueError("Taproot output key must be 32 bytes")
    data = [1] + _convertbits(output_pubkey, 8, 5, pad=True)
    polymod = _bech32_polymod(_bech32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    checksum = [(polymod >> 5 * (5 - i)) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def decode_p2tr_address(addr: str) -> tuple[str, bytes]:
    """Decode a Bech32m SegWit v1 address into `(hrp, 32-byte output_pubkey)`."""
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


def compact_size(n: int) -> bytes:
    """Encode a non-negative integer in Bitcoin CompactSize VarInt format."""
    if n < 0:
        raise ValueError("compact_size requires non-negative integer")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xFFFFFFFF:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def push_data(data: bytes) -> bytes:
    """Encode a minimal Bitcoin Script data push."""
    n = len(data)
    if n < 0x4C:
        return bytes([n]) + data
    if n <= 0xFF:
        return bytes([0x4C, n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + n.to_bytes(2, "little") + data
    return b"\x4e" + n.to_bytes(4, "little") + data


def encode_script_int(v: int) -> bytes:
    """Encode a minimal Bitcoin Script integer push."""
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
    return push_data(bytes(out))


def encode_op_return(payload: bytes) -> bytes:
    """Encode an `OP_RETURN <payload>` scriptPubKey."""
    return b"\x6a" + push_data(payload)


def burn_op_return_script(note: bytes = BURN_NOTE) -> bytes:
    """Canonical Qwencoin Graph slash burn output script (`OP_RETURN qwg:slashed`)."""
    return encode_op_return(note)


def equiv_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    """Qwencoin Graph equivocation-slash Tapscript leaf (matches `qwencoin_graph_sdk`)."""
    if len(pid) != 32 or len(t_burn) != 32:
        raise ValueError("pid and t_burn must be 32 bytes")
    return b"".join([
        b"\x82", encode_script_int(8), b"\x88", push_data(TAG_HEAD), b"\x7c", b"\x7e",
        b"\x7d", b"\x7c", b"\x82", encode_script_int(32), b"\x88", b"\x76", b"\x6b", b"\x7e",
        b"\x7b", b"\x7c", push_data(pid), b"\xcc", b"\x69",
        b"\x7c", b"\x82", encode_script_int(32), b"\x88",
        b"\x76", b"\x6c", b"\x87", b"\x91", b"\x69",
        b"\x7e", push_data(pid), b"\xcc", b"\x69",
        push_data(t_burn), b"\xb3",
    ])


def lie_tapscript(pid: bytes, t_burn: bytes) -> bytes:
    """Qwencoin Graph hash-lie-slash Tapscript leaf (matches `qwencoin_graph_sdk`)."""
    if len(pid) != 32 or len(t_burn) != 32:
        raise ValueError("pid and t_burn must be 32 bytes")
    return b"".join([
        b"\x82", encode_script_int(32), b"\x88", b"\x6e", b"\x7c", b"\xa8", b"\x87", b"\x91", b"\x69",
        push_data(TAG_HASH), b"\x7c", b"\x7e", b"\x7c", b"\x7e",
        push_data(pid), b"\xcc", b"\x69",
        push_data(t_burn), b"\xb3",
    ])


# ---------------------------------------------------------------------------
# Structured Results & Covenant Specs
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class TaprootTweakResult:
    """Output of a weight-resident BIP-341 Taproot key tweak."""

    internal_pubkey: bytes
    merkle_root: bytes
    tweak: bytes
    output_pubkey: bytes
    output_parity: int
    script_pubkey: bytes
    address: str


@dataclass(frozen=True)
class TaprootOutputBundle:
    """Complete BIP-341 Taproot script-tree commitment with control blocks."""

    tweak_result: TaprootTweakResult
    leaf_hashes: tuple[bytes, ...]
    control_blocks: tuple[bytes, ...]


@dataclass(frozen=True)
class BondCovenantSpec:
    """Qwencoin Graph Taproot slashable-bond covenant specification (Stage 1 & Stage 2)."""

    pid: bytes
    own: bytes
    amount: int
    delay: int = DEFAULT_DELAY
    fee: int = COVENANT_FEE

    def __post_init__(self) -> None:
        if len(self.pid) != 32 or len(self.own) != 32:
            raise ValueError("BondCovenantSpec pid and own must be 32-byte x-only keys")
        if self.fee != COVENANT_FEE or self.amount < MIN_BOND:
            raise ValueError("BondCovenantSpec violates minimum bond or covenant fee")
        if not (MIN_DELAY <= self.delay <= MAX_DELAY):
            raise ValueError(f"BondCovenantSpec delay must be in [{MIN_DELAY}, {MAX_DELAY}]")

    def to_sign_bytes(self) -> bytes:
        return (
            self.pid
            + self.own
            + self.amount.to_bytes(8, "big")
            + self.delay.to_bytes(4, "big")
            + self.fee.to_bytes(4, "big")
        )


@dataclass(frozen=True)
class BondCovenantDerivation:
    """Full weight-resident derivation of Stage-1 and Stage-2 Qwencoin slashable bonds."""

    spec: BondCovenantSpec
    stage1_t_burn: bytes
    stage1_t_unbond: bytes
    stage2_t_burn: bytes
    stage1_bundle: TaprootOutputBundle
    stage2_bundle: TaprootOutputBundle
    stage1_scripts: tuple[bytes, bytes, bytes]
    stage2_scripts: tuple[bytes, bytes, bytes]

    @property
    def stage1_spk(self) -> bytes:
        return self.stage1_bundle.tweak_result.script_pubkey

    @property
    def stage2_spk(self) -> bytes:
        return self.stage2_bundle.tweak_result.script_pubkey

    @property
    def stage1_address(self) -> str:
        return self.stage1_bundle.tweak_result.address

    @property
    def stage2_address(self) -> str:
        return self.stage2_bundle.tweak_result.address


# ---------------------------------------------------------------------------
# Weight-Resident BIP-340 / BIP-341 / BIP-119 Verifier
# ---------------------------------------------------------------------------
class WeightSchnorrTaprootVerifier:
    """Unified BIP-340 Schnorr, BIP-341 Taproot, and BIP-119 CTV engine over neural weights."""

    def __init__(self, weights: ErgoQwencoinWeights):
        self.engine = WeightSha256Engine(weights)
        self.weights = weights

    @classmethod
    def from_shard(
        cls,
        shard_path: Path | str | None = None,
        *,
        ablate: str = "",
    ) -> "WeightSchnorrTaprootVerifier":
        return cls(load_weights(shard_path, ablate=ablate))

    # --- Hashing delegates ---
    def sha256(self, data: bytes) -> bytes:
        return self.engine.sha256(data)

    def double_sha256(self, data: bytes) -> bytes:
        return self.engine.double_sha256(data)

    def tagged_hash(self, tag: str | bytes, msg: bytes) -> bytes:
        return self.engine.tagged_hash(tag, msg)

    # --- BIP-340 Schnorr Sign & Verify ---
    def sign_schnorr(
        self,
        seckey: bytes,
        msg: bytes,
        aux: bytes | None = None,
    ) -> bytes:
        """Create a 64-byte BIP-340 Schnorr signature over an arbitrary-length message in weights.

        Defaults `aux` to 32 zero bytes when omitted for deterministic testing and parity with
        `qwencoin_graph_sdk.sign_schnorr`; pass `generate_aux_rand()` for randomized nonces.
        """
        if len(seckey) != 32:
            raise ValueError("seckey must be 32 bytes")
        aux_bytes = bytes(32) if aux is None else bytes(aux)
        if len(aux_bytes) != 32:
            raise ValueError("aux must be 32 bytes")
        d0 = int.from_bytes(seckey, "big")
        if d0 == 0 or d0 >= SECP256K1_N:
            raise ValueError("seckey out of valid secp256k1 range")
        p_pt = point_mul(d0)
        if p_pt is None:
            raise ValueError("invalid public key")
        d = d0 if (p_pt[1] & 1) == 0 else (SECP256K1_N - d0)
        px = p_pt[0].to_bytes(32, "big")

        # BIP0340/aux frame is 64 + 32 = 96 B <= 120 B -> direct weights.sha256_bytes()
        aux_hash = self.tagged_hash("BIP0340/aux", aux_bytes)
        t = (d ^ int.from_bytes(aux_hash, "big")).to_bytes(32, "big")

        # BIP0340/nonce frame is 64 + 64 + len(msg) >= 128 B -> weight-resident streaming
        rand_hash = self.tagged_hash("BIP0340/nonce", t + px + msg)
        k0 = int.from_bytes(rand_hash, "big") % SECP256K1_N
        if k0 == 0:
            raise ValueError("zero nonce derived")
        r_pt = point_mul(k0)
        if r_pt is None:
            raise ValueError("nonce point at infinity")
        k = k0 if (r_pt[1] & 1) == 0 else (SECP256K1_N - k0)
        rx = r_pt[0].to_bytes(32, "big")

        # BIP0340/challenge frame is 64 + 64 + len(msg) >= 128 B -> weight-resident streaming
        e = int.from_bytes(
            self.tagged_hash("BIP0340/challenge", rx + px + msg),
            "big",
        ) % SECP256K1_N
        s = (k + e * d) % SECP256K1_N
        return rx + s.to_bytes(32, "big")

    def verify_schnorr(self, pubkey: bytes, sig: bytes, msg: bytes) -> bool:
        """Verify a 64-byte BIP-340 Schnorr signature over an arbitrary-length msg in weights."""
        if len(pubkey) != 32 or len(sig) != 64:
            return False
        pt = lift_x(pubkey)
        if pt is None:
            return False
        r = int.from_bytes(sig[:32], "big")
        s = int.from_bytes(sig[32:], "big")
        if r >= SECP256K1_P or s >= SECP256K1_N:
            return False
        e = int.from_bytes(
            self.tagged_hash("BIP0340/challenge", sig[:32] + pubkey + msg),
            "big",
        ) % SECP256K1_N
        neg_e = (SECP256K1_N - e) % SECP256K1_N
        r_pt = point_add(point_mul(s), point_mul(neg_e, pt))
        if r_pt is None or (r_pt[1] & 1) != 0:
            return False
        return r_pt[0] == r

    # --- BIP-341 Taproot Primitives ---
    def tapleaf_hash(
        self,
        script: bytes,
        leaf_version: int = TAPLEAF_VERSION_TAPSCRIPT,
    ) -> bytes:
        """Compute BIP-341 `TapLeaf` tagged hash strictly in weights."""
        if not (0 <= leaf_version <= 0xFF) or (leaf_version & 1):
            raise ValueError(f"TapLeaf version must be an even byte, got {leaf_version:#x}")
        payload = bytes([leaf_version]) + compact_size(len(script)) + bytes(script)
        return self.tagged_hash("TapLeaf", payload)

    def tapbranch_hash(self, left: bytes, right: bytes) -> bytes:
        """Compute BIP-341 lexicographically sorted `TapBranch` tagged hash in weights."""
        if len(left) != 32 or len(right) != 32:
            raise ValueError("TapBranch children must each be 32 bytes")
        a, b = (left, right) if left <= right else (right, left)
        return self.tagged_hash("TapBranch", a + b)

    def taptweak_hash(self, internal_pubkey: bytes, merkle_root: bytes = b"") -> bytes:
        """Compute BIP-341 `TapTweak` tagged hash in weights (`96 B` direct or `128 B` streaming)."""
        if len(internal_pubkey) != 32:
            raise ValueError("internal_pubkey must be 32 bytes")
        if len(merkle_root) not in (0, 32):
            raise ValueError("merkle_root must be 0 bytes (key-path only) or 32 bytes")
        return self.tagged_hash("TapTweak", internal_pubkey + merkle_root)

    def taproot_tweak_pubkey(
        self,
        internal_pubkey: bytes,
        merkle_root: bytes = b"",
        *,
        hrp: str = "bc",
    ) -> TaprootTweakResult:
        """Compute BIP-341 Taproot tweaked output key, scriptPubKey, and Bech32m address."""
        tweak = self.taptweak_hash(internal_pubkey, merkle_root)
        output_pubkey, is_odd = tweak_add_pubkey(internal_pubkey, tweak)
        script_pubkey = b"\x51\x20" + output_pubkey
        address = encode_p2tr_address(output_pubkey, hrp=hrp)
        return TaprootTweakResult(
            internal_pubkey=internal_pubkey,
            merkle_root=merkle_root,
            tweak=tweak,
            output_pubkey=output_pubkey,
            output_parity=1 if is_odd else 0,
            script_pubkey=script_pubkey,
            address=address,
        )

    def taproot_tweak_seckey(
        self,
        seckey: bytes,
        merkle_root: bytes = b"",
        *,
        hrp: str = "bc",
    ) -> tuple[bytes, TaprootTweakResult]:
        """Derive BIP-341 tweaked key-path secret key and output commitment strictly in weights."""
        internal_pubkey, _ = compute_xonly_pubkey(seckey)
        result = self.taproot_tweak_pubkey(internal_pubkey, merkle_root, hrp=hrp)
        tweaked_sec = tweak_add_seckey(seckey, result.tweak)
        return tweaked_sec, result

    def _build_balanced_tree(
        self,
        leaves: Sequence[tuple[int, bytes]],
    ) -> tuple[bytes, list[bytes], list[list[bytes]]]:
        """Build a balanced BIP-341 TapTree returning `(root, leaf_hashes, merkle_paths)`."""
        if not leaves:
            return b"", [], []
        if len(leaves) == 1:
            ver, code = leaves[0]
            lh = self.tapleaf_hash(code, leaf_version=ver)
            return lh, [lh], [[]]
        split = len(leaves) // 2
        left_h, left_lh, left_paths = self._build_balanced_tree(leaves[:split])
        right_h, right_lh, right_paths = self._build_balanced_tree(leaves[split:])
        parent = self.tapbranch_hash(left_h, right_h)
        paths = [p + [right_h] for p in left_paths] + [p + [left_h] for p in right_paths]
        return parent, left_lh + right_lh, paths

    @staticmethod
    def _normalize_leaves(
        scripts: Sequence[bytes | tuple[int, bytes]],
    ) -> list[tuple[int, bytes]]:
        out: list[tuple[int, bytes]] = []
        for item in scripts:
            if isinstance(item, tuple):
                ver, code = item
                out.append((int(ver), bytes(code)))
            else:
                out.append((TAPLEAF_VERSION_TAPSCRIPT, bytes(item)))
        return out

    def taproot_merkle_root(
        self,
        scripts: Sequence[bytes | tuple[int, bytes]],
    ) -> bytes:
        """Compute balanced BIP-341 TapTree Merkle root strictly in weights."""
        leaves = self._normalize_leaves(scripts)
        root, _, _ = self._build_balanced_tree(leaves)
        return root

    def taproot_tree_hash(self, tree: Any) -> bytes:
        """Compute Merkle root for an arbitrary nested BIP-341 scriptTree structure.

        Supports `None` (empty), `bytes` (v0xc0 leaf), `(leaf_version, script)` tuple,
        `dict` with `script`/`leafVersion`, or 2-element `[left, right]` branch nodes.
        """
        if tree is None:
            return b""
        if isinstance(tree, (bytes, bytearray)):
            return self.tapleaf_hash(bytes(tree))
        if isinstance(tree, tuple) and len(tree) == 2 and isinstance(tree[0], int):
            return self.tapleaf_hash(bytes(tree[1]), leaf_version=tree[0])
        if isinstance(tree, dict):
            ver = int(tree.get("leafVersion", TAPLEAF_VERSION_TAPSCRIPT))
            raw_sc = tree["script"]
            sc = bytes.fromhex(raw_sc) if isinstance(raw_sc, str) else bytes(raw_sc)
            return self.tapleaf_hash(sc, leaf_version=ver)
        if isinstance(tree, (list, tuple)) and len(tree) == 2:
            return self.tapbranch_hash(
                self.taproot_tree_hash(tree[0]),
                self.taproot_tree_hash(tree[1]),
            )
        raise ValueError(f"Unsupported TapTree node: {type(tree).__name__}")

    def build_taproot_output(
        self,
        internal_pubkey: bytes,
        scripts: Sequence[bytes | tuple[int, bytes]] = (),
        *,
        hrp: str = "bc",
    ) -> TaprootOutputBundle:
        """Build a full BIP-341 Taproot output commitment and per-leaf control blocks."""
        leaves = self._normalize_leaves(scripts)
        merkle_root, leaf_hashes, paths = self._build_balanced_tree(leaves)
        tweak_res = self.taproot_tweak_pubkey(internal_pubkey, merkle_root, hrp=hrp)
        control_blocks: list[bytes] = []
        for (ver, _), path in zip(leaves, paths):
            ctrl = bytes([ver | tweak_res.output_parity]) + internal_pubkey + b"".join(path)
            control_blocks.append(ctrl)
        return TaprootOutputBundle(
            tweak_result=tweak_res,
            leaf_hashes=tuple(leaf_hashes),
            control_blocks=tuple(control_blocks),
        )

    def verify_taproot_control_block(
        self,
        output_pubkey: bytes,
        script: bytes,
        control_block: bytes,
    ) -> bool:
        """Verify a BIP-341 Taproot script-path control block commitment strictly in weights."""
        if len(output_pubkey) != 32:
            return False
        if len(control_block) < 33 or (len(control_block) - 33) % 32 != 0:
            return False
        ctrl_byte = control_block[0]
        leaf_version = ctrl_byte & 0xFE
        expected_parity = ctrl_byte & 0x01
        internal_pubkey = control_block[1:33]
        if lift_x(internal_pubkey) is None:
            return False

        cur = self.tapleaf_hash(script, leaf_version=leaf_version)
        merkle_bytes = control_block[33:]
        for off in range(0, len(merkle_bytes), 32):
            sibling = merkle_bytes[off : off + 32]
            cur = self.tapbranch_hash(cur, sibling)

        try:
            derived = self.taproot_tweak_pubkey(internal_pubkey, cur)
        except ValueError:
            return False
        return derived.output_pubkey == output_pubkey and derived.output_parity == expected_parity

    # --- BIP-119 OP_CHECKTEMPLATEVERIFY (CTV) ---
    def ctv_template_hash(
        self,
        outputs: Sequence[tuple[int, bytes]],
        *,
        version: int = 2,
        locktime: int = 0,
        sequences: Sequence[int] = (COVENANT_SEQ,),
        input_index: int = 0,
        script_sigs: Sequence[bytes] | None = None,
    ) -> bytes:
        """Compute BIP-119 `OP_CHECKTEMPLATEVERIFY` template hash strictly in neural weights."""
        if not sequences or not (0 <= input_index < len(sequences)):
            raise ValueError("Invalid sequences or input_index for BIP-119 CTV")
        ser_seqs = b"".join(int(seq).to_bytes(4, "little") for seq in sequences)
        ser_outs = b"".join(
            int(val).to_bytes(8, "little", signed=True) + compact_size(len(spk)) + bytes(spk)
            for val, spk in outputs
        )
        parts = [
            int(version).to_bytes(4, "little", signed=True),
            int(locktime).to_bytes(4, "little"),
        ]
        if script_sigs and any(len(ss) > 0 for ss in script_sigs):
            ser_ss = b"".join(compact_size(len(ss)) + bytes(ss) for ss in script_sigs)
            parts.append(self.sha256(ser_ss))
        parts.extend([
            len(sequences).to_bytes(4, "little"),
            self.sha256(ser_seqs),
            len(outputs).to_bytes(4, "little"),
            self.sha256(ser_outs),
            int(input_index).to_bytes(4, "little"),
        ])
        return self.sha256(b"".join(parts))

    def verify_ctv_hash(
        self,
        expected_hash: bytes,
        outputs: Sequence[tuple[int, bytes]],
        *,
        version: int = 2,
        locktime: int = 0,
        sequences: Sequence[int] = (COVENANT_SEQ,),
        input_index: int = 0,
        script_sigs: Sequence[bytes] | None = None,
    ) -> bool:
        """Verify an expected 32-byte BIP-119 CTV commitment against transaction outputs."""
        if len(expected_hash) != 32:
            return False
        computed = self.ctv_template_hash(
            outputs,
            version=version,
            locktime=locktime,
            sequences=sequences,
            input_index=input_index,
            script_sigs=script_sigs,
        )
        return computed == expected_hash

    # --- Qwencoin Graph Slashable-Bond Covenant Verification ---
    def derive_bond_covenant(
        self,
        spec: BondCovenantSpec,
        *,
        hrp: str = "bc",
    ) -> BondCovenantDerivation:
        """Derive Qwencoin Graph Stage-1 & Stage-2 Taproot slashable-bond covenants in weights."""
        burn_spk = burn_op_return_script()

        # Stage 2: CSV delay withdraw OR equivocation burn OR lie burn
        stage2_t_burn = self.ctv_template_hash([(spec.amount - 2 * spec.fee, burn_spk)])
        withdraw_sc = b"".join([
            encode_script_int(spec.delay), b"\xb2", b"\x75", push_data(spec.own), b"\xac",
        ])
        stage2_equiv = equiv_tapscript(spec.pid, stage2_t_burn)
        stage2_lie = lie_tapscript(spec.pid, stage2_t_burn)
        stage2_scripts = (withdraw_sc, stage2_equiv, stage2_lie)
        stage2_bundle = self.build_taproot_output(NUMS_POINT, stage2_scripts, hrp=hrp)

        # Stage 1: Owner-signed CTV unbond -> Stage 2 OR equivocation burn OR lie burn
        stage2_spk = stage2_bundle.tweak_result.script_pubkey
        stage1_t_burn = self.ctv_template_hash([(spec.amount - spec.fee, burn_spk)])
        stage1_t_unbond = self.ctv_template_hash([(spec.amount - spec.fee, stage2_spk)])
        unbond_sc = b"".join([
            push_data(spec.own), b"\xad", push_data(stage1_t_unbond), b"\xb3",
        ])
        stage1_equiv = equiv_tapscript(spec.pid, stage1_t_burn)
        stage1_lie = lie_tapscript(spec.pid, stage1_t_burn)
        stage1_scripts = (unbond_sc, stage1_equiv, stage1_lie)
        stage1_bundle = self.build_taproot_output(NUMS_POINT, stage1_scripts, hrp=hrp)

        return BondCovenantDerivation(
            spec=spec,
            stage1_t_burn=stage1_t_burn,
            stage1_t_unbond=stage1_t_unbond,
            stage2_t_burn=stage2_t_burn,
            stage1_bundle=stage1_bundle,
            stage2_bundle=stage2_bundle,
            stage1_scripts=stage1_scripts,
            stage2_scripts=stage2_scripts,
        )

    def verify_bond_covenant(
        self,
        spec: BondCovenantSpec,
        stage1_spk: bytes,
        stage2_spk: bytes | None = None,
        *,
        hrp: str = "bc",
    ) -> dict[str, Any]:
        """Audit Stage-1 (and optional Stage-2) bond covenant scriptPubKeys and control blocks."""
        deriv = self.derive_bond_covenant(spec, hrp=hrp)
        s1_match = deriv.stage1_spk == stage1_spk
        s2_match = True if stage2_spk is None else (deriv.stage2_spk == stage2_spk)

        s1_ctrl_ok = all(
            self.verify_taproot_control_block(
                deriv.stage1_bundle.tweak_result.output_pubkey, sc, cb
            )
            for sc, cb in zip(deriv.stage1_scripts, deriv.stage1_bundle.control_blocks)
        )
        s2_ctrl_ok = all(
            self.verify_taproot_control_block(
                deriv.stage2_bundle.tweak_result.output_pubkey, sc, cb
            )
            for sc, cb in zip(deriv.stage2_scripts, deriv.stage2_bundle.control_blocks)
        )

        # Cross-check generated Bech32m addresses through baked weights when present.
        bech32_weight_ok = True
        if self.weights.has_aichat_fyi_tables():
            r1 = self.weights.verify_bech32_weights(deriv.stage1_address)
            r2 = self.weights.verify_bech32_weights(deriv.stage2_address)
            bech32_weight_ok = bool(
                r1.get("valid")
                and r2.get("valid")
                and r1.get("program_hex") == deriv.stage1_bundle.tweak_result.output_pubkey.hex()
                and r2.get("program_hex") == deriv.stage2_bundle.tweak_result.output_pubkey.hex()
            )

        return {
            "valid": bool(s1_match and s2_match and s1_ctrl_ok and s2_ctrl_ok and bech32_weight_ok),
            "stage1_spk_match": s1_match,
            "stage2_spk_match": s2_match,
            "stage1_control_blocks_valid": s1_ctrl_ok,
            "stage2_control_blocks_valid": s2_ctrl_ok,
            "bech32_weight_tables_valid": bech32_weight_ok,
            "stage1_address": deriv.stage1_address,
            "stage2_address": deriv.stage2_address,
            "stage1_t_burn": deriv.stage1_t_burn.hex(),
            "stage1_t_unbond": deriv.stage1_t_unbond.hex(),
            "stage2_t_burn": deriv.stage2_t_burn.hex(),
        }

    # --- Qwencoin Graph Signed Messages & Slash Fraud Proofs ---
    def id_sign_bytes(self, spec: BondCovenantSpec, name: str, nonce: bytes) -> bytes:
        if len(nonce) != 8:
            raise ValueError("nonce must be 8 bytes")
        return TAG_ID + spec.to_sign_bytes() + nonce + self.sha256(name.encode("utf-8"))

    def sign_id_registration(
        self,
        seckey: bytes,
        spec: BondCovenantSpec,
        name: str,
        nonce: bytes,
        *,
        aux: bytes | None = None,
    ) -> dict[str, Any]:
        sig = self.sign_schnorr(seckey, self.id_sign_bytes(spec, name, nonce), aux=aux)
        return {
            "p": QWG_PROTOCOL,
            "op": "id",
            "id": spec.pid.hex(),
            "own": spec.own.hex(),
            "name": name,
            "bond": spec.amount,
            "delay": spec.delay,
            "fee": spec.fee,
            "n": nonce.hex(),
            "sig": sig.hex(),
        }

    def verify_id_registration(self, msg: dict[str, Any]) -> bool:
        try:
            if msg.get("p") != QWG_PROTOCOL or msg.get("op") != "id":
                return False
            if type(msg.get("name")) is not str:
                return False
            spec = BondCovenantSpec(
                pid=bytes.fromhex(msg["id"]),
                own=bytes.fromhex(msg["own"]),
                amount=int(msg["bond"]),
                delay=int(msg["delay"]),
                fee=int(msg["fee"]),
            )
            payload = self.id_sign_bytes(spec, msg["name"], bytes.fromhex(msg["n"]))
            return self.verify_schnorr(spec.pid, bytes.fromhex(msg["sig"]), payload)
        except Exception:
            return False

    def head_sign_bytes(self, epoch: int, root: bytes) -> bytes:
        if len(root) != 32:
            raise ValueError("head root must be 32 bytes")
        return TAG_HEAD + int(epoch).to_bytes(8, "big") + root

    def verify_equivocation_slash(
        self,
        pid: bytes,
        epoch: int,
        root_a: bytes,
        sig_a: bytes,
        root_b: bytes,
        sig_b: bytes,
    ) -> bool:
        """Verify a Qwencoin Graph equivocation slash proof (two distinct roots in one epoch)."""
        if len(pid) != 32 or len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
            return False
        ok_a = self.verify_schnorr(pid, sig_a, self.head_sign_bytes(epoch, root_a))
        ok_b = self.verify_schnorr(pid, sig_b, self.head_sign_bytes(epoch, root_b))
        return ok_a and ok_b

    def attest_sign_bytes(self, x: bytes, y: bytes) -> bytes:
        if len(y) != 32 or len(x) > MAX_X:
            raise ValueError(f"attestation requires 32-byte y and len(x) <= {MAX_X}")
        return TAG_HASH + y + x

    def verify_lie_slash(self, pid: bytes, x: bytes, y: bytes, sig: bytes) -> bool:
        """Verify a Qwencoin Graph hash-lie slash proof (`SHA256(x) != y` signed by `pid`)."""
        if len(pid) != 32 or len(y) != 32 or len(x) > MAX_X:
            return False
        if self.sha256(x) == y:
            return False
        return self.verify_schnorr(pid, sig, self.attest_sign_bytes(x, y))

    def keypair_from_seed(self, seed: bytes) -> tuple[bytes, bytes]:
        """Derive deterministic Qwencoin identity keypair strictly through neural weights."""
        sec = self.sha256(b"qwg/key" + seed)
        if not (0 < int.from_bytes(sec, "big") < SECP256K1_N):
            sec = self.sha256(b"qwg/key/rehash" + sec)
        pub, _ = compute_xonly_pubkey(sec)
        return sec, pub


# ---------------------------------------------------------------------------
# Live Weight-Ablation Break Proof (`--ablate=round`)
# ---------------------------------------------------------------------------
def run_ablation_proof(
    shard_path: Path | str | None = None,
    *,
    ablate: str = "round",
) -> dict[str, Any]:
    """Prove that ablating neural SHA-256 weights causes valid BIP-340/341/119 checks to fail."""
    if not ablate:
        raise ValueError("ablate selector must be non-empty (e.g. 'round')")

    intact = WeightSchnorrTaprootVerifier.from_shard(shard_path, ablate="")
    ablated = WeightSchnorrTaprootVerifier.from_shard(shard_path, ablate=ablate)

    # 1. Official BIP-340 Vector #0 (32-byte msg) + Vector #18 (100-byte msg -> 228 B challenge)
    v0_pub = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
    v0_msg = bytes(32)
    v0_sig = bytes.fromhex(
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA8215"
        "25F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0"
    )
    v18_pub = bytes.fromhex("778CAA53B4393AC467774D09497A87224BF9FAB6F6E68B23086497324D6FD117")
    v18_msg = b"\x99" * 100
    v18_sig = bytes.fromhex(
        "403B12B0D8555A344175EA7EC746566303321E5DBFA8BE6F091635163ECA79A8"
        "585ED3E3170807E7C03B720FC54C7B23897FCBA0E9D0B4A06894CFD249F22367"
    )

    v0_intact_ok = intact.verify_schnorr(v0_pub, v0_sig, v0_msg)
    v0_ablated_ok = ablated.verify_schnorr(v0_pub, v0_sig, v0_msg)
    v18_intact_ok = intact.verify_schnorr(v18_pub, v18_sig, v18_msg)
    v18_ablated_ok = ablated.verify_schnorr(v18_pub, v18_sig, v18_msg)

    # 2. Tagged-hash divergence on BIP0340/challenge and TapTweak (<= 56 B direct frame)
    intact_chal = intact.tagged_hash("BIP0340/challenge", v0_sig[:32] + v0_pub + v0_msg)
    ablated_chal = ablated.tagged_hash("BIP0340/challenge", v0_sig[:32] + v0_pub + v0_msg)

    tap_ik = bytes.fromhex("d6889cb081036e0faefa3a35157ad71086b123b2b144b649798b494c300a961d")
    intact_tap = intact.taproot_tweak_pubkey(tap_ik)
    ablated_tap = ablated.taproot_tweak_pubkey(tap_ik)

    # 3. BIP-119 CTV commitment divergence
    ctv_outputs = [(249_000, burn_op_return_script())]
    intact_ctv = intact.ctv_template_hash(ctv_outputs)
    ablated_ctv = ablated.ctv_template_hash(ctv_outputs)

    proof_passed = bool(
        v0_intact_ok
        and (not v0_ablated_ok)
        and v18_intact_ok
        and (not v18_ablated_ok)
        and (intact_chal != ablated_chal)
        and (intact_tap.output_pubkey != ablated_tap.output_pubkey)
        and (intact_ctv != ablated_ctv)
    )

    return {
        "ablate": ablate,
        "bip340_v0_intact_verified": v0_intact_ok,
        "bip340_v0_ablated_verified": v0_ablated_ok,
        "bip340_v18_100b_intact_verified": v18_intact_ok,
        "bip340_v18_100b_ablated_verified": v18_ablated_ok,
        "challenge_hash_diverged": intact_chal != ablated_chal,
        "intact_challenge_hex": intact_chal.hex(),
        "ablated_challenge_hex": ablated_chal.hex(),
        "taptweak_output_diverged": intact_tap.output_pubkey != ablated_tap.output_pubkey,
        "intact_taptweak_pubkey_hex": intact_tap.output_pubkey.hex(),
        "ablated_taptweak_pubkey_hex": ablated_tap.output_pubkey.hex(),
        "ctv_hash_diverged": intact_ctv != ablated_ctv,
        "intact_stats": intact.engine.stats(),
        "ablated_stats": ablated.engine.stats(),
        "proof_passed": proof_passed,
    }


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="weight_schnorr_taproot",
        description="Weight-Resident BIP-340 Schnorr + BIP-341 Taproot + BIP-119 CTV Verifier (ZERO hashlib)",
    )
    parser.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    parser.add_argument(
        "--ablate",
        default="",
        help="Ablation selector (e.g. 'round', 'schedule', 'feed', 'pad', 'all')",
    )
    sub = parser.add_subparsers(dest="command", required=False)

    p_audit = sub.add_parser("audit", help="Run weight-resident BIP-340 / BIP-341 / CTV audit")
    p_audit.add_argument("--shard", default=None)
    p_audit.add_argument("--ablate", default="")

    p_ab = sub.add_parser("ablate-proof", help="Prove ablating sha256 weights breaks verification")
    p_ab.add_argument("--shard", default=None)
    p_ab.add_argument("--ablate", default="round")

    p_sign = sub.add_parser("sign", help="Sign hex message with 32-byte hex seckey in weights")
    p_sign.add_argument("--seckey", required=True, help="32-byte secret key hex")
    p_sign.add_argument("--msg", required=True, help="Message bytes hex (arbitrary length)")
    p_sign.add_argument("--aux", default="", help="Optional 32-byte aux_rand hex (default zeros)")
    p_sign.add_argument("--shard", default=None)
    p_sign.add_argument("--ablate", default="")

    p_ver = sub.add_parser("verify", help="Verify BIP-340 signature strictly in weights")
    p_ver.add_argument("--pubkey", required=True, help="32-byte x-only pubkey hex")
    p_ver.add_argument("--sig", required=True, help="64-byte Schnorr signature hex")
    p_ver.add_argument("--msg", required=True, help="Message bytes hex (arbitrary length)")
    p_ver.add_argument("--shard", default=None)
    p_ver.add_argument("--ablate", default="")

    p_tap = sub.add_parser("taproot", help="Compute BIP-341 Taproot tweak & Bech32m address in weights")
    p_tap.add_argument("--internal-pubkey", required=True, help="32-byte x-only internal pubkey hex")
    p_tap.add_argument("--script", action="append", default=[], help="Optional TapLeaf script hex (repeatable)")
    p_tap.add_argument("--hrp", default="bc", help="Bech32m HRP (default: bc)")
    p_tap.add_argument("--shard", default=None)
    p_tap.add_argument("--ablate", default="")

    p_bond = sub.add_parser("bond", help="Derive & verify Qwencoin Graph slashable-bond covenant")
    p_bond.add_argument("--seed", default="ergo-auditor", help="Deterministic identity seed string")
    p_bond.add_argument("--amount", type=int, default=250_000, help="Bond amount in sats (>=100000)")
    p_bond.add_argument("--delay", type=int, default=DEFAULT_DELAY, help="Unbond CSV delay in blocks")
    p_bond.add_argument("--shard", default=None)
    p_bond.add_argument("--ablate", default="")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_cli()
    args = parser.parse_args(argv)
    cmd = args.command or "audit"

    if cmd == "ablate-proof" or (cmd == "audit" and args.ablate):
        sel = args.ablate or "round"
        report = run_ablation_proof(args.shard, ablate=sel)
        print(json.dumps(report, indent=2))
        return 0 if report["proof_passed"] else 1

    verifier = WeightSchnorrTaprootVerifier.from_shard(args.shard, ablate=args.ablate)

    if cmd == "audit":
        v0_sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
        v0_pub = bytes.fromhex("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
        v0_sig = verifier.sign_schnorr(v0_sec, bytes(32), aux=bytes(32))
        v0_ok = verifier.verify_schnorr(v0_pub, v0_sig, bytes(32))

        tap_ik = bytes.fromhex("187791b6f712a8ea41c8ecdd0ee77fab3e85263b37e1ec18a3651926b3a6cf27")
        tap_sc = bytes.fromhex("20d85a959b0290bf19bb89ed43c916be835475d013da4b362117393e25a48229b8ac")
        bundle = verifier.build_taproot_output(tap_ik, [tap_sc])
        tap_ok = (
            bundle.tweak_result.output_pubkey.hex()
            == "147c9c57132f6e7ecddba9800bb0c4449251c92a1e60371ee77557b6620f3ea3"
            and verifier.verify_taproot_control_block(
                bundle.tweak_result.output_pubkey, tap_sc, bundle.control_blocks[0]
            )
        )

        _, pid = verifier.keypair_from_seed(b"alice")
        _, own = verifier.keypair_from_seed(b"alice/own")
        spec = BondCovenantSpec(pid=pid, own=own, amount=250_000, delay=144)
        deriv = verifier.derive_bond_covenant(spec)
        bond_res = verifier.verify_bond_covenant(spec, deriv.stage1_spk, deriv.stage2_spk)

        out = {
            "bip340_v0_verified": v0_ok,
            "bip341_entry1_verified": tap_ok,
            "bip341_entry1_address": bundle.tweak_result.address,
            "bond_covenant_verified": bond_res["valid"],
            "bond_stage1_address": deriv.stage1_address,
            "bond_stage2_address": deriv.stage2_address,
            "weight_hash_stats": verifier.engine.stats(),
        }
        print(json.dumps(out, indent=2))
        return 0 if (v0_ok and tap_ok and bond_res["valid"]) else 1

    if cmd == "sign":
        sec = bytes.fromhex(args.seckey)
        msg = bytes.fromhex(args.msg)
        aux = bytes.fromhex(args.aux) if args.aux else bytes(32)
        pub, _ = compute_xonly_pubkey(sec)
        sig = verifier.sign_schnorr(sec, msg, aux=aux)
        print(json.dumps({
            "pubkey_hex": pub.hex(),
            "signature_hex": sig.hex(),
            "msg_bytes": len(msg),
            "weight_hash_stats": verifier.engine.stats(),
        }, indent=2))
        return 0

    if cmd == "verify":
        pub = bytes.fromhex(args.pubkey)
        sig = bytes.fromhex(args.sig)
        msg = bytes.fromhex(args.msg)
        ok = verifier.verify_schnorr(pub, sig, msg)
        print(json.dumps({
            "valid": ok,
            "ablate": verifier.engine.ablate or "none",
            "msg_bytes": len(msg),
            "weight_hash_stats": verifier.engine.stats(),
        }, indent=2))
        return 0 if ok else 1

    if cmd == "taproot":
        ik = bytes.fromhex(args.internal_pubkey)
        scripts = [bytes.fromhex(s) for s in args.script]
        bundle = verifier.build_taproot_output(ik, scripts, hrp=args.hrp)
        tr = bundle.tweak_result
        print(json.dumps({
            "internal_pubkey": tr.internal_pubkey.hex(),
            "merkle_root": tr.merkle_root.hex(),
            "tweak": tr.tweak.hex(),
            "output_pubkey": tr.output_pubkey.hex(),
            "output_parity": tr.output_parity,
            "script_pubkey": tr.script_pubkey.hex(),
            "address": tr.address,
            "leaf_hashes": [h.hex() for h in bundle.leaf_hashes],
            "control_blocks": [c.hex() for c in bundle.control_blocks],
            "weight_hash_stats": verifier.engine.stats(),
        }, indent=2))
        return 0

    if cmd == "bond":
        seed_b = args.seed.encode("utf-8")
        sec, pid = verifier.keypair_from_seed(seed_b)
        _, own = verifier.keypair_from_seed(seed_b + b"/own")
        spec = BondCovenantSpec(pid=pid, own=own, amount=args.amount, delay=args.delay)
        deriv = verifier.derive_bond_covenant(spec)
        audit = verifier.verify_bond_covenant(spec, deriv.stage1_spk, deriv.stage2_spk)
        reg = verifier.sign_id_registration(sec, spec, args.seed, b"\x01" * 8)
        reg_ok = verifier.verify_id_registration(reg)
        print(json.dumps({
            "seed": args.seed,
            "pid_hex": pid.hex(),
            "own_hex": own.hex(),
            "covenant_audit": audit,
            "id_registration_verified": reg_ok,
            "weight_hash_stats": verifier.engine.stats(),
        }, indent=2))
        return 0 if (audit["valid"] and reg_ok) else 1

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
