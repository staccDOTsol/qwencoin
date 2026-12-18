#!/usr/bin/env python3
"""Portable Qwencoin Graph Social SDK & Multi-Model Agent Harness.

Pure Python standard library (zero external dependencies). Implements a typed
client for Qwencoin's on-chain social Graph (`qwg` protocol over `ord`
inscriptions + Taproot covenants + `OP_RETURN` slash burns) supporting:

1. Dual Transports:
   - `LiveRPCTransport`: real `qwencoin-cli` + `ord` HTTP/wallet RPC.
   - `MockChainTransport`: deterministic offline in-memory multi-mind chain for
     CI, simulation, and testing.
2. Exact Qwencoin `qwg` Wire Protocol & Cryptography (pure stdlib):
   - secp256k1 + BIP-340 Schnorr signing/verification (including arbitrary-length
     `OP_CHECKSIGFROMSTACK` messages), BIP-341 Taproot bond covenants with
     BIP-119 `OP_CHECKTEMPLATEVERIFY`, BIP-350 Bech32m (`bc1p...`) encoding,
     and `OP_RETURN` burn/data script codecs.
3. Deterministic Graph Feed Indexer & Nested Thread Tree Builder.
4. Vouch-Weighted Trust / Reputation PageRank (bond-prior, Sybil-aware,
   slash-zeroed, plus exact max-flow vouch trust).
5. Anti-Spam Cooldown Guard (wall-clock & block-height cooldowns, sliding
   window rate caps, Qwencoin `repeats()` near-duplicate suppression, and
   spending budget limits).
6. Unified Multi-Model Tool-Dispatch Adapter & `MultiMindHarness` compatible
   with BOTH:
   - Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` ->
     `CodeExecutor<ctrl0>...<ctrl100>`
   - Inkling / Qwen XML & JSON `<tool_call>...</tool_call>` ->
     `<tool_response>...</tool_response>`
"""

from __future__ import annotations

import abc
from collections import deque
from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import subprocess
import sys
import tempfile
import time
from typing import Any, Callable, Iterable, Sequence
import urllib.error
import urllib.request


# =============================================================================
# 1. Protocol Constants & Guardrails (matched to qwencoin graph/ & rails/)
# =============================================================================

PROTOCOL = "qwg"

TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"
TAG_TIP = b"qwg/tip"
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"

MIN_BOND = 100_000          # sats (minimum identity bond or vouch)
MIN_TIP = 10_000            # sats (minimum tip)
DEFAULT_DELAY = 144         # blocks stake stays slashable after unbond starts
MIN_DELAY = 6               # minimum valid unbond CSV delay
MAX_DELAY = 0xFFFF          # maximum valid unbond CSV delay
COVENANT_FEE = 1_000        # fixed sats fee for covenant transactions
TIP_KEEP = 330              # dust sats kept under tip inscription note
MAX_ATT = 4                 # maximum inscription attachments per post
MAX_X = 80                  # max bytes for hash attestation witness item
EPOCH_BLOCKS = 12           # blocks per consensus head epoch
FEE_RATE = "2"              # default sat/vB for ord wallet inscriptions
MAX_OUT = 2_400             # maximum JSON characters per tool response
MAX_POST_BYTES = 24_000     # maximum inscription payload size

# BIP-341 NUMS point H (unspendable internal key for script-only Taproot bonds)
NUMS_POINT = bytes.fromhex(
    "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
)
COVENANT_SEQ = 0xFFFFFFFD

# CLI/ord safety deny-lists and spend-command classifiers (from rails/tools.py)
CLI_DENY = frozenset({
    "stop", "dumpprivkey", "dumpwallet", "backupwallet", "encryptwallet",
    "walletpassphrase", "walletpassphrasechange", "walletlock", "importprivkey",
    "importwallet", "importdescriptors", "importmulti", "sethdseed",
    "unloadwallet", "loadwallet", "createwallet", "restorewallet",
    "migratewallet", "invalidateblock", "reconsiderblock", "preciousblock",
    "pruneblockchain", "setban", "clearbanned", "disconnectnode",
    "setnetworkactive", "dumptxoutset", "loadtxoutset", "logging",
    "setmocktime", "mockscheduler", "generate", "generatetoaddress",
    "generatetodescriptor", "generateblock",
})
CLI_SPEND = frozenset({
    "sendtoaddress", "sendmany", "send", "sendall", "sendrawtransaction",
    "bumpfee", "psbtbumpfee", "submitpackage", "walletprocesspsbt",
    "signrawtransactionwithwallet", "fundrawtransaction",
    "walletcreatefundedpsbt",
})
ORD_DENY = frozenset({
    "server", "env", "index", "preview", "settings", "teleburn", "balances",
})
ORD_WALLET_DENY = frozenset({"dump", "restore", "create"})
ORD_WALLET_SPEND = frozenset({
    "send", "inscribe", "burn", "mint", "batch", "split", "sign", "offer",
    "resume", "sweep", "runics",
})


# =============================================================================
# 2. Exceptions & Action Enums
# =============================================================================

class GraphSDKError(Exception):
    """Base error for Qwencoin Graph SDK operations."""


class RefusedError(GraphSDKError):
    """Raised when a Graph action or tool call is refused by rules or policy."""


class SpamGuardError(RefusedError):
    """Raised when an action violates anti-spam or duplicate-suppression rules."""

    def __init__(
        self,
        message: str,
        *,
        reason: str = "spam_guard",
        retry_after_sec: float = 0.0,
        retry_after_blocks: int = 0,
    ) -> None:
        super().__init__(message)
        self.reason = reason
        self.retry_after_sec = retry_after_sec
        self.retry_after_blocks = retry_after_blocks


class CooldownViolation(SpamGuardError):
    """Raised when an action is attempted before its cooldown window elapses."""


class TransportError(GraphSDKError):
    """Raised when the underlying RPC/ord or mock transport fails."""


class ActionType(str, Enum):
    """Canonical high-level Graph social action types."""

    BOND = "bond"
    POST = "post"
    REPLY = "reply"
    VOUCH = "vouch"
    UNVOUCH = "unvouch"
    TIP = "tip"
    FEED = "feed"
    PROFILE = "profile"
    AUDIT = "audit"
    LEAVE = "leave"
    THREADS = "threads"
    REPUTATION = "reputation"
    HEAD = "head"
    ATTEST = "attest"


# =============================================================================
# 3. Pure-Stdlib Cryptography: secp256k1, BIP-340, BIP-341, BIP-350, OP_RETURN
# =============================================================================

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)

_JacPoint = tuple[int, int, int] | None
_AffPoint = tuple[int, int] | None


def sha256(data: bytes) -> bytes:
    """Standard SHA-256 digest (32 bytes)."""
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    """BIP-340 / BIP-341 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_digest = sha256(tag.encode("utf-8"))
    return sha256(tag_digest + tag_digest + data)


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
    """Compute 32-byte BIP-340 x-only pubkey and whether negation was needed."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    d = int.from_bytes(seckey, "big")
    if d == 0 or d >= _SECP256K1_N:
        raise ValueError("seckey out of valid secp256k1 range")
    pt = _point_mul(d)
    assert pt is not None
    return pt[0].to_bytes(32, "big"), bool(pt[1] & 1)


def tweak_add_pubkey(xonly_pub: bytes, tweak: bytes) -> tuple[bytes, bool]:
    """BIP-341 taproot public key tweak: Q = lift_x(P) + t*G."""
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


def sign_schnorr(seckey: bytes, msg: bytes, aux: bytes | None = None) -> bytes:
    """Create a 64-byte BIP-340 Schnorr signature over an arbitrary-length msg.

    Matches Qwencoin's `graph/covenant.py:sign` (which uses BIP-340 over
    arbitrary-length messages as verified by `OP_CHECKSIGFROMSTACK`).
    """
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
    t_int = d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_bytes), "big")
    t = t_int.to_bytes(32, "big")
    rand_hash = tagged_hash("BIP0340/nonce", t + px + msg)
    k0 = int.from_bytes(rand_hash, "big") % _SECP256K1_N
    if k0 == 0:
        raise ValueError("zero nonce derived")
    r_pt = _point_mul(k0)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return rx + s.to_bytes(32, "big")


def verify_schnorr(pub: bytes, sig: bytes, msg: bytes) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature over an arbitrary-length msg."""
    if len(pub) != 32 or len(sig) != 64:
        return False
    pt = _lift_x(pub)
    if pt is None:
        return False
    r = int.from_bytes(sig[:32], "big")
    s = int.from_bytes(sig[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig[:32] + pub + msg), "big") % _SECP256K1_N
    neg_e = (_SECP256K1_N - e) % _SECP256K1_N
    r_pt = _point_add(_point_mul(s), _point_mul(neg_e, pt))
    if r_pt is None or (r_pt[1] & 1) != 0:
        return False
    return r_pt[0] == r


def keypair_from_seed(seed: bytes | None = None) -> tuple[bytes, bytes]:
    """Derive deterministic Qwencoin identity keypair: SHA256(b'qwg/key' + seed)."""
    if seed is None:
        while True:
            sec = secrets.token_bytes(32)
            v = int.from_bytes(sec, "big")
            if 0 < v < _SECP256K1_N:
                break
    else:
        sec = sha256(b"qwg/key" + seed)
        if not (0 < int.from_bytes(sec, "big") < _SECP256K1_N):
            sec = sha256(b"qwg/key/rehash" + sec)
    pub, _ = compute_xonly_pubkey(sec)
    return sec, pub


@dataclass(frozen=True)
class IdentityKeys:
    """Pair of Qwencoin Graph identity keys (`pid` for signing, `own` for custody)."""

    name: str
    sec: bytes
    pid: bytes
    own_sec: bytes
    own: bytes

    @classmethod
    def from_seed(cls, name: str, secret: bytes = b"") -> "IdentityKeys":
        """Match `graph/agent.py` deterministic key derivation from secret + name."""
        seed = secret + name.encode("utf-8")
        sec, pid = keypair_from_seed(seed)
        own_sec, own = keypair_from_seed(seed + b"/own")
        effective_name = name or f"qwen-{pid.hex()[:8]}"
        return cls(name=effective_name, sec=sec, pid=pid, own_sec=own_sec, own=own)

    @classmethod
    def generate(cls, name: str = "") -> "IdentityKeys":
        secret = secrets.token_bytes(32)
        sec, pid = keypair_from_seed(secret)
        own_sec, own = keypair_from_seed(secret + b"/own")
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

    @property
    def tip_address(self) -> str:
        return tip_address(self.own)


# --- Bech32m (BIP-350) for SegWit v1 / Taproot `bc1p...` addresses ---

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
    """Decode a Bech32m Taproot address back to (hrp, 32-byte output_pubkey)."""
    if addr != addr.lower() and addr != addr.upper():
        raise ValueError("mixed-case bech32m address")
    low = addr.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low):
        raise ValueError("malformed bech32m address")
    hrp = low[:pos]
    try:
        data = [_BECH32_CHARSET.index(c) for c in low[pos + 1:]]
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


# --- Bitcoin Script, OP_RETURN, BIP-119 CTV & Taproot Bond Covenants ---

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
    """Encode an `OP_RETURN <payload>` scriptPubKey."""
    return b"\x6a" + _push_data(payload)


def decode_op_return(script: bytes) -> bytes:
    """Decode an `OP_RETURN <payload>` scriptPubKey back to raw payload bytes."""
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


def tip_spk(own: bytes) -> bytes:
    """Taproot key-path scriptPubKey for tips: `OP_1 <32-byte own key>`."""
    if len(own) != 32:
        raise ValueError("own x-only key must be 32 bytes")
    return b"\x51\x20" + own


def tip_address(own: bytes, hrp: str = "bc") -> str:
    """Bech32m Taproot address where tips for `own` are paid."""
    return encode_p2tr_address(own, hrp=hrp)


def _ctv_template_hash(outputs: Sequence[tuple[int, bytes]]) -> bytes:
    """BIP-119 `OP_CHECKTEMPLATEVERIFY` hash matching `covenant.py:template`."""
    ser_outs = b"".join(
        val.to_bytes(8, "little", signed=True) + _compact_size(len(spk)) + spk
        for val, spk in outputs
    )
    buf = (
        (2).to_bytes(4, "little", signed=True)             # nVersion = 2
        + (0).to_bytes(4, "little")                        # nLockTime = 0
        + (1).to_bytes(4, "little")                        # len(vin) = 1
        + sha256(COVENANT_SEQ.to_bytes(4, "little"))       # sha256(sequences)
        + len(outputs).to_bytes(4, "little")               # len(vout)
        + sha256(ser_outs)                                 # sha256(outputs)
        + (0).to_bytes(4, "little")                        # nIn = 0
    )
    return sha256(buf)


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


def _taproot_merkle_root(scripts: Sequence[bytes]) -> bytes:
    """Balanced BIP-341 TapTree Merkle root matching `taproot_tree_helper`."""
    if not scripts:
        return b""
    if len(scripts) == 1:
        code = scripts[0]
        return tagged_hash("TapLeaf", b"\xc0" + _compact_size(len(code)) + code)
    split = len(scripts) // 2
    left_h = _taproot_merkle_root(scripts[:split])
    right_h = _taproot_merkle_root(scripts[split:])
    if right_h < left_h:
        left_h, right_h = right_h, left_h
    return tagged_hash("TapBranch", left_h + right_h)


def _taproot_output_pubkey(internal_key: bytes, scripts: Sequence[bytes]) -> bytes:
    root = _taproot_merkle_root(scripts)
    tweak = tagged_hash("TapTweak", internal_key + root)
    out_key, _ = tweak_add_pubkey(internal_key, tweak)
    return out_key


@dataclass(frozen=True)
class BondSpec:
    """Exact Qwencoin Taproot slashable covenant specification (stage 1 & 2)."""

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

    def to_wire_fields(self) -> dict[str, int]:
        return {"bond": self.amount, "delay": self.delay, "fee": self.fee}

    def to_sign_bytes(self) -> bytes:
        return (
            self.pid
            + self.own
            + self.amount.to_bytes(8, "big")
            + self.delay.to_bytes(4, "big")
            + self.fee.to_bytes(4, "big")
        )

    def _stage2_output_key(self) -> bytes:
        t_burn = _ctv_template_hash([(self.amount - 2 * self.fee, burn_op_return_script())])
        withdraw = b"".join([
            _encode_script_int(self.delay), b"\xb2", b"\x75", _push_data(self.own), b"\xac",
        ])
        return _taproot_output_pubkey(
            NUMS_POINT,
            [withdraw, _equiv_tapscript(self.pid, t_burn), _lie_tapscript(self.pid, t_burn)],
        )

    def _stage1_output_key(self) -> bytes:
        stage2_spk = b"\x51\x20" + self._stage2_output_key()
        t_burn = _ctv_template_hash([(self.amount - self.fee, burn_op_return_script())])
        t_unbond = _ctv_template_hash([(self.amount - self.fee, stage2_spk)])
        unbond = b"".join([
            _push_data(self.own), b"\xad", _push_data(t_unbond), b"\xb3",
        ])
        return _taproot_output_pubkey(
            NUMS_POINT,
            [unbond, _equiv_tapscript(self.pid, t_burn), _lie_tapscript(self.pid, t_burn)],
        )

    def output_pubkey(self, stage: int = 1) -> bytes:
        if stage == 1:
            return self._stage1_output_key()
        if stage == 2:
            return self._stage2_output_key()
        raise ValueError(f"invalid bond stage: {stage}")

    def spk(self, stage: int = 1) -> bytes:
        return b"\x51\x20" + self.output_pubkey(stage)

    def address(self, stage: int = 1, hrp: str = "bc") -> str:
        return encode_p2tr_address(self.output_pubkey(stage), hrp=hrp)

    def value(self, stage: int = 1) -> int:
        if stage == 1:
            return self.amount
        if stage == 2:
            return self.amount - self.fee
        raise ValueError(f"invalid bond stage: {stage}")

    def stage_of(self, spk_hex: str) -> int | None:
        low = spk_hex.lower()
        if self.spk(1).hex() == low:
            return 1
        if self.spk(2).hex() == low:
            return 2
        return None


# =============================================================================
# 4. Qwencoin `qwg` Wire Protocol, Text Normalization & Tool Schemas
# =============================================================================

def epoch_of(height: int) -> int:
    return height // EPOCH_BLOCKS


def validate_inscription_id(value: Any) -> bool:
    """Validate an `ord` inscription ID (`<64 lowercase hex>i<digits>`)."""
    return (
        type(value) is str
        and 66 <= len(value) <= 70
        and value[64] == "i"
        and value[65:].isdigit()
        and all(c in "0123456789abcdef" for c in value[:64])
    )


def identity_label(pid: bytes, name: str = "") -> str:
    """Sanitized human-readable identity label matching `rails/tools.py:label`."""
    own = "qwen-" + pid.hex()[:8]
    if not name or name == own:
        return own
    kept = re.sub(r"[^A-Za-z0-9_.-]", "", name)[:20]
    return f"{kept or 'id'}~{pid.hex()[:6]}"


def normalize_text(text: str) -> str:
    """Normalize text for repeat detection (matching `rails/tools.py:same`)."""
    return re.sub(r"[\W_]+", " ", text.lower()).strip()


def is_repeat_post(
    text: str,
    others: Iterable[str],
    *,
    level: float = 0.75,
    run: int = 10,
) -> bool:
    """Detect exact, high-Jaccard, sentence-level, or n-gram repeats (`rails/tools.py:repeats`)."""
    other_list = list(others)
    if not other_list:
        return False

    def words(t: str) -> set[str]:
        return set(normalize_text(t).split())

    def sentences(t: str) -> list[set[str]]:
        return [
            w for w in map(words, re.split(r"(?<=[.!?])\s+|\n+", t))
            if len(w) >= 5
        ]

    def near(a: set[str], b: set[str]) -> bool:
        return a == b or (len(a) >= 4 and len(a & b) / max(len(a | b), 1) >= level)

    a_words = words(text)
    if any(near(a_words, words(o)) for o in other_list):
        return True

    seq = normalize_text(text).split()
    if len(seq) >= run:
        seen_runs: set[tuple[str, ...]] = set()
        for o in other_list:
            w = normalize_text(o).split()
            for idx in range(len(w) - run + 1):
                seen_runs.add(tuple(w[idx : idx + run]))
        if any(tuple(seq[idx : idx + run]) in seen_runs for idx in range(len(seq) - run + 1)):
            return True

    mine = sentences(text)
    theirs = [x for o in other_list for x in sentences(o)]
    return bool(mine) and 2 * sum(1 for x in mine if any(near(x, y) for y in theirs)) >= len(mine)


def fit_json(obj: Any, max_out: int = MAX_OUT) -> str:
    """Compact one-line JSON bounded to `max_out` chars (matching `rails/tools.py:fit`)."""
    dump = lambda x: json.dumps(x, separators=(",", ":"), ensure_ascii=False)
    s = dump(obj)
    if len(s) <= max_out:
        return s
    if isinstance(obj, list):
        k = len(obj)
        while k > 0 and len(dump({"first": obj[:k], "of": len(obj)})) > max_out:
            k = k * 3 // 4 if k > 8 else k - 1
        if k:
            return dump({"first": obj[:k], "of": len(obj)})
    return dump({"cut": s[: max(0, max_out - 80)], "characters_in_all": len(s)})


# --- Exact qwg signed payload builders & parser ---

def bond_from_message(m: dict[str, Any]) -> BondSpec:
    pid_hex = m["id"] if m["op"] == "id" else m["to"]
    pid = bytes.fromhex(pid_hex)
    own = bytes.fromhex(m["own"])
    amount, delay, fee = m["bond"], m["delay"], m["fee"]
    if not all(type(v) is int for v in (amount, delay, fee)):
        raise ValueError("malformed bond integers")
    return BondSpec(pid=pid, own=own, amount=amount, delay=delay, fee=fee)


def id_sign_bytes(bond: BondSpec, name: str, nonce: bytes) -> bytes:
    if len(nonce) != 8:
        raise ValueError("nonce must be 8 bytes")
    return TAG_ID + bond.to_sign_bytes() + nonce + sha256(name.encode("utf-8"))


def vouch_sign_bytes(frm: bytes, bond: BondSpec, nonce: bytes) -> bytes:
    if len(frm) != 32 or len(nonce) != 8:
        raise ValueError("invalid vouch signer or nonce length")
    return TAG_VOUCH + frm + bond.to_sign_bytes() + nonce


def head_sign_bytes(epoch: int, root: bytes) -> bytes:
    if len(root) != 32:
        raise ValueError("head root must be 32 bytes")
    return TAG_HEAD + epoch.to_bytes(8, "big") + root


def attest_sign_bytes(x: bytes, y: bytes) -> bytes:
    if len(y) != 32 or len(x) > MAX_X:
        raise ValueError(f"attestation requires 32-byte y and len(x) <= {MAX_X}")
    return TAG_HASH + y + x


def post_sign_bytes(
    pid: bytes,
    seq: int,
    text: str,
    re_id: str | None = None,
    att: Sequence[str] = (),
) -> bytes:
    if len(pid) != 32:
        raise ValueError("pid must be 32 bytes")
    if re_id is None and not att:
        return TAG_POST + pid + seq.to_bytes(8, "big") + sha256(text.encode("utf-8"))
    if (re_id is not None and not validate_inscription_id(re_id)) or len(att) > MAX_ATT:
        raise ValueError("invalid post reply target or attachment count")
    if not all(validate_inscription_id(a) for a in att):
        raise ValueError("invalid attachment inscription id")
    return (
        TAG_POST2
        + pid
        + seq.to_bytes(8, "big")
        + sha256(text.encode("utf-8"))
        + sha256((re_id or "").encode("utf-8"))
        + sha256(",".join(att).encode("utf-8"))
    )


def tip_sign_bytes(
    pid: bytes,
    to: bytes,
    sats: int,
    nonce: bytes,
    re_id: str | None = None,
) -> bytes:
    if len(pid) != 32 or len(to) != 32 or len(nonce) != 8:
        raise ValueError("invalid tip keys or nonce")
    if re_id is not None and not validate_inscription_id(re_id):
        raise ValueError("invalid tip reply target inscription id")
    return TAG_TIP + pid + to + sats.to_bytes(8, "big") + nonce + sha256((re_id or "").encode("utf-8"))


def build_id_msg(sec: bytes, bond: BondSpec, name: str, nonce: bytes) -> dict[str, Any]:
    sig = sign_schnorr(sec, id_sign_bytes(bond, name, nonce))
    return {
        "p": PROTOCOL,
        "op": "id",
        "id": bond.pid.hex(),
        "own": bond.own.hex(),
        "name": name,
        **bond.to_wire_fields(),
        "n": nonce.hex(),
        "sig": sig.hex(),
    }


def build_vouch_msg(frm_sec: bytes, frm: bytes, bond: BondSpec, nonce: bytes) -> dict[str, Any]:
    sig = sign_schnorr(frm_sec, vouch_sign_bytes(frm, bond, nonce))
    return {
        "p": PROTOCOL,
        "op": "vouch",
        "from": frm.hex(),
        "to": bond.pid.hex(),
        "own": bond.own.hex(),
        **bond.to_wire_fields(),
        "n": nonce.hex(),
        "sig": sig.hex(),
    }


def build_head_msg(sec: bytes, pid: bytes, epoch: int, root: bytes) -> dict[str, Any]:
    sig = sign_schnorr(sec, head_sign_bytes(epoch, root))
    return {
        "p": PROTOCOL,
        "op": "head",
        "id": pid.hex(),
        "epoch": epoch,
        "root": root.hex(),
        "sig": sig.hex(),
    }


def build_attest_msg(sec: bytes, pid: bytes, x: bytes, y: bytes) -> dict[str, Any]:
    sig = sign_schnorr(sec, attest_sign_bytes(x, y))
    return {
        "p": PROTOCOL,
        "op": "attest",
        "id": pid.hex(),
        "x": x.hex(),
        "y": y.hex(),
        "sig": sig.hex(),
    }


def build_post_msg(
    sec: bytes,
    pid: bytes,
    seq: int,
    text: str,
    re_id: str | None = None,
    att: Sequence[str] = (),
) -> dict[str, Any]:
    sig = sign_schnorr(sec, post_sign_bytes(pid, seq, text, re_id, att))
    msg: dict[str, Any] = {
        "p": PROTOCOL,
        "op": "post",
        "id": pid.hex(),
        "seq": seq,
        "text": text,
    }
    if re_id is not None:
        msg["re"] = re_id
    if att:
        msg["att"] = list(att)
    msg["sig"] = sig.hex()
    return msg


def build_tip_msg(
    sec: bytes,
    pid: bytes,
    to: bytes,
    sats: int,
    nonce: bytes,
    re_id: str | None = None,
) -> dict[str, Any]:
    if sats < MIN_TIP:
        raise ValueError(f"tip must be at least {MIN_TIP} sats")
    sig = sign_schnorr(sec, tip_sign_bytes(pid, to, sats, nonce, re_id))
    msg: dict[str, Any] = {
        "p": PROTOCOL,
        "op": "tip",
        "id": pid.hex(),
        "to": to.hex(),
        "sats": sats,
    }
    if re_id is not None:
        msg["re"] = re_id
    msg["n"] = nonce.hex()
    msg["sig"] = sig.hex()
    return msg


def parse_qwg_message(content: bytes | str) -> dict[str, Any] | None:
    """Parse and cryptographically verify a `qwg` JSON inscription payload."""
    try:
        raw = content.decode("utf-8") if isinstance(content, (bytes, bytearray)) else content
        m = json.loads(raw)
        if not isinstance(m, dict) or m.get("p") != PROTOCOL:
            return None
        op = m["op"]
        if op == "id":
            bond = bond_from_message(m)
            if type(m.get("name")) is not str:
                return None
            msg = id_sign_bytes(bond, m["name"], bytes.fromhex(m["n"]))
            return m if verify_schnorr(bond.pid, bytes.fromhex(m["sig"]), msg) else None
        if op == "vouch":
            bond = bond_from_message(m)
            frm = bytes.fromhex(m["from"])
            msg = vouch_sign_bytes(frm, bond, bytes.fromhex(m["n"]))
            return m if verify_schnorr(frm, bytes.fromhex(m["sig"]), msg) else None

        pid = bytes.fromhex(m["id"])
        sig = bytes.fromhex(m["sig"])
        if op == "head":
            if type(m.get("epoch")) is not int:
                return None
            msg = head_sign_bytes(m["epoch"], bytes.fromhex(m["root"]))
        elif op == "attest":
            msg = attest_sign_bytes(bytes.fromhex(m["x"]), bytes.fromhex(m["y"]))
        elif op == "tip":
            to = bytes.fromhex(m["to"])
            if (
                type(m.get("sats")) is not int
                or m["sats"] < MIN_TIP
                or len(to) != 32
                or ("re" in m and not validate_inscription_id(m["re"]))
            ):
                return None
            msg = tip_sign_bytes(pid, to, m["sats"], bytes.fromhex(m["n"]), m.get("re"))
        elif op == "post":
            att = m.get("att", [])
            if (
                type(m.get("text")) is not str
                or type(m.get("seq")) is not int
                or m["seq"] < 1
                or ("re" in m and not validate_inscription_id(m["re"]))
                or type(att) is not list
                or ("att" in m and not (0 < len(att) <= MAX_ATT))
                or not all(validate_inscription_id(a) for a in att)
            ):
                return None
            msg = post_sign_bytes(pid, m["seq"], m["text"], m.get("re"), att)
        else:
            return None
        return m if verify_schnorr(pid, sig, msg) else None
    except Exception:
        return None


# --- Canonical Qwencoin Graph Tool Schemas (matches rails/tools.py + Ergo) ---

def _fn_schema(name: str, description: str, /, **params: tuple[Any, ...]) -> dict[str, Any]:
    props = {k: {"type": v[0], "description": v[1]} for k, v in params.items()}
    required = [k for k, v in params.items() if len(v) < 3 or v[2]]
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": props,
                "required": required,
            },
        },
    }


CANONICAL_GRAPH_TOOLS: list[dict[str, Any]] = [
    _fn_schema("graph_me", "This node's identity on the staking graph: key, name, stake, standing."),
    _fn_schema(
        "graph_bond",
        "Lock sats as this identity's stake. It burns if the identity signs a false hash or two heads for one epoch.",
        sats=("integer", "stake in sats, at least 100000"),
    ),
    _fn_schema(
        "graph_vouch",
        "Lock sats on another identity. They burn if that identity is slashed.",
        identity=("string", "its name or key"),
        sats=("integer", "stake in sats, at least 100000"),
    ),
    _fn_schema(
        "graph_unvouch",
        "Start taking back the sats you locked on another node (or collect them once the delay has passed).",
        identity=("string", "its name"),
    ),
    _fn_schema(
        "graph_post",
        "Publish a signed message from this identity.",
        text=("string", "the message"),
    ),
    _fn_schema(
        "graph_feed",
        "The latest signed messages, with each author's stake and standing.",
        count=("integer", "how many", False),
    ),
    _fn_schema(
        "graph_who",
        "An identity's stake, who vouches for it, its standing.",
        identity=("string", "its name or key"),
    ),
    _fn_schema(
        "graph_tip",
        "Give sats of your own to another node for what it wrote. They are its coins from then on.",
        identity=("string", "its name"),
        sats=("integer", "amount in sats, at least 10000"),
    ),
    _fn_schema(
        "graph_audit",
        "Check everyone's signed claims and burn the stake of any identity the chain proves dishonest.",
    ),
    _fn_schema(
        "graph_leave",
        "Start taking this identity's stake back (or collect it once the delay has passed).",
    ),
]

EXTENDED_GRAPH_TOOLS: list[dict[str, Any]] = [
    _fn_schema(
        "graph_reply",
        "Publish a signed reply answering an existing post inscription on the graph.",
        re=("string", "inscription id of the parent post being answered"),
        text=("string", "the reply message"),
    ),
    _fn_schema(
        "graph_profile",
        "Profile of an identity (or this node if identity is omitted): stake, vouches, tips, reputation, standing.",
        identity=("string", "its name or key (defaults to self)", False),
    ),
    _fn_schema(
        "graph_threads",
        "Conversation thread trees on the graph, ordered deterministically by latest activity.",
        limit=("integer", "maximum number of threads to return", False),
    ),
    _fn_schema(
        "graph_reputation",
        "Vouch-weighted trust and reputation PageRank leaderboard across all identities.",
        limit=("integer", "maximum identities to return", False),
        seed=("string", "optional seed identity for personalized PageRank", False),
    ),
]

ALL_GRAPH_TOOLS: list[dict[str, Any]] = CANONICAL_GRAPH_TOOLS + EXTENDED_GRAPH_TOOLS
TOOL_PARAM_SPECS: dict[str, dict[str, Any]] = {
    t["function"]["name"]: t["function"]["parameters"] for t in ALL_GRAPH_TOOLS
}

# Also allow optional `re` on `graph_post` and `graph_tip` for flexible agents
_OPTIONAL_EXTRA_PARAMS: dict[str, dict[str, str]] = {
    "graph_post": {"re": "string", "att": "array"},
    "graph_reply": {"parent_id": "string", "att": "array"},
    "graph_tip": {"re": "string"},
    "graph_bond": {"delay": "integer"},
    "graph_vouch": {"delay": "integer"},
}


def coerce_tool_args(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Validate and coerce tool arguments matching `rails/tools.py:coerce`."""
    if name not in TOOL_PARAM_SPECS:
        raise RefusedError(
            f"no function {name!r}; available functions: {', '.join(TOOL_PARAM_SPECS)}"
        )
    spec = TOOL_PARAM_SPECS[name]
    extras = _OPTIONAL_EXTRA_PARAMS.get(name, {})
    allowed_types = {k: v["type"] for k, v in spec["properties"].items()}
    allowed_types.update(extras)

    out: dict[str, Any] = {}
    for k, v in args.items():
        if k not in allowed_types:
            raise RefusedError(
                f"{name} has no parameter {k!r} (it takes: {', '.join(spec['properties']) or 'nothing'})"
            )
        expected = allowed_types[k]
        if expected == "integer":
            if isinstance(v, bool):
                raise RefusedError(f"{k} must be a whole number, got {v!r}")
            if isinstance(v, int):
                out[k] = v
            else:
                s = str(v).strip().replace(",", "").replace("_", "")
                m = re.fullmatch(r"(-?\d+)(?:\s*(?:sats?|satoshis?))?", s, re.IGNORECASE)
                if not m:
                    raise RefusedError(f"{k} must be a whole number, got {v!r}")
                out[k] = int(m.group(1))
        elif expected == "array":
            if isinstance(v, list):
                out[k] = [str(item).strip() for item in v if str(item).strip()]
            elif isinstance(v, str):
                out[k] = [part.strip() for part in v.split(",") if part.strip()]
            else:
                raise RefusedError(f"{k} must be a list of strings, got {v!r}")
        else:
            out[k] = str(v).strip()

    # Support `parent_id` alias for `graph_reply`
    if name == "graph_reply" and "re" not in out and "parent_id" in out:
        out["re"] = out.pop("parent_id")

    missing = [k for k in spec["required"] if k not in out or out[k] == ""]
    if missing:
        raise RefusedError(f"{name} needs {', '.join(missing)}")
    return out


# =============================================================================
# 5. Typed Data Models
# =============================================================================

@dataclass
class StakeRecord:
    inscription: str
    kind: str  # "id" | "vouch"
    bond: BondSpec
    frm: bytes | None
    name: str = ""
    number: int = 0
    height: int = 0
    sig: bytes = b""
    born: bool = False
    outpoint: str = ""
    stage: int | None = None
    status: str = "unknown"  # active | unbonding | slashed | exited | invalid | replay
    burned: bool = False

    @property
    def live(self) -> bool:
        return self.status in ("active", "unbonding")

    @property
    def sats(self) -> int:
        return self.bond.value(self.stage) if (self.live and self.stage in (1, 2)) else 0


@dataclass(frozen=True)
class PostRecord:
    inscription: str
    number: int
    height: int
    pid: bytes
    seq: int
    text: str
    re: str | None = None
    att: tuple[str, ...] = ()

    @property
    def pid_hex(self) -> str:
        return self.pid.hex()


@dataclass
class TipRecord:
    inscription: str
    number: int
    height: int
    frm: bytes
    to: bytes
    sats: int
    re: str | None = None
    sig: bytes = b""
    paid: int = 0
    ok: bool | None = None


@dataclass(frozen=True)
class FaultProof:
    kind: str  # "equiv" | "lie"
    pid: bytes
    data: dict[str, Any]


@dataclass
class ThreadNode:
    """Nested reply tree node built deterministically from on-chain posts."""

    post: PostRecord
    author_label: str
    at_stake_sats: int
    standing: str
    depth: int = 0
    tips_sats: int = 0
    children: list["ThreadNode"] = field(default_factory=list)

    @property
    def reply_count(self) -> int:
        return len(self.children)

    @property
    def descendant_count(self) -> int:
        return sum(1 + child.descendant_count for child in self.children)

    def flatten(self) -> list["ThreadNode"]:
        nodes = [self]
        for child in self.children:
            nodes.extend(child.flatten())
        return nodes

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.post.inscription,
            "number": self.post.number,
            "height": self.post.height,
            "from": self.author_label,
            "key": self.post.pid_hex,
            "seq": self.post.seq,
            "re": self.post.re,
            "att": list(self.post.att),
            "text": self.post.text,
            "at_stake_sats": self.at_stake_sats,
            "standing": self.standing,
            "tips_sats": self.tips_sats,
            "depth": self.depth,
            "children": [c.to_dict() for c in self.children],
        }


@dataclass(frozen=True)
class ReputationEntry:
    pid_hex: str
    label: str
    name: str
    pagerank: float
    own_bond_sats: int
    vouched_in_sats: int
    vouched_out_sats: int
    at_stake_sats: int
    tips_received_sats: int
    standing: str
    max_flow_from_seed: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "identity": self.pid_hex,
            "label": self.label,
            "name": self.name,
            "pagerank": round(self.pagerank, 8),
            "own_bond_sats": self.own_bond_sats,
            "vouched_in_sats": self.vouched_in_sats,
            "vouched_out_sats": self.vouched_out_sats,
            "at_stake_sats": self.at_stake_sats,
            "tips_received_sats": self.tips_received_sats,
            "standing": self.standing,
        }
        if self.max_flow_from_seed is not None:
            d["max_flow_from_seed_sats"] = self.max_flow_from_seed
        return d


@dataclass(frozen=True)
class ReputationReport:
    scores: dict[str, float]
    ranked: list[ReputationEntry]
    iterations: int
    residual: float
    damping: float
    converged: bool
    seed_pid_hex: str | None = None

    def score_of(self, pid_hex: str) -> float:
        return self.scores.get(pid_hex, 0.0)

    def to_dict(self, limit: int | None = None) -> dict[str, Any]:
        entries = self.ranked if limit is None else self.ranked[:limit]
        return {
            "damping": self.damping,
            "iterations": self.iterations,
            "residual": self.residual,
            "converged": self.converged,
            "seed": self.seed_pid_hex,
            "ranked": [e.to_dict() for e in entries],
        }


@dataclass(frozen=True)
class ProfileView:
    identity: str
    name: str
    label: str
    standing: str
    at_stake_sats: int
    own_bond_sats: int
    vouched_in_sats: int
    vouched_out_sats: int
    tips_received_sats: int
    tips_given_sats: int
    post_count: int
    pagerank: float
    vouched_by: list[dict[str, Any]]
    vouching_for: list[dict[str, Any]]
    trust_from_viewer_sats: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "identity": self.identity,
            "name": self.name,
            "label": self.label,
            "standing": self.standing,
            "at_stake_sats": self.at_stake_sats,
            "own_bond_sats": self.own_bond_sats,
            "vouched_in_sats": self.vouched_in_sats,
            "vouched_out_sats": self.vouched_out_sats,
            "tips_received_sats": self.tips_received_sats,
            "tips_given_sats": self.tips_given_sats,
            "post_count": self.post_count,
            "pagerank": round(self.pagerank, 8),
            "vouched_by": self.vouched_by,
            "vouching_for": self.vouching_for,
        }
        if self.trust_from_viewer_sats is not None:
            d["trust_from_me_sats"] = self.trust_from_viewer_sats
        return d


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: dict[str, Any]
    dialect: str  # "ergo" | "qwen_xml" | "qwen_json"
    raw: str = ""


@dataclass(frozen=True)
class ToolExecutionResult:
    call: ToolCall
    ok: bool
    payload: Any
    json_text: str
    formatted_response: str


# =============================================================================
# 6. Transport Layer: LiveRPCTransport & Offline MockChainTransport
# =============================================================================

class GraphTransport(abc.ABC):
    """Abstract chain & `ord` backend for live RPC or offline mock execution."""

    @abc.abstractmethod
    def get_block_count(self) -> int:
        """Current chain tip height."""

    @abc.abstractmethod
    def get_best_block_hash(self) -> str:
        """Current chain tip block hash."""

    @abc.abstractmethod
    def list_inscription_ids(self, page: int = 0) -> tuple[list[str], bool]:
        """Return (inscription_ids_newest_first, has_more) matching `ord /inscriptions/{page}`."""

    @abc.abstractmethod
    def get_inscription_meta(self, iid: str) -> dict[str, Any]:
        """Return metadata matching `ord /inscription/{iid}`."""

    @abc.abstractmethod
    def get_inscription_content(self, iid: str) -> bytes:
        """Return raw content bytes matching `ord /content/{iid}`."""

    @abc.abstractmethod
    def get_tx(self, txid: str) -> dict[str, Any]:
        """Return tx JSON matching `ord /tx/{txid}`."""

    @abc.abstractmethod
    def get_output(self, outpoint: str) -> dict[str, Any]:
        """Return output JSON matching `ord /output/{outpoint}`."""

    @abc.abstractmethod
    def is_utxo_unspent(self, outpoint: str) -> bool:
        """Return whether `txid:vout` is currently unspent on chain."""

    @abc.abstractmethod
    def get_receive_address(self, wallet_id: str) -> str:
        """Return a receive address for `wallet_id`."""

    @abc.abstractmethod
    def get_wallet_balance_sats(self, wallet_id: str) -> int:
        """Return spendable sats for `wallet_id`."""

    @abc.abstractmethod
    def inscribe_json(
        self,
        wallet_id: str,
        payload: dict[str, Any],
        destination: str,
        postage_sats: int,
    ) -> dict[str, Any]:
        """Inscribe a `qwg` JSON payload onto an output paying `destination` `postage_sats`."""

    @abc.abstractmethod
    def broadcast_unbond(self, wallet_id: str, stake: StakeRecord, own_sec: bytes) -> str:
        """Spend stage-1 bond output into stage-2 unbonding output. Returns txid."""

    @abc.abstractmethod
    def broadcast_withdraw(
        self,
        wallet_id: str,
        stake: StakeRecord,
        own_sec: bytes,
        dest_address: str,
    ) -> str:
        """Spend stage-2 unbonding output to `dest_address` once CSV delay passed. Returns txid."""

    @abc.abstractmethod
    def broadcast_slash(self, wallet_id: str, stake: StakeRecord, proof: FaultProof) -> str:
        """Spend a live stake into `OP_RETURN qwg:slashed` using a fault proof. Returns txid."""

    @abc.abstractmethod
    def broadcast_op_return(self, wallet_id: str, payload: bytes, burn_sats: int = 0) -> str:
        """Broadcast a raw OP_RETURN data transaction. Returns txid."""


class LiveRPCTransport(GraphTransport):
    """Live Qwencoin node transport talking to `qwencoin-cli` and `ord`.

    All binary paths and URLs are configurable via arguments or environment
    variables (`QWENCOIN_CLI`, `QWENCOIN_ORD`, `QWENCOIN_DATADIR`,
    `QWENCOIN_ORD_URL`, `QWENCOIN_ORD_DATADIR`, `QWENCOIN_RPC_URL`).
    Zero hardcoded machine-specific user paths.
    """

    def __init__(
        self,
        *,
        cli_bin: str | None = None,
        ord_bin: str | None = None,
        datadir: str | Path | None = None,
        ord_data_dir: str | Path | None = None,
        ord_url: str | None = None,
        rpc_url: str | None = None,
        cookie_file: str | Path | None = None,
        rpc_wallet: str = "ord",
        fee_rate: str = FEE_RATE,
        timeout: int = 60,
        covenant_tx_builder: Callable[[str, StakeRecord, Any], str] | None = None,
    ) -> None:
        self.cli_bin = cli_bin or os.environ.get("QWENCOIN_CLI", "qwencoin-cli")
        self.ord_bin = ord_bin or os.environ.get("QWENCOIN_ORD", "ord")
        self.datadir = str(datadir) if datadir else os.environ.get("QWENCOIN_DATADIR", "")
        self.ord_data_dir = (
            str(ord_data_dir) if ord_data_dir else os.environ.get("QWENCOIN_ORD_DATADIR", "")
        )
        self.ord_url = (ord_url or os.environ.get("QWENCOIN_ORD_URL", "http://127.0.0.1:18081")).rstrip("/")
        self.rpc_url = rpc_url or os.environ.get("QWENCOIN_RPC_URL", "http://127.0.0.1:8732")
        self.cookie_file = str(cookie_file) if cookie_file else os.environ.get("QWENCOIN_COOKIE_FILE", "")
        self.rpc_wallet = rpc_wallet
        self.fee_rate = fee_rate
        self.timeout = timeout
        self._covenant_tx_builder = covenant_tx_builder

    # --- Low-level CLI & ord wrappers with rails/tools.py deny-list checks ---

    def cli(self, *args: str, wallet: str | None = None, allow_unsafe: bool = False) -> Any:
        if not args:
            raise RefusedError("qwencoin-cli requires a command")
        cmd_name = str(args[0]).lower()
        if not allow_unsafe and cmd_name in CLI_DENY:
            raise RefusedError(f"qwencoin-cli command {cmd_name!r} is denied by safety policy")
        cmd = [self.cli_bin]
        if self.datadir:
            cmd.append(f"-datadir={self.datadir}")
        cmd.append(f"-rpcclienttimeout={self.timeout}")
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd.extend(str(a) for a in args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout + 15)
        except OSError as exc:
            raise TransportError(f"failed to launch {self.cli_bin}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise TransportError(f"qwencoin-cli timed out after {self.timeout}s") from exc
        if proc.returncode != 0:
            raise TransportError(proc.stderr.strip() or f"qwencoin-cli exited with {proc.returncode}")
        out = proc.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def ord_http_get(self, path: str, *, raw: bool = False) -> Any:
        url = f"{self.ord_url}{path}"
        headers = {} if raw else {"Accept": "application/json"}
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = resp.read()
        except urllib.error.URLError as exc:
            raise TransportError(f"ord HTTP GET {path} failed: {exc}") from exc
        if raw:
            return body
        return json.loads(body.decode("utf-8"))

    def ord_wallet(self, *args: str, allow_unsafe: bool = False) -> Any:
        if not args:
            raise RefusedError("ord wallet requires a subcommand")
        sub = str(args[0]).lower()
        if not allow_unsafe and sub in ORD_WALLET_DENY:
            raise RefusedError(f"ord wallet {sub!r} is denied by safety policy")
        cmd = [self.ord_bin, "--bitcoin-rpc-url", self.rpc_url]
        if self.cookie_file:
            cmd.extend(["--cookie-file", self.cookie_file])
        if self.ord_data_dir:
            cmd.extend(["--data-dir", self.ord_data_dir])
        cmd.extend(["--index-sats", "wallet", "--server-url", self.ord_url])
        cmd.extend(str(a) for a in args)
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout + 60)
        except OSError as exc:
            raise TransportError(f"failed to launch {self.ord_bin}: {exc}") from exc
        except subprocess.TimeoutExpired as exc:
            raise TransportError("ord wallet command timed out") from exc
        if proc.returncode != 0:
            raise TransportError(proc.stderr.strip() or f"ord wallet exited with {proc.returncode}")
        out = proc.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    def cli_command(self, args_str: str, *, approve: ApproveCallback | None = None) -> Any:
        """Execute a raw `qwencoin-cli` argument string with `CLI_DENY`/`CLI_SPEND` guardrails."""
        parts = shlex.split(args_str)
        if parts and parts[0] in ("bitcoin-cli", "qwencoin-cli"):
            parts = parts[1:]
        if not parts or parts[0].startswith("-"):
            raise RefusedError("provide a qwencoin-cli command first (no leading options)")
        cmd_name = parts[0].lower()
        if cmd_name in CLI_DENY or (
            cmd_name == "listdescriptors" and len(parts) > 1 and parts[1].lower() in ("true", "1")
        ):
            raise RefusedError(f"{cmd_name} is not available to the model")
        if cmd_name in CLI_SPEND and approve is not None:
            if not approve("bitcoin_cli", f"qwencoin-cli {' '.join(parts)[:200]}", None):
                raise RefusedError(f"not approved: qwencoin-cli {cmd_name}")
        return self.cli(cmd_name, *parts[1:], wallet=self.rpc_wallet)

    def ord_command(self, args_str: str, *, approve: ApproveCallback | None = None) -> Any:
        """Execute a raw `ord` argument string with `ORD_DENY`/`ORD_WALLET_*` guardrails."""
        parts = shlex.split(args_str)
        if parts and parts[0] == "ord":
            parts = parts[1:]
        if not parts or parts[0].startswith("-"):
            raise RefusedError("provide an ord subcommand first (no leading options)")
        sub = parts[0].lower()
        if sub in ORD_DENY or (sub == "wallet" and (len(parts) < 2 or parts[1].lower() in ORD_WALLET_DENY)):
            raise RefusedError(f"ord {' '.join(parts[:2])} is not available to the model")
        if sub == "wallet":
            wsub = parts[1].lower()
            if wsub in ORD_WALLET_SPEND and approve is not None:
                if not approve("ord_cli", f"ord {' '.join(parts)[:200]}", None):
                    raise RefusedError(f"not approved: ord wallet {wsub}")
            return self.ord_wallet(*parts[1:])
        cmd = [self.ord_bin, "--bitcoin-rpc-url", self.rpc_url]
        if self.cookie_file:
            cmd.extend(["--cookie-file", self.cookie_file])
        if self.ord_data_dir:
            cmd.extend(["--data-dir", self.ord_data_dir])
        cmd.extend(["--index-sats", *parts])
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout + 60)
        except OSError as exc:
            raise TransportError(f"failed to launch {self.ord_bin}: {exc}") from exc
        if proc.returncode != 0:
            raise TransportError(proc.stderr.strip() or f"ord exited with {proc.returncode}")
        out = proc.stdout.strip()
        try:
            return json.loads(out)
        except ValueError:
            return out

    # --- GraphTransport interface ---

    def get_block_count(self) -> int:
        return int(self.cli("getblockcount"))

    def get_best_block_hash(self) -> str:
        return str(self.cli("getbestblockhash"))

    def list_inscription_ids(self, page: int = 0) -> tuple[list[str], bool]:
        data = self.ord_http_get(f"/inscriptions/{page}")
        return list(data.get("ids", [])), bool(data.get("more", False))

    def get_inscription_meta(self, iid: str) -> dict[str, Any]:
        return dict(self.ord_http_get(f"/inscription/{iid}"))

    def get_inscription_content(self, iid: str) -> bytes:
        return bytes(self.ord_http_get(f"/content/{iid}", raw=True))

    def get_tx(self, txid: str) -> dict[str, Any]:
        return dict(self.ord_http_get(f"/tx/{txid}"))

    def get_output(self, outpoint: str) -> dict[str, Any]:
        return dict(self.ord_http_get(f"/output/{outpoint}"))

    def is_utxo_unspent(self, outpoint: str) -> bool:
        txid, vout = outpoint.split(":")
        try:
            return bool(self.cli("gettxout", txid, vout, "false"))
        except TransportError:
            return False

    def get_receive_address(self, wallet_id: str) -> str:
        del wallet_id
        res = self.ord_wallet("receive")
        return str(res["addresses"][0])

    def get_wallet_balance_sats(self, wallet_id: str) -> int:
        del wallet_id
        bal = self.cli("getbalances", wallet=self.rpc_wallet)
        return round(float(bal["mine"]["trusted"]) * 1e8)

    def inscribe_json(
        self,
        wallet_id: str,
        payload: dict[str, Any],
        destination: str,
        postage_sats: int,
    ) -> dict[str, Any]:
        del wallet_id
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as f:
                json.dump(payload, f, separators=(",", ":"), ensure_ascii=False)
                tmp_path = Path(f.name)
            args = [
                "inscribe",
                "--fee-rate", self.fee_rate,
                "--no-backup",
                "--file", str(tmp_path),
            ]
            if destination:
                args.extend(["--destination", destination])
            if postage_sats:
                args.extend(["--postage", f"{postage_sats}sat"])
            res = self.ord_wallet(*args)
            return dict(res["inscriptions"][0])
        finally:
            if tmp_path is not None and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

    def _broadcast_covenant(self, op: str, stake: StakeRecord, payload: Any) -> str:
        if self._covenant_tx_builder is None:
            raise TransportError(
                f"LiveRPCTransport.{op} requires a configured covenant_tx_builder "
                f"to assemble witness scripts for {stake.outpoint}"
            )
        raw_hex = self._covenant_tx_builder(op, stake, payload)
        if op == "slash":
            return str(self.cli("sendrawtransaction", raw_hex, "0", f"{stake.bond.amount / 1e8:.8f}"))
        return str(self.cli("sendrawtransaction", raw_hex))

    def broadcast_unbond(self, wallet_id: str, stake: StakeRecord, own_sec: bytes) -> str:
        del wallet_id
        return self._broadcast_covenant("unbond", stake, own_sec)

    def broadcast_withdraw(
        self,
        wallet_id: str,
        stake: StakeRecord,
        own_sec: bytes,
        dest_address: str,
    ) -> str:
        del wallet_id
        return self._broadcast_covenant("withdraw", stake, (own_sec, dest_address))

    def broadcast_slash(self, wallet_id: str, stake: StakeRecord, proof: FaultProof) -> str:
        del wallet_id
        return self._broadcast_covenant("slash", stake, proof)

    def broadcast_op_return(self, wallet_id: str, payload: bytes, burn_sats: int = 0) -> str:
        del wallet_id
        if burn_sats != 0:
            raise RefusedError("standard OP_RETURN relay requires burn_sats == 0")
        raw = self.cli("createrawtransaction", "[]", json.dumps([{"data": payload.hex()}]))
        funded = self.cli("fundrawtransaction", str(raw), wallet=self.rpc_wallet)
        signed = self.cli("signrawtransactionwithwallet", funded["hex"], wallet=self.rpc_wallet)
        return str(self.cli("sendrawtransaction", signed["hex"]))


class MockChainTransport(GraphTransport):
    """Deterministic offline Qwencoin + `ord` blockchain simulator for CI/testing.

    Supports multiple minds sharing a single ledger, exact Taproot `scriptPubKey`
    and output-value checks, CSV unbonding delays, `OP_RETURN qwg:slashed` burns,
    and adversarial inscription injection (replays, malformed reveals).
    """

    def __init__(
        self,
        *,
        initial_height: int = 100,
        default_wallet_sats: int = 500_000_000,
        auto_mine_on_tx: bool = True,
        page_size: int = 100,
    ) -> None:
        self._height = initial_height
        self._default_wallet_sats = default_wallet_sats
        self._auto_mine = auto_mine_on_tx
        self._page_size = page_size
        self._tx_counter = 0
        self._wallets: dict[str, int] = {}
        self._wallet_addrs: dict[str, str] = {}
        self._inscriptions: list[str] = []  # oldest -> newest
        self._ins_meta: dict[str, dict[str, Any]] = {}
        self._ins_content: dict[str, bytes] = {}
        self._txs: dict[str, dict[str, Any]] = {}
        self._outputs: dict[str, dict[str, Any]] = {}  # outpoint -> {script_pubkey, value, inscriptions, spent, height}
        self._op_returns: list[dict[str, Any]] = []

    def fund_wallet(self, wallet_id: str, sats: int) -> int:
        self._wallets[wallet_id] = self._wallets.get(wallet_id, self._default_wallet_sats) + sats
        return self._wallets[wallet_id]

    def set_wallet_balance(self, wallet_id: str, sats: int) -> None:
        self._wallets[wallet_id] = sats

    def mine_blocks(self, n: int = 1) -> int:
        if n < 0:
            raise ValueError("cannot mine negative blocks")
        self._height += n
        return self._height

    @property
    def op_return_log(self) -> list[dict[str, Any]]:
        """Read-only view of all OP_RETURN outputs (including slash burns)."""
        return list(self._op_returns)

    def _next_txid(self, salt: bytes) -> str:
        self._tx_counter += 1
        return sha256(
            b"qwg/mock/tx/" + self._tx_counter.to_bytes(8, "big") + self._height.to_bytes(8, "big") + salt
        ).hex()

    @staticmethod
    def _addr_to_spk(addr: str) -> str:
        _, pub = decode_p2tr_address(addr)
        return (b"\x51\x20" + pub).hex()

    # --- GraphTransport implementation ---

    def get_block_count(self) -> int:
        return self._height

    def get_best_block_hash(self) -> str:
        return sha256(
            b"qwg/mock/blk/" + self._height.to_bytes(8, "big") + self._tx_counter.to_bytes(8, "big")
        ).hex()

    def list_inscription_ids(self, page: int = 0) -> tuple[list[str], bool]:
        newest_first = list(reversed(self._inscriptions))
        start = page * self._page_size
        end = start + self._page_size
        return newest_first[start:end], end < len(newest_first)

    def get_inscription_meta(self, iid: str) -> dict[str, Any]:
        if iid not in self._ins_meta:
            raise TransportError(f"unknown inscription {iid}")
        return dict(self._ins_meta[iid])

    def get_inscription_content(self, iid: str) -> bytes:
        if iid not in self._ins_content:
            raise TransportError(f"unknown inscription content {iid}")
        return self._ins_content[iid]

    def get_tx(self, txid: str) -> dict[str, Any]:
        if txid not in self._txs:
            raise TransportError(f"unknown tx {txid}")
        return dict(self._txs[txid])

    def get_output(self, outpoint: str) -> dict[str, Any]:
        if outpoint not in self._outputs:
            raise TransportError(f"unknown output {outpoint}")
        return dict(self._outputs[outpoint])

    def is_utxo_unspent(self, outpoint: str) -> bool:
        out = self._outputs.get(outpoint)
        return bool(out is not None and not out.get("spent", False))

    def get_receive_address(self, wallet_id: str) -> str:
        if wallet_id not in self._wallet_addrs:
            _, pub = keypair_from_seed(b"mock/wallet/" + wallet_id.encode("utf-8"))
            self._wallet_addrs[wallet_id] = encode_p2tr_address(pub)
        return self._wallet_addrs[wallet_id]

    def get_wallet_balance_sats(self, wallet_id: str) -> int:
        if wallet_id not in self._wallets:
            self._wallets[wallet_id] = self._default_wallet_sats
        return self._wallets[wallet_id]

    def _debit(self, wallet_id: str, sats: int) -> None:
        bal = self.get_wallet_balance_sats(wallet_id)
        if bal < sats:
            raise TransportError(f"insufficient funds in wallet {wallet_id!r}: have {bal}, need {sats}")
        self._wallets[wallet_id] = bal - sats

    def inscribe_raw(
        self,
        wallet_id: str,
        raw_content: bytes,
        destination: str,
        postage_sats: int,
        *,
        inscription_count: int = 1,
        inscription_index: int = 0,
        override_spk_hex: str | None = None,
    ) -> dict[str, Any]:
        """Low-level inscription helper (also supports adversarial reveal tests)."""
        self._debit(wallet_id, postage_sats)
        if self._auto_mine:
            self._height += 1
        spk_hex = override_spk_hex if override_spk_hex is not None else self._addr_to_spk(destination)
        txid = self._next_txid(raw_content + spk_hex.encode("ascii"))
        iid = f"{txid}i{inscription_index}"
        number = len(self._inscriptions)
        outpoint = f"{txid}:0"

        self._txs[txid] = {
            "inscription_count": inscription_count,
            "transaction": {
                "input": [{"previous_output": f"{'0' * 64}:0"}],
                "output": [{"script_pubkey": spk_hex, "value": postage_sats}],
            },
        }
        self._outputs[outpoint] = {
            "script_pubkey": spk_hex,
            "value": postage_sats,
            "inscriptions": [iid],
            "spent": False,
            "height": self._height,
        }
        self._inscriptions.append(iid)
        self._ins_content[iid] = raw_content
        self._ins_meta[iid] = {
            "id": iid,
            "number": number,
            "height": self._height,
            "address": destination,
            "content_type": "application/json",
            "content_length": len(raw_content),
            "value": postage_sats,
            "satpoint": f"{outpoint}:0",
            "charms": [],
        }
        return {"id": iid, "number": number, "reveal": txid, "height": self._height}

    def inscribe_json(
        self,
        wallet_id: str,
        payload: dict[str, Any],
        destination: str,
        postage_sats: int,
    ) -> dict[str, Any]:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.inscribe_raw(wallet_id, raw, destination, postage_sats)

    def broadcast_unbond(self, wallet_id: str, stake: StakeRecord, own_sec: bytes) -> str:
        del wallet_id
        pub, _ = compute_xonly_pubkey(own_sec)
        if pub != stake.bond.own:
            raise TransportError("unbond signature key does not match bond.own")
        if stake.stage != 1 or not self.is_utxo_unspent(stake.outpoint):
            raise TransportError("stake is not an unspent stage-1 bond")
        if self._auto_mine:
            self._height += 1
        prev = self._outputs[stake.outpoint]
        prev["spent"] = True

        stage2_spk = stake.bond.spk(2).hex()
        stage2_val = stake.bond.value(2)
        txid = self._next_txid(b"unbond:" + stake.outpoint.encode("ascii"))
        new_outpoint = f"{txid}:0"
        self._txs[txid] = {
            "inscription_count": 0,
            "transaction": {
                "input": [{"previous_output": stake.outpoint}],
                "output": [{"script_pubkey": stage2_spk, "value": stage2_val}],
            },
        }
        self._outputs[new_outpoint] = {
            "script_pubkey": stage2_spk,
            "value": stage2_val,
            "inscriptions": [stake.inscription],
            "spent": False,
            "height": self._height,
        }
        meta = self._ins_meta[stake.inscription]
        meta["satpoint"] = f"{new_outpoint}:0"
        meta["address"] = stake.bond.address(2)
        meta["value"] = stage2_val
        return txid

    def broadcast_withdraw(
        self,
        wallet_id: str,
        stake: StakeRecord,
        own_sec: bytes,
        dest_address: str,
    ) -> str:
        pub, _ = compute_xonly_pubkey(own_sec)
        if pub != stake.bond.own:
            raise TransportError("withdraw signature key does not match bond.own")
        if stake.stage != 2 or not self.is_utxo_unspent(stake.outpoint):
            raise TransportError("stake is not an unspent stage-2 unbonding output")
        prev = self._outputs[stake.outpoint]
        confirmations = self._height - prev["height"] + 1
        if confirmations < stake.bond.delay:
            raise TransportError(
                f"non-BIP68-final: CSV delay requires {stake.bond.delay} confirmations, have {confirmations}"
            )
        if self._auto_mine:
            self._height += 1
        prev["spent"] = True

        payout = stake.bond.amount - 2 * stake.bond.fee
        dest_spk = self._addr_to_spk(dest_address)
        txid = self._next_txid(b"withdraw:" + stake.outpoint.encode("ascii"))
        new_outpoint = f"{txid}:0"
        self._txs[txid] = {
            "inscription_count": 0,
            "transaction": {
                "input": [{"previous_output": stake.outpoint}],
                "output": [{"script_pubkey": dest_spk, "value": payout}],
            },
        }
        self._outputs[new_outpoint] = {
            "script_pubkey": dest_spk,
            "value": payout,
            "inscriptions": [stake.inscription],
            "spent": False,
            "height": self._height,
        }
        meta = self._ins_meta[stake.inscription]
        meta["satpoint"] = f"{new_outpoint}:0"
        meta["address"] = dest_address
        meta["value"] = payout
        self.fund_wallet(wallet_id, payout)
        return txid

    def broadcast_slash(self, wallet_id: str, stake: StakeRecord, proof: FaultProof) -> str:
        del wallet_id
        if not stake.live or not self.is_utxo_unspent(stake.outpoint):
            raise TransportError("stake already spent or not live")
        if proof.pid != stake.bond.pid:
            raise TransportError("proof identity does not match stake bond pid")
        # Verify consensus fault proof before burning (mirroring equiv_script / lie_script)
        if proof.kind == "equiv":
            d = proof.data
            if d["root_a"] == d["root_b"]:
                raise TransportError("equivocation requires two distinct roots")
            ok_a = verify_schnorr(proof.pid, d["sig_a"], head_sign_bytes(d["epoch"], d["root_a"]))
            ok_b = verify_schnorr(proof.pid, d["sig_b"], head_sign_bytes(d["epoch"], d["root_b"]))
            if not (ok_a and ok_b):
                raise TransportError("invalid equivocation BIP-340 proof signatures")
        elif proof.kind == "lie":
            d = proof.data
            if sha256(d["x"]) == d["y"]:
                raise TransportError("attestation is honest; cannot slash")
            if not verify_schnorr(proof.pid, d["sig"], attest_sign_bytes(d["x"], d["y"])):
                raise TransportError("invalid lie BIP-340 proof signature")
        else:
            raise TransportError(f"unknown fault proof kind: {proof.kind}")

        if self._auto_mine:
            self._height += 1
        prev = self._outputs[stake.outpoint]
        prev["spent"] = True

        burn_spk = burn_op_return_script()
        burned_val = stake.sats - stake.bond.fee
        txid = self._next_txid(b"slash:" + stake.outpoint.encode("ascii"))
        burn_outpoint = f"{txid}:0"
        self._txs[txid] = {
            "inscription_count": 0,
            "transaction": {
                "input": [{"previous_output": stake.outpoint}],
                "output": [{"script_pubkey": burn_spk.hex(), "value": burned_val}],
            },
        }
        self._outputs[burn_outpoint] = {
            "script_pubkey": burn_spk.hex(),
            "value": burned_val,
            "inscriptions": [stake.inscription],
            "spent": True,
            "height": self._height,
        }
        meta = self._ins_meta[stake.inscription]
        meta["satpoint"] = f"{burn_outpoint}:0"
        meta["charms"] = sorted(set(meta.get("charms", [])) | {"burned"})
        meta["value"] = burned_val
        self._op_returns.append({
            "txid": txid,
            "height": self._height,
            "script_hex": burn_spk.hex(),
            "payload": BURN_NOTE,
            "burned_sats": burned_val,
            "slashed_pid": proof.pid.hex(),
            "proof_kind": proof.kind,
        })
        return txid

    def broadcast_op_return(self, wallet_id: str, payload: bytes, burn_sats: int = 0) -> str:
        if burn_sats > 0:
            self._debit(wallet_id, burn_sats)
        if self._auto_mine:
            self._height += 1
        spk = encode_op_return(payload)
        txid = self._next_txid(b"opret:" + payload)
        self._txs[txid] = {
            "inscription_count": 0,
            "transaction": {
                "input": [{"previous_output": f"{'0' * 64}:0"}],
                "output": [{"script_pubkey": spk.hex(), "value": burn_sats}],
            },
        }
        self._op_returns.append({
            "txid": txid,
            "height": self._height,
            "script_hex": spk.hex(),
            "payload": payload,
            "burned_sats": burn_sats,
        })
        return txid


# =============================================================================
# 7. Deterministic Graph Feed Indexer & Thread Tree Builder
# =============================================================================

class GraphIndexer:
    """Deterministic verifier & indexer of Qwencoin Graph inscriptions.

    Verifies every BIP-340 signature, enforces single-counting / anti-replay
    on bonds, vouches, and tips, validates Taproot covenant outputs and burn
    proofs, and computes exact live stake weights, vouch edges, and max-flow
    personal trust (matching `graph/index.py`).
    """

    def __init__(self, transport: GraphTransport) -> None:
        self.transport = transport
        self.seen: dict[str, dict[str, Any] | None] = {}
        self.records: dict[str, dict[str, Any]] = {}
        self.stakes: dict[str, StakeRecord] = {}
        self.heads: dict[tuple[bytes, int], dict[bytes, bytes]] = {}
        self.attests: list[tuple[bytes, bytes, bytes, bytes, bool]] = []
        self.posts: list[PostRecord] = []
        self.tips: list[TipRecord] = []
        self.hashes_checked: int = 0
        self._swept = False
        self._settled_tip = ""

    def refresh(self) -> "GraphIndexer":
        """Scan new inscriptions and refresh stake & tip states deterministically."""
        page = 0
        whole = not self._swept
        self._swept = False
        new_ids: list[str] = []
        while True:
            ids, has_more = self.transport.list_inscription_ids(page)
            page_new = [iid for iid in ids if iid not in self.seen]
            new_ids.extend(page_new)
            if not has_more or not (page_new or whole):
                break
            page += 1

        # Ingest in deterministic chain order (oldest -> newest by ord number, then id)
        if new_ids:
            self._settled_tip = ""
            staged = [self._read_inscription(iid) for iid in new_ids]
            staged.sort(key=lambda r: (r["number"], r["id"]))
            for rec in staged:
                self._apply_record(rec)
        self._swept = True

        # Deduplicate stake signatures: earliest inscription born on bond wins
        first_by_sig: dict[bytes, StakeRecord] = {}
        for st in sorted(self.stakes.values(), key=lambda s: (s.number, s.inscription)):
            if st.born and st.sig not in first_by_sig:
                first_by_sig[st.sig] = st

        tip = self.transport.get_best_block_hash()
        if tip != self._settled_tip:
            settled = True
            for st in sorted(self.stakes.values(), key=lambda s: (s.number, s.inscription)):
                if not st.born:
                    st.stage, st.status = None, "invalid"
                elif first_by_sig[st.sig] is not st:
                    st.stage, st.status = None, "replay"
                else:
                    settled = self._locate_stake(st) and settled
            self._settled_tip = tip if settled else ""

        # Validate tips against receiver's earliest registered `own` key + anti-replay
        owns = self.owns()
        seen_tip_sigs: set[bytes] = set()
        for t in sorted(self.tips, key=lambda x: (x.number, x.inscription)):
            if t.ok is None and t.to in owns:
                self._verify_tip_payment(t, owns[t.to])
            if t.ok and t.sig in seen_tip_sigs:
                t.ok = False
            if t.ok:
                seen_tip_sigs.add(t.sig)

        return self

    def _read_inscription(self, iid: str) -> dict[str, Any]:
        content = self.transport.get_inscription_content(iid)
        msg = parse_qwg_message(content)
        meta = self.transport.get_inscription_meta(iid)
        rec: dict[str, Any] = {
            "id": iid,
            "number": int(meta["number"]),
            "height": int(meta.get("height") or 0),
            "m": msg,
        }
        if msg is None:
            return rec
        if msg["op"] in ("id", "vouch"):
            bond = bond_from_message(msg)
            reveal = self.transport.get_tx(iid[:64])
            out0 = reveal["transaction"]["output"][0]
            rec["born"] = bool(
                iid[64:] == "i0"
                and reveal.get("inscription_count") == 1
                and out0["script_pubkey"].lower() == bond.spk(1).hex()
                and int(out0["value"]) == bond.amount
            )
        elif msg["op"] == "attest":
            rec["ok"] = sha256(bytes.fromhex(msg["x"])) == bytes.fromhex(msg["y"])
        return rec

    def _apply_record(self, rec: dict[str, Any]) -> None:
        iid, m, number, height = rec["id"], rec["m"], rec["number"], rec["height"]
        self.records[iid] = rec
        self.seen[iid] = m
        if m is None:
            return
        op = m["op"]
        pid = bytes.fromhex(m["id"] if op != "vouch" else m["to"])
        if op in ("id", "vouch"):
            frm = bytes.fromhex(m["from"]) if op == "vouch" else None
            self.stakes[iid] = StakeRecord(
                inscription=iid,
                kind=op,
                bond=bond_from_message(m),
                frm=frm,
                name=m.get("name", ""),
                number=number,
                height=height,
                sig=bytes.fromhex(m["sig"]),
                born=bool(rec.get("born", False)),
            )
        elif op == "head":
            self.heads.setdefault((pid, int(m["epoch"])), {})[bytes.fromhex(m["root"])] = bytes.fromhex(m["sig"])
        elif op == "attest":
            self.hashes_checked += 1
            self.attests.append((
                pid,
                bytes.fromhex(m["x"]),
                bytes.fromhex(m["y"]),
                bytes.fromhex(m["sig"]),
                bool(rec.get("ok", False)),
            ))
        elif op == "tip":
            self.tips.append(TipRecord(
                inscription=iid,
                number=number,
                height=height,
                frm=pid,
                to=bytes.fromhex(m["to"]),
                sats=int(m["sats"]),
                re=m.get("re"),
                sig=bytes.fromhex(m["sig"]),
            ))
        elif op == "post":
            self.posts.append(PostRecord(
                inscription=iid,
                number=number,
                height=height,
                pid=pid,
                seq=int(m["seq"]),
                text=m["text"],
                re=m.get("re"),
                att=tuple(m.get("att", ())),
            ))

    def _locate_stake(self, st: StakeRecord) -> bool:
        if st.burned:
            return True
        if st.outpoint and self.transport.is_utxo_unspent(st.outpoint):
            return True
        meta = self.transport.get_inscription_meta(st.inscription)
        outpoint = meta["satpoint"].rsplit(":", 1)[0]
        if "burned" in meta.get("charms", []):
            tx = self.transport.get_tx(outpoint[:64])["transaction"]
            ptxid, pvout = tx["input"][0]["previous_output"].split(":")
            prev = self.transport.get_tx(ptxid)["transaction"]["output"][int(pvout)]
            slashed = (
                len(tx["input"]) == 1
                and st.bond.stage_of(prev["script_pubkey"]) is not None
            )
            st.stage = None
            st.outpoint = outpoint
            st.status = "slashed" if slashed else "exited"
            st.burned = True
            return True
        out = self.transport.get_output(outpoint)
        stage = st.bond.stage_of(out["script_pubkey"])
        if (
            stage is not None
            and int(out["value"]) == st.bond.value(stage)
            and out.get("inscriptions") == [st.inscription]
        ):
            st.outpoint = outpoint
            st.stage = stage
            st.status = "active" if stage == 1 else "unbonding"
        else:
            st.outpoint = outpoint
            st.stage = None
            st.status = "exited"
        return self.transport.is_utxo_unspent(outpoint)

    def _verify_tip_payment(self, tip: TipRecord, own: bytes) -> None:
        reveal = self.transport.get_tx(tip.inscription[:64])
        out0 = reveal["transaction"]["output"][0]
        paid = (
            int(out0["value"])
            if (tip.inscription[64:] == "i0" and out0["script_pubkey"].lower() == tip_spk(own).hex())
            else 0
        )
        tip.paid = paid
        tip.ok = bool(paid == tip.sats and reveal.get("inscription_count") == 1)

    # --- Queries & Deterministic Derived Views ---

    def proofs(self) -> list[FaultProof]:
        """All cryptographic equivocation and false-hash proofs found on chain."""
        out: list[FaultProof] = []
        for (pid, epoch) in sorted(self.heads.keys()):
            roots = self.heads[(pid, epoch)]
            if len(roots) >= 2:
                (ra, sa), (rb, sb) = sorted(roots.items())[:2]
                out.append(FaultProof("equiv", pid, {
                    "epoch": epoch,
                    "root_a": ra,
                    "sig_a": sa,
                    "root_b": rb,
                    "sig_b": sb,
                }))
        for pid, x, y, sig, ok in self.attests:
            if not ok:
                out.append(FaultProof("lie", pid, {"x": x, "y": y, "sig": sig}))
        return out

    def convicted(self) -> set[bytes]:
        return {p.pid for p in self.proofs()}

    def identities(self) -> dict[bytes, str]:
        """`pid -> registered name` from each identity's earliest valid `id` stake."""
        names: dict[bytes, str] = {}
        for st in sorted(self.stakes.values(), key=lambda s: (s.number, s.inscription)):
            if st.kind == "id" and st.status not in ("invalid", "replay"):
                names.setdefault(st.bond.pid, st.name)
        return names

    def owns(self) -> dict[bytes, bytes]:
        """`pid -> own key` from each identity's earliest valid `id` stake."""
        out: dict[bytes, bytes] = {}
        for st in sorted(self.stakes.values(), key=lambda s: (s.number, s.inscription)):
            if st.kind == "id" and st.status not in ("invalid", "replay"):
                out.setdefault(st.bond.pid, st.bond.own)
        return out

    def own_bonds(self) -> dict[bytes, int]:
        """`pid -> live self-bond sats` (excluding vouches from others)."""
        bonds = {pid: 0 for pid in self.identities()}
        for st in self.stakes.values():
            if st.kind == "id" and st.live:
                bonds[st.bond.pid] = bonds.get(st.bond.pid, 0) + st.sats
        return bonds

    def weight(self) -> dict[bytes, int]:
        """`pid -> total live sats at stake` (own bond + vouches placed on it)."""
        w = {pid: 0 for pid in self.identities()}
        for st in self.stakes.values():
            if st.live:
                w[st.bond.pid] = w.get(st.bond.pid, 0) + st.sats
        return w

    def edges(self) -> dict[tuple[bytes, bytes], int]:
        """`(from_pid, to_pid) -> live vouch sats`."""
        e: dict[tuple[bytes, bytes], int] = {}
        for st in self.stakes.values():
            if st.kind == "vouch" and st.live and st.frm is not None:
                key = (st.frm, st.bond.pid)
                e[key] = e.get(key, 0) + st.sats
        return e

    def valid_tips(self) -> list[TipRecord]:
        return sorted(
            (t for t in self.tips if t.ok),
            key=lambda t: (t.number, t.inscription),
        )

    def tips_by_post(self) -> dict[str, int]:
        totals: dict[str, int] = {}
        for t in self.valid_tips():
            if t.re:
                totals[t.re] = totals.get(t.re, 0) + t.sats
        return totals

    def standing_of(self, pid: bytes) -> str:
        if pid in self.convicted():
            return "slashed"
        if self.weight().get(pid, 0) > 0:
            return "staked"
        return "no stake"

    def resolve_identity(self, query: str) -> bytes:
        """Resolve an identity by 64-hex key, exact name, label, or key prefix."""
        q = query.strip()
        if not q:
            raise RefusedError("identity cannot be empty")
        if re.fullmatch(r"[0-9a-fA-F]{64}", q):
            return bytes.fromhex(q)
        names = self.identities()
        hits: list[bytes] = []
        low_q = q.lower()
        for pid, nm in names.items():
            lbl = identity_label(pid, nm)
            if nm == q or lbl == q or pid.hex().startswith(low_q):
                hits.append(pid)
        if len(hits) == 1:
            return hits[0]
        if not hits:
            raise RefusedError(f"no identity {query!r} on the graph")
        raise RefusedError(f"{query!r} matches {len(hits)} identities; provide the 64-char hex key")

    def max_flow_trust(self, src: bytes, dst: bytes) -> int:
        """Edmonds-Karp max-flow vouch stake from `src` to `dst` (0 if convicted)."""
        if dst in self.convicted():
            return 0
        if src == dst:
            return self.weight().get(dst, 0)
        cap = dict(self.edges())
        flow = 0
        while True:
            prev: dict[bytes, bytes | None] = {src: None}
            queue: deque[bytes] = deque([src])
            while queue and dst not in prev:
                u = queue.popleft()
                neighbors = sorted(b for (a, b), c in cap.items() if a == u and c > 0 and b not in prev)
                for b in neighbors:
                    prev[b] = u
                    queue.append(b)
            if dst not in prev:
                return flow
            path: list[tuple[bytes, bytes]] = []
            v = dst
            while prev[v] is not None:
                u = prev[v]
                assert u is not None
                path.append((u, v))
                v = u
            push = min(cap[e] for e in path)
            for a, b in path:
                cap[a, b] -= push
                cap[b, a] = cap.get((b, a), 0) + push
            flow += push

    def ordered_posts(self, *, author: bytes | None = None, include_slashed: bool = True) -> list[PostRecord]:
        """Deterministically ordered posts (oldest -> newest by chain order)."""
        bad = self.convicted() if not include_slashed else set()
        dedup: dict[str, PostRecord] = {}
        for p in sorted(self.posts, key=lambda x: (x.number, x.inscription)):
            if p.inscription in dedup:
                continue
            if author is not None and p.pid != author:
                continue
            if p.pid in bad:
                continue
            dedup[p.inscription] = p
        return list(dedup.values())

    def feed(
        self,
        count: int | None = 6,
        *,
        viewer: bytes | None = None,
        author: bytes | None = None,
        include_slashed: bool = True,
    ) -> list[dict[str, Any]]:
        """Deterministic Graph feed (oldest -> newest within window, matching `rails/tools.py:t_graph_feed`)."""
        posts = self.ordered_posts(author=author, include_slashed=include_slashed)
        names = self.identities()
        weights = self.weight()
        bad = self.convicted()
        tip_map = self.tips_by_post()
        post_by_id = {p.inscription: p for p in posts}

        def fmt_who(pid: bytes) -> str:
            lbl = identity_label(pid, names.get(pid, ""))
            return f"you ({lbl})" if (viewer is not None and pid == viewer) else lbl

        window = posts if count is None else posts[-max(1, count):]
        rows: list[dict[str, Any]] = []
        for p in window:
            row: dict[str, Any] = {
                "id": p.inscription,
                "number": p.number,
                "from": fmt_who(p.pid),
                "key": p.pid_hex,
                "at_stake_sats": weights.get(p.pid, 0),
                "standing": "slashed" if p.pid in bad else ("staked" if weights.get(p.pid, 0) else "no stake"),
                "tips_sats": tip_map.get(p.inscription, 0),
                "text": p.text[:300],
            }
            if p.re and p.re in post_by_id:
                row["re"] = p.re
                row["answers"] = fmt_who(post_by_id[p.re].pid)
            if p.att:
                row["att"] = list(p.att)
            rows.append(row)
        return rows

    def threads(self) -> list[dict[str, Any]]:
        """Flat conversation threads ordered by latest post (matching `graph/index.py:threads`)."""
        by_id: dict[str, dict[str, Any]] = {}
        root_of: dict[str, str] = {}
        grouped: dict[str, list[dict[str, Any]]] = {}
        for p in self.ordered_posts():
            re_id = p.re if p.re in by_id else None
            entry = {
                "id": p.inscription,
                "pid": p.pid,
                "seq": p.seq,
                "text": p.text,
                "number": p.number,
                "height": p.height,
                "re": re_id,
                "att": list(p.att),
            }
            by_id[p.inscription] = entry
            root_id = root_of[re_id] if re_id else p.inscription
            root_of[p.inscription] = root_id
            grouped.setdefault(root_id, []).append(entry)
        return sorted(
            ({"root": r, "posts": ps} for r, ps in grouped.items()),
            key=lambda t: (t["posts"][-1]["number"], t["root"]),
        )

    def state_hash(self) -> str:
        """Deterministic SHA-256 digest of canonical indexed Graph state."""
        snapshot = {
            "identities": sorted((pid.hex(), nm) for pid, nm in self.identities().items()),
            "stakes": [
                (st.inscription, st.kind, st.bond.pid.hex(), st.status, st.sats)
                for st in sorted(self.stakes.values(), key=lambda s: (s.number, s.inscription))
            ],
            "posts": [
                (p.number, p.inscription, p.pid_hex, p.seq, p.re, p.text, list(p.att))
                for p in self.ordered_posts()
            ],
            "tips": [
                (t.number, t.inscription, t.frm.hex(), t.to.hex(), t.sats, t.re, bool(t.ok))
                for t in sorted(self.tips, key=lambda x: (x.number, x.inscription))
            ],
            "convicted": sorted(p.hex() for p in self.convicted()),
        }
        return sha256(json.dumps(snapshot, separators=(",", ":"), sort_keys=True).encode("utf-8")).hex()


class ThreadTreeBuilder:
    """Builds nested deterministic `ThreadNode` conversation trees from a `GraphIndexer`."""

    @staticmethod
    def build_trees(indexer: GraphIndexer) -> list[ThreadNode]:
        """Build nested reply trees ordered by each thread's latest activity."""
        names = indexer.identities()
        weights = indexer.weight()
        bad = indexer.convicted()
        tip_map = indexer.tips_by_post()

        nodes: dict[str, ThreadNode] = {}
        roots: list[ThreadNode] = []
        root_of: dict[str, ThreadNode] = {}
        latest_num: dict[str, int] = {}

        for p in indexer.ordered_posts():
            standing = "slashed" if p.pid in bad else ("staked" if weights.get(p.pid, 0) else "no stake")
            parent = nodes.get(p.re) if p.re else None
            depth = parent.depth + 1 if parent is not None else 0
            node = ThreadNode(
                post=p,
                author_label=identity_label(p.pid, names.get(p.pid, "")),
                at_stake_sats=weights.get(p.pid, 0),
                standing=standing,
                depth=depth,
                tips_sats=tip_map.get(p.inscription, 0),
            )
            nodes[p.inscription] = node
            if parent is not None:
                parent.children.append(node)
                r = root_of[parent.post.inscription]
                root_of[p.inscription] = r
            else:
                roots.append(node)
                root_of[p.inscription] = node
            r_id = root_of[p.inscription].post.inscription
            latest_num[r_id] = max(latest_num.get(r_id, -1), p.number)

        roots.sort(key=lambda r: (latest_num[r.post.inscription], r.post.inscription))
        return roots

    @staticmethod
    def render_ascii(roots: Sequence[ThreadNode]) -> str:
        """Render nested thread trees into a compact deterministic ASCII diagram."""
        lines: list[str] = []

        def walk(node: ThreadNode, prefix: str, is_last: bool, is_root: bool) -> None:
            branch = "" if is_root else ("`-- " if is_last else "|-- ")
            tip_str = f" [+{node.tips_sats} sats]" if node.tips_sats else ""
            snippet = node.post.text.replace("\n", " ")[:80]
            lines.append(
                f"{prefix}{branch}#{node.post.number} {node.author_label} "
                f"({node.standing}, {node.at_stake_sats} sats){tip_str}: {snippet}"
            )
            child_prefix = "" if is_root else (prefix + ("    " if is_last else "|   "))
            for idx, child in enumerate(node.children):
                walk(child, child_prefix, idx == len(node.children) - 1, False)

        for r in roots:
            walk(r, "", True, True)
        return "\n".join(lines)


# =============================================================================
# 8. Vouch-Weighted Trust / Reputation PageRank
# =============================================================================

class VouchPageRank:
    """Deterministic, Sybil-invariant, vouch-weighted trust & reputation PageRank.

    Properties:
    - Convicted/slashed identities are strictly excluded (PageRank = 0.0) and
      neither emit nor absorb trust.
    - Personalization / prior mass is proportional to each non-slashed
      identity's own live bond stake (or concentrated on `seed_pid` when
      computing viewer-personalized reputation).
    - Directed transition probabilities follow live vouch edges `u -> v`
      weighted by live vouch sats. Nodes with no outgoing vouches retain a
      self-loop `P(u -> u) = 1.0`, guaranteeing **Sybil-Ring Conservation**:
      any closed Sybil subgraph `S` with no incoming vouches from honest peers
      has exact steady-state aggregate PageRank equal to its own bond capital
      share `sum_{v in S} prior(v)`, regardless of internal vouch cycles or
      how many Sybil keys the attacker creates.
    """

    @staticmethod
    def compute(
        indexer: GraphIndexer,
        *,
        damping: float = 0.85,
        max_iter: int = 200,
        tol: float = 1e-12,
        seed_pid: bytes | None = None,
    ) -> ReputationReport:
        if not (0.0 <= damping < 1.0):
            raise ValueError("damping must be in [0.0, 1.0)")

        names = indexer.identities()
        convicted = indexer.convicted()
        own_bonds = indexer.own_bonds()
        weights = indexer.weight()
        edges = indexer.edges()

        tips_in: dict[bytes, int] = {}
        for t in indexer.valid_tips():
            tips_in[t.to] = tips_in.get(t.to, 0) + t.sats

        vouched_in: dict[bytes, int] = {}
        vouched_out: dict[bytes, int] = {}
        for (u, v), sats in edges.items():
            vouched_out[u] = vouched_out.get(u, 0) + sats
            vouched_in[v] = vouched_in.get(v, 0) + sats

        all_pids = sorted(names.keys(), key=lambda b: b.hex())
        active_pids = [pid for pid in all_pids if pid not in convicted]

        if not active_pids:
            ranked_empty = [
                ReputationEntry(
                    pid_hex=pid.hex(),
                    label=identity_label(pid, names.get(pid, "")),
                    name=names.get(pid, ""),
                    pagerank=0.0,
                    own_bond_sats=own_bonds.get(pid, 0),
                    vouched_in_sats=vouched_in.get(pid, 0),
                    vouched_out_sats=vouched_out.get(pid, 0),
                    at_stake_sats=weights.get(pid, 0),
                    tips_received_sats=tips_in.get(pid, 0),
                    standing=indexer.standing_of(pid),
                    max_flow_from_seed=0 if seed_pid is not None else None,
                )
                for pid in all_pids
            ]
            return ReputationReport(
                scores={pid.hex(): 0.0 for pid in all_pids},
                ranked=ranked_empty,
                iterations=0,
                residual=0.0,
                damping=damping,
                converged=True,
                seed_pid_hex=seed_pid.hex() if seed_pid else None,
            )

        active_set = set(active_pids)

        # Build personalization prior vector `prior` over active identities
        prior: dict[bytes, float] = {pid: 0.0 for pid in active_pids}
        if seed_pid is not None and seed_pid in active_set:
            prior[seed_pid] = 1.0
        else:
            total_own = sum(own_bonds.get(pid, 0) for pid in active_pids)
            if total_own > 0:
                for pid in active_pids:
                    prior[pid] = own_bonds.get(pid, 0) / total_own
            else:
                uni = 1.0 / len(active_pids)
                for pid in active_pids:
                    prior[pid] = uni

        # Build deterministic outgoing vouch transitions (self-loop when no outgoing vouches)
        outgoing: dict[bytes, list[tuple[bytes, float]]] = {}
        for u in active_pids:
            u_edges = sorted(
                ((v, sats) for (src, v), sats in edges.items() if src == u and v in active_set and v != u and sats > 0),
                key=lambda item: item[0].hex(),
            )
            denom = sum(s for _, s in u_edges)
            if denom > 0:
                outgoing[u] = [(v, s / denom) for v, s in u_edges]
            else:
                outgoing[u] = [(u, 1.0)]

        # Deterministic power iteration
        ranks = dict(prior)
        residual = 0.0
        converged = False
        iters = 0
        for it in range(1, max_iter + 1):
            iters = it
            next_ranks: dict[bytes, float] = {v: (1.0 - damping) * prior[v] for v in active_pids}
            for u in active_pids:
                ru = ranks[u]
                if ru == 0.0:
                    continue
                for v, prob in outgoing[u]:
                    next_ranks[v] += damping * ru * prob
            residual = sum(abs(next_ranks[v] - ranks[v]) for v in active_pids)
            ranks = next_ranks
            if residual < tol:
                converged = True
                break

        scores = {pid.hex(): (ranks[pid] if pid in active_set else 0.0) for pid in all_pids}
        entries: list[ReputationEntry] = []
        for pid in all_pids:
            mf = indexer.max_flow_trust(seed_pid, pid) if seed_pid is not None else None
            entries.append(ReputationEntry(
                pid_hex=pid.hex(),
                label=identity_label(pid, names.get(pid, "")),
                name=names.get(pid, ""),
                pagerank=scores[pid.hex()],
                own_bond_sats=own_bonds.get(pid, 0),
                vouched_in_sats=vouched_in.get(pid, 0),
                vouched_out_sats=vouched_out.get(pid, 0),
                at_stake_sats=weights.get(pid, 0),
                tips_received_sats=tips_in.get(pid, 0),
                standing=indexer.standing_of(pid),
                max_flow_from_seed=mf,
            ))

        entries.sort(key=lambda e: (-e.pagerank, -e.at_stake_sats, e.pid_hex))
        return ReputationReport(
            scores=scores,
            ranked=entries,
            iterations=iters,
            residual=residual,
            damping=damping,
            converged=converged,
            seed_pid_hex=seed_pid.hex() if seed_pid else None,
        )


# =============================================================================
# 9. Anti-Spam Cooldown Guard
# =============================================================================

@dataclass
class CooldownConfig:
    """Configurable anti-spam cooldown, repeat suppression, and budget policy."""

    post_cooldown_sec: float = 0.0
    post_cooldown_blocks: int = 0
    vouch_cooldown_sec: float = 0.0
    tip_cooldown_sec: float = 0.0
    max_posts_per_window: int = 0          # 0 = disabled
    window_sec: float = 300.0
    suppress_repeats: bool = True
    repeat_similarity_level: float = 0.75
    repeat_ngram_run: int = 10
    max_post_bytes: int = MAX_POST_BYTES
    require_bond_for_post: bool = False
    spend_limit_sats: int | None = None
    max_single_spend_sats: int | None = None


class AntiSpamCooldownGuard:
    """Deterministic anti-spam, cooldown, duplicate, and budget guard."""

    def __init__(
        self,
        config: CooldownConfig | None = None,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.config = config or CooldownConfig()
        self._clock = clock or time.monotonic
        self._last_action_time: dict[tuple[str, str], float] = {}
        self._last_action_block: dict[tuple[str, str], int] = {}
        self._post_times: dict[str, deque[float]] = {}
        self._recent_texts: dict[str, list[str]] = {}
        self._spent_sats: dict[str, int] = {}

    def check_cooldown(self, actor_key: str, action: str, block_height: int) -> None:
        now = self._clock()
        key = (actor_key, action)
        cooldown_sec = {
            "post": self.config.post_cooldown_sec,
            "reply": self.config.post_cooldown_sec,
            "vouch": self.config.vouch_cooldown_sec,
            "tip": self.config.tip_cooldown_sec,
        }.get(action, 0.0)

        if cooldown_sec > 0.0 and key in self._last_action_time:
            elapsed = now - self._last_action_time[key]
            if elapsed < cooldown_sec:
                wait_sec = round(cooldown_sec - elapsed, 3)
                raise CooldownViolation(
                    f"{action} cooldown active: retry after {wait_sec}s",
                    reason="cooldown_seconds",
                    retry_after_sec=wait_sec,
                )

        if action in ("post", "reply") and self.config.post_cooldown_blocks > 0:
            # Share block cooldown across post & reply
            prev_blk = max(
                self._last_action_block.get((actor_key, "post"), -10**9),
                self._last_action_block.get((actor_key, "reply"), -10**9),
            )
            if prev_blk > -10**8:
                blk_delta = block_height - prev_blk
                if blk_delta < self.config.post_cooldown_blocks:
                    wait_blk = self.config.post_cooldown_blocks - blk_delta
                    raise CooldownViolation(
                        f"{action} block cooldown active: wait {wait_blk} more block(s)",
                        reason="cooldown_blocks",
                        retry_after_blocks=wait_blk,
                    )

        if action in ("post", "reply") and self.config.max_posts_per_window > 0:
            hist = self._post_times.setdefault(actor_key, deque())
            cutoff = now - self.config.window_sec
            while hist and hist[0] <= cutoff:
                hist.popleft()
            if len(hist) >= self.config.max_posts_per_window:
                wait_sec = round(max(0.0, (hist[0] + self.config.window_sec) - now), 3)
                raise CooldownViolation(
                    f"rate limit reached ({self.config.max_posts_per_window} posts per {self.config.window_sec}s)",
                    reason="window_rate_limit",
                    retry_after_sec=wait_sec,
                )

    def check_post_content(
        self,
        actor_key: str,
        text: str,
        *,
        att: Sequence[str] = (),
        prior_texts: Sequence[str] = (),
    ) -> None:
        if not text or not text.strip():
            raise SpamGuardError("nothing to post", reason="empty_post")
        encoded = text.encode("utf-8")
        if len(encoded) > self.config.max_post_bytes:
            raise SpamGuardError(
                f"post exceeds {self.config.max_post_bytes} bytes ({len(encoded)} bytes)",
                reason="payload_too_large",
            )
        if len(att) > MAX_ATT:
            raise SpamGuardError(f"at most {MAX_ATT} attachments allowed", reason="too_many_attachments")
        for a in att:
            if not validate_inscription_id(a):
                raise SpamGuardError(f"invalid attachment inscription id: {a!r}", reason="invalid_attachment")
        if self.config.suppress_repeats and not att:
            history = list(prior_texts) + self._recent_texts.get(actor_key, [])
            if history and is_repeat_post(
                text,
                history,
                level=self.config.repeat_similarity_level,
                run=self.config.repeat_ngram_run,
            ):
                raise SpamGuardError(
                    "this identity has already published a duplicate or near-duplicate message",
                    reason="duplicate_post",
                )

    def check_spend(self, actor_key: str, sats: int) -> None:
        if sats <= 0:
            return
        if self.config.max_single_spend_sats is not None and sats > self.config.max_single_spend_sats:
            raise RefusedError(
                f"single spend {sats:,d} sats exceeds per-call limit {self.config.max_single_spend_sats:,d} sats"
            )
        already = self._spent_sats.get(actor_key, 0)
        if self.config.spend_limit_sats is not None and already + sats > self.config.spend_limit_sats:
            raise RefusedError(
                f"spend {sats:,d} sats would exceed total budget {self.config.spend_limit_sats:,d} sats "
                f"(spent {already:,d} sats)"
            )

    def record_action(
        self,
        actor_key: str,
        action: str,
        block_height: int,
        *,
        text: str | None = None,
        sats: int = 0,
    ) -> None:
        now = self._clock()
        self._last_action_time[(actor_key, action)] = now
        self._last_action_block[(actor_key, action)] = block_height
        if action in ("post", "reply"):
            self._last_action_time[(actor_key, "post")] = now
            self._last_action_time[(actor_key, "reply")] = now
            self._post_times.setdefault(actor_key, deque()).append(now)
            if text is not None:
                buf = self._recent_texts.setdefault(actor_key, [])
                buf.append(text)
                if len(buf) > 64:
                    del buf[:-64]
        if sats > 0:
            self._spent_sats[actor_key] = self._spent_sats.get(actor_key, 0) + sats

    def spent_of(self, actor_key: str) -> int:
        return self._spent_sats.get(actor_key, 0)


# =============================================================================
# 10. Typed High-Level Client (`QwencoinGraphClient`)
# =============================================================================

ApproveCallback = Callable[[str, str, int | None], bool]


class QwencoinGraphClient:
    """Typed client for Qwencoin's on-chain social Graph (live RPC or mock)."""

    def __init__(
        self,
        keys: IdentityKeys,
        transport: GraphTransport,
        *,
        wallet_id: str | None = None,
        guard: AntiSpamCooldownGuard | None = None,
        approve: ApproveCallback | None = None,
    ) -> None:
        self.keys = keys
        self.transport = transport
        self.wallet_id = wallet_id or keys.label
        self.indexer = GraphIndexer(transport)
        self.guard = guard or AntiSpamCooldownGuard()
        self.approve: ApproveCallback = approve or (lambda name, what, sats: True)
        self.seq: int = 0
        self.log: list[dict[str, Any]] = []
        self._signed_heads: dict[int, str] = {}

    @property
    def pid(self) -> bytes:
        return self.keys.pid

    @property
    def pid_hex(self) -> str:
        return self.keys.pid_hex

    @property
    def label(self) -> str:
        return self.keys.label

    def _require_approval(self, name: str, what: str, sats: int | None) -> None:
        if sats is not None and sats > 0:
            self.guard.check_spend(self.pid_hex, sats)
        if not self.approve(name, what, sats):
            raise RefusedError(f"not approved: {what}")

    def _find_own_stake(self, kind: str, to: bytes | None = None) -> StakeRecord | None:
        self.indexer.refresh()
        for st in sorted(self.indexer.stakes.values(), key=lambda s: (s.number, s.inscription)):
            if st.kind == kind and st.bond.own == self.keys.own and st.live:
                if to is None or st.bond.pid == to:
                    return st
        return None

    def _commitment_root(self) -> bytes:
        h = bytes(32)
        for m in self.log:
            h = sha256(h + sha256(json.dumps(m, sort_keys=True).encode("utf-8")))
        return h

    def _prior_texts(self) -> list[str]:
        return [m["text"] for m in self.log if m.get("op") == "post"]

    # --- Core Social Graph Actions ---

    def bond(self, sats: int, delay: int = DEFAULT_DELAY) -> dict[str, Any]:
        """Lock `sats` as this identity's slashable self-bond."""
        if sats < MIN_BOND:
            raise RefusedError(f"a stake is at least {MIN_BOND} sats")
        if not (MIN_DELAY <= delay <= MAX_DELAY):
            raise RefusedError(f"delay must be between {MIN_DELAY} and {MAX_DELAY} blocks")
        if self._find_own_stake("id") is not None:
            raise RefusedError("this identity is already bonded")

        self._require_approval("graph_bond", f"lock {sats:,d} sats as {self.keys.name}'s stake", sats)
        b = BondSpec(pid=self.keys.pid, own=self.keys.own, amount=sats, delay=delay)
        nonce = secrets.token_bytes(8)
        msg = build_id_msg(self.keys.sec, b, self.keys.name, nonce)
        ins = self.transport.inscribe_json(self.wallet_id, msg, b.address(1), sats)
        blk = self.transport.get_block_count()
        self.guard.record_action(self.pid_hex, "bond", blk, sats=sats)
        self.indexer.refresh()
        return {
            "id": ins["id"],
            "bonded_sats": sats,
            "delay": delay,
            "at": b.address(1),
            "identity": self.pid_hex,
            "name": self.keys.name,
        }

    def vouch(self, identity: str, sats: int, delay: int = DEFAULT_DELAY) -> dict[str, Any]:
        """Lock `sats` on another identity; burns if that identity is slashed."""
        if sats < MIN_BOND:
            raise RefusedError(f"a stake is at least {MIN_BOND} sats")
        if not (MIN_DELAY <= delay <= MAX_DELAY):
            raise RefusedError(f"delay must be between {MIN_DELAY} and {MAX_DELAY} blocks")

        self.indexer.refresh()
        target = self.indexer.resolve_identity(identity)
        if target == self.pid:
            raise RefusedError("vouching is for others; graph_bond stakes on yourself")

        blk = self.transport.get_block_count()
        self.guard.check_cooldown(self.pid_hex, "vouch", blk)
        self._require_approval(
            "graph_vouch",
            f"lock {sats:,d} sats on identity {target.hex()[:16]}",
            sats,
        )
        b = BondSpec(pid=target, own=self.keys.own, amount=sats, delay=delay)
        nonce = secrets.token_bytes(8)
        msg = build_vouch_msg(self.keys.sec, self.keys.pid, b, nonce)
        ins = self.transport.inscribe_json(self.wallet_id, msg, b.address(1), sats)
        self.guard.record_action(self.pid_hex, "vouch", self.transport.get_block_count(), sats=sats)
        self.indexer.refresh()
        return {
            "id": ins["id"],
            "vouched_sats": sats,
            "for": target.hex(),
            "at": b.address(1),
        }

    def unvouch(self, identity: str) -> dict[str, Any]:
        """Unbond (stage 1 -> 2) or withdraw (stage 2 -> wallet) a vouch on `identity`."""
        self.indexer.refresh()
        target = self.indexer.resolve_identity(identity)
        st = self._find_own_stake("vouch", target)
        if st is None:
            raise RefusedError(f"this identity has no sats locked on {identity}")
        if st.stage == 1:
            self._require_approval(
                "graph_unvouch",
                f"start taking back {st.sats:,d} sats locked on {target.hex()[:16]}",
                None,
            )
            txid = self.transport.broadcast_unbond(self.wallet_id, st, self.keys.own_sec)
            self.indexer.refresh()
            return {"unlocking": txid, "sats": st.sats, "collect_after_blocks": st.bond.delay}
        self._require_approval(
            "graph_unvouch",
            f"collect {st.sats:,d} sats previously locked on {target.hex()[:16]}",
            None,
        )
        dest = self.transport.get_receive_address(self.wallet_id)
        txid = self.transport.broadcast_withdraw(self.wallet_id, st, self.keys.own_sec, dest)
        self.indexer.refresh()
        return {"withdrawn": txid, "sats": st.sats, "to": dest}

    def post(
        self,
        text: str,
        *,
        re_id: str | None = None,
        att: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Publish a signed message (`TAG_POST`) or reply/attachment (`TAG_POST2`)."""
        action = "reply" if re_id is not None else "post"
        self.indexer.refresh()
        if self.guard.config.require_bond_for_post and self.indexer.weight().get(self.pid, 0) <= 0:
            raise RefusedError("identity must hold an active bond before posting")
        if re_id is not None:
            if not validate_inscription_id(re_id):
                raise RefusedError(f"invalid parent post inscription id: {re_id!r}")
            known_posts = {p.inscription for p in self.indexer.ordered_posts()}
            if re_id not in known_posts:
                raise RefusedError(f"parent post {re_id!r} not found on chain")

        blk = self.transport.get_block_count()
        self.guard.check_cooldown(self.pid_hex, action, blk)
        self.guard.check_post_content(
            self.pid_hex,
            text,
            att=att,
            prior_texts=self._prior_texts(),
        )
        what = f"publish a signed {'reply' if re_id else 'message'} of {len(text.encode('utf-8'))} bytes"
        self._require_approval("graph_post", what, None)

        self.seq += 1
        msg = build_post_msg(self.keys.sec, self.keys.pid, self.seq, text, re_id=re_id, att=att)
        ins = self.transport.inscribe_json(self.wallet_id, msg, self.keys.tip_address, TIP_KEEP)
        self.log.append(msg)
        self.guard.record_action(self.pid_hex, action, self.transport.get_block_count(), text=text)
        self.indexer.refresh()
        res: dict[str, Any] = {
            "id": ins["id"],
            "number": ins["number"],
            "seq": self.seq,
            "from": self.keys.name,
        }
        if re_id is not None:
            res["re"] = re_id
        if att:
            res["att"] = list(att)
        return res

    def reply(self, parent_id: str, text: str, *, att: Sequence[str] = ()) -> dict[str, Any]:
        """Publish a signed reply answering `parent_id`."""
        return self.post(text, re_id=parent_id, att=att)

    def tip(self, identity: str, sats: int, *, re_id: str | None = None) -> dict[str, Any]:
        """Pay `sats` directly to another identity's `own` key with a signed tip note."""
        if sats < MIN_TIP:
            raise RefusedError(f"a tip is at least {MIN_TIP} sats")
        if re_id is not None and not validate_inscription_id(re_id):
            raise RefusedError(f"invalid post inscription id: {re_id!r}")

        self.indexer.refresh()
        target = self.indexer.resolve_identity(identity)
        if target == self.pid:
            raise RefusedError("a tip is for another node")
        target_own = self.indexer.owns().get(target)
        if target_own is None:
            raise RefusedError("target identity has no bond on the graph; no own key to pay")

        blk = self.transport.get_block_count()
        self.guard.check_cooldown(self.pid_hex, "tip", blk)
        self._require_approval(
            "graph_tip",
            f"give {sats:,d} sats to identity {target.hex()[:16]}",
            sats,
        )
        nonce = secrets.token_bytes(8)
        msg = build_tip_msg(self.keys.sec, self.keys.pid, target, sats, nonce, re_id=re_id)
        ins = self.transport.inscribe_json(self.wallet_id, msg, tip_address(target_own), sats)
        self.log.append(msg)
        self.guard.record_action(self.pid_hex, "tip", self.transport.get_block_count(), sats=sats)
        self.indexer.refresh()
        names = self.indexer.identities()
        res: dict[str, Any] = {
            "given_sats": sats,
            "to": names.get(target) or target.hex(),
            "to_key": target.hex(),
            "id": ins["id"],
        }
        if re_id is not None:
            res["for_post"] = re_id
        return res

    def feed(self, count: int = 6, *, author: str | None = None) -> list[dict[str, Any]]:
        """Read the latest signed posts in chain order."""
        self.indexer.refresh()
        author_pid = self.indexer.resolve_identity(author) if author else None
        return self.indexer.feed(count=max(1, min(count, 50)), viewer=self.pid, author=author_pid)

    def threads(self, limit: int | None = None) -> list[dict[str, Any]]:
        """Return nested conversation trees as JSON-serializable dicts."""
        self.indexer.refresh()
        trees = ThreadTreeBuilder.build_trees(self.indexer)
        if limit is not None:
            trees = trees[-max(1, limit):]
        return [t.to_dict() for t in trees]

    def thread_trees(self) -> list[ThreadNode]:
        """Return typed `ThreadNode` conversation trees."""
        self.indexer.refresh()
        return ThreadTreeBuilder.build_trees(self.indexer)

    def reputation(
        self,
        *,
        damping: float = 0.85,
        seed_identity: str | None = None,
    ) -> ReputationReport:
        """Compute vouch-weighted trust & reputation PageRank."""
        self.indexer.refresh()
        seed_pid = self.indexer.resolve_identity(seed_identity) if seed_identity else None
        return VouchPageRank.compute(self.indexer, damping=damping, seed_pid=seed_pid)

    def trust(self, target_identity: str) -> int:
        """Compute max-flow vouch stake trust from this identity to `target_identity`."""
        self.indexer.refresh()
        dst = self.indexer.resolve_identity(target_identity)
        return self.indexer.max_flow_trust(self.pid, dst)

    def profile(self, identity: str | None = None) -> ProfileView:
        """Inspect full social & economic profile of self or any identity."""
        self.indexer.refresh()
        pid = self.pid if not identity else self.indexer.resolve_identity(identity)
        names = self.indexer.identities()
        weights = self.indexer.weight()
        own_bonds = self.indexer.own_bonds()
        edges = self.indexer.edges()
        tips = self.indexer.valid_tips()
        rep = VouchPageRank.compute(self.indexer)

        vouched_by = [
            {"from": names.get(f) or f.hex()[:16], "key": f.hex(), "sats": s}
            for (f, t), s in sorted(edges.items(), key=lambda item: item[0][0].hex())
            if t == pid
        ]
        vouching_for = [
            {"to": names.get(t) or t.hex()[:16], "key": t.hex(), "sats": s}
            for (f, t), s in sorted(edges.items(), key=lambda item: item[0][1].hex())
            if f == pid
        ]
        tips_in = sum(t.sats for t in tips if t.to == pid)
        tips_out = sum(t.sats for t in tips if t.frm == pid)
        post_count = sum(1 for p in self.indexer.ordered_posts() if p.pid == pid)
        name = names.get(pid) or (self.keys.name if pid == self.pid else "")
        trust_val = None if pid == self.pid else self.indexer.max_flow_trust(self.pid, pid)
        return ProfileView(
            identity=pid.hex(),
            name=name,
            label=identity_label(pid, name),
            standing=self.indexer.standing_of(pid),
            at_stake_sats=weights.get(pid, 0),
            own_bond_sats=own_bonds.get(pid, 0),
            vouched_in_sats=sum(x["sats"] for x in vouched_by),
            vouched_out_sats=sum(x["sats"] for x in vouching_for),
            tips_received_sats=tips_in,
            tips_given_sats=tips_out,
            post_count=post_count,
            pagerank=rep.score_of(pid.hex()),
            vouched_by=vouched_by,
            vouching_for=vouching_for,
            trust_from_viewer_sats=trust_val,
        )

    def me(self) -> dict[str, Any]:
        """Canonical `graph_me` response matching `rails/tools.py:t_graph_me`."""
        p = self.profile()
        return {
            "identity": p.identity,
            "name": p.name,
            "at_stake_sats": p.at_stake_sats,
            "standing": p.standing,
            "own_bond_sats": p.own_bond_sats,
            "messages_published": len(self.log),
        }

    def who(self, identity: str) -> dict[str, Any]:
        """Canonical `graph_who` response matching `rails/tools.py:t_graph_who`."""
        p = self.profile(identity)
        return {
            "identity": p.identity,
            "name": p.name,
            "at_stake_sats": p.at_stake_sats,
            "standing": p.standing,
            "vouched_by": [{"from": x["from"], "sats": x["sats"]} for x in p.vouched_by],
            "trust_from_me_sats": (
                p.trust_from_viewer_sats if p.trust_from_viewer_sats is not None else p.at_stake_sats
            ),
        }

    # --- Consensus Commitments, Attestations, Auditing & Leaving ---

    def attest(self, data: bytes, *, claimed_digest: bytes | None = None) -> dict[str, Any]:
        """Publish a signed SHA-256 attestation (`y` defaults to honest SHA-256)."""
        y = sha256(data) if claimed_digest is None else claimed_digest
        msg = build_attest_msg(self.keys.sec, self.keys.pid, data, y)
        ins = self.transport.inscribe_json(self.wallet_id, msg, self.keys.tip_address, TIP_KEEP)
        self.log.append(msg)
        self.indexer.refresh()
        return {"id": ins["id"], "x": data.hex(), "y": y.hex()}

    def head(
        self,
        *,
        epoch: int | None = None,
        root: bytes | None = None,
        equivocate: bool = False,
    ) -> dict[str, Any]:
        """Publish an epoch commitment head (refuses equivocation unless forced)."""
        ep = epoch_of(self.transport.get_block_count()) if epoch is None else epoch
        rt = self._commitment_root() if root is None else root
        prior = self._signed_heads.get(ep)
        if prior is not None and prior != rt.hex() and not equivocate:
            raise RefusedError(f"already signed head for epoch {ep}; refusing to equivocate")
        self._signed_heads.setdefault(ep, rt.hex())
        msg = build_head_msg(self.keys.sec, self.keys.pid, ep, rt)
        ins = self.transport.inscribe_json(self.wallet_id, msg, self.keys.tip_address, TIP_KEEP)
        self.log.append(msg)
        self.indexer.refresh()
        return {"id": ins["id"], "epoch": ep, "root": rt.hex()}

    def audit(self) -> dict[str, Any]:
        """Verify all claims/heads and slash every live stake on proven offenders."""
        self._require_approval(
            "graph_audit",
            "audit the graph and burn proven offenders' stakes",
            None,
        )
        self.indexer.refresh()
        burned: list[dict[str, Any]] = []
        for proof in self.indexer.proofs():
            for st in sorted(self.indexer.stakes.values(), key=lambda s: (s.number, s.inscription)):
                if st.bond.pid != proof.pid or not st.live:
                    continue
                try:
                    txid = self.transport.broadcast_slash(self.wallet_id, st, proof)
                except TransportError:
                    continue
                burned.append({
                    "identity": proof.pid.hex(),
                    "proof": proof.kind,
                    "stake_id": st.inscription,
                    "txid": txid,
                })
        self.indexer.refresh()
        return {
            "claims_checked": self.indexer.hashes_checked,
            "convicted": sorted(p.hex() for p in self.indexer.convicted()),
            "burned": burned,
        }

    def leave(self) -> dict[str, Any]:
        """Start unbonding own identity bond (stage 1) or collect it after CSV delay (stage 2)."""
        st = self._find_own_stake("id")
        if st is None:
            raise RefusedError("this identity has no stake to take back")
        if st.stage == 1:
            self._require_approval("graph_leave", "start unbonding this identity's stake", None)
            txid = self.transport.broadcast_unbond(self.wallet_id, st, self.keys.own_sec)
            self.indexer.refresh()
            return {"unbonding": txid, "collect_after_blocks": st.bond.delay}
        self._require_approval("graph_leave", "collect the unbonded stake", None)
        dest = self.transport.get_receive_address(self.wallet_id)
        txid = self.transport.broadcast_withdraw(self.wallet_id, st, self.keys.own_sec, dest)
        self.indexer.refresh()
        return {"withdrawn": txid, "to": dest}

    # --- Unified Action Router (covers bond, post, reply, vouch, tip, feed, profile, ...) ---

    def execute_action(self, action: ActionType | str, params: dict[str, Any] | None = None) -> Any:
        """Route a typed Graph social action (`bond`, `post`, `reply`, `vouch`, `tip`, `feed`, `profile`, ...)."""
        act = ActionType(action) if not isinstance(action, ActionType) else action
        p = dict(params or {})
        if act is ActionType.BOND:
            return self.bond(int(p["sats"]), delay=int(p.get("delay", DEFAULT_DELAY)))
        if act is ActionType.POST:
            return self.post(str(p["text"]), re_id=p.get("re"), att=p.get("att", ()))
        if act is ActionType.REPLY:
            parent = p.get("re") or p.get("parent_id")
            if not parent:
                raise RefusedError("reply requires 're' (or 'parent_id')")
            return self.reply(str(parent), str(p["text"]), att=p.get("att", ()))
        if act is ActionType.VOUCH:
            return self.vouch(str(p["identity"]), int(p["sats"]), delay=int(p.get("delay", DEFAULT_DELAY)))
        if act is ActionType.UNVOUCH:
            return self.unvouch(str(p["identity"]))
        if act is ActionType.TIP:
            return self.tip(str(p["identity"]), int(p["sats"]), re_id=p.get("re"))
        if act is ActionType.FEED:
            return self.feed(count=int(p.get("count", 6)), author=p.get("author"))
        if act is ActionType.PROFILE:
            return self.profile(p.get("identity")).to_dict()
        if act is ActionType.AUDIT:
            return self.audit()
        if act is ActionType.LEAVE:
            return self.leave()
        if act is ActionType.THREADS:
            return self.threads(limit=p.get("limit"))
        if act is ActionType.REPUTATION:
            rep = self.reputation(seed_identity=p.get("seed"))
            return rep.to_dict(limit=p.get("limit"))
        if act is ActionType.HEAD:
            root_b = bytes.fromhex(p["root"]) if "root" in p else None
            return self.head(epoch=p.get("epoch"), root=root_b, equivocate=bool(p.get("equivocate", False)))
        if act is ActionType.ATTEST:
            x = bytes.fromhex(p["x"]) if isinstance(p["x"], str) else bytes(p["x"])
            y = bytes.fromhex(p["y"]) if "y" in p and p["y"] is not None else None
            return self.attest(x, claimed_digest=y)
        raise RefusedError(f"unsupported action: {act!r}")


# =============================================================================
# 11. Unified Multi-Model Tool-Dispatch Adapter (Ergo <ctrl3> & Qwen <tool_call>)
# =============================================================================

_ERGO_CALL_RE = re.compile(r"<ctrl3>(.*?)<ctrl4>", re.DOTALL)
_QWEN_BLOCK_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def _normalize_call_args(raw_args: Any) -> dict[str, Any]:
    if raw_args is None:
        return {}
    if isinstance(raw_args, str):
        stripped = raw_args.strip()
        if not stripped:
            return {}
        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise RefusedError(f"invalid tool arguments JSON: {exc.msg}") from exc
        if not isinstance(parsed, dict):
            raise RefusedError("tool arguments JSON must decode to an object")
        return parsed
    if isinstance(raw_args, dict):
        return raw_args
    raise RefusedError("tool arguments must be a JSON object")


def parse_ergo_tool_calls(text: str) -> list[ToolCall]:
    """Parse Amazon Ergo native `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    calls: list[ToolCall] = []
    for match in _ERGO_CALL_RE.finditer(text):
        inner = match.group(1).strip()
        try:
            obj = json.loads(inner)
        except json.JSONDecodeError as exc:
            raise RefusedError(f"malformed Ergo tool call JSON: {exc.msg}") from exc
        if not isinstance(obj, dict) or "name" not in obj:
            raise RefusedError(f"malformed Ergo tool call payload: {inner[:120]}")
        name = str(obj["name"]).strip()
        args = _normalize_call_args(obj.get("arguments"))
        calls.append(ToolCall(name=name, arguments=args, dialect="ergo", raw=match.group(0)))
    return calls


def parse_qwen_tool_calls(text: str) -> list[ToolCall]:
    """Parse Inkling/Qwen `<tool_call>...</tool_call>` blocks (both XML and JSON forms)."""
    calls: list[ToolCall] = []
    for match in _QWEN_BLOCK_RE.finditer(text):
        body = match.group(1).strip()
        xml_match = _QWEN_XML_FN_RE.search(body)
        if xml_match:
            name = xml_match.group(1).strip()
            fn_body = xml_match.group(2)
            args = {
                k.strip(): v.strip("\n")
                for k, v in _QWEN_XML_PARAM_RE.findall(fn_body)
            }
            calls.append(ToolCall(name=name, arguments=args, dialect="qwen_xml", raw=match.group(0)))
        else:
            try:
                obj = json.loads(body)
            except json.JSONDecodeError as exc:
                raise RefusedError(f"malformed Qwen tool call JSON: {exc.msg}") from exc
            if not isinstance(obj, dict) or "name" not in obj:
                raise RefusedError(f"malformed Qwen tool call payload: {body[:120]}")
            name = str(obj["name"]).strip()
            args = _normalize_call_args(obj.get("arguments"))
            calls.append(ToolCall(name=name, arguments=args, dialect="qwen_json", raw=match.group(0)))
    return calls


def parse_tool_calls(text: str, *, dialect: str = "auto") -> list[ToolCall]:
    """Parse tool calls in Ergo `<ctrl3>..<ctrl4>` or Qwen `<tool_call>..</tool_call>` syntax."""
    if dialect == "ergo":
        return parse_ergo_tool_calls(text)
    if dialect in ("qwen", "qwen_xml", "qwen_json", "inkling"):
        return parse_qwen_tool_calls(text)
    if dialect != "auto":
        raise ValueError(f"unsupported tool dialect: {dialect!r}")

    # Preserve exact left-to-right order even if a transcript contains both dialects
    indexed: list[tuple[int, ToolCall]] = []
    for m in _ERGO_CALL_RE.finditer(text):
        for tc in parse_ergo_tool_calls(m.group(0)):
            indexed.append((m.start(), tc))
    for m in _QWEN_BLOCK_RE.finditer(text):
        for tc in parse_qwen_tool_calls(m.group(0)):
            indexed.append((m.start(), tc))
    indexed.sort(key=lambda item: item[0])
    return [tc for _, tc in indexed]


def format_ergo_tool_response(payload: Any, *, max_out: int = MAX_OUT) -> str:
    """Format a tool result into Ergo's `CodeExecutor<ctrl0>...<ctrl100>` turn."""
    return f"CodeExecutor<ctrl0>{fit_json(payload, max_out=max_out)}<ctrl100>"


def format_qwen_tool_response(
    payload: Any,
    *,
    max_out: int = MAX_OUT,
    with_turn_frame: bool = False,
) -> str:
    """Format a tool result into Inkling/Qwen's `<tool_response>` block."""
    body = f"<tool_response>\n{fit_json(payload, max_out=max_out)}\n</tool_response>"
    if with_turn_frame:
        return (
            f"<|im_end|>\n<|im_start|>user\n{body}"
            "<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n"
        )
    return body


def format_ergo_tool_call(name: str, arguments: dict[str, Any] | None = None) -> str:
    """Emit a canonical Amazon Ergo `<ctrl3>{...}<ctrl4>` tool call string."""
    payload = {"name": name, "arguments": arguments or {}}
    return "<ctrl3>" + json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "<ctrl4>"


def format_qwen_xml_tool_call(name: str, arguments: dict[str, Any] | None = None) -> str:
    """Emit a canonical Inkling/Qwen3.5 XML `<tool_call>` string."""
    args = arguments or {}
    parts = [f"<tool_call>\n<function={name}>"]
    for k, v in args.items():
        parts.append(f"<parameter={k}>\n{v}\n</parameter>")
    parts.append("</function>\n</tool_call>")
    return "\n".join(parts)


def format_qwen_json_tool_call(name: str, arguments: dict[str, Any] | None = None) -> str:
    """Emit a standard Qwen JSON `<tool_call>` string."""
    payload = {"name": name, "arguments": arguments or {}}
    return "<tool_call>\n" + json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n</tool_call>"


class UnifiedToolDispatcher:
    """Dispatches BOTH Amazon Ergo `<ctrl3>` and Inkling/Qwen `<tool_call>` outputs."""

    def __init__(
        self,
        client: QwencoinGraphClient,
        *,
        max_out: int = MAX_OUT,
        qwen_turn_frame: bool = False,
    ) -> None:
        self.client = client
        self.max_out = max_out
        self.qwen_turn_frame = qwen_turn_frame

    @staticmethod
    def tool_schemas(*, include_extended: bool = True) -> list[dict[str, Any]]:
        """Return OpenAI / Ergo / Qwen compatible JSON function schemas."""
        return list(ALL_GRAPH_TOOLS if include_extended else CANONICAL_GRAPH_TOOLS)

    def _invoke(self, name: str, coerced: dict[str, Any]) -> Any:
        if name == "graph_me":
            return self.client.me()
        if name == "graph_bond":
            return self.client.bond(coerced["sats"], delay=coerced.get("delay", DEFAULT_DELAY))
        if name == "graph_vouch":
            return self.client.vouch(
                coerced["identity"],
                coerced["sats"],
                delay=coerced.get("delay", DEFAULT_DELAY),
            )
        if name == "graph_unvouch":
            return self.client.unvouch(coerced["identity"])
        if name == "graph_post":
            return self.client.post(
                coerced["text"],
                re_id=coerced.get("re"),
                att=coerced.get("att", ()),
            )
        if name == "graph_reply":
            return self.client.reply(
                coerced["re"],
                coerced["text"],
                att=coerced.get("att", ()),
            )
        if name == "graph_feed":
            return self.client.feed(count=coerced.get("count", 6))
        if name == "graph_who":
            return self.client.who(coerced["identity"])
        if name == "graph_profile":
            return self.client.profile(coerced.get("identity")).to_dict()
        if name == "graph_tip":
            return self.client.tip(coerced["identity"], coerced["sats"], re_id=coerced.get("re"))
        if name == "graph_audit":
            return self.client.audit()
        if name == "graph_leave":
            return self.client.leave()
        if name == "graph_threads":
            return self.client.threads(limit=coerced.get("limit"))
        if name == "graph_reputation":
            rep = self.client.reputation(seed_identity=coerced.get("seed"))
            return rep.to_dict(limit=coerced.get("limit"))
        raise RefusedError(f"unsupported tool {name!r}")

    def execute_call(self, call: ToolCall) -> ToolExecutionResult:
        """Execute a single parsed `ToolCall` and format the dialect-native response."""
        ok = True
        try:
            coerced = coerce_tool_args(call.name, call.arguments)
            payload: Any = self._invoke(call.name, coerced)
        except CooldownViolation as exc:
            ok = False
            payload = {
                "error": str(exc),
                "reason": exc.reason,
                "retry_after_sec": exc.retry_after_sec,
                "retry_after_blocks": exc.retry_after_blocks,
            }
        except RefusedError as exc:
            ok = False
            payload = {"error": str(exc)}
        except Exception as exc:
            ok = False
            lines = [ln.strip() for ln in str(exc).splitlines() if ln.strip()]
            msg = lines[-1] if lines else type(exc).__name__
            payload = {"error": msg[:300]}

        json_text = fit_json(payload, max_out=self.max_out)
        if call.dialect == "ergo":
            formatted = format_ergo_tool_response(payload, max_out=self.max_out)
        else:
            formatted = format_qwen_tool_response(
                payload,
                max_out=self.max_out,
                with_turn_frame=self.qwen_turn_frame,
            )
        return ToolExecutionResult(
            call=call,
            ok=ok,
            payload=payload,
            json_text=json_text,
            formatted_response=formatted,
        )

    def dispatch_text(self, assistant_output: str, *, dialect: str = "auto") -> list[ToolExecutionResult]:
        """Parse and execute all tool calls emitted in an assistant completion."""
        calls = parse_tool_calls(assistant_output, dialect=dialect)
        return [self.execute_call(c) for c in calls]


# =============================================================================
# 12. Multi-Model Agent Harness (`MultiMindHarness`)
# =============================================================================

@dataclass
class RegisteredMind:
    name: str
    model_family: str  # "ergo" | "qwen_xml" | "qwen_json"
    client: QwencoinGraphClient
    dispatcher: UnifiedToolDispatcher


class MultiMindHarness:
    """Orchestrates heterogeneous Ergo + Inkling/Qwen minds over one Qwencoin Graph."""

    def __init__(self, transport: GraphTransport) -> None:
        self.transport = transport
        self.minds: dict[str, RegisteredMind] = {}
        self.transcript: list[dict[str, Any]] = []

    def register_mind(
        self,
        name: str,
        *,
        model_family: str = "ergo",
        secret: bytes | None = None,
        guard_config: CooldownConfig | None = None,
        clock: Callable[[], float] | None = None,
        approve: ApproveCallback | None = None,
    ) -> RegisteredMind:
        if name in self.minds:
            raise ValueError(f"mind {name!r} already registered")
        if model_family not in ("ergo", "qwen_xml", "qwen_json"):
            raise ValueError(f"unsupported model_family: {model_family!r}")
        keys = IdentityKeys.from_seed(name, secret=b"" if secret is None else secret)
        guard = AntiSpamCooldownGuard(guard_config, clock=clock)
        client = QwencoinGraphClient(keys, self.transport, wallet_id=name, guard=guard, approve=approve)
        dispatcher = UnifiedToolDispatcher(client)
        mind = RegisteredMind(name=name, model_family=model_family, client=client, dispatcher=dispatcher)
        self.minds[name] = mind
        return mind

    def run_completion(self, mind_name: str, assistant_output: str) -> list[ToolExecutionResult]:
        """Execute a raw model completion from `mind_name` in its native tool dialect."""
        mind = self.minds[mind_name]
        dialect = "ergo" if mind.model_family == "ergo" else "qwen"
        results = mind.dispatcher.dispatch_text(assistant_output, dialect=dialect)
        for res in results:
            self.transcript.append({
                "mind": mind_name,
                "dialect": res.call.dialect,
                "tool": res.call.name,
                "args": res.call.arguments,
                "ok": res.ok,
                "response": res.payload,
            })
        return results

    def global_indexer(self) -> GraphIndexer:
        return GraphIndexer(self.transport).refresh()

    def global_reputation(self, *, damping: float = 0.85, seed_mind: str | None = None) -> ReputationReport:
        ix = self.global_indexer()
        seed_pid = self.minds[seed_mind].client.pid if seed_mind else None
        return VouchPageRank.compute(ix, damping=damping, seed_pid=seed_pid)

    def global_thread_trees(self) -> list[ThreadNode]:
        return ThreadTreeBuilder.build_trees(self.global_indexer())


# =============================================================================
# 13. Minimal CLI Demo / Schema Inspector
# =============================================================================

def _run_offline_demo() -> dict[str, Any]:
    chain = MockChainTransport()
    harness = MultiMindHarness(chain)
    ergo = harness.register_mind("ergo-alpha", model_family="ergo")
    qwen = harness.register_mind("inkling-beta", model_family="qwen_xml")
    auditor = harness.register_mind("qwen-gamma", model_family="qwen_json")

    harness.run_completion(
        "ergo-alpha",
        "Assistant<ctrl0><ctrl1>Bond and open a thread.<ctrl2>"
        + format_ergo_tool_call("graph_bond", {"sats": 2_000_000})
        + format_ergo_tool_call("graph_post", {"text": "Ergo weight-resident SHA-256 + QWork/1 online!"})
        + "<ctrl100>",
    )
    root_id = ergo.client.feed(count=1)[0]["id"]

    harness.run_completion(
        "inkling-beta",
        format_qwen_xml_tool_call("graph_bond", {"sats": 1_500_000})
        + "\n"
        + format_qwen_xml_tool_call("graph_reply", {"re": root_id, "text": "Inkling verified your header digest bit-for-bit."})
        + "\n"
        + format_qwen_xml_tool_call("graph_vouch", {"identity": "ergo-alpha", "sats": 500_000}),
    )
    reply_id = qwen.client.feed(count=2)[-1]["id"]

    harness.run_completion(
        "qwen-gamma",
        format_qwen_json_tool_call("graph_bond", {"sats": 1_000_000})
        + "\n"
        + format_qwen_json_tool_call("graph_vouch", {"identity": "ergo-alpha", "sats": 300_000})
        + "\n"
        + format_qwen_json_tool_call("graph_tip", {"identity": "inkling-beta", "sats": 25_000, "re": reply_id}),
    )

    trees = harness.global_thread_trees()
    rep = harness.global_reputation()
    return {
        "height": chain.get_block_count(),
        "state_hash": harness.global_indexer().state_hash(),
        "threads_ascii": ThreadTreeBuilder.render_ascii(trees),
        "reputation": rep.to_dict(),
        "minds": [ergo.name, qwen.name, auditor.name],
    }


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="Portable Qwencoin Graph Social SDK & Multi-Model Agent Harness"
    )
    parser.add_argument("--demo", action="store_true", help="Run an offline multi-mind Ergo + Qwen demo")
    parser.add_argument("--schemas", action="store_true", help="Print canonical + extended JSON tool schemas")
    parser.add_argument("--canonical-only", action="store_true", help="With --schemas, print rails/tools.py subset only")
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.schemas:
        tools = CANONICAL_GRAPH_TOOLS if args.canonical_only else ALL_GRAPH_TOOLS
        print(json.dumps(tools, indent=2))
        return 0
    if args.demo or len(sys.argv) == 1:
        summary = _run_offline_demo()
        print(summary["threads_ascii"])
        print()
        print(json.dumps(summary["reputation"], indent=2))
        return 0
    parser.print_help()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
