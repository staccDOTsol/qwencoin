"""Shared covenant program library for the Qwencoin Fork SDK (`qwfork`).

Every covenant family here compiles to inspectable, deterministic Bitcoin /
Bitcoin Inquisition v29.4 script primitives (Taproot script trees, leaf scripts,
opcodes, control blocks, BIP119 CTV template hashes, BIP348 CSFS attestations,
and canonical commitment hashes) with ZERO third-party dependencies.

Design invariants:
  - Python 3.10+ standard library ONLY.
  - Pure proposal and verification: compiles unsigned script/witness templates
    and verifies invariants; NEVER auto-signs or auto-broadcasts.
  - Zero opaque operator keys anywhere (`operator_key_present: False`).
  - Explicit `required_opcodes` on every covenant; `check_compatibility()` and
    `compile_covenant(..., fork_rules=...)` REJECT compiling or deploying on a
    fork whose ruleset does not activate all required opcodes.

Supported covenant families (`COVENANT_FAMILIES`):
  1. `bonds_and_vouches` — Taproot burn-on-equivocation / false-attestation
     bond and peer vouch (matches `graph/covenant.py` byte-for-byte; burns to
     unspendable `OP_RETURN` so nobody profits from slashing; separates post,
     bond, and vouch cleanly).
  2. `launches` — FUN dual-curve (BTC + QWEN) launch covenant enforcing per-block
     payment obligations to drawn holders, zero premint, and dual BTC+QWEN
     anchor commitments.
  3. `perps` — Zero-custody covenant perpetual contract (matches
     `tools/covenant_perp.py` byte-for-byte: MuSig2 internal key, `OP_CSFS`
     oracle price attestation, `OP_CTV` discrete payout tree, `OP_CSV`+`OP_CTV`
     atomic mutual timeout refund, replayable funding/margin math).
  4. `swaps` — Cross-chain HTLC atomic swap covenant (SHA-256 hashlock +
     `OP_CLTV`/`OP_CSV` refund timelock, initiator & responder legs with
     Nash-safe timelock ordering `T_a > T_b`, preimage verification).
  5. `pegs` — Sovereign asset peg covenant (XAU/XAG/XPT/XPD/XCU/USD/JPY/CNY)
     bound to BTC + QWEN genesis anchors, oracle feed pubkey via `OP_CSFS`,
     `OP_CTV` mint/redeem settlement, `OP_CSV` timeout refund, NUMS internal key.
"""
from __future__ import annotations

import hashlib
import json
import re
import struct
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple


# ------------------------------------------------------------------ Exceptions & Constants
class CovenantError(ValueError):
    """Raised when covenant parameters, scripts, or invariants are invalid."""


class IncompatibleForkError(CovenantError):
    """Raised when a fork's active ruleset lacks required opcodes for a covenant."""


COVENANT_FAMILIES: Tuple[str, ...] = (
    "bonds_and_vouches",
    "launches",
    "perps",
    "swaps",
    "pegs",
)

DEFAULT_INQUISITION_OPCODES: Tuple[str, ...] = (
    "OP_CTV",
    "OP_CSFS",
    "OP_CAT",
    "OP_APO",
    "OP_INTERNALKEY",
    "OP_TXHASH",
    "OP_TEMPLATEHASH",
)

# Exact Bitcoin Core / BIP341 NUMS point (`key.H_POINT` in `graph/covenant.py`)
NUMS_XONLY_HEX = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
NUMS_XONLY = bytes.fromhex(NUMS_XONLY_HEX)

LEAF_VERSION_TAPSCRIPT = 0xC0

# Exact QWG bond/vouch wire constants (matches `graph/covenant.py` & `graph/protocol.py`)
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"
DEFAULT_SEQ = 0xFFFFFFFD
DEFAULT_BOND_FEE = 1000
MIN_BOND_SATS = 100_000
MIN_BOND_DELAY = 6
MAX_BOND_DELAY = 0xFFFF
MAX_HASH_ATTEST_X = 80
COIN = 100_000_000
BPS_DENOM = 10_000

# Exact Bitcoin / Bitcoin Inquisition v29.4 opcode byte table
OP_0 = 0x00
OP_1 = 0x51
OP_2 = 0x52
OP_IF = 0x63
OP_ELSE = 0x67
OP_ENDIF = 0x68
OP_VERIFY = 0x69
OP_RETURN = 0x6A
OP_TOALTSTACK = 0x6B
OP_FROMALTSTACK = 0x6C
OP_2DUP = 0x6E
OP_DROP = 0x75
OP_DUP = 0x76
OP_ROT = 0x7B
OP_SWAP = 0x7C
OP_TUCK = 0x7D
OP_CAT = 0x7E
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NOT = 0x91
OP_SHA256 = 0xA8
OP_HASH160 = 0xA9
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CHECKLOCKTIMEVERIFY = 0xB1
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_CHECKTEMPLATEVERIFY = 0xB3
OP_CHECKSIGADD = 0xBA
OP_TXHASH = 0xBD
OP_INTERNALKEY = 0xCB
OP_CHECKSIGFROMSTACK = 0xCC
OP_TEMPLATEHASH = 0xCE

OPCODE_BYTES: Dict[str, int] = {
    "OP_0": OP_0,
    "OP_1": OP_1,
    "OP_2": OP_2,
    "OP_IF": OP_IF,
    "OP_ELSE": OP_ELSE,
    "OP_ENDIF": OP_ENDIF,
    "OP_VERIFY": OP_VERIFY,
    "OP_RETURN": OP_RETURN,
    "OP_TOALTSTACK": OP_TOALTSTACK,
    "OP_FROMALTSTACK": OP_FROMALTSTACK,
    "OP_2DUP": OP_2DUP,
    "OP_DROP": OP_DROP,
    "OP_DUP": OP_DUP,
    "OP_ROT": OP_ROT,
    "OP_SWAP": OP_SWAP,
    "OP_TUCK": OP_TUCK,
    "OP_CAT": OP_CAT,
    "OP_SIZE": OP_SIZE,
    "OP_EQUAL": OP_EQUAL,
    "OP_EQUALVERIFY": OP_EQUALVERIFY,
    "OP_NOT": OP_NOT,
    "OP_SHA256": OP_SHA256,
    "OP_HASH160": OP_HASH160,
    "OP_CHECKSIG": OP_CHECKSIG,
    "OP_CHECKSIGVERIFY": OP_CHECKSIGVERIFY,
    "OP_CLTV": OP_CHECKLOCKTIMEVERIFY,
    "OP_CSV": OP_CHECKSEQUENCEVERIFY,
    "OP_CTV": OP_CHECKTEMPLATEVERIFY,
    "OP_CHECKSIGADD": OP_CHECKSIGADD,
    "OP_TXHASH": OP_TXHASH,
    "OP_INTERNALKEY": OP_INTERNALKEY,
    "OP_CSFS": OP_CHECKSIGFROMSTACK,
    "OP_TEMPLATEHASH": OP_TEMPLATEHASH,
}

OPCODE_ALIASES: Dict[str, str] = {
    "OP_CHECKTEMPLATEVERIFY": "OP_CTV",
    "CTV": "OP_CTV",
    "BIP119": "OP_CTV",
    "OP_CHECKSIGFROMSTACK": "OP_CSFS",
    "CSFS": "OP_CSFS",
    "BIP348": "OP_CSFS",
    "OP_CHECKSEQUENCEVERIFY": "OP_CSV",
    "CSV": "OP_CSV",
    "BIP112": "OP_CSV",
    "OP_CHECKLOCKTIMEVERIFY": "OP_CLTV",
    "CLTV": "OP_CLTV",
    "BIP65": "OP_CLTV",
    "OP_ANYPREVOUT": "OP_APO",
    "OP_ANYPREVOUTANYSCRIPT": "OP_APO",
    "APO": "OP_APO",
    "BIP118": "OP_APO",
    "TEMPLATEHASH": "OP_TEMPLATEHASH",
    "TXHASH": "OP_TXHASH",
    "OP_CSA": "OP_CHECKSIGADD",
    "BIP341": "OP_TAPROOT",
    "BIP342": "OP_TAPROOT",
    "TAPROOT": "OP_TAPROOT",
    "TAPSCRIPT": "OP_TAPROOT",
    "BIP141": "OP_SEGWIT",
    "SEGWIT": "OP_SEGWIT",
}

BASE_LEGACY_OPCODES: Tuple[str, ...] = (
    "OP_0", "OP_1", "OP_2", "OP_IF", "OP_ELSE", "OP_ENDIF", "OP_VERIFY", "OP_RETURN",
    "OP_TOALTSTACK", "OP_FROMALTSTACK", "OP_2DUP", "OP_DROP", "OP_DUP", "OP_ROT",
    "OP_SWAP", "OP_TUCK", "OP_SIZE", "OP_EQUAL", "OP_EQUALVERIFY", "OP_NOT",
    "OP_SHA256", "OP_HASH160", "OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CLTV", "OP_CSV",
)

SEGWIT_OPCODES: Tuple[str, ...] = ("OP_SEGWIT",)
TAPROOT_OPCODES: Tuple[str, ...] = ("OP_TAPROOT", "OP_CHECKSIGADD")

FAMILY_ALIASES: Dict[str, str] = {
    "bonds_and_vouches": "bonds_and_vouches",
    "bond": "bonds_and_vouches",
    "bonds": "bonds_and_vouches",
    "vouch": "bonds_and_vouches",
    "vouches": "bonds_and_vouches",
    "launches": "launches",
    "launch": "launches",
    "fun": "launches",
    "perps": "perps",
    "perp": "perps",
    "swaps": "swaps",
    "swap": "swaps",
    "htlc": "swaps",
    "pegs": "pegs",
    "peg": "pegs",
}

FAMILY_SPECS: Dict[str, Dict[str, Any]] = {
    "bonds_and_vouches": {
        "family": "bonds_and_vouches",
        "schema": "qwfork-covenant-bond-vouch/1",
        "description": (
            "Taproot burn-on-equivocation / false-hash-attestation bond and peer vouch "
            "(NUMS internal key; burns to unspendable OP_RETURN so nobody profits from slashing; "
            "cleanly separates post, bond, and vouch)."
        ),
        "required_opcodes": [
            "OP_TAPROOT", "OP_CAT", "OP_CSFS", "OP_CTV", "OP_CSV",
            "OP_SHA256", "OP_RETURN", "OP_CHECKSIG", "OP_CHECKSIGVERIFY",
        ],
        "programs": ["bond", "vouch"],
        "operator_key_present": False,
        "unsigned_only": True,
    },
    "launches": {
        "family": "launches",
        "schema": "qwfork-covenant-launch/1",
        "description": (
            "FUN dual-curve (BTC + QWEN) launch covenant enforcing per-block drawn-holder "
            "payment obligations, zero premint invariant, and BTC+QWEN anchor commitments."
        ),
        "required_opcodes": [
            "OP_TAPROOT", "OP_CTV", "OP_CSV", "OP_SHA256", "OP_CHECKSIGVERIFY",
        ],
        "programs": ["fun_launch"],
        "operator_key_present": False,
        "unsigned_only": True,
    },
    "perps": {
        "family": "perps",
        "schema": "qwfork-covenant-perp/1",
        "description": (
            "Zero-custody perpetual contract covenant: MuSig2(long, short) internal key, "
            "OP_CSFS oracle attestation, OP_CTV discrete payout tree, OP_CSV+OP_CTV mutual "
            "timeout refund, deterministic replayable funding/margin checks, zero operator key."
        ),
        "required_opcodes": [
            "OP_TAPROOT", "OP_CSFS", "OP_CTV", "OP_CSV", "OP_CHECKSIG", "OP_CHECKSIGADD",
        ],
        "programs": ["covenant_perp"],
        "operator_key_present": False,
        "unsigned_only": True,
    },
    "swaps": {
        "family": "swaps",
        "schema": "qwfork-covenant-swap/1",
        "description": (
            "Cross-chain HTLC atomic swap covenant (SHA-256 hashlock + OP_CLTV/OP_CSV refund "
            "timelock, initiator & responder legs with Nash-safe T_a > T_b, secret preimage check)."
        ),
        "required_opcodes": [
            "OP_SHA256", "OP_CLTV", "OP_SIZE", "OP_EQUALVERIFY", "OP_DROP", "OP_CHECKSIG",
        ],
        "programs": ["htlc_swap"],
        "operator_key_present": False,
        "unsigned_only": True,
    },
    "pegs": {
        "family": "pegs",
        "schema": "qwfork-covenant-peg/1",
        "description": (
            "Sovereign asset peg covenant (XAU/XAG/XPT/XPD/XCU/USD/JPY/CNY) bound to BTC + QWEN "
            "genesis anchors, oracle feed via OP_CSFS, OP_CTV mint/redeem settlement, OP_CSV "
            "timeout refund, NUMS internal key (zero opaque operator key)."
        ),
        "required_opcodes": [
            "OP_TAPROOT", "OP_CSFS", "OP_CTV", "OP_CSV", "OP_SHA256",
        ],
        "programs": ["asset_peg"],
        "operator_key_present": False,
        "unsigned_only": True,
    },
}

ASSET_HRP_MAP: Dict[str, str] = {
    "BTC": "bc",
    "QWEN": "bc",
    "FB": "bc",
    "XAU": "xau",
    "XAG": "xag",
    "XPT": "xpt",
    "XPD": "xpd",
    "XCU": "xcu",
    "USD": "usd",
    "JPY": "jpy",
    "CNY": "cny",
    "LANT": "lant",
}


# ------------------------------------------------------------------ Pure-Stdlib Hashing & Encoding
def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_hash(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    th = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(th + th + msg).digest()


def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ripemd160_py(data: bytes) -> bytes:
    """Pure-Python RIPEMD-160 fallback (OpenSSL 3 safe)."""
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    r1 = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
        3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
        1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
        4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
    ]
    r2 = [
        5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
        6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
        15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
        8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
        12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
    ]
    s1 = [
        11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
        7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
        11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
        11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
        9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
    ]
    s2 = [
        8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
        9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
        9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
        15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
        8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
    ]

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & 0xFFFFFFFF) & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    k1 = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
    k2 = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0

    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        a1, b1, c1, d1, e1 = h0, h1, h2, h3, h4
        a2, b2, c2, d2, e2 = h0, h1, h2, h3, h4
        for j in range(80):
            t = (_rol32((a1 + f(j, b1, c1, d1) + x[r1[j]] + k1[j // 16]) & 0xFFFFFFFF, s1[j]) + e1) & 0xFFFFFFFF
            a1, e1, d1, c1, b1 = e1, d1, _rol32(c1, 10), b1, t
            t = (_rol32((a2 + f(79 - j, b2, c2, d2) + x[r2[j]] + k2[j // 16]) & 0xFFFFFFFF, s2[j]) + e2) & 0xFFFFFFFF
            a2, e2, d2, c2, b2 = e2, d2, _rol32(c2, 10), b2, t
        t = (h1 + c1 + d2) & 0xFFFFFFFF
        h1 = (h2 + d1 + e2) & 0xFFFFFFFF
        h2 = (h3 + e1 + a2) & 0xFFFFFFFF
        h3 = (h4 + a1 + b2) & 0xFFFFFFFF
        h4 = (h0 + b1 + c2) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160(data: bytes) -> bytes:
    sha = hashlib.sha256(data).digest()
    try:
        return hashlib.new("ripemd160", sha).digest()
    except ValueError:
        return _ripemd160_py(sha)


# ------------------------------------------------------------------ Pure-Stdlib secp256k1 & BIP340/BIP327
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)


def _padd(p1: Optional[Tuple[int, int]], p2: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % _SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _pmul(k: int, pt: Optional[Tuple[int, int]]) -> Optional[Tuple[int, int]]:
    k %= _SECP_N
    if k == 0 or pt is None:
        return None
    res, add = None, pt
    while k:
        if k & 1:
            res = _padd(res, add)
        add = _padd(add, add)
        k >>= 1
    return res


def _lift_x(xb: bytes) -> Optional[Tuple[int, int]]:
    if len(xb) != 32:
        return None
    x = int.from_bytes(xb, "big")
    if x >= _SECP_P:
        return None
    ysq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(ysq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != ysq:
        return None
    return (x, y if (y & 1) == 0 else _SECP_P - y)


def bip340_verify_xonly(pub32: bytes, msg: bytes, sig64: bytes) -> bool:
    """BIP340 Schnorr signature verification for arbitrary-length message (matches OP_CSFS)."""
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    pt = _lift_x(pub32)
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % _SECP_N
    R = _padd(_pmul(s, _SECP_G), _pmul((_SECP_N - e) % _SECP_N, pt))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


def musig2_keyagg_2of2(pub_a_xonly32: bytes, pub_b_xonly32: bytes) -> Tuple[int, int]:
    """Deterministic BIP327 KeyAgg over two 32-byte x-only pubkeys (matches tools/taproot_nc.py)."""
    if len(pub_a_xonly32) != 32 or len(pub_b_xonly32) != 32:
        raise CovenantError("x-only pubkeys must be 32 bytes")
    pa = b"\x02" + pub_a_xonly32
    pb = b"\x02" + pub_b_xonly32
    pks = sorted([pa, pb])
    L = tagged_hash("KeyAgg list", pks[0] + pks[1])
    second = pks[1] if pks[1] != pks[0] else b""

    def coeff(pk: bytes) -> int:
        if pk == second:
            return 1
        return int.from_bytes(tagged_hash("KeyAgg coefficient", L + pk), "big") % _SECP_N

    pt0 = _lift_x(pks[0][1:])
    pt1 = _lift_x(pks[1][1:])
    if pt0 is None or pt1 is None:
        raise CovenantError("invalid x-only pubkey point for MuSig2 KeyAgg")
    agg = _padd(_pmul(coeff(pks[0]), pt0), _pmul(coeff(pks[1]), pt1))
    if agg is None:
        raise CovenantError("degenerate MuSig2 KeyAgg point")
    return agg


# ------------------------------------------------------------------ Pure-Stdlib Bech32/Bech32m & Base58
_B32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_B32_MAP = {c: i for i, c in enumerate(_B32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b32_polymod(values: Sequence[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _b32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: Iterable[int], frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc = 0
    bits = 0
    ret: List[int] = []
    maxv = (1 << tobits) - 1
    for v in data:
        if v < 0 or (v >> frombits):
            raise CovenantError("invalid bit conversion value")
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        raise CovenantError("invalid bech32 padding")
    return ret


def segwit_encode(hrp: str, witver: int, prog: bytes) -> str:
    h = hrp.strip().lower()
    if not h or not (0 <= witver <= 16):
        raise CovenantError(f"invalid segwit parameters: hrp={hrp!r} witver={witver}")
    spec = _BECH32_CONST if witver == 0 else _BECH32M_CONST
    data = [witver] + _convertbits(prog, 8, 5, pad=True)
    pm = _b32_polymod(_b32_hrp_expand(h) + data + [0, 0, 0, 0, 0, 0]) ^ spec
    chk = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return h + "1" + "".join(_B32_CHARSET[d] for d in data + chk)


def segwit_decode(addr: str) -> Tuple[str, int, bytes]:
    raw = addr.strip()
    if not raw or len(raw) > 90 or (raw.lower() != raw and raw.upper() != raw):
        raise CovenantError(f"invalid bech32 address: {addr!r}")
    s = raw.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise CovenantError(f"invalid bech32 separator: {addr!r}")
    hrp = s[:pos]
    dp = s[pos + 1:]
    try:
        vals = [_B32_MAP[c] for c in dp]
    except KeyError:
        raise CovenantError(f"invalid bech32 character in {addr!r}") from None
    chk = _b32_polymod(_b32_hrp_expand(hrp) + vals)
    witver = vals[0]
    if witver == 0 and chk != _BECH32_CONST:
        raise CovenantError(f"invalid bech32 checksum: {addr!r}")
    if witver >= 1 and chk != _BECH32M_CONST:
        raise CovenantError(f"invalid bech32m checksum: {addr!r}")
    if witver > 16:
        raise CovenantError(f"invalid witness version {witver}")
    prog = bytes(_convertbits(vals[1:-6], 5, 8, pad=False))
    if witver == 0 and len(prog) not in (20, 32):
        raise CovenantError(f"invalid segwit v0 program length: {len(prog)}")
    if witver == 1 and len(prog) != 32:
        raise CovenantError(f"invalid taproot v1 program length: {len(prog)}")
    return hrp, witver, prog


def base58check_encode(version: int, payload: bytes) -> str:
    raw = bytes([version & 0xFF]) + payload
    chk = sha256d(raw)[:4]
    data = raw + chk
    n = int.from_bytes(data, "big")
    chars: List[str] = []
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_B58_ALPHABET[rem])
    leading = 0
    for b in data:
        if b == 0:
            leading += 1
        else:
            break
    return ("1" * leading) + "".join(reversed(chars))


def p2sh_encode(script_hash20: bytes, version: int = 5) -> str:
    if len(script_hash20) != 20:
        raise CovenantError("P2SH hash160 must be 20 bytes")
    return base58check_encode(version, script_hash20)


def address_to_spk(addr_or_spk: str | bytes) -> bytes:
    """Convert a Bech32/Bech32m address or raw scriptPubKey hex/bytes into scriptPubKey bytes."""
    if isinstance(addr_or_spk, (bytes, bytearray)):
        b = bytes(addr_or_spk)
        if not b:
            raise CovenantError("empty scriptPubKey")
        return b
    s = str(addr_or_spk).strip()
    if not s:
        raise CovenantError("empty address or scriptPubKey")
    if re.fullmatch(r"[0-9a-fA-F]+", s) and len(s) % 2 == 0 and len(s) >= 4:
        b = bytes.fromhex(s)
        if b[0] in (0x00, 0x51, 0x6A, 0x76, 0xA9):
            return b
    _, witver, prog = segwit_decode(s)
    op = 0x00 if witver == 0 else (0x50 + witver)
    return bytes([op, len(prog)]) + prog


def asset_hrp(asset: str, default: str = "bc") -> str:
    a = (asset or "").strip().upper()
    if a in ASSET_HRP_MAP:
        return ASSET_HRP_MAP[a]
    clean = re.sub(r"[^a-z0-9]", "", a.lower())
    return clean if clean else default


# ------------------------------------------------------------------ Script, CTV & Taproot Tree Primitives
def varint(n: int) -> bytes:
    if n < 0:
        raise CovenantError("negative varint")
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return bytes([OP_0])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    if n <= 0xFFFF:
        return b"\x4d" + struct.pack("<H", n) + data
    return b"\x4e" + struct.pack("<I", n) + data


def encode_script_num(n: int) -> bytes:
    """Minimal Bitcoin CScriptNum push (BIP62 / MINIMALDATA, matches CScript([n]))."""
    if n < 0:
        raise CovenantError(f"negative script num unsupported: {n}")
    if n == 0:
        return bytes([OP_0])
    if 1 <= n <= 16:
        return bytes([0x50 + n])
    out = bytearray()
    v = int(n)
    while v > 0:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return bytes([len(out)]) + bytes(out)


def compute_ctv_hash(
    *,
    outputs: Sequence[Tuple[bytes, int]],
    sequences: Sequence[int],
    input_index: int = 0,
    version: int = 2,
    locktime: int = 0,
) -> bytes:
    """Exact BIP119 DefaultCheckTemplateVerifyHash for Taproot/SegWit spends (empty scriptSigs)."""
    seqs_ser = b"".join(struct.pack("<I", int(s) & 0xFFFFFFFF) for s in sequences)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)
    preimage = (
        struct.pack("<i", int(version))
        + struct.pack("<I", int(locktime))
        + struct.pack("<I", len(sequences))
        + hashlib.sha256(seqs_ser).digest()
        + struct.pack("<I", len(outputs))
        + hashlib.sha256(outs_ser).digest()
        + struct.pack("<I", int(input_index))
    )
    return hashlib.sha256(preimage).digest()


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + varint(len(script)) + script)


def tapbranch_hash(h0: bytes, h1: bytes) -> bytes:
    return tagged_hash("TapBranch", (h0 + h1) if h0 <= h1 else (h1 + h0))


def _build_merkle_tree(leaf_hashes: Sequence[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Balanced Taproot Merkle tree matching Bitcoin Core `taproot_tree_helper` & `tools/covenant_perp.py`."""
    n = len(leaf_hashes)
    if n == 0:
        raise CovenantError("empty tapscript tree")
    if n == 1:
        return leaf_hashes[0], [[]]

    def rec(idxs: List[int]) -> Tuple[bytes, Dict[int, List[bytes]]]:
        if len(idxs) == 1:
            i = idxs[0]
            return leaf_hashes[i], {i: []}
        mid = len(idxs) // 2
        lh, lpaths = rec(idxs[:mid])
        rh, rpaths = rec(idxs[mid:])
        root = tapbranch_hash(lh, rh)
        merged: Dict[int, List[bytes]] = {}
        for i, p in lpaths.items():
            merged[i] = p + [rh]
        for i, p in rpaths.items():
            merged[i] = p + [lh]
        return root, merged

    root, pmap = rec(list(range(n)))
    return root, [pmap[i] for i in range(n)]


def build_taproot_tree(
    internal_xonly: bytes,
    named_leaves: Sequence[Dict[str, Any]],
    *,
    hrp: str = "bc",
) -> Dict[str, Any]:
    """Construct a full BIP341 Taproot script tree with output key, parity, and control blocks."""
    if len(internal_xonly) != 32:
        raise CovenantError("internal_xonly must be 32 bytes")
    p_int = _lift_x(internal_xonly)
    if p_int is None:
        raise CovenantError("internal_xonly is not a valid secp256k1 x-only point")
    if not named_leaves:
        raise CovenantError("at least one tapscript leaf is required")

    scripts = [bytes(lf["script"]) for lf in named_leaves]
    leaf_versions = [int(lf.get("leaf_version", LEAF_VERSION_TAPSCRIPT)) for lf in named_leaves]
    leaf_hashes = [tapleaf_hash(sc, ver) for sc, ver in zip(scripts, leaf_versions)]
    merkle_root, sib_paths = _build_merkle_tree(leaf_hashes)

    tweak_bytes = tagged_hash("TapTweak", internal_xonly + merkle_root)
    tweak_int = int.from_bytes(tweak_bytes, "big")
    if tweak_int >= _SECP_N:
        raise CovenantError("taproot tweak >= curve order")
    q_pt = _padd(p_int, _pmul(tweak_int, _SECP_G))
    if q_pt is None:
        raise CovenantError("degenerate taproot tweak")
    q_x = q_pt[0].to_bytes(32, "big")
    q_parity = q_pt[1] & 1
    spk = b"\x51\x20" + q_x
    addr = segwit_encode(hrp, 1, q_x)

    out_leaves: List[Dict[str, Any]] = []
    for idx, lf in enumerate(named_leaves):
        ver = leaf_versions[idx]
        cb = bytes([ver | q_parity]) + internal_xonly + b"".join(sib_paths[idx])
        entry = {k: v for k, v in lf.items() if k != "script"}
        entry["leaf_version"] = ver
        entry["script_hex"] = scripts[idx].hex()
        entry["leaf_hash"] = leaf_hashes[idx].hex()
        entry["control_block_hex"] = cb.hex()
        out_leaves.append(entry)

    return {
        "internal_xonly": internal_xonly.hex(),
        "output_xonly": q_x.hex(),
        "output_parity": q_parity,
        "tweak": tweak_bytes.hex(),
        "merkle_root": merkle_root.hex(),
        "script_pubkey": spk.hex(),
        "address": addr,
        "hrp": hrp.lower(),
        "leaves": out_leaves,
    }


def verify_taproot_tree(tree: Dict[str, Any]) -> List[str]:
    """Independently re-verify Taproot leaf hashes, Merkle branches, TapTweak, and output key."""
    errors: List[str] = []
    try:
        internal_x = bytes.fromhex(str(tree["internal_xonly"]))
        output_x = bytes.fromhex(str(tree["output_xonly"]))
        merkle_root = bytes.fromhex(str(tree["merkle_root"]))
        spk = bytes.fromhex(str(tree["script_pubkey"]))
    except (KeyError, ValueError, TypeError) as e:
        return [f"malformed taproot fields: {e}"]

    if len(internal_x) != 32 or len(output_x) != 32 or len(merkle_root) != 32:
        return ["internal_xonly, output_xonly, and merkle_root must each be 32 bytes"]
    if spk != b"\x51\x20" + output_x:
        errors.append("script_pubkey does not equal OP_1 <output_xonly>")

    p_int = _lift_x(internal_x)
    if p_int is None:
        return errors + ["internal_xonly is not a valid secp256k1 point"]
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_x + merkle_root), "big")
    if tweak >= _SECP_N:
        return errors + ["taproot tweak out of range"]
    q_pt = _padd(p_int, _pmul(tweak, _SECP_G))
    if q_pt is None:
        return errors + ["degenerate taproot output key"]
    expected_qx = q_pt[0].to_bytes(32, "big")
    expected_parity = q_pt[1] & 1
    if expected_qx != output_x:
        errors.append("TapTweak output_xonly mismatch")

    leaves = tree.get("leaves")
    if not isinstance(leaves, list) or not leaves:
        return errors + ["missing or empty leaves list"]

    recomputed_leaf_hashes: List[bytes] = []
    parsed_cbs: List[Optional[bytes]] = []
    for i, lf in enumerate(leaves):
        try:
            sc = bytes.fromhex(str(lf["script_hex"]))
            lh = bytes.fromhex(str(lf["leaf_hash"]))
            cb = bytes.fromhex(str(lf["control_block_hex"]))
        except (KeyError, ValueError, TypeError) as e:
            errors.append(f"leaf {i}: malformed hex fields ({e})")
            parsed_cbs.append(None)
            continue
        if len(cb) < 33 or (len(cb) - 33) % 32 != 0:
            errors.append(f"leaf {i}: invalid control block length {len(cb)}")
            parsed_cbs.append(None)
            continue
        leaf_ver = cb[0] & 0xFE
        cb_parity = cb[0] & 1
        if cb_parity != expected_parity:
            errors.append(f"leaf {i}: control block parity mismatch")
        if cb[1:33] != internal_x:
            errors.append(f"leaf {i}: control block internal key mismatch")
        got_lh = tapleaf_hash(sc, leaf_ver)
        recomputed_leaf_hashes.append(got_lh)
        parsed_cbs.append(cb)
        if got_lh != lh:
            errors.append(f"leaf {i}: leaf_hash mismatch")
        acc = got_lh
        branch = cb[33:]
        for off in range(0, len(branch), 32):
            sib = branch[off:off + 32]
            acc = tapbranch_hash(acc, sib)
        if acc != merkle_root:
            errors.append(f"leaf {i}: control block merkle branch does not reconstruct merkle_root")

    # Full tree reconstruction: proves ZERO hidden/omitted backdoor leaves exist in merkle_root
    if len(recomputed_leaf_hashes) == len(leaves):
        rebuilt_root, rebuilt_paths = _build_merkle_tree(recomputed_leaf_hashes)
        if rebuilt_root != merkle_root:
            errors.append("merkle_root does not match reconstructed tree of listed leaves (hidden leaf detected)")
        for i, cb in enumerate(parsed_cbs):
            if cb is not None and cb[33:] != b"".join(rebuilt_paths[i]):
                errors.append(f"leaf {i}: control block merkle path deviates from canonical leaf tree (hidden sibling detected)")

    if tree.get("address") and tree.get("hrp"):
        try:
            want_addr = segwit_encode(str(tree["hrp"]), 1, output_x)
            if tree["address"] != want_addr:
                errors.append("bech32m address does not match output_xonly")
        except CovenantError as e:
            errors.append(f"invalid address/hrp: {e}")

    return errors


# ------------------------------------------------------------------ Opcode & Compatibility Checking
def _hex32(val: str | bytes, label: str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
    elif isinstance(val, str):
        s = val.strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", s):
            raise CovenantError(f"{label} must be 64-hex (32 bytes), got {val!r}")
        b = bytes.fromhex(s)
    else:
        raise CovenantError(f"{label} must be bytes or 64-hex string")
    if len(b) != 32:
        raise CovenantError(f"{label} must be exactly 32 bytes")
    return b


def _pubkey33_from_any(val: str | bytes, label: str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
    elif isinstance(val, str):
        s = val.strip().lower()
        if re.fullmatch(r"[0-9a-f]{64}", s):
            b = b"\x02" + bytes.fromhex(s)
        elif re.fullmatch(r"0[23][0-9a-f]{64}", s):
            b = bytes.fromhex(s)
        else:
            raise CovenantError(f"{label} must be 64-hex x-only or 66-hex compressed pubkey")
    else:
        raise CovenantError(f"{label} must be bytes or hex string")
    if len(b) == 32:
        b = b"\x02" + b
    if len(b) != 33 or b[0] not in (2, 3):
        raise CovenantError(f"{label} must be a 33-byte compressed pubkey")
    if _lift_x(b[1:]) is None:
        raise CovenantError(f"{label} is not a valid secp256k1 point")
    return b


def _xonly32_from_any(val: str | bytes, label: str) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        b = bytes(val)
        if len(b) == 33 and b[0] in (2, 3):
            b = b[1:]
    elif isinstance(val, str):
        s = val.strip().lower()
        if re.fullmatch(r"0[23][0-9a-f]{64}", s):
            b = bytes.fromhex(s[2:])
        elif re.fullmatch(r"[0-9a-f]{64}", s):
            b = bytes.fromhex(s)
        else:
            raise CovenantError(f"{label} must be 64-hex x-only pubkey (or 66-hex compressed)")
    else:
        raise CovenantError(f"{label} must be bytes or hex string")
    if len(b) != 32 or _lift_x(b) is None:
        raise CovenantError(f"{label} is not a valid 32-byte secp256k1 x-only pubkey")
    return b


def normalize_opcode(name: str) -> str:
    s = str(name or "").strip().upper()
    if not s:
        return ""
    if s in OPCODE_ALIASES:
        return OPCODE_ALIASES[s]
    if not s.startswith("OP_") and f"OP_{s}" in OPCODE_BYTES:
        return f"OP_{s}"
    if not s.startswith("OP_") and f"OP_{s}" in OPCODE_ALIASES:
        return OPCODE_ALIASES[f"OP_{s}"]
    return s


def _normalize_family(name: str) -> str:
    k = str(name or "").strip().lower()
    if k not in FAMILY_ALIASES:
        raise CovenantError(
            f"unknown covenant family {name!r}; expected one of {', '.join(COVENANT_FAMILIES)}"
        )
    return FAMILY_ALIASES[k]


def extract_active_opcodes(fork_rules: Dict[str, Any], height: int = 1) -> set[str]:
    """Determine the set of active opcodes on a fork at `height` from any rules/descriptor shape.

    Accepts:
      - Fork Descriptor v2 dict (`{"sdk_version": 2, "opcodes": {...}}`)
      - Legacy `launches/*.json` dict (`{"version": 3, "btc_anchor_height": ...}`)
      - `rules.validate_rules()` output (`{"ok": True, "rules": {...}}`)
      - Direct rules dict with `opcodes`, `active_opcodes`, `disabled_opcodes`, `segwit`, `taproot`
    """
    if not isinstance(fork_rules, dict):
        raise CovenantError("fork_rules must be a dict")

    # Unwrap `validate_rules()` envelope if provided
    r = fork_rules["rules"] if isinstance(fork_rules.get("rules"), dict) else fork_rules
    h = int(height)

    # Explicit exact active-opcode whitelist overrides defaults
    if "active_opcodes" in r and r["active_opcodes"] is not None:
        active = {normalize_opcode(op) for op in r["active_opcodes"] if normalize_opcode(op)}
        if r.get("segwit") is False:
            active.discard("OP_SEGWIT")
            active.discard("OP_TAPROOT")
        if r.get("taproot") is False:
            active.discard("OP_TAPROOT")
        for d in (r.get("disabled_opcodes") or []):
            active.discard(normalize_opcode(d))
        return active

    # Explicit non-script / non-HTLC chain marker
    if r.get("script_enabled") is False or r.get("htlc_enabled") is False:
        return set()

    active: set[str] = set(BASE_LEGACY_OPCODES)
    segwit_on = r.get("segwit", True) is not False
    taproot_on = segwit_on and (r.get("taproot", True) is not False)
    if segwit_on:
        active.update(SEGWIT_OPCODES)
    if taproot_on:
        active.update(TAPROOT_OPCODES)

    op_cfg = r.get("opcodes")
    if isinstance(op_cfg, dict):
        act_h = int(op_cfg.get("activation_height", 1))
        if op_cfg.get("segwit") is False:
            active.discard("OP_SEGWIT")
            active.discard("OP_TAPROOT")
            active.discard("OP_CHECKSIGADD")
            taproot_on = False
        if op_cfg.get("taproot") is False:
            active.discard("OP_TAPROOT")
            active.discard("OP_CHECKSIGADD")
            taproot_on = False
        inq = op_cfg.get("inquisition")
        if inq is not None:
            for item in inq:
                if isinstance(item, dict):
                    norm = normalize_opcode(str(item.get("name", "")))
                    item_h = int(item.get("activation_height", act_h))
                else:
                    norm = normalize_opcode(str(item))
                    item_h = act_h
                if not norm or h < item_h:
                    continue
                # Non-CTV Inquisition opcodes are Tapscript upgrades and require Taproot
                if norm != "OP_CTV" and not taproot_on:
                    continue
                active.add(norm)
        # Support dict-style per-opcode activation heights or booleans
        for op_k, op_v in (op_cfg.get("overrides") or {}).items():
            norm = normalize_opcode(op_k)
            if isinstance(op_v, bool):
                if op_v:
                    active.add(norm)
                else:
                    active.discard(norm)
            elif isinstance(op_v, int):
                if h >= op_v:
                    active.add(norm)
                else:
                    active.discard(norm)
        for slot in (op_cfg.get("op_success_slots") or []):
            if isinstance(slot, dict) and slot.get("name"):
                slot_h = int(slot.get("activation_height", act_h))
                if h >= slot_h:
                    active.add(normalize_opcode(slot["name"]))
        for d in (op_cfg.get("disabled") or op_cfg.get("disabled_opcodes") or []):
            active.discard(normalize_opcode(d))
    elif isinstance(op_cfg, (list, tuple, set)):
        for op in op_cfg:
            norm = normalize_opcode(op)
            if norm:
                active.add(norm)
    else:
        # Legacy launches/*.json (version 3) or default hashfun fork: all default Inquisition opcodes active at height 1
        is_legacy_launch = (
            r.get("version") == 3
            or "btc_anchor_header" in r
            or "hashfun_launch" in r
            or r.get("sdk_version") == 2
        )
        if is_legacy_launch and h >= 1 and taproot_on:
            active.update(DEFAULT_INQUISITION_OPCODES)

    for d in (r.get("disabled_opcodes") or []):
        active.discard(normalize_opcode(d))

    return active


def list_covenants() -> List[Dict[str, Any]]:
    """Return inspectable catalog metadata for all 5 covenant families."""
    return [
        {
            "family": FAMILY_SPECS[fam]["family"],
            "schema": FAMILY_SPECS[fam]["schema"],
            "description": FAMILY_SPECS[fam]["description"],
            "required_opcodes": list(FAMILY_SPECS[fam]["required_opcodes"]),
            "programs": list(FAMILY_SPECS[fam]["programs"]),
            "operator_key_present": False,
            "unsigned_only": True,
        }
        for fam in COVENANT_FAMILIES
    ]


def check_compatibility(
    covenant_or_family: str | Dict[str, Any],
    fork_rules: Dict[str, Any],
    height: int = 1,
) -> Dict[str, Any]:
    """Check whether `fork_rules` activates every opcode required by a covenant or family."""
    if isinstance(covenant_or_family, dict):
        fam = _normalize_family(str(covenant_or_family.get("family", "")))
        req = [normalize_opcode(x) for x in (covenant_or_family.get("required_opcodes") or FAMILY_SPECS[fam]["required_opcodes"])]
    else:
        fam = _normalize_family(str(covenant_or_family))
        req = list(FAMILY_SPECS[fam]["required_opcodes"])

    req_unique = list(dict.fromkeys(req))
    active = extract_active_opcodes(fork_rules, height=height)
    missing = [op for op in req_unique if op not in active]
    ok = len(missing) == 0
    if ok:
        detail = f"covenant {fam!r} is compatible at height {height}: all {len(req_unique)} required opcodes active"
    else:
        detail = (
            f"covenant {fam!r} rejected at height {height}: fork ruleset missing required opcodes "
            f"{', '.join(missing)}"
        )
    return {
        "ok": ok,
        "compatible": ok,
        "family": fam,
        "required_opcodes": req_unique,
        "missing_opcodes": missing,
        "active_opcodes": sorted(active),
        "height": int(height),
        "detail": detail,
    }


def _enforce_compatibility(compiled: Dict[str, Any], fork_rules: Optional[Dict[str, Any]], height: int = 1) -> None:
    if fork_rules is None:
        return
    compat = check_compatibility(compiled, fork_rules, height=height)
    if not compat["compatible"]:
        raise IncompatibleForkError(compat["detail"])


def _require_strict_int(val: Any, label: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise CovenantError(f"{label} must be an integer (not bool), got {type(val).__name__}")
    return val


def _forbid_operator_keys(mapping: Dict[str, Any]) -> None:
    forbidden = {"operator_key", "operator_xonly", "operator_pub", "custodian_key", "admin_key"}
    for k, v in mapping.items():
        if str(k).strip().lower() in forbidden and v is not None and v != "":
            raise CovenantError(f"opaque operator/custodian key parameter {k!r} is forbidden")


def _finalize_covenant(body: Dict[str, Any]) -> Dict[str, Any]:
    """Attach canonical commitment_hash and strict safety markers."""
    body["operator_key_present"] = False
    body["unsigned_only"] = True
    body_for_hash = {k: v for k, v in body.items() if k != "commitment_hash"}
    body["commitment_hash"] = canonical_hash(body_for_hash)
    return body


# ------------------------------------------------------------------ 1. Bonds & Vouches (matches graph/covenant.py)
def head_msg_bytes(epoch: int, root: bytes) -> bytes:
    if len(root) != 32:
        raise CovenantError("epoch root must be 32 bytes")
    return TAG_HEAD + int(epoch).to_bytes(8, "big") + root


def hash_msg_bytes(x: bytes, y: bytes) -> bytes:
    if len(y) != 32:
        raise CovenantError("hash attestation y must be 32 bytes")
    if len(x) > MAX_HASH_ATTEST_X:
        raise CovenantError(f"hash attestation x exceeds {MAX_HASH_ATTEST_X} bytes")
    return TAG_HASH + y + x


def _burn_output_script() -> bytes:
    return bytes([OP_RETURN]) + push_bytes(BURN_NOTE)


def _equiv_script(pid: bytes, t_burn: bytes) -> bytes:
    """Exact byte-for-byte match to `graph/covenant.py:equiv_script`."""
    return (
        bytes([OP_SIZE]) + encode_script_num(8) + bytes([OP_EQUALVERIFY])
        + push_bytes(TAG_HEAD) + bytes([OP_SWAP, OP_CAT])
        + bytes([OP_TUCK, OP_SWAP, OP_SIZE]) + encode_script_num(32)
        + bytes([OP_EQUALVERIFY, OP_DUP, OP_TOALTSTACK, OP_CAT])
        + bytes([OP_ROT, OP_SWAP]) + push_bytes(pid) + bytes([OP_CHECKSIGFROMSTACK, OP_VERIFY])
        + bytes([OP_SWAP, OP_SIZE]) + encode_script_num(32) + bytes([OP_EQUALVERIFY])
        + bytes([OP_DUP, OP_FROMALTSTACK, OP_EQUAL, OP_NOT, OP_VERIFY])
        + bytes([OP_CAT]) + push_bytes(pid) + bytes([OP_CHECKSIGFROMSTACK, OP_VERIFY])
        + push_bytes(t_burn) + bytes([OP_CHECKTEMPLATEVERIFY])
    )


def _lie_script(pid: bytes, t_burn: bytes) -> bytes:
    """Exact byte-for-byte match to `graph/covenant.py:lie_script`."""
    return (
        bytes([OP_SIZE]) + encode_script_num(32) + bytes([OP_EQUALVERIFY])
        + bytes([OP_2DUP, OP_SWAP, OP_SHA256, OP_EQUAL, OP_NOT, OP_VERIFY])
        + push_bytes(TAG_HASH) + bytes([OP_SWAP, OP_CAT, OP_SWAP, OP_CAT])
        + push_bytes(pid) + bytes([OP_CHECKSIGFROMSTACK, OP_VERIFY])
        + push_bytes(t_burn) + bytes([OP_CHECKTEMPLATEVERIFY])
    )


def _unbond_script(own: bytes, t_unbond: bytes) -> bytes:
    return push_bytes(own) + bytes([OP_CHECKSIGVERIFY]) + push_bytes(t_unbond) + bytes([OP_CHECKTEMPLATEVERIFY])


def _withdraw_script(delay: int, own: bytes) -> bytes:
    return encode_script_num(delay) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + push_bytes(own) + bytes([OP_CHECKSIG])


def _compile_bond_or_vouch(
    *,
    kind: str,
    pid: bytes,
    own: bytes,
    amount_sats: int,
    delay_blocks: int,
    fee_sats: int,
    hrp: str,
    fork_rules: Optional[Dict[str, Any]],
    height: int,
) -> Dict[str, Any]:
    amt = _require_strict_int(amount_sats, "amount_sats")
    delay = _require_strict_int(delay_blocks, "delay_blocks")
    fee = _require_strict_int(fee_sats, "fee_sats")
    if amt < MIN_BOND_SATS:
        raise CovenantError(f"{kind} amount {amt} sats below minimum {MIN_BOND_SATS} sats")
    if fee != DEFAULT_BOND_FEE:
        raise CovenantError(
            f"{kind} fee_sats must equal standard fixed burn fee {DEFAULT_BOND_FEE} sats "
            f"(got {fee}; prevents miner-bribe slashing diversion)"
        )
    if amt <= 2 * fee:
        raise CovenantError(f"invalid fee {fee} for {kind} amount {amt}")
    if not (MIN_BOND_DELAY <= delay <= MAX_BOND_DELAY):
        raise CovenantError(f"delay_blocks {delay} outside [{MIN_BOND_DELAY}, {MAX_BOND_DELAY}]")
    if kind == "vouch" and pid == own:
        raise CovenantError("peer vouch requires distinct voucher (own) and target peer (pid); use compile_bond for self-bond")

    burn_spk = _burn_output_script()
    stage2_burn_sats = amt - 2 * fee
    stage1_burn_sats = amt - fee

    # Stage 2: unbonding output (withdraw after CSV delay, or burn on equivocation/lie)
    t_burn_s2 = compute_ctv_hash(outputs=[(burn_spk, stage2_burn_sats)], sequences=[DEFAULT_SEQ], input_index=0)
    withdraw_sc = _withdraw_script(delay, own)
    equiv_s2_sc = _equiv_script(pid, t_burn_s2)
    lie_s2_sc = _lie_script(pid, t_burn_s2)

    stage2_tree = build_taproot_tree(
        NUMS_XONLY,
        [
            {
                "name": "withdraw",
                "role": "owner-csv-withdraw",
                "script": withdraw_sc,
                "asm": f"{delay} OP_CSV OP_DROP {own.hex()} OP_CHECKSIG",
                "opcodes": ["OP_CSV", "OP_DROP", "OP_CHECKSIG"],
                "witness_template": ["<own_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": delay,
            },
            {
                "name": "equiv",
                "role": "slash-equivocation-burn",
                "script": equiv_s2_sc,
                "asm": f"OP_SIZE 8 OP_EQUALVERIFY qwg/head ... {pid.hex()} OP_CSFS OP_VERIFY ... {t_burn_s2.hex()} OP_CTV",
                "opcodes": ["OP_SIZE", "OP_EQUALVERIFY", "OP_CAT", "OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "ctv_hash": t_burn_s2.hex(),
                "burn_sats": stage2_burn_sats,
                "burn_script_pubkey": burn_spk.hex(),
                "witness_template": ["<sig_b64>", "<root_b32>", "<sig_a64>", "<root_a32>", "<epoch_be8>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "lie",
                "role": "slash-false-attestation-burn",
                "script": lie_s2_sc,
                "asm": f"OP_SIZE 32 OP_EQUALVERIFY OP_2DUP OP_SWAP OP_SHA256 OP_EQUAL OP_NOT OP_VERIFY qwg/hash ... {pid.hex()} OP_CSFS OP_VERIFY {t_burn_s2.hex()} OP_CTV",
                "opcodes": ["OP_SIZE", "OP_EQUALVERIFY", "OP_SHA256", "OP_CAT", "OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "ctv_hash": t_burn_s2.hex(),
                "burn_sats": stage2_burn_sats,
                "burn_script_pubkey": burn_spk.hex(),
                "witness_template": ["<sig64>", "<x_bytes_le80>", "<y_32>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
        ],
        hrp=hrp,
    )

    # Stage 1: active bond/vouch output (unbond -> stage2 via CTV, or burn on equivocation/lie)
    t_burn_s1 = compute_ctv_hash(outputs=[(burn_spk, stage1_burn_sats)], sequences=[DEFAULT_SEQ], input_index=0)
    t_unbond = compute_ctv_hash(
        outputs=[(bytes.fromhex(stage2_tree["script_pubkey"]), amt - fee)],
        sequences=[DEFAULT_SEQ],
        input_index=0,
    )
    unbond_sc = _unbond_script(own, t_unbond)
    equiv_s1_sc = _equiv_script(pid, t_burn_s1)
    lie_s1_sc = _lie_script(pid, t_burn_s1)

    stage1_tree = build_taproot_tree(
        NUMS_XONLY,
        [
            {
                "name": "unbond",
                "role": "owner-initiate-unbond",
                "script": unbond_sc,
                "asm": f"{own.hex()} OP_CHECKSIGVERIFY {t_unbond.hex()} OP_CTV",
                "opcodes": ["OP_CHECKSIGVERIFY", "OP_CTV"],
                "ctv_hash": t_unbond.hex(),
                "next_script_pubkey": stage2_tree["script_pubkey"],
                "witness_template": ["<own_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "equiv",
                "role": "slash-equivocation-burn",
                "script": equiv_s1_sc,
                "asm": f"OP_SIZE 8 OP_EQUALVERIFY qwg/head ... {pid.hex()} OP_CSFS OP_VERIFY ... {t_burn_s1.hex()} OP_CTV",
                "opcodes": ["OP_SIZE", "OP_EQUALVERIFY", "OP_CAT", "OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "ctv_hash": t_burn_s1.hex(),
                "burn_sats": stage1_burn_sats,
                "burn_script_pubkey": burn_spk.hex(),
                "witness_template": ["<sig_b64>", "<root_b32>", "<sig_a64>", "<root_a32>", "<epoch_be8>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "lie",
                "role": "slash-false-attestation-burn",
                "script": lie_s1_sc,
                "asm": f"OP_SIZE 32 OP_EQUALVERIFY OP_2DUP OP_SWAP OP_SHA256 OP_EQUAL OP_NOT OP_VERIFY qwg/hash ... {pid.hex()} OP_CSFS OP_VERIFY {t_burn_s1.hex()} OP_CTV",
                "opcodes": ["OP_SIZE", "OP_EQUALVERIFY", "OP_SHA256", "OP_CAT", "OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "ctv_hash": t_burn_s1.hex(),
                "burn_sats": stage1_burn_sats,
                "burn_script_pubkey": burn_spk.hex(),
                "witness_template": ["<sig64>", "<x_bytes_le80>", "<y_32>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
        ],
        hrp=hrp,
    )

    compiled = _finalize_covenant({
        "family": "bonds_and_vouches",
        "kind": kind,
        "schema": f"qwfork-covenant-{kind}/1",
        "required_opcodes": list(FAMILY_SPECS["bonds_and_vouches"]["required_opcodes"]),
        "record_separation": {
            "this_record": kind,
            "post": "signed statement only (no locked UTXO)",
            "bond": "self-funded stake burned on own equivocation or false attestation",
            "vouch": "voucher-funded stake burned on vouched peer's fault",
        },
        "subject_xonly": pid.hex(),
        "owner_xonly": own.hex(),
        "voucher_xonly": own.hex() if kind == "vouch" else None,
        "target_xonly": pid.hex() if kind == "vouch" else None,
        "amount_sats": amt,
        "delay_blocks": delay,
        "fee_sats": fee,
        "key_path_spendable": False,
        "burn_policy": {
            "unspendable_op_return": True,
            "burn_script_pubkey": burn_spk.hex(),
            "burn_note": BURN_NOTE.decode("ascii"),
            "slash_profit_sats": 0,
            "slash_recipient": None,
            "stage1_burn_sats": stage1_burn_sats,
            "stage2_burn_sats": stage2_burn_sats,
            "stage1_ctv_burn": t_burn_s1.hex(),
            "stage2_ctv_burn": t_burn_s2.hex(),
            "ctv_unbond": t_unbond.hex(),
        },
        "internal_xonly": stage1_tree["internal_xonly"],
        "output_xonly": stage1_tree["output_xonly"],
        "output_parity": stage1_tree["output_parity"],
        "merkle_root": stage1_tree["merkle_root"],
        "script_pubkey": stage1_tree["script_pubkey"],
        "address": stage1_tree["address"],
        "hrp": stage1_tree["hrp"],
        "leaves": stage1_tree["leaves"],
        "stage1": stage1_tree,
        "stage2": stage2_tree,
    })
    _enforce_compatibility(compiled, fork_rules, height=height)
    return compiled


def compile_bond(
    *,
    pid_xonly: Optional[str | bytes] = None,
    own_xonly: Optional[str | bytes] = None,
    amount_sats: int = MIN_BOND_SATS,
    delay_blocks: int = 144,
    fee_sats: int = DEFAULT_BOND_FEE,
    hrp: str = "bc",
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile a Taproot burn-on-equivocation/lie identity bond covenant."""
    _forbid_operator_keys(kwargs)
    if kwargs.get("op") == "post" or kwargs.get("record_type") == "post":
        raise CovenantError("posts are separate from bonds: do not compile a post as a bond")
    pid_raw = pid_xonly if pid_xonly is not None else (kwargs.get("pid") or kwargs.get("id_xonly") or kwargs.get("pubkey"))
    own_raw = own_xonly if own_xonly is not None else (kwargs.get("own") or kwargs.get("owner_xonly") or pid_raw)
    if pid_raw is None:
        raise CovenantError("compile_bond requires pid_xonly (32-byte x-only identity pubkey)")
    pid = _xonly32_from_any(pid_raw, "pid_xonly")
    own = _xonly32_from_any(own_raw, "own_xonly")
    amt = _require_strict_int(kwargs.get("amount", amount_sats), "amount_sats")
    delay = _require_strict_int(kwargs.get("delay", delay_blocks), "delay_blocks")
    fee = _require_strict_int(kwargs.get("fee", fee_sats), "fee_sats")
    return _compile_bond_or_vouch(
        kind="bond",
        pid=pid,
        own=own,
        amount_sats=amt,
        delay_blocks=delay,
        fee_sats=fee,
        hrp=hrp,
        fork_rules=fork_rules,
        height=height,
    )


def compile_vouch(
    *,
    voucher_xonly: Optional[str | bytes] = None,
    target_xonly: Optional[str | bytes] = None,
    amount_sats: int = MIN_BOND_SATS,
    delay_blocks: int = 144,
    fee_sats: int = DEFAULT_BOND_FEE,
    hrp: str = "bc",
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile a Taproot peer vouch covenant: voucher's coins burn if target peer is caught."""
    _forbid_operator_keys(kwargs)
    if kwargs.get("op") == "post" or kwargs.get("record_type") == "post":
        raise CovenantError("posts are separate from vouches: do not compile a post as a vouch")
    v_raw = (
        voucher_xonly if voucher_xonly is not None
        else (kwargs.get("own_xonly") or kwargs.get("own") or kwargs.get("from_xonly") or kwargs.get("voucher"))
    )
    t_raw = (
        target_xonly if target_xonly is not None
        else (kwargs.get("pid_xonly") or kwargs.get("peer_xonly") or kwargs.get("to_xonly") or kwargs.get("pid"))
    )
    if v_raw is None or t_raw is None:
        raise CovenantError("compile_vouch requires both voucher_xonly and target_xonly")
    own = _xonly32_from_any(v_raw, "voucher_xonly")
    pid = _xonly32_from_any(t_raw, "target_xonly")
    amt = _require_strict_int(kwargs.get("amount", amount_sats), "amount_sats")
    delay = _require_strict_int(kwargs.get("delay", delay_blocks), "delay_blocks")
    fee = _require_strict_int(kwargs.get("fee", fee_sats), "fee_sats")
    return _compile_bond_or_vouch(
        kind="vouch",
        pid=pid,
        own=own,
        amount_sats=amt,
        delay_blocks=delay,
        fee_sats=fee,
        hrp=hrp,
        fork_rules=fork_rules,
        height=height,
    )


def verify_equivocation_proof(
    *,
    pid_xonly: str | bytes,
    epoch: int,
    root_a: str | bytes,
    sig_a: str | bytes,
    root_b: str | bytes,
    sig_b: str | bytes,
) -> Dict[str, Any]:
    """Offline check of an equivocation fault proof (two distinct roots signed for one epoch)."""
    pid = _xonly32_from_any(pid_xonly, "pid_xonly")
    ra = _hex32(root_a, "root_a")
    rb = _hex32(root_b, "root_b")
    sa = bytes.fromhex(sig_a) if isinstance(sig_a, str) else bytes(sig_a)
    sb = bytes.fromhex(sig_b) if isinstance(sig_b, str) else bytes(sig_b)
    distinct = ra != rb
    sig_a_ok = bip340_verify_xonly(pid, head_msg_bytes(epoch, ra), sa)
    sig_b_ok = bip340_verify_xonly(pid, head_msg_bytes(epoch, rb), sb)
    ok = distinct and sig_a_ok and sig_b_ok
    return {
        "ok": ok,
        "slashable": ok,
        "fault": "equivocation",
        "distinct_roots": distinct,
        "sig_a_valid": sig_a_ok,
        "sig_b_valid": sig_b_ok,
    }


def verify_lie_proof(
    *,
    pid_xonly: str | bytes,
    x_hex: str | bytes,
    y_hex: str | bytes,
    sig: str | bytes,
) -> Dict[str, Any]:
    """Offline check of a false hash attestation proof (signed SHA256(x) = y where y != SHA256(x))."""
    pid = _xonly32_from_any(pid_xonly, "pid_xonly")
    xb = bytes.fromhex(x_hex) if isinstance(x_hex, str) else bytes(x_hex)
    yb = _hex32(y_hex, "y_hex")
    sb = bytes.fromhex(sig) if isinstance(sig, str) else bytes(sig)
    if len(xb) > MAX_HASH_ATTEST_X:
        return {"ok": False, "slashable": False, "fault": "lie", "error": f"x exceeds {MAX_HASH_ATTEST_X} bytes"}
    actual = sha256(xb)
    is_false = actual != yb
    sig_ok = bip340_verify_xonly(pid, hash_msg_bytes(xb, yb), sb)
    ok = is_false and sig_ok
    return {
        "ok": ok,
        "slashable": ok,
        "fault": "lie",
        "claim_is_false": is_false,
        "sig_valid": sig_ok,
        "actual_sha256": actual.hex(),
    }


# ------------------------------------------------------------------ 2. Launches (FUN Dual-Curve Covenant)
def _extract_anchor_pair(desc: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    anchors = desc.get("anchors")
    if isinstance(anchors, dict) and isinstance(anchors.get("btc"), dict) and isinstance(anchors.get("qwen"), dict):
        btc_a = dict(anchors["btc"])
        qwen_a = dict(anchors["qwen"])
    elif "btc_anchor_header" in desc and "qwen_anchor_header" in desc:
        btc_a = {
            "height": int(desc["btc_anchor_height"]),
            "header": str(desc["btc_anchor_header"]).strip().lower(),
            "period_time": int(desc.get("btc_anchor_period_time", 0)),
            "confs": int(desc.get("btc_confs", 1)),
            "regtest": bool(desc.get("btc_regtest", False)),
        }
        qwen_a = {
            "height": int(desc["qwen_anchor_height"]),
            "header": str(desc["qwen_anchor_header"]).strip().lower(),
            "period_time": int(desc.get("qwen_anchor_period_time", 0)),
            "confs": int(desc.get("qwen_confs", 6)),
            "regtest": bool(desc.get("qwen_regtest", False)),
        }
    elif isinstance(desc.get("hashfun_launch"), dict) and "btc_anchor_header" in desc["hashfun_launch"]:
        return _extract_anchor_pair(desc["hashfun_launch"])
    else:
        raise CovenantError("descriptor missing dual BTC + QWEN anchors")

    for label, a in (("btc", btc_a), ("qwen", qwen_a)):
        hdr = str(a.get("header") or "").strip().lower()
        if hdr:
            if not re.fullmatch(r"[0-9a-f]{160}", hdr):
                raise CovenantError(f"{label} anchor header must be 160-hex (80 bytes)")
            a["block_hash"] = sha256d(bytes.fromhex(hdr))[::-1].hex()
        elif a.get("block_hash"):
            a["block_hash"] = _hex32(a["block_hash"], f"{label}_anchor_hash").hex()
        else:
            raise CovenantError(f"{label} anchor missing header/block_hash")
        a["height"] = int(a.get("height", -1))
        if a["height"] < 0:
            raise CovenantError(f"{label} anchor height must be >= 0")
    return btc_a, qwen_a


def compile_launch(
    descriptor: Optional[Dict[str, Any]] = None,
    *,
    drawn_holder_xonly: Optional[str | bytes] = None,
    drawn_holder_spk: Optional[str | bytes] = None,
    work_btc: Optional[int] = None,
    work_qwen: Optional[int] = None,
    fee_sats: int = 1000,
    hrp: Optional[str] = None,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile a FUN dual-curve launch covenant (BTC + QWEN per-block obligations, zero premint, dual anchors)."""
    _forbid_operator_keys(kwargs)
    desc = descriptor if isinstance(descriptor, dict) else (kwargs.get("descriptor") or {})
    if not isinstance(desc, dict) or not desc:
        desc = dict(kwargs)
    _forbid_operator_keys(desc)

    # Check zero-premint invariant strictly (case-insensitive across top-level, issuance, hashfun_launch, and kwargs)
    issuance = desc.get("issuance") if isinstance(desc.get("issuance"), dict) else {}
    hf = desc.get("hashfun_launch") if isinstance(desc.get("hashfun_launch"), dict) else {}
    _forbid_operator_keys(hf)
    for container in (desc, issuance, hf, kwargs):
        for k, v in container.items():
            if str(k).strip().lower() in ("premint", "premine") and v not in (0, None, False):
                raise CovenantError(f"launch covenant forbids premint (got {k}={v!r}, must be 0)")
    premint_raw = issuance.get("premint", desc.get("premint", hf.get("premint", kwargs.get("premint", 0))))
    if isinstance(premint_raw, bool) or int(premint_raw) != 0:
        raise CovenantError(f"launch covenant forbids premint (got premint={premint_raw!r}, must be 0)")

    ticker = str(desc.get("ticker") or hf.get("ticker") or kwargs.get("ticker") or "").strip().upper()
    name = str(desc.get("name") or hf.get("name") or kwargs.get("name") or ticker).strip()
    if not ticker or not re.fullmatch(r"[A-Z0-9]{2,10}", ticker):
        raise CovenantError(f"invalid launch ticker: {ticker!r}")
    out_hrp = (hrp or desc.get("hrp") or hf.get("hrp") or asset_hrp(ticker)).strip().lower()

    btc_a, qwen_a = _extract_anchor_pair(desc)

    virtual_work = int(desc.get("virtual_work") or issuance.get("virtual_work") or hf.get("virtual_work") or 70_583_785_146)
    virtual_tokens = int(desc.get("virtual_tokens") or issuance.get("virtual_tokens") or hf.get("virtual_tokens") or 1_200_000_000_000_000)
    graduation_tokens = int(desc.get("graduation_tokens") or issuance.get("graduation_tokens") or hf.get("graduation_tokens") or 886_971_109_040_074)
    if virtual_work <= 0 or virtual_tokens <= 0 or graduation_tokens <= 0 or graduation_tokens >= virtual_tokens:
        raise CovenantError("invalid FUN curve parameters: require 0 < graduation_tokens < virtual_tokens and virtual_work > 0")
    graduation_work = -(-(graduation_tokens * virtual_work) // (virtual_tokens - graduation_tokens))

    sats_num = int(desc.get("sats_num") or hf.get("sats_num") or kwargs.get("sats_num") or 3_777_893_186_333_495_102)
    sats_shift = int(desc.get("sats_shift") or hf.get("sats_shift") or kwargs.get("sats_shift") or 76)
    sats_min_payment = int(desc.get("sats_min_payment") or hf.get("sats_min_payment") or 10_000)
    qwen_num = int(desc.get("qwen_num") or hf.get("qwen_num") or kwargs.get("qwen_num") or 3_689_348_814_778_803_811)
    qwen_shift = int(desc.get("qwen_shift") or hf.get("qwen_shift") or kwargs.get("qwen_shift") or 66)
    qwen_min_payment = int(desc.get("qwen_min_payment") or hf.get("qwen_min_payment") or 10_000)
    creator_fee_bps = int(desc.get("creator_fee_bps") or issuance.get("creator_fee_bps") or hf.get("creator_fee_bps") or 100)
    if not (0 <= creator_fee_bps <= 1000):
        raise CovenantError(f"creator_fee_bps {creator_fee_bps} out of allowed bounds [0, 1000]")
    settle_deadline = int(desc.get("settle_deadline") or hf.get("settle_deadline") or kwargs.get("settle_deadline") or 17_280)
    if not (1 <= settle_deadline <= 0xFFFF):
        raise CovenantError(f"settle_deadline {settle_deadline} must be in 1..65535")

    creator_btc_spk = address_to_spk(
        desc.get("creator_btc_script") or hf.get("creator_btc_script") or desc.get("creator_script")
        or hf.get("creator_script") or kwargs.get("creator_script") or ("5120" + NUMS_XONLY_HEX)
    )
    creator_qwen_spk = address_to_spk(
        desc.get("creator_qwen_script") or hf.get("creator_qwen_script") or desc.get("creator_script")
        or hf.get("creator_script") or kwargs.get("creator_script") or ("5120" + NUMS_XONLY_HEX)
    )

    if drawn_holder_xonly is not None:
        holder_x = _xonly32_from_any(drawn_holder_xonly, "drawn_holder_xonly")
    else:
        # Deterministic valid point derived from descriptor anchors if caller inspects template without a drawn holder
        holder_x = _SECP_G[0].to_bytes(32, "big")
    holder_spk = address_to_spk(drawn_holder_spk) if drawn_holder_spk is not None else (b"\x51\x20" + holder_x)

    # Per-block dual-curve payment obligation math (matches hashfun/descriptor.py)
    wb = int(work_btc) if work_btc is not None else max(1, graduation_work // 1000)
    wq = int(work_qwen) if work_qwen is not None else max(1, graduation_work // 1000)
    btc_gross = max(sats_min_payment, (wb * sats_num) >> sats_shift)
    qwen_gross = max(qwen_min_payment, (wq * qwen_num) >> qwen_shift)

    btc_creator = (btc_gross * creator_fee_bps) // BPS_DENOM
    btc_holder = btc_gross - btc_creator
    qwen_creator = (qwen_gross * creator_fee_bps) // BPS_DENOM
    qwen_holder = qwen_gross - qwen_creator

    anchor_commit = sha256(
        b"qwfork-launch-anchors-v1:"
        + ticker.encode("ascii")
        + struct.pack("<I", btc_a["height"])
        + bytes.fromhex(btc_a["block_hash"])
        + struct.pack("<I", qwen_a["height"])
        + bytes.fromhex(qwen_a["block_hash"])
    )

    btc_outs: List[Tuple[bytes, int]] = [(holder_spk, btc_holder)]
    if btc_creator >= 546:
        btc_outs.append((creator_btc_spk, btc_creator))
    qwen_outs: List[Tuple[bytes, int]] = [(holder_spk, qwen_holder)]
    if qwen_creator >= 546:
        qwen_outs.append((creator_qwen_spk, qwen_creator))
    reclaim_sats = max(546, min(btc_gross, qwen_gross) - int(fee_sats))
    reclaim_outs = [(creator_btc_spk, reclaim_sats)]

    ctv_btc = compute_ctv_hash(outputs=btc_outs, sequences=[DEFAULT_SEQ], input_index=0)
    ctv_qwen = compute_ctv_hash(outputs=qwen_outs, sequences=[DEFAULT_SEQ], input_index=0)
    ctv_reclaim = compute_ctv_hash(outputs=reclaim_outs, sequences=[settle_deadline], input_index=0)

    btc_leg_commit = sha256(b"qwfork-launch-btc-leg-v1:" + anchor_commit + ctv_btc)
    qwen_leg_commit = sha256(b"qwfork-launch-qwen-leg-v1:" + anchor_commit + ctv_qwen)

    leaf_btc = (
        push_bytes(btc_leg_commit) + bytes([OP_DROP])
        + push_bytes(holder_x) + bytes([OP_CHECKSIGVERIFY])
        + push_bytes(ctv_btc) + bytes([OP_CHECKTEMPLATEVERIFY])
    )
    leaf_qwen = (
        push_bytes(qwen_leg_commit) + bytes([OP_DROP])
        + push_bytes(holder_x) + bytes([OP_CHECKSIGVERIFY])
        + push_bytes(ctv_qwen) + bytes([OP_CHECKTEMPLATEVERIFY])
    )
    leaf_timeout = (
        encode_script_num(settle_deadline) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP])
        + push_bytes(ctv_reclaim) + bytes([OP_CHECKTEMPLATEVERIFY])
    )

    tree = build_taproot_tree(
        NUMS_XONLY,
        [
            {
                "name": "btc_curve_obligation",
                "role": "btc-curve-drawn-holder-ctv-settlement",
                "script": leaf_btc,
                "asm": f"{btc_leg_commit.hex()} OP_DROP {holder_x.hex()} OP_CHECKSIGVERIFY {ctv_btc.hex()} OP_CTV",
                "opcodes": ["OP_DROP", "OP_CHECKSIGVERIFY", "OP_CTV"],
                "curve": "btc",
                "ctv_hash": ctv_btc.hex(),
                "leg_commitment": btc_leg_commit.hex(),
                "outputs_spec": [{"script_pubkey": spk.hex(), "sats": val} for spk, val in btc_outs],
                "witness_template": ["<drawn_holder_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "qwen_curve_obligation",
                "role": "qwen-curve-drawn-holder-ctv-settlement",
                "script": leaf_qwen,
                "asm": f"{qwen_leg_commit.hex()} OP_DROP {holder_x.hex()} OP_CHECKSIGVERIFY {ctv_qwen.hex()} OP_CTV",
                "opcodes": ["OP_DROP", "OP_CHECKSIGVERIFY", "OP_CTV"],
                "curve": "qwen",
                "ctv_hash": ctv_qwen.hex(),
                "leg_commitment": qwen_leg_commit.hex(),
                "outputs_spec": [{"script_pubkey": spk.hex(), "sats": val} for spk, val in qwen_outs],
                "witness_template": ["<drawn_holder_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "settle_timeout_reclaim",
                "role": "csv-ctv-settle-deadline-reclaim",
                "script": leaf_timeout,
                "asm": f"{settle_deadline} OP_CSV OP_DROP {ctv_reclaim.hex()} OP_CTV",
                "opcodes": ["OP_CSV", "OP_DROP", "OP_CTV"],
                "ctv_hash": ctv_reclaim.hex(),
                "outputs_spec": [{"script_pubkey": spk.hex(), "sats": val} for spk, val in reclaim_outs],
                "witness_template": ["<leaf_script>", "<control_block>"],
                "sequence": settle_deadline,
            },
        ],
        hrp=out_hrp,
    )

    compiled = _finalize_covenant({
        "family": "launches",
        "schema": "qwfork-covenant-launch/1",
        "required_opcodes": list(FAMILY_SPECS["launches"]["required_opcodes"]),
        "ticker": ticker,
        "name": name,
        "premint": 0,
        "zero_premint_enforced": True,
        "anchor_commitment": anchor_commit.hex(),
        "anchors": {
            "btc": {"height": btc_a["height"], "block_hash": btc_a["block_hash"], "confs": btc_a.get("confs", 1)},
            "qwen": {"height": qwen_a["height"], "block_hash": qwen_a["block_hash"], "confs": qwen_a.get("confs", 6)},
        },
        "dual_curve": {
            "virtual_work": virtual_work,
            "virtual_tokens": virtual_tokens,
            "graduation_tokens": graduation_tokens,
            "graduation_work": graduation_work,
            "creator_fee_bps": creator_fee_bps,
            "settle_deadline": settle_deadline,
            "btc_leg": {
                "sats_num": sats_num,
                "sats_shift": sats_shift,
                "min_payment": sats_min_payment,
                "sample_work": wb,
                "gross_obligation_sats": btc_gross,
                "holder_sats": btc_holder,
                "creator_fee_sats": btc_creator,
            },
            "qwen_leg": {
                "qwen_num": qwen_num,
                "qwen_shift": qwen_shift,
                "min_payment": qwen_min_payment,
                "sample_work": wq,
                "gross_obligation_sats": qwen_gross,
                "holder_sats": qwen_holder,
                "creator_fee_sats": qwen_creator,
            },
        },
        "drawn_holder_xonly": holder_x.hex(),
        "key_path_spendable": False,
        **tree,
    })
    _enforce_compatibility(compiled, fork_rules, height=height)
    return compiled


# ------------------------------------------------------------------ 3. Perps (matches tools/covenant_perp.py)
def outcome_attestation_msg(contract_id: str, symbol: str, bucket_idx: int, price_int: int, ctv_hash: bytes) -> bytes:
    """Canonical 32-byte message signed by oracle BIP340 key for OP_CSFS (exact match to tools/covenant_perp.py)."""
    return hashlib.sha256(
        f"QWEN-CSFS-SETTLE-v1:{contract_id}:{symbol.upper()}:{int(bucket_idx)}:{int(price_int)}:".encode("utf-8") + ctv_hash
    ).digest()


def compute_perp_funding_margin(
    *,
    long_collateral_sats: int,
    short_collateral_sats: int,
    entry_price_int: int,
    mark_price_int: int,
    leverage: int,
    funding_rate_bps: int = 0,
    maintenance_margin_bps: Optional[int] = None,
) -> Dict[str, Any]:
    """Deterministic integer replayable funding accrual & maintenance margin check."""
    l_col = int(long_collateral_sats)
    s_col = int(short_collateral_sats)
    entry = int(entry_price_int)
    mark = int(mark_price_int)
    lev = max(1, min(100, int(leverage)))
    if l_col <= 0 or s_col <= 0 or entry <= 0 or mark <= 0:
        raise CovenantError("collateral and prices must be positive integers")

    im_bps = max(100, BPS_DENOM // lev)
    mm_bps = int(maintenance_margin_bps) if maintenance_margin_bps is not None else max(50, im_bps // 2)
    if mm_bps >= im_bps:
        raise CovenantError(f"maintenance_margin_bps ({mm_bps}) must be < initial_margin_bps ({im_bps})")

    base_margin = min(l_col, s_col)
    notional_sats = base_margin * lev
    # Zero-sum funding: positive rate -> long pays short; negative rate -> short pays long
    f_bps = int(funding_rate_bps)
    if f_bps >= 0:
        funding_long_to_short = (notional_sats * f_bps) // BPS_DENOM
    else:
        funding_long_to_short = -((notional_sats * (-f_bps)) // BPS_DENOM)

    # Linear PnL bounded by total collateral
    raw_pnl_long = (notional_sats * (mark - entry)) // entry
    long_equity = l_col + raw_pnl_long - funding_long_to_short
    short_equity = s_col - raw_pnl_long + funding_long_to_short
    mm_req = (notional_sats * mm_bps + BPS_DENOM - 1) // BPS_DENOM

    long_liq_price = max(1, (entry * (BPS_DENOM - im_bps + mm_bps)) // BPS_DENOM)
    short_liq_price = max(1, (entry * (BPS_DENOM + im_bps - mm_bps)) // BPS_DENOM)

    return {
        "leverage": lev,
        "initial_margin_bps": im_bps,
        "maintenance_margin_bps": mm_bps,
        "notional_sats": notional_sats,
        "maintenance_margin_sats": mm_req,
        "funding_rate_bps": f_bps,
        "funding_long_to_short_sats": funding_long_to_short,
        "entry_price_int": entry,
        "mark_price_int": mark,
        "raw_pnl_long_sats": raw_pnl_long,
        "long_equity_sats": long_equity,
        "short_equity_sats": short_equity,
        "conservation_ok": (long_equity + short_equity) == (l_col + s_col),
        "long_liquidatable": long_equity <= mm_req,
        "short_liquidatable": short_equity <= mm_req,
        "long_liq_price_int": long_liq_price,
        "short_liq_price_int": short_liq_price,
    }


def _leaf_csv_ctv_refund(csv_blocks: int, ctv_refund: bytes) -> bytes:
    return encode_script_num(int(csv_blocks)) + bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]) + push_bytes(ctv_refund) + bytes([OP_CHECKTEMPLATEVERIFY])


def _leaf_coop_2of2(long_x: bytes, short_x: bytes) -> bytes:
    return push_bytes(long_x) + bytes([OP_CHECKSIG]) + push_bytes(short_x) + bytes([OP_CHECKSIGADD, OP_2, OP_EQUAL])


def _leaf_csfs_ctv_outcome(outcome_msg32: bytes, oracle_x: bytes, ctv_hash32: bytes) -> bytes:
    return (
        push_bytes(outcome_msg32)
        + push_bytes(oracle_x)
        + bytes([OP_CHECKSIGFROMSTACK, OP_VERIFY])
        + push_bytes(ctv_hash32)
        + bytes([OP_CHECKTEMPLATEVERIFY])
    )


def compile_perp(
    *,
    contract_id: str,
    symbol: str,
    asset: str = "QWEN",
    long_xonly: Optional[str | bytes] = None,
    short_xonly: Optional[str | bytes] = None,
    long_payout_addr: str = "",
    short_payout_addr: str = "",
    oracle_xonly: Optional[str | bytes] = None,
    long_collateral_sats: int = 50_000_000,
    short_collateral_sats: int = 50_000_000,
    entry_price_int: int = 100_000,
    leverage: int = 10,
    fee_sats: int = 500,
    csv_blocks: int = 144,
    num_buckets: int = 9,
    funding_rate_bps: int = 0,
    maintenance_margin_bps: Optional[int] = None,
    hrp: Optional[str] = None,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile a zero-custody OP_CSFS + OP_CTV + OP_CSV perpetual contract (matches tools/covenant_perp.py)."""
    _forbid_operator_keys(kwargs)
    l_raw = long_xonly if long_xonly is not None else kwargs.get("long_xonly_hex")
    s_raw = short_xonly if short_xonly is not None else kwargs.get("short_xonly_hex")
    o_raw = oracle_xonly if oracle_xonly is not None else kwargs.get("oracle_xonly_hex")
    if l_raw is None or s_raw is None or o_raw is None:
        raise CovenantError("compile_perp requires long_xonly, short_xonly, and oracle_xonly")

    a = asset.strip().upper()
    sym = symbol.strip().upper()
    out_hrp = (hrp or asset_hrp(a)).strip().lower()
    l_pub = _xonly32_from_any(l_raw, "long_xonly")
    s_pub = _xonly32_from_any(s_raw, "short_xonly")
    o_pub = _xonly32_from_any(o_raw, "oracle_xonly")

    l_addr = long_payout_addr or segwit_encode(out_hrp, 1, l_pub)
    s_addr = short_payout_addr or segwit_encode(out_hrp, 1, s_pub)
    l_spk = address_to_spk(l_addr)
    s_spk = address_to_spk(s_addr)

    l_col = int(long_collateral_sats)
    s_col = int(short_collateral_sats)
    fee = int(fee_sats)
    total_pot = l_col + s_col
    net_pot = total_pot - fee
    if net_pot <= 2000:
        raise CovenantError("total collateral too small after fee")
    lev = max(1, min(100, int(leverage)))
    nb = max(3, min(31, int(num_buckets)))
    csv = int(csv_blocks)
    if not (1 <= csv <= 0xFFFF):
        raise CovenantError(f"csv_blocks {csv} must be in 1..65535")

    # Leaf 0: Atomic mutual timeout refund (OP_CSV + OP_CTV, zero signatures!)
    ref_l = max(547, l_col - fee // 2)
    ref_s = max(547, net_pot - ref_l)
    refund_outs = [(l_spk, ref_l), (s_spk, ref_s)]
    ctv_refund = compute_ctv_hash(outputs=refund_outs, sequences=[csv], input_index=0)
    leaf0_sc = _leaf_csv_ctv_refund(csv, ctv_refund)

    # Leaf 1: Cooperative 2-of-2 peer-to-peer close (OP_CHECKSIGADD)
    leaf1_sc = _leaf_coop_2of2(l_pub, s_pub)

    # Leaves 2..(2+nb-1): Oracle-enforced OP_CSFS + OP_CTV discrete payout tree
    max_move_bps = int(round(BPS_DENOM / lev))
    named_leaves: List[Dict[str, Any]] = [
        {
            "name": "mutual_timeout_refund",
            "role": "atomic-mutual-csv-ctv-refund",
            "script": leaf0_sc,
            "asm": f"{csv} OP_CSV OP_DROP {ctv_refund.hex()} OP_CTV",
            "opcodes": ["OP_CSV", "OP_DROP", "OP_CTV"],
            "ctv_hash": ctv_refund.hex(),
            "outputs_spec": [
                {"addr": l_addr, "sats": ref_l},
                {"addr": s_addr, "sats": ref_s},
            ],
            "witness_template": ["<leaf_script>", "<control_block>"],
            "sequence": csv,
        },
        {
            "name": "coop_2of2_close",
            "role": "p2p-cooperative-2of2-close",
            "script": leaf1_sc,
            "asm": f"{l_pub.hex()} OP_CHECKSIG {s_pub.hex()} OP_CHECKSIGADD OP_2 OP_EQUAL",
            "opcodes": ["OP_CHECKSIG", "OP_CHECKSIGADD", "OP_2", "OP_EQUAL"],
            "witness_template": ["<short_sig64>", "<long_sig64>", "<leaf_script>", "<control_block>"],
            "sequence": DEFAULT_SEQ,
        },
    ]

    outcome_meta: List[Dict[str, Any]] = []
    for i in range(nb):
        frac = -1.0 + (2.0 * i) / (nb - 1)
        px_i = max(1, int(round(int(entry_price_int) * (1.0 + (frac * max_move_bps) / 10_000.0))))
        if i == 0:
            outs_i = [(s_spk, net_pot)]
            l_out, s_out = 0, net_pot
            label = "LONG_LIQ"
        elif i == nb - 1:
            outs_i = [(l_spk, net_pot)]
            l_out, s_out = net_pot, 0
            label = "SHORT_LIQ"
        else:
            pnl_l = int(round(frac * min(l_col, s_col)))
            l_out = max(547, min(net_pot - 547, l_col + pnl_l - fee // 2))
            s_out = net_pot - l_out
            outs_i = [(l_spk, l_out), (s_spk, s_out)]
            label = (
                "ENTRY_FLAT" if abs(frac) < 1e-6
                else (f"LONG+{int(round(frac * 100))}%" if frac > 0 else f"SHORT+{int(round(-frac * 100))}%")
            )
        ctv_i = compute_ctv_hash(outputs=outs_i, sequences=[DEFAULT_SEQ], input_index=0)
        msg_i = outcome_attestation_msg(contract_id, sym, i, px_i, ctv_i)
        sc_i = _leaf_csfs_ctv_outcome(msg_i, o_pub, ctv_i)
        outs_spec = (
            ([{"addr": l_addr, "sats": l_out}] if l_out > 0 else [])
            + ([{"addr": s_addr, "sats": s_out}] if s_out > 0 else [])
        )
        named_leaves.append({
            "name": f"outcome_{i}",
            "role": "oracle-csfs-ctv-settlement",
            "bucket_idx": i,
            "label": label,
            "settlement_price_int": px_i,
            "long_payout_sats": l_out,
            "short_payout_sats": s_out,
            "outputs_spec": outs_spec,
            "ctv_hash": ctv_i.hex(),
            "outcome_msg": msg_i.hex(),
            "script": sc_i,
            "asm": f"{msg_i.hex()} {o_pub.hex()} OP_CSFS OP_VERIFY {ctv_i.hex()} OP_CTV",
            "opcodes": ["OP_CSFS", "OP_VERIFY", "OP_CTV"],
            "witness_template": ["<oracle_sig64>", "<leaf_script>", "<control_block>"],
            "sequence": DEFAULT_SEQ,
        })
        outcome_meta.append({"bucket_idx": i, "label": label})

    # Internal key = BIP327 MuSig2 KeyAgg(P_long, P_short) — ZERO operator key!
    p_int = musig2_keyagg_2of2(l_pub, s_pub)
    p_int_x = p_int[0].to_bytes(32, "big")
    tree = build_taproot_tree(p_int_x, named_leaves, hrp=out_hrp)

    funding_margin = compute_perp_funding_margin(
        long_collateral_sats=l_col,
        short_collateral_sats=s_col,
        entry_price_int=int(entry_price_int),
        mark_price_int=int(entry_price_int),
        leverage=lev,
        funding_rate_bps=int(funding_rate_bps),
        maintenance_margin_bps=maintenance_margin_bps,
    )

    compiled = _finalize_covenant({
        "family": "perps",
        "schema": "qwfork-covenant-perp/1",
        "custody_mode": "zero-custody-op-csfs-op-ctv-op-csv-covenant",
        "required_opcodes": list(FAMILY_SPECS["perps"]["required_opcodes"]),
        "contract_id": contract_id,
        "symbol": sym,
        "asset": a,
        "long_xonly": l_pub.hex(),
        "short_xonly": s_pub.hex(),
        "oracle_xonly": o_pub.hex(),
        "long_payout_addr": l_addr,
        "short_payout_addr": s_addr,
        "long_collateral_sats": l_col,
        "short_collateral_sats": s_col,
        "total_pot_sats": total_pot,
        "net_pot_sats": net_pot,
        "fee_sats": fee,
        "entry_price_int": int(entry_price_int),
        "leverage": lev,
        "csv_blocks": csv,
        "outcome_leaves_count": len(outcome_meta),
        "funding_margin": funding_margin,
        "leaf0_mutual_refund": tree["leaves"][0],
        "leaf1_coop_2of2": tree["leaves"][1],
        "outcome_leaves": tree["leaves"][2:],
        **tree,
    })
    _enforce_compatibility(compiled, fork_rules, height=height)
    return compiled


# ------------------------------------------------------------------ 4. Swaps (Cross-Chain HTLC Covenant)
def verify_htlc_preimage(secret_hex: str | bytes, secret_hash_hex: str | bytes) -> Dict[str, Any]:
    """Verify that a 32-byte HTLC secret preimage hashes to `secret_hash` under SHA-256."""
    try:
        sec = bytes.fromhex(secret_hex.strip().lower()) if isinstance(secret_hex, str) else bytes(secret_hex)
        want = _hex32(secret_hash_hex, "secret_hash")
    except (ValueError, CovenantError) as e:
        return {"ok": False, "valid": False, "error": str(e)}
    if len(sec) != 32:
        return {"ok": False, "valid": False, "error": f"secret must be 32 bytes, got {len(sec)}"}
    got = sha256(sec)
    ok = got == want
    return {
        "ok": ok,
        "valid": ok,
        "secret_length": len(sec),
        "computed_hash": got.hex(),
        "expected_hash": want.hex(),
    }


def _build_p2wsh_htlc_script(secret_hash32: bytes, recipient_pub33: bytes, refund_pub33: bytes, timelock: int, timelock_mode: str = "cltv") -> bytes:
    """Exact match to `hashfun/htlc.py` & `tools/web.py:buildHTLC` (with optional CSV mode)."""
    tl_op = OP_CHECKLOCKTIMEVERIFY if timelock_mode == "cltv" else OP_CHECKSEQUENCEVERIFY
    return (
        bytes([OP_IF, OP_SIZE]) + encode_script_num(32) + bytes([OP_EQUALVERIFY, OP_SHA256])
        + push_bytes(secret_hash32) + bytes([OP_EQUALVERIFY])
        + push_bytes(recipient_pub33)
        + bytes([OP_ELSE])
        + encode_script_num(int(timelock)) + bytes([tl_op, OP_DROP])
        + push_bytes(refund_pub33)
        + bytes([OP_ENDIF, OP_CHECKSIG])
    )


def _compile_swap_leg(
    *,
    role: str,
    secret_hash: bytes,
    recipient_xonly: bytes,
    refund_xonly: bytes,
    timelock: int,
    timelock_mode: str,
    hrp: str,
    amount_sats: int,
    script_mode: str,
) -> Dict[str, Any]:
    tl_op = OP_CHECKLOCKTIMEVERIFY if timelock_mode == "cltv" else OP_CHECKSEQUENCEVERIFY
    tl_name = "OP_CLTV" if timelock_mode == "cltv" else "OP_CSV"

    # Canonical P2WSH / P2SH witness script (100% compatible with hashfun/htlc.py & BTC/BCH)
    r_pub33 = b"\x02" + recipient_xonly
    f_pub33 = b"\x02" + refund_xonly
    ws = _build_p2wsh_htlc_script(secret_hash, r_pub33, f_pub33, timelock, timelock_mode)
    ws_sha = sha256(ws)
    ws_h160 = hash160(ws)
    p2wsh_spk = b"\x00\x20" + ws_sha
    p2sh_spk = bytes([OP_HASH160, 20]) + ws_h160 + bytes([OP_EQUAL])
    p2wsh_addr = segwit_encode(hrp, 0, ws_sha) if hrp not in ("legacy", "bitcoincash", "ecash") else p2sh_encode(ws_h160)
    p2sh_addr = p2sh_encode(ws_h160)

    # Taproot 2-leaf script tree (NUMS internal key, zero operator key)
    claim_sc = (
        bytes([OP_SIZE]) + encode_script_num(32) + bytes([OP_EQUALVERIFY, OP_SHA256])
        + push_bytes(secret_hash) + bytes([OP_EQUALVERIFY])
        + push_bytes(recipient_xonly) + bytes([OP_CHECKSIG])
    )
    refund_sc = (
        encode_script_num(int(timelock)) + bytes([tl_op, OP_DROP])
        + push_bytes(refund_xonly) + bytes([OP_CHECKSIG])
    )
    tr_tree = build_taproot_tree(
        NUMS_XONLY,
        [
            {
                "name": f"{role}_claim",
                "role": "htlc-hashlock-claim",
                "script": claim_sc,
                "asm": f"OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 {secret_hash.hex()} OP_EQUALVERIFY {recipient_xonly.hex()} OP_CHECKSIG",
                "opcodes": ["OP_SIZE", "OP_EQUALVERIFY", "OP_SHA256", "OP_CHECKSIG"],
                "witness_template": ["<recipient_sig64>", "<secret_preimage32>", "<leaf_script>", "<control_block>"],
            },
            {
                "name": f"{role}_refund",
                "role": f"htlc-{timelock_mode}-refund",
                "script": refund_sc,
                "asm": f"{timelock} {tl_name} OP_DROP {refund_xonly.hex()} OP_CHECKSIG",
                "opcodes": [tl_name, "OP_DROP", "OP_CHECKSIG"],
                "timelock": int(timelock),
                "timelock_mode": timelock_mode,
                "witness_template": ["<refund_sig64>", "<leaf_script>", "<control_block>"],
            },
        ],
        hrp=hrp if hrp not in ("legacy", "bitcoincash", "ecash") else "bc",
    )

    if script_mode == "taproot":
        primary_spk = tr_tree["script_pubkey"]
        primary_addr = tr_tree["address"]
    elif script_mode == "p2wsh":
        primary_spk = p2wsh_spk.hex()
        primary_addr = p2wsh_addr
    else:
        primary_spk = p2sh_spk.hex()
        primary_addr = p2sh_addr

    return {
        "role": role,
        "script_mode": script_mode,
        "hrp": hrp,
        "amount_sats": int(amount_sats),
        "secret_hash": secret_hash.hex(),
        "recipient_xonly": recipient_xonly.hex(),
        "refund_xonly": refund_xonly.hex(),
        "timelock": int(timelock),
        "timelock_mode": timelock_mode,
        "script_pubkey": primary_spk,
        "address": primary_addr,
        "htlc_witness_script_hex": ws.hex(),
        "htlc_witness_script_asm": (
            f"OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 {secret_hash.hex()} OP_EQUALVERIFY {r_pub33.hex()} "
            f"OP_ELSE {timelock} {tl_name} OP_DROP {f_pub33.hex()} OP_ENDIF OP_CHECKSIG"
        ),
        "p2wsh_script_pubkey": p2wsh_spk.hex(),
        "p2wsh_address": p2wsh_addr,
        "p2sh_script_pubkey": p2sh_spk.hex(),
        "p2sh_address": p2sh_addr,
        "taproot": tr_tree,
        "p2wsh_redeem_witness_template": ["<recipient_ecdsa_sig>", "<secret_preimage32>", "01", "<htlc_witness_script>"],
        "p2wsh_refund_witness_template": ["<refund_ecdsa_sig>", "", "<htlc_witness_script>"],
    }


def compile_swap(
    *,
    secret_hash: Optional[str | bytes] = None,
    initiator_xonly: Optional[str | bytes] = None,
    responder_xonly: Optional[str | bytes] = None,
    timelock_a: int = 144,
    timelock_b: int = 72,
    initiator_hrp: str = "bc",
    responder_hrp: str = "bc",
    amount_a_sats: int = 100_000,
    amount_b_sats: int = 100_000,
    timelock_mode: str = "cltv",
    script_mode: Optional[str] = None,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile a two-leg cross-chain HTLC swap covenant (initiator leg T_a > responder leg T_b)."""
    _forbid_operator_keys(kwargs)
    sh_raw = secret_hash if secret_hash is not None else kwargs.get("hashlock")
    init_raw = initiator_xonly if initiator_xonly is not None else (kwargs.get("initiator_pub") or kwargs.get("taker_xonly"))
    resp_raw = responder_xonly if responder_xonly is not None else (kwargs.get("responder_pub") or kwargs.get("maker_xonly"))
    if sh_raw is None or init_raw is None or resp_raw is None:
        raise CovenantError("compile_swap requires secret_hash, initiator_xonly, and responder_xonly")

    sh = _hex32(sh_raw, "secret_hash")
    init_x = _xonly32_from_any(init_raw, "initiator_xonly")
    resp_x = _xonly32_from_any(resp_raw, "responder_xonly")

    tla = int(timelock_a)
    tlb = int(timelock_b)
    if tla <= 0 or tlb <= 0:
        raise CovenantError("timelock_a and timelock_b must be positive")
    if tla <= tlb:
        raise CovenantError(f"Nash safety invariant violated: initiator timelock_a ({tla}) must be > responder timelock_b ({tlb})")

    tl_mode = str(timelock_mode).strip().lower()
    if tl_mode not in ("cltv", "csv"):
        raise CovenantError("timelock_mode must be 'cltv' or 'csv'")
    if tl_mode == "csv" and (tla > 0xFFFF or tlb > 0xFFFF):
        raise CovenantError("CSV relative timelocks must fit in 1..65535 blocks")

    # Select script_mode: explicit if caller provided, else taproot if active (or no fork_rules), else p2wsh/p2sh
    if script_mode is not None:
        sm = str(script_mode).strip().lower()
        if sm not in ("taproot", "p2wsh", "p2sh"):
            raise CovenantError("script_mode must be 'taproot', 'p2wsh', or 'p2sh'")
    elif fork_rules is not None:
        act = extract_active_opcodes(fork_rules, height=height)
        if "OP_TAPROOT" in act:
            sm = "taproot"
        elif "OP_SEGWIT" in act:
            sm = "p2wsh"
        else:
            sm = "p2sh"
    else:
        sm = "taproot"

    tl_op_name = "OP_CLTV" if tl_mode == "cltv" else "OP_CSV"
    req_ops = ["OP_SHA256", tl_op_name, "OP_SIZE", "OP_EQUALVERIFY", "OP_DROP", "OP_CHECKSIG"]
    if sm == "taproot":
        req_ops = ["OP_TAPROOT"] + req_ops
    elif sm == "p2wsh":
        req_ops = ["OP_SEGWIT", "OP_IF", "OP_ELSE", "OP_ENDIF"] + req_ops
    else:
        req_ops = ["OP_IF", "OP_ELSE", "OP_ENDIF", "OP_HASH160"] + req_ops

    # Initiator locks on Chain A (recipient=responder, refund=initiator after T_a)
    init_leg = _compile_swap_leg(
        role="initiator",
        secret_hash=sh,
        recipient_xonly=resp_x,
        refund_xonly=init_x,
        timelock=tla,
        timelock_mode=tl_mode,
        hrp=initiator_hrp.strip().lower(),
        amount_sats=int(amount_a_sats),
        script_mode=sm,
    )
    # Responder locks on Chain B (recipient=initiator, refund=responder after T_b < T_a)
    resp_leg = _compile_swap_leg(
        role="responder",
        secret_hash=sh,
        recipient_xonly=init_x,
        refund_xonly=resp_x,
        timelock=tlb,
        timelock_mode=tl_mode,
        hrp=responder_hrp.strip().lower(),
        amount_sats=int(amount_b_sats),
        script_mode=sm,
    )

    # Top-level Taproot fields expose initiator_leg's tree (while both legs are verified!)
    primary_tr = init_leg["taproot"]
    compiled = _finalize_covenant({
        "family": "swaps",
        "schema": "qwfork-covenant-swap/1",
        "required_opcodes": req_ops,
        "script_mode": sm,
        "timelock_mode": tl_mode,
        "secret_hash": sh.hex(),
        "initiator_xonly": init_x.hex(),
        "responder_xonly": resp_x.hex(),
        "timelock_a": tla,
        "timelock_b": tlb,
        "nash_timelock_order_ok": tla > tlb,
        "key_path_spendable": False,
        "initiator_leg": init_leg,
        "responder_leg": resp_leg,
        "internal_xonly": primary_tr["internal_xonly"],
        "output_xonly": primary_tr["output_xonly"],
        "output_parity": primary_tr["output_parity"],
        "merkle_root": primary_tr["merkle_root"] if sm == "taproot" else sha256(bytes.fromhex(init_leg["htlc_witness_script_hex"])).hex(),
        "script_pubkey": init_leg["script_pubkey"],
        "address": init_leg["address"],
        "hrp": init_leg["hrp"],
        "leaves": primary_tr["leaves"],
    })
    _enforce_compatibility(compiled, fork_rules, height=height)
    return compiled


# ------------------------------------------------------------------ 5. Pegs (Sovereign Asset Peg Covenant)
def peg_attestation_msg(
    action: str,
    ticker: str,
    btc_anchor_hash: bytes,
    qwen_anchor_hash: bytes,
    oracle_feed_id: str,
    rate_sats_per_unit: int,
    ctv_hash: bytes,
) -> bytes:
    """Canonical 32-byte oracle attestation message bound to BTC + QWEN genesis anchors."""
    return hashlib.sha256(
        f"QWEN-PEG-{action.upper()}-v1:{ticker.upper()}:{oracle_feed_id}:{int(rate_sats_per_unit)}:".encode("utf-8")
        + btc_anchor_hash
        + qwen_anchor_hash
        + ctv_hash
    ).digest()


def compile_peg(
    *,
    ticker: Optional[str] = None,
    asset_name: Optional[str] = None,
    oracle_xonly: Optional[str | bytes] = None,
    holder_xonly: Optional[str | bytes] = None,
    holder_payout_addr: str = "",
    reserve_payout_addr: str = "",
    btc_anchor_height: Optional[int] = None,
    btc_anchor_hash: Optional[str | bytes] = None,
    qwen_anchor_height: Optional[int] = None,
    qwen_anchor_hash: Optional[str | bytes] = None,
    oracle_feed_id: str = "",
    rate_sats_per_unit: int = COIN,
    collateral_sats: int = 1_000_000,
    peg_units: int = COIN,
    fee_sats: int = 1000,
    csv_blocks: int = 144,
    hrp: Optional[str] = None,
    descriptor: Optional[Dict[str, Any]] = None,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Compile an asset peg covenant (XAU/XAG/XPT/XPD/XCU/USD/JPY/CNY) with zero opaque operator key."""
    _forbid_operator_keys(kwargs)

    desc = descriptor if isinstance(descriptor, dict) else kwargs.get("descriptor")
    if isinstance(desc, dict):
        btc_a, qwen_a = _extract_anchor_pair(desc)
        tk = (ticker or desc.get("ticker") or "").strip().upper()
        nm = (asset_name or desc.get("name") or tk).strip()
        out_hrp = (hrp or desc.get("hrp") or asset_hrp(tk)).strip().lower()
        bh = int(btc_anchor_height) if btc_anchor_height is not None else btc_a["height"]
        bhash = _hex32(btc_anchor_hash, "btc_anchor_hash") if btc_anchor_hash is not None else bytes.fromhex(btc_a["block_hash"])
        qh = int(qwen_anchor_height) if qwen_anchor_height is not None else qwen_a["height"]
        qhash = _hex32(qwen_anchor_hash, "qwen_anchor_hash") if qwen_anchor_hash is not None else bytes.fromhex(qwen_a["block_hash"])
    else:
        tk = (ticker or "").strip().upper()
        nm = (asset_name or tk).strip()
        out_hrp = (hrp or asset_hrp(tk)).strip().lower()
        if btc_anchor_height is None or btc_anchor_hash is None or qwen_anchor_height is None or qwen_anchor_hash is None:
            raise CovenantError("compile_peg requires both BTC and QWEN genesis anchors (or a fork descriptor)")
        bh = int(btc_anchor_height)
        bhash = _hex32(btc_anchor_hash, "btc_anchor_hash")
        qh = int(qwen_anchor_height)
        qhash = _hex32(qwen_anchor_hash, "qwen_anchor_hash")

    if not tk or not re.fullmatch(r"[A-Z0-9]{2,10}", tk):
        raise CovenantError(f"invalid peg ticker: {tk!r}")
    if bh < 0 or qh < 0:
        raise CovenantError("anchor heights must be >= 0")

    o_raw = oracle_xonly if oracle_xonly is not None else kwargs.get("oracle_xonly_hex")
    h_raw = holder_xonly if holder_xonly is not None else (kwargs.get("holder_xonly_hex") or kwargs.get("user_xonly"))
    if o_raw is None or h_raw is None:
        raise CovenantError("compile_peg requires oracle_xonly and holder_xonly")
    o_pub = _xonly32_from_any(o_raw, "oracle_xonly")
    h_pub = _xonly32_from_any(h_raw, "holder_xonly")

    col = int(collateral_sats)
    fee = int(fee_sats)
    net = col - fee
    if net <= 546:
        raise CovenantError("collateral_sats too small after fee")
    rate = int(rate_sats_per_unit)
    units = int(peg_units)
    if rate <= 0 or units <= 0:
        raise CovenantError("rate_sats_per_unit and peg_units must be positive integers")
    csv = int(csv_blocks)
    if not (1 <= csv <= 0xFFFF):
        raise CovenantError("csv_blocks must be in 1..65535")

    h_addr = holder_payout_addr or segwit_encode(out_hrp, 1, h_pub)
    r_addr = reserve_payout_addr or segwit_encode("bc", 1, h_pub)
    h_spk = address_to_spk(h_addr)
    r_spk = address_to_spk(r_addr)
    feed = oracle_feed_id.strip() or f"pyth:{tk}-USD"

    # Mint settlement: locks reserve collateral into peg reserve scriptPubKey
    mint_outs = [(r_spk, net)]
    ctv_mint = compute_ctv_hash(outputs=mint_outs, sequences=[DEFAULT_SEQ], input_index=0)
    mint_msg = peg_attestation_msg("mint", tk, bhash, qhash, feed, rate, ctv_mint)
    leaf_mint = _leaf_csfs_ctv_outcome(mint_msg, o_pub, ctv_mint)

    # Redeem settlement: releases exact BTC/collateral payout to holder's scriptPubKey
    redeem_outs = [(h_spk, net)]
    ctv_redeem = compute_ctv_hash(outputs=redeem_outs, sequences=[DEFAULT_SEQ], input_index=0)
    redeem_msg = peg_attestation_msg("redeem", tk, bhash, qhash, feed, rate, ctv_redeem)
    leaf_redeem = _leaf_csfs_ctv_outcome(redeem_msg, o_pub, ctv_redeem)

    # Timeout refund: permissionless CSV+CTV escape back to holder if oracle stalls
    refund_outs = [(h_spk, net)]
    ctv_refund = compute_ctv_hash(outputs=refund_outs, sequences=[csv], input_index=0)
    leaf_refund = _leaf_csv_ctv_refund(csv, ctv_refund)

    # Internal key is NUMS — ZERO opaque operator key anywhere!
    tree = build_taproot_tree(
        NUMS_XONLY,
        [
            {
                "name": "mint_settle",
                "role": "oracle-csfs-ctv-peg-mint",
                "script": leaf_mint,
                "asm": f"{mint_msg.hex()} {o_pub.hex()} OP_CSFS OP_VERIFY {ctv_mint.hex()} OP_CTV",
                "opcodes": ["OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "attestation_msg": mint_msg.hex(),
                "ctv_hash": ctv_mint.hex(),
                "outputs_spec": [{"addr": r_addr, "sats": net}],
                "witness_template": ["<oracle_mint_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "redeem_settle",
                "role": "oracle-csfs-ctv-peg-redeem",
                "script": leaf_redeem,
                "asm": f"{redeem_msg.hex()} {o_pub.hex()} OP_CSFS OP_VERIFY {ctv_redeem.hex()} OP_CTV",
                "opcodes": ["OP_CSFS", "OP_VERIFY", "OP_CTV"],
                "attestation_msg": redeem_msg.hex(),
                "ctv_hash": ctv_redeem.hex(),
                "outputs_spec": [{"addr": h_addr, "sats": net}],
                "witness_template": ["<oracle_redeem_sig64>", "<leaf_script>", "<control_block>"],
                "sequence": DEFAULT_SEQ,
            },
            {
                "name": "timeout_refund",
                "role": "permissionless-csv-ctv-refund",
                "script": leaf_refund,
                "asm": f"{csv} OP_CSV OP_DROP {ctv_refund.hex()} OP_CTV",
                "opcodes": ["OP_CSV", "OP_DROP", "OP_CTV"],
                "ctv_hash": ctv_refund.hex(),
                "outputs_spec": [{"addr": h_addr, "sats": net}],
                "witness_template": ["<leaf_script>", "<control_block>"],
                "sequence": csv,
            },
        ],
        hrp=out_hrp,
    )

    compiled = _finalize_covenant({
        "family": "pegs",
        "schema": "qwfork-covenant-peg/1",
        "required_opcodes": list(FAMILY_SPECS["pegs"]["required_opcodes"]),
        "ticker": tk,
        "asset_name": nm,
        "oracle_feed_id": feed,
        "oracle_xonly": o_pub.hex(),
        "holder_xonly": h_pub.hex(),
        "holder_payout_addr": h_addr,
        "reserve_payout_addr": r_addr,
        "rate_sats_per_unit": rate,
        "collateral_sats": col,
        "net_settlement_sats": net,
        "peg_units": units,
        "fee_sats": fee,
        "csv_blocks": csv,
        "anchors": {
            "btc": {"height": bh, "block_hash": bhash.hex()},
            "qwen": {"height": qh, "block_hash": qhash.hex()},
        },
        "key_path_spendable": False,
        **tree,
    })
    _enforce_compatibility(compiled, fork_rules, height=height)
    return compiled


# ------------------------------------------------------------------ Unified Dispatcher & Verifier
def compile_covenant(
    family: str,
    params: Dict[str, Any],
    *,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
) -> Dict[str, Any]:
    """Compile any of the 5 covenant families from a params dict, enforcing fork opcode compatibility."""
    if not isinstance(params, dict):
        raise CovenantError("params must be a dict")
    raw_fam = str(family or "").strip().lower()
    fam = _normalize_family(raw_fam)

    if fam == "bonds_and_vouches":
        kind = str(params.get("kind") or ("vouch" if raw_fam in ("vouch", "vouches") or ("voucher_xonly" in params and "target_xonly" in params) else "bond")).strip().lower()
        p = {k: v for k, v in params.items() if k != "kind"}
        if kind == "vouch":
            return compile_vouch(fork_rules=fork_rules, height=height, **p)
        if kind == "bond":
            return compile_bond(fork_rules=fork_rules, height=height, **p)
        raise CovenantError(f"bonds_and_vouches kind must be 'bond' or 'vouch', got {kind!r}")

    if fam == "launches":
        if "descriptor" in params:
            p = {k: v for k, v in params.items() if k != "descriptor"}
            return compile_launch(params["descriptor"], fork_rules=fork_rules, height=height, **p)
        return compile_launch(params, fork_rules=fork_rules, height=height)

    if fam == "perps":
        return compile_perp(fork_rules=fork_rules, height=height, **params)

    if fam == "swaps":
        return compile_swap(fork_rules=fork_rules, height=height, **params)

    if fam == "pegs":
        return compile_peg(fork_rules=fork_rules, height=height, **params)

    raise CovenantError(f"unsupported covenant family: {family!r}")


def verify_covenant(
    compiled: Dict[str, Any],
    *,
    fork_rules: Optional[Dict[str, Any]] = None,
    height: int = 1,
) -> Dict[str, Any]:
    """Cryptographically and structurally verify a compiled covenant program."""
    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    def note(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not isinstance(compiled, dict):
        note("structure", False, "compiled covenant must be a dict")
        return {"ok": False, "checks": checks, "errors": errors}

    required_keys = (
        "family", "schema", "required_opcodes", "leaves", "merkle_root",
        "script_pubkey", "commitment_hash", "operator_key_present", "unsigned_only",
    )
    missing_keys = [k for k in required_keys if k not in compiled]
    note("required_fields", not missing_keys, "all required fields present" if not missing_keys else f"missing {missing_keys}")
    if missing_keys:
        return {"ok": False, "checks": checks, "errors": errors}

    fam = str(compiled["family"])
    note("known_family", fam in COVENANT_FAMILIES, f"family={fam}")
    note("no_operator_key", compiled["operator_key_present"] is False, "operator_key_present must be False")
    note("unsigned_only", compiled["unsigned_only"] is True, "unsigned_only must be True")

    # Recompute canonical commitment_hash
    body_for_hash = {k: v for k, v in compiled.items() if k != "commitment_hash"}
    expected_commit = canonical_hash(body_for_hash)
    note(
        "commitment_hash",
        compiled["commitment_hash"] == expected_commit,
        "matches canonical sha256" if compiled["commitment_hash"] == expected_commit else "commitment_hash mismatch (tampered)",
    )

    # Taproot / script tree verification
    is_taproot = compiled.get("script_mode", "taproot") == "taproot"
    if is_taproot:
        tr_errs = verify_taproot_tree(compiled)
        note("taproot_tree", not tr_errs, "merkle branches and TapTweak verified" if not tr_errs else "; ".join(tr_errs))

    # Family-specific deep invariant checks
    if fam == "bonds_and_vouches":
        note("nums_internal_key", compiled.get("internal_xonly") == NUMS_XONLY_HEX, "internal key must be NUMS (no key-path spend)")
        s1 = compiled.get("stage1") or {}
        s1_consistent = isinstance(s1, dict) and s1.get("script_pubkey") == compiled.get("script_pubkey") and s1.get("leaves") == compiled.get("leaves")
        note("stage1_consistent", s1_consistent, "stage1 matches top-level script_pubkey and leaves")
        s2 = compiled.get("stage2") or {}
        s2_errs = verify_taproot_tree(s2) if isinstance(s2, dict) else ["missing stage2"]
        note("stage2_taproot_tree", not s2_errs, "stage2 unbonding tree verified" if not s2_errs else "; ".join(s2_errs))
        s1_leaf_list = compiled.get("leaves") or []
        s2_leaf_list = (s2.get("leaves") or []) if isinstance(s2, dict) else []
        exact_bond_leaves = (
            len(s1_leaf_list) == 3
            and [lf.get("name") for lf in s1_leaf_list] == ["unbond", "equiv", "lie"]
            and len(s2_leaf_list) == 3
            and [lf.get("name") for lf in s2_leaf_list] == ["withdraw", "equiv", "lie"]
        )
        note("exact_bond_leaves", exact_bond_leaves, "stage1 has exact 3 leaves [unbond, equiv, lie] and stage2 has exact 3 leaves [withdraw, equiv, lie]")
        bp = compiled.get("burn_policy") or {}
        burn_spk = bytes.fromhex(str(bp.get("burn_script_pubkey", ""))) if bp.get("burn_script_pubkey") else b""
        unspendable = (
            bp.get("unspendable_op_return") is True
            and len(burn_spk) > 0
            and burn_spk[0] == OP_RETURN
            and bp.get("slash_profit_sats") == 0
            and bp.get("slash_recipient") is None
        )
        note("unspendable_burn", unspendable, "slash burns strictly to OP_RETURN with 0 slash profit")
        if unspendable:
            try:
                pid_b = bytes.fromhex(str(compiled["subject_xonly"]))
                own_b = bytes.fromhex(str(compiled["owner_xonly"]))
                amt = _require_strict_int(compiled["amount_sats"], "amount_sats")
                fee = _require_strict_int(compiled["fee_sats"], "fee_sats")
                delay = _require_strict_int(compiled["delay_blocks"], "delay_blocks")
                bounds_ok = (
                    amt >= MIN_BOND_SATS
                    and fee == DEFAULT_BOND_FEE
                    and amt > 2 * fee
                    and MIN_BOND_DELAY <= delay <= MAX_BOND_DELAY
                )
                note("bond_fee_and_bounds", bounds_ok, f"amount={amt}>={MIN_BOND_SATS}, fixed fee={fee}=={DEFAULT_BOND_FEE}, delay={delay} in [{MIN_BOND_DELAY},{MAX_BOND_DELAY}]")
                want_t1 = compute_ctv_hash(outputs=[(burn_spk, amt - fee)], sequences=[DEFAULT_SEQ], input_index=0)
                want_t2 = compute_ctv_hash(outputs=[(burn_spk, amt - 2 * fee)], sequences=[DEFAULT_SEQ], input_index=0)
                want_unbond = compute_ctv_hash(outputs=[(bytes.fromhex(str(s2["script_pubkey"])), amt - fee)], sequences=[DEFAULT_SEQ], input_index=0)
                ctv_ok = (
                    bp.get("stage1_ctv_burn") == want_t1.hex()
                    and bp.get("stage2_ctv_burn") == want_t2.hex()
                    and bp.get("ctv_unbond") == want_unbond.hex()
                    and bp.get("stage1_burn_sats") == amt - fee
                    and bp.get("stage2_burn_sats") == amt - 2 * fee
                )
                note("burn_ctv_hashes", ctv_ok, "stage1 & stage2 CTV hashes commit strictly to OP_RETURN burn output")
                s1_leaves = {lf["name"]: lf["script_hex"] for lf in s1_leaf_list}
                s2_leaves = {lf["name"]: lf["script_hex"] for lf in s2_leaf_list}
                scripts_ok = (
                    exact_bond_leaves
                    and s1_leaves.get("unbond") == _unbond_script(own_b, want_unbond).hex()
                    and s1_leaves.get("equiv") == _equiv_script(pid_b, want_t1).hex()
                    and s1_leaves.get("lie") == _lie_script(pid_b, want_t1).hex()
                    and s2_leaves.get("withdraw") == _withdraw_script(delay, own_b).hex()
                    and s2_leaves.get("equiv") == _equiv_script(pid_b, want_t2).hex()
                    and s2_leaves.get("lie") == _lie_script(pid_b, want_t2).hex()
                )
                note("burn_leaf_scripts", scripts_ok, "all stage1 & stage2 scripts match exact OP_CSFS+OP_CTV burn-only templates")
            except Exception as e:
                note("burn_leaf_scripts", False, f"bond script verification failed: {e}")
        if compiled.get("kind") == "vouch":
            note("vouch_distinct_keys", compiled.get("subject_xonly") != compiled.get("owner_xonly"), "vouch target != voucher")

    elif fam == "launches":
        note("nums_internal_key", compiled.get("internal_xonly") == NUMS_XONLY_HEX, "internal key must be NUMS")
        note(
            "zero_premint",
            (not isinstance(compiled.get("premint"), bool)) and compiled.get("premint") == 0 and compiled.get("zero_premint_enforced") is True,
            "premint must be 0",
        )
        anc = compiled.get("anchors") or {}
        anc_ok = (
            isinstance(anc.get("btc"), dict) and len(str(anc["btc"].get("block_hash", ""))) == 64
            and isinstance(anc.get("qwen"), dict) and len(str(anc["qwen"].get("block_hash", ""))) == 64
        )
        note("dual_anchors", anc_ok, "both BTC and QWEN anchor hashes committed")
        launch_leaves = compiled.get("leaves") or []
        exact_launch_leaves = (
            len(launch_leaves) == 3
            and [lf.get("name") for lf in launch_leaves] == ["btc_curve_obligation", "qwen_curve_obligation", "settle_timeout_reclaim"]
        )
        note("exact_launch_leaves", exact_launch_leaves, "launch covenant has exact 3 leaves (no hidden/extra leaves)")
        leaf_map = {lf.get("name"): lf for lf in launch_leaves}
        ctv_match = exact_launch_leaves
        if exact_launch_leaves:
            try:
                holder_x = bytes.fromhex(str(compiled["drawn_holder_xonly"]))
                anchor_commit = sha256(
                    b"qwfork-launch-anchors-v1:"
                    + str(compiled["ticker"]).encode("ascii")
                    + struct.pack("<I", int(anc["btc"]["height"]))
                    + bytes.fromhex(str(anc["btc"]["block_hash"]))
                    + struct.pack("<I", int(anc["qwen"]["height"]))
                    + bytes.fromhex(str(anc["qwen"]["block_hash"]))
                )
                if compiled.get("anchor_commitment") != anchor_commit.hex():
                    ctv_match = False
                for lname, tag in (("btc_curve_obligation", b"qwfork-launch-btc-leg-v1:"), ("qwen_curve_obligation", b"qwfork-launch-qwen-leg-v1:")):
                    lf = leaf_map[lname]
                    outs = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in lf["outputs_spec"]]
                    want_ctv = compute_ctv_hash(outputs=outs, sequences=[int(lf["sequence"])], input_index=0)
                    want_leg_commit = sha256(tag + anchor_commit + want_ctv)
                    want_sc = (
                        push_bytes(want_leg_commit) + bytes([OP_DROP])
                        + push_bytes(holder_x) + bytes([OP_CHECKSIGVERIFY])
                        + push_bytes(want_ctv) + bytes([OP_CHECKTEMPLATEVERIFY])
                    )
                    if lf.get("ctv_hash") != want_ctv.hex() or lf.get("leg_commitment") != want_leg_commit.hex() or lf.get("script_hex") != want_sc.hex():
                        ctv_match = False
                lf_to = leaf_map["settle_timeout_reclaim"]
                outs_to = [(bytes.fromhex(o["script_pubkey"]), int(o["sats"])) for o in lf_to["outputs_spec"]]
                want_ctv_to = compute_ctv_hash(outputs=outs_to, sequences=[int(lf_to["sequence"])], input_index=0)
                want_sc_to = _leaf_csv_ctv_refund(int(lf_to["sequence"]), want_ctv_to)
                if lf_to.get("ctv_hash") != want_ctv_to.hex() or lf_to.get("script_hex") != want_sc_to.hex():
                    ctv_match = False
            except Exception:
                ctv_match = False
        note("dual_curve_leaves", ctv_match, "BTC curve, QWEN curve, and settle timeout CTV scripts match exact anchor & obligation commitments")

    elif fam == "perps":
        try:
            l_pub = bytes.fromhex(str(compiled["long_xonly"]))
            s_pub = bytes.fromhex(str(compiled["short_xonly"]))
            o_pub = bytes.fromhex(str(compiled["oracle_xonly"]))
            l_addr = str(compiled["long_payout_addr"])
            s_addr = str(compiled["short_payout_addr"])
            l_col = _require_strict_int(compiled["long_collateral_sats"], "long_collateral_sats")
            s_col = _require_strict_int(compiled["short_collateral_sats"], "short_collateral_sats")
            fee = _require_strict_int(compiled["fee_sats"], "fee_sats")
            total_pot = _require_strict_int(compiled["total_pot_sats"], "total_pot_sats")
            net_pot = _require_strict_int(compiled["net_pot_sats"], "net_pot_sats")
            nb = _require_strict_int(compiled["outcome_leaves_count"], "outcome_leaves_count")
            want_int = musig2_keyagg_2of2(l_pub, s_pub)[0].to_bytes(32, "big").hex()
            note("musig2_internal_key", compiled.get("internal_xonly") == want_int, "internal key == MuSig2(long, short), zero operator key")
            perp_leaves = compiled.get("leaves") or []
            exact_perp_leaves = (
                nb >= 3
                and len(perp_leaves) == 2 + nb
                and perp_leaves[0].get("name") == "mutual_timeout_refund"
                and perp_leaves[1].get("name") == "coop_2of2_close"
                and [lf.get("name") for lf in perp_leaves[2:]] == [f"outcome_{i}" for i in range(nb)]
            )
            note("exact_perp_leaves", exact_perp_leaves, f"perp has exact {2 + nb} leaves (no hidden/extra leaves)")
            # Check alias consistency
            l0 = perp_leaves[0]
            l1 = perp_leaves[1]
            aliases_ok = (
                exact_perp_leaves
                and compiled.get("leaf0_mutual_refund") == l0
                and compiled.get("leaf1_coop_2of2") == l1
                and compiled.get("outcome_leaves") == perp_leaves[2:]
                and total_pot == l_col + s_col
                and net_pot == total_pot - fee
            )
            note("perp_leaf_aliases", aliases_ok, "top-level leaf aliases and pot arithmetic match taproot leaves")
            ref_l = max(547, l_col - fee // 2)
            ref_s = max(547, net_pot - ref_l)
            expected_ref_spec = [{"addr": l_addr, "sats": ref_l}, {"addr": s_addr, "sats": ref_s}]
            ref_outs = [(address_to_spk(o["addr"]), int(o["sats"])) for o in l0["outputs_spec"]]
            want_ref_ctv = compute_ctv_hash(outputs=ref_outs, sequences=[int(compiled["csv_blocks"])], input_index=0)
            l0_ok = (
                l0.get("outputs_spec") == expected_ref_spec
                and sum(v for _, v in ref_outs) == net_pot
                and l0.get("ctv_hash") == want_ref_ctv.hex()
                and l0.get("script_hex") == _leaf_csv_ctv_refund(int(compiled["csv_blocks"]), want_ref_ctv).hex()
            )
            note("csv_ctv_refund_leaf", l0_ok, "Leaf 0 enforces exact OP_CSV + OP_CTV atomic mutual refund exclusively to long & short")
            note("coop_2of2_leaf", l1.get("script_hex") == _leaf_coop_2of2(l_pub, s_pub).hex(), "Leaf 1 matches 2-of-2 OP_CHECKSIGADD")
            # Check conservation, exact counterparty destinations & CSFS+CTV across all outcome leaves
            outcomes_ok = exact_perp_leaves
            for idx, lf in enumerate(perp_leaves[2:]):
                l_out = _require_strict_int(lf["long_payout_sats"], "long_payout_sats")
                s_out = _require_strict_int(lf["short_payout_sats"], "short_payout_sats")
                if l_out < 0 or s_out < 0 or l_out + s_out != net_pot or int(lf["bucket_idx"]) != idx:
                    outcomes_ok = False
                    break
                expected_out_spec = (
                    ([{"addr": l_addr, "sats": l_out}] if l_out > 0 else [])
                    + ([{"addr": s_addr, "sats": s_out}] if s_out > 0 else [])
                )
                if lf.get("outputs_spec") != expected_out_spec:
                    outcomes_ok = False
                    break
                outs_i = [(address_to_spk(o["addr"]), int(o["sats"])) for o in lf["outputs_spec"]]
                want_ctv = compute_ctv_hash(outputs=outs_i, sequences=[DEFAULT_SEQ], input_index=0)
                want_msg = outcome_attestation_msg(
                    str(compiled["contract_id"]), str(compiled["symbol"]),
                    int(lf["bucket_idx"]), int(lf["settlement_price_int"]),
                    want_ctv,
                )
                want_sc = _leaf_csfs_ctv_outcome(want_msg, o_pub, want_ctv)
                if lf.get("ctv_hash") != want_ctv.hex() or lf["outcome_msg"] != want_msg.hex() or lf["script_hex"] != want_sc.hex():
                    outcomes_ok = False
                    break
            note("csfs_ctv_outcome_tree", outcomes_ok, "all outcome leaves verify OP_CSFS + OP_CTV + exact counterparty destinations & conservation")
            fm = compiled.get("funding_margin") or {}
            replayed = compute_perp_funding_margin(
                long_collateral_sats=l_col,
                short_collateral_sats=s_col,
                entry_price_int=int(compiled["entry_price_int"]),
                mark_price_int=int(fm.get("mark_price_int", compiled["entry_price_int"])),
                leverage=int(compiled["leverage"]),
                funding_rate_bps=int(fm.get("funding_rate_bps", 0)),
                maintenance_margin_bps=fm.get("maintenance_margin_bps"),
            )
            note("funding_margin_replay", replayed == fm and replayed["conservation_ok"], "funding & margin replay matches deterministically")
        except Exception as e:
            note("perp_invariants", False, f"perp verification error: {e}")

    elif fam == "swaps":
        tla = int(compiled.get("timelock_a", 0))
        tlb = int(compiled.get("timelock_b", 0))
        note("nash_timelock_order", tla > tlb > 0, f"timelock_a ({tla}) > timelock_b ({tlb}) > 0")
        ileg = compiled.get("initiator_leg") or {}
        rleg = compiled.get("responder_leg") or {}
        same_hash = (
            len(str(compiled.get("secret_hash", ""))) == 64
            and ileg.get("secret_hash") == compiled.get("secret_hash")
            and rleg.get("secret_hash") == compiled.get("secret_hash")
        )
        note("shared_hashlock", same_hash, "initiator and responder legs commit to identical 32-byte SHA-256 hashlock")
        try:
            sh_b = bytes.fromhex(str(compiled["secret_hash"]))
            init_b = bytes.fromhex(str(compiled["initiator_xonly"]))
            resp_b = bytes.fromhex(str(compiled["responder_xonly"]))
            tl_mode = str(compiled.get("timelock_mode", "cltv"))
            tl_op = OP_CHECKLOCKTIMEVERIFY if tl_mode == "cltv" else OP_CHECKSEQUENCEVERIFY
            sm = str(compiled.get("script_mode", "taproot"))
            for leg_name, role_prefix, leg, exp_recip, exp_refund, exp_tl in (
                ("initiator_leg", "initiator", ileg, resp_b, init_b, tla),
                ("responder_leg", "responder", rleg, init_b, resp_b, tlb),
            ):
                tr_obj = leg.get("taproot") or {}
                tr_e = verify_taproot_tree(tr_obj)
                want_ws = _build_p2wsh_htlc_script(sh_b, b"\x02" + exp_recip, b"\x02" + exp_refund, exp_tl, tl_mode)
                want_claim = (
                    bytes([OP_SIZE]) + encode_script_num(32) + bytes([OP_EQUALVERIFY, OP_SHA256])
                    + push_bytes(sh_b) + bytes([OP_EQUALVERIFY]) + push_bytes(exp_recip) + bytes([OP_CHECKSIG])
                )
                want_refund = encode_script_num(exp_tl) + bytes([tl_op, OP_DROP]) + push_bytes(exp_refund) + bytes([OP_CHECKSIG])
                tr_leaves = tr_obj.get("leaves") or []
                tr_scripts_ok = (
                    tr_obj.get("internal_xonly") == NUMS_XONLY_HEX
                    and len(tr_leaves) == 2
                    and [lf.get("name") for lf in tr_leaves] == [f"{role_prefix}_claim", f"{role_prefix}_refund"]
                    and tr_leaves[0].get("script_hex") == want_claim.hex()
                    and tr_leaves[1].get("script_hex") == want_refund.hex()
                )
                ws_ok = leg.get("htlc_witness_script_hex") == want_ws.hex()
                p2wsh_ok = leg.get("p2wsh_script_pubkey") == (b"\x00\x20" + sha256(want_ws)).hex()
                p2sh_ok = leg.get("p2sh_script_pubkey") == (bytes([OP_HASH160, 20]) + hash160(want_ws) + bytes([OP_EQUAL])).hex()
                keys_ok = leg.get("recipient_xonly") == exp_recip.hex() and leg.get("refund_xonly") == exp_refund.hex()
                note(f"{leg_name}_scripts", not tr_e and tr_scripts_ok and ws_ok and p2wsh_ok and p2sh_ok and keys_ok, "Taproot + P2WSH + P2SH HTLC scripts exact match")
            top_spk_ok = compiled.get("script_pubkey") == ileg.get("script_pubkey")
            top_leaves_ok = compiled.get("leaves") == (ileg.get("taproot") or {}).get("leaves")
            top_root_ok = (
                compiled.get("merkle_root") == (ileg.get("taproot") or {}).get("merkle_root")
                if sm == "taproot"
                else compiled.get("merkle_root") == sha256(bytes.fromhex(str(ileg.get("htlc_witness_script_hex", "")))).hex()
            )
            note("swap_top_level_binding", top_spk_ok and top_leaves_ok and top_root_ok, "top-level script_pubkey, leaves, and merkle_root match initiator leg")
        except Exception as e:
            note("swap_scripts", False, f"swap script verification failed: {e}")

    elif fam == "pegs":
        note("nums_internal_key", compiled.get("internal_xonly") == NUMS_XONLY_HEX, "internal key must be NUMS (no opaque operator key)")
        anc = compiled.get("anchors") or {}
        try:
            peg_leaves = compiled.get("leaves") or []
            exact_peg_leaves = (
                len(peg_leaves) == 3
                and [lf.get("name") for lf in peg_leaves] == ["mint_settle", "redeem_settle", "timeout_refund"]
            )
            note("exact_peg_leaves", exact_peg_leaves, "peg has exact 3 leaves [mint_settle, redeem_settle, timeout_refund]")
            bhash = bytes.fromhex(str(anc["btc"]["block_hash"]))
            qhash = bytes.fromhex(str(anc["qwen"]["block_hash"]))
            o_pub = bytes.fromhex(str(compiled["oracle_xonly"]))
            h_addr = str(compiled["holder_payout_addr"])
            r_addr = str(compiled["reserve_payout_addr"])
            col = _require_strict_int(compiled["collateral_sats"], "collateral_sats")
            fee = _require_strict_int(compiled["fee_sats"], "fee_sats")
            net = _require_strict_int(compiled["net_settlement_sats"], "net_settlement_sats")
            l_mint, l_redeem, l_refund = peg_leaves[0], peg_leaves[1], peg_leaves[2]
            dest_ok = (
                net == col - fee
                and net > 546
                and l_mint.get("outputs_spec") == [{"addr": r_addr, "sats": net}]
                and l_redeem.get("outputs_spec") == [{"addr": h_addr, "sats": net}]
                and l_refund.get("outputs_spec") == [{"addr": h_addr, "sats": net}]
            )
            note("peg_payout_destinations", dest_ok, "mint pays reserve_payout_addr and redeem/refund pay holder_payout_addr with exact net_settlement_sats")
            mint_outs = [(address_to_spk(o["addr"]), int(o["sats"])) for o in l_mint["outputs_spec"]]
            redeem_outs = [(address_to_spk(o["addr"]), int(o["sats"])) for o in l_redeem["outputs_spec"]]
            refund_outs = [(address_to_spk(o["addr"]), int(o["sats"])) for o in l_refund["outputs_spec"]]
            want_ctv_mint = compute_ctv_hash(outputs=mint_outs, sequences=[DEFAULT_SEQ], input_index=0)
            want_ctv_redeem = compute_ctv_hash(outputs=redeem_outs, sequences=[DEFAULT_SEQ], input_index=0)
            want_ctv_refund = compute_ctv_hash(outputs=refund_outs, sequences=[int(compiled["csv_blocks"])], input_index=0)
            want_mint_msg = peg_attestation_msg(
                "mint", str(compiled["ticker"]), bhash, qhash,
                str(compiled["oracle_feed_id"]), int(compiled["rate_sats_per_unit"]),
                want_ctv_mint,
            )
            want_redeem_msg = peg_attestation_msg(
                "redeem", str(compiled["ticker"]), bhash, qhash,
                str(compiled["oracle_feed_id"]), int(compiled["rate_sats_per_unit"]),
                want_ctv_redeem,
            )
            mint_ok = (
                exact_peg_leaves
                and l_mint.get("ctv_hash") == want_ctv_mint.hex()
                and l_mint.get("attestation_msg") == want_mint_msg.hex()
                and l_mint.get("script_hex") == _leaf_csfs_ctv_outcome(want_mint_msg, o_pub, want_ctv_mint).hex()
            )
            redeem_ok = (
                exact_peg_leaves
                and l_redeem.get("ctv_hash") == want_ctv_redeem.hex()
                and l_redeem.get("attestation_msg") == want_redeem_msg.hex()
                and l_redeem.get("script_hex") == _leaf_csfs_ctv_outcome(want_redeem_msg, o_pub, want_ctv_redeem).hex()
            )
            refund_ok = (
                exact_peg_leaves
                and l_refund.get("ctv_hash") == want_ctv_refund.hex()
                and l_refund.get("script_hex") == _leaf_csv_ctv_refund(int(compiled["csv_blocks"]), want_ctv_refund).hex()
            )
            note("peg_anchor_bound_csfs_ctv", mint_ok and redeem_ok and refund_ok, "mint/redeem OP_CSFS+OP_CTV bound to BTC+QWEN anchors + OP_CSV timeout refund")
        except Exception as e:
            note("peg_invariants", False, f"peg verification error: {e}")

    if fork_rules is not None:
        compat = check_compatibility(compiled, fork_rules, height=height)
        note("fork_compatibility", compat["compatible"], compat["detail"])

    return {"ok": len(errors) == 0, "checks": checks, "errors": errors}
