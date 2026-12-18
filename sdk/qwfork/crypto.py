"""Pure-stdlib cryptographic primitives and exact Qwencoin wire-format verifiers.

Zero third-party dependencies (Python 3.10+ standard library only). Implements:
- secp256k1 Jacobian point arithmetic and BIP340 Schnorr signature verification/signing
  (including arbitrary-length message support matching Bitcoin OP_CHECKSIGFROMSTACK
  and Qwencoin's graph/covenant.py).
- Exact Qwencoin social-graph (qwg) canonical wire serialization, statement hashing,
  post-bound anti-spam work verification, and full message verification matching
  graph/protocol.py and graph/covenant.py byte-for-byte.
- 80-byte Bitcoin/Qwencoin block header hashing and compact-bits PoW verification.
- SHA-256 content-hash and Merkle inclusion proof verification.

WARNING: `bip340_sign` is a low-level primitive for explicit caller-supplied private
keys inside a human-approved governance flow. Nothing in this module ever auto-signs,
reads key files, or acts on untrusted prompt/descriptor input.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------


class CryptoError(ValueError):
    """Raised on malformed cryptographic inputs, invalid keys, or failed strict checks."""


# ---------------------------------------------------------------------------
# secp256k1 curve parameters
# ---------------------------------------------------------------------------

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G: tuple[int, int] = (SECP256K1_GX, SECP256K1_GY)

# ---------------------------------------------------------------------------
# Qwencoin social-graph (qwg) protocol constants (exact match to graph/protocol.py & graph/covenant.py)
# ---------------------------------------------------------------------------

TAG_ID = b"qwg/id"
TAG_VOUCH = b"qwg/vouch"
TAG_POST = b"qwg/post"
TAG_POST2 = b"qwg/post2"
TAG_TIP = b"qwg/tip"
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
POST_WORK_TAG = b"qwg/post-work/1:"

MIN_TIP = 10_000
MAX_ATT = 4
MIN_BOND = 100_000
MIN_DELAY = 6
MAX_DELAY = 0xFFFF
BOND_FEE = 1000
MAX_HASH_X = 80

_HEX_LOWER = frozenset("0123456789abcdef")
_HEX_ANY = frozenset("0123456789abcdefABCDEF")


# ---------------------------------------------------------------------------
# Hashing primitives
# ---------------------------------------------------------------------------


def sha256(data: bytes) -> bytes:
    """Single SHA-256 digest (32 bytes)."""
    return hashlib.sha256(data).digest()


def sha256d(data: bytes) -> bytes:
    """Double SHA-256 digest (32 bytes), as used by Bitcoin/Qwencoin headers and Merkle trees."""
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def tagged_hash(tag: str | bytes, data: bytes) -> bytes:
    """BIP340 tagged hash: SHA256(SHA256(tag) || SHA256(tag) || data)."""
    tag_bytes = tag.encode("utf-8") if isinstance(tag, str) else bytes(tag)
    tag_digest = hashlib.sha256(tag_bytes).digest()
    return hashlib.sha256(tag_digest + tag_digest + data).digest()


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 JSON bytes matching the Fork SDK canonical hashing rule."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def canonical_json_sha256(obj: Any) -> str:
    """SHA-256 hex digest of `canonical_json_bytes(obj)`."""
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


# ---------------------------------------------------------------------------
# secp256k1 Jacobian point arithmetic
# ---------------------------------------------------------------------------

_JacPoint = tuple[int, int, int] | None
_AffPoint = tuple[int, int] | None


def _to_jac(pt: _AffPoint) -> _JacPoint:
    if pt is None:
        return None
    return (pt[0], pt[1], 1)


def _to_aff(pt: _JacPoint) -> _AffPoint:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    if z == 1:
        return (x % SECP256K1_P, y % SECP256K1_P)
    z_inv = pow(z, SECP256K1_P - 2, SECP256K1_P)
    z2 = (z_inv * z_inv) % SECP256K1_P
    z3 = (z2 * z_inv) % SECP256K1_P
    return ((x * z2) % SECP256K1_P, (y * z3) % SECP256K1_P)


def _jac_double(pt: _JacPoint) -> _JacPoint:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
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
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    p = SECP256K1_P
    z1z1 = (z1 * z1) % p
    z2z2 = (z2 * z2) % p
    u1 = (x1 * z2z2) % p
    u2 = (x2 * z1z1) % p
    s1 = (y1 * z2 * z2z2) % p
    s2 = (y2 * z1 * z1z1) % p
    if u1 == u2:
        if s1 == s2:
            return _jac_double(p1)
        return None
    h = (u2 - u1) % p
    r = (s2 - s1) % p
    hh = (h * h) % p
    hhh = (h * hh) % p
    v = (u1 * hh) % p
    x3 = (r * r - hhh - 2 * v) % p
    y3 = (r * (v - x3) - s1 * hhh) % p
    z3 = (z1 * z2 * h) % p
    return (x3, y3, z3)


def _jac_mul(k: int, pt: _JacPoint) -> _JacPoint:
    k %= SECP256K1_N
    if k == 0 or pt is None:
        return None
    res: _JacPoint = None
    addend: _JacPoint = pt
    while k:
        if k & 1:
            res = _jac_add(res, addend)
        addend = _jac_double(addend)
        k >>= 1
    return res


def point_add(p1: _AffPoint, p2: _AffPoint) -> _AffPoint:
    """Add two affine secp256k1 points (None represents the point at infinity)."""
    return _to_aff(_jac_add(_to_jac(p1), _to_jac(p2)))


def point_mul(k: int, pt: _AffPoint = SECP256K1_G) -> _AffPoint:
    """Multiply a secp256k1 point by scalar k mod N."""
    return _to_aff(_jac_mul(k, _to_jac(pt)))


def lift_x(x_bytes: bytes) -> _AffPoint:
    """BIP340 lift_x: decode a 32-byte x-only pubkey to the curve point with even y, or None."""
    if not isinstance(x_bytes, (bytes, bytearray)) or len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP256K1_P:
        return None
    y_sq = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    y = pow(y_sq, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (y * y) % SECP256K1_P != y_sq:
        return None
    return (x, y if (y & 1) == 0 else SECP256K1_P - y)


def xonly_pubkey(seckey: bytes) -> bytes:
    """Derive the 32-byte BIP340 x-only public key from a 32-byte secret key."""
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != 32:
        raise CryptoError("seckey must be exactly 32 bytes")
    d = int.from_bytes(seckey, "big")
    if not (1 <= d < SECP256K1_N):
        raise CryptoError("seckey scalar out of range [1, N-1]")
    pt = point_mul(d, SECP256K1_G)
    if pt is None:
        raise CryptoError("degenerate secret key")
    return pt[0].to_bytes(32, "big")


# ---------------------------------------------------------------------------
# BIP340 Schnorr verify & explicit-key sign
# ---------------------------------------------------------------------------


def bip340_verify(pubkey_x: bytes, msg: bytes, sig64: bytes) -> bool:
    """Verify a BIP340 Schnorr signature (64 bytes) for x-only `pubkey_x` (32 bytes) over `msg`.

    Supports both standard 32-byte BIP340 messages and arbitrary-length messages as checked
    by Bitcoin OP_CHECKSIGFROMSTACK and Qwencoin's graph/covenant.py.
    """
    if (
        not isinstance(pubkey_x, (bytes, bytearray))
        or not isinstance(msg, (bytes, bytearray))
        or not isinstance(sig64, (bytes, bytearray))
    ):
        return False
    if len(pubkey_x) != 32 or len(sig64) != 64:
        return False

    pubkey_bytes = bytes(pubkey_x)
    msg_bytes = bytes(msg)
    sig_bytes = bytes(sig64)

    pt_p = lift_x(pubkey_bytes)
    if pt_p is None:
        return False

    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= SECP256K1_P or s >= SECP256K1_N:
        return False

    e = int.from_bytes(
        tagged_hash("BIP0340/challenge", sig_bytes[:32] + pubkey_bytes + msg_bytes),
        "big",
    ) % SECP256K1_N

    # R = s*G - e*P = s*G + (N - e)*P
    jac_r = _jac_add(
        _jac_mul(s, _to_jac(SECP256K1_G)),
        _jac_mul((SECP256K1_N - e) % SECP256K1_N, _to_jac(pt_p)),
    )
    pt_r = _to_aff(jac_r)
    if pt_r is None or (pt_r[1] & 1) != 0:
        return False
    return pt_r[0] == r


def bip340_sign(seckey: bytes, msg: bytes, aux_rand: bytes = b"\x00" * 32) -> bytes:
    """Create a 64-byte BIP340 Schnorr signature using an explicit caller-supplied 32-byte key.

    Matches BIP340 deterministic/aux-rand signing (including arbitrary-length messages
    for Qwencoin's qwg protocol). Only call inside an explicitly human-approved flow.
    """
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != 32:
        raise CryptoError("seckey must be exactly 32 bytes")
    if not isinstance(msg, (bytes, bytearray)):
        raise CryptoError("msg must be bytes")
    if not isinstance(aux_rand, (bytes, bytearray)) or len(aux_rand) != 32:
        raise CryptoError("aux_rand must be exactly 32 bytes")

    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < SECP256K1_N):
        raise CryptoError("seckey scalar out of range [1, N-1]")

    msg_bytes = bytes(msg)
    aux_bytes = bytes(aux_rand)

    pt_p = point_mul(d0, SECP256K1_G)
    if pt_p is None:
        raise CryptoError("degenerate secret key")
    d = d0 if (pt_p[1] & 1) == 0 else SECP256K1_N - d0
    px = pt_p[0].to_bytes(32, "big")

    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_bytes), "big")).to_bytes(32, "big")
    rand = tagged_hash("BIP0340/nonce", t + px + msg_bytes)
    k0 = int.from_bytes(rand, "big") % SECP256K1_N
    if k0 == 0:
        raise CryptoError("signing failed: derived nonce is zero")

    pt_r = point_mul(k0, SECP256K1_G)
    if pt_r is None:
        raise CryptoError("signing failed: R is point at infinity")
    k = k0 if (pt_r[1] & 1) == 0 else SECP256K1_N - k0
    rx = pt_r[0].to_bytes(32, "big")

    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg_bytes), "big") % SECP256K1_N
    sig = rx + ((k + e * d) % SECP256K1_N).to_bytes(32, "big")
    if not bip340_verify(px, msg_bytes, sig):
        raise CryptoError("internal error: generated BIP340 signature failed self-verification")
    return sig


# ---------------------------------------------------------------------------
# Qwencoin graph (qwg) exact wire serializers & verifiers
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BondSpec:
    """Parameters of a Qwencoin bond/vouch covenant output matching graph/covenant.py Bond."""

    pid: bytes
    own: bytes
    amount: int
    delay: int = 144
    fee: int = BOND_FEE


def is_hex_lower(value: Any, length: int) -> bool:
    """True iff `value` is a lowercase hex string of exact `length`."""
    return type(value) is str and len(value) == length and all(c in _HEX_LOWER for c in value)


def is_inscription_id(value: Any) -> bool:
    """Exact match to graph/protocol.py inscription_id(): `<64 lowercase hex>i<digits>`, len <= 70."""
    return (
        type(value) is str
        and 66 <= len(value) <= 70
        and value[64] == "i"
        and value[65:].isdigit()
        and all(c in _HEX_LOWER for c in value[:64])
    )


def _as_bytes32(val: bytes | bytearray | str, label: str) -> bytes:
    if isinstance(val, str):
        if len(val) != 64 or not all(c in _HEX_ANY for c in val):
            raise CryptoError(f"{label} must be 64 hex chars (32 bytes)")
        return bytes.fromhex(val)
    if isinstance(val, (bytes, bytearray)) and len(val) == 32:
        return bytes(val)
    raise CryptoError(f"{label} must be 32 bytes")


def _as_nonce8(val: bytes | bytearray | str) -> bytes:
    if isinstance(val, str):
        if len(val) != 16 or not all(c in _HEX_ANY for c in val):
            raise CryptoError("nonce must be 16 hex chars (8 bytes)")
        return bytes.fromhex(val)
    if isinstance(val, (bytes, bytearray)) and len(val) == 8:
        return bytes(val)
    raise CryptoError("nonce must be 8 bytes")


def _strict_uint(val: Any, bits: int, label: str) -> int:
    if type(val) is not int or val < 0 or val >= (1 << bits):
        raise CryptoError(f"{label} must be an integer in [0, 2^{bits} - 1]")
    return val


def _bond_wire_bytes(pid: bytes, own: bytes, amount: int, delay: int, fee: int) -> bytes:
    pid_b = _as_bytes32(pid, "pid")
    own_b = _as_bytes32(own, "own")
    amt_i = _strict_uint(amount, 64, "bond amount")
    delay_i = _strict_uint(delay, 32, "bond delay")
    fee_i = _strict_uint(fee, 32, "bond fee")
    return pid_b + own_b + amt_i.to_bytes(8, "big") + delay_i.to_bytes(4, "big") + fee_i.to_bytes(4, "big")


def _unpack_bond_args(args: tuple[Any, ...]) -> tuple[bytes, bytes, int, int, int, tuple[Any, ...]]:
    """Accept either (BondSpec, *rest) or (pid, own, amount, delay, fee, *rest)."""
    if args and hasattr(args[0], "pid") and hasattr(args[0], "own") and hasattr(args[0], "amount"):
        b = args[0]
        return b.pid, b.own, b.amount, b.delay, b.fee, args[1:]
    if len(args) < 5:
        raise CryptoError("expected BondSpec or (pid, own, amount, delay, fee)")
    return args[0], args[1], args[2], args[3], args[4], args[5:]


def id_bytes(*args: Any) -> bytes:
    """Exact qwg/id signing bytes matching graph/protocol.py `id_bytes`.

    Accepts either:
      - `id_bytes(bond_spec, name, nonce)`
      - `id_bytes(pid, own, amount, delay, fee, name, nonce)`
    """
    pid, own, amount, delay, fee, rest = _unpack_bond_args(args)
    if len(rest) != 2:
        raise CryptoError("id_bytes expects (bond, name, nonce) or (pid, own, amount, delay, fee, name, nonce)")
    name, nonce = rest
    if type(name) is not str:
        raise CryptoError("name must be a string")
    nonce_b = _as_nonce8(nonce)
    return TAG_ID + _bond_wire_bytes(pid, own, amount, delay, fee) + nonce_b + sha256(name.encode("utf-8"))


def vouch_bytes(frm: bytes | str, *args: Any) -> bytes:
    """Exact qwg/vouch signing bytes matching graph/protocol.py `vouch_bytes`.

    Accepts either:
      - `vouch_bytes(frm, bond_spec, nonce)`
      - `vouch_bytes(frm, pid, own, amount, delay, fee, nonce)`
    """
    frm_b = _as_bytes32(frm, "from")
    pid, own, amount, delay, fee, rest = _unpack_bond_args(args)
    if len(rest) != 1:
        raise CryptoError("vouch_bytes expects (frm, bond, nonce) or (frm, pid, own, amount, delay, fee, nonce)")
    nonce_b = _as_nonce8(rest[0])
    return TAG_VOUCH + frm_b + _bond_wire_bytes(pid, own, amount, delay, fee) + nonce_b


def head_msg_bytes(epoch: int, root: bytes | str) -> bytes:
    """Exact qwg/head signing bytes matching graph/covenant.py `head_msg`."""
    epoch_i = _strict_uint(epoch, 64, "epoch")
    root_b = _as_bytes32(root, "root")
    return TAG_HEAD + epoch_i.to_bytes(8, "big") + root_b


def hash_msg_bytes(x: bytes, y: bytes | str) -> bytes:
    """Exact qwg/hash signing bytes matching graph/covenant.py `hash_msg`."""
    if not isinstance(x, (bytes, bytearray)) or len(x) > MAX_HASH_X:
        raise CryptoError(f"x must be bytes of length <= {MAX_HASH_X}")
    y_b = _as_bytes32(y, "y")
    return TAG_HASH + y_b + bytes(x)


def post_bytes(
    pid: bytes | str,
    seq: int,
    text: str,
    re: str | None = None,
    att: Sequence[str] = (),
) -> bytes:
    """Exact qwg/post or qwg/post2 signing bytes matching graph/protocol.py `post_bytes`."""
    pid_b = _as_bytes32(pid, "pid")
    seq_i = _strict_uint(seq, 64, "seq")
    if type(text) is not str:
        raise CryptoError("post text must be a string")
    att_list = list(att) if att else []
    if re is None and not att_list:
        return TAG_POST + pid_b + seq_i.to_bytes(8, "big") + sha256(text.encode("utf-8"))
    if re is not None and not is_inscription_id(re):
        raise CryptoError(f"invalid reply inscription id: {re!r}")
    if len(att_list) > MAX_ATT or not all(is_inscription_id(a) for a in att_list):
        raise CryptoError(f"att must contain at most {MAX_ATT} valid inscription ids")
    return (
        TAG_POST2
        + pid_b
        + seq_i.to_bytes(8, "big")
        + sha256(text.encode("utf-8"))
        + sha256((re or "").encode("utf-8"))
        + sha256(",".join(att_list).encode("utf-8"))
    )


def tip_bytes(
    pid: bytes | str,
    to: bytes | str,
    sats: int,
    nonce: bytes | str,
    re: str | None = None,
) -> bytes:
    """Exact qwg/tip signing bytes matching graph/protocol.py `tip_bytes`."""
    pid_b = _as_bytes32(pid, "pid")
    to_b = _as_bytes32(to, "to")
    sats_i = _strict_uint(sats, 64, "sats")
    nonce_b = _as_nonce8(nonce)
    if re is not None and not is_inscription_id(re):
        raise CryptoError(f"invalid reply inscription id: {re!r}")
    return TAG_TIP + pid_b + to_b + sats_i.to_bytes(8, "big") + nonce_b + sha256((re or "").encode("utf-8"))


def post_statement(
    pubkey: bytes | str,
    seq: int,
    text: str,
    re: str | None = None,
    att: Sequence[str] = (),
) -> str:
    """SHA-256 hex digest of `post_bytes(...)`, matching graph/relay.py `statement`."""
    return sha256(post_bytes(pubkey, seq, text, re, att)).hex()


# ---------------------------------------------------------------------------
# Single-use post-bound anti-spam work (qwg/post-work/1)
# ---------------------------------------------------------------------------


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def post_work_challenge(pubkey: bytes | str, seq: int, text: str) -> bytes:
    """Unique 32-byte work challenge bound 1:1 to `(pid, seq, text)` (graph/protocol.py)."""
    pid_b = _as_bytes32(pubkey, "pubkey")
    seq_i = _strict_uint(seq, 64, "seq")
    if type(text) is not str:
        raise CryptoError("text must be a string")
    return sha256(POST_WORK_TAG + pid_b + seq_i.to_bytes(8, "big") + sha256(text.encode("utf-8")))


def post_work_bits(pubkey: bytes | str, seq: int, text: str, proof: Any) -> int:
    """Return leading zero bits achieved by a `qwg/post-work/1` proof, or -1 if invalid."""
    if not isinstance(proof, dict) or proof.get("schema") != "qwg/post-work/1":
        return -1
    nonce = proof.get("nonce")
    if type(nonce) is not int or nonce < 0 or nonce >= (1 << 64):
        return -1
    try:
        ch = post_work_challenge(pubkey, seq, text)
    except CryptoError:
        return -1
    if proof.get("challenge") is not None and str(proof["challenge"]).lower() != ch.hex():
        return -1
    dig = sha256(ch + nonce.to_bytes(8, "little"))
    if proof.get("work_hex") is not None and str(proof["work_hex"]).lower() != dig.hex():
        return -1
    return _leading_zero_bits(dig)


def mine_post_work(
    pubkey: bytes | str,
    seq: int,
    text: str,
    min_zero_bits: int = 14,
    max_attempts: int = 5_000_000,
) -> dict[str, Any]:
    """Compute a single-use post anti-spam work proof (`qwg/post-work/1`).

    Note: this is per-post relay anti-spam work (not blockchain block mining).
    """
    if type(min_zero_bits) is not int or not (0 <= min_zero_bits <= 256):
        raise CryptoError("min_zero_bits must be an integer in [0, 256]")
    if type(max_attempts) is not int or max_attempts < 1:
        raise CryptoError("max_attempts must be a positive integer")
    ch = post_work_challenge(pubkey, seq, text)
    for nonce in range(max_attempts):
        dig = sha256(ch + nonce.to_bytes(8, "little"))
        bits = _leading_zero_bits(dig)
        if bits >= min_zero_bits:
            return {
                "schema": "qwg/post-work/1",
                "nonce": nonce,
                "min_zero_bits": min_zero_bits,
                "leading_zero_bits": bits,
                "work_hex": dig.hex(),
                "challenge": ch.hex(),
            }
    raise CryptoError(f"post work did not reach {min_zero_bits} zero bits within {max_attempts} attempts")


# ---------------------------------------------------------------------------
# Full QWG inscription message verification (exact match to graph/protocol.py parse)
# ---------------------------------------------------------------------------


def _bond_from_msg(m: dict[str, Any]) -> BondSpec:
    key_field = "id" if m.get("op") == "id" else "to"
    pid_hex = m.get(key_field)
    own_hex = m.get("own")
    if not is_hex_lower(pid_hex, 64) or not is_hex_lower(own_hex, 64):
        raise CryptoError("malformed bond key fields")
    amount, delay, fee = m.get("bond"), m.get("delay"), m.get("fee")
    if not all(type(v) is int for v in (amount, delay, fee)):
        raise CryptoError("malformed bond numeric fields")
    if fee != BOND_FEE or amount < MIN_BOND or not (MIN_DELAY <= delay <= MAX_DELAY):
        raise CryptoError("bond parameters outside graph rules")
    return BondSpec(bytes.fromhex(pid_hex), bytes.fromhex(own_hex), amount, delay, fee)


def verify_qwg_message(msg_or_bytes: dict[str, Any] | bytes | str, *, strict: bool = False) -> dict[str, Any]:
    """Parse and cryptographically verify a raw `qwg` inscription message.

    Matches `graph/protocol.py:parse()` for ops: `id`, `vouch`, `head`, `attest`, `tip`, `post`.
    Returns `{"ok": bool, "op": str | None, "signer": str | None, "statement": str | None, ...}`.
    If `strict=True`, raises `CryptoError` on failure instead of returning `{"ok": False, ...}`.
    """
    def _fail(reason: str, op: str | None = None, signer: str | None = None) -> dict[str, Any]:
        if strict:
            raise CryptoError(reason)
        return {"ok": False, "op": op, "signer": signer, "statement": None, "error": reason}

    try:
        if isinstance(msg_or_bytes, (bytes, bytearray)):
            m = json.loads(bytes(msg_or_bytes).decode("utf-8"))
        elif isinstance(msg_or_bytes, str):
            m = json.loads(msg_or_bytes)
        elif isinstance(msg_or_bytes, dict):
            m = msg_or_bytes
        else:
            return _fail("qwg message must be a dict, bytes, or JSON string")
    except (ValueError, UnicodeDecodeError) as e:
        return _fail(f"invalid JSON: {e}")

    if not isinstance(m, dict) or m.get("p") != "qwg":
        return _fail("missing or invalid protocol marker 'p': 'qwg'")

    op = m.get("op")
    if type(op) is not str:
        return _fail("missing 'op' field")

    sig_hex = m.get("sig")
    if not is_hex_lower(sig_hex, 128):
        return _fail("missing or malformed 64-byte lowercase hex 'sig'", op=op)
    sig_bytes = bytes.fromhex(sig_hex)

    extra: dict[str, Any] = {}
    try:
        if op == "id":
            bond = _bond_from_msg(m)
            name = m.get("name")
            nonce_hex = m.get("n")
            if type(name) is not str or not is_hex_lower(nonce_hex, 16):
                return _fail("malformed id name or nonce", op=op, signer=bond.pid.hex())
            signing_bytes = id_bytes(bond, name, bytes.fromhex(nonce_hex))
            signer_bytes = bond.pid
        elif op == "vouch":
            bond = _bond_from_msg(m)
            frm_hex = m.get("from")
            nonce_hex = m.get("n")
            if not is_hex_lower(frm_hex, 64) or not is_hex_lower(nonce_hex, 16):
                return _fail("malformed vouch 'from' or nonce", op=op)
            signer_bytes = bytes.fromhex(frm_hex)
            signing_bytes = vouch_bytes(signer_bytes, bond, bytes.fromhex(nonce_hex))
        else:
            pid_hex = m.get("id")
            if not is_hex_lower(pid_hex, 64):
                return _fail("missing or malformed 32-byte lowercase hex 'id'", op=op)
            signer_bytes = bytes.fromhex(pid_hex)

            if op == "head":
                epoch = m.get("epoch")
                root_hex = m.get("root")
                if type(epoch) is not int or epoch < 0 or not is_hex_lower(root_hex, 64):
                    return _fail("malformed head epoch or root", op=op, signer=pid_hex)
                signing_bytes = head_msg_bytes(epoch, bytes.fromhex(root_hex))
            elif op == "attest":
                x_hex = m.get("x")
                y_hex = m.get("y")
                if (
                    type(x_hex) is not str
                    or len(x_hex) % 2 != 0
                    or not all(c in _HEX_LOWER for c in x_hex)
                    or not is_hex_lower(y_hex, 64)
                ):
                    return _fail("malformed attest x or y", op=op, signer=pid_hex)
                x_bytes = bytes.fromhex(x_hex)
                y_bytes = bytes.fromhex(y_hex)
                if len(x_bytes) > MAX_HASH_X:
                    return _fail(f"attest x exceeds {MAX_HASH_X} bytes", op=op, signer=pid_hex)
                signing_bytes = hash_msg_bytes(x_bytes, y_bytes)
                extra["attestation_valid"] = hmac.compare_digest(sha256(x_bytes), y_bytes)
            elif op == "tip":
                to_hex = m.get("to")
                sats = m.get("sats")
                nonce_hex = m.get("n")
                if (
                    not is_hex_lower(to_hex, 64)
                    or type(sats) is not int
                    or sats < MIN_TIP
                    or not is_hex_lower(nonce_hex, 16)
                    or ("re" in m and not is_inscription_id(m["re"]))
                ):
                    return _fail("malformed tip fields", op=op, signer=pid_hex)
                signing_bytes = tip_bytes(
                    signer_bytes, bytes.fromhex(to_hex), sats, bytes.fromhex(nonce_hex), m.get("re")
                )
            elif op == "post":
                seq = m.get("seq")
                text = m.get("text")
                att = m.get("att", [])
                if (
                    type(seq) is not int
                    or seq < 0
                    or seq >= (1 << 64)
                    or type(text) is not str
                    or ("re" in m and not is_inscription_id(m["re"]))
                    or type(att) is not list
                    or ("att" in m and not (0 < len(att) <= MAX_ATT))
                    or not all(is_inscription_id(a) for a in att)
                ):
                    return _fail("malformed post fields", op=op, signer=pid_hex)
                signing_bytes = post_bytes(signer_bytes, seq, text, m.get("re"), att)
            else:
                return _fail(f"unknown qwg op {op!r}", op=op, signer=pid_hex)
    except (CryptoError, ValueError, KeyError, TypeError) as e:
        return _fail(str(e), op=op)

    signer_hex = signer_bytes.hex()
    if not bip340_verify(signer_bytes, signing_bytes, sig_bytes):
        return _fail("BIP340 signature verification failed", op=op, signer=signer_hex)

    return {
        "ok": True,
        "op": op,
        "signer": signer_hex,
        "statement": sha256(signing_bytes).hex(),
        "signing_bytes_hex": signing_bytes.hex(),
        "message": m,
        "error": None,
        **extra,
    }


# ---------------------------------------------------------------------------
# 80-byte Bitcoin / Qwencoin block header & PoW target verification
# ---------------------------------------------------------------------------


def bits_to_target(bits: int) -> int:
    """Decode Bitcoin compact nBits (uint32) into a 256-bit PoW target (0 if invalid/negative/overflow)."""
    if type(bits) is not int or not (0 <= bits <= 0xFFFFFFFF):
        raise CryptoError("bits must be an unsigned 32-bit integer")
    exponent = bits >> 24
    mantissa = bits & 0x007FFFFF
    negative = bool(bits & 0x00800000)
    if negative and mantissa != 0:
        return 0
    if mantissa != 0 and (
        exponent > 34
        or (mantissa > 0xFF and exponent > 33)
        or (mantissa > 0xFFFF and exponent > 32)
    ):
        return 0
    if exponent <= 3:
        target = mantissa >> (8 * (3 - exponent))
    else:
        target = mantissa << (8 * (exponent - 3))
    if target >= (1 << 256):
        return 0
    return target


def header_hash(header_bytes: bytes) -> str:
    """Compute display-order (big-endian hex) double-SHA256 hash of an 80-byte block header."""
    if not isinstance(header_bytes, (bytes, bytearray)) or len(header_bytes) != 80:
        raise CryptoError(f"block header must be exactly 80 bytes, got {len(header_bytes) if isinstance(header_bytes, (bytes, bytearray)) else type(header_bytes).__name__}")
    return sha256d(bytes(header_bytes))[::-1].hex()


def verify_block_header(
    header_bytes: bytes | str,
    expected_hash: str | None = None,
    check_pow: bool = True,
) -> dict[str, Any]:
    """Parse and verify an 80-byte Bitcoin/Qwencoin block header (hash + compact-bits PoW target)."""
    errors: list[str] = []
    if isinstance(header_bytes, str):
        try:
            raw = bytes.fromhex(header_bytes.strip())
        except ValueError:
            return {"ok": False, "errors": ["header hex is malformed"]}
    elif isinstance(header_bytes, (bytes, bytearray)):
        raw = bytes(header_bytes)
    else:
        return {"ok": False, "errors": ["header_bytes must be bytes or hex string"]}

    if len(raw) != 80:
        return {"ok": False, "errors": [f"block header must be 80 bytes, got {len(raw)}"]}

    version, = struct.unpack_from("<I", raw, 0)
    prev_block = raw[4:36][::-1].hex()
    merkle_root_hex = raw[36:68][::-1].hex()
    timestamp, bits, nonce = struct.unpack_from("<III", raw, 68)

    digest_le = sha256d(raw)
    computed_hash = digest_le[::-1].hex()
    hash_int = int.from_bytes(digest_le, "little")

    target = bits_to_target(bits)
    target_hex = f"{target:064x}"
    target_valid = target > 0
    if not target_valid:
        errors.append(f"invalid compact PoW target bits={bits:08x}")
    pow_ok = target_valid and hash_int <= target
    if check_pow and target_valid and not pow_ok:
        errors.append(f"header hash {computed_hash} does not meet PoW target {target_hex} (bits={bits:08x})")

    hash_matches: bool | None = None
    if expected_hash is not None:
        if type(expected_hash) is not str or len(expected_hash) != 64 or not all(c in _HEX_ANY for c in expected_hash):
            hash_matches = False
            errors.append("expected_hash must be a 64-char hex string")
        else:
            hash_matches = hmac.compare_digest(computed_hash, expected_hash.lower())
            if not hash_matches:
                errors.append(f"header hash mismatch: computed {computed_hash}, expected {expected_hash.lower()}")

    return {
        "ok": len(errors) == 0,
        "hash": computed_hash,
        "version": version,
        "prev_block": prev_block,
        "merkle_root": merkle_root_hex,
        "time": timestamp,
        "bits": bits,
        "bits_hex": f"{bits:08x}",
        "nonce": nonce,
        "target": target_hex,
        "target_valid": target_valid,
        "pow_ok": pow_ok,
        "pow_checked": bool(check_pow),
        "hash_matches": hash_matches,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Content-hash & Merkle proof verification
# ---------------------------------------------------------------------------


def verify_content_hash(data: bytes, expected_sha256_hex: str) -> bool:
    """Constant-time verification that `SHA256(data)` matches `expected_sha256_hex`."""
    if not isinstance(data, (bytes, bytearray)) or type(expected_sha256_hex) is not str:
        return False
    if len(expected_sha256_hex) != 64 or not all(c in _HEX_ANY for c in expected_sha256_hex):
        return False
    return hmac.compare_digest(hashlib.sha256(bytes(data)).hexdigest(), expected_sha256_hex.lower())


def _decode_node(node: bytes | str, byte_order: str) -> bytes | None:
    if isinstance(node, (bytes, bytearray)):
        return bytes(node) if len(node) == 32 else None
    if type(node) is str and len(node) == 64 and all(c in _HEX_ANY for c in node):
        b = bytes.fromhex(node)
        return b[::-1] if byte_order == "bitcoin" else b
    return None


def compute_merkle_root(
    leaves: Sequence[bytes | str],
    *,
    double_sha256: bool = True,
    byte_order: str = "bitcoin",
) -> bytes:
    """Compute the 32-byte internal Merkle root of `leaves` (Bitcoin pair-duplication rule)."""
    if not leaves:
        raise CryptoError("cannot compute Merkle root of empty list")
    hfn = sha256d if double_sha256 else sha256
    layer: list[bytes] = []
    for item in leaves:
        b = _decode_node(item, byte_order)
        if b is None:
            raise CryptoError("every Merkle leaf must be 32 bytes or 64-char hex")
        layer.append(b)
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [hfn(layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def verify_merkle_proof(
    leaf_hash: bytes | str,
    proof: Sequence[bytes | str | tuple[bytes | str, str]],
    root: bytes | str,
    index: int | None = None,
    *,
    double_sha256: bool = True,
    byte_order: str = "bitcoin",
) -> bool:
    """Verify a Merkle inclusion proof for `leaf_hash` against `root`.

    Supports two proof formats:
    1. Indexed branch: `proof = [sib0, sib1, ...]`, `index = leaf_index` (bit `i` of `index`:
       0 => current is left child, 1 => current is right child).
    2. Directional branch: `proof = [(sib0, "right"), (sib1, "left"), ...]` where the side
       indicates where the *sibling* sits (`"left"` or `"right"`).

    When hex strings are passed with `byte_order="bitcoin"` (default), display-order Bitcoin
    txid / merkle_root hex strings are reversed to internal wire order before hashing.
    Raw 32-byte `bytes` inputs are always hashed in their given order.
    """
    cur = _decode_node(leaf_hash, byte_order)
    expected = _decode_node(root, byte_order)
    if cur is None or expected is None:
        return False
    if not isinstance(proof, (list, tuple)):
        return False

    hfn = sha256d if double_sha256 else sha256

    if len(proof) == 0:
        if index is not None and (type(index) is not int or index != 0):
            return False
        return hmac.compare_digest(cur, expected)

    first = proof[0]
    directional = isinstance(first, tuple)
    if not directional:
        if type(index) is not int or index < 0 or index >= (1 << len(proof)):
            return False
        idx = index
        for step in proof:
            if isinstance(step, tuple):
                return False
            sib = _decode_node(step, byte_order)
            if sib is None:
                return False
            cur = hfn(sib + cur) if (idx & 1) else hfn(cur + sib)
            idx >>= 1
    else:
        for step in proof:
            if not isinstance(step, tuple) or len(step) != 2:
                return False
            sib_raw, side = step
            sib = _decode_node(sib_raw, byte_order)
            if sib is None or side not in ("left", "right"):
                return False
            cur = hfn(sib + cur) if side == "left" else hfn(cur + sib)

    return hmac.compare_digest(cur, expected)


__all__ = [
    "BOND_FEE",
    "BondSpec",
    "CryptoError",
    "MAX_ATT",
    "MAX_DELAY",
    "MAX_HASH_X",
    "MIN_BOND",
    "MIN_DELAY",
    "MIN_TIP",
    "POST_WORK_TAG",
    "SECP256K1_G",
    "SECP256K1_GX",
    "SECP256K1_GY",
    "SECP256K1_N",
    "SECP256K1_P",
    "TAG_HASH",
    "TAG_HEAD",
    "TAG_ID",
    "TAG_POST",
    "TAG_POST2",
    "TAG_TIP",
    "TAG_VOUCH",
    "bip340_sign",
    "bip340_verify",
    "bits_to_target",
    "canonical_json_bytes",
    "canonical_json_sha256",
    "compute_merkle_root",
    "hash_msg_bytes",
    "head_msg_bytes",
    "header_hash",
    "id_bytes",
    "is_hex_lower",
    "is_inscription_id",
    "lift_x",
    "mine_post_work",
    "point_add",
    "point_mul",
    "post_bytes",
    "post_statement",
    "post_work_bits",
    "post_work_challenge",
    "sha256",
    "sha256d",
    "tagged_hash",
    "tip_bytes",
    "verify_block_header",
    "verify_content_hash",
    "verify_merkle_proof",
    "verify_qwg_message",
    "vouch_bytes",
    "xonly_pubkey",
]
