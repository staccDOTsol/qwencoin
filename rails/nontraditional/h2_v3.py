#!/usr/bin/env python3
"""CANARY-SLASH (CELL h2_v3) Stdlib-Only Cryptographic & Economic Proof-of-Concept.

Demonstrates end-to-end negative-trust whistleblower escrow, public-key-only BIP-327
MuSig2 2-of-2 + blind DLC+PTLC atomic dossier decryption, EOTS/WOTS+ equivocation
slashing, true ex-ante pre-signed 100% zero-theft v3/P2A burn vaults (0 hardcoded
parent fee, CPFP bumped solely via P2A 51024e73), independent SIGHASH_ALL open
disproof bounties bound to TX_burn:1, Leanify/1 axiom-laundering disproof, and the
repaired H' mutation (LADDER-DURESS v2: indistinguishable keyed-PRF subliminal
duress nonces + anti-seizure CSV dead-man heartbeat fallback).

Pure Python 3 stdlib only. Uses ephemeral deterministic test keys only (never touches
real private keys or live networks).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
from dataclasses import dataclass
from typing import Dict, List, Optional, Sequence, Tuple

# ==============================================================================
# 1. Pure-Python secp256k1, BIP-340 Schnorr, BIP-327 MuSig2 & BIP-341 Taproot
# ==============================================================================
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

Point = Optional[Tuple[int, int]]

# Bitcoin consensus / policy constants
TRUC_VERSION = 3
P2A_SPK = bytes.fromhex("51024e73")  # OP_1 OP_PUSHBYTES_2 0x4e73 (Pay-to-Anchor)
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_ALL_ANYONECANPAY = 0x81
SIGHASH_SINGLE_ANYONECANPAY = 0x83
DUST_CONNECTOR_SATS = 330
BURN_NOTE_PREFIX = b"qwg:slashed:"
COERCED_NOTE_PREFIX = b"qwg:coerced:"
# Publicly spendable 330-sat T_burn connector key (d=1, P=G, standard P2TR output)
CONNECTOR_PUBLIC_D = 1
CONNECTOR_PUBLIC_PUB = GX.to_bytes(32, "big")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = sha256(tag.encode("utf-8"))
    return sha256(t + t + data)


def point_neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (P - pt[1]) % P)


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P - 2, P)) % P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P - 2, P)) % P
    x3 = (lam * lam - x1 - x2) % P
    y3 = (lam * (x1 - x3) - y1) % P
    return (x3, y3)


def point_mul(k: int, pt: Point) -> Point:
    k %= N
    if k == 0 or pt is None:
        return None
    res: Point = None
    addend: Point = pt
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def point_ser_compressed(pt: Tuple[int, int]) -> bytes:
    prefix = b"\x02" if pt[1] % 2 == 0 else b"\x03"
    return prefix + pt[0].to_bytes(32, "big")


def lift_x(x_bytes: bytes) -> Tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= P:
        raise ValueError("x >= P")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("not on secp256k1")
    return (x, y if y % 2 == 0 else P - y)


def test_keypair(label: str) -> Tuple[int, bytes, Tuple[int, int]]:
    """Deterministic ephemeral test keypair (returns even-y scalar d, x-only pub32, even-y point)."""
    d0 = int.from_bytes(sha256(b"canary-slash-poc-testkey:" + label.encode("utf-8")), "big") % (N - 1) + 1
    pt = point_mul(d0, G)
    assert pt is not None
    if pt[1] % 2 != 0:
        d0 = N - d0
        pt = (pt[0], P - pt[1])
    return d0, pt[0].to_bytes(32, "big"), pt


def schnorr_sign_with_nonce(d_even: int, pub_x: bytes, msg: bytes, k_even: int) -> bytes:
    """BIP-340 Schnorr signature using an explicit even-y nonce scalar k_even."""
    R = point_mul(k_even, G)
    assert R is not None and R[1] % 2 == 0
    rx = R[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub_x + msg), "big") % N
    s = (k_even + e * d_even) % N
    return rx + s.to_bytes(32, "big")


def schnorr_sign(d_even: int, pub_x: bytes, msg: bytes, salt: bytes = b"") -> bytes:
    """Standard deterministic BIP-340 Schnorr signature with fresh domain-separated nonce."""
    k0 = int.from_bytes(
        tagged_hash("BIP0340/nonce", d_even.to_bytes(32, "big") + pub_x + msg + salt), "big"
    ) % (N - 1) + 1
    R = point_mul(k0, G)
    assert R is not None
    k = k0 if R[1] % 2 == 0 else N - k0
    return schnorr_sign_with_nonce(d_even, pub_x, msg, k)


def schnorr_verify(pub_x: bytes, sig64: bytes, msg: bytes) -> bool:
    """BIP-340 Schnorr verification over arbitrary-length message (matches OP_CHECKSIGFROMSTACK)."""
    if len(pub_x) != 32 or len(sig64) != 64:
        return False
    try:
        pt = lift_x(pub_x)
    except ValueError:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P or s >= N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub_x + msg), "big") % N
    R = point_add(point_mul(s, G), point_mul(N - e, pt))
    return R is not None and R[1] % 2 == 0 and R[0] == r


def eots_extract_privkey(pub_x: bytes, msg1: bytes, sig1: bytes, msg2: bytes, sig2: bytes) -> int:
    """Extract normalized private key d from two BIP-340 signatures reusing the same nonce R."""
    if msg1 == msg2:
        raise ValueError("messages must differ for EOTS extraction")
    if sig1[:32] != sig2[:32]:
        raise ValueError("nonces R differ; not an EOTS equivocation")
    if not (schnorr_verify(pub_x, sig1, msg1) and schnorr_verify(pub_x, sig2, msg2)):
        raise ValueError("both signatures must be valid BIP-340 signatures")
    rx = sig1[:32]
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    e1 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub_x + msg1), "big") % N
    e2 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub_x + msg2), "big") % N
    denom = (e1 - e2) % N
    if denom == 0:
        raise ValueError("degenerate challenge collision")
    d = ((s1 - s2) * pow(denom, N - 2, N)) % N
    pt = point_mul(d, G)
    assert pt is not None and pt[1] % 2 == 0 and pt[0].to_bytes(32, "big") == pub_x
    return d


# ==============================================================================
# 1b. Public-Key-Only BIP-327 MuSig2 KeyAgg, Taproot Tweak & Separated Partial Signing
# ==============================================================================
@dataclass(frozen=True)
class MuSig2KeyAgg:
    """Public-only BIP-327 MuSig2 2-of-2 aggregation context (never touches secret keys)."""
    pub_a: bytes
    pub_b: bytes
    coeff_a: int
    coeff_b: int
    agg_parity_sign: int  # +1 if raw sum had even y, -1 if negated to even y
    agg_pub_x: bytes
    agg_pt: Tuple[int, int]


@dataclass(frozen=True)
class TaprootTweakedKey:
    """Public-only BIP-341 Taproot tweak result."""
    internal_pub_x: bytes
    merkle_root: bytes
    tweak_scalar: int
    tweak_parity_sign: int  # +1 if P + t*G had even y, -1 if negated to even y
    output_pub_x: bytes
    output_pt: Tuple[int, int]


@dataclass(frozen=True)
class MuSig2PubNonce:
    R1: Tuple[int, int]
    R2: Tuple[int, int]


@dataclass(frozen=True)
class MuSig2AdaptorSession:
    """Aggregated public MuSig2 + Adaptor session (zero private keys)."""
    output_pub_x: bytes
    R_eff: Tuple[int, int]
    b: int
    e: int
    r_sign: int  # +1 if R_agg + T had even y, -1 if negated to even y
    T_point: Tuple[int, int]
    s_tilde: int


def musig2_keyagg_2of2(pub_a: bytes, pub_b: bytes) -> MuSig2KeyAgg:
    """BIP-327 MuSig2 2-of-2 KeyAgg taking ONLY public keys (strict signer separation)."""
    pa = b"\x02" + pub_a
    pb = b"\x02" + pub_b
    pks = sorted([pa, pb])
    L = tagged_hash("KeyAgg list", pks[0] + pks[1])
    second = pks[1] if pks[1] != pks[0] else b""

    def coeff(pk: bytes) -> int:
        if pk == second:
            return 1
        return int.from_bytes(tagged_hash("KeyAgg coefficient", L + pk), "big") % N

    ca, cb = coeff(pa), coeff(pb)
    raw_pt = point_add(point_mul(ca, lift_x(pub_a)), point_mul(cb, lift_x(pub_b)))
    assert raw_pt is not None
    if raw_pt[1] % 2 == 0:
        agg_sign = 1
        agg_pt = raw_pt
    else:
        agg_sign = -1
        agg_pt = (raw_pt[0], P - raw_pt[1])
    return MuSig2KeyAgg(
        pub_a=pub_a,
        pub_b=pub_b,
        coeff_a=ca,
        coeff_b=cb,
        agg_parity_sign=agg_sign,
        agg_pub_x=agg_pt[0].to_bytes(32, "big"),
        agg_pt=agg_pt,
    )


def taproot_tweak_pubkey(int_pub: bytes, merkle_root: bytes) -> TaprootTweakedKey:
    """Public-only BIP-341 Taproot tweak Q = P + tagged_hash('TapTweak', P || root) * G."""
    t = int.from_bytes(tagged_hash("TapTweak", int_pub + merkle_root), "big") % N
    raw_pt = point_add(lift_x(int_pub), point_mul(t, G))
    assert raw_pt is not None
    if raw_pt[1] % 2 == 0:
        t_sign = 1
        out_pt = raw_pt
    else:
        t_sign = -1
        out_pt = (raw_pt[0], P - raw_pt[1])
    return TaprootTweakedKey(
        internal_pub_x=int_pub,
        merkle_root=merkle_root,
        tweak_scalar=t,
        tweak_parity_sign=t_sign,
        output_pub_x=out_pt[0].to_bytes(32, "big"),
        output_pt=out_pt,
    )


def musig2_nonce_gen(d_signer: int, pub_signer: bytes, msg: bytes, tag: bytes) -> Tuple[Tuple[int, int], MuSig2PubNonce]:
    """Per-signer Round 1 MuSig2 nonce pair (k1, k2) + public (R1, R2)."""
    k1 = int.from_bytes(tagged_hash("MuSig/nonce1", d_signer.to_bytes(32, "big") + pub_signer + msg + tag), "big") % (N - 1) + 1
    k2 = int.from_bytes(tagged_hash("MuSig/nonce2", d_signer.to_bytes(32, "big") + pub_signer + msg + tag), "big") % (N - 1) + 1
    R1 = point_mul(k1, G)
    R2 = point_mul(k2, G)
    assert R1 is not None and R2 is not None
    return (k1, k2), MuSig2PubNonce(R1=R1, R2=R2)


def musig2_adaptor_context(
    tweaked: TaprootTweakedKey,
    pub_nonces: Sequence[MuSig2PubNonce],
    msg: bytes,
    T_point: Tuple[int, int],
) -> Tuple[Tuple[int, int], int, int, int]:
    """Public Round 1->2 context: returns (R_eff, b, e, r_sign)."""
    R1_agg: Point = None
    R2_agg: Point = None
    for pn in pub_nonces:
        R1_agg = point_add(R1_agg, pn.R1)
        R2_agg = point_add(R2_agg, pn.R2)
    assert R1_agg is not None and R2_agg is not None
    b = int.from_bytes(
        tagged_hash(
            "MuSig/noncecoef",
            point_ser_compressed(R1_agg) + point_ser_compressed(R2_agg) + tweaked.output_pub_x + msg,
        ),
        "big",
    ) % N
    R_agg = point_add(R1_agg, point_mul(b, R2_agg))
    assert R_agg is not None
    R_raw = point_add(R_agg, T_point)
    assert R_raw is not None
    if R_raw[1] % 2 == 0:
        r_sign = 1
        R_eff = R_raw
    else:
        r_sign = -1
        R_eff = (R_raw[0], P - R_raw[1])
    rx = R_eff[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + tweaked.output_pub_x + msg), "big") % N
    return R_eff, b, e, r_sign


def musig2_partial_adaptor_sign(
    d_signer: int,
    sec_nonce: Tuple[int, int],
    keyagg: MuSig2KeyAgg,
    tweaked: TaprootTweakedKey,
    is_signer_a: bool,
    b: int,
    e: int,
    r_sign: int,
) -> int:
    """Isolated per-signer partial signature using ONLY that signer's private key and secret nonce."""
    coeff = keyagg.coeff_a if is_signer_a else keyagg.coeff_b
    g_total = keyagg.agg_parity_sign * tweaked.tweak_parity_sign
    d_eff = (g_total * coeff * d_signer) % N
    k_eff = (r_sign * (sec_nonce[0] + b * sec_nonce[1])) % N
    return (k_eff + e * d_eff) % N


def musig2_partial_adaptor_verify(
    partial_s: int,
    pub_signer: bytes,
    pub_nonce: MuSig2PubNonce,
    keyagg: MuSig2KeyAgg,
    tweaked: TaprootTweakedKey,
    is_signer_a: bool,
    b: int,
    e: int,
    r_sign: int,
) -> bool:
    """Public verification of one signer's partial adaptor signature without secret keys."""
    if not (0 <= partial_s < N):
        return False
    coeff = keyagg.coeff_a if is_signer_a else keyagg.coeff_b
    g_total = keyagg.agg_parity_sign * tweaked.tweak_parity_sign
    R_i = point_add(pub_nonce.R1, point_mul(b, pub_nonce.R2))
    assert R_i is not None
    R_i_eff = R_i if r_sign == 1 else point_neg(R_i)
    P_i_eff = point_mul((g_total * coeff) % N, lift_x(pub_signer))
    lhs = point_mul(partial_s, G)
    rhs = point_add(R_i_eff, point_mul(e, P_i_eff))
    return lhs == rhs


def musig2_aggregate_adaptor_presig(
    partial_sigs: Sequence[int],
    tweaked: TaprootTweakedKey,
    R_eff: Tuple[int, int],
    b: int,
    e: int,
    r_sign: int,
    T_point: Tuple[int, int],
) -> MuSig2AdaptorSession:
    """Aggregate verified partial signatures + public Taproot tweak into a MuSig2 adaptor presig."""
    t_eff = (tweaked.tweak_parity_sign * tweaked.tweak_scalar) % N
    s_tilde = (sum(partial_sigs) + e * t_eff) % N
    # Public verification of combined adaptor pre-signature: s_tilde*G + r_sign*T == R_eff + e*Q
    T_eff = T_point if r_sign == 1 else point_neg(T_point)
    lhs = point_add(point_mul(s_tilde, G), T_eff)
    rhs = point_add(R_eff, point_mul(e, tweaked.output_pt))
    assert lhs == rhs, "aggregated MuSig2 adaptor presig failed verification"
    return MuSig2AdaptorSession(
        output_pub_x=tweaked.output_pub_x,
        R_eff=R_eff,
        b=b,
        e=e,
        r_sign=r_sign,
        T_point=T_point,
        s_tilde=s_tilde,
    )


def musig2_adaptor_complete(session: MuSig2AdaptorSession, adaptor_secret: int) -> bytes:
    """Complete a MuSig2 adaptor pre-signature into a standard 64-byte BIP-340 Taproot signature."""
    s_final = (session.s_tilde + session.r_sign * adaptor_secret) % N
    return session.R_eff[0].to_bytes(32, "big") + s_final.to_bytes(32, "big")


def musig2_adaptor_extract(session: MuSig2AdaptorSession, final_sig64: bytes) -> int:
    """Extract the combined adaptor secret scalar from the published BIP-340 signature."""
    assert final_sig64[:32] == session.R_eff[0].to_bytes(32, "big")
    s_final = int.from_bytes(final_sig64[32:], "big")
    return (session.r_sign * (s_final - session.s_tilde)) % N


# ==============================================================================
# 2. Ephemeral HKDF-SHA256 + RFC 8439 ChaCha20-Poly1305 (Constant-Time MAC)
# ==============================================================================
def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""
    t = b""
    counter = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        okm += t
        counter += 1
    return okm[:length]


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(s: List[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = state[:]
    for _ in range(10):
        _qround(w, 0, 4, 8, 12); _qround(w, 1, 5, 9, 13)
        _qround(w, 2, 6, 10, 14); _qround(w, 3, 7, 11, 15)
        _qround(w, 0, 5, 10, 15); _qround(w, 1, 6, 11, 12)
        _qround(w, 2, 7, 8, 13); _qround(w, 3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + state[i]) & 0xFFFFFFFF) for i in range(16)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i:i + 64]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ ks[j]
    return bytes(out)


def _poly1305_mac(otk: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(otk[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        acc = ((acc + int.from_bytes(blk + b"\x01", "little")) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_encrypt(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, pt)
    mac_in = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_in)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    if len(ct_tag) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_in = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_in)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AEAD authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ct)


# ==============================================================================
# 3. Bitcoin v3 TRUC + P2A Transaction, Exact BIP-341 TapSighash & BIP-119 CTV
# ==============================================================================
def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def p2tr_spk(xonly32: bytes) -> bytes:
    assert len(xonly32) == 32
    return b"\x51\x20" + xonly32


def op_return_spk(payload: bytes) -> bytes:
    assert len(payload) <= 80
    return b"\x6a" + bytes([len(payload)]) + payload


@dataclass(frozen=True)
class TxIn:
    txid_hex: str
    vout: int
    sequence: int = 0xFFFFFFFD

    def serialize_outpoint(self) -> bytes:
        return bytes.fromhex(self.txid_hex)[::-1] + struct.pack("<I", self.vout)


@dataclass(frozen=True)
class TxOut:
    value: int
    spk: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + varint(len(self.spk)) + self.spk


@dataclass(frozen=True)
class TrucTx:
    """Bitcoin v3 (TRUC) transaction with exact BIP-341 TapSighash and BIP-119 CTV."""
    inputs: Tuple[TxIn, ...]
    outputs: Tuple[TxOut, ...]
    version: int = TRUC_VERSION
    locktime: int = 0

    def serialize_unsigned(self) -> bytes:
        buf = bytearray(struct.pack("<i", self.version))
        buf += varint(len(self.inputs))
        for inp in self.inputs:
            buf += inp.serialize_outpoint()
            buf += b"\x00"  # empty scriptSig (SegWit / Taproot)
            buf += struct.pack("<I", inp.sequence)
        buf += varint(len(self.outputs))
        for out in self.outputs:
            buf += out.serialize()
        buf += struct.pack("<I", self.locktime)
        return bytes(buf)

    def txid(self) -> str:
        raw = self.serialize_unsigned()
        return sha256(sha256(raw))[::-1].hex()

    def ctv_hash(self, input_index: int = 0) -> bytes:
        """Exact BIP-119 DefaultCheckTemplateVerifyHash (v3 TRUC + P2A safe)."""
        seqs = b"".join(struct.pack("<I", inp.sequence & 0xFFFFFFFF) for inp in self.inputs)
        outs = b"".join(out.serialize() for out in self.outputs)
        preimage = (
            struct.pack("<i", self.version)
            + struct.pack("<I", self.locktime)
            + struct.pack("<I", len(self.inputs))
            + sha256(seqs)
            + struct.pack("<I", len(self.outputs))
            + sha256(outs)
            + struct.pack("<I", input_index)
        )
        return sha256(preimage)

    def taproot_sighash(
        self,
        spent_outputs: Sequence[TxOut],
        input_index: int,
        hash_type: int = SIGHASH_DEFAULT,
    ) -> bytes:
        """Byte-exact BIP-341 Taproot key-path TapSighash (0x00, 0x01, 0x81, 0x83)."""
        if hash_type not in (SIGHASH_DEFAULT, SIGHASH_ALL, SIGHASH_ALL_ANYONECANPAY, SIGHASH_SINGLE_ANYONECANPAY):
            raise ValueError(f"unsupported hash_type {hash_type:#x}")
        assert len(spent_outputs) == len(self.inputs)
        out_type = SIGHASH_ALL if hash_type == SIGHASH_DEFAULT else (hash_type & 0x03)
        acp = (hash_type & 0x80) == 0x80

        msg = bytearray()
        msg.append(0x00)  # Taproot sighash epoch
        msg.append(hash_type)
        msg.extend(struct.pack("<i", self.version))
        msg.extend(struct.pack("<I", self.locktime))

        if not acp:
            msg.extend(sha256(b"".join(inp.serialize_outpoint() for inp in self.inputs)))
            msg.extend(sha256(b"".join(struct.pack("<q", so.value) for so in spent_outputs)))
            msg.extend(sha256(b"".join(varint(len(so.spk)) + so.spk for so in spent_outputs)))
            msg.extend(sha256(b"".join(struct.pack("<I", inp.sequence) for inp in self.inputs)))

        if out_type not in (2, 3):  # SIGHASH_DEFAULT or SIGHASH_ALL
            msg.extend(sha256(b"".join(out.serialize() for out in self.outputs)))

        msg.append(0x00)  # spend_type = keypath, no annex

        if acp:
            so = spent_outputs[input_index]
            msg.extend(self.inputs[input_index].serialize_outpoint())
            msg.extend(struct.pack("<q", so.value))
            msg.extend(varint(len(so.spk)) + so.spk)
            msg.extend(struct.pack("<I", self.inputs[input_index].sequence))
        else:
            msg.extend(struct.pack("<I", input_index))

        if out_type == 3:  # SIGHASH_SINGLE
            if input_index >= len(self.outputs):
                raise ValueError("SIGHASH_SINGLE requires output at matching input_index")
            msg.extend(sha256(self.outputs[input_index].serialize()))

        return tagged_hash("TapSighash", bytes(msg))

    def has_p2a_anchor(self) -> bool:
        return any(out.value == 0 and out.spk == P2A_SPK for out in self.outputs)


# ==============================================================================
# 4. WOTS+ (w=16, Pure SHA-256 Hash-Chain One-Time Signatures)
# ==============================================================================
WOTS_W = 16
WOTS_LEN1 = 64  # 256 bits / 4 bits per nibble
WOTS_LEN2 = 3   # max checksum = 64 * 15 = 960 < 16^3 = 4096
WOTS_LEN = WOTS_LEN1 + WOTS_LEN2


def _wots_chain(x: bytes, start: int, steps: int, pub_seed: bytes, chain_idx: int) -> bytes:
    cur = x
    for step in range(start, start + steps):
        cur = sha256(b"qwg/wots+:" + pub_seed + struct.pack(">HH", chain_idx, step) + cur)
    return cur


def _wots_digits(msg32: bytes) -> List[int]:
    digits: List[int] = []
    for b in msg32:
        digits.append((b >> 4) & 0xF)
        digits.append(b & 0xF)
    csum = sum((WOTS_W - 1) - d for d in digits)
    digits.append((csum >> 8) & 0xF)
    digits.append((csum >> 4) & 0xF)
    digits.append(csum & 0xF)
    assert len(digits) == WOTS_LEN
    return digits


def wots_keygen(seed_label: str) -> Tuple[List[bytes], List[bytes], bytes]:
    pub_seed = sha256(b"wots-pubseed:" + seed_label.encode("utf-8"))[:16]
    sk = [sha256(b"wots-sk:" + seed_label.encode("utf-8") + struct.pack(">H", i)) for i in range(WOTS_LEN)]
    pk = [_wots_chain(sk[i], 0, WOTS_W - 1, pub_seed, i) for i in range(WOTS_LEN)]
    return sk, pk, pub_seed


def wots_sign(sk: List[bytes], pub_seed: bytes, msg32: bytes) -> List[bytes]:
    digits = _wots_digits(msg32)
    return [_wots_chain(sk[i], 0, digits[i], pub_seed, i) for i in range(WOTS_LEN)]


def wots_verify(pk: List[bytes], pub_seed: bytes, msg32: bytes, sig: List[bytes]) -> bool:
    if len(sig) != WOTS_LEN:
        return False
    digits = _wots_digits(msg32)
    for i in range(WOTS_LEN):
        end = _wots_chain(sig[i], digits[i], (WOTS_W - 1) - digits[i], pub_seed, i)
        if end != pk[i]:
            return False
    return True


def wots_prove_equivocation(
    pk: List[bytes], pub_seed: bytes, msg1: bytes, sig1: List[bytes], msg2: bytes, sig2: List[bytes]
) -> Dict[str, object]:
    """Verify hash-only WOTS+ equivocation proof (two distinct valid signatures under one pk)."""
    assert msg1 != msg2, "messages must differ"
    assert wots_verify(pk, pub_seed, msg1, sig1), "sig1 invalid"
    assert wots_verify(pk, pub_seed, msg2, sig2), "sig2 invalid"
    d1, d2 = _wots_digits(msg1), _wots_digits(msg2)
    for i in range(WOTS_LEN):
        if d1[i] != d2[i]:
            lo_val, lo_d, hi_val, hi_d = (
                (sig1[i], d1[i], sig2[i], d2[i]) if d1[i] < d2[i] else (sig2[i], d2[i], sig1[i], d1[i])
            )
            assert _wots_chain(lo_val, lo_d, hi_d - lo_d, pub_seed, i) == hi_val
            return {"chain_idx": i, "low_step": lo_d, "high_step": hi_d, "preimage_hex": lo_val.hex()[:24]}
    raise RuntimeError("checksum property guarantees at least one differing chain index")


# ==============================================================================
# 5. Subliminal Duress PRF Nonce (v2) & Anti-Seizure CSV Dead-Man Vault
# ==============================================================================
def derive_duress_nonce(k_duress_prf: bytes, msg: bytes, epoch: int) -> Tuple[int, bytes]:
    """Derive a fresh, unique BIP-340 even-y duress nonce via HMAC-SHA256(K_d, domain || msg || epoch).

    Indistinguishable from a normal random BIP-340 nonce to any coercer without K_d (zero R reuse),
    while O(1)-verifiable by watchtowers holding K_d.
    """
    assert len(k_duress_prf) == 32
    epoch_bytes = struct.pack(">Q", epoch)
    raw = hmac.new(k_duress_prf, b"qwg/duress/v2" + msg + epoch_bytes, hashlib.sha256).digest()
    k0 = int.from_bytes(raw, "big") % (N - 1) + 1
    R = point_mul(k0, G)
    assert R is not None
    k_even = k0 if R[1] % 2 == 0 else N - k0
    return k_even, R[0].to_bytes(32, "big")


def watchtower_detect_subliminal_duress(
    k_duress_prf: bytes, pub_x: bytes, sig64: bytes, msg: bytes, epoch: int
) -> bool:
    """O(1) watchtower detector: verifies BIP-340 validity AND exact subliminal R_duress match."""
    if not schnorr_verify(pub_x, sig64, msg):
        return False
    _, expected_rx = derive_duress_nonce(k_duress_prf, msg, epoch)
    return hmac.compare_digest(expected_rx, sig64[:32])


@dataclass
class CsvDeadManHeartbeatVault:
    """Full-device-seizure fallback: releases embargoed key automatically after CSV silence."""
    source_pub: bytes
    watchtower_pubs: Tuple[bytes, bytes, bytes]
    csv_delay_blocks: int
    locked_sats: int
    utxo_age_blocks: int = 0
    released: bool = False
    heartbeat_count: int = 0

    def renew_heartbeat(self, source_sig: bytes, epoch: int) -> bool:
        if self.released:
            return False
        msg = tagged_hash("canary/csv-heartbeat", self.source_pub + struct.pack(">Q", epoch))
        if not schnorr_verify(self.source_pub, source_sig, msg):
            return False
        self.utxo_age_blocks = 0
        self.heartbeat_count += 1
        return True

    def advance_blocks(self, blocks: int) -> None:
        self.utxo_age_blocks += blocks

    def trigger_csv_release(self, release_tx: TrucTx) -> Tuple[bool, str]:
        """Unlocks after CSV delay with ZERO publisher signature (survives full device/K_d seizure)."""
        if self.released:
            return False, "already_released"
        if self.utxo_age_blocks < self.csv_delay_blocks:
            return False, f"csv_not_mature:{self.utxo_age_blocks}<{self.csv_delay_blocks}"
        if not release_tx.inputs or release_tx.inputs[0].sequence < self.csv_delay_blocks:
            return False, "nSequence_below_csv_delay"
        if release_tx.version != TRUC_VERSION or not release_tx.has_p2a_anchor():
            return False, "must_be_v3_p2a"
        self.released = True
        return True, "csv_seizure_release_confirmed"


# ==============================================================================
# 6. Merkle Provenance & Leanify/1 Claim-Channel Verification Model
# ==============================================================================
def merkle_root(chunks: List[bytes]) -> bytes:
    assert chunks
    layer = [sha256(b"\x00" + c) for c in chunks]
    while len(layer) > 1:
        if len(layer) % 2 == 1:
            layer.append(layer[-1])
        layer = [sha256(b"\x01" + layer[i] + layer[i + 1]) for i in range(0, len(layer), 2)]
    return layer[0]


def leanify_warrant_hash(verdict_tag: str, axiom_set_ids: List[str], stmt_canonical: bytes) -> bytes:
    """Hash-linked Leanify/1 claim-channel warrant commitment (models leanify/rails/ledger.py)."""
    canon = json.dumps(
        {"verdict": verdict_tag, "axioms": sorted(axiom_set_ids), "stmt_sha256": sha256(stmt_canonical).hex()},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return sha256(b"leanify/1/warrant:" + canon)


# ==============================================================================
# 7. End-to-End Scenarios (Self-Checked Assertions)
# ==============================================================================
def run_scenario_1_whistleblower_dlc_ptlc() -> str:
    """Scenario 1: Separated MuSig2 2-of-2 Blind DLC Escrow + Atomic PTLC Dossier Decryption."""
    d_src, pub_src, _ = test_keypair("source-ephem-dossier-01")
    d_funder, pub_funder, _ = test_keypair("funder-pool-01")
    d_oracle, pub_oracle, pt_oracle = test_keypair("blind-oracle-01")

    # 1. Local offline abliterated redaction + Merkle provenance + ephemeral HKDF AEAD
    chunks = [
        b"EXHIBIT_01:DKIM_SIG_SHA256=9f86d081884c7d659a2feaa0c55ad015",
        b"EXHIBIT_02:RESERVE_DEFICIT_PROOF:LIABILITIES=14200000000_RESERVES=9100000000",
        b"EXHIBIT_03:LEANIFY_DERIVED[S_SOLVENCY]:conservation_violated=true",
    ]
    r_doc = merkle_root(chunks)
    plaintext = b"\n".join(chunks)

    t_key = int.from_bytes(sha256(b"ephem-tkey:dossier-01"), "big") % (N - 1) + 1
    T_key = point_mul(t_key, G)
    assert T_key is not None
    k_doc = hkdf_sha256(t_key.to_bytes(32, "big"), salt=r_doc, info=b"canary/v1/k_doc", length=32)
    aead_nonce = sha256(b"canary/v1/nonce:" + r_doc)[:12]
    dossier_id = sha256(b"canary/dossier:" + r_doc)[:16].hex()
    aad = f"canary-v1:{dossier_id}".encode("utf-8")
    ciphertext = aead_encrypt(k_doc, aead_nonce, plaintext, aad)

    # 2. Bitcoin L1 OP_RETURN Anchor + Single-Use Taproot Seal (public-only tweak)
    predicate_hash = leanify_warrant_hash("derived[S]", ["S_DKIM", "S_SOLVENCY"], r_doc)
    h_commit = sha256(b"canary/v1" + r_doc + sha256(k_doc) + predicate_hash)
    seal_tweaked = taproot_tweak_pubkey(pub_src, h_commit)
    anchor_tx = TrucTx(
        inputs=(TxIn(sha256(b"src-funding-utxo").hex(), 0),),
        outputs=(
            TxOut(DUST_CONNECTOR_SATS, p2tr_spk(seal_tweaked.output_pub_x)),
            TxOut(0, op_return_spk(b"canary1:" + h_commit)),
            TxOut(0, P2A_SPK),
        ),
    )
    assert anchor_tx.version == TRUC_VERSION and anchor_tx.has_p2a_anchor()

    # 3. Crowdfunded Open Escrow via BIP-341 SIGHASH_ALL|ANYONECANPAY (0x81) to fixed target vault
    # (Corrects 0x83 myth: pooling N inputs into ONE single output uses 0x81 over the shared output!)
    bounty_funder_a = 1_500_000
    bounty_funder_b = 1_000_000
    escrow_total = bounty_funder_a + bounty_funder_b

    # Public-only BIP-327 MuSig2 KeyAgg + BIP-341 Taproot tweak (zero private keys shared!)
    timeout_merkle_root = sha256(b"TapLeaf:CLTV_880000_REFUND_TO_FUNDERS")
    keyagg = musig2_keyagg_2of2(pub_src, pub_funder)
    dlc_tweaked = taproot_tweak_pubkey(keyagg.agg_pub_x, timeout_merkle_root)
    dlc_spk = p2tr_spk(dlc_tweaked.output_pub_x)

    d_fa, pub_fa, _ = test_keypair("funder-a-01")
    d_fb, pub_fb, _ = test_keypair("funder-b-01")
    funding_spent = (TxOut(bounty_funder_a, p2tr_spk(pub_fa)), TxOut(bounty_funder_b, p2tr_spk(pub_fb)))
    funding_tx = TrucTx(
        inputs=(
            TxIn(sha256(b"funder-a-utxo").hex(), 0),
            TxIn(sha256(b"funder-b-utxo").hex(), 1),
        ),
        outputs=(TxOut(escrow_total, dlc_spk), TxOut(0, P2A_SPK)),
    )
    # Each funder signs independently with 0x81 (SIGHASH_ALL|ANYONECANPAY) committing to shared output
    sh_fa = funding_tx.taproot_sighash(funding_spent, 0, SIGHASH_ALL_ANYONECANPAY)
    sh_fb = funding_tx.taproot_sighash(funding_spent, 1, SIGHASH_ALL_ANYONECANPAY)
    sig_fa = schnorr_sign(d_fa, pub_fa, sh_fa)
    sig_fb = schnorr_sign(d_fb, pub_fb, sh_fb)
    assert schnorr_verify(pub_fa, sig_fa, sh_fa) and schnorr_verify(pub_fb, sig_fb, sh_fb)

    # 4. Blind Oracle Pre-Commits R_event (zero knowledge of funding_tx or payout address)
    k_o0 = int.from_bytes(sha256(b"oracle-event-nonce:" + dossier_id.encode()), "big") % (N - 1) + 1
    R_o = point_mul(k_o0, G)
    assert R_o is not None
    k_o = k_o0 if R_o[1] % 2 == 0 else N - k_o0
    R_o = point_mul(k_o, G)
    assert R_o is not None and R_o[1] % 2 == 0
    rx_o = R_o[0].to_bytes(32, "big")

    m_ok = sha256(f"canary/outcome:{dossier_id}:VERIFIED_COMPLETE".encode("utf-8"))
    e_ok = int.from_bytes(tagged_hash("BIP0340/challenge", rx_o + pub_oracle + m_ok), "big") % N
    T_ok = point_add(R_o, point_mul(e_ok, pt_oracle))
    assert T_ok is not None

    # 5. Separated 2-Round MuSig2 CET_VERIFIED Locked to Dual Adaptor Point T_joint = T_ok + T_key
    # Zero hardcoded parent fee: 100% escrow_total -> payout + 0-sat P2A for dynamic CPFP fee bumping!
    _, fresh_payout_pub, _ = test_keypair("source-unlinked-payout-addr-99")
    cet_verified = TrucTx(
        inputs=(TxIn(funding_tx.txid(), 0),),
        outputs=(
            TxOut(escrow_total, p2tr_spk(fresh_payout_pub)),
            TxOut(0, P2A_SPK),
        ),
    )
    assert cet_verified.has_p2a_anchor()
    m_cet = cet_verified.taproot_sighash((TxOut(escrow_total, dlc_spk),), 0, SIGHASH_DEFAULT)
    T_joint = point_add(T_ok, T_key)
    assert T_joint is not None

    # Round 1: Source and Funder generate independent secret/public nonces
    sec_n_src, pub_n_src = musig2_nonce_gen(d_src, pub_src, m_cet, b"src-cet-r1")
    sec_n_fnd, pub_n_fnd = musig2_nonce_gen(d_funder, pub_funder, m_cet, b"fnd-cet-r1")
    R_eff, b_coef, e_cet, r_sign = musig2_adaptor_context(dlc_tweaked, (pub_n_src, pub_n_fnd), m_cet, T_joint)

    # Round 2: Separated partial adaptor signatures (neither party sees the other's secret key!)
    psig_src = musig2_partial_adaptor_sign(d_src, sec_n_src, keyagg, dlc_tweaked, True, b_coef, e_cet, r_sign)
    psig_fnd = musig2_partial_adaptor_sign(d_funder, sec_n_fnd, keyagg, dlc_tweaked, False, b_coef, e_cet, r_sign)
    assert musig2_partial_adaptor_verify(psig_src, pub_src, pub_n_src, keyagg, dlc_tweaked, True, b_coef, e_cet, r_sign)
    assert musig2_partial_adaptor_verify(psig_fnd, pub_funder, pub_n_fnd, keyagg, dlc_tweaked, False, b_coef, e_cet, r_sign)
    # Tampered partial signature must fail verification
    assert not musig2_partial_adaptor_verify((psig_fnd + 1) % N, pub_funder, pub_n_fnd, keyagg, dlc_tweaked, False, b_coef, e_cet, r_sign)

    musig_session = musig2_aggregate_adaptor_presig(
        (psig_src, psig_fnd), dlc_tweaked, R_eff, b_coef, e_cet, r_sign, T_joint
    )

    # 6. Oracle Blindly Attests VERIFIED_COMPLETE (publishes s_oracle)
    oracle_sig = schnorr_sign_with_nonce(d_oracle, pub_oracle, m_ok, k_o)
    assert schnorr_verify(pub_oracle, oracle_sig, m_ok)
    s_oracle = int.from_bytes(oracle_sig[32:], "big")
    assert point_mul(s_oracle, G) == T_ok

    # 7. Source Claims Payout on Bitcoin L1 -> Atomically Leaks t_key!
    sig_cet_final = musig2_adaptor_complete(musig_session, (s_oracle + t_key) % N)
    assert schnorr_verify(dlc_tweaked.output_pub_x, sig_cet_final, m_cet)

    # 8. Every Funder Extracts t_key from On-Chain CET Witness & Decrypts Dossier D
    joint_extracted = musig2_adaptor_extract(musig_session, sig_cet_final)
    t_key_recovered = (joint_extracted - s_oracle) % N
    assert t_key_recovered == t_key
    k_doc_recovered = hkdf_sha256(t_key_recovered.to_bytes(32, "big"), salt=r_doc, info=b"canary/v1/k_doc", length=32)
    decrypted = aead_decrypt(k_doc_recovered, aead_nonce, ciphertext, aad)
    assert decrypted == plaintext
    assert merkle_root(decrypted.split(b"\n")) == r_doc

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0xFF
    try:
        aead_decrypt(k_doc_recovered, aead_nonce, bytes(tampered), aad)
        raise AssertionError("tampered ciphertext should have failed")
    except ValueError:
        pass

    return (
        f"PASS | musig2_separated=True dossier={dossier_id[:12]} escrow={escrow_total}sats "
        f"CET_txid={cet_verified.txid()[:12]} P2A=True atomic_PTLC_decrypt=True"
    )


def run_scenario_2_eots_equivocation_and_zero_theft_vault() -> str:
    """Scenario 2: True Ex-Ante 100% Zero-Theft v3/P2A Burn TX + Independent TX_burn:1 Open Bounty."""
    d_oracle, pub_oracle, _ = test_keypair("corrupt-oracle-02")
    d_w1, pub_w1, _ = test_keypair("watchtower-w1")
    d_w2, pub_w2, _ = test_keypair("watchtower-w2")
    d_backer, pub_backer, _ = test_keypair("open-bounty-backer-02")
    d_fee_payer, pub_fee_payer, _ = test_keypair("cpfp-watcher-fee-payer")
    _, pub_challenger, _ = test_keypair("honest-challenger-02")
    _, pub_thief, _ = test_keypair("thief-miner-02")

    bond_sats = 2_000_000
    vault_funding_sats = bond_sats + DUST_CONNECTOR_SATS  # 2,000,330 sats -> 100% bond burned + 330-sat connector!
    claim_id = "claim_eots_02"
    bond_txid = sha256(b"oracle-bond-funding-utxo-02").hex()
    bond_spk = p2tr_spk(pub_oracle)  # Vault scriptPubKey (A + 2-of-3(W) Tapscript leaf)

    # 1. EX-ANTE Pre-Signed 100% Zero-Theft v3/P2A Burn TX (created at bond setup BEFORE any challenger exists!)
    #    Spends ONLY bond_txid:0; emits 100% bond_sats to OP_RETURN, 330-sat TX_burn:1 connector, 0-sat P2A.
    #    ZERO sats to W, ZERO 15% cut, ZERO hardcoded parent fee (dynamic fee via P2A CPFP child!).
    tx_burn = TrucTx(
        inputs=(TxIn(bond_txid, 0),),
        outputs=(
            TxOut(bond_sats, op_return_spk(BURN_NOTE_PREFIX + claim_id.encode("utf-8"))),
            TxOut(DUST_CONNECTOR_SATS, p2tr_spk(CONNECTOR_PUBLIC_PUB)),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    assert tx_burn.version == TRUC_VERSION and tx_burn.has_p2a_anchor()
    assert sum(o.value for o in tx_burn.outputs) == vault_funding_sats  # 0 hardcoded parent fee!
    assert tx_burn.outputs[0].value == bond_sats  # 100% of principal burned!
    assert tx_burn.outputs[1].value == DUST_CONNECTOR_SATS
    assert tx_burn.outputs[2] == TxOut(0, P2A_SPK)
    # Zero-theft check: neither W1, W2, nor any party receives principal from TX_burn
    for out in tx_burn.outputs:
        assert p2tr_spk(pub_w1) != out.spk and p2tr_spk(pub_w2) != out.spk

    burn_txid = tx_burn.txid()  # Deterministically known EX-ANTE before any fault occurs!
    burn_spent = (TxOut(vault_funding_sats, bond_spk),)
    burn_sighash = tx_burn.taproot_sighash(burn_spent, 0, SIGHASH_DEFAULT)
    sig_w1 = schnorr_sign(d_w1, pub_w1, burn_sighash)
    sig_w2 = schnorr_sign(d_w2, pub_w2, burn_sighash)
    assert schnorr_verify(pub_w1, sig_w1, burn_sighash) and schnorr_verify(pub_w2, sig_w2, burn_sighash)

    # Negative check: W1+W2 attempting to steal principal by mutating vout[0] invalidates burn_sighash
    theft_tx = TrucTx(
        inputs=(TxIn(bond_txid, 0),),
        outputs=(
            TxOut(bond_sats, p2tr_spk(pub_w1)),
            TxOut(DUST_CONNECTOR_SATS, p2tr_spk(CONNECTOR_PUBLIC_PUB)),
            TxOut(0, P2A_SPK),
        ),
    )
    theft_sh = theft_tx.taproot_sighash(burn_spent, 0, SIGHASH_DEFAULT)
    assert not schnorr_verify(pub_w1, sig_w1, theft_sh), "W pre-sig must NOT validate altered theft tx"

    # 2. Corrupt oracle commits EOTS nonce R_eots and signs TWO conflicting verdicts!
    k0 = int.from_bytes(sha256(b"oracle-eots-nonce-02"), "big") % (N - 1) + 1
    R = point_mul(k0, G)
    assert R is not None
    k_eots = k0 if R[1] % 2 == 0 else N - k0

    m_verdict_a = sha256(b"canary/outcome:claim_eots_02:VERIFIED_COMPLETE")
    m_verdict_b = sha256(b"canary/outcome:claim_eots_02:FORGED_OR_INVALID")
    sig_a = schnorr_sign_with_nonce(d_oracle, pub_oracle, m_verdict_a, k_eots)
    sig_b = schnorr_sign_with_nonce(d_oracle, pub_oracle, m_verdict_b, k_eots)

    d_extracted = eots_extract_privkey(pub_oracle, m_verdict_a, sig_a, m_verdict_b, sig_b)
    assert d_extracted == d_oracle

    # Watcher completes A's signature on the exact ex-ante TX_burn
    sig_a_slash = schnorr_sign(d_extracted, pub_oracle, burn_sighash)
    assert schnorr_verify(pub_oracle, sig_a_slash, burn_sighash)

    # 3. TRUC v3 1P1C CPFP Child pays live 25 sat/vB package fee via TX_burn:2 (0-sat P2A, empty witness)
    fee_in_sats = 50_000
    cpfp_fee_sats = 7_500  # Covers ~300 vB combined 1P1C package at 25 sat/vB
    cpfp_child = TrucTx(
        inputs=(
            TxIn(burn_txid, 2),  # 0-sat P2A anchor from TX_burn
            TxIn(sha256(b"watcher-fee-utxo-02").hex(), 0),
        ),
        outputs=(TxOut(fee_in_sats - cpfp_fee_sats, p2tr_spk(pub_fee_payer)),),
        version=TRUC_VERSION,
    )
    cpfp_spent = (TxOut(0, P2A_SPK), TxOut(fee_in_sats, p2tr_spk(pub_fee_payer)))
    cpfp_sh = cpfp_child.taproot_sighash(cpfp_spent, 1, SIGHASH_DEFAULT)
    cpfp_sig = schnorr_sign(d_fee_payer, pub_fee_payer, cpfp_sh)
    assert schnorr_verify(pub_fee_payer, cpfp_sig, cpfp_sh)

    # 4. Separate Independent Open Disproof Bounty UTXO strictly bound to TX_burn:1 via SIGHASH_ALL!
    #    Cannot be claimed unless TX_burn mines on-chain (creating burn_txid:1)!
    open_bounty_sats = 400_000
    bounty_utxo_txid = sha256(b"independent-open-bounty-utxo-02").hex()
    bounty_fee = 500
    bounty_claim_tx = TrucTx(
        inputs=(
            TxIn(bounty_utxo_txid, 0),
            TxIn(burn_txid, 1),  # Mandatory 330-sat TX_burn:1 connector!
        ),
        outputs=(
            TxOut(open_bounty_sats + DUST_CONNECTOR_SATS - bounty_fee, p2tr_spk(pub_challenger)),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    bounty_spent = (
        TxOut(open_bounty_sats, p2tr_spk(pub_backer)),
        TxOut(DUST_CONNECTOR_SATS, p2tr_spk(CONNECTOR_PUBLIC_PUB)),
    )
    sh_bounty_all = bounty_claim_tx.taproot_sighash(bounty_spent, 0, SIGHASH_ALL)
    sig_backer_all = schnorr_sign(d_backer, pub_backer, sh_bounty_all)
    sh_conn = bounty_claim_tx.taproot_sighash(bounty_spent, 1, SIGHASH_DEFAULT)
    sig_conn = schnorr_sign(CONNECTOR_PUBLIC_D, CONNECTOR_PUBLIC_PUB, sh_conn)
    assert schnorr_verify(pub_backer, sig_backer_all, sh_bounty_all)
    assert schnorr_verify(CONNECTOR_PUBLIC_PUB, sig_conn, sh_conn)

    # Negative test A: Thief tries to steal open bounty WITHOUT TX_burn:1 (substituting fake connector)
    fake_conn_tx = TrucTx(
        inputs=(
            TxIn(bounty_utxo_txid, 0),
            TxIn(sha256(b"unburned-fake-connector").hex(), 1),
        ),
        outputs=bounty_claim_tx.outputs,
        version=TRUC_VERSION,
    )
    assert not schnorr_verify(
        pub_backer, sig_backer_all, fake_conn_tx.taproot_sighash(bounty_spent, 0, SIGHASH_ALL)
    ), "SIGHASH_ALL must reject substituted connector without TX_burn:1"

    # Negative test B: Thief tries to drop TX_burn:1 completely (1-input steal)
    drop_conn_tx = TrucTx(
        inputs=(TxIn(bounty_utxo_txid, 0),),
        outputs=(TxOut(open_bounty_sats - bounty_fee, p2tr_spk(pub_challenger)),),
        version=TRUC_VERSION,
    )
    assert not schnorr_verify(
        pub_backer, sig_backer_all, drop_conn_tx.taproot_sighash((bounty_spent[0],), 0, SIGHASH_ALL)
    ), "SIGHASH_ALL must reject omitted TX_burn:1"

    # Negative test C: Miner tries to redirect payout vout[0] to pub_thief
    redirect_tx = TrucTx(
        inputs=bounty_claim_tx.inputs,
        outputs=(
            TxOut(open_bounty_sats + DUST_CONNECTOR_SATS - bounty_fee, p2tr_spk(pub_thief)),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    assert not schnorr_verify(
        pub_backer, sig_backer_all, redirect_tx.taproot_sighash(bounty_spent, 0, SIGHASH_ALL)
    ), "SIGHASH_ALL must reject miner payout redirection"

    # Negative test D: Unmined UTXO set check (TX_burn:1 does not exist before TX_burn confirms)
    live_utxos_before_burn = {(bond_txid, 0), (bounty_utxo_txid, 0)}
    assert (burn_txid, 1) not in live_utxos_before_burn
    live_utxos_after_burn = (live_utxos_before_burn - {(bond_txid, 0)}) | {(burn_txid, 1), (burn_txid, 2)}
    assert (burn_txid, 1) in live_utxos_after_burn

    # Exact integer supply conservation across TX_burn + CPFP child + bounty claim
    assert sum(o.value for o in tx_burn.outputs) == vault_funding_sats
    assert sum(o.value for o in bounty_claim_tx.outputs) + bounty_fee == open_bounty_sats + DUST_CONNECTOR_SATS

    return (
        f"PASS | ex_ante_TX_burn={burn_txid[:12]} burned={bond_sats}sats(100%) "
        f"W_cut=0 parent_fee=0 TX_burn_1_bounty={open_bounty_sats}sats theft_attacks_blocked=3"
    )


def run_scenario_3_wots_hash_equivocation() -> str:
    """Scenario 3: WOTS+ (w=16, Pure SHA-256) Hash-Only Claim Equivocation Proof."""
    sk, pk, pub_seed = wots_keygen("claimant-slot-42")
    claim_a = sha256(b"qwg/claim:slot42:reserves=10000_btc")
    claim_b = sha256(b"qwg/claim:slot42:reserves=4200_btc")

    sig_a = wots_sign(sk, pub_seed, claim_a)
    sig_b = wots_sign(sk, pub_seed, claim_b)
    assert wots_verify(pk, pub_seed, claim_a, sig_a)
    assert wots_verify(pk, pub_seed, claim_b, sig_b)
    assert not wots_verify(pk, pub_seed, claim_b, sig_a), "cross-message verify must fail"

    proof = wots_prove_equivocation(pk, pub_seed, claim_a, sig_a, claim_b, sig_b)
    return (
        f"PASS | WOTS+_w16_equivocation_proven chain={proof['chain_idx']} "
        f"steps={proof['low_step']}->{proof['high_step']} preimage={proof['preimage_hex']}..."
    )


def run_scenario_4_objective_disproof_and_ctv_v3_fix() -> str:
    """Scenario 4: Objective SHA-256 Lie + Leanify Axiom-Laundering -> 100% Zero-Theft v3/P2A CTV Burn."""
    d_liar, pub_liar, _ = test_keypair("dishonest-analyst-04")

    # Part A: Honest Leanify derived[S_0] claim survives challenge
    stmt = b"theorem reserve_invariant : total_assets >= total_liabilities"
    honest_axioms = ["S_EXCHANGE_SNAPSHOT_2026Q4"]
    honest_warrant = leanify_warrant_hash("derived[S]", honest_axioms, stmt)
    honest_claim_msg = b"qwg/leanify:" + honest_warrant
    honest_sig = schnorr_sign(d_liar, pub_liar, honest_claim_msg)
    assert schnorr_verify(pub_liar, honest_sig, honest_claim_msg)
    assert leanify_warrant_hash("derived[S]", honest_axioms, stmt) == honest_warrant

    # Part B: Dishonest analyst commits BOTH a qwg/hash lie (SHA256(x) != y) AND axiom laundering
    preimage_x = b"audit-block-header-payload-<=80B"
    fake_y = sha256(b"forged-different-bytes")
    assert sha256(preimage_x) != fake_y
    lie_msg = b"qwg/hash" + fake_y + preimage_x  # Exact graph/covenant.py TAG_HASH format
    lie_sig = schnorr_sign(d_liar, pub_liar, lie_msg)
    assert schnorr_verify(pub_liar, lie_sig, lie_msg)

    claimed_zero_axiom_warrant = leanify_warrant_hash("derived[]", [], stmt)
    assert claimed_zero_axiom_warrant != honest_warrant, "dropping axiom set S breaks warrant hash!"

    # Upgraded Qwencoin L1 covenant.py T_burn: 100% zero-theft burn + 330-sat connector + 0-sat P2A (0 fixed fee!)
    bond_sats = 1_000_000
    vault_funding_sats = bond_sats + DUST_CONNECTOR_SATS
    t_burn_tx = TrucTx(
        inputs=(TxIn("00" * 32, 0),),
        outputs=(
            TxOut(bond_sats, op_return_spk(BURN_NOTE_PREFIX + b"lie_04")),
            TxOut(DUST_CONNECTOR_SATS, p2tr_spk(CONNECTOR_PUBLIC_PUB)),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    t_burn_ctv = t_burn_tx.ctv_hash(0)
    assert t_burn_tx.has_p2a_anchor()
    assert sum(o.value for o in t_burn_tx.outputs) == vault_funding_sats  # 0 hardcoded fee!
    self_slash_ev = -bond_sats  # 100% principal burned, 0% cut inside T_burn
    assert self_slash_ev == -1_000_000 < 0

    return (
        f"PASS | lie_proven=True axiom_launder_caught=True "
        f"CTV_v3_P2A={t_burn_ctv.hex()[:12]} parent_fee=0 self_slash_EV={self_slash_ev}sats"
    )


def run_scenario_5_h_prime_duress_canary_ladder() -> str:
    """Scenario 5 (H' Repaired): Indistinguishable Subliminal Duress Nonce + Anti-Seizure CSV Fallback."""
    d_pub, pub_x, _ = test_keypair("source-duress-canary-05")
    d_w1, pub_w1, _ = test_keypair("duress-watchtower-1")
    d_w2, pub_w2, _ = test_keypair("duress-watchtower-2")

    dossier_id = "dossier_ladder_05"
    epoch = 42
    # Shared 32-byte duress PRF secret K_d held only by publisher (duress PIN / HSM) and watchtower
    k_duress_prf = sha256(b"private-shared-duress-prf-key-05")
    k_wrong_coercer = sha256(b"coercer-random-guess-key-05")

    # 1. Pre-signed Ex-Ante 100% Zero-Theft v3/P2A Duress Alarm & Burn TX (0 hardcoded parent fee)
    canary_bond = 250_000
    vault_funding_sats = canary_bond + DUST_CONNECTOR_SATS
    canary_bond_txid = sha256(b"canary-bond-utxo-05").hex()
    duress_tx = TrucTx(
        inputs=(TxIn(canary_bond_txid, 0),),
        outputs=(
            TxOut(canary_bond, op_return_spk(COERCED_NOTE_PREFIX + dossier_id.encode("utf-8"))),
            TxOut(DUST_CONNECTOR_SATS, p2tr_spk(CONNECTOR_PUBLIC_PUB)),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    assert duress_tx.version == TRUC_VERSION and duress_tx.has_p2a_anchor()
    assert sum(o.value for o in duress_tx.outputs) == vault_funding_sats  # 0 hardcoded fee
    duress_sh = duress_tx.taproot_sighash((TxOut(vault_funding_sats, p2tr_spk(pub_x)),), 0, SIGHASH_DEFAULT)
    # Publisher A pre-signs duress_tx at vault setup; W1+W2 can ONLY trigger burn, NEVER steal!
    sig_a_duress_presig = schnorr_sign(d_pub, pub_x, duress_sh, salt=b"ex-ante-duress-presig")
    assert schnorr_verify(pub_x, sig_a_duress_presig, duress_sh)

    # 2. Normal baseline heartbeat and voluntary retraction use standard unique BIP-340 nonces
    m_alive = sha256(f"canary/alive:{dossier_id}:epoch{epoch}".encode("utf-8"))
    sig_alive = schnorr_sign(d_pub, pub_x, m_alive, salt=b"normal-heartbeat")
    assert schnorr_verify(pub_x, sig_alive, m_alive)
    assert not watchtower_detect_subliminal_duress(k_duress_prf, pub_x, sig_alive, m_alive, epoch)

    m_voluntary = sha256(f"canary/retract:{dossier_id}:voluntary".encode("utf-8"))
    sig_voluntary = schnorr_sign(d_pub, pub_x, m_voluntary, salt=b"normal-voluntary")
    assert schnorr_verify(pub_x, sig_voluntary, m_voluntary)
    assert sig_voluntary[:32] != sig_alive[:32]
    assert not watchtower_detect_subliminal_duress(k_duress_prf, pub_x, sig_voluntary, m_voluntary, epoch)

    # 3. Coerced retraction uses fresh keyed-PRF subliminal nonce R_duress = k_duress * G (ZERO R reuse!)
    m_retract = sha256(f"canary/retract:{dossier_id}:forced_retraction".encode("utf-8"))
    k_duress, rx_duress = derive_duress_nonce(k_duress_prf, m_retract, epoch)
    sig_retract = schnorr_sign_with_nonce(d_pub, pub_x, m_retract, k_duress)

    # Property A: 100% valid standard BIP-340 signature with unique R (zero nonce reuse!)
    assert schnorr_verify(pub_x, sig_retract, m_retract)
    assert sig_retract[:32] == rx_duress
    assert sig_retract[:32] != sig_alive[:32], "must NOT reuse sig_alive nonce (prevents coercer detection)"
    assert sig_retract[:32] != sig_voluntary[:32], "must NOT reuse sig_voluntary nonce"

    # Coercer attempting EOTS extraction on (sig_alive, sig_retract) FAILS because nonces differ!
    try:
        eots_extract_privkey(pub_x, m_alive, sig_alive, m_retract, sig_retract)
        raise AssertionError("EOTS extraction must fail when nonces are unique")
    except ValueError:
        pass

    # Coercer without K_d cannot distinguish R_duress from a random nonce
    assert not watchtower_detect_subliminal_duress(k_wrong_coercer, pub_x, sig_retract, m_retract, epoch)

    # Property B: Watchtower holding K_d detects subliminal duress in O(1) and fires A + 2-of-3(W) burn/alarm!
    assert watchtower_detect_subliminal_duress(k_duress_prf, pub_x, sig_retract, m_retract, epoch)
    w1_sig = schnorr_sign(d_w1, pub_w1, duress_sh)
    w2_sig = schnorr_sign(d_w2, pub_w2, duress_sh)
    assert schnorr_verify(pub_w1, w1_sig, duress_sh) and schnorr_verify(pub_w2, w2_sig, duress_sh)

    # 4. Full-Device-Seizure Fallback (CSV Dead-Man Heartbeat: survives even if coercer seizes K_d!)
    csv_delay = 144
    csv_vault = CsvDeadManHeartbeatVault(
        source_pub=pub_x,
        watchtower_pubs=(pub_w1, pub_w2, pub_x),
        csv_delay_blocks=csv_delay,
        locked_sats=500_000,
    )
    # Normal heartbeat resets age cleanly
    csv_vault.advance_blocks(100)
    hb_msg = tagged_hash("canary/csv-heartbeat", pub_x + struct.pack(">Q", epoch))
    assert csv_vault.renew_heartbeat(schnorr_sign(d_pub, pub_x, hb_msg), epoch)
    assert csv_vault.utxo_age_blocks == 0 and csv_vault.heartbeat_count == 1

    # Early release before CSV expiry MUST fail
    csv_vault.advance_blocks(100)
    early_release_tx = TrucTx(
        inputs=(TxIn(sha256(b"csv-deadman-utxo-05").hex(), 0, sequence=csv_delay),),
        outputs=(
            TxOut(500_000, op_return_spk(b"qwg:deadman_release:" + dossier_id.encode("utf-8"))),
            TxOut(0, P2A_SPK),
        ),
        version=TRUC_VERSION,
    )
    ok_early, why_early = csv_vault.trigger_csv_release(early_release_tx)
    assert not ok_early and why_early.startswith("csv_not_mature")

    # Publisher detained / device & K_d seized -> heartbeat stops -> CSV matures -> automatic release!
    csv_vault.advance_blocks(44)  # Total 144 blocks elapsed without renewal
    ok_release, why_release = csv_vault.trigger_csv_release(early_release_tx)
    assert ok_release and why_release == "csv_seizure_release_confirmed"

    return (
        f"PASS | subliminal_R_unique=True coercer_blind=True watcher_O1_detect=True "
        f"duress_L1_alert_tx={duress_tx.txid()[:12]} csv_seizure_fallback=RELEASED"
    )


def main() -> int:
    results = [
        ("1_whistleblower_dlc_ptlc", run_scenario_1_whistleblower_dlc_ptlc()),
        ("2_eots_zero_theft_vault", run_scenario_2_eots_equivocation_and_zero_theft_vault()),
        ("3_wots_hash_equivocation", run_scenario_3_wots_hash_equivocation()),
        ("4_disproof_and_ctv_v3_p2a", run_scenario_4_objective_disproof_and_ctv_v3_fix()),
        ("5_h_prime_ladder_duress", run_scenario_5_h_prime_duress_canary_ladder()),
    ]
    print("CANARY-SLASH (h2_v3) Stdlib-Only PoC Self-Check Suite:")
    for name, summary in results:
        print(f"  [{name}] {summary}")
    print(f"ALL {len(results)}/{len(results)} CRYPTOGRAPHIC & ECONOMIC INVARIANTS VERIFIED.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
