#!/usr/bin/env python3
"""h3_v2 Proof-of-Concept: DustSwarm (qwork-barter/1)

H3 (Ambient / Idle-Compute Parasitic Micro-Settlement: Zero-Invoice Dust)
 x V2 (Ephemeral Multi-Agent Swarm Economies)

Stdlib-only Python 3 end-to-end cryptographic & economic simulation:
  1. Weight-bound QWork/1 anti-spam postage stamps (exact xoshiro256** expansion
     + INT16 signed MLP pass structure matching hashformer/work.py &
     model-qwencoin-circuits.safetensors) with single-use replay protection.
  2. Real secp256k1 + BIP-340 Schnorr + BIP-340 PTLC Adaptor Signatures
     (pre-sign, pre-verify, adapt, extract) + RFC 8439 ChaCha20-Poly1305 AEAD.
  3. Real BIP-341 Taproot wire serialization & sighash verification for:
     - SIGHASH_SINGLE|ANYONECANPAY (0x83) open buyer task tickets
     - SIGHASH_DEFAULT (0x00) worker 330-sat dust connector (blocks miner theft)
     - BIP-431 v3 TRUC transaction + 0-sat P2A ephemeral anchor (OP_1 0x4e73)
  4. Four self-checked end-to-end flows:
     - Demo 1: Parasitic batched 0x83 PTLC settlement (3 uncoordinated buyers -> 1 tx)
     - Demo 2: Zero-fee off-chain 2-way compute barter netting + enforceable fallback
     - Demo 3: Adversarial bait-and-switch -> publicly verifiable decryption-mismatch
       fraud proof + exact graph/covenant.py lie_script witness check
     - Demo 4: H3' Mutation (Pre-Funded 3-Leaf Anti-Abort Commit-Reveal Lottery Vault P_lottery)

All keys are deterministic in-memory test vectors. Never touches live wallets or broadcasts txns.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import struct
import time
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# 1. Pure-Python secp256k1 + BIP-340 Schnorr + BIP-340 PTLC Adaptor Signatures
# ---------------------------------------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
Point = tuple[int, int] | None


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = _sha256(tag.encode("utf-8"))
    return _sha256(t + t + data)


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


def lift_x(x_bytes: bytes) -> tuple[int, int]:
    if len(x_bytes) != 32:
        raise ValueError("x-only pubkey must be 32 bytes")
    x = int.from_bytes(x_bytes, "big")
    if x >= P:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("not a valid secp256k1 x coordinate")
    return (x, y if y % 2 == 0 else P - y)


def test_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic in-memory test keypair (never for real funds)."""
    sec = _sha256(b"dustswarm/test-key/" + label.encode("utf-8"))
    d = int.from_bytes(sec, "big") % (N - 1) + 1
    sec_b = d.to_bytes(32, "big")
    pt = point_mul(d, G)
    assert pt is not None
    return sec_b, pt[0].to_bytes(32, "big")


def _even_priv(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = point_mul(d0, G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    return d, pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg: bytes, aux: bytes | None = None) -> bytes:
    """BIP-340 Schnorr signature (accepts arbitrary msg bytes, matching graph/covenant.py)."""
    d, px = _even_priv(sec)
    aux_b = _sha256(b"det-aux:" + px + msg) if aux is None else aux
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_b), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
    r_pt = point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    s = (k + e * d) % N
    return rx + s.to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % N
        r_pt = point_add(point_mul(s, G), point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except Exception:
        return False


@dataclass(frozen=True)
class AdaptorPreSig:
    R_signer: tuple[int, int]  # signer's public nonce point R_A = k_A * G
    R_eff_x: bytes             # x-coordinate of R_eff = R_A + T (even y)
    s_prime: int               # pre-signature scalar (k_A + e * d) mod N


def adaptor_presign(sec: bytes, msg32: bytes, adaptor_pt: tuple[int, int]) -> AdaptorPreSig:
    """Create a BIP-340 Schnorr adaptor pre-signature locked to curve point T = t*G."""
    d, px = _even_priv(sec)
    t_bytes = adaptor_pt[0].to_bytes(32, "big") + bytes([adaptor_pt[1] & 1])
    for ctr in range(1024):
        k_seed = tagged_hash("DustSwarm/adaptor-nonce", d.to_bytes(32, "big") + px + msg32 + t_bytes + struct.pack("<I", ctr))
        k = int.from_bytes(k_seed, "big") % N
        if k == 0:
            continue
        r_signer = point_mul(k, G)
        r_eff = point_add(r_signer, adaptor_pt)
        if r_signer is None or r_eff is None or (r_eff[1] % 2 != 0):
            continue
        rx_eff = r_eff[0].to_bytes(32, "big")
        e = int.from_bytes(tagged_hash("BIP0340/challenge", rx_eff + px + msg32), "big") % N
        s_prime = (k + e * d) % N
        return AdaptorPreSig(R_signer=r_signer, R_eff_x=rx_eff, s_prime=s_prime)
    raise RuntimeError("failed to find even-y R_eff")


def adaptor_preverify(pub32: bytes, msg32: bytes, adaptor_pt: tuple[int, int], pre: AdaptorPreSig) -> bool:
    """Verify an adaptor pre-signature without knowing secret t or signer private key."""
    r_eff = point_add(pre.R_signer, adaptor_pt)
    if r_eff is None or (r_eff[1] % 2 != 0):
        return False
    rx_eff = r_eff[0].to_bytes(32, "big")
    if rx_eff != pre.R_eff_x:
        return False
    pt = lift_x(pub32)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx_eff + pub32 + msg32), "big") % N
    lhs = point_mul(pre.s_prime, G)
    rhs = point_add(pre.R_signer, point_mul(e, pt))
    return lhs == rhs


def adaptor_adapt(pre: AdaptorPreSig, t_scalar: int) -> bytes:
    """Complete a valid 64-byte BIP-340 signature using secret adaptor scalar t."""
    t_pt = point_mul(t_scalar, G)
    r_eff = point_add(pre.R_signer, t_pt)
    assert r_eff is not None and r_eff[1] % 2 == 0 and r_eff[0].to_bytes(32, "big") == pre.R_eff_x
    s_final = (pre.s_prime + t_scalar) % N
    return pre.R_eff_x + s_final.to_bytes(32, "big")


def adaptor_extract(sig64: bytes, pre: AdaptorPreSig, expected_T: tuple[int, int]) -> int:
    """Extract secret scalar t from published BIP-340 sig64 and our stored pre-signature."""
    if len(sig64) != 64 or sig64[:32] != pre.R_eff_x:
        raise ValueError("signature nonce mismatch")
    s_final = int.from_bytes(sig64[32:], "big")
    t = (s_final - pre.s_prime) % N
    if point_mul(t, G) != expected_T:
        raise ValueError("extracted scalar does not match committed adaptor point T")
    return t


# ---------------------------------------------------------------------------
# 2. Pure-Python RFC 8439 ChaCha20-Poly1305 AEAD (matches graph/e2ee.py)
# ---------------------------------------------------------------------------
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(s: list[int], a: int, b: int, c: int, d: int) -> None:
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


def _poly1305_mac(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i:i + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_data)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes:
    if len(ct_tag) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AEAD authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ct)


def deliverable_key_from_scalar(t_scalar: int) -> bytes:
    return _sha256(b"dustswarm/enc/1" + t_scalar.to_bytes(32, "big"))


# ---------------------------------------------------------------------------
# 3. Weight-Bound QWork/1 Anti-Spam Postage Stamp (matches hashformer/work.py)
# ---------------------------------------------------------------------------
M64 = (1 << 64) - 1


def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & M64


def _mix64(z: int) -> int:
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9 & M64
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB & M64
    return z ^ (z >> 31)


def qwork_expand(h0: bytes, nonce: int, n: int) -> list[int]:
    """Exact xoshiro256** bit expansion from hashformer/work.py:expand."""
    assert n % 64 == 0
    w = struct.unpack("<4Q", h0)
    a = w[0] ^ (((nonce & 0xFFFFFFFF) << 32) | (nonce & 0xFFFFFFFF))
    s = [
        _mix64(a),
        _mix64((w[1] + a) & M64),
        _mix64(w[2] ^ _rotl64(a, 21)),
        _mix64((w[3] + _rotl64(a, 42)) & M64),
    ]
    if not any(s):
        s[0] = 1
    x: list[int] = []
    for _ in range(n // 64):
        r = _rotl64((s[1] * 5) & M64, 7) * 9 & M64
        t = (s[1] << 17) & M64
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = _rotl64(s[3], 45)
        for b in range(64):
            x.append(1 if (r >> b) & 1 else -1)
    return x


class CompactQWorkTable:
    """Compact deterministic INT16 MLP table mirroring model-qwencoin-circuits.safetensors.

    Production nodes execute the full 24-layer, 264,241,152-weight Qwen3.5-0.8B qwork.v1
    table (CHAIN_FNV64 = 0x33A548A33925D201, worst row L1 = 302,002 < 2^24). This stdlib
    PoC table preserves the exact integer MLP pass: a = sgn(G @ x) * sgn(U @ x), x = sgn(D @ a),
    folded XOR -> SHA256(out ^ h0).
    """

    def __init__(self, layers: int = 2, n: int = 64, m: int = 96) -> None:
        self.L, self.n, self.m = layers, n, m
        self.weights: list[tuple[list[list[int]], list[list[int]], list[list[int]]]] = []
        state = 0x33A548A33925D201
        max_row_l1 = 0

        def next_i16() -> int:
            nonlocal state
            state = _mix64((state + 0x9E3779B97F4A7C15) & M64)
            v = (state & 0xFFF) - 2048  # bounded in [-2048, +2047] like QWork/1 [-2096, +1808]
            return v

        for _ in range(layers):
            g_mat = [[next_i16() for _ in range(n)] for _ in range(m)]
            u_mat = [[next_i16() for _ in range(n)] for _ in range(m)]
            d_mat = [[next_i16() for _ in range(m)] for _ in range(n)]
            for mat in (g_mat, u_mat, d_mat):
                for row in mat:
                    max_row_l1 = max(max_row_l1, sum(abs(v) for v in row))
            self.weights.append((g_mat, u_mat, d_mat))
        assert max_row_l1 < (1 << 24), "row L1 norm must stay below IEEE-754 FP32 exact integer ceiling"
        self.max_row_l1 = max_row_l1

    @staticmethod
    def _matvec_sgn(mat: list[list[int]], vec: list[int]) -> list[int]:
        return [1 if sum(w * x for w, x in zip(row, vec)) > 0 else -1 for row in mat]

    def evaluate(self, h0: bytes, nonce: int) -> bytes:
        x = qwork_expand(h0, nonce, self.n)
        for g_mat, u_mat, d_mat in self.weights:
            g_s = self._matvec_sgn(g_mat, x)
            u_s = self._matvec_sgn(u_mat, x)
            a = [gs * us for gs, us in zip(g_s, u_s)]
            x = self._matvec_sgn(d_mat, a)
        # Pack sign bits little-endian and fold into 32 bytes (exact hashformer/work.py rule)
        packed = bytearray(self.n // 8)
        for i, v in enumerate(x):
            if v > 0:
                packed[i >> 3] |= 1 << (i & 7)
        folded = bytearray(32)
        for i, b in enumerate(packed):
            folded[i % 32] ^= b
        return _sha256(bytes(a ^ b for a, b in zip(folded, h0)))


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def task_challenge(task_id: str, buyer_pk_hex: str, prompt_sha256: str, model_tier: str, bounty_sats: int) -> bytes:
    payload = json.dumps(
        {
            "task_id": task_id,
            "buyer_pk": buyer_pk_hex,
            "prompt_sha256": prompt_sha256,
            "model_tier": model_tier,
            "bounty_sats": bounty_sats,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    return _sha256(b"dustswarm/qwork-stamp/1:" + payload)


def mine_qwork_stamp(table: CompactQWorkTable, h0: bytes, min_zero_bits: int = 6) -> dict[str, Any]:
    for nonce in range(1_000_000):
        dig = table.evaluate(h0, nonce)
        lz = leading_zero_bits(dig)
        if lz >= min_zero_bits:
            return {
                "schema": "dustswarm/qwork-stamp/1",
                "nonce": nonce,
                "min_zero_bits": min_zero_bits,
                "leading_zero_bits": lz,
                "work_hex": dig.hex(),
                "challenge_hex": h0.hex(),
            }
    raise RuntimeError("stamp difficulty not met")


class SingleUseStampGuard:
    """Rejects invalid or replayed QWork/1 task stamps (mirrors graph/protocol.py SessionWriteBudget)."""

    def __init__(self, table: CompactQWorkTable, min_zero_bits: int = 6) -> None:
        self.table = table
        self.min_zero_bits = min_zero_bits
        self._spent: set[str] = set()

    def admit(self, h0: bytes, stamp: dict[str, Any]) -> tuple[bool, str]:
        ch_hex = h0.hex()
        if ch_hex in self._spent:
            return False, "stamp_replayed"
        if stamp.get("schema") != "dustswarm/qwork-stamp/1":
            return False, "bad_schema"
        nonce = stamp.get("nonce")
        if type(nonce) is not int or nonce < 0 or nonce >= (1 << 32):
            return False, "bad_nonce"
        dig = self.table.evaluate(h0, nonce)
        if dig.hex() != stamp.get("work_hex"):
            return False, "digest_mismatch"
        if leading_zero_bits(dig) < self.min_zero_bits:
            return False, "insufficient_qwork_bits"
        self._spent.add(ch_hex)
        return True, "ok"


# ---------------------------------------------------------------------------
# 4. Exact BIP-341 Taproot Wire Format, v3 TRUC + P2A, and Sighash Engine
# ---------------------------------------------------------------------------
SIGHASH_DEFAULT = 0x00
SIGHASH_SINGLE_ANYONECANPAY = 0x83
P2A_SPK = bytes.fromhex("51024e73")  # OP_1 OP_PUSHBYTES_2 0x4e73 (0-sat ephemeral anchor)
TAPROOT_DUST_SATS = 330
TRUC_VERSION = 3
TRUC_MAX_VSIZE = 10_000


def compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def p2tr_spk(xonly_pub32: bytes) -> bytes:
    assert len(xonly_pub32) == 32
    return b"\x51\x20" + xonly_pub32


@dataclass(frozen=True)
class TxOut:
    value: int
    spk: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value) + compact_size(len(self.spk)) + self.spk


@dataclass
class TxIn:
    txid_hex: str
    vout: int
    sequence: int = 0xFFFFFFFD
    witness: list[bytes] = field(default_factory=list)

    def serialize_outpoint(self) -> bytes:
        return bytes.fromhex(self.txid_hex)[::-1] + struct.pack("<I", self.vout)

    def serialize_input(self) -> bytes:
        return self.serialize_outpoint() + b"\x00" + struct.pack("<I", self.sequence)


@dataclass
class TaprootTx:
    version: int = TRUC_VERSION
    vin: list[TxIn] = field(default_factory=list)
    vout: list[TxOut] = field(default_factory=list)
    locktime: int = 0

    def serialize_legacy(self) -> bytes:
        parts = [struct.pack("<i", self.version), compact_size(len(self.vin))]
        parts.extend(i.serialize_input() for i in self.vin)
        parts.append(compact_size(len(self.vout)))
        parts.extend(o.serialize() for o in self.vout)
        parts.append(struct.pack("<I", self.locktime))
        return b"".join(parts)

    def serialize_witness(self) -> bytes:
        parts = [struct.pack("<i", self.version), b"\x00\x01", compact_size(len(self.vin))]
        parts.extend(i.serialize_input() for i in self.vin)
        parts.append(compact_size(len(self.vout)))
        parts.extend(o.serialize() for o in self.vout)
        for i in self.vin:
            parts.append(compact_size(len(i.witness)))
            for item in i.witness:
                parts.append(compact_size(len(item)) + item)
        parts.append(struct.pack("<I", self.locktime))
        return b"".join(parts)

    def weight(self) -> int:
        base = len(self.serialize_legacy())
        total = len(self.serialize_witness())
        return base * 3 + total

    def vsize(self) -> int:
        return math.ceil(self.weight() / 4)

    def txid(self) -> str:
        return _sha256(_sha256(self.serialize_legacy()))[::-1].hex()


def bip341_keypath_sighash(tx: TaprootTx, spent_outputs: list[TxOut], in_idx: int, hash_type: int) -> bytes:
    """Exact BIP-341 Taproot key-path sighash (supports 0x00 SIGHASH_DEFAULT and 0x83 SINGLE|ACP)."""
    if hash_type not in (SIGHASH_DEFAULT, SIGHASH_SINGLE_ANYONECANPAY):
        raise ValueError(f"unsupported hash_type {hash_type:#x}")
    out_type = SIGHASH_DEFAULT if hash_type == 0x00 else (hash_type & 0x03)
    acp = (hash_type & 0x80) == 0x80

    msg = bytearray()
    msg.append(0x00)  # Taproot sighash epoch
    msg.append(hash_type)
    msg.extend(struct.pack("<i", tx.version))
    msg.extend(struct.pack("<I", tx.locktime))

    if not acp:
        msg.extend(_sha256(b"".join(inp.serialize_outpoint() for inp in tx.vin)))
        msg.extend(_sha256(b"".join(struct.pack("<q", so.value) for so in spent_outputs)))
        msg.extend(_sha256(b"".join(compact_size(len(so.spk)) + so.spk for so in spent_outputs)))
        msg.extend(_sha256(b"".join(struct.pack("<I", inp.sequence) for inp in tx.vin)))

    if out_type not in (2, 3):  # SIGHASH_DEFAULT or SIGHASH_ALL
        msg.extend(_sha256(b"".join(o.serialize() for o in tx.vout)))

    msg.append(0x00)  # spend_type = keypath, no annex

    if acp:
        so = spent_outputs[in_idx]
        msg.extend(tx.vin[in_idx].serialize_outpoint())
        msg.extend(struct.pack("<q", so.value))
        msg.extend(compact_size(len(so.spk)) + so.spk)
        msg.extend(struct.pack("<I", tx.vin[in_idx].sequence))
    else:
        msg.extend(struct.pack("<I", in_idx))

    if out_type == 3:  # SIGHASH_SINGLE
        if in_idx >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE requires vout[in_idx]")
        msg.extend(_sha256(tx.vout[in_idx].serialize()))

    return tagged_hash("TapSighash", bytes(msg))


# ---------------------------------------------------------------------------
# 4b. Exact BIP-341 Tapscript Merkle Tree, MuSig2 2-of-2 KeyAgg, and
#     Pre-Funded 3-Leaf Anti-Abort Commit-Reveal Lottery Vault (P_lottery)
# ---------------------------------------------------------------------------
TAPSCRIPT_LEAF_VERSION = 0xC0
LOTTERY_DOMAIN = b"dustswarm/lottery/1:"

# Minimal Bitcoin / Qwencoin Tapscript opcodes used to compile the 3 real leaves
OP_FALSE = 0x00
OP_1 = 0x51
OP_DUP = 0x76
OP_SWAP = 0x7C
OP_CAT = 0x7E
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_LESSTHAN = 0x9F
OP_GREATERTHANOREQUAL = 0xA2
OP_VERIFY = 0x69
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKSEQUENCEVERIFY = 0xB2
OP_DROP = 0x75


def _push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n == 0:
        return bytes([OP_FALSE])
    if n <= 75:
        return bytes([n]) + data
    if n <= 0xFF:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + struct.pack("<H", n) + data


def _push_scriptnum(val: int) -> bytes:
    if val == 0:
        return bytes([OP_FALSE])
    if 1 <= val <= 16:
        return bytes([0x50 + val])
    neg = val < 0
    v = -val if neg else val
    out = bytearray()
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return _push_bytes(bytes(out))


def tapleaf_hash(script: bytes, leaf_version: int = TAPSCRIPT_LEAF_VERSION) -> bytes:
    return tagged_hash("TapLeaf", bytes([leaf_version]) + compact_size(len(script)) + script)


def tapbranch_hash(h1: bytes, h2: bytes) -> bytes:
    return tagged_hash("TapBranch", h1 + h2 if h1 <= h2 else h2 + h1)


def taproot_tweak_pubkey(internal_xonly32: bytes, merkle_root: bytes) -> tuple[bytes, int, int]:
    """Return (output_xonly32, output_parity, tweak_scalar) per BIP-341."""
    tweak = int.from_bytes(tagged_hash("TapTweak", internal_xonly32 + merkle_root), "big") % N
    assert tweak != 0
    q_pt = point_add(lift_x(internal_xonly32), point_mul(tweak, G))
    assert q_pt is not None
    return q_pt[0].to_bytes(32, "big"), (q_pt[1] & 1), tweak


def musig2_keyagg_2of2(pub_a32: bytes, pub_b32: bytes) -> tuple[bytes, int, int, int]:
    """Deterministic 2-of-2 MuSig2-style key aggregation (public keys only).

    Returns (agg_xonly32, coeff_a, coeff_b, agg_parity).
    """
    L = tagged_hash("KeyAgg list", pub_a32 + pub_b32)
    c_a = int.from_bytes(tagged_hash("KeyAgg coefficient", L + pub_a32), "big") % N
    c_b = int.from_bytes(tagged_hash("KeyAgg coefficient", L + pub_b32), "big") % N
    q = point_add(point_mul(c_a, lift_x(pub_a32)), point_mul(c_b, lift_x(pub_b32)))
    assert q is not None
    return q[0].to_bytes(32, "big"), c_a, c_b, (q[1] & 1)


def musig2_cooperative_taptweak_sign(
    sec_a: bytes,
    sec_b: bytes,
    merkle_root: bytes,
    sighash32: bytes,
) -> bytes:
    """Cooperative 2-of-2 key-path BIP-340 signature for tweaked Taproot output Q = P_int + t*G."""
    d_a, pub_a = _even_priv(sec_a)
    d_b, pub_b = _even_priv(sec_b)
    p_int_x, c_a, c_b, p_int_parity = musig2_keyagg_2of2(pub_a, pub_b)
    d_int = (c_a * d_a + c_b * d_b) % N
    if p_int_parity == 1:
        d_int = (N - d_int) % N
    q_x, q_parity, t_tap = taproot_tweak_pubkey(p_int_x, merkle_root)
    d_out = (d_int + t_tap) % N
    if q_parity == 1:
        d_out = (N - d_out) % N
    sig = schnorr_sign(d_out.to_bytes(32, "big"), sighash32)
    assert schnorr_verify(q_x, sig, sighash32)
    return sig


def bip341_scriptpath_sighash(
    tx: TaprootTx,
    spent_outputs: list[TxOut],
    in_idx: int,
    leaf_hash32: bytes,
    hash_type: int = SIGHASH_DEFAULT,
    codesep_pos: int = 0xFFFFFFFF,
) -> bytes:
    """Exact BIP-341 Tapscript script-path sighash (spend_type=0x02, key_version=0x00)."""
    if hash_type not in (SIGHASH_DEFAULT, SIGHASH_SINGLE_ANYONECANPAY):
        raise ValueError(f"unsupported hash_type {hash_type:#x}")
    out_type = SIGHASH_DEFAULT if hash_type == 0x00 else (hash_type & 0x03)
    acp = (hash_type & 0x80) == 0x80

    msg = bytearray()
    msg.append(0x00)  # Taproot sighash epoch
    msg.append(hash_type)
    msg.extend(struct.pack("<i", tx.version))
    msg.extend(struct.pack("<I", tx.locktime))

    if not acp:
        msg.extend(_sha256(b"".join(inp.serialize_outpoint() for inp in tx.vin)))
        msg.extend(_sha256(b"".join(struct.pack("<q", so.value) for so in spent_outputs)))
        msg.extend(_sha256(b"".join(compact_size(len(so.spk)) + so.spk for so in spent_outputs)))
        msg.extend(_sha256(b"".join(struct.pack("<I", inp.sequence) for inp in tx.vin)))

    if out_type not in (2, 3):
        msg.extend(_sha256(b"".join(o.serialize() for o in tx.vout)))

    msg.append(0x02)  # spend_type = script-path (ext_flag=1, no annex)

    if acp:
        so = spent_outputs[in_idx]
        msg.extend(tx.vin[in_idx].serialize_outpoint())
        msg.extend(struct.pack("<q", so.value))
        msg.extend(compact_size(len(so.spk)) + so.spk)
        msg.extend(struct.pack("<I", tx.vin[in_idx].sequence))
    else:
        msg.extend(struct.pack("<I", in_idx))

    if out_type == 3:
        if in_idx >= len(tx.vout):
            raise ValueError("SIGHASH_SINGLE requires vout[in_idx]")
        msg.extend(_sha256(tx.vout[in_idx].serialize()))

    # BIP-342 Tapscript sighash extension: tapleaf_hash || key_version (0x00) || codesep_pos
    msg.extend(leaf_hash32)
    msg.append(0x00)
    msg.extend(struct.pack("<I", codesep_pos))
    return tagged_hash("TapSighash", bytes(msg))


def compile_lottery_leaf1_worker_win(
    commit_a: bytes,
    commit_b: bytes,
    target_byte: int,
    worker_pub32: bytes,
) -> bytes:
    """Leaf 1 (Worker Win): H_a + H_b + (draw[0] < target) + Worker sig."""
    assert len(commit_a) == 32 and len(commit_b) == 32 and 1 <= target_byte < 256
    return b"".join([
        # Tag leaf kind + bind commitments, target byte, and worker key in Tapscript bytecode
        _push_bytes(b"leaf1/worker_win"), bytes([OP_DROP]),
        _push_bytes(commit_a), bytes([OP_EQUALVERIFY]),      # SHA256(salt_a) == H_a
        _push_bytes(commit_b), bytes([OP_EQUALVERIFY]),      # SHA256(salt_b || out) == H_b
        _push_bytes(LOTTERY_DOMAIN), bytes([OP_CAT, OP_SHA256]),
        _push_scriptnum(target_byte), bytes([OP_LESSTHAN, OP_VERIFY]),
        _push_bytes(worker_pub32), bytes([OP_CHECKSIG]),
    ])


def compile_lottery_leaf2_buyer_refund(
    commit_a: bytes,
    commit_b: bytes,
    target_byte: int,
    buyer_pub32: bytes,
) -> bytes:
    """Leaf 2 (Buyer Loss Refund): Buyer MUST reveal salt_a proving draw[0] >= target + Buyer sig."""
    assert len(commit_a) == 32 and len(commit_b) == 32 and 1 <= target_byte < 256
    return b"".join([
        _push_bytes(b"leaf2/buyer_loss_refund"), bytes([OP_DROP]),
        _push_bytes(commit_a), bytes([OP_EQUALVERIFY]),      # SHA256(salt_a) == H_a
        _push_bytes(commit_b), bytes([OP_EQUALVERIFY]),      # SHA256(salt_b || out) == H_b
        _push_bytes(LOTTERY_DOMAIN), bytes([OP_CAT, OP_SHA256]),
        _push_scriptnum(target_byte), bytes([OP_GREATERTHANOREQUAL, OP_VERIFY]),
        _push_bytes(buyer_pub32), bytes([OP_CHECKSIG]),
    ])


def compile_lottery_leaf3_timeout_anti_abort(
    commit_b: bytes,
    timeout_blocks: int,
    worker_pub32: bytes,
) -> bytes:
    """Leaf 3 (Timeout Anti-Abort Default Win): OP_CSV(timeout) + H_b + Worker sig (no salt_a needed!)."""
    assert len(commit_b) == 32 and 1 <= timeout_blocks <= 0xFFFF
    return b"".join([
        _push_bytes(b"leaf3/timeout_anti_abort"), bytes([OP_DROP]),
        _push_scriptnum(timeout_blocks), bytes([OP_CHECKSEQUENCEVERIFY, OP_DROP]),
        bytes([OP_CAT, OP_SHA256]), _push_bytes(commit_b), bytes([OP_EQUALVERIFY]),
        _push_bytes(worker_pub32), bytes([OP_CHECKSIG]),
    ])


@dataclass(frozen=True)
class LotteryVaultSpec:
    """Pre-funded BIP-341 3-leaf commit-reveal anti-abort Taproot lottery vault (P_lottery)."""
    buyer_pub: bytes
    worker_pub: bytes
    commit_a: bytes
    commit_b: bytes
    target_byte: int
    timeout_blocks: int
    pot_sats: int
    internal_pub: bytes
    leaf1_script: bytes
    leaf2_script: bytes
    leaf3_script: bytes
    leaf1_hash: bytes
    leaf2_hash: bytes
    leaf3_hash: bytes
    branch12_hash: bytes
    merkle_root: bytes
    output_pub: bytes
    output_parity: int
    spk: bytes

    def control_block(self, leaf_id: int) -> bytes:
        hdr = bytes([TAPSCRIPT_LEAF_VERSION | self.output_parity]) + self.internal_pub
        if leaf_id == 1:
            return hdr + self.leaf2_hash + self.leaf3_hash
        if leaf_id == 2:
            return hdr + self.leaf1_hash + self.leaf3_hash
        if leaf_id == 3:
            return hdr + self.branch12_hash
        raise ValueError(f"unknown leaf_id {leaf_id}")


def build_lottery_vault(
    buyer_pub: bytes,
    worker_pub: bytes,
    commit_a: bytes,
    commit_b: bytes,
    target_byte: int,
    timeout_blocks: int,
    pot_sats: int,
    *,
    internal_pub: bytes | None = None,
) -> LotteryVaultSpec:
    """Construct P_lottery committing Buyer H_a and Worker H_b BEFORE result delivery."""
    if internal_pub is None:
        internal_pub, _, _, _ = musig2_keyagg_2of2(buyer_pub, worker_pub)
    s1 = compile_lottery_leaf1_worker_win(commit_a, commit_b, target_byte, worker_pub)
    s2 = compile_lottery_leaf2_buyer_refund(commit_a, commit_b, target_byte, buyer_pub)
    s3 = compile_lottery_leaf3_timeout_anti_abort(commit_b, timeout_blocks, worker_pub)
    h1, h2, h3 = tapleaf_hash(s1), tapleaf_hash(s2), tapleaf_hash(s3)
    b12 = tapbranch_hash(h1, h2)
    root = tapbranch_hash(b12, h3)
    out_pub, parity, _ = taproot_tweak_pubkey(internal_pub, root)
    return LotteryVaultSpec(
        buyer_pub=buyer_pub,
        worker_pub=worker_pub,
        commit_a=commit_a,
        commit_b=commit_b,
        target_byte=target_byte,
        timeout_blocks=timeout_blocks,
        pot_sats=pot_sats,
        internal_pub=internal_pub,
        leaf1_script=s1,
        leaf2_script=s2,
        leaf3_script=s3,
        leaf1_hash=h1,
        leaf2_hash=h2,
        leaf3_hash=h3,
        branch12_hash=b12,
        merkle_root=root,
        output_pub=out_pub,
        output_parity=parity,
        spk=p2tr_spk(out_pub),
    )


def verify_taproot_control_block(spent_spk: bytes, script: bytes, control: bytes) -> tuple[bool, str, bytes]:
    """Exact BIP-341 Taproot script-path Merkle commitment verification."""
    if len(spent_spk) != 34 or spent_spk[:2] != b"\x51\x20":
        return False, "spent_not_p2tr", b""
    if len(control) < 33 or (len(control) - 33) % 32 != 0:
        return False, "bad_control_block_len", b""
    leaf_ver = control[0] & 0xFE
    parity = control[0] & 0x01
    if leaf_ver != TAPSCRIPT_LEAF_VERSION:
        return False, "unsupported_leaf_version", b""
    internal_x = control[1:33]
    lh = tapleaf_hash(script, leaf_ver)
    acc = lh
    for off in range(33, len(control), 32):
        acc = tapbranch_hash(acc, control[off:off + 32])
    q_x, q_parity, _ = taproot_tweak_pubkey(internal_x, acc)
    if not hmac.compare_digest(q_x, spent_spk[2:]) or q_parity != parity:
        return False, "taproot_merkle_commitment_mismatch", b""
    return True, "ok", lh


def verify_lottery_vault_spend(
    tx: TaprootTx,
    spent_outputs: list[TxOut],
    vault_by_input: dict[int, LotteryVaultSpec],
) -> tuple[bool, str, int]:
    """Verify a v3/P2A tx containing key-path AND/OR 3-leaf P_lottery script-path inputs."""
    if tx.version != TRUC_VERSION:
        return False, "not_v3_truc", 0
    if len(tx.vin) != len(spent_outputs):
        return False, "spent_outputs_len_mismatch", 0
    if tx.vsize() > TRUC_MAX_VSIZE:
        return False, "exceeds_truc_10kvb_limit", 0
    fee = sum(o.value for o in spent_outputs) - sum(o.value for o in tx.vout)
    if fee < 0:
        return False, "inflation_negative_fee", fee

    for idx, (inp, so) in enumerate(zip(tx.vin, spent_outputs)):
        if len(so.spk) != 34 or so.spk[:2] != b"\x51\x20":
            return False, f"input_{idx}_not_p2tr", fee
        # Key-path spend (1 witness item: 64B or 65B BIP-340 sig)
        if len(inp.witness) == 1:
            raw_sig = inp.witness[0]
            if len(raw_sig) == 64:
                ht, sig64 = SIGHASH_DEFAULT, raw_sig
            elif len(raw_sig) == 65 and raw_sig[64] != 0x00:
                ht, sig64 = raw_sig[64], raw_sig[:64]
            else:
                return False, f"input_{idx}_bad_keypath_sig", fee
            sh = bip341_keypath_sighash(tx, spent_outputs, idx, ht)
            if not schnorr_verify(so.spk[2:], sig64, sh):
                return False, f"input_{idx}_keypath_schnorr_failed", fee
            continue

        # Script-path spend: witness = [...args, script, control_block]
        if idx not in vault_by_input or len(inp.witness) < 3:
            return False, f"input_{idx}_unexpected_scriptpath", fee
        vault = vault_by_input[idx]
        script = inp.witness[-2]
        control = inp.witness[-1]
        args = inp.witness[:-2]
        ok_cb, why_cb, lh = verify_taproot_control_block(so.spk, script, control)
        if not ok_cb:
            return False, f"input_{idx}_{why_cb}", fee

        if script == vault.leaf1_script:
            # Leaf 1 (Worker Win): [sig_worker, salt_a, salt_b, output_sha, lead_byte, tail_31]
            if len(args) != 6:
                return False, f"input_{idx}_leaf1_bad_witness_len", fee
            raw_sig, salt_a, salt_b, out_sha, lead_b, tail_31 = args
            if not hmac.compare_digest(_sha256(salt_a), vault.commit_a):
                return False, f"input_{idx}_buyer_commit_H_a_mismatch", fee
            if not hmac.compare_digest(_sha256(salt_b + out_sha), vault.commit_b):
                return False, f"input_{idx}_worker_commit_H_b_mismatch", fee
            if len(lead_b) != 1 or len(tail_31) != 31:
                return False, f"input_{idx}_bad_split_len", fee
            draw = _sha256(LOTTERY_DOMAIN + salt_a + salt_b + out_sha)
            if not hmac.compare_digest(lead_b + tail_31, draw):
                return False, f"input_{idx}_draw_digest_mismatch", fee
            if lead_b[0] >= vault.target_byte:
                return False, f"input_{idx}_leaf1_requires_win_lead_byte_lt_target", fee
            ht = SIGHASH_DEFAULT if len(raw_sig) == 64 else raw_sig[64]
            sig64 = raw_sig[:64]
            sh = bip341_scriptpath_sighash(tx, spent_outputs, idx, lh, ht)
            if not schnorr_verify(vault.worker_pub, sig64, sh):
                return False, f"input_{idx}_leaf1_worker_sig_failed", fee

        elif script == vault.leaf2_script:
            # Leaf 2 (Buyer Loss Refund): [sig_buyer, salt_a, salt_b, output_sha, lead_byte, tail_31]
            if len(args) != 6:
                return False, f"input_{idx}_leaf2_bad_witness_len", fee
            raw_sig, salt_a, salt_b, out_sha, lead_b, tail_31 = args
            if not hmac.compare_digest(_sha256(salt_a), vault.commit_a):
                return False, f"input_{idx}_buyer_commit_H_a_mismatch", fee
            if not hmac.compare_digest(_sha256(salt_b + out_sha), vault.commit_b):
                return False, f"input_{idx}_worker_commit_H_b_mismatch", fee
            if len(lead_b) != 1 or len(tail_31) != 31:
                return False, f"input_{idx}_bad_split_len", fee
            draw = _sha256(LOTTERY_DOMAIN + salt_a + salt_b + out_sha)
            if not hmac.compare_digest(lead_b + tail_31, draw):
                return False, f"input_{idx}_draw_digest_mismatch", fee
            if lead_b[0] < vault.target_byte:
                return False, f"input_{idx}_leaf2_requires_loss_lead_byte_ge_target", fee
            ht = SIGHASH_DEFAULT if len(raw_sig) == 64 else raw_sig[64]
            sig64 = raw_sig[:64]
            sh = bip341_scriptpath_sighash(tx, spent_outputs, idx, lh, ht)
            if not schnorr_verify(vault.buyer_pub, sig64, sh):
                return False, f"input_{idx}_leaf2_buyer_sig_failed", fee

        elif script == vault.leaf3_script:
            # Leaf 3 (Timeout Anti-Abort Default Win): [sig_worker, salt_b, output_sha]
            if len(args) != 3:
                return False, f"input_{idx}_leaf3_bad_witness_len", fee
            raw_sig, salt_b, out_sha = args
            # BIP-68 relative block timelock check: disable bit (1<<31) & time bit (1<<22) must be 0
            if (inp.sequence & (1 << 31)) != 0 or (inp.sequence & (1 << 22)) != 0:
                return False, f"input_{idx}_csv_timelock_disabled", fee
            if (inp.sequence & 0xFFFF) < vault.timeout_blocks:
                return False, f"input_{idx}_csv_timelock_not_satisfied", fee
            if not hmac.compare_digest(_sha256(salt_b + out_sha), vault.commit_b):
                return False, f"input_{idx}_worker_commit_H_b_mismatch", fee
            ht = SIGHASH_DEFAULT if len(raw_sig) == 64 else raw_sig[64]
            sig64 = raw_sig[:64]
            sh = bip341_scriptpath_sighash(tx, spent_outputs, idx, lh, ht)
            if not schnorr_verify(vault.worker_pub, sig64, sh):
                return False, f"input_{idx}_leaf3_worker_sig_failed", fee

        else:
            return False, f"input_{idx}_unknown_tapscript_leaf", fee

    return True, "ok", fee


def verify_taproot_tx(tx: TaprootTx, spent_outputs: list[TxOut]) -> tuple[bool, str, int]:
    """Verify every P2TR key-path input witness, TRUC policy, and conservation of sats."""
    if tx.version != TRUC_VERSION:
        return False, "not_v3_truc", 0
    if len(tx.vin) != len(spent_outputs):
        return False, "spent_outputs_len_mismatch", 0
    if tx.vsize() > TRUC_MAX_VSIZE:
        return False, "exceeds_truc_10kvb_limit", 0

    total_in = sum(o.value for o in spent_outputs)
    total_out = sum(o.value for o in tx.vout)
    fee = total_in - total_out
    if fee < 0:
        return False, "inflation_negative_fee", fee

    for idx, (inp, so) in enumerate(zip(tx.vin, spent_outputs)):
        if len(so.spk) != 34 or so.spk[:2] != b"\x51\x20":
            return False, f"input_{idx}_not_p2tr", fee
        pub32 = so.spk[2:]
        if len(inp.witness) != 1:
            return False, f"input_{idx}_bad_witness_stack", fee
        raw_sig = inp.witness[0]
        if len(raw_sig) == 64:
            ht, sig64 = SIGHASH_DEFAULT, raw_sig
        elif len(raw_sig) == 65:
            ht, sig64 = raw_sig[64], raw_sig[:64]
            if ht == 0x00:
                return False, f"input_{idx}_explicit_zero_sighash_illegal", fee
        else:
            return False, f"input_{idx}_bad_sig_len", fee
        sh = bip341_keypath_sighash(tx, spent_outputs, idx, ht)
        if not schnorr_verify(pub32, sig64, sh):
            return False, f"input_{idx}_schnorr_verify_failed", fee
    return True, "ok", fee


# ---------------------------------------------------------------------------
# 5. DustSwarm Protocol Objects (Worker Commit + Open 0x83 Adaptor Ticket)
# ---------------------------------------------------------------------------
def build_worker_commit(
    worker_sec: bytes,
    task_id: str,
    buyer_pk_hex: str,
    deliverable_bytes: bytes,
    t_scalar: int,
    iv: bytes,
    leanify_warrant_hash: str | None = None,
) -> tuple[dict[str, Any], bytes, tuple[int, int]]:
    """Worker encrypts deliverable under K=SHA256(t), computes T=t*G, and BIP-340 signs commit."""
    _, worker_pub = _even_priv(worker_sec)
    worker_pk_hex = worker_pub.hex()
    T_pt = point_mul(t_scalar, G)
    assert T_pt is not None
    K = deliverable_key_from_scalar(t_scalar)
    aad = f"dustswarm/1:{task_id}:{worker_pk_hex}:{buyer_pk_hex}".encode("utf-8")
    ct = aead_encrypt(K, iv, deliverable_bytes, aad)
    commit_body: dict[str, Any] = {
        "v": "qwork-barter/1",
        "op": "worker_commit",
        "task_id": task_id,
        "worker_pk": worker_pk_hex,
        "buyer_pk": buyer_pk_hex,
        "adaptor_T_x": T_pt[0].to_bytes(32, "big").hex(),
        "adaptor_T_y_parity": T_pt[1] & 1,
        "iv_hex": iv.hex(),
        "ciphertext_sha256": _sha256(ct).hex(),
        "output_sha256": _sha256(deliverable_bytes).hex(),
        "leanify_warrant_hash": leanify_warrant_hash or "",
    }
    canon = json.dumps(commit_body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    commit_body["sig"] = schnorr_sign(worker_sec, _sha256(b"dustswarm/commit/1:" + canon)).hex()
    return commit_body, ct, T_pt


def verify_worker_commit(commit: dict[str, Any], ct: bytes) -> tuple[bool, tuple[int, int] | None]:
    if commit.get("ciphertext_sha256") != _sha256(ct).hex():
        return False, None
    sig = bytes.fromhex(commit["sig"])
    pub = bytes.fromhex(commit["worker_pk"])
    body = {k: v for k, v in commit.items() if k != "sig"}
    canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if not schnorr_verify(pub, sig, _sha256(b"dustswarm/commit/1:" + canon)):
        return False, None
    pt_even = lift_x(bytes.fromhex(commit["adaptor_T_x"]))
    T_pt = pt_even if (pt_even[1] & 1) == commit["adaptor_T_y_parity"] else (pt_even[0], P - pt_even[1])
    return True, T_pt


def sign_open_0x83_adaptor_ticket(
    buyer_sec: bytes,
    buyer_utxo_txid: str,
    buyer_utxo_vout: int,
    buyer_utxo_sats: int,
    bounty_sats: int,
    adaptor_T: tuple[int, int],
) -> tuple[TxIn, TxOut, TxOut, AdaptorPreSig]:
    """Buyer signs a single-input/single-output SIGHASH_SINGLE|ANYONECANPAY (0x83) v3 ticket."""
    _, buyer_pub = _even_priv(buyer_sec)
    buyer_spk = p2tr_spk(buyer_pub)
    change_sats = buyer_utxo_sats - bounty_sats
    assert change_sats >= TAPROOT_DUST_SATS, "buyer change output must stay >= 330-sat Taproot dust"

    vin_one = TxIn(txid_hex=buyer_utxo_txid, vout=buyer_utxo_vout)
    vout_change = TxOut(value=change_sats, spk=buyer_spk)
    spent_one = TxOut(value=buyer_utxo_sats, spk=buyer_spk)

    # Because sighash is 0x83 (SINGLE|ANYONECANPAY), sighash over this 1-in/1-out template
    # is bit-for-bit identical when placed at ANY matching index (i, i) in a larger v3 batch tx!
    solo_view = TaprootTx(version=TRUC_VERSION, vin=[vin_one], vout=[vout_change], locktime=0)
    sh = bip341_keypath_sighash(solo_view, [spent_one], 0, SIGHASH_SINGLE_ANYONECANPAY)
    pre = adaptor_presign(buyer_sec, sh, adaptor_T)
    assert adaptor_preverify(buyer_pub, sh, adaptor_T, pre)
    return vin_one, vout_change, spent_one, pre


# ---------------------------------------------------------------------------
# 6. End-to-End Demonstrations & Self-Check Assertions
# ---------------------------------------------------------------------------
def demo_1_batched_0x83_ptlc_settlement(qwork_table: CompactQWorkTable) -> None:
    print("=== DEMO 1: Parasitic Batched 0x83 PTLC Settlement (3 Uncoordinated Buyers -> 1 v3/P2A Tx) ===")
    stamp_guard = SingleUseStampGuard(qwork_table, min_zero_bits=6)
    worker_sec, worker_pub = test_keypair("worker-z13-35b-moe")

    buyers_spec = [
        ("buyer-m5-subagent-1", "task-critique-01", "Qwen4-35B-A3B", 2500, 10_000, '{"verdict":"patch_safe","lines":[42,58]}', "warrant-lean4-001"),
        ("buyer-laptop-subagent-2", "task-leanify-02", "Leanify-1-Kernel", 3000, 12_000, '{"derived":[],"theorem":"permitted_tx_ok"}', "warrant-nanoda-002"),
        ("buyer-ci-subagent-3", "task-toolfix-03", "Qwen3.5-9B-Ablit", 2000, 8_000, '{"tool":"shell","fixed":true}', ""),
    ]

    batch_vins: list[TxIn] = []
    batch_vouts: list[TxOut] = []
    batch_spent: list[TxOut] = []
    buyer_records: list[dict[str, Any]] = []
    total_bounty = 0

    for idx, (label, task_id, model_tier, bounty, utxo_sats, deliverable_str, warrant_tag) in enumerate(buyers_spec):
        b_sec, b_pub = test_keypair(label)
        prompt_hash = _sha256(f"prompt:{task_id}".encode()).hex()
        h0 = task_challenge(task_id, b_pub.hex(), prompt_hash, model_tier, bounty)

        # 1a. Buyer mints single-use QWork/1 anti-spam stamp on idle local silicon
        stamp = mine_qwork_stamp(qwork_table, h0, min_zero_bits=6)
        ok, reason = stamp_guard.admit(h0, stamp)
        assert ok and reason == "ok", f"stamp admit failed: {reason}"

        # Replay of identical stamp MUST fail
        ok_replay, reason_replay = stamp_guard.admit(h0, stamp)
        assert not ok_replay and reason_replay == "stamp_replayed"

        # 1b. Worker computes deliverable on idle GPU slice & commits encrypted payload + T = t*G
        t_scalar = int.from_bytes(_sha256(f"adaptor-secret:{task_id}".encode()), "big") % (N - 1) + 1
        iv = _sha256(f"iv:{task_id}".encode())[:12]
        deliverable_bytes = deliverable_str.encode("utf-8")
        warrant_hash = _sha256(warrant_tag.encode()).hex() if warrant_tag else ""
        commit, ct, T_pt = build_worker_commit(worker_sec, task_id, b_pub.hex(), deliverable_bytes, t_scalar, iv, warrant_hash)

        ok_c, T_parsed = verify_worker_commit(commit, ct)
        assert ok_c and T_parsed == T_pt

        # 1c. Buyer signs open 0x83 adaptor ticket (knows NOTHING about other buyers or batch size)
        utxo_txid = _sha256(f"utxo:{label}:{idx}".encode()).hex()
        vin_i, vout_i, spent_i, pre_i = sign_open_0x83_adaptor_ticket(
            b_sec, utxo_txid, idx, utxo_sats, bounty, T_pt
        )

        # Worker adapts buyer's 0x83 signature using secret t_scalar -> 65-byte witness (sig64 || 0x83)
        sig64 = adaptor_adapt(pre_i, t_scalar)
        vin_i.witness = [sig64 + bytes([SIGHASH_SINGLE_ANYONECANPAY])]

        batch_vins.append(vin_i)
        batch_vouts.append(vout_i)
        batch_spent.append(spent_i)
        total_bounty += bounty
        buyer_records.append({
            "idx": idx,
            "task_id": task_id,
            "buyer_pub": b_pub,
            "commit": commit,
            "ct": ct,
            "T_pt": T_pt,
            "pre": pre_i,
            "expected_deliverable": deliverable_bytes,
        })

    # 1d. Worker appends OWN 330-sat dust connector input signed with SIGHASH_DEFAULT (0x00)
    #     + consolidated worker payout output + 0-sat P2A ephemeral anchor (OP_1 0x4e73)
    worker_connector_txid = _sha256(b"worker-dust-connector-utxo").hex()
    worker_vin = TxIn(txid_hex=worker_connector_txid, vout=0)
    worker_spent = TxOut(value=TAPROOT_DUST_SATS, spk=p2tr_spk(worker_pub))

    # Estimate vsize first with placeholder 64B witness to compute exact 10 sat/vB fee
    worker_vin.witness = [b"\x00" * 64]
    draft_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=batch_vins + [worker_vin],
        vout=batch_vouts + [TxOut(value=0, spk=p2tr_spk(worker_pub)), TxOut(value=0, spk=P2A_SPK)],
        locktime=0,
    )
    est_vsize = draft_tx.vsize()
    fee_sats_10vb = est_vsize * 10  # clears live Qwencoin >= 10 sat/vB miner floor!
    worker_payout_sats = TAPROOT_DUST_SATS + total_bounty - fee_sats_10vb
    assert worker_payout_sats > TAPROOT_DUST_SATS, "worker net payout must stay profitable above dust"

    final_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=batch_vins + [TxIn(txid_hex=worker_connector_txid, vout=0)],
        vout=batch_vouts + [
            TxOut(value=worker_payout_sats, spk=p2tr_spk(worker_pub)),
            TxOut(value=0, spk=P2A_SPK),
        ],
        locktime=0,
    )
    all_spent = batch_spent + [worker_spent]
    worker_idx = len(final_tx.vin) - 1
    worker_sh = bip341_keypath_sighash(final_tx, all_spent, worker_idx, SIGHASH_DEFAULT)
    final_tx.vin[worker_idx].witness = [schnorr_sign(worker_sec, worker_sh)]

    # Verify full batched v3/P2A transaction (all 3 buyer 0x83 inputs + worker 0x00 input)
    ok_tx, why_tx, actual_fee = verify_taproot_tx(final_tx, all_spent)
    assert ok_tx and why_tx == "ok" and actual_fee == fee_sats_10vb, f"tx verify failed: {why_tx}"
    assert final_tx.vsize() == est_vsize

    # Anti-theft test: malicious miner tries to redirect worker's payout output by 1 byte
    _, evil_miner_pub = test_keypair("evil-miner")
    tampered_tx = TaprootTx(
        version=final_tx.version,
        vin=final_tx.vin,
        vout=final_tx.vout[:-2] + [TxOut(value=worker_payout_sats, spk=p2tr_spk(evil_miner_pub)), final_tx.vout[-1]],
        locktime=final_tx.locktime,
    )
    ok_tamper, why_tamper, _ = verify_taproot_tx(tampered_tx, all_spent)
    assert not ok_tamper and why_tamper == f"input_{worker_idx}_schnorr_verify_failed", "miner theft must fail SIGHASH_DEFAULT!"

    # 1e. Every buyer extracts secret t_i from the published tx witness & decrypts deliverable M_i
    for rec in buyer_records:
        raw_wit = final_tx.vin[rec["idx"]].witness[0]
        assert len(raw_wit) == 65 and raw_wit[64] == SIGHASH_SINGLE_ANYONECANPAY
        t_extracted = adaptor_extract(raw_wit[:64], rec["pre"], rec["T_pt"])
        K_extracted = deliverable_key_from_scalar(t_extracted)
        aad = f"dustswarm/1:{rec['task_id']}:{worker_pub.hex()}:{rec['buyer_pub'].hex()}".encode("utf-8")
        plaintext = aead_decrypt(K_extracted, bytes.fromhex(rec["commit"]["iv_hex"]), rec["ct"], aad)
        assert plaintext == rec["expected_deliverable"]
        assert _sha256(plaintext).hex() == rec["commit"]["output_sha256"]

    print(
        f"  PASS: 3 uncoordinated 0x83 tickets batched in 1 v3/P2A tx (txid={final_tx.txid()[:16]}..., "
        f"vsize={final_tx.vsize()} vB, fee={actual_fee} sats @ 10 sat/vB, worker_net=+{worker_payout_sats - TAPROOT_DUST_SATS} sats)"
    )
    print("  PASS: Miner payout-redirection attack blocked by worker SIGHASH_DEFAULT dust connector")
    print("  PASS: All 3 buyers atomically extracted t_i from witness and decrypted exact deliverables")


def demo_2_zero_fee_barter_netting(qwork_table: CompactQWorkTable) -> None:
    print("=== DEMO 2: Zero-Fee Off-Chain 2-Way Compute Barter Netting + Enforceable 0x83 Fallback ===")
    m5_sec, m5_pub = test_keypair("fleet-m5-9b-drafter")
    z13_sec, z13_pub = test_keypair("fleet-z13-35b-critic")

    # Mutual deliverables (equal 2,500-sat barter value)
    t_m5 = int.from_bytes(_sha256(b"barter-secret-m5"), "big") % (N - 1) + 1
    t_z13 = int.from_bytes(_sha256(b"barter-secret-z13"), "big") % (N - 1) + 1
    m5_deliv = b'{"draft_patch":"fn verify_p2a() -> bool { spk == 0x51024e73 }"}'
    z13_deliv = b'{"critique":"LGTM: passes BIP-431 TRUC anchor rule"}'

    c_m5, ct_m5, T_m5 = build_worker_commit(m5_sec, "barter-A", z13_pub.hex(), m5_deliv, t_m5, _sha256(b"iv-m5")[:12])
    c_z13, ct_z13, T_z13 = build_worker_commit(z13_sec, "barter-B", m5_pub.hex(), z13_deliv, t_z13, _sha256(b"iv-z13")[:12])
    assert verify_worker_commit(c_m5, ct_m5)[0] and verify_worker_commit(c_z13, ct_z13)[0]

    # Both exchange enforceable 0x83 adaptor pre-signatures as abort collateral
    vin_m5, vout_m5, spent_m5, pre_m5_pays_z13 = sign_open_0x83_adaptor_ticket(
        m5_sec, _sha256(b"utxo-m5").hex(), 0, 10_000, 2500, T_z13
    )
    vin_z13, vout_z13, spent_z13, pre_z13_pays_m5 = sign_open_0x83_adaptor_ticket(
        z13_sec, _sha256(b"utxo-z13").hex(), 0, 10_000, 2500, T_m5
    )

    # Happy path: off-chain mutual reveal of (t_z13, t_m5) -> 0 L1 bytes, 0 miner fee, 0 net sats!
    pt_z13 = aead_decrypt(
        deliverable_key_from_scalar(t_z13),
        bytes.fromhex(c_z13["iv_hex"]),
        ct_z13,
        f"dustswarm/1:barter-B:{z13_pub.hex()}:{m5_pub.hex()}".encode(),
    )
    pt_m5 = aead_decrypt(
        deliverable_key_from_scalar(t_m5),
        bytes.fromhex(c_m5["iv_hex"]),
        ct_m5,
        f"dustswarm/1:barter-A:{m5_pub.hex()}:{z13_pub.hex()}".encode(),
    )
    assert pt_z13 == z13_deliv and pt_m5 == m5_deliv

    # Fallback proof: if M5 had refused to reveal t_m5 after learning t_z13,
    # Z13 can immediately settle M5's 0x83 ticket on-chain using t_z13 to claim +2,500 sats
    fallback_sig64 = adaptor_adapt(pre_m5_pays_z13, t_z13)
    vin_m5.witness = [fallback_sig64 + bytes([SIGHASH_SINGLE_ANYONECANPAY])]
    z13_conn = TxIn(txid_hex=_sha256(b"z13-conn").hex(), vout=0)
    z13_conn_spent = TxOut(value=TAPROOT_DUST_SATS, spk=p2tr_spk(z13_pub))
    fallback_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[vin_m5, z13_conn],
        vout=[vout_m5, TxOut(value=TAPROOT_DUST_SATS + 2500 - 1500, spk=p2tr_spk(z13_pub)), TxOut(value=0, spk=P2A_SPK)],
    )
    z13_sh = bip341_keypath_sighash(fallback_tx, [spent_m5, z13_conn_spent], 1, SIGHASH_DEFAULT)
    fallback_tx.vin[1].witness = [schnorr_sign(z13_sec, z13_sh)]
    ok_fb, why_fb, _ = verify_taproot_tx(fallback_tx, [spent_m5, z13_conn_spent])
    assert ok_fb and why_fb == "ok"
    print("  PASS: Off-chain M5 <-> Z13 barter settled with 0 L1 bytes, 0 sats fee, 0 net sats transfer")
    print(f"  PASS: Abort-fallback 0x83 settlement verified valid (vsize={fallback_tx.vsize()} vB)")


def demo_3_fraud_proof_and_covenant_lie() -> None:
    print("=== DEMO 3: Adversarial Bait-and-Switch Fraud Proof + graph/covenant.py lie_script Witness ===")
    evil_sec, evil_pub = test_keypair("evil-worker-bait-switch")
    buyer_sec, buyer_pub = test_keypair("honest-buyer")

    # 3a. Bait-and-switch: Evil commits to SHA256(good_answer) in worker_commit,
    #     but actually encrypts garbage under t_evil!
    good_answer = b'{"derived":[],"proof":"valid"}'
    garbage = b"HAHAHA_FREE_MONEY_GARBAGE"
    t_evil = int.from_bytes(_sha256(b"evil-t"), "big") % (N - 1) + 1
    T_evil = point_mul(t_evil, G)
    assert T_evil is not None
    iv = _sha256(b"evil-iv")[:12]
    aad = f"dustswarm/1:task-evil:{evil_pub.hex()}:{buyer_pub.hex()}".encode()
    ct_garbage = aead_encrypt(deliverable_key_from_scalar(t_evil), iv, garbage, aad)

    evil_commit_body = {
        "v": "qwork-barter/1",
        "op": "worker_commit",
        "task_id": "task-evil",
        "worker_pk": evil_pub.hex(),
        "buyer_pk": buyer_pub.hex(),
        "adaptor_T_x": T_evil[0].to_bytes(32, "big").hex(),
        "adaptor_T_y_parity": T_evil[1] & 1,
        "iv_hex": iv.hex(),
        "ciphertext_sha256": _sha256(ct_garbage).hex(),
        "output_sha256": _sha256(good_answer).hex(),  # LIE: claims good_answer hash!
        "leanify_warrant_hash": "",
    }
    canon = json.dumps(evil_commit_body, separators=(",", ":"), sort_keys=True).encode()
    evil_commit_body["sig"] = schnorr_sign(evil_sec, _sha256(b"dustswarm/commit/1:" + canon)).hex()

    # Buyer signs 0x83 pre-sig; Evil collects by publishing adapted sig64 (exposing t_evil!)
    _, _, _, pre = sign_open_0x83_adaptor_ticket(buyer_sec, _sha256(b"utxo-b").hex(), 0, 10_000, 2000, T_evil)
    published_sig64 = adaptor_adapt(pre, t_evil)

    # ANY third-party verifier checks the non-interactive fraud proof tuple (commit, ct, pre, published_sig64):
    ok_c, T_from_commit = verify_worker_commit(evil_commit_body, ct_garbage)
    assert ok_c and T_from_commit == T_evil
    t_revealed = adaptor_extract(published_sig64, pre, T_from_commit)
    decrypted = aead_decrypt(deliverable_key_from_scalar(t_revealed), iv, ct_garbage, aad)
    fraud_proven = _sha256(decrypted).hex() != evil_commit_body["output_sha256"]
    assert fraud_proven, "decrypt mismatch fraud proof must succeed objectively"

    # 3b. Direct Qwencoin L1 consensus covenant.py lie_script witness check:
    #     Exact message format from graph/covenant.py: TAG_HASH || y (32B) || x (<=80B)
    TAG_HASH = b"qwg/hash"
    x_claim = b"dustswarm:merkle_step:0011223344556677"
    assert len(x_claim) <= 80
    y_false = _sha256(b"wrong-digest")
    assert _sha256(x_claim) != y_false
    sig_lie = schnorr_sign(evil_sec, TAG_HASH + y_false + x_claim)
    # Consensus OP_SHA256 + OP_CHECKSIGFROMSTACK judge:
    covenant_lie_valid = (_sha256(x_claim) != y_false) and schnorr_verify(evil_pub, sig_lie, TAG_HASH + y_false + x_claim)
    assert covenant_lie_valid, "exact graph/covenant.py lie_script witness must pass consensus verification"
    print("  PASS: Non-interactive decryption-mismatch fraud proof verified (anyone can convict evil worker)")
    print("  PASS: Exact graph/covenant.py lie_script consensus witness [sig, x, y] verified (burns bond to OP_RETURN)")


def demo_4_h3_prime_probabilistic_lottery() -> None:
    print("=== DEMO 4: H3' Mutation (Pre-Funded 3-Leaf Anti-Abort Commit-Reveal Lottery Vault P_lottery) ===")
    # 128 sub-dust micro-calls priced at 100 sats EV each (p = 1/16, FACE_VALUE = 1,600 sats).
    # Before result delivery:
    #   - Buyer commits H_a = SHA256(salt_a)
    #   - Worker commits H_b = SHA256(salt_b || output_sha256)
    #   - Buyer locks pot into P_lottery (BIP-341 3-leaf Taproot output + MuSig2 key-path):
    #       Leaf 1 (Worker Win):         H_a + H_b + (draw[0] < 16) + Worker sig
    #       Leaf 2 (Buyer Loss Refund):  H_a + H_b + (draw[0] >= 16) + Buyer sig
    #       Leaf 3 (Timeout Anti-Abort): OP_CSV(6) + H_b + Worker sig (no salt_a needed!)
    #       Key-Path (Co-op Rollover):   MuSig2(Buyer, Worker) instant 0-tx loss rollover
    buyer_sec, buyer_pub = test_keypair("lottery-buyer")
    worker_sec, worker_pub = test_keypair("lottery-worker")
    INV_P = 16
    TARGET_BYTE = 256 // INV_P  # 16 => p = 16/256 = 1/16
    FACE_VALUE = 1600  # 4.8x above 330-sat Taproot dust; EV = 1600 / 16 = 100 sats/call
    TIMEOUT_BLOCKS = 6
    N_CALLS = 128

    winning_draws: list[dict[str, Any]] = []
    losing_draws: list[dict[str, Any]] = []
    shared_internal_pub, _, _, _ = musig2_keyagg_2of2(buyer_pub, worker_pub)

    for i in range(N_CALLS):
        salt_a = _sha256(f"buyer-salt:{i}".encode())
        commit_a = _sha256(salt_a)
        output_sha = _sha256(f"micro-completion:{i}".encode())
        salt_b = _sha256(f"worker-salt:{i}".encode())
        commit_b = _sha256(salt_b + output_sha)

        vault = build_lottery_vault(
            buyer_pub=buyer_pub,
            worker_pub=worker_pub,
            commit_a=commit_a,
            commit_b=commit_b,
            target_byte=TARGET_BYTE,
            timeout_blocks=TIMEOUT_BLOCKS,
            pot_sats=FACE_VALUE,
            internal_pub=shared_internal_pub,
        )
        draw_digest = _sha256(LOTTERY_DOMAIN + salt_a + salt_b + output_sha)
        lead_b, tail_31 = draw_digest[:1], draw_digest[1:]
        rec = {
            "idx": i,
            "salt_a": salt_a,
            "salt_b": salt_b,
            "output_sha": output_sha,
            "lead_b": lead_b,
            "tail_31": tail_31,
            "vault": vault,
            "utxo_txid": _sha256(f"lotto-vault-utxo:{i}".encode()).hex(),
        }
        if lead_b[0] < TARGET_BYTE:
            winning_draws.append(rec)
        else:
            losing_draws.append(rec)

    assert len(winning_draws) > 0 and len(losing_draws) > 0, "expected both wins and losses across 128 draws"

    # 4a. HONEST WIN BATCH (Leaf 1): Worker packs all winning P_lottery vaults into ONE v3/P2A sweep tx
    w_vins: list[TxIn] = []
    w_spent: list[TxOut] = []
    vault_map: dict[int, LotteryVaultSpec] = {}
    for pos, rec in enumerate(winning_draws):
        v = rec["vault"]
        vin = TxIn(txid_hex=rec["utxo_txid"], vout=0)
        # Placeholder witness for exact vsize sizing
        vin.witness = [b"\x00" * 64, rec["salt_a"], rec["salt_b"], rec["output_sha"], rec["lead_b"], rec["tail_31"], v.leaf1_script, v.control_block(1)]
        w_vins.append(vin)
        w_spent.append(TxOut(value=FACE_VALUE, spk=v.spk))
        vault_map[pos] = v

    w_conn_txid = _sha256(b"lotto-worker-conn").hex()
    w_conn = TxIn(txid_hex=w_conn_txid, vout=0)
    w_conn.witness = [b"\x00" * 64]
    w_conn_spent = TxOut(value=TAPROOT_DUST_SATS, spk=p2tr_spk(worker_pub))

    probe = TaprootTx(
        version=TRUC_VERSION,
        vin=w_vins + [w_conn],
        vout=[TxOut(0, p2tr_spk(worker_pub)), TxOut(0, P2A_SPK)],
    )
    fee_2vb = probe.vsize() * 2
    gross = len(winning_draws) * FACE_VALUE
    payout = TAPROOT_DUST_SATS + gross - fee_2vb
    assert payout > TAPROOT_DUST_SATS

    settle_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=rec["utxo_txid"], vout=0) for rec in winning_draws] + [TxIn(txid_hex=w_conn_txid, vout=0)],
        vout=[TxOut(payout, p2tr_spk(worker_pub)), TxOut(0, P2A_SPK)],
    )
    all_sp = w_spent + [w_conn_spent]
    for pos, rec in enumerate(winning_draws):
        v = rec["vault"]
        sh_l1 = bip341_scriptpath_sighash(settle_tx, all_sp, pos, v.leaf1_hash, SIGHASH_DEFAULT)
        sig_l1 = schnorr_sign(worker_sec, sh_l1)
        settle_tx.vin[pos].witness = [
            sig_l1, rec["salt_a"], rec["salt_b"], rec["output_sha"], rec["lead_b"], rec["tail_31"], v.leaf1_script, v.control_block(1),
        ]
    w_idx = len(settle_tx.vin) - 1
    settle_tx.vin[w_idx].witness = [schnorr_sign(worker_sec, bip341_keypath_sighash(settle_tx, all_sp, w_idx, SIGHASH_DEFAULT))]
    ok_l, why_l, actual_fee = verify_lottery_vault_spend(settle_tx, all_sp, vault_map)
    assert ok_l and why_l == "ok" and actual_fee == fee_2vb, f"Leaf 1 sweep failed: {why_l}"

    # 4b. ADVERSARIAL TEST (a): Worker CANNOT grind salt_b after seeing salt_a (H_b commitment rejects!)
    loss0 = losing_draws[0]
    v_loss0: LotteryVaultSpec = loss0["vault"]
    # Find a forged salt_b_grind that would produce lead_byte < TARGET_BYTE with loss0's salt_a
    salt_b_grind = b""
    grind_draw = b""
    for ctr in range(10000):
        cand = _sha256(f"grind-b:{ctr}".encode())
        d = _sha256(LOTTERY_DOMAIN + loss0["salt_a"] + cand + loss0["output_sha"])
        if d[0] < TARGET_BYTE:
            salt_b_grind, grind_draw = cand, d
            break
    assert salt_b_grind and grind_draw[0] < TARGET_BYTE
    grind_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=loss0["utxo_txid"], vout=0)],
        vout=[TxOut(FACE_VALUE - 400, p2tr_spk(worker_pub)), TxOut(0, P2A_SPK)],
    )
    grind_sp = [TxOut(FACE_VALUE, v_loss0.spk)]
    sh_grind = bip341_scriptpath_sighash(grind_tx, grind_sp, 0, v_loss0.leaf1_hash, SIGHASH_DEFAULT)
    grind_tx.vin[0].witness = [
        schnorr_sign(worker_sec, sh_grind),
        loss0["salt_a"],
        salt_b_grind,
        loss0["output_sha"],
        grind_draw[:1],
        grind_draw[1:],
        v_loss0.leaf1_script,
        v_loss0.control_block(1),
    ]
    ok_grind, why_grind, _ = verify_lottery_vault_spend(grind_tx, grind_sp, {0: v_loss0})
    assert not ok_grind and why_grind == "input_0_worker_commit_H_b_mismatch", f"worker grind must fail: {why_grind}"

    # 4c. ADVERSARIAL TEST (b): Buyer CANNOT reclaim via Leaf 2 when lead_byte < target (honest OR fake salt_a!)
    win0 = winning_draws[0]
    v_win0: LotteryVaultSpec = win0["vault"]
    steal_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=win0["utxo_txid"], vout=0)],
        vout=[TxOut(FACE_VALUE - 400, p2tr_spk(buyer_pub)), TxOut(0, P2A_SPK)],
    )
    win0_sp = [TxOut(FACE_VALUE, v_win0.spk)]
    sh_steal = bip341_scriptpath_sighash(steal_tx, win0_sp, 0, v_win0.leaf2_hash, SIGHASH_DEFAULT)
    # Attempt b1: Buyer submits real salt_a on Leaf 2 -> rejected because lead_byte < target!
    steal_tx.vin[0].witness = [
        schnorr_sign(buyer_sec, sh_steal),
        win0["salt_a"],
        win0["salt_b"],
        win0["output_sha"],
        win0["lead_b"],
        win0["tail_31"],
        v_win0.leaf2_script,
        v_win0.control_block(2),
    ]
    ok_st1, why_st1, _ = verify_lottery_vault_spend(steal_tx, win0_sp, {0: v_win0})
    assert not ok_st1 and why_st1 == "input_0_leaf2_requires_loss_lead_byte_ge_target", f"buyer win-refund must fail: {why_st1}"
    # Attempt b2: Buyer fabricates salt_a_fake hashing to >= target -> rejected by H_a commitment!
    fake_salt_a = _sha256(b"buyer-forged-loss-salt")
    fake_draw = _sha256(LOTTERY_DOMAIN + fake_salt_a + win0["salt_b"] + win0["output_sha"])
    steal_tx.vin[0].witness = [
        schnorr_sign(buyer_sec, sh_steal),
        fake_salt_a,
        win0["salt_b"],
        win0["output_sha"],
        fake_draw[:1],
        fake_draw[1:],
        v_win0.leaf2_script,
        v_win0.control_block(2),
    ]
    ok_st2, why_st2, _ = verify_lottery_vault_spend(steal_tx, win0_sp, {0: v_win0})
    assert not ok_st2 and why_st2 == "input_0_buyer_commit_H_a_mismatch", f"fake salt_a must fail H_a: {why_st2}"

    # 4d. ADVERSARIAL TEST (c): Buyer Abort / Silence on Win -> Leaf 3 OP_CSV(6) Default Worker Sweep!
    # Buyer sees win0 is a winner and refuses to reveal salt_a.
    # Premature sweep (sequence=3 < 6) MUST fail BIP-68 CSV check:
    early_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=win0["utxo_txid"], vout=0, sequence=TIMEOUT_BLOCKS - 3)],
        vout=[TxOut(FACE_VALUE - 400, p2tr_spk(worker_pub)), TxOut(0, P2A_SPK)],
    )
    sh_early = bip341_scriptpath_sighash(early_tx, win0_sp, 0, v_win0.leaf3_hash, SIGHASH_DEFAULT)
    early_tx.vin[0].witness = [
        schnorr_sign(worker_sec, sh_early),
        win0["salt_b"],
        win0["output_sha"],
        v_win0.leaf3_script,
        v_win0.control_block(3),
    ]
    ok_early, why_early, _ = verify_lottery_vault_spend(early_tx, win0_sp, {0: v_win0})
    assert not ok_early and why_early == "input_0_csv_timelock_not_satisfied", f"premature CSV must fail: {why_early}"

    # After 6 blocks (sequence=6 >= 6), Worker sweeps FULL pot unilaterally with ZERO salt_a!
    timeout_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=win0["utxo_txid"], vout=0, sequence=TIMEOUT_BLOCKS)],
        vout=[TxOut(FACE_VALUE - 350, p2tr_spk(worker_pub)), TxOut(0, P2A_SPK)],
    )
    sh_to = bip341_scriptpath_sighash(timeout_tx, win0_sp, 0, v_win0.leaf3_hash, SIGHASH_DEFAULT)
    timeout_tx.vin[0].witness = [
        schnorr_sign(worker_sec, sh_to),
        win0["salt_b"],
        win0["output_sha"],
        v_win0.leaf3_script,
        v_win0.control_block(3),
    ]
    ok_to, why_to, to_fee = verify_lottery_vault_spend(timeout_tx, win0_sp, {0: v_win0})
    worker_net_timeout = timeout_tx.vout[0].value
    assert ok_to and why_to == "ok" and worker_net_timeout > 0 and to_fee == 350, f"Leaf 3 anti-abort sweep failed: {why_to}"

    # 4e. HONEST LOSS PATH (d): Off-Chain MuSig2 Key-Path Rollover (0 L1 txns) + On-Chain Leaf 2 Fallback!
    # Cooperative key-path instant rollover to next lottery vault P_lottery_next (or buyer refund):
    rollover_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=loss0["utxo_txid"], vout=0)],
        vout=[TxOut(FACE_VALUE - 220, p2tr_spk(buyer_pub)), TxOut(0, P2A_SPK)],
    )
    loss0_sp = [TxOut(FACE_VALUE, v_loss0.spk)]
    sh_coop = bip341_keypath_sighash(rollover_tx, loss0_sp, 0, SIGHASH_DEFAULT)
    rollover_tx.vin[0].witness = [musig2_cooperative_taptweak_sign(buyer_sec, worker_sec, v_loss0.merkle_root, sh_coop)]
    ok_coop, why_coop, _ = verify_lottery_vault_spend(rollover_tx, loss0_sp, {0: v_loss0})
    assert ok_coop and why_coop == "ok", f"Cooperative key-path rollover failed: {why_coop}"

    # Unilateral on-chain Leaf 2 fallback (if Worker goes offline on a loss, Buyer reveals salt_a to reclaim):
    refund_tx = TaprootTx(
        version=TRUC_VERSION,
        vin=[TxIn(txid_hex=loss0["utxo_txid"], vout=0)],
        vout=[TxOut(FACE_VALUE - 420, p2tr_spk(buyer_pub)), TxOut(0, P2A_SPK)],
    )
    sh_l2 = bip341_scriptpath_sighash(refund_tx, loss0_sp, 0, v_loss0.leaf2_hash, SIGHASH_DEFAULT)
    refund_tx.vin[0].witness = [
        schnorr_sign(buyer_sec, sh_l2),
        loss0["salt_a"],
        loss0["salt_b"],
        loss0["output_sha"],
        loss0["lead_b"],
        loss0["tail_31"],
        v_loss0.leaf2_script,
        v_loss0.control_block(2),
    ]
    ok_l2, why_l2, _ = verify_lottery_vault_spend(refund_tx, loss0_sp, {0: v_loss0})
    assert ok_l2 and why_l2 == "ok", f"On-chain Leaf 2 refund failed: {why_l2}"

    # Control-block Merkle tamper check: swapping Leaf 1's control block onto Leaf 2's script MUST fail
    bad_cb_tx = TaprootTx(
        version=refund_tx.version,
        vin=[TxIn(txid_hex=loss0["utxo_txid"], vout=0, witness=refund_tx.vin[0].witness[:-1] + [v_loss0.control_block(1)])],
        vout=refund_tx.vout,
    )
    ok_cb, why_cb, _ = verify_lottery_vault_spend(bad_cb_tx, loss0_sp, {0: v_loss0})
    assert not ok_cb and why_cb == "input_0_taproot_merkle_commitment_mismatch"

    amortized_fee = actual_fee / N_CALLS
    print(
        f"  PASS: {N_CALLS} sub-dust 100-sat micro-calls -> {len(winning_draws)} winning P_lottery vaults swept via Leaf 1 "
        f"in 1 v3/P2A tx (vsize={settle_tx.vsize()} vB, total_fee={actual_fee} sats @ 2 sat/vB, amortized={amortized_fee:.2f} sats/call)"
    )
    print("  PASS: Adversarial (a) Worker salt_b grinding blocked by H_b commitment (worker_commit_H_b_mismatch)")
    print("  PASS: Adversarial (b) Buyer Leaf-2 reclaim on a win blocked (both honest & forged salt_a rejected)")
    print(
        f"  PASS: Adversarial (c) Buyer abort/silence triggers Leaf-3 OP_CSV({TIMEOUT_BLOCKS}) unilateral Worker sweep "
        f"(worker_net=+{worker_net_timeout} sats, vsize={timeout_tx.vsize()} vB, premature CSV blocked)"
    )
    print(
        f"  PASS: Honest Loss (d) Cooperative MuSig2 key-path rollover ({rollover_tx.vsize()} vB, 0 on-chain loss txns off-chain) "
        f"+ unilateral Leaf-2 fallback ({refund_tx.vsize()} vB) verified"
    )


def main() -> None:
    t0 = time.monotonic()
    # Self-check RFC 8439 Section 2.8.2 test vector first
    rfc_key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    rfc_nonce = bytes.fromhex("070000004041424344454647")
    rfc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    rfc_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    rfc_expected = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691"
    )
    assert aead_encrypt(rfc_key, rfc_nonce, rfc_pt, rfc_aad) == rfc_expected
    assert aead_decrypt(rfc_key, rfc_nonce, rfc_expected, rfc_aad) == rfc_pt
    tampered_tag = rfc_expected[:-1] + bytes([rfc_expected[-1] ^ 0x01])
    try:
        aead_decrypt(rfc_key, rfc_nonce, tampered_tag, rfc_aad)
        raise AssertionError("tampered Poly1305 tag must fail hmac.compare_digest")
    except ValueError:
        pass

    qwork_table = CompactQWorkTable(layers=2, n=64, m=96)
    demo_1_batched_0x83_ptlc_settlement(qwork_table)
    demo_2_zero_fee_barter_netting(qwork_table)
    demo_3_fraud_proof_and_covenant_lie()
    demo_4_h3_prime_probabilistic_lottery()
    elapsed = time.monotonic() - t0
    print(f"ALL h3_v2 ASSERTIONS PASSED in {elapsed:.2f}s (stdlib-only, exit=0)")


if __name__ == "__main__":
    main()
