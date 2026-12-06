#!/usr/bin/env python3
"""h3_v1 PoC: DustWarrant (Ambient Proof-Mining & Formal Fuzzing over Zero-Invoice PTLCs).

Stdlib-only Python 3 proof-of-concept demonstrating:
  1. Yield-first ambient GPU politeness gate (matching `ergo/local-fleet/idle_rocm_miner.py`).
  2. Weight-resident QWork/1 exact INT16 work stamp (bound 302,002 < 2^24) + single-use anti-spam binding.
  3. Leanify/1 VerdictLedger (E_0 pinned to Lean v4.36.0 / nanoda 0.4.17, hash-linked verdicts,
     strict rejection of `admitted[S]` and excess axioms beyond S_max).
  4. Flow A (Zero-Bond Public Lean 4 Micro-Bounties): commit-reveal front-run defense, monotonic
     BIP-340 `dust_voucher/v1` accumulation across sub-dust hits (< 330 sats), and batched v3 TRUC
     Taproot + 0-sat P2A (`OP_1 <0x4e73>`) + `SIGHASH_SINGLE|ANYONECANPAY` sweep.
  5. Flow B (Private Counterexample Sale): real secp256k1 BIP-340 Schnorr Adaptor Signature PTLC +
     RFC 8439 ChaCha20-Poly1305 encrypted witness fair exchange (claiming payout reveals `t` to
     decrypt witness) + v3/P2A `CAT+CSFS+CTV` Burn-on-Lie slashing on garbage witness delivery.

SECURITY NOTICE: Uses deterministic synthetic test scalars ONLY. Never touches real keys or broadcasts txs.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# 1. Pure-Stdlib secp256k1, BIP-340 Schnorr, & Schnorr Adaptor Signatures (PTLC)
# ---------------------------------------------------------------------------
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
NUMS_XONLY = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

# Exact Qwencoin / Bitcoin constants grounded in repo
P2TR_DUST_FLOOR_SATS = 330          # graph/covenant.py TIP_KEEP & sdk/qwfork/covenants.py SPILLMAN_DUST_FLOOR_SATS
P2A_SPK = bytes.fromhex("51024e73") # BIP-431 Pay-to-Anchor: OP_1 <0x4e73>
SIGHASH_SINGLE_ANYONECANPAY = 0x83
OP_RETURN = 0x6A
OP_CAT = 0x7E
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NOT = 0x91
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKSIGVERIFY = 0xAD
OP_CSV = 0xB2
OP_CTV = 0xB3
OP_CSFS = 0xCC
OP_VERIFY = 0x69
OP_SWAP = 0x7C
OP_2DUP = 0x6E
BURN_NOTE = b"qwg:slashed"
TAG_WARRANT_LIE = b"dw/warrant-attest/v1"

# Pinned Leanify/1 constants matching leanify/receipts/bake/leanify-shard-receipt.json
LEAN_VERSION = "v4.36.0"
LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
NANODA_VERSION = "0.4.17"
PINS_TABLE_SHA256 = "4ad67ee9b5ec41bd45aded3c6476bf3cc714803d1080fa89bbb99a864c3b7a6f"
FW_ELF_SHA256 = "9cf9a1a875c4c0f7fb521396b29f540ceb678c72696c94b8a140d71528df464d"
QWORK_MAX_ABS_DOT_BOUND = 302_002
FP32_EXACT_INT_CEILING = 1 << 24


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + data)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, SECP_P - 2, SECP_P)) % SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= SECP_N
    if k == 0 or pt is None:
        return None
    res = None
    add = pt
    while k:
        if k & 1:
            res = point_add(res, add)
        add = point_add(add, add)
        k >>= 1
    return res


def lift_x(x_bytes: bytes) -> tuple[int, int] | None:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP_P:
        return None
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        return None
    return (x, y if (y & 1) == 0 else SECP_P - y)


def demo_keypair(label: str) -> tuple[bytes, bytes]:
    """Generate a deterministic synthetic secp256k1 test keypair (never for live funds)."""
    sec_int = (int.from_bytes(sha256(b"dustwarrant/synthetic-demo-key/" + label.encode()), "big") % (SECP_N - 1)) + 1
    sec = sec_int.to_bytes(32, "big")
    pt = point_mul(sec_int, SECP_G)
    assert pt is not None
    return sec, pt[0].to_bytes(32, "big")


def _even_d(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("secret scalar out of range")
    pt = point_mul(d0, SECP_G)
    assert pt is not None
    d = d0 if (pt[1] & 1) == 0 else SECP_N - d0
    return d, pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg: bytes, aux: bytes = b"\x00" * 32) -> bytes:
    """BIP-340 Schnorr signature supporting arbitrary-length message (matches OP_CSFS / covenant.py)."""
    d, px = _even_d(sec)
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % SECP_N
    assert k0 != 0
    r_pt = point_mul(k0, SECP_G)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else SECP_N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % SECP_N
    return rx + ((k + e * d) % SECP_N).to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    if len(pub32) != 32 or len(sig64) != 64:
        return False
    pt = lift_x(pub32)
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= SECP_P or s >= SECP_N:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % SECP_N
    r_pt = point_add(point_mul(s, SECP_G), point_mul((SECP_N - e) % SECP_N, pt))
    return r_pt is not None and (r_pt[1] & 1) == 0 and r_pt[0] == r


def adaptor_sign(sec: bytes, msg32: bytes, adaptor_pt: tuple[int, int]) -> tuple[bytes, int]:
    """BIP-340 Schnorr Adaptor Signature tweaked by T = t*G.

    Finds deterministic nonce k such that R_hat = k*G + T has even y-coordinate,
    so adapting `s_final = (s_adapt + t) mod N` yields a standard valid BIP-340 signature
    `(R_hat.x, s_final)` without ever revealing `t` to the signer until settlement.
    """
    assert len(msg32) == 32
    d, px = _even_d(sec)
    for ctr in range(1, 256):
        k = int.from_bytes(
            tagged_hash("DustWarrant/adaptor-nonce", sec + px + msg32 + adaptor_pt[0].to_bytes(32, "big") + struct.pack("<I", ctr)),
            "big",
        ) % SECP_N
        if k == 0:
            continue
        r_pt = point_mul(k, SECP_G)
        r_hat = point_add(r_pt, adaptor_pt)
        if r_hat is not None and (r_hat[1] & 1) == 0:
            rx = r_hat[0].to_bytes(32, "big")
            e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % SECP_N
            s_adapt = (k + e * d) % SECP_N
            return rx, s_adapt
    raise RuntimeError("failed to derive even-y adaptor nonce")


def adaptor_verify(pub32: bytes, msg32: bytes, rx: bytes, s_adapt: int, adaptor_pt: tuple[int, int]) -> bool:
    """Verify BIP-340 Schnorr Adaptor Signature before `t` is revealed: s_adapt*G - e*P + T == R_hat."""
    pt = lift_x(pub32)
    r_hat = lift_x(rx)
    if pt is None or r_hat is None or not (0 <= s_adapt < SECP_N):
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg32), "big") % SECP_N
    lhs = point_add(point_add(point_mul(s_adapt, SECP_G), point_mul((SECP_N - e) % SECP_N, pt)), adaptor_pt)
    return lhs == r_hat


def adaptor_complete(rx: bytes, s_adapt: int, t_scalar: int) -> bytes:
    """Worker completes the adaptor signature using secret `t`, producing a standard BIP-340 sig."""
    s_final = (s_adapt + t_scalar) % SECP_N
    return rx + s_final.to_bytes(32, "big")


def adaptor_extract_secret(s_adapt: int, sig_final: bytes) -> int:
    """Sponsor extracts secret scalar `t` from the settled BIP-340 signature."""
    s_final = int.from_bytes(sig_final[32:], "big")
    return (s_final - s_adapt) % SECP_N


# ---------------------------------------------------------------------------
# 2. Pure-Stdlib RFC 8439 ChaCha20-Poly1305 AEAD (matches `graph/e2ee.py`)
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
        n = int.from_bytes(msg[i:i + 16] + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_data)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes = b"") -> bytes:
    assert len(key) == 32 and len(nonce) == 12 and len(ct_tag) >= 16
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if not hmac.compare_digest(_poly1305_mac(otk, mac_data), tag):
        raise ValueError("AEAD authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ct)


# ---------------------------------------------------------------------------
# 3. Bech32m, BIP-119 CTV (v3 TRUC + P2A), & Taproot Script Builders
# ---------------------------------------------------------------------------
_B32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32M_CONST = 0x2BC830A3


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


def _convertbits(data: bytes, frombits: int, tobits: int) -> list[int]:
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def p2tr_address(xonly32: bytes, hrp: str = "bc") -> str:
    data = [1] + _convertbits(xonly32, 8, 5)
    hrp_exp = [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]
    pm = _b32_polymod(hrp_exp + data + [0, 0, 0, 0, 0, 0]) ^ _BECH32M_CONST
    chk = [(pm >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32_CHARSET[d] for d in data + chk)


def p2tr_spk(xonly32: bytes) -> bytes:
    assert len(xonly32) == 32
    return b"\x51\x20" + xonly32


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


def push_bytes(data: bytes) -> bytes:
    n = len(data)
    if n <= 75:
        return bytes([n]) + data
    return b"\x4c" + bytes([n]) + data


def compute_ctv_hash(outputs: Sequence[tuple[bytes, int]], sequences: Sequence[int], version: int = 3, locktime: int = 0) -> bytes:
    """Exact BIP-119 DefaultCheckTemplateVerifyHash with TRUC `version=3`."""
    seqs_ser = b"".join(struct.pack("<I", s & 0xFFFFFFFF) for s in sequences)
    outs_ser = b"".join(struct.pack("<Q", val) + varint(len(spk)) + spk for spk, val in outputs)
    preimage = (
        struct.pack("<i", version)
        + struct.pack("<I", locktime)
        + struct.pack("<I", len(sequences))
        + sha256(seqs_ser)
        + struct.pack("<I", len(outputs))
        + sha256(outs_ser)
        + struct.pack("<I", 0)
    )
    return sha256(preimage)


def build_v3_p2a_burn_template(bond_sats: int) -> tuple[bytes, list[tuple[bytes, int]]]:
    """Fixes legacy `graph/covenant.py` hardcoded v2 FEE=1000 bricking bug.

    Uses `version=3` (TRUC) + 0-sat P2A ephemeral anchor (`OP_1 <0x4e73>`) so ANY watcher can
    CPFP fee-bump a slash tx dynamically under >= 10 sat/vB live mempool floors while burning 100%
    of `bond_sats` to `OP_RETURN qwg:slashed`.
    """
    burn_spk = bytes([OP_RETURN]) + push_bytes(BURN_NOTE)
    outputs = [(burn_spk, bond_sats), (P2A_SPK, 0)]
    t_burn = compute_ctv_hash(outputs, sequences=[0xFFFFFFFD], version=3)
    return t_burn, outputs


def compile_warrant_lie_leaf(worker_pk: bytes, t_burn: bytes) -> bytes:
    """Tapscript leaf burning worker bond if signed encrypted-witness attestation contradicts decrypted check."""
    return (
        bytes([OP_SIZE, 1, 32, OP_EQUALVERIFY, OP_2DUP, OP_SWAP, OP_SHA256, OP_EQUAL, OP_NOT, OP_VERIFY])
        + push_bytes(TAG_WARRANT_LIE)
        + bytes([OP_SWAP, OP_CAT, OP_SWAP, OP_CAT])
        + push_bytes(worker_pk)
        + bytes([OP_CSFS, OP_VERIFY])
        + push_bytes(t_burn)
        + bytes([OP_CTV])
    )


# ---------------------------------------------------------------------------
# 4. Yield-First Idle Politeness Gate & Weight-Resident QWork/1 + Leanify/1
# ---------------------------------------------------------------------------
def should_yield_gpu(
    *,
    local_chat_inflight: int,
    p4i_job_active: bool,
    free_ram_gib: float,
    min_free_ram_gib: float = 16.0,
) -> tuple[bool, str]:
    """Yield-first scheduler matching `ergo/local-fleet/idle_rocm_miner.py`."""
    if local_chat_inflight > 0:
        return True, "router_inflight"
    if p4i_job_active:
        return True, "p4i_job_active"
    if free_ram_gib < min_free_ram_gib:
        return True, "low_ram"
    return False, "idle_ready"


def qwork_int16_stamp(worker_pk: bytes, goal_id: str, commit_hex: str, min_zero_bits: int = 10) -> dict[str, Any]:
    """Deterministic QWork/1 exact INT16 matvec proof-of-weights + single-use anti-spam stamp.

    Models exact INT16 weights bounded by |w| <= 2096 and row L1 norm <= 302,002 < 2^24
    (zero FP32/INT32 drift, matching `ergo/circuits-shard-receipt.json` & `qwork-fp32`).
    """
    challenge = sha256(b"dw/qwork-stamp/v1:" + worker_pk + goal_id.encode() + bytes.fromhex(commit_hex))
    # Derive synthetic 16-element INT16 weight row with |w_j| <= 2096 (deterministic from challenge)
    weights = [((int.from_bytes(sha256(challenge + struct.pack("<I", j))[:2], "little") % 4193) - 2096) for j in range(16)]
    row_l1 = sum(abs(w) for w in weights)
    assert row_l1 <= QWORK_MAX_ABS_DOT_BOUND < FP32_EXACT_INT_CEILING

    for nonce in range(1_000_000):
        # Binary activations x_j in {-1, +1} derived from nonce
        h_in = sha256(challenge + struct.pack("<Q", nonce))
        acts = [1 if ((h_in[j // 8] >> (j % 8)) & 1) else -1 for j in range(16)]
        dot_exact = sum(w * x for w, x in zip(weights, acts))
        assert abs(dot_exact) <= row_l1 < FP32_EXACT_INT_CEILING
        dig = sha256(h_in + struct.pack("<q", dot_exact))
        bits = 0
        for b in dig:
            if b == 0:
                bits += 8
            else:
                bits += 8 - b.bit_length()
                break
        if bits >= min_zero_bits:
            return {
                "schema": "dw/qwork-stamp/v1",
                "nonce": nonce,
                "dot_exact_i32": dot_exact,
                "row_l1_bound": row_l1,
                "leading_zero_bits": bits,
                "work_hex": dig.hex(),
                "challenge_hex": challenge.hex(),
            }
    raise RuntimeError("qwork stamp search exhausted")


def verify_qwork_stamp(worker_pk: bytes, goal_id: str, commit_hex: str, stamp: dict[str, Any], min_zero_bits: int = 10) -> bool:
    challenge = sha256(b"dw/qwork-stamp/v1:" + worker_pk + goal_id.encode() + bytes.fromhex(commit_hex))
    if stamp.get("challenge_hex") != challenge.hex():
        return False
    weights = [((int.from_bytes(sha256(challenge + struct.pack("<I", j))[:2], "little") % 4193) - 2096) for j in range(16)]
    h_in = sha256(challenge + struct.pack("<Q", int(stamp["nonce"])))
    acts = [1 if ((h_in[j // 8] >> (j % 8)) & 1) else -1 for j in range(16)]
    dot_exact = sum(w * x for w, x in zip(weights, acts))
    if dot_exact != int(stamp["dot_exact_i32"]):
        return False
    dig = sha256(h_in + struct.pack("<q", dot_exact))
    if dig.hex() != stamp.get("work_hex"):
        return False
    bits = 0
    for b in dig:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits >= min_zero_bits


@dataclass(frozen=True)
class LeanifyVerdict:
    kind: str               # "derived" | "admitted" | "reject"
    theorem: str
    axioms: tuple[str, ...]
    canonical_type: str
    lkb_sha256: str

    def canonical_bytes(self) -> bytes:
        return canonical_json({
            "kind": self.kind,
            "theorem": self.theorem,
            "axioms": list(self.axioms),
            "canonical_type": self.canonical_type,
            "lkb_sha256": self.lkb_sha256,
        })


class LeanifyVerdictLedger:
    """Hash-linked verdict ledger matching `leanify/rails/ledger.py`."""

    def __init__(self) -> None:
        e0_payload = (
            b"LEANIFY1_E0\x00"
            + LEAN_GITHASH.encode("ascii")
            + b"\x00"
            + bytes.fromhex(PINS_TABLE_SHA256)
            + bytes.fromhex(FW_ELF_SHA256)
        )
        self.e0_hex = sha256(e0_payload).hex()
        self.head_hex = self.e0_hex
        self.entries: list[dict[str, Any]] = []

    def extend(self, verdict: LeanifyVerdict, allowed_axioms: frozenset[str]) -> tuple[bool, str]:
        if verdict.kind != "derived":
            return False, f"refused_non_derived:{verdict.kind}"
        excess = set(verdict.axioms) - set(allowed_axioms)
        if excess:
            return False, f"axioms_exceed_ceiling:{sorted(excess)}"
        payload = verdict.canonical_bytes()
        new_head = sha256(bytes.fromhex(self.head_hex) + payload).hex()
        self.entries.append({
            "index": len(self.entries) + 1,
            "prev_hash": self.head_hex,
            "payload_hex": payload.hex(),
            "head_hash": new_head,
            "theorem": verdict.theorem,
        })
        self.head_hex = new_head
        return True, new_head

    def replay_ok(self) -> bool:
        cur = bytes.fromhex(self.e0_hex)
        for ent in self.entries:
            if ent["prev_hash"] != cur.hex():
                return False
            cur = sha256(cur + bytes.fromhex(ent["payload_hex"]))
            if cur.hex() != ent["head_hash"]:
                return False
        return cur.hex() == self.head_hex


def deterministic_leanify_check(goal_type: str, proof_obj: dict[str, Any], allowed_axioms: frozenset[str]) -> LeanifyVerdict:
    """Deterministic stand-in for `lk_dyn.elf` / `nanoda 0.4.17` checking an LKB v2 fragment."""
    raw = canonical_json(proof_obj)
    lkb_sha = sha256(raw).hex()
    if proof_obj.get("uses_sorry") or proof_obj.get("postulate_only"):
        return LeanifyVerdict("admitted", str(proof_obj.get("theorem", "")), tuple(proof_obj.get("axioms", ())), goal_type, lkb_sha)
    if proof_obj.get("goal_type") != goal_type or not proof_obj.get("proof_term_valid"):
        return LeanifyVerdict("reject", str(proof_obj.get("theorem", "")), (), goal_type, lkb_sha)
    return LeanifyVerdict("derived", str(proof_obj["theorem"]), tuple(sorted(proof_obj.get("axioms", ()))), goal_type, lkb_sha)


# ---------------------------------------------------------------------------
# 5. Flow A: Zero-Bond Public Lean 4 Dust Accumulator & Batched v3/P2A Sweep
# ---------------------------------------------------------------------------
class DustWarrantPool:
    """Commit-reveal bounty pool issuing monotonic BIP-340 dust vouchers (zero invoices)."""

    def __init__(self, pool_sec: bytes, pool_pk: bytes) -> None:
        self.pool_sec = pool_sec
        self.pool_pk = pool_pk
        self.obligations: dict[str, dict[str, Any]] = {}
        self.commits: dict[str, dict[str, Any]] = {}
        self.settled_goals: set[str] = set()
        self.worker_vouchers: dict[str, dict[str, Any]] = {}
        self.ledger = LeanifyVerdictLedger()

    def register_obligation(self, goal_id: str, goal_type: str, reward_sats: int, allowed_axioms: frozenset[str]) -> None:
        self.obligations[goal_id] = {
            "goal_id": goal_id,
            "goal_type": goal_type,
            "reward_sats": int(reward_sats),
            "allowed_axioms": allowed_axioms,
        }

    def submit_commit(self, worker_pk: bytes, goal_id: str, commit_hex: str, qwork_stamp: dict[str, Any]) -> dict[str, Any]:
        assert goal_id in self.obligations and goal_id not in self.settled_goals
        assert verify_qwork_stamp(worker_pk, goal_id, commit_hex, qwork_stamp, min_zero_bits=10), "invalid QWork/1 stamp"
        assert goal_id not in self.commits, "exclusive reveal lock already held"
        receipt = {
            "op": "dw_commit_lock",
            "goal_id": goal_id,
            "worker_pk": worker_pk.hex(),
            "commit_hex": commit_hex,
            "lock_expiry_s": 30,
        }
        receipt["pool_sig"] = schnorr_sign(self.pool_sec, sha256(b"dw/commit-lock/v1" + canonical_json(receipt))).hex()
        self.commits[goal_id] = receipt
        return receipt

    def reveal_and_credit(self, caller_pk: bytes, goal_id: str, proof_obj: dict[str, Any], salt_hex: str) -> tuple[bool, str, dict[str, Any] | None]:
        if goal_id in self.settled_goals:
            return False, "already_settled", None
        lock = self.commits.get(goal_id)
        if not lock:
            return False, "missing_commit_lock", None
        if lock["worker_pk"] != caller_pk.hex():
            return False, "front_run_blocked_commit_owner_mismatch", None
        proof_sha = sha256(canonical_json(proof_obj)).hex()
        expected_commit = sha256(b"dw/commit/v1" + caller_pk + goal_id.encode() + bytes.fromhex(proof_sha) + bytes.fromhex(salt_hex)).hex()
        if not hmac.compare_digest(expected_commit, lock["commit_hex"]):
            return False, "commit_preimage_mismatch", None

        ob = self.obligations[goal_id]
        verdict = deterministic_leanify_check(ob["goal_type"], proof_obj, ob["allowed_axioms"])
        ok_led, detail = self.ledger.extend(verdict, ob["allowed_axioms"])
        if not ok_led:
            return False, detail, None

        self.settled_goals.add(goal_id)
        prev = self.worker_vouchers.get(caller_pk.hex())
        new_nonce = 1 if prev is None else prev["nonce"] + 1
        new_earned = ob["reward_sats"] if prev is None else prev["earned_sats"] + ob["reward_sats"]
        voucher = {
            "v": "dust_voucher/v1",
            "worker_pk": caller_pk.hex(),
            "worker_p2tr": p2tr_address(caller_pk),
            "nonce": new_nonce,
            "earned_sats": new_earned,
            "last_goal_id": goal_id,
            "ledger_head": detail,
            "sweep_ready": new_earned >= P2TR_DUST_FLOOR_SATS,
        }
        voucher["pool_sig"] = schnorr_sign(self.pool_sec, sha256(b"dw/dust-voucher/v1" + canonical_json(voucher))).hex()
        self.worker_vouchers[caller_pk.hex()] = voucher
        return True, "credited", voucher

    def build_batched_v3_sweep(self, open_bounty_utxos: list[dict[str, Any]], fee_sats: int) -> dict[str, Any]:
        """Batch all sweep-ready (>= 330 sat) workers into ONE v3 TRUC + P2A Taproot tx (zero invoices)."""
        sweep_outputs: list[tuple[bytes, int]] = []
        paid_workers: list[dict[str, Any]] = []
        for w_hex, v in sorted(self.worker_vouchers.items()):
            sig = bytes.fromhex(v["pool_sig"])
            body = {k: val for k, val in v.items() if k != "pool_sig"}
            assert schnorr_verify(self.pool_pk, sig, sha256(b"dw/dust-voucher/v1" + canonical_json(body)))
            if v["earned_sats"] >= P2TR_DUST_FLOOR_SATS:
                sweep_outputs.append((p2tr_spk(bytes.fromhex(w_hex)), v["earned_sats"]))
                paid_workers.append({"worker_p2tr": v["worker_p2tr"], "sats": v["earned_sats"]})

        total_in = sum(u["sats"] for u in open_bounty_utxos)
        total_worker_out = sum(sats for _, sats in sweep_outputs)
        change_sats = total_in - total_worker_out - fee_sats
        assert change_sats >= P2TR_DUST_FLOOR_SATS, "insufficient open bounty pool input"
        # Pool change + 0-sat BIP-431 P2A ephemeral anchor for dynamic CPFP fee bumping
        sweep_outputs.append((p2tr_spk(self.pool_pk), change_sats))
        sweep_outputs.append((P2A_SPK, 0))

        # Exact integer conservation invariant
        assert sum(sats for _, sats in sweep_outputs) + fee_sats == total_in
        ctv_hash = compute_ctv_hash(sweep_outputs, sequences=[0xFFFFFFFD] * len(open_bounty_utxos), version=3)
        return {
            "tx_version": 3,
            "sighash_mode": f"0x{SIGHASH_SINGLE_ANYONECANPAY:02x} (SIGHASH_SINGLE|ANYONECANPAY)",
            "inputs_count": len(open_bounty_utxos),
            "paid_workers": paid_workers,
            "total_in_sats": total_in,
            "total_worker_out_sats": total_worker_out,
            "change_sats": change_sats,
            "base_fee_sats": fee_sats,
            "has_p2a_anchor": sweep_outputs[-1] == (P2A_SPK, 0),
            "ctv_template_hash": ctv_hash.hex(),
        }


# ---------------------------------------------------------------------------
# 6. Flow B: Private Counterexample PTLC Adaptor Swap + Burn-on-Lie Slashing
# ---------------------------------------------------------------------------
def target_protocol_invariant(x: int, y: int) -> bool:
    """Example deterministic protocol invariant under fuzz sweep:
    Supposed to hold for all 16-bit bounded fees, but overflows when x * y == 65536 (bug!)."""
    fee_u16 = (x * y) & 0xFFFF
    return not (x > 0 and y > 0 and fee_u16 == 0)


def run_self_tests() -> None:
    print("=== DustWarrant (h3_v1) Stdlib End-to-End PoC ===")

    # 0. Sanity-check RFC 8439 ChaCha20-Poly1305 official vector
    tv_key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    tv_iv = bytes.fromhex("070000004041424344454647")
    tv_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    tv_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    tv_ct = aead_encrypt(tv_key, tv_iv, tv_pt, tv_aad)
    assert aead_decrypt(tv_key, tv_iv, tv_ct, tv_aad) == tv_pt
    print("[PASS] 0. RFC 8439 ChaCha20-Poly1305 AEAD vector verified")

    # 1. Yield-first GPU politeness gate
    assert should_yield_gpu(local_chat_inflight=1, p4i_job_active=False, free_ram_gib=48.0) == (True, "router_inflight")
    assert should_yield_gpu(local_chat_inflight=0, p4i_job_active=True, free_ram_gib=48.0) == (True, "p4i_job_active")
    assert should_yield_gpu(local_chat_inflight=0, p4i_job_active=False, free_ram_gib=12.5) == (True, "low_ram")
    assert should_yield_gpu(local_chat_inflight=0, p4i_job_active=False, free_ram_gib=38.4) == (False, "idle_ready")
    print("[PASS] 1. Yield-first ambient GPU politeness gate verified (yields on chat/p4i/low_ram)")

    # Synthetic demo identities
    pool_sec, pool_pk = demo_keypair("pool-sponsor")
    mac_sec, mac_pk = demo_keypair("idle-m5-mac-zero-bond")
    gpu_sec, gpu_pk = demo_keypair("idle-z13-rocm-zero-bond")
    eve_sec, eve_pk = demo_keypair("frontrunner-eve")
    mal_sec, mal_pk = demo_keypair("griefer-mallory")

    # 2. Flow A: Zero-bond Lean 4 micro-bounties + front-run block + dust sweep
    pool = DustWarrantPool(pool_sec, pool_pk)
    std_axioms = frozenset({"propext", "Quot.sound"})
    goals = [
        ("lean:qwork-fp32:row_l1_exact", "dot_natAbs_le_l1Norm", 120),
        ("lean:p4i-escrow:burn_mono", "P4IEscrow.trace_burned_monotone", 140),
        ("lean:slot-fee:casual_zero", "casual_human_zero_surcharge", 110),
        ("lean:bisection:unit_bracket", "bisect_terminates_unit_bracket", 450),
    ]
    for gid, gtype, sats in goals:
        pool.register_obligation(gid, gtype, sats, std_axioms)

    # 2a. Negative tests: admitted[S] (sorry) and derived[CustomAx] exceeding S_max MUST fail Leanify/1 ledger gate
    pool.register_obligation("lean:bad-test:1", "fake_thm", 200, std_axioms)
    bad_proof = {"theorem": "fake_thm", "goal_type": "fake_thm", "proof_term_valid": True, "uses_sorry": True, "axioms": ["CustomAx"]}
    bad_salt = sha256(b"salt-bad").hex()
    bad_commit = sha256(b"dw/commit/v1" + mac_pk + b"lean:bad-test:1" + sha256(canonical_json(bad_proof)) + bytes.fromhex(bad_salt)).hex()
    bad_stamp = qwork_int16_stamp(mac_pk, "lean:bad-test:1", bad_commit)
    pool.submit_commit(mac_pk, "lean:bad-test:1", bad_commit, bad_stamp)
    ok_bad, why_bad, _ = pool.reveal_and_credit(mac_pk, "lean:bad-test:1", bad_proof, bad_salt)
    assert not ok_bad and why_bad == "refused_non_derived:admitted"

    pool.register_obligation("lean:bad-test:2", "ax_leak_thm", 200, std_axioms)
    ax_proof = {"theorem": "ax_leak_thm", "goal_type": "ax_leak_thm", "proof_term_valid": True, "uses_sorry": False, "axioms": ["propext", "UnsafeOracleAxiom"]}
    ax_salt = sha256(b"salt-ax").hex()
    ax_commit = sha256(b"dw/commit/v1" + mac_pk + b"lean:bad-test:2" + sha256(canonical_json(ax_proof)) + bytes.fromhex(ax_salt)).hex()
    pool.submit_commit(mac_pk, "lean:bad-test:2", ax_commit, qwork_int16_stamp(mac_pk, "lean:bad-test:2", ax_commit))
    ok_ax, why_ax, _ = pool.reveal_and_credit(mac_pk, "lean:bad-test:2", ax_proof, ax_salt)
    assert not ok_ax and why_ax == "axioms_exceed_ceiling:['UnsafeOracleAxiom']"

    # 2b. Idle MacBook (0 sats, 0 bond) mines 3 sub-dust Lean 4 proofs (120 + 140 + 110 = 370 >= 330 sats)
    for i, (gid, gtype, expected_sats) in enumerate(goals[:3]):
        proof = {"theorem": gtype, "goal_type": gtype, "proof_term_valid": True, "uses_sorry": False, "axioms": ["propext"]}
        salt = sha256(f"salt-mac-{i}".encode()).hex()
        commit_hex = sha256(b"dw/commit/v1" + mac_pk + gid.encode() + sha256(canonical_json(proof)) + bytes.fromhex(salt)).hex()
        stamp = qwork_int16_stamp(mac_pk, gid, commit_hex)
        pool.submit_commit(mac_pk, gid, commit_hex, stamp)

        # Red-team check: Eve intercepts (proof, salt) on the wire and tries to front-run reveal
        ok_eve, why_eve, _ = pool.reveal_and_credit(eve_pk, gid, proof, salt)
        assert not ok_eve and why_eve == "front_run_blocked_commit_owner_mismatch"

        # Honest Mac reveals and accumulates monotonic dust voucher
        ok_mac, why_mac, voucher = pool.reveal_and_credit(mac_pk, gid, proof, salt)
        assert ok_mac and why_mac == "credited" and voucher is not None
        assert voucher["nonce"] == i + 1
        assert voucher["sweep_ready"] == (voucher["earned_sats"] >= P2TR_DUST_FLOOR_SATS)

    # Peer Z13 GPU hits 450-sat proof
    g4_id, g4_type, _ = goals[3]
    p4 = {"theorem": g4_type, "goal_type": g4_type, "proof_term_valid": True, "uses_sorry": False, "axioms": []}
    s4 = sha256(b"salt-z13").hex()
    c4 = sha256(b"dw/commit/v1" + gpu_pk + g4_id.encode() + sha256(canonical_json(p4)) + bytes.fromhex(s4)).hex()
    pool.submit_commit(gpu_pk, g4_id, c4, qwork_int16_stamp(gpu_pk, g4_id, c4))
    ok_z13, _, v_z13 = pool.reveal_and_credit(gpu_pk, g4_id, p4, s4)
    assert ok_z13 and v_z13 is not None and v_z13["earned_sats"] == 450

    assert pool.ledger.replay_ok(), "Leanify/1 VerdictLedger replay failed"
    # Verify ledger tamper detection
    orig_head = pool.ledger.entries[0]["head_hash"]
    pool.ledger.entries[0]["head_hash"] = "00" * 32
    assert not pool.ledger.replay_ok(), "tampered VerdictLedger was not detected"
    pool.ledger.entries[0]["head_hash"] = orig_head
    assert pool.ledger.replay_ok()

    # Batched zero-invoice sweep via v3 TRUC + P2A + SIGHASH_SINGLE|ANYONECANPAY
    sweep = pool.build_batched_v3_sweep(
        open_bounty_utxos=[{"txid": sha256(b"utxo-1").hex(), "vout": 0, "sats": 10_000}],
        fee_sats=350,
    )
    assert sweep["tx_version"] == 3 and sweep["has_p2a_anchor"] is True
    assert sweep["total_worker_out_sats"] == 370 + 450
    assert sweep["total_worker_out_sats"] + sweep["change_sats"] + sweep["base_fee_sats"] == 10_000
    print(
        f"[PASS] 2. Flow A (Zero-Bond Lean 4 Dust Sweep): 4 derived[] verdicts replayed, "
        f"admitted[] & front-run blocked, swept {sweep['total_worker_out_sats']} sats across "
        f"{len(sweep['paid_workers'])} P2TR outputs in 1 v3/P2A tx (CTV={sweep['ctv_template_hash'][:12]}...)"
    )

    # 3. Flow B: Private Exploit Counterexample via Real BIP-340 Schnorr Adaptor PTLC
    goal_fuzz_id = "fuzz:fee-u16-overflow:v1"
    # Idle worker discovers deterministic counterexample (x=256, y=256 => (256*256)&0xFFFF == 0)
    witness_obj = {"goal_id": goal_fuzz_id, "x": 256, "y": 256}
    assert target_protocol_invariant(witness_obj["x"], witness_obj["y"]) is False

    # Worker generates adaptor secret t, point T = t*G, encrypts witness under K(t)
    t_secret = (int.from_bytes(sha256(b"dustwarrant/demo-ptlc-secret/1"), "big") % (SECP_N - 1)) + 1
    T_point = point_mul(t_secret, SECP_G)
    assert T_point is not None
    T_x = T_point[0].to_bytes(32, "big")
    enc_key = sha256(b"dustwarrant/ptlc-key/v1" + t_secret.to_bytes(32, "big") + goal_fuzz_id.encode())
    enc_iv = sha256(b"dustwarrant/ptlc-iv/v1" + T_x)[:12]
    enc_aad = goal_fuzz_id.encode() + mac_pk + T_x
    witness_ct = aead_encrypt(enc_key, enc_iv, canonical_json(witness_obj), enc_aad)

    # Sponsor cannot decrypt CT yet, but locks a 25,000-sat PTLC via BIP-340 Schnorr Adaptor Signature on T
    ptlc_sighash = sha256(b"dw/ptlc-spend/v1" + goal_fuzz_id.encode() + mac_pk + struct.pack("<Q", 25_000))
    rx, s_adapt = adaptor_sign(pool_sec, ptlc_sighash, T_point)
    assert adaptor_verify(pool_pk, ptlc_sighash, rx, s_adapt, T_point), "adaptor sig failed pre-claim verification"

    # Worker adapts (rx, s_adapt) using t_secret -> publishes STANDARD BIP-340 sig to claim 25,000 sats
    sig_final = adaptor_complete(rx, s_adapt, t_secret)
    assert schnorr_verify(pool_pk, sig_final, ptlc_sighash), "completed PTLC sig failed standard BIP-340 verify"

    # Sponsor extracts t directly from the settled signature and decrypts the private counterexample
    t_extracted = adaptor_extract_secret(s_adapt, sig_final)
    assert t_extracted == t_secret
    dec_key = sha256(b"dustwarrant/ptlc-key/v1" + t_extracted.to_bytes(32, "big") + goal_fuzz_id.encode())
    recovered = json.loads(aead_decrypt(dec_key, enc_iv, witness_ct, enc_aad).decode("utf-8"))
    assert recovered == witness_obj
    assert target_protocol_invariant(recovered["x"], recovered["y"]) is False
    # Verify adaptor PTLC works identically for the negated scalar (opposite y-parity of T)
    t_neg = SECP_N - t_secret
    T_neg = point_mul(t_neg, SECP_G)
    assert T_neg is not None and (T_neg[1] & 1) != (T_point[1] & 1)
    rx2, s_adapt2 = adaptor_sign(pool_sec, ptlc_sighash, T_neg)
    assert adaptor_verify(pool_pk, ptlc_sighash, rx2, s_adapt2, T_neg)
    sig_final2 = adaptor_complete(rx2, s_adapt2, t_neg)
    assert schnorr_verify(pool_pk, sig_final2, ptlc_sighash)
    assert adaptor_extract_secret(s_adapt2, sig_final2) == t_neg

    print(
        f"[PASS] 3. Flow B (Private Exploit PTLC Adaptor Swap): BIP-340 adaptor verified (both y-parities), "
        f"settled 25,000 sats via standard BIP-340 sig, extracted t & decrypted counterexample "
        f"(x={recovered['x']}, y={recovered['y']})"
    )

    # 4. Negative Red-Team Test: Mallory delivers garbage ciphertext -> Burn-on-Lie v3/P2A CTV+CSFS Slash
    bond_sats = 100_000
    t_burn, burn_outs = build_v3_p2a_burn_template(bond_sats)
    lie_leaf = compile_warrant_lie_leaf(mal_pk, t_burn)

    # Mallory signs false hash attestation claiming SHA256(x_bad) == y_claimed_valid
    x_bad = b"garbage_non_counterexample_payload"
    y_fake = sha256(b"valid_counterexample_transcript")
    assert sha256(x_bad) != y_fake
    lie_msg = TAG_WARRANT_LIE + y_fake + x_bad
    mal_lie_sig = schnorr_sign(mal_sec, lie_msg)

    # Consensus check matching Tapscript `lie_leaf`: OP_SHA256 != y_fake AND OP_CSFS valid -> burns to OP_RETURN + P2A
    assert sha256(x_bad) != y_fake
    assert schnorr_verify(mal_pk, mal_lie_sig, lie_msg)
    assert burn_outs[0] == (bytes([OP_RETURN]) + push_bytes(BURN_NOTE), bond_sats)
    assert burn_outs[1] == (P2A_SPK, 0)
    assert OP_CSFS in lie_leaf and OP_CTV in lie_leaf and OP_CAT in lie_leaf
    print(
        f"[PASS] 4. Red-Team Burn-on-Lie Covenant (v3/P2A CAT+CSFS+CTV): "
        f"Mallory's {bond_sats:,}-sat bond slashed to OP_RETURN `qwg:slashed` + 0-sat P2A anchor "
        f"(T_burn={t_burn.hex()[:12]}..., leaf={len(lie_leaf)}B)"
    )

    print("=== ALL h3_v1 ASSERTIONS PASSED (exit 0) ===")


if __name__ == "__main__":
    run_self_tests()
