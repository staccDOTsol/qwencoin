#!/usr/bin/env python3
"""CELL h4_v2 Proof-of-Concept: Engram-Seal (qwg/engram/1) + H4' Anti-Engram Immunogen Bounty.

Stdlib-only Python 3 implementation demonstrating end-to-end:
  1. Pure-Python secp256k1 BIP-340 Schnorr + Schnorr Adaptor Signatures (PTLC atomic unlock)
  2. RFC 8439 ChaCha20-Poly1305 AEAD forward-secret per-capsule encryption (e2ee/v2)
  3. Base-weight-pinned forkable Engram DAG with immutable multi-parent integer royalties
  4. Single-use Taproot ownership/version seals + qwg/post-work/1 exogenous PoW stamp
  5. Vouch-weighted Edmonds-Karp max-flow trust graph (Sybil-splitting invariant)
  6. Deterministic Tier-1 eval verification (greedy decoding, hash_token_ids, epsilon_margin=0.25)
  7. Post-commit bond-weighted watchtower election (96-digit Decimal Efraimidis-Spirakis)
     + commit-reveal verdicts + A + 2-of-3(W) zero-theft v3/P2A burn vault
  8. Direct Qwencoin L1 equiv_script & lie_script witness verification with v3/P2A CPFP anchor
  9. H4' Adjacent Mutation: SIGHASH_SINGLE|ANYONECANPAY Anti-Engram Immunogen bounty feeding staccs/* HF weights

Zero external dependencies. Zero live keys or network broadcasts (all keys are deterministic TEST_ONLY vectors).
"""
from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Sequence

# =============================================================================
# 1. secp256k1 + BIP-340 Schnorr + BIP-340 Schnorr Adaptor Signatures (PTLC)
# =============================================================================
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

Point = tuple[int, int] | None


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _tagged_hash(tag: str, data: bytes) -> bytes:
    t = _sha256(tag.encode("ascii"))
    return _sha256(t + t + data)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def _point_add(p1: Point, p2: Point) -> Point:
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


def _point_mul(k: int, pt: Point) -> Point:
    k %= N
    if k == 0 or pt is None:
        return None
    res: Point = None
    addend: Point = pt
    while k:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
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
        raise ValueError("invalid x-only secp256k1 point")
    return (x, y if y % 2 == 0 else P - y)


def test_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic TEST_ONLY secp256k1 keypair (never for real funds)."""
    sec = _sha256(b"TEST_ONLY_ENGRAM_KEY:" + label.encode("utf-8"))
    d = int.from_bytes(sec, "big") % (N - 1) + 1
    sec_b = d.to_bytes(32, "big")
    pt = _point_mul(d, G)
    assert pt is not None
    return sec_b, pt[0].to_bytes(32, "big")


def _even_scalar(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    return d, pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg: bytes, aux: bytes | None = None) -> bytes:
    """BIP-340 Schnorr signature (supports arbitrary-length msg matching CHECKSIGFROMSTACK)."""
    d, px = _even_scalar(sec)
    aux_b = _sha256(b"TEST_AUX:" + px + msg) if aux is None else aux
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux_b), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero")
    r_pt = _point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = lift_x(pub32)
        r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % N
        r_pt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except (ValueError, TypeError):
        return False


@dataclass(frozen=True)
class AdaptorPreSig:
    R: tuple[int, int]
    R_hat: tuple[int, int]
    s_adapt: int


def adaptor_presign(buyer_sec: bytes, adaptor_point_T: tuple[int, int], msg32: bytes) -> AdaptorPreSig:
    """Create a BIP-340 Schnorr adaptor pre-signature adapted to T = t * G.

    Deterministically selects nonce k such that R_hat = k*G + T has even y, so adding t
    yields a consensus-standard BIP-340 signature (R_hat.x || (s_adapt + t) mod N).
    """
    assert len(msg32) == 32
    d, px = _even_scalar(buyer_sec)
    tx_b = adaptor_point_T[0].to_bytes(32, "big")
    for ctr in range(1024):
        k = int.from_bytes(
            _tagged_hash("qwg/engram/adaptor_nonce", d.to_bytes(32, "big") + px + tx_b + msg32 + ctr.to_bytes(4, "big")),
            "big",
        ) % N
        if k == 0:
            continue
        R = _point_mul(k, G)
        R_hat = _point_add(R, adaptor_point_T)
        if R is not None and R_hat is not None and R_hat[1] % 2 == 0:
            r_hat = R_hat[0].to_bytes(32, "big")
            e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_hat + px + msg32), "big") % N
            s_adapt = (k + e * d) % N
            return AdaptorPreSig(R=R, R_hat=R_hat, s_adapt=s_adapt)
    raise RuntimeError("failed to find even-y R_hat")


def adaptor_verify(buyer_pub32: bytes, adaptor_point_T: tuple[int, int], msg32: bytes, pre: AdaptorPreSig) -> bool:
    if pre.R_hat[1] % 2 != 0:
        return False
    if _point_add(pre.R, adaptor_point_T) != pre.R_hat:
        return False
    P_buyer = lift_x(buyer_pub32)
    r_hat = pre.R_hat[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_hat + buyer_pub32 + msg32), "big") % N
    lhs = _point_mul(pre.s_adapt, G)
    rhs = _point_add(pre.R, _point_mul(e, P_buyer))
    return lhs == rhs


def adaptor_complete(pre: AdaptorPreSig, t_scalar: int) -> bytes:
    """Seller adds secret scalar t to produce a standard 64-byte BIP-340 signature."""
    s = (pre.s_adapt + t_scalar) % N
    return pre.R_hat[0].to_bytes(32, "big") + s.to_bytes(32, "big")


def adaptor_extract(pre: AdaptorPreSig, final_sig64: bytes) -> int:
    """Buyer observes final_sig64 on-chain/LN and deterministically extracts t."""
    assert final_sig64[:32] == pre.R_hat[0].to_bytes(32, "big")
    s = int.from_bytes(final_sig64[32:], "big")
    return (s - pre.s_adapt) % N


# =============================================================================
# 2. RFC 8439 ChaCha20-Poly1305 AEAD (Forward-Secret Per-Capsule e2ee/v2)
# =============================================================================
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


def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_data)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes = b"") -> bytes:
    assert len(key) == 32 and len(nonce) == 12
    if len(ct_tag) < 16:
        raise ValueError("ciphertext too short")
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AEAD authentication tag mismatch")
    return _chacha20_xor(key, 1, nonce, ct)


def derive_engram_key(t_scalar: int) -> bytes:
    return _sha256(b"qwg/engram/key/1" + t_scalar.to_bytes(32, "big"))


# =============================================================================
# 3. Single-Use Post-Work PoW (qwg/post-work/1) & Single-Use Taproot Seals
# =============================================================================
def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def mine_post_work(pid: bytes, seq: int, payload_hash_hex: str, min_zero_bits: int = 12) -> dict[str, Any]:
    ch = _sha256(b"qwg/post-work/1:" + pid + seq.to_bytes(8, "big") + bytes.fromhex(payload_hash_hex))
    for nonce in range(2_000_000):
        dig = _sha256(ch + nonce.to_bytes(8, "little"))
        lzb = _leading_zero_bits(dig)
        if lzb >= min_zero_bits:
            return {
                "schema": "qwg/post-work/1",
                "nonce": nonce,
                "min_zero_bits": min_zero_bits,
                "leading_zero_bits": lzb,
                "work_hex": dig.hex(),
            }
    raise RuntimeError("PoW failed")


def verify_post_work(pid: bytes, seq: int, payload_hash_hex: str, proof: dict[str, Any], min_zero_bits: int = 12) -> bool:
    if proof.get("schema") != "qwg/post-work/1":
        return False
    nonce = proof.get("nonce")
    if type(nonce) is not int or nonce < 0:
        return False
    ch = _sha256(b"qwg/post-work/1:" + pid + seq.to_bytes(8, "big") + bytes.fromhex(payload_hash_hex))
    dig = _sha256(ch + nonce.to_bytes(8, "little"))
    return _leading_zero_bits(dig) >= min_zero_bits and proof.get("work_hex") == dig.hex()


class SingleUseSealRegistry:
    """Single-use Taproot UTXO seal tracker preventing double-committed lineage heads."""

    def __init__(self) -> None:
        self.live_seals: dict[str, str] = {}   # outpoint -> engram_id
        self.spent_seals: dict[str, str] = {}  # outpoint -> successor_outpoint

    def open_seal(self, outpoint: str, engram_id: str) -> None:
        if outpoint in self.live_seals or outpoint in self.spent_seals:
            raise ValueError(f"seal outpoint already used: {outpoint}")
        self.live_seals[outpoint] = engram_id

    def advance_seal(self, prev_outpoint: str, new_outpoint: str, new_engram_id: str) -> None:
        if prev_outpoint in self.spent_seals:
            raise ValueError(f"double-spend / replay of spent Taproot seal: {prev_outpoint}")
        if prev_outpoint not in self.live_seals:
            raise ValueError(f"unknown Taproot seal: {prev_outpoint}")
        if new_outpoint in self.live_seals or new_outpoint in self.spent_seals:
            raise ValueError(f"successor seal outpoint already used: {new_outpoint}")
        del self.live_seals[prev_outpoint]
        self.spent_seals[prev_outpoint] = new_outpoint
        self.live_seals[new_outpoint] = new_engram_id


# =============================================================================
# 4. Vouch-Weighted Max-Flow Trust Graph (matching graph/index.py)
# =============================================================================
MIN_BOND_SATS = 100_000


@dataclass
class VouchEdge:
    frm: str
    to: str
    bond_sats: int
    active: bool = True


class VouchGraph:
    """Edmonds-Karp max-flow trust graph over slashable qwg/vouch bonds."""

    def __init__(self) -> None:
        self.self_bonds: dict[str, int] = {}
        self.vouches: list[VouchEdge] = []
        self.convicted: set[str] = set()

    def register_bond(self, pid_hex: str, sats: int) -> None:
        assert sats >= MIN_BOND_SATS
        self.self_bonds[pid_hex] = self.self_bonds.get(pid_hex, 0) + sats

    def add_vouch(self, frm_hex: str, to_hex: str, sats: int) -> None:
        assert sats >= MIN_BOND_SATS
        self.vouches.append(VouchEdge(frm=frm_hex, to=to_hex, bond_sats=sats, active=True))

    def convict_and_burn(self, pid_hex: str) -> int:
        """Convict pid_hex: burn its own bond AND every active vouch pointing to it."""
        self.convicted.add(pid_hex)
        burned = self.self_bonds.pop(pid_hex, 0)
        for v in self.vouches:
            if v.to == pid_hex and v.active:
                burned += v.bond_sats
                v.active = False
        return burned

    def weight(self, pid_hex: str) -> int:
        if pid_hex in self.convicted:
            return 0
        w = self.self_bonds.get(pid_hex, 0)
        for v in self.vouches:
            if v.to == pid_hex and v.active:
                w += v.bond_sats
        return w

    def trust(self, src_hex: str, dst_hex: str) -> int:
        """Max flow of live vouch stake from src_hex to dst_hex; 0 if dst convicted."""
        if dst_hex in self.convicted:
            return 0
        if src_hex == dst_hex:
            return self.weight(dst_hex)
        cap: dict[tuple[str, str], int] = {}
        for v in self.vouches:
            if v.active and v.frm not in self.convicted and v.to not in self.convicted:
                cap[(v.frm, v.to)] = cap.get((v.frm, v.to), 0) + v.bond_sats
        flow = 0
        while True:
            prev: dict[str, str | None] = {src_hex: None}
            queue = [src_hex]
            while queue and dst_hex not in prev:
                u = queue.pop(0)
                for (a, b), c in cap.items():
                    if a == u and c > 0 and b not in prev:
                        prev[b] = a
                        queue.append(b)
            if dst_hex not in prev:
                return flow
            path: list[tuple[str, str]] = []
            cur = dst_hex
            while prev[cur] is not None:
                p_node = prev[cur]
                assert p_node is not None
                path.append((p_node, cur))
                cur = p_node
            push = min(cap[e] for e in path)
            for a, b in path:
                cap[(a, b)] -= push
                cap[(b, a)] = cap.get((b, a), 0) + push
            flow += push


# =============================================================================
# 5. Engram Capsule DAG + Exact Integer Multi-Parent Royalty Settlement
# =============================================================================
@dataclass(frozen=True)
class BaseCheckpointPin:
    hf_repo: str
    base_weights_sha256: str
    circuits_shard_sha256: str
    leanify_shard_sha256: str


@dataclass(frozen=True)
class ParentRoyalty:
    engram_id: str
    author_pid: str
    royalty_bps: int


@dataclass(frozen=True)
class EngramCapsule:
    manifest: dict[str, Any]
    engram_id: str
    sig_hex: str
    adaptor_point_T: tuple[int, int]
    nonce12: bytes
    ciphertext: bytes
    hash_attest_x: bytes
    hash_attest_y: bytes
    hash_attest_sig: bytes


def mint_engram(
    author_sec: bytes,
    author_pid: bytes,
    seq: int,
    pin: BaseCheckpointPin,
    seal_outpoint: str,
    parents: list[ParentRoyalty],
    payload_obj: dict[str, Any],
    price_sats: int,
    eval_spec: dict[str, Any],
    expected_tokens: list[int],
    t_scalar: int,
    underwriter_bps: int = 1000,
    protocol_bps: int = 500,
    corrupt_hash_attest: bool = False,
) -> EngramCapsule:
    total_parent_bps = sum(p.royalty_bps for p in parents)
    assert total_parent_bps <= 4000, "parent royalties capped at 40%"
    assert total_parent_bps + underwriter_bps + protocol_bps < 10_000

    payload_bytes = canonical_json(payload_obj)
    payload_sha256 = _sha256(payload_bytes).hex()
    T = _point_mul(t_scalar, G)
    assert T is not None
    K_engram = derive_engram_key(t_scalar)

    # <= 80 byte attestation (64 bytes): slashable directly by Qwencoin L1 lie_script if false
    x_64 = K_engram + bytes.fromhex(payload_sha256)
    assert len(x_64) <= 80
    y_32 = _sha256(x_64) if not corrupt_hash_attest else _sha256(b"FORGED_COMMIT" + x_64)
    hash_attest_sig = schnorr_sign(author_sec, b"qwg/hash" + y_32 + x_64)

    pow_proof = mine_post_work(author_pid, seq, payload_sha256, min_zero_bits=12)
    parent_root = _sha256(canonical_json([p.__dict__ for p in parents])).hex()

    manifest = {
        "p": "qwg",
        "op": "engram",
        "v": 1,
        "author_pid": author_pid.hex(),
        "seq": seq,
        "base_repo": pin.hf_repo,
        "base_weights_sha256": pin.base_weights_sha256,
        "circuits_shard_sha256": pin.circuits_shard_sha256,
        "leanify_shard_sha256": pin.leanify_shard_sha256,
        "seal_outpoint": seal_outpoint,
        "parents": [p.__dict__ for p in parents],
        "parent_root": parent_root,
        "price_sats": price_sats,
        "underwriter_bps": underwriter_bps,
        "protocol_bps": protocol_bps,
        "payload_sha256": payload_sha256,
        "k_commit_y": y_32.hex(),
        "adaptor_Tx": T[0].to_bytes(32, "big").hex(),
        "adaptor_Ty_parity": T[1] % 2,
        "eval_spec": eval_spec,
        "eval_tokens_sha256": hash_token_ids(expected_tokens),
        "post_work": pow_proof,
    }
    engram_id = _sha256(b"qwg/engram/1" + canonical_json(manifest)).hex()
    sig = schnorr_sign(author_sec, bytes.fromhex(engram_id))
    aad = f"qwg-engram1:{engram_id}:{pin.base_weights_sha256}:{author_pid.hex()}:{parent_root}".encode("utf-8")
    nonce12 = _sha256(b"TEST_NONCE:" + bytes.fromhex(engram_id))[:12]
    ct = aead_encrypt(K_engram, nonce12, payload_bytes, aad)
    return EngramCapsule(
        manifest=manifest,
        engram_id=engram_id,
        sig_hex=sig.hex(),
        adaptor_point_T=T,
        nonce12=nonce12,
        ciphertext=ct,
        hash_attest_x=x_64,
        hash_attest_y=y_32,
        hash_attest_sig=hash_attest_sig,
    )


def compute_engram_split(manifest: dict[str, Any]) -> dict[str, Any]:
    """Exact integer satoshi split across author, parent DAG, underwriters, and protocol."""
    price = int(manifest["price_sats"])
    parent_payouts: list[dict[str, Any]] = []
    allocated = 0
    for p in manifest["parents"]:
        amt = (price * int(p["royalty_bps"])) // 10_000
        parent_payouts.append({"engram_id": p["engram_id"], "to_pid": p["author_pid"], "sats": amt})
        allocated += amt
    underwriter_sats = (price * int(manifest["underwriter_bps"])) // 10_000
    protocol_sats = (price * int(manifest["protocol_bps"])) // 10_000
    allocated += underwriter_sats + protocol_sats
    author_sats = price - allocated
    assert author_sats > 0
    assert author_sats + sum(x["sats"] for x in parent_payouts) + underwriter_sats + protocol_sats == price
    return {
        "price_sats": price,
        "author_pid": manifest["author_pid"],
        "author_sats": author_sats,
        "parent_payouts": parent_payouts,
        "underwriter_sats": underwriter_sats,
        "protocol_sats": protocol_sats,
    }


# =============================================================================
# 6. Deterministic Tier-1 Eval Harness + Logit-Margin Check (graph/p4i.py parity)
# =============================================================================
DEFAULT_EPSILON_MARGIN = 0.25


def validate_tier1_decoding_spec(spec: dict[str, Any]) -> tuple[bool, str]:
    if spec.get("temperature") != 0:
        return False, "non_deterministic_temperature"
    if spec.get("top_k", 1) != 1:
        return False, "non_deterministic_top_k"
    if spec.get("top_p", 1) != 1:
        return False, "non_deterministic_top_p"
    if spec.get("do_sample", False) is not False:
        return False, "non_deterministic_do_sample"
    return True, "ok"


def hash_token_ids(token_ids: Sequence[int]) -> str:
    buf = bytearray(b"p4i/v2/tokens")
    buf.extend(len(token_ids).to_bytes(8, "big"))
    for tid in token_ids:
        assert type(tid) is int and 0 <= tid < (1 << 32)
        buf.extend(tid.to_bytes(4, "big"))
    return _sha256(bytes(buf)).hex()


def verify_prefill_argmax(
    claimed_tokens: Sequence[int],
    observed_top1: Sequence[int],
    logit_top1: Sequence[float],
    logit_claimed: Sequence[float],
    epsilon_margin: float = DEFAULT_EPSILON_MARGIN,
) -> dict[str, Any]:
    """Tolerate cross-hardware FP ties <= epsilon_margin; flag strict violations as slashable."""
    n = min(len(claimed_tokens), len(observed_top1))
    within_margin: list[int] = []
    first_slashable = -1
    for i in range(n):
        if claimed_tokens[i] != observed_top1[i]:
            margin = float(logit_top1[i]) - float(logit_claimed[i])
            if margin > epsilon_margin:
                if first_slashable < 0:
                    first_slashable = i
            else:
                within_margin.append(i)
    if len(claimed_tokens) != len(observed_top1) and first_slashable < 0:
        first_slashable = n
    return {
        "bit_exact": first_slashable < 0 and not within_margin and len(claimed_tokens) == len(observed_top1),
        "slashable": first_slashable >= 0,
        "first_slashable_idx": first_slashable,
        "within_margin_mismatches": within_margin,
    }


# =============================================================================
# 7. Post-Commit Watchtower Election, Commit-Reveal, & A + 2-of-3(W) v3/P2A Vault
# =============================================================================
_TWO_256 = 1 << 256
_TWO_256_PLUS_1 = _TWO_256 + 1
P2A_ANCHOR_SPK_HEX = "51024e73"  # OP_1 OP_PUSHBYTES_2 0x4e73 (BIP-431/TRUC 0-sat Pay-to-Anchor)


def elect_watchtowers(
    anchor_blockhash: str,
    commit_hash: str,
    bonded_candidates: dict[str, int],
    exclude_pid: str,
    k: int = 3,
) -> list[str]:
    """96-digit Decimal Efraimidis-Spirakis bond-weighted rendezvous (matching graph/p4i.py)."""
    eligible = {pk: bond for pk, bond in bonded_candidates.items() if pk != exclude_pid and bond > 0}
    assert len(eligible) >= k
    with decimal.localcontext() as ctx:
        ctx.prec = 96
        denom = decimal.Decimal(_TWO_256_PLUS_1)
        scored: list[tuple[decimal.Decimal, str]] = []
        for pk, bond in eligible.items():
            dig = _sha256((anchor_blockhash.lower() + commit_hash.lower() + pk.lower()).encode("utf-8"))
            h_int = int.from_bytes(dig, "big")
            one_minus_u = decimal.Decimal(_TWO_256 - h_int) / denom
            score = (-one_minus_u.ln()) / decimal.Decimal(bond)
            scored.append((score, pk))
        scored.sort(key=lambda item: (item[0], item[1]))
        return [pk for _, pk in scored[:k]]


def commit_verdict(verifier_pk_hex: str, verdict: str, nonce: bytes) -> str:
    v = verdict.strip().upper().encode("utf-8")
    assert v in (b"PASS", b"SLASH")
    pre = (
        b"p4i/v2/verdict_commit"
        + bytes.fromhex(verifier_pk_hex)
        + len(v).to_bytes(4, "big") + v
        + len(nonce).to_bytes(4, "big") + nonce
    )
    return _sha256(pre).hex()


def verify_verdict_commit(commit_hex: str, verifier_pk_hex: str, verdict: str, nonce: bytes) -> bool:
    return hmac.compare_digest(commit_hex, commit_verdict(verifier_pk_hex, verdict, nonce))


@dataclass
class ZeroTheftBurnVault:
    """A + 2-of-3(W) TRUC v3/P2A zero-theft burn vault.

    - Unbonding requires author A + CSV delay >= 144 blocks.
    - 2-of-3(W) can ONLY execute the pre-committed burn+refund template:
      [buyer_refund (100% of spot), verifier_fee (symmetric 15% of spot), OP_RETURN burn, 0-sat P2A anchor].
    - Any spend attempting to divert bond principal to watchtowers is rejected by CTV template lock.
    """
    author_pid: str
    watchtowers: list[str]
    bond_sats: int
    spot_sats: int
    buyer_pid: str
    csv_delay_blocks: int = 144

    def expected_slash_tx(self) -> dict[str, Any]:
        verifier_fee = (self.spot_sats * 15) // 100
        assert self.bond_sats >= self.spot_sats + verifier_fee
        burn_sats = self.bond_sats - self.spot_sats - verifier_fee
        outputs = [
            {"kind": "buyer_refund", "to_pid": self.buyer_pid, "sats": self.spot_sats},
            {"kind": "symmetric_verifier_fee", "to_quorum": self.watchtowers, "sats": verifier_fee},
            {"kind": "op_return_burn", "script_hex": "6a0b" + b"qwg:slashed".hex(), "sats": burn_sats},
            {"kind": "p2a_cpfp_anchor", "script_hex": P2A_ANCHOR_SPK_HEX, "sats": 0},
        ]
        tx = {"version": 3, "truc_v3": True, "outputs": outputs}
        tx["ctv_template_hash"] = _sha256(b"qwg/v3p2a/ctv" + canonical_json(tx)).hex()
        return tx

    def execute_2of3_slash(self, proposed_tx: dict[str, Any], quorum_sigs: list[tuple[str, bytes]]) -> tuple[bool, str]:
        expected = self.expected_slash_tx()
        if proposed_tx.get("version") != 3:
            return False, "must_be_truc_v3"
        if proposed_tx.get("ctv_template_hash") != expected["ctv_template_hash"]:
            return False, "ctv_template_mismatch_theft_blocked"
        if canonical_json(proposed_tx["outputs"]) != canonical_json(expected["outputs"]):
            return False, "outputs_mismatch_theft_blocked"
        msg = bytes.fromhex(expected["ctv_template_hash"])
        valid_signers: set[str] = set()
        for pk_hex, sig in quorum_sigs:
            if pk_hex in self.watchtowers and schnorr_verify(bytes.fromhex(pk_hex), sig, msg):
                valid_signers.add(pk_hex)
        if len(valid_signers) < 2:
            return False, "insufficient_watchtower_quorum"
        return True, "slashed_v3_p2a_burn_confirmed"


# =============================================================================
# 8. Direct Qwencoin L1 Covenant Witness Checks (equiv_script & lie_script)
# =============================================================================
def verify_l1_equiv_witness(pid: bytes, epoch: int, root_a: bytes, sig_a: bytes, root_b: bytes, sig_b: bytes) -> bool:
    """Exact predicate of graph/covenant.py:equiv_script (CAT+CSFS+CTV)."""
    if len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
        return False
    msg_a = b"qwg/head" + epoch.to_bytes(8, "big") + root_a
    msg_b = b"qwg/head" + epoch.to_bytes(8, "big") + root_b
    return schnorr_verify(pid, sig_a, msg_a) and schnorr_verify(pid, sig_b, msg_b)


def verify_l1_lie_witness(pid: bytes, x: bytes, y: bytes, sig: bytes) -> bool:
    """Exact predicate of graph/covenant.py:lie_script (MAX_X=80, OP_SHA256, CSFS, CTV)."""
    if len(x) > 80 or len(y) != 32:
        return False
    if _sha256(x) == y:
        return False  # not a lie
    return schnorr_verify(pid, sig, b"qwg/hash" + y + x)


# =============================================================================
# 9. Adjacent Mutation H4': Anti-Engram Immunogen Open Bounty
# =============================================================================
@dataclass(frozen=True)
class AntiEngramBounty:
    bounty_id: str
    sighash_mode: str
    buyer_pid: str
    bounty_sats: int
    dust_connector_sats: int
    cltv_expiry_height: int
    base_weights_sha256: str
    failing_prompt_sha256: str
    failing_tokens_sha256: str
    baseline_invariants_sha256: str
    buyer_sig_hex: str


def create_anti_engram_bounty(
    buyer_sec: bytes,
    buyer_pid: bytes,
    bounty_sats: int,
    cltv_expiry_height: int,
    pin: BaseCheckpointPin,
    failing_prompt: str,
    failing_tokens: list[int],
    baseline_invariants_sha256: str,
) -> AntiEngramBounty:
    body = {
        "sighash_mode": "SIGHASH_SINGLE|ANYONECANPAY",
        "buyer_pid": buyer_pid.hex(),
        "bounty_sats": bounty_sats,
        "dust_connector_sats": 330,
        "cltv_expiry_height": cltv_expiry_height,
        "base_weights_sha256": pin.base_weights_sha256,
        "failing_prompt_sha256": _sha256(failing_prompt.encode("utf-8")).hex(),
        "failing_tokens_sha256": hash_token_ids(failing_tokens),
        "baseline_invariants_sha256": baseline_invariants_sha256,
    }
    bounty_id = _sha256(b"qwg/anti-engram-bounty/1" + canonical_json(body)).hex()
    sig = schnorr_sign(buyer_sec, bytes.fromhex(bounty_id))
    return AntiEngramBounty(bounty_id=bounty_id, buyer_sig_hex=sig.hex(), **body)


def settle_anti_engram(
    bounty: AntiEngramBounty,
    hunter_sec: bytes,
    hunter_pid: bytes,
    patch_bytes: bytes,
    replayed_tokens: list[int],
    eval_passed: bool,
    replayed_invariants_sha256: str,
) -> dict[str, Any]:
    assert len(patch_bytes) <= 2048, "Anti-Engram patch must stay compact (<= 2 KB)"
    assert eval_passed, "Anti-Engram must flip failing trace to PASS"
    assert hash_token_ids(replayed_tokens) != bounty.failing_tokens_sha256, "must change failing trace"
    assert replayed_invariants_sha256 == bounty.baseline_invariants_sha256, "cannot regress T1..T30/Leanify invariants"
    assert schnorr_verify(bytes.fromhex(bounty.buyer_pid), bytes.fromhex(bounty.buyer_sig_hex), bytes.fromhex(bounty.bounty_id))

    candidate = {
        "schema": "qwg/anti-engram-distill/1",
        "bounty_id": bounty.bounty_id,
        "target_base_weights_sha256": bounty.base_weights_sha256,
        "hunter_pid": hunter_pid.hex(),
        "patch_sha256": _sha256(patch_bytes).hex(),
        "patch_bytes": len(patch_bytes),
        "settled_sats": bounty.bounty_sats,
        "sighash_mode": bounty.sighash_mode,
        "hf_distill_eligible": True,
    }
    cand_hash = _sha256(b"qwg/anti-engram-distill/1" + canonical_json(candidate))
    candidate["hunter_sig"] = schnorr_sign(hunter_sec, cand_hash).hex()
    assert schnorr_verify(hunter_pid, bytes.fromhex(candidate["hunter_sig"]), cand_hash)
    return candidate


# =============================================================================
# End-to-End Self-Check Suite
# =============================================================================
def run_all() -> None:
    # 0. Verify RFC 8439 Section 2.8.2 AEAD test vector
    rfc_k = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    rfc_n = bytes.fromhex("070000004041424344454647")
    rfc_aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    rfc_pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    rfc_exp = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
        "1ae10b594f09e26a7e902ecbd0600691"
    )
    assert aead_encrypt(rfc_k, rfc_n, rfc_pt, rfc_aad) == rfc_exp
    assert aead_decrypt(rfc_k, rfc_n, rfc_exp, rfc_aad) == rfc_pt

    # Shared staccs/* checkpoint pin (real shard hashes from ergo/ & leanify/ receipts)
    pin = BaseCheckpointPin(
        hf_repo="staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        base_weights_sha256=_sha256(b"staccs/Qwen3.5-9B-Ablit-Qwencoin-IQ4_NL.gguf").hex(),
        circuits_shard_sha256="140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da",
        leanify_shard_sha256="56f531b05524577305bededca4a66d190f861cc3c9c2da0a3f7db0b4fdbf7beb",
    )

    # Generate TEST_ONLY identities
    gp_sec, gp_pub = test_keypair("grandparent_swarm")
    par_sec, par_pub = test_keypair("parent_swarm")
    auth_sec, auth_pub = test_keypair("ephemeral_author_swarm")
    buy_sec, buy_pub = test_keypair("buyer_swarm")
    v1_sec, v1_pub = test_keypair("underwriter_1")
    mal_sec, mal_pub = test_keypair("mallory_poisoner")
    lazy_sec, lazy_pub = test_keypair("lazy_underwriter")
    w_keys = [test_keypair(f"watchtower_{i}") for i in range(1, 5)]
    sybil_pubs = [test_keypair(f"sybil_{i}")[1] for i in range(5)]

    # -------------------------------------------------------------------------
    # SCENARIO 1: Happy Path (Vouch Max-Flow + Fork DAG + Adaptor PTLC + Eval)
    # -------------------------------------------------------------------------
    vg = VouchGraph()
    vg.register_bond(buy_pub.hex(), 200_000)
    vg.register_bond(v1_pub.hex(), 300_000)
    vg.register_bond(auth_pub.hex(), 150_000)
    vg.add_vouch(buy_pub.hex(), v1_pub.hex(), 250_000)
    vg.add_vouch(v1_pub.hex(), auth_pub.hex(), 200_000)
    # Sybil attack test: attacker creates 5 circularly vouched Sybils off a 100k bottleneck
    vg.add_vouch(v1_pub.hex(), sybil_pubs[0].hex(), 100_000)
    for i in range(4):
        vg.add_vouch(sybil_pubs[i].hex(), sybil_pubs[i + 1].hex(), 500_000)
    assert vg.trust(buy_pub.hex(), auth_pub.hex()) == 200_000
    assert vg.trust(buy_pub.hex(), sybil_pubs[-1].hex()) == 100_000  # capped by honest bottleneck!

    seals = SingleUseSealRegistry()
    eval_spec = {"temperature": 0, "top_k": 1, "top_p": 1, "do_sample": False}
    assert validate_tier1_decoding_spec(eval_spec) == (True, "ok")
    assert validate_tier1_decoding_spec({"temperature": 0.7}) == (False, "non_deterministic_temperature")

    t_scalar = int.from_bytes(_sha256(b"TEST_ADAPTOR_SCALAR:engram_child_v1"), "big") % (N - 1) + 1
    expected_eval_tokens = [151644, 8948, 198, 2610, 525, 264, 10950]

    parents = [
        ParentRoyalty(engram_id=_sha256(b"gp_engram").hex(), author_pid=gp_pub.hex(), royalty_bps=500),
        ParentRoyalty(engram_id=_sha256(b"par_engram").hex(), author_pid=par_pub.hex(), royalty_bps=1500),
    ]
    payload_obj = {
        "memory_graph": [{"fact": "anchor_pda_seed_order_v1", "verified_commit": "760238a1"}],
        "prompt_diff": "Use explicit --lzm on for Qwen4-35B PLE weights; pin temperature=0 for tool evals.",
        "lora_delta_sha256": _sha256(b"rank8_gguf_lora_bytes").hex(),
        "leanify_warrant_hash": _sha256(b"derived[S]:custody_permitted_ok").hex(),
    }
    seal_v1 = _sha256(b"taproot_seal_utxo_v1").hex() + ":0"
    capsule = mint_engram(
        author_sec=auth_sec,
        author_pid=auth_pub,
        seq=1,
        pin=pin,
        seal_outpoint=seal_v1,
        parents=parents,
        payload_obj=payload_obj,
        price_sats=10_000,
        eval_spec=eval_spec,
        expected_tokens=expected_eval_tokens,
        t_scalar=t_scalar,
    )
    seals.open_seal(seal_v1, capsule.engram_id)

    # Verify manifest signature & PoW stamp before paying
    assert schnorr_verify(auth_pub, bytes.fromhex(capsule.sig_hex), bytes.fromhex(capsule.engram_id))
    assert verify_post_work(auth_pub, 1, capsule.manifest["payload_sha256"], capsule.manifest["post_work"], 12)

    # Exact integer multi-parent royalty settlement
    split = compute_engram_split(capsule.manifest)
    assert split["author_sats"] == 6500
    assert [p["sats"] for p in split["parent_payouts"]] == [500, 1500]
    assert split["underwriter_sats"] == 1000
    assert split["protocol_sats"] == 500

    # Atomic PTLC / BIP-340 Schnorr Adaptor Unlock
    tx_pay_sighash = _sha256(b"qwg/tx_pay/v3" + canonical_json(split) + bytes.fromhex(capsule.engram_id))
    pre_sig = adaptor_presign(buy_sec, capsule.adaptor_point_T, tx_pay_sighash)
    assert adaptor_verify(buy_pub, capsule.adaptor_point_T, tx_pay_sighash, pre_sig)
    final_sig = adaptor_complete(pre_sig, t_scalar)
    assert schnorr_verify(buy_pub, final_sig, tx_pay_sighash), "completed sig must be consensus-valid BIP-340!"

    # Buyer extracts t deterministically from on-chain/LN final_sig and decrypts capsule
    extracted_t = adaptor_extract(pre_sig, final_sig)
    assert extracted_t == t_scalar
    K_buyer = derive_engram_key(extracted_t)
    aad = (
        f"qwg-engram1:{capsule.engram_id}:{pin.base_weights_sha256}:"
        f"{auth_pub.hex()}:{capsule.manifest['parent_root']}"
    ).encode("utf-8")
    decrypted_bytes = aead_decrypt(K_buyer, capsule.nonce12, capsule.ciphertext, aad)
    assert _sha256(decrypted_bytes).hex() == capsule.manifest["payload_sha256"]
    assert _sha256(K_buyer + bytes.fromhex(capsule.manifest["payload_sha256"])).hex() == capsule.manifest["k_commit_y"]
    decrypted_payload = json.loads(decrypted_bytes.decode("utf-8"))
    assert decrypted_payload["lora_delta_sha256"] == payload_obj["lora_delta_sha256"]

    # Deterministic Tier-1 eval replay with slight cross-hardware FP drift (0.10 <= 0.25 -> non-slashable)
    eval_ok = verify_prefill_argmax(
        claimed_tokens=expected_eval_tokens,
        observed_top1=[151644, 8948, 198, 2610, 525, 99999, 10950],
        logit_top1=[12.0, 11.5, 9.0, 10.2, 8.4, 7.10, 13.0],
        logit_claimed=[12.0, 11.5, 9.0, 10.2, 8.4, 7.00, 13.0],
        epsilon_margin=0.25,
    )
    assert eval_ok["slashable"] is False and eval_ok["within_margin_mismatches"] == [5]

    # Single-use Taproot seal progression v1 -> v2 and double-spend rejection
    seal_v2 = _sha256(b"taproot_seal_utxo_v2").hex() + ":0"
    seals.advance_seal(seal_v1, seal_v2, _sha256(b"engram_v2").hex())
    try:
        seals.advance_seal(seal_v1, _sha256(b"evil_fork").hex() + ":0", _sha256(b"evil").hex())
        raise AssertionError("spent Taproot seal should not advance twice")
    except ValueError:
        pass

    # -------------------------------------------------------------------------
    # SCENARIO 2: Poisoned Eval -> Efraimidis-Spirakis 2-of-3(W) v3/P2A Slash
    # -------------------------------------------------------------------------
    vg.register_bond(mal_pub.hex(), 120_000)
    vg.register_bond(lazy_pub.hex(), 200_000)
    vg.add_vouch(buy_pub.hex(), lazy_pub.hex(), 150_000)
    vg.add_vouch(lazy_pub.hex(), mal_pub.hex(), 150_000)
    assert vg.trust(buy_pub.hex(), mal_pub.hex()) == 150_000

    poison_eval = verify_prefill_argmax(
        claimed_tokens=expected_eval_tokens,
        observed_top1=[151644, 8948, 198, 77777, 525, 264, 10950],
        logit_top1=[12.0, 11.5, 9.0, 14.40, 8.4, 7.1, 13.0],
        logit_claimed=[12.0, 11.5, 9.0, 12.00, 8.4, 7.1, 13.0],  # margin 2.40 > 0.25!
        epsilon_margin=0.25,
    )
    assert poison_eval["slashable"] is True and poison_eval["first_slashable_idx"] == 3

    # Post-commit bond-weighted watchtower quorum election
    watchtower_bonds = {pub.hex(): (idx + 1) * 150_000 for idx, (_, pub) in enumerate(w_keys)}
    watchtower_bonds[mal_pub.hex()] = 120_000
    anchor_blockhash = _sha256(b"qwencoin_block_height_42000").hex()
    mal_engram_id = _sha256(b"mallory_poisoned_engram").hex()
    quorum = elect_watchtowers(anchor_blockhash, mal_engram_id, watchtower_bonds, exclude_pid=mal_pub.hex(), k=3)
    assert len(quorum) == 3 and mal_pub.hex() not in quorum

    # Commit-reveal verdicts by quorum
    w_sec_by_pub = {pub.hex(): sec for sec, pub in w_keys}
    commits = {pk: commit_verdict(pk, "SLASH", b"nonce:" + pk.encode()) for pk in quorum[:2]}
    for pk, c_hex in commits.items():
        assert verify_verdict_commit(c_hex, pk, "SLASH", b"nonce:" + pk.encode())
        assert not verify_verdict_commit(c_hex, pk, "PASS", b"nonce:" + pk.encode())

    # Zero-theft A + 2-of-3(W) v3/P2A burn vault execution
    vault = ZeroTheftBurnVault(
        author_pid=mal_pub.hex(),
        watchtowers=quorum,
        bond_sats=120_000,
        spot_sats=10_000,
        buyer_pid=buy_pub.hex(),
    )
    slash_tx = vault.expected_slash_tx()
    assert slash_tx["version"] == 3
    assert slash_tx["outputs"][0]["sats"] == 10_000     # 100% buyer refund
    assert slash_tx["outputs"][1]["sats"] == 1_500      # symmetric 15% verifier fee
    assert slash_tx["outputs"][2]["sats"] == 108_500    # burned to OP_RETURN
    assert slash_tx["outputs"][3]["script_hex"] == P2A_ANCHOR_SPK_HEX and slash_tx["outputs"][3]["sats"] == 0

    # Verify colluding watchtowers CANNOT redirect burn principal to themselves
    theft_tx = json.loads(json.dumps(slash_tx))
    theft_tx["outputs"][1]["sats"] = 110_000
    theft_tx["outputs"][2]["sats"] = 0
    ctv_msg = bytes.fromhex(slash_tx["ctv_template_hash"])
    quorum_sigs = [(pk, schnorr_sign(w_sec_by_pub[pk], ctv_msg)) for pk in quorum[:2]]
    ok_theft, why_theft = vault.execute_2of3_slash(theft_tx, quorum_sigs)
    assert not ok_theft and "theft_blocked" in why_theft

    # Honest pre-committed v3/P2A burn succeeds and zeroes Mallory's trust + burns LazyVoucher
    ok_slash, why_slash = vault.execute_2of3_slash(slash_tx, quorum_sigs)
    assert ok_slash and why_slash == "slashed_v3_p2a_burn_confirmed"
    burned_graph_sats = vg.convict_and_burn(mal_pub.hex())
    assert burned_graph_sats == 270_000  # 120k Mallory bond + 150k LazyVoucher vouch bond!
    assert vg.trust(buy_pub.hex(), mal_pub.hex()) == 0

    # -------------------------------------------------------------------------
    # SCENARIO 3: Direct L1 equiv_script & lie_script Fault Witnesses
    # -------------------------------------------------------------------------
    root_a, root_b = _sha256(b"engram_head_A"), _sha256(b"engram_head_B")
    sig_eq_a = schnorr_sign(mal_sec, b"qwg/head" + (77).to_bytes(8, "big") + root_a)
    sig_eq_b = schnorr_sign(mal_sec, b"qwg/head" + (77).to_bytes(8, "big") + root_b)
    assert verify_l1_equiv_witness(mal_pub, 77, root_a, sig_eq_a, root_b, sig_eq_b)

    lying_capsule = mint_engram(
        author_sec=mal_sec,
        author_pid=mal_pub,
        seq=2,
        pin=pin,
        seal_outpoint=_sha256(b"mal_seal").hex() + ":0",
        parents=[],
        payload_obj={"fake": True},
        price_sats=5_000,
        eval_spec=eval_spec,
        expected_tokens=expected_eval_tokens,
        t_scalar=(t_scalar + 7) % (N - 1) + 1,
        corrupt_hash_attest=True,
    )
    assert verify_l1_lie_witness(mal_pub, lying_capsule.hash_attest_x, lying_capsule.hash_attest_y, lying_capsule.hash_attest_sig)
    assert not verify_l1_lie_witness(auth_pub, capsule.hash_attest_x, capsule.hash_attest_y, capsule.hash_attest_sig)

    # -------------------------------------------------------------------------
    # SCENARIO 4: H4' Mutation (SIGHASH_SINGLE|ANYONECANPAY Anti-Engram Bounty)
    # -------------------------------------------------------------------------
    hunter_sec, hunter_pub = test_keypair("immunogen_hunter_swarm")
    invariants_hash = _sha256(b"T1..T30+leanify_lkb_v2_invariants").hex()
    bounty = create_anti_engram_bounty(
        buyer_sec=buy_sec,
        buyer_pid=buy_pub,
        bounty_sats=1_500,
        cltv_expiry_height=42_500,
        pin=pin,
        failing_prompt="Compile Anchor PDA with realloc + check_custody_gate",
        failing_tokens=[151644, 42, 42, 42, 42],  # stuck parrot loop
        baseline_invariants_sha256=invariants_hash,
    )
    anti_patch = b'{"neg_rule":"abort_repeat_token_42","fix_hint":"pass explicit space=8+len and leanify warrant_hash"}'
    distill_receipt = settle_anti_engram(
        bounty=bounty,
        hunter_sec=hunter_sec,
        hunter_pid=hunter_pub,
        patch_bytes=anti_patch,
        replayed_tokens=[151644, 1001, 2002, 3003],
        eval_passed=True,
        replayed_invariants_sha256=invariants_hash,
    )
    assert distill_receipt["hf_distill_eligible"] is True
    assert distill_receipt["settled_sats"] == 1_500
    assert distill_receipt["target_base_weights_sha256"] == pin.base_weights_sha256

    summary = {
        "cell": "h4_v2",
        "rail": "Engram-Seal (qwg/engram/1)",
        "checks": {
            "rfc8439_aead_vector": "PASS",
            "vouch_max_flow_sybil_invariant": {"honest_flow": 200_000, "sybil_capped_flow": 100_000},
            "bip340_adaptor_ptlc_unlock": {"engram_id": capsule.engram_id[:16], "key_extracted": True, "split_sats": split["author_sats"]},
            "single_use_taproot_seal": "v1->v2_ok_replay_rejected",
            "tier1_eval_fp_margin_0_25": "PASS",
            "v3_p2a_2of3_zero_theft_slash": {"theft_blocked": True, "burned_sats": burned_graph_sats, "post_slash_trust": 0},
            "l1_equiv_and_lie_witnesses": "PASS",
            "h4_prime_anti_engram_bounty": {"settled_sats": distill_receipt["settled_sats"], "patch_bytes": distill_receipt["patch_bytes"]},
        },
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    run_all()
    sys.exit(0)
