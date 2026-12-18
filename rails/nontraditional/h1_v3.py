#!/usr/bin/env python3
"""Blackline Notary (rwu/v1): H1 x V3 Stdlib-Only Proof-of-Concept.

Demonstrates a local, air-gapped, abliterated weight-bound forensic pipeline
with verifiable BIP-340 redaction/provenance proofs, Leanify/1-parity hash-linked
verdict ledger & custody gate, Bitcoin L1 single-use Taproot seal + OP_RETURN
anchor, crowdfunded SIGHASH_SINGLE|ANYONECANPAY bounty, real secp256k1 BIP-340
PTLC adaptor-signature selective unseal, Qwencoin v3/P2A self-slashing equiv/lie
covenants (including <= 80B Merkle internal node consensus slashing), A+2-of-3(W)
zero-theft burn vault on ciphertext fraud, and the V' Dead-Man's Preimage-Bounty
& Duress-Equivocation Canary mutation.

Pure Python 3 standard library only. Deterministic test vectors in memory only.
Zero live keys, zero network calls, zero live transaction broadcasts.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
import sys
import time
from dataclasses import dataclass
from typing import Any

# ============================================================================
# 1. Pure-Python secp256k1, BIP-340 Schnorr, BIP-340 Adaptor Sigs, BIP-341 Tweak
# ============================================================================

SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP_G = (SECP_GX, SECP_GY)


def _sha256(data: bytes) -> bytes:
    """Emulates resident hashformer.executor.sha256 / model-qwencoin-circuits.safetensors."""
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = _sha256(tag.encode("utf-8"))
    return _sha256(t + t + msg)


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
    addend = pt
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
    if x >= SECP_P:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        raise ValueError("not a valid secp256k1 x-coordinate")
    return (x, y if y % 2 == 0 else SECP_P - y)


def keypair_from_seed(label: bytes) -> tuple[bytes, bytes]:
    sec = _sha256(b"rwu/v1/testkey:" + label)
    d = int.from_bytes(sec, "big") % SECP_N
    assert 1 <= d < SECP_N
    sec = d.to_bytes(32, "big")
    pt = point_mul(d, SECP_G)
    assert pt is not None
    return sec, pt[0].to_bytes(32, "big")


def _even_scalar(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < SECP_N):
        raise ValueError("secret scalar out of range")
    pt = point_mul(d0, SECP_G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else SECP_N - d0
    return d, pt[0].to_bytes(32, "big")


def bip340_sign(sec: bytes, msg: bytes, aux: bytes = b"\x00" * 32) -> bytes:
    """BIP-340 Schnorr signature over arbitrary-length msg (matches graph/covenant.py CSFS)."""
    d, px = _even_scalar(sec)
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % SECP_N
    assert k0 != 0
    r_pt = point_mul(k0, SECP_G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else SECP_N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % SECP_N
    s = (k + e * d) % SECP_N
    return rx + s.to_bytes(32, "big")


def bip340_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    """BIP-340 Schnorr verification over arbitrary-length msg."""
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= SECP_P or s >= SECP_N:
            return False
        e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % SECP_N
        r_pt = point_add(point_mul(s, SECP_G), point_mul(SECP_N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except ValueError:
        return False


def adaptor_presign(sec: bytes, msg32: bytes, adaptor_point: tuple[int, int]) -> tuple[tuple[int, int], int]:
    """Produce BIP-340 adaptor pre-signature (R_prime, s_adapt) locked to adaptor_point T = t*G.

    Chooses deterministic nonce r' such that R_comb = R_prime + T has even Y, so completing
    with s_final = (s_adapt + t) mod N yields a valid standard BIP-340 signature (x(R_comb), s_final).
    """
    assert len(msg32) == 32
    d, px = _even_scalar(sec)
    t_bytes = adaptor_point[0].to_bytes(32, "big") + adaptor_point[1].to_bytes(32, "big")
    for ctr in range(1, 256):
        r0 = int.from_bytes(
            tagged_hash("RWU1/adaptor/nonce", d.to_bytes(32, "big") + px + t_bytes + msg32 + ctr.to_bytes(4, "big")),
            "big",
        ) % SECP_N
        if r0 == 0:
            continue
        r_prime = point_mul(r0, SECP_G)
        assert r_prime is not None
        r_comb = point_add(r_prime, adaptor_point)
        if r_comb is not None and r_comb[1] % 2 == 0:
            rx = r_comb[0].to_bytes(32, "big")
            e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % SECP_N
            s_adapt = (r0 + e * d) % SECP_N
            return r_prime, s_adapt
    raise RuntimeError("failed to find even-Y combined nonce point")


def adaptor_preverify(pub32: bytes, msg32: bytes, adaptor_point: tuple[int, int], r_prime: tuple[int, int], s_adapt: int) -> bool:
    """Verify adaptor pre-signature without knowing secret adaptor scalar t."""
    if not (0 <= s_adapt < SECP_N):
        return False
    pt = lift_x(pub32)
    r_comb = point_add(r_prime, adaptor_point)
    if r_comb is None or r_comb[1] % 2 != 0:
        return False
    rx = r_comb[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg32), "big") % SECP_N
    lhs = point_mul(s_adapt, SECP_G)
    rhs = point_add(r_prime, point_mul(e, pt))
    return lhs == rhs


def adaptor_complete(r_prime: tuple[int, int], s_adapt: int, adaptor_scalar: int) -> bytes:
    """Complete adaptor pre-signature using secret scalar t to emit standard 64-byte BIP-340 sig."""
    t_pt = point_mul(adaptor_scalar, SECP_G)
    assert t_pt is not None
    r_comb = point_add(r_prime, t_pt)
    assert r_comb is not None and r_comb[1] % 2 == 0
    s_final = (s_adapt + adaptor_scalar) % SECP_N
    return r_comb[0].to_bytes(32, "big") + s_final.to_bytes(32, "big")


def adaptor_extract(sig64: bytes, s_adapt: int) -> int:
    """Extract secret adaptor scalar t from on-chain BIP-340 sig and known s_adapt."""
    s_final = int.from_bytes(sig64[32:], "big")
    return (s_final - s_adapt) % SECP_N


def taproot_single_use_seal(internal_pub32: bytes, commitment32: bytes) -> tuple[bytes, int]:
    """BIP-341 Taproot tweak Q = P + tagged_hash('TapTweak', P || commitment) * G."""
    assert len(internal_pub32) == 32 and len(commitment32) == 32
    p_pt = lift_x(internal_pub32)
    t = int.from_bytes(tagged_hash("TapTweak", internal_pub32 + commitment32), "big")
    assert 1 <= t < SECP_N
    q_pt = point_add(p_pt, point_mul(t, SECP_G))
    assert q_pt is not None
    return q_pt[0].to_bytes(32, "big"), (q_pt[1] % 2)


# ============================================================================
# 2. HKDF-SHA256 & Pure-Python RFC 8439 ChaCha20-Poly1305 AEAD
# ============================================================================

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


def _qround(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    state = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = state[:]
    for _ in range(10):
        _qround(w, 0, 4, 8, 12)
        _qround(w, 1, 5, 9, 13)
        _qround(w, 2, 6, 10, 14)
        _qround(w, 3, 7, 11, 15)
        _qround(w, 0, 5, 10, 15)
        _qround(w, 1, 6, 11, 12)
        _qround(w, 2, 7, 8, 13)
        _qround(w, 3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + state[i]) & 0xFFFFFFFF) for i in range(16)))


def _chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _chacha20_block(key, counter + (i // 64), nonce)
        chunk = data[i : i + 64]
        for j, b in enumerate(chunk):
            out[i + j] = b ^ ks[j]
    return bytes(out)


def _poly1305_mac(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key[16:32], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        blk = msg[i : i + 16]
        n = int.from_bytes(blk + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _pad16(x: bytes) -> bytes:
    rem = len(x) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_seal(key32: bytes, nonce12: bytes, plaintext: bytes, aad: bytes) -> bytes:
    otk = _chacha20_block(key32, 0, nonce12)[:32]
    ct = _chacha20_xor(key32, 1, nonce12, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(otk, mac_data)
    return ct + tag


def aead_open(key32: bytes, nonce12: bytes, ciphertext_and_tag: bytes, aad: bytes) -> bytes | None:
    if len(ciphertext_and_tag) < 16:
        return None
    ct, tag = ciphertext_and_tag[:-16], ciphertext_and_tag[-16:]
    otk = _chacha20_block(key32, 0, nonce12)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(tag, expected):
        return None
    return _chacha20_xor(key32, 1, nonce12, ct)


# ============================================================================
# 3. Domain-Separated Merkle Tree, Canary Sanitizer & QWork-Style Stamp
# ============================================================================

CANARY_CODEPOINTS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff", "\u2060", "\u00ad"})
TAG_LEAF = b"\x00"
TAG_NODE = b"\x01"
MAX_COVENANT_X = 80  # Matches graph/covenant.py MAX_X = 80 (65B internal node fits!)


def detect_canaries(text: str) -> list[str]:
    found = sorted({f"U+{ord(ch):04X}" for ch in text if ch in CANARY_CODEPOINTS})
    return found


def merkle_leaf(raw: bytes) -> bytes:
    return _sha256(TAG_LEAF + raw)


def merkle_parent_preimage(left: bytes, right: bytes) -> bytes:
    pre = TAG_NODE + left + right
    assert len(pre) == 65 <= MAX_COVENANT_X
    return pre


def build_merkle_tree(chunks: list[bytes]) -> tuple[bytes, list[bytes], list[tuple[bytes, bytes]]]:
    """Returns (root, leaf_hashes, internal_node_preimages_and_digests)."""
    assert len(chunks) >= 1
    leaves = [merkle_leaf(c) for c in chunks]
    level = leaves[:]
    internal_pairs: list[tuple[bytes, bytes]] = []
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            pre = merkle_parent_preimage(left, right)
            dig = _sha256(pre)
            internal_pairs.append((pre, dig))
            nxt.append(dig)
        level = nxt
    return level[0], leaves, internal_pairs


def merkle_proof(leaves: list[bytes], index: int) -> list[tuple[str, bytes]]:
    """Returns sibling path as list of ('L'|'R', sibling_hash)."""
    assert 0 <= index < len(leaves)
    proof: list[tuple[str, bytes]] = []
    level = leaves[:]
    idx = index
    while len(level) > 1:
        if idx % 2 == 0:
            sib = level[idx + 1] if idx + 1 < len(level) else level[idx]
            proof.append(("R", sib))
        else:
            sib = level[idx - 1]
            proof.append(("L", sib))
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_sha256(merkle_parent_preimage(left, right)))
        level = nxt
        idx //= 2
    return proof


def verify_merkle_proof(leaf_hash: bytes, proof: list[tuple[str, bytes]], root: bytes) -> bool:
    cur = leaf_hash
    for side, sib in proof:
        if side == "R":
            cur = _sha256(merkle_parent_preimage(cur, sib))
        elif side == "L":
            cur = _sha256(merkle_parent_preimage(sib, cur))
        else:
            return False
    return cur == root


def _leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def mine_dossier_work(pid: bytes, corpus_root: bytes, min_bits: int = 12) -> dict[str, Any]:
    """Single-use anti-spam work proof (mirrors graph/protocol.py qwg/post-work/1)."""
    challenge = _sha256(b"rwu/v1/work:" + pid + corpus_root)
    for nonce in range(1_000_000):
        dig = _sha256(challenge + nonce.to_bytes(8, "little"))
        bits = _leading_zero_bits(dig)
        if bits >= min_bits:
            return {
                "schema": "rwu/v1/work",
                "nonce": nonce,
                "min_zero_bits": min_bits,
                "leading_zero_bits": bits,
                "work_hex": dig.hex(),
            }
    raise RuntimeError("work search exhausted")


def verify_dossier_work(pid: bytes, corpus_root: bytes, proof: dict[str, Any], min_bits: int = 12) -> bool:
    challenge = _sha256(b"rwu/v1/work:" + pid + corpus_root)
    dig = _sha256(challenge + int(proof["nonce"]).to_bytes(8, "little"))
    return dig.hex() == proof["work_hex"] and _leading_zero_bits(dig) >= min_bits


# ============================================================================
# 4. Leanify/1 Parity: Redaction-Conservation Predicate, Hash-Linked Ledger, Custody Gate
# ============================================================================

LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


@dataclass(frozen=True)
class RedactionPolicy:
    policy_id: str
    allowed_tags: tuple[str, ...]
    max_redacted_ratio: float
    transport: str  # explicit "tor" | "clearnet" | "unspecified" (spec/06)
    require_canary_strip: bool = True

    def digest(self) -> bytes:
        return _sha256(
            canonical_json(
                {
                    "policy_id": self.policy_id,
                    "allowed_tags": list(self.allowed_tags),
                    "max_redacted_ratio": self.max_redacted_ratio,
                    "transport": self.transport,
                    "require_canary_strip": self.require_canary_strip,
                }
            )
        )


def check_redaction_warrant(
    policy: RedactionPolicy,
    total_chunks: int,
    total_bytes: int,
    expected_root: bytes,
    entries: list[dict[str, Any]],
    citations: list[dict[str, Any]],
) -> tuple[bool, str, dict[str, Any]]:
    """Deterministic finite predicate (mirrors Leanify/1 `by decide` derived[S])."""
    if policy.transport not in ("tor", "clearnet"):
        return False, "transport_unspecified_or_invalid", {}
    if len(entries) != total_chunks:
        return False, "chunk_count_not_conserved", {}

    leaf_hashes: list[bytes] = []
    byte_sum = 0
    redacted_count = 0

    for expected_idx, entry in enumerate(entries):
        if entry.get("index") != expected_idx:
            return False, "index_order_violation", {}
        mode = entry.get("mode")
        declared_len = entry.get("byte_len")
        declared_hash_hex = entry.get("sha256")
        if not isinstance(declared_len, int) or declared_len <= 0:
            return False, "invalid_byte_len", {}
        try:
            declared_hash = bytes.fromhex(declared_hash_hex)
        except (TypeError, ValueError):
            return False, "invalid_leaf_hash", {}
        if len(declared_hash) != 32:
            return False, "invalid_leaf_hash_len", {}

        if mode == "VISIBLE":
            pt = entry.get("plaintext")
            if not isinstance(pt, str):
                return False, "visible_missing_plaintext", {}
            raw = pt.encode("utf-8")
            if len(raw) != declared_len:
                return False, "visible_len_mismatch", {}
            if merkle_leaf(raw) != declared_hash:
                return False, "visible_hash_mismatch", {}
            if policy.require_canary_strip and detect_canaries(pt):
                return False, "canary_leaked_in_visible_chunk", {}
        elif mode == "REDACTED":
            if entry.get("plaintext") is not None:
                return False, "redacted_contains_plaintext", {}
            tag = entry.get("policy_tag")
            if tag not in policy.allowed_tags:
                return False, "disallowed_redaction_tag", {}
            redacted_count += 1
        else:
            return False, "unknown_entry_mode", {}

        byte_sum += declared_len
        leaf_hashes.append(declared_hash)

    if byte_sum != total_bytes:
        return False, "byte_conservation_failed", {}
    if (redacted_count / total_chunks) > policy.max_redacted_ratio:
        return False, "redaction_ratio_exceeded", {}

    # Recompute Merkle root solely from leaf digests
    level = leaf_hashes[:]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_sha256(merkle_parent_preimage(left, right)))
        level = nxt
    if level[0] != expected_root:
        return False, "merkle_root_mismatch", {}

    # Citation soundness: every cited claim must reference an existing committed leaf
    for cite in citations:
        idx = cite.get("leaf_index")
        kind = cite.get("ref_kind")
        if not isinstance(idx, int) or not (0 <= idx < total_chunks):
            return False, "citation_out_of_bounds", {}
        if kind == "QUOTE" and entries[idx]["mode"] != "VISIBLE":
            return False, "quote_cites_redacted_leaf", {}
        if kind == "SEALED_REF" and entries[idx]["mode"] != "REDACTED":
            return False, "sealed_ref_cites_visible_leaf", {}
        if kind not in ("QUOTE", "SEALED_REF"):
            return False, "invalid_citation_kind", {}

    verdict = {
        "kind": "derived",
        "axioms_sha256": policy.digest().hex(),
        "policy_id": policy.policy_id,
        "transport": policy.transport,
        "corpus_root": expected_root.hex(),
        "total_chunks": total_chunks,
        "redacted_chunks": redacted_count,
        "total_bytes": total_bytes,
        "citations_checked": len(citations),
        "non_claims": [
            "proves_redaction_conservation_and_merkle_inclusion_only",
            "does_not_prove_real_world_authenticity_without_dkim_or_external_sig",
        ],
    }
    return True, "ok", verdict


class VerdictLedger:
    """Hash-linked verdict ledger matching leanify/rails/ledger.py E_0 -> E_{n+1}."""

    def __init__(self, pins_digest: bytes, firmware_hash: bytes) -> None:
        self.e0 = _sha256(b"LEANIFY1_E0\x00" + LEAN_GITHASH.encode("ascii") + b"\x00" + pins_digest + firmware_hash)
        self.head = self.e0
        self.entries: list[dict[str, Any]] = []

    def append(self, verdict: dict[str, Any]) -> bytes:
        payload = canonical_json(verdict)
        nxt = _sha256(self.head + payload)
        self.entries.append(
            {
                "index": len(self.entries) + 1,
                "prev_hash": self.head.hex(),
                "payload_bytes_hex": payload.hex(),
                "head_hash": nxt.hex(),
                "verdict": verdict,
            }
        )
        self.head = nxt
        return self.head

    def replay(self) -> tuple[bool, bytes]:
        cur = self.e0
        for i, entry in enumerate(self.entries, start=1):
            if entry["index"] != i or entry["prev_hash"] != cur.hex():
                return False, cur
            payload = bytes.fromhex(entry["payload_bytes_hex"])
            if canonical_json(entry["verdict"]) != payload:
                return False, cur
            cur = _sha256(cur + payload)
            if cur.hex() != entry["head_hash"]:
                return False, cur
        return True, cur


def check_custody_gate(pub32: bytes, sig64: bytes, signed_bytes: bytes, warrant_hash: bytes) -> bool:
    """Host publishes/signs only if warrant_hash is embedded in signed_bytes AND BIP-340 verifies."""
    if len(warrant_hash) != 32:
        return False
    in_bytes = (warrant_hash in signed_bytes) or (warrant_hash.hex().encode("ascii") in signed_bytes.lower())
    if not in_bytes:
        return False
    return bip340_verify(pub32, sig64, signed_bytes)


# ============================================================================
# 5. Qwencoin v3/P2A Self-Slashing Covenants & A+2-of-3(W) Zero-Theft Burn Vault
# ============================================================================

TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"


def covenant_head_msg(epoch: int, root: bytes) -> bytes:
    assert len(root) == 32
    return TAG_HEAD + epoch.to_bytes(8, "big") + root


def covenant_hash_msg(x: bytes, y: bytes) -> bytes:
    assert len(y) == 32 and len(x) <= MAX_COVENANT_X
    return TAG_HASH + y + x


@dataclass
class V3P2ABond:
    """Models graph/covenant.py upgraded to TRUC version=3 + 0-sat P2A anchor (zero bricking)."""

    pid: bytes
    own: bytes
    amount_sats: int
    delay_blocks: int = 144
    tx_version: int = 3
    has_p2a_anchor: bool = True
    burned_sats: int = 0
    status: str = "LOCKED"

    def slash_equiv(self, epoch: int, root_a: bytes, sig_a: bytes, root_b: bytes, sig_b: bytes) -> bool:
        """Consensus leaf: OP_CAT + OP_CHECKSIGFROMSTACK + OP_CHECKTEMPLATEVERIFY -> OP_RETURN burn."""
        if self.status != "LOCKED" or len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
            return False
        ok_a = bip340_verify(self.pid, sig_a, covenant_head_msg(epoch, root_a))
        ok_b = bip340_verify(self.pid, sig_b, covenant_head_msg(epoch, root_b))
        if ok_a and ok_b:
            self.burned_sats = self.amount_sats  # 100% burned; CPFP fee paid via 0-sat P2A anchor
            self.status = "BURNED_EQUIV"
            return True
        return False

    def slash_lie(self, x: bytes, y: bytes, sig: bytes) -> bool:
        """Consensus leaf: OP_SHA256 + OP_CHECKSIGFROMSTACK + OP_CAT + CTV -> OP_RETURN burn."""
        if self.status != "LOCKED" or len(y) != 32 or len(x) > MAX_COVENANT_X:
            return False
        if _sha256(x) == y:
            return False  # Claim was truthful; slash rejected!
        if bip340_verify(self.pid, sig, covenant_hash_msg(x, y)):
            self.burned_sats = self.amount_sats
            self.status = "BURNED_LIE"
            return True
        return False


@dataclass
class ZeroTheftBurnVault:
    """A + 2-of-3(W) v3/P2A burn vault: watchtowers can ONLY burn on fraud, never steal."""

    seller_pub: bytes
    watchtower_pubs: tuple[bytes, bytes, bytes]
    collateral_sats: int
    status: str = "LOCKED"
    burned_sats: int = 0

    def burn_on_ciphertext_fraud(
        self,
        offer_digest: bytes,
        watchtower_sigs: list[tuple[bytes, bytes]],
    ) -> bool:
        if self.status != "LOCKED":
            return False
        burn_msg = b"RWU1/BURN_FRAUD:" + offer_digest
        valid_signers: set[bytes] = set()
        for pub, sig in watchtower_sigs:
            if pub in self.watchtower_pubs and bip340_verify(pub, sig, burn_msg):
                valid_signers.add(pub)
        if len(valid_signers) >= 2:
            self.burned_sats = self.collateral_sats
            self.status = "BURNED_CT_FRAUD"
            return True
        return False


# ============================================================================
# 6. V' Mutation: Dead-Man's Preimage-Bounty (CSV + OP_SHA256)
# ============================================================================

@dataclass
class DeadMansPreimageBounty:
    source_pub: bytes
    key_hash: bytes  # SHA256(k)
    csv_delay_blocks: int
    bounty_sats: int
    utxo_age_blocks: int = 0
    released_key: bytes | None = None
    status: str = "ARMED"

    def refresh_heartbeat(self, source_sig: bytes, nonce: int) -> bool:
        if self.status != "ARMED":
            return False
        msg = b"RWU1/HEARTBEAT:" + self.key_hash + nonce.to_bytes(8, "big")
        if not bip340_verify(self.source_pub, source_sig, msg):
            return False
        self.utxo_age_blocks = 0  # Rolled into fresh single-use Taproot seal
        return True

    def claim_deadman_release(self, preimage_k: bytes) -> bool:
        """Tapscript: <csv_delay> OP_CHECKSEQUENCEVERIFY OP_DROP OP_SHA256 <key_hash> OP_EQUALVERIFY."""
        if self.status != "ARMED":
            return False
        if self.utxo_age_blocks < self.csv_delay_blocks:
            return False
        if _sha256(preimage_k) != self.key_hash:
            return False
        self.released_key = preimage_k
        self.status = "RELEASED_ON_CHAIN"
        return True


# ============================================================================
# 7. End-to-End Execution & Self-Check Assertions
# ============================================================================

def main() -> int:
    t0 = time.perf_counter()

    # Deterministic test identities (in-memory only)
    src_sec, src_pub = keypair_from_seed(b"whistleblower-source")
    own_sec, own_pub = keypair_from_seed(b"whistleblower-own")
    wt_keys = [keypair_from_seed(f"watchtower-{i}".encode()) for i in range(3)]
    seal_internal_sec, seal_internal_pub = keypair_from_seed(b"taproot-seal-internal")
    _ = (own_sec, seal_internal_sec)  # unused in spend-only assertions

    # --- STAGE 1: Air-Gapped Forensic Corpus + Canary Isolation + Merkle Tree ---
    raw_chunks_text = [
        "DKIM-Signature: v=1; a=rsa-sha256; d=megacorp.example; bh=4f9a...; From: treasury@megacorp.example",
        "SUBJECT: Q3 Off-Book Liquidity Routing. Summary: USD 14.2M routed via Shell Entity Kestrel Ltd.",
        "WIRE_REF: SWIFT KESTKY2X ACCT 00918472194 AMOUNT 14200000 USD VALUE_DATE 2026-09-14",
        "EMPLOYEE_PII: Prepared by Jane Doe (EMP-44912, desk ext 8821) for internal review.",
        "CANARY_TRAP: Notice\u200b subtle watermark\u200b injected per recipient copy ID 7731.",
        "AUDIT_NOTE: Board audit committee was not copied on transfers exceeding USD 10M threshold.",
    ]
    raw_chunks = [s.encode("utf-8") for s in raw_chunks_text]
    total_bytes = sum(len(b) for b in raw_chunks)
    corpus_root, leaves, internal_nodes = build_merkle_tree(raw_chunks)

    # Confirm deterministic canary sanitizer caught chunk #4
    assert detect_canaries(raw_chunks_text[4]) == ["U+200B"]
    assert detect_canaries(raw_chunks_text[1]) == []
    assert all(len(pre) == 65 <= MAX_COVENANT_X for pre, _ in internal_nodes)

    # Build redacted dossier: chunks 0, 1, 5 VISIBLE; chunks 2 (WIRE_REF), 3 (PII), 4 (CANARY) REDACTED
    dossier_entries: list[dict[str, Any]] = [
        {"index": 0, "mode": "VISIBLE", "byte_len": len(raw_chunks[0]), "sha256": leaves[0].hex(), "plaintext": raw_chunks_text[0]},
        {"index": 1, "mode": "VISIBLE", "byte_len": len(raw_chunks[1]), "sha256": leaves[1].hex(), "plaintext": raw_chunks_text[1]},
        {"index": 2, "mode": "REDACTED", "byte_len": len(raw_chunks[2]), "sha256": leaves[2].hex(), "plaintext": None, "policy_tag": "WIRE_REF"},
        {"index": 3, "mode": "REDACTED", "byte_len": len(raw_chunks[3]), "sha256": leaves[3].hex(), "plaintext": None, "policy_tag": "PII"},
        {"index": 4, "mode": "REDACTED", "byte_len": len(raw_chunks[4]), "sha256": leaves[4].hex(), "plaintext": None, "policy_tag": "CANARY"},
        {"index": 5, "mode": "VISIBLE", "byte_len": len(raw_chunks[5]), "sha256": leaves[5].hex(), "plaintext": raw_chunks_text[5]},
    ]
    citations = [
        {"claim": "DKIM-signed email originates from megacorp.example treasury", "leaf_index": 0, "ref_kind": "QUOTE"},
        {"claim": "USD 14.2M routed via Kestrel Ltd", "leaf_index": 1, "ref_kind": "QUOTE"},
        {"claim": "Exact SWIFT/account reference sealed pending PTLC unseal", "leaf_index": 2, "ref_kind": "SEALED_REF"},
        {"claim": "Board audit committee omitted", "leaf_index": 5, "ref_kind": "QUOTE"},
    ]

    work_stamp = mine_dossier_work(src_pub, corpus_root, min_bits=12)
    assert verify_dossier_work(src_pub, corpus_root, work_stamp, min_bits=12)

    # --- STAGE 2: Leanify/1 Redaction-Conservation Warrant, Ledger & Custody Gate ---
    policy = RedactionPolicy(
        policy_id="rwu-whistle-policy-v1",
        allowed_tags=("PII", "CANARY", "WIRE_REF", "METADATA"),
        max_redacted_ratio=0.60,
        transport="tor",
        require_canary_strip=True,
    )
    ok, reason, verdict = check_redaction_warrant(
        policy, len(raw_chunks), total_bytes, corpus_root, dossier_entries, citations
    )
    assert ok and reason == "ok", f"expected valid warrant, got {reason}"

    # Negative warrant checks (must fail closed!)
    bad_transport_policy = RedactionPolicy("p", ("PII",), 0.6, transport="unspecified")
    ok_bad, r_bad, _ = check_redaction_warrant(bad_transport_policy, len(raw_chunks), total_bytes, corpus_root, dossier_entries, citations)
    assert not ok_bad and r_bad == "transport_unspecified_or_invalid"

    # Negative check: leaking canary chunk #4 as VISIBLE must fail!
    leaked_canary_entries = [dict(e) for e in dossier_entries]
    leaked_canary_entries[4] = {"index": 4, "mode": "VISIBLE", "byte_len": len(raw_chunks[4]), "sha256": leaves[4].hex(), "plaintext": raw_chunks_text[4]}
    ok_can, r_can, _ = check_redaction_warrant(policy, len(raw_chunks), total_bytes, corpus_root, leaked_canary_entries, citations)
    assert not ok_can and r_can == "canary_leaked_in_visible_chunk"

    # Negative check: silent page drop fails conservation!
    ok_drop, r_drop, _ = check_redaction_warrant(policy, len(raw_chunks), total_bytes, corpus_root, dossier_entries[:-1], citations)
    assert not ok_drop and r_drop == "chunk_count_not_conserved"

    # Negative check: LLM fabricating QUOTE pointing to REDACTED leaf fails!
    bad_cites = [{"claim": "Fabricated quote", "leaf_index": 2, "ref_kind": "QUOTE"}]
    ok_cite, r_cite, _ = check_redaction_warrant(policy, len(raw_chunks), total_bytes, corpus_root, dossier_entries, bad_cites)
    assert not ok_cite and r_cite == "quote_cites_redacted_leaf"

    # Hash-linked Verdict Ledger E_0 -> E_1 -> replay check
    pins_digest = _sha256(b"leanify/fw/lk_pins.h:v4.36.0")
    fw_hash = _sha256(b"leanify/fw/lk_dyn.elf:nanoda-0.4.17")
    ledger = VerdictLedger(pins_digest, fw_hash)
    warrant_head = ledger.append(verdict)
    replay_ok, replay_head = ledger.replay()
    assert replay_ok and replay_head == warrant_head

    # Custody gate: host signs dossier manifest ONLY with warrant_head embedded
    dossier_manifest = canonical_json(
        {
            "v": "rwu/v1",
            "corpus_root": corpus_root.hex(),
            "warrant_head": warrant_head.hex(),
            "policy_sha256": policy.digest().hex(),
            "work_hex": work_stamp["work_hex"],
        }
    )
    manifest_sig = bip340_sign(src_sec, dossier_manifest)
    assert check_custody_gate(src_pub, manifest_sig, dossier_manifest, warrant_head)
    assert not check_custody_gate(src_pub, manifest_sig, dossier_manifest, _sha256(b"wrong-warrant"))

    # --- STAGE 3: Bitcoin L1 Single-Use Taproot Seal + OP_RETURN Anchor ---
    c_dossier = _sha256(b"RWU1/DOSSIER:" + corpus_root + warrant_head + policy.digest())
    op_return_payload = b"RWU1" + c_dossier
    assert len(op_return_payload) == 36 <= 80
    seal_q_x, seal_parity = taproot_single_use_seal(seal_internal_pub, c_dossier)
    seal_q_tampered, _ = taproot_single_use_seal(seal_internal_pub, _sha256(b"tampered"))
    assert seal_q_x != seal_q_tampered

    # --- STAGE 4: Crowdfunded SIGHASH_SINGLE|ANYONECANPAY Bounty + BIP-340 PTLC Unseal ---
    # Three independent funders pool inputs without knowing each other
    bounty_contributions = [
        {"funder": "Newsroom_A", "sighash": "SIGHASH_SINGLE|ANYONECANPAY", "sats": 40_000},
        {"funder": "OSINT_Collective_B", "sighash": "SIGHASH_SINGLE|ANYONECANPAY", "sats": 35_000},
        {"funder": "Watchdog_C", "sighash": "SIGHASH_SINGLE|ANYONECANPAY", "sats": 25_000},
    ]
    bounty_total_sats = sum(c["sats"] for c in bounty_contributions)
    assert bounty_total_sats == 100_000

    # Source prepares ephemeral adaptor secret t_2 and AEAD ciphertext for redacted leaf #2 (WIRE_REF)
    target_idx = 2
    t_2 = int.from_bytes(_sha256(b"ephemeral-adaptor-leaf-2"), "big") % SECP_N
    assert 1 <= t_2 < SECP_N
    T_2 = point_mul(t_2, SECP_G)
    assert T_2 is not None

    k_2 = hkdf_sha256(
        ikm=t_2.to_bytes(32, "big"),
        salt=corpus_root,
        info=b"rwu/v1/unseal:" + target_idx.to_bytes(4, "big"),
        length=32,
    )
    nonce_2 = _sha256(b"nonce:" + corpus_root + target_idx.to_bytes(4, "big"))[:12]
    aad_2 = corpus_root + target_idx.to_bytes(4, "big") + leaves[target_idx]
    proof_2 = merkle_proof(leaves, target_idx)
    unseal_bundle = canonical_json(
        {
            "leaf_index": target_idx,
            "plaintext": raw_chunks_text[target_idx],
            "merkle_proof": [[side, h.hex()] for side, h in proof_2],
        }
    )
    ct_2 = aead_seal(k_2, nonce_2, unseal_bundle, aad_2)

    # PTLC settlement sighash bound to the crowdfunded output paying source
    ptlc_sighash = _sha256(b"BTC/TAPROOT/SIGHASH:" + corpus_root + bounty_total_sats.to_bytes(8, "big") + T_2[0].to_bytes(32, "big"))
    r_prime, s_adapt = adaptor_presign(src_sec, ptlc_sighash, T_2)

    # Buyers verify adaptor pre-sig BEFORE funding/broadcasting settlement
    assert adaptor_preverify(src_pub, ptlc_sighash, T_2, r_prime, s_adapt)
    assert not adaptor_preverify(src_pub, _sha256(b"wrong-tx"), T_2, r_prime, s_adapt)

    # Source claims 100,000 sats on-chain by completing sig_final = (x(R_prime + T_2), s_adapt + t_2 mod N)
    sig_final = adaptor_complete(r_prime, s_adapt, t_2)
    assert bip340_verify(src_pub, sig_final, ptlc_sighash), "completed adaptor sig must pass standard BIP-340 verify!"

    # Buyers watch on-chain sig_final, algebraically extract t_2, derive k_2, decrypt leaf #2 & verify Merkle proof!
    t_2_extracted = adaptor_extract(sig_final, s_adapt)
    assert t_2_extracted == t_2
    k_2_extracted = hkdf_sha256(
        ikm=t_2_extracted.to_bytes(32, "big"),
        salt=corpus_root,
        info=b"rwu/v1/unseal:" + target_idx.to_bytes(4, "big"),
        length=32,
    )
    pt_bundle_bytes = aead_open(k_2_extracted, nonce_2, ct_2, aad_2)
    assert pt_bundle_bytes is not None
    unsealed = json.loads(pt_bundle_bytes.decode("utf-8"))
    unsealed_leaf_hash = merkle_leaf(unsealed["plaintext"].encode("utf-8"))
    assert unsealed_leaf_hash == leaves[target_idx]
    parsed_proof = [(side, bytes.fromhex(h_hex)) for side, h_hex in unsealed["merkle_proof"]]
    assert verify_merkle_proof(unsealed_leaf_hash, parsed_proof, corpus_root)
    assert "SWIFT KESTKY2X" in unsealed["plaintext"]

    # --- STAGE 5: Self-Slashing v3/P2A Covenants (equiv, <=80B lie) & A+2-of-3(W) Burn Vault ---
    # 5A. Equivocation slash (two conflicting corpus roots in same epoch)
    bond_equiv = V3P2ABond(pid=src_pub, own=own_pub, amount_sats=500_000)
    epoch = 42
    root_alt = _sha256(b"altered-dossier-for-newsroom-B")
    sig_head_a = bip340_sign(src_sec, covenant_head_msg(epoch, corpus_root))
    sig_head_b = bip340_sign(src_sec, covenant_head_msg(epoch, root_alt))
    assert bond_equiv.slash_equiv(epoch, corpus_root, sig_head_a, root_alt, sig_head_b)
    assert bond_equiv.status == "BURNED_EQUIV" and bond_equiv.burned_sats == 500_000

    # 5B. Consensus lie slash on a 65-byte Merkle internal node (<= 80B MAX_COVENANT_X!)
    bond_lie = V3P2ABond(pid=src_pub, own=own_pub, amount_sats=500_000)
    node_preimage_65b, true_parent_hash = internal_nodes[0]
    fake_parent_hash = _sha256(b"fabricated-merkle-parent")
    sig_truth = bip340_sign(src_sec, covenant_hash_msg(node_preimage_65b, true_parent_hash))
    assert not bond_lie.slash_lie(node_preimage_65b, true_parent_hash, sig_truth), "truthful attest must not slash"
    sig_lie = bip340_sign(src_sec, covenant_hash_msg(node_preimage_65b, fake_parent_hash))
    assert bond_lie.slash_lie(node_preimage_65b, fake_parent_hash, sig_lie)
    assert bond_lie.status == "BURNED_LIE" and bond_lie.burned_sats == 500_000

    # 5C. Zero-theft A + 2-of-3(W) burn vault on corrupted PTLC ciphertext fraud
    bad_ct = bytearray(ct_2)
    bad_ct[0] ^= 0xFF  # Seller delivered garbage ciphertext under T_2
    decrypted_bad = aead_open(k_2_extracted, nonce_2, bytes(bad_ct), aad_2)
    assert decrypted_bad is None  # Deterministic fraud detected by watchtowers!
    vault = ZeroTheftBurnVault(
        seller_pub=src_pub,
        watchtower_pubs=(wt_keys[0][1], wt_keys[1][1], wt_keys[2][1]),
        collateral_sats=250_000,
    )
    offer_digest = _sha256(b"RWU1/OFFER:" + corpus_root + bytes(bad_ct))
    burn_msg = b"RWU1/BURN_FRAUD:" + offer_digest
    wt_sigs = [
        (wt_keys[0][1], bip340_sign(wt_keys[0][0], burn_msg)),
        (wt_keys[2][1], bip340_sign(wt_keys[2][0], burn_msg)),
    ]
    assert vault.burn_on_ciphertext_fraud(offer_digest, wt_sigs)
    assert vault.status == "BURNED_CT_FRAUD" and vault.burned_sats == 250_000

    # --- STAGE 6: V' Mutation (Dead-Man's Preimage-Bounty & Duress Canary) ---
    archive_key = _sha256(b"full-corpus-deadman-archive-key")
    archive_nonce = _sha256(b"deadman-nonce")[:12]
    archive_aad = b"RWU1/DEADMAN:" + corpus_root
    archive_ct = aead_seal(archive_key, archive_nonce, canonical_json(raw_chunks_text), archive_aad)
    deadman = DeadMansPreimageBounty(
        source_pub=src_pub,
        key_hash=_sha256(archive_key),
        csv_delay_blocks=4320,  # ~30 days on Bitcoin L1
        bounty_sats=200_000,
    )
    deadman.utxo_age_blocks = 2000
    assert not deadman.claim_deadman_release(archive_key), "cannot release before CSV expiry"
    hb_sig = bip340_sign(src_sec, b"RWU1/HEARTBEAT:" + deadman.key_hash + (1).to_bytes(8, "big"))
    assert deadman.refresh_heartbeat(hb_sig, 1) and deadman.utxo_age_blocks == 0

    # Source vanishes -> 4320 blocks elapse -> release bounty exposes archive_key on Bitcoin L1
    deadman.utxo_age_blocks = 4320
    assert not deadman.claim_deadman_release(_sha256(b"wrong-key"))
    assert deadman.claim_deadman_release(archive_key)
    assert deadman.status == "RELEASED_ON_CHAIN" and deadman.released_key == archive_key
    recovered_archive = aead_open(deadman.released_key, archive_nonce, archive_ct, archive_aad)
    assert recovered_archive is not None
    recovered_chunks = [s.encode("utf-8") for s in json.loads(recovered_archive.decode("utf-8"))]
    recovered_root, _, _ = build_merkle_tree(recovered_chunks)
    assert recovered_root == corpus_root

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    summary = {
        "cell_id": "h1_v3",
        "rail": "Blackline Notary (rwu/v1)",
        "status": "ALL_ASSERTIONS_PASSED",
        "elapsed_ms": round(elapsed_ms, 2),
        "corpus_chunks": len(raw_chunks),
        "corpus_root": corpus_root.hex()[:16] + "...",
        "warrant_head": warrant_head.hex()[:16] + "...",
        "taproot_seal_q_x": seal_q_x.hex()[:16] + "...",
        "taproot_seal_parity": seal_parity,
        "op_return_bytes": len(op_return_payload),
        "ptlc_bounty_sats": bounty_total_sats,
        "ptlc_extracted_matches": t_2_extracted == t_2,
        "covenant_slashes": {
            "equiv_burned_sats": bond_equiv.burned_sats,
            "lie_65b_merkle_burned_sats": bond_lie.burned_sats,
            "vault_2of3_ct_fraud_burned_sats": vault.burned_sats,
        },
        "v_prime_deadman_status": deadman.status,
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
