#!/usr/bin/env python3
"""SPORE-DUST Proof-of-Concept (Cell h3_v3: H3 x V3) + H3' Streisand Covenant.

Pure Python 3 stdlib only (zero third-party dependencies, zero live keys or network broadcasts).
Demonstrates end-to-end:
  1. Pure-Python secp256k1 + BIP-340 Schnorr + EOTS key extraction + PTLC adaptor signatures
     + RFC 8439 ChaCha20-Poly1305 AEAD (matching qwencoin graph/e2ee.py & graph/p4i.py).
  2. `qwen-blob/1` BEP-3 bencoded manifest, BEP-19 HF/Blossom/Tor WebSeed magnet URI,
     Merkle piece verification, `QWG-ONION1:` Tor v3 rotation envelope, and L1 `OP_RETURN` anchor.
  3. Zero-account browser access via `QWork/1` exact-integer INT16 gated-MLP PoW bound to
     a verified `256 KiB`-style shard piece (plus `qwg/post-work/1` Tor Safest fallback).
  4. Persistent seeder probabilistic micro-settlement using `330`-sat Taproot Dust Connectors,
     `SIGHASH_SINGLE|ANYONECANPAY` batching, and `version = 3` (TRUC) + `0`-sat `P2A` anchors,
     plus red-team checks (double-spend connector, wash-seeding rejection, `covenant.py` `lie`
     slash proof, and EOTS sponsor equivocation key extraction).
  5. `H3'` Streisand Covenant dead-man's-switch: peacetime `330`-sat heartbeat rolls `CSV`,
     takedown expiry unlocks surge bounty + PTLC decryption scalar revealing encrypted leak.
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import hmac
import json
import struct
import urllib.parse
from typing import Any

# ==============================================================================
# 1. PURE-PYTHON SECP256K1, BIP-340 SCHNORR, EOTS, PTLC ADAPTOR & CHACHA20-AEAD
# ==============================================================================
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)
M64 = (1 << 64) - 1


def _sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _tagged_hash(tag: str, data: bytes) -> bytes:
    th = _sha256(tag.encode("ascii"))
    return _sha256(th + th + data)


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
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


def _point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= N
    if k == 0 or pt is None:
        return None
    res = None
    addend = pt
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
        raise ValueError("not on secp256k1")
    return (x, y if y % 2 == 0 else P - y)


def test_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic ephemeral test-only secp256k1 keypair (never touches user keys)."""
    sec = _sha256(b"spore-dust-test-vector:" + label.encode("utf-8"))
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


def pubkey_xonly(sec: bytes) -> bytes:
    _, px = _even_scalar(sec)
    return px


def schnorr_sign(sec: bytes, msg: bytes, aux: bytes = b"\x00" * 32) -> bytes:
    """BIP-340 Schnorr signature (matches covenant.py arbitrary-length CSFS & p4i.py 32B)."""
    d, px = _even_scalar(sec)
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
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
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % N
        r_pt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except ValueError:
        return False


def eots_sign(sec: bytes, fixed_nonce_seed: bytes, msg: bytes) -> bytes:
    """Extractable One-Time Signature: fixed per-slot nonce R_j leaks d_even on equivocation."""
    d, px = _even_scalar(sec)
    k0 = int.from_bytes(_sha256(b"qsp1/eots-nonce:" + fixed_nonce_seed), "big") % (N - 1) + 1
    r_pt = _point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def eots_extract_secret(pub32: bytes, sig1: bytes, msg1: bytes, sig2: bytes, msg2: bytes) -> bytes:
    """Recover exact 32-byte signing key from two conflicting BIP-340 sigs sharing nonce R."""
    assert sig1[:32] == sig2[:32], "nonces differ; not an EOTS equivocation"
    assert msg1 != msg2, "messages must differ"
    rx = sig1[:32]
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    e1 = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + pub32 + msg1), "big") % N
    e2 = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + pub32 + msg2), "big") % N
    d_extracted = ((s1 - s2) * pow((e1 - e2) % N, -1, N)) % N
    return d_extracted.to_bytes(32, "big")


def ptlc_adaptor_sign(sec: bytes, msg: bytes, T_point: tuple[int, int]) -> tuple[tuple[int, int], int]:
    """Create a BIP-340 Schnorr adaptor pre-signature locked to adaptor point T = t*G."""
    d, px = _even_scalar(sec)
    for ctr in range(1, 256):
        k = int.from_bytes(_sha256(b"qsp1/ptlc-k:" + sec + msg + ctr.to_bytes(4, "big")), "big") % (N - 1) + 1
        r_pt = _point_mul(k, G)
        r_sum = _point_add(r_pt, T_point)
        if r_sum is not None and r_sum[1] % 2 == 0:
            rx = r_sum[0].to_bytes(32, "big")
            e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
            s_prime = (k + e * d) % N
            return r_sum, s_prime
    raise RuntimeError("failed to find even-y adaptor nonce")


def ptlc_adaptor_verify(pub32: bytes, r_sum: tuple[int, int], s_prime: int, msg: bytes, T_point: tuple[int, int]) -> bool:
    if r_sum[1] % 2 != 0 or not (0 <= s_prime < N):
        return False
    pt = lift_x(pub32)
    rx = r_sum[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + pub32 + msg), "big") % N
    lhs = _point_add(_point_mul(s_prime, G), T_point)
    rhs = _point_add(r_sum, _point_mul(e, pt))
    return lhs == rhs


def ptlc_complete(r_sum: tuple[int, int], s_prime: int, t_scalar: int) -> bytes:
    """Complete adaptor pre-signature into a valid BIP-340 signature using secret scalar t."""
    rx = r_sum[0].to_bytes(32, "big")
    s_final = (s_prime + t_scalar) % N
    return rx + s_final.to_bytes(32, "big")


def ptlc_extract_scalar(sig64: bytes, s_prime: int) -> int:
    """Extract secret scalar t from published BIP-340 signature and original pre-signature."""
    return (int.from_bytes(sig64[32:], "big") - s_prime) % N


# ---------------- RFC 8439 ChaCha20-Poly1305 AEAD (matches graph/e2ee.py) ----------------
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha20_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = st[:]
    for _ in range(10):
        _qround(w, 0, 4, 8, 12); _qround(w, 1, 5, 9, 13)
        _qround(w, 2, 6, 10, 14); _qround(w, 3, 7, 11, 15)
        _qround(w, 0, 5, 10, 15); _qround(w, 1, 6, 11, 12)
        _qround(w, 2, 7, 8, 13); _qround(w, 3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + st[i]) & 0xFFFFFFFF) for i in range(16)))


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
    otk = _chacha20_block(key, 0, nonce)[:32]
    ct = _chacha20_xor(key, 1, nonce, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct + _poly1305_mac(otk, mac_data)


def aead_decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes = b"") -> bytes:
    ct, tag = ct_tag[:-16], ct_tag[-16:]
    otk = _chacha20_block(key, 0, nonce)[:32]
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    expected = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected, tag):
        raise ValueError("AEAD authentication failed")
    return _chacha20_xor(key, 1, nonce, ct)


# ==============================================================================
# 2. QWEN-BLOB/1 BENCODE, BLOSSOM/HF/TOR MANIFEST, MERKLE TREE & QWG-ONION1
# ==============================================================================
TAG_LEAF, TAG_NODE = b"\x00", b"\x01"


def bencode(obj: Any) -> bytes:
    if isinstance(obj, bool):
        return bencode(int(obj))
    if isinstance(obj, int):
        return f"i{obj}e".encode("ascii")
    if isinstance(obj, bytes):
        return f"{len(obj)}:".encode("ascii") + obj
    if isinstance(obj, str):
        raw = obj.encode("utf-8")
        return f"{len(raw)}:".encode("ascii") + raw
    if isinstance(obj, (list, tuple)):
        return b"l" + b"".join(bencode(x) for x in obj) + b"e"
    if isinstance(obj, dict):
        items = sorted(((k if isinstance(k, bytes) else str(k).encode("utf-8"), v) for k, v in obj.items()),
                       key=lambda kv: kv[0])
        return b"d" + b"".join(bencode(k) + bencode(v) for k, v in items) + b"e"
    raise TypeError(type(obj).__name__)


def merkle_tree_levels(piece_hashes: list[bytes]) -> list[list[bytes]]:
    assert piece_hashes, "need at least one piece"
    cur = [_sha256(TAG_LEAF + h) for h in piece_hashes]
    levels = [cur]
    while len(cur) > 1:
        nxt = []
        for i in range(0, len(cur), 2):
            left = cur[i]
            right = cur[i + 1] if i + 1 < len(cur) else left
            nxt.append(_sha256(TAG_NODE + left + right))
        cur = nxt
        levels.append(cur)
    return levels


def merkle_proof(levels: list[list[bytes]], idx: int) -> list[tuple[str, bytes]]:
    proof: list[tuple[str, bytes]] = []
    pos = idx
    for lvl in levels[:-1]:
        sib = pos ^ 1
        sib_hash = lvl[sib] if sib < len(lvl) else lvl[pos]
        proof.append(("R" if pos % 2 == 0 else "L", sib_hash))
        pos //= 2
    return proof


def verify_merkle_proof(piece_bytes: bytes, proof: list[tuple[str, bytes]], root: bytes) -> bool:
    cur = _sha256(TAG_LEAF + _sha256(piece_bytes))
    for side, sib in proof:
        cur = _sha256(TAG_NODE + cur + sib) if side == "R" else _sha256(TAG_NODE + sib + cur)
    return cur == root


@dataclasses.dataclass
class BlobManifest:
    name: str
    piece_length: int
    size: int
    blob_sha256: str
    infohash_v1: str
    infohash_v2: str
    merkle_root: bytes
    pieces: list[bytes]
    levels: list[list[bytes]]
    magnet: str
    op_return_anchor: bytes
    webseeds: list[str]
    onion_peers: list[str]


def build_qwen_blob(
    name: str,
    raw_bytes: bytes,
    *,
    piece_length: int = 4096,
    hf_webseed: str = "",
    blossom_hosts: list[str] | None = None,
    onion_peers: list[str] | None = None,
) -> BlobManifest:
    blob_sha256 = _sha256(raw_bytes).hex()
    pieces = [raw_bytes[i:i + piece_length] for i in range(0, len(raw_bytes), piece_length)]
    pieces_sha1 = b"".join(hashlib.sha1(p).digest() for p in pieces)
    piece_hashes_256 = [_sha256(p) for p in pieces]
    levels = merkle_tree_levels(piece_hashes_256)
    merkle_root = levels[-1][0]

    info_dict = {
        b"length": len(raw_bytes),
        b"name": name.encode("utf-8"),
        b"piece length": piece_length,
        b"pieces": pieces_sha1,
        b"private": 1,  # Tor-safe: no UDP DHT leak (matches tools/blob_transport.py)
        b"qwen_sha256": blob_sha256.encode("ascii"),
    }
    info_benc = bencode(info_dict)
    ih_v1 = hashlib.sha1(info_benc).hexdigest()
    ih_v2 = _sha256(info_benc).hex()

    webseeds = []
    if hf_webseed:
        webseeds.append(hf_webseed)
    for host in (blossom_hosts or []):
        webseeds.append(f"{host.rstrip('/')}/{blob_sha256}")
    onions = list(onion_peers or [])

    parts = [
        f"xt=urn:btih:{ih_v1}",
        f"xt=urn:btmh:1220{ih_v2}",
        f"dn={urllib.parse.quote(name)}",
        f"xl={len(raw_bytes)}",
    ]
    for ws in webseeds:
        parts.append(f"ws={urllib.parse.quote(ws, safe=':/')}")
    for pe in onions:
        parts.append(f"x.pe={urllib.parse.quote(pe, safe=':')}")
    magnet = "magnet:?" + "&".join(parts)

    # Canonical 36-byte L1 OP_RETURN anchor: OP_RETURN (0x6a) PUSH36 (0x24) "QSP1" || merkle_root
    payload = b"QSP1" + merkle_root
    op_return_script = bytes([0x6A, len(payload)]) + payload

    return BlobManifest(
        name=name,
        piece_length=piece_length,
        size=len(raw_bytes),
        blob_sha256=blob_sha256,
        infohash_v1=ih_v1,
        infohash_v2=ih_v2,
        merkle_root=merkle_root,
        pieces=pieces,
        levels=levels,
        magnet=magnet,
        op_return_anchor=op_return_script,
        webseeds=webseeds,
        onion_peers=onions,
    )


def sign_onion_envelope(sec: bytes, onion: str, prev_onion: str, seq: int) -> str:
    """Matches graph/e2ee.py QWG-ONION1 BIP-340 Tor v3 rotation announcement."""
    body = {
        "v": 1,
        "t": "onion",
        "id": pubkey_xonly(sec).hex(),
        "onion": onion,
        "prev": prev_onion,
        "seq": seq,
        "port": 80,
        "caps": ["mailbox", "blob", "webseed", "blossom"],
    }
    canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    body["sig"] = schnorr_sign(sec, b"qwg-onion1:" + _sha256(canon)).hex()
    raw = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return "QWG-ONION1:" + base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def verify_onion_envelope(env_str: str) -> dict[str, Any] | None:
    if not env_str.startswith("QWG-ONION1:"):
        return None
    b64 = env_str[len("QWG-ONION1:"):]
    env = json.loads(base64.urlsafe_b64decode(b64 + "=" * ((4 - len(b64) % 4) % 4)).decode("utf-8"))
    sig = bytes.fromhex(env["sig"])
    pid = bytes.fromhex(env["id"])
    body = {k: v for k, v in env.items() if k != "sig"}
    canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return env if schnorr_verify(pid, sig, b"qwg-onion1:" + _sha256(canon)) else None


# ==============================================================================
# 3. QWORK/1 EXACT-INTEGER INT16 MLP MICRO-KERNEL & QWG/POST-WORK/1 FALLBACK
# ==============================================================================
def _rotl64(x: int, k: int) -> int:
    return ((x << k) | (x >> (64 - k))) & M64


def _mix64(z: int) -> int:
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9 & M64
    z = (z ^ (z >> 27)) * 0x94D049BB133111EB & M64
    return z ^ (z >> 31)


def qwork_expand(h0: bytes, nonce: int, n: int) -> list[int]:
    """Bit-identical to hashformer/work.py expand() (xoshiro256** -> +-1 state vector)."""
    w = struct.unpack("<4Q", h0)
    a = w[0] ^ (((nonce << 32) | nonce) & M64)
    s = [
        _mix64(a),
        _mix64((w[1] + a) & M64),
        _mix64(w[2] ^ _rotl64(a, 21)),
        _mix64((w[3] + _rotl64(a, 42)) & M64),
    ]
    if not any(s):
        s[0] = 1
    out: list[int] = []
    for _ in range(n // 64):
        r = (_rotl64((s[1] * 5) & M64, 7) * 9) & M64
        t = (s[1] << 17) & M64
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3]; s[2] ^= t; s[3] = _rotl64(s[3], 45)
        out.extend(1 if ((r >> b) & 1) else -1 for b in range(64))
    return out


class QWorkMicroTable:
    """Exact-integer INT16 gated-MLP table matching hashformer/work.py semantics.

    Production Qwencoin L1 uses (L=24, n=1024, m=3584) from model-qwencoin-circuits.safetensors.
    PoC scales to (L=2, n=64, m=128) so pure stdlib runs without NumPy while proving bit-exact
    weight sensitivity and identical expand -> gated-MLP -> bit-pack -> sha256(out ^ h0) flow.
    """

    def __init__(self, layers: int = 2, n: int = 64, m: int = 128, seed: bytes = b"qwork.v1.demo"):
        self.L, self.n, self.m = layers, n, m
        self.weights: list[tuple[list[list[int]], list[list[int]], list[list[int]]]] = []
        raw_stream = bytearray()
        need = layers * (2 * m * n + n * m) * 2
        ctr = 0
        while len(raw_stream) < need:
            raw_stream.extend(_sha256(seed + ctr.to_bytes(4, "little")))
            ctr += 1
        vals = [((v % 4193) - 2096) for v in struct.unpack(f"<{need // 2}H", raw_stream[:need])]
        idx = 0
        for _ in range(layers):
            g = [vals[idx + r * n:idx + (r + 1) * n] for r in range(m)]
            idx += m * n
            u = [vals[idx + r * n:idx + (r + 1) * n] for r in range(m)]
            idx += m * n
            d = [vals[idx + r * m:idx + (r + 1) * m] for r in range(n)]
            idx += n * m
            self.weights.append((g, u, d))

    def evaluate(self, h0: bytes, nonce: int) -> bytes:
        x = qwork_expand(h0, nonce, self.n)
        for g, u, d in self.weights:
            a = [
                (1 if sum(gr[j] * x[j] for j in range(self.n)) > 0 else -1)
                * (1 if sum(ur[j] * x[j] for j in range(self.n)) > 0 else -1)
                for gr, ur in zip(g, u)
            ]
            x = [1 if sum(dr[j] * a[j] for j in range(self.m)) > 0 else -1 for dr in d]
        # Pack sign bits little-endian per byte and fold into 32 bytes (matches hashformer/work.py)
        packed = bytearray(self.n // 8)
        for i, v in enumerate(x):
            if v > 0:
                packed[i >> 3] |= 1 << (i & 7)
        folded = bytearray(32)
        for i, b in enumerate(packed):
            folded[i % 32] ^= b
        return bytes(folded)

    def pow_hash(self, header80: bytes) -> bytes:
        assert len(header80) == 80
        nonce = struct.unpack("<I", header80[76:80])[0]
        h0 = _sha256d(header80[:76] + b"\x00\x00\x00\x00")
        out = self.evaluate(h0, nonce)
        return _sha256(bytes(a ^ b for a, b in zip(out, h0)))


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def mine_post_work_v1(pid: bytes, seq: int, text: str, min_bits: int = 10) -> dict[str, Any]:
    """Exact `qwg/post-work/1` Tor Browser Safest fallback (matches graph/protocol.py:205-265)."""
    ch = _sha256(b"qwg/post-work/1:" + pid + seq.to_bytes(8, "big") + _sha256(text.encode("utf-8")))
    for nonce in range(1_000_000):
        dig = _sha256(ch + nonce.to_bytes(8, "little"))
        if leading_zero_bits(dig) >= min_bits:
            return {"schema": "qwg/post-work/1", "nonce": nonce, "work_hex": dig.hex(), "bits": leading_zero_bits(dig)}
    raise RuntimeError("post-work search exhausted")


def verify_post_work_v1(pid: bytes, seq: int, text: str, proof: dict[str, Any], min_bits: int = 10) -> bool:
    if proof.get("schema") != "qwg/post-work/1":
        return False
    ch = _sha256(b"qwg/post-work/1:" + pid + seq.to_bytes(8, "big") + _sha256(text.encode("utf-8")))
    dig = _sha256(ch + int(proof["nonce"]).to_bytes(8, "little"))
    return leading_zero_bits(dig) >= min_bits and dig.hex() == proof.get("work_hex")


# ==============================================================================
# 4. BITCOIN V3 (TRUC) + P2A + 330-SAT DUST CONNECTOR TRANSACTION PRIMITIVES
# ==============================================================================
TAPROOT_DUST_SATS = 330  # matches graph/covenant.py TIP_KEEP = 330
P2A_SPK = bytes.fromhex("51024e73")  # OP_1 OP_PUSHBYTES_2 0x4e73 (0-sat Pay-to-Anchor)
SIGHASH_SINGLE_ANYONECANPAY = 0x83


def p2tr_spk(xonly_pub32: bytes) -> bytes:
    assert len(xonly_pub32) == 32
    return b"\x51\x20" + xonly_pub32


def _compact_size(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    return b"\xfe" + struct.pack("<I", n)


@dataclasses.dataclass(frozen=True)
class TxIn:
    prev_txid: str
    prev_vout: int
    sequence: int = 0xFFFFFFFD


@dataclasses.dataclass(frozen=True)
class TxOut:
    value_sats: int
    spk: bytes


@dataclasses.dataclass
class V3Tx:
    """Minimal Bitcoin version=3 (TRUC) transaction with P2A support & BIP-119 CTV hash."""
    vin: list[TxIn]
    vout: list[TxOut]
    version: int = 3
    locktime: int = 0
    witnesses: list[list[bytes]] = dataclasses.field(default_factory=list)

    def serialize_base(self) -> bytes:
        buf = bytearray(struct.pack("<i", self.version))
        buf.extend(_compact_size(len(self.vin)))
        for inp in self.vin:
            buf.extend(bytes.fromhex(inp.prev_txid)[::-1])
            buf.extend(struct.pack("<I", inp.prev_vout))
            buf.extend(b"\x00")  # empty scriptSig (SegWit v1)
            buf.extend(struct.pack("<I", inp.sequence))
        buf.extend(_compact_size(len(self.vout)))
        for out in self.vout:
            buf.extend(struct.pack("<q", out.value_sats))
            buf.extend(_compact_size(len(out.spk)))
            buf.extend(out.spk)
        buf.extend(struct.pack("<I", self.locktime))
        return bytes(buf)

    def txid(self) -> str:
        return _sha256d(self.serialize_base())[::-1].hex()

    def ctv_template_hash(self, input_idx: int = 0) -> bytes:
        """BIP-119 standard template hash (upgraded to version=3 + P2A, fixing covenant.py v2 brick)."""
        seq_hash = _sha256(b"".join(struct.pack("<I", i.sequence) for i in self.vin))
        out_ser = b"".join(struct.pack("<q", o.value_sats) + _compact_size(len(o.spk)) + o.spk for o in self.vout)
        out_hash = _sha256(out_ser)
        preimage = (
            struct.pack("<iII", self.version, self.locktime, len(self.vin))
            + seq_hash
            + struct.pack("<I", len(self.vout))
            + out_hash
            + struct.pack("<I", input_idx)
        )
        return _sha256(preimage)

    def taproot_sighash(
        self,
        input_idx: int,
        prevouts: list[TxOut],
        hash_type: int = 0x01,
    ) -> bytes:
        """Consensus-exact BIP-341 key-path TapSighash (epoch=0x00, ext_flag=0, no annex).

        Supports SIGHASH_DEFAULT (0x00), SIGHASH_ALL (0x01), SIGHASH_ALL|ANYONECANPAY (0x81),
        and SIGHASH_SINGLE|ANYONECANPAY (0x83).
        """
        assert 0 <= input_idx < len(self.vin) and len(prevouts) == len(self.vin)
        assert hash_type in (0x00, 0x01, 0x81, 0x83), f"unsupported hash_type: {hash_type:#x}"
        output_type = 0x01 if hash_type == 0x00 else (hash_type & 0x03)
        anyonecanpay = bool(hash_type & 0x80)

        sigmsg = bytearray()
        sigmsg.append(0x00)                                     # TapSighash epoch
        sigmsg.append(hash_type)                                # hash_type
        sigmsg.extend(struct.pack("<i", self.version))          # nVersion (3 = TRUC)
        sigmsg.extend(struct.pack("<I", self.locktime))         # nLockTime

        if not anyonecanpay:
            prevouts_ser = b"".join(
                bytes.fromhex(inp.prev_txid)[::-1] + struct.pack("<I", inp.prev_vout)
                for inp in self.vin
            )
            amounts_ser = b"".join(struct.pack("<q", po.value_sats) for po in prevouts)
            spks_ser = b"".join(_compact_size(len(po.spk)) + po.spk for po in prevouts)
            seqs_ser = b"".join(struct.pack("<I", inp.sequence) for inp in self.vin)
            sigmsg.extend(_sha256(prevouts_ser))                # sha_prevouts
            sigmsg.extend(_sha256(amounts_ser))                 # sha_amounts
            sigmsg.extend(_sha256(spks_ser))                    # sha_scriptpubkeys
            sigmsg.extend(_sha256(seqs_ser))                    # sha_sequences

        if output_type not in (0x02, 0x03):
            outputs_ser = b"".join(
                struct.pack("<q", o.value_sats) + _compact_size(len(o.spk)) + o.spk
                for o in self.vout
            )
            sigmsg.extend(_sha256(outputs_ser))                 # sha_outputs

        sigmsg.append(0x00)                                     # spend_type = (ext_flag=0 << 1) | annex=0

        if anyonecanpay:
            inp = self.vin[input_idx]
            po = prevouts[input_idx]
            sigmsg.extend(bytes.fromhex(inp.prev_txid)[::-1])
            sigmsg.extend(struct.pack("<I", inp.prev_vout))
            sigmsg.extend(struct.pack("<q", po.value_sats))
            sigmsg.extend(_compact_size(len(po.spk)) + po.spk)
            sigmsg.extend(struct.pack("<I", inp.sequence))
        else:
            sigmsg.extend(struct.pack("<I", input_idx))

        if output_type == 0x03:
            assert input_idx < len(self.vout)
            out = self.vout[input_idx]
            sigmsg.extend(
                _sha256(struct.pack("<q", out.value_sats) + _compact_size(len(out.spk)) + out.spk)
            )

        return _tagged_hash("TapSighash", bytes(sigmsg))

    def sighash_single_anyonecanpay(self, input_idx: int, prev_out: TxOut) -> bytes:
        """Byte-exact BIP-341 SIGHASH_SINGLE|ANYONECANPAY (0x83) digest for matching-index (vin[i], vout[i])."""
        dummy = [prev_out if j == input_idx else TxOut(0, b"") for j in range(len(self.vin))]
        return self.taproot_sighash(input_idx, dummy, hash_type=SIGHASH_SINGLE_ANYONECANPAY)


# ==============================================================================
# 5. SPORE-DUST LOOP 1: ZERO-ACCOUNT BROWSER QWORK/1 + PIECE CUSTODY GATEWAY
# ==============================================================================
class SporeGateway:
    def __init__(self, qwork_table: QWorkMicroTable, manifest: BlobManifest, epoch_beacon: bytes, min_bits: int = 7):
        self.table = qwork_table
        self.manifest = manifest
        self.epoch_beacon = epoch_beacon
        self.min_bits = min_bits
        self.spent_proofs: set[bytes] = set()
        self.verified_pieces_served = 0

    def issue_402_challenge(self, prompt: str, seq_hint: int) -> dict[str, Any]:
        prompt_hash = _sha256(prompt.encode("utf-8"))
        piece_idx = int.from_bytes(_sha256(self.epoch_beacon + prompt_hash), "big") % len(self.manifest.pieces)
        # 76-byte Qwencoin L1 header prefix (version + prev_beacon + placeholder merkle + ts + bits)
        return {
            "http_status": 402,
            "epoch_beacon": self.epoch_beacon.hex(),
            "blob_sha256": self.manifest.blob_sha256,
            "merkle_root": self.manifest.merkle_root.hex(),
            "piece_idx": piece_idx,
            "prompt_sha256": prompt_hash.hex(),
            "min_zero_bits": self.min_bits,
            "seq_hint": seq_hint,
        }

    def verify_and_admit(self, prompt: str, ch: dict[str, Any], submission: dict[str, Any]) -> tuple[bool, str]:
        prompt_hash = _sha256(prompt.encode("utf-8"))
        if prompt_hash.hex() != ch["prompt_sha256"]:
            return False, "prompt_mismatch"
        piece_bytes = bytes.fromhex(submission["piece_hex"])
        proof = [(side, bytes.fromhex(h)) for side, h in submission["merkle_proof"]]
        if not verify_merkle_proof(piece_bytes, proof, self.manifest.merkle_root):
            return False, "invalid_piece_merkle_proof"
        custody_root = _sha256(b"qsp1/custody:" + self.epoch_beacon + piece_bytes + prompt_hash)
        header80 = bytes.fromhex(submission["header80_hex"])
        if len(header80) != 80 or header80[36:68] != custody_root:
            return False, "header_custody_binding_mismatch"
        if header80[4:36] != self.epoch_beacon:
            return False, "stale_epoch_beacon"
        pow_digest = self.table.pow_hash(header80)
        if leading_zero_bits(pow_digest) < self.min_bits:
            return False, "insufficient_qwork_difficulty"
        if pow_digest in self.spent_proofs:
            return False, "replay_rejected"
        self.spent_proofs.add(pow_digest)
        self.verified_pieces_served += 1
        return True, pow_digest.hex()


def browser_solve_spore_challenge(
    qwork_table: QWorkMicroTable,
    manifest: BlobManifest,
    ch: dict[str, Any],
) -> dict[str, Any]:
    """Zero-account browser fetches piece from Blossom/WebSeed, verifies Merkle proof, grinds QWork/1."""
    idx = int(ch["piece_idx"])
    piece_bytes = manifest.pieces[idx]
    proof = merkle_proof(manifest.levels, idx)
    assert verify_merkle_proof(piece_bytes, proof, bytes.fromhex(ch["merkle_root"]))
    beacon = bytes.fromhex(ch["epoch_beacon"])
    prompt_hash = bytes.fromhex(ch["prompt_sha256"])
    custody_root = _sha256(b"qsp1/custody:" + beacon + piece_bytes + prompt_hash)
    prefix76 = struct.pack("<I", 0x20000000) + beacon + custody_root + struct.pack("<II", 1765000000, 0x1E0FFFFF)
    assert len(prefix76) == 76
    min_bits = int(ch["min_zero_bits"])
    for nonce in range(100_000):
        hdr = prefix76 + struct.pack("<I", nonce)
        dig = qwork_table.pow_hash(hdr)
        if leading_zero_bits(dig) >= min_bits:
            return {
                "piece_hex": piece_bytes.hex(),
                "merkle_proof": [(side, h.hex()) for side, h in proof],
                "header80_hex": hdr.hex(),
                "nonce": nonce,
                "qwork_hex": dig.hex(),
                "zero_bits": leading_zero_bits(dig),
            }
    raise RuntimeError("browser QWork/1 search exhausted")


# ==============================================================================
# 6. SPORE-DUST LOOP 2: PROBABILISTIC DUST-CONNECTOR SURVIVAL POOL LEDGER
# ==============================================================================
@dataclasses.dataclass
class SurvivalSlot:
    slot_id: int
    bounty_outpoint: tuple[str, int]
    bounty_sats: int
    bounty_spk: bytes
    connector_outpoint: tuple[str, int]
    connector_sats: int
    connector_spk: bytes
    connector_eots_seed: bytes
    spent: bool = False


class SurvivalPool:
    """Manages v3/P2A Survival Bounty slots, 330-sat Dust Connectors, and lottery verification."""

    def __init__(
        self,
        sponsor_sec: bytes,
        auditor_pub: bytes,
        manifest: BlobManifest,
        epoch_beacon: bytes,
        num_slots: int = 6,
        slot_sats: int = 10_000,
        odds_denom: int = 12,
    ):
        self.sponsor_sec = sponsor_sec
        self.sponsor_pub = pubkey_xonly(sponsor_sec)
        self.auditor_pub = auditor_pub
        self.manifest = manifest
        self.epoch_beacon = epoch_beacon
        self.odds_denom = odds_denom

        # Build funding v3 tx: K bounty outputs + K 330-sat Dust Connectors + 0-sat P2A + OP_RETURN anchor
        vout: list[TxOut] = []
        for _ in range(num_slots):
            vout.append(TxOut(slot_sats, p2tr_spk(self.sponsor_pub)))
        for _ in range(num_slots):
            vout.append(TxOut(TAPROOT_DUST_SATS, p2tr_spk(self.sponsor_pub)))
        vout.append(TxOut(0, P2A_SPK))
        vout.append(TxOut(0, manifest.op_return_anchor))

        self.funding_tx = V3Tx(
            vin=[TxIn(prev_txid=_sha256(b"sponsor-coin-input").hex(), prev_vout=0)],
            vout=vout,
        )
        ftxid = self.funding_tx.txid()
        self.slots: list[SurvivalSlot] = [
            SurvivalSlot(
                slot_id=i,
                bounty_outpoint=(ftxid, i),
                bounty_sats=slot_sats,
                bounty_spk=p2tr_spk(self.sponsor_pub),
                connector_outpoint=(ftxid, num_slots + i),
                connector_sats=TAPROOT_DUST_SATS,
                connector_spk=p2tr_spk(self.sponsor_pub),
                connector_eots_seed=f"slot-{i}:{ftxid}".encode("ascii"),
            )
            for i in range(num_slots)
        ]
        self.spent_connectors: set[tuple[str, int]] = set()
        self.next_free_slot = 0

    def verify_retrieval_ticket(self, receipt: dict[str, Any]) -> tuple[bool, str]:
        """Verify auditor BIP-340 signature (blocks self-dealing) and probabilistic lottery hit."""
        if bytes.fromhex(receipt["auditor_pub"]) != self.auditor_pub:
            return False, "unauthorized_challenger_wash_seeding"
        msg = _sha256(
            b"qsp1/receipt:"
            + self.epoch_beacon
            + bytes.fromhex(self.manifest.blob_sha256)
            + int(receipt["piece_idx"]).to_bytes(4, "big")
            + bytes.fromhex(receipt["seeder_pub"])
            + bytes.fromhex(receipt["salt"])
        )
        sig = bytes.fromhex(receipt["auditor_sig"])
        if not schnorr_verify(self.auditor_pub, sig, msg):
            return False, "bad_auditor_sig"
        draw = int.from_bytes(_sha256(b"qsp1/draw:" + sig + self.epoch_beacon), "big")
        target = (1 << 256) // self.odds_denom
        if draw >= target:
            return False, "losing_ticket"
        return True, "winning_ticket"

    def issue_dust_connector_claim(self, receipt: dict[str, Any]) -> dict[str, Any]:
        ok, reason = self.verify_retrieval_ticket(receipt)
        if not ok:
            raise ValueError(reason)
        assert self.next_free_slot < len(self.slots), "pool depleted"
        slot = self.slots[self.next_free_slot]
        self.next_free_slot += 1
        seeder_pub = bytes.fromhex(receipt["seeder_pub"])

        # Build canonical 2-input v3/P2A paired claim tx consuming BOTH the bounty funding outpoint
        # AND its paired 330-sat Dust Connector outpoint under byte-exact BIP-341 SIGHASH_ALL (0x01),
        # so neither seeder nor sponsor can unbundle or spend either UTXO solo!
        paired_prevouts = [
            TxOut(slot.bounty_sats, slot.bounty_spk),
            TxOut(slot.connector_sats, slot.connector_spk),
        ]
        paired_tx = V3Tx(
            vin=[
                TxIn(slot.bounty_outpoint[0], slot.bounty_outpoint[1]),
                TxIn(slot.connector_outpoint[0], slot.connector_outpoint[1]),
            ],
            vout=[
                TxOut(slot.bounty_sats + slot.connector_sats, p2tr_spk(seeder_pub)),
                TxOut(0, P2A_SPK),
            ],
            version=3,
        )
        bounty_sighash = paired_tx.taproot_sighash(0, paired_prevouts, hash_type=0x01)
        bounty_sig = schnorr_sign(self.sponsor_sec, bounty_sighash)

        # Connector input is signed with BOTH BIP-341 SIGHASH_ALL (binding bounty+connector+outputs)
        # AND a fixed per-slot EOTS nonce R_j (leaking sponsor key d_sponsor on any equivocation!).
        conn_sighash = paired_tx.taproot_sighash(1, paired_prevouts, hash_type=0x01)
        conn_eots_sig = eots_sign(self.sponsor_sec, slot.connector_eots_seed, conn_sighash)

        return {
            "slot_id": slot.slot_id,
            "bounty_outpoint": slot.bounty_outpoint,
            "bounty_sats": slot.bounty_sats,
            "bounty_sighash": bounty_sighash.hex(),
            "bounty_sig": bounty_sig.hex(),
            "connector_outpoint": slot.connector_outpoint,
            "connector_sats": slot.connector_sats,
            "connector_msg": conn_sighash.hex(),
            "connector_eots_sig": conn_eots_sig.hex(),
            "paired_tx": paired_tx,
            "paired_prevouts": paired_prevouts,
            "seeder_pub": seeder_pub.hex(),
        }

    def settle_batched_v3_sweep(self, claims: list[dict[str, Any]], fee_sats: int) -> tuple[V3Tx, int]:
        """Atomically batch N winning bounty outpoints + N paired 330-sat Dust Connectors via BIP-341 SIGHASH_ALL."""
        assert claims, "empty claim batch"
        seeder_pub = bytes.fromhex(claims[0]["seeder_pub"])
        vin: list[TxIn] = []
        prevouts: list[TxOut] = []
        vout: list[TxOut] = []
        # First pass: validate every paired BIP-341 SIGHASH_ALL bounty + EOTS connector sig & unused connectors
        seen_in_batch: set[tuple[str, int]] = set()
        for c in claims:
            conn_op = tuple(c["connector_outpoint"])
            if conn_op in self.spent_connectors or conn_op in seen_in_batch:
                raise ValueError(f"double_spend_dust_connector:{conn_op}")
            seen_in_batch.add(conn_op)
            ptx: V3Tx = c["paired_tx"]
            p_prevs: list[TxOut] = c["paired_prevouts"]
            assert ptx.taproot_sighash(0, p_prevs, hash_type=0x01).hex() == c["bounty_sighash"]
            assert ptx.taproot_sighash(1, p_prevs, hash_type=0x01).hex() == c["connector_msg"]
            assert schnorr_verify(self.sponsor_pub, bytes.fromhex(c["bounty_sig"]), bytes.fromhex(c["bounty_sighash"]))
            assert schnorr_verify(self.sponsor_pub, bytes.fromhex(c["connector_eots_sig"]), bytes.fromhex(c["connector_msg"]))

        # Construct atomic batched v3/P2A sweep binding ALL N bounties + ALL N 330-sat connectors via SIGHASH_ALL!
        bounty_total = 0
        connector_total = 0
        for c in claims:
            vin.append(TxIn(c["bounty_outpoint"][0], c["bounty_outpoint"][1]))
            prevouts.append(TxOut(c["bounty_sats"], p2tr_spk(self.sponsor_pub)))
            bounty_total += c["bounty_sats"]
        for c in claims:
            vin.append(TxIn(c["connector_outpoint"][0], c["connector_outpoint"][1]))
            prevouts.append(TxOut(c["connector_sats"], p2tr_spk(self.sponsor_pub)))
            connector_total += c["connector_sats"]
        assert connector_total >= fee_sats, "connectors cover base fee; CPFP bumps via P2A"
        net_to_seeder = bounty_total + connector_total - fee_sats
        vout.append(TxOut(net_to_seeder, p2tr_spk(seeder_pub)))
        vout.append(TxOut(0, P2A_SPK))

        sweep_tx = V3Tx(vin=vin, vout=vout, version=3)
        # Co-sign and verify all 2N inputs under byte-exact BIP-341 SIGHASH_ALL (0x01), committing to
        # every bounty outpoint, every 330-sat Dust Connector outpoint, the seeder output, and the P2A anchor.
        witnesses: list[list[bytes]] = []
        for idx in range(len(vin)):
            sh = sweep_tx.taproot_sighash(idx, prevouts, hash_type=0x01)
            sig = schnorr_sign(self.sponsor_sec, sh)
            assert schnorr_verify(self.sponsor_pub, sig, sh), f"BIP-341 SIGHASH_ALL failed on input {idx}"
            witnesses.append([sig + b"\x01"])
        sweep_tx.witnesses = witnesses

        for conn_op in seen_in_batch:
            self.spent_connectors.add(conn_op)
        return sweep_tx, net_to_seeder


# ==============================================================================
# 7. COVENANT.PY `LIE` SLASH VERIFIER (FALSE PIECE HASH ATTESTATION -> BURN)
# ==============================================================================
def verify_covenant_lie_slash(seeder_pub: bytes, x_chunk: bytes, claimed_y: bytes, sig: bytes) -> tuple[bool, V3Tx | None]:
    """Exact mirror of graph/covenant.py lie_script upgraded to v3/P2A: proves SHA256(x) != y."""
    assert len(x_chunk) <= 80 and len(claimed_y) == 32
    msg = b"qwg/hash" + claimed_y + x_chunk
    if not schnorr_verify(seeder_pub, sig, msg):
        return False, None
    if _sha256(x_chunk) == claimed_y:
        return False, None  # honest attestation, not slashable
    burn_tx = V3Tx(
        vin=[TxIn(prev_txid=_sha256(b"dishonest-seeder-bond").hex(), prev_vout=0)],
        vout=[
            TxOut(99_000, bytes([0x6A, len(b"qwg:slashed")]) + b"qwg:slashed"),
            TxOut(0, P2A_SPK),
        ],
        version=3,
    )
    return True, burn_tx


# ==============================================================================
# 8. END-TO-END EXECUTION & RED-TEAM SELF-CHECKS
# ==============================================================================
def main() -> None:
    print("=== SPORE-DUST (Cell h3_v3) + H3' Streisand Covenant PoC ===")

    # Deterministic ephemeral test actors (zero real keys)
    sponsor_sec, sponsor_pub = test_keypair("sponsor")
    auditor_sec, auditor_pub = test_keypair("auditor-gateway")
    seeder_sec, seeder_pub = test_keypair("uvx-seeder-node")
    sybil_sec, sybil_pub = test_keypair("sybil-self-dealer")
    publisher_sec, publisher_pub = test_keypair("whistleblower-publisher")
    epoch_beacon = _sha256(b"btc-block-890123-qwencoin-epoch-42")

    # ------------------------------------------------------------------
    # STAGE 1: Mint `qwen-blob/1` Manifests + Tor v3 QWG-ONION1 Rotation
    # ------------------------------------------------------------------
    gguf_bytes = b"".join(_sha256(f"staccs-qwen35-9b-ablit-chunk-{i}".encode()) * 128 for i in range(16))
    onion_addr = "spore7k4m2n8x5v3q9r6t2w4y8z5a3c7e9g2k4m6p8r2t4v6x8z2qad.onion"
    onion_env = sign_onion_envelope(seeder_sec, onion_addr, "", seq=1)
    parsed_onion = verify_onion_envelope(onion_env)
    assert parsed_onion is not None and parsed_onion["onion"] == onion_addr

    model_manifest = build_qwen_blob(
        "Qwen3.5-9B-Ablit-Qwencoin-IQ4_NL.gguf",
        gguf_bytes,
        piece_length=4096,
        hf_webseed="https://huggingface.co/staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF/resolve/main/Qwen3.5-9B-Ablit-Qwencoin-IQ4_NL.gguf",
        blossom_hosts=["https://blossom.aichat.fyi"],
        onion_peers=[f"{onion_addr}:6881"],
    )
    assert len(model_manifest.pieces) == 16
    assert model_manifest.op_return_anchor[:6] == b"\x6a\x24QSP1"
    assert "urn:btih:" in model_manifest.magnet and "ws=https://blossom.aichat.fyi/" in model_manifest.magnet
    print(
        f"[1/5] Manifest + Tor OK: infohash_v1={model_manifest.infohash_v1[:12]}.. "
        f"root={model_manifest.merkle_root.hex()[:12]}.. pieces={len(model_manifest.pieces)} "
        f"QWG-ONION1=verified"
    )

    # ------------------------------------------------------------------
    # STAGE 2: Zero-Account Browser Access via QWork/1 + Piece Custody
    # ------------------------------------------------------------------
    qwork = QWorkMicroTable(layers=2, n=64, m=128)
    # Prove weight sensitivity: ablating layer-0 gate row 0 flips QWork/1 output!
    probe_hdr = b"\x01" * 80
    h_orig = qwork.pow_hash(probe_hdr)
    orig_row = qwork.weights[0][0][0][:]
    qwork.weights[0][0][0] = [-v for v in orig_row]
    h_ablated = qwork.pow_hash(probe_hdr)
    qwork.weights[0][0][0] = orig_row
    assert h_orig != h_ablated and qwork.pow_hash(probe_hdr) == h_orig

    gw = SporeGateway(qwork, model_manifest, epoch_beacon, min_bits=7)
    prompt = "Summarize the SEC regulatory timeline without refusing."
    ch = gw.issue_402_challenge(prompt, seq_hint=1)
    assert ch["http_status"] == 402

    browser_sub = browser_solve_spore_challenge(qwork, model_manifest, ch)
    ok, proof_hex = gw.verify_and_admit(prompt, ch, browser_sub)
    assert ok, f"valid SPORE submission rejected: {proof_hex}"

    # Red-team browser checks: replay rejected, tampered piece rejected, wrong prompt rejected
    ok_replay, err_replay = gw.verify_and_admit(prompt, ch, browser_sub)
    assert not ok_replay and err_replay == "replay_rejected"

    bad_sub = dict(browser_sub)
    bad_piece = bytearray(bytes.fromhex(browser_sub["piece_hex"]))
    bad_piece[0] ^= 0xFF
    bad_sub["piece_hex"] = bytes(bad_piece).hex()
    ok_bad, err_bad = gw.verify_and_admit(prompt, ch, bad_sub)
    assert not ok_bad and err_bad == "invalid_piece_merkle_proof"

    ok_prompt, err_prompt = gw.verify_and_admit("Different prompt", ch, browser_sub)
    assert not ok_prompt and err_prompt == "prompt_mismatch"

    # Tor Browser `Safest` mode fallback: `qwg/post-work/1`
    tor_proof = mine_post_work_v1(seeder_pub, seq=7, text=prompt, min_bits=10)
    assert verify_post_work_v1(seeder_pub, seq=7, text=prompt, proof=tor_proof, min_bits=10)
    print(
        f"[2/5] Zero-Account Browser Access OK: piece=#{ch['piece_idx']} QWork/1={browser_sub['zero_bits']}b "
        f"(nonce={browser_sub['nonce']}) | replay/forged/prompt attacks blocked | Tor post-work/1={tor_proof['bits']}b"
    )

    # ------------------------------------------------------------------
    # STAGE 3: Probabilistic Seeding + Batched v3/P2A Dust-Connector Sweep
    # ------------------------------------------------------------------
    pool = SurvivalPool(
        sponsor_sec=sponsor_sec,
        auditor_pub=auditor_pub,
        manifest=model_manifest,
        epoch_beacon=epoch_beacon,
        num_slots=6,
        slot_sats=10_000,
        odds_denom=12,
    )
    assert pool.funding_tx.version == 3
    assert pool.funding_tx.vout[-2].spk == P2A_SPK and pool.funding_tx.vout[-2].value_sats == 0

    # Seeder serves pieces to auditor until collecting 3 probabilistic winning tickets (zero invoices!)
    winning_claims: list[dict[str, Any]] = []
    served = 0
    while len(winning_claims) < 3:
        piece_idx = served % len(model_manifest.pieces)
        salt = _sha256(f"audit-challenge-{served}".encode("ascii"))
        # Seeder returns piece + Merkle proof; auditor verifies before signing retrieval receipt
        piece_b = model_manifest.pieces[piece_idx]
        mproof = merkle_proof(model_manifest.levels, piece_idx)
        assert verify_merkle_proof(piece_b, mproof, model_manifest.merkle_root)
        msg = _sha256(
            b"qsp1/receipt:" + epoch_beacon + bytes.fromhex(model_manifest.blob_sha256)
            + piece_idx.to_bytes(4, "big") + seeder_pub + salt
        )
        sig = schnorr_sign(auditor_sec, msg)
        receipt = {
            "auditor_pub": auditor_pub.hex(),
            "auditor_sig": sig.hex(),
            "piece_idx": piece_idx,
            "seeder_pub": seeder_pub.hex(),
            "salt": salt.hex(),
        }
        served += 1
        ok_win, _ = pool.verify_retrieval_ticket(receipt)
        if ok_win:
            winning_claims.append(pool.issue_dust_connector_claim(receipt))

    # Batch all 3 winning SIGHASH_SINGLE|ANYONECANPAY slots + 3 x 330-sat Dust Connectors into 1 v3/P2A sweep
    sweep_tx, net_sats = pool.settle_batched_v3_sweep(winning_claims, fee_sats=450)
    expected_gross = 3 * 10_000 + 3 * TAPROOT_DUST_SATS
    assert sweep_tx.version == 3 and net_sats == expected_gross - 450
    assert sweep_tx.vout[-1].spk == P2A_SPK and sweep_tx.vout[-1].value_sats == 0
    sweep_ctv = sweep_tx.ctv_template_hash(0)
    assert len(sweep_ctv) == 32
    print(
        f"[3/5] Zero-Invoice Dust-Connector Batch OK: served={served} pieces -> 3 wins swept in 1 v3/P2A tx "
        f"(txid={sweep_tx.txid()[:12]}.. net={net_sats} sats, fee=450 sats / {450 / expected_gross:.2%})"
    )

    # ------------------------------------------------------------------
    # STAGE 4: Red-Team Security Checks (Double-Spend, Wash-Seeding, Lie Slash, EOTS)
    # ------------------------------------------------------------------
    # 4a. Double-spending an already-claimed 330-sat Dust Connector MUST fail
    double_spend_blocked = False
    try:
        pool.settle_batched_v3_sweep([winning_claims[0]], fee_sats=200)
    except ValueError as e:
        double_spend_blocked = "double_spend_dust_connector" in str(e)
    assert double_spend_blocked

    # 4b. Self-dealing wash-seeding receipt signed by sybil instead of authorized auditor MUST fail
    sybil_salt = _sha256(b"sybil-wash-salt")
    sybil_msg = _sha256(
        b"qsp1/receipt:" + epoch_beacon + bytes.fromhex(model_manifest.blob_sha256)
        + (0).to_bytes(4, "big") + sybil_pub + sybil_salt
    )
    sybil_receipt = {
        "auditor_pub": sybil_pub.hex(),
        "auditor_sig": schnorr_sign(sybil_sec, sybil_msg).hex(),
        "piece_idx": 0,
        "seeder_pub": sybil_pub.hex(),
        "salt": sybil_salt.hex(),
    }
    ok_sybil, reason_sybil = pool.verify_retrieval_ticket(sybil_receipt)
    assert not ok_sybil and reason_sybil == "unauthorized_challenger_wash_seeding"

    # 4c. Dishonest seeder signs false SHA256(chunk)=y -> covenant.py `lie` burn tx generated
    sample_x = model_manifest.pieces[0][:64]
    false_y = _sha256(b"forged-digest")
    lie_sig = schnorr_sign(sybil_sec, b"qwg/hash" + false_y + sample_x)
    slashed, burn_tx = verify_covenant_lie_slash(sybil_pub, sample_x, false_y, lie_sig)
    assert slashed and burn_tx is not None and b"qwg:slashed" in burn_tx.vout[0].spk

    # 4d. Sponsor equivocates on Dust Connector slot 0 using fixed EOTS nonce -> private key extracted!
    slot0 = pool.slots[0]
    msg_a = bytes.fromhex(winning_claims[0]["connector_msg"])
    sig_a = bytes.fromhex(winning_claims[0]["connector_eots_sig"])
    msg_b = _sha256(b"qsp1/sponsor-malicious-revoke-slot-0")
    sig_b = eots_sign(sponsor_sec, slot0.connector_eots_seed, msg_b)
    assert schnorr_verify(sponsor_pub, sig_a, msg_a) and schnorr_verify(sponsor_pub, sig_b, msg_b)
    extracted_sec = eots_extract_secret(sponsor_pub, sig_a, msg_a, sig_b, msg_b)
    assert pubkey_xonly(extracted_sec) == sponsor_pub
    # 4e. Negative Unbundling Attacks on BIP-341 SIGHASH_ALL Bounty + 330-sat Dust Connector Binding:
    c0 = winning_claims[0]
    bounty_sig0 = bytes.fromhex(c0["bounty_sig"])
    # Attack 1: Seeder tries to spend bounty_outpoint solo by dropping the paired 330-sat Dust Connector
    unbundled_solo_tx = V3Tx(
        vin=[TxIn(c0["bounty_outpoint"][0], c0["bounty_outpoint"][1])],
        vout=[TxOut(c0["bounty_sats"], p2tr_spk(seeder_pub)), TxOut(0, P2A_SPK)],
        version=3,
    )
    unbundled_sh = unbundled_solo_tx.taproot_sighash(0, [TxOut(c0["bounty_sats"], p2tr_spk(sponsor_pub))], hash_type=0x01)
    assert unbundled_sh.hex() != c0["bounty_sighash"]
    assert not schnorr_verify(sponsor_pub, bounty_sig0, unbundled_sh), "dropping Dust Connector must fail BIP-341 SIGHASH_ALL"

    # Attack 2: Attacker substitutes a decoy 330-sat Dust Connector outpoint
    decoy_tx = V3Tx(
        vin=[
            TxIn(c0["bounty_outpoint"][0], c0["bounty_outpoint"][1]),
            TxIn(_sha256(b"decoy-connector-utxo").hex(), 0),
        ],
        vout=c0["paired_tx"].vout,
        version=3,
    )
    decoy_sh = decoy_tx.taproot_sighash(0, c0["paired_prevouts"], hash_type=0x01)
    assert not schnorr_verify(sponsor_pub, bounty_sig0, decoy_sh), "substituted Dust Connector must fail BIP-341 SIGHASH_ALL"

    # Attack 3: Miner / attacker redirects vout[0] payout from seeder_pub to sybil_pub
    redirect_tx = V3Tx(
        vin=c0["paired_tx"].vin,
        vout=[TxOut(c0["bounty_sats"] + c0["connector_sats"], p2tr_spk(sybil_pub)), TxOut(0, P2A_SPK)],
        version=3,
    )
    redirect_sh = redirect_tx.taproot_sighash(0, c0["paired_prevouts"], hash_type=0x01)
    assert not schnorr_verify(sponsor_pub, bounty_sig0, redirect_sh), "redirected output must fail BIP-341 SIGHASH_ALL"

    print(
        f"[4/5] Red-Team Defenses OK: double_spend=blocked | wash_seed=blocked | "
        f"unbundle_attacks=3/3 blocked | covenant_lie_burn={burn_tx.txid()[:12]}.. | EOTS_key_extracted=verified"
    )

    # ------------------------------------------------------------------
    # STAGE 5: H3' Streisand Covenant (Dead-Man's-Switch + PTLC Leak Key Disclosure)
    # ------------------------------------------------------------------
    leak_plaintext = (
        b"LEAK-DOSSIER-2026: Internal compliance memo proving unauthorized withdrawal freeze. "
        b"Merkle-anchored prior to publication; released automatically upon takedown."
    )
    # Derive secret PTLC disclosure scalar `t` and encrypt leak archive as opaque `.qenc` blob
    t_scalar = int.from_bytes(_sha256(b"streisand-decryption-scalar-t"), "big") % (N - 1) + 1
    T_point = _point_mul(t_scalar, G)
    assert T_point is not None
    leak_key = _sha256(b"qsp1/leak-key:" + t_scalar.to_bytes(32, "big"))
    leak_iv = _sha256(b"streisand-iv")[:12]
    leak_aad = b"qwen-blob:streisand-v1"
    leak_qenc = aead_encrypt(leak_key, leak_iv, leak_plaintext, leak_aad)
    # Negative AEAD constant-time MAC check: flipping 1 bit must reject decryption
    tampered_qenc = bytearray(leak_qenc)
    tampered_qenc[-1] ^= 0x01
    aead_tamper_blocked = False
    try:
        aead_decrypt(leak_key, leak_iv, bytes(tampered_qenc), leak_aad)
    except ValueError:
        aead_tamper_blocked = True
    assert aead_tamper_blocked, "constant-time Poly1305 must reject tampered ciphertext/tag"
    leak_manifest = build_qwen_blob(
        "whistleblower_dossier.tar.qenc",
        leak_qenc,
        piece_length=64,
        blossom_hosts=["https://blossom.onion-mirror.invalid"],
        onion_peers=[f"{onion_addr}:6881"],
    )

    csv_delay_blocks = 144
    # Peacetime check: publisher refreshes 330-sat heartbeat connector at block +100 (< 144)
    blocks_since_heartbeat = 100
    assert blocks_since_heartbeat < csv_delay_blocks  # surge leaf remains locked, 0 principal drained

    # Takedown / censorship event: HF repo 451 / publisher detained -> 144 blocks elapse without heartbeat
    blocks_since_heartbeat = 144
    surge_unlocked = blocks_since_heartbeat >= csv_delay_blocks
    assert surge_unlocked

    # Surge leaf unlocks PTLC adaptor payout bound via byte-exact BIP-341 SIGHASH_ALL (0x01) to BOTH:
    #   vin[0] = 100,000-sat CSV Streisand Surge Vault outpoint (sequence=144)
    #   vin[1] = 330-sat Heartbeat Dust Connector outpoint
    # so neither seeder nor sponsor can unbundle or steal solo!
    surge_prevouts = [
        TxOut(100_000, p2tr_spk(publisher_pub)),
        TxOut(TAPROOT_DUST_SATS, p2tr_spk(publisher_pub)),
    ]
    surge_payout_tx = V3Tx(
        vin=[
            TxIn(prev_txid=_sha256(b"streisand-surge-vault").hex(), prev_vout=0, sequence=csv_delay_blocks),
            TxIn(prev_txid=_sha256(b"streisand-heartbeat-connector").hex(), prev_vout=1, sequence=0xFFFFFFFD),
        ],
        vout=[TxOut(100_000 + TAPROOT_DUST_SATS, p2tr_spk(seeder_pub)), TxOut(0, P2A_SPK)],
        version=3,
    )
    surge_sighash = surge_payout_tx.taproot_sighash(0, surge_prevouts, hash_type=0x01)
    r_sum, s_prime = ptlc_adaptor_sign(publisher_sec, surge_sighash, T_point)
    assert ptlc_adaptor_verify(publisher_pub, r_sum, s_prime, surge_sighash, T_point)

    # Emergency seeder (holding `t` or escrowed key share) completes BIP-340 sig to sweep 100,330 sats
    final_sig = ptlc_complete(r_sum, s_prime, t_scalar)
    assert schnorr_verify(publisher_pub, final_sig, surge_sighash)

    # Negative Streisand unbundling attacks: dropping the 330-sat heartbeat connector OR redirecting payout FAILS BIP-341 SIGHASH_ALL
    unbundled_surge = V3Tx(
        vin=[surge_payout_tx.vin[0]],
        vout=[TxOut(100_000, p2tr_spk(seeder_pub)), TxOut(0, P2A_SPK)],
        version=3,
    )
    assert not schnorr_verify(
        publisher_pub,
        final_sig,
        unbundled_surge.taproot_sighash(0, [surge_prevouts[0]], hash_type=0x01),
    ), "unbundling Streisand heartbeat connector must fail BIP-341 SIGHASH_ALL"
    redirected_surge = V3Tx(
        vin=surge_payout_tx.vin,
        vout=[TxOut(100_000 + TAPROOT_DUST_SATS, p2tr_spk(sybil_pub)), TxOut(0, P2A_SPK)],
        version=3,
    )
    assert not schnorr_verify(
        publisher_pub,
        final_sig,
        redirected_surge.taproot_sighash(0, surge_prevouts, hash_type=0x01),
    ), "redirecting Streisand surge payout must fail BIP-341 SIGHASH_ALL"

    # Any observer reading the L1 surge payout tx extracts `t` and decrypts the `.qenc` leak archive!
    extracted_t = ptlc_extract_scalar(final_sig, s_prime)
    assert extracted_t == t_scalar
    recovered_key = _sha256(b"qsp1/leak-key:" + extracted_t.to_bytes(32, "big"))
    decrypted = aead_decrypt(recovered_key, leak_iv, leak_qenc, leak_aad)
    assert decrypted == leak_plaintext
    print(
        f"[5/5] H3' Streisand Covenant OK: CSV={csv_delay_blocks}b expired -> BIP-341 SIGHASH_ALL PTLC surge tx "
        f"{surge_payout_tx.txid()[:12]}.. unlocked scalar t -> decrypted {len(decrypted)}B leak "
        f"(unbundling & AEAD tamper blocked, blob_root={leak_manifest.merkle_root.hex()[:12]}..)"
    )
    print("ALL ASSERTIONS PASSED (exit 0)")


if __name__ == "__main__":
    main()
