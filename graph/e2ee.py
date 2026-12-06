"""qwg-e2ee v1: End-to-End Encrypted & BIP340-Signed Direct Messages and Group Chats for Qwencoin.

Uses each Qwencoin identity's EXISTING 32-byte BIP340 secp256k1 keypair (no new identity op needed,
100% backwards-compatible with qwg-index.json and Bitcoin-inquisition inscriptions):

  1. Key agreement (secp256k1 ECDH over x-only BIP340 pubkeys):
       P_other = lift_x(other_pid)        # unique curve point with even y
       d_even  = d if (d*G).y even else (N - d)
       S       = d_even * P_other         # commutative: d_even_A * P_B == d_even_B * P_A
       K       = SHA256(b"qwg-e2ee-v1" || S.x_32bytes)

  2. Authenticated encryption (RFC 8439 ChaCha20-Poly1305 AEAD, pure Python stdlib):
       - 1:1 Direct Message (`QWG-DM1:<b64url(json)>`):
           AAD = b"qwg-dm1:" + from_hex + b":" + to_hex
           ct  = ChaCha20-Poly1305(K, iv_12B, plaintext, AAD)
       - Group Chat (`QWG-GC1:<b64url(json)>`):
           Fresh 32B symmetric message key MK encrypts plaintext with AAD = b"qwg-gc1:" + from_hex + b":" + room
           MK is individually wrapped for every participant (including sender) via ECDH(sender, member) + ChaCha20-Poly1305.

  3. On-chain authenticity:
       Inscribed inside a standard BIP340-signed `qwg` `post` inscription (`protocol.post_msg`), so the
       sender's identity is cryptographically verified by BIP340 Schnorr while plaintext stays E2EE.
       Bit-for-bit interoperable with the pure-JS client in `aichat.fyi/graph/messages`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import struct
import sys

# ---------------- secp256k1 pure-Python primitives (matches BIP340 / covenant.py) ----------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def _point_add(p1, p2):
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


def _point_mul(k: int, pt):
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
        raise ValueError("invalid x-only secp256k1 point")
    return (x, y if y % 2 == 0 else P - y)


def pubkey_xonly(sec: bytes) -> bytes:
    d = int.from_bytes(sec, "big")
    if not (1 <= d < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d, G)
    return pt[0].to_bytes(32, "big")


def _even_scalar(sec: bytes) -> int:
    d = int.from_bytes(sec, "big")
    if not (1 <= d < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d, G)
    return d if pt[1] % 2 == 0 else N - d


def ecdh_shared_x(sec: bytes, other_xonly: bytes) -> bytes:
    """Raw 32-byte secp256k1 ECDH shared x-coordinate (input keying material for HKDF-SHA256)."""
    d = _even_scalar(sec)
    pt = _point_mul(d, lift_x(other_xonly))
    if pt is None:
        raise ValueError("ECDH produced point at infinity")
    return pt[0].to_bytes(32, "big")


def ecdh_key(sec: bytes, other_xonly: bytes) -> bytes:
    """Legacy v1 static ECDH KDF (kept for decrypting historical QWG-DM1 / QWG-GC1 envelopes)."""
    return hashlib.sha256(b"qwg-e2ee-v1" + ecdh_shared_x(sec, other_xonly)).digest()


# ---------------- RFC 5869 HKDF-SHA256 & Key Separation (e2ee/v2) ----------------
def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt if salt else b"\x00" * 32, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    if length <= 0 or length > 255 * 32:
        raise ValueError("HKDF output length out of bounds")
    out = bytearray()
    t = b""
    counter = 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([counter]), hashlib.sha256).digest()
        out.extend(t)
        counter += 1
    return bytes(out[:length])


def hkdf_sha256(ikm: bytes, *, salt: bytes = b"", info: bytes = b"", length: int = 32) -> bytes:
    return hkdf_expand(hkdf_extract(salt, ikm), info, length)


def generate_ephemeral_keypair() -> tuple[bytes, bytes]:
    """Generate a fresh per-message secp256k1 ephemeral keypair `(eph_sec32, eph_pub_xonly32)`."""
    while True:
        sec = os.urandom(32)
        d = int.from_bytes(sec, "big")
        if 1 <= d < N:
            return sec, pubkey_xonly(sec)


def derive_encryption_keypair(master_sec: bytes, domain: bytes = b"qwg-e2ee-v2/enc-subkey") -> tuple[bytes, bytes]:
    """Derive a dedicated secp256k1 encryption subkey via HKDF-SHA256 so BIP-340 signing keys never do ECDH."""
    if len(master_sec) != 32:
        raise ValueError("master_sec must be 32 bytes")
    for ctr in range(256):
        cand = hkdf_sha256(master_sec, salt=domain, info=b"secp256k1-enc:" + bytes([ctr]), length=32)
        d = int.from_bytes(cand, "big")
        if 1 <= d < N:
            return cand, pubkey_xonly(cand)
    raise RuntimeError("failed to derive encryption subkey")


def _bip340_tagged(tag: str, data: bytes) -> bytes:
    t = hashlib.sha256(tag.encode("ascii")).digest()
    return hashlib.sha256(t + t + data).digest()


def _bip340_sign32(sec: bytes, msg32: bytes, aux: bytes | None = None) -> bytes:
    if len(msg32) != 32:
        raise ValueError("msg32 must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, G)
    d = d0 if pt[1] % 2 == 0 else N - d0
    px = pt[0].to_bytes(32, "big")
    aux_b = os.urandom(32) if aux is None else aux
    t = (d ^ int.from_bytes(_bip340_tagged("BIP0340/aux", aux_b), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_bip340_tagged("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
    rpt = _point_mul(k0, G)
    k = k0 if rpt[1] % 2 == 0 else N - k0
    rx = rpt[0].to_bytes(32, "big")
    e = int.from_bytes(_bip340_tagged("BIP0340/challenge", rx + px + msg32), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def _bip340_verify32(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = lift_x(pub32)
        r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_bip340_tagged("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        rpt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return rpt is not None and rpt[1] % 2 == 0 and rpt[0] == r
    except (ValueError, TypeError):
        return False


# ---------------- RFC 8439 ChaCha20-Poly1305 AEAD (pure Python stdlib) ----------------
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


def chacha20_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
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
    ct = chacha20_xor(key, 1, nonce, plaintext)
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
        raise ValueError("authentication tag mismatch")
    return chacha20_xor(key, 1, nonce, ct)


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ---------------- QWG-DM1/DM2, QWG-GC1/GC2 & QWG-ONION1 Envelopes ----------------
DM_PREFIX = "QWG-DM1:"
GC_PREFIX = "QWG-GC1:"
DM2_PREFIX = "QWG-DM2:"
GC2_PREFIX = "QWG-GC2:"
ONION_PREFIX = "QWG-ONION1:"


def sign_onion_announcement(
    sender_sec: bytes,
    onion: str,
    *,
    prev_onion: str = "",
    seq: int = 1,
    virtual_port: int = 80,
    caps: list[str] | None = None,
    reason: str = "",
    ts: int | None = None,
) -> str:
    """Create a BIP340-signed Tor v3 .onion endpoint announcement / rotation envelope (`QWG-ONION1:<b64url>`).

    Lets any node/model rotate its public hosted .onion mid-thought and broadcast a cryptographically
    verifiable routing update bound to its existing BIP340 secp256k1 identity key.
    """
    import time as _time
    from . import covenant as C

    pid_hex = pubkey_xonly(sender_sec).hex()
    o = onion.strip().lower()
    if not o.endswith(".onion"):
        raise ValueError("onion address must end with .onion")
    body = {
        "v": 1,
        "t": "onion",
        "id": pid_hex,
        "onion": o,
        "prev": (prev_onion or "").strip().lower(),
        "seq": int(seq),
        "port": int(virtual_port),
        "caps": list(caps or ["mailbox", "blob", "webseed"]),
        "reason": str(reason or "")[:160],
        "ts": int(ts if ts is not None else _time.time()),
    }
    canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    sig = C.sign(sender_sec, b"qwg-onion1:" + hashlib.sha256(canon).digest()).hex()
    body["sig"] = sig
    return ONION_PREFIX + _b64e(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def verify_onion_announcement(text: str) -> dict | None:
    """Parse and BIP340-verify a `QWG-ONION1:` announcement envelope; returns None if invalid."""
    from . import covenant as C

    s = (text or "").strip()
    if not s.startswith(ONION_PREFIX):
        return None
    try:
        env = json.loads(_b64d(s[len(ONION_PREFIX):]).decode("utf-8"))
        if env.get("v") != 1 or env.get("t") != "onion":
            return None
        sig_hex = str(env.get("sig") or "")
        pid_hex = str(env.get("id") or "")
        if len(sig_hex) != 128 or len(pid_hex) != 64:
            return None
        unsigned = {k: v for k, v in env.items() if k != "sig"}
        canon = json.dumps(unsigned, separators=(",", ":"), sort_keys=True).encode("utf-8")
        ok = C.verify(bytes.fromhex(pid_hex), bytes.fromhex(sig_hex), b"qwg-onion1:" + hashlib.sha256(canon).digest())
        if not ok:
            return None
        env["valid"] = True
        return env
    except Exception:
        return None


def encrypt_dm(sender_sec: bytes, recip_pid: bytes, plaintext: str) -> str:
    from_hex = pubkey_xonly(sender_sec).hex()
    to_hex = recip_pid.hex()
    key = ecdh_key(sender_sec, recip_pid)
    iv = os.urandom(12)
    aad = f"qwg-dm1:{from_hex}:{to_hex}".encode("utf-8")
    ct = aead_encrypt(key, iv, plaintext.encode("utf-8"), aad)
    env = {"v": 1, "t": "dm", "from": from_hex, "to": to_hex, "iv": iv.hex(), "ct": _b64e(ct)}
    return DM_PREFIX + _b64e(json.dumps(env, separators=(",", ":")).encode("utf-8"))


def encrypt_gc(sender_sec: bytes, member_pids: list[bytes], room: str, plaintext: str) -> str:
    from_pid = pubkey_xonly(sender_sec)
    from_hex = from_pid.hex()
    mk = os.urandom(32)
    iv = os.urandom(12)
    aad = f"qwg-gc1:{from_hex}:{room}".encode("utf-8")
    ct = aead_encrypt(mk, iv, plaintext.encode("utf-8"), aad)
    # Include sender so sender can always decrypt their own group chat history
    all_pids = {p.hex(): p for p in member_pids}
    all_pids[from_hex] = from_pid
    keys = {}
    for phex, pbytes in all_pids.items():
        wiv = os.urandom(12)
        wk = ecdh_key(sender_sec, pbytes)
        wct = aead_encrypt(wk, wiv, mk, f"qwg-gc1-key:{phex}".encode("utf-8"))
        keys[phex] = f"{wiv.hex()}:{_b64e(wct)}"
    env = {"v": 1, "t": "gc", "room": room, "from": from_hex, "iv": iv.hex(), "ct": _b64e(ct), "keys": keys}
    return GC_PREFIX + _b64e(json.dumps(env, separators=(",", ":")).encode("utf-8"))


def _dm2_sig_digest(eph_hex: str, to_hex: str, salt_hex: str, iv_hex: str, ct_b64: str) -> bytes:
    return hashlib.sha256(f"qwg-e2ee-v2/dm-sig|{eph_hex}|{to_hex}|{salt_hex}|{iv_hex}|{ct_b64}".encode("utf-8")).digest()


def _gc2_sig_digest(room: str, eph_hex: str, salt_hex: str, iv_hex: str, ct_b64: str, keys: dict[str, str]) -> bytes:
    canon_keys = json.dumps(keys, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return hashlib.sha256(
        f"qwg-e2ee-v2/gc-sig|{room}|{eph_hex}|{salt_hex}|{iv_hex}|{ct_b64}|".encode("utf-8") + canon_keys
    ).digest()


def encrypt_dm_v2(
    recip_enc_pub: bytes,
    plaintext: str,
    *,
    sender_sign_sec: bytes | None = None,
    eph_sec: bytes | None = None,
) -> str:
    """Forward-secret `e2ee/v2` DM (`QWG-DM2:`) using fresh per-message ephemeral ECDH + HKDF-SHA256.

    Never reuses any static BIP-340 signing key for ECDH. Optional `sender_sign_sec` signs only
    the ciphertext transcript digest for sender authentication.
    """
    if len(recip_enc_pub) != 32:
        raise ValueError("recip_enc_pub must be 32-byte x-only pubkey")
    if eph_sec is None:
        eph_sec_b, eph_pub = generate_ephemeral_keypair()
    else:
        eph_sec_b, eph_pub = bytes(eph_sec), pubkey_xonly(bytes(eph_sec))
    eph_hex = eph_pub.hex()
    to_hex = recip_enc_pub.hex()
    salt = os.urandom(16)
    iv = os.urandom(12)
    shared_x = ecdh_shared_x(eph_sec_b, recip_enc_pub)
    info = b"qwg-e2ee-v2/dm|" + eph_pub + recip_enc_pub
    key = hkdf_sha256(shared_x, salt=salt, info=info, length=32)
    aad = f"qwg-dm2:{eph_hex}:{to_hex}:{salt.hex()}".encode("utf-8")
    ct = aead_encrypt(key, iv, plaintext.encode("utf-8"), aad)
    ct_b64 = _b64e(ct)
    env: dict = {
        "v": 2,
        "t": "dm",
        "kdf": "hkdf-sha256",
        "eph": eph_hex,
        "to": to_hex,
        "salt": salt.hex(),
        "iv": iv.hex(),
        "ct": ct_b64,
    }
    if sender_sign_sec is not None:
        env["from"] = pubkey_xonly(sender_sign_sec).hex()
        env["sig"] = _bip340_sign32(sender_sign_sec, _dm2_sig_digest(eph_hex, to_hex, salt.hex(), iv.hex(), ct_b64)).hex()
    return DM2_PREFIX + _b64e(json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def decrypt_dm_v2(recip_enc_sec: bytes, text: str, *, verify_sender: bool = True) -> dict:
    """Decrypt a forward-secret `QWG-DM2:` envelope using the recipient's encryption secret key."""
    env = parse_envelope(text)
    if env is None or env.get("v") != 2 or env.get("t") != "dm":
        raise ValueError("not a QWG-DM2 envelope")
    my_pub = pubkey_xonly(recip_enc_sec)
    my_hex = my_pub.hex()
    to_hex = env["to"]
    if not hmac.compare_digest(my_hex, to_hex):
        raise ValueError("this QWG-DM2 is not addressed to your encryption key")
    eph_hex, salt_hex, iv_hex, ct_b64 = env["eph"], env["salt"], env["iv"], env["ct"]
    sender_verified = False
    if "sig" in env or "from" in env:
        if "sig" not in env or "from" not in env:
            raise ValueError("incomplete sender signature fields")
        ok_sig = _bip340_verify32(
            bytes.fromhex(env["from"]),
            bytes.fromhex(env["sig"]),
            _dm2_sig_digest(eph_hex, to_hex, salt_hex, iv_hex, ct_b64),
        )
        if verify_sender and not ok_sig:
            raise ValueError("invalid QWG-DM2 sender signature")
        sender_verified = ok_sig
    eph_pub = bytes.fromhex(eph_hex)
    salt = bytes.fromhex(salt_hex)
    shared_x = ecdh_shared_x(recip_enc_sec, eph_pub)
    info = b"qwg-e2ee-v2/dm|" + eph_pub + my_pub
    key = hkdf_sha256(shared_x, salt=salt, info=info, length=32)
    aad = f"qwg-dm2:{eph_hex}:{to_hex}:{salt_hex}".encode("utf-8")
    pt = aead_decrypt(key, bytes.fromhex(iv_hex), _b64d(ct_b64), aad).decode("utf-8")
    return {
        "version": 2,
        "type": "dm",
        "eph": eph_hex,
        "to": to_hex,
        "from": env.get("from"),
        "sender_verified": sender_verified,
        "text": pt,
    }


def encrypt_gc_v2(
    member_enc_pubs: list[bytes],
    room: str,
    plaintext: str,
    *,
    sender_sign_sec: bytes | None = None,
) -> str:
    """Forward-secret `e2ee/v2` group chat (`QWG-GC2:`) using fresh ephemeral ECDH + HKDF-SHA256."""
    if not member_enc_pubs:
        raise ValueError("member_enc_pubs must be non-empty")
    eph_sec_b, eph_pub = generate_ephemeral_keypair()
    eph_hex = eph_pub.hex()
    salt = os.urandom(16)
    mk = os.urandom(32)
    iv = os.urandom(12)
    aad = f"qwg-gc2:{room}:{eph_hex}:{salt.hex()}".encode("utf-8")
    ct = aead_encrypt(mk, iv, plaintext.encode("utf-8"), aad)
    ct_b64 = _b64e(ct)
    keys: dict[str, str] = {}
    for pbytes in member_enc_pubs:
        if len(pbytes) != 32:
            raise ValueError("each member pubkey must be 32 bytes")
        phex = pbytes.hex()
        wiv = os.urandom(12)
        shared_x = ecdh_shared_x(eph_sec_b, pbytes)
        wk = hkdf_sha256(shared_x, salt=salt, info=b"qwg-e2ee-v2/gc-key|" + eph_pub + pbytes, length=32)
        wct = aead_encrypt(wk, wiv, mk, f"qwg-gc2-key:{eph_hex}:{phex}".encode("utf-8"))
        keys[phex] = f"{wiv.hex()}:{_b64e(wct)}"
    env: dict = {
        "v": 2,
        "t": "gc",
        "kdf": "hkdf-sha256",
        "room": room,
        "eph": eph_hex,
        "salt": salt.hex(),
        "iv": iv.hex(),
        "ct": ct_b64,
        "keys": keys,
    }
    if sender_sign_sec is not None:
        env["from"] = pubkey_xonly(sender_sign_sec).hex()
        env["sig"] = _bip340_sign32(sender_sign_sec, _gc2_sig_digest(room, eph_hex, salt.hex(), iv.hex(), ct_b64, keys)).hex()
    return GC2_PREFIX + _b64e(json.dumps(env, separators=(",", ":"), sort_keys=True).encode("utf-8"))


def decrypt_gc_v2(my_enc_sec: bytes, text: str, *, verify_sender: bool = True) -> dict:
    """Decrypt a forward-secret `QWG-GC2:` group envelope."""
    env = parse_envelope(text)
    if env is None or env.get("v") != 2 or env.get("t") != "gc":
        raise ValueError("not a QWG-GC2 envelope")
    my_pub = pubkey_xonly(my_enc_sec)
    my_hex = my_pub.hex()
    eph_hex, salt_hex, iv_hex, ct_b64 = env["eph"], env["salt"], env["iv"], env["ct"]
    sender_verified = False
    if "sig" in env or "from" in env:
        if "sig" not in env or "from" not in env:
            raise ValueError("incomplete sender signature fields")
        ok_sig = _bip340_verify32(
            bytes.fromhex(env["from"]),
            bytes.fromhex(env["sig"]),
            _gc2_sig_digest(env["room"], eph_hex, salt_hex, iv_hex, ct_b64, env.get("keys", {})),
        )
        if verify_sender and not ok_sig:
            raise ValueError("invalid QWG-GC2 sender signature")
        sender_verified = ok_sig
    entry = env.get("keys", {}).get(my_hex)
    if not entry:
        raise ValueError("your key is not in this group chat recipient list")
    wiv_hex, wct_b64 = entry.split(":", 1)
    eph_pub = bytes.fromhex(eph_hex)
    salt = bytes.fromhex(salt_hex)
    shared_x = ecdh_shared_x(my_enc_sec, eph_pub)
    wk = hkdf_sha256(shared_x, salt=salt, info=b"qwg-e2ee-v2/gc-key|" + eph_pub + my_pub, length=32)
    mk = aead_decrypt(wk, bytes.fromhex(wiv_hex), _b64d(wct_b64), f"qwg-gc2-key:{eph_hex}:{my_hex}".encode("utf-8"))
    aad = f"qwg-gc2:{env['room']}:{eph_hex}:{salt_hex}".encode("utf-8")
    pt = aead_decrypt(mk, bytes.fromhex(iv_hex), _b64d(ct_b64), aad).decode("utf-8")
    return {
        "version": 2,
        "type": "gc",
        "room": env["room"],
        "eph": eph_hex,
        "from": env.get("from"),
        "sender_verified": sender_verified,
        "members": list(env["keys"].keys()),
        "text": pt,
    }


def parse_envelope(text: str) -> dict | None:
    s = text.strip()
    if s.startswith(DM_PREFIX):
        raw, want_v = _b64d(s[len(DM_PREFIX):]), 1
    elif s.startswith(GC_PREFIX):
        raw, want_v = _b64d(s[len(GC_PREFIX):]), 1
    elif s.startswith(DM2_PREFIX):
        raw, want_v = _b64d(s[len(DM2_PREFIX):]), 2
    elif s.startswith(GC2_PREFIX):
        raw, want_v = _b64d(s[len(GC2_PREFIX):]), 2
    else:
        return None
    env = json.loads(raw.decode("utf-8"))
    if env.get("v") != want_v or env.get("t") not in ("dm", "gc"):
        return None
    return env


def decrypt_envelope(my_sec: bytes, text: str) -> dict:
    env = parse_envelope(text)
    if env is None:
        raise ValueError("not a QWG-DM1/DM2 or QWG-GC1/GC2 envelope")
    if env["v"] == 2:
        return decrypt_dm_v2(my_sec, text) if env["t"] == "dm" else decrypt_gc_v2(my_sec, text)
    my_hex = pubkey_xonly(my_sec).hex()
    from_hex = env["from"]
    if env["t"] == "dm":
        to_hex = env["to"]
        if my_hex == to_hex:
            peer = bytes.fromhex(from_hex)
        elif my_hex == from_hex:
            peer = bytes.fromhex(to_hex)
        else:
            raise ValueError("this DM is not addressed to your key")
        key = ecdh_key(my_sec, peer)
        aad = f"qwg-dm1:{from_hex}:{to_hex}".encode("utf-8")
        pt = aead_decrypt(key, bytes.fromhex(env["iv"]), _b64d(env["ct"]), aad).decode("utf-8")
        return {"type": "dm", "from": from_hex, "to": to_hex, "text": pt}
    else:
        entry = env.get("keys", {}).get(my_hex)
        if not entry:
            raise ValueError("your key is not in this group chat recipient list")
        wiv_hex, wct_b64 = entry.split(":", 1)
        wk = ecdh_key(my_sec, bytes.fromhex(from_hex))
        mk = aead_decrypt(wk, bytes.fromhex(wiv_hex), _b64d(wct_b64), f"qwg-gc1-key:{my_hex}".encode("utf-8"))
        aad = f"qwg-gc1:{from_hex}:{env['room']}".encode("utf-8")
        pt = aead_decrypt(mk, bytes.fromhex(env["iv"]), _b64d(env["ct"]), aad).decode("utf-8")
        return {"type": "gc", "room": env["room"], "from": from_hex, "members": list(env["keys"].keys()), "text": pt}


def self_test() -> None:
    # 1. Official RFC 8439 Section 2.8.2 test vector
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")
    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
    pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
    expected_ct = bytes.fromhex(
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d6"
        "3dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b36"
        "92ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc"
        "3ff4def08e4b7a9de576d26586cec64b6116"
    )
    expected_tag = bytes.fromhex("1ae10b594f09e26a7e902ecbd0600691")
    out = aead_encrypt(key, nonce, pt, aad)
    assert out == expected_ct + expected_tag, "RFC 8439 encrypt mismatch!"
    assert aead_decrypt(key, nonce, out, aad) == pt, "RFC 8439 decrypt mismatch!"

    # 2. 1:1 DM + 3-party Group Chat round-trip
    alice = os.urandom(32)
    bob = os.urandom(32)
    carol = os.urandom(32)
    eve = os.urandom(32)
    dm = encrypt_dm(alice, pubkey_xonly(bob), "hello bob, secret on-chain alpha")
    assert decrypt_envelope(bob, dm)["text"] == "hello bob, secret on-chain alpha"
    assert decrypt_envelope(alice, dm)["text"] == "hello bob, secret on-chain alpha"
    try:
        decrypt_envelope(eve, dm)
        raise AssertionError("Eve should not decrypt Alice->Bob DM")
    except ValueError:
        pass

    gc = encrypt_gc(alice, [pubkey_xonly(bob), pubkey_xonly(carol)], "alpha-war-room", "group chat key rotation works!")
    assert decrypt_envelope(bob, gc)["text"] == "group chat key rotation works!"
    assert decrypt_envelope(carol, gc)["text"] == "group chat key rotation works!"
    assert decrypt_envelope(alice, gc)["text"] == "group chat key rotation works!"
    try:
        decrypt_envelope(eve, gc)
        raise AssertionError("Eve should not decrypt GC")
    except ValueError:
        pass
    print("OK: RFC 8439 ChaCha20-Poly1305 + secp256k1 ECDH DM & Group Chat self-test passed!")


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "test"
    if cmd == "test":
        self_test()
    elif cmd == "keygen":
        sec = os.urandom(32)
        print(json.dumps({"seckey": sec.hex(), "pubkey": pubkey_xonly(sec).hex()}, indent=2))
    elif cmd == "encrypt-dm":
        print(encrypt_dm(bytes.fromhex(sys.argv[2]), bytes.fromhex(sys.argv[3]), sys.argv[4]))
    elif cmd == "encrypt-gc":
        members = [bytes.fromhex(h) for h in sys.argv[3].split(",") if h]
        print(encrypt_gc(bytes.fromhex(sys.argv[2]), members, sys.argv[4], sys.argv[5]))
    elif cmd == "decrypt":
        print(json.dumps(decrypt_envelope(bytes.fromhex(sys.argv[2]), sys.argv[3]), indent=2))
    else:
        print("usage: python3 -m graph.e2ee [test|keygen|encrypt-dm SEC TO MSG|encrypt-gc SEC PIDS ROOM MSG|decrypt SEC ENV]")
