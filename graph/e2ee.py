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


def ecdh_key(sec: bytes, other_xonly: bytes) -> bytes:
    d = _even_scalar(sec)
    pt = _point_mul(d, lift_x(other_xonly))
    if pt is None:
        raise ValueError("ECDH produced point at infinity")
    return hashlib.sha256(b"qwg-e2ee-v1" + pt[0].to_bytes(32, "big")).digest()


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
    if len(expected) != len(tag) or sum(a ^ b for a, b in zip(expected, tag)) != 0:
        raise ValueError("authentication tag mismatch")
    return chacha20_xor(key, 1, nonce, ct)


def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


# ---------------- QWG-DM1, QWG-GC1 & QWG-ONION1 Envelopes ----------------
DM_PREFIX = "QWG-DM1:"
GC_PREFIX = "QWG-GC1:"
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


def parse_envelope(text: str) -> dict | None:
    s = text.strip()
    if s.startswith(DM_PREFIX):
        raw = _b64d(s[len(DM_PREFIX):])
    elif s.startswith(GC_PREFIX):
        raw = _b64d(s[len(GC_PREFIX):])
    else:
        return None
    env = json.loads(raw.decode("utf-8"))
    if env.get("v") != 1 or env.get("t") not in ("dm", "gc"):
        return None
    return env


def decrypt_envelope(my_sec: bytes, text: str) -> dict:
    env = parse_envelope(text)
    if env is None:
        raise ValueError("not a QWG-DM1 or QWG-GC1 envelope")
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
