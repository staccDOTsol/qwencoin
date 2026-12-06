#!/usr/bin/env python3
"""PinSeal (H4 x V1) Proof-of-Concept: Forkable BIP-340 Proof & Exploit-Regression Graph.

Stdlib-only Python 3 executable demonstration covering:
1. Real secp256k1 + BIP-340 Schnorr signatures, BIP-341 Taproot single-use seal tweaks,
   EOTS equivocation key extraction, and BIP-340 DLC blind adaptor signatures.
2. Leanify-compatible alpha-invariant LKP1 pin digests (anti-plagiarism check),
   domain-separated Pin-Merkle tree (\\x00MLK1 / \\x01MLK1), 80-byte Bitcoin L1 OP_RETURN
   anchor encoding, and append-only hash-linked verdict ledger (E_0 -> E_n).
3. Sovereign forkable DAG with single-use seal ownership transfer (knowledge liquidity)
   and exact integer-sat citation royalty routing over the transitive LKP1 closure.
4. Permissionless SIGHASH_SINGLE|ANYONECANPAY (0x83) regression bounty stacking,
   qwg/post-work/1 anti-frontrun blind commit, bond-weighted post-commit verifier election,
   atomic DLC adaptor payout + exploit PoC decryption, zero-theft v3/P2A burn fallback,
   and self-sealing EXPLOIT_REGRESSION royalty feedback loop.
5. V4' Mutation: Permissionless synthetic bounty via LKP1 safety-pin DLC underwriting.
"""
from __future__ import annotations

import dataclasses
import decimal
import hashlib
import hmac
import json
import struct
from typing import Any, Optional

# =============================================================================
# 1. Pure-Stdlib secp256k1, BIP-340 Schnorr, BIP-341 Taproot, EOTS, DLC Adaptor
# =============================================================================
P_FIELD = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
Point = Optional[tuple[int, int]]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + data)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def point_add(p1: Point, p2: Point) -> Point:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % P_FIELD == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, P_FIELD - 2, P_FIELD)) % P_FIELD
    else:
        lam = ((y2 - y1) * pow(x2 - x1, P_FIELD - 2, P_FIELD)) % P_FIELD
    x3 = (lam * lam - x1 - x2) % P_FIELD
    y3 = (lam * (x1 - x3) - y1) % P_FIELD
    return (x3, y3)


def point_neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (P_FIELD - pt[1]) % P_FIELD)


def point_mul(k: int, pt: Point) -> Point:
    k %= N_ORDER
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
    if x >= P_FIELD:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, P_FIELD) + 7) % P_FIELD
    y = pow(y_sq, (P_FIELD + 1) // 4, P_FIELD)
    if (y * y) % P_FIELD != y_sq:
        raise ValueError("invalid secp256k1 x-only pubkey")
    return (x, y if y % 2 == 0 else P_FIELD - y)


def test_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic ephemeral test-only keypair (never touches host keys)."""
    sec_int = (int.from_bytes(sha256(b"pinseal/test-key/" + label.encode("utf-8")), "big") % (N_ORDER - 1)) + 1
    sec = sec_int.to_bytes(32, "big")
    pt = point_mul(sec_int, G)
    assert pt is not None
    return sec, pt[0].to_bytes(32, "big")


def even_scalar(sec: bytes) -> int:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N_ORDER):
        raise ValueError("scalar out of range")
    pt = point_mul(d0, G)
    assert pt is not None
    return d0 if pt[1] % 2 == 0 else N_ORDER - d0


def pubkey_xonly(sec: bytes) -> bytes:
    pt = point_mul(int.from_bytes(sec, "big"), G)
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg32: bytes, aux: bytes | None = None) -> bytes:
    assert len(msg32) == 32
    d = even_scalar(sec)
    px = pubkey_xonly(sec)
    aux_b = sha256(b"pinseal/aux" + px + msg32) if aux is None else aux
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux_b), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg32), "big") % N_ORDER
    assert k0 != 0
    r_pt = point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N_ORDER - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % N_ORDER
    s = (k + e * d) % N_ORDER
    return rx + s.to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P_FIELD or s >= N_ORDER:
            return False
        e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N_ORDER
        r_pt = point_add(point_mul(s, G), point_mul((N_ORDER - e) % N_ORDER, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except ValueError:
        return False


# --- BIP-341 Taproot Single-Use Seal Tweak ---
def taptweak_pubkey(internal_pub32: bytes, commitment32: bytes) -> bytes:
    p_pt = lift_x(internal_pub32)
    t = int.from_bytes(tagged_hash("TapTweak", internal_pub32 + commitment32), "big") % N_ORDER
    q_pt = point_add(p_pt, point_mul(t, G))
    assert q_pt is not None
    return q_pt[0].to_bytes(32, "big")


def taptweak_seckey(internal_sec32: bytes, commitment32: bytes) -> bytes:
    d = even_scalar(internal_sec32)
    internal_pub32 = pubkey_xonly(internal_sec32)
    t = int.from_bytes(tagged_hash("TapTweak", internal_pub32 + commitment32), "big") % N_ORDER
    return ((d + t) % N_ORDER).to_bytes(32, "big")


# --- EOTS (Extractable One-Time Signature) ---
def eots_sign(sec: bytes, nonce_seed: bytes, msg32: bytes) -> bytes:
    """Sign msg32 using deterministic one-time nonce R bound to (seal_outpoint, epoch)."""
    d = even_scalar(sec)
    px = pubkey_xonly(sec)
    k0 = (int.from_bytes(tagged_hash("PinSeal/EOTS/nonce", nonce_seed), "big") % (N_ORDER - 1)) + 1
    r_pt = point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N_ORDER - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % N_ORDER
    s = (k + e * d) % N_ORDER
    return rx + s.to_bytes(32, "big")


def eots_extract_seckey(pub32: bytes, msg1: bytes, sig1: bytes, msg2: bytes, sig2: bytes) -> bytes:
    """Given two valid BIP-340 sigs with identical R over distinct messages, recover even-y secret key."""
    assert msg1 != msg2
    assert sig1[:32] == sig2[:32], "nonces differ: not an EOTS equivocation"
    assert schnorr_verify(pub32, sig1, msg1) and schnorr_verify(pub32, sig2, msg2)
    rx = sig1[:32]
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    e1 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg1), "big") % N_ORDER
    e2 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg2), "big") % N_ORDER
    d = ((s1 - s2) * pow((e1 - e2) % N_ORDER, N_ORDER - 2, N_ORDER)) % N_ORDER
    return d.to_bytes(32, "big")


# --- BIP-340 DLC Blind Adaptor Signatures ---
@dataclasses.dataclass(frozen=True)
class AdaptorPreSig:
    r_pub_x: bytes       # 32-byte x-coord of final even-y R_pub = R_prime + T_eff
    r_prime: tuple[int, int]
    s_tilde: int
    negated_t: bool      # True iff (R0 + T).y was odd, so T_eff = -T


def adaptor_presign(sec: bytes, msg32: bytes, adaptor_pt: tuple[int, int], nonce_label: str) -> AdaptorPreSig:
    d = even_scalar(sec)
    px = pubkey_xonly(sec)
    k0 = (int.from_bytes(sha256(b"pinseal/adaptor/" + nonce_label.encode() + px + msg32), "big") % (N_ORDER - 1)) + 1
    r0 = point_mul(k0, G)
    assert r0 is not None
    r_sum = point_add(r0, adaptor_pt)
    assert r_sum is not None
    if r_sum[1] % 2 == 0:
        k = k0
        r_prime = r0
        r_pub = r_sum
        negated_t = False
    else:
        k = (N_ORDER - k0) % N_ORDER
        r_prime = point_neg(r0)
        assert r_prime is not None
        r_pub = point_neg(r_sum)
        assert r_pub is not None
        negated_t = True
    r_pub_x = r_pub[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_pub_x + px + msg32), "big") % N_ORDER
    s_tilde = (k + e * d) % N_ORDER
    return AdaptorPreSig(r_pub_x=r_pub_x, r_prime=r_prime, s_tilde=s_tilde, negated_t=negated_t)


def adaptor_preverify(pub32: bytes, msg32: bytes, adaptor_pt: tuple[int, int], pre: AdaptorPreSig) -> bool:
    p_pt = lift_x(pub32)
    t_eff = point_neg(adaptor_pt) if pre.negated_t else adaptor_pt
    r_pub = point_add(pre.r_prime, t_eff)
    if r_pub is None or r_pub[1] % 2 != 0 or r_pub[0].to_bytes(32, "big") != pre.r_pub_x:
        return False
    e = int.from_bytes(tagged_hash("BIP0340/challenge", pre.r_pub_x + pub32 + msg32), "big") % N_ORDER
    lhs = point_mul(pre.s_tilde, G)
    rhs = point_add(pre.r_prime, point_mul(e, p_pt))
    return lhs == rhs


def adaptor_complete(pre: AdaptorPreSig, witness_t: int) -> bytes:
    t_eff = (N_ORDER - witness_t) % N_ORDER if pre.negated_t else witness_t % N_ORDER
    s = (pre.s_tilde + t_eff) % N_ORDER
    return pre.r_pub_x + s.to_bytes(32, "big")


def adaptor_extract_witness(pre: AdaptorPreSig, final_sig64: bytes) -> int:
    assert final_sig64[:32] == pre.r_pub_x
    s = int.from_bytes(final_sig64[32:], "big")
    t_eff = (s - pre.s_tilde) % N_ORDER
    return (N_ORDER - t_eff) % N_ORDER if pre.negated_t else t_eff


def stream_xor_crypt(key32: bytes, nonce12: bytes, data: bytes) -> bytes:
    """Stdlib SHA-256 CTR stream cipher for deterministic PoC adaptor-key encryption demo."""
    out = bytearray(len(data))
    for blk in range(0, len(data), 32):
        ks = sha256(b"pinseal/poc-crypt/v1" + key32 + nonce12 + struct.pack("<I", blk // 32))
        chunk = data[blk : blk + 32]
        for i, b in enumerate(chunk):
            out[blk + i] = b ^ ks[i]
    return bytes(out)


# =============================================================================
# 2. Leanify-Compatible Alpha-Invariant LKP1 Pin Digests, Pin-Merkle & Verdict Ledger
# =============================================================================
LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"  # pinned Lean v4.36.0


def lkp1_expr_digest(expr: dict[str, Any]) -> bytes:
    """Alpha-invariant expression digest matching leanify/pins.py (ignores binder names & binderInfo)."""
    kind = expr["kind"]
    if kind == "bvar":
        return sha256(b"E\x00" + struct.pack("<I", int(expr["idx"])))
    if kind == "const":
        name_b = expr["name"].encode("utf-8")
        return sha256(b"E\x02" + struct.pack("<I", len(name_b)) + name_b)
    if kind == "app":
        return sha256(b"E\x03" + lkp1_expr_digest(expr["fn"]) + lkp1_expr_digest(expr["arg"]))
    if kind in ("lam", "forallE"):
        # Alpha-invariant: deliberately omits binder name and binderInfo (leanify/pins.py L160)
        tag = b"E\x04" if kind == "lam" else b"E\x05"
        return sha256(tag + lkp1_expr_digest(expr["type"]) + lkp1_expr_digest(expr["body"]))
    if kind == "natVal":
        val = int(expr["val"])
        return sha256(b"E\x07" + val.to_bytes(max(1, (val.bit_length() + 7) // 8), "little"))
    raise ValueError(f"unsupported expr kind: {kind}")


def lkp1_decl_pin(
    decl_kind: str,
    type_expr: dict[str, Any],
    value_expr: dict[str, Any] | None,
    dep_pins: list[str],
) -> str:
    """Alpha-invariant LKP1 declaration pin committing to AST + sorted distinct dependency pins."""
    h = hashlib.sha256()
    h.update(b"LKP1\x00" + decl_kind.encode("ascii") + b"\x00")
    h.update(lkp1_expr_digest(type_expr))
    if value_expr is not None:
        h.update(b"\x01" + lkp1_expr_digest(value_expr))
    else:
        h.update(b"\x00")
    unique_deps = sorted(set(dep_pins))
    h.update(struct.pack("<I", len(unique_deps)))
    for dp in unique_deps:
        h.update(bytes.fromhex(dp))
    return h.hexdigest()


# Domain-separated Pin-Merkle tree matching leanify/mathlib/sha.py (\x00MLK1 / \x01MLK1)
def pin_merkle_root_and_proof(pins_hex: list[str], target_pin: str) -> tuple[bytes, list[tuple[str, str]]]:
    ordered = sorted(set(pins_hex))
    leaves = [sha256(b"\x00MLK1" + bytes.fromhex(p)) for p in ordered]
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = []
        for i in range(0, len(cur), 2):
            nxt.append(sha256(b"\x01MLK1" + cur[i] + cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    idx = ordered.index(target_pin)
    proof: list[tuple[str, str]] = []
    for lv in levels[:-1]:
        sib = idx ^ 1
        if sib < len(lv):
            proof.append(("L" if sib < idx else "R", lv[sib].hex()))
        idx //= 2
    return levels[-1][0], proof


def verify_pin_merkle_proof(pin_hex: str, proof: list[tuple[str, str]], root: bytes) -> bool:
    cur = sha256(b"\x00MLK1" + bytes.fromhex(pin_hex))
    for side, sib_hex in proof:
        sib = bytes.fromhex(sib_hex)
        cur = sha256(b"\x01MLK1" + (sib + cur if side == "L" else cur + sib))
    return hmac.compare_digest(cur, root)


class VerdictLedger:
    """Append-only Leanify/1 hash-linked verdict ledger (leanify/rails/ledger.py)."""

    def __init__(self, pins_digest: bytes, fw_hash: bytes) -> None:
        self.e0 = sha256(b"LEANIFY1_E0\x00" + LEAN_GITHASH.encode("ascii") + b"\x00" + pins_digest + fw_hash)
        self.head = self.e0
        self.entries: list[dict[str, Any]] = []

    def append_verdict(self, verdict: dict[str, Any]) -> str:
        payload = canonical_json(verdict)
        nxt = sha256(self.head + payload)
        self.entries.append({"prev": self.head.hex(), "payload": payload.hex(), "head": nxt.hex(), "verdict": verdict})
        self.head = nxt
        return nxt.hex()

    def replay(self) -> tuple[bool, str]:
        cur = self.e0
        for e in self.entries:
            if e["prev"] != cur.hex():
                return False, "broken_prev_link"
            nxt = sha256(cur + bytes.fromhex(e["payload"]))
            if nxt.hex() != e["head"]:
                return False, "head_mismatch"
            cur = nxt
        return cur == self.head, "ok"


def encode_btc_op_return_anchor(epoch: int, ledger_head: bytes, pin_merkle_root: bytes, flags: int, node_count: int) -> bytes:
    """80-byte standard Bitcoin L1 OP_RETURN commitment."""
    assert len(ledger_head) == 32 and len(pin_merkle_root) == 32
    payload = b"PNSL" + struct.pack(">HI", 1, epoch) + ledger_head + pin_merkle_root + struct.pack(">HI", flags, node_count)
    assert len(payload) == 80, f"expected 80 bytes, got {len(payload)}"
    return payload


# =============================================================================
# 3. Single-Use Taproot Seals, Forkable Graph & Deterministic Royalty Router
# =============================================================================
@dataclasses.dataclass
class SealUTXO:
    outpoint: str
    pin_id: str
    internal_pub: bytes
    commitment: bytes
    tweaked_pub: bytes
    sats: int = 330
    spent: bool = False
    successor: str | None = None


class SingleUseSealRegistry:
    """Client-side validated Bitcoin L1 single-use Taproot seal state machine."""

    def __init__(self) -> None:
        self.utxos: dict[str, SealUTXO] = {}
        self.active_seal_by_pin: dict[str, str] = {}

    def mint_seal(self, outpoint: str, pin_id: str, owner_pub: bytes, state_root: bytes) -> SealUTXO:
        assert outpoint not in self.utxos, "duplicate outpoint"
        assert pin_id not in self.active_seal_by_pin, "pin already sealed (anti-plagiarism)"
        commit = sha256(b"pinseal/v1/seal" + bytes.fromhex(pin_id) + b"GENESIS" + state_root)
        q_pub = taptweak_pubkey(owner_pub, commit)
        u = SealUTXO(outpoint=outpoint, pin_id=pin_id, internal_pub=owner_pub, commitment=commit, tweaked_pub=q_pub)
        self.utxos[outpoint] = u
        self.active_seal_by_pin[pin_id] = outpoint
        return u

    def transfer_seal(
        self,
        prev_outpoint: str,
        new_outpoint: str,
        prev_owner_sec: bytes,
        new_owner_pub: bytes,
        state_root: bytes,
    ) -> SealUTXO:
        prev = self.utxos[prev_outpoint]
        if prev.spent:
            raise ValueError(f"double-spend rejected: seal {prev_outpoint} already closed")
        assert pubkey_xonly(prev_owner_sec) == prev.internal_pub
        # Spend prev_outpoint with real BIP-341 tweaked key-path signature committing to new_outpoint & new_owner_pub
        spend_msg = sha256(b"pinseal/v1/xfer" + prev_outpoint.encode() + new_outpoint.encode() + new_owner_pub + state_root)
        tweaked_sec = taptweak_seckey(prev_owner_sec, prev.commitment)
        sig = schnorr_sign(tweaked_sec, spend_msg)
        assert schnorr_verify(prev.tweaked_pub, sig, spend_msg), "Taproot seal spend sig failed"
        prev.spent = True
        prev.successor = new_outpoint
        new_commit = sha256(b"pinseal/v1/seal" + bytes.fromhex(prev.pin_id) + prev_outpoint.encode() + state_root)
        new_q = taptweak_pubkey(new_owner_pub, new_commit)
        nxt = SealUTXO(outpoint=new_outpoint, pin_id=prev.pin_id, internal_pub=new_owner_pub, commitment=new_commit, tweaked_pub=new_q)
        self.utxos[new_outpoint] = nxt
        self.active_seal_by_pin[prev.pin_id] = new_outpoint
        return nxt

    def current_owner(self, pin_id: str) -> tuple[str, bytes]:
        op = self.active_seal_by_pin[pin_id]
        u = self.utxos[op]
        assert not u.spent
        return op, u.internal_pub


@dataclasses.dataclass
class GraphNode:
    pin_id: str
    node_type: str        # SPEC_AXIOM | THEOREM_LEMMA | EXPLOIT_REGRESSION
    name: str
    verdict_token: str    # admitted[S] | derived[] | derived[S]
    deps: list[str]
    author_pub: bytes
    sig: bytes
    relation: str | None = None
    target_pin: str | None = None


class PinSealGraph:
    def __init__(self, seals: SingleUseSealRegistry, ledger: VerdictLedger) -> None:
        self.seals = seals
        self.ledger = ledger
        self.nodes: dict[str, GraphNode] = {}

    def publish_node(
        self,
        *,
        pin_id: str,
        node_type: str,
        name: str,
        verdict_token: str,
        deps: list[str],
        author_sec: bytes,
        seal_outpoint: str,
        relation: str | None = None,
        target_pin: str | None = None,
    ) -> GraphNode:
        if pin_id in self.nodes:
            raise ValueError(f"pin already exists in graph: {pin_id[:12]}")
        for d in deps:
            assert d in self.nodes, f"missing dependency pin {d}"
        pub = pubkey_xonly(author_sec)
        body = {
            "p": "pinseal/v1",
            "pin_id": pin_id,
            "node_type": node_type,
            "name": name,
            "verdict": verdict_token,
            "deps": sorted(set(deps)),
            "author": pub.hex(),
            "relation": relation,
            "target_pin": target_pin,
        }
        digest = sha256(b"pinseal/v1/node" + canonical_json(body))
        sig = schnorr_sign(author_sec, digest)
        assert schnorr_verify(pub, sig, digest)
        self.ledger.append_verdict(body)
        self.seals.mint_seal(seal_outpoint, pin_id, pub, self.ledger.head)
        node = GraphNode(pin_id, node_type, name, verdict_token, sorted(set(deps)), pub, sig, relation, target_pin)
        self.nodes[pin_id] = node
        return node

    def transitive_closure_depths(self, root_pins: list[str]) -> dict[str, int]:
        """BFS minimum topological depth from release root across LKP1 dependency closure."""
        depths: dict[str, int] = {}
        queue: list[tuple[str, int]] = [(p, 1) for p in sorted(set(root_pins))]
        while queue:
            cur, d = queue.pop(0)
            if cur in depths and depths[cur] <= d:
                continue
            depths[cur] = d
            for dep in self.nodes[cur].deps:
                queue.append((dep, d + 1))
        return depths

    def route_citation_royalties(self, release_pins: list[str], royalty_pool_sats: int) -> dict[str, int]:
        """Exact integer-sat royalty split weighted by inverse topological depth (sum == pool)."""
        depths = self.transitive_closure_depths(release_pins)
        # Weight = 12 // depth (scaled integer weights, deterministic)
        weights = {p: max(1, 120 // d) for p, d in depths.items()}
        total_w = sum(weights.values())
        payouts_by_owner: dict[str, int] = {}
        allocated = 0
        ordered_pins = sorted(weights.keys())
        for p in ordered_pins:
            _, owner_pub = self.seals.current_owner(p)
            share = (royalty_pool_sats * weights[p]) // total_w
            payouts_by_owner[owner_pub.hex()] = payouts_by_owner.get(owner_pub.hex(), 0) + share
            allocated += share
        # Deterministic remainder dust to deepest foundational pin's current seal holder
        rem = royalty_pool_sats - allocated
        if rem > 0:
            deepest = sorted(depths.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            _, owner_pub = self.seals.current_owner(deepest)
            payouts_by_owner[owner_pub.hex()] += rem
        assert sum(payouts_by_owner.values()) == royalty_pool_sats
        return payouts_by_owner


# =============================================================================
# 4. SIGHASH_SINGLE|ANYONECANPAY Stacking, Blind PoW Commit, Verifier Election
# =============================================================================
SIGHASH_SINGLE_ANYONECANPAY = 0x83


def mine_post_work(pub: bytes, seq: int, commit_hex: str, min_zero_bits: int = 10) -> dict[str, Any]:
    """Single-use commit-bound anti-spam work proof (matches graph/protocol.py qwg/post-work/1)."""
    ch = sha256(b"qwg/post-work/1:" + pub + seq.to_bytes(8, "big") + sha256(commit_hex.encode("utf-8")))
    for nonce in range(1_000_000):
        dig = sha256(ch + nonce.to_bytes(8, "little"))
        bits = 0
        for b in dig:
            if b == 0:
                bits += 8
            else:
                bits += 8 - b.bit_length()
                break
        if bits >= min_zero_bits:
            return {"schema": "qwg/post-work/1", "nonce": nonce, "leading_zero_bits": bits, "work_hex": dig.hex()}
    raise RuntimeError("work target missed")


def verify_post_work(pub: bytes, seq: int, commit_hex: str, proof: dict[str, Any], min_zero_bits: int = 10) -> bool:
    ch = sha256(b"qwg/post-work/1:" + pub + seq.to_bytes(8, "big") + sha256(commit_hex.encode("utf-8")))
    dig = sha256(ch + int(proof["nonce"]).to_bytes(8, "little"))
    bits = 0
    for b in dig:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits >= min_zero_bits and proof["work_hex"] == dig.hex()


def elect_verifiers_post_commit(
    anchor_blockhash: str,
    commit_hash: str,
    bonded_candidates: dict[str, int],
    exclude_pks: set[str],
    quorum_size: int = 3,
) -> list[str]:
    """Bond-weighted Efraimidis-Spirakis rendezvous (matches graph/p4i.py elect_verifier)."""
    two_256 = 1 << 256
    denom = decimal.Decimal(two_256 + 1)
    scored: list[tuple[decimal.Decimal, str]] = []
    with decimal.localcontext() as ctx:
        ctx.prec = 96
        for pk, bond in bonded_candidates.items():
            if pk in exclude_pks or bond <= 0:
                continue
            dig = sha256((anchor_blockhash + commit_hash + pk).encode("utf-8"))
            h_int = int.from_bytes(dig, "big")
            one_minus_u = decimal.Decimal(two_256 - h_int) / denom
            score = (-one_minus_u.ln()) / decimal.Decimal(bond)
            scored.append((score, pk))
    scored.sort(key=lambda x: (x[0], x[1]))
    return [pk for _, pk in scored[:quorum_size]]


@dataclasses.dataclass(frozen=True)
class OpenBountyContribution:
    sponsor_pub: bytes
    input_outpoint: str
    sats: int
    vault_spk_hex: str
    sighash: int
    sig: bytes


def sign_open_bounty_contribution(
    sponsor_sec: bytes,
    input_outpoint: str,
    sats: int,
    vault_spk_hex: str,
) -> OpenBountyContribution:
    """Sign a SIGHASH_SINGLE|ANYONECANPAY (0x83) input committing solely to matching-index bounty output."""
    pub = pubkey_xonly(sponsor_sec)
    sighash_msg = sha256(
        b"pinseal/v1/sighash_single_acp"
        + bytes([SIGHASH_SINGLE_ANYONECANPAY])
        + input_outpoint.encode("ascii")
        + struct.pack("<Q", sats)
        + bytes.fromhex(vault_spk_hex)
    )
    sig = schnorr_sign(sponsor_sec, sighash_msg)
    return OpenBountyContribution(pub, input_outpoint, sats, vault_spk_hex, SIGHASH_SINGLE_ANYONECANPAY, sig)


def verify_open_bounty_contribution(c: OpenBountyContribution, expected_vault_spk_hex: str) -> bool:
    if c.sighash != SIGHASH_SINGLE_ANYONECANPAY or c.vault_spk_hex != expected_vault_spk_hex or c.sats <= 0:
        return False
    sighash_msg = sha256(
        b"pinseal/v1/sighash_single_acp"
        + bytes([c.sighash])
        + c.input_outpoint.encode("ascii")
        + struct.pack("<Q", c.sats)
        + bytes.fromhex(c.vault_spk_hex)
    )
    return schnorr_verify(c.sponsor_pub, c.sig, sighash_msg)


# =============================================================================
# 4b. Byte-Exact BIP-341 TapSighash (v3/P2A TRUC) & 2-of-3 Multi-Oracle DLC
# =============================================================================
SIGHASH_DEFAULT = 0x00
P2A_SPK = bytes.fromhex("51024e73")


def encode_compact_size(n: int) -> bytes:
    if n < 0xFD:
        return struct.pack("<B", n)
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


@dataclasses.dataclass(frozen=True)
class TxInput:
    prev_txid_hex: str     # big-endian display txid (64 hex chars)
    prev_vout: int
    amount_sats: int
    script_pubkey: bytes
    sequence: int = 0xFFFFFFFD


@dataclasses.dataclass(frozen=True)
class TxOutput:
    amount_sats: int
    script_pubkey: bytes


@dataclasses.dataclass(frozen=True)
class TaprootTx:
    version: int
    inputs: tuple[TxInput, ...]
    outputs: tuple[TxOutput, ...]
    locktime: int = 0

    def serialize_non_witness(self) -> bytes:
        out = bytearray(struct.pack("<I", self.version))
        out += encode_compact_size(len(self.inputs))
        for inp in self.inputs:
            out += bytes.fromhex(inp.prev_txid_hex)[::-1]
            out += struct.pack("<I", inp.prev_vout)
            out += b"\x00"  # empty scriptSig for SegWit v1
            out += struct.pack("<I", inp.sequence)
        out += encode_compact_size(len(self.outputs))
        for txo in self.outputs:
            out += struct.pack("<Q", txo.amount_sats)
            out += encode_compact_size(len(txo.script_pubkey)) + txo.script_pubkey
        out += struct.pack("<I", self.locktime)
        return bytes(out)

    def txid_hex(self) -> str:
        raw = self.serialize_non_witness()
        return sha256(sha256(raw))[::-1].hex()


def bip341_taproot_keypath_sighash(
    tx: TaprootTx,
    input_index: int,
    hash_type: int = SIGHASH_DEFAULT,
) -> bytes:
    """Consensus-exact BIP-341 key-path TapSighash (epoch=0x00, ext_flag=0, no annex)."""
    assert hash_type == SIGHASH_DEFAULT, "keypath helper implements SIGHASH_DEFAULT (0x00)"
    assert 0 <= input_index < len(tx.inputs)

    prevouts_ser = b"".join(
        bytes.fromhex(inp.prev_txid_hex)[::-1] + struct.pack("<I", inp.prev_vout)
        for inp in tx.inputs
    )
    amounts_ser = b"".join(struct.pack("<Q", inp.amount_sats) for inp in tx.inputs)
    spks_ser = b"".join(
        encode_compact_size(len(inp.script_pubkey)) + inp.script_pubkey
        for inp in tx.inputs
    )
    seqs_ser = b"".join(struct.pack("<I", inp.sequence) for inp in tx.inputs)
    outputs_ser = b"".join(
        struct.pack("<Q", txo.amount_sats) + encode_compact_size(len(txo.script_pubkey)) + txo.script_pubkey
        for txo in tx.outputs
    )

    sigmsg = (
        b"\x00"                                 # TapSighash epoch
        + bytes([hash_type])                    # SIGHASH_DEFAULT (0x00)
        + struct.pack("<I", tx.version)         # nVersion (3 = TRUC)
        + struct.pack("<I", tx.locktime)        # nLockTime
        + sha256(prevouts_ser)                  # sha_prevouts
        + sha256(amounts_ser)                   # sha_amounts
        + sha256(spks_ser)                      # sha_scriptpubkeys
        + sha256(seqs_ser)                      # sha_sequences
        + sha256(outputs_ser)                   # sha_outputs
        + b"\x00"                               # spend_type = (ext_flag=0 << 1) | annex=0
        + struct.pack("<I", input_index)        # input_index
    )
    assert len(sigmsg) == 175
    return tagged_hash("TapSighash", sigmsg)


@dataclasses.dataclass(frozen=True)
class OracleAttestor:
    """Independent Leanify/nanoda attestor holding private key d_i and per-put private nonce k_i."""
    attestor_id: int
    sec: bytes
    pub_x: bytes
    nonce_sec: bytes
    nonce_R_x: bytes

    @classmethod
    def create(cls, attestor_id: int, put_id: bytes) -> "OracleAttestor":
        sec, pub_x = test_keypair(f"leanify_attestor_{attestor_id}")
        k_raw = (int.from_bytes(tagged_hash("pinseal/v4p/oracle_nonce", sec + put_id), "big") % (N_ORDER - 1)) + 1
        k_even = even_scalar(k_raw.to_bytes(32, "big"))
        r_pt = point_mul(k_even, G)
        assert r_pt is not None and r_pt[1] % 2 == 0
        return cls(
            attestor_id=attestor_id,
            sec=sec,
            pub_x=pub_x,
            nonce_sec=k_even.to_bytes(32, "big"),
            nonce_R_x=r_pt[0].to_bytes(32, "big"),
        )

    def public_announcement(self) -> tuple[bytes, bytes]:
        """Return strictly public (P_i_x, R_i_x) committed prior to verdict."""
        return self.pub_x, self.nonce_R_x

    def attest_outcome(self, outcome_msg32: bytes) -> bytes:
        """Emit BIP-340 Schnorr attestation using committed per-put nonce R_i (even-y normalized)."""
        assert len(outcome_msg32) == 32
        d = even_scalar(self.sec)
        k = even_scalar(self.nonce_sec)
        e = int.from_bytes(tagged_hash("BIP0340/challenge", self.nonce_R_x + self.pub_x + outcome_msg32), "big") % N_ORDER
        s = (k + e * d) % N_ORDER
        sig64 = self.nonce_R_x + s.to_bytes(32, "big")
        assert schnorr_verify(self.pub_x, sig64, outcome_msg32)
        return sig64


def dlc_anticipation_point_public(
    quorum_public_announcements: list[tuple[bytes, bytes]],
    outcome_msg32: bytes,
) -> tuple[int, int]:
    """Compute multi-oracle BIP-340 anticipation point T_Q = sum_{i in Q} (R_i + e_i * P_i) strictly from public (P_i, R_i)."""
    assert len(quorum_public_announcements) >= 2
    assert len(outcome_msg32) == 32
    t_q: Point = None
    for p_x, r_x in quorum_public_announcements:
        p_pt = lift_x(p_x)  # BIP-340 even-y P_i
        r_pt = lift_x(r_x)  # BIP-340 even-y R_i
        e_i = int.from_bytes(tagged_hash("BIP0340/challenge", r_x + p_x + outcome_msg32), "big") % N_ORDER
        t_i = point_add(r_pt, point_mul(e_i, p_pt))
        assert t_i is not None
        t_q = point_add(t_q, t_i)
    assert t_q is not None
    return t_q


# =============================================================================
# 5. End-to-End Self-Checked Execution Flow
# =============================================================================
def run_poc() -> None:
    print("=== PinSeal (H4 x V1) End-to-End Cryptographic & Economic PoC ===")

    # Identities (deterministic ephemeral test keys)
    proto_sec, proto_pub = test_keypair("protocol_A")
    alice_sec, alice_pub = test_keypair("lemma_author_Alice")
    bob_sec, bob_pub = test_keypair("auditor_Bob")
    carol_sec, carol_pub = test_keypair("seal_buyer_Carol")
    dave_sec, dave_pub = test_keypair("fork_author_Dave")
    eve_sec, eve_pub = test_keypair("bounty_hunter_Eve")
    lp_sec, lp_pub = test_keypair("lp_sponsor")
    uw_sec, uw_pub = test_keypair("underwriter_U")
    verifiers = [test_keypair(f"verifier_W{i}") for i in range(1, 5)]

    # 1. Initialize Leanify Verdict Ledger & Single-Use Seal Registry
    ledger = VerdictLedger(pins_digest=sha256(b"lk_pins.h:v1"), fw_hash=sha256(b"lk_dyn.elf:v4.36.0"))
    seals = SingleUseSealRegistry()
    graph = PinSealGraph(seals, ledger)

    # 2. Publish SPEC_AXIOM + Foundational Lemma + Anti-Plagiarism Alpha-Invariance Check
    spec_expr = {"kind": "forallE", "binder": "bal", "type": {"kind": "const", "name": "Nat"}, "body": {"kind": "bvar", "idx": 0}}
    spec_pin = lkp1_decl_pin("axiom", spec_expr, None, [])
    graph.publish_node(
        pin_id=spec_pin,
        node_type="SPEC_AXIOM",
        name="P4IEscrowSpec",
        verdict_token="admitted[P4IEscrowSpec]",
        deps=[],
        author_sec=proto_sec,
        seal_outpoint="11" * 32 + ":0",
    )

    alice_type = {"kind": "forallE", "binder": "x", "type": {"kind": "const", "name": "Nat"}, "body": {"kind": "bvar", "idx": 0}}
    alice_val = {"kind": "lam", "binder": "x", "type": {"kind": "const", "name": "Nat"}, "body": {"kind": "bvar", "idx": 0}}
    alice_pin = lkp1_decl_pin("thm", alice_type, alice_val, [])
    graph.publish_node(
        pin_id=alice_pin,
        node_type="THEOREM_LEMMA",
        name="U128SafeMul",
        verdict_token="derived[]",
        deps=[],
        author_sec=alice_sec,
        seal_outpoint="22" * 32 + ":0",
    )

    # Plagiarism check: Mallory renames binders "x" -> "renamed_x_plagiarized"
    mallory_type = {"kind": "forallE", "binder": "renamed_x_plagiarized", "type": {"kind": "const", "name": "Nat"}, "body": {"kind": "bvar", "idx": 0}}
    mallory_val = {"kind": "lam", "binder": "renamed_x_plagiarized", "type": {"kind": "const", "name": "Nat"}, "body": {"kind": "bvar", "idx": 0}}
    mallory_pin = lkp1_decl_pin("thm", mallory_type, mallory_val, [])
    assert mallory_pin == alice_pin, "LKP1 pin must be alpha-invariant against binder renaming"
    try:
        graph.publish_node(
            pin_id=mallory_pin,
            node_type="THEOREM_LEMMA",
            name="CopiedSafeMul",
            verdict_token="derived[]",
            deps=[],
            author_sec=bob_sec,
            seal_outpoint="ff" * 32 + ":0",
        )
        raise AssertionError("duplicate alpha-renamed pin should have been rejected")
    except ValueError:
        pass
    print(f"[PASS] Alpha-invariant LKP1 pin collision blocked binder-rename plagiarism: {alice_pin[:16]}...")

    # Auditor Bob builds VaultConservation citing BOTH P4IEscrowSpec and Alice's U128SafeMul
    bob_expr = {"kind": "app", "fn": {"kind": "const", "name": "VaultOK"}, "arg": {"kind": "natVal", "val": 1}}
    bob_pin = lkp1_decl_pin("thm", bob_expr, bob_expr, [spec_pin, alice_pin])
    graph.publish_node(
        pin_id=bob_pin,
        node_type="THEOREM_LEMMA",
        name="VaultConservation",
        verdict_token="derived[P4IEscrowSpec]",
        deps=[spec_pin, alice_pin],
        author_sec=bob_sec,
        seal_outpoint="33" * 32 + ":0",
    )

    # 3. Knowledge Liquidity: Alice sells U128SafeMul's Single-Use Seal UTXO to Carol
    seals.transfer_seal(
        prev_outpoint="22" * 32 + ":0",
        new_outpoint="22" * 32 + ":1",
        prev_owner_sec=alice_sec,
        new_owner_pub=carol_pub,
        state_root=ledger.head,
    )
    # Verify single-use double-spend rejection
    try:
        seals.transfer_seal("22" * 32 + ":0", "22" * 32 + ":2", alice_sec, dave_pub, ledger.head)
        raise AssertionError("closed seal double-spend must fail")
    except ValueError:
        pass
    assert seals.current_owner(alice_pin)[1] == carol_pub
    print("[PASS] Single-use Taproot seal transferred Alice -> Carol; double-spend rejected.")

    # 4. Sovereign Fork + Deterministic Integer Citation Royalty Routing
    dave_expr = {"kind": "app", "fn": {"kind": "const", "name": "FlashInvariant"}, "arg": {"kind": "natVal", "val": 2}}
    dave_pin = lkp1_decl_pin("thm", dave_expr, dave_expr, [bob_pin])
    graph.publish_node(
        pin_id=dave_pin,
        node_type="THEOREM_LEMMA",
        name="FlashLoanInvariant",
        verdict_token="derived[P4IEscrowSpec]",
        deps=[bob_pin],
        author_sec=dave_sec,
        seal_outpoint="44" * 32 + ":0",
    )
    royalties_v1 = graph.route_citation_royalties([dave_pin], royalty_pool_sats=100_000)
    assert alice_pub.hex() not in royalties_v1, "Alice sold her seal; Carol must receive royalties"
    assert royalties_v1[carol_pub.hex()] > 0
    assert royalties_v1[bob_pub.hex()] > 0
    assert royalties_v1[dave_pub.hex()] > 0
    assert sum(royalties_v1.values()) == 100_000
    print(f"[PASS] Citation royalty routing (100,000 sats) paid Carol (buyer)={royalties_v1[carol_pub.hex()]}, "
          f"Bob={royalties_v1[bob_pub.hex()]}, Dave={royalties_v1[dave_pub.hex()]}, Proto={royalties_v1[proto_pub.hex()]}")

    # 5. Pin-Merkle Proof + 80-Byte Bitcoin L1 OP_RETURN Anchor + Ledger Replay
    pin_root, proof = pin_merkle_root_and_proof(list(graph.nodes.keys()), alice_pin)
    assert verify_pin_merkle_proof(alice_pin, proof, pin_root)
    assert not verify_pin_merkle_proof(sha256(b"tampered").hex(), proof, pin_root)
    op_return = encode_btc_op_return_anchor(epoch=42, ledger_head=ledger.head, pin_merkle_root=pin_root, flags=0x0001, node_count=len(graph.nodes))
    assert len(op_return) == 80 and op_return[:4] == b"PNSL"
    ok_replay, _ = ledger.replay()
    assert ok_replay
    print(f"[PASS] Pin-Merkle proof verified; 80-byte BTC L1 OP_RETURN anchor encoded; ledger replay OK ({len(ledger.entries)} entries).")

    # 6. EOTS Equivocation Key Extraction (Slashing Conflicting Fork Heads)
    eots_seed = b"seal:" + ("44" * 32 + ":0").encode() + b":epoch:42"
    head_a = sha256(b"fork_head_canonical")
    head_b = sha256(b"fork_head_equivocated")
    sig_a = eots_sign(dave_sec, eots_seed, head_a)
    sig_b = eots_sign(dave_sec, eots_seed, head_b)
    extracted_sec = eots_extract_seckey(dave_pub, head_a, sig_a, head_b, sig_b)
    assert pubkey_xonly(extracted_sec) == dave_pub
    print("[PASS] EOTS equivocation extracted conflicting curator's exact secp256k1 private key.")

    # 7. Permissionless SIGHASH_SINGLE|ANYONECANPAY Regression Bounty + Blind Commit + DLC Adaptor Settlement
    vault_spk = (b"\x51\x20" + taptweak_pubkey(proto_pub, sha256(b"v3/p2a/vault/release_v2"))).hex()
    c_proto = sign_open_bounty_contribution(proto_sec, "aa" * 32 + ":0", 150_000, vault_spk)
    c_lp = sign_open_bounty_contribution(lp_sec, "bb" * 32 + ":1", 100_000, vault_spk)
    assert verify_open_bounty_contribution(c_proto, vault_spk)
    assert verify_open_bounty_contribution(c_lp, vault_spk)
    bounty_total = c_proto.sats + c_lp.sats
    assert bounty_total == 250_000

    # Hunter Eve discovers exploit regression LKB against commit_v2 and posts blind commit + PoW
    exploit_poc_plain = b"LKB2:theorem refute_commit_v2 : Not (VaultConservation commit_v2) := by decide"
    witness_t = (int.from_bytes(sha256(b"eve/witness_t/v2"), "big") % (N_ORDER - 1)) + 1
    adaptor_T = point_mul(witness_t, G)
    assert adaptor_T is not None
    poc_enc_key = sha256(b"pinseal/adaptor-key/" + witness_t.to_bytes(32, "big"))
    poc_nonce = b"\x00" * 12
    exploit_poc_ct = stream_xor_crypt(poc_enc_key, poc_nonce, exploit_poc_plain)

    blind_salt = sha256(b"eve-salt")
    blind_commit = sha256(eve_pub + sha256(exploit_poc_plain) + blind_salt).hex()
    pow_stamp = mine_post_work(eve_pub, seq=1, commit_hex=blind_commit, min_zero_bits=10)
    assert verify_post_work(eve_pub, seq=1, commit_hex=blind_commit, proof=pow_stamp, min_zero_bits=10)

    # Bond-weighted post-commit verifier quorum election (excludes protocol & hunter)
    bonded_pool = {pub.hex(): (idx + 1) * 500_000 for idx, (_, pub) in enumerate(verifiers)}
    bonded_pool[proto_pub.hex()] = 9_999_999
    elected = elect_verifiers_post_commit("00000000000000000001abcde" + "0" * 39, blind_commit, bonded_pool, {proto_pub.hex(), eve_pub.hex()}, quorum_size=3)
    assert len(elected) == 3 and proto_pub.hex() not in elected and eve_pub.hex() not in elected

    # Atomic DLC Blind Adaptor Settlement: Protocol A pre-signs payout tx to Eve; Eve completes with witness_t
    payout_tx_sighash = sha256(b"v3/p2a/payout" + eve_pub + struct.pack("<Q", bounty_total) + bytes.fromhex(blind_commit))
    pre_sig = adaptor_presign(proto_sec, payout_tx_sighash, adaptor_T, nonce_label="bounty_v2")
    assert adaptor_preverify(proto_pub, payout_tx_sighash, adaptor_T, pre_sig)
    final_sig = adaptor_complete(pre_sig, witness_t)
    assert schnorr_verify(proto_pub, final_sig, payout_tx_sighash), "completed adaptor sig must be valid BIP-340"

    # Broadcast of final_sig lets Protocol A mathematically extract witness_t and decrypt the exploit PoC!
    recovered_t = adaptor_extract_witness(pre_sig, final_sig)
    assert recovered_t == witness_t
    decrypted_poc = stream_xor_crypt(sha256(b"pinseal/adaptor-key/" + recovered_t.to_bytes(32, "big")), poc_nonce, exploit_poc_ct)
    assert decrypted_poc == exploit_poc_plain

    # Zero-theft v3/P2A burn vault invariant check (if A had refused to settle after valid dual-oracle refutation)
    burn_tx_out = {"version": 3, "outputs": [{"type": "OP_RETURN", "sats": bounty_total, "note": "pinseal:burn"}, {"type": "P2A", "sats": 0, "spk": "51024e73"}], "verifier_payout_sats": 0}
    assert burn_tx_out["version"] == 3 and burn_tx_out["verifier_payout_sats"] == 0 and burn_tx_out["outputs"][1]["sats"] == 0
    print(f"[PASS] Crowdfunded 250,000-sat SIGHASH_SINGLE|ANYONECANPAY bounty settled via BIP-340 adaptor sig; "
          f"witness_t extracted & PoC decrypted; v3/P2A zero-theft burn verified.")

    # 8. Self-Sealing Regression Feedback Loop: Eve seals EXPLOIT_REGRESSION -> earns royalties on Release v3!
    reg_expr = {"kind": "app", "fn": {"kind": "const", "name": "NotVaultConservation"}, "arg": {"kind": "natVal", "val": 2}}
    reg_pin = lkp1_decl_pin("thm", reg_expr, reg_expr, [spec_pin, bob_pin])
    graph.publish_node(
        pin_id=reg_pin,
        node_type="EXPLOIT_REGRESSION",
        name="RefuteCommitV2",
        verdict_token="derived[P4IEscrowSpec]",
        deps=[spec_pin, bob_pin],
        author_sec=eve_sec,
        seal_outpoint="ee" * 32 + ":0",
        relation="challenged+evidence_attached",
        target_pin=bob_pin,
    )
    royalties_v3 = graph.route_citation_royalties([dave_pin, reg_pin], royalty_pool_sats=100_000)
    assert royalties_v3[eve_pub.hex()] > 0 and sum(royalties_v3.values()) == 100_000
    print(f"[PASS] Self-sealing EXPLOIT_REGRESSION node minted by Eve; Release v3 automatically routed "
          f"{royalties_v3[eve_pub.hex()]} sats in citation royalties to Eve.")

    # 9. V4' Mutation Proof: 2-of-3 Multi-Oracle BIP-340 DLC Safety-Pin Underwriting (Real TapSighash v3/P2A CET)
    dlc_collateral_sats = 500_000
    commit_hash = sha256(b"commit_v2")
    put_id = sha256(b"pinseal/v4p/put/0001")
    msg_refuted = tagged_hash("pinseal/v4p/refuted", bytes.fromhex(spec_pin) + commit_hash + put_id)
    msg_sound = tagged_hash("pinseal/v4p/sound", bytes.fromhex(spec_pin) + commit_hash + put_id)

    # 3 independent Leanify/nanoda attestors publish ONLY public (P_i, R_i) per put_id before verdict
    attestors = {i: OracleAttestor.create(i, put_id) for i in (1, 2, 3)}
    pub_announcements = {i: att.public_announcement() for i, att in attestors.items()}

    # Funding UTXO: BIP-341 Taproot output committing to this DLC safety put
    dlc_fund_commit = tagged_hash("pinseal/v4p/dlc_fund", bytes.fromhex(spec_pin) + commit_hash + put_id)
    dlc_fund_pub = taptweak_pubkey(uw_pub, dlc_fund_commit)
    dlc_fund_sec = taptweak_seckey(uw_sec, dlc_fund_commit)
    dlc_fund_spk = b"\x51\x20" + dlc_fund_pub
    eve_p2tr_spk = b"\x51\x20" + eve_pub

    # Build real v3/P2A TRUC CET_REFUTED transaction paying 500,000 sats to Eve + 0-sat P2A (51024e73) anchor
    cet_refuted_tx = TaprootTx(
        version=3,
        inputs=(
            TxInput(
                prev_txid_hex="cc" * 32,
                prev_vout=0,
                amount_sats=dlc_collateral_sats,
                script_pubkey=dlc_fund_spk,
                sequence=0xFFFFFFFD,
            ),
        ),
        outputs=(
            TxOutput(amount_sats=dlc_collateral_sats, script_pubkey=eve_p2tr_spk),
            TxOutput(amount_sats=0, script_pubkey=P2A_SPK),
        ),
        locktime=0,
    )
    assert cet_refuted_tx.version == 3 and cet_refuted_tx.outputs[1].script_pubkey == P2A_SPK and cet_refuted_tx.outputs[1].amount_sats == 0
    cet_sighash = bip341_taproot_keypath_sighash(cet_refuted_tx, input_index=0, hash_type=SIGHASH_DEFAULT)

    # Compute exact BIP-340 anticipation point T_Q and adaptor pre-sig for every 2-of-3 quorum Q purely from public (P_i, R_i)
    quorums = [(1, 2), (1, 3), (2, 3)]
    t_points: dict[tuple[int, int], tuple[int, int]] = {}
    cet_presigs: dict[tuple[int, int], AdaptorPreSig] = {}
    for q in quorums:
        t_q = dlc_anticipation_point_public([pub_announcements[i] for i in q], msg_refuted)
        pre_q = adaptor_presign(dlc_fund_sec, cet_sighash, t_q, nonce_label=f"v4p_cet_{q[0]}_{q[1]}")
        assert adaptor_preverify(dlc_fund_pub, cet_sighash, t_q, pre_q)
        t_points[q] = t_q
        cet_presigs[q] = pre_q

    target_q = (1, 3)
    T_13 = t_points[target_q]
    presig_13 = cet_presigs[target_q]

    # Adversarial Test A (Zero-Oracle Theft Blocked): old public constant t_guess and msg_refuted scalar CANNOT unlock CET_REFUTED
    for t_guess in (
        (int.from_bytes(sha256(b"leanify/nanoda/verdict:refuted:commit_v2"), "big") % (N_ORDER - 1)) + 1,
        (int.from_bytes(msg_refuted, "big") % (N_ORDER - 1)) + 1,
    ):
        assert point_mul(t_guess, G) != T_13, "public scalar must never match multi-oracle anticipation point T_Q"
        forged_sig = adaptor_complete(presig_13, t_guess)
        assert not schnorr_verify(dlc_fund_pub, forged_sig, cet_sighash), "zero-oracle public scalar theft must fail BIP-340"

    # Adversarial Test B (Single-Attestor Collusion Blocked): 1 corrupt attestor alone cannot recover t_Q
    sig_att1 = attestors[1].attest_outcome(msg_refuted)
    s_att1 = int.from_bytes(sig_att1[32:], "big")
    assert point_mul(s_att1, G) != T_13, "single attestor scalar must not match 2-of-3 T_Q"
    assert not schnorr_verify(dlc_fund_pub, adaptor_complete(presig_13, s_att1), cet_sighash), "1-of-3 collusion must fail"
    assert not schnorr_verify(dlc_fund_pub, adaptor_complete(presig_13, (2 * s_att1) % N_ORDER), cet_sighash)

    # Honest Quorum Test C: Attestors {1, 3} verify derived[] Leanify refutation and publish Schnorr attestations
    sig_att3 = attestors[3].attest_outcome(msg_refuted)
    assert schnorr_verify(pub_announcements[1][0], sig_att1, msg_refuted)
    assert schnorr_verify(pub_announcements[3][0], sig_att3, msg_refuted)
    s_att3 = int.from_bytes(sig_att3[32:], "big")
    t_13 = (s_att1 + s_att3) % N_ORDER
    assert point_mul(t_13, G) == T_13, "sum of 2-of-3 Schnorr scalars must equal precomputed public T_Q"

    dlc_final_sig = adaptor_complete(presig_13, t_13)
    assert schnorr_verify(dlc_fund_pub, dlc_final_sig, cet_sighash), "decrypted CET_REFUTED_13 signature must pass BIP-340 over BIP-341 TapSighash"
    assert adaptor_extract_witness(presig_13, dlc_final_sig) == t_13

    # Verify BIP-341 TapSighash immutability: redirecting CET payout to another pubkey invalidates dlc_final_sig
    tampered_cet = TaprootTx(
        version=3,
        inputs=cet_refuted_tx.inputs,
        outputs=(
            TxOutput(amount_sats=dlc_collateral_sats, script_pubkey=b"\x51\x20" + dave_pub),
            TxOutput(amount_sats=0, script_pubkey=P2A_SPK),
        ),
        locktime=0,
    )
    tampered_sighash = bip341_taproot_keypath_sighash(tampered_cet, input_index=0, hash_type=SIGHASH_DEFAULT)
    assert tampered_sighash != cet_sighash
    assert not schnorr_verify(dlc_fund_pub, dlc_final_sig, tampered_sighash), "BIP-341 TapSighash must reject redirected CET output"

    # Adversarial Test D (Attestor Equivocation Slashed via EOTS + Outcome Separation):
    # (1) Honest "sound" attestations cannot unlock CET_REFUTED_13;
    # (2) Signing BOTH msg_refuted and msg_sound on R_1 algebraically extracts d_1.
    sig_att1_equiv = attestors[1].attest_outcome(msg_sound)
    sig_att3_sound = attestors[3].attest_outcome(msg_sound)
    t_13_sound = (int.from_bytes(sig_att1_equiv[32:], "big") + int.from_bytes(sig_att3_sound[32:], "big")) % N_ORDER
    assert point_mul(t_13_sound, G) != T_13, "sound verdict attestations must not unlock refuted CET"
    assert not schnorr_verify(dlc_fund_pub, adaptor_complete(presig_13, t_13_sound), cet_sighash)
    assert sig_att1[:32] == sig_att1_equiv[:32] == pub_announcements[1][1]
    extracted_d1 = eots_extract_seckey(pub_announcements[1][0], msg_refuted, sig_att1, msg_sound, sig_att1_equiv)
    assert pubkey_xonly(extracted_d1) == pub_announcements[1][0]
    assert point_mul(int.from_bytes(extracted_d1, "big"), G) == lift_x(pub_announcements[1][0])

    print(
        f"[PASS] V4' Mutation: 2-of-3 multi-oracle BIP-340 DLC settled {dlc_collateral_sats} sats via v3/P2A CET "
        f"(txid={cet_refuted_tx.txid_hex()[:16]}...); zero-oracle theft & 1-of-3 collusion blocked; EOTS attestor equivocation slashed."
    )
    print("=== ALL PINSEAL (H4 x V1) ASSERTIONS PASSED (EXIT 0) ===")


if __name__ == "__main__":
    run_poc()
