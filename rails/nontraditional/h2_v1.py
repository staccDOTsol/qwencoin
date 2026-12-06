#!/usr/bin/env python3
"""BreachWarrant (bw/v1) PoC: H2 x V1 Zero-Judge Leanify-Settled Invariant Disproof Rail.

Pure Python 3 stdlib end-to-end cryptographic & state-transition prototype demonstrating:
  1. Real secp256k1 BIP-340 x-only Schnorr + 2-of-3 Threshold DLC Blind Adaptor Signatures.
  2. Real EOTS (Extractable One-Time Signature) private-key extraction on attestor equivocation.
  3. Real LKB v2 binary framing ('LKB1', v2, sum32 checksum) + Leanify/1 claim-channel checks
     (derived[] acceptance, admitted[S] rejection, canonical(type) strict byte-equality check)
     + append-only hash-linked verdict ledger (E_0 -> E_1).
  4. Real anti-front-running blind commit-reveal (C_h bound to hunter pubkey P_H).
  5. Mode A: Adversarial Truth Pricing Binary Bitcoin L1 DLC (950k underwriter vs 50k hunter,
     unstoppable CET_BREACH settlement with zero sponsor cooperation and zero attestor theft).
  6. Mode B: Zero-Theft A + 2-of-3(W) Burn Vault + PTLC Private 0-Day Atomic Disclosure Swap
     (90% cooperative payout + 10% rebate + atomic exploit key release vs 100% v3/P2A burn).
  7. Qwencoin L1 v3 TRUC + 0-sat P2A (OP_1 0x4e73) BIP-119 CTV burn covenant template (fixing
     graph/covenant.py's hardcoded v2 FEE=1000 bricking bug) + equiv/lie fault predicates
     + SIGHASH_SINGLE|ANYONECANPAY (0x83) open bounty pooling.

Zero private keys from real wallets, zero network/broadcast calls, stdlib only.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# 1. Real secp256k1 + BIP-340 Schnorr + Adaptor Signatures + EOTS Extraction
#    (Matches graph/e2ee.py & graph/p4i.py field/curve constants)
# ---------------------------------------------------------------------------
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

Point = tuple[int, int] | None


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, msg: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + msg)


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


def point_neg(pt: Point) -> Point:
    if pt is None:
        return None
    return (pt[0], (P - pt[1]) % P)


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
        raise ValueError("x >= P")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("not on secp256k1")
    return (x, y if y % 2 == 0 else P - y)


def det_keypair(label: str) -> tuple[int, bytes, tuple[int, int]]:
    """Deterministic test-only keypair (never real wallet material)."""
    d0 = int.from_bytes(sha256(b"bw/v1/test-key/" + label.encode("ascii")), "big") % (N - 1) + 1
    pt = point_mul(d0, G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    pt_even = (pt[0], pt[1] if pt[1] % 2 == 0 else P - pt[1])
    return d, pt_even[0].to_bytes(32, "big"), pt_even


def det_nonce(label: str) -> tuple[int, bytes, tuple[int, int]]:
    """Deterministic single-use even-y nonce (k, Rx_bytes, R_even)."""
    k0 = int.from_bytes(sha256(b"bw/v1/test-nonce/" + label.encode("ascii")), "big") % (N - 1) + 1
    pt = point_mul(k0, G)
    assert pt is not None
    k = k0 if pt[1] % 2 == 0 else N - k0
    pt_even = (pt[0], pt[1] if pt[1] % 2 == 0 else P - pt[1])
    return k, pt_even[0].to_bytes(32, "big"), pt_even


def bip340_challenge(rx: bytes, px: bytes, msg: bytes) -> int:
    return int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N


def bip340_sign_fixed_nonce(d_even: int, px: bytes, k_even: int, rx: bytes, msg: bytes) -> bytes:
    """BIP-340 Schnorr signature using a pre-committed even-y nonce (DLC/EOTS oracle form)."""
    e = bip340_challenge(rx, px, msg)
    s = (k_even + e * d_even) % N
    return rx + s.to_bytes(32, "big")


def bip340_verify(px: bytes, sig64: bytes, msg: bytes) -> bool:
    if len(px) != 32 or len(sig64) != 64:
        return False
    try:
        pt = lift_x(px)
    except ValueError:
        return False
    rx = sig64[:32]
    r = int.from_bytes(rx, "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= P or s >= N:
        return False
    e = bip340_challenge(rx, px, msg)
    r_pt = point_add(point_mul(s, G), point_mul(N - e, pt))
    return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r


def dlc_anticipation_point(rx: bytes, px: bytes, outcome_msg: bytes) -> tuple[int, int]:
    """Public anticipation point T_i = R_i + e_i * P_i whose discrete log is attestor scalar s_i."""
    r_pt = lift_x(rx)
    p_pt = lift_x(px)
    e = bip340_challenge(rx, px, outcome_msg)
    t_pt = point_add(r_pt, point_mul(e, p_pt))
    assert t_pt is not None
    return t_pt


def quorum_anticipation_point(
    attestors: list[tuple[bytes, bytes]], outcome_msg: bytes
) -> tuple[int, int]:
    """Sum of anticipation points T_Q = sum_{i in Q}(R_i + e_i * P_i) for a t-of-n quorum Q."""
    acc: Point = None
    for rx, px in attestors:
        acc = point_add(acc, dlc_anticipation_point(rx, px, outcome_msg))
    assert acc is not None
    return acc


@dataclass(frozen=True)
class AdaptorSig:
    r_eff_x: bytes
    s_adaptor: int
    neg_t: bool  # Parity bit ensuring R_eff = +/- (R_signer + T_adaptor) has even y for BIP-340


def adaptor_sign(
    d_even: int, px: bytes, nonce_label: str, msg32: bytes, t_point: tuple[int, int]
) -> AdaptorSig:
    """Create a BIP-340 Schnorr adaptor pre-signature encrypted under adaptor point T."""
    k, _, r_pt = det_nonce(nonce_label)
    r_sum = point_add(r_pt, t_point)
    assert r_sum is not None
    if r_sum[1] % 2 == 0:
        neg_t = False
        r_eff = r_sum
        k_eff = k
    else:
        neg_t = True
        r_eff = point_neg(r_sum)
        assert r_eff is not None and r_eff[1] % 2 == 0
        k_eff = (N - k) % N
    r_eff_x = r_eff[0].to_bytes(32, "big")
    e = bip340_challenge(r_eff_x, px, msg32)
    s_adaptor = (k_eff + e * d_even) % N
    return AdaptorSig(r_eff_x=r_eff_x, s_adaptor=s_adaptor, neg_t=neg_t)


def adaptor_verify(px: bytes, msg32: bytes, t_point: tuple[int, int], pre: AdaptorSig) -> bool:
    """Verify adaptor pre-signature WITHOUT knowing secret scalar t (where T = t*G)."""
    r_eff = lift_x(pre.r_eff_x)
    p_pt = lift_x(px)
    e = bip340_challenge(pre.r_eff_x, px, msg32)
    t_signed = point_neg(t_point) if pre.neg_t else t_point
    lhs = point_add(point_mul(pre.s_adaptor, G), t_signed)
    rhs = point_add(r_eff, point_mul(e, p_pt))
    return lhs == rhs


def adaptor_complete(pre: AdaptorSig, t_scalar: int) -> bytes:
    """Complete a verified adaptor pre-signature into a valid standard BIP-340 signature."""
    s_final = (pre.s_adaptor - t_scalar) % N if pre.neg_t else (pre.s_adaptor + t_scalar) % N
    return pre.r_eff_x + s_final.to_bytes(32, "big")


def adaptor_extract_secret(pre: AdaptorSig, final_sig64: bytes) -> int:
    """Extract secret scalar t from (pre-sig, on-chain completed BIP-340 sig)."""
    assert final_sig64[:32] == pre.r_eff_x
    s_final = int.from_bytes(final_sig64[32:], "big")
    return (pre.s_adaptor - s_final) % N if pre.neg_t else (s_final - pre.s_adaptor) % N


def eots_extract_privkey(
    px: bytes, rx: bytes, msg1: bytes, sig1: bytes, msg2: bytes, sig2: bytes
) -> int:
    """Extract attestor private key d_even if single-use nonce R is reused on two distinct messages."""
    assert msg1 != msg2
    assert sig1[:32] == rx and sig2[:32] == rx
    assert bip340_verify(px, sig1, msg1) and bip340_verify(px, sig2, msg2)
    e1 = bip340_challenge(rx, px, msg1)
    e2 = bip340_challenge(rx, px, msg2)
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    return ((s1 - s2) * pow((e1 - e2) % N, N - 2, N)) % N


# ---------------------------------------------------------------------------
# 2. Leanify/1 Pinned Constants, LKB v2 Framing, Claim Channel & Verdict Ledger
#    (Matches leanify/rails/spec.py, leanify/lkb.py, leanify/rails/ledger.py)
# ---------------------------------------------------------------------------
LEAN_VERSION = "v4.36.0"
LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
NANODA_VERSION = "0.4.17"
PINS_TABLE_SHA256 = bytes.fromhex(
    "4ad67ee9b5ec41bd45aded3c6476bf3cc714803d1080fa89bbb99a864c3b7a6f"
)
LK_DYN_ELF_SHA256 = bytes.fromhex(
    "9cf9a1a875c4c0f7fb521396b29f540ceb678c72696c94b8a140d71528df464d"
)
LKB_MAGIC = 0x31424B4C  # 'LKB1'
LKB_VERSION = 2


def compute_e0() -> bytes:
    """Genesis environment hash E_0 matching leanify/rails/ledger.py."""
    payload = (
        b"LEANIFY1_E0\x00"
        + LEAN_GITHASH.encode("ascii")
        + b"\x00"
        + PINS_TABLE_SHA256
        + LK_DYN_ELF_SHA256
    )
    return sha256(payload)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def pack_lkb_v2_span(meta: dict[str, Any], decl_payload: dict[str, Any]) -> bytes:
    """Pack a minimal LKB v2 binary frame matching leanify/lkb.py 16-word header + sum32 checksum."""
    meta_bytes = canonical_json(meta)
    decl_bytes = canonical_json(decl_payload)
    blob = struct.pack("<I", len(meta_bytes)) + meta_bytes
    blob += b"\x00" * ((-len(blob)) % 4)
    off_decl = len(blob)
    blob += struct.pack("<I", len(decl_bytes)) + decl_bytes
    blob += b"\x00" * ((-len(blob)) % 4)

    off_names = 64
    off_levels = 64
    off_exprs = 64
    off_decls = 64
    off_blob = 64 + 4  # 1 decl offset word
    total_len = off_blob + len(blob)
    header_words = [
        LKB_MAGIC,
        LKB_VERSION,
        0,  # n_names
        0,  # n_levels
        0,  # n_exprs
        1,  # n_decls
        off_names,
        off_levels,
        off_exprs,
        off_decls,
        off_blob,
        len(blob),
        total_len,
        0,  # off_meta inside blob
        0,  # reserved
    ]
    sum32 = sum(header_words) & 0xFFFFFFFF
    header = struct.pack("<16I", *header_words, sum32)
    decl_table = struct.pack("<I", off_decl)
    return header + decl_table + blob


def unpack_lkb_v2_span(raw: bytes) -> tuple[dict[str, Any], dict[str, Any]]:
    """Verify LKB v2 magic, version, bounds, and sum32 header checksum."""
    if len(raw) < 68:
        raise ValueError("lkb truncated")
    words = struct.unpack("<16I", raw[:64])
    if words[0] != LKB_MAGIC or words[1] != LKB_VERSION:
        raise ValueError("invalid LKB1 v2 header")
    if (sum(words[:15]) & 0xFFFFFFFF) != words[15]:
        raise ValueError("LKB header checksum mismatch")
    if words[12] != len(raw):
        raise ValueError("LKB total_len mismatch")
    off_blob = words[10]
    (off_decl,) = struct.unpack("<I", raw[64:68])
    blob = raw[off_blob:]
    (meta_len,) = struct.unpack("<I", blob[:4])
    meta = json.loads(blob[4 : 4 + meta_len].decode("utf-8"))
    (decl_len,) = struct.unpack("<I", blob[off_decl : off_decl + 4])
    decl = json.loads(blob[off_decl + 4 : off_decl + 4 + decl_len].decode("utf-8"))
    return meta, decl


@dataclass(frozen=True)
class LeanifyVerdict:
    kind: str  # "derived" | "admitted" | "reject"
    name: str
    axioms: tuple[str, ...]
    canonical_type: str | None
    rule: str | None = None
    expr_idx: str | None = None
    pin: str = ""

    def canonical_bytes(self) -> bytes:
        return canonical_json(
            {
                "axioms": list(self.axioms),
                "canonical_type": self.canonical_type,
                "expr_idx": self.expr_idx,
                "kind": self.kind,
                "name": self.name,
                "pin": self.pin,
                "rule": self.rule,
            }
        )

    def warrant_hash(self) -> str:
        return sha256(self.canonical_bytes()).hex()


class VerdictLedger:
    """Append-only Leanify/1 hash-linked ledger E_{n+1} = sha256(E_n || verdict_bytes)."""

    def __init__(self, e0: bytes) -> None:
        self.e0 = e0
        self.head = e0
        self.entries: list[tuple[bytes, bytes, bytes]] = []  # (prev, payload, next)

    def append(self, verdict: LeanifyVerdict) -> tuple[bytes, str]:
        payload = verdict.canonical_bytes()
        nxt = sha256(self.head + payload)
        self.entries.append((self.head, payload, nxt))
        self.head = nxt
        return nxt, verdict.warrant_hash()

    def replay_ok(self) -> bool:
        cur = self.e0
        for prev, payload, nxt in self.entries:
            if prev != cur:
                return False
            if sha256(cur + payload) != nxt:
                return False
            cur = nxt
        return cur == self.head


# Concrete target state machine under formal bounty:
# A buggy escrow transition (inspired by P4IEscrowConservation.lean) that rounds fees down
# inconsistently when fee_bps is odd, leaking 1 satoshi and breaking totalSupply conservation.
TARGET_DISPROOF_CANONICAL = (
    "Exists (fun (_x0 : EscrowState) => Exists (fun (_x1 : EscrowTx) => "
    "Not (Eq Nat (totalSupply (step _x0 _x1)) (totalSupply _x0))))"
)


def buggy_escrow_step(state: dict[str, int], tx: dict[str, int]) -> dict[str, int]:
    """Toy target slice with a subtle 1-sat conservation bug on odd-amount split."""
    amt = tx["amount"]
    assert 0 < amt <= state["escrow"]
    worker_share = amt // 2
    burn_share = (amt - 1) // 2  # BUG: loses 1 sat whenever amt is even!
    return {
        "escrow": state["escrow"] - amt,
        "worker": state["worker"] + worker_share,
        "burned": state["burned"] + burn_share,
    }


def total_supply(state: dict[str, int]) -> int:
    return state["escrow"] + state["worker"] + state["burned"]


def dual_oracle_leanify_check(
    lkb_bytes: bytes, spec_hash_hex: str, expected_canonical: str, allowed_axioms: tuple[str, ...] = ()
) -> LeanifyVerdict:
    """Deterministic checker modeling dual-oracle (lk_dyn.elf RV32IM+Zba + nanoda_bin 0.4.17)."""
    try:
        meta, decl = unpack_lkb_v2_span(lkb_bytes)
    except ValueError:
        return LeanifyVerdict("reject", "<malformed>", (), None, rule="lkb_frame", expr_idx="-")

    if meta.get("lean_githash") != LEAN_GITHASH or meta.get("spec_sha256") != spec_hash_hex:
        return LeanifyVerdict("reject", decl.get("name", "?"), (), None, rule="pin_mismatch", expr_idx="-")

    kind = decl.get("kind")
    axioms = tuple(decl.get("axioms", ()))
    canon_ty = decl.get("canonical_type")
    name = decl.get("name", "unnamed")
    lkb_pin = sha256(lkb_bytes).hex()

    # Leanify claim channel: admitted[S] is debt, NEVER self-trust or warrant
    if kind == "admitted":
        return LeanifyVerdict("admitted", name, axioms, canon_ty, pin=lkb_pin)

    # Reject forbidden constructs or unpermitted axioms
    if any(ax not in allowed_axioms for ax in axioms):
        return LeanifyVerdict("reject", name, axioms, canon_ty, rule="axiom_disallowed", expr_idx="e0")

    # Strict byte-equality against canonical(type) (leanify/spec/02 §2)
    if canon_ty != expected_canonical:
        return LeanifyVerdict("derived", name, axioms, canon_ty, pin=lkb_pin)

    # Kernel reduction of constructive counterexample witness (`by decide`)
    wit = decl.get("witness", {})
    s0 = wit.get("state")
    tx = wit.get("tx")
    if not isinstance(s0, dict) or not isinstance(tx, dict):
        return LeanifyVerdict("reject", name, axioms, None, rule="defeq_fail", expr_idx="e1")
    try:
        s1 = buggy_escrow_step(s0, tx)
    except Exception:
        return LeanifyVerdict("reject", name, axioms, None, rule="precond_fail", expr_idx="e2")

    if total_supply(s1) != total_supply(s0):
        return LeanifyVerdict("derived", name, axioms, canon_ty, pin=lkb_pin)
    return LeanifyVerdict("reject", name, axioms, None, rule="not_counterexample", expr_idx="e3")


def is_valid_breach_warrant(
    verdict: LeanifyVerdict, expected_canonical: str, allowed_axioms: tuple[str, ...] = ()
) -> bool:
    return (
        verdict.kind == "derived"
        and set(verdict.axioms).issubset(set(allowed_axioms))
        and verdict.canonical_type == expected_canonical
    )


# ---------------------------------------------------------------------------
# 3. Bitcoin/Qwencoin v3 TRUC + 0-sat P2A + BIP-119 CTV + Byte-Exact BIP-341 TapSighash
# ---------------------------------------------------------------------------
P2A_SPK = bytes.fromhex("51024e73")  # OP_1 <0x4e73> (Pay-to-Anchor ephemeral anchor)
OP_RETURN = 0x6A
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_ALL_ANYONECANPAY = 0x81
SIGHASH_SINGLE_ANYONECANPAY = 0x83


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def ser_txout(value: int, spk: bytes) -> bytes:
    return struct.pack("<q", value) + varint(len(spk)) + spk


def op_return_spk(note: bytes) -> bytes:
    assert len(note) <= 75
    return bytes([OP_RETURN, len(note)]) + note


def bip119_ctv_hash(version: int, locktime: int, sequences: list[int], vouts: list[tuple[int, bytes]], nin: int = 0) -> bytes:
    """Exact BIP-119 standard template hash matching vendor/test_framework/messages.py (SegWit empty scriptSigs)."""
    r = b""
    r += version.to_bytes(4, "little", signed=True)
    r += locktime.to_bytes(4, "little")
    r += len(sequences).to_bytes(4, "little")
    r += sha256(b"".join(seq.to_bytes(4, "little") for seq in sequences))
    r += len(vouts).to_bytes(4, "little")
    r += sha256(b"".join(ser_txout(val, spk) for val, spk in vouts))
    r += nin.to_bytes(4, "little")
    return sha256(r)


def make_v3_p2a_burn_template(bond_sats: int, tag: bytes) -> tuple[bytes, list[tuple[int, bytes]]]:
    """Upgraded Qwencoin L1 covenant template: nVersion=3 (TRUC) + 100% OP_RETURN burn + 0-sat P2A anchor.

    Eliminates graph/covenant.py's hardcoded FEE=1000 bricking bug: zero sats leaked to fixed fee,
    and any watchtower can CPFP-bump the burn tx at arbitrary live mempool fee rates via P2A.
    """
    vouts = [
        (bond_sats, op_return_spk(b"bw:slashed:" + tag)),
        (0, P2A_SPK),
    ]
    ctv_hash = bip119_ctv_hash(version=3, locktime=0, sequences=[0xFFFFFFFD], vouts=vouts, nin=0)
    return ctv_hash, vouts


def _parse_outpoint_wire(outpoint: str) -> bytes:
    txid_hex, vout_s = outpoint.split(":")
    txid_bytes = bytes.fromhex(txid_hex)
    assert len(txid_bytes) == 32
    return txid_bytes[::-1] + struct.pack("<I", int(vout_s))


def bip341_taproot_sighash(
    *,
    version: int,
    locktime: int,
    inputs: list[tuple[str, int, bytes, int]],
    vouts: list[tuple[int, bytes]],
    input_index: int = 0,
    hash_type: int = SIGHASH_DEFAULT,
    tapleaf_hash: bytes | None = None,
) -> bytes:
    """Byte-exact BIP-341 Taproot sighash (supports 0x00 DEFAULT, 0x01 ALL, 0x81 ALL|ACP, 0x83 SINGLE|ACP).

    Each item in `inputs` is `(outpoint_str, spent_amount_sats, spent_spk, sequence)`.
    """
    assert 0 <= input_index < len(inputs)
    anyonecanpay = bool(hash_type & 0x80)
    out_type = hash_type & 0x03
    ext_flag = 1 if tapleaf_hash is not None else 0

    sigmsg = bytearray()
    sigmsg.append(0x00)  # BIP-341 epoch 0
    sigmsg.append(hash_type)
    sigmsg += struct.pack("<iI", version, locktime)

    if not anyonecanpay:
        prevouts = b"".join(_parse_outpoint_wire(op) for op, _, _, _ in inputs)
        amounts = b"".join(struct.pack("<q", amt) for _, amt, _, _ in inputs)
        spks = b"".join(varint(len(spk)) + spk for _, _, spk, _ in inputs)
        seqs = b"".join(struct.pack("<I", seq) for _, _, _, seq in inputs)
        sigmsg += sha256(prevouts) + sha256(amounts) + sha256(spks) + sha256(seqs)

    if out_type not in (0x02, 0x03):  # DEFAULT (0x00) or ALL (0x01)
        sigmsg += sha256(b"".join(ser_txout(val, spk) for val, spk in vouts))

    sigmsg.append(ext_flag << 1)  # annex_present = 0
    if anyonecanpay:
        op, amt, spk, seq = inputs[input_index]
        sigmsg += _parse_outpoint_wire(op) + struct.pack("<q", amt) + varint(len(spk)) + spk + struct.pack("<I", seq)
    else:
        sigmsg += struct.pack("<I", input_index)

    if out_type == 0x03:  # SIGHASH_SINGLE
        assert input_index < len(vouts)
        sigmsg += sha256(ser_txout(*vouts[input_index]))

    if tapleaf_hash is not None:
        assert len(tapleaf_hash) == 32
        sigmsg += tapleaf_hash + b"\x00" + struct.pack("<I", 0xFFFFFFFF)

    return tagged_hash("TapSighash", bytes(sigmsg))


def make_cet_sighash(
    *,
    version: int,
    funding_outpoint: str,
    spent_amount_sats: int,
    spent_spk: bytes,
    vouts: list[tuple[int, bytes]],
    locktime: int = 0,
    sequence: int = 0xFFFFFFFD,
    hash_type: int = SIGHASH_DEFAULT,
) -> bytes:
    """Byte-exact BIP-341 Taproot key-path sighash for a single-input v3/P2A CET."""
    return bip341_taproot_sighash(
        version=version,
        locktime=locktime,
        inputs=[(funding_outpoint, spent_amount_sats, spent_spk, sequence)],
        vouts=vouts,
        input_index=0,
        hash_type=hash_type,
    )


def covenant_lie_check(pid_px: bytes, sig64: bytes, x: bytes, y: bytes) -> bool:
    """Emulates graph/covenant.py lie_script: MAX_X=80, len(y)=32, SHA256(x)!=y, valid CSFS sig."""
    if len(x) > 80 or len(y) != 32:
        return False
    if sha256(x) == y:
        return False
    msg = b"qwg/hash" + y + x
    return bip340_verify(pid_px, sig64, msg)


def covenant_equiv_check(
    pid_px: bytes, epoch: int, root_a: bytes, sig_a: bytes, root_b: bytes, sig_b: bytes
) -> bool:
    """Emulates graph/covenant.py equiv_script: same epoch, root_a != root_b, two valid CSFS sigs."""
    if len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
        return False
    msg_a = b"qwg/head" + epoch.to_bytes(8, "big") + root_a
    msg_b = b"qwg/head" + epoch.to_bytes(8, "big") + root_b
    return bip340_verify(pid_px, sig_a, msg_a) and bip340_verify(pid_px, sig_b, msg_b)


# ---------------------------------------------------------------------------
# 4. Blind Commit-Reveal + RFC 8439 ChaCha20-Poly1305 AEAD (Mode B 0-Day Swap)
# ---------------------------------------------------------------------------
def blind_commit(bounty_id: bytes, hunter_px: bytes, salt: bytes, lkb_bytes: bytes) -> bytes:
    return sha256(b"bw/v1/commit" + bounty_id + hunter_px + salt + sha256(lkb_bytes))


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _quarter_round(st: list[int], a: int, b: int, c: int, d: int) -> None:
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 16)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 12)
    st[a] = (st[a] + st[b]) & 0xFFFFFFFF; st[d] = _rotl32(st[d] ^ st[a], 8)
    st[c] = (st[c] + st[d]) & 0xFFFFFFFF; st[b] = _rotl32(st[b] ^ st[c], 7)


def _chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    assert len(key32) == 32 and len(nonce12) == 12
    const = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    key_words = struct.unpack("<8I", key32)
    nonce_words = struct.unpack("<3I", nonce12)
    init = [*const, *key_words, counter & 0xFFFFFFFF, *nonce_words]
    w = list(init)
    for _ in range(10):
        _quarter_round(w, 0, 4, 8, 12); _quarter_round(w, 1, 5, 9, 13)
        _quarter_round(w, 2, 6, 10, 14); _quarter_round(w, 3, 7, 11, 15)
        _quarter_round(w, 0, 5, 10, 15); _quarter_round(w, 1, 6, 11, 12)
        _quarter_round(w, 2, 7, 8, 13); _quarter_round(w, 3, 4, 9, 14)
    return struct.pack("<16I", *((w[i] + init[i]) & 0xFFFFFFFF for i in range(16)))


def _chacha20_xor(key32: bytes, counter: int, nonce12: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    off = 0
    blk_ctr = counter
    while off < len(data):
        ks = _chacha20_block(key32, blk_ctr, nonce12)
        take = min(64, len(data) - off)
        for i in range(take):
            out[off + i] = data[off + i] ^ ks[i]
        off += take
        blk_ctr += 1
    return bytes(out)


def _poly1305_mac(key32: bytes, msg: bytes) -> bytes:
    assert len(key32) == 32
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for i in range(0, len(msg), 16):
        block = msg[i : i + 16]
        n = int.from_bytes(block + b"\x01", "little")
        acc = ((acc + n) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _pad16(b: bytes) -> bytes:
    rem = len(b) % 16
    return b"" if rem == 0 else b"\x00" * (16 - rem)


def aead_chacha20_poly1305_encrypt(key32: bytes, nonce12: bytes, plaintext: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    """RFC 8439 ChaCha20-Poly1305 authenticated encryption returning `(ciphertext, tag16)`."""
    otk = _chacha20_block(key32, 0, nonce12)[:32]
    ct = _chacha20_xor(key32, 1, nonce12, plaintext)
    mac_data = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    tag = _poly1305_mac(otk, mac_data)
    return ct, tag


def aead_chacha20_poly1305_decrypt(key32: bytes, nonce12: bytes, ciphertext: bytes, tag16: bytes, aad: bytes = b"") -> bytes:
    """RFC 8439 ChaCha20-Poly1305 authenticated decryption with constant-time `hmac.compare_digest`."""
    if len(tag16) != 16:
        raise ValueError("invalid AEAD tag length")
    otk = _chacha20_block(key32, 0, nonce12)[:32]
    mac_data = aad + _pad16(aad) + ciphertext + _pad16(ciphertext) + struct.pack("<QQ", len(aad), len(ciphertext))
    expected_tag = _poly1305_mac(otk, mac_data)
    if not hmac.compare_digest(expected_tag, tag16):
        raise ValueError("AEAD authentication failed")
    return _chacha20_xor(key32, 1, nonce12, ciphertext)


# ---------------------------------------------------------------------------
# 5. End-to-End Self-Checked Demonstration
# ---------------------------------------------------------------------------
def run_poc() -> None:
    print("=== BreachWarrant (bw/v1) | H2 x V1 End-to-End PoC ===")

    # --- Setup Bounty Spec & Leanify Genesis ---
    e0 = compute_e0()
    ledger = VerdictLedger(e0)
    spec_bundle = canonical_json(
        {
            "module": "P4IEscrowConservationBuggy",
            "target_disproof_canonical": TARGET_DISPROOF_CANONICAL,
            "allowed_axioms": [],
        }
    )
    spec_sha256 = sha256(spec_bundle).hex()
    expiry_height = 950_000
    bounty_id = sha256(b"bw/v1/bounty" + bytes.fromhex(spec_sha256) + expiry_height.to_bytes(8, "big"))
    m_breach = sha256(b"bw/v1/outcome/BREACH" + bounty_id)
    m_safe = sha256(b"bw/v1/outcome/SAFE" + bounty_id + expiry_height.to_bytes(8, "big"))

    # --- Setup 3 Bonded Leanify Attestors (2-of-3 Quorum) + Underwriter L + Hunter S + Front-Runner F ---
    attestors = []
    for i in range(1, 4):
        d_w, px_w, _ = det_keypair(f"attestor-{i}")
        k_w, rx_w, _ = det_nonce(f"attestor-{i}-bounty-{bounty_id.hex()[:8]}")
        attestors.append({"id": i, "d": d_w, "px": px_w, "k": k_w, "rx": rx_w})

    d_L, px_L, _ = det_keypair("underwriter-L")
    d_S, px_S, _ = det_keypair("hunter-S")
    d_F, px_F, _ = det_keypair("frontrunner-F")
    d_A, px_A, _ = det_keypair("sponsor-A")

    # Pre-compute anticipation point for quorum Q = (attestor-1, attestor-2)
    q12_pub = [(attestors[0]["rx"], attestors[0]["px"]), (attestors[1]["rx"], attestors[1]["px"])]
    T_q12_breach = quorum_anticipation_point(q12_pub, m_breach)
    T_q12_safe = quorum_anticipation_point(q12_pub, m_safe)

    # --- Step 1: SIGHASH_ALL|ANYONECANPAY (0x81) Shared-Target Crowdfunding Pool (Byte-Exact BIP-341) ---
    # Two independent sponsors each sign their own input under BIP-341 SIGHASH_ALL|ANYONECANPAY (0x81)
    # bound to the exact shared 1,000,000-sat DLC funding output (prevents redirect & avoids 0x83 split).
    hunter_stake_sats = 50_000
    pool_contributions = [
        ("protocol-alpha", 600_000, det_keypair("pool-alpha")),
        ("protocol-beta", 350_000, det_keypair("pool-beta")),
    ]
    total_underwriter_sats = sum(s for _, s, _ in pool_contributions)
    dlc_pot_sats = total_underwriter_sats + hunter_stake_sats  # 1,000,000 sats -> 5.00% implied breach price
    assert dlc_pot_sats == 1_000_000

    dlc_funding_spk = b"\x51\x20" + px_L  # DLC 2-of-2 funding output representation
    shared_funding_vouts = [(dlc_pot_sats, dlc_funding_spk), (0, P2A_SPK)]
    pool_inputs = [
        (sha256(f"pool-utxo-{name}".encode("ascii")).hex() + ":0", sats, b"\x51\x20" + px_c, 0xFFFFFFFD)
        for name, sats, (_, px_c, _) in pool_contributions
    ]
    for idx, (name, sats, (d_c, px_c, _)) in enumerate(pool_contributions):
        sh_0x81 = bip341_taproot_sighash(
            version=3,
            locktime=0,
            inputs=pool_inputs,
            vouts=shared_funding_vouts,
            input_index=idx,
            hash_type=SIGHASH_ALL_ANYONECANPAY,
        )
        k_c, rx_c, _ = det_nonce(f"contrib-{name}")
        sig_c = bip340_sign_fixed_nonce(d_c, px_c, k_c, rx_c, sh_0x81)
        assert bip340_verify(px_c, sig_c, sh_0x81)
        # Negative check: redirecting the shared DLC funding output invalidates 0x81 BIP-341 TapSighash
        bad_vouts = [(dlc_pot_sats, b"\x51\x20" + px_F), (0, P2A_SPK)]
        sh_bad = bip341_taproot_sighash(
            version=3,
            locktime=0,
            inputs=pool_inputs,
            vouts=bad_vouts,
            input_index=idx,
            hash_type=SIGHASH_ALL_ANYONECANPAY,
        )
        assert sh_bad != sh_0x81 and not bip340_verify(px_c, sig_c, sh_bad)
    print(
        f"[1] DLC Open & BIP-341 0x81 Shared Pool OK | pot={dlc_pot_sats} sats "
        f"(L={total_underwriter_sats}, S={hunter_stake_sats}, implied_breach_prob=5.00%)"
    )

    # --- Step 2: Mode A Pre-Signed Bitcoin L1 v3/P2A CET Adaptor Exchange (Byte-Exact BIP-341 TapSighash) ---
    funding_outpoint = sha256(b"btc-l1-funding-utxo").hex() + ":0"
    cet_breach_vouts = [(dlc_pot_sats, b"\x51\x20" + px_S), (0, P2A_SPK)]
    cet_safe_vouts = [(dlc_pot_sats, b"\x51\x20" + px_L), (0, P2A_SPK)]
    # Zero-theft invariant check: attestor pubkeys receive 0 outputs in all CETs
    attestor_pks = {a["px"] for a in attestors}
    for spk in [v[1] for v in cet_breach_vouts + cet_safe_vouts]:
        assert spk[2:] not in attestor_pks

    sh_cet_breach = make_cet_sighash(
        version=3,
        funding_outpoint=funding_outpoint,
        spent_amount_sats=dlc_pot_sats,
        spent_spk=dlc_funding_spk,
        vouts=cet_breach_vouts,
        hash_type=SIGHASH_DEFAULT,
    )
    sh_cet_safe = make_cet_sighash(
        version=3,
        funding_outpoint=funding_outpoint,
        spent_amount_sats=dlc_pot_sats,
        spent_spk=dlc_funding_spk,
        vouts=cet_safe_vouts,
        locktime=expiry_height,
        hash_type=SIGHASH_ALL,
    )

    # Underwriter L pre-signs CET_BREACH encrypted under T_q12_breach; Hunter S verifies BEFORE funding!
    pre_L_breach = adaptor_sign(d_L, px_L, "L-cet-breach-nonce", sh_cet_breach, T_q12_breach)
    assert adaptor_verify(px_L, sh_cet_breach, T_q12_breach, pre_L_breach)
    # Hunter S pre-signs CET_SAFE encrypted under T_q12_safe; Underwriter L verifies BEFORE funding!
    pre_S_safe = adaptor_sign(d_S, px_S, "S-cet-safe-nonce", sh_cet_safe, T_q12_safe)
    assert adaptor_verify(px_S, sh_cet_safe, T_q12_safe, pre_S_safe)
    print("[2] Pre-Funding BIP-340 Adaptor CETs Verified | Zero-Theft (0 sats to attestors)")

    # --- Step 3: Adversarial Claim-Channel Rejections (Axiom Laundering & Wrong Type) ---
    meta_ok = {"lean_githash": LEAN_GITHASH, "spec_sha256": spec_sha256}

    # Attack A: Hunter submits admitted[sorryAx] disguised as a disproof -> MUST REJECT
    lkb_admitted = pack_lkb_v2_span(
        meta_ok,
        {
            "kind": "admitted",
            "name": "fake_breach_sorry",
            "axioms": ["sorryAx"],
            "canonical_type": TARGET_DISPROOF_CANONICAL,
        },
    )
    v_admitted = dual_oracle_leanify_check(lkb_admitted, spec_sha256, TARGET_DISPROOF_CANONICAL)
    assert v_admitted.kind == "admitted"
    assert not is_valid_breach_warrant(v_admitted, TARGET_DISPROOF_CANONICAL)

    # Attack B: Hunter submits valid derived[] theorem of the WRONG canonical type -> MUST REJECT
    lkb_wrong_type = pack_lkb_v2_span(
        meta_ok,
        {
            "kind": "derived",
            "name": "two_plus_two",
            "axioms": [],
            "canonical_type": "Eq Nat (Nat.add 2 2) 4",
        },
    )
    v_wrong = dual_oracle_leanify_check(lkb_wrong_type, spec_sha256, TARGET_DISPROOF_CANONICAL)
    assert v_wrong.kind == "derived"
    assert not is_valid_breach_warrant(v_wrong, TARGET_DISPROOF_CANONICAL)
    print("[3] Claim-Channel Attacks Blocked | admitted[sorryAx]=REJECT, wrong_canonical_type=REJECT")

    # --- Step 4: Valid Constructive Disproof (LKB v2 -> derived[] -> Ledger E_1) + Commit-Reveal ---
    # Even amount = 100 triggers 1-sat conservation leak: 100 // 2 = 50, (100 - 1) // 2 = 49, drift = -1
    lkb_valid = pack_lkb_v2_span(
        meta_ok,
        {
            "kind": "derived",
            "name": "p4i_escrow_even_amt_breach",
            "axioms": [],
            "canonical_type": TARGET_DISPROOF_CANONICAL,
            "witness": {
                "state": {"escrow": 1000, "worker": 0, "burned": 0},
                "tx": {"amount": 100},
            },
        },
    )
    hunter_salt = sha256(b"hunter-S-secret-salt")
    commit_S = blind_commit(bounty_id, px_S, hunter_salt, lkb_valid)

    # Anti-front-running check: Front-runner F intercepts lkb_valid and tries to match commit_S with px_F
    assert blind_commit(bounty_id, px_F, hunter_salt, lkb_valid) != commit_S
    assert blind_commit(bounty_id, px_S, hunter_salt, lkb_valid) == commit_S

    verdict_ok = dual_oracle_leanify_check(lkb_valid, spec_sha256, TARGET_DISPROOF_CANONICAL)
    assert is_valid_breach_warrant(verdict_ok, TARGET_DISPROOF_CANONICAL)
    e1, warrant_hash = ledger.append(verdict_ok)
    assert ledger.replay_ok()
    print(f"[4] Leanify derived[] Warrant Verified | E_1={e1.hex()[:16]}.. warrant={warrant_hash[:16]}..")

    # --- Step 5: 2-of-3 Attestor Quorum Signs m_BREACH -> Hunter S Completes CET_BREACH Unstoppably ---
    s_scalars = []
    for att in attestors[:2]:
        sig_att = bip340_sign_fixed_nonce(att["d"], att["px"], att["k"], att["rx"], m_breach)
        assert bip340_verify(att["px"], sig_att, m_breach)
        s_scalars.append(int.from_bytes(sig_att[32:], "big"))
    t_q12_scalar = sum(s_scalars) % N
    assert point_mul(t_q12_scalar, G) == T_q12_breach

    # Hunter S completes Underwriter L's adaptor sig on CET_BREACH -> valid standard BIP-340 sig!
    final_sig_L_breach = adaptor_complete(pre_L_breach, t_q12_scalar)
    assert bip340_verify(px_L, final_sig_L_breach, sh_cet_breach)
    # Reverse extraction proof: observing final_sig_L_breach on-chain recovers t_q12_scalar
    assert adaptor_extract_secret(pre_L_breach, final_sig_L_breach) == t_q12_scalar
    print(
        f"[5] Mode A DLC Settled Unstoppably | CET_BREACH BIP-340 sig valid, "
        f"S claims {dlc_pot_sats} sats (20x payoff)"
    )

    # --- Step 6: Mode B Zero-Theft A + 2-of-3(W) Burn Vault + RFC 8439 ChaCha20-Poly1305 PTLC 0-Day Swap ---
    vault_sats = 500_000
    rebate_sats = 50_000  # 10% cooperative discount for Sponsor A
    payout_sats = vault_sats - rebate_sats  # 90% = 450,000 sats to Hunter S
    vault_outpoint = sha256(b"btc-l1-burn-vault-utxo").hex() + ":0"
    vault_spk = b"\x51\x20" + px_A

    # Pre-signed 100% v3/P2A Burn CET (zero theft: W gets 0 sats, A loses 500k if A ghosts!)
    burn_ctv_hash, burn_vouts = make_v3_p2a_burn_template(vault_sats, bounty_id[:16])
    sh_vault_burn = make_cet_sighash(
        version=3,
        funding_outpoint=vault_outpoint,
        spent_amount_sats=vault_sats,
        spent_spk=vault_spk,
        vouts=burn_vouts,
        hash_type=SIGHASH_DEFAULT,
    )
    pre_A_burn = adaptor_sign(d_A, px_A, "A-vault-burn-nonce", sh_vault_burn, T_q12_breach)
    assert adaptor_verify(px_A, sh_vault_burn, T_q12_breach, pre_A_burn)

    # Confidential 0-day delivery: Hunter S encrypts lkb_valid with RFC 8439 ChaCha20-Poly1305 AEAD (AAD=bounty_id)
    s_ptlc, _, S_ptlc_point = det_nonce("hunter-S-0day-ptlc-secret")
    ptlc_key = sha256(s_ptlc.to_bytes(32, "big"))
    ptlc_nonce = sha256(b"ptlc-nonce")[:12]
    ct_exploit, tag_exploit = aead_chacha20_poly1305_encrypt(ptlc_key, ptlc_nonce, lkb_valid, aad=bounty_id)
    assert ct_exploit != lkb_valid and len(tag_exploit) == 16

    # Negative AEAD tamper tests: forged ciphertext byte, forged tag byte, and wrong AAD all MUST fail!
    for label_bad, bad_ct, bad_tag, bad_aad in [
        ("ciphertext_flip", bytes([ct_exploit[0] ^ 0x01]) + ct_exploit[1:], tag_exploit, bounty_id),
        ("tag_flip", ct_exploit, bytes([tag_exploit[0] ^ 0x80]) + tag_exploit[1:], bounty_id),
        ("wrong_aad", ct_exploit, tag_exploit, sha256(b"wrong-bounty-id")),
    ]:
        tamper_rejected = False
        try:
            aead_chacha20_poly1305_decrypt(ptlc_key, ptlc_nonce, bad_ct, bad_tag, aad=bad_aad)
        except ValueError:
            tamper_rejected = True
        assert tamper_rejected, f"AEAD failed to reject {label_bad}"

    # Happy path: Sponsor A prefers 90% payout + 10% rebate + private patch over 100% burn!
    coop_vouts = [
        (payout_sats, b"\x51\x20" + px_S),
        (rebate_sats, b"\x51\x20" + px_A),
        (0, P2A_SPK),
    ]
    sh_vault_coop = make_cet_sighash(
        version=3,
        funding_outpoint=vault_outpoint,
        spent_amount_sats=vault_sats,
        spent_spk=vault_spk,
        vouts=coop_vouts,
        hash_type=SIGHASH_ALL,
    )
    pre_A_coop = adaptor_sign(d_A, px_A, "A-coop-ptlc-nonce", sh_vault_coop, S_ptlc_point)
    assert adaptor_verify(px_A, sh_vault_coop, S_ptlc_point, pre_A_coop)

    # Hunter S completes coop payout using s_ptlc -> Sponsor A extracts s_ptlc atomically & AEAD-decrypts 0-day!
    final_sig_A_coop = adaptor_complete(pre_A_coop, s_ptlc)
    assert bip340_verify(px_A, final_sig_A_coop, sh_vault_coop)
    extracted_s_ptlc = adaptor_extract_secret(pre_A_coop, final_sig_A_coop)
    assert extracted_s_ptlc == s_ptlc
    decrypted_lkb = aead_chacha20_poly1305_decrypt(
        sha256(extracted_s_ptlc.to_bytes(32, "big")), ptlc_nonce, ct_exploit, tag_exploit, aad=bounty_id
    )
    assert decrypted_lkb == lkb_valid

    # Hostile escalation path verification: if A had stalled, t_q12_scalar unlocks the 100% v3/P2A Burn CET
    final_sig_A_burn = adaptor_complete(pre_A_burn, t_q12_scalar)
    assert bip340_verify(px_A, final_sig_A_burn, sh_vault_burn)
    print(
        f"[6] Mode B Vault + RFC 8439 AEAD PTLC OK | Coop={payout_sats} S / {rebate_sats} A rebate + "
        f"authenticated 0-day decrypt (3/3 tamper attacks rejected); v3/P2A Burn CTV={burn_ctv_hash.hex()[:16]}.."
    )

    # --- Step 7: Rogue Attestor Slashing (EOTS Key Extraction + Qwencoin L1 equiv & lie Covenants) ---
    rogue = attestors[2]
    # Rogue attestor #3 equivocates by signing BOTH m_BREACH and m_SAFE with committed single-use nonce R_3!
    sig_r_breach = bip340_sign_fixed_nonce(rogue["d"], rogue["px"], rogue["k"], rogue["rx"], m_breach)
    sig_r_safe = bip340_sign_fixed_nonce(rogue["d"], rogue["px"], rogue["k"], rogue["rx"], m_safe)
    extracted_d3 = eots_extract_privkey(rogue["px"], rogue["rx"], m_breach, sig_r_breach, m_safe, sig_r_safe)
    assert extracted_d3 == rogue["d"]

    # Qwencoin L1 equiv_script verification (two different outcome roots for same bounty epoch)
    epoch = expiry_height // 12
    k_eq1, rx_eq1, _ = det_nonce("rogue-eq-1")
    k_eq2, rx_eq2, _ = det_nonce("rogue-eq-2")
    sig_eq_a = bip340_sign_fixed_nonce(rogue["d"], rogue["px"], k_eq1, rx_eq1, b"qwg/head" + epoch.to_bytes(8, "big") + m_breach)
    sig_eq_b = bip340_sign_fixed_nonce(rogue["d"], rogue["px"], k_eq2, rx_eq2, b"qwg/head" + epoch.to_bytes(8, "big") + m_safe)
    assert covenant_equiv_check(rogue["px"], epoch, m_breach, sig_eq_a, m_safe, sig_eq_b)

    # Qwencoin L1 lie_script verification (forged 64-byte ledger transition x = E_0 || H_verdict, y != SHA256(x))
    x_transition = e0 + bytes.fromhex(warrant_hash)  # 64 bytes <= MAX_X (80)
    assert len(x_transition) == 64 <= 80
    forged_e1 = sha256(b"forged-head")
    assert forged_e1 != sha256(x_transition)
    k_lie, rx_lie, _ = det_nonce("rogue-lie-1")
    sig_lie = bip340_sign_fixed_nonce(rogue["d"], rogue["px"], k_lie, rx_lie, b"qwg/hash" + forged_e1 + x_transition)
    assert covenant_lie_check(rogue["px"], sig_lie, x_transition, forged_e1)

    att_bond_ctv, att_burn_vouts = make_v3_p2a_burn_template(3_000_000, b"att3")
    assert att_burn_vouts[0][0] == 3_000_000 and att_burn_vouts[1] == (0, P2A_SPK)
    print(
        f"[7] Rogue Attestor Slashed | EOTS privkey extracted=True, "
        f"equiv_script=True, lie_script(64B<=80B)=True, v3/P2A CTV={att_bond_ctv.hex()[:16]}.."
    )

    print("PASS: All 7 BreachWarrant (h2_v1) cryptographic, Leanify, DLC, PTLC, EOTS, and v3/P2A CTV checks succeeded.")


if __name__ == "__main__":
    run_poc()
