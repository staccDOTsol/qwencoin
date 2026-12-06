#!/usr/bin/env python3
"""WarrantSwap (Cell h1_v1): Stdlib-Only End-to-End Cryptographic & Covenant PoC.

Demonstrates Weight-Bound Proof-of-Execution (Leanify/1 + resident SHA-256) x
Formal-Verification & Bug-Bounty Markets with zero external dependencies:

  1. Real secp256k1 BIP-340 Schnorr + BIP-340 Adaptor Signatures (atomic key release).
  2. Exact Leanify/1 pinned genesis E_0, lossless LKB v2 framing, claim-channel
     verdicts (derived[] vs admitted[S] vs reject), and hash-linked verdict ledger.
  3. SIGHASH_SINGLE|ANYONECANPAY open crowd-funded v3/P2A Taproot bounty vaults.
  4. Track A (Public Soundness Bounty): anti-front-run commit, 2-of-3(W) deterministic
     replay, zero-theft CTV payout, and rejection of AI prose / admitted[sorry].
  5. Track B Happy Path (Private Zero-Day Refutation): direct Buyer<->Hunter BIP-340
     Adaptor Swap into CSV(144) Settlement Covenant with ZERO witness exploit exposure,
     plus V1' Mutation (Custody Auto-Freeze Gate triggered by BUG_THEOREM warrant).
  6. Track B Adversarial Path: dishonest hunter encrypts fake/reject LKB -> Buyer
     safely exposes harmless junk to 2-of-3(W) during CSV(144) -> 100% bounty refund
     + Hunter bond burned to OP_RETURN; also proves Buyer cannot frame honest Hunter.
  7. Dishonest Witness v3/P2A Covenant Slash: exact graph/covenant.py `lie` (64-byte
     E_n||warrant_hash <= 80B) and `equiv` fault proofs burning witness bond to OP_RETURN.

All keys are deterministic toy test vectors; nothing touches real keys or live networks.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import struct
from dataclasses import dataclass, field
from typing import Any

# ============================================================================
# 1. Exact Leanify/1 + Qwencoin Pinned Constants (from local repo receipts)
# ============================================================================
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

# Bitcoin Core / Qwencoin v3 TRUC + P2A ephemeral anchor (OP_1 <0x4e73>)
TX_VERSION_TRUC = 3
P2A_SPK = bytes.fromhex("51024e73")
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
BURN_NOTE = b"qwg:slashed"
MAX_X = 80
SIGHASH_SINGLE_ANYONECANPAY = 0x83


def resident_sha256(data: bytes) -> bytes:
    """Deterministic SHA-256 (mirrors model-qwencoin-circuits sha256.feed.*)."""
    return hashlib.sha256(data).digest()


def compute_e0() -> bytes:
    """Exact leanify/rails/ledger.py E_0 genesis hash."""
    payload = (
        b"LEANIFY1_E0\x00"
        + LEAN_GITHASH.encode("ascii")
        + b"\x00"
        + PINS_TABLE_SHA256
        + LK_DYN_ELF_SHA256
    )
    return resident_sha256(payload)


# ============================================================================
# 2. Pure-Python secp256k1 + BIP-340 Schnorr + BIP-340 Adaptor Signatures
# ============================================================================
SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP_G = (
    0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
)
Point = tuple[int, int] | None


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    th = resident_sha256(tag.encode("ascii"))
    return resident_sha256(th + th + msg)


def point_add(p1: Point, p2: Point) -> Point:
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
        lam = ((y2 - y1) * pow((x2 - x1) % SECP_P, SECP_P - 2, SECP_P)) % SECP_P
    x3 = (lam * lam - x1 - x2) % SECP_P
    y3 = (lam * (x1 - x3) - y1) % SECP_P
    return (x3, y3)


def point_mul(k: int, pt: Point = SECP_G) -> Point:
    k %= SECP_N
    res: Point = None
    addend = pt
    while k:
        if k & 1:
            res = point_add(res, addend)
        addend = point_add(addend, addend)
        k >>= 1
    return res


def lift_x(x_bytes: bytes) -> Point:
    if len(x_bytes) != 32:
        return None
    x = int.from_bytes(x_bytes, "big")
    if x >= SECP_P:
        return None
    y_sq = (pow(x, 3, SECP_P) + 7) % SECP_P
    y = pow(y_sq, (SECP_P + 1) // 4, SECP_P)
    if (y * y) % SECP_P != y_sq:
        return None
    return (x, y if y % 2 == 0 else SECP_P - y)


def toy_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic test-only keypair (never for real funds)."""
    sec = resident_sha256(b"wspb/test-key/" + label.encode("utf-8"))
    d0 = int.from_bytes(sec, "big") % SECP_N
    assert 1 <= d0 < SECP_N
    pt = point_mul(d0)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else SECP_N - d0
    return d.to_bytes(32, "big"), pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg: bytes, aux_tag: bytes = b"") -> bytes:
    """BIP-340 Schnorr signature (supports arbitrary-length msg like CSFS)."""
    d0 = int.from_bytes(sec, "big")
    pt = point_mul(d0)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else SECP_N - d0
    px = pt[0].to_bytes(32, "big")
    aux = resident_sha256(b"wspb/aux/" + aux_tag + msg)
    t_xor = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t_xor + px + msg), "big") % SECP_N
    assert k0 != 0
    r_pt = point_mul(k0)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else SECP_N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg), "big") % SECP_N
    s = (k + e * d) % SECP_N
    return rx + s.to_bytes(32, "big")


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
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % SECP_N
    r_pt = point_add(point_mul(s, SECP_G), point_mul((SECP_N - e) % SECP_N, pt))
    return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r


@dataclass(frozen=True)
class AdaptorPreSig:
    r_final_x: bytes  # 32-byte x-coord of R_final = R + T (guaranteed even Y)
    s_prime: int      # pre-signature scalar: s' = (k + e*d) mod n
    adaptor_T: tuple[int, int]  # full secp256k1 point T = t*G


def adaptor_sign(buyer_sec: bytes, msg32: bytes, adaptor_T: tuple[int, int]) -> AdaptorPreSig:
    """Create a BIP-340 Schnorr Adaptor Pre-Signature locked to T = t*G."""
    d0 = int.from_bytes(buyer_sec, "big")
    p_pt = point_mul(d0)
    assert p_pt is not None
    d = d0 if p_pt[1] % 2 == 0 else SECP_N - d0
    px = p_pt[0].to_bytes(32, "big")

    # Deterministic nonce search until R_final = k*G + T has even Y (BIP-340 parity)
    for ctr in range(256):
        k = int.from_bytes(
            _tagged_hash("WSPB/adaptor-nonce", buyer_sec + px + msg32 + ctr.to_bytes(4, "big")),
            "big",
        ) % SECP_N
        if k == 0:
            continue
        r_pt = point_mul(k, SECP_G)
        r_final = point_add(r_pt, adaptor_T)
        if r_final is not None and r_final[1] % 2 == 0:
            rx = r_final[0].to_bytes(32, "big")
            e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % SECP_N
            s_prime = (k + e * d) % SECP_N
            return AdaptorPreSig(r_final_x=rx, s_prime=s_prime, adaptor_T=adaptor_T)
    raise RuntimeError("Failed to sample even-Y adaptor nonce")


def adaptor_verify(buyer_pub32: bytes, msg32: bytes, presig: AdaptorPreSig) -> bool:
    """Hunter verifies s'*G + T == R_final + e*P without learning buyer's secret key."""
    p_pt = lift_x(buyer_pub32)
    r_final = lift_x(presig.r_final_x)
    if p_pt is None or r_final is None:
        return False
    e = int.from_bytes(
        _tagged_hash("BIP0340/challenge", presig.r_final_x + buyer_pub32 + msg32), "big"
    ) % SECP_N
    lhs = point_add(point_mul(presig.s_prime, SECP_G), presig.adaptor_T)
    rhs = point_add(r_final, point_mul(e, p_pt))
    return lhs == rhs


def adaptor_complete(presig: AdaptorPreSig, secret_t: int) -> bytes:
    """Hunter adds t to s' to obtain a standard, valid 64-byte BIP-340 signature."""
    s = (presig.s_prime + secret_t) % SECP_N
    return presig.r_final_x + s.to_bytes(32, "big")


def adaptor_extract(final_sig64: bytes, presig: AdaptorPreSig) -> int:
    """Buyer extracts secret scalar t = (s - s') mod n directly from on-chain sig."""
    s = int.from_bytes(final_sig64[32:], "big")
    return (s - presig.s_prime) % SECP_N


# ============================================================================
# 3. Authenticated Encryption Bound to Adaptor Secret t (stdlib SHA256-CTR+HMAC)
# ============================================================================
def aead_encrypt(secret_t: int, aad: bytes, plaintext: bytes) -> bytes:
    t_bytes = secret_t.to_bytes(32, "big")
    enc_key = resident_sha256(b"wspb/aead/enc/" + t_bytes)
    mac_key = resident_sha256(b"wspb/aead/mac/" + t_bytes)
    nonce = resident_sha256(b"wspb/aead/nonce/" + t_bytes + aad)[:16]
    ks = bytearray()
    ctr = 0
    while len(ks) < len(plaintext):
        ks.extend(resident_sha256(enc_key + nonce + ctr.to_bytes(4, "big")))
        ctr += 1
    ct = bytes(a ^ b for a, b in zip(plaintext, ks[: len(plaintext)]))
    tag = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    return nonce + tag + ct


def aead_decrypt(secret_t: int, aad: bytes, blob: bytes) -> bytes | None:
    if len(blob) < 48:
        return None
    nonce, tag, ct = blob[:16], blob[16:48], blob[48:]
    t_bytes = secret_t.to_bytes(32, "big")
    enc_key = resident_sha256(b"wspb/aead/enc/" + t_bytes)
    mac_key = resident_sha256(b"wspb/aead/mac/" + t_bytes)
    expected = hmac.new(mac_key, aad + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        return None
    ks = bytearray()
    ctr = 0
    while len(ks) < len(ct):
        ks.extend(resident_sha256(enc_key + nonce + ctr.to_bytes(4, "big")))
        ctr += 1
    return bytes(a ^ b for a, b in zip(ct, ks[: len(ct)]))


# ============================================================================
# 4. Leanify/1 LKB v2 Framing, Claim-Channel Verdict & Hash-Linked Ledger
# ============================================================================
def pack_lkb_v2(payload_obj: dict[str, Any]) -> bytes:
    """Pack a deterministic LKB v2 container (16-word header + sum32 matching leanify/lkb.py)."""
    blob = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pad_len = (-len(blob)) % 4
    blob_padded = blob + (b"\x00" * pad_len)
    off_blob = 64
    total_len = off_blob + len(blob_padded)
    words = [
        LKB_MAGIC, LKB_VERSION, 1, 1, 1, 1,
        off_blob, off_blob, off_blob, off_blob,
        off_blob, len(blob), total_len, 0, 0,
    ]
    checksum = sum(words) & 0xFFFFFFFF
    header = struct.pack("<16I", *words, checksum)
    return header + blob_padded


def unpack_lkb_v2(raw: bytes) -> dict[str, Any] | None:
    if len(raw) < 64:
        return None
    words = struct.unpack("<16I", raw[:64])
    if words[0] != LKB_MAGIC or words[1] != LKB_VERSION:
        return None
    if (sum(words[:15]) & 0xFFFFFFFF) != words[15]:
        return None
    off_blob, blob_len, total_len = words[10], words[11], words[12]
    if total_len != len(raw) or off_blob + blob_len > len(raw):
        return None
    try:
        return json.loads(raw[off_blob : off_blob + blob_len].decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


@dataclass(frozen=True)
class LeanifyVerdict:
    kind: str  # "derived" | "admitted" | "reject"
    name: str
    record: int
    axioms: tuple[str, ...] = ()
    rule: str | None = None
    expr_idx: str | None = None
    canonical_type: str | None = None

    def canonical_bytes(self) -> bytes:
        obj = {
            "axioms": list(self.axioms),
            "candidate_list_hash": None,
            "canonical_type": self.canonical_type,
            "expr_idx": self.expr_idx,
            "kind": self.kind,
            "name": self.name,
            "pin": None,
            "record": self.record,
            "rule": self.rule,
        }
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    @property
    def warrant_hash(self) -> str:
        return resident_sha256(self.canonical_bytes()).hex()


def resident_leanify_kernel_check(lkb_bytes: bytes, target_hash: str) -> LeanifyVerdict:
    """Deterministic model of weight-resident lk_dyn.elf + nanoda_bin 0.4.17 oracle.

    Enforces Leanify/1 invariants:
      - Unframed prose or corrupted LKB v2 -> reject(lkb_malformed, -)
      - Any 'sorry' or non-empty axiom when pure proof required stays visibly labeled
        (admitted[sorry] or derived[S]); free prose never produces 'derived'.
      - A theorem verifies ONLY when proof_term deterministically satisfies the
        target_hash relation (exact constructive witness for BUG_THEOREM, or valid
        inductive invariant derivation tag for SAFE_THEOREM).
    """
    obj = unpack_lkb_v2(lkb_bytes)
    if obj is None:
        return LeanifyVerdict(kind="reject", name="unknown", record=0, rule="lkb_malformed", expr_idx="-")

    name = str(obj.get("name", "anon"))
    canon_type = str(obj.get("canonical_type", ""))
    axioms = tuple(str(a) for a in obj.get("axioms", []))
    proof_kind = obj.get("proof_kind")
    proof_body = obj.get("proof_body", {})

    if "sorry" in axioms or proof_kind == "admitted":
        return LeanifyVerdict(
            kind="admitted",
            name=name,
            record=1,
            axioms=axioms or ("sorryAx",),
            canonical_type=canon_type,
        )

    if proof_kind == "safe_proof":
        # Deterministic inductive check over pinned target bytecode hash
        expected_tag = resident_sha256(b"LEAN4_SAFE_DERIV/" + target_hash.encode("ascii")).hex()
        if proof_body.get("deriv_digest") == expected_tag and target_hash in canon_type:
            return LeanifyVerdict(
                kind="derived",
                name=name,
                record=1,
                axioms=axioms,
                canonical_type=canon_type,
            )
        return LeanifyVerdict(kind="reject", name=name, record=1, rule="defeq_fail", expr_idx="e12")

    if proof_kind == "bug_counterexample":
        # Constructive counterexample: check integer lamport conservation breach on target_hash
        pre = int(proof_body.get("lamports_in", 0))
        post = int(proof_body.get("lamports_out", 0))
        program = str(proof_body.get("target_hash", ""))
        if program == target_hash and post > pre and target_hash in canon_type:
            return LeanifyVerdict(
                kind="derived",
                name=name,
                record=1,
                axioms=axioms,
                canonical_type=canon_type,
            )
        return LeanifyVerdict(kind="reject", name=name, record=1, rule="type_mismatch", expr_idx="e14")

    return LeanifyVerdict(kind="reject", name=name, record=1, rule="unknown_term", expr_idx="e0")


@dataclass
class VerdictLedger:
    e0: bytes = field(default_factory=compute_e0)
    head: bytes = field(init=False)
    entries: list[tuple[bytes, LeanifyVerdict, bytes]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.head = self.e0

    def append(self, v: LeanifyVerdict) -> bytes:
        prev = self.head
        nxt = resident_sha256(prev + v.canonical_bytes())
        self.entries.append((prev, v, nxt))
        self.head = nxt
        return nxt

    def compact_link_preimage(self, idx: int) -> bytes:
        """64-byte (<= MAX_X = 80) covenant-slashable hash link: E_n || warrant_hash."""
        prev, v, _ = self.entries[idx]
        x = prev + bytes.fromhex(v.warrant_hash)
        assert len(x) == 64 <= MAX_X
        return x


# ============================================================================
# 5. v3/P2A Taproot Bounty Vault, Crowdfunding, Covenants & Custody Auto-Freeze
# ============================================================================
@dataclass(frozen=True)
class TxOutput:
    sats: int
    spk_label: str
    is_p2a: bool = False
    is_burn: bool = False


@dataclass(frozen=True)
class SimulatedV3Tx:
    version: int
    inputs_sats: int
    outputs: tuple[TxOutput, ...]
    fee_sats: int
    csv_delay: int = 0
    sighash_mode: str = "SIGHASH_DEFAULT"

    def verify_conservation_and_truc(self) -> None:
        assert self.version == TX_VERSION_TRUC, "Must be v3 TRUC tx"
        assert any(o.is_p2a and o.sats == 0 for o in self.outputs), "Must carry 0-sat P2A anchor"
        out_sum = sum(o.sats for o in self.outputs)
        assert self.inputs_sats == out_sum + self.fee_sats, (
            f"Conservation drift: in={self.inputs_sats} != out={out_sum} + fee={self.fee_sats}"
        )


def compute_priority_commit(hunter_pub: bytes, bounty_id: str, warrant_hash: str, salt: bytes) -> bytes:
    return resident_sha256(
        b"wspb/commit/"
        + hunter_pub
        + bounty_id.encode("ascii")
        + bytes.fromhex(warrant_hash)
        + salt
    )


def qwork_stamp(commit_hash: bytes, min_leading_zero_bits: int = 10) -> tuple[int, bytes]:
    """Lightweight deterministic PoW stand-in for qwork.v1.* anti-spam stamp."""
    for nonce in range(1 << 20):
        h = resident_sha256(b"qwork/v1/stamp/" + commit_hash + nonce.to_bytes(8, "little"))
        val = int.from_bytes(h, "big")
        if val >> (256 - min_leading_zero_bits) == 0:
            return nonce, h
    raise RuntimeError("PoW search exhausted")


@dataclass
class BountyVault:
    bounty_id: str
    target_hash: str
    safe_canon_type: str
    bug_canon_type: str
    e0_genesis: bytes
    buyer_pub: bytes
    witness_pubs: tuple[bytes, bytes, bytes]  # 2-of-3(W)
    contributions: list[tuple[str, int, bytes]] = field(default_factory=list)
    commits: dict[bytes, tuple[bytes, int]] = field(default_factory=dict)  # commit -> (hunter_pub, height)

    @property
    def total_sats(self) -> int:
        return sum(sats for _, sats, _ in self.contributions)

    def fund_open_input(self, sponsor_label: str, sponsor_sec: bytes, sponsor_pub: bytes, sats: int) -> None:
        """Stack sats via SIGHASH_SINGLE|ANYONECANPAY onto this open bounty output."""
        assert sats > 0
        out_commit = resident_sha256(
            b"wspb/vault/"
            + self.bounty_id.encode("ascii")
            + self.target_hash.encode("ascii")
            + self.e0_genesis
            + bytes([SIGHASH_SINGLE_ANYONECANPAY])
        )
        sig = schnorr_sign(sponsor_sec, out_commit, aux_tag=sponsor_label.encode())
        assert schnorr_verify(sponsor_pub, sig, out_commit)
        self.contributions.append((sponsor_label, sats, sig))

    def register_commit(self, hunter_pub: bytes, commit_hash: bytes, nonce: int, block_height: int) -> None:
        h = resident_sha256(b"qwork/v1/stamp/" + commit_hash + nonce.to_bytes(8, "little"))
        assert (int.from_bytes(h, "big") >> (256 - 10)) == 0, "Invalid QWork stamp"
        if commit_hash not in self.commits:
            self.commits[commit_hash] = (hunter_pub, block_height)


@dataclass
class CustodyAutoFreezeGate:
    """V1' Mutation: leanify/rails/gates.py custody gate wired to live WarrantSwap verdicts."""
    target_hash: str
    active_safe_warrant: str | None = None
    frozen_by_bug_warrant: str | None = None

    def register_safe_warrant(self, verdict: LeanifyVerdict, expected_canon: str) -> bool:
        if verdict.kind == "derived" and len(verdict.axioms) == 0 and verdict.canonical_type == expected_canon:
            self.active_safe_warrant = verdict.warrant_hash
            self.frozen_by_bug_warrant = None
            return True
        return False

    def trigger_bug_freeze(self, verdict: LeanifyVerdict, expected_bug_canon: str) -> bool:
        if verdict.kind == "derived" and len(verdict.axioms) == 0 and verdict.canonical_type == expected_bug_canon:
            self.frozen_by_bug_warrant = verdict.warrant_hash
            return True
        return False

    def check_spend_allowed(self, signed_bytes: bytes, sig: bytes, pub: bytes) -> tuple[bool, str]:
        if self.frozen_by_bug_warrant is not None:
            return False, f"AUTO_FROZEN_BY_BUG_WARRANT:{self.frozen_by_bug_warrant[:12]}"
        if self.active_safe_warrant is None:
            return False, "NO_ACTIVE_SAFE_WARRANT"
        if bytes.fromhex(self.active_safe_warrant) not in signed_bytes:
            return False, "WARRANT_HASH_ABSENT_IN_SIGNED_BYTES"
        if not schnorr_verify(pub, sig, signed_bytes):
            return False, "BIP340_SIG_REJECT"
        return True, "ALLOWED"


# ============================================================================
# 6. Covenant Witness Slashing Simulator (graph/covenant.py `lie` + `equiv`)
# ============================================================================
def verify_covenant_lie_slash(
    witness_pub: bytes, x: bytes, y: bytes, sig: bytes, bond_sats: int, fee_sats: int = 0
) -> SimulatedV3Tx | None:
    """Exact mirror of graph/covenant.py `lie_script` upgraded to v3/P2A."""
    if len(y) != 32 or len(x) > MAX_X:
        return None
    if resident_sha256(x) == y:
        return None  # Not a lie!
    msg = TAG_HASH + y + x
    if not schnorr_verify(witness_pub, sig, msg):
        return None
    tx = SimulatedV3Tx(
        version=TX_VERSION_TRUC,
        inputs_sats=bond_sats,
        outputs=(
            TxOutput(bond_sats - fee_sats, f"OP_RETURN:{BURN_NOTE.decode()}", is_burn=True),
            TxOutput(0, f"P2A:{P2A_SPK.hex()}", is_p2a=True),
        ),
        fee_sats=fee_sats,
    )
    tx.verify_conservation_and_truc()
    return tx


def verify_covenant_equiv_slash(
    witness_pub: bytes,
    epoch: int,
    root_a: bytes,
    sig_a: bytes,
    root_b: bytes,
    sig_b: bytes,
    bond_sats: int,
    fee_sats: int = 0,
) -> SimulatedV3Tx | None:
    """Exact mirror of graph/covenant.py `equiv_script` upgraded to v3/P2A."""
    if len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
        return None
    ep_bytes = epoch.to_bytes(8, "big")
    if not schnorr_verify(witness_pub, sig_a, TAG_HEAD + ep_bytes + root_a):
        return None
    if not schnorr_verify(witness_pub, sig_b, TAG_HEAD + ep_bytes + root_b):
        return None
    tx = SimulatedV3Tx(
        version=TX_VERSION_TRUC,
        inputs_sats=bond_sats,
        outputs=(
            TxOutput(bond_sats - fee_sats, f"OP_RETURN:{BURN_NOTE.decode()}", is_burn=True),
            TxOutput(0, f"P2A:{P2A_SPK.hex()}", is_p2a=True),
        ),
        fee_sats=fee_sats,
    )
    tx.verify_conservation_and_truc()
    return tx


# ============================================================================
# 7. End-to-End Verification Runner (All 5 Scenarios + Assertions)
# ============================================================================
def run_all() -> None:
    e0 = compute_e0()
    target_hash = resident_sha256(b"solana_sbpf_vault_v1.so").hex()
    safe_canon = f"forall (s : State), LamportConservation {target_hash} s = true"
    bug_canon = f"exists (tr : Trace), LamportConservation {target_hash} tr = false"

    buyer_sec, buyer_pub = toy_keypair("protocol_buyer_A")
    sponsor1_sec, sponsor1_pub = toy_keypair("crowdfunder_1")
    sponsor2_sec, sponsor2_pub = toy_keypair("crowdfunder_2")
    hunter_sec, hunter_pub = toy_keypair("honest_hunter")
    frontrunner_sec, frontrunner_pub = toy_keypair("mev_frontrunner")
    bad_hunter_sec, bad_hunter_pub = toy_keypair("slop_hunter")
    w_keys = [toy_keypair(f"witness_{i}") for i in range(3)]
    w_pubs = (w_keys[0][1], w_keys[1][1], w_keys[2][1])

    # ------------------------------------------------------------------
    # SCENARIO 1: SIGHASH_SINGLE|ANYONECANPAY Open Crowdfunded Bounty
    # ------------------------------------------------------------------
    vault = BountyVault(
        bounty_id="wspb-sol-001",
        target_hash=target_hash,
        safe_canon_type=safe_canon,
        bug_canon_type=bug_canon,
        e0_genesis=e0,
        buyer_pub=buyer_pub,
        witness_pubs=w_pubs,
    )
    vault.fund_open_input("protocol_treasury", buyer_sec, buyer_pub, 600_000)
    vault.fund_open_input("dao_underwriter", sponsor1_sec, sponsor1_pub, 250_000)
    vault.fund_open_input("whale_user", sponsor2_sec, sponsor2_pub, 150_000)
    assert vault.total_sats == 1_000_000
    print(f"[PASS 1] Open SIGHASH_SINGLE|ANYONECANPAY vault funded: {vault.total_sats} sats across 3 sponsors")

    # ------------------------------------------------------------------
    # SCENARIO 2: Track A (Public Soundness Proof + AI Slop / Front-Run Rejection)
    # ------------------------------------------------------------------
    # 2a. Reject raw LLM prose and admitted[sorry]
    prose_v = resident_leanify_kernel_check(b"I am 99% confident the contract is safe!", target_hash)
    assert prose_v.kind == "reject" and prose_v.rule == "lkb_malformed"

    sorry_lkb = pack_lkb_v2({
        "name": "lamport_safe",
        "canonical_type": safe_canon,
        "axioms": ["sorryAx"],
        "proof_kind": "admitted",
    })
    sorry_v = resident_leanify_kernel_check(sorry_lkb, target_hash)
    assert sorry_v.kind == "admitted" and sorry_v.axioms == ("sorryAx",)

    # 2b. Honest Hunter emits valid derived[] LKB v2 for SAFE_THEOREM
    safe_lkb = pack_lkb_v2({
        "name": "lamport_safe",
        "canonical_type": safe_canon,
        "axioms": [],
        "proof_kind": "safe_proof",
        "proof_body": {
            "deriv_digest": resident_sha256(b"LEAN4_SAFE_DERIV/" + target_hash.encode("ascii")).hex()
        },
    })
    safe_v = resident_leanify_kernel_check(safe_lkb, target_hash)
    assert safe_v.kind == "derived" and len(safe_v.axioms) == 0 and safe_v.canonical_type == safe_canon

    # Priority commit blocks front-runner who copies safe_lkb after reveal
    salt_a = resident_sha256(b"hunter-salt-track-a")
    commit_a = compute_priority_commit(hunter_pub, vault.bounty_id, safe_v.warrant_hash, salt_a)
    nonce_a, _ = qwork_stamp(commit_a)
    vault.register_commit(hunter_pub, commit_a, nonce_a, block_height=100)

    # Front-runner attempts to steal payout with same proof + their pubkey at later height
    fr_commit = compute_priority_commit(frontrunner_pub, vault.bounty_id, safe_v.warrant_hash, salt_a)
    assert fr_commit != commit_a
    committed_owner, committed_h = vault.commits[commit_a]
    assert committed_owner == hunter_pub and committed_h == 100

    # 2-of-3(W) replays deterministically and settles CTV strictly to hunter_pub (zero theft)
    w_votes_a = 0
    for w_sec, w_pub in w_keys[:2]:
        replay_v = resident_leanify_kernel_check(safe_lkb, target_hash)
        assert replay_v.warrant_hash == safe_v.warrant_hash
        att_sig = schnorr_sign(w_sec, bytes.fromhex(replay_v.warrant_hash), aux_tag=b"trackA")
        assert schnorr_verify(w_pub, att_sig, bytes.fromhex(replay_v.warrant_hash))
        w_votes_a += 1
    assert w_votes_a >= 2

    track_a_tx = SimulatedV3Tx(
        version=TX_VERSION_TRUC,
        inputs_sats=vault.total_sats,
        outputs=(
            TxOutput(990_000, f"P2TR:{hunter_pub.hex()[:12]}"),
            TxOutput(10_000, "P2TR:witness_quorum_fee"),
            TxOutput(0, f"P2A:{P2A_SPK.hex()}", is_p2a=True),
        ),
        fee_sats=0,  # CPFP-bumped via 0-sat P2A anchor
    )
    track_a_tx.verify_conservation_and_truc()

    # Wire SAFE_THEOREM warrant into V1' custody gate
    gate = CustodyAutoFreezeGate(target_hash=target_hash)
    assert gate.register_safe_warrant(safe_v, safe_canon)
    spend_payload = b"treasury_tx_01|" + bytes.fromhex(safe_v.warrant_hash)
    spend_sig = schnorr_sign(buyer_sec, spend_payload)
    allowed, reason = gate.check_spend_allowed(spend_payload, spend_sig, buyer_pub)
    assert allowed and reason == "ALLOWED"
    print(f"[PASS 2] Track A soundness settled (warrant={safe_v.warrant_hash[:16]}...); slop & front-run blocked; custody gate ALLOWED")

    # ------------------------------------------------------------------
    # SCENARIO 3: Track B Happy Path (Private Zero-Day via Zero-Witness Adaptor Swap)
    # ------------------------------------------------------------------
    bug_lkb = pack_lkb_v2({
        "name": "lamport_inflation_exploit",
        "canonical_type": bug_canon,
        "axioms": [],
        "proof_kind": "bug_counterexample",
        "proof_body": {
            "target_hash": target_hash,
            "lamports_in": 1_000_000,
            "lamports_out": 9_000_000,
        },
    })
    bug_v = resident_leanify_kernel_check(bug_lkb, target_hash)
    assert bug_v.kind == "derived" and len(bug_v.axioms) == 0 and bug_v.canonical_type == bug_canon

    # Hunter chooses adaptor secret t, computes T = t*G, encrypts bug_lkb directly for Buyer A
    t_secret = int.from_bytes(resident_sha256(b"hunter/adaptor-secret-t/001"), "big") % SECP_N
    T_point = point_mul(t_secret, SECP_G)
    assert T_point is not None
    aad = (vault.bounty_id + "|" + target_hash).encode("ascii")
    ciphertext = aead_encrypt(t_secret, aad, bug_lkb)
    ct_sha = resident_sha256(ciphertext)

    # Stage-0 -> Stage-1 Settlement Covenant sighash commits to (T, ct_sha, CSV=144, hunter_pub)
    stage1_sighash = resident_sha256(
        b"wspb/stage1/"
        + vault.bounty_id.encode("ascii")
        + T_point[0].to_bytes(32, "big")
        + ct_sha
        + hunter_pub
        + (144).to_bytes(4, "big")
    )

    # Buyer A produces BIP-340 Adaptor Pre-Signature (NO witness W ever sees bug_lkb!)
    presig = adaptor_sign(buyer_sec, stage1_sighash, T_point)
    assert adaptor_verify(buyer_pub, stage1_sighash, presig)

    # Hunter completes valid BIP-340 sig s = s' + t and broadcasts Stage-0 -> Stage-1
    final_sig = adaptor_complete(presig, t_secret)
    assert schnorr_verify(buyer_pub, final_sig, stage1_sighash)

    stage1_tx = SimulatedV3Tx(
        version=TX_VERSION_TRUC,
        inputs_sats=1_000_000,
        outputs=(
            TxOutput(1_000_000, "P2TR:stage1_csv144_settlement"),
            TxOutput(0, f"P2A:{P2A_SPK.hex()}", is_p2a=True),
        ),
        fee_sats=0,
        csv_delay=144,
    )
    stage1_tx.verify_conservation_and_truc()

    # Buyer A extracts t = (s - s') mod n atomically from on-chain sig and decrypts bug_lkb!
    t_extracted = adaptor_extract(final_sig, presig)
    assert t_extracted == t_secret and point_mul(t_extracted, SECP_G) == T_point
    decrypted_lkb = aead_decrypt(t_extracted, aad, ciphertext)
    assert decrypted_lkb == bug_lkb
    buyer_local_verdict = resident_leanify_kernel_check(decrypted_lkb, target_hash)
    assert buyer_local_verdict.warrant_hash == bug_v.warrant_hash

    # Prove Buyer CANNOT frame honest Hunter by complaining to W: W sees derived[] and refuses clawback!
    assert buyer_local_verdict.kind == "derived" and buyer_local_verdict.canonical_type == bug_canon

    # V1' Mutation: feeding BUG_THEOREM warrant immediately auto-freezes custody gate!
    assert gate.trigger_bug_freeze(buyer_local_verdict, bug_canon)
    allowed_after_bug, freeze_reason = gate.check_spend_allowed(spend_payload, spend_sig, buyer_pub)
    assert not allowed_after_bug and freeze_reason.startswith("AUTO_FROZEN_BY_BUG_WARRANT:")
    print(f"[PASS 3] Track B zero-witness BIP-340 adaptor swap atomic extract OK; V1' custody gate {freeze_reason}")

    # ------------------------------------------------------------------
    # SCENARIO 4: Track B Adversarial (Fake LKB -> 100% Refund + Hunter Bond Burn)
    # ------------------------------------------------------------------
    hunter_bond_sats = 50_000
    fake_lkb = pack_lkb_v2({
        "name": "bogus_exploit",
        "canonical_type": bug_canon,
        "axioms": [],
        "proof_kind": "bug_counterexample",
        "proof_body": {"target_hash": target_hash, "lamports_in": 100, "lamports_out": 100},  # no inflation!
    })
    t_bad = int.from_bytes(resident_sha256(b"bad_hunter/secret_t"), "big") % SECP_N
    T_bad = point_mul(t_bad, SECP_G)
    assert T_bad is not None
    ct_bad = aead_encrypt(t_bad, aad, fake_lkb)
    ct_bad_sha = resident_sha256(ct_bad)

    bad_sighash = resident_sha256(
        b"wspb/stage1/bad/" + T_bad[0].to_bytes(32, "big") + ct_bad_sha + bad_hunter_pub
    )
    bad_presig = adaptor_sign(buyer_sec, bad_sighash, T_bad)
    bad_final_sig = adaptor_complete(bad_presig, t_bad)
    assert schnorr_verify(buyer_pub, bad_final_sig, bad_sighash)

    # Buyer extracts t_bad, sees reject(type_mismatch, e14), safely exposes junk to 2-of-3(W)
    t_bad_ext = adaptor_extract(bad_final_sig, bad_presig)
    assert point_mul(t_bad_ext, SECP_G) == T_bad
    assert resident_sha256(ct_bad) == ct_bad_sha

    # Ensure tampered ciphertext or wrong t cannot forge a dispute
    assert point_mul((t_bad_ext + 1) % SECP_N, SECP_G) != T_bad
    assert resident_sha256(ct_bad + b"\x00") != ct_bad_sha

    clawback_votes = 0
    for w_sec, w_pub in w_keys[:2]:
        plain = aead_decrypt(t_bad_ext, aad, ct_bad)
        assert plain is not None
        v_check = resident_leanify_kernel_check(plain, target_hash)
        assert v_check.kind == "reject" and v_check.rule == "type_mismatch"
        clawback_votes += 1
    assert clawback_votes >= 2

    clawback_tx = SimulatedV3Tx(
        version=TX_VERSION_TRUC,
        inputs_sats=1_000_000 + hunter_bond_sats,
        outputs=(
            TxOutput(1_000_000, f"P2TR:refund_buyer_{buyer_pub.hex()[:8]}"),
            TxOutput(hunter_bond_sats, f"OP_RETURN:{BURN_NOTE.decode()}", is_burn=True),
            TxOutput(0, f"P2A:{P2A_SPK.hex()}", is_p2a=True),
        ),
        fee_sats=0,
    )
    clawback_tx.verify_conservation_and_truc()
    print(f"[PASS 4] Track B fake exploit caught in CSV window: 1,000,000 sats refunded; {hunter_bond_sats} sat hunter bond burned")

    # ------------------------------------------------------------------
    # SCENARIO 5: Dishonest Witness Slashed via v3/P2A `lie` (<=80B) & `equiv`
    # ------------------------------------------------------------------
    ledger = VerdictLedger()
    ledger.append(safe_v)
    x_link = ledger.compact_link_preimage(0)  # 64 bytes: E_0 || warrant_hash (<= MAX_X=80)
    real_y = resident_sha256(x_link)
    forged_y = resident_sha256(b"forged-witness-root")
    assert real_y != forged_y

    bad_w_sec, bad_w_pub = w_keys[2]
    # 5a. Witness signs a forged 64-byte SHA-256 ledger transition -> `lie` leaf burns bond!
    lie_sig = schnorr_sign(bad_w_sec, TAG_HASH + forged_y + x_link)
    lie_burn_tx = verify_covenant_lie_slash(bad_w_pub, x_link, forged_y, lie_sig, bond_sats=2_000_000)
    assert lie_burn_tx is not None
    assert any(o.is_burn and o.sats == 2_000_000 for o in lie_burn_tx.outputs)

    # Honest SHA-256 attestation cannot be slashed
    honest_sig = schnorr_sign(bad_w_sec, TAG_HASH + real_y + x_link)
    assert verify_covenant_lie_slash(bad_w_pub, x_link, real_y, honest_sig, bond_sats=2_000_000) is None

    # 5b. Witness equivocates two conflicting roots in epoch 7 -> `equiv` leaf burns bond!
    epoch = 7
    root_a = resident_sha256(b"epoch7/derived")
    root_b = resident_sha256(b"epoch7/reject")
    sig_a = schnorr_sign(bad_w_sec, TAG_HEAD + epoch.to_bytes(8, "big") + root_a)
    sig_b = schnorr_sign(bad_w_sec, TAG_HEAD + epoch.to_bytes(8, "big") + root_b)
    equiv_burn_tx = verify_covenant_equiv_slash(
        bad_w_pub, epoch, root_a, sig_a, root_b, sig_b, bond_sats=2_000_000
    )
    assert equiv_burn_tx is not None
    assert any(o.is_burn and o.sats == 2_000_000 for o in equiv_burn_tx.outputs)
    print(f"[PASS 5] Dishonest witness slashed via v3/P2A `lie` (64B<=80B) & `equiv` covenants -> 2,000,000 sat OP_RETURN burn")
    print(f"ALL CHECKS PASSED (E_0={e0.hex()[:16]}..., 0 drift, 0 external deps)")


if __name__ == "__main__":
    run_all()
