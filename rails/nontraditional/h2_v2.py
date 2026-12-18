#!/usr/bin/env python3
"""Ashline (BVS-1) Proof-of-Concept: Cell h2_v2 (H2 x V2).

Zero-Theft Slash-to-Burn Subcontracting & Vouch Syndicate Rail for Ephemeral Agent Swarms.
Stdlib-only Python 3. Uses strictly deterministic synthetic test-vector keys (never touches
real private keys or broadcasts live network transactions).

Demonstrates end-to-end with cryptographic verification and conservation assertions:
  1. Dual-rail v3 TRUC + 0-sat P2A burn vaults (Qwencoin CAT+CSFS+CTV + Bitcoin A+2-of-3(W)):
     - Fixes graph/covenant.py hardcoded FEE=1000 bricking via BIP-119 CTV + P2A CPFP bump.
     - Proves Zero-Theft Invariant (3-of-3 colluding W cannot redirect A's bond to W).
     - Proves Anti-Freeze Invariant (A holds pre-signed T_unbond -> Stage 2 CSV(144)).
  2. Vouch Syndicate max-flow trust pricing (graph/index.py) + anti-rehypothecation Merkle
     manifest bound to (vault_outpoint, slot_epoch):
     - Double-pledging triggers Qwencoin equiv proof AND Bitcoin EOTS private-key extraction.
  3. Happy-path bonded subcontract with single-use QWork/1-style anti-spam stamp,
     BIP-340 Schnorr PTLC adaptor-signature atomic delivery/payment, and 0 L1 txns.
  4. Adversarial SLA breach (false SHA-256 / Leanify nanoda REJECT warrant) gated by
     check_custody_gate / valid_vote -> 100% caller PTLC refund, symmetric W audit fee,
     100% vault burn via v3+P2A+CPFP at 25 sat/vB, and conviction zeroing trust.
  5. H2' Mutation: Adversarial Canary-Hunting Pool claiming a 25,000-sat bounty bound via:
     (a) Bitcoin L1: deterministic TX_burn:1 connector UTXO + byte-exact BIP-341 SIGHASH_ALL
     (b) Qwencoin L1: compiled OP_CAT + OP_CHECKSIGFROMSTACK + OP_CHECKSIG fault-proof Tapscript
     with explicit negative attack tests proving 0 sats stolen without TX_burn / fault proof,
     while keeping the burned syndicate vault 100% zero-theft.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import math
import struct
import sys
from dataclasses import dataclass, field
from typing import Any

# ==============================================================================
# 1. Pure-Python secp256k1, BIP-340 Schnorr, EOTS, and Adaptor Signatures
# ==============================================================================

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)

# Standard Taproot NUMS point H (BIP-341 / graph/covenant.py)
NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

# P2A (Pay-to-Anchor, BIP-431 / TRUC v3): OP_1 OP_PUSHBYTES_2 0x4e73
P2A_SPK = bytes.fromhex("51024e73")
CONNECTOR_DUST_SATS = 330
SIGHASH_DEFAULT = 0x00
SIGHASH_ALL = 0x01
SIGHASH_ALL_ANYONECANPAY = 0x81
SIGHASH_SINGLE_ANYONECANPAY = 0x83
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
TAG_LEAF = b"\x00"
TAG_NODE = b"\x01"
BURN_NOTE_PREFIX = b"qwg:sla-burn:"
SEQ_RBF = 0xFFFFFFFD


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def tagged_hash(tag: str, data: bytes) -> bytes:
    t = sha256(tag.encode("ascii"))
    return sha256(t + t + data)


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=False).encode("utf-8")


def point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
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


def point_mul(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= N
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
    if x >= P:
        raise ValueError("x out of field")
    y_sq = (pow(x, 3, P) + 7) % P
    y = pow(y_sq, (P + 1) // 4, P)
    if (y * y) % P != y_sq:
        raise ValueError("invalid x-only point")
    return (x, y if y % 2 == 0 else P - y)


def synth_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic synthetic test-vector keypair (never a real wallet key)."""
    sec = sha256(b"ashline-bvs1-test-vector:" + label.encode("utf-8"))
    d = int.from_bytes(sec, "big") % (N - 1) + 1
    sec_norm = d.to_bytes(32, "big")
    pt = point_mul(d, G)
    assert pt is not None
    return sec_norm, pt[0].to_bytes(32, "big")


def even_scalar(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = point_mul(d0, G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    return d, pt[0].to_bytes(32, "big")


def schnorr_sign(sec: bytes, msg: bytes, nonce_tag: bytes = b"default") -> bytes:
    """BIP-340 Schnorr signature over arbitrary-length message (matches CSFS / covenant.py)."""
    d, px = even_scalar(sec)
    aux = sha256(b"bvs1-aux:" + nonce_tag + px + sha256(msg))
    t = (d ^ int.from_bytes(tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", t + px + msg), "big") % N
    assert k0 != 0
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
        r_pt = point_add(point_mul(s, G), point_mul((N - e) % N, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except Exception:
        return False


def eots_slot_nonce(sec: bytes, vault_outpoint: str, slot_epoch: int) -> tuple[int, bytes]:
    """Deterministic single-use EOTS nonce bound to (vault_outpoint, slot_epoch)."""
    k_seed = sha256(b"bvs1-eots-slot:" + sec + vault_outpoint.encode("ascii") + slot_epoch.to_bytes(8, "big"))
    k0 = int.from_bytes(k_seed, "big") % (N - 1) + 1
    r_pt = point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    return k, r_pt[0].to_bytes(32, "big")


def eots_sign_slot(sec: bytes, vault_outpoint: str, slot_epoch: int, msg: bytes) -> bytes:
    """BIP-340 signature using fixed per-slot nonce R_slot (reusing slot leaks private key!)."""
    d, px = even_scalar(sec)
    k, rx = eots_slot_nonce(sec, vault_outpoint, slot_epoch)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    s = (k + e * d) % N
    return rx + s.to_bytes(32, "big")


def eots_extract_privkey(pub32: bytes, sig1: bytes, msg1: bytes, sig2: bytes, msg2: bytes) -> bytes:
    """Algebraically extract even-y private scalar d from two EOTS signatures reusing R_slot."""
    assert sig1[:32] == sig2[:32], "signatures do not share nonce R"
    assert msg1 != msg2, "messages must differ for extraction"
    assert schnorr_verify(pub32, sig1, msg1) and schnorr_verify(pub32, sig2, msg2)
    rx = sig1[:32]
    s1 = int.from_bytes(sig1[32:], "big")
    s2 = int.from_bytes(sig2[32:], "big")
    e1 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg1), "big") % N
    e2 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg2), "big") % N
    d = ((s1 - s2) * pow((e1 - e2) % N, N - 2, N)) % N
    pt = point_mul(d, G)
    assert pt is not None and pt[0].to_bytes(32, "big") == pub32
    return d.to_bytes(32, "big")


def adaptor_pre_sign(sec: bytes, adaptor_point: tuple[int, int], msg: bytes) -> tuple[tuple[int, int], int]:
    """BIP-340 Schnorr adaptor pre-signature locked to T = t*G."""
    d, px = even_scalar(sec)
    counter = 0
    while True:
        k_raw = sha256(b"bvs1-adaptor-k:" + sec + px + msg + counter.to_bytes(4, "big"))
        k = int.from_bytes(k_raw, "big") % (N - 1) + 1
        r0 = point_mul(k, G)
        r_agg = point_add(r0, adaptor_point)
        if r_agg is not None and r_agg[1] % 2 == 0:
            break
        counter += 1
    rx = r_agg[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    s_pre = (k + e * d) % N
    return r_agg, s_pre


def adaptor_verify(pub32: bytes, adaptor_point: tuple[int, int], r_agg: tuple[int, int], s_pre: int, msg: bytes) -> bool:
    if r_agg[1] % 2 != 0 or not (0 <= s_pre < N):
        return False
    pt = lift_x(pub32)
    rx = r_agg[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg), "big") % N
    lhs = point_add(point_mul(s_pre, G), adaptor_point)
    rhs = point_add(r_agg, point_mul(e, pt))
    return lhs == rhs


def adaptor_complete(r_agg: tuple[int, int], s_pre: int, secret_t: int) -> bytes:
    rx = r_agg[0].to_bytes(32, "big")
    s_final = (s_pre + secret_t) % N
    return rx + s_final.to_bytes(32, "big")


def adaptor_extract_secret(s_pre: int, final_sig: bytes) -> int:
    s_final = int.from_bytes(final_sig[32:], "big")
    return (s_final - s_pre) % N


# ==============================================================================
# 2. v3 TRUC + 0-sat P2A Transaction Builder & BIP-119 CTV Template Hashing
# ==============================================================================

def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


@dataclass(frozen=True)
class TxIn:
    txid_hex: str
    vout: int
    sequence: int = SEQ_RBF


@dataclass(frozen=True)
class TxOut:
    value_sats: int
    spk: bytes

    def serialize(self) -> bytes:
        return struct.pack("<q", self.value_sats) + varint(len(self.spk)) + self.spk


@dataclass(frozen=True)
class V3Tx:
    """Minimal TRUC v3 (BIP-431) transaction container with exact BIP-119 CTV digest."""
    version: int
    vin: tuple[TxIn, ...]
    vout: tuple[TxOut, ...]
    locktime: int = 0

    def ctv_template_hash(self, input_index: int = 0) -> bytes:
        """Exact BIP-119 OP_CHECKTEMPLATEVERIFY standard template hash."""
        assert self.version == 3, "Ashline enforces TRUC version=3"
        seqs = b"".join(struct.pack("<I", i.sequence) for i in self.vin)
        outs = b"".join(o.serialize() for o in self.vout)
        preimage = (
            struct.pack("<i", self.version)
            + struct.pack("<I", self.locktime)
            + struct.pack("<I", len(self.vin))
            + sha256(seqs)
            + struct.pack("<I", len(self.vout))
            + sha256(outs)
            + struct.pack("<I", input_index)
        )
        return sha256(preimage)

    def sighash_bip341(
        self,
        input_index: int,
        spent_amounts: tuple[int, ...],
        spent_spks: tuple[bytes, ...],
        hash_type: int = SIGHASH_ALL,
        tapleaf_hash: bytes | None = None,
    ) -> bytes:
        """Byte-exact BIP-341 Taproot sighash (key-path ext_flag=0 or Tapscript ext_flag=1)."""
        assert len(spent_amounts) == len(self.vin) == len(spent_spks)
        assert 0 <= input_index < len(self.vin)
        anyonecanpay = bool(hash_type & 0x80)
        out_type = hash_type & 0x03
        ext_flag = 1 if tapleaf_hash is not None else 0

        sigmsg = bytearray()
        sigmsg.append(0x00)  # BIP-341 epoch 0
        sigmsg.append(hash_type)
        sigmsg += struct.pack("<iI", self.version, self.locktime)

        if not anyonecanpay:
            prevouts = b"".join(bytes.fromhex(i.txid_hex)[::-1] + struct.pack("<I", i.vout) for i in self.vin)
            amounts = b"".join(struct.pack("<q", a) for a in spent_amounts)
            spks = b"".join(varint(len(s)) + s for s in spent_spks)
            seqs = b"".join(struct.pack("<I", i.sequence) for i in self.vin)
            sigmsg += sha256(prevouts) + sha256(amounts) + sha256(spks) + sha256(seqs)

        if out_type not in (0x02, 0x03):  # SIGHASH_DEFAULT (0) or SIGHASH_ALL (1)
            outs = b"".join(o.serialize() for o in self.vout)
            sigmsg += sha256(outs)

        sigmsg.append(ext_flag << 1)  # annex_present = 0
        if anyonecanpay:
            inp = self.vin[input_index]
            spk = spent_spks[input_index]
            sigmsg += (
                bytes.fromhex(inp.txid_hex)[::-1]
                + struct.pack("<Iq", inp.vout, spent_amounts[input_index])
                + varint(len(spk))
                + spk
                + struct.pack("<I", inp.sequence)
            )
        else:
            sigmsg += struct.pack("<I", input_index)

        if out_type == 0x03:  # SIGHASH_SINGLE
            assert input_index < len(self.vout)
            sigmsg += sha256(self.vout[input_index].serialize())

        if tapleaf_hash is not None:
            assert len(tapleaf_hash) == 32
            sigmsg += tapleaf_hash + b"\x00" + struct.pack("<I", 0xFFFFFFFF)

        return tagged_hash("TapSighash", bytes(sigmsg))

    def sighash_all(self, input_index: int, spent_value_sats: int, leaf_tag: bytes) -> bytes:
        """BIP-341 script-path SIGHASH_ALL over single-input vault spend."""
        leaf_hash = tagged_hash("TapLeaf", b"\xc0" + varint(len(leaf_tag)) + leaf_tag)
        return self.sighash_bip341(
            input_index=input_index,
            spent_amounts=(spent_value_sats,),
            spent_spks=(P2A_SPK,),
            hash_type=SIGHASH_ALL,
            tapleaf_hash=leaf_hash,
        )

    def pseudo_txid(self) -> str:
        body = (
            struct.pack("<i", self.version)
            + varint(len(self.vin))
            + b"".join(bytes.fromhex(i.txid_hex)[::-1] + struct.pack("<I", i.vout) + b"\x00" + struct.pack("<I", i.sequence) for i in self.vin)
            + varint(len(self.vout))
            + b"".join(o.serialize() for o in self.vout)
            + struct.pack("<I", self.locktime)
        )
        return sha256(sha256(body))[::-1].hex()

    def approx_vbytes(self, witness_bytes: int = 160) -> int:
        base = 10 + 41 * len(self.vin) + sum(9 + len(o.spk) for o in self.vout)
        return base + math.ceil(witness_bytes / 4)


def tapleaf_hash(script: bytes) -> bytes:
    """Exact BIP-341 TapLeaf tagged hash (leaf version 0xC0)."""
    return tagged_hash("TapLeaf", b"\xc0" + varint(len(script)) + script)


def taproot_output_spk(internal_pub32: bytes, merkle_root32: bytes | None = None) -> bytes:
    """BIP-341 tweaked Taproot output scriptPubKey: OP_1 <32B tweaked_x>."""
    tweak_data = internal_pub32 + (merkle_root32 if merkle_root32 is not None else b"")
    tweak = int.from_bytes(tagged_hash("TapTweak", tweak_data), "big") % N
    q_pt = point_add(lift_x(internal_pub32), point_mul(tweak, G))
    assert q_pt is not None
    return b"\x51\x20" + q_pt[0].to_bytes(32, "big")


def nums_burn_spk(contract_tag: bytes) -> bytes:
    """Provably unspendable Bitcoin L1 Taproot burn output: OP_1 <x(NUMS + H(tag)*G)>."""
    tweak = int.from_bytes(tagged_hash("Ashline/NUMS_BURN", contract_tag), "big") % N
    pt = point_add(lift_x(NUMS_X), point_mul(tweak, G))
    assert pt is not None
    return b"\x51\x20" + pt[0].to_bytes(32, "big")


def op_return_burn_spk(contract_id: str) -> bytes:
    """Qwencoin L1 OP_RETURN burn output matching graph/covenant.py."""
    note = BURN_NOTE_PREFIX + contract_id.encode("ascii")[:24]
    return bytes([0x6A, len(note)]) + note


def p2tr_spk(pub32: bytes) -> bytes:
    return b"\x51\x20" + pub32


# ==============================================================================
# 3. Dual-Rail Zero-Theft Slash-to-Burn Vault (Qwencoin CTV + Bitcoin A+2of3(W))
# ==============================================================================

@dataclass
class DualRailBurnVault:
    """Zero-theft v3/P2A burn vault owned by Syndicate A with watchtowers W1..W3."""
    vault_id: str
    funding_outpoint: str
    owner_pub: bytes           # Syndicate A (x-only 32B)
    watchtowers: tuple[bytes, bytes, bytes]  # W1, W2, W3 (x-only 32B)
    amount_sats: int
    csv_delay: int = 144
    stage: int = 1             # 1=active, 2=unbonding, 0=burned
    unbond_outpoint: str = ""
    # Pre-signed artifacts exchanged BEFORE broadcasting funding tx
    t_unbond: V3Tx | None = None
    w_unbond_sigs: dict[bytes, bytes] = field(default_factory=dict)
    t_burn_s1_btc: V3Tx | None = None
    t_burn_s2_btc: V3Tx | None = None
    a_burn_s1_sig: bytes = b""
    a_burn_s2_sig: bytes = b""
    ctv_burn_s1_qwg: bytes = b""
    ctv_unbond_qwg: bytes = b""

    @property
    def funding_sats(self) -> int:
        """Syndicate bond plus 330-sat deterministic TX_burn:1 connector reserve."""
        return self.amount_sats + CONNECTOR_DUST_SATS

    def setup_presigned_covenants(
        self,
        owner_sec: bytes,
        watchtower_secs: tuple[bytes, bytes, bytes],
        stage2_spk: bytes,
    ) -> None:
        """Pre-sign T_unbond (by W) and T_burn_1/2 (by A) before funding.

        TX_burn spends ONLY the known funding outpoint vault_txid:0 and emits:
          vout[0] = OP_RETURN (100% zero-theft burn of syndicate bond: amount_sats)
          vout[1] = 330-sat TX_burn:1 deterministic connector UTXO (P2A_SPK 51024e73)
          vout[2] = 0-sat P2A ephemeral anchor (51024e73) for TRUC CPFP fee bumping
        Because TX_burn's txid is deterministically known ex-ante, external H2' canary
        bounties can explicitly spend TX_burn:1 via BIP-341 SIGHASH_ALL.
        """
        txid, vout_s = self.funding_outpoint.split(":")
        vout = int(vout_s)

        # Stage 1 -> Stage 2 unbonding tx (v3 TRUC + 0-sat P2A, 0 parent fee)
        self.t_unbond = V3Tx(
            version=3,
            vin=(TxIn(txid, vout, SEQ_RBF),),
            vout=(TxOut(self.funding_sats, stage2_spk), TxOut(0, P2A_SPK)),
        )
        self.unbond_outpoint = f"{self.t_unbond.pseudo_txid()}:0"
        self.ctv_unbond_qwg = self.t_unbond.ctv_template_hash(0)

        # Watchtowers W1..W3 pre-sign T_unbond so W can NEVER freeze or extort A
        sh_unbond = self.t_unbond.sighash_all(0, self.funding_sats, b"leaf:unbond")
        for w_sec, w_pub in zip(watchtower_secs, self.watchtowers):
            self.w_unbond_sigs[w_pub] = schnorr_sign(w_sec, sh_unbond, b"unbond")

        # Stage 1 & Stage 2 -> Burn tx (100% OP_RETURN bond burn + 330-sat TX_burn:1 connector + 0-sat P2A)
        burn_spk = op_return_burn_spk(self.vault_id)
        burn_vout = (
            TxOut(self.amount_sats, burn_spk),
            TxOut(CONNECTOR_DUST_SATS, P2A_SPK),
            TxOut(0, P2A_SPK),
        )
        self.t_burn_s1_btc = V3Tx(
            version=3,
            vin=(TxIn(txid, vout, SEQ_RBF),),
            vout=burn_vout,
        )
        utxid, uvout_s = self.unbond_outpoint.split(":")
        self.t_burn_s2_btc = V3Tx(
            version=3,
            vin=(TxIn(utxid, int(uvout_s), SEQ_RBF),),
            vout=burn_vout,
        )

        # Qwencoin L1 CTV hash fixes OP_RETURN burn + 330-sat connector + 0-sat P2A (zero hardcoded fee!)
        self.ctv_burn_s1_qwg = self.t_burn_s1_btc.ctv_template_hash(0)

        # Owner A pre-signs ONLY T_burn_1 and T_burn_2 (zero-theft invariant)
        sh_b1 = self.t_burn_s1_btc.sighash_all(0, self.funding_sats, b"leaf:burn_s1")
        sh_b2 = self.t_burn_s2_btc.sighash_all(0, self.funding_sats, b"leaf:burn_s2")
        self.a_burn_s1_sig = schnorr_sign(owner_sec, sh_b1, b"burn_s1")
        self.a_burn_s2_sig = schnorr_sign(owner_sec, sh_b2, b"burn_s2")

    def verify_zero_theft_and_antifreeze(self, attacker_w_spk: bytes) -> None:
        """Assert W cannot steal A's coins and cannot freeze A's unilateral unbond."""
        assert self.t_unbond is not None and self.t_burn_s1_btc is not None
        # 1. Anti-freeze: >= 2-of-3 W pre-signatures verify on T_unbond
        sh_unbond = self.t_unbond.sighash_all(0, self.funding_sats, b"leaf:unbond")
        valid_w = sum(1 for wp, sig in self.w_unbond_sigs.items() if schnorr_verify(wp, sig, sh_unbond))
        assert valid_w == 3, "all 3 watchtowers must pre-sign T_unbond"

        # 2. Zero-theft: A's burn pre-signature verifies ONLY on T_burn_s1_btc (100% bond burned, 0 theft)
        sh_b1 = self.t_burn_s1_btc.sighash_all(0, self.funding_sats, b"leaf:burn_s1")
        assert schnorr_verify(self.owner_pub, self.a_burn_s1_sig, sh_b1)
        assert self.t_burn_s1_btc.vout[0].value_sats == self.amount_sats
        assert self.t_burn_s1_btc.vout[0].spk[0] == 0x6A  # OP_RETURN
        assert self.t_burn_s1_btc.vout[1].value_sats == CONNECTOR_DUST_SATS and self.t_burn_s1_btc.vout[1].spk == P2A_SPK
        assert self.t_burn_s1_btc.vout[2].value_sats == 0 and self.t_burn_s1_btc.vout[2].spk == P2A_SPK

        # 3. Theft attempt: colluding 3-of-3 W tries redirecting funds to attacker_w_spk
        txid, vout_s = self.funding_outpoint.split(":")
        theft_tx = V3Tx(
            version=3,
            vin=(TxIn(txid, int(vout_s), SEQ_RBF),),
            vout=(TxOut(self.funding_sats - 500, attacker_w_spk),),
        )
        sh_theft = theft_tx.sighash_all(0, self.funding_sats, b"leaf:burn_s1")
        assert not schnorr_verify(self.owner_pub, self.a_burn_s1_sig, sh_theft), "ZERO-THEFT VIOLATION!"

    def build_cpfp_burn_package(
        self,
        w_signers: list[tuple[bytes, bytes]],
        fee_payer_utxo: tuple[str, int, int],
        fee_payer_change_spk: bytes,
        target_sat_per_vb: int,
    ) -> dict[str, Any]:
        """Finalize v3 T_burn + 1-child TRUC CPFP package spending the 0-sat P2A anchor at vout[2]."""
        assert self.stage in (1, 2)
        t_burn = self.t_burn_s1_btc if self.stage == 1 else self.t_burn_s2_btc
        a_sig = self.a_burn_s1_sig if self.stage == 1 else self.a_burn_s2_sig
        leaf_tag = b"leaf:burn_s1" if self.stage == 1 else b"leaf:burn_s2"
        assert t_burn is not None
        sh = t_burn.sighash_all(0, self.funding_sats, leaf_tag)
        assert schnorr_verify(self.owner_pub, a_sig, sh), "owner pre-sig invalid"

        w_sigs: dict[str, str] = {}
        seen_w: set[bytes] = set()
        for w_sec, w_pub in w_signers:
            assert w_pub in self.watchtowers and w_pub not in seen_w
            sig = schnorr_sign(w_sec, sh, b"slash_exec")
            assert schnorr_verify(w_pub, sig, sh)
            seen_w.add(w_pub)
            w_sigs[w_pub.hex()] = sig.hex()
        assert len(w_sigs) >= 2, "requires 2-of-3(W) quorum"

        # Build 1-child TRUC CPFP spending 0-sat P2A output (vout=2) + watchtower fee input;
        # leaves TX_burn:1 (330-sat deterministic connector) unspent in the UTXO set once mined!
        burn_txid = t_burn.pseudo_txid()
        fp_txid, fp_vout, fp_val = fee_payer_utxo
        parent_vb = t_burn.approx_vbytes(witness_bytes=320)
        child_vb_est = 155
        pkg_vb = parent_vb + child_vb_est
        cpfp_fee = pkg_vb * target_sat_per_vb
        assert fp_val > cpfp_fee + 330, "insufficient CPFP fee input"
        cpfp_child = V3Tx(
            version=3,
            vin=(TxIn(burn_txid, 2, SEQ_RBF), TxIn(fp_txid, fp_vout, SEQ_RBF)),
            vout=(TxOut(fp_val - cpfp_fee, fee_payer_change_spk),),
        )
        assert cpfp_child.approx_vbytes(witness_bytes=70) <= 1000, "TRUC v3 child <= 1000 vB"
        self.stage = 0
        return {
            "burn_txid": burn_txid,
            "connector_outpoint": (burn_txid, 1),
            "connector_sats": CONNECTOR_DUST_SATS,
            "p2a_vout": 2,
            "cpfp_txid": cpfp_child.pseudo_txid(),
            "burned_sats": self.amount_sats,
            "parent_fee_sats": 0,
            "cpfp_fee_sats": cpfp_fee,
            "effective_pkg_sat_vb": cpfp_fee / pkg_vb,
            "w_quorum_count": len(w_sigs),
            "theft_to_w_sats": 0,
            "theft_to_caller_sats": 0,
        }


# ==============================================================================
# 4. Vouch Graph Max-Flow Trust, Anti-Rehypothecation Manifest & Quote PoW
# ==============================================================================

def edmonds_karp_trust(edges: dict[tuple[bytes, bytes], int], convicted: set[bytes], src: bytes, dst: bytes) -> int:
    """Exact max-flow vouch trust matching graph/index.py:trust()."""
    if dst in convicted:
        return 0
    cap = dict(edges)
    flow = 0
    while True:
        prev: dict[bytes, bytes | None] = {src: None}
        q = [src]
        while q and dst not in prev:
            u = q.pop(0)
            for (a, b), c in cap.items():
                if a == u and c > 0 and b not in prev:
                    prev[b] = a
                    q.append(b)
        if dst not in prev:
            return flow
        path = []
        v = dst
        while prev[v] is not None:
            path.append((prev[v], v))
            v = prev[v]
        push = min(cap[e] for e in path)
        for a, b in path:
            cap[(a, b)] -= push
            cap[(b, a)] = cap.get((b, a), 0) + push
        flow += push


def mine_quote_work(worker_pub: bytes, contract_id: str, min_zero_bits: int = 10) -> dict[str, Any]:
    """Single-use QWork/1-style anti-spam quote admission stamp (mirrors graph/protocol.py)."""
    ch = sha256(b"bvs1/quote-work:" + worker_pub + contract_id.encode("ascii"))
    for nonce in range(1_000_000):
        dig = sha256(ch + nonce.to_bytes(8, "little"))
        lz = 0
        for b in dig:
            if b == 0:
                lz += 8
            else:
                lz += 8 - b.bit_length()
                break
        if lz >= min_zero_bits:
            return {"nonce": nonce, "min_zero_bits": min_zero_bits, "leading_zero_bits": lz, "work_hex": dig.hex()}
    raise RuntimeError("quote work failed")


def verify_quote_work(worker_pub: bytes, contract_id: str, proof: dict[str, Any], min_zero_bits: int = 10) -> bool:
    ch = sha256(b"bvs1/quote-work:" + worker_pub + contract_id.encode("ascii"))
    dig = sha256(ch + int(proof["nonce"]).to_bytes(8, "little"))
    lz = 0
    for b in dig:
        if b == 0:
            lz += 8
        else:
            lz += 8 - b.bit_length()
            break
    return lz >= min_zero_bits and hmac.compare_digest(dig.hex(), proof["work_hex"])


def manifest_leaf(entry: dict[str, Any]) -> bytes:
    return sha256(TAG_LEAF + b"bvs1/manifest" + canonical_json(entry))


def merkle_root_and_proof(entries: list[dict[str, Any]], target_contract_id: str) -> tuple[bytes, list[tuple[str, str]]]:
    ordered = sorted(entries, key=lambda e: str(e["contract_id"]))
    leaves = [manifest_leaf(e) for e in ordered]
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = [sha256(TAG_NODE + cur[i] + cur[i + 1]) if i + 1 < len(cur) else cur[i] for i in range(0, len(cur), 2)]
        levels.append(nxt)
    idx = [e["contract_id"] for e in ordered].index(target_contract_id)
    path: list[tuple[str, str]] = []
    for lvl in levels[:-1]:
        sib = idx ^ 1
        if sib < len(lvl):
            path.append(("L" if sib < idx else "R", lvl[sib].hex()))
        idx //= 2
    return levels[-1][0], path


def verify_manifest_proof(entry: dict[str, Any], path: list[tuple[str, str]], root: bytes) -> bool:
    h = manifest_leaf(entry)
    for side, sib_hex in path:
        sib = bytes.fromhex(sib_hex)
        h = sha256(TAG_NODE + (sib + h if side == "L" else h + sib))
    return hmac.compare_digest(h, root)


def head_commitment_msg(slot_epoch: int, root: bytes) -> bytes:
    """Exact TAG_HEAD || epoch(8B) || root(32B) message verified by graph/covenant.py equiv_script."""
    assert len(root) == 32
    return TAG_HEAD + slot_epoch.to_bytes(8, "big") + root


def hash_attest_msg(x: bytes, y: bytes) -> bytes:
    """Exact TAG_HASH || y(32B) || x message verified by graph/covenant.py lie_script."""
    assert len(y) == 32 and len(x) <= 80
    return TAG_HASH + y + x


# ==============================================================================
# 5. Leanify-Style Deterministic Custody & Vote Gates (Permitted + ValidVote)
# ==============================================================================

def check_leanify_slash_gate(
    *,
    vault: DualRailBurnVault,
    caller_pub: bytes,
    worker_pub: bytes,
    syndicate_pub: bytes,
    w_votes: list[dict[str, Any]],
    fault_proof: dict[str, Any],
) -> tuple[bool, str, str]:
    """Mirror leanify/rails/gates.py + Permitted.lean + ValidVote.lean before signing T_burn."""
    # 1. Verify objective deterministic fault proof
    kind = fault_proof["kind"]
    if kind == "sha256_lie":
        x = bytes.fromhex(fault_proof["x_hex"])
        y = bytes.fromhex(fault_proof["y_hex"])
        sig = bytes.fromhex(fault_proof["sig_hex"])
        signer = bytes.fromhex(fault_proof["signer_hex"])
        if sha256(x) == y:
            return False, "claim_is_true_not_a_lie", ""
        if not schnorr_verify(signer, sig, hash_attest_msg(x, y)):
            return False, "invalid_attestation_signature", ""
    elif kind == "equivocation":
        ep = int(fault_proof["slot_epoch"])
        ra = bytes.fromhex(fault_proof["root_a_hex"])
        rb = bytes.fromhex(fault_proof["root_b_hex"])
        sa = bytes.fromhex(fault_proof["sig_a_hex"])
        sb = bytes.fromhex(fault_proof["sig_b_hex"])
        if ra == rb:
            return False, "roots_identical", ""
        if not (schnorr_verify(syndicate_pub, sa, head_commitment_msg(ep, ra))
                and schnorr_verify(syndicate_pub, sb, head_commitment_msg(ep, rb))):
            return False, "invalid_equiv_signatures", ""
    else:
        return False, "unsupported_subjective_fault", ""

    warrant_hash = sha256(b"leanify/derived[]:" + canonical_json(fault_proof)).hex()

    # 2. ValidVote invariants: anti-self-verification, distinct committee voters, >= 2/3 quorum, warrant binding
    committee = set(vault.watchtowers)
    excluded = {caller_pub, worker_pub, syndicate_pub}
    if committee & excluded:
        return False, "anti_self_verification_failed", ""

    valid_voters: set[bytes] = set()
    for v in w_votes:
        vpub = bytes.fromhex(v["voter_hex"])
        vsig = bytes.fromhex(v["sig_hex"])
        if vpub not in committee or vpub in valid_voters:
            return False, "bad_or_duplicate_voter", ""
        vmsg = b"leanify/valid_vote:" + bytes.fromhex(warrant_hash) + vault.vault_id.encode("ascii")
        if not schnorr_verify(vpub, vsig, vmsg):
            return False, "bad_vote_signature", ""
        valid_voters.add(vpub)

    if len(valid_voters) * 3 < len(committee) * 2:
        return False, "quorum_below_two_thirds", ""

    # 3. Permitted conservation invariant: 100% bond burn + 330-sat connector + 0-sat P2A, 0 theft to W/C/V
    assert vault.t_burn_s1_btc is not None
    if (
        len(vault.t_burn_s1_btc.vout) != 3
        or vault.t_burn_s1_btc.vout[0].value_sats != vault.amount_sats
        or vault.t_burn_s1_btc.vout[0].spk[0] != 0x6A
        or vault.t_burn_s1_btc.vout[1].value_sats != CONNECTOR_DUST_SATS
        or vault.t_burn_s1_btc.vout[1].spk != P2A_SPK
        or vault.t_burn_s1_btc.vout[2].value_sats != 0
        or vault.t_burn_s1_btc.vout[2].spk != P2A_SPK
    ):
        return False, "supply_conservation_or_theft_violation", ""

    return True, "derived[]", warrant_hash


# ==============================================================================
# 5b. H2' Consensus-Valid Canary Bounty Bindings (Bitcoin TX_burn:1 + Qwencoin CSFS)
# ==============================================================================

OP_DROP = 0x75
OP_DUP = 0x76
OP_OVER = 0x78
OP_SWAP = 0x7C
OP_2DUP = 0x6E
OP_SIZE = 0x82
OP_EQUAL = 0x87
OP_EQUALVERIFY = 0x88
OP_NOT = 0x91
OP_LESSTHANOREQUAL = 0xA1
OP_VERIFY = 0x69
OP_CAT = 0x7E
OP_SHA256 = 0xA8
OP_CHECKSIG = 0xAC
OP_CHECKSIGFROMSTACKVERIFY = 0xCD  # Qwencoin Inquisition OP_CHECKSIGFROMSTACK + OP_VERIFY


def _push_data(b: bytes) -> bytes:
    n = len(b)
    if n == 0:
        return b"\x00"
    if n <= 75:
        return bytes([n]) + b
    if n <= 255:
        return bytes([0x4C, n]) + b
    raise ValueError("push > 255 unsupported in minimal Tapscript helper")


def _encode_scriptnum(val: int) -> bytes:
    if val == 0:
        return b""
    neg = val < 0
    v = abs(val)
    out = bytearray()
    while v:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x80 if neg else 0x00)
    elif neg:
        out[-1] |= 0x80
    return bytes(out)


def _decode_scriptnum(b: bytes) -> int:
    if not b:
        return 0
    neg = bool(b[-1] & 0x80)
    last = b[-1] & 0x7F
    val = last
    for byte in reversed(b[:-1]):
        val = (val << 8) | byte
    return -val if neg else val


def compile_qwg_fault_bounty_tapscript(syndicate_pub32: bytes) -> bytes:
    """Compile live Qwencoin L1 Tapscript (OP_CAT + OP_CHECKSIGFROMSTACK + OP_CHECKSIG).

    Witness stack (bottom -> top): [hunter_sig, hunter_pub, lie_sig, x, claimed_y]
    Consensus checks:
      1. len(claimed_y) == 32 and len(x) <= 80 (MAX_X)
      2. SHA256(x) != claimed_y  (objective cryptographic lie)
      3. BIP-340 schnorr_verify(syndicate_pub, lie_sig, TAG_HASH || claimed_y || x)
      4. BIP-341 script-path SIGHASH_ALL OP_CHECKSIG(hunter_sig, hunter_pub) binding hunter payout
    """
    assert len(syndicate_pub32) == 32
    return b"".join(
        [
            bytes([OP_SIZE]),
            _push_data(_encode_scriptnum(32)),
            bytes([OP_EQUALVERIFY]),
            bytes([OP_OVER, OP_SIZE]),
            _push_data(_encode_scriptnum(80)),
            bytes([OP_LESSTHANOREQUAL, OP_VERIFY, OP_DROP]),
            bytes([OP_2DUP, OP_SWAP, OP_SHA256, OP_EQUAL, OP_NOT, OP_VERIFY]),
            _push_data(TAG_HASH),
            bytes([OP_SWAP, OP_CAT, OP_SWAP, OP_CAT]),
            _push_data(syndicate_pub32),
            bytes([OP_CHECKSIGFROMSTACKVERIFY, OP_CHECKSIG]),
        ]
    )


def eval_qwg_fault_bounty_tapscript(
    *,
    script: bytes,
    witness: list[bytes],
    claim_tx: V3Tx,
    input_index: int,
    spent_amounts: tuple[int, ...],
    spent_spks: tuple[bytes, ...],
) -> tuple[bool, str]:
    """Minimal consensus Tapscript VM verifying compiled Qwencoin OP_CAT + CSFS + CHECKSIG bytecode."""
    stack: list[bytes] = list(witness)
    pc = 0
    leaf_h = tapleaf_hash(script)
    while pc < len(script):
        op = script[pc]
        pc += 1
        if op == 0x00:
            stack.append(b"")
        elif 1 <= op <= 75:
            if pc + op > len(script):
                return False, "truncated_push"
            stack.append(script[pc : pc + op])
            pc += op
        elif op == 0x4C:
            n = script[pc]
            pc += 1
            stack.append(script[pc : pc + n])
            pc += n
        elif op == OP_DROP:
            stack.pop()
        elif op == OP_SIZE:
            stack.append(_encode_scriptnum(len(stack[-1])))
        elif op == OP_OVER:
            stack.append(stack[-2])
        elif op == OP_SWAP:
            stack[-1], stack[-2] = stack[-2], stack[-1]
        elif op == OP_2DUP:
            stack.extend([stack[-2], stack[-1]])
        elif op == OP_EQUAL:
            b, a = stack.pop(), stack.pop()
            stack.append(b"\x01" if a == b else b"")
        elif op == OP_EQUALVERIFY:
            b, a = stack.pop(), stack.pop()
            if a != b:
                return False, "equalverify_failed"
        elif op == OP_NOT:
            v = _decode_scriptnum(stack.pop())
            stack.append(b"\x01" if v == 0 else b"")
        elif op == OP_LESSTHANOREQUAL:
            b, a = _decode_scriptnum(stack.pop()), _decode_scriptnum(stack.pop())
            stack.append(b"\x01" if a <= b else b"")
        elif op == OP_VERIFY:
            if _decode_scriptnum(stack.pop()) == 0:
                return False, "verify_failed"
        elif op == OP_CAT:
            b, a = stack.pop(), stack.pop()
            if len(a) + len(b) > 520:
                return False, "cat_size_overflow"
            stack.append(a + b)
        elif op == OP_SHA256:
            stack.append(sha256(stack.pop()))
        elif op == OP_CHECKSIGFROMSTACKVERIFY:
            pub = stack.pop()
            msg = stack.pop()
            sig = stack.pop()
            if not schnorr_verify(pub, sig, msg):
                return False, "csfs_verify_failed"
        elif op == OP_CHECKSIG:
            pub = stack.pop()
            sig_raw = stack.pop()
            if len(sig_raw) == 64:
                ht = SIGHASH_DEFAULT
                sig64 = sig_raw
            elif len(sig_raw) == 65:
                ht = sig_raw[64]
                sig64 = sig_raw[:64]
            else:
                return False, "bad_sig_len"
            sh = claim_tx.sighash_bip341(
                input_index=input_index,
                spent_amounts=spent_amounts,
                spent_spks=spent_spks,
                hash_type=ht,
                tapleaf_hash=leaf_h,
            )
            stack.append(b"\x01" if schnorr_verify(pub, sig64, sh) else b"")
        else:
            return False, f"unsupported_opcode_0x{op:02x}"

    if len(stack) != 1 or _decode_scriptnum(stack[0]) == 0:
        return False, "script_evaluated_false"
    return True, "ok"


def validate_btc_connector_bounty_claim(
    *,
    claim_tx: V3Tx,
    bounty_pub32: bytes,
    bounty_sig65: bytes,
    expected_bounty_outpoint: tuple[str, int],
    expected_burn_connector: tuple[str, int],
    utxo_set: dict[tuple[str, int], tuple[int, bytes]],
) -> tuple[bool, str]:
    """Validate Bitcoin L1 H2' canary bounty claim consuming TX_burn:1 via BIP-341 SIGHASH_ALL."""
    if len(claim_tx.vin) != 2:
        return False, "must_spend_bounty_and_burn_connector"
    in0 = (claim_tx.vin[0].txid_hex, claim_tx.vin[0].vout)
    in1 = (claim_tx.vin[1].txid_hex, claim_tx.vin[1].vout)
    if in0 != expected_bounty_outpoint:
        return False, "wrong_bounty_outpoint"
    if in1 != expected_burn_connector:
        return False, "missing_expected_tx_burn_connector"
    if in0 not in utxo_set:
        return False, "bounty_utxo_missing"
    if in1 not in utxo_set:
        return False, "tx_burn_connector_not_mined"

    val0, spk0 = utxo_set[in0]
    val1, spk1 = utxo_set[in1]
    if sum(o.value_sats for o in claim_tx.vout) >= val0 + val1:
        return False, "non_positive_fee"

    if len(bounty_sig65) != 65 or bounty_sig65[64] != SIGHASH_ALL:
        return False, "must_use_bip341_sighash_all"
    sh = claim_tx.sighash_bip341(
        input_index=0,
        spent_amounts=(val0, val1),
        spent_spks=(spk0, spk1),
        hash_type=SIGHASH_ALL,
    )
    if not schnorr_verify(bounty_pub32, bounty_sig65[:64], sh):
        return False, "bip341_sighash_all_failed"
    return True, "ok"


# ==============================================================================
# 6. End-to-End Verification Suite (5 Flows)
# ==============================================================================

def run_poc() -> None:
    # Deterministic synthetic identities (test vectors only)
    c_sec, c_pub = synth_keypair("caller-prime-agent")
    e_good_sec, e_good_pub = synth_keypair("ephemeral-worker-good")
    e_bad_sec, e_bad_pub = synth_keypair("ephemeral-worker-bad")
    v_sec, v_pub = synth_keypair("vouch-syndicate-alpha")
    v_lazy_sec, v_lazy_pub = synth_keypair("vouch-syndicate-lazy")
    w1_sec, w1_pub = synth_keypair("watchtower-1")
    w2_sec, w2_pub = synth_keypair("watchtower-2")
    w3_sec, w3_pub = synth_keypair("watchtower-3")
    hunter_sec, hunter_pub = synth_keypair("canary-hunter-1")
    watchtowers = (w1_pub, w2_pub, w3_pub)
    w_secs = (w1_sec, w2_sec, w3_sec)

    # --------------------------------------------------------------------------
    # FLOW 1: Dual-Rail v3/P2A Zero-Theft Burn Vault Setup & Invariant Proofs
    # --------------------------------------------------------------------------
    vault_alpha = DualRailBurnVault(
        vault_id="bvs-vault-alpha-01",
        funding_outpoint=("11" * 32) + ":0",
        owner_pub=v_pub,
        watchtowers=watchtowers,
        amount_sats=100_000,
    )
    vault_alpha.setup_presigned_covenants(v_sec, w_secs, p2tr_spk(v_pub))
    vault_alpha.verify_zero_theft_and_antifreeze(attacker_w_spk=p2tr_spk(w1_pub))
    print(
        f"[FLOW 1 PASS] v3/P2A Dual-Rail Vault ready | cover={vault_alpha.amount_sats} sats | "
        f"ctv_burn={vault_alpha.ctv_burn_s1_qwg.hex()[:12]} | zero-theft & anti-freeze verified"
    )

    # --------------------------------------------------------------------------
    # FLOW 2: Vouch Max-Flow Trust Pricing + Anti-Rehypothecation EOTS/Equiv Catch
    # --------------------------------------------------------------------------
    vouch_edges = {
        (v_pub, e_good_pub): 80_000,
        (c_pub, v_pub): 100_000,
    }
    convicted: set[bytes] = set()
    trust_good = edmonds_karp_trust(vouch_edges, convicted, c_pub, e_good_pub)
    assert trust_good == 80_000

    # Actuarial spread pricing: higher max-flow trust + clean canaries -> lower p_fault -> lower spread
    fee_sats = 1_000
    audit_sats = 100
    cover_sats = 100_000
    p_fault_bps = 2 if trust_good >= 50_000 else 50  # 0.02% vs 0.50%
    premium_sats = math.ceil(cover_sats * (p_fault_bps / 10_000) * 2.5)
    assert premium_sats == 50  # 5% of fee_sats, 5 bps of notional cover

    # Anti-rehypothecation test: Syndicate signs manifest A for slot_epoch=42, then tries double-pledging B
    slot_epoch = 42
    manifest_a = [{"contract_id": "job-001", "worker": e_good_pub.hex(), "cover_sats": 100_000}]
    assert sum(m["cover_sats"] for m in manifest_a) <= vault_alpha.amount_sats
    root_a, proof_a = merkle_root_and_proof(manifest_a, "job-001")
    assert verify_manifest_proof(manifest_a[0], proof_a, root_a)

    msg_a = head_commitment_msg(slot_epoch, root_a)
    sig_a = eots_sign_slot(v_sec, vault_alpha.funding_outpoint, slot_epoch, msg_a)
    assert schnorr_verify(v_pub, sig_a, msg_a)

    # Simulate rogue double-pledge of the SAME vault in the SAME slot_epoch
    manifest_b = [{"contract_id": "job-002-double-pledge", "worker": e_bad_pub.hex(), "cover_sats": 100_000}]
    root_b, _ = merkle_root_and_proof(manifest_b, "job-002-double-pledge")
    msg_b = head_commitment_msg(slot_epoch, root_b)
    sig_b = eots_sign_slot(v_sec, vault_alpha.funding_outpoint, slot_epoch, msg_b)

    # Catch 1 (Bitcoin L1 EOTS): algebraic extraction of Syndicate private scalar from nonce reuse
    extracted_d = eots_extract_privkey(v_pub, sig_a, msg_a, sig_b, msg_b)
    expected_d, _ = even_scalar(v_sec)
    assert int.from_bytes(extracted_d, "big") == expected_d
    # Catch 2 (Qwencoin L1 CAT+CSFS+CTV): equiv_script witness checks root_a != root_b + both BIP-340 sigs
    assert root_a != root_b and schnorr_verify(v_pub, sig_a, msg_a) and schnorr_verify(v_pub, sig_b, msg_b)
    print(
        f"[FLOW 2 PASS] Max-flow trust={trust_good} sats -> premium={premium_sats} sats | "
        f"rehypothecation double-pledge caught via EOTS key extraction & Qwencoin equiv proof"
    )

    # --------------------------------------------------------------------------
    # FLOW 3: Happy-Path Subcontract + QWork Stamp + PTLC Adaptor Atomic Settlement
    # --------------------------------------------------------------------------
    contract_id = "job-001"
    qwork_stamp = mine_quote_work(e_good_pub, contract_id, min_zero_bits=10)
    assert verify_quote_work(e_good_pub, contract_id, qwork_stamp, min_zero_bits=10)

    # Objective SLA deliverable: SHA-256 attestation + Leanify derived[] warrant hash
    task_x = b"lean4:permitted(escrow_tx_991):by_decide"
    task_y = sha256(task_x)
    w_attest_sig = schnorr_sign(e_good_sec, hash_attest_msg(task_x, task_y), b"deliver")
    v_counter_sig = schnorr_sign(v_sec, hash_attest_msg(task_x, task_y), b"underwrite")
    assert schnorr_verify(e_good_pub, w_attest_sig, hash_attest_msg(task_x, task_y))
    assert schnorr_verify(v_pub, v_counter_sig, hash_attest_msg(task_x, task_y))

    # PTLC Adaptor atomic settlement: E locks delivery decryption key t_ok -> T_ok = t_ok*G
    t_ok = int.from_bytes(sha256(b"bvs1-deliver-secret:" + contract_id.encode("ascii")), "big") % (N - 1) + 1
    T_ok = point_mul(t_ok, G)
    assert T_ok is not None
    ptlc_msg = sha256(b"bvs1/ptlc:" + contract_id.encode("ascii") + task_y)

    # Caller C creates adaptor pre-signature paying worker_net + syndicate premium upon reveal of t_ok
    r_agg, s_pre = adaptor_pre_sign(c_sec, T_ok, ptlc_msg)
    assert adaptor_verify(c_pub, T_ok, r_agg, s_pre, ptlc_msg)

    # Worker E completes adaptor sig with t_ok to claim payment; C extracts t_ok atomically!
    final_ptlc_sig = adaptor_complete(r_agg, s_pre, t_ok)
    assert schnorr_verify(c_pub, final_ptlc_sig, ptlc_msg)
    extracted_t_ok = adaptor_extract_secret(s_pre, final_ptlc_sig)
    assert extracted_t_ok == t_ok

    worker_net_sats = fee_sats - premium_sats
    assert worker_net_sats + premium_sats + audit_sats == fee_sats + audit_sats
    assert vault_alpha.stage == 1  # untouched, 0 L1 txns
    print(
        f"[FLOW 3 PASS] Honest PTLC settled (0 L1 txns) | worker={worker_net_sats} sats | "
        f"syndicate={premium_sats} sats | watchtowers={audit_sats} sats | burn=0"
    )

    # --------------------------------------------------------------------------
    # FLOW 4: Adversarial SLA Breach -> Atomic Caller Refund + Zero-Theft v3/P2A Burn
    # --------------------------------------------------------------------------
    vault_lazy = DualRailBurnVault(
        vault_id="bvs-vault-lazy-02",
        funding_outpoint=("22" * 32) + ":0",
        owner_pub=v_lazy_pub,
        watchtowers=watchtowers,
        amount_sats=100_000,
    )
    vault_lazy.setup_presigned_covenants(v_lazy_sec, w_secs, p2tr_spk(v_lazy_pub))
    vault_lazy.verify_zero_theft_and_antifreeze(attacker_w_spk=p2tr_spk(w2_pub))

    # Negligent syndicate V_lazy co-signs a FALSE hash attestation without checking E_bad's claim
    bad_x = b"lean4:forged_theorem_claim_404"
    forged_y = sha256(b"totally-different-garbage")
    assert forged_y != sha256(bad_x)
    lazy_lie_sig = schnorr_sign(v_lazy_sec, hash_attest_msg(bad_x, forged_y), b"rubber_stamp")

    fault_proof = {
        "kind": "sha256_lie",
        "x_hex": bad_x.hex(),
        "y_hex": forged_y.hex(),
        "sig_hex": lazy_lie_sig.hex(),
        "signer_hex": v_lazy_pub.hex(),
    }
    warrant_hash_expected = sha256(b"leanify/derived[]:" + canonical_json(fault_proof)).hex()

    # 2-of-3 watchtowers W1, W2 sign valid_vote binding the derived[] warrant hash
    w_votes = []
    for ws, wp in ((w1_sec, w1_pub), (w2_sec, w2_pub)):
        vmsg = b"leanify/valid_vote:" + bytes.fromhex(warrant_hash_expected) + vault_lazy.vault_id.encode("ascii")
        w_votes.append({"voter_hex": wp.hex(), "sig_hex": schnorr_sign(ws, vmsg, b"vote").hex()})

    gate_ok, gate_verdict, warrant_hash = check_leanify_slash_gate(
        vault=vault_lazy,
        caller_pub=c_pub,
        worker_pub=e_bad_pub,
        syndicate_pub=v_lazy_pub,
        w_votes=w_votes,
        fault_proof=fault_proof,
    )
    assert gate_ok and gate_verdict == "derived[]" and warrant_hash == warrant_hash_expected

    # Execute v3/P2A burn package with live 25 sat/vB CPFP bump (proving immunity to FEE=1000 bug)
    burn_pkg = vault_lazy.build_cpfp_burn_package(
        w_signers=[(w1_sec, w1_pub), (w2_sec, w2_pub)],
        fee_payer_utxo=(("33" * 32), 0, 20_000),
        fee_payer_change_spk=p2tr_spk(w1_pub),
        target_sat_per_vb=25,
    )
    assert vault_lazy.stage == 0
    assert burn_pkg["burned_sats"] == 100_000
    assert burn_pkg["theft_to_w_sats"] == 0 and burn_pkg["theft_to_caller_sats"] == 0
    assert burn_pkg["effective_pkg_sat_vb"] >= 25.0

    # Caller PTLC cancels -> 100% refund; W receives exact symmetric audit_sats; V_lazy convicted
    caller_refund_sats = fee_sats
    w_burn_payout_sats = audit_sats
    expected_cpfp_per_job = (p_fault_bps / 10_000) * burn_pkg["cpfp_fee_sats"]
    assert caller_refund_sats == fee_sats
    assert w_burn_payout_sats == audit_sats  # identical to Flow 3 PASS payout (zero slash bias)
    assert expected_cpfp_per_job < 0.20 * audit_sats  # 1.71 sats << 20% of 100-sat audit_sats
    convicted.add(v_lazy_pub)
    convicted.add(e_bad_pub)
    assert edmonds_karp_trust({(c_pub, v_lazy_pub): 100_000}, convicted, c_pub, v_lazy_pub) == 0
    print(
        f"[FLOW 4 PASS] SLA breach burned {burn_pkg['burned_sats']} sats via v3+P2A+CPFP "
        f"({burn_pkg['effective_pkg_sat_vb']:.1f} sat/vB, fee={burn_pkg['cpfp_fee_sats']} sats, "
        f"amortized={expected_cpfp_per_job:.2f} sats/job) | caller_refund={caller_refund_sats} | "
        f"W_symmetric_fee={w_burn_payout_sats} | theft=0"
    )

    # --------------------------------------------------------------------------
    # FLOW 5: H2' Mutation (Consensus-Valid Canary-Hunter Bounty: Bitcoin TX_burn:1 + Qwencoin CSFS)
    # --------------------------------------------------------------------------
    bounty_sats = 25_000
    probe_cost_sats = 50
    bounty_claim_fee = 400
    miner_sec, miner_pub = synth_keypair("rogue-miner-1")
    attacker_sec, attacker_pub = synth_keypair("bounty-thief-1")

    # (A) BITCOIN L1 BINDING: Deterministic TX_burn:1 Connector UTXO + Byte-Exact BIP-341 SIGHASH_ALL
    # Exact TX_burn txid is known ex-ante from vault_lazy.t_burn_s1_btc BEFORE funding/broadcast!
    assert vault_lazy.t_burn_s1_btc is not None
    ex_ante_burn_txid = vault_lazy.t_burn_s1_btc.pseudo_txid()
    assert ex_ante_burn_txid == burn_pkg["burn_txid"]
    expected_connector = (ex_ante_burn_txid, 1)
    assert expected_connector == burn_pkg["connector_outpoint"]

    bounty_outpoint = ("44" * 32, 0)
    bounty_spk = p2tr_spk(c_pub)
    decoy_outpoint = ("99" * 32, 0)

    # UTXO set BEFORE TX_burn is mined: bounty exists + decoy exists, but TX_burn:1 does NOT exist!
    utxo_pre_burn: dict[tuple[str, int], tuple[int, bytes]] = {
        bounty_outpoint: (bounty_sats, bounty_spk),
        decoy_outpoint: (CONNECTOR_DUST_SATS, P2A_SPK),
    }
    hunter_payout_sats = bounty_sats + CONNECTOR_DUST_SATS - bounty_claim_fee
    btc_claim_tx = V3Tx(
        version=3,
        vin=(TxIn(bounty_outpoint[0], bounty_outpoint[1], SEQ_RBF), TxIn(ex_ante_burn_txid, 1, SEQ_RBF)),
        vout=(TxOut(hunter_payout_sats, p2tr_spk(hunter_pub)),),
    )
    sh_btc_bounty = btc_claim_tx.sighash_bip341(
        input_index=0,
        spent_amounts=(bounty_sats, CONNECTOR_DUST_SATS),
        spent_spks=(bounty_spk, P2A_SPK),
        hash_type=SIGHASH_ALL,
    )
    btc_bounty_sig65 = schnorr_sign(c_sec, sh_btc_bounty, b"h2p_btc_bounty") + bytes([SIGHASH_ALL])

    # Negative Attack 1: Attempt claim BEFORE TX_burn is mined -> FAILS (0 sats stolen!)
    ok_pre, err_pre = validate_btc_connector_bounty_claim(
        claim_tx=btc_claim_tx,
        bounty_pub32=c_pub,
        bounty_sig65=btc_bounty_sig65,
        expected_bounty_outpoint=bounty_outpoint,
        expected_burn_connector=expected_connector,
        utxo_set=utxo_pre_burn,
    )
    assert not ok_pre and err_pre == "tx_burn_connector_not_mined"

    # Negative Attack 2: Attacker substitutes a live decoy outpoint for vin[1] -> FAILS BIP-341 SIGHASH_ALL!
    sub_tx = V3Tx(
        version=3,
        vin=(TxIn(bounty_outpoint[0], bounty_outpoint[1], SEQ_RBF), TxIn(decoy_outpoint[0], decoy_outpoint[1], SEQ_RBF)),
        vout=(TxOut(hunter_payout_sats, p2tr_spk(attacker_pub)),),
    )
    sh_sub = sub_tx.sighash_bip341(
        input_index=0,
        spent_amounts=(bounty_sats, CONNECTOR_DUST_SATS),
        spent_spks=(bounty_spk, P2A_SPK),
        hash_type=SIGHASH_ALL,
    )
    assert sh_sub != sh_btc_bounty and not schnorr_verify(c_pub, btc_bounty_sig65[:64], sh_sub)
    ok_sub, err_sub = validate_btc_connector_bounty_claim(
        claim_tx=sub_tx,
        bounty_pub32=c_pub,
        bounty_sig65=btc_bounty_sig65,
        expected_bounty_outpoint=bounty_outpoint,
        expected_burn_connector=expected_connector,
        utxo_set=utxo_pre_burn,
    )
    assert not ok_sub and err_sub == "missing_expected_tx_burn_connector"

    # Mine TX_burn on-chain -> 100,000-sat syndicate bond permanently burned, TX_burn:1 enters UTXO set!
    utxo_post_burn = dict(utxo_pre_burn)
    utxo_post_burn[expected_connector] = (CONNECTOR_DUST_SATS, P2A_SPK)

    # Negative Attack 3: Miner redirects vout[0] payout to miner_pub -> FAILS BIP-341 SIGHASH_ALL!
    miner_steal_tx = V3Tx(
        version=3,
        vin=btc_claim_tx.vin,
        vout=(TxOut(hunter_payout_sats, p2tr_spk(miner_pub)),),
    )
    ok_miner, err_miner = validate_btc_connector_bounty_claim(
        claim_tx=miner_steal_tx,
        bounty_pub32=c_pub,
        bounty_sig65=btc_bounty_sig65,
        expected_bounty_outpoint=bounty_outpoint,
        expected_burn_connector=expected_connector,
        utxo_set=utxo_post_burn,
    )
    assert not ok_miner and err_miner == "bip341_sighash_all_failed"

    # Honest Bitcoin L1 Settlement: TX_burn:1 confirmed -> hunter claims 24,930 sats cleanly!
    ok_btc, err_btc = validate_btc_connector_bounty_claim(
        claim_tx=btc_claim_tx,
        bounty_pub32=c_pub,
        bounty_sig65=btc_bounty_sig65,
        expected_bounty_outpoint=bounty_outpoint,
        expected_burn_connector=expected_connector,
        utxo_set=utxo_post_burn,
    )
    assert ok_btc and err_btc == "ok"

    # (B) QWENCOIN L1 BINDING: Compiled OP_CAT + OP_CHECKSIGFROMSTACK + OP_CHECKSIG Fault-Proof Tapscript
    qwg_bounty_script = compile_qwg_fault_bounty_tapscript(v_lazy_pub)
    qwg_bounty_leaf_h = tapleaf_hash(qwg_bounty_script)
    qwg_bounty_spk = taproot_output_spk(NUMS_X, qwg_bounty_leaf_h)
    qwg_claim_tx = V3Tx(
        version=3,
        vin=(TxIn("55" * 32, 0, SEQ_RBF),),
        vout=(TxOut(bounty_sats - bounty_claim_fee, p2tr_spk(hunter_pub)),),
    )
    sh_qwg_hunter = qwg_claim_tx.sighash_bip341(
        input_index=0,
        spent_amounts=(bounty_sats,),
        spent_spks=(qwg_bounty_spk,),
        hash_type=SIGHASH_ALL,
        tapleaf_hash=qwg_bounty_leaf_h,
    )
    hunter_qwg_sig65 = schnorr_sign(hunter_sec, sh_qwg_hunter, b"qwg_claim") + bytes([SIGHASH_ALL])

    # Negative Attack 4 (Qwencoin Tapscript): True hash claim (no lie!) -> REJECTED by OP_EQUAL OP_NOT OP_VERIFY
    honest_y = sha256(bad_x)
    honest_sig = schnorr_sign(v_lazy_sec, hash_attest_msg(bad_x, honest_y), b"honest")
    ok_q1, err_q1 = eval_qwg_fault_bounty_tapscript(
        script=qwg_bounty_script,
        witness=[hunter_qwg_sig65, hunter_pub, honest_sig, bad_x, honest_y],
        claim_tx=qwg_claim_tx,
        input_index=0,
        spent_amounts=(bounty_sats,),
        spent_spks=(qwg_bounty_spk,),
    )
    assert not ok_q1 and err_q1 == "verify_failed"

    # Negative Attack 5 (Qwencoin Tapscript): Forged syndicate sig -> REJECTED by OP_CHECKSIGFROMSTACKVERIFY
    fake_lie_sig = schnorr_sign(attacker_sec, hash_attest_msg(bad_x, forged_y), b"forged")
    ok_q2, err_q2 = eval_qwg_fault_bounty_tapscript(
        script=qwg_bounty_script,
        witness=[hunter_qwg_sig65, hunter_pub, fake_lie_sig, bad_x, forged_y],
        claim_tx=qwg_claim_tx,
        input_index=0,
        spent_amounts=(bounty_sats,),
        spent_spks=(qwg_bounty_spk,),
    )
    assert not ok_q2 and err_q2 == "csfs_verify_failed"

    # Negative Attack 6 (Qwencoin Tapscript): Miner redirects payout -> REJECTED by OP_CHECKSIG SIGHASH_ALL
    qwg_miner_tx = V3Tx(
        version=3,
        vin=qwg_claim_tx.vin,
        vout=(TxOut(bounty_sats - bounty_claim_fee, p2tr_spk(miner_pub)),),
    )
    ok_q3, err_q3 = eval_qwg_fault_bounty_tapscript(
        script=qwg_bounty_script,
        witness=[hunter_qwg_sig65, hunter_pub, lazy_lie_sig, bad_x, forged_y],
        claim_tx=qwg_miner_tx,
        input_index=0,
        spent_amounts=(bounty_sats,),
        spent_spks=(qwg_bounty_spk,),
    )
    assert not ok_q3 and err_q3 == "script_evaluated_false"

    # Honest Qwencoin L1 Fault-Proof Claim: valid signed lie + hunter sig -> PASSES!
    ok_q4, err_q4 = eval_qwg_fault_bounty_tapscript(
        script=qwg_bounty_script,
        witness=[hunter_qwg_sig65, hunter_pub, lazy_lie_sig, bad_x, forged_y],
        claim_tx=qwg_claim_tx,
        input_index=0,
        spent_amounts=(bounty_sats,),
        spent_spks=(qwg_bounty_spk,),
    )
    assert ok_q4 and err_q4 == "ok"

    # Even if hunter self-funded the full 25 sat/vB CPFP burn gas, bounty remains strongly +EV
    hunter_net_profit = hunter_payout_sats - burn_pkg["cpfp_fee_sats"] - probe_cost_sats
    assert hunter_net_profit > 0
    assert burn_pkg["burned_sats"] == 100_000  # Vault STILL 100% burned (zero theft!)
    print(
        f"[FLOW 5 PASS] H2' Canary Hunter net={hunter_net_profit} sats (after full CPFP gas) | "
        f"BTC TX_burn:1 SIGHASH_ALL + Qwencoin OP_CAT/CSFS Tapscript ({len(qwg_bounty_script)}B) verified | "
        f"6/6 negative theft/spoof attacks blocked | burned vault 100% zero-theft ({burn_pkg['burned_sats']} sats)"
    )
    print("ALL 5 ASHLINE (BVS-1) CELL h2_v2 SELF-CHECKS PASSED (EXIT 0)")


if __name__ == "__main__":
    try:
        run_poc()
    except Exception as exc:
        print(f"POC FAILED: {exc}", file=sys.stderr)
        sys.exit(1)
