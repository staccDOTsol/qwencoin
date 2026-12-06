#!/usr/bin/env python3
"""Cell h1_v2 PoC: Warrant-PCR Subcontract Rail (WPSR) + V2' Zero-Capital Swarm Surety.

Pure Python 3 stdlib-only proof-of-concept (zero external dependencies) demonstrating:
  1. Real BIP-340 secp256k1 Schnorr signatures, Schnorr Adaptor Signatures (PTLCs),
     and EOTS nonce-reuse private-key extraction (canonical Bitcoin L1 zero-soft-fork slashing).
  2. Real RFC 8439 ChaCha20-Poly1305 AEAD artifact delivery atomically unlocked by PTLC secret t_k.
  3. Weight-bound 64-byte PCR-extend chain (len(PCR_{k-1} || step_digest_k) == 64 <= MAX_X=80)
     bound to Leanify/1 genesis E_0, strict derived[S] claim channel, and job-bound PoW stamp.
  4. Simulated Qwencoin v3/P2A (TRUC + 0-sat ephemeral anchor) covenant Tapscript execution:
     lie_script (OP_SHA256 + OP_CAT + CSFS + CTV) and equiv_script, plus Zero-Theft A+2-of-3(W) burn vault.
  5. Exact-integer closed-system ledger conservation (supply_drift == 0) including V2' Surety spread.

Synthetic in-memory test keys only. Never touches real private keys or broadcasts live transactions.
"""
from __future__ import annotations

import hashlib
import json
import struct
from dataclasses import dataclass
from typing import Any

# =============================================================================
# 1. Pure-Python secp256k1, BIP-340 Schnorr, Adaptor PTLCs & EOTS Extraction
# =============================================================================
P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
G = (GX, GY)


def sha256(data: bytes) -> bytes:
    """Stand-in for hashformer.executor.sha256 (bit-exact with model-qwencoin-circuits)."""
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
        raise ValueError("not on secp256k1")
    return (x, y if y % 2 == 0 else P - y)


def synth_keypair(label: str) -> tuple[bytes, bytes]:
    """Deterministic synthetic test keypair (in-memory PoC only)."""
    sec = sha256(b"wpsr/poc/test-key/" + label.encode("utf-8"))
    d = int.from_bytes(sec, "big") % N
    assert 1 <= d < N
    pt = point_mul(d, G)
    assert pt is not None
    return d.to_bytes(32, "big"), pt[0].to_bytes(32, "big")


def even_scalar(sec: bytes) -> tuple[int, bytes]:
    d0 = int.from_bytes(sec, "big")
    pt = point_mul(d0, G)
    assert pt is not None
    d = d0 if pt[1] % 2 == 0 else N - d0
    return d, pt[0].to_bytes(32, "big")


def bip340_sign(sec: bytes, msg: bytes, nonce_seed: bytes | None = None) -> bytes:
    """BIP-340 Schnorr over arbitrary-length msg (matches graph/covenant.py CSFS)."""
    d, px = even_scalar(sec)
    aux = sha256(b"wpsr/aux/" + msg) if nonce_seed is None else nonce_seed
    k0 = int.from_bytes(tagged_hash("BIP0340/nonce", aux + px + msg), "big") % N
    assert k0 != 0
    r_pt = point_mul(k0, G)
    assert r_pt is not None
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def bip340_verify(pub32: bytes, sig64: bytes, msg: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64:
            return False
        pt = lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg), "big") % N
        r_pt = point_add(point_mul(s, G), point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except ValueError:
        return False


def eots_sign(sec: bytes, k_fixed: int, msg: bytes) -> bytes:
    """BIP-340 signature using a committed one-time scalar k_fixed (even-y normalized)."""
    d, px = even_scalar(sec)
    r_pt = point_mul(k_fixed, G)
    assert r_pt is not None
    k = k_fixed if r_pt[1] % 2 == 0 else N - k_fixed
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(tagged_hash("BIP0340/challenge", rx + px + msg), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def eots_extract_secret(pub32: bytes, sig1: bytes, msg1: bytes, sig2: bytes, msg2: bytes) -> bytes:
    """Canonical Bitcoin L1 zero-soft-fork equivocation slash: extract d from two EOTS sigs."""
    assert msg1 != msg2 and sig1[:32] == sig2[:32]
    assert bip340_verify(pub32, sig1, msg1) and bip340_verify(pub32, sig2, msg2)
    rx = sig1[:32]
    s1, s2 = int.from_bytes(sig1[32:], "big"), int.from_bytes(sig2[32:], "big")
    e1 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg1), "big") % N
    e2 = int.from_bytes(tagged_hash("BIP0340/challenge", rx + pub32 + msg2), "big") % N
    d = ((s1 - s2) * pow((e1 - e2) % N, N - 2, N)) % N
    pt = point_mul(d, G)
    assert pt is not None and pt[0].to_bytes(32, "big") == pub32
    return d.to_bytes(32, "big")


@dataclass(frozen=True)
class AdaptorPreSig:
    r_pay: tuple[int, int]
    r_eff: tuple[int, int]
    s_tilde: int


def adaptor_presign(sec_payer: bytes, msg: bytes, t_point: tuple[int, int], salt: bytes) -> AdaptorPreSig:
    """Buyer creates a BIP-340 Schnorr adaptor pre-signature locked to worker's T = t*G."""
    d_a, px_a = even_scalar(sec_payer)
    ctr = 0
    while True:
        k_pay = int.from_bytes(sha256(b"wpsr/ptlc/k/" + salt + ctr.to_bytes(4, "big")), "big") % N
        ctr += 1
        if k_pay == 0:
            continue
        r_pay = point_mul(k_pay, G)
        r_eff = point_add(r_pay, t_point)
        if r_pay is not None and r_eff is not None and r_eff[1] % 2 == 0:
            break
    e = int.from_bytes(tagged_hash("BIP0340/challenge", r_eff[0].to_bytes(32, "big") + px_a + msg), "big") % N
    s_tilde = (k_pay + e * d_a) % N
    return AdaptorPreSig(r_pay=r_pay, r_eff=r_eff, s_tilde=s_tilde)


def adaptor_verify(pub_payer: bytes, msg: bytes, t_point: tuple[int, int], pre: AdaptorPreSig) -> bool:
    if pre.r_eff[1] % 2 != 0:
        return False
    if point_add(pre.r_pay, t_point) != pre.r_eff:
        return False
    p_a = lift_x(pub_payer)
    e = int.from_bytes(tagged_hash("BIP0340/challenge", pre.r_eff[0].to_bytes(32, "big") + pub_payer + msg), "big") % N
    lhs = point_mul(pre.s_tilde, G)
    rhs = point_add(pre.r_pay, point_mul(e, p_a))
    return lhs == rhs


def adaptor_complete(pre: AdaptorPreSig, t_scalar: int) -> bytes:
    """Worker reveals t_scalar by completing the valid standard BIP-340 payment signature."""
    s_final = (pre.s_tilde + t_scalar) % N
    return pre.r_eff[0].to_bytes(32, "big") + s_final.to_bytes(32, "big")


def adaptor_extract(sig_pay: bytes, pre: AdaptorPreSig) -> int:
    """Buyer atomically extracts t_scalar from the settled BIP-340 payment signature."""
    s_final = int.from_bytes(sig_pay[32:], "big")
    return (s_final - pre.s_tilde) % N


# =============================================================================
# 2. Pure-Python RFC 8439 ChaCha20-Poly1305 AEAD (matches graph/e2ee.py)
# =============================================================================
def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _qround(s: list[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF; s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF; s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    st = list(struct.unpack("<4I8II3I", b"expand 32-byte k" + key + struct.pack("<I", counter) + nonce))
    w = st[:]
    for _ in range(10):
        _qround(w, 0, 4, 8, 12); _qround(w, 1, 5, 9, 13)
        _qround(w, 2, 6, 10, 14); _qround(w, 3, 7, 11, 15)
        _qround(w, 0, 5, 10, 15); _qround(w, 1, 6, 11, 12)
        _qround(w, 2, 7, 8, 13); _qround(w, 3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + st[i]) & 0xFFFFFFFF) for i in range(16)))


def _chacha_xor(key: bytes, counter: int, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    for i in range(0, len(data), 64):
        ks = _chacha_block(key, counter + (i // 64), nonce)
        for j, b in enumerate(data[i:i + 64]):
            out[i + j] = b ^ ks[j]
    return bytes(out)


def _poly1305(key: bytes, msg: bytes) -> bytes:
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


def aead_seal(key: bytes, nonce: bytes, pt: bytes, aad: bytes) -> tuple[bytes, bytes]:
    otk = _chacha_block(key, 0, nonce)[:32]
    ct = _chacha_xor(key, 1, nonce, pt)
    mac_in = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    return ct, _poly1305(otk, mac_in)


def aead_open(key: bytes, nonce: bytes, ct: bytes, tag: bytes, aad: bytes) -> bytes:
    otk = _chacha_block(key, 0, nonce)[:32]
    mac_in = aad + _pad16(aad) + ct + _pad16(ct) + struct.pack("<QQ", len(aad), len(ct))
    if _poly1305(otk, mac_in) != tag:
        raise ValueError("AEAD authentication failed")
    return _chacha_xor(key, 1, nonce, ct)


# =============================================================================
# 3. Leanify/1 Claim Channel, Weight-Bound PCR Chain & v3/P2A Covenant VM
# =============================================================================
TAG_HEAD = b"qwg/head"
TAG_HASH = b"qwg/hash"
MAX_X = 80  # Tapscript witness cap (graph/covenant.py)
P2A_ANCHOR_SPK = bytes.fromhex("51024e73")  # OP_1 OP_PUSHBYTES_2 0x4e73 (BIP-431 / TRUC P2A)

LEAN_GITHASH = "611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9"
PINS_SHA256 = bytes.fromhex("4ad67ee9b5ec41bd45aded3c6476bf3cc714803d1080fa89bbb99a864c3b7a6f")
FW_ELF_SHA256 = bytes.fromhex("9cf9a1a875c4c0f7fb521396b29f540ceb678c72696c94b8a140d71528df464d")
CIRCUITS_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"


def compute_leanify_e0() -> bytes:
    return sha256(b"LEANIFY1_E0\x00" + LEAN_GITHASH.encode("ascii") + b"\x00" + PINS_SHA256 + FW_ELF_SHA256)


@dataclass(frozen=True)
class LeanifyVerdict:
    kind: str  # "derived" | "admitted" | "reject"
    name: str
    axioms: tuple[str, ...]
    canonical_type: str
    pin: str

    def warrant_hash(self) -> str:
        obj = {
            "axioms": list(self.axioms),
            "canonical_type": self.canonical_type,
            "kind": self.kind,
            "name": self.name,
            "pin": self.pin,
        }
        return sha256(canonical_json(obj)).hex()


def verify_claim_channel(verdict: LeanifyVerdict, required_axioms: tuple[str, ...]) -> tuple[bool, str]:
    if verdict.kind != "derived":
        return False, f"non_derived_verdict:{verdict.kind}"
    if set(verdict.axioms) != set(required_axioms):
        return False, f"axiom_laundering_mismatch:got={verdict.axioms},want={required_axioms}"
    if len(verdict.pin) != 64:
        return False, "bad_pin"
    return True, "ok"


def mine_qwork_stamp(pcr_k: bytes, job_id: str, step: int, min_zero_bits: int = 10) -> dict[str, Any]:
    """Deterministic job-bound PoW stamp (models qwork.v1 weight circuit anti-spam binding)."""
    prefix = b"wpsr/qwork/1:" + job_id.encode("utf-8") + step.to_bytes(4, "big") + pcr_k
    for nonce in range(1_000_000):
        dig = sha256(prefix + nonce.to_bytes(8, "little"))
        bits = 0
        for b in dig:
            if b == 0:
                bits += 8
            else:
                bits += 8 - b.bit_length()
                break
        if bits >= min_zero_bits:
            return {"nonce": nonce, "bits": bits, "digest": dig.hex()}
    raise RuntimeError("qwork stamp search exhausted")


def verify_qwork_stamp(pcr_k: bytes, job_id: str, step: int, stamp: dict[str, Any], min_zero_bits: int = 10) -> bool:
    prefix = b"wpsr/qwork/1:" + job_id.encode("utf-8") + step.to_bytes(4, "big") + pcr_k
    dig = sha256(prefix + int(stamp["nonce"]).to_bytes(8, "little"))
    bits = 0
    for b in dig:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits >= min_zero_bits and dig.hex() == stamp["digest"]


def pack_job_step_epoch(job_id: str, step: int) -> bytes:
    """8-byte big-endian epoch slot combining job_id prefix and step index for covenant equiv_script."""
    job_tag = int.from_bytes(sha256(job_id.encode("utf-8"))[:6], "big")
    return ((job_tag << 16) | (step & 0xFFFF)).to_bytes(8, "big")


@dataclass
class V3P2ABondCovenant:
    """Models Qwencoin v3/P2A Bond/Vouch covenant (pid != own enables V2' Zero-Capital Surety)."""
    pid: bytes          # worker pubkey whose faults burn the coins
    own: bytes          # bond owner / V2' underwriter pubkey
    amount_sats: int
    delay_blocks: int = 144
    tx_version: int = 3  # TRUC (BIP-431)
    has_p2a_anchor: bool = True
    burned: bool = False
    burn_reason: str = ""
    burn_outputs: list[dict[str, Any]] | None = None

    def slash_lie_script(self, sig: bytes, x: bytes, y: bytes) -> bool:
        """Exact consensus check of graph/covenant.py lie_script (OP_SHA256 + CAT + CSFS + CTV)."""
        if self.burned or len(y) != 32 or len(x) > MAX_X:
            return False
        if sha256(x) == y:
            return False  # Not a lie: SHA256(x) actually equals y
        msg = TAG_HASH + y + x
        if not bip340_verify(self.pid, sig, msg):
            return False
        self.burned = True
        self.burn_reason = "consensus_lie_script_pcr_mismatch"
        self.burn_outputs = [
            {"script": "OP_RETURN qwg:slashed", "sats": self.amount_sats},
            {"script": f"P2A({P2A_ANCHOR_SPK.hex()})", "sats": 0},
        ]
        return True

    def slash_equiv_script(self, epoch8: bytes, root_a: bytes, sig_a: bytes, root_b: bytes, sig_b: bytes) -> bool:
        """Exact consensus check of graph/covenant.py equiv_script (dual-root CSFS + CAT + CTV)."""
        if self.burned or len(epoch8) != 8 or len(root_a) != 32 or len(root_b) != 32 or root_a == root_b:
            return False
        if not bip340_verify(self.pid, sig_a, TAG_HEAD + epoch8 + root_a):
            return False
        if not bip340_verify(self.pid, sig_b, TAG_HEAD + epoch8 + root_b):
            return False
        self.burned = True
        self.burn_reason = "consensus_equiv_script_dual_pcr"
        self.burn_outputs = [
            {"script": "OP_RETURN qwg:slashed", "sats": self.amount_sats},
            {"script": f"P2A({P2A_ANCHOR_SPK.hex()})", "sats": 0},
        ]
        return True

    def slash_burn_vault_2of3(self, proof_valid: bool, watchtower_votes: list[tuple[bytes, bytes]],
                              committee: list[bytes], slash_msg: bytes) -> bool:
        """Zero-Theft A + 2-of-3(W) v3/P2A Burn Vault (ValidVote anti-self-verify + >=2/3 quorum)."""
        if self.burned or not proof_valid or self.pid in committee:
            return False
        valid_signers: set[bytes] = set()
        for pub, sig in watchtower_votes:
            if pub in committee and pub != self.pid and bip340_verify(pub, sig, slash_msg):
                valid_signers.add(pub)
        # Exact integer >= 2/3 quorum from BFTQuorumSafety.lean (3 * agree >= 2 * total)
        if 3 * len(valid_signers) < 2 * len(committee):
            return False
        self.burned = True
        self.burn_reason = "zero_theft_2of3_burn_vault_ciphertext_fraud"
        self.burn_outputs = [
            {"script": "OP_RETURN wpsr:ciphertext_fraud", "sats": self.amount_sats},
            {"script": f"P2A({P2A_ANCHOR_SPK.hex()})", "sats": 0},
        ]
        return True


@dataclass
class ClosedEscrowLedger:
    """Exact-integer closed-system accounting (mirrors P4IEscrowConservation.lean supply_drift == 0)."""
    buyer_sats: int
    worker_sats: int
    underwriter_sats: int
    bond_locked_sats: int
    burned_sats: int = 0

    def total_supply(self) -> int:
        return self.buyer_sats + self.worker_sats + self.underwriter_sats + self.bond_locked_sats + self.burned_sats

    def settle_milestone(self, step_sats: int, surety_bps: int = 500) -> tuple[int, int]:
        assert 0 <= surety_bps <= 2000 and self.buyer_sats >= step_sats
        surety_cut = (step_sats * surety_bps) // 10_000
        worker_cut = step_sats - surety_cut
        self.buyer_sats -= step_sats
        self.worker_sats += worker_cut
        self.underwriter_sats += surety_cut
        return worker_cut, surety_cut

    def burn_bond(self, bond_sats: int) -> None:
        assert self.bond_locked_sats >= bond_sats
        self.bond_locked_sats -= bond_sats
        self.burned_sats += bond_sats


# =============================================================================
# 4. End-to-End Verification Scenarios (5 Assertions, Exit Code 0)
# =============================================================================
def run_poc() -> None:
    sec_buyer, pub_buyer = synth_keypair("prime-agent-goose")
    sec_worker, pub_worker = synth_keypair("ephemeral-subagent-z13")
    sec_underwriter, pub_underwriter = synth_keypair("v2prime-surety-underwriter")
    watchtowers = [synth_keypair(f"watchtower-{i}") for i in range(3)]
    committee = [pub for _, pub in watchtowers]

    job_id = "wpsr-job-2026-audit-001"
    required_axioms = ("policy/no-network-exfil@v1", "policy/deterministic-patch@v1")
    e0 = compute_leanify_e0()
    model_weights_sha = sha256(b"staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF:IQ4_NL")
    template_sha = sha256(b"chat_template.jinja:minja-safe-v2")
    anchor_block_hash = sha256(b"qwc-block-height-18420")

    pcr_0 = sha256(
        b"cwsr/v1/init" + job_id.encode() + model_weights_sha + template_sha
        + e0 + sha256(canonical_json(required_axioms)) + anchor_block_hash
    )

    # Committed per-step EOTS nonces [k_1, k_2]
    eots_nonces = {
        1: int.from_bytes(sha256(b"eots/nonce/step1"), "big") % N,
        2: int.from_bytes(sha256(b"eots/nonce/step2"), "big") % N,
    }
    committed_rx = {
        step: point_mul(k, G)[0].to_bytes(32, "big")  # type: ignore[index]
        for step, k in eots_nonces.items()
    }

    # V2' Zero-Capital Swarm Surety: worker starts with 0 sats; underwriter locks 100,000-sat vouch bond
    bond_sats = 100_000
    ledger = ClosedEscrowLedger(buyer_sats=1_000, worker_sats=0, underwriter_sats=0, bond_locked_sats=bond_sats)
    initial_supply = ledger.total_supply()
    vouch_bond = V3P2ABondCovenant(pid=pub_worker, own=pub_underwriter, amount_sats=bond_sats)

    # -------------------------------------------------------------------------
    # TEST 1: Happy Path (2-Step Subcontract + PTLC Adaptor + AEAD + V2' Spread)
    # -------------------------------------------------------------------------
    pcr_prev = pcr_0
    step_specs = [
        (1, "apply_patch", b"diff --git a/covenant.py b/covenant.py\n+tx.version = 3\n", 200),
        (2, "run_pytest", b"pytest: 42 passed, 0 failed, exit_code=0\n", 200),
    ]
    for step, tool_name, artifact_pt, step_sats in step_specs:
        verdict = LeanifyVerdict(
            kind="derived",
            name=f"step_{step}_permitted",
            axioms=required_axioms,
            canonical_type=f"Permitted(job={job_id},step={step},tool={tool_name})",
            pin=sha256(f"pin/{tool_name}/{step}".encode()).hex(),
        )
        warrant_hash = verdict.warrant_hash()
        artifact_sha = sha256(artifact_pt).hex()

        # Worker chooses delivery secret t_k, encrypts artifact under K_k = SHA256("cwsr/art" || t_k)
        t_k = int.from_bytes(sha256(f"worker/tk/{job_id}/{step}".encode()), "big") % N
        t_point = point_mul(t_k, G)
        assert t_point is not None
        art_key = sha256(b"cwsr/art" + t_k.to_bytes(32, "big"))
        art_nonce = sha256(f"nonce/{job_id}/{step}".encode())[:12]
        aad = f"wpsr/v1/{job_id}/{step}".encode()
        ct_art, tag_art = aead_seal(art_key, art_nonce, artifact_pt, aad)

        step_meta = {
            "job_id": job_id,
            "step": step,
            "tool": tool_name,
            "artifact_sha256": artifact_sha,
            "ct_sha256": sha256(ct_art + tag_art).hex(),
            "axioms": list(required_axioms),
            "warrant_hash": warrant_hash,
            "circuits_sha256": CIRCUITS_SHA256,
        }
        step_digest = sha256(canonical_json(step_meta))
        pcr_preimage = pcr_prev + step_digest
        assert len(pcr_preimage) == 64 <= MAX_X  # Fits directly inside Tapscript MAX_X=80!
        pcr_k = sha256(pcr_preimage)

        # Worker signs lie-slashable PCR link + EOTS-bound checkpoint head + mines QWork/1 stamp
        sig_pcr = bip340_sign(sec_worker, TAG_HASH + pcr_k + pcr_preimage)
        epoch8 = pack_job_step_epoch(job_id, step)
        sig_head = eots_sign(sec_worker, eots_nonces[step], TAG_HEAD + epoch8 + pcr_k)
        qwork = mine_qwork_stamp(pcr_k, job_id, step, min_zero_bits=10)

        # Custody gate binds warrant_hash inside signed receipt bytes
        custody_msg = b"wpsr/receipt|" + bytes.fromhex(warrant_hash) + pcr_k
        sig_custody = bip340_sign(sec_worker, custody_msg)

        # Prime Agent verifies EVERYTHING before issuing PTLC adaptor pre-signature
        ok_cc, reason_cc = verify_claim_channel(verdict, required_axioms)
        assert ok_cc, reason_cc
        assert sha256(pcr_preimage) == pcr_k
        assert bip340_verify(pub_worker, sig_pcr, TAG_HASH + pcr_k + pcr_preimage)
        assert bip340_verify(pub_worker, sig_head, TAG_HEAD + epoch8 + pcr_k)
        assert sig_head[:32] == committed_rx[step]
        assert bytes.fromhex(warrant_hash) in custody_msg and bip340_verify(pub_worker, sig_custody, custody_msg)
        assert verify_qwork_stamp(pcr_k, job_id, step, qwork, min_zero_bits=10)

        # Prime Agent issues BIP-340 PTLC adaptor pre-signature locked to T_k
        pay_sighash = sha256(b"wpsr/ptlc/pay|" + job_id.encode() + step.to_bytes(4, "big") + step_sats.to_bytes(8, "big"))
        pre = adaptor_presign(sec_buyer, pay_sighash, t_point, salt=f"step-{step}".encode())
        assert adaptor_verify(pub_buyer, pay_sighash, t_point, pre)

        # Worker completes valid BIP-340 signature to claim payment (revealing t_k atomically)
        sig_pay = adaptor_complete(pre, t_k)
        assert bip340_verify(pub_buyer, sig_pay, pay_sighash)
        w_cut, u_cut = ledger.settle_milestone(step_sats, surety_bps=500)
        assert (w_cut, u_cut) == (190, 10)

        # Prime Agent atomically extracts t_k from sig_pay and decrypts verified artifact
        extracted_t_k = adaptor_extract(sig_pay, pre)
        assert extracted_t_k == t_k
        decrypted = aead_open(sha256(b"cwsr/art" + extracted_t_k.to_bytes(32, "big")), art_nonce, ct_art, tag_art, aad)
        assert decrypted == artifact_pt and sha256(decrypted).hex() == artifact_sha
        pcr_prev = pcr_k

    assert ledger.total_supply() == initial_supply
    assert ledger.worker_sats == 380 and ledger.underwriter_sats == 20 and ledger.buyer_sats == 600
    print("[PASS 1/5] Happy path: 2-step 64B PCR + Leanify derived[S] + PTLC adaptor + AEAD decrypt + V2' surety (drift=0)")

    # -------------------------------------------------------------------------
    # TEST 2: Axiom Laundering / admitted[S] Attack -> Rejected Pre-Payment
    # -------------------------------------------------------------------------
    laundered = LeanifyVerdict(
        kind="derived", name="step_3_laundered", axioms=("policy/deterministic-patch@v1",),
        canonical_type="Permitted(step=3)", pin="a" * 64,
    )
    admitted = LeanifyVerdict(
        kind="admitted", name="step_3_debt", axioms=required_axioms,
        canonical_type="Permitted(step=3)", pin="b" * 64,
    )
    ok_l, why_l = verify_claim_channel(laundered, required_axioms)
    ok_a, why_a = verify_claim_channel(admitted, required_axioms)
    assert not ok_l and "axiom_laundering" in why_l
    assert not ok_a and "non_derived_verdict:admitted" in why_a
    print("[PASS 2/5] Claim-channel gate blocked axiom-drop & admitted[S] debt pre-payment (0 sats spent)")

    # -------------------------------------------------------------------------
    # TEST 3: Forged 64-Byte PCR Link -> Consensus Qwencoin v3/P2A lie_script Burn
    # -------------------------------------------------------------------------
    fake_pcr = sha256(b"forged-pcr-output")
    forged_preimage = pcr_prev + sha256(b"real-step-3-meta")
    assert len(forged_preimage) == 64 <= MAX_X
    sig_lie = bip340_sign(sec_worker, TAG_HASH + fake_pcr + forged_preimage)
    slashed_lie = vouch_bond.slash_lie_script(sig_lie, forged_preimage, fake_pcr)
    assert slashed_lie and vouch_bond.burned and vouch_bond.burn_outputs is not None
    assert vouch_bond.tx_version == 3 and vouch_bond.burn_outputs[1]["sats"] == 0  # v3/P2A anchor
    ledger.burn_bond(bond_sats)
    assert ledger.total_supply() == initial_supply
    print("[PASS 3/5] Forged 64B PCR link burned v3/P2A covenant bond via consensus lie_script (drift=0)")

    # -------------------------------------------------------------------------
    # TEST 4: Dual-Root Equivocation -> Qwencoin equiv_script + Bitcoin EOTS Key Extraction
    # -------------------------------------------------------------------------
    bond_eots = V3P2ABondCovenant(pid=pub_worker, own=pub_worker, amount_sats=bond_sats)
    epoch_step2 = pack_job_step_epoch(job_id, 2)
    root_a = sha256(b"divergent-pcr-A")
    root_b = sha256(b"divergent-pcr-B")
    sig_a = eots_sign(sec_worker, eots_nonces[2], TAG_HEAD + epoch_step2 + root_a)
    sig_b = eots_sign(sec_worker, eots_nonces[2], TAG_HEAD + epoch_step2 + root_b)

    # (a) Qwencoin L1 consensus equiv_script burn
    assert bond_eots.slash_equiv_script(epoch_step2, root_a, sig_a, root_b, sig_b)
    # (b) Canonical Bitcoin L1 EOTS private key extraction (zero soft forks)
    extracted_sec = eots_extract_secret(pub_worker, sig_a, TAG_HEAD + epoch_step2 + root_a,
                                        sig_b, TAG_HEAD + epoch_step2 + root_b)
    btc_slash_sighash = sha256(b"btc-mainnet/taproot-keypath-burn-tx")
    slash_sig = bip340_sign(extracted_sec, btc_slash_sighash)
    assert bip340_verify(pub_worker, slash_sig, btc_slash_sighash)
    print("[PASS 4/5] Equivocation burned Qwencoin equiv_script AND extracted BTC L1 EOTS key (zero soft forks)")

    # -------------------------------------------------------------------------
    # TEST 5: Post-PTLC Garbage Ciphertext -> Zero-Theft A + 2-of-3(W) Burn Vault
    # -------------------------------------------------------------------------
    vault_bond = V3P2ABondCovenant(pid=pub_worker, own=pub_underwriter, amount_sats=bond_sats)
    vault_ledger = ClosedEscrowLedger(buyer_sats=500, worker_sats=0, underwriter_sats=0, bond_locked_sats=bond_sats)
    vault_init_supply = vault_ledger.total_supply()

    t_bad = int.from_bytes(sha256(b"worker/bad-tk"), "big") % N
    t_bad_pt = point_mul(t_bad, G)
    assert t_bad_pt is not None
    committed_good_sha = sha256(b"expected-valid-patch").hex()
    bad_key = sha256(b"cwsr/art" + t_bad.to_bytes(32, "big"))
    bad_nonce = sha256(b"bad-nonce")[:12]
    bad_aad = b"wpsr/v1/bad-step"
    bad_ct, bad_tag = aead_seal(bad_key, bad_nonce, b"GARBAGE_PAYLOAD", bad_aad)

    pay_msg_bad = sha256(b"wpsr/ptlc/pay/bad")
    pre_bad = adaptor_presign(sec_buyer, pay_msg_bad, t_bad_pt, salt=b"bad-step")
    sig_pay_bad = adaptor_complete(pre_bad, t_bad)
    vault_ledger.settle_milestone(200, surety_bps=500)
    ext_t_bad = adaptor_extract(sig_pay_bad, pre_bad)
    opened = aead_open(sha256(b"cwsr/art" + ext_t_bad.to_bytes(32, "big")), bad_nonce, bad_ct, bad_tag, bad_aad)
    fraud_proven = sha256(opened).hex() != committed_good_sha
    assert fraud_proven

    slash_msg = sha256(b"wpsr/burn-vault/slash|" + pub_worker + ext_t_bad.to_bytes(32, "big") + bad_ct)
    votes = [(pub, bip340_sign(sec, slash_msg)) for sec, pub in watchtowers[:2]]  # 2-of-3 quorum
    assert vault_bond.slash_burn_vault_2of3(fraud_proven, votes, committee, slash_msg)
    vault_ledger.burn_bond(bond_sats)
    assert vault_ledger.total_supply() == vault_init_supply
    assert vault_bond.burn_outputs is not None and "OP_RETURN" in vault_bond.burn_outputs[0]["script"]
    print("[PASS 5/5] Garbage ciphertext after PTLC claim triggered Zero-Theft 2-of-3 v3/P2A burn vault (drift=0)")
    print("ALL h1_v2 WPSR CHECKS PASSED (5/5)")


if __name__ == "__main__":
    run_poc()
