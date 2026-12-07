"""Bonds and vouches: taproot covenants that burn on a proof of fault.

A bond locks sats under script leaves (the internal key is the NUMS point, so there is no
key path):

  unbond     <own> CHECKSIGVERIFY <T_unbond> CTV
             the owner starts leaving; CTV forces the coins into the unbonding output below
  equiv      two signatures by <id> over two different roots for one epoch -> <T_burn> CTV
  lie        a signature by <id> over (x, y) with y != SHA256(x)           -> <T_burn> CTV
  p4i_fault  (optional, when p4i_verifier is set) signed worker claim != verifier fault -> <T_burn> CTV

and the unbonding output is

  withdraw   <delay> CSV DROP <own> CHECKSIG
  equiv, lie (, p4i_fault) as above

`id` is the identity whose behaviour the coins answer for; `own` is who gets them back. For an
identity bond both belong to the node. For a vouch, `id` is the peer vouched for and `own` the
voucher: the voucher's coins burn if the peer is caught.

All default covenant templates use Bitcoin TRUC `version = 3` (BIP 431) and include a `0`-sat
Pay-to-Anchor (`P2A`: `OP_1 <0x4e73>`, hex `51024e73`) output alongside the primary `OP_RETURN`
burn or Stage-2 unbonding output so any third party can CPFP-bump the spending transaction above
arbitrary miner fee floors via a 1-parent-1-child v3 package (`build_cpfp_child`), preventing
fixed-fee CTV bricking while keeping burn outputs strictly zero-theft.
"""
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Bitcoin Core's own Python transaction, script and key code: from the source tree, or the copy a kit ships
for _p in (ROOT / "upstream" / "bitcoin" / "test" / "functional", ROOT / "vendor"):
    if (_p / "test_framework").is_dir():
        sys.path.insert(0, str(_p))
        break

from test_framework import address, key, messages, script  # noqa: E402
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut  # noqa: E402
from test_framework.script import (  # noqa: E402
    OP_1, OP_2DUP, OP_CAT, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_CHECKSIGFROMSTACK, OP_CHECKSIGVERIFY,
    OP_CHECKTEMPLATEVERIFY, OP_DROP, OP_DUP, OP_EQUAL, OP_EQUALVERIFY, OP_FROMALTSTACK, OP_NOT,
    OP_RETURN, OP_ROT, OP_SHA256, OP_SIZE, OP_SWAP, OP_TOALTSTACK, OP_TUCK, OP_VERIFY, CScript,
    TaprootSignatureHash, taproot_construct)

from . import modelhash  # noqa: E402

modelhash.install(messages, key, script, address)  # the builder's SHA-256 runs in the weights

NUMS = bytes.fromhex(key.H_POINT)
TAG_HEAD = b"qwg/head"  # head message: TAG_HEAD || epoch (8 bytes, big endian) || root (32)
TAG_HASH = b"qwg/hash"  # attestation:  TAG_HASH || y (32) || x  (the claim SHA256(x) = y)
TAG_P4I_CLAIM = b"qwg/p4i/claim"  # worker claim: TAG_P4I_CLAIM || job_id_32 || claimed_32
TAG_P4I_FAULT = b"qwg/p4i/fault"  # verifier refutation: TAG_P4I_FAULT || job_id_32 || claimed_32 || expected_32
BURN_NOTE = b"qwg:slashed"
SEQ = 0xFFFFFFFD
MAX_X = 80  # tapscript relay policy caps a witness item at 80 bytes: enough for a block header
FEE = 1000  # base sats left to the miner on parent covenant tx; P2A enables arbitrary CPFP bump
TX_VERSION = 3  # TRUC (BIP 431) transaction version for 1P1C ephemeral-anchor fee bumping
P2A_PROGRAM = bytes.fromhex("4e73")
P2A_SCRIPT = CScript([OP_1, P2A_PROGRAM])  # 51024e73 (OP_1 <0x4e73>, Pay-to-Anchor)
P2A_VOUT = 1  # anchor sits at vout 1 alongside primary OP_RETURN or unbond output at vout 0
P2TR_DUST = 330
TRUC_CHILD_MAX_VSIZE = 1000


def head_msg(epoch: int, root: bytes) -> bytes:
    assert len(root) == 32
    return TAG_HEAD + epoch.to_bytes(8, "big") + root


def hash_msg(x: bytes, y: bytes) -> bytes:
    assert len(y) == 32 and len(x) <= MAX_X
    return TAG_HASH + y + x


def p4i_claim_msg(job_id_32: bytes, claimed_32: bytes) -> bytes:
    assert len(job_id_32) == 32 and len(claimed_32) == 32
    return TAG_P4I_CLAIM + job_id_32 + claimed_32


def p4i_fault_msg(job_id_32: bytes, claimed_32: bytes, expected_32: bytes) -> bytes:
    assert len(job_id_32) == 32 and len(claimed_32) == 32 and len(expected_32) == 32
    return TAG_P4I_FAULT + job_id_32 + claimed_32 + expected_32


def sign(seckey: bytes, msg: bytes) -> bytes:
    return key.sign_schnorr(seckey, msg)


def verify(pub: bytes, sig: bytes, msg: bytes) -> bool:
    """BIP340 verification of a message of any length (what CHECKSIGFROMSTACK does)."""
    from test_framework.crypto import secp256k1

    if len(pub) != 32 or len(sig) != 64:
        return False
    P = secp256k1.GE.from_bytes_xonly(pub)
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    if P is None or r >= secp256k1.FE.SIZE or s >= key.ORDER:
        return False
    e = int.from_bytes(key.TaggedHash("BIP0340/challenge", sig[:32] + pub + msg), "big") % key.ORDER
    R = secp256k1.GE.mul((s, secp256k1.G), (-e, P))
    return not R.infinity and R.y.is_even() and r == R.x


def p2a_output() -> CTxOut:
    """0-sat Pay-to-Anchor (P2A, scriptPubKey `51024e73`) output for TRUC v3 CPFP fee bumping."""
    return CTxOut(0, P2A_SCRIPT)


def template(outputs: list, version: int = TX_VERSION) -> bytes:
    """BIP119 template hash of the one-input transaction (TRUC v3 by default) with exactly these outputs."""
    tx = CTransaction()
    tx.version = int(version)
    tx.vin = [CTxIn(COutPoint(0, 0), nSequence=SEQ)]
    tx.vout = outputs
    return tx.get_standard_template_hash(0)


def burn_output(amount: int) -> CTxOut:
    return CTxOut(amount, CScript([OP_RETURN, BURN_NOTE]))


def burn_outputs(amount: int, *, include_p2a: bool = True) -> list:
    """Zero-theft burn outputs: OP_RETURN burn at vout 0 plus optional 0-sat P2A anchor at vout 1."""
    outs = [burn_output(amount)]
    if include_p2a:
        outs.append(p2a_output())
    return outs


def equiv_script(pid: bytes, t_burn: bytes) -> CScript:
    # witness: sig_b root_b sig_a root_a epoch
    return CScript([
        OP_SIZE, 8, OP_EQUALVERIFY, TAG_HEAD, OP_SWAP, OP_CAT,  # tag || epoch
        OP_TUCK, OP_SWAP, OP_SIZE, 32, OP_EQUALVERIFY, OP_DUP, OP_TOALTSTACK, OP_CAT,
        OP_ROT, OP_SWAP, pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,  # sig_a over tag||epoch||root_a
        OP_SWAP, OP_SIZE, 32, OP_EQUALVERIFY,
        OP_DUP, OP_FROMALTSTACK, OP_EQUAL, OP_NOT, OP_VERIFY,  # root_b != root_a
        OP_CAT, pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,  # sig_b over tag||epoch||root_b
        t_burn, OP_CHECKTEMPLATEVERIFY])


def lie_script(pid: bytes, t_burn: bytes) -> CScript:
    # witness: sig x y
    return CScript([
        OP_SIZE, 32, OP_EQUALVERIFY, OP_2DUP, OP_SWAP, OP_SHA256, OP_EQUAL, OP_NOT, OP_VERIFY,
        TAG_HASH, OP_SWAP, OP_CAT, OP_SWAP, OP_CAT,  # tag || y || x
        pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,
        t_burn, OP_CHECKTEMPLATEVERIFY])


def p4i_fault_script(pid: bytes, verifier_pub: bytes, t_burn: bytes) -> CScript:
    """Consensus Tapscript leaf burning a worker bond on a signed deterministic p4i/v3 fault.

    Witness: [verifier_sig, expected_32, worker_sig, claimed_32, job_id_32]
    Verifies:
      1. job_id_32, claimed_32, expected_32 are 32 bytes each and claimed_32 != expected_32
      2. worker `pid` signed TAG_P4I_CLAIM || job_id_32 || claimed_32
      3. designated verifier `verifier_pub` signed TAG_P4I_FAULT || job_id_32 || claimed_32 || expected_32
      4. spending tx matches CTV burn template `t_burn` (v3 TRUC + OP_RETURN + 0-sat P2A)
    """
    return CScript([
        OP_SIZE, 32, OP_EQUALVERIFY,                       # [vsig, exp, wsig, clm, jid]
        OP_SWAP, OP_SIZE, 32, OP_EQUALVERIFY,              # [vsig, exp, wsig, jid, clm]
        OP_2DUP, OP_TOALTSTACK, OP_TOALTSTACK,             # alt: [clm, jid] (top=jid)
        OP_CAT, TAG_P4I_CLAIM, OP_SWAP, OP_CAT,            # [vsig, exp, wsig, TAG_CLAIM||jid||clm]
        pid, OP_CHECKSIGFROMSTACK, OP_VERIFY,              # [vsig, exp]
        OP_SIZE, 32, OP_EQUALVERIFY,                       # [vsig, exp]
        OP_FROMALTSTACK, OP_FROMALTSTACK,                  # [vsig, exp, jid, clm]
        OP_ROT, OP_2DUP, OP_EQUAL, OP_NOT, OP_VERIFY,      # [vsig, jid, clm, exp] with clm != exp
        OP_CAT, OP_CAT, TAG_P4I_FAULT, OP_SWAP, OP_CAT,    # [vsig, TAG_FAULT||jid||clm||exp]
        verifier_pub, OP_CHECKSIGFROMSTACK, OP_VERIFY,
        t_burn, OP_CHECKTEMPLATEVERIFY])


@dataclass(frozen=True)
class Bond:
    pid: bytes  # x-only key whose faults burn the coins
    own: bytes  # x-only key that can take them back
    amount: int  # sats locked
    delay: int = 144  # blocks between starting to unbond and withdrawing
    fee: int = FEE  # base fee of each covenant transaction (P2A allows arbitrary CPFP bump)
    version: int = TX_VERSION  # TRUC v3 by default
    p2a: bool = True  # attach 0-sat P2A ephemeral anchor (51024e73) to every CTV/covenant spend
    p4i_verifier: bytes | None = None  # optional 32B verifier x-only key for deterministic p4i/v3 fault slashing

    def __post_init__(self) -> None:
        if self.version not in (2, 3):
            raise ValueError(f"unsupported covenant tx version: {self.version}")
        if self.p4i_verifier is not None and len(self.p4i_verifier) != 32:
            raise ValueError("p4i_verifier must be 32 bytes")
        if self.p4i_verifier is not None and self.version < 3:
            raise ValueError("p4i_verifier leaf requires TRUC v3 covenant")

    @classmethod
    def legacy_v2(cls, pid: bytes, own: bytes, amount: int, delay: int = 144, fee: int = FEE) -> "Bond":
        """Historical pre-TRUC covenant (version=2, p2a=False, no p4i_verifier)."""
        return cls(pid, own, amount, delay, fee, version=2, p2a=False, p4i_verifier=None)

    def _burn_outs(self, amount: int) -> list:
        return burn_outputs(amount, include_p2a=self.p2a)

    def _unbond_outs(self) -> list:
        outs = [CTxOut(self.amount - self.fee, CScript(self.spk(2)))]
        if self.p2a:
            outs.append(p2a_output())
        return outs

    # --- the unbonding output (second stage)
    def _stage2(self):
        t_burn = template(self._burn_outs(self.amount - 2 * self.fee), version=self.version)
        leaves = [
            ("withdraw", CScript([self.delay, OP_CHECKSEQUENCEVERIFY, OP_DROP, self.own, OP_CHECKSIG])),
            ("equiv", equiv_script(self.pid, t_burn)),
            ("lie", lie_script(self.pid, t_burn)),
        ]
        if self.p4i_verifier is not None:
            leaves.append(("p4i_fault", p4i_fault_script(self.pid, self.p4i_verifier, t_burn)))
        return taproot_construct(NUMS, leaves)

    # --- the bond output (first stage)
    def _stage1(self):
        t_burn = template(self._burn_outs(self.amount - self.fee), version=self.version)
        t_unbond = template(self._unbond_outs(), version=self.version)
        leaves = [
            ("unbond", CScript([self.own, OP_CHECKSIGVERIFY, t_unbond, OP_CHECKTEMPLATEVERIFY])),
            ("equiv", equiv_script(self.pid, t_burn)),
            ("lie", lie_script(self.pid, t_burn)),
        ]
        if self.p4i_verifier is not None:
            leaves.append(("p4i_fault", p4i_fault_script(self.pid, self.p4i_verifier, t_burn)))
        return taproot_construct(NUMS, leaves)

    def info(self, stage: int = 1):
        return self._stage1() if stage == 1 else self._stage2()

    def spk(self, stage: int = 1) -> bytes:
        return bytes(self.info(stage).scriptPubKey)

    def address(self, stage: int = 1) -> str:
        return address.output_key_to_p2tr(self.info(stage).output_pubkey, main=True)

    def value(self, stage: int = 1) -> int:
        return self.amount if stage == 1 else self.amount - self.fee

    def stage_of(self, spk_hex: str):
        """1 or 2 if this scriptPubKey is the bond's or its unbonding output's, else None."""
        for st in (1, 2):
            if self.spk(st).hex() == spk_hex:
                return st
        return None

    # --- spends
    def _spend(self, outpoint: str, stage: int, leaf: str, stack: list, outputs: list, seq=SEQ):
        info = self.info(stage)
        lf = info.leaves[leaf]
        txid, vout = outpoint.split(":")
        tx = CTransaction()
        tx.version = int(self.version)
        tx.vin = [CTxIn(COutPoint(int(txid, 16), int(vout)), nSequence=seq)]
        tx.vout = outputs
        control = bytes([lf.version + info.negflag]) + info.internal_pubkey + lf.merklebranch
        wit = CTxInWitness()
        wit.scriptWitness.stack = stack + [bytes(lf.script), control]
        tx.wit.vtxinwit = [wit]
        return tx

    def slash_equivocation(self, outpoint: str, stage: int, epoch: int, root_a: bytes, sig_a: bytes,
                           root_b: bytes, sig_b: bytes) -> CTransaction:
        """Burn the coins: two signed heads of `pid` for one epoch. No key is needed."""
        assert root_a != root_b
        stack = [sig_b, root_b, sig_a, root_a, epoch.to_bytes(8, "big")]
        return self._spend(outpoint, stage, "equiv", stack, self._burn_outs(self.value(stage) - self.fee))

    def slash_lie(self, outpoint: str, stage: int, x: bytes, y: bytes, sig: bytes) -> CTransaction:
        """Burn the coins: `pid` signed SHA256(x) = y and it is not. No key is needed."""
        return self._spend(outpoint, stage, "lie", [sig, x, y], self._burn_outs(self.value(stage) - self.fee))

    def slash_p4i_fault(self, outpoint: str, stage: int, job_id_32: bytes, claimed_32: bytes, worker_sig: bytes,
                        expected_32: bytes, verifier_sig: bytes) -> CTransaction:
        """Burn the coins on a signed deterministic p4i/v3 fault (QWork/1 or Leanify warrant mismatch)."""
        if self.p4i_verifier is None:
            raise ValueError("bond has no p4i_verifier leaf configured")
        if len(job_id_32) != 32 or len(claimed_32) != 32 or len(expected_32) != 32:
            raise ValueError("job_id_32, claimed_32, and expected_32 must be 32 bytes")
        if claimed_32 == expected_32:
            raise ValueError("no deterministic fault: claimed digest matches expected digest")
        stack = [verifier_sig, expected_32, worker_sig, claimed_32, job_id_32]
        return self._spend(outpoint, stage, "p4i_fault", stack, self._burn_outs(self.value(stage) - self.fee))

    def unbond(self, outpoint: str, own_seckey: bytes) -> CTransaction:
        """Stage 1 -> stage 2: the owner starts the unbonding delay (with optional P2A anchor)."""
        tx = self._spend(outpoint, 1, "unbond", [], self._unbond_outs())
        lf = self.info(1).leaves["unbond"]
        spent = [CTxOut(self.amount, CScript(self.spk(1)))]
        h = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=lf.script)
        tx.wit.vtxinwit[0].scriptWitness.stack.insert(0, sign(own_seckey, h))
        return tx

    def withdraw(self, outpoint: str, own_seckey: bytes, dest_spk: bytes) -> CTransaction:
        """Stage 2 -> the owner, once the delay has passed (TRUC v3 + optional P2A anchor)."""
        outs = [CTxOut(self.amount - 2 * self.fee, CScript(dest_spk))]
        if self.p2a:
            outs.append(p2a_output())
        tx = self._spend(outpoint, 2, "withdraw", [], outs, seq=self.delay)
        lf = self.info(2).leaves["withdraw"]
        spent = [CTxOut(self.amount - self.fee, CScript(self.spk(2)))]
        h = TaprootSignatureHash(tx, spent, 0, 0, scriptpath=True, leaf_script=lf.script)
        tx.wit.vtxinwit[0].scriptWitness.stack.insert(0, sign(own_seckey, h))
        return tx


def build_cpfp_child(
    parent_txid: str,
    p2a_vout: int,
    fee_input: dict | tuple,
    fee_sats: int,
    change_script: bytes | CScript | None,
) -> CTransaction:
    """Build a BIP 431 TRUC v3 CPFP child spending a parent's 0-sat P2A anchor (`51024e73`).

    Args:
      parent_txid:   64-char hex txid of the unconfirmed v3 parent covenant transaction.
      p2a_vout:      output index of the parent's P2A (`51024e73`, 0 sat) output (normally `1`).
      fee_input:     dict `{"txid": hex64, "vout": int, "value": int, "script_pubkey"?: bytes|hex,
                     "seckey"?: bytes|hex}` or `(txid_hex, vout_int, value_sats)` tuple funding the bump.
      fee_sats:      total sats paid as fee by the child transaction (bumps parent+child package).
      change_script: scriptPubKey bytes/CScript for excess sats (`None` allowed only if exact fee spend).

    Input 0 spends the parent P2A output with an empty SegWit v1 witness stack (`[]`).
    If `fee_input` supplies `seckey` (32 bytes or 64-hex), Input 1 is signed via BIP341 Taproot key-path.
    Enforces BIP 431 TRUC child weight limit (`<= 1000 vB`).
    """
    if not isinstance(parent_txid, str) or len(parent_txid) != 64:
        raise ValueError("parent_txid must be a 64-char hex string")
    int(parent_txid, 16)
    if type(p2a_vout) is not int or p2a_vout < 0:
        raise ValueError("p2a_vout must be a non-negative int")
    if type(fee_sats) is not int or fee_sats <= 0:
        raise ValueError("fee_sats must be a positive int")

    if isinstance(fee_input, tuple) and len(fee_input) == 3:
        fin_txid, fin_vout, fin_val = fee_input
        fin_spk, fin_sec = None, None
    elif isinstance(fee_input, dict):
        if "outpoint" in fee_input and "txid" not in fee_input:
            fin_txid, v_str = str(fee_input["outpoint"]).split(":")
            fin_vout = int(v_str)
        else:
            fin_txid = str(fee_input["txid"])
            fin_vout = int(fee_input["vout"])
        fin_val = int(fee_input["value"])
        fin_spk = fee_input.get("script_pubkey")
        fin_sec = fee_input.get("seckey")
    else:
        raise ValueError("fee_input must be a dict or (txid, vout, value) tuple")

    if len(fin_txid) != 64 or fin_vout < 0 or fin_val <= 0:
        raise ValueError("malformed fee_input")
    int(fin_txid, 16)
    if fin_val < fee_sats:
        raise ValueError("fee_input value is less than fee_sats")
    change_sats = fin_val - fee_sats
    if change_sats > 0:
        if not change_script:
            raise ValueError("change_script required when fee_input value > fee_sats")
        if change_sats < P2TR_DUST:
            raise ValueError(f"change ({change_sats} sats) below dust limit ({P2TR_DUST} sats)")

    tx = CTransaction()
    tx.version = TX_VERSION
    tx.vin = [
        CTxIn(COutPoint(int(parent_txid, 16), p2a_vout), nSequence=SEQ),
        CTxIn(COutPoint(int(fin_txid, 16), fin_vout), nSequence=SEQ),
    ]
    tx.vout = []
    if change_sats > 0:
        c_spk = change_script if isinstance(change_script, CScript) else CScript(bytes(change_script))
        tx.vout.append(CTxOut(change_sats, c_spk))

    # Input 0 (P2A) MUST have an empty witness stack; Input 1 signed if seckey provided
    wit_p2a = CTxInWitness()
    wit_p2a.scriptWitness.stack = []
    wit_fee = CTxInWitness()
    if fin_sec is not None:
        sec_b = bytes.fromhex(fin_sec) if isinstance(fin_sec, str) else bytes(fin_sec)
        pub_x, _ = key.compute_xonly_pubkey(sec_b)
        if fin_spk is None:
            fee_spk_obj = CScript(tip_spk(pub_x))
        elif isinstance(fin_spk, str):
            fee_spk_obj = CScript(bytes.fromhex(fin_spk))
        elif isinstance(fin_spk, CScript):
            fee_spk_obj = fin_spk
        else:
            fee_spk_obj = CScript(bytes(fin_spk))
        spent = [CTxOut(0, P2A_SCRIPT), CTxOut(fin_val, fee_spk_obj)]
        h = TaprootSignatureHash(tx, spent, 0, 1)
        wit_fee.scriptWitness.stack = [sign(sec_b, h)]
    else:
        wit_fee.scriptWitness.stack = []
    tx.wit.vtxinwit = [wit_p2a, wit_fee]

    vsize = tx.get_vsize()
    if vsize > TRUC_CHILD_MAX_VSIZE:
        raise ValueError(f"TRUC child vsize {vsize} exceeds BIP 431 limit {TRUC_CHILD_MAX_VSIZE}")
    return tx


# --- tips: coins given to an identity. They are paid to a taproot output whose key is the identity's own key (the `own`
# of its bond, which is on the chain): nobody else can spend it, and the identity's node collects it into its wallet.
TIP_KEEP = 330  # sats that stay under the tip's note when the rest is collected (the note keeps an output of its own)


def tip_spk(own: bytes) -> bytes:
    assert len(own) == 32
    return bytes(CScript([1, own]))  # OP_1 <own>: segwit v1, the key itself is the output key


def tip_address(own: bytes) -> str:
    return address.output_key_to_p2tr(own, main=True)


def collect_tip(outpoint: str, value: int, own_seckey: bytes, own: bytes, dest_spk: bytes, fee: int = FEE) -> CTransaction:
    """A tip's coins to the receiver's wallet (key path, signed by its own key). The first TIP_KEEP sats, with the
    note on them, go back to the tip output's own script; the rest, less the fee, to dest_spk."""
    assert value > TIP_KEEP + fee
    txid, vout = outpoint.split(":")
    tx = CTransaction()
    tx.version = 2
    tx.vin = [CTxIn(COutPoint(int(txid, 16), int(vout)), nSequence=SEQ)]
    tx.vout = [CTxOut(TIP_KEEP, CScript(tip_spk(own))), CTxOut(value - TIP_KEEP - fee, CScript(dest_spk))]
    h = TaprootSignatureHash(tx, [CTxOut(value, CScript(tip_spk(own)))], 0, 0)
    wit = CTxInWitness()
    wit.scriptWitness.stack = [sign(own_seckey, h)]
    tx.wit.vtxinwit = [wit]
    return tx


def keypair(seed: bytes | None = None) -> tuple:
    sec = key.generate_privkey() if seed is None else modelhash.sha256(b"qwg/key" + seed)
    pub, _ = key.compute_xonly_pubkey(sec)
    return sec, pub


def tx_hex(tx: CTransaction) -> str:
    return tx.serialize_with_witness().hex()
