#!/usr/bin/env python3
"""Zero-Custody On-Chain Covenant Perp & DLC Settlement Engine (OP_CHECKSIGFROMSTACK + OP_CHECKTEMPLATEVERIFY + OP_CSV).

Uses live consensus opcodes active at height 0 on Qwencoin Mainnet (Bitcoin Inquisition v29.4):
  - OP_CHECKTEMPLATEVERIFY (0xb3, BIP119): C++ consensus enforces exact L1 payout outputs & amounts.
  - OP_CHECKSIGFROMSTACK   (0xcc, BIP348): C++ consensus verifies BIP340 Schnorr oracle price attestation.
  - OP_CHECKSEQUENCEVERIFY (0xb2, BIP112): C++ consensus enforces timeout atomic mutual collateral refund.
  - OP_CHECKSIGADD         (0xba, BIP342): Peer-to-peer 2-of-2 cooperative close with zero oracle needed.

ZERO EXCHANGE OPERATOR KEY ANYWHERE IN THE CONTRACT:
  - Internal key P_int: BIP327 MuSig2 KeyAgg(P_long, P_short)
  - Leaf 0 (Atomic Mutual Timeout Refund — anti-griefing):
        <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <ctv_refund_32> OP_CHECKTEMPLATEVERIFY
    If the oracle or counterparty vanishes, after `csv_blocks` blocks ANYONE broadcasts the exact
    refund transaction returning each trader's exact initial collateral atomically (neither side can steal!).
  - Leaf 1 (Cooperative 2-of-2 Peer-to-Peer Close):
        <P_long_xonly32> OP_CHECKSIG <P_short_xonly32> OP_CHECKSIGADD OP_2 OP_EQUAL
  - Leaves 2..(2+K-1) (Oracle-Enforced OP_CSFS + OP_CTV Discrete Payout & Liquidation Tree):
        <outcome_msg_32> <P_oracle_xonly32> OP_CHECKSIGFROMSTACK OP_VERIFY <ctv_k_32> OP_CHECKTEMPLATEVERIFY
    Witness: [oracle_sig64, leaf_k_script, control_block_k]
    C++ consensus verifies BOTH:
      1. `oracle_sig64` is a valid BIP340 Schnorr signature by `P_oracle` over `outcome_msg_32`
      2. The spending transaction's outputs MATCH `ctv_k_32` BIT-FOR-BIT (exact winner + loser satoshis!)
    Result: Neither Long, nor Short, nor ANY Exchange Operator can steal, censor, or alter 1 satoshi!
"""
from __future__ import annotations

import hashlib
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

from exchange_engine import _PureBIP340, _SECP_G, _SECP_N, _SECP_P, _padd, _pmul, _thash  # noqa: E402
from exchange_vault import asset_hrp, segwit_v1_encode  # noqa: E402
from taproot_nc import (  # noqa: E402
    LEAF_VERSION_TAPSCRIPT,
    _serialize_tapscript_tx,
    bip340_verify_xonly,
    build_leaf1_coop_2of2_script,
    dsha256,
    encode_script_num,
    musig2_keyagg_2of2,
    tapbranch_hash,
    tapleaf_hash,
    varint,
)
from vault_signer import address_to_script_pubkey  # noqa: E402

OP_VERIFY = b"\x69"
OP_DROP = b"\x75"
OP_CSV = b"\xb2"
OP_CTV = b"\xb3"
OP_CSFS = b"\xcc"


# ------------------------------------------------------------------ BIP119 DefaultCheckTemplateVerifyHash
def compute_ctv_hash(
    *,
    outputs: List[Tuple[bytes, int]],
    sequences: List[int],
    input_index: int = 0,
    version: int = 2,
    locktime: int = 0,
) -> bytes:
    """Exact BIP119 DefaultCheckTemplateVerifyHash for Taproot/SegWit transactions (empty scriptSigs)."""
    seqs_ser = b"".join(struct.pack("<I", int(s) & 0xFFFFFFFF) for s in sequences)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)
    preimage = (
        struct.pack("<i", int(version))
        + struct.pack("<I", int(locktime))
        # scriptSigs hash omitted because all SegWit/Taproot scriptSigs are empty
        + struct.pack("<I", len(sequences))
        + hashlib.sha256(seqs_ser).digest()
        + struct.pack("<I", len(outputs))
        + hashlib.sha256(outs_ser).digest()
        + struct.pack("<I", int(input_index))
    )
    return hashlib.sha256(preimage).digest()


def outcome_attestation_msg(contract_id: str, symbol: str, bucket_idx: int, price_int: int, ctv_hash: bytes) -> bytes:
    """Canonical 32-byte message signed by oracle BIP340 key for OP_CHECKSIGFROMSTACK."""
    return hashlib.sha256(
        f"QWEN-CSFS-SETTLE-v1:{contract_id}:{symbol.upper()}:{int(bucket_idx)}:{int(price_int)}:".encode("utf-8") + ctv_hash
    ).digest()


# ------------------------------------------------------------------ Tapscript Tree with Arbitrary N Leaves
def _build_merkle_tree(leaf_hashes: List[bytes]) -> Tuple[bytes, List[List[bytes]]]:
    """Build balanced Taproot Merkle tree and return (merkle_root, per_leaf_sibling_paths)."""
    n = len(leaf_hashes)
    if n == 0:
        raise ValueError("empty tapscript tree")
    if n == 1:
        return leaf_hashes[0], [[]]

    def rec(idxs: List[int]) -> Tuple[bytes, Dict[int, List[bytes]]]:
        if len(idxs) == 1:
            i = idxs[0]
            return leaf_hashes[i], {i: []}
        mid = len(idxs) // 2
        lh, lpaths = rec(idxs[:mid])
        rh, rpaths = rec(idxs[mid:])
        root = tapbranch_hash(lh, rh)
        merged: Dict[int, List[bytes]] = {}
        for i, p in lpaths.items():
            merged[i] = p + [rh]
        for i, p in rpaths.items():
            merged[i] = p + [lh]
        return root, merged

    root, pmap = rec(list(range(n)))
    return root, [pmap[i] for i in range(n)]


# ------------------------------------------------------------------ Tapscript Leaf Builders
def build_leaf_csv_ctv_refund(csv_blocks: int, ctv_refund_hash: bytes) -> bytes:
    """Atomic mutual timeout refund: <csv> OP_CSV OP_DROP <ctv_refund_32> OP_CTV (leaves non-zero 32B hash -> TRUE!)."""
    if len(ctv_refund_hash) != 32:
        raise ValueError("ctv_refund_hash must be 32 bytes")
    return encode_script_num(int(csv_blocks)) + OP_CSV + OP_DROP + b"\x20" + ctv_refund_hash + OP_CTV


def build_leaf_csfs_ctv_outcome(outcome_msg32: bytes, oracle_xonly32: bytes, ctv_hash32: bytes) -> bytes:
    """Oracle-enforced trustless settlement leaf:
      Witness: [oracle_sig64]
      Script:  <outcome_msg_32> <oracle_xonly_32> OP_CHECKSIGFROMSTACK OP_VERIFY <ctv_hash_32> OP_CHECKTEMPLATEVERIFY
    Note: OP_CTV leaves the 32-byte non-zero template hash on top of the stack (truthy -> clean Tapscript success!).
    """
    if len(outcome_msg32) != 32 or len(oracle_xonly32) != 32 or len(ctv_hash32) != 32:
        raise ValueError("outcome_msg, oracle_xonly, and ctv_hash must each be 32 bytes")
    return b"\x20" + outcome_msg32 + b"\x20" + oracle_xonly32 + OP_CSFS + OP_VERIFY + b"\x20" + ctv_hash32 + OP_CTV


# ------------------------------------------------------------------ Complete Perp/DLC Covenant Builder
def build_covenant_perp_contract(
    *,
    contract_id: str,
    symbol: str,
    asset: str,
    long_xonly_hex: str,
    short_xonly_hex: str,
    long_payout_addr: str,
    short_payout_addr: str,
    oracle_xonly_hex: str,
    long_collateral_sats: int,
    short_collateral_sats: int,
    entry_price_int: int,
    leverage: int = 10,
    fee_sats: int = 500,
    csv_blocks: int = 144,
    num_buckets: int = 9,
) -> dict:
    """Build a complete, consensus-enforced 0-custody OP_CSFS + OP_CTV + OP_CSV Perp Covenant Taproot contract."""
    a = asset.strip().upper()
    sym = symbol.strip().upper()
    l_pub = bytes.fromhex(long_xonly_hex.strip().lower())
    s_pub = bytes.fromhex(short_xonly_hex.strip().lower())
    o_pub = bytes.fromhex(oracle_xonly_hex.strip().lower())
    l_spk = address_to_script_pubkey(long_payout_addr)
    s_spk = address_to_script_pubkey(short_payout_addr)

    total_pot = int(long_collateral_sats) + int(short_collateral_sats)
    net_pot = total_pot - int(fee_sats)
    if net_pot <= 2000:
        raise ValueError("total collateral too small after fee")
    lev = max(1, min(100, int(leverage)))
    nb = max(3, min(31, int(num_buckets)))

    # 1. Leaf 0: Atomic mutual timeout refund (OP_CSV + OP_CTV)
    ref_l = max(547, int(long_collateral_sats) - int(fee_sats) // 2)
    ref_s = max(547, net_pot - ref_l)
    refund_outs = [(l_spk, ref_l), (s_spk, ref_s)]
    ctv_refund = compute_ctv_hash(outputs=refund_outs, sequences=[int(csv_blocks)], input_index=0)
    leaf0 = build_leaf_csv_ctv_refund(int(csv_blocks), ctv_refund)

    # 2. Leaf 1: Cooperative 2-of-2 close (no oracle needed)
    leaf1 = build_leaf1_coop_2of2_script(l_pub, s_pub)

    # 3. Leaves 2..(2+nb-1): Discrete price/liquidation settlement outcomes enforced by OP_CSFS + OP_CTV
    # Price spans from Long Liquidation (-1/lev) to Short Liquidation (+1/lev) around entry_price_int
    max_move_bps = int(round(10_000 / lev))  # e.g. 10x -> +/-10% (+/-1000 bps), 50x -> +/-2% (+/-200 bps)
    buckets: List[dict] = []
    outcome_scripts: List[bytes] = []
    for i in range(nb):
        # frac in [-1.0, +1.0]: -1.0 = Long liquidated (Short wins pot), +1.0 = Short liquidated (Long wins pot)
        frac = -1.0 + (2.0 * i) / (nb - 1)
        px_i = max(1, int(round(entry_price_int * (1.0 + (frac * max_move_bps) / 10_000.0))))
        if i == 0:
            # Long liquidated: 100% net pot to Short
            outs_i = [(s_spk, net_pot)]
            l_out, s_out = 0, net_pot
            label = "LONG_LIQ"
        elif i == nb - 1:
            # Short liquidated: 100% net pot to Long
            outs_i = [(l_spk, net_pot)]
            l_out, s_out = net_pot, 0
            label = "SHORT_LIQ"
        else:
            pnl_l = int(round(frac * min(long_collateral_sats, short_collateral_sats)))
            l_out = max(547, min(net_pot - 547, int(long_collateral_sats) + pnl_l - int(fee_sats) // 2))
            s_out = net_pot - l_out
            outs_i = [(l_spk, l_out), (s_spk, s_out)]
            label = "ENTRY_FLAT" if abs(frac) < 1e-6 else (f"LONG+{int(round(frac * 100))}%" if frac > 0 else f"SHORT+{int(round(-frac * 100))}%")
        ctv_i = compute_ctv_hash(outputs=outs_i, sequences=[0xFFFFFFFD], input_index=0)
        msg_i = outcome_attestation_msg(contract_id, sym, i, px_i, ctv_i)
        sc_i = build_leaf_csfs_ctv_outcome(msg_i, o_pub, ctv_i)
        outcome_scripts.append(sc_i)
        buckets.append({
            "bucket_idx": i,
            "label": label,
            "settlement_price_int": px_i,
            "long_payout_sats": l_out,
            "short_payout_sats": s_out,
            "outputs_spec": (
                ([{"addr": long_payout_addr, "sats": l_out}] if l_out > 0 else [])
                + ([{"addr": short_payout_addr, "sats": s_out}] if s_out > 0 else [])
            ),
            "ctv_hash": ctv_i.hex(),
            "outcome_msg": msg_i.hex(),
            "script_hex": sc_i.hex(),
        })

    # 4. Assemble full Taproot Merkle tree & BIP327 MuSig2 internal key
    all_scripts = [leaf0, leaf1] + outcome_scripts
    all_hashes = [tapleaf_hash(sc) for sc in all_scripts]
    merkle_root, sib_paths = _build_merkle_tree(all_hashes)

    p_int = musig2_keyagg_2of2(l_pub, s_pub)
    p_int_even = (p_int[0], p_int[1] if (p_int[1] & 1) == 0 else _SECP_P - p_int[1])
    p_int_x = p_int_even[0].to_bytes(32, "big")

    tweak_int = int.from_bytes(_thash("TapTweak", p_int_x + merkle_root), "big") % _SECP_N
    q_pt = _padd(p_int_even, _pmul(tweak_int, _SECP_G))
    if q_pt is None:
        raise ValueError("degenerate Taproot tweak")
    q_x = q_pt[0].to_bytes(32, "big")
    q_parity = q_pt[1] & 1
    cb_prefix = bytes([LEAF_VERSION_TAPSCRIPT | q_parity]) + p_int_x

    def mk_cb(idx: int) -> str:
        return (cb_prefix + b"".join(sib_paths[idx])).hex()

    for idx, b in enumerate(buckets):
        b["leaf_hash"] = all_hashes[2 + idx].hex()
        b["control_block_hex"] = mk_cb(2 + idx)

    hrp = asset_hrp(a)
    addr = segwit_v1_encode(hrp, q_x)
    spk = b"\x51\x20" + q_x

    return {
        "schema": "qwencoin-covenant-perp/1",
        "custody_mode": "zero-custody-op-csfs-op-ctv-op-csv-covenant",
        "operator_key_present": False,
        "contract_id": contract_id,
        "symbol": sym,
        "asset": a,
        "network": "mainnet",
        "address": addr,
        "script_pubkey": spk.hex(),
        "output_xonly": q_x.hex(),
        "internal_xonly": p_int_x.hex(),
        "merkle_root": merkle_root.hex(),
        "long_xonly": l_pub.hex(),
        "short_xonly": s_pub.hex(),
        "oracle_xonly": o_pub.hex(),
        "long_payout_addr": long_payout_addr,
        "short_payout_addr": short_payout_addr,
        "long_collateral_sats": int(long_collateral_sats),
        "short_collateral_sats": int(short_collateral_sats),
        "total_pot_sats": total_pot,
        "fee_sats": int(fee_sats),
        "entry_price_int": int(entry_price_int),
        "leverage": lev,
        "csv_blocks": int(csv_blocks),
        "leaf0_mutual_refund": {
            "role": "atomic-mutual-csv-ctv-refund",
            "ctv_hash": ctv_refund.hex(),
            "outputs_spec": [
                {"addr": long_payout_addr, "sats": ref_l},
                {"addr": short_payout_addr, "sats": ref_s},
            ],
            "script_hex": leaf0.hex(),
            "leaf_hash": all_hashes[0].hex(),
            "control_block_hex": mk_cb(0),
        },
        "leaf1_coop_2of2": {
            "role": "p2p-cooperative-2of2-close",
            "script_hex": leaf1.hex(),
            "leaf_hash": all_hashes[1].hex(),
            "control_block_hex": mk_cb(1),
        },
        "outcome_leaves_count": len(buckets),
        "outcome_leaves": buckets,
    }


def sign_oracle_bucket(contract: dict, bucket_idx: int, oracle_sec32: bytes) -> dict:
    """Oracle signs the exact 32-byte outcome message for OP_CHECKSIGFROMSTACK settlement."""
    b = contract["outcome_leaves"][int(bucket_idx)]
    msg = bytes.fromhex(b["outcome_msg"])
    sig64 = _PureBIP340.sign_schnorr(oracle_sec32, msg, b"\x00" * 32)
    o_pub = bytes.fromhex(contract["oracle_xonly"])
    assert bip340_verify_xonly(o_pub, msg, sig64), "oracle BIP340 self-verify failed"
    return {
        "contract_id": contract["contract_id"],
        "bucket_idx": int(bucket_idx),
        "label": b["label"],
        "settlement_price_int": b["settlement_price_int"],
        "outcome_msg": b["outcome_msg"],
        "ctv_hash": b["ctv_hash"],
        "oracle_xonly": contract["oracle_xonly"],
        "oracle_sig64": sig64.hex(),
    }


def build_csfs_ctv_settlement_tx(
    *,
    contract: dict,
    funding_txid: str,
    funding_vout: int,
    bucket_idx: int,
    oracle_sig64_hex: str,
    override_outputs: Optional[List[Tuple[bytes, int]]] = None,
) -> Tuple[str, str]:
    """Assemble the permissionless OP_CSFS + OP_CTV settlement transaction!
    ANYONE (Long, Short, or watchtower) can build & broadcast this using ONLY `oracle_sig64` — ZERO trader or operator key needed!
    """
    b = contract["outcome_leaves"][int(bucket_idx)]
    spk = bytes.fromhex(contract["script_pubkey"])
    leaf_sc = bytes.fromhex(b["script_hex"])
    cb = bytes.fromhex(b["control_block_hex"])
    sig_b = bytes.fromhex(oracle_sig64_hex.strip().lower())
    if len(sig_b) != 64:
        raise ValueError("oracle_sig64 must be 64 bytes")
    inputs = [{
        "txid": funding_txid.strip().lower(),
        "vout": int(funding_vout),
        "value": int(contract["total_pot_sats"]),
        "script_pubkey": spk,
        "sequence": 0xFFFFFFFD,
    }]
    if override_outputs is not None:
        outputs = override_outputs
    else:
        outputs = [(address_to_script_pubkey(o["addr"]), int(o["sats"])) for o in b["outputs_spec"]]
    # Witness stack for `<msg32> <oracle_pub32> OP_CSFS OP_VERIFY <ctv32> OP_CTV`: [oracle_sig64, leaf_script, control_block]
    return _serialize_tapscript_tx(inputs, outputs, [[sig_b, leaf_sc, cb]])


def build_mutual_csv_ctv_refund_tx(
    *,
    contract: dict,
    funding_txid: str,
    funding_vout: int,
) -> Tuple[str, str]:
    """Assemble the permissionless Leaf 0 OP_CSV + OP_CTV atomic mutual collateral refund tx (0 signatures required!)."""
    l0 = contract["leaf0_mutual_refund"]
    spk = bytes.fromhex(contract["script_pubkey"])
    leaf0 = bytes.fromhex(l0["script_hex"])
    cb0 = bytes.fromhex(l0["control_block_hex"])
    inputs = [{
        "txid": funding_txid.strip().lower(),
        "vout": int(funding_vout),
        "value": int(contract["total_pot_sats"]),
        "script_pubkey": spk,
        "sequence": int(contract["csv_blocks"]),
    }]
    outputs = [(address_to_script_pubkey(o["addr"]), int(o["sats"])) for o in l0["outputs_spec"]]
    # Witness stack for `<csv> OP_CSV OP_DROP <ctv_refund> OP_CTV`: [leaf0_script, control_block0] (ZERO sigs!)
    return _serialize_tapscript_tx(inputs, outputs, [[leaf0, cb0]])


def self_test() -> None:
    l_sec = hashlib.sha256(b"cov-long").digest()
    s_sec = hashlib.sha256(b"cov-short").digest()
    o_sec = hashlib.sha256(b"cov-oracle").digest()
    l_pub, _ = _PureBIP340.compute_xonly_pubkey(l_sec)
    s_pub, _ = _PureBIP340.compute_xonly_pubkey(s_sec)
    o_pub, _ = _PureBIP340.compute_xonly_pubkey(o_sec)
    l_addr = segwit_v1_encode("bc", l_pub)
    s_addr = segwit_v1_encode("bc", s_pub)

    c = build_covenant_perp_contract(
        contract_id="cperp-test-1",
        symbol="XAU-USD-PERP",
        asset="QWEN",
        long_xonly_hex=l_pub.hex(),
        short_xonly_hex=s_pub.hex(),
        long_payout_addr=l_addr,
        short_payout_addr=s_addr,
        oracle_xonly_hex=o_pub.hex(),
        long_collateral_sats=50_000_000,
        short_collateral_sats=50_000_000,
        entry_price_int=365000,
        leverage=10,
        fee_sats=10_000,
        csv_blocks=144,
        num_buckets=9,
    )
    att = sign_oracle_bucket(c, 6, o_sec)
    txid_s, raw_s = build_csfs_ctv_settlement_tx(
        contract=c, funding_txid="11" * 32, funding_vout=0, bucket_idx=6, oracle_sig64_hex=att["oracle_sig64"]
    )
    txid_r, raw_r = build_mutual_csv_ctv_refund_tx(contract=c, funding_txid="11" * 32, funding_vout=0)
    assert len(txid_s) == 64 and len(txid_r) == 64 and not c["operator_key_present"]
    print(f"covenant_perp SELF-TEST PASS: addr={c['address']} | csfs_ctv_txid={txid_s[:16]}.. ({len(raw_s)//2}B) | csv_ctv_refund={txid_r[:16]}.. ({len(raw_r)//2}B)")


if __name__ == "__main__":
    self_test()
