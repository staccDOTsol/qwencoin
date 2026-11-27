#!/usr/bin/env python3
"""Non-Custodial Taproot 2-of-2 + CSV Unilateral Escape Hatch for Bitcoin, Qwencoin & Hashfun L1s.

Works TODAY on Bitcoin Mainnet (zero soft-fork required), Qwencoin Mainnet, and all 9 Hashfun peg chains.

Taproot Output Structure (BIP341 + BIP342 + BIP327 KeyAgg):
  - Internal key P_int: BIP327 MuSig2 KeyAgg(P_trader, P_vault) — cooperative 2-of-2 key-path (111 vB).
  - Tapscript Tree (2 leaves, leaf_version = 0xc0):
      * Leaf 0 (Unilateral Trader Escape Hatch — 100% NON-CUSTODIAL):
            <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP <P_trader_xonly32> OP_CHECKSIG
        If the operator or pod disappears, once `csv_blocks` confirmations elapse, the trader
        unilaterally sweeps 100% on L1 using ONLY their own BIP340 key + control block.
        The operator is NOT in Leaf 0 and CANNOT spend Leaf 0 or Key-Path alone.
      * Leaf 1 (1-Round Cooperative 2-of-2 Withdrawal / Pre-Signed Settlement CET):
            <P_trader_xonly32> OP_CHECKSIG <P_vault_xonly32> OP_CHECKSIGADD OP_2 OP_EQUAL
        Trader signs exact withdrawal/settlement outputs in 1 offline round in the browser
        (`trader_sig64` commits via BIP342 `sha_outputs` to exact destination & amount);
        cold local Mac signer verifies `trader_sig64`, adds `vault_sig64`, and broadcasts on L1.
        Operator CANNOT redirect or alter destination/amount!

Output Key:
  Q = even_y(P_int) + tagged_hash("TapTweak", P_int.x || merkle_root) * G
  Address = Bech32m(hrp, witness_v1, Q.x)   -> bc1p... / xau1p... / usd1p...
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

from exchange_engine import _PureBIP340, _SECP_G, _SECP_N, _SECP_P, _lift_x, _padd, _pmul, _thash  # noqa: E402
from exchange_vault import _compress_point, asset_hrp, segwit_v1_encode  # noqa: E402

LEAF_VERSION_TAPSCRIPT = 0xC0

# Default BIP68 relative CSV locktime in blocks per chain
DEFAULT_CSV_BLOCKS: Dict[str, int] = {
    "BTC": 1008,   # ~7 days on Bitcoin Mainnet (144 blocks/day)
    "QWEN": 144,   # ~2 hours on Qwencoin Mainnet (~50s/block)
}


def dsha256(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def varint(n: int) -> bytes:
    if n < 0xFD:
        return bytes([n])
    if n <= 0xFFFF:
        return b"\xfd" + struct.pack("<H", n)
    if n <= 0xFFFFFFFF:
        return b"\xfe" + struct.pack("<I", n)
    return b"\xff" + struct.pack("<Q", n)


def encode_script_num(n: int) -> bytes:
    """Minimal Bitcoin CScriptNum push (BIP62 / MINIMALDATA compliant)."""
    if n < 0:
        raise ValueError("negative script num unsupported for CSV")
    if n == 0:
        return b"\x00"  # OP_0
    if 1 <= n <= 16:
        return bytes([0x50 + n])  # OP_1..OP_16
    out = bytearray()
    v = n
    while v > 0:
        out.append(v & 0xFF)
        v >>= 8
    if out[-1] & 0x80:
        out.append(0x00)
    return bytes([len(out)]) + bytes(out)


def default_csv_for_asset(asset: str) -> int:
    a = asset.strip().upper()
    return DEFAULT_CSV_BLOCKS.get(a, 144)


# ------------------------------------------------------------------ BIP327 MuSig2 KeyAgg (2-of-2 Internal Key)
def musig2_keyagg_2of2(pub_a_xonly32: bytes, pub_b_xonly32: bytes) -> Tuple[int, int]:
    """Deterministic BIP327 KeyAgg over two 32-byte x-only pubkeys (lifted to even Y, sorted lexicographically)."""
    if len(pub_a_xonly32) != 32 or len(pub_b_xonly32) != 32:
        raise ValueError("x-only pubkeys must be 32 bytes")
    pa = b"\x02" + pub_a_xonly32
    pb = b"\x02" + pub_b_xonly32
    pks = sorted([pa, pb])
    L = _thash("KeyAgg list", pks[0] + pks[1])
    second = pks[1] if pks[1] != pks[0] else b""

    def coeff(pk: bytes) -> int:
        if pk == second:
            return 1
        return int.from_bytes(_thash("KeyAgg coefficient", L + pk), "big") % _SECP_N

    pt0 = _lift_x(pks[0][1:])
    pt1 = _lift_x(pks[1][1:])
    if pt0 is None or pt1 is None:
        raise ValueError("invalid x-only pubkey point")
    agg = _padd(_pmul(coeff(pks[0]), pt0), _pmul(coeff(pks[1]), pt1))
    if agg is None:
        raise ValueError("degenerate MuSig2 KeyAgg point")
    return agg


# ------------------------------------------------------------------ BIP341 / BIP342 Script Tree Builders
def build_leaf0_csv_escape_script(trader_xonly32: bytes, csv_blocks: int) -> bytes:
    """Leaf 0: <csv_blocks> OP_CHECKSEQUENCEVERIFY (0xb2) OP_DROP (0x75) <32B trader_xonly> OP_CHECKSIG (0xac)."""
    if len(trader_xonly32) != 32:
        raise ValueError("trader_xonly must be 32 bytes")
    if not (1 <= int(csv_blocks) <= 0xFFFF):
        raise ValueError("csv_blocks must be in 1..65535")
    return encode_script_num(int(csv_blocks)) + b"\xb2\x75\x20" + trader_xonly32 + b"\xac"


def build_leaf1_coop_2of2_script(trader_xonly32: bytes, vault_xonly32: bytes) -> bytes:
    """Leaf 1: <32B trader_xonly> OP_CHECKSIG (0xac) <32B vault_xonly> OP_CHECKSIGADD (0xba) OP_2 (0x52) OP_EQUAL (0x87)."""
    if len(trader_xonly32) != 32 or len(vault_xonly32) != 32:
        raise ValueError("xonly pubkeys must be 32 bytes")
    return b"\x20" + trader_xonly32 + b"\xac\x20" + vault_xonly32 + b"\xba\x52\x87"


def tapleaf_hash(script: bytes, leaf_version: int = LEAF_VERSION_TAPSCRIPT) -> bytes:
    return _thash("TapLeaf", bytes([leaf_version]) + varint(len(script)) + script)


def tapbranch_hash(h0: bytes, h1: bytes) -> bytes:
    return _thash("TapBranch", (h0 + h1) if h0 <= h1 else (h1 + h0))


def build_nc_taproot_vault(
    trader_xonly_hex: str,
    vault_xonly_hex: str,
    asset: str = "BTC",
    csv_blocks: Optional[int] = None,
) -> dict:
    """Construct a complete non-custodial 2-of-2 + CSV Taproot vault descriptor & address.
    Requires ZERO private keys (100% watch-only derivable on pod AND independently verifiable by trader!).
    """
    a = asset.strip().upper()
    csv = int(csv_blocks) if csv_blocks is not None else default_csv_for_asset(a)
    t_x = bytes.fromhex(trader_xonly_hex.strip().lower())
    v_x = bytes.fromhex(vault_xonly_hex.strip().lower())
    if len(t_x) != 32 or len(v_x) != 32:
        raise ValueError("trader and vault x-only pubkeys must be 64-hex (32 bytes)")

    # Internal key = BIP327 MuSig2 2-of-2 KeyAgg(trader, vault)
    p_int = musig2_keyagg_2of2(t_x, v_x)
    p_int_even = (p_int[0], p_int[1] if (p_int[1] & 1) == 0 else _SECP_P - p_int[1])
    p_int_x = p_int_even[0].to_bytes(32, "big")

    # 2-leaf Tapscript Merkle tree
    leaf0 = build_leaf0_csv_escape_script(t_x, csv)
    leaf1 = build_leaf1_coop_2of2_script(t_x, v_x)
    lh0 = tapleaf_hash(leaf0)
    lh1 = tapleaf_hash(leaf1)
    merkle_root = tapbranch_hash(lh0, lh1)

    # BIP341 output key Q = even_y(P_int) + tagged_hash("TapTweak", P_int.x || merkle_root) * G
    tweak_int = int.from_bytes(_thash("TapTweak", p_int_x + merkle_root), "big") % _SECP_N
    q_pt = _padd(p_int_even, _pmul(tweak_int, _SECP_G))
    if q_pt is None:
        raise ValueError("degenerate Taproot tweak")
    q_x = q_pt[0].to_bytes(32, "big")
    q_parity = q_pt[1] & 1

    # Control blocks (65 bytes each: 1B version|parity + 32B internal_x + 32B sibling_hash)
    cb0 = bytes([LEAF_VERSION_TAPSCRIPT | q_parity]) + p_int_x + lh1
    cb1 = bytes([LEAF_VERSION_TAPSCRIPT | q_parity]) + p_int_x + lh0

    hrp = asset_hrp(a)
    addr = segwit_v1_encode(hrp, q_x)
    spk = b"\x51\x20" + q_x

    return {
        "schema": "qwencoin-nc-taproot-vault/1",
        "custody_mode": "non-custodial-2of2-musig2-plus-csv-escape",
        "asset": a,
        "network": "mainnet",
        "address": addr,
        "script_pubkey": spk.hex(),
        "output_xonly": q_x.hex(),
        "output_parity": q_parity,
        "internal_xonly": p_int_x.hex(),
        "trader_xonly": t_x.hex(),
        "vault_xonly": v_x.hex(),
        "csv_blocks": csv,
        "merkle_root": merkle_root.hex(),
        "leaf0_escape": {
            "role": "unilateral-trader-csv-escape-hatch",
            "script_hex": leaf0.hex(),
            "leaf_hash": lh0.hex(),
            "control_block_hex": cb0.hex(),
        },
        "leaf1_coop": {
            "role": "cooperative-2of2-checksigadd-withdraw-and-cet",
            "script_hex": leaf1.hex(),
            "leaf_hash": lh1.hex(),
            "control_block_hex": cb1.hex(),
        },
        "bip21_scheme": "bitcoin" if a == "BTC" else a.lower(),
        "min_confs": 1 if a == "BTC" else 2,
    }


# ------------------------------------------------------------------ BIP342 Tapscript Sighash & Spending Builders
def bip342_tapscript_sighash(
    *,
    inputs: List[dict],
    outputs: List[Tuple[bytes, int]],
    input_index: int,
    leaf_script: bytes,
    locktime: int = 0,
    version: int = 2,
) -> bytes:
    """Exact BIP342 Tapscript SIGHASH_DEFAULT (0x00) digest for `input_index`.
    Each input dict must have: {"txid": hex, "vout": int, "value": sats, "script_pubkey": bytes|hex, "sequence": int}.
    """
    ver_b = struct.pack("<I", int(version))
    lt_b = struct.pack("<I", int(locktime))
    outpoints = b"".join(bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"])) for inp in inputs)
    amounts = b"".join(struct.pack("<Q", int(inp["value"])) for inp in inputs)
    spks_ser = b"".join(
        varint(len(sp)) + sp
        for sp in (bytes.fromhex(i["script_pubkey"]) if isinstance(i["script_pubkey"], str) else bytes(i["script_pubkey"]) for i in inputs)
    )
    seqs = b"".join(struct.pack("<I", int(inp["sequence"])) for inp in inputs)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)

    sha_prevouts = hashlib.sha256(outpoints).digest()
    sha_amounts = hashlib.sha256(amounts).digest()
    sha_spks = hashlib.sha256(spks_ser).digest()
    sha_seqs = hashlib.sha256(seqs).digest()
    sha_outs = hashlib.sha256(outs_ser).digest()

    lh = tapleaf_hash(leaf_script)
    sigmsg = (
        b"\x00"            # epoch = 0
        + b"\x00"          # hash_type = SIGHASH_DEFAULT
        + ver_b
        + lt_b
        + sha_prevouts
        + sha_amounts
        + sha_spks
        + sha_seqs
        + sha_outs
        + b"\x02"          # spend_type = 0x02 (Tapscript ext_flag=1, no annex)
        + struct.pack("<I", int(input_index))
        + lh               # 32B tapleaf hash
        + b"\x00"          # key_version = 0
        + b"\xff\xff\xff\xff"  # codesep_pos = 0xFFFFFFFF
    )
    return _thash("TapSighash", sigmsg)


def _serialize_tapscript_tx(
    inputs: List[dict],
    outputs: List[Tuple[bytes, int]],
    witnesses: List[List[bytes]],
    locktime: int = 0,
    version: int = 2,
) -> Tuple[str, str]:
    ver_b = struct.pack("<I", int(version))
    lt_b = struct.pack("<I", int(locktime))
    tx_ins = varint(len(inputs)) + b"".join(
        bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"])) + b"\x00" + struct.pack("<I", int(inp["sequence"]))
        for inp in inputs
    )
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)
    tx_outs = varint(len(outputs)) + outs_ser
    legacy = ver_b + tx_ins + tx_outs + lt_b
    txid = dsha256(legacy)[::-1].hex()
    wit_ser = b"".join(
        varint(len(stack)) + b"".join(varint(len(item)) + item for item in stack)
        for stack in witnesses
    )
    segwit = ver_b + b"\x00\x01" + tx_ins + tx_outs + wit_ser + lt_b
    return txid, segwit.hex()


def build_unilateral_csv_escape_tx(
    *,
    vault_desc: dict,
    utxos: List[dict],
    dest_spk: bytes,
    fee_sats: int,
    trader_sec32: bytes,
) -> Tuple[str, str]:
    """Build & sign a 100% unilateral Leaf 0 CSV escape-hatch tx (ZERO operator involvement!).
    Each utxo: {"txid": hex, "vout": int, "value": sats}.
    """
    csv_blocks = int(vault_desc["csv_blocks"])
    spk_bytes = bytes.fromhex(vault_desc["script_pubkey"])
    leaf0 = bytes.fromhex(vault_desc["leaf0_escape"]["script_hex"])
    cb0 = bytes.fromhex(vault_desc["leaf0_escape"]["control_block_hex"])

    inputs = [
        {"txid": u["txid"], "vout": int(u["vout"]), "value": int(u["value"]), "script_pubkey": spk_bytes, "sequence": csv_blocks}
        for u in utxos
    ]
    total_in = sum(i["value"] for i in inputs)
    out_val = total_in - int(fee_sats)
    if out_val <= 546:
        raise ValueError(f"escape output {out_val} <= dust (546 sats)")
    outputs = [(dest_spk, out_val)]

    witnesses: List[List[bytes]] = []
    for idx in range(len(inputs)):
        sh = bip342_tapscript_sighash(inputs=inputs, outputs=outputs, input_index=idx, leaf_script=leaf0)
        sig64 = _PureBIP340.sign_schnorr(trader_sec32, sh, b"\x00" * 32)
        witnesses.append([sig64, leaf0, cb0])
    return _serialize_tapscript_tx(inputs, outputs, witnesses)


def sign_coop_leaf1_trader(
    *,
    vault_desc: dict,
    utxos: List[dict],
    outputs: List[Tuple[bytes, int]],
    trader_sec32: bytes,
) -> List[str]:
    """Round 1 (Trader browser/CLI): sign exact Leaf 1 cooperative 2-of-2 outputs.
    Returns list of 64-byte hex signatures (one per input). Operator CANNOT alter outputs!
    """
    spk_bytes = bytes.fromhex(vault_desc["script_pubkey"])
    leaf1 = bytes.fromhex(vault_desc["leaf1_coop"]["script_hex"])
    inputs = [
        {"txid": u["txid"], "vout": int(u["vout"]), "value": int(u["value"]), "script_pubkey": spk_bytes, "sequence": 0xFFFFFFFD}
        for u in utxos
    ]
    sigs: List[str] = []
    for idx in range(len(inputs)):
        sh = bip342_tapscript_sighash(inputs=inputs, outputs=outputs, input_index=idx, leaf_script=leaf1)
        sig64 = _PureBIP340.sign_schnorr(trader_sec32, sh, b"\x00" * 32)
        sigs.append(sig64.hex())
    return sigs


def bip340_verify_xonly(pub32: bytes, msg32: bytes, sig64: bytes) -> bool:
    if len(pub32) != 32 or len(msg32) != 32 or len(sig64) != 64:
        return False
    P = _lift_x(pub32)
    if P is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e = int.from_bytes(_thash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % _SECP_N
    R = _padd(_pmul(s, _SECP_G), _pmul((_SECP_N - e) % _SECP_N, P))
    return R is not None and (R[1] & 1) == 0 and R[0] == r


def finalize_coop_leaf1_vault(
    *,
    vault_desc: dict,
    utxos: List[dict],
    outputs: List[Tuple[bytes, int]],
    trader_sigs_hex: List[str],
    vault_sec32: bytes,
) -> Tuple[str, str]:
    """Round 2 (Cold Local Mac Signer): verify trader's BIP340 sigs over exact outputs,
    add vault's BIP340 sigs, and assemble the final broadcast-ready Leaf 1 2-of-2 Tapscript tx!
    Witness stack order (bottom -> top): [vault_sig64, trader_sig64, leaf1_script, control_block1].
    """
    if len(trader_sigs_hex) != len(utxos):
        raise ValueError("trader signature count mismatch")
    spk_bytes = bytes.fromhex(vault_desc["script_pubkey"])
    leaf1 = bytes.fromhex(vault_desc["leaf1_coop"]["script_hex"])
    cb1 = bytes.fromhex(vault_desc["leaf1_coop"]["control_block_hex"])
    trader_pub = bytes.fromhex(vault_desc["trader_xonly"])
    inputs = [
        {"txid": u["txid"], "vout": int(u["vout"]), "value": int(u["value"]), "script_pubkey": spk_bytes, "sequence": 0xFFFFFFFD}
        for u in utxos
    ]
    witnesses: List[List[bytes]] = []
    for idx in range(len(inputs)):
        sh = bip342_tapscript_sighash(inputs=inputs, outputs=outputs, input_index=idx, leaf_script=leaf1)
        t_sig = bytes.fromhex(trader_sigs_hex[idx])
        if len(t_sig) != 64 or not bip340_verify_xonly(trader_pub, sh, t_sig):
            raise ValueError(f"invalid trader BIP340 signature on input {idx}")
        v_sig = _PureBIP340.sign_schnorr(vault_sec32, sh, b"\x00" * 32)
        # Stack LIFO: trader_sig is popped FIRST by <trader> OP_CHECKSIG, then vault_sig by <vault> OP_CHECKSIGADD
        witnesses.append([v_sig, t_sig, leaf1, cb1])
    return _serialize_tapscript_tx(inputs, outputs, witnesses)


def self_test() -> None:
    t_sec = hashlib.sha256(b"nc-test-trader-key").digest()
    v_sec = hashlib.sha256(b"nc-test-vault-key").digest()
    t_pub, _ = _PureBIP340.compute_xonly_pubkey(t_sec)
    v_pub, _ = _PureBIP340.compute_xonly_pubkey(v_sec)

    desc = build_nc_taproot_vault(t_pub.hex(), v_pub.hex(), asset="BTC", csv_blocks=1008)
    assert desc["address"].startswith("bc1p") and len(desc["script_pubkey"]) == 68
    utxos = [{"txid": "aa" * 32, "vout": 0, "value": 100_000}]
    dest_spk = bytes.fromhex(desc["script_pubkey"])

    # Test Leaf 0 unilateral CSV escape hatch
    txid0, raw0 = build_unilateral_csv_escape_tx(vault_desc=desc, utxos=utxos, dest_spk=dest_spk, fee_sats=500, trader_sec32=t_sec)
    assert len(txid0) == 64 and raw0.startswith("020000000001")

    # Test Leaf 1 cooperative 2-of-2 OP_CHECKSIGADD spend
    outs1 = [(dest_spk, 99_500)]
    t_sigs = sign_coop_leaf1_trader(vault_desc=desc, utxos=utxos, outputs=outs1, trader_sec32=t_sec)
    txid1, raw1 = finalize_coop_leaf1_vault(vault_desc=desc, utxos=utxos, outputs=outs1, trader_sigs_hex=t_sigs, vault_sec32=v_sec)
    assert len(txid1) == 64 and raw1.startswith("020000000001")
    print(f"taproot_nc SELF-TEST PASS: addr={desc['address']} | leaf0_csv_txid={txid0[:16]}.. ({len(raw0)//2}B) | leaf1_2of2_txid={txid1[:16]}.. ({len(raw1)//2}B)")


if __name__ == "__main__":
    self_test()
