#!/usr/bin/env python3
"""Cold-Key Local-Mac SegWit v0 Mainnet L1 Withdrawal Signer & Broadcaster.

Security architecture (ZERO Bitcoin private keys on the rented pod):
  - The rented pod ONLY holds the watch-only compressed public key (`run/exchange-vault.pub`).
  - Your local Mac holds the cold master secret (`~/.qwencoin` / `/Users/stacc/qwencoin/run/exchange-vault-cold.key`, 0600).
  - Every trader's deposit address is derived via EC public-key tweak:
      P_child = P_master + tweak * G
    whose spending private key exists ONLY on this local Mac:
      d_child = (d_master + tweak) mod n
  - This daemon polls queued withdrawals from the pod (`GET /api/v1/admin/withdrawals`
    authenticated with the operator `.cookie` token over SSH/HTTPS), locates real confirmed
    mainnet UTXOs across derived vault addresses, builds a real BIP143 SegWit v0 (P2WPKH)
    transaction, signs every input with deterministic RFC6979 low-S ECDSA, broadcasts to
    Bitcoin Mainnet (mempool.space / blockstream.info) or local qwencoind/hashfund RPC,
    and confirms the real on-chain `txid` back to the pod (`POST /api/v1/admin/withdraw_confirm`).

Usage:
  python3 tools/vault_signer.py --self-test
  python3 tools/vault_signer.py --init-cold-key --key /Users/stacc/qwencoin/run/exchange-vault-cold.key
  python3 tools/vault_signer.py --url https://aichat.fyi --key /Users/stacc/qwencoin/run/exchange-vault-cold.key --admin-token <tok>
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import signal
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
TOOLS_DIR = Path(__file__).resolve().parent
for _p in (str(ROOT), str(TOOLS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import net  # noqa: E402
from exchange_engine import _PureBIP340, _SECP_G, _SECP_N, _SECP_P, _padd, _pmul, _thash  # noqa: E402
from exchange_vault import (  # noqa: E402
    HASHFUN_ASSETS,
    _B32_CHARSET,
    _b32_hrp_expand,
    _b32_polymod,
    _compress_point,
    asset_hrp,
    derive_child_privkey,
    derive_child_taproot_privkey,
    hash160,
    segwit_v0_encode,
    segwit_v1_encode,
    taproot_output_point,
)

UA = "qwencoin-vault-signer/1"
_SPENT_OUTPOINTS: set = set()  # {(asset, txid, vout)} already spent in-flight by this signer or mempool


def log(*args) -> None:
    print(time.strftime("%H:%M:%S"), "vault_signer:", *args, flush=True)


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


# ------------------------------------------------------------------ Bech32 / Bech32m / Base58 Address -> ScriptPubKey
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _bech32_decode(addr: str) -> Tuple[Optional[str], Optional[int], Optional[bytes]]:
    if any(ord(x) < 33 or ord(x) > 126 for x in addr):
        return None, None, None
    lo = addr.lower()
    pos = lo.rfind("1")
    if pos < 1 or pos + 7 > len(lo) or len(lo) > 90:
        return None, None, None
    hrp, data_part = lo[:pos], lo[pos + 1:]
    try:
        vals = [_B32_CHARSET.index(c) for c in data_part]
    except ValueError:
        return None, None, None
    chk = _b32_polymod(_b32_hrp_expand(hrp) + vals)
    if chk not in (1, 0x2BC830A3):
        return None, None, None
    witver = vals[0]
    acc, bits, out = 0, 0, bytearray()
    for v in vals[1:-6]:
        acc = (acc << 5) | v
        bits += 5
        while bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 0xFF)
    if bits >= 5 or ((acc << (8 - bits)) & 0xFF):
        return None, None, None
    return hrp, witver, bytes(out)


def _b58check_decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    raw = b"\x00" * (len(s) - len(s.lstrip("1"))) + raw.lstrip(b"\x00")
    data, check = raw[:-4], raw[-4:]
    if dsha256(data)[:4] != check:
        raise ValueError("invalid base58check checksum")
    return data


def address_to_script_pubkey(addr: str) -> bytes:
    """Convert any SegWit v0/v1 (bc1q/bc1p/xau1q/...) or legacy Base58 (1.../3...) address to scriptPubKey."""
    addr = addr.strip()
    hrp, witver, prog = _bech32_decode(addr)
    if hrp is not None and witver is not None and prog is not None:
        op_ver = 0x00 if witver == 0 else (0x50 + witver)
        return bytes([op_ver, len(prog)]) + prog
    raw = _b58check_decode(addr)
    if len(raw) != 21:
        raise ValueError("unsupported address length")
    ver, h = raw[0], raw[1:]
    if ver == 0x00:  # P2PKH
        return b"\x76\xa9\x14" + h + b"\x88\xac"
    if ver == 0x05:  # P2SH
        return b"\xa9\x14" + h + b"\x87"
    raise ValueError(f"unsupported base58 version {ver}")


# ------------------------------------------------------------------ Deterministic RFC6979 Low-S ECDSA + DER
def _rfc6979_k(priv_int: int, msg_hash: bytes) -> int:
    x = priv_int.to_bytes(32, "big")
    h1 = (int.from_bytes(msg_hash, "big") % _SECP_N).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        cand = int.from_bytes(v, "big")
        if 1 <= cand < _SECP_N:
            return cand
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _der_int(n: int) -> bytes:
    b = n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return bytes([0x02, len(b)]) + b


def ecdsa_sign_der_low_s(priv32: bytes, sighash32: bytes) -> bytes:
    d = int.from_bytes(priv32, "big")
    z = int.from_bytes(sighash32, "big") % _SECP_N
    k = _rfc6979_k(d, sighash32)
    rx, _ = _pmul(k, _SECP_G)
    r = rx % _SECP_N
    if r == 0:
        raise ValueError("r == 0")
    s = (pow(k, -1, _SECP_N) * (z + r * d)) % _SECP_N
    if s == 0:
        raise ValueError("s == 0")
    # Enforce BIP62 / BIP146 canonical low-S
    if s > _SECP_N // 2:
        s = _SECP_N - s
    body = _der_int(r) + _der_int(s)
    return bytes([0x30, len(body)]) + body


def ecdsa_verify_der(comp_pub33: bytes, der_sig: bytes, sighash32: bytes) -> bool:
    from exchange_vault import _decompress_pubkey
    if len(der_sig) < 8 or der_sig[0] != 0x30:
        return False
    idx = 2
    if der_sig[idx] != 0x02:
        return False
    rlen = der_sig[idx + 1]
    r = int.from_bytes(der_sig[idx + 2:idx + 2 + rlen], "big")
    idx += 2 + rlen
    if der_sig[idx] != 0x02:
        return False
    slen = der_sig[idx + 1]
    s = int.from_bytes(der_sig[idx + 2:idx + 2 + slen], "big")
    if not (1 <= r < _SECP_N and 1 <= s <= _SECP_N // 2):
        return False
    z = int.from_bytes(sighash32, "big") % _SECP_N
    w = pow(s, -1, _SECP_N)
    u1, u2 = (z * w) % _SECP_N, (r * w) % _SECP_N
    pt = _padd(_pmul(u1, _SECP_G), _pmul(u2, _decompress_pubkey(comp_pub33)))
    return pt is not None and (pt[0] % _SECP_N) == r


# ------------------------------------------------------------------ BIP143 (P2WPKH) + BIP341 (Taproot P2TR) Transaction Builder
def derive_master_taproot_privkey(master_sec: bytes) -> bytes:
    d_int = int.from_bytes(master_sec, "big")
    p_int = _pmul(d_int, _SECP_G)
    d_even = d_int if (p_int[1] & 1) == 0 else (_SECP_N - d_int)
    t = int.from_bytes(_thash("TapTweak", p_int[0].to_bytes(32, "big")), "big") % _SECP_N
    return ((d_even + t) % _SECP_N).to_bytes(32, "big")


def master_taproot_spk_and_addr(master_sec: bytes, hrp: str = "bc") -> Tuple[bytes, str]:
    p_master = _pmul(int.from_bytes(master_sec, "big"), _SECP_G)
    q = taproot_output_point(p_master)
    xonly = q[0].to_bytes(32, "big")
    return b"\x51\x20" + xonly, segwit_v1_encode(hrp, xonly)


def _input_spk(inp: dict) -> bytes:
    if inp.get("script_pubkey"):
        sp = inp["script_pubkey"]
        return bytes.fromhex(sp) if isinstance(sp, str) else bytes(sp)
    st = inp.get("script_type", "p2wpkh")
    d = int.from_bytes(inp["priv32"], "big")
    pt = _pmul(d, _SECP_G)
    if st == "p2tr":
        return b"\x51\x20" + pt[0].to_bytes(32, "big")
    return b"\x00\x14" + hash160(_compress_point(pt))


def build_signed_segwit_tx(
    inputs: List[dict],
    outputs: List[Tuple[bytes, int]],
    locktime: int = 0,
) -> Tuple[str, str]:
    """Build & sign a real SegWit transaction supporting BOTH:
      - BIP341 Taproot key-path (`script_type="p2tr"`, BIP340 Schnorr, SIGHASH_DEFAULT 0x00)
      - BIP143 SegWit v0 (`script_type="p2wpkh"`, RFC6979 low-S ECDSA, SIGHASH_ALL 0x01)
    Even mixed P2TR + P2WPKH inputs in the same transaction are handled identically to Bitcoin Core.
    Each input dict: {"txid": hex, "vout": int, "value": sats, "priv32": bytes, "script_type": "p2tr"|"p2wpkh"}.
    Returns (txid_hex, raw_tx_hex).
    """
    version = struct.pack("<I", 2)
    lt_bytes = struct.pack("<I", locktime)
    seq_bytes = struct.pack("<I", 0xFFFFFFFD)  # RBF-signaling standard sequence

    outpoints = b"".join(bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"])) for inp in inputs)
    seqs = seq_bytes * len(inputs)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)
    inp_spks = [_input_spk(inp) for inp in inputs]

    # BIP143 double-SHA256 digests (for P2WPKH inputs)
    hash_prevouts_143 = dsha256(outpoints)
    hash_sequence_143 = dsha256(seqs)
    hash_outputs_143 = dsha256(outs_ser)

    # BIP341 single-SHA256 digests (for P2TR Taproot inputs)
    sha_prevouts_341 = hashlib.sha256(outpoints).digest()
    sha_amounts_341 = hashlib.sha256(b"".join(struct.pack("<Q", int(inp["value"])) for inp in inputs)).digest()
    sha_spks_341 = hashlib.sha256(b"".join(varint(len(spk)) + spk for spk in inp_spks)).digest()
    sha_sequences_341 = hashlib.sha256(seqs).digest()
    sha_outputs_341 = hashlib.sha256(outs_ser).digest()

    witnesses: List[bytes] = []
    for idx, inp in enumerate(inputs):
        priv32 = inp["priv32"]
        st = inp.get("script_type") or ("p2tr" if inp_spks[idx].startswith(b"\x51\x20") else "p2wpkh")
        if st == "p2tr":
            sigmsg = (
                b"\x00"  # epoch
                + b"\x00"  # hash_type = SIGHASH_DEFAULT
                + version
                + lt_bytes
                + sha_prevouts_341
                + sha_amounts_341
                + sha_spks_341
                + sha_sequences_341
                + sha_outputs_341
                + b"\x00"  # spend_type = key-path, no annex
                + struct.pack("<I", idx)
            )
            sighash = _thash("TapSighash", sigmsg)
            sig64 = _PureBIP340.sign_schnorr(priv32, sighash, b"\x00" * 32)
            assert len(sig64) == 64, "bad BIP340 sig len"
            witnesses.append(b"\x01\x40" + sig64)
        else:
            d = int.from_bytes(priv32, "big")
            comp_pub = _compress_point(_pmul(d, _SECP_G))
            pkh = hash160(comp_pub)
            script_code = b"\x19\x76\xa9\x14" + pkh + b"\x88\xac"
            outpoint = bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"]))
            preimage = (
                version
                + hash_prevouts_143
                + hash_sequence_143
                + outpoint
                + script_code
                + struct.pack("<Q", int(inp["value"]))
                + seq_bytes
                + hash_outputs_143
                + lt_bytes
                + struct.pack("<I", 1)  # SIGHASH_ALL
            )
            sighash = dsha256(preimage)
            sig_der = ecdsa_sign_der_low_s(priv32, sighash)
            assert ecdsa_verify_der(comp_pub, sig_der, sighash), "self-check ECDSA failed"
            sig_all = sig_der + b"\x01"
            witnesses.append(b"\x02" + varint(len(sig_all)) + sig_all + varint(len(comp_pub)) + comp_pub)

    tx_ins = varint(len(inputs)) + b"".join(
        bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"])) + b"\x00" + seq_bytes
        for inp in inputs
    )
    tx_outs = varint(len(outputs)) + outs_ser
    legacy_ser = version + tx_ins + tx_outs + lt_bytes
    txid = dsha256(legacy_ser)[::-1].hex()
    segwit_ser = version + b"\x00\x01" + tx_ins + tx_outs + b"".join(witnesses) + lt_bytes
    return txid, segwit_ser.hex()


# Backward-compatible alias
build_signed_p2wpkh_tx = build_signed_segwit_tx


# ------------------------------------------------------------------ Cold Key Helpers & L1 Mainnet Broadcaster
def load_or_init_cold_key(path: Path) -> Tuple[bytes, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        raw = path.read_text().strip()
        if len(raw) == 64:
            sec = bytes.fromhex(raw)
        else:
            raise ValueError(f"invalid cold key file {path}")
    else:
        sec = secrets.token_bytes(32)
        path.write_text(sec.hex() + "\n")
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    pub33 = _compress_point(_pmul(int.from_bytes(sec, "big"), _SECP_G)).hex()
    return sec, pub33


def _http_json(url: str, *, method: str = "GET", body: bytes | None = None, headers: Optional[dict] = None, timeout: float = 12.0):
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "replace").strip()
        try:
            return json.loads(raw)
        except ValueError:
            return raw


def broadcast_btc_raw_tx(raw_hex: str) -> str:
    last_err = ""
    for base in ("https://mempool.space/api", "https://blockstream.info/api"):
        try:
            req = urllib.request.Request(
                f"{base}/tx",
                data=raw_hex.encode("ascii"),
                headers={"User-Agent": UA, "Content-Type": "text/plain"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15.0) as r:
                txid = r.read().decode("utf-8", "replace").strip()
                if len(txid) == 64:
                    return txid
        except Exception as ex:
            last_err = f"{base}: {ex}"
    raise RuntimeError(f"BTC mainnet broadcast failed ({last_err})")


def _vault_targets_for_asset(master_sec: bytes, asset: str, derived_records: List[dict]) -> Dict[str, Tuple[bytes, str]]:
    """Return {address: (spending_priv32, script_type)} across master + all derived Taproot (p2tr) & legacy (p2wpkh) addresses."""
    a = asset.upper()
    hrp = asset_hrp(a)
    pub33 = _compress_point(_pmul(int.from_bytes(master_sec, "big"), _SECP_G))
    master_v0 = segwit_v0_encode(hrp, hash160(pub33))
    _, master_tr = master_taproot_spk_and_addr(master_sec, hrp)
    targets: Dict[str, Tuple[bytes, str]] = {
        master_tr: (derive_master_taproot_privkey(master_sec), "p2tr"),
        master_v0: (master_sec, "p2wpkh"),
    }
    for rec in derived_records:
        if str(rec.get("asset") or "").upper() != a:
            continue
        acct = str(rec.get("account") or "").lower()
        if len(acct) != 64:
            continue
        # Always include BOTH Taproot (p2tr) and legacy (p2wpkh) derived addresses for each account
        priv_v0 = derive_child_privkey(master_sec, acct, a)
        p_int = _pmul(int.from_bytes(priv_v0, "big"), _SECP_G)
        addr_v0 = segwit_v0_encode(hrp, hash160(_compress_point(p_int)))
        q_tr = taproot_output_point(p_int)
        addr_tr = segwit_v1_encode(hrp, q_tr[0].to_bytes(32, "big"))
        targets[addr_tr] = (derive_child_taproot_privkey(master_sec, acct, a), "p2tr")
        targets[addr_v0] = (priv_v0, "p2wpkh")
    return targets


def collect_btc_vault_utxos(master_sec: bytes, derived_records: List[dict]) -> List[dict]:
    """Scan Bitcoin mainnet confirmed UTXOs across BOTH Taproot (bc1p...) and P2WPKH (bc1q...) vault addresses."""
    targets = _vault_targets_for_asset(master_sec, "BTC", derived_records)
    utxos: List[dict] = []
    for addr, (priv32, stype) in targets.items():
        for base in ("https://mempool.space/api", "https://blockstream.info/api"):
            try:
                rows = _http_json(f"{base}/address/{addr}/utxo", timeout=8.0)
                if isinstance(rows, list):
                    for u in rows:
                        if (u.get("status") or {}).get("confirmed") and int(u.get("value") or 0) > 546:
                            if ("BTC", u["txid"], int(u["vout"])) in _SPENT_OUTPOINTS:
                                continue
                            utxos.append({
                                "txid": u["txid"],
                                "vout": int(u["vout"]),
                                "value": int(u["value"]),
                                "priv32": priv32,
                                "script_type": stype,
                                "address": addr,
                            })
                    break
            except Exception:
                continue
    return utxos


def _mempool_spent_outpoints(asset: str) -> set:
    """Return {(txid, vout)} currently spent by unconfirmed mempool txs on local qwencoind/hashfund."""
    spent = set()
    try:
        if asset == "QWEN":
            mp = net.cli(1, "getrawmempool", "false", timeout=5) or []
            for tid in mp[:100]:
                tx = net.cli(1, "getrawtransaction", tid, "true", timeout=5) or {}
                for vi in tx.get("vin") or []:
                    if vi.get("txid") is not None and vi.get("vout") is not None:
                        spent.add((str(vi["txid"]), int(vi["vout"])))
        elif asset in HASHFUN_ASSETS:
            import fun
            mp = fun.rpc(asset, "getrawmempool", False, timeout=5) or []
            for tid in mp[:100]:
                tx = fun.rpc(asset, "getrawtransaction", tid, True, timeout=5) or {}
                for vi in tx.get("vin") or []:
                    if vi.get("txid") is not None and vi.get("vout") is not None:
                        spent.add((str(vi["txid"]), int(vi["vout"])))
    except Exception:
        pass
    return spent


def collect_local_vault_utxos(asset: str, master_sec: bytes, derived_records: List[dict]) -> List[dict]:
    """Scan local qwencoind (QWEN) or local hashfund (XAU..LANT) confirmed UTXOs across Taproot + P2WPKH vault addresses,
    excluding any outpoints already spent by unconfirmed mempool transactions."""
    a = asset.upper()
    targets = _vault_targets_for_asset(master_sec, a, derived_records)
    descs = [f"addr({addr})" for addr in targets]
    if not descs:
        return []
    mp_spent = _mempool_spent_outpoints(a)
    if a == "QWEN":
        res = net.cli(1, "scantxoutset", "start", json.dumps(descs), timeout=25)
    elif a in HASHFUN_ASSETS:
        import fun
        res = fun.rpc(a, "scantxoutset", "start", descs, timeout=25)
    else:
        return []
    utxos: List[dict] = []
    for u in (res or {}).get("unspents") or []:
        tid = str(u["txid"])
        vn = int(u["vout"])
        if (tid, vn) in mp_spent or (a, tid, vn) in _SPENT_OUTPOINTS:
            continue
        spk_hex = str(u.get("scriptPubKey") or "").lower()
        sats = int(round(float(u.get("amount") or 0) * 1e8))
        if sats <= 546:
            continue
        matched = None
        for addr, (priv32, stype) in targets.items():
            if address_to_script_pubkey(addr).hex() == spk_hex:
                matched = (addr, priv32, stype)
                break
        if matched:
            addr, priv32, stype = matched
            utxos.append({
                "txid": tid,
                "vout": vn,
                "value": sats,
                "priv32": priv32,
                "script_type": stype,
                "script_pubkey": spk_hex,
                "address": addr,
            })
    return utxos


def _spend_vault_utxos(utxos: List[dict], dest: str, amt: int, change_spk: bytes, sat_vb: int) -> Tuple[str, str, List[dict]]:
    sel, total_in = [], 0
    for u in sorted(utxos, key=lambda x: -x["value"]):
        sel.append(u)
        total_in += u["value"]
        est_vb = 11 + sum(58 if x.get("script_type") == "p2tr" else 68 for x in sel) + 2 * 43
        if total_in >= amt + est_vb * sat_vb:
            break
    fee = (11 + sum(58 if x.get("script_type") == "p2tr" else 68 for x in sel) + 2 * 43) * sat_vb
    if total_in < amt + fee:
        raise RuntimeError(f"vault confirmed UTXOs {total_in} < needed {amt + fee} sats")
    outs = [(address_to_script_pubkey(dest), amt)]
    change = total_in - amt - fee
    if change > 546:
        outs.append((change_spk, change))
    txid, raw_hex = build_signed_segwit_tx(sel, outs)
    return txid, raw_hex, sel


def process_withdrawals_once(base_url: str, admin_token: str, master_sec: bytes) -> dict:
    hdrs = {"X-Qwen-Admin": admin_token, "Content-Type": "application/json"}
    data = _http_json(f"{base_url.rstrip('/')}/api/v1/admin/withdrawals", headers=hdrs)
    pending = [w for w in (data.get("withdrawals") or []) if w.get("status") == "QUEUED_FOR_L1_BROADCAST"]
    derived = data.get("derived_addresses") or []
    if not pending:
        return {"pending": 0, "broadcast": 0}
    broadcast_n = 0
    for w in pending:
        wid = w["withdraw_id"]
        asset = str(w["asset"]).upper()
        amt = int(w["amount_sats"])
        dest = str(w["dest_addr"]).strip()
        try:
            change_spk, _ = master_taproot_spk_and_addr(master_sec, asset_hrp(asset))
            sel_used: List[dict] = []
            if w.get("custody_mode") == "p2tr_nc_leaf1_2of2":
                import taproot_nc as nc
                acct = str(w.get("account") or "").strip().lower()
                vdesc_in = w.get("vault_desc") or {}
                utxos_in = w.get("utxos") or []
                outs_in = w.get("outputs_spec") or []
                tsigs = w.get("trader_sigs_hex") or []
                if not utxos_in or not outs_in or len(tsigs) != len(utxos_in):
                    raise RuntimeError("incomplete non-custodial leaf1 payload")
                # Independently re-derive the vault child key & non-custodial Taproot scriptPubKey on the cold Mac!
                vault_child_sec = derive_child_privkey(master_sec, acct, asset)
                v_pub_x, _ = _PureBIP340.compute_xonly_pubkey(vault_child_sec)
                csv_b = int(vdesc_in.get("csv_blocks") or nc.default_csv_for_asset(asset))
                vdesc_local = nc.build_nc_taproot_vault(acct, v_pub_x.hex(), asset=asset, csv_blocks=csv_b)
                if vdesc_local["script_pubkey"] != str(vdesc_in.get("script_pubkey") or "").lower():
                    raise RuntimeError("vault_desc scriptPubKey mismatch — refusing untrusted descriptor")
                dest_spk = address_to_script_pubkey(dest)
                nc_spk = bytes.fromhex(vdesc_local["script_pubkey"])
                outputs_ser: List[Tuple[bytes, int]] = []
                paid_dest = 0
                for o in outs_in:
                    o_addr = str(o.get("addr") or "").strip()
                    o_sats = int(o.get("sats") or 0)
                    o_spk = address_to_script_pubkey(o_addr)
                    if o_spk == dest_spk:
                        paid_dest += o_sats
                    elif o_spk != nc_spk:
                        raise RuntimeError(f"unauthorized extra output address {o_addr} (must be dest or trader's own NC vault)")
                    outputs_ser.append((o_spk, o_sats))
                if paid_dest < amt:
                    raise RuntimeError(f"output to dest {paid_dest} < requested {amt}")
                _, raw_hex = nc.finalize_coop_leaf1_vault(
                    vault_desc=vdesc_local,
                    utxos=utxos_in,
                    outputs=outputs_ser,
                    trader_sigs_hex=tsigs,
                    vault_sec32=vault_child_sec,
                )
                sel_used = utxos_in
                if asset == "BTC":
                    live_txid = broadcast_btc_raw_tx(raw_hex)
                elif asset == "QWEN":
                    live_txid = str(net.cli(1, "sendrawtransaction", raw_hex, timeout=15)).strip()
                elif asset in HASHFUN_ASSETS:
                    import fun
                    live_txid = str(fun.rpc(asset, "sendrawtransaction", raw_hex, timeout=15)).strip()
                else:
                    raise RuntimeError(f"unsupported NC asset {asset}")
            elif asset == "BTC":
                utxos = collect_btc_vault_utxos(master_sec, derived)
                fee_info = _http_json("https://mempool.space/api/v1/fees/recommended", timeout=6.0)
                sat_vb = max(2, min(80, int((fee_info or {}).get("halfHourFee") or 5)))
                _, raw_hex, sel_used = _spend_vault_utxos(utxos, dest, amt, change_spk, sat_vb)
                live_txid = broadcast_btc_raw_tx(raw_hex)
            elif asset == "QWEN":
                utxos = collect_local_vault_utxos("QWEN", master_sec, derived)
                _, raw_hex, sel_used = _spend_vault_utxos(utxos, dest, amt, change_spk, sat_vb=2)
                live_txid = str(net.cli(1, "sendrawtransaction", raw_hex, timeout=15)).strip()
            elif asset in HASHFUN_ASSETS:
                import fun
                utxos = collect_local_vault_utxos(asset, master_sec, derived)
                _, raw_hex, sel_used = _spend_vault_utxos(utxos, dest, amt, change_spk, sat_vb=2)
                live_txid = str(fun.rpc(asset, "sendrawtransaction", raw_hex, timeout=15)).strip()
            else:
                log(f"skip unsupported withdrawal asset {asset} ({wid})")
                continue
            for u in sel_used:
                _SPENT_OUTPOINTS.add((asset, u["txid"], int(u["vout"])))
            conf_body = json.dumps({
                "withdraw_id": wid, "account": w["account"], "asset": asset,
                "amount_sats": amt, "txid": live_txid,
            }).encode("utf-8")
            _http_json(f"{base_url.rstrip('/')}/api/v1/admin/withdraw_confirm", method="POST", body=conf_body, headers=hdrs)
            broadcast_n += 1
            log(f"FINALIZED {asset} withdrawal {wid}: {amt} sats -> {dest} txid={live_txid}")
        except Exception as ex:
            log(f"withdrawal err {wid} ({asset}): {str(ex)[:160]}")
    return {"pending": len(pending), "broadcast": broadcast_n}


def self_test() -> None:
    from exchange_vault import _decompress_pubkey, derive_child_tweak
    master_sec = hashlib.sha256(b"cold-vault-self-test-master").digest()
    master_pub33 = _compress_point(_pmul(int.from_bytes(master_sec, "big"), _SECP_G))
    acct = hashlib.sha256(b"trader-pubkey").hexdigest()
    # 1. Verify watch-only public tweak == private child key derivation bit-for-bit (BOTH P2TR Taproot & P2WPKH)!
    p_child_watch = _padd(_decompress_pubkey(master_pub33), _pmul(derive_child_tweak(acct, "BTC"), _SECP_G))
    child_priv_v0 = derive_child_privkey(master_sec, acct, "BTC")
    p_child_priv = _pmul(int.from_bytes(child_priv_v0, "big"), _SECP_G)
    assert p_child_watch == p_child_priv, "watch-only vs private tweak mismatch!"

    q_watch = taproot_output_point(p_child_watch)
    child_priv_tr = derive_child_taproot_privkey(master_sec, acct, "BTC")
    q_priv = _pmul(int.from_bytes(child_priv_tr, "big"), _SECP_G)
    assert q_watch[0] == q_priv[0], "BIP86 Taproot watch-only vs cold privkey mismatch!"

    addr_tr = segwit_v1_encode("bc", q_watch[0].to_bytes(32, "big"))
    addr_v0 = segwit_v0_encode("bc", hash160(_compress_point(p_child_watch)))
    assert addr_tr.startswith("bc1p") and addr_v0.startswith("bc1q")

    # 2. Build & sign a MIXED BIP341 Taproot (P2TR) + BIP143 SegWit v0 (P2WPKH) tx!
    dest_tr_spk = address_to_script_pubkey(addr_tr)
    dest_v0_spk = address_to_script_pubkey(addr_v0)
    assert dest_tr_spk == b"\x51\x20" + q_watch[0].to_bytes(32, "big")
    txid, raw_hex = build_signed_segwit_tx(
        inputs=[
            {"txid": "11" * 32, "vout": 0, "value": 100_000, "priv32": child_priv_tr, "script_type": "p2tr"},
            {"txid": "22" * 32, "vout": 1, "value": 50_000, "priv32": child_priv_v0, "script_type": "p2wpkh"},
        ],
        outputs=[(dest_tr_spk, 140_000), (dest_v0_spk, 9_500)],
    )
    assert len(txid) == 64 and raw_hex.startswith("020000000001")
    # 3. Verify Non-Custodial 2-of-2 + CSV Taproot (Leaf 1 OP_CHECKSIGADD co-sign + Leaf 0 CSV escape)!
    import taproot_nc as nc
    t_sec = hashlib.sha256(b"trader-nc-self-test").digest()
    t_pub, _ = _PureBIP340.compute_xonly_pubkey(t_sec)
    v_pub, _ = _PureBIP340.compute_xonly_pubkey(child_priv_v0)
    vdesc = nc.build_nc_taproot_vault(t_pub.hex(), v_pub.hex(), asset="BTC", csv_blocks=1008)
    nc_utxos = [{"txid": "33" * 32, "vout": 0, "value": 80_000}]
    t_sigs = nc.sign_coop_leaf1_trader(vault_desc=vdesc, utxos=nc_utxos, outputs=[(dest_tr_spk, 79_200)], trader_sec32=t_sec)
    nc_txid, nc_raw = nc.finalize_coop_leaf1_vault(vault_desc=vdesc, utxos=nc_utxos, outputs=[(dest_tr_spk, 79_200)], trader_sigs_hex=t_sigs, vault_sec32=child_priv_v0)
    assert len(nc_txid) == 64 and nc_raw.startswith("020000000001")
    print(f"vault_signer SELF-TEST PASS: Taproot({addr_tr}) + P2WPKH({addr_v0}) mixed txid={txid[:16]}.. | NC-2of2-Leaf1({vdesc['address'][:16]}..) txid={nc_txid[:16]}..")


def main() -> None:
    ap = argparse.ArgumentParser(description="Cold-Key Local-Mac SegWit Mainnet Withdrawal Signer")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--init-cold-key", action="store_true")
    ap.add_argument("--key", default=str(net.RUN / "exchange-vault-cold.key"))
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--admin-token", default=os.environ.get("QWEN_ADMIN_TOKEN", ""))
    ap.add_argument("--interval", type=float, default=15.0)
    args = ap.parse_args()
    if args.self_test:
        self_test()
        return
    sec, pub33 = load_or_init_cold_key(Path(args.key))
    if args.init_cold_key:
        print(f"WATCH_ONLY_MASTER_PUB={pub33}")
        return
    if not args.admin_token:
        raise SystemExit("--admin-token (or QWEN_ADMIN_TOKEN) required to poll pod withdrawal queue")
    stop = [False]
    signal.signal(signal.SIGTERM, lambda *_: stop.__setitem__(0, True))
    signal.signal(signal.SIGINT, lambda *_: stop.__setitem__(0, True))
    log(f"running cold-signer pub={pub33[:18]}.. url={args.url}")
    while not stop[0]:
        try:
            process_withdrawals_once(args.url, args.admin_token, sec)
        except Exception as ex:
            log(f"poll err: {type(ex).__name__}: {str(ex)[:140]}")
        for _ in range(int(max(5.0, args.interval))):
            if stop[0]:
                break
            time.sleep(1.0)


if __name__ == "__main__":
    main()
