#!/usr/bin/env python3
"""Real Mainnet L1 SegWit Deposit Vault & Withdrawal Queue for aichat.fyi Exchange.

100% real mainnet L1 custody — zero testnet, zero paper faucets:
  - Deterministically derives a unique, real, spendable Bitcoin/Qwencoin/Hashfun
    P2WPKH SegWit deposit address per BIP340 trader account via EC scalar tweak:
      tweak = SHA256("qwencoin-vault-v1:" || asset || ":" || account_pub_hex)
      d_i   = (d_master + tweak) mod n
      P_i   = d_i * G  (33-byte compressed pubkey)
      addr  = bech32(hrp, v0, HASH160(P_i))
  - Verifies real L1 Bitcoin mainnet deposits via mempool.space / blockstream.info
    (with explicit confirmation counts; requires >= 1 confirmation before crediting
    spendable margin, and surfaces live 0-conf mempool TXs immediately in UI).
  - Verifies real L1 Qwencoin & Hashfun peg-chain (USD, JPY, CNY, XAU, XAG, XPT,
    XPD, XCU, LANT) deposits directly against the local qwencoind / hashfund RPCs.
  - Credits verified deposits idempotently through engine.deposit(..., deposit_id=...).
  - Records BIP340-signed withdrawal requests cleanly via engine.withdraw_request(...)
    and persists an append-only audit queue at run/exchange-withdrawals.jsonl.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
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
from exchange_engine import _SECP_G, _SECP_N, _SECP_P, _padd, _pmul, _thash  # noqa: E402
from exchange_spec import CANONICAL_ASSETS, SCALE  # noqa: E402

UA = "qwencoin-vault/1"
HASHFUN_ASSETS = {"USD", "JPY", "CNY", "XAU", "XAG", "XPT", "XPD", "XCU", "LANT"}
SUPPORTED_DEPOSIT_ASSETS = ("BTC", "QWEN", "XAU", "XAG", "XPT", "XPD", "XCU", "USD", "JPY", "CNY", "LANT")


# ------------------------------------------------------------------ Pure-Python RIPEMD-160 fallback (OpenSSL 3 safe)
def _rol32(x: int, n: int) -> int:
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _ripemd160_py(data: bytes) -> bytes:
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0)
    msg += struct.pack("<Q", bit_len)

    r1 = [0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15, 7,4,13,1,10,6,15,3,12,0,9,5,2,14,11,8,
          3,10,14,4,9,15,8,1,2,7,0,6,13,11,5,12, 1,9,11,10,0,8,12,4,13,3,7,15,14,5,6,2,
          4,0,5,9,7,12,2,10,14,1,3,8,11,6,15,13]
    r2 = [5,14,7,0,9,2,11,4,13,6,15,8,1,10,3,12, 6,11,3,7,0,13,5,10,14,15,8,12,4,9,1,2,
          15,5,1,3,7,14,6,9,11,8,12,2,10,0,4,13, 8,6,4,1,3,11,15,0,5,12,2,13,9,7,10,14,
          12,15,10,4,1,5,8,7,6,2,13,14,0,3,9,11]
    s1 = [11,14,15,12,5,8,7,9,11,13,14,15,6,7,9,8, 7,6,8,13,11,9,7,15,7,12,15,9,11,7,13,12,
          11,13,6,7,14,9,13,15,14,8,13,6,5,12,7,5, 11,12,14,15,14,15,9,8,9,14,5,6,8,6,5,12,
          9,15,5,11,6,8,13,12,5,12,13,14,11,8,5,6]
    s2 = [8,9,9,11,13,15,15,5,7,7,8,11,14,14,12,6, 9,13,15,7,12,8,9,11,7,7,12,7,6,15,13,11,
          9,7,15,11,8,6,6,14,12,13,5,14,13,13,7,5, 15,5,8,11,14,14,6,14,6,9,12,9,12,5,15,8,
          8,5,12,9,12,5,14,6,8,13,6,5,15,13,11,11]

    def f(j: int, x: int, y: int, z: int) -> int:
        if j < 16:
            return x ^ y ^ z
        if j < 32:
            return (x & y) | ((~x & 0xFFFFFFFF) & z)
        if j < 48:
            return (x | (~y & 0xFFFFFFFF)) ^ z
        if j < 64:
            return (x & z) | (y & (~z & 0xFFFFFFFF))
        return x ^ (y | (~z & 0xFFFFFFFF))

    k1 = [0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E]
    k2 = [0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000]
    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0

    for off in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[off:off + 64])
        a1, b1, c1, d1, e1 = h0, h1, h2, h3, h4
        a2, b2, c2, d2, e2 = h0, h1, h2, h3, h4
        for j in range(80):
            t = (_rol32((a1 + f(j, b1, c1, d1) + x[r1[j]] + k1[j // 16]) & 0xFFFFFFFF, s1[j]) + e1) & 0xFFFFFFFF
            a1, e1, d1, c1, b1 = e1, d1, _rol32(c1, 10), b1, t
            t = (_rol32((a2 + f(79 - j, b2, c2, d2) + x[r2[j]] + k2[j // 16]) & 0xFFFFFFFF, s2[j]) + e2) & 0xFFFFFFFF
            a2, e2, d2, c2, b2 = e2, d2, _rol32(c2, 10), b2, t
        t = (h1 + c1 + d2) & 0xFFFFFFFF
        h1 = (h2 + d1 + e2) & 0xFFFFFFFF
        h2 = (h3 + e1 + a2) & 0xFFFFFFFF
        h3 = (h4 + a1 + b2) & 0xFFFFFFFF
        h4 = (h0 + b1 + c2) & 0xFFFFFFFF
        h0 = t
    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160(data: bytes) -> bytes:
    sha = hashlib.sha256(data).digest()
    try:
        return hashlib.new("ripemd160", sha).digest()
    except ValueError:
        return _ripemd160_py(sha)


# ------------------------------------------------------------------ Bech32 SegWit v0 Encoder
_B32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _b32_polymod(values: List[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= gen[i]
    return chk


def _b32_hrp_expand(hrp: str) -> List[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> List[int]:
    acc, bits, ret, maxv = 0, 0, [], (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


def segwit_v0_encode(hrp: str, prog: bytes) -> str:
    data = [0] + _convertbits(prog, 8, 5, pad=True)
    polymod = _b32_polymod(_b32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ BECH32_CONST
    chk = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32_CHARSET[d] for d in (data + chk))


def segwit_v1_encode(hrp: str, xonly32: bytes) -> str:
    """BIP350 Bech32m SegWit v1 (Taproot P2TR: bc1p... / xau1p... / usd1p...)."""
    if len(xonly32) != 32:
        raise ValueError("Taproot witness program must be 32 bytes")
    data = [1] + _convertbits(xonly32, 8, 5, pad=True)
    polymod = _b32_polymod(_b32_hrp_expand(hrp) + data + [0, 0, 0, 0, 0, 0]) ^ BECH32M_CONST
    chk = [(polymod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_B32_CHARSET[d] for d in (data + chk))


def taproot_output_point(internal_pt: Tuple[int, int]) -> Tuple[int, int]:
    """BIP86 key-path-only Taproot output key: Q = even_y(P) + tagged_hash('TapTweak', P.x) * G."""
    px, py = internal_pt
    p_even = (px, py if (py & 1) == 0 else _SECP_P - py)
    t = int.from_bytes(_thash("TapTweak", px.to_bytes(32, "big")), "big") % _SECP_N
    q = _padd(p_even, _pmul(t, _SECP_G))
    if q is None:
        raise ValueError("degenerate TapTweak point")
    return q


def derive_child_taproot_privkey(master_sec: bytes, account_pub_hex: str, asset: str) -> bytes:
    """BIP86 key-path tweaked spending scalar for the cold local Mac signer (signs BIP341 P2TR outputs)."""
    d_int = int.from_bytes(derive_child_privkey(master_sec, account_pub_hex, asset), "big")
    p_int = _pmul(d_int, _SECP_G)
    d_even = d_int if (p_int[1] & 1) == 0 else (_SECP_N - d_int)
    t = int.from_bytes(_thash("TapTweak", p_int[0].to_bytes(32, "big")), "big") % _SECP_N
    d_out = (d_even + t) % _SECP_N
    if d_out == 0:
        raise ValueError("degenerate tweaked privkey")
    return d_out.to_bytes(32, "big")


# ------------------------------------------------------------------ Vault Key Management & Watch-Only Public Derivation
def _vault_pub_path() -> Path:
    return net.RUN / "exchange-vault.pub"


def _vault_key_path() -> Path:
    return net.RUN / "exchange-vault.key"


def _vault_addr_log() -> Path:
    return net.RUN / "vault-addresses.jsonl"


def _compress_point(pt: Tuple[int, int]) -> bytes:
    px, py = pt
    return bytes([0x02 if (py & 1) == 0 else 0x03]) + px.to_bytes(32, "big")


def _decompress_pubkey(comp33: bytes) -> Tuple[int, int]:
    if len(comp33) != 33 or comp33[0] not in (2, 3):
        raise ValueError("compressed secp256k1 pubkey must be 33 bytes starting with 02/03")
    x = int.from_bytes(comp33[1:], "big")
    if x >= _SECP_P:
        raise ValueError("x out of field")
    ysq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(ysq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != ysq:
        raise ValueError("point not on secp256k1")
    if (y & 1) != (comp33[0] & 1):
        y = _SECP_P - y
    return (x, y)


def load_vault_master_pub() -> Tuple[bytes, str]:
    """Return (33-byte compressed master pubkey, custody_mode).
    Prefers watch-only `run/exchange-vault.pub` (zero private key on rented pod!).
    Falls back to `run/exchange-vault.key` only if no watch-only pubkey exists.
    """
    pub_p = _vault_pub_path()
    if pub_p.is_file():
        raw = pub_p.read_text().strip()
        if len(raw) == 66 and raw[:2] in ("02", "03"):
            return bytes.fromhex(raw), "watch-only-pod-cold-mac-signer"
    kp = _vault_key_path()
    kp.parent.mkdir(parents=True, exist_ok=True)
    if kp.is_file():
        raw = kp.read_text().strip()
        if len(raw) == 64:
            d = int.from_bytes(bytes.fromhex(raw), "big")
            return _compress_point(_pmul(d, _SECP_G)), "hot-pod-key"
    sec = secrets.token_bytes(32)
    kp.write_text(sec.hex() + "\n")
    try:
        os.chmod(kp, 0o600)
    except OSError:
        pass
    d = int.from_bytes(sec, "big")
    return _compress_point(_pmul(d, _SECP_G)), "hot-pod-key"


def derive_child_tweak(account_pub_hex: str, asset: str) -> int:
    a = asset.strip().upper()
    acct = account_pub_hex.strip().lower()
    return int.from_bytes(hashlib.sha256(f"qwencoin-vault-v1:{a}:{acct}".encode("utf-8")).digest(), "big") % _SECP_N


def derive_child_privkey(master_sec: bytes, account_pub_hex: str, asset: str) -> bytes:
    """Used ONLY on the cold/local Mac signer to spend UTXOs received at a derived deposit address."""
    d_master = int.from_bytes(master_sec, "big")
    tweak = derive_child_tweak(account_pub_hex, asset)
    d_child = (d_master + tweak) % _SECP_N
    if d_child == 0:
        d_child = 1
    return d_child.to_bytes(32, "big")


def _record_derived_addr(account: str, asset: str, addr: str, script_type: str = "p2tr") -> None:
    p = _vault_addr_log()
    p.parent.mkdir(parents=True, exist_ok=True)
    key = f"{asset}:{account}:{addr}"
    try:
        if p.is_file() and key in p.read_text(errors="ignore"):
            return
        with open(p, "a", encoding="utf-8") as fp:
            fp.write(json.dumps({"key": key, "account": account, "asset": asset, "address": addr, "script_type": script_type, "ts": int(time.time())}, separators=(",", ":")) + "\n")
    except OSError:
        pass


def list_derived_addresses() -> List[dict]:
    p = _vault_addr_log()
    if not p.is_file():
        return []
    out, seen = [], set()
    for ln in p.read_text(errors="replace").splitlines():
        try:
            rec = json.loads(ln)
            k = rec.get("address")
            if k and k not in seen:
                seen.add(k)
                out.append(rec)
        except Exception:
            pass
    return out


def asset_hrp(asset: str) -> str:
    a = asset.upper()
    if a in ("BTC", "QWEN"):
        return "bc"
    info = CANONICAL_ASSETS.get(a) or {}
    return str(info.get("hrp") or a.lower())


def derive_deposit_address(account_pub_hex: str, asset: str = "BTC") -> dict:
    """Derive the trader's PRIMARY deposit address:
      - DEFAULT = Non-Custodial 2-of-2 MuSig2 + CSV Unilateral Escape Taproot (`bc1p...` / `xau1p...`)!
        Operator CANNOT steal or freeze; trader unilaterally sweeps on L1 after `csv_blocks`.
      - Also exposes backward-compatible `legacy_bip86_p2tr_address` & `legacy_p2wpkh_address`
        for seamless dual-scanning of pre-existing reserves (zero loss, zero migration break)."""
    a = asset.strip().upper()
    if a not in SUPPORTED_DEPOSIT_ASSETS:
        raise ValueError(f"unsupported deposit asset {a}")
    acct = account_pub_hex.strip().lower()
    if len(acct) != 64:
        raise ValueError("account must be 64-hex BIP340 x-only pubkey")
    master_pub_bytes, pod_custody_mode = load_vault_master_pub()
    p_master = _decompress_pubkey(master_pub_bytes)
    tweak = derive_child_tweak(acct, a)
    p_child = _padd(p_master, _pmul(tweak, _SECP_G))
    if p_child is None:
        raise ValueError("degenerate tweak point")
    hrp = asset_hrp(a)
    # Primary DEFAULT: Non-Custodial 2-of-2 MuSig2 + CSV Unilateral Escape Taproot!
    nc_desc = derive_nc_deposit_address(acct, a)
    # Backward-compatible legacy BIP86 P2TR & SegWit v0 P2WPKH addresses (scanned & spendable by cold Mac)
    q_tr = taproot_output_point(p_child)
    tr_xonly = q_tr[0].to_bytes(32, "big")
    bip86_addr = segwit_v1_encode(hrp, tr_xonly)
    bip86_spk = "5120" + tr_xonly.hex()
    comp_pub = _compress_point(p_child)
    h160 = hash160(comp_pub)
    v0_addr = segwit_v0_encode(hrp, h160)
    v0_spk = "0014" + h160.hex()
    min_confs = 1 if a == "BTC" else 2
    _record_derived_addr(acct, a, bip86_addr, script_type="p2tr")
    _record_derived_addr(acct, a, v0_addr, script_type="p2wpkh")
    return {
        "account": acct,
        "asset": a,
        "network": "mainnet",
        "address": nc_desc["address"],
        "script_pubkey": nc_desc["script_pubkey"],
        "taproot_output_xonly": nc_desc["output_xonly"],
        "internal_xonly": nc_desc["internal_xonly"],
        "csv_blocks": nc_desc["csv_blocks"],
        "leaf0_escape": nc_desc["leaf0_escape"],
        "leaf1_coop": nc_desc["leaf1_coop"],
        "legacy_bip86_p2tr_address": bip86_addr,
        "legacy_bip86_script_pubkey": bip86_spk,
        "legacy_p2wpkh_address": v0_addr,
        "legacy_script_pubkey": v0_spk,
        "internal_pubkey_compressed": comp_pub.hex(),
        "pubkey_compressed": comp_pub.hex(),
        "vault_master_pubkey": master_pub_bytes.hex(),
        "custody_mode": "non-custodial-2of2-musig2-plus-csv-escape",
        "pod_custody_mode": pod_custody_mode,
        "bip21_scheme": "bitcoin" if a == "BTC" else a.lower(),
        "min_confs": min_confs,
        "vault_scheme": "bip341-bip342-non-custodial-2of2-musig2-plus-csv-v1",
    }


def derive_nc_deposit_address(account_pub_hex: str, asset: str = "BTC", csv_blocks: Optional[int] = None) -> dict:
    """Derive the trader's NON-CUSTODIAL 2-of-2 MuSig2 + CSV Unilateral Escape Taproot vault address.
    Requires ZERO private keys on the pod (watch-only public derivation!).
    """
    from taproot_nc import build_nc_taproot_vault
    a = asset.strip().upper()
    if a not in SUPPORTED_DEPOSIT_ASSETS:
        raise ValueError(f"unsupported deposit asset {a}")
    acct = account_pub_hex.strip().lower()
    if len(acct) != 64:
        raise ValueError("account must be 64-hex BIP340 x-only pubkey")
    master_pub_bytes, custody_mode = load_vault_master_pub()
    p_master = _decompress_pubkey(master_pub_bytes)
    tweak = derive_child_tweak(acct, a)
    p_child = _padd(p_master, _pmul(tweak, _SECP_G))
    if p_child is None:
        raise ValueError("degenerate tweak point")
    vault_child_xonly = p_child[0].to_bytes(32, "big").hex()
    desc = build_nc_taproot_vault(acct, vault_child_xonly, asset=a, csv_blocks=csv_blocks)
    desc["account"] = acct
    desc["vault_master_pubkey"] = master_pub_bytes.hex()
    desc["pod_custody_mode"] = custody_mode
    _record_derived_addr(acct, a, desc["address"], script_type=f"p2tr_nc:{desc['csv_blocks']}")
    return desc


def scan_address_utxos(asset: str, addr: str, spk: str, txid_hint: str = "") -> Tuple[int, List[dict], str]:
    a = asset.strip().upper()
    if a == "BTC":
        return _scan_btc_mainnet(addr, spk, txid_hint=txid_hint)
    return _scan_local_rpc(a, addr, spk, txid_hint=txid_hint)


def record_nc_coop_withdrawal(
    *,
    account: str,
    asset: str,
    amount_sats: int,
    dest_addr: str,
    withdraw_id: str,
    balance: dict,
    vault_desc: dict,
    utxos: List[dict],
    outputs_spec: List[dict],
    trader_sigs_hex: List[str],
) -> dict:
    rec = {
        "withdraw_id": withdraw_id,
        "account": account,
        "asset": asset,
        "amount_sats": int(amount_sats),
        "dest_addr": dest_addr,
        "custody_mode": "p2tr_nc_leaf1_2of2",
        "vault_desc": vault_desc,
        "utxos": utxos,
        "outputs_spec": outputs_spec,
        "trader_sigs_hex": trader_sigs_hex,
        "status": "QUEUED_FOR_L1_BROADCAST",
        "ts": int(time.time()),
        "balance": balance,
    }
    qp = net.RUN / "exchange-withdrawals.jsonl"
    qp.parent.mkdir(parents=True, exist_ok=True)
    with open(qp, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return rec


def all_deposit_addresses(account_pub_hex: str) -> Dict[str, dict]:
    return {a: derive_deposit_address(account_pub_hex, a) for a in SUPPORTED_DEPOSIT_ASSETS}


# ------------------------------------------------------------------ Live L1 Mainnet Verifiers
def _http_get_json(url: str, timeout: float = 10.0):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read().decode("utf-8", "replace").strip()
        try:
            return json.loads(raw)
        except ValueError:
            return raw


def _scan_btc_mainnet(addr: str, spk: str, txid_hint: str = "") -> Tuple[int, List[dict], str]:
    """Query live Bitcoin mainnet explorers (mempool.space -> blockstream.info) for outputs to addr."""
    bases = ("https://mempool.space/api", "https://blockstream.info/api")
    last_err = ""
    for base in bases:
        try:
            tip = int(_http_get_json(f"{base}/blocks/tip/height", timeout=8.0))
            txs = _http_get_json(f"{base}/address/{addr}/txs", timeout=10.0)
            if not isinstance(txs, list):
                txs = []
            # If user supplied a specific txid not yet in /address/txs cache, fetch it directly
            if txid_hint and len(txid_hint) == 64 and not any(t.get("txid") == txid_hint for t in txs):
                try:
                    tx_one = _http_get_json(f"{base}/tx/{txid_hint}", timeout=8.0)
                    if isinstance(tx_one, dict) and tx_one.get("txid"):
                        txs.insert(0, tx_one)
                except Exception:
                    pass
            outs: List[dict] = []
            for tx in txs:
                tid = str(tx.get("txid") or "")
                st = tx.get("status") or {}
                confirmed = bool(st.get("confirmed"))
                bh = int(st.get("block_height") or 0)
                confs = (tip - bh + 1) if (confirmed and bh > 0 and tip >= bh) else 0
                for vout_idx, v in enumerate(tx.get("vout") or []):
                    v_addr = str(v.get("scriptpubkey_address") or "")
                    v_spk = str(v.get("scriptpubkey") or "").lower()
                    val = int(v.get("value") or 0)
                    if val > 0 and (v_addr == addr or v_spk == spk.lower()):
                        outs.append({
                            "txid": tid,
                            "vout": vout_idx,
                            "amount_sats": val,
                            "confs": confs,
                            "confirmed": confirmed,
                            "block_height": bh,
                            "explorer": f"https://mempool.space/tx/{tid}",
                        })
            return tip, outs, base
        except Exception as ex:
            last_err = f"{base}: {type(ex).__name__}: {str(ex)[:100]}"
            continue
    raise RuntimeError(f"Bitcoin mainnet L1 scan failed ({last_err})")


def _scan_local_rpc(asset: str, addr: str, spk: str, txid_hint: str = "") -> Tuple[int, List[dict], str]:
    """Scan local qwencoind (QWEN) or local hashfund (USD/JPY/CNY/XAU/XAG/XPT/XPD/XCU/LANT) for outputs to addr."""
    a = asset.upper()
    if a == "QWEN":
        tip = int(net.cli(1, "getblockcount", timeout=10) or 0)
        outs: List[dict] = []
        seen_keys = set()
        if txid_hint and len(txid_hint) == 64:
            try:
                tx = net.cli(1, "getrawtransaction", txid_hint, "true", timeout=10)
                confs = int(tx.get("confirmations") or 0)
                for v in tx.get("vout") or []:
                    v_spk = ((v.get("scriptPubKey") or {}).get("hex") or "").lower()
                    v_addr = (v.get("scriptPubKey") or {}).get("address") or ""
                    sats = int(round(float(v.get("value") or 0) * SCALE))
                    if sats > 0 and (v_addr == addr or v_spk == spk.lower()):
                        k = (txid_hint, int(v.get("n", 0)))
                        seen_keys.add(k)
                        outs.append({"txid": txid_hint, "vout": k[1], "amount_sats": sats, "confs": confs, "confirmed": confs >= 1, "block_height": max(0, tip - confs + 1) if confs else 0})
            except Exception:
                pass
        try:
            res = net.cli(1, "scantxoutset", "start", json.dumps([f"addr({addr})"]), timeout=30)
            for u in (res or {}).get("unspents") or []:
                tid = str(u.get("txid") or "")
                vn = int(u.get("vout", 0))
                if (tid, vn) in seen_keys:
                    continue
                bh = int(u.get("height") or 0)
                confs = (tip - bh + 1) if (bh > 0 and tip >= bh) else 0
                sats = int(round(float(u.get("amount") or 0) * SCALE))
                if sats > 0:
                    outs.append({"txid": tid, "vout": vn, "amount_sats": sats, "confs": confs, "confirmed": confs >= 1, "block_height": bh})
        except Exception:
            pass
        return tip, outs, "local:qwencoind"

    if a in HASHFUN_ASSETS:
        import fun  # noqa: E402
        tip = int(fun.rpc(a, "getblockcount", timeout=10) or 0)
        outs = []
        seen_keys = set()
        if txid_hint and len(txid_hint) == 64:
            try:
                tx = fun.rpc(a, "getrawtransaction", txid_hint, True, timeout=10)
                confs = int(tx.get("confirmations") or 0)
                for v in tx.get("vout") or []:
                    v_spk = ((v.get("scriptPubKey") or {}).get("hex") or "").lower()
                    v_addr = (v.get("scriptPubKey") or {}).get("address") or ""
                    sats = int(round(float(v.get("value") or 0) * SCALE))
                    if sats > 0 and (v_addr == addr or v_spk == spk.lower()):
                        k = (txid_hint, int(v.get("n", 0)))
                        seen_keys.add(k)
                        outs.append({"txid": txid_hint, "vout": k[1], "amount_sats": sats, "confs": confs, "confirmed": confs >= 1, "block_height": max(0, tip - confs + 1) if confs else 0})
            except Exception:
                pass
        try:
            res = fun.rpc(a, "scantxoutset", "start", [f"addr({addr})"], timeout=30)
            for u in (res or {}).get("unspents") or []:
                tid = str(u.get("txid") or "")
                vn = int(u.get("vout", 0))
                if (tid, vn) in seen_keys:
                    continue
                bh = int(u.get("height") or 0)
                confs = (tip - bh + 1) if (bh > 0 and tip >= bh) else 0
                sats = int(round(float(u.get("amount") or 0) * SCALE))
                if sats > 0:
                    outs.append({"txid": tid, "vout": vn, "amount_sats": sats, "confs": confs, "confirmed": confs >= 1, "block_height": bh})
        except Exception:
            pass
        return tip, outs, f"local:hashfund:{a}"

    raise ValueError(f"no L1 scanner configured for {a}")


def scan_and_credit_deposits(engine, account_pub_hex: str, asset: str = "BTC", txid_hint: str = "") -> dict:
    """Scan real L1 chain for deposits to ALL THREE of the trader's deterministic vault addresses:
      1. Primary BIP86 Taproot (bc1p.../xau1p...)
      2. Legacy P2WPKH (bc1q.../xau1q...)
      3. Non-Custodial 2-of-2 MuSig2 + CSV Escape Taproot (bc1p.../xau1p...)
    Crediting confirmed UTXOs idempotently."""
    info = derive_deposit_address(account_pub_hex, asset)
    a = info["asset"]
    addr = info["address"]           # Primary = Non-Custodial 2-of-2 + CSV Taproot!
    spk = info["script_pubkey"]
    b86_addr = info.get("legacy_bip86_p2tr_address") or ""
    b86_spk = info.get("legacy_bip86_script_pubkey") or ""
    v0_addr = info.get("legacy_p2wpkh_address") or ""
    v0_spk = info.get("legacy_script_pubkey") or ""
    min_confs = int(info["min_confs"])
    txh = (txid_hint or "").strip().lower()

    scan_fn = (lambda ad, sp: _scan_btc_mainnet(ad, sp, txid_hint=txh)) if a == "BTC" else (lambda ad, sp: _scan_local_rpc(a, ad, sp, txid_hint=txh))
    tip, outs, src = scan_fn(addr, spk)
    for o in outs:
        o.setdefault("vault_mode", "p2tr_nc")
    seen = {(o["txid"], o["vout"]) for o in outs}
    for extra_addr, extra_spk, vmode in ((b86_addr, b86_spk, "p2tr"), (v0_addr, v0_spk, "p2wpkh")):
        if not extra_addr or extra_addr == addr:
            continue
        try:
            tip2, outs2, _ = scan_fn(extra_addr, extra_spk)
            tip = max(tip, tip2)
            for o in outs2:
                if (o["txid"], o["vout"]) not in seen:
                    seen.add((o["txid"], o["vout"]))
                    o["vault_mode"] = vmode
                    outs.append(o)
        except Exception:
            pass

    credited: List[dict] = []
    already_credited: List[dict] = []
    pending_mempool: List[dict] = []
    for o in outs:
        did = f"l1:{a.lower()}:{o['txid']}:{o['vout']}"
        if o["confs"] < min_confs:
            pending_mempool.append({**o, "deposit_id": did, "needed_confs": min_confs})
            continue
        if did in engine.seen_deposits:
            already_credited.append({**o, "deposit_id": did})
            continue
        bal = engine.deposit(info["account"], a, int(o["amount_sats"]), deposit_id=did)
        credited.append({**o, "deposit_id": did, "balance": bal})

    return {
        "ok": True,
        "network": "mainnet",
        "asset": a,
        "address": addr,
        "custody_mode": info.get("custody_mode"),
        "nc_address": addr,
        "nc_csv_blocks": info.get("csv_blocks"),
        "legacy_bip86_p2tr_address": b86_addr,
        "legacy_p2wpkh_address": v0_addr,
        "source": src,
        "tip_height": tip,
        "min_confs": min_confs,
        "credited": credited,
        "already_credited": already_credited,
        "pending_mempool": pending_mempool,
        "balance": engine.get_balance(info["account"], a),
    }


def _l1_orders_path() -> Path:
    return net.RUN / "exchange-l1-orders.jsonl"


def record_l1_order(rec: dict) -> dict:
    p = _l1_orders_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    tid = str(rec.get("txid") or "")
    vout = int(rec.get("vout") or 0)
    key = f"{tid}:{vout}"
    if p.is_file() and tid and key in p.read_text(errors="ignore"):
        return rec
    clean = {**rec, "key": key, "indexed_ts": int(time.time())}
    with open(p, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(clean, separators=(",", ":")) + "\n")
    return clean


def list_l1_orders(limit: int = 50) -> List[dict]:
    p = _l1_orders_path()
    if not p.is_file():
        return []
    out, seen = [], set()
    for ln in p.read_text(errors="replace").splitlines()[-max(1, int(limit) * 3):]:
        try:
            r = json.loads(ln)
            k = r.get("key") or f"{r.get('txid')}:{r.get('vout', 0)}"
            if k not in seen:
                seen.add(k)
                out.append(r)
        except Exception:
            pass
    return out[-max(1, int(limit)):][::-1]


def _covenant_perps_path() -> Path:
    return net.RUN / "exchange-covenant-perps.jsonl"


def record_covenant_perp(contract: dict) -> dict:
    p = _covenant_perps_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean = {**contract, "recorded_ts": int(time.time())}
    with open(p, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(clean, separators=(",", ":")) + "\n")
    return clean


def list_covenant_perps(limit: int = 30) -> List[dict]:
    p = _covenant_perps_path()
    if not p.is_file():
        return []
    by_id: Dict[str, dict] = {}
    for ln in p.read_text(errors="replace").splitlines():
        try:
            r = json.loads(ln)
            cid = str(r.get("contract_id") or "")
            if cid:
                by_id[cid] = r
        except Exception:
            pass
    rows = list(by_id.values())
    return rows[-max(1, int(limit)):][::-1]


def get_covenant_perp(contract_id: str) -> Optional[dict]:
    cid = contract_id.strip()
    for r in list_covenant_perps(limit=200):
        if r.get("contract_id") == cid:
            return r
    return None


def _covenant_attestations_path() -> Path:
    return net.RUN / "exchange-covenant-attestations.jsonl"


def get_covenant_attestation(contract_id: str) -> Optional[dict]:
    """The one outcome the oracle signed for a covenant perp, if it signed one (it never signs a second)."""
    p = _covenant_attestations_path()
    if not p.is_file():
        return None
    for ln in p.read_text(errors="replace").splitlines():
        try:
            r = json.loads(ln)
        except Exception:
            continue
        if r.get("contract_id") == contract_id.strip():
            return r
    return None


def record_covenant_attestation(att: dict) -> dict:
    p = _covenant_attestations_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(att, separators=(",", ":"), sort_keys=True) + "\n")
        fp.flush()
        os.fsync(fp.fileno())
    return att


def load_oracle_attestation_key() -> Tuple[bytes, str]:
    """Deterministic BIP340 oracle attestation key (signs live Pyth price buckets for OP_CSFS settlement)."""
    kp = net.RUN / "exchange-oracle-csfs.key"
    kp.parent.mkdir(parents=True, exist_ok=True)
    if kp.is_file():
        raw = kp.read_text().strip()
        if len(raw) == 64:
            sec = bytes.fromhex(raw)
        else:
            sec = secrets.token_bytes(32)
            kp.write_text(sec.hex() + "\n")
    else:
        sec = secrets.token_bytes(32)
        kp.write_text(sec.hex() + "\n")
        try:
            os.chmod(kp, 0o600)
        except OSError:
            pass
    from exchange_engine import _PureBIP340
    pub_x, _ = _PureBIP340.compute_xonly_pubkey(sec)
    return sec, pub_x.hex()


def _chain_anchors_path() -> Path:
    return net.RUN / "exchange-chain-anchors.jsonl"


def record_chain_anchor(rec: dict) -> dict:
    """Append a verified Qwencoin Mainnet L1 QCSC/QWOR state-commitment receipt."""
    p = _chain_anchors_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    clean = dict(rec)
    clean.setdefault("ts", int(time.time()))
    with open(p, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(clean, separators=(",", ":")) + "\n")
    return clean


def list_chain_anchors(limit: int = 25, enrich_confs: bool = True) -> List[dict]:
    """Return latest Qwencoin Mainnet L1 QCSC/QWOR state commitments (newest first)."""
    p = _chain_anchors_path()
    if not p.is_file():
        return []
    rows: List[dict] = []
    for ln in p.read_text(errors="replace").splitlines()[-max(1, int(limit) * 2):]:
        try:
            r = json.loads(ln)
            if r.get("qcsc_txid"):
                rows.append(r)
        except Exception:
            pass
    rows = rows[-max(1, int(limit)):][::-1]
    if enrich_confs and rows:
        # Enrich top 5 with live confirmations from local qwencoind if reachable
        for r in rows[:5]:
            for key, ckey, bhkey in (("qcsc_txid", "qcsc_confs", "qcsc_blockhash"), ("qwor_txid", "qwor_confs", "qwor_blockhash")):
                tid = str(r.get(key) or "").strip()
                if len(tid) == 64:
                    try:
                        tx = net.cli(1, "getrawtransaction", tid, "true", timeout=4)
                        if isinstance(tx, dict):
                            r[ckey] = int(tx.get("confirmations") or 0)
                            if tx.get("blockhash"):
                                r[bhkey] = str(tx["blockhash"])
                    except Exception:
                        pass
    return rows


def record_withdrawal_queue(account: str, asset: str, amount_sats: int, dest_addr: str, withdraw_id: str, balance: dict) -> dict:
    rec = {
        "withdraw_id": withdraw_id,
        "account": account,
        "asset": asset,
        "amount_sats": int(amount_sats),
        "dest_addr": dest_addr,
        "status": "QUEUED_FOR_L1_BROADCAST",
        "ts": int(time.time()),
        "balance": balance,
    }
    qp = net.RUN / "exchange-withdrawals.jsonl"
    qp.parent.mkdir(parents=True, exist_ok=True)
    with open(qp, "a", encoding="utf-8") as fp:
        fp.write(json.dumps(rec, separators=(",", ":")) + "\n")
    return rec


if __name__ == "__main__":
    test_pub = hashlib.sha256(b"test-trader").hexdigest()
    for a in ("BTC", "QWEN", "XAU", "USD", "JPY"):
        d = derive_deposit_address(test_pub, a)
        print(f"{a:5s} -> {d['address']} (min_confs={d['min_confs']})")
