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
from exchange_engine import _SECP_G, _SECP_N, _SECP_P, _padd, _pmul  # noqa: E402
from exchange_vault import (  # noqa: E402
    HASHFUN_ASSETS,
    _B32_CHARSET,
    _b32_hrp_expand,
    _b32_polymod,
    _compress_point,
    derive_child_privkey,
    hash160,
    segwit_v0_encode,
)

UA = "qwencoin-vault-signer/1"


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


# ------------------------------------------------------------------ BIP143 SegWit v0 P2WPKH Transaction Builder
def build_signed_p2wpkh_tx(
    inputs: List[dict],
    outputs: List[Tuple[bytes, int]],
    locktime: int = 0,
) -> Tuple[str, str]:
    """Build & sign a real SegWit v0 P2WPKH transaction (BIP141 + BIP143).
    Each input dict: {"txid": hex, "vout": int, "value": sats, "priv32": bytes}.
    Each output tuple: (script_pubkey_bytes, value_sats).
    Returns (txid_hex, raw_tx_hex).
    """
    version = struct.pack("<I", 2)
    lt_bytes = struct.pack("<I", locktime)
    seq_bytes = struct.pack("<I", 0xFFFFFFFD)  # RBF-signaling standard sequence

    outpoints = b"".join(bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"])) for inp in inputs)
    seqs = seq_bytes * len(inputs)
    outs_ser = b"".join(struct.pack("<Q", int(val)) + varint(len(spk)) + spk for spk, val in outputs)

    hash_prevouts = dsha256(outpoints)
    hash_sequence = dsha256(seqs)
    hash_outputs = dsha256(outs_ser)

    witnesses: List[bytes] = []
    for inp in inputs:
        priv32 = inp["priv32"]
        d = int.from_bytes(priv32, "big")
        comp_pub = _compress_point(_pmul(d, _SECP_G))
        pkh = hash160(comp_pub)
        script_code = b"\x19\x76\xa9\x14" + pkh + b"\x88\xac"
        outpoint = bytes.fromhex(inp["txid"])[::-1] + struct.pack("<I", int(inp["vout"]))
        preimage = (
            version
            + hash_prevouts
            + hash_sequence
            + outpoint
            + script_code
            + struct.pack("<Q", int(inp["value"]))
            + seq_bytes
            + hash_outputs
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


def collect_btc_vault_utxos(master_sec: bytes, derived_records: List[dict]) -> List[dict]:
    """Scan Bitcoin mainnet confirmed UTXOs across the master vault address + all derived BTC deposit addresses."""
    pub33 = _compress_point(_pmul(int.from_bytes(master_sec, "big"), _SECP_G))
    master_addr = segwit_v0_encode("bc", hash160(pub33))
    targets: Dict[str, bytes] = {master_addr: master_sec}
    for rec in derived_records:
        if str(rec.get("asset") or "").upper() != "BTC":
            continue
        acct = str(rec.get("account") or "").lower()
        addr = str(rec.get("address") or "")
        if len(acct) == 64 and addr.startswith("bc1q"):
            targets[addr] = derive_child_privkey(master_sec, acct, "BTC")
    utxos: List[dict] = []
    for addr, priv32 in targets.items():
        for base in ("https://mempool.space/api", "https://blockstream.info/api"):
            try:
                rows = _http_json(f"{base}/address/{addr}/utxo", timeout=8.0)
                if isinstance(rows, list):
                    for u in rows:
                        if (u.get("status") or {}).get("confirmed") and int(u.get("value") or 0) > 546:
                            utxos.append({
                                "txid": u["txid"],
                                "vout": int(u["vout"]),
                                "value": int(u["value"]),
                                "priv32": priv32,
                                "address": addr,
                            })
                    break
            except Exception:
                continue
    return utxos


def process_withdrawals_once(base_url: str, admin_token: str, master_sec: bytes) -> dict:
    hdrs = {"X-Qwen-Admin": admin_token, "Content-Type": "application/json"}
    data = _http_json(f"{base_url.rstrip('/')}/api/v1/admin/withdrawals", headers=hdrs)
    pending = [w for w in (data.get("withdrawals") or []) if w.get("status") == "QUEUED_FOR_L1_BROADCAST"]
    derived = data.get("derived_addresses") or []
    if not pending:
        return {"pending": 0, "broadcast": 0}
    pub33 = _compress_point(_pmul(int.from_bytes(master_sec, "big"), _SECP_G))
    change_spk = b"\x00\x14" + hash160(pub33)
    broadcast_n = 0
    for w in pending:
        wid = w["withdraw_id"]
        asset = str(w["asset"]).upper()
        amt = int(w["amount_sats"])
        dest = str(w["dest_addr"]).strip()
        try:
            if asset == "BTC":
                utxos = collect_btc_vault_utxos(master_sec, derived)
                fee_info = _http_json("https://mempool.space/api/v1/fees/recommended", timeout=6.0)
                sat_vb = max(2, min(80, int((fee_info or {}).get("halfHourFee") or 5)))
                sel, total_in = [], 0
                for u in sorted(utxos, key=lambda x: -x["value"]):
                    sel.append(u)
                    total_in += u["value"]
                    est_vb = 11 + len(sel) * 68 + 2 * 31
                    if total_in >= amt + est_vb * sat_vb:
                        break
                fee = (11 + len(sel) * 68 + 2 * 31) * sat_vb
                if total_in < amt + fee:
                    log(f"skip BTC {wid}: vault confirmed UTXOs {total_in} < needed {amt + fee} sats")
                    continue
                outs = [(address_to_script_pubkey(dest), amt)]
                change = total_in - amt - fee
                if change > 546:
                    outs.append((change_spk, change))
                txid, raw_hex = build_signed_p2wpkh_tx(sel, outs)
                live_txid = broadcast_btc_raw_tx(raw_hex)
            elif asset == "QWEN":
                r = net.cli(1, "send", json.dumps([{dest: f"{amt / 1e8:.8f}"}]), "null", "unset", "2", json.dumps({"change_type": "bech32"}), wallet="ord")
                live_txid = str(r["txid"])
            elif asset in HASHFUN_ASSETS:
                import fun
                r = fun.rpc(asset, "send", [{dest: f"{amt / 1e8:.8f}"}], None, "unset", 2, {"change_type": "bech32"}, wallet=fun.WALLET)
                live_txid = str(r["txid"])
            else:
                log(f"skip unsupported withdrawal asset {asset} ({wid})")
                continue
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
    # 1. Verify watch-only public tweak == private child key derivation bit-for-bit!
    p_child_watch = _padd(_decompress_pubkey(master_pub33), _pmul(derive_child_tweak(acct, "BTC"), _SECP_G))
    child_priv = derive_child_privkey(master_sec, acct, "BTC")
    p_child_priv = _pmul(int.from_bytes(child_priv, "big"), _SECP_G)
    assert p_child_watch == p_child_priv, "watch-only vs private tweak mismatch!"
    addr_watch = segwit_v0_encode("bc", hash160(_compress_point(p_child_watch)))
    addr_priv = segwit_v0_encode("bc", hash160(_compress_point(p_child_priv)))
    assert addr_watch == addr_priv and addr_watch.startswith("bc1q")
    # 2. Build & sign a real BIP143 SegWit v0 P2WPKH withdrawal transaction and verify ECDSA low-S!
    dest_spk = address_to_script_pubkey(addr_watch)
    txid, raw_hex = build_signed_p2wpkh_tx(
        inputs=[{"txid": "11" * 32, "vout": 0, "value": 100_000, "priv32": child_priv}],
        outputs=[(dest_spk, 90_000), (dest_spk, 9_500)],
    )
    assert len(txid) == 64 and raw_hex.startswith("020000000001")
    print(f"vault_signer SELF-TEST PASS: watch-only == cold-priv ({addr_watch}), SegWit txid={txid[:16]}.. len={len(raw_hex)//2}B")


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
