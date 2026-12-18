"""Workstream 6.4: Custody and Consensus Pure Steps (spec/02 §6).

Public Python gate APIs for `rails/` integration:
  - `verify_bip340(pk, sig, msg, *, backend="auto", work_dir=None)`
  - `check_permitted(payload, *, check_nanoda=True, keep_lkb_path=None, work_dir=None)`
  - `check_custody_gate(pk, sig, msg, warrant_hash, payload, *, bip340_backend="auto", check_nanoda=True, work_dir=None)`
  - `check_valid_vote(vote, *, check_nanoda=True, keep_lkb_path=None, work_dir=None)`
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .bip340 import (
    pack_bip340_blob,
    py_bip340_sign,
    py_bip340_verify,
    py_pubkey_xonly,
    verify_bip340,
)
from .permitted import _parse_warrant_int, check_permitted
from .valid_vote import check_valid_vote

__all__ = [
    "verify_bip340",
    "check_permitted",
    "check_custody_gate",
    "check_valid_vote",
    "bind_warrant_to_msg",
    "pack_bip340_blob",
    "py_bip340_sign",
    "py_bip340_verify",
    "py_pubkey_xonly",
]


def _normalize_warrant(warrant_hash: bytes | bytearray | str) -> tuple[bytes, str, int]:
    if isinstance(warrant_hash, (bytes, bytearray)):
        raw = bytes(warrant_hash)
    elif isinstance(warrant_hash, str):
        s = warrant_hash.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        if not s or len(s) % 2 != 0:
            raise ValueError("warrant_hash must be non-empty even-length hex or bytes")
        raw = bytes.fromhex(s)
    else:
        raise TypeError("warrant_hash must be bytes or hex str")
    if not raw or all(b == 0 for b in raw):
        raise ValueError("warrant_hash must be non-zero")
    return raw, raw.hex(), int.from_bytes(raw, "big")


def bind_warrant_to_msg(msg: bytes, warrant_hash: bytes | str) -> bytes:
    """Append a domain-separated warrant hash commitment to message bytes."""
    raw, _, _ = _normalize_warrant(warrant_hash)
    return bytes(msg) + b"|warrant:" + raw


def check_custody_gate(
    pk: bytes | str,
    sig: bytes | str,
    msg: bytes | str,
    warrant_hash: bytes | str,
    payload: dict[str, Any],
    *,
    bip340_backend: str = "auto",
    check_nanoda: bool = True,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Custody signing/authorization gate (spec/02 §6).

    Accepts ONLY when ALL three hold:
      1. `warrant_hash` is non-zero, included in the signed bytes `msg` (as raw bytes or ASCII hex),
         and matches `payload["warrantHash"]`.
      2. The BIP340 signature verification trace accepts `(pk, sig, msg)`.
      3. The Lean `permitted(payload)` derivation trace is `derived[]` on `lk` (and `nanoda_bin`
         when `check_nanoda=True`).
    """
    try:
        wh_raw, wh_hex, wh_int = _normalize_warrant(warrant_hash)
    except Exception as exc:
        return {
            "ok": False,
            "authorized": False,
            "reason": f"invalid_warrant_hash:{exc}",
            "warrant_hash": "",
            "warrant_bound_in_msg": False,
            "warrant_matches_payload": False,
            "signature_trace": None,
            "permitted_trace": None,
        }

    if isinstance(msg, (bytes, bytearray)):
        msg_b = bytes(msg)
    elif isinstance(msg, str):
        s = msg.strip()
        if s.startswith(("0x", "0X")):
            s = s[2:]
        msg_b = bytes.fromhex(s)
    else:
        return {
            "ok": False,
            "authorized": False,
            "reason": "invalid_msg_type",
            "warrant_hash": wh_hex,
            "warrant_bound_in_msg": False,
            "warrant_matches_payload": False,
            "signature_trace": None,
            "permitted_trace": None,
        }

    bound_in_msg = (wh_raw in msg_b) or (wh_hex.encode("ascii") in msg_b.lower())
    if not bound_in_msg:
        return {
            "ok": False,
            "authorized": False,
            "reason": "warrant_hash_missing_from_msg",
            "warrant_hash": wh_hex,
            "warrant_bound_in_msg": False,
            "warrant_matches_payload": False,
            "signature_trace": None,
            "permitted_trace": None,
        }

    try:
        payload_wh_int = _parse_warrant_int(payload.get("warrantHash", 0))
    except Exception:
        payload_wh_int = 0
    # Match either full integer or the 64-bit truncated Nat commitment used in Lean
    wh_nat64 = (wh_int & ((1 << 64) - 1)) or 1
    matches_payload = payload_wh_int != 0 and (payload_wh_int == wh_int or payload_wh_int == wh_nat64)
    if not matches_payload:
        return {
            "ok": False,
            "authorized": False,
            "reason": "warrant_hash_mismatch_payload",
            "warrant_hash": wh_hex,
            "warrant_bound_in_msg": True,
            "warrant_matches_payload": False,
            "signature_trace": None,
            "permitted_trace": None,
        }

    sig_res = verify_bip340(pk, sig, msg_b, backend=bip340_backend, work_dir=work_dir)
    if not sig_res.get("ok"):
        return {
            "ok": False,
            "authorized": False,
            "reason": f"bip340_reject:{sig_res.get('reason', 'unknown')}",
            "warrant_hash": wh_hex,
            "warrant_bound_in_msg": True,
            "warrant_matches_payload": True,
            "signature_trace": sig_res,
            "permitted_trace": None,
        }

    perm_res = check_permitted(payload, check_nanoda=check_nanoda, work_dir=work_dir)
    if not perm_res.get("ok"):
        return {
            "ok": False,
            "authorized": False,
            "reason": f"permitted_reject:{perm_res.get('verdict', 'unknown')}",
            "warrant_hash": wh_hex,
            "warrant_bound_in_msg": True,
            "warrant_matches_payload": True,
            "signature_trace": sig_res,
            "permitted_trace": perm_res,
        }

    return {
        "ok": True,
        "authorized": True,
        "reason": "ok",
        "warrant_hash": wh_hex,
        "warrant_bound_in_msg": True,
        "warrant_matches_payload": True,
        "signature_trace": sig_res,
        "permitted_trace": perm_res,
    }
