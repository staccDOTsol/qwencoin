"""p4i/v2: native Qwencoin pay-for-inference consensus and market rules (experimental, unaudited).

Plain-English summary: a buyer signs a running tab (a "ticket") that only ever goes up and never
passes the deposit cap, so every chat message is paid with no on-chain wait. Settled jobs are
rolled into one Merkle root per 12-block epoch (one `p4i_batch` inscription). A second GPU
(the verifier) checks the first GPU's answer cheaply; a wrong answer becomes a BIP340-signed
`p4i_slash` proof that refunds the buyer in full, pays the verifier identically from the
worker's bond, and burns the remainder of the worker's bond to an unspendable `OP_RETURN`.

  p4i_ticket  buyer-signed voucher: {v, op, job_id, buyer_pubkey, cap_sats, spent_sats, nonce,
              prompt_sha256, max_sats, decoding_spec, deposit_txid, ts, sig}. `nonce` and
              `spent_sats` only rise; `spent_sats <= cap_sats`; `max_sats` caps one step's price.
              Tier-1 verifiable tickets require deterministic greedy decoding (temperature == 0,
              no stochastic top_p < 1 or top_k > 1).
  p4i_ask     idle provider's signed quote, {v, op, provider_pubkey, ask_sats, ts, sig}; fresh for 60 s.
  p4i_batch   one per epoch: Merkle root over the settled job receipts.
  p4i_slash   BIP340-signed fraud proof carrying signed commit, reveal, and reexec envelopes so
              anyone can re-check both signatures and the cryptographic fault.

Signatures are BIP340 Schnorr over secp256k1 (the same x-only keys as every qwg identity),
computed with the pure-Python primitives of graph/e2ee.py; hashing is stdlib SHA-256. Money is
integer sats throughout: no floats, no rounding drift. Canonical JSON uses UTF-8
(`ensure_ascii=False`) for Python/JS digest parity.

Verification scope: the code checks signatures, ordering rules, hashes, logit margins, verdict
commit-reveal, canary checks, and integer arithmetic. It does not prove which GPU ran a job,
that two keys belong to different people, or that the deposit transaction exists on chain; the
caller checks deposit_txid and live bonds against a node.
"""
from __future__ import annotations

import decimal
import hashlib
import hmac
import json
import math
import os
import threading
import time
from pathlib import Path
from typing import Any, Sequence

from .e2ee import G, N, P, _point_add, _point_mul, lift_x, pubkey_xonly

VERSION = "p4i/v2"
VERSION_V3 = "p4i/v3"
SUPPORTED_VERSIONS = (VERSION, VERSION_V3)
OP_TICKET, OP_ASK, OP_BATCH, OP_SLASH = "p4i_ticket", "p4i_ask", "p4i_batch", "p4i_slash"
OP_COMMIT, OP_REVEAL, OP_REEXEC, OP_VERDICT_COMMIT = "commit", "reveal", "reexec", "verdict_commit"
DETERMINISTIC_FAULT_KINDS = ("sha256_lie", "qwork_mismatch", "leanify_warrant_mismatch")
FUNDING_RAILS = ("l1_utxo", "ln_hold")
EPOCH_BLOCKS = 12  # same epoch length as graph.protocol.EPOCH_BLOCKS (kept local: no covenant/numpy import)
ASK_TTL_S = 60
IDLE_FLOOR_SATS = 25
DEFAULT_EPSILON_MARGIN = 0.25
POL_LIQUIDITY_ACCOUNT, POL_MINER_ACCOUNT = "pol:liquidity_crank", "pol:qwork_miners"

TAG_TICKET = b"p4i/v2/ticket"
TAG_ASK = b"p4i/v2/ask"
TAG_RECEIPT = b"p4i/v2/receipt"
TAG_TOKENS = b"p4i/v2/tokens"
TAG_VERDICT_COMMIT = b"p4i/v2/verdict_commit"
TAG_LEAF, TAG_NODE = b"\x00", b"\x01"

_HEX = frozenset("0123456789abcdef")
_TWO_256 = 1 << 256
_TWO_256_PLUS_1 = _TWO_256 + 1

_VERDICT_APPROVE = frozenset(("OK", "MATCH", "VALID", "PASS", "SETTLED", "EXACT", "BIT_EXACT", "TRUE"))
_VERDICT_REJECT = frozenset(("SLASH", "MISMATCH", "FAULT", "FAIL", "FRAUD", "REJECT", "SLASHED", "INVALID", "FALSE"))


# ---------------- helpers ----------------
def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(text: str) -> str:
    return _sha(text.encode("utf-8")).hex()


def canonical(obj: Any, *, ensure_ascii: bool = False) -> bytes:
    """Canonical JSON bytes (UTF-8 by default for v2 Python/JS parity; `ensure_ascii=True` for legacy reads)."""
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=ensure_ascii).encode("utf-8")


def _is_hex(s: Any, n: int) -> bool:
    return type(s) is str and len(s) == n and all(c in _HEX for c in s)


def _is_uint(x: Any) -> bool:
    return type(x) is int and x >= 0


def _is_real_num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def _tagged(tag: str, data: bytes) -> bytes:
    t = _sha(tag.encode())
    return _sha(t + t + data)


# ---------------- BIP340 Schnorr (x-only, 32-byte message) ----------------
def schnorr_sign(sec: bytes, msg32: bytes, aux: bytes | None = None) -> bytes:
    if len(msg32) != 32:
        raise ValueError("message must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, G)
    d = d0 if pt[1] % 2 == 0 else N - d0
    px = pt[0].to_bytes(32, "big")
    aux = os.urandom(32) if aux is None else aux
    t = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero")
    r_pt = _point_mul(k0, G)
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + px + msg32), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = lift_x(pub32)
        r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        r_pt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except (ValueError, TypeError):
        return False


def envelope_digest(op: str, env: dict[str, Any]) -> bytes:
    """Canonical 32-byte digest signed by BIP-340 for p4i/v2 envelopes (`commit`, `reveal`, `reexec`, `verdict_commit`)."""
    body = {k: v for k, v in env.items() if k != "sig"}
    return _sha(b"p4i/v2/" + op.encode("ascii") + canonical(body))


def _envelope_signer_field(op: str) -> str:
    if op in (OP_COMMIT, OP_REVEAL):
        return "worker_pubkey"
    if op in (OP_REEXEC, OP_VERDICT_COMMIT):
        return "verifier_pubkey"
    return "pubkey"


def sign_envelope(sec: bytes, op: str, env: dict[str, Any], aux: bytes | None = None, *, version: str | None = None) -> dict[str, Any]:
    """Return a copy of `env` stamped with `v` (`p4i/v2` or `p4i/v3`), `op`, signer pubkey, and a valid BIP-340 `sig`."""
    if not isinstance(env, dict):
        raise ValueError("envelope must be a dict")
    if not isinstance(op, str) or not op:
        raise ValueError("op must be a non-empty string")
    ver = version or env.get("v") or VERSION
    if ver not in SUPPORTED_VERSIONS:
        raise ValueError(f"unsupported version: {ver}")
    pub_hex = pubkey_xonly(sec).hex()
    field = _envelope_signer_field(op)
    out = {k: v for k, v in env.items() if k != "sig"}
    out["v"] = ver
    out["op"] = op
    existing = out.get(field)
    if existing is None:
        out[field] = pub_hex
    elif str(existing).lower() != pub_hex:
        raise ValueError(f"{field} does not match signing secret")
    else:
        out[field] = pub_hex
    out["sig"] = schnorr_sign(sec, envelope_digest(op, out), aux).hex()
    return out


def verify_envelope(op: str, env: Any, expected_pubkey: str | None = None) -> tuple[bool, str]:
    """Verify BIP-340 Schnorr signature and shape of a `p4i/v2` or `p4i/v3` envelope."""
    if not isinstance(env, dict):
        return False, "not_object"
    if env.get("v") not in SUPPORTED_VERSIONS:
        return False, "bad_version"
    if env.get("op") != op:
        return False, "bad_op"
    field = _envelope_signer_field(op)
    pub = env.get(field)
    if not _is_hex(pub, 64):
        return False, "bad_pubkey"
    if expected_pubkey is not None:
        exp = str(expected_pubkey).lower()
        if not _is_hex(exp, 64) or pub != exp:
            return False, "pubkey_mismatch"
    sig = env.get("sig")
    if not _is_hex(sig, 128):
        return False, "missing_or_bad_signature"
    if not schnorr_verify(bytes.fromhex(pub), bytes.fromhex(sig), envelope_digest(op, env)):
        return False, "bad_signature"
    return True, "ok"


# ---------------- 1. spend-cap ticket (optimistic rollup voucher) ----------------
TICKET_FIELDS = ("v", "op", "job_id", "buyer_pubkey", "cap_sats", "spent_sats", "nonce", "prompt_sha256",
                 "max_sats", "decoding_spec", "deposit_txid", "ts")
V3_TICKET_EXTRA_FIELDS = ("funding_rail", "deposit_vout", "ln_payment_hash")


def is_placeholder_txid(txid: Any, *, strict: bool = False) -> bool:
    """Detect synthetic/fake 64-hex txids or payment hashes.

    Always rejects all-zero (`00..00`) and all-FF (`ff..ff`) values. When `strict=True` (default
    for `p4i/v3`), also rejects any single- or two-nibble repeating placeholder such as `bbbb..`
    or `abab..`.
    """
    if not _is_hex(txid, 64):
        return True
    if txid == "0" * 64 or txid == "f" * 64:
        return True
    if strict and len(set(txid)) <= 2:
        return True
    return False


def verify_utxo_via_rpc(
    cli_fn: Any,
    deposit_txid: str,
    cap_sats: int,
    *,
    vout: int = 0,
    min_confirmations: int = 1,
) -> tuple[bool, str]:
    """Verify an L1 funding UTXO against a live node RPC (`gettxout`). Fail-closed on any error."""
    if is_placeholder_txid(deposit_txid, strict=True):
        return False, "placeholder_deposit_txid"
    if not _is_uint(vout) or not _is_uint(cap_sats) or cap_sats <= 0:
        return False, "bad_deposit_params"
    try:
        out = cli_fn("gettxout", deposit_txid, int(vout), False)
    except Exception:
        return False, "utxo_rpc_error"
    if not isinstance(out, dict):
        return False, "deposit_utxo_missing_or_spent"
    confs = out.get("confirmations", 0)
    if type(confs) is not int or confs < min_confirmations:
        return False, "deposit_unconfirmed"
    raw_val = out.get("value")
    if not _is_real_num(raw_val) or raw_val <= 0:
        return False, "bad_deposit_value"
    val_sats = round(float(raw_val) * 1e8)
    if val_sats < cap_sats:
        return False, "deposit_below_cap"
    return True, "ok"


def verify_ticket_funding(
    ticket: dict[str, Any],
    *,
    utxo_verifier: Any = None,
    ln_verifier: Any = None,
    strict_placeholder: bool = True,
) -> tuple[bool, str]:
    """Fail-closed funding proof verification for a spend-cap ticket (L1 UTXO or LN hold invoice)."""
    rail = str(ticket.get("funding_rail") or ("ln_hold" if ticket.get("ln_payment_hash") else "l1_utxo")).strip().lower()
    cap = ticket.get("cap_sats")
    buyer = ticket.get("buyer_pubkey")
    if rail not in FUNDING_RAILS:
        return False, "bad_funding_rail"

    if rail == "ln_hold":
        phash = ticket.get("ln_payment_hash")
        if not _is_hex(phash, 64) or is_placeholder_txid(phash, strict=strict_placeholder):
            return False, "placeholder_ln_payment_hash"
        if ln_verifier is None:
            return False, "unverified_ln_hold_invoice"
        try:
            res = ln_verifier(phash, cap, buyer, ticket)
        except Exception:
            return False, "ln_verifier_error"
        if isinstance(res, tuple) and len(res) == 2:
            return bool(res[0]), str(res[1])
        if isinstance(res, dict):
            if not res.get("ok"):
                return False, str(res.get("reason") or "unverified_ln_hold_invoice")
            amt = res.get("amount_sats")
            if amt is not None and (not _is_uint(amt) or amt < cap):
                return False, "deposit_below_cap"
            return True, "ok"
        return (True, "ok") if res else (False, "unverified_ln_hold_invoice")

    # L1 UTXO funding rail
    txid = ticket.get("deposit_txid")
    if is_placeholder_txid(txid, strict=strict_placeholder):
        return False, "placeholder_deposit_txid"
    if utxo_verifier is None:
        return False, "unverified_deposit"
    try:
        res = utxo_verifier(txid, cap, buyer, ticket)
    except Exception:
        return False, "utxo_verifier_error"
    if isinstance(res, tuple) and len(res) == 2:
        return bool(res[0]), str(res[1])
    if isinstance(res, dict):
        if not res.get("ok"):
            return False, str(res.get("reason") or "unverified_deposit")
        val_sats = res.get("value_sats")
        if val_sats is not None and (not _is_uint(val_sats) or val_sats < cap):
            return False, "deposit_below_cap"
        if res.get("unspent") is False:
            return False, "deposit_utxo_spent"
        return True, "ok"
    return (True, "ok") if res else (False, "unverified_deposit")


def validate_tier1_decoding_spec(decoding_spec: Any) -> tuple[bool, str]:
    """Enforce greedy deterministic decoding for Tier-1 verifiable p4i/v2 jobs.

    Requires `temperature == 0` and rejects stochastic sampling (`top_p < 1`, `top_k > 1`,
    `do_sample=True`, `min_p != 0`, `typical_p != 1`, `mirostat != 0`).
    """
    if not isinstance(decoding_spec, dict):
        return False, "bad_field:decoding_spec"
    if "temperature" not in decoding_spec:
        return False, "non_deterministic_temperature"
    temp = decoding_spec["temperature"]
    if not _is_real_num(temp) or temp != 0:
        return False, "non_deterministic_temperature"
    if "top_k" in decoding_spec and decoding_spec["top_k"] is not None:
        tk = decoding_spec["top_k"]
        if type(tk) is not int or tk != 1:
            return False, "non_deterministic_top_k"
    if "top_p" in decoding_spec and decoding_spec["top_p"] is not None:
        tp = decoding_spec["top_p"]
        if not _is_real_num(tp) or tp != 1:
            return False, "non_deterministic_top_p"
    if "do_sample" in decoding_spec and decoding_spec["do_sample"] is not None:
        if decoding_spec["do_sample"] is not False:
            return False, "non_deterministic_do_sample"
    if "min_p" in decoding_spec and decoding_spec["min_p"] is not None:
        mp = decoding_spec["min_p"]
        if not _is_real_num(mp) or mp != 0:
            return False, "non_deterministic_min_p"
    if "typical_p" in decoding_spec and decoding_spec["typical_p"] is not None:
        typ = decoding_spec["typical_p"]
        if not _is_real_num(typ) or typ != 1:
            return False, "non_deterministic_typical_p"
    if "mirostat" in decoding_spec and decoding_spec["mirostat"] is not None:
        mir = decoding_spec["mirostat"]
        if mir not in (0, False) or type(mir) not in (int, bool):
            return False, "non_deterministic_mirostat"
    return True, "ok"


def ticket_digest(ticket: dict) -> bytes:
    body = {k: ticket.get(k) for k in TICKET_FIELDS}
    if ticket.get("v") == VERSION_V3:
        for k in V3_TICKET_EXTRA_FIELDS:
            if k in ticket:
                body[k] = ticket[k]
    return _sha(TAG_TICKET + canonical(body))


def build_ticket(sec: bytes, job_id: str, cap_sats: int, spent_sats: int, nonce: int, prompt_sha256: str,
                 max_sats: int, decoding_spec: dict, deposit_txid: str, ts: int | None = None,
                 aux: bytes | None = None, *, version: str = VERSION) -> dict:
    """A signed `p4i_ticket` for the buyer holding `sec` (its x-only pubkey becomes buyer_pubkey)."""
    if version not in SUPPORTED_VERSIONS:
        raise ValueError(f"unsupported version: {version}")
    t = {"v": version, "op": OP_TICKET, "job_id": job_id, "buyer_pubkey": pubkey_xonly(sec).hex(),
         "cap_sats": cap_sats, "spent_sats": spent_sats, "nonce": nonce, "prompt_sha256": prompt_sha256,
         "max_sats": max_sats, "decoding_spec": decoding_spec, "deposit_txid": deposit_txid,
         "ts": int(time.time()) if ts is None else ts}
    t["sig"] = schnorr_sign(sec, ticket_digest(t), aux).hex()
    return t


def build_v3_ticket(
    sec: bytes,
    job_id: str,
    cap_sats: int,
    spent_sats: int,
    nonce: int,
    prompt_sha256: str,
    max_sats: int,
    decoding_spec: dict,
    *,
    deposit_txid: str | None = None,
    deposit_vout: int = 0,
    ln_payment_hash: str | None = None,
    ts: int | None = None,
    aux: bytes | None = None,
) -> dict:
    """Build a BIP-340 signed `p4i/v3` ticket funded by either an L1 UTXO or a Lightning hold invoice."""
    if ln_payment_hash is not None:
        funding_rail = "ln_hold"
        dep = deposit_txid if deposit_txid is not None else ln_payment_hash
    elif deposit_txid is not None:
        funding_rail = "l1_utxo"
        dep = deposit_txid
    else:
        raise ValueError("either deposit_txid or ln_payment_hash is required")
    t: dict[str, Any] = {
        "v": VERSION_V3,
        "op": OP_TICKET,
        "job_id": job_id,
        "buyer_pubkey": pubkey_xonly(sec).hex(),
        "cap_sats": cap_sats,
        "spent_sats": spent_sats,
        "nonce": nonce,
        "prompt_sha256": prompt_sha256,
        "max_sats": max_sats,
        "decoding_spec": decoding_spec,
        "deposit_txid": dep,
        "funding_rail": funding_rail,
        "ts": int(time.time()) if ts is None else ts,
    }
    if funding_rail == "l1_utxo":
        t["deposit_vout"] = int(deposit_vout)
    else:
        t["ln_payment_hash"] = ln_payment_hash
    t["sig"] = schnorr_sign(sec, ticket_digest(t), aux).hex()
    return t


def _ticket_shape(t) -> str | None:
    """None when the ticket is well formed, else the reason."""
    if not isinstance(t, dict):
        return "not_object"
    if t.get("v") not in SUPPORTED_VERSIONS:
        return "bad_version"
    if t.get("op") != OP_TICKET:
        return "bad_op"
    if type(t.get("job_id")) is not str or not t["job_id"]:
        return "bad_field:job_id"
    for k, n in (("buyer_pubkey", 64), ("prompt_sha256", 64), ("deposit_txid", 64), ("sig", 128)):
        if not _is_hex(t.get(k), n):
            return "bad_field:" + k
    # Always reject zero / all-FF fake deposit_txid across both v2 and v3
    if is_placeholder_txid(t["deposit_txid"], strict=(t.get("v") == VERSION_V3)):
        return "placeholder_deposit_txid"
    if t.get("v") == VERSION_V3:
        rail = t.get("funding_rail", "l1_utxo")
        if rail not in FUNDING_RAILS:
            return "bad_field:funding_rail"
        if rail == "l1_utxo" and "deposit_vout" in t and not _is_uint(t["deposit_vout"]):
            return "bad_field:deposit_vout"
        if rail == "ln_hold":
            if not _is_hex(t.get("ln_payment_hash"), 64) or is_placeholder_txid(t.get("ln_payment_hash"), strict=True):
                return "placeholder_ln_payment_hash"
    for k in ("cap_sats", "spent_sats", "nonce", "max_sats", "ts"):
        if not _is_uint(t.get(k)):
            return "bad_field:" + k
    if not isinstance(t.get("decoding_spec"), dict):
        return "bad_field:decoding_spec"
    return None


def verify_spend_cap_ticket(
    ticket: dict,
    prev_nonce: int,
    prev_spent: int,
    cost_sats: int = 0,
    *,
    require_tier1: bool = True,
    utxo_verifier: Any = None,
    ln_verifier: Any = None,
    require_funding_proof: bool | None = None,
) -> tuple[bool, str]:
    """(ok, reason). Order: shape (+ placeholder txid reject), BIP340 signature, Tier-1 greedy decoding spec,
    fail-closed funding proof (mandatory on `p4i/v3` or when `require_funding_proof=True`), nonce > prev_nonce,
    spent >= prev_spent + cost, this step's price <= max_sats, spent <= cap. Pass prev_nonce=-1,
    prev_spent=0 for a job's first ticket."""
    bad = _ticket_shape(ticket)
    if bad:
        return False, bad
    if not schnorr_verify(bytes.fromhex(ticket["buyer_pubkey"]), bytes.fromhex(ticket["sig"]), ticket_digest(ticket)):
        return False, "bad_signature"
    if require_tier1:
        ok_dec, why_dec = validate_tier1_decoding_spec(ticket["decoding_spec"])
        if not ok_dec:
            return False, why_dec
    need_funding = (ticket.get("v") == VERSION_V3) if require_funding_proof is None else bool(require_funding_proof)
    if need_funding or utxo_verifier is not None or ln_verifier is not None:
        ok_fund, why_fund = verify_ticket_funding(
            ticket,
            utxo_verifier=utxo_verifier,
            ln_verifier=ln_verifier,
            strict_placeholder=(ticket.get("v") == VERSION_V3 or need_funding),
        )
        if not ok_fund:
            return False, why_fund
    if ticket["nonce"] <= prev_nonce:
        return False, "nonce_not_monotonic"
    if ticket["spent_sats"] < prev_spent + cost_sats:
        return False, "spent_below_prev_plus_cost"
    if ticket["spent_sats"] - prev_spent > ticket["max_sats"]:
        return False, "exceeds_max_sats"
    if ticket["spent_sats"] > ticket["cap_sats"]:
        return False, "overdraft"
    return True, "ok"


# ---------------- 1b. epoch batch (one L1 inscription per 12 blocks) ----------------
RECEIPT_KEYS = ("job_id", "buyer_pubkey", "worker_pubkey", "verifier_pubkey", "spot_sats", "slashed",
                "prompt_sha256", "output_sha256", "nonce")


def receipt_leaf(job: dict) -> bytes:
    return _sha(TAG_LEAF + TAG_RECEIPT + canonical({k: job.get(k) for k in RECEIPT_KEYS}))


def _merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            # an odd node moves up unchanged (no duplicate-last, so no second-preimage ambiguity)
            nxt.append(_sha(TAG_NODE + cur[i] + cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels


def merkle_root(leaves: list[bytes]) -> bytes:
    return _merkle_levels(leaves)[-1][0] if leaves else _sha(b"p4i/v2/empty")


def build_epoch_batch(settled_jobs: list[dict], epoch: int, tip_hash: str) -> dict:
    """The `p4i_batch` for one epoch. Jobs are sorted by job_id, so the root ignores input order."""
    if not _is_uint(epoch):
        raise ValueError("epoch must be a non-negative int")
    if not _is_hex(tip_hash, 64):
        raise ValueError("tip_hash must be 64 hex chars")
    jobs = sorted(settled_jobs, key=lambda j: str(j.get("job_id")))
    ids = [j.get("job_id") for j in jobs]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate job_id in epoch")
    return {"v": VERSION, "op": OP_BATCH, "epoch": epoch, "epoch_blocks": EPOCH_BLOCKS, "tip_hash": tip_hash,
            "n_jobs": len(jobs), "total_sats": sum(int(j.get("spot_sats") or 0) for j in jobs),
            "merkle_root": merkle_root([receipt_leaf(j) for j in jobs]).hex(), "job_ids": ids}


def merkle_proof(settled_jobs: list[dict], job_id: str) -> list[tuple[str, str]]:
    """Sibling path [(side, hash_hex)] for `job_id`; side is 'L' or 'R' (where the sibling sits)."""
    jobs = sorted(settled_jobs, key=lambda j: str(j.get("job_id")))
    idx = [j.get("job_id") for j in jobs].index(job_id)
    path = []
    for level in _merkle_levels([receipt_leaf(j) for j in jobs])[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            path.append(("L" if sib < idx else "R", level[sib].hex()))
        idx //= 2
    return path


def verify_merkle_proof(job: dict, path: list[tuple[str, str]], root_hex: str) -> bool:
    h = receipt_leaf(job)
    for side, sib in path:
        s = bytes.fromhex(sib)
        h = _sha(TAG_NODE + (s + h if side == "L" else h + s))
    return h.hex() == root_hex


# ---------------- 2. verification: token-ID hash, logit-margin prefill, commit-reveal, canary, bond-weighted election ----------------
def hash_token_ids(token_ids: Sequence[int]) -> str:
    """Canonical domain-separated SHA-256 over exact integer token IDs (avoids lossy UTF-8 BPE re-encoding)."""
    if not isinstance(token_ids, (list, tuple)):
        raise ValueError("token_ids must be a list or tuple of non-negative ints")
    buf = bytearray(TAG_TOKENS)
    buf.extend(len(token_ids).to_bytes(8, "big"))
    for tid in token_ids:
        if type(tid) is not int or not (0 <= tid < (1 << 32)):
            raise ValueError("each token_id must be a uint32 int")
        buf.extend(tid.to_bytes(4, "big"))
    return _sha(bytes(buf)).hex()


def verify_token_ids_hash(worker_tokens: Sequence[int], verifier_tokens: Sequence[int]) -> dict[str, Any]:
    """Compare canonical SHA-256 digests of exact integer token-ID sequences."""
    w, v = hash_token_ids(worker_tokens), hash_token_ids(verifier_tokens)
    return {
        "matched": w == v,
        "bit_exact": w == v,
        "worker_tokens_sha256": w,
        "verifier_tokens_sha256": v,
        "n_worker": len(worker_tokens),
        "n_verifier": len(verifier_tokens),
    }


def verify_logit_margin(
    worker_token: int,
    argmax_token: int,
    logit_argmax: float,
    logit_worker: float,
    epsilon_margin: float = DEFAULT_EPSILON_MARGIN,
) -> dict[str, Any]:
    """Logit-margin slashing check: only slash when `worker_token != argmax_token` AND
    `logit_argmax - logit_worker > epsilon_margin` (protects honest workers from near-tied FP drift)."""
    if type(worker_token) is not int or worker_token < 0:
        raise ValueError("worker_token must be a non-negative int")
    if type(argmax_token) is not int or argmax_token < 0:
        raise ValueError("argmax_token must be a non-negative int")
    if not (_is_real_num(logit_argmax) and _is_real_num(logit_worker)):
        raise ValueError("logits must be finite real numbers")
    if not _is_real_num(epsilon_margin) or epsilon_margin < 0:
        raise ValueError("epsilon_margin must be a finite non-negative number")
    margin = float(logit_argmax) - float(logit_worker)
    eps = float(epsilon_margin)
    if worker_token == argmax_token:
        matched, slashable, reason = True, False, "exact_argmax_match"
    elif margin > eps:
        matched, slashable, reason = False, True, "logit_margin_exceeded"
    else:
        matched, slashable, reason = False, False, "within_fp_margin"
    return {
        "matched": matched,
        "slashable": slashable,
        "worker_token": worker_token,
        "argmax_token": argmax_token,
        "margin": margin,
        "epsilon_margin": eps,
        "reason": reason,
    }


def verify_prefill_argmax(
    output_tokens: list[int],
    verifier_top1_tokens: list[int],
    *,
    logit_argmaxs: Sequence[float] | None = None,
    logit_workers: Sequence[float] | None = None,
    epsilon_margin: float = DEFAULT_EPSILON_MARGIN,
) -> dict[str, Any]:
    """Verify generated tokens against one batched prefill pass over prompt + output.

    When `logit_argmaxs` and `logit_workers` are provided, token mismatches with
    `logit_argmax - logit_worker <= epsilon_margin` are tolerated as cross-hardware FP drift
    (`slashable=False`); only mismatches strictly exceeding `epsilon_margin` (or length / type
    mismatches) are slashable.
    """
    a, b = list(output_tokens), list(verifier_top1_tokens)
    n = min(len(a), len(b))
    use_margins = logit_argmaxs is not None or logit_workers is not None
    if use_margins:
        if logit_argmaxs is None or logit_workers is None:
            raise ValueError("both logit_argmaxs and logit_workers must be provided together")
        if len(logit_argmaxs) < n or len(logit_workers) < n:
            raise ValueError("logit arrays shorter than token prefix")
        if not _is_real_num(epsilon_margin) or epsilon_margin < 0:
            raise ValueError("epsilon_margin must be a finite non-negative number")
    first = -1
    first_slashable = -1
    within_margin: list[int] = []
    for i in range(n):
        bad_type = type(a[i]) is not int or type(b[i]) is not int
        if bad_type or a[i] != b[i]:
            if first < 0:
                first = i
            if bad_type or not use_margins:
                if first_slashable < 0:
                    first_slashable = i
                if not use_margins:
                    break
            else:
                if a[i] < 0 or b[i] < 0:
                    if first_slashable < 0:
                        first_slashable = i
                else:
                    lm = verify_logit_margin(a[i], b[i], logit_argmaxs[i], logit_workers[i], epsilon_margin=epsilon_margin)
                    if lm["slashable"]:
                        if first_slashable < 0:
                            first_slashable = i
                    else:
                        within_margin.append(i)
    if len(a) != len(b):
        if first < 0:
            first = n
        if first_slashable < 0:
            first_slashable = n
    return {
        "matched": first < 0,
        "first_mismatch_idx": first,
        "bit_exact": first < 0,
        "slashable": first_slashable >= 0,
        "first_slashable_idx": first_slashable,
        "within_margin_mismatches": within_margin,
        "n_output": len(a),
        "n_verifier": len(b),
    }


def verify_output_hash_exact(worker_answer: str, verifier_answer: str) -> dict:
    """Exact SHA-256 comparison of the UTF-8 bytes (no trimming, no case folding) for full greedy re-execution."""
    w, v = sha256_hex(worker_answer), sha256_hex(verifier_answer)
    return {"matched": w == v, "bit_exact": w == v, "worker_sha256": w, "verifier_sha256": v}


def commit_verdict(verifier_pk: str, verdict: str, nonce: str | bytes) -> str:
    """Verifier verdict commitment `SHA256(TAG || verifier_pk || len(verdict) || verdict || len(nonce) || nonce)`.

    Verifiers publish this 64-hex commit BEFORE revealing their verdict so they cannot copy or
    rubber-stamp after seeing peer verdicts or canary disclosures. Only canonical approve/reject
    verdicts are accepted.
    """
    if not isinstance(verifier_pk, str) or not _is_hex(verifier_pk.lower(), 64):
        raise ValueError("verifier_pk must be a 64-char hex pubkey")
    if not isinstance(verdict, str) or not verdict.strip():
        raise ValueError("verdict must be a non-empty string")
    v_norm = verdict.strip().upper()
    if v_norm not in _VERDICT_APPROVE and v_norm not in _VERDICT_REJECT:
        raise ValueError("verdict must be a canonical approve or reject verdict")
    if isinstance(nonce, (bytes, bytearray)):
        nonce_b = bytes(nonce)
    elif isinstance(nonce, str):
        nonce_b = nonce.encode("utf-8")
    else:
        raise ValueError("nonce must be str or bytes")
    if not nonce_b:
        raise ValueError("nonce must be non-empty")
    v_b = v_norm.encode("utf-8")
    preimage = (
        TAG_VERDICT_COMMIT
        + bytes.fromhex(verifier_pk.lower())
        + len(v_b).to_bytes(4, "big") + v_b
        + len(nonce_b).to_bytes(4, "big") + nonce_b
    )
    return _sha(preimage).hex()


def verify_verdict_commit(commit_hex: str, verifier_pk: str, verdict: str, nonce: str | bytes) -> bool:
    """Constant-time check that `(verifier_pk, verdict, nonce)` opens `commit_hex`."""
    try:
        if not isinstance(commit_hex, str) or not _is_hex(commit_hex.lower(), 64):
            return False
        expected = commit_verdict(verifier_pk, verdict, nonce)
        return hmac.compare_digest(commit_hex.lower(), expected)
    except (ValueError, TypeError):
        return False


def verify_canary_verdict(is_canary: bool, planted_fault: bool, verifier_verdict: str) -> dict[str, Any]:
    """Audit a verifier's verdict against an indistinguishable canary job.

    A lazy verifier rubber-stamping `OK` on a canary with `planted_fault=True` (or blindly
    slashing a clean canary with `planted_fault=False`) fails with `slash_verifier=True`.
    """
    v_norm = verifier_verdict.strip().upper() if isinstance(verifier_verdict, str) else ""
    if v_norm in _VERDICT_APPROVE:
        approved = True
    elif v_norm in _VERDICT_REJECT:
        approved = False
    else:
        return {
            "ok": False,
            "slash_verifier": False,
            "reason": "invalid_verdict",
            "is_canary": bool(is_canary),
            "planted_fault": bool(planted_fault),
            "verdict": v_norm,
        }
    if not is_canary:
        return {
            "ok": True,
            "slash_verifier": False,
            "reason": "not_canary",
            "is_canary": False,
            "planted_fault": bool(planted_fault),
            "verdict": v_norm,
        }
    if planted_fault:
        if approved:
            return {
                "ok": False,
                "slash_verifier": True,
                "reason": "canary_fault_missed_rubber_stamp",
                "is_canary": True,
                "planted_fault": True,
                "verdict": v_norm,
            }
        return {
            "ok": True,
            "slash_verifier": False,
            "reason": "canary_fault_caught",
            "is_canary": True,
            "planted_fault": True,
            "verdict": v_norm,
        }
    if approved:
        return {
            "ok": True,
            "slash_verifier": False,
            "reason": "canary_clean_passed",
            "is_canary": True,
            "planted_fault": False,
            "verdict": v_norm,
        }
    return {
        "ok": False,
        "slash_verifier": True,
        "reason": "canary_clean_false_slash",
        "is_canary": True,
        "planted_fault": False,
        "verdict": v_norm,
    }


def elect_verifier(
    anchor_blockhash: str,
    commit_hash: str,
    bonded_candidates: dict[str, int] | Sequence[Any],
    exclude_worker: str,
    *,
    job_id: str = "",
) -> str | None:
    """Post-commit, bond-weighted deterministic verifier election.

    Requires `anchor_blockhash` (non-empty) and post-commit 64-hex `commit_hash` so the worker
    cannot grind `job_id` before committing. Uses `SHA256(anchor_blockhash || commit_hash || pk)`
    (with optional `job_id` when supplied).

    When `bonded_candidates` provides live `bond_sats` (a `{pk: bond_sats}` dict, `(pk, bond_sats)`
    pairs, or `{"pubkey": pk, "bond_sats": sats}` dicts), rejects all `bond_sats <= 0` entries
    and weights selection proportionally to `bond_sats` via deterministic Efraimidis-Spirakis
    exponential rendezvous (`argmin_pk (-ln(1 - U_pk) / bond_sats)` using 96-digit `Decimal`,
    which is Sybil-splitting invariant and reduces identically to lowest SHA-256 under equal bonds).
    Always excludes `exclude_worker`. Returns `None` when no eligible bonded candidate exists.
    """
    if not isinstance(anchor_blockhash, str) or not anchor_blockhash.strip():
        raise ValueError("anchor_blockhash must be a non-empty string")
    if not isinstance(commit_hash, str) or not _is_hex(commit_hash.lower(), 64):
        raise ValueError("commit_hash must be a 64-char hex digest (post-commit election required)")
    anchor = anchor_blockhash.strip().lower()
    commit = commit_hash.lower()
    worker = str(exclude_worker or "").lower()

    weights: dict[str, int] = {}
    if isinstance(bonded_candidates, dict):
        for raw_pk, raw_bond in bonded_candidates.items():
            pk = str(raw_pk).lower()
            if not _is_hex(pk, 64) or pk == worker:
                continue
            if type(raw_bond) is not int or raw_bond <= 0:
                continue
            weights[pk] = raw_bond
    else:
        for item in bonded_candidates or ():
            if isinstance(item, tuple) and len(item) == 2:
                pk, raw_bond = str(item[0]).lower(), item[1]
                if _is_hex(pk, 64) and pk != worker and type(raw_bond) is int and raw_bond > 0:
                    weights[pk] = max(weights.get(pk, 0), raw_bond)
            elif isinstance(item, dict):
                pk = str(item.get("pubkey") or item.get("provider_pubkey") or "").lower()
                raw_bond = item.get("bond_sats")
                if _is_hex(pk, 64) and pk != worker and type(raw_bond) is int and raw_bond > 0:
                    weights[pk] = max(weights.get(pk, 0), raw_bond)
            elif isinstance(item, str):
                pk = item.lower()
                if _is_hex(pk, 64) and pk != worker:
                    weights.setdefault(pk, 1)

    if not weights:
        return None

    extra = str(job_id) if job_id else ""
    unique_weights = set(weights.values())
    if len(unique_weights) == 1:
        best_digest: bytes | None = None
        best_key: str | None = None
        for pk in weights:
            digest = _sha((anchor + commit + extra + pk).encode("utf-8"))
            if best_digest is None or (digest, pk) < (best_digest, best_key):
                best_digest, best_key = digest, pk
        return best_key

    with decimal.localcontext() as ctx:
        ctx.prec = 96
        denom = decimal.Decimal(_TWO_256_PLUS_1)
        best_score: decimal.Decimal | None = None
        best_key = None
        for pk, bond_sats in weights.items():
            digest = _sha((anchor + commit + extra + pk).encode("utf-8"))
            h_int = int.from_bytes(digest, "big")
            one_minus_u = decimal.Decimal(_TWO_256 - h_int) / denom
            score = (-one_minus_u.ln()) / decimal.Decimal(bond_sats)
            if best_score is None or (score, pk) < (best_score, best_key):
                best_score, best_key = score, pk
        return best_key


# ---------------- 4. settlement split (exact integers) ----------------
def compute_settlement_split(
    spot_sats: int,
    slashed: bool = False,
    worker_bond_sats: int | None = None,
) -> dict[str, Any]:
    """Exact integer settlement split with symmetric verifier incentive.

    Honest (`slashed=False`): 10% protocol fee (60% `pol:liquidity_crank`, 40% `pol:qwork_miners`),
    15% verifier (`verifier_sats`), worker takes exact remainder.

    Slashed (`slashed=True`): buyer receives 100% refund (`buyer_refund_sats = spot_sats`),
    `worker_sats = 0`, `protocol_fee_sats = 0`, and verifier receives the **identical**
    `verifier_sats = (spot_sats * 15) // 100` funded from `worker_bond_sats` (not from the buyer's
    refund). When `worker_bond_sats` is supplied, requires `worker_bond_sats >= verifier_sats` and
    sets `bond_burn_sats = worker_bond_sats - verifier_sats` (burned to unspendable `OP_RETURN`).
    """
    if not _is_uint(spot_sats):
        raise ValueError("spot_sats must be a non-negative int")
    if worker_bond_sats is not None and not _is_uint(worker_bond_sats):
        raise ValueError("worker_bond_sats must be a non-negative int")

    ver = (spot_sats * 15) // 100
    if slashed:
        if worker_bond_sats is not None:
            if worker_bond_sats < ver:
                raise ValueError("worker_bond_sats must be >= verifier_sats")
            bond_burn = worker_bond_sats - ver
        else:
            bond_burn = 0
        out = {
            "worker_sats": 0,
            "verifier_sats": ver,
            "protocol_fee_sats": 0,
            "pol_crank_sats": 0,
            "miner_crank_sats": 0,
            "buyer_refund_sats": spot_sats,
            "verifier_funded_from_bond": True,
            "bond_burn_sats": bond_burn,
            "worker_bond_sats": worker_bond_sats,
        }
        assert out["buyer_refund_sats"] == spot_sats
        assert out["verifier_sats"] == ver
        if worker_bond_sats is not None:
            assert out["verifier_sats"] + out["bond_burn_sats"] == worker_bond_sats
    else:
        fee = (spot_sats * 10) // 100
        pol = (fee * 60) // 100
        out = {
            "worker_sats": spot_sats - fee - ver,
            "verifier_sats": ver,
            "protocol_fee_sats": fee,
            "pol_crank_sats": pol,
            "miner_crank_sats": fee - pol,
            "buyer_refund_sats": 0,
            "verifier_funded_from_bond": False,
            "bond_burn_sats": 0,
            "worker_bond_sats": worker_bond_sats,
        }
        assert out["worker_sats"] + out["verifier_sats"] + out["pol_crank_sats"] + out["miner_crank_sats"] == spot_sats
        assert out["pol_crank_sats"] + out["miner_crank_sats"] == out["protocol_fee_sats"]
    return {"spot_sats": spot_sats, "slashed": bool(slashed), **out}


# ---------------- 1c. slash proof ----------------
def _extract_commit_hash(commit_env: dict[str, Any]) -> str:
    """Validate a worker `commit` envelope's hash binding and return its canonical bound commit hash.

    Requires at least one of `output_sha256` or `tokens_sha256` (64-hex). If `commit_hash` is also
    present, it MUST equal the canonical bound hash (`tokens_sha256` when present, else `output_sha256`)
    so workers cannot bypass commit-reveal binding or grind `commit_hash` to steer verifier election.
    """
    out_sha = commit_env.get("output_sha256")
    tok_sha = commit_env.get("tokens_sha256")
    if out_sha is not None and not _is_hex(out_sha, 64):
        raise ValueError("bad_commit:output_sha256")
    if tok_sha is not None and not _is_hex(tok_sha, 64):
        raise ValueError("bad_commit:tokens_sha256")
    if out_sha is None and tok_sha is None:
        raise ValueError("bad_commit:missing_output_or_tokens_sha256")
    bound = tok_sha if tok_sha is not None else out_sha
    explicit = commit_env.get("commit_hash")
    if explicit is not None and (not _is_hex(explicit, 64) or explicit != bound):
        raise ValueError("bad_commit:commit_hash_mismatch")
    return bound


def _detect_slash_faults(
    commit_env: dict[str, Any],
    reveal_env: dict[str, Any],
    reexec_env: dict[str, Any],
    *,
    epsilon_margin: float = DEFAULT_EPSILON_MARGIN,
) -> tuple[list[str], dict[str, Any]]:
    """Evaluate cryptographic faults between verified `commit`, `reveal`, and `reexec` envelopes."""
    _extract_commit_hash(commit_env)
    if "answer" not in reveal_env or not isinstance(reveal_env["answer"], str):
        raise ValueError("reveal answer must be a string")
    delivered = sha256_hex(reveal_env["answer"])
    if reveal_env.get("output_sha256") is not None:
        if not _is_hex(reveal_env["output_sha256"], 64) or reveal_env["output_sha256"] != delivered:
            raise ValueError("reveal output_sha256 contradicts answer")

    re_sha = reexec_env.get("output_sha256")
    re_ans = reexec_env.get("answer")
    if re_sha is not None and not _is_hex(re_sha, 64):
        raise ValueError("reexec output_sha256 must be 64-hex")
    if re_ans is not None and not isinstance(re_ans, str):
        raise ValueError("reexec answer must be a string")
    if isinstance(re_ans, str):
        re_ans_sha = sha256_hex(re_ans)
        if re_sha is not None and re_sha != re_ans_sha:
            raise ValueError("reexec output_sha256 contradicts answer")
        ref: str | None = re_ans_sha
    else:
        ref = re_sha

    raw_tokens = reveal_env.get("tokens")
    tokens_list = raw_tokens if isinstance(raw_tokens, list) else []
    delivered_tokens_sha: str | None = None
    tokens_valid = False
    if isinstance(raw_tokens, list):
        try:
            delivered_tokens_sha = hash_token_ids(raw_tokens)
            tokens_valid = True
        except ValueError:
            delivered_tokens_sha = None

    faults: list[str] = []
    if commit_env.get("output_sha256") is not None and delivered != commit_env.get("output_sha256"):
        faults.append("reveal_hash_mismatch_commit")
    if commit_env.get("tokens_sha256") is not None:
        if delivered_tokens_sha is None or delivered_tokens_sha != commit_env.get("tokens_sha256"):
            faults.append("reveal_tokens_hash_mismatch_commit")

    fp_margin_tolerated = False
    top1 = reexec_env.get("top1_tokens")
    if top1 is not None:
        la = reexec_env.get("logit_argmaxs")
        lw = reexec_env.get("logit_workers")
        if la is not None or lw is not None:
            pf = verify_prefill_argmax(
                tokens_list,
                top1,
                logit_argmaxs=la,
                logit_workers=lw,
                epsilon_margin=epsilon_margin,
            )
            if pf["slashable"]:
                faults.append("prefill_argmax_mismatch@%d" % pf["first_slashable_idx"])
            elif not pf["matched"]:
                fp_margin_tolerated = True
        elif "logit_argmax" in reexec_env and "logit_worker" in reexec_env:
            a, b = list(tokens_list), list(top1)
            n = min(len(a), len(b))
            mismatches = [
                i for i in range(n)
                if type(a[i]) is not int or type(b[i]) is not int or a[i] != b[i]
            ]
            same_len = len(a) == len(b)
            if same_len and len(mismatches) == 1:
                idx = mismatches[0]
                if type(a[idx]) is int and type(b[idx]) is int and a[idx] >= 0 and b[idx] >= 0:
                    lm = verify_logit_margin(
                        a[idx],
                        b[idx],
                        reexec_env["logit_argmax"],
                        reexec_env["logit_worker"],
                        epsilon_margin=epsilon_margin,
                    )
                    if lm["slashable"]:
                        faults.append("prefill_argmax_mismatch@%d" % idx)
                    else:
                        fp_margin_tolerated = True
                else:
                    faults.append("prefill_argmax_mismatch@%d" % idx)
            elif mismatches or not same_len:
                # Any length mismatch or multiple mismatched positions cannot be excused by a single scalar margin
                fault_idx = mismatches[0] if mismatches else n
                if len(mismatches) >= 1 and type(a[mismatches[0]]) is int and type(b[mismatches[0]]) is int and a[mismatches[0]] >= 0 and b[mismatches[0]] >= 0:
                    lm0 = verify_logit_margin(
                        a[mismatches[0]],
                        b[mismatches[0]],
                        reexec_env["logit_argmax"],
                        reexec_env["logit_worker"],
                        epsilon_margin=epsilon_margin,
                    )
                    if not lm0["slashable"]:
                        fault_idx = mismatches[1] if len(mismatches) > 1 else n
                faults.append("prefill_argmax_mismatch@%d" % fault_idx)
        else:
            pf = verify_prefill_argmax(tokens_list, top1)
            if not pf["matched"]:
                faults.append("prefill_argmax_mismatch@%d" % pf["first_mismatch_idx"])

    ref_tokens_sha = reexec_env.get("tokens_sha256")
    if ref_tokens_sha is not None and not fp_margin_tolerated:
        if delivered_tokens_sha is None or ref_tokens_sha != delivered_tokens_sha:
            faults.append("reexec_tokens_hash_mismatch")

    if ref is not None and ref != delivered and not fp_margin_tolerated:
        faults.append("reexec_hash_mismatch")

    top1_sha: str | None = None
    if top1 is not None:
        try:
            top1_sha = hash_token_ids(top1)
        except ValueError:
            top1_sha = _sha(canonical(top1)).hex()

    evidence = {
        "commit_sha256": commit_env.get("output_sha256"),
        "commit_tokens_sha256": commit_env.get("tokens_sha256"),
        "delivered_sha256": delivered,
        "reexec_sha256": ref,
        "n_tokens": len(tokens_list),
        "top1_sha256": top1_sha,
        "tokens_sha256": delivered_tokens_sha if tokens_valid else _sha(canonical(tokens_list)).hex(),
        "reexec_tokens_sha256": ref_tokens_sha,
    }
    return faults, evidence


def build_slash_proof(
    job: dict,
    commit_env: dict,
    reveal_env: dict,
    reexec_env: dict,
    *,
    worker_bond_sats: int | None = None,
    epsilon_margin: float = DEFAULT_EPSILON_MARGIN,
) -> dict:
    """BIP340-signed instant fraud proof (`p4i_slash`).

    All three envelopes (`commit_env`, `reveal_env`, `reexec_env`) MUST carry valid BIP-340
    Schnorr signatures from `worker_pubkey` (`commit`, `reveal`) and `verifier_pubkey` (`reexec`)
    respectively, with matching `job_id` and `worker_pubkey != verifier_pubkey`.
    Raises `ValueError` on missing/invalid signatures, mismatched parties, or when no slashable
    fault exists (including cross-hardware FP drift within `epsilon_margin`).
    """
    if not _is_real_num(epsilon_margin) or epsilon_margin < 0:
        raise ValueError("epsilon_margin must be a finite non-negative number")
    jid = job.get("job_id")
    if not isinstance(jid, str) or not jid:
        raise ValueError("job must have a non-empty job_id")
    for name, env in (("commit", commit_env), ("reveal", reveal_env), ("reexec", reexec_env)):
        if not isinstance(env, dict):
            raise ValueError(name + " envelope must be a dict")
        if env.get("job_id") != jid:
            raise ValueError(name + " job_id does not match job")

    worker = str(commit_env.get("worker_pubkey") or job.get("worker_pubkey") or "").lower()
    verifier = str(reexec_env.get("verifier_pubkey") or job.get("verifier_pubkey") or "").lower()
    if not _is_hex(worker, 64) or not _is_hex(verifier, 64) or worker == verifier:
        raise ValueError("verifier must differ from worker and both must be 64-hex pubkeys")

    for op, env, pk in (("commit", commit_env, worker), ("reveal", reveal_env, worker), ("reexec", reexec_env, verifier)):
        ok, why = verify_envelope(op, env, pk)
        if not ok:
            raise ValueError(f"invalid {op} signature: {why}")

    faults, evidence = _detect_slash_faults(commit_env, reveal_env, reexec_env, epsilon_margin=epsilon_margin)
    if not faults:
        raise ValueError("no fault: worker output matches the verifier")

    spot = int(job.get("spot_sats", job.get("spent_sats", 0)))
    bond = worker_bond_sats if worker_bond_sats is not None else job.get("worker_bond_sats")
    split = compute_settlement_split(spot, slashed=True, worker_bond_sats=bond)
    body = {
        "v": VERSION,
        "op": OP_SLASH,
        "job_id": jid,
        "buyer_pubkey": job.get("buyer_pubkey"),
        "worker_pubkey": worker,
        "verifier_pubkey": verifier,
        "faults": faults,
        "burn_worker_bond": True,
        "protocol_fee_sats": 0,
        "buyer_refund_sats": split["buyer_refund_sats"],
        "verifier_sats": split["verifier_sats"],
        "bond_burn_sats": split["bond_burn_sats"],
        "epsilon_margin": float(epsilon_margin),
        "settlement": split,
        "envelopes": {
            "commit": dict(commit_env),
            "reveal": dict(reveal_env),
            "reexec": dict(reexec_env),
        },
        "evidence": evidence,
    }
    body["proof_id"] = _sha(canonical(body)).hex()
    return body


def verify_slash_proof(proof: dict, *, epsilon_margin: float = DEFAULT_EPSILON_MARGIN) -> tuple[bool, str]:
    """Full cryptographic verification of a `p4i_slash` proof.

    Checks structure, `proof_id`, settlement conservation (including equal non-zero
    `verifier_sats` funded from worker bond), real BIP-340 Schnorr signatures on all three
    embedded envelopes (`commit`, `reveal`, `reexec`), rejects `epsilon_margin` downgrade
    below the caller's minimum tolerance, and re-derives the slashable fault.
    """
    try:
        if not isinstance(proof, dict):
            return False, "malformed"
        if not _is_real_num(epsilon_margin) or epsilon_margin < 0:
            return False, "bad_epsilon_margin"
        body = {k: v for k, v in proof.items() if k != "proof_id"}
        if body.get("op") != OP_SLASH or body.get("v") not in SUPPORTED_VERSIONS:
            return False, "bad_op"
        if _sha(canonical(body)).hex() != proof.get("proof_id"):
            return False, "bad_proof_id"
        s = body["settlement"]
        if not body["burn_worker_bond"] or body["protocol_fee_sats"] != 0 or not body["faults"]:
            return False, "bad_terms"
        worker = body["worker_pubkey"]
        verifier = body["verifier_pubkey"]
        if not _is_hex(worker, 64) or not _is_hex(verifier, 64):
            return False, "bad_pubkey"
        if worker == verifier:
            return False, "verifier_is_worker"
        want_split = compute_settlement_split(s["spot_sats"], slashed=True, worker_bond_sats=s.get("worker_bond_sats"))
        if s != want_split or body["buyer_refund_sats"] != s["spot_sats"]:
            return False, "bad_refund"
        if body.get("verifier_sats") != s["verifier_sats"] or body.get("bond_burn_sats") != s["bond_burn_sats"]:
            return False, "bad_refund"

        envs = body.get("envelopes")
        if not isinstance(envs, dict):
            return False, "missing_signed_envelopes"
        jid = body.get("job_id")
        if not isinstance(jid, str) or not jid:
            return False, "bad_job_id"
        for op, pk, err_code in (
            ("commit", worker, "bad_commit_signature"),
            ("reveal", worker, "bad_reveal_signature"),
            ("reexec", verifier, "bad_reexec_signature"),
        ):
            env = envs.get(op)
            if not isinstance(env, dict) or env.get("job_id") != jid:
                return False, err_code
            ok, _why = verify_envelope(op, env, pk)
            if not ok:
                return False, err_code

        body_eps = body.get("epsilon_margin", DEFAULT_EPSILON_MARGIN)
        if not _is_real_num(body_eps) or float(body_eps) < float(epsilon_margin):
            return False, "bad_epsilon_margin"
        derived_faults, derived_ev = _detect_slash_faults(envs["commit"], envs["reveal"], envs["reexec"], epsilon_margin=float(body_eps))
        if not derived_faults or derived_faults != body["faults"] or derived_ev != body.get("evidence"):
            return False, "fault_not_proven"
        return True, "ok"
    except (KeyError, TypeError, ValueError, AttributeError):
        return False, "malformed"


# ---------------- 1d. p4i/v3 deterministic fault verification & covenant v3/P2A burn tx ----------------
def _job_id_hash32(job_id: str) -> bytes:
    return _sha(b"p4i/v3/job:" + str(job_id).encode("utf-8"))


def verify_deterministic_fault(
    fault: dict[str, Any],
    *,
    worker_pubkey: str | None = None,
    verifier_pubkey: str | None = None,
    qwork_eval: Any = None,
    leanify_verify: Any = None,
) -> tuple[bool, str, dict[str, Any]]:
    """Verify an objective deterministic p4i/v3 fault claim suitable for L1 covenant burning.

    Supported kinds:
      - `sha256_lie`:               worker signed `covenant.hash_msg(x, claimed_y)` (`len(x) <= 80`)
                                    where `SHA256(x) != claimed_y` (verifiable via `Bond.slash_lie`).
      - `qwork_mismatch`:           worker signed `covenant.p4i_claim_msg(job_id_32, claimed_32)` and
                                    assigned verifier signed `covenant.p4i_fault_msg(job_id_32, claimed_32, expected_32)`
                                    proving QWork/1 output mismatch (`claimed_32 != expected_32`).
      - `leanify_warrant_mismatch`: worker signed a claimed Lean 4 `nanoda` warrant digest that fails
                                    deterministic verification (`claimed_32 != expected_32`), signed by verifier.
    """
    if not isinstance(fault, dict):
        return False, "bad_deterministic_fault", {}
    kind = str(fault.get("kind") or "").strip().lower()
    if kind not in DETERMINISTIC_FAULT_KINDS:
        return False, "unsupported_fault_kind", {}

    from . import covenant as C

    wpk_hex = str(worker_pubkey or fault.get("worker_pubkey") or "").lower()
    if not _is_hex(wpk_hex, 64):
        return False, "bad_worker_pubkey", {}
    wpk = bytes.fromhex(wpk_hex)

    if kind == "sha256_lie":
        x_hex = fault.get("x_hex")
        y_hex = fault.get("claimed_y")
        sig_hex = fault.get("worker_sig")
        if not isinstance(x_hex, str) or not _is_hex(y_hex, 64) or not _is_hex(sig_hex, 128):
            return False, "bad_sha256_lie_fields", {}
        try:
            x_b = bytes.fromhex(x_hex)
            y_b = bytes.fromhex(y_hex)
            sig_b = bytes.fromhex(sig_hex)
        except ValueError:
            return False, "bad_sha256_lie_hex", {}
        if len(x_b) > C.MAX_X:
            return False, "x_exceeds_tapscript_max", {}
        real_y = _sha(x_b)
        if real_y == y_b:
            return False, "not_a_sha256_lie", {}
        if not C.verify(wpk, sig_b, C.hash_msg(x_b, y_b)):
            return False, "bad_worker_lie_signature", {}
        return True, "ok", {
            "kind": kind,
            "worker_pubkey": wpk_hex,
            "x_hex": x_b.hex(),
            "claimed_y": y_b.hex(),
            "expected_y": real_y.hex(),
            "worker_sig": sig_b.hex(),
        }

    # qwork_mismatch or leanify_warrant_mismatch (uses consensus p4i_fault Tapscript leaf)
    vpk_hex = str(verifier_pubkey or fault.get("verifier_pubkey") or "").lower()
    if not _is_hex(vpk_hex, 64) or vpk_hex == wpk_hex:
        return False, "bad_verifier_pubkey", {}
    vpk = bytes.fromhex(vpk_hex)

    job_id = str(fault.get("job_id") or "")
    if not job_id:
        return False, "missing_job_id", {}
    job_id_32 = bytes.fromhex(fault["job_id_32"]) if _is_hex(fault.get("job_id_32"), 64) else _job_id_hash32(job_id)

    claimed_hex = fault.get("claimed_digest") or fault.get("claimed_work_hex") or fault.get("claimed_warrant_digest")
    expected_hex = fault.get("expected_digest") or fault.get("expected_work_hex") or fault.get("expected_warrant_digest")
    wsig_hex = fault.get("worker_sig")
    vsig_hex = fault.get("verifier_sig")
    if not (_is_hex(claimed_hex, 64) and _is_hex(expected_hex, 64) and _is_hex(wsig_hex, 128) and _is_hex(vsig_hex, 128)):
        return False, "bad_deterministic_fault_fields", {}

    if kind == "qwork_mismatch" and qwork_eval is not None:
        hdr_hex = fault.get("header_hex")
        nonce = fault.get("nonce")
        if not isinstance(hdr_hex, str) or not _is_uint(nonce):
            return False, "missing_qwork_inputs", {}
        try:
            computed = qwork_eval(bytes.fromhex(hdr_hex), int(nonce))
            computed_hex = computed.hex() if isinstance(computed, (bytes, bytearray)) else str(computed).lower()
        except Exception:
            return False, "qwork_eval_error", {}
        if computed_hex != expected_hex:
            return False, "expected_qwork_mismatch", {}
    elif kind == "leanify_warrant_mismatch" and leanify_verify is not None:
        warrant_hex = fault.get("warrant_hex")
        theorem_hash = fault.get("theorem_hash")
        if not isinstance(warrant_hex, str) or not _is_hex(theorem_hash, 64):
            return False, "missing_leanify_inputs", {}
        try:
            res = leanify_verify(bytes.fromhex(warrant_hex), theorem_hash)
        except Exception:
            return False, "leanify_verify_error", {}
        if isinstance(res, dict):
            if res.get("valid") is True:
                return False, "warrant_actually_valid", {}
            exp_d = res.get("expected_digest")
            if exp_d is not None and str(exp_d).lower() != expected_hex:
                return False, "expected_leanify_digest_mismatch", {}
        elif res is True:
            return False, "warrant_actually_valid", {}

    if claimed_hex == expected_hex:
        return False, "no_deterministic_mismatch", {}

    clm_b = bytes.fromhex(claimed_hex)
    exp_b = bytes.fromhex(expected_hex)
    wsig_b = bytes.fromhex(wsig_hex)
    vsig_b = bytes.fromhex(vsig_hex)
    if not C.verify(wpk, wsig_b, C.p4i_claim_msg(job_id_32, clm_b)):
        return False, "bad_worker_claim_signature", {}
    if not C.verify(vpk, vsig_b, C.p4i_fault_msg(job_id_32, clm_b, exp_b)):
        return False, "bad_verifier_fault_signature", {}

    return True, "ok", {
        "kind": kind,
        "job_id": job_id,
        "job_id_32": job_id_32.hex(),
        "worker_pubkey": wpk_hex,
        "verifier_pubkey": vpk_hex,
        "claimed_digest": claimed_hex,
        "expected_digest": expected_hex,
        "worker_sig": wsig_hex,
        "verifier_sig": vsig_hex,
    }


def build_covenant_slash_tx(
    fault_data: dict[str, Any],
    bond: Any,
    outpoint: str,
    stage: int = 1,
) -> dict[str, Any]:
    """Build a real TRUC v3 + 0-sat P2A (`51024e73`) L1 covenant burn transaction for a verified deterministic fault."""
    from . import covenant as C

    kind = str(fault_data.get("kind") or "").strip().lower()
    if kind == "sha256_lie":
        x_b = bytes.fromhex(fault_data["x_hex"])
        y_b = bytes.fromhex(fault_data["claimed_y"])
        wsig_b = bytes.fromhex(fault_data["worker_sig"])
        tx = bond.slash_lie(outpoint, stage, x_b, y_b, wsig_b)
    elif kind in ("qwork_mismatch", "leanify_warrant_mismatch"):
        jid_b = bytes.fromhex(fault_data["job_id_32"])
        clm_b = bytes.fromhex(fault_data["claimed_digest"])
        exp_b = bytes.fromhex(fault_data["expected_digest"])
        wsig_b = bytes.fromhex(fault_data["worker_sig"])
        vsig_b = bytes.fromhex(fault_data["verifier_sig"])
        tx = bond.slash_p4i_fault(outpoint, stage, jid_b, clm_b, wsig_b, exp_b, vsig_b)
    else:
        raise ValueError(f"unsupported deterministic fault kind for covenant burn: {kind}")

    p2a_vout = C.P2A_VOUT if len(tx.vout) > C.P2A_VOUT and bytes(tx.vout[C.P2A_VOUT].scriptPubKey) == bytes(C.P2A_SCRIPT) else None
    return {
        "fault_kind": kind,
        "txid": tx.rehash(),
        "tx_hex": C.tx_hex(tx),
        "version": int(tx.version),
        "outpoint": outpoint,
        "stage": int(stage),
        "burn_sats": int(tx.vout[0].nValue),
        "burn_spk": bytes(tx.vout[0].scriptPubKey).hex(),
        "p2a_vout": p2a_vout,
        "p2a_spk": C.P2A_SCRIPT.hex() if p2a_vout is not None else None,
        "vsize": int(tx.get_vsize()),
    }


# ---------------- 3. utilization curve + reverse auction ----------------
# (load in basis points of total slots, sats): idle 25 -> 50 -> 100 -> 250 -> 500 -> 1000 -> 2500
CURVE = ((0, IDLE_FLOOR_SATS), (2500, 50), (5000, 100), (7500, 250), (10000, 500), (15000, 1000), (20000, 2500))


def compute_utilization_price_sats(active_jobs: int, queue_depth: int, total_slots: int) -> int:
    """Integer piecewise-linear curve over load = (active + queued) / slots; capped at the last anchor."""
    demand = max(0, int(active_jobs)) + max(0, int(queue_depth))
    if demand == 0:
        return IDLE_FLOOR_SATS
    if total_slots <= 0:
        return CURVE[-1][1]
    bps = demand * 10000 // total_slots
    for (x0, p0), (x1, p1) in zip(CURVE, CURVE[1:]):
        if bps < x1:
            return p0 + (p1 - p0) * (bps - x0) // (x1 - x0)
    return CURVE[-1][1]


def ask_digest(ask: dict) -> bytes:
    return _sha(TAG_ASK + canonical({k: ask.get(k) for k in ("v", "op", "provider_pubkey", "ask_sats", "ts")}))


def build_ask(sec: bytes, ask_sats: int, ts: int | None = None, aux: bytes | None = None, *, version: str = VERSION) -> dict:
    if version not in SUPPORTED_VERSIONS:
        raise ValueError(f"unsupported version: {version}")
    a = {"v": version, "op": OP_ASK, "provider_pubkey": pubkey_xonly(sec).hex(), "ask_sats": ask_sats,
         "ts": int(time.time()) if ts is None else ts}
    a["sig"] = schnorr_sign(sec, ask_digest(a), aux).hex()
    return a


def verify_ask(ask: dict) -> tuple[bool, str]:
    """Shape check; a `sig`, when present, must verify (unsigned asks are local telemetry only)."""
    if not isinstance(ask, dict) or not _is_hex(ask.get("provider_pubkey"), 64):
        return False, "bad_field:provider_pubkey"
    if not _is_uint(ask.get("ask_sats")) or ask["ask_sats"] <= 0:
        return False, "bad_field:ask_sats"
    if not _is_uint(ask.get("ts")):
        return False, "bad_field:ts"
    if ask.get("sig") is not None:
        if not _is_hex(ask["sig"], 128) or not schnorr_verify(
                bytes.fromhex(ask["provider_pubkey"]), bytes.fromhex(ask["sig"]), ask_digest(ask)):
            return False, "bad_signature"
    return True, "ok"


def fresh_asks(provider_asks: list[dict] | None, now_ts: int) -> list[dict]:
    """Asks that are well formed, not marked unbonded/busy, no more than 60 s old (5 s clock skew allowed),
    keeping each provider's newest."""
    best: dict[str, dict] = {}
    for a in provider_asks or []:
        if not isinstance(a, dict) or a.get("bonded") is False or a.get("idle") is False:
            continue
        pk, sats, ts = a.get("provider_pubkey", a.get("provider")), a.get("ask_sats"), a.get("ts")
        if type(sats) is not int or sats <= 0 or type(ts) is not int or not -5 <= now_ts - ts <= ASK_TTL_S:
            continue
        key = str(pk)
        if key not in best or ts > best[key]["ts"]:
            best[key] = a
    return sorted(best.values(), key=lambda a: (a["ask_sats"], str(a.get("provider_pubkey", a.get("provider")))))


def compute_clearing_price_sats(active_jobs: int, queue_depth: int, total_slots: int,
                                provider_asks: list[dict] | None = None, now_ts: int | None = None) -> dict:
    """Spare capacity (empty queue and a free slot): clearing = max(25, min(curve, lowest fresh ask)).
    Otherwise the curve alone sets the price, so it climbs with load."""
    now = int(time.time()) if now_ts is None else now_ts
    curve = compute_utilization_price_sats(active_jobs, queue_depth, total_slots)
    asks = fresh_asks(provider_asks, now)
    lowest = asks[0]["ask_sats"] if asks else None
    spare = queue_depth <= 0 and active_jobs < total_slots
    if spare and lowest is not None:
        price, mode = max(IDLE_FLOOR_SATS, min(curve, lowest)), "reverse_auction"
    else:
        price, mode = curve, ("idle_floor" if curve == IDLE_FLOOR_SATS else "utilization_curve")
    return {"clearing_sats": price, "curve_sats": curve, "lowest_ask_sats": lowest, "fresh_asks": len(asks),
            "stale_asks": len(provider_asks or []) - len(asks), "mode": mode, "idle_floor_sats": IDLE_FLOOR_SATS,
            "utilization_bps": (max(0, active_jobs) + max(0, queue_depth)) * 10000 // total_slots if total_slots > 0 else None,
            "active_jobs": active_jobs, "queue_depth": queue_depth, "total_slots": total_slots, "now_ts": now}


# ---------------- 5. native mempool (JSONL, stdlib only, thread-safe) ----------------
class P4IMempool:
    """Append-only JSONL log replayed on open. Events: ticket (a job's newest voucher), claim, ask, settle.
    `path=None` keeps everything in memory. All public methods take one re-entrant lock."""

    def __init__(self, path: str | os.PathLike | None = None, total_slots: int = 8) -> None:
        self.path = Path(path) if path is not None else None
        self.total_slots = total_slots
        self._lock = threading.RLock()
        self._jobs: dict[str, dict] = {}
        self._asks: dict[str, dict] = {}
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                for line in self.path.read_text(encoding="utf-8").splitlines():
                    try:
                        self._apply(json.loads(line))
                    except (ValueError, KeyError, TypeError):
                        continue  # a torn or foreign line never blocks start-up

    # -- log --
    def _append(self, ev: dict) -> None:
        if self.path is not None:
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(ev, separators=(",", ":"), sort_keys=True, ensure_ascii=False) + "\n")
        self._apply(ev)

    def _apply(self, ev: dict) -> None:
        k = ev["k"]
        if k == "ticket":
            t = ev["ticket"]
            j = self._jobs.get(t["job_id"])
            if j is None:
                j = self._jobs[t["job_id"]] = {"job_id": t["job_id"], "status": "open", "submitted_ts": ev["ts"],
                                               "buyer_pubkey": t["buyer_pubkey"], "prompt_sha256": t["prompt_sha256"],
                                               "worker_pubkey": None, "verifier_pubkey": None,
                                               "worker_bond_sats": None,
                                               "base_spent_sats": ev.get("base_spent", 0)}
            j.update(ticket=t, nonce=t["nonce"], spent_sats=t["spent_sats"], cap_sats=t["cap_sats"], max_sats=t["max_sats"])
        elif k == "claim":
            j = self._jobs[ev["job_id"]]
            j.update(status="active", worker_pubkey=ev["worker_pubkey"], claimed_ts=ev["ts"],
                     worker_bond_sats=ev.get("worker_bond_sats"))
        elif k == "ask":
            self._asks[ev["ask"]["provider_pubkey"]] = ev["ask"]
        elif k == "settle":
            rc = ev["receipt"]
            st_name = "verifier_slashed" if rc.get("verifier_slashed") else ("slashed" if rc["slashed"] else "settled")
            self._jobs[ev["job_id"]].update(status=st_name,
                                            receipt=rc, settled_ts=ev["ts"],
                                            worker_pubkey=rc["worker_pubkey"],
                                            verifier_pubkey=rc["verifier_pubkey"])

    @staticmethod
    def _copy(j: dict | None) -> dict | None:
        return None if j is None else json.loads(json.dumps(j))

    # -- API --
    def submit_job(self, ticket: dict, now_ts: int | None = None, prev_nonce: int | None = None,
                   prev_spent: int | None = None, *, utxo_verifier: Any = None, ln_verifier: Any = None,
                   require_funding_proof: bool | None = None) -> dict:
        """Verify and store a `p4i_ticket`. A later ticket for the same job_id must be monotone
        (nonce and spent_sats up, never past cap). For a NEW job_id, `prev_nonce`/`prev_spent` (default
        -1 / 0) are the buyer's running tab from earlier jobs, so one buyer-wide ticket chain can span
        many jobs; this job's price is then spent_sats - prev_spent. Raises ValueError(reason) when rejected."""
        with self._lock:
            old = self._jobs.get(ticket.get("job_id")) if isinstance(ticket, dict) else None
            if old is not None and old["status"] in ("settled", "slashed", "verifier_slashed"):
                raise ValueError("job_closed")
            if old is not None and ticket.get("buyer_pubkey") != old["buyer_pubkey"]:
                raise ValueError("buyer_mismatch")
            if old is not None:
                p_nonce, p_spent = old["nonce"], old["spent_sats"]
            else:
                p_nonce = -1 if prev_nonce is None else prev_nonce
                p_spent = 0 if prev_spent is None else prev_spent
                if type(p_nonce) is not int or not _is_uint(p_spent):
                    raise ValueError("bad_prev")
            ok, why = verify_spend_cap_ticket(
                ticket,
                p_nonce,
                p_spent,
                utxo_verifier=utxo_verifier,
                ln_verifier=ln_verifier,
                require_funding_proof=require_funding_proof,
            )
            if not ok:
                raise ValueError(why)
            self._append({"k": "ticket", "ticket": ticket, "base_spent": p_spent,
                          "ts": int(time.time()) if now_ts is None else now_ts})
            return self._copy(self._jobs[ticket["job_id"]])

    def claim_job(self, job_id: str, worker_pubkey: str, now_ts: int | None = None,
                  *, worker_bond_sats: int | None = None) -> dict:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j["status"] != "open":
                raise ValueError("job_not_open")
            if not _is_hex(worker_pubkey, 64) or worker_pubkey == j["buyer_pubkey"]:
                raise ValueError("bad_worker")
            if worker_bond_sats is not None and (not _is_uint(worker_bond_sats) or worker_bond_sats <= 0):
                raise ValueError("unbonded_worker")
            self._append({"k": "claim", "job_id": job_id, "worker_pubkey": worker_pubkey,
                          "worker_bond_sats": worker_bond_sats,
                          "ts": int(time.time()) if now_ts is None else now_ts})
            return self._copy(j)

    def list_open_jobs(self, limit: int | None = None) -> list[dict]:
        """Jobs not yet claimed, oldest first."""
        with self._lock:
            rows = sorted((j for j in self._jobs.values() if j["status"] == "open"),
                          key=lambda j: (j["submitted_ts"], j["job_id"]))
            return [self._copy(j) for j in (rows if limit is None else rows[:limit])]

    def record_ask(self, ask: dict) -> dict:
        """Store a provider's quote (newest per provider wins). Raises ValueError(reason) when malformed."""
        with self._lock:
            ok, why = verify_ask(ask)
            if not ok:
                raise ValueError(why)
            cur = self._asks.get(ask["provider_pubkey"])
            if cur is not None and ask["ts"] < cur["ts"]:
                raise ValueError("stale_ask")
            self._append({"k": "ask", "ask": ask})
            return dict(ask)

    def get_market_snapshot(self, total_slots: int | None = None, now_ts: int | None = None) -> dict:
        with self._lock:
            now = int(time.time()) if now_ts is None else now_ts
            slots = self.total_slots if total_slots is None else total_slots
            st = [j["status"] for j in self._jobs.values()]
            snap = compute_clearing_price_sats(st.count("active"), st.count("open"), slots, list(self._asks.values()), now)
            snap.update(open_jobs=st.count("open"), settled_jobs=st.count("settled"),
                        slashed_jobs=st.count("slashed"), verifier_slashed_jobs=st.count("verifier_slashed"))
            return snap

    def settle_job(self, job_id: str, worker_pubkey: str | None = None, verifier_pubkey: str | None = None,
                   output_sha256: str | None = None, spot_sats: int | None = None, slashed: bool = False,
                   now_ts: int | None = None, *, worker_bond_sats: int | None = None,
                   verifier_slashed: bool = False) -> dict:
        """Close a job with the exact split; returns the receipt (the leaf `build_epoch_batch` hashes).
        spot_sats defaults to this job's share of the newest ticket (spent_sats minus the
        tab before the job) and may not exceed it."""
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None:
                raise ValueError("unknown_job")
            if j["status"] in ("settled", "slashed", "verifier_slashed"):
                raise ValueError("already_settled")
            owed = j["spent_sats"] - j["base_spent_sats"]  # this job's share of the buyer's tab
            spot = owed if spot_sats is None else spot_sats
            if not _is_uint(spot) or spot > owed:
                raise ValueError("spot_exceeds_spent")
            worker = worker_pubkey or j["worker_pubkey"]
            if not _is_hex(worker, 64) or (verifier_pubkey is not None and (
                    not _is_hex(verifier_pubkey, 64) or verifier_pubkey == worker)):
                raise ValueError("bad_parties")
            bond = worker_bond_sats if worker_bond_sats is not None else j.get("worker_bond_sats")
            if verifier_slashed:
                split = {
                    "spot_sats": spot,
                    "slashed": True,
                    "verifier_slashed": True,
                    "worker_sats": 0,
                    "verifier_sats": 0,
                    "protocol_fee_sats": 0,
                    "pol_crank_sats": 0,
                    "miner_crank_sats": 0,
                    "buyer_refund_sats": spot,
                    "verifier_funded_from_bond": False,
                    "bond_burn_sats": 0,
                    "worker_bond_sats": bond,
                }
            else:
                split = compute_settlement_split(spot, slashed, worker_bond_sats=bond)
            rec = {"job_id": job_id, "buyer_pubkey": j["buyer_pubkey"], "worker_pubkey": worker,
                   "verifier_pubkey": verifier_pubkey, "prompt_sha256": j["prompt_sha256"],
                   "output_sha256": output_sha256, "nonce": j["nonce"], **split}
            self._append({"k": "settle", "job_id": job_id, "receipt": rec, "ts": int(time.time()) if now_ts is None else now_ts})
            return dict(rec)

    def get_job(self, job_id: str) -> dict | None:
        with self._lock:
            return self._copy(self._jobs.get(job_id))

    def list_settled_jobs(self) -> list[dict]:
        """Receipts of every closed job (settled or slashed), ready for `build_epoch_batch`."""
        with self._lock:
            return [dict(j["receipt"]) for j in sorted(self._jobs.values(), key=lambda j: j["job_id"]) if "receipt" in j]


def self_test() -> None:
    """Fast checks (no network): BIP340 round trip, ticket rules, exact split, logit margin, canary, curve."""
    sec = hashlib.sha256(b"p4i-self-test").digest()
    t = build_ticket(sec, "job-1", 1000, 100, 1, "a" * 64, 500, {"temperature": 0}, "b" * 64, ts=1)
    assert verify_spend_cap_ticket(t, 0, 0) == (True, "ok")
    assert verify_spend_cap_ticket(t, 1, 0)[1] == "nonce_not_monotonic"
    bad_t = build_ticket(sec, "job-2", 1000, 100, 2, "a" * 64, 500, {"temperature": 0.7}, "b" * 64, ts=1)
    assert verify_spend_cap_ticket(bad_t, 1, 0) == (False, "non_deterministic_temperature")
    assert all(sum(compute_settlement_split(s)[k] for k in ("worker_sats", "verifier_sats", "pol_crank_sats", "miner_crank_sats")) == s
               for s in range(0, 600))
    assert compute_settlement_split(100, slashed=True, worker_bond_sats=100_000)["verifier_sats"] == 15
    assert compute_settlement_split(100, slashed=True, worker_bond_sats=100_000)["bond_burn_sats"] == 99_985
    assert verify_logit_margin(2, 1, 5.0, 4.8)["slashable"] is False
    assert verify_logit_margin(2, 1, 5.0, 4.0)["slashable"] is True
    assert verify_canary_verdict(True, True, "OK")["slash_verifier"] is True
    assert compute_utilization_price_sats(0, 0, 8) == IDLE_FLOOR_SATS
    print("OK: p4i/v2 self-test passed")


if __name__ == "__main__":
    self_test()
