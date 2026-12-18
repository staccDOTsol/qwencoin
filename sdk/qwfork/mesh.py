"""Qwencoin Capability Mesh v2 (M1): RFC 8785 JCS, RFQ Board, Scoped Delegation & Human-Governed Client.

Python 3.10+ standard library ONLY (zero third-party dependencies).

Implements Part II Sections 2, 3, 4, 6, and 7 of Qwencoin Capability Mesh v2:
1. Strict RFC 8785 (JCS) canonical JSON (`jcs_dumps`, `jcs_loads_strict`, `jcs_hash`):
   - `ensure_ascii=False`, NFC-normalized UTF-8, UTF-16 code-unit sorted keys
     matching JavaScript `JSON.stringify` / RFC 8785 byte-for-byte.
   - Strictly rejects duplicate JSON keys (including post-NFC collisions),
     lone UTF-16 surrogates, non-string dict keys, negative zero, and ALL
     floating-point numbers (`float`, `NaN`, `Infinity`, `-0.0`).
2. Domain-separated BIP-340 Schnorr signing & verification over
   `tagged_hash("qwm/board/v1/" + kind, jcs_bytes)` for the 4 core board kinds:
   - `cap.ask`: strictly indicative (`is_fill=False`, `indicative_only=True`,
     `slashable=False`), BTC unit of account, strict 3-fact `[price, route, counterparty]`
     separation aligned with `qwfork.interop`.
   - `cap.fill_lock`: 2-step mutually countersigned RFQ lock requiring BOTH
     `buyer_sig` and `seller_sig` over identical canonical body, paired with
     `RFQBook` to eliminate double-fill and cancel races.
   - `cap.receipt`: signed delivery receipt over `(job_id, d_out_hex, settlement_txid, outcome)`.
   - `cap.dispute`: signed dispute notice over `(job_id, claim_txid, challenge_txid, evidence_hash)`.
3. Scoped key delegation (`qwm/delegate/v1`) from cold `K_bond` to hot channel-isolated
   `K_session`, enforcing expiry, channel scope, capability allowlist, satoshi cap,
   and strict Tor/onion key isolation (rejecting any `.onion`/`tor` session key
   colliding with `K_bond` or any clearnet session key).
4. Human-governed `SessionBudget` & `MeshClient`:
   - `SessionBudget`: human-approved, revocable, hard-capped micro-settlement budget
     strictly incapable of arming mining, raising its own cap, spawning hosts/children,
     or bypassing `GovernanceGate`.
   - `MeshClient`: zero-trust pages/board reader reusing `qwfork.nosync.NoSyncClient`
     and `qwfork.governance.GovernanceGate`; never auto-signs, never auto-broadcasts,
     and halts cleanly on `stop()` by canceling open indicative asks and revoking budget.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import inspect
import json
import math
import re
import time
import unicodedata
import urllib.error
import urllib.request
from typing import Any, Callable, Sequence

from . import crypto, governance, interop, nosync

# ---------------------------------------------------------------------------
# Exceptions & protocol constants
# ---------------------------------------------------------------------------


class MeshError(ValueError):
    """Base error for Capability Mesh board, RFQ, delegation, and client failures."""


class MeshValidationError(MeshError):
    """Raised when JCS serialization, board messages, RFQ locks, or delegations fail strict checks."""


MESH_SCHEMA = "qwm/board/v1"
MESH_KINDS: tuple[str, ...] = (
    "cap.ask",
    "cap.fill_lock",
    "cap.receipt",
    "cap.dispute",
)
MESH_TIERS: tuple[str, ...] = (
    "tier1_deterministic",
    "tier2_streaming",
)
BOARD_TAG_PREFIX = "qwm/board/v1/"
DELEGATION_TAG = "qwm/delegate/v1"
SESSION_BUDGET_TAG = "qwm/budget/v1"

MAX_BTC_SATS = 21_000_000 * interop.COIN
MAX_UINT64 = (1 << 64) - 1
MAX_ASK_TTL_SECS = 86_400
MAX_NOTES_BYTES = 512

VALID_SETTLEMENT_RAILS: frozenset[str] = frozenset({
    "work_escrow_mech",
    "work_escrow_dispute",
    "spillman_channel",
    "zkapi_payword",
    "htlc_swap",
    "HTLC-TAPROOT",
    "HTLC-P2WSH",
    "HTLC-P2SH",
})

ALLOWED_BUDGET_ACTIONS: frozenset[str] = frozenset({
    "micro_settle",
    "spillman_update",
    "relay_pay",
    "payword_step",
})

# Strict per-fact key allowlists preventing cross-fact contamination across [price, route, counterparty]
_PRICE_FACT_KEYS: frozenset[str] = frozenset({
    "fact_type",
    "unit_of_account",
    "price_btc_sats",
    "price_sats_per_unit",
    "notional_btc_sats",
    "is_fill",
    "fact_hash",
})

_ROUTE_FACT_KEYS: frozenset[str] = frozenset({
    "fact_type",
    "fact_hash",
    "chain",
    "settlement_chain",
    "rail",
    "settlement_rail",
    "settlement_mechanism",
    "source_fork",
    "dest_fork",
    "hops",
    "hop_count",
    "source_htlc_tier",
    "dest_htlc_tier",
    "initiator_timelock",
    "responder_timelock",
    "timelock_a",
    "timelock_b",
    "safe_confs_source",
    "safe_confs_dest",
    "route_type",
    "conversion_asset",
    "conversion_rate_sats",
    "conversion_rate_bps",
    "conversion_rate_num",
    "conversion_rate_den",
    "aggregator_fee_sats",
})

_COUNTERPARTY_FACT_KEYS: frozenset[str] = frozenset({
    "fact_type",
    "fact_hash",
    "pubkey_hex",
    "role",
    "identity_status",
    "bond_sats",
    "vouch_sats",
    "settlement_status",
    "contact",
})

_VALID_MESH_ROLES: frozenset[str] = frozenset({
    "maker",
    "taker",
    "seller",
    "buyer",
    "worker",
    "lp_pool",
    "none",
})

_FORBIDDEN_BUDGET_CAP_SUBSTRINGS: tuple[str, ...] = (
    "arm_min",
    "start_min",
    "enable_min",
    "auto_min",
    "force_min",
    "spawn_host",
    "lease_host",
    "rent_host",
    "host_slot",
    "host_lease",
    "host_rent",
    "slot_rent",
    "spawn_child",
    "birth_child",
    "child_birth",
    "birth_node",
    "spawn_node",
    "self_replicate",
    "raise_cap",
    "increase_cap",
    "modify_budget",
    "bypass_governance",
    "auto_approve",
)

_FORBIDDEN_BUDGET_CAP_TOKENS: frozenset[str] = frozenset({
    "mine",
    "mining",
    "miner",
    "procreate",
    "replicate",
    "autospawn",
})

_ENVELOPE_SIG_FIELDS: frozenset[str] = frozenset({"sig", "buyer_sig", "seller_sig"})

_CAP_ASK_BODY_KEYS: frozenset[str] = frozenset({
    "schema",
    "kind",
    "ask_id",
    "cap_id",
    "tier",
    "spec_hash",
    "unit_of_account",
    "price_btc_sats",
    "ttl_secs",
    "created_at",
    "expires_at",
    "is_fill",
    "indicative_only",
    "slashable",
    "seller_pubkey",
    "notes",
    "three_facts_separated",
    "price",
    "route",
    "counterparty",
})

_CAP_FILL_LOCK_BODY_KEYS: frozenset[str] = frozenset({
    "schema",
    "kind",
    "job_id",
    "ask_id",
    "cap_id",
    "spec_hash",
    "input_hash",
    "unit_of_account",
    "price_btc_sats",
    "route_fact",
    "buyer_pubkey",
    "seller_pubkey",
    "seller_bond_sats",
    "buyer_bond_sats",
    "expiry_height",
    "escrow_spk_hash",
})

_CAP_RECEIPT_BODY_KEYS: frozenset[str] = frozenset({
    "schema",
    "kind",
    "job_id",
    "d_out_hex",
    "settlement_txid",
    "outcome",
    "signer_pubkey",
})

_CAP_DISPUTE_BODY_KEYS: frozenset[str] = frozenset({
    "schema",
    "kind",
    "job_id",
    "claim_txid",
    "challenge_txid",
    "evidence_hash",
    "signer_pubkey",
})

_DELEGATION_BODY_KEYS: frozenset[str] = frozenset({
    "schema",
    "k_bond",
    "k_session",
    "channel_scope",
    "tor_isolated",
    "cap_allowlist",
    "max_sats",
    "expiry_height",
})


# ---------------------------------------------------------------------------
# Strict RFC 8785 (JCS) canonical JSON (integer-only, NFC UTF-8, no floats)
# ---------------------------------------------------------------------------


def _has_lone_surrogate(s: str) -> bool:
    return any(0xD800 <= ord(ch) <= 0xDFFF for ch in s)


def _normalize_nfc_str(s: str, label: str = "string") -> str:
    if type(s) is not str:
        raise MeshValidationError(f"{label} must be a string, got {type(s).__name__}")
    if _has_lone_surrogate(s):
        raise MeshValidationError(f"{label} contains lone UTF-16 surrogate code point")
    norm = unicodedata.normalize("NFC", s)
    if _has_lone_surrogate(norm):
        raise MeshValidationError(f"{label} contains lone UTF-16 surrogate after NFC normalization")
    return norm


def _canonicalize_jcs_value(obj: Any, *, _depth: int = 0) -> Any:
    if _depth > 128:
        raise MeshValidationError("JSON nesting depth exceeds maximum allowed (128)")
    if obj is None:
        return None
    t = type(obj)
    if t is bool:
        return obj
    if t is int:
        return obj
    if t is float or isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise MeshValidationError(f"JCS strictly forbids non-finite float {obj!r}")
        raise MeshValidationError(f"JCS strictly forbids floating-point numbers (got {obj!r}; use integer units)")
    if t is str:
        return _normalize_nfc_str(obj, "string")
    if t is list or t is tuple:
        return [_canonicalize_jcs_value(item, _depth=_depth + 1) for item in obj]
    if t is dict:
        normalized_items: list[tuple[str, Any]] = []
        seen_keys: set[str] = set()
        for k, v in obj.items():
            if type(k) is not str:
                raise MeshValidationError(
                    f"JCS strictly forbids non-string object keys (got {type(k).__name__}: {k!r})"
                )
            k_nfc = _normalize_nfc_str(k, "object key")
            if k_nfc in seen_keys:
                raise MeshValidationError(f"duplicate JSON object key after NFC normalization: {k_nfc!r}")
            seen_keys.add(k_nfc)
            normalized_items.append((k_nfc, _canonicalize_jcs_value(v, _depth=_depth + 1)))
        # RFC 8785 Section 3.2.3: sort object keys by UTF-16 code units (matches JS Object.keys().sort())
        normalized_items.sort(key=lambda kv: kv[0].encode("utf-16-be"))
        return dict(normalized_items)
    raise MeshValidationError(f"JCS does not support value of type {type(obj).__name__}")


def jcs_dumps(obj: Any) -> bytes:
    """Serialize `obj` to strict RFC 8785 (JCS) canonical UTF-8 JSON bytes.

    - `ensure_ascii=False` (raw UTF-8 matching Node.js `JSON.stringify`).
    - NFC-normalized UTF-8 strings and keys.
    - Object keys sorted by UTF-16 code units (RFC 8785 Section 3.2.3).
    - `separators=(",", ":")` (zero insignificant whitespace).
    - Strictly rejects non-string dict keys, duplicate post-NFC keys, lone UTF-16
      surrogates, and ALL floating-point numbers (`float`, `NaN`, `Infinity`, `-0.0`).
    """
    canon = _canonicalize_jcs_value(obj)
    try:
        text = json.dumps(
            canon,
            ensure_ascii=False,
            sort_keys=False,
            separators=(",", ":"),
            allow_nan=False,
        )
        return text.encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as e:
        raise MeshValidationError(f"JCS serialization failed: {e}") from None


def _reject_float(token: str) -> Any:
    raise MeshValidationError(f"JCS strictly forbids floating-point number {token!r}")


def _reject_constant(token: str) -> Any:
    raise MeshValidationError(f"JCS strictly forbids JSON constant {token!r}")


def _strict_parse_int(token: str) -> int:
    if token == "-0":
        raise MeshValidationError("JCS strictly forbids negative zero '-0'")
    return int(token)


def _strict_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_raw: set[str] = set()
    seen_nfc: set[str] = set()
    for k, v in pairs:
        if k in seen_raw:
            raise MeshValidationError(f"duplicate JSON key: {k!r}")
        seen_raw.add(k)
        k_nfc = _normalize_nfc_str(k, "object key")
        if k_nfc in seen_nfc:
            raise MeshValidationError(f"duplicate JSON key after NFC normalization: {k_nfc!r}")
        seen_nfc.add(k_nfc)
        out[k_nfc] = v
    return out


def jcs_loads_strict(raw: str | bytes | bytearray) -> Any:
    """Strictly parse UTF-8 JSON rejecting duplicate keys, floats, NaN/Inf, `-0`, and lone surrogates."""
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise MeshValidationError(f"invalid UTF-8 JSON input: {e}") from None
    elif type(raw) is str:
        if _has_lone_surrogate(raw):
            raise MeshValidationError("JSON input string contains lone UTF-16 surrogate")
        text = raw
    else:
        raise MeshValidationError(f"jcs_loads_strict expects str or bytes, got {type(raw).__name__}")

    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_strict_pairs_hook,
            parse_float=_reject_float,
            parse_int=_strict_parse_int,
            parse_constant=_reject_constant,
        )
    except MeshValidationError:
        raise
    except (ValueError, RecursionError) as e:
        raise MeshValidationError(f"invalid strict JSON: {e}") from None

    return _canonicalize_jcs_value(parsed)


def jcs_hash(obj: Any) -> str:
    """Return the 64-char lowercase SHA-256 hex digest of `jcs_dumps(obj)`."""
    return hashlib.sha256(jcs_dumps(obj)).hexdigest()


# ---------------------------------------------------------------------------
# Strict field validators & 3-fact helpers
# ---------------------------------------------------------------------------


def _require_strict_int(
    val: Any,
    label: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    if type(val) is not int:
        raise MeshValidationError(f"{label} must be a strict integer (not {type(val).__name__})")
    if min_val is not None and val < min_val:
        raise MeshValidationError(f"{label} must be >= {min_val}, got {val}")
    if max_val is not None and val > max_val:
        raise MeshValidationError(f"{label} must be <= {max_val}, got {val}")
    return val


def _normalize_hex32(val: Any, label: str, *, strict_lower: bool = False) -> str:
    if isinstance(val, (bytes, bytearray)) and not strict_lower:
        if len(val) != 32:
            raise MeshValidationError(f"{label} bytes must be exactly 32 bytes, got {len(val)}")
        return bytes(val).hex()
    if type(val) is not str:
        raise MeshValidationError(f"{label} must be 64-hex string" + ("" if strict_lower else " or 32 bytes"))
    hx = val if strict_lower else val.strip().lower()
    if not crypto.is_hex_lower(hx, 64):
        raise MeshValidationError(f"{label} must be 64 lowercase hex characters, got {val!r}")
    return hx


def _normalize_pubkey(val: Any, label: str, *, strict_lower: bool = False) -> str:
    hx = _normalize_hex32(val, label, strict_lower=strict_lower)
    if crypto.lift_x(bytes.fromhex(hx)) is None:
        raise MeshValidationError(f"{label} is not a valid on-curve BIP-340 x-only pubkey")
    return hx


def _normalize_sig64(val: Any, label: str) -> str:
    if type(val) is not str or not crypto.is_hex_lower(val, 128):
        raise MeshValidationError(f"{label} must be 128 lowercase hex characters (64-byte BIP-340 signature)")
    return val


def _require_seckey(seckey: Any, label: str = "seckey") -> bytes:
    if not isinstance(seckey, (bytes, bytearray)) or len(seckey) != 32:
        raise MeshValidationError(f"{label} must be exactly 32 bytes")
    raw = bytes(seckey)
    try:
        crypto.xonly_pubkey(raw)
    except crypto.CryptoError as e:
        raise MeshValidationError(f"invalid {label}: {e}") from None
    return raw


def _require_nonempty_str(val: Any, label: str, *, max_bytes: int = 256) -> str:
    s = _normalize_nfc_str(val, label)
    if not s.strip():
        raise MeshValidationError(f"{label} must be a non-empty string")
    if any(ord(ch) < 0x20 for ch in s):
        raise MeshValidationError(f"{label} contains forbidden control characters")
    if len(s.encode("utf-8")) > max_bytes:
        raise MeshValidationError(f"{label} exceeds maximum length ({max_bytes} bytes)")
    return s


def _normalize_route_fact(route_fact: Any, *, strict_mode: bool = False) -> dict[str, Any]:
    if isinstance(route_fact, interop.RouteFact):
        if strict_mode:
            raise MeshValidationError("wire route fact must be a JSON object")
        d = copy.deepcopy(route_fact.to_dict())
    elif isinstance(route_fact, dict):
        d = copy.deepcopy(route_fact)
    else:
        raise MeshValidationError("route_fact must be a RouteFact instance or dict")

    # Enforce JCS compatibility (zero floats, zero surrogates, string keys only)
    d = _canonicalize_jcs_value(d)
    if "fact_type" not in d:
        if strict_mode:
            raise MeshValidationError("route fact missing 'fact_type': 'route'")
        d["fact_type"] = "route"
    if d.get("fact_type") != "route":
        raise MeshValidationError(f"route fact must have fact_type='route', got {d.get('fact_type')!r}")

    extra_keys = set(d.keys()) - _ROUTE_FACT_KEYS
    if extra_keys:
        raise MeshValidationError(
            f"route fact contains disallowed/cross-fact keys: {sorted(extra_keys)}"
        )

    # Validate interop RouteFact structure if cross-fork fields are present
    if "source_fork" in d or "dest_fork" in d or "hops" in d:
        sf = d.get("source_fork")
        df = d.get("dest_fork")
        hops = d.get("hops")
        if type(sf) is not str or type(df) is not str or not sf.strip() or not df.strip() or sf == df:
            raise MeshValidationError("cross-fork route fact requires distinct non-empty source_fork and dest_fork")
        if not isinstance(hops, list) or len(hops) < 2 or hops[0] != sf or hops[-1] != df:
            raise MeshValidationError("route fact hops must start at source_fork and end at dest_fork")
        if "hop_count" in d and d["hop_count"] != len(hops) - 1:
            raise MeshValidationError("route fact hop_count mismatch")
        if d.get("source_htlc_tier") == "NON-HTLC" or d.get("dest_htlc_tier") == "NON-HTLC":
            raise MeshValidationError("route fact cannot route through NON-HTLC chain")

    # Validate chain / rail string fields strictly whenever present
    for chain_key in ("chain", "settlement_chain"):
        if chain_key in d:
            _require_nonempty_str(d[chain_key], f"route.{chain_key}", max_bytes=64)

    for rail_key in ("rail", "settlement_rail", "settlement_mechanism"):
        if rail_key in d:
            rv = _require_nonempty_str(d[rail_key], f"route.{rail_key}", max_bytes=64)
            if rv not in VALID_SETTLEMENT_RAILS:
                raise MeshValidationError(
                    f"unsupported route.{rail_key} {rv!r}; allowed: {sorted(VALID_SETTLEMENT_RAILS)}"
                )

    for str_key in ("conversion_asset", "route_type", "source_htlc_tier", "dest_htlc_tier"):
        if str_key in d:
            _require_nonempty_str(d[str_key], f"route.{str_key}", max_bytes=64)

    # Require at least one concrete chain or settlement rail identifier
    rail = d.get("settlement_rail") or d.get("rail") or d.get("settlement_mechanism")
    chain = d.get("settlement_chain") or d.get("chain") or d.get("source_fork")
    if not rail and not chain:
        raise MeshValidationError("route fact must declare a settlement chain or settlement rail/mechanism")

    # Validate timelock ordering whenever paired timelocks are present
    for hi_key, lo_key in (("initiator_timelock", "responder_timelock"), ("timelock_a", "timelock_b")):
        if hi_key in d or lo_key in d:
            if hi_key not in d or lo_key not in d:
                raise MeshValidationError(f"route fact must specify both {hi_key} and {lo_key} together")
            t_hi = _require_strict_int(d[hi_key], f"route.{hi_key}", min_val=2, max_val=MAX_UINT64)
            t_lo = _require_strict_int(d[lo_key], f"route.{lo_key}", min_val=1, max_val=MAX_UINT64)
            if t_hi <= t_lo:
                raise MeshValidationError(f"route fact requires Nash-safe timelocks: {hi_key} > {lo_key} > 0")

    for int_key in (
        "safe_confs_source",
        "safe_confs_dest",
        "conversion_rate_sats",
        "conversion_rate_bps",
        "conversion_rate_num",
        "conversion_rate_den",
    ):
        if int_key in d:
            _require_strict_int(d[int_key], f"route.{int_key}", min_val=1, max_val=MAX_UINT64)
    if "aggregator_fee_sats" in d:
        _require_strict_int(d["aggregator_fee_sats"], "route.aggregator_fee_sats", min_val=0, max_val=MAX_BTC_SATS)

    return _canonicalize_jcs_value(d)


def _normalize_counterparty_fact(
    counterparty_fact: Any,
    *,
    expected_pubkey: str | None = None,
    forbid_settled: bool = False,
    strict_mode: bool = False,
) -> dict[str, Any]:
    if isinstance(counterparty_fact, interop.CounterpartyFact):
        if strict_mode:
            raise MeshValidationError("wire counterparty fact must be a JSON object")
        d = copy.deepcopy(counterparty_fact.to_dict())
    elif isinstance(counterparty_fact, dict):
        d = copy.deepcopy(counterparty_fact)
    else:
        raise MeshValidationError("counterparty_fact must be a CounterpartyFact instance or dict")

    d = _canonicalize_jcs_value(d)
    if "fact_type" not in d:
        if strict_mode:
            raise MeshValidationError("counterparty fact missing 'fact_type': 'counterparty'")
        d["fact_type"] = "counterparty"
    if d.get("fact_type") != "counterparty":
        raise MeshValidationError(
            f"counterparty fact must have fact_type='counterparty', got {d.get('fact_type')!r}"
        )

    extra_keys = set(d.keys()) - _COUNTERPARTY_FACT_KEYS
    if extra_keys:
        raise MeshValidationError(
            f"counterparty fact contains disallowed/cross-fact keys: {sorted(extra_keys)}"
        )

    pk_raw = d.get("pubkey_hex")
    if pk_raw is None or pk_raw == "":
        if strict_mode or expected_pubkey is None:
            raise MeshValidationError("counterparty fact missing valid 'pubkey_hex'")
        d["pubkey_hex"] = expected_pubkey
    else:
        pk_norm = _normalize_pubkey(pk_raw, "counterparty.pubkey_hex", strict_lower=strict_mode)
        if expected_pubkey is not None and pk_norm != expected_pubkey:
            raise MeshValidationError(
                f"counterparty.pubkey_hex {pk_norm!r} does not match expected pubkey {expected_pubkey!r}"
            )
        d["pubkey_hex"] = pk_norm

    if "role" in d:
        if d["role"] not in _VALID_MESH_ROLES:
            raise MeshValidationError(f"invalid counterparty role {d['role']!r}")
    elif not strict_mode:
        d["role"] = "seller"

    if "identity_status" in d:
        if d["identity_status"] not in interop.VALID_IDENTITY_STATUSES:
            raise MeshValidationError(f"invalid counterparty identity_status {d['identity_status']!r}")
    elif not strict_mode:
        d["identity_status"] = "unverified"

    if "settlement_status" in d:
        if d["settlement_status"] not in interop.VALID_SETTLEMENT_STATUSES:
            raise MeshValidationError(f"invalid counterparty settlement_status {d['settlement_status']!r}")
        if forbid_settled and d["settlement_status"] in ("locked", "settled"):
            raise MeshValidationError(
                f"indicative cap.ask cannot claim counterparty settlement_status={d['settlement_status']!r}"
            )
    elif not strict_mode:
        d["settlement_status"] = "quoted"

    if "bond_sats" in d:
        _require_strict_int(d["bond_sats"], "counterparty.bond_sats", min_val=0, max_val=MAX_BTC_SATS)
    elif not strict_mode:
        d["bond_sats"] = 0

    if "vouch_sats" in d:
        _require_strict_int(d["vouch_sats"], "counterparty.vouch_sats", min_val=0, max_val=MAX_BTC_SATS)
    elif not strict_mode:
        d["vouch_sats"] = 0

    if "contact" in d:
        _normalize_nfc_str(d["contact"], "counterparty.contact")

    return _canonicalize_jcs_value(d)


def _validate_price_fact(price_fact: Any, *, expected_sats: int, expected_is_fill: bool) -> dict[str, Any]:
    if not isinstance(price_fact, dict):
        raise MeshValidationError("price fact must be a JSON object")
    d = _canonicalize_jcs_value(price_fact)
    if d.get("fact_type") != "price":
        raise MeshValidationError(f"price fact must have fact_type='price', got {d.get('fact_type')!r}")
    extra_keys = set(d.keys()) - _PRICE_FACT_KEYS
    if extra_keys:
        raise MeshValidationError(f"price fact contains disallowed/cross-fact keys: {sorted(extra_keys)}")
    if d.get("unit_of_account") != "BTC":
        raise MeshValidationError(f"BTC unit-of-account invariant violated: {d.get('unit_of_account')!r}")
    if d.get("is_fill") is not expected_is_fill:
        raise MeshValidationError(
            f"price fact is_fill must be {expected_is_fill!r}, got {d.get('is_fill')!r}"
        )
    p_sats = _require_strict_int(d.get("price_btc_sats"), "price.price_btc_sats", min_val=1, max_val=MAX_BTC_SATS)
    if p_sats != expected_sats:
        raise MeshValidationError("price.price_btc_sats does not match top-level price_btc_sats")
    if "price_sats_per_unit" in d and d["price_sats_per_unit"] != expected_sats:
        raise MeshValidationError("price.price_sats_per_unit mismatch")
    if "notional_btc_sats" in d and d["notional_btc_sats"] != expected_sats:
        raise MeshValidationError("price.notional_btc_sats mismatch")
    return d


# ---------------------------------------------------------------------------
# Domain-separated BIP-340 board signing & 4 core message kinds
# ---------------------------------------------------------------------------


def board_signing_digest(kind: str, body: dict[str, Any]) -> bytes:
    """Compute BIP-340 domain-separated signing digest: `tagged_hash("qwm/board/v1/" + kind, jcs_dumps(body))`."""
    if type(kind) is not str or kind not in MESH_KINDS:
        raise MeshValidationError(f"unsupported mesh board kind {kind!r}; expected one of {MESH_KINDS}")
    if not isinstance(body, dict):
        raise MeshValidationError("board message body must be a dict")
    if any(k in body for k in _ENVELOPE_SIG_FIELDS):
        raise MeshValidationError("board_signing_digest body must not include signature fields")
    return crypto.tagged_hash(BOARD_TAG_PREFIX + kind, jcs_dumps(body))


def sign_board_message(
    kind: str,
    body: dict[str, Any],
    seckey: bytes,
    *,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Sign a canonical mesh board message body with BIP-340 over `board_signing_digest(kind, body)`."""
    if type(kind) is not str or kind not in MESH_KINDS:
        raise MeshValidationError(f"unsupported mesh board kind {kind!r}; expected one of {MESH_KINDS}")
    if not isinstance(body, dict):
        raise MeshValidationError("board message body must be a dict")
    sec = _require_seckey(seckey)
    pub_hex = crypto.xonly_pubkey(sec).hex()

    unsigned = {k: v for k, v in body.items() if k not in _ENVELOPE_SIG_FIELDS}
    if "schema" in unsigned and unsigned["schema"] != MESH_SCHEMA:
        raise MeshValidationError(f"unexpected board schema {unsigned['schema']!r}, expected {MESH_SCHEMA!r}")
    if "kind" in unsigned and unsigned["kind"] != kind:
        raise MeshValidationError(f"body kind {unsigned['kind']!r} does not match kind argument {kind!r}")
    unsigned.setdefault("schema", MESH_SCHEMA)
    unsigned.setdefault("kind", kind)

    if kind == "cap.fill_lock":
        if "sig" in body:
            raise MeshValidationError("cap.fill_lock uses 'buyer_sig' and 'seller_sig', never bare 'sig'")
        buyer_pk = unsigned.get("buyer_pubkey")
        seller_pk = unsigned.get("seller_pubkey")
        if pub_hex == buyer_pk:
            role = "buyer"
        elif pub_hex == seller_pk:
            role = "seller"
        else:
            raise MeshValidationError("seckey pubkey matches neither buyer_pubkey nor seller_pubkey in cap.fill_lock")
        lock_with_defaults = dict(unsigned)
        if body.get("buyer_sig") is not None:
            lock_with_defaults["buyer_sig"] = body["buyer_sig"]
        if body.get("seller_sig") is not None:
            lock_with_defaults["seller_sig"] = body["seller_sig"]
        return countersign_fill_lock(lock_with_defaults, role=role, seckey=sec, aux_rand=aux_rand)

    expected_signer_key = "seller_pubkey" if kind == "cap.ask" else "signer_pubkey"
    if expected_signer_key in unsigned:
        if unsigned[expected_signer_key] != pub_hex:
            raise MeshValidationError(
                f"seckey pubkey {pub_hex!r} does not match {expected_signer_key} {unsigned[expected_signer_key]!r}"
            )
    else:
        unsigned[expected_signer_key] = pub_hex

    canon_body = _canonicalize_jcs_value(unsigned)
    digest = board_signing_digest(kind, canon_body)
    try:
        sig = crypto.bip340_sign(sec, digest, aux_rand=aux_rand)
    except crypto.CryptoError as e:
        raise MeshValidationError(f"BIP-340 signing failed: {e}") from None

    return {**canon_body, "sig": sig.hex()}


def build_cap_ask(
    *,
    seller_pubkey: str | bytes,
    cap_id: str,
    tier: str,
    spec_hash: str | bytes,
    price_btc_sats: int,
    ttl_secs: int,
    route_fact: interop.RouteFact | dict[str, Any],
    counterparty_fact: interop.CounterpartyFact | dict[str, Any],
    created_at: int | None = None,
    unit_of_account: str = "BTC",
    notes: str = "",
    seckey: bytes | None = None,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Build a strictly indicative, non-slashable `cap.ask` board message (BTC unit of account, 3-fact separated)."""
    if unit_of_account != "BTC":
        raise MeshValidationError(f"BTC unit-of-account invariant: unit_of_account must be 'BTC', got {unit_of_account!r}")
    if type(tier) is not str or tier not in MESH_TIERS:
        raise MeshValidationError(f"tier must be one of {MESH_TIERS}, got {tier!r}")

    seller_pk = _normalize_pubkey(seller_pubkey, "seller_pubkey")
    cap_norm = _require_nonempty_str(cap_id, "cap_id", max_bytes=128)
    spec_hex = _normalize_hex32(spec_hash, "spec_hash")
    price_i = _require_strict_int(price_btc_sats, "price_btc_sats", min_val=1, max_val=MAX_BTC_SATS)
    ttl_i = _require_strict_int(ttl_secs, "ttl_secs", min_val=1, max_val=MAX_ASK_TTL_SECS)
    created_i = int(time.time()) if created_at is None else _require_strict_int(
        created_at, "created_at", min_val=0, max_val=MAX_UINT64 - ttl_i
    )
    notes_norm = _normalize_nfc_str(notes, "notes")
    if len(notes_norm.encode("utf-8")) > MAX_NOTES_BYTES:
        raise MeshValidationError(f"notes exceeds maximum length ({MAX_NOTES_BYTES} bytes)")

    route_dict = _normalize_route_fact(route_fact, strict_mode=False)
    cp_dict = _normalize_counterparty_fact(
        counterparty_fact,
        expected_pubkey=seller_pk,
        forbid_settled=True,
        strict_mode=False,
    )
    price_dict = {
        "fact_type": "price",
        "unit_of_account": "BTC",
        "price_btc_sats": price_i,
        "price_sats_per_unit": price_i,
        "notional_btc_sats": price_i,
        "is_fill": False,
    }

    core = _canonicalize_jcs_value({
        "schema": MESH_SCHEMA,
        "kind": "cap.ask",
        "cap_id": cap_norm,
        "tier": tier,
        "spec_hash": spec_hex,
        "unit_of_account": "BTC",
        "price_btc_sats": price_i,
        "ttl_secs": ttl_i,
        "created_at": created_i,
        "expires_at": created_i + ttl_i,
        "is_fill": False,
        "indicative_only": True,
        "slashable": False,
        "seller_pubkey": seller_pk,
        "notes": notes_norm,
        "three_facts_separated": True,
        "price": price_dict,
        "route": route_dict,
        "counterparty": cp_dict,
    })
    ask_id = jcs_hash(core)
    body = _canonicalize_jcs_value({**core, "ask_id": ask_id})
    if seckey is not None:
        return sign_board_message("cap.ask", body, seckey, aux_rand=aux_rand)
    return body


def _parse_msg_input(msg: Any) -> dict[str, Any]:
    if isinstance(msg, (str, bytes, bytearray)):
        parsed = jcs_loads_strict(msg)
    elif isinstance(msg, dict):
        parsed = _canonicalize_jcs_value(msg)
    else:
        raise MeshValidationError(f"board message must be dict, str, or bytes, got {type(msg).__name__}")
    if not isinstance(parsed, dict):
        raise MeshValidationError("board message JSON root must be an object")
    return parsed


def _validate_cap_ask_body(body: dict[str, Any], *, now_ts: int | None = None) -> dict[str, Any]:
    extra = set(body.keys()) - _CAP_ASK_BODY_KEYS
    if extra:
        raise MeshValidationError(f"cap.ask contains unexpected top-level keys: {sorted(extra)}")
    if body.get("schema") != MESH_SCHEMA:
        raise MeshValidationError(f"invalid cap.ask schema: {body.get('schema')!r}")
    if body.get("kind") != "cap.ask":
        raise MeshValidationError(f"expected kind='cap.ask', got {body.get('kind')!r}")
    if body.get("is_fill") is not False:
        raise MeshValidationError("cap.ask must be strictly indicative (is_fill=False)")
    if body.get("indicative_only") is not True:
        raise MeshValidationError("cap.ask must declare indicative_only=True")
    if body.get("slashable") is not False:
        raise MeshValidationError("cap.ask must be non-slashable (slashable=False)")
    if body.get("unit_of_account") != "BTC":
        raise MeshValidationError(f"cap.ask must use unit_of_account='BTC', got {body.get('unit_of_account')!r}")
    if body.get("three_facts_separated") is not True:
        raise MeshValidationError("cap.ask must enforce three_facts_separated=True")

    tier = body.get("tier")
    if type(tier) is not str or tier not in MESH_TIERS:
        raise MeshValidationError(f"invalid cap.ask tier {tier!r}")
    cap_id = _require_nonempty_str(body.get("cap_id"), "cap_id", max_bytes=128)
    spec_hash = _normalize_hex32(body.get("spec_hash"), "spec_hash", strict_lower=True)
    seller_pk = _normalize_pubkey(body.get("seller_pubkey"), "seller_pubkey", strict_lower=True)
    price_i = _require_strict_int(body.get("price_btc_sats"), "price_btc_sats", min_val=1, max_val=MAX_BTC_SATS)
    ttl_i = _require_strict_int(body.get("ttl_secs"), "ttl_secs", min_val=1, max_val=MAX_ASK_TTL_SECS)
    created_i = _require_strict_int(body.get("created_at"), "created_at", min_val=0, max_val=MAX_UINT64)
    expires_i = _require_strict_int(body.get("expires_at"), "expires_at", min_val=1, max_val=MAX_UINT64)
    if expires_i != created_i + ttl_i:
        raise MeshValidationError("cap.ask expires_at must equal created_at + ttl_secs")

    notes = _normalize_nfc_str(body.get("notes", ""), "notes")
    if len(notes.encode("utf-8")) > MAX_NOTES_BYTES:
        raise MeshValidationError(f"notes exceeds maximum length ({MAX_NOTES_BYTES} bytes)")

    _validate_price_fact(body.get("price"), expected_sats=price_i, expected_is_fill=False)
    _normalize_route_fact(body.get("route"), strict_mode=True)
    _normalize_counterparty_fact(
        body.get("counterparty"),
        expected_pubkey=seller_pk,
        forbid_settled=True,
        strict_mode=True,
    )

    ask_id = _normalize_hex32(body.get("ask_id"), "ask_id", strict_lower=True)
    core = {k: v for k, v in body.items() if k != "ask_id"}
    expected_ask_id = jcs_hash(core)
    if not hmac.compare_digest(ask_id, expected_ask_id):
        raise MeshValidationError(f"cap.ask ask_id mismatch (got {ask_id!r}, expected {expected_ask_id!r})")

    if now_ts is not None:
        now_i = _require_strict_int(now_ts, "now_ts", min_val=0, max_val=MAX_UINT64)
        if now_i >= expires_i:
            raise MeshValidationError(f"cap.ask expired at {expires_i} (now_ts={now_i})")

    return {
        "ask_id": ask_id,
        "cap_id": cap_id,
        "tier": tier,
        "spec_hash": spec_hash,
        "seller_pubkey": seller_pk,
        "price_btc_sats": price_i,
        "ttl_secs": ttl_i,
        "created_at": created_i,
        "expires_at": expires_i,
    }


def verify_cap_ask(
    msg: dict[str, Any] | str | bytes,
    *,
    now_ts: int | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify a signed indicative `cap.ask` board message."""
    try:
        parsed = _parse_msg_input(msg)
        if "buyer_sig" in parsed or "seller_sig" in parsed:
            raise MeshValidationError("cap.ask uses single 'sig', not fill_lock dual signatures")
        sig_hex = _normalize_sig64(parsed.get("sig"), "sig")
        body = {k: v for k, v in parsed.items() if k != "sig"}
        meta = _validate_cap_ask_body(body, now_ts=now_ts)
        digest = board_signing_digest("cap.ask", body)
        if not crypto.bip340_verify(bytes.fromhex(meta["seller_pubkey"]), digest, bytes.fromhex(sig_hex)):
            raise MeshValidationError("cap.ask BIP-340 signature verification failed")
        return {
            "ok": True,
            "kind": "cap.ask",
            "ask_id": meta["ask_id"],
            "cap_id": meta["cap_id"],
            "tier": meta["tier"],
            "is_fill": False,
            "indicative_only": True,
            "slashable": False,
            "digest": digest.hex(),
            "signers": [meta["seller_pubkey"]],
            "seller_pubkey": meta["seller_pubkey"],
            "price_btc_sats": meta["price_btc_sats"],
            "expires_at": meta["expires_at"],
            "error": None,
        }
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "kind": "cap.ask",
            "digest": None,
            "signers": [],
            "error": str(e),
        }


def build_cap_fill_lock(
    *,
    job_id: str | bytes,
    ask_id: str | bytes,
    cap_id: str,
    spec_hash: str | bytes,
    input_hash: str | bytes,
    price_btc_sats: int,
    route_fact: interop.RouteFact | dict[str, Any],
    buyer_pubkey: str | bytes,
    seller_pubkey: str | bytes,
    seller_bond_sats: int,
    buyer_bond_sats: int,
    expiry_height: int,
    escrow_spk_hash: str | bytes,
    unit_of_account: str = "BTC",
    buyer_seckey: bytes | None = None,
    seller_seckey: bytes | None = None,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Build a 2-step mutually countersigned `cap.fill_lock` RFQ lock.

    A deal binds ONLY when both buyer and seller sign the exact same canonical body.
    """
    if unit_of_account != "BTC":
        raise MeshValidationError(f"BTC unit-of-account invariant: unit_of_account must be 'BTC', got {unit_of_account!r}")

    job_hex = _normalize_hex32(job_id, "job_id")
    ask_hex = _normalize_hex32(ask_id, "ask_id")
    cap_norm = _require_nonempty_str(cap_id, "cap_id", max_bytes=128)
    spec_hex = _normalize_hex32(spec_hash, "spec_hash")
    input_hex = _normalize_hex32(input_hash, "input_hash")
    escrow_hex = _normalize_hex32(escrow_spk_hash, "escrow_spk_hash")
    buyer_pk = _normalize_pubkey(buyer_pubkey, "buyer_pubkey")
    seller_pk = _normalize_pubkey(seller_pubkey, "seller_pubkey")
    if buyer_pk == seller_pk:
        raise MeshValidationError("cap.fill_lock forbids self-matching (buyer_pubkey == seller_pubkey)")

    price_i = _require_strict_int(price_btc_sats, "price_btc_sats", min_val=1, max_val=MAX_BTC_SATS)
    sb_i = _require_strict_int(seller_bond_sats, "seller_bond_sats", min_val=0, max_val=MAX_BTC_SATS)
    bb_i = _require_strict_int(buyer_bond_sats, "buyer_bond_sats", min_val=0, max_val=MAX_BTC_SATS)
    exp_h = _require_strict_int(expiry_height, "expiry_height", min_val=1, max_val=MAX_UINT64)

    route_dict = _normalize_route_fact(route_fact, strict_mode=False)

    body = _canonicalize_jcs_value({
        "schema": MESH_SCHEMA,
        "kind": "cap.fill_lock",
        "job_id": job_hex,
        "ask_id": ask_hex,
        "cap_id": cap_norm,
        "spec_hash": spec_hex,
        "input_hash": input_hex,
        "unit_of_account": "BTC",
        "price_btc_sats": price_i,
        "route_fact": route_dict,
        "buyer_pubkey": buyer_pk,
        "seller_pubkey": seller_pk,
        "seller_bond_sats": sb_i,
        "buyer_bond_sats": bb_i,
        "expiry_height": exp_h,
        "escrow_spk_hash": escrow_hex,
    })

    out = dict(body)
    if buyer_seckey is not None:
        out = countersign_fill_lock(out, role="buyer", seckey=buyer_seckey, aux_rand=aux_rand)
    if seller_seckey is not None:
        out = countersign_fill_lock(out, role="seller", seckey=seller_seckey, aux_rand=aux_rand)
    return out


def _validate_fill_lock_body(
    body: dict[str, Any],
    *,
    current_height: int | None = None,
    expected_job_id: str | None = None,
) -> dict[str, Any]:
    extra = set(body.keys()) - _CAP_FILL_LOCK_BODY_KEYS
    if extra:
        raise MeshValidationError(f"cap.fill_lock contains unexpected top-level keys: {sorted(extra)}")
    if body.get("schema") != MESH_SCHEMA:
        raise MeshValidationError(f"invalid cap.fill_lock schema: {body.get('schema')!r}")
    if body.get("kind") != "cap.fill_lock":
        raise MeshValidationError(f"expected kind='cap.fill_lock', got {body.get('kind')!r}")
    if body.get("unit_of_account") != "BTC":
        raise MeshValidationError(f"cap.fill_lock must use unit_of_account='BTC', got {body.get('unit_of_account')!r}")

    job_hex = _normalize_hex32(body.get("job_id"), "job_id", strict_lower=True)
    if expected_job_id is not None:
        want_job = _normalize_hex32(expected_job_id, "expected_job_id")
        if not hmac.compare_digest(job_hex, want_job):
            raise MeshValidationError(f"cap.fill_lock job_id {job_hex!r} != expected {want_job!r}")
    ask_hex = _normalize_hex32(body.get("ask_id"), "ask_id", strict_lower=True)
    cap_id = _require_nonempty_str(body.get("cap_id"), "cap_id", max_bytes=128)
    spec_hex = _normalize_hex32(body.get("spec_hash"), "spec_hash", strict_lower=True)
    input_hex = _normalize_hex32(body.get("input_hash"), "input_hash", strict_lower=True)
    escrow_hex = _normalize_hex32(body.get("escrow_spk_hash"), "escrow_spk_hash", strict_lower=True)

    buyer_pk = _normalize_pubkey(body.get("buyer_pubkey"), "buyer_pubkey", strict_lower=True)
    seller_pk = _normalize_pubkey(body.get("seller_pubkey"), "seller_pubkey", strict_lower=True)
    if buyer_pk == seller_pk:
        raise MeshValidationError("cap.fill_lock forbids self-matching (buyer_pubkey == seller_pubkey)")

    price_i = _require_strict_int(body.get("price_btc_sats"), "price_btc_sats", min_val=1, max_val=MAX_BTC_SATS)
    sb_i = _require_strict_int(body.get("seller_bond_sats"), "seller_bond_sats", min_val=0, max_val=MAX_BTC_SATS)
    bb_i = _require_strict_int(body.get("buyer_bond_sats"), "buyer_bond_sats", min_val=0, max_val=MAX_BTC_SATS)
    exp_h = _require_strict_int(body.get("expiry_height"), "expiry_height", min_val=1, max_val=MAX_UINT64)

    _normalize_route_fact(body.get("route_fact"), strict_mode=True)

    if current_height is not None:
        cur_h = _require_strict_int(current_height, "current_height", min_val=0, max_val=MAX_UINT64)
        if cur_h >= exp_h:
            raise MeshValidationError(f"cap.fill_lock expired at height {exp_h} (current_height={cur_h})")

    return {
        "job_id": job_hex,
        "ask_id": ask_hex,
        "cap_id": cap_id,
        "spec_hash": spec_hex,
        "input_hash": input_hex,
        "escrow_spk_hash": escrow_hex,
        "buyer_pubkey": buyer_pk,
        "seller_pubkey": seller_pk,
        "price_btc_sats": price_i,
        "seller_bond_sats": sb_i,
        "buyer_bond_sats": bb_i,
        "expiry_height": exp_h,
    }


def countersign_fill_lock(
    fill_lock: dict[str, Any],
    *,
    role: str,
    seckey: bytes,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Attach `buyer_sig` or `seller_sig` over the identical canonical `cap.fill_lock` body."""
    if role not in ("buyer", "seller"):
        raise MeshValidationError(f"countersign role must be 'buyer' or 'seller', got {role!r}")
    if not isinstance(fill_lock, dict):
        raise MeshValidationError("fill_lock must be a dict")
    if "sig" in fill_lock:
        raise MeshValidationError("cap.fill_lock uses 'buyer_sig' and 'seller_sig', never bare 'sig'")

    sec = _require_seckey(seckey)
    pub_hex = crypto.xonly_pubkey(sec).hex()

    body = _canonicalize_jcs_value(
        {k: v for k, v in fill_lock.items() if k not in ("buyer_sig", "seller_sig")}
    )
    meta = _validate_fill_lock_body(body)
    digest = board_signing_digest("cap.fill_lock", body)

    want_pk = meta["buyer_pubkey"] if role == "buyer" else meta["seller_pubkey"]
    if pub_hex != want_pk:
        raise MeshValidationError(
            f"seckey pubkey {pub_hex!r} does not match {role}_pubkey {want_pk!r}"
        )

    # Verify any pre-existing counterparty signature before countersigning
    other_role = "seller" if role == "buyer" else "buyer"
    other_sig_field = f"{other_role}_sig"
    if other_sig_field in fill_lock and fill_lock[other_sig_field] is not None:
        other_sig_hex = _normalize_sig64(fill_lock[other_sig_field], other_sig_field)
        other_pk = meta[f"{other_role}_pubkey"]
        if not crypto.bip340_verify(bytes.fromhex(other_pk), digest, bytes.fromhex(other_sig_hex)):
            raise MeshValidationError(f"refusing to countersign fill_lock with invalid {other_sig_field}")

    try:
        sig = crypto.bip340_sign(sec, digest, aux_rand=aux_rand)
    except crypto.CryptoError as e:
        raise MeshValidationError(f"BIP-340 signing failed: {e}") from None

    out = copy.deepcopy(body)
    if fill_lock.get("buyer_sig") is not None:
        out["buyer_sig"] = fill_lock["buyer_sig"]
    if fill_lock.get("seller_sig") is not None:
        out["seller_sig"] = fill_lock["seller_sig"]
    out[f"{role}_sig"] = sig.hex()
    return out


def verify_fill_lock(
    msg: dict[str, Any] | str | bytes,
    *,
    current_height: int | None = None,
    expected_job_id: str | None = None,
    book: RFQBook | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify a mutually countersigned `cap.fill_lock` (requires BOTH valid `buyer_sig` and `seller_sig`).

    Optionally enforces non-expired `current_height < expiry_height`, exact `expected_job_id`,
    and zero double-fill / cancel-race conflict against a local `RFQBook`.
    """
    try:
        parsed = _parse_msg_input(msg)
        if "sig" in parsed:
            raise MeshValidationError("cap.fill_lock must carry both 'buyer_sig' and 'seller_sig', not bare 'sig'")
        buyer_sig_hex = _normalize_sig64(parsed.get("buyer_sig"), "buyer_sig")
        seller_sig_hex = _normalize_sig64(parsed.get("seller_sig"), "seller_sig")

        body = {k: v for k, v in parsed.items() if k not in ("buyer_sig", "seller_sig")}
        meta = _validate_fill_lock_body(
            body,
            current_height=current_height,
            expected_job_id=expected_job_id,
        )
        digest = board_signing_digest("cap.fill_lock", body)

        if not crypto.bip340_verify(bytes.fromhex(meta["buyer_pubkey"]), digest, bytes.fromhex(buyer_sig_hex)):
            raise MeshValidationError("cap.fill_lock buyer_sig BIP-340 verification failed")
        if not crypto.bip340_verify(bytes.fromhex(meta["seller_pubkey"]), digest, bytes.fromhex(seller_sig_hex)):
            raise MeshValidationError("cap.fill_lock seller_sig BIP-340 verification failed")

        if book is not None:
            if not isinstance(book, RFQBook):
                raise MeshValidationError("book must be an RFQBook instance or None")
            book.check_fill_conflict(parsed)

        return {
            "ok": True,
            "kind": "cap.fill_lock",
            "job_id": meta["job_id"],
            "ask_id": meta["ask_id"],
            "cap_id": meta["cap_id"],
            "digest": digest.hex(),
            "signers": [meta["buyer_pubkey"], meta["seller_pubkey"]],
            "buyer_pubkey": meta["buyer_pubkey"],
            "seller_pubkey": meta["seller_pubkey"],
            "price_btc_sats": meta["price_btc_sats"],
            "seller_bond_sats": meta["seller_bond_sats"],
            "buyer_bond_sats": meta["buyer_bond_sats"],
            "expiry_height": meta["expiry_height"],
            "escrow_spk_hash": meta["escrow_spk_hash"],
            "error": None,
        }
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "kind": "cap.fill_lock",
            "digest": None,
            "signers": [],
            "error": str(e),
        }


def build_cap_receipt(
    *,
    job_id: str | bytes,
    d_out_hex: str | bytes,
    settlement_txid: str | bytes,
    outcome: str,
    signer_pubkey: str | bytes,
    seckey: bytes | None = None,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Build a signed (or unsigned) `cap.receipt` delivery receipt message."""
    body = _canonicalize_jcs_value({
        "schema": MESH_SCHEMA,
        "kind": "cap.receipt",
        "job_id": _normalize_hex32(job_id, "job_id"),
        "d_out_hex": _normalize_hex32(d_out_hex, "d_out_hex"),
        "settlement_txid": _normalize_hex32(settlement_txid, "settlement_txid"),
        "outcome": _require_nonempty_str(outcome, "outcome", max_bytes=64),
        "signer_pubkey": _normalize_pubkey(signer_pubkey, "signer_pubkey"),
    })
    if seckey is not None:
        return sign_board_message("cap.receipt", body, seckey, aux_rand=aux_rand)
    return body


def _validate_cap_receipt_body(body: dict[str, Any]) -> dict[str, Any]:
    extra = set(body.keys()) - _CAP_RECEIPT_BODY_KEYS
    if extra:
        raise MeshValidationError(f"cap.receipt contains unexpected top-level keys: {sorted(extra)}")
    if body.get("schema") != MESH_SCHEMA:
        raise MeshValidationError(f"invalid cap.receipt schema: {body.get('schema')!r}")
    if body.get("kind") != "cap.receipt":
        raise MeshValidationError(f"expected kind='cap.receipt', got {body.get('kind')!r}")
    return {
        "job_id": _normalize_hex32(body.get("job_id"), "job_id", strict_lower=True),
        "d_out_hex": _normalize_hex32(body.get("d_out_hex"), "d_out_hex", strict_lower=True),
        "settlement_txid": _normalize_hex32(body.get("settlement_txid"), "settlement_txid", strict_lower=True),
        "outcome": _require_nonempty_str(body.get("outcome"), "outcome", max_bytes=64),
        "signer_pubkey": _normalize_pubkey(body.get("signer_pubkey"), "signer_pubkey", strict_lower=True),
    }


def verify_cap_receipt(msg: dict[str, Any] | str | bytes, *, strict: bool = False) -> dict[str, Any]:
    """Verify a signed `cap.receipt` board message."""
    try:
        parsed = _parse_msg_input(msg)
        if "buyer_sig" in parsed or "seller_sig" in parsed:
            raise MeshValidationError("cap.receipt uses single 'sig'")
        sig_hex = _normalize_sig64(parsed.get("sig"), "sig")
        body = {k: v for k, v in parsed.items() if k != "sig"}
        meta = _validate_cap_receipt_body(body)
        digest = board_signing_digest("cap.receipt", body)
        if not crypto.bip340_verify(bytes.fromhex(meta["signer_pubkey"]), digest, bytes.fromhex(sig_hex)):
            raise MeshValidationError("cap.receipt BIP-340 signature verification failed")
        return {
            "ok": True,
            "kind": "cap.receipt",
            "job_id": meta["job_id"],
            "d_out_hex": meta["d_out_hex"],
            "settlement_txid": meta["settlement_txid"],
            "outcome": meta["outcome"],
            "digest": digest.hex(),
            "signers": [meta["signer_pubkey"]],
            "signer_pubkey": meta["signer_pubkey"],
            "error": None,
        }
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "kind": "cap.receipt",
            "digest": None,
            "signers": [],
            "error": str(e),
        }


def build_cap_dispute(
    *,
    job_id: str | bytes,
    claim_txid: str | bytes,
    challenge_txid: str | bytes,
    evidence_hash: str | bytes,
    signer_pubkey: str | bytes,
    seckey: bytes | None = None,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Build a signed (or unsigned) `cap.dispute` dispute notice message."""
    claim_hex = _normalize_hex32(claim_txid, "claim_txid")
    challenge_hex = _normalize_hex32(challenge_txid, "challenge_txid")
    if claim_hex == challenge_hex:
        raise MeshValidationError("cap.dispute claim_txid and challenge_txid must be distinct")
    body = _canonicalize_jcs_value({
        "schema": MESH_SCHEMA,
        "kind": "cap.dispute",
        "job_id": _normalize_hex32(job_id, "job_id"),
        "claim_txid": claim_hex,
        "challenge_txid": challenge_hex,
        "evidence_hash": _normalize_hex32(evidence_hash, "evidence_hash"),
        "signer_pubkey": _normalize_pubkey(signer_pubkey, "signer_pubkey"),
    })
    if seckey is not None:
        return sign_board_message("cap.dispute", body, seckey, aux_rand=aux_rand)
    return body


def _validate_cap_dispute_body(body: dict[str, Any]) -> dict[str, Any]:
    extra = set(body.keys()) - _CAP_DISPUTE_BODY_KEYS
    if extra:
        raise MeshValidationError(f"cap.dispute contains unexpected top-level keys: {sorted(extra)}")
    if body.get("schema") != MESH_SCHEMA:
        raise MeshValidationError(f"invalid cap.dispute schema: {body.get('schema')!r}")
    if body.get("kind") != "cap.dispute":
        raise MeshValidationError(f"expected kind='cap.dispute', got {body.get('kind')!r}")
    claim_hex = _normalize_hex32(body.get("claim_txid"), "claim_txid", strict_lower=True)
    challenge_hex = _normalize_hex32(body.get("challenge_txid"), "challenge_txid", strict_lower=True)
    if claim_hex == challenge_hex:
        raise MeshValidationError("cap.dispute claim_txid and challenge_txid must be distinct")
    return {
        "job_id": _normalize_hex32(body.get("job_id"), "job_id", strict_lower=True),
        "claim_txid": claim_hex,
        "challenge_txid": challenge_hex,
        "evidence_hash": _normalize_hex32(body.get("evidence_hash"), "evidence_hash", strict_lower=True),
        "signer_pubkey": _normalize_pubkey(body.get("signer_pubkey"), "signer_pubkey", strict_lower=True),
    }


def verify_cap_dispute(msg: dict[str, Any] | str | bytes, *, strict: bool = False) -> dict[str, Any]:
    """Verify a signed `cap.dispute` board message."""
    try:
        parsed = _parse_msg_input(msg)
        if "buyer_sig" in parsed or "seller_sig" in parsed:
            raise MeshValidationError("cap.dispute uses single 'sig'")
        sig_hex = _normalize_sig64(parsed.get("sig"), "sig")
        body = {k: v for k, v in parsed.items() if k != "sig"}
        meta = _validate_cap_dispute_body(body)
        digest = board_signing_digest("cap.dispute", body)
        if not crypto.bip340_verify(bytes.fromhex(meta["signer_pubkey"]), digest, bytes.fromhex(sig_hex)):
            raise MeshValidationError("cap.dispute BIP-340 signature verification failed")
        return {
            "ok": True,
            "kind": "cap.dispute",
            "job_id": meta["job_id"],
            "claim_txid": meta["claim_txid"],
            "challenge_txid": meta["challenge_txid"],
            "evidence_hash": meta["evidence_hash"],
            "digest": digest.hex(),
            "signers": [meta["signer_pubkey"]],
            "signer_pubkey": meta["signer_pubkey"],
            "error": None,
        }
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "kind": "cap.dispute",
            "digest": None,
            "signers": [],
            "error": str(e),
        }


def verify_board_message(
    msg: dict[str, Any] | str | bytes,
    *,
    now_ts: int | None = None,
    current_height: int | None = None,
    strict: bool = False,
) -> dict[str, Any]:
    """Verify any of the 4 Capability Mesh board message kinds with domain-separated BIP-340."""
    kind: str | None = None
    try:
        parsed = _parse_msg_input(msg)
        kind_raw = parsed.get("kind")
        if type(kind_raw) is not str or kind_raw not in MESH_KINDS:
            raise MeshValidationError(f"unsupported or missing board message kind {kind_raw!r}")
        kind = kind_raw
        if kind == "cap.ask":
            return verify_cap_ask(parsed, now_ts=now_ts, strict=strict)
        if kind == "cap.fill_lock":
            return verify_fill_lock(parsed, current_height=current_height, strict=strict)
        if kind == "cap.receipt":
            return verify_cap_receipt(parsed, strict=strict)
        return verify_cap_dispute(parsed, strict=strict)
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "kind": kind,
            "digest": None,
            "signers": [],
            "error": str(e),
        }


# ---------------------------------------------------------------------------
# Local RFQBook tracker (eliminates double-fill & cancel races)
# ---------------------------------------------------------------------------


class RFQBook:
    """Local deterministic RFQ book enforcing non-binding asks, atomic cancel, and zero double-fill."""

    def __init__(self) -> None:
        self._asks: dict[str, dict[str, Any]] = {}
        self._ask_status: dict[str, str] = {}
        self._locks_by_ask: dict[str, dict[str, Any]] = {}
        self._locks_by_job: dict[str, dict[str, Any]] = {}

    def record_ask(self, ask: dict[str, Any] | str | bytes, *, now_ts: int | None = None) -> dict[str, Any]:
        """Verify and record an indicative `cap.ask`. Never creates a binding fill."""
        parsed = _parse_msg_input(ask)
        ver = verify_cap_ask(parsed, now_ts=now_ts, strict=True)
        ask_id = ver["ask_id"]
        prev_status = self._ask_status.get(ask_id)
        if prev_status == "canceled":
            raise MeshValidationError(f"cannot re-record canceled ask {ask_id}")
        if prev_status == "locked":
            raise MeshValidationError(f"cannot re-record already-locked ask {ask_id}")
        self._asks[ask_id] = copy.deepcopy(parsed)
        self._ask_status[ask_id] = "open"
        return {
            "ok": True,
            "ask_id": ask_id,
            "status": "open",
            "is_fill": False,
            "indicative_only": True,
            "digest": ver["digest"],
        }

    def cancel_ask(self, ask_id: str, *, reason: str = "operator_cancel") -> dict[str, Any]:
        """Cancel an open indicative ask cleanly; blocks any subsequent fill_lock against it."""
        aid = _normalize_hex32(ask_id, "ask_id")
        status = self._ask_status.get(aid)
        if status is None:
            raise MeshValidationError(f"unknown ask_id {aid}")
        if status == "locked":
            raise MeshValidationError(f"cannot cancel ask {aid}: already mutually locked")
        self._ask_status[aid] = "canceled"
        return {
            "ok": True,
            "ask_id": aid,
            "status": "canceled",
            "reason": reason,
        }

    def cancel_all_open_asks(self, *, reason: str = "operator_stop") -> list[str]:
        """Cancel every currently open indicative ask (leaving locked escrows intact)."""
        canceled: list[str] = []
        for aid in sorted(self._ask_status.keys()):
            if self._ask_status[aid] == "open":
                self._ask_status[aid] = "canceled"
                canceled.append(aid)
        return canceled

    def check_fill_conflict(self, parsed_lock: dict[str, Any]) -> None:
        """Read-only check that `parsed_lock` has no double-fill, cancel-race, or ask-mismatch conflict."""
        ask_id = parsed_lock["ask_id"]
        job_id = parsed_lock["job_id"]
        if job_id in self._locks_by_job:
            raise MeshValidationError(f"double-fill conflict: job_id {job_id} is already locked")
        if ask_id in self._locks_by_ask:
            raise MeshValidationError(f"double-fill conflict: ask_id {ask_id} is already locked")
        if self._ask_status.get(ask_id) == "canceled":
            raise MeshValidationError(f"cancel-race blocked: ask_id {ask_id} was canceled")
        recorded_ask = self._asks.get(ask_id)
        if recorded_ask is not None:
            if recorded_ask["seller_pubkey"] != parsed_lock["seller_pubkey"]:
                raise MeshValidationError("fill_lock seller_pubkey does not match recorded ask")
            if recorded_ask["cap_id"] != parsed_lock["cap_id"]:
                raise MeshValidationError("fill_lock cap_id does not match recorded ask")
            if recorded_ask["spec_hash"] != parsed_lock["spec_hash"]:
                raise MeshValidationError("fill_lock spec_hash does not match recorded ask")

    def lock_fill(
        self,
        fill_lock: dict[str, Any] | str | bytes,
        *,
        current_height: int | None = None,
    ) -> dict[str, Any]:
        """Verify and record a mutually countersigned `cap.fill_lock`, blocking double-fills and cancel races."""
        parsed = _parse_msg_input(fill_lock)
        ver = verify_fill_lock(parsed, current_height=current_height, strict=True)
        ask_id = ver["ask_id"]
        job_id = ver["job_id"]
        self.check_fill_conflict(parsed)

        self._locks_by_ask[ask_id] = copy.deepcopy(parsed)
        self._locks_by_job[job_id] = copy.deepcopy(parsed)
        self._ask_status[ask_id] = "locked"
        return {
            "ok": True,
            "status": "locked",
            "job_id": job_id,
            "ask_id": ask_id,
            "digest": ver["digest"],
            "buyer_pubkey": ver["buyer_pubkey"],
            "seller_pubkey": ver["seller_pubkey"],
            "price_btc_sats": ver["price_btc_sats"],
            "expiry_height": ver["expiry_height"],
        }

    def list_open_asks(self, *, now_ts: int | None = None) -> list[dict[str, Any]]:
        """Return copies of all currently open (and non-expired if `now_ts` supplied) indicative asks."""
        now_i: int | None = None
        if now_ts is not None:
            now_i = _require_strict_int(now_ts, "now_ts", min_val=0, max_val=MAX_UINT64)
        out: list[dict[str, Any]] = []
        for aid in sorted(self._asks.keys()):
            if self._ask_status.get(aid) != "open":
                continue
            ask = self._asks[aid]
            if now_i is not None and now_i >= ask["expires_at"]:
                continue
            out.append(copy.deepcopy(ask))
        return out

    def get_lock(self, job_id: str) -> dict[str, Any] | None:
        jid = _normalize_hex32(job_id, "job_id")
        lock = self._locks_by_job.get(jid)
        return copy.deepcopy(lock) if lock is not None else None


# ---------------------------------------------------------------------------
# Scoped Key Delegation (`qwm/delegate/v1`) & Tor Channel Isolation
# ---------------------------------------------------------------------------


def _is_tor_channel(channel: str) -> bool:
    c = unicodedata.normalize("NFKC", channel).strip().lower()
    if ".onion" in c or "hidden_service" in c or "hidden-service" in c or "hiddenservice" in c:
        return True
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", c) if tok]
    if any(tok in ("tor", "onion", "hiddenservice", "torv3", "onionv3") for tok in tokens):
        return True
    for i in range(len(tokens) - 1):
        if tokens[i] == "hidden" and tokens[i + 1] == "service":
            return True
    return False


def delegation_signing_digest(body: dict[str, Any]) -> bytes:
    """Compute BIP-340 domain-separated delegation digest: `tagged_hash("qwm/delegate/v1", jcs_dumps(body))`."""
    if not isinstance(body, dict):
        raise MeshValidationError("delegation body must be a dict")
    if "sig" in body:
        raise MeshValidationError("delegation_signing_digest body must not include 'sig'")
    return crypto.tagged_hash(DELEGATION_TAG, jcs_dumps(body))


def _normalize_clearnet_keys(clearnet_keys: Sequence[str | bytes]) -> set[str]:
    if not isinstance(clearnet_keys, (list, tuple, set, frozenset)):
        raise MeshValidationError("clearnet_keys must be a sequence or set of pubkeys")
    return {_normalize_pubkey(k, "clearnet_key") for k in clearnet_keys}


def build_delegation_cert(
    *,
    k_bond: str | bytes,
    k_session: str | bytes,
    channel_scope: str,
    cap_allowlist: Sequence[str],
    max_sats: int,
    expiry_height: int,
    clearnet_keys: Sequence[str | bytes] = (),
    bond_seckey: bytes | None = None,
    aux_rand: bytes = b"\x00" * 32,
) -> dict[str, Any]:
    """Build (and optionally sign with cold `bond_seckey`) a scoped `qwm/delegate/v1` cert."""
    kb = _normalize_pubkey(k_bond, "k_bond")
    ks = _normalize_pubkey(k_session, "k_session")
    scope = _require_nonempty_str(channel_scope, "channel_scope", max_bytes=128).strip().lower()
    is_tor = _is_tor_channel(scope)

    if ks == kb:
        if is_tor:
            raise MeshValidationError("Tor isolation violation: Tor/onion k_session must not collide with k_bond")
        raise MeshValidationError("key isolation violation: k_session must be distinct from cold k_bond")

    clearnet_set = _normalize_clearnet_keys(clearnet_keys)
    if is_tor and ks in clearnet_set:
        raise MeshValidationError("Tor isolation violation: Tor/onion k_session collides with a clearnet session key")

    if not isinstance(cap_allowlist, (list, tuple, set, frozenset)) or len(cap_allowlist) == 0:
        raise MeshValidationError("cap_allowlist must be a non-empty sequence of capability IDs")
    caps_clean = sorted({_require_nonempty_str(c, "cap_allowlist item", max_bytes=128) for c in cap_allowlist})

    max_s = _require_strict_int(max_sats, "max_sats", min_val=1, max_val=MAX_BTC_SATS)
    exp_h = _require_strict_int(expiry_height, "expiry_height", min_val=1, max_val=MAX_UINT64)

    body = _canonicalize_jcs_value({
        "schema": DELEGATION_TAG,
        "k_bond": kb,
        "k_session": ks,
        "channel_scope": scope,
        "tor_isolated": is_tor,
        "cap_allowlist": caps_clean,
        "max_sats": max_s,
        "expiry_height": exp_h,
    })

    if bond_seckey is not None:
        sec = _require_seckey(bond_seckey, "bond_seckey")
        if crypto.xonly_pubkey(sec).hex() != kb:
            raise MeshValidationError("bond_seckey pubkey does not match k_bond")
        digest = delegation_signing_digest(body)
        try:
            sig = crypto.bip340_sign(sec, digest, aux_rand=aux_rand)
        except crypto.CryptoError as e:
            raise MeshValidationError(f"delegation BIP-340 signing failed: {e}") from None
        return {**body, "sig": sig.hex()}

    return body


def verify_delegation(
    cert: dict[str, Any] | str | bytes,
    *,
    action_channel: str,
    cap_id: str,
    amount_sats: int,
    current_height: int,
    clearnet_keys: Sequence[str | bytes] = (),
    strict: bool = False,
) -> dict[str, Any]:
    """Verify a signed `qwm/delegate/v1` cert fail-closed against channel, cap, amount, height, and Tor isolation."""
    try:
        parsed = _parse_msg_input(cert)
        sig_hex = _normalize_sig64(parsed.get("sig"), "sig")
        body = {k: v for k, v in parsed.items() if k != "sig"}
        extra = set(body.keys()) - _DELEGATION_BODY_KEYS
        if extra:
            raise MeshValidationError(f"delegation cert contains unexpected keys: {sorted(extra)}")

        if body.get("schema") != DELEGATION_TAG:
            raise MeshValidationError(f"invalid delegation schema {body.get('schema')!r}, expected {DELEGATION_TAG!r}")

        kb = _normalize_pubkey(body.get("k_bond"), "k_bond", strict_lower=True)
        ks = _normalize_pubkey(body.get("k_session"), "k_session", strict_lower=True)
        scope = _require_nonempty_str(body.get("channel_scope"), "channel_scope", max_bytes=128).strip().lower()
        act_ch = _require_nonempty_str(action_channel, "action_channel", max_bytes=128).strip().lower()
        cap_norm = _require_nonempty_str(cap_id, "cap_id", max_bytes=128)
        amt = _require_strict_int(amount_sats, "amount_sats", min_val=0, max_val=MAX_BTC_SATS)
        cur_h = _require_strict_int(current_height, "current_height", min_val=0, max_val=MAX_UINT64)

        raw_caps = body.get("cap_allowlist")
        if not isinstance(raw_caps, list) or len(raw_caps) == 0:
            raise MeshValidationError("delegation cap_allowlist must be a non-empty list")
        caps_clean = [_require_nonempty_str(c, "cap_allowlist item", max_bytes=128) for c in raw_caps]
        max_s = _require_strict_int(body.get("max_sats"), "max_sats", min_val=1, max_val=MAX_BTC_SATS)
        exp_h = _require_strict_int(body.get("expiry_height"), "expiry_height", min_val=1, max_val=MAX_UINT64)

        is_tor_scope = _is_tor_channel(scope)
        is_tor_action = _is_tor_channel(act_ch)
        tor_flag = body.get("tor_isolated")
        if type(tor_flag) is not bool:
            raise MeshValidationError("delegation cert 'tor_isolated' must be a strict boolean")
        if is_tor_scope and tor_flag is not True:
            raise MeshValidationError("Tor/onion delegation cert must declare tor_isolated=True")
        if not is_tor_scope and tor_flag is not False:
            raise MeshValidationError("non-Tor delegation cert must declare tor_isolated=False")
        is_tor = is_tor_scope or is_tor_action

        # Key isolation checks (fail closed on k_bond or clearnet key collision!)
        if ks == kb:
            if is_tor:
                raise MeshValidationError("Tor isolation violation: Tor/onion k_session collides with k_bond")
            raise MeshValidationError("key isolation violation: k_session collides with cold k_bond")

        clearnet_set = _normalize_clearnet_keys(clearnet_keys)
        if is_tor and ks in clearnet_set:
            raise MeshValidationError("Tor isolation violation: Tor/onion k_session collides with clearnet session key")

        # Verify BIP-340 signature by cold K_bond over tagged_hash("qwm/delegate/v1", jcs_bytes)
        digest = delegation_signing_digest(body)
        if not crypto.bip340_verify(bytes.fromhex(kb), digest, bytes.fromhex(sig_hex)):
            raise MeshValidationError("delegation cert BIP-340 signature verification failed")

        # Scope & limit enforcement
        if cur_h >= exp_h:
            raise MeshValidationError(f"delegation cert expired at height {exp_h} (current_height={cur_h})")
        if act_ch != scope:
            raise MeshValidationError(f"delegation channel_scope mismatch: cert={scope!r}, action={act_ch!r}")
        if cap_norm not in caps_clean:
            raise MeshValidationError(f"cap_id {cap_norm!r} is not in delegation cap_allowlist")
        if amt > max_s:
            raise MeshValidationError(f"amount_sats {amt} exceeds delegation max_sats {max_s}")

        return {
            "ok": True,
            "k_bond": kb,
            "k_session": ks,
            "channel_scope": scope,
            "tor_isolated": is_tor,
            "cap_id": cap_norm,
            "amount_sats": amt,
            "max_sats": max_s,
            "expiry_height": exp_h,
            "digest": digest.hex(),
            "error": None,
        }
    except MeshValidationError as e:
        if strict:
            raise
        return {
            "ok": False,
            "k_bond": None,
            "k_session": None,
            "channel_scope": None,
            "tor_isolated": False,
            "digest": None,
            "error": str(e),
        }


# ---------------------------------------------------------------------------
# Human-Governed SessionBudget (bounded, revocable, anti-escalation)
# ---------------------------------------------------------------------------


def _check_budget_cap_allowed(cap_id: str, gate: governance.GovernanceGate) -> None:
    """Reject any capability ID attempting mining, host leasing, child spawning, or cap escalation."""
    gate.check_descriptor_safe(cap_id)
    norm_c = unicodedata.normalize("NFKC", cap_id)
    for zw in ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff"):
        norm_c = norm_c.replace(zw, "")
    canon_c = re.sub(r"[^a-z0-9]+", "_", norm_c.lower()).strip("_")
    tokens = set(canon_c.split("_")) if canon_c else set()
    if (tokens & _FORBIDDEN_BUDGET_CAP_TOKENS) or any(sub in canon_c for sub in _FORBIDDEN_BUDGET_CAP_SUBSTRINGS):
        raise governance.GovernanceViolation(
            f"SessionBudget forbids escalation/mining/host capability {cap_id!r}"
        )


class SessionBudget:
    """Human-approved, revocable, hard-capped session budget for bounded micro-settlement.

    Invariants:
    - Created ONLY through a fail-closed `GovernanceGate` with a human approver
      (non-human approvers like `agent`, `bot`, `model`, `llm`, `daemon` are rejected).
    - Hard-capped in BTC sats (`max_btc_sats_per_epoch`), allowlisted `cap_id`s,
      allowlisted on-curve counterparty pubkeys, and explicit block-height expiry.
    - Strictly incapable of arming mining, raising its own cap, un-revoking itself,
      spawning hosts/children, or bypassing `GovernanceGate`.
    """

    def __init__(
        self,
        *,
        approver: str,
        max_btc_sats_per_epoch: int,
        allowlisted_cap_ids: Sequence[str],
        allowlisted_counterparties: Sequence[str | bytes],
        expiry_height: int,
        note: str = "",
        gate: governance.GovernanceGate | None = None,
        approver_seckey: bytes | None = None,
        aux_rand: bytes = b"\x00" * 32,
    ) -> None:
        g = gate if gate is not None else governance.default_gate()
        if not isinstance(g, governance.GovernanceGate):
            raise governance.GovernanceViolation("gate must be a GovernanceGate instance or None")

        max_s = _require_strict_int(
            max_btc_sats_per_epoch, "max_btc_sats_per_epoch", min_val=1, max_val=MAX_BTC_SATS
        )
        exp_h = _require_strict_int(expiry_height, "expiry_height", min_val=1, max_val=MAX_UINT64)

        if not isinstance(allowlisted_cap_ids, (list, tuple, set, frozenset)) or len(allowlisted_cap_ids) == 0:
            raise MeshValidationError("allowlisted_cap_ids must be a non-empty sequence of cap IDs")
        caps_clean = sorted({_require_nonempty_str(c, "allowlisted cap_id", max_bytes=128) for c in allowlisted_cap_ids})
        for c in caps_clean:
            _check_budget_cap_allowed(c, g)

        if (
            not isinstance(allowlisted_counterparties, (list, tuple, set, frozenset))
            or len(allowlisted_counterparties) == 0
        ):
            raise MeshValidationError("allowlisted_counterparties must be a non-empty sequence of pubkeys")
        cps_clean = sorted({_normalize_pubkey(pk, "counterparty") for pk in allowlisted_counterparties})

        note_norm = _normalize_nfc_str(note, "note")
        if len(note_norm.encode("utf-8")) > MAX_NOTES_BYTES:
            raise MeshValidationError(f"note exceeds maximum length ({MAX_NOTES_BYTES} bytes)")
        if note_norm:
            g.check_descriptor_safe(note_norm)

        budget_body = _canonicalize_jcs_value({
            "schema": SESSION_BUDGET_TAG,
            "unit_of_account": "BTC",
            "max_btc_sats_per_epoch": max_s,
            "allowlisted_cap_ids": caps_clean,
            "allowlisted_counterparties": cps_clean,
            "expiry_height": exp_h,
            "note": note_norm,
            "mining_enabled": False,
            "can_raise_cap": False,
            "can_spawn_hosts": False,
            "can_spawn_children": False,
        })
        budget_digest = crypto.tagged_hash(SESSION_BUDGET_TAG, jcs_dumps(budget_body)).hex()

        # Every SessionBudget must pass through GovernanceGate with explicit human approval
        proposal = g.propose(
            "SIGN",
            {
                "budget": budget_body,
                "budget_digest": budget_digest,
            },
            f"Approve bounded SessionBudget ({max_s} BTC sats cap, expiry height {exp_h})",
            target="session_budget",
            reversible=True,
            source="human_budget_request",
        )
        approval = g.approve(
            proposal,
            approver=approver,
            confirm_digest=proposal.digest,
            note=note_norm,
        )
        g.require_approval(proposal, approval)

        approver_pk: str | None = None
        approver_sig: str | None = None
        if approver_seckey is not None:
            sec = _require_seckey(approver_seckey, "approver_seckey")
            approver_pk = crypto.xonly_pubkey(sec).hex()
            sig_bytes = crypto.bip340_sign(sec, bytes.fromhex(budget_digest), aux_rand=aux_rand)
            approver_sig = sig_bytes.hex()

        object.__setattr__(self, "_approver", approval.approver)
        object.__setattr__(self, "_max_btc_sats_per_epoch", max_s)
        object.__setattr__(self, "_allowlisted_cap_ids", frozenset(caps_clean))
        object.__setattr__(self, "_allowlisted_counterparties", frozenset(cps_clean))
        object.__setattr__(self, "_expiry_height", exp_h)
        object.__setattr__(self, "_note", note_norm)
        object.__setattr__(self, "_gate", g)
        object.__setattr__(self, "_proposal", proposal)
        object.__setattr__(self, "_approval", approval)
        object.__setattr__(self, "_budget_body", budget_body)
        object.__setattr__(self, "_budget_digest", budget_digest)
        object.__setattr__(self, "_approver_pubkey", approver_pk)
        object.__setattr__(self, "_approver_sig", approver_sig)
        object.__setattr__(self, "_spent_sats", 0)
        object.__setattr__(self, "_revoked", False)
        object.__setattr__(self, "_revoked_reason", "")
        object.__setattr__(self, "_spend_log", [])
        object.__setattr__(self, "_locked", True)

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_locked", False):
            raise governance.GovernanceViolation(
                f"SessionBudget attribute {name!r} is immutable and cannot be modified or escalated"
            )
        object.__setattr__(self, name, value)

    def __delattr__(self, name: str) -> None:
        raise governance.GovernanceViolation(
            f"SessionBudget attribute {name!r} cannot be deleted"
        )

    @classmethod
    def create(
        cls,
        *,
        approver: str,
        max_btc_sats_per_epoch: int,
        allowlisted_cap_ids: Sequence[str],
        allowlisted_counterparties: Sequence[str | bytes],
        expiry_height: int,
        note: str = "",
        gate: governance.GovernanceGate | None = None,
        approver_seckey: bytes | None = None,
        aux_rand: bytes = b"\x00" * 32,
    ) -> SessionBudget:
        """Create a human-governed, hard-capped, revocable `SessionBudget`."""
        return cls(
            approver=approver,
            max_btc_sats_per_epoch=max_btc_sats_per_epoch,
            allowlisted_cap_ids=allowlisted_cap_ids,
            allowlisted_counterparties=allowlisted_counterparties,
            expiry_height=expiry_height,
            note=note,
            gate=gate,
            approver_seckey=approver_seckey,
            aux_rand=aux_rand,
        )

    @property
    def approver(self) -> str:
        return self._approver

    @property
    def max_btc_sats_per_epoch(self) -> int:
        return self._max_btc_sats_per_epoch

    @property
    def allowlisted_cap_ids(self) -> tuple[str, ...]:
        return tuple(sorted(self._allowlisted_cap_ids))

    @property
    def allowlisted_counterparties(self) -> tuple[str, ...]:
        return tuple(sorted(self._allowlisted_counterparties))

    @property
    def expiry_height(self) -> int:
        return self._expiry_height

    @property
    def spent_sats(self) -> int:
        return self._spent_sats

    @property
    def remaining_sats(self) -> int:
        if self._revoked:
            return 0
        return max(0, self._max_btc_sats_per_epoch - self._spent_sats)

    @property
    def revoked(self) -> bool:
        return self._revoked

    @property
    def budget_digest(self) -> str:
        return self._budget_digest

    @property
    def mining_enabled(self) -> bool:
        return False

    @property
    def can_raise_cap(self) -> bool:
        return False

    @property
    def can_spawn_hosts(self) -> bool:
        return False

    @property
    def can_spawn_children(self) -> bool:
        return False

    def authorize_spend(
        self,
        amount_sats: int,
        *,
        cap_id: str,
        counterparty: str | bytes,
        current_height: int,
        action: str = "micro_settle",
    ) -> dict[str, Any]:
        """Authorize one bounded micro-settlement spend within cap, allowlists, height, and governance rules."""
        # Re-verify GovernanceGate proposal + human approval integrity (zero bypass possible)
        self._gate.require_approval(self._proposal, self._approval)

        # Cross-check runtime limits against the digest-bound approved proposal payload
        approved_budget = self._proposal.payload.get("budget")
        approved_digest = self._proposal.payload.get("budget_digest")
        if not isinstance(approved_budget, dict) or type(approved_digest) is not str:
            raise governance.GovernanceViolation("SessionBudget approved proposal payload is corrupted")
        recomputed_digest = crypto.tagged_hash(SESSION_BUDGET_TAG, jcs_dumps(approved_budget)).hex()
        if not hmac.compare_digest(recomputed_digest, approved_digest.lower()) or not hmac.compare_digest(
            recomputed_digest, str(self._budget_digest).lower()
        ):
            raise governance.GovernanceViolation("SessionBudget digest mismatch (tampered budget state)")

        if (
            self._max_btc_sats_per_epoch != approved_budget.get("max_btc_sats_per_epoch")
            or self._expiry_height != approved_budget.get("expiry_height")
            or sorted(self._allowlisted_cap_ids) != approved_budget.get("allowlisted_cap_ids")
            or sorted(self._allowlisted_counterparties) != approved_budget.get("allowlisted_counterparties")
            or approved_budget.get("mining_enabled") is not False
            or approved_budget.get("can_raise_cap") is not False
            or approved_budget.get("can_spawn_hosts") is not False
            or approved_budget.get("can_spawn_children") is not False
        ):
            raise governance.GovernanceViolation(
                "SessionBudget runtime limits disagree with digest-bound human-approved proposal"
            )

        if self._approver_pubkey is not None and self._approver_sig is not None:
            digest = crypto.tagged_hash(SESSION_BUDGET_TAG, jcs_dumps(approved_budget))
            if not crypto.bip340_verify(
                bytes.fromhex(self._approver_pubkey),
                digest,
                bytes.fromhex(self._approver_sig),
            ):
                raise governance.GovernanceViolation("SessionBudget BIP-340 human signature verification failed")

        if self._revoked is not False:
            raise governance.GovernanceViolation(
                f"SessionBudget is revoked ({self._revoked_reason}); no further spends permitted"
            )

        if type(action) is not str or action not in ALLOWED_BUDGET_ACTIONS:
            raise governance.GovernanceViolation(
                f"SessionBudget forbids action {action!r}; only bounded micro-settlement actions "
                f"{sorted(ALLOWED_BUDGET_ACTIONS)} are permitted (cannot arm mining, raise cap, "
                "spawn hosts/children, or bypass GovernanceGate)"
            )

        amt = _require_strict_int(amount_sats, "amount_sats", min_val=1, max_val=MAX_BTC_SATS)
        cur_h = _require_strict_int(current_height, "current_height", min_val=0, max_val=MAX_UINT64)
        cap_norm = _require_nonempty_str(cap_id, "cap_id", max_bytes=128)
        _check_budget_cap_allowed(cap_norm, self._gate)
        cp_hex = _normalize_pubkey(counterparty, "counterparty")

        logged_spent = sum(e["amount_sats"] for e in self._spend_log)
        if type(self._spent_sats) is not int or self._spent_sats != logged_spent:
            raise governance.GovernanceViolation("SessionBudget spend ledger integrity mismatch")

        auth_cap = approved_budget["max_btc_sats_per_epoch"]
        auth_expiry = approved_budget["expiry_height"]
        auth_caps = frozenset(approved_budget["allowlisted_cap_ids"])
        auth_cps = frozenset(approved_budget["allowlisted_counterparties"])

        if cur_h >= auth_expiry:
            raise governance.GovernanceViolation(
                f"SessionBudget expired at height {auth_expiry} (current_height={cur_h})"
            )
        if cap_norm not in auth_caps:
            raise governance.GovernanceViolation(f"cap_id {cap_norm!r} is not allowlisted in SessionBudget")
        if cp_hex not in auth_cps:
            raise governance.GovernanceViolation(f"counterparty {cp_hex!r} is not allowlisted in SessionBudget")
        if self._spent_sats + amt > auth_cap:
            raise governance.GovernanceViolation(
                f"SessionBudget cap exceeded: requested {amt} sats with {auth_cap - self._spent_sats} sats remaining "
                f"(cap={auth_cap})"
            )

        new_spent = self._spent_sats + amt
        object.__setattr__(self, "_spent_sats", new_spent)
        entry = {
            "action": action,
            "amount_sats": amt,
            "cap_id": cap_norm,
            "counterparty": cp_hex,
            "current_height": cur_h,
            "spent_sats": new_spent,
        }
        self._spend_log.append(entry)
        return {
            "ok": True,
            "authorized": True,
            "action": action,
            "amount_sats": amt,
            "cap_id": cap_norm,
            "counterparty": cp_hex,
            "current_height": cur_h,
            "spent_sats": new_spent,
            "remaining_sats": self._max_btc_sats_per_epoch - new_spent,
            "max_btc_sats_per_epoch": self._max_btc_sats_per_epoch,
            "budget_digest": self._budget_digest,
            "approver": self._approver,
        }

    def revoke(self, reason: str = "operator_stop") -> dict[str, Any]:
        """Permanently revoke this SessionBudget so zero further spends can be authorized."""
        r = _require_nonempty_str(reason, "reason", max_bytes=128)
        object.__setattr__(self, "_revoked", True)
        object.__setattr__(self, "_revoked_reason", r)
        return {
            "ok": True,
            "revoked": True,
            "reason": r,
            "spent_sats": self._spent_sats,
            "remaining_sats": 0,
            "budget_digest": self._budget_digest,
        }

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": SESSION_BUDGET_TAG,
            "unit_of_account": "BTC",
            "approver": self._approver,
            "max_btc_sats_per_epoch": self._max_btc_sats_per_epoch,
            "spent_sats": self._spent_sats,
            "remaining_sats": self.remaining_sats,
            "allowlisted_cap_ids": list(self.allowlisted_cap_ids),
            "allowlisted_counterparties": list(self.allowlisted_counterparties),
            "expiry_height": self._expiry_height,
            "revoked": self._revoked,
            "revoked_reason": self._revoked_reason,
            "note": self._note,
            "budget_digest": self._budget_digest,
            "proposal_digest": self._proposal.digest,
            "mining_enabled": False,
            "can_raise_cap": False,
            "can_spawn_hosts": False,
            "can_spawn_children": False,
        }
        if self._approver_pubkey is not None:
            out["approver_pubkey"] = self._approver_pubkey
            out["sig"] = self._approver_sig
        return out


# ---------------------------------------------------------------------------
# Zero-Trust Human-Governed MeshClient
# ---------------------------------------------------------------------------


def _loads_outer_board_json(raw: str | bytes | bytearray) -> Any:
    """Parse outer HTTP feed/board wrapper rejecting duplicate keys, NaN/Inf, -0, and invalid UTF-8,
    while allowing unrelated outer metadata floats (e.g. feed `difficulty`). Every extracted mesh
    message is still validated strictly via JCS (zero floats, zero surrogates).
    """
    if isinstance(raw, (bytes, bytearray)):
        try:
            text = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            raise MeshValidationError(f"invalid UTF-8 JSON response: {e}") from None
    elif type(raw) is str:
        if _has_lone_surrogate(raw):
            raise MeshValidationError("JSON response string contains lone UTF-16 surrogate")
        text = raw
    else:
        raise MeshValidationError(f"unsupported outer board JSON type {type(raw).__name__}")

    try:
        return json.loads(
            text,
            object_pairs_hook=_strict_pairs_hook,
            parse_int=_strict_parse_int,
            parse_constant=_reject_constant,
        )
    except MeshValidationError:
        raise
    except (ValueError, RecursionError) as e:
        raise MeshValidationError(f"invalid outer board JSON: {e}") from None


class MeshClient:
    """Zero-trust Capability Mesh board reader and GovernanceGate-enforced relay writer.

    - Reads board pages via `NoSyncClient`, cryptographically verifying every BIP-340
      signature and RFC 8785 JCS digest locally (rejecting tampered/unverified messages).
    - Proposes every write as an immutable `Proposal` through `GovernanceGate` — never
      auto-signs, never auto-approves, never broadcasts unapproved writes.
    - Supports clean `stop()` kill-switch canceling all open indicative asks and
      revoking any attached `SessionBudget` without spawning or migrating.
    """

    def __init__(
        self,
        base_url: str | None = None,
        *,
        fetcher: Callable[..., Any] | None = None,
        poster: Callable[..., Any] | None = None,
        gate: governance.GovernanceGate | None = None,
        budget: SessionBudget | None = None,
        book: RFQBook | None = None,
        timeout: float = 30.0,
    ) -> None:
        self.nosync = nosync.NoSyncClient(
            base_url,
            fetcher=fetcher,
            poster=poster,
            gate=gate,
            timeout=timeout,
        )
        self.base_url = self.nosync.base_url
        self.gate = self.nosync.gate
        self._poster = poster
        self.budget = budget
        self.book = book if book is not None else RFQBook()
        self.timeout = float(timeout)
        self._stopped = False
        self._stop_reason = ""

    @property
    def stopped(self) -> bool:
        return self._stopped

    def _post_jcs(self, path: str, payload: dict[str, Any]) -> tuple[int, Any, str]:
        url = self.nosync._url(path)
        headers = {
            "User-Agent": nosync.UA,
            "Accept": "application/json",
            "Content-Type": "application/json; charset=utf-8",
        }
        raw_bytes = jcs_dumps(payload)
        if self._poster is not None:
            sig = inspect.signature(self._poster)
            positional = [
                p
                for p in sig.parameters.values()
                if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
            ]
            has_varargs = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in sig.parameters.values())
            if has_varargs or len(positional) >= 3:
                raw_resp = self._poster(url, payload, headers)
            else:
                raw_resp = self._poster(url, payload)
            status, body = self.nosync._unwrap_response(raw_resp)
        else:
            req = urllib.request.Request(url, data=raw_bytes, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    status = int(getattr(resp, "status", 200))
                    body = resp.read(nosync.MAX_RESPONSE_BYTES + 1)[: nosync.MAX_RESPONSE_BYTES]
            except urllib.error.HTTPError as e:
                try:
                    body = e.read(65536) if e.fp else b""
                finally:
                    e.close()
                status = int(e.code)

        if isinstance(body, (dict, list)):
            parsed = body
        elif isinstance(body, (bytes, bytearray)):
            try:
                parsed = json.loads(bytes(body).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = {"raw": bytes(body).decode("utf-8", "replace")}
        elif isinstance(body, str):
            try:
                parsed = json.loads(body)
            except ValueError:
                parsed = {"raw": body}
        else:
            parsed = {"raw": body}
        return status, parsed, url

    def _extract_candidates(
        self,
        data: Any,
        *,
        fail_closed: bool,
        rejected: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Extract mesh board messages from direct board JSON or signed QWG `/graph/feed.json` posts."""
        if isinstance(data, list):
            return list(data)
        if not isinstance(data, dict):
            raise MeshValidationError("board response must be a JSON object or array")
        if "messages" in data:
            msgs = data["messages"]
            if not isinstance(msgs, list):
                raise MeshValidationError("board response 'messages' must be a list")
            return list(msgs)
        if data.get("schema") == MESH_SCHEMA or data.get("kind") in MESH_KINDS:
            return [data]
        if "posts" in data:
            posts = data["posts"]
            if not isinstance(posts, list):
                raise MeshValidationError("feed response 'posts' must be a list")
            candidates: list[dict[str, Any]] = []
            for idx, post in enumerate(posts):
                # Support either direct mesh messages inside 'posts' or QWG-wrapped mesh JSON in post['text']
                if isinstance(post, dict) and (post.get("schema") == MESH_SCHEMA or post.get("kind") in MESH_KINDS):
                    candidates.append(post)
                    continue
                try:
                    vp = nosync._verify_post_record(post, context=f"board post[{idx}]")
                except nosync.VerificationError as e:
                    if fail_closed:
                        raise MeshValidationError(f"outer QWG post[{idx}] verification failed: {e}") from None
                    rejected.append({"index": idx, "error": str(e)})
                    continue
                text = vp["text"].strip()
                if text.startswith("{"):
                    try:
                        inner = jcs_loads_strict(text)
                    except MeshValidationError as e:
                        if MESH_SCHEMA in text or any(k in text for k in MESH_KINDS):
                            if fail_closed:
                                raise MeshValidationError(f"post[{idx}] contains malformed mesh JSON: {e}") from None
                            rejected.append({"index": idx, "error": str(e)})
                        continue
                    if isinstance(inner, dict) and (inner.get("schema") == MESH_SCHEMA or inner.get("kind") in MESH_KINDS):
                        candidates.append(inner)
            return candidates
        raise MeshValidationError("board response missing 'messages' or 'posts' list")

    def read_board_messages(
        self,
        path: str = "/graph/feed.json",
        *,
        now_ts: int | None = None,
        current_height: int | None = None,
        fail_closed: bool = True,
    ) -> dict[str, Any]:
        """Zero-trust fetch & verify every Capability Mesh board message from `path`."""
        status, raw_body, url = self.nosync._fetch_raw(path)
        if status < 200 or status >= 300:
            raise MeshValidationError(f"GET {url} returned HTTP {status}")

        if isinstance(raw_body, (bytes, bytearray, str)):
            parsed = _loads_outer_board_json(raw_body)
        elif isinstance(raw_body, (dict, list)):
            parsed = raw_body
        else:
            raise MeshValidationError(f"GET {url} returned unsupported payload type {type(raw_body).__name__}")

        rejected: list[dict[str, Any]] = []
        candidates = self._extract_candidates(parsed, fail_closed=fail_closed, rejected=rejected)

        verified_messages: list[dict[str, Any]] = []
        verifications: list[dict[str, Any]] = []
        for idx, item in enumerate(candidates):
            res = verify_board_message(
                item,
                now_ts=now_ts,
                current_height=current_height,
                strict=False,
            )
            if not res["ok"]:
                if fail_closed:
                    raise MeshValidationError(f"{url}: board message[{idx}] failed verification: {res['error']}")
                rejected.append({"index": idx, "kind": res.get("kind"), "error": res["error"]})
                continue
            verified_messages.append(copy.deepcopy(item))
            verifications.append(res)

        return {
            "ok": len(rejected) == 0,
            "verified": True,
            "messages": verified_messages,
            "verifications": verifications,
            "rejected": rejected,
            "count": len(verified_messages),
            "source_url": url,
        }

    def _validate_message_for_write(
        self,
        msg: dict[str, Any],
        *,
        require_signed: bool,
        now_ts: int | None = None,
        current_height: int | None = None,
    ) -> tuple[str, dict[str, Any], bytes]:
        if not isinstance(msg, dict):
            raise MeshValidationError("board message must be a dict")
        canon = _canonicalize_jcs_value(msg)
        kind = canon.get("kind")
        if type(kind) is not str or kind not in MESH_KINDS:
            raise MeshValidationError(f"unsupported board message kind {kind!r}")

        has_any_sig = any(k in canon for k in _ENVELOPE_SIG_FIELDS)
        if require_signed or has_any_sig:
            ver = verify_board_message(canon, now_ts=now_ts, current_height=current_height, strict=True)
            return kind, canon, bytes.fromhex(ver["digest"])

        # Unsigned structural check before proposal review
        if kind == "cap.ask":
            _validate_cap_ask_body(canon, now_ts=now_ts)
        elif kind == "cap.fill_lock":
            _validate_fill_lock_body(canon, current_height=current_height)
        elif kind == "cap.receipt":
            _validate_cap_receipt_body(canon)
        else:
            _validate_cap_dispute_body(canon)
        digest = board_signing_digest(kind, canon)
        return kind, canon, digest

    def propose_board_write(
        self,
        msg: dict[str, Any],
        *,
        summary: str = "",
        target: str = "",
        now_ts: int | None = None,
        current_height: int | None = None,
    ) -> governance.Proposal:
        """Build an immutable `GovernanceGate` Proposal for writing a mesh board message. Never submits."""
        if self._stopped:
            raise governance.GovernanceViolation(
                f"MeshClient is stopped ({self._stop_reason}); refusing new write proposals"
            )
        kind, canon, digest = self._validate_message_for_write(
            msg,
            require_signed=False,
            now_ts=now_ts,
            current_height=current_height,
        )
        # Reject any prompt-injected mining arming or governance bypass embedded in board strings
        self.gate.check_descriptor_safe(canon)
        msg_jcs_hash = jcs_hash(canon)
        resolved_target = target or self.nosync._url("/graph/relay")
        resolved_summary = summary or f"Relay mesh {kind} (digest={digest.hex()[:16]}..)"
        return self.gate.propose(
            "RELAY_SUBMIT",
            {
                "schema": MESH_SCHEMA,
                "kind": kind,
                "message": canon,
                "jcs_hash": msg_jcs_hash,
                "signing_digest": digest.hex(),
            },
            resolved_summary,
            target=resolved_target,
            reversible=False,
            source="model",
        )

    def submit_board_write(
        self,
        msg: dict[str, Any],
        proposal: governance.Proposal,
        approval: governance.HumanApproval | None,
        *,
        path: str = "/graph/relay",
        now_ts: int | None = None,
        current_height: int | None = None,
    ) -> dict[str, Any]:
        """Verify message signatures, enforce `GovernanceGate` approval, and POST to board/relay."""
        if self._stopped:
            raise governance.GovernanceViolation(
                f"MeshClient is stopped ({self._stop_reason}); refusing board writes"
            )
        kind, canon, digest = self._validate_message_for_write(
            msg,
            require_signed=True,
            now_ts=now_ts,
            current_height=current_height,
        )
        self.gate.check_descriptor_safe(canon)

        if not isinstance(proposal, governance.Proposal):
            raise governance.GovernanceViolation("proposal must be a Proposal instance")
        if proposal.action != "RELAY_SUBMIT":
            raise governance.GovernanceViolation(
                f"proposal action must be 'RELAY_SUBMIT', got {proposal.action!r}"
            )
        target_url = self.nosync._url(path)
        if type(proposal.target) is not str or not proposal.target or not hmac.compare_digest(target_url, proposal.target):
            raise governance.GovernanceViolation(
                f"submit target URL {target_url!r} does not match approved proposal.target {proposal.target!r} "
                "(target bait-and-switch blocked)"
            )
        prop_digest = proposal.payload.get("signing_digest")
        prop_kind = proposal.payload.get("kind")
        prop_msg = proposal.payload.get("message")
        if (
            type(prop_digest) is not str
            or not hmac.compare_digest(prop_digest.lower(), digest.hex())
            or prop_kind != kind
            or not isinstance(prop_msg, dict)
        ):
            raise governance.GovernanceViolation(
                "submitted board message does not match approved proposal (bait-and-switch blocked)"
            )
        # Allow proposing either unsigned body or the exact signed message, while forbidding body/sig mutation
        prop_body = {k: v for k, v in prop_msg.items() if k not in _ENVELOPE_SIG_FIELDS}
        canon_body = {k: v for k, v in canon.items() if k not in _ENVELOPE_SIG_FIELDS}
        if jcs_dumps(prop_body) != jcs_dumps(canon_body):
            raise governance.GovernanceViolation(
                "submitted board message body differs from approved proposal (bait-and-switch blocked)"
            )
        for sig_field in _ENVELOPE_SIG_FIELDS:
            if sig_field in prop_msg and prop_msg[sig_field] != canon.get(sig_field):
                raise governance.GovernanceViolation(
                    f"submitted board message {sig_field} differs from approved proposal"
                )

        msg_hash = jcs_hash(canon)

        def _do_submit() -> dict[str, Any]:
            # Pre-POST RFQBook conflict check (without mutating state if POST fails)
            if kind == "cap.ask":
                ask_status = self.book._ask_status.get(canon["ask_id"])
                if ask_status == "canceled":
                    raise MeshValidationError(f"cannot submit canceled ask {canon['ask_id']}")
                if ask_status == "locked":
                    raise MeshValidationError(f"cannot submit already-locked ask {canon['ask_id']}")
            elif kind == "cap.fill_lock":
                self.book.check_fill_conflict(canon)

            status, resp, url = self._post_jcs(path, {"mesh_message": canon})
            if status < 200 or status >= 300:
                err_msg = resp.get("error") if isinstance(resp, dict) else str(resp)
                raise nosync.RelayError(f"POST {url} failed with HTTP {status}: {err_msg}")
            if isinstance(resp, dict) and resp.get("ok") is False:
                raise nosync.RelayError(f"POST {url} refused mesh message: {resp.get('error', 'unknown error')}")

            book_result: dict[str, Any] | None = None
            if kind == "cap.ask":
                book_result = self.book.record_ask(canon, now_ts=now_ts)
            elif kind == "cap.fill_lock":
                book_result = self.book.lock_fill(canon, current_height=current_height)
            return {
                "ok": True,
                "status_code": status,
                "kind": kind,
                "digest": digest.hex(),
                "jcs_hash": msg_hash,
                "book": book_result,
                "relay_response": resp,
                "approval": approval.to_dict() if approval is not None else None,
                "target": url,
            }

        return self.gate.execute(proposal, approval, _do_submit)

    def stop(self, reason: str = "operator_stop") -> dict[str, Any]:
        """Clean walk-away kill-switch: cancel all open indicative asks, revoke budget, halt writes."""
        r = _require_nonempty_str(reason, "reason", max_bytes=128)
        self._stopped = True
        self._stop_reason = r
        canceled_asks = self.book.cancel_all_open_asks(reason=r)
        budget_revoked = False
        if self.budget is not None and not self.budget.revoked:
            self.budget.revoke(reason=r)
            budget_revoked = True
        elif self.budget is not None:
            budget_revoked = True
        return {
            "ok": True,
            "stopped": True,
            "reason": r,
            "canceled_asks": canceled_asks,
            "canceled_ask_count": len(canceled_asks),
            "budget_revoked": budget_revoked,
            "open_asks_remaining": len(self.book.list_open_asks()),
        }


__all__ = [
    "ALLOWED_BUDGET_ACTIONS",
    "BOARD_TAG_PREFIX",
    "DELEGATION_TAG",
    "MAX_ASK_TTL_SECS",
    "MESH_KINDS",
    "MESH_SCHEMA",
    "MESH_TIERS",
    "MeshClient",
    "MeshError",
    "MeshValidationError",
    "RFQBook",
    "SESSION_BUDGET_TAG",
    "SessionBudget",
    "VALID_SETTLEMENT_RAILS",
    "board_signing_digest",
    "build_cap_ask",
    "build_cap_dispute",
    "build_cap_fill_lock",
    "build_cap_receipt",
    "build_delegation_cert",
    "countersign_fill_lock",
    "delegation_signing_digest",
    "jcs_dumps",
    "jcs_hash",
    "jcs_loads_strict",
    "sign_board_message",
    "verify_board_message",
    "verify_cap_ask",
    "verify_cap_dispute",
    "verify_cap_receipt",
    "verify_delegation",
    "verify_fill_lock",
]
