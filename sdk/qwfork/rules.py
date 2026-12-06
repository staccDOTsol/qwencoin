"""Soft-fork ruleset model for Fork Descriptor v2 (backward-compatible with hashfun v3 launches).

Python 3.10+ standard library only.

A fork descriptor configures ONLY soft-fork-safe parameters on top of the pinned
Bitcoin Inquisition 29.4 + hashfun base:
  1. PoW rules: `sha256d` or deterministic integer `model_hash` (e.g. Qwencoin's
     compiled SHA-256 / Qwen3.5 MLP int16 work function, pinning model_hash,
     weight_sha256, and qwork_mode).
  2. Issuance rules: fixed halving `schedule` OR `fun_curve` (dual BTC + QWEN
     bonding curves with per-block payment obligations). Zero premint is an
     unbreakable invariant (`premint == 0`).
  3. Block-1 Bitcoin Inquisition 29.4 opcodes: explicit allowlisted set with
     exact Inquisition 29.4 opcode bytes and activation heights (default 1).
  4. Custom Tapscript opcodes in `OP_SUCCESSx` slots: strictly restricted to
     real BIP-342 Tapscript `OP_SUCCESSx` byte ranges, rejecting any hijack of
     legacy/consensus opcodes or active Inquisition opcodes, requiring a
     deterministic 32-byte spec_hash and soft-fork semantics.
  5. Anchor & identity rules: Bitcoin + Qwencoin block anchors, canonical
     descriptor hash, ticker/HRP validation, and mining ALWAYS off by default.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
from pathlib import Path
from typing import Any

from . import base

SDK_DESCRIPTOR_VERSION = 2
LEGACY_LAUNCH_VERSION = 3

COIN = 100_000_000
MAX_MONEY = 21_000_000 * COIN
INT32_MAX = 2**31 - 1
UINT32_MAX = 2**32 - 1

MIN_FTL = 10
MAX_FTL = 7200
MAX_QWEN_CONFS = 1008
MAX_BTC_CONFS = 100
BTC_POW_LIMIT_BITS = 0x1D00FFFF
QWEN_POW_LIMIT_BITS = 0x2000FFFF

PINNED_INQUISITION_VERSION = "29.4"

RESERVED_HRPS: frozenset[str] = frozenset({
    "bc", "tb", "bcrt", "ltc", "tltc", "rltc", "nc", "tn", "ncrt",
})
BTC_PREFIXES: frozenset[int] = frozenset({0, 5, 111, 196})
RESERVED_NETWORK_MAGICS: frozenset[str] = frozenset({
    "f9beb4d9",  # Bitcoin mainnet
    "0b110907",  # Bitcoin testnet3
    "1c163f28",  # Bitcoin testnet4
    "fabfb5da",  # Bitcoin regtest
    "0a03cf40",  # Bitcoin signet
    "7177e5db",  # Qwencoin mainnet
})

# Exact BIP-342 Tapscript OP_SUCCESSx byte slots:
#   80, 98, 126..129, 131..134, 137..138, 141..142, 149..153, 187..254
OP_SUCCESS_SLOTS: frozenset[int] = frozenset(
    {80, 98}
    | set(range(126, 130))
    | set(range(131, 135))
    | {137, 138, 141, 142}
    | set(range(149, 154))
    | set(range(187, 255))
)

# Allowlisted Bitcoin Inquisition v29.4 script upgrades and their exact byte identifiers.
# Note on OP_APO (BIP-118): ANYPREVOUT is a Tapscript pubkey-version (0x01) + sighash flag
# (0x40 SIGHASH_ANYPREVOUT / 0xC0 SIGHASH_ANYPREVOUTANYSCRIPT) upgrade rather than a script
# opcode byte; INQUISITION_OPCODES maps it to 0x40 (SIGHASH_ANYPREVOUT) while
# INQUISITION_OPCODE_SPECS records its exact key_version and sighash details.
INQUISITION_OPCODES: dict[str, int] = {
    "OP_CTV": 0xB3,           # 179 — BIP-119 OP_CHECKTEMPLATEVERIFY (replaces OP_NOP4)
    "OP_CSFS": 0xCC,          # 204 — BIP-348 OP_CHECKSIGFROMSTACK (Tapscript OP_SUCCESS204)
    "OP_CAT": 0x7E,           # 126 — BIP-347 OP_CAT (Tapscript OP_SUCCESS126)
    "OP_APO": 0x40,           # 64  — BIP-118 SIGHASH_ANYPREVOUT (Tapscript key version 0x01)
    "OP_INTERNALKEY": 0xCB,   # 203 — BIP-349 OP_INTERNALKEY (Tapscript OP_SUCCESS203)
    "OP_TXHASH": 0xBD,        # 189 — BIP-346 OP_TXHASH (Tapscript OP_SUCCESS189)
    "OP_TEMPLATEHASH": 0xCE,  # 206 — BIP-446 OP_TEMPLATEHASH (Tapscript OP_SUCCESS206, inquisition 29.4)
}

INQUISITION_OPCODE_SPECS: dict[str, dict[str, Any]] = {
    "OP_CTV": {
        "name": "OP_CTV",
        "alias": "OP_CHECKTEMPLATEVERIFY",
        "byte": 0xB3,
        "bip": "BIP-119",
        "deployment": "ctv",
        "scope": "legacy+segwit+tapscript",
        "upgrades_op_success": False,
        "replaces": "OP_NOP4",
    },
    "OP_CSFS": {
        "name": "OP_CSFS",
        "alias": "OP_CHECKSIGFROMSTACK",
        "byte": 0xCC,
        "bip": "BIP-348",
        "deployment": "csfs",
        "scope": "tapscript",
        "upgrades_op_success": True,
        "replaces": "OP_SUCCESS204",
    },
    "OP_CAT": {
        "name": "OP_CAT",
        "alias": "OP_CAT",
        "byte": 0x7E,
        "bip": "BIP-347",
        "deployment": "cat",
        "scope": "tapscript",
        "upgrades_op_success": True,
        "replaces": "OP_SUCCESS126",
    },
    "OP_APO": {
        "name": "OP_APO",
        "alias": "OP_ANYPREVOUT",
        "byte": 0x40,
        "bip": "BIP-118",
        "deployment": "anyprevout",
        "scope": "tapscript",
        "upgrades_op_success": False,
        "key_version": 0x01,
        "sighash_types": (0x40, 0xC0),
        "replaces": "tapscript_unknown_key_version_0x01",
    },
    "OP_INTERNALKEY": {
        "name": "OP_INTERNALKEY",
        "alias": "OP_INTERNALKEY",
        "byte": 0xCB,
        "bip": "BIP-349",
        "deployment": "internalkey",
        "scope": "tapscript",
        "upgrades_op_success": True,
        "replaces": "OP_SUCCESS203",
    },
    "OP_TXHASH": {
        "name": "OP_TXHASH",
        "alias": "OP_TXHASH",
        "byte": 0xBD,
        "bip": "BIP-346",
        "deployment": "txhash",
        "scope": "tapscript",
        "upgrades_op_success": True,
        "replaces": "OP_SUCCESS189",
    },
    "OP_TEMPLATEHASH": {
        "name": "OP_TEMPLATEHASH",
        "alias": "OP_TEMPLATEHASH",
        "byte": 0xCE,
        "bip": "BIP-446",
        "deployment": "templatehash",
        "scope": "tapscript",
        "upgrades_op_success": True,
        "replaces": "OP_SUCCESS206",
    },
}

# Default block-1 Inquisition opcodes (matches Shared Interface Contract & Qwencoin v29.4).
DEFAULT_INQUISITION_OPCODES: tuple[str, ...] = (
    "OP_CTV",
    "OP_CSFS",
    "OP_CAT",
    "OP_APO",
    "OP_INTERNALKEY",
    "OP_TXHASH",
    "OP_TEMPLATEHASH",
)

OPCODE_ALIASES: dict[str, str] = {
    "OP_CHECKTEMPLATEVERIFY": "OP_CTV",
    "OP_CHECKSIGFROMSTACK": "OP_CSFS",
    "OP_ANYPREVOUT": "OP_APO",
    "ANYPREVOUT": "OP_APO",
    "BIP118": "OP_APO",
}

# Baseline Bitcoin Core v29.4 script opcodes always enforced by the base (cannot be redefined).
BASELINE_GENESIS_OPCODES: frozenset[str] = frozenset({
    "OP_0", "OP_FALSE", "OP_1", "OP_TRUE", "OP_RETURN", "OP_VERIFY", "OP_DROP",
    "OP_DUP", "OP_2DUP", "OP_SWAP", "OP_ROT", "OP_TUCK", "OP_TOALTSTACK", "OP_FROMALTSTACK",
    "OP_SIZE", "OP_EQUAL", "OP_EQUALVERIFY", "OP_NOT", "OP_IF", "OP_NOTIF", "OP_ELSE", "OP_ENDIF",
    "OP_SHA256", "OP_HASH160", "OP_HASH256", "OP_RIPEMD160",
    "OP_CHECKSIG", "OP_CHECKSIGVERIFY", "OP_CHECKMULTISIG", "OP_CHECKMULTISIGVERIFY",
})
BASELINE_BLOCK1_OPCODES: frozenset[str] = frozenset({
    "OP_CLTV", "OP_CHECKLOCKTIMEVERIFY",
    "OP_CSV", "OP_CHECKSEQUENCEVERIFY",
    "OP_CHECKSIGADD",
})

RESERVED_OPCODE_NAMES: frozenset[str] = (
    BASELINE_GENESIS_OPCODES
    | BASELINE_BLOCK1_OPCODES
    | frozenset(INQUISITION_OPCODES.keys())
    | frozenset(OPCODE_ALIASES.keys())
    | frozenset({
        "OP_NOP", "OP_NOP1", "OP_NOP4", "OP_NOP5", "OP_NOP6", "OP_NOP7",
        "OP_NOP8", "OP_NOP9", "OP_NOP10", "OP_INVALIDOPCODE", "OP_RESERVED",
        "OP_VER", "OP_VERIF", "OP_VERNOTIF", "OP_CODESEPARATOR",
    })
)

ALLOWED_POW_MODES: frozenset[str] = frozenset({"sha256d", "model_hash"})
ALLOWED_ISSUANCE_MODES: frozenset[str] = frozenset({"fun_curve", "schedule"})
ALLOWED_SOFTFORK_SEMANTICS: frozenset[str] = frozenset({"softfork", "tapscript_softfork"})
ALLOWED_COVENANTS: frozenset[str] = frozenset({
    "bonds_and_vouches", "launches", "perps", "swaps", "pegs", "work_escrow",
})
KNOWN_QWORK_MODES: tuple[str, ...] = (
    "qwork_v1",
    "compiled_sha256",
    "qwork_compiled_sha256",
    "qwen3.5-0.8b-int16",
    "mlp_int16_sign",
)
FORBIDDEN_NONDETERMINISTIC_QWORK_TOKENS: tuple[str, ...] = (
    "fp16", "fp32", "fp64", "bf16", "float", "nondeterministic", "random", "stochastic", "none", "off",
)

FORBIDDEN_MINING_KEYS: frozenset[str] = frozenset({
    "mine", "gen", "generate", "arm_mining", "start_mining", "enable_mining",
    "auto_mine", "auto_approve", "force_mine", "force_mining", "mine_on_start",
    "miner_enabled", "auto_start_mining",
})
FORBIDDEN_PREMINT_KEYS: frozenset[str] = frozenset({
    "premine", "genesis_alloc", "genesis_allocation", "genesis_reward_alloc",
    "initial_alloc", "founder_alloc", "dev_premint", "airdrop_premint", "instamine",
})

_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX160_RE = re.compile(r"^[0-9a-fA-F]{160}$")
_HEX8_RE = re.compile(r"^[0-9a-fA-F]{8}$")
_TICKER_RE = re.compile(r"^[A-Z0-9]{2,10}$")
_HRP_RE = re.compile(r"^[a-z0-9]{1,20}$")
_OPNAME_RE = re.compile(r"^OP_[A-Z0-9_]{2,40}$")
_QWORK_MODE_RE = re.compile(r"^[A-Za-z0-9._-]{2,64}$")
_DEC_RE = re.compile(r"^[0-9]+$")
_HEX_INT_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,64}$")

_LEGACY_KEYS: frozenset[str] = frozenset({
    "version", "pubkey_prefix", "script_prefix", "secret_prefix", "genesis_time",
    "genesis_nonce", "pow_limit_bits", "target_spacing", "lwma_window", "ftl",
    "virtual_work", "virtual_tokens", "graduation_tokens", "tail_reward",
    "tail_halving_interval", "creator_script", "creator_fee_bps", "test",
    "btc_anchor_height", "btc_anchor_header", "btc_anchor_period_time",
    "sats_num", "sats_shift", "sats_min_payment", "settle_deadline", "btc_confs",
    "creator_btc_script", "btc_regtest", "qwen_anchor_height", "qwen_anchor_header",
    "qwen_anchor_period_time", "qwen_num", "qwen_shift", "qwen_min_payment",
    "qwen_confs", "creator_qwen_script", "qwen_regtest", "meta",
})


class RuleError(ValueError):
    """Raised when a fork descriptor violates soft-fork or base-consensus rules."""


def canonical_json(obj: Any) -> str:
    """Canonical compact sorted-key UTF-8 JSON (rejecting NaN/Infinity)."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise RuleError(f"object is not canonical JSON: {exc}") from None


def canonical_sha256(obj: Any) -> str:
    """SHA-256 hex digest of canonical_json(obj)."""
    return hashlib.sha256(canonical_json(obj).encode("utf-8")).hexdigest()


def _sha256d(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _compact_target(bits: int) -> int | None:
    """Decode Bitcoin compact nBits target, returning None if invalid/negative/overflow/zero."""
    if not _is_strict_int(bits) or not (0 <= bits <= UINT32_MAX):
        return None
    mant = bits & 0x7FFFFF
    exp = bits >> 24
    if mant and (bits & 0x800000):
        return None
    target = mant >> (8 * (3 - exp)) if exp <= 3 else mant << (8 * (exp - 3))
    if target <= 0 or target >= 2**256:
        return None
    return target


def _parse_bits(val: Any) -> int | None:
    """Parse pow_limit_bits from int or 0x-hex string."""
    if _is_strict_int(val):
        return val if 0 <= val <= UINT32_MAX else None
    if isinstance(val, str) and re.fullmatch(r"0[xX][0-9a-fA-F]{1,8}", val):
        return int(val, 16)
    return None


def _parse_large_uint(val: Any) -> int | None:
    """Parse an integer or decimal/0x-hex integer string (such as virtual_work)."""
    if _is_strict_int(val):
        return val if val >= 0 else None
    if isinstance(val, str):
        s = val.strip()
        if _DEC_RE.fullmatch(s) and len(s) <= 80:
            return int(s, 10)
        if _HEX_INT_RE.fullmatch(s):
            return int(s, 16)
    return None


def _earns_yield(script: bytes) -> bool:
    """P2PKH, P2SH, or standard witness program (matching hashfun's EarningScript)."""
    n = len(script)
    if n == 25 and script[:3] == b"\x76\xa9\x14" and script[23:] == b"\x88\xac":
        return True
    if n == 23 and script[:2] == b"\xa9\x14" and script[22] == 0x87:
        return True
    return 4 <= n <= 42 and (script[0] == 0 or 0x51 <= script[0] <= 0x60) and script[1] == n - 2


def _default_hashfun_pkg_line() -> str:
    return " ".join(base.pin())


def is_op_success_slot(opcode_byte: int) -> bool:
    """Return True iff `opcode_byte` is a real BIP-342 Tapscript OP_SUCCESSx slot."""
    if not _is_strict_int(opcode_byte):
        return False
    return opcode_byte in OP_SUCCESS_SLOTS


def _canonical_inquisition_name(name: str) -> str:
    upper = name.strip().upper()
    return OPCODE_ALIASES.get(upper, upper)


def _is_legacy_v3(raw: dict[str, Any]) -> bool:
    if "sdk_version" in raw:
        return False
    if raw.get("version") == LEGACY_LAUNCH_VERSION:
        return True
    if any(k in raw for k in ("btc_anchor_header", "qwen_anchor_header", "virtual_work", "sats_num")):
        if not any(k in raw for k in ("pow", "issuance", "anchors")):
            return True
    return False


def _deep_copy_jsonish(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _deep_copy_jsonish(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_deep_copy_jsonish(v) for v in obj]
    if isinstance(obj, tuple):
        return [_deep_copy_jsonish(v) for v in obj]
    return obj


def _normalize_metadata(raw_meta: Any, fallback_purpose: str = "") -> dict[str, Any]:
    if not isinstance(raw_meta, dict):
        return {"description": fallback_purpose, "website": "", "x": "", "telegram": ""}
    out = {
        "description": raw_meta.get("description", fallback_purpose) if raw_meta.get("description") is not None else fallback_purpose,
        "website": raw_meta.get("website", "") if raw_meta.get("website") is not None else "",
        "x": raw_meta.get("x", "") if raw_meta.get("x") is not None else "",
        "telegram": raw_meta.get("telegram", "") if raw_meta.get("telegram") is not None else "",
    }
    # Preserve optional extra metadata fields (e.g. image/mime) without dropping them
    for k, v in raw_meta.items():
        if k not in out:
            out[k] = _deep_copy_jsonish(v)
    return out


def _normalize_pow_bits(val: Any, default: str = "0x1e0fffff") -> Any:
    if val is None:
        return default
    parsed = _parse_bits(val)
    if parsed is not None:
        return f"0x{parsed:08x}"
    return val


def normalize_descriptor(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize either a legacy `launches/*.json` (v3) dict or a Fork Descriptor v2 dict.

    Idempotent: `normalize_descriptor(normalize_descriptor(d)) == normalize_descriptor(d)`.
    Never silently suppresses forbidden fields (e.g. nonzero premint, mining.enabled=True,
    or top-level mine/gen/arm_mining/auto_approve flags) — preserves them so validation
    rejects them cleanly.
    """
    if not isinstance(raw, dict):
        raise RuleError("descriptor must be a JSON object (dict)")

    data = _deep_copy_jsonish(raw)
    legacy = _is_legacy_v3(data)
    default_pkg = _default_hashfun_pkg_line()

    # Collect any forbidden top-level injection keys (case-insensitive) so validation fails closed.
    forbidden_top: dict[str, Any] = {}
    forbidden_lower = FORBIDDEN_MINING_KEYS | FORBIDDEN_PREMINT_KEYS
    for k in sorted(data.keys()):
        if not isinstance(k, str):
            continue
        kl = k.lower()
        if kl in forbidden_lower:
            forbidden_top[k] = data[k]
        elif kl == "premint" and (not legacy or k != "premint"):
            forbidden_top[k] = data[k]

    if legacy:
        name = data.get("name", "")
        ticker = data.get("ticker", "")
        hrp = data.get("hrp") if data.get("hrp") is not None else (ticker.lower() if isinstance(ticker, str) else "")
        raw_meta = data.get("metadata")
        purpose = ""
        if isinstance(raw_meta, dict) and isinstance(raw_meta.get("description"), str):
            purpose = raw_meta["description"]
        metadata = _normalize_metadata(raw_meta, purpose)

        raw_mining = data.get("mining")
        if isinstance(raw_mining, dict):
            mining = dict(raw_mining)
            mining.setdefault("enabled", False)
        elif raw_mining is None:
            mining = {"enabled": False}
        else:
            mining = {"enabled": raw_mining}

        norm: dict[str, Any] = {
            "sdk_version": SDK_DESCRIPTOR_VERSION,
            "name": name,
            "ticker": ticker,
            "hrp": hrp,
            "purpose": purpose,
            "base": {
                "inquisition_version": PINNED_INQUISITION_VERSION,
                "hashfun_pkg": default_pkg,
            },
            "pow": {
                "mode": "sha256d",
                "pow_limit_bits": _normalize_pow_bits(data.get("pow_limit_bits"), "0x1e0fffff"),
                "target_spacing": data.get("target_spacing", 5),
                "lwma_window": data.get("lwma_window", 90),
                "ftl": data.get("ftl", 22),
                "model_hash": None,
                "weight_sha256": None,
                "qwork_mode": None,
            },
            "issuance": {
                "mode": "fun_curve",
                "premint": data.get("premint", 0),
                "creator_fee_bps": data.get("creator_fee_bps", 0),
                "initial_subsidy": None,
                "halving_interval": None,
                "max_supply": MAX_MONEY,
                "virtual_work": str(data["virtual_work"]) if data.get("virtual_work") is not None else None,
                "virtual_tokens": data.get("virtual_tokens"),
                "graduation_tokens": data.get("graduation_tokens"),
                "tail_reward": data.get("tail_reward", 0),
                "tail_halving_interval": data.get("tail_halving_interval", 0),
            },
            "opcodes": {
                "activation_height": 1,
                "inquisition": list(DEFAULT_INQUISITION_OPCODES),
                "op_success_slots": [],
            },
            "anchors": {
                "btc": {
                    "height": data.get("btc_anchor_height", 0),
                    "header": data.get("btc_anchor_header", ""),
                    "period_time": data.get("btc_anchor_period_time", 0),
                    "confs": data.get("btc_confs", 1),
                    "regtest": data.get("btc_regtest", False),
                },
                "qwen": {
                    "height": data.get("qwen_anchor_height", 0),
                    "header": data.get("qwen_anchor_header", ""),
                    "period_time": data.get("qwen_anchor_period_time", 0),
                    "confs": data.get("qwen_confs", 6),
                    "regtest": data.get("qwen_regtest", False),
                },
            },
            "network": {
                "p2p_port": data.get("p2p_port") or None,
                "rpc_port": data.get("rpc_port") or None,
                "magic": data.get("magic") or None,
                "seeds": list(data["seeds"]) if isinstance(data.get("seeds"), list) else (data.get("seeds") if data.get("seeds") is not None else []),
            },
            "mining": mining,
            "covenants": list(ALLOWED_COVENANTS_ORDERED),
            "metadata": metadata,
            "hashfun_launch": {k: v for k, v in data.items() if k not in forbidden_top and k != "mining"},
        }
        if forbidden_top:
            norm.update(forbidden_top)
        return norm

    # Fork Descriptor v2 shape
    sdk_version = data.get("sdk_version", SDK_DESCRIPTOR_VERSION)
    name = data.get("name", "")
    ticker = data.get("ticker", "")
    hrp = data.get("hrp") if data.get("hrp") is not None else (ticker.lower() if isinstance(ticker, str) else "")

    raw_meta = data.get("metadata")
    purpose = data.get("purpose")
    if purpose is None:
        purpose = raw_meta.get("description", "") if isinstance(raw_meta, dict) and isinstance(raw_meta.get("description"), str) else ""
    metadata = _normalize_metadata(raw_meta, purpose if isinstance(purpose, str) else "")

    raw_base = data.get("base")
    if raw_base is None:
        base_sec: Any = {
            "inquisition_version": PINNED_INQUISITION_VERSION,
            "hashfun_pkg": default_pkg,
        }
    elif isinstance(raw_base, dict):
        base_sec = dict(raw_base)
        base_sec.setdefault("inquisition_version", PINNED_INQUISITION_VERSION)
        base_sec.setdefault("hashfun_pkg", default_pkg)
    else:
        base_sec = raw_base

    raw_pow = data.get("pow")
    if raw_pow is None:
        pow_sec: Any = {
            "mode": "sha256d",
            "pow_limit_bits": "0x1e0fffff",
            "target_spacing": 5,
            "lwma_window": 90,
            "ftl": 22,
            "model_hash": None,
            "weight_sha256": None,
            "qwork_mode": None,
        }
    elif isinstance(raw_pow, dict):
        pow_sec = dict(raw_pow)
        pow_sec.setdefault("mode", "sha256d")
        pow_sec["pow_limit_bits"] = _normalize_pow_bits(pow_sec.get("pow_limit_bits"), "0x1e0fffff")
        pow_sec.setdefault("target_spacing", 5)
        pow_sec.setdefault("lwma_window", 90)
        pow_sec.setdefault("ftl", 22)
        pow_sec.setdefault("model_hash", None)
        pow_sec.setdefault("weight_sha256", None)
        pow_sec.setdefault("qwork_mode", None)
        if isinstance(pow_sec.get("model_hash"), str):
            pow_sec["model_hash"] = pow_sec["model_hash"].lower()
        if isinstance(pow_sec.get("weight_sha256"), str):
            pow_sec["weight_sha256"] = pow_sec["weight_sha256"].lower()
    else:
        pow_sec = raw_pow

    raw_iss = data.get("issuance")
    if raw_iss is None:
        iss_sec: Any = {
            "mode": "fun_curve",
            "premint": 0,
            "creator_fee_bps": 100,
            "initial_subsidy": None,
            "halving_interval": None,
            "max_supply": MAX_MONEY,
            "virtual_work": None,
            "virtual_tokens": None,
            "graduation_tokens": None,
            "tail_reward": None,
            "tail_halving_interval": None,
        }
    elif isinstance(raw_iss, dict):
        iss_sec = dict(raw_iss)
        iss_sec.setdefault("mode", "fun_curve")
        iss_sec.setdefault("premint", 0)
        iss_sec.setdefault("creator_fee_bps", 0)
        iss_sec.setdefault("initial_subsidy", None)
        iss_sec.setdefault("halving_interval", None)
        iss_sec.setdefault("max_supply", MAX_MONEY)
        iss_sec.setdefault("virtual_work", None)
        iss_sec.setdefault("virtual_tokens", None)
        iss_sec.setdefault("graduation_tokens", None)
        iss_sec.setdefault("tail_reward", None)
        iss_sec.setdefault("tail_halving_interval", None)
        if _is_strict_int(iss_sec.get("virtual_work")):
            iss_sec["virtual_work"] = str(iss_sec["virtual_work"])
    else:
        iss_sec = raw_iss

    raw_ops = data.get("opcodes")
    if raw_ops is None:
        ops_sec: Any = {
            "activation_height": 1,
            "inquisition": list(DEFAULT_INQUISITION_OPCODES),
            "op_success_slots": [],
        }
    elif isinstance(raw_ops, dict):
        ops_sec = dict(raw_ops)
        ops_sec.setdefault("activation_height", 1)
        if "inquisition" not in ops_sec or ops_sec["inquisition"] is None:
            ops_sec["inquisition"] = list(DEFAULT_INQUISITION_OPCODES)
        elif isinstance(ops_sec["inquisition"], list):
            normalized_inq: list[Any] = []
            for item in ops_sec["inquisition"]:
                if isinstance(item, str):
                    normalized_inq.append(_canonical_inquisition_name(item))
                elif isinstance(item, dict) and isinstance(item.get("name"), str):
                    entry = dict(item)
                    entry["name"] = _canonical_inquisition_name(entry["name"])
                    normalized_inq.append(entry)
                else:
                    normalized_inq.append(item)
            ops_sec["inquisition"] = normalized_inq
        if "op_success_slots" not in ops_sec or ops_sec["op_success_slots"] is None:
            ops_sec["op_success_slots"] = []
        elif isinstance(ops_sec["op_success_slots"], list):
            norm_slots: list[Any] = []
            for slot_item in ops_sec["op_success_slots"]:
                if isinstance(slot_item, dict):
                    s = dict(slot_item)
                    s.setdefault("activation_height", ops_sec.get("activation_height", 1))
                    if isinstance(s.get("spec_hash"), str):
                        s["spec_hash"] = s["spec_hash"].lower()
                    norm_slots.append(s)
                else:
                    norm_slots.append(slot_item)
            ops_sec["op_success_slots"] = norm_slots
    else:
        ops_sec = raw_ops

    raw_anchors = data.get("anchors")
    if isinstance(raw_anchors, dict):
        anchors_sec: Any = {}
        for leg, def_confs in (("btc", 1), ("qwen", 6)):
            leg_obj = raw_anchors.get(leg)
            if isinstance(leg_obj, dict):
                lcopy = dict(leg_obj)
                if isinstance(lcopy.get("header"), str):
                    lcopy["header"] = lcopy["header"].lower()
                lcopy.setdefault("confs", def_confs)
                lcopy.setdefault("regtest", False)
                anchors_sec[leg] = lcopy
            else:
                anchors_sec[leg] = leg_obj
        for k, v in raw_anchors.items():
            if k not in anchors_sec:
                anchors_sec[k] = v
    else:
        anchors_sec = raw_anchors if raw_anchors is not None else {}

    raw_net = data.get("network")
    if raw_net is None:
        net_sec: Any = {"p2p_port": None, "rpc_port": None, "magic": None, "seeds": []}
    elif isinstance(raw_net, dict):
        net_sec = dict(raw_net)
        net_sec.setdefault("p2p_port", None)
        net_sec.setdefault("rpc_port", None)
        net_sec.setdefault("magic", None)
        if isinstance(net_sec.get("magic"), str):
            net_sec["magic"] = net_sec["magic"].lower()
        net_sec.setdefault("seeds", [])
    else:
        net_sec = raw_net

    raw_mining = data.get("mining")
    if raw_mining is None:
        mining_sec: Any = {"enabled": False}
    elif isinstance(raw_mining, dict):
        mining_sec = dict(raw_mining)
        mining_sec.setdefault("enabled", False)
    else:
        mining_sec = raw_mining

    raw_cov = data.get("covenants")
    cov_sec: Any = list(ALLOWED_COVENANTS_ORDERED) if raw_cov is None else raw_cov

    raw_hf = data.get("hashfun_launch")
    hf_sec: Any = {} if raw_hf is None else raw_hf

    norm = {
        "sdk_version": sdk_version,
        "name": name,
        "ticker": ticker,
        "hrp": hrp,
        "purpose": purpose,
        "base": base_sec,
        "pow": pow_sec,
        "issuance": iss_sec,
        "opcodes": ops_sec,
        "anchors": anchors_sec,
        "network": net_sec,
        "mining": mining_sec,
        "covenants": cov_sec,
        "metadata": metadata,
        "hashfun_launch": hf_sec,
    }
    if forbidden_top:
        norm.update(forbidden_top)
    return norm


ALLOWED_COVENANTS_ORDERED: tuple[str, ...] = (
    "bonds_and_vouches",
    "launches",
    "perps",
    "swaps",
    "pegs",
)


def descriptor_hash(descriptor: dict[str, Any]) -> str:
    """Canonical SHA-256 hex hash of the normalized fork descriptor."""
    norm = normalize_descriptor(descriptor)
    return canonical_sha256(norm)


def _validate_anchor_leg(leg: str, obj: Any, errors: list[str]) -> dict[str, Any] | None:
    if not isinstance(obj, dict):
        errors.append(f"anchors.{leg}: required object")
        return None
    height = obj.get("height")
    header_hex = obj.get("header")
    period_time = obj.get("period_time")
    confs = obj.get("confs")
    regtest = obj.get("regtest", False)

    if not _is_strict_int(height) or not (0 <= height <= INT32_MAX):
        errors.append(f"anchors.{leg}.height: integer in 0..{INT32_MAX} required")
    if not isinstance(header_hex, str) or not _HEX160_RE.fullmatch(header_hex):
        errors.append(f"anchors.{leg}.header: expected 80-byte (160-hex) block header")
        return None
    hdr = bytes.fromhex(header_hex)
    if not any(hdr):
        errors.append(f"anchors.{leg}.header: all-zero header is forbidden")
    if not _is_strict_int(period_time) or not (0 <= period_time <= UINT32_MAX):
        errors.append(f"anchors.{leg}.period_time: uint32 required")
    max_confs = MAX_QWEN_CONFS if leg == "qwen" else MAX_BTC_CONFS
    if not _is_strict_int(confs) or not (1 <= confs <= max_confs):
        errors.append(f"anchors.{leg}.confs: integer in 1..{max_confs} required")
    if not isinstance(regtest, bool):
        errors.append(f"anchors.{leg}.regtest: expected bool")
        return None

    time_, bits = struct.unpack("<II", hdr[68:76])
    target = _compact_target(bits)
    if not regtest:
        if target is None:
            errors.append(f"anchors.{leg}.header: invalid compact difficulty target")
        else:
            limit_bits = QWEN_POW_LIMIT_BITS if leg == "qwen" else BTC_POW_LIMIT_BITS
            limit_target = _compact_target(limit_bits)
            if limit_target is not None and target > limit_target:
                errors.append(
                    f"anchors.{leg}.header: easier than {leg} mainnet minimum difficulty "
                    f"(0x{bits:08x} > 0x{limit_bits:08x})"
                )
            if leg == "btc":
                hdr_int = int.from_bytes(_sha256d(hdr), "little")
                if hdr_int > target:
                    errors.append("anchors.btc.header: block hash does not meet its own difficulty target")
        if _is_strict_int(period_time) and _is_strict_int(height):
            if period_time == 0:
                errors.append(f"anchors.{leg}.period_time: required (> 0) for non-regtest anchor")
            elif height % 2016 == 0 and period_time != time_:
                errors.append(
                    f"anchors.{leg}.period_time: anchor opens a 2016-block period so period_time must equal header time"
                )
            elif height % 2016 != 0 and period_time > time_ + 7200:
                errors.append(f"anchors.{leg}.period_time: later than anchor block header time")

    return {
        "height": height,
        "block_hash": _sha256d(hdr)[::-1].hex(),
        "period_time": period_time,
        "confs": confs,
        "regtest": regtest,
    }


def _total_halving_supply(initial_subsidy: int, halving_interval: int) -> int:
    total = 0
    sub = initial_subsidy
    for _ in range(64):
        if sub <= 0:
            break
        total += sub * halving_interval
        sub >>= 1
    return total


def _try_hashfun_cross_check(hf_launch: dict[str, Any], errors: list[str]) -> str | None:
    """When hashfun is already unpacked locally, cross-check legacy hashfun_launch with hashfun's own parser."""
    if not hf_launch or not isinstance(hf_launch, dict):
        return None
    if not all(k in hf_launch for k in ("version", "virtual_work", "sats_num", "qwen_num")):
        return None
    try:
        repo, version, want = base.pin()
        here = base.HOME / "hashfun" / version
        mark = here / "SHA256"
        trial = (os.environ.get("QWFORK_HASHFUN_PY") or "").strip()
        if not trial and not (
            (here / "py" / "hashfun" / "descriptor.py").is_file()
            and mark.is_file()
            and mark.read_text().strip() == want
        ):
            return "hashfun package not cached locally; validated with built-in stdlib mirror"
        hf = base.hashfun(lambda *_: None)
        d = hf.descriptor.parse(hf_launch)
        if not d.genesis_valid():
            errors.append("hashfun_launch: genesis header does not meet pow_limit_bits")
        if any(d.meta):
            try:
                hf.meta.check(d)
            except hf.meta.MetaError as exc:
                errors.append(f"hashfun_launch.metadata: {exc}")
        return f"verified byte-for-byte with pinned hashfun {version} (id={d.id_hex[:16]}..)"
    except Exception as exc:  # noqa: BLE001
        if type(exc).__name__ == "DescriptorError":
            errors.append(f"hashfun_launch: {exc}")
            return f"refused by pinned hashfun parser: {exc}"
        return f"hashfun cross-check skipped ({type(exc).__name__})"


def validate_rules(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Validate a Fork Descriptor v2 or legacy `launches/*.json` against all soft-fork & base rules.

    Returns:
        {
            "ok": bool,
            "descriptor_hash": str,
            "rules": dict,          # normalized Fork Descriptor v2 dict
            "checks": list[dict],   # per-subsystem pass/fail records
            "errors": list[str],    # concrete failure reasons
        }
    """
    checks: list[dict[str, Any]] = []
    errors: list[str] = []

    def record(name: str, ok: bool, detail: str) -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    if not isinstance(descriptor, dict):
        err = "descriptor must be a JSON object (dict)"
        record("structure", False, err)
        return {"ok": False, "descriptor_hash": "", "rules": {}, "checks": checks, "errors": [err]}

    try:
        norm = normalize_descriptor(descriptor)
        d_hash = canonical_sha256(norm)
    except RuleError as exc:
        err = str(exc)
        record("structure", False, err)
        return {"ok": False, "descriptor_hash": "", "rules": {}, "checks": checks, "errors": [err]}

    # 1. Structure & Base Pin Check
    base_errs: list[str] = []
    if norm.get("sdk_version") != SDK_DESCRIPTOR_VERSION or isinstance(norm.get("sdk_version"), bool):
        base_errs.append(f"sdk_version must be {SDK_DESCRIPTOR_VERSION}")
    base_sec = norm.get("base")
    expected_pkg = _default_hashfun_pkg_line()
    if not isinstance(base_sec, dict):
        base_errs.append("base: required object")
    else:
        if base_sec.get("inquisition_version") != PINNED_INQUISITION_VERSION:
            base_errs.append(
                f"base.inquisition_version must be pinned {PINNED_INQUISITION_VERSION!r}, "
                f"got {base_sec.get('inquisition_version')!r}"
            )
        if base_sec.get("hashfun_pkg") != expected_pkg:
            base_errs.append(
                f"base.hashfun_pkg must match pinned HASHFUNPKG ({expected_pkg!r}), "
                f"got {base_sec.get('hashfun_pkg')!r}"
            )
    errors.extend(base_errs)
    record(
        "base_pin",
        not base_errs,
        f"pinned Bitcoin Inquisition {PINNED_INQUISITION_VERSION} + {expected_pkg}" if not base_errs else "; ".join(base_errs),
    )

    # 2. Mining-Off-By-Default & Anti-Auto-Approve Governance Guard
    mining_errs: list[str] = []
    for k, v in norm.items():
        if isinstance(k, str) and k.lower() in FORBIDDEN_MINING_KEYS and v not in (False, 0, None, ""):
            mining_errs.append(f"forbidden mining/auto-approve field {k!r} cannot be enabled in a descriptor")
    mining_sec = norm.get("mining")
    if not isinstance(mining_sec, dict):
        mining_errs.append("mining: expected object with {'enabled': false}")
    else:
        if mining_sec.get("enabled") is not False:
            mining_errs.append("mining.enabled must be strictly false (mining is ALWAYS off by default)")
        for mk, mv in mining_sec.items():
            if mk == "enabled":
                continue
            mkl = mk.lower() if isinstance(mk, str) else ""
            if mkl == "enabled":
                mining_errs.append(f"mining.{mk}: non-canonical case variant of 'enabled' is forbidden")
            elif mkl in FORBIDDEN_MINING_KEYS or mkl in {"auto_start", "arm", "force", "threads", "cpu"}:
                if mv not in (False, 0, None, ""):
                    mining_errs.append(f"mining.{mk}: cannot arm or auto-start mining in descriptor")
    net_sec = norm.get("network")
    if isinstance(net_sec, dict):
        for nk, nv in net_sec.items():
            if isinstance(nk, str) and nk.lower() in FORBIDDEN_MINING_KEYS and nv not in (False, 0, None, ""):
                mining_errs.append(f"network.{nk}: cannot arm mining")
            if isinstance(nv, str) and re.search(r"(^|[\s,])(-?gen\s*=\s*1|-?mine\s*=\s*1)", nv):
                mining_errs.append(f"network.{nk}: forbidden mining flag detected")
            if isinstance(nv, list):
                for item in nv:
                    if isinstance(item, str) and re.search(r"(^|[\s,])(-?gen\s*=\s*1|-?mine\s*=\s*1)", item):
                        mining_errs.append(f"network.{nk}: forbidden mining flag detected")
    for sec_name in ("pow", "issuance", "hashfun_launch"):
        sec_obj = norm.get(sec_name)
        if isinstance(sec_obj, dict):
            for sk, sv in sec_obj.items():
                if isinstance(sk, str) and sk.lower() in FORBIDDEN_MINING_KEYS and sv not in (False, 0, None, ""):
                    mining_errs.append(f"{sec_name}.{sk}: cannot arm mining")
    errors.extend(mining_errs)
    record(
        "mining_off_by_default",
        not mining_errs,
        "mining.enabled=false (cannot be armed by descriptor)" if not mining_errs else "; ".join(mining_errs),
    )

    # 3. Identity & Network
    id_errs: list[str] = []
    name = norm.get("name")
    if not isinstance(name, str):
        id_errs.append("name: expected string")
    else:
        name_bytes = len(name.encode("utf-8"))
        if not (1 <= name_bytes <= 64):
            id_errs.append("name: must be 1..64 UTF-8 bytes")
        if any(ord(c) < 32 or ord(c) == 127 for c in name):
            id_errs.append("name: control characters are forbidden")
    ticker = norm.get("ticker")
    if not isinstance(ticker, str) or not _TICKER_RE.fullmatch(ticker):
        id_errs.append("ticker: must match [A-Z0-9]{2,10}")
    hrp = norm.get("hrp")
    if not isinstance(hrp, str) or not _HRP_RE.fullmatch(hrp) or hrp in RESERVED_HRPS:
        id_errs.append("hrp: must match [a-z0-9]{1,20} and not collide with reserved Bitcoin/Litecoin/Namecoin HRPs")
    purpose = norm.get("purpose", "")
    if not isinstance(purpose, str) or len(purpose.encode("utf-8")) > 500:
        id_errs.append("purpose: string of at most 500 UTF-8 bytes")
    if not isinstance(net_sec, dict):
        id_errs.append("network: expected object")
    else:
        p2p = net_sec.get("p2p_port")
        rpc = net_sec.get("rpc_port")
        if p2p is not None and (not _is_strict_int(p2p) or not (1 <= p2p <= 65535)):
            id_errs.append("network.p2p_port: must be integer in 1..65535 or null")
        if rpc is not None and (not _is_strict_int(rpc) or not (1 <= rpc <= 65535)):
            id_errs.append("network.rpc_port: must be integer in 1..65535 or null")
        if _is_strict_int(p2p) and _is_strict_int(rpc) and p2p == rpc:
            id_errs.append("network.p2p_port and network.rpc_port must differ")
        magic = net_sec.get("magic")
        if magic is not None:
            if not isinstance(magic, str) or not _HEX8_RE.fullmatch(magic):
                id_errs.append("network.magic: expected 4-byte (8-hex) string or null")
            elif magic.lower() in RESERVED_NETWORK_MAGICS:
                id_errs.append(f"network.magic: {magic.lower()} collides with a reserved network magic")
        seeds = net_sec.get("seeds")
        if not isinstance(seeds, list) or not all(isinstance(s, str) and "\n" not in s and "\r" not in s for s in seeds):
            id_errs.append("network.seeds: expected list of single-line strings")
    covenants = norm.get("covenants")
    if not isinstance(covenants, list) or not all(isinstance(c, str) and c in ALLOWED_COVENANTS for c in covenants):
        id_errs.append(f"covenants: entries must be in {sorted(ALLOWED_COVENANTS)}")
    hf_launch = norm.get("hashfun_launch")
    if not isinstance(hf_launch, dict):
        id_errs.append("hashfun_launch: expected object")
    elif hf_launch:
        pkp = hf_launch.get("pubkey_prefix")
        scp = hf_launch.get("script_prefix")
        if pkp is not None or scp is not None:
            if not _is_strict_int(pkp) or not (0 <= pkp <= 255) or not _is_strict_int(scp) or not (0 <= scp <= 255):
                id_errs.append("hashfun_launch: pubkey_prefix/script_prefix must be 0..255")
            elif pkp == scp or pkp in BTC_PREFIXES or scp in BTC_PREFIXES:
                id_errs.append("hashfun_launch: pubkey_prefix/script_prefix must differ from each other and from Bitcoin's")
    errors.extend(id_errs)
    record("identity", not id_errs, f"{ticker} (hrp={hrp!r})" if not id_errs else "; ".join(id_errs))

    # 4. PoW Rules
    pow_errs: list[str] = []
    pow_sec = norm.get("pow")
    is_test_launch = isinstance(hf_launch, dict) and bool(hf_launch.get("test", False))
    target_spacing = 5
    if not isinstance(pow_sec, dict):
        pow_errs.append("pow: required object")
    else:
        mode = pow_sec.get("mode")
        if mode not in ALLOWED_POW_MODES:
            pow_errs.append(f"pow.mode: must be one of {sorted(ALLOWED_POW_MODES)}, got {mode!r}")
        bits = _parse_bits(pow_sec.get("pow_limit_bits"))
        if bits is None or _compact_target(bits) is None:
            pow_errs.append("pow.pow_limit_bits: invalid compact difficulty target")
        ts = pow_sec.get("target_spacing")
        if not _is_strict_int(ts) or not (2 <= ts <= 3600):
            pow_errs.append("pow.target_spacing: integer in 2..3600 required")
        else:
            target_spacing = ts
        lwma = pow_sec.get("lwma_window")
        if not _is_strict_int(lwma) or not (3 <= lwma <= 1000):
            pow_errs.append("pow.lwma_window: integer in 3..1000 required")
        ftl = pow_sec.get("ftl")
        if not _is_strict_int(ftl) or not (1 <= ftl <= MAX_FTL):
            pow_errs.append(f"pow.ftl: integer in 1..{MAX_FTL} required")
        elif not is_test_launch and _is_strict_int(ts) and not (MIN_FTL <= ftl < 6 * ts):
            pow_errs.append(f"pow.ftl: must satisfy {MIN_FTL} <= ftl < 6 * target_spacing ({6 * ts})")

        model_hash = pow_sec.get("model_hash")
        weight_sha256 = pow_sec.get("weight_sha256")
        qwork_mode = pow_sec.get("qwork_mode")
        if mode == "sha256d":
            if any(x is not None for x in (model_hash, weight_sha256, qwork_mode)):
                pow_errs.append("pow: sha256d mode must not set model_hash/weight_sha256/qwork_mode")
        elif mode == "model_hash":
            if not isinstance(model_hash, str) or not _HEX64_RE.fullmatch(model_hash) or model_hash == "0" * 64:
                pow_errs.append("pow.model_hash: required non-zero 64-hex SHA-256 commitment")
            if not isinstance(weight_sha256, str) or not _HEX64_RE.fullmatch(weight_sha256) or weight_sha256 == "0" * 64:
                pow_errs.append("pow.weight_sha256: required non-zero 64-hex SHA-256 weight table commitment")
            if not isinstance(qwork_mode, str) or not _QWORK_MODE_RE.fullmatch(qwork_mode):
                pow_errs.append("pow.qwork_mode: required deterministic mode identifier")
            elif any(tok in qwork_mode.lower() for tok in FORBIDDEN_NONDETERMINISTIC_QWORK_TOKENS):
                pow_errs.append(
                    f"pow.qwork_mode: {qwork_mode!r} is non-deterministic/floating-point; "
                    "consensus PoW must use exact deterministic integer arithmetic"
                )
            if "qwork_fnv64" in pow_sec and pow_sec["qwork_fnv64"] is not None:
                fnv = _parse_large_uint(pow_sec["qwork_fnv64"])
                if fnv is None or not (1 <= fnv < 2**64):
                    pow_errs.append("pow.qwork_fnv64: expected nonzero uint64")
    errors.extend(pow_errs)
    record(
        "pow",
        not pow_errs,
        f"mode={pow_sec.get('mode') if isinstance(pow_sec, dict) else '?'}" if not pow_errs else "; ".join(pow_errs),
    )

    # 5. Issuance Rules (ZERO PREMINT INVARIANT)
    iss_errs: list[str] = []
    for k, v in norm.items():
        if not isinstance(k, str):
            continue
        kl = k.lower()
        if kl == "premint":
            if k != "premint" or not _is_strict_int(v) or v != 0:
                iss_errs.append(f"{k}: MUST be 0 (no premint invariant violated: got {v!r})")
        elif kl in FORBIDDEN_PREMINT_KEYS and v not in (0, None, False, "", [], {}):
            iss_errs.append(f"forbidden premint field {k!r}: premint is strictly prohibited")
    if isinstance(hf_launch, dict):
        for hk, hv in hf_launch.items():
            if not isinstance(hk, str):
                continue
            hkl = hk.lower()
            if hkl == "premint":
                if hk != "premint" or not _is_strict_int(hv) or hv != 0:
                    iss_errs.append(f"hashfun_launch.{hk}: MUST be 0 (got {hv!r})")
            elif hkl in FORBIDDEN_PREMINT_KEYS and hv not in (0, None, False, "", [], {}):
                iss_errs.append(f"hashfun_launch.{hk}: premint is strictly prohibited")
    iss_sec = norm.get("issuance")
    if not isinstance(iss_sec, dict):
        iss_errs.append("issuance: required object")
    else:
        for ik, iv in iss_sec.items():
            if not isinstance(ik, str):
                continue
            ikl = ik.lower()
            if ikl == "premint" and ik != "premint":
                iss_errs.append(f"issuance.{ik}: non-canonical premint key is forbidden (got {iv!r})")
            elif ikl in FORBIDDEN_PREMINT_KEYS and iv not in (0, None, False, "", [], {}):
                iss_errs.append(f"issuance.{ik}: premint is strictly prohibited")
        premint = iss_sec.get("premint")
        if not _is_strict_int(premint) or premint != 0:
            iss_errs.append(f"issuance.premint: MUST be 0 (no premint invariant violated: got {premint!r})")
        imode = iss_sec.get("mode")
        if imode not in ALLOWED_ISSUANCE_MODES:
            iss_errs.append(f"issuance.mode: must be one of {sorted(ALLOWED_ISSUANCE_MODES)}, got {imode!r}")
        max_supply = iss_sec.get("max_supply")
        if not _is_strict_int(max_supply) or not (1 <= max_supply <= MAX_MONEY):
            iss_errs.append(f"issuance.max_supply: integer in 1..{MAX_MONEY} required")
        fee_bps = iss_sec.get("creator_fee_bps", 0)
        if not _is_strict_int(fee_bps) or not (0 <= fee_bps <= 1000):
            iss_errs.append("issuance.creator_fee_bps: integer in 0..1000 required")

        if imode == "schedule":
            for curve_k in ("virtual_work", "virtual_tokens", "graduation_tokens", "tail_reward", "tail_halving_interval"):
                if iss_sec.get(curve_k) is not None:
                    iss_errs.append(f"issuance.{curve_k}: must be null in schedule mode")
            init_sub = iss_sec.get("initial_subsidy")
            halving = iss_sec.get("halving_interval")
            if not _is_strict_int(init_sub) or not (1 <= init_sub <= MAX_MONEY):
                iss_errs.append(f"issuance.initial_subsidy: integer in 1..{MAX_MONEY} required for schedule mode")
            if not _is_strict_int(halving) or not (1 <= halving <= INT32_MAX):
                iss_errs.append(f"issuance.halving_interval: integer in 1..{INT32_MAX} required for schedule mode")
            if _is_strict_int(init_sub) and _is_strict_int(halving) and init_sub > 0 and halving > 0:
                total_emitted = _total_halving_supply(init_sub, halving)
                cap = max_supply if _is_strict_int(max_supply) else MAX_MONEY
                if total_emitted > cap or total_emitted > MAX_MONEY:
                    iss_errs.append(
                        f"issuance: schedule total emission ({total_emitted}) exceeds cap ({min(cap, MAX_MONEY)})"
                    )
        elif imode == "fun_curve":
            for sched_k in ("initial_subsidy", "halving_interval"):
                if iss_sec.get(sched_k) is not None:
                    iss_errs.append(f"issuance.{sched_k}: must be null in fun_curve mode")
            vw_raw = iss_sec.get("virtual_work")
            vt = iss_sec.get("virtual_tokens")
            gt = iss_sec.get("graduation_tokens")
            tr = iss_sec.get("tail_reward")
            thi = iss_sec.get("tail_halving_interval")

            # Always validate tail_reward / tail_halving_interval when provided (even if curve fields are null)
            tr_val = 0 if tr is None else tr
            thi_val = 0 if thi is None else thi
            if not _is_strict_int(tr_val) or not (0 <= tr_val <= MAX_MONEY):
                iss_errs.append("issuance.tail_reward: non-negative integer within MAX_MONEY required")
            if not _is_strict_int(thi_val) or not (0 <= thi_val <= INT32_MAX):
                iss_errs.append("issuance.tail_halving_interval: non-negative int32 required")
            if _is_strict_int(tr_val) and _is_strict_int(thi_val):
                if tr_val > 0 and thi_val == 0:
                    iss_errs.append("issuance.tail_halving_interval: required when tail_reward > 0")
                cap = max_supply if _is_strict_int(max_supply) else MAX_MONEY
                if 2 * tr_val * thi_val > cap or 2 * tr_val * thi_val > MAX_MONEY:
                    iss_errs.append(
                        f"issuance: total tail emission ({2 * tr_val * thi_val}) exceeds cap ({min(cap, MAX_MONEY)})"
                    )

            has_curve_params = any(x is not None for x in (vw_raw, vt, gt))
            if has_curve_params:
                vw = _parse_large_uint(vw_raw)
                if vw is None or not (0 < vw <= 2**160):
                    iss_errs.append("issuance.virtual_work: must be in (0, 2^160]")
                if not _is_strict_int(vt) or not (1 <= vt <= MAX_MONEY):
                    iss_errs.append(f"issuance.virtual_tokens: integer in 1..{MAX_MONEY} required")
                if not _is_strict_int(gt) or not (1 <= gt <= MAX_MONEY):
                    iss_errs.append(f"issuance.graduation_tokens: integer in 1..{MAX_MONEY} required")
                if _is_strict_int(vt) and _is_strict_int(gt) and vt > 0:
                    if not (0 < gt < vt):
                        iss_errs.append("issuance: require 0 < graduation_tokens < virtual_tokens")
                    elif vt - gt < vt // 1000:
                        iss_errs.append("issuance: graduation_tokens may be at most 99.9% of virtual_tokens")
                if _is_strict_int(tr_val) and _is_strict_int(thi_val) and _is_strict_int(gt) and gt > 0:
                    cap = max_supply if _is_strict_int(max_supply) else MAX_MONEY
                    worst_supply = 2 * gt + 2 * tr_val * thi_val
                    if worst_supply > cap or worst_supply > MAX_MONEY:
                        iss_errs.append(
                            f"issuance: 2*graduation_tokens + total tail ({worst_supply}) exceeds cap ({min(cap, MAX_MONEY)})"
                        )

            # Validate dual-curve per-block payment obligations when hashfun_launch fields are present.
            if isinstance(hf_launch, dict) and hf_launch:
                for leg, num_k, shift_k, minp_k, script_k in (
                    ("btc", "sats_num", "sats_shift", "sats_min_payment", "creator_btc_script"),
                    ("qwen", "qwen_num", "qwen_shift", "qwen_min_payment", "creator_qwen_script"),
                ):
                    num = hf_launch.get(num_k)
                    shift = hf_launch.get(shift_k)
                    minp = hf_launch.get(minp_k, 10_000)
                    sc_hex = hf_launch.get(script_k)
                    if not _is_strict_int(num) or not (1 <= num <= 2**62):
                        iss_errs.append(f"hashfun_launch.{num_k}: required positive rate (every FUN launch has a {leg} curve)")
                    if not _is_strict_int(shift) or not (0 <= shift <= 128):
                        iss_errs.append(f"hashfun_launch.{shift_k}: integer in 0..128 required")
                    if not _is_strict_int(minp) or not (546 <= minp <= MAX_MONEY):
                        iss_errs.append(f"hashfun_launch.{minp_k}: at least 546 required")
                    if not isinstance(sc_hex, str) or len(sc_hex) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", sc_hex):
                        iss_errs.append(f"hashfun_launch.{script_k}: valid hex payout script required")
                    else:
                        sc = bytes.fromhex(sc_hex)
                        if not _earns_yield(sc):
                            iss_errs.append(f"hashfun_launch.{script_k}: must be standard P2PKH/P2SH/witness script")
                sd = hf_launch.get("settle_deadline", 720)
                if not _is_strict_int(sd) or not (110 <= sd <= 1_000_000):
                    iss_errs.append("hashfun_launch.settle_deadline: integer in 110..1000000 required")
                else:
                    anchors_raw = norm.get("anchors") if isinstance(norm.get("anchors"), dict) else {}
                    for leg in ("btc", "qwen"):
                        leg_a = anchors_raw.get(leg) if isinstance(anchors_raw.get(leg), dict) else {}
                        if not leg_a.get("regtest", False) and _is_strict_int(leg_a.get("confs")):
                            if sd * target_spacing < 1200 * leg_a["confs"]:
                                iss_errs.append(
                                    f"hashfun_launch.settle_deadline: too short for {leg}_confs={leg_a['confs']}"
                                )
                if fee_bps and _is_strict_int(fee_bps) and fee_bps > 0:
                    cs_hex = hf_launch.get("creator_script", "")
                    if not isinstance(cs_hex, str) or not cs_hex or len(cs_hex) % 2 or not re.fullmatch(r"[0-9a-fA-F]+", cs_hex):
                        iss_errs.append("hashfun_launch.creator_script: required when creator_fee_bps > 0")
                    elif len(bytes.fromhex(cs_hex)) > 100:
                        iss_errs.append("hashfun_launch.creator_script: at most 100 bytes")
    errors.extend(iss_errs)
    record(
        "issuance",
        not iss_errs,
        f"mode={iss_sec.get('mode') if isinstance(iss_sec, dict) else '?'}, premint=0" if not iss_errs else "; ".join(iss_errs),
    )

    # 6. Opcodes (Block-1 Inquisition + OP_SUCCESS Slots)
    op_errs: list[str] = []
    ops_sec = norm.get("opcodes")
    enabled_inq_bytes: dict[int, str] = {}
    if not isinstance(ops_sec, dict):
        op_errs.append("opcodes: required object")
    else:
        default_act = ops_sec.get("activation_height", 1)
        if not _is_strict_int(default_act) or not (1 <= default_act <= INT32_MAX):
            op_errs.append(f"opcodes.activation_height: integer in 1..{INT32_MAX} required")

        inq_list = ops_sec.get("inquisition")
        seen_inq: set[str] = set()
        if not isinstance(inq_list, list):
            op_errs.append("opcodes.inquisition: expected list of allowlisted Inquisition opcodes")
        else:
            for item in inq_list:
                if isinstance(item, str):
                    op_name = _canonical_inquisition_name(item)
                    op_height = default_act
                elif isinstance(item, dict):
                    raw_n = item.get("name")
                    if not isinstance(raw_n, str):
                        op_errs.append("opcodes.inquisition: entry missing string 'name'")
                        continue
                    op_name = _canonical_inquisition_name(raw_n)
                    op_height = item.get("activation_height", default_act)
                    if not _is_strict_int(op_height) or not (1 <= op_height <= INT32_MAX):
                        op_errs.append(f"opcodes.inquisition.{op_name}: invalid activation_height {op_height!r}")
                else:
                    op_errs.append(f"opcodes.inquisition: invalid entry {item!r}")
                    continue

                if op_name not in INQUISITION_OPCODES:
                    op_errs.append(
                        f"opcodes.inquisition: {op_name!r} is not an allowlisted Bitcoin Inquisition 29.4 upgrade"
                    )
                    continue
                if op_name in seen_inq:
                    op_errs.append(f"opcodes.inquisition: duplicate opcode {op_name!r}")
                    continue
                seen_inq.add(op_name)
                spec = INQUISITION_OPCODE_SPECS[op_name]
                if spec.get("upgrades_op_success"):
                    enabled_inq_bytes[spec["byte"]] = op_name

        slots = ops_sec.get("op_success_slots")
        if not isinstance(slots, list):
            op_errs.append("opcodes.op_success_slots: expected list")
        else:
            seen_slots: set[int] = set()
            seen_names: set[str] = set()
            for idx, entry in enumerate(slots):
                if not isinstance(entry, dict):
                    op_errs.append(f"opcodes.op_success_slots[{idx}]: expected object")
                    continue
                slot = entry.get("slot")
                if not is_op_success_slot(slot):
                    op_errs.append(
                        f"opcodes.op_success_slots[{idx}]: slot {slot!r} is NOT a Tapscript OP_SUCCESSx slot "
                        "(cannot redefine legacy or consensus opcodes)"
                    )
                else:
                    if slot in seen_slots:
                        op_errs.append(f"opcodes.op_success_slots[{idx}]: duplicate OP_SUCCESS slot {slot}")
                    if slot in enabled_inq_bytes:
                        op_errs.append(
                            f"opcodes.op_success_slots[{idx}]: slot {slot} (0x{slot:02x}) collides with "
                            f"active Inquisition opcode {enabled_inq_bytes[slot]}"
                        )
                    seen_slots.add(slot)

                sname = entry.get("name")
                if not isinstance(sname, str) or not _OPNAME_RE.fullmatch(sname):
                    op_errs.append(f"opcodes.op_success_slots[{idx}].name: must match OP_[A-Z0-9_]{{2,40}}")
                elif sname in RESERVED_OPCODE_NAMES:
                    op_errs.append(
                        f"opcodes.op_success_slots[{idx}].name: {sname!r} collides with reserved consensus/Inquisition opcode"
                    )
                elif sname in seen_names:
                    op_errs.append(f"opcodes.op_success_slots[{idx}].name: duplicate opcode name {sname!r}")
                else:
                    seen_names.add(sname)

                shash = entry.get("spec_hash")
                if not isinstance(shash, str) or not _HEX64_RE.fullmatch(shash) or shash == "0" * 64:
                    op_errs.append(f"opcodes.op_success_slots[{idx}].spec_hash: required non-zero 64-hex SHA-256")

                sact = entry.get("activation_height", default_act)
                if not _is_strict_int(sact) or not (1 <= sact <= INT32_MAX):
                    op_errs.append(f"opcodes.op_success_slots[{idx}].activation_height: integer >= 1 required")

                sem = entry.get("semantics")
                if not isinstance(sem, str) or sem.lower() not in ALLOWED_SOFTFORK_SEMANTICS:
                    op_errs.append(
                        f"opcodes.op_success_slots[{idx}].semantics: must declare soft-fork semantics "
                        f"({sorted(ALLOWED_SOFTFORK_SEMANTICS)}), got {sem!r}"
                    )
                if entry.get("tapscript_only") is False:
                    op_errs.append(
                        f"opcodes.op_success_slots[{idx}].tapscript_only: OP_SUCCESS upgrades are Tapscript-only"
                    )
    errors.extend(op_errs)
    record(
        "opcodes",
        not op_errs,
        f"inquisition={len(seen_inq) if isinstance(ops_sec, dict) and isinstance(ops_sec.get('inquisition'), list) else 0}, "
        f"op_success_slots={len(ops_sec.get('op_success_slots', [])) if isinstance(ops_sec, dict) and isinstance(ops_sec.get('op_success_slots'), list) else 0}"
        if not op_errs else "; ".join(op_errs),
    )

    # 7. Anchors (Bitcoin + Qwencoin)
    anchor_errs: list[str] = []
    anchors_sec = norm.get("anchors")
    btc_summary = None
    qwen_summary = None
    if not isinstance(anchors_sec, dict):
        anchor_errs.append("anchors: required object with 'btc' and 'qwen'")
    else:
        btc_summary = _validate_anchor_leg("btc", anchors_sec.get("btc"), anchor_errs)
        qwen_summary = _validate_anchor_leg("qwen", anchors_sec.get("qwen"), anchor_errs)
    errors.extend(anchor_errs)
    record(
        "anchors",
        not anchor_errs,
        f"btc@{btc_summary['height']} + qwen@{qwen_summary['height']}"
        if not anchor_errs and btc_summary and qwen_summary
        else "; ".join(anchor_errs),
    )

    # 8. Optional byte-for-byte pinned hashfun parser cross-check (for legacy launches/*.json)
    if isinstance(hf_launch, dict) and hf_launch:
        hf_errs: list[str] = []
        hf_detail = _try_hashfun_cross_check(hf_launch, hf_errs)
        if hf_detail is not None:
            errors.extend(hf_errs)
            record("hashfun_parser", not hf_errs, hf_detail)

    ok = len(errors) == 0 and all(c["ok"] for c in checks)
    return {
        "ok": ok,
        "descriptor_hash": d_hash,
        "rules": norm,
        "checks": checks,
        "errors": errors,
    }


def parse_rules(descriptor: dict[str, Any]) -> dict[str, Any]:
    """Validate and return the normalized Fork Descriptor v2 rules dict, or raise RuleError."""
    res = validate_rules(descriptor)
    if not res["ok"]:
        raise RuleError("; ".join(res["errors"]))
    return res["rules"]


def active_opcodes(descriptor_or_rules: dict[str, Any], height: int = 1) -> set[str]:
    """Return the set of active opcode names on this fork at block `height`.

    - At height < 0: empty set.
    - At height >= 0: baseline Bitcoin Core genesis opcodes.
    - At height >= 1: baseline Bitcoin Core block-1 opcodes (OP_CLTV, OP_CSV, OP_CHECKSIGADD)
      plus any enabled Inquisition opcodes and validated OP_SUCCESS slot opcodes whose
      activation_height <= height.
    """
    if not _is_strict_int(height) or height < 0:
        return set()

    norm = normalize_descriptor(descriptor_or_rules)
    active: set[str] = set(BASELINE_GENESIS_OPCODES)
    if height >= 1:
        active.update(BASELINE_BLOCK1_OPCODES)

    ops_sec = norm.get("opcodes")
    if not isinstance(ops_sec, dict):
        return active

    default_act = ops_sec.get("activation_height", 1)
    if not _is_strict_int(default_act):
        default_act = 1

    enabled_inq_slots: set[int] = set()
    inq_list = ops_sec.get("inquisition") or []
    if isinstance(inq_list, list):
        for item in inq_list:
            if isinstance(item, str):
                name = _canonical_inquisition_name(item)
                act = default_act
            elif isinstance(item, dict) and isinstance(item.get("name"), str):
                name = _canonical_inquisition_name(item["name"])
                act = item.get("activation_height", default_act)
            else:
                continue
            if name in INQUISITION_OPCODES and _is_strict_int(act) and height >= act:
                active.add(name)
                spec = INQUISITION_OPCODE_SPECS[name]
                if spec.get("upgrades_op_success"):
                    enabled_inq_slots.add(spec["byte"])

    slots = ops_sec.get("op_success_slots") or []
    if isinstance(slots, list):
        for entry in slots:
            if not isinstance(entry, dict):
                continue
            slot = entry.get("slot")
            sname = entry.get("name")
            act = entry.get("activation_height", default_act)
            sem = entry.get("semantics")
            if (
                is_op_success_slot(slot)
                and slot not in enabled_inq_slots
                and isinstance(sname, str)
                and _OPNAME_RE.fullmatch(sname)
                and sname not in RESERVED_OPCODE_NAMES
                and isinstance(sem, str)
                and sem.lower() in ALLOWED_SOFTFORK_SEMANTICS
                and entry.get("tapscript_only") is not False
                and _is_strict_int(act)
                and height >= act
            ):
                active.add(sname)

    return active


def load_descriptor(path: str | Path) -> dict[str, Any]:
    """Read a JSON descriptor file strictly (rejecting duplicate keys and NaN/Infinity)."""
    raw_bytes = Path(path).read_bytes()
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise RuleError(f"descriptor is not valid UTF-8: {exc}") from None

    def _no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise RuleError(f"duplicate JSON key {k!r} in descriptor")
            out[k] = v
        return out

    def _no_const(tok: str) -> Any:
        raise RuleError(f"invalid JSON constant {tok!r}")

    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_constant=_no_const)
    except RuleError:
        raise
    except ValueError as exc:
        raise RuleError(f"invalid JSON descriptor: {exc}") from None
    if not isinstance(obj, dict):
        raise RuleError("descriptor root must be a JSON object")
    return obj
