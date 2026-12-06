"""Interop-by-default layer for the Qwencoin Fork SDK (`qwfork`).

Every compliant fork built with this SDK ships interoperable with Bitcoin,
Qwencoin, and every other compliant fork from genesis:
  1. Dual-chain anchor bundle (`build_anchor_bundle` / `verify_anchor_bundle`)
     binding the fork to both a real Bitcoin block header and a real Qwencoin
     block header.
  2. HTLC capability tier classification (`classify_htlc_tier`) aligned with
     the `aichat.fyi/graph/superchain.json` superchain radar tiers
     (`TAPROOT+CSFS+CTV` / `TAPROOT-HTLC` / `SEGWIT-HTLC` / `LEGACY-HTLC` /
     `LEGACY-FORKID-HTLC` / `NON-HTLC` mapped to `P2WSH` / `P2SH` /
     `P2SH-FORKID` / `NON-HTLC`).
  3. Superchain radar entry generation & validation (`build_radar_entry` /
     `validate_radar_entry`) strictly compatible with `superchain.json`.
  4. Cross-fork atomic swap planner (`plan_cross_fork_swap`) proving any
     compliant fork is swappable against every other compliant fork via
     hash-locked, Nash-ordered HTLC pairs (`timelock_a > timelock_b`).
  5. BTC unit-of-account pricing & strict 3-fact separation (`QuoteFact`,
     `RouteFact`, `CounterpartyFact`, `make_trade_record`,
     `verify_trade_record`): a price, a route, and a counterparty are three
     facts, and they stay three facts down to the API.

Python 3.10+ standard library ONLY. Pure proposal and verification: never
signs with keys, never broadcasts transactions, never fabricates live fills.
"""
from __future__ import annotations

import hashlib
import re
import struct
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any, Dict, List, Optional, Sequence, Tuple

from . import covenants as C


# ------------------------------------------------------------------ Exceptions & Constants
class InteropError(ValueError):
    """Raised when anchor, radar, swap-route, or 3-fact invariants fail."""


COIN = 100_000_000
BTC_POW_LIMIT_BITS = 0x1D00FFFF
QWEN_POW_LIMIT_BITS = 0x2000FFFF

FORKID_TICKERS = frozenset({
    "BCH", "BCH2", "XEC", "BSV", "TBC", "DVT", "XRG", "FCH", "SPACE", "LCC", "BTG", "BTGS",
})
VALID_RADAR_TIERS = frozenset({"P2WSH", "P2SH", "P2SH-FORKID", "NON-HTLC"})
VALID_CATEGORIES = frozenset({"hashfun", "canonical", "auxpow", "sha256", "utxo"})
VALID_ROLES = frozenset({"maker", "taker", "lp_pool", "none"})
VALID_IDENTITY_STATUSES = frozenset({"unverified", "bonded", "vouched", "unmatched"})
VALID_SETTLEMENT_STATUSES = frozenset({"proposed", "quoted", "locked", "settled", "refunded", "unmatched"})

# Exact allowlisted key sets for each of the 3 separated facts (prevents hidden-key smuggling)
_PRICE_ALLOWED_KEYS = frozenset({
    "fact_type", "unit_of_account", "base_ticker", "quote_ticker",
    "price_sats_per_unit", "price_btc", "amount_base_units", "notional_btc_sats",
    "source", "source_url", "timestamp", "is_fill", "fact_hash",
})
_ROUTE_ALLOWED_KEYS = frozenset({
    "fact_type", "source_fork", "dest_fork", "hops", "hop_count",
    "settlement_mechanism", "source_htlc_tier", "dest_htlc_tier",
    "initiator_timelock", "responder_timelock", "safe_confs_source", "safe_confs_dest",
    "route_type", "fact_hash",
})
_COUNTERPARTY_ALLOWED_KEYS = frozenset({
    "fact_type", "pubkey_hex", "role", "identity_status",
    "bond_sats", "vouch_sats", "settlement_status", "contact", "fact_hash",
})
_TRADE_RECORD_ALLOWED_KEYS = frozenset({
    "schema", "unit_of_account", "three_facts_separated",
    "price", "route", "counterparty", "fact_hashes", "record_hash",
})


def _is_strict_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


# ------------------------------------------------------------------ Header, PoW & Launch ID Helpers
def bits_to_target(bits: int) -> int:
    """Decode Bitcoin compact nBits target (rejecting negative or >=2^256 overflowing targets)."""
    b = int(bits) & 0xFFFFFFFF
    exp = b >> 24
    mant = b & 0x007FFFFF
    if mant == 0 or (b & 0x00800000):
        return 0
    if exp <= 3:
        target = mant >> (8 * (3 - exp))
    else:
        if exp > 34:
            return 0
        target = mant << (8 * (exp - 3))
    return 0 if target >= (1 << 256) else target


def parse_block_header(header_hex: str) -> Dict[str, Any]:
    """Parse an 80-byte Bitcoin/Qwencoin block header and compute its double-SHA-256 hash."""
    hx = str(header_hex or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{160}", hx):
        raise InteropError(f"block header must be 160-hex (80 bytes), got length {len(hx)}")
    raw = bytes.fromhex(hx)
    version, = struct.unpack_from("<I", raw, 0)
    prev_block = raw[4:36][::-1].hex()
    merkle_root = raw[36:68][::-1].hex()
    timestamp, bits, nonce = struct.unpack_from("<III", raw, 68)
    digest = C.sha256d(raw)
    block_hash = digest[::-1].hex()
    target = bits_to_target(bits)
    sha256d_pow_valid = target > 0 and int.from_bytes(digest, "little") <= target
    return {
        "header": hx,
        "block_hash": block_hash,
        "version": version,
        "prev_block": prev_block,
        "merkle_root": merkle_root,
        "timestamp": timestamp,
        "bits": f"0x{bits:08x}",
        "bits_int": bits,
        "nonce": nonce,
        "target_nonzero": target > 0,
        "sha256d_pow_valid": sha256d_pow_valid,
    }


def _descriptor_hash(descriptor: Dict[str, Any]) -> str:
    return C.canonical_hash(descriptor)


def _hashfun_v3_launch_id_bytes(d: Dict[str, Any]) -> Optional[bytes]:
    """Compute exact `hashfun/descriptor.py` launch ID for a legacy v3 launch JSON."""
    if d.get("version") != 3 or "btc_anchor_header" not in d or "qwen_anchor_header" not in d:
        return None
    try:
        def u32(x: int) -> bytes:
            return struct.pack("<I", int(x))

        def vs(b: bytes) -> bytes:
            return C.varint(len(b)) + b

        pow_bits = int(d["pow_limit_bits"], 0) if isinstance(d["pow_limit_bits"], str) else int(d["pow_limit_bits"])
        vw = int(d["virtual_work"])
        c_spk = bytes.fromhex(d["creator_script"])
        cb_spk = bytes.fromhex(d["creator_btc_script"])
        cq_spk = bytes.fromhex(d["creator_qwen_script"])
        btc_hdr = bytes.fromhex(d["btc_anchor_header"])
        qwen_hdr = bytes.fromhex(d["qwen_anchor_header"])
        meta = bytes.fromhex(d["meta"]) if d.get("meta") else bytes(32)
        raw = (
            b"hashfun-launch"
            + u32(int(d["version"]))
            + vs(str(d["name"]).encode("utf-8"))
            + vs(str(d["ticker"]).encode("utf-8"))
            + vs(str(d["hrp"]).encode("utf-8"))
            + bytes([int(d["pubkey_prefix"]), int(d["script_prefix"]), int(d["secret_prefix"])])
            + u32(int(d["genesis_time"]))
            + u32(pow_bits)
            + u32(int(d["target_spacing"]))
            + u32(int(d["lwma_window"]))
            + u32(int(d["ftl"]))
            + vw.to_bytes(32, "big")
            + struct.pack("<q", int(d["virtual_tokens"]))
            + struct.pack("<q", int(d["graduation_tokens"]))
            + struct.pack("<q", int(d["tail_reward"]))
            + u32(int(d["tail_halving_interval"]))
            + vs(c_spk)
            + struct.pack("<H", int(d["creator_fee_bps"]))
            + bytes([1 if d.get("test") else 0])
            + u32(int(d["btc_anchor_height"]))
            + btc_hdr
            + u32(int(d["btc_anchor_period_time"]))
            + struct.pack("<q", int(d["sats_num"]))
            + u32(int(d["sats_shift"]))
            + struct.pack("<q", int(d["sats_min_payment"]))
            + u32(int(d["settle_deadline"]))
            + u32(int(d["btc_confs"]))
            + vs(cb_spk)
            + bytes([1 if d.get("btc_regtest") else 0])
            + u32(int(d["qwen_anchor_height"]))
            + qwen_hdr
            + u32(int(d["qwen_anchor_period_time"]))
            + struct.pack("<q", int(d["qwen_num"]))
            + u32(int(d["qwen_shift"]))
            + struct.pack("<q", int(d["qwen_min_payment"]))
            + u32(int(d["qwen_confs"]))
            + vs(cq_spk)
            + bytes([1 if d.get("qwen_regtest") else 0])
            + (meta if any(meta) else b"")
        )
        return C.sha256d(raw)
    except Exception:
        return None


def derive_fork_network_params(descriptor: Dict[str, Any]) -> Dict[str, Any]:
    """Derive deterministic launch_id, P2P magic, and P2P/RPC ports for v3 or v2 descriptors."""
    hf = descriptor.get("hashfun_launch") if isinstance(descriptor.get("hashfun_launch"), dict) else {}
    id_bytes = _hashfun_v3_launch_id_bytes(descriptor) or _hashfun_v3_launch_id_bytes(hf)
    if id_bytes is None:
        id_bytes = bytes.fromhex(_descriptor_hash(descriptor))

    net = descriptor.get("network") if isinstance(descriptor.get("network"), dict) else {}
    h_magic = C.sha256(b"hashfun-magic" + id_bytes)
    derived_magic = bytes(x | 0x80 for x in h_magic[:4]).hex()
    h_port = C.sha256(b"hashfun-port" + id_bytes)
    derived_p2p = 20002 + ((h_port[0] | (h_port[1] << 8)) % 3000) * 4

    magic = str(net.get("magic") or descriptor.get("magic") or derived_magic).strip().lower()
    p2p_port = int(net.get("p2p_port") or descriptor.get("p2p_port") or descriptor.get("port") or derived_p2p)
    rpc_port = int(net.get("rpc_port") or descriptor.get("rpc_port") or (p2p_port - 1))
    seeds = list(net.get("seeds") or descriptor.get("seeds") or [])
    return {
        "launch_id": id_bytes.hex(),
        "magic": magic,
        "p2p_port": p2p_port,
        "rpc_port": rpc_port,
        "seeds": seeds,
    }


def _extract_raw_anchors(descriptor: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """Extract BTC and QWEN anchor dicts from v2 descriptor, legacy v3 launch JSON, or wrapped descriptor."""
    if not isinstance(descriptor, dict):
        raise InteropError("descriptor must be a dict")
    if isinstance(descriptor.get("anchors"), dict):
        anc = descriptor["anchors"]
        if isinstance(anc.get("btc"), dict) and isinstance(anc.get("qwen"), dict):
            return dict(anc["btc"]), dict(anc["qwen"])
    if "btc_anchor_header" in descriptor and "qwen_anchor_header" in descriptor:
        return (
            {
                "height": int(descriptor["btc_anchor_height"]),
                "header": str(descriptor["btc_anchor_header"]).strip().lower(),
                "period_time": int(descriptor.get("btc_anchor_period_time", 0)),
                "confs": int(descriptor.get("btc_confs", 1)),
                "regtest": bool(descriptor.get("btc_regtest", False)),
            },
            {
                "height": int(descriptor["qwen_anchor_height"]),
                "header": str(descriptor["qwen_anchor_header"]).strip().lower(),
                "period_time": int(descriptor.get("qwen_anchor_period_time", 0)),
                "confs": int(descriptor.get("qwen_confs", 6)),
                "regtest": bool(descriptor.get("qwen_regtest", False)),
            },
        )
    if isinstance(descriptor.get("hashfun_launch"), dict) and "btc_anchor_header" in descriptor["hashfun_launch"]:
        return _extract_raw_anchors(descriptor["hashfun_launch"])
    raise InteropError("descriptor must provide both BTC and QWEN block header anchors")


# ------------------------------------------------------------------ 1. Dual-Chain Anchor Bundle
def build_anchor_bundle(descriptor: Dict[str, Any]) -> Dict[str, Any]:
    """Build an inspectable dual-chain anchor bundle binding a fork to Bitcoin + Qwencoin headers."""
    btc_raw, qwen_raw = _extract_raw_anchors(descriptor)
    btc_hdr = parse_block_header(str(btc_raw.get("header", "")))
    qwen_hdr = parse_block_header(str(qwen_raw.get("header", "")))

    ticker = str(descriptor.get("ticker") or "").strip().upper()
    name = str(descriptor.get("name") or ticker).strip()
    if not ticker:
        raise InteropError("descriptor missing ticker")

    btc_entry = {
        "chain": "bitcoin",
        "pow_algorithm": "sha256d",
        "height": int(btc_raw["height"]),
        "period_time": int(btc_raw.get("period_time", 0)),
        "confs": int(btc_raw.get("confs", 1)),
        "regtest": bool(btc_raw.get("regtest", False)),
        **btc_hdr,
    }
    qwen_entry = {
        "chain": "qwencoin",
        "pow_algorithm": "qwork/1",
        "height": int(qwen_raw["height"]),
        "period_time": int(qwen_raw.get("period_time", 0)),
        "confs": int(qwen_raw.get("confs", 6)),
        "regtest": bool(qwen_raw.get("regtest", False)),
        **qwen_hdr,
    }

    payload = {
        "schema": "qwfork-anchor-bundle/1",
        "ticker": ticker,
        "name": name,
        "descriptor_hash": _descriptor_hash(descriptor),
        "dual_anchored": True,
        "btc": btc_entry,
        "qwen": qwen_entry,
    }
    payload["bundle_hash"] = C.canonical_hash(payload)
    return payload


def verify_anchor_bundle(
    bundle: Dict[str, Any],
    *,
    btc_rpc: Any = None,
    qwen_rpc: Any = None,
) -> Dict[str, Any]:
    """Verify a dual-chain BTC + QWEN anchor bundle structurally, cryptographically, and optionally vs RPC."""
    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    def note(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    btc_report: Dict[str, Any] = {"ok": False}
    qwen_report: Dict[str, Any] = {"ok": False}

    if not isinstance(bundle, dict):
        note("structure", False, "anchor bundle must be a dict")
        return {"ok": False, "btc": btc_report, "qwen": qwen_report, "checks": checks, "errors": errors}

    if "bundle_hash" in bundle:
        body = {k: v for k, v in bundle.items() if k != "bundle_hash"}
        want_bh = C.canonical_hash(body)
        note("bundle_hash", bundle["bundle_hash"] == want_bh, "matches canonical sha256" if bundle["bundle_hash"] == want_bh else "bundle_hash mismatch")
    else:
        note("bundle_hash", False, "missing bundle_hash")

    for label, rpc, report in (("btc", btc_rpc, btc_report), ("qwen", qwen_rpc, qwen_report)):
        a = bundle.get(label)
        if not isinstance(a, dict):
            note(f"{label}_present", False, f"missing {label} anchor")
            continue
        try:
            parsed = parse_block_header(str(a.get("header", "")))
        except InteropError as e:
            note(f"{label}_header", False, str(e))
            continue

        h_raw = a.get("height", -1)
        regtest = bool(a.get("regtest", False))
        declared_hash = str(a.get("block_hash", "")).strip().lower()
        hash_ok = declared_hash == parsed["block_hash"]
        height_ok = _is_strict_int(h_raw) and (h_raw >= 0 if regtest else h_raw > 0)
        h = int(h_raw) if _is_strict_int(h_raw) else -1
        ts_ok = parsed["timestamp"] > 0
        merkle_ok = parsed["merkle_root"] != "00" * 32
        target_ok = parsed["target_nonzero"]

        if label == "btc":
            pow_ok = True if regtest else (
                parsed["sha256d_pow_valid"]
                and bits_to_target(parsed["bits_int"]) <= bits_to_target(BTC_POW_LIMIT_BITS)
            )
            pow_detail = "regtest (PoW check skipped)" if regtest else (
                f"SHA-256d PoW meets target {parsed['bits']}" if pow_ok else f"SHA-256d PoW failed for bits {parsed['bits']}"
            )
        else:
            # Qwencoin blocks use QWork/1 (model-tied PoW), while block identity is sha256d(header)[::-1]
            pow_ok = True if regtest else (
                target_ok and bits_to_target(parsed["bits_int"]) <= bits_to_target(QWEN_POW_LIMIT_BITS)
            )
            pow_detail = (
                "regtest" if regtest
                else (f"QWork/1 header format & bits {parsed['bits']} within Qwencoin limit" if pow_ok else f"invalid Qwencoin bits {parsed['bits']}")
            )

        rpc_ok = True
        rpc_detail = "offline verification (no RPC provided)"
        if rpc is not None:
            try:
                chain_hash = str(rpc.getblockhash(h)).strip().lower()
                chain_hdr = str(rpc.getblockheader(chain_hash, False)).strip().lower()
                rpc_ok = (chain_hash == parsed["block_hash"]) and (chain_hdr == parsed["header"])
                rpc_detail = "matched RPC block hash and 80-byte header" if rpc_ok else "RPC header/hash mismatch"
            except Exception as e:
                rpc_ok = False
                rpc_detail = f"RPC verification error: {e}"

        note(f"{label}_hash", hash_ok, f"block_hash={parsed['block_hash'][:16]}.." if hash_ok else "block_hash mismatch")
        note(f"{label}_height", height_ok, f"height={h}")
        note(f"{label}_header_fields", ts_ok and merkle_ok and target_ok, f"ts={parsed['timestamp']} bits={parsed['bits']}")
        note(f"{label}_pow", pow_ok, pow_detail)
        if rpc is not None:
            note(f"{label}_rpc", rpc_ok, rpc_detail)

        leg_ok = hash_ok and height_ok and ts_ok and merkle_ok and target_ok and pow_ok and rpc_ok
        report.update({
            "ok": leg_ok,
            "height": h,
            "block_hash": parsed["block_hash"],
            "bits": parsed["bits"],
            "timestamp": parsed["timestamp"],
            "pow_ok": pow_ok,
            "rpc_checked": rpc is not None,
            "rpc_ok": rpc_ok,
        })

    dual_ok = (
        btc_report.get("ok", False)
        and qwen_report.get("ok", False)
        and btc_report.get("block_hash") != qwen_report.get("block_hash")
    )
    note("dual_anchored", dual_ok, "both Bitcoin and Qwencoin anchors verified and distinct" if dual_ok else "dual anchor check failed")
    return {
        "ok": len(errors) == 0,
        "btc": btc_report,
        "qwen": qwen_report,
        "checks": checks,
        "errors": errors,
    }


# ------------------------------------------------------------------ 2. HTLC Tier Classifier
def classify_htlc_tier(rules_or_descriptor: Dict[str, Any], height: int = 1) -> Dict[str, Any]:
    """Classify a fork's HTLC capability tier and superchain.json `radar_tier`."""
    if not isinstance(rules_or_descriptor, dict):
        raise InteropError("rules_or_descriptor must be a dict")
    r = rules_or_descriptor["rules"] if isinstance(rules_or_descriptor.get("rules"), dict) else rules_or_descriptor
    active = C.extract_active_opcodes(r, height=height)

    ticker = str(r.get("ticker") or rules_or_descriptor.get("ticker") or "").strip().upper()
    is_forkid = (
        bool(r.get("forkid"))
        or ticker in FORKID_TICKERS
        or str(r.get("htlc_tier") or "").upper() == "P2SH-FORKID"
    )

    has_htlc_ops = (
        "OP_SHA256" in active
        and ("OP_CLTV" in active or "OP_CSV" in active)
        and "OP_CHECKSIG" in active
    )
    has_segwit = "OP_SEGWIT" in active and not is_forkid
    has_taproot = has_segwit and ("OP_TAPROOT" in active)
    has_covenants = has_taproot and ("OP_CSFS" in active) and ("OP_CTV" in active)

    if not has_htlc_ops:
        tier = "NON-HTLC"
        radar_tier = "NON-HTLC"
        swappable = False
    elif has_covenants:
        tier = "TAPROOT+CSFS+CTV"
        radar_tier = "P2WSH"
        swappable = True
    elif has_taproot:
        tier = "TAPROOT-HTLC"
        radar_tier = "P2WSH"
        swappable = True
    elif has_segwit:
        tier = "SEGWIT-HTLC"
        radar_tier = "P2WSH"
        swappable = True
    elif is_forkid:
        tier = "LEGACY-FORKID-HTLC"
        radar_tier = "P2SH-FORKID"
        swappable = True
    else:
        tier = "LEGACY-HTLC"
        radar_tier = "P2SH"
        swappable = True

    return {
        "tier": tier,
        "radar_tier": radar_tier,
        "segwit": has_segwit,
        "taproot": has_taproot,
        "covenants": has_covenants,
        "swappable": swappable,
        "opcodes": sorted(active),
    }


# ------------------------------------------------------------------ 3. Superchain Radar Entry
def _algo_label(descriptor: Dict[str, Any]) -> str:
    pow_cfg = descriptor.get("pow") if isinstance(descriptor.get("pow"), dict) else {}
    mode = str(pow_cfg.get("mode") or "sha256d").strip().lower()
    if mode == "model_hash":
        qm = pow_cfg.get("qwork_mode") or "QWork/1"
        return f"Model-Tied PoW ({qm} + SHA-256)"
    if descriptor.get("version") == 3 or "sats_num" in descriptor or isinstance(descriptor.get("hashfun_launch"), dict) and descriptor["hashfun_launch"]:
        return "Hashfun PoW Launch (BTC & QWEN Curves)"
    return "SHA-256d"


def build_radar_entry(
    descriptor: Dict[str, Any],
    anchors: Optional[Dict[str, Any]] = None,
    htlc_tier: Optional[Dict[str, Any]] = None,
    *,
    live: bool = False,
    height: int = 0,
    site_base: str = "https://aichat.fyi",
) -> Dict[str, Any]:
    """Build a `aichat.fyi/graph/superchain.json`-compatible radar entry from a fork descriptor."""
    if not isinstance(descriptor, dict):
        raise InteropError("descriptor must be a dict")

    ticker = str(descriptor.get("ticker") or "").strip().upper()
    if not ticker or not re.fullmatch(r"[A-Z0-9_-]{2,14}", ticker):
        raise InteropError(f"invalid fork ticker for radar entry: {ticker!r}")
    name = str(descriptor.get("name") or ticker).strip()
    hrp = str(descriptor.get("hrp") or C.asset_hrp(ticker)).strip().lower()

    tier_info = htlc_tier if isinstance(htlc_tier, dict) else classify_htlc_tier(descriptor)
    radar_tier = str(tier_info.get("radar_tier") or "P2WSH")

    anc_bundle: Optional[Dict[str, Any]] = None
    if isinstance(anchors, dict):
        anc_bundle = anchors
    else:
        try:
            anc_bundle = build_anchor_bundle(descriptor)
        except InteropError:
            anc_bundle = None

    net = derive_fork_network_params(descriptor)
    pow_cfg = descriptor.get("pow") if isinstance(descriptor.get("pow"), dict) else {}
    is_sha256 = str(pow_cfg.get("mode") or "sha256d").lower() in ("sha256d", "model_hash")

    safe_confs = int(
        descriptor.get("safe_confs")
        or descriptor.get("qwen_confs")
        or (anc_bundle["qwen"].get("confs") if anc_bundle and isinstance(anc_bundle.get("qwen"), dict) else 6)
        or 6
    )
    category = str(descriptor.get("category") or "hashfun").strip().lower()
    if category not in VALID_CATEGORIES:
        category = "hashfun"

    base_url = site_base.rstrip("/")
    entry: Dict[str, Any] = {
        # Exact `tools/superchain.py` / `aichat.fyi/graph/superchain.json` fields:
        "ticker": ticker,
        "name": name,
        "category": category,
        "is_sha256": is_sha256,
        "auxpow": bool(descriptor.get("auxpow", False)),
        "magic": net["magic"],
        "port": int(net["p2p_port"]),
        "hrp": hrp,
        "htlc_tier": radar_tier,
        "safe_confs": safe_confs,
        "algo": _algo_label(descriptor),
        "live": bool(live),
        "method": "fun" if live else "descriptor",
        "height": int(height),
        "hashrate": 0.0,
        "hashrate_str": "",
        "blocks_24h": 0,
        "subver": "/Hashfun:0.2.0/",
        "peer": f"aichat.fyi/fun/p2p/{ticker}",
        "rtt_ms": None,
        "segwit": bool(tier_info.get("segwit", radar_tier == "P2WSH")),
        "explorer": f"/fun/c/{ticker}",
        "sources": ["qwfork-sdk", "fun"] if category == "hashfun" else ["qwfork-sdk"],
        # SDK v2 interop enrichment fields (non-breaking additive):
        "sdk_htlc_tier": tier_info.get("tier", radar_tier),
        "taproot": bool(tier_info.get("taproot", False)),
        "covenants": bool(tier_info.get("covenants", False)),
        "swappable": bool(tier_info.get("swappable", radar_tier != "NON-HTLC")),
        "launch_id": net["launch_id"],
        "descriptor_hash": _descriptor_hash(descriptor),
        "rpc_port": int(net["rpc_port"]),
        "deeplinks": {
            "coin": f"{base_url}/d/coin/{ticker}",
            "launch": f"{base_url}/d/launch/{ticker}",
            "spot_btc": f"{base_url}/d/market/{ticker}-BTC",
            "spot_qwen": f"{base_url}/d/market/{ticker}-QWEN",
            "chains": f"{base_url}/d/chains",
        },
    }
    if anc_bundle is not None:
        entry["anchors"] = {
            "bundle_hash": anc_bundle["bundle_hash"],
            "btc": {
                "height": anc_bundle["btc"]["height"],
                "block_hash": anc_bundle["btc"]["block_hash"],
                "header": anc_bundle["btc"]["header"],
                "regtest": anc_bundle["btc"].get("regtest", False),
            },
            "qwen": {
                "height": anc_bundle["qwen"]["height"],
                "block_hash": anc_bundle["qwen"]["block_hash"],
                "header": anc_bundle["qwen"]["header"],
                "regtest": anc_bundle["qwen"].get("regtest", False),
            },
        }
    return entry


def validate_radar_entry(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Validate a radar entry for strict `aichat.fyi/graph/superchain.json` compatibility."""
    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    def note(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not isinstance(entry, dict):
        note("structure", False, "radar entry must be a dict")
        return {"ok": False, "checks": checks, "errors": errors}

    required = (
        "ticker", "name", "category", "is_sha256", "auxpow", "magic", "port",
        "hrp", "htlc_tier", "safe_confs", "algo", "live", "method", "height",
        "segwit", "explorer", "sources",
    )
    missing = [k for k in required if k not in entry]
    note("superchain_schema_fields", not missing, "all superchain.json fields present" if not missing else f"missing {missing}")
    if missing:
        return {"ok": False, "checks": checks, "errors": errors}

    tk = str(entry["ticker"])
    note("ticker", bool(re.fullmatch(r"[A-Z0-9_-]{2,14}", tk)), f"ticker={tk}")
    note("category", entry["category"] in VALID_CATEGORIES, f"category={entry['category']}")
    note("htlc_tier", entry["htlc_tier"] in VALID_RADAR_TIERS, f"htlc_tier={entry['htlc_tier']}")

    # Consistency between segwit flag and htlc_tier
    seg_consistent = (entry["htlc_tier"] != "P2WSH") or bool(entry["segwit"])
    note("segwit_tier_consistent", seg_consistent, "P2WSH tier requires segwit=True")

    magic = str(entry["magic"]).strip().lower()
    magic_ok = magic in ("", "hashfun") or bool(re.fullmatch(r"[0-9a-f]{8}", magic))
    note("magic", magic_ok, f"magic={magic!r}")

    port = entry["port"]
    note("port", _is_strict_int(port) and 0 <= port <= 65535, f"port={port}")
    note("safe_confs", _is_strict_int(entry["safe_confs"]) and entry["safe_confs"] >= 1, f"safe_confs={entry['safe_confs']}")
    note("sources", isinstance(entry["sources"], list) and len(entry["sources"]) >= 1, f"sources={entry['sources']}")
    note("hrp", isinstance(entry["hrp"], str) and len(entry["hrp"]) >= 1, f"hrp={entry['hrp']}")

    if "anchors" in entry and entry["anchors"] is not None:
        anc = entry["anchors"]
        if isinstance(anc, dict) and isinstance(anc.get("btc"), dict) and isinstance(anc.get("qwen"), dict):
            btc_h_ok = bool(re.fullmatch(r"[0-9a-f]{64}", str(anc["btc"].get("block_hash", ""))))
            qwen_h_ok = bool(re.fullmatch(r"[0-9a-f]{64}", str(anc["qwen"].get("block_hash", ""))))
            if anc["btc"].get("header"):
                try:
                    p_btc = parse_block_header(anc["btc"]["header"])
                    btc_h_ok = btc_h_ok and (p_btc["block_hash"] == anc["btc"]["block_hash"])
                except InteropError:
                    btc_h_ok = False
            if anc["qwen"].get("header"):
                try:
                    p_qwen = parse_block_header(anc["qwen"]["header"])
                    qwen_h_ok = qwen_h_ok and (p_qwen["block_hash"] == anc["qwen"]["block_hash"])
                except InteropError:
                    qwen_h_ok = False
            distinct_ok = anc["btc"].get("block_hash") != anc["qwen"].get("block_hash")
            note("dual_anchors", btc_h_ok and qwen_h_ok and distinct_ok, "BTC & QWEN anchor headers and hashes valid and distinct")
        else:
            note("dual_anchors", False, "malformed anchors object")

    return {"ok": len(errors) == 0, "checks": checks, "errors": errors}


def build_superchain_snapshot(
    entries: Sequence[Dict[str, Any]],
    *,
    updated: int = 0,
    scan_sec: float = 0.0,
    btc_auxpow: Optional[Dict[str, Any]] = None,
    github_stealth: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """Assemble a `superchain.json`-compatible snapshot over validated radar entries."""
    chains = list(entries)
    live_n = sum(1 for c in chains if c.get("live"))
    sha_live = sum(1 for c in chains if c.get("live") and c.get("is_sha256"))
    sha_tot = sum(1 for c in chains if c.get("is_sha256"))
    utxo_live = sum(1 for c in chains if c.get("live") and not c.get("is_sha256"))
    src_counts: Dict[str, int] = {}
    for c in chains:
        for s in (c.get("sources") or []):
            src_counts[s] = src_counts.get(s, 0) + 1
    return {
        "updated": int(updated),
        "scan_sec": float(scan_sec),
        "live_count": live_n,
        "offline_count": len(chains) - live_n,
        "total_tracked": len(chains),
        "sha256_live": sha_live,
        "sha256_total": sha_tot,
        "utxo_live": utxo_live,
        "sources": src_counts,
        "chains": chains,
        "btc_auxpow": dict(btc_auxpow) if btc_auxpow is not None else {},
        "github_stealth": list(github_stealth) if github_stealth is not None else [],
    }


# ------------------------------------------------------------------ 4. Strict 3-Fact Separation & BTC Pricing
@dataclass(frozen=True)
class QuoteFact:
    """Fact 1 of 3 — PRICE (BTC unit of account). Never carries route or counterparty."""
    base_ticker: str
    price_sats_per_unit: int
    amount_base_units: int = COIN
    quote_ticker: str = "BTC"
    source: str = "quote"
    timestamp: int = 0
    source_url: str = ""
    is_fill: bool = False
    fact_type: str = "price"

    def __post_init__(self) -> None:
        bt = str(self.base_ticker or "").strip().upper()
        qt = str(self.quote_ticker or "").strip().upper()
        if not bt:
            raise InteropError("QuoteFact requires non-empty base_ticker")
        if qt != "BTC":
            raise InteropError(f"BTC unit-of-account invariant: QuoteFact quote_ticker must be 'BTC', got {qt!r}")
        if self.fact_type != "price":
            raise InteropError("QuoteFact.fact_type must be 'price'")
        if not _is_strict_int(self.price_sats_per_unit) or self.price_sats_per_unit <= 0:
            raise InteropError("QuoteFact.price_sats_per_unit must be a positive integer (satoshis per 1.0 unit)")
        if not _is_strict_int(self.amount_base_units) or self.amount_base_units <= 0:
            raise InteropError("QuoteFact.amount_base_units must be a positive integer")
        if not _is_strict_int(self.timestamp) or self.timestamp < 0:
            raise InteropError("QuoteFact.timestamp must be a non-negative integer")
        object.__setattr__(self, "base_ticker", bt)
        object.__setattr__(self, "quote_ticker", qt)

    @property
    def notional_btc_sats(self) -> int:
        return (self.amount_base_units * self.price_sats_per_unit) // COIN

    @property
    def price_btc(self) -> str:
        return f"{self.price_sats_per_unit / COIN:.8f}"

    def to_dict(self) -> Dict[str, Any]:
        body = {
            "fact_type": "price",
            "unit_of_account": "BTC",
            "base_ticker": self.base_ticker,
            "quote_ticker": self.quote_ticker,
            "price_sats_per_unit": self.price_sats_per_unit,
            "price_btc": self.price_btc,
            "amount_base_units": self.amount_base_units,
            "notional_btc_sats": self.notional_btc_sats,
            "source": str(self.source),
            "source_url": str(self.source_url),
            "timestamp": int(self.timestamp),
            "is_fill": bool(self.is_fill),
        }
        body["fact_hash"] = C.canonical_hash(body)
        return body


@dataclass(frozen=True)
class RouteFact:
    """Fact 2 of 3 — ROUTE (how value settles between forks). Never carries price or counterparty."""
    source_fork: str
    dest_fork: str
    hops: Tuple[str, ...]
    settlement_mechanism: str = "HTLC-TAPROOT"
    source_htlc_tier: str = "P2WSH"
    dest_htlc_tier: str = "P2WSH"
    initiator_timelock: int = 144
    responder_timelock: int = 72
    safe_confs_source: int = 6
    safe_confs_dest: int = 6
    route_type: str = "direct_htlc"
    fact_type: str = "route"

    def __post_init__(self) -> None:
        sf = str(self.source_fork or "").strip().upper()
        df = str(self.dest_fork or "").strip().upper()
        hops_norm = tuple(str(h).strip().upper() for h in self.hops)
        if not sf or not df or sf == df:
            raise InteropError("RouteFact requires two distinct forks (source_fork != dest_fork)")
        if len(hops_norm) < 2 or hops_norm[0] != sf or hops_norm[-1] != df:
            raise InteropError(f"RouteFact.hops {hops_norm} must start at {sf} and end at {df}")
        if self.fact_type != "route":
            raise InteropError("RouteFact.fact_type must be 'route'")
        if self.source_htlc_tier == "NON-HTLC" or self.dest_htlc_tier == "NON-HTLC":
            raise InteropError("RouteFact cannot route through a NON-HTLC chain")
        if not (_is_strict_int(self.initiator_timelock) and _is_strict_int(self.responder_timelock)):
            raise InteropError("RouteFact timelocks must be strict integers")
        if self.initiator_timelock <= self.responder_timelock or self.responder_timelock <= 0:
            raise InteropError("RouteFact requires Nash-safe timelocks: initiator_timelock > responder_timelock > 0")
        if not (_is_strict_int(self.safe_confs_source) and _is_strict_int(self.safe_confs_dest)) or self.safe_confs_source < 1 or self.safe_confs_dest < 1:
            raise InteropError("RouteFact requires positive integer safe_confs on both chains")
        object.__setattr__(self, "source_fork", sf)
        object.__setattr__(self, "dest_fork", df)
        object.__setattr__(self, "hops", hops_norm)

    def to_dict(self) -> Dict[str, Any]:
        body = {
            "fact_type": "route",
            "source_fork": self.source_fork,
            "dest_fork": self.dest_fork,
            "hops": list(self.hops),
            "hop_count": len(self.hops) - 1,
            "settlement_mechanism": str(self.settlement_mechanism),
            "source_htlc_tier": str(self.source_htlc_tier),
            "dest_htlc_tier": str(self.dest_htlc_tier),
            "initiator_timelock": int(self.initiator_timelock),
            "responder_timelock": int(self.responder_timelock),
            "safe_confs_source": int(self.safe_confs_source),
            "safe_confs_dest": int(self.safe_confs_dest),
            "route_type": str(self.route_type),
        }
        body["fact_hash"] = C.canonical_hash(body)
        return body


@dataclass(frozen=True)
class CounterpartyFact:
    """Fact 3 of 3 — COUNTERPARTY (who is on the other side). Never carries price or route."""
    pubkey_hex: str = ""
    role: str = "maker"
    identity_status: str = "unverified"
    bond_sats: int = 0
    vouch_sats: int = 0
    settlement_status: str = "proposed"
    contact: str = ""
    fact_type: str = "counterparty"

    def __post_init__(self) -> None:
        pk = str(self.pubkey_hex or "").strip().lower()
        if self.fact_type != "counterparty":
            raise InteropError("CounterpartyFact.fact_type must be 'counterparty'")
        if self.role not in VALID_ROLES:
            raise InteropError(f"invalid counterparty role {self.role!r}")
        if self.identity_status not in VALID_IDENTITY_STATUSES:
            raise InteropError(f"invalid identity_status {self.identity_status!r}")
        if self.settlement_status not in VALID_SETTLEMENT_STATUSES:
            raise InteropError(f"invalid settlement_status {self.settlement_status!r}")
        if pk:
            if not re.fullmatch(r"[0-9a-f]{64}", pk) or C._lift_x(bytes.fromhex(pk)) is None:
                raise InteropError("CounterpartyFact.pubkey_hex must be a valid on-curve 64-hex BIP340 x-only pubkey (or empty if unmatched)")
        else:
            if self.settlement_status in ("settled", "locked"):
                raise InteropError("cannot claim locked/settled trade without a verified counterparty pubkey")
            if self.bond_sats != 0 or self.vouch_sats != 0:
                raise InteropError("unmatched counterparty cannot declare nonzero bond_sats or vouch_sats")
        if not (_is_strict_int(self.bond_sats) and _is_strict_int(self.vouch_sats)) or self.bond_sats < 0 or self.vouch_sats < 0:
            raise InteropError("bond_sats and vouch_sats must be non-negative integers")
        object.__setattr__(self, "pubkey_hex", pk)

    def to_dict(self) -> Dict[str, Any]:
        body = {
            "fact_type": "counterparty",
            "pubkey_hex": self.pubkey_hex,
            "role": self.role,
            "identity_status": self.identity_status,
            "bond_sats": int(self.bond_sats),
            "vouch_sats": int(self.vouch_sats),
            "settlement_status": self.settlement_status,
            "contact": str(self.contact),
        }
        body["fact_hash"] = C.canonical_hash(body)
        return body


def btc_quote_from_curve(
    descriptor: Dict[str, Any],
    amount_units: int = COIN,
    *,
    timestamp: int = 0,
    source_url: str = "",
) -> QuoteFact:
    """Compute a deterministic BTC unit-of-account QuoteFact from a FUN launch curve descriptor."""
    hf = descriptor.get("hashfun_launch") if isinstance(descriptor.get("hashfun_launch"), dict) else {}
    ticker = str(descriptor.get("ticker") or hf.get("ticker") or "").strip().upper()
    if not ticker:
        raise InteropError("descriptor missing ticker")
    vw = int(descriptor.get("virtual_work") or hf.get("virtual_work") or 70_583_785_146)
    vt = int(descriptor.get("virtual_tokens") or hf.get("virtual_tokens") or 1_200_000_000_000_000)
    sats_num = int(descriptor.get("sats_num") or hf.get("sats_num") or 3_777_893_186_333_495_102)
    sats_shift = int(descriptor.get("sats_shift") or hf.get("sats_shift") or 76)
    # Genesis marginal BTC price per 1.0 coin (1e8 base units):
    # work per COIN at genesis ~ (vw * COIN) / vt; sats = (work * sats_num) >> sats_shift
    work_per_coin = max(1, (vw * COIN) // max(1, vt))
    price_sats = max(1, (work_per_coin * sats_num) >> sats_shift)
    return QuoteFact(
        base_ticker=ticker,
        price_sats_per_unit=price_sats,
        amount_base_units=int(amount_units),
        quote_ticker="BTC",
        source="curve:hashfun-genesis",
        timestamp=int(timestamp),
        source_url=source_url,
        is_fill=False,
    )


def _btc_to_sats(amount_btc: float | int | str | Decimal, label: str = "amount_btc") -> int:
    try:
        d = Decimal(str(amount_btc))
    except (InvalidOperation, ValueError):
        raise InteropError(f"invalid {label}: {amount_btc!r}") from None
    if not d.is_finite() or d <= 0:
        raise InteropError(f"{label} must be finite and positive")
    sats = int((d * Decimal(COIN)).quantize(Decimal("1"), rounding=ROUND_HALF_UP))
    if sats <= 0:
        raise InteropError(f"{label} rounds to 0 satoshis")
    return sats


def btc_quote_from_rate(
    base_ticker: str,
    price_btc: float | int | str | Decimal,
    amount_units: int = COIN,
    *,
    source: str = "quote",
    timestamp: int = 0,
    source_url: str = "",
    is_fill: bool = False,
) -> QuoteFact:
    """Construct a BTC unit-of-account QuoteFact from a BTC decimal rate."""
    price_sats = _btc_to_sats(price_btc, "price_btc")
    return QuoteFact(
        base_ticker=base_ticker,
        price_sats_per_unit=price_sats,
        amount_base_units=int(amount_units),
        quote_ticker="BTC",
        source=source,
        timestamp=int(timestamp),
        source_url=source_url,
        is_fill=is_fill,
    )


def make_trade_record(
    quote: QuoteFact,
    route: RouteFact,
    counterparty: CounterpartyFact,
) -> Dict[str, Any]:
    """Assemble a replayable trade record with strictly separated `price`, `route`, and `counterparty` facts."""
    if not isinstance(quote, QuoteFact):
        raise InteropError("quote must be a QuoteFact instance")
    if not isinstance(route, RouteFact):
        raise InteropError("route must be a RouteFact instance")
    if not isinstance(counterparty, CounterpartyFact):
        raise InteropError("counterparty must be a CounterpartyFact instance")

    price_d = quote.to_dict()
    route_d = route.to_dict()
    cp_d = counterparty.to_dict()

    record = {
        "schema": "qwfork-trade-record/1",
        "unit_of_account": "BTC",
        "three_facts_separated": True,
        "price": price_d,
        "route": route_d,
        "counterparty": cp_d,
        "fact_hashes": {
            "price": price_d["fact_hash"],
            "route": route_d["fact_hash"],
            "counterparty": cp_d["fact_hash"],
        },
    }
    record["record_hash"] = C.canonical_hash(record)
    return record


def verify_trade_record(record: Dict[str, Any]) -> Dict[str, Any]:
    """Verify strict 3-fact separation, non-contamination, BTC unit of account, and replay hashes."""
    checks: List[Dict[str, Any]] = []
    errors: List[str] = []

    def note(name: str, ok: bool, detail: str = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": detail})
        if not ok:
            errors.append(f"{name}: {detail}")

    if not isinstance(record, dict):
        note("structure", False, "trade record must be a dict")
        return {"ok": False, "checks": checks, "errors": errors}

    # 1. Three distinct top-level facts (strict allowlist; never collapsed into a flat dict)
    has_three = all(isinstance(record.get(k), dict) for k in ("price", "route", "counterparty"))
    extra_top = set(record.keys()) - _TRADE_RECORD_ALLOWED_KEYS
    note(
        "three_distinct_facts",
        has_three and not extra_top and record.get("three_facts_separated") is True,
        "price, route, counterparty are three separate dicts with no top-level collapse" if not extra_top else f"unexpected top-level keys {sorted(extra_top)}",
    )
    if not has_three:
        return {"ok": False, "checks": checks, "errors": errors}

    price_d = record["price"]
    route_d = record["route"]
    cp_d = record["counterparty"]

    # 2. Zero cross-contamination between facts (strict per-fact key allowlists)
    p_clean = price_d.get("fact_type") == "price" and set(price_d.keys()) == _PRICE_ALLOWED_KEYS
    r_clean = route_d.get("fact_type") == "route" and set(route_d.keys()) == _ROUTE_ALLOWED_KEYS
    c_clean = cp_d.get("fact_type") == "counterparty" and set(cp_d.keys()) == _COUNTERPARTY_ALLOWED_KEYS
    note("no_fact_contamination", p_clean and r_clean and c_clean, "each fact carries exclusively its own domain fields")

    # 3. BTC unit of account
    p_sats = price_d.get("price_sats_per_unit")
    a_units = price_d.get("amount_base_units")
    n_sats = price_d.get("notional_btc_sats")
    btc_uoa = (
        record.get("unit_of_account") == "BTC"
        and price_d.get("unit_of_account") == "BTC"
        and price_d.get("quote_ticker") == "BTC"
        and _is_strict_int(p_sats) and p_sats > 0
        and _is_strict_int(a_units) and a_units > 0
        and _is_strict_int(n_sats) and n_sats == (a_units * p_sats) // COIN
        and price_d.get("price_btc") == f"{p_sats / COIN:.8f}"
    )
    note("btc_unit_of_account", btc_uoa, "price denominated in exact BTC satoshis with deterministic notional")

    # 4. Route Nash safety
    hops = route_d.get("hops") or []
    tla_r = route_d.get("initiator_timelock")
    tlb_r = route_d.get("responder_timelock")
    route_ok = (
        isinstance(hops, list)
        and len(hops) >= 2
        and hops[0] == route_d.get("source_fork")
        and hops[-1] == route_d.get("dest_fork")
        and route_d.get("hop_count") == len(hops) - 1
        and route_d.get("source_fork") != route_d.get("dest_fork")
        and _is_strict_int(tla_r) and _is_strict_int(tlb_r) and tla_r > tlb_r > 0
        and _is_strict_int(route_d.get("safe_confs_source")) and route_d["safe_confs_source"] >= 1
        and _is_strict_int(route_d.get("safe_confs_dest")) and route_d["safe_confs_dest"] >= 1
        and route_d.get("source_htlc_tier") != "NON-HTLC"
        and route_d.get("dest_htlc_tier") != "NON-HTLC"
    )
    note("route_invariants", route_ok, "valid cross-fork hops and Nash-safe timelock order")

    # 5. Honest counterparty & settlement status
    pk = str(cp_d.get("pubkey_hex") or "")
    pk_ok = (pk == "") or (bool(re.fullmatch(r"[0-9a-f]{64}", pk)) and C._lift_x(bytes.fromhex(pk)) is not None)
    cp_enums_ok = (
        cp_d.get("role") in VALID_ROLES
        and cp_d.get("identity_status") in VALID_IDENTITY_STATUSES
        and cp_d.get("settlement_status") in VALID_SETTLEMENT_STATUSES
        and _is_strict_int(cp_d.get("bond_sats")) and cp_d["bond_sats"] >= 0
        and _is_strict_int(cp_d.get("vouch_sats")) and cp_d["vouch_sats"] >= 0
    )
    honest_unmatched = pk != "" or (cp_d.get("bond_sats") == 0 and cp_d.get("vouch_sats") == 0)
    honest_fill = not (cp_d.get("settlement_status") in ("settled", "locked") and not pk)
    honest_quote_fill = not (price_d.get("is_fill") is True and not pk)
    note("counterparty_honesty", pk_ok and cp_enums_ok and honest_unmatched and honest_fill and honest_quote_fill, "counterparty pubkey valid and no fill/settlement claimed without counterparty")

    # 6. Replayable canonical hashes
    hashes_ok = True
    for key, obj in (("price", price_d), ("route", route_d), ("counterparty", cp_d)):
        body = {k: v for k, v in obj.items() if k != "fact_hash"}
        want = C.canonical_hash(body)
        if obj.get("fact_hash") != want or (record.get("fact_hashes") or {}).get(key) != want:
            hashes_ok = False
    rec_body = {k: v for k, v in record.items() if k != "record_hash"}
    want_rec = C.canonical_hash(rec_body)
    rec_hash_ok = record.get("record_hash") == want_rec
    note("replay_hashes", hashes_ok and rec_hash_ok, "all 3 fact hashes and record_hash match canonical replay")

    return {"ok": len(errors) == 0, "checks": checks, "errors": errors}


# ------------------------------------------------------------------ 5. Cross-Fork Swap Planner
def _fork_summary_for_swap(fork: Dict[str, Any]) -> Dict[str, Any]:
    if not isinstance(fork, dict):
        raise InteropError("fork descriptor must be a dict")
    ticker = str(fork.get("ticker") or "").strip().upper()
    if not ticker:
        raise InteropError("fork descriptor missing ticker")
    hrp = str(fork.get("hrp") or C.asset_hrp(ticker)).strip().lower()
    tier = classify_htlc_tier(fork)
    safe_confs = int(fork.get("safe_confs") or fork.get("qwen_confs") or (2 if ticker == "BTC" else 6))
    anc_bundle: Optional[Dict[str, Any]] = None
    anc_verified: Optional[Dict[str, Any]] = None
    if ("anchors" in fork) or ("btc_anchor_header" in fork and "qwen_anchor_header" in fork):
        anc_bundle = build_anchor_bundle(fork)
        anc_verified = verify_anchor_bundle(anc_bundle)
        if not anc_verified["ok"]:
            raise InteropError(f"fork {ticker} failed dual-anchor verification: {'; '.join(anc_verified['errors'])}")
    return {
        "ticker": ticker,
        "name": str(fork.get("name") or ticker),
        "hrp": hrp,
        "tier": tier,
        "safe_confs": safe_confs,
        "anchor_bundle_hash": anc_bundle["bundle_hash"] if anc_bundle else None,
        "descriptor": fork,
    }


def plan_cross_fork_swap(
    fork_a: Dict[str, Any],
    fork_b: Dict[str, Any],
    amount_btc: float | int | str | Decimal,
    *,
    initiator_pub: str,
    responder_pub: str,
    secret_hash: Optional[str] = None,
    timelock_a: int = 144,
    timelock_b: int = 72,
    timelock_mode: str = "cltv",
    price_a_sats_per_unit: Optional[int] = None,
    price_b_sats_per_unit: Optional[int] = None,
    timestamp: int = 0,
) -> Dict[str, Any]:
    """Plan an unsigned, Nash-safe cross-fork HTLC atomic swap with 3-fact BTC pricing."""
    amount_btc_sats = _btc_to_sats(amount_btc, "amount_btc")

    fa = _fork_summary_for_swap(fork_a)
    fb = _fork_summary_for_swap(fork_b)
    if fa["ticker"] == fb["ticker"]:
        raise InteropError(f"cannot plan cross-fork swap on identical ticker {fa['ticker']}")

    if not fa["tier"]["swappable"]:
        raise InteropError(f"fork {fa['ticker']} is {fa['tier']['tier']} (not HTLC-swappable)")
    if not fb["tier"]["swappable"]:
        raise InteropError(f"fork {fb['ticker']} is {fb['tier']['tier']} (not HTLC-swappable)")

    # Select highest mutually supported script mode across both forks
    if fa["tier"]["taproot"] and fb["tier"]["taproot"]:
        script_mode = "taproot"
        mechanism = "HTLC-TAPROOT"
    elif fa["tier"]["segwit"] and fb["tier"]["segwit"]:
        script_mode = "p2wsh"
        mechanism = "HTLC-P2WSH"
    else:
        script_mode = "p2sh"
        mechanism = "HTLC-P2SH"

    # Determine BTC unit-of-account quote for fork_a (source)
    if price_a_sats_per_unit is not None:
        pa_sats = int(price_a_sats_per_unit)
        price_source = "caller:btc-rate"
    elif fa["ticker"] == "BTC":
        pa_sats = COIN
        price_source = "unit:btc"
    else:
        pa_sats = btc_quote_from_curve(fork_a).price_sats_per_unit
        price_source = "curve:hashfun-genesis"

    if price_b_sats_per_unit is not None:
        pb_sats = int(price_b_sats_per_unit)
    elif fb["ticker"] == "BTC":
        pb_sats = COIN
    else:
        pb_sats = btc_quote_from_curve(fork_b).price_sats_per_unit

    if pa_sats <= 0 or pb_sats <= 0:
        raise InteropError("BTC reference prices must be positive integers")

    # Convert BTC notional into base units on each fork
    amount_a_units = max(1, (amount_btc_sats * COIN) // pa_sats)
    amount_b_units = max(1, (amount_btc_sats * COIN) // pb_sats)

    secret_provided = secret_hash is not None
    if secret_provided:
        sh_hex = C._hex32(secret_hash, "secret_hash").hex()
    else:
        # Deterministic proposal placeholder hashlock (never uses live randomness or claims funding)
        sh_hex = hashlib.sha256(
            f"qwfork-swap-proposal-v1:{fa['ticker']}:{fb['ticker']}:{amount_btc_sats}:{initiator_pub}:{responder_pub}:{timelock_a}:{timelock_b}".encode("utf-8")
        ).hexdigest()

    htlc_swap = C.compile_swap(
        secret_hash=sh_hex,
        initiator_xonly=initiator_pub,
        responder_xonly=responder_pub,
        timelock_a=int(timelock_a),
        timelock_b=int(timelock_b),
        initiator_hrp=fa["hrp"],
        responder_hrp=fb["hrp"],
        amount_a_sats=amount_a_units,
        amount_b_sats=amount_b_units,
        timelock_mode=timelock_mode,
        script_mode=script_mode,
    )

    # Strictly construct the 3 separated facts: QuoteFact, RouteFact, CounterpartyFact
    quote_fact = QuoteFact(
        base_ticker=fa["ticker"],
        price_sats_per_unit=pa_sats,
        amount_base_units=amount_a_units,
        quote_ticker="BTC",
        source=price_source,
        timestamp=int(timestamp),
        is_fill=False,
    )
    route_fact = RouteFact(
        source_fork=fa["ticker"],
        dest_fork=fb["ticker"],
        hops=(fa["ticker"], fb["ticker"]),
        settlement_mechanism=mechanism,
        source_htlc_tier=fa["tier"]["radar_tier"],
        dest_htlc_tier=fb["tier"]["radar_tier"],
        initiator_timelock=int(timelock_a),
        responder_timelock=int(timelock_b),
        safe_confs_source=fa["safe_confs"],
        safe_confs_dest=fb["safe_confs"],
        route_type="direct_htlc",
    )
    responder_xonly_hex = C._xonly32_from_any(responder_pub, "responder_pub").hex()
    counterparty_fact = CounterpartyFact(
        pubkey_hex=responder_xonly_hex,
        role="maker",
        identity_status="unverified",
        bond_sats=0,
        vouch_sats=0,
        settlement_status="proposed",
    )
    trade_record = make_trade_record(quote_fact, route_fact, counterparty_fact)

    plan = {
        "schema": "qwfork-cross-fork-swap-plan/1",
        "ok": True,
        "swappable": True,
        "unsigned_only": True,
        "operator_key_present": False,
        "fork_a": {
            "ticker": fa["ticker"],
            "name": fa["name"],
            "hrp": fa["hrp"],
            "htlc_tier": fa["tier"]["tier"],
            "radar_tier": fa["tier"]["radar_tier"],
            "safe_confs": fa["safe_confs"],
            "anchor_bundle_hash": fa["anchor_bundle_hash"],
            "amount_units": amount_a_units,
            "price_sats_per_unit": pa_sats,
        },
        "fork_b": {
            "ticker": fb["ticker"],
            "name": fb["name"],
            "hrp": fb["hrp"],
            "htlc_tier": fb["tier"]["tier"],
            "radar_tier": fb["tier"]["radar_tier"],
            "safe_confs": fb["safe_confs"],
            "anchor_bundle_hash": fb["anchor_bundle_hash"],
            "amount_units": amount_b_units,
            "price_sats_per_unit": pb_sats,
        },
        "unit_of_account": "BTC",
        "amount_btc": f"{amount_btc_sats / COIN:.8f}",
        "amount_btc_sats": amount_btc_sats,
        "secret_hash": sh_hex,
        "secret_provided": secret_provided,
        "script_mode": script_mode,
        "htlc_swap": htlc_swap,
        "route": route_fact.to_dict(),
        "trade_record": trade_record,
        "steps": [
            f"1. Initiator locks {amount_a_units} base units on {fa['ticker']} ({mechanism}, T_a={timelock_a}, wait {fa['safe_confs']} confs).",
            f"2. Responder verifies {fa['ticker']} lock & counter-locks {amount_b_units} base units on {fb['ticker']} ({mechanism}, T_b={timelock_b} < T_a, wait {fb['safe_confs']} confs).",
            f"3. Initiator claims {fb['ticker']} HTLC by revealing 32-byte secret preimage matching {sh_hex[:16]}..",
            f"4. Responder extracts secret from {fb['ticker']} claim witness and claims {fa['ticker']} HTLC before T_a.",
            f"5. Timeout safety: if responder ghosts, initiator reclaims {fa['ticker']} after T_a; responder reclaims {fb['ticker']} after T_b.",
        ],
    }
    plan["plan_hash"] = C.canonical_hash(plan)
    return plan
