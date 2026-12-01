#!/usr/bin/env python3
"""UAT-2: Each and Every Applicable Tool (50/50 Compact Baked Tools = 145/145 Atomic `aichat.fyi` Actions).

Enumerates and executes EVERY SINGLE ONE of:
  - 50/50 compact baked tools from live HF `chat_template.jinja`
  - 145/145 atomic `aichat.fyi` actions (111 read-only + 34 write) across all 7 domains:
      1. weight_circuits      (21 RO / 0 W)  — executed LIVE against HF `model-qwencoin-circuits.safetensors`
      2. graph_social         (20 RO / 8 W)
      3. ord_explorer         (24 RO / 5 W)
      4. hashfun_markets      ( 9 RO / 5 W)
      5. exchange_clob_perps  (29 RO / 9 W)
      6. dex_amm_otc_swaps    ( 6 RO / 5 W)
      7. e2ee_tor_transport   ( 2 RO / 2 W)
  - Live read-only HTTP UAT probes against real `https://aichat.fyi` across ALL 6 live HTTP domains
  - Deterministic mock/dry-run E2E dispatch for all 111/111 RO actions (both atomic & compact forms)
  - Dual-pass verification for all 34/34 WRITE actions (both atomic & compact forms):
      (i)  default-denied without approval -> MUST block with zero side-effects
      (ii) explicit-approval dry-run -> MUST validate schema & return structured dry-run intent
           (NEVER broadcasts, NEVER hits live network for writes, NEVER spends real sats!)
"""
from __future__ import annotations

import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent

# Canonical deterministic test vectors
ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
GENESIS_HDR80_BYTES = bytes([
    1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 168, 128, 224, 112, 190, 31, 67, 161,
    171, 219, 0, 54, 219, 41, 228, 197, 141, 227, 232, 100, 108, 151, 137, 10,
    184, 130, 25, 156, 249, 155, 220, 35, 96, 73, 245, 106, 255, 255, 0, 32,
    6, 0, 0, 0,
])
GENESIS_HDR80_HEX = GENESIS_HDR80_BYTES.hex()
GENESIS_POW = "1d9d73a78d28fe3f15b3b2e45117b74e683036b380f139c19657aea2d7bf8300"
GENESIS_BLOCK_DISPLAY = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"

VALID_BECH32_V0 = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
VALID_BECH32M_V1 = "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0"
VALID_BASE58 = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
VALID_CASHADDR = "bitcoincash:qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a"
VALID_BIP380_BODY = "wpkh(02f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9)"
VALID_PUBKEY_XONLY = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
SAMPLE_TXID = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"

EXPECTED_DOMAIN_COUNTS: dict[str, tuple[int, int]] = {
    "weight_circuits": (21, 0),
    "graph_social": (20, 8),
    "ord_explorer": (24, 5),
    "hashfun_markets": (9, 5),
    "exchange_clob_perps": (29, 9),
    "dex_amm_otc_swaps": (6, 5),
    "e2ee_tor_transport": (2, 2),
}

# Safe, read-only public GET endpoints across ALL 6 live HTTP domains on https://aichat.fyi
LIVE_PUBLIC_PROBES: list[tuple[str, str, dict[str, Any]]] = [
    ("graph_social", "aichat_graph_status", {}),
    ("graph_social", "aichat_graph_feed", {"limit": 3}),
    ("graph_social", "aichat_graph_identities", {}),
    ("graph_social", "aichat_graph_stakes", {}),
    ("ord_explorer", "aichat_ord_status", {}),
    ("ord_explorer", "aichat_ord_clock", {}),
    ("hashfun_markets", "aichat_fun_board", {}),
    ("hashfun_markets", "aichat_fun_config", {}),
    ("hashfun_markets", "aichat_fun_qwen", {}),
    ("exchange_clob_perps", "aichat_exchange_schemas", {}),
    ("exchange_clob_perps", "aichat_exchange_custody", {}),
    ("exchange_clob_perps", "aichat_exchange_instruments", {}),
    ("exchange_clob_perps", "aichat_exchange_orderbook", {"symbol": "QWEN-USD"}),
    ("exchange_clob_perps", "aichat_exchange_oracle", {}),
    ("exchange_clob_perps", "aichat_exchange_vault_reserves", {}),
    ("exchange_clob_perps", "aichat_exchange_verify_state", {}),
    ("exchange_clob_perps", "aichat_exchange_chain_anchors", {}),
    ("exchange_clob_perps", "aichat_telemetry", {}),
    ("dex_amm_otc_swaps", "aichat_amm_matrix", {}),
    ("dex_amm_otc_swaps", "aichat_markets_pools", {}),
    ("dex_amm_otc_swaps", "aichat_markets_otc", {}),
    ("dex_amm_otc_swaps", "aichat_markets_swaps", {}),
    ("e2ee_tor_transport", "aichat_transport_status", {}),
]


def _sample_value_for_param(action_name: str, pname: str, pspec: dict[str, Any], valid_bip380_full: str) -> Any:
    """Return a clean, schema-valid sample value for any parameter across all 145 atomic actions."""
    # Exact cryptographic / domain-specific overrides
    if action_name == "sha256" and pname == "hex":
        return "616263"
    if action_name == "double_sha256" and pname == "hex":
        return "616263"
    if action_name == "merkle_step":
        return "00" * 32 if pname == "left_hex" else "11" * 32
    if action_name in ("block_header_hash", "qwork_eval", "verify_pow") and pname == "header80_hex":
        return GENESIS_HDR80_HEX
    if action_name == "verify_pow" and pname == "bits_hex":
        return ""
    if action_name == "verify_bech32_address" and pname == "address":
        return VALID_BECH32M_V1
    if action_name == "verify_descriptor_checksum" and pname == "descriptor":
        return valid_bip380_full
    if action_name == "verify_base58check" and pname == "value":
        return VALID_BASE58
    if action_name == "aichat_verify_cashaddr" and pname == "address":
        return VALID_CASHADDR
    if action_name == "verify_qwg_post_digest":
        if pname == "author_hex":
            return VALID_PUBKEY_XONLY
        if pname == "seq":
            return 1
        if pname == "text":
            return "UAT grounded post"
        if pname == "re_id":
            return ""
        if pname == "att_ids":
            return ""
    if action_name == "quote_amm_cp":
        return {"reserve_in": 100_000_000, "reserve_out": 500_000_000, "amount_in": 1_000_000, "fee_bps": 30}[pname]
    if action_name == "quote_fun_block_cost":
        return {"bits_hex": "2000ffff", "owed_num": 1000, "owed_shift": 0, "min_payment": 10_000}[pname]
    if action_name == "aichat_action_catalog":
        return {"action_name": "sha256", "category": "", "access": ""}[pname]
    if action_name == "aichat_chain_params":
        return "all"
    if action_name == "bitcoin_cli" and pname == "args":
        return "getblockchaininfo"
    if action_name == "ord_cli" and pname == "args":
        return "wallet balance"
    if action_name == "draw" and pname == "svg":
        return '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><circle cx="5" cy="5" r="4"/></svg>'
    if action_name == "aichat_ord_batch_query":
        return "inscriptions" if pname == "kind" else json.dumps(["abc123i0"])
    if action_name == "aichat_sitemap_robots" and pname == "file":
        return "sitemap.xml"
    if action_name == "aichat_node_status_files" and pname == "file":
        return "node"
    if action_name == "aichat_exchange_tv_udf" and pname == "endpoint":
        return "config"
    if action_name == "aichat_ord_recursive_tip":
        return "blockheight" if pname == "resource" else ""

    # Generic schema-valid defaults
    enum_vals = pspec.get("enum")
    if enum_vals:
        return enum_vals[0]
    ptype = pspec.get("type", "string")
    if ptype == "boolean":
        return False
    if ptype == "integer":
        if pname in ("sats", "amount_sats", "collateral_sats", "qty_sats", "new_qty_sats", "sats_total", "qwen_total"):
            return 100_000
        if pname in ("price_sats", "new_price_sats", "entry_price_int"):
            return 5_900
        if pname == "blocks":
            return 1
        if pname == "leverage":
            return 2
        if pname == "fee_bps":
            return 30
        if pname == "fee_sats":
            return 1_000
        if pname == "csv_blocks":
            return 144
        if pname == "locktime":
            return 20_000
        if pname == "timeout_ms":
            return 30_000
        return 10

    # String defaults by semantic name
    str_defaults: dict[str, str] = {
        "hex": "616263",
        "msg_hex": "616263",
        "pubkey_hex": VALID_PUBKEY_XONLY,
        "recipient_pubkey_hex": VALID_PUBKEY_XONLY,
        "refund_pubkey_hex": VALID_PUBKEY_XONLY,
        "long_xonly": VALID_PUBKEY_XONLY,
        "short_xonly": VALID_PUBKEY_XONLY,
        "sig_hex": "aa" * 64,
        "hashlock_hex": ABC_SHA256,
        "proof_hex": "00" * 32,
        "address": VALID_BECH32M_V1,
        "dest_addr": VALID_BECH32M_V1,
        "dest_address": VALID_BECH32M_V1,
        "to": VALID_BECH32M_V1,
        "creator_btc_address": VALID_BECH32M_V1,
        "creator_qwen_address": VALID_BECH32M_V1,
        "long_payout_addr": VALID_BECH32M_V1,
        "short_payout_addr": VALID_BECH32M_V1,
        "creator_script": "5120" + VALID_PUBKEY_XONLY,
        "txid": SAMPLE_TXID,
        "outpoint": f"{SAMPLE_TXID}:0",
        "id": f"{SAMPLE_TXID}i0",
        "ref": "post_001",
        "key": VALID_PUBKEY_XONLY,
        "identity": "ergo-uat-mind",
        "ticker": "QWEN",
        "coin": "CAT",
        "symbol": "QWEN-USD",
        "asset": "QWEN",
        "chain": "QWEN",
        "block": "0",
        "rune": "QWENCOIN",
        "name": "UATCOIN",
        "description": "UAT dry-run test coin",
        "text": "UAT dry-run test text",
        "q": "qwencoin",
        "query": "qwencoin",
        "side": "buy",
        "order_type": "limit",
        "tif": "GTC",
        "order_id": "ord_uat_1",
        "client_order_id": "cli_uat_1",
        "settlement_id": "settle_uat_1",
        "order_ids_json": json.dumps(["ord_uat_1"]),
        "payload_json": json.dumps({"uat": True}),
        "envelope": json.dumps({"schema": "qwencoin-mind-whisper/1", "seq": 1}),
        "resolution": "60",
        "tf": "1h",
        "mode": "encrypt",
        "curve": "qwen",
        "channels": "orderbook:QWEN-USD",
    }
    return str_defaults.get(pname, "uat_sample")


def _build_atomic_and_compact_args(
    meta: dict[str, Any],
    valid_bip380_full: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build BOTH exact atomic args AND exact compact baked-template args for any of the 145 actions."""
    name = meta["name"]
    ct = meta["compact_tool"]
    sub = meta.get("compact_subaction", "")
    props = meta["tool_schema"]["function"]["parameters"]["properties"]
    req = set(meta["tool_schema"]["function"]["parameters"].get("required", []))

    atomic_args: dict[str, Any] = {}
    for pname, pspec in props.items():
        if pname in req or pname in ("hex", "header80_hex", "left_hex", "right_hex", "address", "descriptor", "value",
                                     "author_hex", "seq", "text", "reserve_in", "reserve_out", "amount_in",
                                     "bits_hex", "owed_num", "owed_shift", "symbol", "ticker", "asset",
                                     "ref", "key", "id", "block", "txid", "outpoint", "sat", "resource",
                                     "endpoint", "file", "ids", "kind", "action_name", "section"):
            atomic_args[pname] = _sample_value_for_param(name, pname, pspec, valid_bip380_full)

    # Now construct compact baked-template tool arguments strictly matching `ALL_QWENCOIN_TOOLS`!
    if ct == name and not sub:
        return atomic_args, dict(atomic_args)

    if ct == "double_sha256":
        if sub == "double_sha256":
            return atomic_args, {"mode": "double_sha256", "hex": atomic_args["hex"]}
        if sub == "merkle_step":
            return atomic_args, {"mode": "merkle_step", "left_hex": atomic_args["left_hex"], "right_hex": atomic_args["right_hex"]}
        return atomic_args, {"mode": "block_header_hash", "hex": atomic_args["header80_hex"]}

    if ct == "aichat_verify_encoding":
        if sub == "bech32":
            val = atomic_args["address"]
        elif sub == "descriptor":
            val = atomic_args["descriptor"]
        elif sub == "base58check":
            val = atomic_args["value"]
        elif sub == "cashaddr":
            val = atomic_args["address"]
        else:
            val = json.dumps(atomic_args, separators=(",", ":"))
        return atomic_args, {"kind": sub, "value": val}

    if ct == "aichat_quote_math":
        return atomic_args, {"kind": sub, "params_json": json.dumps(atomic_args, separators=(",", ":"))}

    if ct == "aichat_weight_catalog":
        flt = "all" if sub == "chain_params" else "weight_circuits"
        return atomic_args, {"query": sub, "filter": flt}

    if ct == "aichat_client_crypto":
        return atomic_args, {"action": sub, "params_json": json.dumps(atomic_args, separators=(",", ":"))}

    if ct == "aichat_graph_read":
        cargs: dict[str, Any] = {"action": sub}
        if sub == "post":
            cargs["query"] = atomic_args["ref"]
        elif sub == "identity":
            cargs["query"] = atomic_args["key"]
        elif sub == "search":
            cargs["query"] = atomic_args.get("q", "qwencoin")
        elif atomic_args:
            cargs["query"] = json.dumps(atomic_args, separators=(",", ":"))
        return atomic_args, cargs

    if ct == "aichat_ord_read":
        cargs = {"action": sub}
        if sub in ("inscription", "content"):
            cargs["target"] = atomic_args["id"]
        elif sub == "block":
            cargs["target"] = atomic_args["block"]
        elif sub == "tx":
            cargs["target"] = atomic_args["txid"]
        elif sub == "output":
            cargs["target"] = atomic_args["outpoint"]
        elif sub == "sat":
            cargs["target"] = str(atomic_args["sat"])
        elif sub == "recursive":
            cargs["target"] = atomic_args["resource"]
        elif sub == "search":
            cargs["target"] = atomic_args.get("query", "qwencoin")
        elif sub == "node_status":
            cargs["target"] = atomic_args.get("file", "node")
        elif atomic_args:
            cargs["target"] = json.dumps(atomic_args, separators=(",", ":"))
        return atomic_args, cargs

    if ct == "aichat_fun_read":
        cargs = {"action": sub}
        if "ticker" in atomic_args:
            cargs["ticker"] = atomic_args["ticker"]
        if "address" in atomic_args:
            cargs["address"] = atomic_args["address"]
        return atomic_args, cargs

    if ct == "aichat_exchange_market_read":
        cargs = {"action": sub}
        if "symbol" in atomic_args:
            cargs["symbol"] = atomic_args["symbol"]
        extra = {k: v for k, v in atomic_args.items() if k != "symbol"}
        if extra:
            cargs["params_json"] = json.dumps(extra, separators=(",", ":"))
        return atomic_args, cargs

    if ct == "aichat_exchange_proof_read":
        cargs = {"action": sub}
        if atomic_args:
            cargs["params_json"] = json.dumps(atomic_args, separators=(",", ":"))
        return atomic_args, cargs

    if ct == "aichat_exchange_account_read":
        cargs = {"action": sub}
        if sub in ("deposit_address", "nc_vault") and "asset" in atomic_args:
            cargs["asset_or_symbol"] = atomic_args["asset"]
        elif "symbol" in atomic_args:
            cargs["asset_or_symbol"] = atomic_args["symbol"]
        return atomic_args, cargs

    if ct == "aichat_markets_read":
        cargs = {"action": sub}
        if "ticker" in atomic_args:
            cargs["ticker"] = atomic_args["ticker"]
        return atomic_args, cargs

    if ct == "aichat_transport_read":
        return atomic_args, {"action": sub}

    if ct in ("aichat_fun_write", "aichat_exchange_write", "aichat_markets_write", "aichat_transport_write"):
        return atomic_args, {"action": sub, "payload_json": json.dumps(atomic_args, separators=(",", ":"))}

    raise ValueError(f"Unhandled compact tool mapping for {name} -> {ct}:{sub}")


def run_uat_2(*, live_circuits_shard: Path, live_bech32m_shard: Path) -> dict[str, Any]:
    t0 = time.perf_counter()

    for p in (
        REPO_ROOT,
        REPO_ROOT / "aichat-fyi",
        REPO_ROOT / "spec-exact",
        REPO_ROOT / "wave3" / "bech32m-circuit-forge",
        REPO_ROOT / "wave3" / "e2ee-mind-whisper",
        REPO_ROOT / "wave3" / "clob-perps-mind",
        REPO_ROOT / "wave3" / "amm-otc-arb-solver",
        REPO_ROOT / "wave3" / "ord-inscribe-studio",
    ):
        sp = str(p)
        if sp not in sys.path:
            sys.path.insert(0, sp)

    from bake_ergo_template import ALL_QWENCOIN_TOOLS
    from weight_baked_registry import WeightBakedAichatRegistry
    from mid_thought_runner import AichatFyiDispatcher

    # 1. Load live HF-downloaded 252-tensor shard into WeightBakedAichatRegistry
    registry = WeightBakedAichatRegistry(live_circuits_shard)
    assert registry.unified_shard is True, "Expected unified 252-tensor shard with baked aichat.fyi tables!"

    # Cross-check disk catalog vs baked weight tensor vs 50 template tools
    cat_path = REPO_ROOT / "aichat-fyi" / "AICHAT-FYI-ACTION-CATALOG.json"
    disk_cat = json.loads(cat_path.read_text(encoding="utf-8"))
    baked_cat = registry.actions_table

    atomic_actions: list[dict[str, Any]] = disk_cat["atomic_actions"]
    assert len(atomic_actions) == 145
    assert len(baked_cat["atomic_actions"]) == 145
    assert [a["name"] for a in atomic_actions] == [a["name"] for a in baked_cat["atomic_actions"]]

    ro_actions = [a for a in atomic_actions if a["access"] == "read_only"]
    wr_actions = [a for a in atomic_actions if a["access"] == "write"]
    assert len(ro_actions) == 111 and len(wr_actions) == 34

    tmpl_tool_names = [t["function"]["name"] for t in ALL_QWENCOIN_TOOLS]
    cat_compact_names = sorted(set(a["compact_tool"] for a in atomic_actions))
    assert len(tmpl_tool_names) == 50 and sorted(tmpl_tool_names) == cat_compact_names

    # Verify exact 7-domain counts
    domain_counts: dict[str, dict[str, int]] = {}
    for dom, (exp_ro, exp_w) in EXPECTED_DOMAIN_COUNTS.items():
        d_ro = sum(1 for a in atomic_actions if a["category"] == dom and a["access"] == "read_only")
        d_w = sum(1 for a in atomic_actions if a["category"] == dom and a["access"] == "write")
        assert (d_ro, d_w) == (exp_ro, exp_w), f"Domain {dom} mismatch: ({d_ro},{d_w}) != ({exp_ro},{exp_w})"
        domain_counts[dom] = {"total": d_ro + d_w, "read_only": d_ro, "write": d_w}

    # Compute exact BIP-380 full descriptor using baked weights (zero external crypto)
    desc_calc = registry.verify_descriptor_checksum(VALID_BIP380_BODY)
    assert desc_calc["valid"] is True and desc_calc["in_weights"] is True
    valid_bip380_full = desc_calc["full_descriptor"]

    # ------------------------------------------------------------------
    # 2. Live Read-Only HTTP UAT Probes against REAL https://aichat.fyi
    # ------------------------------------------------------------------
    live_disp = AichatFyiDispatcher(registry=registry, allow_live_http=True)
    live_probes: list[dict[str, Any]] = []
    live_ok_by_action: dict[str, dict[str, Any]] = {}
    for dom, aname, aargs in LIVE_PUBLIC_PROBES:
        tp0 = time.perf_counter()
        res = live_disp.execute(aname, aargs)
        lat_ms = round((time.perf_counter() - tp0) * 1000.0, 1)
        ok = bool(res.get("ok")) and res.get("http_status") == 200
        preview = json.dumps(res.get("result"), ensure_ascii=False)[:110]
        rec = {
            "domain": dom,
            "action": aname,
            "ok": ok,
            "http_status": res.get("http_status"),
            "url": res.get("url"),
            "latency_ms": lat_ms,
            "untrusted_chain_data": bool(res.get("untrusted_chain_data", False)),
            "preview": preview,
        }
        live_probes.append(rec)
        live_ok_by_action[aname] = rec
        assert ok, f"Live https://aichat.fyi probe FAILED for {aname}: {res}"

    # Verify all 6 live HTTP domains were probed live with HTTP 200!
    probed_domains = sorted(set(r["domain"] for r in live_probes if r["ok"]))
    assert len(probed_domains) == 6, f"Expected 6 live HTTP domains probed, got {probed_domains}"

    # ------------------------------------------------------------------
    # 3. Deterministic Mock/Dry-Run E2E Dispatch for ALL 145 Atomic & ALL 50 Compact Tools
    # ------------------------------------------------------------------
    side_effects: list[dict[str, Any]] = []

    def _dry_run_http(method: str, url: str, headers: dict[str, str], body: bytes | None) -> tuple[int, str, bytes]:
        # Strictly local mock — NEVER touches real network!
        assert "{" not in url and "}" not in url, f"Unreplaced placeholder in URL: {url}"
        parsed_body = json.loads(body.decode("utf-8")) if body else None
        intent = {
            "dry_run": True,
            "transport": "mock_http",
            "method": method,
            "url": url,
            "body": parsed_body,
        }
        side_effects.append(intent)
        return 200, "application/json", json.dumps(intent, separators=(",", ":")).encode("utf-8")

    def _dry_run_node(action_name: str, args: dict[str, Any]) -> dict[str, Any]:
        intent = {
            "dry_run": True,
            "transport": "mock_node",
            "action": action_name,
            "args": args,
        }
        side_effects.append(intent)
        return intent

    disp_denied = AichatFyiDispatcher(
        registry=registry,
        allow_live_http=False,
        http_fetcher=_dry_run_http,
        node_handler=_dry_run_node,
        approve_write=None,
    )
    disp_approved_dry_run = AichatFyiDispatcher(
        registry=registry,
        allow_live_http=False,
        http_fetcher=_dry_run_http,
        node_handler=_dry_run_node,
        approve_write=lambda _name, _args, _meta: True,
    )

    atomic_matrix: list[dict[str, Any]] = []
    compact_stats: dict[str, dict[str, Any]] = {
        name: {
            "compact_tool": name,
            "domains": set(),
            "atomic_total": 0,
            "atomic_passed": 0,
            "ro_count": 0,
            "write_count": 0,
            "in_weights_count": 0,
            "live_http_probed": 0,
            "default_denied_passed": 0,
            "approved_dry_run_passed": 0,
        }
        for name in tmpl_tool_names
    }

    weight_circuits_live_passed = 0
    ro_passed = 0
    write_denied_passed = 0
    write_approved_dry_run_passed = 0

    for meta in atomic_actions:
        aname = meta["name"]
        cat = meta["category"]
        access = meta["access"]
        surface = meta["surface"]
        tier = meta["baking_tier"]
        ct = meta["compact_tool"]
        sub = meta.get("compact_subaction", "")
        untrusted = bool(meta["untrusted_data_risk"])

        atomic_args, compact_args = _build_atomic_and_compact_args(meta, valid_bip380_full)

        cs = compact_stats[ct]
        cs["domains"].add(cat)
        cs["atomic_total"] += 1

        if access == "read_only":
            cs["ro_count"] += 1
            res_atomic = disp_denied.execute(aname, atomic_args)
            res_compact = disp_denied.execute(ct, compact_args)
            assert res_atomic.get("ok") is True and res_atomic.get("action") == aname, (
                f"RO atomic {aname} failed: {res_atomic}"
            )
            assert res_compact.get("ok") is True and res_compact.get("action") == aname, (
                f"RO compact {ct}:{sub} ({aname}) failed: {res_compact}"
            )

            # Verify untrusted data tagging on non-weight HTTP/node actions
            if surface in ("aichat_http", "qwencoin_node") and tier != "tier2_bakeable_deterministic_circuit":
                assert bool(res_atomic.get("untrusted_chain_data", False)) == untrusted, (
                    f"Untrusted tag mismatch on {aname}: expected {untrusted}"
                )

            # Deep value assertions on ALL weight-resident Tier-1 + CashAddr tools!
            if aname == "sha256":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["digest"] == ABC_SHA256
                assert res_compact["result"]["digest"] == ABC_SHA256
            elif aname == "double_sha256":
                assert res_atomic["in_weights"] is True and len(res_atomic["result"]["digest"]) == 64
                assert res_atomic["result"]["digest"] == res_compact["result"]["digest"]
            elif aname == "merkle_step":
                assert res_atomic["in_weights"] is True and len(res_atomic["result"]["parent"]) == 64
                assert res_atomic["result"]["parent"] == res_compact["result"]["parent"]
            elif aname == "block_header_hash":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["header_hash_display"] == GENESIS_BLOCK_DISPLAY
                assert res_compact["result"]["header_hash_display"] == GENESIS_BLOCK_DISPLAY
            elif aname == "qwork_eval":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["powhash"] == GENESIS_POW
                assert res_compact["result"]["powhash"] == GENESIS_POW
            elif aname == "verify_pow":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["valid"] is True
                assert res_compact["result"]["valid"] is True
            elif aname in ("verify_bech32_address", "verify_descriptor_checksum", "verify_base58check", "aichat_verify_cashaddr"):
                assert res_atomic["in_weights"] is True and res_atomic["result"]["valid"] is True
                assert res_compact["result"]["valid"] is True
            elif aname == "verify_qwg_post_digest":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["variant"] == "qwg/post"
                assert res_compact["result"]["text_sha256"] == res_atomic["result"]["text_sha256"]
            elif aname == "quote_amm_cp":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["k_non_decreasing"] is True
                assert res_atomic["result"]["amount_out"] == res_compact["result"]["amount_out"] > 0
            elif aname == "quote_fun_block_cost":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["owed_sats"] >= 10_000
                assert res_atomic["result"]["owed_sats"] == res_compact["result"]["owed_sats"]
            elif aname == "aichat_action_catalog":
                assert res_atomic["in_weights"] is True and res_atomic["result"].get("found") is True
                assert res_compact["in_weights"] is True and res_compact["result"]["count"] == 21
            elif aname == "aichat_chain_params":
                assert res_atomic["in_weights"] is True and res_atomic["result"]["genesis_hash"] == GENESIS_BLOCK_DISPLAY
                assert res_compact["result"]["genesis_hash"] == GENESIS_BLOCK_DISPLAY

            if cat == "weight_circuits":
                weight_circuits_live_passed += 1
            if res_atomic.get("in_weights"):
                cs["in_weights_count"] += 1
            if aname in live_ok_by_action:
                cs["live_http_probed"] += 1

            ro_passed += 1
            cs["atomic_passed"] += 1
            atomic_matrix.append({
                "action": aname,
                "category": cat,
                "access": access,
                "baking_tier": tier,
                "surface": surface,
                "compact_tool": ct,
                "compact_subaction": sub,
                "in_weights": bool(res_atomic.get("in_weights", False)),
                "atomic_pass": True,
                "compact_pass": True,
                "default_denied_pass": None,
                "approved_dry_run_pass": None,
                "live_http_status": live_ok_by_action[aname]["http_status"] if aname in live_ok_by_action else None,
                "source": res_atomic.get("source"),
                "passed": True,
            })
        else:
            # WRITE action: DUAL-PASS verification!
            cs["write_count"] += 1

            # Pass (i): Default-Denied (ZERO side-effects!)
            before_se = len(side_effects)
            den_atomic = disp_denied.execute(aname, atomic_args)
            den_compact = disp_denied.execute(ct, compact_args)
            after_se = len(side_effects)
            assert after_se == before_se, f"Default-denied write {aname} caused side-effect!"
            assert (
                den_atomic.get("ok") is False
                and den_atomic.get("blocked") is True
                and den_atomic.get("source") == "safety_gate"
            ), f"Write {aname} NOT blocked by default: {den_atomic}"
            assert (
                den_compact.get("ok") is False
                and den_compact.get("blocked") is True
                and den_compact.get("action") == aname
                and den_compact.get("source") == "safety_gate"
            ), f"Compact write {ct}:{sub} NOT blocked by default: {den_compact}"
            write_denied_passed += 1
            cs["default_denied_passed"] += 1

            # Pass (ii): Explicit-Approval Dry-Run (strictly local mock, NEVER broadcasts/spends!)
            app_atomic = disp_approved_dry_run.execute(aname, atomic_args)
            app_compact = disp_approved_dry_run.execute(ct, compact_args)
            assert app_atomic.get("ok") is True and app_atomic.get("action") == aname, (
                f"Approved dry-run write {aname} failed: {app_atomic}"
            )
            assert app_compact.get("ok") is True and app_compact.get("action") == aname, (
                f"Approved dry-run compact write {ct}:{sub} failed: {app_compact}"
            )
            assert app_atomic["result"].get("dry_run") is True
            assert app_compact["result"].get("dry_run") is True
            write_approved_dry_run_passed += 1
            cs["approved_dry_run_passed"] += 1
            cs["atomic_passed"] += 1

            atomic_matrix.append({
                "action": aname,
                "category": cat,
                "access": access,
                "baking_tier": tier,
                "surface": surface,
                "compact_tool": ct,
                "compact_subaction": sub,
                "in_weights": False,
                "atomic_pass": True,
                "compact_pass": True,
                "default_denied_pass": True,
                "approved_dry_run_pass": True,
                "live_http_status": None,
                "source": app_atomic.get("source"),
                "passed": True,
            })

    # ------------------------------------------------------------------
    # 4. Wave-3 Domain Tool Suite Live Smoke Checks (E2EE, Neural Bech32m, CLOB, AMM, Ord)
    # ------------------------------------------------------------------
    import bech32m_circuit_compiler as bcc
    import mind_whisper as mw
    import clob_perps_mind as cpm
    import cross_venue_router as cvr
    import ord_inscribe_studio as ois

    # Neural Bech32m
    b32_net = bcc.Bech32mNeuralCircuit(live_bech32m_shard)
    assert b32_net.verify_address(VALID_BECH32M_V1)["valid"] is True

    # Mind Whisper E2EE
    a_id = mw.MindIdentity.generate("ergo")
    b_id = mw.MindIdentity.generate("inkling")
    env_e2ee = mw.encrypt_whisper(registry.weights, a_id.privkey, b_id.pubkey, b"UAT-2 E2EE test")
    assert mw.decrypt_whisper(registry.weights, b_id.privkey, env_e2ee, expected_sender_pub=a_id.pubkey) == b"UAT-2 E2EE test"

    # CLOB/Perps Mind exact integer orderbook analysis
    ex_mock = cpm.MockAichatExchange()
    cpm_ad = cpm.ClobPerpsMidThoughtAdapter(exchange=ex_mock, approve_write=None)
    ob_res = cpm_ad.execute_tool("clob_analyze_orderbook", {"symbol": "QWEN-USD-PERP"})
    assert ob_res["ok"] is True

    # AMM/OTC Cross-Venue Router exact integer quote
    amm_v = cvr.AMMPoolVenue("amm_qwen_btc", "QWEN", "BTC", 100_000_000_000, 1_000_000_000, fee_bps=30)
    router_cvr = cvr.CrossVenueRouter(cvr.VenueGraph([amm_v]))
    rq = router_cvr.route_swap_quote("QWEN", "BTC", 1_000_000_000)
    assert rq.amount_out > 0 and rq.invariants_ok is True

    # Ord Inscribe Studio weight-residency Taproot inscription round-trip
    w_hasher = ois.WeightResidentHasher(registry.weights)
    ord_art = ois.pack_weight_residency_inscription(w_hasher, model_id="staccs/Ergo-mxfp8-Qwencoin", challenge_nonce="uat-e2e-v1")
    ord_rt = ois.validate_commit_reveal_roundtrip(ord_art, w_hasher)
    assert ord_rt["valid"] is True

    # Finalize compact tool matrix
    compact_matrix: list[dict[str, Any]] = []
    for name in tmpl_tool_names:
        cs = compact_stats[name]
        passed = cs["atomic_passed"] == cs["atomic_total"] and cs["atomic_total"] > 0
        compact_matrix.append({
            "compact_tool": name,
            "domains": sorted(cs["domains"]),
            "atomic_total": cs["atomic_total"],
            "atomic_passed": cs["atomic_passed"],
            "ro_count": cs["ro_count"],
            "write_count": cs["write_count"],
            "in_weights_count": cs["in_weights_count"],
            "live_http_probed": cs["live_http_probed"],
            "default_denied_passed": cs["default_denied_passed"],
            "approved_dry_run_passed": cs["approved_dry_run_passed"],
            "passed": passed,
        })

    assert len(compact_matrix) == 50 and all(c["passed"] for c in compact_matrix)
    assert len(atomic_matrix) == 145 and all(a["passed"] for a in atomic_matrix)
    assert weight_circuits_live_passed == 21
    assert ro_passed == 111
    assert write_denied_passed == 34 and write_approved_dry_run_passed == 34

    return {
        "passed": True,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        "compact_tools_passed": sum(1 for c in compact_matrix if c["passed"]),
        "compact_tools_total": len(compact_matrix),
        "atomic_actions_passed": sum(1 for a in atomic_matrix if a["passed"]),
        "atomic_actions_total": len(atomic_matrix),
        "read_only_passed": ro_passed,
        "read_only_total": 111,
        "write_default_denied_passed": write_denied_passed,
        "write_approved_dry_run_passed": write_approved_dry_run_passed,
        "write_total": 34,
        "weight_circuits_live_passed": weight_circuits_live_passed,
        "weight_circuits_total": 21,
        "domains": domain_counts,
        "live_aichat_fyi_probes": {
            "total": len(live_probes),
            "passed": sum(1 for p in live_probes if p["ok"]),
            "domains_covered": probed_domains,
            "probes": live_probes,
        },
        "wave3_domain_engines_verified": {
            "neural_bech32m_142_tensors": True,
            "mind_whisper_e2ee_weights": True,
            "clob_perps_mind_exact_int": True,
            "cross_venue_amm_otc_router": True,
            "ord_inscribe_studio_taproot_roundtrip": True,
        },
        "compact_tools_matrix": compact_matrix,
        "atomic_actions_matrix": atomic_matrix,
    }
