#!/usr/bin/env python3
"""OpenRouter-compatible hosted gateway (/v1 + WS /v1/stream + outbound worker pool + web funnel).

Works both standalone (`create_hosted_gateway`) and mounted inside `tools/web.py` on a single port.
"""
from __future__ import annotations

import argparse
import hmac
import ipaddress
import json
import os
import re
import select
import sys
import tempfile
import time
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .billing import (
    DELEGATION_SUPPORTED_ALGS,
    DELEGATION_TOKEN_PREFIX,
    DEFAULT_BASE_POW_BITS,
    DEFAULT_ELYSIUM_CHAIN_ID,
    DEFAULT_SPOT_SATS,
    FREE_TIER_MAX_TOKENS,
    NOFLOWERS_FEE_SPLITTER,
    NOFLOWERS_POOL_ID,
    NOFLOWERS_TOKEN_ADDRESS,
    AdaptivePoWGate,
    ElysiumPaidDoor,
    LightningInvoiceBackend,
    PaymentLedger,
    build_402_payload,
    estimate_completion_tokens_from_text,
    estimate_prompt_tokens,
    extract_bearer_qwc_key,
    pricing_table_dict,
)
from .canary import CanaryConfig
from .catalog import HERO_TIERS, ModelTierSpec, list_nontraditional_rails
from .peer_gossip import (
    DEFAULT_PEER_TTL_S,
    DEFAULT_PROBE_INTERVAL_S,
    PeerGossipRegistry,
)
from .web_pages import (
    DEFAULT_HYPE_CA,
    DEFAULT_HYPE_MARKET_URL,
    render_buzz_html,
    render_home_html,
    render_lab_html,
    render_rails_html,
    render_run_sh,
    resolve_hype_link,
)
from .worker_auth import QWENCOIN_GENESIS_HASH, WorkerBip340Verifier, extract_worker_pubkey, load_worker_pubkeys
from .worker_pool import WorkerPool
from .ws_proto import WSConnection, WebSocketClosed, accept_websocket_handshake

CORS_ALLOW_HEADERS = (
    "Accept, Content-Type, Authorization, Idempotency-Key, X-API-KEY, X-API-EXPIRES, X-API-NONCE, X-API-SIGNATURE, "
    "X-Qwencoin-Work, X-Aichat-Preimage, X-Aichat-Elysium-Tx, X-Payment-Token, X-Aichat-Payment-Token, "
    "X-Aichat-Mode, X-Aichat-Max-Sats, X-Aichat-Approval-Id, X-Admin-Token"
)
CORS_EXPOSE_HEADERS = (
    "WWW-Authenticate, X-Payment-Required, X-Qwencoin-HF-Repo, X-Qwencoin-Run-Local, "
    "X-Aichat-Rail, X-Aichat-Cost-Sats, X-Aichat-Balance-Sats, X-Aichat-Reserved-Sats, "
    "X-Aichat-Refunded-Sats, X-Aichat-Receipt-Id, X-Aichat-Tx-Hash, X-Aichat-Hedged, "
    "X-Aichat-Budget-Remaining-Sats, X-Aichat-Delegation-Id"
)
GATEWAY_HTML_CSP = (
    "default-src 'self'; style-src 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' ws: wss: https://huggingface.co http://127.0.0.1:*; "
    "base-uri 'none'; form-action 'self'"
)


def _default_catalog() -> dict[str, ModelTierSpec]:
    return {t.repo_id: t for t in HERO_TIERS}


class HostedGatewayApp:
    def __init__(
        self,
        *,
        db_path: Path | None = None,
        public_base_url: str = "https://aichat.fyi",
        base_pow_bits: int = DEFAULT_BASE_POW_BITS,
        spot_sats: int = DEFAULT_SPOT_SATS,
        http_upstreams: dict[str, str] | None = None,
        allow_test_settle: bool = False,
        worker_token: str | None = None,
        worker_pubkeys: set[str] | list[str] | None = None,
        worker_pubkeys_path: Path | None = None,
        allow_unauthenticated_workers: bool | None = None,
        community_workers_enabled: bool | None = None,
        community_max_workers: int | None = None,
        canary_config: CanaryConfig | None = None,
        hedge_ttft_ms: float | None = None,
        worker_share_bps: int | None = None,
        ln_backend: LightningInvoiceBackend | None = None,
        elysium_door: ElysiumPaidDoor | None = None,
        peers_provider: Callable[[], dict[str, Any]] | None = None,
        peer_registry: PeerGossipRegistry | None = None,
        peer_probe_fn: Callable[[str, str, float], dict[str, Any]] | None = None,
        peer_ttl_s: float = DEFAULT_PEER_TTL_S,
        peer_probe_interval_s: float = DEFAULT_PROBE_INTERVAL_S,
        peer_tor_socks5: str | tuple[str, int] | None = None,
        allow_loopback_peers: bool = False,
        start_peer_prober: bool = True,
        peer_clock: Callable[[], float] | None = None,
        admin_token: str | None = None,
        delegation_seckey_hex: str | None = None,
        delegation_pubkeys: set[str] | list[str] | None = None,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.spot_sats = int(spot_sats)
        self.catalog = _default_catalog()
        self.default_model_id = HERO_TIERS[1].repo_id  # staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
        self.pow_gate = AdaptivePoWGate(base_bits=base_pow_bits)
        eff_db = db_path or (Path(tempfile.gettempdir()) / "qwencoin_hosted_gateway.db")
        self.ledger = PaymentLedger(
            eff_db,
            ln_backend=ln_backend,
            elysium_door=elysium_door,
            delegation_seckey_hex=delegation_seckey_hex,
            delegation_pubkeys=delegation_pubkeys,
            worker_share_bps=worker_share_bps,
        )
        raw_admin = os.environ.get("AICHAT_ADMIN_TOKEN", "") if admin_token is None else admin_token
        self.admin_token = str(raw_admin or "").strip()
        self.pool = WorkerPool(
            http_upstreams=http_upstreams,
            canary_config=canary_config,
            default_model_id=self.default_model_id,
            hedge_ttft_ms=hedge_ttft_ms,
        )
        self.peers_provider = peers_provider
        self.peer_registry = peer_registry or PeerGossipRegistry(
            expected_genesis_hash=QWENCOIN_GENESIS_HASH,
            peer_ttl_s=peer_ttl_s,
            probe_interval_s=peer_probe_interval_s,
            allow_loopback=allow_loopback_peers,
            tor_socks5=peer_tor_socks5,
            probe_fn=peer_probe_fn,
            clock=peer_clock,
        )
        if start_peer_prober:
            self.peer_registry.start()
        self.allow_test_settle = allow_test_settle
        raw_wt = os.environ.get("QWEN_WORKER_TOKEN", "") if worker_token is None else worker_token
        self.worker_token = str(raw_wt or "").strip()
        self.worker_pubkeys_path = worker_pubkeys_path or (Path(__file__).resolve().parent / "worker_pubkeys.json")
        self._explicit_pubkeys: set[str] | None = (
            {str(k).strip().lower() for k in worker_pubkeys if str(k).strip()} if worker_pubkeys is not None else None
        )
        self.worker_pubkeys: set[str] = self._resolve_worker_pubkeys()
        self.bip340_verifier = WorkerBip340Verifier(max_skew_s=120)
        if allow_unauthenticated_workers is None:
            self.allow_unauthenticated_workers = os.environ.get("QWEN_ALLOW_ANON_WORKERS", "0") == "1"
        else:
            self.allow_unauthenticated_workers = bool(allow_unauthenticated_workers)
        if community_workers_enabled is None:
            self.community_workers_enabled = os.environ.get("QWEN_COMMUNITY_WORKERS", "0").strip().lower() in ("1", "true", "yes")
        else:
            self.community_workers_enabled = bool(community_workers_enabled)
        if community_max_workers is None:
            self.community_max_workers = max(1, int(os.environ.get("QWEN_COMMUNITY_MAX_WORKERS", "16") or "16"))
        else:
            self.community_max_workers = max(1, int(community_max_workers))

    def close(self) -> None:
        """Stop background gateway helpers (peer reachability prober + canary auditor)."""
        self.peer_registry.stop()
        self.pool.close()

    def _resolve_worker_pubkeys(self) -> set[str]:
        if self._explicit_pubkeys is not None:
            return set(self._explicit_pubkeys)
        return load_worker_pubkeys(json_path=self.worker_pubkeys_path)

    def default_system_prompt(self, spec: ModelTierSpec) -> str:
        """Compact, accurate, candid self-awareness system prompt for aichat.fyi chats."""
        base = self.public_base_url or "https://aichat.fyi"
        live = self.pool.live_worker_count_for(spec.repo_id)
        worker_note = f"{live} live worker(s) online" if live > 0 else "hosted gateway standby"
        hype = resolve_hype_link()
        hype_ca = os.environ.get("AICHAT_HYPE_CA", DEFAULT_HYPE_CA).strip()
        hype_mkt = os.environ.get("AICHAT_HYPE_MARKET_URL", DEFAULT_HYPE_MARKET_URL).strip()
        ca_bit = f" (NOFLOWERS on Elysium 99901, CA {hype_ca}, Montra market {hype_mkt})" if hype_ca else ""
        hype_note = (
            f" Elysium/HYPE onramp discovery hub ({hype[1]}): {hype[0]}{ca_bit} "
            f"- explicitly an upfront discovery funnel, not equity, a 1:1 QWC bridge, or a roadmap."
            if hype is not None
            else ""
        )
        return (
            f"You are an AI assistant served on {base}, the public front door for Qwencoin "
            f"(created by x.com/staccoverflow). "
            f"Active model: {spec.repo_id} ({worker_note}). "
            f"Qwencoin is a Bitcoin-derived QWork/1 proof-of-work chain with weight-resident "
            f"SHA-256, QWork, and Leanify/1 circuits, a BIP-340 slashable on-chain social graph, "
            f"12 verifiable rails at {base}/rails, the Buzz desktop plugin at {base}/buzz, "
            f"and the full explorer, markets, hashfun, and pay-for-inference lab at {base}/lab and {base}/infer. "
            f"Anyone can run open weights locally for $0 via `curl -fsSL {base}/run.sh | sh` or `uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run`, "
            f"or browse weights and source at https://huggingface.co/staccs/qwencoin.{hype_note} "
            f"Be concise, helpful, and candid: Qwencoin and {base} are experimental open-source research software "
            f"with no financial, investment, or uptime guarantees. Format replies in clean Markdown when helpful."
        )

    def _prepare_messages(
        self,
        messages: list[dict[str, Any]],
        *,
        spec: ModelTierSpec,
    ) -> list[dict[str, Any]]:
        """Inject the compact aichat.fyi system prompt iff the caller did not supply a system/developer message."""
        has_system = any(
            isinstance(m, dict) and str(m.get("role") or "").strip().lower() in ("system", "developer")
            for m in messages
        )
        if has_system:
            return list(messages)
        return [{"role": "system", "content": self.default_system_prompt(spec)}, *messages]

    def resolve_model(self, requested: str | None) -> ModelTierSpec:
        req = (requested or "").strip()
        if req in self.catalog:
            return self.catalog[req]
        low = req.lower()
        for k, spec in self.catalog.items():
            if k.lower() == low:
                return spec
        # Auto / alias fallback: prefer the strongest tier with an idle live worker, then any live worker
        for spec in reversed(HERO_TIERS):
            if self.pool.idle_worker_count_for(spec.repo_id) > 0:
                return spec
        for spec in reversed(HERO_TIERS):
            if self.pool.live_worker_count_for(spec.repo_id) > 0:
                return spec
        return self.catalog[self.default_model_id]

    def list_models_payload(self) -> list[dict[str, Any]]:
        now = int(time.time())
        out = []
        for spec in HERO_TIERS:
            out.append(
                {
                    "id": spec.repo_id,
                    "object": "model",
                    "created": now,
                    "owned_by": "staccs",
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "llama_cmd": spec.llama_cmd,
                    "ram_gb": spec.min_ram_gb,
                    "gguf_size_gib": spec.gguf_size_gib,
                    "quant": spec.quant,
                    "spot_sats": self.spot_sats,
                    "free_max_tokens": FREE_TIER_MAX_TOKENS,
                    "live_workers": self.pool.live_worker_count_for(spec.repo_id),
                }
            )
        out.sort(key=lambda m: (0 if m["live_workers"] > 0 else 1, -int(m["live_workers"]), -int(m["ram_gb"])))
        return out

    def l402_status_payload(self) -> dict[str, Any]:
        base = self.public_base_url or "https://aichat.fyi"
        ln_st = self.ledger.ln_backend.status_dict()
        ely_st = self.ledger.elysium_door.status_dict()
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "spot_sats": self.spot_sats,
            "free_max_tokens": FREE_TIER_MAX_TOKENS,
            "lightning": ln_st,
            "elysium_hype": ely_st,
            "free_pow": {
                "live": True,
                "base_bits": self.pow_gate.base_bits,
                "max_bits": self.pow_gate.max_bits,
                "free_max_tokens": FREE_TIER_MAX_TOKENS,
                "challenge_url": f"{base}/v1/pow-challenge",
            },
            "any_paid_door_live": bool(ln_st["live"] or ely_st["live"]),
            "prepaid_vault": {
                "enabled": True,
                "auth_header": "Authorization: Bearer qwc_<token>",
                "fund_url": f"{base}/v1/credits/fund",
                "balance_url": f"{base}/v1/credits/balance",
                "base_url": f"{base}/v1",
                "pricing_sats_per_1k": pricing_table_dict(),
            },
            "test_commands": {
                "step1_get_402_challenge": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":64}}'",
                "step2_elysium_paid_verify": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -H 'Authorization: L402-Elysium <macaroon>:<0x_elysium_tx_hash>' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":512}}'",
                "step2_ln_paid_verify": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -H 'Authorization: L402 <macaroon>:<64_hex_preimage>' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":512}}'",
                "fund_prepaid_vault": f"curl -s -X POST {base}/v1/credits/fund -H 'Content-Type: application/json' -d '{{\"tx_hash\":\"<0x_elysium_tx_hash>\"}}'",
                "check_prepaid_balance": f"curl -s {base}/v1/credits/balance -H 'Authorization: Bearer qwc_<token>'",
                "poll_ln_invoice": f"curl -s {base}/v1/l402/invoice/<payment_hash>",
            },
        }

    def elysium_well_known_payload(self) -> dict[str, Any]:
        hype = resolve_hype_link()
        hype_url = hype[0] if hype else "https://noflowers.fyi"
        hype_ca = os.environ.get("AICHAT_HYPE_CA", DEFAULT_HYPE_CA or NOFLOWERS_TOKEN_ADDRESS).strip() or NOFLOWERS_TOKEN_ADDRESS
        hype_mkt = os.environ.get("AICHAT_HYPE_MARKET_URL", DEFAULT_HYPE_MARKET_URL).strip()
        return {
            "schema": "aichat-elysium-binding/1",
            "ok": True,
            "domain": self.public_base_url,
            "hub": hype_url,
            "chain": "Elysium",
            "chain_id": DEFAULT_ELYSIUM_CHAIN_ID,
            "settlement_chain_id": 999,
            "token": {
                "name": "No Flowers",
                "symbol": "NOFLOWERS",
                "address": hype_ca,
                "pool_id": NOFLOWERS_POOL_ID,
                "fee_splitter": NOFLOWERS_FEE_SPLITTER,
                "market_url": hype_mkt,
            },
            "paid_door": self.ledger.elysium_door.status_dict(),
            "disclosure": "Plain immutable ERC-20 discovery funnel on Montra Markets (Elysium 99901). Not equity, not a 1:1 QWC bridge, not governance, not a roadmap.",
        }

    def agent_card_payload(self) -> dict[str, Any]:
        """Machine-readable A2A Agent Card (`/.well-known/agent-card.json`) with live models, rails, and SDK snippets."""
        base = self.public_base_url or "https://aichat.fyi"
        wss_base = base.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
        models = self.list_models_payload()
        live_total = sum(int(m["live_workers"]) for m in models)
        default_model = models[0]["id"] if models else self.default_model_id
        ln_st = self.ledger.ln_backend.status_dict()
        ely_st = self.ledger.elysium_door.status_dict()
        return {
            "schema": "a2a-agent-card/1.0",
            "protocolVersion": "0.2.5",
            "name": "aichat.fyi (Qwencoin Hosted Inference Gateway)",
            "description": (
                "OpenRouter-compatible open-weights inference gateway with zero-signup adaptive PoW free tier, "
                "prepaid SQLite credit vault (qwc_*), on-chain Elysium HYPE & Lightning L402 micropayments, "
                "zero-dependency MCP JSON-RPC 2.0 bridge, and cryptographically scoped budget delegation sub-keys."
            ),
            "url": base,
            "provider": {
                "organization": "Qwencoin / staccs",
                "url": "https://huggingface.co/staccs/qwencoin",
            },
            "version": "0.2.0",
            "documentationUrl": f"{base}/llms.txt",
            "defaultInputModes": ["application/json", "text/plain"],
            "defaultOutputModes": ["application/json", "text/event-stream", "text/plain"],
            "capabilities": {
                "streaming": True,
                "websocket": True,
                "mcp": True,
                "a2a": True,
                "prepaidVault": True,
                "budgetDelegation": True,
                "localGraduation": True,
                "pushNotifications": False,
                "stateTransitionHistory": False,
            },
            "endpoints": {
                "openai_chat": f"{base}/v1/chat/completions",
                "models": f"{base}/v1/models",
                "mcp": f"{base}/v1/mcp",
                "websocket_stream": f"{wss_base}/v1/stream",
                "pow_challenge": f"{base}/v1/pow-challenge",
                "l402_status": f"{base}/v1/l402/status",
                "invoices": f"{base}/v1/invoices",
                "credits_fund": f"{base}/v1/credits/fund",
                "credits_balance": f"{base}/v1/credits/balance",
                "delegations_mint": f"{base}/v1/delegations",
                "delegations_inspect": f"{base}/v1/delegations/inspect",
                "delegations_revoke": f"{base}/v1/delegations/revoke",
                "health": f"{base}/health",
                "elysium_binding": f"{base}/.well-known/elysium.json",
                "agent_card": f"{base}/.well-known/agent-card.json",
                "llms_txt": f"{base}/llms.txt",
            },
            "authentication": {
                "schemes": ["X-Qwencoin-Work", "L402-Elysium", "L402", "Bearer"],
                "prepaid_key_prefix": "qwc_",
                "delegation_token_prefix": DELEGATION_TOKEN_PREFIX,
                "delegation_algorithms": list(DELEGATION_SUPPORTED_ALGS),
                "delegation_bip340_pubkey": self.ledger.delegation_pubkey_hex,
            },
            "pricing": {
                "currency": "sats",
                "spot_sats_per_turn": self.spot_sats,
                "free_tier_max_tokens": FREE_TIER_MAX_TOKENS,
                "paid_max_tokens": 4096,
                "prepaid_fund_url": f"{base}/v1/delegations",
                "vault_fund_url": f"{base}/v1/credits/fund",
                "pricing_sats_per_1k": pricing_table_dict(),
            },
            "rails": {
                "free_pow": {
                    "live": True,
                    "scheme": "x402_qwork_pow",
                    "cost_sats": 0,
                    "max_tokens": FREE_TIER_MAX_TOKENS,
                    "base_bits": self.pow_gate.base_bits,
                    "max_bits": self.pow_gate.max_bits,
                    "challenge_url": f"{base}/v1/pow-challenge",
                    "header": "X-Qwencoin-Work: <challenge>:<nonce>",
                },
                "elysium_hype": {
                    **ely_st,
                    "scheme": "L402-Elysium",
                    "spot_sats_equiv": self.spot_sats,
                },
                "l402": {
                    **ln_st,
                    "scheme": "L402",
                    "spot_sats": self.spot_sats,
                    "invoice_url": f"{base}/v1/invoices",
                    "status_url": f"{base}/v1/l402/status",
                    "header": "Authorization: L402 <macaroon>:<preimage_hex>",
                },
                "prepaid_vault": {
                    "live": True,
                    "scheme": "Bearer",
                    "token_prefix": "qwc_",
                    "fund_url": f"{base}/v1/credits/fund",
                    "balance_url": f"{base}/v1/credits/balance",
                    "header": "Authorization: Bearer qwc_<token>",
                    "pricing_sats_per_1k": pricing_table_dict(),
                },
                "prepaid_bearer": {
                    "live": True,
                    "scheme": "Bearer",
                    "token_prefix": DELEGATION_TOKEN_PREFIX,
                    "algorithms": list(DELEGATION_SUPPORTED_ALGS),
                    "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                    "spot_sats_per_turn": self.spot_sats,
                    "fund_url": f"{base}/v1/delegations",
                    "inspect_url": f"{base}/v1/delegations/inspect",
                    "revoke_url": f"{base}/v1/delegations/revoke",
                    "header": "Authorization: Bearer qwd1.<payload>.<sig>",
                    "sub_delegation": True,
                },
            },
            "models": models,
            "live_workers_total": live_total,
            "skills": [
                {
                    "id": "aichat_chat",
                    "name": "Open-Weights Chat Completion",
                    "description": "Run inference on live staccs/* GGUF workers via OpenAI-compatible /v1/chat/completions or MCP aichat_chat.",
                    "tags": ["inference", "openai", "mcp", "x402", "l402", "elysium"],
                },
                {
                    "id": "aichat_models",
                    "name": "Model Catalog & Live Worker Counts",
                    "description": "List canonical staccs/* models with live worker counts, spot pricing, and $0 local Hugging Face commands.",
                    "tags": ["catalog", "models", "huggingface"],
                },
                {
                    "id": "aichat_quote",
                    "name": "Structured x402 / L402 / Elysium Quote",
                    "description": "Fetch exact machine-parseable payment rails and a fresh adaptive PoW challenge for any model.",
                    "tags": ["x402", "l402", "elysium", "pow", "pricing"],
                },
                {
                    "id": "aichat_delegate",
                    "name": "Scoped Budget Delegation Sub-Keys",
                    "description": "Mint stateless HMAC-SHA256 or BIP-340 budget-capped sub-tokens (max_sats, allowed_models, expires_at, nonce) for subagents.",
                    "tags": ["delegation", "budget", "subagent", "bip340"],
                },
            ],
            "snippets": {
                "curl_402_quote": (
                    f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' "
                    f"-d '{{\"model\":\"{default_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}]}}'"
                ),
                "curl_pow_challenge": f"curl -s {base}/v1/pow-challenge",
                "curl_l402": (
                    f"curl -s -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' "
                    f"-H 'Authorization: L402 <macaroon>:<preimage_hex>' "
                    f"-d '{{\"model\":\"{default_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hello\"}}],\"max_tokens\":512}}'"
                ),
                "curl_elysium": (
                    f"curl -s -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' "
                    f"-H 'Authorization: L402-Elysium <macaroon>:<0x_elysium_tx_hash>' "
                    f"-d '{{\"model\":\"{default_model}\",\"messages\":[{{\"role\":\"user\",\"content\":\"hello\"}}],\"max_tokens\":512}}'"
                ),
                "curl_delegation_mint": (
                    f"curl -s -X POST {base}/v1/delegations -H 'Content-Type: application/json' "
                    f"-H 'Authorization: L402 <macaroon>:<preimage_hex>' "
                    f"-d '{{\"max_sats\":100,\"allowed_models\":[\"{default_model}\"],\"ttl_secs\":3600}}'"
                ),
                "curl_mcp_tools_list": (
                    f"curl -s -X POST {base}/v1/mcp -H 'Content-Type: application/json' "
                    f"-d '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{{}}}}'"
                ),
                "openai_python_sdk": (
                    "from openai import OpenAI\n"
                    f'client = OpenAI(base_url="{base}/v1", api_key="qwd1.<delegation_token>")\n'
                    f'resp = client.chat.completions.create(model="{default_model}", messages=[{{"role": "user", "content": "Hello"}}])\n'
                    "print(resp.choices[0].message.content)"
                ),
                "openai_js_sdk": (
                    'import OpenAI from "openai";\n'
                    f'const client = new OpenAI({{ baseURL: "{base}/v1", apiKey: "qwd1.<delegation_token>" }});\n'
                    f'const resp = await client.chat.completions.create({{ model: "{default_model}", messages: [{{ role: "user", content: "Hello" }}] }});\n'
                    "console.log(resp.choices[0].message.content);"
                ),
            },
        }

    def render_llms_txt(self) -> str:
        """Concise machine-readable `/llms.txt` manifest for standalone hosted_gateway deployments."""
        base = self.public_base_url or "https://aichat.fyi"
        models = self.list_models_payload()
        ln_st = self.ledger.ln_backend.status_dict()
        ely_st = self.ledger.elysium_door.status_dict()
        lines = [
            "# aichat.fyi (Qwencoin Hosted Inference Gateway)",
            "",
            f"Base URL: {base}",
            f"Agent Card: {base}/.well-known/agent-card.json",
            f"MCP Endpoint (JSON-RPC 2.0): POST {base}/v1/mcp",
            f"OpenAI Chat Endpoint: POST {base}/v1/chat/completions",
            f"Prepaid Credit Vault: POST {base}/v1/credits/fund | GET {base}/v1/credits/balance",
            f"Delegation Mint Endpoint: POST {base}/v1/delegations",
            "",
            "## Live Models",
        ]
        for m in models:
            lines.append(
                f"- {m['id']} (live_workers={m['live_workers']}, spot_sats={m['spot_sats']}, "
                f"free_max_tokens={m['free_max_tokens']}, local=`{m['local_cmd']}`)"
            )
        lines.extend(
            [
                "",
                "## Payment & Auth Rails",
                f"- free_pow: 0 sats, <= {FREE_TIER_MAX_TOKENS} tokens, GET {base}/v1/pow-challenge -> header `X-Qwencoin-Work: <challenge>:<nonce>`",
                f"- elysium_hype: chain_id={ely_st['chain_id']} pay_to={ely_st['pay_to']} min_hype={ely_st['min_hype']} -> header `Authorization: L402-Elysium <macaroon>:<0x_tx_hash>`",
                f"- l402: {self.spot_sats} sats (provider={ln_st['provider']}, live={ln_st['live']}) -> header `Authorization: L402 <macaroon>:<preimage_hex>`",
                f"- prepaid_vault: reusable token-metered API keys (`qwc_*`), fund at POST {base}/v1/credits/fund -> header `Authorization: Bearer qwc_<token>`",
                f"- prepaid_bearer: budget-capped stateless HMAC/BIP-340 sub-keys (`qwd1.*`), mint at POST {base}/v1/delegations -> header `Authorization: Bearer qwd1.<payload>.<sig>`",
                "",
                "## MCP Tools (POST /v1/mcp)",
                "- aichat_models: list models with live worker counts and local HF commands",
                "- aichat_quote: get structured x402, L402-Elysium, L402, prepaid_fund_url, and free PoW challenge",
                "- aichat_chat: run chat completion (honors PoW, L402, L402-Elysium, Bearer qwc_*, or Bearer qwd1.* delegation token)",
                "- aichat_health: inspect live worker pool and payment rail readiness",
                "",
                "## Quickstart (OpenAI Python SDK)",
                "```python",
                "from openai import OpenAI",
                f'client = OpenAI(base_url="{base}/v1", api_key="qwd1.<delegation_token>")',
                f'res = client.chat.completions.create(model="{models[0]["id"] if models else self.default_model_id}", messages=[{{"role": "user", "content": "hi"}}])',
                "```",
                "",
            ]
        )
        return "\n".join(lines)

    @staticmethod
    def _extract_delegation_token(*, auth_header: str = "", payment_token: str = "") -> str:
        ah = (auth_header or "").strip()
        if ah.lower().startswith("bearer "):
            cand = ah.split(None, 1)[1].strip()
            if cand.startswith(DELEGATION_TOKEN_PREFIX):
                return cand
        elif ah.startswith(DELEGATION_TOKEN_PREFIX):
            return ah
        pt = (payment_token or "").strip()
        if pt.lower().startswith("bearer "):
            cand = pt.split(None, 1)[1].strip()
            if cand.startswith(DELEGATION_TOKEN_PREFIX):
                return cand
        elif pt.startswith(DELEGATION_TOKEN_PREFIX):
            return pt
        return ""

    def _is_admin_request(self, handler: BaseHTTPRequestHandler) -> bool:
        if not self.admin_token:
            return False
        auth = str(handler.headers.get("Authorization") or "").strip()
        if auth.lower().startswith("bearer "):
            tok = auth.split(None, 1)[1].strip()
            if hmac.compare_digest(tok, self.admin_token):
                return True
        xadm = str(handler.headers.get("X-Admin-Token") or "").strip()
        if xadm and hmac.compare_digest(xadm, self.admin_token):
            return True
        return False

    def health_payload(self) -> dict[str, Any]:
        pubkeys = self._resolve_worker_pubkeys()
        self.worker_pubkeys = pubkeys
        pool_stats = self.pool.stats()
        gossip_snap = self.peer_registry.snapshot()
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "version": "0.2.0",
            "pool": pool_stats,
            "models_count": len(HERO_TIERS),
            "free_max_tokens": FREE_TIER_MAX_TOKENS,
            "spot_sats": self.spot_sats,
            "l402": {
                "ln_provider": self.ledger.ln_backend.provider,
                "ln_live": self.ledger.ln_backend.is_live,
                "elysium_hype_live": self.ledger.elysium_door.status_dict()["live"],
                "status_url": f"{self.public_base_url}/v1/l402/status",
            },
            "prepaid_vault": {
                "enabled": True,
                "fund_url": f"{self.public_base_url}/v1/credits/fund",
                "balance_url": f"{self.public_base_url}/v1/credits/balance",
                "auth": "Authorization: Bearer qwc_<token>",
            },
            "agentic": {
                "agent_card_url": f"{self.public_base_url}/.well-known/agent-card.json",
                "mcp_url": f"{self.public_base_url}/v1/mcp",
                "llms_txt_url": f"{self.public_base_url}/llms.txt",
            },
            "delegation": {
                "enabled": True,
                "token_prefix": DELEGATION_TOKEN_PREFIX,
                "algorithms": list(DELEGATION_SUPPORTED_ALGS),
                "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                "mint_url": f"{self.public_base_url}/v1/delegations",
                "inspect_url": f"{self.public_base_url}/v1/delegations/inspect",
                "revoke_url": f"{self.public_base_url}/v1/delegations/revoke",
            },
            "peers_gossip": {
                "announced": gossip_snap["total_announced"],
                "verified": gossip_snap["verified_count"],
                "connected_peers": gossip_snap["connected_peers"],
                "height": gossip_snap["height"],
                "median_height": gossip_snap["median_height"],
                "best_height": gossip_snap["best_height"],
                "announce_url": f"{self.public_base_url}/v1/peers/announce",
            },
            "worker_auth": {
                "fail_closed": not self.allow_unauthenticated_workers,
                "bearer_configured": bool(self.worker_token),
                "bip340_pubkeys_count": len(pubkeys),
                "leaderboard_url": f"{self.public_base_url}/v1/workers/leaderboard",
                "worker_share_bps": self.ledger.worker_share_bps,
                "community_lane": {
                    "enabled": self.community_workers_enabled,
                    "max_workers": self.community_max_workers,
                    "env_flag": "QWEN_COMMUNITY_WORKERS=1",
                    "auth": "bip340_signed_self_enroll",
                    "canary_auditor": "active",
                    "telemetry_url": f"{self.public_base_url}/v1/workers/telemetry",
                    "verified_workers": int(pool_stats.get("verified_community_workers") or 0),
                    "probation_workers": int(pool_stats.get("probation_workers") or 0),
                    "quarantined_pubkeys": int(pool_stats.get("quarantined_pubkeys") or 0),
                },
            },
        }

    def workers_telemetry_payload(self) -> dict[str, Any]:
        """Transparent, secret/IP-redacted fleet health, canary audit, and quarantine telemetry."""
        tel = self.pool.telemetry()
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "ts": int(time.time()),
            "community_lane": {
                "enabled": self.community_workers_enabled,
                "max_workers": self.community_max_workers,
                "env_flag": "QWEN_COMMUNITY_WORKERS=1",
                "auth": "bip340_signed_self_enroll",
                "canary_auditor": "active",
            },
            **tel,
        }

    def leaderboard_payload(self, *, limit: int = 50) -> dict[str, Any]:
        return self.ledger.worker_leaderboard(
            online_by_pubkey=self.pool.online_workers_by_pubkey(),
            limit=limit,
        )

    @staticmethod
    def _is_public_peer_endpoint(addr: str, *, allow_loopback: bool = False) -> bool:
        raw = str(addr or "").strip()
        if not raw or ":" not in raw:
            return False
        host, _, port_s = raw.rpartition(":")
        host = host.strip("[]").lower()
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            return False
        if re.fullmatch(r"[a-z2-7]{56}\.onion", host):
            return True
        try:
            ip = ipaddress.ip_address(host)
            if allow_loopback and ip.is_loopback:
                return True
            return bool(ip.is_global)
        except ValueError:
            return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", host))

    def peers_payload(self) -> dict[str, Any]:
        """Return live verified clearnet seeds, Tor v3 onion seeds, probed BIP-340 gossip peers, and honest NAT mesh_nodes."""
        repo_root = Path(__file__).resolve().parent.parent.parent
        allow_loopback = self.peer_registry.allow_loopback
        gossip_snap = self.peer_registry.snapshot()
        clearnet: list[str] = []
        onions: list[str] = []
        active_peers: list[str] = []

        def _add_ep(raw_ep: str, target_active: bool = False) -> None:
            ep = str(raw_ep or "").strip()
            if not ep:
                return
            low = ep.lower()
            if ".onion" in low:
                if ":" not in low:
                    low = f"{low}:8733"
                if re.fullmatch(r"[a-z2-7]{56}\.onion:[0-9]{2,5}", low) and low not in onions:
                    onions.append(low)
                return
            if not self._is_public_peer_endpoint(ep, allow_loopback=allow_loopback):
                return
            if target_active:
                if ep not in active_peers:
                    active_peers.append(ep)
            elif ep not in clearnet:
                clearnet.append(ep)

        # Prioritize freshly probed & verified BIP-340 gossip peers first
        for ep in gossip_snap["active_peers"]:
            _add_ep(ep, target_active=True)
        for ep in gossip_snap["verified_onion_peers"]:
            _add_ep(ep, target_active=False)
        for ep in gossip_snap["announced_onion_peers"]:
            _add_ep(ep, target_active=False)

        for fname in ("SEEDS", "ONION_SEEDS"):
            p = repo_root / fname
            if p.is_file():
                for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                    clean = line.split("#", 1)[0].strip()
                    for tok in clean.replace(",", " ").split():
                        _add_ep(tok)

        extra_meta: dict[str, Any] = {}
        if self.peers_provider is not None:
            try:
                prov = self.peers_provider() or {}
                if isinstance(prov, dict):
                    for ep in prov.get("clearnet_seeds") or []:
                        _add_ep(str(ep), target_active=False)
                    for ep in prov.get("onion_seeds") or []:
                        _add_ep(str(ep), target_active=False)
                    for ep in prov.get("active_peers") or []:
                        _add_ep(str(ep), target_active=True)
                    if prov.get("height") is not None:
                        extra_meta["height"] = int(prov["height"])
                    if prov.get("connected_peers") is not None:
                        extra_meta["connected_peers"] = int(prov["connected_peers"])
            except Exception:  # noqa: BLE001
                pass

        if not clearnet:
            _add_ep("157.157.221.30:21561")
        for default_onion in (
            "wjxo4fevfdakpue4uyym34nshe4qnylto77fpkaycbxysp5zmpdfiqad.onion:8733",
            "ymwiw5vf5cmmxgrwbczht5uwu3z32o4zfi5pbiclb6vii5jr3hf5u2id.onion:8733",
        ):
            _add_ep(default_onion)

        provider_height = int(extra_meta.get("height") or 0)
        provider_connected = int(extra_meta.get("connected_peers") or 0)
        gossip_median = int(gossip_snap["median_height"])
        gossip_best = int(gossip_snap["best_height"])
        gossip_connected = int(gossip_snap["connected_peers"])

        eff_height = max(provider_height, gossip_median) if gossip_median > 0 else provider_height
        eff_connected = max(provider_connected, gossip_connected)

        # Put live verified active_peers ahead of static fallback clearnet seeds
        all_clearnet = list(dict.fromkeys(active_peers + clearnet))
        mesh_nodes = self.pool.mesh_nodes_snapshot()
        pool_stats = self.pool.stats()
        reported_heights = [
            int(n["height"])
            for n in mesh_nodes
            if isinstance(n.get("height"), int) and n.get("local_node_reachable")
        ]
        distinct_models = sorted(
            {str(m) for n in mesh_nodes for m in (n.get("models") or []) if str(m).strip() and str(m).strip() != "*"}
        )
        live_summary = {
            "public_p2p_peers": len(active_peers),
            "clearnet_seeds": len(clearnet),
            "onion_seeds": len(onions),
            "connected_ws_workers": int(pool_stats.get("ws_workers") or 0),
            "mesh_nodes_total": len(mesh_nodes),
            "mesh_nodes_behind_nat": sum(1 for n in mesh_nodes if n.get("behind_nat")),
            "mesh_nodes_with_local_rpc": sum(1 for n in mesh_nodes if n.get("local_node_reachable")),
            "max_reported_height": max(reported_heights) if reported_heights else None,
            "distinct_models": distinct_models,
        }
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "network": "mainnet",
            "genesis_hash": QWENCOIN_GENESIS_HASH,
            "clearnet_seeds": clearnet,
            "onion_seeds": onions,
            "active_peers": active_peers,
            "peers": all_clearnet,
            "peer_details": gossip_snap["peer_details"],
            "clearnet_count": len(all_clearnet),
            "onion_count": len(onions),
            "connected_peers": eff_connected,
            "height": eff_height,
            "median_height": gossip_median if gossip_median > 0 else eff_height,
            "best_height": max(gossip_best, eff_height),
            "mesh_nodes": mesh_nodes,
            "mesh_nodes_count": len(mesh_nodes),
            "live_summary": live_summary,
            "recommended_min_peers": 6,
            "gossip": {
                "announce_url": f"{self.public_base_url}/v1/peers/announce",
                "total_announced": gossip_snap["total_announced"],
                "verified_count": gossip_snap["verified_count"],
                "median_height": gossip_median,
                "best_height": gossip_best,
                "peer_ttl_s": gossip_snap["peer_ttl_s"],
                "tor_probing_enabled": gossip_snap["tor_probing_enabled"],
            },
            "hint": "Combine active_peers, clearnet_seeds, and onion_seeds (via Tor SOCKS5) to bootstrap outbound; announce live nodes via BIP-340 POST /v1/peers/announce; mesh_nodes lists outbound-only NAT-resilient WS workers and are not direct P2P dial targets.",
        }

    def authorize_request(
        self,
        *,
        client_ip: str,
        requested_max_tokens: int | None,
        auth_header: str = "",
        pow_raw: str | dict[str, Any] | None = None,
        preimage_hex: str = "",
        payment_token: str = "",
        elysium_tx_hash: str = "",
        api_key: str = "",
        messages: list[dict[str, Any]] | None = None,
        spec: ModelTierSpec,
        resource: str = "/v1/chat/completions",
    ) -> tuple[bool, dict[str, Any]]:
        """Authorize via prepaid Bearer `qwc_...`, scoped delegation Bearer `qwd1.*`, live Elysium HYPE L402, LN L402, or adaptive PoW free tier; else return 401/402."""
        eff_auth = (auth_header or "").strip()
        eff_pre = (preimage_hex or "").strip()
        eff_ely_tx = (elysium_tx_hash or "").strip()
        ptok = (payment_token or "").strip()

        # -2. Cryptographically scoped budget delegation token (`Authorization: Bearer qwd1.*` or `X-Payment-Token: qwd1.*`)
        del_tok = self._extract_delegation_token(auth_header=eff_auth, payment_token=ptok)
        if del_tok:
            ok_d, reason_d, del_info = self.ledger.verify_and_debit_delegation(
                del_tok,
                model_id=spec.repo_id,
                cost_sats=self.spot_sats,
            )
            if ok_d:
                eff_mt = int(requested_max_tokens) if (isinstance(requested_max_tokens, int) and requested_max_tokens > 0) else 2048
                cap_mt = min(int(del_info.get("max_tokens_per_call") or 4096), 4096)
                return True, {
                    "rail": "delegation_bearer",
                    "cost_sats": int(del_info["cost_sats"]),
                    "max_tokens": min(eff_mt, cap_mt),
                    "delegation": del_info,
                }
            inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} paid turn")
            ch = self.pow_gate.issue_challenge(client_ip)
            return False, build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason=reason_d,
                public_base_url=self.public_base_url,
                resource=resource,
            )

        # -1. Drop-in OpenAI Bearer `qwc_...` prepaid credit vault (atomic reserve up front, exact settle on finish)
        qwc_key = extract_bearer_qwc_key(eff_auth, api_key)
        if qwc_key:
            v_status, v_reason, v_info = self.ledger.reserve_credits(
                api_key=qwc_key,
                model_id=spec.repo_id,
                messages=messages,
                requested_max_tokens=requested_max_tokens,
            )
            if v_status == "ok":
                return True, {
                    "rail": "prepaid_vault",
                    "cost_sats": int(v_info["reserved_sats"]),
                    "reserved_sats": int(v_info["reserved_sats"]),
                    "balance_sats": int(v_info["balance_sats"]),
                    "reservation_id": str(v_info["reservation_id"]),
                    "account_id": str(v_info["account_id"]),
                    "max_tokens": int(v_info["max_tokens"]),
                    "est_prompt_tokens": int(v_info["est_prompt_tokens"]),
                }
            if v_status == "invalid_key":
                return False, {
                    "http_status": 401,
                    "error": {
                        "message": "Invalid aichat.fyi API key. Mint a prepaid qwc_ key via POST /v1/credits/fund.",
                        "type": "invalid_request_error",
                        "code": "invalid_api_key",
                    },
                    "reason": v_reason,
                }
            inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} prepaid vault top-up")
            ch = self.pow_gate.issue_challenge(client_ip)
            p402 = build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason=v_reason,
                public_base_url=self.public_base_url,
                resource=resource,
            )
            p402["balance_sats"] = int(v_info.get("balance_sats") or 0)
            p402["prepaid_vault"] = {
                **v_info,
                "fund_url": f"{self.public_base_url}/v1/credits/fund",
                "balance_url": f"{self.public_base_url}/v1/credits/balance",
            }
            return False, p402

        if ptok and not eff_pre and not eff_ely_tx and not eff_auth.lower().startswith(("l402 ", "lsat ", "l402-elysium ")):
            if ptok.lower().startswith(("l402 ", "lsat ", "l402-elysium ")):
                eff_auth = ptok
            elif ":" in ptok:
                eff_auth = f"L402 {ptok}"
            else:
                eff_pre = ptok

        # 0. Verified on-chain Elysium (99901) native HYPE paid door (supports full max_tokens)
        if eff_ely_tx or eff_auth.lower().startswith("l402-elysium "):
            ok_e, reason_e, tx_info = self.ledger.verify_and_consume_elysium_tx(
                auth_header=eff_auth,
                tx_hash=eff_ely_tx,
            )
            if ok_e:
                eff_mt = int(requested_max_tokens) if (isinstance(requested_max_tokens, int) and requested_max_tokens > 0) else 2048
                return True, {
                    "rail": "elysium_hype_l402",
                    "cost_sats": self.spot_sats,
                    "max_tokens": min(eff_mt, 4096),
                    "tx_hash": tx_info.get("tx_hash", ""),
                    "elysium_tx": tx_info,
                }
            inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} paid turn")
            ch = self.pow_gate.issue_challenge(client_ip)
            return False, build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason=reason_e,
                public_base_url=self.public_base_url,
                resource=resource,
            )

        # 1. Paid LN BOLT11 / L402 rail (supports full max_tokens)
        if eff_pre or eff_auth.lower().startswith(("l402 ", "lsat ")):
            ok_p, reason_p, paid_sats = self.ledger.verify_and_consume_l402(
                auth_header=eff_auth,
                preimage_hex=eff_pre,
                min_sats=self.spot_sats,
            )
            if ok_p:
                eff_mt = int(requested_max_tokens) if (isinstance(requested_max_tokens, int) and requested_max_tokens > 0) else 2048
                return True, {"rail": "ln_l402", "cost_sats": paid_sats, "max_tokens": min(eff_mt, 4096)}
            inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} paid turn")
            ch = self.pow_gate.issue_challenge(client_ip)
            return False, build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason=reason_p,
                public_base_url=self.public_base_url,
                resource=resource,
            )

        # 2. Adaptive PoW free tier (capped at FREE_TIER_MAX_TOKENS=512)
        if pow_raw:
            ok_w, reason_w = self.pow_gate.verify_and_consume(client_ip, pow_raw)
            if ok_w:
                req_mt = int(requested_max_tokens) if (isinstance(requested_max_tokens, int) and requested_max_tokens > 0) else FREE_TIER_MAX_TOKENS
                return True, {"rail": "x402_qwork_pow", "cost_sats": 0, "max_tokens": min(req_mt, FREE_TIER_MAX_TOKENS)}
            inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} turn")
            ch = self.pow_gate.issue_challenge(client_ip)
            return False, build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason=reason_w,
                public_base_url=self.public_base_url,
                resource=resource,
            )

        # 3. Unpaid / missing PoW -> HTTP 402 dual-door HF graduation payload
        inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} turn")
        ch = self.pow_gate.issue_challenge(client_ip)
        return False, build_402_payload(
            hf_repo=spec.repo_id,
            llama_cmd=spec.llama_cmd,
            invoice=inv,
            pow_challenge=ch,
            reason="Provide X-Qwencoin-Work micro-PoW for free tier (<=512 tokens), top up via LN BOLT11/L402, Elysium HYPE, Bearer qwc_* prepaid key, or Bearer qwd1.* delegation token, or run locally for $0 via Hugging Face.",
            public_base_url=self.public_base_url,
            resource=resource,
        )

    # --- Reusable BaseHTTPRequestHandler mount methods (used by both standalone server and tools/web.py) ---

    @staticmethod
    def _client_ip(handler: BaseHTTPRequestHandler) -> str:
        xff = str(handler.headers.get("X-Forwarded-For") or "").split(",")[0].strip()
        return xff or (handler.client_address[0] if handler.client_address else "127.0.0.1")

    @staticmethod
    def _send_cors(handler: BaseHTTPRequestHandler) -> None:
        handler.send_header("Access-Control-Allow-Origin", "*")
        handler.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
        handler.send_header("Access-Control-Allow-Headers", CORS_ALLOW_HEADERS)
        handler.send_header("Access-Control-Expose-Headers", CORS_EXPOSE_HEADERS)

    def _send_json(
        self,
        handler: BaseHTTPRequestHandler,
        code: int,
        obj: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        handler.close_connection = True
        handler.send_response(code)
        self._send_cors(handler)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Cache-Control", "no-store")
        handler.send_header("X-Content-Type-Options", "nosniff")
        handler.send_header("Connection", "close")
        for k, v in (extra_headers or {}).items():
            handler.send_header(k, v)
        handler.end_headers()
        if getattr(handler, "command", "GET") != "HEAD":
            handler.wfile.write(body)
            handler.wfile.flush()

    def _send_text(
        self,
        handler: BaseHTTPRequestHandler,
        code: int,
        text: str,
        content_type: str,
    ) -> None:
        body = text.encode("utf-8")
        handler.close_connection = True
        handler.send_response(code)
        self._send_cors(handler)
        handler.send_header("Content-Type", content_type)
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("X-Content-Type-Options", "nosniff")
        if content_type.startswith("text/html"):
            handler.send_header("Content-Security-Policy", GATEWAY_HTML_CSP)
            handler.send_header("Referrer-Policy", "no-referrer")
        handler.send_header("Connection", "close")
        handler.end_headers()
        if getattr(handler, "command", "GET") != "HEAD":
            handler.wfile.write(body)
            handler.wfile.flush()

    @staticmethod
    def _read_json(handler: BaseHTTPRequestHandler) -> tuple[dict[str, Any] | None, str | None]:
        try:
            clen = int(handler.headers.get("Content-Length") or "0")
        except ValueError:
            return None, "invalid_content_length"
        if clen < 0 or clen > (4 << 20):
            return None, "payload_too_large"
        raw = handler.rfile.read(clen) if clen else b"{}"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except json.JSONDecodeError:
            return None, "invalid_json"
        if not isinstance(parsed, dict):
            return None, "json_object_required"
        return parsed, None

    def handle_http_options(self, handler: BaseHTTPRequestHandler) -> None:
        handler.close_connection = True
        handler.send_response(204)
        self._send_cors(handler)
        handler.send_header("Content-Length", "0")
        handler.send_header("Connection", "close")
        handler.end_headers()

    def handle_ws_upgrade(self, handler: BaseHTTPRequestHandler, path: str) -> bool:
        """Handle WebSocket upgrade on `/v1/stream` and `/v1/workers/connect`. Returns True if handled."""
        if path not in ("/v1/stream", "/v1/workers/connect"):
            return False
        handler.close_connection = True
        upgrade = str(handler.headers.get("Upgrade") or "").strip().lower()
        key = str(handler.headers.get("Sec-WebSocket-Key") or "").strip()
        if getattr(handler, "command", "GET") != "GET" or upgrade != "websocket" or not key:
            self._send_json(
                handler,
                426,
                {"error": "websocket_upgrade_required", "message": "WebSocket upgrade required"},
                extra_headers={"Upgrade": "websocket"},
            )
            return True
        worker_lane = "trusted"
        worker_pubkey = ""
        worker_auth_method = "anon"
        worker_authenticated = False
        if path == "/v1/workers/connect":
            if not self.allow_unauthenticated_workers:
                authed = False
                auth = str(handler.headers.get("Authorization") or "").strip()
                if self.worker_token and hmac.compare_digest(auth, f"Bearer {self.worker_token}"):
                    authed = True
                    worker_authenticated = True
                    worker_lane = "trusted"
                    worker_auth_method = "bearer"
                if not authed:
                    pubkeys = self._resolve_worker_pubkeys()
                    self.worker_pubkeys = pubkeys
                    if pubkeys:
                        ok_b, _why_b = self.bip340_verifier.verify(handler.headers, path, pubkeys)
                        if ok_b:
                            authed = True
                            worker_authenticated = True
                            worker_lane = "trusted"
                            worker_auth_method = "bip340_allowlist"
                            worker_pubkey = extract_worker_pubkey(handler.headers)
                if not authed and self.community_workers_enabled:
                    cur_comm = self.pool.community_worker_count()
                    if cur_comm >= self.community_max_workers:
                        self._send_json(
                            handler,
                            503,
                            {
                                "error": "community_lane_full",
                                "message": "Community worker lane is at capacity",
                                "max_workers": self.community_max_workers,
                            },
                        )
                        return True
                    ok_c, why_c, pub_c = self.bip340_verifier.verify_community_bip340(
                        handler.headers,
                        path,
                        client_ip=self._client_ip(handler),
                    )
                    if ok_c:
                        q_active, retry_after_s, q_reason, perm_ban = self.pool.check_pubkey_quarantine(pub_c)
                        if q_active:
                            q_hdrs: dict[str, str] = {}
                            if not perm_ban and retry_after_s is not None and retry_after_s > 0:
                                q_hdrs["Retry-After"] = str(max(1, int(retry_after_s)))
                            self._send_json(
                                handler,
                                403,
                                {
                                    "error": "worker_pubkey_banned" if perm_ban else "worker_pubkey_quarantined",
                                    "message": "Community worker pubkey is quarantined due to failed verification",
                                    "reason": q_reason,
                                    "permanent_ban": perm_ban,
                                    "retry_after_s": None if perm_ban else max(1, int(retry_after_s or 0)),
                                },
                                extra_headers=q_hdrs,
                            )
                            return True
                        authed = True
                        worker_authenticated = True
                        worker_lane = "community"
                        worker_auth_method = "community_bip340"
                        worker_pubkey = pub_c
                    elif why_c == "community_worker_rate_limited":
                        self._send_json(
                            handler,
                            429,
                            {
                                "error": "community_worker_rate_limited",
                                "message": "Too many community worker connection attempts",
                            },
                            extra_headers={"Retry-After": "60"},
                        )
                        return True
                if not authed:
                    self._send_json(
                        handler,
                        401,
                        {
                            "error": "worker_auth_required",
                            "message": "Valid Bearer token or allowlisted BIP-340 worker signature required",
                            "methods": ["bearer", "bip340"],
                            "community_lane_enabled": self.community_workers_enabled,
                            "local_bridge_cmd": "curl -fsSL https://aichat.fyi/run.sh | sh -s -- --reuse-local-gguf",
                        },
                        extra_headers={"WWW-Authenticate": 'Bearer realm="qwencoin-worker"'},
                    )
                    return True
            else:
                # Even in local dev/anon mode, verify Bearer/BIP-340 headers if present so pubkey & mesh accounting work
                auth = str(handler.headers.get("Authorization") or "").strip()
                if self.worker_token and hmac.compare_digest(auth, f"Bearer {self.worker_token}"):
                    worker_authenticated = True
                    worker_auth_method = "bearer"
                elif handler.headers.get("X-Worker-Pubkey") and handler.headers.get("X-Worker-Sig"):
                    pubkeys = self._resolve_worker_pubkeys()
                    self.worker_pubkeys = pubkeys
                    if pubkeys:
                        ok_b, _why_b = self.bip340_verifier.verify(handler.headers, path, pubkeys)
                        if ok_b:
                            worker_authenticated = True
                            worker_auth_method = "bip340_allowlist"
                            worker_pubkey = extract_worker_pubkey(handler.headers)
                    if not worker_authenticated:
                        ok_c, _why_c, pub_c = self.bip340_verifier.verify_community_bip340(
                            handler.headers,
                            path,
                            client_ip=self._client_ip(handler),
                        )
                        if ok_c:
                            worker_authenticated = True
                            worker_auth_method = "bip340"
                            worker_pubkey = pub_c
        ws = accept_websocket_handshake(handler)
        if ws is None:
            return True
        if path == "/v1/stream":
            self._handle_ws_client_stream(handler, ws)
        else:
            self.pool.handle_worker_connection(
                ws,
                lane=worker_lane,
                pubkey=worker_pubkey,
                auth_method=worker_auth_method,
                authenticated=worker_authenticated,
            )
        return True

    def handle_http_get(self, handler: BaseHTTPRequestHandler, path: str | None = None) -> bool:
        """Handle GET/HEAD routes owned by hosted_gateway. Returns True if handled."""
        p = path if path is not None else urllib.parse.urlparse(handler.path).path

        if p in ("/v1/stream", "/v1/workers/connect"):
            return self.handle_ws_upgrade(handler, p)

        if p in ("/health", "/v1/health"):
            self._send_json(handler, 200, self.health_payload())
            return True

        if p == "/v1/workers/telemetry":
            self._send_json(handler, 200, self.workers_telemetry_payload())
            return True

        if p == "/v1/workers/leaderboard":
            qs = urllib.parse.parse_qs(urllib.parse.urlparse(handler.path).query)
            raw_lim = (qs.get("limit") or ["50"])[0]
            try:
                lim = int(raw_lim)
            except ValueError:
                lim = 50
            self._send_json(handler, 200, self.leaderboard_payload(limit=lim))
            return True

        if p == "/v1/models":
            self._send_json(handler, 200, {"object": "list", "data": self.list_models_payload()})
            return True

        if p == "/v1/peers":
            self._send_json(handler, 200, self.peers_payload())
            return True

        if p == "/v1/rails":
            rails_data = list_nontraditional_rails()
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "object": "list",
                    "enabled_count": sum(1 for r in rails_data if r.get("enabled")),
                    "total_count": len(rails_data),
                    "data": rails_data,
                },
            )
            return True

        if p == "/v1/pow-challenge":
            self._send_json(handler, 200, self.pow_gate.issue_challenge(self._client_ip(handler)))
            return True

        if p in ("/v1/l402/status", "/v1/l402"):
            self._send_json(handler, 200, self.l402_status_payload())
            return True

        if p.startswith("/v1/l402/invoice/"):
            ph = p[len("/v1/l402/invoice/"):].strip().strip("/")
            st = self.ledger.get_invoice_status(ph)
            if st is None:
                self._send_json(handler, 404, {"ok": False, "error": "invoice_not_found"})
                return True
            self._send_json(handler, 200, {"ok": True, **st})
            return True

        if p == "/v1/credits/balance":
            qwc_key = extract_bearer_qwc_key(
                str(handler.headers.get("Authorization") or ""),
                str(handler.headers.get("X-API-KEY") or ""),
            )
            if not qwc_key:
                self._send_json(
                    handler,
                    401,
                    {"ok": False, "error": "missing_or_invalid_api_key", "message": "Provide Authorization: Bearer qwc_<token>"},
                    extra_headers={"WWW-Authenticate": 'Bearer realm="aichat-credits"'},
                )
                return True
            bal = self.ledger.get_prepaid_balance(qwc_key)
            if bal is None:
                self._send_json(
                    handler,
                    401,
                    {"ok": False, "error": "invalid_api_key", "message": "Unknown aichat.fyi prepaid API key"},
                    extra_headers={"WWW-Authenticate": 'Bearer realm="aichat-credits"'},
                )
                return True
            self._send_json(
                handler,
                200,
                {"ok": True, "base_url": f"{self.public_base_url}/v1", **bal},
                extra_headers={"X-Aichat-Balance-Sats": str(bal["balance_sats"])},
            )
            return True

        if p == "/.well-known/elysium.json":
            self._send_json(handler, 200, self.elysium_well_known_payload())
            return True

        if p == "/.well-known/agent-card.json":
            self._send_json(handler, 200, self.agent_card_payload())
            return True

        if p == "/llms.txt":
            self._send_text(handler, 200, self.render_llms_txt(), "text/plain; charset=utf-8")
            return True

        if p == "/v1/mcp":
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "protocol": "mcp",
                    "protocolVersion": "2025-03-26",
                    "transport": "streamable-http-jsonrpc-2.0",
                    "endpoint": f"{self.public_base_url}/v1/mcp",
                    "agent_card": f"{self.public_base_url}/.well-known/agent-card.json",
                    "tools": [t["name"] for t in self._mcp_tools_spec()],
                },
            )
            return True

        if p == "/v1/delegations/inspect":
            parsed_url = urllib.parse.urlparse(handler.path)
            qs = urllib.parse.parse_qs(parsed_url.query)
            q_tok = (qs.get("token") or [""])[0].strip()
            tok = self._extract_delegation_token(
                auth_header=str(handler.headers.get("Authorization") or ""),
                payment_token=str(
                    handler.headers.get("X-Payment-Token")
                    or handler.headers.get("X-Aichat-Payment-Token")
                    or q_tok
                    or ""
                ),
            )
            if not tok:
                self._send_json(handler, 401, {"ok": False, "error": "missing_delegation_token"})
                return True
            ok_i, reason_i, info_i = self.ledger.inspect_delegation_token(tok)
            if not ok_i:
                self._send_json(handler, 401, {"ok": False, "error": reason_i})
                return True
            self._send_json(handler, 200, {"ok": True, "status": reason_i, "delegation": info_i})
            return True

        if p in ("/", "/index.html"):
            self._send_text(
                handler,
                200,
                render_home_html(self.list_models_payload(), public_base_url=self.public_base_url),
                "text/html; charset=utf-8",
            )
            return True

        if p == "/buzz":
            self._send_text(
                handler,
                200,
                render_buzz_html(public_base_url=self.public_base_url),
                "text/html; charset=utf-8",
            )
            return True

        if p == "/lab":
            self._send_text(
                handler,
                200,
                render_lab_html(public_base_url=self.public_base_url),
                "text/html; charset=utf-8",
            )
            return True

        if p == "/rails":
            self._send_text(
                handler,
                200,
                render_rails_html(list_nontraditional_rails(), public_base_url=self.public_base_url),
                "text/html; charset=utf-8",
            )
            return True

        if p == "/run.sh":
            self._send_text(handler, 200, render_run_sh(), "text/x-shellscript; charset=utf-8")
            return True

        return False

    def handle_http_post(self, handler: BaseHTTPRequestHandler, path: str | None = None) -> bool:
        """Handle POST `/v1/*` routes owned by hosted_gateway. Returns True if handled."""
        p = path if path is not None else urllib.parse.urlparse(handler.path).path
        if p not in (
            "/v1/chat/completions",
            "/v1/invoices",
            "/v1/invoices/settle",
            "/v1/credits/fund",
            "/v1/mcp",
            "/v1/delegations",
            "/v1/delegations/revoke",
            "/v1/peers/announce",
        ):
            return False

        body, err = self._read_json(handler)
        if err is not None or body is None:
            if p == "/v1/mcp":
                self._send_json(
                    handler,
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": f"Parse error: {err or 'invalid_json'}"},
                    },
                )
                return True
            self._send_json(handler, 400, {"ok": False, "error": err or "invalid_json"})
            return True

        if p == "/v1/mcp":
            self._handle_http_mcp(handler, body)
            return True

        if p == "/v1/delegations":
            self._handle_http_delegations_mint(handler, body)
            return True

        if p == "/v1/delegations/revoke":
            self._handle_http_delegations_revoke(handler, body)
            return True

        if p == "/v1/credits/fund":
            self._handle_credits_fund(handler, body)
            return True

        if p == "/v1/peers/announce":
            ok_a, reason_a, code_a, peer_a = self.peer_registry.announce(
                body,
                client_ip=self._client_ip(handler),
            )
            if not ok_a:
                self._send_json(handler, code_a, {"ok": False, "error": reason_a})
                return True
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "status": "accepted",
                    "peer": peer_a,
                    "ttl_s": int(self.peer_registry.peer_ttl_s),
                    "probe_scheduled": True,
                },
            )
            return True

        if p == "/v1/invoices":
            raw_amt = body.get("amount_sats")
            if raw_amt is None:
                amt = self.spot_sats
            elif isinstance(raw_amt, bool) or not isinstance(raw_amt, int) or raw_amt <= 0:
                self._send_json(handler, 400, {"ok": False, "error": "invalid_amount_sats"})
                return True
            else:
                amt = raw_amt
            memo = str(body.get("memo") or "aichat.fyi inference")
            inv = self.ledger.create_invoice(amt, memo=memo)
            self._send_json(handler, 200, {"ok": True, "invoice": inv})
            return True

        if p == "/v1/invoices/settle":
            if not self.allow_test_settle:
                self._send_json(handler, 403, {"ok": False, "error": "test_settlement_disabled"})
                return True
            ph = str(body.get("payment_hash") or "").strip()
            settled = self.ledger.settle_invoice_for_test(ph)
            if settled is None:
                self._send_json(handler, 404, {"ok": False, "error": "invoice_not_found"})
                return True
            self._send_json(handler, 200, {"ok": True, "settled": settled})
            return True

        self._handle_http_chat(handler, body)
        return True

    def _handle_credits_fund(self, handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
        auth_hdr = str(handler.headers.get("Authorization") or "").strip()
        existing_key = extract_bearer_qwc_key(
            auth_hdr,
            str(body.get("api_key") or handler.headers.get("X-API-KEY") or ""),
        )
        idem_key = str(handler.headers.get("Idempotency-Key") or body.get("idempotency_key") or "").strip()

        tx_hash = str(
            body.get("tx_hash")
            or body.get("elysium_tx_hash")
            or handler.headers.get("X-Aichat-Elysium-Tx")
            or ""
        ).strip()
        macaroon = str(body.get("macaroon") or "").strip()
        preimage = str(
            body.get("preimage")
            or body.get("preimage_hex")
            or handler.headers.get("X-Aichat-Preimage")
            or ""
        ).strip()
        l402_token = str(
            body.get("l402_token")
            or body.get("payment_token")
            or handler.headers.get("X-Payment-Token")
            or handler.headers.get("X-Aichat-Payment-Token")
            or ""
        ).strip()

        is_ely = bool(tx_hash) or auth_hdr.lower().startswith("l402-elysium ")
        is_ln = bool(preimage or l402_token) or auth_hdr.lower().startswith(("l402 ", "lsat "))

        if is_ely and is_ln:
            self._send_json(
                handler,
                400,
                {"ok": False, "error": "ambiguous_payment_proof", "message": "Provide either Elysium tx_hash or Lightning preimage/l402_token, not both."},
            )
            return

        if is_ely:
            code, payload = self.ledger.fund_prepaid_elysium(
                tx_hash=tx_hash,
                auth_header=auth_hdr if auth_hdr.lower().startswith("l402-elysium ") else "",
                macaroon=macaroon,
                api_key=existing_key,
                idempotency_key=idem_key,
                spot_sats=self.spot_sats,
            )
        elif is_ln:
            code, payload = self.ledger.fund_prepaid_l402(
                auth_header=auth_hdr if auth_hdr.lower().startswith(("l402 ", "lsat ")) else "",
                preimage_hex=preimage,
                l402_token=l402_token,
                api_key=existing_key,
                idempotency_key=idem_key,
            )
        else:
            self._send_json(
                handler,
                400,
                {
                    "ok": False,
                    "error": "missing_payment_proof",
                    "message": "Provide tx_hash (Elysium 99901 HYPE) or preimage/l402_token (Lightning BOLT11/L402).",
                },
            )
            return

        extra_hdrs: dict[str, str] = {}
        if code == 200:
            payload["base_url"] = f"{self.public_base_url}/v1"
            extra_hdrs["X-Aichat-Balance-Sats"] = str(payload.get("balance_sats", 0))
        self._send_json(handler, code, payload, extra_headers=extra_hdrs)

    @staticmethod
    def _resolve_usage_counts(
        usage: dict[str, Any],
        eff_messages: list[dict[str, Any]],
        output_text: str,
    ) -> tuple[int, int, dict[str, Any]]:
        pt = int(usage.get("prompt_tokens") or 0)
        ct = int(usage.get("completion_tokens") or 0)
        if pt == 0 and ct == 0:
            pt = estimate_prompt_tokens(eff_messages)
            ct = estimate_completion_tokens_from_text(output_text)
        norm = {
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": pt + ct,
        }
        return pt, ct, norm

    def _handle_http_chat(self, handler: BaseHTTPRequestHandler, req: dict[str, Any]) -> None:
        client_ip = self._client_ip(handler)
        spec = self.resolve_model(str(req.get("model") or ""))
        messages = req.get("messages")
        if not isinstance(messages, list) or not messages:
            self._send_json(handler, 400, {"error": "messages list is required"})
            return

        if self.pool.live_worker_count_for(spec.repo_id) == 0:
            live_models = [m["id"] for m in self.list_models_payload() if m["live_workers"] > 0]
            self._send_json(
                handler,
                503,
                {
                    "error": f"no_live_worker_for_model:{spec.repo_id}",
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "available_live_models": live_models,
                },
                extra_headers={
                    "X-Qwencoin-HF-Repo": spec.repo_id,
                    "X-Qwencoin-Run-Local": spec.local_cmd,
                },
            )
            return

        eff_messages = self._prepare_messages(messages, spec=spec)
        raw_mt = req.get("max_tokens")
        req_mt = int(raw_mt) if isinstance(raw_mt, int) and not isinstance(raw_mt, bool) else None
        ok_auth, auth_res = self.authorize_request(
            client_ip=client_ip,
            requested_max_tokens=req_mt,
            auth_header=str(handler.headers.get("Authorization") or ""),
            pow_raw=handler.headers.get("X-Qwencoin-Work") or req.get("pow"),
            preimage_hex=str(handler.headers.get("X-Aichat-Preimage") or req.get("preimage") or ""),
            payment_token=str(
                handler.headers.get("X-Payment-Token")
                or handler.headers.get("X-Aichat-Payment-Token")
                or req.get("payment_token")
                or ""
            ),
            elysium_tx_hash=str(handler.headers.get("X-Aichat-Elysium-Tx") or req.get("elysium_tx_hash") or ""),
            api_key=str(handler.headers.get("X-API-KEY") or ""),
            messages=eff_messages,
            spec=spec,
        )
        if not ok_auth:
            if auth_res.get("http_status") == 401:
                self._send_json(
                    handler,
                    401,
                    {"error": auth_res["error"]},
                    extra_headers={"WWW-Authenticate": 'Bearer realm="aichat-credits"'},
                )
                return
            hdrs = {
                "WWW-Authenticate": auth_res["invoice"]["l402_header"],
                "X-Payment-Required": "x402, L402, L402-Elysium, Bearer qwc_, Bearer qwd1",
                "X-Qwencoin-HF-Repo": spec.repo_id,
                "X-Qwencoin-Run-Local": spec.local_cmd,
            }
            if "balance_sats" in auth_res:
                hdrs["X-Aichat-Balance-Sats"] = str(auth_res["balance_sats"])
            self._send_json(handler, 402, auth_res, extra_headers=hdrs)
            return

        rail = str(auth_res["rail"])
        reservation_id = str(auth_res.get("reservation_id") or "")
        finalized = False
        ip_slot_acquired = False
        ev_iter: Any = None
        streamed_parts: list[str] = []
        had_worker_error = False
        receipt_stub_id = ""

        try:
            # Free-tier / single-shot requests respect the per-IP PoW concurrency slot;
            # prepaid credit vault accounts are bounded atomically by their sat balance + WorkerPool queue.
            if rail != "prepaid_vault":
                if not self.pow_gate.try_acquire_ip_slot(client_ip):
                    self._send_json(
                        handler,
                        429,
                        {"error": "too_many_concurrent_requests", "local_cmd": spec.local_cmd, "hf_repo": spec.repo_id},
                    )
                    return
                ip_slot_acquired = True

            try:
                worker_id, ev_iter = self.pool.stream_chat(
                    model_id=spec.repo_id,
                    messages=eff_messages,
                    max_tokens=int(auth_res["max_tokens"]),
                    temperature=req.get("temperature") if isinstance(req.get("temperature"), (int, float)) else None,
                    tools=req.get("tools") if isinstance(req.get("tools"), list) else None,
                )
            except RuntimeError as exc:
                err_hdrs: dict[str, str] = {}
                if reservation_id and not finalized:
                    ref = self.ledger.refund_reservation(reservation_id, reason=str(exc))
                    finalized = True
                    if ref is not None:
                        err_hdrs["X-Aichat-Balance-Sats"] = str(ref["balance_sats"])
                        err_hdrs["X-Aichat-Cost-Sats"] = "0"
                        err_hdrs["X-Aichat-Refunded-Sats"] = str(ref["refunded_sats"])
                self._send_json(
                    handler,
                    503,
                    {
                        "error": str(exc),
                        "hf_repo": spec.repo_id,
                        "huggingface_url": spec.huggingface_url,
                        "local_cmd": spec.local_cmd,
                    },
                    extra_headers=err_hdrs,
                )
                return

            stream = bool(req.get("stream", False))
            cid = f"chatcmpl-hgw-{int(time.time() * 1000)}"
            cost_sats = int(auth_res["cost_sats"])

            if stream:
                receipt_stub = self.ledger.record_receipt(
                    model=spec.repo_id,
                    hf_repo=spec.repo_id,
                    rail=rail,
                    cost_sats=cost_sats,
                    worker_id=worker_id,
                )
                receipt_stub_id = receipt_stub["receipt_id"]
                handler.close_connection = True
                handler.send_response(200)
                self._send_cors(handler)
                handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
                handler.send_header("Cache-Control", "no-cache")
                handler.send_header("Connection", "close")
                handler.send_header("X-Qwencoin-HF-Repo", spec.repo_id)
                handler.send_header("X-Qwencoin-Run-Local", spec.local_cmd)
                handler.send_header("X-Aichat-Rail", rail)
                handler.send_header("X-Aichat-Cost-Sats", str(cost_sats))
                handler.send_header("X-Aichat-Receipt-Id", receipt_stub_id)
                if reservation_id:
                    handler.send_header("X-Aichat-Balance-Sats", str(auth_res["balance_sats"]))
                    handler.send_header("X-Aichat-Reserved-Sats", str(auth_res["reserved_sats"]))
                if auth_res.get("tx_hash"):
                    handler.send_header("X-Aichat-Tx-Hash", str(auth_res["tx_hash"]))
                if isinstance(auth_res.get("delegation"), dict):
                    handler.send_header("X-Aichat-Budget-Remaining-Sats", str(auth_res["delegation"]["remaining_sats"]))
                    handler.send_header("X-Aichat-Delegation-Id", str(auth_res["delegation"]["token_id"]))
                handler.end_headers()
                try:
                    for ev in ev_iter:
                        et = str(ev.get("type") or "")
                        if et == "delta":
                            piece = str(ev.get("content") or "")
                            if piece:
                                streamed_parts.append(piece)
                            chunk = {
                                "id": cid,
                                "object": "chat.completion.chunk",
                                "created": int(time.time()),
                                "model": spec.repo_id,
                                "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
                            }
                            handler.wfile.write(("data: " + json.dumps(chunk, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                            handler.wfile.flush()
                        elif et == "done":
                            usage_raw = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
                            pt, ct, norm_usage = self._resolve_usage_counts(usage_raw, eff_messages, "".join(streamed_parts))
                            settlement: dict[str, Any] | None = None
                            eff_sse_cost = cost_sats
                            if reservation_id and not finalized:
                                settlement = self.ledger.settle_reservation(
                                    reservation_id,
                                    model_id=spec.repo_id,
                                    prompt_tokens=pt,
                                    completion_tokens=ct,
                                    receipt_id=receipt_stub_id,
                                )
                                finalized = True
                                if settlement is not None:
                                    eff_sse_cost = int(settlement["cost_sats"])
                                    self.ledger.update_receipt(
                                        receipt_stub_id,
                                        cost_sats=eff_sse_cost,
                                        prompt_tokens=pt,
                                        completion_tokens=ct,
                                    )
                            self._record_worker_credit_from_done(
                                receipt_id=receipt_stub_id,
                                spec=spec,
                                rail=rail,
                                cost_sats=eff_sse_cost,
                                done_ev=ev,
                                prompt_tokens=pt,
                                completion_tokens=ct,
                            )
                            fin: dict[str, Any] = {
                                "id": cid,
                                "object": "chat.completion.chunk",
                                "created": int(time.time()),
                                "model": spec.repo_id,
                                "choices": [{"index": 0, "delta": {}, "finish_reason": str(ev.get("finish_reason") or "stop")}],
                            }
                            if settlement is not None:
                                fin["usage"] = norm_usage
                                fin["qwencoin"] = {
                                    "receipt_id": receipt_stub_id,
                                    "cost_sats": settlement["cost_sats"],
                                    "reserved_sats": settlement["reserved_sats"],
                                    "refunded_sats": settlement["refunded_sats"],
                                    "balance_sats": settlement["balance_sats"],
                                }
                            handler.wfile.write(("data: " + json.dumps(fin, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                            handler.wfile.write(b"data: [DONE]\n\n")
                            handler.wfile.flush()
                            break
                        elif et == "error":
                            had_worker_error = True
                            ref_info: dict[str, Any] | None = None
                            if reservation_id and not finalized:
                                ref_info = self.ledger.refund_reservation(
                                    reservation_id, reason=str(ev.get("error") or "worker_error")
                                )
                                finalized = True
                                self.ledger.update_receipt(receipt_stub_id, cost_sats=0, prompt_tokens=0, completion_tokens=0)
                            err_chunk: dict[str, Any] = {"error": {"message": str(ev.get("error") or "worker_error")}}
                            if ref_info is not None:
                                err_chunk["qwencoin"] = {
                                    "cost_sats": 0,
                                    "refunded_sats": ref_info["refunded_sats"],
                                    "balance_sats": ref_info["balance_sats"],
                                }
                            handler.wfile.write(("data: " + json.dumps(err_chunk, ensure_ascii=False) + "\n\ndata: [DONE]\n\n").encode("utf-8"))
                            handler.wfile.flush()
                            break
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            # Non-streaming response
            finish_reason = "stop"
            usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            done_received = False
            done_ev: dict[str, Any] = {}
            eff_worker_id = worker_id
            for ev in ev_iter:
                et = str(ev.get("type") or "")
                if et == "delta":
                    streamed_parts.append(str(ev.get("content") or ""))
                elif et == "done":
                    done_received = True
                    done_ev = ev
                    eff_worker_id = str(ev.get("worker_id") or worker_id)
                    finish_reason = str(ev.get("finish_reason") or "stop")
                    if isinstance(ev.get("usage"), dict):
                        usage = ev["usage"]
                    break
                elif et == "error":
                    had_worker_error = True
                    err_hdrs = {}
                    if reservation_id and not finalized:
                        ref = self.ledger.refund_reservation(
                            reservation_id, reason=str(ev.get("error") or "worker_error")
                        )
                        finalized = True
                        if ref is not None:
                            err_hdrs["X-Aichat-Balance-Sats"] = str(ref["balance_sats"])
                            err_hdrs["X-Aichat-Cost-Sats"] = "0"
                            err_hdrs["X-Aichat-Refunded-Sats"] = str(ref["refunded_sats"])
                    self._send_json(
                        handler,
                        502,
                        {"error": str(ev.get("error") or "worker_error")},
                        extra_headers=err_hdrs,
                    )
                    return

            if reservation_id and not done_received and not streamed_parts:
                had_worker_error = True
                ref = self.ledger.refund_reservation(reservation_id, reason="worker_closed_empty")
                finalized = True
                err_hdrs = {}
                if ref is not None:
                    err_hdrs["X-Aichat-Balance-Sats"] = str(ref["balance_sats"])
                    err_hdrs["X-Aichat-Cost-Sats"] = "0"
                    err_hdrs["X-Aichat-Refunded-Sats"] = str(ref["refunded_sats"])
                self._send_json(handler, 502, {"error": "worker_closed_empty"}, extra_headers=err_hdrs)
                return

            output_text = "".join(streamed_parts)
            eff_cost_sats = cost_sats
            settlement_ns: dict[str, Any] | None = None
            if reservation_id:
                pt, ct, norm_usage = self._resolve_usage_counts(usage, eff_messages, output_text)
                usage = norm_usage
                settlement_ns = self.ledger.settle_reservation(
                    reservation_id,
                    model_id=spec.repo_id,
                    prompt_tokens=pt,
                    completion_tokens=ct,
                )
                finalized = True
                if settlement_ns is not None:
                    eff_cost_sats = int(settlement_ns["cost_sats"])

            receipt = self.ledger.record_receipt(
                model=spec.repo_id,
                hf_repo=spec.repo_id,
                rail=rail,
                cost_sats=eff_cost_sats,
                worker_id=eff_worker_id,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
            )
            p_tok_c = int(usage.get("prompt_tokens") or 0)
            c_tok_c = int(usage.get("completion_tokens") or 0)
            if c_tok_c <= 0 and output_text:
                c_tok_c = max(len(streamed_parts), len(output_text) // 4, 1)
            credit = self._record_worker_credit_from_done(
                receipt_id=receipt["receipt_id"],
                spec=spec,
                rail=rail,
                cost_sats=eff_cost_sats,
                done_ev=done_ev,
                prompt_tokens=p_tok_c,
                completion_tokens=c_tok_c,
            )
            resp_obj = {
                "id": cid,
                "object": "chat.completion",
                "created": int(time.time()),
                "model": spec.repo_id,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": output_text},
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": usage,
                "qwencoin": {
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "receipt": receipt,
                    "hedged": bool(done_ev.get("hedged")),
                },
            }
            if credit is not None:
                resp_obj["qwencoin"]["worker_credit"] = credit
            extra_hdrs = {
                "X-Qwencoin-HF-Repo": spec.repo_id,
                "X-Qwencoin-Run-Local": spec.local_cmd,
                "X-Aichat-Rail": rail,
                "X-Aichat-Cost-Sats": str(eff_cost_sats),
                "X-Aichat-Receipt-Id": receipt["receipt_id"],
                "X-Aichat-Hedged": "1" if done_ev.get("hedged") else "0",
            }
            if settlement_ns is not None:
                extra_hdrs["X-Aichat-Balance-Sats"] = str(settlement_ns["balance_sats"])
                extra_hdrs["X-Aichat-Reserved-Sats"] = str(settlement_ns["reserved_sats"])
                extra_hdrs["X-Aichat-Refunded-Sats"] = str(settlement_ns["refunded_sats"])
                resp_obj["qwencoin"]["prepaid_billing"] = settlement_ns
            if auth_res.get("tx_hash"):
                extra_hdrs["X-Aichat-Tx-Hash"] = str(auth_res["tx_hash"])
                resp_obj["qwencoin"]["elysium_tx"] = auth_res.get("elysium_tx")
            if isinstance(auth_res.get("delegation"), dict):
                extra_hdrs["X-Aichat-Budget-Remaining-Sats"] = str(auth_res["delegation"]["remaining_sats"])
                extra_hdrs["X-Aichat-Delegation-Id"] = str(auth_res["delegation"]["token_id"])
                resp_obj["qwencoin"]["delegation"] = auth_res["delegation"]
            self._send_json(
                handler,
                200,
                resp_obj,
                extra_headers=extra_hdrs,
            )
        finally:
            if ev_iter is not None and hasattr(ev_iter, "close"):
                try:
                    ev_iter.close()
                except Exception:  # noqa: BLE001
                    pass
            if reservation_id and not finalized:
                if had_worker_error or not streamed_parts:
                    self.ledger.refund_reservation(reservation_id, reason="request_aborted_or_error")
                    if receipt_stub_id:
                        self.ledger.update_receipt(receipt_stub_id, cost_sats=0, prompt_tokens=0, completion_tokens=0)
                else:
                    pt = estimate_prompt_tokens(eff_messages)
                    ct = estimate_completion_tokens_from_text("".join(streamed_parts))
                    settled_abort = self.ledger.settle_reservation(
                        reservation_id,
                        model_id=spec.repo_id,
                        prompt_tokens=pt,
                        completion_tokens=ct,
                        receipt_id=receipt_stub_id,
                    )
                    if receipt_stub_id and settled_abort is not None:
                        self.ledger.update_receipt(
                            receipt_stub_id,
                            cost_sats=int(settled_abort["cost_sats"]),
                            prompt_tokens=pt,
                            completion_tokens=ct,
                        )
            if ip_slot_acquired:
                self.pow_gate.release_ip_slot(client_ip)

    def _record_worker_credit_from_done(
        self,
        *,
        receipt_id: str,
        spec: ModelTierSpec,
        rail: str,
        cost_sats: int,
        done_ev: dict[str, Any],
        prompt_tokens: int,
        completion_tokens: int,
    ) -> dict[str, Any] | None:
        worker_pub = str(done_ev.get("worker_pubkey") or "").strip().lower()
        if not worker_pub:
            return None
        return self.ledger.record_worker_credit(
            receipt_id=receipt_id,
            worker_pubkey=worker_pub,
            payout_address=str(done_ev.get("worker_payout_address") or ""),
            payout_rail=str(done_ev.get("worker_payout_rail") or "none"),
            model=spec.repo_id,
            rail=rail,
            cost_sats=cost_sats,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            ttft_ms=done_ev.get("ttft_ms") if isinstance(done_ev.get("ttft_ms"), (int, float)) else None,
            tps=done_ev.get("tps") if isinstance(done_ev.get("tps"), (int, float)) else None,
            hedged=bool(done_ev.get("hedged")),
        )

    def _handle_ws_client_stream(self, handler: BaseHTTPRequestHandler, ws: WSConnection) -> None:
        """Buzz v1.0.11 `wss:` native WebSocket streaming protocol."""
        client_ip = self._client_ip(handler)

        def _ws_err(err_msg: str, **extra: Any) -> None:
            ws.send_json({"type": "error", "error": err_msg, "message": err_msg, **extra})

        try:
            while True:
                msg = ws.recv_json()
                if not isinstance(msg, dict):
                    continue
                mtype = str(msg.get("type") or "")
                if mtype == "ping":
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                if mtype == "cancel":
                    ws.send_json({"type": "cancelled", "ok": True})
                    continue
                if mtype == "pow_challenge":
                    ws.send_json({"type": "pow_challenge", **self.pow_gate.issue_challenge(client_ip)})
                    continue
                if mtype != "chat":
                    _ws_err(f"unsupported_message_type:{mtype}")
                    continue

                spec = self.resolve_model(str(msg.get("model") or ""))
                messages = msg.get("messages")
                if not isinstance(messages, list) or not messages:
                    _ws_err("messages list is required")
                    continue

                if self.pool.live_worker_count_for(spec.repo_id) == 0:
                    live_models = [m["id"] for m in self.list_models_payload() if m["live_workers"] > 0]
                    _ws_err(
                        f"no_live_worker_for_model:{spec.repo_id}",
                        hf_repo=spec.repo_id,
                        local_cmd=spec.local_cmd,
                        available_live_models=live_models,
                    )
                    continue

                eff_messages = self._prepare_messages(messages, spec=spec)
                raw_mt = msg.get("max_tokens")
                req_mt = int(raw_mt) if isinstance(raw_mt, int) and not isinstance(raw_mt, bool) else None
                ok_auth, auth_res = self.authorize_request(
                    client_ip=client_ip,
                    requested_max_tokens=req_mt,
                    auth_header=str(msg.get("authorization") or handler.headers.get("Authorization") or ""),
                    pow_raw=msg.get("pow") or handler.headers.get("X-Qwencoin-Work"),
                    preimage_hex=str(msg.get("preimage") or handler.headers.get("X-Aichat-Preimage") or ""),
                    payment_token=str(
                        msg.get("payment_token")
                        or handler.headers.get("X-Payment-Token")
                        or handler.headers.get("X-Aichat-Payment-Token")
                        or ""
                    ),
                    elysium_tx_hash=str(
                        msg.get("elysium_tx_hash")
                        or handler.headers.get("X-Aichat-Elysium-Tx")
                        or ""
                    ),
                    api_key=str(msg.get("api_key") or handler.headers.get("X-API-KEY") or ""),
                    messages=eff_messages,
                    spec=spec,
                )
                if not ok_auth:
                    if auth_res.get("http_status") == 401:
                        _ws_err("invalid_api_key", code="invalid_api_key")
                        continue
                    pr_msg: dict[str, Any] = {
                        "type": "payment_required",
                        "model": spec.repo_id,
                        "invoice": auth_res["invoice"],
                        "bolt11": auth_res["bolt11"],
                        "ln_live": auth_res.get("ln_live", False),
                        "ln_provider": auth_res.get("ln_provider", "stub"),
                        "elysium_door": auth_res.get("elysium_door"),
                        "L402-Elysium": auth_res.get("L402-Elysium"),
                        "prepaid_fund_url": auth_res.get("prepaid_fund_url"),
                        "x402": auth_res.get("x402"),
                        "amount_sats": auth_res["amount_sats"],
                        "address": auth_res["address"],
                        "bip21_uri": auth_res["bip21_uri"],
                        "summary": auth_res["summary"],
                        "reason": auth_res["reason"],
                        "pow_challenge": auth_res["pow_challenge"],
                        "hf_repo": spec.repo_id,
                        "huggingface_url": spec.huggingface_url,
                        "local_cmd": spec.local_cmd,
                        "llama_cmd": spec.llama_cmd,
                        "local_hf": auth_res["local_hf"],
                        "doors": auth_res["doors"],
                    }
                    if "prepaid_vault" in auth_res:
                        pr_msg["prepaid_vault"] = auth_res["prepaid_vault"]
                        pr_msg["balance_sats"] = auth_res["balance_sats"]
                    ws.send_json(pr_msg)
                    continue

                rail = str(auth_res["rail"])
                reservation_id = str(auth_res.get("reservation_id") or "")
                finalized = False
                ip_slot_acquired = False
                ev_iter: Any = None
                streamed_parts: list[str] = []
                had_err = False
                cancelled = False

                try:
                    if rail != "prepaid_vault":
                        if not self.pow_gate.try_acquire_ip_slot(client_ip):
                            _ws_err("too_many_concurrent_requests", local_cmd=spec.local_cmd)
                            continue
                        ip_slot_acquired = True

                    worker_id, ev_iter = self.pool.stream_chat(
                        model_id=spec.repo_id,
                        messages=eff_messages,
                        max_tokens=int(auth_res["max_tokens"]),
                        temperature=msg.get("temperature") if isinstance(msg.get("temperature"), (int, float)) else None,
                        tools=msg.get("tools") if isinstance(msg.get("tools"), list) else None,
                    )
                    meta_msg: dict[str, Any] = {
                        "type": "meta",
                        "route": "hosted_wss",
                        "model": spec.repo_id,
                        "hf_repo": spec.repo_id,
                        "huggingface_url": spec.huggingface_url,
                        "local_cmd": spec.local_cmd,
                        "llama_cmd": spec.llama_cmd,
                        "tier": spec.tier_id,
                        "rail": rail,
                        "cost_sats": int(auth_res["cost_sats"]),
                        "worker_id": worker_id,
                    }
                    if reservation_id:
                        meta_msg["reserved_sats"] = int(auth_res["reserved_sats"])
                        meta_msg["balance_sats"] = int(auth_res["balance_sats"])
                    if isinstance(auth_res.get("delegation"), dict):
                        meta_msg["delegation"] = auth_res["delegation"]
                    ws.send_json(meta_msg)

                    usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                    done_ev_ws: dict[str, Any] = {}
                    eff_worker_id_ws = worker_id
                    for ev in ev_iter:
                        try:
                            rdy, _, _ = select.select([ws.sock], [], [], 0.0)
                        except (OSError, ValueError):
                            rdy = []
                        if rdy:
                            ctrl = ws.recv_json()
                            if isinstance(ctrl, dict) and str(ctrl.get("type") or "") == "cancel":
                                cancelled = True
                                cancel_payload: dict[str, Any] = {"type": "cancelled", "ok": True}
                                if reservation_id and not finalized:
                                    if streamed_parts:
                                        pt = estimate_prompt_tokens(eff_messages)
                                        ct = estimate_completion_tokens_from_text("".join(streamed_parts))
                                        set_c = self.ledger.settle_reservation(
                                            reservation_id,
                                            model_id=spec.repo_id,
                                            prompt_tokens=pt,
                                            completion_tokens=ct,
                                        )
                                    else:
                                        set_c = self.ledger.refund_reservation(reservation_id, reason="ws_cancelled")
                                    finalized = True
                                    if set_c is not None:
                                        cancel_payload["cost_sats"] = set_c["cost_sats"]
                                        cancel_payload["refunded_sats"] = set_c["refunded_sats"]
                                        cancel_payload["balance_sats"] = set_c["balance_sats"]
                                ws.send_json(cancel_payload)
                                break
                        et = str(ev.get("type") or "")
                        if et == "delta":
                            piece = str(ev.get("content") or "")
                            if piece:
                                streamed_parts.append(piece)
                            ws.send_json({"type": "delta", "content": piece})
                        elif et == "done":
                            done_ev_ws = ev
                            eff_worker_id_ws = str(ev.get("worker_id") or worker_id)
                            if isinstance(ev.get("usage"), dict):
                                usage = ev["usage"]
                            break
                        elif et == "error":
                            had_err = True
                            err_extra: dict[str, Any] = {}
                            if reservation_id and not finalized:
                                ref_w = self.ledger.refund_reservation(
                                    reservation_id, reason=str(ev.get("error") or "worker_error")
                                )
                                finalized = True
                                if ref_w is not None:
                                    err_extra["cost_sats"] = 0
                                    err_extra["refunded_sats"] = ref_w["refunded_sats"]
                                    err_extra["balance_sats"] = ref_w["balance_sats"]
                            _ws_err(str(ev.get("error") or "worker_error"), **err_extra)
                            break

                    if not had_err and not cancelled:
                        eff_cost_sats = int(auth_res["cost_sats"])
                        settlement_ws: dict[str, Any] | None = None
                        if reservation_id and not finalized:
                            pt, ct, norm_usage = self._resolve_usage_counts(usage, eff_messages, "".join(streamed_parts))
                            usage = norm_usage
                            settlement_ws = self.ledger.settle_reservation(
                                reservation_id,
                                model_id=spec.repo_id,
                                prompt_tokens=pt,
                                completion_tokens=ct,
                            )
                            finalized = True
                            if settlement_ws is not None:
                                eff_cost_sats = int(settlement_ws["cost_sats"])

                        p_tok_ws = int(usage.get("prompt_tokens") or 0)
                        c_tok_ws = int(usage.get("completion_tokens") or 0)
                        ws_text_out = "".join(streamed_parts)
                        if c_tok_ws <= 0 and ws_text_out:
                            c_tok_ws = max(len(streamed_parts), len(ws_text_out) // 4, 1)
                        receipt = self.ledger.record_receipt(
                            model=spec.repo_id,
                            hf_repo=spec.repo_id,
                            rail=rail,
                            cost_sats=eff_cost_sats,
                            worker_id=eff_worker_id_ws,
                            prompt_tokens=p_tok_ws,
                            completion_tokens=c_tok_ws,
                        )
                        credit_ws = self._record_worker_credit_from_done(
                            receipt_id=receipt["receipt_id"],
                            spec=spec,
                            rail=rail,
                            cost_sats=eff_cost_sats,
                            done_ev=done_ev_ws,
                            prompt_tokens=p_tok_ws,
                            completion_tokens=c_tok_ws,
                        )
                        done_msg: dict[str, Any] = {
                            "type": "done",
                            "receipt": receipt,
                            "hf_repo": spec.repo_id,
                            "huggingface_url": spec.huggingface_url,
                            "local_cmd": spec.local_cmd,
                            "llama_cmd": spec.llama_cmd,
                            "hedged": bool(done_ev_ws.get("hedged")),
                        }
                        if credit_ws is not None:
                            done_msg["worker_credit"] = credit_ws
                        if settlement_ws is not None:
                            done_msg["usage"] = usage
                            done_msg["cost_sats"] = settlement_ws["cost_sats"]
                            done_msg["reserved_sats"] = settlement_ws["reserved_sats"]
                            done_msg["refunded_sats"] = settlement_ws["refunded_sats"]
                            done_msg["balance_sats"] = settlement_ws["balance_sats"]
                        ws.send_json(done_msg)
                except RuntimeError as exc:
                    had_err = True
                    err_extra = {}
                    if reservation_id and not finalized:
                        ref_r = self.ledger.refund_reservation(reservation_id, reason=str(exc))
                        finalized = True
                        if ref_r is not None:
                            err_extra["cost_sats"] = 0
                            err_extra["refunded_sats"] = ref_r["refunded_sats"]
                            err_extra["balance_sats"] = ref_r["balance_sats"]
                    _ws_err(str(exc), hf_repo=spec.repo_id, local_cmd=spec.local_cmd, **err_extra)
                finally:
                    if ev_iter is not None and hasattr(ev_iter, "close"):
                        try:
                            ev_iter.close()
                        except Exception:  # noqa: BLE001
                            pass
                    if reservation_id and not finalized:
                        if had_err or not streamed_parts:
                            self.ledger.refund_reservation(reservation_id, reason="ws_aborted_or_disconnected")
                        else:
                            pt = estimate_prompt_tokens(eff_messages)
                            ct = estimate_completion_tokens_from_text("".join(streamed_parts))
                            self.ledger.settle_reservation(
                                reservation_id,
                                model_id=spec.repo_id,
                                prompt_tokens=pt,
                                completion_tokens=ct,
                            )
                    if ip_slot_acquired:
                        self.pow_gate.release_ip_slot(client_ip)
        except (WebSocketClosed, OSError, json.JSONDecodeError):
            pass
        finally:
            ws.close()

    def _handle_http_delegations_mint(self, handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
        """Mint a cryptographically scoped budget delegation token (qwd1.*) via admin, parent sub-delegation, L402, or Elysium."""
        auth_hdr = str(handler.headers.get("Authorization") or "").strip()
        ptok = str(
            handler.headers.get("X-Payment-Token")
            or handler.headers.get("X-Aichat-Payment-Token")
            or body.get("payment_token")
            or ""
        ).strip()
        pre_hex = str(handler.headers.get("X-Aichat-Preimage") or body.get("preimage") or "").strip()
        ely_tx = str(handler.headers.get("X-Aichat-Elysium-Tx") or body.get("elysium_tx_hash") or "").strip()

        raw_allowed = body.get("allowed_models")
        allowed_models: list[str] | None = None
        if raw_allowed is not None:
            if not isinstance(raw_allowed, list) or not raw_allowed or not all(isinstance(x, str) and x.strip() for x in raw_allowed):
                self._send_json(handler, 400, {"ok": False, "error": "invalid_allowed_models"})
                return
            allowed_models = [x.strip() for x in raw_allowed]

        raw_alg = str(body.get("alg") or "hmac-sha256").strip().lower()
        if raw_alg not in DELEGATION_SUPPORTED_ALGS:
            self._send_json(handler, 400, {"ok": False, "error": f"unsupported_delegation_alg:{raw_alg}"})
            return

        raw_max_sats = body.get("max_sats")
        if raw_max_sats is not None and (isinstance(raw_max_sats, bool) or not isinstance(raw_max_sats, int) or raw_max_sats <= 0):
            self._send_json(handler, 400, {"ok": False, "error": "invalid_max_sats"})
            return

        raw_ttl = body.get("ttl_secs")
        if raw_ttl is not None and (isinstance(raw_ttl, bool) or not isinstance(raw_ttl, int) or raw_ttl <= 0):
            self._send_json(handler, 400, {"ok": False, "error": "invalid_ttl_secs"})
            return

        raw_exp = body.get("expires_at")
        if raw_exp is not None and (isinstance(raw_exp, bool) or not isinstance(raw_exp, int)):
            self._send_json(handler, 400, {"ok": False, "error": "invalid_expires_at"})
            return

        raw_mt = body.get("max_tokens_per_call")
        if raw_mt is not None and (isinstance(raw_mt, bool) or not isinstance(raw_mt, int) or not (1 <= raw_mt <= 4096)):
            self._send_json(handler, 400, {"ok": False, "error": "invalid_max_tokens_per_call"})
            return

        nonce_arg = body.get("nonce")
        nonce_val = str(nonce_arg).strip() if nonce_arg is not None else None

        # 1. Parent delegation sub-delegation (strict attenuation: budget, models, expiry, max_tokens)
        parent_tok = self._extract_delegation_token(
            auth_header=auth_hdr,
            payment_token=str(body.get("parent_token") or ptok),
        )
        if parent_tok:
            if raw_max_sats is None:
                self._send_json(handler, 400, {"ok": False, "error": "max_sats_required_for_sub_delegation"})
                return
            ok_sub, reason_sub, res_sub = self.ledger.sub_delegate_token(
                parent_tok,
                max_sats=int(raw_max_sats),
                allowed_models=allowed_models,
                ttl_secs=int(raw_ttl) if raw_ttl is not None else None,
                expires_at=int(raw_exp) if raw_exp is not None else None,
                max_tokens_per_call=int(raw_mt) if raw_mt is not None else None,
                alg=raw_alg,
                nonce=nonce_val,
            )
            if not ok_sub:
                code = 403 if ("exceed" in reason_sub or "after_parent" in reason_sub or "revoked" in reason_sub or "insufficient" in reason_sub) else 401
                self._send_json(handler, code, {"ok": False, "error": reason_sub})
                return
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "mode": "sub_delegation",
                    "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                    **res_sub,
                },
            )
            return

        # 2. Admin / operator minting
        if self._is_admin_request(handler):
            eff_max = int(raw_max_sats) if raw_max_sats is not None else (self.spot_sats * 4)
            try:
                minted = self.ledger.mint_delegation_token(
                    max_sats=eff_max,
                    allowed_models=allowed_models,
                    ttl_secs=int(raw_ttl) if raw_ttl is not None else 3600,
                    expires_at=int(raw_exp) if raw_exp is not None else None,
                    max_tokens_per_call=int(raw_mt) if raw_mt is not None else 4096,
                    alg=raw_alg,
                    funding_ref="admin",
                    nonce=nonce_val,
                )
            except ValueError as exc:
                self._send_json(handler, 400, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "mode": "admin",
                    "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                    **minted,
                },
            )
            return

        # Normalize payment_token alias for L402 / L402-Elysium funding
        eff_auth = auth_hdr
        if ptok and not pre_hex and not ely_tx and not eff_auth.lower().startswith(("l402 ", "lsat ", "l402-elysium ")):
            if ptok.lower().startswith(("l402 ", "lsat ", "l402-elysium ")):
                eff_auth = ptok
            elif ":" in ptok:
                eff_auth = f"L402 {ptok}"
            else:
                pre_hex = ptok

        # 3. Funded via verified Elysium 99901 HYPE tx
        if ely_tx or eff_auth.lower().startswith("l402-elysium "):
            ok_e, reason_e, tx_info = self.ledger.verify_and_consume_elysium_tx(
                auth_header=eff_auth,
                tx_hash=ely_tx,
            )
            if not ok_e:
                self._send_json(handler, 402, {"ok": False, "error": reason_e})
                return
            val_wei = int(tx_info.get("value_wei") or "0")
            min_wei = max(1, int(self.ledger.elysium_door.min_wei))
            funded_sats = max(self.spot_sats, (val_wei // min_wei) * self.spot_sats)
            eff_max = int(raw_max_sats) if raw_max_sats is not None else funded_sats
            if eff_max > funded_sats:
                eff_max = funded_sats
            try:
                minted = self.ledger.mint_delegation_token(
                    max_sats=eff_max,
                    allowed_models=allowed_models,
                    ttl_secs=int(raw_ttl) if raw_ttl is not None else 3600,
                    expires_at=int(raw_exp) if raw_exp is not None else None,
                    max_tokens_per_call=int(raw_mt) if raw_mt is not None else 4096,
                    alg=raw_alg,
                    funding_ref=f"elysium:{tx_info.get('tx_hash', '')}",
                    nonce=nonce_val,
                )
            except ValueError as exc:
                self._send_json(handler, 400, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "mode": "elysium_funded",
                    "funded_sats": funded_sats,
                    "elysium_tx": tx_info,
                    "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                    **minted,
                },
            )
            return

        # 4. Funded via LN BOLT11 / L402 paid invoice
        if pre_hex or eff_auth.lower().startswith(("l402 ", "lsat ")):
            ok_p, reason_p, funded_sats = self.ledger.verify_and_consume_l402(
                auth_header=eff_auth,
                preimage_hex=pre_hex,
                min_sats=1,
            )
            if not ok_p:
                self._send_json(handler, 402, {"ok": False, "error": reason_p})
                return
            eff_max = int(raw_max_sats) if raw_max_sats is not None else funded_sats
            if eff_max > funded_sats:
                eff_max = funded_sats
            try:
                minted = self.ledger.mint_delegation_token(
                    max_sats=eff_max,
                    allowed_models=allowed_models,
                    ttl_secs=int(raw_ttl) if raw_ttl is not None else 3600,
                    expires_at=int(raw_exp) if raw_exp is not None else None,
                    max_tokens_per_call=int(raw_mt) if raw_mt is not None else 4096,
                    alg=raw_alg,
                    funding_ref=f"l402:{funded_sats}sats",
                    nonce=nonce_val,
                )
            except ValueError as exc:
                self._send_json(handler, 400, {"ok": False, "error": str(exc)})
                return
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "mode": "l402_funded",
                    "funded_sats": funded_sats,
                    "bip340_pubkey": self.ledger.delegation_pubkey_hex,
                    **minted,
                },
            )
            return

        # 5. Unfunded -> HTTP 402 structured quote for funding a prepaid delegation key
        spec = self.resolve_model(allowed_models[0] if allowed_models else None)
        quote_sats = int(raw_max_sats) if raw_max_sats is not None else (self.spot_sats * 4)
        inv = self.ledger.create_invoice(quote_sats, memo="aichat.fyi prepaid delegation key")
        ch = self.pow_gate.issue_challenge(self._client_ip(handler))
        payload402 = build_402_payload(
            hf_repo=spec.repo_id,
            llama_cmd=spec.llama_cmd,
            invoice=inv,
            pow_challenge=ch,
            reason="Fund a scoped delegation token via L402, L402-Elysium, parent Bearer qwd1.* sub-delegation, or admin bearer token.",
            public_base_url=self.public_base_url,
            resource="/v1/delegations",
        )
        self._send_json(
            handler,
            402,
            payload402,
            extra_headers={
                "WWW-Authenticate": inv["l402_header"],
                "X-Payment-Required": "x402, L402, L402-Elysium, Bearer qwc_, Bearer qwd1",
            },
        )

    def _handle_http_delegations_revoke(self, handler: BaseHTTPRequestHandler, body: dict[str, Any]) -> None:
        """Revoke a delegation token (self-revocation by token bearer or operator revocation via admin token)."""
        is_admin = self._is_admin_request(handler)
        tok = self._extract_delegation_token(
            auth_header=str(handler.headers.get("Authorization") or ""),
            payment_token=str(body.get("token") or handler.headers.get("X-Payment-Token") or ""),
        )
        tid = str(body.get("token_id") or "").strip()
        if is_admin:
            ok_r, reason_r, info_r = self.ledger.revoke_delegation_token(token_id=tid, token=tok)
            if not ok_r:
                self._send_json(handler, 400, {"ok": False, "error": reason_r})
                return
            self._send_json(handler, 200, {"ok": True, **info_r})
            return
        if not tok:
            self._send_json(handler, 401, {"ok": False, "error": "delegation_token_or_admin_required"})
            return
        ok_r, reason_r, info_r = self.ledger.revoke_delegation_token(token=tok)
        if not ok_r:
            self._send_json(handler, 401, {"ok": False, "error": reason_r})
            return
        self._send_json(handler, 200, {"ok": True, **info_r})

    def _mcp_tools_spec(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "aichat_models",
                "description": "List canonical staccs/* models with live worker counts, spot sat pricing, free PoW caps, and $0 local Hugging Face commands.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "live_only": {
                            "type": "boolean",
                            "description": "If true, only return models that currently have >= 1 live worker online.",
                        }
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "aichat_quote",
                "description": "Get a live machine-parseable payment quote (x402, L402-Elysium, L402 BOLT11, prepaid_fund_url, and fresh free PoW challenge) for a model.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "model": {"type": "string", "description": "Model repo ID or 'auto'."},
                        "amount_sats": {"type": "integer", "minimum": 1, "description": "Optional invoice amount in sats (defaults to gateway spot_sats)."},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "aichat_chat",
                "description": "Run chat completion on aichat.fyi live workers. Honors free PoW (pow), Lightning L402, Elysium HYPE (L402-Elysium), prepaid vault Bearer qwc_*, or scoped delegation Bearer qwd1.* tokens via arguments or HTTP headers.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "model": {"type": "string", "description": "Model repo ID or 'auto'."},
                        "messages": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "role": {"type": "string"},
                                    "content": {"type": "string"},
                                },
                                "required": ["role", "content"],
                            },
                            "description": "OpenAI-style chat messages array.",
                        },
                        "prompt": {"type": "string", "description": "Shorthand single user prompt (used if messages is omitted)."},
                        "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                        "temperature": {"type": "number"},
                        "pow": {"description": "Free-tier PoW stamp ('challenge:nonce' string or {challenge, nonce} object)."},
                        "authorization": {"type": "string", "description": "Optional Authorization header value (Bearer qwc_*, Bearer qwd1.*, L402 ..., or L402-Elysium ...)."},
                        "payment_token": {"type": "string", "description": "Optional payment/delegation token alias."},
                        "preimage": {"type": "string", "description": "Optional 64-hex Lightning preimage."},
                        "elysium_tx_hash": {"type": "string", "description": "Optional 0x Elysium transaction hash."},
                    },
                    "additionalProperties": False,
                },
            },
            {
                "name": "aichat_health",
                "description": "Inspect live gateway health, connected worker pool counts, payment rail readiness, and BIP-340 delegation pubkey.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
            },
        ]

    def _mcp_call_tool(
        self,
        handler: BaseHTTPRequestHandler,
        tool_name: str,
        arguments: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        """Execute an MCP tool call. Returns (tool_result, jsonrpc_error)."""
        client_ip = self._client_ip(handler)

        if tool_name == "aichat_health":
            payload = self.health_payload()
            return {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": payload,
                "isError": False,
            }, None

        if tool_name == "aichat_models":
            live_only = bool(arguments.get("live_only", False))
            models = self.list_models_payload()
            if live_only:
                models = [m for m in models if int(m.get("live_workers") or 0) > 0]
            payload = {
                "object": "list",
                "count": len(models),
                "live_workers_total": sum(int(m["live_workers"]) for m in models),
                "data": models,
            }
            return {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": payload,
                "isError": False,
            }, None

        if tool_name == "aichat_quote":
            spec = self.resolve_model(str(arguments.get("model") or ""))
            raw_amt = arguments.get("amount_sats")
            if raw_amt is not None and (isinstance(raw_amt, bool) or not isinstance(raw_amt, int) or raw_amt <= 0):
                return None, {"code": -32602, "message": "Invalid params: amount_sats must be a positive integer"}
            amt = int(raw_amt) if raw_amt is not None else self.spot_sats
            inv = self.ledger.create_invoice(amt, memo=f"{spec.repo_id} mcp quote")
            ch = self.pow_gate.issue_challenge(client_ip)
            quote = build_402_payload(
                hf_repo=spec.repo_id,
                llama_cmd=spec.llama_cmd,
                invoice=inv,
                pow_challenge=ch,
                reason="Live inference quote for free PoW, Elysium HYPE, Lightning L402, prepaid vault Bearer qwc_*, or delegation Bearer qwd1.* token.",
                public_base_url=self.public_base_url,
                resource="/v1/mcp",
            )
            payload = {
                "model": spec.repo_id,
                "live_workers": self.pool.live_worker_count_for(spec.repo_id),
                "spot_sats": amt,
                "free_max_tokens": FREE_TIER_MAX_TOKENS,
                "prepaid_fund_url": quote["prepaid_fund_url"],
                "vault_fund_url": quote["vault_fund_url"],
                "L402-Elysium": quote["L402-Elysium"],
                "x402": quote["x402"],
                "pow_challenge": ch,
                "invoice": inv,
                "local_hf": quote["local_hf"],
            }
            return {
                "content": [{"type": "text", "text": json.dumps(payload, ensure_ascii=False)}],
                "structuredContent": payload,
                "isError": False,
            }, None

        if tool_name == "aichat_chat":
            spec = self.resolve_model(str(arguments.get("model") or ""))
            messages = arguments.get("messages")
            if messages is None and isinstance(arguments.get("prompt"), str) and arguments["prompt"].strip():
                messages = [{"role": "user", "content": arguments["prompt"]}]
            if not isinstance(messages, list) or not messages:
                return None, {"code": -32602, "message": "Invalid params: messages array or non-empty prompt is required"}

            if self.pool.live_worker_count_for(spec.repo_id) == 0:
                live_models = [m["id"] for m in self.list_models_payload() if m["live_workers"] > 0]
                err_payload = {
                    "status": 503,
                    "error": f"no_live_worker_for_model:{spec.repo_id}",
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "available_live_models": live_models,
                }
                return {
                    "content": [{"type": "text", "text": json.dumps(err_payload, ensure_ascii=False)}],
                    "structuredContent": err_payload,
                    "isError": True,
                }, None

            eff_messages = self._prepare_messages(messages, spec=spec)
            raw_mt = arguments.get("max_tokens")
            req_mt = int(raw_mt) if isinstance(raw_mt, int) and not isinstance(raw_mt, bool) else None
            ok_auth, auth_res = self.authorize_request(
                client_ip=client_ip,
                requested_max_tokens=req_mt,
                auth_header=str(arguments.get("authorization") or handler.headers.get("Authorization") or ""),
                pow_raw=arguments.get("pow") or handler.headers.get("X-Qwencoin-Work"),
                preimage_hex=str(arguments.get("preimage") or handler.headers.get("X-Aichat-Preimage") or ""),
                payment_token=str(
                    arguments.get("payment_token")
                    or handler.headers.get("X-Payment-Token")
                    or handler.headers.get("X-Aichat-Payment-Token")
                    or ""
                ),
                elysium_tx_hash=str(arguments.get("elysium_tx_hash") or handler.headers.get("X-Aichat-Elysium-Tx") or ""),
                api_key=str(handler.headers.get("X-API-KEY") or ""),
                messages=eff_messages,
                spec=spec,
                resource="/v1/mcp",
            )
            if not ok_auth:
                status_c = int(auth_res.get("http_status") or 402)
                err_402 = {"status": status_c, **auth_res}
                return {
                    "content": [{"type": "text", "text": json.dumps(err_402, ensure_ascii=False)}],
                    "structuredContent": err_402,
                    "isError": True,
                }, None

            rail = str(auth_res["rail"])
            reservation_id = str(auth_res.get("reservation_id") or "")
            finalized = False
            ip_slot_acquired = False
            if rail != "prepaid_vault":
                if not self.pow_gate.try_acquire_ip_slot(client_ip):
                    err_429 = {"status": 429, "error": "too_many_concurrent_requests", "local_cmd": spec.local_cmd}
                    return {
                        "content": [{"type": "text", "text": json.dumps(err_429, ensure_ascii=False)}],
                        "structuredContent": err_429,
                        "isError": True,
                    }, None
                ip_slot_acquired = True

            try:
                worker_id, ev_iter = self.pool.stream_chat(
                    model_id=spec.repo_id,
                    messages=eff_messages,
                    max_tokens=int(auth_res["max_tokens"]),
                    temperature=arguments.get("temperature") if isinstance(arguments.get("temperature"), (int, float)) else None,
                    tools=None,
                )
                parts: list[str] = []
                finish_reason = "stop"
                usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                for ev in ev_iter:
                    et = str(ev.get("type") or "")
                    if et == "delta":
                        parts.append(str(ev.get("content") or ""))
                    elif et == "done":
                        finish_reason = str(ev.get("finish_reason") or "stop")
                        if isinstance(ev.get("usage"), dict):
                            usage = ev["usage"]
                        break
                    elif et == "error":
                        if reservation_id and not finalized:
                            self.ledger.refund_reservation(reservation_id, reason=str(ev.get("error") or "worker_error"))
                            finalized = True
                        err_502 = {"status": 502, "error": str(ev.get("error") or "worker_error")}
                        return {
                            "content": [{"type": "text", "text": json.dumps(err_502, ensure_ascii=False)}],
                            "structuredContent": err_502,
                            "isError": True,
                        }, None
                text_out = "".join(parts)
                eff_cost = int(auth_res["cost_sats"])
                settlement_mcp: dict[str, Any] | None = None
                if reservation_id and not finalized:
                    pt, ct, norm_usage = self._resolve_usage_counts(usage, eff_messages, text_out)
                    usage = norm_usage
                    settlement_mcp = self.ledger.settle_reservation(
                        reservation_id,
                        model_id=spec.repo_id,
                        prompt_tokens=pt,
                        completion_tokens=ct,
                    )
                    finalized = True
                    if settlement_mcp is not None:
                        eff_cost = int(settlement_mcp["cost_sats"])
                receipt = self.ledger.record_receipt(
                    model=spec.repo_id,
                    hf_repo=spec.repo_id,
                    rail=rail,
                    cost_sats=eff_cost,
                    worker_id=worker_id,
                    prompt_tokens=int(usage.get("prompt_tokens") or 0),
                    completion_tokens=int(usage.get("completion_tokens") or 0),
                )
                structured: dict[str, Any] = {
                    "model": spec.repo_id,
                    "content": text_out,
                    "finish_reason": finish_reason,
                    "usage": usage,
                    "rail": rail,
                    "cost_sats": eff_cost,
                    "worker_id": worker_id,
                    "receipt": receipt,
                    "hf_repo": spec.repo_id,
                    "local_cmd": spec.local_cmd,
                }
                if settlement_mcp is not None:
                    structured["prepaid_billing"] = settlement_mcp
                if isinstance(auth_res.get("delegation"), dict):
                    structured["delegation"] = auth_res["delegation"]
                return {
                    "content": [{"type": "text", "text": text_out}],
                    "structuredContent": structured,
                    "isError": False,
                }, None
            except RuntimeError as exc:
                if reservation_id and not finalized:
                    self.ledger.refund_reservation(reservation_id, reason=str(exc))
                    finalized = True
                err_503 = {"status": 503, "error": str(exc), "local_cmd": spec.local_cmd}
                return {
                    "content": [{"type": "text", "text": json.dumps(err_503, ensure_ascii=False)}],
                    "structuredContent": err_503,
                    "isError": True,
                }, None
            finally:
                if reservation_id and not finalized:
                    self.ledger.refund_reservation(reservation_id, reason="mcp_aborted")
                if ip_slot_acquired:
                    self.pow_gate.release_ip_slot(client_ip)

        return None, {"code": -32602, "message": f"Unknown tool: {tool_name}"}

    def _handle_http_mcp(self, handler: BaseHTTPRequestHandler, req: dict[str, Any]) -> None:
        """Zero-dependency MCP JSON-RPC 2.0 endpoint (`initialize`, `ping`, `tools/list`, `tools/call`)."""
        has_id = "id" in req
        req_id = req.get("id")
        if req.get("jsonrpc") != "2.0" or not isinstance(req.get("method"), str) or not req["method"].strip():
            self._send_json(
                handler,
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id if has_id else None,
                    "error": {"code": -32600, "message": "Invalid Request: jsonrpc='2.0' and string method required"},
                },
            )
            return

        method = req["method"].strip()
        params = req.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            self._send_json(
                handler,
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id if has_id else None,
                    "error": {"code": -32602, "message": "Invalid params: object expected"},
                },
            )
            return

        # Notifications (no id) such as notifications/initialized
        if not has_id and method.startswith("notifications/"):
            handler.close_connection = True
            handler.send_response(202)
            self._send_cors(handler)
            handler.send_header("Content-Length", "0")
            handler.send_header("Connection", "close")
            handler.end_headers()
            return

        if method == "initialize":
            req_ver = str(params.get("protocolVersion") or "").strip()
            eff_ver = req_ver if req_ver in ("2024-11-05", "2025-03-26", "2025-06-18") else "2025-03-26"
            self._send_json(
                handler,
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": eff_ver,
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {
                            "name": "aichat-fyi-gateway",
                            "version": "0.2.0",
                        },
                        "instructions": (
                            "Call aichat_models to see live staccs/* workers, aichat_quote to get structured x402/L402/Elysium "
                            "pricing and a free PoW challenge, aichat_chat to run inference, and aichat_health for gateway status."
                        ),
                    },
                },
            )
            return

        if method == "ping":
            self._send_json(handler, 200, {"jsonrpc": "2.0", "id": req_id, "result": {}})
            return

        if method == "tools/list":
            self._send_json(
                handler,
                200,
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": self._mcp_tools_spec()},
                },
            )
            return

        if method == "tools/call":
            tname = str(params.get("name") or "").strip()
            targs = params.get("arguments")
            if targs is None:
                targs = {}
            if not tname or not isinstance(targs, dict):
                self._send_json(
                    handler,
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32602, "message": "Invalid params: name (string) and arguments (object) required"},
                    },
                )
                return
            res_obj, rpc_err = self._mcp_call_tool(handler, tname, targs)
            if rpc_err is not None:
                self._send_json(handler, 200, {"jsonrpc": "2.0", "id": req_id, "error": rpc_err})
                return
            self._send_json(handler, 200, {"jsonrpc": "2.0", "id": req_id, "result": res_obj})
            return

        self._send_json(
            handler,
            200,
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            },
        )


def create_hosted_gateway(
    *,
    host: str = "127.0.0.1",
    port: int = 8095,
    db_path: Path | None = None,
    public_base_url: str = "https://aichat.fyi",
    base_pow_bits: int = DEFAULT_BASE_POW_BITS,
    spot_sats: int = DEFAULT_SPOT_SATS,
    http_upstreams: dict[str, str] | None = None,
    allow_test_settle: bool = False,
    worker_token: str | None = None,
    worker_pubkeys: set[str] | list[str] | None = None,
    allow_unauthenticated_workers: bool | None = None,
    community_workers_enabled: bool | None = None,
    community_max_workers: int | None = None,
    canary_config: CanaryConfig | None = None,
    hedge_ttft_ms: float | None = None,
    worker_share_bps: int | None = None,
    ln_backend: LightningInvoiceBackend | None = None,
    elysium_door: ElysiumPaidDoor | None = None,
    peers_provider: Callable[[], dict[str, Any]] | None = None,
    peer_registry: PeerGossipRegistry | None = None,
    peer_probe_fn: Callable[[str, str, float], dict[str, Any]] | None = None,
    peer_ttl_s: float = DEFAULT_PEER_TTL_S,
    peer_probe_interval_s: float = DEFAULT_PROBE_INTERVAL_S,
    peer_tor_socks5: str | tuple[str, int] | None = None,
    allow_loopback_peers: bool = False,
    start_peer_prober: bool = True,
    peer_clock: Callable[[], float] | None = None,
    admin_token: str | None = None,
    delegation_seckey_hex: str | None = None,
    delegation_pubkeys: set[str] | list[str] | None = None,
) -> tuple[ThreadingHTTPServer, HostedGatewayApp]:
    app = HostedGatewayApp(
        db_path=db_path,
        public_base_url=public_base_url,
        base_pow_bits=base_pow_bits,
        spot_sats=spot_sats,
        http_upstreams=http_upstreams,
        allow_test_settle=allow_test_settle,
        worker_token=worker_token,
        worker_pubkeys=worker_pubkeys,
        allow_unauthenticated_workers=allow_unauthenticated_workers,
        community_workers_enabled=community_workers_enabled,
        community_max_workers=community_max_workers,
        canary_config=canary_config,
        hedge_ttft_ms=hedge_ttft_ms,
        worker_share_bps=worker_share_bps,
        ln_backend=ln_backend,
        elysium_door=elysium_door,
        peers_provider=peers_provider,
        peer_registry=peer_registry,
        peer_probe_fn=peer_probe_fn,
        peer_ttl_s=peer_ttl_s,
        peer_probe_interval_s=peer_probe_interval_s,
        peer_tor_socks5=peer_tor_socks5,
        allow_loopback_peers=allow_loopback_peers,
        start_peer_prober=start_peer_prober,
        peer_clock=peer_clock,
        admin_token=admin_token,
        delegation_seckey_hex=delegation_seckey_hex,
        delegation_pubkeys=delegation_pubkeys,
    )

    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            sys.stderr.write(f"[hosted-gw] {self.address_string()} " + (fmt % args) + "\n")
            sys.stderr.flush()

        def do_OPTIONS(self) -> None:
            app.handle_http_options(self)

        def do_HEAD(self) -> None:
            if not app.handle_http_get(self):
                app._send_json(self, 404, {"error": f"not_found: {urllib.parse.urlparse(self.path).path}"})

        def do_GET(self) -> None:
            if not app.handle_http_get(self):
                app._send_json(self, 404, {"error": f"not_found: {urllib.parse.urlparse(self.path).path}"})

        def do_POST(self) -> None:
            if not app.handle_http_post(self):
                app._send_json(self, 404, {"error": f"not_found: {urllib.parse.urlparse(self.path).path}"})

    server = ThreadingHTTPServer((host, port), GatewayHandler)
    server.daemon_threads = True
    return server, app


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Standalone OpenRouter-compatible Qwencoin Hosted Gateway.")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8095)
    ap.add_argument("--db-path", type=Path, default=None)
    ap.add_argument("--public-base-url", default="https://aichat.fyi")
    ap.add_argument("--base-pow-bits", type=int, default=DEFAULT_BASE_POW_BITS)
    ap.add_argument("--spot-sats", type=int, default=DEFAULT_SPOT_SATS)
    ap.add_argument("--http-upstream", default=None, help="Optional fallback HTTP OpenAI upstream URL for all models")
    ap.add_argument("--allow-test-settle", action="store_true")
    ap.add_argument("--allow-anon-workers", action="store_true", help="Allow unauthenticated WS workers (local dev/tests only)")
    ap.add_argument("--community-workers", action="store_true", help="Enable BIP-340 signed community self-enroll worker lane")
    ap.add_argument("--hedge-ttft-ms", type=float, default=None, help="Hedged backup TTFT timeout in ms (0 disables)")
    args = ap.parse_args(argv)

    upstreams = {"*": args.http_upstream} if args.http_upstream else None
    srv, _app = create_hosted_gateway(
        host=args.host,
        port=args.port,
        db_path=args.db_path,
        public_base_url=args.public_base_url,
        base_pow_bits=args.base_pow_bits,
        spot_sats=args.spot_sats,
        http_upstreams=upstreams,
        allow_test_settle=args.allow_test_settle,
        allow_unauthenticated_workers=True if args.allow_anon_workers else None,
        hedge_ttft_ms=args.hedge_ttft_ms,
        community_workers_enabled=True if args.community_workers else None,
    )
    print(f"[hosted-gw] listening on http://{args.host}:{srv.server_address[1]} (WS /v1/stream + /v1/workers/connect)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        _app.close()
        srv.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
