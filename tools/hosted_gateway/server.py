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
)
from .catalog import HERO_TIERS, ModelTierSpec, list_nontraditional_rails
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
from .worker_auth import WorkerBip340Verifier, load_worker_pubkeys
from .worker_pool import WorkerPool
from .ws_proto import WSConnection, WebSocketClosed, accept_websocket_handshake

CORS_ALLOW_HEADERS = (
    "Accept, Content-Type, Authorization, X-API-KEY, X-API-EXPIRES, X-API-NONCE, X-API-SIGNATURE, "
    "X-Qwencoin-Work, X-Aichat-Preimage, X-Aichat-Elysium-Tx, X-Payment-Token, X-Aichat-Payment-Token, "
    "X-Aichat-Mode, X-Aichat-Max-Sats, X-Aichat-Approval-Id"
)
CORS_EXPOSE_HEADERS = (
    "WWW-Authenticate, X-Qwencoin-HF-Repo, X-Qwencoin-Run-Local, "
    "X-Aichat-Rail, X-Aichat-Cost-Sats, X-Aichat-Receipt-Id, X-Aichat-Tx-Hash"
)

# Pod status files. Never served, including under the directory URL the fallback
# `python3 -m http.server` used (`/status/address`, `/status/log`).
_STATUS_LEAK_PATHS = frozenset({
    "/address",
    "/log",
    "/node",
    "/model.log",
    "/status",
    "/status/address",
    "/status/log",
    "/status/node",
    "/status/model.log",
})


def is_status_leak_path(path: str) -> bool:
    """True for origin-status URLs. These are not public gateway routes."""
    raw = (path or "").split("?", 1)[0]
    if len(raw) > 1:
        raw = raw.rstrip("/")
    norm = raw or "/"
    if norm in _STATUS_LEAK_PATHS or norm.startswith("/status/"):
        return True
    return False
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
        ln_backend: LightningInvoiceBackend | None = None,
        elysium_door: ElysiumPaidDoor | None = None,
        peers_provider: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.spot_sats = int(spot_sats)
        self.catalog = _default_catalog()
        self.default_model_id = HERO_TIERS[1].repo_id  # staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
        self.pow_gate = AdaptivePoWGate(base_bits=base_pow_bits)
        eff_db = db_path or (Path(tempfile.gettempdir()) / "qwencoin_hosted_gateway.db")
        self.ledger = PaymentLedger(eff_db, ln_backend=ln_backend, elysium_door=elysium_door)
        self.pool = WorkerPool(http_upstreams=http_upstreams)
        self.peers_provider = peers_provider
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
        self.community_workers_enabled = os.environ.get("QWEN_COMMUNITY_WORKERS", "0").strip() in ("1", "true", "yes")
        self.community_max_workers = max(1, int(os.environ.get("QWEN_COMMUNITY_MAX_WORKERS", "16") or "16"))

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
            "test_commands": {
                "step1_get_402_challenge": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":64}}'",
                "step2_elysium_paid_verify": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -H 'Authorization: L402-Elysium <macaroon>:<0x_elysium_tx_hash>' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":512}}'",
                "step2_ln_paid_verify": f"curl -i -X POST {base}/v1/chat/completions -H 'Content-Type: application/json' -H 'Authorization: L402 <macaroon>:<64_hex_preimage>' -d '{{\"model\":\"auto\",\"messages\":[{{\"role\":\"user\",\"content\":\"ping\"}}],\"max_tokens\":512}}'",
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

    def health_payload(self) -> dict[str, Any]:
        pubkeys = self._resolve_worker_pubkeys()
        self.worker_pubkeys = pubkeys
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "version": "0.2.0",
            "pool": self.pool.stats(),
            "models_count": len(HERO_TIERS),
            "free_max_tokens": FREE_TIER_MAX_TOKENS,
            "spot_sats": self.spot_sats,
            "l402": {
                "ln_provider": self.ledger.ln_backend.provider,
                "ln_live": self.ledger.ln_backend.is_live,
                "elysium_hype_live": self.ledger.elysium_door.status_dict()["live"],
                "status_url": f"{self.public_base_url}/v1/l402/status",
            },
            "worker_auth": {
                "fail_closed": not self.allow_unauthenticated_workers,
                "bearer_configured": bool(self.worker_token),
                "bip340_pubkeys_count": len(pubkeys),
                "community_lane": {
                    "enabled": self.community_workers_enabled,
                    "max_workers": self.community_max_workers,
                    "env_flag": "QWEN_COMMUNITY_WORKERS=1",
                    "auth": "bip340_signed_self_enroll",
                },
            },
        }

    @staticmethod
    def _is_public_peer_endpoint(addr: str) -> bool:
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
            return bool(ip.is_global)
        except ValueError:
            return bool(re.fullmatch(r"(?:[a-z0-9-]+\.)+[a-z]{2,63}", host))

    def peers_payload(self) -> dict[str, Any]:
        """Return live verified clearnet seeds, Tor v3 onion seeds, and sanitized public peers."""
        repo_root = Path(__file__).resolve().parent.parent.parent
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
            if not self._is_public_peer_endpoint(ep):
                return
            if target_active:
                if ep not in active_peers:
                    active_peers.append(ep)
            elif ep not in clearnet:
                clearnet.append(ep)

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

        all_clearnet = list(dict.fromkeys(clearnet + active_peers))
        return {
            "ok": True,
            "service": "qwencoin-hosted-gateway",
            "network": "mainnet",
            "genesis_hash": "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
            "clearnet_seeds": clearnet,
            "onion_seeds": onions,
            "active_peers": active_peers,
            "peers": all_clearnet,
            "clearnet_count": len(all_clearnet),
            "onion_count": len(onions),
            "recommended_min_peers": 6,
            **extra_meta,
            "hint": "Combine clearnet_seeds, active_peers, and onion_seeds (via Tor SOCKS5) to connect outbound even if clearnet getaddr returns 0 peers.",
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
        spec: ModelTierSpec,
        consume: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """Authorize via live Elysium HYPE L402, LN L402, or adaptive PoW free tier; else return 402.

        `consume=False` checks the credential without spending it. Chat uses that when no
        worker is live, so a paid turn is not burned on the way to HTTP 503.
        """
        eff_auth = (auth_header or "").strip()
        eff_pre = (preimage_hex or "").strip()
        eff_ely_tx = (elysium_tx_hash or "").strip()
        ptok = (payment_token or "").strip()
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
                consume=consume,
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
            )

        # 1. Paid LN BOLT11 / L402 rail (supports full max_tokens)
        if eff_pre or eff_auth.lower().startswith(("l402 ", "lsat ")):
            ok_p, reason_p, paid_sats = self.ledger.verify_and_consume_l402(
                auth_header=eff_auth,
                preimage_hex=eff_pre,
                min_sats=self.spot_sats,
                consume=consume,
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
            )

        # 2. Adaptive PoW free tier (capped at FREE_TIER_MAX_TOKENS=512)
        if pow_raw:
            ok_w, reason_w = self.pow_gate.verify_and_consume(client_ip, pow_raw, consume=consume)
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
            )

        # 3. Unpaid / missing PoW -> HTTP 402 dual-door HF graduation payload
        inv = self.ledger.create_invoice(self.spot_sats, memo=f"{spec.repo_id} turn")
        ch = self.pow_gate.issue_challenge(client_ip)
        return False, build_402_payload(
            hf_repo=spec.repo_id,
            llama_cmd=spec.llama_cmd,
            invoice=inv,
            pow_challenge=ch,
            reason="Provide X-Qwencoin-Work micro-PoW for free tier (<=512 tokens), top up via LN BOLT11/L402, or run locally for $0 via Hugging Face.",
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
        if path == "/v1/workers/connect" and not self.allow_unauthenticated_workers:
            authed = False
            auth = str(handler.headers.get("Authorization") or "").strip()
            if self.worker_token and hmac.compare_digest(auth, f"Bearer {self.worker_token}"):
                authed = True
            if not authed:
                pubkeys = self._resolve_worker_pubkeys()
                self.worker_pubkeys = pubkeys
                if pubkeys:
                    ok_b, _why_b = self.bip340_verifier.verify(handler.headers, path, pubkeys)
                    if ok_b:
                        authed = True
            if not authed and self.community_workers_enabled:
                cur_workers = int((self.pool.stats() or {}).get("ws_workers") or 0)
                if cur_workers < (len(self.worker_pubkeys) + self.community_max_workers):
                    ok_c, _why_c, _pub_c = self.bip340_verifier.verify_community_bip340(
                        handler.headers,
                        path,
                        client_ip=self._client_ip(handler),
                    )
                    if ok_c:
                        authed = True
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
        ws = accept_websocket_handshake(handler)
        if ws is None:
            return True
        if path == "/v1/stream":
            self._handle_ws_client_stream(handler, ws)
        else:
            self.pool.handle_worker_connection(ws)
        return True

    def handle_http_get(self, handler: BaseHTTPRequestHandler, path: str | None = None) -> bool:
        """Handle GET/HEAD routes owned by hosted_gateway. Returns True if handled."""
        p = path if path is not None else urllib.parse.urlparse(handler.path).path
        if is_status_leak_path(p):
            self._send_json(handler, 404, {"error": "not_found"})
            return True

        if p in ("/v1/stream", "/v1/workers/connect"):
            return self.handle_ws_upgrade(handler, p)

        if p in ("/health", "/v1/health"):
            self._send_json(handler, 200, self.health_payload())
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

        if p == "/.well-known/elysium.json":
            self._send_json(handler, 200, self.elysium_well_known_payload())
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
        if p not in ("/v1/chat/completions", "/v1/invoices", "/v1/invoices/settle"):
            return False

        body, err = self._read_json(handler)
        if err is not None or body is None:
            self._send_json(handler, 400, {"ok": False, "error": err or "invalid_json"})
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

    def _handle_http_chat(self, handler: BaseHTTPRequestHandler, req: dict[str, Any]) -> None:
        client_ip = self._client_ip(handler)
        spec = self.resolve_model(str(req.get("model") or ""))
        messages = req.get("messages")
        if not isinstance(messages, list) or not messages:
            self._send_json(handler, 400, {"error": "messages list is required"})
            return

        live_n = self.pool.live_worker_count_for(spec.repo_id)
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
            spec=spec,
            consume=live_n > 0,
        )
        if not ok_auth:
            hdrs = {
                "WWW-Authenticate": auth_res["invoice"]["l402_header"],
                "X-Qwencoin-HF-Repo": spec.repo_id,
                "X-Qwencoin-Run-Local": spec.local_cmd,
            }
            self._send_json(handler, 402, auth_res, extra_headers=hdrs)
            return

        if live_n == 0:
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

        if not self.pow_gate.try_acquire_ip_slot(client_ip):
            self._send_json(
                handler,
                429,
                {"error": "too_many_concurrent_requests", "local_cmd": spec.local_cmd, "hf_repo": spec.repo_id},
            )
            return

        eff_messages = self._prepare_messages(messages, spec=spec)
        try:
            worker_id, ev_iter = self.pool.stream_chat(
                model_id=spec.repo_id,
                messages=eff_messages,
                max_tokens=int(auth_res["max_tokens"]),
                temperature=req.get("temperature") if isinstance(req.get("temperature"), (int, float)) else None,
                tools=req.get("tools") if isinstance(req.get("tools"), list) else None,
            )
        except RuntimeError as exc:
            self.pow_gate.release_ip_slot(client_ip)
            self._send_json(
                handler,
                503,
                {
                    "error": str(exc),
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                },
            )
            return

        stream = bool(req.get("stream", False))
        cid = f"chatcmpl-hgw-{int(time.time() * 1000)}"
        rail = str(auth_res["rail"])
        cost_sats = int(auth_res["cost_sats"])

        try:
            if stream:
                receipt_stub = self.ledger.record_receipt(
                    model=spec.repo_id,
                    hf_repo=spec.repo_id,
                    rail=rail,
                    cost_sats=cost_sats,
                    worker_id=worker_id,
                )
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
                handler.send_header("X-Aichat-Receipt-Id", receipt_stub["receipt_id"])
                if auth_res.get("tx_hash"):
                    handler.send_header("X-Aichat-Tx-Hash", str(auth_res["tx_hash"]))
                handler.end_headers()
                for ev in ev_iter:
                    et = str(ev.get("type") or "")
                    if et == "delta":
                        chunk = {
                            "id": cid,
                            "object": "chat.completion.chunk",
                            "created": int(time.time()),
                            "model": spec.repo_id,
                            "choices": [{"index": 0, "delta": {"content": str(ev.get("content") or "")}, "finish_reason": None}],
                        }
                        handler.wfile.write(("data: " + json.dumps(chunk, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                        handler.wfile.flush()
                    elif et == "done":
                        fin = {
                            "id": cid,
                            "object": "chat.completion.chunk",
                            "created": int(time.time()),
                            "model": spec.repo_id,
                            "choices": [{"index": 0, "delta": {}, "finish_reason": str(ev.get("finish_reason") or "stop")}],
                        }
                        handler.wfile.write(("data: " + json.dumps(fin, ensure_ascii=False, separators=(",", ":")) + "\n\n").encode("utf-8"))
                        handler.wfile.write(b"data: [DONE]\n\n")
                        handler.wfile.flush()
                        break
                    elif et == "error":
                        err_chunk = {"error": {"message": str(ev.get("error") or "worker_error")}}
                        handler.wfile.write(("data: " + json.dumps(err_chunk, ensure_ascii=False) + "\n\ndata: [DONE]\n\n").encode("utf-8"))
                        handler.wfile.flush()
                        break
                return

            # Non-streaming response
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
                    self._send_json(handler, 502, {"error": str(ev.get("error") or "worker_error")})
                    return

            receipt = self.ledger.record_receipt(
                model=spec.repo_id,
                hf_repo=spec.repo_id,
                rail=rail,
                cost_sats=cost_sats,
                worker_id=worker_id,
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
            )
            resp_obj = {
                "id": cid,
                "object": "chat.completion",
                "created": int(time.time()),
                "model": spec.repo_id,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": "".join(parts)},
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": usage,
                "qwencoin": {
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "receipt": receipt,
                },
            }
            extra_hdrs = {
                "X-Qwencoin-HF-Repo": spec.repo_id,
                "X-Qwencoin-Run-Local": spec.local_cmd,
                "X-Aichat-Rail": rail,
                "X-Aichat-Cost-Sats": str(cost_sats),
                "X-Aichat-Receipt-Id": receipt["receipt_id"],
            }
            if auth_res.get("tx_hash"):
                extra_hdrs["X-Aichat-Tx-Hash"] = str(auth_res["tx_hash"])
                resp_obj["qwencoin"]["elysium_tx"] = auth_res.get("elysium_tx")
            self._send_json(
                handler,
                200,
                resp_obj,
                extra_headers=extra_hdrs,
            )
        finally:
            self.pow_gate.release_ip_slot(client_ip)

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

                live_n = self.pool.live_worker_count_for(spec.repo_id)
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
                    spec=spec,
                    consume=live_n > 0,
                )
                if not ok_auth:
                    ws.send_json(
                        {
                            "type": "payment_required",
                            "model": spec.repo_id,
                            "invoice": auth_res["invoice"],
                            "bolt11": auth_res["bolt11"],
                            "ln_live": auth_res.get("ln_live", False),
                            "ln_provider": auth_res.get("ln_provider", "stub"),
                            "elysium_door": auth_res.get("elysium_door"),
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
                    )
                    continue

                if live_n == 0:
                    live_models = [m["id"] for m in self.list_models_payload() if m["live_workers"] > 0]
                    _ws_err(
                        f"no_live_worker_for_model:{spec.repo_id}",
                        hf_repo=spec.repo_id,
                        local_cmd=spec.local_cmd,
                        available_live_models=live_models,
                    )
                    continue

                if not self.pow_gate.try_acquire_ip_slot(client_ip):
                    _ws_err("too_many_concurrent_requests", local_cmd=spec.local_cmd)
                    continue

                eff_messages = self._prepare_messages(messages, spec=spec)
                try:
                    worker_id, ev_iter = self.pool.stream_chat(
                        model_id=spec.repo_id,
                        messages=eff_messages,
                        max_tokens=int(auth_res["max_tokens"]),
                        temperature=msg.get("temperature") if isinstance(msg.get("temperature"), (int, float)) else None,
                        tools=msg.get("tools") if isinstance(msg.get("tools"), list) else None,
                    )
                    ws.send_json(
                        {
                            "type": "meta",
                            "route": "hosted_wss",
                            "model": spec.repo_id,
                            "hf_repo": spec.repo_id,
                            "huggingface_url": spec.huggingface_url,
                            "local_cmd": spec.local_cmd,
                            "llama_cmd": spec.llama_cmd,
                            "tier": spec.tier_id,
                            "rail": str(auth_res["rail"]),
                            "cost_sats": int(auth_res["cost_sats"]),
                            "worker_id": worker_id,
                        }
                    )
                    usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                    had_err = False
                    cancelled = False
                    for ev in ev_iter:
                        try:
                            rdy, _, _ = select.select([ws.sock], [], [], 0.0)
                        except (OSError, ValueError):
                            rdy = []
                        if rdy:
                            ctrl = ws.recv_json()
                            if isinstance(ctrl, dict) and str(ctrl.get("type") or "") == "cancel":
                                cancelled = True
                                ws.send_json({"type": "cancelled", "ok": True})
                                break
                        et = str(ev.get("type") or "")
                        if et == "delta":
                            ws.send_json({"type": "delta", "content": str(ev.get("content") or "")})
                        elif et == "done":
                            if isinstance(ev.get("usage"), dict):
                                usage = ev["usage"]
                            break
                        elif et == "error":
                            had_err = True
                            _ws_err(str(ev.get("error") or "worker_error"))
                            break
                    if not had_err and not cancelled:
                        receipt = self.ledger.record_receipt(
                            model=spec.repo_id,
                            hf_repo=spec.repo_id,
                            rail=str(auth_res["rail"]),
                            cost_sats=int(auth_res["cost_sats"]),
                            worker_id=worker_id,
                            prompt_tokens=int(usage.get("prompt_tokens") or 0),
                            completion_tokens=int(usage.get("completion_tokens") or 0),
                        )
                        ws.send_json(
                            {
                                "type": "done",
                                "receipt": receipt,
                                "hf_repo": spec.repo_id,
                                "huggingface_url": spec.huggingface_url,
                                "local_cmd": spec.local_cmd,
                                "llama_cmd": spec.llama_cmd,
                            }
                        )
                except RuntimeError as exc:
                    _ws_err(str(exc), hf_repo=spec.repo_id, local_cmd=spec.local_cmd)
                finally:
                    self.pow_gate.release_ip_slot(client_ip)
        except (WebSocketClosed, OSError, json.JSONDecodeError):
            pass
        finally:
            ws.close()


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
    )
    print(f"[hosted-gw] listening on http://{args.host}:{srv.server_address[1]} (WS /v1/stream + /v1/workers/connect)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.shutdown()
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
