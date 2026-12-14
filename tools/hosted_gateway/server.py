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
import secrets
import select
import sys
import tempfile
import threading
import time
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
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
    RECEIPT_ID_RE,
    AdaptivePoWGate,
    ElysiumPaidDoor,
    LightningInvoiceBackend,
    PaymentLedger,
    build_402_payload,
    compute_prompt_hash,
    estimate_completion_tokens_from_text,
    estimate_prompt_tokens,
    extract_bearer_qwc_key,
    pricing_table_dict,
)
from .canary import CanaryConfig
from .catalog import AUTO_MODELS, HERO_TIERS, MODEL_ALIASES, QWEN_9B, ModelTierSpec, list_nontraditional_rails, thinking_preference
from .circuits import (
    BUILTIN_VERIFIABLE_TOOLS,
    CIRCUIT_SPECS,
    DEFAULT_CIRCUIT_TIMEOUT_S,
    DEFAULT_MAX_HOPS,
    TRACE_SCHEMA,
    VERIFIABLE_CIRCUITS_SYSTEM_HINT,
    CircuitRuntime,
    ParsedCall,
    SandboxedCircuitExecutor,
    accumulate_tool_call_deltas,
    extract_execute_request,
    finalize_tool_call_accumulator,
    has_tool_tag_prefix,
    is_verifiable_circuit,
    is_write_tool,
    parse_all_tool_calls,
    request_wants_verifiable_tools,
    stream_with_verifiable_circuits,
    verify_proof_envelope,
)
from .peer_gossip import (
    DEFAULT_PEER_TTL_S,
    DEFAULT_PROBE_INTERVAL_S,
    PeerGossipRegistry,
)
from .receipts import (
    RECEIPT_SCHEME,
    RECEIPT_TOKEN_PREFIX,
    StatelessReceiptAuthority,
    hash_output_text,
    hash_prompt_messages,
)
from .web_pages import (
    DEFAULT_HYPE_CA,
    DEFAULT_HYPE_MARKET_URL,
    render_buzz_html,
    render_home_html,
    render_lab_html,
    render_rails_html,
    render_receipt_html,
    render_run_sh,
    render_verify_html,
    resolve_hype_link,
)
from .worker_auth import QWENCOIN_GENESIS_HASH, WorkerBip340Verifier, extract_worker_pubkey, load_worker_pubkeys
from .worker_pool import WorkerPool
from .ws_proto import WSConnection, WebSocketClosed, accept_websocket_handshake

CORS_ALLOW_HEADERS = (
    "Accept, Content-Type, Authorization, Idempotency-Key, X-API-KEY, X-API-EXPIRES, X-API-NONCE, X-API-SIGNATURE, "
    "X-Qwencoin-Work, X-Aichat-Preimage, X-Aichat-Elysium-Tx, X-Payment-Token, X-Aichat-Payment-Token, "
    "X-Aichat-Mode, X-Aichat-Max-Sats, X-Aichat-Approval-Id, X-Admin-Token, X-Aichat-Verify-Rails"
)
CORS_EXPOSE_HEADERS = (
    "WWW-Authenticate, X-Payment-Required, X-Qwencoin-HF-Repo, X-Qwencoin-Run-Local, "
    "X-Qwencoin-Circuit-Id, X-Qwencoin-Circuit-Verified, X-Qwencoin-Circuit-Result-Hash, "
    "X-Qwencoin-Circuit-Hops, X-Qwencoin-Tools-Executed, X-Qwencoin-Attestation-Pubkey, "
    "X-Aichat-Rail, X-Aichat-Cost-Sats, X-Aichat-Balance-Sats, X-Aichat-Reserved-Sats, "
    "X-Aichat-Refunded-Sats, X-Aichat-Receipt-Id, X-Aichat-Receipt-Url, X-Aichat-Proof-Url, "
    "X-Aichat-Receipt-Token, X-Aichat-Worker-Id, X-Aichat-TTFT-Ms, X-Aichat-TPS, "
    "X-Aichat-Tx-Hash, X-Aichat-Hedged, X-Aichat-Budget-Remaining-Sats, X-Aichat-Delegation-Id, "
    "X-Aichat-Tool-Proofs, X-Aichat-Verified-Rails, X-Aichat-Token-Cap"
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
    "worker-src 'self' blob:; img-src 'self' data:; "
    "connect-src 'self' ws: wss: https://huggingface.co http://127.0.0.1:*; "
    "base-uri 'none'; form-action 'self'"
)


@dataclass
class StreamSession:
    """Short-lived bounded in-memory replay buffer for resumable WS `/v1/stream` turns."""

    stream_id: str
    resume_token: str
    model: str
    hf_repo: str
    huggingface_url: str
    local_cmd: str
    llama_cmd: str
    tier: str
    rail: str
    cost_sats: int
    worker_id: str
    created_at: float = field(default_factory=time.time)
    deltas: list[tuple[int, str]] = field(default_factory=list)
    tool_proofs: list[dict[str, Any]] = field(default_factory=list)
    events: list[tuple[int, str, Any]] = field(default_factory=list)
    done_payload: dict[str, Any] | None = None
    error_payload: dict[str, Any] | None = None
    cancelled: bool = False
    finished: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _cond: threading.Condition = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._cond = threading.Condition(self._lock)


class StreamReplayStore:
    """Bounded in-memory LRU+TTL map of active/recent stream sessions for zero-DB socket-drop resume."""

    def __init__(self, *, max_sessions: int = 64, ttl_s: float = 180.0) -> None:
        self.max_sessions = max(4, int(max_sessions))
        self.ttl_s = max(10.0, float(ttl_s))
        self._lock = threading.Lock()
        self._sessions: OrderedDict[str, StreamSession] = OrderedDict()

    def _prune_locked(self, now: float) -> None:
        expired = [
            sid
            for sid, sess in self._sessions.items()
            if sess.finished and (now - sess.created_at) >= self.ttl_s
        ]
        for sid in expired:
            self._sessions.pop(sid, None)
        while len(self._sessions) > self.max_sessions:
            self._sessions.popitem(last=False)

    def put(self, session: StreamSession) -> None:
        with self._lock:
            self._prune_locked(time.time())
            self._sessions[session.stream_id] = session
            self._sessions.move_to_end(session.stream_id)
            while len(self._sessions) > self.max_sessions:
                self._sessions.popitem(last=False)

    def get(self, stream_id: str) -> StreamSession | None:
        sid = str(stream_id or "").strip()
        if not sid:
            return None
        with self._lock:
            self._prune_locked(time.time())
            sess = self._sessions.get(sid)
            if sess is not None:
                self._sessions.move_to_end(sid)
            return sess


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
        receipt_seckey_hex: str | None = None,
        receipt_key_path: Path | None = None,
        persist_receipts: bool = True,
        circuit_attest_key: str | None = None,
        circuit_timeout_s: float = DEFAULT_CIRCUIT_TIMEOUT_S,
        circuit_max_hops: int = DEFAULT_MAX_HOPS,
    ) -> None:
        self.public_base_url = public_base_url.rstrip("/")
        self.spot_sats = int(spot_sats)
        self.persist_receipts = bool(persist_receipts)
        self.catalog = _default_catalog()
        self.default_model_id = HERO_TIERS[1].repo_id  # staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF
        self.pow_gate = AdaptivePoWGate(base_bits=base_pow_bits)
        eff_db = db_path or (Path(tempfile.gettempdir()) / "qwencoin_hosted_gateway.db")
        self.ledger = PaymentLedger(
            eff_db,
            receipt_bip340_seckey_hex=receipt_seckey_hex,
            ln_backend=ln_backend,
            elysium_door=elysium_door,
            delegation_seckey_hex=delegation_seckey_hex,
            delegation_pubkeys=delegation_pubkeys,
            worker_share_bps=worker_share_bps,
        )
        eff_key_path = receipt_key_path or (eff_db.parent / "receipt_signing_key.hex")
        self.receipts = StatelessReceiptAuthority(
            seckey_hex=receipt_seckey_hex,
            key_path=eff_key_path,
            public_base_url=self.public_base_url,
        )
        self.stream_store = StreamReplayStore(max_sessions=64, ttl_s=180.0)
        self.circuits = CircuitRuntime(
            execution_mode="hosted_gateway",
            attestation_seckey_hex=circuit_attest_key,
        )
        self.circuit_max_hops = max(1, min(int(circuit_max_hops), 4))
        self.circuit_executor = SandboxedCircuitExecutor(
            timeout_s=circuit_timeout_s,
            catalog_provider=self._circuit_catalog_lookup,
            circuit_runtime=self.circuits,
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
        # The anonymous development mode treats every socket as trusted. It
        # cannot coexist with a public enrollment lane.
        if self.community_workers_enabled:
            self.allow_unauthenticated_workers = False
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

    def _circuit_catalog_lookup(self, model_q: str = "") -> dict[str, Any]:
        models = self.list_models_payload()
        q = model_q.strip().lower()
        if q:
            models = [m for m in models if q in str(m.get("id") or "").lower()]
        return {
            "ok": True,
            "network": "mainnet",
            "genesis_hash": "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
            "models": [
                {
                    "id": m["id"],
                    "quant": m["quant"],
                    "ram_gb": m["ram_gb"],
                    "live_workers": m["live_workers"],
                    "spot_sats": m["spot_sats"],
                }
                for m in models
            ],
            "rails_count": len(list_nontraditional_rails()),
        }

    def _prepare_chat_with_rails(
        self,
        messages: list[dict[str, Any]],
        *,
        spec: ModelTierSpec,
        tools: list[dict[str, Any]] | None,
        verify_rails_raw: Any,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]] | None, bool, bool]:
        intercept_enabled, explicit_opt_in = request_wants_verifiable_tools(
            verify_rails=verify_rails_raw,
            tools=tools,
            executor=self.circuit_executor,
        )
        eff_messages = self._prepare_messages(messages, spec=spec)
        eff_tools = tools
        if explicit_opt_in:
            updated: list[dict[str, Any]] = [dict(m) for m in eff_messages]
            sys_idx = next(
                (i for i, m in enumerate(updated) if str(m.get("role") or "").strip().lower() in ("system", "developer")),
                -1,
            )
            if sys_idx >= 0:
                cur_sys = str(updated[sys_idx].get("content") or "")
                if "verifiable qwencoin circuits" not in cur_sys.lower():
                    updated[sys_idx]["content"] = (cur_sys + "\n\n" + VERIFIABLE_CIRCUITS_SYSTEM_HINT).strip()
            else:
                updated.insert(0, {"role": "system", "content": VERIFIABLE_CIRCUITS_SYSTEM_HINT})
            eff_messages = updated
            if eff_tools is None:
                eff_tools = list(BUILTIN_VERIFIABLE_TOOLS)
        return eff_messages, eff_tools, intercept_enabled, explicit_opt_in

    @staticmethod
    def _should_auto_fulfill_call(call: ParsedCall) -> bool:
        """Return True iff `call` should be automatically fulfilled server-side as a verifiable circuit."""
        if call.dialect == "openai_tool_calls":
            low = call.name.strip().lower()
            if not low.startswith("qwc_"):
                return False
            return is_verifiable_circuit(low, strict_qwc_prefix=True) or is_write_tool(low)
        return is_verifiable_circuit(call.name, strict_qwc_prefix=False) or is_write_tool(call.name)

    @staticmethod
    def _next_hop_tool_choice(tool_choice: Any) -> Any:
        """Relax forced tool_choice (`required` or specific function dict) to `auto` after hop 1."""
        if isinstance(tool_choice, dict):
            return "auto"
        if isinstance(tool_choice, str) and tool_choice.strip().lower() == "required":
            return "auto"
        return tool_choice

    @staticmethod
    def _requests_qwc_tools(tools: list[dict[str, Any]] | None, tool_choice: Any) -> bool:
        if isinstance(tool_choice, dict):
            fn = tool_choice.get("function") if isinstance(tool_choice.get("function"), dict) else {}
            if str(fn.get("name") or "").strip().lower().startswith("qwc_"):
                return True
        for t in tools or []:
            if not isinstance(t, dict):
                continue
            fn = t.get("function") if isinstance(t.get("function"), dict) else {}
            if str(fn.get("name") or t.get("name") or "").strip().lower().startswith("qwc_"):
                return True
        return False

    def _build_circuits_trace_obj(
        self,
        *,
        hops: int,
        proofs: list[dict[str, Any]],
        trace: list[dict[str, Any]],
    ) -> dict[str, Any]:
        return {
            "schema": TRACE_SCHEMA,
            "execution_mode": self.circuits.execution_mode,
            "attestation_pubkey": self.circuits.attestation_pubkey,
            "hops": hops,
            "tools_executed": len(trace),
            "verified_count": sum(1 for p in proofs if p.get("verified")),
            "proofs": proofs,
            "trace": trace,
        }

    def _fulfill_circuit_calls(
        self,
        *,
        hop: int,
        messages: list[dict[str, Any]],
        content: str,
        openai_tcs: list[dict[str, Any]],
        auto_calls: list[ParsedCall],
        proofs: list[dict[str, Any]],
        trace: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Execute auto-fulfilled circuit calls, append tool responses to `messages`, return new envelopes."""
        new_envelopes: list[dict[str, Any]] = []
        has_openai = any(c.dialect == "openai_tool_calls" for c in auto_calls)
        assistant_msg: dict[str, Any] = {"role": "assistant", "content": content or (None if has_openai else "")}
        if has_openai and openai_tcs:
            assistant_msg["tool_calls"] = openai_tcs
        messages.append(assistant_msg)

        tag_blocks: list[str] = []
        for idx, call in enumerate(auto_calls):
            env = self.circuits.execute_envelope(call.name, call.arguments)
            new_envelopes.append(env)
            proofs.append(env)
            trace.append(
                {
                    "hop": hop,
                    "dialect": call.dialect,
                    "tool": call.name,
                    "circuit_id": env["circuit_id"],
                    "arguments": call.arguments,
                    "result": env["result"],
                    "proof": env,
                }
            )
            env_json = json.dumps(env, separators=(",", ":"), ensure_ascii=False)
            if call.dialect == "openai_tool_calls":
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": call.call_id or f"call_qwc_{hop}_{idx}",
                        "name": call.name,
                        "content": env_json,
                    }
                )
            else:
                tag_blocks.append(f'<tool_response name="{call.name}">{env_json}</tool_response>')
        if tag_blocks:
            messages.append(
                {
                    "role": "user",
                    "content": "\n".join(tag_blocks) + "\nUse these verified Qwencoin circuit proof envelopes to give your final answer.",
                }
            )
        return new_envelopes

    def _model_speed_sort_key(self, spec: ModelTierSpec, tel: dict[str, Any]) -> tuple[Any, ...]:
        live = int(tel.get("live_workers") or 0)
        idle = int(tel.get("idle_workers") or 0)
        avg_tps = tel.get("avg_tps")
        avg_ttft = tel.get("avg_ttft_ms")
        has_tps = avg_tps is not None and float(avg_tps) > 0
        has_ttft = avg_ttft is not None and float(avg_ttft) > 0
        return (
            0 if live > 0 else 1,
            0 if idle > 0 else 1,
            # Rank time to a short visible answer, not throughput alone.
            0 if has_tps or has_ttft else 1,
            (float(avg_ttft) if has_ttft else self.pool.default_ttft_ms)
            + 16000 / (float(avg_tps) if has_tps else self.pool.default_tps),
            int(spec.min_ram_gb),
            -live,
        )

    def resolve_model(self, requested: str | None, *, allow_community: bool = False) -> ModelTierSpec:
        req = (requested or "").strip()
        low = req.lower()
        if low in MODEL_ALIASES:
            return self.catalog[MODEL_ALIASES[low]]
        if low not in AUTO_MODELS:
            raise ValueError("model_not_found")
        # Only auto may choose a different model. Never substitute a requested weight.
        ranked: list[tuple[tuple[Any, ...], ModelTierSpec, int]] = []
        for spec in HERO_TIERS:
            tel = self.pool.model_telemetry(spec.repo_id, allow_community=allow_community)
            ranked.append((self._model_speed_sort_key(spec, tel), spec, int(tel.get("live_workers") or 0)))
        live_ranked = [item for item in ranked if item[2] > 0]
        if live_ranked:
            live_ranked.sort(key=lambda x: x[0])
            return live_ranked[0][1]
        return self.catalog[self.default_model_id]

    def list_models_payload(self, *, allow_community: bool = False) -> list[dict[str, Any]]:
        allow_community = self.community_workers_enabled and allow_community is True
        now = int(time.time())
        entries: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
        for spec in HERO_TIERS:
            tel = self.pool.model_telemetry(spec.repo_id, allow_community=allow_community)
            trusted = tel["trusted_workers"]
            community = tel["community_workers"] if self.community_workers_enabled else 0
            item = {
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
                "paid_max_tokens": 4096,
                "live_workers": int(tel["live_workers"]),
                "trusted_workers": trusted,
                "community_workers": community,
                "live_workers_with_consent": trusted + community,
                "available": tel["live_workers"] > 0,
                "requires_community_consent": not trusted and community > 0,
                **({"enable_thinking_default": False} if spec.repo_id == QWEN_9B else {}),
                "idle_workers": int(tel["idle_workers"]),
                "avg_ttft_ms": tel["avg_ttft_ms"],
                "avg_tps": tel["avg_tps"],
                "fastest_worker_id": tel["fastest_worker_id"],
                "recommended": False,
            }
            entries.append((self._model_speed_sort_key(spec, tel), item))
        entries.sort(key=lambda x: x[0])
        out = [item for _, item in entries]
        if out and out[0]["live_workers"] > 0:
            out[0]["recommended"] = True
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
            "receipt_pubkey": self.ledger.receipt_pubkey_hex,
            "receipts": {
                "stateless": True,
                "scheme": RECEIPT_SCHEME,
                "format": RECEIPT_TOKEN_PREFIX,
                "gateway_pubkey": self.receipts.pubkey_hex,
                "ledger_receipt_pubkey": self.ledger.receipt_pubkey_hex,
                "pubkey_url": f"{self.public_base_url}/v1/receipts/pubkey",
                "verify_url": f"{self.public_base_url}/v1/receipts/verify",
            },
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
                    "routing": "explicit_opt_in",
                    "signed_hello_required": True,
                    "canary_auditor": self.pool.canary_status() if self.community_workers_enabled else "disabled",
                    "telemetry_url": f"{self.public_base_url}/v1/workers/telemetry",
                    "verified_workers": int(pool_stats.get("verified_community_workers") or 0),
                    "join_canary_count": int(self.pool.canary_config.join_canary_count),
                    "canary_interval_s": float(self.pool.canary_config.canary_interval_s),
                    "probation_workers": int(pool_stats.get("probation_workers") or 0),
                    "quarantined_pubkeys": int(pool_stats.get("quarantined_pubkeys") or 0),
                },
            },
            "circuits": {
                "count": len(CIRCUIT_SPECS),
                "attestation_pubkey": self.circuits.attestation_pubkey,
                "endpoints": ["/v1/circuits", "/v1/circuits/execute", "/v1/circuits/verify"],
            },
            "verifiable_circuits": {
                "enabled": True,
                "timeout_s": self.circuit_executor.timeout_s,
                "max_hops": self.circuit_max_hops,
                "rails": self.circuit_executor.available_rails(),
            },
        }

    def worker_directory_payload(self) -> dict[str, Any]:
        """Public worker status without worker IDs, host metadata, or payment details."""
        stats = self.pool.stats()
        workers = [
            {
                "lane": w["lane"],
                "state": w["state"],
                "routable": w["routable"],
                "routable_with_consent": w["routable_with_consent"],
                "models": [m for m in w["models"] if m in self.catalog],
                "active_jobs": w["active_jobs"],
                "max_concurrent": w["max_concurrent"],
            }
            for w in stats["workers"]
        ]
        connected = sum(w["lane"] == "community" for w in workers)
        enabled = self.community_workers_enabled and not self.allow_unauthenticated_workers
        accepting = enabled and connected < self.community_max_workers
        return {
            "ok": True,
            "workers": workers,
            "count": len(workers),
            "http_upstreams": stats["http_upstreams"],
            "community_lane": {
                "enabled": enabled,
                "accepting": accepting,
                "state": "open" if accepting else "full" if enabled else "disabled",
                "connected": connected,
                "max_workers": self.community_max_workers,
                "auth": "bip340_signed_self_enroll",
                "routing": "explicit_opt_in",
            },
            "enrollment": {
                "transport": "websocket",
                "connect": re.sub(r"^http", "ws", self.public_base_url) + "/v1/workers/connect",
                "command": "uvx qwencoin share --community" if accepting else None,
                "consent": "Set community to true in a chat request to permit independent providers to read its messages and tools.",
                "disclosure": "Sign the upgrade and registration locally. Keep signing keys private. No guaranteed jobs or earnings.",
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
                "routing": "explicit_opt_in",
                "signed_hello_required": True,
                "canary_auditor": self.pool.canary_status() if self.community_workers_enabled else "disabled",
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
        consume: bool = True,
    ) -> tuple[bool, dict[str, Any]]:
        """Authorize via prepaid Bearer `qwc_...`, scoped delegation Bearer `qwd1.*`, live Elysium HYPE L402, LN L402, or adaptive PoW free tier; else return 401/402.

        `consume=False` checks single-use credentials without spending them. Chat uses that
        when no worker is live, so a paid turn or PoW stamp is not burned on the way to HTTP 503.
        """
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
                public_base_url=self.public_base_url,
                resource=resource,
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
                public_base_url=self.public_base_url,
                resource=resource,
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
                            "message": (
                                "Send a fresh BIP-340 signed WebSocket upgrade followed by a signed registration."
                                if self.community_workers_enabled
                                else "Community enrollment is disabled. A trusted bearer or allowlisted BIP-340 worker signature is required."
                            ),
                            "methods": ["bearer", "bip340"],
                            "community_lane_enabled": self.community_workers_enabled,
                            "local_bridge_cmd": "uvx qwencoin share --community" if self.community_workers_enabled else None,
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
                community_max_workers=self.community_max_workers,
            )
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

        if p in ("/v1/workers", "/v1/workers/list", "/v1/workers/enroll"):
            self._send_json(handler, 200, self.worker_directory_payload())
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
            params = urllib.parse.parse_qs(urllib.parse.urlparse(handler.path).query, keep_blank_values=True)
            community = self.community_workers_enabled and params.get("community") in (["1"], ["true"])
            self._send_json(handler, 200, {
                "object": "list", "community": community,
                "data": self.list_models_payload(allow_community=community),
            }, extra_headers={"Cache-Control": "no-store"})
            return True

        if p == "/v1/circuits":
            cat = self.circuits.catalog_payload()
            cat["timeout_s"] = self.circuit_executor.timeout_s
            cat["max_hops"] = self.circuit_max_hops
            cat["rails"] = self.circuit_executor.available_rails()
            cat["verifiable_tools"] = BUILTIN_VERIFIABLE_TOOLS
            self._send_json(handler, 200, cat)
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

        if p == "/v1/receipts/pubkey":
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "stateless": True,
                    "scheme": RECEIPT_SCHEME,
                    "format": RECEIPT_TOKEN_PREFIX,
                    "gateway_pubkey": self.receipts.pubkey_hex,
                    "ledger_receipt_pubkey": self.ledger.receipt_pubkey_hex,
                    "verify_url": f"{self.public_base_url}/v1/receipts/verify",
                },
            )
            return True

        if p.startswith("/v/"):
            tok = urllib.parse.unquote(p[len("/v/"):].strip().strip("/"))
            ver = self.receipts.verify(tok)
            parsed_q = urllib.parse.parse_qs(urllib.parse.urlparse(handler.path).query)
            accept = str(handler.headers.get("Accept") or "").lower()
            want_json = (
                parsed_q.get("format", [""])[0].lower() == "json"
                or ("application/json" in accept and "text/html" not in accept)
            )
            code = 200 if ver["valid"] else 400
            if want_json:
                self._send_json(handler, code, ver)
                return True
            claims = ver.get("claims") if isinstance(ver.get("claims"), dict) else {}
            model_id = str(claims.get("model") or "")
            spec = self.catalog.get(model_id)
            self._send_text(
                handler,
                code,
                render_verify_html(
                    ver,
                    token=tok,
                    public_base_url=self.public_base_url,
                    local_cmd=spec.local_cmd if spec is not None else "",
                    huggingface_url=spec.huggingface_url if spec is not None else "",
                ),
                "text/html; charset=utf-8",
            )
            return True

        if p.startswith("/r/"):
            tail = p[len("/r/"):].strip("/")
            if tail.endswith("/verify"):
                rid = tail[: -len("/verify")]
                if not rid.startswith("rcpt_"):
                    return False
                ver = self.ledger.verify_receipt(rid)
                if ver is None:
                    self._send_json(handler, 404, {"ok": False, "error": "receipt_not_found", "receipt_id": rid})
                    return True
                self._send_json(handler, 200, {"ok": True, **ver})
                return True
            if tail.endswith(".json"):
                rid = tail[:-5]
                if not rid.startswith("rcpt_"):
                    return False
                rec = self.ledger.get_receipt(rid)
                if rec is None:
                    self._send_json(handler, 404, {"ok": False, "error": "receipt_not_found", "receipt_id": rid})
                    return True
                ver = self.ledger.verify_receipt(rid)
                self._send_json(
                    handler,
                    200,
                    {
                        "ok": True,
                        "receipt": rec,
                        "verification": ver,
                        "permalink": f"{self.public_base_url}/r/{rid}",
                    },
                )
                return True
            if tail.startswith("rcpt_"):
                rid = tail
                rec = self.ledger.get_receipt(rid)
                if rec is None:
                    accept = str(handler.headers.get("Accept") or "").lower()
                    if "application/json" in accept and "text/html" not in accept:
                        self._send_json(handler, 404, {"ok": False, "error": "receipt_not_found", "receipt_id": rid})
                    else:
                        self._send_text(
                            handler,
                            404,
                            render_receipt_html(None, None, public_base_url=self.public_base_url, missing_id=rid),
                            "text/html; charset=utf-8",
                        )
                    return True
                ver = self.ledger.verify_receipt(rid)
                self._send_text(
                    handler,
                    200,
                    render_receipt_html(rec, ver, public_base_url=self.public_base_url),
                    "text/html; charset=utf-8",
                )
                return True

        if p.startswith("/v1/receipts/"):
            tail = p[len("/v1/receipts/"):].strip("/")
            if tail.endswith("/verify"):
                rid = tail[: -len("/verify")]
                ver = self.ledger.verify_receipt(rid)
                if ver is None:
                    self._send_json(handler, 404, {"ok": False, "error": "receipt_not_found", "receipt_id": rid})
                    return True
                self._send_json(handler, 200, {"ok": True, **ver})
                return True
            rid = tail[:-5] if tail.endswith(".json") else tail
            rec = self.ledger.get_receipt(rid)
            if rec is None:
                self._send_json(handler, 404, {"ok": False, "error": "receipt_not_found", "receipt_id": rid})
                return True
            ver = self.ledger.verify_receipt(rid)
            self._send_json(
                handler,
                200,
                {
                    "ok": True,
                    "receipt": rec,
                    "verification": ver,
                    "permalink": f"{self.public_base_url}/r/{rid}",
                },
            )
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
        if p in ("/v1/workers", "/v1/workers/list", "/v1/workers/enroll"):
            self._send_json(
                handler, 405,
                {
                    "error": "websocket_required",
                    "message": "Check GET /v1/workers/enroll, then sign the WebSocket upgrade and registration on /v1/workers/connect. Never send a private key.",
                },
                extra_headers={"Allow": "GET, HEAD, OPTIONS"},
            )
            return True
        if p not in (
            "/v1/chat/completions",
            "/v1/invoices",
            "/v1/invoices/settle",
            "/v1/credits/fund",
            "/v1/mcp",
            "/v1/delegations",
            "/v1/delegations/revoke",
            "/v1/peers/announce",
            "/v1/receipts/verify",
            "/v1/circuits/execute",
            "/v1/circuits/verify",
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

        if p == "/v1/circuits/execute":
            cname, cargs = extract_execute_request(body)
            if not cname:
                self._send_json(handler, 400, {"ok": False, "error": "circuit_id_required"})
                return True
            env = self.circuits.execute_envelope(cname, cargs)
            status = 200 if env.get("ok") else (403 if (env.get("result") or {}).get("blocked") else 400)
            self._send_json(handler, status, env, extra_headers=self.circuits.proof_headers(env))
            return True

        if p == "/v1/circuits/verify":
            rep = verify_proof_envelope(body)
            self._send_json(handler, 200, rep)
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

        if p == "/v1/receipts/verify":
            tok = str(body.get("token") or "").strip()
            if not tok:
                self._send_json(handler, 400, {"ok": False, "error": "token_required"})
                return True
            exp_pub_arg = body.get("pubkey")
            exp_pub = None if exp_pub_arg is None else str(exp_pub_arg).strip().lower()
            out_txt = body.get("output") if isinstance(body.get("output"), str) else None
            out_sha = body.get("output_sha256") if isinstance(body.get("output_sha256"), str) else None
            prm_sha = body.get("prompt_sha256") if isinstance(body.get("prompt_sha256"), str) else None
            ver = self.receipts.verify(
                tok,
                expected_pubkey_hex=exp_pub,
                output_text=out_txt,
                output_sha256=out_sha,
                prompt_sha256=prm_sha,
            )
            self._send_json(handler, 200, ver)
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

    @staticmethod
    def _compute_stream_metrics(
        t_start: float,
        t_first_token: float | None,
        t_end: float,
        *,
        full_text: str,
        chunk_count: int,
        usage: dict[str, Any],
    ) -> tuple[int, float, int, int]:
        total_ms = max(1, int(round((t_end - t_start) * 1000.0)))
        ttft_ms = max(1, int(round(((t_first_token if t_first_token is not None else t_end) - t_start) * 1000.0)))
        comp_toks = int(usage.get("completion_tokens") or 0)
        if comp_toks <= 0 and full_text.strip():
            comp_toks = max(chunk_count, len(full_text.split()))
        if t_first_token is not None and chunk_count > 1 and (t_end - t_first_token) >= 0.005:
            gen_s = t_end - t_first_token
        else:
            gen_s = max(0.005, t_end - t_start)
        tps = round(comp_toks / gen_s, 1) if comp_toks > 0 else 0.0
        return ttft_ms, tps, total_ms, comp_toks

    def _build_dual_receipt(
        self,
        *,
        receipt_id: str | None = None,
        spec: ModelTierSpec,
        rail: str,
        cost_sats: int,
        worker_id: str,
        prompt_tokens: int,
        completion_tokens: int,
        prompt_hash: str,
        prompt_sha256: str,
        output_text: str,
        ttft_ms: int,
        tps: float,
        total_ms: int,
    ) -> dict[str, Any]:
        if self.persist_receipts:
            db_rec = self.ledger.record_receipt(
                receipt_id=receipt_id,
                model=spec.repo_id,
                hf_repo=spec.repo_id,
                rail=rail,
                cost_sats=cost_sats,
                worker_id=worker_id,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                prompt_hash=prompt_hash,
                response_text=output_text,
                ttft_ms=ttft_ms,
                tps=tps,
                total_ms=total_ms,
            )
            rid = str(db_rec["receipt_id"])
        else:
            db_rec = {}
            rid = receipt_id or f"rcpt_{secrets.token_hex(8)}"
        stateless = self.receipts.sign_receipt(
            model=spec.repo_id,
            worker_id=worker_id,
            prompt_sha256=prompt_sha256,
            output_sha256=hash_output_text(output_text),
            ttft_ms=ttft_ms,
            tok_s=tps,
            cost_sats=cost_sats,
            rail=rail,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            receipt_id=rid,
        )
        receipt_url = f"{self.public_base_url}/r/{rid}" if self.persist_receipts else stateless["proof_url"]
        merged = dict(stateless)
        if db_rec:
            merged.update(db_rec)
            merged["permalink"] = f"/r/{rid}"
        merged["receipt_id"] = rid
        merged["receipt_url"] = receipt_url
        merged["token"] = stateless["token"]
        merged["proof_url"] = stateless["proof_url"]
        merged["stateless"] = True
        merged["tok_s"] = stateless["tok_s"]
        merged["tps"] = tps
        merged["total_ms"] = total_ms
        merged["prompt_sha256"] = stateless["prompt_sha256"]
        merged["output_sha256"] = stateless["output_sha256"]
        merged["gateway_pubkey"] = stateless["gateway_pubkey"]
        merged["signature"] = stateless["signature"]
        merged["stateless_scheme"] = stateless["scheme"]
        return merged

    def _handle_http_chat(self, handler: BaseHTTPRequestHandler, req: dict[str, Any]) -> None:
        client_ip = self._client_ip(handler)
        # Each request must opt in explicitly, including when a trusted
        # primary stalls. Never infer consent from a model, host, or price.
        allow_community = self.community_workers_enabled and req.get("community") is True
        try:
            spec = self.resolve_model(str(req.get("model") or ""), allow_community=allow_community)
        except ValueError:
            self._send_json(handler, 404, {"error": "model_not_found", "models_url": "/v1/models"})
            return
        enable_thinking = thinking_preference(req)
        messages = req.get("messages")
        if not isinstance(messages, list) or not messages:
            self._send_json(handler, 400, {"error": "messages list is required"})
            return

        live_n = self.pool.live_worker_count_for(spec.repo_id, allow_community=allow_community)
        eff_messages = self._prepare_messages(messages, spec=spec)
        prompt_hash = compute_prompt_hash(messages)
        prompt_sha = hash_prompt_messages(messages)
        raw_mt = req.get("max_tokens")
        if raw_mt is None:
            raw_mt = req.get("max_completion_tokens")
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
            consume=live_n > 0,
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

        if live_n == 0:
            res_id = str(auth_res.get("reservation_id") or "")
            if res_id:
                self.ledger.refund_reservation(res_id, reason=f"no_live_worker_for_model:{spec.repo_id}")
            live_models = [m["id"] for m in self.list_models_payload(allow_community=allow_community) if m["live_workers"] > 0]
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

            raw_tools = req.get("tools") if isinstance(req.get("tools"), list) else None
            tool_choice = req.get("tool_choice")
            verify_rails_raw = req.get("verify_rails") if "verify_rails" in req else handler.headers.get("X-Aichat-Verify-Rails")
            explicit_verify_off = verify_rails_raw is False or (
                isinstance(verify_rails_raw, str) and verify_rails_raw.strip().lower() in ("0", "false", "no", "off")
            )
            auto_exec = (
                (req.get("auto_execute_circuits", True) is not False)
                and (not explicit_verify_off)
                and not (isinstance(tool_choice, str) and tool_choice.strip().lower() == "none")
            )
            eff_messages_rails, eff_tools_rails, _intercept_rails, explicit_verify_rails = self._prepare_chat_with_rails(
                messages,
                spec=spec,
                tools=raw_tools,
                verify_rails_raw=verify_rails_raw,
            )
            include_circuits_meta = self._requests_qwc_tools(raw_tools, tool_choice)
            use_sandbox_rails = bool(explicit_verify_rails and auto_exec and not include_circuits_meta)
            if use_sandbox_rails:
                eff_messages = eff_messages_rails
                eff_tools = eff_tools_rails
            else:
                eff_tools = raw_tools
            eff_max_tokens = int(auth_res["max_tokens"])
            clamped = req_mt is not None and req_mt > eff_max_tokens

            def completion_reason(reason: str, last_event: dict[str, Any]) -> str:
                # A reduced request budget does not imply truncated text.
                # Check final-hop output, not cumulative tool-loop usage.
                last_usage = last_event.get("usage")
                generated = last_usage.get("completion_tokens") if isinstance(last_usage, dict) else None
                if clamped and reason == "stop" and isinstance(generated, int) and generated >= eff_max_tokens:
                    return "length"
                return reason

            eff_temp = req.get("temperature") if isinstance(req.get("temperature"), (int, float)) else None

            t_start = time.perf_counter()
            try:
                if use_sandbox_rails:
                    def _http_rails_hop(hop_msgs: list[dict[str, Any]], hop_tools: list[dict[str, Any]] | None):
                        return self.pool.stream_chat(
                            allow_community=allow_community,
                            model_id=spec.repo_id,
                            messages=hop_msgs,
                            max_tokens=eff_max_tokens,
                            temperature=eff_temp,
                            enable_thinking=enable_thinking,
                            tools=hop_tools,
                            tool_choice=tool_choice,
                        )

                    raw_rails_iter = stream_with_verifiable_circuits(
                        stream_hop_fn=_http_rails_hop,
                        messages=eff_messages,
                        tools=eff_tools,
                        executor=self.circuit_executor,
                        max_hops=self.circuit_max_hops,
                    )
                    first_ev = next(raw_rails_iter, None)
                    if first_ev is None or first_ev.get("type") != "worker":
                        raise RuntimeError("no_worker_event_from_circuit_loop")
                    worker_id = str(first_ev.get("worker_id") or "")
                    ev_iter = raw_rails_iter
                else:
                    worker_id, ev_iter = self.pool.stream_chat(
                        allow_community=allow_community,
                        model_id=spec.repo_id,
                        messages=eff_messages,
                        max_tokens=eff_max_tokens,
                        temperature=eff_temp,
                        enable_thinking=enable_thinking,
                        tools=eff_tools,
                        tool_choice=tool_choice,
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
            stream_id = f"stm_{secrets.token_hex(6)}"
            cost_sats = int(auth_res["cost_sats"])
            circuit_proofs: list[dict[str, Any]] = []
            circuit_trace: list[dict[str, Any]] = []
            circuit_hops = 0

            if stream:
                rid = f"rcpt_{secrets.token_hex(8)}"
                receipt_stub_id = rid
                receipt_url = f"{self.public_base_url}/r/{rid}"
                handler.close_connection = True
                handler.send_response(200)
                self._send_cors(handler)
                handler.send_header("Content-Type", "text/event-stream; charset=utf-8")
                handler.send_header("Cache-Control", "no-cache")
                handler.send_header("Connection", "close")
                handler.send_header("X-Qwencoin-HF-Repo", spec.repo_id)
                handler.send_header("X-Qwencoin-Run-Local", spec.local_cmd)
                handler.send_header("X-Qwencoin-Attestation-Pubkey", self.circuits.attestation_pubkey)
                handler.send_header("X-Aichat-Rail", rail)
                if clamped:
                    handler.send_header("X-Aichat-Token-Cap", str(eff_max_tokens))
                handler.send_header("X-Aichat-Cost-Sats", str(cost_sats))
                handler.send_header("X-Aichat-Receipt-Id", rid)
                handler.send_header("X-Aichat-Receipt-Url", receipt_url)
                handler.send_header("X-Aichat-Worker-Id", worker_id)
                if reservation_id:
                    handler.send_header("X-Aichat-Balance-Sats", str(auth_res["balance_sats"]))
                    handler.send_header("X-Aichat-Reserved-Sats", str(auth_res["reserved_sats"]))
                if auth_res.get("tx_hash"):
                    handler.send_header("X-Aichat-Tx-Hash", str(auth_res["tx_hash"]))
                if isinstance(auth_res.get("delegation"), dict):
                    handler.send_header("X-Aichat-Budget-Remaining-Sats", str(auth_res["delegation"]["remaining_sats"]))
                    handler.send_header("X-Aichat-Delegation-Id", str(auth_res["delegation"]["token_id"]))
                handler.end_headers()
                t_first_tok: float | None = None
                chunk_cnt = 0
                seq = 0

                def _emit_sse_chunk(obj: dict[str, Any], *, with_seq: bool = True) -> None:
                    nonlocal seq
                    if with_seq:
                        seq += 1
                        obj = {**obj, "stream_id": stream_id, "seq": seq}
                        frame = f"id: {seq}\ndata: {json.dumps(obj, ensure_ascii=False, separators=(',', ':'))}\n\n"
                    else:
                        frame = f"data: {json.dumps(obj, ensure_ascii=False, separators=(',', ':'))}\n\n"
                    handler.wfile.write(frame.encode("utf-8"))
                    handler.wfile.flush()

                def _finish_sse(
                    *,
                    eff_w: str,
                    final_finish: str,
                    usage_raw: dict[str, Any],
                    done_ev_meta: dict[str, Any],
                    tool_proofs_out: list[dict[str, Any]] | None = None,
                ) -> None:
                    nonlocal finalized
                    final_finish = completion_reason(final_finish, done_ev_meta)
                    t_end = time.perf_counter()
                    full_resp = "".join(streamed_parts)
                    pt, ct, norm_usage = self._resolve_usage_counts(usage_raw, eff_messages, full_resp)
                    ttft_ms, tps, total_ms, eff_comp = self._compute_stream_metrics(
                        t_start, t_first_tok, t_end, full_text=full_resp, chunk_count=chunk_cnt, usage=usage_raw
                    )
                    self.pool.record_job_metrics(eff_w, spec.repo_id, ttft_ms=ttft_ms, tps=tps)
                    settlement: dict[str, Any] | None = None
                    eff_sse_cost = cost_sats
                    if reservation_id and not finalized:
                        settlement = self.ledger.settle_reservation(
                            reservation_id,
                            model_id=spec.repo_id,
                            prompt_tokens=pt,
                            completion_tokens=ct,
                            receipt_id=rid,
                        )
                        finalized = True
                        if settlement is not None:
                            eff_sse_cost = int(settlement["cost_sats"])
                    receipt = self._build_dual_receipt(
                        receipt_id=rid,
                        spec=spec,
                        rail=rail,
                        cost_sats=eff_sse_cost,
                        worker_id=eff_w,
                        prompt_tokens=int(usage_raw.get("prompt_tokens") or pt),
                        completion_tokens=eff_comp if not reservation_id else ct,
                        prompt_hash=prompt_hash,
                        prompt_sha256=prompt_sha,
                        output_text=full_resp,
                        ttft_ms=ttft_ms,
                        tps=tps,
                        total_ms=total_ms,
                    )
                    self._record_worker_credit_from_done(
                        receipt_id=rid,
                        spec=spec,
                        rail=rail,
                        cost_sats=eff_sse_cost,
                        done_ev=done_ev_meta,
                        prompt_tokens=int(usage_raw.get("prompt_tokens") or pt),
                        completion_tokens=eff_comp if not reservation_id else ct,
                    )
                    q_meta: dict[str, Any] = {
                        "hf_repo": spec.repo_id,
                        "huggingface_url": spec.huggingface_url,
                        "local_cmd": spec.local_cmd,
                        "worker_id": eff_w,
                        "ttft_ms": ttft_ms,
                        "tps": tps,
                        "total_ms": total_ms,
                        "receipt_id": rid,
                        "receipt_url": receipt["receipt_url"],
                        "proof_url": receipt["proof_url"],
                        "receipt_token": receipt["token"],
                        "receipt": receipt,
                    }
                    if settlement is not None:
                        q_meta["cost_sats"] = settlement["cost_sats"]
                        q_meta["reserved_sats"] = settlement["reserved_sats"]
                        q_meta["refunded_sats"] = settlement["refunded_sats"]
                        q_meta["balance_sats"] = settlement["balance_sats"]
                    fin: dict[str, Any] = {
                        "id": cid,
                        "object": "chat.completion.chunk",
                        "created": int(time.time()),
                        "model": spec.repo_id,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": final_finish}],
                        "usage": norm_usage if reservation_id else usage_raw,
                        "qwencoin": q_meta,
                    }
                    if tool_proofs_out:
                        fin["tool_proofs"] = tool_proofs_out
                    if circuit_proofs or include_circuits_meta:
                        fin["x_qwencoin_circuits"] = self._build_circuits_trace_obj(
                            hops=circuit_hops, proofs=circuit_proofs, trace=circuit_trace
                        )
                    _emit_sse_chunk(fin)
                    handler.wfile.write(b"data: [DONE]\n\n")
                    handler.wfile.flush()

                def _emit_sse_error(err_msg: str) -> None:
                    nonlocal had_worker_error, finalized
                    had_worker_error = True
                    ref_info: dict[str, Any] | None = None
                    if reservation_id and not finalized:
                        ref_info = self.ledger.refund_reservation(reservation_id, reason=err_msg)
                        finalized = True
                    err_chunk: dict[str, Any] = {
                        "stream_id": stream_id,
                        "last_seq": seq,
                        "error": {
                            "message": err_msg,
                            "local_cmd": spec.local_cmd,
                        },
                    }
                    if ref_info is not None:
                        err_chunk["qwencoin"] = {
                            "cost_sats": 0,
                            "refunded_sats": ref_info["refunded_sats"],
                            "balance_sats": ref_info["balance_sats"],
                        }
                    handler.wfile.write(("data: " + json.dumps(err_chunk, ensure_ascii=False) + "\n\ndata: [DONE]\n\n").encode("utf-8"))
                    handler.wfile.flush()

                try:
                    if use_sandbox_rails:
                        for ev in ev_iter:
                            et = str(ev.get("type") or "")
                            if et == "delta":
                                piece = str(ev.get("content") or "")
                                if piece:
                                    if t_first_tok is None:
                                        t_first_tok = time.perf_counter()
                                    chunk_cnt += 1
                                    streamed_parts.append(piece)
                                _emit_sse_chunk(
                                    {
                                        "id": cid,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": spec.repo_id,
                                        "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
                                    }
                                )
                            elif et == "tool_proof":
                                _emit_sse_chunk(
                                    {
                                        "id": cid,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": spec.repo_id,
                                        **ev,
                                        "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
                                    }
                                )
                            elif et == "tool_calls":
                                _emit_sse_chunk(
                                    {
                                        "id": cid,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": spec.repo_id,
                                        "choices": [{"index": 0, "delta": {"tool_calls": ev.get("tool_calls") or []}, "finish_reason": None}],
                                    }
                                )
                            elif et == "done":
                                eff_w = str(ev.get("worker_id") or worker_id)
                                usage_raw = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
                                _finish_sse(
                                    eff_w=eff_w,
                                    final_finish=str(ev.get("finish_reason") or "stop"),
                                    usage_raw=usage_raw,
                                    done_ev_meta=ev,
                                    tool_proofs_out=ev.get("tool_proofs") if isinstance(ev.get("tool_proofs"), list) else None,
                                )
                                break
                            elif et == "error":
                                _emit_sse_error(str(ev.get("error") or "worker_error"))
                                break
                        return

                    # Multi-hop OpenAI qwc_* + XML circuit fulfillment over sequenced SSE
                    cur_ev_iter = ev_iter
                    cur_tool_choice = tool_choice
                    final_finish = "stop"
                    eff_w_last = worker_id
                    done_ev_last: dict[str, Any] = {}
                    total_sse_usage: dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                    stream_had_error = False

                    for hop_idx in range(self.circuit_max_hops):
                        circuit_hops = hop_idx + 1
                        hop_parts: list[str] = []
                        buffered_parts: list[str] = []
                        buffering_tags = False
                        tc_acc: dict[int, dict[str, Any]] = {}
                        raw_tcs: list[dict[str, Any]] = []
                        hop_finish = "stop"
                        hop_usage: dict[str, Any] = {}

                        for ev in cur_ev_iter:
                            et = str(ev.get("type") or "")
                            if et == "delta":
                                piece = str(ev.get("content") or "")
                                hop_parts.append(piece)
                                if auto_exec and (buffering_tags or has_tool_tag_prefix("".join(buffered_parts) + piece)):
                                    buffering_tags = True
                                    buffered_parts.append(piece)
                                else:
                                    if piece:
                                        if t_first_tok is None:
                                            t_first_tok = time.perf_counter()
                                        chunk_cnt += 1
                                        streamed_parts.append(piece)
                                    _emit_sse_chunk(
                                        {
                                            "id": cid,
                                            "object": "chat.completion.chunk",
                                            "created": int(time.time()),
                                            "model": spec.repo_id,
                                            "choices": [{"index": 0, "delta": {"content": piece}, "finish_reason": None}],
                                        }
                                    )
                            elif et == "tool_calls_delta":
                                if isinstance(ev.get("tool_calls"), list):
                                    accumulate_tool_call_deltas(tc_acc, ev["tool_calls"])
                            elif et == "tool_calls":
                                if isinstance(ev.get("tool_calls"), list):
                                    raw_tcs.extend([t for t in ev["tool_calls"] if isinstance(t, dict)])
                            elif et == "done":
                                done_ev_last = ev
                                eff_w_last = str(ev.get("worker_id") or eff_w_last)
                                hop_finish = str(ev.get("finish_reason") or "stop")
                                if isinstance(ev.get("usage"), dict):
                                    hop_usage = ev["usage"]
                                break
                            elif et == "error":
                                stream_had_error = True
                                _emit_sse_error(str(ev.get("error") or "worker_error"))
                                break

                        if stream_had_error:
                            return

                        total_sse_usage["prompt_tokens"] += int(hop_usage.get("prompt_tokens") or 0)
                        total_sse_usage["completion_tokens"] += int(hop_usage.get("completion_tokens") or 0)
                        total_sse_usage["total_tokens"] = total_sse_usage["prompt_tokens"] + total_sse_usage["completion_tokens"]

                        hop_tcs = raw_tcs or finalize_tool_call_accumulator(tc_acc)
                        hop_content = "".join(hop_parts)
                        parsed = parse_all_tool_calls(hop_content, openai_tool_calls=hop_tcs)
                        auto_calls = [c for c in parsed if auto_exec and self._should_auto_fulfill_call(c)]
                        user_tcs = [
                            tc
                            for tc in hop_tcs
                            if not (
                                auto_exec
                                and self._should_auto_fulfill_call(
                                    ParsedCall(
                                        name=str((tc.get("function") or {}).get("name") or tc.get("name") or ""),
                                        arguments={},
                                        dialect="openai_tool_calls",
                                    )
                                )
                            )
                        ]

                        if auto_calls:
                            new_envs = self._fulfill_circuit_calls(
                                hop=circuit_hops,
                                messages=eff_messages,
                                content=hop_content,
                                openai_tcs=hop_tcs,
                                auto_calls=auto_calls,
                                proofs=circuit_proofs,
                                trace=circuit_trace,
                            )
                            for env in new_envs:
                                _emit_sse_chunk(
                                    {
                                        "id": cid,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": spec.repo_id,
                                        "choices": [{"index": 0, "delta": {}, "finish_reason": None}],
                                        "x_qwencoin_circuit_proof": env,
                                    }
                                )
                            if user_tcs:
                                for idx, tc in enumerate(user_tcs):
                                    _emit_sse_chunk(
                                        {
                                            "id": cid,
                                            "object": "chat.completion.chunk",
                                            "created": int(time.time()),
                                            "model": spec.repo_id,
                                            "choices": [
                                                {
                                                    "index": 0,
                                                    "delta": {"tool_calls": [{**tc, "index": idx}]},
                                                    "finish_reason": None,
                                                }
                                            ],
                                        }
                                    )
                                final_finish = "tool_calls"
                                break
                            if hop_idx + 1 < self.circuit_max_hops:
                                cur_tool_choice = self._next_hop_tool_choice(cur_tool_choice)
                                try:
                                    eff_w_last, cur_ev_iter = self.pool.stream_chat(
                                        allow_community=allow_community,
                                        model_id=spec.repo_id,
                                        messages=eff_messages,
                                        max_tokens=eff_max_tokens,
                                        temperature=eff_temp,
                                        enable_thinking=enable_thinking,
                                        tools=eff_tools,
                                        tool_choice=cur_tool_choice,
                                    )
                                    ev_iter = cur_ev_iter
                                except RuntimeError as exc:
                                    _emit_sse_error(str(exc))
                                    return
                                continue
                            final_finish = hop_finish
                            break

                        if buffered_parts:
                            buf_txt = "".join(buffered_parts)
                            if buf_txt:
                                if t_first_tok is None:
                                    t_first_tok = time.perf_counter()
                                chunk_cnt += 1
                                streamed_parts.append(buf_txt)
                            _emit_sse_chunk(
                                {
                                    "id": cid,
                                    "object": "chat.completion.chunk",
                                    "created": int(time.time()),
                                    "model": spec.repo_id,
                                    "choices": [{"index": 0, "delta": {"content": buf_txt}, "finish_reason": None}],
                                }
                            )
                        if user_tcs:
                            for idx, tc in enumerate(user_tcs):
                                _emit_sse_chunk(
                                    {
                                        "id": cid,
                                        "object": "chat.completion.chunk",
                                        "created": int(time.time()),
                                        "model": spec.repo_id,
                                        "choices": [
                                            {
                                                "index": 0,
                                                "delta": {"tool_calls": [{**tc, "index": idx}]},
                                                "finish_reason": None,
                                            }
                                        ],
                                    }
                                )
                            final_finish = "tool_calls"
                        else:
                            final_finish = hop_finish
                        break

                    _finish_sse(
                        eff_w=eff_w_last,
                        final_finish=final_finish,
                        usage_raw=total_sse_usage,
                        done_ev_meta=done_ev_last,
                    )
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                return

            # Non-streaming response
            finish_reason = "stop"
            usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            done_received = False
            done_ev: dict[str, Any] = {}
            eff_worker_id = worker_id
            t_first_tok_ns: float | None = None
            chunk_cnt_ns = 0
            tool_proofs_ns: list[dict[str, Any]] = []
            final_tool_calls: list[dict[str, Any]] = []

            if use_sandbox_rails:
                for ev in ev_iter:
                    et = str(ev.get("type") or "")
                    if et == "delta":
                        piece = str(ev.get("content") or "")
                        if piece:
                            if t_first_tok_ns is None:
                                t_first_tok_ns = time.perf_counter()
                            chunk_cnt_ns += 1
                            streamed_parts.append(piece)
                    elif et == "tool_proof":
                        tool_proofs_ns.append(ev)
                    elif et == "tool_calls":
                        if isinstance(ev.get("tool_calls"), list):
                            final_tool_calls.extend(ev["tool_calls"])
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
                            {"error": str(ev.get("error") or "worker_error"), "hf_repo": spec.repo_id, "local_cmd": spec.local_cmd},
                            extra_headers=err_hdrs,
                        )
                        return
                output_text = "".join(streamed_parts)
            else:
                cur_ev_iter_ns = ev_iter
                cur_tool_choice_ns = tool_choice
                output_text = ""

                for hop_idx in range(self.circuit_max_hops):
                    circuit_hops = hop_idx + 1
                    hop_parts_ns: list[str] = []
                    tc_acc_ns: dict[int, dict[str, Any]] = {}
                    raw_tcs_ns: list[dict[str, Any]] = []
                    hop_finish_ns = "stop"
                    hop_usage_ns: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}

                    for ev in cur_ev_iter_ns:
                        et = str(ev.get("type") or "")
                        if et == "delta":
                            piece = str(ev.get("content") or "")
                            if piece:
                                if t_first_tok_ns is None:
                                    t_first_tok_ns = time.perf_counter()
                                chunk_cnt_ns += 1
                                hop_parts_ns.append(piece)
                                streamed_parts.append(piece)
                        elif et == "tool_calls_delta":
                            if isinstance(ev.get("tool_calls"), list):
                                accumulate_tool_call_deltas(tc_acc_ns, ev["tool_calls"])
                        elif et == "tool_calls":
                            if isinstance(ev.get("tool_calls"), list):
                                raw_tcs_ns.extend([t for t in ev["tool_calls"] if isinstance(t, dict)])
                        elif et == "done":
                            done_received = True
                            done_ev = ev
                            eff_worker_id = str(ev.get("worker_id") or eff_worker_id)
                            hop_finish_ns = str(ev.get("finish_reason") or "stop")
                            if isinstance(ev.get("usage"), dict):
                                hop_usage_ns = ev["usage"]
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
                                {"error": str(ev.get("error") or "worker_error"), "hf_repo": spec.repo_id, "local_cmd": spec.local_cmd},
                                extra_headers=err_hdrs,
                            )
                            return

                    usage["prompt_tokens"] += int(hop_usage_ns.get("prompt_tokens") or 0)
                    usage["completion_tokens"] += int(hop_usage_ns.get("completion_tokens") or 0)
                    usage["total_tokens"] = usage["prompt_tokens"] + usage["completion_tokens"]

                    hop_content_ns = "".join(hop_parts_ns)
                    hop_tcs_ns = raw_tcs_ns or finalize_tool_call_accumulator(tc_acc_ns)
                    parsed_ns = parse_all_tool_calls(hop_content_ns, openai_tool_calls=hop_tcs_ns)
                    auto_calls_ns = [c for c in parsed_ns if auto_exec and self._should_auto_fulfill_call(c)]
                    user_tcs_ns = [
                        tc
                        for tc in hop_tcs_ns
                        if not (
                            auto_exec
                            and self._should_auto_fulfill_call(
                                ParsedCall(
                                    name=str((tc.get("function") or {}).get("name") or tc.get("name") or ""),
                                    arguments={},
                                    dialect="openai_tool_calls",
                                )
                            )
                        )
                    ]

                    if auto_calls_ns:
                        self._fulfill_circuit_calls(
                            hop=circuit_hops,
                            messages=eff_messages,
                            content=hop_content_ns,
                            openai_tcs=hop_tcs_ns,
                            auto_calls=auto_calls_ns,
                            proofs=circuit_proofs,
                            trace=circuit_trace,
                        )
                        if user_tcs_ns:
                            output_text = hop_content_ns
                            final_tool_calls = user_tcs_ns
                            finish_reason = "tool_calls"
                            break
                        if hop_idx + 1 < self.circuit_max_hops:
                            cur_tool_choice_ns = self._next_hop_tool_choice(cur_tool_choice_ns)
                            try:
                                eff_worker_id, cur_ev_iter_ns = self.pool.stream_chat(
                                    allow_community=allow_community,
                                    model_id=spec.repo_id,
                                    messages=eff_messages,
                                    max_tokens=eff_max_tokens,
                                    temperature=eff_temp,
                                    enable_thinking=enable_thinking,
                                    tools=eff_tools,
                                    tool_choice=cur_tool_choice_ns,
                                )
                                ev_iter = cur_ev_iter_ns
                            except RuntimeError as exc:
                                self._send_json(handler, 503, {"error": str(exc), "hf_repo": spec.repo_id})
                                return
                            continue

                    output_text = hop_content_ns
                    final_tool_calls = user_tcs_ns
                    finish_reason = "tool_calls" if user_tcs_ns else hop_finish_ns
                    break

            if reservation_id and not done_received and not streamed_parts and not final_tool_calls:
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

            t_end_ns = time.perf_counter()
            ttft_ms_ns, tps_ns, total_ms_ns, eff_comp_ns = self._compute_stream_metrics(
                t_start, t_first_tok_ns, t_end_ns, full_text=output_text, chunk_count=chunk_cnt_ns, usage=usage
            )
            self.pool.record_job_metrics(eff_worker_id, spec.repo_id, ttft_ms=ttft_ms_ns, tps=tps_ns)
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

            p_tok_c = int(usage.get("prompt_tokens") or 0)
            c_tok_c = int(usage.get("completion_tokens") or eff_comp_ns)
            if c_tok_c <= 0 and output_text:
                c_tok_c = max(len(streamed_parts), len(output_text) // 4, 1)
            receipt = self._build_dual_receipt(
                spec=spec,
                rail=rail,
                cost_sats=eff_cost_sats,
                worker_id=eff_worker_id,
                prompt_tokens=p_tok_c,
                completion_tokens=c_tok_c,
                prompt_hash=prompt_hash,
                prompt_sha256=prompt_sha,
                output_text=output_text,
                ttft_ms=ttft_ms_ns,
                tps=tps_ns,
                total_ms=total_ms_ns,
            )
            credit = self._record_worker_credit_from_done(
                receipt_id=receipt["receipt_id"],
                spec=spec,
                rail=rail,
                cost_sats=eff_cost_sats,
                done_ev=done_ev,
                prompt_tokens=p_tok_c,
                completion_tokens=c_tok_c,
            )
            assistant_out: dict[str, Any] = {"role": "assistant", "content": output_text}
            finish_reason = completion_reason(finish_reason, done_ev)
            if final_tool_calls:
                assistant_out["tool_calls"] = final_tool_calls
            resp_obj: dict[str, Any] = {
                "id": cid,
                "object": "chat.completion",
                "created": int(time.time()),
                "model": spec.repo_id,
                "choices": [
                    {
                        "index": 0,
                        "message": assistant_out,
                        "finish_reason": finish_reason,
                    }
                ],
                "usage": usage,
                "qwencoin": {
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "worker_id": eff_worker_id,
                    "ttft_ms": ttft_ms_ns,
                    "tps": tps_ns,
                    "total_ms": total_ms_ns,
                    "receipt_url": receipt["receipt_url"],
                    "proof_url": receipt["proof_url"],
                    "receipt_token": receipt["token"],
                    "receipt": receipt,
                    "hedged": bool(done_ev.get("hedged")),
                    "tool_proofs": tool_proofs_ns,
                },
            }
            if tool_proofs_ns:
                resp_obj["tool_proofs"] = tool_proofs_ns
            if circuit_proofs or include_circuits_meta:
                resp_obj["x_qwencoin_circuits"] = self._build_circuits_trace_obj(
                    hops=circuit_hops, proofs=circuit_proofs, trace=circuit_trace
                )
            if credit is not None:
                resp_obj["qwencoin"]["worker_credit"] = credit
            extra_hdrs = {
                "X-Qwencoin-HF-Repo": spec.repo_id,
                "X-Qwencoin-Run-Local": spec.local_cmd,
                "X-Qwencoin-Circuit-Hops": str(circuit_hops),
                "X-Qwencoin-Tools-Executed": str(len(circuit_trace)),
                "X-Qwencoin-Attestation-Pubkey": self.circuits.attestation_pubkey,
                "X-Aichat-Rail": rail,
                "X-Aichat-Cost-Sats": str(eff_cost_sats),
                "X-Aichat-Receipt-Id": receipt["receipt_id"],
                "X-Aichat-Receipt-Url": receipt["receipt_url"],
                "X-Aichat-Proof-Url": receipt["proof_url"],
                "X-Aichat-Receipt-Token": receipt["token"],
                "X-Aichat-Worker-Id": eff_worker_id,
                "X-Aichat-TTFT-Ms": str(ttft_ms_ns),
                "X-Aichat-TPS": str(tps_ns),
                "X-Aichat-Hedged": "1" if done_ev.get("hedged") else "0",
                "X-Aichat-Tool-Proofs": str(len(tool_proofs_ns)),
            }
            if clamped:
                extra_hdrs["X-Aichat-Token-Cap"] = str(eff_max_tokens)
            verified_rails = list(dict.fromkeys(str(p.get("rail") or "") for p in tool_proofs_ns if p.get("verified")))
            if verified_rails:
                extra_hdrs["X-Aichat-Verified-Rails"] = ",".join(verified_rails)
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

    def _pump_session_to_ws(
        self,
        ws: WSConnection,
        session: StreamSession,
        *,
        after_seq: int = 0,
        release_slot_cb: Callable[[], None] | None = None,
        on_cancel_cb: Callable[[], dict[str, Any]] | None = None,
    ) -> None:
        """Forward sequenced deltas, tool_proof frames, and final done/error from a StreamSession to a client WS."""
        sent_seq = max(0, int(after_seq))
        sent_idx = 0
        resuming = sent_seq > 0
        while True:
            try:
                rdy, _, _ = select.select([ws.sock], [], [], 0.0)
            except (OSError, ValueError):
                rdy = []
            if rdy:
                ctrl = ws.recv_json()
                if isinstance(ctrl, dict) and str(ctrl.get("type") or "") == "cancel":
                    with session._cond:
                        session.cancelled = True
                        session._cond.notify_all()
                    if release_slot_cb is not None:
                        release_slot_cb()
                    cancel_payload: dict[str, Any] = {"type": "cancelled", "ok": True}
                    if on_cancel_cb is not None:
                        cancel_payload.update(on_cancel_cb())
                    ws.send_json(cancel_payload)
                    return

            with session._cond:
                if resuming:
                    pending_deltas = [item for item in session.deltas if item[0] > sent_seq]
                    if not pending_deltas and not session.finished and not session.cancelled:
                        session._cond.wait(timeout=0.05)
                        pending_deltas = [item for item in session.deltas if item[0] > sent_seq]
                    pending_evs: list[tuple[int, str, Any]] = [(s, "delta", p) for s, p in pending_deltas]
                else:
                    pending_evs = session.events[sent_idx:]
                    if not pending_evs and not session.finished and not session.cancelled:
                        session._cond.wait(timeout=0.05)
                        pending_evs = session.events[sent_idx:]
                done_p = session.done_payload
                err_p = session.error_payload
                is_cancelled = session.cancelled
                is_finished = session.finished

            if pending_evs:
                for seq_no, kind, payload in pending_evs:
                    if not resuming:
                        sent_idx += 1
                    if kind == "delta":
                        ws.send_json(
                            {
                                "type": "delta",
                                "stream_id": session.stream_id,
                                "seq": seq_no,
                                "content": payload,
                            }
                        )
                        sent_seq = seq_no
                    elif kind == "tool_proof":
                        ws.send_json(payload)
                    elif kind == "tool_calls":
                        ws.send_json({"type": "tool_calls", "tool_calls": payload})
                continue

            if is_cancelled:
                return
            if is_finished:
                if err_p is not None:
                    ws.send_json(err_p)
                elif done_p is not None:
                    ws.send_json(done_p)
                return

    def _handle_ws_client_stream(self, handler: BaseHTTPRequestHandler, ws: WSConnection) -> None:
        """Buzz v1.0.11 `wss:` native WebSocket streaming protocol + sequenced resumable streams."""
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
                if mtype == "resume":
                    sid = str(msg.get("stream_id") or "").strip()
                    rtok = str(msg.get("resume_token") or "").strip()
                    raw_last = msg.get("last_seq", 0)
                    last_seq = int(raw_last) if isinstance(raw_last, int) and not isinstance(raw_last, bool) and raw_last >= 0 else 0
                    sess = self.stream_store.get(sid)
                    if sess is None or not rtok or not hmac.compare_digest(sess.resume_token, rtok):
                        def_spec = self.resolve_model("")
                        ws.send_json(
                            {
                                "type": "resume_unavailable",
                                "stream_id": sid,
                                "reason": "stream_not_found_or_invalid_token",
                                "local_cmd": def_spec.local_cmd,
                                "huggingface_url": def_spec.huggingface_url,
                            }
                        )
                        continue
                    ws.send_json(
                        {
                            "type": "resumed",
                            "stream_id": sess.stream_id,
                            "resume_token": sess.resume_token,
                            "from_seq": last_seq,
                            "model": sess.model,
                            "hf_repo": sess.hf_repo,
                            "huggingface_url": sess.huggingface_url,
                            "local_cmd": sess.local_cmd,
                            "llama_cmd": sess.llama_cmd,
                            "tier": sess.tier,
                            "rail": sess.rail,
                            "cost_sats": sess.cost_sats,
                            "worker_id": sess.worker_id,
                        }
                    )
                    self._pump_session_to_ws(ws, sess, after_seq=last_seq)
                    continue
                if mtype != "chat":
                    _ws_err(f"unsupported_message_type:{mtype}")
                    continue

                # A reused stream connection never carries consent into a later turn.
                community_ws = self.community_workers_enabled and msg.get("community") is True
                try:
                    spec = self.resolve_model(str(msg.get("model") or ""), allow_community=community_ws)
                except ValueError:
                    _ws_err("model_not_found", code="model_not_found")
                    continue
                enable_thinking_ws = thinking_preference(msg)
                messages = msg.get("messages")
                if not isinstance(messages, list) or not messages:
                    _ws_err("messages list is required")
                    continue

                live_n = self.pool.live_worker_count_for(spec.repo_id, allow_community=community_ws)
                raw_tools_ws = msg.get("tools") if isinstance(msg.get("tools"), list) else None
                tool_choice_ws = msg.get("tool_choice")
                verify_rails_ws = msg.get("verify_rails") if "verify_rails" in msg else handler.headers.get("X-Aichat-Verify-Rails")
                eff_messages, eff_tools_ws, intercept_ws, _explicit_ws = self._prepare_chat_with_rails(
                    messages,
                    spec=spec,
                    tools=raw_tools_ws,
                    verify_rails_raw=verify_rails_ws,
                )
                if msg.get("auto_execute_circuits", True) is False:
                    intercept_ws = False
                prompt_hash_ws = compute_prompt_hash(messages)
                prompt_sha_ws = hash_prompt_messages(messages)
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
                    consume=live_n > 0,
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

                if live_n == 0:
                    res_id = str(auth_res.get("reservation_id") or "")
                    if res_id:
                        self.ledger.refund_reservation(res_id, reason=f"no_live_worker_for_model:{spec.repo_id}")
                    live_models = [m["id"] for m in self.list_models_payload(allow_community=community_ws) if m["live_workers"] > 0]
                    _ws_err(
                        f"no_live_worker_for_model:{spec.repo_id}",
                        hf_repo=spec.repo_id,
                        local_cmd=spec.local_cmd,
                        huggingface_url=spec.huggingface_url,
                        available_live_models=live_models,
                    )
                    continue

                rail = str(auth_res["rail"])
                reservation_id = str(auth_res.get("reservation_id") or "")
                ip_slot_acquired = False
                if rail != "prepaid_vault":
                    if not self.pow_gate.try_acquire_ip_slot(client_ip):
                        _ws_err("too_many_concurrent_requests", local_cmd=spec.local_cmd)
                        continue
                    ip_slot_acquired = True

                slot_lock = threading.Lock()
                slot_released = [not ip_slot_acquired]
                res_lock = threading.Lock()
                res_finalized = [False]

                def _release_once() -> None:
                    with slot_lock:
                        if not slot_released[0]:
                            slot_released[0] = True
                            self.pow_gate.release_ip_slot(client_ip)

                t_start_ws = time.perf_counter()
                eff_max_tok_ws = int(auth_res["max_tokens"])
                eff_temp_ws = msg.get("temperature") if isinstance(msg.get("temperature"), (int, float)) else None
                ws_cancel_box: list[StreamSession | None] = [None]

                def _ws_is_cancelled(box: list[StreamSession | None] = ws_cancel_box) -> bool:
                    s = box[0]
                    return bool(s is not None and s.cancelled)

                try:
                    if intercept_ws:
                        def _ws_hop(
                            hop_msgs: list[dict[str, Any]],
                            hop_tools: list[dict[str, Any]] | None,
                            *,
                            sp_h: ModelTierSpec = spec,
                            mt_h: int = eff_max_tok_ws,
                            tp_h: float | None = eff_temp_ws,
                            tc_h: Any = tool_choice_ws,
                            thinking_h: bool | None = enable_thinking_ws,
                            community_h: bool = community_ws,
                        ):
                            return self.pool.stream_chat(
                                model_id=sp_h.repo_id,
                                messages=hop_msgs,
                                max_tokens=mt_h,
                                temperature=tp_h,
                                enable_thinking=thinking_h,
                                allow_community=community_h,
                                tools=hop_tools,
                                tool_choice=tc_h,
                            )

                        raw_ws_iter = stream_with_verifiable_circuits(
                            stream_hop_fn=_ws_hop,
                            messages=eff_messages,
                            tools=eff_tools_ws,
                            executor=self.circuit_executor,
                            max_hops=self.circuit_max_hops,
                            should_cancel=_ws_is_cancelled,
                        )
                        first_ws_ev = next(raw_ws_iter, None)
                        if first_ws_ev is None or first_ws_ev.get("type") != "worker":
                            raise RuntimeError("no_worker_event_from_circuit_loop")
                        worker_id = str(first_ws_ev.get("worker_id") or "")
                        ev_iter = raw_ws_iter
                    else:
                        worker_id, ev_iter = self.pool.stream_chat(
                            model_id=spec.repo_id,
                            messages=eff_messages,
                            max_tokens=eff_max_tok_ws,
                            temperature=eff_temp_ws,
                            enable_thinking=enable_thinking_ws,
                            allow_community=community_ws,
                            tools=eff_tools_ws,
                            tool_choice=tool_choice_ws,
                        )
                except RuntimeError as exc:
                    _release_once()
                    err_extra: dict[str, Any] = {}
                    if reservation_id:
                        with res_lock:
                            if not res_finalized[0]:
                                ref_r = self.ledger.refund_reservation(reservation_id, reason=str(exc))
                                res_finalized[0] = True
                                if ref_r is not None:
                                    err_extra["cost_sats"] = 0
                                    err_extra["refunded_sats"] = ref_r["refunded_sats"]
                                    err_extra["balance_sats"] = ref_r["balance_sats"]
                    _ws_err(
                        str(exc),
                        hf_repo=spec.repo_id,
                        local_cmd=spec.local_cmd,
                        huggingface_url=spec.huggingface_url,
                        **err_extra,
                    )
                    continue

                stream_id = f"stm_{secrets.token_hex(6)}"
                resume_token = secrets.token_hex(12)
                session = StreamSession(
                    stream_id=stream_id,
                    resume_token=resume_token,
                    model=spec.repo_id,
                    hf_repo=spec.repo_id,
                    huggingface_url=spec.huggingface_url,
                    local_cmd=spec.local_cmd,
                    llama_cmd=spec.llama_cmd,
                    tier=spec.tier_id,
                    rail=rail,
                    cost_sats=int(auth_res["cost_sats"]),
                    worker_id=worker_id,
                )
                self.stream_store.put(session)
                ws_cancel_box[0] = session

                def _on_cancel(
                    sess: StreamSession = session,
                    res_id: str = reservation_id,
                    r_lock: threading.Lock = res_lock,
                    r_fin: list[bool] = res_finalized,
                    sp: ModelTierSpec = spec,
                    em: list[dict[str, Any]] = eff_messages,
                ) -> dict[str, Any]:
                    out_c: dict[str, Any] = {}
                    if not res_id:
                        return out_c
                    with r_lock:
                        if r_fin[0]:
                            return out_c
                        with sess._cond:
                            cur_parts = [piece for _, piece in sess.deltas]
                        if cur_parts:
                            pt = estimate_prompt_tokens(em)
                            ct = estimate_completion_tokens_from_text("".join(cur_parts))
                            set_c = self.ledger.settle_reservation(
                                res_id,
                                model_id=sp.repo_id,
                                prompt_tokens=pt,
                                completion_tokens=ct,
                            )
                        else:
                            set_c = self.ledger.refund_reservation(res_id, reason="ws_cancelled")
                        r_fin[0] = True
                        if set_c is not None:
                            out_c["cost_sats"] = set_c["cost_sats"]
                            out_c["refunded_sats"] = set_c["refunded_sats"]
                            out_c["balance_sats"] = set_c["balance_sats"]
                    return out_c

                def _produce(
                    sess: StreamSession = session,
                    it: Any = ev_iter,
                    sp: ModelTierSpec = spec,
                    em: list[dict[str, Any]] = eff_messages,
                    p_hash: str = prompt_hash_ws,
                    p_sha: str = prompt_sha_ws,
                    t0: float = t_start_ws,
                    rel_fn: Callable[[], None] = _release_once,
                    res_id: str = reservation_id,
                    r_lock: threading.Lock = res_lock,
                    r_fin: list[bool] = res_finalized,
                ) -> None:
                    parts: list[str] = []
                    usage: dict[str, Any] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                    done_ev_p: dict[str, Any] = {}
                    eff_wid_p = sess.worker_id
                    t_first: float | None = None
                    chunk_cnt = 0
                    seq = 0
                    had_err = False
                    err_str = ""
                    try:
                        for ev in it:
                            if sess.cancelled:
                                return
                            et = str(ev.get("type") or "")
                            if et == "delta":
                                piece = str(ev.get("content") or "")
                                if piece:
                                    if t_first is None:
                                        t_first = time.perf_counter()
                                    chunk_cnt += 1
                                    parts.append(piece)
                                seq += 1
                                with sess._cond:
                                    sess.deltas.append((seq, piece))
                                    sess.events.append((seq, "delta", piece))
                                    sess._cond.notify_all()
                            elif et == "tool_proof":
                                with sess._cond:
                                    sess.tool_proofs.append(ev)
                                    sess.events.append((0, "tool_proof", ev))
                                    sess._cond.notify_all()
                            elif et == "tool_calls":
                                tcs_payload = ev.get("tool_calls") or []
                                with sess._cond:
                                    sess.events.append((0, "tool_calls", tcs_payload))
                                    sess._cond.notify_all()
                            elif et == "cancelled":
                                with sess._cond:
                                    sess.cancelled = True
                                    sess._cond.notify_all()
                                return
                            elif et == "done":
                                done_ev_p = ev
                                eff_wid_p = str(ev.get("worker_id") or sess.worker_id)
                                if isinstance(ev.get("usage"), dict):
                                    usage = ev["usage"]
                                break
                            elif et == "error":
                                had_err = True
                                err_str = str(ev.get("error") or "worker_error")
                                break
                    except Exception as exc:  # noqa: BLE001
                        had_err = True
                        err_str = f"{type(exc).__name__}: {exc}"
                    finally:
                        if hasattr(it, "close"):
                            try:
                                it.close()
                            except Exception:  # noqa: BLE001
                                pass
                        rel_fn()
                        if sess.cancelled:
                            if res_id:
                                with r_lock:
                                    if not r_fin[0]:
                                        if parts:
                                            pt = estimate_prompt_tokens(em)
                                            ct = estimate_completion_tokens_from_text("".join(parts))
                                            self.ledger.settle_reservation(
                                                res_id, model_id=sp.repo_id, prompt_tokens=pt, completion_tokens=ct
                                            )
                                        else:
                                            self.ledger.refund_reservation(res_id, reason="ws_cancelled")
                                        r_fin[0] = True
                            with sess._cond:
                                sess.finished = True
                                sess._cond.notify_all()
                            return
                        if had_err:
                            err_extra_p: dict[str, Any] = {}
                            if res_id:
                                with r_lock:
                                    if not r_fin[0]:
                                        ref_w = self.ledger.refund_reservation(res_id, reason=err_str)
                                        r_fin[0] = True
                                        if ref_w is not None:
                                            err_extra_p["cost_sats"] = 0
                                            err_extra_p["refunded_sats"] = ref_w["refunded_sats"]
                                            err_extra_p["balance_sats"] = ref_w["balance_sats"]
                            err_obj = {
                                "type": "error",
                                "error": err_str,
                                "message": err_str,
                                "stream_id": sess.stream_id,
                                "last_seq": seq,
                                "recoverable": True,
                                "hf_repo": sess.hf_repo,
                                "huggingface_url": sess.huggingface_url,
                                "local_cmd": sess.local_cmd,
                                **err_extra_p,
                            }
                            with sess._cond:
                                sess.error_payload = err_obj
                                sess.finished = True
                                sess._cond.notify_all()
                        else:
                            t_end = time.perf_counter()
                            out_text = "".join(parts)
                            ttft_ms, tps, total_ms, eff_comp = self._compute_stream_metrics(
                                t0, t_first, t_end, full_text=out_text, chunk_count=chunk_cnt, usage=usage
                            )
                            self.pool.record_job_metrics(eff_wid_p, sp.repo_id, ttft_ms=ttft_ms, tps=tps)
                            eff_cost_sats = int(sess.cost_sats)
                            settlement_ws: dict[str, Any] | None = None
                            if res_id:
                                with r_lock:
                                    if not r_fin[0]:
                                        pt, ct, norm_usage = self._resolve_usage_counts(usage, em, out_text)
                                        usage = norm_usage
                                        settlement_ws = self.ledger.settle_reservation(
                                            res_id,
                                            model_id=sp.repo_id,
                                            prompt_tokens=pt,
                                            completion_tokens=ct,
                                        )
                                        r_fin[0] = True
                                        if settlement_ws is not None:
                                            eff_cost_sats = int(settlement_ws["cost_sats"])
                            p_tok_ws = int(usage.get("prompt_tokens") or 0)
                            c_tok_ws = int(usage.get("completion_tokens") or eff_comp)
                            if c_tok_ws <= 0 and out_text:
                                c_tok_ws = max(len(parts), len(out_text) // 4, 1)
                            receipt = self._build_dual_receipt(
                                spec=sp,
                                rail=sess.rail,
                                cost_sats=eff_cost_sats,
                                worker_id=eff_wid_p,
                                prompt_tokens=p_tok_ws,
                                completion_tokens=c_tok_ws,
                                prompt_hash=p_hash,
                                prompt_sha256=p_sha,
                                output_text=out_text,
                                ttft_ms=ttft_ms,
                                tps=tps,
                                total_ms=total_ms,
                            )
                            credit_ws = self._record_worker_credit_from_done(
                                receipt_id=receipt["receipt_id"],
                                spec=sp,
                                rail=sess.rail,
                                cost_sats=eff_cost_sats,
                                done_ev=done_ev_p,
                                prompt_tokens=p_tok_ws,
                                completion_tokens=c_tok_ws,
                            )
                            done_obj: dict[str, Any] = {
                                "type": "done",
                                "stream_id": sess.stream_id,
                                "last_seq": seq,
                                "worker_id": eff_wid_p,
                                "ttft_ms": ttft_ms,
                                "tps": tps,
                                "tok_s": receipt["tok_s"],
                                "total_ms": total_ms,
                                "receipt": receipt,
                                "receipt_url": receipt["receipt_url"],
                                "proof_url": receipt["proof_url"],
                                "receipt_token": receipt["token"],
                                "hf_repo": sess.hf_repo,
                                "huggingface_url": sess.huggingface_url,
                                "local_cmd": sess.local_cmd,
                                "llama_cmd": sess.llama_cmd,
                                "hedged": bool(done_ev_p.get("hedged")),
                            }
                            if sess.tool_proofs:
                                done_obj["tool_proofs"] = list(sess.tool_proofs)
                            if credit_ws is not None:
                                done_obj["worker_credit"] = credit_ws
                            if settlement_ws is not None:
                                done_obj["usage"] = usage
                                done_obj["cost_sats"] = settlement_ws["cost_sats"]
                                done_obj["reserved_sats"] = settlement_ws["reserved_sats"]
                                done_obj["refunded_sats"] = settlement_ws["refunded_sats"]
                                done_obj["balance_sats"] = settlement_ws["balance_sats"]
                            with sess._cond:
                                sess.done_payload = done_obj
                                sess.finished = True
                                sess._cond.notify_all()

                threading.Thread(target=_produce, daemon=True).start()

                meta_msg: dict[str, Any] = {
                    "type": "meta",
                    "route": "hosted_wss",
                    "stream_id": stream_id,
                    "resume_token": resume_token,
                    "seq": 0,
                    "model": spec.repo_id,
                    "hf_repo": spec.repo_id,
                    "huggingface_url": spec.huggingface_url,
                    "local_cmd": spec.local_cmd,
                    "llama_cmd": spec.llama_cmd,
                    "tier": spec.tier_id,
                    "rail": rail,
                    "cost_sats": int(auth_res["cost_sats"]),
                    "worker_id": worker_id,
                    "verify_rails": intercept_ws,
                }
                if reservation_id:
                    meta_msg["reserved_sats"] = int(auth_res["reserved_sats"])
                    meta_msg["balance_sats"] = int(auth_res["balance_sats"])
                if isinstance(auth_res.get("delegation"), dict):
                    meta_msg["delegation"] = auth_res["delegation"]
                ws.send_json(meta_msg)
                self._pump_session_to_ws(
                    ws,
                    session,
                    after_seq=0,
                    release_slot_cb=_release_once,
                    on_cancel_cb=_on_cancel,
                )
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
        try:
            spec = self.resolve_model(allowed_models[0] if allowed_models else None)
        except ValueError:
            self._send_json(handler, 400, {"error": "model_not_found"})
            return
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
                        "enable_thinking": {"type": "boolean", "description": "Enable Qwen 9B thinking for this request."},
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
            try:
                spec = self.resolve_model(str(arguments.get("model") or ""))
            except ValueError:
                return None, {"code": -32602, "message": "Unknown model. See /v1/models."}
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
            try:
                spec = self.resolve_model(str(arguments.get("model") or ""))
            except ValueError:
                return None, {"code": -32602, "message": "Unknown model. See /v1/models."}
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
                    enable_thinking=thinking_preference(arguments),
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
    receipt_seckey_hex: str | None = None,
    receipt_key_path: Path | None = None,
    persist_receipts: bool = True,
    circuit_attest_key: str | None = None,
    circuit_timeout_s: float = DEFAULT_CIRCUIT_TIMEOUT_S,
    circuit_max_hops: int = DEFAULT_MAX_HOPS,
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
        receipt_seckey_hex=receipt_seckey_hex,
        receipt_key_path=receipt_key_path,
        persist_receipts=persist_receipts,
        circuit_attest_key=circuit_attest_key,
        circuit_timeout_s=circuit_timeout_s,
        circuit_max_hops=circuit_max_hops,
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
