"""Outbound WebSocket worker pool with canary auditing, EWMA TTFT/TPS latency routing, hedged failover, and HTTP fallback."""
from __future__ import annotations

import collections
import http.client
import json
import os
import queue
import re
import secrets
import select
import sys
import threading
import time
import urllib.parse
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Iterator

from .canary import (
    CANARY_PROBE_KINDS,
    DISHONEST_REASONS,
    CanaryConfig,
    CanaryProbe,
    check_model_fingerprint,
    generate_canary_probe,
    redact_pubkey,
    sanitize_meta,
    scrub_text,
)
from .catalog import HERO_TIERS, thinking_for_model
from .worker_auth import (
    build_bip340_worker_headers,
    sign_worker_hello,
    validate_payout_address,
    verify_worker_hello,
)
from .ws_proto import WSConnection, WebSocketClosed, connect_websocket_client

DEFAULT_CANARY_MODEL_ID = HERO_TIERS[1].repo_id
DEFAULT_HEDGE_TTFT_MS = 1500.0
DEFAULT_EWMA_ALPHA = 0.3
DEFAULT_PRIOR_TTFT_MS = 500.0
DEFAULT_PRIOR_TPS = 30.0
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_SAFE_STATUS_RE = re.compile(r"^[a-z0-9_-]{1,32}$")


def sanitize_node_metadata(raw: Any) -> dict[str, Any] | None:
    """Strictly validate and sanitize worker-reported node/chain metadata (never trusts private IPs or raw blobs)."""
    if not isinstance(raw, dict) or not raw:
        return None
    behind_nat = bool(raw.get("behind_nat", True))
    local_reachable = bool(raw.get("local_node_reachable", False))

    raw_status = str(raw.get("node_status") or "").strip().lower()
    if not _SAFE_STATUS_RE.match(raw_status):
        raw_status = "running" if local_reachable else "inference_only"

    height: int | None = None
    raw_h = raw.get("height")
    if isinstance(raw_h, int) and not isinstance(raw_h, bool) and 0 <= raw_h <= 100_000_000:
        height = raw_h

    tip = ""
    raw_tip = str(raw.get("tip") or "").strip().lower()
    if _HEX64_RE.match(raw_tip):
        tip = raw_tip

    p2p_peers: int | None = None
    raw_peers = raw.get("p2p_peers") if "p2p_peers" in raw else raw.get("peers")
    if isinstance(raw_peers, int) and not isinstance(raw_peers, bool) and 0 <= raw_peers <= 10_000:
        p2p_peers = raw_peers

    bootstrap_height: int | None = None
    raw_bh = raw.get("bootstrap_height")
    if isinstance(raw_bh, int) and not isinstance(raw_bh, bool) and 0 <= raw_bh <= 100_000_000:
        bootstrap_height = raw_bh

    out: dict[str, Any] = {
        "behind_nat": behind_nat,
        "local_node_reachable": local_reachable,
        "node_status": raw_status,
        "height": height,
        "tip": tip,
        "p2p_peers": p2p_peers,
        "tor_ready": bool(raw.get("tor_ready", False)),
        "reported_at": int(time.time()),
    }
    if bootstrap_height is not None:
        out["bootstrap_height"] = bootstrap_height
    raw_ver = str(raw.get("version") or "").strip()
    if raw_ver:
        out["version"] = "".join(ch for ch in raw_ver[:48] if 32 <= ord(ch) <= 126)

    raw_hw = raw.get("hardware")
    if isinstance(raw_hw, dict):
        hw_clean: dict[str, Any] = {}
        if isinstance(raw_hw.get("os"), str) and raw_hw["os"].strip():
            hw_clean["os"] = raw_hw["os"].strip()[:16]
        if isinstance(raw_hw.get("arch"), str) and raw_hw["arch"].strip():
            hw_clean["arch"] = raw_hw["arch"].strip()[:16]
        ram_val = raw_hw.get("ram_gib")
        if isinstance(ram_val, (int, float)) and not isinstance(ram_val, bool) and 0 <= float(ram_val) <= 16384:
            hw_clean["ram_gib"] = round(float(ram_val), 1)
        if isinstance(raw_hw.get("gpu"), str) and raw_hw["gpu"].strip():
            hw_clean["gpu"] = "".join(ch for ch in raw_hw["gpu"].strip()[:64] if 32 <= ord(ch) <= 126)
        if hw_clean:
            out["hardware"] = hw_clean
    return out


def _ewma(prev: float | None, sample: float, alpha: float) -> float:
    if prev is None:
        return sample
    return (alpha * sample) + ((1.0 - alpha) * prev)


@dataclass
class PubkeyQuarantineRecord:
    """Tracks reputation strikes, cooldown, and ban state for a community BIP-340 pubkey."""

    pubkey: str
    strikes: int = 0
    quarantine_count: int = 0
    quarantined_until: float = 0.0
    permanent_ban: bool = False
    last_reason: str = ""
    last_trust_score: float = 0.5
    total_canary_passes: int = 0
    total_canary_fails: int = 0
    updated_at: float = field(default_factory=time.time)


@dataclass
class ConnectedWorker:
    worker_id: str
    models: list[str]
    ws: WSConnection
    max_concurrent: int = 2
    active_jobs: int = 0
    connected_at: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)
    # Canary + lane trust state (mesh-canary-a)
    lane: str = "trusted"
    pubkey: str = ""
    auth_method: str = "anon"
    state: str = "trusted"  # trusted | probation | verified | degraded | quarantined
    trust_score: float = 1.0
    canary_passes: int = 0
    canary_fails: int = 0
    consecutive_canary_passes: int = 0
    consecutive_canary_fails: int = 0
    consecutive_errors: int = 0
    total_jobs: int = 0
    total_errors: int = 0
    ttft_ewma_ms: float | None = None
    tps_ewma: float | None = None
    last_canary_at: float | None = None
    last_canary_ok: bool | None = None
    last_canary_reason: str = ""
    observed_fingerprint: str = ""
    canary_in_flight: bool = False
    quarantine_reason: str = ""
    quarantined_at: float | None = None
    # Hedged EWMA routing & payout accounting (mesh-canary-b)
    auth_mode: str = "anon"
    payout_address: str = ""
    payout_rail: str = "none"
    hello_verified: bool = False
    ewma_ttft_ms: float | None = None
    ewma_tps: float | None = None
    avg_ttft_ms: float | None = None
    avg_tps: float | None = None
    last_ttft_ms: float | None = None
    last_tps: float | None = None
    completed_jobs: int = 0
    failed_jobs: int = 0
    hedged_wins: int = 0
    hedged_losses: int = 0
    # NAT-resilient mesh presence metadata (peers-gossip-b)
    authenticated: bool = False
    node_meta: dict[str, Any] | None = None

    def is_routable(self, *, allow_community: bool = False) -> bool:
        if self.lane == "community":
            return allow_community and self.authenticated and self.hello_verified and self.state == "verified"
        return self.lane == "trusted" and self.state == "trusted"


class WorkerPool:
    """Manages outbound WebSocket inference workers with canary auditing, EWMA routing, hedged failover, and HTTP fallback."""

    def __init__(
        self,
        *,
        http_upstreams: dict[str, str] | None = None,
        canary_config: CanaryConfig | None = None,
        default_model_id: str = DEFAULT_CANARY_MODEL_ID,
        hedge_ttft_ms: float | None = None,
        ewma_alpha: float = DEFAULT_EWMA_ALPHA,
        default_ttft_ms: float = DEFAULT_PRIOR_TTFT_MS,
        default_tps: float = DEFAULT_PRIOR_TPS,
    ) -> None:
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._workers: dict[str, ConnectedWorker] = {}
        self._job_queues: dict[str, queue.Queue[dict[str, Any]]] = {}
        self._job_worker: dict[str, ConnectedWorker] = {}
        self._http_upstreams: dict[str, str] = dict(http_upstreams or {})
        self._model_metrics: dict[str, dict[str, Any]] = {}
        self.canary_config: CanaryConfig = canary_config or CanaryConfig.from_env()
        self.default_model_id: str = str(default_model_id or DEFAULT_CANARY_MODEL_ID)
        self._pubkey_records: dict[str, PubkeyQuarantineRecord] = {}
        self._audit_log: collections.deque[dict[str, Any]] = collections.deque(maxlen=100)
        self._total_canary_passes: int = 0
        self._total_canary_fails: int = 0
        self._stop_event = threading.Event()
        self._auditor_started: bool = False
        self._auditor_thread: threading.Thread | None = None

        if hedge_ttft_ms is None:
            raw_h = os.environ.get("QWEN_HEDGE_TTFT_MS", str(DEFAULT_HEDGE_TTFT_MS))
            try:
                self.hedge_ttft_ms = max(0.0, float(raw_h))
            except ValueError:
                self.hedge_ttft_ms = DEFAULT_HEDGE_TTFT_MS
        else:
            self.hedge_ttft_ms = max(0.0, float(hedge_ttft_ms))
        self.ewma_alpha = min(0.95, max(0.05, float(ewma_alpha)))
        self.default_ttft_ms = max(1.0, float(default_ttft_ms))
        self.default_tps = max(0.5, float(default_tps))
        self._total_hedges_fired = 0
        self._total_hedges_won_by_backup = 0
        self._total_cancels_sent = 0

    def close(self) -> None:
        """Stop the background canary auditor thread cleanly."""
        self._stop_event.set()
        th = self._auditor_thread
        if th is not None and th.is_alive():
            th.join(timeout=2.0)

    def _ensure_auditor_started(self) -> None:
        if self._auditor_started or self._stop_event.is_set():
            return
        self._auditor_started = True
        self._auditor_thread = threading.Thread(target=self._auditor_loop, name="canary-auditor", daemon=True)
        self._auditor_thread.start()

    def canary_status(self) -> str:
        if self.canary_config.join_canary_count <= 0:
            return "disabled"
        if self._auditor_thread is None:
            return "standby"
        return "active" if self._auditor_thread.is_alive() else "stopped"

    def set_http_upstream(self, model_id: str, base_url: str) -> None:
        with self._lock:
            self._http_upstreams[model_id] = base_url.rstrip("/")

    def community_worker_count(self) -> int:
        with self._lock:
            return sum(1 for w in self._workers.values() if w.lane == "community")

    def score_worker(self, w: ConnectedWorker) -> float:
        """Compute estimated turn latency score in ms (lower is better).

        Combines live EWMA TTFT, expected generation time from EWMA TPS, queue depth,
        historical error rate, and hedged failover loss rate.
        """
        eff_ttft = w.ewma_ttft_ms if w.ewma_ttft_ms is not None else (w.ttft_ewma_ms if w.ttft_ewma_ms is not None else self.default_ttft_ms)
        eff_tps_raw = w.ewma_tps if w.ewma_tps is not None else (w.tps_ewma if w.tps_ewma is not None else self.default_tps)
        eff_tps = max(0.5, eff_tps_raw)
        est_gen_ms = (64.0 / eff_tps) * 1000.0
        queue_ratio = w.active_jobs / max(1, w.max_concurrent)
        queue_ms = (queue_ratio * 2000.0) + (w.active_jobs * 500.0)
        total_obs = w.completed_jobs + w.failed_jobs
        err_ms = (w.failed_jobs / total_obs) * 3000.0 if total_obs > 0 else 0.0
        hedge_pen = (
            (w.hedged_losses / max(1, w.completed_jobs + w.hedged_losses)) * 1500.0
            if w.hedged_losses > 0
            else 0.0
        )
        return round(eff_ttft + est_gen_ms + queue_ms + err_ms + hedge_pen, 2)

    def _record_ttft(self, w: ConnectedWorker, ttft_ms: float) -> None:
        val = max(0.1, float(ttft_ms))
        with self._lock:
            w.last_ttft_ms = round(val, 2)
            new_v = _ewma(w.ewma_ttft_ms, val, self.ewma_alpha)
            w.ewma_ttft_ms = new_v
            w.ttft_ewma_ms = new_v

    def _record_completion(self, w: ConnectedWorker, *, tps: float | None = None) -> None:
        with self._lock:
            w.completed_jobs += 1
            if tps is not None and tps > 0:
                val = max(0.1, float(tps))
                w.last_tps = round(val, 2)
                new_v = _ewma(w.ewma_tps, val, self.ewma_alpha)
                w.ewma_tps = new_v
                w.tps_ewma = new_v

    def _record_failure(self, w: ConnectedWorker) -> None:
        with self._lock:
            w.failed_jobs += 1

    def _record_hedge_backup_win(
        self,
        *,
        winner: ConnectedWorker,
        loser: ConnectedWorker,
        loser_penalty_ttft_ms: float,
    ) -> None:
        pen = max(1.0, float(loser_penalty_ttft_ms))
        with self._lock:
            winner.hedged_wins += 1
            loser.hedged_losses += 1
            self._total_hedges_won_by_backup += 1
            loser.last_ttft_ms = round(pen, 2)
            new_v = _ewma(loser.ewma_ttft_ms, pen, self.ewma_alpha)
            loser.ewma_ttft_ms = new_v
            loser.ttft_ewma_ms = new_v

    def check_pubkey_quarantine(
        self,
        pubkey_hex: str,
        *,
        now: float | None = None,
    ) -> tuple[bool, float | None, str, bool]:
        """Return `(active, retry_after_s, reason, permanent_ban)` for a BIP-340 pubkey."""
        pk = str(pubkey_hex or "").strip().lower()
        if not pk:
            return False, None, "", False
        cur = time.time() if now is None else float(now)
        with self._lock:
            rec = self._pubkey_records.get(pk)
            if rec is None:
                return False, None, "", False
            if rec.permanent_ban:
                return True, None, rec.last_reason or "permanent_ban", True
            if rec.quarantined_until > cur:
                return True, max(0.0, rec.quarantined_until - cur), rec.last_reason or "quarantined", False
            return False, None, "", False

    def _active_quarantine_counts_locked(self, now: float) -> tuple[int, int]:
        active = 0
        perm = 0
        for rec in self._pubkey_records.values():
            if rec.permanent_ban:
                active += 1
                perm += 1
            elif rec.quarantined_until > now:
                active += 1
        return active, perm

    def online_workers_by_pubkey(self) -> dict[str, dict[str, Any]]:
        """Return non-PII live telemetry keyed by verified BIP-340 pubkey (used by leaderboard)."""
        out: dict[str, dict[str, Any]] = {}
        with self._lock:
            for w in self._workers.values():
                if not w.pubkey:
                    continue
                cur = out.get(w.pubkey)
                if cur is None:
                    out[w.pubkey] = {
                        "online": True,
                        "models": list(w.models),
                        "payout_address": w.payout_address,
                        "payout_rail": w.payout_rail,
                        "ewma_ttft_ms": round(w.ewma_ttft_ms, 2) if w.ewma_ttft_ms is not None else None,
                        "ewma_tps": round(w.ewma_tps, 2) if w.ewma_tps is not None else None,
                        "active_jobs": w.active_jobs,
                        "max_concurrent": w.max_concurrent,
                        "hedged_wins": w.hedged_wins,
                        "hedged_losses": w.hedged_losses,
                        "score": self.score_worker(w),
                    }
                else:
                    for m in w.models:
                        if m not in cur["models"]:
                            cur["models"].append(m)
                    cur["active_jobs"] += w.active_jobs
                    cur["max_concurrent"] += w.max_concurrent
                    cur["hedged_wins"] += w.hedged_wins
                    cur["hedged_losses"] += w.hedged_losses
                    if w.payout_address and not cur["payout_address"]:
                        cur["payout_address"] = w.payout_address
                        cur["payout_rail"] = w.payout_rail
        return out

    def _worker_summary(self, w: ConnectedWorker, now: float, *, include_meta: bool = False) -> dict[str, Any]:
        ttft_val = w.ewma_ttft_ms if w.ewma_ttft_ms is not None else w.ttft_ewma_ms
        tps_val = w.ewma_tps if w.ewma_tps is not None else w.tps_ewma
        item: dict[str, Any] = {
            "worker_id": w.worker_id,
            "models": list(w.models),
            "active_jobs": w.active_jobs,
            "max_concurrent": w.max_concurrent,
            "uptime_s": max(0, int(now - w.connected_at)),
            "lane": w.lane,
            "state": w.state,
            "routable": w.is_routable(),
            "routable_with_consent": w.is_routable(allow_community=True),
            "trust_score": round(float(w.trust_score), 3),
            "canary_passes": int(w.canary_passes),
            "canary_fails": int(w.canary_fails),
            "consecutive_errors": int(w.consecutive_errors),
            "ttft_ewma_ms": round(ttft_val, 1) if ttft_val is not None else None,
            "ewma_ttft_ms": round(ttft_val, 2) if ttft_val is not None else None,
            "avg_ttft_ms": int(round(w.avg_ttft_ms if w.avg_ttft_ms is not None else ttft_val))
            if (w.avg_ttft_ms is not None or ttft_val is not None)
            else None,
            "tps_ewma": round(tps_val, 2) if tps_val is not None else None,
            "ewma_tps": round(tps_val, 2) if tps_val is not None else None,
            "avg_tps": round(w.avg_tps if w.avg_tps is not None else tps_val, 1)
            if (w.avg_tps is not None or tps_val is not None)
            else None,
            "completed_jobs": int(w.completed_jobs),
            "failed_jobs": int(w.failed_jobs),
            "hedged_wins": int(w.hedged_wins),
            "hedged_losses": int(w.hedged_losses),
            "score": self.score_worker(w),
            "auth_mode": w.auth_mode,
            "payout_rail": w.payout_rail,
            "hello_verified": bool(w.hello_verified),
            "pubkey_fingerprint": redact_pubkey(w.pubkey),
        }
        if include_meta:
            item["auth_method"] = w.auth_method
            item["total_jobs"] = int(w.total_jobs)
            item["total_errors"] = int(w.total_errors)
            item["last_canary_at"] = int(w.last_canary_at) if w.last_canary_at is not None else None
            item["last_canary_ok"] = w.last_canary_ok
            item["last_canary_reason"] = scrub_text(w.last_canary_reason, max_len=96)
            item["meta"] = sanitize_meta(w.metadata)
        return item

    def stats(self) -> dict[str, Any]:
        now = time.time()
        with self._lock:
            workers = [self._worker_summary(w, now, include_meta=False) for w in self._workers.values()]
            active_q, _perm_q = self._active_quarantine_counts_locked(now)
            return {
                "ws_workers": len(workers),
                "routable_workers": sum(1 for w in self._workers.values() if w.is_routable()),
                "routable_workers_with_consent": sum(1 for w in self._workers.values() if w.is_routable(allow_community=True)),
                "trusted_workers": sum(1 for w in self._workers.values() if w.is_routable()),
                "verified_community_workers": sum(
                    1 for w in self._workers.values() if w.lane == "community" and w.is_routable(allow_community=True)
                ),
                "probation_workers": sum(1 for w in self._workers.values() if w.state == "probation"),
                "degraded_workers": sum(1 for w in self._workers.values() if w.state == "degraded"),
                "quarantined_pubkeys": active_q,
                "http_upstreams": len(self._http_upstreams),
                "hedge_ttft_ms": self.hedge_ttft_ms,
                "hedges_fired": self._total_hedges_fired,
                "hedges_won_by_backup": self._total_hedges_won_by_backup,
                "cancels_sent": self._total_cancels_sent,
                "workers": workers,
            }

    def telemetry(self) -> dict[str, Any]:
        """Full redacted fleet health, canary audit log, and quarantine state for `/v1/workers/telemetry`."""
        now = time.time()
        with self._lock:
            workers = [self._worker_summary(w, now, include_meta=True) for w in self._workers.values()]
            active_q, perm_q = self._active_quarantine_counts_locked(now)
            quarantined: list[dict[str, Any]] = []
            for rec in sorted(self._pubkey_records.values(), key=lambda r: r.updated_at, reverse=True):
                is_active = rec.permanent_ban or (rec.quarantined_until > now)
                if not is_active and rec.quarantine_count == 0:
                    continue
                quarantined.append(
                    {
                        "pubkey_fingerprint": redact_pubkey(rec.pubkey),
                        "strikes": int(rec.strikes),
                        "quarantine_count": int(rec.quarantine_count),
                        "permanent_ban": bool(rec.permanent_ban),
                        "active": bool(is_active),
                        "retry_after_s": None
                        if rec.permanent_ban
                        else (max(0, int(rec.quarantined_until - now)) if rec.quarantined_until > now else 0),
                        "last_reason": scrub_text(rec.last_reason, max_len=120),
                        "total_canary_passes": int(rec.total_canary_passes),
                        "total_canary_fails": int(rec.total_canary_fails),
                    }
                )
            audits = list(self._audit_log)
            return {
                "fleet": {
                    "ws_workers": len(workers),
                    "routable_workers": sum(1 for w in self._workers.values() if w.is_routable()),
                    "routable_workers_with_consent": sum(1 for w in self._workers.values() if w.is_routable(allow_community=True)),
                    "trusted_workers": sum(1 for w in self._workers.values() if w.is_routable()),
                    "verified_community_workers": sum(
                        1 for w in self._workers.values() if w.lane == "community" and w.is_routable(allow_community=True)
                    ),
                    "probation_workers": sum(1 for w in self._workers.values() if w.state == "probation"),
                    "degraded_workers": sum(1 for w in self._workers.values() if w.state == "degraded"),
                    "http_upstreams": len(self._http_upstreams),
                    "total_canary_passes": int(self._total_canary_passes),
                    "total_canary_fails": int(self._total_canary_fails),
                    "active_quarantines": active_q,
                    "permanent_bans": perm_q,
                    "hedge_ttft_ms": self.hedge_ttft_ms,
                    "hedges_fired": self._total_hedges_fired,
                    "hedges_won_by_backup": self._total_hedges_won_by_backup,
                    "cancels_sent": self._total_cancels_sent,
                },
                "policy": {
                    "join_canary_count": int(self.canary_config.join_canary_count),
                    "canary_interval_s": float(self.canary_config.canary_interval_s),
                    "piggyback_every_n_jobs": int(self.canary_config.piggyback_every_n_jobs),
                    "canary_max_ttft_ms": float(self.canary_config.canary_max_ttft_ms),
                    "canary_max_total_ms": float(self.canary_config.canary_max_total_ms),
                    "canary_min_tps": float(self.canary_config.canary_min_tps),
                    "base_cooldown_s": float(self.canary_config.base_cooldown_s),
                    "ban_after_strikes": int(self.canary_config.ban_after_strikes),
                },
                "workers": workers,
                "quarantined": quarantined[:64],
                "recent_audits": audits[-40:],
            }

    def live_worker_count_for(self, model_id: str, *, allow_community: bool = False) -> int:
        low = model_id.lower()
        with self._lock:
            cnt = sum(
                1
                for w in self._workers.values()
                if w.is_routable(allow_community=allow_community) and ("*" in w.models or any(m.lower() == low for m in w.models))
            )
            if model_id in self._http_upstreams or "*" in self._http_upstreams:
                cnt += 1
            return cnt

    def record_job_metrics(
        self,
        worker_id: str,
        model_id: str,
        *,
        ttft_ms: float,
        tps: float,
    ) -> None:
        """Update rolling EMA speed metrics for a worker and model after a completed turn."""
        eff_ttft = max(1.0, float(ttft_ms))
        eff_tps = max(0.0, float(tps))
        alpha = 0.35
        low_m = model_id.lower()
        with self._lock:
            w = self._workers.get(worker_id)
            if w is not None:
                w.avg_ttft_ms = eff_ttft if w.avg_ttft_ms is None else (alpha * eff_ttft + (1.0 - alpha) * w.avg_ttft_ms)
                if eff_tps > 0:
                    w.avg_tps = eff_tps if w.avg_tps is None else (alpha * eff_tps + (1.0 - alpha) * w.avg_tps)
            cur = self._model_metrics.get(low_m)
            if cur is None:
                self._model_metrics[low_m] = {
                    "avg_ttft_ms": eff_ttft,
                    "avg_tps": eff_tps,
                    "samples": 1,
                    "fastest_worker_id": worker_id,
                    "updated_at": time.time(),
                }
            else:
                cur["samples"] = int(cur.get("samples") or 0) + 1
                cur["avg_ttft_ms"] = alpha * eff_ttft + (1.0 - alpha) * float(cur["avg_ttft_ms"])
                if eff_tps > 0:
                    prev_tps = float(cur.get("avg_tps") or 0.0)
                    cur["avg_tps"] = eff_tps if prev_tps <= 0 else (alpha * eff_tps + (1.0 - alpha) * prev_tps)
                cur["fastest_worker_id"] = worker_id
                cur["updated_at"] = time.time()

    def model_telemetry(self, model_id: str, *, allow_community: bool = False) -> dict[str, Any]:
        """Return live routable worker count, idle count, and best observed speed telemetry for a model."""
        low = model_id.lower()
        with self._lock:
            eligible = [
                w
                for w in self._workers.values()
                if w.is_routable(allow_community=True) and ("*" in w.models or any(m.lower() == low for m in w.models))
            ]
            trusted = [w for w in eligible if w.is_routable()]
            matching = eligible if allow_community else trusted
            has_http = model_id in self._http_upstreams or "*" in self._http_upstreams
            live = len(matching) + int(has_http)
            idle = sum(1 for w in matching if w.active_jobs < w.max_concurrent) + (1 if has_http else 0)
            mm = self._model_metrics.get(low)

            best_w: ConnectedWorker | None = None
            if matching:
                def _w_rank(w: ConnectedWorker) -> tuple[int, float, float]:
                    tps_v = w.avg_tps if w.avg_tps is not None else w.ewma_tps
                    ttft_v = w.avg_ttft_ms if w.avg_ttft_ms is not None else w.ewma_ttft_ms
                    tps_hint = tps_v if tps_v is not None else float(w.metadata.get("tps") or 0.0)
                    ttft_hint = ttft_v if ttft_v is not None else float(w.metadata.get("ttft_ms") or 1e9)
                    return (0 if w.active_jobs < w.max_concurrent else 1, -tps_hint, ttft_hint)
                matching.sort(key=_w_rank)
                best_w = matching[0]

            avg_ttft: float | None = None
            avg_tps: float | None = None
            fastest_wid: str | None = None

            if best_w is not None:
                fastest_wid = best_w.worker_id
                if best_w.avg_ttft_ms is not None:
                    avg_ttft = best_w.avg_ttft_ms
                elif best_w.ewma_ttft_ms is not None:
                    avg_ttft = best_w.ewma_ttft_ms
                elif isinstance(best_w.metadata.get("ttft_ms"), (int, float)):
                    avg_ttft = float(best_w.metadata["ttft_ms"])
                if best_w.avg_tps is not None:
                    avg_tps = best_w.avg_tps
                elif best_w.ewma_tps is not None:
                    avg_tps = best_w.ewma_tps
                elif isinstance(best_w.metadata.get("tps"), (int, float)):
                    avg_tps = float(best_w.metadata["tps"])
            elif has_http:
                fastest_wid = f"http:{self._http_upstreams.get(model_id) or self._http_upstreams.get('*')}"

            # Never borrow a prior community or disconnected worker's telemetry
            # to advertise availability or speed on the trusted route.
            if mm is not None and fastest_wid and mm.get("fastest_worker_id") == fastest_wid:
                if avg_ttft is None and mm.get("avg_ttft_ms") is not None:
                    avg_ttft = float(mm["avg_ttft_ms"])
                if avg_tps is None and float(mm.get("avg_tps") or 0.0) > 0:
                    avg_tps = float(mm["avg_tps"])

            return {
                "live_workers": live,
                "trusted_workers": len(trusted) + int(has_http),
                "community_workers": len(eligible) - len(trusted),
                "idle_workers": idle,
                "avg_ttft_ms": int(round(avg_ttft)) if avg_ttft is not None else None,
                "avg_tps": round(avg_tps, 1) if avg_tps is not None else None,
                "fastest_worker_id": fastest_wid,
            }

    def idle_worker_count_for(self, model_id: str) -> int:
        low = model_id.lower()
        with self._lock:
            cnt = sum(
                1
                for w in self._workers.values()
                if w.is_routable()
                and w.active_jobs < w.max_concurrent
                and ("*" in w.models or any(m.lower() == low for m in w.models))
            )
            if model_id in self._http_upstreams or "*" in self._http_upstreams:
                cnt += 1
            return cnt

    def mesh_nodes_snapshot(self) -> list[dict[str, Any]]:
        """Return sanitized presence entries for authenticated outbound WS workers reporting node metadata."""
        now = time.time()
        out: list[dict[str, Any]] = []
        with self._lock:
            for w in self._workers.values():
                if not w.authenticated or w.node_meta is None:
                    continue
                nm = w.node_meta
                behind_nat = bool(nm.get("behind_nat", True))
                entry: dict[str, Any] = {
                    "worker_id": w.worker_id,
                    "reachability": "outbound_only_nat" if behind_nat else "outbound_only_ws",
                    "direct_p2p_dialable": False,
                    "behind_nat": behind_nat,
                    "authenticated": True,
                    "auth_method": w.auth_method,
                    "models": list(w.models),
                    "active_jobs": w.active_jobs,
                    "max_concurrent": w.max_concurrent,
                    "uptime_s": int(max(0.0, now - w.connected_at)),
                    "last_seen_s_ago": int(max(0.0, now - w.last_seen)),
                    "local_node_reachable": bool(nm.get("local_node_reachable", False)),
                    "node_status": str(nm.get("node_status") or "inference_only"),
                    "height": nm.get("height"),
                    "tip": str(nm.get("tip") or ""),
                    "p2p_peers": nm.get("p2p_peers"),
                    "tor_ready": bool(nm.get("tor_ready", False)),
                    "reported_at": nm.get("reported_at"),
                }
                if w.pubkey:
                    entry["pubkey_prefix"] = w.pubkey[:12]
                if nm.get("bootstrap_height") is not None:
                    entry["bootstrap_height"] = nm["bootstrap_height"]
                if nm.get("version"):
                    entry["version"] = nm["version"]
                if isinstance(nm.get("hardware"), dict):
                    entry["hardware"] = dict(nm["hardware"])
                out.append(entry)
        out.sort(key=lambda e: (not e["local_node_reachable"], -(int(e["height"]) if isinstance(e.get("height"), int) else -1), e["worker_id"]))
        return out

    def _choose_probe_model(self, cw: ConnectedWorker, idx: int = 0) -> str:
        concrete = [m for m in cw.models if m and m != "*"]
        if concrete:
            return concrete[idx % len(concrete)]
        return self.default_model_id

    def _get_or_create_pubkey_record_locked(self, pubkey: str) -> PubkeyQuarantineRecord:
        pk = pubkey.strip().lower()
        rec = self._pubkey_records.get(pk)
        if rec is None:
            rec = PubkeyQuarantineRecord(pubkey=pk)
            self._pubkey_records[pk] = rec
        return rec

    def _quarantine_worker(
        self,
        cw: ConnectedWorker,
        reason: str,
        *,
        strikes_delta: int = 1,
    ) -> None:
        if cw.lane != "community":
            return
        now = time.time()
        clean_reason = scrub_text(reason, max_len=120)
        with self._cond:
            if cw.state == "quarantined":
                return
            cw.state = "quarantined"
            cw.quarantine_reason = clean_reason
            cw.quarantined_at = now
            cw.trust_score = 0.0
            if self._workers.get(cw.worker_id) is cw:
                self._workers.pop(cw.worker_id, None)
            for jid, owner in list(self._job_worker.items()):
                if owner is cw:
                    q = self._job_queues.get(jid)
                    if q is not None:
                        q.put({"type": "error", "job_id": jid, "error": f"worker_quarantined:{clean_reason}"})
            if cw.pubkey:
                rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                rec.strikes += max(1, int(strikes_delta))
                rec.quarantine_count += 1
                rec.last_reason = clean_reason
                rec.last_trust_score = 0.0
                rec.updated_at = now
                if rec.strikes >= self.canary_config.ban_after_strikes:
                    rec.permanent_ban = True
                    rec.quarantined_until = float("inf")
                else:
                    cooldown = self.canary_config.base_cooldown_s * (4 ** max(0, rec.strikes - 1))
                    rec.quarantined_until = now + cooldown
            self._cond.notify_all()

        # Best-effort notification and forced socket teardown outside lock
        try:
            cw.ws.send_json({"type": "quarantined", "worker_id": cw.worker_id, "reason": clean_reason})
        except Exception:  # noqa: BLE001
            pass
        cw.ws.close(4003, f"quarantined:{clean_reason}"[:80])

    def _record_audit_locked(
        self,
        *,
        cw: ConnectedWorker,
        probe: CanaryProbe,
        ok: bool,
        reason: str,
        ttft_ms: float | None,
        total_ms: float,
        tps: float | None,
        phase: str,
    ) -> None:
        self._audit_log.append(
            {
                "ts": int(time.time()),
                "worker_id": cw.worker_id,
                "pubkey_fingerprint": redact_pubkey(cw.pubkey),
                "probe_kind": probe.kind,
                "model_id": probe.model_id,
                "ok": bool(ok),
                "reason": scrub_text(reason, max_len=96),
                "ttft_ms": round(ttft_ms, 1) if ttft_ms is not None else None,
                "total_ms": round(total_ms, 1),
                "tps": round(tps, 2) if tps is not None else None,
                "phase": phase,
            }
        )

    def _run_canary_probe(
        self,
        cw: ConnectedWorker,
        probe: CanaryProbe,
        *,
        phase: str,
        in_flight_reserved: bool = False,
    ) -> tuple[bool, str]:
        """Dispatch a wire-indistinguishable `infer` canary probe and score the worker."""
        cfg = self.canary_config
        job_id = f"job_{secrets.token_hex(8)}"
        q: queue.Queue[dict[str, Any]] = queue.Queue()

        with self._cond:
            if self._workers.get(cw.worker_id) is not cw or cw.state == "quarantined" or cw.ws.closed:
                if in_flight_reserved:
                    cw.canary_in_flight = False
                return False, "worker_unavailable"
            if not in_flight_reserved:
                if cw.canary_in_flight:
                    return False, "canary_already_in_flight"
                cw.canary_in_flight = True
            cw.active_jobs += 1
            self._job_queues[job_id] = q
            self._job_worker[job_id] = cw
            prev_fp = cw.observed_fingerprint
            worker_meta = dict(cw.metadata)

        t0 = time.monotonic()
        first_tok_t: float | None = None
        ttft_deadline = t0 + (cfg.canary_max_ttft_ms / 1000.0)
        total_deadline = t0 + (cfg.canary_max_total_ms / 1000.0)
        parts: list[str] = []
        total_chars = 0
        done_ev: dict[str, Any] = {}
        err_reason = ""

        try:
            cw.ws.send_json(
                {
                    "type": "infer",
                    "job_id": job_id,
                    "model": probe.model_id,
                    "messages": probe.messages,
                    "max_tokens": probe.max_tokens,
                    "temperature": 0.0,
                    **({"enable_thinking": False} if thinking_for_model(probe.model_id, None) is False else {}),
                    "tools": None,
                    "stream": True,
                }
            )
            while True:
                now_m = time.monotonic()
                eff_deadline = ttft_deadline if first_tok_t is None else total_deadline
                rem = eff_deadline - now_m
                if rem <= 0:
                    err_reason = "canary_ttft_sla_exceeded" if first_tok_t is None else "canary_total_sla_exceeded"
                    break
                try:
                    ev = q.get(timeout=min(0.15, max(0.01, rem)))
                except queue.Empty:
                    continue
                et = str(ev.get("type") or "")
                if et == "delta":
                    txt = str(ev.get("content") or "")
                    if txt and first_tok_t is None:
                        first_tok_t = time.monotonic()
                    total_chars += len(txt)
                    if total_chars > cfg.max_output_chars:
                        err_reason = "canary_output_bloat"
                        break
                    parts.append(txt)
                elif et == "done":
                    if first_tok_t is None:
                        first_tok_t = time.monotonic()
                    done_ev = ev
                    break
                elif et == "error":
                    raw_err = str(ev.get("error") or "worker_error")
                    if "disconnected" in raw_err:
                        err_reason = "canary_worker_disconnected"
                    else:
                        err_reason = f"canary_worker_error:{scrub_text(raw_err, max_len=48)}"
                    break
        except (WebSocketClosed, OSError):
            err_reason = "canary_worker_disconnected"
        finally:
            with self._cond:
                self._job_queues.pop(job_id, None)
                self._job_worker.pop(job_id, None)
                if cw.active_jobs > 0:
                    cw.active_jobs -= 1
                cw.canary_in_flight = False
                self._cond.notify_all()

        t_end = time.monotonic()
        total_ms = max(0.1, (t_end - t0) * 1000.0)
        ttft_ms = ((first_tok_t - t0) * 1000.0) if first_tok_t is not None else total_ms
        full_text = "".join(parts)

        usage = done_ev.get("usage") if isinstance(done_ev.get("usage"), dict) else {}
        comp_toks = int(usage.get("completion_tokens") or 0)
        if comp_toks <= 0 and full_text:
            comp_toks = max(1, len(full_text) // 4)
        gen_s = max(0.001, t_end - (first_tok_t if first_tok_t is not None else t0))
        tps: float | None = (comp_toks / gen_s) if comp_toks > 0 else None

        ok = False
        reason = err_reason
        observed_fp = prev_fp

        if not reason:
            fp_ok, fp_reason, new_fp = check_model_fingerprint(
                expected_model_id=probe.model_id,
                worker_metadata=worker_meta,
                done_event=done_ev,
                previous_fingerprint=prev_fp,
                expected_fingerprints=cfg.expected_model_fingerprints,
            )
            if new_fp:
                observed_fp = new_fp
            if not fp_ok:
                reason = fp_reason
            else:
                val_ok, val_reason = probe.validate(full_text)
                if not val_ok:
                    reason = val_reason
                elif ttft_ms > cfg.canary_max_ttft_ms:
                    reason = "canary_ttft_sla_exceeded"
                elif total_ms > cfg.canary_max_total_ms:
                    reason = "canary_total_sla_exceeded"
                elif comp_toks >= 4 and tps is not None and tps < cfg.canary_min_tps:
                    reason = "canary_tps_sla_exceeded"
                else:
                    ok = True
                    reason = "ok"

        should_quarantine = False
        quarantine_reason = ""
        now = time.time()

        with self._cond:
            cw.last_canary_at = now
            cw.last_canary_ok = ok
            cw.last_canary_reason = reason
            if observed_fp and not cw.observed_fingerprint:
                cw.observed_fingerprint = observed_fp
            if ttft_ms is not None and err_reason != "canary_worker_disconnected":
                new_ttft = _ewma(cw.ttft_ewma_ms, ttft_ms, cfg.ewma_alpha)
                cw.ttft_ewma_ms = new_ttft
                cw.ewma_ttft_ms = new_ttft
                cw.last_ttft_ms = round(ttft_ms, 2)
            if tps is not None and ok:
                new_tps = _ewma(cw.tps_ewma, tps, cfg.ewma_alpha)
                cw.tps_ewma = new_tps
                cw.ewma_tps = new_tps
                cw.last_tps = round(tps, 2)

            if ok:
                cw.canary_passes += 1
                cw.consecutive_canary_passes += 1
                cw.consecutive_canary_fails = 0
                self._total_canary_passes += 1
                if cw.consecutive_errors == 0:
                    bonus = 0.02 if ttft_ms <= (cfg.canary_max_ttft_ms * 0.5) else 0.0
                    cw.trust_score = min(1.0, cw.trust_score + 0.10 + bonus)
                if cw.state == "degraded" and cw.consecutive_errors == 0 and cw.trust_score >= cfg.degraded_trust_threshold:
                    cw.state = "verified"
                if cw.pubkey:
                    rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                    rec.total_canary_passes += 1
                    rec.last_trust_score = cw.trust_score
                    rec.updated_at = now
            else:
                cw.canary_fails += 1
                cw.consecutive_canary_fails += 1
                cw.consecutive_canary_passes = 0
                self._total_canary_fails += 1
                is_dishonest = reason in DISHONEST_REASONS
                penalty = 0.50 if is_dishonest else 0.30
                cw.trust_score = max(0.0, cw.trust_score - penalty)
                if cw.pubkey:
                    rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                    rec.total_canary_fails += 1
                    rec.last_trust_score = cw.trust_score
                    rec.updated_at = now

                if cw.lane == "community" and cw.state != "quarantined":
                    if phase == "join_probation":
                        should_quarantine = True
                        quarantine_reason = f"probation_failed:{reason}"
                    elif is_dishonest and cw.canary_fails >= cfg.max_dishonest_fails:
                        should_quarantine = True
                        quarantine_reason = f"spot_check_failed:{reason}"
                    elif cw.consecutive_canary_fails >= cfg.max_consecutive_canary_fails:
                        should_quarantine = True
                        quarantine_reason = f"spot_check_failed:{reason}"
                    elif cw.canary_fails >= cfg.max_total_canary_fails:
                        should_quarantine = True
                        quarantine_reason = f"spot_check_failed:{reason}"
                    elif cw.trust_score < cfg.quarantine_trust_threshold:
                        should_quarantine = True
                        quarantine_reason = f"low_trust:{reason}"
                    elif cw.trust_score < cfg.degraded_trust_threshold and cw.state == "verified":
                        cw.state = "degraded"

            self._record_audit_locked(
                cw=cw,
                probe=probe,
                ok=ok,
                reason=reason,
                ttft_ms=ttft_ms,
                total_ms=total_ms,
                tps=tps,
                phase=phase,
            )
            self._cond.notify_all()

        if should_quarantine:
            self._quarantine_worker(cw, quarantine_reason)
        return ok, reason

    def _run_join_probation(self, cw: ConnectedWorker) -> None:
        cfg = self.canary_config
        count = max(1, int(cfg.join_canary_count))
        for i in range(count):
            if self._stop_event.is_set():
                return
            with self._lock:
                if self._workers.get(cw.worker_id) is not cw or cw.state != "probation" or cw.ws.closed:
                    return
            kind = CANARY_PROBE_KINDS[i % len(CANARY_PROBE_KINDS)]
            model_id = self._choose_probe_model(cw, idx=i)
            probe = generate_canary_probe(model_id, kind=kind)
            ok, reason = self._run_canary_probe(cw, probe, phase="join_probation")
            if not ok:
                if cw.state != "quarantined":
                    self._quarantine_worker(cw, f"probation_failed:{reason}")
                return

        with self._cond:
            if self._workers.get(cw.worker_id) is cw and cw.state == "probation" and not cw.ws.closed:
                cw.state = "verified"
                cw.trust_score = max(cw.trust_score, min(1.0, cfg.degraded_trust_threshold + 0.20))
                if cw.pubkey:
                    rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                    rec.last_trust_score = cw.trust_score
                    rec.updated_at = time.time()
                self._cond.notify_all()

    def _execute_spot_check(self, cw: ConnectedWorker, *, phase: str) -> None:
        model_id = self._choose_probe_model(cw, idx=cw.canary_passes + cw.canary_fails)
        probe = generate_canary_probe(model_id)
        self._run_canary_probe(cw, probe, phase=phase, in_flight_reserved=True)

    def _schedule_spot_check(self, cw: ConnectedWorker, *, phase: str) -> bool:
        if self.canary_config.join_canary_count <= 0:
            return False
        with self._lock:
            if (
                cw.lane != "community"
                or self._workers.get(cw.worker_id) is not cw
                or cw.state not in ("verified", "degraded")
                or cw.canary_in_flight
                or cw.active_jobs >= cw.max_concurrent
                or cw.ws.closed
            ):
                return False
            cw.canary_in_flight = True
        threading.Thread(
            target=self._execute_spot_check,
            args=(cw,),
            kwargs={"phase": phase},
            name=f"canary-{phase}",
            daemon=True,
        ).start()
        return True

    def _auditor_loop(self) -> None:
        while not self._stop_event.is_set():
            cfg = self.canary_config
            tick = min(float(cfg.auditor_tick_s), max(0.05, float(cfg.canary_interval_s) / 3.0))
            if self._stop_event.wait(tick):
                break
            if cfg.join_canary_count <= 0:
                continue
            now = time.time()
            due: list[ConnectedWorker] = []
            with self._lock:
                for w in self._workers.values():
                    if w.lane != "community" or w.state not in ("verified", "degraded"):
                        continue
                    if w.canary_in_flight or w.active_jobs >= w.max_concurrent or w.ws.closed:
                        continue
                    interval = cfg.canary_interval_s * (0.5 if w.state == "degraded" else 1.0)
                    last_t = w.last_canary_at if w.last_canary_at is not None else w.connected_at
                    if (now - last_t) >= interval:
                        w.canary_in_flight = True
                        due.append(w)
            for w in due:
                threading.Thread(
                    target=self._execute_spot_check,
                    args=(w,),
                    kwargs={"phase": "periodic"},
                    name="canary-periodic",
                    daemon=True,
                ).start()

    def handle_worker_connection(
        self,
        ws: WSConnection,
        *,
        lane: str = "trusted",
        pubkey: str = "",
        auth_method: str = "anon",
        auth_pubkey: str = "",
        auth_mode: str = "anon",
        authenticated: bool | None = None,
        community_max_workers: int = 16,
        auth_info: dict[str, Any] | None = None,
    ) -> None:
        """Serve an outbound worker WebSocket session until disconnect or quarantine."""
        worker_id = ""
        cw: ConnectedWorker | None = None
        ai = auth_info if isinstance(auth_info, dict) else {}
        eff_lane = "community" if lane == "community" else "trusted"
        eff_pubkey = str(pubkey or auth_pubkey or ai.get("pubkey") or "").strip().lower()
        eff_auth_method = auth_method if auth_method != "anon" else (str(ai.get("method") or "") or auth_mode)
        eff_auth_mode = auth_mode if auth_mode != "anon" else eff_auth_method
        if authenticated is not None:
            is_authed = bool(authenticated)
        elif "authenticated" in ai:
            is_authed = bool(ai.get("authenticated", False))
        else:
            is_authed = eff_auth_method not in ("anon", "unauthenticated", "unknown", "")

        try:
            reg = ws.recv_json()
            if not isinstance(reg, dict) or reg.get("type") != "register":
                ws.send_json({"type": "error", "error": "expected register message first"})
                ws.close(1002, "expected register")
                return
            worker_id = str(reg.get("worker_id") or f"worker_{secrets.token_hex(4)}").strip()[:96]
            if not worker_id:
                worker_id = f"worker_{secrets.token_hex(4)}"
            raw_models = reg.get("models")
            if raw_models is None:
                models = ["*"]
            elif isinstance(raw_models, list):
                models = [str(m).strip() for m in raw_models if str(m).strip() and len(str(m).strip()) <= 200]
            else:
                models = []
            if not models:
                ws.send_json({"type": "error", "error": "at least one valid model id is required"})
                ws.close(1002, "invalid models")
                return
            max_conc = max(1, min(64, int(reg.get("max_concurrent") or 2)))
            meta = reg.get("meta") if isinstance(reg.get("meta"), dict) else {}

            # Extract and validate optional payout address + signed BIP-340 hello metadata
            raw_payout = str(reg.get("payout_address") or meta.get("payout_address") or "").strip()
            ok_payout, norm_payout, payout_rail = validate_payout_address(raw_payout)
            if not ok_payout:
                ws.send_json({"type": "error", "error": "invalid_payout_address"})
                ws.close(1008, "invalid_payout_address")
                return

            hello_sig = str(reg.get("hello_sig") or meta.get("hello_sig") or "").strip().lower()
            hello_ts = reg.get("hello_ts") if reg.get("hello_ts") is not None else meta.get("hello_ts")
            claimed_pub = str(reg.get("pubkey") or meta.get("pubkey") or "").strip().lower()
            hello_verified = False

            if hello_sig and hello_ts is not None:
                target_pub = eff_pubkey or claimed_pub
                if eff_pubkey and claimed_pub and claimed_pub != eff_pubkey:
                    ws.send_json({"type": "error", "error": "hello_pubkey_mismatch"})
                    ws.close(1008, "hello_pubkey_mismatch")
                    return
                ok_h, why_h = verify_worker_hello(
                    target_pub,
                    worker_id=worker_id,
                    payout_address=norm_payout,
                    ts=hello_ts,
                    sig_hex=hello_sig,
                )
                if not ok_h:
                    ws.send_json({"type": "error", "error": why_h})
                    ws.close(1008, why_h)
                    return
                eff_pubkey = target_pub
                hello_verified = True

            if eff_lane == "community":
                if not (is_authed and hello_verified and pubkey and eff_pubkey == pubkey):
                    ws.send_json({"type": "error", "error": "signed_worker_hello_required"})
                    ws.close(1008, "signed hello required")
                    return
                q_active, _retry_s, q_reason, _perm = self.check_pubkey_quarantine(eff_pubkey)
                if q_active:
                    ws.send_json({"type": "error", "error": f"worker_pubkey_quarantined:{q_reason}"})
                    ws.close(4003, "pubkey quarantined")
                    return

            need_probation = eff_lane == "community" and int(self.canary_config.join_canary_count) > 0
            with self._cond:
                existing = self._workers.get(worker_id)
                if existing is not None:
                    # Prevent untrusted community workers from hijacking another worker's ID
                    if eff_lane == "community" and (
                        existing.lane != "community" or (existing.pubkey and existing.pubkey != eff_pubkey)
                    ):
                        ws.send_json({"type": "error", "error": "worker_id_in_use"})
                        ws.close(4009, "worker_id in use")
                        return
                if eff_lane == "community" and eff_pubkey:
                    # Enforce capacity atomically. Several connections may have
                    # completed their signed upgrades before the first register.
                    if existing is None and sum(w.lane == "community" for w in self._workers.values()) >= community_max_workers:
                        ws.send_json({"type": "error", "error": "community_lane_full"})
                        ws.close(1013, "community lane full")
                        return
                    same_pub_other = sum(
                        1
                        for wid, w in self._workers.items()
                        if w.lane == "community" and w.pubkey == eff_pubkey and wid != worker_id
                    )
                    if same_pub_other >= self.canary_config.max_workers_per_community_pubkey:
                        ws.send_json({"type": "error", "error": "community_pubkey_connection_limit"})
                        ws.close(4008, "pubkey connection limit")
                        return

                if need_probation:
                    init_state = "probation"
                elif eff_lane == "community":
                    init_state = "verified"
                else:
                    init_state = "trusted"

                init_trust = 1.0
                if eff_lane == "community":
                    rec = self._pubkey_records.get(eff_pubkey) if eff_pubkey else None
                    if rec is not None and rec.quarantine_count > 0:
                        init_trust = min(0.45, max(0.30, rec.last_trust_score))
                    elif need_probation:
                        init_trust = 0.50
                    else:
                        init_trust = 0.70

                raw_node = reg.get("node") if isinstance(reg.get("node"), dict) else meta.get("node")
                cw = ConnectedWorker(
                    worker_id=worker_id,
                    models=models,
                    ws=ws,
                    max_concurrent=max_conc,
                    metadata=meta,
                    lane=eff_lane,
                    pubkey=eff_pubkey,
                    auth_method=eff_auth_method,
                    auth_mode=eff_auth_mode,
                    state=init_state,
                    trust_score=init_trust,
                    payout_address=norm_payout,
                    payout_rail=payout_rail,
                    hello_verified=hello_verified,
                    authenticated=is_authed,
                    node_meta=sanitize_node_metadata(raw_node),
                )
                self._workers[worker_id] = cw
                if need_probation:
                    self._ensure_auditor_started()
                self._cond.notify_all()

            try:
                ws.sock.settimeout(90.0)
            except OSError:
                pass
            ws.send_json(
                {
                    "type": "registered",
                    "worker_id": worker_id,
                    "models": cw.models,
                    "lane": cw.lane,
                    "state": cw.state,
                    "pubkey": cw.pubkey,
                    "payout_address": cw.payout_address,
                    "payout_rail": cw.payout_rail,
                    "hello_verified": cw.hello_verified,
                }
            )

            if need_probation:
                threading.Thread(
                    target=self._run_join_probation,
                    args=(cw,),
                    name=f"canary-join-{worker_id[:16]}",
                    daemon=True,
                ).start()

            while True:
                msg = ws.recv_json()
                if not isinstance(msg, dict):
                    continue
                cw.last_seen = time.time()
                mtype = str(msg.get("type") or "")
                if mtype == "ping":
                    upd_node = msg.get("node")
                    if upd_node is None and isinstance(msg.get("meta"), dict):
                        upd_node = msg["meta"].get("node")
                    if upd_node is not None:
                        clean = sanitize_node_metadata(upd_node)
                        if clean is not None:
                            with self._lock:
                                cw.node_meta = clean
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                if mtype in ("node_heartbeat", "heartbeat"):
                    raw_hb = msg.get("node") if isinstance(msg.get("node"), dict) else msg.get("meta")
                    clean = sanitize_node_metadata(raw_hb)
                    if clean is not None:
                        with self._lock:
                            cw.node_meta = clean
                    ws.send_json({"type": "heartbeat_ack", "ts": int(time.time()), "accepted": clean is not None})
                    continue
                jid = str(msg.get("job_id") or "")
                if not jid:
                    continue
                with self._lock:
                    q = self._job_queues.get(jid) if self._job_worker.get(jid) is cw else None
                if q is not None:
                    q.put(msg)
        except (WebSocketClosed, OSError, json.JSONDecodeError):
            pass
        finally:
            if worker_id and cw is not None:
                with self._cond:
                    if self._workers.get(worker_id) is cw:
                        self._workers.pop(worker_id, None)
                    for jid, owner in list(self._job_worker.items()):
                        if owner is cw:
                            q = self._job_queues.get(jid)
                            if q is not None:
                                q.put({"type": "error", "job_id": jid, "error": "worker_disconnected"})
                    self._cond.notify_all()
            ws.close()

    def _pick_ws_worker(
        self,
        model_id: str,
        *,
        queue_wait_s: float = 25.0,
        allow_community: bool = False,
        exclude: set[str] | None = None,
    ) -> ConnectedWorker | None:
        low = model_id.lower()
        excl = exclude or set()
        deadline = time.monotonic() + max(0.0, float(queue_wait_s))

        def _rank(w: ConnectedWorker) -> tuple[int, float, float, int, float]:
            tier = 0 if w.state == "trusted" else (1 if w.state == "verified" else 2)
            return (tier, self.score_worker(w), -round(w.trust_score, 3), w.active_jobs, w.last_seen)

        with self._cond:
            while True:
                matching = [
                    w
                    for w in self._workers.values()
                    if w.is_routable(allow_community=allow_community)
                    and w.worker_id not in excl
                    and ("*" in w.models or any(m.lower() == low for m in w.models))
                ]
                if not matching:
                    return None
                cands = [w for w in matching if w.active_jobs < w.max_concurrent]
                if cands:
                    cands.sort(key=_rank)
                    chosen = cands[0]
                    chosen.active_jobs += 1
                    return chosen
                # A configured dedicated endpoint serves the same model. Do
                # not spend the 25s queue window waiting for a busy WS slot.
                if model_id in self._http_upstreams or "*" in self._http_upstreams:
                    return None
                rem = deadline - time.monotonic()
                if rem <= 0:
                    if excl:
                        return None
                    raise RuntimeError(f"worker_busy_timeout:{model_id}")
                self._cond.wait(timeout=min(1.0, rem))

    def _record_user_job_outcome(
        self,
        cw: ConnectedWorker,
        *,
        ok: bool,
        ttft_ms: float | None,
        tps: float | None,
        err_reason: str = "",
    ) -> None:
        cfg = self.canary_config
        should_quarantine = False
        quarantine_reason = ""
        should_piggyback = False
        piggyback_phase = "piggyback"

        with self._cond:
            if ok:
                cw.total_jobs += 1
                cw.consecutive_errors = 0
                if ttft_ms is not None:
                    new_ttft = _ewma(cw.ttft_ewma_ms, ttft_ms, cfg.ewma_alpha)
                    cw.ttft_ewma_ms = new_ttft
                    cw.ewma_ttft_ms = new_ttft
                    cw.last_ttft_ms = round(ttft_ms, 2)
                if tps is not None:
                    new_tps = _ewma(cw.tps_ewma, tps, cfg.ewma_alpha)
                    cw.tps_ewma = new_tps
                    cw.ewma_tps = new_tps
                    cw.last_tps = round(tps, 2)
                cw.trust_score = min(1.0, cw.trust_score + 0.02)
                if cw.lane == "community" and cw.state == "degraded" and cw.trust_score >= cfg.degraded_trust_threshold:
                    cw.state = "verified"
                if cw.pubkey:
                    rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                    rec.last_trust_score = cw.trust_score
                    rec.updated_at = time.time()
                if cw.lane == "community" and cfg.join_canary_count > 0 and (
                    (cw.total_jobs % max(1, int(cfg.piggyback_every_n_jobs))) == 0 or cw.state == "degraded"
                ):
                    should_piggyback = True
            else:
                cw.total_errors += 1
                cw.consecutive_errors += 1
                cw.trust_score = max(0.0, cw.trust_score - 0.15)
                if cw.pubkey:
                    rec = self._get_or_create_pubkey_record_locked(cw.pubkey)
                    rec.last_trust_score = cw.trust_score
                    rec.updated_at = time.time()
                if cw.lane == "community" and cfg.join_canary_count > 0 and cw.state != "quarantined":
                    if cw.consecutive_errors >= cfg.max_consecutive_errors:
                        should_quarantine = True
                        quarantine_reason = f"consecutive_errors:{scrub_text(err_reason, max_len=64)}"
                    elif cw.trust_score < cfg.quarantine_trust_threshold:
                        should_quarantine = True
                        quarantine_reason = f"low_trust:{scrub_text(err_reason, max_len=64)}"
                    else:
                        if cw.trust_score < cfg.degraded_trust_threshold and cw.state == "verified":
                            cw.state = "degraded"
                        should_piggyback = True
                        piggyback_phase = "error_triggered"
            self._cond.notify_all()

        if should_quarantine:
            self._quarantine_worker(cw, quarantine_reason)
        elif should_piggyback:
            self._schedule_spot_check(cw, phase=piggyback_phase)

    def stream_chat(
        self,
        *,
        model_id: str,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any = None,
        timeout: float = 120.0,
        hedge_ttft_ms: float | None = None,
        allow_community: bool = False,
        enable_thinking: bool | None = None,
    ) -> tuple[str, Iterator[dict[str, Any]]]:
        """Dispatch a chat job to the best EWMA-scored WS worker with optional hedged failover, or HTTP fallback.

        Returns `(initial_worker_id, event_iterator)` yielding dicts:
          - `{"type": "delta", "content": "..."}`
          - `{"type": "tool_calls_delta", "tool_calls": [...]}`
          - `{"type": "tool_calls", "tool_calls": [...]}`
          - `{"type": "done", "finish_reason": "stop", "usage": {...}, "worker_id": ..., "worker_pubkey": ..., "hedged": bool, "ttft_ms": float, "tps": float}`
          - `{"type": "error", "error": "..."}`
        """
        enable_thinking = thinking_for_model(model_id, enable_thinking)
        primary = self._pick_ws_worker(model_id, allow_community=allow_community)
        if primary is not None:
            eff_hedge_ms = self.hedge_ttft_ms if hedge_ttft_ms is None else max(0.0, float(hedge_ttft_ms))
            race_q: queue.Queue[dict[str, Any]] = queue.Queue()
            inflight: dict[str, tuple[ConnectedWorker, float]] = {}

            def _release_job(jid: str, *, send_cancel: bool = False, reason: str = "") -> None:
                rec = inflight.pop(jid, None)
                if rec is None:
                    return
                w, _st = rec
                with self._cond:
                    self._job_queues.pop(jid, None)
                    self._job_worker.pop(jid, None)
                    if w.active_jobs > 0:
                        w.active_jobs -= 1
                    if send_cancel:
                        self._total_cancels_sent += 1
                    self._cond.notify_all()
                if send_cancel:
                    try:
                        w.ws.send_json({"type": "cancel", "job_id": jid, "reason": reason})
                    except (WebSocketClosed, OSError):
                        pass

            def _dispatch(w: ConnectedWorker) -> str | None:
                jid = f"job_{secrets.token_hex(8)}"
                start_t = time.monotonic()
                inflight[jid] = (w, start_t)
                with self._lock:
                    self._job_queues[jid] = race_q
                    self._job_worker[jid] = w
                try:
                    infer_msg: dict[str, Any] = {
                        "type": "infer",
                        "job_id": jid,
                        "model": model_id,
                        "messages": messages,
                        "max_tokens": max_tokens,
                        "temperature": temperature,
                        "tools": tools,
                        "stream": True,
                    }
                    if enable_thinking is not None:
                        infer_msg["enable_thinking"] = enable_thinking
                    if tool_choice is not None:
                        infer_msg["tool_choice"] = tool_choice
                    w.ws.send_json(infer_msg)
                    return jid
                except (WebSocketClosed, OSError):
                    self._record_failure(w)
                    self._record_user_job_outcome(w, ok=False, ttft_ms=None, tps=None, err_reason="worker_closed")
                    _release_job(jid, send_cancel=False)
                    return None

            def _finalize_done(
                ev: dict[str, Any],
                *,
                winner: ConnectedWorker,
                winner_start: float,
                first_delta_at: float,
                ttft_ms: float,
                delta_count: int,
                delta_chars: int,
                was_hedged: bool,
            ) -> dict[str, Any]:
                now = time.monotonic()
                usage = ev.get("usage") if isinstance(ev.get("usage"), dict) else {}
                comp_tok = int(usage.get("completion_tokens") or 0)
                if comp_tok <= 0 and (delta_count > 0 or delta_chars > 0):
                    comp_tok = max(delta_count, delta_chars // 4, 1)
                gen_s = max(0.001, now - first_delta_at) if delta_count > 1 else max(0.001, now - winner_start)
                tps = (comp_tok / gen_s) if comp_tok > 0 else None
                self._record_completion(winner, tps=tps)
                self._record_user_job_outcome(winner, ok=True, ttft_ms=ttft_ms, tps=tps)
                out = dict(ev)
                out["worker_id"] = winner.worker_id
                out["worker_pubkey"] = winner.pubkey
                out["worker_payout_address"] = winner.payout_address
                out["worker_payout_rail"] = winner.payout_rail
                out["hedged"] = was_hedged
                out["ttft_ms"] = round(ttft_ms, 2)
                if tps is not None:
                    out["tps"] = round(tps, 2)
                return out

            def _iter_ws() -> Iterator[dict[str, Any]]:
                deadline = time.monotonic() + timeout
                hedge_s = (eff_hedge_ms / 1000.0) if eff_hedge_ms > 0 else 0.0
                cfg = self.canary_config
                comm_stall_s = float(cfg.community_ttft_timeout_s) if cfg.join_canary_count > 0 else 0.0
                excluded: set[str] = {primary.worker_id}
                primary_jid = _dispatch(primary)
                backup_jid: str | None = None
                hedge_fired = False
                winner_jid: str | None = None
                winner_worker: ConnectedWorker | None = None
                winner_start = 0.0
                first_delta_at = 0.0
                winner_ttft_ms = 0.0
                was_hedged = False
                delta_count = 0
                delta_chars = 0
                last_error = "worker_closed"

                try:
                    # If primary dispatch failed immediately, attempt immediate failover to an idle alternate
                    if primary_jid is None:
                        alt = self._pick_ws_worker(model_id, queue_wait_s=0.0, exclude=excluded, allow_community=allow_community)
                        if alt is not None:
                            excluded.add(alt.worker_id)
                            backup_jid = _dispatch(alt)
                            hedge_fired = True
                        if not inflight:
                            yield {"type": "error", "error": last_error}
                            return

                    while True:
                        now_m = time.monotonic()
                        rem_total = deadline - now_m
                        if rem_total <= 0:
                            if winner_worker is not None:
                                self._record_failure(winner_worker)
                                self._record_user_job_outcome(
                                    winner_worker, ok=False, ttft_ms=None, tps=None, err_reason="worker_timeout"
                                )
                            else:
                                for w, _st in list(inflight.values()):
                                    self._record_failure(w)
                                    self._record_user_job_outcome(
                                        w, ok=False, ttft_ms=None, tps=None, err_reason="worker_timeout"
                                    )
                            yield {"type": "error", "error": "worker_timeout"}
                            return

                        # Phase 1: Waiting for first token (hedged race window + community TTFT stall guard)
                        if winner_jid is None:
                            # Enforce community TTFT stall SLA on stalled community workers
                            if comm_stall_s > 0:
                                stalled_jids = [
                                    jid
                                    for jid, (w, st_t) in list(inflight.items())
                                    if w.lane == "community" and (now_m - st_t) >= comm_stall_s
                                ]
                                for sjid in stalled_jids:
                                    sw, s_start = inflight[sjid]
                                    last_error = "worker_ttft_stall"
                                    self._record_failure(sw)
                                    self._record_user_job_outcome(
                                        sw,
                                        ok=False,
                                        ttft_ms=(now_m - s_start) * 1000.0,
                                        tps=None,
                                        err_reason="worker_ttft_stall",
                                    )
                                    _release_job(sjid, send_cancel=True, reason="ttft_stall")
                                if not inflight:
                                    alt = self._pick_ws_worker(model_id, queue_wait_s=0.0, exclude=excluded, allow_community=allow_community)
                                    if alt is not None:
                                        excluded.add(alt.worker_id)
                                        backup_jid = _dispatch(alt)
                                        hedge_fired = True
                                        continue
                                    yield {"type": "error", "error": last_error}
                                    return

                            wait_s = min(0.2, rem_total)
                            if hedge_s > 0 and not hedge_fired and primary_jid is not None and primary_jid in inflight:
                                p_start = inflight[primary_jid][1]
                                rem_hedge = (p_start + hedge_s) - now_m
                                if rem_hedge <= 0:
                                    hedge_fired = True
                                    backup = self._pick_ws_worker(model_id, queue_wait_s=0.0, exclude=excluded, allow_community=allow_community)
                                    if backup is not None:
                                        excluded.add(backup.worker_id)
                                        with self._lock:
                                            self._total_hedges_fired += 1
                                        backup_jid = _dispatch(backup)
                                    continue
                                wait_s = min(wait_s, 0.05, rem_hedge)

                            if comm_stall_s > 0:
                                for w, st_t in inflight.values():
                                    if w.lane == "community":
                                        rem_stall = (st_t + comm_stall_s) - now_m
                                        wait_s = min(wait_s, max(0.01, rem_stall))

                            try:
                                ev = race_q.get(timeout=max(0.005, wait_s))
                            except queue.Empty:
                                continue

                            ev_jid = str(ev.get("job_id") or "")
                            if ev_jid not in inflight:
                                continue
                            ev_worker, ev_start = inflight[ev_jid]
                            et = str(ev.get("type") or "")

                            if et == "error":
                                last_error = str(ev.get("error") or "worker_error")
                                self._record_failure(ev_worker)
                                self._record_user_job_outcome(
                                    ev_worker, ok=False, ttft_ms=None, tps=None, err_reason=last_error
                                )
                                _release_job(ev_jid, send_cancel=False)
                                if not inflight:
                                    alt = self._pick_ws_worker(model_id, queue_wait_s=0.0, exclude=excluded, allow_community=allow_community)
                                    if alt is not None:
                                        excluded.add(alt.worker_id)
                                        backup_jid = _dispatch(alt)
                                        hedge_fired = True
                                        continue
                                    yield {"type": "error", "error": last_error}
                                    return
                                continue

                            # Hidden reasoning, role-only events and empty deltas
                            # are not the first visible answer. Keep the hedge alive.
                            if et == "delta" and not ev.get("content"):
                                continue
                            if et in ("delta", "tool_calls_delta", "tool_calls", "done"):
                                now = time.monotonic()
                                winner_jid = ev_jid
                                winner_worker = ev_worker
                                winner_start = ev_start
                                first_delta_at = now
                                winner_ttft_ms = max(0.1, (now - winner_start) * 1000.0)
                                self._record_ttft(winner_worker, winner_ttft_ms)
                                was_hedged = bool(backup_jid is not None and winner_jid == backup_jid)

                                # Cancel all slower losing workers immediately on first token!
                                for other_jid in [j for j in list(inflight.keys()) if j != winner_jid]:
                                    loser_w, loser_start = inflight[other_jid]
                                    if was_hedged:
                                        loser_wait = max((now - loser_start) * 1000.0, eff_hedge_ms * 1.5)
                                        self._record_hedge_backup_win(
                                            winner=winner_worker,
                                            loser=loser_w,
                                            loser_penalty_ttft_ms=loser_wait,
                                        )
                                    _release_job(other_jid, send_cancel=True, reason="hedged_loser")

                                if et == "delta":
                                    delta_count += 1
                                    delta_chars += len(str(ev.get("content") or ""))
                                    out_d = dict(ev)
                                    out_d["worker_id"] = winner_worker.worker_id
                                    out_d["hedged"] = was_hedged
                                    yield out_d
                                elif et in ("tool_calls_delta", "tool_calls"):
                                    out_tc = dict(ev)
                                    out_tc["worker_id"] = winner_worker.worker_id
                                    out_tc["hedged"] = was_hedged
                                    yield out_tc
                                else:
                                    done_ev = _finalize_done(
                                        ev,
                                        winner=winner_worker,
                                        winner_start=winner_start,
                                        first_delta_at=first_delta_at,
                                        ttft_ms=winner_ttft_ms,
                                        delta_count=delta_count,
                                        delta_chars=delta_chars,
                                        was_hedged=was_hedged,
                                    )
                                    _release_job(winner_jid, send_cancel=False)
                                    yield done_ev
                                    return
                            continue

                        # Phase 2: Streaming remaining events from the locked-in winner
                        try:
                            ev = race_q.get(timeout=min(0.5, max(0.01, rem_total)))
                        except queue.Empty:
                            continue
                        if str(ev.get("job_id") or "") != winner_jid:
                            continue
                        et = str(ev.get("type") or "")
                        if et == "delta":
                            if not ev.get("content"):
                                continue
                            delta_count += 1
                            delta_chars += len(str(ev.get("content") or ""))
                            yield ev
                        elif et in ("tool_calls_delta", "tool_calls"):
                            yield ev
                        elif et == "done":
                            assert winner_worker is not None
                            done_ev = _finalize_done(
                                ev,
                                winner=winner_worker,
                                winner_start=winner_start,
                                first_delta_at=first_delta_at,
                                ttft_ms=winner_ttft_ms,
                                delta_count=delta_count,
                                delta_chars=delta_chars,
                                was_hedged=was_hedged,
                            )
                            _release_job(winner_jid, send_cancel=False)
                            yield done_ev
                            return
                        elif et == "error":
                            assert winner_worker is not None
                            err_str = str(ev.get("error") or "worker_error")
                            self._record_failure(winner_worker)
                            self._record_user_job_outcome(
                                winner_worker, ok=False, ttft_ms=None, tps=None, err_reason=err_str
                            )
                            _release_job(winner_jid, send_cancel=False)
                            yield ev
                            return
                finally:
                    for rem_jid in list(inflight.keys()):
                        _release_job(rem_jid, send_cancel=True, reason="stream_closed")

            return primary.worker_id, _iter_ws()

        # Fallback: dedicated HTTP OpenAI upstream (e.g. RunPod/AMD static endpoint)
        with self._lock:
            http_url = self._http_upstreams.get(model_id) or self._http_upstreams.get("*")
        if http_url:
            return f"http:{http_url}", self._iter_http_upstream(
                http_url,
                model_id=model_id,
                messages=messages,
                max_tokens=max_tokens,
                temperature=temperature,
                tools=tools,
                tool_choice=tool_choice,
                enable_thinking=enable_thinking,
                timeout=timeout,
            )

        raise RuntimeError(f"no_live_worker_for_model:{model_id}")

    def _iter_http_upstream(
        self,
        base_url: str,
        *,
        model_id: str,
        messages: list[dict[str, Any]],
        max_tokens: int,
        temperature: float | None,
        tools: list[dict[str, Any]] | None,
        tool_choice: Any = None,
        enable_thinking: bool | None = None,
        timeout: float = 120.0,
    ) -> Iterator[dict[str, Any]]:
        parsed = urllib.parse.urlparse(base_url)
        conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        conn = conn_cls(parsed.hostname or "127.0.0.1", port, timeout=timeout)
        payload: dict[str, Any] = {
            "model": model_id,
            "messages": messages,
            "max_tokens": max_tokens,
            "stream": True,
        }
        thinking = thinking_for_model(model_id, enable_thinking)
        if thinking is not None:
            payload["chat_template_kwargs"] = {"enable_thinking": thinking}
        if temperature is not None:
            payload["temperature"] = temperature
        if tools:
            payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        try:
            conn.request(
                "POST",
                parsed.path.rstrip("/") + ("/chat/completions" if parsed.path.rstrip("/").endswith("/v1") else "/v1/chat/completions"),
                body=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                headers={"Content-Type": "application/json", "Accept": "text/event-stream"},
            )
            resp = conn.getresponse()
            if resp.status != 200:
                err_txt = resp.read().decode("utf-8", errors="replace")[:300]
                yield {"type": "error", "error": f"upstream_http_{resp.status}: {err_txt}"}
                return
            ctype = str(resp.getheader("Content-Type") or "").lower()
            if "application/json" in ctype:
                raw_json = resp.read().decode("utf-8", errors="replace")
                obj = json.loads(raw_json)
                usage = obj.get("usage") if isinstance(obj.get("usage"), dict) else {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
                choices = obj.get("choices") or []
                finish_reason = "stop"
                if choices and isinstance(choices[0], dict):
                    ch0 = choices[0]
                    msg = ch0.get("message") or {}
                    if msg.get("content"):
                        yield {"type": "delta", "content": str(msg["content"])}
                    if isinstance(msg.get("tool_calls"), list) and msg["tool_calls"]:
                        yield {"type": "tool_calls", "tool_calls": msg["tool_calls"]}
                    if ch0.get("finish_reason"):
                        finish_reason = str(ch0["finish_reason"])
                done_msg_j: dict[str, Any] = {"type": "done", "finish_reason": finish_reason, "usage": usage}
                if isinstance(obj.get("model"), str) and obj["model"].strip():
                    done_msg_j["model"] = obj["model"].strip()
                yield done_msg_j
                return
            usage = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            finish_reason = "stop"
            served_model = ""
            while True:
                raw = resp.readline()
                if not raw:
                    break
                line = raw.decode("utf-8", errors="replace").strip()
                if not line or not line.startswith("data:"):
                    continue
                if line == "data: [DONE]":
                    break
                try:
                    chunk = json.loads(line[5:].strip())
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("model"), str) and chunk["model"].strip():
                    served_model = chunk["model"].strip()
                if isinstance(chunk.get("usage"), dict):
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if choices:
                    ch0 = choices[0]
                    delta = ch0.get("delta") or {}
                    if delta.get("content"):
                        yield {"type": "delta", "content": str(delta["content"])}
                    if isinstance(delta.get("tool_calls"), list) and delta["tool_calls"]:
                        yield {"type": "tool_calls_delta", "tool_calls": delta["tool_calls"]}
                    if ch0.get("finish_reason"):
                        finish_reason = str(ch0["finish_reason"])
            done_msg: dict[str, Any] = {"type": "done", "finish_reason": finish_reason, "usage": usage}
            if served_model:
                done_msg["model"] = served_model
            yield done_msg
        except Exception as exc:  # noqa: BLE001
            yield {"type": "error", "error": f"{type(exc).__name__}: {exc}"}
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


class OutboundWorkerClient:
    """Connects outbound from a community/RunPod/AMD Z13 GPU node to `WS /v1/workers/connect`."""

    def __init__(
        self,
        gateway_ws_url: str,
        *,
        worker_id: str,
        models: list[str],
        infer_fn: Any,
        max_concurrent: int = 2,
        auth_token: str | None = None,
        bip340_seckey_hex: str | None = None,
        payout_address: str = "",
        metadata: dict[str, Any] | None = None,
        meta: dict[str, Any] | None = None,
        node_meta_fn: Callable[[], dict[str, Any] | None] | None = None,
        on_status: Callable[[str, dict[str, Any]], None] | None = None,
        heartbeat_interval: float = 20.0,
        read_timeout: float = 65.0,
    ) -> None:
        self.gateway_ws_url = gateway_ws_url
        self.worker_id = worker_id
        self.models = models
        self.infer_fn = infer_fn
        self.max_concurrent = max_concurrent
        self.auth_token = (auth_token or "").strip() or None
        self.bip340_seckey_hex = (bip340_seckey_hex or "").strip() or None
        ok_p, norm_payout, _rail = validate_payout_address(payout_address)
        if not ok_p:
            raise ValueError(f"invalid_payout_address:{payout_address}")
        self.payout_address = norm_payout
        merged_meta: dict[str, Any] = {}
        if isinstance(meta, dict):
            merged_meta.update(meta)
        if isinstance(metadata, dict):
            merged_meta.update(metadata)
        self.metadata = merged_meta
        self.meta = merged_meta
        self.node_meta_fn = node_meta_fn
        self.on_status = on_status
        self.heartbeat_interval = max(1.0, float(heartbeat_interval))
        self.read_timeout = max(self.heartbeat_interval * 2.5, float(read_timeout))
        self._stop = threading.Event()
        self._ws: WSConnection | None = None
        self._out_q: queue.Queue[dict[str, Any]] | None = None
        self.cancelled_jobs: set[str] = set()
        self.last_registered: dict[str, Any] | None = None

    def _collect_node_meta(self) -> dict[str, Any] | None:
        if self.node_meta_fn is not None:
            try:
                res = self.node_meta_fn()
                if isinstance(res, dict) and res:
                    return res
            except Exception:  # noqa: BLE001
                pass
        if isinstance(self.metadata.get("node"), dict) and self.metadata["node"]:
            return dict(self.metadata["node"])
        return None

    def _emit_status(self, state: str, detail: dict[str, Any] | None = None) -> None:
        if self.on_status is not None:
            try:
                self.on_status(state, dict(detail or {}))
            except Exception:  # noqa: BLE001
                pass

    def push_node_heartbeat(self, node_meta: dict[str, Any]) -> bool:
        """Thread-safely queue an immediate `node_heartbeat` frame to the single I/O loop."""
        q = self._out_q
        if q is None or not isinstance(node_meta, dict):
            return False
        q.put({"type": "node_heartbeat", "ts": int(time.time()), "node": dict(node_meta)})
        return True

    def _build_register_payload(self) -> dict[str, Any]:
        meta = dict(self.metadata)
        payload: dict[str, Any] = {
            "type": "register",
            "worker_id": self.worker_id,
            "models": self.models,
            "max_concurrent": self.max_concurrent,
        }
        if self.payout_address:
            payload["payout_address"] = self.payout_address
            meta["payout_address"] = self.payout_address
        if self.bip340_seckey_hex:
            hello = sign_worker_hello(
                self.bip340_seckey_hex,
                worker_id=self.worker_id,
                payout_address=self.payout_address,
            )
            payload.update(hello)
            meta.update(hello)
        if meta:
            payload["meta"] = meta
        init_node = self._collect_node_meta()
        if init_node is not None:
            payload["node"] = init_node
        return payload

    def run_once(self) -> None:
        hdrs: dict[str, str] = {}
        if self.auth_token:
            hdrs["Authorization"] = f"Bearer {self.auth_token}"
        if self.bip340_seckey_hex:
            ws_path = urllib.parse.urlparse(self.gateway_ws_url).path or "/v1/workers/connect"
            hdrs.update(build_bip340_worker_headers(self.bip340_seckey_hex, path=ws_path))
        self._emit_status("connecting", {"gateway": self.gateway_ws_url})
        ws = connect_websocket_client(self.gateway_ws_url, headers=hdrs or None, timeout=10.0)
        self._ws = ws
        out_q: queue.Queue[dict[str, Any]] = queue.Queue()
        self._out_q = out_q
        active_cancels: dict[str, threading.Event] = {}
        cancels_lock = threading.Lock()
        try:
            ws.send_json(self._build_register_payload())
            ack = ws.recv_json()
            if not isinstance(ack, dict) or ack.get("type") != "registered":
                raise RuntimeError(f"Worker registration rejected: {ack}")
            self.last_registered = ack
            self._emit_status("connected", {"worker_id": self.worker_id, "models": list(self.models)})
            try:
                ws.sock.settimeout(self.read_timeout)
            except OSError:
                pass

            last_rx = time.monotonic()
            last_ping = last_rx

            def _run_job(job_msg: dict[str, Any], job_id: str, cancel_ev: threading.Event) -> None:
                gen = None
                try:
                    gen = self.infer_fn(job_msg)
                    for ev in gen:
                        if cancel_ev.is_set() or self._stop.is_set():
                            break
                        out = dict(ev)
                        out["job_id"] = job_id
                        out_q.put(out)
                except Exception as exc:  # noqa: BLE001
                    if not cancel_ev.is_set():
                        out_q.put({"type": "error", "job_id": job_id, "error": f"{type(exc).__name__}: {exc}"})
                finally:
                    close_fn = getattr(gen, "close", None)
                    if callable(close_fn):
                        try:
                            close_fn()
                        except Exception:  # noqa: BLE001
                            pass
                    with cancels_lock:
                        active_cancels.pop(job_id, None)

            # Single I/O thread owns all SSLSocket reads + writes (OpenSSL SSL* is not thread-safe for concurrent read/write)
            while not self._stop.is_set():
                # 1. Drain any outbound job deltas/errors queued by worker threads (dropping cancelled jobs)
                while True:
                    try:
                        item = out_q.get_nowait()
                    except queue.Empty:
                        break
                    item_jid = str(item.get("job_id") or "")
                    if item_jid and item_jid in self.cancelled_jobs:
                        continue
                    ws.send_json(item)

                now = time.monotonic()
                if now - last_rx >= self.read_timeout:
                    raise TimeoutError(f"worker keepalive pong timeout ({int(now - last_rx)}s)")
                if now - last_ping >= self.heartbeat_interval:
                    ping_msg: dict[str, Any] = {"type": "ping", "ts": int(time.time())}
                    hb_node = self._collect_node_meta()
                    if hb_node is not None:
                        ping_msg["node"] = hb_node
                    ws.send_json(ping_msg)
                    last_ping = now

                pending_fn = getattr(ws.sock, "pending", None)
                has_buffered = bool(callable(pending_fn) and pending_fn() > 0)
                if not has_buffered:
                    rdy, _, _ = select.select([ws.sock], [], [], 0.05)
                    if not rdy:
                        continue

                msg = ws.recv_json()
                last_rx = time.monotonic()
                if not isinstance(msg, dict):
                    continue
                mtype = str(msg.get("type") or "")
                if mtype in ("pong", "heartbeat_ack"):
                    continue
                if mtype == "ping":
                    upd_node = msg.get("node")
                    if upd_node is None and isinstance(msg.get("meta"), dict):
                        upd_node = msg["meta"].get("node")
                    if upd_node is not None:
                        clean = sanitize_node_metadata(upd_node)
                        if clean is not None:
                            with self._lock:
                                cw.node_meta = clean
                    ws.send_json({"type": "pong", "ts": int(time.time())})
                    continue
                if mtype in ("node_heartbeat", "heartbeat"):
                    raw_hb = msg.get("node") if isinstance(msg.get("node"), dict) else msg.get("meta")
                    clean = sanitize_node_metadata(raw_hb)
                    if clean is not None:
                        with self._lock:
                            cw.node_meta = clean
                    ws.send_json({"type": "heartbeat_ack", "ts": int(time.time()), "accepted": clean is not None})
                    continue
                if mtype == "cancel":
                    cjid = str(msg.get("job_id") or "")
                    if cjid:
                        self.cancelled_jobs.add(cjid)
                        with cancels_lock:
                            ev_c = active_cancels.get(cjid)
                        if ev_c is not None:
                            ev_c.set()
                    continue
                if mtype != "infer":
                    continue
                jid = str(msg.get("job_id") or "")
                cancel_ev = threading.Event()
                with cancels_lock:
                    active_cancels[jid] = cancel_ev
                threading.Thread(target=_run_job, args=(msg, jid, cancel_ev), daemon=True).start()
        except (WebSocketClosed, OSError):
            pass
        finally:
            self._out_q = None
            with cancels_lock:
                for ev_c in active_cancels.values():
                    ev_c.set()
                active_cancels.clear()
            ws.close()
            self._ws = None
            self._emit_status("disconnected", {"worker_id": self.worker_id})

    def stop(self) -> None:
        self._stop.set()
        if self._ws is not None:
            self._ws.close()

    def serve_forever(self, *, reconnect_delay: float = 2.0, max_delay: float = 15.0) -> None:
        delay = max(0.5, float(reconnect_delay))
        while not self._stop.is_set():
            try:
                self.run_once()
                delay = max(0.5, float(reconnect_delay))
            except Exception as exc:  # noqa: BLE001
                if self._stop.is_set():
                    break
                sys.stderr.write(f"[qwencoin-worker] reconnect in {delay:.1f}s ({type(exc).__name__}: {exc})\n")
                sys.stderr.flush()
            if self._stop.wait(delay):
                break
            delay = min(max_delay, delay * 1.5)
