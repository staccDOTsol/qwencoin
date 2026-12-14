"""Unified `qwencoin join`: one-command hardware auto-size, preflight doctor, NAT-resilient
peer bootstrap (`/v1/peers` clearnet + Tor fallback), local inference supervision, outbound
WS gateway bridge, and live node heartbeat."""
from __future__ import annotations

import json
import os
import signal
import socket
import sys
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Any

from . import bridge as qb
from . import hardware as hw_mod
from . import node_doctor as nd
from . import seed_resilience as sr
from .supervisor import QwencoinSupervisor, find_llama_server_binary


def derive_gateway_ws_url(aichat_url: str) -> str:
    raw = str(aichat_url or nd.DEFAULT_AICHAT_URL).strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme in ("ws", "wss"):
        path = parsed.path if parsed.path and parsed.path != "/" else "/v1/workers/connect"
        return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, path, "", parsed.query, ""))
    ws_scheme = "ws" if parsed.scheme == "http" else "wss"
    netloc = parsed.netloc or raw
    return f"{ws_scheme}://{netloc}/v1/workers/connect"


def select_best_fit_model(
    hw: hw_mod.HardwareProfile,
    *,
    requested_repo: str | None = None,
    include_leanify: bool = False,
    force: bool = False,
    auto_fit_disk: bool = True,
    reusable_local: bool = False,
) -> tuple[hw_mod.ModelTierSpec, dict[str, Any], str | None]:
    """Select best-fit staccs/* model for host RAM/GPU/disk, falling back to smaller tier on tight disk."""
    spec = hw_mod.select_model_for_hardware(hw, requested_repo=requested_repo)
    pf = hw_mod.preflight_check(hw, spec, include_leanify=include_leanify, force=force)
    note: str | None = None

    if not pf["ok"] and not requested_repo and auto_fit_disk and not reusable_local:
        # Walk HERO_TIERS largest -> smallest for a tier that fits both RAM and free disk
        for cand in reversed(hw_mod.HERO_TIERS):
            if cand.repo_id == spec.repo_id:
                continue
            if hw.total_ram_gib < cand.min_ram_gb:
                continue
            cand_pf = hw_mod.preflight_check(hw, cand, include_leanify=include_leanify, force=False)
            if cand_pf["ok"]:
                note = (
                    f"Auto-fitted from {spec.repo_id} to {cand.repo_id} "
                    f"(free_disk={hw.free_disk_gib:.1f} GiB)"
                )
                spec = cand
                pf = cand_pf
                break

    if not pf["ok"] and reusable_local:
        # Already have live local inference upstream or cached GGUF -> no multi-GB redownload needed
        non_disk_errors = [e for e in (pf.get("errors") or []) if "free disk" not in e.lower()]
        if not non_disk_errors:
            pf = dict(pf)
            pf["ok"] = True
            pf["reused_local"] = True
            pf["warnings"] = list(pf.get("warnings") or []) + list(pf.get("errors") or [])
            pf["errors"] = []
            note = note or "Reusing local GGUF/upstream (0 GiB redownload)"

    return spec, pf, note


def bootstrap_peers_from_gateway(
    *,
    aichat_url: str = nd.DEFAULT_AICHAT_URL,
    seeds_file: Path | None = None,
    onion_seeds_file: Path | None = None,
    extra_seeds: list[str] | None = None,
    offline: bool = False,
    timeout: float = 2.0,
) -> dict[str, Any]:
    """Bootstrap clearnet + Tor v3 .onion peers from `/v1/peers` with NAT-resilient fallback."""
    def_sf, def_osf = nd._default_repo_seed_paths()
    loaded = sr.load_seeds_from_files(
        seeds_file=seeds_file if seeds_file is not None else def_sf,
        onion_seeds_file=onion_seeds_file if onion_seeds_file is not None else def_osf,
        extra_clearnet=extra_seeds or [],
    )
    base = aichat_url.rstrip("/")
    gw_peers: dict[str, Any] | None = None
    bootstrap_extra: dict[str, Any] | None = None

    all_clearnet = list(loaded["clearnet"])
    all_onions = list(loaded["onion"])

    if not offline:
        gw_peers = nd._probe_gateway_peers_fast(base, timeout=min(timeout, 2.0))
        if gw_peers.get("ok"):
            for ep in list(gw_peers.get("clearnet_seeds") or []) + list(gw_peers.get("active_peers") or []):
                if isinstance(ep, str) and sr.parse_host_port(ep) and ep not in all_clearnet:
                    all_clearnet.append(ep)
            for o in gw_peers.get("onion_seeds") or []:
                if isinstance(o, str):
                    norm = sr.normalize_onion_seed(o)
                    if norm and norm not in all_onions:
                        all_onions.append(norm)
        else:
            # Fallback to status + transport HTTP bootstrap when /v1/peers is unavailable
            bootstrap_extra = sr.fetch_http_bootstrap(
                status_url=f"{base}/graph/status.json",
                transport_url=f"{base}/api/v1/transport",
                peers_url=None,
                hf_seeds_url=None,
                timeout=min(timeout, 2.0),
            )

    nat = sr.detect_nat_and_upnp(check_upnp=False)
    tor_info = sr.probe_local_tor(timeout=min(timeout, 0.5))
    audit = sr.audit_seeds(
        clearnet_seeds=all_clearnet,
        onion_seeds=all_onions,
        bootstrap=bootstrap_extra,
        tor_info=tor_info,
        timeout=min(timeout, 1.2),
    )
    bundle = sr.generate_peer_boost_bundle(audit, nat)

    if audit["healthy_clearnet_count"] > 0:
        strategy = "clearnet+tor" if audit["valid_onion_count"] > 0 else "clearnet"
    elif audit["valid_onion_count"] > 0 and tor_info.get("tor_socks5_ready"):
        strategy = "tor_fallback"
    else:
        strategy = "outbound_ws_mesh_only"

    return {
        "ok": bool(audit["ok"] or (gw_peers and gw_peers.get("ok"))),
        "p2p_seed_ok": bool(audit["ok"]),
        "strategy": strategy,
        "behind_nat": bool(nat["behind_nat"]),
        "nat": nat,
        "tor": tor_info,
        "tor_ready": bool(tor_info.get("tor_socks5_ready")),
        "peers_endpoint": gw_peers,
        "audit": audit,
        "recommended_clearnet_seeds": list(audit["recommended_clearnet_seeds"]),
        "recommended_onion_seeds": list(audit["recommended_onion_seeds"]),
        "bundle": bundle,
    }


def _resolve_worker_identity(
    *,
    key_file: Path | None,
    ephemeral: bool,
    dry_run: bool,
) -> tuple[str | None, str, str]:
    """Return `(seckey_hex_or_none, pubkey_hex, key_source)` without ever printing seckey."""
    from tools.hosted_gateway.worker_auth import derive_pubkey_hex, generate_seckey_hex

    if ephemeral:
        sec = generate_seckey_hex()
        return sec, derive_pubkey_hex(sec), "ephemeral"
    kp = (key_file or (Path.home() / ".config" / "qwencoin" / "worker.key")).expanduser()
    if kp.is_file():
        sec = kp.read_text(encoding="utf-8").strip()
        if len(sec) == 64:
            return sec, derive_pubkey_hex(sec), str(kp)
    if dry_run:
        return None, "(will_generate_on_start)", str(kp)
    meta = qb.ensure_worker_keyfile(kp)
    sec = kp.read_text(encoding="utf-8").strip()
    return sec, str(meta["pubkey"]), str(kp)


class QwencoinJoinSupervisor:
    """Supervises local inference + NAT-resilient outbound WS gateway bridge + live node heartbeat."""

    def __init__(
        self,
        *,
        repo_id: str | None = None,
        host: str = "127.0.0.1",
        port: int = 8089,
        internal_llama_port: int = 18090,
        upstream_url: str | None = None,
        llama_bin: str | None = None,
        model_path: str | None = None,
        aichat_url: str = nd.DEFAULT_AICHAT_URL,
        gateway_ws_url: str | None = None,
        local_node_rpc_url: str = nd.DEFAULT_LOCAL_NODE_RPC,
        worker_id: str | None = None,
        max_concurrent: int = 2,
        auth_token: str | None = None,
        bip340_key_file: Path | None = None,
        state_dir: Path | None = None,
        seeds_file: Path | None = None,
        onion_seeds_file: Path | None = None,
        include_leanify: bool = False,
        force: bool = False,
        offline: bool = False,
        no_gateway: bool = False,
        ephemeral_test_key: bool = False,
        heartbeat_interval: float = 15.0,
        timeout: float = 1.6,
        hw_override: hw_mod.HardwareProfile | None = None,
        home_dir: Path | None = None,
        quiet: bool = False,
    ) -> None:
        self.repo_id = repo_id
        self.host = host
        self.port = int(port)
        self.internal_llama_port = int(internal_llama_port)
        self.explicit_upstream_url = upstream_url
        self.llama_bin = llama_bin
        self.model_path = model_path
        self.aichat_url = aichat_url.rstrip("/")
        self.gateway_ws_url = (gateway_ws_url or "").strip() or derive_gateway_ws_url(self.aichat_url)
        self.local_node_rpc_url = local_node_rpc_url
        self.worker_id = (worker_id or "").strip() or f"join-{socket.gethostname()}-{os.getpid()}"
        self.max_concurrent = max(1, int(max_concurrent))
        self.auth_token = (auth_token or "").strip() or None
        self.state_dir = (state_dir or ((home_dir or Path.home()) / ".config" / "qwencoin")).expanduser()
        self.bip340_key_file = bip340_key_file or (self.state_dir / "worker.key")
        self.seeds_file = seeds_file
        self.onion_seeds_file = onion_seeds_file
        self.include_leanify = include_leanify
        self.force = force
        self.offline = offline
        self.no_gateway = no_gateway or offline
        self.ephemeral_test_key = ephemeral_test_key
        self.heartbeat_interval = max(1.0, float(heartbeat_interval))
        self.timeout = float(timeout)
        self.hw_override = hw_override
        self.home_dir = home_dir
        self.quiet = quiet

        self._lock = threading.Lock()
        self._stop_ev = threading.Event()
        self._inference_sup: QwencoinSupervisor | None = None
        self._worker_client: Any = None
        self._worker_thread: threading.Thread | None = None
        self._heartbeat_thread: threading.Thread | None = None
        self._plan_cache: dict[str, Any] | None = None
        self._bridge_state: str = "disabled" if self.no_gateway else "idle"
        self._bridge_detail: dict[str, Any] = {}
        self._local_node_state: dict[str, Any] = {
            "reachable": False,
            "status": "not_running",
            "height": None,
            "peers": None,
            "tip": "",
        }
        self._peer_conf_path: str | None = None
        self._pubkey: str = ""
        self._started_at: float | None = None

    def plan(self, *, dry_run: bool = True) -> dict[str, Any]:
        """Compute complete join plan: hardware fit, fast doctor, peer bootstrap, and bridge config."""
        hw = self.hw_override or hw_mod.detect_hardware(cache_dir=self.state_dir / "cache")
        doctor = nd.run_fast_doctor(
            repo_id=self.repo_id,
            home_dir=self.home_dir,
            aichat_url=self.aichat_url,
            seeds_file=self.seeds_file,
            onion_seeds_file=self.onion_seeds_file,
            local_node_rpc_url=self.local_node_rpc_url,
            offline=self.offline,
            budget_s=min(max(self.timeout, 0.5), 1.8),
            timeout=min(self.timeout, 0.9),
            hw_override=hw,
        )

        detected_upstream = doctor["checks"]["local_inference"].get("recommended_upstream")
        effective_upstream = self.explicit_upstream_url or detected_upstream
        reusable_local = bool(effective_upstream) or int(doctor["checks"]["model"].get("cached_staccs_models") or 0) > 0

        spec, pf, fit_note = select_best_fit_model(
            hw,
            requested_repo=self.repo_id,
            include_leanify=self.include_leanify,
            force=self.force,
            auto_fit_disk=True,
            reusable_local=reusable_local,
        )

        peer_boot = bootstrap_peers_from_gateway(
            aichat_url=self.aichat_url,
            seeds_file=self.seeds_file,
            onion_seeds_file=self.onion_seeds_file,
            offline=self.offline,
            timeout=min(self.timeout, 1.5),
        )

        # Check local binary availability when launching llama-server directly
        resolved_bin = find_llama_server_binary(self.llama_bin)
        inference_ready = bool(effective_upstream or resolved_bin)
        errors = list(pf.get("errors") or [])
        fix_commands = [
            fc for fc in (doctor.get("fix_commands") or [])
            if not (pf["ok"] and fc.get("check") == "model")
        ]
        if not inference_ready:
            msg = "No live local inference upstream and llama-server binary not found on PATH."
            errors.append(msg)
            fix_commands.append(
                {
                    "check": "binary",
                    "severity": "error",
                    "reason": msg,
                    "command": nd._install_hint_for("llama-server", hw.os_name),
                }
            )

        _sec, pubkey, key_src = _resolve_worker_identity(
            key_file=self.bip340_key_file,
            ephemeral=self.ephemeral_test_key,
            dry_run=dry_run,
        )
        self._pubkey = pubkey

        ln_chk = doctor["checks"]["local_node"]
        self._local_node_state = {
            "reachable": bool(ln_chk.get("ok")),
            "status": str(ln_chk.get("status") or "not_running"),
            "height": ln_chk.get("height"),
            "peers": ln_chk.get("peers"),
            "tip": str(ln_chk.get("tip") or ""),
        }

        sup_preview = QwencoinSupervisor(
            repo_id=spec.repo_id,
            host=self.host,
            port=self.port,
            internal_llama_port=self.internal_llama_port,
            upstream_url=effective_upstream,
            llama_bin=self.llama_bin,
            model_path=self.model_path,
            include_leanify=self.include_leanify,
            force=self.force or reusable_local,
            ephemeral_test_key=self.ephemeral_test_key,
            hw_override=hw,
            db_path=self.state_dir / "runner.db",
        )
        sup_plan = sup_preview.plan()

        peers_dir = self.state_dir / "peers"
        ok = bool(pf["ok"] and inference_ready)
        plan = {
            "ok": ok,
            "mode": "unified_join",
            "hardware": hw.to_dict(),
            "selected_model": spec.to_dict(),
            "fit_note": fit_note,
            "preflight": pf,
            "doctor": doctor,
            "peer_bootstrap": {
                "ok": peer_boot["ok"],
                "p2p_seed_ok": peer_boot["p2p_seed_ok"],
                "strategy": peer_boot["strategy"],
                "behind_nat": peer_boot["behind_nat"],
                "recommended_clearnet_seeds": peer_boot["recommended_clearnet_seeds"],
                "recommended_onion_seeds": peer_boot["recommended_onion_seeds"],
                "tor_ready": peer_boot["tor_ready"],
                "peer_config_dir": str(peers_dir),
                "peer_config_files": sorted(peer_boot["bundle"].keys()),
                "gateway_mesh_nodes_count": int((peer_boot.get("peers_endpoint") or {}).get("mesh_nodes_count") or 0),
            },
            "local_inference": {
                "ready": inference_ready,
                "reuse_mode": "live_upstream" if effective_upstream else ("cached_gguf" if reusable_local else "hf_pull"),
                "listen_url": sup_plan["listen_url"],
                "openai_base_url": sup_plan["openai_base_url"],
                "upstream_url": sup_plan["upstream_url"],
                "llama_cmd": sup_plan["llama_cmd"],
            },
            "gateway_bridge": {
                "enabled": not self.no_gateway,
                "gateway_ws_url": self.gateway_ws_url,
                "aichat_url": self.aichat_url,
                "worker_id": self.worker_id,
                "models": [spec.repo_id],
                "pubkey": pubkey,
                "key_source": key_src,
                "auth_mode": "bip340+bearer" if self.auth_token else "bip340",
                "state": self._bridge_state,
            },
            "local_node": dict(self._local_node_state),
            "errors": errors,
            "fix_commands": fix_commands,
            "_peer_bundle": peer_boot["bundle"],
            "_effective_upstream": effective_upstream,
        }
        self._plan_cache = plan
        return plan

    def _build_node_meta(self) -> dict[str, Any]:
        plan = self._plan_cache or {}
        hw = plan.get("hardware") or {}
        pb = plan.get("peer_bootstrap") or {}
        with self._lock:
            ln = dict(self._local_node_state)
        local_ok = bool(ln.get("reachable"))
        meta: dict[str, Any] = {
            "behind_nat": bool(pb.get("behind_nat", True)),
            "local_node_reachable": local_ok,
            "node_status": str(ln.get("status") or ("running" if local_ok else "inference_only")),
            "height": ln.get("height") if local_ok else None,
            "tip": str(ln.get("tip") or "") if local_ok else "",
            "p2p_peers": ln.get("peers") if local_ok else None,
            "tor_ready": bool(pb.get("tor_ready", False)),
            "version": "qwencoin-join/0.3.1",
            "hardware": {
                "os": str(hw.get("os_name") or ""),
                "arch": str(hw.get("arch") or ""),
                "ram_gib": hw.get("total_ram_gib"),
                "gpu": str(hw.get("gpu_name") or ""),
            },
        }
        return meta

    def status_snapshot(self) -> dict[str, Any]:
        plan = self._plan_cache or {}
        with self._lock:
            b_state = self._bridge_state
            b_detail = dict(self._bridge_detail)
            ln = dict(self._local_node_state)
        sup_port = self._inference_sup.port if self._inference_sup is not None else self.port
        return {
            "ok": bool(self._inference_sup is not None or plan.get("ok")),
            "uptime_s": int(max(0.0, time.monotonic() - self._started_at)) if self._started_at else 0,
            "model": (plan.get("selected_model") or {}).get("repo_id"),
            "quant": (plan.get("selected_model") or {}).get("quant"),
            "hardware": plan.get("hardware") or {},
            "local_api": {
                "running": self._inference_sup is not None,
                "openai_base_url": f"http://{self.host}:{sup_port}/v1",
                "port": sup_port,
            },
            "gateway_bridge": {
                "enabled": not self.no_gateway,
                "gateway_ws_url": self.gateway_ws_url,
                "worker_id": self.worker_id,
                "pubkey": self._pubkey,
                "state": b_state,
                "detail": b_detail,
            },
            "network": {
                "behind_nat": bool((plan.get("peer_bootstrap") or {}).get("behind_nat", True)),
                "strategy": (plan.get("peer_bootstrap") or {}).get("strategy", "unknown"),
                "clearnet_seeds": len((plan.get("peer_bootstrap") or {}).get("recommended_clearnet_seeds") or []),
                "onion_seeds": len((plan.get("peer_bootstrap") or {}).get("recommended_onion_seeds") or []),
                "tor_ready": bool((plan.get("peer_bootstrap") or {}).get("tor_ready", False)),
                "peer_conf": self._peer_conf_path,
            },
            "local_node": ln,
        }

    def start(self, *, background: bool = False) -> dict[str, Any]:
        """Execute unified join: write peer-boost config, start local inference, gateway bridge, and heartbeat."""
        plan = self.plan(dry_run=False)
        if not plan["ok"]:
            raise RuntimeError("Join preflight failed: " + "; ".join(plan.get("errors") or ["preflight failed"]))

        # 1. Write NAT-resilient peer-boost bundle
        peers_dir = self.state_dir / "peers"
        peers_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in (plan.get("_peer_bundle") or {}).items():
            (peers_dir / fname).write_text(content, encoding="utf-8")
        self._peer_conf_path = str(peers_dir / "qwencoin.peer-boost.conf")

        # 2. Start supervised local inference server
        hw = hw_mod.HardwareProfile(**plan["hardware"])
        sel = plan["selected_model"]
        effective_upstream = plan.get("_effective_upstream")
        self._inference_sup = QwencoinSupervisor(
            repo_id=sel["repo_id"],
            host=self.host,
            port=self.port,
            internal_llama_port=self.internal_llama_port,
            upstream_url=effective_upstream,
            llama_bin=self.llama_bin,
            model_path=self.model_path,
            include_leanify=self.include_leanify,
            force=True,
            ephemeral_test_key=self.ephemeral_test_key,
            hw_override=hw,
            db_path=self.state_dir / "runner.db",
        )
        self._inference_sup.start(background=True)
        self.port = self._inference_sup.port
        self._started_at = time.monotonic()

        # 3. Start outbound NAT-resilient WS gateway bridge (if enabled)
        if not self.no_gateway:
            from tools.hosted_gateway.worker_pool import OutboundWorkerClient, WorkerPool

            sec_hex, pubkey, _src = _resolve_worker_identity(
                key_file=self.bip340_key_file,
                ephemeral=self.ephemeral_test_key,
                dry_run=False,
            )
            self._pubkey = pubkey
            local_base = f"http://{self.host}:{self.port}"
            pool_helper = WorkerPool()
            model_id = sel["repo_id"]

            def _infer_fn(job_msg: dict[str, Any]) -> Any:
                return pool_helper._iter_http_upstream(
                    local_base,
                    model_id=str(job_msg.get("model") or model_id),
                    messages=list(job_msg.get("messages") or []),
                    max_tokens=int(job_msg.get("max_tokens") or 512),
                    temperature=job_msg.get("temperature"),
                    enable_thinking=job_msg.get("enable_thinking"),
                    tools=job_msg.get("tools"),
                    timeout=180.0,
                )

            def _on_status(st: str, detail: dict[str, Any]) -> None:
                with self._lock:
                    self._bridge_state = st
                    self._bridge_detail = detail

            self._worker_client = OutboundWorkerClient(
                self.gateway_ws_url,
                worker_id=self.worker_id,
                models=[model_id],
                infer_fn=_infer_fn,
                max_concurrent=self.max_concurrent,
                auth_token=self.auth_token,
                bip340_seckey_hex=sec_hex,
                heartbeat_interval=self.heartbeat_interval,
                meta={"role": "unified_join", "aichat_url": self.aichat_url},
                node_meta_fn=self._build_node_meta,
                on_status=_on_status,
            )

            def _run_bridge() -> None:
                delay = 2.0
                while not self._stop_ev.is_set():
                    try:
                        self._worker_client.run_once()
                        delay = 2.0
                    except Exception as exc:  # noqa: BLE001
                        if self._stop_ev.is_set():
                            break
                        err_s = str(exc)
                        if "401" in err_s or "403" in err_s:
                            _on_status(
                                "auth_pending",
                                {
                                    "error": err_s,
                                    "pubkey": self._pubkey,
                                    "hint": "Gateway requires allowlisted BIP-340 pubkey or QWEN_WORKER_TOKEN; local API stays live.",
                                },
                            )
                            delay = min(30.0, max(delay * 2.0, 10.0))
                        else:
                            _on_status("reconnecting", {"error": err_s})
                            delay = min(15.0, delay * 1.5)
                    if self._stop_ev.wait(delay):
                        break

            self._worker_thread = threading.Thread(target=_run_bridge, daemon=True, name="qwencoin-join-bridge")
            self._worker_thread.start()

        # 4. Start periodic local node RPC heartbeat loop
        def _heartbeat_loop() -> None:
            while not self._stop_ev.wait(self.heartbeat_interval):
                ln = nd.probe_local_node_rpc(self.local_node_rpc_url, timeout=0.6)
                with self._lock:
                    self._local_node_state = {
                        "reachable": bool(ln.get("reachable")),
                        "status": str(ln.get("status") or "not_running"),
                        "height": ln.get("height"),
                        "peers": ln.get("peers"),
                        "tip": str(ln.get("tip") or ""),
                    }
                if self._worker_client is not None:
                    self._worker_client.push_node_heartbeat(self._build_node_meta())

        self._heartbeat_thread = threading.Thread(target=_heartbeat_loop, daemon=True, name="qwencoin-join-heartbeat")
        self._heartbeat_thread.start()

        if not self.quiet:
            print(format_join_summary(self.status_snapshot(), plan=plan), flush=True)

        if background:
            return self.status_snapshot()

        def _handle_sig(_signum: int, _frame: Any) -> None:
            self.stop()

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)
        try:
            while not self._stop_ev.wait(1.0):
                pass
        finally:
            self.stop()
        return self.status_snapshot()

    def stop(self) -> None:
        self._stop_ev.set()
        if self._worker_client is not None:
            try:
                self._worker_client.stop()
            except Exception:  # noqa: BLE001
                pass
            self._worker_client = None
        if self._inference_sup is not None:
            try:
                self._inference_sup.stop()
            except Exception:  # noqa: BLE001
                pass
            self._inference_sup = None


def format_join_summary(status: dict[str, Any], *, plan: dict[str, Any] | None = None, dry_run: bool = False) -> str:
    """Compact, scannable live status summary for `qwencoin join`."""
    hdr = "=== Qwencoin Unified Join (DRY-RUN) ===" if dry_run else "=== Qwencoin Unified Join (LIVE) ==="
    if dry_run and plan is not None:
        hw = plan["hardware"]
        sel = plan["selected_model"]
        pb = plan["peer_bootstrap"]
        li = plan["local_inference"]
        gb = plan["gateway_bridge"]
        ln = plan["local_node"]
        pub_s = str(gb.get("pubkey") or "")
        pub_disp = pub_s[:16] + "..." if len(pub_s) > 16 else pub_s
        lines = [
            hdr,
            f"  Ready:     {'YES' if plan['ok'] else 'BLOCKED'} | doctor={plan['doctor']['summary']['passed']}/{plan['doctor']['summary']['total']} ({plan['doctor']['elapsed_ms']}ms)",
            f"  Model:     {sel['repo_id']}:{sel['quant'] or 'default'} ({sel['gguf_size_gib']} GiB) | {hw['total_ram_gib']} GiB RAM / {hw['gpu_name']}",
            f"  Local API: {li['openai_base_url']} (mode={li['reuse_mode']}, upstream={li['upstream_url']})",
            f"  Gateway:   {gb['gateway_ws_url']} [{'ENABLED' if gb['enabled'] else 'OFF'}] pubkey={pub_disp}",
            f"  Peers:     strategy={pb['strategy']} | nat={pb['behind_nat']} | seeds={len(pb['recommended_clearnet_seeds'])} clearnet, {len(pb['recommended_onion_seeds'])} onion (tor={pb['tor_ready']})",
            f"  Node RPC:  {ln['status']} (height={ln['height']}, peers={ln['peers']})",
        ]
        if plan.get("fit_note"):
            lines.append(f"  Note:      {plan['fit_note']}")
        if plan.get("fix_commands"):
            lines.append("  Fixes:")
            for fc in plan["fix_commands"]:
                lines.append(f"    [{fc['check']}] $ {fc['command']}")
        return "\n".join(lines)

    hw = status.get("hardware") or {}
    api = status.get("local_api") or {}
    gb = status.get("gateway_bridge") or {}
    net = status.get("network") or {}
    ln = status.get("local_node") or {}
    pub_s = str(gb.get("pubkey") or "")
    pub_disp = pub_s[:16] + "..." if len(pub_s) > 16 else pub_s
    gw_badge = str(gb.get("state") or "idle").upper() if gb.get("enabled") else "OFFLINE"
    lines = [
        hdr,
        f"  Model:     {status.get('model')}:{status.get('quant') or 'default'} | {hw.get('total_ram_gib')} GiB RAM / {hw.get('gpu_name')}",
        f"  Local API: {api.get('openai_base_url')} [{'UP' if api.get('running') else 'DOWN'}]",
        f"  Gateway:   {gb.get('gateway_ws_url')} [{gw_badge}] worker_id={gb.get('worker_id')} pubkey={pub_disp}",
        f"  Network:   nat={net.get('behind_nat')} | strategy={net.get('strategy')} | seeds={net.get('clearnet_seeds')} clearnet, {net.get('onion_seeds')} onion (tor={net.get('tor_ready')})",
        f"  Node RPC:  {ln.get('status')} (height={ln.get('height')}, peers={ln.get('peers')})",
    ]
    if net.get("peer_conf"):
        lines.append(f"  Peer Conf: {net['peer_conf']}")
    return "\n".join(lines)


def public_plan_dict(plan: dict[str, Any]) -> dict[str, Any]:
    """Return JSON-safe plan dict without internal underscore keys."""
    return {k: v for k, v in plan.items() if not k.startswith("_")}
