#!/usr/bin/env python3
"""Preflight Node Doctor & 15-Second Live Confirmation Readout (`fixes/node_doctor.py`).

Pure Python 3 stdlib diagnostic & live confirmation engine invoked by `run_v2.sh --doctor`
or standalone. Verifies every link in the HF-GGUF-to-Qwencoin-Node conversion pipeline:
  1. Host toolchain & hardware preflight (OS/arch, Python >= 3.10, free disk, curl/wget/git/uv/llama-server/ollama/tor).
  2. Already-downloaded `staccs/*` GGUF/MLX local cache scan (`qwencoin_bridge.scan_local_models`).
  3. Live local inference servers (Ollama :11434, LM Studio :1234, llama-server :8080, proxy :8787, runner :8089).
  4. Multi-seed TCP + Tor + HTTPS bootstrap health (`seed_resilience.audit_seeds` + `fetch_http_bootstrap`).
  5. Live `aichat.fyi` gateway health & BIP-340 worker allowlist check.
  6. Local Qwencoin L1 RPC probe (`127.0.0.1:8732` `getblockchaininfo` / `getconnectioncount`) if running.
  7. Bounded 15-second live confirmation readout showing chain height, peer count, active seeds,
     local model reuse, and worker pool status.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import platform
import shutil
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

try:
    from . import bridge as qb
    from . import hardware as hw_mod
    from . import seed_resilience as sr
except ImportError:
    HERE = Path(__file__).resolve().parent
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import bridge as qb  # type: ignore[no-redef]
    import hardware as hw_mod  # type: ignore[no-redef]
    import seed_resilience as sr  # type: ignore[no-redef]

DEFAULT_AICHAT_URL = "https://aichat.fyi"
DEFAULT_LOCAL_NODE_RPC = "http://127.0.0.1:8732"


def check_host_toolchain(*, check_dir: Path | None = None) -> dict[str, Any]:
    """Inspect OS, arch, Python version, free disk GiB, and relevant CLI binaries."""
    target_dir = check_dir or Path.home()
    try:
        du = shutil.disk_usage(str(target_dir))
        free_gib = round(du.free / (1024 ** 3), 2)
    except OSError:
        free_gib = 0.0

    bins = {}
    for tool in ("curl", "wget", "git", "uv", "uvx", "python3", "llama-server", "ollama", "tor", "qwencoind"):
        bins[tool] = shutil.which(tool) is not None

    py_ok = sys.version_info >= (3, 10)
    http_client_ok = bins["curl"] or bins["wget"] or py_ok
    warnings: list[str] = []
    if not py_ok:
        warnings.append(f"Python {platform.python_version()} < 3.10")
    if not bins["git"]:
        warnings.append("git not found on PATH; run_v2.sh will use tarball fallback instead of git+https")
    if not bins["llama-server"] and not bins["ollama"]:
        warnings.append("neither llama-server nor ollama found on PATH; attach LM Studio :1234 or install llama.cpp/ollama")
    if not bins["tor"]:
        warnings.append("tor binary not found on PATH; Tor v3 .onion seeds require local Tor SOCKS5")

    return {
        "ok": py_ok and http_client_ok,
        "os": platform.system().lower(),
        "arch": platform.machine().lower(),
        "python_version": platform.python_version(),
        "python_ok": py_ok,
        "free_disk_gib": free_gib,
        "binaries": bins,
        "warnings": warnings,
    }


def probe_local_node_rpc(rpc_url: str = DEFAULT_LOCAL_NODE_RPC, *, timeout: float = 1.0) -> dict[str, Any]:
    """Read-only probe of local Qwencoin L1 JSON-RPC (no wallet calls, no secrets)."""
    out: dict[str, Any] = {
        "reachable": False,
        "rpc_url": rpc_url,
        "height": None,
        "peers": None,
        "tip": None,
        "status": "not_running",
    }
    payload = json.dumps({"jsonrpc": "1.0", "id": "doctor", "method": "getblockchaininfo", "params": []}).encode("utf-8")
    req = urllib.request.Request(rpc_url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
            res = obj.get("result") if isinstance(obj, dict) else None
            if isinstance(res, dict):
                out["reachable"] = True
                out["height"] = int(res.get("blocks") or 0)
                out["tip"] = str(res.get("bestblockhash") or "")
                out["status"] = "running"
    except urllib.error.HTTPError as exc:
        if exc.code == 401:
            out["reachable"] = True
            out["status"] = "running_auth_required"
        else:
            out["status"] = f"http_{exc.code}"
        return out
    except Exception:
        return out

    # Query peer count separately if unauthenticated / cookie-less mock RPC replied
    p_payload = json.dumps({"jsonrpc": "1.0", "id": "doctor_peers", "method": "getconnectioncount", "params": []}).encode("utf-8")
    p_req = urllib.request.Request(rpc_url, data=p_payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(p_req, timeout=timeout) as resp:
            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
            if isinstance(obj, dict) and isinstance(obj.get("result"), int):
                out["peers"] = int(obj["result"])
    except Exception:
        pass
    return out


def run_node_doctor(
    *,
    home_dir: Path | None = None,
    aichat_url: str = DEFAULT_AICHAT_URL,
    seeds_file: Path | None = None,
    onion_seeds_file: Path | None = None,
    extra_seeds: list[str] | None = None,
    ollama_url: str = "http://127.0.0.1:11434",
    lmstudio_url: str = "http://127.0.0.1:1234",
    llama_url: str = "http://127.0.0.1:8080",
    proxy_url: str = "http://127.0.0.1:8787",
    runner_url: str = "http://127.0.0.1:8089",
    local_node_rpc_url: str = DEFAULT_LOCAL_NODE_RPC,
    hf_seeds_url: str | None = sr.DEFAULT_HF_SEEDS_URL,
    offline: bool = False,
    confirm_seconds: float = 0.0,
    timeout: float = 3.0,
) -> dict[str, Any]:
    """Run full preflight + live confirmation check across local caches, backends, seeds, and gateway."""
    t0 = time.monotonic()
    base = aichat_url.rstrip("/")

    toolchain = check_host_toolchain(check_dir=home_dir)
    cache_scan = qb.scan_local_models(home_dir=home_dir, only_staccs=False)
    local_eps = qb.probe_local_endpoints(
        ollama_url=ollama_url,
        lmstudio_url=lmstudio_url,
        llama_url=llama_url,
        proxy_url=proxy_url,
        runner_url=runner_url,
        timeout=min(timeout, 1.5),
    )
    local_node = probe_local_node_rpc(local_node_rpc_url, timeout=min(timeout, 1.0))

    loaded_seeds = sr.load_seeds_from_files(
        seeds_file=seeds_file,
        onion_seeds_file=onion_seeds_file,
        extra_clearnet=extra_seeds or [],
    )

    bootstrap: dict[str, Any] | None = None
    gateway_health: dict[str, Any] | None = None
    if not offline:
        bootstrap = sr.fetch_http_bootstrap(
            status_url=f"{base}/graph/status.json",
            transport_url=f"{base}/api/v1/transport",
            hf_seeds_url=hf_seeds_url,
            timeout=timeout,
        )
        gateway_health = qb.probe_gateway_health(base, timeout=timeout)

    nat = sr.detect_nat_and_upnp(check_upnp=False)
    seed_audit = sr.audit_seeds(
        clearnet_seeds=loaded_seeds["clearnet"],
        onion_seeds=loaded_seeds["onion"],
        bootstrap=bootstrap,
        timeout=timeout,
    )

    # Bounded confirmation poll (e.g. up to 15s waiting for live node/gateway confirmation if requested)
    polls = 1
    if confirm_seconds > 0 and not offline:
        deadline = time.monotonic() + float(confirm_seconds)
        while time.monotonic() < deadline:
            ready_chain = bool(bootstrap and bootstrap.get("ok")) or bool(local_node.get("reachable"))
            ready_local = local_eps["alive_count"] > 0 or cache_scan["staccs_models_count"] > 0
            if ready_chain and ready_local:
                break
            time.sleep(min(0.5, max(0.05, deadline - time.monotonic())))
            polls += 1
            local_eps = qb.probe_local_endpoints(
                ollama_url=ollama_url,
                lmstudio_url=lmstudio_url,
                llama_url=llama_url,
                proxy_url=proxy_url,
                runner_url=runner_url,
                timeout=min(timeout, 1.0),
            )
            local_node = probe_local_node_rpc(local_node_rpc_url, timeout=min(timeout, 0.8))

    # Build actionable diagnosis + 15-second live confirmation readout
    findings: list[str] = []
    if seed_audit["dead_clearnet_count"] > 0:
        dead_list = ", ".join(d["address"] for d in seed_audit["dead_clearnet"])
        if seed_audit["healthy_clearnet_count"] == 0:
            findings.append(f"Clearnet SEEDS unreachable ({dead_list}); switch to Tor v3 ONION_SEEDS or updated healthy seed list.")
        else:
            ok_list = ", ".join(seed_audit["recommended_clearnet_seeds"])
            findings.append(f"Clearnet SEEDS unreachable ({dead_list}); auto-recovered via healthy seed(s) ({ok_list}).")
    if gateway_health and gateway_health.get("ok") and gateway_health.get("fail_closed"):
        findings.append(
            f"Gateway {base} enforces fail-closed BIP-340 worker allowlist ({gateway_health.get('bip340_pubkeys_count', 0)} allowlisted pubkeys)."
        )
    if cache_scan["staccs_models_count"] > 0 and local_eps["alive_count"] == 0:
        findings.append(
            f"{cache_scan['staccs_models_count']} staccs/* model(s) already cached locally ({cache_scan['staccs_cached_gib']} GiB); reuse without redownloading."
        )

    effective_height = local_node["height"] if local_node["height"] is not None else (bootstrap["height"] if bootstrap else 0)
    effective_peers = local_node["peers"] if local_node["peers"] is not None else (bootstrap["peers"] if bootstrap else 0)
    worker_status = (
        f"gateway_live ({gateway_health['ws_workers']} ws_workers, fail_closed={gateway_health['fail_closed']})"
        if (gateway_health and gateway_health.get("ok"))
        else ("offline_mode" if offline else "gateway_unreachable")
    )

    readout = {
        "chain_height": effective_height,
        "peer_count": effective_peers,
        "local_node_status": local_node["status"],
        "worker_status": worker_status,
        "local_backends_alive": local_eps["alive_count"],
        "recommended_local_upstream": local_eps["recommended_upstream"],
        "cached_staccs_models": cache_scan["staccs_models_count"],
        "cached_staccs_gib": cache_scan["staccs_cached_gib"],
        "healthy_clearnet_seeds": seed_audit["healthy_clearnet_count"],
        "dead_clearnet_seeds": seed_audit["dead_clearnet_count"],
        "discovered_onion_seeds": seed_audit["valid_onion_count"],
        "polls": polls,
        "elapsed_ms": int((time.monotonic() - t0) * 1000),
    }

    overall_ok = bool(toolchain["ok"]) and (
        offline or bool(bootstrap and bootstrap.get("ok")) or bool(local_node.get("reachable")) or local_eps["alive_count"] > 0
    )

    return {
        "ok": overall_ok,
        "readout": readout,
        "findings": findings,
        "toolchain": toolchain,
        "local_cache": cache_scan,
        "local_endpoints": local_eps,
        "local_node": local_node,
        "bootstrap": bootstrap,
        "gateway_health": gateway_health,
        "nat": nat,
        "seed_audit": seed_audit,
    }


def _default_repo_seed_paths() -> tuple[Path | None, Path | None]:
    repo_root = Path(__file__).resolve().parent.parent
    sf = repo_root / "SEEDS"
    osf = repo_root / "ONION_SEEDS"
    return (sf if sf.is_file() else None), (osf if osf.is_file() else None)


def _install_hint_for(tool: str, os_name: str) -> str:
    low = os_name.lower()
    if tool == "llama-server":
        if low == "darwin":
            return "brew install llama.cpp"
        if low.startswith("linux"):
            return "curl -fsSL https://ollama.com/install.sh | sh  # or build llama.cpp llama-server"
        return "winget install ggml.llamacpp"
    if tool == "tor":
        if low == "darwin":
            return "brew install tor && brew services start tor"
        if low.startswith("linux"):
            return "sudo apt-get install -y tor && sudo systemctl start tor"
        return "winget install TorProject.TorBrowser"
    if tool == "uv":
        return "curl -LsSf https://astral.sh/uv/install.sh | sh"
    return f"install {tool}"


def _probe_gateway_peers_fast(base_url: str, *, timeout: float = 0.8) -> dict[str, Any]:
    url = base_url.rstrip("/") + "/v1/peers"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "qwencoin-doctor/1.0"})
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            obj = json.loads(raw)
            if resp.status == 200 and isinstance(obj, dict):
                return {
                    "ok": True,
                    "http_status": resp.status,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                    "clearnet_seeds": list(obj.get("clearnet_seeds") or []),
                    "active_peers": list(obj.get("active_peers") or []),
                    "onion_seeds": list(obj.get("onion_seeds") or []),
                    "mesh_nodes_count": int(obj.get("mesh_nodes_count") or len(obj.get("mesh_nodes") or [])),
                    "live_summary": obj.get("live_summary") if isinstance(obj.get("live_summary"), dict) else {},
                    "height": obj.get("height"),
                }
            return {"ok": False, "http_status": resp.status, "latency_ms": int((time.monotonic() - t0) * 1000)}
    except urllib.error.HTTPError as exc:
        return {"ok": False, "http_status": exc.code, "latency_ms": int((time.monotonic() - t0) * 1000), "error": f"http_{exc.code}"}
    except Exception as exc:  # noqa: BLE001
        return {
            "ok": False,
            "http_status": 0,
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": f"{type(exc).__name__}: {exc}",
        }


def run_fast_doctor(
    *,
    repo_id: str | None = None,
    home_dir: Path | None = None,
    aichat_url: str = DEFAULT_AICHAT_URL,
    seeds_file: Path | None = None,
    onion_seeds_file: Path | None = None,
    extra_seeds: list[str] | None = None,
    ollama_url: str = "http://127.0.0.1:11434",
    lmstudio_url: str = "http://127.0.0.1:1234",
    llama_url: str = "http://127.0.0.1:8080",
    proxy_url: str = "http://127.0.0.1:8787",
    runner_url: str = "http://127.0.0.1:8089",
    local_node_rpc_url: str = DEFAULT_LOCAL_NODE_RPC,
    offline: bool = False,
    budget_s: float = 1.6,
    timeout: float = 0.85,
    hw_override: hw_mod.HardwareProfile | None = None,
) -> dict[str, Any]:
    """Sub-2s concurrent diagnostic verifying binary, model, seed, and gateway reachability with concrete fix commands."""
    t0 = time.monotonic()
    deadline = t0 + max(0.3, min(float(budget_s), 1.9))
    base = aichat_url.rstrip("/")
    probe_to = max(0.15, min(float(timeout), (deadline - t0) * 0.55))

    def_sf, def_osf = _default_repo_seed_paths()
    eff_sf = seeds_file if seeds_file is not None else def_sf
    eff_osf = onion_seeds_file if onion_seeds_file is not None else def_osf
    loaded_seeds = sr.load_seeds_from_files(
        seeds_file=eff_sf,
        onion_seeds_file=eff_osf,
        extra_clearnet=extra_seeds or [],
    )

    # Fast local checks (zero network wait)
    toolchain = check_host_toolchain(check_dir=home_dir)
    hw = hw_override or hw_mod.detect_hardware(cache_dir=(home_dir / ".cache" / "qwencoin") if home_dir else None)
    spec = hw_mod.select_model_for_hardware(hw, requested_repo=repo_id)
    pf = hw_mod.preflight_check(hw, spec)
    nat = sr.detect_nat_and_upnp(check_upnp=False)

    # Run all network & local socket probes concurrently under a hard wall-clock budget
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futs: dict[str, concurrent.futures.Future[Any]] = {
        "cache": pool.submit(qb.scan_local_models, home_dir=home_dir, only_staccs=False),
        "local_eps": pool.submit(
            qb.probe_local_endpoints,
            ollama_url=ollama_url,
            lmstudio_url=lmstudio_url,
            llama_url=llama_url,
            proxy_url=proxy_url,
            runner_url=runner_url,
            timeout=min(probe_to, 0.45),
        ),
        "local_node": pool.submit(probe_local_node_rpc, local_node_rpc_url, timeout=min(probe_to, 0.45)),
        "tor": pool.submit(sr.probe_local_tor, timeout=min(probe_to, 0.35)),
    }
    if not offline:
        futs["gw_health"] = pool.submit(qb.probe_gateway_health, base, timeout=probe_to)
        futs["gw_peers"] = pool.submit(_probe_gateway_peers_fast, base, timeout=probe_to)
    # Also kick off TCP probes for static clearnet seeds immediately when online
    static_seed_futs: dict[str, concurrent.futures.Future[sr.SeedProbeResult]] = {}
    if not offline:
        for s_addr in loaded_seeds["clearnet"][:8]:
            static_seed_futs[s_addr] = pool.submit(sr.probe_tcp_seed, s_addr, timeout=min(probe_to, 0.65))

    rem1 = max(0.05, deadline - time.monotonic() - 0.35)
    concurrent.futures.wait(list(futs.values()) + list(static_seed_futs.values()), timeout=rem1)

    def _get(name: str, default: Any) -> Any:
        f = futs.get(name)
        if f is not None and f.done() and not f.cancelled():
            try:
                return f.result(timeout=0)
            except Exception:  # noqa: BLE001
                return default
        return default

    cache_scan = _get("cache", {"staccs_models_count": 0, "staccs_cached_gib": 0.0, "models": []})
    local_eps = _get("local_eps", {"alive_count": 0, "recommended_upstream": None, "endpoints": []})
    local_node = _get(
        "local_node",
        {"reachable": False, "rpc_url": local_node_rpc_url, "height": None, "peers": None, "tip": None, "status": "timeout"},
    )
    tor_info = _get("tor", {"tor_socks5_ready": False, "tor_socks5_addr": None, "tor_control_ready": False, "tor_control_addr": None})
    gw_health = _get("gw_health", {"ok": False, "error": "timeout"}) if not offline else None
    gw_peers = _get("gw_peers", {"ok": False, "error": "timeout"}) if not offline else None

    # Merge any newly discovered clearnet & onion seeds from /v1/peers and probe any new clearnet seeds within remaining budget
    all_clearnet = list(loaded_seeds["clearnet"])
    all_onions = list(loaded_seeds["onion"])
    if isinstance(gw_peers, dict) and gw_peers.get("ok"):
        for ep in list(gw_peers.get("clearnet_seeds") or []) + list(gw_peers.get("active_peers") or []):
            if isinstance(ep, str) and sr.parse_host_port(ep) and ep not in all_clearnet:
                all_clearnet.append(ep)
        for o in gw_peers.get("onion_seeds") or []:
            if isinstance(o, str):
                norm = sr.normalize_onion_seed(o)
                if norm and norm not in all_onions:
                    all_onions.append(norm)

    extra_seed_futs: dict[str, concurrent.futures.Future[sr.SeedProbeResult]] = {}
    rem2 = deadline - time.monotonic() - 0.08
    if rem2 > 0.12:
        for s_addr in all_clearnet[:8]:
            if s_addr not in static_seed_futs:
                extra_seed_futs[s_addr] = pool.submit(sr.probe_tcp_seed, s_addr, timeout=min(rem2 * 0.85, 0.5))
        if extra_seed_futs:
            concurrent.futures.wait(list(extra_seed_futs.values()), timeout=max(0.05, rem2))

    all_seed_futs = {**static_seed_futs, **extra_seed_futs}
    seed_results: list[dict[str, Any]] = []
    if not offline:
        for addr in all_clearnet[:8]:
            sf_fut = all_seed_futs.get(addr)
            if sf_fut is not None and sf_fut.done() and not sf_fut.cancelled():
                try:
                    seed_results.append(sf_fut.result(timeout=0).to_dict())
                    continue
                except Exception:  # noqa: BLE001
                    pass
            parsed = sr.parse_host_port(addr)
            seed_results.append(
                {
                    "address": addr,
                    "host": parsed[0] if parsed else "",
                    "port": parsed[1] if parsed else 0,
                    "transport": "clearnet",
                    "reachable": False,
                    "latency_ms": None,
                    "status": "timeout",
                    "detail": "budget_exceeded",
                }
            )

    pool.shutdown(wait=False, cancel_futures=True)

    healthy_clearnet = sorted(
        [r for r in seed_results if r.get("reachable")],
        key=lambda r: (r["latency_ms"] if r.get("latency_ms") is not None else 999999, r["address"]),
    )
    dead_clearnet = [r for r in seed_results if not r.get("reachable")]
    valid_onions = [n for o in all_onions if (n := sr.normalize_onion_seed(o))]
    valid_onions = list(dict.fromkeys(valid_onions))

    # Evaluate the 4 core checks + concrete fix commands
    fix_commands: list[dict[str, str]] = []
    bins = toolchain["binaries"]
    os_name = toolchain["os"]

    # 1. Binary check
    has_infer_bin = bool(bins.get("llama-server") or bins.get("ollama") or local_eps.get("alive_count", 0) > 0)
    bin_ok = bool(toolchain["python_ok"] and has_infer_bin)
    bin_fix = ""
    if not toolchain["python_ok"]:
        bin_fix = _install_hint_for("uv", os_name)
        fix_commands.append(
            {
                "check": "binary",
                "severity": "error",
                "reason": f"Python {toolchain['python_version']} < 3.10",
                "command": bin_fix,
            }
        )
    elif not has_infer_bin:
        bin_fix = _install_hint_for("llama-server", os_name)
        fix_commands.append(
            {
                "check": "binary",
                "severity": "error",
                "reason": "No local inference binary (llama-server/ollama) or live local server detected",
                "command": bin_fix,
            }
        )

    binary_check = {
        "ok": bin_ok,
        "status": "ok" if bin_ok else "missing_binary",
        "python_version": toolchain["python_version"],
        "llama_server": bool(bins.get("llama-server")),
        "ollama": bool(bins.get("ollama")),
        "qwencoind": bool(bins.get("qwencoind")),
        "tor": bool(bins.get("tor")),
        "uv": bool(bins.get("uv") or bins.get("uvx")),
        "fix_cmd": bin_fix or None,
    }

    # 2. Model check (hardware fit + local cache reuse + disk/RAM preflight)
    reusable_local = int(cache_scan.get("staccs_models_count") or 0) > 0 or int(local_eps.get("alive_count") or 0) > 0
    model_ok = bool(pf["ok"] or reusable_local)
    model_fix = ""
    if not model_ok:
        # Suggest smallest fitting tier if disk is tight
        smallest = hw_mod.HERO_TIERS[0]
        if hw.free_disk_gib >= round(2.0 * smallest.gguf_size_gib + 0.5, 2) and spec.repo_id != smallest.repo_id:
            model_fix = f"qwencoin join {smallest.repo_id}"
        else:
            model_fix = f"qwencoin join --upstream-url http://127.0.0.1:11434  # or free >= {pf['required_disk_gib']:.1f} GiB disk"
        fix_commands.append(
            {
                "check": "model",
                "severity": "error",
                "reason": "; ".join(pf.get("errors") or ["Preflight failed"]),
                "command": model_fix,
            }
        )
    elif not reusable_local:
        # Everything fits, model will be pulled on first join
        model_fix = f"qwencoin join {spec.repo_id}"

    model_check = {
        "ok": model_ok,
        "status": "cached_or_live" if reusable_local else ("ready_to_pull" if pf["ok"] else "preflight_failed"),
        "selected_repo": spec.repo_id,
        "selected_quant": spec.quant,
        "tier_id": spec.tier_id,
        "gguf_size_gib": spec.gguf_size_gib,
        "free_disk_gib": hw.free_disk_gib,
        "required_disk_gib": pf["required_disk_gib"],
        "total_ram_gib": hw.total_ram_gib,
        "cached_staccs_models": int(cache_scan.get("staccs_models_count") or 0),
        "cached_staccs_gib": float(cache_scan.get("staccs_cached_gib") or 0.0),
        "preflight_ok": bool(pf["ok"]),
        "errors": list(pf.get("errors") or []),
        "fix_cmd": model_fix or None,
    }

    # 3. Seed reachability check (clearnet TCP + Tor v3 fallback)
    tor_ready = bool(tor_info.get("tor_socks5_ready"))
    seed_ok = bool(offline or len(healthy_clearnet) >= 1 or (len(valid_onions) >= 1 and tor_ready))
    seed_fix = ""
    if not seed_ok:
        if len(valid_onions) >= 1 and not tor_ready:
            seed_fix = _install_hint_for("tor", os_name)
            reason = f"0/{len(seed_results)} clearnet seeds reachable and local Tor SOCKS5 not running ({len(valid_onions)} .onion seeds ready)"
        else:
            seed_fix = f"qwencoin seed-audit --peers-url {base}/v1/peers --out-dir ~/.config/qwencoin/peers"
            reason = f"0/{len(seed_results)} clearnet seeds reachable"
        fix_commands.append(
            {
                "check": "seed",
                "severity": "error",
                "reason": reason,
                "command": seed_fix,
            }
        )
    elif not offline and len(dead_clearnet) > 0 and len(healthy_clearnet) == 0 and tor_ready:
        seed_fix = "qwencoin seed-audit --out-dir ~/.config/qwencoin/peers"

    seed_check = {
        "ok": seed_ok,
        "status": "offline"
        if offline
        else (
            "clearnet_ok"
            if len(healthy_clearnet) >= 1
            else ("tor_fallback_ready" if (len(valid_onions) >= 1 and tor_ready) else "unreachable")
        ),
        "healthy_clearnet_count": len(healthy_clearnet),
        "dead_clearnet_count": len(dead_clearnet),
        "recommended_clearnet_seeds": [r["address"] for r in healthy_clearnet],
        "valid_onion_count": len(valid_onions),
        "recommended_onion_seeds": valid_onions,
        "tor_socks5_ready": tor_ready,
        "tor_socks5_addr": tor_info.get("tor_socks5_addr"),
        "behind_nat": bool(nat.get("behind_nat")),
        "fix_cmd": seed_fix or None,
    }

    # 4. Gateway reachability check
    gw_ok = bool(offline or (isinstance(gw_health, dict) and gw_health.get("ok")))
    gw_fix = ""
    if not gw_ok:
        gw_fix = f"qwencoin join --offline  # or check connectivity: curl -fsSL {base}/health"
        fix_commands.append(
            {
                "check": "gateway",
                "severity": "error",
                "reason": f"Gateway {base} unreachable ({(gw_health or {}).get('error', 'no_response')})",
                "command": gw_fix,
            }
        )

    gateway_check = {
        "ok": gw_ok,
        "status": "offline" if offline else ("ok" if gw_ok else "unreachable"),
        "url": base,
        "ws_workers": int((gw_health or {}).get("ws_workers") or 0) if isinstance(gw_health, dict) else 0,
        "fail_closed": bool((gw_health or {}).get("fail_closed", True)) if isinstance(gw_health, dict) else True,
        "peers_endpoint_ok": bool(isinstance(gw_peers, dict) and gw_peers.get("ok")),
        "mesh_nodes_count": int((gw_peers or {}).get("mesh_nodes_count") or 0) if isinstance(gw_peers, dict) else 0,
        "fix_cmd": gw_fix or None,
    }

    # Advisory checks (local live inference & local L1 node RPC)
    local_infer_check = {
        "ok": int(local_eps.get("alive_count") or 0) > 0,
        "alive_count": int(local_eps.get("alive_count") or 0),
        "recommended_upstream": local_eps.get("recommended_upstream"),
        "fix_cmd": None if int(local_eps.get("alive_count") or 0) > 0 else f"qwencoin join {spec.repo_id}",
    }
    local_node_check = {
        "ok": bool(local_node.get("reachable")),
        "status": str(local_node.get("status") or "not_running"),
        "rpc_url": local_node_rpc_url,
        "height": local_node.get("height"),
        "peers": local_node.get("peers"),
        "tip": local_node.get("tip") or "",
        "fix_cmd": None
        if local_node.get("reachable")
        else "qwencoin seed-audit --out-dir ~/.config/qwencoin/peers && qwencoind -conf=~/.config/qwencoin/peers/qwencoin.peer-boost.conf -daemon",
    }

    core_checks = [binary_check, model_check, seed_check, gateway_check]
    passed = sum(1 for c in core_checks if c["ok"])
    overall_ok = passed == len(core_checks)
    elapsed_ms = int((time.monotonic() - t0) * 1000)

    return {
        "ok": overall_ok,
        "mode": "fast_doctor",
        "elapsed_ms": elapsed_ms,
        "offline": offline,
        "aichat_url": base,
        "hardware": hw.to_dict(),
        "recommended_model": spec.to_dict(),
        "nat": nat,
        "checks": {
            "binary": binary_check,
            "model": model_check,
            "seed": seed_check,
            "gateway": gateway_check,
            "local_inference": local_infer_check,
            "local_node": local_node_check,
        },
        "fix_commands": fix_commands,
        "summary": {
            "passed": passed,
            "total": len(core_checks),
            "ready_to_join": bool(binary_check["ok"] and model_check["ok"]),
        },
    }


def format_fast_doctor(report: dict[str, Any]) -> str:
    status = "PASS" if report.get("ok") else "ACTION NEEDED"
    c = report["checks"]
    lines = [
        f"[qwencoin doctor] {status} ({report['elapsed_ms']}ms) | {report['summary']['passed']}/{report['summary']['total']} core checks",
        f"  binary   [{'OK' if c['binary']['ok'] else 'FAIL'}] llama-server={c['binary']['llama_server']} ollama={c['binary']['ollama']} qwencoind={c['binary']['qwencoind']} tor={c['binary']['tor']}",
        f"  model    [{'OK' if c['model']['ok'] else 'FAIL'}] {c['model']['selected_repo']}:{c['model']['selected_quant']} (free_disk={c['model']['free_disk_gib']} GiB, cached={c['model']['cached_staccs_models']})",
        f"  seed     [{'OK' if c['seed']['ok'] else 'FAIL'}] clearnet={c['seed']['healthy_clearnet_count']} ok/{c['seed']['dead_clearnet_count']} dead | onion={c['seed']['valid_onion_count']} (tor_socks5={c['seed']['tor_socks5_ready']}) | nat={c['seed']['behind_nat']}",
        f"  gateway  [{'OK' if c['gateway']['ok'] else 'FAIL'}] {c['gateway']['url']} (ws_workers={c['gateway']['ws_workers']}, mesh_nodes={c['gateway']['mesh_nodes_count']})",
        f"  node_rpc [{'UP' if c['local_node']['ok'] else 'OFF'}] {c['local_node']['status']} (height={c['local_node']['height']}, peers={c['local_node']['peers']})",
    ]
    if report.get("fix_commands"):
        lines.append("  Fix commands:")
        for fc in report["fix_commands"]:
            lines.append(f"    [{fc['check']}] {fc['reason']}")
            lines.append(f"      $ {fc['command']}")
    return "\n".join(lines)


def format_confirmation_table(report: dict[str, Any]) -> str:
    r = report["readout"]
    lines = [
        "=== Qwencoin Node & Activation Confirmation Readout ===",
        f"  Status:                 {'PASS' if report['ok'] else 'DEGRADED'} ({r['elapsed_ms']} ms, polls={r['polls']})",
        f"  Chain Height:           {r['chain_height']}",
        f"  Peer Count:             {r['peer_count']} (local_node={r['local_node_status']})",
        f"  Worker Pool Status:     {r['worker_status']}",
        f"  Live Local Backends:    {r['local_backends_alive']} (recommended={r['recommended_local_upstream'] or 'none'})",
        f"  Cached staccs/* Models: {r['cached_staccs_models']} ({r['cached_staccs_gib']} GiB reusable, 0 GiB redownload)",
        f"  Seeds Health:           {r['healthy_clearnet_seeds']} healthy clearnet, {r['dead_clearnet_seeds']} dead clearnet, {r['discovered_onion_seeds']} v3 onion",
    ]
    if report["findings"]:
        lines.append("  Findings:")
        for f in report["findings"]:
            lines.append(f"    * {f}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="node-doctor",
        description="Preflight Node Doctor and 15-second live confirmation readout for HF-to-Qwencoin activation.",
    )
    p.add_argument("--home", default=None)
    p.add_argument("--aichat-url", default=DEFAULT_AICHAT_URL)
    p.add_argument("--seeds-file", default=None)
    p.add_argument("--onion-seeds-file", default=None)
    p.add_argument("--seed", action="append", default=[])
    p.add_argument("--ollama-url", default="http://127.0.0.1:11434")
    p.add_argument("--lmstudio-url", default="http://127.0.0.1:1234")
    p.add_argument("--llama-url", default="http://127.0.0.1:8080")
    p.add_argument("--proxy-url", default="http://127.0.0.1:8787")
    p.add_argument("--runner-url", default="http://127.0.0.1:8089")
    p.add_argument("--local-node-rpc-url", default=DEFAULT_LOCAL_NODE_RPC)
    p.add_argument("--confirm-seconds", type=float, default=15.0)
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--offline", action="store_true")
    p.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    rep = run_node_doctor(
        home_dir=Path(args.home) if args.home else None,
        aichat_url=args.aichat_url,
        seeds_file=Path(args.seeds_file) if args.seeds_file else None,
        onion_seeds_file=Path(args.onion_seeds_file) if args.onion_seeds_file else None,
        extra_seeds=args.seed,
        ollama_url=args.ollama_url,
        lmstudio_url=args.lmstudio_url,
        llama_url=args.llama_url,
        proxy_url=args.proxy_url,
        runner_url=args.runner_url,
        local_node_rpc_url=args.local_node_rpc_url,
        offline=args.offline,
        confirm_seconds=args.confirm_seconds,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(format_confirmation_table(rep))
    return 0 if rep["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
