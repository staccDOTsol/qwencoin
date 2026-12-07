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
    from . import seed_resilience as sr
except ImportError:
    HERE = Path(__file__).resolve().parent
    if str(HERE) not in sys.path:
        sys.path.insert(0, str(HERE))
    import bridge as qb  # type: ignore[no-redef]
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
