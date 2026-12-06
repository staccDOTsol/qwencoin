#!/usr/bin/env python3
"""Canonical `qwencoin` CLI: run, doctor, verify, hardware."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .hardware import detect_hardware, preflight_check, select_model_for_hardware
from .supervisor import QwencoinSupervisor, run_doctor, verify_repo_circuits


def _cmd_hardware(args: argparse.Namespace) -> int:
    hw = detect_hardware()
    spec = select_model_for_hardware(hw)
    pf = preflight_check(hw, spec)
    out = {"hardware": hw.to_dict(), "recommended_model": spec.to_dict(), "preflight": pf}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"Host: {hw.os_name}/{hw.arch} | RAM: {hw.total_ram_gib} GiB | GPU: {hw.gpu_name} ({hw.vram_gib} GiB) | Free disk: {hw.free_disk_gib} GiB")
        print(f"Recommended: {spec.repo_id}:{spec.quant} ({spec.gguf_size_gib} GiB GGUF, ctx={spec.n_ctx}, mtp={spec.mtp_draft}, lzm={spec.lazy_ple})")
        print(f"Run: {spec.local_cmd}")
        print(f"Raw: {spec.llama_cmd}")
        if not pf["ok"]:
            print("Preflight issues: " + "; ".join(pf["errors"]))
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    sup = QwencoinSupervisor(
        repo_id=args.repo,
        host=args.host,
        port=args.port,
        internal_llama_port=args.internal_llama_port,
        upstream_url=args.upstream_url,
        llama_bin=args.llama_bin,
        model_path=args.model_path,
        include_leanify=args.leanify,
        force=args.force,
        ephemeral_test_key=args.ephemeral_key,
        db_path=Path(args.db_path) if args.db_path else None,
    )
    plan = sup.plan()
    if args.dry_run:
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            sel = plan["selected_model"]
            print(f"[qwencoin] dry-run selected {sel['repo_id']}:{sel['quant']} -> {plan['openai_base_url']}")
            print(f"[qwencoin] keyring={plan['keyring_backend']} preflight_ok={plan['preflight']['ok']}")
            if plan["llama_cmd"]:
                print("[qwencoin] llama cmd: " + " ".join(plan["llama_cmd"]))
            if not plan["preflight"]["ok"]:
                print("[qwencoin] preflight errors: " + "; ".join(plan["preflight"]["errors"]))
        return 0 if plan["preflight"]["ok"] else 2

    if not plan["preflight"]["ok"]:
        print("Preflight blocked launch: " + "; ".join(plan["preflight"]["errors"]), file=sys.stderr)
        return 2

    sel = plan["selected_model"]
    print(f"[qwencoin] starting {sel['repo_id']}:{sel['quant']} on {plan['openai_base_url']} (keyring={plan['keyring_backend']})", flush=True)
    sup.start(background=False)
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    res = run_doctor(
        base_url=args.url,
        repo_id=args.repo,
        include_leanify=args.leanify,
        upstream_url=args.upstream_url,
        timeout=args.timeout,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = "PASS" if res["ok"] else "FAIL"
        print(f"[qwencoin doctor] {status} ({res['elapsed_ms']}ms) url={res['base_url']}")
        for k, v in res["checks"].items():
            print(f"  - {k}: ok={v.get('ok')} { {kk: vv for kk, vv in v.items() if kk not in ('ok', 'body')} }")
        if res["errors"]:
            print("Errors: " + "; ".join(res["errors"]))
    return 0 if res["ok"] else 1


def _cmd_verify(args: argparse.Namespace) -> int:
    res = verify_repo_circuits(
        args.repo,
        include_leanify=args.leanify,
        offline=args.offline,
        hf_hub=args.hf_hub,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        status = "PASS" if res["ok"] else "FAIL"
        print(f"[qwencoin verify] {status} repo={res['repo_id']} leanify={res['include_leanify']}")
        for k, v in res["checks"].items():
            print(f"  - {k}: {v}")
        if res["errors"]:
            print("Errors: " + "; ".join(res["errors"]))
    return 0 if res["ok"] else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qwencoin",
        description="Unified local runner, hardware auto-sizer, V5 T1..T31 proxy, and weight-circuit verifier for staccs/* models.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_hw = sub.add_parser("hardware", help="Inspect host RAM/VRAM/disk and recommended staccs/* model tier")
    p_hw.add_argument("--json", action="store_true")
    p_hw.set_defaults(func=_cmd_hardware)

    p_run = sub.add_parser("run", help="Run a staccs/* model locally on a single supervised OpenAI /v1 port")
    p_run.add_argument("repo", nargs="?", default=None, help="Optional HF repo_id (auto-sized for host if omitted)")
    p_run.add_argument("--host", default="127.0.0.1")
    p_run.add_argument("--port", type=int, default=8089)
    p_run.add_argument("--internal-llama-port", type=int, default=18090)
    p_run.add_argument("--upstream-url", default=None, help="Attach to an already running llama-server URL")
    p_run.add_argument("--llama-bin", default=None, help="Explicit path to llama-server binary")
    p_run.add_argument("--model-path", default=None, help="Local GGUF file path instead of -hf pull")
    p_run.add_argument("--leanify", action="store_true", help="Opt in to 2.34 GiB Leanify/1 warrant shard")
    p_run.add_argument("--force", action="store_true", help="Proceed despite preflight RAM/disk warnings")
    p_run.add_argument("--dry-run", action="store_true", help="Print resolved plan without starting servers")
    p_run.add_argument("--ephemeral-key", action="store_true", help="Use ephemeral in-memory signing key")
    p_run.add_argument("--db-path", default=None)
    p_run.add_argument("--json", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_doc = sub.add_parser("doctor", help="10-second self-test against local /v1 runner")
    p_doc.add_argument("repo", nargs="?", default=None)
    p_doc.add_argument("--url", default="http://127.0.0.1:8089")
    p_doc.add_argument("--upstream-url", default=None)
    p_doc.add_argument("--leanify", action="store_true")
    p_doc.add_argument("--timeout", type=float, default=10.0)
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_ver = sub.add_parser("verify", help="Verify HF repo Qwencoin (and optional Leanify) circuits without pulling base weights")
    p_ver.add_argument("repo", help="Hugging Face repo_id (e.g. staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF)")
    p_ver.add_argument("--leanify", action="store_true")
    p_ver.add_argument("--offline", action="store_true")
    p_ver.add_argument("--hf-hub", default="https://huggingface.co")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
