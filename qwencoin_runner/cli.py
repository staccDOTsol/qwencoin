#!/usr/bin/env python3
"""Canonical `qwencoin` CLI: join, run, share, doctor, verify, hardware, rails, worker."""
from __future__ import annotations

import argparse
import json
import os
import signal
import socket
import sys
from pathlib import Path

from .hardware import detect_hardware, preflight_check, select_model_for_hardware
from .proxy import (
    DEFAULT_HOST as PROXY_DEFAULT_HOST,
    DEFAULT_PORT as PROXY_DEFAULT_PORT,
    UniversalDesktopProxyServer,
    format_env_snippet,
)
from .supervisor import QwencoinSupervisor, run_doctor, verify_repo_circuits

ENV_TARGETS = (
    "all",
    "claude-code",
    "cursor",
    "cline",
    "open-webui",
    "codex",
    "aider",
    "ollama",
    "openrouter",
)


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


def _run_universal_proxy(
    *,
    host: str,
    port: int,
    ollama_port: int | None,
    upstream: str | None,
    local_url: str | None,
    local_ports_raw: str | None,
    no_local: bool,
    fallback: str,
    default_model: str,
    print_env: str | None,
    dry_run: bool,
    quiet: bool,
    as_json: bool,
) -> int:
    if print_env is not None:
        print(
            format_env_snippet(
                print_env,
                host=host,
                port=port,
                ollama_port=ollama_port,
            )
        )
        return 0

    local_ports = [int(p.strip()) for p in str(local_ports_raw or "").split(",") if p.strip().isdigit()]
    srv = UniversalDesktopProxyServer(
        host=host,
        port=port,
        ollama_port=ollama_port,
        upstream_url=upstream,
        local_url=local_url,
        local_enabled=not no_local,
        local_ports=local_ports or [8080, 8089, 11434],
        fallback_mode=fallback,
        default_model=default_model or "",
        quiet=quiet or as_json,
    )
    if dry_run:
        health = srv.build_health_payload(force_refresh=True)
        if as_json:
            print(json.dumps(health, indent=2))
        else:
            ab = health["active_backend"]
            print(
                f"[qwencoin proxy] dry-run listen={health['listen']['base_url']} "
                f"backend={ab['mode']} ({ab['url']}) model={ab['model']}"
            )
        return 0

    srv.start(background=False)
    return 0


def _cmd_run(args: argparse.Namespace) -> int:
    if getattr(args, "proxy", False):
        proxy_port = args.port if args.port is not None else PROXY_DEFAULT_PORT
        return _run_universal_proxy(
            host=args.host or PROXY_DEFAULT_HOST,
            port=proxy_port,
            ollama_port=args.ollama_port,
            upstream=args.upstream_url,
            local_url=args.local_url,
            local_ports_raw=args.local_ports,
            no_local=args.no_local,
            fallback=args.fallback,
            default_model=args.repo or args.default_model or "",
            print_env=args.print_env,
            dry_run=args.dry_run,
            quiet=args.quiet,
            as_json=args.json,
        )

    run_port = args.port if args.port is not None else 8089
    sup = QwencoinSupervisor(
        repo_id=args.repo,
        host=args.host,
        port=run_port,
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


def _cmd_join(args: argparse.Namespace) -> int:
    from .join import QwencoinJoinSupervisor, format_join_summary, public_plan_dict

    auth_token = os.environ.get(str(args.auth_token_env or "QWEN_WORKER_TOKEN"), "").strip() or None
    sup = QwencoinJoinSupervisor(
        repo_id=args.repo,
        host=args.host,
        port=args.port,
        internal_llama_port=args.internal_llama_port,
        upstream_url=args.upstream_url,
        llama_bin=args.llama_bin,
        model_path=args.model_path,
        aichat_url=args.aichat_url,
        gateway_ws_url=args.gateway or None,
        local_node_rpc_url=args.local_node_rpc_url,
        worker_id=args.worker_id or None,
        max_concurrent=args.max_concurrent,
        auth_token=auth_token,
        bip340_key_file=Path(args.bip340_key_file).expanduser() if args.bip340_key_file else None,
        state_dir=Path(args.state_dir).expanduser() if args.state_dir else None,
        seeds_file=Path(args.seeds_file).expanduser() if args.seeds_file else None,
        onion_seeds_file=Path(args.onion_seeds_file).expanduser() if args.onion_seeds_file else None,
        include_leanify=args.leanify,
        force=args.force,
        offline=args.offline,
        no_gateway=args.no_gateway,
        ephemeral_test_key=args.ephemeral_key,
        heartbeat_interval=args.heartbeat_interval,
        timeout=args.timeout,
    )
    if args.dry_run:
        plan = sup.plan(dry_run=True)
        if args.json:
            print(json.dumps(public_plan_dict(plan), indent=2))
        else:
            print(format_join_summary({}, plan=plan, dry_run=True))
        return 0 if plan["ok"] else 2

    try:
        sup.start(background=False)
    except RuntimeError as exc:
        print(f"[qwencoin join] {exc}", file=sys.stderr)
        return 2
    return 0


def _cmd_doctor(args: argparse.Namespace) -> int:
    if getattr(args, "node_preflight", False):
        from .node_doctor import format_confirmation_table, run_node_doctor

        rep = run_node_doctor(
            aichat_url=args.aichat_url,
            seeds_file=Path(args.seeds_file).expanduser() if getattr(args, "seeds_file", None) else None,
            onion_seeds_file=Path(args.onion_seeds_file).expanduser() if getattr(args, "onion_seeds_file", None) else None,
            local_node_rpc_url=args.local_node_rpc_url,
            confirm_seconds=args.confirm_seconds,
            timeout=args.timeout if args.timeout is not None else 3.0,
            offline=args.offline,
        )
        if args.json:
            print(json.dumps(rep, indent=2))
        else:
            print(format_confirmation_table(rep))
        return 0 if rep["ok"] else 1

    if getattr(args, "live_probe", False) or args.url is not None:
        res = run_doctor(
            base_url=args.url or "http://127.0.0.1:8089",
            repo_id=args.repo,
            include_leanify=args.leanify,
            upstream_url=args.upstream_url,
            timeout=args.timeout if args.timeout is not None else 10.0,
        )
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"[qwencoin doctor] {status} ({res['elapsed_ms']}ms) url={res['base_url']}")
            for k, v in res["checks"].items():
                print(f"  - {k}: ok={v.get('ok')} { {kk: vv for kk, vv in v.items() if kk not in ('ok', 'body')} }")
                if isinstance(v, dict) and v.get("in_weights") is False and v.get("install_hint"):
                    print(f"    Tip: {v['install_hint']}")
            if res["errors"]:
                print("Errors: " + "; ".join(res["errors"]))
        return 0 if res["ok"] else 1

    from .node_doctor import format_fast_doctor, run_fast_doctor

    fast_budget = min(1.8, float(args.timeout)) if args.timeout is not None else 1.6
    rep = run_fast_doctor(
        repo_id=args.repo,
        aichat_url=args.aichat_url,
        seeds_file=Path(args.seeds_file).expanduser() if getattr(args, "seeds_file", None) else None,
        onion_seeds_file=Path(args.onion_seeds_file).expanduser() if getattr(args, "onion_seeds_file", None) else None,
        local_node_rpc_url=args.local_node_rpc_url,
        offline=args.offline,
        budget_s=fast_budget,
        timeout=min(0.85, fast_budget * 0.55),
    )
    if args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(format_fast_doctor(rep))
    return 0 if rep["ok"] else 1


def _cmd_bridge(args: argparse.Namespace) -> int:
    from .bridge import main as bridge_main

    return int(bridge_main(list(args.bridge_args or ["plan"])))


def _cmd_proxy(args: argparse.Namespace) -> int:
    return _run_universal_proxy(
        host=args.host,
        port=args.port,
        ollama_port=args.ollama_port,
        upstream=args.upstream,
        local_url=args.local_url,
        local_ports_raw=args.local_ports,
        no_local=args.no_local,
        fallback=args.fallback,
        default_model=args.default_model or "",
        print_env=args.print_env,
        dry_run=args.dry_run,
        quiet=args.quiet,
        as_json=args.json,
    )


def _cmd_circuit_proxy(args: argparse.Namespace) -> int:
    from .circuit_proxy import main as proxy_main

    return int(proxy_main(list(args.circuit_proxy_args or [])))


def _cmd_seed_audit(args: argparse.Namespace) -> int:
    from .seed_resilience import main as seed_main

    return int(seed_main(list(args.seed_args or [])))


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
            if isinstance(v, dict) and v.get("in_weights") is False and v.get("install_hint"):
                print(f"    Tip: {v['install_hint']}")
        if res["errors"]:
            print("Errors: " + "; ".join(res["errors"]))
    return 0 if res["ok"] else 1


def _cmd_lint(args: argparse.Namespace) -> int:
    from leanify.lint import (
        AmendmentOp,
        Corpus,
        CorpusNode,
        CrossRef,
        RuleCard,
        build_hr930_fixture,
        build_qwencoin_amendment_fixture,
        lint_amendment,
        lint_qwencoin_stack,
        verify_lean_lint_module,
    )

    if args.demo_hr930 or args.demo_qwencoin:
        if args.demo_hr930:
            base, bad_ops, fix_ops = build_hr930_fixture()
            epoch = 2025
        else:
            base, bad_ops, fix_ops = build_qwencoin_amendment_fixture()
            epoch = 100
        rep_bad = lint_amendment(base, bad_ops, current_epoch=epoch)
        rep_fix = lint_amendment(base, fix_ops, current_epoch=epoch)
        out = {
            "ok": (not rep_bad.clean) and rep_fix.clean,
            "fixture": base.name,
            "original": rep_bad.to_dict(),
            "revised": rep_fix.to_dict(),
        }
        if args.verify_lean:
            out["lean_verification"] = verify_lean_lint_module()
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"[qwencoin lint] fixture={base.name}")
            print(f"  original: {len(rep_bad.findings)} findings ({rep_bad.strong_count} strong, {rep_bad.slip_count} slip)")
            for f in rep_bad.findings:
                print(f"    - [{f.provenance}/{f.strength}] {f.kind} @ {f.site}: {f.receipt.plain_explanation}")
            print(f"  revised : {len(rep_fix.findings)} findings (clean={rep_fix.clean})")
            if args.verify_lean:
                lv = out["lean_verification"]
                print(f"  lean    : ok={lv.get('ok')} available={lv.get('available')} file={lv.get('file')}")
        return 0 if out["ok"] and (not args.verify_lean or out["lean_verification"].get("ok")) else 1

    if args.amendment:
        data = json.loads(Path(args.amendment).read_text(encoding="utf-8"))
        c_raw = data.get("corpus") or {}
        nodes = [
            CorpusNode(
                id=n["id"],
                title=n.get("title", n["id"]),
                parent_id=n.get("parent_id", ""),
                designation=int(n.get("designation", 0)),
                level=n.get("level", "section"),
                child_level=n.get("child_level"),
                concept=n.get("concept", ""),
                text=n.get("text", ""),
                active=bool(n.get("active", True)),
                spent=bool(n.get("spent", False)),
                refs=[CrossRef(**r) for r in n.get("refs", [])],
            )
            for n in c_raw.get("nodes", [])
        ]
        rules = [RuleCard(**r) for r in c_raw.get("rules", [])]
        corpus = Corpus(name=str(c_raw.get("name") or Path(args.amendment).stem), nodes=nodes, rules=rules)
        ops = [
            AmendmentOp(op=o["op"], site=o.get("site", ""), target_id=o.get("target_id", ""), payload=o.get("payload", {}))
            for o in data.get("ops", [])
        ]
        epoch = data.get("current_epoch")
        rep = lint_amendment(corpus, ops, current_epoch=epoch)
        passed = rep.clean if args.strict else rep.ok
        out = rep.to_dict()
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            status = "PASS" if passed else "FAIL"
            print(f"[qwencoin lint] {status} target={rep.target} findings={len(rep.findings)} (strong={rep.strong_count}, slip={rep.slip_count})")
            for f in rep.findings:
                print(f"  - [{f.provenance}/{f.strength}] {f.kind} @ {f.site}: {f.receipt.plain_explanation}")
                print(f"    rule={f.receipt.rule_applied} | challenge: {f.receipt.how_to_challenge}")
        return 0 if passed else 1

    rep = lint_qwencoin_stack(Path(args.repo) if args.repo else None)
    lean_res = verify_lean_lint_module() if args.verify_lean else None
    passed = (rep.clean if args.strict else rep.ok) and (lean_res is None or bool(lean_res.get("ok")))
    out = rep.to_dict()
    if lean_res is not None:
        out["lean_verification"] = lean_res
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        status = "PASS" if passed else "FAIL"
        print(f"[qwencoin lint] {status} target={rep.target} findings={len(rep.findings)} (strong={rep.strong_count}, slip={rep.slip_count})")
        for f in rep.findings:
            print(f"  - [{f.provenance}/{f.strength}] {f.kind} @ {f.site}: {f.receipt.plain_explanation}")
            print(f"    rule={f.receipt.rule_applied} | challenge: {f.receipt.how_to_challenge}")
        if lean_res is not None:
            print(f"  lean_kernel: ok={lean_res.get('ok')} available={lean_res.get('available')} provenance={lean_res.get('provenance')}")
    return 0 if passed else 1


def _cmd_rails(args: argparse.Namespace) -> int:
    from rails.nontraditional.registry import list_rails, run_rail, verify_all_rails

    action = args.rails_action
    if action == "list":
        rows = list_rails()
        if args.json:
            print(json.dumps({"ok": True, "enabled_count": sum(1 for r in rows if r["enabled"]), "data": rows}, indent=2))
        else:
            for r in rows:
                print(f"#{r['rank']:>2}  {r['cell']:<5}  {r['axis']:<7}  [ON]  {r['name']}  |  {r['top_mutation']}")
        return 0

    if action == "run":
        try:
            res = run_rail(args.cell_id, timeout=args.timeout)
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"[qwencoin rails run] {status} {res['cell']} ({res['name']}) in {res['elapsed_s']}s (rc={res['returncode']})")
            if res["stdout"]:
                print(res["stdout"].rstrip())
            if res["stderr"]:
                print(res["stderr"].rstrip(), file=sys.stderr)
        return 0 if res["ok"] else 1

    if action == "verify":
        res = verify_all_rails(timeout_per_rail=args.timeout)
        if args.json:
            print(json.dumps(res, indent=2))
        else:
            status = "PASS" if res["ok"] else "FAIL"
            print(f"[qwencoin rails verify] {status} {res['passed']}/{res['total']} in {res['elapsed_s']}s")
            for item in res["results"]:
                tag = "PASS" if item["ok"] else "FAIL"
                print(f"  #{item['rank']:>2} {item['cell']} ({item['name']}): {tag} ({item['elapsed_s']}s, rc={item['returncode']})")
        return 0 if res["ok"] else 1

    print(f"Unknown rails action: {action}", file=sys.stderr)
    return 2


def _cmd_share(args: argparse.Namespace) -> int:
    from .bridge import _cmd_join as _bridge_cmd_join

    return int(_bridge_cmd_join(args))


def _cmd_worker(args: argparse.Namespace) -> int:
    from .bridge import validate_payout_address as _bridge_validate_payout
    from tools.hosted_gateway import worker_auth as _wa
    from tools.hosted_gateway.worker_auth import derive_pubkey_hex, generate_seckey_hex
    from tools.hosted_gateway.worker_pool import OutboundWorkerClient, WorkerPool

    validate_payout_address = getattr(_wa, "validate_payout_address", _bridge_validate_payout)

    if args.keygen:
        key_path = Path(args.bip340_key_file).expanduser() if args.bip340_key_file else (Path.home() / ".config" / "qwencoin" / "worker.key")
        key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(key_path.parent, 0o700)
        except OSError:
            pass
        sec_hex = generate_seckey_hex()
        pub_hex = derive_pubkey_hex(sec_hex)
        # Write secret key atomically with 0600 permissions; NEVER print secret key!
        fd = os.open(str(key_path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            os.write(fd, (sec_hex + "\n").encode("ascii"))
        finally:
            os.close(fd)
        if args.json:
            print(json.dumps({"ok": True, "pubkey": pub_hex, "key_file": str(key_path)}, indent=2))
        else:
            print(f"[qwencoin worker] generated BIP-340 worker keypair (saved 0600 to {key_path})")
            print(f"pubkey: {pub_hex}")
        return 0

    if args.models:
        models = [m.strip() for m in str(args.models).split(",") if m.strip()]
    else:
        models = [select_model_for_hardware(detect_hardware()).repo_id]
    if not models:
        print("At least one model ID is required (--models).", file=sys.stderr)
        return 2

    worker_id = (args.worker_id or "").strip() or f"worker-{socket.gethostname()}-{os.getpid()}"
    auth_token = os.environ.get(str(args.auth_token_env or "QWEN_WORKER_TOKEN"), "").strip() or None
    bip340_sec: str | None = None
    if args.bip340_key_file:
        kp = Path(args.bip340_key_file).expanduser()
        if not kp.is_file():
            print(f"BIP-340 key file not found: {kp}", file=sys.stderr)
            return 2
        bip340_sec = kp.read_text(encoding="utf-8").strip()
    elif args.bip340_key_env:
        bip340_sec = os.environ.get(str(args.bip340_key_env), "").strip() or None

    upstream = str(args.upstream).rstrip("/")
    payout_raw = str(getattr(args, "payout", "") or "").strip()
    ok_p, norm_payout, _p_rail = validate_payout_address(payout_raw)
    if not ok_p:
        print(f"Invalid --payout address: {payout_raw!r}", file=sys.stderr)
        return 2
    pool_helper = WorkerPool()

    def _infer_fn(job_msg: dict) -> object:
        return pool_helper._iter_http_upstream(
            upstream,
            model_id=str(job_msg.get("model") or models[0]),
            messages=list(job_msg.get("messages") or []),
            max_tokens=int(job_msg.get("max_tokens") or 512),
            temperature=job_msg.get("temperature"),
            enable_thinking=job_msg.get("enable_thinking"),
            tools=job_msg.get("tools"),
            tool_choice=job_msg.get("tool_choice"),
            timeout=float(args.timeout),
        )

    client = OutboundWorkerClient(
        args.gateway,
        worker_id=worker_id,
        models=models,
        infer_fn=_infer_fn,
        max_concurrent=max(1, int(args.max_concurrent)),
        auth_token=auth_token,
        bip340_seckey_hex=bip340_sec,
        payout_address=norm_payout,
    )

    def _handle_sig(_signum: int, _frame: object) -> None:
        client.stop()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    auth_mode = "bip340" if bip340_sec else ("bearer" if auth_token else "none")
    pub_info = f" pubkey={derive_pubkey_hex(bip340_sec)}" if bip340_sec else ""
    print(
        f"[qwencoin worker] connecting worker_id={worker_id} gateway={args.gateway} "
        f"upstream={upstream} models={','.join(models)} auth={auth_mode}{pub_info}",
        flush=True,
    )
    if args.once:
        client.run_once()
    else:
        client.serve_forever()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="qwencoin",
        description="Unified local runner, hardware auto-sizer, V5 T1..T31 proxy, and weight-circuit verifier for staccs/* models.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    p_hw = sub.add_parser("hardware", help="Inspect host RAM/VRAM/disk and recommended staccs/* model tier")
    p_hw.add_argument("--json", action="store_true")
    p_hw.add_argument("--bench", action="store_true", help="Include host sizing check (compatibility alias)")
    p_hw.set_defaults(func=_cmd_hardware)

    p_run = sub.add_parser("run", help="Run a staccs/* model locally or launch the universal desktop proxy (--proxy)")
    p_run.add_argument("repo", nargs="?", default=None, help="Optional HF repo_id (auto-sized for host if omitted)")
    p_run.add_argument("--proxy", action="store_true", help="Launch universal localhost desktop AI API proxy on 127.0.0.1:4141")
    p_run.add_argument("--host", default="127.0.0.1")
    p_run.add_argument("--port", "-p", type=int, default=None, help="Bind port (default: 4141 with --proxy, 8089 otherwise)")
    p_run.add_argument("--ollama-port", type=int, default=None, help="Optional second listener for apps expecting Ollama on 11434 (with --proxy)")
    p_run.add_argument("--internal-llama-port", type=int, default=18090)
    p_run.add_argument("--upstream-url", default=None, help="Attach to an already running llama-server URL or custom upstream gateway")
    p_run.add_argument("--local-url", default=None, help="Explicit local llama-server / Ollama URL (with --proxy)")
    p_run.add_argument("--local-ports", default="8080,8089,11434", help="Comma-separated local ports to auto-probe (with --proxy)")
    p_run.add_argument("--no-local", action="store_true", help="Skip local detection and route straight to upstream (with --proxy)")
    p_run.add_argument("--fallback", choices=["auto", "openrouter", "anthropic", "openai", "none"], default="auto", help="BYOK frontier fallback mode (with --proxy)")
    p_run.add_argument("--default-model", default="", help="Override default model ID (with --proxy)")
    p_run.add_argument("--print-env", nargs="?", const="all", default=None, choices=list(ENV_TARGETS), help="Print copy-paste env setup for a desktop client (with --proxy)")
    p_run.add_argument("--llama-bin", default=None, help="Explicit path to llama-server binary")
    p_run.add_argument("--model-path", default=None, help="Local GGUF file path instead of -hf pull")
    p_run.add_argument("--leanify", action="store_true", help="Opt in to 2.34 GiB Leanify/1 warrant shard")
    p_run.add_argument("--force", action="store_true", help="Proceed despite preflight RAM/disk warnings")
    p_run.add_argument("--dry-run", action="store_true", help="Print resolved plan without starting servers")
    p_run.add_argument("--ephemeral-key", action="store_true", help="Use ephemeral in-memory signing key")
    p_run.add_argument("--db-path", default=None)
    p_run.add_argument("--quiet", "-q", action="store_true", help="Suppress startup banner and request logs (with --proxy)")
    p_run.add_argument("--json", action="store_true")
    p_run.set_defaults(func=_cmd_run)

    p_join = sub.add_parser(
        "join",
        help="One-command NAT-resilient activation: auto-size model, preflight doctor, /v1/peers bootstrap, local inference + gateway bridge + node heartbeat",
    )
    p_join.add_argument("repo", nargs="?", default=None, help="Optional HF repo_id (auto-sized for host if omitted)")
    p_join.add_argument("--host", default="127.0.0.1")
    p_join.add_argument("--port", type=int, default=8089)
    p_join.add_argument("--internal-llama-port", type=int, default=18090)
    p_join.add_argument("--upstream-url", default=None, help="Attach to an already running local OpenAI/llama-server URL")
    p_join.add_argument("--llama-bin", default=None, help="Explicit path to llama-server binary")
    p_join.add_argument("--model-path", default=None, help="Local GGUF file path instead of -hf pull")
    p_join.add_argument("--aichat-url", default="https://aichat.fyi", help="Hosted gateway base URL for /v1/peers and health")
    p_join.add_argument("--gateway", default="", help="Override outbound worker WebSocket URL (derived from --aichat-url if omitted)")
    p_join.add_argument("--local-node-rpc-url", default="http://127.0.0.1:8732", help="Local qwencoind JSON-RPC URL for node heartbeat")
    p_join.add_argument("--worker-id", default="", help="Worker identifier advertised to gateway")
    p_join.add_argument("--max-concurrent", type=int, default=2)
    p_join.add_argument("--auth-token-env", default="QWEN_WORKER_TOKEN")
    p_join.add_argument("--bip340-key-file", default="", help="Path to 0600 BIP-340 worker secret key")
    p_join.add_argument("--state-dir", default="", help="Directory for peer configs, worker key, and runner DB")
    p_join.add_argument("--seeds-file", default=None, help="Optional custom SEEDS file path")
    p_join.add_argument("--onion-seeds-file", default=None, help="Optional custom ONION_SEEDS file path")
    p_join.add_argument("--leanify", action="store_true", help="Opt in to 2.34 GiB Leanify/1 warrant shard")
    p_join.add_argument("--force", action="store_true", help="Proceed despite preflight RAM/disk warnings")
    p_join.add_argument("--offline", action="store_true", help="Skip remote gateway and /v1/peers network calls")
    p_join.add_argument("--no-gateway", action="store_true", help="Run local inference + peer bootstrap without outbound WS bridge")
    p_join.add_argument("--dry-run", action="store_true", help="Print resolved join plan and preflight checks without starting servers")
    p_join.add_argument("--ephemeral-key", action="store_true", help="Use ephemeral in-memory signing and worker keys")
    p_join.add_argument("--heartbeat-interval", type=float, default=15.0)
    p_join.add_argument("--timeout", type=float, default=1.6)
    p_join.add_argument("--json", action="store_true")
    p_join.set_defaults(func=_cmd_join)

    p_doc = sub.add_parser("doctor", help="Fast (<2s) binary/model/seed/gateway diagnostic with fix commands (or --live-probe / --node-preflight)")
    p_doc.add_argument("repo", nargs="?", default=None)
    p_doc.add_argument("--url", default=None, help="Live local runner URL (triggers 10s live inference probe)")
    p_doc.add_argument("--live-probe", action="store_true", help="Run live HTTP/chat/circuit self-test against local /v1 runner")
    p_doc.add_argument("--upstream-url", default=None)
    p_doc.add_argument("--leanify", action="store_true")
    p_doc.add_argument("--node-preflight", action="store_true", help="Run full HF cache, local backend, seed, and chain preflight doctor")
    p_doc.add_argument("--aichat-url", default="https://aichat.fyi")
    p_doc.add_argument("--local-node-rpc-url", default="http://127.0.0.1:8732")
    p_doc.add_argument("--seeds-file", default=None)
    p_doc.add_argument("--onion-seeds-file", default=None)
    p_doc.add_argument("--confirm-seconds", type=float, default=15.0)
    p_doc.add_argument("--offline", action="store_true")
    p_doc.add_argument("--timeout", type=float, default=None)
    p_doc.add_argument("--json", action="store_true")
    p_doc.set_defaults(func=_cmd_doctor)

    p_br = sub.add_parser("bridge", help="Zero-redownload sidecar attaching local HF/LM Studio/Ollama GGUFs to aichat.fyi")
    p_br.add_argument("bridge_args", nargs=argparse.REMAINDER)
    p_br.set_defaults(func=_cmd_bridge)

    p_prx = sub.add_parser(
        "proxy",
        help="Run universal localhost desktop AI API proxy (OpenAI + Anthropic + OpenRouter + Ollama on :4141)",
    )
    p_prx.add_argument("--host", default=PROXY_DEFAULT_HOST)
    p_prx.add_argument("--port", "-p", type=int, default=PROXY_DEFAULT_PORT)
    p_prx.add_argument("--ollama-port", type=int, default=None, help="Optional second listener for apps expecting Ollama on 11434")
    p_prx.add_argument("--upstream", default=None, help="Hosted gateway URL (default: https://aichat.fyi)")
    p_prx.add_argument("--local-url", default=None, help="Explicit local llama-server / Ollama URL")
    p_prx.add_argument("--local-ports", default="8080,8089,11434", help="Comma-separated local ports to auto-probe")
    p_prx.add_argument("--no-local", action="store_true", help="Skip local detection and route straight to upstream")
    p_prx.add_argument(
        "--fallback",
        choices=["auto", "openrouter", "anthropic", "openai", "none"],
        default="auto",
        help="BYOK frontier fallback mode when real keys are supplied",
    )
    p_prx.add_argument("--default-model", default="", help="Override default model ID")
    p_prx.add_argument(
        "--print-env",
        nargs="?",
        const="all",
        default=None,
        choices=list(ENV_TARGETS),
        help="Print copy-paste env setup for a desktop client and exit",
    )
    p_prx.add_argument("--dry-run", action="store_true", help="Probe backends and print resolved config without binding ports")
    p_prx.add_argument("--quiet", "-q", action="store_true", help="Suppress startup banner and request logs")
    p_prx.add_argument("--json", action="store_true", help="Output JSON when used with --dry-run")
    p_prx.set_defaults(func=_cmd_proxy)

    p_cprx = sub.add_parser("circuit-proxy", help="Localhost OpenAI-compatible GGUF circuit and tool proxy (127.0.0.1:8787)")
    p_cprx.add_argument("circuit_proxy_args", nargs=argparse.REMAINDER)
    p_cprx.set_defaults(func=_cmd_circuit_proxy)

    p_sa = sub.add_parser("seed-audit", help="Live TCP/Tor/P2P seed health monitor and behind-NAT peer-boost generator")
    p_sa.add_argument("seed_args", nargs=argparse.REMAINDER)
    p_sa.set_defaults(func=_cmd_seed_audit)

    p_ver = sub.add_parser("verify", help="Verify HF repo Qwencoin (and optional Leanify) circuits without pulling base weights")
    p_ver.add_argument("repo", help="Hugging Face repo_id (e.g. staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF)")
    p_ver.add_argument("--leanify", action="store_true")
    p_ver.add_argument("--offline", action="store_true")
    p_ver.add_argument("--hf-hub", default="https://huggingface.co")
    p_ver.add_argument("--json", action="store_true")
    p_ver.set_defaults(func=_cmd_verify)

    p_lint = sub.add_parser("lint", help="Pre-enactment amendment lint, 4-tier provenance check, and Qwencoin/Leanify self-audit (spec/07)")
    p_lint.add_argument("--repo", default=None, help="Repository root to self-lint (defaults to active qwencoin checkout)")
    p_lint.add_argument("--amendment", default=None, help="Path to a JSON corpus + amendment ops bundle to lint before enactment")
    p_lint.add_argument("--demo-hr930", action="store_true", help="Run H.R. 930 Stop the Wait Act original vs revised walkthrough")
    p_lint.add_argument("--demo-qwencoin", action="store_true", help="Run Qwencoin protocol amendment broken vs fixed walkthrough")
    p_lint.add_argument("--verify-lean", action="store_true", help="Also run pinned Lean 4 kernel on leanify/lint/AmendmentLint.lean")
    p_lint.add_argument("--strict", action="store_true", help="Fail on slips in addition to strong findings")
    p_lint.add_argument("--json", action="store_true")
    p_lint.set_defaults(func=_cmd_lint)

    p_rails = sub.add_parser("rails", help="List, run, or verify all 12 enabled Qwencoin nontraditional settlement rails")
    r_sub = p_rails.add_subparsers(dest="rails_action", required=True)
    r_list = r_sub.add_parser("list", help="List all 12 enabled rails ordered by rank")
    r_list.add_argument("--json", action="store_true")
    r_list.set_defaults(func=_cmd_rails)

    r_run = r_sub.add_parser("run", help="Execute one rail PoC in isolated python3 -I mode")
    r_run.add_argument("cell_id", help="Rail cell id (e.g. h3_v1, h2_v1, h4_v2)")
    r_run.add_argument("--timeout", type=float, default=60.0)
    r_run.add_argument("--json", action="store_true")
    r_run.set_defaults(func=_cmd_rails)

    r_ver = r_sub.add_parser("verify", help="Run all 12 enabled rail PoCs in isolated python3 -I mode")
    r_ver.add_argument("--timeout", type=float, default=60.0)
    r_ver.add_argument("--json", action="store_true")
    r_ver.set_defaults(func=_cmd_rails)

    p_wrk = sub.add_parser("worker", help="Attach a local llama-server GPU node outbound to hosted gateway WS /v1/workers/connect")
    p_wrk.add_argument("--gateway", default="wss://aichat.fyi/v1/workers/connect", help="Gateway WebSocket worker endpoint")
    p_wrk.add_argument("--upstream", default="http://127.0.0.1:8090", help="Local llama-server OpenAI base URL")
    p_wrk.add_argument("--worker-id", default="", help="Worker identifier advertised to gateway")
    p_wrk.add_argument("--models", default="", help="Comma-separated canonical staccs/* model IDs")
    p_wrk.add_argument("--max-concurrent", type=int, default=2)
    p_wrk.add_argument("--auth-token-env", default="QWEN_WORKER_TOKEN", help="Env var holding optional bearer token")
    p_wrk.add_argument("--bip340-key-env", default="QWEN_WORKER_SECKEY", help="Env var holding 64-hex BIP-340 worker secret key")
    p_wrk.add_argument("--bip340-key-file", default="", help="Path to 0600 file holding 64-hex BIP-340 worker secret key")
    p_wrk.add_argument("--payout", default="", help="Optional payout address (Elysium 0x..., BTC bc1.../1.../3..., or 64-hex pubkey)")
    p_wrk.add_argument("--keygen", action="store_true", help="Generate a 0600 BIP-340 worker keypair and print ONLY the public key")
    p_wrk.add_argument("--json", action="store_true")
    p_wrk.add_argument("--timeout", type=float, default=180.0)
    p_wrk.add_argument("--once", action="store_true", help="Run a single connection lifecycle then exit")
    p_wrk.set_defaults(func=_cmd_worker)

    from .bridge import add_share_arguments

    p_sh = sub.add_parser(
        "share",
        help="1-command path to share local GPU compute on aichat.fyi with signed BIP-340 earnings, health probing & reconnect backoff",
    )
    add_share_arguments(p_sh, default_community=True)
    p_sh.set_defaults(func=_cmd_share)

    return p


def main(argv: list[str] | None = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw:
        if raw[0] == "--proxy":
            raw = ["proxy", *raw[1:]]
        elif raw[0] == "--print-env":
            raw = ["proxy", *raw]
        elif raw[0] == "bridge":
            from .bridge import main as bridge_main

            return int(bridge_main(raw[1:] or ["plan"]))
        elif raw[0] == "circuit-proxy":
            from .circuit_proxy import main as proxy_main

            return int(proxy_main(raw[1:]))
        elif raw[0] == "seed-audit":
            from .seed_resilience import main as seed_main

            return int(seed_main(raw[1:]))
    parser = build_parser()
    args = parser.parse_args(raw)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
