#!/usr/bin/env python3
"""Deployment Pack Validator for Amazon Ergo x Qwencoin Cluster Deploy Pack.

Validates (stdlib-first, optional PyYAML acceleration):
  1. Required file inventory (Compose stacks, K8s StatefulSet, shell launchers, spec JSON, .env.example, README).
  2. JSON syntax & canonical spec invariants (all 4 Ergo x Qwencoin variants, SHA-256 receipts, honest VRAM math).
  3. YAML syntax & schema checks across all Docker Compose stacks and multi-document Kubernetes manifests.
  4. Shell script syntax (LF line endings, strict mode, `bash -n`, and live `--dry-run` across every profile).
  5. Cross-artifact port registry consistency and Qwencoin mainnet seed (`157.157.221.30:21561`) alignment.
  6. Env-var hygiene & zero-placeholder-leak scan (no hardcoded secrets, tokens, or local user paths).
  7. License attribution compliance (Amazon Ergo Open-Weights License + Qwencoin Apache-2.0).
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover - stdlib fallback path
    yaml = None

PACK_ROOT = Path(__file__).resolve().parent

REQUIRED_FILES = [
    "config/deployment-spec.json",
    ".env.example",
    "compose/docker-compose.ergo-mxfp8-flagship.yml",
    "compose/docker-compose.ergo-mxfp4.yml",
    "compose/docker-compose.ergo-bf16.yml",
    "compose/docker-compose.ergo-dspark-edge.yml",
    "k8s/ergo-mxfp8-qwencoin-statefulset.yaml",
    "scripts/launch_vllm_ergo_mxfp8.sh",
    "scripts/launch_sglang_ergo_mxfp8.sh",
    "README.md",
]

EXPECTED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
EXPECTED_QWORK_SHA256 = "8f53884f7727e80b86f3ddf288d3c3f0f998f1c63b8cd4f0bdad182ddd3f2c03"
EXPECTED_LICENSE_SHA256 = "8d5d4e7df1df6709a71c014875ea1b773ca4f896ac485f1c82ea2a26f7354fb9"
EXPECTED_MAINNET_SEED = "157.157.221.30:21561"

CANONICAL_PORTS = {
    "vllm_api": 8000,
    "sglang_api": 30000,
    "ergo_qwencoin_bridge": 8088,
    "qwencoind_rpc": 8732,
    "qwencoind_p2p": 8733,
    "dist_init": 29500,
    "ray_gcs": 6379,
}

EXPECTED_VARIANTS = {
    "staccs/Ergo-mxfp8-Qwencoin",
    "staccs/Ergo-Qwencoin",
    "staccs/Ergo-bf16-Qwencoin",
    "staccs/Ergo-dspark-Qwencoin",
}


class ValidationCollector:
    def __init__(self) -> None:
        self.checks: list[dict[str, Any]] = []
        self.errors: list[str] = []
        self.warnings: list[str] = []

    def ok(self, name: str, detail: str) -> None:
        self.checks.append({"check": name, "status": "PASS", "detail": detail})

    def fail(self, name: str, detail: str) -> None:
        self.checks.append({"check": name, "status": "FAIL", "detail": detail})
        self.errors.append(f"[{name}] {detail}")

    def warn(self, name: str, detail: str) -> None:
        self.warnings.append(f"[{name}] {detail}")


def _stdlib_yaml_sanity(text: str, rel_path: str) -> list[dict[str, Any]]:
    """Minimal pure-stdlib YAML structural checker used only when PyYAML is absent."""
    docs: list[dict[str, Any]] = []
    current_lines: list[str] = []
    in_block = False
    block_indent = 0
    for idx, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not in_block and "\t" in line[: len(line) - len(line.lstrip())]:
            raise ValueError(f"{rel_path}:{idx}: tab indentation is invalid in YAML")
        if stripped == "---" and not in_block:
            if current_lines:
                docs.append({"_raw": "\n".join(current_lines)})
                current_lines = []
            continue
        indent = len(line) - len(line.lstrip(" "))
        if in_block:
            if stripped and indent <= block_indent:
                in_block = False
        if not in_block and stripped and not stripped.startswith("#"):
            if stripped.endswith("|") or stripped.endswith(">"):
                in_block = True
                block_indent = indent
        current_lines.append(line)
    if current_lines:
        docs.append({"_raw": "\n".join(current_lines)})
    return docs


def load_yaml_docs(path: Path) -> tuple[list[Any], str]:
    text = path.read_text(encoding="utf-8")
    if "\r\n" in text:
        raise ValueError(f"{path.name}: contains CRLF line endings; normalize to LF")
    if yaml is not None:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
        return docs, "PyYAML"
    return _stdlib_yaml_sanity(text, path.name), "stdlib-fallback"


def check_inventory(res: ValidationCollector) -> None:
    missing = [rel for rel in REQUIRED_FILES if not (PACK_ROOT / rel).is_file()]
    if missing:
        res.fail("inventory", f"Missing required files: {', '.join(missing)}")
    else:
        res.ok("inventory", f"All {len(REQUIRED_FILES)} required deployment artifacts present")


def check_deployment_spec(res: ValidationCollector) -> dict[str, Any]:
    spec_path = PACK_ROOT / "config/deployment-spec.json"
    try:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
    except Exception as exc:
        res.fail("spec-json", f"Invalid JSON in deployment-spec.json: {exc}")
        return {}

    # Variants check
    repos = {v["repo"] for v in spec.get("variants", [])}
    if repos != EXPECTED_VARIANTS:
        res.fail("spec-variants", f"Variant mismatch: got {sorted(repos)}, expected {sorted(EXPECTED_VARIANTS)}")
    else:
        res.ok("spec-variants", f"All 4 Amazon Ergo x Qwencoin variants declared ({', '.join(sorted(repos))})")

    # Receipts and seed check
    net = spec.get("qwencoin_network", {})
    lic = spec.get("license", {})
    receipt_errors: list[str] = []
    if net.get("mainnet_seed") != EXPECTED_MAINNET_SEED:
        receipt_errors.append(f"mainnet_seed={net.get('mainnet_seed')}")
    if net.get("circuits_shard_sha256") != EXPECTED_SHARD_SHA256:
        receipt_errors.append("circuits_shard_sha256 mismatch")
    if net.get("circuits_shard_bytes") != 529619912:
        receipt_errors.append(f"circuits_shard_bytes={net.get('circuits_shard_bytes')}")
    if net.get("circuits_tensor_count") != 252:
        receipt_errors.append(f"circuits_tensor_count={net.get('circuits_tensor_count')}")
    if net.get("qwork_bin_sha256") != EXPECTED_QWORK_SHA256:
        receipt_errors.append("qwork_bin_sha256 mismatch")
    if lic.get("ergo_license_sha256") != EXPECTED_LICENSE_SHA256:
        receipt_errors.append("ergo_license_sha256 mismatch")
    if receipt_errors:
        res.fail("spec-receipts", "; ".join(receipt_errors))
    else:
        res.ok("spec-receipts", "Exact circuit shard SHA-256, qwork.bin SHA-256, license SHA-256, and mainnet seed verified")

    # Ports check
    ports = spec.get("ports", {})
    if ports != CANONICAL_PORTS or len(set(ports.values())) != len(ports):
        res.fail("spec-ports", f"Port registry mismatch or collision: {ports}")
    else:
        res.ok("spec-ports", f"Canonical port registry validated ({len(ports)} distinct ports, 0 collisions)")

    # Honest hardware VRAM & parallelism math check
    arch = spec.get("ergo_architecture", {})
    attn_heads = int(arch.get("num_attention_heads", 64))
    num_experts = int(arch.get("num_experts", 256))
    max_pos = int(arch.get("max_position_embeddings", 1048576))
    hw_errors: list[str] = []
    profiles = spec.get("hardware_profiles", [])
    for p in profiles:
        pid = p["id"]
        total_gpus = p["nodes"] * p["gpus_per_node"]
        if total_gpus != p["total_gpus"]:
            hw_errors.append(f"{pid}: total_gpus {p['total_gpus']} != {total_gpus}")
        expected_gib = (total_gpus * p["vram_gb_per_gpu"]) * (1000**3) / (1024**3)
        if abs(p["usable_hbm_gib"] - expected_gib) > max(1.0, expected_gib * 0.01):
            hw_errors.append(f"{pid}: usable_hbm_gib {p['usable_hbm_gib']} diverges from {expected_gib:.1f}")
        if p["weights_gib"] >= p["usable_hbm_gib"]:
            hw_errors.append(f"{pid}: weights_gib {p['weights_gib']} >= usable_hbm_gib {p['usable_hbm_gib']}")
        calc_headroom = p["usable_hbm_gib"] - p["weights_gib"]
        if abs(calc_headroom - p["kv_headroom_gib"]) > 0.5:
            hw_errors.append(f"{pid}: kv_headroom_gib {p['kv_headroom_gib']} != {calc_headroom:.2f}")
        if p["variant_id"] != "ergo-dspark-qwencoin" and calc_headroom < 50.0:
            hw_errors.append(f"{pid}: insufficient KV headroom ({calc_headroom:.1f} GiB)")
        if attn_heads % p["tp_size"] != 0:
            hw_errors.append(f"{pid}: tp_size={p['tp_size']} does not divide num_attention_heads={attn_heads}")
        if num_experts % p["ep_size"] != 0:
            hw_errors.append(f"{pid}: ep_size={p['ep_size']} does not divide num_experts={num_experts}")
        if p["default_context_length"] > max_pos:
            hw_errors.append(f"{pid}: context {p['default_context_length']} > {max_pos}")

    if hw_errors:
        res.fail("hardware-math", "; ".join(hw_errors))
    else:
        res.ok("hardware-math", f"All {len(profiles)} hardware profiles passed HBM GiB, KV headroom, and TP/EP divisibility checks")

    return spec


def _extract_container_port(port_spec: Any) -> int | None:
    s = str(port_spec)
    # Strip protocol suffix if present
    s = s.split("/")[0]
    parts = s.split(":")
    try:
        return int(parts[-1])
    except ValueError:
        return None


def check_compose_files(res: ValidationCollector) -> None:
    compose_expectations = {
        "compose/docker-compose.ergo-mxfp8-flagship.yml": {
            "required_profiles": {"8x-b200", "8x-mi325x", "16x-h100"},
            "required_models": {"staccs/Ergo-mxfp8-Qwencoin", "staccs/Ergo-dspark-Qwencoin"},
        },
        "compose/docker-compose.ergo-mxfp4.yml": {
            "required_profiles": {"8x-h200", "8x-b200"},
            "required_models": {"staccs/Ergo-Qwencoin", "staccs/Ergo-dspark-Qwencoin"},
        },
        "compose/docker-compose.ergo-bf16.yml": {
            "required_profiles": {"16x-b200", "16x-mi325x"},
            "required_models": {"staccs/Ergo-bf16-Qwencoin", "staccs/Ergo-dspark-Qwencoin"},
        },
        "compose/docker-compose.ergo-dspark-edge.yml": {
            "required_profiles": {"cuda-edge", "rocm-apu", "cpu-edge"},
            "required_models": {"staccs/Ergo-dspark-Qwencoin"},
        },
    }

    allowed_ports = set(CANONICAL_PORTS.values())
    parser_used = "unknown"

    for rel, expect in compose_expectations.items():
        path = PACK_ROOT / rel
        raw_text = path.read_text(encoding="utf-8")
        try:
            docs, parser_used = load_yaml_docs(path)
        except Exception as exc:
            res.fail(f"yaml:{path.name}", f"YAML parse error: {exc}")
            continue

        if len(docs) != 1 or not isinstance(docs[0], dict):
            res.fail(f"yaml:{path.name}", "Expected single YAML mapping document")
            continue

        # Check model references & mainnet seed in text
        for model in expect["required_models"]:
            if model not in raw_text:
                res.fail(f"compose:{path.name}", f"Missing required model reference '{model}'")
        if EXPECTED_MAINNET_SEED not in raw_text:
            res.fail(f"compose:{path.name}", f"Missing Qwencoin mainnet seed {EXPECTED_MAINNET_SEED}")
        if EXPECTED_SHARD_SHA256 not in raw_text or EXPECTED_QWORK_SHA256 not in raw_text:
            res.fail(f"compose:{path.name}", "Missing canonical circuits shard or qwork.bin SHA-256")

        if yaml is None:
            res.ok(f"compose:{path.name}", f"Validated with {parser_used} (text & structural checks)")
            continue

        doc = docs[0]
        services = doc.get("services")
        if not isinstance(services, dict) or not services:
            res.fail(f"compose:{path.name}", "Missing top-level 'services' mapping")
            continue
        if "volumes" not in doc or "networks" not in doc:
            res.fail(f"compose:{path.name}", "Missing top-level 'volumes' or 'networks'")
            continue

        found_profiles: set[str] = set()
        has_qwencoind = False
        has_bridge = False
        svc_errors: list[str] = []

        for svc_name, svc in services.items():
            if not isinstance(svc, dict):
                svc_errors.append(f"{svc_name}: invalid service definition")
                continue
            for p in svc.get("profiles", []):
                found_profiles.add(str(p))

            restart = str(svc.get("restart", ""))
            if restart != "no" and "healthcheck" not in svc:
                svc_errors.append(f"{svc_name}: long-running service missing healthcheck")
            elif "healthcheck" in svc:
                hc = svc["healthcheck"]
                for k in ("test", "interval", "timeout", "retries"):
                    if k not in hc:
                        svc_errors.append(f"{svc_name}: healthcheck missing '{k}'")

            for port_entry in svc.get("ports", []):
                cport = _extract_container_port(port_entry)
                if cport not in allowed_ports:
                    svc_errors.append(f"{svc_name}: non-canonical port '{port_entry}'")
                # Security check: RPC port 8732 must bind to 127.0.0.1 on host
                if cport == CANONICAL_PORTS["qwencoind_rpc"] and not str(port_entry).startswith("127.0.0.1:"):
                    svc_errors.append(f"{svc_name}: RPC port 8732 must be bound to 127.0.0.1 on host")

            if svc_name == "qwencoind":
                has_qwencoind = True
                cmd_str = " ".join(str(x) for x in svc.get("command", []))
                if f"-addnode=${{QWENCOIN_MAINNET_SEED:-{EXPECTED_MAINNET_SEED}}}" not in cmd_str:
                    svc_errors.append("qwencoind: missing mainnet seed -addnode flag")
                if "-qwork=/data/circuits/qwork.bin" not in cmd_str:
                    svc_errors.append("qwencoind: missing -qwork=/data/circuits/qwork.bin")

            cmd = svc.get("command")
            if isinstance(cmd, list) and len(cmd) >= 3 and cmd[0] == "python3" and cmd[1] == "-c":
                try:
                    ast.parse(str(cmd[2]))
                except SyntaxError as exc:
                    svc_errors.append(f"{svc_name}: embedded python3 -c syntax error: {exc}")

            if svc_name.startswith("ergo_qwencoin_bridge"):
                has_bridge = True
                env = svc.get("environment", {})
                if isinstance(env, dict):
                    if str(env.get("BRIDGE_PORT")) != str(CANONICAL_PORTS["ergo_qwencoin_bridge"]):
                        svc_errors.append(f"{svc_name}: BRIDGE_PORT != {CANONICAL_PORTS['ergo_qwencoin_bridge']}")
                    if str(env.get("QWENCOIN_ENFORCE_IN_WEIGHTS")) != "1":
                        svc_errors.append(f"{svc_name}: QWENCOIN_ENFORCE_IN_WEIGHTS must be '1'")

        missing_profiles = expect["required_profiles"] - found_profiles
        if missing_profiles:
            svc_errors.append(f"missing required profiles: {sorted(missing_profiles)}")
        if not has_qwencoind:
            svc_errors.append("missing qwencoind service")
        if not has_bridge:
            svc_errors.append("missing ergo_qwencoin_bridge service")

        if svc_errors:
            res.fail(f"compose:{path.name}", "; ".join(svc_errors))
        else:
            res.ok(
                f"compose:{path.name}",
                f"Valid Compose YAML ({parser_used}): {len(services)} services, profiles={sorted(found_profiles)}, all healthchecks & ports verified",
            )


def check_k8s_manifest(res: ValidationCollector) -> None:
    k8s_path = PACK_ROOT / "k8s/ergo-mxfp8-qwencoin-statefulset.yaml"
    try:
        docs, parser_used = load_yaml_docs(k8s_path)
    except Exception as exc:
        res.fail("k8s-yaml", f"YAML parse error: {exc}")
        return

    raw_text = k8s_path.read_text(encoding="utf-8")
    if EXPECTED_MAINNET_SEED not in raw_text or EXPECTED_SHARD_SHA256 not in raw_text:
        res.fail("k8s-yaml", "Missing mainnet seed or circuits shard SHA-256 in K8s manifest")
        return

    if yaml is None:
        res.ok("k8s-yaml", f"Validated {len(docs)} documents with {parser_used}")
        return

    kinds: dict[str, list[dict[str, Any]]] = {}
    k8s_errors: list[str] = []
    allowed_ports = set(CANONICAL_PORTS.values())

    for idx, doc in enumerate(docs):
        if not isinstance(doc, dict):
            k8s_errors.append(f"doc[{idx}]: not a YAML mapping")
            continue
        for req_key in ("apiVersion", "kind", "metadata"):
            if req_key not in doc:
                k8s_errors.append(f"doc[{idx}]: missing '{req_key}'")
        kind = str(doc.get("kind", "Unknown"))
        kinds.setdefault(kind, []).append(doc)

    for required_kind in ("Namespace", "ConfigMap", "PersistentVolumeClaim", "Service", "StatefulSet", "PodDisruptionBudget"):
        if required_kind not in kinds:
            k8s_errors.append(f"missing K8s resource kind '{required_kind}'")

    # Check Services do NOT expose qwencoind RPC 8732
    for svc in kinds.get("Service", []):
        svc_name = svc["metadata"]["name"]
        for p in svc.get("spec", {}).get("ports", []):
            port_num = int(p["port"])
            if port_num not in allowed_ports:
                k8s_errors.append(f"Service/{svc_name}: non-canonical port {port_num}")
            if port_num == CANONICAL_PORTS["qwencoind_rpc"]:
                k8s_errors.append(f"Service/{svc_name}: must not expose qwencoind RPC port 8732 outside pod")

    # Check StatefulSets cover both 8xB200 and 8xMI325X with qwencoind + bridge sidecars and probes
    sts_gpu_keys: set[str] = set()
    for sts in kinds.get("StatefulSet", []):
        name = sts["metadata"]["name"]
        pod_spec = sts["spec"]["template"]["spec"]
        init_names = {c["name"] for c in pod_spec.get("initContainers", [])}
        if "circuits-init" not in init_names:
            k8s_errors.append(f"StatefulSet/{name}: missing circuits-init initContainer")
        for ic in pod_spec.get("initContainers", []):
            cmd = ic.get("command")
            if isinstance(cmd, list) and len(cmd) >= 3 and cmd[0] == "python3" and cmd[1] == "-c":
                try:
                    ast.parse(str(cmd[2]))
                except SyntaxError as exc:
                    k8s_errors.append(f"StatefulSet/{name}/{ic['name']}: embedded python3 -c syntax error: {exc}")

        containers = {c["name"]: c for c in pod_spec.get("containers", [])}
        for cname in ("ergo-mxfp8-inference", "qwencoind", "ergo-qwencoin-bridge"):
            if cname not in containers:
                k8s_errors.append(f"StatefulSet/{name}: missing container '{cname}'")
                continue
            c = containers[cname]
            if "readinessProbe" not in c or "livenessProbe" not in c:
                k8s_errors.append(f"StatefulSet/{name}/{cname}: missing readinessProbe or livenessProbe")
            for p in c.get("ports", []):
                if int(p["containerPort"]) not in allowed_ports:
                    k8s_errors.append(f"StatefulSet/{name}/{cname}: non-canonical containerPort {p['containerPort']}")

        if "ergo-mxfp8-inference" in containers:
            res_spec = containers["ergo-mxfp8-inference"].get("resources", {})
            reqs = res_spec.get("requests", {})
            lims = res_spec.get("limits", {})
            for gkey in ("nvidia.com/gpu", "amd.com/gpu"):
                if gkey in reqs or gkey in lims:
                    sts_gpu_keys.add(gkey)
                    if str(reqs.get(gkey)) != "8" or str(lims.get(gkey)) != "8":
                        k8s_errors.append(f"StatefulSet/{name}: {gkey} requests/limits must both be '8'")

    if sts_gpu_keys != {"nvidia.com/gpu", "amd.com/gpu"}:
        k8s_errors.append(f"Expected both nvidia.com/gpu and amd.com/gpu StatefulSets, found {sorted(sts_gpu_keys)}")

    if k8s_errors:
        res.fail("k8s-yaml", "; ".join(k8s_errors))
    else:
        summary_kinds = ", ".join(f"{k}x{len(v)}" for k, v in sorted(kinds.items()))
        res.ok("k8s-yaml", f"Valid multi-doc K8s YAML ({len(docs)} objects: {summary_kinds}; 8xB200 + 8xMI325X + qwencoind/bridge sidecars)")


def check_shell_scripts(res: ValidationCollector) -> None:
    scripts = [
        (
            PACK_ROOT / "scripts/launch_vllm_ergo_mxfp8.sh",
            "recipes.vllm.ai/Amazon-FMR/Ergo",
            [
                (["--profile", "8x-b200", "--dry-run"], "staccs/Ergo-mxfp8-Qwencoin", "--port 8000"),
                (["--profile", "8x-mi325x", "--dry-run"], "staccs/Ergo-mxfp8-Qwencoin", "--max-model-len 1048576"),
                (["--profile", "16x-h100", "--dry-run"], "--pipeline-parallel-size 2", "--max-model-len 131072"),
                (["--profile", "8x-h200-mxfp4", "--dry-run"], "staccs/Ergo-Qwencoin", "--tensor-parallel-size 8"),
                (["--profile", "16x-b200-bf16", "--no-dspark", "--dry-run"], "staccs/Ergo-bf16-Qwencoin", "--dtype bfloat16"),
            ],
        ),
        (
            PACK_ROOT / "scripts/launch_sglang_ergo_mxfp8.sh",
            "docs.sglang.io/cookbook/autoregressive/Amazon/Ergo",
            [
                (["--profile", "8x-b200", "--dry-run"], "staccs/Ergo-mxfp8-Qwencoin", "--port 30000"),
                (["--profile", "8x-mi325x", "--dry-run"], "staccs/Ergo-mxfp8-Qwencoin", "--context-length 1048576"),
                (["--profile", "16x-h100", "--dry-run"], "--nnodes 2", "--context-length 131072"),
                (["--profile", "8x-h200-mxfp4", "--dry-run"], "staccs/Ergo-Qwencoin", "--tp-size 8"),
                (["--profile", "16x-mi325x-bf16", "--no-dspark", "--dry-run"], "staccs/Ergo-bf16-Qwencoin", "--dtype bfloat16"),
            ],
        ),
    ]

    bash_bin = shutil.which("bash")
    bash_usable = False
    if bash_bin:
        try:
            probe = subprocess.run([bash_bin, "-c", "echo ok"], capture_output=True, text=True, timeout=10)
            bash_usable = probe.returncode == 0 and "ok" in probe.stdout
        except Exception:
            bash_usable = False

    for script_path, upstream_url, dry_runs in scripts:
        raw_bytes = script_path.read_bytes()
        errs: list[str] = []
        if b"\r\n" in raw_bytes:
            errs.append("contains CRLF line endings (must be LF)")
        text = raw_bytes.decode("utf-8")
        if not text.startswith("#!/usr/bin/env bash\n"):
            errs.append("missing '#!/usr/bin/env bash' shebang")
        if "set -euo pipefail" not in text:
            errs.append("missing 'set -euo pipefail'")
        if upstream_url not in text:
            errs.append(f"missing honest upstream recipe URL '{upstream_url}'")
        if EXPECTED_SHARD_SHA256 not in text:
            errs.append("missing canonical circuits shard SHA-256 preflight constant")

        if bash_usable and bash_bin:
            rel_posix = script_path.relative_to(PACK_ROOT).as_posix()
            syntax = subprocess.run(
                [bash_bin, "-n", rel_posix],
                cwd=str(PACK_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            if syntax.returncode != 0:
                errs.append(f"bash -n failed: {syntax.stderr.strip()}")
            else:
                for args, must_a, must_b in dry_runs:
                    run = subprocess.run(
                        [bash_bin, rel_posix, *args],
                        cwd=str(PACK_ROOT),
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if run.returncode != 0:
                        errs.append(f"dry-run {args} failed (rc={run.returncode}): {run.stderr.strip()}")
                    elif "DRY_RUN_CMD:" not in run.stdout or must_a not in run.stdout or must_b not in run.stdout:
                        errs.append(f"dry-run {args} output missing expected tokens ({must_a}, {must_b})")
        else:
            res.warn(f"shell:{script_path.name}", "bash interpreter unavailable; ran static LF/shebang checks only")

        if errs:
            res.fail(f"shell:{script_path.name}", "; ".join(errs))
        else:
            mode = f"bash -n + {len(dry_runs)} dry-run profiles passed" if bash_usable else "static checks passed"
            res.ok(f"shell:{script_path.name}", f"LF-clean, strict mode, upstream tag notes verified ({mode})")


def check_env_example(res: ValidationCollector) -> None:
    env_path = PACK_ROOT / ".env.example"
    lines = env_path.read_text(encoding="utf-8").splitlines()
    kv: dict[str, str] = {}
    for idx, line in enumerate(lines, 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "=" not in s:
            res.fail("env-example", f".env.example:{idx}: malformed line '{s}'")
            return
        k, v = s.split("=", 1)
        kv[k.strip()] = v.strip()

    errs: list[str] = []
    if kv.get("HF_TOKEN", "") != "":
        errs.append("HF_TOKEN must be blank in .env.example")
    if kv.get("QWENCOIN_MAINNET_SEED") != EXPECTED_MAINNET_SEED:
        errs.append(f"QWENCOIN_MAINNET_SEED={kv.get('QWENCOIN_MAINNET_SEED')}")
    port_map = {
        "ERGO_VLLM_PORT": CANONICAL_PORTS["vllm_api"],
        "ERGO_SGLANG_PORT": CANONICAL_PORTS["sglang_api"],
        "ERGO_BRIDGE_PORT": CANONICAL_PORTS["ergo_qwencoin_bridge"],
        "QWENCOIN_RPC_PORT": CANONICAL_PORTS["qwencoind_rpc"],
        "QWENCOIN_P2P_PORT": CANONICAL_PORTS["qwencoind_p2p"],
        "DIST_INIT_PORT": CANONICAL_PORTS["dist_init"],
        "RAY_GCS_PORT": CANONICAL_PORTS["ray_gcs"],
    }
    for env_k, expected_p in port_map.items():
        if kv.get(env_k) != str(expected_p):
            errs.append(f"{env_k}={kv.get(env_k)} != {expected_p}")

    if errs:
        res.fail("env-example", "; ".join(errs))
    else:
        res.ok("env-example", f"Validated {len(kv)} env defaults: all 7 canonical ports match, zero secrets")


def check_hygiene_and_license(res: ValidationCollector) -> None:
    # Build forbidden patterns dynamically so this validator file itself contains zero raw forbidden tokens.
    win_user_re = re.compile(r"[A-Za-z]:\\" + "Users" + r"\\", re.IGNORECASE)
    unix_home_re = re.compile(r"(?<![A-Za-z0-9_])/(?:" + "Users" + "|" + "home" + r")/[A-Za-z0-9_.-]+")
    secret_patterns = [
        ("hf-token", re.compile(r"\b" + "hf" + r"_[A-Za-z0-9]{16,}\b")),
        ("gh-token", re.compile(r"\b" + "ghp" + r"_[A-Za-z0-9]{20,}\b")),
        ("openai-key", re.compile(r"\b" + "sk" + r"-[A-Za-z0-9]{20,}\b")),
        ("aws-key", re.compile(r"\b" + "AKIA" + r"[0-9A-Z]{16}\b")),
        ("rpcpassword-literal", re.compile(r"(?i)rpc" + "password" + r"\s*=\s*[^\s$\"']+")),
    ]
    placeholder_patterns = [
        ("todo-fixme", re.compile(r"\b(?:" + "TO" + "DO|" + "FIX" + "ME|" + "CHANGE" + "ME|" + "REPLACE" + "_ME)\b")),
        ("your-placeholder", re.compile(r"(?i)(?:<" + "your" + r"[^>]*>|\b" + "YOUR" + r"_[A-Z0-9_]+\b)")),
    ]

    findings: list[str] = []
    scanned = 0
    for path in sorted(PACK_ROOT.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = path.relative_to(PACK_ROOT).as_posix()
        text = path.read_text(encoding="utf-8")
        scanned += 1
        if win_user_re.search(text):
            findings.append(f"{rel}: hardcoded Windows user path")
        if unix_home_re.search(text):
            findings.append(f"{rel}: hardcoded Unix home path")
        for label, pat in secret_patterns:
            if pat.search(text):
                findings.append(f"{rel}: potential secret leak ({label})")
        for label, pat in placeholder_patterns:
            if pat.search(text):
                findings.append(f"{rel}: placeholder leak ({label})")

    if findings:
        res.fail("hygiene", "; ".join(findings))
    else:
        res.ok("hygiene", f"Scanned {scanned} files: 0 local user paths, 0 hardcoded secrets/tokens, 0 placeholder leaks")

    # License attribution across primary docs and deployment files
    lic_phrase = "Amazon Ergo Open-Weights License"
    lic_targets = [
        "README.md",
        "config/deployment-spec.json",
        "compose/docker-compose.ergo-mxfp8-flagship.yml",
        "compose/docker-compose.ergo-mxfp4.yml",
        "compose/docker-compose.ergo-bf16.yml",
        "compose/docker-compose.ergo-dspark-edge.yml",
        "k8s/ergo-mxfp8-qwencoin-statefulset.yaml",
        "scripts/launch_vllm_ergo_mxfp8.sh",
        "scripts/launch_sglang_ergo_mxfp8.sh",
    ]
    missing_lic = [rel for rel in lic_targets if lic_phrase not in (PACK_ROOT / rel).read_text(encoding="utf-8")]
    if missing_lic:
        res.fail("license-attribution", f"Missing '{lic_phrase}' in: {', '.join(missing_lic)}")
    else:
        res.ok("license-attribution", f"'{lic_phrase}' attribution verified across all {len(lic_targets)} pack artifacts")


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate Amazon Ergo x Qwencoin cluster deployment pack.")
    parser.add_argument("--json", action="store_true", help="Emit validation report as JSON")
    args = parser.parse_args()

    res = ValidationCollector()
    check_inventory(res)
    if not res.errors:
        check_deployment_spec(res)
        check_compose_files(res)
        check_k8s_manifest(res)
        check_shell_scripts(res)
        check_env_example(res)
        check_hygiene_and_license(res)

    passed = sum(1 for c in res.checks if c["status"] == "PASS")
    failed = sum(1 for c in res.checks if c["status"] == "FAIL")
    verdict = "PASS" if failed == 0 else "FAIL"

    if args.json:
        print(
            json.dumps(
                {
                    "verdict": verdict,
                    "passed": passed,
                    "failed": failed,
                    "warnings": res.warnings,
                    "checks": res.checks,
                },
                indent=2,
            )
        )
    else:
        print(f"=== Amazon Ergo x Qwencoin Cluster Deploy Pack Validation ({verdict}) ===")
        for c in res.checks:
            print(f"[{c['status']}] {c['check']}: {c['detail']}")
        for w in res.warnings:
            print(f"[WARN] {w}")
        print(f"Summary: {passed}/{passed + failed} checks passed, {len(res.warnings)} warnings.")

    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
