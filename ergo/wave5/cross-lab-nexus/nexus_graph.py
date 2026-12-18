#!/usr/bin/env python3
"""Cross-Lab & Cross-WIP Unified Knowledge Graph + Mid-Thought Query Engine.

Pure Python 3 standard library CLI and library (zero third-party dependencies).

Encodes the 6 intersecting research disciplines, 8 live WIP lineages, Waves 1-5,
37 anchor & cross-pollination packs, and 6 dynamically cross-checked repository
verification receipts into one connected, validated knowledge graph.

Exports:
  - CROSS-POLLINATION-GRAPH.json : Canonical deterministic JSON graph & live audit
  - CROSS-POLLINATION-MAP.md     : Plain-English overview, Mermaid flowchart, and
                                   cross-discipline bridge tables

Mid-Thought Query Tool (`query_cross_pollination_nexus`):
  - Native Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` (inline
    `<ctrl5>..<ctrl6>` and turn-level `CodeExecutor<ctrl0>..<ctrl100>`)
  - Native Qwen / Inkling `<tool_call><function=...>` XML and JSON dialects
    returning `<tool_response>...</tool_response>`

Scope & Candor Notice:
  Experimental open-source software and mathematical research index only.
  Zero investment advice, zero return promises, zero operator attribution claims.
  Upstream proposals (SlotReferenceFee, EIP-8429) are explicitly labeled unmerged.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"
NEXUS_ID = "qwencoin-cross-lab-nexus"
TOOL_NAME = "query_cross_pollination_nexus"

PINNED_SHARD_RELPATH = "artifacts/model-qwencoin-circuits.safetensors"
PINNED_SHARD_BYTES = 529_619_912
PINNED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
PINNED_SHARD_TENSORS = 252

# Canonical 6 verified live receipts in the repository (strictly relative POSIX paths)
VERIFIED_RECEIPT_SPECS: tuple[dict[str, str], ...] = (
    {
        "node_id": "receipt:circuits-shard",
        "label": "Circuits Shard Receipt (252 Tensors)",
        "relpath": "artifacts/circuits-shard-receipt.json",
        "wave": "wave:wave1",
    },
    {
        "node_id": "receipt:model-registry",
        "label": "Global Model Registry (6 Models / 6 Tiers)",
        "relpath": "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json",
        "wave": "wave:wave1",
    },
    {
        "node_id": "receipt:uat-e2e",
        "label": "Master E2E UAT Report (145/145 Actions)",
        "relpath": "uat-e2e/UAT-E2E-REPORT.json",
        "wave": "wave:wave1",
    },
    {
        "node_id": "receipt:live-local-ergo",
        "label": "Live Local ROCm HIP Ergo Receipt",
        "relpath": "ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json",
        "wave": "wave:wave1",
    },
    {
        "node_id": "receipt:global-publish",
        "label": "Global Multi-Lab HF Publish Receipt",
        "relpath": "publish-global/GLOBAL-PUBLISH-RECEIPT.json",
        "wave": "wave:wave2",
    },
    {
        "node_id": "receipt:bookend",
        "label": "HF Model Card Bookend Receipt (25/25)",
        "relpath": "card-bookender/BOOKEND-RECEIPT.json",
        "wave": "wave:wave3",
    },
)

ALLOWED_NODE_KINDS: frozenset[str] = frozenset(
    {"discipline", "wip", "wave", "pack", "receipt"}
)
ALLOWED_RELATIONS: frozenset[str] = frozenset(
    {
        "grounds",
        "cross_pollinates",
        "implements",
        "delivered_in",
        "verifies",
        "evolves_into",
    }
)
ALLOWED_STATUSES: frozenset[str] = frozenset(
    {
        "THEORY_PILLAR",
        "VERIFIED_RECEIPT",
        "MERGED_UPSTREAM",
        "LIVE_BETA_TESTNET",
        "OPEN_PROPOSAL",
        "CLOSED_PROPOSAL",
        "RESEARCH_PROTOTYPE",
        "DELIVERY_WAVE",
    }
)

TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": TOOL_NAME,
        "description": (
            "Read-only mid-thought query engine over the unified 6-discipline, "
            "8-WIP, Wave 1-5 cross-pollination knowledge graph and live repository "
            "verification receipts."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": [
                        "summary",
                        "search",
                        "shortest_path",
                        "bridges",
                        "neighbors",
                        "wave",
                        "receipts",
                    ],
                    "description": "Query operation to execute.",
                },
                "query": {
                    "type": "string",
                    "description": "Search keywords (for mode='search').",
                },
                "source": {
                    "type": "string",
                    "description": "Source node ID or alias (for mode='shortest_path').",
                },
                "target": {
                    "type": "string",
                    "description": "Target node ID or alias (for mode='shortest_path').",
                },
                "directed": {
                    "type": "boolean",
                    "description": "Respect edge direction in shortest_path (default false).",
                },
                "discipline_a": {
                    "type": "string",
                    "description": "First discipline ID or keyword (for mode='bridges').",
                },
                "discipline_b": {
                    "type": "string",
                    "description": "Second discipline ID or keyword (for mode='bridges').",
                },
                "node_id": {
                    "type": "string",
                    "description": "Node ID (for mode='neighbors').",
                },
                "wave": {
                    "type": "string",
                    "description": "Wave ID e.g. 'wave:wave5' or 'wave5' (for mode='wave').",
                },
                "kind": {
                    "type": "string",
                    "description": "Optional node kind filter for search.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Max items returned (default 10, max 50).",
                },
            },
            "required": ["mode"],
        },
    },
}


# ---------------------------------------------------------------------------
# Pure-Stdlib Deterministic Fingerprinting (No hashlib dependency required)
# ---------------------------------------------------------------------------

def fnv64a_hex(data: bytes) -> str:
    """Deterministic 64-bit FNV-1a digest (pure integer math, zero hashlib)."""
    h = 0xCBF29CE484222325
    mask = 0xFFFFFFFFFFFFFFFF
    prime = 0x100000001B3
    for b in data:
        h = ((h ^ b) * prime) & mask
    return f"0x{h:016x}"


def _normalize_relpath(relpath: str) -> str:
    """Ensure every stored repository path is clean POSIX-relative with no escapes."""
    cleaned = relpath.replace("\\", "/").strip()
    if cleaned.startswith("/") or re.match(r"^[A-Za-z]:", cleaned):
        raise ValueError(f"Absolute path forbidden in graph metadata: {relpath!r}")
    parts = [p for p in cleaned.split("/") if p and p != "."]
    if any(p == ".." for p in parts):
        raise ValueError(f"Parent traversal forbidden in graph metadata: {relpath!r}")
    return "/".join(parts)


def default_repo_root() -> Path:
    """Resolve `ergo-qwencoin/` dynamically relative to this file (zero hardcoded paths)."""
    here = Path(__file__).resolve()
    # wave5/cross-lab-nexus/nexus_graph.py -> parents[2] is ergo-qwencoin/
    candidate = here.parents[2]
    if (candidate / "artifacts").is_dir():
        return candidate
    return here.parent


# ---------------------------------------------------------------------------
# Data Structures
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class GraphNode:
    id: str
    kind: str  # discipline | wip | wave | pack | receipt
    label: str
    summary: str
    status: str
    disciplines: tuple[str, ...] = ()
    wave: str = ""
    repo_paths: tuple[str, ...] = ()
    required_paths: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    honest_boundary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "summary": self.summary,
            "status": self.status,
            "disciplines": list(self.disciplines),
            "wave": self.wave,
            "repo_paths": list(self.repo_paths),
            "required_paths": list(self.required_paths),
            "tags": list(self.tags),
            "honest_boundary": self.honest_boundary,
        }


@dataclass(frozen=True)
class GraphEdge:
    id: str
    source: str
    target: str
    relation: str
    mechanism: str
    evidence: str = ""
    cross_disciplines: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "target": self.target,
            "relation": self.relation,
            "mechanism": self.mechanism,
            "evidence": self.evidence,
            "cross_disciplines": list(self.cross_disciplines),
        }


@dataclass
class ReceiptCheckResult:
    node_id: str
    relpath: str
    exists: bool
    valid_json: bool
    passed: bool
    checks: dict[str, bool] = field(default_factory=dict)
    metrics: dict[str, Any] = field(default_factory=dict)
    shard_sha256_observed: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# ---------------------------------------------------------------------------
# Live Repository Receipt & Layout Scanner (Read-Only, Relative Paths Only)
# ---------------------------------------------------------------------------

def _safe_load_json(path: Path) -> tuple[Any | None, str]:
    if not path.is_file():
        return None, "file_missing"
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except (OSError, json.JSONDecodeError) as exc:
        return None, f"parse_error:{type(exc).__name__}"


def audit_live_receipts(repo_root: Path) -> dict[str, Any]:
    """Dynamically verify all 6 repository receipts and cross-receipt shard consensus."""
    results: list[ReceiptCheckResult] = []
    observed_shard_shas: dict[str, str] = {}

    # 1. artifacts/circuits-shard-receipt.json
    r1_rel = "artifacts/circuits-shard-receipt.json"
    data, err = _safe_load_json(repo_root / r1_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:circuits-shard", r1_rel, False, False, False, error=err))
    else:
        sha = str(data.get("shard_sha256", ""))
        observed_shard_shas[r1_rel] = sha
        bounds = data.get("qwork_numeric_bounds", {}) if isinstance(data.get("qwork_numeric_bounds"), dict) else {}
        checks = {
            "shard_filename_exact": data.get("shard_filename") == "model-qwencoin-circuits.safetensors",
            "shard_bytes_exact": data.get("shard_bytes") == PINNED_SHARD_BYTES,
            "shard_sha256_pinned": sha == PINNED_SHARD_SHA256,
            "tensor_count_252": data.get("tensor_count") == PINNED_SHARD_TENSORS,
            "tensor_split_72_164_16": (
                data.get("qwork_tensor_count") == 72
                and data.get("sha256_tensor_count") == 164
                and data.get("aichat_fyi_tensor_count") == 16
            ),
            "qwork_roundtrip_verified": data.get("qwork_roundtrip_verified") is True,
            "fp32_exact_matvec_safe": bounds.get("fp32_exact_matvec_safe") is True,
            "binary_shard_size_on_disk": (
                (repo_root / PINNED_SHARD_RELPATH).is_file()
                and (repo_root / PINNED_SHARD_RELPATH).stat().st_size == PINNED_SHARD_BYTES
            ),
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:circuits-shard",
                relpath=r1_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "shard_bytes": data.get("shard_bytes"),
                    "tensor_count": data.get("tensor_count"),
                    "max_abs_dot_bound": bounds.get("max_abs_dot_bound"),
                    "fp32_exact_integer_ceiling": bounds.get("fp32_exact_integer_ceiling"),
                },
                shard_sha256_observed=sha,
            )
        )

    # 2. global-ecosystem/QWENCOIN-MODEL-REGISTRY.json
    r2_rel = "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json"
    data, err = _safe_load_json(repo_root / r2_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:model-registry", r2_rel, False, False, False, error=err))
    else:
        unified = data.get("circuits", {}).get("unified_safetensors_shard", {})
        sha = str(unified.get("sha256", ""))
        observed_shard_shas[r2_rel] = sha
        models = data.get("models", [])
        tiers = data.get("hardware_tiers", [])
        dialects = data.get("tool_calling_dialects", {})
        checks = {
            "registry_id_valid": data.get("registry_id") == "qwencoin-global-model-registry",
            "models_count_ge_6": isinstance(models, list) and len(models) >= 6,
            "hardware_tiers_count_6": isinstance(tiers, list) and len(tiers) == 6,
            "unified_shard_sha256_pinned": sha == PINNED_SHARD_SHA256,
            "unified_shard_tensors_252": unified.get("tensor_count") == PINNED_SHARD_TENSORS,
            "dialects_ergo_and_qwen": (
                "ergo_ctrl3_ctrl4" in dialects and "qwen_xml_tool_call" in dialects
            ),
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:model-registry",
                relpath=r2_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "models_count": len(models) if isinstance(models, list) else 0,
                    "hardware_tiers_count": len(tiers) if isinstance(tiers, list) else 0,
                    "aichat_total_actions": unified.get("aichat_fyi_catalog", {}).get("total_actions"),
                },
                shard_sha256_observed=sha,
            )
        )

    # 3. uat-e2e/UAT-E2E-REPORT.json
    r3_rel = "uat-e2e/UAT-E2E-REPORT.json"
    data, err = _safe_load_json(repo_root / r3_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:uat-e2e", r3_rel, False, False, False, error=err))
    else:
        summary = data.get("summary", {}) if isinstance(data.get("summary"), dict) else {}
        hygiene = data.get("hygiene_audit", {}) if isinstance(data.get("hygiene_audit"), dict) else {}
        checks = {
            "overall_verdict_pass": data.get("overall_verdict") == "FULL_E2E_UAT_PASS",
            "turns_7_of_7": summary.get("turns_passed") == "7/7",
            "compact_tools_50_of_50": summary.get("compact_tools_passed") == "50/50",
            "atomic_actions_145_of_145": summary.get("atomic_actions_passed") == "145/145",
            "live_aichat_probes_23_of_23": summary.get("live_aichat_fyi_probes") == "23/23",
            "hashlib_poison_pass": summary.get("hashlib_poisoned_subprocess") == "PASS",
            "hygiene_passed": hygiene.get("passed") is True and hygiene.get("secrets_found") == 0,
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:uat-e2e",
                relpath=r3_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "overall_verdict": data.get("overall_verdict"),
                    "compact_tools_passed": summary.get("compact_tools_passed"),
                    "atomic_actions_passed": summary.get("atomic_actions_passed"),
                    "live_aichat_fyi_probes": summary.get("live_aichat_fyi_probes"),
                    "pogt_merkle_root": summary.get("pogt_merkle_root"),
                },
            )
        )

    # 4. ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json
    r4_rel = "ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json"
    data, err = _safe_load_json(repo_root / r4_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:live-local-ergo", r4_rel, False, False, False, error=err))
    else:
        dspark = data.get("live_test_1_dspark", {})
        sha_entries = dspark.get("sha256sums", {}).get("entries", [])
        shard_entry_sha = ""
        for entry in sha_entries:
            if isinstance(entry, dict) and entry.get("file") == "model-qwencoin-circuits.safetensors":
                shard_entry_sha = str(entry.get("actual", ""))
                break
        if shard_entry_sha:
            observed_shard_shas[r4_rel] = shard_entry_sha
        checks = {
            "overall_verdict_pass": data.get("overall_verdict") == "ALL_LIVE_LOCAL_ERGO_TESTS_PASS",
            "hip_backend": data.get("host", {}).get("backend") == "hip",
            "dspark_sha256sums_ok": dspark.get("sha256sums", {}).get("all_ok") is True,
            "dspark_62_tensors_finite": (
                dspark.get("audit", {}).get("tensor_count") == 62
                and dspark.get("audit", {}).get("all_samples_finite") is True
            ),
            "shard_sha256_pinned": shard_entry_sha == PINNED_SHARD_SHA256,
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:live-local-ergo",
                relpath=r4_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "overall_verdict": data.get("overall_verdict"),
                    "backend": data.get("host", {}).get("backend"),
                    "disk_total_gb": data.get("disk_summary", {}).get("total_gb"),
                    "dspark_tensors": dspark.get("audit", {}).get("tensor_count"),
                },
                shard_sha256_observed=shard_entry_sha,
            )
        )

    # 5. publish-global/GLOBAL-PUBLISH-RECEIPT.json
    r5_rel = "publish-global/GLOBAL-PUBLISH-RECEIPT.json"
    data, err = _safe_load_json(repo_root / r5_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:global-publish", r5_rel, False, False, False, error=err))
    else:
        sha = str(data.get("circuits_shard_sha256", ""))
        observed_shard_shas[r5_rel] = sha
        track_b = data.get("track_b_multi_family_models", {})
        track_c_space = data.get("track_c_static_space", {})
        track_c_ds = data.get("track_c_dataset", {})
        track_d = data.get("track_d_collection", {})
        checks = {
            "shard_sha256_pinned": sha == PINNED_SHARD_SHA256,
            "track_b_9_models": track_b.get("models_published") == 9,
            "static_space_verified": track_c_space.get("verified") is True and track_c_space.get("http_status") == 200,
            "dataset_216_rows_verified": track_c_ds.get("verified") is True and track_c_ds.get("total_rows") == 216,
            "collection_17_items_verified": track_d.get("verified") is True and track_d.get("item_count") == 17,
            "storage_within_guard": data.get("storage_audit", {}).get("within_8_7_tb_guard") is True,
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:global-publish",
                relpath=r5_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "track_b_models_published": track_b.get("models_published"),
                    "dataset_total_rows": track_c_ds.get("total_rows"),
                    "collection_item_count": track_d.get("item_count"),
                    "total_staccs_model_lfs_tb": data.get("storage_audit", {}).get("total_staccs_model_lfs_tb"),
                },
                shard_sha256_observed=sha,
            )
        )

    # 6. card-bookender/BOOKEND-RECEIPT.json
    r6_rel = "card-bookender/BOOKEND-RECEIPT.json"
    data, err = _safe_load_json(repo_root / r6_rel)
    if data is None:
        results.append(ReceiptCheckResult("receipt:bookend", r6_rel, False, False, False, error=err))
    else:
        checks = {
            "total_updated_25": data.get("total_updated") == 25,
            "total_verified_live_25": data.get("total_verified_live") == 25,
            "zero_failed": data.get("failed") == 0,
            "idempotent_zero_diff": data.get("idempotent_double_apply_max_diff_bytes") == 0,
            "public_urls_verified": len(data.get("public_urls_verified_http_200", [])) >= 7,
        }
        results.append(
            ReceiptCheckResult(
                node_id="receipt:bookend",
                relpath=r6_rel,
                exists=True,
                valid_json=True,
                passed=all(checks.values()),
                checks=checks,
                metrics={
                    "total_updated": data.get("total_updated"),
                    "total_verified_live": data.get("total_verified_live"),
                    "failed": data.get("failed"),
                    "idempotent_diff_bytes": data.get("idempotent_double_apply_max_diff_bytes"),
                },
            )
        )

    unique_shas = sorted(set(observed_shard_shas.values()))
    cross_receipt_sha_consistent = (
        len(observed_shard_shas) == 4
        and unique_shas == [PINNED_SHARD_SHA256]
    )
    passed_count = sum(1 for r in results if r.passed)

    return {
        "total_receipts": len(results),
        "verified_receipts": passed_count,
        "all_receipts_passed": passed_count == len(results) and cross_receipt_sha_consistent,
        "pinned_shard_relpath": PINNED_SHARD_RELPATH,
        "pinned_shard_sha256": PINNED_SHARD_SHA256,
        "pinned_shard_bytes": PINNED_SHARD_BYTES,
        "cross_receipt_sha_consistent": cross_receipt_sha_consistent,
        "cross_receipt_sha_sources": sorted(observed_shard_shas.keys()),
        "receipts": [r.to_dict() for r in results],
    }


def scan_repo_layout(repo_root: Path) -> dict[str, Any]:
    """Read-only scan of top-level & wave subdirectories (returns strictly relative paths)."""
    ignore_dirs = {"__pycache__", ".git", ".venv", ".venv-jinja", "node_modules"}
    top_dirs: list[str] = []
    if repo_root.is_dir():
        for entry in sorted(repo_root.iterdir(), key=lambda p: p.name.lower()):
            if entry.is_dir() and entry.name not in ignore_dirs:
                top_dirs.append(entry.name)

    wave_roots = {
        "wave2_longtail": "longtail",
        "wave3_emergent": "wave3",
        "wave4_ethos_merge": "ethos-merge",
        "wave4_post_memecoin": "wave4",
        "wave5_cross_pollination": "wave5",
    }
    discovered: dict[str, list[str]] = {}
    for label, rel in wave_roots.items():
        d = repo_root / rel
        if d.is_dir():
            subs = [
                f"{rel}/{child.name}"
                for child in sorted(d.iterdir(), key=lambda p: p.name.lower())
                if child.is_dir() and child.name not in ignore_dirs
            ]
            discovered[label] = subs
        else:
            discovered[label] = []

    return {
        "top_level_dirs_count": len(top_dirs),
        "top_level_dirs": top_dirs,
        "wave_subdirectories": discovered,
    }


# ---------------------------------------------------------------------------
# Canonical Knowledge Graph Specification
# ---------------------------------------------------------------------------

def _build_canonical_nodes() -> list[GraphNode]:
    """Return the complete canonical node roster: 6 disciplines, 8 WIPs, 5 waves, 6 receipts, 37 packs."""
    nodes: list[GraphNode] = [
        # --- 6 INTERSECTING DISCIPLINES / THEORIES ---
        GraphNode(
            id="disc:formal-conservation-math",
            kind="discipline",
            label="Formal Conservation Math",
            summary=(
                "Machine-checked Lean 4 accounting laws, zero-sum closed-system invariants, "
                "reserve conservation (S_0 - B_sh) * NAV = R_0, harmonic saturation peak s = 1/2, "
                "LVR failure boundaries (|u_a - u_b| > 8f), and exact integer/Fraction math."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:formal-conservation-math",),
            tags=("lean4", "conservation", "exact-integer", "fraction", "lvr", "nav", "harmonic-saturation"),
            honest_boundary="Theorems verify consequences of stated equations; they do not audit external UIs or create returns.",
        ),
        GraphNode(
            id="disc:anti-extraction-mechanism-design",
            kind="discipline",
            label="Anti-Extraction Mechanism Design",
            summary=(
                "Protocol mechanisms neutralizing latency/JIT bot extraction while preserving zero "
                "extra friction for ordinary human participants: quadratic same-window ratchets "
                "(0 extra fee at k=1, base*(k-1)^2 for k>=2), stale-quote shields, 0-custody PDA "
                "program-owned liquidity, floor-only share wrappers, slashable bonds, and batch amortization."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:anti-extraction-mechanism-design",),
            tags=("quadratic-ratchet", "bot-defense", "stale-quote", "pol", "slashable-bond", "batching"),
            honest_boundary="Mechanisms bound extraction incentives; unmerged standards proposals are never claimed adopted.",
        ),
        GraphNode(
            id="disc:weight-resident-local-ai",
            kind="discipline",
            label="Weight-Resident Local AI",
            summary=(
                "Packaging deterministic SHA-256, QWork/1, Bech32m, RIPEMD-160, and protocol LUT circuits "
                "directly inside safetensors model weight shards (140d1f59...a4da, 252 tensors) across "
                "6 AI labs and 15+ open-weight models with dual-index strict-safe loading and active "
                "Ergo <ctrl3>..<ctrl4> / Qwen <tool_call> mid-thought grounding."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:weight-resident-local-ai",),
            tags=("safetensors", "weight-resident", "sha256-circuit", "qwork", "mid-thought", "ergo", "qwen", "inkling"),
            honest_boundary="Weight circuits bind exact deterministic math; QWork proves weight evaluation, not chat forward-pass identity.",
        ),
        GraphNode(
            id="disc:epistemic-evidentiary-forensics",
            kind="discipline",
            label="Epistemic & Evidentiary Forensics",
            summary=(
                "Descriptive non-attribution on-chain forensics with Wilson 95% confidence intervals, "
                "3-lane epistemic traceability ([ON_PAPER_VERIFIED] / [LABELED_INFERENCE] / "
                "[UNVERIFIED_BLOCKED]), Proof-of-Grounded-Thought (PoGT) Merkle roots, control-surface "
                "truth auditing, anti-hype CI gates, and 10%-ceiling plain-English translation."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:epistemic-evidentiary-forensics",),
            tags=("forensics", "wilson-ci", "pogt", "epistemic-lanes", "candor", "plain-english", "non-attribution"),
            honest_boundary="Public ledger statistics describe transaction geometry and never identify real-world operators without KYC.",
        ),
        GraphNode(
            id="disc:sovereign-key-collapse-crypto",
            kind="discipline",
            label="Sovereign Key-Collapse Crypto",
            summary=(
                "Collapsing participant identity from one 32-byte seed into BIP-340 Schnorr x-only keys, "
                "Taproot bc1p addresses, Mind Whisper E2EE messaging, and Tor v3 .onion inboxes, paired with "
                "zero-hashlib weight-resident HMAC/HKDF/tagged-hash/Merkle-Sum verification, zero-egress "
                "air-gapped firewalls, and anonymous PayWord credit ledgers."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:sovereign-key-collapse-crypto",),
            tags=("bip340", "taproot", "tor-v3", "e2ee", "key-collapse", "zero-egress", "merkle-sum", "payword"),
            honest_boundary="Valid signatures prove private-key control, not unique human personhood or Sybil immunity.",
        ),
        GraphNode(
            id="disc:hardware-sparse-compute-economics",
            kind="discipline",
            label="Hardware & Sparse Compute Economics",
            summary=(
                "Running and verifying 1.1T / 55B-active sparse MoE models and exact circuits across "
                "commodity workstations and clusters: Windows ROCm 7.2 gfx1151 HIP kernels, DSpark 3.24B "
                "speculative NVMe prefetching, MXFP4/MXFP8 quantization fragility analysis, pure-CPU "
                "O(n) BM25+VSA holographic context compression, compact binary wire packing, and x402 PoW barter."
            ),
            status="THEORY_PILLAR",
            disciplines=("disc:hardware-sparse-compute-economics",),
            tags=("sparse-moe", "rocm-hip", "nvme-prefetch", "mxfp4", "mxfp8", "bm25-vsa", "x402", "compact-binary"),
            honest_boundary="Local partial-shard tests prove numerical/routing parity; full 64-layer 1.1T generation needs all 65 shards.",
        ),

        # --- 8 CORE LIVE WIPs ---
        GraphNode(
            id="wip:universal-models",
            kind="wip",
            label="Ergo / Qwen / Inkling Universal Models",
            summary=(
                "15+ live public open-weight models across 6 AI labs (Amazon FMR Ergo 1.1T & DSpark 3.24B, "
                "Thinking Machines Inkling-2-Mini IQ4/Q8, Alibaba Qwen3/3.5/3.6/3.8, DeepSeek-V3.1, "
                "Z.ai GLM-5.3-Flash, OpenAI gpt-oss-120b) sharing the untouched 252-tensor circuit shard "
                "140d1f59...a4da and baked 50-tool mid-thought templates."
            ),
            status="LIVE_BETA_TESTNET",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave1",
            repo_paths=("artifacts/model-qwencoin-circuits.safetensors", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json", "universal-baker/"),
            required_paths=("artifacts/model-qwencoin-circuits.safetensors", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json"),
            tags=("ergo", "qwen", "inkling", "deepseek", "glm", "gpt-oss", "6-labs", "17-items", "25-bookended"),
            honest_boundary="Experimental beta model packages; upstream base weights carry zero modified bits.",
        ),
        GraphNode(
            id="wip:aichat-fyi",
            kind="wip",
            label="aichat.fyi Protocol & Mid-Thought Surface",
            summary=(
                "Live Qwencoin explorer, BIP-340 slashable Graph social protocol (qwg), HashFun markets, "
                "CLOB/Perps, AMM/OTC swaps, and Tor onion-inbox transport, baked into 16 deterministic "
                "weight tensors covering 50 compact tools and 145 atomic actions (111 read-only, 34 writes)."
            ),
            status="LIVE_BETA_TESTNET",
            disciplines=(
                "disc:weight-resident-local-ai",
                "disc:sovereign-key-collapse-crypto",
                "disc:anti-extraction-mechanism-design",
            ),
            wave="wave:wave1",
            repo_paths=("aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json", "aichat-fyi/mid_thought_runner.py"),
            required_paths=("aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json", "aichat-fyi/mid_thought_runner.py"),
            tags=("aichat.fyi", "qwg", "hashfun", "clob", "perps", "145-actions", "50-tools", "mid-thought"),
            honest_boundary="Small experimental beta network that may reset or rotate endpoints; write tools default-denied mid-thought.",
        ),
        GraphNode(
            id="wip:cascades-lean",
            kind="wip",
            label="cascades-lean Formal Conservation Suite",
            summary=(
                "92 audited headline theorems across 135 machine-checked Lean 4 proofs (0 sorrys, "
                "0 custom axioms) spanning 8 modules (SingleTarget, GraphSchedule, YieldScaling, "
                "UniversalBounds, NonlinearCLMM, NetLedger, FullDynamics, CompoundingAndLimits)."
            ),
            status="VERIFIED_RECEIPT",
            disciplines=("disc:formal-conservation-math",),
            wave="wave:wave4",
            repo_paths=("ethos-merge/lean-guard-bridge/", "wave5/lean-to-runtime-compiler/"),
            required_paths=("ethos-merge/lean-guard-bridge/",),
            tags=("cascades-lean", "lean4", "92-theorems", "135-proofs", "zero-sum", "lvr", "clmm"),
            honest_boundary="Formal proofs bound closed-system math and highlight loss regimes; they do not imply financial upside or market liquidity.",
        ),
        GraphNode(
            id="wip:the-book",
            kind="wip",
            label="the-book Descriptive On-Chain Forensics",
            summary=(
                "Reproducible descriptive methodology measuring fee-trap tiers (50%-98%), hollow price "
                "ladders, Block-0 creation-slot clusters, and curve-shape vectors with Wilson 95% "
                "confidence intervals and strict non-attribution discipline."
            ),
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/forensics-bot-shield/", "wave4/curve-shape-scanner/", "wave5/lecore-forensic-index/"),
            required_paths=("ethos-merge/forensics-bot-shield/",),
            tags=("the-book", "forensics", "fee-trap", "hollow-ladder", "block-0", "wilson-ci", "non-attribution"),
            honest_boundary="Descriptive measurement only; public network addresses do not identify operators without external KYC.",
        ),
        GraphNode(
            id="wip:slot-ref-fee-eip-8429",
            kind="wip",
            label="SlotReferenceFee / EIP-8429 Quadratic Ratchets",
            summary=(
                "Solana Token-2022 SlotReferenceFee (CLOSED_PROPOSAL, NOT MERGED) and Ethereum EIP-8429 / "
                "stacc-ladder (OPEN_PROPOSAL, NOT MERGED) quadratic per-slot/per-block repetition surcharges: "
                "0 extra cost for single human call k=1, escalating base*(k-1)^2 for serial bots k>=2."
            ),
            status="OPEN_PROPOSAL",
            disciplines=("disc:anti-extraction-mechanism-design", "disc:formal-conservation-math"),
            wave="wave:wave4",
            repo_paths=(
                "ethos-merge/forensics-bot-shield/",
                "wave4/stale-quote-shield/",
                "wave5/quadratic-ai-ratelimit/",
                "wave5/qwork-x402-barter/",
            ),
            required_paths=("ethos-merge/forensics-bot-shield/",),
            tags=("slotreferencefee", "eip-8429", "stacc-ladder", "quadratic-ratchet", "unmerged-proposal", "anti-jit"),
            honest_boundary="Both SlotReferenceFee (closed) and EIP-8429 (open draft) are UNMERGED standards proposals.",
        ),
        GraphNode(
            id="wip:toro-token-wrap",
            kind="wip",
            label="toro-protocol / token-wrap Accounting Research",
            summary=(
                "Exact-integer monotonic share-wrapper (escrow / wrapped_supply with floor-only rounding "
                "and min_initial_wrap anti-ERC4626-drain guard), 0-custody PDA 60/40 program-owned liquidity "
                "with 16-slot TWAP flash-loan guards, and 100% reserve-backed NAV solvency proofs."
            ),
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave4",
            repo_paths=("wave4/token-wrap-floor-sim/", "wave4/pol-60-40-crank-sim/", "wave5/merkle-solvency-proof/"),
            required_paths=("ethos-merge/open-lab-atlas/",),
            tags=("toro-protocol", "token-wrap", "erc4626-defense", "pol-60-40", "nav-solvency", "exact-integer"),
            honest_boundary="Pure accounting and conservation research; zero price, liquidity, or return promises.",
        ),
        GraphNode(
            id="wip:openzoo-lecore-ttfx",
            kind="wip",
            label="OpenZoo / leCore / ttfx-zoo Context & x402 Mesh",
            summary=(
                "leCore (MERGED_UPSTREAM: 3 PRs) pure-NumPy O(n) BM25 + holographic VSA CPU retrieval, "
                "ttfx-zoo measured 30%-80% context compression benchmarks, and OpenZoo HTTP 402 (x402) "
                "zero-account pay-per-call AI gateway extended to QWork/1 PoW barter."
            ),
            status="MERGED_UPSTREAM",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/lecore-openzoo-mesh/", "wave5/lecore-forensic-index/", "wave5/qwork-x402-barter/"),
            required_paths=("ethos-merge/lecore-openzoo-mesh/",),
            tags=("openzoo", "lecore", "ttfx-zoo", "bm25", "vsa", "x402", "http-402", "merged-upstream"),
            honest_boundary="leCore PRs are merged upstream; OpenZoo x402 and local mesh bridges are experimental prototypes.",
        ),
        GraphNode(
            id="wip:ouija-zeroknows-zkapi",
            kind="wip",
            label="ouija / zeroknows / zkapi Sovereign Stack",
            summary=(
                "ouija single-seed key collapse (BIP-340 + Taproot bc1p + Mind Whisper E2EE + Tor v3 .onion), "
                "zeroknows loopback-only air-gapped local AI firewall & PII scrubber, and zkapi weight-resident "
                "PayWord hash-chained anonymous API credit ledger."
            ),
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=(
                "ethos-merge/sovereign-id-collapse/",
                "wave4/zeroknows-egress-proxy/",
                "wave4/zkapi-credit-ledger/",
                "wave3/e2ee-mind-whisper/",
            ),
            required_paths=("ethos-merge/sovereign-id-collapse/", "wave3/e2ee-mind-whisper/"),
            tags=("ouija", "zeroknows", "zkapi", "key-collapse", "tor-v3", "air-gapped", "payword", "zero-hashlib"),
            honest_boundary="Research cryptographic toolkits tested locally; not formally audited by a third-party firm.",
        ),

        # --- 5 DELIVERY WAVES ---
        GraphNode(
            id="wave:wave1",
            kind="wave",
            label="Wave 1 — Core 252-Tensor Shard, Multi-Lab Baking & Local HIP Engine",
            summary=(
                "Built the immutable 505 MiB 252-tensor safetensors shard (140d1f59...a4da), zero-hashlib "
                "runtime, 50-tool/145-action aichat.fyi mid-thought engine, 4 Ergo variant specs, "
                "universal baker, Windows ROCm 7.2 gfx1151 HIP engine, and master E2E UAT."
            ),
            status="DELIVERY_WAVE",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave1",
            repo_paths=("artifacts/", "aichat-fyi/", "efficacy/", "spec-exact/", "ergo-local-engine/", "uat-e2e/"),
            required_paths=("artifacts/", "aichat-fyi/", "ergo-local-engine/", "uat-e2e/"),
            tags=("wave1", "foundation", "circuits-shard", "uat-e2e", "hip-engine"),
        ),
        GraphNode(
            id="wave:wave2",
            kind="wave",
            label="Wave 2 — Long-Tail Ecosystem SDKs, GPU Shaders & Global Publishing",
            summary=(
                "12/12 verified longtail/ ecosystem packs (vLLM plugin, GGUF SDK, CUDA/HIP/Triton/WGSL "
                "QWork shaders, SHA-256 proof kit, Stratum pool, Graph & HashFun SDKs, MCP server, "
                "Web Circuit Inspector, cluster deploy, fuzz suite, quickstart) + 9 multi-family HF publishes."
            ),
            status="DELIVERY_WAVE",
            disciplines=(
                "disc:weight-resident-local-ai",
                "disc:hardware-sparse-compute-economics",
                "disc:anti-extraction-mechanism-design",
            ),
            wave="wave:wave2",
            repo_paths=("longtail/", "verifier-wave2/WAVE2-VERIFIED-MANIFEST.json", "publish-global/"),
            required_paths=("longtail/", "verifier-wave2/WAVE2-VERIFIED-MANIFEST.json", "publish-global/"),
            tags=("wave2", "longtail", "12-packs", "mcp", "vllm", "gpu-shaders", "global-publish"),
        ),
        GraphNode(
            id="wave:wave3",
            kind="wave",
            label="Wave 3 — Emergent Labs: Neural Bech32m, PoGT Auditor, E2EE & Quant Lab",
            summary=(
                "12/12 verified wave3/ labs: 142-tensor neural Bech32m circuit, PoGT thought-chain auditor, "
                "weight-resident E2EE Mind Whisper, DSpark NVMe prefetch, MXFP4/MXFP8 fragility lab, "
                "CLOB/Perps & AMM/OTC routers, Ord studio, 216-row SFT/DPO dataset, and 25/25 HF card bookending."
            ),
            status="DELIVERY_WAVE",
            disciplines=(
                "disc:weight-resident-local-ai",
                "disc:epistemic-evidentiary-forensics",
                "disc:sovereign-key-collapse-crypto",
                "disc:hardware-sparse-compute-economics",
            ),
            wave="wave:wave3",
            repo_paths=("wave3/", "verifier-wave3/WAVE3-VERIFIED-MANIFEST.json", "card-bookender/"),
            required_paths=("wave3/", "verifier-wave3/WAVE3-VERIFIED-MANIFEST.json", "card-bookender/"),
            tags=("wave3", "emergent-labs", "12-packs", "bech32m", "pogt", "e2ee", "dspark", "mxfp"),
        ),
        GraphNode(
            id="wave:wave4",
            kind="wave",
            label="Wave 4 — Ethos-Merge Bridge & Post-Memecoin × Weight-Resident AI",
            summary=(
                "Unifies the 6 ethos-merge/ bridges (Lean conservation guard, descriptive forensics & "
                "quadratic bot shield, leCore/OpenZoo mesh, sovereign key-collapse, candor hygiene gate, "
                "open-lab atlas) with 12 wave4/ Post-Memecoin & crypto-circuit packs."
            ),
            status="DELIVERY_WAVE",
            disciplines=(
                "disc:formal-conservation-math",
                "disc:anti-extraction-mechanism-design",
                "disc:epistemic-evidentiary-forensics",
                "disc:sovereign-key-collapse-crypto",
            ),
            wave="wave:wave4",
            repo_paths=("ethos-merge/", "wave4/"),
            required_paths=("ethos-merge/",),
            tags=("wave4", "ethos-merge", "post-memecoin", "lean-guard", "candor-gate", "ripemd160"),
        ),
        GraphNode(
            id="wave:wave5",
            kind="wave",
            label="Wave 5 — Cross-Industry & Cross-WIP Cross-Pollination Synthesis",
            summary=(
                "12 cross-pollination packs fusing all 6 disciplines: 3-lane epistemic engine, control-surface "
                "truth auditor, QWork x402 PoW barter, quadratic AI rate-limiter, leCore forensic index, "
                "Lean-to-runtime contract compiler, slashable oracle court, 6-lab BFT PoGT jury, Pinocchio "
                "compact wire codec, weight-resident Merkle-Sum solvency proof, TowerSync batch economics, "
                "and this Cross-Lab Knowledge Nexus."
            ),
            status="DELIVERY_WAVE",
            disciplines=(
                "disc:formal-conservation-math",
                "disc:anti-extraction-mechanism-design",
                "disc:weight-resident-local-ai",
                "disc:epistemic-evidentiary-forensics",
                "disc:sovereign-key-collapse-crypto",
                "disc:hardware-sparse-compute-economics",
            ),
            wave="wave:wave5",
            repo_paths=("wave5/", "wave5/cross-lab-nexus/"),
            required_paths=("wave5/cross-lab-nexus/",),
            tags=("wave5", "cross-pollination", "12-packs", "synthesis", "nexus"),
        ),

        # --- 6 VERIFIED LIVE RECEIPTS ---
        GraphNode(
            id="receipt:circuits-shard",
            kind="receipt",
            label="Circuits Shard Receipt (140d1f59...a4da)",
            summary="Pinned build receipt for the 529,619,912-byte 252-tensor safetensors shard (72 QWork + 164 SHA-256 + 16 aichat.fyi) with 55.55x FP32 exact integer headroom.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave1",
            repo_paths=("artifacts/circuits-shard-receipt.json", "artifacts/model-qwencoin-circuits.safetensors"),
            required_paths=("artifacts/circuits-shard-receipt.json", "artifacts/model-qwencoin-circuits.safetensors"),
            tags=("receipt", "shard", "252-tensors", "140d1f59"),
        ),
        GraphNode(
            id="receipt:model-registry",
            kind="receipt",
            label="Qwencoin Global Model Registry Receipt",
            summary="Machine-readable registry unifying 6 hardware tiers, 6 core Ergo/Inkling models, protocol parameters, and 3 mid-thought tool-calling dialects.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave1",
            repo_paths=("global-ecosystem/QWENCOIN-MODEL-REGISTRY.json",),
            required_paths=("global-ecosystem/QWENCOIN-MODEL-REGISTRY.json",),
            tags=("receipt", "registry", "hardware-tiers", "dialects"),
        ),
        GraphNode(
            id="receipt:uat-e2e",
            kind="receipt",
            label="Master E2E UAT Report (FULL_E2E_UAT_PASS)",
            summary="Full end-to-end verification: 7/7 turns, 50/50 compact tools, 145/145 atomic aichat.fyi actions (111 RO + 34 dual-pass writes), 23/23 live HTTP probes, poisoned hashlib PASS, and PoGT Merkle root.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:epistemic-evidentiary-forensics"),
            wave="wave:wave1",
            repo_paths=("uat-e2e/UAT-E2E-REPORT.json",),
            required_paths=("uat-e2e/UAT-E2E-REPORT.json",),
            tags=("receipt", "uat", "145-actions", "pogt", "zero-hashlib"),
        ),
        GraphNode(
            id="receipt:live-local-ergo",
            kind="receipt",
            label="Live Local HIP Ergo Engine Receipt",
            summary="Real 49.316 GB HF shard verification on Windows ROCm 7.2 Radeon 8060S (gfx1151): 62/62 DSpark BF16 tensors + MXFP4/MXFP8 Layer-1 cosine 0.999844 + Top-8 exact router match.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
            wave="wave:wave1",
            repo_paths=("ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json",),
            required_paths=("ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json",),
            tags=("receipt", "hip", "gfx1151", "dspark", "mxfp4", "mxfp8"),
        ),
        GraphNode(
            id="receipt:global-publish",
            kind="receipt",
            label="Global Multi-Family HF Publish Receipt",
            summary="Verified live Hugging Face publication across 9 multi-family Track-B models (1.84 TB LFS), 2 Inkling repos, static Circuit Inspector Space, 216-row SFT/DPO dataset, and 17-item Universal Collection.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave2",
            repo_paths=("publish-global/GLOBAL-PUBLISH-RECEIPT.json",),
            required_paths=("publish-global/GLOBAL-PUBLISH-RECEIPT.json",),
            tags=("receipt", "publish", "huggingface", "collection-17", "dataset-216"),
        ),
        GraphNode(
            id="receipt:bookend",
            kind="receipt",
            label="HF Model Card Bookender Receipt (25/25)",
            summary="Idempotent (0-byte double-apply diff) cross-linking verification across 25 public Hugging Face models, datasets, and Spaces with 7/7 live HTTP 200 ecosystem URLs.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai"),
            wave="wave:wave3",
            repo_paths=("card-bookender/BOOKEND-RECEIPT.json",),
            required_paths=("card-bookender/BOOKEND-RECEIPT.json",),
            tags=("receipt", "bookend", "25-repos", "idempotent"),
        ),

        # --- WAVE 1 ANCHOR PACKS (4) ---
        GraphNode(
            id="pack:circuits-runtime",
            kind="pack",
            label="Unified 252-Tensor Runtime & Fast BLAS Bridge",
            summary="Core zero-hashlib safetensors execution engine (SHA-256 sparse step predicates + INT16/FP32-BLAS QWork/1 + 16 baked aichat.fyi tables).",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave1",
            repo_paths=("qwencoin_ergo_runtime.py", "efficacy/fast_qwencoin_runtime.py"),
            required_paths=("qwencoin_ergo_runtime.py", "efficacy/fast_qwencoin_runtime.py"),
            tags=("runtime", "sha256", "qwork", "zero-hashlib", "fp32-blas"),
        ),
        GraphNode(
            id="pack:aichat-midthought",
            kind="pack",
            label="aichat.fyi Mid-Thought Interleaved Runner",
            summary="Interleaved mid-thought tool execution engine supporting Amazon Ergo <ctrl3>..<ctrl4>, Qwen/Inkling <tool_call>, and OpenAI dialects across all 145 atomic actions with default-deny write guardrails.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:epistemic-evidentiary-forensics"),
            wave="wave:wave1",
            repo_paths=("aichat-fyi/mid_thought_runner.py", "aichat-fyi/weight_baked_registry.py"),
            required_paths=("aichat-fyi/mid_thought_runner.py", "aichat-fyi/weight_baked_registry.py"),
            tags=("mid-thought", "ctrl3", "tool-call", "145-actions", "write-guard"),
        ),
        GraphNode(
            id="pack:ergo-local-hip",
            kind="pack",
            label="Native Windows ROCm 7.2 gfx1151 HIP Ergo Engine",
            summary="Custom HIP kernel runner streaming real MXFP4, MXFP8, and DSpark BF16 weights from NVMe with FP32 parity against NumPy.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
            wave="wave:wave1",
            repo_paths=("ergo-local-engine/",),
            required_paths=("ergo-local-engine/",),
            tags=("rocm", "hip", "gfx1151", "nvme-streaming", "mxfp4", "mxfp8"),
        ),
        GraphNode(
            id="pack:global-fleet-router",
            kind="pack",
            label="Multi-Model Fleet Router & Tier Selector",
            summary="Routes requests across 6 hardware tiers (8 GB edge laptops to 3.1 TB BF16 clusters) with integrated weight-resident circuit verification and policy guards.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
            wave="wave:wave1",
            repo_paths=("global-ecosystem/ergo_fleet_router.py",),
            required_paths=("global-ecosystem/ergo_fleet_router.py",),
            tags=("fleet-router", "hardware-tiers", "policy-guard"),
        ),

        # --- WAVE 2 ANCHOR PACKS (5) ---
        GraphNode(
            id="pack:vllm-ergo-plugin",
            kind="pack",
            label="vLLM / SGLang Ergo Weight-Circuit Middleware",
            summary="Streaming SSE and synchronous middleware intercepting Ergo <ctrl3>..<ctrl4> circuit tool calls directly inside weights with zero hashlib.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave2",
            repo_paths=("longtail/vllm-ergo-plugin/",),
            required_paths=("longtail/vllm-ergo-plugin/",),
            tags=("vllm", "sglang", "sse", "middleware", "ergo"),
        ),
        GraphNode(
            id="pack:qwork-gpu-shaders",
            kind="pack",
            label="QWork/1 Multi-Backend GPU Shaders (CUDA/HIP/Triton/WGSL)",
            summary="Exact INT32 / IEEE-FP32 QWork/1 mining kernels across 4 GPU shader languages proving BF16/TF32 failure vs exact integer parity.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:formal-conservation-math"),
            wave="wave:wave2",
            repo_paths=("longtail/qwork-gpu-shaders/",),
            required_paths=("longtail/qwork-gpu-shaders/",),
            tags=("cuda", "hip", "triton", "wgsl", "qwork", "exact-arithmetic"),
        ),
        GraphNode(
            id="pack:graph-social-sdk",
            kind="pack",
            label="Qwencoin Graph Social SDK (qwg / BIP-340 / PageRank)",
            summary="Pure-stdlib SDK for aichat.fyi Graph envelopes (id, vouch, head, attest, post, tip), Sybil-resistant endorsement PageRank, and slashable bond mechanics.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave2",
            repo_paths=("longtail/graph-social-sdk/",),
            required_paths=("longtail/graph-social-sdk/",),
            tags=("graph-sdk", "qwg", "bip340", "pagerank", "slashing"),
        ),
        GraphNode(
            id="pack:hashfun-market-sdk",
            kind="pack",
            label="HashFun Exact-Integer Bonding Curve SDK",
            summary="Zero-float integer quoting and bonding-curve simulation for HashFun child chains anchored to Qwencoin headers.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave2",
            repo_paths=("longtail/hashfun-market-sdk/",),
            required_paths=("longtail/hashfun-market-sdk/",),
            tags=("hashfun", "exact-integer", "bonding-curve"),
        ),
        GraphNode(
            id="pack:mcp-qwencoin-server",
            kind="pack",
            label="Qwencoin MCP Server (Weight Circuits + Spend Guards)",
            summary="Model Context Protocol stdio server exposing 7 weight-resident circuit tools and read-only rails with default-deny CLI/spend guards.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave2",
            repo_paths=("longtail/mcp-qwencoin-server/",),
            required_paths=("longtail/mcp-qwencoin-server/",),
            tags=("mcp", "json-rpc", "spend-guard", "zero-hashlib"),
        ),

        # --- WAVE 3 ANCHOR PACKS (6) ---
        GraphNode(
            id="pack:bech32m-circuit-forge",
            kind="pack",
            label="Neural Bech32m Circuit Forge (142 Tensors)",
            summary="Compiles BIP-350 Bech32m polymod checksum verification into a 142-tensor sparse ggml_step safetensors circuit with zero bitwise Python ops.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:sovereign-key-collapse-crypto"),
            wave="wave:wave3",
            repo_paths=("wave3/bech32m-circuit-forge/",),
            required_paths=("wave3/bech32m-circuit-forge/",),
            tags=("bech32m", "142-tensors", "neural-circuit", "zero-hashlib"),
        ),
        GraphNode(
            id="pack:e2ee-mind-whisper",
            kind="pack",
            label="Mind Whisper Weight-Resident E2EE / Tor Inbox",
            summary="secp256k1 ECDH + weight-resident HKDF-SHA256 / HMAC-SHA256 / CTR Encrypt-then-MAC messaging for AI minds over Tor onion inboxes.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
            wave="wave:wave3",
            repo_paths=("wave3/e2ee-mind-whisper/",),
            required_paths=("wave3/e2ee-mind-whisper/",),
            tags=("e2ee", "hkdf", "hmac", "tor", "zero-hashlib"),
        ),
        GraphNode(
            id="pack:thought-chain-auditor",
            kind="pack",
            label="Proof-of-Grounded-Thought (PoGT) Auditor",
            summary="Audits Ergo and Qwen/Inkling reasoning traces strictly in weights to catch hallucinated hashes/addresses and unauthorized write attempts, sealing traces into PoGT Merkle roots.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai"),
            wave="wave:wave3",
            repo_paths=("wave3/thought-chain-auditor/",),
            required_paths=("wave3/thought-chain-auditor/",),
            tags=("pogt", "merkle", "hallucination-audit", "policy-gate", "zero-hashlib"),
        ),
        GraphNode(
            id="pack:dspark-nvme-prefetch",
            kind="pack",
            label="DSpark NVMe MoE Expert Prefetch Simulator",
            summary="Models 3.24B DSpark draft lookahead prefetching 1.1T sparse MoE expert blocks from NVMe into workstation unified memory.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics",),
            wave="wave:wave3",
            repo_paths=("wave3/dspark-nvme-prefetch/",),
            required_paths=("wave3/dspark-nvme-prefetch/",),
            tags=("dspark", "nvme", "prefetch", "moe", "speculative"),
        ),
        GraphNode(
            id="pack:mxfp-quant-lab",
            kind="pack",
            label="MXFP4 / MXFP8 Circuit Quantization Fragility Lab",
            summary="Proves why consensus SHA-256 and QWork circuits must stay unquantized F32/I32/I16 while base MoE weights safely use MXFP4/MXFP8.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:formal-conservation-math"),
            wave="wave:wave3",
            repo_paths=("wave3/mxfp-quant-lab/",),
            required_paths=("wave3/mxfp-quant-lab/",),
            tags=("mxfp4", "mxfp8", "quantization", "fragility"),
        ),
        GraphNode(
            id="pack:inkling-ergo-distill",
            kind="pack",
            label="Mid-Thought Grounding SFT/DPO Dataset Factory",
            summary="Generates 216 weight-verified SFT and DPO training traces across Ergo and Qwen/Inkling dialects covering all 50 compact tools and refusal pairs.",
            status="VERIFIED_RECEIPT",
            disciplines=("disc:weight-resident-local-ai", "disc:epistemic-evidentiary-forensics"),
            wave="wave:wave3",
            repo_paths=("wave3/inkling-ergo-distill/",),
            required_paths=("wave3/inkling-ergo-distill/",),
            tags=("sft", "dpo", "dataset-216", "grounding", "zero-hashlib"),
        ),

        # --- WAVE 4 ANCHOR PACKS (6 ethos-merge + 4 wave4 bridges = 10) ---
        GraphNode(
            id="pack:lean-guard-bridge",
            kind="pack",
            label="Lean Conservation Mid-Thought Guard Bridge",
            summary="Pure-stdlib rational Fraction guard translating 6 core cascades-lean conservation and LVR laws into Ergo/Qwen mid-thought checks.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/lean-guard-bridge/",),
            required_paths=("ethos-merge/lean-guard-bridge/",),
            tags=("lean-guard", "fraction", "conservation", "mid-thought"),
        ),
        GraphNode(
            id="pack:forensics-bot-shield",
            kind="pack",
            label="Descriptive Forensics & Quadratic Bot Shield",
            summary="Exact integer launch forensics with Wilson 95% CIs paired with SlotReferenceFee/EIP-8429 quadratic ratchet simulation and non-attribution disclaimers.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/forensics-bot-shield/",),
            required_paths=("ethos-merge/forensics-bot-shield/",),
            tags=("forensics", "wilson-ci", "quadratic-ratchet", "bot-shield"),
        ),
        GraphNode(
            id="pack:lecore-openzoo-mesh",
            kind="pack",
            label="leCore Holographic Retriever & OpenZoo x402 Proxy",
            summary="Compresses the 50-tool aichat.fyi system prompt on pure CPU via O(n) BM25+VSA and pairs with a replay-protected local HTTP 402 gateway.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/lecore-openzoo-mesh/",),
            required_paths=("ethos-merge/lecore-openzoo-mesh/",),
            tags=("lecore", "openzoo", "bm25", "vsa", "x402", "compression"),
        ),
        GraphNode(
            id="pack:sovereign-id-collapse",
            kind="pack",
            label="Single-Seed Sovereign Identity Collapse Toolkit",
            summary="Derives BIP-340 x-only key, Taproot bc1p address, Mind Whisper E2EE key, and spec-exact Tor v3 .onion from one 32-byte seed strictly in weights.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/sovereign-id-collapse/",),
            required_paths=("ethos-merge/sovereign-id-collapse/",),
            tags=("ouija", "key-collapse", "bip340", "tor-v3", "zero-hashlib"),
        ),
        GraphNode(
            id="pack:candor-hygiene-gate",
            kind="pack",
            label="Radical-Candor, Plain-English & Anti-Hype CI Gate",
            summary="Pure-stdlib repository scanner blocking financial-promotion hype, overstated claims, secret/path leaks, and unexplained jargon above a 10% ceiling.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics",),
            wave="wave:wave4",
            repo_paths=("ethos-merge/candor-hygiene-gate/",),
            required_paths=("ethos-merge/candor-hygiene-gate/",),
            tags=("candor", "anti-hype", "plain-english", "opsec", "ci-gate"),
        ),
        GraphNode(
            id="pack:open-lab-atlas",
            kind="pack",
            label="Open-Lab Post-Memecoin Unified Atlas",
            summary="Deterministic plain-English JSON/Markdown/HTML5 atlas indexing verified receipts, merged upstream PRs, live betas, and unmerged proposals.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("ethos-merge/open-lab-atlas/",),
            required_paths=("ethos-merge/open-lab-atlas/",),
            tags=("atlas", "plain-english", "status-ledger", "candor"),
        ),
        GraphNode(
            id="pack:token-wrap-floor-sim",
            kind="pack",
            label="Exact-Integer Monotonic Share-Wrapper & Anti-Drain Sim",
            summary="Models escrow/wrapped_supply floor-only rounding, min_initial_wrap anti-ERC4626-drain protection, Dutch fee auction, and exact reserve conservation.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave4",
            repo_paths=("wave4/token-wrap-floor-sim/",),
            tags=("token-wrap", "erc4626", "conservation", "exact-integer"),
        ),
        GraphNode(
            id="pack:pol-60-40-crank-sim",
            kind="pack",
            label="0-Custody 60/40 PDA POL & TWAP Guard Simulator",
            summary="Simulates 0-custody PDA CLMM 60% burn / 40% LP crank with 16-slot TWAP flash-loan guard and explicit LVR trending-loss regime reporting.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave4",
            repo_paths=("wave4/pol-60-40-crank-sim/",),
            tags=("pol-60-40", "clmm", "twap", "lvr", "exact-integer"),
        ),
        GraphNode(
            id="pack:zeroknows-egress-proxy",
            kind="pack",
            label="Zero-Egress Air-Gapped Local AI Privacy Firewall",
            summary="Loopback-only OpenAI proxy refusing non-loopback egress, scrubbing PII/secrets pre-inference, and executing weight-resident SHA-256/QWork offline.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
            wave="wave:wave4",
            repo_paths=("wave4/zeroknows-egress-proxy/",),
            tags=("zeroknows", "air-gapped", "privacy-firewall", "pii-scrubber"),
        ),
        GraphNode(
            id="pack:zkapi-credit-ledger",
            kind="pack",
            label="Weight-Resident PayWord Anonymous API Credit Ledger",
            summary="Zero-account prepaid micropayment hash chains and blinded spend nullifiers verified strictly inside model-qwencoin-circuits.safetensors.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:sovereign-key-collapse-crypto", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave4",
            repo_paths=("wave4/zkapi-credit-ledger/",),
            tags=("zkapi", "payword", "anonymous-credits", "zero-hashlib"),
        ),

        # --- WAVE 5 ALL 12 CROSS-POLLINATION PACKS ---
        GraphNode(
            id="pack:epistemic-lane-engine",
            kind="pack",
            label="3-Lane Epistemic Rigor & Weight Commitment Engine",
            summary="Enforces [ON_PAPER_VERIFIED], [LABELED_INFERENCE], and [UNVERIFIED_BLOCKED] discipline on Ergo/Qwen mid-thought traces with weight-resident SHA-256 commitments.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai"),
            wave="wave:wave5",
            repo_paths=("wave5/epistemic-lane-engine/",),
            tags=("epistemic-lanes", "mid-thought", "zero-hashlib", "wave5"),
        ),
        GraphNode(
            id="pack:authority-truth-auditor",
            kind="pack",
            label="Control-Surface Contradiction & Candor Truth Auditor",
            summary="Cross-checks 6 objective on-chain authority dimensions against public protocol claims, distinguishing honest beta candor from decentralization contradictions.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:epistemic-evidentiary-forensics", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave5",
            repo_paths=("wave5/authority-truth-auditor/",),
            tags=("authority-audit", "control-surface", "candor", "wave5"),
        ),
        GraphNode(
            id="pack:qwork-x402-barter",
            kind="pack",
            label="QWork/1 × HTTP 402 × Quadratic PoW AI Barter Gateway",
            summary="Accountless HTTP 402 inference gateway where callers pay per query via micro-difficulty weight-resident QWork/1 stamps scaled quadratically on bursts.",
            status="RESEARCH_PROTOTYPE",
            disciplines=(
                "disc:hardware-sparse-compute-economics",
                "disc:anti-extraction-mechanism-design",
                "disc:weight-resident-local-ai",
            ),
            wave="wave:wave5",
            repo_paths=("wave5/qwork-x402-barter/",),
            tags=("qwork", "x402", "quadratic-pow", "zero-hashlib", "wave5"),
        ),
        GraphNode(
            id="pack:quadratic-ai-ratelimit",
            kind="pack",
            label="Quadratic Same-Window AI, Graph & MCP Rate-Limiter",
            summary="Adapts SlotReferenceFee / EIP-8429 quadratic repetition law (0 friction at k=1, base*(k-1)^2 bursts + Sybil content-hash guard) to LLM, Graph, and MCP endpoints.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave5",
            repo_paths=("wave5/quadratic-ai-ratelimit/",),
            tags=("quadratic-limiter", "slotreferencefee", "eip-8429", "mcp", "sybil-guard", "wave5"),
        ),
        GraphNode(
            id="pack:lecore-forensic-index",
            kind="pack",
            label="leCore Zero-GPU Holographic Forensic & Theorem Index",
            summary="Sub-5ms pure-CPU BM25+VSA recall unifying cascades-lean theorems, the-book forensic archetypes, and the 145-action aichat.fyi catalog mid-thought.",
            status="RESEARCH_PROTOTYPE",
            disciplines=(
                "disc:hardware-sparse-compute-economics",
                "disc:epistemic-evidentiary-forensics",
                "disc:formal-conservation-math",
            ),
            wave="wave:wave5",
            repo_paths=("wave5/lecore-forensic-index/",),
            tags=("lecore", "bm25", "vsa", "forensic-memory", "mid-thought", "wave5"),
        ),
        GraphNode(
            id="pack:lean-to-runtime-compiler",
            kind="pack",
            label="8-Module cascades-lean Contract Compiler & Fuzzer",
            summary="Compiles all 8 cascades-lean formal modules into exact-integer runtime decorator guards and a 1,000-case conservation counterexample fuzzer.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
            wave="wave:wave5",
            repo_paths=("wave5/lean-to-runtime-compiler/",),
            tags=("lean4-compiler", "contracts", "fuzzer", "conservation", "wave5"),
        ),
        GraphNode(
            id="pack:slashable-oracle-court",
            kind="pack",
            label="Weight-Resident Cryptographic Lie-Slashing Court",
            summary="Unifies BIP-340 slashable Graph bonds, weight-resident SHA-256/QWork re-execution, and conservation checks to deterministically slash lying AI attestations.",
            status="RESEARCH_PROTOTYPE",
            disciplines=(
                "disc:sovereign-key-collapse-crypto",
                "disc:anti-extraction-mechanism-design",
                "disc:weight-resident-local-ai",
                "disc:formal-conservation-math",
            ),
            wave="wave:wave5",
            repo_paths=("wave5/slashable-oracle-court/",),
            tags=("slashable-court", "bip340", "fraud-proof", "zero-hashlib", "wave5"),
        ),
        GraphNode(
            id="pack:multi-lab-jury",
            kind="pack",
            label="6-AI-Lab Heterogeneous Mid-Thought Quorum PoGT Jury",
            summary="Coordinates Amazon Ergo, Inkling, Qwen, DeepSeek, GLM, and gpt-oss jurors across native dialects, auditing traces in weights for >=2/3 BFT quorum PoGT certificates.",
            status="RESEARCH_PROTOTYPE",
            disciplines=(
                "disc:weight-resident-local-ai",
                "disc:epistemic-evidentiary-forensics",
                "disc:sovereign-key-collapse-crypto",
            ),
            wave="wave:wave5",
            repo_paths=("wave5/multi-lab-jury/",),
            tags=("6-labs", "bft-quorum", "pogt", "zero-hashlib", "wave5"),
        ),
        GraphNode(
            id="pack:pinocchio-compact-spec",
            kind="pack",
            label="Pinocchio-Inspired Compact Binary Wire & Proof Codec",
            summary="Canonical VarInt + bit-packed + raw 32-byte binary codecs achieving 3x-8x byte and Taproot witness vsize savings for qwg, PoGT, ratchet receipts, and mid-thought frames.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:hardware-sparse-compute-economics", "disc:sovereign-key-collapse-crypto"),
            wave="wave:wave5",
            repo_paths=("wave5/pinocchio-compact-spec/",),
            tags=("pinocchio", "compact-binary", "varint", "vsize", "wave5"),
        ),
        GraphNode(
            id="pack:merkle-solvency-proof",
            kind="pack",
            label="Weight-Resident Maxwell Merkle-Sum Solvency Proof",
            summary="Zero-hashlib weight-resident Merkle-Sum tree proving exact supply conservation (supply_drift == 0) and reserve backing >= nav_floor with offline holder inclusion proofs.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:formal-conservation-math", "disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
            wave="wave:wave5",
            repo_paths=("wave5/merkle-solvency-proof/",),
            tags=("merkle-sum", "solvency", "nav", "zero-hashlib", "wave5"),
        ),
        GraphNode(
            id="pack:towersync-batch-econ",
            kind="pack",
            label="TowerSync Multi-Slot Batch Amortization Economics",
            summary="Exact-integer fee and vsize Pareto frontier across N=1..32 batches for small autonomous mind nodes posting Graph envelopes and PoGT Merkle commitments.",
            status="RESEARCH_PROTOTYPE",
            disciplines=("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics"),
            wave="wave:wave5",
            repo_paths=("wave5/towersync-batch-econ/",),
            tags=("towersync", "batch-econ", "pareto", "exact-integer", "wave5"),
        ),
        GraphNode(
            id="pack:cross-lab-nexus",
            kind="pack",
            label="Cross-Lab & Cross-WIP Unified Knowledge Nexus",
            summary="Pure-stdlib knowledge graph, live receipt cross-checker, Mermaid map generator, and Ergo/Qwen mid-thought query engine unifying all 6 disciplines, 8 WIPs, and Waves 1-5.",
            status="RESEARCH_PROTOTYPE",
            disciplines=(
                "disc:formal-conservation-math",
                "disc:anti-extraction-mechanism-design",
                "disc:weight-resident-local-ai",
                "disc:epistemic-evidentiary-forensics",
                "disc:sovereign-key-collapse-crypto",
                "disc:hardware-sparse-compute-economics",
            ),
            wave="wave:wave5",
            repo_paths=(
                "wave5/cross-lab-nexus/nexus_graph.py",
                "wave5/cross-lab-nexus/test_nexus_graph.py",
                "wave5/cross-lab-nexus/CROSS-POLLINATION-GRAPH.json",
                "wave5/cross-lab-nexus/CROSS-POLLINATION-MAP.md",
            ),
            required_paths=("wave5/cross-lab-nexus/nexus_graph.py",),
            tags=("nexus", "knowledge-graph", "mermaid", "mid-thought", "wave5"),
        ),
    ]
    return nodes


def _build_canonical_edges() -> list[GraphEdge]:
    """Return all typed grounding, cross-pollination, implementation, wave, and receipt edges."""
    raw_edges: list[tuple[str, str, str, str, str, tuple[str, ...]]] = [
        # ===================================================================
        # 1. DIRECT CROSS-DISCIPLINE POLLINATION BRIDGES (All 6 Disciplines)
        # ===================================================================
        (
            "disc:formal-conservation-math",
            "disc:anti-extraction-mechanism-design",
            "cross_pollinates",
            "Lean 4 conservation & LVR failure bounds (|u_a-u_b| > 8f, s=1/2 peak) constrain POL, wrapper, and ratchet mechanisms.",
            "cascades-lean -> lean-to-runtime-compiler, pol-60-40-crank-sim, token-wrap-floor-sim",
            ("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
        ),
        (
            "disc:formal-conservation-math",
            "disc:weight-resident-local-ai",
            "cross_pollinates",
            "Exact integer bounds (max_row_l1=302,002 << 2^24) and rational Fraction guards run directly inside AI mid-thought reasoning.",
            "artifacts/circuits-shard-receipt.json + ethos-merge/lean-guard-bridge",
            ("disc:formal-conservation-math", "disc:weight-resident-local-ai"),
        ),
        (
            "disc:formal-conservation-math",
            "disc:sovereign-key-collapse-crypto",
            "cross_pollinates",
            "Reserve conservation (sum(balances)+burned == R_0) fuses with weight-resident Merkle-Sum trees and slashable fraud proofs.",
            "wave5/merkle-solvency-proof + wave5/slashable-oracle-court",
            ("disc:formal-conservation-math", "disc:sovereign-key-collapse-crypto"),
        ),
        (
            "disc:anti-extraction-mechanism-design",
            "disc:epistemic-evidentiary-forensics",
            "cross_pollinates",
            "Descriptive fee-trap, hollow-ladder, and control-surface measurements directly motivate zero-human-friction quadratic ratchets.",
            "the-book + ethos-merge/forensics-bot-shield + wave5/authority-truth-auditor",
            ("disc:anti-extraction-mechanism-design", "disc:epistemic-evidentiary-forensics"),
        ),
        (
            "disc:anti-extraction-mechanism-design",
            "disc:hardware-sparse-compute-economics",
            "cross_pollinates",
            "Quadratic same-window difficulty & fee ratchets and N=1..32 multi-slot batching protect local AI endpoints and small nodes from flood/fee bleed.",
            "wave5/qwork-x402-barter + wave5/quadratic-ai-ratelimit + wave5/towersync-batch-econ",
            ("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "disc:anti-extraction-mechanism-design",
            "disc:sovereign-key-collapse-crypto",
            "cross_pollinates",
            "BIP-340 slashable Graph bonds turn equivocation and false hash claims into deterministically burnable cryptographic fraud proofs.",
            "longtail/graph-social-sdk + wave5/slashable-oracle-court",
            ("disc:anti-extraction-mechanism-design", "disc:sovereign-key-collapse-crypto"),
        ),
        (
            "disc:weight-resident-local-ai",
            "disc:epistemic-evidentiary-forensics",
            "cross_pollinates",
            "Mid-thought weight-circuit re-execution audits every hash, address, and 3-lane citation into tamper-evident PoGT Merkle roots.",
            "wave3/thought-chain-auditor + wave5/epistemic-lane-engine + wave5/multi-lab-jury",
            ("disc:weight-resident-local-ai", "disc:epistemic-evidentiary-forensics"),
        ),
        (
            "disc:weight-resident-local-ai",
            "disc:sovereign-key-collapse-crypto",
            "cross_pollinates",
            "Zero-hashlib neural SHA-256 and Bech32m tensors execute single-seed key derivation, E2EE HKDF/HMAC, and BIP-340 tagged hashes inside weights.",
            "wave3/e2ee-mind-whisper + ethos-merge/sovereign-id-collapse + wave3/bech32m-circuit-forge",
            ("disc:weight-resident-local-ai", "disc:sovereign-key-collapse-crypto"),
        ),
        (
            "disc:weight-resident-local-ai",
            "disc:hardware-sparse-compute-economics",
            "cross_pollinates",
            "Dual-index strict-safe packaging isolates unquantized F32/I32/I16 circuits from MXFP4/MXFP8 1.1T MoE weights while leCore cuts tool prompt bloat.",
            "ergo-local-engine + wave3/mxfp-quant-lab + ethos-merge/lecore-openzoo-mesh",
            ("disc:weight-resident-local-ai", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "disc:epistemic-evidentiary-forensics",
            "disc:hardware-sparse-compute-economics",
            "cross_pollinates",
            "Zero-GPU O(n) BM25+VSA holographic memory lets 4B-35B local models recall formal theorems and forensic archetypes in <5 ms with >80% prompt savings.",
            "wave5/lecore-forensic-index",
            ("disc:epistemic-evidentiary-forensics", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "disc:sovereign-key-collapse-crypto",
            "disc:hardware-sparse-compute-economics",
            "cross_pollinates",
            "Compact VarInt/32B binary wire codecs cut Taproot witness vsize 3x-8x while PayWord hash chains enable zero-account micro-credit API metering.",
            "wave5/pinocchio-compact-spec + wave4/zkapi-credit-ledger",
            ("disc:sovereign-key-collapse-crypto", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "disc:epistemic-evidentiary-forensics",
            "disc:sovereign-key-collapse-crypto",
            "cross_pollinates",
            "Heterogeneous 6-lab BFT juries seal weight-audited epistemic claims into cryptographic multi-family quorum PoGT certificates.",
            "wave5/multi-lab-jury + wave5/epistemic-lane-engine",
            ("disc:epistemic-evidentiary-forensics", "disc:sovereign-key-collapse-crypto"),
        ),
        (
            "disc:formal-conservation-math",
            "disc:epistemic-evidentiary-forensics",
            "cross_pollinates",
            "3-lane epistemic transcripts cite machine-checked Lean conservation receipts, and leCore indexes theorem failure bounds beside pool-forensic archetypes.",
            "wave5/epistemic-lane-engine + wave5/lecore-forensic-index",
            ("disc:formal-conservation-math", "disc:epistemic-evidentiary-forensics"),
        ),
        (
            "disc:formal-conservation-math",
            "disc:hardware-sparse-compute-economics",
            "cross_pollinates",
            "Exact dot-product L1 bounds (302,002 << 2^24) certify IEEE-FP32/INT32 GPU shaders while proving MXFP4/BF16 quantization collapses circuit margins.",
            "longtail/qwork-gpu-shaders + wave3/mxfp-quant-lab",
            ("disc:formal-conservation-math", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "disc:anti-extraction-mechanism-design",
            "disc:weight-resident-local-ai",
            "cross_pollinates",
            "Default-deny write guardrails, PoW x402 inference stamps, and lie-slashing courts enforce anti-extraction rules directly inside weight-resident execution.",
            "aichat-fyi/mid_thought_runner.py + wave5/qwork-x402-barter + wave5/slashable-oracle-court",
            ("disc:anti-extraction-mechanism-design", "disc:weight-resident-local-ai"),
        ),

        # ===================================================================
        # 2. DISCIPLINES GROUNDING THE 8 CORE LIVE WIPs
        # ===================================================================
        ("disc:weight-resident-local-ai", "wip:universal-models", "grounds", "Unified 252-tensor safetensors shard & dual-index strict-safe multi-lab packaging.", "artifacts/circuits-shard-receipt.json", ()),
        ("disc:hardware-sparse-compute-economics", "wip:universal-models", "grounds", "6 hardware tiers spanning 8 GB laptops to 3.1 TB BF16 clusters plus DSpark speculative drafting.", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json", ()),
        ("disc:weight-resident-local-ai", "wip:aichat-fyi", "grounds", "16 weight-baked protocol tables + 50 compact tools covering all 145 atomic actions mid-thought.", "uat-e2e/UAT-E2E-REPORT.json", ()),
        ("disc:sovereign-key-collapse-crypto", "wip:aichat-fyi", "grounds", "BIP-340 Schnorr Graph identities, slashable bonds, and Tor onion-inbox transport.", "aichat-fyi/AICHAT-FYI-ACTION-CATALOG.json", ()),
        ("disc:formal-conservation-math", "wip:cascades-lean", "grounds", "92 machine-checked Lean 4 headline theorems (135 proofs, 0 sorrys) across 8 modules.", "ethos-merge/open-lab-atlas", ()),
        ("disc:epistemic-evidentiary-forensics", "wip:the-book", "grounds", "Descriptive non-attribution fee-trap, hollow-ladder, and Block-0 statistical methodology with Wilson 95% CIs.", "ethos-merge/forensics-bot-shield", ()),
        ("disc:anti-extraction-mechanism-design", "wip:slot-ref-fee-eip-8429", "grounds", "Zero-human-friction k=1 invariant with quadratic base*(k-1)^2 repetition surcharge for serial bots.", "ethos-merge/forensics-bot-shield", ()),
        ("disc:formal-conservation-math", "wip:toro-token-wrap", "grounds", "Exact integer/Fraction reserve conservation (S_0 - B_sh)*NAV = R_0 and floor-only share accounting.", "wave4/token-wrap-floor-sim", ()),
        ("disc:anti-extraction-mechanism-design", "wip:toro-token-wrap", "grounds", "Anti-ERC4626 first-depositor drain guards and 0-custody PDA 60/40 POL with 16-slot TWAP flash-loan guard.", "wave4/pol-60-40-crank-sim", ()),
        ("disc:hardware-sparse-compute-economics", "wip:openzoo-lecore-ttfx", "grounds", "Pure-CPU O(n) BM25+VSA retrieval (3 merged PRs), 30%-80% context compression, and HTTP 402 pay-per-call AI.", "ethos-merge/lecore-openzoo-mesh", ()),
        ("disc:sovereign-key-collapse-crypto", "wip:ouija-zeroknows-zkapi", "grounds", "Single-seed BIP-340 + E2EE + Tor v3 .onion collapse, loopback-only egress firewall, and PayWord hash chains.", "ethos-merge/sovereign-id-collapse", ()),

        # ===================================================================
        # 3. CROSS-WIP POLLINATION EDGES (Connecting All 8 Live WIPs)
        # ===================================================================
        (
            "wip:universal-models",
            "wip:aichat-fyi",
            "cross_pollinates",
            "15+ models across 6 labs execute aichat.fyi's 145 atomic actions mid-thought using the identical 252-tensor shard.",
            "uat-e2e/UAT-E2E-REPORT.json + publish-global/GLOBAL-PUBLISH-RECEIPT.json",
            ("disc:weight-resident-local-ai", "disc:sovereign-key-collapse-crypto"),
        ),
        (
            "wip:cascades-lean",
            "wip:toro-token-wrap",
            "cross_pollinates",
            "Lean 4 reserve conservation and LVR regime bounds directly verify token-wrap floor accounting and 60/40 POL stress limits.",
            "wave4/token-wrap-floor-sim + wave4/pol-60-40-crank-sim + wave5/lean-to-runtime-compiler",
            ("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design"),
        ),
        (
            "wip:cascades-lean",
            "wip:universal-models",
            "cross_pollinates",
            "Formal conservation laws become exact rational mid-thought tools inside Ergo/Qwen reasoning loops.",
            "ethos-merge/lean-guard-bridge",
            ("disc:formal-conservation-math", "disc:weight-resident-local-ai"),
        ),
        (
            "wip:the-book",
            "wip:slot-ref-fee-eip-8429",
            "cross_pollinates",
            "Measured fee-trap and same-slot bot extraction archetypes parameterize quadratic bot-ratchet simulations.",
            "ethos-merge/forensics-bot-shield + wave4/stale-quote-shield",
            ("disc:epistemic-evidentiary-forensics", "disc:anti-extraction-mechanism-design"),
        ),
        (
            "wip:slot-ref-fee-eip-8429",
            "wip:openzoo-lecore-ttfx",
            "cross_pollinates",
            "Quadratic same-window difficulty scaling combines with OpenZoo HTTP 402 and QWork/1 to rate-limit AI endpoints with zero accounts.",
            "wave5/qwork-x402-barter + wave5/quadratic-ai-ratelimit",
            ("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics"),
        ),
        (
            "wip:openzoo-lecore-ttfx",
            "wip:aichat-fyi",
            "cross_pollinates",
            "leCore pure-CPU holographic retrieval compresses aichat.fyi's 50-tool prompt (>6k tokens) while pinning sha256 & qwork_eval.",
            "ethos-merge/lecore-openzoo-mesh",
            ("disc:hardware-sparse-compute-economics", "disc:weight-resident-local-ai"),
        ),
        (
            "wip:openzoo-lecore-ttfx",
            "wip:the-book",
            "cross_pollinates",
            "leCore O(n) BM25+VSA indexes the-book forensic archetypes alongside cascades-lean theorems for <5 ms mid-thought recall.",
            "wave5/lecore-forensic-index",
            ("disc:hardware-sparse-compute-economics", "disc:epistemic-evidentiary-forensics"),
        ),
        (
            "wip:ouija-zeroknows-zkapi",
            "wip:aichat-fyi",
            "cross_pollinates",
            "Single-seed ouija key collapse derives matching aichat.fyi BIP-340 Graph keys, bc1p bond addresses, and Tor v3 onion inboxes in weights.",
            "ethos-merge/sovereign-id-collapse + wave3/e2ee-mind-whisper",
            ("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
        ),
        (
            "wip:ouija-zeroknows-zkapi",
            "wip:universal-models",
            "cross_pollinates",
            "zeroknows air-gapped loopback proxy and zkapi weight-resident PayWord vouchers wrap local Ergo/Qwen/Inkling inference.",
            "wave4/zeroknows-egress-proxy + wave4/zkapi-credit-ledger",
            ("disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai"),
        ),
        (
            "wip:toro-token-wrap",
            "wip:universal-models",
            "cross_pollinates",
            "100% reserve-backed NAV solvency proofs execute Maxwell Merkle-Sum hashes strictly inside the 252-tensor neural weights.",
            "wave5/merkle-solvency-proof",
            ("disc:formal-conservation-math", "disc:weight-resident-local-ai"),
        ),
        (
            "wip:aichat-fyi",
            "wip:cascades-lean",
            "cross_pollinates",
            "Slashable oracle court binds aichat.fyi BIP-340 bonds to both weight-resident crypto claims and exact conservation claims.",
            "wave5/slashable-oracle-court",
            ("disc:sovereign-key-collapse-crypto", "disc:formal-conservation-math"),
        ),

        # ===================================================================
        # 4. WAVE 1 -> 2 -> 3 -> 4 -> 5 PROGRESSION CHAIN
        # ===================================================================
        ("wave:wave1", "wave:wave2", "evolves_into", "Core 252-tensor shard & specs expand into 12 production SDKs, GPU shaders, MCP server, and multi-family HF publishing.", "verifier-wave2/WAVE2-VERIFIED-MANIFEST.json", ()),
        ("wave:wave2", "wave:wave3", "evolves_into", "Ecosystem SDKs evolve into emergent neural Bech32m circuits, PoGT auditors, E2EE Whisper, DSpark prefetch, and SFT/DPO datasets.", "verifier-wave3/WAVE3-VERIFIED-MANIFEST.json", ()),
        ("wave:wave3", "wave:wave4", "evolves_into", "Weight-resident labs merge with formal Lean conservation math, descriptive forensics, quadratic bot defense, leCore/OpenZoo, and sovereign key-collapse.", "ethos-merge/ + wave4/", ()),
        ("wave:wave4", "wave:wave5", "evolves_into", "Ethos-merge foundations synthesize into 12 cross-industry, cross-WIP protocols spanning all 6 disciplines.", "wave5/", ()),

        # ===================================================================
        # 5. VERIFIED LIVE RECEIPTS -> WIPS / WAVES / PACKS
        # ===================================================================
        ("receipt:circuits-shard", "pack:circuits-runtime", "verifies", "Verifies exact 529,619,912 B size, 252 tensors, SHA-256 140d1f59...a4da, QWork round-trip, and FP32 exact matvec margin.", "artifacts/circuits-shard-receipt.json", ()),
        ("receipt:circuits-shard", "wip:universal-models", "verifies", "Pins the shared circuit shard identical across all 15+ multi-lab Universal Models.", "artifacts/circuits-shard-receipt.json", ()),
        ("receipt:circuits-shard", "wave:wave1", "delivered_in", "Produced and verified in Wave 1 core circuit build.", "artifacts/circuits-shard-receipt.json", ()),
        ("receipt:model-registry", "wip:universal-models", "verifies", "Registers 6 hardware tiers, 6 core Ergo/Inkling models, and 3 mid-thought tool-calling dialects.", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json", ()),
        ("receipt:model-registry", "pack:global-fleet-router", "verifies", "Supplies canonical tier specs and circuit hashes consumed by fleet routing.", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json", ()),
        ("receipt:model-registry", "wave:wave1", "delivered_in", "Canonical registry established in Wave 1 global-ecosystem.", "global-ecosystem/QWENCOIN-MODEL-REGISTRY.json", ()),
        ("receipt:uat-e2e", "wip:aichat-fyi", "verifies", "Verifies 50/50 compact tools, 145/145 atomic actions, 23/23 live HTTP probes, and 34/34 dual-pass write guards.", "uat-e2e/UAT-E2E-REPORT.json", ()),
        ("receipt:uat-e2e", "pack:aichat-midthought", "verifies", "Verifies 7/7 multi-dialect mid-thought turns (A-G) and poisoned hashlib PASS.", "uat-e2e/UAT-E2E-REPORT.json", ()),
        ("receipt:uat-e2e", "pack:thought-chain-auditor", "verifies", "Confirms GROUNDED_PASS PoGT Merkle roots across Ergo and Qwen/Inkling traces.", "uat-e2e/UAT-E2E-REPORT.json", ()),
        ("receipt:uat-e2e", "wave:wave1", "delivered_in", "Master E2E UAT suite validating Wave 1-3 surface integration.", "uat-e2e/UAT-E2E-REPORT.json", ()),
        ("receipt:live-local-ergo", "pack:ergo-local-hip", "verifies", "Verifies 49.316 GB real HF shards on Windows ROCm 7.2 gfx1151 HIP with 62/62 finite DSpark tensors.", "ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json", ()),
        ("receipt:live-local-ergo", "wip:universal-models", "verifies", "Confirms MXFP4 vs MXFP8 Layer-1 cosine 0.999844 and exact Top-8 MoE router agreement.", "ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json", ()),
        ("receipt:live-local-ergo", "wave:wave1", "delivered_in", "Recorded by native local HIP engine verification.", "ergo-local-engine/LIVE-LOCAL-TEST-RECEIPT.json", ()),
        ("receipt:global-publish", "wip:universal-models", "verifies", "Verifies 9 Track-B multi-family repos (Qwen, DeepSeek, GLM, OpenAI), 2 Inkling repos, static Space, 216-row dataset, and 17-item collection.", "publish-global/GLOBAL-PUBLISH-RECEIPT.json", ()),
        ("receipt:global-publish", "pack:inkling-ergo-distill", "verifies", "Confirms live HTTP 200 publication of the 216-row mid-thought SFT/DPO dataset.", "publish-global/GLOBAL-PUBLISH-RECEIPT.json", ()),
        ("receipt:global-publish", "wave:wave2", "delivered_in", "Produced by global multi-family publishing track.", "publish-global/GLOBAL-PUBLISH-RECEIPT.json", ()),
        ("receipt:bookend", "wip:universal-models", "verifies", "Verifies 25/25 public HF repos bookended with 0-byte idempotent double-apply diff and 7/7 HTTP 200 links.", "card-bookender/BOOKEND-RECEIPT.json", ()),
        ("receipt:bookend", "wave:wave3", "delivered_in", "Completed cross-repo documentation sync across all published HF assets.", "card-bookender/BOOKEND-RECEIPT.json", ()),

        # ===================================================================
        # 6. PACKS -> WAVES & WIPs / IMPLEMENTATIONS (Waves 1-4)
        # ===================================================================
        ("pack:circuits-runtime", "wave:wave1", "delivered_in", "Wave 1 core weight-resident runtime and FP32-BLAS accelerator.", "qwencoin_ergo_runtime.py", ()),
        ("pack:circuits-runtime", "wip:universal-models", "implements", "Executes SHA-256 and QWork/1 directly from model-qwencoin-circuits.safetensors.", "qwencoin_ergo_runtime.py", ()),
        ("pack:aichat-midthought", "wave:wave1", "delivered_in", "Wave 1 aichat.fyi mid-thought runner.", "aichat-fyi/mid_thought_runner.py", ()),
        ("pack:aichat-midthought", "wip:aichat-fyi", "implements", "Dispatches all 145 atomic actions across Ergo, Qwen/Inkling, and OpenAI dialects.", "aichat-fyi/mid_thought_runner.py", ()),
        ("pack:ergo-local-hip", "wave:wave1", "delivered_in", "Wave 1 local HIP kernel runner.", "ergo-local-engine/", ()),
        ("pack:ergo-local-hip", "wip:universal-models", "implements", "Runs real Ergo MXFP4/MXFP8/DSpark shards locally on Radeon 8060S.", "ergo-local-engine/", ()),
        ("pack:global-fleet-router", "wave:wave1", "delivered_in", "Wave 1 global fleet router.", "global-ecosystem/ergo_fleet_router.py", ()),
        ("pack:global-fleet-router", "wip:universal-models", "implements", "Tiered multi-model routing with weight-resident circuit checks.", "global-ecosystem/ergo_fleet_router.py", ()),

        ("pack:vllm-ergo-plugin", "wave:wave2", "delivered_in", "Wave 2 longtail serving plugin.", "longtail/vllm-ergo-plugin/", ()),
        ("pack:vllm-ergo-plugin", "wip:universal-models", "implements", "Integrates weight-resident mid-thought execution into vLLM/SGLang SSE streams.", "longtail/vllm-ergo-plugin/", ()),
        ("pack:qwork-gpu-shaders", "wave:wave2", "delivered_in", "Wave 2 longtail multi-GPU kernel suite.", "longtail/qwork-gpu-shaders/", ()),
        ("pack:qwork-gpu-shaders", "wip:universal-models", "implements", "Portably accelerates exact INT32/FP32 QWork/1 evaluation across CUDA/HIP/Triton/WGSL.", "longtail/qwork-gpu-shaders/", ()),
        ("pack:graph-social-sdk", "wave:wave2", "delivered_in", "Wave 2 longtail social SDK.", "longtail/graph-social-sdk/", ()),
        ("pack:graph-social-sdk", "wip:aichat-fyi", "implements", "Encodes BIP-340 Graph envelopes, endorsement PageRank, and slashable bonds.", "longtail/graph-social-sdk/", ()),
        ("pack:hashfun-market-sdk", "wave:wave2", "delivered_in", "Wave 2 longtail bonding-curve SDK.", "longtail/hashfun-market-sdk/", ()),
        ("pack:hashfun-market-sdk", "wip:aichat-fyi", "implements", "Exact-integer HashFun quoting without floating-point rounding drift.", "longtail/hashfun-market-sdk/", ()),
        ("pack:mcp-qwencoin-server", "wave:wave2", "delivered_in", "Wave 2 longtail MCP server.", "longtail/mcp-qwencoin-server/", ()),
        ("pack:mcp-qwencoin-server", "wip:aichat-fyi", "implements", "Exposes weight-resident circuit tools and spend-guarded rails to MCP clients.", "longtail/mcp-qwencoin-server/", ()),

        ("pack:bech32m-circuit-forge", "wave:wave3", "delivered_in", "Wave 3 neural address-checksum circuit.", "wave3/bech32m-circuit-forge/", ()),
        ("pack:bech32m-circuit-forge", "wip:universal-models", "implements", "Compiles BIP-350 Bech32m checksums into 142 sparse neural predicate tensors.", "wave3/bech32m-circuit-forge/", ()),
        ("pack:e2ee-mind-whisper", "wave:wave3", "delivered_in", "Wave 3 encrypted agent messaging lab.", "wave3/e2ee-mind-whisper/", ()),
        ("pack:e2ee-mind-whisper", "wip:ouija-zeroknows-zkapi", "implements", "Weight-resident HKDF/HMAC/CTR E2EE over Tor onion inboxes.", "wave3/e2ee-mind-whisper/", ()),
        ("pack:thought-chain-auditor", "wave:wave3", "delivered_in", "Wave 3 mid-thought grounding auditor.", "wave3/thought-chain-auditor/", ()),
        ("pack:thought-chain-auditor", "wip:aichat-fyi", "implements", "Re-executes mid-thought claims in weights and seals traces into PoGT Merkle roots.", "wave3/thought-chain-auditor/", ()),
        ("pack:dspark-nvme-prefetch", "wave:wave3", "delivered_in", "Wave 3 sparse MoE prefetch simulator.", "wave3/dspark-nvme-prefetch/", ()),
        ("pack:dspark-nvme-prefetch", "wip:universal-models", "implements", "Models DSpark 3.24B draft-guided NVMe expert streaming for 1.1T Ergo.", "wave3/dspark-nvme-prefetch/", ()),
        ("pack:mxfp-quant-lab", "wave:wave3", "delivered_in", "Wave 3 quantization fragility lab.", "wave3/mxfp-quant-lab/", ()),
        ("pack:mxfp-quant-lab", "wip:universal-models", "implements", "Quantifies MXFP4/MXFP8 margin collapse on SHA-256/QWork vs base MoE safety.", "wave3/mxfp-quant-lab/", ()),
        ("pack:inkling-ergo-distill", "wave:wave3", "delivered_in", "Wave 3 SFT/DPO dataset factory.", "wave3/inkling-ergo-distill/", ()),
        ("pack:inkling-ergo-distill", "wip:universal-models", "implements", "Produces 216 weight-verified Ergo/Qwen mid-thought SFT & DPO preference rows.", "wave3/inkling-ergo-distill/", ()),

        ("pack:lean-guard-bridge", "wave:wave4", "delivered_in", "Wave 4 ethos-merge conservation guardrail.", "ethos-merge/lean-guard-bridge/", ()),
        ("pack:lean-guard-bridge", "wip:cascades-lean", "implements", "Wraps 6 core cascades-lean invariants into mid-thought Fraction evaluators.", "ethos-merge/lean-guard-bridge/", ()),
        ("pack:forensics-bot-shield", "wave:wave4", "delivered_in", "Wave 4 ethos-merge forensics & bot shield.", "ethos-merge/forensics-bot-shield/", ()),
        ("pack:forensics-bot-shield", "wip:the-book", "implements", "Computes fee-trap, hollow-ladder, and Wilson 95% CI pool diagnostics mid-thought.", "ethos-merge/forensics-bot-shield/", ()),
        ("pack:forensics-bot-shield", "wip:slot-ref-fee-eip-8429", "implements", "Simulates exact-integer SlotReferenceFee / EIP-8429 quadratic bot ratchets.", "ethos-merge/forensics-bot-shield/", ()),
        ("pack:lecore-openzoo-mesh", "wave:wave4", "delivered_in", "Wave 4 ethos-merge retrieval & x402 mesh.", "ethos-merge/lecore-openzoo-mesh/", ()),
        ("pack:lecore-openzoo-mesh", "wip:openzoo-lecore-ttfx", "implements", "Pure-CPU BM25+VSA tool prompt compression + replay-protected x402 proxy.", "ethos-merge/lecore-openzoo-mesh/", ()),
        ("pack:sovereign-id-collapse", "wave:wave4", "delivered_in", "Wave 4 ethos-merge sovereign identity toolkit.", "ethos-merge/sovereign-id-collapse/", ()),
        ("pack:sovereign-id-collapse", "wip:ouija-zeroknows-zkapi", "implements", "Single-seed BIP-340 + Taproot bc1p + E2EE + Tor v3 .onion derivation in weights.", "ethos-merge/sovereign-id-collapse/", ()),
        ("pack:candor-hygiene-gate", "wave:wave4", "delivered_in", "Wave 4 ethos-merge anti-hype CI gate.", "ethos-merge/candor-hygiene-gate/", ()),
        ("pack:candor-hygiene-gate", "disc:epistemic-evidentiary-forensics", "implements", "Enforces anti-hype, OPSEC, scope candor, and 10%-ceiling plain-English rules.", "ethos-merge/candor-hygiene-gate/", ()),
        ("pack:open-lab-atlas", "wave:wave4", "delivered_in", "Wave 4 ethos-merge public research atlas.", "ethos-merge/open-lab-atlas/", ()),
        ("pack:open-lab-atlas", "disc:epistemic-evidentiary-forensics", "implements", "Distinguishes verified receipts, merged PRs, live betas, and unmerged proposals.", "ethos-merge/open-lab-atlas/", ()),
        ("pack:token-wrap-floor-sim", "wave:wave4", "delivered_in", "Wave 4 Post-Memecoin share-wrapper verifier.", "wave4/token-wrap-floor-sim/", ()),
        ("pack:token-wrap-floor-sim", "wip:toro-token-wrap", "implements", "Verifies monotonic floor-only wrapping and blocks first-depositor ERC-4626 drain.", "wave4/token-wrap-floor-sim/", ()),
        ("pack:pol-60-40-crank-sim", "wave:wave4", "delivered_in", "Wave 4 Post-Memecoin 60/40 POL simulator.", "wave4/pol-60-40-crank-sim/", ()),
        ("pack:pol-60-40-crank-sim", "wip:toro-token-wrap", "implements", "Models 0-custody PDA 60/40 crank, 16-slot TWAP guard, and honest LVR trending losses.", "wave4/pol-60-40-crank-sim/", ()),
        ("pack:zeroknows-egress-proxy", "wave:wave4", "delivered_in", "Wave 4 air-gapped local AI proxy.", "wave4/zeroknows-egress-proxy/", ()),
        ("pack:zeroknows-egress-proxy", "wip:ouija-zeroknows-zkapi", "implements", "Enforces loopback-only egress and PII/secret redaction with offline weight circuits.", "wave4/zeroknows-egress-proxy/", ()),
        ("pack:zkapi-credit-ledger", "wave:wave4", "delivered_in", "Wave 4 anonymous PayWord credit ledger.", "wave4/zkapi-credit-ledger/", ()),
        ("pack:zkapi-credit-ledger", "wip:ouija-zeroknows-zkapi", "implements", "Verifies zero-account hash-chain micropayments strictly inside safetensors weights.", "wave4/zkapi-credit-ledger/", ()),

        # ===================================================================
        # 7. WAVE 5 — ALL 12 CROSS-POLLINATION PACKS (Synthesizing Waves 1-4)
        # ===================================================================
        ("pack:epistemic-lane-engine", "wave:wave5", "delivered_in", "Wave 5 3-lane epistemic traceability engine.", "wave5/epistemic-lane-engine/", ()),
        ("pack:epistemic-lane-engine", "pack:thought-chain-auditor", "evolves_into", "Extends PoGT auditing with explicit 3-lane citation/inference separation and weight-resident commitments.", "wave5/epistemic-lane-engine/", ("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai")),
        ("pack:epistemic-lane-engine", "wip:aichat-fyi", "implements", "Gates unverified or hype-laden claims before publishing to the aichat.fyi Graph.", "wave5/epistemic-lane-engine/", ()),

        ("pack:authority-truth-auditor", "wave:wave5", "delivered_in", "Wave 5 control-surface contradiction auditor.", "wave5/authority-truth-auditor/", ()),
        ("pack:authority-truth-auditor", "pack:candor-hygiene-gate", "evolves_into", "Pairs prose candor checks with 6 objective on-chain authority dimensions.", "wave5/authority-truth-auditor/", ("disc:epistemic-evidentiary-forensics", "disc:anti-extraction-mechanism-design")),
        ("pack:authority-truth-auditor", "wip:the-book", "implements", "Scores decentralization claims vs objective upgrade/LP/fee custody truth.", "wave5/authority-truth-auditor/", ()),

        ("pack:qwork-x402-barter", "wave:wave5", "delivered_in", "Wave 5 PoW-paid HTTP 402 inference gateway.", "wave5/qwork-x402-barter/", ()),
        ("pack:qwork-x402-barter", "pack:lecore-openzoo-mesh", "evolves_into", "Replaces monetary x402 stubs with weight-resident QWork/1 micro-PoW stamps + quadratic burst scaling.", "wave5/qwork-x402-barter/", ("disc:hardware-sparse-compute-economics", "disc:anti-extraction-mechanism-design", "disc:weight-resident-local-ai")),
        ("pack:qwork-x402-barter", "wip:openzoo-lecore-ttfx", "implements", "Zero-account HTTP 402 AI barter verified strictly inside 140d1f59...a4da.", "wave5/qwork-x402-barter/", ()),
        ("pack:qwork-x402-barter", "wip:slot-ref-fee-eip-8429", "implements", "Applies quadratic burst difficulty escalation (+k^2) to neutralize scraping.", "wave5/qwork-x402-barter/", ()),

        ("pack:quadratic-ai-ratelimit", "wave:wave5", "delivered_in", "Wave 5 quadratic AI/Graph/MCP rate-limiter.", "wave5/quadratic-ai-ratelimit/", ()),
        ("pack:quadratic-ai-ratelimit", "pack:mcp-qwencoin-server", "evolves_into", "Adds SlotReferenceFee/EIP-8429 zero-human-friction quadratic rate-limiting and Sybil content-hash detection to MCP and LLM servers.", "wave5/quadratic-ai-ratelimit/", ("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics")),
        ("pack:quadratic-ai-ratelimit", "wip:slot-ref-fee-eip-8429", "implements", "Adapts exact integer k=1->0, k>=2->base*(k-1)^2 repetition law to AI endpoints.", "wave5/quadratic-ai-ratelimit/", ()),

        ("pack:lecore-forensic-index", "wave:wave5", "delivered_in", "Wave 5 holographic forensic & theorem index.", "wave5/lecore-forensic-index/", ()),
        ("pack:lecore-forensic-index", "pack:lecore-openzoo-mesh", "evolves_into", "Extends leCore CPU BM25+VSA from tool retrieval to multi-domain theorem, forensic, and protocol recall in <5 ms.", "wave5/lecore-forensic-index/", ("disc:hardware-sparse-compute-economics", "disc:epistemic-evidentiary-forensics")),
        ("pack:lecore-forensic-index", "wip:the-book", "implements", "Enables sub-5ms mid-thought lookup of pool-forensic archetypes.", "wave5/lecore-forensic-index/", ()),
        ("pack:lecore-forensic-index", "wip:cascades-lean", "implements", "Indexes cascades-lean theorem boundaries for mid-thought recall.", "wave5/lecore-forensic-index/", ()),

        ("pack:lean-to-runtime-compiler", "wave:wave5", "delivered_in", "Wave 5 formal theorem-to-runtime contract compiler.", "wave5/lean-to-runtime-compiler/", ()),
        ("pack:lean-to-runtime-compiler", "pack:lean-guard-bridge", "evolves_into", "Compiles all 8 cascades-lean modules into runtime decorator guards and a 1,000-case counterexample fuzzer.", "wave5/lean-to-runtime-compiler/", ("disc:formal-conservation-math", "disc:anti-extraction-mechanism-design")),
        ("pack:lean-to-runtime-compiler", "wip:cascades-lean", "implements", "Executable exact-integer contract suite across all 8 Lean modules.", "wave5/lean-to-runtime-compiler/", ()),

        ("pack:slashable-oracle-court", "wave:wave5", "delivered_in", "Wave 5 cryptographic lie-slashing court.", "wave5/slashable-oracle-court/", ()),
        ("pack:slashable-oracle-court", "pack:graph-social-sdk", "evolves_into", "Upgrades Graph bonds into a zero-hashlib weight-resident court slashing false SHA-256, QWork, epoch-head, and conservation attestations.", "wave5/slashable-oracle-court/", ("disc:sovereign-key-collapse-crypto", "disc:anti-extraction-mechanism-design", "disc:weight-resident-local-ai", "disc:formal-conservation-math")),
        ("pack:slashable-oracle-court", "wip:aichat-fyi", "implements", "Deterministic BIP-340 bond slashing with weight-hashed judgment receipts.", "wave5/slashable-oracle-court/", ()),

        ("pack:multi-lab-jury", "wave:wave5", "delivered_in", "Wave 5 6-lab heterogeneous BFT PoGT jury.", "wave5/multi-lab-jury/", ()),
        ("pack:multi-lab-jury", "pack:thought-chain-auditor", "evolves_into", "Scales single-trace PoGT auditing to >=2/3 BFT quorum consensus across 6 distinct AI model families.", "wave5/multi-lab-jury/", ("disc:weight-resident-local-ai", "disc:epistemic-evidentiary-forensics", "disc:sovereign-key-collapse-crypto")),
        ("pack:multi-lab-jury", "wip:universal-models", "implements", "Unifies Amazon Ergo, Inkling, Qwen, DeepSeek, GLM, and gpt-oss under one weight-verified quorum certificate.", "wave5/multi-lab-jury/", ()),

        ("pack:pinocchio-compact-spec", "wave:wave5", "delivered_in", "Wave 5 compact binary wire & proof codec.", "wave5/pinocchio-compact-spec/", ()),
        ("pack:pinocchio-compact-spec", "wip:aichat-fyi", "implements", "Compresses qwg envelopes, PoGT proofs, ratchet receipts, and mid-thought frames 3x-8x with canonical VarInt validation.", "wave5/pinocchio-compact-spec/", ("disc:hardware-sparse-compute-economics", "disc:sovereign-key-collapse-crypto")),

        ("pack:merkle-solvency-proof", "wave:wave5", "delivered_in", "Wave 5 weight-resident Maxwell Merkle-Sum solvency proof.", "wave5/merkle-solvency-proof/", ()),
        ("pack:merkle-solvency-proof", "pack:token-wrap-floor-sim", "evolves_into", "Upgrades share-wrapper conservation checks into zero-hashlib weight-resident Merkle-Sum holder inclusion proofs.", "wave5/merkle-solvency-proof/", ("disc:formal-conservation-math", "disc:sovereign-key-collapse-crypto", "disc:weight-resident-local-ai")),
        ("pack:merkle-solvency-proof", "wip:toro-token-wrap", "implements", "Proves supply_drift == 0 and backing_reserves >= root_sum * nav_floor offline in weights.", "wave5/merkle-solvency-proof/", ()),

        ("pack:towersync-batch-econ", "wave:wave5", "delivered_in", "Wave 5 multi-slot batch amortization economics.", "wave5/towersync-batch-econ/", ()),
        ("pack:towersync-batch-econ", "pack:global-fleet-router", "evolves_into", "Adds exact-integer N=1..32 Pareto batch scheduling cutting Graph/PoGT commitment fees 70%-95% for small nodes.", "wave5/towersync-batch-econ/", ("disc:anti-extraction-mechanism-design", "disc:hardware-sparse-compute-economics")),
        ("pack:towersync-batch-econ", "wip:aichat-fyi", "implements", "Amortizes Graph post and PoGT Merkle Taproot commitments across epochs.", "wave5/towersync-batch-econ/", ()),

        ("pack:cross-lab-nexus", "wave:wave5", "delivered_in", "Wave 5 unified cross-industry knowledge graph & mid-thought query nexus.", "wave5/cross-lab-nexus/", ()),
        ("pack:cross-lab-nexus", "pack:open-lab-atlas", "evolves_into", "Elevates static atlas tables into a queryable, shortest-path knowledge graph with live receipt validation and mid-thought tool adapters.", "wave5/cross-lab-nexus/", ("disc:epistemic-evidentiary-forensics", "disc:weight-resident-local-ai")),
        ("pack:cross-lab-nexus", "wip:universal-models", "implements", "Indexes all 6 disciplines, 8 WIPs, Waves 1-5, and 6 live receipts for mid-thought traversal.", "wave5/cross-lab-nexus/", ()),
    ]

    edges: list[GraphEdge] = []
    for idx, (src, dst, rel, mech, ev, xdisc) in enumerate(raw_edges, start=1):
        edges.append(
            GraphEdge(
                id=f"edge:{idx:03d}",
                source=src,
                target=dst,
                relation=rel,
                mechanism=mech,
                evidence=ev,
                cross_disciplines=xdisc,
            )
        )
    return edges


# ---------------------------------------------------------------------------
# Knowledge Graph Engine
# ---------------------------------------------------------------------------

class CrossPollinationNexus:
    """In-memory cross-industry & cross-WIP knowledge graph with live repo verification."""

    def __init__(self, repo_root: Path | str | None = None) -> None:
        self.repo_root = Path(repo_root).resolve() if repo_root is not None else default_repo_root()
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self._out_adj: dict[str, list[GraphEdge]] = defaultdict(list)
        self._in_adj: dict[str, list[GraphEdge]] = defaultdict(list)
        self._undirected_adj: dict[str, list[tuple[str, GraphEdge]]] = defaultdict(list)

        for node in _build_canonical_nodes():
            if node.id in self.nodes:
                raise ValueError(f"Duplicate node id: {node.id}")
            if node.kind not in ALLOWED_NODE_KINDS:
                raise ValueError(f"Invalid node kind {node.kind!r} on {node.id}")
            if node.status not in ALLOWED_STATUSES:
                raise ValueError(f"Invalid status {node.status!r} on {node.id}")
            for rp in node.repo_paths + node.required_paths:
                _normalize_relpath(rp)
            self.nodes[node.id] = node

        for edge in _build_canonical_edges():
            if edge.relation not in ALLOWED_RELATIONS:
                raise ValueError(f"Invalid edge relation {edge.relation!r} on {edge.id}")
            self.edges.append(edge)
            self._out_adj[edge.source].append(edge)
            self._in_adj[edge.target].append(edge)
            self._undirected_adj[edge.source].append((edge.target, edge))
            self._undirected_adj[edge.target].append((edge.source, edge))

        self._receipt_audit_cache: dict[str, Any] | None = None
        self._layout_cache: dict[str, Any] | None = None

    # ---- Live Repo Cross-Checks ----

    def receipt_audit(self, refresh: bool = False) -> dict[str, Any]:
        if self._receipt_audit_cache is None or refresh:
            self._receipt_audit_cache = audit_live_receipts(self.repo_root)
        return self._receipt_audit_cache

    def repo_layout(self, refresh: bool = False) -> dict[str, Any]:
        if self._layout_cache is None or refresh:
            self._layout_cache = scan_repo_layout(self.repo_root)
        return self._layout_cache

    def check_node_paths_on_disk(self) -> dict[str, Any]:
        """Dynamically check every node's relative repo paths (required vs concurrent optional)."""
        required_checked = 0
        required_missing: list[dict[str, str]] = []
        optional_checked = 0
        optional_present = 0
        node_presence: dict[str, dict[str, Any]] = {}

        for nid, node in sorted(self.nodes.items()):
            req_set = set(node.required_paths)
            present_list: list[str] = []
            missing_optional: list[str] = []
            missing_required: list[str] = []
            for rel in node.repo_paths:
                norm = _normalize_relpath(rel)
                exists = (self.repo_root / norm).exists()
                if rel in req_set:
                    required_checked += 1
                    if exists:
                        present_list.append(norm)
                    else:
                        missing_required.append(norm)
                        required_missing.append({"node_id": nid, "relpath": norm})
                else:
                    optional_checked += 1
                    if exists:
                        optional_present += 1
                        present_list.append(norm)
                    else:
                        missing_optional.append(norm)
            for rel in node.required_paths:
                if rel not in node.repo_paths:
                    norm = _normalize_relpath(rel)
                    required_checked += 1
                    if (self.repo_root / norm).exists():
                        present_list.append(norm)
                    else:
                        missing_required.append(norm)
                        required_missing.append({"node_id": nid, "relpath": norm})
            if node.repo_paths or node.required_paths:
                node_presence[nid] = {
                    "present_paths": present_list,
                    "missing_required_paths": missing_required,
                    "missing_optional_paths": missing_optional,
                }

        return {
            "required_paths_checked": required_checked,
            "required_paths_missing_count": len(required_missing),
            "required_paths_missing": required_missing,
            "optional_paths_checked": optional_checked,
            "optional_paths_present": optional_present,
            "node_presence": node_presence,
        }

    # ---- Graph Integrity Validation ----

    def connected_components(self) -> list[list[str]]:
        """Return undirected connected components sorted deterministically."""
        visited: set[str] = set()
        comps: list[list[str]] = []
        for nid in sorted(self.nodes):
            if nid in visited:
                continue
            comp: list[str] = []
            q: deque[str] = deque([nid])
            visited.add(nid)
            while q:
                cur = q.popleft()
                comp.append(cur)
                for nxt, _ in self._undirected_adj.get(cur, ()):
                    if nxt in self.nodes and nxt not in visited:
                        visited.add(nxt)
                        q.append(nxt)
            comps.append(sorted(comp))
        return comps

    def validate_graph(self, refresh: bool = False) -> dict[str, Any]:
        """Validate zero broken edges, zero dangling nodes, 1 component, 6 disciplines, 5 waves, 6 receipts."""
        broken_edges: list[dict[str, str]] = []
        for edge in self.edges:
            if edge.source not in self.nodes or edge.target not in self.nodes:
                broken_edges.append(
                    {"edge_id": edge.id, "source": edge.source, "target": edge.target}
                )
            for d in edge.cross_disciplines:
                if d not in self.nodes or self.nodes[d].kind != "discipline":
                    broken_edges.append(
                        {"edge_id": edge.id, "source": edge.source, "target": d}
                    )

        dangling_nodes = [
            nid
            for nid in sorted(self.nodes)
            if len(self._out_adj.get(nid, ())) + len(self._in_adj.get(nid, ())) == 0
        ]

        comps = self.connected_components()
        kinds = Counter(n.kind for n in self.nodes.values())
        relations = Counter(e.relation for e in self.edges)

        disciplines = sorted(nid for nid, n in self.nodes.items() if n.kind == "discipline")
        waves = sorted(nid for nid, n in self.nodes.items() if n.kind == "wave")
        wips = sorted(nid for nid, n in self.nodes.items() if n.kind == "wip")

        # Verify every discipline pair has a shortest path
        unreachable_discipline_pairs: list[tuple[str, str]] = []
        for i, d_a in enumerate(disciplines):
            for d_b in disciplines[i + 1 :]:
                if self.shortest_path(d_a, d_b, directed=False) is None:
                    unreachable_discipline_pairs.append((d_a, d_b))

        # Verify every wave has >= 1 linked pack or receipt
        unlinked_waves = [
            w for w in waves if len(self._in_adj.get(w, ())) == 0 and len(self._out_adj.get(w, ())) == 0
        ]

        # Verify relative paths only
        relative_paths_only = True
        for node in self.nodes.values():
            for rp in node.repo_paths + node.required_paths:
                if rp.startswith("/") or re.match(r"^[A-Za-z]:", rp) or ".." in rp.split("/"):
                    relative_paths_only = False

        receipts = self.receipt_audit(refresh=refresh)
        path_check = self.check_node_paths_on_disk()

        passed = (
            len(broken_edges) == 0
            and len(dangling_nodes) == 0
            and len(comps) == 1
            and len(disciplines) == 6
            and len(waves) == 5
            and len(wips) == 8
            and len(unreachable_discipline_pairs) == 0
            and len(unlinked_waves) == 0
            and relative_paths_only
            and receipts["all_receipts_passed"]
            and path_check["required_paths_missing_count"] == 0
        )

        return {
            "passed": passed,
            "node_count": len(self.nodes),
            "edge_count": len(self.edges),
            "node_kinds": dict(sorted(kinds.items())),
            "edge_relations": dict(sorted(relations.items())),
            "broken_edges_count": len(broken_edges),
            "broken_edges": broken_edges,
            "dangling_nodes_count": len(dangling_nodes),
            "dangling_nodes": dangling_nodes,
            "connected_components": len(comps),
            "disciplines_count": len(disciplines),
            "waves_count": len(waves),
            "wips_count": len(wips),
            "unreachable_discipline_pairs": unreachable_discipline_pairs,
            "unlinked_waves": unlinked_waves,
            "relative_paths_only": relative_paths_only,
            "receipts_verified": receipts["verified_receipts"],
            "receipts_total": receipts["total_receipts"],
            "cross_receipt_sha_consistent": receipts["cross_receipt_sha_consistent"],
            "required_paths_checked": path_check["required_paths_checked"],
            "required_paths_missing_count": path_check["required_paths_missing_count"],
            "required_paths_missing": path_check["required_paths_missing"],
            "optional_paths_checked": path_check["optional_paths_checked"],
            "optional_paths_present": path_check["optional_paths_present"],
        }

    # ---- Query Methods ----

    def resolve_node_id(self, query: str) -> str | None:
        """Resolve an exact node ID, suffix, or unambiguous label/keyword alias."""
        raw = query.strip()
        if not raw:
            return None
        if raw in self.nodes:
            return raw
        low = raw.lower()
        for nid in sorted(self.nodes):
            if nid.lower() == low:
                return nid
        # Check prefixless suffix match (e.g. 'wave5' -> 'wave:wave5', 'cascades-lean' -> 'wip:cascades-lean')
        suffix_matches = [nid for nid in sorted(self.nodes) if nid.split(":", 1)[-1].lower() == low]
        if len(suffix_matches) == 1:
            return suffix_matches[0]
        # Exact label match
        label_matches = [nid for nid, n in sorted(self.nodes.items()) if n.label.lower() == low]
        if len(label_matches) == 1:
            return label_matches[0]
        # Substring match prioritized by disciplines -> wips -> waves -> packs -> receipts
        priority = {"discipline": 0, "wip": 1, "wave": 2, "pack": 3, "receipt": 4}
        candidates = [
            nid
            for nid, n in self.nodes.items()
            if low in nid.lower() or low in n.label.lower() or any(low == t.lower() for t in n.tags)
        ]
        if candidates:
            candidates.sort(key=lambda nid: (priority.get(self.nodes[nid].kind, 9), nid))
            return candidates[0]
        return None

    def shortest_path(
        self,
        source: str,
        target: str,
        *,
        directed: bool = False,
        relation_filter: set[str] | None = None,
    ) -> dict[str, Any] | None:
        """BFS shortest path between two nodes with full hop-by-hop edge rationales."""
        src = self.resolve_node_id(source)
        dst = self.resolve_node_id(target)
        if src is None or dst is None:
            return None
        if src == dst:
            return {
                "source": src,
                "target": dst,
                "directed": directed,
                "hops": 0,
                "nodes": [{"id": src, "kind": self.nodes[src].kind, "label": self.nodes[src].label}],
                "edges": [],
            }

        visited: set[str] = {src}
        parent: dict[str, tuple[str, GraphEdge]] = {}
        queue: deque[str] = deque([src])

        found = False
        while queue and not found:
            cur = queue.popleft()
            if directed:
                step_iter = [(e.target, e) for e in self._out_adj.get(cur, ())]
            else:
                step_iter = list(self._undirected_adj.get(cur, ()))
            # Deterministic ordering
            step_iter.sort(key=lambda pair: (pair[0], pair[1].id))
            for nxt, edge in step_iter:
                if relation_filter and edge.relation not in relation_filter:
                    continue
                if nxt not in self.nodes or nxt in visited:
                    continue
                visited.add(nxt)
                parent[nxt] = (cur, edge)
                if nxt == dst:
                    found = True
                    break
                queue.append(nxt)

        if not found:
            return None

        node_ids: list[str] = [dst]
        edge_chain: list[GraphEdge] = []
        cur = dst
        while cur != src:
            prev, edge = parent[cur]
            edge_chain.append(edge)
            node_ids.append(prev)
            cur = prev
        node_ids.reverse()
        edge_chain.reverse()

        return {
            "source": src,
            "target": dst,
            "directed": directed,
            "hops": len(edge_chain),
            "nodes": [
                {"id": nid, "kind": self.nodes[nid].kind, "label": self.nodes[nid].label}
                for nid in node_ids
            ],
            "edges": [e.to_dict() for e in edge_chain],
        }

    def cross_discipline_bridges(
        self,
        discipline_a: str | None = None,
        discipline_b: str | None = None,
    ) -> dict[str, Any]:
        """List direct cross-pollination edges and multi-discipline bridge packs between disciplines."""
        da = self.resolve_node_id(discipline_a) if discipline_a else None
        db = self.resolve_node_id(discipline_b) if discipline_b else None

        matching_edges: list[dict[str, Any]] = []
        for edge in self.edges:
            if not edge.cross_disciplines:
                continue
            dset = set(edge.cross_disciplines)
            if da and db:
                if da in dset and db in dset:
                    matching_edges.append(edge.to_dict())
            elif da:
                if da in dset:
                    matching_edges.append(edge.to_dict())
            elif db:
                if db in dset:
                    matching_edges.append(edge.to_dict())
            else:
                matching_edges.append(edge.to_dict())

        bridge_nodes: list[dict[str, Any]] = []
        for node in sorted(self.nodes.values(), key=lambda n: n.id):
            if node.kind not in ("pack", "wip"):
                continue
            dset = set(node.disciplines)
            if len(dset) < 2:
                continue
            if da and db:
                if da in dset and db in dset:
                    bridge_nodes.append(node.to_dict())
            elif da:
                if da in dset:
                    bridge_nodes.append(node.to_dict())
            elif db:
                if db in dset:
                    bridge_nodes.append(node.to_dict())
            else:
                bridge_nodes.append(node.to_dict())

        result: dict[str, Any] = {
            "discipline_a": da,
            "discipline_b": db,
            "cross_pollination_edges_count": len(matching_edges),
            "cross_pollination_edges": matching_edges,
            "multi_discipline_nodes_count": len(bridge_nodes),
            "multi_discipline_nodes": bridge_nodes,
        }
        if da and db:
            result["shortest_path"] = self.shortest_path(da, db, directed=False)
        return result

    def neighbors(self, node_id: str, direction: str = "both", relation: str | None = None) -> dict[str, Any]:
        nid = self.resolve_node_id(node_id)
        if nid is None:
            return {"found": False, "error": f"Unknown node: {node_id}"}
        outgoing = [
            e.to_dict()
            for e in self._out_adj.get(nid, ())
            if relation is None or e.relation == relation
        ]
        incoming = [
            e.to_dict()
            for e in self._in_adj.get(nid, ())
            if relation is None or e.relation == relation
        ]
        return {
            "found": True,
            "node": self.nodes[nid].to_dict(),
            "outgoing": outgoing if direction in ("out", "both") else [],
            "incoming": incoming if direction in ("in", "both") else [],
            "degree": len(outgoing) + len(incoming),
        }

    def search_nodes(
        self,
        query: str,
        *,
        kind: str | None = None,
        discipline: str | None = None,
        wave: str | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        """Deterministic pure-stdlib relevance search over nodes and attached tags."""
        tokens = [t for t in re.findall(r"[a-z0-9_.-]+", query.lower()) if len(t) >= 2]
        disc_id = self.resolve_node_id(discipline) if discipline else None
        wave_id = self.resolve_node_id(wave) if wave else None
        capped_limit = max(1, min(int(limit), 50))

        scored: list[tuple[int, str, GraphNode]] = []
        for nid, node in self.nodes.items():
            if kind and node.kind != kind:
                continue
            if disc_id and disc_id not in node.disciplines and node.id != disc_id:
                continue
            if wave_id and node.wave != wave_id and node.id != wave_id:
                continue
            hay_id = node.id.lower()
            hay_label = node.label.lower()
            hay_tags = " ".join(node.tags).lower()
            hay_summary = node.summary.lower()
            score = 0
            if not tokens:
                score = 1
            else:
                q_low = query.strip().lower()
                if q_low in hay_id:
                    score += 12
                if q_low in hay_label:
                    score += 10
                for tok in tokens:
                    if tok in hay_id:
                        score += 6
                    if tok in hay_label:
                        score += 5
                    if tok in hay_tags:
                        score += 4
                    if tok in hay_summary:
                        score += 2
            if score > 0:
                scored.append((score, nid, node))

        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {
                "score": sc,
                "id": node.id,
                "kind": node.kind,
                "label": node.label,
                "status": node.status,
                "wave": node.wave,
                "disciplines": list(node.disciplines),
                "repo_paths": list(node.repo_paths),
                "summary": node.summary,
            }
            for sc, _, node in scored[:capped_limit]
        ]

    def wave_lineage(self, wave: str) -> dict[str, Any]:
        wid = self.resolve_node_id(wave)
        if wid is None or self.nodes[wid].kind != "wave":
            return {"found": False, "error": f"Unknown wave: {wave}"}
        packs = [n.to_dict() for n in sorted(self.nodes.values(), key=lambda x: x.id) if n.kind == "pack" and n.wave == wid]
        wips = [n.to_dict() for n in sorted(self.nodes.values(), key=lambda x: x.id) if n.kind == "wip" and n.wave == wid]
        receipts = [n.to_dict() for n in sorted(self.nodes.values(), key=lambda x: x.id) if n.kind == "receipt" and n.wave == wid]
        return {
            "found": True,
            "wave": self.nodes[wid].to_dict(),
            "packs_count": len(packs),
            "packs": packs,
            "wips_count": len(wips),
            "wips": wips,
            "receipts_count": len(receipts),
            "receipts": receipts,
        }

    def summary(self) -> dict[str, Any]:
        val = self.validate_graph()
        return {
            "nexus_id": NEXUS_ID,
            "schema_version": SCHEMA_VERSION,
            "validation_passed": val["passed"],
            "node_count": val["node_count"],
            "edge_count": val["edge_count"],
            "node_kinds": val["node_kinds"],
            "edge_relations": val["edge_relations"],
            "disciplines": [
                {"id": n.id, "label": n.label}
                for n in sorted(self.nodes.values(), key=lambda x: x.id)
                if n.kind == "discipline"
            ],
            "wips": [
                {"id": n.id, "label": n.label, "status": n.status}
                for n in sorted(self.nodes.values(), key=lambda x: x.id)
                if n.kind == "wip"
            ],
            "waves": [
                {"id": n.id, "label": n.label}
                for n in sorted(self.nodes.values(), key=lambda x: x.id)
                if n.kind == "wave"
            ],
            "receipts_verified": f"{val['receipts_verified']}/{val['receipts_total']}",
            "cross_receipt_sha_consistent": val["cross_receipt_sha_consistent"],
            "pinned_shard_sha256": PINNED_SHARD_SHA256,
        }

    # ---- Cross-Discipline Matrix & Exports ----

    def cross_discipline_matrix(self) -> dict[str, dict[str, int]]:
        """Symmetric 6x6 matrix counting shared bridge nodes + direct cross-pollination edges."""
        discs = sorted(nid for nid, n in self.nodes.items() if n.kind == "discipline")
        matrix: dict[str, dict[str, int]] = {d: {d2: 0 for d2 in discs} for d in discs}
        for edge in self.edges:
            ds = sorted(set(edge.cross_disciplines))
            for i, d1 in enumerate(ds):
                for d2 in ds[i + 1 :]:
                    matrix[d1][d2] += 1
                    matrix[d2][d1] += 1
        for node in self.nodes.values():
            if node.kind in ("pack", "wip"):
                ds = sorted(set(node.disciplines))
                for i, d1 in enumerate(ds):
                    for d2 in ds[i + 1 :]:
                        matrix[d1][d2] += 1
                        matrix[d2][d1] += 1
        return matrix

    def to_export_dict(self) -> dict[str, Any]:
        """Build deterministic JSON-serializable payload with strictly relative repository paths."""
        validation = self.validate_graph()
        receipts = self.receipt_audit()
        layout = self.repo_layout()
        path_presence = self.check_node_paths_on_disk()

        core_payload = {
            "schema_version": SCHEMA_VERSION,
            "nexus_id": NEXUS_ID,
            "scope_notice": (
                "Experimental open-source research and verification graph only. "
                "Zero financial advice, zero return guarantees, zero real-world operator attribution. "
                "SlotReferenceFee (closed) and EIP-8429 (open draft) are explicitly unmerged proposals."
            ),
            "pinned_shard": {
                "relpath": PINNED_SHARD_RELPATH,
                "bytes": PINNED_SHARD_BYTES,
                "sha256": PINNED_SHARD_SHA256,
                "tensor_count": PINNED_SHARD_TENSORS,
            },
            "validation": validation,
            "live_receipt_audit": receipts,
            "live_repo_layout": layout,
            "node_path_presence": {
                "required_paths_checked": path_presence["required_paths_checked"],
                "required_paths_missing_count": path_presence["required_paths_missing_count"],
                "optional_paths_checked": path_presence["optional_paths_checked"],
                "optional_paths_present": path_presence["optional_paths_present"],
            },
            "cross_discipline_matrix": self.cross_discipline_matrix(),
            "tool_schema": TOOL_SCHEMA,
            "nodes": [self.nodes[nid].to_dict() for nid in sorted(self.nodes)],
            "edges": [e.to_dict() for e in self.edges],
        }
        canonical_bytes = json.dumps(
            {"nodes": core_payload["nodes"], "edges": core_payload["edges"]},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode("utf-8")
        core_payload["graph_structure_fnv64a"] = fnv64a_hex(canonical_bytes)
        return core_payload

    def export_json(self, out_path: Path | str) -> Path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = self.to_export_dict()
        dest.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return dest

    def render_mermaid_flowchart(self) -> str:
        """Render a valid, syntax-clean Mermaid flowchart linking 6 Disciplines -> 8 WIPs -> Waves 1-5."""
        lines: list[str] = [
            "```mermaid",
            "flowchart LR",
            "    subgraph D[\"6 Intersecting Disciplines\"]",
            "        D1[\"Formal Conservation Math\"]",
            "        D2[\"Anti-Extraction Mechanism Design\"]",
            "        D3[\"Weight-Resident Local AI\"]",
            "        D4[\"Epistemic & Evidentiary Forensics\"]",
            "        D5[\"Sovereign Key-Collapse Crypto\"]",
            "        D6[\"Hardware & Sparse Compute Economics\"]",
            "    end",
            "",
            "    subgraph W[\"8 Live WIP Lineages\"]",
            "        W1[\"Ergo / Qwen / Inkling Universal Models\"]",
            "        W2[\"aichat.fyi Protocol & Mid-Thought\"]",
            "        W3[\"cascades-lean (92 Theorems / 135 Proofs)\"]",
            "        W4[\"the-book Descriptive Forensics\"]",
            "        W5[\"SlotReferenceFee / EIP-8429 (Unmerged)\"]",
            "        W6[\"toro-protocol / token-wrap Accounting\"]",
            "        W7[\"OpenZoo / leCore / ttfx-zoo\"]",
            "        W8[\"ouija / zeroknows / zkapi\"]",
            "    end",
            "",
            "    subgraph V[\"Waves 1 to 5 Delivery Spine\"]",
            "        V1[\"Wave 1: 252-Tensor Shard & HIP Engine\"]",
            "        V2[\"Wave 2: 12 Long-Tail SDKs & HF Publish\"]",
            "        V3[\"Wave 3: Neural Bech32m, PoGT & E2EE\"]",
            "        V4[\"Wave 4: Ethos-Merge & Post-Memecoin\"]",
            "        V5[\"Wave 5: 12 Cross-Pollination Packs\"]",
            "    end",
            "",
            "    %% Disciplines -> WIPs",
            "    D1 --> W3",
            "    D1 --> W6",
            "    D2 --> W5",
            "    D2 --> W6",
            "    D3 --> W1",
            "    D3 --> W2",
            "    D4 --> W4",
            "    D5 --> W8",
            "    D5 --> W2",
            "    D6 --> W1",
            "    D6 --> W7",
            "",
            "    %% Cross-WIP Pollination Bridges",
            "    W1 -->|\"145 actions in weights\"| W2",
            "    W3 -->|\"conservation & LVR bounds\"| W6",
            "    W3 -->|\"rational mid-thought guard\"| W1",
            "    W4 -->|\"fee-trap & JIT metrics\"| W5",
            "    W5 -->|\"quadratic burst scaling\"| W7",
            "    W7 -->|\"CPU BM25+VSA prompt compression\"| W2",
            "    W7 -->|\"sub-5ms forensic recall\"| W4",
            "    W8 -->|\"single-seed BIP-340 + Tor inbox\"| W2",
            "    W8 -->|\"air-gapped proxy & PayWord\"| W1",
            "    W6 -->|\"weight Merkle-Sum solvency\"| W1",
            "",
            "    %% WIPs -> Waves Progression",
            "    W1 --> V1",
            "    W2 --> V1",
            "    V1 --> V2",
            "    V2 --> V3",
            "    W3 --> V4",
            "    W4 --> V4",
            "    W5 --> V4",
            "    W6 --> V4",
            "    W7 --> V4",
            "    W8 --> V4",
            "    V3 --> V4",
            "    V4 --> V5",
            "```",
        ]
        return "\n".join(lines)

    def render_markdown(self) -> str:
        """Render CROSS-POLLINATION-MAP.md with Mermaid diagram, live receipt audit, and bridge tables."""
        val = self.validate_graph()
        receipts = self.receipt_audit()
        matrix = self.cross_discipline_matrix()
        discs = [self.nodes[nid] for nid in sorted(self.nodes) if self.nodes[nid].kind == "discipline"]
        wips = [self.nodes[nid] for nid in sorted(self.nodes) if self.nodes[nid].kind == "wip"]
        waves = [self.nodes[nid] for nid in sorted(self.nodes) if self.nodes[nid].kind == "wave"]
        wave5_packs = [
            self.nodes[nid]
            for nid in sorted(self.nodes)
            if self.nodes[nid].kind == "pack" and self.nodes[nid].wave == "wave:wave5"
        ]
        cross_edges = [e for e in self.edges if e.relation == "cross_pollinates"]

        lines: list[str] = [
            "# Cross-Lab & Cross-WIP Knowledge Graph Map (Wave 5 Nexus)",
            "",
            "> **Plain-English Summary:** This map connects six independent technical disciplines—formal",
            "> conservation math, anti-extraction mechanism design, weight-resident local AI, descriptive",
            "> forensics, single-seed sovereign cryptography, and sparse compute economics—across eight",
            "> open-source research lineages and all five delivery waves in one machine-validated graph.",
            ">",
            "> **Scope & Candor Notice:** Strictly experimental open-source software and mathematical",
            "> research. Zero investment advice, zero return promises, and zero real-world operator",
            "> attribution claims. `SlotReferenceFee` (closed) and `EIP-8429` (open draft) are explicitly",
            "> unmerged standards proposals.",
            "",
            "## 1. Graph Integrity & Live Receipt Cross-Check",
            "",
            f"- **Nodes / Edges:** `{val['node_count']}` nodes (`6` disciplines, `8` WIPs, `5` waves, `6` verified receipts, `{val['node_kinds'].get('pack', 0)}` packs) | `{val['edge_count']}` typed edges (`{len(cross_edges)}` direct `cross_pollinates` bridges)",
            f"- **Graph Integrity:** `broken_edges={val['broken_edges_count']}`, `dangling_nodes={val['dangling_nodes_count']}`, `connected_components={val['connected_components']}`, `relative_paths_only={val['relative_paths_only']}`",
            f"- **Live Receipts Verified:** `{val['receipts_verified']} / {val['receipts_total']}` PASS | Cross-receipt shard SHA-256 consensus (`{PINNED_SHARD_SHA256[:12]}...{PINNED_SHARD_SHA256[-4:]}`): `{val['cross_receipt_sha_consistent']}`",
            "",
            "| Receipt Node | Relative Path | Status | Key Verified Metrics |",
            "|---|---|---|---|",
        ]

        for r in receipts["receipts"]:
            status = "PASS" if r["passed"] else "FAIL"
            m_items = [f"{k}={v}" for k, v in r.get("metrics", {}).items() if v is not None]
            metric_str = ", ".join(m_items[:4])
            lines.append(f"| `{r['node_id']}` | `{r['relpath']}` | **{status}** | {metric_str} |")

        lines.extend([
            "",
            "## 2. Unified Cross-Pollination Flowchart",
            "",
            self.render_mermaid_flowchart(),
            "",
            "## 3. The 6 Intersecting Disciplines",
            "",
            "| ID | Discipline | Core Focus | Honest Scope Boundary |",
            "|---|---|---|---|",
        ])

        for d in discs:
            lines.append(f"| `{d.id}` | **{d.label}** | {d.summary} | {d.honest_boundary} |")

        # 6x6 Cross-Discipline Bridge Density Matrix
        short_names = {
            "disc:anti-extraction-mechanism-design": "Anti-Ext",
            "disc:epistemic-evidentiary-forensics": "Epistemic",
            "disc:formal-conservation-math": "FormalMath",
            "disc:hardware-sparse-compute-economics": "SparseHW",
            "disc:sovereign-key-collapse-crypto": "KeyCollapse",
            "disc:weight-resident-local-ai": "WeightAI",
        }
        d_ids = [d.id for d in discs]
        lines.extend([
            "",
            "### Cross-Discipline Bridge Density Matrix (Shared Bridge Nodes + Direct Cross-Pollination Edges)",
            "",
            "| Discipline | " + " | ".join(short_names[d] for d in d_ids) + " |",
            "|---|" + "|".join("---:" for _ in d_ids) + "|",
        ])
        for d1 in d_ids:
            row_vals = [str(matrix[d1][d2]) if d1 != d2 else "-" for d2 in d_ids]
            lines.append(f"| **{short_names[d1]}** | " + " | ".join(row_vals) + " |")

        lines.extend([
            "",
            "## 4. The 8 Live WIP Lineages",
            "",
            "| WIP ID | Project Lineage | Status | Primary Wave | Honest Boundary |",
            "|---|---|---|---|---|",
        ])
        for w in wips:
            lines.append(f"| `{w.id}` | **{w.label}** | `{w.status}` | `{w.wave}` | {w.honest_boundary} |")

        lines.extend([
            "",
            "## 5. Cross-Pollination Bridges (`cross_pollinates` Edges)",
            "",
            "| Edge | Source | Target | Cross-Pollination Mechanism |",
            "|---|---|---|---|",
        ])
        for e in cross_edges:
            lines.append(f"| `{e.id}` | `{e.source}` | `{e.target}` | {e.mechanism} |")

        lines.extend([
            "",
            "## 6. Waves 1-5 Progression & Wave 5 Synthesis Packs",
            "",
            "| Wave | Scope | Repository Roots |",
            "|---|---|---|",
        ])
        for w in waves:
            paths = ", ".join(f"`{p}`" for p in w.repo_paths[:4])
            lines.append(f"| `{w.id}` | {w.label} | {paths} |")

        lines.extend([
            "",
            "### Wave 5 Cross-Pollination Pack Roster (12 Packs)",
            "",
            "| Pack | Relative Path | Disciplines Bridged |",
            "|---|---|---|",
        ])
        for p in wave5_packs:
            p_path = p.repo_paths[0] if p.repo_paths else ""
            d_list = ", ".join(short_names.get(d, d) for d in p.disciplines)
            lines.append(f"| `{p.id}` | `{p_path}` | {d_list} |")

        lines.extend([
            "",
            "## 7. Mid-Thought Query Tool (`query_cross_pollination_nexus`)",
            "",
            "### Amazon Ergo (`<ctrl3>..<ctrl4>`)",
            "```text",
            '<ctrl1>Need the shortest bridge from Formal Conservation Math to Sovereign Key-Collapse Crypto.',
            '<ctrl3>{"name":"query_cross_pollination_nexus","arguments":{"mode":"shortest_path","source":"disc:formal-conservation-math","target":"disc:sovereign-key-collapse-crypto"}}<ctrl4>',
            "<ctrl2>",
            "```",
            "",
            "### Qwen / Inkling (`<tool_call>`)",
            "```text",
            "<think>Verify all 6 live repository receipts before citing shard hashes.",
            "<tool_call><function=query_cross_pollination_nexus><parameter=mode>receipts</parameter></function></tool_call>",
            "</think>",
            "```",
            "",
        ])
        return "\n".join(lines)

    def export_markdown(self, out_path: Path | str) -> Path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(self.render_markdown(), encoding="utf-8")
        return dest


# ---------------------------------------------------------------------------
# Mid-Thought Query Tool Adapter (Ergo <ctrl3>..<ctrl4> & Qwen <tool_call>)
# ---------------------------------------------------------------------------

def query_cross_pollination_nexus(
    nexus: CrossPollinationNexus,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    """Read-only tool implementation backing `query_cross_pollination_nexus`."""
    if not isinstance(arguments, dict):
        return {"ok": False, "error": "arguments must be a JSON object"}

    mode = str(arguments.get("mode", "summary")).strip().lower()
    base_meta = {
        "ok": True,
        "tool": TOOL_NAME,
        "access": "read_only",
        "mutates_state": False,
        "mode": mode,
    }

    if mode == "summary":
        return {**base_meta, "result": nexus.summary()}

    if mode == "receipts":
        return {**base_meta, "result": nexus.receipt_audit()}

    if mode == "search":
        q = str(arguments.get("query", ""))
        kind = arguments.get("kind")
        disc = arguments.get("discipline") or arguments.get("discipline_a")
        wave = arguments.get("wave")
        limit = int(arguments.get("limit", 10))
        hits = nexus.search_nodes(
            q,
            kind=str(kind) if kind else None,
            discipline=str(disc) if disc else None,
            wave=str(wave) if wave else None,
            limit=limit,
        )
        return {**base_meta, "count": len(hits), "results": hits}

    if mode == "shortest_path":
        src = str(arguments.get("source", ""))
        dst = str(arguments.get("target", ""))
        directed_raw = arguments.get("directed", False)
        directed = directed_raw if isinstance(directed_raw, bool) else str(directed_raw).lower() in ("1", "true", "yes")
        path = nexus.shortest_path(src, dst, directed=directed)
        if path is None:
            return {**base_meta, "ok": False, "error": f"No path found between {src!r} and {dst!r}"}
        return {**base_meta, "result": path}

    if mode == "bridges":
        da = arguments.get("discipline_a")
        db = arguments.get("discipline_b")
        res = nexus.cross_discipline_bridges(
            str(da) if da else None,
            str(db) if db else None,
        )
        return {**base_meta, "result": res}

    if mode == "neighbors":
        nid = str(arguments.get("node_id", ""))
        direction = str(arguments.get("direction", "both"))
        relation = arguments.get("relation")
        res = nexus.neighbors(nid, direction=direction, relation=str(relation) if relation else None)
        if not res.get("found"):
            return {**base_meta, "ok": False, "error": res.get("error", "not_found")}
        return {**base_meta, "result": res}

    if mode == "wave":
        w = str(arguments.get("wave", ""))
        res = nexus.wave_lineage(w)
        if not res.get("found"):
            return {**base_meta, "ok": False, "error": res.get("error", "not_found")}
        return {**base_meta, "result": res}

    return {"ok": False, "tool": TOOL_NAME, "error": f"Unsupported mode: {mode!r}"}


# ---- Balanced-Brace Ergo & Qwen Tool Call Parsers ----

def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        parsed = json.loads(text[idx : pos + 1])
                        return (parsed if isinstance(parsed, dict) else None), pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


def parse_midthought_calls(text: str) -> list[dict[str, Any]]:
    """Parse Amazon Ergo `<ctrl3>..<ctrl4>` and Qwen/Inkling `<tool_call>` calls."""
    calls: list[dict[str, Any]] = []

    # 1. Amazon Ergo <ctrl3>{"name":...,"arguments":...}<ctrl4>
    pos = 0
    while True:
        s = text.find("<ctrl3>", pos)
        if s < 0:
            break
        body_start = s + len("<ctrl3>")
        obj, after = _extract_balanced_json(text, body_start)
        e = text.find("<ctrl4>", after if obj is not None else body_start)
        if e < 0:
            break
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", obj.get("args", {}))
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {}
            calls.append(
                {
                    "dialect": "ergo_ctrl3_ctrl4",
                    "name": str(obj["name"]),
                    "arguments": raw_args if isinstance(raw_args, dict) else {},
                    "span": [s, e + len("<ctrl4>")],
                }
            )
        pos = e + len("<ctrl4>")

    # 2. Qwen / Inkling <tool_call> (XML <function=...> or JSON)
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                k = pm.group(1).strip()
                v = pm.group(2).strip()
                if v.lower() in ("true", "false"):
                    args[k] = v.lower() == "true"
                elif v.isdigit():
                    args[k] = int(v)
                else:
                    args[k] = v
            calls.append(
                {
                    "dialect": "qwen_xml_tool_call",
                    "name": name,
                    "arguments": args,
                    "span": [m.start(), m.end()],
                }
            )
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", obj.get("args", {}))
            if isinstance(raw_args, str):
                try:
                    raw_args = json.loads(raw_args)
                except json.JSONDecodeError:
                    raw_args = {}
            calls.append(
                {
                    "dialect": "qwen_json_tool_call",
                    "name": str(obj["name"]),
                    "arguments": raw_args if isinstance(raw_args, dict) else {},
                    "span": [m.start(), m.end()],
                }
            )

    calls.sort(key=lambda c: c["span"][0])
    return calls


def execute_midthought_text(
    text: str,
    nexus: CrossPollinationNexus,
    *,
    ergo_inline: bool = True,
) -> dict[str, Any]:
    """Execute embedded Ergo/Qwen `query_cross_pollination_nexus` calls and format tool responses."""
    parsed = parse_midthought_calls(text)
    executions: list[dict[str, Any]] = []
    formatted_responses: list[str] = []

    for call in parsed:
        name = call["name"]
        dialect = call["dialect"]
        if name != TOOL_NAME:
            payload = {"ok": False, "error": f"Unknown tool {name!r}; expected {TOOL_NAME!r}"}
        else:
            payload = query_cross_pollination_nexus(nexus, call["arguments"])
        compact_json = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
        if dialect == "ergo_ctrl3_ctrl4":
            if ergo_inline:
                wrapped = f"<ctrl5>{compact_json}<ctrl6>"
            else:
                wrapped = f"CodeExecutor<ctrl0>{compact_json}<ctrl100>"
        else:
            wrapped = f"<tool_response>{compact_json}</tool_response>"
        formatted_responses.append(wrapped)
        executions.append(
            {
                "dialect": dialect,
                "name": name,
                "arguments": call["arguments"],
                "response": payload,
                "formatted_response": wrapped,
            }
        )

    return {
        "calls_detected": len(parsed),
        "executions": executions,
        "formatted_responses": formatted_responses,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Unified Cross-Lab & Cross-WIP Knowledge Graph + Mid-Thought Query Engine."
    )
    parser.add_argument(
        "--repo-root",
        default=None,
        help="Path to ergo-qwencoin repository root (auto-detected if omitted).",
    )
    parser.add_argument(
        "--validate",
        action="store_true",
        help="Run full graph integrity and live receipt cross-check.",
    )
    parser.add_argument(
        "--export-json",
        default=None,
        help="Write canonical CROSS-POLLINATION-GRAPH.json to the given path.",
    )
    parser.add_argument(
        "--export-md",
        default=None,
        help="Write CROSS-POLLINATION-MAP.md (with Mermaid flowchart) to the given path.",
    )
    parser.add_argument(
        "--export-all",
        action="store_true",
        help="Write CROSS-POLLINATION-GRAPH.json and CROSS-POLLINATION-MAP.md beside nexus_graph.py.",
    )
    parser.add_argument(
        "--shortest-path",
        nargs=2,
        metavar=("SOURCE", "TARGET"),
        help="Compute shortest path between two node IDs or aliases.",
    )
    parser.add_argument(
        "--query",
        default=None,
        help="JSON arguments for query_cross_pollination_nexus.",
    )
    parser.add_argument(
        "--midthought",
        default=None,
        help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> text against the nexus.",
    )
    args = parser.parse_args(argv)

    nexus = CrossPollinationNexus(repo_root=args.repo_root)
    here = Path(__file__).resolve().parent

    if args.export_all:
        json_path = nexus.export_json(here / "CROSS-POLLINATION-GRAPH.json")
        md_path = nexus.export_markdown(here / "CROSS-POLLINATION-MAP.md")
        val = nexus.validate_graph()
        print(
            json.dumps(
                {
                    "exported_json": json_path.name,
                    "exported_md": md_path.name,
                    "validation_passed": val["passed"],
                    "node_count": val["node_count"],
                    "edge_count": val["edge_count"],
                    "receipts_verified": f"{val['receipts_verified']}/{val['receipts_total']}",
                },
                indent=2,
            )
        )
        return 0 if val["passed"] else 1

    if args.export_json:
        nexus.export_json(args.export_json)
    if args.export_md:
        nexus.export_markdown(args.export_md)

    if args.shortest_path:
        res = nexus.shortest_path(args.shortest_path[0], args.shortest_path[1])
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res is not None else 1

    if args.query:
        q_args = json.loads(args.query)
        res = query_cross_pollination_nexus(nexus, q_args)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.midthought:
        res = execute_midthought_text(args.midthought, nexus)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res["calls_detected"] > 0 else 1

    if args.validate or not (args.export_json or args.export_md):
        val = nexus.validate_graph()
        print(json.dumps(val, indent=2, ensure_ascii=False))
        return 0 if val["passed"] else 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
