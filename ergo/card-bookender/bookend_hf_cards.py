#!/usr/bin/env python3
"""Idempotent top-and-bottom pitch/marketing bookender for Qwencoin Hugging Face cards.

Zero third-party dependencies for local/staged README bookending and validation.
Optional `huggingface_hub` dependency is loaded lazily only for live Hub discovery,
fetching, verification, and commit operations.

Usage (local staged README — e.g. before publishing):
    python -B bookend_hf_cards.py --file README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --dry-run
    python -B bookend_hf_cards.py --file README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --apply
    python -B bookend_hf_cards.py --file README.md --repo-id staccs/Qwen3.8-32B-Qwencoin --verify

Usage (live Hugging Face Hub):
    python -B bookend_hf_cards.py --discover --author staccs --dry-run
    python -B bookend_hf_cards.py --discover --author staccs --apply --token-file /path/to/token
    python -B bookend_hf_cards.py --discover --author staccs --verify
"""

from __future__ import annotations

import argparse
import dataclasses
import difflib
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Iterable, Sequence

# ---------------------------------------------------------------------------
# Canonical Idempotent Markers & Verified Ecosystem Constants
# ---------------------------------------------------------------------------

TOP_START = "<!-- QWENCOIN_BOOKEND_TOP_START -->"
TOP_END = "<!-- QWENCOIN_BOOKEND_TOP_END -->"
BOTTOM_START = "<!-- QWENCOIN_BOOKEND_BOTTOM_START -->"
BOTTOM_END = "<!-- QWENCOIN_BOOKEND_BOTTOM_END -->"

UNIFIED_SHARD_NAME = "model-qwencoin-circuits.safetensors"
UNIFIED_SHARD_BYTES = 529_619_912
UNIFIED_SHARD_MIB = "505.08 MiB"
UNIFIED_SHARD_SHA256 = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
UNIFIED_SHARD_SHORT = "140d1f59...a4da"
QWORK_BIN_SHA256_SHORT = "8f53884f...2c03"

# Verified live ecosystem links
URL_AICHAT = "https://aichat.fyi"
URL_SPACE_INSPECTOR = "https://huggingface.co/spaces/staccs/qwencoin-circuit-inspector"
URL_DATASET_MIDTHOUGHT = (
    "https://huggingface.co/datasets/staccs/qwencoin-aichat-midthought-sft-dpo"
)
URL_COLLECTION_ERGO = (
    "https://huggingface.co/collections/staccs/"
    "amazon-ergo-x-qwencoin-6b0f27f25200dfedb058ee3b"
)
URL_COLLECTION_INKLING = (
    "https://huggingface.co/collections/staccs/"
    "inkling-2-mini-qwork-6b02fea723ae3179f1969a8b"
)
URL_COLLECTION_CORE = (
    "https://huggingface.co/collections/staccs/"
    "qwencoin-6af6b0cf5a03b5dfc26f52d2"
)
URL_COLLECTION_GLOBAL = (
    "https://huggingface.co/collections/staccs/"
    "qwencoin-universal-models-6b0f2c3099ecdf79a6e34e53"
)
URL_GITHUB = "https://github.com/staccDOTsol/qwencoin"

DEFAULT_DISCOVERY_KEYWORDS = (
    "qwencoin",
    "qwork",
    "inkling",
    "ergo",
    "hashfun",
    "aichat",
)

# Generic secret & local-path hygiene patterns (no workstation-specific strings)
SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("hf_token", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
    ("gh_pat", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("gh_fine_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("private_key", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
)

LOCAL_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("win_users_path", re.compile(r"[A-Za-z]:\\Users\\[^\s`\"')>]+")),
    ("win_users_fwd", re.compile(r"[A-Za-z]:/Users/[^\s`\"')>]+")),
    ("macos_users_path", re.compile(r"(?<![A-Za-z0-9_.-])/Users/[A-Za-z0-9._-]+/")),
    ("linux_home_path", re.compile(r"(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+/")),
)


@dataclasses.dataclass(frozen=True)
class RepoProfile:
    """Factual classification for tailoring repo-specific bookend copy."""

    repo_id: str
    repo_type: str  # "model", "space", "dataset"
    family: str
    release_summary: str
    verify_step: str
    ladder_key: str  # matches canonical ladder row or "dynamic"
    plain_english: str = ""
    dynamic_tier: str = ""
    dynamic_footprint: str = ""
    dynamic_role: str = ""
    license_reminder: str = ""


RESEARCH_CANDOR_NOTICE = (
    "> **Research & Candor Notice:** Experimental, unaudited open-source research software on a "
    "small-scale beta network — **not financial or investment advice**, and no promise of price, "
    "liquidity, or return. **Explicit non-claims:** a valid QWork hash proves the work-function "
    "output, not which GPU or program ran chat; valid signatures do not prove distinct human "
    "operators; public addresses do not prove real-world identity."
)


@dataclasses.dataclass
class ValidationResult:
    """Structured result of automated card validation."""

    repo_id: str
    repo_type: str
    ok: bool
    checks: dict[str, bool]
    errors: list[str]
    warnings: list[str]
    before_bytes: int = 0
    after_bytes: int = 0
    idempotent_diff_bytes: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# Line-Ending & YAML Frontmatter Parsing (Strict Line-1 Preservation)
# ---------------------------------------------------------------------------


def normalize_lf(text: str) -> str:
    """Normalize CRLF/CR to LF and strip any leading UTF-8 BOM."""
    if text.startswith("\ufeff"):
        text = text[1:]
    return text.replace("\r\n", "\n").replace("\r", "\n")


def split_frontmatter(markdown: str) -> tuple[str, str]:
    """Split a Markdown document into (exact_frontmatter_with_delimiters, body).

    Strictly requires `---` on line 1. Returns ("", text) if no valid YAML
    frontmatter block exists at line 1. Never modifies frontmatter characters.
    """
    text = normalize_lf(markdown)
    if not text.startswith("---\n") and text != "---":
        return "", text

    lines = text.split("\n")
    closing_idx = -1
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            closing_idx = idx
            break

    if closing_idx == -1:
        return "", text

    fm = "\n".join(lines[: closing_idx + 1])
    body = "\n".join(lines[closing_idx + 1 :])
    return fm, body


def parse_frontmatter_fields(frontmatter: str) -> dict[str, Any]:
    """Zero-dependency parser for top-level HF YAML frontmatter keys & lists."""
    if not frontmatter:
        return {}
    lines = frontmatter.split("\n")
    if len(lines) < 2 or lines[0].strip() != "---" or lines[-1].strip() != "---":
        return {}

    inner = lines[1:-1]
    # Prefer PyYAML if available for exact YAML parsing, fall back to stdlib parser.
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load("\n".join(inner))
        if isinstance(loaded, dict):
            return loaded
    except Exception:
        pass

    result: dict[str, Any] = {}
    current_list_key: str | None = None
    for raw_line in inner:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if raw_line.startswith((" ", "\t")) and stripped.startswith("- "):
            if current_list_key is not None:
                val = stripped[2:].strip().strip("'\"")
                result.setdefault(current_list_key, []).append(val)
            continue
        if ":" in raw_line and not raw_line.startswith((" ", "\t")):
            key, _, rest = raw_line.partition(":")
            key = key.strip()
            val = rest.strip()
            if not val:
                result[key] = []
                current_list_key = key
            else:
                current_list_key = None
                if val.startswith("[") and val.endswith("]"):
                    items = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
                    result[key] = items
                else:
                    result[key] = val.strip("'\"")
    return result


def validate_frontmatter_syntax(frontmatter: str) -> tuple[bool, str]:
    """Verify frontmatter parses cleanly as valid YAML mapping."""
    if not frontmatter:
        return False, "Missing YAML frontmatter at line 1"
    lines = frontmatter.split("\n")
    if lines[0] != "---" or lines[-1].strip() != "---":
        return False, "YAML frontmatter must start at line 1 with '---' and close with '---'"

    inner = "\n".join(lines[1:-1])
    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(inner)
        if not isinstance(loaded, dict) or not loaded:
            return False, "YAML frontmatter did not parse as a non-empty mapping"
        return True, ""
    except ImportError:
        # Strict stdlib structural fallback
        parsed = parse_frontmatter_fields(frontmatter)
        if not parsed:
            return False, "YAML frontmatter parsed empty"
        return True, ""
    except Exception as exc:
        return False, f"YAML parse error: {exc}"


# ---------------------------------------------------------------------------
# Bookend Marker Stripping (Idempotent Re-Application)
# ---------------------------------------------------------------------------

_TOP_BLOCK_RE = re.compile(
    re.escape(TOP_START) + r".*?" + re.escape(TOP_END),
    re.DOTALL,
)
_BOTTOM_BLOCK_RE = re.compile(
    re.escape(BOTTOM_START) + r".*?" + re.escape(BOTTOM_END),
    re.DOTALL,
)


def strip_bookends_from_body(body: str) -> str:
    """Remove existing top and bottom bookend blocks from a card body cleanly."""
    cleaned = _TOP_BLOCK_RE.sub("", body)
    cleaned = _BOTTOM_BLOCK_RE.sub("", cleaned)
    return cleaned.strip("\n")


def strip_bookends(markdown: str) -> str:
    """Return markdown with YAML frontmatter intact and bookend blocks removed."""
    fm, body = split_frontmatter(markdown)
    core = strip_bookends_from_body(body)
    if fm:
        return f"{fm}\n\n{core}\n" if core else f"{fm}\n"
    return f"{core}\n" if core else ""


# ---------------------------------------------------------------------------
# Repo Profile & 100%-Factual Tailoring
# ---------------------------------------------------------------------------


def _repo_url(repo_id: str, repo_type: str) -> str:
    if repo_type == "space":
        return f"https://huggingface.co/spaces/{repo_id}"
    if repo_type == "dataset":
        return f"https://huggingface.co/datasets/{repo_id}"
    return f"https://huggingface.co/{repo_id}"


def _short_license_badge(meta: dict[str, Any]) -> str:
    lic = str(meta.get("license", "") or "").strip()
    lic_name = str(meta.get("license_name", "") or "").strip()
    if "amazon-ergo" in lic_name.lower():
        return "Amazon Ergo Open-Weights"
    if lic.lower() == "apache-2.0":
        return "Apache-2.0"
    if lic.lower() == "mit":
        return "MIT"
    if lic_name:
        return lic_name
    if lic:
        return lic
    return "Open-Source"


def _build_license_reminder(
    repo_id: str,
    repo_type: str,
    meta: dict[str, Any],
) -> str:
    lic = str(meta.get("license", "") or "").strip()
    lic_name = str(meta.get("license_name", "") or "").strip()
    lic_link = str(meta.get("license_link", "") or "").strip()
    base_model = str(meta.get("base_model", "") or "").strip()

    if "amazon-ergo" in lic_name.lower() or "ergo" in repo_id.lower():
        link_md = f"[{lic_link}]({lic_link})" if lic_link else "[LICENSE.md](LICENSE.md)"
        return (
            f"Base weights in `{repo_id}` are distributed under the "
            f"**Amazon Ergo Open-Weights License** (verbatim in {link_md}, including Exhibit A "
            "Acceptable Use Policy & Section 3 commercial terms); Qwencoin circuit/tooling scripts "
            "follow their open-source notices."
        )

    if lic.lower() == "mit":
        base_note = f" (derived from `{base_model}`)" if base_model else ""
        return (
            f"`{repo_id}` is distributed under the **MIT License**{base_note}; "
            "see repository `LICENSE` and upstream third-party notices for complete terms."
        )

    if lic.lower() == "apache-2.0":
        base_note = f" (derived from `{base_model}`)" if base_model else ""
        return (
            f"`{repo_id}` is distributed under **Apache-2.0**{base_note}; "
            "see repository `LICENSE` and bundled third-party notices for complete attribution."
        )

    if repo_type == "space":
        return (
            f"This Hugging Face Space (`{repo_id}`) accompanies the open-source Qwencoin stack "
            "([`staccDOTsol/qwencoin`](https://github.com/staccDOTsol/qwencoin)); "
            "individual model checkpoints keep their respective upstream licenses "
            "(Amazon Ergo Open-Weights License for Ergo checkpoints, Apache-2.0 / MIT for Inkling, Qwen & open-weight models)."
        )

    if repo_type == "dataset":
        lic_label = lic_name or lic or "Apache-2.0"
        return (
            f"This dataset (`{repo_id}`) is distributed under **{lic_label}**; "
            "linked model checkpoints retain their respective upstream licenses."
        )

    if lic_name or lic:
        label = lic_name or lic
        link_part = f" ([{lic_link}]({lic_link}))" if lic_link else ""
        return (
            f"`{repo_id}` follows its declared **{label}** license{link_part}; "
            "see repository license files and upstream attribution notices."
        )

    return (
        f"See repository license files and [`staccDOTsol/qwencoin`]({URL_GITHUB}) "
        "for complete open-source and upstream model license terms."
    )


def classify_repo(
    repo_id: str,
    repo_type: str = "model",
    meta: dict[str, Any] | None = None,
    body: str = "",
    tier_hint: str = "",
    summary_override: str = "",
) -> RepoProfile:
    """Classify a `staccs` Qwencoin/QWork repo into a 100%-factual profile."""
    meta = meta or {}
    rid_low = repo_id.lower()
    base_model = str(meta.get("base_model", "") or "").strip()
    lic_reminder = _build_license_reminder(repo_id, repo_type, meta)
    short_lic = _short_license_badge(meta)

    if repo_type == "space":
        if "circuit-inspector" in rid_low:
            return RepoProfile(
                repo_id=repo_id,
                repo_type="space",
                family="space-inspector",
                release_summary=summary_override
                or (
                    "Zero-CDN interactive static browser telemetry explorer for the unified "
                    f"252-tensor `{UNIFIED_SHARD_NAME}` shard (`{UNIFIED_SHARD_SHORT}`), "
                    "featuring per-layer QWork/1 `55.55×` FP32 headroom charts, ablation diffs, "
                    "and searchable 252-tensor inventory."
                ),
                verify_step=(
                    "Open the live Space or run `python test_inspector.py` & "
                    "`python generate_circuit_summary.py --shard model-qwencoin-circuits.safetensors` "
                    f"to reproduce telemetry offline against `{UNIFIED_SHARD_SHORT}` (zero `hashlib`)."
                ),
                ladder_key="dynamic",
                dynamic_tier="Interactive Space",
                dynamic_footprint="Zero-CDN Static Web App (HF Space)",
                dynamic_role="Live 252-Tensor Circuit Telemetry Inspector",
                license_reminder=lic_reminder,
            )
        if "browser" in rid_low:
            return RepoProfile(
                repo_id=repo_id,
                repo_type="space",
                family="space-portal",
                release_summary=summary_override
                or (
                    "Read-only static web landing portal linking the live Qwencoin social graph, "
                    "explorer, and Hashfun surfaces (browser-side mining, local chat, and wallet "
                    "writes remain disabled on this landing)."
                ),
                verify_step=(
                    "Inspect the static Space or pull any model checkpoint below to run offline, "
                    f"zero-`hashlib` circuit verification against `{UNIFIED_SHARD_NAME}` (`{UNIFIED_SHARD_SHORT}`)."
                ),
                ladder_key="dynamic",
                dynamic_tier="Mainnet Portal Space",
                dynamic_footprint="Static Web Landing (HF Space)",
                dynamic_role="Read-Only Mainnet Graph & Explorer Portal",
                license_reminder=lic_reminder,
            )
        return RepoProfile(
            repo_id=repo_id,
            repo_type="space",
            family="space-other",
            release_summary=summary_override
            or (
                "Static Hugging Face Space in the Qwencoin open-weights ecosystem; "
                "for full interactive 252-tensor circuit telemetry, see "
                f"[`staccs/qwencoin-circuit-inspector`]({URL_SPACE_INSPECTOR})."
            ),
            verify_step=(
                "Pull any Qwencoin model checkpoint below or open "
                f"[`staccs/qwencoin-circuit-inspector`]({URL_SPACE_INSPECTOR}) to verify all "
                f"`252` weight-resident circuit tensors (`{UNIFIED_SHARD_SHORT}`, zero `hashlib`)."
            ),
            ladder_key="dynamic",
            dynamic_tier="Preview Space",
            dynamic_footprint="Static HF Space",
            dynamic_role="Qwencoin Static Space Preview",
            license_reminder=lic_reminder,
        )

    if repo_type == "dataset":
        if "midthought" in rid_low or "sft" in rid_low or "dpo" in rid_low:
            return RepoProfile(
                repo_id=repo_id,
                repo_type="dataset",
                family="dataset",
                release_summary=summary_override
                or (
                    "**Mid-Thought Tool-Use SFT & DPO Dataset (`216` verified records)** — "
                    "`80` Ergo + `80` Qwen/Inkling SFT traces and `56` grounding & write-lock DPO pairs "
                    "covering `50/50` compact tools, `145/145` atomic `aichat.fyi` actions across `7/7` "
                    f"domains, and `172/172` live 0-bit-exact checks against `{UNIFIED_SHARD_NAME}` "
                    f"(`{UNIFIED_SHARD_SHORT}`)."
                ),
                verify_step=(
                    "Run `python test_dataset_factory.py` or cross-check `datasets/manifest.json` "
                    f"against `{UNIFIED_SHARD_NAME}` (`{UNIFIED_SHARD_SHORT}`) offline (zero `hashlib`) "
                    "to reproduce all `172/172` live weight-circuit checks with 0-byte drift."
                ),
                ladder_key="dynamic",
                dynamic_tier="Mid-Thought SFT/DPO Dataset",
                dynamic_footprint="216 Records (Ergo + Qwen/Inkling SFT & DPO)",
                dynamic_role=f"145-Action Verified Distillation Dataset (`{short_lic}`)",
                license_reminder=lic_reminder,
            )
        return RepoProfile(
            repo_id=repo_id,
            repo_type="dataset",
            family="dataset",
            release_summary=summary_override
            or (
                "Verified cryptographic receipts, 252-tensor circuit telemetry, ablation proofs, "
                "and `aichat.fyi` 145-action catalog artifacts backing the Qwencoin open-weights fleet."
            ),
            verify_step=(
                "Download the dataset receipts and cross-check SHA-256 provenance against "
                f"`{UNIFIED_SHARD_NAME}` (`{UNIFIED_SHARD_SHORT}`) and `qwork.bin` (`{QWORK_BIN_SHA256_SHORT}`) offline."
            ),
            ladder_key="dynamic",
            dynamic_tier="Receipts & Telemetry Dataset",
            dynamic_footprint="HF Dataset (JSON / Parquet / Receipts)",
            dynamic_role=f"Cryptographic Receipts & Circuit Benchmark Dataset (`{short_lic}`)",
            license_reminder=lic_reminder,
        )

    # --- Models ---
    if rid_low == "staccs/ergo-mxfp8-qwencoin":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="ergo-mxfp8",
            release_summary=summary_override
            or (
                "**Flagship 1.1T MoE (55B active, 1M context)** — `Amazon-FMR/Ergo-mxfp8` "
                "(1.17 TB untouched MXFP8 base shards) + unquantized `505.08 MiB` 252-tensor "
                f"circuit shard (`{UNIFIED_SHARD_SHORT}`) + natively baked **50-tool** "
                "`chat_template.jinja` covering 100% of `145` `aichat.fyi` actions in Ergo's "
                "`<ctrl0>`..`<ctrl4>`/`<ctrl100>` protocol."
            ),
            verify_step=(
                "Run `python verify_ergo_qwencoin.py --shard model-qwencoin-circuits.safetensors` "
                "(zero `hashlib`, pure Python + NumPy) to verify all `252` tensors, "
                f"`{UNIFIED_SHARD_SHORT}` SHA-256, `55.55×` FP32 exactness, and stage ablations offline."
            ),
            ladder_key="ergo-mxfp8",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/ergo-qwencoin":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="ergo-mxfp4",
            release_summary=summary_override
            or (
                "**Compact 1.1T MoE (55B active, 1M context)** — `Amazon-FMR/Ergo` "
                "(626 GB untouched MXFP4 base shards) + unquantized `505.08 MiB` 252-tensor "
                f"circuit shard (`{UNIFIED_SHARD_SHORT}`) + natively baked **50-tool** "
                "`chat_template.jinja` covering 100% of `145` `aichat.fyi` actions."
            ),
            verify_step=(
                "Run `python verify_ergo_qwencoin.py --shard model-qwencoin-circuits.safetensors` "
                "(zero `hashlib`, pure Python + NumPy) to verify all `252` tensors, "
                f"`{UNIFIED_SHARD_SHORT}` SHA-256, and stage ablations offline."
            ),
            ladder_key="ergo-mxfp4",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/ergo-bf16-qwencoin":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="ergo-bf16",
            release_summary=summary_override
            or (
                "**Reference Full-Precision 1.1T MoE (55B active, 1M context)** — "
                "`Amazon-FMR/Ergo-bf16` (2.22 TB untouched BF16 base shards) + unquantized "
                f"`505.08 MiB` 252-tensor circuit shard (`{UNIFIED_SHARD_SHORT}`) + natively baked "
                "**50-tool** `chat_template.jinja` covering 100% of `145` `aichat.fyi` actions."
            ),
            verify_step=(
                "Run `python verify_ergo_qwencoin.py --shard model-qwencoin-circuits.safetensors` "
                "(zero `hashlib`, pure Python + NumPy) to verify all `252` tensors, "
                f"`{UNIFIED_SHARD_SHORT}` SHA-256, and stage ablations offline."
            ),
            ladder_key="ergo-bf16",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/ergo-dspark-qwencoin":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="ergo-dspark",
            release_summary=summary_override
            or (
                "**3.24B BF16 Speculative Draft & Single-Workstation Verifier** — "
                "`Amazon-FMR/Ergo-dspark` (6.48 GB untouched BF16 draft weights) + unquantized "
                f"`505.08 MiB` 252-tensor circuit shard (`{UNIFIED_SHARD_SHORT}`) in a strict-loader "
                "dual-index layout pairing directly with `Ergo-mxfp8` / `Ergo` / `Ergo-bf16`."
            ),
            verify_step=(
                "Run `sha256sum -c SHA256SUMS` and `python verify_ergo_qwencoin.py "
                "--shard model-qwencoin-circuits.safetensors` (zero `hashlib`) on a single workstation "
                f"to confirm all `252` tensors (`{UNIFIED_SHARD_SHORT}`) and stage ablations."
            ),
            ladder_key="ergo-dspark",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/inkling-2-mini-qwork-iq4":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="inkling-iq4",
            release_summary=summary_override
            or (
                "**Edge Flagship Full Stack (~18 GB)** — Apple Developer ID signed & notarized "
                "macOS `arm64` MLX + zero-env-var Windows x64 WebGPU + 6-role native mainnet stack + "
                "18.8–20.5 kH/s ROCm 7.2 GPU QWork miner + unified 252-tensor shard "
                f"(`{UNIFIED_SHARD_SHORT}`) & `aichat-fyi/` mid-thought toolkit (mining OFF by default)."
            ),
            verify_step=(
                "Run `python aichat-fyi/weight_baked_registry.py --shard model-qwencoin-circuits.safetensors` "
                "(zero `hashlib`) or `bash ./Inkling/run_mac.sh verify` / `verify_qwork.py --verify-table` "
                f"to verify the 252-tensor shard (`{UNIFIED_SHARD_SHORT}`) and `qwork.bin` (`{QWORK_BIN_SHA256_SHORT}`)."
            ),
            ladder_key="inkling-iq4",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/inkling-2-mini-qwork-q8":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="inkling-q8",
            release_summary=summary_override
            or (
                "**Edge High-Precision Workstation Stack (Q8_0 · ~28.5 GB)** — Full 8-bit "
                "Inkling-2-Mini + Windows x64 WebGPU launcher + 6-role native mainnet stack + "
                "18.8–20.5 kH/s ROCm 7.2 GPU QWork miner + unified 252-tensor shard "
                f"(`{UNIFIED_SHARD_SHORT}`) & `aichat-fyi/` mid-thought toolkit (mining OFF by default)."
            ),
            verify_step=(
                "Run `python aichat-fyi/weight_baked_registry.py --shard model-qwencoin-circuits.safetensors` "
                "(zero `hashlib`) or `verify_qwork.py --verify-table` to verify all `252` circuit tensors "
                f"(`{UNIFIED_SHARD_SHORT}`) and `qwork.bin` (`{QWORK_BIN_SHA256_SHORT}`)."
            ),
            ladder_key="inkling-q8",
            license_reminder=lic_reminder,
        )

    if rid_low in (
        "staccs/inkling-2-mini-iq4nl-qwork-v2",
        "staccs/inkling-2-mini-q8-qwork-v2",
    ):
        is_q8 = "q8" in rid_low
        quant = "Q8_0 (27.82 GB)" if is_q8 else "IQ4_NL (17.63 GB)"
        full_repo = (
            "[`staccs/Inkling-2-Mini-QWork-Q8`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-Q8)"
            if is_q8
            else "[`staccs/Inkling-2-Mini-QWork-IQ4`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-IQ4)"
        )
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="inkling-onnx-v2",
            release_summary=summary_override
            or (
                f"**Standalone Offline ONNX / Foundry Local QWork v2 Bundle ({quant})** — "
                "Strictly local, opt-in, default-OFF `QWork/1` circuit inside `actual-merged.onnx` "
                "(zero network, zero chain, zero wallet activity in this bundle). For the full "
                f"mainnet node + 252-tensor shard + `aichat.fyi` stack, see {full_repo}."
            ),
            verify_step=(
                "Run `sha256sum -c SHA256SUMS` and `python verify_qwork.py --qwork-bin qwork.bin "
                "--verify-table` offline (zero network) to verify bit-exact `QWork/1` receipts "
                f"(`{QWORK_BIN_SHA256_SHORT}`); upgrade to {full_repo} for the unified 252-tensor shard."
            ),
            ladder_key="dynamic",
            dynamic_tier="Standalone ONNX v2",
            dynamic_footprint=f"{quant} + 528 MB `qwork.bin` (Offline ONNX)",
            dynamic_role=f"Offline Foundry Local / WebGPU QWork v2 Bundle (`{short_lic}`)",
            license_reminder=lic_reminder,
        )

    if rid_low == "staccs/qwencoin":
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="qwencoin-core",
            release_summary=summary_override
            or (
                "**Core Qwencoin Mainnet Stack & Compiler** — Bitcoin Inquisition v29.4 + `ord` 0.29.1 "
                "node binaries, `hashformer/` weight compiler, `qwork.bin` (`8f53884f...2c03`), "
                "`SEEDS` mainnet discovery, and the one-command Linux/WSL2 node installer powering "
                "the broader 252-tensor & 145-action `aichat.fyi` fleet."
            ),
            verify_step=(
                "Install/sync via `install.sh` or run `python -m hashformer.work` / `tests/check_qwork_node.py` "
                f"to verify canonical `qwork.bin` (`{QWORK_BIN_SHA256_SHORT}`) and live mainnet consensus."
            ),
            ladder_key="qwen35-core",
            license_reminder=lic_reminder,
        )

    if re.match(r"^staccs/qwen3\.5-(?:0\.8b|2b|4b)-qwencoin$", rid_low):
        size_map = {
            "0.8b": ("0.8B -> 2.18B merged", "4.1 GB"),
            "2b": ("2B -> 3.97B merged", "7.4 GB"),
            "4b": ("4B -> 7.66B merged", "14.3 GB"),
        }
        sz_key = next((k for k in size_map if k in rid_low), "0.8b")
        params_desc, gb_desc = size_map[sz_key]
        return RepoProfile(
            repo_id=repo_id,
            repo_type="model",
            family="qwen35-instream",
            release_summary=summary_override
            or (
                f"**In-Stream SHA-256 Merged Qwen3.5 Checkpoint ({params_desc}, {gb_desc})** — "
                "Stock `Qwen3_5ForCausalLM` computing SHA-256 inside its own `generate()` token stream "
                "(no `trust_remote_code`) with 23 Qwencoin node tools in its chat template; foundational "
                "checkpoint of the Qwencoin ecosystem now expanded to the 252-tensor shard & 145 `aichat.fyi` actions."
            ),
            verify_step=(
                f"Load `{repo_id}` with stock `transformers` (snippet above) to observe in-stream "
                "weight-computed SHA-256 tokens and compare against reference digests, or pull any "
                f"252-tensor v2 checkpoint (`{UNIFIED_SHARD_SHORT}`) below."
            ),
            ladder_key="qwen35-core",
            license_reminder=lic_reminder,
        )

    # Generic / Track B Universal-Baked Qwen & Frontier Open-Weight Models
    base_label = base_model or repo_id.split("/", 1)[-1]
    tier_label = tier_hint or "Open-Weight Frontier / Qwen"
    if "qwen" in rid_low:
        tier_label = tier_hint or "Qwen Open-Weight Fleet"
    elif "deepseek" in rid_low:
        tier_label = tier_hint or "Frontier MoE (DeepSeek)"
    elif "glm" in rid_low:
        tier_label = tier_hint or "Frontier Open-Weight (GLM)"
    elif "gpt-oss" in rid_low:
        tier_label = tier_hint or "Frontier Open-Weight (gpt-oss)"

    has_unified = (
        UNIFIED_SHARD_NAME in body
        or UNIFIED_SHARD_SHA256 in body
        or "252" in body
        or "aichat" in body.lower()
    )
    if has_unified or not body.strip():
        release_sum = (
            f"**Universal-Baked Qwencoin Edition of `{base_label}` (`{short_lic}`)** — "
            f"Untouched upstream base weights paired with the unquantized `{UNIFIED_SHARD_MIB}` "
            f"252-tensor circuit shard (`{UNIFIED_SHARD_SHORT}`) in a strict-loader dual-index "
            "layout, plus natively baked mid-thought `aichat.fyi` tool support (`145` actions; "
            "character-for-character upstream template parity on explicit `tools`)."
        )
        verify_cmd = (
            "Run `python verify_ergo_qwencoin.py --shard model-qwencoin-circuits.safetensors` "
            "(zero `hashlib`, pure Python + NumPy) to verify all `252` tensors "
            f"(`{UNIFIED_SHARD_SHORT}`), `55.55×` FP32 exactness, and stage ablations offline."
        )
        dyn_fp = f"Untouched `{base_label}` + 505 MiB 252-tensor shard"
        dyn_role = f"Universal-Baked Qwencoin Edition (`{short_lic}`)"
    else:
        release_sum = (
            f"**Qwencoin Open-Weight Checkpoint (`{base_label}`, `{short_lic}`)** — "
            "Part of the open-weights Qwencoin ecosystem unifying weight-resident cryptographic "
            f"circuits (`{UNIFIED_SHARD_SHORT}`) and live `aichat.fyi` mid-thought tool execution."
        )
        verify_cmd = (
            "Verify repository checksums and run offline circuit checks against "
            f"`{UNIFIED_SHARD_NAME}` (`{UNIFIED_SHARD_SHORT}`) or `qwork.bin` (`{QWORK_BIN_SHA256_SHORT}`)."
        )
        dyn_fp = f"`{base_label}` Qwencoin Checkpoint"
        dyn_role = f"Qwencoin Open-Weight Release (`{short_lic}`)"

    return RepoProfile(
        repo_id=repo_id,
        repo_type=repo_type,
        family="trackb-baked",
        release_summary=summary_override or release_sum,
        verify_step=verify_cmd,
        ladder_key="dynamic",
        dynamic_tier=tier_label,
        dynamic_footprint=dyn_fp,
        dynamic_role=dyn_role,
        license_reminder=lic_reminder,
    )


# ---------------------------------------------------------------------------
# Bookend Rendering (Top Hero Pitch & Bottom CTA + Family Ladder)
# ---------------------------------------------------------------------------


def _build_quick_links_bar(
    *,
    dataset_url: str = URL_DATASET_MIDTHOUGHT,
    global_collection_url: str = URL_COLLECTION_GLOBAL,
    extra_links: Sequence[tuple[str, str]] = (),
) -> str:
    links: list[tuple[str, str]] = [
        ("aichat.fyi", URL_AICHAT),
        ("Live 252-Tensor Circuit Inspector", URL_SPACE_INSPECTOR),
    ]
    eff_dataset = dataset_url if dataset_url != "" else URL_DATASET_MIDTHOUGHT
    if eff_dataset and eff_dataset.lower() != "none":
        links.append(("Mid-Thought SFT/DPO Dataset", eff_dataset))
    eff_global = global_collection_url if global_collection_url != "" else URL_COLLECTION_GLOBAL
    if eff_global and eff_global.lower() != "none":
        links.append(("Universal Qwencoin Collection (6 AI Labs)", eff_global))
    links.extend(
        [
            ("Amazon Ergo × Qwencoin Collection", URL_COLLECTION_ERGO),
            ("Inkling × QWork Collection", URL_COLLECTION_INKLING),
            ("Qwencoin Core Collection", URL_COLLECTION_CORE),
        ]
    )
    links.append(("GitHub (`staccDOTsol/qwencoin`)", URL_GITHUB))
    for label, url in extra_links:
        if label and url:
            links.append((label, url))
    return " · ".join(f"[**{label}**]({url})" for label, url in links)


def _plain_english_summary(profile: RepoProfile) -> str:
    """Return a crisp, accurate 1-sentence plain-English translation for this repo."""
    if profile.plain_english:
        return profile.plain_english
    rid_low = profile.repo_id.lower()
    if profile.repo_type == "space":
        return (
            "This browser web app lets anyone inspect Qwencoin's open-weight verification circuits "
            "(cryptographic hash and proof-of-work math stored directly inside AI model weight files) "
            "and live network pages without installing software or trusting a hidden backend."
        )
    if profile.repo_type == "dataset":
        return (
            "This open dataset provides verified step-by-step training examples (supervised and "
            "preference pairs) teaching smaller local AI models to check cryptographic hashes, "
            "proof-of-work math, and live tool lookups inside their own reasoning before answering."
        )
    if profile.family == "ergo-dspark":
        return (
            "This smaller helper model drafts several words ahead for the 1.1T Amazon Ergo model "
            "to check in one pass (speculative decoding), and bundles verification math directly "
            "inside its weight files (a *weight-resident circuit*) so anyone can verify hashes and "
            "proof-of-work math on a single workstation without trusting a remote API."
        )
    if profile.family == "inkling-onnx-v2":
        return (
            "This standalone offline AI bundle stores an opt-in proof-of-work verification circuit "
            "directly inside its model graph (default OFF, with zero network or wallet activity) "
            "so users can test deterministic verification locally on their own machine."
        )
    is_moe = profile.family in ("ergo-mxfp8", "ergo-mxfp4", "ergo-bf16") or any(
        tok in rid_low
        for tok in ("a17b", "a3b", "deepseek", "glm-5", "gpt-oss", "moe")
    )
    if is_moe:
        return (
            "This open-weight AI checkpoint bundles verification math directly inside its weight "
            "files (a *weight-resident circuit*) alongside a *sparse MoE* model (an AI that "
            "activates only a small fraction of specialists per word) so anyone can verify hashes "
            "and proof-of-work math locally without trusting a remote API."
        )
    return (
        "This open-weight local AI release pairs runnable model weights with verification math "
        "stored directly inside weight files (a *weight-resident circuit*) so anyone can check "
        "cryptographic hashes and proof-of-work math locally on their own machine without "
        "trusting a remote API."
    )


def render_top_bookend(
    profile: RepoProfile,
    *,
    dataset_url: str = "",
    global_collection_url: str = "",
    extra_links: Sequence[tuple[str, str]] = (),
) -> str:
    """Render the crisp, scroll-stopping, 100%-factual TOP pitch bookend."""
    quick_links = _build_quick_links_bar(
        dataset_url=dataset_url,
        global_collection_url=global_collection_url,
        extra_links=extra_links,
    )
    plain_english = _plain_english_summary(profile)
    lines = [
        TOP_START,
        "> ### ⚡ Qwencoin — Autonomous AI Models With Cryptographic Consensus Baked Into Their Weights",
        ">",
        "> **Open Weights · Verifiable Compute · Live Qwencoin Mainnet**",
        ">",
        f"> **In Plain English:** {plain_english}",
        ">",
        (
            f"> - **252 Verified Weight-Resident Circuit Tensors (`{UNIFIED_SHARD_NAME}`, "
            f"`{UNIFIED_SHARD_MIB}`, zero `hashlib`):** `164` sparse SHA-256 predicate-step tensors + "
            "`72` INT16 QWork/1 PoW matrices + `16` `aichat.fyi` baked lookup & schema tables — "
            "**`55.55×` provably bit-exact FP32 headroom** (`max_row_l1 = 302,002` vs `2^24 = 16,777,216`), "
            "**ablation-verified** (tampering any circuit stage breaks cryptographic parity)."
        ),
        (
            f"> - **145 catalogued [`aichat.fyi`]({URL_AICHAT}) actions in the tool inventory "
            "(`111` read-only + `34` approval-gated writes):** Graph social, Hashfun bonding curves, "
            "CLOB/Perps, DEX AMM/OTC, Ord/Runes, and E2EE/Tor transport. Tool coverage is not live adoption; see "
            "[dated receipts](https://github.com/staccDOTsol/qwencoin/blob/main/RECEIPTS.md)."
        ),
        f"> - **This Release (`{profile.repo_id}`):** {profile.release_summary}",
        ">",
        f"> **Quick Links:** {quick_links}",
        TOP_END,
    ]
    return "\n".join(lines)


def _render_model_ladder(profile: RepoProfile) -> list[str]:
    """Render the full Qwencoin hardware-to-cluster ladder with `You are here`."""
    rows: list[tuple[str, str, str, str, str]] = [
        (
            "inkling-iq4",
            "Edge (macOS + Windows)",
            "[`staccs/Inkling-2-Mini-QWork-IQ4`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-IQ4)",
            "IQ4 MLX + WebGPU (~18 GB) + 505 MiB shard",
            "Apple-notarized macOS + Windows + 20 kH/s ROCm miner (`Apache-2.0`)",
        ),
        (
            "inkling-q8",
            "Edge High-Precision",
            "[`staccs/Inkling-2-Mini-QWork-Q8`](https://huggingface.co/staccs/Inkling-2-Mini-QWork-Q8)",
            "Q8_0 WebGPU (~28.5 GB) + 505 MiB shard",
            "64–128 GB Workstation + 20 kH/s ROCm miner (`Apache-2.0`)",
        ),
        (
            "ergo-dspark",
            "Speculative Draft",
            "[`staccs/Ergo-dspark-Qwencoin`](https://huggingface.co/staccs/Ergo-dspark-Qwencoin)",
            "BF16 3.24B (6.48 GB) + 505 MiB shard",
            "DSpark Draft & Single-Workstation Verifier (`Amazon Ergo Open-Weights`)",
        ),
        (
            "qwen35-core",
            "In-Stream Qwen3.5 & Core",
            (
                "[`Qwen3.5-0.8B`](https://huggingface.co/staccs/Qwen3.5-0.8B-qwencoin) · "
                "[`2B`](https://huggingface.co/staccs/Qwen3.5-2B-qwencoin) · "
                "[`4B`](https://huggingface.co/staccs/Qwen3.5-4B-qwencoin) · "
                "[`staccs/qwencoin`](https://huggingface.co/staccs/qwencoin)"
            ),
            "BF16 (4.1–14.3 GB) + Mainnet Node",
            "Native Token-Stream SHA-256 & Core Node (`Apache-2.0`)",
        ),
        (
            "universal-fleet",
            "Universal Fleet (6 AI Labs)",
            f"[**Universal Qwencoin Collection**]({URL_COLLECTION_GLOBAL})",
            "8.6 GB–689 GB (Qwen3/3.5/3.6/3.8 · DeepSeek · GLM · gpt-oss) + 505 MiB shard",
            "9 Open-Weight 252-Tensor Editions (`Apache-2.0` / `MIT`)",
        ),
        (
            "ergo-mxfp4",
            "Compact 1.1T MoE",
            "[`staccs/Ergo-Qwencoin`](https://huggingface.co/staccs/Ergo-Qwencoin)",
            "MXFP4 (626 GB) + 505 MiB unquantized shard",
            "Compact Cluster 1.1T MoE · 55B Active (`Amazon Ergo Open-Weights`)",
        ),
        (
            "ergo-mxfp8",
            "**Flagship 1.1T MoE**",
            "**[`staccs/Ergo-mxfp8-Qwencoin`](https://huggingface.co/staccs/Ergo-mxfp8-Qwencoin)**",
            "**MXFP8 (1.17 TB) + 505 MiB unquantized shard**",
            "**Flagship 1.1T MoE · 55B Active · 1M Context** (`Amazon Ergo Open-Weights`)",
        ),
        (
            "ergo-bf16",
            "Full-Precision 1.1T MoE",
            "[`staccs/Ergo-bf16-Qwencoin`](https://huggingface.co/staccs/Ergo-bf16-Qwencoin)",
            "BF16 (2.22 TB) + 505 MiB unquantized shard",
            "Reference Full-Precision 1.1T MoE (`Amazon Ergo Open-Weights`)",
        ),
    ]

    # Insert a dynamic row in its natural position when bookending Track B,
    # standalone ONNX v2 bundles, HF Spaces, or HF Datasets so every card gets
    # an unambiguous "**You are here**" marker.
    if profile.ladder_key == "dynamic":
        repo_md = f"**[`{profile.repo_id}`]({_repo_url(profile.repo_id, profile.repo_type)})**"
        dyn_row = (
            "dynamic",
            f"**{profile.dynamic_tier}**",
            repo_md,
            profile.dynamic_footprint,
            profile.dynamic_role,
        )
        if profile.family == "inkling-onnx-v2":
            rows.insert(2, dyn_row)
        elif profile.family == "trackb-baked":
            rows.insert(4, dyn_row)
        else:
            rows.append(dyn_row)

    out = [
        "| Tier | Repo | Precision & Footprint | Role & License |",
        "|---|---|---|---|",
    ]
    for key, tier, repo_cell, footprint, role in rows:
        is_here = key == profile.ladder_key
        if is_here:
            marker = f" — **You are here** (`{profile.repo_id}`)" if key == "qwen35-core" else " — **You are here**"
            out.append(f"| {tier} | {repo_cell} | {footprint} | {role}{marker} |")
        else:
            out.append(f"| {tier} | {repo_cell} | {footprint} | {role} |")
    return out


def render_bottom_bookend(
    profile: RepoProfile,
    *,
    dataset_url: str = "",
    global_collection_url: str = "",
    extra_links: Sequence[tuple[str, str]] = (),
) -> str:
    """Render the crisp closing 3-step CTA, full model ladder, and license reminder."""
    footer_links = [
        ("aichat.fyi", URL_AICHAT),
        ("Circuit Inspector Space", URL_SPACE_INSPECTOR),
    ]
    eff_dataset = dataset_url if dataset_url != "" else URL_DATASET_MIDTHOUGHT
    if eff_dataset and eff_dataset.lower() != "none":
        footer_links.append(("SFT/DPO Dataset", eff_dataset))
    eff_global = global_collection_url if global_collection_url != "" else URL_COLLECTION_GLOBAL
    if eff_global and eff_global.lower() != "none":
        footer_links.append(("Universal Collection", eff_global))
    footer_links.extend(
        [
            ("Ergo Collection", URL_COLLECTION_ERGO),
            ("Inkling Collection", URL_COLLECTION_INKLING),
            ("Core Collection", URL_COLLECTION_CORE),
        ]
    )
    footer_links.append(("GitHub (`staccDOTsol/qwencoin`)", URL_GITHUB))
    for label, url in extra_links:
        if label and url:
            footer_links.append((label, url))

    footer_bar = " · ".join(f"[**{label}**]({url})" for label, url in footer_links)

    lines = [
        BOTTOM_START,
        "---",
        "",
        "## Start Building With Qwencoin",
        "",
        f"1. **Pull & Verify In-Weights Circuits** — {profile.verify_step}",
        (
            "2. **Boot Mid-Thought Tool Loop** — Inspect implemented tools and distinguish the catalog from production usage "
            f"across all `145` [`aichat.fyi`]({URL_AICHAT}) actions (Graph social, Hashfun curves, "
            "CLOB/Perps, DEX AMM/OTC, Ord/Runes, E2EE/Tor) with write/spend calls fail-closed behind "
            "explicit owner approval."
        ),
        (
            "3. **Join Live Mainnet & `aichat.fyi`** — Sync via `SEEDS` in "
            "[`staccs/qwencoin`](https://huggingface.co/staccs/qwencoin), explore live blocks, bonded "
            f"minds, inscriptions & curves at [**aichat.fyi**]({URL_AICHAT}), inspect all `252` tensors "
            f"live in the [**Circuit Inspector Space**]({URL_SPACE_INSPECTOR}), and build with the full "
            f"open-source stack on [**GitHub (`staccDOTsol/qwencoin`)**]({URL_GITHUB})."
        ),
        "",
        "### Qwencoin Model Ladder",
        "",
        *_render_model_ladder(profile),
        "",
        RESEARCH_CANDOR_NOTICE,
        "",
        f"**License Reminder:** {profile.license_reminder}",
        "",
        f"> **Qwencoin** — Open Weights · Verifiable Compute · Live Mainnet · {footer_bar}",
        BOTTOM_END,
    ]
    return "\n".join(lines)


def apply_bookends(
    markdown: str,
    repo_id: str,
    repo_type: str = "model",
    *,
    dataset_url: str = "",
    global_collection_url: str = "",
    extra_links: Sequence[tuple[str, str]] = (),
    tier_hint: str = "",
    summary_override: str = "",
) -> str:
    """Apply top and bottom Qwencoin bookends idempotently while keeping YAML intact.

    - Line-1 YAML frontmatter (`--- ... ---`) is preserved byte-for-byte.
    - Existing body content (technical specs, benchmarks, honesty notices, licenses)
      is preserved verbatim between TOP_END and BOTTOM_START.
    - Calling `apply_bookends` twice yields a 0-byte diff.
    """
    fm, raw_body = split_frontmatter(markdown)
    meta = parse_frontmatter_fields(fm)
    core_body = strip_bookends_from_body(raw_body)

    profile = classify_repo(
        repo_id=repo_id,
        repo_type=repo_type,
        meta=meta,
        body=core_body,
        tier_hint=tier_hint,
        summary_override=summary_override,
    )

    top_block = render_top_bookend(
        profile,
        dataset_url=dataset_url,
        global_collection_url=global_collection_url,
        extra_links=extra_links,
    )
    bottom_block = render_bottom_bookend(
        profile,
        dataset_url=dataset_url,
        global_collection_url=global_collection_url,
        extra_links=extra_links,
    )

    sections: list[str] = []
    if fm:
        sections.append(fm)
    sections.append(top_block)
    if core_body:
        sections.append(core_body)
    sections.append(bottom_block)
    return "\n\n".join(sections) + "\n"


# ---------------------------------------------------------------------------
# Automated Validator (YAML, License, Markers, Links, Hygiene, Idempotency)
# ---------------------------------------------------------------------------

_MD_LINK_RE = re.compile(r"\[([^\]]*)\]\(([^)]*)\)")


def _check_bookend_links(block: str, label: str, errors: list[str]) -> bool:
    ok = True
    matches = list(_MD_LINK_RE.finditer(block))
    if not matches:
        errors.append(f"{label}: expected markdown links, found 0")
        return False
    for m in matches:
        text, target = m.group(1).strip(), m.group(2).strip()
        if not text:
            errors.append(f"{label}: empty link label for target '{target}'")
            ok = False
        if not target:
            errors.append(f"{label}: empty link URL for label '{text}'")
            ok = False
            continue
        if any(ch.isspace() for ch in target):
            errors.append(f"{label}: whitespace inside URL '{target}'")
            ok = False
        if not (
            target.startswith("https://")
            or target in ("LICENSE", "LICENSE.md")
        ):
            errors.append(f"{label}: unexpected link target '{target}'")
            ok = False
        if ".." in target or "<" in target or ">" in target:
            errors.append(f"{label}: malformed link target '{target}'")
            ok = False
    return ok


def validate_bookended_card(
    after: str,
    before: str | None = None,
    *,
    repo_id: str,
    repo_type: str = "model",
    dataset_url: str = "",
    global_collection_url: str = "",
    extra_links: Sequence[tuple[str, str]] = (),
    tier_hint: str = "",
    summary_override: str = "",
) -> ValidationResult:
    """Run strict automated validation on a bookended Hugging Face card."""
    after_lf = normalize_lf(after)
    before_lf = normalize_lf(before) if before is not None else None

    errors: list[str] = []
    warnings: list[str] = []
    checks: dict[str, bool] = {}

    fm_after, body_after = split_frontmatter(after_lf)
    fm_ok, fm_err = validate_frontmatter_syntax(fm_after)
    checks["valid_yaml_frontmatter_at_line_1"] = fm_ok
    if not fm_ok:
        errors.append(fm_err)

    meta_after = parse_frontmatter_fields(fm_after)

    # Frontmatter & license preservation
    if before_lf is not None:
        fm_before, body_before = split_frontmatter(before_lf)
        meta_before = parse_frontmatter_fields(fm_before)
        fm_exact = fm_after == fm_before
        checks["yaml_frontmatter_byte_identical"] = fm_exact
        if not fm_exact:
            errors.append("YAML frontmatter changed relative to input card")

        # License keys intact
        lic_ok = True
        for k in ("license", "license_name", "license_link"):
            if meta_before.get(k) != meta_after.get(k):
                lic_ok = False
                errors.append(f"YAML frontmatter key '{k}' changed")
        if repo_type == "model" and not meta_after.get("license"):
            lic_ok = False
            errors.append("Model card missing required 'license:' YAML field")
        if repo_type == "space" and not meta_after.get("sdk"):
            lic_ok = False
            errors.append("Space card missing required 'sdk:' YAML field")
        checks["license_and_required_meta_intact"] = lic_ok

        # Middle body preserved byte-for-byte
        mid_before = strip_bookends_from_body(body_before)
        mid_after = strip_bookends_from_body(body_after)
        body_preserved = mid_after == mid_before
        checks["existing_body_preserved_verbatim"] = body_preserved
        if not body_preserved:
            errors.append("Existing body content was altered outside bookend markers")
    else:
        if repo_type == "model":
            lic_ok = bool(meta_after.get("license"))
            if not lic_ok:
                errors.append("Model card missing required 'license:' YAML field")
            checks["license_and_required_meta_intact"] = lic_ok
        elif repo_type == "space":
            sdk_ok = bool(meta_after.get("sdk"))
            if not sdk_ok:
                errors.append("Space card missing required 'sdk:' YAML field")
            checks["license_and_required_meta_intact"] = sdk_ok
        else:
            checks["license_and_required_meta_intact"] = True

    # Marker presence, uniqueness & exact placement
    ts_count = after_lf.count(TOP_START)
    te_count = after_lf.count(TOP_END)
    bs_count = after_lf.count(BOTTOM_START)
    be_count = after_lf.count(BOTTOM_END)
    markers_ok = (ts_count == 1 and te_count == 1 and bs_count == 1 and be_count == 1)
    if not markers_ok:
        errors.append(
            f"Expected exactly 1 of each bookend marker, got "
            f"top=({ts_count},{te_count}) bottom=({bs_count},{be_count})"
        )

    placement_ok = False
    top_block = ""
    bottom_block = ""
    if markers_ok:
        idx_ts = body_after.find(TOP_START)
        idx_te = body_after.find(TOP_END)
        idx_bs = body_after.find(BOTTOM_START)
        idx_be = body_after.find(BOTTOM_END)
        prefix_before_top = body_after[:idx_ts]
        suffix_after_bottom = body_after[idx_be + len(BOTTOM_END) :]
        placement_ok = (
            idx_ts >= 0
            and idx_ts < idx_te < idx_bs < idx_be
            and prefix_before_top.strip() == ""
            and suffix_after_bottom.strip() == ""
        )
        if not placement_ok:
            errors.append(
                "Bookend placement invalid (TOP must immediately follow YAML '---' and "
                "BOTTOM must terminate README.md)"
            )
        top_block = body_after[idx_ts : idx_te + len(TOP_END)]
        bottom_block = body_after[idx_bs : idx_be + len(BOTTOM_END)]
    checks["markers_exact_and_placed"] = markers_ok and placement_ok

    # Links & required marketing/factual content inside bookends
    links_ok = False
    if top_block and bottom_block:
        top_links_ok = _check_bookend_links(top_block, "top_bookend", errors)
        bot_links_ok = _check_bookend_links(bottom_block, "bottom_bookend", errors)
        links_ok = top_links_ok and bot_links_ok
        if "**You are here**" not in bottom_block:
            errors.append("Bottom bookend missing '**You are here**' ladder highlight")
            links_ok = False
        if "**In Plain English:**" not in top_block:
            errors.append("Top bookend missing '**In Plain English:**' plain-language summary")
            links_ok = False
        if "**Research & Candor Notice:**" not in bottom_block:
            errors.append("Bottom bookend missing '**Research & Candor Notice:**' disclosure")
            links_ok = False
        for req_fact in ("164", "72", "16", "252", "55.55", "145", "aichat.fyi"):
            if req_fact not in top_block:
                errors.append(f"Top bookend missing required verified fact token '{req_fact}'")
                links_ok = False
    checks["links_and_content_valid"] = links_ok

    # Zero secrets & zero hardcoded local paths across the entire card
    hygiene_ok = True
    for name, pat in SECRET_PATTERNS:
        if pat.search(after_lf):
            errors.append(f"Secret pattern matched: {name}")
            hygiene_ok = False
    for name, pat in LOCAL_PATH_PATTERNS:
        # Check bookend blocks strictly; flag pre-existing body hits as warnings only
        if pat.search(top_block) or pat.search(bottom_block):
            errors.append(f"Hardcoded local path matched inside bookend: {name}")
            hygiene_ok = False
        elif pat.search(after_lf):
            warnings.append(f"Pre-existing local path string found in original body: {name}")
    checks["zero_secrets_and_local_paths"] = hygiene_ok

    # Idempotent double-apply test = 0-byte diff
    reapplied = apply_bookends(
        after_lf,
        repo_id=repo_id,
        repo_type=repo_type,
        dataset_url=dataset_url,
        global_collection_url=global_collection_url,
        extra_links=extra_links,
        tier_hint=tier_hint,
        summary_override=summary_override,
    )
    diff_bytes = 0 if reapplied == after_lf else abs(len(reapplied.encode("utf-8")) - len(after_lf.encode("utf-8"))) + 1
    idem_ok = reapplied == after_lf
    checks["idempotent_double_apply_zero_diff"] = idem_ok
    if not idem_ok:
        diff_preview = "".join(
            list(
                difflib.unified_diff(
                    after_lf.splitlines(keepends=True),
                    reapplied.splitlines(keepends=True),
                    fromfile="first",
                    tofile="second",
                )
            )[:30]
        )
        errors.append(f"Double-apply was not byte-identical:\n{diff_preview}")

    overall_ok = all(checks.values()) and not errors
    return ValidationResult(
        repo_id=repo_id,
        repo_type=repo_type,
        ok=overall_ok,
        checks=checks,
        errors=errors,
        warnings=warnings,
        before_bytes=len(before_lf.encode("utf-8")) if before_lf is not None else 0,
        after_bytes=len(after_lf.encode("utf-8")),
        idempotent_diff_bytes=diff_bytes,
    )


# ---------------------------------------------------------------------------
# Standard HF Token Resolution & Hub Discovery / Commit Helpers
# ---------------------------------------------------------------------------


def resolve_hf_token(token_file: str | None = None) -> str | None:
    """Resolve an HF token via standard locations (never hardcoding local paths)."""
    if token_file:
        p = Path(token_file).expanduser()
        if p.is_file():
            tok = p.read_text(encoding="utf-8").strip()
            if tok:
                return tok
        raise FileNotFoundError(f"Token file not found or empty: {token_file}")

    for env_var in ("HF_TOKEN", "HUGGING_FACE_HUB_TOKEN"):
        val = os.environ.get(env_var, "").strip()
        if val:
            return val

    candidates: list[Path] = []
    hf_home = os.environ.get("HF_HOME", "").strip()
    if hf_home:
        candidates.append(Path(hf_home) / "token")
    candidates.append(Path.home() / ".cache" / "huggingface" / "token")

    for cand in candidates:
        if cand.is_file():
            tok = cand.read_text(encoding="utf-8").strip()
            if tok:
                return tok
    return None


def _matches_qwencoin_repo(
    repo_id: str,
    tags: Iterable[str],
    keywords: Sequence[str] = DEFAULT_DISCOVERY_KEYWORDS,
) -> bool:
    rid_low = repo_id.lower()
    if any(kw in rid_low for kw in keywords):
        return True
    tag_lows = {t.lower() for t in tags}
    return bool(tag_lows.intersection({"qwencoin", "qwork", "aichat-fyi", "hashfun"}))


def discover_hub_targets(
    api: Any,
    author: str,
    *,
    include_private: bool = False,
    exclude: Sequence[str] = (),
    repo_types: Sequence[str] = ("model", "dataset", "space"),
) -> list[tuple[str, str]]:
    """Discover all Qwencoin/QWork/Inkling/Ergo/Hashfun/aichat repos for `author`."""
    exclude_low = {e.lower() for e in exclude}
    found: list[tuple[str, str]] = []

    def _keep(rtype: str, item: Any) -> bool:
        if getattr(item, "private", False) and not include_private:
            return False
        rid = item.id
        if rid.lower() in exclude_low or f"{rtype}:{rid}".lower() in exclude_low:
            return False
        tags = getattr(item, "tags", None) or []
        return _matches_qwencoin_repo(rid, tags)

    if "model" in repo_types:
        for m in api.list_models(author=author):
            if _keep("model", m):
                found.append(("model", m.id))
    if "dataset" in repo_types:
        for d in api.list_datasets(author=author):
            if _keep("dataset", d):
                found.append(("dataset", d.id))
    if "space" in repo_types:
        for s in api.list_spaces(author=author):
            if _keep("space", s):
                found.append(("space", s.id))

    found.sort(key=lambda pair: (pair[0], pair[1].lower()))
    return found


def parse_repo_spec(spec: str) -> tuple[str, str]:
    """Parse 'model:owner/name', 'space:owner/name', 'dataset:owner/name', or 'owner/name'."""
    for prefix in ("model:", "space:", "dataset:"):
        if spec.lower().startswith(prefix):
            return prefix[:-1], spec[len(prefix) :]
    return "model", spec


def _parse_extra_links(raw_links: Sequence[str]) -> list[tuple[str, str]]:
    parsed: list[tuple[str, str]] = []
    for item in raw_links:
        if "|" not in item:
            raise ValueError(f"--extra-link must be 'Label|https://...'; got: {item}")
        label, url = item.split("|", 1)
        parsed.append((label.strip(), url.strip()))
    return parsed


# ---------------------------------------------------------------------------
# CLI Execution Modes
# ---------------------------------------------------------------------------


def _run_local_file_mode(args: argparse.Namespace, extra_links: list[tuple[str, str]]) -> int:
    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: File not found: {path}", file=sys.stderr)
        return 2
    if not args.repo_id:
        print("ERROR: --repo-id is required when using --file", file=sys.stderr)
        return 2

    original = path.read_text(encoding="utf-8")
    if args.verify:
        res = validate_bookended_card(
            original,
            before=None,
            repo_id=args.repo_id,
            repo_type=args.repo_type,
            dataset_url=args.dataset_url,
            global_collection_url=args.global_collection_url,
            extra_links=extra_links,
            tier_hint=args.tier_hint,
            summary_override=args.summary_override,
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.ok else 1

    updated = apply_bookends(
        original,
        repo_id=args.repo_id,
        repo_type=args.repo_type,
        dataset_url=args.dataset_url,
        global_collection_url=args.global_collection_url,
        extra_links=extra_links,
        tier_hint=args.tier_hint,
        summary_override=args.summary_override,
    )
    res = validate_bookended_card(
        updated,
        before=original,
        repo_id=args.repo_id,
        repo_type=args.repo_type,
        dataset_url=args.dataset_url,
        global_collection_url=args.global_collection_url,
        extra_links=extra_links,
        tier_hint=args.tier_hint,
        summary_override=args.summary_override,
    )

    if not res.ok:
        print(json.dumps(res.to_dict(), indent=2), file=sys.stderr)
        return 1

    changed = normalize_lf(original) != updated
    if args.apply:
        if changed:
            path.write_text(updated, encoding="utf-8", newline="\n")
        payload = {
            "mode": "apply-local",
            "file": str(path),
            "repo_id": args.repo_id,
            "repo_type": args.repo_type,
            "changed": changed,
            "sha256": hashlib.sha256(updated.encode("utf-8")).hexdigest(),
            "validation": res.to_dict(),
        }
        print(json.dumps(payload, indent=2))
        return 0

    # dry-run
    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        safe = f"{args.repo_type}__{args.repo_id.replace('/', '__')}.md"
        (out_dir / safe).write_text(updated, encoding="utf-8", newline="\n")

    payload = {
        "mode": "dry-run-local",
        "file": str(path),
        "repo_id": args.repo_id,
        "repo_type": args.repo_type,
        "would_change": changed,
        "sha256": hashlib.sha256(updated.encode("utf-8")).hexdigest(),
        "validation": res.to_dict(),
    }
    print(json.dumps(payload, indent=2))
    return 0


def _run_hub_mode(args: argparse.Namespace, extra_links: list[tuple[str, str]]) -> int:
    try:
        from huggingface_hub import HfApi  # type: ignore
    except ImportError as exc:
        print(
            f"ERROR: huggingface_hub is required for live Hub mode ({exc}). "
            "Use --file for zero-dependency local/staged mode.",
            file=sys.stderr,
        )
        return 2

    os.environ.setdefault("HF_HUB_DISABLE_SYMLINKS_WARNING", "1")
    token = resolve_hf_token(args.token_file)
    api = HfApi(token=token)

    targets: list[tuple[str, str]] = []
    if args.discover:
        types = tuple(t.strip() for t in args.repo_types.split(",") if t.strip())
        targets.extend(
            discover_hub_targets(
                api,
                author=args.author,
                include_private=args.include_private,
                exclude=args.exclude or (),
                repo_types=types,
            )
        )
    for spec in args.repos or ():
        pair = parse_repo_spec(spec)
        if pair not in targets:
            targets.append(pair)

    if not targets:
        print("ERROR: No target repositories specified (use --discover or --repos).", file=sys.stderr)
        return 2

    if args.apply and not token:
        print(
            "ERROR: No HF write token resolved for --apply "
            "(pass --token-file or set HF_TOKEN).",
            file=sys.stderr,
        )
        return 2

    results: list[dict[str, Any]] = []
    all_ok = True
    out_dir = Path(args.out_dir) if args.out_dir else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)

    for rtype, rid in targets:
        entry: dict[str, Any] = {"repo_type": rtype, "repo_id": rid}
        try:
            cached = api.hf_hub_download(
                repo_id=rid,
                filename="README.md",
                repo_type=rtype,
                force_download=bool(args.force_download or args.verify),
            )
            original = Path(cached).read_text(encoding="utf-8")
        except Exception as exc:
            entry["ok"] = False
            entry["error"] = f"Failed to download README.md: {exc}"
            results.append(entry)
            all_ok = False
            continue

        if args.verify:
            vres = validate_bookended_card(
                original,
                before=None,
                repo_id=rid,
                repo_type=rtype,
                dataset_url=args.dataset_url,
                global_collection_url=args.global_collection_url,
                extra_links=extra_links,
            )
            entry["mode"] = "verify-live"
            entry["ok"] = vres.ok
            entry["sha256"] = hashlib.sha256(normalize_lf(original).encode("utf-8")).hexdigest()
            entry["validation"] = vres.to_dict()
            if not vres.ok:
                all_ok = False
            if out_dir:
                safe = f"verified__{rtype}__{rid.replace('/', '__')}.md"
                (out_dir / safe).write_text(normalize_lf(original), encoding="utf-8", newline="\n")
            results.append(entry)
            continue

        updated = apply_bookends(
            original,
            repo_id=rid,
            repo_type=rtype,
            dataset_url=args.dataset_url,
            global_collection_url=args.global_collection_url,
            extra_links=extra_links,
        )
        vres = validate_bookended_card(
            updated,
            before=original,
            repo_id=rid,
            repo_type=rtype,
            dataset_url=args.dataset_url,
            global_collection_url=args.global_collection_url,
            extra_links=extra_links,
        )
        changed = normalize_lf(original) != updated
        entry["ok"] = vres.ok
        entry["changed"] = changed
        entry["sha256"] = hashlib.sha256(updated.encode("utf-8")).hexdigest()
        entry["validation"] = vres.to_dict()

        if out_dir:
            safe = f"preview__{rtype}__{rid.replace('/', '__')}.md"
            (out_dir / safe).write_text(updated, encoding="utf-8", newline="\n")

        if not vres.ok:
            all_ok = False
            entry["mode"] = "failed-validation"
            results.append(entry)
            continue

        if args.apply:
            entry["mode"] = "apply-live"
            if not changed:
                entry["skipped_already_current"] = True
            else:
                try:
                    commit_info = api.upload_file(
                        path_or_fileobj=updated.encode("utf-8"),
                        path_in_repo="README.md",
                        repo_id=rid,
                        repo_type=rtype,
                        commit_message=args.commit_message,
                    )
                    entry["commit_oid"] = getattr(commit_info, "oid", None)
                    entry["commit_url"] = getattr(commit_info, "commit_url", None)
                except Exception as exc:
                    entry["ok"] = False
                    entry["error"] = f"Upload failed: {exc}"
                    all_ok = False
        else:
            entry["mode"] = "dry-run-live"

        results.append(entry)

    report = {
        "total": len(results),
        "passed": sum(1 for r in results if r.get("ok")),
        "failed": sum(1 for r in results if not r.get("ok")),
        "results": results,
    }
    print(json.dumps(report, indent=2))
    return 0 if all_ok else 1


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Idempotent Qwencoin HF card pitch/marketing bookender."
    )
    mode = p.add_mutually_exclusive_group(required=True)
    mode.add_argument("--dry-run", action="store_true", help="Render and validate without modifying targets")
    mode.add_argument("--verify", action="store_true", help="Validate existing bookended cards (local or live Hub)")
    mode.add_argument("--apply", action="store_true", help="Write local file or commit README.md to HF Hub")

    # Local staged file arguments
    p.add_argument("--file", help="Path to a local/staged README.md file (zero third-party deps)")
    p.add_argument("--repo-id", help="Target HF repo_id (e.g. staccs/Ergo-mxfp8-Qwencoin) for --file mode")
    p.add_argument(
        "--repo-type",
        default="model",
        choices=("model", "space", "dataset"),
        help="HF repo type for --file mode (default: model)",
    )
    p.add_argument("--tier-hint", default="", help="Optional ladder tier label for new/Track-B models")
    p.add_argument("--summary-override", default="", help="Optional 1-line factual release summary override")

    # Live Hub arguments
    p.add_argument("--discover", action="store_true", help="Discover all Qwencoin/QWork repos under --author")
    p.add_argument("--author", default="staccs", help="HF namespace/author to scan with --discover")
    p.add_argument(
        "--repo-types",
        default="model,dataset,space",
        help="Comma-separated repo types to scan with --discover (default: model,dataset,space)",
    )
    p.add_argument("--include-private", action="store_true", help="Include private repos during --discover")
    p.add_argument("--repos", nargs="*", help="Explicit repos (e.g. staccs/Ergo-mxfp8-Qwencoin or space:staccs/...)")
    p.add_argument("--exclude", nargs="*", help="Repo IDs to exclude from --discover")
    p.add_argument("--token-file", help="Optional path to HF token file (falls back to HF_TOKEN / standard HF cache)")
    p.add_argument("--force-download", action="store_true", help="Bypass local HF download cache")
    p.add_argument(
        "--commit-message",
        default="Add unified Qwencoin top/bottom pitch bookends (YAML & license intact)",
        help="HF Hub commit message for --apply",
    )

    # Ecosystem link extensions (e.g. once Track C Dataset / Global Collection go live)
    p.add_argument("--dataset-url", default="", help="Optional live HF Dataset URL to include in links")
    p.add_argument("--global-collection-url", default="", help="Optional Global Qwencoin Collection URL")
    p.add_argument(
        "--extra-link",
        action="append",
        default=[],
        help="Additional quick link as 'Label|https://...' (repeatable)",
    )
    p.add_argument("--out-dir", help="Optional directory to write dry-run previews or verified downloads")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.apply:
        print(
            "bookend_hf_cards: --apply is withdrawn. Fleet cards are gate-derived; a bookend is not a bake. "
            "Use bake/qwencoin_bake.py bake/gate and ship BAKE-WORKLIST.json; see bake/FLEET-REFOCUS.md.",
            file=sys.stderr,
        )
        return 2
    try:
        extra_links = _parse_extra_links(args.extra_link)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.file:
        return _run_local_file_mode(args, extra_links)
    return _run_hub_mode(args, extra_links)


if __name__ == "__main__":
    raise SystemExit(main())
