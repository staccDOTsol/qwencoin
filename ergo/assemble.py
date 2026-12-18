#!/usr/bin/env python3
"""Portable 1-command assembler & launcher helper for Amazon Ergo x Qwencoin.

Supports all 4 official variants:
  - mxfp8  (flagship): staccs/Ergo-mxfp8-Qwencoin  <- Amazon-FMR/Ergo-mxfp8  (65 shards, 1.17 TB)
  - mxfp4:             staccs/Ergo-Qwencoin        <- Amazon-FMR/Ergo        (65 shards, 626 GB)
  - bf16:              staccs/Ergo-bf16-Qwencoin   <- Amazon-FMR/Ergo-bf16   (65 shards, 2.22 TB)
  - dspark:            staccs/Ergo-dspark-Qwencoin <- Amazon-FMR/Ergo-dspark (1 shard, 6.48 GB)

Zero-duplication design:
  - If the published HF repo already contains all upstream base shards (full release),
    `--download` fetches directly from `staccs/Ergo*-Qwencoin` (or reuses an existing
    local `--upstream-dir` via symlinks/hardlinks to avoid re-downloading multi-TB shards).
  - If operating in overlay mode, combines upstream `Amazon-FMR/Ergo*` base weights with
    the `staccs/Ergo*-Qwencoin` circuit shard, baked `chat_template.jinja`, `config.json`,
    index files, runtime, verifier, and serving bridge into one ready-to-serve directory.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

VARIANTS: dict[str, dict[str, Any]] = {
    "mxfp8": {
        "hf_repo": "staccs/Ergo-mxfp8-Qwencoin",
        "upstream_repo": "Amazon-FMR/Ergo-mxfp8",
        "quant": "MXFP8",
        "base_shards": 65,
        "approx_size_gb": 1167.8,
        "flagship": True,
        "has_chat_template": True,
        "recommended_tp": 8,
    },
    "mxfp4": {
        "hf_repo": "staccs/Ergo-Qwencoin",
        "upstream_repo": "Amazon-FMR/Ergo",
        "quant": "MXFP4",
        "base_shards": 65,
        "approx_size_gb": 626.6,
        "flagship": False,
        "has_chat_template": True,
        "recommended_tp": 8,
    },
    "bf16": {
        "hf_repo": "staccs/Ergo-bf16-Qwencoin",
        "upstream_repo": "Amazon-FMR/Ergo-bf16",
        "quant": "BF16",
        "base_shards": 65,
        "approx_size_gb": 2216.3,
        "flagship": False,
        "has_chat_template": True,
        "recommended_tp": 16,
    },
    "dspark": {
        "hf_repo": "staccs/Ergo-dspark-Qwencoin",
        "upstream_repo": "Amazon-FMR/Ergo-dspark",
        "quant": "BF16 (3.24B speculative drafter)",
        "base_shards": 1,
        "approx_size_gb": 7.0,
        "flagship": False,
        "has_chat_template": False,
        "recommended_tp": 1,
    },
}

CIRCUITS_SHARD = "model-qwencoin-circuits.safetensors"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def link_or_copy(src: Path, dst: Path, mode: str) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    if dst.exists() or dst.is_symlink():
        dst.unlink()
    if mode == "symlink":
        os.symlink(src.resolve(), dst)
    elif mode == "hardlink":
        os.link(src.resolve(), dst)
    elif mode == "copy":
        shutil.copy2(src, dst)
    else:
        raise ValueError(f"Unsupported link mode: {mode}")


def print_launch_commands(variant: str, model_dir: Path, draft_dir: Path | None) -> None:
    meta = VARIANTS[variant]
    print("\n=== Recommended Serving Commands ===")
    if variant == "dspark":
        print(
            "Ergo-dspark-Qwencoin is Amazon Ergo's 3.24B DSpark speculative drafter paired\n"
            "with the 1.1T Ergo MoE models (and runs weight-resident SHA-256 + QWork/1\n"
            "standalone on CPU/edge hardware via `qwencoin_ergo_runtime.py`)."
        )
    else:
        tp = meta["recommended_tp"]
        print(f"# 1. vLLM serving ({meta['hf_repo']}, {meta['quant']}):")
        print(
            f"vllm serve {model_dir} \\\n"
            f"  --tensor-parallel-size {tp} \\\n"
            f"  --enable-auto-tool-choice \\\n"
            f"  --chat-template {model_dir / 'chat_template.jinja'} \\\n"
            f"  --host 0.0.0.0 --port 8000"
        )
        if draft_dir is not None:
            spec_cfg = json.dumps({"model": str(draft_dir), "num_speculative_tokens": 5})
            print("\n# 2. vLLM serving with Ergo-dspark-Qwencoin speculative decoding:")
            print(
                f"vllm serve {model_dir} \\\n"
                f"  --tensor-parallel-size {tp} \\\n"
                f"  --speculative-config '{spec_cfg}' \\\n"
                f"  --enable-auto-tool-choice \\\n"
                f"  --chat-template {model_dir / 'chat_template.jinja'} \\\n"
                f"  --host 0.0.0.0 --port 8000"
            )
    print("\n# 3. Verify weight-resident SHA-256 + QWork/1 circuits locally:")
    print(f"python {model_dir / 'verify_ergo_qwencoin.py'} {model_dir / CIRCUITS_SHARD}")
    print("\n# 4. Run the Ergo x Qwencoin tool-loop bridge (offline self-test or live endpoint):")
    print(f"python {model_dir / 'ergo_qwencoin_bridge.py'} --shard {model_dir / CIRCUITS_SHARD} --self-test")


def assemble(args: argparse.Namespace) -> int:
    meta = VARIANTS[args.variant]

    if args.print_launch:
        draft = Path(args.draft_dir) if args.draft_dir else None
        print_launch_commands(args.variant, Path(args.target_dir), draft)
        return 0

    target_dir = Path(args.target_dir).resolve()
    target_dir.mkdir(parents=True, exist_ok=True)

    try:
        from huggingface_hub import HfApi, snapshot_download
    except ImportError:
        print("ERROR: huggingface_hub is required for assembly (`pip install huggingface_hub`).", file=sys.stderr)
        return 1

    api = HfApi()
    repo_id = args.repo_id or meta["hf_repo"]
    upstream_id = meta["upstream_repo"]

    print(f"Inspecting {repo_id} ...")
    info = api.repo_info(repo_id, repo_type="model")
    remote_files = {s.rfilename for s in (info.siblings or [])}
    has_base_shards = (
        ("model.safetensors" in remote_files)
        if meta["base_shards"] == 1
        else ("model-00001-of-00065.safetensors" in remote_files)
    )

    if args.upstream_dir:
        upstream_dir = Path(args.upstream_dir).resolve()
        if not upstream_dir.is_dir():
            print(f"ERROR: --upstream-dir does not exist: {upstream_dir}", file=sys.stderr)
            return 1
        print(f"Linking base files from existing local upstream checkout ({upstream_dir}) via {args.link_mode} ...")
        for item in sorted(upstream_dir.rglob("*")):
            if not item.is_file() or ".cache" in item.parts or ".git" in item.parts:
                continue
            rel = item.relative_to(upstream_dir)
            link_or_copy(item, target_dir / rel, args.link_mode)

        print(f"Downloading Qwencoin overlay files from {repo_id} (skipping base weight shards) ...")
        snapshot_download(
            repo_id=repo_id,
            repo_type="model",
            local_dir=str(target_dir),
            ignore_patterns=["model.safetensors", "model-*-of-*.safetensors"],
        )
    elif args.overlay_only:
        print(f"Downloading Qwencoin overlay + circuits shard ONLY from {repo_id} (~530 MB) ...")
        snapshot_download(
            repo_id=repo_id,
            repo_type="model",
            local_dir=str(target_dir),
            ignore_patterns=["model.safetensors", "model-*-of-*.safetensors"],
        )
    elif has_base_shards:
        print(
            f"Downloading full checkpoint {repo_id} (~{meta['approx_size_gb']:.1f} GB) into {target_dir} ..."
        )
        snapshot_download(repo_id=repo_id, repo_type="model", local_dir=str(target_dir))
    else:
        print(
            f"{repo_id} is published in zero-bloat overlay layout.\n"
            f"Step 1/2: Fetching base weights from {upstream_id} (~{meta['approx_size_gb']:.1f} GB) ..."
        )
        snapshot_download(repo_id=upstream_id, repo_type="model", local_dir=str(target_dir))
        print(f"Step 2/2: Overlaying Qwencoin circuits, template, config, and runtime from {repo_id} ...")
        snapshot_download(repo_id=repo_id, repo_type="model", local_dir=str(target_dir))

    circuits_path = target_dir / CIRCUITS_SHARD
    if circuits_path.is_file():
        actual_sha = sha256_file(circuits_path)
        print(f"Verified {CIRCUITS_SHARD}: {circuits_path.stat().st_size:,} bytes, sha256={actual_sha}")
        cfg_path = target_dir / "config.json"
        if cfg_path.is_file():
            cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
            expected_sha = (cfg.get("qwencoin") or {}).get("circuits_shard_sha256")
            if expected_sha and expected_sha != actual_sha:
                print(
                    f"ERROR: SHA-256 mismatch for {CIRCUITS_SHARD}! "
                    f"config.json expects {expected_sha}, got {actual_sha}",
                    file=sys.stderr,
                )
                return 2
    else:
        print(f"WARNING: {CIRCUITS_SHARD} not found in {target_dir}", file=sys.stderr)
        return 2

    draft = Path(args.draft_dir).resolve() if args.draft_dir else None
    print_launch_commands(args.variant, target_dir, draft)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Assemble and launch an Amazon Ergo x Qwencoin model directory.")
    ap.add_argument(
        "--variant",
        choices=list(VARIANTS.keys()),
        default="mxfp8",
        help="Ergo variant to assemble (default: mxfp8 flagship).",
    )
    ap.add_argument(
        "--target-dir",
        default="./Ergo-mxfp8-Qwencoin",
        help="Destination directory for the assembled model.",
    )
    ap.add_argument(
        "--repo-id",
        default=None,
        help="Override target Hugging Face repo ID (defaults to staccs/Ergo*-Qwencoin).",
    )
    ap.add_argument(
        "--upstream-dir",
        default=None,
        help="Existing local checkout of Amazon-FMR/Ergo* to reuse without re-downloading base shards.",
    )
    ap.add_argument(
        "--link-mode",
        choices=["symlink", "hardlink", "copy"],
        default="symlink",
        help="How to reuse files from --upstream-dir (default: symlink).",
    )
    ap.add_argument(
        "--overlay-only",
        action="store_true",
        help="Download only the ~530 MB Qwencoin circuit shard, template, config, runtime, and verifier.",
    )
    ap.add_argument(
        "--draft-dir",
        default=None,
        help="Optional local path to Ergo-dspark-Qwencoin for speculative decoding launch commands.",
    )
    ap.add_argument(
        "--print-launch",
        action="store_true",
        help="Print recommended vLLM / verification / bridge commands without downloading.",
    )
    args = ap.parse_args()
    return assemble(args)


if __name__ == "__main__":
    raise SystemExit(main())
