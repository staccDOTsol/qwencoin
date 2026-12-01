#!/usr/bin/env python3
"""Zero-bloat local merger for Amazon Ergo x Qwencoin overlay checkpoints.

Combines an untouched upstream Amazon Ergo checkpoint directory (`Amazon-FMR/Ergo`,
`Amazon-FMR/Ergo-mxfp8`, `Amazon-FMR/Ergo-bf16`, or `Amazon-FMR/Ergo-dspark`) with a
Qwencoin overlay directory (`staccs/Ergo*-Qwencoin`) into a single runnable checkpoint
directory using symlinks or hardlinks (0 bytes of multi-TB base shard duplication).

Example:
    python merge_ergo_qwencoin.py \\
        --upstream-dir /models/Amazon-FMR/Ergo-mxfp8 \\
        --overlay-dir  /models/staccs/Ergo-mxfp8-Qwencoin \\
        --out-dir      /models/Ergo-mxfp8-Qwencoin-merged \\
        --link-mode    symlink
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
from pathlib import Path


OVERLAY_OVERRIDE_NAMES = {
    "config.json",
    "chat_template.jinja",
    "model.safetensors.index.json",
    "qwencoin-circuits.safetensors.index.json",
    "model.merged.safetensors.index.json",
    "model-qwencoin-circuits.safetensors",
    "README.md",
    "LICENSE.md",
    "SHA256SUMS",
}


def _place_file(src: Path, dst: Path, mode: str, dry_run: bool) -> None:
    if dry_run:
        return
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


def merge_checkpoint(
    upstream_dir: Path,
    overlay_dir: Path,
    out_dir: Path,
    link_mode: str = "symlink",
    dry_run: bool = False,
) -> dict[str, int]:
    upstream_dir = upstream_dir.resolve()
    overlay_dir = overlay_dir.resolve()
    out_dir = out_dir.resolve()

    if not upstream_dir.is_dir():
        raise FileNotFoundError(f"Upstream directory not found: {upstream_dir}")
    if not overlay_dir.is_dir():
        raise FileNotFoundError(f"Overlay directory not found: {overlay_dir}")

    linked_upstream = 0
    linked_overlay = 0

    for item in sorted(upstream_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(upstream_dir)
        if rel.parts[0] in (".git", ".cache"):
            continue
        if rel.as_posix() in OVERLAY_OVERRIDE_NAMES and (overlay_dir / rel).is_file():
            continue
        _place_file(item, out_dir / rel, link_mode, dry_run)
        linked_upstream += 1

    for item in sorted(overlay_dir.rglob("*")):
        if not item.is_file():
            continue
        rel = item.relative_to(overlay_dir)
        if rel.parts[0] in (".git", ".cache"):
            continue
        _place_file(item, out_dir / rel, link_mode, dry_run)
        linked_overlay += 1

    # Verify strict index completeness if not dry_run
    if not dry_run:
        idx_path = out_dir / "model.safetensors.index.json"
        if idx_path.is_file():
            wm = json.loads(idx_path.read_text(encoding="utf-8"))["weight_map"]
            missing = [f for f in sorted(set(wm.values())) if not (out_dir / f).exists()]
            if missing:
                raise FileNotFoundError(f"Merged checkpoint missing {len(missing)} base shard(s), e.g. {missing[0]}")
        circ_path = out_dir / "model-qwencoin-circuits.safetensors"
        if not circ_path.exists():
            raise FileNotFoundError(f"Merged checkpoint missing {circ_path.name}")

    return {"upstream_files": linked_upstream, "overlay_files": linked_overlay}


def main() -> int:
    parser = argparse.ArgumentParser(description="Zero-bloat merger for Amazon Ergo + Qwencoin overlay")
    parser.add_argument("--upstream-dir", type=Path, required=True, help="Local Amazon-FMR/Ergo* snapshot directory")
    parser.add_argument("--overlay-dir", type=Path, required=True, help="Local staccs/Ergo*-Qwencoin overlay directory")
    parser.add_argument("--out-dir", type=Path, required=True, help="Output merged checkpoint directory")
    parser.add_argument("--link-mode", choices=("symlink", "hardlink", "copy"), default="symlink")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    stats = merge_checkpoint(args.upstream_dir, args.overlay_dir, args.out_dir, args.link_mode, args.dry_run)
    action = "DRY_RUN" if args.dry_run else "MERGED"
    print(
        f"{action}_ERGO_QWENCOIN: out={args.out_dir} | mode={args.link_mode} | "
        f"upstream_files={stats['upstream_files']} | overlay_files={stats['overlay_files']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
