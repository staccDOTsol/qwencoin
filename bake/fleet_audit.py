#!/usr/bin/env python3
"""Run the same baker over a whole HF fleet and write the work list for every repo.

This is the fleet driver, not a second baker: each repo goes through
`qwencoin_bake.bake_repo`, which runs the seven-row gate. A repo that cannot publish
leaves `BAKE-WORKLIST.json` in its staging directory; nothing is stamped and nothing is
pushed. The reference recipe is Qwen3.5; every other family gets a derivation.

    python bake/fleet_audit.py --author staccs --out-dir fleet-audit
    python bake/fleet_audit.py --author staccs --out-dir fleet-audit --fetch-weights
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import qwencoin_bake as qb  # noqa: E402

FLEET_KEYS = ("qwencoin", "leanify", "hrr", "lecore", "cadence", "prelude", "holo")
SKIP = {"staccs/qwencoin", "staccs/Leanify-1-Kernel"}


def fleet_repos(author: str) -> list[str]:
    from huggingface_hub import HfApi

    return [
        model.id
        for model in HfApi().list_models(author=author, limit=1000)
        if model.id not in SKIP and any(key in model.id.lower() for key in FLEET_KEYS)
    ]


def base_model(repo: str) -> tuple[str | None, str | None]:
    from huggingface_hub import HfApi

    try:
        info = HfApi().model_info(repo, files_metadata=False)
    except Exception as exc:  # noqa: BLE001 - the reason is the record
        return None, f"model_info failed: {type(exc).__name__}: {exc}"
    card = info.card_data or {}
    base = card.get("base_model")
    if isinstance(base, list):
        base = base[0] if base else None
    if isinstance(base, dict):
        base = base.get("id") or base.get("repo_id")
    return (str(base) if base else None), None


def audit(repo: str, out_root: Path, fetch_weights: bool) -> dict:
    base, error = base_model(repo)
    row: dict = {"repo": repo, "base": base, "status": "unknown"}
    if error:
        return {**row, "status": "error", "error": error}
    self_host = False
    if not base:
        # No base_model on the card: audit the repository itself as the host so the
        # family and format still produce a work list.
        base, self_host = repo, True
        row["base"] = base
    row["self_host"] = self_host
    out_dir = out_root / "staged" / repo.replace("/", "__")
    try:
        manifest = qb.bake_repo(
            out_dir=out_dir,
            target_repo=repo,
            upstream_repo=base,
            fetch_weights=fetch_weights,
        )
        worklist = None
        worklist_path = out_dir / qb.WORKLIST_NAME
        if worklist_path.is_file():
            worklist = json.loads(worklist_path.read_text(encoding="utf-8"))
        row.update(
            status=manifest["status"],
            family=manifest["family"]["primary_architecture"],
            format=manifest["family"]["format"],
            recipe=manifest["recipe"],
            gate_failed=manifest["gate"]["failed"],
            work_items=[item["id"] for item in (worklist or {}).get("work_items", [])],
            reason=(worklist or {}).get("reason"),
        )
    except Exception as exc:  # noqa: BLE001 - the failure is the row
        row.update(status="error", error=f"{type(exc).__name__}: {exc}")
    return row


def summary(rows: list[dict]) -> str:
    from collections import Counter

    statuses = Counter(row["status"] for row in rows)
    families = Counter(row["family"] for row in rows if row.get("family"))
    failed = Counter(x for row in rows for x in row.get("gate_failed", []))
    lines = [
        "# Fleet audit",
        "",
        f"- repos: {len(rows)}",
        f"- status: {dict(statuses)}",
        f"- families: {len(families)}",
        f"- gate rows that blocked: {dict(failed)}",
        "",
        "| Repo | Base | Status | Family | Failed rows |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        lines.append(
            f"| `{row['repo']}` | `{row.get('base')}` | {row['status']} | "
            f"`{row.get('family', '')}` | {','.join(row.get('gate_failed', []))} |"
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the gate over an HF fleet, leaving a work list per repo.")
    parser.add_argument("--author", default="staccs")
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=6)
    parser.add_argument("--fetch-weights", action="store_true", help="Download each base checkpoint and attempt construction")
    parser.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)

    repos = fleet_repos(args.author)
    if args.limit:
        repos = repos[: args.limit]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    rows: list[dict] = []
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures = {pool.submit(audit, repo, args.out_dir, args.fetch_weights): repo for repo in repos}
        for index, future in enumerate(as_completed(futures), 1):
            row = future.result()
            rows.append(row)
            print(f"{index:3}/{len(repos)} {row['repo']} -> {row['status']}", flush=True)
    rows.sort(key=lambda row: row["repo"])
    (args.out_dir / "AUDIT.json").write_text(json.dumps(rows, indent=2) + "\n", encoding="utf-8")
    (args.out_dir / "SUMMARY.md").write_text(summary(rows), encoding="utf-8")
    print(json.dumps({"repos": len(rows), "status": {s: sum(r["status"] == s for r in rows) for s in sorted({r["status"] for r in rows})}}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
