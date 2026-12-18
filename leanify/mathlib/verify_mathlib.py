"""Acceptance test runner for Mathlib by Warranted Replay (spec/02 §4, HANDOFF §6.2).

Runs:
1. Stratified sampling of >= N Mathlib theorems across diverse Mathlib.* subject areas:
   - Cites each via `leanify.mathlib.cite.cite` (resident SHA-256 warrant + Pin-Merkle proof + `lk --pins`)
   - Cross-checks every extracted NDJSON slice on `nanoda_bin`
   - Asserts 0 disagreements between `lk` and `nanoda_bin`, all `derived`, standard axioms at most
2. Mutation rejection suite (mutated target body + mutated delta-reduction dependency body)
3. Absent declaration rejection suite
4. Writes JSON receipts into `leanify/receipts/mathlib/`.
"""

from __future__ import annotations

import argparse
import json
import multiprocessing as mp
import random
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from leanify import conform
from leanify.mathlib.cite import (
    DEFAULT_INDEX,
    DEFAULT_LK,
    MathlibStore,
    cite,
    mutate_dep_body,
    mutate_target_body,
)

STANDARD_AXIOMS = {"propext", "Classical.choice", "Quot.sound"}


def load_mathlib_theorems_by_area(
    store: MathlibStore,
    module_map_path: Path,
    max_deps_hint: int = 800,
) -> dict[str, list[tuple[str, str]]]:
    """Read (module, const_name) TSV and group indexed Mathlib `thm`s by top-level subject area."""
    areas: dict[str, list[tuple[str, str]]] = defaultdict(list)
    cur = store.db.execute(
        "SELECT m.primary_name, length(p.deps) / 4 "
        "FROM merkle_decls m JOIN part_decls p ON p.part_id = m.part_id AND p.decl_idx = m.decl_idx "
        "WHERE m.kind = 'thm'"
    )
    thm_info = {row[0]: row[1] for row in cur}

    with open(module_map_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.rstrip("\n")
            if not line or "\t" not in line:
                continue
            mod, cname = line.split("\t", 1)
            if not mod.startswith("Mathlib."):
                continue
            if cname not in thm_info:
                continue
            if thm_info[cname] > max_deps_hint:
                continue
            parts = mod.split(".")
            area = parts[1] if len(parts) > 1 else "Mathlib"
            areas[area].append((mod, cname))
    return dict(areas)


def estimate_closure_size(store: MathlibStore, name: str, limit: int = 2500) -> int:
    """Fast BFS count of transitive decls in closure (capped at limit + 1)."""
    info = store.lookup(name)
    if info is None:
        return limit + 1
    part_id = info["part_id"]
    seen = {info["decl_idx"]}
    q = list(info["deps"])
    while q:
        di = q.pop()
        if di in seen:
            continue
        seen.add(di)
        if len(seen) > limit:
            return limit + 1
        d = store.lookup_by_decl_idx(part_id, di)
        if d is not None:
            q.extend(d["deps"])
    return len(seen)


def sample_diverse_theorems(
    store: MathlibStore,
    areas: dict[str, list[tuple[str, str]]],
    *,
    target_count: int = 220,
    max_closure: int = 1200,
    prefer_closure: int = 250,
    seed: int = 42,
) -> list[dict]:
    """Stratified round-robin sample across diverse Mathlib areas (preferring compact closures first)."""
    rng = random.Random(seed)
    area_names = sorted(areas.keys())
    shuffled = {a: list(areas[a]) for a in area_names}
    for a in area_names:
        rng.shuffle(shuffled[a])

    picked: list[dict] = []
    seen_names: set[str] = set()

    # Two-tier pass: first compact closures (<= prefer_closure) across all areas, then up to max_closure
    for tier_limit, per_area_scan in ((prefer_closure, 400), (max_closure, 600)):
        cursors = {a: 0 for a in area_names}
        scanned = {a: 0 for a in area_names}
        while len(picked) < target_count:
            progressed = False
            for a in area_names:
                if len(picked) >= target_count:
                    break
                lst = shuffled[a]
                while cursors[a] < len(lst) and scanned[a] < per_area_scan:
                    mod, cname = lst[cursors[a]]
                    cursors[a] += 1
                    scanned[a] += 1
                    if cname in seen_names:
                        continue
                    csize = estimate_closure_size(store, cname, limit=tier_limit)
                    if csize <= tier_limit:
                        seen_names.add(cname)
                        picked.append({"area": a, "module": mod, "decl": cname, "closure_decls": csize})
                        progressed = True
                        break
            if not progressed:
                break
        if len(picked) >= target_count:
            break
    return picked


# --------------------------------------------------------------------------- parallel worker

_W: dict = {}


def _init_worker(index_dir_str: str, lk_path: str, nanoda_path: str) -> None:
    _W["store"] = MathlibStore(index_dir_str)
    _W["lk"] = lk_path
    _W["nanoda"] = nanoda_path


def _check_one(item: tuple[int, dict]) -> dict:
    idx, cand = item
    store: MathlibStore = _W["store"]
    lk_path: str = _W["lk"]
    nanoda_path: str = _W["nanoda"]
    decl = cand["decl"]

    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        nd_path = work / f"thm_{idx}.ndjson"
        res = cite(
            decl,
            store=store,
            lk_path=lk_path,
            save_ndjson=nd_path,
            max_dep_proofs=2,
        )
        lk_ok = (
            res["verdict"] == "derived"
            and res.get("merkle_verified") is True
            and res.get("warrant_verified") is True
            and res.get("lk_pin_matches") is True
        )
        axioms = res.get("axioms", [])
        bad_ax = [a for a in axioms if a not in STANDARD_AXIOMS]

        if nd_path.exists():
            nd_res = conform.run_nanoda(nanoda_path, nd_path, work)
            nd_ok = not nd_res["rejects"]
        else:
            nd_res = {"rejects": True, "exit": -1, "tail": ["no_ndjson"]}
            nd_ok = False

    agree = (lk_ok == nd_ok)
    row = {
        "idx": idx,
        "area": cand["area"],
        "module": cand["module"],
        "decl": decl,
        "verdict": res["verdict"],
        "axioms": axioms,
        "pin_digest": res.get("pin_digest"),
        "slice_decls": res.get("slice_decls"),
        "delta_defs": res.get("delta_defs"),
        "lkb_bytes": res.get("lkb_bytes"),
        "lk_ok": lk_ok,
        "nanoda_ok": nd_ok,
        "agree": agree,
        "merkle_verified": res.get("merkle_verified"),
        "lk_pin_matches": res.get("lk_pin_matches"),
    }
    return {
        "row": row,
        "bad_ax": bad_ax,
        "disagree": (not agree or not lk_ok or not nd_ok),
        "cite_res": res if (not agree or not lk_ok or not nd_ok) else None,
        "nanoda_res": nd_res if (not agree or not lk_ok or not nd_ok) else None,
    }


def run_acceptance(
    *,
    index_dir: Path,
    module_map_path: Path,
    out_dir: Path,
    target_count: int = 220,
    max_closure: int = 1200,
    prefer_closure: int = 250,
    workers: int = 6,
    lk_path: str = DEFAULT_LK,
    nanoda_path: str = "nanoda_bin",
    seed: int = 42,
) -> dict:
    out_dir.mkdir(parents=True, exist_ok=True)
    t0 = time.time()

    with MathlibStore(index_dir) as store:
        areas = load_mathlib_theorems_by_area(store, module_map_path)
        candidates = sample_diverse_theorems(
            store,
            areas,
            target_count=target_count,
            max_closure=max_closure,
            prefer_closure=prefer_closure,
            seed=seed,
        )
        manifest = store.manifest

    print(
        f"[verify_mathlib] sampled {len(candidates)} theorems across {len({c['area'] for c in candidates})} Mathlib areas (workers={workers})",
        file=sys.stderr,
        flush=True,
    )

    rows = []
    disagreements = []
    nonstandard_axioms = []
    area_counts: dict[str, int] = defaultdict(int)
    smallest_candidate = None

    ctx = mp.get_context("spawn")
    with ctx.Pool(workers, initializer=_init_worker, initargs=(str(index_dir), lk_path, nanoda_path)) as pool:
        for done_n, out in enumerate(pool.imap_unordered(_check_one, list(enumerate(candidates))), 1):
            row = out["row"]
            rows.append(row)
            area_counts[row["area"]] += 1
            if out["bad_ax"]:
                nonstandard_axioms.append({"decl": row["decl"], "axioms": row["axioms"], "nonstandard": out["bad_ax"]})
            if out["disagree"]:
                disagreements.append({"row": row, "cite_res": out["cite_res"], "nanoda_res": out["nanoda_res"]})
            if row["lk_ok"] and row["nanoda_ok"] and (row["lkb_bytes"] or 1 << 30) <= 100_000:
                if smallest_candidate is None or row["lkb_bytes"] < smallest_candidate["lkb_bytes"]:
                    smallest_candidate = {
                        "decl": row["decl"],
                        "module": row["module"],
                        "area": row["area"],
                        "lkb_bytes": row["lkb_bytes"],
                        "slice_decls": row["slice_decls"],
                        "axioms": row["axioms"],
                    }
            if done_n % 20 == 0 or done_n == len(candidates):
                print(
                    f"[verify_mathlib] {done_n}/{len(candidates)} checked, disagreements={len(disagreements)}, elapsed={time.time() - t0:.1f}s",
                    file=sys.stderr,
                    flush=True,
                )

    rows.sort(key=lambda r: r["idx"])

    # 2. Mutation & absent rejection suites (fast, small closures)
    with MathlibStore(index_dir) as store:
        mut_cases = []
        mut_sample = sorted([r for r in rows if r["lk_ok"]], key=lambda r: r["slice_decls"] or 99999)[:10]
        for r in mut_sample:
            d = r["decl"]
            rb = cite(d, store=store, lk_path=lk_path, mutate_fn=lambda recs, nm=d: mutate_target_body(recs, nm))
            rd = cite(d, store=store, lk_path=lk_path, mutate_fn=lambda recs, nm=d: mutate_dep_body(recs, nm))
            mut_cases.append({
                "decl": d,
                "kind": "target_body_mutation",
                "verdict": rb["verdict"],
                "rule": rb.get("rule"),
                "mismatch_decl": rb.get("mismatch_decl"),
                "merkle_verified": rb.get("merkle_verified"),
                "rejected": rb["verdict"] == "reject" and rb.get("rule") == "hash_mismatch",
            })
            mut_cases.append({
                "decl": d,
                "kind": "delta_dep_mutation",
                "verdict": rd["verdict"],
                "rule": rd.get("rule"),
                "mismatch_decl": rd.get("mismatch_decl"),
                "merkle_verified": rd.get("merkle_verified"),
                "rejected": rd["verdict"] == "reject" and rd.get("rule") == "hash_mismatch",
            })

        absent_names = [
            "Mathlib.NonExistent.FakeTheorem",
            "Mathlib.Algebra.Fake.not_a_lemma",
            "Nat.definitely_does_not_exist_4360",
            "Ghost.Namespace.Theorem",
            "Leanify.Unexported.Bogus",
        ]
        absent_cases = []
        for aname in absent_names:
            ra = cite(aname, store=store, lk_path=lk_path)
            absent_cases.append({
                "decl": aname,
                "verdict": ra["verdict"],
                "rule": ra.get("rule"),
                "library_hash": ra.get("library_hash"),
                "rejected": ra["verdict"] == "reject" and ra.get("rule") == "absent_decl",
            })

    # Write clean, hygiene-safe receipts (no local filesystem paths!)
    parts_clean = [
        {
            "part_id": pm["part_id"],
            "export_bytes": pm["export_bytes"],
            "export_lines": pm["export_lines"],
            "decl_count": pm["decl_count"],
            "expr_count": pm["expr_count"],
            "export_sha256": pm["export_sha256"],
        }
        for pm in manifest.get("parts", [])
    ]
    export_receipt = {
        "mathlib_commit": manifest["mathlib_commit"],
        "mathlib_tag": manifest["mathlib_tag"],
        "lean_version": manifest["lean_version"],
        "lean_githash": manifest["lean_githash"],
        "export_format": manifest["export_format"],
        "module_count": manifest["module_count"],
        "decl_count": manifest["decl_count"],
        "const_count": manifest["const_count"],
        "kind_counts": manifest["kind_counts"],
        "overlap_pin_checks": manifest.get("overlap_pin_checks", 0),
        "overlap_pin_mismatches": manifest.get("overlap_pin_mismatches", 0),
        "parts": parts_clean,
        "name_count": manifest["name_count"],
        "level_count": manifest["level_count"],
        "expr_count": manifest["expr_count"],
        "export_bytes": manifest["export_bytes"],
        "export_lines": manifest["export_lines"],
        "export_sha256": manifest["export_sha256"],
        "merkle_root": manifest["merkle_root"],
        "merkle_levels": manifest["merkle_levels"],
        "library_hash": manifest["library_hash"],
        "warrant_preimage": manifest["warrant_preimage"],
        "sha_crosscheck": manifest["sha_crosscheck"],
    }
    (out_dir / "export-manifest.json").write_text(json.dumps(export_receipt, indent=2) + "\n", encoding="utf-8")

    sample_receipt = {
        "mathlib_commit": manifest["mathlib_commit"],
        "library_hash": manifest["library_hash"],
        "export_sha256": manifest["export_sha256"],
        "merkle_root": manifest["merkle_root"],
        "seed": seed,
        "sampled_count": len(rows),
        "areas_covered": len(area_counts),
        "area_counts": dict(sorted(area_counts.items())),
        "lk_accepted": sum(1 for r in rows if r["lk_ok"]),
        "nanoda_accepted": sum(1 for r in rows if r["nanoda_ok"]),
        "agreements": sum(1 for r in rows if r["agree"]),
        "disagreements": len(disagreements),
        "nonstandard_axiom_count": len(nonstandard_axioms),
        "all_standard_axioms_only": len(nonstandard_axioms) == 0,
        "smallest_chip_candidate": smallest_candidate,
        "elapsed_secs": round(time.time() - t0, 1),
        "theorems": rows,
    }
    (out_dir / "sampled-theorems.json").write_text(json.dumps(sample_receipt, indent=2) + "\n", encoding="utf-8")

    rejection_receipt = {
        "mathlib_commit": manifest["mathlib_commit"],
        "library_hash": manifest["library_hash"],
        "merkle_root": manifest["merkle_root"],
        "mutation_cases_total": len(mut_cases),
        "mutation_cases_rejected": sum(1 for c in mut_cases if c["rejected"]),
        "all_mutations_rejected": all(c["rejected"] for c in mut_cases),
        "absent_cases_total": len(absent_cases),
        "absent_cases_rejected": sum(1 for c in absent_cases if c["rejected"]),
        "all_absent_rejected": all(c["rejected"] for c in absent_cases),
        "mutation_cases": mut_cases,
        "absent_cases": absent_cases,
    }
    (out_dir / "rejection-tests.json").write_text(json.dumps(rejection_receipt, indent=2) + "\n", encoding="utf-8")

    summary = {
        "sampled_count": sample_receipt["sampled_count"],
        "areas_covered": sample_receipt["areas_covered"],
        "lk_accepted": sample_receipt["lk_accepted"],
        "nanoda_accepted": sample_receipt["nanoda_accepted"],
        "disagreements": sample_receipt["disagreements"],
        "all_standard_axioms_only": sample_receipt["all_standard_axioms_only"],
        "all_mutations_rejected": rejection_receipt["all_mutations_rejected"],
        "all_absent_rejected": rejection_receipt["all_absent_rejected"],
        "smallest_chip_candidate": smallest_candidate,
        "elapsed_secs": sample_receipt["elapsed_secs"],
    }
    return summary


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run Mathlib warranted replay acceptance suite")
    ap.add_argument("--index", type=Path, default=DEFAULT_INDEX)
    ap.add_argument("--module-map", type=Path, required=True)
    ap.add_argument("--out", type=Path, default=Path("leanify/receipts/mathlib"))
    ap.add_argument("--count", type=int, default=220)
    ap.add_argument("--max-closure", type=int, default=1200)
    ap.add_argument("--prefer-closure", type=int, default=250)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--lk", default=DEFAULT_LK)
    ap.add_argument("--nanoda", default="nanoda_bin")
    a = ap.parse_args(argv)
    summary = run_acceptance(
        index_dir=a.index,
        module_map_path=a.module_map,
        out_dir=a.out,
        target_count=a.count,
        max_closure=a.max_closure,
        prefer_closure=a.prefer_closure,
        workers=a.workers,
        lk_path=a.lk,
        nanoda_path=a.nanoda,
        seed=a.seed,
    )
    print(json.dumps(summary, indent=2))
    ok = (
        summary["sampled_count"] >= 200
        and summary["lk_accepted"] == summary["sampled_count"]
        and summary["nanoda_accepted"] == summary["sampled_count"]
        and summary["disagreements"] == 0
        and summary["all_standard_axioms_only"]
        and summary["all_mutations_rejected"]
        and summary["all_absent_rejected"]
    )
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
