"""Conformance of the resident kernel against a reference kernel (nanoda), with mutants.

    python -m leanify.conform EXPORT.ndjson [--mutants N] [--seed S] [--lk PATH] [--nanoda PATH]

Runs the resident kernel (fw/lk, native build) and nanoda on the export, then on N mutants of it,
and reports whether the two agree on every file: the resident kernel's verdict for a file is
"rejects" when any declaration record is rejected, nanoda's when it reports a type checker error.
nanoda refuses unsafe and partial definitions outright, so those records (and nothing else) are
dropped from the copy both kernels see; the resident kernel checks them in the full export.

A mutant changes one thing a kernel must notice, or must not mind: a theorem's proof swapped
for another's, a definition's type swapped, two recursor rules exchanged, constructor or index
counts off by one, the K flag flipped, a bound variable index moved, a sort's level changed, a
numeral changed. Some mutants are still well typed; agreement is what is measured, not rejection.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

from . import lkb

HERE = Path(__file__).resolve().parent
NANODA_OK = re.compile(r"Checked \d+ declarations with no typechecker errors")


def read_records(path: Path) -> list[dict]:
    return [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]


def safe_only(recs: list[dict]) -> list[dict]:
    return [o for o in recs if not ("def" in o and o["def"]["safety"] != "safe")]


def write_records(recs: list[dict], path: Path) -> None:
    with open(path, "w", encoding="utf-8") as f:
        for o in recs:
            f.write(json.dumps(o, separators=(",", ":"), ensure_ascii=False) + "\n")


def run_lk(lk: str, ndjson: Path, work: Path) -> dict:
    out = work / (ndjson.stem + ".lkb")
    try:
        out.write_bytes(lkb.fill_meta(lkb.pack(open(ndjson, encoding="utf-8"))))
    except (ValueError, KeyError, IndexError) as e:
        return {"rejects": True, "why": f"lkb: {e}"}
    p = subprocess.run(f"ulimit -s unlimited; exec {lk} {out} --trust-prims", shell=True, capture_output=True,
                       text=True, executable="/bin/bash", timeout=1800)
    lines = p.stdout.splitlines()
    rej = [x for x in lines if " reject(" in x]
    return {"rejects": p.returncode != 0, "exit": p.returncode, "first": rej[0] if rej else None,
            "summary": lines[-1] if lines else p.stderr.strip()}


def axiom_names(recs: list[dict]) -> list[str]:
    """The dotted names of the export's axioms (nanoda drops axioms it is not told to permit)."""
    names = {0: None}
    for o in recs:
        if "in" in o:
            pre, comp = (o["str"]["pre"], o["str"]["str"]) if "str" in o else (o["num"]["pre"], str(o["num"]["i"]))
            names[o["in"]] = comp if names.get(pre) is None else names[pre] + "." + comp
    return [names[o["axiom"]["name"]] for o in recs if "axiom" in o]


def run_nanoda(nanoda: str, ndjson: Path, work: Path) -> dict:
    cfg = work / (ndjson.stem + ".nanoda.json")
    axioms = sorted(set(axiom_names(read_records(ndjson))) | {"propext", "Classical.choice", "Quot.sound",
                                                              "Lean.trustCompiler"})
    cfg.write_text(json.dumps({
        "export_file_path": str(ndjson), "use_stdin": False, "num_threads": 4,
        "permitted_axioms": axioms,
        "unpermitted_axiom_hard_error": False, "nat_extension": True, "string_extension": True,
        "print_success_message": True}))
    p = subprocess.run([nanoda, str(cfg)], capture_output=True, text=True, timeout=1800)
    text = p.stdout + p.stderr
    ok = p.returncode == 0 and bool(NANODA_OK.search(text))
    return {"rejects": not ok, "exit": p.returncode, "tail": text.strip().splitlines()[-1:] if text.strip() else []}


# --------------------------------------------------------------------------- mutants


def _decls(recs, key):
    return [i for i, o in enumerate(recs) if key in o]


def mutate(recs: list[dict], rng: random.Random) -> tuple[str, list[dict]] | None:
    """One random mutant, as (description, records), or None if this operator does not apply."""
    recs = json.loads(json.dumps(recs))
    op = rng.choice(["thm_value", "def_type", "rec_rules", "ctor_nfields", "ind_nindices", "rec_k",
                     "bvar", "sort_level", "natval"])
    if op == "thm_value":
        ts = _decls(recs, "thm")
        if len(ts) < 2:
            return None
        a, b = rng.sample(ts, 2)
        if recs[a]["thm"]["type"] == recs[b]["thm"]["type"]:
            return None
        recs[a]["thm"]["value"] = recs[b]["thm"]["value"]
        return f"thm {recs[a]['thm']['name']}: value of {recs[b]['thm']['name']}", recs
    if op == "def_type":
        ds = _decls(recs, "def")
        if len(ds) < 2:
            return None
        a, b = rng.sample(ds, 2)
        if recs[a]["def"]["type"] == recs[b]["def"]["type"]:
            return None
        recs[a]["def"]["type"] = recs[b]["def"]["type"]
        return f"def {recs[a]['def']['name']}: type of {recs[b]['def']['name']}", recs
    inds = _decls(recs, "inductive")
    if op in ("rec_rules", "ctor_nfields", "ind_nindices", "rec_k") and not inds:
        return None
    if op == "rec_rules":
        cands = [(i, j) for i in inds for j, r in enumerate(recs[i]["inductive"]["recs"])
                 if len(r["rules"]) >= 2 and len({x["rhs"] for x in r["rules"]}) >= 2]
        if not cands:
            return None
        i, j = rng.choice(cands)
        rules = recs[i]["inductive"]["recs"][j]["rules"]
        a, b = rng.sample(range(len(rules)), 2)
        rules[a]["rhs"], rules[b]["rhs"] = rules[b]["rhs"], rules[a]["rhs"]
        return f"inductive #{i}: rec {j} rules {a}<->{b}", recs
    if op == "ctor_nfields":
        cands = [i for i in inds if recs[i]["inductive"]["ctors"]]
        if not cands:
            return None
        i = rng.choice(cands)
        c = rng.choice(recs[i]["inductive"]["ctors"])
        c["numFields"] += rng.choice([-1, 1]) if c["numFields"] else 1
        return f"inductive #{i}: ctor numFields", recs
    if op == "ind_nindices":
        i = rng.choice(inds)
        t = rng.choice(recs[i]["inductive"]["types"])
        t["numIndices"] += 1
        return f"inductive #{i}: numIndices+1", recs
    if op == "rec_k":
        i = rng.choice(inds)
        r = rng.choice(recs[i]["inductive"]["recs"])
        r["k"] = not r["k"]
        return f"inductive #{i}: k flipped", recs
    if op == "bvar":
        bs = [i for i, o in enumerate(recs) if "bvar" in o]
        if not bs:
            return None
        i = rng.choice(bs)
        recs[i]["bvar"] += 1
        return f"expr {recs[i]['ie']}: bvar+1", recs
    if op == "sort_level":
        ss = [i for i, o in enumerate(recs) if "sort" in o]
        ls = [o["il"] for o in recs if "il" in o]
        if not ss or not ls:
            return None
        i = rng.choice(ss)
        new = rng.choice([0] + ls)
        if new == recs[i]["sort"]:
            return None
        recs[i]["sort"] = new
        return f"expr {recs[i]['ie']}: sort level {new}", recs
    if op == "natval":
        ns = [i for i, o in enumerate(recs) if "natVal" in o]
        if not ns:
            return None
        i = rng.choice(ns)
        recs[i]["natVal"] = str(int(recs[i]["natVal"]) + 1)
        return f"expr {recs[i]['ie']}: natVal+1", recs
    return None


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("export")
    ap.add_argument("--mutants", type=int, default=0)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--lk", default=os.environ.get("LK", str(Path.home() / "leanify-work/bin/lk")))
    ap.add_argument("--nanoda", default=os.environ.get("NANODA", "nanoda_bin"))
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    src = Path(a.export)
    recs = read_records(src)
    rng = random.Random(a.seed)
    rows = []
    with tempfile.TemporaryDirectory() as td:
        work = Path(td)
        full = run_lk(a.lk, src, work)
        base = safe_only(recs)
        bpath = work / "base.ndjson"
        write_records(base, bpath)
        b_lk, b_nd = run_lk(a.lk, bpath, work), run_nanoda(a.nanoda, bpath, work)
        rows.append({"case": "original", "lk": b_lk["rejects"], "nanoda": b_nd["rejects"],
                     "lk_first": b_lk.get("first")})
        tries = 0
        while len(rows) < 1 + a.mutants and tries < 50 * (a.mutants + 1):
            tries += 1
            m = mutate(base, rng)
            if m is None:
                continue
            desc, mrecs = m
            mpath = work / f"m{len(rows)}.ndjson"
            write_records(mrecs, mpath)
            r_lk, r_nd = run_lk(a.lk, mpath, work), run_nanoda(a.nanoda, mpath, work)
            rows.append({"case": desc, "lk": r_lk["rejects"], "nanoda": r_nd["rejects"],
                         "lk_first": r_lk.get("first") or r_lk.get("why"), "nanoda_tail": r_nd["tail"]})
            mpath.unlink()
    agree = sum(r["lk"] == r["nanoda"] for r in rows)
    report = {"export": str(src), "full_export_lk": full.get("summary"), "cases": len(rows), "agree": agree,
              "lk_rejects": sum(r["lk"] for r in rows), "nanoda_rejects": sum(r["nanoda"] for r in rows),
              "disagreements": [r for r in rows if r["lk"] != r["nanoda"]]}
    if a.json:
        print(json.dumps({"report": report, "rows": rows}, indent=1))
    else:
        for r in rows:
            mark = "  " if r["lk"] == r["nanoda"] else "!!"
            print(f"{mark} lk={'R' if r['lk'] else 'A'} nanoda={'R' if r['nanoda'] else 'A'}  {r['case']}"
                  + (f"   [{r['lk_first']}]" if r.get("lk_first") else ""))
        print(json.dumps({k: v for k, v in report.items() if k != "disagreements"}))
    return 0 if agree == len(rows) else 1


if __name__ == "__main__":
    sys.exit(main())
