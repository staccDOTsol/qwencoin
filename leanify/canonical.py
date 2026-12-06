"""Pinned canonical printer over Lean 4 kernel normal form (spec/02 §2).

Python twin of ``leanify/fw/lk_canon.inc``. Prints every expression in beta/zeta-normal form with
mdata stripped and no delta-reduction, using alpha-invariant depth-indexed binder names
(``_x0``, ``_x1``, ...) and ignoring binder names, binder infos, and let ``nondep`` flags.

The output is explicit Lean 4 syntax that pinned Lean v4.36.0 elaborates back to the exact same
kernel term. Byte-equality against ``canonical(type)`` is the §2 sentence checker.

CLI:
    python3 -m leanify.canonical EXPORT.ndjson                  print "<decl_idx> <name> <canonical>"
    python3 -m leanify.canonical EXPORT.ndjson --name Foo       print canonical(type) of Foo
    python3 -m leanify.canonical EXPORT.ndjson --check Foo SENT byte-equality sentence check
    python3 -m leanify.canonical EXPORT.ndjson --compare LK_OUT compare byte-for-byte with lk --canonical
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

# Internal AST node tags matching lk_base.h
BVAR, SORT, CONST, APP, LAM, PI, LET, LITNAT, LITSTR, MDATA, PROJ = range(11)
L_ZERO, L_SUCC, L_MAX, L_IMAX, L_PARAM = range(5)


class CanonicalPrinter:
    """Alpha-invariant β/ζ-normal canonical printer matching lk_canon.inc byte-for-byte."""

    def __init__(self, records: list[dict[str, Any]]):
        self.names: dict[int, tuple] = {0: (0, 0, 0)}
        self.levels: dict[int, tuple] = {0: (L_ZERO, 0, 0)}
        self.exprs: list[tuple] = []
        self.decls: list[dict[str, Any]] = []

        raw_exprs: dict[int, dict[str, Any]] = {}
        for o in records:
            if "in" in o:
                if "str" in o:
                    self.names[o["in"]] = (1, o["str"]["pre"], o["str"]["str"])
                else:
                    self.names[o["in"]] = (2, o["num"]["pre"], o["num"]["i"])
            elif "il" in o:
                if "succ" in o:
                    self.levels[o["il"]] = (L_SUCC, o["succ"], 0)
                elif "max" in o:
                    self.levels[o["il"]] = (L_MAX, o["max"][0], o["max"][1])
                elif "imax" in o:
                    self.levels[o["il"]] = (L_IMAX, o["imax"][0], o["imax"][1])
                elif "param" in o:
                    self.levels[o["il"]] = (L_PARAM, o["param"], 0)
            elif "ie" in o:
                raw_exprs[o["ie"]] = o
            elif "meta" not in o:
                self.decls.append(o)

        self.exprs = [None] * len(raw_exprs)  # type: ignore[list-item]
        for i in range(len(raw_exprs)):
            self.exprs[i] = self._parse_expr(raw_exprs[i])

        self._lbr_cache: list[int] = []
        for e in self.exprs:
            self._lbr_cache.append(self._compute_lbr(e))
        self._nf_cache: dict[int, int] = {}
        self._name_cache: dict[int, str] = {}

        self.by_name: dict[str, tuple[int, int, str]] = {}
        for d_idx, d in enumerate(self.decls):
            for nm, ty, is_admitted in self._decl_items(d):
                dn = self.format_name(nm)
                self.by_name.setdefault(dn, (d_idx, ty, "admitted" if is_admitted else "derived"))

    @staticmethod
    def _parse_expr(o: dict[str, Any]) -> tuple:
        if "bvar" in o:
            return (BVAR, int(o["bvar"]))
        if "sort" in o:
            return (SORT, int(o["sort"]))
        if "const" in o:
            c = o["const"]
            return (CONST, int(c["name"]), tuple(int(u) for u in c["us"]))
        if "app" in o:
            a = o["app"]
            return (APP, int(a["fn"]), int(a["arg"]))
        if "lam" in o:
            b = o["lam"]
            return (LAM, int(b["type"]), int(b["body"]))
        if "forallE" in o:
            b = o["forallE"]
            return (PI, int(b["type"]), int(b["body"]))
        if "letE" in o:
            b = o["letE"]
            return (LET, int(b["type"]), int(b["value"]), int(b["body"]))
        if "natVal" in o:
            return (LITNAT, int(o["natVal"]))
        if "strVal" in o:
            return (LITSTR, o["strVal"])
        if "mdata" in o:
            return (MDATA, int(o["mdata"]["expr"]))
        if "proj" in o:
            p = o["proj"]
            return (PROJ, int(p["typeName"]), int(p["idx"]), int(p["struct"]))
        raise ValueError(f"unknown expr record: {o}")

    def _compute_lbr(self, node: tuple) -> int:
        k = node[0]
        if k == BVAR:
            return node[1] + 1
        if k == APP:
            return max(self._lbr_cache[node[1]], self._lbr_cache[node[2]])
        if k in (LAM, PI):
            bl = self._lbr_cache[node[2]]
            return max(self._lbr_cache[node[1]], bl - 1 if bl else 0)
        if k == LET:
            bl = self._lbr_cache[node[3]]
            return max(self._lbr_cache[node[1]], self._lbr_cache[node[2]], bl - 1 if bl else 0)
        if k == MDATA:
            return self._lbr_cache[node[1]]
        if k == PROJ:
            return self._lbr_cache[node[3]]
        return 0

    def _intern(self, node: tuple) -> int:
        idx = len(self.exprs)
        self.exprs.append(node)
        self._lbr_cache.append(self._compute_lbr(node))
        return idx

    def _lift(self, e: int, d: int) -> int:
        if d == 0 or self._lbr_cache[e] == 0:
            return e
        memo: dict[tuple[int, int], int] = {}

        def go(x: int, s: int) -> int:
            if self._lbr_cache[x] <= s:
                return x
            key = (x, s)
            if key in memo:
                return memo[key]
            nd = self.exprs[x]
            k = nd[0]
            if k == BVAR:
                r = self._intern((BVAR, nd[1] + d))
            elif k == APP:
                r = self._intern((APP, go(nd[1], s), go(nd[2], s)))
            elif k in (LAM, PI):
                r = self._intern((k, go(nd[1], s), go(nd[2], s + 1)))
            elif k == LET:
                r = self._intern((LET, go(nd[1], s), go(nd[2], s), go(nd[3], s + 1)))
            elif k == MDATA:
                r = self._intern((MDATA, go(nd[1], s)))
            elif k == PROJ:
                r = self._intern((PROJ, nd[1], nd[2], go(nd[3], s)))
            else:
                r = x
            memo[key] = r
            return r

        return go(e, 0)

    def _inst1(self, e: int, v: int) -> int:
        if self._lbr_cache[e] == 0:
            return e
        memo: dict[tuple[int, int], int] = {}

        def go(x: int, off: int) -> int:
            if self._lbr_cache[x] <= off:
                return x
            key = (x, off)
            if key in memo:
                return memo[key]
            nd = self.exprs[x]
            k = nd[0]
            if k == BVAR:
                if nd[1] == off:
                    r = self._lift(v, off)
                else:
                    r = self._intern((BVAR, nd[1] - 1))
            elif k == APP:
                r = self._intern((APP, go(nd[1], off), go(nd[2], off)))
            elif k in (LAM, PI):
                r = self._intern((k, go(nd[1], off), go(nd[2], off + 1)))
            elif k == LET:
                r = self._intern((LET, go(nd[1], off), go(nd[2], off), go(nd[3], off + 1)))
            elif k == MDATA:
                r = self._intern((MDATA, go(nd[1], off)))
            elif k == PROJ:
                r = self._intern((PROJ, nd[1], nd[2], go(nd[3], off)))
            else:
                r = x
            memo[key] = r
            return r

        return go(e, 0)

    def canon_nf(self, e: int) -> int:
        if e in self._nf_cache:
            return self._nf_cache[e]
        nd = self.exprs[e]
        k = nd[0]
        if k == MDATA:
            r = self.canon_nf(nd[1])
        elif k == LET:
            r = self.canon_nf(self._inst1(nd[3], nd[2]))
        elif k == APP:
            f = self.canon_nf(nd[1])
            fnd = self.exprs[f]
            if fnd[0] == LAM:
                r = self.canon_nf(self._inst1(fnd[2], nd[2]))
            else:
                a = self.canon_nf(nd[2])
                r = e if (f == nd[1] and a == nd[2]) else self._intern((APP, f, a))
        elif k in (LAM, PI):
            dom = self.canon_nf(nd[1])
            body = self.canon_nf(nd[2])
            r = e if (dom == nd[1] and body == nd[2]) else self._intern((k, dom, body))
        elif k == PROJ:
            s = self.canon_nf(nd[3])
            r = e if s == nd[3] else self._intern((PROJ, nd[1], nd[2], s))
        else:
            r = e
        self._nf_cache[e] = r
        return r

    def format_name(self, n: int) -> str:
        if n in self._name_cache:
            return self._name_cache[n]
        comps = []
        m = n
        while m:
            k, pre, p = self.names[m]
            comps.append(str(p))
            m = pre
        res = "[anonymous]" if not comps else ".".join(reversed(comps))
        self._name_cache[n] = res
        return res

    def format_level(self, l: int, parens: bool) -> str:
        k = 0
        while self.levels[l][0] == L_SUCC:
            k += 1
            l = self.levels[l][1]
        lk, a, b = self.levels[l]
        if lk == L_ZERO:
            return str(k)
        if k > 0:
            inner = f"{self.format_level(l, True)} + {k}"
            return f"({inner})" if parens else inner
        if lk == L_PARAM:
            return self.format_name(a)
        op = "max" if lk == L_MAX else "imax"
        inner = f"{op} {self.format_level(a, True)} {self.format_level(b, True)}"
        return f"({inner})" if parens else inner

    @staticmethod
    def format_str(s: str) -> str:
        b = s.encode("utf-8")
        raw = bytearray()
        raw.append(0x22)
        for ch in b:
            if ch == 0x5C:
                raw.extend(b"\\\\")
            elif ch == 0x22:
                raw.extend(b'\\"')
            elif ch == 0x0A:
                raw.extend(b"\\n")
            elif ch == 0x0D:
                raw.extend(b"\\r")
            elif ch == 0x09:
                raw.extend(b"\\t")
            elif 0x20 <= ch <= 0x7E:
                raw.append(ch)
            elif ch < 0x80:
                raw.extend(f"\\x{ch:02x}".encode("ascii"))
            else:
                raw.append(ch)
        raw.append(0x22)
        return raw.decode("utf-8")

    def format_expr(self, e: int, depth: int = 0) -> str:
        nd = self.exprs[e]
        k = nd[0]
        if k == BVAR:
            i = nd[1]
            return f"_x{depth - 1 - i}" if i < depth else f"_b{i}"
        if k == SORT:
            return f"(Sort {self.format_level(nd[1], True)})"
        if k == CONST:
            nm = "@" + self.format_name(nd[1])
            us = nd[2]
            if us:
                nm += ".{" + ", ".join(self.format_level(u, False) for u in us) + "}"
            return nm
        if k == APP:
            args = []
            cur = e
            while self.exprs[cur][0] == APP:
                args.append(self.exprs[cur][2])
                cur = self.exprs[cur][1]
            args.reverse()
            parts = [self.format_expr(cur, depth)] + [self.format_expr(a, depth) for a in args]
            return "(" + " ".join(parts) + ")"
        if k == PI:
            return f"(forall (_x{depth} : {self.format_expr(nd[1], depth)}), {self.format_expr(nd[2], depth + 1)})"
        if k == LAM:
            return f"(fun (_x{depth} : {self.format_expr(nd[1], depth)}) => {self.format_expr(nd[2], depth + 1)})"
        if k == LITNAT:
            return f"(nat_lit {nd[1]})"
        if k == LITSTR:
            return self.format_str(nd[1])
        if k == PROJ:
            return f"(({self.format_expr(nd[3], depth)}).{nd[2] + 1})"
        if k == MDATA:
            return self.format_expr(nd[1], depth)
        if k == LET:
            return (f"(let _x{depth} : {self.format_expr(nd[1], depth)} := "
                    f"{self.format_expr(nd[2], depth)}; {self.format_expr(nd[3], depth + 1)})")
        raise ValueError(f"bad expr tag {k}")

    def canonical(self, expr_id: int) -> str:
        """Canonical print of expression ``expr_id`` in β/ζ-normal form."""
        return self.format_expr(self.canon_nf(expr_id), 0)

    def canonical_of_name(self, name: str) -> str:
        """Canonical print of the type of declaration ``name``."""
        _, ty, _ = self.by_name[name]
        return self.canonical(ty)

    @staticmethod
    def _decl_items(d: dict[str, Any]) -> list[tuple[int, int, bool]]:
        k = next(iter(d))
        v = d[k]
        if k == "inductive":
            is_u = bool(v["types"] and v["types"][0].get("isUnsafe"))
            out = [(t["name"], t["type"], is_u) for t in v["types"]]
            out += [(c["name"], c["type"], is_u) for c in v["ctors"]]
            out += [(r["name"], r["type"], is_u) for r in v["recs"]]
            return out
        admitted = (k == "axiom"
                    or (k == "def" and v.get("safety") != "safe")
                    or (k == "opaque" and bool(v.get("isUnsafe"))))
        return [(v["name"], v["type"], admitted)]

    def iter_decl_prints(self):
        """Yield ``(decl_idx, dotted_name, canonical_type_str)`` in exact lk --canonical order."""
        for d_idx, d in enumerate(self.decls):
            for nm, ty, _ in self._decl_items(d):
                yield d_idx, self.format_name(nm), self.canonical(ty)


def check_sentence_eq(canonical_sentence: str, candidate: str) -> dict[str, Any]:
    """Byte-equality sentence check (spec/02 §2). A 1-byte edit fails."""
    cb = canonical_sentence.encode("utf-8")
    wb = candidate.encode("utf-8")
    sha = hashlib.sha256(cb).hexdigest()
    if cb == wb:
        return {"match": True, "sha256": sha, "bytes": len(cb)}
    at = 0
    lim = min(len(cb), len(wb))
    while at < lim and cb[at] == wb[at]:
        at += 1
    return {"match": False, "mismatch_at": at, "want_len": len(wb), "got_len": len(cb), "sha256": sha}


def load(path: str | Path) -> CanonicalPrinter:
    with open(path, encoding="utf-8") as f:
        recs = [json.loads(line) for line in f if line.strip()]
    return CanonicalPrinter(recs)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Pinned canonical printer over Lean 4 kernel normal form (§2).")
    ap.add_argument("export", help="Lean 4 export 3.1.0 NDJSON file")
    ap.add_argument("--name", help="Print canonical(type) of a single declaration name")
    ap.add_argument("--check", nargs=2, metavar=("NAME", "SENTENCE"),
                    help="Byte-equality sentence check against NAME's canonical(type)")
    ap.add_argument("--compare", metavar="LK_CANON_OUT",
                    help="Compare every line byte-for-byte with `lk --canonical` output")
    a = ap.parse_args(argv)
    sys.setrecursionlimit(20000)
    cp = load(a.export)
    if a.name:
        print(cp.canonical_of_name(a.name))
        return 0
    if a.check:
        name, sent = a.check
        res = check_sentence_eq(cp.canonical_of_name(name), sent)
        print(json.dumps(res))
        return 0 if res["match"] else 1
    if a.compare:
        got_lines = Path(a.compare).read_bytes().splitlines()
        py_lines = [f"{d} {nm} {s}".encode("utf-8") for d, nm, s in cp.iter_decl_prints()]
        mismatches = 0
        first_diff = None
        if len(got_lines) != len(py_lines):
            first_diff = {"reason": "line_count", "c": len(got_lines), "py": len(py_lines)}
            mismatches = abs(len(got_lines) - len(py_lines))
        for i, (cl, pl) in enumerate(zip(got_lines, py_lines)):
            if cl != pl:
                mismatches += 1
                if first_diff is None:
                    first_diff = {"line": i, "c": cl[:200].decode("utf-8", "replace"),
                                  "py": pl[:200].decode("utf-8", "replace")}
        rep = {"export": a.export, "total_types": len(py_lines), "mismatches": mismatches,
               "first_diff": first_diff}
        print(json.dumps(rep))
        return 0 if mismatches == 0 else 1
    for d, nm, s in cp.iter_decl_prints():
        print(f"{d} {nm} {s}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
