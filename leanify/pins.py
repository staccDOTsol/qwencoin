"""Pin digests (v1), computed independently of the resident kernel, and the pinned table.

    python -m leanify.pins digests EXPORT.ndjson            one line per record: index name digest
    python -m leanify.pins table PinRef.ndjson OUT.h         the pinned table the kernel embeds
    python -m leanify.pins compare EXPORT.ndjson LK_OUTPUT   check the kernel's `--pins` lines

The digest of a declaration record covers the record field by field, its expressions and levels
by their own digests (Merkle over the DAG), and the digests of every other record whose constants
it mentions, sorted and distinct, so a pin covers everything the declaration rests on. The byte
layout is the one fw/lk_pin.inc documents; this file is the second implementation of it.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import sys
from pathlib import Path

# the kernel's builtins (fw/lk_base.h, B_*), in order; the first PINNED of them are pinned
BUILTINS = ["Nat", "Nat.zero", "Nat.succ", "Nat.add", "Nat.sub", "Nat.mul", "Nat.div", "Nat.mod", "Nat.gcd",
            "Nat.beq", "Nat.ble", "Nat.land", "Nat.lor", "Nat.xor", "Nat.shiftLeft", "Nat.shiftRight", "Nat.pow",
            "Bool", "Bool.true", "Bool.false", "String", "String.ofList", "Char", "Char.ofNat", "List", "List.nil",
            "List.cons", "Eq", "Eq.refl", "Quot", "Quot.mk", "Quot.lift", "Quot.ind", "eagerReduce"]
PINNED = 27
KINDS = {"bvar": 0, "sort": 1, "const": 2, "app": 3, "lam": 4, "forallE": 5, "letE": 6, "natVal": 7, "strVal": 8,
         "mdata": 9, "proj": 10}
DKIND = {"axiom": 0, "def": 1, "thm": 2, "opaque": 3, "quot": 4, "inductive": 5}
HINTS = {"opaque": 0, "abbrev": 1}
SAFETY = {"safe": 0, "unsafe": 1, "partial": 2}
QUOT = {"type": 0, "ctor": 1, "lift": 2, "ind": 3}


def u32(x: int) -> bytes:
    return struct.pack("<I", x)


class Pins:
    def __init__(self, records: list[dict]):
        self.names: dict[int, tuple] = {0: None}
        self.levels: dict[int, dict] = {}
        self.exprs: dict[int, dict] = {}
        self.decls: list[dict] = []
        for o in records:
            if "in" in o:
                self.names[o["in"]] = ("s", o["str"]["pre"], o["str"]["str"]) if "str" in o else (
                    "n", o["num"]["pre"], o["num"]["i"])
            elif "il" in o:
                self.levels[o["il"]] = o
            elif "ie" in o:
                self.exprs[o["ie"]] = o
            elif "meta" not in o:
                self.decls.append(o)
        self._ns: dict[int, bytes] = {}
        self._ld: dict[int, bytes] = {}
        self._ed: dict[int, bytes] = {}
        self._rd: dict[int, bytes] = {}
        self._busy: set[int] = set()
        self.declared: dict[int, int] = {}
        for i, d in enumerate(self.decls):
            for n in self.decl_names(d):
                self.declared.setdefault(n, i)

    # -- names
    def dotted(self, n: int) -> str:
        parts = []
        while n:
            k, pre, p = self.names[n]
            parts.append(str(p))
            n = pre
        return ".".join(reversed(parts))

    def ns(self, n: int) -> bytes:
        if n in self._ns:
            return self._ns[n]
        comps = []
        m = n
        while m:
            comps.append(self.names[m])
            m = comps[-1][1]
        out = b""
        for k, _, p in reversed(comps):
            if k == "s":
                b = p.encode("utf-8")
                out += b"\x01" + u32(len(b)) + b
            else:
                out += b"\x02" + u32(p)
        self._ns[n] = out + b"\x00"
        return self._ns[n]

    def nlist(self, xs: list[int]) -> bytes:
        return u32(len(xs)) + b"".join(self.ns(x) for x in xs)

    # -- levels and expressions (children have smaller indices, so a pass in index order works)
    def ld(self, i: int) -> bytes:
        if i in self._ld:
            return self._ld[i]
        if i == 0:
            body = b"L\x00"
        else:
            o = self.levels[i]
            if "succ" in o:
                body = b"L\x01" + self.ld(o["succ"])
            elif "max" in o:
                body = b"L\x02" + self.ld(o["max"][0]) + self.ld(o["max"][1])
            elif "imax" in o:
                body = b"L\x03" + self.ld(o["imax"][0]) + self.ld(o["imax"][1])
            else:
                body = b"L\x04" + self.ns(o["param"])
        self._ld[i] = hashlib.sha256(body).digest()
        return self._ld[i]

    def ed(self, i: int) -> bytes:
        if i in self._ed:
            return self._ed[i]
        stack = [i]
        while stack:  # children first, without recursion
            j = stack[-1]
            if j in self._ed:
                stack.pop()
                continue
            kids = [c for c in self.children(self.exprs[j]) if c not in self._ed]
            if kids:
                stack.extend(kids)
                continue
            stack.pop()
            self._ed[j] = hashlib.sha256(self.expr_bytes(self.exprs[j])).digest()
        return self._ed[i]

    @staticmethod
    def children(o: dict) -> list[int]:
        if "app" in o:
            return [o["app"]["fn"], o["app"]["arg"]]
        if "lam" in o or "forallE" in o:
            b = o.get("lam") or o.get("forallE")
            return [b["type"], b["body"]]
        if "letE" in o:
            b = o["letE"]
            return [b["type"], b["value"], b["body"]]
        if "mdata" in o:
            return [o["mdata"]["expr"]]
        if "proj" in o:
            return [o["proj"]["struct"]]
        return []

    def expr_bytes(self, o: dict) -> bytes:
        k = next(x for x in o if x != "ie")
        out = b"E" + bytes([KINDS[k]])
        v = o[k]
        if k == "bvar":
            return out + u32(v)
        if k == "sort":
            return out + self.ld(v)
        if k == "const":
            return out + self.ns(v["name"]) + u32(len(v["us"])) + b"".join(self.ld(x) for x in v["us"])
        if k == "app":
            return out + self._ed[v["fn"]] + self._ed[v["arg"]]
        if k in ("lam", "forallE"):  # alpha-invariant: no binder name or info (see lk_pin.inc)
            return out + self._ed[v["type"]] + self._ed[v["body"]]
        if k == "letE":
            return out + self._ed[v["type"]] + self._ed[v["value"]] + self._ed[v["body"]]
        if k == "natVal":
            n, limbs = int(v), []
            while n:
                limbs.append(n & 0xFFFFFFFF)
                n >>= 32
            return out + u32(len(limbs)) + b"".join(u32(x) for x in limbs)
        if k == "strVal":
            b = v.encode("utf-8")
            return out + u32(len(b)) + b
        if k == "mdata":
            b = json.dumps(v["data"], sort_keys=True, separators=(",", ":")).encode()
            return out + u32(len(b)) + b + self._ed[v["expr"]]
        return out + self.ns(v["typeName"]) + u32(v["idx"]) + self._ed[v["struct"]]

    # -- records
    @staticmethod
    def decl_names(d: dict) -> list[int]:
        k = next(iter(d))
        if k != "inductive":
            return [d[k]["name"]]
        v = d[k]
        return [t["name"] for t in v["types"]] + [c["name"] for c in v["ctors"]] + [r["name"] for r in v["recs"]]

    @staticmethod
    def decl_exprs(d: dict) -> list[int]:
        k = next(iter(d))
        v = d[k]
        if k != "inductive":
            return [v["type"]] + ([v["value"]] if "value" in v else [])
        out = [t["type"] for t in v["types"]] + [c["type"] for c in v["ctors"]]
        for r in v["recs"]:
            out.append(r["type"])
            out += [ru["rhs"] for ru in r["rules"]]
        return out

    def consts(self, roots: list[int]) -> set[int]:
        seen, out, st = set(), set(), list(roots)
        while st:
            x = st.pop()
            if x in seen:
                continue
            seen.add(x)
            o = self.exprs[x]
            if "const" in o:
                out.add(o["const"]["name"])
            st.extend(self.children(o))
        return out

    def rd(self, i: int) -> bytes:
        if i in self._rd:
            return self._rd[i]
        self._busy.add(i)
        d = self.decls[i]
        deps = sorted({self.declared[n] for n in self.consts(self.decl_exprs(d))
                       if n in self.declared and self.declared[n] != i and self.declared[n] not in self._busy})
        dd = sorted({self.rd(j) for j in deps})
        k = next(iter(d))
        v = d[k]
        b = b"LKP1" + bytes([DKIND[k]])
        if k == "axiom":
            b += self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + bytes([int(v["isUnsafe"])])
        elif k == "def":
            h = v["hints"]
            hk, hh = (HINTS[h], 0) if isinstance(h, str) else (2, h["regular"])
            b += (self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + self.ed(v["value"])
                  + bytes([hk]) + u32(hh) + bytes([SAFETY[v["safety"]]]) + self.nlist(v["all"]))
        elif k == "thm":
            b += (self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + self.ed(v["value"])
                  + self.nlist(v["all"]))
        elif k == "opaque":
            b += (self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + self.ed(v["value"])
                  + bytes([int(v["isUnsafe"])]) + self.nlist(v["all"]))
        elif k == "quot":
            b += self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + bytes([QUOT[v["kind"]]])
        else:
            b += u32(len(v["types"])) + u32(len(v["ctors"])) + u32(len(v["recs"]))
            for t in v["types"]:
                fl = int(t["isRec"]) | int(t["isUnsafe"]) << 1 | int(t["isReflexive"]) << 2
                b += (self.ns(t["name"]) + self.nlist(t["levelParams"]) + self.ed(t["type"]) + u32(t["numParams"])
                      + u32(t["numIndices"]) + self.nlist(t["all"]) + self.nlist(t["ctors"]) + u32(t["numNested"])
                      + bytes([fl]))
            for c in v["ctors"]:
                b += (self.ns(c["name"]) + self.nlist(c["levelParams"]) + self.ed(c["type"]) + self.ns(c["induct"])
                      + u32(c["cidx"]) + u32(c["numParams"]) + u32(c["numFields"]) + bytes([int(c["isUnsafe"])]))
            for r in v["recs"]:
                b += (self.ns(r["name"]) + self.nlist(r["levelParams"]) + self.ed(r["type"]) + self.nlist(r["all"])
                      + u32(r["numParams"]) + u32(r["numIndices"]) + u32(r["numMotives"]) + u32(r["numMinors"])
                      + u32(len(r["rules"])))
                for ru in r["rules"]:
                    b += self.ns(ru["ctor"]) + u32(ru["nfields"]) + self.ed(ru["rhs"])
                b += bytes([int(r["k"]) | int(r["isUnsafe"]) << 1])
        b += u32(len(dd)) + b"".join(dd)
        self._busy.discard(i)
        self._rd[i] = hashlib.sha256(b).digest()
        return self._rd[i]

    def first_name(self, d: dict) -> str:
        return self.dotted(self.decl_names(d)[0])

    def builtin_records(self) -> dict[int, int]:
        """builtin index -> declaring record index, for the builtins this export declares"""
        by_name = {self.dotted(n): n for n in self.names if n}
        return {b: self.declared[by_name[s]] for b, s in enumerate(BUILTINS)
                if s in by_name and by_name[s] in self.declared}


def load(path: Path) -> Pins:
    return Pins([json.loads(x) for x in open(path, encoding="utf-8") if x.strip()])


def safe_record(d: dict) -> bool:
    return not ("def" in d and d["def"]["safety"] != "safe")


def write_table(p: Pins, out: Path, source: str) -> list[str]:
    recs = p.builtin_records()
    rows, report = [], []
    for b, s in enumerate(BUILTINS):
        if b < PINNED and b in recs:
            dg = p.rd(recs[b])
            words = struct.unpack(">8I", dg)
            rows.append("    {1, {" + ", ".join(f"0x{w:08x}u" for w in words) + "}}, /* " + s + " */")
            report.append(f"{s} {dg.hex()}")
        else:
            rows.append("    {0, {0}}, /* " + s + (" (not pinned)" if b >= PINNED else " (absent)") + " */")
    out.write_text(
        "/* lk_pins.h: pinned record digests (pin digest v1, lk_pin.inc) of the constants the kernel\n"
        " * stands in for, from " + source + ".\n"
        " * Generated by `python -m leanify.pins table`; do not edit. */\n"
        "static const struct {\n  u32 on;\n  u32 d[8];\n} pin_tab[NB] = {\n" + "\n".join(rows) + "\n};\n",
        encoding="utf-8")
    return report


def main(argv=None) -> int:
    a = sys.argv[1:] if argv is None else argv
    if len(a) == 2 and a[0] == "digests":
        p = load(Path(a[1]))
        for i, d in enumerate(p.decls):
            if safe_record(d):
                print(i, p.first_name(d), p.rd(i).hex())
        return 0
    if len(a) == 3 and a[0] == "table":
        p = load(Path(a[1]))
        meta = json.loads(open(a[1], encoding="utf-8").readline()).get("meta", {})
        lean = meta.get("lean", {})
        src = f"Lean {lean.get('version', '?')} (githash {lean.get('githash', '?')})"
        for line in write_table(p, Path(a[2]), src):
            print(line)
        return 0
    if len(a) == 3 and a[0] == "compare":
        p = load(Path(a[1]))
        pat = re.compile(r"^(\d+) (\S+) .* pin=([0-9a-f]{64})$")
        n = bad = 0
        for line in open(a[2], encoding="utf-8"):
            m = pat.match(line.strip())
            if not m:
                continue
            i = int(m.group(1))
            if not safe_record(p.decls[i]):
                continue
            n += 1
            if p.rd(i).hex() != m.group(3):
                bad += 1
                if bad <= 5:
                    print(f"mismatch at record {i} {m.group(2)}: kernel {m.group(3)} python {p.rd(i).hex()}")
        print(json.dumps({"compared": n, "mismatches": bad}))
        return 0 if n and not bad else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
