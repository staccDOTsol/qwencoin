"""LKB: export format 3.1.0 (lean4export NDJSON) in the binary framing the resident kernel reads.

    python -m leanify.lkb pack  FILE.ndjson OUT.lkb      NDJSON -> LKB
    python -m leanify.lkb unpack FILE.lkb OUT.ndjson     LKB -> NDJSON (canonical key order)
    python -m leanify.lkb check FILE.ndjson              pack, unpack, and compare every record

LKB is a re-framing, not a new format: every name, level, expression and declaration of the
export keeps its index and every field the 3.1.0 grammar has. ``unpack`` gives back the same
records (``check`` compares them as JSON values, so only whitespace and key order may differ).
The kernel never trusts anything the converter computed: the per-expression metadata words
(loose bound-variable range, level-parameter flag) are recomputed and compared at load, and
every index is bounds- and order-checked (children before parents), so a wrong or hostile LKB is
a reject, never a different term.

Layout (little-endian u32 words; offsets are byte offsets from the start of the file):

    header   16 words: magic 'LKB1', version (2), n_names, n_levels, n_exprs, n_decls,
             off_names, off_levels, off_exprs, off_decls, off_blob, blob_len, total_len,
             off_meta (blob offset of the meta JSON text), reserved, sum32 of the other words
    names    3 words each: kind (0 anonymous, 1 str, 2 num), prefix, payload
             (str: blob offset of {len, bytes}; num: the number, < 2^32)
    levels   4 words each: kind (0 zero, 1 succ, 2 max, 3 imax, 4 param), a, b, structural hash
    exprs    6 words each: w0 = kind | binder_info << 4 | has_lparam << 6 | nondep << 7
             | has_fvar << 8 (always 0 in a file) | lbr << 9, w1..w4 = fields, w5 = structural hash
    decls    n_decls words: blob offsets of the declaration records
    blob     strings {len, bytes, zero pad}, lists {n, items}, nat literals {nlimbs, limbs}, records

The hashes are the kernel's own (fw/lk_core.inc): mix(h, x) = h ^= x; h *= 0x9E3779B1;
h ^= h >> 15; h *= 0x85EBCA77; h ^= h >> 13 (mod 2^32), seeded per kind (0x4C30 + level kind,
0x4530 + expression kind). They ignore binder names, binder info and mdata payloads.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

MAGIC = 0x31424B4C  # 'LKB1'
VERSION = 2
LBR_MAX = 0x7FFFFF
M32 = 0xFFFFFFFF

# expression kinds (w0 & 15)
BVAR, SORT, CONST, APP, LAM, PI, LET, LITNAT, LITSTR, MDATA, PROJ = range(11)
KIND_NAMES = ["bvar", "sort", "const", "app", "lam", "forallE", "letE", "natVal", "strVal", "mdata", "proj"]
BINFO = {"default": 0, "implicit": 1, "strictImplicit": 2, "instImplicit": 3}
BINFO_NAMES = {v: k for k, v in BINFO.items()}

# declaration kinds
D_AXIOM, D_DEF, D_THM, D_OPAQUE, D_QUOT, D_IND = range(6)
HINTS = {"opaque": 0, "abbrev": 1}  # regular: 2 with height
SAFETY = {"safe": 0, "unsafe": 1, "partial": 2}
SAFETY_NAMES = {v: k for k, v in SAFETY.items()}
QUOT_KINDS = {"type": 0, "ctor": 1, "lift": 2, "ind": 3}
QUOT_NAMES = {v: k for k, v in QUOT_KINDS.items()}


class Blob:
    def __init__(self) -> None:
        self.words: list[int] = []
        self.strings: dict[bytes, int] = {}

    def here(self) -> int:
        return 4 * len(self.words)

    def put_bytes(self, b: bytes) -> int:
        if b in self.strings:
            return self.strings[b]
        off = self.here()
        self.words.append(len(b))
        pad = b + bytes((-len(b)) % 4)
        self.words.extend(struct.unpack(f"<{len(pad) // 4}I", pad))
        self.strings[b] = off
        return off

    def put_list(self, xs: list[int]) -> int:
        off = self.here()
        self.words.append(len(xs))
        self.words.extend(xs)
        return off

    def put_nat(self, n: int) -> int:
        limbs = []
        while n:
            limbs.append(n & 0xFFFFFFFF)
            n >>= 32
        return self.put_list(limbs)

    def put_record(self, ws: list[int]) -> int:
        off = self.here()
        self.words.extend(ws)
        return off


def _u(x) -> int:
    x = int(x)
    if not 0 <= x < 1 << 32:
        raise ValueError(f"field out of u32 range: {x}")
    return x


def pack(lines) -> bytes:
    """NDJSON lines (an iterable of str) -> LKB bytes."""
    names: dict[int, tuple] = {0: (0, 0, 0)}
    levels: dict[int, tuple] = {0: (0, 0, 0)}
    exprs: dict[int, tuple] = {}
    decls: list = []
    meta = None
    for ln, line in enumerate(lines):
        line = line.strip()
        if not line:
            continue
        o = json.loads(line)
        rn, rl, re_ = _refs(o)
        if any(x not in names for x in rn) or any(x not in levels for x in rl) or any(x not in exprs for x in re_):
            raise ValueError(f"line {ln}: reference to a record not yet in the stream")
        if "meta" in o:
            if meta is not None:
                raise ValueError("two meta records")
            meta = o["meta"]
        elif "in" in o:
            i = _u(o["in"])
            if i == 0 or i in names:
                raise ValueError(f"line {ln}: bad or duplicate name index {i}")
            if "str" in o:
                names[i] = (1, _u(o["str"]["pre"]), o["str"]["str"])
            elif "num" in o:
                names[i] = (2, _u(o["num"]["pre"]), _u(o["num"]["i"]))
            else:
                raise ValueError(f"line {ln}: unknown name record")
        elif "il" in o:
            i = _u(o["il"])
            if i == 0 or i in levels:
                raise ValueError(f"line {ln}: bad or duplicate level index {i}")
            if "succ" in o:
                levels[i] = (1, _u(o["succ"]), 0)
            elif "max" in o:
                levels[i] = (2, _u(o["max"][0]), _u(o["max"][1]))
            elif "imax" in o:
                levels[i] = (3, _u(o["imax"][0]), _u(o["imax"][1]))
            elif "param" in o:
                levels[i] = (4, _u(o["param"]), 0)
            else:
                raise ValueError(f"line {ln}: unknown level record")
        elif "ie" in o:
            i = _u(o["ie"])
            if i in exprs:
                raise ValueError(f"line {ln}: duplicate expr index {i}")
            exprs[i] = _expr_of(o)
        else:
            decls.append(o)
    if meta is None:
        raise ValueError("no meta record")
    del names[0], levels[0]
    for tab, what, base in ((names, "name", 1), (levels, "level", 1), (exprs, "expr", 0)):
        if sorted(tab) != list(range(base, base + len(tab))):
            raise ValueError(f"{what} indices are not dense")
        # hash-consed: no two records of a kind are equal (children compare by index, which is
        # enough once the children are themselves unique); the kernel's loader checks the same
        seen: dict = {}
        for i in sorted(tab):
            k = _node_key(tab[i])
            if k in seen:
                raise ValueError(f"{what} {i} duplicates {what} {seen[k]}: the export is not hash-consed")
            seen[k] = i
    blob = Blob()
    off_meta = blob.put_bytes(json.dumps(meta, sort_keys=True, separators=(",", ":")).encode())
    name_words = [0, 0, 0]
    for i in range(1, len(names) + 1):
        k, pre, p = names[i]
        name_words += [k, pre, blob.put_bytes(p.encode()) if k == 1 else p]
    level_words = [0, 0, 0, 0]
    for i in range(1, len(levels) + 1):
        level_words += list(levels[i]) + [0]
    expr_words = []
    for i in range(len(exprs)):
        expr_words += _expr_words(exprs[i], blob)
    decl_offs = [_decl_record(d, blob) for d in decls]
    n_names, n_levels, n_exprs = len(names) + 1, len(levels) + 1, len(exprs)
    off_names = 64
    off_levels = off_names + 12 * n_names
    off_exprs = off_levels + 16 * n_levels
    off_decls = off_exprs + 24 * n_exprs
    off_blob = off_decls + 4 * len(decl_offs)
    blob_len = 4 * len(blob.words)
    total = off_blob + blob_len
    hdr = [MAGIC, VERSION, n_names, n_levels, n_exprs, len(decl_offs), off_names, off_levels,
           off_exprs, off_decls, off_blob, blob_len, total, off_meta, 0, 0]
    hdr[15] = sum(hdr[:15]) & 0xFFFFFFFF
    words = hdr + name_words + level_words + expr_words + decl_offs + blob.words
    return struct.pack(f"<{len(words)}I", *words)


def _refs(o) -> tuple[list[int], list[int], list[int]]:
    """The names, levels and expressions a record refers to. The export is a stream: every
    reference is to a record earlier in it (the reference kernels' parsers require this too)."""
    n: list[int] = []
    lv: list[int] = []
    ex: list[int] = []
    if "in" in o:
        n.append((o.get("str") or o.get("num"))["pre"])
    elif "il" in o:
        if "succ" in o:
            lv.append(o["succ"])
        elif "max" in o or "imax" in o:
            lv.extend(o.get("max") or o.get("imax"))
        elif "param" in o:
            n.append(o["param"])
    elif "ie" in o:
        if "sort" in o:
            lv.append(o["sort"])
        elif "const" in o:
            n.append(o["const"]["name"])
            lv.extend(o["const"]["us"])
        elif "app" in o:
            ex += [o["app"]["fn"], o["app"]["arg"]]
        elif "lam" in o or "forallE" in o:
            b = o.get("lam") or o.get("forallE")
            n.append(b["name"])
            ex += [b["type"], b["body"]]
        elif "letE" in o:
            b = o["letE"]
            n.append(b["name"])
            ex += [b["type"], b["value"], b["body"]]
        elif "mdata" in o:
            ex.append(o["mdata"]["expr"])
        elif "proj" in o:
            n.append(o["proj"]["typeName"])
            ex.append(o["proj"]["struct"])
    elif "meta" not in o:
        kind = next(iter(o))
        d = o[kind]
        if kind == "inductive":
            for t in d["types"]:
                n += [t["name"], *t["levelParams"], *t["all"], *t["ctors"]]
                ex.append(t["type"])
            for c in d["ctors"]:
                n += [c["name"], *c["levelParams"], c["induct"]]
                ex.append(c["type"])
            for r in d["recs"]:
                n += [r["name"], *r["levelParams"], *r["all"]]
                ex.append(r["type"])
                for ru in r["rules"]:
                    n.append(ru["ctor"])
                    ex.append(ru["rhs"])
        else:
            n += [d["name"], *d["levelParams"], *d.get("all", [])]
            ex += [d["type"]] + ([d["value"]] if "value" in d else [])
    return n, lv, ex


def _node_key(t: tuple) -> tuple:
    return tuple(tuple(x) if isinstance(x, list) else
                 json.dumps(x, sort_keys=True, separators=(",", ":")) if isinstance(x, dict) else x for x in t)


def _expr_of(o) -> tuple:
    if "bvar" in o:
        return (BVAR, _u(o["bvar"]))
    if "sort" in o:
        return (SORT, _u(o["sort"]))
    if "const" in o:
        return (CONST, _u(o["const"]["name"]), [_u(x) for x in o["const"]["us"]])
    if "app" in o:
        return (APP, _u(o["app"]["fn"]), _u(o["app"]["arg"]))
    if "lam" in o or "forallE" in o:
        k, b = (LAM, o["lam"]) if "lam" in o else (PI, o["forallE"])
        return (k, _u(b["name"]), _u(b["type"]), _u(b["body"]), BINFO[b["binderInfo"]])
    if "letE" in o:
        b = o["letE"]
        return (LET, _u(b["name"]), _u(b["type"]), _u(b["value"]), _u(b["body"]), bool(b["nondep"]))
    if "natVal" in o:
        return (LITNAT, int(o["natVal"]))
    if "strVal" in o:
        return (LITSTR, o["strVal"])
    if "mdata" in o:
        return (MDATA, _u(o["mdata"]["expr"]), o["mdata"]["data"])
    if "proj" in o:
        p = o["proj"]
        return (PROJ, _u(p["typeName"]), _u(p["idx"]), _u(p["struct"]))
    raise ValueError(f"unknown expr record: {sorted(o)}")


def _expr_words(e: tuple, blob: Blob) -> list[int]:
    """The 6 words of an expression. The metadata bits (has_lparam, lbr) and the hash are left 0
    here and filled by fill_meta, which mirrors what the kernel recomputes."""
    return _expr_words5(e, blob) + [0]


def _expr_words5(e: tuple, blob: Blob) -> list[int]:
    k = e[0]
    if k == BVAR:
        return [k, e[1], 0, 0, 0]
    if k == SORT:
        return [k, e[1], 0, 0, 0]
    if k == CONST:
        return [k, e[1], blob.put_list(e[2]), len(e[2]), 0]
    if k == APP:
        return [k, e[1], e[2], 0, 0]
    if k in (LAM, PI):
        return [k | e[4] << 4, e[1], e[2], e[3], 0]
    if k == LET:
        return [k | int(e[5]) << 7, e[1], e[2], e[3], e[4]]
    if k == LITNAT:
        return [k, blob.put_nat(e[1]), 0, 0, 0]
    if k == LITSTR:
        return [k, blob.put_bytes(e[1].encode("utf-8")), 0, 0, 0]
    if k == MDATA:
        return [k, e[1], blob.put_bytes(json.dumps(e[2], sort_keys=True, separators=(",", ":")).encode()), 0, 0]
    if k == PROJ:
        return [k, e[1], e[2], e[3], 0]
    raise AssertionError(k)


def _decl_record(o, blob: Blob) -> int:
    if "axiom" in o:
        d = o["axiom"]
        return blob.put_record([D_AXIOM, _u(d["name"]), blob.put_list([_u(x) for x in d["levelParams"]]),
                                _u(d["type"]), int(bool(d["isUnsafe"]))])
    if "def" in o:
        d = o["def"]
        h = d["hints"]
        hk, hh = (HINTS[h], 0) if isinstance(h, str) else (2, _u(h["regular"]))
        return blob.put_record([D_DEF, _u(d["name"]), blob.put_list([_u(x) for x in d["levelParams"]]),
                                _u(d["type"]), _u(d["value"]), hk, hh, SAFETY[d["safety"]],
                                blob.put_list([_u(x) for x in d["all"]])])
    if "thm" in o:
        d = o["thm"]
        return blob.put_record([D_THM, _u(d["name"]), blob.put_list([_u(x) for x in d["levelParams"]]),
                                _u(d["type"]), _u(d["value"]), blob.put_list([_u(x) for x in d["all"]])])
    if "opaque" in o:
        d = o["opaque"]
        return blob.put_record([D_OPAQUE, _u(d["name"]), blob.put_list([_u(x) for x in d["levelParams"]]),
                                _u(d["type"]), _u(d["value"]), int(bool(d["isUnsafe"])),
                                blob.put_list([_u(x) for x in d["all"]])])
    if "quot" in o:
        d = o["quot"]
        return blob.put_record([D_QUOT, _u(d["name"]), blob.put_list([_u(x) for x in d["levelParams"]]),
                                _u(d["type"]), QUOT_KINDS[d["kind"]]])
    if "inductive" in o:
        d = o["inductive"]
        tys, cts, rcs = d["types"], d["ctors"], d["recs"]
        ws = [D_IND, len(tys), len(cts), len(rcs)]
        for t in tys:
            ws += [_u(t["name"]), blob.put_list([_u(x) for x in t["levelParams"]]), _u(t["type"]),
                   _u(t["numParams"]), _u(t["numIndices"]), blob.put_list([_u(x) for x in t["all"]]),
                   blob.put_list([_u(x) for x in t["ctors"]]), _u(t["numNested"]),
                   int(bool(t["isRec"])) | int(bool(t["isUnsafe"])) << 1 | int(bool(t["isReflexive"])) << 2]
        for c in cts:
            ws += [_u(c["name"]), blob.put_list([_u(x) for x in c["levelParams"]]), _u(c["type"]),
                   _u(c["induct"]), _u(c["cidx"]), _u(c["numParams"]), _u(c["numFields"]),
                   int(bool(c["isUnsafe"]))]
        for r in rcs:
            rules = []
            for ru in r["rules"]:
                rules += [_u(ru["ctor"]), _u(ru["nfields"]), _u(ru["rhs"])]
            ws += [_u(r["name"]), blob.put_list([_u(x) for x in r["levelParams"]]), _u(r["type"]),
                   blob.put_list([_u(x) for x in r["all"]]), _u(r["numParams"]), _u(r["numIndices"]),
                   _u(r["numMotives"]), _u(r["numMinors"]), blob.put_list(rules),
                   int(bool(r["k"])) | int(bool(r["isUnsafe"])) << 1]
        return blob.put_record(ws)
    raise ValueError(f"unknown declaration record: {sorted(o)}")


# --------------------------------------------------------------------------- metadata


def _mix(h: int, x: int) -> int:
    h ^= x
    h = (h * 0x9E3779B1) & M32
    h ^= h >> 15
    h = (h * 0x85EBCA77) & M32
    h ^= h >> 13
    return h


def fill_meta(data: bytes) -> bytes:
    """Fill every level's hash and every expression's metadata bits and hash, exactly as the kernel
    recomputes them at load (fw/lk_load.inc)."""
    w = list(struct.unpack(f"<{len(data) // 4}I", data))
    n_levels, n_exprs = w[3], w[4]
    ol, oe, ob = w[7] // 4, w[8] // 4, w[10] // 4
    lp = [False] * n_levels
    lh = [0] * n_levels
    for i in range(n_levels):
        p = ol + 4 * i
        k, a, b = w[p], w[p + 1], w[p + 2]
        if k == 0:
            h = _mix(0x4C30, 0)
        elif k == 1:
            h, lp[i] = _mix(0x4C31, lh[a]), lp[a]
        elif k == 4:
            h, lp[i] = _mix(0x4C34, a), True
        else:
            h, lp[i] = _mix(_mix(0x4C30 + k, lh[a]), lh[b]), lp[a] or lp[b]
        lh[i] = w[p + 3] = h
    m0 = [0] * n_exprs
    eh = [0] * n_exprs
    for i in range(n_exprs):
        p = oe + 6 * i
        w0 = w[p]
        k = w0 & 15
        f = w[p + 1: p + 5]
        if k == BVAR:
            if f[0] >= LBR_MAX - 1:
                raise ValueError("bound variable index too large")
            m, h = k | (f[0] + 1) << 9, _mix(0x4530, f[0])
        elif k == SORT:
            m, h = k | lp[f[0]] << 6, _mix(0x4531, lh[f[0]])
        elif k == CONST:
            q = ob + f[1] // 4
            h, hl = _mix(0x4532, f[0]), False
            for x in w[q + 1: q + 1 + w[q]]:
                h, hl = _mix(h, lh[x]), hl or lp[x]
            m = k | hl << 6
        elif k == APP:
            a, b = m0[f[0]], m0[f[1]]
            m = k | ((a | b) & 0x40) | max(a >> 9, b >> 9) << 9
            h = _mix(_mix(0x4533, eh[f[0]]), eh[f[1]])
        elif k in (LAM, PI):
            t, b = m0[f[1]], m0[f[2]]
            m = k | (w0 & 0x30) | ((t | b) & 0x40) | max(t >> 9, max((b >> 9) - 1, 0)) << 9
            h = _mix(_mix(0x4530 + k, eh[f[1]]), eh[f[2]])
        elif k == LET:
            t, v, b = m0[f[1]], m0[f[2]], m0[f[3]]
            m = k | ((t | v | b) & 0x40) | (w0 & 0x80) | max(t >> 9, v >> 9, max((b >> 9) - 1, 0)) << 9
            h = _mix(_mix(_mix(0x4536, eh[f[1]]), eh[f[2]]), eh[f[3]])
        elif k == LITNAT:
            q = ob + f[0] // 4
            h = _mix(0x4537, w[q])
            for x in w[q + 1: q + 1 + w[q]]:
                h = _mix(h, x)
            m = k
        elif k == LITSTR:
            q = ob + f[0] // 4
            n = w[q]
            h = _mix(0x4538, n)
            for j in range((n + 3) // 4):
                x, rem = w[q + 1 + j], n - 4 * j
                if rem < 4:
                    x &= (1 << (8 * rem)) - 1
                h = _mix(h, x)
            m = k
        elif k == MDATA:
            m, h = (m0[f[0]] & ~0xBF & M32) | k, _mix(0x4539, eh[f[0]])
        else:  # PROJ
            m, h = (m0[f[2]] & ~0xBF & M32) | k, _mix(_mix(_mix(0x453A, f[0]), f[1]), eh[f[2]])
        if m >> 9 >= LBR_MAX:
            raise ValueError("loose bound variable range too large")
        w[p], w[p + 5] = m0[i], eh[i] = m, h
    return struct.pack(f"<{len(w)}I", *w)


def pack_file(src: Path) -> bytes:
    with open(src, encoding="utf-8") as f:
        return fill_meta(pack(f))


# --------------------------------------------------------------------------- unpack


def unpack(data: bytes) -> list[dict]:
    """LKB -> the export's records (as JSON values), in LKB order: meta, names, levels, exprs, decls."""
    w = struct.unpack(f"<{len(data) // 4}I", data)
    if w[0] != MAGIC or w[1] != VERSION:
        raise ValueError(f"not LKB version {VERSION}")
    n_names, n_levels, n_exprs, n_decls = w[2:6]
    on, ol, oe, od, ob = (x // 4 for x in w[6:11])

    def bstr(off):
        p = ob + off // 4
        n = w[p]
        return bytes(data[4 * (p + 1): 4 * (p + 1) + n])

    def blist(off):
        p = ob + off // 4
        return list(w[p + 1: p + 1 + w[p]])

    out = [{"meta": json.loads(bstr(w[13]))}]
    for i in range(1, n_names):
        k, pre, p = w[on + 3 * i: on + 3 * i + 3]
        out.append({"in": i, "str": {"pre": pre, "str": bstr(p).decode()}} if k == 1
                   else {"in": i, "num": {"pre": pre, "i": p}})
    for i in range(1, n_levels):
        k, a, b = w[ol + 4 * i: ol + 4 * i + 3]
        out.append({"il": i, ["", "succ", "max", "imax", "param"][k]: a if k in (1, 4) else [a, b]})
    for i in range(n_exprs):
        p = oe + 6 * i
        k, f = w[p] & 15, w[p + 1: p + 5]
        bi = BINFO_NAMES[(w[p] >> 4) & 3]
        if k == BVAR:
            r = {"bvar": f[0]}
        elif k == SORT:
            r = {"sort": f[0]}
        elif k == CONST:
            r = {"const": {"name": f[0], "us": blist(f[1])}}
        elif k == APP:
            r = {"app": {"fn": f[0], "arg": f[1]}}
        elif k in (LAM, PI):
            r = {KIND_NAMES[k]: {"name": f[0], "type": f[1], "body": f[2], "binderInfo": bi}}
        elif k == LET:
            r = {"letE": {"name": f[0], "type": f[1], "value": f[2], "body": f[3], "nondep": bool(w[p] >> 7 & 1)}}
        elif k == LITNAT:
            r = {"natVal": str(sum(x << (32 * j) for j, x in enumerate(blist(f[0]))))}
        elif k == LITSTR:
            r = {"strVal": bstr(f[0]).decode("utf-8")}
        elif k == MDATA:
            r = {"mdata": {"expr": f[0], "data": json.loads(bstr(f[1]))}}
        else:
            r = {"proj": {"typeName": f[0], "idx": f[1], "struct": f[2]}}
        r["ie"] = i
        out.append(r)
    for j in range(n_decls):
        p = ob + w[od + j] // 4
        k = w[p]
        if k == D_AXIOM:
            out.append({"axiom": {"name": w[p + 1], "levelParams": blist(w[p + 2]), "type": w[p + 3],
                                  "isUnsafe": bool(w[p + 4])}})
        elif k == D_DEF:
            hk, hh = w[p + 5], w[p + 6]
            hints = {"regular": hh} if hk == 2 else ("opaque" if hk == 0 else "abbrev")
            out.append({"def": {"name": w[p + 1], "levelParams": blist(w[p + 2]), "type": w[p + 3],
                                "value": w[p + 4], "hints": hints, "safety": SAFETY_NAMES[w[p + 7]],
                                "all": blist(w[p + 8])}})
        elif k == D_THM:
            out.append({"thm": {"name": w[p + 1], "levelParams": blist(w[p + 2]), "type": w[p + 3],
                                "value": w[p + 4], "all": blist(w[p + 5])}})
        elif k == D_OPAQUE:
            out.append({"opaque": {"name": w[p + 1], "levelParams": blist(w[p + 2]), "type": w[p + 3],
                                   "value": w[p + 4], "isUnsafe": bool(w[p + 5]), "all": blist(w[p + 6])}})
        elif k == D_QUOT:
            out.append({"quot": {"name": w[p + 1], "levelParams": blist(w[p + 2]), "type": w[p + 3],
                                 "kind": QUOT_NAMES[w[p + 4]]}})
        elif k == D_IND:
            nt, nc, nr = w[p + 1: p + 4]
            q = p + 4
            types, ctors, recs = [], [], []
            for _ in range(nt):
                f = w[q: q + 9]
                types.append({"name": f[0], "levelParams": blist(f[1]), "type": f[2], "numParams": f[3],
                              "numIndices": f[4], "all": blist(f[5]), "ctors": blist(f[6]),
                              "numNested": f[7], "isRec": bool(f[8] & 1), "isUnsafe": bool(f[8] & 2),
                              "isReflexive": bool(f[8] & 4)})
                q += 9
            for _ in range(nc):
                f = w[q: q + 8]
                ctors.append({"name": f[0], "levelParams": blist(f[1]), "type": f[2], "induct": f[3],
                              "cidx": f[4], "numParams": f[5], "numFields": f[6], "isUnsafe": bool(f[7])})
                q += 8
            for _ in range(nr):
                f = w[q: q + 10]
                rl = blist(f[8])
                rules = [{"ctor": rl[3 * i], "nfields": rl[3 * i + 1], "rhs": rl[3 * i + 2]}
                         for i in range(len(rl) // 3)]
                recs.append({"name": f[0], "levelParams": blist(f[1]), "type": f[2], "all": blist(f[3]),
                             "numParams": f[4], "numIndices": f[5], "numMotives": f[6], "numMinors": f[7],
                             "rules": rules, "k": bool(f[9] & 1), "isUnsafe": bool(f[9] & 2)})
                q += 10
            out.append({"inductive": {"types": types, "ctors": ctors, "recs": recs}})
        else:
            raise ValueError(f"bad declaration kind {k}")
    return out


def check(src: Path) -> dict:
    """Pack, unpack and compare every record with the source (as JSON values)."""
    data = pack_file(src)
    back = unpack(data)
    orig = [json.loads(x) for x in open(src, encoding="utf-8") if x.strip()]

    def key(o):
        if "meta" in o:
            return (0, 0)
        if "in" in o:
            return (1, o["in"])
        if "il" in o:
            return (2, o["il"])
        if "ie" in o:
            return (3, o["ie"])
        return (4, 0)

    prims = sorted((o for o in orig if key(o)[0] < 4), key=key)
    decls = [o for o in orig if key(o)[0] == 4]
    ok = prims + decls == back
    return {"records": len(orig), "lkb_bytes": len(data), "lossless": ok}


def main(argv=None) -> int:
    a = sys.argv[1:] if argv is None else argv
    if len(a) == 3 and a[0] == "pack":
        Path(a[2]).write_bytes(pack_file(Path(a[1])))
        return 0
    if len(a) == 3 and a[0] == "unpack":
        with open(a[2], "w", encoding="utf-8") as f:
            for r in unpack(Path(a[1]).read_bytes()):
                f.write(json.dumps(r, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n")
        return 0
    if len(a) == 2 and a[0] == "check":
        r = check(Path(a[1]))
        print(json.dumps(r))
        return 0 if r["lossless"] else 1
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
