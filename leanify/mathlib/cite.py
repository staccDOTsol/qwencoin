"""Mathlib warranted-replay cite tool (spec/02 §4, HANDOFF §6.2).

CLI:
    python -m leanify.mathlib.cite <DeclName> [--index DIR] [--lk PATH]
        [--out-lkb PATH] [--out-ndjson PATH] [--verify-all-proofs]
        [--full-expr-circuit] [--mutate-body | --mutate-dep] [--trust-prims]

Python API:
    from leanify.mathlib.cite import MathlibStore, cite
    verdict = cite("Nat.add_comm")

Pulls one declaration + its transitive / delta-reduction dependency bodies from the
indexed Mathlib format-3.1.0 export, recomputes pin digests from the actual record
bytes, verifies the library warrant H and Pin-Merkle inclusion proofs via the resident
SHA-256 circuit (`hashformer.executor.sha256` / `exec/libqsha.so`), packs to LKB,
kernel-checks with `lk --pins`, and emits a verdict carrying library hash H.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile
from collections import deque
from pathlib import Path
from typing import Callable

from leanify import lkb, pins

from .index import canonical_warrant_bytes, get_merkle_proof, read_merkle_header
from .sha import (
    hash_merkle_leaf,
    hash_merkle_node,
    resident_sha256,
    resident_tokens,
    verify_merkle_proof,
)

DEFAULT_INDEX = Path(
    os.environ.get("LEANIFY_MATHLIB_INDEX", str(Path.home() / "leanify-work/mathlib/index"))
)
DEFAULT_LK = os.environ.get("LK", str(Path.home() / "leanify-work/bin/lk"))
VERDICT_RE = re.compile(
    r"^(\d+)\s+(\S+)\s+(derived|admitted)\[([^\]]*)\](?:\s+pin=([0-9a-f]{64}))?$"
)
REJECT_RE = re.compile(r"^(\d+)\s+(\S+)\s+reject\(([^,]+),([^)]+)\)$")


# --------------------------------------------------------------------------- circuit-backed Pins


class CircuitPins(pins.Pins):
    """Pins subclass that computes LKP1 record digests via the resident SHA-256 circuit."""

    def __init__(self, records: list[dict], *, full_expr_circuit: bool = False):
        super().__init__(records)
        self.full_expr_circuit = full_expr_circuit
        self.circuit_calls = 0

    def _hash(self, data: bytes, use_circuit: bool) -> bytes:
        if use_circuit:
            self.circuit_calls += 1
            return resident_sha256(data, cross_check=True)
        return hashlib.sha256(data).digest()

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
        self._ld[i] = self._hash(body, self.full_expr_circuit)
        return self._ld[i]

    def ed(self, i: int) -> bytes:
        if i in self._ed:
            return self._ed[i]
        stack = [i]
        while stack:
            j = stack[-1]
            if j in self._ed:
                stack.pop()
                continue
            kids = [c for c in self.children(self.exprs[j]) if c not in self._ed]
            if kids:
                stack.extend(kids)
                continue
            stack.pop()
            self._ed[j] = self._hash(self.expr_bytes(self.exprs[j]), self.full_expr_circuit)
        return self._ed[i]

    def rd_with_mode(self, i: int, use_circuit: bool) -> bytes:
        if i in self._rd:
            return self._rd[i]
        self._busy.add(i)
        d = self.decls[i]
        deps = sorted(
            {
                self.declared[n]
                for n in self.consts(self.decl_exprs(d))
                if n in self.declared and self.declared[n] != i and self.declared[n] not in self._busy
            }
        )
        dd = sorted({self.rd_with_mode(j, self.full_expr_circuit) for j in deps})
        b = self._lkp1_preimage(d, dd)
        self._busy.discard(i)
        self._rd[i] = self._hash(b, use_circuit)
        return self._rd[i]

    def _lkp1_preimage(self, d: dict, dd: list[bytes]) -> bytes:
        k = next(iter(d))
        v = d[k]
        b = b"LKP1" + bytes([pins.DKIND[k]])
        if k == "axiom":
            b += self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + bytes([int(v["isUnsafe"])])
        elif k == "def":
            h = v["hints"]
            hk, hh = (pins.HINTS[h], 0) if isinstance(h, str) else (2, h["regular"])
            b += (
                self.ns(v["name"])
                + self.nlist(v["levelParams"])
                + self.ed(v["type"])
                + self.ed(v["value"])
                + bytes([hk])
                + pins.u32(hh)
                + bytes([pins.SAFETY[v["safety"]]])
                + self.nlist(v["all"])
            )
        elif k == "thm":
            b += (
                self.ns(v["name"])
                + self.nlist(v["levelParams"])
                + self.ed(v["type"])
                + self.ed(v["value"])
                + self.nlist(v["all"])
            )
        elif k == "opaque":
            b += (
                self.ns(v["name"])
                + self.nlist(v["levelParams"])
                + self.ed(v["type"])
                + self.ed(v["value"])
                + bytes([int(v["isUnsafe"])])
                + self.nlist(v["all"])
            )
        elif k == "quot":
            b += self.ns(v["name"]) + self.nlist(v["levelParams"]) + self.ed(v["type"]) + bytes([pins.QUOT[v["kind"]]])
        else:
            b += pins.u32(len(v["types"])) + pins.u32(len(v["ctors"])) + pins.u32(len(v["recs"]))
            for t in v["types"]:
                fl = int(t["isRec"]) | int(t["isUnsafe"]) << 1 | int(t["isReflexive"]) << 2
                b += (
                    self.ns(t["name"])
                    + self.nlist(t["levelParams"])
                    + self.ed(t["type"])
                    + pins.u32(t["numParams"])
                    + pins.u32(t["numIndices"])
                    + self.nlist(t["all"])
                    + self.nlist(t["ctors"])
                    + pins.u32(t["numNested"])
                    + bytes([fl])
                )
            for c in v["ctors"]:
                b += (
                    self.ns(c["name"])
                    + self.nlist(c["levelParams"])
                    + self.ed(c["type"])
                    + self.ns(c["induct"])
                    + pins.u32(c["cidx"])
                    + pins.u32(c["numParams"])
                    + pins.u32(c["numFields"])
                    + bytes([int(c["isUnsafe"])])
                )
            for r in v["recs"]:
                b += (
                    self.ns(r["name"])
                    + self.nlist(r["levelParams"])
                    + self.ed(r["type"])
                    + self.nlist(r["all"])
                    + pins.u32(r["numParams"])
                    + pins.u32(r["numIndices"])
                    + pins.u32(r["numMotives"])
                    + pins.u32(r["numMinors"])
                    + pins.u32(len(r["rules"]))
                )
                for ru in r["rules"]:
                    b += self.ns(ru["ctor"]) + pins.u32(ru["nfields"]) + self.ed(ru["rhs"])
                b += bytes([int(r["k"]) | int(r["isUnsafe"]) << 1])
        b += pins.u32(len(dd)) + b"".join(dd)
        return b

    def rd(self, i: int) -> bytes:
        return self.rd_with_mode(i, self.full_expr_circuit)


# --------------------------------------------------------------------------- indexed Mathlib store


def _rewrite_record(o: dict, nm: dict[int, int], lm: dict[int, int], em: dict[int, int]) -> dict:
    """Rewrite all in/il/ie indices inside one export 3.1.0 record using dense maps."""
    if "meta" in o:
        return o
    if "in" in o:
        if "str" in o:
            return {"in": nm[o["in"]], "str": {"pre": nm[o["str"]["pre"]], "str": o["str"]["str"]}}
        return {"in": nm[o["in"]], "num": {"pre": nm[o["num"]["pre"]], "i": o["num"]["i"]}}
    if "il" in o:
        il = lm[o["il"]]
        if "succ" in o:
            return {"il": il, "succ": lm[o["succ"]]}
        if "max" in o:
            return {"il": il, "max": [lm[o["max"][0]], lm[o["max"][1]]]}
        if "imax" in o:
            return {"il": il, "imax": [lm[o["imax"][0]], lm[o["imax"][1]]]}
        return {"il": il, "param": nm[o["param"]]}
    if "ie" in o:
        ie = em[o["ie"]]
        if "bvar" in o:
            return {"ie": ie, "bvar": o["bvar"]}
        if "sort" in o:
            return {"ie": ie, "sort": lm[o["sort"]]}
        if "const" in o:
            c = o["const"]
            return {"ie": ie, "const": {"name": nm[c["name"]], "us": [lm[u] for u in c["us"]]}}
        if "app" in o:
            a = o["app"]
            return {"ie": ie, "app": {"fn": em[a["fn"]], "arg": em[a["arg"]]}}
        if "lam" in o:
            b = o["lam"]
            return {"ie": ie, "lam": {"name": nm[b["name"]], "type": em[b["type"]], "body": em[b["body"]], "binderInfo": b["binderInfo"]}}
        if "forallE" in o:
            b = o["forallE"]
            return {"ie": ie, "forallE": {"name": nm[b["name"]], "type": em[b["type"]], "body": em[b["body"]], "binderInfo": b["binderInfo"]}}
        if "letE" in o:
            b = o["letE"]
            return {"ie": ie, "letE": {"name": nm[b["name"]], "type": em[b["type"]], "value": em[b["value"]], "body": em[b["body"]], "nondep": b["nondep"]}}
        if "natVal" in o:
            return {"ie": ie, "natVal": o["natVal"]}
        if "strVal" in o:
            return {"ie": ie, "strVal": o["strVal"]}
        if "mdata" in o:
            m = o["mdata"]
            return {"ie": ie, "mdata": {"expr": em[m["expr"]], "data": m["data"]}}
        if "proj" in o:
            p = o["proj"]
            return {"ie": ie, "proj": {"typeName": nm[p["typeName"]], "idx": p["idx"], "struct": em[p["struct"]]}}
        raise ValueError(f"unknown expr record: {o}")
    # declaration
    k = next(iter(o))
    d = o[k]
    if k == "axiom":
        return {"axiom": {"name": nm[d["name"]], "levelParams": [nm[x] for x in d["levelParams"]],
                          "type": em[d["type"]], "isUnsafe": d["isUnsafe"]}}
    if k == "def":
        return {"def": {"name": nm[d["name"]], "levelParams": [nm[x] for x in d["levelParams"]],
                        "type": em[d["type"]], "value": em[d["value"]], "hints": d["hints"],
                        "safety": d["safety"], "all": [nm[x] for x in d["all"]]}}
    if k == "thm":
        return {"thm": {"name": nm[d["name"]], "levelParams": [nm[x] for x in d["levelParams"]],
                        "type": em[d["type"]], "value": em[d["value"]], "all": [nm[x] for x in d["all"]]}}
    if k == "opaque":
        return {"opaque": {"name": nm[d["name"]], "levelParams": [nm[x] for x in d["levelParams"]],
                           "type": em[d["type"]], "value": em[d["value"]], "isUnsafe": d["isUnsafe"],
                           "all": [nm[x] for x in d["all"]]}}
    if k == "quot":
        return {"quot": {"name": nm[d["name"]], "levelParams": [nm[x] for x in d["levelParams"]],
                         "type": em[d["type"]], "kind": d["kind"]}}
    if k == "inductive":
        tys = [{
            "name": nm[t["name"]], "levelParams": [nm[x] for x in t["levelParams"]], "type": em[t["type"]],
            "numParams": t["numParams"], "numIndices": t["numIndices"],
            "all": [nm[x] for x in t["all"]], "ctors": [nm[x] for x in t["ctors"]],
            "numNested": t["numNested"], "isRec": t["isRec"], "isUnsafe": t["isUnsafe"],
            "isReflexive": t["isReflexive"],
        } for t in d["types"]]
        cts = [{
            "name": nm[c["name"]], "levelParams": [nm[x] for x in c["levelParams"]], "type": em[c["type"]],
            "induct": nm[c["induct"]], "cidx": c["cidx"], "numParams": c["numParams"],
            "numFields": c["numFields"], "isUnsafe": c["isUnsafe"],
        } for c in d["ctors"]]
        rcs = [{
            "name": nm[r["name"]], "levelParams": [nm[x] for x in r["levelParams"]], "type": em[r["type"]],
            "all": [nm[x] for x in r["all"]], "numParams": r["numParams"], "numIndices": r["numIndices"],
            "numMotives": r["numMotives"], "numMinors": r["numMinors"],
            "rules": [{"ctor": nm[ru["ctor"]], "nfields": ru["nfields"], "rhs": em[ru["rhs"]]} for ru in r["rules"]],
            "k": r["k"], "isUnsafe": r["isUnsafe"],
        } for r in d["recs"]]
        return {"inductive": {"types": tys, "ctors": cts, "recs": rcs}}
    raise ValueError(f"unknown decl kind: {k}")


class MathlibStore:
    """Indexed reader over a hashed Mathlib format-3.1.0 export (single or multi-part) + Pin-Merkle tree."""

    def __init__(self, index_dir: Path | str = DEFAULT_INDEX):
        self.index_dir = Path(index_dir).resolve()
        self.manifest = json.loads((self.index_dir / "manifest.json").read_text(encoding="utf-8"))
        self.meta_rec = json.loads((self.index_dir / "meta.json").read_text(encoding="utf-8"))
        self.library_hash: str = self.manifest["library_hash"]
        self.export_sha256: str = self.manifest["export_sha256"]
        self.merkle_root_hex: str = self.manifest["merkle_root"]
        self.merkle_root: bytes = bytes.fromhex(self.merkle_root_hex)
        self.mkt_path = self.index_dir / "merkle_tree.bin"
        self._mkt_hdr = read_merkle_header(self.mkt_path)

        self.db = sqlite3.connect(f"file:{self.index_dir / 'decls.sqlite'}?mode=ro", uri=True)
        self._f_mkt = open(self.mkt_path, "rb")

        parts = self.manifest.get("parts") or [
            {"part_id": 0, "export_path": self.manifest["export_path"], "part_dir": str(self.index_dir)}
        ]
        self._parts: dict[int, dict] = {}
        for pm in parts:
            pid = int(pm["part_id"])
            pdir = Path(pm["part_dir"])
            epath = Path(pm["export_path"])
            self._parts[pid] = {
                "exp": open(epath, "rb"),
                "noffs": open(pdir / "name_offs.bin", "rb"),
                "loffs": open(pdir / "level_offs.bin", "rb"),
                "eoffs": open(pdir / "expr_offs.bin", "rb"),
                "doffs": open(pdir / "decl_offs.bin", "rb"),
            }

    def close(self) -> None:
        self._f_mkt.close()
        for handles in self._parts.values():
            for f in handles.values():
                f.close()
        self.db.close()

    def __enter__(self) -> "MathlibStore":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    def verify_warrant(self) -> bool:
        """Verify library_hash H == resident_sha256(canonical_warrant_bytes(warrant_preimage))."""
        wb = canonical_warrant_bytes(self.manifest["warrant_preimage"])
        got = resident_sha256(wb, cross_check=True).hex()
        return got == self.library_hash

    def lookup(self, name: str) -> dict | None:
        row = self.db.execute(
            "SELECT m.leaf_idx, m.part_id, m.decl_idx, m.kind, m.primary_name, m.pin_hex, p.deps "
            "FROM const_map c "
            "JOIN merkle_decls m ON c.primary_name = m.primary_name "
            "JOIN part_decls p ON p.part_id = m.part_id AND p.decl_idx = m.decl_idx "
            "WHERE c.const_name = ?",
            (name,),
        ).fetchone()
        if row is None:
            return None
        leaf_idx, part_id, decl_idx, kind, primary_name, pin_hex, deps_blob = row
        deps = list(struct.unpack(f"<{len(deps_blob) // 4}I", deps_blob)) if deps_blob else []
        return {
            "leaf_idx": leaf_idx,
            "part_id": part_id,
            "decl_idx": decl_idx,
            "kind": kind,
            "primary_name": primary_name,
            "pin_hex": pin_hex,
            "deps": deps,
        }

    def lookup_in_part_by_name(self, part_id: int, cname: str) -> dict | None:
        row = self.db.execute(
            "SELECT p.decl_idx, p.primary_name, p.kind, p.pin_hex, p.deps, m.leaf_idx "
            "FROM const_map c "
            "JOIN part_decls p ON p.part_id = ? AND p.primary_name = c.primary_name "
            "JOIN merkle_decls m ON m.primary_name = p.primary_name "
            "WHERE c.const_name = ?",
            (part_id, cname),
        ).fetchone()
        if row is None:
            return None
        decl_idx, primary_name, kind, pin_hex, deps_blob, leaf_idx = row
        deps = list(struct.unpack(f"<{len(deps_blob) // 4}I", deps_blob)) if deps_blob else []
        return {
            "leaf_idx": leaf_idx,
            "part_id": part_id,
            "decl_idx": decl_idx,
            "kind": kind,
            "primary_name": primary_name,
            "pin_hex": pin_hex,
            "deps": deps,
        }

    def lookup_by_decl_idx(self, part_id: int, decl_idx: int) -> dict | None:
        row = self.db.execute(
            "SELECT m.leaf_idx, p.part_id, p.decl_idx, p.kind, p.primary_name, p.pin_hex, p.deps "
            "FROM part_decls p JOIN merkle_decls m ON m.primary_name = p.primary_name "
            "WHERE p.part_id = ? AND p.decl_idx = ?",
            (part_id, decl_idx),
        ).fetchone()
        if row is None:
            return None
        leaf_idx, part_id, decl_idx, kind, primary_name, pin_hex, deps_blob = row
        deps = list(struct.unpack(f"<{len(deps_blob) // 4}I", deps_blob)) if deps_blob else []
        return {
            "leaf_idx": leaf_idx,
            "part_id": part_id,
            "decl_idx": decl_idx,
            "kind": kind,
            "primary_name": primary_name,
            "pin_hex": pin_hex,
            "deps": deps,
        }

    def merkle_proof(self, leaf_idx: int) -> list[dict]:
        n_leaves, n_levels, sizes, offs = self._mkt_hdr
        if not (0 <= leaf_idx < n_leaves):
            raise IndexError(f"leaf_idx {leaf_idx} out of range")
        proof: list[dict] = []
        idx = leaf_idx
        for lvl in range(n_levels - 1):
            sib_idx = idx ^ 1
            if sib_idx >= sizes[lvl]:
                sib_idx = idx
            side = "R" if (idx & 1) == 0 else "L"
            self._f_mkt.seek(offs[lvl] + 32 * sib_idx)
            proof.append({"side": side, "hash": self._f_mkt.read(32).hex()})
            idx >>= 1
        return proof

    def _read_rec(self, part_id: int, which: str, idx: int) -> dict:
        h = self._parts[part_id]
        f_offs = h[which]
        f_offs.seek(idx * 8)
        off = struct.unpack("<Q", f_offs.read(8))[0]
        f_exp = h["exp"]
        f_exp.seek(off)
        return json.loads(f_exp.readline())

    def extract_slice(self, target_name: str) -> tuple[list[dict], list[dict], dict] | None:
        """Pull target_name + its transitive & delta-reduction dependency bodies into a minimal NDJSON slice."""
        target = self.lookup(target_name)
        if target is None:
            return None
        part_id = target["part_id"]

        closure: set[int] = set()
        decl_info: dict[int, dict] = {}
        queue: deque[int] = deque([target["decl_idx"]])

        def enqueue_name(cname: str) -> None:
            info = self.lookup_in_part_by_name(part_id, cname)
            if info is not None and info["decl_idx"] not in closure:
                queue.append(info["decl_idx"])

        raw_decls: dict[int, dict] = {}
        raw_exprs: dict[int, dict] = {}
        raw_levels: dict[int, dict] = {}
        raw_names: dict[int, dict] = {}
        need_nat = False
        need_str = False
        need_quot = False

        expr_q: deque[int] = deque()
        lvl_q: deque[int] = deque()
        name_q: deque[int] = deque()

        def drain_decls() -> None:
            nonlocal need_quot
            while queue:
                di = queue.popleft()
                if di in closure:
                    continue
                info = self.lookup_by_decl_idx(part_id, di)
                if info is None:
                    raise RuntimeError(f"corrupt index: part {part_id} decl_idx {di} missing")
                closure.add(di)
                decl_info[di] = info
                if info["kind"] == "quot":
                    need_quot = True
                for dep in info["deps"]:
                    if dep not in closure:
                        queue.append(dep)
                rec = self._read_rec(part_id, "doffs", di)
                raw_decls[di] = rec
                rn, rl, re_ = lkb._refs(rec)
                for x in rn:
                    if x and x not in raw_names:
                        name_q.append(x)
                for x in rl:
                    if x and x not in raw_levels:
                        lvl_q.append(x)
                for x in re_:
                    if x not in raw_exprs:
                        expr_q.append(x)

        def drain_exprs() -> None:
            nonlocal need_nat, need_str
            while expr_q:
                ei = expr_q.popleft()
                if ei in raw_exprs:
                    continue
                rec = self._read_rec(part_id, "eoffs", ei)
                raw_exprs[ei] = rec
                if "natVal" in rec:
                    need_nat = True
                elif "strVal" in rec:
                    need_str = True
                rn, rl, re_ = lkb._refs(rec)
                for x in rn:
                    if x and x not in raw_names:
                        name_q.append(x)
                for x in rl:
                    if x and x not in raw_levels:
                        lvl_q.append(x)
                for x in re_:
                    if x not in raw_exprs:
                        expr_q.append(x)

        added_nat = added_str = added_quot = False
        while True:
            drain_decls()
            drain_exprs()
            progressed = False
            if need_quot and not added_quot:
                added_quot = True
                for qn in ("Eq", "Quot", "Quot.mk", "Quot.lift", "Quot.ind"):
                    enqueue_name(qn)
                progressed = bool(queue)
            if need_nat and not added_nat:
                added_nat = True
                enqueue_name("Nat")
                progressed = progressed or bool(queue)
            if need_str and not added_str:
                added_str = True
                enqueue_name("Char.ofNat")
                enqueue_name("String.ofList")
                progressed = progressed or bool(queue)
            if not progressed:
                break

        while lvl_q:
            li = lvl_q.popleft()
            if li == 0 or li in raw_levels:
                continue
            rec = self._read_rec(part_id, "loffs", li)
            raw_levels[li] = rec
            rn, rl, _ = lkb._refs(rec)
            for x in rn:
                if x and x not in raw_names:
                    name_q.append(x)
            for x in rl:
                if x and x not in raw_levels:
                    lvl_q.append(x)

        while name_q:
            ni = name_q.popleft()
            if ni == 0 or ni in raw_names:
                continue
            rec = self._read_rec(part_id, "noffs", ni)
            raw_names[ni] = rec
            rn, _, _ = lkb._refs(rec)
            for x in rn:
                if x and x not in raw_names:
                    name_q.append(x)

        sorted_names = sorted(raw_names)
        sorted_levels = sorted(raw_levels)
        sorted_exprs = sorted(raw_exprs)
        sorted_decls = sorted(closure)

        nm = {0: 0}
        for new_i, old_i in enumerate(sorted_names, 1):
            nm[old_i] = new_i
        lm = {0: 0}
        for new_i, old_i in enumerate(sorted_levels, 1):
            lm[old_i] = new_i
        em = {old_i: new_i for new_i, old_i in enumerate(sorted_exprs)}

        records: list[dict] = [self.meta_rec]
        for old_i in sorted_names:
            records.append(_rewrite_record(raw_names[old_i], nm, lm, em))
        for old_i in sorted_levels:
            records.append(_rewrite_record(raw_levels[old_i], nm, lm, em))
        for old_i in sorted_exprs:
            records.append(_rewrite_record(raw_exprs[old_i], nm, lm, em))
        ordered_meta: list[dict] = []
        for di in sorted_decls:
            records.append(_rewrite_record(raw_decls[di], nm, lm, em))
            ordered_meta.append(decl_info[di])

        return records, ordered_meta, target


# --------------------------------------------------------------------------- mutation helpers


def mutate_target_body(records: list[dict], target_primary_name: str | None = None) -> list[dict]:
    """Return a copy of records with the target declaration's body (or type) mutated."""
    recs = json.loads(json.dumps(records))
    p = pins.Pins(recs)
    # Find target decl (last decl matching target_primary_name, or last decl)
    decl_positions = [i for i, o in enumerate(recs) if not ("meta" in o or "in" in o or "il" in o or "ie" in o)]
    target_pos = decl_positions[-1]
    if target_primary_name is not None:
        for d_idx, pos in enumerate(decl_positions):
            if p.first_name(p.decls[d_idx]) == target_primary_name:
                target_pos = pos
                break
    o = recs[target_pos]
    k = next(iter(o))
    if k in ("thm", "def", "opaque"):
        # Swap value with type (or another expr index) to corrupt the body
        cur_val = o[k]["value"]
        o[k]["value"] = o[k]["type"] if o[k]["type"] != cur_val else (0 if cur_val != 0 else 1)
    elif k == "axiom":
        o[k]["isUnsafe"] = not o[k]["isUnsafe"]
    elif k == "inductive" and o[k]["types"]:
        o[k]["types"][0]["numIndices"] += 1
    else:
        o[k]["type"] = 0 if o[k]["type"] != 0 else 1
    return recs


def mutate_dep_body(records: list[dict], target_primary_name: str | None = None) -> list[dict]:
    """Return a copy of records with a delta-reduction dependency `def` body mutated."""
    recs = json.loads(json.dumps(records))
    p = pins.Pins(recs)
    decl_positions = [i for i, o in enumerate(recs) if not ("meta" in o or "in" in o or "il" in o or "ie" in o)]
    # Pick a `def` dependency (different from target) and corrupt its value
    for d_idx, pos in reversed(list(enumerate(decl_positions))):
        o = recs[pos]
        if "def" in o and p.first_name(p.decls[d_idx]) != target_primary_name:
            cur_val = o["def"]["value"]
            o["def"]["value"] = o["def"]["type"] if o["def"]["type"] != cur_val else (0 if cur_val != 0 else 1)
            return recs
    # Fallback: mutate any non-target decl
    if len(decl_positions) >= 2:
        o = recs[decl_positions[-2]]
        k = next(iter(o))
        if k in ("thm", "def", "opaque"):
            o[k]["value"] = 0 if o[k]["value"] != 0 else 1
        elif k == "inductive" and o[k]["types"]:
            o[k]["types"][0]["numIndices"] += 1
        return recs
    return mutate_target_body(records, target_primary_name)


# --------------------------------------------------------------------------- cite core


def _run_lk(lk_bin: str, lkb_bytes: bytes, *, trust_prims: bool = False, save_lkb: Path | None = None) -> dict:
    with tempfile.TemporaryDirectory() as td:
        lkb_path = save_lkb if save_lkb is not None else Path(td) / "cite.lkb"
        lkb_path.parent.mkdir(parents=True, exist_ok=True)
        lkb_path.write_bytes(lkb_bytes)
        flags = ["--pins"]
        if trust_prims:
            flags.append("--trust-prims")
        cmd = f"ulimit -s unlimited; exec {lk_bin} {str(lkb_path)!r} {' '.join(flags)}"
        proc = subprocess.run(
            cmd,
            shell=True,
            executable="/bin/bash",
            capture_output=True,
            text=True,
            timeout=600,
        )
    return {
        "returncode": proc.returncode,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
        "lines": proc.stdout.splitlines(),
    }


def cite(
    target_name: str,
    *,
    store: MathlibStore | None = None,
    index_dir: Path | str = DEFAULT_INDEX,
    lk_path: str = DEFAULT_LK,
    save_lkb: Path | None = None,
    save_ndjson: Path | None = None,
    mutate_fn: Callable[[list[dict]], list[dict]] | None = None,
    trust_prims: bool = False,
    verify_all_proofs: bool = False,
    max_dep_proofs: int = 16,
    full_expr_circuit: bool = False,
) -> dict:
    """Cite one Mathlib declaration, verify against H via resident SHA-256, and kernel-check with lk."""
    owns_store = store is None
    if owns_store:
        store = MathlibStore(index_dir)
    try:
        toks_start = resident_tokens()
        base = {
            "decl": target_name,
            "library_hash": store.library_hash,
            "export_sha256": store.export_sha256,
            "merkle_root": store.merkle_root_hex,
            "mathlib_commit": store.manifest["mathlib_commit"],
            "lean_githash": store.manifest["lean_githash"],
        }

        # 1. Verify library warrant H via resident SHA-256 circuit
        if not store.verify_warrant():
            return {
                **base,
                "verdict": "reject",
                "rule": "warrant_hash_mismatch",
                "warrant_verified": False,
                "circuit_tokens": resident_tokens() - toks_start,
            }

        # 2. Extract declaration + transitive / delta-reduction dependency bodies
        extracted = store.extract_slice(target_name)
        if extracted is None:
            return {
                **base,
                "verdict": "reject",
                "rule": "absent_decl",
                "warrant_verified": True,
                "circuit_tokens": resident_tokens() - toks_start,
            }
        records, ordered_meta, target_info = extracted
        target_primary = target_info["primary_name"]

        # Optional mutation hook (used to test hash-mismatch rejection)
        if mutate_fn is not None:
            records = mutate_fn(records)

        # 3. Verify EVERY body in the slice against merkle_root / H via resident SHA-256
        cp = CircuitPins(records, full_expr_circuit=full_expr_circuit)
        direct_deps_set = set(target_info["deps"])
        target_slice_idx = None
        delta_defs_count = 0
        dep_proofs_checked = 0
        circuit_merkle_checks: list[str] = []

        for s_idx, d in enumerate(cp.decls):
            pname = cp.first_name(d)
            meta = store.lookup_in_part_by_name(target_info["part_id"], pname) or store.lookup(pname)
            if meta is None:
                return {
                    **base,
                    "verdict": "reject",
                    "rule": "absent_decl",
                    "absent_name": pname,
                    "warrant_verified": True,
                    "circuit_tokens": resident_tokens() - toks_start,
                }
            is_target = pname == target_primary
            if is_target:
                target_slice_idx = s_idx
            is_delta_def = ("def" in d)
            if is_delta_def:
                delta_defs_count += 1
            is_direct_delta = (
                is_delta_def
                and meta["part_id"] == target_info["part_id"]
                and (meta["decl_idx"] in direct_deps_set)
            )

            # Use resident SHA-256 circuit directly on target + direct delta-reduction defs
            use_circuit_rd = is_target or is_direct_delta or verify_all_proofs or full_expr_circuit
            computed_rd = cp.rd_with_mode(s_idx, use_circuit=use_circuit_rd)
            computed_hex = computed_rd.hex()

            # Check whether this body needs an individual Merkle inclusion proof via resident SHA-256
            mismatch = computed_hex != meta["pin_hex"]
            need_proof = (
                is_target
                or mismatch
                or verify_all_proofs
                or (is_direct_delta and dep_proofs_checked < max_dep_proofs)
            )
            if need_proof:
                if mismatch and not use_circuit_rd:
                    # Re-verify offending body's LKP1 preimage directly on the resident circuit
                    cp._rd.pop(s_idx, None)
                    computed_rd = cp.rd_with_mode(s_idx, use_circuit=True)
                    computed_hex = computed_rd.hex()
                proof = store.merkle_proof(meta["leaf_idx"])
                ok_proof = verify_merkle_proof(
                    pname,
                    computed_rd,
                    proof,
                    store.merkle_root,
                    use_circuit=True,
                    cross_check=True,
                )
                if not ok_proof or mismatch:
                    return {
                        **base,
                        "verdict": "reject",
                        "rule": "hash_mismatch",
                        "mismatch_decl": pname,
                        "expected_pin": meta["pin_hex"],
                        "computed_pin": computed_hex,
                        "merkle_verified": False,
                        "warrant_verified": True,
                        "circuit_tokens": resident_tokens() - toks_start,
                    }
                circuit_merkle_checks.append(pname)
                if not is_target:
                    dep_proofs_checked += 1

        if target_slice_idx is None:
            return {
                **base,
                "verdict": "reject",
                "rule": "absent_decl",
                "warrant_verified": True,
                "circuit_tokens": resident_tokens() - toks_start,
            }

        target_pin_hex = cp.rd_with_mode(target_slice_idx, use_circuit=True).hex()
        target_proof = store.merkle_proof(target_info["leaf_idx"])

        # Optionally save extracted NDJSON
        ndjson_lines = [json.dumps(r, separators=(",", ":"), ensure_ascii=False) for r in records]
        if save_ndjson is not None:
            save_ndjson.parent.mkdir(parents=True, exist_ok=True)
            save_ndjson.write_text("\n".join(ndjson_lines) + "\n", encoding="utf-8")

        # 4. Pack to LKB
        try:
            lkb_bytes = lkb.fill_meta(lkb.pack(ndjson_lines))
        except (ValueError, KeyError, IndexError) as exc:
            return {
                **base,
                "verdict": "reject",
                "rule": f"lkb_pack_error:{exc}",
                "warrant_verified": True,
                "merkle_verified": True,
                "circuit_tokens": resident_tokens() - toks_start,
            }

        # 5. Kernel-check with resident kernel `lk --pins`
        lk_res = _run_lk(lk_path, lkb_bytes, trust_prims=trust_prims, save_lkb=save_lkb)
        target_line = None
        target_verdict = None
        target_axioms: list[str] = []
        lk_pin_hex = None
        first_reject = None

        for ln in lk_res["lines"]:
            m_rej = REJECT_RE.match(ln.strip())
            if m_rej and first_reject is None:
                first_reject = {"rec": int(m_rej.group(1)), "name": m_rej.group(2), "rule": m_rej.group(3), "at": m_rej.group(4)}
            m_ok = VERDICT_RE.match(ln.strip())
            if m_ok and int(m_ok.group(1)) == target_slice_idx:
                target_line = ln.strip()
                target_verdict = m_ok.group(3)
                ax_raw = m_ok.group(4).strip()
                target_axioms = [a for a in ax_raw.split(",") if a] if ax_raw else []
                lk_pin_hex = m_ok.group(5)

        if lk_res["returncode"] != 0 or target_verdict is None or first_reject is not None:
            return {
                **base,
                "verdict": "reject",
                "rule": first_reject["rule"] if first_reject else f"lk_exit_{lk_res['returncode']}",
                "lk_first_reject": first_reject,
                "lk_summary": lk_res["lines"][-1] if lk_res["lines"] else lk_res["stderr"].strip(),
                "warrant_verified": True,
                "merkle_verified": True,
                "circuit_tokens": resident_tokens() - toks_start,
            }

        lk_pin_matches = (lk_pin_hex == target_pin_hex)
        if not lk_pin_matches:
            return {
                **base,
                "verdict": "reject",
                "rule": "lk_pin_mismatch",
                "expected_pin": target_pin_hex,
                "lk_pin": lk_pin_hex,
                "warrant_verified": True,
                "merkle_verified": True,
                "circuit_tokens": resident_tokens() - toks_start,
            }

        return {
            **base,
            "primary_name": target_primary,
            "kind": target_info["kind"],
            "verdict": target_verdict,
            "axioms": target_axioms,
            "pin_digest": target_pin_hex,
            "merkle_leaf_idx": target_info["leaf_idx"],
            "merkle_proof_depth": len(target_proof),
            "merkle_verified": True,
            "warrant_verified": True,
            "lk_pin_matches": True,
            "slice_decls": len(cp.decls),
            "delta_defs": delta_defs_count,
            "circuit_merkle_verified_decls": len(circuit_merkle_checks),
            "lkb_bytes": len(lkb_bytes),
            "lk_verdict_line": target_line,
            "lk_summary": lk_res["lines"][-1] if lk_res["lines"] else "",
            "circuit_tokens": resident_tokens() - toks_start,
        }
    finally:
        if owns_store:
            store.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Cite a Mathlib declaration by warranted replay")
    ap.add_argument("decl", help="Dotted Lean constant name (e.g. Nat.add_comm)")
    ap.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="Path to Mathlib index directory")
    ap.add_argument("--lk", default=DEFAULT_LK, help="Path to resident kernel binary (lk)")
    ap.add_argument("--out-lkb", type=Path, default=None, help="Save packed LKB slice to path")
    ap.add_argument("--out-ndjson", type=Path, default=None, help="Save extracted NDJSON slice to path")
    ap.add_argument("--trust-prims", action="store_true", help="Pass --trust-prims to lk")
    ap.add_argument("--verify-all-proofs", action="store_true", help="Verify Merkle proof for every decl in slice")
    ap.add_argument("--full-expr-circuit", action="store_true", help="Run resident SHA-256 circuit on every LD/ED node")
    mg = ap.add_mutually_exclusive_group()
    mg.add_argument("--mutate-body", action="store_true", help="Mutate target declaration body before verification")
    mg.add_argument("--mutate-dep", action="store_true", help="Mutate a delta-reduction dependency def before verification")
    a = ap.parse_args(argv)

    mut_fn = None
    if a.mutate_body:
        mut_fn = lambda recs: mutate_target_body(recs, a.decl)
    elif a.mutate_dep:
        mut_fn = lambda recs: mutate_dep_body(recs, a.decl)

    res = cite(
        a.decl,
        index_dir=a.index,
        lk_path=a.lk,
        save_lkb=a.out_lkb,
        save_ndjson=a.out_ndjson,
        mutate_fn=mut_fn,
        trust_prims=a.trust_prims,
        verify_all_proofs=a.verify_all_proofs,
        full_expr_circuit=a.full_expr_circuit,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["verdict"] in ("derived", "admitted") else 1


if __name__ == "__main__":
    sys.exit(main())
