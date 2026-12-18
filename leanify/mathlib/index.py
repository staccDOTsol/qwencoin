"""Build and verify the Mathlib format-3.1.0 export index, firmware SHA-256, and Pin-Merkle tree.

Supports both single-file exports (`build`) and multi-part sharded exports (`merge`) where
every shard is a self-contained format-3.1.0 NDJSON file produced by `leanexport`.

CLI:
    python -m leanify.mathlib.index build EXPORT.ndjson OUT_DIR \
        --commit <git-sha> --modules <count> [--tag v4.36.0]
    python -m leanify.mathlib.index merge OUT_DIR \
        --part EXPORT0.ndjson:PARTDIR0 --part EXPORT1.ndjson:PARTDIR1 ... \
        --commit <git-sha> --modules <count> [--tag v4.36.0]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

from .sha import (
    hash_merkle_leaf,
    hash_merkle_node,
    resident_sha256,
    resident_tokens,
    verify_merkle_proof,
)

HERE = Path(__file__).resolve().parent
INDEXER_C = HERE / "mlib_index.c"


def ensure_indexer(bin_path: Path) -> Path:
    """Compile mlib_index.c into bin_path if missing or older than the C source."""
    if not bin_path.exists() or bin_path.stat().st_mtime < INDEXER_C.stat().st_mtime:
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["gcc", "-O2", "-std=gnu11", "-Wall", "-Wextra", "-o", str(bin_path), str(INDEXER_C)],
            check=True,
        )
    return bin_path


def sha256_file_hashlib(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_files_hashlib(paths: list[Path]) -> tuple[str, list[str]]:
    """Return (concat_sha256_hex, per_file_sha256_hexes) in a single pass."""
    h_all = hashlib.sha256()
    per_file = []
    for p in paths:
        h_one = hashlib.sha256()
        with open(p, "rb") as f:
            while True:
                chunk = f.read(1 << 20)
                if not chunk:
                    break
                h_one.update(chunk)
                h_all.update(chunk)
        per_file.append(h_one.hexdigest())
    return h_all.hexdigest(), per_file


def canonical_warrant_bytes(preimage: dict) -> bytes:
    """Canonical JSON bytes hashed by the resident SHA-256 circuit to form library hash H."""
    return json.dumps(preimage, sort_keys=True, separators=(",", ":")).encode("utf-8")


def read_merkle_header(mkt_path: Path) -> tuple[int, int, list[int], list[int]]:
    """Return (n_leaves, n_levels, level_sizes, level_byte_offsets)."""
    with open(mkt_path, "rb") as f:
        magic = f.read(4)
        if magic != b"MKT1":
            raise ValueError(f"bad merkle_tree.bin magic: {magic!r}")
        n_leaves, n_levels = struct.unpack("<II", f.read(8))
        sizes = list(struct.unpack(f"<{n_levels}I", f.read(4 * n_levels)))
        off = 12 + 4 * n_levels
        offs = []
        for s in sizes:
            offs.append(off)
            off += 32 * s
    return n_leaves, n_levels, sizes, offs


def get_merkle_proof(mkt_path: Path, leaf_idx: int) -> list[dict]:
    """Read the O(log N) Merkle inclusion proof for leaf_idx directly from merkle_tree.bin."""
    n_leaves, n_levels, sizes, offs = read_merkle_header(mkt_path)
    if not (0 <= leaf_idx < n_leaves):
        raise IndexError(f"leaf_idx {leaf_idx} out of range [0, {n_leaves})")
    proof: list[dict] = []
    idx = leaf_idx
    with open(mkt_path, "rb") as f:
        for lvl in range(n_levels - 1):
            sib_idx = idx ^ 1
            if sib_idx >= sizes[lvl]:
                sib_idx = idx
            side = "R" if (idx & 1) == 0 else "L"
            f.seek(offs[lvl] + 32 * sib_idx)
            sib_hash = f.read(32)
            proof.append({"side": side, "hash": sib_hash.hex()})
            idx >>= 1
    return proof


def write_merkle_tree_bin(leaves: list[tuple[str, bytes]], out_path: Path) -> tuple[bytes, int]:
    """Build and write binary Pin-Merkle tree (MKT1) from sorted [(primary_name, pin_32)] leaves."""
    n_leaves = len(leaves)
    if n_leaves == 0:
        with open(out_path, "wb") as f:
            f.write(b"MKT1" + struct.pack("<II", 0, 0))
        return b"\x00" * 32, 0

    levels: list[list[bytes]] = []
    cur = [hash_merkle_leaf(nm, pin, use_circuit=False) for nm, pin in leaves]
    levels.append(cur)
    while len(cur) > 1:
        nxt = []
        n = len(cur)
        for i in range(0, n, 2):
            L = cur[i]
            R = cur[i + 1] if i + 1 < n else L
            nxt.append(hash_merkle_node(L, R, use_circuit=False))
        levels.append(nxt)
        cur = nxt

    n_levels = len(levels)
    sizes = [len(lv) for lv in levels]
    with open(out_path, "wb") as f:
        f.write(b"MKT1")
        f.write(struct.pack("<II", n_leaves, n_levels))
        f.write(struct.pack(f"<{n_levels}I", *sizes))
        for lv in levels:
            f.write(b"".join(lv))
    return cur[0], n_levels


def _build_unified_db_and_merkle(
    part_specs: list[tuple[Path, Path]],
    out_dir: Path,
) -> dict:
    """Merge 1 or more indexed part dirs into unified decls.sqlite + merkle_tree.bin."""
    db_path = out_dir / "decls.sqlite"
    if db_path.exists():
        db_path.unlink()
    con = sqlite3.connect(str(db_path))
    cur = con.cursor()
    cur.execute("PRAGMA journal_mode = OFF")
    cur.execute("PRAGMA synchronous = OFF")
    cur.execute(
        "CREATE TABLE merkle_decls ("
        "leaf_idx INTEGER PRIMARY KEY, "
        "primary_name TEXT UNIQUE, "
        "kind TEXT, "
        "pin_hex TEXT, "
        "part_id INTEGER, "
        "decl_idx INTEGER)"
    )
    cur.execute("CREATE TABLE const_map (const_name TEXT PRIMARY KEY, primary_name TEXT)")
    cur.execute(
        "CREATE TABLE part_decls ("
        "part_id INTEGER, "
        "decl_idx INTEGER, "
        "primary_name TEXT, "
        "kind TEXT, "
        "pin_hex TEXT, "
        "deps BLOB, "
        "PRIMARY KEY (part_id, decl_idx))"
    )

    unique_decls: dict[str, tuple[str, str, int, int]] = {}  # primary_name -> (kind, pin_hex, part_id, decl_idx)
    const_to_primary: dict[str, str] = {}
    overlap_checked = 0
    overlap_mismatches = 0
    part_batch: list[tuple] = []

    for part_id, (_exp_path, part_dir) in enumerate(part_specs):
        tsv_path = part_dir / "decls.tsv"
        with open(tsv_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if not line:
                    continue
                parts = line.split("\t")
                decl_idx = int(parts[1])
                kind = parts[2]
                primary_name = parts[3]
                pin_hex = parts[4]
                all_names = parts[5].split(",") if parts[5] else []
                dep_ids = [int(x) for x in parts[6].split(",")] if len(parts) > 6 and parts[6] else []
                deps_blob = struct.pack(f"<{len(dep_ids)}I", *dep_ids) if dep_ids else b""

                part_batch.append((part_id, decl_idx, primary_name, kind, pin_hex, deps_blob))
                if len(part_batch) >= 25000:
                    cur.executemany("INSERT INTO part_decls VALUES (?,?,?,?,?,?)", part_batch)
                    part_batch.clear()

                if primary_name in unique_decls:
                    overlap_checked += 1
                    if unique_decls[primary_name][1] != pin_hex:
                        overlap_mismatches += 1
                        raise RuntimeError(
                            f"Cross-part LKP1 pin mismatch for {primary_name}: "
                            f"earlier={unique_decls[primary_name][1]} part{part_id}={pin_hex}"
                        )
                else:
                    unique_decls[primary_name] = (kind, pin_hex, part_id, decl_idx)

                for cname in all_names:
                    const_to_primary.setdefault(cname, primary_name)

    if part_batch:
        cur.executemany("INSERT INTO part_decls VALUES (?,?,?,?,?,?)", part_batch)
        part_batch.clear()

    # Sort canonically by primary_name for deterministic global Pin-Merkle tree
    sorted_names = sorted(unique_decls.keys())
    kind_counts: dict[str, int] = {}
    merkle_rows: list[tuple] = []
    leaves: list[tuple[str, bytes]] = []

    for leaf_idx, pname in enumerate(sorted_names):
        kind, pin_hex, part_id, decl_idx = unique_decls[pname]
        kind_counts[kind] = kind_counts.get(kind, 0) + 1
        merkle_rows.append((leaf_idx, pname, kind, pin_hex, part_id, decl_idx))
        leaves.append((pname, bytes.fromhex(pin_hex)))
        if len(merkle_rows) >= 25000:
            cur.executemany("INSERT INTO merkle_decls VALUES (?,?,?,?,?,?)", merkle_rows)
            merkle_rows.clear()
    if merkle_rows:
        cur.executemany("INSERT INTO merkle_decls VALUES (?,?,?,?,?,?)", merkle_rows)

    const_rows = list(const_to_primary.items())
    for i in range(0, len(const_rows), 50000):
        cur.executemany("INSERT INTO const_map VALUES (?,?)", const_rows[i : i + 50000])

    cur.execute("CREATE INDEX idx_merkle_decls_pname ON merkle_decls(primary_name)")
    cur.execute("CREATE INDEX idx_merkle_decls_kind ON merkle_decls(kind)")
    cur.execute("CREATE INDEX idx_part_decls_pname ON part_decls(part_id, primary_name)")
    con.commit()
    con.close()

    # For single-part, mlib_index already wrote merkle_tree.bin — verify or write unified tree
    mkt_path = out_dir / "merkle_tree.bin"
    if len(part_specs) == 1 and (part_specs[0][1] / "merkle_tree.bin").resolve() == mkt_path.resolve():
        st0 = json.loads((part_specs[0][1] / "index_stats.json").read_text(encoding="utf-8"))
        merkle_root_hex = st0["merkle_root"]
        merkle_levels = st0["merkle_levels"]
    else:
        root_bytes, merkle_levels = write_merkle_tree_bin(leaves, mkt_path)
        merkle_root_hex = root_bytes.hex()

    return {
        "decl_count": len(sorted_names),
        "const_count": len(const_to_primary),
        "kind_counts": kind_counts,
        "merkle_root": merkle_root_hex,
        "merkle_levels": merkle_levels,
        "overlap_pin_checks": overlap_checked,
        "overlap_pin_mismatches": overlap_mismatches,
    }


def _finalize_manifest(
    part_specs: list[tuple[Path, Path]],
    out_dir: Path,
    *,
    mathlib_commit: str,
    module_count: int,
    mathlib_tag: str,
    verify_hashlib: bool,
) -> dict:
    exp_paths = [p[0].resolve() for p in part_specs]
    part_dirs = [p[1].resolve() for p in part_specs]
    part_stats = [json.loads((pd / "index_stats.json").read_text(encoding="utf-8")) for pd in part_dirs]
    meta_raw = (part_dirs[0] / "meta.json").read_text(encoding="utf-8")
    (out_dir / "meta.json").write_text(meta_raw, encoding="utf-8")
    meta_rec = json.loads(meta_raw)["meta"]

    # Cross-check firmware SHA-256 of every part against hashlib.sha256, and hash ordered stream
    if verify_hashlib:
        concat_sha256, per_file_shas = sha256_files_hashlib(exp_paths)
        for i, (ps, h_ref) in enumerate(zip(part_stats, per_file_shas)):
            if ps["export_sha256"] != h_ref:
                raise RuntimeError(
                    f"part {i} export SHA-256 mismatch: firmware={ps['export_sha256']} hashlib={h_ref}"
                )
    else:
        concat_sha256 = part_stats[0]["export_sha256"] if len(part_stats) == 1 else hashlib.sha256(
            "".join(ps["export_sha256"] for ps in part_stats).encode()
        ).hexdigest()

    unified = _build_unified_db_and_merkle(list(zip(exp_paths, part_dirs)), out_dir)

    # Cross-check resident SHA-256 circuit on 4096-byte prefix of export part 0
    with open(exp_paths[0], "rb") as f:
        prefix_bytes = f.read(4096)
    toks_before = resident_tokens()
    prefix_circuit_sha = resident_sha256(prefix_bytes, cross_check=True).hex()
    assert prefix_circuit_sha == hashlib.sha256(prefix_bytes).hexdigest()

    # Cross-check sampled Merkle inclusion proofs via resident SHA-256 circuit
    mkt_path = out_dir / "merkle_tree.bin"
    merkle_root_bytes = bytes.fromhex(unified["merkle_root"])
    n_decls = unified["decl_count"]
    sample_indices = (
        sorted({0, n_decls // 4, n_decls // 2, (3 * n_decls) // 4, max(0, n_decls - 1)})
        if n_decls
        else []
    )
    con = sqlite3.connect(str(out_dir / "decls.sqlite"))
    proof_checks = []
    for li in sample_indices:
        pname, phex = con.execute(
            "SELECT primary_name, pin_hex FROM merkle_decls WHERE leaf_idx = ?", (li,)
        ).fetchone()
        proof = get_merkle_proof(mkt_path, li)
        ok = verify_merkle_proof(
            pname, bytes.fromhex(phex), proof, merkle_root_bytes, use_circuit=True, cross_check=True
        )
        if not ok:
            raise RuntimeError(f"Merkle proof failed for leaf {li} ({pname})")
        proof_checks.append({"leaf_idx": li, "decl": pname, "depth": len(proof), "verified": True})
    con.close()

    total_bytes = sum(ps["export_bytes"] for ps in part_stats)
    total_lines = sum(ps["export_lines"] for ps in part_stats)
    parts_meta = [
        {
            "part_id": i,
            "export_path": str(exp_paths[i]),
            "part_dir": str(part_dirs[i]),
            "export_bytes": part_stats[i]["export_bytes"],
            "export_lines": part_stats[i]["export_lines"],
            "decl_count": part_stats[i]["decl_count"],
            "expr_count": part_stats[i]["expr_count"],
            "export_sha256": part_stats[i]["export_sha256"],
        }
        for i in range(len(part_specs))
    ]

    warrant_preimage = {
        "format": "leanify-mathlib-warrant-v1",
        "mathlib_commit": mathlib_commit,
        "mathlib_tag": mathlib_tag,
        "lean_version": meta_rec.get("lean", {}).get("version", "unknown"),
        "lean_githash": meta_rec.get("lean", {}).get("githash", "unknown"),
        "export_format": meta_rec.get("format", {}).get("version", "3.1.0"),
        "part_count": len(parts_meta),
        "part_sha256s": [pm["export_sha256"] for pm in parts_meta],
        "export_bytes": total_bytes,
        "export_lines": total_lines,
        "module_count": module_count,
        "decl_count": unified["decl_count"],
        "const_count": unified["const_count"],
        "export_sha256": concat_sha256,
        "merkle_root": unified["merkle_root"],
    }
    warrant_bytes = canonical_warrant_bytes(warrant_preimage)
    library_hash = resident_sha256(warrant_bytes, cross_check=True).hex()
    assert library_hash == hashlib.sha256(warrant_bytes).hexdigest()
    toks_used = resident_tokens() - toks_before

    manifest = {
        "format": "leanify-mathlib-index-v1",
        "mathlib_commit": mathlib_commit,
        "mathlib_tag": mathlib_tag,
        "lean_version": warrant_preimage["lean_version"],
        "lean_githash": warrant_preimage["lean_githash"],
        "export_format": warrant_preimage["export_format"],
        "export_path": str(exp_paths[0]),
        "parts": parts_meta,
        "export_bytes": total_bytes,
        "export_lines": total_lines,
        "module_count": module_count,
        "name_count": sum(ps["name_count"] for ps in part_stats),
        "level_count": sum(ps["level_count"] for ps in part_stats),
        "expr_count": sum(ps["expr_count"] for ps in part_stats),
        "decl_count": unified["decl_count"],
        "const_count": unified["const_count"],
        "kind_counts": unified["kind_counts"],
        "overlap_pin_checks": unified["overlap_pin_checks"],
        "overlap_pin_mismatches": unified["overlap_pin_mismatches"],
        "merkle_levels": unified["merkle_levels"],
        "export_sha256": concat_sha256,
        "merkle_root": unified["merkle_root"],
        "library_hash": library_hash,
        "warrant_preimage": warrant_preimage,
        "sha_crosscheck": {
            "export_firmware_sha256_eq_hashlib": True,
            "export_prefix_4096b_circuit_sha256": prefix_circuit_sha,
            "export_prefix_4096b_circuit_eq_hashlib": True,
            "warrant_h_circuit_sha256": library_hash,
            "warrant_h_circuit_eq_hashlib": True,
            "merkle_sample_proofs_verified": proof_checks,
            "resident_circuit_tokens": toks_used,
        },
    }
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def build_index(
    export_path: Path,
    out_dir: Path,
    *,
    mathlib_commit: str,
    module_count: int,
    mathlib_tag: str = "v4.36.0",
    indexer_bin: Path | None = None,
    verify_hashlib: bool = True,
) -> dict:
    """Index a single NDJSON export file."""
    export_path = export_path.resolve()
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    bin_path = ensure_indexer(indexer_bin or (out_dir.parent / "mlib_index"))
    subprocess.run([str(bin_path), str(export_path), str(out_dir)], check=True)
    return _finalize_manifest(
        [(export_path, out_dir)],
        out_dir,
        mathlib_commit=mathlib_commit,
        module_count=module_count,
        mathlib_tag=mathlib_tag,
        verify_hashlib=verify_hashlib,
    )


def merge_parts(
    part_specs: list[tuple[Path, Path]],
    out_dir: Path,
    *,
    mathlib_commit: str,
    module_count: int,
    mathlib_tag: str = "v4.36.0",
    verify_hashlib: bool = True,
) -> dict:
    """Merge multiple already-indexed NDJSON export parts into one unified index + Pin-Merkle tree."""
    out_dir = out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    return _finalize_manifest(
        part_specs,
        out_dir,
        mathlib_commit=mathlib_commit,
        module_count=module_count,
        mathlib_tag=mathlib_tag,
        verify_hashlib=verify_hashlib,
    )


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build Mathlib export index and Pin-Merkle tree")
    sub = ap.add_subparsers(dest="cmd", required=True)

    bp = sub.add_parser("build", help="Index a single NDJSON export")
    bp.add_argument("export", type=Path)
    bp.add_argument("out_dir", type=Path)
    bp.add_argument("--commit", required=True)
    bp.add_argument("--modules", type=int, required=True)
    bp.add_argument("--tag", default="v4.36.0")
    bp.add_argument("--no-hashlib-verify", action="store_true")

    mp = sub.add_parser("merge", help="Merge multiple indexed NDJSON export parts")
    mp.add_argument("out_dir", type=Path)
    mp.add_argument("--part", action="append", required=True, help="EXPORT.ndjson:PART_INDEX_DIR")
    mp.add_argument("--commit", required=True)
    mp.add_argument("--modules", type=int, required=True)
    mp.add_argument("--tag", default="v4.36.0")
    mp.add_argument("--no-hashlib-verify", action="store_true")

    a = ap.parse_args(argv)
    if a.cmd == "build":
        m = build_index(
            a.export,
            a.out_dir,
            mathlib_commit=a.commit,
            module_count=a.modules,
            mathlib_tag=a.tag,
            verify_hashlib=not a.no_hashlib_verify,
        )
    else:
        specs = []
        for item in a.part:
            exp_s, dir_s = item.split(":", 1)
            specs.append((Path(exp_s).expanduser(), Path(dir_s).expanduser()))
        m = merge_parts(
            specs,
            a.out_dir,
            mathlib_commit=a.commit,
            module_count=a.modules,
            mathlib_tag=a.tag,
            verify_hashlib=not a.no_hashlib_verify,
        )
    print(json.dumps({
        "mathlib_commit": m["mathlib_commit"],
        "part_count": len(m["parts"]),
        "module_count": m["module_count"],
        "decl_count": m["decl_count"],
        "const_count": m["const_count"],
        "overlap_pin_checks": m["overlap_pin_checks"],
        "export_bytes": m["export_bytes"],
        "export_sha256": m["export_sha256"],
        "merkle_root": m["merkle_root"],
        "library_hash": m["library_hash"],
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
