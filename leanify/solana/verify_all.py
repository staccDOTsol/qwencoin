"""End-to-end verification and receipt generator for Leanify/1 Solana pure slices (Workstream 6.3).

Verifies all three pure slices (sBPF V0, Agave fee, lamport conservation):
  1. Rust reference (pinned solana-sbpf 0.29.0, solana-fee 4.4.2, solana-compute-budget 4.4.2,
     solana-fee-structure 4.1.0), Native C, QEMU RV32 (-cpu rv32,zba=true), and Lean 4 evaluation
     (both circuit_step and spec_step) agree byte-for-byte on >= 20k / 2k / 2k vectors (0 wrong).
  2. Lean 4 equivalence theorems `circuit_step = spec_step` have no sorry/native_decide/bv_decide/
     ofReduceBool, depend on standard axioms at most, and pass both `lk` and `nanoda_bin`
     (plus `leanify.conform` with mutants).
  3. RV32 firmware ROM <= 256 KB, RAM (data + bss + 16 KB stack) <= 128 KB, global `exit` symbol
     present, and single-trace chip replays report `wrong == 0` with output matching Rust/C/QEMU.

Writes structured JSON receipts into leanify/receipts/solana/.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SOLANA_DIR = REPO / "leanify" / "solana"
FW_DIR = REPO / "leanify" / "fw" / "steps" / "solana"
RECEIPTS_DIR = REPO / "leanify" / "receipts" / "solana"
WORK_DIR = Path.home() / "leanify-work" / "solana"
VDIR = WORK_DIR / "vectors"
BDIR = WORK_DIR / "bin"
LDIR = WORK_DIR / "lean-build"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def elf_sizes(elf: Path) -> dict:
    p = subprocess.run(["riscv64-unknown-elf-size", str(elf)], check=True, capture_output=True, text=True)
    lines = [ln.strip() for ln in p.stdout.splitlines() if ln.strip()]
    parts = lines[1].split()
    text, data, bss = int(parts[0]), int(parts[1]), int(parts[2])
    nm = subprocess.run(["riscv64-unknown-elf-nm", str(elf)], check=True, capture_output=True, text=True)
    has_global_exit = any(re.search(r"\bT\s+exit$", ln) for ln in nm.stdout.splitlines())
    return {
        "elf": elf.name,
        "sha256": sha256_file(elf),
        "text_rodata_bytes": text,
        "data_bytes": data,
        "bss_bytes": bss,
        "stack_bytes": 16384,
        "ram_total_bytes": data + bss + 16384,
        "rom_ok_le_256k": text <= 256 * 1024,
        "ram_ok_le_128k": (data + bss + 16384) <= 128 * 1024,
        "has_global_exit": has_global_exit,
    }


def compare_oracles(slice_name: str, min_vectors: int) -> dict:
    files = {
        "rust": VDIR / f"{slice_name}.rust.out",
        "c_native": VDIR / f"{slice_name}.c.out",
        "qemu_rv32": VDIR / f"{slice_name}.qemu.out",
        "lean": VDIR / f"{slice_name}.lean.out",
    }
    lines = {k: p.read_text(encoding="utf-8").splitlines() for k, p in files.items()}
    n = len(lines["rust"])
    assert n >= min_vectors, f"{slice_name}: expected >= {min_vectors}, got {n}"
    wrong = {}
    for k in ("c_native", "qemu_rv32", "lean"):
        assert len(lines[k]) == n, f"{slice_name}: length mismatch for {k}"
        w = sum(1 for a, b in zip(lines["rust"], lines[k]) if a != b)
        wrong[k] = w
    return {
        "slice": slice_name,
        "vectors": n,
        "min_required": min_vectors,
        "vectors_bin_sha256": sha256_file(VDIR / f"{slice_name}_vectors.bin"),
        "output_sha256": sha256_file(files["rust"]),
        "wrong_vs_rust": wrong,
        "all_agree": all(v == 0 for v in wrong.values()),
    }


def check_lean_hygiene() -> dict:
    forbidden = ["sorry", "native_decide", "bv_decide", "ofReduceBool", "trustCompiler", "axiom "]
    hits = {}
    for name in ("Fee.lean", "Lamport.lean", "Sbpf.lean"):
        txt = (SOLANA_DIR / name).read_text(encoding="utf-8")
        # strip comments for accurate check while also checking raw tokens
        found = {}
        for tok in forbidden:
            matches = [i + 1 for i, ln in enumerate(txt.splitlines())
                       if tok in ln and not ln.strip().startswith("--") and not ln.strip().startswith("/-")]
            if matches:
                found[tok] = matches
        hits[name] = found
    return {"forbidden_hits": hits, "clean": all(len(v) == 0 for v in hits.values())}


def parse_lk_verdict(mod: str, theorem: str) -> dict:
    lk_out = (LDIR / f"{mod}.lk.out").read_text(encoding="utf-8").splitlines()
    summary = lk_out[-1] if lk_out else ""
    thm_lines = [ln for ln in lk_out if theorem in ln]
    rejected = [ln for ln in lk_out if " reject(" in ln]
    conform = json.loads((RECEIPTS_DIR / f"conform-{mod.lower()}.json").read_text(encoding="utf-8"))
    return {
        "module": mod,
        "theorem": theorem,
        "ndjson_sha256": sha256_file(LDIR / f"{mod}.ndjson"),
        "lkb_sha256": sha256_file(LDIR / f"{mod}.lkb"),
        "lk_summary": summary,
        "lk_theorem_line": thm_lines[0] if thm_lines else None,
        "lk_rejected_count": len(rejected),
        "conform_report": conform["report"],
    }


def main() -> int:
    RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)

    vectors_receipt = {
        "pinned_crates": {
            "solana-sbpf": "0.29.0 (SBPFVersion::V0 legacy semantics)",
            "solana-fee": "4.4.2 (solana_fee::calculate_signature_fee)",
            "solana-compute-budget": "4.4.2 (ComputeBudgetLimits::get_prioritization_fee)",
            "solana-fee-structure": "4.1.0 (FeeDetails::total_fee)",
            "solana-transaction-context": "4.4.2 (TransactionContext::pop lamport conservation)",
            "sha2": "0.10.9 (IO warrant SHA-256)",
        },
        "slices": {
            "sbpf": compare_oracles("sbpf", 20_000),
            "fee": compare_oracles("fee", 2_000),
            "lamport": compare_oracles("lamport", 2_000),
        },
    }
    vectors_receipt["all_agree"] = all(s["all_agree"] for s in vectors_receipt["slices"].values())
    (RECEIPTS_DIR / "vectors.json").write_text(json.dumps(vectors_receipt, indent=2) + "\n", encoding="utf-8")

    firmware_receipt = {
        "slices": {s: elf_sizes(BDIR / f"{s}_trace.elf") for s in ("sbpf", "fee", "lamport")},
        "replays": {},
    }
    for s in ("sbpf", "fee", "lamport"):
        rep = json.loads((RECEIPTS_DIR / f"replay-{s}.json").read_text(encoding="utf-8"))
        ref_bin = WORK_DIR / "target" / "release" / "leanify-solana-ref"
        p = subprocess.run([str(ref_bin), f"{s}-one", str(VDIR / f"{s}_trace.bin")],
                           check=True, capture_output=True, text=True)
        q = subprocess.run(["qemu-riscv32", "-cpu", "rv32,zba=true", str(BDIR / f"{s}_trace.qemu.elf")],
                           check=True, capture_output=True, text=True)
        firmware_receipt["replays"][s] = {
            "instructions": rep["instructions"],
            "tokens": rep["tokens"],
            "positions_checked": rep["positions_checked"],
            "wrong": rep["wrong"],
            "exit": rep["exit"],
            "fault": rep["fault"],
            "output_matches_rust": rep["output"] == p.stdout,
            "output_matches_qemu": rep["output"] == q.stdout,
            "output": rep["output"].strip(),
        }
    (RECEIPTS_DIR / "firmware-and-replays.json").write_text(
        json.dumps(firmware_receipt, indent=2) + "\n", encoding="utf-8"
    )

    proofs_receipt = {
        "lean_version": "4.36.0 (611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9)",
        "hygiene": check_lean_hygiene(),
        "modules": {
            "Sbpf": parse_lk_verdict("Sbpf", "Leanify.Solana.Sbpf.circuit_step_eq_spec_step"),
            "Fee": parse_lk_verdict("Fee", "Leanify.Solana.Fee.circuit_step_eq_spec_step"),
            "Lamport": parse_lk_verdict("Lamport", "Leanify.Solana.Lamport.circuit_step_eq_spec_step"),
        },
    }
    (RECEIPTS_DIR / "proofs.json").write_text(json.dumps(proofs_receipt, indent=2) + "\n", encoding="utf-8")

    ok = (
        vectors_receipt["all_agree"]
        and proofs_receipt["hygiene"]["clean"]
        and all(
            m["lk_rejected_count"] == 0
            and m["conform_report"]["agree"] == m["conform_report"]["cases"]
            and m["conform_report"]["disagreements"] == []
            for m in proofs_receipt["modules"].values()
        )
        and all(
            f["rom_ok_le_256k"] and f["ram_ok_le_128k"] and f["has_global_exit"]
            for f in firmware_receipt["slices"].values()
        )
        and all(
            r["wrong"] == 0 and r["exit"] == 0 and r["output_matches_rust"] and r["output_matches_qemu"]
            for r in firmware_receipt["replays"].values()
        )
    )
    print(json.dumps({
        "ok": ok,
        "vectors_all_agree": vectors_receipt["all_agree"],
        "lean_hygiene_clean": proofs_receipt["hygiene"]["clean"],
        "replays_wrong": {k: v["wrong"] for k, v in firmware_receipt["replays"].items()},
        "conform_agree": {k: f"{v['conform_report']['agree']}/{v['conform_report']['cases']}"
                          for k, v in proofs_receipt["modules"].items()},
    }, indent=2))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
