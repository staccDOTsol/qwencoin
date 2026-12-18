"""End-to-end verification and receipt generator for Workstream 6.4 (Custody & Consensus Pure Steps).

Usage:
    python3 -m leanify.custody.verify_all [--skip-vectors] [--write-receipts]

Checks:
  1. Lean 4 modules (`Permitted.lean`, `ValidVote.lean`):
     - Zero `sorry`, `native_decide`, `bv_decide`, `ofReduceBool`, or custom `axiom`s.
     - Full module exports accepted by BOTH `lk` and `nanoda_bin` (`rejected == 0`).
  2. BIP340 Schnorr verify freestanding C & RV32 firmware:
     - All 15 official `bip340_test_vectors.csv`, 25 node signer (`graph/covenant.py`)
       vectors, >= 220 random sign-then-verify vectors, and 182 mutations (bit flips,
       s >= n, r >= p, x >= p, non-square x^3+7), 0 wrong across Python/C/QEMU/dynamic DROM.
  3. `permitted(payload)`:
     - 5 valid + 8 invalid payloads checked by BOTH `lk` (`derived[]`) and `nanoda_bin`, 0 wrong.
  4. `valid_vote`:
     - 3 valid + 8 invalid/equivocating votes checked by BOTH `lk` (`derived[]`) and `nanoda_bin`, 0 wrong.
  5. `check_custody_gate`:
     - Valid custody authorization accepted; missing warrant hash, mismatched warrant hash,
       invalid BIP340 signature, and invalid `permitted` payload all rejected.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from leanify import conform, custody, lkb
from leanify.custody import bip340, permitted, valid_vote

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
RECEIPT_DIR = REPO_ROOT / "leanify" / "receipts" / "custody"
WORK_DIR = Path(os.environ.get("LEANIFY_WORK", str(Path.home() / "leanify-work"))) / "custody"
TOOLCHAIN = Path(os.environ.get(
    "LEANIFY_TOOLCHAIN",
    str(Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0"),
))
LK_BIN = Path(os.environ.get("LEANIFY_LK_BIN", str(Path.home() / "leanify-work" / "bin" / "lk")))
NANODA_BIN = Path(os.environ.get("LEANIFY_NANODA_BIN", str(TOOLCHAIN / "bin" / "nanoda_bin")))


def check_lean_hygiene() -> dict:
    forbidden_re = re.compile(r"\b(sorry|native_decide|bv_decide|ofReduceBool)\b|^\s*axiom\s+", re.M)
    findings = {}
    for p in sorted(HERE.glob("*.lean")):
        txt = p.read_text(encoding="utf-8")
        # Strip comments before scanning
        no_block = re.sub(r"/-.*?-/", "", txt, flags=re.S)
        no_line = re.sub(r"--[^\n]*", "", no_block)
        hits = [m.group(0).strip() for m in forbidden_re.finditer(no_line)]
        findings[p.name] = hits
    return {"ok": all(len(v) == 0 for v in findings.values()), "findings": findings}


def check_full_lean_modules() -> dict:
    ldir = permitted.ensure_permitted_olean(WORK_DIR)
    valid_vote.ensure_valid_vote_olean(WORK_DIR)
    env = permitted._lean_env(ldir)
    six_dir = Path(os.environ.get("LEANIFY_WORK", str(Path.home() / "leanify-work"))) / "six"
    list_decls = six_dir / "ListDecls.lean"
    out = {}
    for mod in ("Permitted", "ValidVote"):
        if list_decls.exists():
            p_names = subprocess.run(
                ["lean", "--run", str(list_decls), mod],
                cwd=str(ldir), env=env, capture_output=True, text=True, check=True,
            )
            names = [x.strip() for x in p_names.stdout.splitlines() if x.strip()]
        else:
            names = (
                ["LeanifyCustody.sample_payload_permitted", "LeanifyCustody.permitted_implies_bft_safety",
                 "LeanifyCustody.permitted_implies_conserves", "LeanifyCustody.applyTxBool_eq_applyTx"]
                if mod == "Permitted"
                else ["LeanifyVote.sample_vote_valid", "LeanifyVote.valid_vote_implies_anti_self_verification",
                      "LeanifyVote.valid_vote_implies_no_conflicting_finalization"]
            )
        nd = ldir / f"{mod}.audit.ndjson"
        with open(nd, "w", encoding="utf-8") as nf:
            subprocess.run(["leanexport", mod, "--"] + names, cwd=str(ldir), env=env, stdout=nf, check=True)
        recs = conform.read_records(nd)
        axioms = sorted(set(conform.axiom_names(recs)))
        forbidden_ax = [a for a in axioms if a in ("Lean.ofReduceBool", "Lean.trustCompiler")]
        nd_safe = ldir / f"{mod}.audit.safe.ndjson"
        conform.write_records(conform.safe_only(recs), nd_safe)

        lkb_bytes = lkb.fill_meta(lkb.pack(open(nd, encoding="utf-8")))
        lkb_path = ldir / f"{mod}.audit.lkb"
        lkb_path.write_bytes(lkb_bytes)
        p_lk = subprocess.run(
            f"ulimit -s unlimited; exec {LK_BIN} {lkb_path} --quiet",
            shell=True, executable="/bin/bash", capture_output=True, text=True, check=False,
        )
        nan = conform.run_nanoda(str(NANODA_BIN), nd_safe, ldir)
        out[mod] = {
            "own_decls": len(names),
            "lkb_bytes": len(lkb_bytes),
            "axioms": axioms,
            "forbidden_axioms": forbidden_ax,
            "lk_rc": p_lk.returncode,
            "lk_summary": p_lk.stdout.strip(),
            "nanoda_rejects": nan["rejects"],
            "ok": p_lk.returncode == 0 and (not nan["rejects"]) and len(forbidden_ax) == 0,
        }
    return {"ok": all(v["ok"] for v in out.values()), "modules": out}


def check_custody_gate_suite() -> dict:
    sec = hashlib.sha256(b"custody-gate-test-key").digest()
    pk = custody.py_pubkey_xonly(sec)
    wh = hashlib.sha256(b"warrant-ledger-entry-42").digest()
    base_payload = permitted.sample_valid_payloads()[0][1]
    valid_payload = {**base_payload, "warrantHash": wh.hex()}
    msg_bound = custody.bind_warrant_to_msg(b"p4i:coopSettle:job7", wh)
    sig_valid = custody.py_bip340_sign(sec, msg_bound)

    cases = []
    # 1. Valid
    r1 = custody.check_custody_gate(pk, sig_valid, msg_bound, wh, valid_payload)
    cases.append({"name": "valid_custody_gate", "expected": True, "passed": r1["ok"] is True, "reason": r1["reason"]})
    # 2. Missing warrant hash in signed bytes
    msg_no = b"p4i:coopSettle:job7"
    sig_no = custody.py_bip340_sign(sec, msg_no)
    r2 = custody.check_custody_gate(pk, sig_no, msg_no, wh, valid_payload)
    cases.append({"name": "reject_missing_warrant_in_msg", "expected": False,
                  "passed": (r2["ok"] is False and r2["reason"] == "warrant_hash_missing_from_msg"),
                  "reason": r2["reason"]})
    # 3. Mismatched warrant hash in payload
    wh2 = hashlib.sha256(b"other-warrant").digest()
    r3 = custody.check_custody_gate(pk, sig_valid, msg_bound, wh, {**valid_payload, "warrantHash": wh2.hex()})
    cases.append({"name": "reject_mismatched_warrant_payload", "expected": False,
                  "passed": (r3["ok"] is False and r3["reason"] == "warrant_hash_mismatch_payload"),
                  "reason": r3["reason"]})
    # 4. Bad signature
    bad_sig = bytes([sig_valid[0] ^ 1]) + sig_valid[1:]
    r4 = custody.check_custody_gate(pk, bad_sig, msg_bound, wh, valid_payload)
    cases.append({"name": "reject_bad_bip340_sig", "expected": False,
                  "passed": (r4["ok"] is False and r4["reason"].startswith("bip340_reject:")),
                  "reason": r4["reason"]})
    # 5. Invalid permitted payload (frontrun unbond while escrowLocked > 0)
    bad_payload = {**valid_payload, "tx": {"kind": "unbondA", "amount": 5000}}
    r5 = custody.check_custody_gate(pk, sig_valid, msg_bound, wh, bad_payload)
    cases.append({"name": "reject_invalid_permitted_payload", "expected": False,
                  "passed": (r5["ok"] is False and r5["reason"].startswith("permitted_reject:")),
                  "reason": r5["reason"]})

    wrong = sum(1 for c in cases if not c["passed"])
    return {"total": len(cases), "wrong": wrong, "ok": wrong == 0, "cases": cases}


def main() -> None:
    ap = argparse.ArgumentParser(description="Verify Workstream 6.4 (Custody & Consensus Pure Steps)")
    ap.add_argument("--skip-vectors", action="store_true", help="Skip full BIP340 442-vector suite")
    ap.add_argument("--write-receipts", action="store_true", help="Write JSON receipts to leanify/receipts/custody/")
    args = ap.parse_args()

    t0 = time.time()
    hygiene = check_lean_hygiene()
    full_mods = check_full_lean_modules()
    perm_res = permitted.run_permitted_suite(work_dir=WORK_DIR)
    vote_res = valid_vote.run_valid_vote_suite(work_dir=WORK_DIR)
    gate_res = check_custody_gate_suite()
    vec_res = None if args.skip_vectors else bip340.run_vector_suite(n_random=220, qemu_sample=20, work_dir=WORK_DIR)

    if args.write_receipts:
        RECEIPT_DIR.mkdir(parents=True, exist_ok=True)
        (RECEIPT_DIR / "lean-modules.json").write_text(
            json.dumps({"hygiene": hygiene, "full_modules": full_mods}, indent=2) + "\n", encoding="utf-8"
        )
        (RECEIPT_DIR / "permitted-suite.json").write_text(json.dumps(perm_res, indent=2) + "\n", encoding="utf-8")
        (RECEIPT_DIR / "valid-vote-suite.json").write_text(json.dumps(vote_res, indent=2) + "\n", encoding="utf-8")
        (RECEIPT_DIR / "custody-gate.json").write_text(json.dumps(gate_res, indent=2) + "\n", encoding="utf-8")
        if vec_res is not None:
            (RECEIPT_DIR / "bip340-vectors.json").write_text(json.dumps(vec_res, indent=2) + "\n", encoding="utf-8")

    ok = (
        hygiene["ok"]
        and full_mods["ok"]
        and perm_res["wrong"] == 0
        and vote_res["wrong"] == 0
        and gate_res["ok"]
        and (vec_res is None or (vec_res["wrong"] == 0 and vec_res["qemu_wrong"] == 0 and vec_res["dynamic_drom_wrong"] == 0))
    )
    summary = {
        "ok": ok,
        "secs": round(time.time() - t0, 2),
        "lean_hygiene_ok": hygiene["ok"],
        "full_modules_ok": full_mods["ok"],
        "permitted_wrong": perm_res["wrong"],
        "permitted_total": perm_res["total"],
        "valid_vote_wrong": vote_res["wrong"],
        "valid_vote_total": vote_res["total"],
        "custody_gate_ok": gate_res["ok"],
        "bip340_vectors_wrong": None if vec_res is None else vec_res["wrong"],
        "bip340_vectors_total": None if vec_res is None else vec_res["total"],
    }
    print(json.dumps(summary, indent=2))
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
