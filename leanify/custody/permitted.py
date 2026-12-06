"""Per-payload Lean 4 generator and dual-oracle checker for `permitted(payload)`.

For each concrete custody payload `p`, generates a Lean 4 module proving:
    theorem <name> : LeanifyCustody.permitted <p> := by decide
(never `native_decide`, `bv_decide`, or `ofReduceBool`), compiles with pinned Lean v4.36.0,
exports the minimal closure via `leanexport`, packs to LKB v2, and verifies with BOTH
the resident `lk` kernel (`derived[]`, zero axioms) AND `nanoda_bin`.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from leanify import conform, lkb

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
WORK_DIR = Path(os.environ.get("LEANIFY_WORK", str(Path.home() / "leanify-work")))
CUSTODY_WORK = WORK_DIR / "custody"
LEAN_WORK = CUSTODY_WORK / "lean"
TOOLCHAIN = Path(os.environ.get(
    "LEANIFY_TOOLCHAIN",
    str(Path.home() / ".elan" / "toolchains" / "leanprover--lean4---v4.36.0"),
))
LK_BIN = Path(os.environ.get("LEANIFY_LK_BIN", str(WORK_DIR / "bin" / "lk")))
NANODA_BIN = Path(os.environ.get("LEANIFY_NANODA_BIN", str(TOOLCHAIN / "bin" / "nanoda_bin")))


def _lean_env(lean_dir: Path) -> dict[str, str]:
    env = os.environ.copy()
    env["PATH"] = f"{TOOLCHAIN / 'bin'}:{env.get('PATH', '')}"
    six_dir = WORK_DIR / "six"
    parts = [str(TOOLCHAIN / "lib" / "lean")]
    if six_dir.is_dir():
        parts.append(str(six_dir))
    parts.append(str(lean_dir))
    env["LEAN_PATH"] = ":".join(parts)
    return env


def ensure_permitted_olean(work_dir: Path | None = None) -> Path:
    """Ensure `P4IEscrowConservation.olean`, `BFTQuorumSafety.olean`, and `Permitted.olean` exist."""
    ldir = (work_dir or CUSTODY_WORK) / "lean"
    ldir.mkdir(parents=True, exist_ok=True)
    env = _lean_env(ldir)

    # Ensure base proof modules exist either in ~/leanify-work/six or compiled locally
    six_dir = WORK_DIR / "six"
    base_mods = [
        ("P4IEscrowConservation", REPO_ROOT / "ergo" / "lean4-proofs" / "p4i-escrow" / "P4IEscrowConservation.lean"),
        ("BFTQuorumSafety", REPO_ROOT / "ergo" / "lean4-proofs" / "bft-quorum" / "BFTQuorumSafety.lean"),
    ]
    for mod, src in base_mods:
        if not (six_dir / f"{mod}.olean").exists() and not (ldir / f"{mod}.olean").exists():
            shutil.copy2(src, ldir / f"{mod}.lean")
            subprocess.run(["lean", "-o", f"{mod}.olean", f"{mod}.lean"], cwd=str(ldir), env=env, check=True)

    src = HERE / "Permitted.lean"
    dst = ldir / "Permitted.lean"
    olean = ldir / "Permitted.olean"
    if not olean.exists() or src.stat().st_mtime > olean.stat().st_mtime:
        shutil.copy2(src, dst)
        subprocess.run(["lean", "-o", "Permitted.olean", "Permitted.lean"], cwd=str(ldir), env=env, check=True)
    return ldir


def _parse_warrant_int(val: Any) -> int:
    if isinstance(val, int) and not isinstance(val, bool):
        if val < 0:
            raise ValueError("warrantHash must be non-negative")
        return val
    if isinstance(val, (bytes, bytearray)):
        return int.from_bytes(val, "big")
    if isinstance(val, str):
        s = val.strip()
        if not s:
            return 0
        if s.startswith(("0x", "0X")):
            return int(s, 16)
        if all(c in "0123456789abcdefABCDEF" for c in s) and len(s) >= 16:
            return int(s, 16)
        return int(s, 10)
    raise TypeError(f"unsupported warrantHash type: {type(val).__name__}")


def _nat(x: Any, name: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < 0:
        raise ValueError(f"{name} must be a non-negative int, got {x!r}")
    return x


def _render_party(p: str) -> str:
    if p == "workerA":
        return "P4IEscrow.BondedParty.workerA"
    if p == "verifierB":
        return "P4IEscrow.BondedParty.verifierB"
    raise ValueError(f"unknown BondedParty {p!r}")


def _render_tx(tx: dict[str, Any]) -> str:
    kind = str(tx["kind"])
    if kind == "fundEscrow":
        return f"P4IEscrow.P4ITx.fundEscrow {_nat(tx['amount'], 'amount')}"
    if kind == "postBondA":
        return f"P4IEscrow.P4ITx.postBondA {_nat(tx['amount'], 'amount')}"
    if kind == "postBondB":
        return f"P4IEscrow.P4ITx.postBondB {_nat(tx['amount'], 'amount')}"
    if kind == "unbondA":
        return f"P4IEscrow.P4ITx.unbondA {_nat(tx['amount'], 'amount')}"
    if kind == "unbondB":
        return f"P4IEscrow.P4ITx.unbondB {_nat(tx['amount'], 'amount')}"
    if kind == "coopSettle":
        return (
            f"P4IEscrow.P4ITx.coopSettle "
            f"{_nat(tx['workerPay'], 'workerPay')} "
            f"{_nat(tx['verifierPay'], 'verifierPay')} "
            f"{_nat(tx['burn'], 'burn')}"
        )
    if kind == "timeoutRefund":
        return "P4IEscrow.P4ITx.timeoutRefund"
    if kind == "singleSlash":
        return (
            f"P4IEscrow.P4ITx.singleSlash "
            f"{_nat(tx['slashA'], 'slashA')} "
            f"{_nat(tx['challengerBounty'], 'challengerBounty')}"
        )
    if kind == "cartelDoubleSlash":
        return (
            f"P4IEscrow.P4ITx.cartelDoubleSlash "
            f"{_nat(tx['slashA'], 'slashA')} "
            f"{_nat(tx['slashB'], 'slashB')} "
            f"{_nat(tx['challengerBounty'], 'challengerBounty')}"
        )
    if kind == "revealGriefForfeit":
        return (
            f"P4IEscrow.P4ITx.revealGriefForfeit "
            f"{_render_party(tx['party'])} "
            f"{_nat(tx['forfeit'], 'forfeit')} "
            f"{_nat(tx['challengerShare'], 'challengerShare')}"
        )
    raise ValueError(f"unknown P4ITx kind {kind!r}")


def render_payload_lean(payload: dict[str, Any], *, thm_name: str = "payload_permitted") -> str:
    """Render a standalone Lean 4 file asserting `permitted p := by decide`."""
    led = payload["ledger"]
    tx_str = _render_tx(payload["tx"])
    worker_id = _nat(payload["workerId"], "workerId")
    committee = [_nat(x, "committee[]") for x in payload["committee"]]
    signers = [_nat(x, "signers[]") for x in payload["signers"]]
    max_byz = _nat(payload["maxByzantine"], "maxByzantine")
    warrant_int = _parse_warrant_int(payload.get("warrantHash", 0))
    # Compactly reduce 256-bit warrant hash to a non-zero 64-bit Nat if > 2^64-1 while preserving zero iff 0
    if warrant_int > 0:
        warrant_nat = (warrant_int & ((1 << 64) - 1)) or 1
    else:
        warrant_nat = 0

    return f"""import Permitted

namespace LeanifyCustodyInst

def instPayload : LeanifyCustody.CustodyPayload :=
  {{ ledger :=
      {{ buyerBal := {_nat(led['buyerBal'], 'buyerBal')}
        workerBal := {_nat(led['workerBal'], 'workerBal')}
        verifierBal := {_nat(led['verifierBal'], 'verifierBal')}
        challengerBal := {_nat(led['challengerBal'], 'challengerBal')}
        escrowLocked := {_nat(led['escrowLocked'], 'escrowLocked')}
        bondA := {_nat(led['bondA'], 'bondA')}
        bondB := {_nat(led['bondB'], 'bondB')}
        burnedTotal := {_nat(led['burnedTotal'], 'burnedTotal')} }}
    tx := {tx_str}
    workerId := {worker_id}
    committee := [{", ".join(str(x) for x in committee)}]
    signers := [{", ".join(str(x) for x in signers)}]
    maxByzantine := {max_byz}
    warrantHash := {warrant_nat} }}

theorem {thm_name} : LeanifyCustody.permitted instPayload := by
  decide

end LeanifyCustodyInst
"""


def _extract_verdict(lk_stdout: str, thm_full: str) -> str | None:
    for ln in reversed(lk_stdout.splitlines()):
        parts = ln.split()
        if len(parts) >= 3 and parts[1] == thm_full:
            return parts[2]
    return None


def check_permitted(
    payload: dict[str, Any],
    *,
    check_nanoda: bool = True,
    keep_lkb_path: Path | str | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate `theorem ... : permitted p := by decide`, export, and check with lk & nanoda_bin."""
    ldir = ensure_permitted_olean(work_dir)
    env = _lean_env(ldir)

    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    payload_sha = hashlib.sha256(canonical_json).hexdigest()
    warrant_int = _parse_warrant_int(payload.get("warrantHash", 0))
    thm_name = f"permitted_{payload_sha[:12]}"
    thm_full = f"LeanifyCustodyInst.{thm_name}"

    lean_src = render_payload_lean(payload, thm_name=thm_name)
    with tempfile.TemporaryDirectory(dir=str(ldir), prefix="inst_") as td:
        tdir = Path(td)
        mod_name = f"PermInst_{payload_sha[:12]}"
        src_path = tdir / f"{mod_name}.lean"
        src_path.write_text(lean_src, encoding="utf-8")
        inst_env = env.copy()
        inst_env["LEAN_PATH"] = f"{tdir}:{env['LEAN_PATH']}"

        p_lean = subprocess.run(
            ["lean", "-o", f"{mod_name}.olean", f"{mod_name}.lean"],
            cwd=str(tdir),
            env=inst_env,
            capture_output=True,
            text=True,
            check=False,
        )
        if p_lean.returncode != 0:
            return {
                "ok": False,
                "verdict": "reject(decide_failed)",
                "theorem": thm_full,
                "lean_ok": False,
                "lk_ok": False,
                "nanoda_ok": False,
                "payload_sha256": payload_sha,
                "warrant_hash_int": warrant_int,
                "error": (p_lean.stdout + p_lean.stderr).strip()[:400],
            }

        nd_path = tdir / f"{mod_name}.ndjson"
        with open(nd_path, "w", encoding="utf-8") as nf:
            subprocess.run(
                ["leanexport", mod_name, "--", thm_full],
                cwd=str(tdir),
                env=inst_env,
                stdout=nf,
                check=True,
            )

        lkb_bytes = lkb.fill_meta(lkb.pack(open(nd_path, encoding="utf-8")))
        lkb_sha = hashlib.sha256(lkb_bytes).hexdigest()
        lkb_path = tdir / f"{mod_name}.lkb"
        lkb_path.write_bytes(lkb_bytes)
        if keep_lkb_path is not None:
            kp = Path(keep_lkb_path)
            kp.parent.mkdir(parents=True, exist_ok=True)
            kp.write_bytes(lkb_bytes)

        p_lk = subprocess.run(
            f"ulimit -s unlimited; exec {LK_BIN} {lkb_path}",
            shell=True,
            executable="/bin/bash",
            capture_output=True,
            text=True,
            check=False,
        )
        lk_lines = p_lk.stdout.splitlines()
        verdict = _extract_verdict(p_lk.stdout, thm_full) or "unknown"
        lk_summary = lk_lines[-1] if lk_lines else ""
        # Require zero rejections AND derived[] (no non-standard axioms, no admitted axioms!)
        lk_ok = (p_lk.returncode == 0 and verdict == "derived[]")

        nanoda_ok = True
        nanoda_info: dict[str, Any] | None = None
        if check_nanoda:
            # Verify no forbidden compiler axioms exist in export
            axioms = conform.axiom_names(conform.read_records(nd_path))
            forbidden = [a for a in axioms if a in ("Lean.ofReduceBool", "Lean.trustCompiler")]
            nanoda_info = conform.run_nanoda(str(NANODA_BIN), nd_path, tdir)
            nanoda_ok = (not nanoda_info["rejects"]) and (len(forbidden) == 0)

        ok = lk_ok and nanoda_ok
        return {
            "ok": ok,
            "verdict": verdict if ok else f"reject({verdict})",
            "theorem": thm_full,
            "lean_ok": True,
            "lk_ok": lk_ok,
            "lk_summary": lk_summary,
            "nanoda_ok": nanoda_ok,
            "nanoda_info": nanoda_info,
            "lkb_bytes": len(lkb_bytes),
            "lkb_sha256": lkb_sha,
            "payload_sha256": payload_sha,
            "warrant_hash_int": warrant_int,
        }


def sample_valid_payloads() -> list[tuple[str, dict[str, Any]]]:
    base_ledger = {
        "buyerBal": 90000,
        "workerBal": 10000,
        "verifierBal": 10000,
        "challengerBal": 0,
        "escrowLocked": 10000,
        "bondA": 40000,
        "bondB": 40000,
        "burnedTotal": 0,
    }
    unlocked_ledger = {**base_ledger, "escrowLocked": 0}
    return [
        ("valid_coop_settle", {
            "ledger": base_ledger,
            "tx": {"kind": "coopSettle", "workerPay": 7000, "verifierPay": 2500, "burn": 500},
            "workerId": 10,
            "committee": [1, 2, 3, 4],
            "signers": [1, 2, 3],
            "maxByzantine": 1,
            "warrantHash": "0x123456789abcdef0",
        }),
        ("valid_fund_escrow", {
            "ledger": unlocked_ledger,
            "tx": {"kind": "fundEscrow", "amount": 15000},
            "workerId": 10,
            "committee": [1, 2, 3],
            "signers": [1, 2],
            "maxByzantine": 0,
            "warrantHash": "0xabcdef0123456789",
        }),
        ("valid_unbond_unlocked", {
            "ledger": unlocked_ledger,
            "tx": {"kind": "unbondA", "amount": 5000},
            "workerId": 10,
            "committee": [1, 2, 3, 4],
            "signers": [2, 3, 4],
            "maxByzantine": 1,
            "warrantHash": "0xdeadbeef01020304",
        }),
        ("valid_single_slash", {
            "ledger": base_ledger,
            "tx": {"kind": "singleSlash", "slashA": 20000, "challengerBounty": 10000},
            "workerId": 10,
            "committee": [1, 2, 3, 4],
            "signers": [1, 3, 4],
            "maxByzantine": 1,
            "warrantHash": "0x9988776655443322",
        }),
        ("valid_cartel_double_slash", {
            "ledger": base_ledger,
            "tx": {"kind": "cartelDoubleSlash", "slashA": 30000, "slashB": 30000, "challengerBounty": 30000},
            "workerId": 10,
            "committee": [1, 2, 3, 4],
            "signers": [1, 2, 3, 4],
            "maxByzantine": 1,
            "warrantHash": "0x5566778899aabbcc",
        }),
    ]


def sample_invalid_payloads() -> list[tuple[str, dict[str, Any]]]:
    base_valid = sample_valid_payloads()[0][1]
    return [
        ("invalid_zero_warrant", {**base_valid, "warrantHash": 0}),
        ("invalid_frontrun_unbond_locked", {
            **base_valid,
            "tx": {"kind": "unbondA", "amount": 5000},  # escrowLocked == 10000 > 0!
        }),
        ("invalid_insolvent_slash", {
            **base_valid,
            "tx": {"kind": "singleSlash", "slashA": 50000, "challengerBounty": 10000},  # > bondA 40000
        }),
        ("invalid_coop_settle_mismatch", {
            **base_valid,
            "tx": {"kind": "coopSettle", "workerPay": 7000, "verifierPay": 2500, "burn": 600},  # 10100 != 10000
        }),
        ("invalid_quorum_below_2_3", {
            **base_valid,
            "signers": [1, 2],  # 2 of 4 < 2/3
        }),
        ("invalid_worker_self_verify", {
            **base_valid,
            "workerId": 1,  # worker inside committee!
        }),
        ("invalid_duplicate_signers", {
            **base_valid,
            "signers": [1, 1, 2],  # vote stuffing!
        }),
        ("invalid_byzantine_bound", {
            **base_valid,
            "maxByzantine": 2,  # 3*2 = 6 >= 4!
        }),
    ]


def run_permitted_suite(*, work_dir: Path | None = None, keep_valid_lkb: Path | None = None) -> dict[str, Any]:
    """Run valid and invalid `permitted(payload)` checks on lk and nanoda_bin."""
    results = []
    wrong = 0
    for idx, (label, payload) in enumerate(sample_valid_payloads()):
        kp = keep_valid_lkb if idx == 0 else None
        r = check_permitted(payload, check_nanoda=True, keep_lkb_path=kp, work_dir=work_dir)
        passed = r["ok"] is True and r["lk_ok"] and r["nanoda_ok"]
        if not passed:
            wrong += 1
        results.append({"name": label, "expected": True, "passed": passed, **r})

    for label, payload in sample_invalid_payloads():
        r = check_permitted(payload, check_nanoda=True, work_dir=work_dir)
        passed = r["ok"] is False
        if not passed:
            wrong += 1
        results.append({"name": label, "expected": False, "passed": passed, **r})

    return {
        "total": len(results),
        "valid_cases": len(sample_valid_payloads()),
        "invalid_cases": len(sample_invalid_payloads()),
        "wrong": wrong,
        "cases": results,
    }
