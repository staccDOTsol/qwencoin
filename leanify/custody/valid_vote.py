"""Per-vote Lean 4 generator and dual-oracle checker for `valid_vote`.

For each concrete consensus vote `v`, generates a Lean 4 module proving:
    theorem <name> : LeanifyVote.valid_vote <v> := by decide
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


def ensure_valid_vote_olean(work_dir: Path | None = None) -> Path:
    """Ensure `BFTQuorumSafety.olean` and `ValidVote.olean` exist."""
    ldir = (work_dir or CUSTODY_WORK) / "lean"
    ldir.mkdir(parents=True, exist_ok=True)
    env = _lean_env(ldir)

    six_dir = WORK_DIR / "six"
    bft_src = REPO_ROOT / "ergo" / "lean4-proofs" / "bft-quorum" / "BFTQuorumSafety.lean"
    if not (six_dir / "BFTQuorumSafety.olean").exists() and not (ldir / "BFTQuorumSafety.olean").exists():
        shutil.copy2(bft_src, ldir / "BFTQuorumSafety.lean")
        subprocess.run(["lean", "-o", "BFTQuorumSafety.olean", "BFTQuorumSafety.lean"],
                       cwd=str(ldir), env=env, check=True)

    src = HERE / "ValidVote.lean"
    dst = ldir / "ValidVote.lean"
    olean = ldir / "ValidVote.olean"
    if not olean.exists() or src.stat().st_mtime > olean.stat().st_mtime:
        shutil.copy2(src, dst)
        subprocess.run(["lean", "-o", "ValidVote.olean", "ValidVote.lean"],
                       cwd=str(ldir), env=env, check=True)
    return ldir


def _nat(x: Any, name: str) -> int:
    if isinstance(x, bool) or not isinstance(x, int) or x < 0:
        raise ValueError(f"{name} must be a non-negative int, got {x!r}")
    return x


def _render_verdict(v: str) -> str:
    s = str(v).strip().upper()
    if s == "MATCH":
        return "BFTQuorumSafety.Verdict.MATCH"
    if s == "MISMATCH":
        return "BFTQuorumSafety.Verdict.MISMATCH"
    raise ValueError(f"verdict must be 'MATCH' or 'MISMATCH', got {v!r}")


def _render_peer(p: dict[str, Any]) -> str:
    return f"⟨{_nat(p['peerId'], 'peerId')}, {_nat(p['modelHash'], 'modelHash')}⟩"


def _render_prior(pv: dict[str, Any]) -> str:
    return (
        f"⟨{_nat(pv['peerId'], 'prior.peerId')}, "
        f"{_nat(pv['jobId'], 'prior.jobId')}, "
        f"{_render_verdict(pv['verdict'])}⟩"
    )


def render_vote_lean(vote: dict[str, Any], *, thm_name: str = "vote_valid") -> str:
    """Render a standalone Lean 4 file asserting `valid_vote v := by decide`."""
    worker = _render_peer(vote["worker"])
    job = vote["job"]
    job_str = f"⟨{_nat(job['jobId'], 'job.jobId')}, {_nat(job['modelHash'], 'job.modelHash')}⟩"
    committee = ", ".join(_render_peer(p) for p in vote["committee"])
    voter = _render_peer(vote["voter"])
    verdict = _render_verdict(vote["verdict"])
    priors = ", ".join(_render_prior(pv) for pv in vote.get("priorVotes", []))
    max_byz = _nat(vote.get("maxByz", 0), "maxByz")

    return f"""import ValidVote

namespace LeanifyVoteInst

def instVote : LeanifyVote.VoteInstance :=
  {{ worker := {worker}
    job := {job_str}
    committee := [{committee}]
    voter := {voter}
    verdict := {verdict}
    priorVotes := [{priors}]
    maxByz := {max_byz} }}

theorem {thm_name} : LeanifyVote.valid_vote instVote := by
  decide

end LeanifyVoteInst
"""


def _extract_verdict(lk_stdout: str, thm_full: str) -> str | None:
    for ln in reversed(lk_stdout.splitlines()):
        parts = ln.split()
        if len(parts) >= 3 and parts[1] == thm_full:
            return parts[2]
    return None


def check_valid_vote(
    vote: dict[str, Any],
    *,
    check_nanoda: bool = True,
    keep_lkb_path: Path | str | None = None,
    work_dir: Path | None = None,
) -> dict[str, Any]:
    """Generate `theorem ... : valid_vote v := by decide`, export, and check with lk & nanoda_bin."""
    ldir = ensure_valid_vote_olean(work_dir)
    env = _lean_env(ldir)

    canonical_json = json.dumps(vote, sort_keys=True, separators=(",", ":")).encode("utf-8")
    vote_sha = hashlib.sha256(canonical_json).hexdigest()
    thm_name = f"valid_vote_{vote_sha[:12]}"
    thm_full = f"LeanifyVoteInst.{thm_name}"

    lean_src = render_vote_lean(vote, thm_name=thm_name)
    with tempfile.TemporaryDirectory(dir=str(ldir), prefix="vinst_") as td:
        tdir = Path(td)
        mod_name = f"VoteInst_{vote_sha[:12]}"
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
                "vote_sha256": vote_sha,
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
        lk_ok = (p_lk.returncode == 0 and verdict == "derived[]")

        nanoda_ok = True
        nanoda_info: dict[str, Any] | None = None
        if check_nanoda:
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
            "vote_sha256": vote_sha,
        }


def sample_valid_votes() -> list[tuple[str, dict[str, Any]]]:
    comm4 = [
        {"peerId": 1, "modelHash": 42},
        {"peerId": 2, "modelHash": 42},
        {"peerId": 3, "modelHash": 42},
        {"peerId": 4, "modelHash": 42},
    ]
    return [
        ("valid_match_vote", {
            "worker": {"peerId": 0, "modelHash": 42},
            "job": {"jobId": 7, "modelHash": 42},
            "committee": comm4,
            "voter": {"peerId": 2, "modelHash": 42},
            "verdict": "MATCH",
            "priorVotes": [{"peerId": 1, "jobId": 7, "verdict": "MATCH"}],
            "maxByz": 1,
        }),
        ("valid_mismatch_vote", {
            "worker": {"peerId": 0, "modelHash": 42},
            "job": {"jobId": 8, "modelHash": 42},
            "committee": comm4,
            "voter": {"peerId": 3, "modelHash": 42},
            "verdict": "MISMATCH",
            "priorVotes": [
                {"peerId": 3, "jobId": 7, "verdict": "MATCH"},  # different job OK!
                {"peerId": 1, "jobId": 8, "verdict": "MISMATCH"},
            ],
            "maxByz": 1,
        }),
        ("valid_tiebreaker_n3_f0", {
            "worker": {"peerId": 9, "modelHash": 100},
            "job": {"jobId": 1, "modelHash": 100},
            "committee": [
                {"peerId": 1, "modelHash": 100},
                {"peerId": 2, "modelHash": 100},
                {"peerId": 3, "modelHash": 100},
            ],
            "voter": {"peerId": 1, "modelHash": 100},
            "verdict": "MATCH",
            "priorVotes": [],
            "maxByz": 0,
        }),
    ]


def sample_invalid_votes() -> list[tuple[str, dict[str, Any]]]:
    base = sample_valid_votes()[0][1]
    return [
        ("invalid_equivocating_vote", {
            **base,
            "voter": {"peerId": 1, "modelHash": 42},
            "verdict": "MISMATCH",  # peer 1 already voted MATCH on job 7!
        }),
        ("invalid_duplicate_vote", {
            **base,
            "voter": {"peerId": 1, "modelHash": 42},
            "verdict": "MATCH",  # peer 1 already voted on job 7!
        }),
        ("invalid_self_verification_worker", {
            **base,
            "committee": base["committee"] + [{"peerId": 0, "modelHash": 42}],
            "voter": {"peerId": 0, "modelHash": 42},
        }),
        ("invalid_model_hash_mismatch", {
            **base,
            "voter": {"peerId": 2, "modelHash": 999},  # != job.modelHash 42
        }),
        ("invalid_non_member_voter", {
            **base,
            "voter": {"peerId": 99, "modelHash": 42},
        }),
        ("invalid_duplicate_committee_peer", {
            **base,
            "committee": [
                {"peerId": 1, "modelHash": 42},
                {"peerId": 1, "modelHash": 42},
                {"peerId": 2, "modelHash": 42},
                {"peerId": 3, "modelHash": 42},
            ],
        }),
        ("invalid_byzantine_bound", {
            **base,
            "maxByz": 2,  # 3*2 >= 4
        }),
        ("invalid_equivocating_history", {
            **base,
            "priorVotes": [
                {"peerId": 1, "jobId": 7, "verdict": "MATCH"},
                {"peerId": 1, "jobId": 7, "verdict": "MISMATCH"},
            ],
        }),
    ]


def run_valid_vote_suite(*, work_dir: Path | None = None, keep_valid_lkb: Path | None = None) -> dict[str, Any]:
    """Run valid and invalid `valid_vote` checks on lk and nanoda_bin."""
    results = []
    wrong = 0
    for idx, (label, vote) in enumerate(sample_valid_votes()):
        kp = keep_valid_lkb if idx == 0 else None
        r = check_valid_vote(vote, check_nanoda=True, keep_lkb_path=kp, work_dir=work_dir)
        passed = r["ok"] is True and r["lk_ok"] and r["nanoda_ok"]
        if not passed:
            wrong += 1
        results.append({"name": label, "expected": True, "passed": passed, **r})

    for label, vote in sample_invalid_votes():
        r = check_valid_vote(vote, check_nanoda=True, work_dir=work_dir)
        passed = r["ok"] is False
        if not passed:
            wrong += 1
        results.append({"name": label, "expected": False, "passed": passed, **r})

    return {
        "total": len(results),
        "valid_cases": len(sample_valid_votes()),
        "invalid_cases": len(sample_invalid_votes()),
        "wrong": wrong,
        "cases": results,
    }
