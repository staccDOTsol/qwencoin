"""Python driver & structured parser for Leanify/1 resident kernel pure steps (spec/02 §§1–4, §7).

Wraps the native kernel binary (`~/leanify-work/bin/lk`) and provides DROM packing helpers for
dynamic RV32 chip execution (`lk_dyn.elf`).

Modes:
  - check (0): default Lean 4 kernel checking over LKB v2
  - canonical (1): §2 canonical(type) printer and byte-equality sentence checker
  - search (2): §1 deterministic proof search search_step(agenda, goal, fuel)
  - tactic (3): §4 tactic_step script execution + kernel verification
  - elab (4): §4 elab_step pinned surface elaborator + kernel verification
  - select (5): §3 select_axioms (consistent[F], covers, minimal, preference, intersection)
  - env_check (6): §7 environment contradiction check (search to False within fuel)
"""

from __future__ import annotations

import os
import re
import struct
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Sequence

LK_DROM_MAGIC = 0x4D444B4C  # 'LKDM'

MODE_IDS: dict[str, int] = {
    "check": 0,
    "canonical": 1,
    "search": 2,
    "tactic": 3,
    "elab": 4,
    "select": 5,
    "env_check": 6,
}

MODE_FLAGS: dict[str, str] = {
    "check": "",
    "canonical": "--canonical",
    "search": "--search",
    "tactic": "--tactic",
    "elab": "--elab",
    "select": "--select",
    "env_check": "--env-check",
}


def default_lk_bin() -> str:
    return os.environ.get("LK", str(Path.home() / "leanify-work/bin/lk"))


def pack_drom(
    lkb_bytes: bytes,
    *,
    mode: str = "check",
    flags: int = 0,
    fuel: int = 0,
    aux: bytes | str = b"",
) -> bytes:
    """Pack an LKB (and optional mode/flags/fuel/aux) into dynamic DROM bytes for lk_dyn.elf."""
    if len(lkb_bytes) % 4 != 0:
        raise ValueError("lkb_bytes length must be a multiple of 4")
    aux_b = aux.encode("utf-8") if isinstance(aux, str) else bytes(aux)
    lkb_words = len(lkb_bytes) // 4
    if mode == "check" and flags == 0 and fuel == 0 and not aux_b:
        return struct.pack("<I", lkb_words) + lkb_bytes
    if mode not in MODE_IDS:
        raise ValueError(f"unknown mode {mode!r}")
    hdr = struct.pack("<6I", LK_DROM_MAGIC, MODE_IDS[mode], flags, fuel & 0xFFFFFFFF, lkb_words, len(aux_b))
    pad = bytes((-len(aux_b)) % 4)
    return hdr + lkb_bytes + aux_b + pad


def run_lk_mode(
    lkb_path: str | Path | bytes,
    mode: str,
    *,
    aux: str | bytes | None = None,
    fuel: int = 0,
    trust_prims: bool = False,
    first: int = 0,
    count: int = 0,
    lk_bin: str | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    """Run the native kernel binary in a specific mode and return stdout/stderr/exit_code.

    ``lkb_path`` may be a filesystem path to an LKB v2 file OR raw LKB v2 ``bytes``.
    """
    if mode not in MODE_FLAGS:
        raise ValueError(f"unknown mode {mode!r}")
    lk = lk_bin or default_lk_bin()
    tmp_lkb: Path | None = None
    tmp_aux: Path | None = None
    try:
        if isinstance(lkb_path, (bytes, bytearray, memoryview)):
            fd_l, name_l = tempfile.mkstemp(prefix="lk_in_", suffix=".lkb")
            os.close(fd_l)
            tmp_lkb = Path(name_l)
            tmp_lkb.write_bytes(bytes(lkb_path))
            lkb_arg = str(tmp_lkb)
        else:
            lkb_arg = str(lkb_path)
        cmd = [lk, lkb_arg]
        if MODE_FLAGS[mode]:
            cmd.append(MODE_FLAGS[mode])
        if trust_prims:
            cmd.append("--trust-prims")
        if fuel:
            cmd += ["--fuel", str(int(fuel))]
        if first:
            cmd += ["--first", str(int(first))]
        if count:
            cmd += ["--count", str(int(count))]
        if aux is not None:
            aux_b = aux.encode("utf-8") if isinstance(aux, str) else bytes(aux)
            fd, name = tempfile.mkstemp(prefix="lk_aux_", suffix=".txt")
            os.close(fd)
            tmp_aux = Path(name)
            tmp_aux.write_bytes(aux_b)
            cmd += ["--aux", str(tmp_aux)]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return {
            "exit_code": p.returncode,
            "stdout": p.stdout,
            "stderr": p.stderr,
            "lines": p.stdout.splitlines(),
        }
    finally:
        if tmp_aux is not None and tmp_aux.exists():
            tmp_aux.unlink()
        if tmp_lkb is not None and tmp_lkb.exists():
            tmp_lkb.unlink()


def canonical_check(
    lkb_path: str | Path,
    decl_name: str,
    candidate_sentence: str,
    *,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§2 byte-equality sentence checker on the resident kernel."""
    aux = f"{decl_name}\n{candidate_sentence}"
    res = run_lk_mode(lkb_path, "canonical", aux=aux, trust_prims=trust_prims, lk_bin=lk_bin)
    line = res["lines"][-1] if res["lines"] else ""
    m_ok = re.match(r"^sentence_eq (\S+) (derived\[[^\]]*\]) match sha256=([0-9a-f]{64})$", line)
    if m_ok:
        return {
            "match": True,
            "name": m_ok.group(1),
            "verdict": m_ok.group(2),
            "sha256": m_ok.group(3),
            "exit_code": res["exit_code"],
            "raw": res["stdout"],
        }
    m_mis = re.match(r"^sentence_eq (\S+) mismatch at=(\d+) want_len=(\d+) got_len=(\d+)$", line)
    if m_mis:
        return {
            "match": False,
            "name": m_mis.group(1),
            "mismatch_at": int(m_mis.group(2)),
            "want_len": int(m_mis.group(3)),
            "got_len": int(m_mis.group(4)),
            "exit_code": res["exit_code"],
            "raw": res["stdout"],
        }
    return {"match": False, "error": line, "exit_code": res["exit_code"], "raw": res["stdout"]}


def search_step(
    lkb_path: str | Path,
    goal: str,
    *,
    fuel: int = 500,
    agenda: Sequence[str] | None = None,
    lemmas: Sequence[str] | None = None,
    universes: Sequence[str] | None = None,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§1 deterministic proof search search_step(agenda, goal, fuel)."""
    parts = []
    if universes:
        parts.append("universes: " + " ".join(universes))
    parts.append(f"fuel: {int(fuel)}")
    if agenda:
        parts.append("agenda: " + ",".join(agenda))
    if lemmas:
        parts.append("lemmas: " + ",".join(lemmas))
    parts.append(f"goal: {goal}")
    spec = "\n".join(parts) + "\n"
    res = run_lk_mode(lkb_path, "search", aux=spec, trust_prims=trust_prims, lk_bin=lk_bin)
    out: dict[str, Any] = {
        "found": False,
        "exhausted": False,
        "exit_code": res["exit_code"],
        "raw": res["stdout"],
        "spec": spec,
    }
    for ln in res["lines"]:
        if ln.startswith("search_found "):
            out["found"] = True
            out["term"] = ln[len("search_found "):]
        elif ln.startswith("goal_type "):
            out["goal_type"] = ln[len("goal_type "):]
        elif ln.startswith("verdict "):
            out["verdict"] = ln[len("verdict "):]
        elif ln.startswith("steps="):
            out["steps"] = int(ln.split("=", 1)[1])
        elif ln.startswith("search_exhausted "):
            out["exhausted"] = True
            m = re.search(r"fuel=(\d+) steps=(\d+)", ln)
            if m:
                out["fuel"] = int(m.group(1))
                out["steps"] = int(m.group(2))
    return out


def tactic_step(
    lkb_path: str | Path,
    goal: str,
    script: Sequence[str],
    *,
    fuel: int = 500,
    universes: Sequence[str] | None = None,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§4 tactic_step: execute explicit tactic script and kernel-check resulting term."""
    parts = []
    if universes:
        parts.append("universes: " + " ".join(universes))
    parts.append(f"fuel: {int(fuel)}")
    parts.append(f"goal: {goal}")
    parts.append("script:")
    parts.extend(script)
    spec = "\n".join(parts) + "\n"
    res = run_lk_mode(lkb_path, "tactic", aux=spec, trust_prims=trust_prims, lk_bin=lk_bin)
    out: dict[str, Any] = {
        "ok": False,
        "steps_trace": [],
        "exit_code": res["exit_code"],
        "raw": res["stdout"],
        "spec": spec,
    }
    for ln in res["lines"]:
        if ln.startswith("step "):
            out["steps_trace"].append(ln)
        elif ln.startswith("tactic_term "):
            out["ok"] = True
            out["term"] = ln[len("tactic_term "):]
        elif ln.startswith("goal_type "):
            out["goal_type"] = ln[len("goal_type "):]
        elif ln.startswith("verdict "):
            out["verdict"] = ln[len("verdict "):]
        elif ln.startswith("tactic reject("):
            out["reject"] = ln
    return out


def elab_step(
    lkb_path: str | Path,
    term: str,
    *,
    expected: str | None = None,
    universes: Sequence[str] | None = None,
    fuel: int = 100000,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§4 elab_step: elaborate surface term in pinned fragment against env and kernel-check."""
    parts = []
    if universes:
        parts.append("universes: " + " ".join(universes))
    parts.append(f"fuel: {int(fuel)}")
    if expected is not None:
        parts.append(f"expected: {expected}")
    parts.append(f"term: {term}")
    spec = "\n".join(parts) + "\n"
    res = run_lk_mode(lkb_path, "elab", aux=spec, trust_prims=trust_prims, lk_bin=lk_bin)
    out: dict[str, Any] = {
        "ok": False,
        "exit_code": res["exit_code"],
        "raw": res["stdout"],
        "spec": spec,
    }
    for ln in res["lines"]:
        if ln.startswith("elab_term "):
            out["ok"] = True
            out["term"] = ln[len("elab_term "):]
        elif ln.startswith("elab_type "):
            out["type"] = ln[len("elab_type "):]
        elif ln.startswith("verdict "):
            out["verdict"] = ln[len("verdict "):]
        elif ln.startswith("elab reject("):
            out["reject"] = ln
    return out


def select_axioms(
    lkb_path: str | Path,
    charter: Sequence[str],
    candidates: Sequence[tuple[str, Sequence[str]]],
    *,
    preference: Sequence[str] | None = None,
    query: str | None = None,
    lemmas: Sequence[str] | None = None,
    countermodels: Sequence[tuple[str, str, str]] | None = None,
    fuel: int = 500,
    check_minimal: bool = True,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§3 select_axioms: consistent[F](S), covers(S, C), minimal, preference, and intersection."""
    parts = [f"fuel: {int(fuel)}", f"minimal: {1 if check_minimal else 0}"]
    if lemmas:
        parts.append("lemmas: " + ",".join(lemmas))
    parts.append("charter: " + " ; ".join(charter))
    for cid, axs in candidates:
        parts.append(f"candidate {cid}: " + ",".join(axs))
    if preference is not None:
        parts.append("preference: " + ",".join(preference))
    if countermodels:
        for cid, ax_nm, cm_term in countermodels:
            parts.append(f"countermodel {cid} {ax_nm}: {cm_term}")
    if query is not None:
        parts.append(f"query: {query}")
    spec = "\n".join(parts) + "\n"
    res = run_lk_mode(lkb_path, "select", aux=spec, trust_prims=trust_prims, lk_bin=lk_bin)
    out: dict[str, Any] = {
        "candidates": [],
        "selected": None,
        "selected_hash": None,
        "no_pick": False,
        "no_admissible": False,
        "candidates_hash": None,
        "charter_hash": None,
        "intersection": None,
        "exit_code": res["exit_code"],
        "raw": res["stdout"],
        "spec": spec,
    }
    for ln in res["lines"]:
        m_c = re.match(
            r"^candidate (\S+) hash=([0-9a-f]{64}) consistent=(\d) covers=(\d) minimal=(\d) admissible=(\d)$",
            ln,
        )
        if m_c:
            out["candidates"].append({
                "id": m_c.group(1),
                "hash": m_c.group(2),
                "consistent": bool(int(m_c.group(3))),
                "covers": bool(int(m_c.group(4))),
                "minimal": bool(int(m_c.group(5))),
                "admissible": bool(int(m_c.group(6))),
            })
            continue
        m_sel = re.match(
            r"^selected\[([^:\]]+):([0-9a-f]{64})\] candidates_hash=([0-9a-f]{64}) charter_hash=([0-9a-f]{64})",
            ln,
        )
        if m_sel:
            out["selected"] = m_sel.group(1)
            out["selected_hash"] = m_sel.group(2)
            out["candidates_hash"] = m_sel.group(3)
            out["charter_hash"] = m_sel.group(4)
            continue
        m_np = re.match(
            r"^no_pick admissible=(\d+) candidates_hash=([0-9a-f]{64}) charter_hash=([0-9a-f]{64})$",
            ln,
        )
        if m_np:
            out["no_pick"] = True
            out["admissible_count"] = int(m_np.group(1))
            out["candidates_hash"] = m_np.group(2)
            out["charter_hash"] = m_np.group(3)
            continue
        m_na = re.match(r"^no_admissible candidates_hash=([0-9a-f]{64}) charter_hash=([0-9a-f]{64})$", ln)
        if m_na:
            out["no_admissible"] = True
            out["candidates_hash"] = m_na.group(1)
            out["charter_hash"] = m_na.group(2)
            continue
        m_int = re.match(r"^intersection derived\[\] relative_to=([0-9a-f]{64}) type=(.*)$", ln)
        if m_int:
            out["intersection"] = {"derived": True, "relative_to": m_int.group(1), "type": m_int.group(2)}
            continue
        m_nu = re.match(r"^intersection not_universal relative_to=([0-9a-f]{64})$", ln)
        if m_nu:
            out["intersection"] = {"derived": False, "relative_to": m_nu.group(1)}
    return out


def env_check(
    lkb_path: str | Path,
    *,
    span: str | None = None,
    lemmas: Sequence[str] | None = None,
    fuel: int = 500,
    trust_prims: bool = False,
    lk_bin: str | None = None,
) -> dict[str, Any]:
    """§7 environment contradiction check: rejects if new span + env derives False within fuel."""
    parts = [f"fuel: {int(fuel)}"]
    if lemmas:
        parts.append("lemmas: " + ",".join(lemmas))
    if span is not None:
        parts.append(f"span: {span}")
    spec = "\n".join(parts) + "\n"
    res = run_lk_mode(lkb_path, "env_check", aux=spec, trust_prims=trust_prims, lk_bin=lk_bin)
    line = res["lines"][-1] if res["lines"] else ""
    m_ok = re.match(r"^env_check ok consistent\[F\] fuel=(\d+) steps=(\d+) sha256=([0-9a-f]{64})$", line)
    if m_ok:
        return {
            "consistent": True,
            "rejected": False,
            "fuel": int(m_ok.group(1)),
            "steps": int(m_ok.group(2)),
            "sha256": m_ok.group(3),
            "exit_code": res["exit_code"],
            "raw": res["stdout"],
            "spec": spec,
        }
    m_rej = re.match(r"^env_check reject\(contradiction\) steps=(\d+) proof=(.*)$", line)
    if m_rej:
        return {
            "consistent": False,
            "rejected": True,
            "reason": "contradiction",
            "steps": int(m_rej.group(1)),
            "proof": m_rej.group(2),
            "exit_code": res["exit_code"],
            "raw": res["stdout"],
            "spec": spec,
        }
    return {
        "consistent": False,
        "rejected": True,
        "reason": line,
        "exit_code": res["exit_code"],
        "raw": res["stdout"],
        "spec": spec,
    }
