"""Generate verifiable JSON receipts for Workstream 6.6 (Node Rails) into ``leanify/receipts/rails/``."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from leanify.rails import (  # noqa: E402
    LEAN_GITHASH,
    LEAN_VERSION,
    NANODA_VERSION,
    LedgerError,
    VerdictLedger,
    parse_verdict_line,
    replay_ledger,
    resident_sha256,
)

RECEIPTS_DIR = ROOT / "leanify" / "receipts" / "rails"


def _build_ledger_receipt() -> dict[str, Any]:
    led = VerdictLedger()
    v1 = parse_verdict_line("23 two_two derived[]").with_canonical("Eq Nat (Nat.add 2 2) 4")
    v2 = parse_verdict_line("25 perm_mono derived[Permitted]").with_canonical("Permitted a -> Permitted b")
    e1 = led.extend(v1)
    e2 = led.extend(v2)

    contradiction_rejected = False
    try:
        v_bad = parse_verdict_line("26 bad derived[BadAx]").with_canonical("False")
        led.extend(v_bad, env_checker=lambda env, v, lkb_b: (False, "False derived within fuel"))
    except LedgerError:
        contradiction_rejected = True

    rb = led.rollback(1, reason="retract Permitted module")
    rep = led.replay()

    # Cross-check resident SHA-256 chain links against hashlib.sha256
    h0 = bytes.fromhex(led.e0_hex)
    h1_hl = hashlib.sha256(h0 + bytes.fromhex(e1.payload_bytes_hex)).hexdigest()
    h2_hl = hashlib.sha256(bytes.fromhex(h1_hl) + bytes.fromhex(e2.payload_bytes_hex)).hexdigest()
    h3_hl = hashlib.sha256(bytes.fromhex(h2_hl) + bytes.fromhex(rb.payload_bytes_hex)).hexdigest()

    # Tamper detection checks
    ser = led.to_dict()
    tampered_head = json.loads(json.dumps(ser["entries"]))
    tampered_head[0]["head_hash"] = "00" * 32
    t_head_res = replay_ledger(ser["e0"], tampered_head)

    tampered_axioms = json.loads(json.dumps(ser["entries"]))
    tampered_axioms[1]["verdict"]["axioms"] = []
    t_ax_res = replay_ledger(ser["e0"], tampered_axioms)

    return {
        "lean_version": LEAN_VERSION,
        "lean_githash": LEAN_GITHASH,
        "nanoda_version": NANODA_VERSION,
        "hash_circuit": "hashformer.executor.sha256",
        "ledger": ser,
        "replay_ok": rep.ok,
        "replay_head": rep.head_hash,
        "trusted_sentences_after_rollback": sorted(rep.trusted_sentences()),
        "contradiction_rejected": contradiction_rejected,
        "hashlib_crosscheck": {
            "e1_match": e1.head_hash == h1_hl,
            "e2_match": e2.head_hash == h2_hl,
            "e3_rollback_match": rb.head_hash == h3_hl,
        },
        "tamper_detection": {
            "mutated_head_detected": not t_head_res.ok and t_head_res.broken_index == 1,
            "mutated_head_error": t_head_res.error,
            "mutated_axioms_detected": not t_ax_res.ok and t_ax_res.broken_index == 2,
            "mutated_axioms_error": t_ax_res.error,
        },
    }


def _build_samples_receipt() -> dict[str, Any]:
    sp = ROOT / "leanify" / "samples" / "samples.jsonl"
    raw = sp.read_bytes()
    rows = [json.loads(ln) for ln in raw.decode("utf-8").splitlines() if ln.strip()]
    by_cat: dict[str, int] = {}
    for r in rows:
        by_cat[r["category"]] = by_cat.get(r["category"], 0) + 1
    res_sha = resident_sha256(raw).hex()
    hl_sha = hashlib.sha256(raw).hexdigest()
    return {
        "path": "leanify/samples/samples.jsonl",
        "count": len(rows),
        "bytes": len(raw),
        "categories": by_cat,
        "sample_ids": [r["id"] for r in rows],
        "resident_sha256": res_sha,
        "hashlib_sha256": hl_sha,
        "sha256_match": res_sha == hl_sha,
    }


def _probe_peers() -> dict[str, bool]:
    out: dict[str, bool] = {}
    for mod in (
        "leanify.canonical",
        "leanify.steps",
        "leanify.custody",
        "leanify.games",
        "leanify.chip.exec_chip",
    ):
        try:
            __import__(mod)
            out[mod] = True
        except Exception:
            out[mod] = False
    return out


def generate_receipts() -> dict[str, Any]:
    RECEIPTS_DIR.mkdir(parents=True, exist_ok=True)
    ledger_rcpt = _build_ledger_receipt()
    (RECEIPTS_DIR / "ledger-replay.json").write_text(
        json.dumps(ledger_rcpt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    samples_rcpt = _build_samples_receipt()
    (RECEIPTS_DIR / "samples-summary.json").write_text(
        json.dumps(samples_rcpt, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )

    # Run compileall check
    comp = subprocess.run(
        [
            sys.executable,
            "-m",
            "compileall",
            "-q",
            "tools",
            "graph",
            "rails",
            "hashformer",
            "leanify",
            "bake",
            "vendor/qwenputer",
            "tests",
            "sdk",
        ],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    # Run unit tests
    tests = subprocess.run(
        [sys.executable, "-m", "unittest", "tests/test_leanify_rails.py"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
    )
    ver = {
        "lean_version": LEAN_VERSION,
        "lean_githash": LEAN_GITHASH,
        "nanoda_version": NANODA_VERSION,
        "compileall_ok": comp.returncode == 0,
        "unittest_ok": tests.returncode == 0,
        "unittest_summary": (tests.stderr or tests.stdout).strip().splitlines()[-3:],
        "peer_modules_integrated": _probe_peers(),
        "ledger_replay_ok": ledger_rcpt["replay_ok"],
        "samples_count": samples_rcpt["count"],
        "samples_categories": sorted(samples_rcpt["categories"].keys()),
    }
    (RECEIPTS_DIR / "rails-verification.json").write_text(
        json.dumps(ver, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return ver


if __name__ == "__main__":
    print(json.dumps(generate_receipts(), indent=2, sort_keys=True))
