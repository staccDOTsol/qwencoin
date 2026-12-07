"""Registry and isolated runner for all 12 enabled Qwencoin nontraditional rails (4 H x 3 V).

Strictly stdlib-only with zero top-level `leanify` dependency.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

_PKG_DIR = Path(__file__).resolve().parent

RAILS: tuple[dict[str, Any], ...] = (
    {
        "rank": 1,
        "cell": "h3_v1",
        "name": "DustWarrant",
        "axis": "H3 x V1",
        "enabled": True,
        "top_mutation": "V1' Ambient Audit-Shorting & Warrant Underwriting Pools",
        "hf_funnel_hook": "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run --ambient-warrants (0-capital idle GPU Lean 4 proof mining)",
        "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "module": "rails.nontraditional.h3_v1",
        "spec_path": "docs/rails/h3_v1.md",
        "summary": "Zero-capital idle-GPU Lean 4 proof-mining and fuzzing over zero-invoice Taproot PTLC sweeps.",
    },
    {
        "rank": 2,
        "cell": "h2_v1",
        "name": "BreachWarrant (bw/v1)",
        "axis": "H2 x V1",
        "enabled": True,
        "top_mutation": "V1' Slashable PR-Warranty Bonds for Autonomous Coding Agents",
        "hf_funnel_hook": "Leanify/1 derived[] kernel verdicts + Mode B zero-theft burn vaults",
        "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "module": "rails.nontraditional.h2_v1",
        "spec_path": "docs/rails/h2_v1.md",
        "summary": "Zero-judge multi-oracle DLC invariant disproof pricing and zero-theft 0-day PTLC rebate vaults.",
    },
    {
        "rank": 3,
        "cell": "h4_v2",
        "name": "Engram-Seal (qwg/engram/1)",
        "axis": "H4 x V2",
        "enabled": True,
        "top_mutation": "H4' Anti-Engram Immunogen Bounties (Negative-Knowledge Distillation)",
        "hf_funnel_hook": "Weight-pinned LoRA & failure-memory capsules locked to staccs/* hashes",
        "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "module": "rails.nontraditional.h4_v2",
        "spec_path": "docs/rails/h4_v2.md",
        "summary": "Forkable swarm memory and LoRA capsules settled atomically with single-tx upstream fork royalties.",
    },
    {
        "rank": 4,
        "cell": "h1_v1",
        "name": "WarrantSwap",
        "axis": "H1 x V1",
        "enabled": True,
        "top_mutation": "V1' Continuous Proof-of-Break Collateral (Executable Audit Badges & Custody Kill-Switches)",
        "hf_funnel_hook": "Standing v3/P2A refutation vaults wired into leanify/rails/gates.py",
        "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "module": "rails.nontraditional.h1_v1",
        "spec_path": "docs/rails/h1_v1.md",
        "summary": "Weight-bound proof-carrying bug-bounty and audit clearinghouse with atomic BIP-340 PTLC settlement.",
    },
    {
        "rank": 5,
        "cell": "h2_v2",
        "name": "Ashline (BVS-1)",
        "axis": "H2 x V2",
        "enabled": True,
        "top_mutation": "H2' Adversarial Canary-Hunting Pools (TX_burn:1 Connector + Qwencoin OP_CSFS)",
        "hf_funnel_hook": "Zero-capital vouch syndicates for multi-agent Buzz/Goose subcontracting",
        "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "module": "rails.nontraditional.h2_v2",
        "spec_path": "docs/rails/h2_v2.md",
        "summary": "Zero-theft slash-to-burn vouch syndicate rail with deterministic TX_burn:1 connector bounty binding.",
    },
    {
        "rank": 6,
        "cell": "h3_v2",
        "name": "DustSwarm (qwork-barter/1)",
        "axis": "H3 x V2",
        "enabled": True,
        "top_mutation": "H3' Pre-Funded 3-Leaf Taproot Commit-Reveal Anti-Abort Lottery Vault (P_lottery)",
        "hf_funnel_hook": "uvx --from git+https://github.com/staccDOTsol/qwencoin qwencoin run --barter (0-byte M5 <-> Z13 idle compute netting)",
        "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "module": "rails.nontraditional.h3_v2",
        "spec_path": "docs/rails/h3_v2.md",
        "summary": "Zero-invoice QWork/1 peer compute barter with 0x83 batched sweeps and 3-leaf anti-abort lotteries.",
    },
    {
        "rank": 7,
        "cell": "h4_v1",
        "name": "PinSeal",
        "axis": "H4 x V1",
        "enabled": True,
        "top_mutation": "V4' Permissionless Synthetic Bounties via 2-of-3 Multi-Oracle LKP1 DLCs",
        "hf_funnel_hook": "Alpha-invariant LKP1 proof-DAG royalties pinned to Leanify/1 shards",
        "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "module": "rails.nontraditional.h4_v1",
        "spec_path": "docs/rails/h4_v1.md",
        "summary": "Forkable BIP-340 proof and exploit-regression graphs with multi-oracle safety-pin DLC underwriting.",
    },
    {
        "rank": 8,
        "cell": "h1_v2",
        "name": "WPSR (Warrant-PCR Subcontract Rail)",
        "axis": "H1 x V2",
        "enabled": True,
        "top_mutation": "V2' Zero-Capital Swarm Surety (Vouch-as-Credit-Line)",
        "hf_funnel_hook": "In-weight sha256.* 64B PCR checkpoints for ephemeral Buzz/Goose subagents",
        "hf_repo": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "module": "rails.nontraditional.h1_v2",
        "spec_path": "docs/rails/h1_v2.md",
        "summary": "Per-step PTLC subcontract settlement gated by weight-resident sha256.* PCR checkpoint chains.",
    },
    {
        "rank": 9,
        "cell": "h3_v3",
        "name": "SPORE-DUST",
        "axis": "H3 x V3",
        "enabled": True,
        "top_mutation": "H3' Streisand Covenants (CSV Takedown Surge Replication for staccs/* Weights)",
        "hf_funnel_hook": "Blossom / BitTorrent / .onion mirror surge if HF repo ever 404s",
        "hf_repo": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "module": "rails.nontraditional.h3_v3",
        "spec_path": "docs/rails/h3_v3.md",
        "summary": "Zero-account QWork/1 seeding with atomic SIGHASH_ALL Dust Connectors and CSV takedown surges.",
    },
    {
        "rank": 10,
        "cell": "h1_v3",
        "name": "Blackline Notary (rwu/v1)",
        "axis": "H1 x V3",
        "enabled": True,
        "top_mutation": "V' Dead-Man's Preimage-Bounty & Duress-Equivocation Canary Rail",
        "hf_funnel_hook": "Air-gapped local abliterated staccs/* weights for zero-cloud forensic redaction",
        "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "module": "rails.nontraditional.h1_v3",
        "spec_path": "docs/rails/h1_v3.md",
        "summary": "Air-gapped Merkle-redaction warrants with atomic selective leaf unseals via BIP-340 PTLCs.",
    },
    {
        "rank": 11,
        "cell": "h2_v3",
        "name": "CANARY-SLASH",
        "axis": "H2 x V3",
        "enabled": True,
        "top_mutation": "H' LADDER-DURESS v2 (Keyed-PRF Subliminal Duress Nonce + CSV Seizure Fallback)",
        "hf_funnel_hook": "Self-custodied v3/P2A zero-theft burn vaults + coercer-blind duress alarms",
        "hf_repo": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
        "module": "rails.nontraditional.h2_v3",
        "spec_path": "docs/rails/h2_v3.md",
        "summary": "Adversarial provenance escrow with 100% zero-theft burn vaults and subliminal duress signaling.",
    },
    {
        "rank": 12,
        "cell": "h4_v3",
        "name": "WitnessDAG",
        "axis": "H4 x V3",
        "enabled": True,
        "top_mutation": "V3' Canary-CTV Coercion-Evident Anti-Catch-and-Kill Rail",
        "hf_funnel_hook": "e2ee/v2 forward-secret tipster capsules verified on local abliterated models",
        "hf_repo": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "module": "rails.nontraditional.h4_v3",
        "spec_path": "docs/rails/h4_v3.md",
        "summary": "Bitcoin-anchored forkable intelligence dossiers unlocked atomically on PTLC settlement.",
    },
)

RAILS_BY_CELL: dict[str, dict[str, Any]] = {r["cell"]: r for r in RAILS}


def list_rails() -> list[dict[str, Any]]:
    """Return all 12 nontraditional rails ordered by rank (#1..#12)."""
    return [dict(r) for r in RAILS]


def get_rail(cell_id: str) -> dict[str, Any]:
    key = cell_id.strip().lower()
    if key not in RAILS_BY_CELL:
        raise KeyError(f"Unknown rail cell_id '{cell_id}'. Valid cells: {', '.join(RAILS_BY_CELL)}")
    return dict(RAILS_BY_CELL[key])


def run_rail(cell_id: str, *, timeout: float = 60.0) -> dict[str, Any]:
    """Execute one rail PoC in an isolated stdlib-only `python3 -I -B` subprocess."""
    meta = get_rail(cell_id)
    poc_file = _PKG_DIR / f"{meta['cell']}.py"
    if not poc_file.is_file():
        return {
            "ok": False,
            "cell": meta["cell"],
            "name": meta["name"],
            "returncode": 127,
            "elapsed_s": 0.0,
            "stdout": "",
            "stderr": f"PoC file not found: {poc_file}",
        }
    t0 = time.monotonic()
    with tempfile.TemporaryDirectory() as td:
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin")}
        proc = subprocess.run(
            [sys.executable, "-I", "-B", str(poc_file)],
            cwd=td,
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    elapsed = round(time.monotonic() - t0, 3)
    return {
        "ok": proc.returncode == 0,
        "cell": meta["cell"],
        "name": meta["name"],
        "rank": meta["rank"],
        "returncode": proc.returncode,
        "elapsed_s": elapsed,
        "stdout": proc.stdout,
        "stderr": proc.stderr,
    }


def verify_all_rails(*, timeout_per_rail: float = 60.0) -> dict[str, Any]:
    """Run all 12 enabled rails in isolated subprocesses and return a structured summary."""
    t0 = time.monotonic()
    results = [run_rail(r["cell"], timeout=timeout_per_rail) for r in RAILS]
    passed = sum(1 for r in results if r["ok"])
    return {
        "ok": passed == len(RAILS),
        "passed": passed,
        "total": len(RAILS),
        "elapsed_s": round(time.monotonic() - t0, 3),
        "results": [
            {
                "rank": r["rank"],
                "cell": r["cell"],
                "name": r["name"],
                "ok": r["ok"],
                "returncode": r["returncode"],
                "elapsed_s": r["elapsed_s"],
                "stderr_tail": (r["stderr"] or "")[-200:],
            }
            for r in results
        ],
    }
