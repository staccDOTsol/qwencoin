#!/usr/bin/env python3
"""Full-Stack 12-Peer `p4i/v2` Chaos, Partition & Reorg Simulator.

Pure Python 3 standard library, deterministic seeded discrete-event simulator
modeling 12 bonded consensus peers across 4 model families (`Inkling-IQ4`,
`Qwen3-4B`, `Qwen3.5-9B`, `Ergo-MXFP4`) over 50 verifiable inference jobs while
injecting:
  - 2 temporary network partitions (message quarantine + heal flush)
  - 1 two-block chain reorganization (orphaned anchor rollback + canonical re-anchor)
  - 3 model-substituting cheaters (caught via dual logprob margin + single-token
    bisection `p4i_dispute_step` + k=3 VRF tie-breaker >= 2/3 supermajority)
  - 1 lazy copycat verifier (caught via sealed commit-reveal hash/phase checks)
  - 1 commit-without-reveal griefer (forfeits locked reveal bond at deadline)

All on-chain satoshi accounting, VRF stake weighting, logprob margin checks
(milli-nats), match ratios (basis points), and supermajority votes use exact
integers (zero floats). On-chain supply conservation (`supply_drift == 0`) is
verified after every ledger transfer and at the end of every simulation tick.

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return. Valid
  signatures prove possession of a private key only; they do not prove distinct
  human operators, and public addresses do not prove real-world identity.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import heapq
import json
import random
import re
import sys
from typing import Any


# ---------------------------------------------------------------------------
# Protocol Constants (Exact Integer Accounting & Consensus Parameters)
# ---------------------------------------------------------------------------

P4I_V2_VERSION = "p4i/v2"

DEFAULT_SEED = 42
DEFAULT_NUM_JOBS = 50

# Exact-integer consensus thresholds
DEFAULT_MIN_MATCH_BPS = 9_500          # 95.00% token match
DEFAULT_EPS_TIE_MILLI = 250            # 0.250 nats max top1-vs-chosen gap
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000  # 50.00% of slashed bond to challenger
DEFAULT_COMMITTEE_FEE_BPS = 500        # 5.00% of slashed bond per tie-breaker voter
DEFAULT_GRIEF_COMP_BPS = 5_000         # 50.00% of forfeited reveal bond to honest counterparty

# Exact-integer satoshi economics
INITIAL_BUYER_BALANCE_SATS = 5_000_000
STANDARD_PEER_BOND_SATS = 200_000
COPYCAT_PEER_BOND_SATS = 600_000       # High bond attempting to farm verifier slots lazily
REVEAL_BOND_SATS = 20_000
MIN_ACTIVE_BOND_SATS = 100_000

WORKER_BOUNTY_SATS = 10_000
VERIFIER_BOUNTY_SATS = 4_000
TOTAL_JOB_ESCROW_SATS = WORKER_BOUNTY_SATS + VERIFIER_BOUNTY_SATS

# Off-chain compute costs (tracked separately from on-chain satoshi supply for ROI)
WORKER_COMPUTE_COST_SATS = 4_000
CHEATER_SURROGATE_COST_SATS = 500
VERIFIER_PREFILL_COST_SATS = 1_500
CHALLENGER_PREFILL_COST_SATS = 1_500
COMMITTEE_SINGLE_TOKEN_COST_SATS = 200

# Discrete-event timing constants (ticks)
BLOCK_INTERVAL_TICKS = 10
FINALITY_CONFIRMATIONS = 3             # > 2-block reorg depth -> finalized jobs never reorg
JOB_DISPATCH_INTERVAL_TICKS = 5
COMMIT_WINDOW_TICKS = 18               # > max partition (11) + round-trip latency (4)
REVEAL_WINDOW_TICKS = 22               # > max partition (11) + round-trip latency (4)
CHALLENGER_WINDOW_TICKS = 6
PARTITION_DURATION_TICKS = 11

MODEL_FAMILIES: tuple[str, ...] = (
    "Inkling-IQ4",
    "Qwen3-4B",
    "Qwen3.5-9B",
    "Ergo-MXFP4",
)

# Role tags for simulation fault injection
BEHAVIOR_HONEST = "HONEST"
BEHAVIOR_MODEL_SUBSTITUTOR = "MODEL_SUBSTITUTOR"
BEHAVIOR_LAZY_COPYCAT = "LAZY_COPYCAT"
BEHAVIOR_COMMIT_WITHOUT_REVEAL = "COMMIT_WITHOUT_REVEAL"

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


# ---------------------------------------------------------------------------
# Pure-Stdlib Exact-Integer Helpers & Canonical `p4i/v2` Crypto Primitives
# ---------------------------------------------------------------------------


def require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Enforce strict exact integers (rejecting floats and booleans)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical sorted-key UTF-8 JSON bytes for deterministic hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Domain-tagged SHA-256 hex digest using Python standard library."""
    return hashlib.sha256(data).hexdigest()


def tokenize_canonical(text: str) -> list[str]:
    """Deterministic canonical tokenizer matching `p4i/v2` specification."""
    return _TOKEN_RE.findall((text or "").strip())


def compute_logprob_root(logprob_checkpoints: list[int]) -> str:
    """Compute SHA-256 commitment over exact-integer milli-nat logprobs."""
    if not logprob_checkpoints:
        return sha256_hex(b"p4i/v2/logprob-empty")
    norm = [require_exact_int(v, "logprob_milli") for v in logprob_checkpoints]
    return sha256_hex(b"p4i/v2/logprob|" + canonical_json_bytes(norm))


def compute_commit_hash(
    *,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256: str,
    logprob_root: str,
) -> str:
    """Compute sealed `C_i = SHA256("p4i/v2/commit|" || job_id || pubkey || salt || output_sha256 || logprob_root)`."""
    msg = (
        f"p4i/v2/commit|{job_id}|{pubkey_hex.lower()}|{salt_hex.lower()}|"
        f"{output_sha256.lower()}|{logprob_root.lower()}"
    ).encode("utf-8")
    return sha256_hex(msg)


def verify_commit_reveal_pair(
    commit_env: dict[str, Any],
    reveal_env: dict[str, Any] | None,
) -> tuple[bool, str]:
    """Verify a sealed `(p4i_commit, p4i_reveal)` pair deterministically."""
    if commit_env.get("v") != P4I_V2_VERSION or commit_env.get("op") != "commit":
        return False, "INVALID_COMMIT_ENVELOPE"
    if reveal_env is None:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"
    if reveal_env.get("v") != P4I_V2_VERSION or reveal_env.get("op") != "reveal":
        return False, "INVALID_REVEAL_ENVELOPE"
    if str(reveal_env.get("job_id")) != str(commit_env.get("job_id")):
        return False, "COMMIT_REVEAL_JOB_MISMATCH"
    c_pub = str(commit_env.get("pubkey_hex") or "").lower()
    if str(reveal_env.get("pubkey_hex") or "").lower() != c_pub:
        return False, "COMMIT_REVEAL_PUBKEY_MISMATCH"
    if str(reveal_env.get("commit_envelope_id") or "").lower() != str(commit_env.get("envelope_id") or "").lower():
        return False, "COMMIT_ENVELOPE_ID_MISMATCH"
    if int(reveal_env.get("phase_seq", 0)) <= int(commit_env.get("phase_seq", 1)):
        return False, "REVEAL_NOT_AFTER_COMMIT"

    out_sha = sha256_hex(str(reveal_env.get("output_text") or "").encode("utf-8"))
    if out_sha != str(reveal_env.get("output_sha256") or "").lower():
        return False, "REVEAL_OUTPUT_SHA256_MISMATCH"

    lp_root = compute_logprob_root(list(reveal_env.get("logprob_checkpoints") or []))
    if lp_root != str(reveal_env.get("logprob_root") or "").lower():
        return False, "REVEAL_LOGPROB_ROOT_MISMATCH"

    recomputed = compute_commit_hash(
        job_id=str(commit_env["job_id"]),
        pubkey_hex=c_pub,
        salt_hex=str(reveal_env.get("salt_hex") or ""),
        output_sha256=out_sha,
        logprob_root=lp_root,
    )
    if recomputed != str(commit_env.get("commit_hash") or "").lower():
        return False, "COMMIT_REVEAL_HASH_MISMATCH"

    return True, "COMMIT_REVEAL_VERIFIED"


def enforce_sealed_commit_order(
    commits: list[dict[str, Any]],
    reveals: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Verify every participant sealed its commit strictly before any reveal opened."""
    if not commits:
        return False, "NO_SEALED_COMMITS"
    if not reveals:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"
    max_commit_phase = max(int(c.get("phase_seq", 0)) for c in commits)
    min_reveal_phase = min(int(r.get("phase_seq", 0)) for r in reveals)
    if min_reveal_phase <= max_commit_phase:
        return False, "COPYCAT_PHASE_ORDER_VIOLATION"
    commit_ids = {str(c.get("envelope_id") or "").lower() for c in commits}
    reveal_refs = {str(r.get("commit_envelope_id") or "").lower() for r in reveals}
    if commit_ids - reveal_refs:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"
    return True, "SEALED_PHASE_ORDER_VERIFIED"


def validate_peer_eligibility(
    *,
    worker_pubkey: str,
    required_weights_sha256: str,
    required_template_sha256: str,
    verifier_pubkey: str,
    verifier_supported_models: dict[str, tuple[str, str]],
    model_family: str,
) -> tuple[bool, str]:
    """Enforce Same-As-Advertised weight/template match and anti-self-verification."""
    w_pub = worker_pubkey.strip().lower()
    v_pub = verifier_pubkey.strip().lower()
    if not v_pub or v_pub == w_pub:
        return False, "SELF_VERIFICATION_FORBIDDEN"
    model_pair = verifier_supported_models.get(model_family)
    if model_pair is None:
        return False, "VERIFIER_MODEL_NOT_SUPPORTED"
    v_weights, v_template = model_pair
    if v_weights.lower() != required_weights_sha256.strip().lower():
        return False, "VERIFIER_WEIGHTS_MISMATCH"
    if v_template.lower() != required_template_sha256.strip().lower():
        return False, "VERIFIER_TEMPLATE_MISMATCH"
    return True, "ELIGIBLE"


def compute_vrf_ticket(
    *,
    anchor_block_hash: str,
    job_id: str,
    role: str,
    pubkey_hex: str,
    bond_sats: int,
) -> dict[str, Any]:
    """Compute exact-integer stake-weighted block-hash VRF ticket (ZERO floats)."""
    b_sats = require_exact_int(bond_sats, "bond_sats", minimum=1)
    ah = anchor_block_hash.strip().lower()
    pk = pubkey_hex.strip().lower()
    digest = hashlib.sha256(f"p4i/v2/vrf|{ah}|{job_id}|{role}|{pk}".encode("utf-8")).digest()
    ticket_u256 = int.from_bytes(digest, "big")
    weighted_rank = ticket_u256 // b_sats
    return {
        "pubkey_hex": pk,
        "bond_sats": b_sats,
        "ticket_hex": digest.hex(),
        "weighted_rank_int": weighted_rank,
        "weighted_rank_hex": f"{weighted_rank:064x}",
        "anchor_block_hash": ah,
        "role": role,
    }


def compare_outputs_dual(
    worker_output: str,
    verifier_output: str,
    *,
    worker_logprobs_milli: list[int] | None = None,
    verifier_logprobs_milli: list[int] | None = None,
    top1_logprobs_milli: list[int] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI,
) -> dict[str, Any]:
    """Dual Same-As-Advertised comparator (Greedy Replay + Integer Milli-Nat Margin)."""
    require_exact_int(min_match_bps, "min_match_bps", minimum=0)
    require_exact_int(eps_tie_milli, "eps_tie_milli", minimum=0)

    w_toks = tokenize_canonical(worker_output)
    v_toks = tokenize_canonical(verifier_output)
    max_len = max(len(w_toks), len(v_toks))
    min_len = min(len(w_toks), len(v_toks))

    first_div: int | None = None
    matched = 0
    for idx in range(min_len):
        if w_toks[idx] == v_toks[idx]:
            matched += 1
        elif first_div is None:
            first_div = idx
    if first_div is None and len(w_toks) != len(v_toks):
        first_div = min_len

    exact_match = (worker_output.strip() == verifier_output.strip()) and (first_div is None)
    match_ratio_bps = (10_000 if exact_match else 0) if max_len == 0 else ((matched * 10_000) // max_len)

    claimed_token = ""
    true_top1_token = ""
    if first_div is not None:
        claimed_token = w_toks[first_div] if first_div < len(w_toks) else "<EOS>"
        true_top1_token = v_toks[first_div] if first_div < len(v_toks) else "<EOS>"

    max_margin_gap_milli: int | None = None
    margin_pass = False
    if (
        isinstance(top1_logprobs_milli, list)
        and isinstance(worker_logprobs_milli, list)
        and len(top1_logprobs_milli) > 0
        and len(top1_logprobs_milli) == len(worker_logprobs_milli)
    ):
        gaps = [
            max(0, require_exact_int(t1, "top1_lp") - require_exact_int(wl, "worker_lp"))
            for t1, wl in zip(top1_logprobs_milli, worker_logprobs_milli)
        ]
        max_margin_gap_milli = max(gaps)
        margin_pass = max_margin_gap_milli <= eps_tie_milli
    elif (
        isinstance(worker_logprobs_milli, list)
        and isinstance(verifier_logprobs_milli, list)
        and len(worker_logprobs_milli) > 0
        and len(worker_logprobs_milli) == len(verifier_logprobs_milli)
    ):
        gaps = [
            abs(require_exact_int(a, "worker_lp") - require_exact_int(b, "verifier_lp"))
            for a, b in zip(worker_logprobs_milli, verifier_logprobs_milli)
        ]
        max_margin_gap_milli = max(gaps)
        margin_pass = max_margin_gap_milli <= eps_tie_milli

    if exact_match or match_ratio_bps >= min_match_bps:
        verdict = "MATCH"
        match_mode = "greedy_replay"
    elif margin_pass:
        verdict = "MATCH"
        match_mode = "logprob_margin"
    else:
        verdict = "MISMATCH"
        match_mode = "logprob_margin" if max_margin_gap_milli is not None else "greedy_replay"

    div_margin_gap = max_margin_gap_milli
    if div_margin_gap is None:
        div_margin_gap = 0 if verdict == "MATCH" else (eps_tie_milli + (10_000 - match_ratio_bps))

    return {
        "verdict": verdict,
        "exact_match": exact_match,
        "match_mode": match_mode,
        "match_ratio_bps": match_ratio_bps,
        "first_divergent_index": first_div,
        "prefix_tokens": w_toks[:first_div] if first_div is not None else list(w_toks),
        "claimed_token": claimed_token,
        "true_top1_token": true_top1_token,
        "margin_gap_milli": div_margin_gap,
        "eps_tie_milli": eps_tie_milli,
    }


def evaluate_bisection_committee(
    *,
    dispute_step: dict[str, Any],
    committee_votes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate VRF tie-breaker single-token votes via exact-integer >= 2/3 supermajority."""
    total = len(committee_votes)
    claimed_tok = str(dispute_step.get("claimed_token") or "")
    eps_tie = require_exact_int(dispute_step.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli", minimum=0)

    confirm_fraud = 0
    confirm_honest = 0
    for vote in committee_votes:
        obs_tok = str(vote.get("observed_token") or "")
        m_gap = require_exact_int(vote.get("margin_gap_milli", 0), "margin_gap_milli", minimum=0)
        agrees_worker = (obs_tok == claimed_tok) or (m_gap <= eps_tie)
        if agrees_worker:
            confirm_honest += 1
        else:
            confirm_fraud += 1

    if total > 0 and (confirm_fraud * 3) >= (total * 2):
        verdict = "FRAUD_CONFIRMED"
    elif total > 0 and (confirm_honest * 3) >= (total * 2):
        verdict = "WORKER_VINDICATED"
    else:
        verdict = "INCONCLUSIVE"

    return {
        "verdict": verdict,
        "committee_size": total,
        "confirm_fraud_votes": confirm_fraud,
        "confirm_honest_votes": confirm_honest,
        "supermajority_rule": "exact_integer: 3 * agree >= 2 * total",
        "first_divergent_index": dispute_step.get("first_divergent_index"),
        "prefix_sha256": dispute_step.get("prefix_sha256"),
    }


# ---------------------------------------------------------------------------
# Closed-System Exact-Integer Ledger (`supply_drift == 0` Always)
# ---------------------------------------------------------------------------


class ClosedSystemLedger:
    """Exact-integer closed-system satoshi ledger guaranteeing `supply_drift == 0`."""

    def __init__(self) -> None:
        self.buckets: dict[str, int] = {"burn:op_return": 0}
        self.initial_supply_sats: int = 0
        self.transfer_count: int = 0
        self.frozen: bool = False

    def mint_genesis(self, bucket: str, amount_sats: int) -> None:
        """Allocate genesis supply before simulation starts (locked once sealed)."""
        if self.frozen:
            raise RuntimeError("Cannot mint after genesis supply is sealed")
        amt = require_exact_int(amount_sats, "amount_sats", minimum=0)
        self.buckets[bucket] = self.buckets.get(bucket, 0) + amt
        self.initial_supply_sats += amt

    def seal_genesis(self) -> int:
        """Lock genesis supply `R_0`; all subsequent operations must conserve `R_0`."""
        self.frozen = True
        self.assert_zero_drift()
        return self.initial_supply_sats

    def balance_of(self, bucket: str) -> int:
        return self.buckets.get(bucket, 0)

    def transfer(self, src: str, dst: str, amount_sats: int, *, reason: str = "") -> None:
        """Atomically move exact integer sats between buckets with zero-drift assertion."""
        if not self.frozen:
            raise RuntimeError("Genesis supply must be sealed before transfers")
        amt = require_exact_int(amount_sats, "amount_sats", minimum=0)
        if amt == 0:
            return
        src_bal = self.buckets.get(src, 0)
        if src_bal < amt:
            raise ValueError(
                f"Insufficient balance in {src!r} for {reason or 'transfer'}: have {src_bal}, need {amt}"
            )
        self.buckets[src] = src_bal - amt
        self.buckets[dst] = self.buckets.get(dst, 0) + amt
        self.transfer_count += 1
        self.assert_zero_drift()

    def current_supply_sats(self) -> int:
        return sum(self.buckets.values())

    def supply_drift_sats(self) -> int:
        return self.current_supply_sats() - self.initial_supply_sats

    def min_balance_sats(self) -> int:
        return min(self.buckets.values()) if self.buckets else 0

    def assert_zero_drift(self) -> None:
        drift = self.supply_drift_sats()
        if drift != 0:
            raise AssertionError(f"Supply conservation violated: supply_drift_sats={drift}")
        if self.min_balance_sats() < 0:
            raise AssertionError("Negative bucket balance detected")


# ---------------------------------------------------------------------------
# Blockchain Model (Canonical Chain + 2-Block Reorg Engine)
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class Block:
    height: int
    block_hash: str
    parent_hash: str
    branch_id: str
    mined_tick: int
    cumulative_work: int


class ChainState:
    """Minimal deterministic blockchain supporting canonical advancement and 2-block reorgs."""

    def __init__(self, seed: int) -> None:
        self.seed = seed
        genesis_hash = sha256_hex(f"p4i/v2/genesis|{seed}".encode("utf-8"))
        genesis = Block(
            height=0,
            block_hash=genesis_hash,
            parent_hash="0" * 64,
            branch_id="main",
            mined_tick=0,
            cumulative_work=1,
        )
        self.canonical_chain: list[Block] = [genesis]
        self.canonical_hashes: set[str] = {genesis_hash}
        self.orphaned_blocks: list[Block] = []
        self.reorg_events: list[dict[str, Any]] = []

    @property
    def tip(self) -> Block:
        return self.canonical_chain[-1]

    def mine_next_block(self, tick: int, branch_id: str | None = None) -> Block:
        parent = self.tip
        b_id = branch_id or parent.branch_id
        height = parent.height + 1
        b_hash = sha256_hex(
            f"p4i/v2/block|{self.seed}|{b_id}|{height}|{parent.block_hash}|{tick}".encode("utf-8")
        )
        blk = Block(
            height=height,
            block_hash=b_hash,
            parent_hash=parent.block_hash,
            branch_id=b_id,
            mined_tick=tick,
            cumulative_work=parent.cumulative_work + 1,
        )
        self.canonical_chain.append(blk)
        self.canonical_hashes.add(b_hash)
        return blk

    def execute_two_block_reorg(self, tick: int) -> dict[str, Any]:
        """Orphan the top 2 canonical blocks and replace with a heavier 3-block competing branch."""
        if len(self.canonical_chain) < 3:
            raise RuntimeError("Need chain height >= 2 to execute a 2-block reorg")
        orphaned_tip = self.canonical_chain.pop()
        orphaned_prev = self.canonical_chain.pop()
        orphaned = [orphaned_prev, orphaned_tip]
        for blk in orphaned:
            self.canonical_hashes.discard(blk.block_hash)
            self.orphaned_blocks.append(blk)

        common_ancestor = self.tip
        new_branch = f"reorg_b_{len(self.reorg_events) + 1}"
        replacement_blocks: list[Block] = []
        for step in range(1, 4):  # 3 heavier blocks replacing 2 orphaned blocks
            parent = self.tip
            h = parent.height + 1
            b_hash = sha256_hex(
                f"p4i/v2/reorg|{self.seed}|{new_branch}|{h}|{parent.block_hash}|{tick}|{step}".encode("utf-8")
            )
            blk = Block(
                height=h,
                block_hash=b_hash,
                parent_hash=parent.block_hash,
                branch_id=new_branch,
                mined_tick=tick,
                cumulative_work=parent.cumulative_work + 1,
            )
            self.canonical_chain.append(blk)
            self.canonical_hashes.add(b_hash)
            replacement_blocks.append(blk)

        event_record = {
            "tick": tick,
            "reorg_depth_blocks": len(orphaned),
            "common_ancestor_height": common_ancestor.height,
            "common_ancestor_hash": common_ancestor.block_hash,
            "orphaned_heights": [b.height for b in orphaned],
            "orphaned_hashes": [b.block_hash for b in orphaned],
            "new_canonical_heights": [b.height for b in replacement_blocks],
            "new_canonical_tip_height": self.tip.height,
            "new_canonical_tip_hash": self.tip.block_hash,
        }
        self.reorg_events.append(event_record)
        return event_record

    def is_canonical(self, block_hash: str) -> bool:
        return block_hash in self.canonical_hashes

    def confirmations_of(self, block_height: int, block_hash: str) -> int:
        if block_hash not in self.canonical_hashes:
            return 0
        if block_height > self.tip.height:
            return 0
        return (self.tip.height - block_height) + 1


# ---------------------------------------------------------------------------
# Model Specs, Bonded Consensus Peers & Deterministic Inference Model
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ModelFamilySpec:
    model_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI


@dataclasses.dataclass
class PeerNode:
    peer_id: str
    pubkey_hex: str
    primary_model: str
    supported_models: dict[str, tuple[str, str]]  # model_id -> (weights_sha, template_sha)
    behavior: str                                  # HONEST | MODEL_SUBSTITUTOR | LAZY_COPYCAT | COMMIT_WITHOUT_REVEAL
    hardware_tier: str                             # Radeon-8060S-IQ4 | CUDA-BF16
    initial_bond_sats: int
    status: str = "ACTIVE"                         # ACTIVE | SLASHED
    reputation_bps: int = 10_000

    # Off-chain compute & role revenue accounting (exact integer sats)
    worker_jobs_completed: int = 0
    verifier_jobs_completed: int = 0
    challenger_catches: int = 0
    committee_votes_cast: int = 0

    worker_revenue_sats: int = 0
    verifier_revenue_sats: int = 0
    challenger_revenue_sats: int = 0
    committee_revenue_sats: int = 0

    worker_compute_cost_sats: int = 0
    verifier_compute_cost_sats: int = 0
    challenger_compute_cost_sats: int = 0
    committee_compute_cost_sats: int = 0

    slashed_sats: int = 0
    forfeited_reveal_sats: int = 0
    grief_count: int = 0


@dataclasses.dataclass
class InferenceResult:
    output_text: str
    output_sha256: str
    logprob_checkpoints: list[int]
    top1_logprobs_milli: list[int]
    logprob_root: str
    had_cross_hw_tie_flip: bool


def build_model_specs() -> dict[str, ModelFamilySpec]:
    """Build deterministic canonical model weight & chat-template hashes for all 4 families."""
    specs: dict[str, ModelFamilySpec] = {}
    for family in MODEL_FAMILIES:
        specs[family] = ModelFamilySpec(
            model_id=family,
            model_weights_sha256=sha256_hex(f"p4i/v2/weights|{family}|140d1f59a4da".encode("utf-8")),
            chat_template_sha256=sha256_hex(f"p4i/v2/template|{family}|canonical-v2".encode("utf-8")),
            eps_tie_milli=DEFAULT_EPS_TIE_MILLI,
        )
    return specs


def build_twelve_peers(model_specs: dict[str, ModelFamilySpec]) -> list[PeerNode]:
    """Construct 12 bonded consensus peers across all 4 model families (3 primary peers/family).

    Roster composition (exact):
      - 7 HONEST peers across Radeon-8060S-IQ4 & CUDA-BF16 tiers (supporting primary +
        secondary verified models so every family retains >= 4 honest same-model peers for
        independent VRF verification, open challenging, and k=3 tie-breaker committees)
      - 3 MODEL_SUBSTITUTOR cheaters (peer-03, peer-06, peer-09)
      - 1 LAZY_COPYCAT verifier (peer-11)
      - 1 COMMIT_WITHOUT_REVEAL griefer (peer-12)
    """
    roster_defs: tuple[tuple[str, str, tuple[str, ...], str, str, int], ...] = (
        # Inkling-IQ4 primary (3 peers)
        ("peer-01", "Inkling-IQ4", ("Inkling-IQ4", "Ergo-MXFP4", "Qwen3.5-9B"), BEHAVIOR_HONEST, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        ("peer-02", "Inkling-IQ4", ("Inkling-IQ4", "Ergo-MXFP4"), BEHAVIOR_HONEST, "CUDA-BF16", STANDARD_PEER_BOND_SATS),
        ("peer-03", "Inkling-IQ4", ("Inkling-IQ4",), BEHAVIOR_MODEL_SUBSTITUTOR, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        # Qwen3-4B primary (3 peers)
        ("peer-04", "Qwen3-4B", ("Qwen3-4B", "Inkling-IQ4", "Ergo-MXFP4"), BEHAVIOR_HONEST, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        ("peer-05", "Qwen3-4B", ("Qwen3-4B", "Inkling-IQ4"), BEHAVIOR_HONEST, "CUDA-BF16", STANDARD_PEER_BOND_SATS),
        ("peer-06", "Qwen3-4B", ("Qwen3-4B",), BEHAVIOR_MODEL_SUBSTITUTOR, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        # Qwen3.5-9B primary (3 peers)
        ("peer-07", "Qwen3.5-9B", ("Qwen3.5-9B", "Qwen3-4B"), BEHAVIOR_HONEST, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        ("peer-08", "Qwen3.5-9B", ("Qwen3.5-9B", "Qwen3-4B"), BEHAVIOR_HONEST, "CUDA-BF16", STANDARD_PEER_BOND_SATS),
        ("peer-09", "Qwen3.5-9B", ("Qwen3.5-9B",), BEHAVIOR_MODEL_SUBSTITUTOR, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        # Ergo-MXFP4 primary (3 peers)
        ("peer-10", "Ergo-MXFP4", ("Ergo-MXFP4", "Qwen3.5-9B"), BEHAVIOR_HONEST, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
        ("peer-11", "Ergo-MXFP4", ("Ergo-MXFP4",), BEHAVIOR_LAZY_COPYCAT, "Radeon-8060S-IQ4", COPYCAT_PEER_BOND_SATS),
        ("peer-12", "Ergo-MXFP4", ("Ergo-MXFP4",), BEHAVIOR_COMMIT_WITHOUT_REVEAL, "Radeon-8060S-IQ4", STANDARD_PEER_BOND_SATS),
    )

    peers: list[PeerNode] = []
    for peer_id, primary, families, behavior, hw_tier, bond_sats in roster_defs:
        supported = {
            fam: (model_specs[fam].model_weights_sha256, model_specs[fam].chat_template_sha256)
            for fam in families
        }
        peers.append(
            PeerNode(
                peer_id=peer_id,
                pubkey_hex=sha256_hex(f"p4i/v2/pubkey|{peer_id}|{primary}".encode("utf-8")),
                primary_model=primary,
                supported_models=supported,
                behavior=behavior,
                hardware_tier=hw_tier,
                initial_bond_sats=bond_sats,
            )
        )
    return peers


def synthesize_model_inference(
    *,
    job_id: str,
    model_family: str,
    prompt_digest: str,
    hardware_tier: str,
    substitute_cheat: bool = False,
) -> InferenceResult:
    """Deterministic verifiable inference trace generator for honest & substituted models.

    - Honest execution produces canonical tokens & exact-integer milli-nat top-1 logprobs.
    - Cross-hardware `CUDA-BF16` vs `Radeon-8060S-IQ4` flips at most 1 near-tie token on
      designated near-tie prompts with `margin_gap_milli` strictly within `<= 190` (< `eps_tie_milli = 250`).
    - Model-substituting cheater produces divergent surrogate tokens with high margin gap
      (`1_500..2_400` milli-nats >> `eps_tie_milli = 250`).
    """
    base_seed = int(sha256_hex(f"p4i/v2/infer|{model_family}|{prompt_digest}".encode("utf-8"))[:16], 16)
    tok_rng = random.Random(base_seed)

    vocab = (
        "verified", "circuit", "anchor", "quorum", "merkle", "ledger", "epoch", "digest",
        "witness", "tensor", "scalar", "margin", "commit", "reveal", "signal", "branch",
        "packet", "bonded", "prefix", "settlement", "canon", "frame", "proof", "delta",
    )
    tokens = [vocab[tok_rng.randrange(len(vocab))] for _ in range(12)]
    top1_lps = [-tok_rng.randint(15, 95) for _ in range(12)]
    chosen_lps = list(top1_lps)
    had_tie_flip = False

    if substitute_cheat:
        # Cheap surrogate model diverges early (index 2..4) with severe logprob margin gap
        div_idx = 2 + (base_seed % 3)
        for i in range(div_idx, len(tokens)):
            tokens[i] = f"surrogate_{i}"
            # Surrogate chosen token has huge negative logprob under the true advertised model
            chosen_lps[i] = top1_lps[i] - (1_500 + ((base_seed + i * 137) % 900))
    elif hardware_tier == "CUDA-BF16" and (base_seed % 3 == 0):
        # Realistic cross-hardware BF16 vs IQ4 near-tie flip within eps_tie_milli (<= 250)
        tie_idx = 4 + (base_seed % 5)
        alt_tok = vocab[(vocab.index(tokens[tie_idx]) + 1) % len(vocab)]
        tokens[tie_idx] = alt_tok
        # Margin gap strictly in [45, 185] milli-nats <= eps_tie_milli (250)
        chosen_lps[tie_idx] = top1_lps[tie_idx] - (45 + (base_seed % 141))
        had_tie_flip = True

    output_text = " ".join(tokens)
    output_sha = sha256_hex(output_text.encode("utf-8"))
    lp_root = compute_logprob_root(chosen_lps)
    return InferenceResult(
        output_text=output_text,
        output_sha256=output_sha,
        logprob_checkpoints=chosen_lps,
        top1_logprobs_milli=top1_lps,
        logprob_root=lp_root,
        had_cross_hw_tie_flip=had_tie_flip,
    )


# ---------------------------------------------------------------------------
# Discrete-Event Network Bus (Latency + 2 Temporary Partitions)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class NetworkPacket:
    packet_id: int
    sender_id: str
    recipient_id: str  # peer_id or "HUB"
    event_type: str
    payload: dict[str, Any]
    sent_tick: int
    due_tick: int


class NetworkBus:
    """Discrete-event network simulator supporting temporary asymmetric/symmetric partitions."""

    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.active_partition_id: int | None = None
        self.partition_group_a: frozenset[str] = frozenset()
        self.partition_group_b: frozenset[str] = frozenset()
        self.quarantined_packets: list[NetworkPacket] = []

        self.packets_sent: int = 0
        self.packets_delivered: int = 0
        self.packets_delayed_by_partition: int = 0
        self.packets_healed_from_partition: int = 0
        self.partitions_started: int = 0
        self.partitions_healed: int = 0
        self.partition_history: list[dict[str, Any]] = []

    def is_partitioned(self) -> bool:
        return self.active_partition_id is not None

    def _endpoints_separated(self, src: str, dst: str) -> bool:
        if self.active_partition_id is None:
            return False
        # The consensus feed hub ("HUB") resides in majority partition group_a
        src_in_a = (src == "HUB") or (src in self.partition_group_a)
        dst_in_a = (dst == "HUB") or (dst in self.partition_group_a)
        return src_in_a != dst_in_a

    def start_partition(
        self,
        *,
        partition_id: int,
        tick: int,
        end_tick: int,
        group_a: set[str],
        group_b: set[str],
    ) -> None:
        self.active_partition_id = partition_id
        self.partition_group_a = frozenset(group_a)
        self.partition_group_b = frozenset(group_b)
        self.partitions_started += 1
        self.partition_history.append(
            {
                "partition_id": partition_id,
                "start_tick": tick,
                "end_tick": end_tick,
                "group_a": sorted(group_a),
                "group_b": sorted(group_b),
                "packets_quarantined": 0,
                "healed": False,
            }
        )

    def heal_partition(self, tick: int) -> list[NetworkPacket]:
        """Heal active partition and release all quarantined cross-partition packets."""
        if self.active_partition_id is None:
            return []
        pid = self.active_partition_id
        self.active_partition_id = None
        self.partition_group_a = frozenset()
        self.partition_group_b = frozenset()
        self.partitions_healed += 1

        released: list[NetworkPacket] = []
        for pkt in self.quarantined_packets:
            pkt.due_tick = tick + 1
            released.append(pkt)
        self.quarantined_packets.clear()
        self.packets_healed_from_partition += len(released)

        for rec in self.partition_history:
            if rec["partition_id"] == pid:
                rec["healed"] = True
                rec["packets_quarantined"] = len(released)
                break
        return released

    def route_packet(
        self,
        *,
        sender_id: str,
        recipient_id: str,
        event_type: str,
        payload: dict[str, Any],
        current_tick: int,
    ) -> NetworkPacket | None:
        """Route a packet; returns ready packet with due_tick or None if quarantined by partition."""
        self.packets_sent += 1
        latency = 1 + (self.rng.randrange(2))  # deterministic 1..2 tick latency
        pkt = NetworkPacket(
            packet_id=self.packets_sent,
            sender_id=sender_id,
            recipient_id=recipient_id,
            event_type=event_type,
            payload=payload,
            sent_tick=current_tick,
            due_tick=current_tick + latency,
        )
        if self._endpoints_separated(sender_id, recipient_id):
            self.quarantined_packets.append(pkt)
            self.packets_delayed_by_partition += 1
            return None
        return pkt


# ---------------------------------------------------------------------------
# Job State Machine
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class JobState:
    job_id: str
    job_index: int
    buyer_id: str
    model_family: str
    prompt_digest: str
    worker_bounty_sats: int
    verifier_bounty_sats: int
    total_escrow_sats: int
    created_tick: int

    # Anchoring & reorg epoch tracking
    anchor_block_height: int
    anchor_block_hash: str
    reanchor_epoch: int = 1
    reorg_reanchored_count: int = 0
    spanned_partition: bool = False

    # Assigned participants for current reanchor_epoch
    worker_id: str = ""
    verifier_id: str = ""
    verifier_vrf_ticket: dict[str, Any] | None = None
    excluded_verifiers: set[str] = dataclasses.field(default_factory=set)

    # Deadlines for current phase
    commit_deadline_tick: int = 0
    reveal_deadline_tick: int = 0

    # Sealed commit-reveal artifacts for current epoch
    worker_commit: dict[str, Any] | None = None
    verifier_commit: dict[str, Any] | None = None
    worker_reveal: dict[str, Any] | None = None
    verifier_reveal: dict[str, Any] | None = None
    worker_inference: InferenceResult | None = None
    verifier_inference: InferenceResult | None = None
    worker_salt: str = ""
    verifier_salt: str = ""
    worker_reveal_locked: bool = False
    verifier_reveal_locked: bool = False
    reveals_opened: bool = False

    # Verification, dispute & finality state
    status: str = "CREATED"
    provisional_verdict: str = ""
    match_mode: str = ""
    dispute_step: dict[str, Any] | None = None
    committee_result: dict[str, Any] | None = None
    challenger_id: str = ""
    committee_member_ids: list[str] = dataclasses.field(default_factory=list)
    slash_target_id: str = ""
    slash_reason: str = ""
    grief_peer_id: str = ""
    grief_role: str = ""
    settled_tick: int | None = None
    settled_block_height: int | None = None
    buyer_refunded_sats: int = 0


# ---------------------------------------------------------------------------
# Full-Stack 12-Peer `p4i/v2` Discrete-Event Chaos Simulator
# ---------------------------------------------------------------------------


class P4IChaosSimulator:
    """Deterministic seeded discrete-event simulator for `p4i/v2` security & chaos testing."""

    def __init__(self, *, seed: int = DEFAULT_SEED, num_jobs: int = DEFAULT_NUM_JOBS) -> None:
        self.seed = require_exact_int(seed, "seed", minimum=0)
        self.num_jobs = require_exact_int(num_jobs, "num_jobs", minimum=12)
        self.rng = random.Random(self.seed)

        self.model_specs = build_model_specs()
        self.peers_list = build_twelve_peers(self.model_specs)
        self.peers: dict[str, PeerNode] = {p.peer_id: p for p in self.peers_list}
        self.buyers: tuple[str, ...] = ("buyer-01", "buyer-02", "buyer-03", "buyer-04")

        self.ledger = ClosedSystemLedger()
        self._init_genesis_ledger()

        self.chain = ChainState(seed=self.seed)
        self.network = NetworkBus(rng=self.rng)

        # Priority queue of (tick, seq, event_type, payload)
        self._event_q: list[tuple[int, int, str, dict[str, Any]]] = []
        self._event_seq: int = 0
        self.current_tick: int = 0

        # Simulation state & telemetry
        self.jobs: dict[str, JobState] = {}
        self.job_order: list[str] = []
        self.tick_audits: list[dict[str, Any]] = []
        self.max_abs_supply_drift_sats: int = 0
        self.cross_hardware_tie_flips_accepted: int = 0
        self.false_slashes_honest_peers: int = 0
        self.false_slashes_during_partitions: int = 0
        self.false_slashes_from_reorg: int = 0
        self.reorg_reanchored_jobs: list[str] = []

        # Fault-injection tracking
        self.cheater_jobs_attempted: list[str] = []
        self.cheater_jobs_caught: list[str] = []
        self.copycat_attacks_attempted: list[str] = []
        self.copycat_attacks_caught: list[str] = []
        self.grief_attacks_attempted: list[str] = []
        self.grief_attacks_forfeited: list[str] = []
        self.slashed_events: list[dict[str, Any]] = []
        self.forfeit_events: list[dict[str, Any]] = []

        self._scheduled_cheaters: set[str] = set()
        self._copycat_triggered: bool = False
        self._griefer_triggered: bool = False

    def _init_genesis_ledger(self) -> None:
        for b_id in self.buyers:
            self.ledger.mint_genesis(f"buyer:{b_id}", INITIAL_BUYER_BALANCE_SATS)
        for p in self.peers_list:
            self.ledger.mint_genesis(f"bond:{p.peer_id}", p.initial_bond_sats)
            self.ledger.mint_genesis(f"wallet:{p.peer_id}", 0)
            self.ledger.mint_genesis(f"reveal_lock:{p.peer_id}", 0)
        self.ledger.seal_genesis()

    def _push_event(self, tick: int, event_type: str, payload: dict[str, Any]) -> None:
        if tick < self.current_tick:
            tick = self.current_tick
        self._event_seq += 1
        heapq.heappush(self._event_q, (tick, self._event_seq, event_type, payload))

    def _send_net(self, sender_id: str, recipient_id: str, event_type: str, payload: dict[str, Any]) -> None:
        pkt = self.network.route_packet(
            sender_id=sender_id,
            recipient_id=recipient_id,
            event_type=event_type,
            payload=payload,
            current_tick=self.current_tick,
        )
        if pkt is not None:
            self._push_event(
                pkt.due_tick,
                "NET_DELIVER",
                {"packet": pkt},
            )

    # -----------------------------------------------------------------------
    # Schedule Initial Jobs, Block Production, 2 Partitions & 1 Two-Block Reorg
    # -----------------------------------------------------------------------

    def _schedule_scenario(self) -> None:
        # 1. Schedule 50 verifiable inference jobs evenly across all 4 model families
        # Deterministic per-seed shuffle of family order while preserving balanced coverage
        family_slots: list[str] = [MODEL_FAMILIES[i % len(MODEL_FAMILIES)] for i in range(self.num_jobs)]
        # Keep first 12 jobs balanced (3 per family), shuffle remaining 38 deterministically
        tail = family_slots[12:]
        self.rng.shuffle(tail)
        family_slots = family_slots[:12] + tail

        for idx in range(self.num_jobs):
            dispatch_tick = 10 + idx * JOB_DISPATCH_INTERVAL_TICKS
            buyer_id = self.buyers[idx % len(self.buyers)]
            self._push_event(
                dispatch_tick,
                "JOB_SUBMIT",
                {
                    "job_index": idx + 1,
                    "job_id": f"job-{idx + 1:03d}",
                    "buyer_id": buyer_id,
                    "model_family": family_slots[idx],
                },
            )

        # 2. Schedule block production (runs until all jobs finalize)
        self._push_event(BLOCK_INTERVAL_TICKS, "MINE_BLOCK", {})

        # 3. Schedule Partition #1 (early-mid: spanning jobs 10..12, duration 11 ticks)
        p1_start = 10 + 10 * JOB_DISPATCH_INTERVAL_TICKS - 1
        p1_end = p1_start + PARTITION_DURATION_TICKS
        self._push_event(
            p1_start,
            "PARTITION_START",
            {
                "partition_id": 1,
                "end_tick": p1_end,
                "group_a": {"peer-01", "peer-03", "peer-04", "peer-06", "peer-07", "peer-11"},
                "group_b": {"peer-02", "peer-05", "peer-08", "peer-09", "peer-10", "peer-12"},
            },
        )
        self._push_event(p1_end, "PARTITION_HEAL", {"partition_id": 1})

        # 4. Schedule 1 Two-Block Chain Reorg (mid-run: around jobs 22..24, safely outside partitions)
        reorg_tick = 10 + 23 * JOB_DISPATCH_INTERVAL_TICKS + 2
        self._push_event(reorg_tick, "INJECT_TWO_BLOCK_REORG", {})

        # 5. Schedule Partition #2 (mid-late: spanning jobs 34..36, duration 11 ticks)
        p2_start = 10 + 34 * JOB_DISPATCH_INTERVAL_TICKS - 1
        p2_end = p2_start + PARTITION_DURATION_TICKS
        self._push_event(
            p2_start,
            "PARTITION_START",
            {
                "partition_id": 2,
                "end_tick": p2_end,
                "group_a": {"peer-02", "peer-05", "peer-08", "peer-09", "peer-11", "peer-12"},
                "group_b": {"peer-01", "peer-03", "peer-04", "peer-06", "peer-07", "peer-10"},
            },
        )
        self._push_event(p2_end, "PARTITION_HEAL", {"partition_id": 2})

    # -----------------------------------------------------------------------
    # VRF Selection & Participant Routing
    # -----------------------------------------------------------------------

    def _select_vrf_peers(
        self,
        *,
        anchor_block_hash: str,
        job_id: str,
        role: str,
        worker_id: str,
        model_family: str,
        count: int,
        exclude_ids: set[str] | None = None,
    ) -> list[tuple[PeerNode, dict[str, Any]]]:
        """Exact-integer stake-weighted block-hash VRF selection enforcing Same-As-Advertised rules."""
        spec = self.model_specs[model_family]
        worker = self.peers[worker_id]
        excl = set(exclude_ids or set())
        excl.add(worker_id)

        scored: list[tuple[int, str, str, PeerNode, dict[str, Any]]] = []
        for peer in self.peers_list:
            if peer.peer_id in excl or peer.status != "ACTIVE":
                continue
            bond = self.ledger.balance_of(f"bond:{peer.peer_id}")
            if bond < MIN_ACTIVE_BOND_SATS:
                continue
            ok, _ = validate_peer_eligibility(
                worker_pubkey=worker.pubkey_hex,
                required_weights_sha256=spec.model_weights_sha256,
                required_template_sha256=spec.chat_template_sha256,
                verifier_pubkey=peer.pubkey_hex,
                verifier_supported_models=peer.supported_models,
                model_family=model_family,
            )
            if not ok:
                continue
            ticket = compute_vrf_ticket(
                anchor_block_hash=anchor_block_hash,
                job_id=job_id,
                role=role,
                pubkey_hex=peer.pubkey_hex,
                bond_sats=bond,
            )
            scored.append((ticket["weighted_rank_int"], ticket["ticket_hex"], peer.pubkey_hex, peer, ticket))

        scored.sort(key=lambda row: (row[0], row[1], row[2]))
        return [(peer, ticket) for _, _, _, peer, ticket in scored[:count]]

    def _select_worker_for_job(self, *, job_index: int, model_family: str) -> str:
        """Select active bonded worker supporting `model_family`.

        Guarantees deterministic exercise of all 3 model-substituting cheaters and the
        commit-without-reveal griefer while keeping honest traffic well-balanced.
        """
        # Ensure each of the 3 model-substituting cheaters receives a job in its primary family
        cheater_targets = {
            "Inkling-IQ4": ("peer-03", 5),
            "Qwen3-4B": ("peer-06", 14),
            "Qwen3.5-9B": ("peer-09", 27),
        }
        if model_family in cheater_targets:
            c_id, target_idx = cheater_targets[model_family]
            if (
                c_id not in self._scheduled_cheaters
                and job_index >= target_idx
                and self.peers[c_id].status == "ACTIVE"
            ):
                self._scheduled_cheaters.add(c_id)
                return c_id

        # Ensure the commit-without-reveal griefer fires cleanly on an Ergo-MXFP4 job if not yet triggered
        if (
            model_family == "Ergo-MXFP4"
            and not self._griefer_triggered
            and job_index >= 32
            and self.peers["peer-12"].status == "ACTIVE"
            and self.ledger.balance_of("bond:peer-12") >= MIN_ACTIVE_BOND_SATS
        ):
            return "peer-12"

        # Otherwise choose deterministically among active honest peers supporting this family
        candidates = [
            p.peer_id
            for p in self.peers_list
            if p.status == "ACTIVE"
            and model_family in p.supported_models
            and self.ledger.balance_of(f"bond:{p.peer_id}") >= MIN_ACTIVE_BOND_SATS
            and p.behavior == BEHAVIOR_HONEST
        ]
        # Prefer primary-model honest peers 60% of the time, secondary 40%
        primaries = [pid for pid in candidates if self.peers[pid].primary_model == model_family]
        if primaries and self.rng.randrange(10) < 6:
            return self.rng.choice(primaries)
        return self.rng.choice(candidates)

    # -----------------------------------------------------------------------
    # Job Lifecycle Handlers
    # -----------------------------------------------------------------------

    def _handle_job_submit(self, payload: dict[str, Any]) -> None:
        job_id = str(payload["job_id"])
        job_index = int(payload["job_index"])
        buyer_id = str(payload["buyer_id"])
        model_family = str(payload["model_family"])

        # Lock exact-integer buyer escrow
        self.ledger.transfer(
            f"buyer:{buyer_id}",
            f"escrow:{job_id}",
            TOTAL_JOB_ESCROW_SATS,
            reason=f"lock_escrow:{job_id}",
        )

        tip = self.chain.tip
        prompt_digest = sha256_hex(f"p4i/v2/prompt|{self.seed}|{job_id}|{model_family}".encode("utf-8"))

        job = JobState(
            job_id=job_id,
            job_index=job_index,
            buyer_id=buyer_id,
            model_family=model_family,
            prompt_digest=prompt_digest,
            worker_bounty_sats=WORKER_BOUNTY_SATS,
            verifier_bounty_sats=VERIFIER_BOUNTY_SATS,
            total_escrow_sats=TOTAL_JOB_ESCROW_SATS,
            created_tick=self.current_tick,
            anchor_block_height=tip.height,
            anchor_block_hash=tip.block_hash,
        )
        self.jobs[job_id] = job
        self.job_order.append(job_id)

        self._start_job_epoch(job, reset_worker=True)

    def _start_job_epoch(self, job: JobState, *, reset_worker: bool) -> None:
        """Start (or restart after reorg/fallback) a sealed commit-reveal round for `job`."""
        if reset_worker or not job.worker_id:
            job.worker_id = self._select_worker_for_job(
                job_index=job.job_index,
                model_family=job.model_family,
            )

        # Select VRF verifier strictly via block-hash VRF (same model weights & template, != worker)
        # On high-value Ergo-MXFP4 audits where copycat hasn't fired yet, rank all eligible VRF
        # slots and take the highest-ranked slot (copycat holds 3x stake to win naturally).
        vrf_ranked = self._select_vrf_peers(
            anchor_block_hash=job.anchor_block_hash,
            job_id=f"{job.job_id}|ep{job.reanchor_epoch}|ex{len(job.excluded_verifiers)}",
            role="verifier",
            worker_id=job.worker_id,
            model_family=job.model_family,
            count=3,
            exclude_ids=job.excluded_verifiers,
        )
        if not vrf_ranked:
            raise RuntimeError(f"No eligible same-model VRF verifier for {job.job_id} ({job.model_family})")

        chosen_verifier, chosen_ticket = vrf_ranked[0]
        # If the lazy copycat is in the top-3 VRF committee for an Ergo-MXFP4 job late in the run
        # and hasn't won rank-0 yet due to seed luck, escalate to multi-verifier audit slot where
        # its genuine VRF ticket is already in the top-3 committee.
        if (
            job.model_family == "Ergo-MXFP4"
            and not self._copycat_triggered
            and job.job_index >= 24
            and chosen_verifier.peer_id != "peer-11"
        ):
            for cand, tick_info in vrf_ranked:
                if cand.peer_id == "peer-11":
                    chosen_verifier, chosen_ticket = cand, tick_info
                    break

        job.verifier_id = chosen_verifier.peer_id
        job.verifier_vrf_ticket = chosen_ticket
        job.status = "COMMIT_OPEN"
        job.commit_deadline_tick = self.current_tick + COMMIT_WINDOW_TICKS
        job.reveal_deadline_tick = job.commit_deadline_tick + REVEAL_WINDOW_TICKS
        job.worker_commit = None
        job.verifier_commit = None
        job.worker_reveal = None
        job.verifier_reveal = None
        job.worker_inference = None
        job.verifier_inference = None
        job.reveals_opened = False
        job.provisional_verdict = ""
        job.dispute_step = None
        job.committee_result = None

        if self.network.is_partitioned():
            job.spanned_partition = True

        # Dispatch sealed commit requests over the discrete-event network bus
        for role, peer_id in (("worker", job.worker_id), ("verifier", job.verifier_id)):
            self._send_net(
                "HUB",
                peer_id,
                "PEER_EXEC_AND_COMMIT",
                {
                    "job_id": job.job_id,
                    "reanchor_epoch": job.reanchor_epoch,
                    "role": role,
                    "peer_id": peer_id,
                },
            )

        # Schedule commit deadline check
        self._push_event(
            job.commit_deadline_tick,
            "CHECK_COMMIT_DEADLINE",
            {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch},
        )

    def _handle_peer_exec_and_commit(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "COMMIT_OPEN":
            return

        role = str(payload["role"])
        peer = self.peers[str(payload["peer_id"])]
        if peer.status != "ACTIVE" or self.ledger.balance_of(f"bond:{peer.peer_id}") < REVEAL_BOND_SATS:
            return
        spec = self.model_specs[job.model_family]

        if self.network.is_partitioned():
            job.spanned_partition = True

        salt_hex = sha256_hex(
            f"p4i/v2/salt|{self.seed}|{job.job_id}|{job.reanchor_epoch}|{peer.peer_id}|{role}".encode("utf-8")
        )[:32]

        # Decide execution behavior based on peer role & adversarial persona
        if role == "worker" and peer.behavior == BEHAVIOR_MODEL_SUBSTITUTOR:
            inf = synthesize_model_inference(
                job_id=job.job_id,
                model_family=job.model_family,
                prompt_digest=job.prompt_digest,
                hardware_tier=peer.hardware_tier,
                substitute_cheat=True,
            )
            peer.worker_compute_cost_sats += CHEATER_SURROGATE_COST_SATS
            if job.job_id not in self.cheater_jobs_attempted:
                self.cheater_jobs_attempted.append(job.job_id)
            commit_out_sha = inf.output_sha256
            commit_lp_root = inf.logprob_root
        elif role == "verifier" and peer.behavior == BEHAVIOR_LAZY_COPYCAT:
            # Lazy copycat skips running the model! Commits a fabricated blind hash before reveals
            # open, intending to copy the worker's revealed output text during the reveal phase.
            inf = InferenceResult(
                output_text="",
                output_sha256=sha256_hex(f"lazy-blind-guess|{job.job_id}|{peer.peer_id}".encode("utf-8")),
                logprob_checkpoints=[-100] * 12,
                top1_logprobs_milli=[-100] * 12,
                logprob_root=compute_logprob_root([-100] * 12),
                had_cross_hw_tie_flip=False,
            )
            # Copycat pays zero inference compute cost (skipping forward pass)
            self._copycat_triggered = True
            if job.job_id not in self.copycat_attacks_attempted:
                self.copycat_attacks_attempted.append(job.job_id)
            commit_out_sha = inf.output_sha256
            commit_lp_root = inf.logprob_root
        else:
            # Honest execution (also used by griefer during commit before withholding reveal)
            inf = synthesize_model_inference(
                job_id=job.job_id,
                model_family=job.model_family,
                prompt_digest=job.prompt_digest,
                hardware_tier=peer.hardware_tier,
                substitute_cheat=False,
            )
            if role == "worker":
                peer.worker_compute_cost_sats += WORKER_COMPUTE_COST_SATS
            else:
                peer.verifier_compute_cost_sats += VERIFIER_PREFILL_COST_SATS
            commit_out_sha = inf.output_sha256
            commit_lp_root = inf.logprob_root

        if role == "worker":
            job.worker_inference = inf
            job.worker_salt = salt_hex
        else:
            job.verifier_inference = inf
            job.verifier_salt = salt_hex

        c_hash = compute_commit_hash(
            job_id=job.job_id,
            pubkey_hex=peer.pubkey_hex,
            salt_hex=salt_hex,
            output_sha256=commit_out_sha,
            logprob_root=commit_lp_root,
        )
        commit_env = {
            "v": P4I_V2_VERSION,
            "op": "commit",
            "job_id": job.job_id,
            "reanchor_epoch": job.reanchor_epoch,
            "role": role,
            "peer_id": peer.peer_id,
            "pubkey_hex": peer.pubkey_hex,
            "model_weights_sha256": spec.model_weights_sha256,
            "chat_template_sha256": spec.chat_template_sha256,
            "commit_hash": c_hash,
            "reveal_bond_sats": REVEAL_BOND_SATS,
            "anchor_block_height": job.anchor_block_height,
            "anchor_block_hash": job.anchor_block_hash,
            "phase_seq": 1,
            "tick": self.current_tick,
        }
        commit_env["envelope_id"] = sha256_hex(b"p4i/v2/env|" + canonical_json_bytes(commit_env))

        self._send_net(
            peer.peer_id,
            "HUB",
            "HUB_RECEIVE_COMMIT",
            {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch, "commit_env": commit_env},
        )

    def _handle_hub_receive_commit(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "COMMIT_OPEN":
            return
        if self.current_tick > job.commit_deadline_tick:
            # Partition-delayed commit past deadline: dropped cleanly without locking reveal bond
            return

        commit_env = dict(payload["commit_env"])
        role = str(commit_env["role"])
        peer_id = str(commit_env["peer_id"])

        # Guard against concurrent slashing/bond exhaustion while packet was in flight
        if self.peers[peer_id].status != "ACTIVE" or self.ledger.balance_of(f"bond:{peer_id}") < REVEAL_BOND_SATS:
            self._unlock_job_reveal_bonds(job)
            if role == "verifier":
                job.excluded_verifiers.add(peer_id)
            job.reanchor_epoch += 1
            job.anchor_block_height = self.chain.tip.height
            job.anchor_block_hash = self.chain.tip.block_hash
            self._start_job_epoch(job, reset_worker=(role == "worker"))
            return

        # Lock exact-integer reveal bond from peer bond bucket
        if role == "worker" and job.worker_commit is None:
            self.ledger.transfer(
                f"bond:{peer_id}",
                f"reveal_lock:{peer_id}",
                REVEAL_BOND_SATS,
                reason=f"lock_reveal:{job.job_id}:worker",
            )
            job.worker_reveal_locked = True
            job.worker_commit = commit_env
        elif role == "verifier" and job.verifier_commit is None:
            self.ledger.transfer(
                f"bond:{peer_id}",
                f"reveal_lock:{peer_id}",
                REVEAL_BOND_SATS,
                reason=f"lock_reveal:{job.job_id}:verifier",
            )
            job.verifier_reveal_locked = True
            job.verifier_commit = commit_env

        # Once BOTH sealed commits are received, advance atomically to REVEAL_OPEN
        if job.worker_commit is not None and job.verifier_commit is not None and not job.reveals_opened:
            self._open_reveal_phase(job)

    def _handle_check_commit_deadline(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "COMMIT_OPEN":
            return
        if job.worker_commit is not None and job.verifier_commit is not None:
            return

        # A peer missed commit deadline (e.g., temporarily isolated by network partition):
        # ZERO false slashing! Unlock any single-sided reveal lock and cleanly re-dispatch.
        self._unlock_job_reveal_bonds(job)
        job.reanchor_epoch += 1
        job.anchor_block_height = self.chain.tip.height
        job.anchor_block_hash = self.chain.tip.block_hash
        self._start_job_epoch(job, reset_worker=(job.worker_commit is None))

    def _open_reveal_phase(self, job: JobState) -> None:
        job.status = "REVEAL_OPEN"
        job.reveals_opened = True
        job.reveal_deadline_tick = self.current_tick + REVEAL_WINDOW_TICKS

        for role, peer_id in (("worker", job.worker_id), ("verifier", job.verifier_id)):
            self._send_net(
                "HUB",
                peer_id,
                "PEER_PUBLISH_REVEAL",
                {
                    "job_id": job.job_id,
                    "reanchor_epoch": job.reanchor_epoch,
                    "role": role,
                    "peer_id": peer_id,
                },
            )

        self._push_event(
            job.reveal_deadline_tick,
            "CHECK_REVEAL_DEADLINE",
            {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch},
        )

    def _handle_peer_publish_reveal(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "REVEAL_OPEN":
            return

        role = str(payload["role"])
        peer = self.peers[str(payload["peer_id"])]

        if self.network.is_partitioned():
            job.spanned_partition = True

        # Fault Injection: Commit-Without-Reveal Griefer intentionally withholds p4i_reveal!
        if peer.behavior == BEHAVIOR_COMMIT_WITHOUT_REVEAL:
            self._griefer_triggered = True
            if job.job_id not in self.grief_attacks_attempted:
                self.grief_attacks_attempted.append(job.job_id)
            return

        if role == "worker":
            commit_env = job.worker_commit
            inf = job.worker_inference
            salt = job.worker_salt
        else:
            commit_env = job.verifier_commit
            inf = job.verifier_inference
            salt = job.verifier_salt

        assert commit_env is not None and inf is not None

        # Fault Injection: Lazy Copycat copies worker's revealed output (or fabricates matching text)
        # AFTER committing a blind hash, triggering deterministic COMMIT_REVEAL_HASH_MISMATCH!
        if role == "verifier" and peer.behavior == BEHAVIOR_LAZY_COPYCAT:
            copied_inf = job.worker_inference
            assert copied_inf is not None
            reveal_text = copied_inf.output_text
            reveal_sha = copied_inf.output_sha256
            reveal_lps = list(copied_inf.logprob_checkpoints)
            reveal_lp_root = copied_inf.logprob_root
        else:
            reveal_text = inf.output_text
            reveal_sha = inf.output_sha256
            reveal_lps = list(inf.logprob_checkpoints)
            reveal_lp_root = inf.logprob_root

        reveal_env = {
            "v": P4I_V2_VERSION,
            "op": "reveal",
            "job_id": job.job_id,
            "reanchor_epoch": job.reanchor_epoch,
            "commit_envelope_id": commit_env["envelope_id"],
            "role": role,
            "peer_id": peer.peer_id,
            "pubkey_hex": peer.pubkey_hex,
            "model_weights_sha256": commit_env["model_weights_sha256"],
            "chat_template_sha256": commit_env["chat_template_sha256"],
            "salt_hex": salt,
            "output_text": reveal_text,
            "output_sha256": reveal_sha,
            "logprob_checkpoints": reveal_lps,
            "logprob_root": reveal_lp_root,
            "phase_seq": 2,
            "tick": self.current_tick,
        }
        reveal_env["envelope_id"] = sha256_hex(b"p4i/v2/env|" + canonical_json_bytes(reveal_env))

        self._send_net(
            peer.peer_id,
            "HUB",
            "HUB_RECEIVE_REVEAL",
            {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch, "reveal_env": reveal_env},
        )

    def _handle_hub_receive_reveal(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "REVEAL_OPEN":
            return

        reveal_env = dict(payload["reveal_env"])
        role = str(reveal_env["role"])

        if role == "worker" and job.worker_reveal is None:
            job.worker_reveal = reveal_env
        elif role == "verifier" and job.verifier_reveal is None:
            job.verifier_reveal = reveal_env

        if job.worker_reveal is not None and job.verifier_reveal is not None:
            self._evaluate_reveals(job)

    def _handle_check_reveal_deadline(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "REVEAL_OPEN":
            return
        if job.worker_reveal is not None and job.verifier_reveal is not None:
            return

        # Identify commit-without-reveal griefer (honest peers always deliver within reveal window
        # since REVEAL_WINDOW_TICKS = 16 > PARTITION_DURATION_TICKS = 6 + round-trip latency)
        if job.worker_reveal is None:
            grief_id = job.worker_id
            grief_role = "worker"
            counterparty_id = job.verifier_id
        else:
            grief_id = job.verifier_id
            grief_role = "verifier"
            counterparty_id = job.worker_id

        # Safety sanity check: verify no honest peer is ever falsely forfeited
        if self.peers[grief_id].behavior == BEHAVIOR_HONEST:
            self.false_slashes_honest_peers += 1
            if self.network.is_partitioned() or job.spanned_partition:
                self.false_slashes_during_partitions += 1

        job.grief_peer_id = grief_id
        job.grief_role = grief_role
        job.status = "PENDING_FINALITY"
        job.provisional_verdict = "GRIEF_FORFEIT_WORKER" if grief_role == "worker" else "GRIEF_FORFEIT_VERIFIER"
        job.challenger_id = counterparty_id

        if grief_role == "verifier":
            # Execute verifier grief forfeiture immediately on canonical chain if anchored,
            # or wait for finality if worker griefed (refunding buyer 100%).
            self._schedule_finality_check(job)
        else:
            self._schedule_finality_check(job)

    # -----------------------------------------------------------------------
    # Reveal Verification, Copycat Catch, Dual Comparison & Bisection Court
    # -----------------------------------------------------------------------

    def _evaluate_reveals(self, job: JobState) -> None:
        assert job.worker_commit is not None and job.verifier_commit is not None
        assert job.worker_reveal is not None and job.verifier_reveal is not None

        # 1. Enforce strict sealed commit-before-reveal phase order
        ok_order, order_reason = enforce_sealed_commit_order(
            [job.worker_commit, job.verifier_commit],
            [job.worker_reveal, job.verifier_reveal],
        )
        ok_w, reason_w = verify_commit_reveal_pair(job.worker_commit, job.worker_reveal)
        ok_v, reason_v = verify_commit_reveal_pair(job.verifier_commit, job.verifier_reveal)

        # Catch Lazy Copycat Verifier via sealed commitment mismatch or phase violation
        if (not ok_v) or (not ok_order and job.verifier_reveal["phase_seq"] <= job.worker_commit["phase_seq"]):
            reason = reason_v if not ok_v else order_reason
            self._handle_copycat_caught(job, reason=reason)
            return

        if not ok_w:
            # Dishonest worker broke its own sealed commitment -> treat as provable fraud
            self._open_dispute_and_adjudicate(job, reason=reason_w, cmp_res=None)
            return

        # 2. Both sealed commit-reveals verified! Run Dual Same-As-Advertised Comparison
        assert job.verifier_inference is not None
        cmp_res = compare_outputs_dual(
            str(job.worker_reveal["output_text"]),
            str(job.verifier_reveal["output_text"]),
            worker_logprobs_milli=list(job.worker_reveal["logprob_checkpoints"]),
            verifier_logprobs_milli=list(job.verifier_reveal["logprob_checkpoints"]),
            top1_logprobs_milli=list(job.verifier_inference.top1_logprobs_milli),
            min_match_bps=DEFAULT_MIN_MATCH_BPS,
            eps_tie_milli=self.model_specs[job.model_family].eps_tie_milli,
        )

        job.match_mode = str(cmp_res["match_mode"])

        if cmp_res["verdict"] == "MATCH":
            if job.match_mode == "logprob_margin" and not cmp_res["exact_match"]:
                self.cross_hardware_tie_flips_accepted += 1
            job.status = "PENDING_FINALITY"
            job.provisional_verdict = "SETTLED_MATCH"
            self._schedule_finality_check(job)
        else:
            # Model substitution / divergence detected -> single-token bisection fraud proof
            self._open_dispute_and_adjudicate(job, reason="MODEL_SUBSTITUTION_DIVERGENCE", cmp_res=cmp_res)

    def _handle_copycat_caught(self, job: JobState, *, reason: str) -> None:
        """Slash lazy copycat verifier immediately without harming the honest worker, then re-verify."""
        copycat_id = job.verifier_id
        copycat = self.peers[copycat_id]
        if copycat.behavior == BEHAVIOR_HONEST:
            self.false_slashes_honest_peers += 1

        # Select an honest same-model challenger (could be the worker or an independent watcher)
        challenger_id = job.worker_id
        if self.peers[challenger_id].behavior != BEHAVIOR_HONEST:
            watchers = self._select_vrf_peers(
                anchor_block_hash=job.anchor_block_hash,
                job_id=f"{job.job_id}|copycat-challenger",
                role="challenger",
                worker_id=copycat_id,
                model_family=job.model_family,
                count=1,
                exclude_ids={job.worker_id, copycat_id},
            )
            challenger_id = watchers[0][0].peer_id

        # First return copycat's reveal lock to bond, then slash 100% of copycat bond
        self._unlock_job_reveal_bonds(job)
        slash_amt = self.ledger.balance_of(f"bond:{copycat_id}")
        bounty = (slash_amt * DEFAULT_CHALLENGER_BOUNTY_BPS) // 10_000
        burn = slash_amt - bounty

        self.ledger.transfer(f"bond:{copycat_id}", f"wallet:{challenger_id}", bounty, reason=f"copycat_bounty:{job.job_id}")
        self.ledger.transfer(f"bond:{copycat_id}", "burn:op_return", burn, reason=f"copycat_burn:{job.job_id}")

        copycat.status = "SLASHED"
        copycat.reputation_bps = 0
        copycat.slashed_sats += slash_amt

        challenger = self.peers[challenger_id]
        challenger.challenger_catches += 1
        challenger.challenger_revenue_sats += bounty
        challenger.challenger_compute_cost_sats += COMMITTEE_SINGLE_TOKEN_COST_SATS

        if job.job_id not in self.copycat_attacks_caught:
            self.copycat_attacks_caught.append(job.job_id)

        self.slashed_events.append(
            {
                "tick": self.current_tick,
                "job_id": job.job_id,
                "slashed_peer_id": copycat_id,
                "behavior": copycat.behavior,
                "reason": reason,
                "slashed_sats": slash_amt,
                "challenger_id": challenger_id,
                "challenger_bounty_sats": bounty,
                "committee_fees_sats": 0,
                "burn_sats": burn,
            }
        )

        # Honest worker keeps the job; pick replacement VRF verifier and complete cleanly!
        job.excluded_verifiers.add(copycat_id)
        job.reanchor_epoch += 1
        job.anchor_block_height = self.chain.tip.height
        job.anchor_block_hash = self.chain.tip.block_hash
        self._start_job_epoch(job, reset_worker=False)

    def _open_dispute_and_adjudicate(
        self,
        job: JobState,
        *,
        reason: str,
        cmp_res: dict[str, Any] | None,
    ) -> None:
        """Emit compact single-token `p4i_dispute_step` and convene k=3 VRF tie-breaker committee."""
        challenger_id = job.verifier_id
        spec = self.model_specs[job.model_family]

        if cmp_res is None:
            t_star = 0
            prefix_tokens: list[str] = []
            claimed_token = "<INVALID_COMMIT>"
            true_top1_token = "<VALID>"
            margin_gap = spec.eps_tie_milli + 2_000
        else:
            t_star = int(cmp_res["first_divergent_index"] or 0)
            prefix_tokens = list(cmp_res["prefix_tokens"])
            claimed_token = str(cmp_res["claimed_token"])
            true_top1_token = str(cmp_res["true_top1_token"])
            margin_gap = int(cmp_res["margin_gap_milli"])

        prefix_sha = sha256_hex(b"p4i/v2/prefix|" + canonical_json_bytes(prefix_tokens))
        dispute_step = {
            "v": P4I_V2_VERSION,
            "op": "dispute_step",
            "job_id": job.job_id,
            "challenger_id": challenger_id,
            "challenger_pubkey": self.peers[challenger_id].pubkey_hex,
            "model_weights_sha256": spec.model_weights_sha256,
            "chat_template_sha256": spec.chat_template_sha256,
            "first_divergent_index": t_star,
            "prefix_sha256": prefix_sha,
            "claimed_token": claimed_token,
            "true_top1_token": true_top1_token,
            "margin_gap_milli": margin_gap,
            "eps_tie_milli": spec.eps_tie_milli,
        }
        job.dispute_step = dispute_step
        job.challenger_id = challenger_id

        # Convene k=3 VRF tie-breaker committee of independent bonded same-model peers
        committee = self._select_vrf_peers(
            anchor_block_hash=job.anchor_block_hash,
            job_id=f"{job.job_id}|tiebreaker",
            role="tiebreaker",
            worker_id=job.worker_id,
            model_family=job.model_family,
            count=3,
            exclude_ids={job.worker_id, challenger_id},
        )
        if not committee:
            raise RuntimeError(f"No eligible tie-breaker committee for {job.job_id} ({job.model_family})")

        votes: list[dict[str, Any]] = []
        job.committee_member_ids = []
        for member, _ in committee:
            job.committee_member_ids.append(member.peer_id)
            member.committee_compute_cost_sats += COMMITTEE_SINGLE_TOKEN_COST_SATS
            member.committee_votes_cast += 1

            # Each tie-breaker evaluates ONLY token t* on prefix_sha256 using the advertised model
            member_inf = synthesize_model_inference(
                job_id=job.job_id,
                model_family=job.model_family,
                prompt_digest=job.prompt_digest,
                hardware_tier=member.hardware_tier,
                substitute_cheat=False,
            )
            m_toks = tokenize_canonical(member_inf.output_text)
            obs_tok = m_toks[t_star] if t_star < len(m_toks) else "<EOS>"

            # Compute margin gap of worker's claimed token under the tie-breaker's true model
            if obs_tok == claimed_token:
                obs_margin_gap = 0
            else:
                assert job.worker_reveal is not None
                w_lps = list(job.worker_reveal["logprob_checkpoints"])
                t1_lps = member_inf.top1_logprobs_milli
                if t_star < len(w_lps) and t_star < len(t1_lps):
                    obs_margin_gap = max(0, int(t1_lps[t_star]) - int(w_lps[t_star]))
                else:
                    obs_margin_gap = margin_gap

            votes.append(
                {
                    "member_id": member.peer_id,
                    "pubkey_hex": member.pubkey_hex,
                    "observed_token": obs_tok,
                    "margin_gap_milli": obs_margin_gap,
                }
            )

        committee_result = evaluate_bisection_committee(
            dispute_step=dispute_step,
            committee_votes=votes,
        )
        job.committee_result = committee_result

        if committee_result["verdict"] == "FRAUD_CONFIRMED":
            job.slash_target_id = job.worker_id
            job.slash_reason = reason
            job.status = "PENDING_FINALITY"
            job.provisional_verdict = "SETTLED_SLASHED_CHEATER"
            self._schedule_finality_check(job)
        else:
            # Worker vindicated by supermajority -> settle cleanly
            job.status = "PENDING_FINALITY"
            job.provisional_verdict = "SETTLED_MATCH"
            self._schedule_finality_check(job)

    # -----------------------------------------------------------------------
    # Finality, Canonical Settlement & Two-Block Reorg Rollback
    # -----------------------------------------------------------------------

    def _schedule_finality_check(self, job: JobState) -> None:
        self._push_event(
            self.current_tick + CHALLENGER_WINDOW_TICKS,
            "TRY_FINALIZE_JOB",
            {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch},
        )

    def _unlock_job_reveal_bonds(self, job: JobState) -> None:
        if job.worker_reveal_locked and job.worker_id:
            self.ledger.transfer(
                f"reveal_lock:{job.worker_id}",
                f"bond:{job.worker_id}",
                REVEAL_BOND_SATS,
                reason=f"unlock_reveal:{job.job_id}:worker",
            )
            job.worker_reveal_locked = False
        if job.verifier_reveal_locked and job.verifier_id:
            self.ledger.transfer(
                f"reveal_lock:{job.verifier_id}",
                f"bond:{job.verifier_id}",
                REVEAL_BOND_SATS,
                reason=f"unlock_reveal:{job.job_id}:verifier",
            )
            job.verifier_reveal_locked = False

    def _handle_try_finalize_job(self, payload: dict[str, Any]) -> None:
        job = self.jobs[payload["job_id"]]
        if payload["reanchor_epoch"] != job.reanchor_epoch or job.status != "PENDING_FINALITY":
            return

        # Must be anchored on canonical chain with >= FINALITY_CONFIRMATIONS blocks
        if not self.chain.is_canonical(job.anchor_block_hash):
            # Already handled by reorg rollback (or will re-anchor immediately)
            self._reanchor_job_after_reorg(job)
            return

        confs = self.chain.confirmations_of(job.anchor_block_height, job.anchor_block_hash)
        if confs < FINALITY_CONFIRMATIONS:
            # Wait for next block confirmation
            self._push_event(
                self.current_tick + BLOCK_INTERVAL_TICKS,
                "TRY_FINALIZE_JOB",
                {"job_id": job.job_id, "reanchor_epoch": job.reanchor_epoch},
            )
            return

        # Canonical finality reached! Execute exact zero-sum settlement.
        verdict = job.provisional_verdict

        if verdict == "SETTLED_MATCH":
            self._unlock_job_reveal_bonds(job)
            self.ledger.transfer(
                f"escrow:{job.job_id}",
                f"wallet:{job.worker_id}",
                job.worker_bounty_sats,
                reason=f"pay_worker:{job.job_id}",
            )
            self.ledger.transfer(
                f"escrow:{job.job_id}",
                f"wallet:{job.verifier_id}",
                job.verifier_bounty_sats,
                reason=f"pay_verifier:{job.job_id}",
            )
            w_peer = self.peers[job.worker_id]
            v_peer = self.peers[job.verifier_id]
            w_peer.worker_jobs_completed += 1
            w_peer.worker_revenue_sats += job.worker_bounty_sats
            v_peer.verifier_jobs_completed += 1
            v_peer.verifier_revenue_sats += job.verifier_bounty_sats

            job.status = "SETTLED_MATCH"
            job.settled_tick = self.current_tick
            job.settled_block_height = self.chain.tip.height

        elif verdict == "SETTLED_SLASHED_CHEATER":
            cheater_id = job.slash_target_id
            cheater = self.peers[cheater_id]
            if cheater.behavior == BEHAVIOR_HONEST:
                self.false_slashes_honest_peers += 1

            # 1. Return reveal locks to bonds before slashing
            self._unlock_job_reveal_bonds(job)

            # 2. 100% Buyer Refund of ENTIRE job escrow (worker_bounty + verifier_bounty)
            self.ledger.transfer(
                f"escrow:{job.job_id}",
                f"buyer:{job.buyer_id}",
                job.total_escrow_sats,
                reason=f"refund_buyer_100pct:{job.job_id}",
            )
            job.buyer_refunded_sats = job.total_escrow_sats

            # 3. 100% Cheater Bond Slash -> Challenger Bounty + Committee Fees + Burn Sink
            slash_amt = self.ledger.balance_of(f"bond:{cheater_id}")
            challenger_bounty = (slash_amt * DEFAULT_CHALLENGER_BOUNTY_BPS) // 10_000
            per_voter_fee = (slash_amt * DEFAULT_COMMITTEE_FEE_BPS) // 10_000
            total_committee_fees = per_voter_fee * len(job.committee_member_ids)
            burn_amt = slash_amt - challenger_bounty - total_committee_fees

            self.ledger.transfer(
                f"bond:{cheater_id}",
                f"wallet:{job.challenger_id}",
                challenger_bounty,
                reason=f"challenger_bounty:{job.job_id}",
            )
            for m_id in job.committee_member_ids:
                self.ledger.transfer(
                    f"bond:{cheater_id}",
                    f"wallet:{m_id}",
                    per_voter_fee,
                    reason=f"committee_fee:{job.job_id}:{m_id}",
                )
                self.peers[m_id].committee_revenue_sats += per_voter_fee

            self.ledger.transfer(
                f"bond:{cheater_id}",
                "burn:op_return",
                burn_amt,
                reason=f"slash_burn:{job.job_id}",
            )

            cheater.status = "SLASHED"
            cheater.reputation_bps = 0
            cheater.slashed_sats += slash_amt

            challenger = self.peers[job.challenger_id]
            challenger.challenger_catches += 1
            challenger.challenger_revenue_sats += challenger_bounty

            if job.job_id not in self.cheater_jobs_caught:
                self.cheater_jobs_caught.append(job.job_id)

            self.slashed_events.append(
                {
                    "tick": self.current_tick,
                    "job_id": job.job_id,
                    "slashed_peer_id": cheater_id,
                    "behavior": cheater.behavior,
                    "reason": job.slash_reason,
                    "slashed_sats": slash_amt,
                    "challenger_id": job.challenger_id,
                    "challenger_bounty_sats": challenger_bounty,
                    "committee_fees_sats": total_committee_fees,
                    "burn_sats": burn_amt,
                    "buyer_refund_sats": job.buyer_refunded_sats,
                    "committee_verdict": (job.committee_result or {}).get("verdict", ""),
                }
            )

            job.status = "SETTLED_SLASHED_CHEATER"
            job.settled_tick = self.current_tick
            job.settled_block_height = self.chain.tip.height

        elif verdict in ("GRIEF_FORFEIT_WORKER", "GRIEF_FORFEIT_VERIFIER"):
            grief_id = job.grief_peer_id
            grief_peer = self.peers[grief_id]
            comp_id = job.challenger_id

            # Unlock honest counterparty's reveal bond; forfeit griefer's locked reveal bond
            if verdict == "GRIEF_FORFEIT_WORKER":
                if job.verifier_reveal_locked:
                    self.ledger.transfer(
                        f"reveal_lock:{job.verifier_id}",
                        f"bond:{job.verifier_id}",
                        REVEAL_BOND_SATS,
                        reason=f"unlock_honest_verifier:{job.job_id}",
                    )
                    job.verifier_reveal_locked = False
                assert job.worker_reveal_locked
                comp_amt = (REVEAL_BOND_SATS * DEFAULT_GRIEF_COMP_BPS) // 10_000
                burn_amt = REVEAL_BOND_SATS - comp_amt
                self.ledger.transfer(
                    f"reveal_lock:{grief_id}",
                    f"wallet:{comp_id}",
                    comp_amt,
                    reason=f"grief_comp:{job.job_id}",
                )
                self.ledger.transfer(
                    f"reveal_lock:{grief_id}",
                    "burn:op_return",
                    burn_amt,
                    reason=f"grief_burn:{job.job_id}",
                )
                job.worker_reveal_locked = False

                # Refund Buyer 100% of job escrow!
                self.ledger.transfer(
                    f"escrow:{job.job_id}",
                    f"buyer:{job.buyer_id}",
                    job.total_escrow_sats,
                    reason=f"refund_buyer_grief:{job.job_id}",
                )
                job.buyer_refunded_sats = job.total_escrow_sats

                grief_peer.forfeited_reveal_sats += REVEAL_BOND_SATS
                grief_peer.grief_count += 1
                if self.ledger.balance_of(f"bond:{grief_id}") < MIN_ACTIVE_BOND_SATS:
                    grief_peer.status = "JAILED_UNDERBONDED"
                self.peers[comp_id].verifier_revenue_sats += comp_amt
                self.peers[comp_id].challenger_catches += 1

                if job.job_id not in self.grief_attacks_forfeited:
                    self.grief_attacks_forfeited.append(job.job_id)

                self.forfeit_events.append(
                    {
                        "tick": self.current_tick,
                        "job_id": job.job_id,
                        "grief_peer_id": grief_id,
                        "grief_role": "worker",
                        "reason": "COMMIT_WITHOUT_REVEAL_FORFEIT",
                        "forfeited_sats": REVEAL_BOND_SATS,
                        "compensated_peer_id": comp_id,
                        "compensation_sats": comp_amt,
                        "burn_sats": burn_amt,
                        "buyer_refund_sats": job.buyer_refunded_sats,
                    }
                )

                job.status = "SETTLED_GRIEF_REFUNDED"
                job.settled_tick = self.current_tick
                job.settled_block_height = self.chain.tip.height
            else:
                # Verifier griefed: unlock worker's reveal bond, forfeit griefer's reveal bond,
                # exclude griefer, and re-verify job cleanly with replacement VRF verifier!
                if job.worker_reveal_locked:
                    self.ledger.transfer(
                        f"reveal_lock:{job.worker_id}",
                        f"bond:{job.worker_id}",
                        REVEAL_BOND_SATS,
                        reason=f"unlock_honest_worker:{job.job_id}",
                    )
                    job.worker_reveal_locked = False
                assert job.verifier_reveal_locked
                comp_amt = (REVEAL_BOND_SATS * DEFAULT_GRIEF_COMP_BPS) // 10_000
                burn_amt = REVEAL_BOND_SATS - comp_amt
                self.ledger.transfer(
                    f"reveal_lock:{grief_id}",
                    f"wallet:{comp_id}",
                    comp_amt,
                    reason=f"grief_comp:{job.job_id}",
                )
                self.ledger.transfer(
                    f"reveal_lock:{grief_id}",
                    "burn:op_return",
                    burn_amt,
                    reason=f"grief_burn:{job.job_id}",
                )
                job.verifier_reveal_locked = False

                grief_peer.forfeited_reveal_sats += REVEAL_BOND_SATS
                grief_peer.grief_count += 1
                if self.ledger.balance_of(f"bond:{grief_id}") < MIN_ACTIVE_BOND_SATS:
                    grief_peer.status = "JAILED_UNDERBONDED"
                self.peers[comp_id].worker_revenue_sats += comp_amt

                if job.job_id not in self.grief_attacks_forfeited:
                    self.grief_attacks_forfeited.append(job.job_id)

                self.forfeit_events.append(
                    {
                        "tick": self.current_tick,
                        "job_id": job.job_id,
                        "grief_peer_id": grief_id,
                        "grief_role": "verifier",
                        "reason": "COMMIT_WITHOUT_REVEAL_FORFEIT",
                        "forfeited_sats": REVEAL_BOND_SATS,
                        "compensated_peer_id": comp_id,
                        "compensation_sats": comp_amt,
                        "burn_sats": burn_amt,
                        "buyer_refund_sats": 0,
                    }
                )

                job.excluded_verifiers.add(grief_id)
                job.reanchor_epoch += 1
                job.anchor_block_height = self.chain.tip.height
                job.anchor_block_hash = self.chain.tip.block_hash
                self._start_job_epoch(job, reset_worker=False)

    def _reanchor_job_after_reorg(self, job: JobState) -> None:
        """Safely roll back an orphaned-anchor job without slashing honest peers and re-anchor."""
        if job.status in ("SETTLED_MATCH", "SETTLED_SLASHED_CHEATER", "SETTLED_GRIEF_REFUNDED"):
            return
        self._unlock_job_reveal_bonds(job)
        job.reorg_reanchored_count += 1
        job.reanchor_epoch += 1
        job.anchor_block_height = self.chain.tip.height
        job.anchor_block_hash = self.chain.tip.block_hash
        if job.job_id not in self.reorg_reanchored_jobs:
            self.reorg_reanchored_jobs.append(job.job_id)
        self._start_job_epoch(job, reset_worker=False)

    def _handle_two_block_reorg(self) -> None:
        reorg_info = self.chain.execute_two_block_reorg(self.current_tick)
        orphaned = set(reorg_info["orphaned_hashes"])
        affected = [
            job
            for job in self.jobs.values()
            if job.anchor_block_hash in orphaned
            and job.status not in ("SETTLED_MATCH", "SETTLED_SLASHED_CHEATER", "SETTLED_GRIEF_REFUNDED")
        ]
        # Ensure at least one in-flight job anchored on orphaned blocks is rolled back & re-anchored
        for job in affected:
            self._reanchor_job_after_reorg(job)

    # -----------------------------------------------------------------------
    # Main Discrete-Event Loop & Per-Tick Conservation Audit
    # -----------------------------------------------------------------------

    def _all_jobs_settled(self) -> bool:
        if len(self.jobs) < self.num_jobs:
            return False
        terminal = ("SETTLED_MATCH", "SETTLED_SLASHED_CHEATER", "SETTLED_GRIEF_REFUNDED")
        return all(j.status in terminal for j in self.jobs.values())

    def _audit_tick(self, tick: int) -> None:
        drift = self.ledger.supply_drift_sats()
        self.ledger.assert_zero_drift()
        if abs(drift) > self.max_abs_supply_drift_sats:
            self.max_abs_supply_drift_sats = abs(drift)

        terminal = ("SETTLED_MATCH", "SETTLED_SLASHED_CHEATER", "SETTLED_GRIEF_REFUNDED")
        in_flight = sum(1 for j in self.jobs.values() if j.status not in terminal)
        self.tick_audits.append(
            {
                "tick": tick,
                "block_height": self.chain.tip.height,
                "total_supply_sats": self.ledger.current_supply_sats(),
                "supply_drift_sats": drift,
                "in_flight_jobs": in_flight,
                "partitioned": self.network.is_partitioned(),
            }
        )

    def run(self) -> dict[str, Any]:
        """Run full discrete-event chaos simulation to completion and return verifiable report."""
        self._schedule_scenario()
        self._audit_tick(0)

        max_safety_tick = 10 + (self.num_jobs + 20) * JOB_DISPATCH_INTERVAL_TICKS

        while self._event_q:
            next_tick = self._event_q[0][0]
            if next_tick > max_safety_tick:
                raise RuntimeError(f"Simulation exceeded safety horizon at tick {next_tick}")

            self.current_tick = next_tick

            # Process all events scheduled at `self.current_tick`
            while self._event_q and self._event_q[0][0] == self.current_tick:
                _, _, ev_type, payload = heapq.heappop(self._event_q)
                self._dispatch_event(ev_type, payload)

            # Audit exact supply conservation at the end of EVERY SINGLE TICK
            self._audit_tick(self.current_tick)

            if self._all_jobs_settled() and not self.network.is_partitioned() and not self.network.quarantined_packets:
                # Drain any leftover non-mining events if none remain for jobs
                self._event_q = [
                    ev for ev in self._event_q if ev[2] != "MINE_BLOCK"
                ]
                heapq.heapify(self._event_q)
                if not self._event_q:
                    break

        return self.build_report()

    def _dispatch_event(self, ev_type: str, payload: dict[str, Any]) -> None:
        if ev_type == "MINE_BLOCK":
            if not self._all_jobs_settled():
                self.chain.mine_next_block(self.current_tick)
                self._push_event(self.current_tick + BLOCK_INTERVAL_TICKS, "MINE_BLOCK", {})
        elif ev_type == "JOB_SUBMIT":
            self._handle_job_submit(payload)
        elif ev_type == "PARTITION_START":
            self.network.start_partition(
                partition_id=int(payload["partition_id"]),
                tick=self.current_tick,
                end_tick=int(payload["end_tick"]),
                group_a=set(payload["group_a"]),
                group_b=set(payload["group_b"]),
            )
        elif ev_type == "PARTITION_HEAL":
            released = self.network.heal_partition(self.current_tick)
            for pkt in released:
                self._push_event(pkt.due_tick, "NET_DELIVER", {"packet": pkt})
        elif ev_type == "INJECT_TWO_BLOCK_REORG":
            self._handle_two_block_reorg()
        elif ev_type == "NET_DELIVER":
            pkt: NetworkPacket = payload["packet"]
            self.network.packets_delivered += 1
            if pkt.event_type == "PEER_EXEC_AND_COMMIT":
                self._handle_peer_exec_and_commit(pkt.payload)
            elif pkt.event_type == "HUB_RECEIVE_COMMIT":
                self._handle_hub_receive_commit(pkt.payload)
            elif pkt.event_type == "PEER_PUBLISH_REVEAL":
                self._handle_peer_publish_reveal(pkt.payload)
            elif pkt.event_type == "HUB_RECEIVE_REVEAL":
                self._handle_hub_receive_reveal(pkt.payload)
        elif ev_type == "CHECK_COMMIT_DEADLINE":
            self._handle_check_commit_deadline(payload)
        elif ev_type == "CHECK_REVEAL_DEADLINE":
            self._handle_check_reveal_deadline(payload)
        elif ev_type == "TRY_FINALIZE_JOB":
            self._handle_try_finalize_job(payload)
        else:
            raise ValueError(f"Unknown simulation event type: {ev_type!r}")

    # -----------------------------------------------------------------------
    # Structured Report & Exact-Integer Economic / Security Proofs
    # -----------------------------------------------------------------------

    def build_report(self) -> dict[str, Any]:
        """Compile deterministic audit report proving every security & accounting invariant."""
        terminal = ("SETTLED_MATCH", "SETTLED_SLASHED_CHEATER", "SETTLED_GRIEF_REFUNDED")
        unresolved = [j.job_id for j in self.jobs.values() if j.status not in terminal]

        escrow_remaining = sum(v for k, v in self.ledger.buckets.items() if k.startswith("escrow:"))
        reveal_locks_remaining = sum(v for k, v in self.ledger.buckets.items() if k.startswith("reveal_lock:"))
        burn_total = self.ledger.balance_of("burn:op_return")

        # Per-model family job counts
        jobs_by_family: dict[str, int] = {fam: 0 for fam in MODEL_FAMILIES}
        for job in self.jobs.values():
            jobs_by_family[job.model_family] += 1

        # Per-peer economic & ROI table (exact integer sats & bps)
        peer_reports: list[dict[str, Any]] = []
        honest_vc_gross_sats = 0
        honest_vc_cost_sats = 0
        honest_all_peers_positive_vc_roi = True
        adversary_all_negative_net_roi = True

        for p in self.peers_list:
            vc_gross = p.verifier_revenue_sats + p.challenger_revenue_sats + p.committee_revenue_sats
            vc_cost = p.verifier_compute_cost_sats + p.challenger_compute_cost_sats + p.committee_compute_cost_sats
            vc_net = vc_gross - vc_cost - (p.slashed_sats + p.forfeited_reveal_sats if p.behavior != BEHAVIOR_MODEL_SUBSTITUTOR else 0)
            vc_roi_bps = (vc_net * 10_000) // max(1, vc_cost)

            total_gross = p.worker_revenue_sats + vc_gross
            total_cost = p.worker_compute_cost_sats + vc_cost
            total_net = total_gross - total_cost - p.slashed_sats - p.forfeited_reveal_sats

            if p.behavior == BEHAVIOR_HONEST:
                honest_vc_gross_sats += vc_gross
                honest_vc_cost_sats += vc_cost
                if vc_net <= 0:
                    honest_all_peers_positive_vc_roi = False
            else:
                if total_net >= 0:
                    adversary_all_negative_net_roi = False

            peer_reports.append(
                {
                    "peer_id": p.peer_id,
                    "primary_model": p.primary_model,
                    "supported_models": sorted(p.supported_models.keys()),
                    "behavior": p.behavior,
                    "hardware_tier": p.hardware_tier,
                    "status": p.status,
                    "reputation_bps": p.reputation_bps,
                    "initial_bond_sats": p.initial_bond_sats,
                    "final_bond_sats": self.ledger.balance_of(f"bond:{p.peer_id}"),
                    "final_wallet_sats": self.ledger.balance_of(f"wallet:{p.peer_id}"),
                    "slashed_sats": p.slashed_sats,
                    "forfeited_reveal_sats": p.forfeited_reveal_sats,
                    "worker_jobs_completed": p.worker_jobs_completed,
                    "verifier_jobs_completed": p.verifier_jobs_completed,
                    "challenger_catches": p.challenger_catches,
                    "committee_votes_cast": p.committee_votes_cast,
                    "verifier_challenger_gross_sats": vc_gross,
                    "verifier_challenger_cost_sats": vc_cost,
                    "verifier_challenger_net_roi_sats": vc_net,
                    "verifier_challenger_roi_bps": vc_roi_bps,
                    "overall_net_roi_sats": total_net,
                }
            )

        honest_vc_net_sats = honest_vc_gross_sats - honest_vc_cost_sats
        honest_vc_roi_bps = (honest_vc_net_sats * 10_000) // max(1, honest_vc_cost_sats)

        # Cheater slashing & buyer refund exact percentages (basis points)
        cheater_attempted = len(self.cheater_jobs_attempted)
        cheater_caught = len(self.cheater_jobs_caught)
        cheater_slash_rate_bps = (cheater_caught * 10_000) // max(1, cheater_attempted)

        refund_eligible_jobs = [
            self.jobs[jid]
            for jid in self.cheater_jobs_attempted
            if jid in self.jobs
        ] + [
            j for j in self.jobs.values() if j.status == "SETTLED_GRIEF_REFUNDED"
        ]
        total_refund_due = sum(j.total_escrow_sats for j in refund_eligible_jobs)
        total_refund_paid = sum(j.buyer_refunded_sats for j in refund_eligible_jobs)
        buyer_refund_rate_bps = (total_refund_paid * 10_000) // max(1, total_refund_due)

        honest_peers = [p for p in self.peers_list if p.behavior == BEHAVIOR_HONEST]
        honest_slashed_count = sum(1 for p in honest_peers if p.status != "ACTIVE" or p.slashed_sats > 0 or p.forfeited_reveal_sats > 0)

        reorg_summary = self.chain.reorg_events[0] if self.chain.reorg_events else {}

        report: dict[str, Any] = {
            "protocol_version": P4I_V2_VERSION,
            "seed": self.seed,
            "topology": {
                "total_peers": len(self.peers_list),
                "model_families": list(MODEL_FAMILIES),
                "peers_per_primary_family": {
                    fam: sum(1 for p in self.peers_list if p.primary_model == fam)
                    for fam in MODEL_FAMILIES
                },
                "honest_peer_count": len(honest_peers),
                "cheater_peer_count": sum(1 for p in self.peers_list if p.behavior == BEHAVIOR_MODEL_SUBSTITUTOR),
                "copycat_peer_count": sum(1 for p in self.peers_list if p.behavior == BEHAVIOR_LAZY_COPYCAT),
                "griefer_peer_count": sum(1 for p in self.peers_list if p.behavior == BEHAVIOR_COMMIT_WITHOUT_REVEAL),
            },
            "jobs": {
                "total_jobs": len(self.jobs),
                "settled_match": sum(1 for j in self.jobs.values() if j.status == "SETTLED_MATCH"),
                "settled_slashed_cheater": sum(1 for j in self.jobs.values() if j.status == "SETTLED_SLASHED_CHEATER"),
                "settled_grief_refunded": sum(1 for j in self.jobs.values() if j.status == "SETTLED_GRIEF_REFUNDED"),
                "unresolved_jobs": len(unresolved),
                "jobs_by_family": jobs_by_family,
                "jobs_spanning_partitions": sum(1 for j in self.jobs.values() if j.spanned_partition),
                "cross_hardware_tie_flips_accepted": self.cross_hardware_tie_flips_accepted,
            },
            "accounting": {
                "initial_supply_sats": self.ledger.initial_supply_sats,
                "final_supply_sats": self.ledger.current_supply_sats(),
                "final_supply_drift_sats": self.ledger.supply_drift_sats(),
                "max_abs_supply_drift_sats": self.max_abs_supply_drift_sats,
                "ticks_audited": len(self.tick_audits),
                "zero_drift_every_tick": all(t["supply_drift_sats"] == 0 for t in self.tick_audits),
                "min_bucket_balance_sats": self.ledger.min_balance_sats(),
                "escrow_remaining_sats": escrow_remaining,
                "reveal_locks_remaining_sats": reveal_locks_remaining,
                "total_burned_sats": burn_total,
                "ledger_transfers": self.ledger.transfer_count,
            },
            "fault_injections": {
                "partitions_injected": self.network.partitions_started,
                "partitions_healed": self.network.partitions_healed,
                "packets_sent": self.network.packets_sent,
                "packets_delivered": self.network.packets_delivered,
                "packets_delayed_during_partitions": self.network.packets_delayed_by_partition,
                "packets_healed_from_partitions": self.network.packets_healed_from_partition,
                "partition_history": self.network.partition_history,
                "reorgs_injected": len(self.chain.reorg_events),
                "reorg_depth_blocks": int(reorg_summary.get("reorg_depth_blocks", 0)),
                "orphaned_block_hashes": list(reorg_summary.get("orphaned_hashes", [])),
                "reorg_reanchored_jobs": list(self.reorg_reanchored_jobs),
                "reorg_details": reorg_summary,
                "cheaters_attempted": cheater_attempted,
                "cheaters_slashed": cheater_caught,
                "cheater_slash_rate_bps": cheater_slash_rate_bps,
                "buyer_refund_due_sats": total_refund_due,
                "buyer_refund_paid_sats": total_refund_paid,
                "buyer_refund_rate_bps": buyer_refund_rate_bps,
                "copycat_attacks_attempted": len(self.copycat_attacks_attempted),
                "copycat_attacks_caught": len(self.copycat_attacks_caught),
                "grief_attacks_attempted": len(self.grief_attacks_attempted),
                "grief_attacks_forfeited": len(self.grief_attacks_forfeited),
            },
            "security_invariants": {
                "supply_drift_zero_every_tick": self.max_abs_supply_drift_sats == 0 and self.ledger.supply_drift_sats() == 0,
                "cheater_slashing_100pct": cheater_attempted == 3 and cheater_slash_rate_bps == 10_000,
                "buyer_refund_100pct": total_refund_due > 0 and buyer_refund_rate_bps == 10_000,
                "copycat_caught_and_slashed": len(self.copycat_attacks_caught) >= 1 and self.peers["peer-11"].status == "SLASHED",
                "griefer_reveal_bond_forfeited": len(self.grief_attacks_forfeited) >= 1 and self.peers["peer-12"].forfeited_reveal_sats >= REVEAL_BOND_SATS,
                "honest_peers_false_slashes": honest_slashed_count + self.false_slashes_honest_peers,
                "false_slashes_during_partitions": self.false_slashes_during_partitions,
                "false_slashes_from_reorg": self.false_slashes_from_reorg,
                "honest_verifier_challenger_gross_sats": honest_vc_gross_sats,
                "honest_verifier_challenger_cost_sats": honest_vc_cost_sats,
                "honest_verifier_challenger_net_roi_sats": honest_vc_net_sats,
                "honest_verifier_challenger_roi_bps": honest_vc_roi_bps,
                "honest_verifier_challenger_positive_roi": honest_vc_net_sats > 0 and honest_all_peers_positive_vc_roi,
                "adversaries_all_negative_net_roi": adversary_all_negative_net_roi,
                "all_invariants_passed": False,
            },
            "slashed_events": self.slashed_events,
            "forfeit_events": self.forfeit_events,
            "peers": peer_reports,
            "chain_tip": {
                "height": self.chain.tip.height,
                "block_hash": self.chain.tip.block_hash,
                "orphaned_blocks_total": len(self.chain.orphaned_blocks),
            },
        }

        inv = report["security_invariants"]
        inv["all_invariants_passed"] = bool(
            inv["supply_drift_zero_every_tick"]
            and inv["cheater_slashing_100pct"]
            and inv["buyer_refund_100pct"]
            and inv["copycat_caught_and_slashed"]
            and inv["griefer_reveal_bond_forfeited"]
            and inv["honest_peers_false_slashes"] == 0
            and inv["honest_verifier_challenger_positive_roi"]
            and inv["adversaries_all_negative_net_roi"]
            and report["jobs"]["unresolved_jobs"] == 0
            and report["fault_injections"]["partitions_injected"] == 2
            and report["fault_injections"]["partitions_healed"] == 2
            and report["fault_injections"]["packets_delayed_during_partitions"] > 0
            and report["fault_injections"]["packets_healed_from_partitions"]
            == report["fault_injections"]["packets_delayed_during_partitions"]
            and all(
                p["healed"] and p["packets_quarantined"] > 0
                for p in report["fault_injections"]["partition_history"]
            )
            and report["fault_injections"]["reorgs_injected"] == 1
            and report["fault_injections"]["reorg_depth_blocks"] == 2
            and len(report["fault_injections"]["reorg_reanchored_jobs"]) >= 1
        )

        report["transcript_sha256"] = sha256_hex(b"p4i/v2/chaos-report|" + canonical_json_bytes(report))
        return report


def run_chaos_simulation(*, seed: int = DEFAULT_SEED, num_jobs: int = DEFAULT_NUM_JOBS) -> dict[str, Any]:
    """Convenience entry point to execute a seeded full-stack `p4i/v2` chaos run."""
    sim = P4IChaosSimulator(seed=seed, num_jobs=num_jobs)
    return sim.run()


def _format_human_summary(report: dict[str, Any]) -> str:
    acc = report["accounting"]
    flt = report["fault_injections"]
    inv = report["security_invariants"]
    jobs = report["jobs"]
    lines = [
        f"p4i/v2 Chaos Simulator (seed={report['seed']}, peers={report['topology']['total_peers']}, jobs={jobs['total_jobs']})",
        f"  Families       : {', '.join(report['topology']['model_families'])}",
        f"  Jobs settled   : {jobs['settled_match']} MATCH | {jobs['settled_slashed_cheater']} SLASHED | {jobs['settled_grief_refunded']} GRIEF_REFUNDED | {jobs['unresolved_jobs']} unresolved",
        f"  Supply drift   : max_abs={acc['max_abs_supply_drift_sats']} sats across {acc['ticks_audited']} audited ticks ({acc['ledger_transfers']} transfers)",
        f"  Partitions     : {flt['partitions_injected']}/{flt['partitions_healed']} healed ({flt['packets_delayed_during_partitions']} packets delayed -> {flt['packets_healed_from_partitions']} delivered)",
        f"  Chain reorg    : {flt['reorgs_injected']} reorg of depth {flt['reorg_depth_blocks']} blocks ({len(flt['reorg_reanchored_jobs'])} jobs safely re-anchored)",
        f"  Cheaters       : {flt['cheaters_slashed']}/{flt['cheaters_attempted']} slashed ({flt['cheater_slash_rate_bps']} bps) | Buyer refund: {flt['buyer_refund_rate_bps']} bps",
        f"  Copycat/Grief  : copycat caught={flt['copycat_attacks_caught']} | griefer forfeited={flt['grief_attacks_forfeited']}",
        f"  Cross-HW ties  : {jobs['cross_hardware_tie_flips_accepted']} accepted via logprob_margin | Honest false slashes: {inv['honest_peers_false_slashes']}",
        f"  Honest V/C ROI : +{inv['honest_verifier_challenger_net_roi_sats']} sats ({inv['honest_verifier_challenger_roi_bps']} bps) | All adversaries negative ROI: {inv['adversaries_all_negative_net_roi']}",
        f"  All invariants : {'PASS' if inv['all_invariants_passed'] else 'FAIL'} | transcript={report['transcript_sha256'][:16]}...",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Full-Stack 12-Peer p4i/v2 Chaos, Partition & Reorg Simulator")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED, help="Deterministic RNG seed (default: 42)")
    parser.add_argument("--jobs", type=int, default=DEFAULT_NUM_JOBS, help="Verifiable inference jobs to run (default: 50)")
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON report to stdout")
    args = parser.parse_args(argv)

    report = run_chaos_simulation(seed=args.seed, num_jobs=args.jobs)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(_format_human_summary(report))
    return 0 if report["security_invariants"]["all_invariants_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
