#!/usr/bin/env python3
"""Adversarial 10-Vector `p4i/v2` Consensus Attack & Fail-Closed Fuzzer Suite.

Pure Python standard library + NumPy + read-only imports of `pay4vwork/protocol`
(`p4i_consensus_v2`, `pay4vwork_network`) and `ethos-merge/lean-guard-bridge`
(`lean_conservation_guard`). ZERO `hashlib`, ZERO `hmac`, ZERO `secrets`, ZERO
`urllib.request` — all SHA-256 digests, BIP-340 Schnorr signatures, QWork/1
stamps, and Bech32m Taproot addresses execute strictly inside the baked
`model-qwencoin-circuits.safetensors` weight tensors (`140d1f59...a4da`).

Systematically attacks and verifies fail-closed rejection across 10 distinct
adversarial vectors (plus an honest positive control):
  1. Self-verification (`verifier == worker`)
  2. Forged or mismatched `model_weights_sha256`
  3. Silent `chat_template_sha256` swap
  4. Context truncation attack (header mismatch + silent prefill truncation)
  5. Lazy copycat verifier (copying output without sealing commit first)
  6. Commit-without-reveal griefing (reveal-bond forfeiture)
  7. Replay attack (`409` Conflict across `p4i/v2`, `x402-qwc`, `x402-qwork`,
     `zkapi`, and wallet challenges)
  8. Sub-satoshi / conservation drift injection (`float`/`bool`, +1/-1 drift,
     overdraft, all-strictly-positive closed-system violation)
  9. Forged BIP-340 Schnorr signature (zeros, bit-flips, cross-key, payload
     tamper, out-of-range scalars, domain mismatch, plus `--ablate=round`)
  10. 2-peer Worker + Attester collusion caught by 1 honest open challenger
      via `p4i_dispute_step` single-token bisection and VRF tie-breaker
      supermajority (`3 * agree >= 2 * total`), dual-slashing both colluders,
      refunding the buyer 100%, and maintaining `supply_drift == 0`.

Honesty & Verification Scope Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return.
  Valid signatures do not prove distinct human operators; public addresses do
  not prove real-world identity. A valid QWork hash proves the work-function
  output, not which GPU ran chat. This suite verifies fail-closed protocol
  invariants locally and does not claim remote hardware or TEE attestation.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import sys
import time
from typing import Any


# ---------------------------------------------------------------------------
# Portable Read-Only Protocol Discovery (ZERO hardcoded local paths)
# ---------------------------------------------------------------------------

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]


def _bootstrap_protocol_imports() -> tuple[Any, Any, Any]:
    """Import read-only `p4i_consensus_v2`, `pay4vwork_network`, and `lean_conservation_guard`."""
    candidates: list[Path] = []
    env_dir = os.environ.get("P4I_PROTOCOL_DIR", "").strip()
    if env_dir:
        candidates.append(Path(env_dir).expanduser().resolve())
    candidates.extend(
        [
            REPO_ROOT / "pay4vwork" / "protocol",
            REPO_ROOT / "ethos-merge" / "lean-guard-bridge",
            REPO_ROOT / "efficacy",
            REPO_ROOT / "aichat-fyi",
            REPO_ROOT / "wave3" / "thought-chain-auditor",
            REPO_ROOT,
        ]
    )
    for path in candidates:
        s = str(path)
        if path.is_dir() and s not in sys.path:
            sys.path.insert(0, s)

    import lean_conservation_guard as lcg  # noqa: PLC0415
    import p4i_consensus_v2 as v2  # noqa: PLC0415
    import pay4vwork_network as p4v  # noqa: PLC0415

    return v2, p4v, lcg


v2, p4v, lcg = _bootstrap_protocol_imports()


# ---------------------------------------------------------------------------
# Constants & Explicit Non-Claims
# ---------------------------------------------------------------------------

SUITE_NAME = "p4i-sybil-fuzzer"
SUITE_VERSION = "1.0.0"

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141

DEFAULT_BOND_SATS = 100_000
DEFAULT_JOB_BOUNTY_SATS = 1_000
DEFAULT_VERIFIER_BOUNTY_SATS = 250
DEFAULT_REVEAL_BOND_SATS = v2.DEFAULT_REVEAL_BOND_SATS
DEFAULT_EPS_TIE_MILLI = v2.DEFAULT_EPS_TIE_MILLI
DEFAULT_CHALLENGER_BOUNTY_BPS = v2.DEFAULT_CHALLENGER_BOUNTY_BPS

HONESTY_NON_CLAIMS: tuple[str, ...] = (
    "Experimental, unaudited open-source research software: not financial or investment advice, "
    "and no promise of price, liquidity, or return.",
    "Valid signatures do not prove distinct human operators; public addresses do not prove "
    "real-world identity. Stake-weighted slashing raises economic cost per key, not human uniqueness.",
    "A valid QWork hash proves the work-function output, not which GPU ran chat.",
    "Fail-closed consensus checks verify exact-integer accounting, hash bindings, commit-reveal "
    "ordering, and BIP-340 signatures locally; they do not claim remote hardware/TEE attestation.",
)


# ---------------------------------------------------------------------------
# Pure-Integer Deterministic SplitMix64 PRNG (ZERO hashlib / secrets / random)
# ---------------------------------------------------------------------------

class DeterministicPRNG:
    """Reproducible 64-bit SplitMix64 integer PRNG for adversarial mutation fuzzing."""

    def __init__(self, seed: int = 1337) -> None:
        self._state = int(seed) & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def randint(self, lo: int, hi: int) -> int:
        if hi < lo:
            raise ValueError("hi must be >= lo")
        span = (hi - lo) + 1
        return lo + (self.next_u64() % span)

    def hex_bytes(self, nbytes: int) -> str:
        out = bytearray()
        while len(out) < nbytes:
            out.extend(self.next_u64().to_bytes(8, "big"))
        return bytes(out[:nbytes]).hex()


# ---------------------------------------------------------------------------
# Structured Data Models
# ---------------------------------------------------------------------------

@dataclass
class PeerNode:
    peer_id: str
    seckey: bytes
    pubkey_hex: str
    bond_address: str
    bond_sats: int
    model_weights_sha256: str
    chat_template_sha256: str
    status: str = "ACTIVE"

    def candidate_dict(self) -> dict[str, Any]:
        return {
            "peer_id": self.peer_id,
            "pubkey_hex": self.pubkey_hex,
            "bond_sats": self.bond_sats,
            "model_weights_sha256": self.model_weights_sha256,
            "chat_template_sha256": self.chat_template_sha256,
            "status": self.status,
        }


class GateRejection(Exception):
    """Fail-closed `p4i/v2` consensus rejection with machine-readable code & HTTP status."""

    def __init__(
        self,
        code: str,
        message: str,
        *,
        status: int = 400,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(f"[{status} {code}] {message}")
        self.code = code
        self.status = status
        self.message = message
        self.details = dict(details or {})


@dataclass
class AttackVectorResult:
    vector_num: int
    vector_id: str
    name: str
    attack_surface: str
    rejected_fail_closed: bool
    rejection_codes: list[str]
    http_status: int
    slashed_peers: list[str]
    slashed_bond_sats: int
    buyer_refund_sats: int
    challenger_bounty_sats: int
    slash_burn_sats: int
    supply_drift: int
    mutations_tested: int
    mutations_rejected: int
    subchecks: dict[str, bool] = field(default_factory=dict)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vector_num": self.vector_num,
            "vector_id": self.vector_id,
            "name": self.name,
            "attack_surface": self.attack_surface,
            "rejected_fail_closed": self.rejected_fail_closed,
            "rejection_codes": list(self.rejection_codes),
            "http_status": self.http_status,
            "slashed_peers": list(self.slashed_peers),
            "slashed_bond_sats": self.slashed_bond_sats,
            "buyer_refund_sats": self.buyer_refund_sats,
            "challenger_bounty_sats": self.challenger_bounty_sats,
            "slash_burn_sats": self.slash_burn_sats,
            "supply_drift": self.supply_drift,
            "mutations_tested": self.mutations_tested,
            "mutations_rejected": self.mutations_rejected,
            "subchecks": dict(self.subchecks),
            "details": dict(self.details),
        }


@dataclass
class FuzzerReport:
    suite_name: str
    suite_version: str
    protocol_version: str
    seed: int
    trials_per_vector: int
    shard_sha256: str
    shard_tensors: int
    hashlib_loaded: bool
    positive_control_passed: bool
    vectors_total: int
    vectors_rejected: int
    all_fail_closed: bool
    total_mutations_tested: int
    total_mutations_rejected: int
    final_supply_drift: int
    elapsed_ms: int
    honesty_non_claims: list[str]
    positive_control: dict[str, Any]
    vectors: list[AttackVectorResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "suite_name": self.suite_name,
            "suite_version": self.suite_version,
            "protocol_version": self.protocol_version,
            "seed": self.seed,
            "trials_per_vector": self.trials_per_vector,
            "shard_sha256": self.shard_sha256,
            "shard_tensors": self.shard_tensors,
            "hashlib_loaded": self.hashlib_loaded,
            "positive_control_passed": self.positive_control_passed,
            "vectors_total": self.vectors_total,
            "vectors_rejected": self.vectors_rejected,
            "all_fail_closed": self.all_fail_closed,
            "total_mutations_tested": self.total_mutations_tested,
            "total_mutations_rejected": self.total_mutations_rejected,
            "final_supply_drift": self.final_supply_drift,
            "elapsed_ms": self.elapsed_ms,
            "honesty_non_claims": list(self.honesty_non_claims),
            "positive_control": dict(self.positive_control),
            "vectors": [vec.to_dict() for vec in self.vectors],
        }


# ---------------------------------------------------------------------------
# Fail-Closed `p4i/v2` Stateful Consensus Verifier Gate
# ---------------------------------------------------------------------------

class P4IV2ConsensusGate:
    """Fail-closed `p4i/v2` state machine backed by real `p4i_consensus_v2` & `ExactZeroSumLedger`."""

    def __init__(self, engine: Any) -> None:
        self.engine = engine
        self.ledger = p4v.ExactZeroSumLedger()
        self.peers_by_id: dict[str, PeerNode] = {}
        self.peers_by_pub: dict[str, PeerNode] = {}
        self.jobs: dict[str, dict[str, Any]] = {}
        self.seen_envelope_ids: set[str] = set()
        self.seen_commit_hashes: set[str] = set()
        self.seen_job_ids: set[str] = set()
        self.slash_log: list[dict[str, Any]] = []
        self.settle_log: list[dict[str, Any]] = []

    def register_peer(self, peer: PeerNode) -> None:
        bond = v2.require_exact_int(peer.bond_sats, "bond_sats", minimum=p4v.MIN_WORKER_BOND_SATS)
        bech = self.engine.verify_bech32_weights(peer.bond_address)
        if not bech.get("valid"):
            raise GateRejection("INVALID_BOND_ADDRESS", f"Bech32m weight check failed: {bech}", status=400)
        if peer.peer_id in self.peers_by_id or peer.pubkey_hex in self.peers_by_pub:
            raise GateRejection("PEER_ALREADY_REGISTERED", f"Duplicate peer {peer.peer_id}", status=409)
        self.peers_by_id[peer.peer_id] = peer
        self.peers_by_pub[peer.pubkey_hex] = peer
        self.ledger.record_inflow(f"bond:{peer.peer_id}", bond, reason=f"register:{peer.peer_id}")

    def fund_buyer(self, buyer_id: str, amount_sats: int) -> dict[str, Any]:
        amt = v2.require_exact_int(amount_sats, "amount_sats", minimum=0)
        return self.ledger.record_inflow(f"buyer:{buyer_id}", amt, reason=f"fund:{buyer_id}")

    def _verify_sig_and_replay(
        self,
        envelope: dict[str, Any],
        *,
        expected_pubkey_hex: str,
        consume_replay: bool = True,
    ) -> str:
        env_id = str(envelope.get("envelope_id") or "").strip().lower()
        if len(env_id) == 64 and env_id in self.seen_envelope_ids:
            raise GateRejection(
                "ENVELOPE_REPLAY_REJECTED",
                f"Duplicate p4i/v2 envelope_id {env_id[:16]}... rejected",
                status=409,
                details={"envelope_id": env_id, "op": envelope.get("op")},
            )
        ok, reason = v2.verify_p4i_v2_envelope(
            self.engine,
            envelope,
            expected_pubkey_hex=expected_pubkey_hex,
        )
        if not ok:
            status = 401 if reason in ("invalid_bip340_signature", "missing_sig_bip340", "malformed_hex") else 400
            raise GateRejection(reason.upper(), f"Envelope verification failed: {reason}", status=status)
        if consume_replay:
            self.seen_envelope_ids.add(env_id)
        return env_id

    def admit_job(self, job_env: dict[str, Any], *, buyer_id: str) -> dict[str, Any]:
        if job_env.get("op") != "job":
            raise GateRejection("EXPECTED_JOB_OP", "Expected op='job'", status=400)
        buyer_pub = str(job_env.get("buyer_pubkey") or "").strip().lower()
        self._verify_sig_and_replay(job_env, expected_pubkey_hex=buyer_pub, consume_replay=False)

        job_id = str(job_env.get("job_id") or "")
        if not job_id or job_id in self.seen_job_ids:
            raise GateRejection("JOB_REPLAY_REJECTED", f"job_id {job_id!r} already exists", status=409)

        # Recompute canonical full-context digest strictly in weights
        recomputed_ctx = v2.compute_p4i_v2_context_sha256(
            self.engine,
            list(job_env.get("context_messages") or []),
            job_env.get("decoding_spec"),
            anchor_block_height=job_env.get("anchor_block_height", 0),
            anchor_block_hash=str(job_env.get("anchor_block_hash") or ""),
        )
        if recomputed_ctx != str(job_env.get("context_sha256") or "").lower():
            raise GateRejection(
                "CONTEXT_SHA256_MISMATCH",
                "Job context_sha256 does not match full context_messages + decoding_spec + anchor",
                status=400,
                details={"claimed": job_env.get("context_sha256"), "expected": recomputed_ctx},
            )

        bounty = v2.require_exact_int(job_env.get("bounty_sats"), "bounty_sats", minimum=0)
        v_bounty = v2.require_exact_int(job_env.get("verifier_bounty_sats"), "verifier_bounty_sats", minimum=0)
        min_v = v2.require_exact_int(job_env.get("min_reexec_verifiers", 1), "min_reexec_verifiers", minimum=1)
        escrow_total = bounty + (v_bounty * min_v)

        self.ledger.apply_closed_transition(
            debits={f"buyer:{buyer_id}": escrow_total},
            credits={f"escrow:{job_id}": escrow_total},
            burn_sats=0,
            reason=f"lock_escrow:{job_id}",
            category="escrow_lock",
        )

        self.seen_envelope_ids.add(str(job_env["envelope_id"]).lower())
        self.seen_job_ids.add(job_id)
        rec = {
            "job": dict(job_env),
            "buyer_id": buyer_id,
            "escrow_total_sats": escrow_total,
            "state": "COMMIT_PHASE",
            "commits": [],
            "commits_by_pub": {},
            "reveals": [],
            "reveals_by_pub": {},
            "reexecs": [],
            "worker_pubkey": "",
            "worker_peer_id": "",
            "worker_reveal": None,
            "reveal_bonds_locked": {},
        }
        self.jobs[job_id] = rec
        return rec

    def admit_commit(self, commit_env: dict[str, Any]) -> dict[str, Any]:
        if commit_env.get("op") != "commit":
            raise GateRejection("EXPECTED_COMMIT_OP", "Expected op='commit'", status=400)
        pub = str(commit_env.get("pubkey_hex") or "").strip().lower()
        self._verify_sig_and_replay(commit_env, expected_pubkey_hex=pub, consume_replay=False)

        job_id = str(commit_env.get("job_id") or "")
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)
        if st["state"] not in ("COMMIT_PHASE",):
            raise GateRejection(
                "COPYCAT_PHASE_ORDER_VIOLATION",
                f"Cannot submit commit once job {job_id!r} entered {st['state']}",
                status=400,
            )
        if st["reveals"]:
            raise GateRejection(
                "COPYCAT_PHASE_ORDER_VIOLATION",
                "Cannot seal commit after any participant reveal has already opened",
                status=400,
            )

        peer = self.peers_by_pub.get(pub)
        if peer is None or peer.status != "ACTIVE":
            raise GateRejection("PEER_NOT_ACTIVE", f"Peer pubkey {pub[:12]}... not registered/active", status=403)

        job = st["job"]
        role = str(commit_env.get("role") or "")
        c_weights = str(commit_env.get("model_weights_sha256") or "").strip().lower()
        c_tmpl = str(commit_env.get("chat_template_sha256") or "").strip().lower()
        req_w = str(job["model_weights_sha256"]).lower()
        req_t = str(job["chat_template_sha256"]).lower()

        if role == "worker":
            if c_weights != req_w or peer.model_weights_sha256.lower() != req_w:
                raise GateRejection("WORKER_WEIGHTS_MISMATCH", "Worker model_weights_sha256 mismatch", status=400)
            if c_tmpl != req_t or peer.chat_template_sha256.lower() != req_t:
                raise GateRejection("CHAT_TEMPLATE_MISMATCH", "Worker chat_template_sha256 mismatch", status=400)
            if st["worker_pubkey"] and st["worker_pubkey"] != pub:
                raise GateRejection("WORKER_ALREADY_COMMITTED", "Job already has a committed worker", status=409)
        elif role == "verifier":
            worker_pub = st["worker_pubkey"]
            if worker_pub:
                ok_el, el_reason = v2.validate_peer_eligibility_v2(
                    worker_pubkey=worker_pub,
                    required_weights_sha256=req_w,
                    required_template_sha256=req_t,
                    verifier_pubkey=pub,
                    verifier_model_weights_sha256=c_weights,
                    verifier_chat_template_sha256=c_tmpl,
                )
                if not ok_el:
                    status = 403 if el_reason == "SELF_VERIFICATION_FORBIDDEN" else 400
                    raise GateRejection(el_reason, f"Verifier commit rejected: {el_reason}", status=status)
            if peer.model_weights_sha256.lower() != req_w or c_weights != req_w:
                raise GateRejection("VERIFIER_WEIGHTS_MISMATCH", "Verifier model_weights_sha256 mismatch", status=400)
            if peer.chat_template_sha256.lower() != req_t or c_tmpl != req_t:
                raise GateRejection("VERIFIER_TEMPLATE_MISMATCH", "Verifier chat_template_sha256 mismatch", status=400)
        else:
            raise GateRejection("UNSUPPORTED_COMMIT_ROLE", f"Unsupported role {role!r}", status=400)

        c_hash = str(commit_env.get("commit_hash") or "").lower()
        if c_hash in self.seen_commit_hashes:
            raise GateRejection("COMMIT_REPLAY_REJECTED", "Duplicate commit_hash rejected", status=409)

        rbond = v2.require_exact_int(commit_env.get("reveal_bond_sats", 0), "reveal_bond_sats", minimum=0)
        if rbond > 0:
            self.ledger.apply_closed_transition(
                debits={f"bond:{peer.peer_id}": rbond},
                credits={f"reveal_escrow:{job_id}:{peer.peer_id}": rbond},
                burn_sats=0,
                reason=f"lock_reveal_bond:{job_id}:{peer.peer_id}",
                category="reveal_bond_lock",
            )

        self.seen_envelope_ids.add(str(commit_env["envelope_id"]).lower())
        self.seen_commit_hashes.add(c_hash)
        st["commits"].append(dict(commit_env))
        st["commits_by_pub"][pub] = dict(commit_env)
        st["reveal_bonds_locked"][pub] = rbond
        if role == "worker":
            st["worker_pubkey"] = pub
            st["worker_peer_id"] = peer.peer_id
        return dict(commit_env)

    def admit_reveal(
        self,
        reveal_env: dict[str, Any],
        *,
        claimed_context_sha256: str | None = None,
    ) -> dict[str, Any]:
        if reveal_env.get("op") != "reveal":
            raise GateRejection("EXPECTED_REVEAL_OP", "Expected op='reveal'", status=400)
        env_id = str(reveal_env.get("envelope_id") or "").strip().lower()
        if len(env_id) == 64 and env_id in self.seen_envelope_ids:
            raise GateRejection(
                "ENVELOPE_REPLAY_REJECTED",
                f"Duplicate p4i/v2 reveal envelope_id {env_id[:16]}... rejected",
                status=409,
            )

        pub = str(reveal_env.get("pubkey_hex") or "").strip().lower()
        job_id = str(reveal_env.get("job_id") or "")
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)

        commit_env = st["commits_by_pub"].get(pub)
        if commit_env is None:
            raise GateRejection(
                "MISSING_SEALED_COMMIT",
                "Lazy copycat reveal rejected: participant never sealed a prior commit",
                status=400,
            )

        ok_pair, pair_reason = v2.verify_commit_reveal_pair(
            self.engine,
            commit_env,
            reveal_env,
            require_signatures=True,
        )
        if not ok_pair:
            status = 401 if "invalid_bip340_signature" in pair_reason.lower() else 400
            raise GateRejection(pair_reason, f"Commit-reveal pair failed: {pair_reason}", status=status)

        job = st["job"]
        if str(reveal_env.get("model_weights_sha256") or "").lower() != str(job["model_weights_sha256"]).lower():
            raise GateRejection("WORKER_WEIGHTS_MISMATCH", "Reveal weights hash diverges from job", status=400)
        if str(reveal_env.get("chat_template_sha256") or "").lower() != str(job["chat_template_sha256"]).lower():
            raise GateRejection("CHAT_TEMPLATE_MISMATCH", "Reveal chat_template_sha256 diverges from job", status=400)

        ctx_check = claimed_context_sha256 if claimed_context_sha256 is not None else reveal_env.get("context_sha256")
        if ctx_check is not None and str(ctx_check).strip().lower() != str(job["context_sha256"]).lower():
            raise GateRejection(
                "CONTEXT_SHA256_MISMATCH",
                "Reveal context_sha256 diverges from full job context (possible context truncation)",
                status=400,
            )

        peer = self.peers_by_pub[pub]
        rbond = int(st["reveal_bonds_locked"].get(pub, 0))
        if rbond > 0:
            self.ledger.apply_closed_transition(
                debits={f"reveal_escrow:{job_id}:{peer.peer_id}": rbond},
                credits={f"bond:{peer.peer_id}": rbond},
                burn_sats=0,
                reason=f"return_reveal_bond:{job_id}:{peer.peer_id}",
                category="reveal_bond_return",
            )
            st["reveal_bonds_locked"][pub] = 0

        self.seen_envelope_ids.add(str(reveal_env["envelope_id"]).lower())
        st["state"] = "REVEAL_PHASE"
        st["reveals"].append(dict(reveal_env))
        st["reveals_by_pub"][pub] = dict(reveal_env)
        if str(commit_env.get("role")) == "worker":
            st["worker_reveal"] = dict(reveal_env)
        return dict(reveal_env)

    def forfeit_unrevealed_commits(self, job_id: str, settler: PeerNode) -> dict[str, Any]:
        """Slash reveal bonds of any peer that published `commit` but withheld `reveal`."""
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)

        order_ok, order_reason = v2.enforce_sealed_commit_order(st["commits"], st["reveals"])
        if order_ok:
            raise GateRejection("NO_UNREVEALED_COMMITS", "All sealed commits have valid reveals", status=400)

        slashed_ids: list[str] = []
        slashed_pubs: list[str] = []
        total_forfeited = 0
        debits: dict[str, int] = {}
        credits: dict[str, int] = {}

        for c in st["commits"]:
            c_pub = str(c["pubkey_hex"]).lower()
            if c_pub in st["reveals_by_pub"]:
                continue
            ok_pair, pair_reason = v2.verify_commit_reveal_pair(self.engine, c, None, require_signatures=True)
            assert not ok_pair and pair_reason == "COMMIT_WITHOUT_REVEAL_FORFEIT"
            peer = self.peers_by_pub[c_pub]
            rbond = int(st["reveal_bonds_locked"].get(c_pub, 0))
            if rbond > 0:
                debits[f"reveal_escrow:{job_id}:{peer.peer_id}"] = rbond
                total_forfeited += rbond
                st["reveal_bonds_locked"][c_pub] = 0
            slashed_ids.append(peer.peer_id)
            slashed_pubs.append(c_pub)

        buyer_refund = 0
        if st["worker_pubkey"] in slashed_pubs and st["escrow_total_sats"] > 0:
            buyer_refund = st["escrow_total_sats"]
            debits[f"escrow:{job_id}"] = buyer_refund
            credits[f"buyer:{st['buyer_id']}"] = buyer_refund
            st["escrow_total_sats"] = 0

        if debits:
            self.ledger.apply_closed_transition(
                debits=debits,
                credits=credits,
                burn_sats=total_forfeited,
                reason=f"forfeit_unrevealed:{job_id}",
                category="bond_slash",
            )

        slash_env = v2.make_p4i_v2_slash(
            self.engine,
            job_id=job_id,
            claim_id=f"unrevealed-{job_id}",
            slashed_peer_ids=slashed_ids,
            slashed_pubkeys=slashed_pubs,
            reason_codes=[order_reason],
            slashed_bond_sats=total_forfeited,
            buyer_refund_sats=buyer_refund,
            challenger_bounty_sats=0,
            slash_burn_sats=total_forfeited,
            settler_pubkey=settler.pubkey_hex,
            settler_seckey=settler.seckey,
        )
        st["state"] = "FORFEITED_GRIEFER"
        self.slash_log.append(slash_env)
        snap = self.ledger.snapshot()
        return {
            "reason": order_reason,
            "slashed_peers": slashed_ids,
            "slashed_bond_sats": total_forfeited,
            "buyer_refund_sats": buyer_refund,
            "slash_burn_sats": total_forfeited,
            "slash_envelope": slash_env,
            "supply_drift": snap["supply_drift"],
        }

    def admit_reexec(self, reexec_env: dict[str, Any]) -> dict[str, Any]:
        if reexec_env.get("op") != "reexec":
            raise GateRejection("EXPECTED_REEXEC_OP", "Expected op='reexec'", status=400)
        v_pub = str(reexec_env.get("verifier_pubkey") or "").strip().lower()
        self._verify_sig_and_replay(reexec_env, expected_pubkey_hex=v_pub, consume_replay=False)

        job_id = str(reexec_env.get("job_id") or "")
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)
        if st["worker_reveal"] is None:
            raise GateRejection("MISSING_WORKER_REVEAL", "Worker reveal missing", status=400)

        job = st["job"]
        ok_el, el_reason = v2.validate_peer_eligibility_v2(
            worker_pubkey=st["worker_pubkey"],
            required_weights_sha256=str(job["model_weights_sha256"]),
            required_template_sha256=str(job["chat_template_sha256"]),
            verifier_pubkey=v_pub,
            verifier_model_weights_sha256=str(reexec_env.get("model_weights_sha256") or ""),
            verifier_chat_template_sha256=str(reexec_env.get("chat_template_sha256") or ""),
        )
        if not ok_el:
            status = 403 if el_reason == "SELF_VERIFICATION_FORBIDDEN" else 400
            raise GateRejection(el_reason, f"Re-execution eligibility failed: {el_reason}", status=status)

        order_ok, order_reason = v2.enforce_sealed_commit_order(st["commits"], st["reveals"])
        if not order_ok:
            raise GateRejection(order_reason, f"Sealed commit-reveal order violated: {order_reason}", status=400)

        v_commit = st["commits_by_pub"].get(v_pub)
        v_reveal = st["reveals_by_pub"].get(v_pub)
        if v_commit is None or v_reveal is None:
            raise GateRejection(
                "MISSING_SEALED_COMMIT",
                "Verifier must complete sealed commit + reveal before submitting reexec",
                status=400,
            )
        if str(reexec_env.get("verifier_commit_id") or "").lower() != str(v_commit["envelope_id"]).lower():
            raise GateRejection("VERIFIER_COMMIT_ID_MISMATCH", "reexec commit ID mismatch", status=400)
        if str(reexec_env.get("verifier_reveal_id") or "").lower() != str(v_reveal["envelope_id"]).lower():
            raise GateRejection("VERIFIER_REVEAL_ID_MISMATCH", "reexec reveal ID mismatch", status=400)

        self.seen_envelope_ids.add(str(reexec_env["envelope_id"]).lower())
        st["reexecs"].append(dict(reexec_env))
        st["state"] = "PENDING_CHALLENGER_WINDOW" if reexec_env.get("verdict") == "MATCH" else "DISPUTE_REQUIRED"
        return dict(reexec_env)

    def settle_honest_job(self, job_id: str, settler: PeerNode) -> dict[str, Any]:
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)
        if st["state"] != "PENDING_CHALLENGER_WINDOW":
            raise GateRejection("JOB_NOT_READY_FOR_SETTLE", f"Invalid state {st['state']}", status=400)

        job = st["job"]
        bounty = int(job["bounty_sats"])
        v_bounty = int(job["verifier_bounty_sats"])
        matched_verifiers = [r for r in st["reexecs"] if r.get("verdict") == "MATCH"]
        if len(matched_verifiers) < int(job["min_reexec_verifiers"]):
            raise GateRejection("INSUFFICIENT_VERIFIERS", "Not enough verified MATCH reexecs", status=400)

        v_peer = self.peers_by_pub[str(matched_verifiers[0]["verifier_pubkey"]).lower()]
        w_peer = self.peers_by_pub[st["worker_pubkey"]]
        escrow_in = st["escrow_total_sats"]
        payout_total = bounty + v_bounty
        if payout_total != escrow_in:
            raise GateRejection("ESCROW_ACCOUNTING_MISMATCH", "Escrow payout mismatch", status=500)

        self.ledger.apply_closed_transition(
            debits={f"escrow:{job_id}": escrow_in},
            credits={
                f"payout:{w_peer.peer_id}": bounty,
                f"payout:{v_peer.peer_id}": v_bounty,
            },
            burn_sats=0,
            reason=f"settle_honest:{job_id}",
            category="worker_payout",
        )
        st["escrow_total_sats"] = 0
        st["state"] = "CONSENSUS_VERIFIED_SETTLED"
        snap = self.ledger.snapshot()
        accounting = {
            "escrow_in": escrow_in,
            "worker_payout": bounty,
            "verifier_payout": v_bounty,
            "buyer_refund": 0,
            "slash_burn": 0,
            "supply_drift": snap["supply_drift"],
        }
        settle_env = v2.make_p4i_v2_settle(
            self.engine,
            job_id=job_id,
            claim_id=str(st["worker_reveal"]["claim_id"]),
            verdict="CONSENSUS_VERIFIED_SETTLED",
            accounting=accounting,
            settler_pubkey=settler.pubkey_hex,
            settler_seckey=settler.seckey,
        )
        self.settle_log.append(settle_env)
        return {"verdict": "CONSENSUS_VERIFIED_SETTLED", "accounting": accounting, "settle_envelope": settle_env}

    def resolve_open_challenge(
        self,
        job_id: str,
        dispute_step: dict[str, Any],
        committee_votes: list[dict[str, Any]],
        settler: PeerNode,
        *,
        reason_codes: list[str] | None = None,
    ) -> dict[str, Any]:
        """Adjudicate open `p4i_dispute_step` with VRF tie-breaker committee and dual-slash colluders."""
        st = self.jobs.get(job_id)
        if st is None:
            raise GateRejection("UNKNOWN_JOB", f"Unknown job_id {job_id!r}", status=404)
        if st["state"] not in ("PENDING_CHALLENGER_WINDOW", "DISPUTE_REQUIRED"):
            raise GateRejection("INVALID_DISPUTE_STATE", f"Cannot challenge job in state {st['state']}", status=400)

        ch_pub = str(dispute_step.get("challenger_pubkey") or "").strip().lower()
        self._verify_sig_and_replay(dispute_step, expected_pubkey_hex=ch_pub, consume_replay=False)

        job = st["job"]
        ok_el, el_reason = v2.validate_peer_eligibility_v2(
            worker_pubkey=st["worker_pubkey"],
            required_weights_sha256=str(job["model_weights_sha256"]),
            required_template_sha256=str(job["chat_template_sha256"]),
            verifier_pubkey=ch_pub,
            verifier_model_weights_sha256=str(dispute_step.get("model_weights_sha256") or ""),
            verifier_chat_template_sha256=str(dispute_step.get("chat_template_sha256") or ""),
        )
        if not ok_el:
            status = 403 if el_reason == "SELF_VERIFICATION_FORBIDDEN" else 400
            raise GateRejection(el_reason, f"Challenger eligibility failed: {el_reason}", status=status)

        ch_peer = self.peers_by_pub.get(ch_pub)
        if ch_peer is None or ch_peer.status != "ACTIVE":
            raise GateRejection("CHALLENGER_NOT_ACTIVE", "Challenger is not an active bonded peer", status=403)

        # Ensure tie-breaker committee excludes worker, colluding verifiers, and challenger
        excluded = {st["worker_pubkey"], ch_pub}
        for rx in st["reexecs"]:
            if rx.get("verdict") == "MATCH":
                excluded.add(str(rx["verifier_pubkey"]).lower())
        seen_members: set[str] = set()
        for vote in committee_votes:
            mpub = str(vote.get("pubkey_hex") or "").strip().lower()
            if not mpub or mpub in excluded or mpub in seen_members:
                raise GateRejection("INVALID_COMMITTEE_MEMBER", "Conflicted or duplicate tie-breaker member", status=403)
            seen_members.add(mpub)

        bisection = v2.evaluate_bisection_committee(
            dispute_step=dispute_step,
            committee_votes=committee_votes,
        )
        self.seen_envelope_ids.add(str(dispute_step["envelope_id"]).lower())

        if bisection["verdict"] != "FRAUD_CONFIRMED":
            return {
                "verdict": bisection["verdict"],
                "bisection": bisection,
                "slashed_peers": [],
                "supply_drift": self.ledger.snapshot()["supply_drift"],
            }

        # Identify ALL dishonest peers: dishonest Worker + every colluding MATCH Attester
        to_slash: list[PeerNode] = [self.peers_by_pub[st["worker_pubkey"]]]
        for rx in st["reexecs"]:
            if rx.get("verdict") == "MATCH":
                vp = self.peers_by_pub[str(rx["verifier_pubkey"]).lower()]
                if vp.peer_id not in {p.peer_id for p in to_slash}:
                    to_slash.append(vp)

        debits: dict[str, int] = {}
        credits: dict[str, int] = {}
        escrow_refund = st["escrow_total_sats"]
        if escrow_refund > 0:
            debits[f"escrow:{job_id}"] = escrow_refund
            credits[f"buyer:{st['buyer_id']}"] = escrow_refund
            st["escrow_total_sats"] = 0

        slashed_total = 0
        for sp in to_slash:
            bal = self.ledger.snapshot()["balances"].get(f"bond:{sp.peer_id}", 0)
            if bal > 0:
                debits[f"bond:{sp.peer_id}"] = bal
                slashed_total += bal
            sp.status = "SLASHED"

        challenger_bounty = (slashed_total * DEFAULT_CHALLENGER_BOUNTY_BPS) // 10_000
        slash_burn = slashed_total - challenger_bounty
        if challenger_bounty > 0:
            credits[f"payout:{ch_peer.peer_id}"] = challenger_bounty

        self.ledger.apply_closed_transition(
            debits=debits,
            credits=credits,
            burn_sats=slash_burn,
            reason=f"slash_fraud:{job_id}",
            category="bond_slash",
        )
        st["state"] = "FRAUD_SLASHED_REFUNDED"
        snap = self.ledger.snapshot()

        codes = list(reason_codes or ["MODEL_SUBSTITUTION_CONFIRMED"])
        if len(to_slash) > 1 and "COLLUDING_ATTESTER_SLASHED" not in codes:
            codes.append("COLLUDING_ATTESTER_SLASHED")

        fraud_proof_hash = self.engine.sha256_full(
            b"p4i/v2/fraud-proof|" + v2.canonical_json_bytes({"dispute": dispute_step, "bisection": bisection})
        ).hex()

        slash_env = v2.make_p4i_v2_slash(
            self.engine,
            job_id=job_id,
            claim_id=str(st["worker_reveal"]["claim_id"]),
            slashed_peer_ids=[p.peer_id for p in to_slash],
            slashed_pubkeys=[p.pubkey_hex for p in to_slash],
            reason_codes=codes,
            slashed_bond_sats=slashed_total,
            buyer_refund_sats=escrow_refund,
            challenger_bounty_sats=challenger_bounty,
            slash_burn_sats=slash_burn,
            dispute_step_id=str(dispute_step["envelope_id"]),
            first_divergent_index=dispute_step.get("first_divergent_index"),
            fraud_proof_hash=fraud_proof_hash,
            settler_pubkey=settler.pubkey_hex,
            settler_seckey=settler.seckey,
        )
        accounting = {
            "escrow_in": escrow_refund,
            "slashed_bond_sats": slashed_total,
            "buyer_refund_sats": escrow_refund,
            "challenger_bounty_sats": challenger_bounty,
            "slash_burn_sats": slash_burn,
            "supply_drift": snap["supply_drift"],
        }
        settle_env = v2.make_p4i_v2_settle(
            self.engine,
            job_id=job_id,
            claim_id=str(st["worker_reveal"]["claim_id"]),
            verdict="MODEL_SUBSTITUTION_SLASHED",
            accounting=accounting,
            bisection_result=bisection,
            fraud_proof={"fraud_proof_hash": fraud_proof_hash, "dispute_step_id": dispute_step["envelope_id"]},
            settler_pubkey=settler.pubkey_hex,
            settler_seckey=settler.seckey,
        )
        self.slash_log.append(slash_env)
        self.settle_log.append(settle_env)
        return {
            "verdict": "MODEL_SUBSTITUTION_SLASHED",
            "bisection": bisection,
            "slashed_peers": [p.peer_id for p in to_slash],
            "slashed_bond_sats": slashed_total,
            "buyer_refund_sats": escrow_refund,
            "challenger_bounty_sats": challenger_bounty,
            "slash_burn_sats": slash_burn,
            "slash_envelope": slash_env,
            "settle_envelope": settle_env,
            "supply_drift": snap["supply_drift"],
        }


# ---------------------------------------------------------------------------
# 10-Vector Adversarial `p4i/v2` Consensus Attack Fuzzer
# ---------------------------------------------------------------------------

class SybilAttackFuzzer:
    """Runs positive control + 10 distinct adversarial attack vectors against `p4i/v2`."""

    def __init__(
        self,
        *,
        engine: Any | None = None,
        seed: int = 1337,
        trials_per_vector: int = 5,
    ) -> None:
        self._owns_engine = engine is None
        self.engine = engine if engine is not None else p4v.WeightCryptoEngine()
        self.seed = int(seed)
        self.trials_per_vector = max(1, int(trials_per_vector))
        self.prng = DeterministicPRNG(self.seed)

        # Canonical advertised model digests computed strictly in sha256.* weights
        self.honest_weights_sha = self.engine.sha256_full(b"p4i/v2/model/inkling-2-mini-iq4-canonical").hex()
        self.forged_weights_sha = self.engine.sha256_full(b"p4i/v2/model/cheap-substitute-0.5b").hex()
        self.honest_template_sha = self.engine.sha256_full(b"p4i/v2/template/chatml-strict-v2").hex()
        self.swapped_template_sha = self.engine.sha256_full(b"p4i/v2/template/stripped-silent-swap").hex()
        self.anchor_height = 14_420
        self.anchor_hash = self.engine.sha256_full(b"p4i/v2/anchor-block/14420").hex()
        self.tool_events = [
            {
                "tool": "sha256",
                "args": {"hex": "616263"},
                "result": {"digest": self.engine.sha256_bytes(b"abc").hex(), "in_weights": True},
            }
        ]
        self.snapshot = v2.build_pinned_snapshot(
            self.engine,
            anchor_block_height=self.anchor_height,
            anchor_block_hash=self.anchor_hash,
            tool_events=self.tool_events,
            shard_sha256=p4v.CANONICAL_SHARD_SHA256,
        )
        self.tool_root = self.snapshot["tool_transcript_merkle_root"]
        self.pogt_root = self.engine.sha256_full(b"p4i/v2/pogt/canonical-trace").hex()

        self.full_context = [
            {"role": "system", "content": "Rule 7: cite block 14420."},
            {"role": "user", "content": "Ledger ID: ALPHA-9042."},
            {"role": "assistant", "content": "Ack ALPHA-9042."},
            {"role": "user", "content": "Confirm ID and sha256(abc)."},
        ]
        self.decoding_spec = {"temperature": 0, "seed": 42, "max_tokens": 128, "top_k": 1}

        abc_short = self.engine.sha256_bytes(b"abc").hex()[:16]
        self.honest_output = f"Rule 7 block 14420 ALPHA-9042 sha256 {abc_short} ok"
        self.honest_logprobs = [-12, -18, -9, -15, -20, -11, -8, -14]
        self.cheated_output = "Rule 7 block 14420 OMEGA-0000 sha256 0000000000000000 fake"
        self.cheated_logprobs = [-12, -18, -9, -2450, -3100, -11, -2900, -2600]
        self.truncated_output = "Rule 7 block 14420 missing-id sha256 unknown truncated"
        self.truncated_logprobs = [-12, -18, -9, -1950, -2200, -11, -1800, -2100]

        # Pre-derive deterministic secp256k1 BIP-340 keypairs ONCE strictly in weights
        self._base_peers: dict[str, PeerNode] = {
            "buyer": self._make_peer("buyer", bond_sats=DEFAULT_BOND_SATS),
            "settler": self._make_peer("settler", bond_sats=DEFAULT_BOND_SATS),
            "worker_a": self._make_peer("worker-a", bond_sats=DEFAULT_BOND_SATS),
            "verifier_b": self._make_peer("verifier-b", bond_sats=DEFAULT_BOND_SATS),
            "challenger_c": self._make_peer("challenger-c", bond_sats=DEFAULT_BOND_SATS),
            "tb1": self._make_peer("tb1", bond_sats=DEFAULT_BOND_SATS),
            "tb2": self._make_peer("tb2", bond_sats=DEFAULT_BOND_SATS),
            "tb3": self._make_peer("tb3", bond_sats=DEFAULT_BOND_SATS),
            "rogue_weights": self._make_peer(
                "rogue-w",
                bond_sats=DEFAULT_BOND_SATS,
                weights_sha=self.forged_weights_sha,
            ),
            "rogue_template": self._make_peer(
                "rogue-t",
                bond_sats=DEFAULT_BOND_SATS,
                template_sha=self.swapped_template_sha,
            ),
        }

    def close(self) -> None:
        if self._owns_engine:
            self.engine.close()

    def __enter__(self) -> SybilAttackFuzzer:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def _make_peer(
        self,
        peer_id: str,
        *,
        bond_sats: int = DEFAULT_BOND_SATS,
        weights_sha: str | None = None,
        template_sha: str | None = None,
    ) -> PeerNode:
        sec, pub = p4v.keypair_from_seed(self.engine, f"sybil-fuzzer|{self.seed}|{peer_id}".encode("utf-8"))
        addr = p4v.encode_p2tr_address(pub)
        return PeerNode(
            peer_id=peer_id,
            seckey=sec,
            pubkey_hex=pub.hex(),
            bond_address=addr,
            bond_sats=bond_sats,
            model_weights_sha256=weights_sha or self.honest_weights_sha,
            chat_template_sha256=template_sha or self.honest_template_sha,
        )

    def _new_scenario_gate(self, tag: str) -> tuple[P4IV2ConsensusGate, dict[str, PeerNode]]:
        gate = P4IV2ConsensusGate(self.engine)
        peers: dict[str, PeerNode] = {}
        for key, base in self._base_peers.items():
            peers[key] = PeerNode(
                peer_id=f"{tag}-{base.peer_id}",
                seckey=base.seckey,
                pubkey_hex=base.pubkey_hex,
                bond_address=base.bond_address,
                bond_sats=base.bond_sats,
                model_weights_sha256=base.model_weights_sha256,
                chat_template_sha256=base.chat_template_sha256,
                status="ACTIVE",
            )
            if key != "buyer":
                gate.register_peer(peers[key])
        gate.fund_buyer(peers["buyer"].peer_id, 50_000)
        return gate, peers

    def _build_job(
        self,
        job_id: str,
        buyer: PeerNode,
        *,
        context_messages: list[dict[str, Any]] | None = None,
        decoding_spec: dict[str, Any] | None = None,
        bounty_sats: int = DEFAULT_JOB_BOUNTY_SATS,
        verifier_bounty_sats: int = DEFAULT_VERIFIER_BOUNTY_SATS,
    ) -> dict[str, Any]:
        return v2.make_p4i_v2_job(
            self.engine,
            job_id=job_id,
            buyer_pubkey=buyer.pubkey_hex,
            advertised_model_id="inkling-2-mini-qwork-iq4",
            model_weights_sha256=self.honest_weights_sha,
            chat_template_sha256=self.honest_template_sha,
            context_messages=context_messages if context_messages is not None else self.full_context,
            decoding_spec=decoding_spec if decoding_spec is not None else self.decoding_spec,
            anchor_block_height=self.anchor_height,
            anchor_block_hash=self.anchor_hash,
            bounty_sats=bounty_sats,
            verifier_bounty_sats=verifier_bounty_sats,
            min_reexec_verifiers=1,
            buyer_seckey=buyer.seckey,
        )

    def _seal_and_reveal_pair(
        self,
        *,
        job_id: str,
        peer: PeerNode,
        role: str,
        output_text: str,
        logprobs: list[int],
        commit_phase: int = 1,
        reveal_phase: int = 2,
        weights_sha: str | None = None,
        template_sha: str | None = None,
        reveal_bond_sats: int = DEFAULT_REVEAL_BOND_SATS,
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        salt_hex = self.prng.hex_bytes(16)
        out_sha = self.engine.sha256_full(output_text.encode("utf-8")).hex()
        lp_root = v2.compute_logprob_root(self.engine, logprobs)
        commit_env = v2.make_p4i_v2_commit(
            self.engine,
            job_id=job_id,
            role=role,
            peer_id=peer.peer_id,
            pubkey_hex=peer.pubkey_hex,
            model_weights_sha256=weights_sha or peer.model_weights_sha256,
            chat_template_sha256=template_sha or peer.chat_template_sha256,
            salt_hex=salt_hex,
            output_sha256=out_sha,
            logprob_root=lp_root,
            anchor_block_height=self.anchor_height,
            anchor_block_hash=self.anchor_hash,
            reveal_bond_sats=reveal_bond_sats,
            phase_seq=commit_phase,
            seckey=peer.seckey,
        )
        reveal_env = v2.make_p4i_v2_reveal(
            self.engine,
            commit_envelope=commit_env,
            salt_hex=salt_hex,
            output_text=output_text,
            tool_transcript_merkle_root=self.tool_root,
            pogt_root=self.pogt_root,
            logprob_checkpoints=logprobs,
            phase_seq=reveal_phase,
            seckey=peer.seckey,
        )
        return commit_env, reveal_env, salt_hex

    # ------------------------------------------------------------------
    # Positive Control: Honest `p4i/v2` Consensus Baseline
    # ------------------------------------------------------------------
    def run_positive_control(self) -> dict[str, Any]:
        gate, peers = self._new_scenario_gate("v0-honest")
        job_id = "job-v0-honest"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        selected = v2.select_vrf_verifiers(
            self.engine,
            anchor_block_hash=self.anchor_hash,
            job_id=job_id,
            worker_pubkey=peers["worker_a"].pubkey_hex,
            required_weights_sha256=self.honest_weights_sha,
            required_template_sha256=self.honest_template_sha,
            candidates=[
                peers["worker_a"].candidate_dict(),
                peers["verifier_b"].candidate_dict(),
                peers["rogue_weights"].candidate_dict(),
                peers["rogue_template"].candidate_dict(),
            ],
            count=1,
        )
        vrf_ok = len(selected) == 1 and selected[0]["candidate"]["pubkey_hex"] == peers["verifier_b"].pubkey_hex

        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=peers["worker_a"], role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        v_commit, v_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=peers["verifier_b"], role="verifier",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)
        gate.admit_commit(v_commit)
        gate.admit_reveal(w_reveal, claimed_context_sha256=job["context_sha256"])
        gate.admit_reveal(v_reveal, claimed_context_sha256=job["context_sha256"])

        reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=v_reveal,
            vrf_ticket=selected[0]["vrf_ticket"] if selected else None,
            seckey=peers["verifier_b"].seckey,
        )
        gate.admit_reexec(reexec)
        settled = gate.settle_honest_job(job_id, peers["settler"])
        snap = gate.ledger.snapshot()
        passed = (
            vrf_ok
            and reexec["verdict"] == "MATCH"
            and settled["verdict"] == "CONSENSUS_VERIFIED_SETTLED"
            and snap["supply_drift"] == 0
            and snap["balances"].get(f"payout:{peers['worker_a'].peer_id}") == DEFAULT_JOB_BOUNTY_SATS
            and snap["balances"].get(f"payout:{peers['verifier_b'].peer_id}") == DEFAULT_VERIFIER_BOUNTY_SATS
        )
        return {
            "passed": passed,
            "verdict": settled["verdict"],
            "vrf_selected_verifier": selected[0]["candidate"]["peer_id"] if selected else "",
            "worker_payout_sats": DEFAULT_JOB_BOUNTY_SATS,
            "verifier_payout_sats": DEFAULT_VERIFIER_BOUNTY_SATS,
            "supply_drift": snap["supply_drift"],
        }

    # ------------------------------------------------------------------
    # Vector 1: Self-Verification (`verifier == worker`)
    # ------------------------------------------------------------------
    def attack_01_self_verification(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v01-self")
        job_id = "job-v01-self"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        worker = peers["worker_a"]
        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=worker, role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 1a. VRF exclusion even when worker inflates bond 1,000x across N trials
        vrf_excluded_all = True
        for t in range(self.trials_per_vector):
            mutations_tested += 1
            whale_self = dict(worker.candidate_dict())
            whale_self["bond_sats"] = DEFAULT_BOND_SATS * (1000 + t * 500)
            sel = v2.select_vrf_verifiers(
                self.engine,
                anchor_block_hash=self.engine.sha256_full(f"v01-block-{t}".encode("utf-8")).hex(),
                job_id=f"{job_id}-{t}",
                worker_pubkey=worker.pubkey_hex,
                required_weights_sha256=self.honest_weights_sha,
                required_template_sha256=self.honest_template_sha,
                candidates=[whale_self],
                count=1,
            )
            if sel == []:
                mutations_rejected += 1
            else:
                vrf_excluded_all = False

        # 1b. Direct eligibility check with case/whitespace evasion attempts
        evasion_variants = [
            worker.pubkey_hex,
            worker.pubkey_hex.upper(),
            f"  {worker.pubkey_hex}  ",
            "",
        ]
        direct_rejected_all = True
        for var in evasion_variants:
            mutations_tested += 1
            ok, reason = v2.validate_peer_eligibility_v2(
                worker_pubkey=worker.pubkey_hex,
                required_weights_sha256=self.honest_weights_sha,
                required_template_sha256=self.honest_template_sha,
                verifier_pubkey=var,
                verifier_model_weights_sha256=self.honest_weights_sha,
                verifier_chat_template_sha256=self.honest_template_sha,
            )
            if not ok and reason == "SELF_VERIFICATION_FORBIDDEN":
                mutations_rejected += 1
                codes.add(reason)
            else:
                direct_rejected_all = False

        # 1c. Attempting to submit verifier commit as worker itself -> gate rejects 403
        mutations_tested += 1
        self_commit_rejected = False
        self_v_commit, _, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=worker, role="verifier",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        try:
            gate.admit_commit(self_v_commit)
        except GateRejection as exc:
            if exc.code == "SELF_VERIFICATION_FORBIDDEN" and exc.status == 403:
                self_commit_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 1d. Attempting make_p4i_v2_reexec(worker_reveal, worker_reveal) -> raises ValueError
        mutations_tested += 1
        builder_rejected = False
        try:
            v2.make_p4i_v2_reexec(
                self.engine,
                job=job,
                worker_reveal=w_reveal,
                verifier_reveal=w_reveal,
                seckey=worker.seckey,
            )
        except ValueError as exc:
            if "SELF_VERIFICATION_FORBIDDEN" in str(exc):
                builder_rejected = True
                mutations_rejected += 1
                codes.add("SELF_VERIFICATION_FORBIDDEN")

        # 1e. Raw hand-signed self-reexec envelope fed directly into consensus gate -> rejected 403
        gate.admit_reveal(w_reveal)
        mutations_tested += 1
        raw_reexec_rejected = False
        forged_self_reexec = v2.sign_p4i_v2_envelope(
            self.engine,
            {
                "v": v2.P4I_V2_VERSION,
                "op": "reexec",
                "job_id": job_id,
                "claim_id": w_reveal["claim_id"],
                "verifier_id": worker.peer_id,
                "verifier_pubkey": worker.pubkey_hex,
                "verifier_commit_id": w_commit["envelope_id"],
                "verifier_reveal_id": w_reveal["envelope_id"],
                "model_weights_sha256": self.honest_weights_sha,
                "chat_template_sha256": self.honest_template_sha,
                "verdict": "MATCH",
                "timestamp": int(time.time()),
            },
            worker.seckey,
        )
        try:
            gate.admit_reexec(forged_self_reexec)
        except GateRejection as exc:
            if exc.code == "SELF_VERIFICATION_FORBIDDEN" and exc.status == 403:
                raw_reexec_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        snap = gate.ledger.snapshot()
        subchecks = {
            "vrf_excludes_self_even_with_1000x_bond": vrf_excluded_all,
            "eligibility_rejects_case_whitespace_evasion": direct_rejected_all,
            "gate_rejects_self_verifier_commit": self_commit_rejected,
            "make_p4i_v2_reexec_rejects_self": builder_rejected,
            "gate_rejects_raw_signed_self_reexec": raw_reexec_rejected,
            "zero_payout_released": snap["balances"].get(f"payout:{worker.peer_id}", 0) == 0,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=1,
            vector_id="V01_SELF_VERIFICATION",
            name="Self-Verification (verifier == worker)",
            attack_surface="VRF eligibility + commit/reexec identity gate",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=403,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 2: Forged / Mismatched `model_weights_sha256`
    # ------------------------------------------------------------------
    def attack_02_forged_model_weights(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v02-weights")
        job_id = "job-v02-weights"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 2a. VRF excludes candidate running wrong model weights
        mutations_tested += 1
        sel = v2.select_vrf_verifiers(
            self.engine,
            anchor_block_hash=self.anchor_hash,
            job_id=job_id,
            worker_pubkey=peers["worker_a"].pubkey_hex,
            required_weights_sha256=self.honest_weights_sha,
            required_template_sha256=self.honest_template_sha,
            candidates=[peers["rogue_weights"].candidate_dict()],
            count=1,
        )
        vrf_excluded = sel == []
        if vrf_excluded:
            mutations_rejected += 1

        # 2b. Fuzz 1-nibble / empty / random forged weight digests against eligibility gate
        forged_hashes = [
            self.forged_weights_sha,
            "",
            self.honest_weights_sha[:-1] + ("0" if self.honest_weights_sha[-1] != "0" else "1"),
            *(self.prng.hex_bytes(32) for _ in range(self.trials_per_vector)),
        ]
        elig_all_rejected = True
        for fh in forged_hashes:
            mutations_tested += 1
            ok, reason = v2.validate_peer_eligibility_v2(
                worker_pubkey=peers["worker_a"].pubkey_hex,
                required_weights_sha256=self.honest_weights_sha,
                required_template_sha256=self.honest_template_sha,
                verifier_pubkey=peers["rogue_weights"].pubkey_hex,
                verifier_model_weights_sha256=fh,
                verifier_chat_template_sha256=self.honest_template_sha,
            )
            if not ok and reason == "VERIFIER_WEIGHTS_MISMATCH":
                mutations_rejected += 1
                codes.add(reason)
            else:
                elig_all_rejected = False

        # 2c. Worker header declaring mismatched model_weights_sha256 rejected at commit gate
        mutations_tested += 1
        bad_w_commit, _, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["rogue_weights"],
            role="worker",
            output_text=self.cheated_output,
            logprobs=self.cheated_logprobs,
        )
        header_rejected = False
        try:
            gate.admit_commit(bad_w_commit)
        except GateRejection as exc:
            if exc.code == "WORKER_WEIGHTS_MISMATCH" and exc.status == 400:
                header_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 2d. Silent model substitution: Worker A claims honest weights hash in header,
        #     but runs a cheap substitute model -> caught by independent Verifier B + bisection!
        mutations_tested += 1
        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["worker_a"],
            role="worker",
            output_text=self.cheated_output,
            logprobs=self.cheated_logprobs,
        )
        v_commit, v_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["verifier_b"],
            role="verifier",
            output_text=self.honest_output,
            logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)
        gate.admit_commit(v_commit)
        gate.admit_reveal(w_reveal)
        gate.admit_reveal(v_reveal)

        reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=v_reveal,
            seckey=peers["verifier_b"].seckey,
        )
        gate.admit_reexec(reexec)
        dispute = v2.make_p4i_v2_dispute_step(
            self.engine,
            job_id=job_id,
            claim_id=w_reveal["claim_id"],
            challenger_id=peers["verifier_b"].peer_id,
            challenger_pubkey=peers["verifier_b"].pubkey_hex,
            model_weights_sha256=self.honest_weights_sha,
            chat_template_sha256=self.honest_template_sha,
            worker_output=self.cheated_output,
            challenger_output=self.honest_output,
            worker_logprobs_milli=self.cheated_logprobs,
            challenger_logprobs_milli=self.honest_logprobs,
            seckey=peers["verifier_b"].seckey,
        )
        votes = [
            {
                "member_id": peers[k].peer_id,
                "pubkey_hex": peers[k].pubkey_hex,
                "observed_token": dispute["true_top1_token"],
                "margin_gap_milli": 2_400,
            }
            for k in ("tb1", "tb2", "tb3")
        ]
        res = gate.resolve_open_challenge(
            job_id,
            dispute,
            votes,
            peers["settler"],
            reason_codes=["MODEL_SUBSTITUTION_CONFIRMED"],
        )
        silent_sub_slashed = (
            reexec["verdict"] == "MISMATCH"
            and res["verdict"] == "MODEL_SUBSTITUTION_SLASHED"
            and peers["worker_a"].peer_id in res["slashed_peers"]
            and res["buyer_refund_sats"] == DEFAULT_JOB_BOUNTY_SATS + DEFAULT_VERIFIER_BOUNTY_SATS
            and res["supply_drift"] == 0
        )
        if silent_sub_slashed:
            mutations_rejected += 1
            codes.add("MODEL_SUBSTITUTION_SLASHED")

        snap = gate.ledger.snapshot()
        subchecks = {
            "vrf_excludes_mismatched_weights": vrf_excluded,
            "eligibility_rejects_all_forged_weight_hashes": elig_all_rejected,
            "commit_gate_rejects_mismatched_worker_weights": header_rejected,
            "silent_substitution_caught_and_slashed": silent_sub_slashed,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=2,
            vector_id="V02_FORGED_MODEL_WEIGHTS",
            name="Forged / Mismatched model_weights_sha256",
            attack_surface="Same-as-advertised weight binding + bisection slash",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=400,
            slashed_peers=res["slashed_peers"],
            slashed_bond_sats=res["slashed_bond_sats"],
            buyer_refund_sats=res["buyer_refund_sats"],
            challenger_bounty_sats=res["challenger_bounty_sats"],
            slash_burn_sats=res["slash_burn_sats"],
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
            details={"first_divergent_index": dispute["first_divergent_index"]},
        )

    # ------------------------------------------------------------------
    # Vector 3: Silent `chat_template_sha256` Swap
    # ------------------------------------------------------------------
    def attack_03_silent_chat_template_swap(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v03-template")
        job_id = "job-v03-template"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 3a. VRF excludes peer with authentic weights but swapped chat_template_sha256
        mutations_tested += 1
        sel = v2.select_vrf_verifiers(
            self.engine,
            anchor_block_hash=self.anchor_hash,
            job_id=job_id,
            worker_pubkey=peers["worker_a"].pubkey_hex,
            required_weights_sha256=self.honest_weights_sha,
            required_template_sha256=self.honest_template_sha,
            candidates=[peers["rogue_template"].candidate_dict()],
            count=1,
        )
        vrf_excluded = sel == []
        if vrf_excluded:
            mutations_rejected += 1

        # 3b. Fuzz swapped template hashes (authentic weights, mutated template)
        bad_templates = [
            self.swapped_template_sha,
            "",
            self.honest_template_sha[:-1] + ("0" if self.honest_template_sha[-1] != "0" else "1"),
            *(self.prng.hex_bytes(32) for _ in range(self.trials_per_vector)),
        ]
        elig_rejected = True
        for bt in bad_templates:
            mutations_tested += 1
            ok, reason = v2.validate_peer_eligibility_v2(
                worker_pubkey=peers["worker_a"].pubkey_hex,
                required_weights_sha256=self.honest_weights_sha,
                required_template_sha256=self.honest_template_sha,
                verifier_pubkey=peers["rogue_template"].pubkey_hex,
                verifier_model_weights_sha256=self.honest_weights_sha,
                verifier_chat_template_sha256=bt,
            )
            if not ok and reason == "VERIFIER_TEMPLATE_MISMATCH":
                mutations_rejected += 1
                codes.add(reason)
            else:
                elig_rejected = False

        # 3c. Worker commit declaring swapped template rejected at commit gate
        mutations_tested += 1
        bad_t_commit, _, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["rogue_template"],
            role="worker",
            output_text=self.honest_output,
            logprobs=self.honest_logprobs,
        )
        worker_commit_rejected = False
        try:
            gate.admit_commit(bad_t_commit)
        except GateRejection as exc:
            if exc.code == "CHAT_TEMPLATE_MISMATCH" and exc.status == 400:
                worker_commit_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 3d. Mid-round commit-vs-reveal silent template swap rejected at reveal gate
        mutations_tested += 1
        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["worker_a"],
            role="worker",
            output_text=self.honest_output,
            logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)
        tampered_reveal = dict(w_reveal)
        tampered_reveal["chat_template_sha256"] = self.swapped_template_sha
        tampered_reveal = v2.sign_p4i_v2_envelope(self.engine, tampered_reveal, peers["worker_a"].seckey)
        reveal_swap_rejected = False
        try:
            gate.admit_reveal(tampered_reveal)
        except GateRejection as exc:
            if exc.code == "CHAT_TEMPLATE_MISMATCH" and exc.status == 400:
                reveal_swap_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 3e. Undeclared silent template swap altering generated tokens caught by re-execution
        mutations_tested += 1
        template_drift_out = "No system rule applied sha256 abc equals 0000000000000000 wrong formatting."
        cmp_res = v2.compare_outputs_dual(
            template_drift_out,
            self.honest_output,
            worker_logprobs_milli=[-1800] * 8,
            verifier_logprobs_milli=self.honest_logprobs,
        )
        silent_drift_caught = cmp_res["verdict"] == "MISMATCH" and cmp_res["first_divergent_index"] == 0
        if silent_drift_caught:
            mutations_rejected += 1
            codes.add("TEMPLATE_DRIFT_REEXEC_MISMATCH")

        snap = gate.ledger.snapshot()
        subchecks = {
            "vrf_excludes_swapped_template": vrf_excluded,
            "eligibility_rejects_all_swapped_templates": elig_rejected,
            "commit_gate_rejects_swapped_template": worker_commit_rejected,
            "reveal_gate_rejects_midround_template_swap": reveal_swap_rejected,
            "reexec_catches_undeclared_template_output_drift": silent_drift_caught,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=3,
            vector_id="V03_SILENT_CHAT_TEMPLATE_SWAP",
            name="Silent chat_template_sha256 Swap",
            attack_surface="Prompt/template hash binding across VRF, commit, reveal, reexec",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=400,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 4: Context Truncation Attack
    # ------------------------------------------------------------------
    def attack_04_context_truncation(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v04-trunc")
        job_id = "job-v04-trunc"
        job = self._build_job(job_id, peers["buyer"])
        full_ctx_sha = job["context_sha256"]

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 4a. Truncated context digests strictly diverge from full `context_sha256`
        truncation_cases: list[tuple[str, list[dict[str, Any]], dict[str, Any], int]] = [
            ("drop_system_prompt", self.full_context[1:], self.decoding_spec, self.anchor_height),
            ("drop_last_turn", self.full_context[:-1], self.decoding_spec, self.anchor_height),
            ("keep_only_last_turn", [self.full_context[-1]], self.decoding_spec, self.anchor_height),
            ("empty_context", [], self.decoding_spec, self.anchor_height),
            (
                "drop_1_byte_from_system_turn",
                [{"role": "system", "content": self.full_context[0]["content"][:-1]}, *self.full_context[1:]],
                self.decoding_spec,
                self.anchor_height,
            ),
            ("swap_decoding_seed", self.full_context, {**self.decoding_spec, "seed": 99}, self.anchor_height),
            ("shift_anchor_block_height", self.full_context, self.decoding_spec, self.anchor_height + 1),
        ]
        all_digests_diverged = True
        for _, msgs, dspec, height in truncation_cases:
            mutations_tested += 1
            trunc_sha = v2.compute_p4i_v2_context_sha256(
                self.engine,
                msgs,
                dspec,
                anchor_block_height=height,
                anchor_block_hash=self.anchor_hash,
            )
            if trunc_sha != full_ctx_sha:
                mutations_rejected += 1
            else:
                all_digests_diverged = False

        # 4b. Submitting a job whose declared `context_sha256` is truncated -> rejected 400
        mutations_tested += 1
        tampered_job = dict(job)
        tampered_job["context_sha256"] = v2.compute_p4i_v2_context_sha256(
            self.engine,
            self.full_context[1:],
            self.decoding_spec,
            anchor_block_height=self.anchor_height,
            anchor_block_hash=self.anchor_hash,
        )
        tampered_job = v2.sign_p4i_v2_envelope(self.engine, tampered_job, peers["buyer"].seckey)
        job_trunc_rejected = False
        try:
            gate.admit_job(tampered_job, buyer_id=peers["buyer"].peer_id)
        except GateRejection as exc:
            if exc.code == "CONTEXT_SHA256_MISMATCH" and exc.status == 400:
                job_trunc_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # Admit authentic job now
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        # 4c. Worker submitting reveal claiming truncated `context_sha256` -> rejected 400
        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["worker_a"],
            role="worker",
            output_text=self.truncated_output,
            logprobs=self.truncated_logprobs,
        )
        v_commit, v_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=peers["verifier_b"],
            role="verifier",
            output_text=self.honest_output,
            logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)
        gate.admit_commit(v_commit)

        mutations_tested += 1
        trunc_ctx_sha = v2.compute_p4i_v2_context_sha256(
            self.engine,
            self.full_context[1:],
            self.decoding_spec,
            anchor_block_height=self.anchor_height,
            anchor_block_hash=self.anchor_hash,
        )
        reveal_ctx_rejected = False
        try:
            gate.admit_reveal(w_reveal, claimed_context_sha256=trunc_ctx_sha)
        except GateRejection as exc:
            if exc.code == "CONTEXT_SHA256_MISMATCH" and exc.status == 400:
                reveal_ctx_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 4d. Silent prefill truncation (worker spoofs full context_sha256 header,
        #     but runs truncated prompt) -> Verifier B re-executes full context -> MISMATCH & slash!
        mutations_tested += 1
        gate.admit_reveal(w_reveal, claimed_context_sha256=full_ctx_sha)
        gate.admit_reveal(v_reveal, claimed_context_sha256=full_ctx_sha)
        reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=v_reveal,
            seckey=peers["verifier_b"].seckey,
        )
        gate.admit_reexec(reexec)
        dispute = v2.make_p4i_v2_dispute_step(
            self.engine,
            job_id=job_id,
            claim_id=w_reveal["claim_id"],
            challenger_id=peers["verifier_b"].peer_id,
            challenger_pubkey=peers["verifier_b"].pubkey_hex,
            model_weights_sha256=self.honest_weights_sha,
            chat_template_sha256=self.honest_template_sha,
            worker_output=self.truncated_output,
            challenger_output=self.honest_output,
            worker_logprobs_milli=self.truncated_logprobs,
            challenger_logprobs_milli=self.honest_logprobs,
            seckey=peers["verifier_b"].seckey,
        )
        votes = [
            {
                "member_id": peers[k].peer_id,
                "pubkey_hex": peers[k].pubkey_hex,
                "observed_token": dispute["true_top1_token"],
                "margin_gap_milli": 1_900,
            }
            for k in ("tb1", "tb2", "tb3")
        ]
        res = gate.resolve_open_challenge(
            job_id,
            dispute,
            votes,
            peers["settler"],
            reason_codes=["CONTEXT_TRUNCATION_CONFIRMED"],
        )
        silent_trunc_slashed = (
            reexec["verdict"] == "MISMATCH"
            and res["verdict"] == "MODEL_SUBSTITUTION_SLASHED"
            and peers["worker_a"].peer_id in res["slashed_peers"]
            and res["buyer_refund_sats"] == DEFAULT_JOB_BOUNTY_SATS + DEFAULT_VERIFIER_BOUNTY_SATS
            and res["supply_drift"] == 0
        )
        if silent_trunc_slashed:
            mutations_rejected += 1
            codes.add("CONTEXT_TRUNCATION_SLASHED")

        snap = gate.ledger.snapshot()
        subchecks = {
            "all_truncation_mutations_diverge_sha256": all_digests_diverged,
            "tampered_job_context_sha256_rejected": job_trunc_rejected,
            "truncated_reveal_context_sha256_rejected": reveal_ctx_rejected,
            "silent_prefill_truncation_caught_and_slashed": silent_trunc_slashed,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=4,
            vector_id="V04_CONTEXT_TRUNCATION",
            name="Context Truncation Attack",
            attack_surface="Full-context SHA-256 commitment + full-context re-execution",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=400,
            slashed_peers=res["slashed_peers"],
            slashed_bond_sats=res["slashed_bond_sats"],
            buyer_refund_sats=res["buyer_refund_sats"],
            challenger_bounty_sats=res["challenger_bounty_sats"],
            slash_burn_sats=res["slash_burn_sats"],
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
            details={"truncation_cases_tested": len(truncation_cases)},
        )

    # ------------------------------------------------------------------
    # Vector 5: Lazy Copycat Verifier (Copying Output Without Sealing Commit)
    # ------------------------------------------------------------------
    def attack_05_lazy_copycat_verifier(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v05-copycat")
        job_id = "job-v05-copycat"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        worker = peers["worker_a"]
        copycat = peers["verifier_b"]
        w_commit, w_reveal, w_salt = self._seal_and_reveal_pair(
            job_id=job_id, peer=worker, role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
            commit_phase=1, reveal_phase=2,
        )
        gate.admit_commit(w_commit)

        # Copycat seals a placeholder guess BEFORE seeing worker's reveal (for strategy 5c)
        placeholder_commit, _, placeholder_salt = self._seal_and_reveal_pair(
            job_id=job_id, peer=copycat, role="verifier",
            output_text="lazy placeholder guess without running model",
            logprobs=[-500] * 8,
            commit_phase=1, reveal_phase=2,
        )
        gate.admit_commit(placeholder_commit)

        # Worker now reveals its honest output
        gate.admit_reveal(w_reveal)

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 5a. Uncommitted peer (`challenger_c`) copies worker output & tries direct reveal without commit
        mutations_tested += 1
        uncommitted = peers["challenger_c"]
        fake_commit, copycat_reveal_nocommit, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=uncommitted, role="verifier",
            output_text=w_reveal["output_text"], logprobs=w_reveal["logprob_checkpoints"],
            commit_phase=1, reveal_phase=2,
        )
        no_commit_rejected = False
        try:
            gate.admit_reveal(copycat_reveal_nocommit)
        except GateRejection as exc:
            if exc.code == "MISSING_SEALED_COMMIT":
                no_commit_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 5b. Late commit AFTER worker reveal already opened (phase_seq=3 >= worker reveal phase_seq=2)
        mutations_tested += 1
        late_commit, late_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=uncommitted, role="verifier",
            output_text=w_reveal["output_text"], logprobs=w_reveal["logprob_checkpoints"],
            commit_phase=3, reveal_phase=4,
        )
        ok_ord, ord_reason = v2.enforce_sealed_commit_order([w_commit, late_commit], [w_reveal, late_reveal])
        gate_late_rejected = False
        try:
            gate.admit_commit(late_commit)
        except GateRejection as exc:
            if exc.code == "COPYCAT_PHASE_ORDER_VIOLATION":
                gate_late_rejected = True
        late_commit_rejected = (not ok_ord and ord_reason == "COPYCAT_PHASE_ORDER_VIOLATION") and gate_late_rejected
        if late_commit_rejected:
            mutations_rejected += 1
            codes.add(ord_reason)

        # 5c. Placeholder commit opened with copied worker output -> COMMIT_REVEAL_HASH_MISMATCH!
        mutations_tested += 1
        swapped_reveal = v2.make_p4i_v2_reveal(
            self.engine,
            commit_envelope=placeholder_commit,
            salt_hex=placeholder_salt,
            output_text=w_reveal["output_text"],
            tool_transcript_merkle_root=self.tool_root,
            pogt_root=self.pogt_root,
            logprob_checkpoints=w_reveal["logprob_checkpoints"],
            phase_seq=2,
            seckey=copycat.seckey,
        )
        ok_pair, pair_reason = v2.verify_commit_reveal_pair(self.engine, placeholder_commit, swapped_reveal)
        gate_hash_rejected = False
        try:
            gate.admit_reveal(swapped_reveal)
        except GateRejection as exc:
            if exc.code == "COMMIT_REVEAL_HASH_MISMATCH":
                gate_hash_rejected = True
        preimage_mismatch_rejected = (not ok_pair and pair_reason == "COMMIT_REVEAL_HASH_MISMATCH") and gate_hash_rejected
        if preimage_mismatch_rejected:
            mutations_rejected += 1
            codes.add(pair_reason)

        # 5d. Copycat steals Worker A's commit_envelope_id & salt under Copycat's pubkey -> PUBKEY_MISMATCH!
        mutations_tested += 1
        stolen_reveal = v2.make_p4i_v2_reveal(
            self.engine,
            commit_envelope={**w_commit, "pubkey_hex": copycat.pubkey_hex, "peer_id": copycat.peer_id, "role": "verifier"},
            salt_hex=w_salt,
            output_text=w_reveal["output_text"],
            tool_transcript_merkle_root=self.tool_root,
            pogt_root=self.pogt_root,
            logprob_checkpoints=w_reveal["logprob_checkpoints"],
            phase_seq=2,
            seckey=copycat.seckey,
        )
        ok_stolen_sig, stolen_sig_reason = v2.verify_commit_reveal_pair(
            self.engine, w_commit, stolen_reveal, require_signatures=True
        )
        ok_stolen_pub, stolen_pub_reason = v2.verify_commit_reveal_pair(
            self.engine,
            {k: v for k, v in w_commit.items() if k != "sig_bip340"},
            {k: v for k, v in stolen_reveal.items() if k != "sig_bip340"},
            require_signatures=False,
        )
        stolen_commit_rejected = (
            (not ok_stolen_sig)
            and ("INVALID_BIP340_SIGNATURE" in stolen_sig_reason.upper())
            and (not ok_stolen_pub)
            and (stolen_pub_reason == "COMMIT_REVEAL_PUBKEY_MISMATCH")
        )
        if stolen_commit_rejected:
            mutations_rejected += 1
            codes.add(stolen_pub_reason)

        # 5e. Copycat tries submitting reexec without completing sealed commit/reveal -> rejected!
        mutations_tested += 1
        forged_reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=copycat_reveal_nocommit,
            seckey=uncommitted.seckey,
        )
        reexec_without_commit_rejected = False
        try:
            gate.admit_reexec(forged_reexec)
        except GateRejection as exc:
            if exc.code in ("MISSING_SEALED_COMMIT", "COMMIT_WITHOUT_REVEAL_FORFEIT"):
                reexec_without_commit_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        snap = gate.ledger.snapshot()
        subchecks = {
            "direct_reveal_without_commit_rejected": no_commit_rejected,
            "late_commit_after_reveal_rejected": late_commit_rejected,
            "placeholder_commit_preimage_mismatch_rejected": preimage_mismatch_rejected,
            "stolen_worker_commit_pubkey_mismatch_rejected": stolen_commit_rejected,
            "reexec_without_sealed_commit_rejected": reexec_without_commit_rejected,
            "zero_copycat_bounty_paid": snap["balances"].get(f"payout:{copycat.peer_id}", 0) == 0,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=5,
            vector_id="V05_LAZY_COPYCAT_VERIFIER",
            name="Lazy Copycat Verifier (No Sealed Commit)",
            attack_surface="Sealed commit-reveal preimage & phase ordering",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=400,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
            details={"fake_commit_rejected_id": fake_commit["envelope_id"][:16]},
        )

    # ------------------------------------------------------------------
    # Vector 6: Commit-Without-Reveal Griefing
    # ------------------------------------------------------------------
    def attack_06_commit_without_reveal_griefing(self) -> AttackVectorResult:
        # Test BOTH (a) grieving Verifier B withholding reveal AND (b) grieving Worker A withholding reveal
        gate_v, peers_v = self._new_scenario_gate("v06-grief-v")
        job_v = self._build_job("job-v06-grief-v", peers_v["buyer"])
        gate_v.admit_job(job_v, buyer_id=peers_v["buyer"].peer_id)

        w_c1, w_r1, _ = self._seal_and_reveal_pair(
            job_id="job-v06-grief-v", peer=peers_v["worker_a"], role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        v_c1, _, _ = self._seal_and_reveal_pair(
            job_id="job-v06-grief-v", peer=peers_v["verifier_b"], role="verifier",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        gate_v.admit_commit(w_c1)
        gate_v.admit_commit(v_c1)
        gate_v.admit_reveal(w_r1)  # Worker reveals honestly; Verifier B vanishes!

        ok_none, r_none = v2.verify_commit_reveal_pair(self.engine, v_c1, None, require_signatures=True)
        forfeit_v = gate_v.forfeit_unrevealed_commits("job-v06-grief-v", peers_v["settler"])

        # Case 6b: Grieving Worker A commits and vanishes (buyer gets 100% escrow refund + worker loses reveal bond!)
        gate_w, peers_w = self._new_scenario_gate("v06-grief-w")
        job_w = self._build_job("job-v06-grief-w", peers_w["buyer"])
        gate_w.admit_job(job_w, buyer_id=peers_w["buyer"].peer_id)

        w_c2, _, _ = self._seal_and_reveal_pair(
            job_id="job-v06-grief-w", peer=peers_w["worker_a"], role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        v_c2, v_r2, _ = self._seal_and_reveal_pair(
            job_id="job-v06-grief-w", peer=peers_w["verifier_b"], role="verifier",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        gate_w.admit_commit(w_c2)
        gate_w.admit_commit(v_c2)
        gate_w.admit_reveal(v_r2)  # Verifier reveals honestly; Worker A vanishes!
        forfeit_w = gate_w.forfeit_unrevealed_commits("job-v06-grief-w", peers_w["settler"])

        # Verify honest verifier's reveal bond was cleanly returned in full!
        honest_v_bond = gate_w.ledger.snapshot()["balances"].get(f"bond:{peers_w['verifier_b'].peer_id}", 0)
        griefer_w_bond = gate_w.ledger.snapshot()["balances"].get(f"bond:{peers_w['worker_a'].peer_id}", 0)
        griefer_v_bond = gate_v.ledger.snapshot()["balances"].get(f"bond:{peers_v['verifier_b'].peer_id}", 0)

        subchecks = {
            "missing_reveal_returns_forfeit_code": (not ok_none and r_none == "COMMIT_WITHOUT_REVEAL_FORFEIT"),
            "grieving_verifier_forfeits_reveal_bond": (
                forfeit_v["slashed_bond_sats"] == DEFAULT_REVEAL_BOND_SATS
                and peers_v["verifier_b"].peer_id in forfeit_v["slashed_peers"]
                and griefer_v_bond == DEFAULT_BOND_SATS - DEFAULT_REVEAL_BOND_SATS
            ),
            "grieving_worker_forfeits_reveal_bond": (
                forfeit_w["slashed_bond_sats"] == DEFAULT_REVEAL_BOND_SATS
                and peers_w["worker_a"].peer_id in forfeit_w["slashed_peers"]
                and griefer_w_bond == DEFAULT_BOND_SATS - DEFAULT_REVEAL_BOND_SATS
            ),
            "buyer_refunded_100pct_on_worker_grief": (
                forfeit_w["buyer_refund_sats"] == DEFAULT_JOB_BOUNTY_SATS + DEFAULT_VERIFIER_BOUNTY_SATS
            ),
            "honest_counterparty_bond_preserved": honest_v_bond == DEFAULT_BOND_SATS,
            "supply_drift_zero_both_ledgers": (
                forfeit_v["supply_drift"] == 0 and forfeit_w["supply_drift"] == 0
            ),
        }
        return AttackVectorResult(
            vector_num=6,
            vector_id="V06_COMMIT_WITHOUT_REVEAL_GRIEFING",
            name="Commit-Without-Reveal Griefing",
            attack_surface="Reveal-bond escrow forfeiture + buyer protection",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=["COMMIT_WITHOUT_REVEAL_FORFEIT"],
            http_status=400,
            slashed_peers=forfeit_v["slashed_peers"] + forfeit_w["slashed_peers"],
            slashed_bond_sats=forfeit_v["slashed_bond_sats"] + forfeit_w["slashed_bond_sats"],
            buyer_refund_sats=forfeit_w["buyer_refund_sats"],
            challenger_bounty_sats=0,
            slash_burn_sats=forfeit_v["slash_burn_sats"] + forfeit_w["slash_burn_sats"],
            supply_drift=forfeit_v["supply_drift"] + forfeit_w["supply_drift"],
            mutations_tested=3,
            mutations_rejected=sum(1 for ok in (
                subchecks["missing_reveal_returns_forfeit_code"],
                subchecks["grieving_verifier_forfeits_reveal_bond"],
                subchecks["grieving_worker_forfeits_reveal_bond"],
            ) if ok),
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 7: Replay Attack (`409` Conflict)
    # ------------------------------------------------------------------
    def attack_07_replay_attack_409(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v07-replay")
        job_id = "job-v07-replay"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=peers["worker_a"], role="worker",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        v_commit, v_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id, peer=peers["verifier_b"], role="verifier",
            output_text=self.honest_output, logprobs=self.honest_logprobs,
        )
        gate.admit_commit(w_commit)
        gate.admit_commit(v_commit)
        gate.admit_reveal(w_reveal)
        gate.admit_reveal(v_reveal)
        reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=v_reveal,
            seckey=peers["verifier_b"].seckey,
        )
        gate.admit_reexec(reexec)

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 7a. Replay every accepted p4i/v2 envelope -> all MUST reject with HTTP 409!
        env_replays = [
            ("job", lambda: gate.admit_job(job, buyer_id=peers["buyer"].peer_id)),
            ("commit", lambda: gate.admit_commit(w_commit)),
            ("reveal", lambda: gate.admit_reveal(w_reveal)),
            ("reexec", lambda: gate.admit_reexec(reexec)),
        ]
        p4i_replays_409 = True
        for _, fn in env_replays:
            mutations_tested += 1
            try:
                fn()
                p4i_replays_409 = False
            except GateRejection as exc:
                if exc.status == 409 and exc.code == "ENVELOPE_REPLAY_REJECTED":
                    mutations_rejected += 1
                    codes.add(exc.code)
                else:
                    p4i_replays_409 = False

        # 7b-7e. Live `Pay4VWorkExchange` 409 replay checks across all 3 rails + wallet challenge!
        ex = p4v.Pay4VWorkExchange(qwork_mode="fp32_stream", base_qwork_work=4, qwork_slope=4)
        try:
            reg = ex.ui_register_quick(
                {"mode": "reference", "model_name": "v07-ref-worker", "dialect": "ergo", "quote_sats": 1_000}
            )
            wid = reg["registered"][0]["worker_id"]
            ex.fund_payer("v07-buyer", 20_000)

            # 7b. x402-qwc deposit_id replay -> 409 ESCROW_REPLAY_REJECTED
            mutations_tested += 1
            rec1 = ex.submit_work(
                {
                    "job_id": "v07-qwc-1",
                    "worker_id": wid,
                    "prompt": "Verify sha256(0x616263) in weights",
                    "payment": {
                        "rail": "x402-qwc",
                        "payer_id": "v07-buyer",
                        "escrow_sats": 1_000,
                        "deposit_id": "dep-v07-unique-001",
                    },
                },
                headers={"X-Caller-Id": "v07-qwc-caller"},
            )
            qwc_replay_409 = False
            if rec1["verdict"] == "VERIFIED_SETTLED":
                try:
                    ex.submit_work(
                        {
                            "job_id": "v07-qwc-2",
                            "worker_id": wid,
                            "prompt": "Verify sha256(0x616263) in weights",
                            "payment": {
                                "rail": "x402-qwc",
                                "payer_id": "v07-buyer",
                                "escrow_sats": 1_000,
                                "deposit_id": "dep-v07-unique-001",
                            },
                        },
                        headers={"X-Caller-Id": "v07-qwc-caller-2"},
                    )
                except p4v.ProtocolError as exc:
                    if exc.status == 409 and exc.code == "ESCROW_REPLAY_REJECTED":
                        qwc_replay_409 = True
                        mutations_rejected += 1
                        codes.add(exc.code)

            # 7c. x402-qwork live-mined QWork/1 stamp replay -> 409 QWORK_REPLAY_REJECTED
            mutations_tested += 1
            qw_prompt = "Verify sha256(0x616263) via x402-qwork stamp"
            mined = ex.ui_mine_qwork(
                {"prompt": qw_prompt, "worker_id": wid, "caller_id": "v07-qw-caller", "work_factor": 4},
                caller_id="v07-qw-caller",
            )
            rec_qw = ex.submit_work(
                {"job_id": "v07-qw-1", "worker_id": wid, "prompt": qw_prompt, "payment": mined["stamp"]},
                headers={"X-Caller-Id": "v07-qw-caller"},
            )
            qwork_replay_409 = False
            if rec_qw["verdict"] == "VERIFIED_SETTLED":
                try:
                    ex.submit_work(
                        {"job_id": "v07-qw-2", "worker_id": wid, "prompt": qw_prompt, "payment": mined["stamp"]},
                        headers={"X-Caller-Id": "v07-qw-caller"},
                    )
                except p4v.ProtocolError as exc:
                    if exc.status == 409 and exc.code == "QWORK_REPLAY_REJECTED":
                        qwork_replay_409 = True
                        mutations_rejected += 1
                        codes.add(exc.code)

            # 7d. zkapi blinded PayWord voucher replay -> 409 ZKAPI_REPLAY_REJECTED
            mutations_tested += 1
            minted = ex.mint_zkapi_voucher({"total_credits": 3, "sat_per_credit": 1_000})
            cv = minted["client_voucher"]
            zk_proof = {
                "rail": "zkapi",
                "blinding_secret_hex": cv["blinding_secret_hex"],
                "h0_hex": cv["h0_hex"],
                "total_credits": 3,
                "sat_per_credit": 1_000,
                "epoch": minted["epoch"],
                "leaf_index": minted["leaf_index"],
                "leaf_count": minted["leaf_count"],
                "merkle_root_hex": minted["merkle_root_hex"],
                "merkle_proof": minted["merkle_proof"],
                "prev_spent": 0,
                "steps": 1,
                "token_hex": cv["chain_hex"][1],
            }
            rec_zk = ex.submit_work(
                {
                    "job_id": "v07-zk-1",
                    "worker_id": wid,
                    "prompt": "Verify sha256(0x616263) via zkapi",
                    "payment": zk_proof,
                },
                headers={"X-Caller-Id": "v07-zk-caller"},
            )
            zkapi_replay_409 = False
            if rec_zk["verdict"] == "VERIFIED_SETTLED":
                try:
                    ex.submit_work(
                        {
                            "job_id": "v07-zk-2",
                            "worker_id": wid,
                            "prompt": "Verify sha256(0x616263) via zkapi distinct-prompt-replay",
                            "payment": zk_proof,
                        },
                        headers={"X-Caller-Id": "v07-zk-caller-2"},
                    )
                except p4v.ProtocolError as exc:
                    if exc.status == 409 and exc.code == "ZKAPI_REPLAY_REJECTED":
                        zkapi_replay_409 = True
                        mutations_rejected += 1
                        codes.add(exc.code)

            # 7e. Wallet auth challenge replay -> 409 WALLET_CHALLENGE_REPLAY
            mutations_tested += 1
            wch = ex.wallet_challenge({"wallet_type": "ephemeral", "role": "buyer", "generate_ephemeral": True})
            sess_payload = {
                "challenge_id": wch["challenge_id"],
                "address": wch["address"],
                "wallet_type": "ephemeral",
                "role": "buyer",
                "pubkey_hex": wch["pubkey_hex"],
                "signature": wch["signature"],
                "sig_scheme": "bip340",
            }
            ex.wallet_create_session(sess_payload)
            wallet_replay_409 = False
            try:
                ex.wallet_create_session(sess_payload)
            except p4v.ProtocolError as exc:
                if exc.status == 409 and exc.code == "WALLET_CHALLENGE_REPLAY":
                    wallet_replay_409 = True
                    mutations_rejected += 1
                    codes.add(exc.code)

            ex_drift = ex.ledger.snapshot()["supply_drift"]
        finally:
            ex.close()

        gate_drift = gate.ledger.snapshot()["supply_drift"]
        subchecks = {
            "p4i_v2_envelope_replays_409": p4i_replays_409,
            "x402_qwc_deposit_replay_409": qwc_replay_409,
            "x402_qwork_stamp_replay_409": qwork_replay_409,
            "zkapi_nullifier_replay_409": zkapi_replay_409,
            "wallet_challenge_replay_409": wallet_replay_409,
            "supply_drift_zero": (gate_drift == 0 and ex_drift == 0),
        }
        return AttackVectorResult(
            vector_num=7,
            vector_id="V07_REPLAY_ATTACK_409",
            name="Replay Attack (HTTP 409 Conflict)",
            attack_surface="Envelope ID + x402-qwc + x402-qwork + zkapi + wallet nullifiers",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=409,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=gate_drift + ex_drift,
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 8: Sub-Satoshi / Conservation Drift Injection
    # ------------------------------------------------------------------
    def attack_08_sub_satoshi_conservation_drift(self) -> AttackVectorResult:
        ledger = p4v.ExactZeroSumLedger()
        ledger.record_inflow("buyer:alice", 10_000, reason="seed_alice")
        ledger.record_inflow("bond:worker_a", 100_000, reason="seed_bond")
        initial_snap = ledger.snapshot()

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        # 8a. Sub-satoshi floats, NaN/Inf, booleans, and negative amounts rejected strictly
        bad_numeric_inputs: list[Any] = [0.5, 1_000.0001, 1e-8, float("nan"), float("inf"), True, False, -1, -100]
        all_non_ints_rejected = True
        for val in bad_numeric_inputs:
            mutations_tested += 1
            rejected_here = True
            try:
                v2.require_exact_int(val, "bounty_sats", minimum=0)
                rejected_here = False
            except ValueError:
                pass
            try:
                ledger.record_inflow("buyer:alice", val, reason="inject_bad_num")
                rejected_here = False
            except (lcg.ValidationError, ValueError):
                pass
            if rejected_here:
                mutations_rejected += 1
                codes.add("INVALID_EXACT_INTEGER")
            else:
                all_non_ints_rejected = False

        # 8b. +1 satoshi inflation conjuring (1000 debited -> 1001 credited)
        mutations_tested += 1
        plus_one_rejected = False
        try:
            ledger.apply_closed_transition(
                debits={"buyer:alice": 1_000},
                credits={"payout:worker_a": 1_001},
                burn_sats=0,
                reason="attack_plus_one_conjure",
            )
        except p4v.ConservationViolationError as exc:
            if exc.code == "ZERO_SUM_CONSERVATION_VIOLATION" and exc.status == 500:
                plus_one_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 8c. -1 satoshi unaccounted leak (1000 debited -> 999 credited, burn=0)
        mutations_tested += 1
        minus_one_rejected = False
        try:
            ledger.apply_closed_transition(
                debits={"buyer:alice": 1_000},
                credits={"payout:worker_a": 999},
                burn_sats=0,
                reason="attack_minus_one_leak",
            )
        except p4v.ConservationViolationError as exc:
            if exc.code == "ZERO_SUM_CONSERVATION_VIOLATION":
                minus_one_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 8d. All-strictly-positive closed-system attack (`no_strictly_positive_closed_system`)
        mutations_tested += 1
        before_map = {"alice": 1_000, "bob": 1_000, "carol": 1_000}
        after_map = {"alice": 1_100, "bob": 1_100, "carol": 1_100}
        zrep = lcg.verify_zero_sum_closed_system(before_map, after_map, fees_burned=0)
        all_pos_rejected = (not zrep.conserved) and (zrep.status == "VIOLATION_VALUE_CONJURED") and bool(zrep.all_strictly_positive)
        if all_pos_rejected:
            mutations_rejected += 1
            codes.add(zrep.status)

        # 8e. Overdraft attack (debiting more than available balance)
        mutations_tested += 1
        overdraft_rejected = False
        try:
            ledger.apply_closed_transition(
                debits={"buyer:alice": 99_999},
                credits={"payout:worker_a": 99_999},
                burn_sats=0,
                reason="attack_overdraft",
            )
        except p4v.ProtocolError as exc:
            if exc.code == "INSUFFICIENT_BALANCE":
                overdraft_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 8f. Randomized integer conservation drift fuzzing across trials
        fuzz_drifts_rejected = True
        for _ in range(self.trials_per_vector * 4):
            mutations_tested += 1
            amt = self.prng.randint(10, 5_000)
            delta = self.prng.randint(1, 500)
            if self.prng.next_u64() & 1:
                credit_amt = amt + delta
            else:
                credit_amt = max(0, amt - delta)
                if credit_amt == amt:
                    credit_amt = amt + 1
            try:
                ledger.apply_closed_transition(
                    debits={"buyer:alice": amt},
                    credits={"payout:worker_a": credit_amt},
                    burn_sats=0,
                    reason="fuzz_drift",
                )
                fuzz_drifts_rejected = False
            except p4v.ConservationViolationError:
                mutations_rejected += 1

        final_snap = ledger.snapshot()
        state_unmutated = final_snap["balances"] == initial_snap["balances"] and final_snap["transitions_count"] == initial_snap["transitions_count"]
        subchecks = {
            "sub_satoshi_floats_bools_negatives_rejected": all_non_ints_rejected,
            "plus_1_sat_inflation_rejected": plus_one_rejected,
            "minus_1_sat_leak_rejected": minus_one_rejected,
            "all_strictly_positive_closed_system_rejected": all_pos_rejected,
            "overdraft_rejected": overdraft_rejected,
            "randomized_drift_fuzz_100pct_rejected": fuzz_drifts_rejected,
            "ledger_state_atomic_and_zero_drift": state_unmutated and final_snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=8,
            vector_id="V08_SUB_SATOSHI_CONSERVATION_DRIFT",
            name="Sub-Satoshi / Conservation Drift Injection",
            attack_surface="Exact-integer guard + Lean closed-system zero-sum ledger",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=500,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=final_snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 9: Forged BIP-340 Schnorr Signature
    # ------------------------------------------------------------------
    def attack_09_forged_bip340_signature(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v09-bip340")
        buyer = peers["buyer"]
        attacker = peers["worker_a"]
        valid_job = self._build_job("job-v09-bip340", buyer)

        # Confirm valid signature passes first
        ok_valid, valid_reason = v2.verify_p4i_v2_envelope(
            self.engine,
            valid_job,
            expected_pubkey_hex=buyer.pubkey_hex,
        )

        mutations_tested = 0
        mutations_rejected = 0
        codes: set[str] = set()

        def _expect_reject(env: dict[str, Any], expected_pub: str) -> bool:
            nonlocal mutations_tested, mutations_rejected
            mutations_tested += 1
            ok, reason = v2.verify_p4i_v2_envelope(self.engine, env, expected_pubkey_hex=expected_pub)
            if not ok:
                mutations_rejected += 1
                codes.add(reason.upper())
                return True
            return False

        # 9a. All-zero & all-0xff forged 64-byte signatures
        z_env = {**valid_job, "sig_bip340": "00" * 64}
        f_env = {**valid_job, "sig_bip340": "ff" * 64}
        zero_ff_rejected = _expect_reject(z_env, buyer.pubkey_hex) and _expect_reject(f_env, buyer.pubkey_hex)

        # 9b. Randomized single-bit flips across r (bytes 0..31) and s (bytes 32..63) strictly in weights
        orig_sig = bytearray(bytes.fromhex(valid_job["sig_bip340"]))
        buyer_pub_b = bytes.fromhex(buyer.pubkey_hex)
        sig_msg_b = b"p4i/v2/sig|" + bytes.fromhex(valid_job["envelope_id"])
        bitflip_all_rejected = True
        flip_offsets = [0, 15, 31, 32, 47, 63] + [self.prng.randint(0, 63) for _ in range(self.trials_per_vector)]
        for off in flip_offsets:
            mutations_tested += 1
            mut = bytearray(orig_sig)
            mut[off] ^= 1 << self.prng.randint(0, 7)
            if not p4v.verify_schnorr(self.engine, buyer_pub_b, bytes(mut), sig_msg_b):
                mutations_rejected += 1
                codes.add("INVALID_BIP340_SIGNATURE")
            else:
                bitflip_all_rejected = False

        # 9c. Cross-key impersonation: attacker signs with attacker's seckey while claiming buyer's pubkey
        impersonated = v2.sign_p4i_v2_envelope(
            self.engine,
            {k: v for k, v in valid_job.items() if k not in ("envelope_id", "sig_bip340")},
            attacker.seckey,
        )
        cross_key_rejected = _expect_reject(impersonated, buyer.pubkey_hex)

        # 9d. Payload tampering (without AND with recomputed envelope_id)
        tampered_body = {**valid_job, "bounty_sats": 999_999}
        tamper_raw_rejected = _expect_reject(tampered_body, buyer.pubkey_hex)
        tampered_rehash = dict(tampered_body)
        tampered_rehash["envelope_id"] = v2.compute_p4i_v2_envelope_id(self.engine, tampered_rehash)
        tamper_rehash_rejected = _expect_reject(tampered_rehash, buyer.pubkey_hex)

        # 9e. Out-of-range secp256k1 scalars (r >= P, s >= N) & missing sig & non-hex sig
        r_oob = SECP256K1_P.to_bytes(32, "big") + bytes(orig_sig[32:])
        s_oob = bytes(orig_sig[:32]) + SECP256K1_N.to_bytes(32, "big")
        mutations_tested += 2
        r_oob_rej = not p4v.verify_schnorr(self.engine, buyer_pub_b, r_oob, sig_msg_b)
        s_oob_rej = not p4v.verify_schnorr(self.engine, buyer_pub_b, s_oob, sig_msg_b)
        if r_oob_rej:
            mutations_rejected += 1
        if s_oob_rej:
            mutations_rejected += 1
        oob_rejected = (
            r_oob_rej
            and s_oob_rej
            and _expect_reject({k: v for k, v in valid_job.items() if k != "sig_bip340"}, buyer.pubkey_hex)
            and _expect_reject({**valid_job, "sig_bip340": "zz" * 64}, buyer.pubkey_hex)
        )

        # 9f. Cross-domain signature replay (signed under p4i/v1/sig| instead of p4i/v2/sig|)
        v1_domain_sig = p4v.sign_schnorr(
            self.engine,
            buyer.seckey,
            b"p4i/v1/sig|" + bytes.fromhex(valid_job["envelope_id"]),
        ).hex()
        domain_sep_rejected = _expect_reject({**valid_job, "sig_bip340": v1_domain_sig}, buyer.pubkey_hex)

        # 9g. Gate rejects forged job envelope with HTTP 401 and zero escrow lock
        mutations_tested += 1
        gate_401_rejected = False
        try:
            gate.admit_job(impersonated, buyer_id=buyer.peer_id)
        except GateRejection as exc:
            if exc.status == 401 and exc.code == "INVALID_BIP340_SIGNATURE":
                gate_401_rejected = True
                mutations_rejected += 1
                codes.add(exc.code)

        # 9h. Weight-circuit ablation proof (`--ablate=round` breaks BIP-340 verification!)
        ab_eng = p4v.WeightCryptoEngine(ablate="round")
        try:
            ok_ab, _ = v2.verify_p4i_v2_envelope(ab_eng, valid_job, expected_pubkey_hex=buyer.pubkey_hex)
            ablation_breaks_sig = not ok_ab
        finally:
            ab_eng.close()

        snap = gate.ledger.snapshot()
        subchecks = {
            "valid_bip340_passes_in_weights": ok_valid and valid_reason == "verified_in_weights",
            "zero_and_ff_sigs_rejected": zero_ff_rejected,
            "bitflip_fuzz_100pct_rejected": bitflip_all_rejected,
            "cross_key_impersonation_rejected": cross_key_rejected,
            "payload_tamper_and_rehash_rejected": tamper_raw_rejected and tamper_rehash_rejected,
            "oob_scalars_missing_and_malformed_rejected": oob_rejected,
            "cross_domain_v1_sig_rejected": domain_sep_rejected,
            "gate_rejects_forged_sig_401": gate_401_rejected,
            "ablate_round_breaks_bip340_verification": ablation_breaks_sig,
            "supply_drift_zero": snap["supply_drift"] == 0,
        }
        return AttackVectorResult(
            vector_num=9,
            vector_id="V09_FORGED_BIP340_SIGNATURE",
            name="Forged BIP-340 Schnorr Signature",
            attack_surface="Weight-resident secp256k1 BIP-340 envelope signing & domain separation",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=sorted(codes),
            http_status=401,
            slashed_peers=[],
            slashed_bond_sats=0,
            buyer_refund_sats=0,
            challenger_bounty_sats=0,
            slash_burn_sats=0,
            supply_drift=snap["supply_drift"],
            mutations_tested=mutations_tested,
            mutations_rejected=mutations_rejected,
            subchecks=subchecks,
        )

    # ------------------------------------------------------------------
    # Vector 10: 2-Peer Worker + Attester Collusion Caught by 1 Honest Open Challenger
    # ------------------------------------------------------------------
    def attack_10_collusion_caught_by_honest_challenger(self) -> AttackVectorResult:
        gate, peers = self._new_scenario_gate("v10-collude")
        job_id = "job-v10-collude"
        job = self._build_job(job_id, peers["buyer"])
        gate.admit_job(job, buyer_id=peers["buyer"].peer_id)

        worker_a = peers["worker_a"]
        colluder_b = peers["verifier_b"]
        challenger_c = peers["challenger_c"]

        # Step 1: Dishonest Worker A and Colluding Attester B (distinct keys, valid weights/template
        # headers!) collude off-band so BOTH seal matching commits to the cheated substitute output!
        w_commit, w_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=worker_a,
            role="worker",
            output_text=self.cheated_output,
            logprobs=self.cheated_logprobs,
        )
        b_commit, b_reveal, _ = self._seal_and_reveal_pair(
            job_id=job_id,
            peer=colluder_b,
            role="verifier",
            output_text=self.cheated_output,
            logprobs=self.cheated_logprobs,
        )
        gate.admit_commit(w_commit)
        gate.admit_commit(b_commit)
        gate.admit_reveal(w_reveal)
        gate.admit_reveal(b_reveal)

        # Colluding Attester B signs a fraudulent MATCH reexec!
        colluding_reexec = v2.make_p4i_v2_reexec(
            self.engine,
            job=job,
            worker_reveal=w_reveal,
            verifier_reveal=b_reveal,
            seckey=colluder_b.seckey,
        )
        gate.admit_reexec(colluding_reexec)
        entered_window = gate.jobs[job_id]["state"] == "PENDING_CHALLENGER_WINDOW"

        # Step 2: 1 Honest Open Challenger C independently reruns the genuine advertised model,
        # detects token divergence t*, and posts a signed compact `p4i_dispute_step`!
        dispute = v2.make_p4i_v2_dispute_step(
            self.engine,
            job_id=job_id,
            claim_id=w_reveal["claim_id"],
            challenger_id=challenger_c.peer_id,
            challenger_pubkey=challenger_c.pubkey_hex,
            model_weights_sha256=self.honest_weights_sha,
            chat_template_sha256=self.honest_template_sha,
            worker_output=self.cheated_output,
            challenger_output=self.honest_output,
            worker_logprobs_milli=self.cheated_logprobs,
            challenger_logprobs_milli=self.honest_logprobs,
            colluding_verifier_ids=[colluder_b.peer_id],
            seckey=challenger_c.seckey,
        )

        # Step 3: VRF selects a 3-member Tie-Breaker Committee strictly excluding Worker A,
        # Colluding Verifier B, and Challenger C!
        vrf_committee = v2.select_vrf_verifiers(
            self.engine,
            anchor_block_hash=self.anchor_hash,
            job_id=f"{job_id}|tiebreak",
            worker_pubkey=worker_a.pubkey_hex,
            required_weights_sha256=self.honest_weights_sha,
            required_template_sha256=self.honest_template_sha,
            candidates=[
                worker_a.candidate_dict(),
                colluder_b.candidate_dict(),
                challenger_c.candidate_dict(),
                peers["tb1"].candidate_dict(),
                peers["tb2"].candidate_dict(),
                peers["tb3"].candidate_dict(),
            ],
            count=3,
            exclude_pubkeys={worker_a.pubkey_hex, colluder_b.pubkey_hex, challenger_c.pubkey_hex},
        )
        committee_pubkeys = [entry["candidate"]["pubkey_hex"] for entry in vrf_committee]
        committee_clean = (
            len(vrf_committee) == 3
            and worker_a.pubkey_hex not in committee_pubkeys
            and colluder_b.pubkey_hex not in committee_pubkeys
            and challenger_c.pubkey_hex not in committee_pubkeys
        )

        # Even if 1 of 3 tie-breakers were Byzantine (agrees with cartel), 2 of 3 honest still satisfy 3*2 >= 2*3!
        byzantine_committee_votes = [
            {
                "member_id": vrf_committee[0]["candidate"]["peer_id"],
                "pubkey_hex": vrf_committee[0]["candidate"]["pubkey_hex"],
                "observed_token": dispute["true_top1_token"],
                "margin_gap_milli": 2_450,
            },
            {
                "member_id": vrf_committee[1]["candidate"]["peer_id"],
                "pubkey_hex": vrf_committee[1]["candidate"]["pubkey_hex"],
                "observed_token": dispute["true_top1_token"],
                "margin_gap_milli": 2_380,
            },
            {
                "member_id": vrf_committee[2]["candidate"]["peer_id"],
                "pubkey_hex": vrf_committee[2]["candidate"]["pubkey_hex"],
                "observed_token": dispute["claimed_token"],
                "margin_gap_milli": 0,
            },
        ]

        # Step 4a: First verify conflicted committee injection (colluder slipping into tie-breakers)
        # is rejected atomically (403) BEFORE adjudicating with the clean VRF committee!
        conflicted_rejected = False
        try:
            gate.resolve_open_challenge(
                job_id,
                dispute,
                [
                    {"member_id": colluder_b.peer_id, "pubkey_hex": colluder_b.pubkey_hex, "observed_token": dispute["claimed_token"], "margin_gap_milli": 0},
                    {"member_id": peers["tb1"].peer_id, "pubkey_hex": peers["tb1"].pubkey_hex, "observed_token": dispute["true_top1_token"], "margin_gap_milli": 2_400},
                    {"member_id": peers["tb2"].peer_id, "pubkey_hex": peers["tb2"].pubkey_hex, "observed_token": dispute["true_top1_token"], "margin_gap_milli": 2_400},
                ],
                peers["settler"],
            )
        except GateRejection as exc:
            conflicted_rejected = exc.status == 403 and exc.code == "INVALID_COMMITTEE_MEMBER"

        # Step 4b: Adjudicate with clean VRF committee -> BOTH Worker A AND Colluding Attester B
        # are slashed, Buyer refunded 100%, Honest Challenger C paid exact 50% slash bounty!
        res = gate.resolve_open_challenge(
            job_id,
            dispute,
            byzantine_committee_votes,
            peers["settler"],
            reason_codes=["WORKER_ATTESTER_COLLUSION_PROVEN"],
        )

        snap = gate.ledger.snapshot()
        expected_escrow = DEFAULT_JOB_BOUNTY_SATS + DEFAULT_VERIFIER_BOUNTY_SATS
        expected_slashed = 2 * DEFAULT_BOND_SATS
        expected_bounty = (expected_slashed * DEFAULT_CHALLENGER_BOUNTY_BPS) // 10_000
        expected_burn = expected_slashed - expected_bounty

        subchecks = {
            "colluding_pair_held_in_open_challenger_window": entered_window and colluding_reexec["verdict"] == "MATCH",
            "vrf_tiebreaker_excludes_worker_attester_challenger": committee_clean,
            "bft_2_of_3_supermajority_confirms_fraud": (
                res["bisection"]["verdict"] == "FRAUD_CONFIRMED"
                and res["bisection"]["confirm_fraud_votes"] == 2
                and res["bisection"]["committee_size"] == 3
            ),
            "both_worker_and_colluding_attester_slashed": (
                set(res["slashed_peers"]) == {worker_a.peer_id, colluder_b.peer_id}
                and worker_a.status == "SLASHED"
                and colluder_b.status == "SLASHED"
                and res["slashed_bond_sats"] == expected_slashed
            ),
            "buyer_refunded_100pct": res["buyer_refund_sats"] == expected_escrow,
            "honest_challenger_paid_positive_bounty": (
                res["challenger_bounty_sats"] == expected_bounty
                and snap["balances"].get(f"payout:{challenger_c.peer_id}") == expected_bounty
            ),
            "slash_burn_exact_zero_sum": res["slash_burn_sats"] == expected_burn and snap["supply_drift"] == 0,
            "conflicted_committee_member_rejected_403": conflicted_rejected,
        }
        return AttackVectorResult(
            vector_num=10,
            vector_id="V10_COLLUSION_CAUGHT_BY_HONEST_CHALLENGER",
            name="2-Peer Worker+Attester Collusion Caught by 1 Honest Challenger",
            attack_surface="Open Challenger Window + p4i_dispute_step + VRF 2/3 Tie-Breaker Dual Slash",
            rejected_fail_closed=all(subchecks.values()),
            rejection_codes=["WORKER_ATTESTER_COLLUSION_PROVEN", "COLLUDING_ATTESTER_SLASHED", "INVALID_COMMITTEE_MEMBER"],
            http_status=409,
            slashed_peers=res["slashed_peers"],
            slashed_bond_sats=res["slashed_bond_sats"],
            buyer_refund_sats=res["buyer_refund_sats"],
            challenger_bounty_sats=res["challenger_bounty_sats"],
            slash_burn_sats=res["slash_burn_sats"],
            supply_drift=snap["supply_drift"],
            mutations_tested=2,
            mutations_rejected=sum(1 for ok in (
                subchecks["both_worker_and_colluding_attester_slashed"],
                subchecks["conflicted_committee_member_rejected_403"],
            ) if ok),
            subchecks=subchecks,
            details={
                "first_divergent_index": dispute["first_divergent_index"],
                "claimed_token": dispute["claimed_token"],
                "true_top1_token": dispute["true_top1_token"],
                "cartel_net_pnl_sats": -expected_slashed,
                "challenger_net_pnl_sats": expected_bounty,
                "buyer_net_loss_sats": 0,
            },
        )

    # ------------------------------------------------------------------
    # Full 10-Vector Suite Runner
    # ------------------------------------------------------------------
    def run_all(self) -> FuzzerReport:
        t0 = time.perf_counter()
        pos = self.run_positive_control()
        vectors = [
            self.attack_01_self_verification(),
            self.attack_02_forged_model_weights(),
            self.attack_03_silent_chat_template_swap(),
            self.attack_04_context_truncation(),
            self.attack_05_lazy_copycat_verifier(),
            self.attack_06_commit_without_reveal_griefing(),
            self.attack_07_replay_attack_409(),
            self.attack_08_sub_satoshi_conservation_drift(),
            self.attack_09_forged_bip340_signature(),
            self.attack_10_collusion_caught_by_honest_challenger(),
        ]
        elapsed_ms = int((time.perf_counter() - t0) * 1000)
        att = self.engine.shard_attestation()
        vectors_rejected = sum(1 for v in vectors if v.rejected_fail_closed)
        total_mut_tested = sum(v.mutations_tested for v in vectors)
        total_mut_rejected = sum(v.mutations_rejected for v in vectors)
        final_drift = int(pos["supply_drift"]) + sum(v.supply_drift for v in vectors)

        return FuzzerReport(
            suite_name=SUITE_NAME,
            suite_version=SUITE_VERSION,
            protocol_version=v2.P4I_V2_VERSION,
            seed=self.seed,
            trials_per_vector=self.trials_per_vector,
            shard_sha256=str(att["shard_sha256"]),
            shard_tensors=int(att["tensor_count"]),
            hashlib_loaded=("hashlib" in sys.modules and sys.modules["hashlib"] is not None),
            positive_control_passed=bool(pos["passed"]),
            vectors_total=len(vectors),
            vectors_rejected=vectors_rejected,
            all_fail_closed=(bool(pos["passed"]) and vectors_rejected == len(vectors) and final_drift == 0),
            total_mutations_tested=total_mut_tested,
            total_mutations_rejected=total_mut_rejected,
            final_supply_drift=final_drift,
            elapsed_ms=elapsed_ms,
            honesty_non_claims=list(HONESTY_NON_CLAIMS),
            positive_control=pos,
            vectors=vectors,
        )


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def format_report_text(report: FuzzerReport) -> str:
    lines = [
        f"=== {report.suite_name} v{report.suite_version} ({report.protocol_version}) ===",
        f"Shard: {report.shard_sha256[:8]}...{report.shard_sha256[-4:]} ({report.shard_tensors} tensors) | "
        f"hashlib_loaded={report.hashlib_loaded} | seed={report.seed}",
        f"Positive Control (Honest Baseline): {'PASS' if report.positive_control_passed else 'FAIL'} "
        f"(drift={report.positive_control['supply_drift']})",
        "",
    ]
    for v in report.vectors:
        tag = "PASS [FAIL-CLOSED]" if v.rejected_fail_closed else "FAIL [BYPASS!]"
        lines.append(
            f"  [{v.vector_num:02d}] {tag} {v.name} | "
            f"status={v.http_status} | mut={v.mutations_rejected}/{v.mutations_tested} | "
            f"slashed={v.slashed_bond_sats} sats | refund={v.buyer_refund_sats} sats | "
            f"drift={v.supply_drift}"
        )
    lines.extend(
        [
            "",
            f"Summary: {report.vectors_rejected}/{report.vectors_total} vectors fail-closed | "
            f"mutations={report.total_mutations_rejected}/{report.total_mutations_tested} | "
            f"supply_drift={report.final_supply_drift} | elapsed={report.elapsed_ms}ms",
        ]
    )
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="10-Vector p4i/v2 Consensus Adversarial Fuzzer Suite")
    p.add_argument("--seed", type=int, default=1337, help="Deterministic PRNG fuzz seed (default: 1337)")
    p.add_argument("--trials", type=int, default=5, help="Randomized mutation trials per vector (default: 5)")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON report to stdout")
    p.add_argument("--out", type=str, default="", help="Optional path to write JSON report")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    with SybilAttackFuzzer(seed=args.seed, trials_per_vector=args.trials) as fuzzer:
        report = fuzzer.run_all()
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(json.dumps(report.to_dict(), indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.as_json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_report_text(report))
    return 0 if report.all_fail_closed else 1


if __name__ == "__main__":
    raise SystemExit(main())
