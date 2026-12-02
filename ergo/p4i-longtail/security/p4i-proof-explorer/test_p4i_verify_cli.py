#!/usr/bin/env python3
"""Comprehensive Offline Verification & Adversarial Test Suite for `p4i_verify_cli.py`.

Tests:
  1. Strict 9-module crypto poison subprocess (`hashlib`/`_hashlib`/`_sha256`/
     `_sha512`/`_sha3`/`_blake2`/`_md5`/`_sha1`/`hmac` = `None`) + BIP-340 Vector 0.
  2. Real `pay4vwork/live-stack/LIVE-PAY4VWORK-RECEIPT.json` verification +
     `--ablate round` rejection + 1-byte tamper rejection.
  3. Full synthetic `p4i/v2` honest settlement receipt (commit-reveal, VRF ticket,
     PoGT Merkle tree & inclusion proof, BIP-340 worker/verifier/buyer/settler sigs,
     direct & BIP-341 TapTweak Bech32m `bc1p...` bonds, exact-int zero-sum conservation)
     + `--ablate=round` rejection.
  4. Synthetic `p4i/v2` model-substitution `p4i_dispute_step` fraud proof + 3-peer
     Tie-Breaker committee exact-integer >=2/3 supermajority + deterministic bond
     slash & 100% buyer refund + standalone `p4i_dispute_step` envelope audit.
  5. 12-vector 1-byte tamper & adversarial rejection matrix (sig flip, commit tamper,
     output tamper, copycat phase order, commit-without-reveal griefing, PoGT Merkle
     tamper, PoGT commitment tamper, Bech32m bond tamper, self-verification, dispute
     prefix & committee tamper, +1 sat conservation drift & float injection).
  6. Fail-closed empty/malformed/missing input checks, stdin mode & CLI exit codes.
  7. AST zero-hashlib check, zero `__pycache__`, zero local paths, and
     `candor_hygiene_gate.py --fail-on warn` = `PASS (0/0/0)`.
"""
from __future__ import annotations

import ast
import copy
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import p4i_verify_cli as cli  # noqa: E402


# ---------------------------------------------------------------------------
# Deterministic Synthetic `p4i/v2` Receipt Builders (Strictly In Weights)
# ---------------------------------------------------------------------------

def _flip_hex_byte(hex_str: str, byte_index: int = 0) -> str:
    raw = bytearray(bytes.fromhex(hex_str))
    raw[byte_index % len(raw)] ^= 0x01
    return raw.hex()


def _keypair(engine: cli.WeightCircuitVerifier, label: str) -> tuple[bytes, str]:
    sec = engine.sha256_full(f"p4i-proof-explorer/test-key|{label}".encode("utf-8"))
    pub_b, _ = cli.compute_xonly_pubkey(sec)
    return sec, pub_b.hex()


def _sign_v2_envelope(
    engine: cli.WeightCircuitVerifier,
    body: dict[str, Any],
    seckey: bytes,
) -> dict[str, Any]:
    out = {k: v for k, v in body.items() if k not in ("envelope_id", "sig_bip340")}
    out["v"] = cli.P4I_V2_VERSION
    env_id = cli.compute_p4i_v2_envelope_id(engine, out)
    out["envelope_id"] = env_id
    out["sig_bip340"] = cli.sign_schnorr(
        engine, seckey, b"p4i/v2/sig|" + bytes.fromhex(env_id)
    ).hex()
    return out


def _build_pogt_bundle(
    engine: cli.WeightCircuitVerifier,
    final_answer: str,
    verdict: str = "GROUNDED_PASS",
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any], str]:
    steps = [
        {"index": 0, "kind": "thought_chunk", "dialect": "qwen", "text": "Compute sha256 in circuit weights."},
        {"index": 1, "kind": "tool_call", "dialect": "qwen", "call_index": 0, "tool_name": "sha256", "arguments": {"text": "abc"}},
        {"index": 2, "kind": "tool_result", "dialect": "qwen", "call_index": 0, "tool_name": "sha256", "result": {"digest": cli.KAT_SHA256_ABC}},
        {"index": 3, "kind": "final_answer", "dialect": "qwen", "text": final_answer},
    ]
    tree = cli.compute_pogt_merkle_tree(engine, steps)
    root_hex = tree["merkle_root"]
    root_b = bytes.fromhex(root_hex)
    v_byte = cli.POGT_VERDICT_BYTE[verdict]
    preimage = cli.DOMAIN_COMMITMENT + bytes([1, v_byte]) + root_b + struct.pack(">IIII", len(steps), 1, 0, 0)
    commitment = {
        "protocol": "qwg",
        "tag": "qwg/pogt",
        "version": 1,
        "verdict": verdict,
        "dialect": "qwen",
        "merkle_root": root_hex,
        "commitment_hash": engine.sha256_bytes(preimage).hex(),
        "op_return_hex": (cli.OP_RETURN_MAGIC_POGT + bytes([v_byte]) + root_b).hex(),
        "op_return_bytes": 38,
        "step_count": len(steps),
        "checks": {
            "crypto_verified": 1,
            "crypto_failed": 0,
            "catalog_verified": 1,
            "catalog_unknown": 0,
            "policy_violations": 0,
        },
        "in_weights": True,
    }
    return steps, commitment, tree["inclusion_proofs"][-1], root_hex


def build_synthetic_honest_v2_receipt(engine: cli.WeightCircuitVerifier) -> dict[str, Any]:
    """Construct a complete, cryptographically valid `p4i/v2` honest settlement receipt."""
    buyer_sec, buyer_pub = _keypair(engine, "buyer-honest")
    worker_sec, worker_pub = _keypair(engine, "worker-a-honest")
    verifier_sec, verifier_pub = _keypair(engine, "verifier-b-honest")
    settler_sec, settler_pub = _keypair(engine, "settler-honest")

    # Worker A uses direct x-only P2TR bond; Verifier B uses BIP-341 TapTweak P2TR bond!
    worker_bond_addr = cli.encode_p2tr_address(bytes.fromhex(worker_pub))
    verifier_tweaked_pub = cli.taproot_tweak_xonly_pubkey(engine, bytes.fromhex(verifier_pub), b"")
    assert verifier_tweaked_pub is not None
    verifier_bond_addr = cli.encode_p2tr_address(verifier_tweaked_pub)

    job_id = "p4i-v2-honest-0001"
    anchor_height = 14_402
    anchor_hash = engine.sha256_full(f"p4i/v2/anchor-block|{anchor_height}".encode("utf-8")).hex()
    weights_sha = engine.sha256_full(b"model:Inkling-2-Mini-QWork-IQ4:weights").hex()
    tpl_sha = engine.sha256_full(b"model:Inkling-2-Mini-QWork-IQ4:chat_template").hex()

    context_msgs = [
        {"role": "system", "content": "Be factual and deterministic."},
        {"role": "user", "content": "Compute SHA-256 of abc in circuit weights."},
    ]
    decoding_spec = {"temperature": 0, "seed": 42, "max_tokens": 64, "top_k": 1}
    ctx_sha = cli.compute_p4i_v2_context_sha256(
        engine, context_msgs, decoding_spec, anchor_block_height=anchor_height, anchor_block_hash=anchor_hash
    )
    vrf_seed = engine.sha256_full(f"p4i/v2/vrf-seed|{anchor_hash}|{job_id}".encode("utf-8")).hex()

    job_env = _sign_v2_envelope(
        engine,
        {
            "op": "job",
            "job_id": job_id,
            "buyer_pubkey": buyer_pub,
            "advertised_model_id": "Inkling-2-Mini-QWork-IQ4",
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "vrf_seed_sha256": vrf_seed,
            "commit_reveal_required": True,
            "challenger_window_blocks": 6,
            "context_messages": context_msgs,
            "context_sha256": ctx_sha,
            "decoding_spec": decoding_spec,
            "bounty_sats": 1_000,
            "verifier_bounty_sats": 250,
            "min_reexec_verifiers": 1,
            "timestamp": 1796170000,
        },
        buyer_sec,
    )

    provider_a = _sign_v2_envelope(
        engine,
        {
            "op": "provider",
            "job_id": "",
            "worker_id": "peer-a-inkling",
            "model_id": "Inkling-2-Mini-QWork-IQ4",
            "lab": "Inkling",
            "dialect": "qwen",
            "pubkey_hex": worker_pub,
            "bond_address": worker_bond_addr,
            "bond_sats": 100_000,
            "quote_sats": 1_000,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "shard_sha256": cli.CANONICAL_SHARD_SHA256,
            "inbound_ports_required": 0,
            "timestamp": 1796169900,
        },
        worker_sec,
    )
    provider_b = _sign_v2_envelope(
        engine,
        {
            "op": "provider",
            "job_id": "",
            "worker_id": "peer-b-inkling",
            "model_id": "Inkling-2-Mini-QWork-IQ4",
            "lab": "Inkling",
            "dialect": "qwen",
            "pubkey_hex": verifier_pub,
            "bond_address": verifier_bond_addr,
            "bond_sats": 200_000,
            "quote_sats": 1_000,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "shard_sha256": cli.CANONICAL_SHARD_SHA256,
            "inbound_ports_required": 0,
            "timestamp": 1796169901,
        },
        verifier_sec,
    )

    answer = f"SHA-256('abc') = {cli.KAT_SHA256_ABC}"
    out_sha = engine.sha256_full(answer.encode("utf-8")).hex()
    tool_events = [
        {"call_index": 0, "tool": "sha256", "args": {"text": "abc"}, "digest": cli.KAT_SHA256_ABC, "anchor_height": anchor_height}
    ]
    tool_root = cli.compute_tool_transcript_merkle_root(engine, tool_events)
    pogt_steps, pogt_commit, pogt_proof, pogt_root = _build_pogt_bundle(engine, answer)

    lp_a = [-12, -5, -18, -3]
    lp_b = [-12, -5, -18, -3]
    lp_root_a = cli.compute_logprob_root(engine, lp_a)
    lp_root_b = cli.compute_logprob_root(engine, lp_b)

    salt_a = engine.sha256_bytes(b"salt-worker-a-0001").hex()
    salt_b = engine.sha256_bytes(b"salt-verifier-b-0001").hex()

    c_hash_a = cli.compute_commit_hash(
        engine, job_id=job_id, pubkey_hex=worker_pub, salt_hex=salt_a, output_sha256=out_sha, logprob_root=lp_root_a
    )
    c_hash_b = cli.compute_commit_hash(
        engine, job_id=job_id, pubkey_hex=verifier_pub, salt_hex=salt_b, output_sha256=out_sha, logprob_root=lp_root_b
    )

    commit_a = _sign_v2_envelope(
        engine,
        {
            "op": "commit",
            "job_id": job_id,
            "role": "worker",
            "peer_id": "peer-a-inkling",
            "pubkey_hex": worker_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "commit_hash": c_hash_a,
            "reveal_bond_sats": 10_000,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "phase_seq": 1,
            "timestamp": 1796170010,
        },
        worker_sec,
    )
    commit_b = _sign_v2_envelope(
        engine,
        {
            "op": "commit",
            "job_id": job_id,
            "role": "verifier",
            "peer_id": "peer-b-inkling",
            "pubkey_hex": verifier_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "commit_hash": c_hash_b,
            "reveal_bond_sats": 10_000,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "phase_seq": 1,
            "timestamp": 1796170011,
        },
        verifier_sec,
    )

    claim_id_a = f"clm-{engine.sha256_full(f'{job_id}|{worker_pub}|{out_sha}|{pogt_root}'.encode('utf-8')).hex()[:16]}"
    claim_id_b = f"clm-{engine.sha256_full(f'{job_id}|{verifier_pub}|{out_sha}|{pogt_root}'.encode('utf-8')).hex()[:16]}"

    reveal_a = _sign_v2_envelope(
        engine,
        {
            "op": "reveal",
            "job_id": job_id,
            "claim_id": claim_id_a,
            "commit_envelope_id": commit_a["envelope_id"],
            "role": "worker",
            "peer_id": "peer-a-inkling",
            "pubkey_hex": worker_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "salt_hex": salt_a,
            "output_text": answer,
            "output_sha256": out_sha,
            "logprob_checkpoints": lp_a,
            "logprob_root": lp_root_a,
            "tool_transcript_merkle_root": tool_root,
            "pogt_root": pogt_root,
            "phase_seq": 2,
            "timestamp": 1796170020,
        },
        worker_sec,
    )
    reveal_b = _sign_v2_envelope(
        engine,
        {
            "op": "reveal",
            "job_id": job_id,
            "claim_id": claim_id_b,
            "commit_envelope_id": commit_b["envelope_id"],
            "role": "verifier",
            "peer_id": "peer-b-inkling",
            "pubkey_hex": verifier_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "salt_hex": salt_b,
            "output_text": answer,
            "output_sha256": out_sha,
            "logprob_checkpoints": lp_b,
            "logprob_root": lp_root_b,
            "tool_transcript_merkle_root": tool_root,
            "pogt_root": pogt_root,
            "phase_seq": 2,
            "timestamp": 1796170021,
        },
        verifier_sec,
    )

    vrf_raw = cli.compute_vrf_ticket(
        engine, anchor_block_hash=anchor_hash, job_id=job_id, pubkey_hex=verifier_pub, bond_sats=200_000
    )
    vrf_pub = {k: v for k, v in vrf_raw.items() if k != "weighted_rank_int"}

    reexec_env = _sign_v2_envelope(
        engine,
        {
            "op": "reexec",
            "job_id": job_id,
            "claim_id": claim_id_a,
            "verifier_id": "peer-b-inkling",
            "verifier_pubkey": verifier_pub,
            "verifier_commit_id": commit_b["envelope_id"],
            "verifier_reveal_id": reveal_b["envelope_id"],
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "vrf_ticket": vrf_pub,
            "verdict": "MATCH",
            "exact_match": True,
            "match_mode": "greedy_replay",
            "match_ratio_bps": 10_000,
            "first_divergent_index": None,
            "margin_gap_milli": 0,
            "eps_tie_milli": 250,
            "verifier_output_sha256": out_sha,
            "tool_transcript_merkle_root": tool_root,
            "timestamp": 1796170030,
        },
        verifier_sec,
    )

    accounting = {
        "escrow_in": 1_250,
        "slashed_bond": 0,
        "worker_payout": 1_000,
        "verifier_payout": 250,
        "challenger_bounty": 0,
        "buyer_refund": 0,
        "slash_burn": 0,
        "supply_drift": 0,
        "zero_sum_conserved": True,
    }
    settle_env = _sign_v2_envelope(
        engine,
        {
            "op": "settle",
            "job_id": job_id,
            "claim_id": claim_id_a,
            "verdict": "CONSENSUS_VERIFIED_SETTLED",
            "commit_reveal_verified": True,
            "vrf_verified": True,
            "bisection_result": None,
            "accounting": accounting,
            "fraud_proof": None,
            "settler_pubkey": settler_pub,
            "timestamp": 1796170040,
        },
        settler_sec,
    )

    worker_receipt_sig = cli.sign_schnorr(
        engine, worker_sec, cli.settlement_signing_message(job_id, pogt_root, out_sha)
    ).hex()

    return {
        "schema": "p4i/v2-settlement-receipt/1",
        "consensus_protocol": cli.P4I_V2_VERSION,
        "job_id": job_id,
        "shard_attestation": engine.shard_attestation(),
        "providers": [provider_a, provider_b],
        "job": job_env,
        "commits": [commit_a, commit_b],
        "reveals": [reveal_a, reveal_b],
        "tool_events": tool_events,
        "reexecs": [reexec_env],
        "pogt_root": pogt_root,
        "pogt_steps": pogt_steps,
        "pogt_commitment": pogt_commit,
        "pogt_final_step_proof": pogt_proof,
        "output_hash": out_sha,
        "worker_pubkey_hex": worker_pub,
        "worker_signature_hex": worker_receipt_sig,
        "settle": settle_env,
    }


def build_synthetic_dispute_slash_v2_receipt(engine: cli.WeightCircuitVerifier) -> dict[str, Any]:
    """Construct a complete `p4i/v2` model-substitution `p4i_dispute_step` fraud-proof & slash receipt."""
    buyer_sec, buyer_pub = _keypair(engine, "buyer-dispute")
    rogue_sec, rogue_pub = _keypair(engine, "rogue-worker-a")
    challenger_sec, challenger_pub = _keypair(engine, "honest-challenger-b")
    tb1_sec, tb1_pub = _keypair(engine, "tiebreaker-1")
    tb2_sec, tb2_pub = _keypair(engine, "tiebreaker-2")
    tb3_sec, tb3_pub = _keypair(engine, "tiebreaker-3")
    settler_sec, settler_pub = _keypair(engine, "settler-dispute")

    job_id = "p4i-v2-dispute-0002"
    anchor_height = 14_403
    anchor_hash = engine.sha256_full(f"p4i/v2/anchor-block|{anchor_height}".encode("utf-8")).hex()
    weights_sha = engine.sha256_full(b"model:Inkling-2-Mini-QWork-IQ4:weights").hex()
    tpl_sha = engine.sha256_full(b"model:Inkling-2-Mini-QWork-IQ4:chat_template").hex()

    rogue_answer = "Independent same-model verification guarantees cheap shortcut token substitution."
    true_answer = "Independent same-model verification checks exact prefix logprob consistency."
    rogue_sha = engine.sha256_full(rogue_answer.encode("utf-8")).hex()
    true_sha = engine.sha256_full(true_answer.encode("utf-8")).hex()

    _, pogt_commit, pogt_proof, pogt_root = _build_pogt_bundle(engine, rogue_answer)
    tool_root = cli.compute_tool_transcript_merkle_root(engine, [])
    lp_rogue = [-10, -12, -15, -4500]
    lp_true = [-10, -12, -15, -20]
    lp_root_rogue = cli.compute_logprob_root(engine, lp_rogue)
    lp_root_true = cli.compute_logprob_root(engine, lp_true)

    salt_r = engine.sha256_bytes(b"salt-rogue-0002").hex()
    salt_c = engine.sha256_bytes(b"salt-challenger-0002").hex()

    commit_r = _sign_v2_envelope(
        engine,
        {
            "op": "commit",
            "job_id": job_id,
            "role": "worker",
            "peer_id": "rogue-worker-a",
            "pubkey_hex": rogue_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "commit_hash": cli.compute_commit_hash(
                engine, job_id=job_id, pubkey_hex=rogue_pub, salt_hex=salt_r, output_sha256=rogue_sha, logprob_root=lp_root_rogue
            ),
            "reveal_bond_sats": 10_000,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "phase_seq": 1,
            "timestamp": 1796171010,
        },
        rogue_sec,
    )
    commit_c = _sign_v2_envelope(
        engine,
        {
            "op": "commit",
            "job_id": job_id,
            "role": "verifier",
            "peer_id": "honest-challenger-b",
            "pubkey_hex": challenger_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "commit_hash": cli.compute_commit_hash(
                engine, job_id=job_id, pubkey_hex=challenger_pub, salt_hex=salt_c, output_sha256=true_sha, logprob_root=lp_root_true
            ),
            "reveal_bond_sats": 10_000,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "phase_seq": 1,
            "timestamp": 1796171011,
        },
        challenger_sec,
    )

    claim_id_r = f"clm-{engine.sha256_full(f'{job_id}|{rogue_pub}|{rogue_sha}|{pogt_root}'.encode('utf-8')).hex()[:16]}"
    claim_id_c = f"clm-{engine.sha256_full(f'{job_id}|{challenger_pub}|{true_sha}|{pogt_root}'.encode('utf-8')).hex()[:16]}"

    reveal_r = _sign_v2_envelope(
        engine,
        {
            "op": "reveal",
            "job_id": job_id,
            "claim_id": claim_id_r,
            "commit_envelope_id": commit_r["envelope_id"],
            "role": "worker",
            "peer_id": "rogue-worker-a",
            "pubkey_hex": rogue_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "salt_hex": salt_r,
            "output_text": rogue_answer,
            "output_sha256": rogue_sha,
            "logprob_checkpoints": lp_rogue,
            "logprob_root": lp_root_rogue,
            "tool_transcript_merkle_root": tool_root,
            "pogt_root": pogt_root,
            "phase_seq": 2,
            "timestamp": 1796171020,
        },
        rogue_sec,
    )
    reveal_c = _sign_v2_envelope(
        engine,
        {
            "op": "reveal",
            "job_id": job_id,
            "claim_id": claim_id_c,
            "commit_envelope_id": commit_c["envelope_id"],
            "role": "verifier",
            "peer_id": "honest-challenger-b",
            "pubkey_hex": challenger_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "salt_hex": salt_c,
            "output_text": true_answer,
            "output_sha256": true_sha,
            "logprob_checkpoints": lp_true,
            "logprob_root": lp_root_true,
            "tool_transcript_merkle_root": tool_root,
            "pogt_root": pogt_root,
            "phase_seq": 2,
            "timestamp": 1796171021,
        },
        challenger_sec,
    )

    cmp_res = cli.compare_outputs_dual(
        rogue_answer,
        true_answer,
        worker_logprobs_milli=lp_rogue,
        verifier_logprobs_milli=lp_true,
        eps_tie_milli=250,
    )
    t_star = cmp_res["first_divergent_index"]
    assert t_star is not None
    prefix_sha = engine.sha256_full(
        b"p4i/v2/prefix|" + cli.canonical_json_bytes(cmp_res["prefix_tokens"])
    ).hex()

    dispute_step = _sign_v2_envelope(
        engine,
        {
            "op": "dispute_step",
            "job_id": job_id,
            "claim_id": claim_id_r,
            "challenger_id": "honest-challenger-b",
            "challenger_pubkey": challenger_pub,
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "first_divergent_index": t_star,
            "prefix_token_count": t_star,
            "prefix_sha256": prefix_sha,
            "claimed_token": cmp_res["claimed_token"],
            "true_top1_token": cmp_res["true_top1_token"],
            "margin_gap_milli": cmp_res["margin_gap_milli"],
            "eps_tie_milli": 250,
            "match_ratio_bps": cmp_res["match_ratio_bps"],
            "worker_output_sha256": rogue_sha,
            "challenger_output_sha256": true_sha,
            "colluding_verifier_ids": [],
            "timestamp": 1796171030,
        },
        challenger_sec,
    )

    # 3 distinct Tie-Breaker committee members sign independent votes!
    committee_votes: list[dict[str, Any]] = []
    for mid, sec, pub in (
        ("tb-1", tb1_sec, tb1_pub),
        ("tb-2", tb2_sec, tb2_pub),
        ("tb-3", tb3_sec, tb3_pub),
    ):
        vote_body = {
            "member_id": mid,
            "pubkey_hex": pub,
            "observed_token": cmp_res["true_top1_token"],
            "margin_gap_milli": 4480,
            "vote": "CONFIRM_FRAUD",
        }
        vote_sig = cli.sign_schnorr(
            engine, sec, b"p4i/v2/vote|" + cli.canonical_json_bytes(vote_body)
        ).hex()
        vote_body["sig_bip340"] = vote_sig
        committee_votes.append(vote_body)

    bisection_result = {
        "verdict": "FRAUD_CONFIRMED",
        "committee_size": 3,
        "confirm_fraud_votes": 3,
        "confirm_honest_votes": 0,
        "supermajority_rule": "exact_integer: 3 * agree >= 2 * total",
        "first_divergent_index": t_star,
        "prefix_sha256": prefix_sha,
        "votes": committee_votes,
    }

    slash_env = _sign_v2_envelope(
        engine,
        {
            "op": "slash",
            "job_id": job_id,
            "claim_id": claim_id_r,
            "slashed_peer_ids": ["rogue-worker-a"],
            "slashed_pubkeys": [rogue_pub],
            "reason_codes": ["MODEL_SUBSTITUTION_CONFIRMED"],
            "slashed_bond_sats": 100_000,
            "buyer_refund_sats": 1_250,
            "challenger_bounty_sats": 50_000,
            "slash_burn_sats": 50_000,
            "dispute_step_id": dispute_step["envelope_id"],
            "first_divergent_index": t_star,
            "fraud_proof_hash": dispute_step["envelope_id"],
            "settler_pubkey": settler_pub,
            "timestamp": 1796171040,
        },
        settler_sec,
    )

    # Combined exact-integer conservation: escrow_in(1250) + slashed_bond(100000) == buyer_refund(1250) + challenger_bounty(50000) + slash_burn(50000)
    accounting = {
        "escrow_in": 1_250,
        "slashed_bond": 100_000,
        "worker_payout": 0,
        "verifier_payout": 0,
        "buyer_refund": 1_250,
        "challenger_bounty": 50_000,
        "slash_burn": 50_000,
        "supply_drift": 0,
        "zero_sum_conserved": True,
    }
    settle_env = _sign_v2_envelope(
        engine,
        {
            "op": "settle",
            "job_id": job_id,
            "claim_id": claim_id_r,
            "verdict": "MODEL_SUBSTITUTION_SLASHED",
            "commit_reveal_verified": True,
            "vrf_verified": True,
            "bisection_result": bisection_result,
            "accounting": accounting,
            "fraud_proof": {"dispute_step_id": dispute_step["envelope_id"], "first_divergent_index": t_star},
            "settler_pubkey": settler_pub,
            "timestamp": 1796171041,
        },
        settler_sec,
    )

    job_env = _sign_v2_envelope(
        engine,
        {
            "op": "job",
            "job_id": job_id,
            "buyer_pubkey": buyer_pub,
            "advertised_model_id": "Inkling-2-Mini-QWork-IQ4",
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": tpl_sha,
            "anchor_block_height": anchor_height,
            "anchor_block_hash": anchor_hash,
            "bounty_sats": 1_000,
            "verifier_bounty_sats": 250,
            "min_reexec_verifiers": 1,
            "timestamp": 1796171000,
        },
        buyer_sec,
    )

    return {
        "schema": "p4i/v2-settlement-receipt/1",
        "consensus_protocol": cli.P4I_V2_VERSION,
        "job_id": job_id,
        "shard_attestation": engine.shard_attestation(),
        "bonds": [
            {
                "peer_id": "rogue-worker-a",
                "pubkey_hex": rogue_pub,
                "bond_address": cli.encode_p2tr_address(bytes.fromhex(rogue_pub)),
                "bond_sats": 100_000,
            },
            {
                "peer_id": "honest-challenger-b",
                "pubkey_hex": challenger_pub,
                "bond_address": cli.encode_p2tr_address(bytes.fromhex(challenger_pub)),
                "bond_sats": 100_000,
            },
        ],
        "job": job_env,
        "commits": [commit_r, commit_c],
        "reveals": [reveal_r, reveal_c],
        "dispute_step": dispute_step,
        "bisection_result": bisection_result,
        "pogt_root": pogt_root,
        "pogt_commitment": pogt_commit,
        "pogt_final_step_proof": pogt_proof,
        "slash": slash_env,
        "settle": settle_env,
    }


# ---------------------------------------------------------------------------
# Test Suite
# ---------------------------------------------------------------------------

class TestP4IProofExplorerCLI(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = cli.WeightCircuitVerifier()
        cls.honest_v2 = build_synthetic_honest_v2_receipt(cls.engine)
        cls.dispute_v2 = build_synthetic_dispute_slash_v2_receipt(cls.engine)
        cls.repo_root = cli._discover_repo_root(HERE)
        cls.live_receipt_path = (
            cls.repo_root / "pay4vwork" / "live-stack" / "LIVE-PAY4VWORK-RECEIPT.json"
            if cls.repo_root is not None
            else None
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    def _run_cli(self, *args: str, stdin_text: str | None = None) -> tuple[int, str, str]:
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "p4i_verify_cli.py"), *args],
            input=stdin_text,
            capture_output=True,
            text=True,
            timeout=90,
        )
        return proc.returncode, proc.stdout, proc.stderr

    # 1. Strict 9-Module Crypto Poison Subprocess + Official BIP-340 Vector 0
    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            receipt_file = Path(tmpdir) / "honest_v2.json"
            receipt_file.write_text(json.dumps(self.honest_v2), encoding="utf-8")

            script = f"""
import json, sys
for _mod in ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac'):
    sys.modules[_mod] = None
sys.path.insert(0, {str(HERE)!r})
import p4i_verify_cli as cli

assert cli.loaded_poisoned_crypto_modules() == []
with cli.WeightCircuitVerifier() as eng:
    assert eng.sha256_bytes(b"abc").hex() == {cli.KAT_SHA256_ABC!r}
    assert eng.sha256_full(b"a" * 200).hex() == {cli.KAT_SHA256_A200!r}

    # Official BIP-340 Test Vector 0 strictly inside sha256.* safetensors weights
    sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pub, _ = cli.compute_xonly_pubkey(sec)
    assert pub.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    sig = cli.sign_schnorr(eng, sec, bytes(32), bytes(32))
    assert sig.hex() == "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    assert cli.verify_schnorr(eng, pub, sig, bytes(32))

rc = cli.main([{str(receipt_file)!r}, "--quiet"])
assert rc == 0, f"Expected rc=0 under 9-module poison, got {{rc}}"
assert cli.loaded_poisoned_crypto_modules() == []
print("NINE_MODULE_POISON_PASS")
"""
            proc = subprocess.run(
                [sys.executable, "-B", "-c", script],
                capture_output=True,
                text=True,
                timeout=90,
            )
            self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            self.assertIn("NINE_MODULE_POISON_PASS", proc.stdout)

    # 2. Real LIVE-PAY4VWORK-RECEIPT.json + --ablate round + 1-byte tamper
    def test_02_real_live_receipt_and_ablate_round(self) -> None:
        if self.live_receipt_path is None or not self.live_receipt_path.is_file():
            self.skipTest("Real LIVE-PAY4VWORK-RECEIPT.json not present in workspace")

        # Intact CLI audit
        rc, out, err = self._run_cli(str(self.live_receipt_path), "--json")
        self.assertEqual(rc, 0, msg=f"STDERR:\n{err}\nSTDOUT:\n{out}")
        rep = json.loads(out)
        self.assertEqual(rep["verdict"], "VERIFIED_PASS")
        self.assertTrue(rep["verified"])
        self.assertFalse(rep["hashlib_loaded"])
        self.assertEqual(rep["summary"]["failed_checks"], 0)
        self.assertGreaterEqual(rep["summary"]["passed_checks"], 20)
        self.assertGreater(rep["weight_circuit_counters"]["sha256_block_calls"], 20)
        self.assertGreaterEqual(rep["weight_circuit_counters"]["qwork_eval_calls"], 1)

        # --ablate round rejection
        rc_ab, out_ab, err_ab = self._run_cli(str(self.live_receipt_path), "--ablate", "round", "--json")
        self.assertEqual(rc_ab, 1, msg=f"Expected ablate exit 1, got {rc_ab}\nSTDERR:\n{err_ab}")
        rep_ab = json.loads(out_ab)
        self.assertEqual(rep_ab["verdict"], "VERIFIED_FAIL")
        self.assertEqual(rep_ab["ablate_mode"], "round")
        self.assertIn("shard.sha256_kat_abc", rep_ab["failed_check_names"])
        self.assertIn("x402_qwork_live_proof.worker_sig_bip340", rep_ab["failed_check_names"])
        self.assertIn("x402_qwork_live_proof.eval[0].pogt_merkle_proof", rep_ab["failed_check_names"])

        # 1-byte tamper on copy of real LIVE-PAY4VWORK-RECEIPT.json
        live_copy = json.loads(self.live_receipt_path.read_text(encoding="utf-8"))
        live_copy["x402_qwork_live_proof"]["worker_signature_hex"] = _flip_hex_byte(
            live_copy["x402_qwork_live_proof"]["worker_signature_hex"], 0
        )
        tampered_rep = cli.audit_receipt(live_copy, self.engine)
        self.assertFalse(tampered_rep["verified"])
        self.assertIn("x402_qwork_live_proof.worker_sig_bip340", tampered_rep["failed_check_names"])

        live_drift = json.loads(self.live_receipt_path.read_text(encoding="utf-8"))
        live_drift["final_ledger"]["balances"]["worker:inkling-2-mini-iq4-live"] += 1
        drift_rep = cli.audit_receipt(live_drift, self.engine)
        self.assertFalse(drift_rep["verified"])
        self.assertIn("final_ledger.zero_sum_conservation", drift_rep["failed_check_names"])

    # 3. Synthetic Full `p4i/v2` Honest Settlement Receipt + --ablate=round
    def test_03_synthetic_p4i_v2_honest_settlement(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "honest_v2.json"
            p.write_text(json.dumps(self.honest_v2), encoding="utf-8")

            rc, out, err = self._run_cli(str(p), "--json")
            self.assertEqual(rc, 0, msg=f"STDERR:\n{err}\nSTDOUT:\n{out}")
            rep = json.loads(out)
            self.assertEqual(rep["verdict"], "VERIFIED_PASS")
            self.assertEqual(rep["detected_format"], "p4i/v2-settlement-receipt")
            self.assertEqual(rep["summary"]["failed_checks"], 0)
            cats = rep["summary"]["by_category"]
            for required_cat in (
                "shard",
                "bech32m_bonds",
                "envelopes",
                "signatures",
                "commit_reveal",
                "same_model_reexec",
                "pogt_merkle",
                "zero_sum_conservation",
            ):
                self.assertIn(required_cat, cats, msg=f"Missing audit category {required_cat}")
                self.assertEqual(cats[required_cat]["failed"], 0)
                self.assertGreater(cats[required_cat]["passed"], 0)

            # Test `--ablate=round` (equals-sign form) rejects!
            rc_ab, out_ab, _ = self._run_cli(str(p), "--ablate=round", "--json")
            self.assertEqual(rc_ab, 1)
            rep_ab = json.loads(out_ab)
            self.assertEqual(rep_ab["verdict"], "VERIFIED_FAIL")
            self.assertEqual(rep_ab["ablate_mode"], "round")
            self.assertIn("commit_reveal[worker].commit_hash", rep_ab["failed_check_names"])
            self.assertIn("pogt.tree_rebuild", rep_ab["failed_check_names"])

    # 4. Synthetic `p4i/v2` `p4i_dispute_step` Fraud Proof + 3-Peer Committee + Standalone Envelope
    def test_04_synthetic_p4i_v2_dispute_step_fraud_proof(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            p = Path(tmpdir) / "dispute_v2.json"
            p.write_text(json.dumps(self.dispute_v2), encoding="utf-8")

            rc, out, err = self._run_cli(str(p), "--json")
            self.assertEqual(rc, 0, msg=f"STDERR:\n{err}\nSTDOUT:\n{out}")
            rep = json.loads(out)
            self.assertEqual(rep["verdict"], "VERIFIED_PASS")
            self.assertEqual(rep["summary"]["failed_checks"], 0)
            self.assertIn("dispute_fraud_proof", rep["summary"]["by_category"])
            self.assertGreaterEqual(rep["summary"]["by_category"]["dispute_fraud_proof"]["passed"], 7)

            # `--ablate round` fails dispute proof!
            rc_ab, out_ab, _ = self._run_cli(str(p), "--ablate", "round", "--json")
            self.assertEqual(rc_ab, 1)
            rep_ab = json.loads(out_ab)
            self.assertEqual(rep_ab["verdict"], "VERIFIED_FAIL")
            self.assertIn("dispute_step[0].prefix_sha256", rep_ab["failed_check_names"])

            # Standalone `p4i_dispute_step` envelope file audit
            p_standalone = Path(tmpdir) / "standalone_dispute_step.json"
            p_standalone.write_text(json.dumps(self.dispute_v2["dispute_step"]), encoding="utf-8")
            rc_st, out_st, err_st = self._run_cli(str(p_standalone), "--json")
            self.assertEqual(rc_st, 0, msg=f"STDERR:\n{err_st}\nSTDOUT:\n{out_st}")
            rep_st = json.loads(out_st)
            self.assertEqual(rep_st["verdict"], "VERIFIED_PASS")
            self.assertEqual(rep_st["detected_format"], "standalone-p4i/v2-dispute_step")

    # 5. 12-Vector 1-Byte Tamper & Adversarial Rejection Matrix
    def test_05_one_byte_tamper_rejection_matrix(self) -> None:
        cases: list[tuple[str, dict[str, Any], str]] = []

        # (1) 1-byte tamper in Worker BIP-340 signature
        d1 = copy.deepcopy(self.honest_v2)
        d1["commits"][0]["sig_bip340"] = _flip_hex_byte(d1["commits"][0]["sig_bip340"], 3)
        cases.append(("worker_sig_1byte", d1, "commit[worker].sig_bip340"))

        # (2) 1-byte tamper in Verifier reexec BIP-340 signature
        d2 = copy.deepcopy(self.honest_v2)
        d2["reexecs"][0]["sig_bip340"] = _flip_hex_byte(d2["reexecs"][0]["sig_bip340"], 17)
        cases.append(("verifier_sig_1byte", d2, "reexec[0].sig_bip340"))

        # (3) 1-byte tamper in sealed commit_hash
        d3 = copy.deepcopy(self.honest_v2)
        d3["commits"][0]["commit_hash"] = _flip_hex_byte(d3["commits"][0]["commit_hash"], 0)
        cases.append(("commit_hash_1byte", d3, "commit_reveal[worker].commit_hash"))

        # (4) 1-byte tamper in reveal output_text
        d4 = copy.deepcopy(self.honest_v2)
        d4["reveals"][0]["output_text"] = d4["reveals"][0]["output_text"] + "!"
        cases.append(("reveal_output_1byte", d4, "reveal[worker].output_sha256"))

        # (5) Copycat phase-order attack (reveal opens at phase_seq == commit phase_seq)
        d5 = copy.deepcopy(self.honest_v2)
        d5["reveals"][1]["phase_seq"] = 1
        cases.append(("copycat_phase_order", d5, "commit_reveal.sealed_phase_order"))

        # (6) Commit-without-reveal griefing (verifier drops its reveal)
        d6 = copy.deepcopy(self.honest_v2)
        d6["reveals"] = [d6["reveals"][0]]
        cases.append(("commit_without_reveal", d6, "commit_reveal.completeness"))

        # (7) 1-byte tamper in PoGT Merkle sibling hash
        d7 = copy.deepcopy(self.honest_v2)
        d7["pogt_final_step_proof"]["steps"][0]["sibling"] = _flip_hex_byte(
            d7["pogt_final_step_proof"]["steps"][0]["sibling"], 5
        )
        cases.append(("pogt_merkle_sibling_1byte", d7, "pogt.pogt_final_step_proof"))

        # (8) 1-byte tamper in PoGT commitment_hash
        d8 = copy.deepcopy(self.honest_v2)
        d8["pogt_commitment"]["commitment_hash"] = _flip_hex_byte(
            d8["pogt_commitment"]["commitment_hash"], 2
        )
        cases.append(("pogt_commitment_1byte", d8, "pogt.commitment"))

        # (9) 1-byte tamper in Bech32m bc1p... bond address
        d9 = copy.deepcopy(self.honest_v2)
        addr = d9["providers"][0]["bond_address"]
        bad_ch = "q" if addr[-1] != "q" else "p"
        d9["providers"][0]["bond_address"] = addr[:-1] + bad_ch
        cases.append(("bech32m_bond_1char", d9, "providers[peer-a-inkling].bech32m"))

        # (10) Self-verification attack (verifier_pubkey == worker_pubkey)
        d10 = copy.deepcopy(self.honest_v2)
        d10["reexecs"][0]["verifier_pubkey"] = d10["reveals"][0]["pubkey_hex"]
        cases.append(("self_verification", d10, "reexec[0].anti_self_verification"))

        # (11) 1-byte tamper in p4i_dispute_step prefix_sha256 + forged committee verdict
        d11 = copy.deepcopy(self.dispute_v2)
        d11["dispute_step"]["prefix_sha256"] = _flip_hex_byte(d11["dispute_step"]["prefix_sha256"], 4)
        d11["bisection_result"]["verdict"] = "WORKER_VINDICATED"
        cases.append(("dispute_prefix_and_verdict", d11, "dispute_step[0].prefix_sha256"))

        # (12) +1 satoshi supply drift AND float injection in zero-sum conservation
        d12a = copy.deepcopy(self.honest_v2)
        d12a["settle"]["accounting"]["worker_payout"] = 1_001
        cases.append(("conservation_plus_1_sat", d12a, "settle.zero_sum_conservation"))

        d12b = copy.deepcopy(self.honest_v2)
        d12b["settle"]["accounting"]["worker_payout"] = 1000.0
        cases.append(("conservation_float_rejected", d12b, "settle.zero_sum_conservation"))

        for label, tampered_doc, expected_failed_check in cases:
            with self.subTest(vector=label):
                rep = cli.audit_receipt(tampered_doc, self.engine)
                self.assertFalse(rep["verified"], msg=f"Vector {label} unexpectedly passed!")
                self.assertEqual(rep["verdict"], "VERIFIED_FAIL")
                self.assertIn(
                    expected_failed_check,
                    rep["failed_check_names"],
                    msg=f"Vector {label} failed with {rep['failed_check_names']}, expected {expected_failed_check}",
                )

    # 6. Fail-Closed Empty/Malformed/Missing Inputs & Stdin Mode
    def test_06_fail_closed_malformed_and_cli_codes(self) -> None:
        # Empty object must fail closed (exit 1)
        rc_empty, out_empty, _ = self._run_cli("-", "--json", stdin_text="{}")
        self.assertEqual(rc_empty, 1)
        rep_empty = json.loads(out_empty)
        self.assertFalse(rep_empty["verified"])
        self.assertIn("receipt.format_recognized", rep_empty["failed_check_names"])

        # Malformed JSON -> exit 2
        rc_bad, _, _ = self._run_cli("-", "--json", stdin_text="{not-json")
        self.assertEqual(rc_bad, 2)

        # Missing file -> exit 2
        rc_miss, _, _ = self._run_cli("nonexistent_receipt_99999.json", "--json")
        self.assertEqual(rc_miss, 2)

        # Valid receipt over stdin (`-`) -> exit 0 + human output mode
        rc_ok, out_ok, err_ok = self._run_cli("-", stdin_text=json.dumps(self.honest_v2))
        self.assertEqual(rc_ok, 0, msg=f"STDERR:\n{err_ok}\nSTDOUT:\n{out_ok}")
        self.assertIn("Verdict: VERIFIED_PASS", out_ok)
        self.assertIn("hashlib_loaded=False", out_ok)

    # 7. AST Zero-Hashlib Check, OPSEC, Zero __pycache__, and Candor Hygiene Gate PASS (0/0/0)
    def test_07_opsec_and_candor_hygiene_gate(self) -> None:
        # AST verify p4i_verify_cli.py never imports any of the 9 forbidden crypto modules
        src = (HERE / "p4i_verify_cli.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = set(cli.POISONED_CRYPTO_MODULES) | {"secrets", "ssl", "urllib"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        self.assertEqual(imported & forbidden, set(), msg=f"Forbidden imports found: {imported & forbidden}")

        # Zero __pycache__ or .pyc inside owned directory
        pycache_hits = list(HERE.rglob("__pycache__")) + list(HERE.rglob("*.pyc"))
        self.assertEqual(pycache_hits, [], msg=f"Found bytecode artifacts: {pycache_hits}")

        # Run canonical candor_hygiene_gate.py --fail-on warn
        if self.repo_root is None:
            self.skipTest("Repo root not found for candor_hygiene_gate.py")
        gate_script = self.repo_root / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
        if not gate_script.is_file():
            self.skipTest("candor_hygiene_gate.py not found")

        with tempfile.TemporaryDirectory() as tmpdir:
            json_report_path = Path(tmpdir) / "candor.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    "-B",
                    str(gate_script),
                    str(HERE),
                    "--base-dir",
                    str(HERE),
                    "--fail-on",
                    "warn",
                    "--json-out",
                    str(json_report_path),
                ],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"candor_hygiene_gate failed!\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )
            gate_rep = json.loads(json_report_path.read_text(encoding="utf-8"))
            self.assertEqual(gate_rep["verdict"], "PASS")
            self.assertEqual(gate_rep["total_blockers"], 0, msg=f"Blockers: {gate_rep}")
            self.assertEqual(gate_rep["total_warnings"], 0, msg=f"Warnings: {gate_rep}")
            self.assertEqual(gate_rep["total_infos"], 0, msg=f"Infos: {gate_rep}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
