#!/usr/bin/env python3
"""Native Qwencoin Graph / `aichat.fyi` Consensus Rail (`p4i/v1`) & Same-As-Advertised Re-Execution.

Pure Python standard library + weight-resident SHA-256 / BIP-340 Schnorr
(ZERO `hashlib`, ZERO `hmac`, ZERO `secrets`, ZERO `urllib.request` — passes
9-module strict crypto poisoning).

Architecture Principles:
  1. **Zero Tunnels / Zero Reverse Proxies / Zero Inbound Ports:**
     Headless model farms behind home NAT NEVER open inbound ports. Peers poll
     public read-only `GET https://aichat.fyi/graph/feed.json` (or a local
     `qwencoind` / loopback relay mirror) and broadcast signed `p4i/v1` JSON
     envelopes via pluggable `publish_fn` (`graph_post` on local `qwencoind` or
     in-memory relay during testing — NEVER posts spam to mainnet in tests).
  2. **Same-As-Advertised Model Authenticity via Independent Re-Execution:**
     Verifying tool hashes alone does NOT prove a worker ran the advertised model
     on the full context. In `p4i/v1`, a worker's `p4i_claim` enters
     `PENDING_REEXEC_CONSENSUS` (escrow stays locked) until >= `min_reexec_verifiers`
     independent bonded peer(s) — strictly verified `verifier_pubkey != worker_pubkey`,
     `verifier.model_weights_sha256 == job.model_weights_sha256`, and
     `verifier.chat_template_sha256 == job.chat_template_sha256` — rerun the EXACT
     full `context_messages` + `decoding_spec` + tool responses on their own
     same-as-advertised model instance!
  3. **Exact-Integer Deterministic Consensus & Slashing (`0` Floats in Accounting):**
     - `MATCH` -> `CONSENSUS_VERIFIED_SETTLED`: Worker Peer A paid `worker_payout`,
       Verifier Peer B paid `verifier_bounty_sats` (`escrow_in == worker_payout +
       verifier_payout + slash_burn + buyer_refund`, `supply_drift == 0`).
     - `MISMATCH` -> Tie-Breaker Peer C (same-as-advertised 2-of-3 consensus):
       If cheater substitution confirmed -> `MODEL_SUBSTITUTION_SLASHED`:
       Dishonest worker's bond slashed, Buyer refunded 100%, honest same-model
       Challenger/Verifier peer(s) paid slash bounty (`escrow_in + slashed_bond ==
       buyer_refund + challenger_bounty + slash_burn`, `supply_drift == 0`), and
       a self-contained `MODEL_FRAUD_PROOF` is published with exact
       `first_divergent_index`!

Honesty & Scope Notice:
  Same-as-advertised consensus re-execution cryptographically binds model weight
  hashes, chat-template hashes, full context digests, signed claims, and
  independent peer re-execution outputs under slashable bonds. It relies on at
  least one honest bonded peer running the advertised weights (2-of-3 tie-break
  against single-peer equivocation/substitution) and does not claim remote
  hardware/TEE attestation.
"""
from __future__ import annotations

import json
import os
import re
import threading
import time
from typing import Any, Callable

from p4i_consensus_v2 import (
    P4I_V2_MARKER,
    P4I_V2_VERSION,
    VALID_P4I_V2_OPS,
    verify_p4i_v2_envelope,
)


P4I_VERSION = "p4i/v1"
P4I_MARKER = "P4I/1:"
DEFAULT_GRAPH_FEED_URL = "https://aichat.fyi/graph/feed.json"
DEFAULT_MIN_MATCH_BPS = 9_500          # 95.00% token match ceiling for greedy replay tolerance
DEFAULT_LOGPROB_EPS_MILLI = 250        # 0.250 nats max logprob gap (exact integer milli-nats)
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000  # 50.00% of slashed bond paid to honest verifier(s); remainder burned

VALID_P4I_OPS = ("job", "claim", "reexec", "settle")
ALL_VALID_P4I_OPS = tuple(dict.fromkeys((*VALID_P4I_V2_OPS, *VALID_P4I_OPS)))

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


def _require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _lazy_crypto_fns() -> tuple[Callable[..., bytes], Callable[..., bool], Callable[..., tuple[int, dict[str, str], bytes]]]:
    """Lazily import weight-resident BIP-340 & zero-hashlib HTTP client from `pay4vwork_network`."""
    import pay4vwork_network as p4v  # noqa: PLC0415

    return p4v.sign_schnorr, p4v.verify_schnorr, p4v.stdlib_http_request


def compute_context_sha256(
    engine: Any,
    context_messages: list[dict[str, Any]],
    decoding_spec: dict[str, Any] | None = None,
) -> str:
    """Compute canonical weight-resident SHA-256 over full `context_messages` + `decoding_spec`."""
    norm_msgs = [
        {
            "role": str(m.get("role", "user")),
            "content": str(m.get("content", "")),
        }
        for m in context_messages
        if isinstance(m, dict)
    ]
    payload: dict[str, Any] = {"context_messages": norm_msgs}
    if decoding_spec is not None:
        payload["decoding_spec"] = {
            "temperature": decoding_spec.get("temperature", 0),
            "seed": decoding_spec.get("seed", 0),
            "max_tokens": decoding_spec.get("max_tokens", 256),
            "top_k": decoding_spec.get("top_k", 1),
        }
    return engine.sha256_full(_canonical_json_bytes(payload)).hex()


def compute_envelope_id(engine: Any, envelope: dict[str, Any]) -> str:
    """Compute deterministic weight-resident SHA-256 ID over unsigned `p4i/v1` envelope body."""
    core = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    return engine.sha256_full(b"p4i/v1/env|" + _canonical_json_bytes(core)).hex()


def sign_p4i_envelope(
    engine: Any,
    envelope: dict[str, Any],
    seckey: bytes,
    *,
    sign_fn: Callable[..., bytes] | None = None,
) -> dict[str, Any]:
    """Attach canonical `envelope_id` and BIP-340 `sig_bip340` strictly in `sha256.*` weights."""
    if sign_fn is None:
        sign_fn, _, _ = _lazy_crypto_fns()
    out = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    out["v"] = P4I_VERSION
    env_id = compute_envelope_id(engine, out)
    sig_hex = sign_fn(engine, seckey, b"p4i/v1/sig|" + bytes.fromhex(env_id)).hex()
    out["envelope_id"] = env_id
    out["sig_bip340"] = sig_hex
    return out


def verify_p4i_envelope(
    engine: Any,
    envelope: dict[str, Any],
    expected_pubkey_hex: str | None = None,
    *,
    verify_fn: Callable[..., bool] | None = None,
) -> tuple[bool, str]:
    """Verify `p4i/v1` envelope structure, `envelope_id`, and BIP-340 signature strictly in weights."""
    if not isinstance(envelope, dict):
        return False, "not_a_dict"
    if envelope.get("v") != P4I_VERSION:
        return False, "invalid_version"
    op = str(envelope.get("op") or "")
    if op not in VALID_P4I_OPS:
        return False, f"invalid_op:{op}"
    env_id = str(envelope.get("envelope_id") or "").strip().lower()
    if len(env_id) != 64:
        return False, "missing_envelope_id"
    expected_id = compute_envelope_id(engine, envelope)
    if env_id != expected_id:
        return False, "envelope_id_mismatch"

    sig_hex = str(envelope.get("sig_bip340") or "").strip().lower()
    if not sig_hex:
        return True, "unsigned_envelope_id_ok" if expected_pubkey_hex is None else "missing_sig_bip340"

    pub_hex = (expected_pubkey_hex or "").strip().lower()
    if not pub_hex:
        if op == "job":
            pub_hex = str(envelope.get("buyer_pubkey") or "").strip().lower()
        elif op == "claim":
            pub_hex = str(envelope.get("worker_pubkey") or "").strip().lower()
        elif op == "reexec":
            pub_hex = str(envelope.get("verifier_pubkey") or "").strip().lower()
        elif op == "settle":
            pub_hex = str(envelope.get("settler_pubkey") or "").strip().lower()
    if len(pub_hex) != 64:
        return False, "missing_signer_pubkey"

    if verify_fn is None:
        _, verify_fn, _ = _lazy_crypto_fns()
    try:
        pub_b = bytes.fromhex(pub_hex)
        sig_b = bytes.fromhex(sig_hex)
        id_b = bytes.fromhex(env_id)
    except ValueError:
        return False, "malformed_hex"
    if not verify_fn(engine, pub_b, sig_b, b"p4i/v1/sig|" + id_b):
        return False, "invalid_bip340_signature"
    return True, "verified_in_weights"


# ---------------------------------------------------------------------------
# Exact-Integer Same-As-Advertised Re-Execution Output Comparator (ZERO Floats)
# ---------------------------------------------------------------------------

def _tokenize_canonical(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").strip())


def compare_reexec_outputs(
    worker_output: str,
    verifier_output: str,
    *,
    worker_logprobs_milli: list[int] | None = None,
    verifier_logprobs_milli: list[int] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_margin_milli: int = DEFAULT_LOGPROB_EPS_MILLI,
) -> dict[str, Any]:
    """Compare Worker Peer A output vs independent Same-As-Advertised Verifier Peer B rerun.

    Uses 100% exact integer arithmetic (basis points `0..10000` and milli-nats):
      - `exact_match`: canonical stripped outputs identical
      - `first_divergent_index`: 0-based token index `t*` of first token mismatch (`None` if identical)
      - `match_ratio_bps`: `(matching_positions * 10000) // max_len`
      - Optional `logprob_margin`: checks `max(|lp_a[i] - lp_b[i]|) <= eps_margin_milli`
    """
    _require_int(min_match_bps, "min_match_bps", minimum=0)
    _require_int(eps_margin_milli, "eps_margin_milli", minimum=0)

    w_clean = (worker_output or "").strip()
    v_clean = (verifier_output or "").strip()
    w_toks = _tokenize_canonical(w_clean)
    v_toks = _tokenize_canonical(v_clean)

    max_len = max(len(w_toks), len(v_toks))
    min_len = min(len(w_toks), len(v_toks))

    first_div: int | None = None
    matched_positions = 0
    for idx in range(min_len):
        if w_toks[idx] == v_toks[idx]:
            matched_positions += 1
        elif first_div is None:
            first_div = idx
    if first_div is None and len(w_toks) != len(v_toks):
        first_div = min_len

    exact_match = (w_clean == v_clean) and (first_div is None)
    if max_len == 0:
        match_ratio_bps = 10_000 if exact_match else 0
    else:
        match_ratio_bps = (matched_positions * 10_000) // max_len

    # Optional logprob margin verification (exact integer milli-nats)
    max_gap_milli: int | None = None
    logprob_pass = False
    if (
        isinstance(worker_logprobs_milli, list)
        and isinstance(verifier_logprobs_milli, list)
        and len(worker_logprobs_milli) > 0
        and len(worker_logprobs_milli) == len(verifier_logprobs_milli)
    ):
        gaps = [
            abs(_require_int(a, "worker_lp") - _require_int(b, "verifier_lp"))
            for a, b in zip(worker_logprobs_milli, verifier_logprobs_milli)
        ]
        max_gap_milli = max(gaps)
        logprob_pass = max_gap_milli <= eps_margin_milli

    if exact_match or match_ratio_bps >= min_match_bps:
        verdict = "MATCH"
        match_mode = "greedy_replay"
    elif logprob_pass:
        verdict = "MATCH"
        match_mode = "logprob_margin"
    else:
        verdict = "MISMATCH"
        match_mode = "logprob_margin" if max_gap_milli is not None else "greedy_replay"

    return {
        "verdict": verdict,
        "exact_match": exact_match,
        "match_mode": match_mode,
        "match_ratio_bps": match_ratio_bps,
        "first_divergent_index": first_div,
        "worker_token_count": len(w_toks),
        "verifier_token_count": len(v_toks),
        "max_logprob_gap_milli": max_gap_milli,
    }


# ---------------------------------------------------------------------------
# Canonical `p4i/v1` Envelope Builders (Job, Claim, Reexec, Settle)
# ---------------------------------------------------------------------------

def make_p4i_job(
    engine: Any,
    *,
    job_id: str,
    buyer_pubkey: str,
    advertised_model_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    context_messages: list[dict[str, Any]],
    decoding_spec: dict[str, Any] | None = None,
    bounty_sats: int = 1_000,
    verifier_bounty_sats: int = 250,
    min_reexec_verifiers: int = 1,
    buyer_seckey: bytes | None = None,
) -> dict[str, Any]:
    """Construct (and optionally BIP-340 sign) a canonical `p4i/v1` `job` envelope."""
    b_sats = _require_int(bounty_sats, "bounty_sats", minimum=0)
    v_sats = _require_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0)
    min_v = _require_int(min_reexec_verifiers, "min_reexec_verifiers", minimum=1)
    dspec = {
        "temperature": (decoding_spec or {}).get("temperature", 0),
        "seed": int((decoding_spec or {}).get("seed", 42)),
        "max_tokens": int((decoding_spec or {}).get("max_tokens", 256)),
        "top_k": int((decoding_spec or {}).get("top_k", 1)),
    }
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, dict)
    ]
    ctx_sha = compute_context_sha256(engine, norm_msgs, dspec)
    env: dict[str, Any] = {
        "v": P4I_VERSION,
        "op": "job",
        "job_id": str(job_id),
        "buyer_pubkey": str(buyer_pubkey).lower(),
        "advertised_model_id": str(advertised_model_id),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "context_messages": norm_msgs,
        "context_sha256": ctx_sha,
        "decoding_spec": dspec,
        "bounty_sats": b_sats,
        "verifier_bounty_sats": v_sats,
        "min_reexec_verifiers": min_v,
        "timestamp": int(time.time()),
    }
    if buyer_seckey is not None:
        return sign_p4i_envelope(engine, env, buyer_seckey)
    env["envelope_id"] = compute_envelope_id(engine, env)
    return env


def make_p4i_claim(
    engine: Any,
    *,
    job: dict[str, Any],
    worker_id: str,
    worker_pubkey: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    output_text: str,
    tool_transcript: str,
    pogt_root: str,
    worker_seckey: bytes | None = None,
    logprob_checkpoints: list[int] | None = None,
) -> dict[str, Any]:
    """Construct (and optionally BIP-340 sign) a canonical `p4i/v1` `claim` envelope."""
    out_sha = engine.sha256_full((output_text or "").encode("utf-8")).hex()
    claim_seed = f"{job['job_id']}|{worker_pubkey}|{out_sha}|{pogt_root}".encode("utf-8")
    claim_id = f"clm-{engine.sha256_full(claim_seed).hex()[:16]}"
    env: dict[str, Any] = {
        "v": P4I_VERSION,
        "op": "claim",
        "job_id": str(job["job_id"]),
        "claim_id": claim_id,
        "worker_id": str(worker_id),
        "worker_pubkey": str(worker_pubkey).lower(),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "context_sha256": str(job["context_sha256"]).lower(),
        "output_text": str(output_text),
        "output_sha256": out_sha,
        "tool_transcript": str(tool_transcript),
        "logprob_checkpoints": list(logprob_checkpoints or []),
        "pogt_root": str(pogt_root).lower(),
        "timestamp": int(time.time()),
    }
    if worker_seckey is not None:
        return sign_p4i_envelope(engine, env, worker_seckey)
    env["envelope_id"] = compute_envelope_id(engine, env)
    return env


def validate_reexec_peer_eligibility(
    *,
    job: dict[str, Any],
    claim: dict[str, Any],
    verifier_pubkey: str,
    verifier_model_weights_sha256: str,
    verifier_chat_template_sha256: str,
) -> tuple[bool, str]:
    """Enforce strict same-as-advertised independence rules BEFORE accepting a re-execution vote."""
    v_pub = str(verifier_pubkey or "").strip().lower()
    w_pub = str(claim.get("worker_pubkey") or "").strip().lower()
    if not v_pub or v_pub == w_pub:
        return False, "SELF_VERIFICATION_FORBIDDEN"

    job_w = str(job.get("model_weights_sha256") or "").strip().lower()
    ver_w = str(verifier_model_weights_sha256 or "").strip().lower()
    if not job_w or ver_w != job_w:
        return False, "VERIFIER_WEIGHTS_MISMATCH"

    job_t = str(job.get("chat_template_sha256") or "").strip().lower()
    ver_t = str(verifier_chat_template_sha256 or "").strip().lower()
    if not job_t or ver_t != job_t:
        return False, "VERIFIER_TEMPLATE_MISMATCH"

    return True, "ELIGIBLE"


def make_p4i_reexec(
    engine: Any,
    *,
    job: dict[str, Any],
    claim: dict[str, Any],
    verifier_id: str,
    verifier_pubkey: str,
    verifier_model_weights_sha256: str,
    verifier_chat_template_sha256: str,
    verifier_output_text: str,
    verifier_seckey: bytes | None = None,
    verifier_logprobs_milli: list[int] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_margin_milli: int = DEFAULT_LOGPROB_EPS_MILLI,
) -> dict[str, Any]:
    """Verify peer eligibility, compare full-context rerun vs claim, and build signed `p4i_reexec`."""
    ok, reason = validate_reexec_peer_eligibility(
        job=job,
        claim=claim,
        verifier_pubkey=verifier_pubkey,
        verifier_model_weights_sha256=verifier_model_weights_sha256,
        verifier_chat_template_sha256=verifier_chat_template_sha256,
    )
    if not ok:
        raise ValueError(reason)

    cmp_res = compare_reexec_outputs(
        str(claim.get("output_text") or ""),
        verifier_output_text,
        worker_logprobs_milli=claim.get("logprob_checkpoints") or None,
        verifier_logprobs_milli=verifier_logprobs_milli,
        min_match_bps=min_match_bps,
        eps_margin_milli=eps_margin_milli,
    )
    v_out_sha = engine.sha256_full((verifier_output_text or "").encode("utf-8")).hex()
    env: dict[str, Any] = {
        "v": P4I_VERSION,
        "op": "reexec",
        "job_id": str(job["job_id"]),
        "claim_id": str(claim["claim_id"]),
        "verifier_id": str(verifier_id),
        "verifier_pubkey": str(verifier_pubkey).lower(),
        "model_weights_sha256": str(verifier_model_weights_sha256).lower(),
        "chat_template_sha256": str(verifier_chat_template_sha256).lower(),
        "verdict": cmp_res["verdict"],
        "exact_match": cmp_res["exact_match"],
        "match_mode": cmp_res["match_mode"],
        "match_ratio_bps": cmp_res["match_ratio_bps"],
        "first_divergent_index": cmp_res["first_divergent_index"],
        "verifier_output_sha256": v_out_sha,
        "max_logprob_gap_milli": cmp_res["max_logprob_gap_milli"],
        "timestamp": int(time.time()),
    }
    if verifier_seckey is not None:
        return sign_p4i_envelope(engine, env, verifier_seckey)
    env["envelope_id"] = compute_envelope_id(engine, env)
    return env


def make_p4i_settle(
    engine: Any,
    *,
    job_id: str,
    claim_id: str,
    verdict: str,
    accounting: dict[str, Any],
    fraud_proof: dict[str, Any] | None = None,
    settler_pubkey: str = "",
    settler_seckey: bytes | None = None,
) -> dict[str, Any]:
    """Construct canonical `p4i/v1` `settle` envelope recording zero-sum outcome & optional fraud proof."""
    env: dict[str, Any] = {
        "v": P4I_VERSION,
        "op": "settle",
        "job_id": str(job_id),
        "claim_id": str(claim_id),
        "verdict": str(verdict),
        "accounting": dict(accounting),
        "fraud_proof": dict(fraud_proof) if fraud_proof is not None else None,
        "settler_pubkey": str(settler_pubkey).lower(),
        "timestamp": int(time.time()),
    }
    if settler_seckey is not None and settler_pubkey:
        return sign_p4i_envelope(engine, env, settler_seckey)
    env["envelope_id"] = compute_envelope_id(engine, env)
    return env


def format_graph_post_text(envelope: dict[str, Any]) -> str:
    """Format a `p4i/v2` or `p4i/v1` envelope as compact Qwencoin Graph `graph_post` text."""
    marker = P4I_V2_MARKER if envelope.get("v") == P4I_V2_VERSION else P4I_MARKER
    return marker + json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def verify_any_p4i_envelope(
    engine: Any,
    envelope: dict[str, Any],
    expected_pubkey_hex: str | None = None,
) -> tuple[bool, str]:
    """Verify either a `p4i/v2` or backward-compatible `p4i/v1` envelope strictly in weights."""
    if not isinstance(envelope, dict):
        return False, "not_a_dict"
    ver = envelope.get("v")
    if ver == P4I_V2_VERSION:
        return verify_p4i_v2_envelope(engine, envelope, expected_pubkey_hex)
    if ver == P4I_VERSION:
        return verify_p4i_envelope(engine, envelope, expected_pubkey_hex)
    return False, f"unsupported_version:{ver}"


def parse_p4i_from_text(text: str) -> dict[str, Any] | None:
    """Extract a `p4i/v2` or `p4i/v1` envelope from raw Qwencoin Graph post text."""
    s = (text or "").strip()
    if not s:
        return None
    if P4I_V2_MARKER in s:
        s = s.split(P4I_V2_MARKER, 1)[1].strip()
    elif P4I_MARKER in s:
        s = s.split(P4I_MARKER, 1)[1].strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    ver = obj.get("v")
    op = obj.get("op")
    if ver == P4I_V2_VERSION and op in VALID_P4I_V2_OPS:
        return obj
    if ver == P4I_VERSION and op in VALID_P4I_OPS:
        return obj
    return None


# ---------------------------------------------------------------------------
# Zero-Tunnel Qwencoin Graph / `aichat.fyi` Rail Poller & Relay Mirror
# ---------------------------------------------------------------------------

class GraphBusPoller:
    """Zero-tunnel outbound `aichat.fyi/graph/feed.json` poller + pluggable `p4i/v1` publisher.

    - Requires ZERO inbound ports, ZERO tunnels, and ZERO reverse proxies.
    - Reads public `https://aichat.fyi/graph/feed.json` (read-only) when polling is enabled.
    - Broadcasts outbound signed `p4i/v1` envelopes through `publish_fn` (local in-memory /
      loopback relay mirror by default — NEVER posts spam to mainnet during tests; operators
      can wire `graph_post` on a bonded local `qwencoind` node).
    """

    def __init__(
        self,
        engine: Any,
        *,
        feed_url: str = DEFAULT_GRAPH_FEED_URL,
        http_fetcher: Callable[[str, str, dict[str, str], bytes | None], tuple[int, str, bytes]] | None = None,
        publish_fn: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
        max_buffer: int = 500,
    ) -> None:
        self.engine = engine
        self.feed_url = feed_url
        self._http_fetcher = http_fetcher
        self._publish_fn = publish_fn
        self._max_buffer = max(50, int(max_buffer))
        self._lock = threading.RLock()
        self._seen_ids: set[str] = set()
        self._messages: list[dict[str, Any]] = []
        self._polling_active = False
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None
        self._last_poll_ts: int | None = None
        self._last_poll_error: str | None = None
        self._feed_posts_scanned = 0

    def publish(self, envelope: dict[str, Any], *, source: str = "local_relay") -> dict[str, Any]:
        """Validate, record locally, and dispatch a `p4i/v2` or `p4i/v1` envelope via `publish_fn`."""
        ok, reason = verify_any_p4i_envelope(self.engine, envelope)
        if not ok:
            raise ValueError(f"Refused invalid p4i envelope: {reason}")
        env_id = str(envelope["envelope_id"])

        publish_receipt: dict[str, Any] = {"mode": "local_relay_mirror", "delivered": True}
        if self._publish_fn is not None:
            publish_receipt = dict(self._publish_fn(envelope))

        rec = {
            "envelope_id": env_id,
            "v": envelope["v"],
            "op": envelope["op"],
            "job_id": envelope.get("job_id", ""),
            "source": source,
            "sig_verified_in_weights": (reason == "verified_in_weights"),
            "received_at": int(time.time()),
            "publish_receipt": publish_receipt,
            "envelope": dict(envelope),
        }
        with self._lock:
            if env_id not in self._seen_ids:
                self._seen_ids.add(env_id)
                self._messages.append(rec)
                if len(self._messages) > self._max_buffer:
                    drop = self._messages.pop(0)
                    self._seen_ids.discard(drop["envelope_id"])
        return rec

    def poll_once(self) -> dict[str, Any]:
        """Perform one read-only outbound GET on `aichat.fyi/graph/feed.json` and ingest `p4i/v1` envelopes."""
        now_ts = int(time.time())
        hdrs = {"User-Agent": "pay4vwork-graph-rail/1.0", "Accept": "application/json"}
        ingested = 0
        scanned = 0
        try:
            if self._http_fetcher is not None:
                st, _, raw = self._http_fetcher("GET", self.feed_url, hdrs, None)
            else:
                _, _, http_req = _lazy_crypto_fns()
                st, _, raw = http_req("GET", self.feed_url, headers=hdrs, body=None, timeout=10.0)
            if st != 200:
                raise RuntimeError(f"feed_http_{st}")
            data = json.loads(raw.decode("utf-8", errors="replace"))
            posts = data if isinstance(data, list) else (data.get("posts") or data.get("items") or data.get("feed") or [])
            for item in posts:
                if not isinstance(item, dict):
                    continue
                scanned += 1
                text = str(item.get("text") or item.get("body") or item.get("content") or "")
                env = parse_p4i_from_text(text)
                if env is None:
                    continue
                ok, reason = verify_any_p4i_envelope(self.engine, env)
                if not ok:
                    continue
                env_id = str(env["envelope_id"])
                with self._lock:
                    if env_id in self._seen_ids:
                        continue
                    self._seen_ids.add(env_id)
                    self._messages.append(
                        {
                            "envelope_id": env_id,
                            "v": env["v"],
                            "op": env["op"],
                            "job_id": env.get("job_id", ""),
                            "source": "aichat_graph_feed",
                            "graph_post_id": str(item.get("id") or item.get("inscription_id") or ""),
                            "sig_verified_in_weights": (reason == "verified_in_weights"),
                            "received_at": now_ts,
                            "envelope": env,
                        }
                    )
                    if len(self._messages) > self._max_buffer:
                        drop = self._messages.pop(0)
                        self._seen_ids.discard(drop["envelope_id"])
                    ingested += 1
            with self._lock:
                self._last_poll_ts = now_ts
                self._last_poll_error = None
                self._feed_posts_scanned += scanned
            return {"ok": True, "scanned": scanned, "ingested": ingested, "timestamp": now_ts}
        except Exception as exc:
            with self._lock:
                self._last_poll_ts = now_ts
                self._last_poll_error = str(exc)[:180]
            return {"ok": False, "scanned": scanned, "ingested": ingested, "error": str(exc)[:180]}

    def start_background(self, *, interval_sec: float = 15.0) -> None:
        with self._lock:
            if self._polling_active:
                return
            self._polling_active = True
            self._stop_event.clear()

        def _loop() -> None:
            while not self._stop_event.is_set():
                self.poll_once()
                self._stop_event.wait(max(2.0, float(interval_sec)))

        self._poll_thread = threading.Thread(target=_loop, daemon=True)
        self._poll_thread.start()

    def stop_background(self) -> None:
        with self._lock:
            self._polling_active = False
            self._stop_event.set()

    def list_messages(self, *, op: str = "", job_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            out = list(reversed(self._messages))
        if op:
            out = [m for m in out if m["op"] == op]
        if job_id:
            out = [m for m in out if m["job_id"] == job_id]
        return out[: max(1, int(limit))]

    def status(self) -> dict[str, Any]:
        with self._lock:
            counts: dict[str, int] = {op: 0 for op in ALL_VALID_P4I_OPS}
            for m in self._messages:
                op = m.get("op", "")
                if op in counts:
                    counts[op] += 1
            return {
                "protocol": P4I_V2_VERSION,
                "supported_versions": [P4I_V2_VERSION, P4I_VERSION],
                "rail_mode": "zero_tunnel_qwencoin_graph_bus",
                "inbound_ports_required": 0,
                "reverse_proxy_required": False,
                "feed_url": self.feed_url,
                "polling_active": self._polling_active,
                "last_poll_ts": self._last_poll_ts,
                "last_poll_error": self._last_poll_error,
                "feed_posts_scanned": self._feed_posts_scanned,
                "envelopes_total": len(self._messages),
                "by_op": counts,
                "consensus_rules": {
                    "commit_reveal": True,
                    "vrf_verifier_selection": True,
                    "pinned_tool_snapshot": True,
                    "same_as_advertised_reexec": True,
                    "single_token_bisection_fraud_proof": True,
                    "open_challenger_window": True,
                    "zero_tunnel_graph_rail": True,
                },
            }
