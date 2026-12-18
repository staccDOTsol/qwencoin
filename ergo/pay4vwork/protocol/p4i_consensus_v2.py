#!/usr/bin/env python3
"""Qwencoin `p4i/v2` Cryptographic Same-As-Advertised Inference Consensus Rules.

Pure Python standard library + weight-resident SHA-256 / BIP-340 Schnorr
(ZERO `hashlib`, ZERO `hmac`, ZERO `secrets`, ZERO `urllib.request` — passes
9-module strict crypto poisoning; ZERO floats in consensus & escrow accounting).

Five Cryptographic Defenses Built Into `p4i/v2`:
  1. **Sealed Commit-Reveal (`p4i_commit` -> `p4i_reveal`) — Defeats Lazy/Copycat Verifiers:**
     Worker Peer A AND VRF-selected Same-As-Advertised Verifier(s) MUST publish
     `C_i = SHA256_weights("p4i/v2/commit|" || job_id || "|" || pubkey || "|" ||
     salt_i || "|" || output_sha256 || "|" || logprob_root)` BEFORE seeing each
     other's output. Commit-without-reveal forfeits the peer's reveal bond.
  2. **Unpredictable Block-Hash VRF Verifier Selection (in `sha256.*` weights) —
     Defeats Sybil Self-Verification:**
     `ticket_i = SHA256_weights("p4i/v2/vrf|" || anchor_block_hash || "|" || job_id
     || "|" || pubkey_i)` weighted by bonded satoshis using exact 256-bit integer
     division (`ticket_u256 // max(1, bond_sats)`). Strictly forbids
     `verifier_pubkey == worker_pubkey` AND rejects mismatched `model_weights_sha256`
     or `chat_template_sha256`.
  3. **Pinned Tool-Response Snapshot (`anchor_block_height` + `anchor_block_hash` +
     `tool_transcript_merkle_root`) — Defeats External State Drift:**
     Weight circuits (`sha256`, `qwork_eval`, `bech32m`, `birth_pcr_extend`) re-run
     natively in `140d1f59...a4da`; Graph/chain reads pin to `anchor_block_height`
     and commit via a weight-resident binary Merkle root over tool events.
  4. **Dual Output Verification (Greedy Replay + Integer Milli-Nat Logprob Margin) +
     Single-Token Bisection Fraud Proof (`p4i_dispute_step`) + Open Challenger Window:**
     - Exact greedy match settles cleanly.
     - Cross-GPU tie tolerance checks `margin_gap(t) = logp(top1) - logp(y_t) <= eps_tie`
       using exact integer milli-nats.
     - On model substitution, context truncation, or colluding attestation: an
       independent Same-As-Advertised Challenger publishes compact `p4i_dispute_step`
       `(job_id, first_divergent_index t*, prefix_sha256, claimed_token,
       true_top1_token, margin_gap_milli)` -> VRF Tie-Breaker Committee (`same
       model_weights_sha256`) verifies JUST that 1 prefix+token (`>= 2/3` exact-integer
       supermajority: `3 * agree >= 2 * total`) -> slashes dishonest Worker A (and any
       colluding Attester B) -> refunds Buyer 100% -> pays Challenger slash bounty
       (`supply_drift == 0`).
  5. **Zero-Tunnel Native Qwencoin Graph / `aichat.fyi` Envelope Format (`p4i/v2`):**
     Every state transition (`job`, `commit`, `reveal`, `reexec`, `dispute_step`,
     `settle`, `slash`, `provider`) emits a canonical signed `p4i/v2` JSON envelope
     ready for `graph_post` / `aichat.fyi/graph/feed.json`.

Honesty & Verification Scope Notice:
  `p4i/v2` cryptographically binds model weight hashes, chat-template hashes,
  anchor block hashes, full context digests, sealed commit-reveal outputs, VRF
  verifier tickets, and single-token bisection disputes under slashable bonds.
  It relies on at least one honest bonded same-model peer/challenger in the open
  network and does not claim remote hardware/TEE attestation or prove distinct
  real-world human operators behind independent cryptographic keys.
"""
from __future__ import annotations

import json
import re
import time
from typing import Any, Callable


P4I_V2_VERSION = "p4i/v2"
P4I_V2_MARKER = "P4I/2:"

VALID_P4I_V2_OPS = (
    "job",
    "commit",
    "reveal",
    "reexec",
    "dispute_step",
    "settle",
    "slash",
    "provider",
)

DEFAULT_MIN_MATCH_BPS = 9_500          # 95.00% exact-integer basis points
DEFAULT_EPS_TIE_MILLI = 250            # 0.250 nats max top1-vs-chosen gap (exact int milli-nats)
DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000  # 50.00% of slashed bond to honest challenger/verifiers
DEFAULT_REVEAL_BOND_SATS = 10_000      # Reveal forfeiture bond (exact int sats)
DEFAULT_CHALLENGER_WINDOW_BLOCKS = 6

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")


def require_exact_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int (no float/bool), got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _lazy_schnorr_fns() -> tuple[Callable[..., bytes], Callable[..., bool]]:
    """Lazily import weight-resident BIP-340 Schnorr helpers from `pay4vwork_network`."""
    import pay4vwork_network as p4v  # noqa: PLC0415

    return p4v.sign_schnorr, p4v.verify_schnorr


def tokenize_canonical(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").strip())


# ---------------------------------------------------------------------------
# Envelope ID & Weight-Resident BIP-340 Signing / Verification (`p4i/v2`)
# ---------------------------------------------------------------------------

def compute_p4i_v2_context_sha256(
    engine: Any,
    context_messages: list[dict[str, Any]],
    decoding_spec: dict[str, Any] | None = None,
    *,
    anchor_block_height: int = 0,
    anchor_block_hash: str = "",
) -> str:
    """Compute canonical weight-resident SHA-256 over full context + decoding spec + block anchor."""
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, dict)
    ]
    payload: dict[str, Any] = {
        "context_messages": norm_msgs,
        "anchor_block_height": require_exact_int(anchor_block_height, "anchor_block_height", minimum=0),
        "anchor_block_hash": str(anchor_block_hash or "").strip().lower(),
    }
    if decoding_spec is not None:
        payload["decoding_spec"] = {
            "temperature": decoding_spec.get("temperature", 0),
            "seed": int(decoding_spec.get("seed", 42)),
            "max_tokens": int(decoding_spec.get("max_tokens", 256)),
            "top_k": int(decoding_spec.get("top_k", 1)),
        }
    return engine.sha256_full(b"p4i/v2/ctx|" + canonical_json_bytes(payload)).hex()


def compute_p4i_v2_envelope_id(engine: Any, envelope: dict[str, Any]) -> str:
    """Compute deterministic weight-resident SHA-256 ID over unsigned `p4i/v2` body."""
    core = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    return engine.sha256_full(b"p4i/v2/env|" + canonical_json_bytes(core)).hex()


def sign_p4i_v2_envelope(
    engine: Any,
    envelope: dict[str, Any],
    seckey: bytes | None = None,
    *,
    sign_fn: Callable[..., bytes] | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Attach canonical `envelope_id` and BIP-340 `sig_bip340` strictly in `sha256.*` weights.

    Supports either direct `seckey` (tests/reference workers) or an isolated signer callback
    `custom_sig_hex_fn(envelope_id_hex) -> sig_hex` (e.g. `WorkerReceiptSignerServer`).
    """
    out = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    out["v"] = P4I_V2_VERSION
    env_id = compute_p4i_v2_envelope_id(engine, out)
    out["envelope_id"] = env_id

    if custom_sig_hex_fn is not None:
        sig_hex = str(custom_sig_hex_fn(env_id) or "").strip().lower()
        if sig_hex:
            out["sig_bip340"] = sig_hex
        return out

    if seckey is not None:
        if sign_fn is None:
            sign_fn, _ = _lazy_schnorr_fns()
        out["sig_bip340"] = sign_fn(engine, seckey, b"p4i/v2/sig|" + bytes.fromhex(env_id)).hex()
    return out


def _extract_signer_pubkey_v2(envelope: dict[str, Any]) -> str:
    op = str(envelope.get("op") or "")
    key_map = {
        "job": ("buyer_pubkey",),
        "commit": ("pubkey_hex", "worker_pubkey", "verifier_pubkey"),
        "reveal": ("pubkey_hex", "worker_pubkey", "verifier_pubkey"),
        "reexec": ("verifier_pubkey", "pubkey_hex"),
        "dispute_step": ("challenger_pubkey", "verifier_pubkey", "pubkey_hex"),
        "settle": ("settler_pubkey", "pubkey_hex"),
        "slash": ("settler_pubkey", "challenger_pubkey", "pubkey_hex"),
        "provider": ("pubkey_hex", "worker_pubkey"),
    }
    for k in key_map.get(op, ("pubkey_hex",)):
        val = str(envelope.get(k) or "").strip().lower()
        if len(val) == 64:
            return val
    return ""


def verify_p4i_v2_envelope(
    engine: Any,
    envelope: dict[str, Any],
    expected_pubkey_hex: str | None = None,
    *,
    verify_fn: Callable[..., bool] | None = None,
) -> tuple[bool, str]:
    """Verify `p4i/v2` structure, `envelope_id`, and BIP-340 signature strictly in weights."""
    if not isinstance(envelope, dict):
        return False, "not_a_dict"
    if envelope.get("v") != P4I_V2_VERSION:
        return False, "invalid_version"
    op = str(envelope.get("op") or "")
    if op not in VALID_P4I_V2_OPS:
        return False, f"invalid_op:{op}"
    env_id = str(envelope.get("envelope_id") or "").strip().lower()
    if len(env_id) != 64:
        return False, "missing_envelope_id"
    expected_id = compute_p4i_v2_envelope_id(engine, envelope)
    if env_id != expected_id:
        return False, "envelope_id_mismatch"

    sig_hex = str(envelope.get("sig_bip340") or "").strip().lower()
    if not sig_hex:
        return (True, "unsigned_envelope_id_ok") if expected_pubkey_hex is None else (False, "missing_sig_bip340")

    pub_hex = (expected_pubkey_hex or "").strip().lower() or _extract_signer_pubkey_v2(envelope)
    if len(pub_hex) != 64:
        return False, "missing_signer_pubkey"

    if verify_fn is None:
        _, verify_fn = _lazy_schnorr_fns()
    try:
        pub_b = bytes.fromhex(pub_hex)
        sig_b = bytes.fromhex(sig_hex)
        id_b = bytes.fromhex(env_id)
    except ValueError:
        return False, "malformed_hex"
    if not verify_fn(engine, pub_b, sig_b, b"p4i/v2/sig|" + id_b):
        return False, "invalid_bip340_signature"
    return True, "verified_in_weights"


# ---------------------------------------------------------------------------
# Defense 1: Sealed Commit-Reveal (`p4i_commit` -> `p4i_reveal`)
# ---------------------------------------------------------------------------

def compute_logprob_root(engine: Any, logprob_checkpoints: list[int] | None) -> str:
    """Compute canonical weight-resident SHA-256 over exact-integer milli-nat logprobs."""
    if not logprob_checkpoints:
        return engine.sha256_full(b"p4i/v2/logprob-empty").hex()
    norm = [require_exact_int(v, "logprob_milli") for v in logprob_checkpoints]
    return engine.sha256_full(b"p4i/v2/logprob|" + canonical_json_bytes(norm)).hex()


def compute_commit_hash(
    engine: Any,
    *,
    job_id: str,
    pubkey_hex: str,
    salt_hex: str,
    output_sha256: str,
    logprob_root: str,
) -> str:
    """Compute sealed `C_i = SHA256_weights("p4i/v2/commit|" || job_id || pubkey || salt_i || output_sha256 || logprob_root)`."""
    msg = (
        f"p4i/v2/commit|{str(job_id)}|{str(pubkey_hex).lower()}|{str(salt_hex).lower()}|"
        f"{str(output_sha256).lower()}|{str(logprob_root).lower()}"
    ).encode("utf-8")
    return engine.sha256_full(msg).hex()


def make_p4i_v2_commit(
    engine: Any,
    *,
    job_id: str,
    role: str,
    peer_id: str,
    pubkey_hex: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    salt_hex: str,
    output_sha256: str,
    logprob_root: str,
    anchor_block_height: int = 0,
    anchor_block_hash: str = "",
    reveal_bond_sats: int = DEFAULT_REVEAL_BOND_SATS,
    phase_seq: int = 1,
    seckey: bytes | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Build (and optionally sign) a sealed `p4i/v2` `commit` envelope BEFORE opening any reveals."""
    if role not in ("worker", "verifier", "challenger", "tiebreaker"):
        raise ValueError(f"Unsupported commit role: {role!r}")
    c_hash = compute_commit_hash(
        engine,
        job_id=job_id,
        pubkey_hex=pubkey_hex,
        salt_hex=salt_hex,
        output_sha256=output_sha256,
        logprob_root=logprob_root,
    )
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "commit",
        "job_id": str(job_id),
        "role": role,
        "peer_id": str(peer_id),
        "pubkey_hex": str(pubkey_hex).lower(),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "commit_hash": c_hash,
        "reveal_bond_sats": require_exact_int(reveal_bond_sats, "reveal_bond_sats", minimum=0),
        "anchor_block_height": require_exact_int(anchor_block_height, "anchor_block_height", minimum=0),
        "anchor_block_hash": str(anchor_block_hash or "").lower(),
        "phase_seq": require_exact_int(phase_seq, "phase_seq", minimum=1),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, seckey, custom_sig_hex_fn=custom_sig_hex_fn)


def make_p4i_v2_reveal(
    engine: Any,
    *,
    commit_envelope: dict[str, Any],
    salt_hex: str,
    output_text: str,
    tool_transcript_merkle_root: str,
    pogt_root: str,
    logprob_checkpoints: list[int] | None = None,
    phase_seq: int = 2,
    seckey: bytes | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Build (and optionally sign) a `p4i/v2` `reveal` envelope opening a prior sealed `commit`."""
    out_sha = engine.sha256_full((output_text or "").encode("utf-8")).hex()
    lp_list = [require_exact_int(x, "logprob_milli") for x in (logprob_checkpoints or [])]
    lp_root = compute_logprob_root(engine, lp_list)
    claim_seed = f"{commit_envelope['job_id']}|{commit_envelope['pubkey_hex']}|{out_sha}|{pogt_root}".encode("utf-8")
    claim_id = f"clm-{engine.sha256_full(claim_seed).hex()[:16]}"
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "reveal",
        "job_id": str(commit_envelope["job_id"]),
        "claim_id": claim_id,
        "commit_envelope_id": str(commit_envelope["envelope_id"]).lower(),
        "role": str(commit_envelope["role"]),
        "peer_id": str(commit_envelope["peer_id"]),
        "pubkey_hex": str(commit_envelope["pubkey_hex"]).lower(),
        "model_weights_sha256": str(commit_envelope["model_weights_sha256"]).lower(),
        "chat_template_sha256": str(commit_envelope["chat_template_sha256"]).lower(),
        "salt_hex": str(salt_hex).lower(),
        "output_text": str(output_text),
        "output_sha256": out_sha,
        "logprob_checkpoints": lp_list,
        "logprob_root": lp_root,
        "tool_transcript_merkle_root": str(tool_transcript_merkle_root).lower(),
        "pogt_root": str(pogt_root).lower(),
        "phase_seq": require_exact_int(phase_seq, "phase_seq", minimum=2),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, seckey, custom_sig_hex_fn=custom_sig_hex_fn)


def verify_commit_reveal_pair(
    engine: Any,
    commit_env: dict[str, Any],
    reveal_env: dict[str, Any] | None,
    *,
    require_signatures: bool = True,
) -> tuple[bool, str]:
    """Verify a sealed `(p4i_commit, p4i_reveal)` pair strictly in `sha256.*` weights."""
    c_pub = str(commit_env.get("pubkey_hex") or "").lower()
    ok_c, r_c = verify_p4i_v2_envelope(engine, commit_env, c_pub if require_signatures else None)
    if not ok_c:
        return False, f"INVALID_COMMIT_ENVELOPE:{r_c}"
    if commit_env.get("op") != "commit":
        return False, "EXPECTED_COMMIT_OP"

    if reveal_env is None:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"

    ok_r, r_r = verify_p4i_v2_envelope(engine, reveal_env, c_pub if require_signatures else None)
    if not ok_r:
        return False, f"INVALID_REVEAL_ENVELOPE:{r_r}"
    if reveal_env.get("op") != "reveal":
        return False, "EXPECTED_REVEAL_OP"

    if str(reveal_env.get("job_id")) != str(commit_env.get("job_id")):
        return False, "COMMIT_REVEAL_JOB_MISMATCH"
    if str(reveal_env.get("pubkey_hex") or "").lower() != c_pub:
        return False, "COMMIT_REVEAL_PUBKEY_MISMATCH"
    if str(reveal_env.get("commit_envelope_id") or "").lower() != str(commit_env.get("envelope_id") or "").lower():
        return False, "COMMIT_ENVELOPE_ID_MISMATCH"
    if int(reveal_env.get("phase_seq", 0)) <= int(commit_env.get("phase_seq", 1)):
        return False, "REVEAL_NOT_AFTER_COMMIT"

    recomputed_out_sha = engine.sha256_full(str(reveal_env.get("output_text") or "").encode("utf-8")).hex()
    if recomputed_out_sha != str(reveal_env.get("output_sha256") or "").lower():
        return False, "REVEAL_OUTPUT_SHA256_MISMATCH"

    recomputed_lp_root = compute_logprob_root(engine, reveal_env.get("logprob_checkpoints") or [])
    if recomputed_lp_root != str(reveal_env.get("logprob_root") or "").lower():
        return False, "REVEAL_LOGPROB_ROOT_MISMATCH"

    recomputed_commit = compute_commit_hash(
        engine,
        job_id=str(commit_env["job_id"]),
        pubkey_hex=c_pub,
        salt_hex=str(reveal_env.get("salt_hex") or ""),
        output_sha256=recomputed_out_sha,
        logprob_root=recomputed_lp_root,
    )
    if recomputed_commit != str(commit_env.get("commit_hash") or "").lower():
        return False, "COMMIT_REVEAL_HASH_MISMATCH"

    return True, "COMMIT_REVEAL_VERIFIED_IN_WEIGHTS"


def enforce_sealed_commit_order(
    commits: list[dict[str, Any]],
    reveals: list[dict[str, Any]],
) -> tuple[bool, str]:
    """Verify every participant sealed its commit strictly before any reveal opened."""
    if not commits:
        return False, "NO_SEALED_COMMITS"
    max_commit_phase = max(int(c.get("phase_seq", 0)) for c in commits)
    if not reveals:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"
    min_reveal_phase = min(int(r.get("phase_seq", 0)) for r in reveals)
    if min_reveal_phase <= max_commit_phase:
        return False, "COPYCAT_PHASE_ORDER_VIOLATION"
    commit_ids = {str(c.get("envelope_id") or "").lower() for c in commits}
    reveal_refs = {str(r.get("commit_envelope_id") or "").lower() for r in reveals}
    missing = commit_ids - reveal_refs
    if missing:
        return False, "COMMIT_WITHOUT_REVEAL_FORFEIT"
    return True, "SEALED_PHASE_ORDER_VERIFIED"


# ---------------------------------------------------------------------------
# Defense 2: Unpredictable Block-Hash VRF Verifier Selection (in weights)
# ---------------------------------------------------------------------------

def validate_peer_eligibility_v2(
    *,
    worker_pubkey: str,
    required_weights_sha256: str,
    required_template_sha256: str,
    verifier_pubkey: str,
    verifier_model_weights_sha256: str,
    verifier_chat_template_sha256: str,
) -> tuple[bool, str]:
    """Enforce strict Same-As-Advertised + anti-self-verification rules."""
    v_pub = str(verifier_pubkey or "").strip().lower()
    w_pub = str(worker_pubkey or "").strip().lower()
    if not v_pub or v_pub == w_pub:
        return False, "SELF_VERIFICATION_FORBIDDEN"
    req_w = str(required_weights_sha256 or "").strip().lower()
    ver_w = str(verifier_model_weights_sha256 or "").strip().lower()
    if not req_w or ver_w != req_w:
        return False, "VERIFIER_WEIGHTS_MISMATCH"
    req_t = str(required_template_sha256 or "").strip().lower()
    ver_t = str(verifier_chat_template_sha256 or "").strip().lower()
    if not req_t or ver_t != req_t:
        return False, "VERIFIER_TEMPLATE_MISMATCH"
    return True, "ELIGIBLE"


def compute_vrf_ticket(
    engine: Any,
    *,
    anchor_block_hash: str,
    job_id: str,
    pubkey_hex: str,
    bond_sats: int,
) -> dict[str, Any]:
    """Compute bond-weighted VRF ticket strictly via `sha256.*` weights & exact integer division."""
    b_sats = require_exact_int(bond_sats, "bond_sats", minimum=1)
    ah = str(anchor_block_hash or "").strip().lower()
    pk = str(pubkey_hex or "").strip().lower()
    seed = f"p4i/v2/vrf|{ah}|{str(job_id)}|{pk}".encode("utf-8")
    digest = engine.sha256_full(seed)
    ticket_u256 = int.from_bytes(digest, "big")
    weighted_rank = ticket_u256 // b_sats  # Exact 256-bit integer floor division (ZERO floats!)
    return {
        "pubkey_hex": pk,
        "bond_sats": b_sats,
        "ticket_hex": digest.hex(),
        "weighted_rank_hex": f"{weighted_rank:064x}",
        "weighted_rank_int": weighted_rank,
        "anchor_block_hash": ah,
        "in_weights": True,
    }


def select_vrf_verifiers(
    engine: Any,
    *,
    anchor_block_hash: str,
    job_id: str,
    worker_pubkey: str,
    required_weights_sha256: str,
    required_template_sha256: str,
    candidates: list[dict[str, Any]],
    count: int = 1,
    exclude_pubkeys: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Select `count` independent bonded same-as-advertised peers via weight-resident block-hash VRF."""
    want = require_exact_int(count, "count", minimum=1)
    excl = {p.lower() for p in (exclude_pubkeys or set())}
    excl.add(str(worker_pubkey or "").strip().lower())

    scored: list[tuple[int, str, str, dict[str, Any], dict[str, Any]]] = []
    for cand in candidates:
        c_pub = str(cand.get("pubkey_hex") or "").strip().lower()
        if c_pub in excl:
            continue
        if str(cand.get("status") or "ACTIVE") != "ACTIVE":
            continue
        bond_sats = int(cand.get("bond_sats") or 0)
        if bond_sats <= 0:
            continue
        ok, _ = validate_peer_eligibility_v2(
            worker_pubkey=worker_pubkey,
            required_weights_sha256=required_weights_sha256,
            required_template_sha256=required_template_sha256,
            verifier_pubkey=c_pub,
            verifier_model_weights_sha256=str(cand.get("model_weights_sha256") or ""),
            verifier_chat_template_sha256=str(cand.get("chat_template_sha256") or ""),
        )
        if not ok:
            continue
        ticket = compute_vrf_ticket(
            engine,
            anchor_block_hash=anchor_block_hash,
            job_id=job_id,
            pubkey_hex=c_pub,
            bond_sats=bond_sats,
        )
        scored.append((ticket["weighted_rank_int"], ticket["ticket_hex"], c_pub, cand, ticket))

    scored.sort(key=lambda row: (row[0], row[1], row[2]))
    selected: list[dict[str, Any]] = []
    for _, _, _, cand, ticket in scored[:want]:
        pub_ticket = {k: v for k, v in ticket.items() if k != "weighted_rank_int"}
        selected.append({"candidate": cand, "vrf_ticket": pub_ticket})
    return selected


# ---------------------------------------------------------------------------
# Defense 3: Pinned Tool-Response Snapshot (Block Anchor + Merkle Root)
# ---------------------------------------------------------------------------

def compute_tool_transcript_merkle_root(engine: Any, tool_events: list[dict[str, Any]] | None) -> str:
    """Compute binary Merkle root over pinned tool calls & responses strictly in `sha256.*` weights."""
    if not tool_events:
        return engine.sha256_full(b"p4i/v2/tool-empty").hex()
    leaves: list[bytes] = [
        engine.sha256_full(b"p4i/v2/tool-leaf|" + canonical_json_bytes(ev))
        for ev in tool_events
    ]
    level = leaves
    while len(level) > 1:
        nxt: list[bytes] = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if (i + 1) < len(level) else left
            nxt.append(engine.sha256_full(b"p4i/v2/tool-node|" + left + right))
        level = nxt
    return level[0].hex()


def build_pinned_snapshot(
    engine: Any,
    *,
    anchor_block_height: int,
    anchor_block_hash: str,
    tool_events: list[dict[str, Any]] | None = None,
    shard_sha256: str = "",
) -> dict[str, Any]:
    """Pin external state & tool results to an immutable anchor block + Merkle root."""
    h = require_exact_int(anchor_block_height, "anchor_block_height", minimum=0)
    bh = str(anchor_block_hash or "").strip().lower()
    if len(bh) != 64:
        bh = engine.sha256_full(f"p4i/v2/anchor-block|{h}".encode("utf-8")).hex()
    root = compute_tool_transcript_merkle_root(engine, tool_events or [])
    return {
        "anchor_block_height": h,
        "anchor_block_hash": bh,
        "tool_transcript_merkle_root": root,
        "tool_events_count": len(tool_events or []),
        "shard_sha256": str(shard_sha256 or "").lower(),
    }


# ---------------------------------------------------------------------------
# Defense 4: Dual Output Verification + Single-Token Bisection Fraud Proof
# ---------------------------------------------------------------------------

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
    """Dual Same-As-Advertised output comparison (Greedy Replay + Integer Milli-Nat Margin).

    - Exact greedy replay match -> `MATCH` (`match_mode = "greedy_replay"`).
    - Cross-GPU tie tolerance: if `margin_gap(t) = top1_lp[t] - worker_lp[t] <= eps_tie_milli`
      (or pairwise `|worker_lp[t] - verifier_lp[t]| <= eps_tie_milli`) for every token `t`,
      returns `MATCH` (`match_mode = "logprob_margin"`).
    - Otherwise returns `MISMATCH` with exact `first_divergent_index` (`t*`), `claimed_token`,
      `true_top1_token`, and `margin_gap_milli` ready for compact `p4i_dispute_step`!
    """
    require_exact_int(min_match_bps, "min_match_bps", minimum=0)
    require_exact_int(eps_tie_milli, "eps_tie_milli", minimum=0)

    w_clean = (worker_output or "").strip()
    v_clean = (verifier_output or "").strip()
    w_toks = tokenize_canonical(w_clean)
    v_toks = tokenize_canonical(v_clean)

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

    claimed_token = (
        w_toks[first_div] if (first_div is not None and first_div < len(w_toks)) else "<EOS>"
    ) if first_div is not None else ""
    true_top1_token = (
        v_toks[first_div] if (first_div is not None and first_div < len(v_toks)) else "<EOS>"
    ) if first_div is not None else ""

    # Exact-integer milli-nat margin check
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

    # Compute exact divergent-point margin gap if available (or deterministic sentinel > eps_tie)
    div_margin_gap = max_margin_gap_milli
    if div_margin_gap is None and verdict == "MISMATCH":
        div_margin_gap = eps_tie_milli + (10_000 - match_ratio_bps)

    return {
        "verdict": verdict,
        "exact_match": exact_match,
        "match_mode": match_mode,
        "match_ratio_bps": match_ratio_bps,
        "first_divergent_index": first_div,
        "prefix_tokens": w_toks[:first_div] if first_div is not None else list(w_toks),
        "claimed_token": claimed_token,
        "true_top1_token": true_top1_token,
        "worker_token_count": len(w_toks),
        "verifier_token_count": len(v_toks),
        "max_logprob_gap_milli": max_margin_gap_milli,
        "margin_gap_milli": div_margin_gap if div_margin_gap is not None else 0,
        "eps_tie_milli": eps_tie_milli,
    }


def make_p4i_v2_dispute_step(
    engine: Any,
    *,
    job_id: str,
    claim_id: str,
    challenger_id: str,
    challenger_pubkey: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    worker_output: str,
    challenger_output: str,
    worker_logprobs_milli: list[int] | None = None,
    challenger_logprobs_milli: list[int] | None = None,
    top1_logprobs_milli: list[int] | None = None,
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI,
    colluding_verifier_ids: list[str] | None = None,
    seckey: bytes | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Emit compact single-token interactive bisection fraud proof `p4i_dispute_step`."""
    cmp_res = compare_outputs_dual(
        worker_output,
        challenger_output,
        worker_logprobs_milli=worker_logprobs_milli,
        verifier_logprobs_milli=challenger_logprobs_milli,
        top1_logprobs_milli=top1_logprobs_milli,
        eps_tie_milli=eps_tie_milli,
    )
    t_star = cmp_res["first_divergent_index"]
    if t_star is None:
        raise ValueError("Cannot open p4i_dispute_step on identical outputs (no divergent token)")
    prefix_sha = engine.sha256_full(
        b"p4i/v2/prefix|" + canonical_json_bytes(cmp_res["prefix_tokens"])
    ).hex()
    w_sha = engine.sha256_full((worker_output or "").encode("utf-8")).hex()
    c_sha = engine.sha256_full((challenger_output or "").encode("utf-8")).hex()

    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "dispute_step",
        "job_id": str(job_id),
        "claim_id": str(claim_id),
        "challenger_id": str(challenger_id),
        "challenger_pubkey": str(challenger_pubkey).lower(),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "first_divergent_index": int(t_star),
        "prefix_token_count": int(t_star),
        "prefix_sha256": prefix_sha,
        "claimed_token": cmp_res["claimed_token"],
        "true_top1_token": cmp_res["true_top1_token"],
        "margin_gap_milli": int(cmp_res["margin_gap_milli"]),
        "eps_tie_milli": int(eps_tie_milli),
        "match_ratio_bps": int(cmp_res["match_ratio_bps"]),
        "worker_output_sha256": w_sha,
        "challenger_output_sha256": c_sha,
        "colluding_verifier_ids": sorted({str(x) for x in (colluding_verifier_ids or []) if str(x)}),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, seckey, custom_sig_hex_fn=custom_sig_hex_fn)


def evaluate_bisection_committee(
    *,
    dispute_step: dict[str, Any],
    committee_votes: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate VRF Tie-Breaker Committee single-token votes via exact-integer `>= 2/3` supermajority."""
    total = len(committee_votes)
    claimed_tok = str(dispute_step.get("claimed_token") or "")
    eps_tie = require_exact_int(dispute_step.get("eps_tie_milli", DEFAULT_EPS_TIE_MILLI), "eps_tie_milli", minimum=0)

    confirm_fraud = 0
    confirm_honest = 0
    vote_records: list[dict[str, Any]] = []
    for v in committee_votes:
        obs_tok = str(v.get("observed_token") or "")
        m_gap = require_exact_int(v.get("margin_gap_milli", 0), "margin_gap_milli", minimum=0)
        agrees_worker = (obs_tok == claimed_tok) or (m_gap <= eps_tie)
        if agrees_worker:
            confirm_honest += 1
        else:
            confirm_fraud += 1
        vote_records.append(
            {
                "member_id": str(v.get("member_id") or ""),
                "pubkey_hex": str(v.get("pubkey_hex") or "").lower(),
                "observed_token": obs_tok,
                "margin_gap_milli": m_gap,
                "vote": "CONFIRM_WORKER" if agrees_worker else "CONFIRM_FRAUD",
            }
        )

    # Exact-integer >= 2/3 supermajority (ZERO floats!): 3 * votes >= 2 * total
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
        "votes": vote_records,
    }


# ---------------------------------------------------------------------------
# Defense 5: Remaining Canonical `p4i/v2` Envelope Builders
# ---------------------------------------------------------------------------

def make_p4i_v2_job(
    engine: Any,
    *,
    job_id: str,
    buyer_pubkey: str,
    advertised_model_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    context_messages: list[dict[str, Any]],
    decoding_spec: dict[str, Any] | None = None,
    anchor_block_height: int = 0,
    anchor_block_hash: str = "",
    bounty_sats: int = 1_000,
    verifier_bounty_sats: int = 250,
    min_reexec_verifiers: int = 1,
    challenger_window_blocks: int = DEFAULT_CHALLENGER_WINDOW_BLOCKS,
    vrf_selected_verifiers: list[dict[str, Any]] | None = None,
    buyer_seckey: bytes | None = None,
) -> dict[str, Any]:
    """Construct (and optionally BIP-340 sign) a canonical `p4i/v2` `job` envelope."""
    b_sats = require_exact_int(bounty_sats, "bounty_sats", minimum=0)
    v_sats = require_exact_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0)
    min_v = require_exact_int(min_reexec_verifiers, "min_reexec_verifiers", minimum=1)
    h = require_exact_int(anchor_block_height, "anchor_block_height", minimum=0)
    bh = str(anchor_block_hash or "").strip().lower()
    if len(bh) != 64:
        bh = engine.sha256_full(f"p4i/v2/anchor-block|{h}".encode("utf-8")).hex()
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
    ctx_sha = compute_p4i_v2_context_sha256(
        engine,
        norm_msgs,
        dspec,
        anchor_block_height=h,
        anchor_block_hash=bh,
    )
    vrf_seed = engine.sha256_full(f"p4i/v2/vrf-seed|{bh}|{job_id}".encode("utf-8")).hex()
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "job",
        "job_id": str(job_id),
        "buyer_pubkey": str(buyer_pubkey).lower(),
        "advertised_model_id": str(advertised_model_id),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "anchor_block_height": h,
        "anchor_block_hash": bh,
        "vrf_seed_sha256": vrf_seed,
        "commit_reveal_required": True,
        "challenger_window_blocks": require_exact_int(challenger_window_blocks, "challenger_window_blocks", minimum=0),
        "context_messages": norm_msgs,
        "context_sha256": ctx_sha,
        "decoding_spec": dspec,
        "bounty_sats": b_sats,
        "verifier_bounty_sats": v_sats,
        "min_reexec_verifiers": min_v,
        "vrf_selected_verifiers": list(vrf_selected_verifiers or []),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, buyer_seckey)


def make_p4i_v2_reexec(
    engine: Any,
    *,
    job: dict[str, Any],
    worker_reveal: dict[str, Any],
    verifier_reveal: dict[str, Any],
    vrf_ticket: dict[str, Any] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_tie_milli: int = DEFAULT_EPS_TIE_MILLI,
    top1_logprobs_milli: list[int] | None = None,
    verdict_override: str | None = None,
    seckey: bytes | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Compare sealed-then-revealed Worker A & Verifier B outputs and sign `p4i/v2` `reexec`."""
    ok, reason = validate_peer_eligibility_v2(
        worker_pubkey=str(worker_reveal.get("pubkey_hex") or ""),
        required_weights_sha256=str(job.get("model_weights_sha256") or ""),
        required_template_sha256=str(job.get("chat_template_sha256") or ""),
        verifier_pubkey=str(verifier_reveal.get("pubkey_hex") or ""),
        verifier_model_weights_sha256=str(verifier_reveal.get("model_weights_sha256") or ""),
        verifier_chat_template_sha256=str(verifier_reveal.get("chat_template_sha256") or ""),
    )
    if not ok:
        raise ValueError(reason)

    cmp_res = compare_outputs_dual(
        str(worker_reveal.get("output_text") or ""),
        str(verifier_reveal.get("output_text") or ""),
        worker_logprobs_milli=worker_reveal.get("logprob_checkpoints") or None,
        verifier_logprobs_milli=verifier_reveal.get("logprob_checkpoints") or None,
        top1_logprobs_milli=top1_logprobs_milli,
        min_match_bps=min_match_bps,
        eps_tie_milli=eps_tie_milli,
    )
    verdict = verdict_override if verdict_override in ("MATCH", "MISMATCH") else cmp_res["verdict"]
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "reexec",
        "job_id": str(job["job_id"]),
        "claim_id": str(worker_reveal["claim_id"]),
        "verifier_id": str(verifier_reveal["peer_id"]),
        "verifier_pubkey": str(verifier_reveal["pubkey_hex"]).lower(),
        "verifier_commit_id": str(verifier_reveal["commit_envelope_id"]).lower(),
        "verifier_reveal_id": str(verifier_reveal["envelope_id"]).lower(),
        "model_weights_sha256": str(verifier_reveal["model_weights_sha256"]).lower(),
        "chat_template_sha256": str(verifier_reveal["chat_template_sha256"]).lower(),
        "vrf_ticket": dict(vrf_ticket) if vrf_ticket else None,
        "verdict": verdict,
        "exact_match": cmp_res["exact_match"],
        "match_mode": cmp_res["match_mode"],
        "match_ratio_bps": cmp_res["match_ratio_bps"],
        "first_divergent_index": cmp_res["first_divergent_index"],
        "margin_gap_milli": cmp_res["margin_gap_milli"],
        "eps_tie_milli": cmp_res["eps_tie_milli"],
        "verifier_output_sha256": str(verifier_reveal["output_sha256"]).lower(),
        "tool_transcript_merkle_root": str(verifier_reveal.get("tool_transcript_merkle_root") or "").lower(),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, seckey, custom_sig_hex_fn=custom_sig_hex_fn)


def make_p4i_v2_settle(
    engine: Any,
    *,
    job_id: str,
    claim_id: str,
    verdict: str,
    accounting: dict[str, Any],
    commit_reveal_verified: bool = True,
    vrf_verified: bool = True,
    bisection_result: dict[str, Any] | None = None,
    fraud_proof: dict[str, Any] | None = None,
    settler_pubkey: str = "",
    settler_seckey: bytes | None = None,
) -> dict[str, Any]:
    """Construct signed `p4i/v2` `settle` envelope recording exact zero-sum settlement."""
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "settle",
        "job_id": str(job_id),
        "claim_id": str(claim_id),
        "verdict": str(verdict),
        "commit_reveal_verified": bool(commit_reveal_verified),
        "vrf_verified": bool(vrf_verified),
        "bisection_result": dict(bisection_result) if bisection_result is not None else None,
        "accounting": dict(accounting),
        "fraud_proof": dict(fraud_proof) if fraud_proof is not None else None,
        "settler_pubkey": str(settler_pubkey).lower(),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, settler_seckey if settler_pubkey else None)


def make_p4i_v2_slash(
    engine: Any,
    *,
    job_id: str,
    claim_id: str,
    slashed_peer_ids: list[str],
    slashed_pubkeys: list[str],
    reason_codes: list[str],
    slashed_bond_sats: int,
    buyer_refund_sats: int,
    challenger_bounty_sats: int,
    slash_burn_sats: int,
    dispute_step_id: str = "",
    first_divergent_index: int | None = None,
    fraud_proof_hash: str = "",
    settler_pubkey: str = "",
    settler_seckey: bytes | None = None,
) -> dict[str, Any]:
    """Construct signed `p4i/v2` `slash` envelope for Graph publication."""
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "slash",
        "job_id": str(job_id),
        "claim_id": str(claim_id),
        "slashed_peer_ids": list(slashed_peer_ids),
        "slashed_pubkeys": [str(p).lower() for p in slashed_pubkeys],
        "reason_codes": sorted({str(c) for c in reason_codes if str(c)}),
        "slashed_bond_sats": require_exact_int(slashed_bond_sats, "slashed_bond_sats", minimum=0),
        "buyer_refund_sats": require_exact_int(buyer_refund_sats, "buyer_refund_sats", minimum=0),
        "challenger_bounty_sats": require_exact_int(challenger_bounty_sats, "challenger_bounty_sats", minimum=0),
        "slash_burn_sats": require_exact_int(slash_burn_sats, "slash_burn_sats", minimum=0),
        "dispute_step_id": str(dispute_step_id).lower(),
        "first_divergent_index": first_divergent_index,
        "fraud_proof_hash": str(fraud_proof_hash).lower(),
        "settler_pubkey": str(settler_pubkey).lower(),
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, settler_seckey if settler_pubkey else None)


def make_p4i_v2_provider(
    engine: Any,
    *,
    worker_id: str,
    model_id: str,
    lab: str,
    dialect: str,
    pubkey_hex: str,
    bond_address: str,
    bond_sats: int,
    quote_sats: int,
    model_weights_sha256: str,
    chat_template_sha256: str,
    shard_sha256: str,
    seckey: bytes | None = None,
    custom_sig_hex_fn: Callable[[str], str] | None = None,
) -> dict[str, Any]:
    """Construct signed `p4i/v2` `provider` capability announcement for zero-tunnel Graph discovery."""
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "provider",
        "job_id": "",
        "worker_id": str(worker_id),
        "model_id": str(model_id),
        "lab": str(lab),
        "dialect": str(dialect),
        "pubkey_hex": str(pubkey_hex).lower(),
        "bond_address": str(bond_address),
        "bond_sats": require_exact_int(bond_sats, "bond_sats", minimum=0),
        "quote_sats": require_exact_int(quote_sats, "quote_sats", minimum=0),
        "model_weights_sha256": str(model_weights_sha256).lower(),
        "chat_template_sha256": str(chat_template_sha256).lower(),
        "shard_sha256": str(shard_sha256).lower(),
        "inbound_ports_required": 0,
        "timestamp": int(time.time()),
    }
    return sign_p4i_v2_envelope(engine, env, seckey, custom_sig_hex_fn=custom_sig_hex_fn)
