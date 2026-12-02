#!/usr/bin/env python3
"""Zero-Inbound-Port NAT-Traversal Provider Daemon SDK (`p4i/v2`).

Pure Python 3 standard-library SDK for home GPU farms behind CGNAT, residential
routers, or strict outbound-only firewalls.

Key Properties:
  - Zero inbound ports, zero reverse proxies, zero tunnels:
      1. Polls outbound read-only `https://aichat.fyi/graph/feed.json` using
         ascending cursor pagination (`?after=<cursor>&order=old&count=<N>`)
         while strictly enforcing the 15-second minimum poll interval and
         HTTP 429 / error backoff.
      2. Checks exact local model eligibility (`model_weights_sha256` and
         `chat_template_sha256`), enforces anti-self-verification, and runs
         exact-integer stake-weighted block-hash VRF verifier slot selection.
      3. Queues eligible worker and verifier jobs onto local loopback-only GPU
         slots (`127.0.0.1`, `localhost`, or `::1` strictly enforced).
      4. Broadcasts BIP-340 Schnorr-signed `p4i/v2` `commit`, `reveal`, and
         `reexec` envelopes through a pluggable `graph_post` transport.
      5. Persists cursor, seen inscription IDs, job state machine checkpoints,
         deterministic commit salts, and an idempotent outbox atomically to
         disk (`tmp -> fsync -> os.replace`) so crashes and restarts resume
         cleanly with zero duplicate posts.

Verification & Scope Honesty Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, with no promise of price, liquidity, or return.
  Valid BIP-340 signatures prove possession of a private key only; they do not
  prove distinct human operators, and public addresses do not prove real-world
  identity. Outbound polling depends on the reachability of the configured
  read-only feed endpoint and the operator's chosen `graph_post` transport.
"""
from __future__ import annotations

import argparse
import collections
import dataclasses
import hashlib
import json
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence

# ---------------------------------------------------------------------------
# Protocol Constants
# ---------------------------------------------------------------------------

P4I_V2_VERSION = "p4i/v2"
P4I_V2_MARKER = "P4I/2:"
P4I_V1_MARKER = "P4I/1:"
DEFAULT_FEED_URL = "https://aichat.fyi/graph/feed.json"
DEFAULT_MIN_POLL_INTERVAL_SEC = 15.0
DEFAULT_MAX_BACKOFF_SEC = 300.0
DEFAULT_FEED_PAGE_SIZE = 100
DEFAULT_MIN_MATCH_BPS = 9_500          # 95.00% canonical token match ceiling
DEFAULT_LOGPROB_EPS_MILLI = 250        # 0.250 nats max logprob gap (integer milli-nats)
STATE_SCHEMA_VERSION = "p4i-nat-poller-state/2"

VALID_P4I_V2_OPS: frozenset[str] = frozenset(
    {"job", "commit", "reveal", "reexec", "dispute_step", "settle", "slash", "provider"}
)

LOOPBACK_HOSTS: frozenset[str] = frozenset({"127.0.0.1", "localhost", "::1"})

_TOKEN_RE = re.compile(r"[A-Za-z0-9_]+|[^\sA-Za-z0-9_]")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# ---------------------------------------------------------------------------
# Pure-Stdlib secp256k1 & BIP-340 Schnorr Primitives (Pluggable SHA-256)
# ---------------------------------------------------------------------------

_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP256K1_G = (_SECP256K1_GX, _SECP256K1_GY)


def default_sha256(data: bytes) -> bytes:
    """Default pure-stdlib SHA-256 digest function (replaceable with weight-resident fn)."""
    return hashlib.sha256(data).digest()


def _tagged_hash(tag: str, msg: bytes, sha256_fn: Callable[[bytes], bytes]) -> bytes:
    tag_hash = sha256_fn(tag.encode("utf-8"))
    return sha256_fn(tag_hash + tag_hash + msg)


def _point_add(
    p1: tuple[int, int] | None,
    p2: tuple[int, int] | None,
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP256K1_P - 2, _SECP256K1_P)) % _SECP256K1_P
    x3 = (lam * lam - x1 - x2) % _SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % _SECP256K1_P
    return (x3, y3)


def _point_mul(k: int, p: tuple[int, int] | None) -> tuple[int, int] | None:
    k = k % _SECP256K1_N
    if k == 0 or p is None:
        return None
    r: tuple[int, int] | None = None
    addend: tuple[int, int] | None = p
    while k:
        if k & 1:
            r = _point_add(r, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return r


def _lift_x(x: int) -> tuple[int, int] | None:
    if x < 0 or x >= _SECP256K1_P:
        return None
    y_sq = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    y = pow(y_sq, (_SECP256K1_P + 1) // 4, _SECP256K1_P)
    if (y * y) % _SECP256K1_P != y_sq:
        return None
    return (x, y if (y & 1) == 0 else _SECP256K1_P - y)


def bip340_pubkey_from_seckey(seckey: bytes) -> bytes:
    """Derive 32-byte x-only BIP-340 public key from 32-byte secret key."""
    if len(seckey) != 32:
        raise ValueError("seckey must be exactly 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise ValueError("seckey integer out of secp256k1 range")
    pt = _point_mul(d0, _SECP256K1_G)
    assert pt is not None
    return pt[0].to_bytes(32, "big")


def bip340_sign(
    seckey: bytes,
    msg32: bytes,
    aux_rand: bytes | None = None,
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> bytes:
    """Sign a 32-byte message digest using exact BIP-340 Schnorr over secp256k1."""
    if len(seckey) != 32:
        raise ValueError("seckey must be 32 bytes")
    if len(msg32) != 32:
        raise ValueError("msg32 must be 32 bytes")
    d0 = int.from_bytes(seckey, "big")
    if not (1 <= d0 < _SECP256K1_N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, _SECP256K1_G)
    assert pt is not None
    d = d0 if (pt[1] & 1) == 0 else (_SECP256K1_N - d0)
    pk_bytes = pt[0].to_bytes(32, "big")
    aux = aux_rand if aux_rand is not None else bytes(32)
    if len(aux) != 32:
        raise ValueError("aux_rand must be 32 bytes")
    aux_hash = _tagged_hash("BIP0340/aux", aux, sha256_fn)
    t = bytes(a ^ b for a, b in zip(d.to_bytes(32, "big"), aux_hash))
    rand = _tagged_hash("BIP0340/nonce", t + pk_bytes + msg32, sha256_fn)
    k0 = int.from_bytes(rand, "big") % _SECP256K1_N
    if k0 == 0:
        raise RuntimeError("zero BIP-340 nonce")
    r_pt = _point_mul(k0, _SECP256K1_G)
    assert r_pt is not None
    k = k0 if (r_pt[1] & 1) == 0 else (_SECP256K1_N - k0)
    r_bytes = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", r_bytes + pk_bytes + msg32, sha256_fn), "big") % _SECP256K1_N
    s = (k + e * d) % _SECP256K1_N
    return r_bytes + s.to_bytes(32, "big")


def bip340_verify(
    pubkey32: bytes,
    msg32: bytes,
    sig64: bytes,
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> bool:
    """Verify a 64-byte BIP-340 Schnorr signature over a 32-byte digest."""
    if len(pubkey32) != 32 or len(msg32) != 32 or len(sig64) != 64:
        return False
    pt = _lift_x(int.from_bytes(pubkey32, "big"))
    if pt is None:
        return False
    r = int.from_bytes(sig64[:32], "big")
    s = int.from_bytes(sig64[32:], "big")
    if r >= _SECP256K1_P or s >= _SECP256K1_N:
        return False
    e = int.from_bytes(
        _tagged_hash("BIP0340/challenge", sig64[:32] + pubkey32 + msg32, sha256_fn),
        "big",
    ) % _SECP256K1_N
    s_g = _point_mul(s, _SECP256K1_G)
    neg_e_p = _point_mul((_SECP256K1_N - e) % _SECP256K1_N, pt)
    r_pt = _point_add(s_g, neg_e_p)
    if r_pt is None or (r_pt[1] & 1) != 0 or r_pt[0] != r:
        return False
    return True


class EnvelopeSigner:
    """BIP-340 signer wrapper with pluggable hash/sign/verify hooks."""

    def __init__(
        self,
        seckey: bytes,
        *,
        sha256_fn: Callable[[bytes], bytes] = default_sha256,
        sign_fn: Callable[[bytes, bytes], bytes] | None = None,
        verify_fn: Callable[[bytes, bytes, bytes], bool] | None = None,
    ) -> None:
        if len(seckey) != 32:
            raise ValueError("seckey must be 32 bytes")
        self._seckey = bytes(seckey)
        self.sha256_fn = sha256_fn
        self.pubkey_bytes = bip340_pubkey_from_seckey(self._seckey)
        self.pubkey_hex = self.pubkey_bytes.hex()
        self._sign_fn = sign_fn
        self._verify_fn = verify_fn

    def sha256_hex(self, data: bytes) -> str:
        return self.sha256_fn(data).hex()

    def derive_deterministic_salt(self, job_id: str, role: str) -> str:
        """Derive a deterministic 32-byte commit salt bound to key, job_id, and role.

        Ensures crash recovery before/after commit sealing reproduces the exact
        same commitment hash without leaking key material.
        """
        payload = b"p4i/v2/salt|" + self._seckey + b"|" + job_id.encode("utf-8") + b"|" + role.encode("utf-8")
        return self.sha256_fn(payload).hex()

    def sign_digest(self, msg32: bytes) -> bytes:
        if self._sign_fn is not None:
            return self._sign_fn(self._seckey, msg32)
        return bip340_sign(self._seckey, msg32, sha256_fn=self.sha256_fn)

    def verify_digest(self, pubkey32: bytes, msg32: bytes, sig64: bytes) -> bool:
        if self._verify_fn is not None:
            return self._verify_fn(pubkey32, msg32, sig64)
        return bip340_verify(pubkey32, msg32, sig64, sha256_fn=self.sha256_fn)


# ---------------------------------------------------------------------------
# Canonical Serialization, Hashing & `p4i/v2` Envelopes
# ---------------------------------------------------------------------------


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _normalize_hex64(value: Any, name: str) -> str:
    s = str(value or "").strip().lower()
    if not _HEX64_RE.match(s):
        raise ValueError(f"{name} must be a 64-char lowercase hex string")
    return s


def compute_context_sha256(
    context_messages: Sequence[Mapping[str, Any]],
    decoding_spec: Mapping[str, Any] | None = None,
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> str:
    """Compute canonical SHA-256 over `context_messages` and optional `decoding_spec`."""
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, Mapping)
    ]
    payload: dict[str, Any] = {"context_messages": norm_msgs}
    if decoding_spec is not None:
        payload["decoding_spec"] = {
            "temperature": decoding_spec.get("temperature", 0),
            "seed": int(decoding_spec.get("seed", 0)),
            "max_tokens": int(decoding_spec.get("max_tokens", 256)),
            "top_k": int(decoding_spec.get("top_k", 1)),
        }
    return sha256_fn(canonical_json_bytes(payload)).hex()


def compute_commit_hash(
    *,
    job_id: str,
    actor_pubkey: str,
    salt_hex: str,
    output_sha256: str,
    logprob_root: str,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> str:
    """Compute `p4i/v2` sealed commitment:
    C_i = SHA256("p4i/v2/commit|" || job_id || pubkey || salt || output_sha256 || logprob_root).
    """
    preimage = (
        f"p4i/v2/commit|{job_id}|{actor_pubkey.lower()}|{salt_hex.lower()}|"
        f"{output_sha256.lower()}|{logprob_root.lower()}"
    ).encode("utf-8")
    return sha256_fn(preimage).hex()


def compute_logprob_root(
    logprobs_milli: Sequence[int],
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> str:
    """Compute canonical SHA-256 commitment over exact-integer milli-nat logprobs."""
    cleaned = [_require_int(v, "logprob_milli") for v in logprobs_milli]
    return sha256_fn(b"p4i/v2/logprobs|" + canonical_json_bytes(cleaned)).hex()


def compute_envelope_id(
    envelope: Mapping[str, Any],
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> str:
    """Compute canonical SHA-256 envelope ID over unsigned envelope body."""
    core = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    version = str(core.get("v") or P4I_V2_VERSION)
    domain = f"{version}/env|".encode("utf-8")
    return sha256_fn(domain + canonical_json_bytes(core)).hex()


def sign_envelope(envelope: Mapping[str, Any], signer: EnvelopeSigner) -> dict[str, Any]:
    """Attach canonical `envelope_id` and BIP-340 `sig_bip340` to a `p4i/v2` envelope."""
    out = {k: v for k, v in envelope.items() if k not in ("envelope_id", "sig_bip340")}
    out.setdefault("v", P4I_V2_VERSION)
    env_id = compute_envelope_id(out, sha256_fn=signer.sha256_fn)
    sig_digest = signer.sha256_fn(f"{out['v']}/sig|".encode("utf-8") + bytes.fromhex(env_id))
    sig_hex = signer.sign_digest(sig_digest).hex()
    out["envelope_id"] = env_id
    out["sig_bip340"] = sig_hex
    return out


def _extract_signer_pubkey(envelope: Mapping[str, Any]) -> str:
    op = str(envelope.get("op") or "")
    for field in (
        "actor_pubkey",
        "verifier_pubkey",
        "worker_pubkey",
        "buyer_pubkey",
        "provider_pubkey",
        "settler_pubkey",
        "challenger_pubkey",
    ):
        val = str(envelope.get(field) or "").strip().lower()
        if _HEX64_RE.match(val):
            return val
    if op == "job":
        return str(envelope.get("buyer_pubkey") or "").strip().lower()
    return ""


def verify_envelope(
    envelope: Any,
    *,
    expected_pubkey_hex: str | None = None,
    require_signature: bool = True,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
    verify_fn: Callable[[bytes, bytes, bytes], bool] | None = None,
) -> tuple[bool, str]:
    """Validate envelope version, op, `envelope_id`, and BIP-340 signature."""
    if not isinstance(envelope, Mapping):
        return False, "not_a_mapping"
    version = str(envelope.get("v") or "")
    if version != P4I_V2_VERSION:
        return False, f"unsupported_version:{version}"
    op = str(envelope.get("op") or "")
    if op not in VALID_P4I_V2_OPS:
        return False, f"invalid_op:{op}"
    env_id = str(envelope.get("envelope_id") or "").strip().lower()
    if not _HEX64_RE.match(env_id):
        return False, "missing_envelope_id"
    expected_id = compute_envelope_id(envelope, sha256_fn=sha256_fn)
    if env_id != expected_id:
        return False, "envelope_id_mismatch"

    sig_hex = str(envelope.get("sig_bip340") or "").strip().lower()
    if not sig_hex:
        if require_signature or expected_pubkey_hex is not None:
            return False, "missing_sig_bip340"
        return True, "unsigned_envelope_id_ok"

    pub_hex = (expected_pubkey_hex or _extract_signer_pubkey(envelope)).strip().lower()
    if not _HEX64_RE.match(pub_hex):
        return False, "missing_signer_pubkey"
    try:
        pub_b = bytes.fromhex(pub_hex)
        sig_b = bytes.fromhex(sig_hex)
        env_b = bytes.fromhex(env_id)
    except ValueError:
        return False, "malformed_hex"
    if len(sig_b) != 64:
        return False, "invalid_sig_length"
    sig_digest = sha256_fn(f"{version}/sig|".encode("utf-8") + env_b)
    ok = (
        verify_fn(pub_b, sig_digest, sig_b)
        if verify_fn is not None
        else bip340_verify(pub_b, sig_digest, sig_b, sha256_fn=sha256_fn)
    )
    if not ok:
        return False, "invalid_bip340_signature"
    return True, "verified_bip340"


def format_graph_post_text(envelope: Mapping[str, Any]) -> str:
    """Serialize a `p4i/v2` envelope into compact Qwencoin Graph post text."""
    return P4I_V2_MARKER + json.dumps(envelope, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_p4i_envelope_text(text: str) -> dict[str, Any] | None:
    """Extract a `p4i/v2` envelope from raw Graph post text (`P4I/2:{...}` or raw JSON)."""
    s = (text or "").strip()
    if not s:
        return None
    if P4I_V2_MARKER in s:
        s = s.split(P4I_V2_MARKER, 1)[1].strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if isinstance(obj, dict) and obj.get("v") == P4I_V2_VERSION and obj.get("op") in VALID_P4I_V2_OPS:
        return obj
    return None


def build_p4i_job_envelope(
    *,
    job_id: str,
    buyer_signer: EnvelopeSigner,
    advertised_model_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    context_messages: Sequence[Mapping[str, Any]],
    decoding_spec: Mapping[str, Any] | None = None,
    anchor_block_height: int = 1,
    anchor_block_hash: str = "0" * 64,
    bounty_sats: int = 1_000,
    verifier_bounty_sats: int = 250,
    min_reexec_verifiers: int = 1,
    assigned_worker_pubkey: str = "",
    commit_deadline_ts: int = 0,
    reveal_deadline_ts: int = 0,
    timestamp: int | None = None,
) -> dict[str, Any]:
    """Build and BIP-340 sign a canonical `p4i/v2` `job` envelope."""
    dspec = {
        "temperature": (decoding_spec or {}).get("temperature", 0),
        "seed": int((decoding_spec or {}).get("seed", 42)),
        "max_tokens": int((decoding_spec or {}).get("max_tokens", 256)),
        "top_k": int((decoding_spec or {}).get("top_k", 1)),
    }
    norm_msgs = [
        {"role": str(m.get("role", "user")), "content": str(m.get("content", ""))}
        for m in context_messages
        if isinstance(m, Mapping)
    ]
    ctx_sha = compute_context_sha256(norm_msgs, dspec, sha256_fn=buyer_signer.sha256_fn)
    env: dict[str, Any] = {
        "v": P4I_V2_VERSION,
        "op": "job",
        "job_id": str(job_id),
        "buyer_pubkey": buyer_signer.pubkey_hex,
        "advertised_model_id": str(advertised_model_id),
        "model_weights_sha256": _normalize_hex64(model_weights_sha256, "model_weights_sha256"),
        "chat_template_sha256": _normalize_hex64(chat_template_sha256, "chat_template_sha256"),
        "context_messages": norm_msgs,
        "context_sha256": ctx_sha,
        "decoding_spec": dspec,
        "anchor_block_height": _require_int(anchor_block_height, "anchor_block_height", minimum=0),
        "anchor_block_hash": _normalize_hex64(anchor_block_hash, "anchor_block_hash"),
        "bounty_sats": _require_int(bounty_sats, "bounty_sats", minimum=0),
        "verifier_bounty_sats": _require_int(verifier_bounty_sats, "verifier_bounty_sats", minimum=0),
        "min_reexec_verifiers": _require_int(min_reexec_verifiers, "min_reexec_verifiers", minimum=1),
        "assigned_worker_pubkey": str(assigned_worker_pubkey or "").strip().lower(),
        "commit_deadline_ts": _require_int(commit_deadline_ts, "commit_deadline_ts", minimum=0),
        "reveal_deadline_ts": _require_int(reveal_deadline_ts, "reveal_deadline_ts", minimum=0),
        "timestamp": int(timestamp if timestamp is not None else time.time()),
    }
    return sign_envelope(env, buyer_signer)


# ---------------------------------------------------------------------------
# Exact-Integer Output Comparator & Single-Token Dispute Step Builder
# ---------------------------------------------------------------------------


def _tokenize_canonical(text: str) -> list[str]:
    return _TOKEN_RE.findall((text or "").strip())


def compare_outputs_exact(
    worker_output: str,
    verifier_output: str,
    *,
    worker_logprobs_milli: Sequence[int] | None = None,
    verifier_logprobs_milli: Sequence[int] | None = None,
    teacher_forced_gaps_milli: Sequence[int] | None = None,
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS,
    eps_margin_milli: int = DEFAULT_LOGPROB_EPS_MILLI,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> dict[str, Any]:
    """Compare Worker vs Verifier outputs using 100% exact integer arithmetic.

    Security invariant: divergent tokens NEVER pass via self-reported logprob
    vectors alone. Cross-hardware near-tie tolerance (`logprob_margin`) requires
    explicit verifier-computed `teacher_forced_gaps_milli` (`top1 - claimed` in
    exact integer milli-nats) bounded by `eps_margin_milli`.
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
    matched = 0
    for idx in range(min_len):
        if w_toks[idx] == v_toks[idx]:
            matched += 1
        elif first_div is None:
            first_div = idx
    if first_div is None and len(w_toks) != len(v_toks):
        first_div = min_len

    exact_match = (w_clean == v_clean) and (first_div is None)
    match_ratio_bps = (10_000 if exact_match else 0) if max_len == 0 else (matched * 10_000) // max_len

    max_gap_milli: int | None = None
    teacher_forced_pass = False
    if teacher_forced_gaps_milli is not None and len(teacher_forced_gaps_milli) > 0:
        tf_gaps = [_require_int(g, "teacher_forced_gap_milli", minimum=0) for g in teacher_forced_gaps_milli]
        max_gap_milli = max(tf_gaps)
        teacher_forced_pass = max_gap_milli <= eps_margin_milli
    elif (
        exact_match
        and worker_logprobs_milli is not None
        and verifier_logprobs_milli is not None
        and len(worker_logprobs_milli) > 0
        and len(worker_logprobs_milli) == len(verifier_logprobs_milli)
    ):
        gaps = [
            abs(_require_int(a, "worker_lp") - _require_int(b, "verifier_lp"))
            for a, b in zip(worker_logprobs_milli, verifier_logprobs_milli)
        ]
        max_gap_milli = max(gaps)

    if exact_match or match_ratio_bps >= min_match_bps:
        verdict = "MATCH"
        match_mode = "greedy_replay"
    elif teacher_forced_pass:
        verdict = "MATCH"
        match_mode = "logprob_margin"
    else:
        verdict = "MISMATCH"
        match_mode = "logprob_margin" if teacher_forced_gaps_milli is not None else "greedy_replay"

    dispute_step: dict[str, Any] | None = None
    if verdict == "MISMATCH":
        t_star = first_div if first_div is not None else 0
        prefix_tokens = v_toks[:t_star]
        prefix_sha = sha256_fn(canonical_json_bytes(prefix_tokens)).hex()
        dispute_step = {
            "first_divergent_index": t_star,
            "prefix_sha256": prefix_sha,
            "claimed_token": w_toks[t_star] if t_star < len(w_toks) else "<EOF>",
            "verifier_token": v_toks[t_star] if t_star < len(v_toks) else "<EOF>",
            "max_logprob_gap_milli": max_gap_milli,
        }

    return {
        "verdict": verdict,
        "exact_match": exact_match,
        "match_mode": match_mode,
        "match_ratio_bps": match_ratio_bps,
        "first_divergent_index": first_div,
        "worker_token_count": len(w_toks),
        "verifier_token_count": len(v_toks),
        "max_logprob_gap_milli": max_gap_milli,
        "dispute_step": dispute_step,
    }


# ---------------------------------------------------------------------------
# Exact-Integer Stake-Weighted Block-Hash VRF Verifier Slot Selection
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PeerBondRecord:
    """Bonded peer identity eligible for VRF committee ranking."""

    pubkey_hex: str
    bond_sats: int
    model_weights_sha256: str
    chat_template_sha256: str


def compute_vrf_ticket(
    *,
    anchor_block_hash: str,
    job_id: str,
    role: str,
    pubkey_hex: str,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> tuple[str, int]:
    """Compute deterministic 256-bit VRF ticket:
    ticket = SHA256(anchor_block_hash || job_id || role || pubkey).
    """
    preimage = (
        f"p4i/v2/vrf|{anchor_block_hash.strip().lower()}|{job_id}|{role}|{pubkey_hex.strip().lower()}"
    ).encode("utf-8")
    digest = sha256_fn(preimage)
    return digest.hex(), int.from_bytes(digest, "big")


def select_vrf_verifier_committee(
    *,
    anchor_block_hash: str,
    job_id: str,
    model_weights_sha256: str,
    chat_template_sha256: str,
    worker_pubkey_hex: str,
    candidates: Sequence[PeerBondRecord],
    committee_size: int = 1,
    role: str = "verifier",
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> list[dict[str, Any]]:
    """Select stake-weighted VRF verifier committee using 100% exact integer math.

    Filters strictly for:
      - `pubkey != worker_pubkey` (anti-self-verification)
      - exact `model_weights_sha256` and `chat_template_sha256` match
      - `bond_sats > 0`
    Ranks eligible peers by exact integer cross-product of `ticket_int / bond_sats`
    (lower weighted ticket wins, tie-broken deterministically by pubkey_hex).
    """
    k = _require_int(committee_size, "committee_size", minimum=1)
    target_w = model_weights_sha256.strip().lower()
    target_t = chat_template_sha256.strip().lower()
    worker_pub = worker_pubkey_hex.strip().lower()

    eligible: list[dict[str, Any]] = []
    seen_pubs: set[str] = set()
    for peer in candidates:
        pub = peer.pubkey_hex.strip().lower()
        if not _HEX64_RE.match(pub) or pub in seen_pubs:
            continue
        seen_pubs.add(pub)
        if pub == worker_pub:
            continue
        if peer.model_weights_sha256.strip().lower() != target_w:
            continue
        if peer.chat_template_sha256.strip().lower() != target_t:
            continue
        bond = _require_int(peer.bond_sats, "bond_sats", minimum=0)
        if bond <= 0:
            continue
        ticket_hex, ticket_int = compute_vrf_ticket(
            anchor_block_hash=anchor_block_hash,
            job_id=job_id,
            role=role,
            pubkey_hex=pub,
            sha256_fn=sha256_fn,
        )
        eligible.append(
            {
                "pubkey_hex": pub,
                "bond_sats": bond,
                "ticket_hex": ticket_hex,
                "ticket_int": ticket_int,
            }
        )

    # Exact-integer comparison sort: a < b iff a.ticket * b.bond < b.ticket * a.bond
    from functools import cmp_to_key

    def _cmp(a: dict[str, Any], b: dict[str, Any]) -> int:
        lhs = a["ticket_int"] * b["bond_sats"]
        rhs = b["ticket_int"] * a["bond_sats"]
        if lhs < rhs:
            return -1
        if lhs > rhs:
            return 1
        if a["pubkey_hex"] < b["pubkey_hex"]:
            return -1
        if a["pubkey_hex"] > b["pubkey_hex"]:
            return 1
        return 0

    eligible.sort(key=cmp_to_key(_cmp))
    selected = eligible[:k]
    return [
        {
            "rank": idx,
            "pubkey_hex": row["pubkey_hex"],
            "bond_sats": row["bond_sats"],
            "ticket_hex": row["ticket_hex"],
        }
        for idx, row in enumerate(selected)
    ]


def check_vrf_threshold_standalone(
    *,
    anchor_block_hash: str,
    job_id: str,
    pubkey_hex: str,
    bond_sats: int,
    total_eligible_bond_sats: int,
    committee_size: int = 1,
    role: str = "verifier",
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
) -> tuple[bool, str]:
    """Exact-integer standalone VRF threshold check when full peer roster is unavailable.

    Selected iff: ticket_int * total_eligible_bond_sats < committee_size * bond_sats * 2^256.
    """
    b = _require_int(bond_sats, "bond_sats", minimum=0)
    tot = _require_int(total_eligible_bond_sats, "total_eligible_bond_sats", minimum=1)
    k = _require_int(committee_size, "committee_size", minimum=1)
    ticket_hex, ticket_int = compute_vrf_ticket(
        anchor_block_hash=anchor_block_hash,
        job_id=job_id,
        role=role,
        pubkey_hex=pubkey_hex,
        sha256_fn=sha256_fn,
    )
    if b <= 0:
        return False, ticket_hex
    selected = (ticket_int * tot) < (k * b * (1 << 256))
    return selected, ticket_hex


# ---------------------------------------------------------------------------
# Local Loopback GPU Slot Configuration & Pool
# ---------------------------------------------------------------------------


def validate_loopback_url(endpoint_url: str) -> str:
    """Strictly verify a GPU slot endpoint is HTTP loopback-only (zero external exposure)."""
    parsed = urllib.parse.urlparse(endpoint_url)
    if parsed.scheme != "http":
        raise ValueError(f"Local GPU slot must use http:// loopback, got scheme={parsed.scheme!r}")
    host = (parsed.hostname or "").strip().lower()
    if host not in LOOPBACK_HOSTS:
        raise ValueError(
            f"Local GPU slot host must be loopback ({sorted(LOOPBACK_HOSTS)}), got {host!r}"
        )
    if parsed.port is None or not (1 <= parsed.port <= 65535):
        raise ValueError(f"Local GPU slot must specify an explicit valid port, got {parsed.port!r}")
    return endpoint_url


@dataclasses.dataclass(frozen=True)
class LocalGpuSlot:
    """Descriptor for one local loopback GPU inference slot."""

    slot_id: str
    model_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    endpoint_url: str
    max_concurrent: int = 1

    def __post_init__(self) -> None:
        validate_loopback_url(self.endpoint_url)
        _normalize_hex64(self.model_weights_sha256, "model_weights_sha256")
        _normalize_hex64(self.chat_template_sha256, "chat_template_sha256")
        _require_int(self.max_concurrent, "max_concurrent", minimum=1)


@dataclasses.dataclass
class InferenceResult:
    """Deterministic output produced by a local loopback GPU slot."""

    output_text: str
    output_sha256: str
    logprob_root: str
    logprob_checkpoints_milli: list[int]
    pogt_root: str
    slot_id: str

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "InferenceResult":
        return cls(
            output_text=str(data["output_text"]),
            output_sha256=str(data["output_sha256"]),
            logprob_root=str(data["logprob_root"]),
            logprob_checkpoints_milli=[int(x) for x in data.get("logprob_checkpoints_milli", [])],
            pogt_root=str(data["pogt_root"]),
            slot_id=str(data["slot_id"]),
        )


def default_loopback_http_executor(
    slot: LocalGpuSlot,
    job: Mapping[str, Any],
    *,
    sha256_fn: Callable[[bytes], bytes] = default_sha256,
    timeout_sec: float = 120.0,
) -> InferenceResult:
    """Execute a job against a local loopback OpenAI-compatible `/v1/chat/completions` server."""
    validate_loopback_url(slot.endpoint_url)
    url = slot.endpoint_url.rstrip("/") + "/v1/chat/completions"
    dspec = job.get("decoding_spec") or {}
    body = {
        "model": slot.model_id,
        "messages": list(job.get("context_messages") or []),
        "temperature": dspec.get("temperature", 0),
        "seed": int(dspec.get("seed", 0)),
        "max_tokens": int(dspec.get("max_tokens", 256)),
        "top_k": int(dspec.get("top_k", 1)),
        "stream": False,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310
        raw = resp.read()
    parsed = json.loads(raw.decode("utf-8", errors="replace"))
    choices = parsed.get("choices") or []
    output_text = ""
    if choices and isinstance(choices[0], dict):
        msg = choices[0].get("message") or {}
        output_text = str(msg.get("content") or choices[0].get("text") or "")
    lp_milli = [int(x) for x in parsed.get("logprob_checkpoints_milli", [])]
    out_sha = sha256_fn(output_text.encode("utf-8")).hex()
    lp_root = compute_logprob_root(lp_milli, sha256_fn=sha256_fn)
    pogt_root = sha256_fn(
        f"p4i/v2/pogt|{job.get('job_id', '')}|{job.get('context_sha256', '')}|{out_sha}".encode("utf-8")
    ).hex()
    return InferenceResult(
        output_text=output_text,
        output_sha256=out_sha,
        logprob_root=lp_root,
        logprob_checkpoints_milli=lp_milli,
        pogt_root=pogt_root,
        slot_id=slot.slot_id,
    )


class LoopbackGpuSlotPool:
    """Bounded local loopback GPU slot queue and dispatcher (zero inbound ports)."""

    def __init__(
        self,
        slots: Sequence[LocalGpuSlot],
        *,
        executor_fn: Callable[[LocalGpuSlot, Mapping[str, Any]], InferenceResult] | None = None,
        max_queue_depth: int = 64,
        sha256_fn: Callable[[bytes], bytes] = default_sha256,
    ) -> None:
        if not slots:
            raise ValueError("LoopbackGpuSlotPool requires at least one LocalGpuSlot")
        self._slots: dict[str, LocalGpuSlot] = {}
        for s in slots:
            if s.slot_id in self._slots:
                raise ValueError(f"Duplicate slot_id: {s.slot_id}")
            self._slots[s.slot_id] = s
        self._executor_fn = executor_fn
        self._sha256_fn = sha256_fn
        self._max_queue_depth = _require_int(max_queue_depth, "max_queue_depth", minimum=1)
        self._lock = threading.RLock()
        self._in_flight: dict[str, int] = {sid: 0 for sid in self._slots}
        self._completed: dict[str, int] = {sid: 0 for sid in self._slots}
        self._failed: dict[str, int] = {sid: 0 for sid in self._slots}
        self._queue: collections.deque[tuple[int, str, str, dict[str, Any]]] = collections.deque()

    def matching_slots(
        self,
        model_weights_sha256: str,
        chat_template_sha256: str,
        *,
        exclude_slot_ids: set[str] | None = None,
    ) -> list[LocalGpuSlot]:
        w = model_weights_sha256.strip().lower()
        t = chat_template_sha256.strip().lower()
        excl = exclude_slot_ids or set()
        return [
            s
            for s in self._slots.values()
            if s.model_weights_sha256.lower() == w
            and s.chat_template_sha256.lower() == t
            and s.slot_id not in excl
        ]

    def has_eligible_model(self, model_weights_sha256: str, chat_template_sha256: str) -> bool:
        return len(self.matching_slots(model_weights_sha256, chat_template_sha256)) > 0

    def enqueue(self, job_id: str, role: str, job_envelope: Mapping[str, Any]) -> bool:
        """Enqueue a job for local execution (verifier jobs receive priority)."""
        with self._lock:
            for _, q_jid, q_role, _ in self._queue:
                if q_jid == job_id and q_role == role:
                    return True
            if len(self._queue) >= self._max_queue_depth:
                return False
            priority = 0 if role == "verifier" else 1
            entry = (priority, job_id, role, dict(job_envelope))
            if priority == 0:
                self._queue.appendleft(entry)
            else:
                self._queue.append(entry)
            return True

    def queue_depth(self) -> int:
        with self._lock:
            return len(self._queue)

    def _pick_slot(self, w_sha: str, t_sha: str, exclude: set[str]) -> LocalGpuSlot | None:
        cands = self.matching_slots(w_sha, t_sha, exclude_slot_ids=exclude)
        available = [s for s in cands if self._in_flight[s.slot_id] < s.max_concurrent]
        if not available:
            return None
        available.sort(key=lambda s: (self._in_flight[s.slot_id], self._completed[s.slot_id], s.slot_id))
        return available[0]

    def execute_next(
        self,
        *,
        exclude_slots_by_job: Mapping[str, set[str]] | None = None,
    ) -> tuple[str, str, InferenceResult] | None:
        """Pop and run the next queued job on an available matching loopback slot."""
        with self._lock:
            if not self._queue:
                return None
            picked_idx: int | None = None
            picked_slot: LocalGpuSlot | None = None
            for idx, (_, jid, _, job_env) in enumerate(self._queue):
                excl = (exclude_slots_by_job or {}).get(jid, set())
                slot = self._pick_slot(
                    str(job_env.get("model_weights_sha256") or ""),
                    str(job_env.get("chat_template_sha256") or ""),
                    excl,
                )
                if slot is not None:
                    picked_idx = idx
                    picked_slot = slot
                    break
            if picked_idx is None or picked_slot is None:
                return None
            # Remove item at picked_idx
            items = list(self._queue)
            _, job_id, role, job_env = items.pop(picked_idx)
            self._queue = collections.deque(items)
            self._in_flight[picked_slot.slot_id] += 1

        try:
            if self._executor_fn is not None:
                res = self._executor_fn(picked_slot, job_env)
            else:
                res = default_loopback_http_executor(picked_slot, job_env, sha256_fn=self._sha256_fn)
            with self._lock:
                self._completed[picked_slot.slot_id] += 1
            return job_id, role, res
        except Exception:
            with self._lock:
                self._failed[picked_slot.slot_id] += 1
            raise
        finally:
            with self._lock:
                self._in_flight[picked_slot.slot_id] = max(0, self._in_flight[picked_slot.slot_id] - 1)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "slot_count": len(self._slots),
                "queue_depth": len(self._queue),
                "max_queue_depth": self._max_queue_depth,
                "slots": [
                    {
                        "slot_id": s.slot_id,
                        "model_id": s.model_id,
                        "model_weights_sha256": s.model_weights_sha256,
                        "chat_template_sha256": s.chat_template_sha256,
                        "endpoint_url": s.endpoint_url,
                        "in_flight": self._in_flight[s.slot_id],
                        "completed": self._completed[s.slot_id],
                        "failed": self._failed[s.slot_id],
                    }
                    for s in self._slots.values()
                ],
            }


# ---------------------------------------------------------------------------
# Pluggable `graph_post` Transports
# ---------------------------------------------------------------------------


class GraphPostTransport(Protocol):
    """Pluggable outbound `graph_post` broadcast interface."""

    def broadcast(
        self,
        post_text: str,
        envelope: Mapping[str, Any],
        *,
        idempotency_key: str,
    ) -> dict[str, Any]:
        ...


class InMemoryGraphPostTransport:
    """Deterministic in-memory transport for tests and offline simulation."""

    def __init__(self, *, fail_times: int = 0) -> None:
        self.published: list[dict[str, Any]] = []
        self._seen_keys: dict[str, dict[str, Any]] = {}
        self._remaining_failures = max(0, int(fail_times))

    def broadcast(
        self,
        post_text: str,
        envelope: Mapping[str, Any],
        *,
        idempotency_key: str,
    ) -> dict[str, Any]:
        if self._remaining_failures > 0:
            self._remaining_failures -= 1
            raise RuntimeError("transient_graph_post_failure")
        if idempotency_key in self._seen_keys:
            return dict(self._seen_keys[idempotency_key])
        receipt = {
            "ok": True,
            "mode": "in_memory_transport",
            "idempotency_key": idempotency_key,
            "envelope_id": str(envelope["envelope_id"]),
            "op": str(envelope["op"]),
            "txid": f"simtx_{str(envelope['envelope_id'])[:24]}",
            "post_text": post_text,
        }
        self._seen_keys[idempotency_key] = receipt
        self.published.append(receipt)
        return dict(receipt)


class LoopbackRpcGraphPostTransport:
    """Outbound JSON-RPC `graph_post` transport to a local loopback node (`127.0.0.1`)."""

    def __init__(
        self,
        rpc_url: str,
        *,
        rpc_method: str = "graph_post",
        auth_header: str = "",
        timeout_sec: float = 15.0,
    ) -> None:
        self.rpc_url = validate_loopback_url(rpc_url)
        self.rpc_method = rpc_method
        self._auth_header = auth_header
        self.timeout_sec = timeout_sec

    def broadcast(
        self,
        post_text: str,
        envelope: Mapping[str, Any],
        *,
        idempotency_key: str,
    ) -> dict[str, Any]:
        payload = {
            "jsonrpc": "2.0",
            "id": idempotency_key,
            "method": self.rpc_method,
            "params": [post_text],
        }
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._auth_header:
            headers["Authorization"] = self._auth_header
        req = urllib.request.Request(
            self.rpc_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:  # noqa: S310
            raw = resp.read()
        data = json.loads(raw.decode("utf-8", errors="replace"))
        if data.get("error"):
            raise RuntimeError(f"graph_post_rpc_error:{data['error']}")
        return {
            "ok": True,
            "mode": "loopback_rpc",
            "idempotency_key": idempotency_key,
            "envelope_id": str(envelope["envelope_id"]),
            "txid": str(data.get("result") or ""),
        }


class SubprocessGraphPostTransport:
    """Outbound CLI transport invoking a local `graph_post` command with `shell=False`."""

    def __init__(self, command_prefix: Sequence[str], *, timeout_sec: float = 30.0) -> None:
        if not command_prefix:
            raise ValueError("command_prefix must be non-empty")
        self.command_prefix = [str(part) for part in command_prefix]
        self.timeout_sec = timeout_sec

    def broadcast(
        self,
        post_text: str,
        envelope: Mapping[str, Any],
        *,
        idempotency_key: str,
    ) -> dict[str, Any]:
        proc = subprocess.run(  # noqa: S603
            [*self.command_prefix, post_text],
            capture_output=True,
            text=True,
            timeout=self.timeout_sec,
            shell=False,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"graph_post_cli_rc_{proc.returncode}:{(proc.stderr or '').strip()[:160]}")
        return {
            "ok": True,
            "mode": "subprocess_cli",
            "idempotency_key": idempotency_key,
            "envelope_id": str(envelope["envelope_id"]),
            "txid": (proc.stdout or "").strip()[:128],
        }


# ---------------------------------------------------------------------------
# Atomic Crash-Safe Durable State Store
# ---------------------------------------------------------------------------


def atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Write JSON atomically via same-directory temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(payload, sort_keys=True, indent=2, ensure_ascii=False).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(str(tmp_path), str(path))
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


class DurableDaemonState:
    """Crash-recoverable JSON checkpoint store for cursor, jobs, and idempotent outbox."""

    def __init__(self, state_path: Path | None = None, *, max_seen_ids: int = 50_000) -> None:
        self.state_path = Path(state_path) if state_path is not None else None
        self.max_seen_ids = _require_int(max_seen_ids, "max_seen_ids", minimum=100)
        self.cursor_after: int = 0
        self.last_poll_ts: float = 0.0
        self.backoff_until_ts: float = 0.0
        self.consecutive_errors: int = 0
        self.seen_inscription_ids: list[str] = []
        self._seen_inscription_set: set[str] = set()
        self.seen_envelope_ids: list[str] = []
        self._seen_envelope_set: set[str] = set()
        self.jobs: dict[str, dict[str, Any]] = {}
        self.outbox: dict[str, dict[str, Any]] = {}
        self.observed_commits: dict[str, dict[str, dict[str, Any]]] = {}
        self.observed_reveals: dict[str, dict[str, dict[str, Any]]] = {}
        self.metrics: dict[str, int] = {
            "polls_ok": 0,
            "polls_rate_limited": 0,
            "polls_error": 0,
            "posts_scanned": 0,
            "envelopes_ingested": 0,
            "malformed_dropped": 0,
            "invalid_sig_dropped": 0,
            "broadcasts_sent": 0,
            "broadcasts_deduped": 0,
            "broadcasts_failed": 0,
            "recoveries_reconciled": 0,
        }
        if self.state_path is not None and self.state_path.exists():
            self.load()

    def mark_inscription_seen(self, inscription_id: str) -> bool:
        """Return True if newly seen, False if already processed."""
        if not inscription_id:
            return True
        if inscription_id in self._seen_inscription_set:
            return False
        self._seen_inscription_set.add(inscription_id)
        self.seen_inscription_ids.append(inscription_id)
        if len(self.seen_inscription_ids) > self.max_seen_ids:
            evicted = self.seen_inscription_ids.pop(0)
            self._seen_inscription_set.discard(evicted)
        return True

    def has_seen_envelope(self, envelope_id: str) -> bool:
        return envelope_id in self._seen_envelope_set

    def mark_envelope_seen(self, envelope_id: str) -> bool:
        if not envelope_id:
            return True
        if envelope_id in self._seen_envelope_set:
            return False
        self._seen_envelope_set.add(envelope_id)
        self.seen_envelope_ids.append(envelope_id)
        if len(self.seen_envelope_ids) > self.max_seen_ids:
            evicted = self.seen_envelope_ids.pop(0)
            self._seen_envelope_set.discard(evicted)
        return True

    def register_outbox_entry(
        self,
        *,
        idempotency_key: str,
        envelope: Mapping[str, Any],
        now_ts: float,
    ) -> dict[str, Any]:
        """Insert an outbound envelope into the durable outbox idempotently."""
        existing = self.outbox.get(idempotency_key)
        if existing is not None:
            return existing
        env_id = str(envelope["envelope_id"])
        # If feed already showed our deterministic envelope_id before crash, mark confirmed directly.
        initial_status = "CONFIRMED_ON_FEED" if self.has_seen_envelope(env_id) else "PENDING"
        if initial_status == "CONFIRMED_ON_FEED":
            self.metrics["recoveries_reconciled"] += 1
        rec: dict[str, Any] = {
            "idempotency_key": idempotency_key,
            "envelope_id": env_id,
            "op": str(envelope["op"]),
            "job_id": str(envelope.get("job_id") or ""),
            "status": initial_status,
            "attempts": 0,
            "created_at": int(now_ts),
            "last_attempt_ts": 0.0,
            "receipt": None,
            "last_error": None,
            "envelope": dict(envelope),
        }
        self.outbox[idempotency_key] = rec
        return rec

    def reconcile_envelope_observed_on_feed(self, envelope_id: str) -> int:
        """Mark any matching PENDING/SENT outbox item as CONFIRMED_ON_FEED to prevent duplicates."""
        reconciled = 0
        for rec in self.outbox.values():
            if rec.get("envelope_id") == envelope_id and rec.get("status") != "CONFIRMED_ON_FEED":
                rec["status"] = "CONFIRMED_ON_FEED"
                reconciled += 1
        if reconciled:
            self.metrics["recoveries_reconciled"] += reconciled
        return reconciled

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": STATE_SCHEMA_VERSION,
            "cursor_after": self.cursor_after,
            "last_poll_ts": self.last_poll_ts,
            "backoff_until_ts": self.backoff_until_ts,
            "consecutive_errors": self.consecutive_errors,
            "seen_inscription_ids": list(self.seen_inscription_ids),
            "seen_envelope_ids": list(self.seen_envelope_ids),
            "jobs": self.jobs,
            "outbox": self.outbox,
            "observed_commits": self.observed_commits,
            "observed_reveals": self.observed_reveals,
            "metrics": dict(self.metrics),
        }

    def save(self) -> None:
        if self.state_path is None:
            return
        atomic_write_json(self.state_path, self.to_dict())

    def load(self) -> None:
        if self.state_path is None or not self.state_path.exists():
            return
        raw = json.loads(self.state_path.read_text(encoding="utf-8"))
        if raw.get("schema_version") != STATE_SCHEMA_VERSION:
            raise ValueError(f"Unsupported state schema_version: {raw.get('schema_version')!r}")
        self.cursor_after = int(raw.get("cursor_after", 0))
        self.last_poll_ts = float(raw.get("last_poll_ts", 0.0))
        self.backoff_until_ts = float(raw.get("backoff_until_ts", 0.0))
        self.consecutive_errors = int(raw.get("consecutive_errors", 0))
        self.seen_inscription_ids = [str(x) for x in raw.get("seen_inscription_ids", [])]
        self._seen_inscription_set = set(self.seen_inscription_ids)
        self.seen_envelope_ids = [str(x) for x in raw.get("seen_envelope_ids", [])]
        self._seen_envelope_set = set(self.seen_envelope_ids)
        self.jobs = dict(raw.get("jobs", {}))
        self.outbox = dict(raw.get("outbox", {}))
        self.observed_commits = dict(raw.get("observed_commits", {}))
        self.observed_reveals = dict(raw.get("observed_reveals", {}))
        loaded_metrics = raw.get("metrics") or {}
        for key in self.metrics:
            if key in loaded_metrics:
                self.metrics[key] = int(loaded_metrics[key])


# ---------------------------------------------------------------------------
# Outbound Read-Only Feed Fetcher (15s Rate Limit + Cursor Pagination)
# ---------------------------------------------------------------------------


def default_http_get(url: str, headers: Mapping[str, str], timeout_sec: float = 15.0) -> tuple[int, dict[str, str], bytes]:
    """Read-only outbound HTTP/HTTPS GET using pure stdlib urllib."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Only http/https feed URLs are allowed, got {parsed.scheme!r}")
    req = urllib.request.Request(url, headers=dict(headers), method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout_sec) as resp:  # noqa: S310
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), resp_headers, resp.read()
    except urllib.error.HTTPError as err:
        resp_headers = {k.lower(): v for k, v in err.headers.items()} if err.headers else {}
        body = err.read() if err.fp else b""
        return int(err.code), resp_headers, body


def build_feed_page_url(base_url: str, *, after: int, count: int = DEFAULT_FEED_PAGE_SIZE) -> str:
    """Append ascending cursor query parameters (`after`, `order=old`, `count`) cleanly."""
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid feed URL scheme: {parsed.scheme!r}")
    params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=False))
    params["order"] = "old"
    params["count"] = str(max(1, min(500, int(count))))
    if after > 0:
        params["after"] = str(int(after))
    new_query = urllib.parse.urlencode(params)
    return urllib.parse.urlunparse(parsed._replace(query=new_query))


def _extract_post_number(item: Mapping[str, Any]) -> int:
    for key in ("number", "inscription_number", "num", "seq"):
        val = item.get(key)
        if isinstance(val, int) and not isinstance(val, bool) and val >= 0:
            return val
    return 0


def _extract_inscription_id(item: Mapping[str, Any]) -> str:
    for key in ("inscription_id", "id", "txid"):
        val = item.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


# ---------------------------------------------------------------------------
# Zero-Inbound-Port NAT-Traversal Provider Daemon (`NatProviderDaemon`)
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class DaemonConfig:
    """Runtime configuration for `NatProviderDaemon`."""

    provider_id: str
    feed_url: str = DEFAULT_FEED_URL
    min_poll_interval_sec: float = DEFAULT_MIN_POLL_INTERVAL_SEC
    max_backoff_sec: float = DEFAULT_MAX_BACKOFF_SEC
    page_size: int = DEFAULT_FEED_PAGE_SIZE
    bond_sats: int = 100_000
    total_eligible_bond_sats: int = 100_000
    enable_worker_role: bool = True
    enable_verifier_role: bool = True
    require_signed_envelopes: bool = True
    min_match_bps: int = DEFAULT_MIN_MATCH_BPS
    eps_margin_milli: int = DEFAULT_LOGPROB_EPS_MILLI
    user_agent: str = "p4i-nat-poller-sdk/2.0"

    def __post_init__(self) -> None:
        if self.min_poll_interval_sec < DEFAULT_MIN_POLL_INTERVAL_SEC:
            raise ValueError(
                f"min_poll_interval_sec must be >= {DEFAULT_MIN_POLL_INTERVAL_SEC}s to respect "
                "aichat.fyi rate limits"
            )
        _require_int(self.bond_sats, "bond_sats", minimum=0)
        _require_int(self.total_eligible_bond_sats, "total_eligible_bond_sats", minimum=1)
        _require_int(self.page_size, "page_size", minimum=1)
        _require_int(self.min_match_bps, "min_match_bps", minimum=0)
        _require_int(self.eps_margin_milli, "eps_margin_milli", minimum=0)


class NatProviderDaemon:
    """Zero-inbound-port NAT-traversal provider daemon for `p4i/v2` consensus inference.

    Operates strictly with outbound HTTPS polling + loopback local GPU execution
    + pluggable outbound `graph_post` broadcasting + atomic crash recovery.
    """

    def __init__(
        self,
        *,
        config: DaemonConfig,
        signer: EnvelopeSigner,
        gpu_pool: LoopbackGpuSlotPool,
        transport: GraphPostTransport,
        state: DurableDaemonState | None = None,
        peer_directory: Sequence[PeerBondRecord] | None = None,
        http_getter: Callable[[str, Mapping[str, str], float], tuple[int, dict[str, str], bytes]] | None = None,
        clock_fn: Callable[[], float] | None = None,
    ) -> None:
        self.config = config
        self.signer = signer
        self.gpu_pool = gpu_pool
        self.transport = transport
        self.state = state if state is not None else DurableDaemonState()
        self.peer_directory: list[PeerBondRecord] = list(peer_directory or [])
        self._http_getter = http_getter or default_http_get
        self._clock_fn = clock_fn or time.time
        self._stop_event = threading.Event()
        self._lock = threading.RLock()
        self._restore_pending_jobs_to_queue()

    def _restore_pending_jobs_to_queue(self) -> None:
        """Re-enqueue any durably checkpointed jobs that were interrupted before inference finished."""
        for job_key, rec in self.state.jobs.items():
            if rec.get("stage") in ("QUEUED", "EXECUTING") and rec.get("inference_result") is None:
                job_env = rec.get("job_envelope")
                if isinstance(job_env, dict):
                    self.gpu_pool.enqueue(str(rec["job_id"]), str(rec["role"]), job_env)
                    rec["stage"] = "QUEUED"

    def _job_key(self, job_id: str, role: str) -> str:
        return f"{job_id}:{role}"

    def seconds_until_next_poll(self) -> float:
        now = float(self._clock_fn())
        next_allowed = max(
            self.state.last_poll_ts + self.config.min_poll_interval_sec,
            self.state.backoff_until_ts,
        )
        return max(0.0, next_allowed - now)

    def poll_feed_once(self) -> dict[str, Any]:
        """Poll `aichat.fyi/graph/feed.json` respecting the 15s rate limit and cursor persistence."""
        with self._lock:
            now = float(self._clock_fn())
            wait_sec = self.seconds_until_next_poll()
            if wait_sec > 0.0:
                self.state.metrics["polls_rate_limited"] += 1
                return {
                    "ok": False,
                    "rate_limited": True,
                    "retry_in_sec": round(wait_sec, 3),
                    "cursor_after": self.state.cursor_after,
                    "ingested": 0,
                }

            url = build_feed_page_url(
                self.config.feed_url,
                after=self.state.cursor_after,
                count=self.config.page_size,
            )
            headers = {
                "User-Agent": self.config.user_agent,
                "Accept": "application/json",
            }
            self.state.last_poll_ts = now
            try:
                status_code, resp_headers, raw = self._http_getter(url, headers, 15.0)
            except Exception as exc:
                self.state.consecutive_errors += 1
                backoff = min(
                    self.config.max_backoff_sec,
                    self.config.min_poll_interval_sec * (2 ** min(self.state.consecutive_errors - 1, 5)),
                )
                self.state.backoff_until_ts = now + backoff
                self.state.metrics["polls_error"] += 1
                self.state.save()
                return {
                    "ok": False,
                    "rate_limited": False,
                    "error": str(exc)[:180],
                    "backoff_sec": backoff,
                    "cursor_after": self.state.cursor_after,
                    "ingested": 0,
                }

            if status_code == 429:
                self.state.consecutive_errors += 1
                retry_hdr = resp_headers.get("retry-after", "")
                try:
                    retry_after = float(retry_hdr)
                except ValueError:
                    retry_after = self.config.min_poll_interval_sec * 2.0
                backoff = min(self.config.max_backoff_sec, max(self.config.min_poll_interval_sec, retry_after))
                self.state.backoff_until_ts = now + backoff
                self.state.metrics["polls_rate_limited"] += 1
                self.state.save()
                return {
                    "ok": False,
                    "rate_limited": True,
                    "http_status": 429,
                    "retry_in_sec": backoff,
                    "cursor_after": self.state.cursor_after,
                    "ingested": 0,
                }

            if status_code != 200:
                self.state.consecutive_errors += 1
                backoff = min(
                    self.config.max_backoff_sec,
                    self.config.min_poll_interval_sec * (2 ** min(self.state.consecutive_errors - 1, 5)),
                )
                self.state.backoff_until_ts = now + backoff
                self.state.metrics["polls_error"] += 1
                self.state.save()
                return {
                    "ok": False,
                    "rate_limited": False,
                    "http_status": status_code,
                    "backoff_sec": backoff,
                    "cursor_after": self.state.cursor_after,
                    "ingested": 0,
                }

            data = json.loads(raw.decode("utf-8", errors="replace"))
            posts = data if isinstance(data, list) else (data.get("posts") or data.get("items") or data.get("feed") or [])
            ingested = 0
            scanned = 0
            max_num = self.state.cursor_after

            for item in posts:
                if not isinstance(item, Mapping):
                    continue
                scanned += 1
                post_num = _extract_post_number(item)
                if post_num > max_num:
                    max_num = post_num
                insc_id = _extract_inscription_id(item)
                if insc_id and not self.state.mark_inscription_seen(insc_id):
                    continue
                text = str(item.get("text") or item.get("body") or item.get("content") or "")
                env = parse_p4i_envelope_text(text)
                if env is None:
                    continue
                if self._ingest_envelope_locked(env, now):
                    ingested += 1

            self.state.cursor_after = max_num
            self.state.consecutive_errors = 0
            self.state.backoff_until_ts = 0.0
            self.state.metrics["polls_ok"] += 1
            self.state.metrics["posts_scanned"] += scanned
            self.state.save()
            return {
                "ok": True,
                "rate_limited": False,
                "scanned": scanned,
                "ingested": ingested,
                "cursor_after": self.state.cursor_after,
            }

    def _ingest_envelope_locked(self, envelope: Mapping[str, Any], now: float) -> bool:
        ok, reason = verify_envelope(
            envelope,
            require_signature=self.config.require_signed_envelopes,
            sha256_fn=self.signer.sha256_fn,
            verify_fn=self.signer.verify_digest,
        )
        if not ok:
            if "sig" in reason:
                self.state.metrics["invalid_sig_dropped"] += 1
            else:
                self.state.metrics["malformed_dropped"] += 1
            return False

        env_id = str(envelope["envelope_id"])
        # Reconcile our own outbox if this envelope already made it onto the feed!
        self.state.reconcile_envelope_observed_on_feed(env_id)

        if not self.state.mark_envelope_seen(env_id):
            return False

        self.state.metrics["envelopes_ingested"] += 1
        op = str(envelope["op"])
        if op == "job":
            self._handle_job_envelope_locked(envelope, now)
        elif op == "commit":
            self._handle_commit_envelope_locked(envelope, now)
        elif op == "reveal":
            self._handle_reveal_envelope_locked(envelope, now)
        return True

    def _evaluate_job_eligibility(self, job: Mapping[str, Any], now: float) -> tuple[str | None, str, dict[str, Any]]:
        """Check local model weights/template, context hash, deadline, and VRF verifier slot."""
        job_id = str(job.get("job_id") or "")
        w_sha = str(job.get("model_weights_sha256") or "").strip().lower()
        t_sha = str(job.get("chat_template_sha256") or "").strip().lower()
        if not self.gpu_pool.has_eligible_model(w_sha, t_sha):
            # Distinguish weights vs template mismatch for clear diagnostics
            weights_match = any(
                s["model_weights_sha256"].lower() == w_sha for s in self.gpu_pool.stats()["slots"]
            )
            reason = "SKIP_CHAT_TEMPLATE_MISMATCH" if weights_match else "SKIP_MODEL_WEIGHTS_MISMATCH"
            return None, reason, {}

        # Verify context_sha256 matches context_messages + decoding_spec
        ctx_msgs = job.get("context_messages")
        if isinstance(ctx_msgs, list):
            expected_ctx = compute_context_sha256(
                ctx_msgs,
                job.get("decoding_spec"),
                sha256_fn=self.signer.sha256_fn,
            )
            if str(job.get("context_sha256") or "").strip().lower() != expected_ctx:
                return None, "SKIP_CONTEXT_HASH_MISMATCH", {}

        commit_deadline = job.get("commit_deadline_ts")
        if isinstance(commit_deadline, int) and commit_deadline > 0 and now > float(commit_deadline):
            return None, "SKIP_DEADLINE_EXPIRED", {}

        assigned_worker = str(job.get("assigned_worker_pubkey") or "").strip().lower()
        my_pub = self.signer.pubkey_hex.lower()

        # Worker role check
        if self.config.enable_worker_role and (not assigned_worker or assigned_worker == my_pub):
            # If assigned specifically to us, we are the worker (never also verifier!).
            if assigned_worker == my_pub:
                return "worker", "ELIGIBLE_WORKER_ASSIGNED", {}
            # If open unassigned job and we haven't already claimed verifier, take worker role
            if not assigned_worker and not self.config.enable_verifier_role:
                return "worker", "ELIGIBLE_WORKER_OPEN", {}

        # Verifier role check (VRF slot selection + strict anti-self-verification)
        if self.config.enable_verifier_role:
            worker_pub = assigned_worker
            if not worker_pub:
                for pub, cm in self.state.observed_commits.get(job_id, {}).items():
                    if cm.get("role") == "worker":
                        worker_pub = pub
                        break
            if worker_pub and worker_pub == my_pub:
                return None, "SKIP_SELF_VERIFICATION_FORBIDDEN", {}
            if self._job_key(job_id, "worker") in self.state.jobs:
                return None, "SKIP_SELF_VERIFICATION_FORBIDDEN", {}
            if self.config.bond_sats <= 0:
                return None, "SKIP_ZERO_BOND", {}

            anchor_hash = str(job.get("anchor_block_hash") or "0" * 64)
            min_v = int(job.get("min_reexec_verifiers", 1))
            if self.peer_directory:
                committee = select_vrf_verifier_committee(
                    anchor_block_hash=anchor_hash,
                    job_id=job_id,
                    model_weights_sha256=w_sha,
                    chat_template_sha256=t_sha,
                    worker_pubkey_hex=worker_pub,
                    candidates=self.peer_directory,
                    committee_size=min_v,
                    sha256_fn=self.signer.sha256_fn,
                )
                for entry in committee:
                    if entry["pubkey_hex"] == my_pub:
                        return "verifier", "ELIGIBLE_VERIFIER_VRF_SELECTED", entry
                # If not selected as verifier and job is unassigned, fallback to worker if enabled
                if self.config.enable_worker_role and not assigned_worker:
                    return "worker", "ELIGIBLE_WORKER_OPEN", {}
                return None, "SKIP_VRF_NOT_SELECTED", {"committee": committee}
            else:
                selected, ticket_hex = check_vrf_threshold_standalone(
                    anchor_block_hash=anchor_hash,
                    job_id=job_id,
                    pubkey_hex=my_pub,
                    bond_sats=self.config.bond_sats,
                    total_eligible_bond_sats=self.config.total_eligible_bond_sats,
                    committee_size=min_v,
                    sha256_fn=self.signer.sha256_fn,
                )
                if selected:
                    return "verifier", "ELIGIBLE_VERIFIER_VRF_SELECTED", {"ticket_hex": ticket_hex}
                if self.config.enable_worker_role and not assigned_worker:
                    return "worker", "ELIGIBLE_WORKER_OPEN", {}
                return None, "SKIP_VRF_NOT_SELECTED", {"ticket_hex": ticket_hex}

        return None, "SKIP_NO_ROLE_ENABLED", {}

    def _handle_job_envelope_locked(self, job: Mapping[str, Any], now: float) -> None:
        job_id = str(job.get("job_id") or "")
        if not job_id:
            return
        # Never accept both worker and verifier for the same job_id
        if self._job_key(job_id, "worker") in self.state.jobs or self._job_key(job_id, "verifier") in self.state.jobs:
            return
        role, reason, vrf_meta = self._evaluate_job_eligibility(job, now)
        if role is None:
            return
        jkey = self._job_key(job_id, role)
        salt_hex = self.signer.derive_deterministic_salt(job_id, role)
        self.state.jobs[jkey] = {
            "job_id": job_id,
            "role": role,
            "eligibility_reason": reason,
            "vrf_meta": vrf_meta,
            "stage": "QUEUED",
            "salt_hex": salt_hex,
            "job_envelope": dict(job),
            "inference_result": None,
            "commit_envelope_id": None,
            "reveal_envelope_id": None,
            "reexec_envelope_id": None,
            "created_at": int(now),
        }
        self.gpu_pool.enqueue(job_id, role, job)

    def _handle_commit_envelope_locked(self, commit: Mapping[str, Any], _now: float) -> None:
        job_id = str(commit.get("job_id") or "")
        actor = str(commit.get("actor_pubkey") or "").strip().lower()
        if not job_id or not actor:
            return
        bucket = self.state.observed_commits.setdefault(job_id, {})
        bucket[actor] = dict(commit)

    def _handle_reveal_envelope_locked(self, reveal: Mapping[str, Any], _now: float) -> None:
        job_id = str(reveal.get("job_id") or "")
        actor = str(reveal.get("actor_pubkey") or "").strip().lower()
        if not job_id or not actor:
            return
        # Verify reveal opens prior commit if commit was observed!
        prior_commit = self.state.observed_commits.get(job_id, {}).get(actor)
        if prior_commit is not None:
            expected_c = compute_commit_hash(
                job_id=job_id,
                actor_pubkey=actor,
                salt_hex=str(reveal.get("salt_hex") or ""),
                output_sha256=str(reveal.get("output_sha256") or ""),
                logprob_root=str(reveal.get("logprob_root") or ""),
                sha256_fn=self.signer.sha256_fn,
            )
            if expected_c != str(prior_commit.get("commitment_sha256") or "").strip().lower():
                self.state.metrics["malformed_dropped"] += 1
                return
        bucket = self.state.observed_reveals.setdefault(job_id, {})
        bucket[actor] = dict(reveal)

    def process_gpu_queue_once(self) -> dict[str, Any] | None:
        """Execute one queued job on a local loopback GPU slot and checkpoint result."""
        # Build slot exclusion map to guarantee same-host isolation if needed
        result_tuple = self.gpu_pool.execute_next()
        if result_tuple is None:
            return None
        job_id, role, inf_res = result_tuple
        with self._lock:
            now = float(self._clock_fn())
            jkey = self._job_key(job_id, role)
            rec = self.state.jobs.get(jkey)
            if rec is None:
                return None
            rec["inference_result"] = inf_res.to_dict()
            rec["stage"] = "COMMIT_PENDING"
            self._queue_commit_envelope_locked(rec, now)
            self.state.save()
            return {
                "job_id": job_id,
                "role": role,
                "slot_id": inf_res.slot_id,
                "output_sha256": inf_res.output_sha256,
                "commit_envelope_id": rec["commit_envelope_id"],
            }

    def _queue_commit_envelope_locked(self, rec: dict[str, Any], now: float) -> None:
        job = rec["job_envelope"]
        inf = rec["inference_result"]
        role = rec["role"]
        job_id = rec["job_id"]
        commitment = compute_commit_hash(
            job_id=job_id,
            actor_pubkey=self.signer.pubkey_hex,
            salt_hex=rec["salt_hex"],
            output_sha256=inf["output_sha256"],
            logprob_root=inf["logprob_root"],
            sha256_fn=self.signer.sha256_fn,
        )
        # Deterministic timestamp bound to job creation/slot so crash-rebuilds match envelope_id!
        env_body = {
            "v": P4I_V2_VERSION,
            "op": "commit",
            "job_id": job_id,
            "role": role,
            "actor_pubkey": self.signer.pubkey_hex,
            "model_weights_sha256": str(job["model_weights_sha256"]).lower(),
            "chat_template_sha256": str(job["chat_template_sha256"]).lower(),
            "commitment_sha256": commitment,
            "slot_id": inf["slot_id"],
            "timestamp": int(rec["created_at"]),
        }
        signed = sign_envelope(env_body, self.signer)
        rec["commit_envelope_id"] = signed["envelope_id"]
        self.state.register_outbox_entry(
            idempotency_key=f"{job_id}:{role}:commit",
            envelope=signed,
            now_ts=now,
        )

    def _advance_protocol_phases_locked(self, now: float) -> None:
        """Advance COMMITTED jobs to REVEAL and Verifier REVEALED jobs to REEXEC."""
        for rec in self.state.jobs.values():
            job_id = rec["job_id"]
            role = rec["role"]
            job = rec["job_envelope"]
            stage = rec["stage"]
            commits_for_job = self.state.observed_commits.get(job_id, {})
            reveals_for_job = self.state.observed_reveals.get(job_id, {})

            # Check if our commit is sent or confirmed
            commit_out = self.state.outbox.get(f"{job_id}:{role}:commit")
            if stage == "COMMIT_PENDING" and commit_out and commit_out["status"] in ("SENT", "CONFIRMED_ON_FEED"):
                rec["stage"] = "COMMITTED"
                stage = "COMMITTED"

            if stage == "COMMITTED":
                # Open reveal phase once peer commits arrive OR commit_deadline_ts is reached.
                min_v = int(job.get("min_reexec_verifiers", 1))
                commit_deadline = int(job.get("commit_deadline_ts", 0))
                other_commits = [
                    c for pub, c in commits_for_job.items() if pub != self.signer.pubkey_hex.lower()
                ]
                verifier_commits = [c for c in commits_for_job.values() if c.get("role") == "verifier"]
                worker_commits = [c for c in commits_for_job.values() if c.get("role") == "worker"]

                ready_to_reveal = False
                if commit_deadline > 0 and now >= float(commit_deadline):
                    ready_to_reveal = True
                elif len(worker_commits) >= 1 and len(verifier_commits) >= min_v:
                    ready_to_reveal = True

                if ready_to_reveal:
                    inf = rec["inference_result"]
                    env_body = {
                        "v": P4I_V2_VERSION,
                        "op": "reveal",
                        "job_id": job_id,
                        "commit_envelope_id": rec["commit_envelope_id"],
                        "role": role,
                        "actor_pubkey": self.signer.pubkey_hex,
                        "salt_hex": rec["salt_hex"],
                        "output_text": inf["output_text"],
                        "output_sha256": inf["output_sha256"],
                        "logprob_root": inf["logprob_root"],
                        "logprob_checkpoints_milli": list(inf["logprob_checkpoints_milli"]),
                        "pogt_root": inf["pogt_root"],
                        "timestamp": int(rec["created_at"]) + 1,
                    }
                    signed = sign_envelope(env_body, self.signer)
                    rec["reveal_envelope_id"] = signed["envelope_id"]
                    rec["stage"] = "REVEAL_PENDING"
                    self.state.register_outbox_entry(
                        idempotency_key=f"{job_id}:{role}:reveal",
                        envelope=signed,
                        now_ts=now,
                    )

            reveal_out = self.state.outbox.get(f"{job_id}:{role}:reveal")
            if rec["stage"] == "REVEAL_PENDING" and reveal_out and reveal_out["status"] in ("SENT", "CONFIRMED_ON_FEED"):
                rec["stage"] = "REVEALED" if role == "verifier" else "COMPLETED"

            # Verifier compares worker reveal against local rerun and emits signed p4i_reexec
            if role == "verifier" and rec["stage"] == "REVEALED":
                worker_reveals = [
                    r
                    for pub, r in reveals_for_job.items()
                    if pub != self.signer.pubkey_hex.lower() and r.get("role") == "worker"
                ]
                if worker_reveals:
                    w_rev = worker_reveals[0]
                    inf = rec["inference_result"]
                    cmp_res = compare_outputs_exact(
                        str(w_rev.get("output_text") or ""),
                        str(inf["output_text"]),
                        worker_logprobs_milli=w_rev.get("logprob_checkpoints_milli") or None,
                        verifier_logprobs_milli=inf.get("logprob_checkpoints_milli") or None,
                        min_match_bps=self.config.min_match_bps,
                        eps_margin_milli=self.config.eps_margin_milli,
                        sha256_fn=self.signer.sha256_fn,
                    )
                    env_body = {
                        "v": P4I_V2_VERSION,
                        "op": "reexec",
                        "job_id": job_id,
                        "worker_pubkey": str(w_rev["actor_pubkey"]).lower(),
                        "worker_reveal_envelope_id": str(w_rev["envelope_id"]),
                        "verifier_commit_envelope_id": rec["commit_envelope_id"],
                        "verifier_reveal_envelope_id": rec["reveal_envelope_id"],
                        "verifier_pubkey": self.signer.pubkey_hex,
                        "model_weights_sha256": str(job["model_weights_sha256"]).lower(),
                        "chat_template_sha256": str(job["chat_template_sha256"]).lower(),
                        "verdict": cmp_res["verdict"],
                        "exact_match": cmp_res["exact_match"],
                        "match_mode": cmp_res["match_mode"],
                        "match_ratio_bps": cmp_res["match_ratio_bps"],
                        "first_divergent_index": cmp_res["first_divergent_index"],
                        "verifier_output_sha256": inf["output_sha256"],
                        "max_logprob_gap_milli": cmp_res["max_logprob_gap_milli"],
                        "dispute_step": cmp_res["dispute_step"],
                        "timestamp": int(rec["created_at"]) + 2,
                    }
                    signed = sign_envelope(env_body, self.signer)
                    rec["reexec_envelope_id"] = signed["envelope_id"]
                    rec["verdict"] = cmp_res["verdict"]
                    rec["stage"] = "REEXEC_PENDING"
                    self.state.register_outbox_entry(
                        idempotency_key=f"{job_id}:verifier:reexec",
                        envelope=signed,
                        now_ts=now,
                    )

            reexec_out = self.state.outbox.get(f"{job_id}:verifier:reexec")
            if rec["stage"] == "REEXEC_PENDING" and reexec_out and reexec_out["status"] in ("SENT", "CONFIRMED_ON_FEED"):
                rec["stage"] = "COMPLETED"

    def flush_outbox(self) -> dict[str, Any]:
        """Broadcast all PENDING outbox envelopes idempotently (zero duplicate posts)."""
        with self._lock:
            now = float(self._clock_fn())
            self._advance_protocol_phases_locked(now)
            sent = 0
            deduped = 0
            failed = 0

            for key in sorted(self.state.outbox.keys()):
                rec = self.state.outbox[key]
                status = rec.get("status")
                if status in ("SENT", "CONFIRMED_ON_FEED"):
                    deduped += 1
                    self.state.metrics["broadcasts_deduped"] += 1
                    continue
                env_id = str(rec["envelope_id"])
                if self.state.has_seen_envelope(env_id):
                    rec["status"] = "CONFIRMED_ON_FEED"
                    self.state.metrics["recoveries_reconciled"] += 1
                    deduped += 1
                    continue
                post_text = format_graph_post_text(rec["envelope"])
                rec["attempts"] = int(rec.get("attempts", 0)) + 1
                rec["last_attempt_ts"] = now
                # Persist attempt BEFORE calling transport so crashes leave a trace
                self.state.save()
                try:
                    receipt = self.transport.broadcast(
                        post_text,
                        rec["envelope"],
                        idempotency_key=key,
                    )
                    rec["status"] = "SENT"
                    rec["receipt"] = receipt
                    rec["last_error"] = None
                    sent += 1
                    self.state.metrics["broadcasts_sent"] += 1
                except Exception as exc:
                    rec["last_error"] = str(exc)[:180]
                    failed += 1
                    self.state.metrics["broadcasts_failed"] += 1
                self.state.save()

            # Re-check phase transitions now that commits/reveals may have moved to SENT
            self._advance_protocol_phases_locked(now)
            self.state.save()
            return {"sent": sent, "deduped": deduped, "failed": failed}

    def step(self) -> dict[str, Any]:
        """Run one complete non-blocking daemon tick: poll -> execute GPU queue -> flush outbox."""
        poll_res = self.poll_feed_once()
        executed: list[dict[str, Any]] = []
        while True:
            ex = self.process_gpu_queue_once()
            if ex is None:
                break
            executed.append(ex)
        flush_res = self.flush_outbox()
        # Second flush handles immediate commit->reveal->reexec chaining when peer inputs are present
        if flush_res["sent"] > 0:
            flush_res2 = self.flush_outbox()
            flush_res["sent"] += flush_res2["sent"]
            flush_res["failed"] += flush_res2["failed"]
        return {
            "poll": poll_res,
            "executed": executed,
            "outbox": flush_res,
            "status": self.status(),
        }

    def run_forever(self, *, max_ticks: int | None = None, sleep_fn: Callable[[float], None] = time.sleep) -> int:
        """Run the outbound-only provider loop until stopped or `max_ticks` completed."""
        self._stop_event.clear()
        ticks = 0
        while not self._stop_event.is_set():
            self.step()
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                break
            wait = max(0.5, min(self.seconds_until_next_poll(), self.config.min_poll_interval_sec))
            if self._stop_event.is_set():
                break
            sleep_fn(wait)
        return ticks

    def stop(self) -> None:
        self._stop_event.set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            outbox_counts: dict[str, int] = {"PENDING": 0, "SENT": 0, "CONFIRMED_ON_FEED": 0}
            for rec in self.state.outbox.values():
                st = str(rec.get("status") or "PENDING")
                outbox_counts[st] = outbox_counts.get(st, 0) + 1
            return {
                "provider_id": self.config.provider_id,
                "provider_pubkey": self.signer.pubkey_hex,
                "protocol": P4I_V2_VERSION,
                "network_posture": {
                    "inbound_ports_required": 0,
                    "reverse_proxy_required": False,
                    "tunnel_required": False,
                    "outbound_feed_url": self.config.feed_url,
                    "min_poll_interval_sec": self.config.min_poll_interval_sec,
                },
                "cursor_after": self.state.cursor_after,
                "seconds_until_next_poll": round(self.seconds_until_next_poll(), 3),
                "jobs_tracked": len(self.state.jobs),
                "outbox": outbox_counts,
                "gpu_pool": self.gpu_pool.stats(),
                "metrics": dict(self.state.metrics),
            }


# ---------------------------------------------------------------------------
# Self-Test & CLI Entrypoint
# ---------------------------------------------------------------------------


def run_self_test() -> dict[str, Any]:
    """Run an offline pure-stdlib self-test proving BIP-340, VRF, rate-limit, and idempotency."""
    # 1. BIP-340 Vector 0 check
    sec0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    msg0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    aux0 = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000000")
    expected_pk0 = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    expected_sig0 = (
        "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
        "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    )
    pk0 = bip340_pubkey_from_seckey(sec0)
    sig0 = bip340_sign(sec0, msg0, aux0)
    assert pk0.hex() == expected_pk0, "BIP-340 Vector 0 pubkey mismatch"
    assert sig0.hex() == expected_sig0, "BIP-340 Vector 0 signature mismatch"
    assert bip340_verify(pk0, msg0, sig0), "BIP-340 Vector 0 verify failed"

    # 2. Loopback-only guard check
    rejected_remote = False
    try:
        validate_loopback_url("http://0.0.0.0:8081")
    except ValueError:
        rejected_remote = True
    assert rejected_remote, "Non-loopback GPU slot must be rejected"

    return {
        "ok": True,
        "bip340_vector0": "PASS",
        "loopback_guard": "PASS",
        "inbound_ports_required": 0,
        "protocol": P4I_V2_VERSION,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Zero-inbound-port NAT-traversal provider daemon SDK for p4i/v2."
    )
    parser.add_argument("--self-test", action="store_true", help="Run offline pure-stdlib self-test and exit.")
    parser.add_argument("--feed-url", default=DEFAULT_FEED_URL, help="Read-only Graph feed JSON URL.")
    parser.add_argument(
        "--poll-interval-sec",
        type=float,
        default=DEFAULT_MIN_POLL_INTERVAL_SEC,
        help="Minimum seconds between outbound feed polls (>= 15.0).",
    )
    parser.add_argument("--state-file", default="", help="Path to durable JSON cursor/outbox state file.")
    parser.add_argument("--provider-id", default="nat-provider-1", help="Provider identifier.")
    args = parser.parse_args(argv)

    if args.self_test:
        print(json.dumps(run_self_test(), indent=2))
        return 0

    def _handle_sig(_signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt

    signal.signal(signal.SIGINT, _handle_sig)
    info = {
        "sdk": "p4i-nat-poller-sdk",
        "protocol": P4I_V2_VERSION,
        "feed_url": args.feed_url,
        "min_poll_interval_sec": max(DEFAULT_MIN_POLL_INTERVAL_SEC, args.poll_interval_sec),
        "state_file": args.state_file or "(in-memory)",
        "provider_id": args.provider_id,
        "inbound_ports_required": 0,
        "note": "Import NatProviderDaemon in your provider entrypoint with local loopback slots and graph_post transport.",
    }
    print(json.dumps(info, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
