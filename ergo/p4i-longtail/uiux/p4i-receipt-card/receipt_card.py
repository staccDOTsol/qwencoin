#!/usr/bin/env python3
"""Standalone Zero-CDN Embeddable PoGT & Same-As-Advertised Consensus Proof Card Generator.

Pure Python 3 standard library module and CLI that renders any `p4i/v2` (or
`p4i/v1` / `pay4vwork/1.0`) settlement receipt or model-substitution slash proof
JSON around radical visual restraint:

  - Front face shows ONLY 3 crisp facts:
      1. Verdict (`Verified by peer` or `Slashed · Refunded`)
      2. Model (`Inkling-IQ4`)
      3. Match (`100% · 0-sum settled` or `Mismatch (t*=14) · 0-sum settled`)
  - All cryptographic hashes (PoGT Merkle root, BIP-340 sig,
    `model_weights_sha256`, commit-reveal hashes, and exact satoshi ledger) sit
    quietly inside a collapsible `<details>` block in the HTML card and a
    minimal 2-line footer in the standalone dark-mode SVG badge.

Exact Integer Accounting:
  All satoshi inflows, outflows, basis-point match ratios, and milli-nat logprob
  margins are parsed and verified using exact Python integers (zero floats).
  Zero-sum conservation (`escrow_in + slashed_bond == worker_payout +
  verifier_payout + buyer_refund + challenger_bounty + slash_burn`) is checked
  independently on every render so tampered receipts cannot hide supply drift.

Research & Candor Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice, and no promise of price, liquidity, or return. Valid
  BIP-340 signatures prove key possession only, not distinct human operators,
  and public addresses do not prove real-world identity.

Usage:
  python -B receipt_card.py receipt.json --svg-out badge.svg --html-out card.html
  python -B receipt_card.py --demo settled --svg-out settled.svg --html-out settled.html
  python -B receipt_card.py --demo slash --svg-out slash.svg --html-out slash.html
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime
import html
import json
from pathlib import Path
import re
import sys
from typing import Any, Mapping


SCHEMA_VERSION = "p4i-receipt-card/2"
DEFAULT_PROTOCOL = "p4i/v2"

# WCAG AA (>= 7.13:1 verified) calm obsidian palette matching aichat.fyi / infer
THEME_PALETTE: dict[str, str] = {
    "bg": "#0B0C0E",
    "surface": "#14161A",
    "panel": "#111317",
    "border": "#262A33",
    "divider": "#1E222A",
    "text": "#F3F4F6",
    "text_2": "#D1D5DB",
    "muted": "#9CA3AF",
    "emerald": "#34D399",
    "emerald_bg": "#0B2B22",
    "emerald_bd": "#10B981",
    "rose": "#FDA4AF",
    "rose_bg": "#3B0F1A",
    "rose_bd": "#F43F5E",
    "amber": "#FCD34D",
    "amber_bg": "#332109",
    "amber_bd": "#F59E0B",
    "cyan": "#38BDF8",
    "cyan_bg": "#0C2638",
    "cyan_bd": "#0EA5E9",
}

# XML 1.0 forbids C0 controls other than TAB (0x09), LF (0x0A), CR (0x0D), plus DEL and surrogates.
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_MULTISPACE_RE = re.compile(r"[\r\n\t]+")
_SAFE_MODEL_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$")


# ---------------------------------------------------------------------------
# Strict Escaping, Sanitization & Exact-Integer Formatters
# ---------------------------------------------------------------------------


def sanitize_control_chars(value: Any, *, single_line: bool = False) -> str:
    """Convert any value to a safe UTF-8 string free of illegal XML 1.0 control bytes."""
    if value is None:
        return ""
    text = _XML_ILLEGAL_RE.sub("", str(value))
    if single_line:
        text = _MULTISPACE_RE.sub(" ", text).strip()
    return text


def escape_text(value: Any, *, single_line: bool = False) -> str:
    """Strictly HTML/XML-escape untrusted text (`&`, `<`, `>`, `"`, `'`) after control stripping."""
    return html.escape(sanitize_control_chars(value, single_line=single_line), quote=True)


def clip_text(value: Any, max_len: int) -> str:
    """Safely clip plain text to `max_len` characters before escaping."""
    clean = sanitize_control_chars(value, single_line=True)
    if max_len < 4 or len(clean) <= max_len:
        return clean
    return clean[: max_len - 3] + "..."


def truncate_hash(value: str, head: int = 8, tail: int = 6) -> str:
    """Format long hex hashes cleanly as `<head>..<tail>` while keeping short strings intact."""
    clean = sanitize_control_chars(value, single_line=True)
    if not clean:
        return "n/a"
    if len(clean) <= head + tail + 2:
        return clean
    return f"{clean[:head]}..{clean[-tail:]}"


def short_model_label(model_id: str) -> str:
    """Produce a calm, readable front-face model label while preserving unsafe strings for escaping."""
    clean = sanitize_control_chars(model_id, single_line=True)
    if not clean:
        return "Unspecified model"
    if _SAFE_MODEL_SLUG_RE.fullmatch(clean):
        base = clean.rsplit("/", 1)[-1]
        low = base.lower()
        if "inkling" in low and "iq4" in low:
            return "Inkling-IQ4"
        return clip_text(base, 26)
    return clip_text(clean, 26)


def _require_exact_int(value: Any, field_name: str, *, default: int = 0) -> int:
    """Parse an exact integer satoshi/bps/milli-nat quantity; reject floats and booleans."""
    if value is None or value == "":
        return default
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be an exact integer, not bool")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        if re.fullmatch(r"[+-]?\d+", stripped):
            return int(stripped, 10)
    raise ValueError(f"{field_name} must be an exact integer (no floats), got {type(value).__name__}: {value!r}")


def _optional_exact_int(value: Any, field_name: str) -> int | None:
    if value is None or value == "":
        return None
    return _require_exact_int(value, field_name)


def _optional_bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        low = value.strip().lower()
        if low in ("true", "yes", "1", "pass", "verified"):
            return True
        if low in ("false", "no", "0", "fail", "unverified"):
            return False
    return None


def format_sats(amount: int) -> str:
    """Format exact integer satoshis with thousands separators."""
    return f"{amount:,} sats"


def format_bps(bps: int | None) -> str:
    """Format exact integer basis points (0..10000) as `XX.XX%` with zero floats."""
    if bps is None:
        return "n/a"
    sign = "-" if bps < 0 else ""
    mag = abs(bps)
    return f"{sign}{mag // 100}.{mag % 100:02d}%"


def format_bps_compact(bps: int | None) -> str:
    """Format exact integer basis points concisely (`10000` -> `100%`, `9950` -> `99.5%`, `9925` -> `99.25%`)."""
    if bps is None:
        return ""
    sign = "-" if bps < 0 else ""
    mag = abs(bps)
    whole, frac = divmod(mag, 100)
    if frac == 0:
        return f"{sign}{whole}%"
    if frac % 10 == 0:
        return f"{sign}{whole}.{frac // 10}%"
    return f"{sign}{whole}.{frac:02d}%"


def format_milli_nats(mn: int | None) -> str:
    """Format exact integer milli-nats (1000 = 1.000 nat) with zero floats."""
    if mn is None:
        return "n/a"
    sign = "-" if mn < 0 else ""
    mag = abs(mn)
    return f"{sign}{mag // 1000}.{mag % 1000:03d} nats"


def _format_timestamp(raw_ts: Any) -> str:
    if raw_ts is None or raw_ts == "":
        return "n/a"
    if isinstance(raw_ts, int) and not isinstance(raw_ts, bool):
        try:
            dt = datetime.datetime.fromtimestamp(raw_ts, tz=datetime.timezone.utc)
            return dt.strftime("%Y-%m-%d %H:%M:%S UTC")
        except (OverflowError, OSError, ValueError):
            return str(raw_ts)
    return sanitize_control_chars(raw_ts, single_line=True) or "n/a"


# ---------------------------------------------------------------------------
# Normalized Receipt Data Model
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PeerSummary:
    role: str
    peer_id: str
    pubkey: str
    model_weights_sha256: str
    chat_template_sha256: str
    output_sha256: str
    commit_sha256: str
    revealed: bool | None
    sig_bip340: str
    sig_verified: bool | None
    verdict: str
    match_mode: str
    match_ratio_bps: int | None
    first_divergent_index: int | None
    max_logprob_gap_milli: int | None
    vrf_ticket: str
    distinct_from_worker: bool | None
    weights_match_advertised: bool | None


@dataclasses.dataclass(frozen=True)
class CommitRevealSummary:
    scheme: str
    worker_commit_sha256: str
    verifier_commit_sha256: str
    commits_sealed_before_reveal: bool | None
    worker_revealed: bool | None
    verifier_revealed: bool | None
    vrf_ticket: str
    anchor_block_height: int | None
    anchor_block_hash: str


@dataclasses.dataclass(frozen=True)
class PogtSummary:
    merkle_root: str
    commitment_hash: str
    verdict: str
    step_count: int | None
    op_return_hex: str
    verified_in_weights: bool | None
    tool_transcript_merkle_root: str


@dataclasses.dataclass(frozen=True)
class DisputeSummary:
    present: bool
    first_divergent_index: int | None
    prefix_sha256: str
    claimed_token: str
    true_top1_token: str
    margin_gap_milli: int | None
    claimed_output_sha256: str
    true_output_sha256: str
    committee_vote: str
    slashed_peers: tuple[str, ...]
    reason: str


@dataclasses.dataclass(frozen=True)
class AccountingSummary:
    rail: str
    escrow_in: int
    slashed_bond: int
    worker_payout: int
    verifier_payout: int
    buyer_refund: int
    challenger_bounty: int
    slash_burn: int
    total_in: int
    total_out: int
    reported_supply_drift: int
    computed_supply_drift: int
    zero_sum_conserved: bool
    equation_str: str


@dataclasses.dataclass(frozen=True)
class NormalizedReceipt:
    protocol: str
    schema: str
    job_id: str
    claim_id: str
    envelope_id: str
    timestamp_display: str
    verdict: str
    status_kind: str  # "verified" | "slashed" | "pending" | "alert"
    consensus_verdict: str  # "MATCH" | "MISMATCH" | "PENDING"
    advertised_model_id: str
    model_weights_sha256: str
    chat_template_sha256: str
    context_sha256: str
    worker: PeerSummary
    verifier: PeerSummary
    extra_verifiers: tuple[PeerSummary, ...]
    commit_reveal: CommitRevealSummary
    pogt: PogtSummary
    sig_bip340: str
    verifier_sig_bip340: str
    sig_verified: bool | None
    dispute: DisputeSummary
    accounting: AccountingSummary
    invariant_warnings: tuple[str, ...]
    raw_receipt: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# Flexible Receipt Normalization (`p4i/v2`, `p4i/v1`, `pay4vwork/1.0`, slash)
# ---------------------------------------------------------------------------


def _as_dict(val: Any) -> dict[str, Any]:
    return dict(val) if isinstance(val, Mapping) else {}


def _first_str(*candidates: Any, default: str = "") -> str:
    for item in candidates:
        if item is not None:
            s = sanitize_control_chars(item, single_line=True)
            if s:
                return s
    return default


def _first_non_none(*candidates: Any) -> Any:
    for item in candidates:
        if item is not None:
            return item
    return None


def _unwrap_receipt_dict(receipt: Mapping[str, Any] | str) -> dict[str, Any]:
    if isinstance(receipt, str):
        parsed = json.loads(receipt)
        if not isinstance(parsed, Mapping):
            raise ValueError("Receipt JSON root must be a JSON object")
        root = dict(parsed)
    elif isinstance(receipt, Mapping):
        root = dict(receipt)
    else:
        raise TypeError(f"Expected Mapping or JSON str, got {type(receipt).__name__}")

    if "job_id" not in root and "verdict" not in root:
        for wrapper_key in (
            "receipt",
            "settlement",
            "slash_proof",
            "honest_same_model_reexec_proof",
            "model_substitution_attack_proof",
            "x402_qwork_live_proof",
        ):
            inner = root.get(wrapper_key)
            if isinstance(inner, Mapping):
                merged = dict(inner)
                for meta_k in ("protocol", "schema", "generated_utc", "registered_workers"):
                    if meta_k in root and meta_k not in merged:
                        merged[meta_k] = root[meta_k]
                return merged
    return root


def normalize_receipt(receipt: NormalizedReceipt | Mapping[str, Any] | str) -> NormalizedReceipt:
    """Normalize any `p4i/v2`, `p4i/v1`, or slash-proof JSON into a verified `NormalizedReceipt`."""
    if isinstance(receipt, NormalizedReceipt):
        return receipt

    raw = _unwrap_receipt_dict(receipt)

    reexec = _as_dict(raw.get("reexec_consensus"))
    job_env = _as_dict(raw.get("job_envelope") or raw.get("job") or reexec.get("job_envelope"))
    claim_env = _as_dict(raw.get("claim_envelope") or raw.get("claim") or reexec.get("claim_envelope"))
    settle_env = _as_dict(raw.get("settle_envelope") or raw.get("settle") or reexec.get("settle_envelope"))
    model_obj = _as_dict(raw.get("model"))
    worker_obj = _as_dict(raw.get("worker") or raw.get("worker_peer"))
    verifier_obj = _as_dict(raw.get("verifier") or raw.get("verifier_peer"))
    commit_obj = _as_dict(raw.get("commit_reveal") or reexec.get("commit_reveal"))
    pogt_obj = _as_dict(raw.get("pogt_commitment") or raw.get("pogt"))
    payment_obj = _as_dict(raw.get("payment"))
    acct_obj = _as_dict(
        raw.get("escrow_accounting")
        or raw.get("accounting")
        or settle_env.get("accounting")
        or reexec.get("accounting")
    )
    dispute_obj = _as_dict(
        raw.get("dispute_step")
        or raw.get("p4i_dispute_step")
        or raw.get("fraud_proof")
        or raw.get("slash_proof")
        or reexec.get("dispute_step")
        or reexec.get("fraud_proof")
        or settle_env.get("fraud_proof")
    )

    reexec_list_raw = (
        raw.get("reexec_envelopes")
        or raw.get("verifiers")
        or reexec.get("reexec_envelopes")
        or []
    )
    reexec_list = [_as_dict(item) for item in reexec_list_raw if isinstance(item, Mapping)]
    primary_reexec = reexec_list[0] if reexec_list else verifier_obj

    evals_raw = raw.get("worker_evaluations")
    first_eval = _as_dict(evals_raw[0]) if isinstance(evals_raw, list) and evals_raw else {}
    reg_workers_raw = raw.get("registered_workers")
    first_reg = _as_dict(reg_workers_raw[0]) if isinstance(reg_workers_raw, list) and reg_workers_raw else {}

    protocol = _first_str(
        raw.get("v"),
        raw.get("protocol"),
        settle_env.get("v"),
        job_env.get("v"),
        claim_env.get("v"),
        default=DEFAULT_PROTOCOL,
    )
    schema = _first_str(raw.get("schema"), default=SCHEMA_VERSION)
    job_id = _first_str(
        raw.get("job_id"),
        job_env.get("job_id"),
        claim_env.get("job_id"),
        settle_env.get("job_id"),
        dispute_obj.get("job_id"),
        default="job-unspecified",
    )
    claim_id = _first_str(
        raw.get("claim_id"),
        claim_env.get("claim_id"),
        primary_reexec.get("claim_id"),
        settle_env.get("claim_id"),
        default="",
    )
    envelope_id = _first_str(
        raw.get("envelope_id"),
        settle_env.get("envelope_id"),
        claim_env.get("envelope_id"),
        job_env.get("envelope_id"),
        default="",
    )
    timestamp_display = _format_timestamp(
        _first_non_none(
            raw.get("generated_utc"),
            raw.get("settled_at"),
            raw.get("timestamp"),
            settle_env.get("timestamp"),
            claim_env.get("timestamp"),
            job_env.get("timestamp"),
        )
    )

    advertised_model_id = _first_str(
        raw.get("advertised_model_id"),
        job_env.get("advertised_model_id"),
        model_obj.get("advertised_model_id"),
        model_obj.get("model_id"),
        model_obj.get("id"),
        raw.get("model_id"),
        first_eval.get("model_id"),
        first_reg.get("model_id"),
        default="unspecified-model",
    )
    model_weights_sha256 = _first_str(
        raw.get("model_weights_sha256"),
        job_env.get("model_weights_sha256"),
        model_obj.get("model_weights_sha256"),
        model_obj.get("weights_sha256"),
        claim_env.get("model_weights_sha256"),
        worker_obj.get("model_weights_sha256"),
        default="",
    ).lower()
    chat_template_sha256 = _first_str(
        raw.get("chat_template_sha256"),
        job_env.get("chat_template_sha256"),
        model_obj.get("chat_template_sha256"),
        claim_env.get("chat_template_sha256"),
        worker_obj.get("chat_template_sha256"),
        default="",
    ).lower()
    context_sha256 = _first_str(
        raw.get("context_sha256"),
        job_env.get("context_sha256"),
        claim_env.get("context_sha256"),
        default="",
    ).lower()

    worker_commit = _first_str(
        commit_obj.get("worker_commit_sha256"),
        commit_obj.get("commit_a"),
        commit_obj.get("worker_commit"),
        worker_obj.get("commit_sha256"),
        claim_env.get("commit_sha256"),
        raw.get("worker_commit_sha256"),
        default="",
    ).lower()
    verifier_commit = _first_str(
        commit_obj.get("verifier_commit_sha256"),
        commit_obj.get("commit_b"),
        commit_obj.get("verifier_commit"),
        primary_reexec.get("commit_sha256"),
        verifier_obj.get("commit_sha256"),
        raw.get("verifier_commit_sha256"),
        default="",
    ).lower()
    vrf_ticket = _first_str(
        commit_obj.get("vrf_ticket"),
        primary_reexec.get("vrf_ticket"),
        verifier_obj.get("vrf_ticket"),
        raw.get("vrf_ticket"),
        reexec.get("vrf_ticket"),
        default="",
    ).lower()
    anchor_height = _optional_exact_int(
        _first_non_none(
            raw.get("anchor_block_height"),
            commit_obj.get("anchor_block_height"),
            job_env.get("anchor_block_height"),
        ),
        "anchor_block_height",
    )
    anchor_hash = _first_str(
        raw.get("anchor_block_hash"),
        commit_obj.get("anchor_block_hash"),
        job_env.get("anchor_block_hash"),
        default="",
    ).lower()
    commit_reveal = CommitRevealSummary(
        scheme=_first_str(commit_obj.get("scheme"), commit_obj.get("commit_scheme"), default="p4i/v2/commit"),
        worker_commit_sha256=worker_commit,
        verifier_commit_sha256=verifier_commit,
        commits_sealed_before_reveal=_optional_bool(
            _first_non_none(
                commit_obj.get("commits_sealed_before_reveal"),
                commit_obj.get("sealed_before_reveal"),
                True if (worker_commit and verifier_commit) else None,
            )
        ),
        worker_revealed=_optional_bool(
            _first_non_none(
                commit_obj.get("worker_revealed"),
                worker_obj.get("revealed"),
                worker_obj.get("reveal_verified"),
            )
        ),
        verifier_revealed=_optional_bool(
            _first_non_none(
                commit_obj.get("verifier_revealed"),
                primary_reexec.get("revealed"),
                primary_reexec.get("reveal_verified"),
                verifier_obj.get("revealed"),
            )
        ),
        vrf_ticket=vrf_ticket,
        anchor_block_height=anchor_height,
        anchor_block_hash=anchor_hash,
    )

    worker_id = _first_str(
        worker_obj.get("worker_id"),
        worker_obj.get("peer_id"),
        claim_env.get("worker_id"),
        raw.get("worker_id"),
        first_eval.get("worker_id"),
        first_reg.get("worker_id"),
        default="worker-peer-a",
    )
    worker_pub = _first_str(
        worker_obj.get("worker_pubkey"),
        worker_obj.get("pubkey_hex"),
        worker_obj.get("pubkey"),
        claim_env.get("worker_pubkey"),
        raw.get("worker_pubkey"),
        first_reg.get("pubkey_hex"),
        default="",
    ).lower()
    worker_weights = _first_str(
        worker_obj.get("model_weights_sha256"),
        claim_env.get("model_weights_sha256"),
        model_weights_sha256,
        default="",
    ).lower()
    worker_tpl = _first_str(
        worker_obj.get("chat_template_sha256"),
        claim_env.get("chat_template_sha256"),
        chat_template_sha256,
        default="",
    ).lower()
    worker_out_sha = _first_str(
        worker_obj.get("output_sha256"),
        claim_env.get("output_sha256"),
        raw.get("output_sha256"),
        raw.get("output_hash"),
        dispute_obj.get("claimed_output_sha256"),
        default="",
    ).lower()
    worker_sig = _first_str(
        raw.get("sig_bip340"),
        raw.get("worker_signature_hex"),
        worker_obj.get("sig_bip340"),
        worker_obj.get("signature_hex"),
        claim_env.get("sig_bip340"),
        settle_env.get("sig_bip340"),
        default="",
    ).lower()
    worker_sig_ok = _optional_bool(
        _first_non_none(
            raw.get("worker_signature_verified"),
            raw.get("signature_verified"),
            raw.get("sig_verified_in_weights"),
            worker_obj.get("signature_verified"),
            worker_obj.get("sig_verified"),
        )
    )
    worker_peer = PeerSummary(
        role="Worker Peer A",
        peer_id=worker_id,
        pubkey=worker_pub,
        model_weights_sha256=worker_weights,
        chat_template_sha256=worker_tpl,
        output_sha256=worker_out_sha,
        commit_sha256=worker_commit,
        revealed=commit_reveal.worker_revealed,
        sig_bip340=worker_sig,
        sig_verified=worker_sig_ok,
        verdict="CLAIM",
        match_mode="",
        match_ratio_bps=None,
        first_divergent_index=None,
        max_logprob_gap_milli=None,
        vrf_ticket="",
        distinct_from_worker=None,
        weights_match_advertised=(
            (worker_weights == model_weights_sha256) if (worker_weights and model_weights_sha256) else None
        ),
    )

    def _build_verifier(src: dict[str, Any], default_role: str, default_id: str, fallback_commit: str = "") -> PeerSummary:
        v_id = _first_str(src.get("verifier_id"), src.get("peer_id"), src.get("worker_id"), default=default_id)
        v_pub = _first_str(src.get("verifier_pubkey"), src.get("pubkey_hex"), src.get("pubkey"), default="").lower()
        v_weights = _first_str(src.get("model_weights_sha256"), src.get("weights_sha256"), default="").lower()
        v_tpl = _first_str(src.get("chat_template_sha256"), default="").lower()
        v_out = _first_str(
            src.get("verifier_output_sha256"),
            src.get("output_sha256"),
            dispute_obj.get("true_output_sha256"),
            default="",
        ).lower()
        v_commit = _first_str(src.get("commit_sha256"), fallback_commit, default="").lower()
        v_sig = _first_str(src.get("sig_bip340"), src.get("signature_hex"), default="").lower()
        v_sig_ok = _optional_bool(
            _first_non_none(src.get("sig_verified"), src.get("signature_verified"), src.get("sig_verified_in_weights"))
        )
        raw_v_verdict = _first_str(src.get("verdict"), default="").upper()
        if raw_v_verdict not in ("MATCH", "MISMATCH", "PENDING"):
            raw_v_verdict = "PENDING"
        v_mode = _first_str(src.get("match_mode"), default="")
        v_bps = _optional_exact_int(
            _first_non_none(src.get("match_ratio_bps"), reexec.get("match_ratio_bps") if fallback_commit else None),
            "match_ratio_bps",
        )
        v_div = _optional_exact_int(
            _first_non_none(
                src.get("first_divergent_index"),
                dispute_obj.get("first_divergent_index") if fallback_commit else None,
                reexec.get("first_divergent_index") if fallback_commit else None,
            ),
            "first_divergent_index",
        )
        v_gap = _optional_exact_int(
            _first_non_none(src.get("max_logprob_gap_milli"), src.get("margin_gap_milli"), src.get("margin_gap_mn")),
            "max_logprob_gap_milli",
        )
        v_ticket = _first_str(src.get("vrf_ticket"), vrf_ticket if fallback_commit else "", default="").lower()
        return PeerSummary(
            role=default_role,
            peer_id=v_id,
            pubkey=v_pub,
            model_weights_sha256=v_weights,
            chat_template_sha256=v_tpl,
            output_sha256=v_out,
            commit_sha256=v_commit,
            revealed=_optional_bool(
                _first_non_none(
                    src.get("revealed"),
                    src.get("reveal_verified"),
                    commit_reveal.verifier_revealed if fallback_commit else None,
                )
            ),
            sig_bip340=v_sig,
            sig_verified=v_sig_ok,
            verdict=raw_v_verdict,
            match_mode=v_mode,
            match_ratio_bps=v_bps,
            first_divergent_index=v_div,
            max_logprob_gap_milli=v_gap,
            vrf_ticket=v_ticket,
            distinct_from_worker=(v_pub != worker_pub) if (v_pub and worker_pub) else None,
            weights_match_advertised=(
                (v_weights == model_weights_sha256) if (v_weights and model_weights_sha256) else None
            ),
        )

    verifier_peer = _build_verifier(primary_reexec, "Verifier Peer B", "verifier-peer-b", fallback_commit=verifier_commit)
    extra_verifiers: list[PeerSummary] = []
    for idx, extra_src in enumerate(reexec_list[1:], start=1):
        role_label = "Tie-Breaker Peer C" if idx == 1 else f"Committee Peer {idx + 2}"
        extra_verifiers.append(_build_verifier(extra_src, role_label, f"verifier-peer-{idx + 2}"))

    pogt_root = _first_str(
        raw.get("pogt_root"),
        pogt_obj.get("merkle_root"),
        claim_env.get("pogt_root"),
        first_eval.get("pogt_root"),
        default="",
    ).lower()
    pogt = PogtSummary(
        merkle_root=pogt_root,
        commitment_hash=_first_str(pogt_obj.get("commitment_hash"), raw.get("pogt_commitment_hash"), default="").lower(),
        verdict=_first_str(
            pogt_obj.get("verdict"),
            raw.get("pogt_verdict"),
            first_eval.get("auditor_verdict"),
            default="RECORDED" if pogt_root else "UNSPECIFIED",
        ),
        step_count=_optional_exact_int(
            _first_non_none(pogt_obj.get("step_count"), raw.get("pogt_step_count")),
            "pogt_step_count",
        ),
        op_return_hex=_first_str(pogt_obj.get("op_return_hex"), raw.get("pogt_op_return_hex"), default="").lower(),
        verified_in_weights=_optional_bool(
            _first_non_none(
                raw.get("pogt_proof_verified_in_weights"),
                pogt_obj.get("in_weights"),
                pogt_obj.get("verified_in_weights"),
            )
        ),
        tool_transcript_merkle_root=_first_str(
            raw.get("tool_transcript_merkle_root"),
            pogt_obj.get("tool_transcript_merkle_root"),
            claim_env.get("tool_transcript_merkle_root"),
            default="",
        ).lower(),
    )

    dispute_present = bool(dispute_obj)
    slashed_peers_raw = dispute_obj.get("slashed_peers") or raw.get("slashed_peers") or []
    slashed_peers = tuple(
        sanitize_control_chars(p, single_line=True)
        for p in (slashed_peers_raw if isinstance(slashed_peers_raw, (list, tuple)) else [slashed_peers_raw])
        if sanitize_control_chars(p, single_line=True)
    )
    dispute = DisputeSummary(
        present=dispute_present,
        first_divergent_index=_optional_exact_int(
            _first_non_none(
                dispute_obj.get("first_divergent_index"),
                verifier_peer.first_divergent_index,
                reexec.get("first_divergent_index"),
            ),
            "first_divergent_index",
        ),
        prefix_sha256=_first_str(dispute_obj.get("prefix_sha256"), default="").lower(),
        claimed_token=_first_str(dispute_obj.get("claimed_token"), default=""),
        true_top1_token=_first_str(
            dispute_obj.get("true_top1_token"),
            dispute_obj.get("challenger_token"),
            dispute_obj.get("verifier_token"),
            default="",
        ),
        margin_gap_milli=_optional_exact_int(
            _first_non_none(
                dispute_obj.get("margin_gap_milli"),
                dispute_obj.get("margin_gap_mn"),
                verifier_peer.max_logprob_gap_milli,
            ),
            "margin_gap_milli",
        ),
        claimed_output_sha256=_first_str(dispute_obj.get("claimed_output_sha256"), worker_out_sha, default="").lower(),
        true_output_sha256=_first_str(
            dispute_obj.get("true_output_sha256"),
            dispute_obj.get("verifier_output_sha256"),
            verifier_peer.output_sha256,
            default="",
        ).lower(),
        committee_vote=_first_str(dispute_obj.get("committee_vote"), dispute_obj.get("tiebreaker_verdict"), default=""),
        slashed_peers=slashed_peers,
        reason=_first_str(dispute_obj.get("reason"), dispute_obj.get("code"), raw.get("slash_reason"), default=""),
    )

    rail = _first_str(acct_obj.get("rail"), payment_obj.get("rail"), raw.get("rail"), default="x402-qwc")
    escrow_in = _require_exact_int(
        _first_non_none(acct_obj.get("escrow_in"), payment_obj.get("escrow_in"), raw.get("escrow_in")),
        "escrow_in",
        default=0,
    )
    slashed_bond = _require_exact_int(
        _first_non_none(
            acct_obj.get("slashed_bond"),
            acct_obj.get("worker_bond_slashed"),
            acct_obj.get("total_slashed_bond"),
            raw.get("slashed_sats"),
        ),
        "slashed_bond",
        default=0,
    )
    colluder_bond = _require_exact_int(
        _first_non_none(acct_obj.get("colluder_bond_slashed"), acct_obj.get("attester_bond_slashed")),
        "colluder_bond_slashed",
        default=0,
    )
    if colluder_bond > 0 and "slashed_bond" not in acct_obj and "total_slashed_bond" not in acct_obj:
        slashed_bond += colluder_bond

    worker_payout = _require_exact_int(acct_obj.get("worker_payout"), "worker_payout", default=0)
    verifier_payout = _require_exact_int(
        _first_non_none(acct_obj.get("verifier_payout"), acct_obj.get("verifier_bounty_sats")),
        "verifier_payout",
        default=0,
    )
    buyer_refund = _require_exact_int(
        _first_non_none(acct_obj.get("buyer_refund"), acct_obj.get("payer_refund")),
        "buyer_refund",
        default=0,
    )
    challenger_bounty = _require_exact_int(
        _first_non_none(acct_obj.get("challenger_bounty"), acct_obj.get("slash_bounty")),
        "challenger_bounty",
        default=0,
    )
    slash_burn = _require_exact_int(
        _first_non_none(acct_obj.get("slash_burn"), acct_obj.get("burn")),
        "slash_burn",
        default=0,
    )
    reported_drift = _require_exact_int(
        _first_non_none(acct_obj.get("supply_drift"), raw.get("supply_drift")),
        "supply_drift",
        default=0,
    )

    total_in = escrow_in + slashed_bond
    total_out = worker_payout + verifier_payout + buyer_refund + challenger_bounty + slash_burn
    computed_drift = total_in - total_out
    zero_sum_ok = (computed_drift == 0) and (reported_drift == 0)
    lhs = f"{escrow_in} + {slashed_bond}" if slashed_bond > 0 else f"{escrow_in}"
    equation_str = (
        f"{lhs} == {worker_payout} + {verifier_payout} + {buyer_refund} "
        f"+ {challenger_bounty} + {slash_burn}"
    )

    accounting = AccountingSummary(
        rail=rail,
        escrow_in=escrow_in,
        slashed_bond=slashed_bond,
        worker_payout=worker_payout,
        verifier_payout=verifier_payout,
        buyer_refund=buyer_refund,
        challenger_bounty=challenger_bounty,
        slash_burn=slash_burn,
        total_in=total_in,
        total_out=total_out,
        reported_supply_drift=reported_drift,
        computed_supply_drift=computed_drift,
        zero_sum_conserved=zero_sum_ok,
        equation_str=equation_str,
    )

    raw_verdict = _first_str(
        raw.get("verdict"),
        settle_env.get("verdict"),
        default="MODEL_SUBSTITUTION_SLASHED" if (dispute_present or slashed_bond > 0) else "PENDING_REEXEC_CONSENSUS",
    ).upper()

    all_verifiers = [verifier_peer, *extra_verifiers]
    mismatch_votes = sum(1 for v in all_verifiers if v.verdict == "MISMATCH")
    match_votes = sum(1 for v in all_verifiers if v.verdict == "MATCH")

    if "SLASH" in raw_verdict or "MISMATCH" in raw_verdict or "FRAUD" in raw_verdict or mismatch_votes > 0:
        consensus_verdict = "MISMATCH"
        status_kind = "slashed"
    elif "VERIFIED" in raw_verdict or "SETTLED" in raw_verdict or "MATCH" in raw_verdict or match_votes > 0:
        consensus_verdict = "MATCH"
        status_kind = "verified"
    else:
        consensus_verdict = "PENDING"
        status_kind = "pending"

    warnings: list[str] = []
    if not zero_sum_ok:
        warnings.append(f"SUPPLY_DRIFT_NONZERO (computed={computed_drift}, reported={reported_drift})")
    if verifier_peer.distinct_from_worker is False:
        warnings.append("SELF_VERIFICATION_VIOLATION (verifier_pubkey == worker_pubkey)")
    if verifier_peer.weights_match_advertised is False:
        warnings.append("VERIFIER_WEIGHTS_MISMATCH (verifier model_weights_sha256 != advertised)")
    for extra in extra_verifiers:
        if extra.distinct_from_worker is False:
            warnings.append(f"SELF_VERIFICATION_VIOLATION ({extra.peer_id})")
        if extra.weights_match_advertised is False:
            warnings.append(f"VERIFIER_WEIGHTS_MISMATCH ({extra.peer_id})")

    if status_kind == "verified" and warnings:
        status_kind = "alert"

    return NormalizedReceipt(
        protocol=protocol,
        schema=schema,
        job_id=job_id,
        claim_id=claim_id,
        envelope_id=envelope_id,
        timestamp_display=timestamp_display,
        verdict=raw_verdict,
        status_kind=status_kind,
        consensus_verdict=consensus_verdict,
        advertised_model_id=advertised_model_id,
        model_weights_sha256=model_weights_sha256,
        chat_template_sha256=chat_template_sha256,
        context_sha256=context_sha256,
        worker=worker_peer,
        verifier=verifier_peer,
        extra_verifiers=tuple(extra_verifiers),
        commit_reveal=commit_reveal,
        pogt=pogt,
        sig_bip340=worker_sig,
        verifier_sig_bip340=verifier_peer.sig_bip340,
        sig_verified=worker_sig_ok,
        dispute=dispute,
        accounting=accounting,
        invariant_warnings=tuple(warnings),
        raw_receipt=raw,
    )


# ---------------------------------------------------------------------------
# Front-Face 3-Fact Summary Helpers (Radical Visual Restraint)
# ---------------------------------------------------------------------------


def _front_facts(rec: NormalizedReceipt) -> dict[str, str]:
    """Compute the ONLY 3 front-face facts: Verdict, Model, Match + calm obsidian theme."""
    p = THEME_PALETTE
    a = rec.accounting
    model_short = short_model_label(rec.advertised_model_id)

    if rec.status_kind == "verified":
        pct = format_bps_compact(rec.verifier.match_ratio_bps)
        match_str = f"{pct} · 0-sum settled" if pct else "0-sum settled"
        return {
            "verdict_text": "Verified by peer",
            "verdict_prefixed": "\u2713 Verified by peer",
            "model_text": model_short,
            "match_text": match_str,
            "accent": p["emerald"],
            "pill_bg": p["emerald_bg"],
            "pill_bd": p["emerald_bd"],
            "css_state": "verified",
        }

    if rec.status_kind == "slashed":
        verdict_text = "Slashed \u00b7 Refunded" if a.buyer_refund > 0 else "Slashed \u00b7 Mismatch"
        div_part = f" (t*={rec.dispute.first_divergent_index})" if rec.dispute.first_divergent_index is not None else ""
        tail = "0-sum settled" if a.zero_sum_conserved else f"drift={a.computed_supply_drift}"
        return {
            "verdict_text": verdict_text,
            "verdict_prefixed": verdict_text,
            "model_text": model_short,
            "match_text": f"Mismatch{div_part} \u00b7 {tail}",
            "accent": p["rose"],
            "pill_bg": p["rose_bg"],
            "pill_bd": p["rose_bd"],
            "css_state": "slashed",
        }

    if rec.status_kind == "alert":
        match_str = (
            f"Supply drift ({a.computed_supply_drift})"
            if not a.zero_sum_conserved
            else "Peer check failed"
        )
        return {
            "verdict_text": "Integrity alert",
            "verdict_prefixed": "Integrity alert",
            "model_text": model_short,
            "match_text": match_str,
            "accent": p["rose"],
            "pill_bg": p["rose_bg"],
            "pill_bd": p["rose_bd"],
            "css_state": "alert",
        }

    return {
        "verdict_text": "Pending peer check",
        "verdict_prefixed": "Pending peer check",
        "model_text": model_short,
        "match_text": "Awaiting replay \u00b7 0-sum locked" if a.zero_sum_conserved else f"drift={a.computed_supply_drift}",
        "accent": p["amber"],
        "pill_bg": p["amber_bg"],
        "pill_bd": p["amber_bd"],
        "css_state": "pending",
    }


def _commit_status_label(cr: CommitRevealSummary) -> str:
    if cr.worker_commit_sha256 and cr.verifier_commit_sha256:
        if cr.worker_revealed is True and cr.verifier_revealed is True:
            return "Sealed + Both Revealed"
        if cr.commits_sealed_before_reveal is True:
            return "Sealed Commit-Reveal"
        return "Commits Recorded"
    if cr.worker_commit_sha256 or cr.verifier_commit_sha256:
        return "Partial Commit"
    return "Not Attached"


# ---------------------------------------------------------------------------
# 1. Standalone Dark-Mode SVG Badge Renderer (`<svg>`)
# ---------------------------------------------------------------------------


def render_svg_badge(
    receipt: NormalizedReceipt | Mapping[str, Any] | str,
    *,
    title: str | None = None,
) -> str:
    """Render a calm, radically minimal dark-mode standalone `<svg>` badge.

    Front face displays ONLY 3 crisp facts (Verdict, Model, Match) plus a quiet
    2-line cryptographic footer. Zero external assets, zero `<script>`, strict
    XML 1.0 + `html.escape`.
    """
    rec = normalize_receipt(receipt)
    p = THEME_PALETTE
    ff = _front_facts(rec)
    a = rec.accounting

    w, h = 560, 176
    sans = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

    svg_title = escape_text(
        title or f"{ff['verdict_text']} - {rec.advertised_model_id} - {ff['match_text']}",
        single_line=True,
    )
    svg_desc = escape_text(
        f"{rec.protocol} job {rec.job_id}; model {rec.advertised_model_id} "
        f"(weights {rec.model_weights_sha256 or 'n/a'}); "
        f"worker {rec.worker.peer_id} vs verifier {rec.verifier.peer_id} ({rec.consensus_verdict}); "
        f"pogt {rec.pogt.merkle_root or 'n/a'}; sig {rec.sig_bip340 or 'n/a'}; "
        f"supply_drift={a.computed_supply_drift}.",
        single_line=True,
    )

    proto_esc = escape_text(clip_text(rec.protocol, 12), single_line=True)
    verdict_esc = escape_text(ff["verdict_text"], single_line=True)
    model_short_esc = escape_text(ff["model_text"], single_line=True)
    model_full_esc = escape_text(rec.advertised_model_id, single_line=True)
    match_esc = escape_text(clip_text(ff["match_text"], 34), single_line=True)

    # Minimal 2-line footer: compact cryptographic anchors without crowding
    w_short = escape_text(truncate_hash(rec.model_weights_sha256, 8, 6), single_line=True)
    pogt_short = escape_text(truncate_hash(rec.pogt.merkle_root, 8, 6), single_line=True)
    sig_short = escape_text(truncate_hash(rec.sig_bip340, 8, 6), single_line=True)
    commit_short = escape_text(
        truncate_hash(rec.commit_reveal.worker_commit_sha256 or rec.commit_reveal.verifier_commit_sha256, 6, 4),
        single_line=True,
    )

    footer_line_1 = f"weights {w_short} \u00b7 pogt {pogt_short} \u00b7 sig {sig_short}"

    if rec.status_kind == "slashed":
        t_part = f"t*={rec.dispute.first_divergent_index}" if rec.dispute.first_divergent_index is not None else "mismatch"
        footer_line_2 = (
            f"peer A&#8596;B MISMATCH \u00b7 {escape_text(t_part)} \u00b7 "
            f"refund {a.buyer_refund:,} sats \u00b7 supply_drift={a.computed_supply_drift}"
        )
    elif rec.status_kind == "alert":
        warn_short = escape_text(
            clip_text(rec.invariant_warnings[0] if rec.invariant_warnings else "invariant_alert", 44),
            single_line=True,
        )
        footer_line_2 = f"alert {warn_short} \u00b7 supply_drift={a.computed_supply_drift}"
    else:
        footer_line_2 = (
            f"peer A&#8596;B {escape_text(rec.consensus_verdict)} \u00b7 commit {commit_short} \u00b7 "
            f"{a.escrow_in:,} sats \u00b7 supply_drift={a.computed_supply_drift}"
        )

    if rec.status_kind == "verified":
        icon_mark = (
            f'  <path d="M31 36 L34.5 39.5 L41 32.5" fill="none" stroke="{ff["accent"]}" '
            'stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
        )
    elif rec.status_kind in ("slashed", "alert"):
        icon_mark = (
            f'  <path d="M32 32 L40 40 M40 32 L32 40" fill="none" stroke="{ff["accent"]}" '
            'stroke-width="2.2" stroke-linecap="round"/>'
        )
    else:
        icon_mark = f'  <circle cx="36" cy="36" r="3.5" fill="{ff["accent"]}"/>'

    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{svg_title}">',
            f"  <title>{svg_title}</title>",
            f"  <desc>{svg_desc}</desc>",
            "  <defs>",
            '    <clipPath id="p4i-card-clip">',
            f'      <rect x="6" y="6" width="{w - 12}" height="{h - 12}" rx="14"/>',
            "    </clipPath>",
            "  </defs>",
            f'  <rect x="0" y="0" width="{w}" height="{h}" fill="{p["bg"]}"/>',
            f'  <rect x="6" y="6" width="{w - 12}" height="{h - 12}" rx="14" fill="{p["surface"]}" stroke="{p["border"]}" stroke-width="1"/>',
            f'  <rect x="6" y="6" width="3" height="{h - 12}" fill="{ff["pill_bd"]}" clip-path="url(#p4i-card-clip)"/>',
            # Fact 1: Verdict (hero row)
            f'  <rect x="24" y="24" width="24" height="24" rx="12" fill="{ff["pill_bg"]}" stroke="{ff["pill_bd"]}" stroke-width="1"/>',
            icon_mark,
            f'  <text x="58" y="41" fill="{p["text"]}" font-family="{sans}" font-size="16" font-weight="600">{verdict_esc}</text>',
            f'  <text x="536" y="40" text-anchor="end" fill="{p["muted"]}" font-family="{mono}" font-size="11">{proto_esc}</text>',
            # Fact 2 (Model) & Fact 3 (Match)
            f'  <text x="24" y="74" fill="{p["muted"]}" font-family="{sans}" font-size="9.5" font-weight="600" letter-spacing="0.8">MODEL</text>',
            f'  <text x="24" y="95" fill="{p["text"]}" font-family="{sans}" font-size="14" font-weight="600"><title>{model_full_esc}</title>{model_short_esc}</text>',
            f'  <text x="260" y="74" fill="{p["muted"]}" font-family="{sans}" font-size="9.5" font-weight="600" letter-spacing="0.8">MATCH</text>',
            f'  <text x="260" y="95" fill="{ff["accent"]}" font-family="{mono}" font-size="13" font-weight="600">{match_esc}</text>',
            # Minimal 2-line footer
            f'  <line x1="24" y1="114" x2="536" y2="114" stroke="{p["divider"]}" stroke-width="1"/>',
            f'  <text x="24" y="134" fill="{p["muted"]}" font-family="{mono}" font-size="10">{footer_line_1}</text>',
            f'  <text x="24" y="152" fill="{p["muted"]}" font-family="{mono}" font-size="10">{footer_line_2}</text>',
            "</svg>",
        ]
    )


def render_svg_compact_badge(receipt: NormalizedReceipt | Mapping[str, Any] | str) -> str:
    """Render a minimal inline obsidian pill `<svg>` with ONLY Verdict, Model, and Match."""
    rec = normalize_receipt(receipt)
    p = THEME_PALETTE
    ff = _front_facts(rec)
    sans = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

    verdict_esc = escape_text(ff["verdict_prefixed"], single_line=True)
    model_esc = escape_text(clip_text(ff["model_text"], 18), single_line=True)
    match_esc = escape_text(clip_text(ff["match_text"], 22), single_line=True)
    title_esc = escape_text(
        f"{ff['verdict_text']} | {rec.advertised_model_id} | {ff['match_text']}",
        single_line=True,
    )

    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="480" height="40" viewBox="0 0 480 40" role="img" aria-label="{title_esc}">',
            f"  <title>{title_esc}</title>",
            f'  <rect x="1" y="1" width="478" height="38" rx="10" fill="{p["surface"]}" stroke="{p["border"]}" stroke-width="1"/>',
            f'  <rect x="8" y="8" width="152" height="24" rx="12" fill="{ff["pill_bg"]}" stroke="{ff["pill_bd"]}" stroke-width="0.9"/>',
            f'  <text x="84" y="24" text-anchor="middle" fill="{ff["accent"]}" font-family="{sans}" font-size="11.5" font-weight="600">{verdict_esc}</text>',
            f'  <text x="174" y="24" fill="{p["text"]}" font-family="{sans}" font-size="12" font-weight="600">{model_esc}</text>',
            f'  <text x="466" y="24" text-anchor="end" fill="{p["muted"]}" font-family="{mono}" font-size="11">{match_esc}</text>',
            "</svg>",
        ]
    )


# ---------------------------------------------------------------------------
# 2. Self-Contained Zero-CDN HTML5 Audit Card Renderer
# ---------------------------------------------------------------------------


_CARD_CSS = """
:root {
  --p4i-bg: #0B0C0E;
  --p4i-surface: #14161A;
  --p4i-panel: #111317;
  --p4i-border: #262A33;
  --p4i-divider: #1E222A;
  --p4i-text: #F3F4F6;
  --p4i-text-2: #D1D5DB;
  --p4i-muted: #9CA3AF;
  --p4i-emerald: #34D399;
  --p4i-emerald-bg: #0B2B22;
  --p4i-emerald-bd: #10B981;
  --p4i-rose: #FDA4AF;
  --p4i-rose-bg: #3B0F1A;
  --p4i-rose-bd: #F43F5E;
  --p4i-amber: #FCD34D;
  --p4i-amber-bg: #332109;
  --p4i-amber-bd: #F59E0B;
  --p4i-cyan: #38BDF8;
  --p4i-cyan-bg: #0C2638;
  --p4i-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  --p4i-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
}
*, *::before, *::after { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  background: var(--p4i-bg);
  color: var(--p4i-text);
  font-family: var(--p4i-sans);
  font-size: 14px;
  line-height: 1.5;
  -webkit-font-smoothing: antialiased;
}
.p4i-rc-shell {
  max-width: 580px;
  margin: 40px auto;
  padding: 0 16px 40px;
}
.p4i-rc-card {
  background: var(--p4i-surface);
  border: 1px solid var(--p4i-border);
  border-radius: 16px;
  overflow: hidden;
}
.p4i-rc-front {
  padding: 22px 24px 20px;
  display: grid;
  gap: 18px;
}
.p4i-rc-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}
.p4i-rc-verdict {
  display: inline-flex;
  align-items: center;
  gap: 10px;
  margin: 0;
  font-size: 1.05rem;
  font-weight: 600;
  color: var(--p4i-text);
}
.p4i-rc-dot {
  width: 24px;
  height: 24px;
  border-radius: 999px;
  display: inline-grid;
  place-items: center;
  font-size: 0.78rem;
  font-weight: 700;
  flex-shrink: 0;
}
.p4i-rc-dot-verified { background: var(--p4i-emerald-bg); color: var(--p4i-emerald); border: 1px solid var(--p4i-emerald-bd); }
.p4i-rc-dot-slashed,
.p4i-rc-dot-alert { background: var(--p4i-rose-bg); color: var(--p4i-rose); border: 1px solid var(--p4i-rose-bd); }
.p4i-rc-dot-pending { background: var(--p4i-amber-bg); color: var(--p4i-amber); border: 1px solid var(--p4i-amber-bd); }
.p4i-rc-proto {
  font-family: var(--p4i-mono);
  font-size: 0.75rem;
  color: var(--p4i-muted);
}
.p4i-rc-facts {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 16px;
}
.p4i-rc-fact { display: grid; gap: 3px; }
.p4i-rc-label {
  font-size: 0.7rem;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--p4i-muted);
}
.p4i-rc-val {
  font-size: 0.94rem;
  font-weight: 600;
  color: var(--p4i-text);
  word-break: break-word;
}
.p4i-rc-val-verified { color: var(--p4i-emerald); font-family: var(--p4i-mono); font-size: 0.88rem; }
.p4i-rc-val-slashed,
.p4i-rc-val-alert { color: var(--p4i-rose); font-family: var(--p4i-mono); font-size: 0.88rem; }
.p4i-rc-val-pending { color: var(--p4i-amber); font-family: var(--p4i-mono); font-size: 0.88rem; }
.p4i-rc-drawer {
  border-top: 1px solid var(--p4i-divider);
  background: var(--p4i-panel);
}
.p4i-rc-summary {
  list-style: none;
  cursor: pointer;
  padding: 13px 24px;
  font-size: 0.82rem;
  font-weight: 500;
  color: var(--p4i-muted);
  display: flex;
  align-items: center;
  justify-content: space-between;
  user-select: none;
}
.p4i-rc-summary::-webkit-details-marker { display: none; }
.p4i-rc-summary:hover { color: var(--p4i-text); }
.p4i-rc-summary::after {
  content: "+";
  font-family: var(--p4i-mono);
  font-size: 0.95rem;
  color: var(--p4i-muted);
}
.p4i-rc-drawer[open] > .p4i-rc-summary::after { content: "-"; }
.p4i-rc-summary:focus-visible,
.p4i-rc-sub-details summary:focus-visible,
.p4i-rc-copy-btn:focus-visible {
  outline: 2px solid var(--p4i-cyan);
  outline-offset: 2px;
}
.p4i-rc-drawer-body {
  padding: 4px 24px 22px;
  display: grid;
  gap: 18px;
}
.p4i-rc-group {
  padding-top: 14px;
  border-top: 1px solid var(--p4i-divider);
  display: grid;
  gap: 8px;
}
.p4i-rc-group:first-child { padding-top: 2px; border-top: none; }
.p4i-rc-group-title {
  margin: 0;
  font-size: 0.72rem;
  font-weight: 600;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--p4i-muted);
}
.p4i-rc-dl { margin: 0; display: grid; gap: 6px; }
.p4i-rc-kv {
  display: grid;
  grid-template-columns: minmax(120px, 150px) minmax(0, 1fr);
  gap: 8px;
  align-items: baseline;
}
.p4i-rc-kv dt { font-size: 0.78rem; color: var(--p4i-muted); }
.p4i-rc-kv dd { margin: 0; font-size: 0.79rem; color: var(--p4i-text-2); word-break: break-all; }
.p4i-rc-mono { font-family: var(--p4i-mono); font-variant-numeric: tabular-nums; }
.p4i-rc-hash-row { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.p4i-rc-copy-btn {
  appearance: none;
  background: transparent;
  color: var(--p4i-cyan);
  border: 1px solid var(--p4i-border);
  border-radius: 6px;
  padding: 1px 7px;
  font-family: var(--p4i-mono);
  font-size: 0.7rem;
  cursor: pointer;
}
.p4i-rc-copy-btn:hover { background: var(--p4i-cyan-bg); }
.p4i-rc-table { width: 100%; border-collapse: collapse; font-size: 0.79rem; }
.p4i-rc-table th,
.p4i-rc-table td {
  padding: 6px 0;
  border-bottom: 1px solid var(--p4i-divider);
  text-align: left;
  color: var(--p4i-text-2);
}
.p4i-rc-table th { color: var(--p4i-muted); font-size: 0.72rem; font-weight: 600; }
.p4i-rc-table td.p4i-rc-num { text-align: right; font-family: var(--p4i-mono); color: var(--p4i-text); }
.p4i-rc-eq {
  font-family: var(--p4i-mono);
  font-size: 0.75rem;
  padding: 8px 10px;
  border-radius: 8px;
  background: var(--p4i-surface);
  border: 1px solid var(--p4i-border);
  word-break: break-all;
}
.p4i-rc-eq-ok { color: var(--p4i-emerald); }
.p4i-rc-eq-bad { color: var(--p4i-rose); }
.p4i-rc-sub-details {
  border: 1px solid var(--p4i-divider);
  border-radius: 8px;
  padding: 8px 12px;
  background: var(--p4i-surface);
}
.p4i-rc-sub-details summary {
  cursor: pointer;
  font-size: 0.78rem;
  color: var(--p4i-muted);
}
.p4i-rc-sub-details summary:hover { color: var(--p4i-text); }
.p4i-rc-svg-box { margin-top: 10px; overflow-x: auto; }
.p4i-rc-svg-box svg { max-width: 100%; height: auto; display: block; border-radius: 10px; }
.p4i-rc-pre {
  margin: 10px 0 0;
  padding: 10px;
  border-radius: 8px;
  background: var(--p4i-bg);
  border: 1px solid var(--p4i-divider);
  color: var(--p4i-text-2);
  font-family: var(--p4i-mono);
  font-size: 0.73rem;
  overflow-x: auto;
  max-height: 280px;
}
.p4i-rc-candor {
  padding-top: 12px;
  border-top: 1px solid var(--p4i-divider);
  font-size: 0.75rem;
  color: var(--p4i-muted);
  display: grid;
  gap: 6px;
}
.p4i-rc-candor p { margin: 0; }
@media (max-width: 560px) {
  .p4i-rc-shell { margin: 16px auto; }
  .p4i-rc-front { padding: 18px; }
  .p4i-rc-summary { padding: 12px 18px; }
  .p4i-rc-drawer-body { padding: 4px 18px 18px; }
  .p4i-rc-facts { grid-template-columns: 1fr; gap: 12px; }
  .p4i-rc-kv { grid-template-columns: 1fr; gap: 2px; }
}
@media print {
  body { background: #FFFFFF; color: #111827; }
  .p4i-rc-copy-btn { display: none; }
}
""".strip()

# Strict zero-unsafe-DOM-sink progressive enhancement script for copying hashes.
_COPY_SCRIPT = """
(function () {
  "use strict";
  var buttons = document.querySelectorAll("[data-copy]");
  for (var i = 0; i < buttons.length; i += 1) {
    (function (btn) {
      btn.addEventListener("click", function () {
        var val = btn.getAttribute("data-copy") || "";
        if (!val || !navigator.clipboard || !navigator.clipboard.writeText) {
          return;
        }
        navigator.clipboard.writeText(val).then(function () {
          var prev = btn.textContent;
          btn.textContent = "Copied";
          window.setTimeout(function () {
            btn.textContent = prev;
          }, 1400);
        });
      });
    })(buttons[i]);
  }
})();
""".strip()


def _html_hash_dd(raw_hash: str, *, include_copy: bool, label: str = "hash") -> str:
    clean = sanitize_control_chars(raw_hash, single_line=True)
    if not clean:
        return '<span class="p4i-rc-mono">n/a</span>'
    esc_full = escape_text(clean, single_line=True)
    if include_copy:
        return (
            f'<span class="p4i-rc-hash-row">'
            f'<code class="p4i-rc-mono">{esc_full}</code>'
            f'<button type="button" class="p4i-rc-copy-btn" data-copy="{esc_full}" '
            f'aria-label="Copy {escape_text(label, single_line=True)}">Copy</button>'
            f"</span>"
        )
    return f'<code class="p4i-rc-mono">{esc_full}</code>'


def _html_dl(rows: list[tuple[str, str]]) -> str:
    items = "\n".join(f'            <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in rows)
    return f'          <dl class="p4i-rc-dl">\n{items}\n          </dl>'


def render_html_card(
    receipt: NormalizedReceipt | Mapping[str, Any] | str,
    *,
    standalone: bool = True,
    include_svg_preview: bool = True,
    include_copy_script: bool = True,
    title: str | None = None,
) -> str:
    """Render a calm, radically minimal zero-CDN HTML5 receipt card.

    Front face shows ONLY 3 crisp facts (Verdict, Model, Match). All hashes,
    commit-reveal records, PoGT Merkle root, BIP-340 sigs, fraud-proof steps,
    and satoshi accounting live cleanly inside one quiet collapsible `<details>`.
    """
    rec = normalize_receipt(receipt)
    ff = _front_facts(rec)
    a = rec.accounting
    cr = rec.commit_reveal
    copy_enabled = standalone and include_copy_script

    doc_title = escape_text(
        title or f"{ff['verdict_text']} — {ff['model_text']} ({rec.job_id})",
        single_line=True,
    )
    dot_glyph = (
        "&#10003;"
        if rec.status_kind == "verified"
        else ("&#215;" if rec.status_kind in ("slashed", "alert") else "&#8226;")
    )

    # Group 1: Model & Cryptographic Pinning
    model_rows = [
        ("Job ID", f'<span class="p4i-rc-mono">{escape_text(rec.job_id, single_line=True)}</span>'),
        ("Advertised Model", f'<span class="p4i-rc-mono">{escape_text(rec.advertised_model_id, single_line=True)}</span>'),
        ("model_weights_sha256", _html_hash_dd(rec.model_weights_sha256, include_copy=copy_enabled, label="model_weights_sha256")),
        ("chat_template_sha256", _html_hash_dd(rec.chat_template_sha256, include_copy=copy_enabled, label="chat_template_sha256")),
        ("context_sha256", _html_hash_dd(rec.context_sha256, include_copy=copy_enabled, label="context_sha256")),
        ("Timestamp", escape_text(rec.timestamp_display, single_line=True)),
    ]

    # Group 2: Peer Consensus (Worker A vs Verifier B + optional Tie-Breaker C)
    distinct_str = (
        "PASS (Peer B != Peer A)"
        if rec.verifier.distinct_from_worker is True
        else ("FAIL (Self-Verification)" if rec.verifier.distinct_from_worker is False else "Not Checked")
    )
    weights_str = (
        "PASS (Matches Advertised Pin)"
        if rec.verifier.weights_match_advertised is True
        else ("FAIL (Weights Mismatch)" if rec.verifier.weights_match_advertised is False else "Not Checked")
    )
    peer_rows = [
        ("Worker Peer A", f'<span class="p4i-rc-mono">{escape_text(rec.worker.peer_id, single_line=True)}</span>'),
        ("Worker Pubkey", _html_hash_dd(rec.worker.pubkey, include_copy=copy_enabled, label="worker public key")),
        ("Worker Output", _html_hash_dd(rec.worker.output_sha256, include_copy=copy_enabled, label="worker output hash")),
        ("Verifier Peer B", f'<span class="p4i-rc-mono">{escape_text(rec.verifier.peer_id, single_line=True)} ({escape_text(rec.consensus_verdict)})</span>'),
        ("Verifier Pubkey", _html_hash_dd(rec.verifier.pubkey, include_copy=copy_enabled, label="verifier public key")),
        ("Verifier Output", _html_hash_dd(rec.verifier.output_sha256, include_copy=copy_enabled, label="verifier output hash")),
        ("Distinct Peer", escape_text(distinct_str)),
        ("Weights Check", escape_text(weights_str)),
        ("Replay Ratio", f'<span class="p4i-rc-mono">{escape_text(format_bps(rec.verifier.match_ratio_bps))} ({escape_text(rec.verifier.match_mode or "reexec")})</span>'),
    ]
    for extra in rec.extra_verifiers:
        peer_rows.append(
            (
                escape_text(extra.role),
                f'<span class="p4i-rc-mono">{escape_text(extra.peer_id, single_line=True)} ({escape_text(extra.verdict)})</span>',
            )
        )

    # Group 3: Commit-Reveal, PoGT Root & BIP-340 Signatures
    crypto_rows = [
        ("Commit-Reveal", escape_text(_commit_status_label(cr))),
        ("Worker Commit", _html_hash_dd(cr.worker_commit_sha256, include_copy=copy_enabled, label="worker commit")),
        ("Verifier Commit", _html_hash_dd(cr.verifier_commit_sha256, include_copy=copy_enabled, label="verifier commit")),
        ("PoGT Merkle Root", _html_hash_dd(rec.pogt.merkle_root, include_copy=copy_enabled, label="PoGT Merkle root")),
        ("PoGT Verdict", f'<span class="p4i-rc-mono">{escape_text(rec.pogt.verdict, single_line=True)}</span>'),
        ("BIP-340 Sig (A)", _html_hash_dd(rec.sig_bip340, include_copy=copy_enabled, label="worker BIP-340 signature")),
        ("BIP-340 Sig (B)", _html_hash_dd(rec.verifier_sig_bip340, include_copy=copy_enabled, label="verifier BIP-340 signature")),
    ]
    if cr.vrf_ticket:
        crypto_rows.append(("VRF Ticket", _html_hash_dd(cr.vrf_ticket, include_copy=copy_enabled, label="VRF ticket")))

    # Optional Group 4: Dispute / Slash Proof / Invariant Alerts
    dispute_group = ""
    if rec.dispute.present or rec.status_kind in ("slashed", "alert") or rec.invariant_warnings:
        d = rec.dispute
        d_rows: list[tuple[str, str]] = []
        if d.first_divergent_index is not None:
            d_rows.append(("First Divergent t*", f'<span class="p4i-rc-mono">{d.first_divergent_index}</span>'))
        if d.claimed_token or d.true_top1_token:
            d_rows.append(
                (
                    "Token Mismatch",
                    f'<code class="p4i-rc-mono">&quot;{escape_text(d.claimed_token, single_line=True)}&quot;</code> '
                    f'vs <code class="p4i-rc-mono">&quot;{escape_text(d.true_top1_token, single_line=True)}&quot;</code>',
                )
            )
        if d.margin_gap_milli is not None:
            d_rows.append(("Margin Gap", f'<span class="p4i-rc-mono">{escape_text(format_milli_nats(d.margin_gap_milli))}</span>'))
        if d.prefix_sha256:
            d_rows.append(("Prefix SHA-256", _html_hash_dd(d.prefix_sha256, include_copy=copy_enabled, label="prefix_sha256")))
        if d.committee_vote:
            d_rows.append(("Committee Vote", escape_text(d.committee_vote, single_line=True)))
        if d.reason:
            d_rows.append(("Reason", escape_text(d.reason, single_line=True)))
        for warn in rec.invariant_warnings:
            d_rows.append(("Integrity Alert", f'<span class="p4i-rc-mono">{escape_text(warn, single_line=True)}</span>'))
        dispute_group = (
            '        <section class="p4i-rc-group" aria-label="Dispute and Integrity Details">\n'
            '          <h2 class="p4i-rc-group-title">Dispute &amp; Integrity</h2>\n'
            f"{_html_dl(d_rows)}\n"
            "        </section>\n"
        )

    # Group 5: Exact Zero-Sum Satoshi Ledger
    eq_cls = "p4i-rc-eq p4i-rc-eq-ok" if a.zero_sum_conserved else "p4i-rc-eq p4i-rc-eq-bad"
    drift_tag = "CONSERVED" if a.zero_sum_conserved else "DRIFT DETECTED"
    eq_text = escape_text(
        f"{a.equation_str}  |  supply_drift={a.computed_supply_drift} ({drift_tag})",
        single_line=True,
    )

    # Nested quiet sub-drawers for SVG & raw JSON
    svg_sub = ""
    if include_svg_preview:
        svg_sub = (
            '        <details class="p4i-rc-sub-details">\n'
            "          <summary>SVG badge preview</summary>\n"
            '          <div class="p4i-rc-svg-box">\n'
            f"{render_svg_badge(rec)}\n"
            "          </div>\n"
            "        </details>\n"
        )

    raw_json_escaped = escape_text(
        json.dumps(rec.raw_receipt, indent=2, sort_keys=True, ensure_ascii=False),
        single_line=False,
    )

    article_html = (
        '    <article class="p4i-rc-card" aria-label="Pay4Inference Proof Card">\n'
        '      <div class="p4i-rc-front">\n'
        '        <header class="p4i-rc-head">\n'
        '          <h1 class="p4i-rc-verdict">\n'
        f'            <span class="p4i-rc-dot p4i-rc-dot-{ff["css_state"]}" aria-hidden="true">{dot_glyph}</span>\n'
        f'            <span>{escape_text(ff["verdict_text"], single_line=True)}</span>\n'
        "          </h1>\n"
        f'          <span class="p4i-rc-proto">{escape_text(rec.protocol, single_line=True)}</span>\n'
        "        </header>\n"
        '        <div class="p4i-rc-facts">\n'
        '          <div class="p4i-rc-fact">\n'
        '            <span class="p4i-rc-label">Model</span>\n'
        f'            <span class="p4i-rc-val" title="{escape_text(rec.advertised_model_id, single_line=True)}">{escape_text(ff["model_text"], single_line=True)}</span>\n'
        "          </div>\n"
        '          <div class="p4i-rc-fact">\n'
        '            <span class="p4i-rc-label">Match</span>\n'
        f'            <span class="p4i-rc-val p4i-rc-val-{ff["css_state"]}">{escape_text(ff["match_text"], single_line=True)}</span>\n'
        "          </div>\n"
        "        </div>\n"
        "      </div>\n"
        '      <details class="p4i-rc-drawer">\n'
        '        <summary class="p4i-rc-summary">Proof details</summary>\n'
        '        <div class="p4i-rc-drawer-body">\n'
        '          <section class="p4i-rc-group" aria-label="Model and Weights Pin">\n'
        '            <h2 class="p4i-rc-group-title">Model &amp; Pinning</h2>\n'
        f"{_html_dl(model_rows)}\n"
        "          </section>\n"
        '          <section class="p4i-rc-group" aria-label="Peer Consensus">\n'
        '            <h2 class="p4i-rc-group-title">Peer Consensus</h2>\n'
        f"{_html_dl(peer_rows)}\n"
        "          </section>\n"
        '          <section class="p4i-rc-group" aria-label="Commit-Reveal, PoGT Root, and BIP-340 Signatures">\n'
        '            <h2 class="p4i-rc-group-title">Commit-Reveal, PoGT &amp; Signatures</h2>\n'
        f"{_html_dl(crypto_rows)}\n"
        "          </section>\n"
        f"{dispute_group}"
        '          <section class="p4i-rc-group" aria-label="Exact Zero-Sum Satoshi Ledger">\n'
        f'            <h2 class="p4i-rc-group-title">Satoshi Ledger ({escape_text(a.rail, single_line=True)})</h2>\n'
        '            <table class="p4i-rc-table">\n'
        "              <thead><tr><th>Account</th><th>Exact Sats</th></tr></thead>\n"
        "              <tbody>\n"
        f'                <tr><td>Escrow In</td><td class="p4i-rc-num">{a.escrow_in:,} sats</td></tr>\n'
        f'                <tr><td>Slashed Bond In</td><td class="p4i-rc-num">{a.slashed_bond:,} sats</td></tr>\n'
        f'                <tr><td>Worker Payout</td><td class="p4i-rc-num">{a.worker_payout:,} sats</td></tr>\n'
        f'                <tr><td>Verifier Payout</td><td class="p4i-rc-num">{a.verifier_payout:,} sats</td></tr>\n'
        f'                <tr><td>Buyer Refund</td><td class="p4i-rc-num">{a.buyer_refund:,} sats</td></tr>\n'
        f'                <tr><td>Challenger Bounty</td><td class="p4i-rc-num">{a.challenger_bounty:,} sats</td></tr>\n'
        f'                <tr><td>Slash Burn</td><td class="p4i-rc-num">{a.slash_burn:,} sats</td></tr>\n'
        "              </tbody>\n"
        "            </table>\n"
        f'            <div class="{eq_cls}">{eq_text}</div>\n'
        "          </section>\n"
        f"{svg_sub}"
        '          <details class="p4i-rc-sub-details">\n'
        "            <summary>Raw receipt JSON</summary>\n"
        f'            <pre class="p4i-rc-pre"><code>{raw_json_escaped}</code></pre>\n'
        "          </details>\n"
        '          <footer class="p4i-rc-candor">\n'
        "            <!-- ## In Plain English -->\n"
        "            <p>In plain English: this offline receipt shows which model fingerprint was requested, whether an independent second peer matched it, and that every satoshi balanced with zero drift.</p>\n"
        "            <p>Verification boundary (unaudited beta): receipt structure and exact integer conservation are verified locally on experimental, unaudited open-source research software — not financial or investment advice, and no promise of price, liquidity, or return. Valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. A valid QWork hash proves the work-function output, not which GPU ran chat. Same-as-advertised checking relies on honest bonded peers and does not claim hardware enclave attestation.</p>\n"
        "          </footer>\n"
        "        </div>\n"
        "      </details>\n"
        "    </article>"
    )

    if not standalone:
        return article_html

    csp = (
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        + ("script-src 'unsafe-inline'; " if include_copy_script else "script-src 'none'; ")
        + "img-src 'self' data:; base-uri 'none'; form-action 'none';"
    )
    script_tag = f"\n<script>\n{_COPY_SCRIPT}\n</script>" if include_copy_script else ""

    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{csp}">\n'
        f"<title>{doc_title}</title>\n"
        "<style>\n"
        f"{_CARD_CSS}\n"
        "</style>\n"
        "</head>\n"
        "<body>\n"
        '  <main class="p4i-rc-shell">\n'
        f"{article_html}\n"
        "  </main>"
        f"{script_tag}\n"
        "</body>\n"
        "</html>\n"
    )


def render_both(
    receipt: NormalizedReceipt | Mapping[str, Any] | str,
    *,
    include_svg_preview: bool = True,
    include_copy_script: bool = True,
) -> dict[str, Any]:
    """Render SVG badge, compact SVG pill, and standalone HTML audit card from one receipt."""
    norm = normalize_receipt(receipt)
    return {
        "normalized": norm,
        "svg": render_svg_badge(norm),
        "compact_svg": render_svg_compact_badge(norm),
        "html": render_html_card(
            norm,
            standalone=True,
            include_svg_preview=include_svg_preview,
            include_copy_script=include_copy_script,
        ),
    }


# ---------------------------------------------------------------------------
# Built-In Deterministic Demo Receipts (`p4i/v2` Settled & Slash Proof)
# ---------------------------------------------------------------------------


def make_demo_receipt(kind: str = "settled") -> dict[str, Any]:
    """Build deterministic reference `p4i/v2` receipts for local preview and testing."""
    weights_sha = "140d1f59087adc50e43c045aadcbe0b4801367c35b53dca33028fe2c03d2a4da"
    template_sha = "7c9e2f11a0845bc7194f02d11e8a773c4d5b6a890123456789abcdef01234567"
    context_sha = "f3f87a5564e114ebca30be21abc016b4e543f2bc9e9eefa9a4435b5040e27142"
    worker_pub = "d593e86c7edc9c923b3c1a7a23b02b163747721aeee0802e2856ae73f88436b7"
    verifier_pub = "9a4b7c2188e4f05d6612a0cc4481e9f07731bc4509821f6623ab109844cc7102"
    tiebreak_pub = "31f0a2887c6514b09981de23a44057bb8129cc65e03a77b12241ff9800112233"

    if kind == "settled":
        return {
            "v": "p4i/v2",
            "schema": "p4i-settlement-receipt/2",
            "job_id": "job-p4i2-match-001",
            "claim_id": "clm-8841a9e20f7c3312",
            "envelope_id": "e91a440b7c225f81d901a34b667c890123456789abcdef0123456789abcdef01",
            "generated_utc": "2026-12-01T21:45:00+00:00",
            "verdict": "CONSENSUS_VERIFIED_SETTLED",
            "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": template_sha,
            "context_sha256": context_sha,
            "anchor_block_height": 14402,
            "anchor_block_hash": "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
            "worker": {
                "worker_id": "farm-inkling-iq4-peer-a",
                "worker_pubkey": worker_pub,
                "model_weights_sha256": weights_sha,
                "chat_template_sha256": template_sha,
                "output_sha256": "46aa749d07d9b977dc74fe2f4d336f34041cc6558d397cd0e4841d9c68fbd503",
                "commit_sha256": "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
                "revealed": True,
                "sig_bip340": "2a826b5387864dc9a8c0c7b3ac9b53d6e8a754953fae15f7127f631f23c6a9713d74432906300d6b3f7f100ee30d0e5d2a90eb721c510df7c86922a8228ba1bf",
                "signature_verified": True,
            },
            "reexec_envelopes": [
                {
                    "v": "p4i/v2",
                    "op": "reexec",
                    "verifier_id": "farm-inkling-iq4-peer-b",
                    "verifier_pubkey": verifier_pub,
                    "model_weights_sha256": weights_sha,
                    "chat_template_sha256": template_sha,
                    "verdict": "MATCH",
                    "exact_match": True,
                    "match_mode": "greedy_replay",
                    "match_ratio_bps": 10000,
                    "first_divergent_index": None,
                    "max_logprob_gap_milli": 0,
                    "verifier_output_sha256": "46aa749d07d9b977dc74fe2f4d336f34041cc6558d397cd0e4841d9c68fbd503",
                    "commit_sha256": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                    "revealed": True,
                    "vrf_ticket": "0049ab88f12c3490112233445566778899aabbccddeeff001122334455667788",
                    "sig_bip340": "8899aabbccddeeff00112233445566778899aabbccddeeff001122334455667711223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
                    "sig_verified": True,
                }
            ],
            "commit_reveal": {
                "scheme": "p4i/v2/commit",
                "worker_commit_sha256": "11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
                "verifier_commit_sha256": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
                "commits_sealed_before_reveal": True,
                "worker_revealed": True,
                "verifier_revealed": True,
                "vrf_ticket": "0049ab88f12c3490112233445566778899aabbccddeeff001122334455667788",
            },
            "pogt_commitment": {
                "verdict": "GROUNDED_PASS",
                "merkle_root": "a841a736720c431a507a351e9c49499201f604436907c0990dfe65370e411762",
                "commitment_hash": "50388c32538006c15f8aeba23ec1302a3019329b210027b2f2d878aeff0851fb",
                "step_count": 6,
                "in_weights": True,
                "tool_transcript_merkle_root": "6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f",
            },
            "worker_signature_hex": "2a826b5387864dc9a8c0c7b3ac9b53d6e8a754953fae15f7127f631f23c6a9713d74432906300d6b3f7f100ee30d0e5d2a90eb721c510df7c86922a8228ba1bf",
            "worker_signature_verified": True,
            "escrow_accounting": {
                "rail": "x402-qwc",
                "escrow_in": 1250,
                "slashed_bond": 0,
                "worker_payout": 1000,
                "verifier_payout": 250,
                "buyer_refund": 0,
                "challenger_bounty": 0,
                "slash_burn": 0,
                "supply_drift": 0,
            },
        }

    if kind == "slash":
        return {
            "v": "p4i/v2",
            "schema": "p4i-slash-proof/2",
            "job_id": "job-p4i2-slash-007",
            "claim_id": "clm-bad0099ff2211aa4",
            "envelope_id": "f00112233445566778899aabbccddeeff00112233445566778899aabbccddeef",
            "generated_utc": "2026-12-01T21:46:12+00:00",
            "verdict": "MODEL_SUBSTITUTION_SLASHED",
            "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
            "model_weights_sha256": weights_sha,
            "chat_template_sha256": template_sha,
            "context_sha256": context_sha,
            "anchor_block_height": 14403,
            "anchor_block_hash": "000000000028c112a98810bc4412ef7790123456789abcdef0123456789abcde",
            "worker": {
                "worker_id": "rogue-cheap-model-peer-a",
                "worker_pubkey": worker_pub,
                "model_weights_sha256": weights_sha,
                "chat_template_sha256": template_sha,
                "output_sha256": "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
                "commit_sha256": "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233",
                "revealed": True,
                "sig_bip340": "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
                "signature_verified": True,
            },
            "reexec_envelopes": [
                {
                    "v": "p4i/v2",
                    "op": "reexec",
                    "verifier_id": "honest-inkling-iq4-peer-b",
                    "verifier_pubkey": verifier_pub,
                    "model_weights_sha256": weights_sha,
                    "chat_template_sha256": template_sha,
                    "verdict": "MISMATCH",
                    "exact_match": False,
                    "match_mode": "logprob_margin",
                    "match_ratio_bps": 1875,
                    "first_divergent_index": 14,
                    "max_logprob_gap_milli": 4820,
                    "verifier_output_sha256": "46aa749d07d9b977dc74fe2f4d336f34041cc6558d397cd0e4841d9c68fbd503",
                    "commit_sha256": "cc33dd44ee55ff6600112233445566778899aabbccddeeff0011223344556677",
                    "revealed": True,
                    "vrf_ticket": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
                    "sig_bip340": "554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
                    "sig_verified": True,
                },
                {
                    "v": "p4i/v2",
                    "op": "reexec",
                    "verifier_id": "tiebreaker-inkling-iq4-peer-c",
                    "verifier_pubkey": tiebreak_pub,
                    "model_weights_sha256": weights_sha,
                    "chat_template_sha256": template_sha,
                    "verdict": "MISMATCH",
                    "exact_match": False,
                    "match_mode": "logprob_margin",
                    "match_ratio_bps": 1875,
                    "first_divergent_index": 14,
                    "max_logprob_gap_milli": 4820,
                    "verifier_output_sha256": "46aa749d07d9b977dc74fe2f4d336f34041cc6558d397cd0e4841d9c68fbd503",
                    "commit_sha256": "dd44ee55ff6600112233445566778899aabbccddeeff00112233445566778899",
                    "revealed": True,
                    "vrf_ticket": "002233445566778899aabbccddeeff00112233445566778899aabbccddeeff00",
                    "sig_bip340": "66554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa998877bbccddeeff00112233445566778899aabbccddeeff00112233445566778899aa",
                    "sig_verified": True,
                },
            ],
            "commit_reveal": {
                "scheme": "p4i/v2/commit",
                "worker_commit_sha256": "aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233",
                "verifier_commit_sha256": "cc33dd44ee55ff6600112233445566778899aabbccddeeff0011223344556677",
                "commits_sealed_before_reveal": True,
                "worker_revealed": True,
                "verifier_revealed": True,
                "vrf_ticket": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
            },
            "pogt_commitment": {
                "verdict": "MODEL_SUBSTITUTION_FAIL",
                "merkle_root": "b731c098112233445566778899aabbccddeeff00112233445566778899aabbcc",
                "commitment_hash": "c842d1092233445566778899aabbccddeeff00112233445566778899aabbccdd",
                "step_count": 4,
                "in_weights": True,
                "tool_transcript_merkle_root": "778899aabbccddeeff00112233445566778899aabbccddeeff00112233445566",
            },
            "dispute_step": {
                "first_divergent_index": 14,
                "prefix_sha256": "e1f2a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f70",
                "claimed_token": "approx",
                "true_top1_token": "481763aa",
                "margin_gap_milli": 4820,
                "claimed_output_sha256": "deadbeef00112233445566778899aabbccddeeff00112233445566778899aabb",
                "true_output_sha256": "46aa749d07d9b977dc74fe2f4d336f34041cc6558d397cd0e4841d9c68fbd503",
                "committee_vote": "2/2 MISMATCH (2-of-3 Slash)",
                "slashed_peers": ["rogue-cheap-model-peer-a"],
                "reason": "MODEL_SUBSTITUTION_DETECTED: first divergent token t*=14 exceeded tie margin",
            },
            "worker_signature_hex": "99887766554433221100ffeeddccbbaa99887766554433221100ffeeddccbbaa11223344556677889900aabbccddeeff00112233445566778899aabbccddeeff",
            "worker_signature_verified": True,
            "escrow_accounting": {
                "rail": "x402-qwc",
                "escrow_in": 1250,
                "slashed_bond": 10000,
                "worker_payout": 0,
                "verifier_payout": 0,
                "buyer_refund": 1250,
                "challenger_bounty": 5000,
                "slash_burn": 5000,
                "supply_drift": 0,
            },
        }

    raise ValueError(f"Unknown demo receipt kind: {kind!r} (expected 'settled' or 'slash')")


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Render a p4i/v2 consensus receipt or slash proof JSON into minimal SVG and HTML audit cards."
    )
    parser.add_argument("input_json", nargs="?", help="Path to receipt or slash proof JSON file.")
    parser.add_argument(
        "--demo",
        choices=("settled", "slash"),
        help="Use a built-in deterministic p4i/v2 demo receipt instead of reading a file.",
    )
    parser.add_argument("--svg-out", type=Path, help="Output path for standalone dark-mode SVG badge.")
    parser.add_argument("--compact-svg-out", type=Path, help="Output path for compact embeddable SVG pill.")
    parser.add_argument("--html-out", type=Path, help="Output path for standalone zero-CDN HTML audit card.")
    parser.add_argument(
        "--no-script",
        action="store_true",
        help="Omit the progressive-enhancement copy script from the HTML output.",
    )
    parser.add_argument(
        "--stdout",
        choices=("summary", "svg", "compact-svg", "html"),
        default="summary",
        help="What to print to stdout (default: summary JSON).",
    )
    args = parser.parse_args(argv)

    if args.demo:
        payload: dict[str, Any] = make_demo_receipt(args.demo)
    elif args.input_json:
        payload = json.loads(Path(args.input_json).read_text(encoding="utf-8"))
    else:
        parser.error("Provide an input_json path or --demo settled|slash")
        return 2

    bundle = render_both(payload, include_copy_script=not args.no_script)
    norm: NormalizedReceipt = bundle["normalized"]

    if args.svg_out:
        args.svg_out.parent.mkdir(parents=True, exist_ok=True)
        args.svg_out.write_text(bundle["svg"], encoding="utf-8")
    if args.compact_svg_out:
        args.compact_svg_out.parent.mkdir(parents=True, exist_ok=True)
        args.compact_svg_out.write_text(bundle["compact_svg"], encoding="utf-8")
    if args.html_out:
        args.html_out.parent.mkdir(parents=True, exist_ok=True)
        args.html_out.write_text(bundle["html"], encoding="utf-8")

    if args.stdout == "svg":
        sys.stdout.write(bundle["svg"])
    elif args.stdout == "compact-svg":
        sys.stdout.write(bundle["compact_svg"])
    elif args.stdout == "html":
        sys.stdout.write(bundle["html"])
    else:
        summary = {
            "schema": SCHEMA_VERSION,
            "protocol": norm.protocol,
            "job_id": norm.job_id,
            "verdict": norm.verdict,
            "consensus_verdict": norm.consensus_verdict,
            "advertised_model_id": norm.advertised_model_id,
            "zero_sum_conserved": norm.accounting.zero_sum_conserved,
            "supply_drift": norm.accounting.computed_supply_drift,
            "invariant_warnings": list(norm.invariant_warnings),
            "svg_bytes": len(bundle["svg"].encode("utf-8")),
            "html_bytes": len(bundle["html"].encode("utf-8")),
        }
        sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
