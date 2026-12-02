#!/usr/bin/env python3
"""Standalone Zero-CDN Embeddable PoGT & Same-As-Advertised Consensus Proof Card Generator.

Pure Python 3 standard library module and CLI that renders any `p4i/v2` (or
`p4i/v1` / `pay4vwork/1.0`) settlement receipt or model-substitution slash proof
JSON into:

  1. A crisp dark-mode standalone SVG badge (`<svg>`) with zero external assets
     and strict XML 1.0 / `html.escape` XSS neutralization.
  2. A self-contained, zero-CDN HTML5 audit card with strict CSP, WCAG AA dark
     theme, responsive layout, expandable JSON/SVG drawers, and zero unsafe DOM
     HTML injection sinks.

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

# WCAG AA (>= 6.38:1 verified) dark-mode palette aligned with pay4inference_dash.html
THEME_PALETTE: dict[str, str] = {
    "bg": "#07090F",
    "surface": "#0E1320",
    "panel": "#131B2E",
    "panel_alt": "#0A0F1C",
    "border": "#243049",
    "border_strong": "#334155",
    "text": "#F1F5F9",
    "text_2": "#CBD5E1",
    "muted": "#94A3B8",
    "emerald": "#34D399",
    "emerald_bg": "#063B2C",
    "emerald_bd": "#10B981",
    "rose": "#FB7185",
    "rose_fg_pill": "#FDA4AF",
    "rose_bg": "#4C0519",
    "rose_panel": "#250D17",
    "rose_bd": "#F43F5E",
    "amber": "#FBBF24",
    "amber_fg_pill": "#FCD34D",
    "amber_bg": "#422006",
    "amber_bd": "#F59E0B",
    "cyan": "#38BDF8",
    "cyan_bg": "#082F49",
    "cyan_bd": "#0EA5E9",
    "violet": "#C4B5FD",
    "violet_bg": "#2E1065",
    "violet_bd": "#8B5CF6",
}

# XML 1.0 forbids C0 controls other than TAB (0x09), LF (0x0A), CR (0x0D), plus DEL and surrogates.
_XML_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_MULTISPACE_RE = re.compile(r"[\r\n\t]+")


# ---------------------------------------------------------------------------
# Strict Escaping, Sanitization & Exact-Integer Formatters
# ---------------------------------------------------------------------------


def sanitize_control_chars(value: Any, *, single_line: bool = False) -> str:
    """Convert any value to a safe UTF-8 string free of illegal XML 1.0 control bytes."""
    if value is None:
        return ""
    text = str(value)
    text = _XML_ILLEGAL_RE.sub("", text)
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


def truncate_hash(value: str, head: int = 12, tail: int = 10) -> str:
    """Format long hex hashes cleanly as `<head>...<tail>` while keeping short strings intact."""
    clean = sanitize_control_chars(value, single_line=True)
    if not clean:
        return "n/a"
    if len(clean) <= head + tail + 3:
        return clean
    return f"{clean[:head]}...{clean[-tail:]}"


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
    """Format exact integer basis points (0..10000) as a percentage with zero floats."""
    if bps is None:
        return "n/a"
    sign = "-" if bps < 0 else ""
    mag = abs(bps)
    return f"{sign}{mag // 100}.{mag % 100:02d}%"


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

    # Support wrapper receipts (e.g. live receipt bundles) when top-level lacks job_id/verdict
    if "job_id" not in root and "verdict" not in root:
        for wrapper_key in ("receipt", "settlement", "slash_proof", "x402_qwork_live_proof"):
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

    # Fallback worker info from worker_evaluations / registered_workers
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

    # Commit-Reveal summary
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

    # Worker Peer A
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
    worker_weights_match = (
        (worker_weights == model_weights_sha256)
        if (worker_weights and model_weights_sha256)
        else None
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
        weights_match_advertised=worker_weights_match,
    )

    # Helper to build verifier peer records
    def _build_verifier(src: dict[str, Any], default_role: str, default_id: str, fallback_commit: str = "") -> PeerSummary:
        v_id = _first_str(
            src.get("verifier_id"),
            src.get("peer_id"),
            src.get("worker_id"),
            default=default_id,
        )
        v_pub = _first_str(
            src.get("verifier_pubkey"),
            src.get("pubkey_hex"),
            src.get("pubkey"),
            default="",
        ).lower()
        v_weights = _first_str(
            src.get("model_weights_sha256"),
            src.get("weights_sha256"),
            default="",
        ).lower()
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
        distinct = (v_pub != worker_pub) if (v_pub and worker_pub) else None
        w_match = (v_weights == model_weights_sha256) if (v_weights and model_weights_sha256) else None
        return PeerSummary(
            role=default_role,
            peer_id=v_id,
            pubkey=v_pub,
            model_weights_sha256=v_weights,
            chat_template_sha256=v_tpl,
            output_sha256=v_out,
            commit_sha256=v_commit,
            revealed=_optional_bool(_first_non_none(src.get("revealed"), src.get("reveal_verified"), commit_reveal.verifier_revealed if fallback_commit else None)),
            sig_bip340=v_sig,
            sig_verified=v_sig_ok,
            verdict=raw_v_verdict,
            match_mode=v_mode,
            match_ratio_bps=v_bps,
            first_divergent_index=v_div,
            max_logprob_gap_milli=v_gap,
            vrf_ticket=v_ticket,
            distinct_from_worker=distinct,
            weights_match_advertised=w_match,
        )

    verifier_peer = _build_verifier(primary_reexec, "Verifier Peer B", "verifier-peer-b", fallback_commit=verifier_commit)
    extra_verifiers: list[PeerSummary] = []
    for idx, extra_src in enumerate(reexec_list[1:], start=1):
        role_label = "Tie-Breaker Peer C" if idx == 1 else f"Committee Peer {idx + 2}"
        extra_verifiers.append(_build_verifier(extra_src, role_label, f"verifier-peer-{idx + 2}"))

    # PoGT summary
    pogt_root = _first_str(
        raw.get("pogt_root"),
        pogt_obj.get("merkle_root"),
        claim_env.get("pogt_root"),
        first_eval.get("pogt_root"),
        default="",
    ).lower()
    pogt_commit = _first_str(
        pogt_obj.get("commitment_hash"),
        raw.get("pogt_commitment_hash"),
        default="",
    ).lower()
    pogt_verdict = _first_str(
        pogt_obj.get("verdict"),
        raw.get("pogt_verdict"),
        first_eval.get("auditor_verdict"),
        default="RECORDED" if pogt_root else "UNSPECIFIED",
    )
    pogt_steps = _optional_exact_int(
        _first_non_none(pogt_obj.get("step_count"), raw.get("pogt_step_count")),
        "pogt_step_count",
    )
    pogt_op_ret = _first_str(pogt_obj.get("op_return_hex"), raw.get("pogt_op_return_hex"), default="").lower()
    pogt_in_weights = _optional_bool(
        _first_non_none(
            raw.get("pogt_proof_verified_in_weights"),
            pogt_obj.get("in_weights"),
            pogt_obj.get("verified_in_weights"),
        )
    )
    tool_root = _first_str(
        raw.get("tool_transcript_merkle_root"),
        pogt_obj.get("tool_transcript_merkle_root"),
        claim_env.get("tool_transcript_merkle_root"),
        default="",
    ).lower()
    pogt = PogtSummary(
        merkle_root=pogt_root,
        commitment_hash=pogt_commit,
        verdict=pogt_verdict,
        step_count=pogt_steps,
        op_return_hex=pogt_op_ret,
        verified_in_weights=pogt_in_weights,
        tool_transcript_merkle_root=tool_root,
    )

    # Dispute / Slash Proof summary
    dispute_present = bool(dispute_obj)
    slashed_peers_raw = dispute_obj.get("slashed_peers") or raw.get("slashed_peers") or []
    slashed_peers = tuple(
        sanitize_control_chars(p, single_line=True)
        for p in (slashed_peers_raw if isinstance(slashed_peers_raw, (list, tuple)) else [slashed_peers_raw])
        if sanitize_control_chars(p, single_line=True)
    )
    first_div = _optional_exact_int(
        _first_non_none(
            dispute_obj.get("first_divergent_index"),
            verifier_peer.first_divergent_index,
            reexec.get("first_divergent_index"),
        ),
        "first_divergent_index",
    )
    margin_gap = _optional_exact_int(
        _first_non_none(
            dispute_obj.get("margin_gap_milli"),
            dispute_obj.get("margin_gap_mn"),
            verifier_peer.max_logprob_gap_milli,
        ),
        "margin_gap_milli",
    )
    dispute = DisputeSummary(
        present=dispute_present,
        first_divergent_index=first_div,
        prefix_sha256=_first_str(dispute_obj.get("prefix_sha256"), default="").lower(),
        claimed_token=_first_str(dispute_obj.get("claimed_token"), default=""),
        true_top1_token=_first_str(
            dispute_obj.get("true_top1_token"),
            dispute_obj.get("challenger_token"),
            dispute_obj.get("verifier_token"),
            default="",
        ),
        margin_gap_milli=margin_gap,
        claimed_output_sha256=_first_str(dispute_obj.get("claimed_output_sha256"), worker_out_sha, default="").lower(),
        true_output_sha256=_first_str(
            dispute_obj.get("true_output_sha256"),
            dispute_obj.get("verifier_output_sha256"),
            verifier_peer.output_sha256,
            default="",
        ).lower(),
        committee_vote=_first_str(
            dispute_obj.get("committee_vote"),
            dispute_obj.get("tiebreaker_verdict"),
            default="",
        ),
        slashed_peers=slashed_peers,
        reason=_first_str(
            dispute_obj.get("reason"),
            dispute_obj.get("code"),
            raw.get("slash_reason"),
            default="",
        ),
    )

    # Exact Integer Zero-Sum Satoshi Accounting (ZERO FLOATS)
    rail = _first_str(
        acct_obj.get("rail"),
        payment_obj.get("rail"),
        raw.get("rail"),
        default="x402-qwc",
    )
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
    # Only add colluder_bond if caller supplied separate worker_bond_slashed + colluder_bond_slashed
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

    if slashed_bond > 0:
        lhs = f"{escrow_in} + {slashed_bond}"
    else:
        lhs = f"{escrow_in}"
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

    # Verdict classification & invariant checks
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
        warnings.append(
            f"SUPPLY_DRIFT_NONZERO (computed={computed_drift}, reported={reported_drift})"
        )
    if verifier_peer.distinct_from_worker is False:
        warnings.append("SELF_VERIFICATION_VIOLATION (verifier_pubkey == worker_pubkey)")
    if verifier_peer.weights_match_advertised is False:
        warnings.append("VERIFIER_WEIGHTS_MISMATCH (verifier model_weights_sha256 != advertised)")
    for extra in extra_verifiers:
        if extra.distinct_from_worker is False:
            warnings.append(f"SELF_VERIFICATION_VIOLATION ({extra.peer_id})")
        if extra.weights_match_advertised is False:
            warnings.append(f"VERIFIER_WEIGHTS_MISMATCH ({extra.peer_id})")

    # Never display clean green verified status if a hard accounting or independence invariant broke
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
# Status Styling Helpers
# ---------------------------------------------------------------------------


def _status_theme(rec: NormalizedReceipt) -> dict[str, str]:
    p = THEME_PALETTE
    if rec.status_kind == "verified":
        return {
            "accent": p["emerald"],
            "accent_2": p["cyan"],
            "pill_fg": p["emerald"],
            "pill_bg": p["emerald_bg"],
            "pill_bd": p["emerald_bd"],
            "label": f"VERIFIED · {rec.consensus_verdict}",
            "css_class": "p4i-rc-pill-emerald",
        }
    if rec.status_kind == "slashed":
        return {
            "accent": p["rose"],
            "accent_2": p["amber"],
            "pill_fg": p["rose_fg_pill"],
            "pill_bg": p["rose_bg"],
            "pill_bd": p["rose_bd"],
            "label": f"SLASHED · {rec.consensus_verdict}",
            "css_class": "p4i-rc-pill-rose",
        }
    if rec.status_kind == "alert":
        return {
            "accent": p["rose"],
            "accent_2": p["amber"],
            "pill_fg": p["rose_fg_pill"],
            "pill_bg": p["rose_bg"],
            "pill_bd": p["rose_bd"],
            "label": "INTEGRITY ALERT",
            "css_class": "p4i-rc-pill-rose",
        }
    return {
        "accent": p["amber"],
        "accent_2": p["violet"],
        "pill_fg": p["amber_fg_pill"],
        "pill_bg": p["amber_bg"],
        "pill_bd": p["amber_bd"],
        "label": f"PENDING · {rec.consensus_verdict}",
        "css_class": "p4i-rc-pill-amber",
    }


def _verdict_colors(verdict: str) -> tuple[str, str, str]:
    p = THEME_PALETTE
    if verdict == "MATCH":
        return p["emerald"], p["emerald_bg"], p["emerald_bd"]
    if verdict == "MISMATCH":
        return p["rose_fg_pill"], p["rose_bg"], p["rose_bd"]
    return p["amber_fg_pill"], p["amber_bg"], p["amber_bd"]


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
    """Render any `p4i/v2` receipt or slash proof into a crisp standalone dark-mode `<svg>` badge.

    Zero external URLs, zero `<script>`, zero `<foreignObject>`, strict XML 1.0 + `html.escape`.
    """
    rec = normalize_receipt(receipt)
    p = THEME_PALETTE
    st = _status_theme(rec)
    v_fg, v_bg, v_bd = _verdict_colors(rec.consensus_verdict)

    show_dispute = rec.dispute.present or rec.status_kind in ("slashed", "alert") or bool(rec.invariant_warnings)
    dy = 86 if show_dispute else 0
    y3 = 330 + dy
    y4 = y3 + 98
    total_h = y4 + 132
    total_w = 920

    sans = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

    svg_title = escape_text(
        title or f"Pay4Inference {rec.protocol} Proof Card - {rec.job_id} - {rec.verdict}",
        single_line=True,
    )
    svg_desc = escape_text(
        f"Model {rec.advertised_model_id} (weights {rec.model_weights_sha256 or 'n/a'}); "
        f"Worker {rec.worker.peer_id} vs Verifier {rec.verifier.peer_id} ({rec.consensus_verdict}); "
        f"PoGT {rec.pogt.merkle_root or 'n/a'}; supply_drift={rec.accounting.computed_supply_drift}.",
        single_line=True,
    )

    # Prepared safely escaped strings
    proto_esc = escape_text(clip_text(rec.protocol, 14), single_line=True)
    rail_esc = escape_text(clip_text(rec.accounting.rail, 16), single_line=True)
    job_esc = escape_text(clip_text(rec.job_id, 38), single_line=True)
    status_esc = escape_text(clip_text(st["label"], 28), single_line=True)
    model_esc = escape_text(clip_text(rec.advertised_model_id, 44), single_line=True)
    model_full_esc = escape_text(rec.advertised_model_id, single_line=True)
    weights_short_esc = escape_text(truncate_hash(rec.model_weights_sha256, 16, 12), single_line=True)
    weights_full_esc = escape_text(rec.model_weights_sha256 or "n/a", single_line=True)
    tpl_short_esc = escape_text(truncate_hash(rec.chat_template_sha256, 14, 10), single_line=True)
    ctx_short_esc = escape_text(truncate_hash(rec.context_sha256, 14, 10), single_line=True)

    # Peer A fields
    wa_id_esc = escape_text(clip_text(rec.worker.peer_id, 32), single_line=True)
    wa_pub_esc = escape_text(truncate_hash(rec.worker.pubkey, 12, 10), single_line=True)
    wa_com_esc = escape_text(truncate_hash(rec.commit_reveal.worker_commit_sha256, 12, 10), single_line=True)
    wa_out_esc = escape_text(truncate_hash(rec.worker.output_sha256, 12, 10), single_line=True)
    wa_w_esc = escape_text(truncate_hash(rec.worker.model_weights_sha256, 12, 10), single_line=True)
    wa_rev_label = (
        "Reveal Verified"
        if rec.commit_reveal.worker_revealed is True
        else ("Unrevealed" if rec.commit_reveal.worker_revealed is False else "Claim Recorded")
    )

    # Peer B fields
    vb_id_esc = escape_text(clip_text(rec.verifier.peer_id, 30), single_line=True)
    vb_pub_esc = escape_text(truncate_hash(rec.verifier.pubkey, 10, 8), single_line=True)
    vb_distinct_tag = (
        "B!=A OK"
        if rec.verifier.distinct_from_worker is True
        else ("SELF-VERIFY FAIL" if rec.verifier.distinct_from_worker is False else "ID N/A")
    )
    vb_com_esc = escape_text(truncate_hash(rec.commit_reveal.verifier_commit_sha256, 12, 10), single_line=True)
    vb_out_esc = escape_text(truncate_hash(rec.verifier.output_sha256, 12, 10), single_line=True)
    vb_verdict_esc = escape_text(rec.consensus_verdict, single_line=True)
    vb_match_str = escape_text(
        f"{format_bps(rec.verifier.match_ratio_bps)} · {clip_text(rec.verifier.match_mode or 'reexec', 18)}",
        single_line=True,
    )
    vb_w_tag = (
        "Same Weights OK"
        if rec.verifier.weights_match_advertised is True
        else ("WEIGHTS MISMATCH" if rec.verifier.weights_match_advertised is False else "Weights Pin N/A")
    )
    committee_note = (
        f"+{len(rec.extra_verifiers)} tie-break"
        if rec.extra_verifiers
        else (f"VRF {truncate_hash(rec.commit_reveal.vrf_ticket, 6, 4)}" if rec.commit_reveal.vrf_ticket else "Independent Peer")
    )
    vb_check_esc = escape_text(f"{vb_w_tag} · {committee_note}", single_line=True)

    # PoGT & BIP-340 fields
    pogt_root_esc = escape_text(truncate_hash(rec.pogt.merkle_root, 14, 12), single_line=True)
    pogt_root_full_esc = escape_text(rec.pogt.merkle_root or "n/a", single_line=True)
    pogt_verdict_esc = escape_text(clip_text(rec.pogt.verdict, 18), single_line=True)
    pogt_steps_str = f"{rec.pogt.step_count} steps" if rec.pogt.step_count is not None else "steps n/a"
    pogt_commit_esc = escape_text(
        f"{truncate_hash(rec.pogt.commitment_hash, 10, 8)} ({pogt_steps_str})",
        single_line=True,
    )
    pogt_tool_esc = escape_text(truncate_hash(rec.pogt.tool_transcript_merkle_root, 12, 10), single_line=True)
    pogt_pill_fg = p["emerald"] if "PASS" in rec.pogt.verdict.upper() else p["amber_fg_pill"]
    pogt_pill_bg = p["emerald_bg"] if "PASS" in rec.pogt.verdict.upper() else p["amber_bg"]
    pogt_pill_bd = p["emerald_bd"] if "PASS" in rec.pogt.verdict.upper() else p["amber_bd"]

    sig_w_esc = escape_text(truncate_hash(rec.sig_bip340, 14, 12), single_line=True)
    sig_w_full_esc = escape_text(rec.sig_bip340 or "n/a", single_line=True)
    sig_v_esc = escape_text(truncate_hash(rec.verifier_sig_bip340, 14, 12), single_line=True)
    sig_badge_txt = (
        "BIP-340 VERIFIED"
        if rec.sig_verified is True
        else ("SIG FAILED" if rec.sig_verified is False else "BIP-340 ATTACHED")
    )
    sig_pill_fg = p["emerald"] if rec.sig_verified is True else (p["rose_fg_pill"] if rec.sig_verified is False else p["cyan"])
    sig_pill_bg = p["emerald_bg"] if rec.sig_verified is True else (p["rose_bg"] if rec.sig_verified is False else p["cyan_bg"])
    sig_pill_bd = p["emerald_bd"] if rec.sig_verified is True else (p["rose_bd"] if rec.sig_verified is False else p["cyan_bd"])
    cr_label_esc = escape_text(_commit_status_label(rec.commit_reveal), single_line=True)

    # Zero-sum accounting fields
    a = rec.accounting
    drift_ok = a.zero_sum_conserved
    drift_pill_txt = (
        f"supply_drift=0 · CONSERVED"
        if drift_ok
        else f"supply_drift={a.computed_supply_drift} · DRIFT ALERT"
    )
    drift_fg = p["emerald"] if drift_ok else p["rose_fg_pill"]
    drift_bg = p["emerald_bg"] if drift_ok else p["rose_bg"]
    drift_bd = p["emerald_bd"] if drift_ok else p["rose_bd"]
    acct_border = p["emerald_bd"] if drift_ok else p["rose_bd"]
    eq_esc = escape_text(
        f"IN ({a.total_in:,}) == OUT ({a.total_out:,})  |  {a.equation_str}  |  supply_drift={a.computed_supply_drift}",
        single_line=True,
    )

    footer_right_esc = escape_text(
        f"{rec.timestamp_display} · env {truncate_hash(rec.envelope_id or rec.job_id, 8, 6)}",
        single_line=True,
    )

    lines: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="{total_h}" '
        f'viewBox="0 0 {total_w} {total_h}" role="img" aria-label="{svg_title}">',
        f"  <title>{svg_title}</title>",
        f"  <desc>{svg_desc}</desc>",
        "  <defs>",
        '    <linearGradient id="p4i-top-accent" x1="0%" y1="0%" x2="100%" y2="0%">',
        f'      <stop offset="0%" stop-color="{st["accent"]}"/>',
        f'      <stop offset="100%" stop-color="{st["accent_2"]}"/>',
        "    </linearGradient>",
        '    <clipPath id="p4i-card-clip">',
        f'      <rect x="8" y="8" width="{total_w - 16}" height="{total_h - 16}" rx="16"/>',
        "    </clipPath>",
        "  </defs>",
        # Outer canvas & card surface
        f'  <rect x="0" y="0" width="{total_w}" height="{total_h}" fill="{p["bg"]}"/>',
        f'  <rect x="8" y="8" width="{total_w - 16}" height="{total_h - 16}" rx="16" fill="{p["surface"]}" stroke="{p["border_strong"]}" stroke-width="1.2"/>',
        f'  <rect x="8" y="8" width="{total_w - 16}" height="4" fill="url(#p4i-top-accent)" clip-path="url(#p4i-card-clip)"/>',
        # Header shield mark
        f'  <rect x="24" y="26" width="40" height="40" rx="10" fill="{st["pill_bg"]}" stroke="{st["pill_bd"]}" stroke-width="1.2"/>',
        f'  <path d="M44 33 L55 38 L55 47 C55 54 50 58 44 60 C38 58 33 54 33 47 L33 38 Z" fill="none" stroke="{st["accent"]}" stroke-width="2" stroke-linejoin="round"/>',
        (
            f'  <path d="M39 46 L43 50 L50 42" fill="none" stroke="{st["accent"]}" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>'
            if rec.status_kind == "verified"
            else (
                f'  <path d="M40 42 L48 50 M48 42 L40 50" fill="none" stroke="{st["accent"]}" stroke-width="2.2" stroke-linecap="round"/>'
                if rec.status_kind in ("slashed", "alert")
                else f'  <circle cx="44" cy="46" r="3" fill="{st["accent"]}"/>'
            )
        ),
        # Header title & protocol/rail pills
        f'  <text x="76" y="44" fill="{p["text"]}" font-family="{sans}" font-size="15" font-weight="700" letter-spacing="0.4">PAY4INFERENCE</text>',
        f'  <rect x="214" y="29" width="66" height="20" rx="10" fill="{p["cyan_bg"]}" stroke="{p["cyan_bd"]}" stroke-width="1"/>',
        f'  <text x="247" y="43" text-anchor="middle" fill="{p["cyan"]}" font-family="{mono}" font-size="10.5" font-weight="700">{proto_esc}</text>',
        f'  <rect x="288" y="29" width="96" height="20" rx="10" fill="{p["violet_bg"]}" stroke="{p["violet_bd"]}" stroke-width="1"/>',
        f'  <text x="336" y="43" text-anchor="middle" fill="{p["violet"]}" font-family="{mono}" font-size="10.5" font-weight="700">{rail_esc}</text>',
        f'  <text x="76" y="64" fill="{p["muted"]}" font-family="{mono}" font-size="11">Job: {job_esc} · PoGT &amp; Consensus Proof</text>',
        # Verdict pill (top right)
        f'  <rect x="616" y="27" width="280" height="38" rx="19" fill="{st["pill_bg"]}" stroke="{st["pill_bd"]}" stroke-width="1.2"/>',
        f'  <text x="756" y="51" text-anchor="middle" fill="{st["pill_fg"]}" font-family="{mono}" font-size="12" font-weight="700">{status_esc}</text>',
        f'  <line x1="24" y1="82" x2="896" y2="82" stroke="{p["border"]}" stroke-width="1"/>',
        # Section 1: Advertised Model & Weights Pin
        f'  <rect x="24" y="94" width="872" height="72" rx="10" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>',
        f'  <text x="38" y="114" fill="{p["muted"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">ADVERTISED MODEL &amp; WEIGHTS PIN</text>',
        f'  <rect x="708" y="101" width="174" height="19" rx="9" fill="{p["cyan_bg"]}" stroke="{p["cyan_bd"]}" stroke-width="0.9"/>',
        f'  <text x="795" y="114" text-anchor="middle" fill="{p["cyan"]}" font-family="{mono}" font-size="9.5" font-weight="700">SAME-AS-ADVERTISED PIN</text>',
        f'  <text x="38" y="137" fill="{p["text"]}" font-family="{sans}" font-size="14" font-weight="700"><title>{model_full_esc}</title>{model_esc}</text>',
        f'  <text x="430" y="137" fill="{p["muted"]}" font-family="{mono}" font-size="11">model_weights_sha256: <tspan fill="{p["cyan"]}"><title>{weights_full_esc}</title>{weights_short_esc}</tspan></text>',
        f'  <text x="38" y="156" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">chat_template_sha256: {tpl_short_esc}</text>',
        f'  <text x="430" y="156" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">context_sha256: {ctx_short_esc}</text>',
        # Section 2: Worker Peer A vs Independent Verifier Peer B
        f'  <rect x="24" y="178" width="424" height="140" rx="10" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>',
        f'  <text x="38" y="198" fill="{p["cyan"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">WORKER PEER A</text>',
        f'  <rect x="372" y="185" width="64" height="18" rx="9" fill="{p["cyan_bg"]}" stroke="{p["cyan_bd"]}" stroke-width="0.9"/>',
        f'  <text x="404" y="197" text-anchor="middle" fill="{p["cyan"]}" font-family="{mono}" font-size="9.5" font-weight="700">CLAIM</text>',
        f'  <text x="38" y="219" fill="{p["text"]}" font-family="{sans}" font-size="12.5" font-weight="700">{wa_id_esc}</text>',
        f'  <text x="38" y="238" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">Pubkey:  {wa_pub_esc}</text>',
        f'  <text x="38" y="256" fill="{p["violet"]}" font-family="{mono}" font-size="10.5">CommitA: {wa_com_esc}</text>',
        f'  <text x="38" y="274" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">OutputA: {wa_out_esc}</text>',
        f'  <text x="38" y="292" fill="{p["muted"]}" font-family="{mono}" font-size="10.5">Weights: {wa_w_esc}</text>',
        f'  <text x="38" y="309" fill="{p["muted"]}" font-family="{sans}" font-size="10">Commit-Reveal: {escape_text(wa_rev_label)}</text>',
        # Connector bridge
        f'  <line x1="448" y1="248" x2="472" y2="248" stroke="{v_bd}" stroke-width="2"/>',
        f'  <circle cx="460" cy="248" r="4" fill="{v_fg}"/>',
        # Verifier Peer B card
        f'  <rect x="472" y="178" width="424" height="140" rx="10" fill="{p["panel"]}" stroke="{v_bd}" stroke-width="1.2"/>',
        f'  <text x="486" y="198" fill="{v_fg}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">INDEPENDENT VERIFIER PEER B</text>',
        f'  <rect x="794" y="185" width="90" height="18" rx="9" fill="{v_bg}" stroke="{v_bd}" stroke-width="0.9"/>',
        f'  <text x="839" y="197" text-anchor="middle" fill="{v_fg}" font-family="{mono}" font-size="9.5" font-weight="700">{vb_verdict_esc}</text>',
        f'  <text x="486" y="219" fill="{p["text"]}" font-family="{sans}" font-size="12.5" font-weight="700">{vb_id_esc}</text>',
        f'  <text x="486" y="238" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">Pubkey:  {vb_pub_esc}  [{escape_text(vb_distinct_tag)}]</text>',
        f'  <text x="486" y="256" fill="{p["violet"]}" font-family="{mono}" font-size="10.5">CommitB: {vb_com_esc}</text>',
        f'  <text x="486" y="274" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">OutputB: {vb_out_esc}</text>',
        f'  <text x="486" y="292" fill="{v_fg}" font-family="{mono}" font-size="10.5">Replay:  {vb_match_str}</text>',
        f'  <text x="486" y="309" fill="{p["muted"]}" font-family="{sans}" font-size="10">{vb_check_esc}</text>',
    ]

    # Optional Dispute / Slash Proof / Invariant Alert Strip
    if show_dispute:
        d = rec.dispute
        t_star = str(d.first_divergent_index) if d.first_divergent_index is not None else "n/a"
        tok_claimed = escape_text(clip_text(d.claimed_token or "n/a", 20), single_line=True)
        tok_true = escape_text(clip_text(d.true_top1_token or "n/a", 20), single_line=True)
        gap_str = escape_text(format_milli_nats(d.margin_gap_milli), single_line=True)
        pref_str = escape_text(truncate_hash(d.prefix_sha256, 12, 10), single_line=True)
        vote_badge = escape_text(
            clip_text(d.committee_vote or ("INVARIANT ALERT" if rec.invariant_warnings else "SLASH PROOF"), 22),
            single_line=True,
        )
        reason_str = escape_text(
            clip_text(
                d.reason or ("; ".join(rec.invariant_warnings) if rec.invariant_warnings else "Model substitution mismatch"),
                56,
            ),
            single_line=True,
        )
        banner_heading = (
            "MODEL SUBSTITUTION FRAUD PROOF (p4i_dispute_step)"
            if (d.present or rec.status_kind == "slashed")
            else "CONSENSUS / ACCOUNTING INTEGRITY ALERT"
        )
        lines.extend(
            [
                f'  <rect x="24" y="330" width="872" height="74" rx="10" fill="{p["rose_panel"]}" stroke="{p["rose_bd"]}" stroke-width="1.2"/>',
                f'  <text x="38" y="350" fill="{p["rose_fg_pill"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">{banner_heading}</text>',
                f'  <rect x="716" y="337" width="166" height="19" rx="9" fill="{p["rose_bg"]}" stroke="{p["rose_bd"]}" stroke-width="0.9"/>',
                f'  <text x="799" y="350" text-anchor="middle" fill="{p["rose_fg_pill"]}" font-family="{mono}" font-size="9.5" font-weight="700">{vote_badge}</text>',
                f'  <text x="38" y="371" fill="{p["text"]}" font-family="{mono}" font-size="11">Divergent Token t*={escape_text(t_star)}  |  Claimed: &quot;{tok_claimed}&quot;  vs  True Top-1: &quot;{tok_true}&quot;  |  Gap: {gap_str}</text>',
                f'  <text x="38" y="391" fill="{p["rose_fg_pill"]}" font-family="{mono}" font-size="10.5">prefix_sha256: {pref_str}  |  {reason_str}</text>',
            ]
        )

    # Section 3: PoGT Merkle Root & BIP-340 Signature
    lines.extend(
        [
            f'  <rect x="24" y="{y3}" width="424" height="86" rx="10" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>',
            f'  <text x="38" y="{y3 + 20}" fill="{p["muted"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">PoGT MERKLE ROOT</text>',
            f'  <rect x="304" y="{y3 + 7}" width="132" height="19" rx="9" fill="{pogt_pill_bg}" stroke="{pogt_pill_bd}" stroke-width="0.9"/>',
            f'  <text x="370" y="{y3 + 20}" text-anchor="middle" fill="{pogt_pill_fg}" font-family="{mono}" font-size="9.5" font-weight="700">{pogt_verdict_esc}</text>',
            f'  <text x="38" y="{y3 + 42}" fill="{p["cyan"]}" font-family="{mono}" font-size="11.5"><title>{pogt_root_full_esc}</title>Root:   {pogt_root_esc}</text>',
            f'  <text x="38" y="{y3 + 60}" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">Commit: {pogt_commit_esc}</text>',
            f'  <text x="38" y="{y3 + 76}" fill="{p["muted"]}" font-family="{mono}" font-size="10">Tools:  {pogt_tool_esc}</text>',
            f'  <rect x="472" y="{y3}" width="424" height="86" rx="10" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="1"/>',
            f'  <text x="486" y="{y3 + 20}" fill="{p["muted"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">BIP-340 SCHNORR SIGNATURE</text>',
            f'  <rect x="752" y="{y3 + 7}" width="132" height="19" rx="9" fill="{sig_pill_bg}" stroke="{sig_pill_bd}" stroke-width="0.9"/>',
            f'  <text x="818" y="{y3 + 20}" text-anchor="middle" fill="{sig_pill_fg}" font-family="{mono}" font-size="9.5" font-weight="700">{escape_text(sig_badge_txt)}</text>',
            f'  <text x="486" y="{y3 + 42}" fill="{p["violet"]}" font-family="{mono}" font-size="11.5"><title>{sig_w_full_esc}</title>Worker:   {sig_w_esc}</text>',
            f'  <text x="486" y="{y3 + 60}" fill="{p["text_2"]}" font-family="{mono}" font-size="10.5">Verifier: {sig_v_esc}</text>',
            f'  <text x="486" y="{y3 + 76}" fill="{p["muted"]}" font-family="{sans}" font-size="10">Commit-Reveal: {cr_label_esc}</text>',
        ]
    )

    # Section 4: Exact Zero-Sum Satoshi Breakdown
    cols = [
        ("ESCROW IN", f"{a.escrow_in:,} sats", p["text"]),
        ("SLASHED BOND", f"{a.slashed_bond:,} sats", p["rose_fg_pill"] if a.slashed_bond > 0 else p["muted"]),
        ("WORKER PAYOUT", f"{a.worker_payout:,} sats", p["emerald"] if a.worker_payout > 0 else p["muted"]),
        ("VERIFIER PAYOUT", f"{a.verifier_payout:,} sats", p["cyan"] if a.verifier_payout > 0 else p["muted"]),
        ("BUYER REFUND", f"{a.buyer_refund:,} sats", p["amber_fg_pill"] if a.buyer_refund > 0 else p["muted"]),
        (
            "BOUNTY / BURN",
            f"{a.challenger_bounty:,} / {a.slash_burn:,}",
            p["violet"] if (a.challenger_bounty > 0 or a.slash_burn > 0) else p["muted"],
        ),
    ]
    lines.extend(
        [
            f'  <rect x="24" y="{y4}" width="872" height="96" rx="10" fill="{p["panel"]}" stroke="{acct_border}" stroke-width="1.2"/>',
            f'  <text x="38" y="{y4 + 20}" fill="{p["muted"]}" font-family="{sans}" font-size="10" font-weight="700" letter-spacing="0.8">EXACT ZERO-SUM SATOSHI BREAKDOWN</text>',
            f'  <rect x="656" y="{y4 + 7}" width="226" height="19" rx="9" fill="{drift_bg}" stroke="{drift_bd}" stroke-width="0.9"/>',
            f'  <text x="769" y="{y4 + 20}" text-anchor="middle" fill="{drift_fg}" font-family="{mono}" font-size="9.5" font-weight="700">{escape_text(drift_pill_txt)}</text>',
        ]
    )
    for idx, (lbl, val, color) in enumerate(cols):
        cx = 38 + idx * 142
        lines.append(
            f'  <text x="{cx}" y="{y4 + 44}" fill="{p["muted"]}" font-family="{sans}" font-size="9.5" font-weight="700">{lbl}</text>'
        )
        lines.append(
            f'  <text x="{cx}" y="{y4 + 62}" fill="{color}" font-family="{mono}" font-size="12" font-weight="700">{escape_text(val)}</text>'
        )
    lines.extend(
        [
            f'  <line x1="38" y1="{y4 + 71}" x2="882" y2="{y4 + 71}" stroke="{p["border"]}" stroke-width="0.8"/>',
            f'  <text x="38" y="{y4 + 86}" fill="{drift_fg}" font-family="{mono}" font-size="10.5">{eq_esc}</text>',
            # Footer
            f'  <text x="24" y="{y4 + 114}" fill="{p["muted"]}" font-family="{sans}" font-size="10">p4i-receipt-card · standalone zero-CDN proof badge · experimental unaudited research software</text>',
            f'  <text x="896" y="{y4 + 114}" text-anchor="end" fill="{p["muted"]}" font-family="{mono}" font-size="10">{footer_right_esc}</text>',
            "</svg>",
        ]
    )
    return "\n".join(lines)


def render_svg_compact_badge(receipt: NormalizedReceipt | Mapping[str, Any] | str) -> str:
    """Render a compact dark-mode shield pill `<svg>` for inline Markdown / chat embeds."""
    rec = normalize_receipt(receipt)
    p = THEME_PALETTE
    st = _status_theme(rec)
    sans = "-apple-system, BlinkMacSystemFont, Segoe UI, Roboto, Helvetica, Arial, sans-serif"
    mono = "ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace"

    model_short = escape_text(clip_text(rec.advertised_model_id, 24), single_line=True)
    proto_esc = escape_text(clip_text(rec.protocol, 10), single_line=True)
    verdict_esc = escape_text(rec.consensus_verdict, single_line=True)
    drift_esc = escape_text(f"drift={rec.accounting.computed_supply_drift}", single_line=True)
    title_esc = escape_text(
        f"{rec.protocol} | {rec.advertised_model_id} | {rec.consensus_verdict} | supply_drift={rec.accounting.computed_supply_drift}",
        single_line=True,
    )

    return "\n".join(
        [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="560" height="44" viewBox="0 0 560 44" role="img" aria-label="{title_esc}">',
            f"  <title>{title_esc}</title>",
            f'  <rect x="1" y="1" width="558" height="42" rx="10" fill="{p["surface"]}" stroke="{st["pill_bd"]}" stroke-width="1.2"/>',
            f'  <rect x="10" y="10" width="60" height="24" rx="6" fill="{p["cyan_bg"]}" stroke="{p["cyan_bd"]}" stroke-width="0.9"/>',
            f'  <text x="40" y="26" text-anchor="middle" fill="{p["cyan"]}" font-family="{mono}" font-size="11" font-weight="700">{proto_esc}</text>',
            f'  <text x="82" y="26" fill="{p["text"]}" font-family="{sans}" font-size="12" font-weight="700">{model_short}</text>',
            f'  <rect x="336" y="10" width="118" height="24" rx="12" fill="{st["pill_bg"]}" stroke="{st["pill_bd"]}" stroke-width="0.9"/>',
            f'  <text x="395" y="26" text-anchor="middle" fill="{st["pill_fg"]}" font-family="{mono}" font-size="11" font-weight="700">A&#8596;B {verdict_esc}</text>',
            f'  <rect x="462" y="10" width="88" height="24" rx="6" fill="{p["panel"]}" stroke="{p["border"]}" stroke-width="0.9"/>',
            f'  <text x="506" y="26" text-anchor="middle" fill="{p["text_2"]}" font-family="{mono}" font-size="11" font-weight="700">{drift_esc}</text>',
            "</svg>",
        ]
    )


# ---------------------------------------------------------------------------
# 2. Self-Contained Zero-CDN HTML5 Audit Card Renderer
# ---------------------------------------------------------------------------


_CARD_CSS = """
:root {
  --p4i-bg: #07090F;
  --p4i-surface: #0E1320;
  --p4i-panel: #131B2E;
  --p4i-panel-alt: #0A0F1C;
  --p4i-border: #243049;
  --p4i-border-strong: #334155;
  --p4i-text: #F1F5F9;
  --p4i-text-2: #CBD5E1;
  --p4i-muted: #94A3B8;
  --p4i-emerald: #34D399;
  --p4i-emerald-bg: #063B2C;
  --p4i-emerald-bd: #10B981;
  --p4i-rose: #FDA4AF;
  --p4i-rose-bg: #4C0519;
  --p4i-rose-panel: #250D17;
  --p4i-rose-bd: #F43F5E;
  --p4i-amber: #FCD34D;
  --p4i-amber-bg: #422006;
  --p4i-amber-bd: #F59E0B;
  --p4i-cyan: #38BDF8;
  --p4i-cyan-bg: #082F49;
  --p4i-cyan-bd: #0EA5E9;
  --p4i-violet: #C4B5FD;
  --p4i-violet-bg: #2E1065;
  --p4i-violet-bd: #8B5CF6;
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
  line-height: 1.55;
  -webkit-font-smoothing: antialiased;
}
.p4i-rc-shell {
  max-width: 980px;
  margin: 24px auto;
  padding: 0 16px 32px;
}
.p4i-rc-card {
  background: var(--p4i-surface);
  border: 1px solid var(--p4i-border-strong);
  border-radius: 16px;
  overflow: hidden;
  box-shadow: 0 18px 42px rgba(2, 6, 23, 0.55);
}
.p4i-rc-accent-verified { height: 4px; background: linear-gradient(90deg, #10B981, #38BDF8); }
.p4i-rc-accent-slashed,
.p4i-rc-accent-alert { height: 4px; background: linear-gradient(90deg, #F43F5E, #F59E0B); }
.p4i-rc-accent-pending { height: 4px; background: linear-gradient(90deg, #F59E0B, #8B5CF6); }
.p4i-rc-body { padding: 20px 22px 22px; display: grid; gap: 16px; }
.p4i-rc-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
  padding-bottom: 14px;
  border-bottom: 1px solid var(--p4i-border);
}
.p4i-rc-title-group { display: flex; flex-direction: column; gap: 4px; }
.p4i-rc-title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.p4i-rc-title { margin: 0; font-size: 1.15rem; font-weight: 700; letter-spacing: 0.01em; }
.p4i-rc-sub { margin: 0; font-size: 0.82rem; color: var(--p4i-muted); font-family: var(--p4i-mono); }
.p4i-rc-pill {
  display: inline-flex;
  align-items: center;
  gap: 6px;
  padding: 3px 10px;
  border-radius: 999px;
  font-family: var(--p4i-mono);
  font-size: 0.74rem;
  font-weight: 700;
  border: 1px solid var(--p4i-border);
  white-space: nowrap;
}
.p4i-rc-pill-lg { padding: 7px 14px; font-size: 0.82rem; }
.p4i-rc-pill-emerald { background: var(--p4i-emerald-bg); color: var(--p4i-emerald); border-color: var(--p4i-emerald-bd); }
.p4i-rc-pill-rose { background: var(--p4i-rose-bg); color: var(--p4i-rose); border-color: var(--p4i-rose-bd); }
.p4i-rc-pill-amber { background: var(--p4i-amber-bg); color: var(--p4i-amber); border-color: var(--p4i-amber-bd); }
.p4i-rc-pill-cyan { background: var(--p4i-cyan-bg); color: var(--p4i-cyan); border-color: var(--p4i-cyan-bd); }
.p4i-rc-pill-violet { background: var(--p4i-violet-bg); color: var(--p4i-violet); border-color: var(--p4i-violet-bd); }
.p4i-rc-panel {
  background: var(--p4i-panel);
  border: 1px solid var(--p4i-border);
  border-radius: 12px;
  padding: 14px 16px;
}
.p4i-rc-panel-danger {
  background: var(--p4i-rose-panel);
  border-color: var(--p4i-rose-bd);
}
.p4i-rc-panel-ok { border-color: var(--p4i-emerald-bd); }
.p4i-rc-panel-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  margin-bottom: 10px;
}
.p4i-rc-panel-label {
  margin: 0;
  font-size: 0.74rem;
  font-weight: 700;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--p4i-muted);
}
.p4i-rc-grid-2 { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 14px; }
.p4i-rc-dl { margin: 0; display: grid; gap: 7px; }
.p4i-rc-kv {
  display: grid;
  grid-template-columns: minmax(135px, 170px) minmax(0, 1fr);
  gap: 8px;
  align-items: baseline;
}
.p4i-rc-kv dt { color: var(--p4i-muted); font-size: 0.8rem; font-weight: 600; }
.p4i-rc-kv dd { margin: 0; color: var(--p4i-text); font-size: 0.82rem; word-break: break-all; }
.p4i-rc-mono { font-family: var(--p4i-mono); font-variant-numeric: tabular-nums; }
.p4i-rc-hash-row { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.p4i-rc-copy-btn {
  appearance: none;
  background: var(--p4i-panel-alt);
  color: var(--p4i-cyan);
  border: 1px solid var(--p4i-border-strong);
  border-radius: 6px;
  padding: 2px 8px;
  font-family: var(--p4i-mono);
  font-size: 0.72rem;
  font-weight: 700;
  cursor: pointer;
}
.p4i-rc-copy-btn:hover { background: var(--p4i-cyan-bg); border-color: var(--p4i-cyan-bd); }
.p4i-rc-copy-btn:focus-visible,
summary:focus-visible { outline: 2px solid var(--p4i-cyan); outline-offset: 2px; }
.p4i-rc-table-wrap { overflow-x: auto; }
.p4i-rc-table { width: 100%; border-collapse: collapse; font-size: 0.82rem; }
.p4i-rc-table th,
.p4i-rc-table td {
  text-align: left;
  padding: 8px 10px;
  border-bottom: 1px solid var(--p4i-border);
}
.p4i-rc-table th { color: var(--p4i-muted); font-size: 0.74rem; text-transform: uppercase; letter-spacing: 0.05em; }
.p4i-rc-table td.p4i-rc-num { text-align: right; font-family: var(--p4i-mono); font-weight: 700; }
.p4i-rc-eq {
  margin-top: 10px;
  padding: 9px 12px;
  border-radius: 8px;
  background: var(--p4i-panel-alt);
  border: 1px solid var(--p4i-border);
  font-family: var(--p4i-mono);
  font-size: 0.79rem;
  word-break: break-all;
}
.p4i-rc-eq-ok { color: var(--p4i-emerald); border-color: var(--p4i-emerald-bd); }
.p4i-rc-eq-bad { color: var(--p4i-rose); border-color: var(--p4i-rose-bd); }
.p4i-rc-details {
  background: var(--p4i-panel-alt);
  border: 1px solid var(--p4i-border);
  border-radius: 10px;
  padding: 10px 14px;
}
.p4i-rc-details summary {
  cursor: pointer;
  font-weight: 700;
  font-size: 0.82rem;
  color: var(--p4i-text-2);
}
.p4i-rc-pre {
  margin: 10px 0 0;
  padding: 12px;
  border-radius: 8px;
  background: var(--p4i-bg);
  border: 1px solid var(--p4i-border);
  color: var(--p4i-text-2);
  font-family: var(--p4i-mono);
  font-size: 0.76rem;
  overflow-x: auto;
  max-height: 360px;
}
.p4i-rc-svg-box { margin-top: 12px; overflow-x: auto; }
.p4i-rc-svg-box svg { max-width: 100%; height: auto; display: block; border-radius: 12px; }
.p4i-rc-footer {
  background: var(--p4i-panel-alt);
  border-top: 1px solid var(--p4i-border);
  padding: 14px 22px;
  font-size: 0.79rem;
  color: var(--p4i-text-2);
}
.p4i-rc-footer h2 {
  margin: 0 0 6px;
  font-size: 0.82rem;
  color: var(--p4i-text);
  letter-spacing: 0.02em;
}
.p4i-rc-footer p { margin: 4px 0; color: var(--p4i-muted); }
@media (max-width: 720px) {
  .p4i-rc-grid-2 { grid-template-columns: 1fr; }
  .p4i-rc-kv { grid-template-columns: 1fr; gap: 2px; }
  .p4i-rc-body { padding: 14px; }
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


def _html_hash_dd(raw_hash: str, *, include_copy: bool, label: str = "Copy") -> str:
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


def _html_peer_card(peer: PeerSummary, *, is_verifier: bool, include_copy: bool) -> str:
    if is_verifier:
        pill_cls = (
            "p4i-rc-pill-emerald"
            if peer.verdict == "MATCH"
            else ("p4i-rc-pill-rose" if peer.verdict == "MISMATCH" else "p4i-rc-pill-amber")
        )
        pill_text = peer.verdict
    else:
        pill_cls = "p4i-rc-pill-cyan"
        pill_text = "CLAIM"

    distinct_str = (
        "PASS (Peer B != Peer A)"
        if peer.distinct_from_worker is True
        else ("FAIL (Self-Verification)" if peer.distinct_from_worker is False else "Not Checked")
    )
    weights_str = (
        "PASS (Matches Advertised Pin)"
        if peer.weights_match_advertised is True
        else ("FAIL (Weights Mismatch)" if peer.weights_match_advertised is False else "Not Checked")
    )
    reveal_str = (
        "Revealed &amp; Verified"
        if peer.revealed is True
        else ("Not Revealed" if peer.revealed is False else "Not Reported")
    )

    rows = [
        ("Peer ID", f'<span class="p4i-rc-mono">{escape_text(peer.peer_id, single_line=True)}</span>'),
        ("Public Key", _html_hash_dd(peer.pubkey, include_copy=include_copy, label=f"{peer.role} public key")),
        ("Weights SHA-256", _html_hash_dd(peer.model_weights_sha256, include_copy=include_copy, label=f"{peer.role} weights hash")),
        ("Commit Hash", _html_hash_dd(peer.commit_sha256, include_copy=include_copy, label=f"{peer.role} commit hash")),
        ("Reveal Status", reveal_str),
        ("Output SHA-256", _html_hash_dd(peer.output_sha256, include_copy=include_copy, label=f"{peer.role} output hash")),
    ]
    if is_verifier:
        rows.extend(
            [
                ("Distinct Peer", escape_text(distinct_str)),
                ("Weights Check", escape_text(weights_str)),
                (
                    "Replay Result",
                    f'<span class="p4i-rc-mono">{escape_text(format_bps(peer.match_ratio_bps))} '
                    f'({escape_text(peer.match_mode or "reexec")})</span>',
                ),
            ]
        )
        if peer.first_divergent_index is not None:
            rows.append(("First Divergent t*", f'<span class="p4i-rc-mono">{peer.first_divergent_index}</span>'))
        if peer.max_logprob_gap_milli is not None:
            rows.append(("Max Logprob Gap", f'<span class="p4i-rc-mono">{escape_text(format_milli_nats(peer.max_logprob_gap_milli))}</span>'))
        if peer.vrf_ticket:
            rows.append(("VRF Ticket", _html_hash_dd(peer.vrf_ticket, include_copy=include_copy, label="VRF ticket")))

    dl_items = "\n".join(f'          <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in rows)
    panel_cls = "p4i-rc-panel"
    if is_verifier and peer.verdict == "MATCH" and peer.distinct_from_worker is not False and peer.weights_match_advertised is not False:
        panel_cls += " p4i-rc-panel-ok"
    elif is_verifier and (peer.verdict == "MISMATCH" or peer.distinct_from_worker is False or peer.weights_match_advertised is False):
        panel_cls += " p4i-rc-panel-danger"

    return (
        f'        <div class="{panel_cls}">\n'
        f'          <div class="p4i-rc-panel-head">\n'
        f'            <h3 class="p4i-rc-panel-label">{escape_text(peer.role)}</h3>\n'
        f'            <span class="p4i-rc-pill {pill_cls}">{escape_text(pill_text)}</span>\n'
        f'          </div>\n'
        f'          <dl class="p4i-rc-dl">\n'
        f"{dl_items}\n"
        f"          </dl>\n"
        f"        </div>"
    )


def render_html_card(
    receipt: NormalizedReceipt | Mapping[str, Any] | str,
    *,
    standalone: bool = True,
    include_svg_preview: bool = True,
    include_copy_script: bool = True,
    title: str | None = None,
) -> str:
    """Render any `p4i/v2` receipt or slash proof into a zero-CDN, self-contained HTML5 audit card."""
    rec = normalize_receipt(receipt)
    st = _status_theme(rec)
    a = rec.accounting

    doc_title = escape_text(
        title or f"Pay4Inference {rec.protocol} Consensus Audit Card — {rec.job_id}",
        single_line=True,
    )
    copy_enabled = standalone and include_copy_script

    # Model section
    model_rows = [
        ("Advertised Model", f'<strong>{escape_text(rec.advertised_model_id, single_line=True)}</strong>'),
        ("model_weights_sha256", _html_hash_dd(rec.model_weights_sha256, include_copy=copy_enabled, label="model_weights_sha256")),
        ("chat_template_sha256", _html_hash_dd(rec.chat_template_sha256, include_copy=copy_enabled, label="chat_template_sha256")),
        ("context_sha256", _html_hash_dd(rec.context_sha256, include_copy=copy_enabled, label="context_sha256")),
    ]
    if rec.commit_reveal.anchor_block_height is not None:
        model_rows.append(
            (
                "Anchor Block",
                f'<span class="p4i-rc-mono">#{rec.commit_reveal.anchor_block_height} '
                f'{escape_text(truncate_hash(rec.commit_reveal.anchor_block_hash, 12, 10))}</span>',
            )
        )
    model_dl = "\n".join(f'          <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in model_rows)

    # Extra tie-breaker / committee verifiers
    extra_html = ""
    if rec.extra_verifiers:
        extra_cards = "\n".join(
            _html_peer_card(ep, is_verifier=True, include_copy=copy_enabled) for ep in rec.extra_verifiers
        )
        extra_html = (
            '      <section class="p4i-rc-grid-2" aria-label="Tie-Breaker Committee Verifiers">\n'
            f"{extra_cards}\n"
            "      </section>\n"
        )

    # Dispute / Slash Proof / Invariant Alerts panel
    dispute_html = ""
    if rec.dispute.present or rec.status_kind in ("slashed", "alert") or rec.invariant_warnings:
        d = rec.dispute
        d_rows: list[tuple[str, str]] = []
        if d.first_divergent_index is not None:
            d_rows.append(("First Divergent Index (t*)", f'<span class="p4i-rc-mono">{d.first_divergent_index}</span>'))
        if d.claimed_token or d.true_top1_token:
            d_rows.append(
                (
                    "Token Mismatch",
                    f'Claimed <code class="p4i-rc-mono">&quot;{escape_text(d.claimed_token, single_line=True)}&quot;</code> '
                    f'vs True Top-1 <code class="p4i-rc-mono">&quot;{escape_text(d.true_top1_token, single_line=True)}&quot;</code>',
                )
            )
        if d.margin_gap_milli is not None:
            d_rows.append(("Logprob Margin Gap", f'<span class="p4i-rc-mono">{escape_text(format_milli_nats(d.margin_gap_milli))}</span>'))
        if d.prefix_sha256:
            d_rows.append(("Prefix SHA-256", _html_hash_dd(d.prefix_sha256, include_copy=copy_enabled, label="prefix_sha256")))
        if d.committee_vote:
            d_rows.append(("Committee Verdict", f'<span class="p4i-rc-mono">{escape_text(d.committee_vote, single_line=True)}</span>'))
        if d.slashed_peers:
            d_rows.append(("Slashed Peers", f'<span class="p4i-rc-mono">{escape_text(", ".join(d.slashed_peers), single_line=True)}</span>'))
        if d.reason:
            d_rows.append(("Slash Reason", escape_text(d.reason, single_line=True)))
        for warn in rec.invariant_warnings:
            d_rows.append(("Invariant Alert", f'<span class="p4i-rc-mono">{escape_text(warn, single_line=True)}</span>'))
        d_dl = "\n".join(f'          <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in d_rows)
        d_heading = (
            "Model-Substitution Fraud Proof (p4i_dispute_step)"
            if (d.present or rec.status_kind == "slashed")
            else "Consensus &amp; Accounting Integrity Alert"
        )
        dispute_html = (
            '      <section class="p4i-rc-panel p4i-rc-panel-danger" aria-label="Fraud Proof and Integrity Alerts">\n'
            '        <div class="p4i-rc-panel-head">\n'
            f'          <h2 class="p4i-rc-panel-label">{d_heading}</h2>\n'
            '          <span class="p4i-rc-pill p4i-rc-pill-rose">SLASH / ALERT</span>\n'
            '        </div>\n'
            '        <dl class="p4i-rc-dl">\n'
            f"{d_dl}\n"
            '        </dl>\n'
            '      </section>\n'
        )

    # Commit-Reveal, PoGT, and BIP-340 sections
    cr = rec.commit_reveal
    cr_rows = [
        ("Commit Scheme", f'<span class="p4i-rc-mono">{escape_text(cr.scheme, single_line=True)}</span>'),
        ("Worker Commit (C_A)", _html_hash_dd(cr.worker_commit_sha256, include_copy=copy_enabled, label="worker commit")),
        ("Verifier Commit (C_B)", _html_hash_dd(cr.verifier_commit_sha256, include_copy=copy_enabled, label="verifier commit")),
        ("Commit-Reveal State", escape_text(_commit_status_label(cr))),
        ("VRF Ticket", _html_hash_dd(cr.vrf_ticket, include_copy=copy_enabled, label="VRF ticket")),
    ]
    cr_dl = "\n".join(f'          <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in cr_rows)

    pogt_rows = [
        ("PoGT Merkle Root", _html_hash_dd(rec.pogt.merkle_root, include_copy=copy_enabled, label="PoGT Merkle root")),
        ("PoGT Commitment", _html_hash_dd(rec.pogt.commitment_hash, include_copy=copy_enabled, label="PoGT commitment")),
        ("PoGT Verdict", f'<span class="p4i-rc-mono">{escape_text(rec.pogt.verdict, single_line=True)}</span>'),
        ("Trace Steps", f'<span class="p4i-rc-mono">{rec.pogt.step_count if rec.pogt.step_count is not None else "n/a"}</span>'),
        ("Tool Transcript Root", _html_hash_dd(rec.pogt.tool_transcript_merkle_root, include_copy=copy_enabled, label="tool transcript root")),
        ("Worker BIP-340 Sig", _html_hash_dd(rec.sig_bip340, include_copy=copy_enabled, label="worker BIP-340 signature")),
        ("Verifier BIP-340 Sig", _html_hash_dd(rec.verifier_sig_bip340, include_copy=copy_enabled, label="verifier BIP-340 signature")),
        (
            "Signature Check",
            "Verified"
            if rec.sig_verified is True
            else ("Verification Failed" if rec.sig_verified is False else "Signature Recorded"),
        ),
    ]
    pogt_dl = "\n".join(f'          <div class="p4i-rc-kv"><dt>{k}</dt><dd>{v}</dd></div>' for k, v in pogt_rows)

    # Zero-sum accounting table
    acct_panel_cls = "p4i-rc-panel p4i-rc-panel-ok" if a.zero_sum_conserved else "p4i-rc-panel p4i-rc-panel-danger"
    drift_pill_cls = "p4i-rc-pill-emerald" if a.zero_sum_conserved else "p4i-rc-pill-rose"
    drift_pill_txt = (
        "supply_drift=0 · ZERO-SUM CONSERVED"
        if a.zero_sum_conserved
        else f"supply_drift={a.computed_supply_drift} · DRIFT DETECTED"
    )
    eq_cls = "p4i-rc-eq p4i-rc-eq-ok" if a.zero_sum_conserved else "p4i-rc-eq p4i-rc-eq-bad"
    eq_text = escape_text(
        f"Total In ({a.total_in:,} sats) == Total Out ({a.total_out:,} sats)  |  "
        f"{a.equation_str}  |  supply_drift={a.computed_supply_drift}",
        single_line=True,
    )

    # Embedded SVG drawer
    svg_drawer = ""
    if include_svg_preview:
        svg_markup = render_svg_badge(rec)
        svg_drawer = (
            '      <details class="p4i-rc-details">\n'
            '        <summary>Standalone Dark-Mode SVG Proof Badge Preview</summary>\n'
            '        <div class="p4i-rc-svg-box">\n'
            f"{svg_markup}\n"
            '        </div>\n'
            '      </details>\n'
        )

    # Raw canonical JSON drawer (strictly escaped)
    raw_json_pretty = json.dumps(rec.raw_receipt, indent=2, sort_keys=True, ensure_ascii=False)
    raw_json_escaped = escape_text(raw_json_pretty, single_line=False)

    article_html = (
        '    <article class="p4i-rc-card" aria-label="Pay4Inference Consensus Proof Audit Card">\n'
        f'      <div class="p4i-rc-accent-{escape_text(rec.status_kind)}" aria-hidden="true"></div>\n'
        '      <div class="p4i-rc-body">\n'
        '        <header class="p4i-rc-header">\n'
        '          <div class="p4i-rc-title-group">\n'
        '            <div class="p4i-rc-title-row">\n'
        '              <h1 class="p4i-rc-title">Pay4Inference Consensus Audit Card</h1>\n'
        f'              <span class="p4i-rc-pill p4i-rc-pill-cyan">{escape_text(rec.protocol, single_line=True)}</span>\n'
        f'              <span class="p4i-rc-pill p4i-rc-pill-violet">{escape_text(a.rail, single_line=True)}</span>\n'
        '            </div>\n'
        f'            <p class="p4i-rc-sub">Job: {escape_text(rec.job_id, single_line=True)} · {escape_text(rec.timestamp_display, single_line=True)}</p>\n'
        '          </div>\n'
        f'          <span class="p4i-rc-pill p4i-rc-pill-lg {st["css_class"]}">{escape_text(st["label"], single_line=True)}</span>\n'
        '        </header>\n'
        '        <section class="p4i-rc-panel" aria-label="Advertised Model Pinning">\n'
        '          <div class="p4i-rc-panel-head">\n'
        '            <h2 class="p4i-rc-panel-label">Advertised Model &amp; Cryptographic Pin</h2>\n'
        '            <span class="p4i-rc-pill p4i-rc-pill-cyan">SAME-AS-ADVERTISED</span>\n'
        '          </div>\n'
        '          <dl class="p4i-rc-dl">\n'
        f"{model_dl}\n"
        '          </dl>\n'
        '        </section>\n'
        '        <section class="p4i-rc-grid-2" aria-label="Worker Peer A and Independent Verifier Peer B">\n'
        f'{_html_peer_card(rec.worker, is_verifier=False, include_copy=copy_enabled)}\n'
        f'{_html_peer_card(rec.verifier, is_verifier=True, include_copy=copy_enabled)}\n'
        '        </section>\n'
        f"{extra_html}"
        f"{dispute_html}"
        '        <section class="p4i-rc-grid-2" aria-label="Commit-Reveal, PoGT Root, and BIP-340 Signature">\n'
        '          <div class="p4i-rc-panel">\n'
        '            <div class="p4i-rc-panel-head">\n'
        '              <h2 class="p4i-rc-panel-label">Sealed Commit-Reveal &amp; VRF</h2>\n'
        f'              <span class="p4i-rc-pill p4i-rc-pill-violet">{escape_text(_commit_status_label(cr))}</span>\n'
        '            </div>\n'
        '            <dl class="p4i-rc-dl">\n'
        f"{cr_dl}\n"
        '            </dl>\n'
        '          </div>\n'
        '          <div class="p4i-rc-panel">\n'
        '            <div class="p4i-rc-panel-head">\n'
        '              <h2 class="p4i-rc-panel-label">PoGT Root &amp; BIP-340 Signature</h2>\n'
        f'              <span class="p4i-rc-pill p4i-rc-pill-cyan">{escape_text(rec.pogt.verdict, single_line=True)}</span>\n'
        '            </div>\n'
        '            <dl class="p4i-rc-dl">\n'
        f"{pogt_dl}\n"
        '            </dl>\n'
        '          </div>\n'
        '        </section>\n'
        f'        <section class="{acct_panel_cls}" aria-label="Zero-Sum Satoshi Breakdown">\n'
        '          <div class="p4i-rc-panel-head">\n'
        '            <h2 class="p4i-rc-panel-label">Exact Zero-Sum Satoshi Breakdown</h2>\n'
        f'            <span class="p4i-rc-pill {drift_pill_cls}">{escape_text(drift_pill_txt)}</span>\n'
        '          </div>\n'
        '          <div class="p4i-rc-table-wrap">\n'
        '            <table class="p4i-rc-table">\n'
        '              <thead>\n'
        '                <tr><th>Flow</th><th>Category</th><th>Amount (Exact Integer Sats)</th></tr>\n'
        '              </thead>\n'
        '              <tbody>\n'
        f'                <tr><td>Inflow</td><td>Buyer Escrow In</td><td class="p4i-rc-num">{a.escrow_in:,} sats</td></tr>\n'
        f'                <tr><td>Inflow</td><td>Slashed Bond In</td><td class="p4i-rc-num">{a.slashed_bond:,} sats</td></tr>\n'
        f'                <tr><td>Outflow</td><td>Worker Peer A Payout</td><td class="p4i-rc-num">{a.worker_payout:,} sats</td></tr>\n'
        f'                <tr><td>Outflow</td><td>Independent Verifier Peer B Payout</td><td class="p4i-rc-num">{a.verifier_payout:,} sats</td></tr>\n'
        f'                <tr><td>Outflow</td><td>Buyer Refund</td><td class="p4i-rc-num">{a.buyer_refund:,} sats</td></tr>\n'
        f'                <tr><td>Outflow</td><td>Challenger Slash Bounty</td><td class="p4i-rc-num">{a.challenger_bounty:,} sats</td></tr>\n'
        f'                <tr><td>Outflow</td><td>Protocol Slash Burn</td><td class="p4i-rc-num">{a.slash_burn:,} sats</td></tr>\n'
        '              </tbody>\n'
        '            </table>\n'
        '          </div>\n'
        f'          <div class="{eq_cls}">{eq_text}</div>\n'
        '        </section>\n'
        f"{svg_drawer}"
        '        <details class="p4i-rc-details">\n'
        '          <summary>Canonical Receipt JSON (Escaped Read-Only Inspection)</summary>\n'
        f'          <pre class="p4i-rc-pre"><code>{raw_json_escaped}</code></pre>\n'
        '        </details>\n'
        '      </div>\n'
        '      <footer class="p4i-rc-footer">\n'
        '        <!-- ## In Plain English -->\n'
        '        <h2>In Plain English &amp; Verification Scope</h2>\n'
        '        <p>This offline audit card summarizes one AI inference job: which model file fingerprint was requested, whether an independent second peer running that same model matched the answer, and how every satoshi moved with zero rounding drift.</p>\n'
        '        <p>Verification boundary (unaudited beta): receipt structure and exact integer zero-sum accounting are verified locally by this card renderer on an experimental, unaudited open-source research beta — not financial or investment advice, and no promise of price, liquidity, or return. Valid signatures prove key possession only, not distinct human operators; public addresses do not prove real-world identity. A valid QWork hash proves the work-function output, not which GPU ran chat. Same-as-advertised peer checking relies on honest bonded verifiers and does not claim hardware enclave attestation.</p>\n'
        '      </footer>\n'
        '    </article>'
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
        description="Render a p4i/v2 consensus receipt or slash proof JSON into standalone SVG and HTML audit cards."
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
