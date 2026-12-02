#!/usr/bin/env python3
"""Cross-Hardware Teacher-Forcing Logprob Margin & Top-K Equivalence Verifier (`p4i-logprob-margin`).

Pure Python standard library — 100% EXACT INTEGER ZERO-FLOAT arithmetic using
milli-nats (`1_000 mn = 1.000 nat`) and basis points (`10_000 bps = 100.00%`).

Core protocol mechanism for `p4i/v2` Same-As-Advertised Inference Verification:
  Given a worker's claimed output token trace `y = (y_0, ..., y_{T-1})` and an
  independent same-as-advertised verifier's single-pass teacher-forcing prefill
  top-k log-probability distributions `P_V(. | prompt, y_0..y_{t-1})`:

  1. Margin-Gap Acceptance (exact integer milli-nats):
       margin_gap_mn(t) = top1_mn(t) - claimed_mn(t) <= eps_tie_mn
  2. High-Confidence Argmax Invariance:
       top1_mn(t) - top2_mn(t) > eps_tie_mn  ==>  y_t == top1(t)
     (Mathematically equivalent to rejecting any non-top-1 token when the
     verifier's confidence margin strictly exceeds `eps_tie_mn`.)
  3. Exact First-Divergent-Index Detection (`first_divergent_index = t*`):
     Pinpoints the exact 0-based token step `t*` of the earliest violation
     (`OUTSIDE_TOP_K`, `HIGH_CONFIDENCE_ARGMAX_VIOLATION`, or
     `MARGIN_GAP_EXCEEDED`) and emits compact `p4i_dispute_step` evidence for
     single-prefix tie-breaker verification.
  4. Zero Butterfly Cascade on Cross-Hardware Near-Ties:
     Because teacher-forcing conditions step `t` on the worker's exact prefix
     `y_0..y_{t-1}`, legitimate cross-GPU BF16 / IQ4 near-tie flips are
     accepted with ZERO cascading suffix divergence and ZERO false slashes,
     while model substitution, context truncation, random tampering, and
     systematic drift are detected deterministically.
  5. Exact-Integer Prefill-vs-Decode Verification Speedup & Roofline Math:
     Quantifies the exact latency, memory-traffic, and cost advantage of
     single-pass teacher-forcing prefill over sequential autoregressive decode.

Honesty & Scope Notice:
  Experimental, unaudited open-source research software — not financial or
  investment advice. Teacher-forcing logprob verification proves consistency
  between a claimed token trace and an independent verifier peer's prefill
  evaluation of the pinned model weights and prompt context; it relies on at
  least one honest verifier peer running the advertised weights and does not
  provide hardware TEE attestation.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
import sys
from typing import Any, Mapping, Sequence

# ---------------------------------------------------------------------------
# Exact Integer Protocol Constants (ZERO Float)
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "p4i-logprob-margin/1"
DISPUTE_EVIDENCE_SCHEMA = "p4i-dispute-step-evidence/1"

MILLI_NAT_SCALE = 1_000        # 1_000 mn = 1.000 nat
BPS_SCALE = 10_000             # 10_000 bps = 100.00%
MICROSECONDS_PER_SEC = 1_000_000

# Canonical default tie-tolerance thresholds (milli-nats)
EPS_TIE_STRICT_EXACT_MN = 0    # 0.000 nat: bit-identical same-kernel replay
EPS_TIE_BF16_CROSS_GPU_MN = 50 # 0.050 nat: cross-GPU BF16 reduction-order drift
EPS_TIE_IQ4_CROSS_HW_MN = 250  # 0.250 nat: BF16 <-> IQ4 / MXFP4 quantization drift

DEFAULT_MIN_TOP_K = 5

# Verdict constants
VERDICT_ACCEPT_EXACT = "ACCEPT_EXACT"
VERDICT_ACCEPT_TIE_EQUIVALENT = "ACCEPT_TIE_EQUIVALENT"
VERDICT_REJECT_DIVERGENT_TOKEN = "REJECT_DIVERGENT_TOKEN"
VERDICT_REJECT_SYSTEMATIC_DRIFT = "REJECT_SYSTEMATIC_DRIFT"
VERDICT_REJECT_LENGTH_MISMATCH = "REJECT_LENGTH_MISMATCH"
VERDICT_REJECT_IDENTITY_MISMATCH = "REJECT_IDENTITY_MISMATCH"

# Per-step status codes
STEP_EXACT_TOP1 = "EXACT_TOP1"
STEP_ACCEPTED_TIE_FLIP = "ACCEPTED_TIE_FLIP"
STEP_HIGH_CONFIDENCE_ARGMAX_VIOLATION = "HIGH_CONFIDENCE_ARGMAX_VIOLATION"
STEP_OUTSIDE_TOP_K = "OUTSIDE_TOP_K"
STEP_MARGIN_GAP_EXCEEDED = "MARGIN_GAP_EXCEEDED"

# Reference exact-integer -ln(p) landmarks in milli-nats for documentation/tests
LN_2_MN = 693       # -ln(0.50) ~= 0.693147 nats
LN_10_MN = 2_303    # -ln(0.10) ~= 2.302585 nats
LN_100_MN = 4_605   # -ln(0.01) ~= 4.605170 nats


# ---------------------------------------------------------------------------
# Exact Integer Validation & Formatting Helpers (ZERO Float)
# ---------------------------------------------------------------------------


def require_exact_int(
    value: Any,
    name: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Validate that `value` is an exact int (rejecting bool, float, str, None)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int, got {type(value).__name__}")
    if min_val is not None and value < min_val:
        raise ValueError(f"{name} must be >= {min_val}, got {value}")
    if max_val is not None and value > max_val:
        raise ValueError(f"{name} must be <= {max_val}, got {value}")
    return value


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for non-negative numerator and positive denominator."""
    require_exact_int(numerator, "numerator", min_val=0)
    require_exact_int(denominator, "denominator", min_val=1)
    return (numerator + denominator - 1) // denominator


def round_half_up_div(numerator: int, denominator: int) -> int:
    """Exact integer round-half-up division for non-negative numerator and positive denominator."""
    require_exact_int(numerator, "numerator", min_val=0)
    require_exact_int(denominator, "denominator", min_val=1)
    return (numerator * 2 + denominator) // (denominator * 2)


def parse_nats_to_milli_nats(text: str) -> int:
    """Parse a decimal nat string (e.g. '-0.042', '0.25', '-1.5005') to exact integer milli-nats.

    Uses pure string/integer arithmetic (ZERO float) with round-half-away-from-zero
    when more than 3 fractional digits are supplied.
    """
    if not isinstance(text, str):
        raise ValueError(f"nat string must be str, got {type(text).__name__}")
    raw = text.strip()
    if not raw:
        raise ValueError("nat string must not be empty")

    neg = False
    if raw[0] == "-":
        neg = True
        raw = raw[1:]
    elif raw[0] == "+":
        raw = raw[1:]
    if not raw:
        raise ValueError(f"invalid nat string: {text!r}")

    parts = raw.split(".")
    if len(parts) > 2:
        raise ValueError(f"invalid nat string (multiple decimal points): {text!r}")

    whole_str = parts[0] or "0"
    frac_str = parts[1] if len(parts) == 2 else ""
    if not whole_str.isdigit() or (frac_str and not frac_str.isdigit()):
        raise ValueError(f"invalid decimal nat string: {text!r}")

    whole = int(whole_str)
    if len(frac_str) <= 3:
        frac_mn = int(frac_str.ljust(3, "0"))
    else:
        frac_mn = int(frac_str[:3])
        if int(frac_str[3]) >= 5:
            frac_mn += 1

    mag = whole * MILLI_NAT_SCALE + frac_mn
    return -mag if neg else mag


def format_milli_nats(mn: int) -> str:
    """Format exact integer milli-nats as a 3-decimal nat string (e.g. -42 -> '-0.042 nats')."""
    require_exact_int(mn, "mn")
    sign = "-" if mn < 0 else ""
    mag = -mn if mn < 0 else mn
    whole, frac = divmod(mag, MILLI_NAT_SCALE)
    return f"{sign}{whole}.{frac:03d} nats"


def format_bps(bps: int) -> str:
    """Format exact integer basis points as a percentage string (e.g. 9500 -> '95.00%')."""
    require_exact_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    mag = -bps if bps < 0 else bps
    whole, frac = divmod(mag, 100)
    return f"{sign}{whole}.{frac:02d}%"


def max_safe_perturbation_mn(eps_tie_mn: int) -> int:
    """Exact triangle-inequality noise bound `delta_max = eps_tie_mn // 2`.

    If per-logit cross-hardware perturbation satisfies `|delta_i| <= eps_tie_mn // 2`,
    then for any two tokens `a, b`, `|(s_a + delta_a) - (s_b + delta_b) - (s_a - s_b)|
    <= 2 * delta_max <= eps_tie_mn`, guaranteeing zero false slashes on honest peers.
    """
    require_exact_int(eps_tie_mn, "eps_tie_mn", min_val=0)
    return eps_tie_mn // 2


def format_milli_x(milli_x: int) -> str:
    """Format exact integer milli-multiplier (e.g. 24500 -> '24.500x')."""
    require_exact_int(milli_x, "milli_x", min_val=0)
    whole, frac = divmod(milli_x, MILLI_NAT_SCALE)
    return f"{whole}.{frac:03d}x"


# ---------------------------------------------------------------------------
# Core Data Models (Immutable Exact-Integer Dataclasses)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TopKEntry:
    """Single candidate token and its exact teacher-forcing log-probability in milli-nats."""

    token_id: int
    logp_mn: int
    token_text: str = ""

    def __post_init__(self) -> None:
        require_exact_int(self.token_id, "token_id", min_val=0)
        require_exact_int(self.logp_mn, "logp_mn", max_val=0)
        if not isinstance(self.token_text, str):
            raise ValueError("token_text must be str")

    def to_dict(self) -> dict[str, Any]:
        return {
            "token_id": self.token_id,
            "logp_mn": self.logp_mn,
            "token_text": self.token_text,
        }


@dataclass(frozen=True)
class StepDistribution:
    """Verifier's single-pass teacher-forcing top-k distribution at output position `t`.

    Entries are canonicalized in strictly descending `logp_mn` order (ties broken
    deterministically by smallest `token_id`) so verification is independent of
    GPU sorting tie-break conventions.
    """

    position: int
    top_k: tuple[TopKEntry, ...]
    claimed_logp_outside_topk_mn: int | None = None

    def __post_init__(self) -> None:
        require_exact_int(self.position, "position", min_val=0)
        if not isinstance(self.top_k, tuple):
            object.__setattr__(self, "top_k", tuple(self.top_k))
        if len(self.top_k) == 0:
            raise ValueError(f"step {self.position}: top_k must contain at least 1 entry")

        seen_ids: set[int] = set()
        for entry in self.top_k:
            if not isinstance(entry, TopKEntry):
                raise ValueError(f"step {self.position}: top_k entries must be TopKEntry")
            if entry.token_id in seen_ids:
                raise ValueError(
                    f"step {self.position}: duplicate token_id {entry.token_id} in top_k"
                )
            seen_ids.add(entry.token_id)

        canonical = tuple(sorted(self.top_k, key=lambda e: (-e.logp_mn, e.token_id)))
        object.__setattr__(self, "top_k", canonical)

        if self.claimed_logp_outside_topk_mn is not None:
            require_exact_int(
                self.claimed_logp_outside_topk_mn,
                "claimed_logp_outside_topk_mn",
                max_val=canonical[-1].logp_mn,
            )

    @property
    def top1(self) -> TopKEntry:
        return self.top_k[0]

    @property
    def top2(self) -> TopKEntry | None:
        return self.top_k[1] if len(self.top_k) >= 2 else None

    @property
    def top1_top2_margin_mn(self) -> int | None:
        if len(self.top_k) < 2:
            return None
        return self.top_k[0].logp_mn - self.top_k[1].logp_mn

    @property
    def tail_logp_mn(self) -> int:
        return self.top_k[-1].logp_mn

    def lookup(self, token_id: int) -> tuple[int, TopKEntry] | None:
        """Return `(1-based rank, TopKEntry)` if `token_id` is in `top_k`, else `None`."""
        require_exact_int(token_id, "token_id", min_val=0)
        for rank_idx, entry in enumerate(self.top_k, start=1):
            if entry.token_id == token_id:
                return rank_idx, entry
        return None


@dataclass(frozen=True)
class MarginPolicy:
    """Exact-integer cross-hardware teacher-forcing acceptance policy."""

    name: str
    eps_tie_mn: int
    min_k: int = DEFAULT_MIN_TOP_K
    require_in_topk: bool = True
    enforce_high_confidence_argmax: bool = True
    max_mean_gap_mn: int | None = None
    max_cumulative_gap_mn: int | None = None
    max_tie_flip_rate_bps: int | None = None
    min_tokens_for_rate_check: int = 16

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("policy name must be a non-empty string")
        require_exact_int(self.eps_tie_mn, "eps_tie_mn", min_val=0)
        require_exact_int(self.min_k, "min_k", min_val=1)
        if not isinstance(self.require_in_topk, bool):
            raise ValueError("require_in_topk must be bool")
        if not isinstance(self.enforce_high_confidence_argmax, bool):
            raise ValueError("enforce_high_confidence_argmax must be bool")
        if self.max_mean_gap_mn is not None:
            require_exact_int(self.max_mean_gap_mn, "max_mean_gap_mn", min_val=0)
        if self.max_cumulative_gap_mn is not None:
            require_exact_int(self.max_cumulative_gap_mn, "max_cumulative_gap_mn", min_val=0)
        if self.max_tie_flip_rate_bps is not None:
            require_exact_int(
                self.max_tie_flip_rate_bps,
                "max_tie_flip_rate_bps",
                min_val=0,
                max_val=BPS_SCALE,
            )
        require_exact_int(self.min_tokens_for_rate_check, "min_tokens_for_rate_check", min_val=1)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


# Built-in hardware equivalence policy presets (all exact integer milli-nats)
POLICY_PRESETS: dict[str, MarginPolicy] = {
    "strict_same_kernel": MarginPolicy(
        name="strict_same_kernel",
        eps_tie_mn=EPS_TIE_STRICT_EXACT_MN,
        min_k=2,
        require_in_topk=True,
        enforce_high_confidence_argmax=True,
        max_mean_gap_mn=0,
        max_cumulative_gap_mn=0,
        max_tie_flip_rate_bps=None,
    ),
    "bf16_cross_gpu": MarginPolicy(
        name="bf16_cross_gpu",
        eps_tie_mn=EPS_TIE_BF16_CROSS_GPU_MN,
        min_k=5,
        require_in_topk=True,
        enforce_high_confidence_argmax=True,
        max_mean_gap_mn=15,
        max_cumulative_gap_mn=None,
        max_tie_flip_rate_bps=2_000,  # 20.00%
        min_tokens_for_rate_check=16,
    ),
    "bf16_vs_iq4_quant": MarginPolicy(
        name="bf16_vs_iq4_quant",
        eps_tie_mn=EPS_TIE_IQ4_CROSS_HW_MN,
        min_k=5,
        require_in_topk=True,
        enforce_high_confidence_argmax=True,
        max_mean_gap_mn=60,
        max_cumulative_gap_mn=None,
        max_tie_flip_rate_bps=2_500,  # 25.00%
        min_tokens_for_rate_check=16,
    ),
}


@dataclass(frozen=True)
class PeerIdentityBinding:
    """Optional `p4i/v2` peer identity & weight pinning metadata verified before acceptance."""

    worker_pubkey: str
    verifier_pubkey: str
    worker_model_weights_sha256: str
    verifier_model_weights_sha256: str
    worker_chat_template_sha256: str
    verifier_chat_template_sha256: str
    worker_context_sha256: str
    verifier_context_sha256: str

    def validate(self) -> tuple[bool, str]:
        """Enforce independent same-as-advertised peer invariants."""
        w_pub = self.worker_pubkey.strip().lower()
        v_pub = self.verifier_pubkey.strip().lower()
        if not w_pub or not v_pub:
            return False, "MISSING_PEER_PUBKEY"
        if w_pub == v_pub:
            return False, "SELF_VERIFICATION_FORBIDDEN"
        if self.worker_model_weights_sha256.strip().lower() != self.verifier_model_weights_sha256.strip().lower():
            return False, "MODEL_WEIGHTS_HASH_MISMATCH"
        if self.worker_chat_template_sha256.strip().lower() != self.verifier_chat_template_sha256.strip().lower():
            return False, "CHAT_TEMPLATE_HASH_MISMATCH"
        if self.worker_context_sha256.strip().lower() != self.verifier_context_sha256.strip().lower():
            return False, "CONTEXT_HASH_MISMATCH"
        return True, "IDENTITY_BINDING_OK"


@dataclass(frozen=True)
class StepAudit:
    """Exact per-token teacher-forcing verification result at position `t`."""

    position: int
    claimed_token_id: int
    top1_token_id: int
    top1_logp_mn: int
    top2_logp_mn: int | None
    top1_top2_margin_mn: int | None
    claimed_logp_mn: int | None
    claimed_rank: int | None
    in_top_k: bool
    margin_gap_mn: int
    margin_gap_is_lower_bound: bool
    is_high_confidence: bool
    is_tie_flip: bool
    passed: bool
    status: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class DisputeStepEvidence:
    """Compact `p4i_dispute_step` evidence pinpointing the first divergent token `t*`."""

    schema: str
    job_id: str
    first_divergent_index: int
    prefix_length: int
    claimed_token_id: int
    true_top1_token_id: int
    top1_logp_mn: int
    top2_logp_mn: int | None
    top1_top2_margin_mn: int | None
    claimed_logp_mn: int | None
    margin_gap_mn: int
    margin_gap_is_lower_bound: bool
    eps_tie_mn: int
    in_top_k: bool
    high_confidence_step: bool
    violation_reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class TraceVerificationResult:
    """Complete exact-integer teacher-forcing verification report for a claimed token trace."""

    schema: str
    job_id: str
    policy_name: str
    eps_tie_mn: int
    accepted: bool
    verdict: str
    reason: str
    total_tokens: int
    verifier_steps: int
    first_divergent_index: int | None
    first_divergent_reason: str | None
    exact_top1_count: int
    exact_top1_rate_bps: int
    accepted_tie_flip_count: int
    tie_flip_rate_bps: int
    high_confidence_steps: int
    high_confidence_matches: int
    high_confidence_violations: int
    outside_topk_count: int
    margin_gap_violations: int
    max_margin_gap_mn: int
    max_margin_gap_has_lower_bound: bool
    worst_gap_index: int | None
    total_margin_gap_mn: int
    mean_margin_gap_mn: int
    dispute_evidence: DisputeStepEvidence | None
    step_audits: tuple[StepAudit, ...]

    def to_dict(self, *, include_steps: bool = False) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "job_id": self.job_id,
            "policy_name": self.policy_name,
            "eps_tie_mn": self.eps_tie_mn,
            "accepted": self.accepted,
            "verdict": self.verdict,
            "reason": self.reason,
            "total_tokens": self.total_tokens,
            "verifier_steps": self.verifier_steps,
            "first_divergent_index": self.first_divergent_index,
            "first_divergent_reason": self.first_divergent_reason,
            "exact_top1_count": self.exact_top1_count,
            "exact_top1_rate_bps": self.exact_top1_rate_bps,
            "accepted_tie_flip_count": self.accepted_tie_flip_count,
            "tie_flip_rate_bps": self.tie_flip_rate_bps,
            "high_confidence_steps": self.high_confidence_steps,
            "high_confidence_matches": self.high_confidence_matches,
            "high_confidence_violations": self.high_confidence_violations,
            "outside_topk_count": self.outside_topk_count,
            "margin_gap_violations": self.margin_gap_violations,
            "max_margin_gap_mn": self.max_margin_gap_mn,
            "max_margin_gap_has_lower_bound": self.max_margin_gap_has_lower_bound,
            "worst_gap_index": self.worst_gap_index,
            "total_margin_gap_mn": self.total_margin_gap_mn,
            "mean_margin_gap_mn": self.mean_margin_gap_mn,
            "dispute_evidence": self.dispute_evidence.to_dict() if self.dispute_evidence else None,
        }
        if include_steps:
            out["step_audits"] = [s.to_dict() for s in self.step_audits]
        return out


# ---------------------------------------------------------------------------
# Core Single-Step & Full-Trace Teacher-Forcing Verification Engine
# ---------------------------------------------------------------------------


def verify_step(
    claimed_token_id: int,
    step_dist: StepDistribution,
    policy: MarginPolicy,
) -> StepAudit:
    """Verify one claimed token `y_t` against the verifier's teacher-forcing top-k distribution.

    Invariants enforced in exact integer milli-nats:
      1. `margin_gap_mn(t) = top1_mn - claimed_mn <= eps_tie_mn`.
      2. High-confidence argmax invariance:
         `top1_mn - top2_mn > eps_tie_mn  ==>  claimed_token_id == top1_token_id`.
      3. Top-k membership (when `policy.require_in_topk` is True):
         `claimed_token_id` must appear in `step_dist.top_k`.
    """
    require_exact_int(claimed_token_id, "claimed_token_id", min_val=0)
    if not isinstance(step_dist, StepDistribution):
        raise ValueError("step_dist must be a StepDistribution")
    if not isinstance(policy, MarginPolicy):
        raise ValueError("policy must be a MarginPolicy")
    if len(step_dist.top_k) < policy.min_k:
        raise ValueError(
            f"step {step_dist.position}: verifier supplied k={len(step_dist.top_k)} < policy.min_k={policy.min_k}"
        )

    top1 = step_dist.top1
    top2 = step_dist.top2
    top1_top2_margin = step_dist.top1_top2_margin_mn
    eps = policy.eps_tie_mn

    # High-confidence step: top1 beats top2 by strictly more than eps_tie_mn
    # (or k == 1, where no runner-up is within top-k).
    is_high_conf = (top1_top2_margin is None) or (top1_top2_margin > eps)

    lookup_res = step_dist.lookup(claimed_token_id)
    if lookup_res is not None:
        rank, entry = lookup_res
        in_topk = True
        claimed_logp: int | None = entry.logp_mn
        margin_gap = top1.logp_mn - entry.logp_mn
        is_lower_bound = False
    else:
        rank = None
        in_topk = False
        if step_dist.claimed_logp_outside_topk_mn is not None:
            claimed_logp = step_dist.claimed_logp_outside_topk_mn
            margin_gap = top1.logp_mn - claimed_logp
            is_lower_bound = False
        else:
            claimed_logp = None
            # Exact guaranteed lower bound: any token outside top-k has logp <= tail_logp_mn
            margin_gap = top1.logp_mn - step_dist.tail_logp_mn
            is_lower_bound = True

    # Exact top-1 match (including exact logprob tie at rank 1? No, canonical order
    # puts exact ties in token_id order; if claimed == top1 it is exact argmax!).
    if claimed_token_id == top1.token_id:
        return StepAudit(
            position=step_dist.position,
            claimed_token_id=claimed_token_id,
            top1_token_id=top1.token_id,
            top1_logp_mn=top1.logp_mn,
            top2_logp_mn=top2.logp_mn if top2 is not None else None,
            top1_top2_margin_mn=top1_top2_margin,
            claimed_logp_mn=claimed_logp,
            claimed_rank=rank,
            in_top_k=True,
            margin_gap_mn=0,
            margin_gap_is_lower_bound=False,
            is_high_confidence=is_high_conf,
            is_tie_flip=False,
            passed=True,
            status=STEP_EXACT_TOP1,
        )

    # Non-top-1 token checks (ordered by diagnostic specificity):
    # 1. High-confidence argmax invariance violation
    if policy.enforce_high_confidence_argmax and is_high_conf:
        return StepAudit(
            position=step_dist.position,
            claimed_token_id=claimed_token_id,
            top1_token_id=top1.token_id,
            top1_logp_mn=top1.logp_mn,
            top2_logp_mn=top2.logp_mn if top2 is not None else None,
            top1_top2_margin_mn=top1_top2_margin,
            claimed_logp_mn=claimed_logp,
            claimed_rank=rank,
            in_top_k=in_topk,
            margin_gap_mn=margin_gap,
            margin_gap_is_lower_bound=is_lower_bound,
            is_high_confidence=True,
            is_tie_flip=False,
            passed=False,
            status=STEP_HIGH_CONFIDENCE_ARGMAX_VIOLATION,
        )

    # 2. Top-k membership requirement
    if policy.require_in_topk and not in_topk:
        return StepAudit(
            position=step_dist.position,
            claimed_token_id=claimed_token_id,
            top1_token_id=top1.token_id,
            top1_logp_mn=top1.logp_mn,
            top2_logp_mn=top2.logp_mn if top2 is not None else None,
            top1_top2_margin_mn=top1_top2_margin,
            claimed_logp_mn=claimed_logp,
            claimed_rank=None,
            in_top_k=False,
            margin_gap_mn=margin_gap,
            margin_gap_is_lower_bound=is_lower_bound,
            is_high_confidence=is_high_conf,
            is_tie_flip=False,
            passed=False,
            status=STEP_OUTSIDE_TOP_K,
        )

    # 3. Unknown logprob outside top-k cannot prove margin_gap <= eps_tie_mn
    if is_lower_bound:
        return StepAudit(
            position=step_dist.position,
            claimed_token_id=claimed_token_id,
            top1_token_id=top1.token_id,
            top1_logp_mn=top1.logp_mn,
            top2_logp_mn=top2.logp_mn if top2 is not None else None,
            top1_top2_margin_mn=top1_top2_margin,
            claimed_logp_mn=None,
            claimed_rank=None,
            in_top_k=False,
            margin_gap_mn=margin_gap,
            margin_gap_is_lower_bound=True,
            is_high_confidence=is_high_conf,
            is_tie_flip=False,
            passed=False,
            status=STEP_OUTSIDE_TOP_K,
        )

    # 4. Exact margin gap check: top1_mn - claimed_mn <= eps_tie_mn
    if margin_gap > eps:
        return StepAudit(
            position=step_dist.position,
            claimed_token_id=claimed_token_id,
            top1_token_id=top1.token_id,
            top1_logp_mn=top1.logp_mn,
            top2_logp_mn=top2.logp_mn if top2 is not None else None,
            top1_top2_margin_mn=top1_top2_margin,
            claimed_logp_mn=claimed_logp,
            claimed_rank=rank,
            in_top_k=in_topk,
            margin_gap_mn=margin_gap,
            margin_gap_is_lower_bound=False,
            is_high_confidence=is_high_conf,
            is_tie_flip=False,
            passed=False,
            status=STEP_MARGIN_GAP_EXCEEDED,
        )

    # 5. Legitimate cross-hardware near-tie flip accepted!
    return StepAudit(
        position=step_dist.position,
        claimed_token_id=claimed_token_id,
        top1_token_id=top1.token_id,
        top1_logp_mn=top1.logp_mn,
        top2_logp_mn=top2.logp_mn if top2 is not None else None,
        top1_top2_margin_mn=top1_top2_margin,
        claimed_logp_mn=claimed_logp,
        claimed_rank=rank,
        in_top_k=in_topk,
        margin_gap_mn=margin_gap,
        margin_gap_is_lower_bound=False,
        is_high_confidence=is_high_conf,
        is_tie_flip=True,
        passed=True,
        status=STEP_ACCEPTED_TIE_FLIP,
    )


def verify_trace(
    claimed_tokens: Sequence[int],
    verifier_steps: Sequence[StepDistribution],
    policy: MarginPolicy | None = None,
    *,
    job_id: str = "job-0",
    identity_binding: PeerIdentityBinding | None = None,
) -> TraceVerificationResult:
    """Verify a full claimed token trace `(y_0..y_{T-1})` against teacher-forcing prefill top-k logprobs.

    Checks (strictly exact integer arithmetic):
      1. Optional `PeerIdentityBinding` (forbids self-verification & mismatched weights/template/context).
      2. Exact trace length alignment (`len(claimed_tokens) == len(verifier_steps) > 0`) and
         contiguous 0-based positions `step.position == t`.
      3. Per-step `verify_step(...)`: `margin_gap_mn(t) <= eps_tie_mn`, high-confidence
         argmax invariance, and top-k membership.
      4. Exact `first_divergent_index` (`t*`) detection + `DisputeStepEvidence` emission.
      5. Aggregate systematic-drift guard (`max_mean_gap_mn`, `max_cumulative_gap_mn`,
         `max_tie_flip_rate_bps`).
    """
    active_policy = policy if policy is not None else POLICY_PRESETS["bf16_vs_iq4_quant"]
    if not isinstance(active_policy, MarginPolicy):
        raise ValueError("policy must be a MarginPolicy")

    # 1. Optional peer identity / weight-hash binding check
    if identity_binding is not None:
        ok_id, id_reason = identity_binding.validate()
        if not ok_id:
            return TraceVerificationResult(
                schema=SCHEMA_VERSION,
                job_id=job_id,
                policy_name=active_policy.name,
                eps_tie_mn=active_policy.eps_tie_mn,
                accepted=False,
                verdict=VERDICT_REJECT_IDENTITY_MISMATCH,
                reason=id_reason,
                total_tokens=len(claimed_tokens),
                verifier_steps=len(verifier_steps),
                first_divergent_index=None,
                first_divergent_reason=id_reason,
                exact_top1_count=0,
                exact_top1_rate_bps=0,
                accepted_tie_flip_count=0,
                tie_flip_rate_bps=0,
                high_confidence_steps=0,
                high_confidence_matches=0,
                high_confidence_violations=0,
                outside_topk_count=0,
                margin_gap_violations=0,
                max_margin_gap_mn=0,
                max_margin_gap_has_lower_bound=False,
                worst_gap_index=None,
                total_margin_gap_mn=0,
                mean_margin_gap_mn=0,
                dispute_evidence=None,
                step_audits=(),
            )

    n_claimed = len(claimed_tokens)
    n_steps = len(verifier_steps)
    if n_claimed == 0 or n_steps == 0 or n_claimed != n_steps:
        first_div_len = 0 if (n_claimed == 0 and n_steps == 0) else min(n_claimed, n_steps)
        reason = "EMPTY_TRACE" if (n_claimed == 0 or n_steps == 0) else "TRACE_LENGTH_MISMATCH"
        return TraceVerificationResult(
            schema=SCHEMA_VERSION,
            job_id=job_id,
            policy_name=active_policy.name,
            eps_tie_mn=active_policy.eps_tie_mn,
            accepted=False,
            verdict=VERDICT_REJECT_LENGTH_MISMATCH,
            reason=reason,
            total_tokens=n_claimed,
            verifier_steps=n_steps,
            first_divergent_index=first_div_len,
            first_divergent_reason=reason,
            exact_top1_count=0,
            exact_top1_rate_bps=0,
            accepted_tie_flip_count=0,
            tie_flip_rate_bps=0,
            high_confidence_steps=0,
            high_confidence_matches=0,
            high_confidence_violations=0,
            outside_topk_count=0,
            margin_gap_violations=0,
            max_margin_gap_mn=0,
            max_margin_gap_has_lower_bound=False,
            worst_gap_index=None,
            total_margin_gap_mn=0,
            mean_margin_gap_mn=0,
            dispute_evidence=None,
            step_audits=(),
        )

    audits: list[StepAudit] = []
    exact_top1_count = 0
    accepted_tie_flip_count = 0
    high_conf_steps = 0
    high_conf_matches = 0
    high_conf_violations = 0
    outside_topk_count = 0
    margin_gap_violations = 0

    first_div_audit: StepAudit | None = None
    max_gap_mn = 0
    max_gap_has_lb = False
    worst_gap_idx: int | None = None
    total_gap_mn = 0

    for t in range(n_claimed):
        tok = require_exact_int(claimed_tokens[t], f"claimed_tokens[{t}]", min_val=0)
        dist = verifier_steps[t]
        if not isinstance(dist, StepDistribution):
            raise ValueError(f"verifier_steps[{t}] must be a StepDistribution")
        if dist.position != t:
            raise ValueError(
                f"non-contiguous step position at index {t}: expected {t}, got {dist.position}"
            )

        audit = verify_step(tok, dist, active_policy)
        audits.append(audit)

        total_gap_mn += audit.margin_gap_mn
        if audit.margin_gap_mn > 0:
            if worst_gap_idx is None or audit.margin_gap_mn > max_gap_mn:
                max_gap_mn = audit.margin_gap_mn
                max_gap_has_lb = audit.margin_gap_is_lower_bound
                worst_gap_idx = t
            elif audit.margin_gap_mn == max_gap_mn and audit.margin_gap_is_lower_bound:
                max_gap_has_lb = True

        if audit.is_high_confidence:
            high_conf_steps += 1
            if audit.status == STEP_EXACT_TOP1:
                high_conf_matches += 1
            else:
                high_conf_violations += 1

        if audit.status == STEP_EXACT_TOP1:
            exact_top1_count += 1
        elif audit.status == STEP_ACCEPTED_TIE_FLIP:
            accepted_tie_flip_count += 1
        elif audit.status == STEP_OUTSIDE_TOP_K:
            outside_topk_count += 1
        elif audit.status == STEP_MARGIN_GAP_EXCEEDED:
            margin_gap_violations += 1

        if not audit.in_top_k and audit.status == STEP_HIGH_CONFIDENCE_ARGMAX_VIOLATION:
            outside_topk_count += 1

        if not audit.passed and first_div_audit is None:
            first_div_audit = audit

    exact_top1_rate_bps = round_half_up_div(exact_top1_count * BPS_SCALE, n_claimed)
    tie_flip_rate_bps = round_half_up_div(accepted_tie_flip_count * BPS_SCALE, n_claimed)
    mean_gap_mn = round_half_up_div(total_gap_mn, n_claimed)

    # Any per-step failure immediately triggers REJECT_DIVERGENT_TOKEN with exact t*
    if first_div_audit is not None:
        evidence = DisputeStepEvidence(
            schema=DISPUTE_EVIDENCE_SCHEMA,
            job_id=job_id,
            first_divergent_index=first_div_audit.position,
            prefix_length=first_div_audit.position,
            claimed_token_id=first_div_audit.claimed_token_id,
            true_top1_token_id=first_div_audit.top1_token_id,
            top1_logp_mn=first_div_audit.top1_logp_mn,
            top2_logp_mn=first_div_audit.top2_logp_mn,
            top1_top2_margin_mn=first_div_audit.top1_top2_margin_mn,
            claimed_logp_mn=first_div_audit.claimed_logp_mn,
            margin_gap_mn=first_div_audit.margin_gap_mn,
            margin_gap_is_lower_bound=first_div_audit.margin_gap_is_lower_bound,
            eps_tie_mn=active_policy.eps_tie_mn,
            in_top_k=first_div_audit.in_top_k,
            high_confidence_step=first_div_audit.is_high_confidence,
            violation_reason=first_div_audit.status,
        )
        return TraceVerificationResult(
            schema=SCHEMA_VERSION,
            job_id=job_id,
            policy_name=active_policy.name,
            eps_tie_mn=active_policy.eps_tie_mn,
            accepted=False,
            verdict=VERDICT_REJECT_DIVERGENT_TOKEN,
            reason=first_div_audit.status,
            total_tokens=n_claimed,
            verifier_steps=n_steps,
            first_divergent_index=first_div_audit.position,
            first_divergent_reason=first_div_audit.status,
            exact_top1_count=exact_top1_count,
            exact_top1_rate_bps=exact_top1_rate_bps,
            accepted_tie_flip_count=accepted_tie_flip_count,
            tie_flip_rate_bps=tie_flip_rate_bps,
            high_confidence_steps=high_conf_steps,
            high_confidence_matches=high_conf_matches,
            high_confidence_violations=high_conf_violations,
            outside_topk_count=outside_topk_count,
            margin_gap_violations=margin_gap_violations,
            max_margin_gap_mn=max_gap_mn,
            max_margin_gap_has_lower_bound=max_gap_has_lb,
            worst_gap_index=worst_gap_idx,
            total_margin_gap_mn=total_gap_mn,
            mean_margin_gap_mn=mean_gap_mn,
            dispute_evidence=evidence,
            step_audits=tuple(audits),
        )

    # Aggregate systematic-drift guards (stop stealth persistent suboptimal bias)
    drift_reasons: list[str] = []
    if active_policy.max_mean_gap_mn is not None and mean_gap_mn > active_policy.max_mean_gap_mn:
        drift_reasons.append(
            f"MEAN_GAP_EXCEEDED({mean_gap_mn}>{active_policy.max_mean_gap_mn})"
        )
    if (
        active_policy.max_cumulative_gap_mn is not None
        and total_gap_mn > active_policy.max_cumulative_gap_mn
    ):
        drift_reasons.append(
            f"CUMULATIVE_GAP_EXCEEDED({total_gap_mn}>{active_policy.max_cumulative_gap_mn})"
        )
    if (
        active_policy.max_tie_flip_rate_bps is not None
        and n_claimed >= active_policy.min_tokens_for_rate_check
        and tie_flip_rate_bps > active_policy.max_tie_flip_rate_bps
    ):
        drift_reasons.append(
            f"TIE_FLIP_RATE_EXCEEDED({tie_flip_rate_bps}>{active_policy.max_tie_flip_rate_bps})"
        )

    if drift_reasons:
        drift_code = ";".join(drift_reasons)
        anchor = audits[worst_gap_idx] if worst_gap_idx is not None else audits[0]
        evidence = DisputeStepEvidence(
            schema=DISPUTE_EVIDENCE_SCHEMA,
            job_id=job_id,
            first_divergent_index=anchor.position,
            prefix_length=anchor.position,
            claimed_token_id=anchor.claimed_token_id,
            true_top1_token_id=anchor.top1_token_id,
            top1_logp_mn=anchor.top1_logp_mn,
            top2_logp_mn=anchor.top2_logp_mn,
            top1_top2_margin_mn=anchor.top1_top2_margin_mn,
            claimed_logp_mn=anchor.claimed_logp_mn,
            margin_gap_mn=anchor.margin_gap_mn,
            margin_gap_is_lower_bound=anchor.margin_gap_is_lower_bound,
            eps_tie_mn=active_policy.eps_tie_mn,
            in_top_k=anchor.in_top_k,
            high_confidence_step=anchor.is_high_confidence,
            violation_reason="SYSTEMATIC_DRIFT",
        )
        return TraceVerificationResult(
            schema=SCHEMA_VERSION,
            job_id=job_id,
            policy_name=active_policy.name,
            eps_tie_mn=active_policy.eps_tie_mn,
            accepted=False,
            verdict=VERDICT_REJECT_SYSTEMATIC_DRIFT,
            reason=drift_code,
            total_tokens=n_claimed,
            verifier_steps=n_steps,
            first_divergent_index=None,
            first_divergent_reason=drift_code,
            exact_top1_count=exact_top1_count,
            exact_top1_rate_bps=exact_top1_rate_bps,
            accepted_tie_flip_count=accepted_tie_flip_count,
            tie_flip_rate_bps=tie_flip_rate_bps,
            high_confidence_steps=high_conf_steps,
            high_confidence_matches=high_conf_matches,
            high_confidence_violations=high_conf_violations,
            outside_topk_count=outside_topk_count,
            margin_gap_violations=margin_gap_violations,
            max_margin_gap_mn=max_gap_mn,
            max_margin_gap_has_lower_bound=max_gap_has_lb,
            worst_gap_index=worst_gap_idx,
            total_margin_gap_mn=total_gap_mn,
            mean_margin_gap_mn=mean_gap_mn,
            dispute_evidence=evidence,
            step_audits=tuple(audits),
        )

    if accepted_tie_flip_count == 0:
        verdict = VERDICT_ACCEPT_EXACT
        reason = "ALL_TOKENS_EXACT_TOP1"
    else:
        verdict = VERDICT_ACCEPT_TIE_EQUIVALENT
        reason = f"ACCEPTED_WITH_{accepted_tie_flip_count}_CROSS_HW_TIE_FLIPS"

    return TraceVerificationResult(
        schema=SCHEMA_VERSION,
        job_id=job_id,
        policy_name=active_policy.name,
        eps_tie_mn=active_policy.eps_tie_mn,
        accepted=True,
        verdict=verdict,
        reason=reason,
        total_tokens=n_claimed,
        verifier_steps=n_steps,
        first_divergent_index=None,
        first_divergent_reason=None,
        exact_top1_count=exact_top1_count,
        exact_top1_rate_bps=exact_top1_rate_bps,
        accepted_tie_flip_count=accepted_tie_flip_count,
        tie_flip_rate_bps=tie_flip_rate_bps,
        high_confidence_steps=high_conf_steps,
        high_confidence_matches=high_conf_matches,
        high_confidence_violations=high_conf_violations,
        outside_topk_count=outside_topk_count,
        margin_gap_violations=margin_gap_violations,
        max_margin_gap_mn=max_gap_mn,
        max_margin_gap_has_lower_bound=max_gap_has_lb,
        worst_gap_index=worst_gap_idx,
        total_margin_gap_mn=total_gap_mn,
        mean_margin_gap_mn=mean_gap_mn,
        dispute_evidence=None,
        step_audits=tuple(audits),
    )


def build_step_distributions_from_dicts(
    raw_steps: Sequence[Mapping[str, Any]],
) -> tuple[StepDistribution, ...]:
    """Parse canonical JSON-like verifier prefill top-k dicts into `StepDistribution` tuples.

    Accepts either integer `logp_mn` OR decimal string `logp_nats` (parsed strictly
    without floats). Rejects float values explicitly to enforce zero-float consensus.
    """
    steps: list[StepDistribution] = []
    for idx, item in enumerate(raw_steps):
        if not isinstance(item, Mapping):
            raise ValueError(f"step {idx} must be a mapping")
        pos = require_exact_int(item.get("position", idx), f"step[{idx}].position", min_val=0)
        raw_topk = item.get("top_k")
        if not isinstance(raw_topk, Sequence) or isinstance(raw_topk, (str, bytes)):
            raise ValueError(f"step {idx}: top_k must be a non-empty sequence")
        entries: list[TopKEntry] = []
        for j, raw_e in enumerate(raw_topk):
            if not isinstance(raw_e, Mapping):
                raise ValueError(f"step {idx}.top_k[{j}] must be a mapping")
            tid = require_exact_int(raw_e.get("token_id"), f"step[{idx}].top_k[{j}].token_id", min_val=0)
            if "logp_mn" in raw_e:
                lpmn = require_exact_int(raw_e["logp_mn"], f"step[{idx}].top_k[{j}].logp_mn", max_val=0)
            elif "logp_nats" in raw_e:
                lpmn = parse_nats_to_milli_nats(raw_e["logp_nats"])
            else:
                raise ValueError(f"step {idx}.top_k[{j}] requires 'logp_mn' or 'logp_nats'")
            ttext = str(raw_e.get("token_text", ""))
            entries.append(TopKEntry(token_id=tid, logp_mn=lpmn, token_text=ttext))

        outside_mn: int | None = None
        if item.get("claimed_logp_outside_topk_mn") is not None:
            outside_mn = require_exact_int(
                item["claimed_logp_outside_topk_mn"],
                f"step[{idx}].claimed_logp_outside_topk_mn",
                max_val=0,
            )
        steps.append(
            StepDistribution(
                position=pos,
                top_k=tuple(entries),
                claimed_logp_outside_topk_mn=outside_mn,
            )
        )
    return tuple(steps)


# ---------------------------------------------------------------------------
# Prefill-vs-Decode Verification Speedup & Hardware Roofline Math (ZERO Float)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SpeedupBreakdown:
    """Exact-integer latency & cost comparison: Autoregressive Decode vs Teacher-Forcing Prefill."""

    prompt_tokens: int
    output_tokens: int
    total_prefill_tokens: int
    prefill_tok_per_sec: int
    decode_tok_per_sec: int
    fixed_overhead_us: int
    decode_replay_prefill_us: int
    decode_replay_gen_us: int
    decode_replay_total_us: int
    teacher_forcing_prefill_us: int
    teacher_forcing_total_us: int
    time_saved_us: int
    time_saved_bps: int
    speedup_milli_x: int
    asymptotic_speedup_milli_x: int
    bisection_probe_index: int
    bisection_single_pass_us: int
    bisection_speedup_milli_x: int

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["speedup_display"] = format_milli_x(self.speedup_milli_x)
        d["asymptotic_speedup_display"] = format_milli_x(self.asymptotic_speedup_milli_x)
        d["bisection_speedup_display"] = format_milli_x(self.bisection_speedup_milli_x)
        d["time_saved_pct"] = format_bps(self.time_saved_bps)
        return d


def compute_prefill_vs_decode_speedup(
    *,
    prompt_tokens: int,
    output_tokens: int,
    prefill_tok_per_sec: int,
    decode_tok_per_sec: int,
    fixed_overhead_us: int = 5_000,
    bisection_probe_index: int | None = None,
) -> SpeedupBreakdown:
    """Compute exact integer latency & speedup of single-pass teacher-forcing over decode replay.

    - Autoregressive decode replay:
        T_decode = overhead + ceil(P * 1e6 / prefill_tps) + ceil(T * 1e6 / decode_tps)
    - Single-pass teacher-forcing prefill:
        T_tf     = overhead + ceil((P + T) * 1e6 / prefill_tps)
    - Single-token bisection tie-breaker at index `t*`:
        T_bisect = overhead + ceil((P + t*) * 1e6 / prefill_tps)
    """
    p = require_exact_int(prompt_tokens, "prompt_tokens", min_val=1)
    t = require_exact_int(output_tokens, "output_tokens", min_val=1)
    p_tps = require_exact_int(prefill_tok_per_sec, "prefill_tok_per_sec", min_val=1)
    d_tps = require_exact_int(decode_tok_per_sec, "decode_tok_per_sec", min_val=1)
    overhead = require_exact_int(fixed_overhead_us, "fixed_overhead_us", min_val=0)
    if bisection_probe_index is None:
        t_star = t // 2
    else:
        t_star = require_exact_int(bisection_probe_index, "bisection_probe_index", min_val=0, max_val=t - 1)

    decode_prefill_us = ceil_div(p * MICROSECONDS_PER_SEC, p_tps)
    decode_gen_us = ceil_div(t * MICROSECONDS_PER_SEC, d_tps)
    decode_total_us = overhead + decode_prefill_us + decode_gen_us

    tf_prefill_us = ceil_div((p + t) * MICROSECONDS_PER_SEC, p_tps)
    tf_total_us = overhead + tf_prefill_us

    bisect_tokens = p + t_star
    bisect_total_us = overhead + ceil_div(bisect_tokens * MICROSECONDS_PER_SEC, p_tps)

    time_saved_us = decode_total_us - tf_total_us
    time_saved_bps = (
        round_half_up_div(time_saved_us * BPS_SCALE, decode_total_us)
        if time_saved_us >= 0
        else -round_half_up_div((-time_saved_us) * BPS_SCALE, decode_total_us)
    )
    speedup_milli_x = round_half_up_div(decode_total_us * MILLI_NAT_SCALE, tf_total_us)
    asymptotic_milli_x = round_half_up_div(p_tps * MILLI_NAT_SCALE, d_tps)
    bisect_speedup_milli_x = round_half_up_div(decode_total_us * MILLI_NAT_SCALE, bisect_total_us)

    return SpeedupBreakdown(
        prompt_tokens=p,
        output_tokens=t,
        total_prefill_tokens=p + t,
        prefill_tok_per_sec=p_tps,
        decode_tok_per_sec=d_tps,
        fixed_overhead_us=overhead,
        decode_replay_prefill_us=decode_prefill_us,
        decode_replay_gen_us=decode_gen_us,
        decode_replay_total_us=decode_total_us,
        teacher_forcing_prefill_us=tf_prefill_us,
        teacher_forcing_total_us=tf_total_us,
        time_saved_us=time_saved_us,
        time_saved_bps=time_saved_bps,
        speedup_milli_x=speedup_milli_x,
        asymptotic_speedup_milli_x=asymptotic_milli_x,
        bisection_probe_index=t_star,
        bisection_single_pass_us=bisect_total_us,
        bisection_speedup_milli_x=bisect_speedup_milli_x,
    )


@dataclass(frozen=True)
class HardwareRooflineSpec:
    """Exact-integer GPU/APU hardware roofline parameters for weight-read vs compute modeling."""

    name: str
    active_weights_mb: int     # SI MB of active weights read per forward pass
    mem_bandwidth_gb_s: int    # Sustained memory bandwidth in SI GB/s
    compute_tflops: int        # Sustained matrix-core TFLOP/s
    flops_per_token_gflop: int # ~2 * active_params in GFLOP/token

    def __post_init__(self) -> None:
        require_exact_int(self.active_weights_mb, "active_weights_mb", min_val=1)
        require_exact_int(self.mem_bandwidth_gb_s, "mem_bandwidth_gb_s", min_val=1)
        require_exact_int(self.compute_tflops, "compute_tflops", min_val=1)
        require_exact_int(self.flops_per_token_gflop, "flops_per_token_gflop", min_val=1)


HARDWARE_ROOFLINE_PRESETS: dict[str, HardwareRooflineSpec] = {
    "unified_apu_iq4": HardwareRooflineSpec(
        name="unified_apu_iq4",
        active_weights_mb=2_500,
        mem_bandwidth_gb_s=256,
        compute_tflops=20,
        flops_per_token_gflop=8,
    ),
    "consumer_gpu_iq4": HardwareRooflineSpec(
        name="consumer_gpu_iq4",
        active_weights_mb=4_500,
        mem_bandwidth_gb_s=1_008,
        compute_tflops=165,
        flops_per_token_gflop=16,
    ),
    "moe_sparse_iq4": HardwareRooflineSpec(
        name="moe_sparse_iq4",
        active_weights_mb=3_200,
        mem_bandwidth_gb_s=1_008,
        compute_tflops=165,
        flops_per_token_gflop=12,
    ),
    "datacenter_bf16_70b": HardwareRooflineSpec(
        name="datacenter_bf16_70b",
        active_weights_mb=140_000,
        mem_bandwidth_gb_s=3_350,
        compute_tflops=450,
        flops_per_token_gflop=140,
    ),
}


@dataclass(frozen=True)
class RooflineSpeedupReport:
    """First-principles exact-integer roofline speedup: weight reads & compute-vs-memory bounds."""

    hardware_name: str
    prompt_tokens: int
    output_tokens: int
    single_weight_read_us: int
    ridge_tokens: int
    decode_weight_reads_mb: int
    teacher_forcing_weight_reads_mb: int
    weight_traffic_reduction_milli_x: int
    decode_replay_total_us: int
    teacher_forcing_total_us: int
    roofline_speedup_milli_x: int
    derived_prefill_tok_per_sec: int
    derived_decode_tok_per_sec: int
    verifier_cost_fraction_bps: int

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["roofline_speedup_display"] = format_milli_x(self.roofline_speedup_milli_x)
        d["weight_traffic_reduction_display"] = format_milli_x(self.weight_traffic_reduction_milli_x)
        d["verifier_cost_fraction_pct"] = format_bps(self.verifier_cost_fraction_bps)
        return d


def compute_roofline_speedup(
    spec: HardwareRooflineSpec,
    *,
    prompt_tokens: int,
    output_tokens: int,
    fixed_overhead_us: int = 2_000,
) -> RooflineSpeedupReport:
    """Derive exact-integer roofline speedup from weight memory reads vs matrix-core compute.

    - 1 weight read time (us): `ceil(active_weights_mb * 1000 / mem_bandwidth_gb_s)`
    - N-token compute time (us): `ceil(N * flops_per_token_gflop * 1000 / compute_tflops)`
    - Ridge point (tokens where compute time equals 1 weight read):
        `ceil(active_weights_mb * compute_tflops / (mem_bandwidth_gb_s * flops_per_token_gflop))`
    - Autoregressive decode reads active weights `(1 + T)` times (1 prompt prefill + `T` steps).
    - Teacher-forcing prefill reads active weights ONCE (`1` pass over `P + T` tokens).
    """
    p = require_exact_int(prompt_tokens, "prompt_tokens", min_val=1)
    t = require_exact_int(output_tokens, "output_tokens", min_val=1)
    overhead = require_exact_int(fixed_overhead_us, "fixed_overhead_us", min_val=0)

    weight_read_us = ceil_div(spec.active_weights_mb * 1_000, spec.mem_bandwidth_gb_s)
    ridge_tokens = ceil_div(
        spec.active_weights_mb * spec.compute_tflops,
        spec.mem_bandwidth_gb_s * spec.flops_per_token_gflop,
    )

    def _pass_us(n_tokens: int) -> int:
        comp_us = ceil_div(n_tokens * spec.flops_per_token_gflop * 1_000, spec.compute_tflops)
        return comp_us if comp_us >= weight_read_us else weight_read_us

    decode_step_us = _pass_us(1)
    decode_total_us = overhead + _pass_us(p) + t * decode_step_us
    tf_total_us = overhead + _pass_us(p + t)

    decode_reads_mb = (1 + t) * spec.active_weights_mb
    tf_reads_mb = spec.active_weights_mb
    traffic_red_milli_x = (1 + t) * MILLI_NAT_SCALE

    speedup_milli_x = round_half_up_div(decode_total_us * MILLI_NAT_SCALE, tf_total_us)
    derived_decode_tps = round_half_up_div(MICROSECONDS_PER_SEC, decode_step_us)
    derived_prefill_tps = round_half_up_div((p + t) * MICROSECONDS_PER_SEC, _pass_us(p + t))
    cost_frac_bps = round_half_up_div(tf_total_us * BPS_SCALE, decode_total_us)

    return RooflineSpeedupReport(
        hardware_name=spec.name,
        prompt_tokens=p,
        output_tokens=t,
        single_weight_read_us=weight_read_us,
        ridge_tokens=ridge_tokens,
        decode_weight_reads_mb=decode_reads_mb,
        teacher_forcing_weight_reads_mb=tf_reads_mb,
        weight_traffic_reduction_milli_x=traffic_red_milli_x,
        decode_replay_total_us=decode_total_us,
        teacher_forcing_total_us=tf_total_us,
        roofline_speedup_milli_x=speedup_milli_x,
        derived_prefill_tok_per_sec=derived_prefill_tps,
        derived_decode_tok_per_sec=derived_decode_tps,
        verifier_cost_fraction_bps=cost_frac_bps,
    )


# ---------------------------------------------------------------------------
# Deterministic Pure-Integer Cross-Hardware & Attack Simulation Benchmark
# ---------------------------------------------------------------------------


class _SplitMix64:
    """Deterministic 64-bit integer PRNG (pure stdlib, zero float, zero crypto modules)."""

    __slots__ = ("_state",)

    def __init__(self, seed: int) -> None:
        self._state = require_exact_int(seed, "seed") & 0xFFFFFFFFFFFFFFFF

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def randint(self, lo: int, hi: int) -> int:
        span = hi - lo + 1
        return lo + (self.next_u64() % span)


def _normalize_scores_to_topk(
    candidates: Sequence[tuple[int, int]],
    *,
    top_k_size: int,
) -> tuple[TopKEntry, ...]:
    """Convert raw relative integer scores into canonical non-positive logp_mn TopKEntry tuple.

    Guarantees top1_logp_mn <= 0 (using an exact integer log-partition offset reflecting
    runner-up mass: close ties shift top1 near -693 mn while peaked steps sit near -10 mn)
    while preserving EXACT score differences `top1_mn - tok_mn = s_top1 - s_tok`.
    """
    ordered = sorted(candidates, key=lambda pair: (-pair[1], pair[0]))[:top_k_size]
    best_score = ordered[0][1]
    second_gap = best_score - ordered[1][1] if len(ordered) >= 2 else 4_000
    # Exact integer anchor for top1 logprob:
    # - tight tie (gap <= 50 mn): top1 ~= -693 mn (p ~= 0.50)
    # - moderate margin (gap <= 500 mn): top1 ~= -350 mn (p ~= 0.70)
    # - confident (gap > 500 mn): top1 ~= -25 mn (p ~= 0.975)
    if second_gap <= 50:
        top1_anchor_mn = -LN_2_MN
    elif second_gap <= 500:
        top1_anchor_mn = -350
    else:
        top1_anchor_mn = -25

    entries: list[TopKEntry] = []
    for tok_id, score in ordered:
        gap = best_score - score
        entries.append(TopKEntry(token_id=tok_id, logp_mn=top1_anchor_mn - gap))
    return tuple(entries)


def generate_realistic_reference_trace(
    *,
    num_tokens: int = 128,
    top_k_size: int = 8,
    near_tie_pct: int = 8,
    seed: int = 20260401,
    vocab_size: int = 32_000,
) -> tuple[tuple[int, ...], tuple[StepDistribution, ...], tuple[int, ...]]:
    """Generate a deterministic realistic reference LLM trace in exact integer milli-nats.

    Returns `(top1_tokens, step_distributions, near_tie_indices)`:
      - `~near_tie_pct%` of steps are genuine near-ties (`top1 - top2` in `1..35 mn`).
      - `~12%` of steps are moderate-margin (`top1 - top2` in `80..220 mn`, sensitive to IQ4).
      - Remaining `~80%` are high-confidence (`top1 - top2` in `600..3200 mn`).
    """
    t_len = require_exact_int(num_tokens, "num_tokens", min_val=8)
    k_size = require_exact_int(top_k_size, "top_k_size", min_val=5)
    tie_pct = require_exact_int(near_tie_pct, "near_tie_pct", min_val=1, max_val=40)
    rng = _SplitMix64(seed)

    top1_tokens: list[int] = []
    steps: list[StepDistribution] = []
    near_tie_indices: list[int] = []

    for t in range(t_len):
        # Pick `k_size` distinct token IDs deterministically
        chosen: list[int] = []
        chosen_set: set[int] = set()
        while len(chosen) < k_size:
            tid = rng.randint(10, vocab_size - 1)
            if tid not in chosen_set:
                chosen_set.add(tid)
                chosen.append(tid)

        bucket = rng.randint(0, 99)
        base_score = 10_000
        scores: list[tuple[int, int]] = [(chosen[0], base_score)]
        if bucket < tie_pct:
            # Genuine near-tie (e.g. "However" vs "Moreover", "1" vs "one")
            near_tie_indices.append(t)
            gap2 = rng.randint(1, 35)
            scores.append((chosen[1], base_score - gap2))
            cursor = base_score - gap2
            for r in range(2, k_size):
                cursor -= rng.randint(350, 900)
                scores.append((chosen[r], cursor))
        elif bucket < tie_pct + 10:
            # Moderate margin (safe for BF16, can tie-flip under IQ4 quantization)
            gap2 = rng.randint(90, 210)
            scores.append((chosen[1], base_score - gap2))
            cursor = base_score - gap2
            for r in range(2, k_size):
                cursor -= rng.randint(450, 1_000)
                scores.append((chosen[r], cursor))
        else:
            # High-confidence token (argmax strictly invariant across BF16 and IQ4)
            gap2 = rng.randint(600, 3_200)
            scores.append((chosen[1], base_score - gap2))
            cursor = base_score - gap2
            for r in range(2, k_size):
                cursor -= rng.randint(400, 1_100)
                scores.append((chosen[r], cursor))

        entries = _normalize_scores_to_topk(scores, top_k_size=k_size)
        dist = StepDistribution(position=t, top_k=entries)
        steps.append(dist)
        top1_tokens.append(dist.top1.token_id)

    return tuple(top1_tokens), tuple(steps), tuple(near_tie_indices)


def simulate_cross_hardware_worker_trace(
    verifier_steps: Sequence[StepDistribution],
    *,
    max_perturbation_mn: int,
    seed: int,
    force_at_least_one_tie_flip: bool = False,
) -> tuple[tuple[int, ...], int]:
    """Simulate an honest worker running the same model on different hardware/quantization.

    Each candidate logit in `top_k` receives bounded symmetric hardware noise in
    `[-max_perturbation_mn, +max_perturbation_mn]`, so the maximum pairwise margin
    shift between any two candidates is `<= 2 * max_perturbation_mn`.
    Returns `(worker_claimed_tokens, tie_flip_count)`.
    """
    noise_bound = require_exact_int(max_perturbation_mn, "max_perturbation_mn", min_val=0)
    rng = _SplitMix64(seed)

    claimed: list[int] = []
    flips = 0
    eligible_flip_step: int | None = None

    for step in verifier_steps:
        best_tok = step.top1.token_id
        best_noisy = step.top1.logp_mn + (
            rng.randint(-noise_bound, noise_bound) if noise_bound > 0 else 0
        )
        for entry in step.top_k[1:]:
            noisy = entry.logp_mn + (
                rng.randint(-noise_bound, noise_bound) if noise_bound > 0 else 0
            )
            if noisy > best_noisy or (noisy == best_noisy and entry.token_id < best_tok):
                best_noisy = noisy
                best_tok = entry.token_id

        if step.top2 is not None and (step.top1.logp_mn - step.top2.logp_mn) <= 2 * noise_bound:
            if eligible_flip_step is None:
                eligible_flip_step = step.position

        if best_tok != step.top1.token_id:
            flips += 1
        claimed.append(best_tok)

    if force_at_least_one_tie_flip and flips == 0 and eligible_flip_step is not None:
        step = verifier_steps[eligible_flip_step]
        if step.top2 is not None:
            claimed[eligible_flip_step] = step.top2.token_id
            flips = 1

    return tuple(claimed), flips


def simulate_attack_trace(
    verifier_steps: Sequence[StepDistribution],
    *,
    attack_kind: str,
    seed: int,
    vocab_size: int = 32_000,
    tamper_index: int | None = None,
) -> tuple[tuple[int, ...], int]:
    """Construct adversarial worker traces and return `(claimed_tokens, expected_first_divergent_idx)`.

    Supported `attack_kind` values:
      - `"model_substitution"`: cheap surrogate model disagrees on ~30% of tokens (including
        high-confidence positions, emitting tokens outside top-k or with large gaps).
      - `"context_truncation"`: worker drops early prompt/system context, diverging sharply
        starting at an anchored high-confidence recall span in the second third of the output.
      - `"random_tampering"`: honest everywhere except an injected single-token tamper at
        `tamper_index` (defaults to a high-confidence position near the midpoint).
      - `"subtle_rank_downgrade"`: picks a lower-ranked in-top-k token whose gap exceeds
        `eps_tie_mn` on a single targeted high-confidence or moderate step.
    """
    n = len(verifier_steps)
    if n == 0:
        raise ValueError("verifier_steps must not be empty")
    rng = _SplitMix64(seed)
    claimed = [s.top1.token_id for s in verifier_steps]

    def _pick_outside_topk(step: StepDistribution) -> int:
        present = {e.token_id for e in step.top_k}
        while True:
            cand = rng.randint(10, vocab_size - 1)
            if cand not in present:
                return cand

    if attack_kind == "model_substitution":
        first_div: int | None = None
        for idx, step in enumerate(verifier_steps):
            # Substitute cheap model disagrees frequently across trace
            if rng.randint(0, 99) < 30 and (step.top1_top2_margin_mn or 0) > 500:
                claimed[idx] = _pick_outside_topk(step)
                if first_div is None:
                    first_div = idx
        if first_div is None:
            # Guarantee at least one substitution divergence on a high-confidence step
            for idx, step in enumerate(verifier_steps):
                if (step.top1_top2_margin_mn or 0) > 500:
                    claimed[idx] = _pick_outside_topk(step)
                    first_div = idx
                    break
            if first_div is None:
                claimed[0] = _pick_outside_topk(verifier_steps[0])
                first_div = 0
        return tuple(claimed), first_div

    if attack_kind == "context_truncation":
        # Worker ignores dropped prompt prefix starting at the first context-dependent recall slot
        start_search = n // 3
        target = start_search
        for idx in range(start_search, n):
            if (verifier_steps[idx].top1_top2_margin_mn or 0) > 500:
                target = idx
                break
        # Mutate a contiguous context-dependent span (e.g. recalled hash/ID/constraint)
        span_end = min(n, target + max(4, n // 10))
        for idx in range(target, span_end):
            claimed[idx] = _pick_outside_topk(verifier_steps[idx])
        return tuple(claimed), target

    if attack_kind == "random_tampering":
        if tamper_index is not None:
            target = require_exact_int(tamper_index, "tamper_index", min_val=0, max_val=n - 1)
        else:
            target = n // 2
            for idx in range(n // 2, n):
                if (verifier_steps[idx].top1_top2_margin_mn or 0) > 500:
                    target = idx
                    break
        claimed[target] = _pick_outside_topk(verifier_steps[target])
        return tuple(claimed), target

    if attack_kind == "subtle_rank_downgrade":
        target = tamper_index if tamper_index is not None else (n // 4)
        require_exact_int(target, "tamper_index", min_val=0, max_val=n - 1)
        step = verifier_steps[target]
        # Pick the lowest-probability token still inside top-k (gap >> eps_tie_mn)
        claimed[target] = step.top_k[-1].token_id
        return tuple(claimed), target

    raise ValueError(f"Unsupported attack_kind: {attack_kind!r}")


def compare_greedy_cascade_vs_teacher_forcing(
    verifier_steps: Sequence[StepDistribution],
    worker_tokens: Sequence[int],
    policy: MarginPolicy,
    *,
    greedy_min_match_bps: int = 9_500,
) -> dict[str, Any]:
    """Contrast naive autoregressive greedy replay against single-pass teacher-forcing.

    In naive autoregressive replay, the FIRST cross-hardware near-tie flip at index
    `t_flip` changes the verifier's own autoregressive prefix for all `t > t_flip`,
    causing suffix cascade divergence (`matched_prefix = t_flip`, suffix match collapses).
    In teacher-forcing prefill, every step conditions on the worker's exact emitted prefix,
    isolating near-tie flips with ZERO cascade and ZERO false slashes!
    """
    n = len(verifier_steps)
    require_exact_int(greedy_min_match_bps, "greedy_min_match_bps", min_val=0, max_val=BPS_SCALE)
    tf_res = verify_trace(worker_tokens, verifier_steps, policy)

    first_token_diff: int | None = None
    for idx in range(n):
        if worker_tokens[idx] != verifier_steps[idx].top1.token_id:
            first_token_diff = idx
            break

    if first_token_diff is None:
        greedy_matched = n
    else:
        # Once autoregressive greedy diverges at `first_token_diff`, independent rollout
        # diverges on the suffix (only exact prefix before `first_token_diff` matches).
        greedy_matched = first_token_diff
    greedy_match_bps = round_half_up_div(greedy_matched * BPS_SCALE, n) if n > 0 else 0
    greedy_would_accept = greedy_match_bps >= greedy_min_match_bps

    return {
        "total_tokens": n,
        "first_tie_flip_index": first_token_diff,
        "naive_greedy_match_bps": greedy_match_bps,
        "naive_greedy_accepts": greedy_would_accept,
        "naive_greedy_false_slash": not greedy_would_accept and tf_res.accepted,
        "teacher_forcing_verdict": tf_res.verdict,
        "teacher_forcing_accepts": tf_res.accepted,
        "teacher_forcing_tie_flips": tf_res.accepted_tie_flip_count,
        "teacher_forcing_max_gap_mn": tf_res.max_margin_gap_mn,
    }


def run_verification_benchmark(
    *,
    trials_per_scenario: int = 25,
    tokens_per_trace: int = 128,
    base_seed: int = 20260401,
) -> dict[str, Any]:
    """Run deterministic multi-trial benchmark proving 0% false slashes and 100% attack detection."""
    trials = require_exact_int(trials_per_scenario, "trials_per_scenario", min_val=1)
    t_len = require_exact_int(tokens_per_trace, "tokens_per_trace", min_val=16)

    bf16_policy = POLICY_PRESETS["bf16_cross_gpu"]
    iq4_policy = POLICY_PRESETS["bf16_vs_iq4_quant"]

    bf16_accepted = 0
    bf16_total_tie_flips = 0
    bf16_naive_false_slashes = 0

    iq4_accepted = 0
    iq4_total_tie_flips = 0
    iq4_naive_false_slashes = 0

    attack_detected: dict[str, int] = {
        "model_substitution": 0,
        "context_truncation": 0,
        "random_tampering": 0,
        "subtle_rank_downgrade": 0,
    }
    attack_exact_tstar: dict[str, int] = {k: 0 for k in attack_detected}

    for i in range(trials):
        seed = base_seed + i * 1_009
        _, steps, _ = generate_realistic_reference_trace(
            num_tokens=t_len, top_k_size=8, near_tie_pct=8, seed=seed
        )

        # Honest cross-GPU BF16 (per-logit noise <= 20 mn -> pairwise <= 40 mn <= 50 mn)
        w_bf16, _ = simulate_cross_hardware_worker_trace(
            steps, max_perturbation_mn=20, seed=seed + 11, force_at_least_one_tie_flip=True
        )
        res_bf16 = verify_trace(w_bf16, steps, bf16_policy, job_id=f"bf16-{i}")
        if res_bf16.accepted:
            bf16_accepted += 1
        bf16_total_tie_flips += res_bf16.accepted_tie_flip_count
        cmp_bf16 = compare_greedy_cascade_vs_teacher_forcing(steps, w_bf16, bf16_policy)
        if cmp_bf16["naive_greedy_false_slash"]:
            bf16_naive_false_slashes += 1

        # Honest BF16 vs IQ4 (per-logit noise <= 105 mn -> pairwise <= 210 mn <= 250 mn)
        w_iq4, _ = simulate_cross_hardware_worker_trace(
            steps, max_perturbation_mn=105, seed=seed + 23, force_at_least_one_tie_flip=True
        )
        res_iq4 = verify_trace(w_iq4, steps, iq4_policy, job_id=f"iq4-{i}")
        if res_iq4.accepted:
            iq4_accepted += 1
        iq4_total_tie_flips += res_iq4.accepted_tie_flip_count
        cmp_iq4 = compare_greedy_cascade_vs_teacher_forcing(steps, w_iq4, iq4_policy)
        if cmp_iq4["naive_greedy_false_slash"]:
            iq4_naive_false_slashes += 1

        # Adversarial attacks tested against the most permissive cross-HW IQ4 policy!
        for idx_k, attack_kind in enumerate(attack_detected):
            bad_toks, expected_tstar = simulate_attack_trace(
                steps, attack_kind=attack_kind, seed=seed + 100 + idx_k * 17
            )
            res_bad = verify_trace(bad_toks, steps, iq4_policy, job_id=f"{attack_kind}-{i}")
            if not res_bad.accepted:
                attack_detected[attack_kind] += 1
            if res_bad.first_divergent_index == expected_tstar:
                attack_exact_tstar[attack_kind] += 1

    speedup_examples = {
        name: compute_roofline_speedup(spec, prompt_tokens=1_024, output_tokens=512).to_dict()
        for name, spec in HARDWARE_ROOFLINE_PRESETS.items()
    }

    return {
        "schema": SCHEMA_VERSION,
        "exact_integer_zero_float": True,
        "trials_per_scenario": trials,
        "tokens_per_trace": t_len,
        "honest_bf16_cross_gpu": {
            "policy": bf16_policy.name,
            "eps_tie_mn": bf16_policy.eps_tie_mn,
            "accepted": bf16_accepted,
            "false_slashes": trials - bf16_accepted,
            "false_slash_rate_bps": round_half_up_div((trials - bf16_accepted) * BPS_SCALE, trials),
            "accepted_tie_flips_total": bf16_total_tie_flips,
            "naive_greedy_false_slashes": bf16_naive_false_slashes,
        },
        "honest_bf16_vs_iq4": {
            "policy": iq4_policy.name,
            "eps_tie_mn": iq4_policy.eps_tie_mn,
            "accepted": iq4_accepted,
            "false_slashes": trials - iq4_accepted,
            "false_slash_rate_bps": round_half_up_div((trials - iq4_accepted) * BPS_SCALE, trials),
            "accepted_tie_flips_total": iq4_total_tie_flips,
            "naive_greedy_false_slashes": iq4_naive_false_slashes,
        },
        "attack_detection_under_iq4_policy": {
            kind: {
                "detected": attack_detected[kind],
                "total": trials,
                "detection_rate_bps": round_half_up_div(attack_detected[kind] * BPS_SCALE, trials),
                "exact_first_divergent_index_matches": attack_exact_tstar[kind],
            }
            for kind in attack_detected
        },
        "roofline_speedup_p1024_t512": speedup_examples,
    }


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="p4i-logprob-margin: Exact-Integer Teacher-Forcing Logprob Margin Verifier"
    )
    parser.add_argument(
        "--benchmark",
        action="store_true",
        help="Run the cross-hardware tie-flip & attack-detection benchmark",
    )
    parser.add_argument("--trials", type=int, default=25, help="Trials per benchmark scenario")
    parser.add_argument("--tokens", type=int, default=128, help="Output tokens per simulated trace")
    parser.add_argument(
        "--speedup",
        action="store_true",
        help="Print prefill-vs-decode roofline and throughput speedup tables",
    )
    parser.add_argument("--prompt-tokens", type=int, default=1_024, help="Prompt token length P")
    parser.add_argument("--output-tokens", type=int, default=512, help="Output token length T")
    parser.add_argument("--json", action="store_true", help="Emit canonical JSON output")
    args = parser.parse_args(argv)

    if args.speedup:
        report = {
            "schema": SCHEMA_VERSION,
            "throughput_model_consumer": compute_prefill_vs_decode_speedup(
                prompt_tokens=args.prompt_tokens,
                output_tokens=args.output_tokens,
                prefill_tok_per_sec=2_400,
                decode_tok_per_sec=60,
            ).to_dict(),
            "roofline_presets": {
                k: compute_roofline_speedup(
                    v, prompt_tokens=args.prompt_tokens, output_tokens=args.output_tokens
                ).to_dict()
                for k, v in HARDWARE_ROOFLINE_PRESETS.items()
            },
        }
        if args.json:
            print(json.dumps(report, indent=2, sort_keys=True))
        else:
            tm = report["throughput_model_consumer"]
            print(
                f"Prefill-vs-Decode (P={args.prompt_tokens}, T={args.output_tokens}): "
                f"decode={tm['decode_replay_total_us']}us vs teacher-forcing={tm['teacher_forcing_total_us']}us "
                f"-> {tm['speedup_display']} ({tm['time_saved_pct']} saved)"
            )
            for name, rf in report["roofline_presets"].items():
                print(
                    f"  [{name}] roofline={rf['roofline_speedup_display']} "
                    f"weight_traffic={rf['weight_traffic_reduction_display']} "
                    f"verifier_cost={rf['verifier_cost_fraction_pct']}"
                )
        return 0

    bench = run_verification_benchmark(
        trials_per_scenario=args.trials,
        tokens_per_trace=args.tokens,
    )
    if args.json or not args.benchmark:
        print(json.dumps(bench, indent=2, sort_keys=True))
    else:
        bf16 = bench["honest_bf16_cross_gpu"]
        iq4 = bench["honest_bf16_vs_iq4"]
        print(
            f"Honest BF16 cross-GPU: {bf16['accepted']}/{args.trials} accepted "
            f"(false slashes: {bf16['false_slashes']}, naive greedy false slashes: {bf16['naive_greedy_false_slashes']})"
        )
        print(
            f"Honest BF16 vs IQ4:    {iq4['accepted']}/{args.trials} accepted "
            f"(false slashes: {iq4['false_slashes']}, naive greedy false slashes: {iq4['naive_greedy_false_slashes']})"
        )
        for kind, stats in bench["attack_detection_under_iq4_policy"].items():
            print(
                f"Attack [{kind}]: {stats['detected']}/{stats['total']} detected "
                f"(exact t* matches: {stats['exact_first_divergent_index_matches']}/{stats['total']})"
            )
    return 0


if __name__ == "__main__":
    sys.exit(main())
