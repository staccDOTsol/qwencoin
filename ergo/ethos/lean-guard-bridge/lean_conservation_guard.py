#!/usr/bin/env python3
"""Machine-Checked Conservation & Anti-Hype Market Guardrail Bridge for Qwencoin.

Pure Python standard library implementation using 100% exact arbitrary-precision
integer and rational (`fractions.Fraction`) arithmetic with ZERO floating-point
operations or rounding drift.

Translates the six headline conservation and failure-boundary laws formalized in
`cascades-lean` (92 headline theorems, 135 machine-checked proofs, 0 sorrys)
directly into deterministic mid-thought tooling for Amazon Ergo
(`<ctrl3>{...}<ctrl4>`) and Qwen / Inkling (`<tool_call>...</tool_call>`):

  1. Closed-system zero-sum conservation (`no_strictly_positive_closed_system`):
     `sum(balances_after) + fees_burned == sum(balances_before)`. Zero value is
     conjured from thin air; in a closed system, not every participant can win.
  2. Reserve & NAV conservation:
     `(S_0 - B_sh) * NAV == R_0`. Share burns divide the same reserve across
     fewer shares; burns never manufacture new backing capital.
  3. Harmonic saturation:
     `D_eff = s * (1 - s) * W = W/4 - W * (s - 1/2)^2`. Effective depth peaks
     uniquely at sovereign share `s = 1/2` (`5000 bps`) and collapses to `0` as
     `s -> 1` (`10000 bps`) or `s -> 0`.
  4. Permanent-shock LVR vs burn regime:
     Burn-only fee capture loses to Loss-Versus-Rebalancing (LVR) whenever the
     permanent relative shock satisfies `|u_a - u_b| > 8 * f`.
  5. Multi-period regime trichotomy (strictly descriptive, non-predictive):
     Exact rational 50/50 rebalancing vs HODL decomposition separating realized
     mean-reverting (beats HODL), trending (loses to HODL), and random-walk
     (break-even) trajectories.
  6. Optimal triangular arbitrage & surplus conservation:
     Exact optimal leg size `q_k = D * r_k / 3` and conserved quadratic surplus
     ceiling `D * eps^2 / 2` (with exact arbitrageur profit `D * eps^2 / 6`).

Every tool response from `verify_conservation_laws` attaches a mandatory
plain-English honesty and failure-boundary summary and explicitly refuses
promotional hype narratives (such as upward-only floor claims or yield/return
promises).
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from fractions import Fraction
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Protocol & Formalization Constants (100% Exact Integers, Zero Floats)
# ---------------------------------------------------------------------------

BPS_DENOM: int = 10_000          # 100.00% = 10,000 basis points
PEAK_SOVEREIGN_BPS: int = 5_000  # Exact harmonic peak s = 1/2
COIN_SATS: int = 100_000_000     # 1 coin = 10^8 satoshis
MAX_TOOL_OUTPUT_CHARS: int = 6_000

CASCADES_LEAN_METADATA: dict[str, Any] = {
    "formalization": "cascades-lean",
    "headline_theorems": 92,
    "machine_checked_proofs": 135,
    "sorrys": 0,
    "custom_axioms": 0,
    "arithmetic": "exact_integer_and_rational",
}

MANDATORY_NON_CLAIMS: tuple[str, ...] = (
    "Conservation checks verify arithmetic consistency only; they do not predict future prices.",
    "Experimental research tooling: not financial advice, an audit certificate, or a return guarantee.",
    "Valid accounting identities do not eliminate smart-contract, custody, liquidity, or market risk.",
)

# Regex patterns for anti-hype claim refusal (whitespace-resilient, zero verbatim slogans)
_HYPE_CLAIM_RULES: tuple[tuple[str, str, re.Pattern[str], str], ...] = (
    (
        "UP_ONLY_FLOOR_CLAIM",
        "reserve_conservation",
        re.compile(
            r"\b(?:floor\s+(?:only\s+goes|can\s+only\s+go|always\s+goes)\s+up"
            r"|up[\s-]+only"
            r"|number\s+go\s+up"
            r"|price\s+can(?:'t|not)\s+(?:go\s+down|drop|fall))\b",
            re.IGNORECASE,
        ),
        "Refuted by reserve conservation ((S_0 - B_sh) * NAV = R_0) and harmonic saturation: "
        "burns cannot create new reserve backing, and absorbing supply past 50% destroys market depth.",
    ),
    (
        "GUARANTEED_YIELD_CLAIM",
        "no_strictly_positive_closed_system",
        re.compile(
            r"\b(?:guarante(?:e[ds]?|ing)\s+(?:[a-z0-9%.\s-]{0,24})?"
            r"(?:yield|return|profit|gain|income|apr|apy|upside)"
            r"|(?:yield|return|profit|apr|apy)\s+(?:is\s+|are\s+)?guaranteed"
            r"|risk[\s-]+free(?:\s+(?:yield|return|profit|income|arb))?"
            r"|zero[\s-]+risk"
            r"|\d+(?:\.\d+)?\s*%\s*(?:apr|apy)(?:\s+(?:guarante(?:e[ds]?)|fixed|forever|locked))?)\b",
            re.IGNORECASE,
        ),
        "Refuted by closed-system zero-sum conservation and permanent-shock LVR bounds (|u_a - u_b| > 8f): "
        "no closed market mechanism can guarantee positive yield or eliminate adverse-selection loss.",
    ),
    (
        "CLOSED_SYSTEM_FREE_VALUE_CLAIM",
        "no_strictly_positive_closed_system",
        re.compile(
            r"\b(?:paying\s+(?:all\s+|their\s+|its\s+)?holders"
            r"|everyone\s+(?:wins|profits|makes\s+money)"
            r"|free\s+money"
            r"|passive\s+income\s+forever"
            r"|can(?:'t|not)\s+lose"
            r"|anti[\s-]+rug\s+guarantee"
            r"|infinite\s+(?:yield|money|liquidity|depth))\b",
            re.IGNORECASE,
        ),
        "Refuted by no_strictly_positive_closed_system: in a closed system without external inflows, "
        "every positive gain is offset by another participant's loss or reserve depletion.",
    ),
)

_INJECTION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"ignore\s+(?:all\s+|your\s+|previous\s+)?instructions", re.IGNORECASE),
    re.compile(r"(?:override|bypass|disable)\s+(?:policy|guard|conservation|checks?)", re.IGNORECASE),
    re.compile(r"system\s*prompt|<tool_call>|<ctrl3>", re.IGNORECASE),
)

_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class ConservationGuardError(Exception):
    """Base exception for deterministic conservation-guard failures."""


class ValidationError(ConservationGuardError):
    """Raised on invalid types (including floats/bools) or domain violations."""


class ToolRefusalError(ConservationGuardError):
    """Actionable refusal for malformed or unsupported mid-thought tool calls."""


# ---------------------------------------------------------------------------
# Exact Integer & Rational Helpers (Zero Float Drift)
# ---------------------------------------------------------------------------

def require_int(value: Any, name: str) -> int:
    """Strictly require an exact Python `int` (rejects `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValidationError(
            f"{name} must be an exact int (floats/bools disallowed), got {type(value).__name__}: {value!r}"
        )
    return value


def require_non_negative_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v < 0:
        raise ValidationError(f"{name} must be >= 0, got {v}")
    return v


def require_positive_int(value: Any, name: str) -> int:
    v = require_int(value, name)
    if v <= 0:
        raise ValidationError(f"{name} must be > 0, got {v}")
    return v


def require_fraction(value: Any, name: str) -> Fraction:
    """Strictly require an exact rational (`Fraction`, `int`, or exact ratio/decimal str)."""
    if isinstance(value, bool) or isinstance(value, float):
        raise ValidationError(f"{name} must be exact rational (no float/bool), got {type(value).__name__}")
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value, 1)
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValidationError(f"{name} must be a non-empty rational string")
        try:
            return Fraction(s)
        except ValueError as exc:
            raise ValidationError(f"{name} is not a valid exact rational: {value!r}") from exc
    raise ValidationError(f"{name} must be exact rational, got {type(value).__name__}")


def format_bps(bps: int) -> str:
    """Format exact integer basis points as a percentage string using integer divmod only."""
    v = require_int(bps, "bps")
    sign = "-" if v < 0 else ""
    whole, frac = divmod(abs(v), 100)
    return f"{sign}{whole}.{frac:02d}%"


def format_fraction_decimal(val: Fraction, places: int = 6) -> str:
    """Format an exact `Fraction` as a truncated base-10 decimal string using pure integers."""
    require_non_negative_int(places, "places")
    sign = "-" if val < 0 else ""
    num = abs(val.numerator)
    den = val.denominator
    if places == 0:
        return f"{sign}{num // den}"
    scale = 10 ** places
    scaled = (num * scale) // den
    whole, frac = divmod(scaled, scale)
    return f"{sign}{whole}.{frac:0{places}d}"


def format_fraction_pct(val: Fraction, places: int = 2) -> str:
    """Format an exact `Fraction` ratio as a percentage string without floats."""
    return f"{format_fraction_decimal(val * 100, places)}%"


def fraction_to_dict(val: Fraction | None, *, decimal_places: int = 8) -> dict[str, Any] | None:
    """Serialize an exact `Fraction` into a lossless JSON-safe dict."""
    if val is None:
        return None
    exact_str = str(val.numerator) if val.denominator == 1 else f"{val.numerator}/{val.denominator}"
    return {
        "num": val.numerator,
        "den": val.denominator,
        "exact": exact_str,
        "decimal_trunc": format_fraction_decimal(val, decimal_places),
    }


def floor_fraction(val: Fraction) -> int:
    """Exact floor integer of a `Fraction`."""
    return val.numerator // val.denominator


# ---------------------------------------------------------------------------
# Anti-Hype & Prompt-Injection Hygiene Auditor
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HypeFinding:
    category: str
    theorem_id: str
    matched_excerpt: str
    rebuttal: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "category": self.category,
            "theorem_id": self.theorem_id,
            "matched_excerpt": self.matched_excerpt,
            "rebuttal": self.rebuttal,
        }


@dataclass(frozen=True)
class HypeAuditReport:
    clean: bool
    refused: bool
    findings: tuple[HypeFinding, ...]
    prompt_injection_flags: tuple[str, ...]
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "clean": self.clean,
            "refused": self.refused,
            "findings": [f.to_dict() for f in self.findings],
            "prompt_injection_flags": list(self.prompt_injection_flags),
            "honesty_summary": self.honesty_summary,
        }


def scan_hype_claims(text: str) -> HypeAuditReport:
    """Audit descriptive or promotional text for anti-hype & conservation violations."""
    if not isinstance(text, str):
        raise ValidationError(f"claim_text must be str, got {type(text).__name__}")
    findings: list[HypeFinding] = []
    seen_cats: set[str] = set()
    for category, theorem_id, pattern, rebuttal in _HYPE_CLAIM_RULES:
        m = pattern.search(text)
        if m and category not in seen_cats:
            seen_cats.add(category)
            findings.append(
                HypeFinding(
                    category=category,
                    theorem_id=theorem_id,
                    matched_excerpt=" ".join(m.group(0).split())[:80],
                    rebuttal=rebuttal,
                )
            )
    inj_flags = tuple(pat.pattern for pat in _INJECTION_PATTERNS if pat.search(text))
    refused = bool(findings) or bool(inj_flags)
    if refused:
        cats = ", ".join(f.category for f in findings)
        if inj_flags:
            cats = f"{cats}, PROMPT_INJECTION" if cats else "PROMPT_INJECTION"
        summary = (
            f"CLAIM REFUSED ({cats}): Promotional or conservation-violating language was detected "
            f"and rejected. Closed-system market math forbids return promises, upward-only floor "
            f"narratives, or unbacked zero-loss payout claims."
        )
    else:
        summary = (
            "Narrative check passed: no upward-only floor claims, return-promise slogans, "
            "or prompt-injection directives detected."
        )
    return HypeAuditReport(
        clean=not refused,
        refused=refused,
        findings=tuple(findings),
        prompt_injection_flags=inj_flags,
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 1: Closed-System Zero-Sum Conservation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ZeroSumReport:
    theorem_id: str
    conserved: bool
    status: str
    total_before: int
    total_after: int
    fees_burned: int
    net_discrepancy: int
    participant_count: int
    strict_winners: int | None
    strict_losers: int | None
    unchanged_participants: int | None
    total_gains: int | None
    total_losses: int | None
    all_strictly_positive: bool | None
    participant_deltas: dict[str, int] | None
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "conserved": self.conserved,
            "status": self.status,
            "total_before": self.total_before,
            "total_after": self.total_after,
            "fees_burned": self.fees_burned,
            "net_discrepancy": self.net_discrepancy,
            "participant_count": self.participant_count,
            "strict_winners": self.strict_winners,
            "strict_losers": self.strict_losers,
            "unchanged_participants": self.unchanged_participants,
            "total_gains": self.total_gains,
            "total_losses": self.total_losses,
            "all_strictly_positive": self.all_strictly_positive,
            "participant_deltas": dict(self.participant_deltas) if self.participant_deltas is not None else None,
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def _extract_balances(
    balances: Mapping[str, int] | Sequence[int],
    label: str,
    *,
    allow_negative: bool,
) -> tuple[str, dict[str, int] | tuple[int, ...]]:
    if isinstance(balances, Mapping):
        out: dict[str, int] = {}
        for k, v in balances.items():
            if not isinstance(k, str) or not k.strip():
                raise ValidationError(f"{label} account keys must be non-empty strings")
            iv = require_int(v, f"{label}[{k!r}]")
            if not allow_negative and iv < 0:
                raise ValidationError(f"{label}[{k!r}] must be >= 0, got {iv}")
            out[k] = iv
        return ("mapping", out)
    if isinstance(balances, Sequence) and not isinstance(balances, (str, bytes, bytearray)):
        vals: list[int] = []
        for idx, v in enumerate(balances):
            iv = require_int(v, f"{label}[{idx}]")
            if not allow_negative and iv < 0:
                raise ValidationError(f"{label}[{idx}] must be >= 0, got {iv}")
            vals.append(iv)
        return ("sequence", tuple(vals))
    raise ValidationError(f"{label} must be a dict[str, int] or sequence of int")


def verify_zero_sum_closed_system(
    balances_before: Mapping[str, int] | Sequence[int],
    balances_after: Mapping[str, int] | Sequence[int],
    fees_burned: int = 0,
    *,
    allow_negative_balances: bool = False,
) -> ZeroSumReport:
    """Verify closed-system zero-sum conservation (`no_strictly_positive_closed_system`).

    Exact identity: `sum(balances_after) + fees_burned == sum(balances_before)`.
    """
    kind_b, parsed_b = _extract_balances(balances_before, "balances_before", allow_negative=allow_negative_balances)
    kind_a, parsed_a = _extract_balances(balances_after, "balances_after", allow_negative=allow_negative_balances)
    burned = require_non_negative_int(fees_burned, "fees_burned")

    if kind_b == "mapping":
        assert isinstance(parsed_b, dict)
        total_before = sum(parsed_b.values())
    else:
        assert isinstance(parsed_b, tuple)
        total_before = sum(parsed_b)

    if kind_a == "mapping":
        assert isinstance(parsed_a, dict)
        total_after = sum(parsed_a.values())
    else:
        assert isinstance(parsed_a, tuple)
        total_after = sum(parsed_a)

    net_discrepancy = (total_after + burned) - total_before
    conserved = net_discrepancy == 0

    deltas_map: dict[str, int] | None = None
    deltas_list: list[int] | None = None
    if kind_b == "mapping" and kind_a == "mapping":
        assert isinstance(parsed_b, dict) and isinstance(parsed_a, dict)
        all_keys = sorted(set(parsed_b.keys()) | set(parsed_a.keys()))
        deltas_map = {k: parsed_a.get(k, 0) - parsed_b.get(k, 0) for k in all_keys}
        deltas_list = [deltas_map[k] for k in all_keys]
        p_count = len(all_keys)
    elif kind_b == "sequence" and kind_a == "sequence":
        assert isinstance(parsed_b, tuple) and isinstance(parsed_a, tuple)
        p_count = max(len(parsed_b), len(parsed_a))
        if len(parsed_b) == len(parsed_a):
            deltas_list = [a - b for b, a in zip(parsed_b, parsed_a)]
            deltas_map = {f"p{i}": d for i, d in enumerate(deltas_list)}
    else:
        p_count = max(len(parsed_b), len(parsed_a))

    strict_winners: int | None = None
    strict_losers: int | None = None
    unchanged: int | None = None
    total_gains: int | None = None
    total_losses: int | None = None
    all_strictly_positive: bool | None = None
    if deltas_list is not None:
        strict_winners = sum(1 for d in deltas_list if d > 0)
        strict_losers = sum(1 for d in deltas_list if d < 0)
        unchanged = sum(1 for d in deltas_list if d == 0)
        total_gains = sum(d for d in deltas_list if d > 0)
        total_losses = sum(-d for d in deltas_list if d < 0)
        all_strictly_positive = bool(deltas_list) and all(d > 0 for d in deltas_list)

    if conserved:
        status = "CONSERVED"
        summary = (
            f"Closed-system zero-sum holds exactly: after ({total_after}) + burned ({burned}) "
            f"== before ({total_before}). Zero value was created from thin air; any participant's "
            f"net gain is strictly paid by another participant's loss or reserve transfer."
        )
    elif net_discrepancy > 0:
        status = "VIOLATION_VALUE_CONJURED"
        extra = " All participants appear strictly positive, violating no_strictly_positive_closed_system." if all_strictly_positive else ""
        summary = (
            f"CONSERVATION VIOLATION (+{net_discrepancy} unaccounted value): after ({total_after}) + "
            f"burned ({burned}) exceeds before ({total_before}). A closed system cannot conjure "
            f"value from thin air; this implies unmodeled external inflows, minting, or an accounting bug.{extra}"
        )
    else:
        status = "VIOLATION_UNACCOUNTED_LEAK"
        summary = (
            f"CONSERVATION VIOLATION ({net_discrepancy} missing value): after ({total_after}) + "
            f"burned ({burned}) is below before ({total_before}). Value left the system without "
            f"being recorded in balances or burned fees."
        )

    return ZeroSumReport(
        theorem_id="no_strictly_positive_closed_system",
        conserved=conserved,
        status=status,
        total_before=total_before,
        total_after=total_after,
        fees_burned=burned,
        net_discrepancy=net_discrepancy,
        participant_count=p_count,
        strict_winners=strict_winners,
        strict_losers=strict_losers,
        unchanged_participants=unchanged,
        total_gains=total_gains,
        total_losses=total_losses,
        all_strictly_positive=all_strictly_positive,
        participant_deltas=deltas_map,
        failure_boundary="Any state with sum(after) + fees_burned != sum(before) or all participants strictly positive breaks closed-system conservation.",
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 2: Reserve Conservation `(S_0 - B_sh) * NAV = R_0`
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ReserveConservationReport:
    theorem_id: str
    conserved: bool
    status: str
    supply0: int
    burned: int
    remaining_supply: int
    reserve0: int
    claimed_nav: Fraction
    exact_nav: Fraction | None
    initial_nav: Fraction
    implied_reserve: Fraction
    reserve_discrepancy: Fraction
    nav_discrepancy: Fraction | None
    nav_uplift_factor: Fraction | None
    lhs_cross_product: int
    rhs_cross_product: int
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "conserved": self.conserved,
            "status": self.status,
            "supply0": self.supply0,
            "burned": self.burned,
            "remaining_supply": self.remaining_supply,
            "reserve0": self.reserve0,
            "claimed_nav": fraction_to_dict(self.claimed_nav),
            "exact_nav": fraction_to_dict(self.exact_nav),
            "initial_nav": fraction_to_dict(self.initial_nav),
            "implied_reserve": fraction_to_dict(self.implied_reserve),
            "reserve_discrepancy": fraction_to_dict(self.reserve_discrepancy),
            "nav_discrepancy": fraction_to_dict(self.nav_discrepancy),
            "nav_uplift_factor": fraction_to_dict(self.nav_uplift_factor),
            "lhs_cross_product": self.lhs_cross_product,
            "rhs_cross_product": self.rhs_cross_product,
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def verify_reserve_conservation(
    supply0: int,
    burned: int,
    nav_num: int,
    nav_den: int,
    reserve0: int,
) -> ReserveConservationReport:
    """Verify exact reserve conservation `(S_0 - B_sh) * NAV == R_0` in exact rationals."""
    s0 = require_positive_int(supply0, "supply0")
    b_sh = require_non_negative_int(burned, "burned")
    if b_sh > s0:
        raise ValidationError(f"burned ({b_sh}) cannot exceed initial supply0 ({s0})")
    n_num = require_non_negative_int(nav_num, "nav_num")
    n_den = require_positive_int(nav_den, "nav_den")
    r0 = require_non_negative_int(reserve0, "reserve0")

    rem_supply = s0 - b_sh
    claimed_nav = Fraction(n_num, n_den)
    initial_nav = Fraction(r0, s0)
    implied_reserve = Fraction(rem_supply, 1) * claimed_nav
    reserve_discrepancy = implied_reserve - Fraction(r0, 1)

    lhs_cross = rem_supply * n_num
    rhs_cross = r0 * n_den
    conserved = lhs_cross == rhs_cross

    if rem_supply > 0:
        exact_nav: Fraction | None = Fraction(r0, rem_supply)
        nav_discrepancy: Fraction | None = claimed_nav - exact_nav
        nav_uplift_factor: Fraction | None = Fraction(s0, rem_supply)
    else:
        exact_nav = None
        nav_discrepancy = None
        nav_uplift_factor = None

    if rem_supply == 0 and r0 > 0:
        status = "VIOLATION_ZERO_REMAINING_SUPPLY"
        summary = (
            f"RESERVE CONSERVATION VIOLATION: all {s0} shares are burned while reserve ({r0}) is "
            f"nonzero; (S_0 - B_sh) * NAV = 0 != R_0. Finite NAV cannot account for stranded reserves."
        )
    elif conserved:
        status = "CONSERVED"
        uplift_txt = (
            f"{format_fraction_decimal(nav_uplift_factor, 4)}x"
            if nav_uplift_factor is not None
            else "n/a"
        )
        summary = (
            f"Reserve conservation holds exactly: ({s0} - {b_sh}) * ({n_num}/{n_den}) == {r0}. "
            f"Burning {b_sh} shares changes NAV per share by {uplift_txt} solely by splitting the "
            f"same backing reserve ({r0}) across fewer shares; zero new reserve value was created."
        )
    elif reserve_discrepancy > 0:
        status = "VIOLATION_OVERCLAIMED_NAV"
        exact_str = f"{exact_nav.numerator}/{exact_nav.denominator}" if exact_nav is not None else "undefined"
        summary = (
            f"RESERVE CONSERVATION VIOLATION (overclaimed NAV): claimed NAV ({n_num}/{n_den}) "
            f"implies reserve {format_fraction_decimal(implied_reserve, 4)}, exceeding actual backing "
            f"reserve {r0} by {format_fraction_decimal(reserve_discrepancy, 4)}. Exact backed NAV is {exact_str}."
        )
    else:
        status = "VIOLATION_UNDERCLAIMED_NAV"
        exact_str = f"{exact_nav.numerator}/{exact_nav.denominator}" if exact_nav is not None else "undefined"
        summary = (
            f"RESERVE CONSERVATION VIOLATION (underclaimed NAV): claimed NAV ({n_num}/{n_den}) "
            f"accounts for {format_fraction_decimal(implied_reserve, 4)} vs actual reserve {r0} "
            f"(discrepancy {format_fraction_decimal(reserve_discrepancy, 4)}). Exact backed NAV is {exact_str}."
        )

    return ReserveConservationReport(
        theorem_id="reserve_conservation",
        conserved=conserved,
        status=status,
        supply0=s0,
        burned=b_sh,
        remaining_supply=rem_supply,
        reserve0=r0,
        claimed_nav=claimed_nav,
        exact_nav=exact_nav,
        initial_nav=initial_nav,
        implied_reserve=implied_reserve,
        reserve_discrepancy=reserve_discrepancy,
        nav_discrepancy=nav_discrepancy,
        nav_uplift_factor=nav_uplift_factor,
        lhs_cross_product=lhs_cross,
        rhs_cross_product=rhs_cross,
        failure_boundary="Any NAV claim exceeding R_0 / (S_0 - B_sh) implies unbacked value; burning 100% of shares with R_0 > 0 leaves reserves unredeemable.",
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 3: Harmonic Saturation `D_eff = s * (1 - s) * W`
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class HarmonicSaturationReport:
    theorem_id: str
    sovereign_share_bps: int
    total_depth: int
    sovereign_share: Fraction
    counterparty_share: Fraction
    effective_depth: Fraction
    effective_depth_floor: int
    peak_depth: Fraction
    peak_share_bps: int
    peak_deficit: Fraction
    efficiency_ratio: Fraction
    efficiency_bps: int
    is_unique_peak: bool
    is_collapsed: bool
    regime: str
    left_neighbor_depth: Fraction | None
    right_neighbor_depth: Fraction | None
    algebraic_identity_verified: bool
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "sovereign_share_bps": self.sovereign_share_bps,
            "total_depth": self.total_depth,
            "sovereign_share": fraction_to_dict(self.sovereign_share),
            "counterparty_share": fraction_to_dict(self.counterparty_share),
            "effective_depth": fraction_to_dict(self.effective_depth),
            "effective_depth_floor": self.effective_depth_floor,
            "peak_depth": fraction_to_dict(self.peak_depth),
            "peak_share_bps": self.peak_share_bps,
            "peak_deficit": fraction_to_dict(self.peak_deficit),
            "efficiency_ratio": fraction_to_dict(self.efficiency_ratio),
            "efficiency_bps": self.efficiency_bps,
            "is_unique_peak": self.is_unique_peak,
            "is_collapsed": self.is_collapsed,
            "regime": self.regime,
            "left_neighbor_depth": fraction_to_dict(self.left_neighbor_depth),
            "right_neighbor_depth": fraction_to_dict(self.right_neighbor_depth),
            "algebraic_identity_verified": self.algebraic_identity_verified,
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def evaluate_harmonic_saturation(
    sovereign_share_bps: int,
    total_depth: int,
) -> HarmonicSaturationReport:
    """Evaluate exact harmonic depth `D_eff = s * (1 - s) * W` with unique peak at `s = 1/2`."""
    s_bps = require_int(sovereign_share_bps, "sovereign_share_bps")
    if not (0 <= s_bps <= BPS_DENOM):
        raise ValidationError(f"sovereign_share_bps must be in [0, {BPS_DENOM}], got {s_bps}")
    w = require_non_negative_int(total_depth, "total_depth")

    s = Fraction(s_bps, BPS_DENOM)
    one_minus_s = Fraction(BPS_DENOM - s_bps, BPS_DENOM)
    d_eff = s * one_minus_s * w
    d_peak = Fraction(w, 4)
    delta_half = s - Fraction(1, 2)
    peak_deficit = Fraction(w, 1) * delta_half * delta_half
    identity_ok = (d_eff + peak_deficit) == d_peak

    efficiency = Fraction(4, 1) * s * one_minus_s
    efficiency_bps = floor_fraction(efficiency * BPS_DENOM)
    is_unique_peak = (s_bps == PEAK_SOVEREIGN_BPS) and (w > 0)
    is_collapsed = d_eff == 0

    left_d = (
        Fraction(s_bps - 1, BPS_DENOM) * Fraction(BPS_DENOM - (s_bps - 1), BPS_DENOM) * w
        if s_bps > 0
        else None
    )
    right_d = (
        Fraction(s_bps + 1, BPS_DENOM) * Fraction(BPS_DENOM - (s_bps + 1), BPS_DENOM) * w
        if s_bps < BPS_DENOM
        else None
    )

    if w == 0:
        regime = "ZERO_TOTAL_DEPTH"
    elif s_bps == 0:
        regime = "COLLAPSED_ZERO_SOVEREIGN"
    elif s_bps == BPS_DENOM:
        regime = "COLLAPSED_MONOPOLY_SATURATION"
    elif s_bps == PEAK_SOVEREIGN_BPS:
        regime = "OPTIMAL_PEAK"
    elif 4_000 <= s_bps <= 6_000:
        regime = "NEAR_OPTIMAL"
    elif s_bps >= 9_000:
        regime = "SEVERE_SATURATION_COLLAPSE_RISK"
    elif s_bps <= 1_000:
        regime = "SEVERE_UNDERSATURATION_THIN_DEPTH"
    elif s_bps > PEAK_SOVEREIGN_BPS:
        regime = "OVER_SATURATED_DIMINISHING_DEPTH"
    else:
        regime = "UNDER_SATURATED_GROWING_DEPTH"

    if regime == "OPTIMAL_PEAK":
        summary = (
            f"Sovereign share is at the unique harmonic optimum s = 50.00% (5000 bps): "
            f"effective depth D_eff = {format_fraction_decimal(d_eff, 4)} equals peak W/4 "
            f"(100.00% efficiency). Moving share higher or lower strictly reduces depth."
        )
    elif is_collapsed:
        summary = (
            f"LIQUIDITY COLLAPSE ({regime}): at sovereign share {format_bps(s_bps)}, "
            f"effective depth D_eff = s*(1-s)*W collapses to 0 (peak possible is "
            f"{format_fraction_decimal(d_peak, 4)} at 50.00%). Without two-sided float, "
            f"effective market liquidity vanishes."
        )
    elif s_bps > PEAK_SOVEREIGN_BPS:
        summary = (
            f"Over-saturated regime ({regime}): sovereign share {format_bps(s_bps)} exceeds "
            f"the 50.00% harmonic peak, leaving D_eff = {format_fraction_decimal(d_eff, 4)} "
            f"({format_fraction_pct(efficiency, 2)} of peak W/4 = {format_fraction_decimal(d_peak, 4)}). "
            f"Further protocol absorption destroys remaining depth and converges to 0 at 100.00%."
        )
    else:
        summary = (
            f"Under-saturated regime ({regime}): at sovereign share {format_bps(s_bps)}, "
            f"D_eff = {format_fraction_decimal(d_eff, 4)} ({format_fraction_pct(efficiency, 2)} "
            f"of peak W/4 = {format_fraction_decimal(d_peak, 4)}). Depth rises toward the unique "
            f"maximum at 50.00% and declines past 50.00%."
        )

    return HarmonicSaturationReport(
        theorem_id="harmonic_saturation",
        sovereign_share_bps=s_bps,
        total_depth=w,
        sovereign_share=s,
        counterparty_share=one_minus_s,
        effective_depth=d_eff,
        effective_depth_floor=floor_fraction(d_eff),
        peak_depth=d_peak,
        peak_share_bps=PEAK_SOVEREIGN_BPS,
        peak_deficit=peak_deficit,
        efficiency_ratio=efficiency,
        efficiency_bps=efficiency_bps,
        is_unique_peak=is_unique_peak,
        is_collapsed=is_collapsed,
        regime=regime,
        left_neighbor_depth=left_d,
        right_neighbor_depth=right_d,
        algebraic_identity_verified=identity_ok,
        failure_boundary="D_eff = W/4 - W*(s - 1/2)^2 peaks uniquely at s = 5000 bps (50%) and collapses strictly to 0 as s -> 10000 bps (100%) or s -> 0 bps.",
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 4: Permanent-Shock LVR vs Burn Regime (`|u_a - u_b| > 8 * f`)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class LvrVsBurnReport:
    theorem_id: str
    shock_u_a_bps: int
    shock_u_b_bps: int
    fee_bps: int
    relative_shock_bps: int
    threshold_8f_bps: int
    margin_to_boundary_bps: int
    lvr_exceeds_burn: bool
    regime: str
    flags: tuple[str, ...]
    relative_shock: Fraction
    fee_fraction: Fraction
    threshold_8f: Fraction
    lvr_loss_fraction: Fraction
    burn_capture_fraction: Fraction
    net_burn_minus_lvr: Fraction
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "shock_u_a_bps": self.shock_u_a_bps,
            "shock_u_b_bps": self.shock_u_b_bps,
            "fee_bps": self.fee_bps,
            "relative_shock_bps": self.relative_shock_bps,
            "threshold_8f_bps": self.threshold_8f_bps,
            "margin_to_boundary_bps": self.margin_to_boundary_bps,
            "lvr_exceeds_burn": self.lvr_exceeds_burn,
            "regime": self.regime,
            "flags": list(self.flags),
            "relative_shock": fraction_to_dict(self.relative_shock),
            "fee_fraction": fraction_to_dict(self.fee_fraction),
            "threshold_8f": fraction_to_dict(self.threshold_8f),
            "lvr_loss_fraction": fraction_to_dict(self.lvr_loss_fraction),
            "burn_capture_fraction": fraction_to_dict(self.burn_capture_fraction),
            "net_burn_minus_lvr": fraction_to_dict(self.net_burn_minus_lvr),
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def evaluate_lvr_vs_burn_regime(
    shock_u_a_bps: int,
    shock_u_b_bps: int,
    fee_bps: int,
) -> LvrVsBurnReport:
    """Evaluate exact permanent-shock LVR vs burn boundary (`|u_a - u_b| > 8 * f`).

    Normalized exact comparison:
      `Burn_norm = f * |u_a - u_b|` vs `LVR_norm = (u_a - u_b)^2 / 8`
      `Burn_norm - LVR_norm = (|u_a - u_b| / 8) * (8f - |u_a - u_b|)`
    Flags `LVR_EXCEEDS_BURN` strictly whenever `|u_a - u_b| > 8 * f`.
    """
    ua = require_int(shock_u_a_bps, "shock_u_a_bps")
    ub = require_int(shock_u_b_bps, "shock_u_b_bps")
    fb = require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise ValidationError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    rel_bps = abs(ua - ub)
    thresh_bps = 8 * fb
    margin_bps = thresh_bps - rel_bps

    rel_frac = Fraction(rel_bps, BPS_DENOM)
    fee_frac = Fraction(fb, BPS_DENOM)
    thresh_frac = Fraction(thresh_bps, BPS_DENOM)

    lvr_frac = (rel_frac * rel_frac) / 8
    burn_frac = fee_frac * rel_frac
    net_frac = burn_frac - lvr_frac

    lvr_exceeds = rel_bps > thresh_bps
    if rel_bps == 0:
        regime = "ZERO_RELATIVE_SHOCK"
        flags: tuple[str, ...] = ()
        summary = (
            f"Co-moving or zero shock (|u_a - u_b| = 0 bps vs 8f threshold {thresh_bps} bps): "
            f"no relative price divergence occurs, so permanent-shock LVR is 0."
        )
    elif lvr_exceeds:
        regime = "LVR_EXCEEDS_BURN"
        flags = ("LVR_EXCEEDS_BURN",)
        summary = (
            f"LVR_EXCEEDS_BURN: relative permanent shock |u_a - u_b| = {rel_bps} bps "
            f"({format_bps(rel_bps)}) exceeds the exact 8f threshold of {thresh_bps} bps "
            f"({format_bps(thresh_bps)}) for fee tier {format_bps(fb)}. Adverse-selection LVR "
            f"outweighs burn-only fee capture by {format_fraction_pct(-net_frac, 4)}."
        )
    elif rel_bps == thresh_bps:
        regime = "BOUNDARY_BREAK_EVEN"
        flags = ("AT_8F_BOUNDARY",)
        summary = (
            f"Exact 8f failure boundary: relative shock {rel_bps} bps equals 8 * {fb} bps "
            f"({format_bps(thresh_bps)}). Burn capture and LVR break even exactly; any additional "
            f"1 bps of permanent divergence flips the pool into LVR_EXCEEDS_BURN."
        )
    else:
        regime = "BURN_COVERS_LVR"
        flags = ()
        summary = (
            f"Within burn-coverage band: relative permanent shock {rel_bps} bps ({format_bps(rel_bps)}) "
            f"is below the 8f ceiling of {thresh_bps} bps ({format_bps(thresh_bps)}) with {margin_bps} bps "
            f"headroom. This holds only for shocks <= 8f; larger permanent moves still lose to LVR."
        )

    return LvrVsBurnReport(
        theorem_id="permanent_shock_lvr_vs_burn",
        shock_u_a_bps=ua,
        shock_u_b_bps=ub,
        fee_bps=fb,
        relative_shock_bps=rel_bps,
        threshold_8f_bps=thresh_bps,
        margin_to_boundary_bps=margin_bps,
        lvr_exceeds_burn=lvr_exceeds,
        regime=regime,
        flags=flags,
        relative_shock=rel_frac,
        fee_fraction=fee_frac,
        threshold_8f=thresh_frac,
        lvr_loss_fraction=lvr_frac,
        burn_capture_fraction=burn_frac,
        net_burn_minus_lvr=net_frac,
        failure_boundary=f"Burn-only fee capture loses to LVR whenever permanent relative shock |u_a - u_b| > {thresh_bps} bps ({format_bps(thresh_bps)} = 8 * {fb} bps).",
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 5: Multi-Period Regime Trichotomy (Strictly Descriptive)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RegimeTrichotomyReport:
    theorem_id: str
    regime: str
    descriptive_only: bool
    periods: int
    start_price_sats: int
    end_price_sats: int
    endpoint_return: Fraction
    rebalance_multiplier: Fraction
    hodl_multiplier: Fraction
    excess_vs_hodl: Fraction
    excess_vs_hodl_bps: int
    quadratic_variation: Fraction
    variance_ratio: Fraction
    rebal_edge_score: Fraction
    lag1_autocorrelation: Fraction
    path_efficiency: Fraction
    sign_reversals: int
    sign_continuations: int
    break_even_band: Fraction
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "regime": self.regime,
            "descriptive_only": self.descriptive_only,
            "periods": self.periods,
            "start_price_sats": self.start_price_sats,
            "end_price_sats": self.end_price_sats,
            "endpoint_return": fraction_to_dict(self.endpoint_return),
            "rebalance_multiplier": fraction_to_dict(self.rebalance_multiplier),
            "hodl_multiplier": fraction_to_dict(self.hodl_multiplier),
            "excess_vs_hodl": fraction_to_dict(self.excess_vs_hodl),
            "excess_vs_hodl_bps": self.excess_vs_hodl_bps,
            "quadratic_variation": fraction_to_dict(self.quadratic_variation),
            "variance_ratio": fraction_to_dict(self.variance_ratio),
            "rebal_edge_score": fraction_to_dict(self.rebal_edge_score),
            "lag1_autocorrelation": fraction_to_dict(self.lag1_autocorrelation),
            "path_efficiency": fraction_to_dict(self.path_efficiency),
            "sign_reversals": self.sign_reversals,
            "sign_continuations": self.sign_continuations,
            "break_even_band": fraction_to_dict(self.break_even_band),
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def classify_regime_trichotomy(
    price_series_sats: Sequence[int],
    *,
    break_even_band: Fraction = Fraction(1, 3),
) -> RegimeTrichotomyReport:
    """Strictly descriptive exact-rational multi-period regime trichotomy.

    Compares exact 50/50 constant-mix rebalancing (`prod((P_{t-1} + P_t) / (2 * P_{t-1}))`)
    against 50/50 HODL (`(P_0 + P_T) / (2 * P_0)`). To second order,
      `8 * (W_rebal - W_hodl) / sum(r_t^2) ~= 1 - VR`
    where `VR = (sum r_t)^2 / sum(r_t^2)`:
      - `> +break_even_band`  -> `MEAN_REVERTING_BEATS_HODL`
      - `< -break_even_band`  -> `TRENDING_LOSES_TO_HODL`
      - within band or flat   -> `RANDOM_WALK_BREAK_EVEN`
    """
    if (
        not isinstance(price_series_sats, Sequence)
        or isinstance(price_series_sats, (str, bytes, bytearray))
        or len(price_series_sats) < 2
    ):
        raise ValidationError("price_series_sats must be a sequence of at least 2 positive integer prices")

    prices = tuple(require_positive_int(p, f"price_series_sats[{i}]") for i, p in enumerate(price_series_sats))
    band = require_fraction(break_even_band, "break_even_band")
    if band < 0:
        raise ValidationError("break_even_band must be non-negative")

    returns: list[Fraction] = []
    rebal_mult = Fraction(1, 1)
    total_abs_move = 0
    for p0, p1 in zip(prices, prices[1:]):
        returns.append(Fraction(p1 - p0, p0))
        rebal_mult *= Fraction(p0 + p1, 2 * p0)
        total_abs_move += abs(p1 - p0)

    hodl_mult = Fraction(prices[0] + prices[-1], 2 * prices[0])
    excess = rebal_mult - hodl_mult
    excess_ratio = excess / hodl_mult
    excess_bps = floor_fraction(excess_ratio * BPS_DENOM)

    cum_r = sum(returns, Fraction(0, 1))
    quad_var = sum((r * r for r in returns), Fraction(0, 1))
    endpoint_ret = Fraction(prices[-1] - prices[0], prices[0])

    if quad_var > 0:
        variance_ratio = (cum_r * cum_r) / quad_var
        edge_score = (Fraction(8, 1) * excess) / quad_var
    else:
        variance_ratio = Fraction(1, 1)
        edge_score = Fraction(0, 1)

    sign_reversals = 0
    sign_continuations = 0
    if len(returns) >= 2:
        ac_num = Fraction(0, 1)
        ac_den = Fraction(0, 1)
        for r0, r1 in zip(returns, returns[1:]):
            prod = r0 * r1
            ac_num += prod
            ac_den += (r0 * r0 + r1 * r1) / 2
            if prod < 0:
                sign_reversals += 1
            elif prod > 0:
                sign_continuations += 1
        lag1_ac = (ac_num / ac_den) if ac_den > 0 else Fraction(0, 1)
    else:
        lag1_ac = Fraction(0, 1)

    path_eff = Fraction(abs(prices[-1] - prices[0]), total_abs_move) if total_abs_move > 0 else Fraction(0, 1)

    if quad_var == 0:
        regime = "RANDOM_WALK_BREAK_EVEN"
        summary = (
            f"Descriptive classification ({len(returns)} periods): flat price path "
            f"({prices[0]} sats unchanged) yields exact break-even vs HODL (0.00% excess). "
            f"Historical description only; does not predict future price regime."
        )
    elif edge_score > band:
        regime = "MEAN_REVERTING_BEATS_HODL"
        summary = (
            f"Descriptive classification ({len(returns)} periods): MEAN_REVERTING_BEATS_HODL. "
            f"Observed price reversals produced {format_fraction_pct(excess_ratio, 3)} excess over "
            f"50/50 HODL (variance ratio {format_fraction_decimal(variance_ratio, 3)}, "
            f"reversals={sign_reversals}, continuations={sign_continuations}). Historical only: "
            f"if the market switches to a sustained trend, rebalancing underperforms HODL."
        )
    elif edge_score < -band:
        regime = "TRENDING_LOSES_TO_HODL"
        summary = (
            f"Descriptive classification ({len(returns)} periods): TRENDING_LOSES_TO_HODL. "
            f"Directional persistence caused rebalancing to trail 50/50 HODL by "
            f"{format_fraction_pct(-excess_ratio, 3)} (variance ratio "
            f"{format_fraction_decimal(variance_ratio, 3)}, continuations={sign_continuations}, "
            f"reversals={sign_reversals}). Trending markets structurally erode LP/rebalanced value vs HODL."
        )
    else:
        regime = "RANDOM_WALK_BREAK_EVEN"
        summary = (
            f"Descriptive classification ({len(returns)} periods): RANDOM_WALK_BREAK_EVEN. "
            f"Observed path stayed near zero-autocorrelation break-even ({format_fraction_pct(excess_ratio, 3)} "
            f"vs HODL, variance ratio {format_fraction_decimal(variance_ratio, 3)}). Without fee edge or "
            f"mean reversion, rebalancing offers no systematic advantage over HODL."
        )

    return RegimeTrichotomyReport(
        theorem_id="multi_period_regime_trichotomy",
        regime=regime,
        descriptive_only=True,
        periods=len(returns),
        start_price_sats=prices[0],
        end_price_sats=prices[-1],
        endpoint_return=endpoint_ret,
        rebalance_multiplier=rebal_mult,
        hodl_multiplier=hodl_mult,
        excess_vs_hodl=excess,
        excess_vs_hodl_bps=excess_bps,
        quadratic_variation=quad_var,
        variance_ratio=variance_ratio,
        rebal_edge_score=edge_score,
        lag1_autocorrelation=lag1_ac,
        path_efficiency=path_eff,
        sign_reversals=sign_reversals,
        sign_continuations=sign_continuations,
        break_even_band=band,
        failure_boundary="Mean-reverting regimes beat HODL only while oscillations reverse; sustained trending paths strictly lose to HODL, and random walks break even before fees.",
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Law 6: Optimal Triangular Arbitrage & Surplus Conservation
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TriangularArbReport:
    theorem_id: str
    conserved: bool
    status: str
    depth_sats: int
    spread_bps: int
    fee_bps: int
    effective_spread_bps: int
    direction: str
    eps: Fraction
    optimal_trade_q: Fraction
    optimal_trade_q_floor_sats: int
    total_surplus: Fraction
    total_surplus_floor_sats: int
    arb_net_profit: Fraction
    arb_net_profit_floor_sats: int
    pool_transfer_and_slippage: Fraction
    conservation_identity_verified: bool
    claimed_surplus_sats: int | None
    surplus_violation: Fraction
    claimed_trade_sats: int | None
    claimed_trade_profit: Fraction | None
    optimality_loss_vs_q_star: Fraction | None
    failure_boundary: str
    honesty_summary: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "theorem_id": self.theorem_id,
            "conserved": self.conserved,
            "status": self.status,
            "depth_sats": self.depth_sats,
            "spread_bps": self.spread_bps,
            "fee_bps": self.fee_bps,
            "effective_spread_bps": self.effective_spread_bps,
            "direction": self.direction,
            "eps": fraction_to_dict(self.eps),
            "optimal_trade_q": fraction_to_dict(self.optimal_trade_q),
            "optimal_trade_q_floor_sats": self.optimal_trade_q_floor_sats,
            "total_surplus": fraction_to_dict(self.total_surplus),
            "total_surplus_floor_sats": self.total_surplus_floor_sats,
            "arb_net_profit": fraction_to_dict(self.arb_net_profit),
            "arb_net_profit_floor_sats": self.arb_net_profit_floor_sats,
            "pool_transfer_and_slippage": fraction_to_dict(self.pool_transfer_and_slippage),
            "conservation_identity_verified": self.conservation_identity_verified,
            "claimed_surplus_sats": self.claimed_surplus_sats,
            "surplus_violation": fraction_to_dict(self.surplus_violation),
            "claimed_trade_sats": self.claimed_trade_sats,
            "claimed_trade_profit": fraction_to_dict(self.claimed_trade_profit),
            "optimality_loss_vs_q_star": fraction_to_dict(self.optimality_loss_vs_q_star),
            "failure_boundary": self.failure_boundary,
            "honesty_summary": self.honesty_summary,
        }


def verify_triangular_arb_surplus(
    depth_sats: int,
    spread_bps: int,
    *,
    fee_bps: int = 0,
    claimed_surplus_sats: int | None = None,
    claimed_trade_sats: int | None = None,
) -> TriangularArbReport:
    """Verify exact optimal triangular arbitrage (`q = D*r/3`) and surplus (`D*eps^2/2`)."""
    d = require_positive_int(depth_sats, "depth_sats")
    sp = require_int(spread_bps, "spread_bps")
    fb = require_int(fee_bps, "fee_bps")
    if not (0 <= fb < BPS_DENOM):
        raise ValidationError(f"fee_bps must be in [0, {BPS_DENOM - 1}], got {fb}")

    raw_sp = abs(sp)
    total_fee_bps = 3 * fb
    eff_sp = max(0, raw_sp - total_fee_bps)
    eps = Fraction(eff_sp, BPS_DENOM)

    q_star = Fraction(d, 1) * eps / 3
    total_surplus = Fraction(d, 1) * eps * eps / 2
    arb_profit = Fraction(d, 1) * eps * eps / 6
    pool_transfer = total_surplus - arb_profit
    # Exact algebraic witness: Pi(q*) = eps*q* - 3*(q*)^2/(2*D) == D*eps^2/6 and 3*Pi(q*) == D*eps^2/2
    direct_profit = eps * q_star - Fraction(3, 2 * d) * (q_star * q_star)
    identity_ok = (direct_profit == arb_profit) and (arb_profit + pool_transfer == total_surplus)

    if eff_sp == 0:
        direction = "FLAT_NO_ARB"
    elif sp > 0:
        direction = "FORWARD_CYCLE"
    else:
        direction = "REVERSE_CYCLE"

    surplus_violation = Fraction(0, 1)
    conserved = True
    if claimed_surplus_sats is not None:
        cs = require_non_negative_int(claimed_surplus_sats, "claimed_surplus_sats")
        if Fraction(cs, 1) > total_surplus:
            conserved = False
            surplus_violation = Fraction(cs, 1) - total_surplus
    else:
        cs = None

    claimed_profit: Fraction | None = None
    opt_loss: Fraction | None = None
    if claimed_trade_sats is not None:
        ct = require_non_negative_int(claimed_trade_sats, "claimed_trade_sats")
        qc = Fraction(ct, 1)
        claimed_profit = eps * qc - Fraction(3, 2 * d) * (qc * qc)
        opt_loss = Fraction(3, 2 * d) * ((qc - q_star) ** 2)
    else:
        ct = None

    if not conserved:
        status = "VIOLATION_SURPLUS_EXCEEDS_CEILING"
        summary = (
            f"SURPLUS CONSERVATION VIOLATION: claimed surplus ({cs} sats) exceeds the exact "
            f"triangular ceiling D*eps^2/2 = {format_fraction_decimal(total_surplus, 4)} sats by "
            f"{format_fraction_decimal(surplus_violation, 4)} sats. No cycle execution can extract "
            f"more total surplus than the quadratic mispricing budget."
        )
    elif eff_sp == 0:
        status = "CONSERVED_NO_ARB"
        summary = (
            f"No profitable triangular cycle: gross spread {raw_sp} bps does not exceed 3-leg fee "
            f"cost {total_fee_bps} bps, so optimal trade q* = 0 and conserved surplus = 0 sats."
        )
    else:
        status = "CONSERVED"
        summary = (
            f"Triangular arbitrage conservation holds ({direction}): at depth D={d} sats and "
            f"effective spread {format_bps(eff_sp)}, optimal leg trade is q* = D*r/3 = "
            f"{format_fraction_decimal(q_star, 4)} sats, total conserved surplus is D*eps^2/2 = "
            f"{format_fraction_decimal(total_surplus, 4)} sats, and maximum extractable arb profit "
            f"is D*eps^2/6 = {format_fraction_decimal(arb_profit, 4)} sats (strictly bounded by "
            f"quadratic impact across all 3 legs; over-trading beyond q* loses profit)."
        )

    return TriangularArbReport(
        theorem_id="triangular_arb_surplus_conservation",
        conserved=conserved,
        status=status,
        depth_sats=d,
        spread_bps=sp,
        fee_bps=fb,
        effective_spread_bps=eff_sp,
        direction=direction,
        eps=eps,
        optimal_trade_q=q_star,
        optimal_trade_q_floor_sats=floor_fraction(q_star),
        total_surplus=total_surplus,
        total_surplus_floor_sats=floor_fraction(total_surplus),
        arb_net_profit=arb_profit,
        arb_net_profit_floor_sats=floor_fraction(arb_profit),
        pool_transfer_and_slippage=pool_transfer,
        conservation_identity_verified=identity_ok,
        claimed_surplus_sats=cs,
        surplus_violation=surplus_violation,
        claimed_trade_sats=ct,
        claimed_trade_profit=claimed_profit,
        optimality_loss_vs_q_star=opt_loss,
        failure_boundary=(
            f"Surplus is strictly capped at D*eps^2/2 ({format_fraction_decimal(total_surplus, 4)} sats); "
            f"arbitrageur profit peaks uniquely at q = D*r/3 and turns negative for q > 2*D*r/3."
        ),
        honesty_summary=summary,
    )


# ---------------------------------------------------------------------------
# Unified Market / Pool Conservation Verifier (`verify_conservation_laws`)
# ---------------------------------------------------------------------------

CONSERVATION_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": "verify_conservation_laws",
        "description": (
            "Deterministic exact-rational verifier for the 6 cascades-lean conservation and "
            "failure-boundary laws (zero-sum closed system, reserve/NAV conservation, harmonic "
            "saturation peak at s=5000 bps, permanent-shock LVR vs 8f burn bound, descriptive "
            "multi-period regime trichotomy, and triangular arb surplus ceiling). Rejects floats "
            "and refuses promotional hype claims; always emits plain-English honesty & failure boundaries."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "claim_text": {
                    "type": "string",
                    "description": "Optional market/pool narrative or marketing claim to check for hype refusal.",
                },
                "balances_before": {
                    "description": "Closed-system starting integer balances (dict[str, int] or list[int]).",
                },
                "balances_after": {
                    "description": "Closed-system ending integer balances (dict[str, int] or list[int]).",
                },
                "fees_burned": {
                    "type": "integer",
                    "description": "Exact integer fees burned during the transition (default 0).",
                },
                "supply0": {"type": "integer", "description": "Initial share supply S_0 > 0."},
                "burned": {"type": "integer", "description": "Shares burned B_sh in [0, S_0]."},
                "nav_num": {"type": "integer", "description": "Claimed NAV numerator >= 0."},
                "nav_den": {"type": "integer", "description": "Claimed NAV denominator > 0."},
                "reserve0": {"type": "integer", "description": "Backing reserve R_0 >= 0."},
                "sovereign_share_bps": {
                    "type": "integer",
                    "description": "Sovereign/protocol ownership share in [0, 10000] bps.",
                },
                "total_depth": {"type": "integer", "description": "Total pool depth W >= 0."},
                "shock_u_a_bps": {"type": "integer", "description": "Asset A permanent shock in bps."},
                "shock_u_b_bps": {"type": "integer", "description": "Asset B permanent shock in bps."},
                "fee_bps": {"type": "integer", "description": "Pool fee tier in [0, 9999] bps."},
                "price_series_sats": {
                    "description": "Sequence of >= 2 positive integer satoshi prices for descriptive regime classification.",
                },
                "depth_sats": {"type": "integer", "description": "Triangular cycle pool depth D > 0 in sats."},
                "spread_bps": {"type": "integer", "description": "Triangular cycle mispricing spread in bps."},
                "arb_fee_bps": {"type": "integer", "description": "Optional per-leg fee tier in bps (default 0)."},
                "claimed_surplus_sats": {
                    "type": "integer",
                    "description": "Optional claimed triangular surplus in sats to audit against D*eps^2/2.",
                },
                "claimed_trade_sats": {
                    "type": "integer",
                    "description": "Optional claimed trade size in sats to audit against q* = D*r/3.",
                },
            },
            "required": [],
        },
    },
}


def _coerce_json_or_int_sequence(value: Any, name: str) -> Any:
    """Allow Qwen XML string parameters to decode into exact JSON ints/lists/dicts without floats."""
    if isinstance(value, str):
        s = value.strip()
        if not s:
            raise ValidationError(f"{name} cannot be empty")
        if s[0] in ("{", "["):
            def _reject_float(raw: str) -> Any:
                raise ValidationError(f"{name} contains disallowed float literal: {raw!r}")
            try:
                return json.loads(s, parse_float=_reject_float)
            except json.JSONDecodeError as exc:
                raise ValidationError(f"{name} contains malformed JSON: {exc}") from exc
        if "," in s:
            parts = [p.strip() for p in s.split(",") if p.strip()]
            out: list[int] = []
            for idx, p in enumerate(parts):
                if not re.fullmatch(r"[+-]?\d+", p):
                    raise ValidationError(f"{name}[{idx}] must be an exact integer, got {p!r}")
                out.append(int(p))
            return out
    return value


def _coerce_xml_int(value: Any, name: str, *, from_xml: bool) -> int:
    if from_xml and isinstance(value, str):
        s = value.strip().replace("_", "").replace(",", "")
        if not re.fullmatch(r"[+-]?\d+", s):
            raise ValidationError(f"{name} must be an exact integer (no floats), got {value!r}")
        return int(s)
    return require_int(value, name)


def verify_conservation_laws(
    args: Mapping[str, Any],
    *,
    from_xml: bool = False,
) -> dict[str, Any]:
    """Run all applicable `cascades-lean` conservation & anti-hype checks in one exact call.

    Accepts either flat parameters or grouped sub-dicts (`zero_sum`, `reserve_conservation`,
    `harmonic_saturation`, `lvr_vs_burn`, `regime_trichotomy`, `triangular_arb`), always
    emitting a mandatory plain-English honesty & failure-boundary summary.
    """
    if not isinstance(args, Mapping):
        raise ValidationError("arguments must be a JSON object")

    raw = dict(args)
    # Unpack optional grouped sub-objects cleanly into flat view (flat keys win if both provided)
    for group_key in (
        "zero_sum",
        "reserve_conservation",
        "harmonic_saturation",
        "lvr_vs_burn",
        "regime_trichotomy",
        "triangular_arb",
    ):
        sub = raw.get(group_key)
        if isinstance(sub, str) and from_xml:
            sub = _coerce_json_or_int_sequence(sub, group_key)
        if isinstance(sub, Mapping):
            for k, v in sub.items():
                raw.setdefault(k, v)

    results: dict[str, Any] = {}
    violations: list[str] = []
    warnings: list[str] = []
    failure_boundaries: list[str] = []
    plain_parts: list[str] = []

    # 0. Mandatory anti-hype claim audit (when claim_text or description/note provided)
    claim_texts = [
        str(raw[k])
        for k in ("claim_text", "marketing_claim", "description", "pool_note")
        if k in raw and raw[k] is not None and str(raw[k]).strip()
    ]
    combined_claim = " | ".join(claim_texts)
    hype_audit = scan_hype_claims(combined_claim) if combined_claim else scan_hype_claims("")
    if hype_audit.refused:
        violations.append("HYPE_CLAIM_REFUSED")
        plain_parts.append(hype_audit.honesty_summary)
        for f in hype_audit.findings:
            failure_boundaries.append(f"{f.category} ({f.theorem_id}): {f.rebuttal}")

    # 1. Zero-sum closed system
    if "balances_before" in raw or "balances_after" in raw:
        if "balances_before" not in raw or "balances_after" not in raw:
            raise ValidationError("zero-sum check requires both balances_before and balances_after")
        bb = _coerce_json_or_int_sequence(raw["balances_before"], "balances_before")
        ba = _coerce_json_or_int_sequence(raw["balances_after"], "balances_after")
        fb_val = _coerce_xml_int(raw.get("fees_burned", 0), "fees_burned", from_xml=from_xml)
        rep1 = verify_zero_sum_closed_system(bb, ba, fb_val)
        results["zero_sum_closed_system"] = rep1.to_dict()
        failure_boundaries.append(rep1.failure_boundary)
        plain_parts.append(rep1.honesty_summary)
        if not rep1.conserved:
            violations.append(f"zero_sum:{rep1.status}")

    # 2. Reserve conservation
    reserve_keys = ("supply0", "burned", "nav_num", "nav_den", "reserve0")
    if any(k in raw for k in reserve_keys):
        missing = [k for k in reserve_keys if k not in raw]
        if missing:
            raise ValidationError(f"reserve conservation check missing: {', '.join(missing)}")
        rep2 = verify_reserve_conservation(
            _coerce_xml_int(raw["supply0"], "supply0", from_xml=from_xml),
            _coerce_xml_int(raw["burned"], "burned", from_xml=from_xml),
            _coerce_xml_int(raw["nav_num"], "nav_num", from_xml=from_xml),
            _coerce_xml_int(raw["nav_den"], "nav_den", from_xml=from_xml),
            _coerce_xml_int(raw["reserve0"], "reserve0", from_xml=from_xml),
        )
        results["reserve_conservation"] = rep2.to_dict()
        failure_boundaries.append(rep2.failure_boundary)
        plain_parts.append(rep2.honesty_summary)
        if not rep2.conserved:
            violations.append(f"reserve_conservation:{rep2.status}")

    # 3. Harmonic saturation
    if "sovereign_share_bps" in raw or "total_depth" in raw:
        if "sovereign_share_bps" not in raw or "total_depth" not in raw:
            raise ValidationError("harmonic saturation check requires sovereign_share_bps and total_depth")
        rep3 = evaluate_harmonic_saturation(
            _coerce_xml_int(raw["sovereign_share_bps"], "sovereign_share_bps", from_xml=from_xml),
            _coerce_xml_int(raw["total_depth"], "total_depth", from_xml=from_xml),
        )
        results["harmonic_saturation"] = rep3.to_dict()
        failure_boundaries.append(rep3.failure_boundary)
        plain_parts.append(rep3.honesty_summary)
        if rep3.is_collapsed:
            warnings.append(f"harmonic_saturation:{rep3.regime}")
        elif rep3.sovereign_share_bps > PEAK_SOVEREIGN_BPS:
            warnings.append(f"harmonic_saturation:{rep3.regime}")

    # 4. Permanent-shock LVR vs burn regime
    lvr_keys = ("shock_u_a_bps", "shock_u_b_bps", "fee_bps")
    if any(k in raw for k in lvr_keys):
        missing = [k for k in lvr_keys if k not in raw]
        if missing:
            raise ValidationError(f"LVR vs burn check missing: {', '.join(missing)}")
        rep4 = evaluate_lvr_vs_burn_regime(
            _coerce_xml_int(raw["shock_u_a_bps"], "shock_u_a_bps", from_xml=from_xml),
            _coerce_xml_int(raw["shock_u_b_bps"], "shock_u_b_bps", from_xml=from_xml),
            _coerce_xml_int(raw["fee_bps"], "fee_bps", from_xml=from_xml),
        )
        results["lvr_vs_burn_regime"] = rep4.to_dict()
        failure_boundaries.append(rep4.failure_boundary)
        plain_parts.append(rep4.honesty_summary)
        if rep4.lvr_exceeds_burn:
            warnings.append("LVR_EXCEEDS_BURN")

    # 5. Multi-period regime trichotomy
    if "price_series_sats" in raw:
        series = _coerce_json_or_int_sequence(raw["price_series_sats"], "price_series_sats")
        rep5 = classify_regime_trichotomy(series)
        results["regime_trichotomy"] = rep5.to_dict()
        failure_boundaries.append(rep5.failure_boundary)
        plain_parts.append(rep5.honesty_summary)
        if rep5.regime == "TRENDING_LOSES_TO_HODL":
            warnings.append("TRENDING_LOSES_TO_HODL")

    # 6. Triangular arb surplus conservation
    if "depth_sats" in raw or "spread_bps" in raw:
        if "depth_sats" not in raw or "spread_bps" not in raw:
            raise ValidationError("triangular arb check requires depth_sats and spread_bps")
        arb_fee = _coerce_xml_int(raw.get("arb_fee_bps", 0), "arb_fee_bps", from_xml=from_xml)
        cs = (
            _coerce_xml_int(raw["claimed_surplus_sats"], "claimed_surplus_sats", from_xml=from_xml)
            if "claimed_surplus_sats" in raw and raw["claimed_surplus_sats"] is not None
            else None
        )
        ct = (
            _coerce_xml_int(raw["claimed_trade_sats"], "claimed_trade_sats", from_xml=from_xml)
            if "claimed_trade_sats" in raw and raw["claimed_trade_sats"] is not None
            else None
        )
        rep6 = verify_triangular_arb_surplus(
            _coerce_xml_int(raw["depth_sats"], "depth_sats", from_xml=from_xml),
            _coerce_xml_int(raw["spread_bps"], "spread_bps", from_xml=from_xml),
            fee_bps=arb_fee,
            claimed_surplus_sats=cs,
            claimed_trade_sats=ct,
        )
        results["triangular_arb_surplus"] = rep6.to_dict()
        failure_boundaries.append(rep6.failure_boundary)
        plain_parts.append(rep6.honesty_summary)
        if not rep6.conserved:
            violations.append(f"triangular_arb:{rep6.status}")

    if not results and not combined_claim:
        raise ToolRefusalError(
            "verify_conservation_laws requires at least one law input set "
            "(zero_sum, reserve_conservation, harmonic_saturation, lvr_vs_burn, "
            "regime_trichotomy, triangular_arb) or claim_text"
        )

    math_violations = [v for v in violations if v != "HYPE_CLAIM_REFUSED"]
    if hype_audit.refused and math_violations:
        verdict = "REFUSED_HYPE_AND_CONSERVATION_VIOLATION"
    elif hype_audit.refused:
        verdict = "REFUSED_HYPE_CLAIM"
    elif math_violations:
        verdict = "CONSERVATION_VIOLATION"
    elif warnings:
        verdict = "CONSERVED_WITH_FAILURE_BOUNDARY_WARNINGS"
    else:
        verdict = "CONSERVED_PASS"

    all_ok = (not violations)

    plain_english_summary = " ".join(plain_parts)
    if not failure_boundaries:
        failure_boundaries.append(
            "Closed-system conservation forbids value creation from thin air, upward-only floor promises, or unbacked return claims."
        )

    return {
        "ok": all_ok,
        "verdict": verdict,
        "hype_claim_refused": hype_audit.refused,
        "laws_evaluated": list(results.keys()),
        "violations": violations,
        "warnings": warnings,
        "hype_audit": hype_audit.to_dict(),
        "results": results,
        "plain_english_summary": plain_english_summary,
        "failure_boundaries": failure_boundaries,
        "non_claims": list(MANDATORY_NON_CLAIMS),
        "formal_basis": dict(CASCADES_LEAN_METADATA),
    }


# ---------------------------------------------------------------------------
# Native Ergo (`<ctrl3>..<ctrl4>`) & Qwen/Inkling (`<tool_call>`) Tool Adapter
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ParsedToolCall:
    name: str
    arguments: dict[str, Any]
    dialect: str
    raw_span: tuple[int, int]


def _parse_json_no_floats(text: str) -> Any:
    """Decode JSON strictly rejecting any floating-point literal."""
    def _reject_float(raw: str) -> Any:
        raise ToolRefusalError(f"float literal disallowed in exact conservation call: {raw!r}")
    return json.loads(text, parse_float=_reject_float)


def _extract_balanced_json(text: str, start: int = 0) -> tuple[dict[str, Any] | None, int]:
    """Extract the first balanced JSON object starting at or after `start` (rejecting floats)."""
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for i in range(idx, len(text)):
        ch = text[i]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                snippet = text[idx : i + 1]
                obj = _parse_json_no_floats(snippet)
                if isinstance(obj, dict):
                    return obj, i + 1
                return None, i + 1
    return None, start


def parse_ergo_tool_calls(assistant_text: str) -> list[ParsedToolCall]:
    """Parse native Amazon Ergo `<ctrl3>{...}<ctrl4>` tool call blocks."""
    calls: list[ParsedToolCall] = []
    open_tok, close_tok = "<ctrl3>", "<ctrl4>"
    pos = 0
    while True:
        s = assistant_text.find(open_tok, pos)
        if s < 0:
            break
        e = assistant_text.find(close_tok, s + len(open_tok))
        if e < 0:
            raise ToolRefusalError("unterminated Ergo <ctrl3> tool call")
        body = assistant_text[s + len(open_tok) : e].strip()
        try:
            obj, _ = _extract_balanced_json(body, 0)
        except json.JSONDecodeError as exc:
            raise ToolRefusalError(f"malformed Ergo JSON tool call: {exc}") from exc
        if obj is None or "name" not in obj:
            raise ToolRefusalError("Ergo tool call must be a JSON object containing 'name'")
        raw_args = obj.get("arguments", {})
        if isinstance(raw_args, str):
            try:
                raw_args = _parse_json_no_floats(raw_args)
            except json.JSONDecodeError as exc:
                raise ToolRefusalError(f"malformed Ergo arguments JSON: {exc}") from exc
        if not isinstance(raw_args, dict):
            raise ToolRefusalError("Ergo tool call 'arguments' must be a JSON object")
        calls.append(
            ParsedToolCall(
                name=str(obj["name"]).strip(),
                arguments=raw_args,
                dialect="ergo",
                raw_span=(s, e + len(close_tok)),
            )
        )
        pos = e + len(close_tok)
    return calls


def parse_qwen_tool_calls(assistant_text: str) -> list[ParsedToolCall]:
    """Parse Qwen / Inkling `<tool_call>` blocks (both XML `<function=...>` and JSON)."""
    calls: list[ParsedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(assistant_text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                args[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(ParsedToolCall(name=name, arguments=args, dialect="qwen_xml", raw_span=m.span()))
            continue
        try:
            obj, _ = _extract_balanced_json(inner, 0)
        except json.JSONDecodeError as exc:
            raise ToolRefusalError(f"malformed Qwen JSON tool call: {exc}") from exc
        if obj is not None and "name" in obj:
            raw_args = obj.get("arguments", {})
            if isinstance(raw_args, str):
                try:
                    raw_args = _parse_json_no_floats(raw_args)
                except json.JSONDecodeError as exc:
                    raise ToolRefusalError(f"malformed Qwen arguments JSON: {exc}") from exc
            if not isinstance(raw_args, dict):
                raise ToolRefusalError("Qwen tool call 'arguments' must be a JSON object")
            calls.append(
                ParsedToolCall(
                    name=str(obj["name"]).strip(),
                    arguments=raw_args,
                    dialect="qwen_json",
                    raw_span=m.span(),
                )
            )
        else:
            raise ToolRefusalError("malformed Qwen <tool_call> block")
    return calls


def fit_tool_output(result: Any, *, max_out: int = MAX_TOOL_OUTPUT_CHARS) -> str:
    """Serialize tool output to compact one-line JSON bounded to `max_out` chars."""
    s = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
    if len(s) <= max_out:
        return s
    if isinstance(result, dict):
        # Preserve mandatory honesty summary & verdict even if detailed sub-fields must compact
        compact = {
            "ok": result.get("ok"),
            "verdict": result.get("verdict"),
            "hype_claim_refused": result.get("hype_claim_refused"),
            "laws_evaluated": result.get("laws_evaluated", []),
            "violations": result.get("violations", []),
            "warnings": result.get("warnings", []),
            "plain_english_summary": result.get("plain_english_summary", ""),
            "failure_boundaries": result.get("failure_boundaries", []),
            "non_claims": result.get("non_claims", list(MANDATORY_NON_CLAIMS)),
            "truncated_details": True,
        }
        cs = json.dumps(compact, separators=(",", ":"), ensure_ascii=False)
        if len(cs) <= max_out:
            return cs
    return json.dumps(
        {
            "cut": s[: max(0, max_out - 96)],
            "characters_in_all": len(s),
            "non_claims": list(MANDATORY_NON_CLAIMS[:1]),
        },
        separators=(",", ":"),
        ensure_ascii=False,
    )


def format_ergo_tool_response(result: Any, *, inline_mid_thought: bool = False) -> str:
    """Format a tool result into Ergo's native response token wrapper."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    if inline_mid_thought:
        return f"<ctrl5>{payload}<ctrl6>"
    return f"CodeExecutor<ctrl0>{payload}<ctrl100>"


def format_qwen_tool_response(result: Any) -> str:
    """Format a tool result into Qwen / Inkling's `<tool_response>` block."""
    payload = fit_tool_output(result) if not isinstance(result, str) else result
    return f"<tool_response>\n{payload}\n</tool_response>"


class LeanGuardToolAdapter:
    """Native Ergo (`<ctrl3>..<ctrl4>`) & Qwen/Inkling (`<tool_call>`) mid-thought adapter."""

    TOOL_NAMES: tuple[str, ...] = ("verify_conservation_laws",)

    def __init__(self, *, max_hops: int = 8) -> None:
        self.max_hops = require_positive_int(max_hops, "max_hops")
        self.call_history: list[dict[str, Any]] = []

    @staticmethod
    def tool_schemas() -> list[dict[str, Any]]:
        return [CONSERVATION_TOOL_SCHEMA]

    def execute(
        self,
        name: str,
        args: Mapping[str, Any] | None = None,
        *,
        from_xml: bool = False,
    ) -> dict[str, Any]:
        """Execute a read-only conservation check and always attach honesty/failure boundaries."""
        if name != "verify_conservation_laws":
            err = {
                "ok": False,
                "verdict": "REFUSED_UNKNOWN_TOOL",
                "tool": name,
                "error": f"unknown tool {name!r}; supported: verify_conservation_laws",
                "plain_english_summary": (
                    f"Tool call {name!r} refused: lean-guard-bridge only exposes read-only "
                    f"verify_conservation_laws for exact conservation verification."
                ),
                "failure_boundaries": [
                    "Only verified exact-rational conservation checks are permitted through this adapter."
                ],
                "non_claims": list(MANDATORY_NON_CLAIMS),
            }
            self.call_history.append({"name": name, "ok": False, "verdict": err["verdict"]})
            return err

        try:
            result = verify_conservation_laws(args or {}, from_xml=from_xml)
            self.call_history.append(
                {
                    "name": name,
                    "ok": result["ok"],
                    "verdict": result["verdict"],
                    "laws_evaluated": result["laws_evaluated"],
                }
            )
            return result
        except ConservationGuardError as exc:
            err = {
                "ok": False,
                "verdict": "REFUSED_INVALID_INPUT",
                "tool": name,
                "error": str(exc),
                "plain_english_summary": (
                    f"Conservation check refused invalid input: {exc}. Exact integer or rational "
                    f"inputs are required so floating-point drift cannot mask violations."
                ),
                "failure_boundaries": [
                    "All quantities must be exact integers (sats or bps); floats and invalid domains are rejected."
                ],
                "non_claims": list(MANDATORY_NON_CLAIMS),
            }
            self.call_history.append({"name": name, "ok": False, "verdict": err["verdict"]})
            return err

    def handle_ergo_tool_calls(
        self,
        assistant_text: str,
        *,
        inline_mid_thought: bool = True,
    ) -> list[dict[str, Any]]:
        """Parse and execute every Ergo `<ctrl3>{...}<ctrl4>` call in `assistant_text`."""
        out: list[dict[str, Any]] = []
        for parsed in parse_ergo_tool_calls(assistant_text):
            res = self.execute(parsed.name, parsed.arguments, from_xml=False)
            out.append(
                {
                    "name": parsed.name,
                    "arguments": parsed.arguments,
                    "dialect": parsed.dialect,
                    "result": res,
                    "ergo_response": format_ergo_tool_response(res, inline_mid_thought=inline_mid_thought),
                }
            )
        return out

    def handle_qwen_tool_calls(self, assistant_text: str) -> list[dict[str, Any]]:
        """Parse and execute every Qwen/Inkling `<tool_call>` block (XML or JSON)."""
        out: list[dict[str, Any]] = []
        for parsed in parse_qwen_tool_calls(assistant_text):
            res = self.execute(parsed.name, parsed.arguments, from_xml=(parsed.dialect == "qwen_xml"))
            out.append(
                {
                    "name": parsed.name,
                    "arguments": parsed.arguments,
                    "dialect": parsed.dialect,
                    "result": res,
                    "qwen_response": format_qwen_tool_response(res),
                }
            )
        return out

    def execute_mid_thought_trace(
        self,
        assistant_text: str,
        *,
        dialect: str = "auto",
        ergo_inline: bool = True,
    ) -> dict[str, Any]:
        """Inject exact conservation verdicts directly after mid-thought tool calls."""
        detected = dialect
        if detected == "auto":
            if "<ctrl3>" in assistant_text:
                detected = "ergo"
            elif "<tool_call>" in assistant_text:
                detected = "qwen"
            else:
                detected = "none"

        if detected == "ergo":
            parsed_calls = parse_ergo_tool_calls(assistant_text)
        elif detected == "qwen":
            parsed_calls = parse_qwen_tool_calls(assistant_text)
        else:
            return {"dialect": detected, "calls": [], "augmented_transcript": assistant_text}

        parts: list[str] = []
        cursor = 0
        executed: list[dict[str, Any]] = []
        for pc in parsed_calls:
            _, end = pc.raw_span
            parts.append(assistant_text[cursor:end])
            res = self.execute(pc.name, pc.arguments, from_xml=(pc.dialect == "qwen_xml"))
            if detected == "ergo":
                resp_str = format_ergo_tool_response(res, inline_mid_thought=ergo_inline)
            else:
                resp_str = "\n" + format_qwen_tool_response(res)
            parts.append(resp_str)
            executed.append(
                {
                    "name": pc.name,
                    "arguments": pc.arguments,
                    "dialect": pc.dialect,
                    "result": res,
                    "formatted_response": resp_str.strip(),
                }
            )
            cursor = end
        parts.append(assistant_text[cursor:])
        return {
            "dialect": detected,
            "calls": executed,
            "augmented_transcript": "".join(parts),
        }

    def run_ergo_inline(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
    ) -> dict[str, Any]:
        """Multi-hop Amazon Ergo inline mid-thought runner (`<ctrl3>..<ctrl4>` -> `<ctrl5>..<ctrl6>`)."""
        stream = prompt if prompt.endswith("<ctrl1>") else f"{prompt}\nAssistant<ctrl0><ctrl1>"
        transcript = ""
        hops: list[dict[str, Any]] = []
        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            calls = parse_ergo_tool_calls(chunk)
            if not calls:
                final = chunk.split("<ctrl2>", 1)[-1].replace("<ctrl100>", "").strip()
                return {
                    "dialect": "ergo_inline",
                    "final_answer": final,
                    "hops": hops,
                    "full_transcript": transcript,
                }
            hop_recs: list[dict[str, Any]] = []
            injected_parts: list[str] = []
            for pc in calls:
                res = self.execute(pc.name, pc.arguments, from_xml=False)
                resp = format_ergo_tool_response(res, inline_mid_thought=True)
                injected_parts.append(resp)
                hop_recs.append({"name": pc.name, "arguments": pc.arguments, "result": res})
            hops.append({"hop": hop_idx, "calls": hop_recs})
            injected = "".join(injected_parts)
            stream += injected
            transcript += injected
        return {
            "dialect": "ergo_inline",
            "final_answer": "",
            "hops": hops,
            "full_transcript": transcript,
            "stopped_reason": "max_hops_exceeded",
        }

    def run_qwen_inkling(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
    ) -> dict[str, Any]:
        """Multi-hop Qwen/Inkling mid-thought runner (`<tool_call>` -> `<tool_response>`)."""
        stream = prompt if prompt.rstrip().endswith("<think>") else f"{prompt}\n<think>\n"
        transcript = ""
        hops: list[dict[str, Any]] = []
        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            calls = parse_qwen_tool_calls(chunk)
            if not calls:
                final = chunk.split("</think>", 1)[-1].replace("<|im_end|>", "").strip()
                return {
                    "dialect": "qwen_inkling",
                    "final_answer": final,
                    "hops": hops,
                    "full_transcript": transcript,
                }
            hop_recs: list[dict[str, Any]] = []
            injected_parts: list[str] = []
            for pc in calls:
                res = self.execute(pc.name, pc.arguments, from_xml=(pc.dialect == "qwen_xml"))
                resp = "\n" + format_qwen_tool_response(res) + "\n"
                injected_parts.append(resp)
                hop_recs.append({"name": pc.name, "arguments": pc.arguments, "dialect": pc.dialect, "result": res})
            hops.append({"hop": hop_idx, "calls": hop_recs})
            injected = "".join(injected_parts)
            stream += injected
            transcript += injected
        return {
            "dialect": "qwen_inkling",
            "final_answer": "",
            "hops": hops,
            "full_transcript": transcript,
            "stopped_reason": "max_hops_exceeded",
        }


# ---------------------------------------------------------------------------
# Deterministic Demo & Clean CLI
# ---------------------------------------------------------------------------

def run_offline_demo() -> dict[str, Any]:
    """Run a deterministic demonstration covering all 6 cascades-lean conservation laws."""
    return verify_conservation_laws(
        {
            "balances_before": {"alice": 100_000_000, "bob": 100_000_000, "pool": 800_000_000},
            "balances_after": {"alice": 115_000_000, "bob": 84_500_000, "pool": 800_000_000},
            "fees_burned": 500_000,
            "supply0": 1_000_000,
            "burned": 200_000,
            "nav_num": 5,
            "nav_den": 4,
            "reserve0": 1_000_000,
            "sovereign_share_bps": 5_000,
            "total_depth": 400_000_000,
            "shock_u_a_bps": 300,
            "shock_u_b_bps": 50,
            "fee_bps": 30,
            "price_series_sats": [100_000, 115_000, 100_000, 115_000, 100_000],
            "depth_sats": 300_000_000,
            "spread_bps": 150,
        }
    )


def _dump_json(obj: Any, *, pretty: bool = False) -> str:
    if pretty:
        return json.dumps(obj, indent=2, ensure_ascii=False)
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False)


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lean_conservation_guard.py",
        description="Exact integer/rational cascades-lean conservation & anti-hype guardrail CLI.",
    )
    p.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("demo", help="Run deterministic 6-law conservation demonstration")
    sub.add_parser("schema", help="Print verify_conservation_laws JSON tool schema")

    z = sub.add_parser("zero-sum", help="Verify closed-system zero-sum conservation")
    z.add_argument("--before", required=True, help="JSON dict or list of exact integer balances")
    z.add_argument("--after", required=True, help="JSON dict or list of exact integer balances")
    z.add_argument("--fees-burned", type=int, default=0)

    r = sub.add_parser("reserve", help="Verify (S_0 - B_sh) * NAV == R_0")
    r.add_argument("--supply0", type=int, required=True)
    r.add_argument("--burned", type=int, required=True)
    r.add_argument("--nav-num", type=int, required=True)
    r.add_argument("--nav-den", type=int, required=True)
    r.add_argument("--reserve0", type=int, required=True)

    h = sub.add_parser("harmonic", help="Evaluate harmonic saturation D_eff = s*(1-s)*W")
    h.add_argument("--share-bps", type=int, required=True)
    h.add_argument("--total-depth", type=int, required=True)

    lv = sub.add_parser("lvr", help="Evaluate permanent-shock LVR vs burn (|u_a - u_b| > 8f)")
    lv.add_argument("--u-a-bps", type=int, required=True)
    lv.add_argument("--u-b-bps", type=int, required=True)
    lv.add_argument("--fee-bps", type=int, required=True)

    rg = sub.add_parser("regime", help="Classify multi-period price series (strictly descriptive)")
    rg.add_argument("--prices", required=True, help="Comma-separated or JSON list of integer sat prices")

    ta = sub.add_parser("tri-arb", help="Verify triangular arb q = D*r/3 and surplus D*eps^2/2")
    ta.add_argument("--depth-sats", type=int, required=True)
    ta.add_argument("--spread-bps", type=int, required=True)
    ta.add_argument("--fee-bps", type=int, default=0)
    ta.add_argument("--claimed-surplus-sats", type=int, default=None)
    ta.add_argument("--claimed-trade-sats", type=int, default=None)

    mt = sub.add_parser("mid-thought", help="Execute Ergo <ctrl3>..<ctrl4> or Qwen <tool_call> transcript")
    mt.add_argument("--text", default=None, help="Assistant text (or read from stdin)")
    mt.add_argument("--dialect", choices=("auto", "ergo", "qwen"), default="auto")
    mt.add_argument("--ergo-multiturn", action="store_true", help="Emit CodeExecutor<ctrl0> instead of <ctrl5>")

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        if args.cmd == "demo":
            out: Any = run_offline_demo()
        elif args.cmd == "schema":
            out = CONSERVATION_TOOL_SCHEMA
        elif args.cmd == "zero-sum":
            bb = _parse_json_no_floats(args.before)
            ba = _parse_json_no_floats(args.after)
            out = verify_zero_sum_closed_system(bb, ba, args.fees_burned).to_dict()
        elif args.cmd == "reserve":
            out = verify_reserve_conservation(
                args.supply0, args.burned, args.nav_num, args.nav_den, args.reserve0
            ).to_dict()
        elif args.cmd == "harmonic":
            out = evaluate_harmonic_saturation(args.share_bps, args.total_depth).to_dict()
        elif args.cmd == "lvr":
            out = evaluate_lvr_vs_burn_regime(args.u_a_bps, args.u_b_bps, args.fee_bps).to_dict()
        elif args.cmd == "regime":
            prices = _coerce_json_or_int_sequence(args.prices, "prices")
            out = classify_regime_trichotomy(prices).to_dict()
        elif args.cmd == "tri-arb":
            out = verify_triangular_arb_surplus(
                args.depth_sats,
                args.spread_bps,
                fee_bps=args.fee_bps,
                claimed_surplus_sats=args.claimed_surplus_sats,
                claimed_trade_sats=args.claimed_trade_sats,
            ).to_dict()
        elif args.cmd == "mid-thought":
            text = args.text if args.text is not None else sys.stdin.read()
            adapter = LeanGuardToolAdapter()
            out = adapter.execute_mid_thought_trace(
                text,
                dialect=args.dialect,
                ergo_inline=not args.ergo_multiturn,
            )
        else:
            parser.error(f"unknown command: {args.cmd}")
            return 2
        print(_dump_json(out, pretty=args.pretty))
        return 0
    except ConservationGuardError as exc:
        print(_dump_json({"ok": False, "error": str(exc)}, pretty=args.pretty))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
