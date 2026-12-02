#!/usr/bin/env python3
"""Pay4VerifiableInference (`p4i/v2`) Collusion & Bribery Deterrence Game-Theory Simulator.

Pure Python standard library, 100% exact integer & `fractions.Fraction` arithmetic
(ZERO floating-point literals, ZERO `float()` calls, ZERO `/` true-division operators,
ZERO third-party dependencies, ZERO `hashlib` usage).

Core Economic & Game-Theoretic Theorems Modeled and Verified:
  1. **Exact Zero-Sum Conservation (`supply_drift == 0`) Across All 5 Settlement Paths:**
     - `HONEST_CONSENSUS_SETTLED`:
         `escrow_in == worker_payout + verifier_payout`
     - `SOLO_CHEAT_SLASHED` (honest Verifier B / Whistleblower catches cheap-model lie):
         `escrow_in + slash_A == buyer_refund + challenger_bounty + burn`
     - `CARTEL_COLLUSION_UNCAUGHT` (A + B collude, zero open challengers inspect):
         `escrow_in == worker_payout + verifier_payout` (bribe transfers internally A -> B)
     - `CARTEL_COLLUSION_SLASHED` (ANY single honest open permissionless challenger in
       the challenge window catches the signed lie and slashes BOTH `bond_A` and `bond_B`):
         `escrow_in + slash_A + slash_B == buyer_refund + challenger_bounty + burn`
         with 100% Buyer refund (`buyer_refund == escrow_in`), rational Challenger Bounty,
         and provable burn remainder (`burn > 0` defeating Sybil self-slashing!).
     - `FALSE_CHALLENGE_PENALIZED` (malicious challenger disputes honest A + B):
         `escrow_in + challenger_bond == worker_payout + verifier_payout + burn`
  2. **Whistleblower-Defection Equilibrium (Bribery Impossibility Even at `p_open = 0`):**
     Derives the exact minimum `bond_A` and bond-to-bounty ratio such that Attester B's
     guaranteed fraud-proof bounty strictly exceeds ANY bribe Worker A can rationally
     afford — collapsing collusion between independent peers from within even before
     counting external open challengers.
  3. **Open Permissionless Challenger Window Deterrence (Defeats Single-Operator Sybil Cartels):**
     Because cryptographic signatures prove key possession only (not distinct human
     operators), a single operator controlling both Worker A and Attester B is immune to
     internal betrayal. Any single honest open permissionless challenger in the challenge
     window slashes BOTH `bond_A` and `bond_B`, enforcing exact critical detection
     probability `p_crit` and multi-challenger amplification `1 - (1 - q)^M`.
  4. **Anti-Self-Slashing Burn Invariant:**
     Whenever `0 < challenger_bounty_bps < 10_000`, `burn > 0`, making Sybil self-slashing
     strictly negative payoff (`-burn - cost_cheap_model - cost_rubber_stamp - cost_dispute_proof < 0`).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
from fractions import Fraction
import json
import sys
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Protocol & Exact Integer Scaling Constants
# ---------------------------------------------------------------------------

SCHEMA_VERSION = "p4i-cartel-slashing/1"
PROTOCOL_VERSION = "p4i/v2"

BPS_SCALE = 10_000
MILLI_SCALE = 1_000

DEFAULT_CHALLENGER_BOUNTY_BPS = 5_000  # 50.00% paid to winning challenger; 50.00% burned
DEFAULT_CHALLENGE_WINDOW_BLOCKS = 144  # ~24h equivalent challenge / unbonding window

# Canonical reference job market profile (exact satoshis)
DEFAULT_WORKER_FEE_SATS = 8_000
DEFAULT_VERIFIER_BOUNTY_SATS = 2_000
DEFAULT_COST_HONEST_WORKER_SATS = 4_000
DEFAULT_COST_CHEAP_MODEL_SATS = 400
DEFAULT_COST_HONEST_VERIFY_SATS = 1_000
DEFAULT_COST_RUBBER_STAMP_SATS = 50
DEFAULT_COST_DISPUTE_PROOF_SATS = 1_200
DEFAULT_BOND_A_SATS = 25_000
DEFAULT_BOND_B_SATS = 25_000
DEFAULT_CHALLENGER_BOND_SATS = 2_000
DEFAULT_REVEAL_FORFEIT_B_SATS = 1_000


# ---------------------------------------------------------------------------
# Exact Integer & Fraction Utilities (ZERO Float, ZERO `/` Operator)
# ---------------------------------------------------------------------------


def require_exact_int(
    value: Any,
    name: str,
    *,
    min_val: int | None = None,
    max_val: int | None = None,
) -> int:
    """Validate that `value` is an exact `int` (rejecting `bool`, `float`, and non-ints)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int, got {type(value).__name__}")
    if min_val is not None and value < min_val:
        raise ValueError(f"{name} must be >= {min_val}, got {value}")
    if max_val is not None and value > max_val:
        raise ValueError(f"{name} must be <= {max_val}, got {value}")
    return value


def require_exact_fraction(
    value: Any,
    name: str,
    *,
    min_frac: Fraction | None = None,
    max_frac: Fraction | None = None,
) -> Fraction:
    """Validate that `value` is an exact `Fraction` or `int` (rejecting `bool`/`float`)."""
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an exact Fraction or int, got bool")
    if isinstance(value, int):
        frac = Fraction(value, 1)
    elif isinstance(value, Fraction):
        frac = value
    else:
        raise ValueError(f"{name} must be an exact Fraction or int, got {type(value).__name__}")
    if min_frac is not None and frac < min_frac:
        raise ValueError(f"{name} must be >= {min_frac}, got {frac}")
    if max_frac is not None and frac > max_frac:
        raise ValueError(f"{name} must be <= {max_frac}, got {frac}")
    return frac


def ceil_div(numerator: int, denominator: int) -> int:
    """Exact integer ceiling division for any integer `numerator` and positive `denominator`."""
    require_exact_int(numerator, "numerator")
    require_exact_int(denominator, "denominator", min_val=1)
    return -((-numerator) // denominator)


def ceil_fraction(frac: Fraction) -> int:
    """Exact smallest integer `>= frac`."""
    require_exact_fraction(frac, "frac")
    return ceil_div(frac.numerator, frac.denominator)


def floor_fraction(frac: Fraction) -> int:
    """Exact largest integer `<= frac`."""
    require_exact_fraction(frac, "frac")
    return frac.numerator // frac.denominator


def strict_int_above_fraction(frac: Fraction) -> int:
    """Exact smallest integer strictly greater than `frac` (`n > frac`)."""
    require_exact_fraction(frac, "frac")
    return (frac.numerator // frac.denominator) + 1


def bps_of(amount: int, bps: int) -> int:
    """Exact floor basis-point share: `(amount * bps) // 10_000`."""
    require_exact_int(amount, "amount", min_val=0)
    require_exact_int(bps, "bps", min_val=0, max_val=BPS_SCALE)
    return (amount * bps) // BPS_SCALE


def fraction_from_bps(bps: int) -> Fraction:
    """Convert integer basis points (`0..10_000`) to an exact `Fraction`."""
    require_exact_int(bps, "bps", min_val=0, max_val=BPS_SCALE)
    return Fraction(bps, BPS_SCALE)


def fraction_to_bps_floor(frac: Fraction) -> int:
    """Convert exact `Fraction` to floor basis points (`floor(frac * 10_000)`)."""
    require_exact_fraction(frac, "frac")
    scaled = frac * BPS_SCALE
    return scaled.numerator // scaled.denominator


def fraction_to_bps_ceil(frac: Fraction) -> int:
    """Convert exact `Fraction` to ceiling basis points (`ceil(frac * 10_000)`)."""
    require_exact_fraction(frac, "frac")
    scaled = frac * BPS_SCALE
    return ceil_div(scaled.numerator, scaled.denominator)


def format_bps(bps: int) -> str:
    """Format integer basis points as exact percentage string (e.g. `5000` -> `'50.00%'`)."""
    require_exact_int(bps, "bps")
    sign = "-" if bps < 0 else ""
    mag = -bps if bps < 0 else bps
    whole, frac = divmod(mag, 100)
    return f"{sign}{whole}.{frac:02d}%"


def format_fraction_milli(frac: Fraction) -> str:
    """Format exact `Fraction` to rounded-half-up 3-decimal string using pure integers."""
    require_exact_fraction(frac, "frac")
    sign = "-" if frac < 0 else ""
    abs_f = -frac if frac < 0 else frac
    scaled_num = abs_f.numerator * MILLI_SCALE
    den = abs_f.denominator
    # Exact round-half-up: (2 * scaled_num + den) // (2 * den)
    millis = (scaled_num * 2 + den) // (den * 2)
    whole, rem = divmod(millis, MILLI_SCALE)
    return f"{sign}{whole}.{rem:03d}"


def format_fraction_pct(frac: Fraction) -> str:
    """Format exact `Fraction` probability/ratio as percentage string (2 decimal places)."""
    require_exact_fraction(frac, "frac")
    sign = "-" if frac < 0 else ""
    abs_f = -frac if frac < 0 else frac
    scaled_num = abs_f.numerator * BPS_SCALE
    den = abs_f.denominator
    bps = (scaled_num * 2 + den) // (den * 2)
    whole, rem = divmod(bps, 100)
    return f"{sign}{whole}.{rem:02d}%"


def fraction_to_dict(frac: Fraction) -> dict[str, Any]:
    """Serialize an exact `Fraction` into JSON-safe exact integers + display strings."""
    require_exact_fraction(frac, "frac")
    return {
        "numerator": frac.numerator,
        "denominator": frac.denominator,
        "exact_str": f"{frac.numerator}/{frac.denominator}",
        "milli_str": format_fraction_milli(frac),
    }


def min_bond_for_target_bounty(target_bounty_sats: int, challenger_bounty_bps: int) -> int:
    """Exact smallest integer bond `B >= 0` such that `floor(B * bps / 10_000) >= target_bounty_sats`."""
    require_exact_int(target_bounty_sats, "target_bounty_sats")
    require_exact_int(challenger_bounty_bps, "challenger_bounty_bps", min_val=1, max_val=BPS_SCALE)
    if target_bounty_sats <= 0:
        return 0
    return ceil_div(target_bounty_sats * BPS_SCALE, challenger_bounty_bps)


# ---------------------------------------------------------------------------
# Enums & Protocol Parameter Models
# ---------------------------------------------------------------------------


class SettlementVerdict(str, Enum):
    """Exact settlement verdicts for a single `p4i/v2` verifiable inference job."""

    HONEST_CONSENSUS_SETTLED = "HONEST_CONSENSUS_SETTLED"
    SOLO_CHEAT_SLASHED = "SOLO_CHEAT_SLASHED"
    CARTEL_COLLUSION_UNCAUGHT = "CARTEL_COLLUSION_UNCAUGHT"
    CARTEL_COLLUSION_SLASHED = "CARTEL_COLLUSION_SLASHED"
    FALSE_CHALLENGE_PENALIZED = "FALSE_CHALLENGE_PENALIZED"


class WorkerStrategy(str, Enum):
    """Worker A actions in the normal-form / extensive-form verification game."""

    HONEST = "HONEST"
    CHEAT_AND_BRIBE = "CHEAT_AND_BRIBE"


class AttesterStrategy(str, Enum):
    """Attester / Verifier B actions in the normal-form / extensive-form verification game."""

    HONEST_VERIFY_WHISTLEBLOW = "HONEST_VERIFY_WHISTLEBLOW"
    COLLUDE_OR_LAZY = "COLLUDE_OR_LAZY"


@dataclass(frozen=True)
class MarketParams:
    """Exact-integer economic & bond parameters for a `p4i/v2` verifiable inference job."""

    worker_fee: int = DEFAULT_WORKER_FEE_SATS
    verifier_bounty: int = DEFAULT_VERIFIER_BOUNTY_SATS
    cost_honest_worker: int = DEFAULT_COST_HONEST_WORKER_SATS
    cost_cheap_model: int = DEFAULT_COST_CHEAP_MODEL_SATS
    cost_honest_verify: int = DEFAULT_COST_HONEST_VERIFY_SATS
    cost_rubber_stamp: int = DEFAULT_COST_RUBBER_STAMP_SATS
    cost_dispute_proof: int = DEFAULT_COST_DISPUTE_PROOF_SATS
    bond_A: int = DEFAULT_BOND_A_SATS
    bond_B: int = DEFAULT_BOND_B_SATS
    challenger_bounty_bps: int = DEFAULT_CHALLENGER_BOUNTY_BPS
    challenger_bond: int = DEFAULT_CHALLENGER_BOND_SATS
    reveal_forfeit_B: int = DEFAULT_REVEAL_FORFEIT_B_SATS
    challenge_window_blocks: int = DEFAULT_CHALLENGE_WINDOW_BLOCKS

    def __post_init__(self) -> None:
        require_exact_int(self.worker_fee, "worker_fee", min_val=1)
        require_exact_int(self.verifier_bounty, "verifier_bounty", min_val=0)
        require_exact_int(self.cost_honest_worker, "cost_honest_worker", min_val=0)
        require_exact_int(self.cost_cheap_model, "cost_cheap_model", min_val=0)
        require_exact_int(self.cost_honest_verify, "cost_honest_verify", min_val=0)
        require_exact_int(self.cost_rubber_stamp, "cost_rubber_stamp", min_val=0)
        require_exact_int(self.cost_dispute_proof, "cost_dispute_proof", min_val=0)
        require_exact_int(self.bond_A, "bond_A", min_val=1)
        require_exact_int(self.bond_B, "bond_B", min_val=1)
        require_exact_int(
            self.challenger_bounty_bps,
            "challenger_bounty_bps",
            min_val=1,
            max_val=BPS_SCALE,
        )
        require_exact_int(self.challenger_bond, "challenger_bond", min_val=0)
        require_exact_int(self.reveal_forfeit_B, "reveal_forfeit_B", min_val=0)
        require_exact_int(self.challenge_window_blocks, "challenge_window_blocks", min_val=1)
        if self.cost_cheap_model > self.cost_honest_worker:
            raise ValueError(
                "cost_cheap_model must be <= cost_honest_worker "
                f"({self.cost_cheap_model} > {self.cost_honest_worker})"
            )
        if self.cost_rubber_stamp > self.cost_honest_verify:
            raise ValueError(
                "cost_rubber_stamp must be <= cost_honest_verify "
                f"({self.cost_rubber_stamp} > {self.cost_honest_verify})"
            )

    @property
    def escrow_in(self) -> int:
        return self.worker_fee + self.verifier_bounty

    @property
    def compute_savings_A(self) -> int:
        return self.cost_honest_worker - self.cost_cheap_model

    @property
    def compute_savings_B(self) -> int:
        return self.cost_honest_verify - self.cost_rubber_stamp

    @property
    def cartel_compute_savings(self) -> int:
        return self.compute_savings_A + self.compute_savings_B

    @property
    def joint_bond(self) -> int:
        return self.bond_A + self.bond_B

    @property
    def challenger_bounty_solo(self) -> int:
        return bps_of(self.bond_A, self.challenger_bounty_bps)

    @property
    def burn_solo(self) -> int:
        return self.bond_A - self.challenger_bounty_solo

    @property
    def challenger_bounty_cartel(self) -> int:
        return bps_of(self.joint_bond, self.challenger_bounty_bps)

    @property
    def burn_cartel(self) -> int:
        return self.joint_bond - self.challenger_bounty_cartel

    @property
    def honest_payoff_A(self) -> int:
        return self.worker_fee - self.cost_honest_worker

    @property
    def honest_payoff_B(self) -> int:
        return self.verifier_bounty - self.cost_honest_verify

    @property
    def honest_joint_payoff(self) -> int:
        return self.honest_payoff_A + self.honest_payoff_B

    def with_overrides(self, **kwargs: int) -> "MarketParams":
        """Return a validated copy of `MarketParams` with specified integer fields replaced."""
        data = self.to_dict()
        data.update(kwargs)
        # Strip derived fields before reconstruction
        base_fields = (
            "worker_fee",
            "verifier_bounty",
            "cost_honest_worker",
            "cost_cheap_model",
            "cost_honest_verify",
            "cost_rubber_stamp",
            "cost_dispute_proof",
            "bond_A",
            "bond_B",
            "challenger_bounty_bps",
            "challenger_bond",
            "reveal_forfeit_B",
            "challenge_window_blocks",
        )
        return MarketParams(**{k: data[k] for k in base_fields})

    def to_dict(self) -> dict[str, int]:
        return {
            "worker_fee": self.worker_fee,
            "verifier_bounty": self.verifier_bounty,
            "escrow_in": self.escrow_in,
            "cost_honest_worker": self.cost_honest_worker,
            "cost_cheap_model": self.cost_cheap_model,
            "compute_savings_A": self.compute_savings_A,
            "cost_honest_verify": self.cost_honest_verify,
            "cost_rubber_stamp": self.cost_rubber_stamp,
            "compute_savings_B": self.compute_savings_B,
            "cartel_compute_savings": self.cartel_compute_savings,
            "cost_dispute_proof": self.cost_dispute_proof,
            "bond_A": self.bond_A,
            "bond_B": self.bond_B,
            "joint_bond": self.joint_bond,
            "challenger_bounty_bps": self.challenger_bounty_bps,
            "challenger_bounty_solo": self.challenger_bounty_solo,
            "burn_solo": self.burn_solo,
            "challenger_bounty_cartel": self.challenger_bounty_cartel,
            "burn_cartel": self.burn_cartel,
            "challenger_bond": self.challenger_bond,
            "reveal_forfeit_B": self.reveal_forfeit_B,
            "challenge_window_blocks": self.challenge_window_blocks,
        }


# ---------------------------------------------------------------------------
# Exact Zero-Sum Conservation Settlement Ledger
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SettlementOutcome:
    """Exact satoshi accounting & payoff record for one `p4i/v2` job outcome."""

    verdict: SettlementVerdict
    escrow_in: int
    slash_A: int
    slash_B: int
    challenger_bond_forfeited: int
    worker_payout: int
    verifier_payout: int
    buyer_refund: int
    challenger_bounty: int
    burn: int
    bribe_transferred: int
    payoff_A: int
    payoff_B: int
    payoff_C: int
    payoff_buyer_net_transfer: int
    joint_cartel_payoff: int
    total_protocol_in: int
    total_protocol_out: int
    supply_drift: int
    slash_conservation_exact: bool
    buyer_refunded_100_pct: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict.value,
            "escrow_in": self.escrow_in,
            "slash_A": self.slash_A,
            "slash_B": self.slash_B,
            "challenger_bond_forfeited": self.challenger_bond_forfeited,
            "worker_payout": self.worker_payout,
            "verifier_payout": self.verifier_payout,
            "buyer_refund": self.buyer_refund,
            "challenger_bounty": self.challenger_bounty,
            "burn": self.burn,
            "bribe_transferred": self.bribe_transferred,
            "payoff_A": self.payoff_A,
            "payoff_B": self.payoff_B,
            "payoff_C": self.payoff_C,
            "payoff_buyer_net_transfer": self.payoff_buyer_net_transfer,
            "joint_cartel_payoff": self.joint_cartel_payoff,
            "total_protocol_in": self.total_protocol_in,
            "total_protocol_out": self.total_protocol_out,
            "supply_drift": self.supply_drift,
            "slash_conservation_exact": self.slash_conservation_exact,
            "buyer_refunded_100_pct": self.buyer_refunded_100_pct,
        }


def _build_outcome(
    *,
    verdict: SettlementVerdict,
    escrow_in: int,
    slash_A: int,
    slash_B: int,
    challenger_bond_forfeited: int,
    worker_payout: int,
    verifier_payout: int,
    buyer_refund: int,
    challenger_bounty: int,
    burn: int,
    bribe_transferred: int,
    payoff_A: int,
    payoff_B: int,
    payoff_C: int,
) -> SettlementOutcome:
    total_in = escrow_in + slash_A + slash_B + challenger_bond_forfeited
    total_out = worker_payout + verifier_payout + buyer_refund + challenger_bounty + burn
    drift = total_in - total_out
    if drift != 0:
        raise AssertionError(
            f"Conservation violation in {verdict.value}: total_in={total_in} != total_out={total_out}"
        )
    slash_eq = (escrow_in + slash_A + slash_B) == (buyer_refund + challenger_bounty + burn)
    return SettlementOutcome(
        verdict=verdict,
        escrow_in=escrow_in,
        slash_A=slash_A,
        slash_B=slash_B,
        challenger_bond_forfeited=challenger_bond_forfeited,
        worker_payout=worker_payout,
        verifier_payout=verifier_payout,
        buyer_refund=buyer_refund,
        challenger_bounty=challenger_bounty,
        burn=burn,
        bribe_transferred=bribe_transferred,
        payoff_A=payoff_A,
        payoff_B=payoff_B,
        payoff_C=payoff_C,
        payoff_buyer_net_transfer=buyer_refund - escrow_in,
        joint_cartel_payoff=payoff_A + payoff_B,
        total_protocol_in=total_in,
        total_protocol_out=total_out,
        supply_drift=drift,
        slash_conservation_exact=slash_eq,
        buyer_refunded_100_pct=(buyer_refund == escrow_in),
    )


def settle_honest(params: MarketParams) -> SettlementOutcome:
    """Worker A runs the advertised model and Verifier B honestly confirms."""
    return _build_outcome(
        verdict=SettlementVerdict.HONEST_CONSENSUS_SETTLED,
        escrow_in=params.escrow_in,
        slash_A=0,
        slash_B=0,
        challenger_bond_forfeited=0,
        worker_payout=params.worker_fee,
        verifier_payout=params.verifier_bounty,
        buyer_refund=0,
        challenger_bounty=0,
        burn=0,
        bribe_transferred=0,
        payoff_A=params.worker_fee - params.cost_honest_worker,
        payoff_B=params.verifier_bounty - params.cost_honest_verify,
        payoff_C=0,
    )


def settle_solo_cheat_slashed(
    params: MarketParams,
    *,
    bribe_prepaid: int = 0,
) -> SettlementOutcome:
    """Worker A submits a cheap-model lie; honest Verifier B / Whistleblower slashes `bond_A`.

    Exact conservation:
        `escrow_in + slash_A + 0 == buyer_refund + challenger_bounty + burn`
        `buyer_refund == escrow_in` (100% Buyer refund), `supply_drift == 0`.
    """
    require_exact_int(bribe_prepaid, "bribe_prepaid", min_val=0)
    slash_A = params.bond_A
    bounty = params.challenger_bounty_solo
    burn = params.burn_solo
    return _build_outcome(
        verdict=SettlementVerdict.SOLO_CHEAT_SLASHED,
        escrow_in=params.escrow_in,
        slash_A=slash_A,
        slash_B=0,
        challenger_bond_forfeited=0,
        worker_payout=0,
        verifier_payout=0,
        buyer_refund=params.escrow_in,
        challenger_bounty=bounty,
        burn=burn,
        bribe_transferred=bribe_prepaid,
        payoff_A=-slash_A - params.cost_cheap_model - bribe_prepaid,
        payoff_B=bounty - params.cost_dispute_proof + bribe_prepaid,
        payoff_C=0,
    )


def settle_cartel_uncaught(
    params: MarketParams,
    *,
    bribe: int = 0,
) -> SettlementOutcome:
    """Worker A + Attester B collude on a cheap-model lie with zero challenges in window."""
    require_exact_int(bribe, "bribe", min_val=0)
    return _build_outcome(
        verdict=SettlementVerdict.CARTEL_COLLUSION_UNCAUGHT,
        escrow_in=params.escrow_in,
        slash_A=0,
        slash_B=0,
        challenger_bond_forfeited=0,
        worker_payout=params.worker_fee,
        verifier_payout=params.verifier_bounty,
        buyer_refund=0,
        challenger_bounty=0,
        burn=0,
        bribe_transferred=bribe,
        payoff_A=params.worker_fee - params.cost_cheap_model - bribe,
        payoff_B=params.verifier_bounty - params.cost_rubber_stamp + bribe,
        payoff_C=0,
    )


def settle_cartel_slashed(
    params: MarketParams,
    *,
    bribe_prepaid: int = 0,
) -> SettlementOutcome:
    """Worker A + Attester B collude; ANY single honest open challenger slashes BOTH bonds.

    Exact conservation (core protocol invariant):
        `escrow_in + slash_A + slash_B == buyer_refund + challenger_bounty + burn`
        `buyer_refund == escrow_in` (100% Buyer refund), `supply_drift == 0`.
    """
    require_exact_int(bribe_prepaid, "bribe_prepaid", min_val=0)
    slash_A = params.bond_A
    slash_B = params.bond_B
    bounty = params.challenger_bounty_cartel
    burn = params.burn_cartel
    return _build_outcome(
        verdict=SettlementVerdict.CARTEL_COLLUSION_SLASHED,
        escrow_in=params.escrow_in,
        slash_A=slash_A,
        slash_B=slash_B,
        challenger_bond_forfeited=0,
        worker_payout=0,
        verifier_payout=0,
        buyer_refund=params.escrow_in,
        challenger_bounty=bounty,
        burn=burn,
        bribe_transferred=bribe_prepaid,
        payoff_A=-slash_A - params.cost_cheap_model - bribe_prepaid,
        payoff_B=-slash_B - params.cost_rubber_stamp + bribe_prepaid,
        payoff_C=bounty - params.cost_dispute_proof,
    )


def settle_false_challenge(params: MarketParams) -> SettlementOutcome:
    """Malicious Challenger C files a false dispute against honest A + B; C's bond is burned."""
    forfeited = params.challenger_bond
    return _build_outcome(
        verdict=SettlementVerdict.FALSE_CHALLENGE_PENALIZED,
        escrow_in=params.escrow_in,
        slash_A=0,
        slash_B=0,
        challenger_bond_forfeited=forfeited,
        worker_payout=params.worker_fee,
        verifier_payout=params.verifier_bounty,
        buyer_refund=0,
        challenger_bounty=0,
        burn=forfeited,
        bribe_transferred=0,
        payoff_A=params.worker_fee - params.cost_honest_worker,
        payoff_B=params.verifier_bounty - params.cost_honest_verify,
        payoff_C=-forfeited - params.cost_dispute_proof,
    )


def compute_sybil_self_slash_payoff(params: MarketParams) -> int:
    """Exact net payoff if a colluding cartel `(A, B)` acts as its own Challenger C.

    Since Buyer receives 100% of `escrow_in` back and the protocol burns
    `burn_cartel = (bond_A + bond_B) - challenger_bounty_cartel`, the self-slashing
    cartel's net payoff is strictly `-burn_cartel - cost_cheap_model - cost_rubber_stamp - cost_dispute_proof`.
    """
    outcome = settle_cartel_slashed(params)
    # Combined net wealth change across A + B + Sybil C
    combined = outcome.payoff_A + outcome.payoff_B + outcome.payoff_C
    expected = -(
        params.burn_cartel
        + params.cost_cheap_model
        + params.cost_rubber_stamp
        + params.cost_dispute_proof
    )
    if combined != expected:
        raise AssertionError(f"Self-slash identity mismatch: {combined} != {expected}")
    return combined


def verify_all_conservation_laws(
    params: MarketParams,
    *,
    bribe: int = 0,
) -> dict[str, Any]:
    """Execute all 5 settlement outcomes and prove `supply_drift == 0` on every path."""
    require_exact_int(bribe, "bribe", min_val=0)
    outcomes = {
        "honest": settle_honest(params),
        "solo_cheat_slashed": settle_solo_cheat_slashed(params),
        "cartel_uncaught": settle_cartel_uncaught(params, bribe=bribe),
        "cartel_slashed": settle_cartel_slashed(params),
        "false_challenge": settle_false_challenge(params),
    }
    all_zero_drift = all(o.supply_drift == 0 for o in outcomes.values())
    cartel_slash = outcomes["cartel_slashed"]
    solo_slash = outcomes["solo_cheat_slashed"]
    cartel_slash_eq = (
        cartel_slash.escrow_in + cartel_slash.slash_A + cartel_slash.slash_B
        == cartel_slash.buyer_refund + cartel_slash.challenger_bounty + cartel_slash.burn
    )
    solo_slash_eq = (
        solo_slash.escrow_in + solo_slash.slash_A + solo_slash.slash_B
        == solo_slash.buyer_refund + solo_slash.challenger_bounty + solo_slash.burn
    )
    return {
        "all_supply_drift_zero": all_zero_drift,
        "cartel_slash_equation_exact": cartel_slash_eq,
        "solo_slash_equation_exact": solo_slash_eq,
        "cartel_buyer_refund_100_pct": cartel_slash.buyer_refunded_100_pct,
        "solo_buyer_refund_100_pct": solo_slash.buyer_refunded_100_pct,
        "sybil_self_slash_net_payoff": compute_sybil_self_slash_payoff(params),
        "outcomes": {k: v.to_dict() for k, v in outcomes.items()},
    }


# ---------------------------------------------------------------------------
# Multi-Challenger Detection Amplification (Exact `Fraction` Arithmetic)
# ---------------------------------------------------------------------------


def compute_open_challenger_detection_prob(
    num_challengers: int,
    per_challenger_audit_bps: int,
) -> Fraction:
    """Exact probability that AT LEAST ONE of `num_challengers` catches a colluding lie.

    Each independent open permissionless challenger audits with probability
    `q = per_challenger_audit_bps / 10_000`.
    Returns exact `1 - (1 - q)^num_challengers`.
    """
    require_exact_int(num_challengers, "num_challengers", min_val=0)
    require_exact_int(
        per_challenger_audit_bps,
        "per_challenger_audit_bps",
        min_val=0,
        max_val=BPS_SCALE,
    )
    if num_challengers == 0 or per_challenger_audit_bps == 0:
        return Fraction(0, 1)
    if per_challenger_audit_bps == BPS_SCALE:
        return Fraction(1, 1)
    miss_single = Fraction(BPS_SCALE - per_challenger_audit_bps, BPS_SCALE)
    return Fraction(1, 1) - (miss_single ** num_challengers)


def compute_min_challengers_for_deterrence(
    params: MarketParams,
    per_challenger_audit_bps: int,
    *,
    mode: str = "vs_honest",
    max_search: int = 10_000,
) -> int:
    """Exact minimum number of independent open challengers `M >= 1` strictly deterring collusion.

    `mode`:
      - `"vs_honest"`: finds smallest `M` such that `1 - (1 - q)^M > p_crit_vs_honest`
        (honest play strictly dominates coordinated cartel collusion).
      - `"unprofitable"`: finds smallest `M` such that `1 - (1 - q)^M > p_crit_unprofitable`
        (collusion has strictly negative EV even for a GPU-less Sybil attacker).
    """
    require_exact_int(
        per_challenger_audit_bps,
        "per_challenger_audit_bps",
        min_val=1,
        max_val=BPS_SCALE,
    )
    require_exact_int(max_search, "max_search", min_val=1)
    thresholds = compute_minimum_bond_thresholds(params, p_open=Fraction(1, 1))
    if mode == "vs_honest":
        p_crit = thresholds.p_crit_cartel_vs_honest
    elif mode == "unprofitable":
        p_crit = thresholds.p_crit_cartel_unprofitable
    else:
        raise ValueError(f"Unsupported mode {mode!r}; expected 'vs_honest' or 'unprofitable'")

    if p_crit < 0:
        return 0
    if p_crit >= Fraction(1, 1):
        raise ValueError(
            "Collusion cannot be deterred at any probability because p_crit >= 1 "
            f"(p_crit={p_crit})"
        )
    if per_challenger_audit_bps == BPS_SCALE:
        return 1

    miss_single = Fraction(BPS_SCALE - per_challenger_audit_bps, BPS_SCALE)
    miss_limit = Fraction(1, 1) - p_crit
    miss_pow = Fraction(1, 1)
    for m in range(1, max_search + 1):
        miss_pow *= miss_single
        if miss_pow < miss_limit:
            return m
    raise ValueError(
        f"Exceeded max_search={max_search} challengers for audit rate {per_challenger_audit_bps} bps"
    )


# ---------------------------------------------------------------------------
# Exact Bribery Impossibility & Whistleblower-Defection Equilibrium Solver
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BriberyWindowAnalysis:
    """Exact rational analysis of whether ANY mutually profitable bribe `(A -> B)` exists."""

    p_open: Fraction
    bounty_from_A: int
    whistleblower_payoff_B: int
    # Exact max conditional bribe A can offer B (if `p_open < 1`; `None` if A loses even at bribe=0)
    worker_can_profit_at_zero_bribe_marginal: bool
    worker_can_profit_at_zero_bribe_absolute: bool
    max_bribe_A_marginal: Fraction | None
    max_bribe_A_absolute: Fraction | None
    min_bribe_B_to_collude: Fraction | None
    bribery_feasible_marginal: bool
    bribery_feasible_absolute: bool
    whistleblower_strictly_dominates_marginal: bool
    whistleblower_strictly_dominates_absolute: bool
    whistleblower_margin_marginal: Fraction | None
    whistleblower_margin_absolute: Fraction | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "p_open": fraction_to_dict(self.p_open),
            "p_open_pct": format_fraction_pct(self.p_open),
            "bounty_from_A": self.bounty_from_A,
            "whistleblower_payoff_B": self.whistleblower_payoff_B,
            "worker_can_profit_at_zero_bribe_marginal": self.worker_can_profit_at_zero_bribe_marginal,
            "worker_can_profit_at_zero_bribe_absolute": self.worker_can_profit_at_zero_bribe_absolute,
            "max_bribe_A_marginal": (
                None if self.max_bribe_A_marginal is None else fraction_to_dict(self.max_bribe_A_marginal)
            ),
            "max_bribe_A_absolute": (
                None if self.max_bribe_A_absolute is None else fraction_to_dict(self.max_bribe_A_absolute)
            ),
            "min_bribe_B_to_collude": (
                None
                if self.min_bribe_B_to_collude is None
                else fraction_to_dict(self.min_bribe_B_to_collude)
            ),
            "bribery_feasible_marginal": self.bribery_feasible_marginal,
            "bribery_feasible_absolute": self.bribery_feasible_absolute,
            "whistleblower_strictly_dominates_marginal": self.whistleblower_strictly_dominates_marginal,
            "whistleblower_strictly_dominates_absolute": self.whistleblower_strictly_dominates_absolute,
            "whistleblower_margin_marginal": (
                None
                if self.whistleblower_margin_marginal is None
                else fraction_to_dict(self.whistleblower_margin_marginal)
            ),
            "whistleblower_margin_absolute": (
                None
                if self.whistleblower_margin_absolute is None
                else fraction_to_dict(self.whistleblower_margin_absolute)
            ),
        }


def analyze_bribery_and_whistleblower(
    params: MarketParams,
    *,
    p_open: Fraction = Fraction(0, 1),
) -> BriberyWindowAnalysis:
    """Prove whether ANY conditional bribe `b >= 0` makes collusion beat whistleblowing.

    Model:
      Worker A submits a cheap-model lie and offers Attester B a conditional bribe `b >= 0`
      (paid upon uncaught settlement, probability `1 - p_open`).
      - If B defects (whistleblows before signing the lie):
          `U_B(whistleblow) = challenger_bounty_solo - cost_dispute_proof`
          `U_A(caught_by_B) = -bond_A - cost_cheap_model`
      - If B accepts and signs the lie (colludes):
          `E[U_A(collude, b)] = (1 - p_open)*(worker_fee - b) - p_open*bond_A - cost_cheap_model`
          `E[U_B(collude, b)] = (1 - p_open)*(verifier_bounty + b) - p_open*bond_B - cost_rubber_stamp`

    Marginal check: A prefers colluding over playing honestly iff `E[U_A(collude, b)] > U_A(honest)`.
    Absolute check: A prefers colluding over outside option `0` iff `E[U_A(collude, b)] > 0`.
    B prefers colluding over whistleblowing iff `E[U_B(collude, b)] > U_B(whistleblow)`.

    When `p_open == 1` (deterministic honest open challenger in window), collusion yields
    `-bond_A - cost_cheap_model` and `-bond_B - cost_rubber_stamp`, so bribery is
    unconditionally impossible.
    """
    p = require_exact_fraction(p_open, "p_open", min_frac=Fraction(0, 1), max_frac=Fraction(1, 1))
    bounty_A = params.challenger_bounty_solo
    u_b_whistle = bounty_A - params.cost_dispute_proof
    one_minus_p = Fraction(1, 1) - p

    # Marginal A surplus at bribe=0: E[U_A(collude, 0)] - U_A(honest)
    #   = compute_savings_A - p * (worker_fee + bond_A)
    a_marginal_surplus_0 = Fraction(params.compute_savings_A, 1) - p * (
        params.worker_fee + params.bond_A
    )
    # Absolute A surplus at bribe=0: E[U_A(collude, 0)] - 0
    #   = (1 - p) * worker_fee - p * bond_A - cost_cheap_model
    a_absolute_surplus_0 = (
        one_minus_p * params.worker_fee
        - p * params.bond_A
        - Fraction(params.cost_cheap_model, 1)
    )

    if one_minus_p == 0:
        # Deterministic open challenger (`p == 1`): collusion ALWAYS gets slashed!
        # No finite bribe can ever compensate B for guaranteed loss of bond_B,
        # and A strictly loses bond_A + cost_cheap_model.
        return BriberyWindowAnalysis(
            p_open=p,
            bounty_from_A=bounty_A,
            whistleblower_payoff_B=u_b_whistle,
            worker_can_profit_at_zero_bribe_marginal=False,
            worker_can_profit_at_zero_bribe_absolute=False,
            max_bribe_A_marginal=None,
            max_bribe_A_absolute=None,
            min_bribe_B_to_collude=None,
            bribery_feasible_marginal=False,
            bribery_feasible_absolute=False,
            whistleblower_strictly_dominates_marginal=True,
            whistleblower_strictly_dominates_absolute=True,
            whistleblower_margin_marginal=None,
            whistleblower_margin_absolute=None,
        )

    # Exact rational division via Fraction inversion (ZERO `/` operator)
    inv_one_minus_p = Fraction(one_minus_p.denominator, one_minus_p.numerator)

    # Max bribe A is willing to pay (marginal vs honest, and absolute vs 0)
    max_b_marginal = a_marginal_surplus_0 * inv_one_minus_p
    max_b_absolute = a_absolute_surplus_0 * inv_one_minus_p

    # Min bribe B demands to prefer colluding over whistleblowing:
    #   (1 - p) * b > u_b_whistle + p * bond_B + cost_rubber_stamp - (1 - p) * verifier_bounty
    b_gap = (
        Fraction(u_b_whistle + params.cost_rubber_stamp, 1)
        + p * params.bond_B
        - one_minus_p * params.verifier_bounty
    )
    min_b_B = b_gap * inv_one_minus_p

    # Bribe exists iff there is some b >= 0 with:
    #   b < max_b_A  AND  b > min_b_B
    # Equivalently: max_b_A > max(0, min_b_B)
    effective_min_b = min_b_B if min_b_B > 0 else Fraction(0, 1)
    feasible_marginal = (a_marginal_surplus_0 > 0) and (max_b_marginal > effective_min_b)
    feasible_absolute = (a_absolute_surplus_0 > 0) and (max_b_absolute > effective_min_b)

    # Strict whistleblower dominance margin (positive => strictly impossible to bribe)
    margin_marginal = min_b_B - max_b_marginal
    margin_absolute = min_b_B - max_b_absolute

    return BriberyWindowAnalysis(
        p_open=p,
        bounty_from_A=bounty_A,
        whistleblower_payoff_B=u_b_whistle,
        worker_can_profit_at_zero_bribe_marginal=(a_marginal_surplus_0 > 0),
        worker_can_profit_at_zero_bribe_absolute=(a_absolute_surplus_0 > 0),
        max_bribe_A_marginal=max_b_marginal,
        max_bribe_A_absolute=max_b_absolute,
        min_bribe_B_to_collude=min_b_B,
        bribery_feasible_marginal=feasible_marginal,
        bribery_feasible_absolute=feasible_absolute,
        whistleblower_strictly_dominates_marginal=not feasible_marginal,
        whistleblower_strictly_dominates_absolute=not feasible_absolute,
        whistleblower_margin_marginal=margin_marginal,
        whistleblower_margin_absolute=margin_absolute,
    )


# ---------------------------------------------------------------------------
# Exact Minimum Bond & Bond-to-Bounty Ratio Thresholds
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class MinimumBondThresholds:
    """Exact minimum bonds, ratios, and critical probabilities for airtight deterrence."""

    p_open: Fraction
    # Watchtower viability bounds (challenger_bounty > cost_dispute_proof)
    min_bond_A_watchtower: int
    min_joint_bond_watchtower: int
    # Whistleblower bribery-impossibility bounds at p_open = 0 (strictly dominates even with 0 external challengers!)
    min_bond_A_whistleblower_marginal_p0: int
    min_bond_A_whistleblower_absolute_p0: int
    # Open-challenger cartel deterrence bounds at configured p_open
    min_joint_bond_cartel_vs_honest: int
    min_joint_bond_cartel_unprofitable: int
    # Combined recommended minimum bonds (guaranteeing ALL invariants simultaneously)
    recommended_min_bond_A: int
    recommended_min_bond_B: int
    recommended_min_joint_bond: int
    # Exact critical detection probabilities for the CURRENT params.bond_A / params.bond_B
    p_crit_cartel_vs_honest: Fraction
    p_crit_cartel_unprofitable: Fraction
    # Exact bond-to-bounty and bond-to-escrow ratios (ZERO float!)
    bond_to_challenger_bounty_ratio: Fraction
    min_bond_A_to_verifier_bounty_ratio: Fraction | None
    actual_bond_A_to_verifier_bounty_ratio: Fraction | None
    min_bond_A_to_escrow_ratio: Fraction
    actual_bond_A_to_escrow_ratio: Fraction
    min_joint_bond_to_escrow_ratio: Fraction
    actual_joint_bond_to_escrow_ratio: Fraction

    def to_dict(self) -> dict[str, Any]:
        return {
            "p_open": fraction_to_dict(self.p_open),
            "p_open_pct": format_fraction_pct(self.p_open),
            "min_bond_A_watchtower": self.min_bond_A_watchtower,
            "min_joint_bond_watchtower": self.min_joint_bond_watchtower,
            "min_bond_A_whistleblower_marginal_p0": self.min_bond_A_whistleblower_marginal_p0,
            "min_bond_A_whistleblower_absolute_p0": self.min_bond_A_whistleblower_absolute_p0,
            "min_joint_bond_cartel_vs_honest": self.min_joint_bond_cartel_vs_honest,
            "min_joint_bond_cartel_unprofitable": self.min_joint_bond_cartel_unprofitable,
            "recommended_min_bond_A": self.recommended_min_bond_A,
            "recommended_min_bond_B": self.recommended_min_bond_B,
            "recommended_min_joint_bond": self.recommended_min_joint_bond,
            "p_crit_cartel_vs_honest": fraction_to_dict(self.p_crit_cartel_vs_honest),
            "p_crit_cartel_vs_honest_pct": format_fraction_pct(self.p_crit_cartel_vs_honest),
            "p_crit_cartel_unprofitable": fraction_to_dict(self.p_crit_cartel_unprofitable),
            "p_crit_cartel_unprofitable_pct": format_fraction_pct(self.p_crit_cartel_unprofitable),
            "bond_to_challenger_bounty_ratio": fraction_to_dict(
                self.bond_to_challenger_bounty_ratio
            ),
            "min_bond_A_to_verifier_bounty_ratio": (
                None
                if self.min_bond_A_to_verifier_bounty_ratio is None
                else fraction_to_dict(self.min_bond_A_to_verifier_bounty_ratio)
            ),
            "actual_bond_A_to_verifier_bounty_ratio": (
                None
                if self.actual_bond_A_to_verifier_bounty_ratio is None
                else fraction_to_dict(self.actual_bond_A_to_verifier_bounty_ratio)
            ),
            "min_bond_A_to_escrow_ratio": fraction_to_dict(self.min_bond_A_to_escrow_ratio),
            "actual_bond_A_to_escrow_ratio": fraction_to_dict(self.actual_bond_A_to_escrow_ratio),
            "min_joint_bond_to_escrow_ratio": fraction_to_dict(
                self.min_joint_bond_to_escrow_ratio
            ),
            "actual_joint_bond_to_escrow_ratio": fraction_to_dict(
                self.actual_joint_bond_to_escrow_ratio
            ),
        }


def compute_minimum_bond_thresholds(
    params: MarketParams,
    *,
    p_open: Fraction = Fraction(1, 1),
) -> MinimumBondThresholds:
    """Compute exact minimum bonds, bond-to-bounty ratios, and critical detection rates.

    All bounds use strict integer inequalities so meeting the returned minimum guarantees
    STRICT dominance (not mere indifference).
    """
    p = require_exact_fraction(p_open, "p_open", min_frac=Fraction(0, 1), max_frac=Fraction(1, 1))

    # 1. Watchtower viability: challenger_bounty >= cost_dispute_proof + 1
    min_b_watchtower = max(
        1,
        min_bond_for_target_bounty(params.cost_dispute_proof + 1, params.challenger_bounty_bps),
    )

    # 2. Whistleblower-defection bounds even at p_open = 0 (ZERO external challengers!):
    #    Marginal (vs honest play):
    #      bounty_from_A >= compute_savings_A + verifier_bounty + cost_dispute_proof - cost_rubber_stamp + 1
    #    (strict +1 guarantees strict dominance even at the supremum bribe b_max_A!)
    #    Wait: for exact non-existence of ANY b with b < max_b and b > min_b,
    #    min_b >= max_b suffices (non-strict), and +1 guarantees strict margin > 0!
    target_bounty_wb_marginal = (
        params.compute_savings_A
        + params.verifier_bounty
        + params.cost_dispute_proof
        - params.cost_rubber_stamp
        + 1
    )
    min_bond_A_wb_marginal_p0 = max(
        min_b_watchtower,
        min_bond_for_target_bounty(target_bounty_wb_marginal, params.challenger_bounty_bps),
    )

    #    Absolute (even if A offers 100% of worker_fee - cost_cheap_model as bribe!):
    #      bounty_from_A >= escrow_in - cost_cheap_model - cost_rubber_stamp + cost_dispute_proof + 1
    target_bounty_wb_absolute = (
        params.escrow_in
        - params.cost_cheap_model
        - params.cost_rubber_stamp
        + params.cost_dispute_proof
        + 1
    )
    min_bond_A_wb_absolute_p0 = max(
        min_bond_A_wb_marginal_p0,
        min_bond_for_target_bounty(target_bounty_wb_absolute, params.challenger_bounty_bps),
    )

    # 3. Critical detection probabilities for CURRENT (bond_A, bond_B):
    #    J_honest > E[J_collude]  <=>  p * (escrow_in + bond_A + bond_B) > cartel_compute_savings
    denom_total = params.escrow_in + params.joint_bond
    p_crit_vs_honest = Fraction(params.cartel_compute_savings, denom_total)
    uncaught_net_revenue = max(
        0,
        params.escrow_in - params.cost_cheap_model - params.cost_rubber_stamp,
    )
    p_crit_unprofitable = Fraction(uncaught_net_revenue, denom_total)

    # 4. Minimum joint cartel bond (bond_A + bond_B) at given p_open:
    if p == 0:
        # At p_open == 0, open challengers never catch a single-operator Sybil cartel;
        # report exact watchtower + whistleblower baseline (open-challenger deterrence needs p > 0).
        min_joint_vs_honest = min_b_watchtower
        min_joint_unprofitable = min_b_watchtower
    else:
        inv_p = Fraction(p.denominator, p.numerator)
        # Need: joint_bond > cartel_compute_savings / p - escrow_in
        req_vs_honest_frac = Fraction(params.cartel_compute_savings, 1) * inv_p - Fraction(
            params.escrow_in, 1
        )
        min_joint_vs_honest = max(min_b_watchtower, strict_int_above_fraction(req_vs_honest_frac))

        # Need: joint_bond > ((1 - p)*escrow_in - cost_cheap - cost_rubber) / p
        #                  = uncaught_net_revenue / p - escrow_in
        req_unprof_frac = Fraction(uncaught_net_revenue, 1) * inv_p - Fraction(params.escrow_in, 1)
        min_joint_unprofitable = max(min_b_watchtower, strict_int_above_fraction(req_unprof_frac))

    # 5. Combined recommended minimum bonds guaranteeing BOTH whistleblower impossibility
    #    (even at p=0!) AND Sybil-cartel deterrence at p_open AND watchtower viability:
    rec_bond_A = max(min_bond_A_wb_absolute_p0, min_b_watchtower)
    # Attester B must also hold real slashable skin-in-the-game:
    # at least watchtower-viable and enough so rec_bond_A + rec_bond_B covers cartel bounds.
    # Also ensure B's bond covers verifier_bounty + compute_savings_B so B loses strictly on slash.
    min_bond_B_skin = max(
        min_b_watchtower,
        params.verifier_bounty + params.compute_savings_B + 1,
        min_joint_unprofitable - rec_bond_A,
        min_joint_vs_honest - rec_bond_A,
    )
    rec_bond_B = max(1, min_bond_B_skin)
    rec_joint = rec_bond_A + rec_bond_B

    # 6. Exact ratios (ZERO float!)
    bond_to_chal_bounty = Fraction(BPS_SCALE, params.challenger_bounty_bps)
    if params.verifier_bounty > 0:
        min_ratio_vb: Fraction | None = Fraction(rec_bond_A, params.verifier_bounty)
        actual_ratio_vb: Fraction | None = Fraction(params.bond_A, params.verifier_bounty)
    else:
        min_ratio_vb = None
        actual_ratio_vb = None

    return MinimumBondThresholds(
        p_open=p,
        min_bond_A_watchtower=min_b_watchtower,
        min_joint_bond_watchtower=min_b_watchtower,
        min_bond_A_whistleblower_marginal_p0=min_bond_A_wb_marginal_p0,
        min_bond_A_whistleblower_absolute_p0=min_bond_A_wb_absolute_p0,
        min_joint_bond_cartel_vs_honest=min_joint_vs_honest,
        min_joint_bond_cartel_unprofitable=min_joint_unprofitable,
        recommended_min_bond_A=rec_bond_A,
        recommended_min_bond_B=rec_bond_B,
        recommended_min_joint_bond=rec_joint,
        p_crit_cartel_vs_honest=p_crit_vs_honest,
        p_crit_cartel_unprofitable=p_crit_unprofitable,
        bond_to_challenger_bounty_ratio=bond_to_chal_bounty,
        min_bond_A_to_verifier_bounty_ratio=min_ratio_vb,
        actual_bond_A_to_verifier_bounty_ratio=actual_ratio_vb,
        min_bond_A_to_escrow_ratio=Fraction(rec_bond_A, params.escrow_in),
        actual_bond_A_to_escrow_ratio=Fraction(params.bond_A, params.escrow_in),
        min_joint_bond_to_escrow_ratio=Fraction(rec_joint, params.escrow_in),
        actual_joint_bond_to_escrow_ratio=Fraction(params.joint_bond, params.escrow_in),
    )


# ---------------------------------------------------------------------------
# 2x2 Normal-Form Game Matrix & Nash / Dominance Equilibrium Solver
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class PayoffCell:
    """Exact expected payoffs `(payoff_A, payoff_B)` for a strategy pair."""

    worker_strategy: WorkerStrategy
    attester_strategy: AttesterStrategy
    expected_payoff_A: Fraction
    expected_payoff_B: Fraction
    expected_joint_payoff: Fraction
    note: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "worker_strategy": self.worker_strategy.value,
            "attester_strategy": self.attester_strategy.value,
            "expected_payoff_A": fraction_to_dict(self.expected_payoff_A),
            "expected_payoff_B": fraction_to_dict(self.expected_payoff_B),
            "expected_joint_payoff": fraction_to_dict(self.expected_joint_payoff),
            "note": self.note,
        }


@dataclass(frozen=True)
class GameMatrixAnalysis:
    """Complete 2x2 normal-form & coalitional equilibrium certification."""

    p_open: Fraction
    bribe: int
    commit_reveal_enforced: bool
    cells: tuple[PayoffCell, ...]
    honest_verify_strictly_dominates_for_B: bool
    honest_best_response_for_A_given_honest_B: bool
    nash_equilibria: tuple[tuple[str, str], ...]
    strict_nash_equilibria: tuple[tuple[str, str], ...]
    unique_strict_honest_equilibrium: bool
    coalition_honest_strictly_dominates_cartel: bool
    cartel_expected_joint_payoff: Fraction
    honest_joint_payoff: Fraction
    cartel_deterrence_margin: Fraction
    sybil_self_slash_net_payoff: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "p_open": fraction_to_dict(self.p_open),
            "p_open_pct": format_fraction_pct(self.p_open),
            "bribe": self.bribe,
            "commit_reveal_enforced": self.commit_reveal_enforced,
            "cells": [c.to_dict() for c in self.cells],
            "honest_verify_strictly_dominates_for_B": self.honest_verify_strictly_dominates_for_B,
            "honest_best_response_for_A_given_honest_B": self.honest_best_response_for_A_given_honest_B,
            "nash_equilibria": [list(eq) for eq in self.nash_equilibria],
            "strict_nash_equilibria": [list(eq) for eq in self.strict_nash_equilibria],
            "unique_strict_honest_equilibrium": self.unique_strict_honest_equilibrium,
            "coalition_honest_strictly_dominates_cartel": self.coalition_honest_strictly_dominates_cartel,
            "cartel_expected_joint_payoff": fraction_to_dict(self.cartel_expected_joint_payoff),
            "honest_joint_payoff": fraction_to_dict(self.honest_joint_payoff),
            "cartel_deterrence_margin": fraction_to_dict(self.cartel_deterrence_margin),
            "sybil_self_slash_net_payoff": self.sybil_self_slash_net_payoff,
        }


def solve_normal_form_game(
    params: MarketParams,
    *,
    bribe: int = 0,
    p_open: Fraction = Fraction(1, 1),
    commit_reveal_enforced: bool = True,
) -> GameMatrixAnalysis:
    """Construct the exact 2x2 payoff matrix and solve dominance & Nash equilibria.

    Strategies:
      - Worker A: `HONEST` vs `CHEAT_AND_BRIBE`
      - Attester B: `HONEST_VERIFY_WHISTLEBLOW` vs `COLLUDE_OR_LAZY`

    Under `p4i/v2` (`commit_reveal_enforced=True`), an honest Worker A seals
    `C_A = SHA256(salt_A || output_sha256)` before reveal, so a lazy Attester B
    who refuses to run the model cannot copy A's answer and forfeits `reveal_forfeit_B`
    (receiving zero verifier payout). Without commit-reveal (`commit_reveal_enforced=False`),
    a lazy copycat B could copy A's plaintext output and free-ride `verifier_bounty`.
    """
    require_exact_int(bribe, "bribe", min_val=0)
    p = require_exact_fraction(p_open, "p_open", min_frac=Fraction(0, 1), max_frac=Fraction(1, 1))
    one_minus_p = Fraction(1, 1) - p

    honest_out = settle_honest(params)
    solo_slash = settle_solo_cheat_slashed(params)
    cartel_uncaught = settle_cartel_uncaught(params, bribe=bribe)
    cartel_slashed = settle_cartel_slashed(params)

    # Cell (HONEST, HONEST_VERIFY_WHISTLEBLOW)
    hh_A = Fraction(honest_out.payoff_A, 1)
    hh_B = Fraction(honest_out.payoff_B, 1)

    # Cell (HONEST, COLLUDE_OR_LAZY)
    hl_A = Fraction(honest_out.payoff_A, 1)
    if commit_reveal_enforced:
        # Sealed commit-reveal prevents copying A's output -> blind guess fails reveal!
        hl_B = Fraction(-params.reveal_forfeit_B - params.cost_rubber_stamp, 1)
        hl_note = "Sealed commit-reveal blocks copycat peeking; lazy Attester B misses reveal match and forfeits reveal bond."
    else:
        # Naive protocol without sealed commit-reveal lets lazy Attester B copy A's output!
        hl_B = Fraction(params.verifier_bounty - params.cost_rubber_stamp, 1)
        hl_note = "Without commit-reveal, lazy Attester B copies Worker A's plaintext output without re-executing."

    # Cell (CHEAT_AND_BRIBE, HONEST_VERIFY_WHISTLEBLOW)
    # Honest B detects the cheap-model lie and collects whistleblower bounty from bond_A!
    ch_A = Fraction(solo_slash.payoff_A, 1)
    ch_B = Fraction(solo_slash.payoff_B, 1)

    # Cell (CHEAT_AND_BRIBE, COLLUDE_OR_LAZY)
    # Cartel faces open permissionless challengers with probability p_open:
    #   (1 - p_open) * uncaught + p_open * slashed_both_bonds
    cl_A = one_minus_p * cartel_uncaught.payoff_A + p * cartel_slashed.payoff_A
    cl_B = one_minus_p * cartel_uncaught.payoff_B + p * cartel_slashed.payoff_B

    payoff_map: dict[tuple[WorkerStrategy, AttesterStrategy], tuple[Fraction, Fraction]] = {
        (WorkerStrategy.HONEST, AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW): (hh_A, hh_B),
        (WorkerStrategy.HONEST, AttesterStrategy.COLLUDE_OR_LAZY): (hl_A, hl_B),
        (WorkerStrategy.CHEAT_AND_BRIBE, AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW): (ch_A, ch_B),
        (WorkerStrategy.CHEAT_AND_BRIBE, AttesterStrategy.COLLUDE_OR_LAZY): (cl_A, cl_B),
    }

    cells = (
        PayoffCell(
            worker_strategy=WorkerStrategy.HONEST,
            attester_strategy=AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW,
            expected_payoff_A=hh_A,
            expected_payoff_B=hh_B,
            expected_joint_payoff=hh_A + hh_B,
            note="Honest execution & honest verification settle cleanly with zero supply drift.",
        ),
        PayoffCell(
            worker_strategy=WorkerStrategy.HONEST,
            attester_strategy=AttesterStrategy.COLLUDE_OR_LAZY,
            expected_payoff_A=hl_A,
            expected_payoff_B=hl_B,
            expected_joint_payoff=hl_A + hl_B,
            note=hl_note,
        ),
        PayoffCell(
            worker_strategy=WorkerStrategy.CHEAT_AND_BRIBE,
            attester_strategy=AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW,
            expected_payoff_A=ch_A,
            expected_payoff_B=ch_B,
            expected_joint_payoff=ch_A + ch_B,
            note="Attester B defects/whistleblows: bond_A slashed, Buyer refunded 100%, B earns challenger bounty.",
        ),
        PayoffCell(
            worker_strategy=WorkerStrategy.CHEAT_AND_BRIBE,
            attester_strategy=AttesterStrategy.COLLUDE_OR_LAZY,
            expected_payoff_A=cl_A,
            expected_payoff_B=cl_B,
            expected_joint_payoff=cl_A + cl_B,
            note="Cartel collusion: with prob p_open, ANY single honest challenger slashes BOTH bond_A and bond_B.",
        ),
    )

    # Pure-strategy Nash & strict Nash equilibria
    nash: list[tuple[str, str]] = []
    strict_nash: list[tuple[str, str]] = []
    for sa in (WorkerStrategy.HONEST, WorkerStrategy.CHEAT_AND_BRIBE):
        other_a = (
            WorkerStrategy.CHEAT_AND_BRIBE if sa is WorkerStrategy.HONEST else WorkerStrategy.HONEST
        )
        for sb in (AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW, AttesterStrategy.COLLUDE_OR_LAZY):
            other_b = (
                AttesterStrategy.COLLUDE_OR_LAZY
                if sb is AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW
                else AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW
            )
            ua, ub = payoff_map[(sa, sb)]
            ua_alt, _ = payoff_map[(other_a, sb)]
            _, ub_alt = payoff_map[(sa, other_b)]
            if ua >= ua_alt and ub >= ub_alt:
                nash.append((sa.value, sb.value))
            if ua > ua_alt and ub > ub_alt:
                strict_nash.append((sa.value, sb.value))

    honest_pair = (WorkerStrategy.HONEST.value, AttesterStrategy.HONEST_VERIFY_WHISTLEBLOW.value)
    b_strictly_dominant = (hh_B > hl_B) and (ch_B > cl_B)
    a_br_honest = hh_A > ch_A
    unique_strict_honest = (nash == [honest_pair]) and (strict_nash == [honest_pair])

    honest_joint = hh_A + hh_B
    cartel_joint = cl_A + cl_B
    coalition_deterred = honest_joint > cartel_joint

    return GameMatrixAnalysis(
        p_open=p,
        bribe=bribe,
        commit_reveal_enforced=commit_reveal_enforced,
        cells=cells,
        honest_verify_strictly_dominates_for_B=b_strictly_dominant,
        honest_best_response_for_A_given_honest_B=a_br_honest,
        nash_equilibria=tuple(nash),
        strict_nash_equilibria=tuple(strict_nash),
        unique_strict_honest_equilibrium=unique_strict_honest,
        coalition_honest_strictly_dominates_cartel=coalition_deterred,
        cartel_expected_joint_payoff=cartel_joint,
        honest_joint_payoff=honest_joint,
        cartel_deterrence_margin=honest_joint - cartel_joint,
        sybil_self_slash_net_payoff=compute_sybil_self_slash_payoff(params),
    )


# ---------------------------------------------------------------------------
# Full Protocol Equilibrium Certification
# ---------------------------------------------------------------------------


def certify_protocol_equilibrium(
    params: MarketParams,
    *,
    p_open: Fraction = Fraction(1, 1),
    bribe: int | None = None,
    commit_reveal_enforced: bool = True,
) -> dict[str, Any]:
    """Run all 6 economic, game-theoretic, and conservation proofs on `params`.

    If `bribe` is omitted, evaluates the game matrix at Worker A's maximum marginal
    rational bribe `max(0, compute_savings_A)` (worst-case adversarial bribery pressure).
    """
    p = require_exact_fraction(p_open, "p_open", min_frac=Fraction(0, 1), max_frac=Fraction(1, 1))
    test_bribe = params.compute_savings_A if bribe is None else require_exact_int(bribe, "bribe", min_val=0)

    conservation = verify_all_conservation_laws(params, bribe=test_bribe)
    thresholds = compute_minimum_bond_thresholds(params, p_open=p)
    bribery_p0 = analyze_bribery_and_whistleblower(params, p_open=Fraction(0, 1))
    bribery_p = analyze_bribery_and_whistleblower(params, p_open=p)
    game_p = solve_normal_form_game(
        params,
        bribe=test_bribe,
        p_open=p,
        commit_reveal_enforced=commit_reveal_enforced,
    )
    game_p0 = solve_normal_form_game(
        params,
        bribe=test_bribe,
        p_open=Fraction(0, 1),
        commit_reveal_enforced=commit_reveal_enforced,
    )

    honest_ir_ok = (params.honest_payoff_A > 0) and (params.honest_payoff_B > 0)
    watchtower_viable_cartel = params.challenger_bounty_cartel > params.cost_dispute_proof
    watchtower_viable_solo = params.challenger_bounty_solo > params.cost_dispute_proof
    anti_self_slash_ok = (params.burn_cartel > 0) and (game_p.sybil_self_slash_net_payoff < 0)

    checks = {
        "conservation_zero_drift": bool(
            conservation["all_supply_drift_zero"]
            and conservation["cartel_slash_equation_exact"]
            and conservation["solo_slash_equation_exact"]
            and conservation["cartel_buyer_refund_100_pct"]
        ),
        "honest_participation_positive": honest_ir_ok,
        "open_challenger_watchtower_viable": watchtower_viable_cartel and watchtower_viable_solo,
        "anti_self_slashing_burn_positive": anti_self_slash_ok,
        "open_challenger_deters_sybil_cartel": game_p.coalition_honest_strictly_dominates_cartel,
        "whistleblower_dominates_bribery_at_p0": bribery_p0.whistleblower_strictly_dominates_marginal,
        "whistleblower_dominates_full_revenue_bribery_at_p0": (
            bribery_p0.whistleblower_strictly_dominates_absolute
        ),
        "unique_strict_honest_equilibrium": game_p.unique_strict_honest_equilibrium,
        "unique_strict_honest_equilibrium_even_at_p0": game_p0.unique_strict_honest_equilibrium,
    }

    all_airtight = all(checks.values())
    if all_airtight:
        regime_verdict = "AIRTIGHT_HONEST_DOMINANT"
    elif checks["conservation_zero_drift"] and checks["open_challenger_deters_sybil_cartel"]:
        regime_verdict = "OPEN_CHALLENGER_DETERRED_ONLY"
    else:
        regime_verdict = "COLLUSION_VULNERABLE"

    return {
        "schema": SCHEMA_VERSION,
        "protocol": PROTOCOL_VERSION,
        "regime_verdict": regime_verdict,
        "all_checks_pass": all_airtight,
        "checks": checks,
        "params": params.to_dict(),
        "thresholds": thresholds.to_dict(),
        "bribery_analysis_p0": bribery_p0.to_dict(),
        "bribery_analysis_p_open": bribery_p.to_dict(),
        "game_matrix_p_open": game_p.to_dict(),
        "game_matrix_p0": game_p0.to_dict(),
        "conservation": conservation,
    }


# ---------------------------------------------------------------------------
# Multi-Round Deterministic Conservation & Attack Campaign Simulator
# ---------------------------------------------------------------------------


VALID_CAMPAIGN_STRATEGIES = (
    "honest",
    "solo_cheat_whistleblow",
    "cartel_vs_challenger",
    "cartel_uncaught",
    "false_challenge_grief",
)


def simulate_campaign(
    params: MarketParams,
    *,
    rounds: int = 10,
    strategy: str = "cartel_vs_challenger",
    bribe: int = 0,
    catch_every_k: int = 1,
    replenish_bonds: bool = True,
) -> dict[str, Any]:
    """Simulate `rounds` sequential jobs deterministically with exact cumulative conservation.

    `catch_every_k`:
      - For `strategy == "cartel_vs_challenger"`, an honest open permissionless challenger
        inspects and slashes the cartel on every round `r` where `(r % catch_every_k) == 0`
        (1-based round index, so `catch_every_k = 1` catches EVERY round; `catch_every_k = 4`
        models a 25% periodic spot-check cadence catching rounds 4, 8, ...).
    `replenish_bonds`:
      - If `False`, once a cheating Worker A or colluding `(A, B)` is slashed, the slashed
        identities are knocked out and simulation terminates immediately after slashing.
      - If `True`, attacker re-bonds fresh Sybil keys each round to stress-test multi-round
        cumulative losses and conservation invariants.
    """
    require_exact_int(rounds, "rounds", min_val=1, max_val=100_000)
    require_exact_int(bribe, "bribe", min_val=0)
    require_exact_int(catch_every_k, "catch_every_k", min_val=1)
    if strategy not in VALID_CAMPAIGN_STRATEGIES:
        raise ValueError(
            f"Unknown strategy {strategy!r}; valid: {', '.join(VALID_CAMPAIGN_STRATEGIES)}"
        )

    cum_escrow_in = 0
    cum_slash_A = 0
    cum_slash_B = 0
    cum_chal_forfeit = 0
    cum_worker_payout = 0
    cum_verifier_payout = 0
    cum_buyer_refund = 0
    cum_challenger_bounty = 0
    cum_burn = 0
    cum_payoff_A = 0
    cum_payoff_B = 0
    cum_payoff_C = 0
    cum_buyer_net = 0
    rounds_executed = 0
    slashed_rounds = 0
    round_records: list[dict[str, Any]] = []

    for r in range(1, rounds + 1):
        if strategy == "honest":
            out = settle_honest(params)
        elif strategy == "solo_cheat_whistleblow":
            out = settle_solo_cheat_slashed(params)
        elif strategy == "cartel_uncaught":
            out = settle_cartel_uncaught(params, bribe=bribe)
        elif strategy == "false_challenge_grief":
            out = settle_false_challenge(params)
        else:
            # strategy == "cartel_vs_challenger"
            if (r % catch_every_k) == 0:
                out = settle_cartel_slashed(params)
            else:
                out = settle_cartel_uncaught(params, bribe=bribe)

        cum_escrow_in += out.escrow_in
        cum_slash_A += out.slash_A
        cum_slash_B += out.slash_B
        cum_chal_forfeit += out.challenger_bond_forfeited
        cum_worker_payout += out.worker_payout
        cum_verifier_payout += out.verifier_payout
        cum_buyer_refund += out.buyer_refund
        cum_challenger_bounty += out.challenger_bounty
        cum_burn += out.burn
        cum_payoff_A += out.payoff_A
        cum_payoff_B += out.payoff_B
        cum_payoff_C += out.payoff_C
        cum_buyer_net += out.payoff_buyer_net_transfer
        rounds_executed += 1
        was_slashed = (out.slash_A > 0) or (out.slash_B > 0)
        if was_slashed:
            slashed_rounds += 1

        step_in = cum_escrow_in + cum_slash_A + cum_slash_B + cum_chal_forfeit
        step_out = (
            cum_worker_payout
            + cum_verifier_payout
            + cum_buyer_refund
            + cum_challenger_bounty
            + cum_burn
        )
        if step_in != step_out:
            raise AssertionError(
                f"Cumulative conservation failure at round {r}: {step_in} != {step_out}"
            )

        round_records.append(
            {
                "round": r,
                "verdict": out.verdict.value,
                "slash_A": out.slash_A,
                "slash_B": out.slash_B,
                "buyer_refund": out.buyer_refund,
                "challenger_bounty": out.challenger_bounty,
                "burn": out.burn,
                "payoff_A": out.payoff_A,
                "payoff_B": out.payoff_B,
                "payoff_C": out.payoff_C,
                "supply_drift": out.supply_drift,
            }
        )

        if was_slashed and not replenish_bonds:
            break

    total_in = cum_escrow_in + cum_slash_A + cum_slash_B + cum_chal_forfeit
    total_out = (
        cum_worker_payout
        + cum_verifier_payout
        + cum_buyer_refund
        + cum_challenger_bounty
        + cum_burn
    )
    cum_drift = total_in - total_out

    return {
        "strategy": strategy,
        "rounds_requested": rounds,
        "rounds_executed": rounds_executed,
        "slashed_rounds": slashed_rounds,
        "catch_every_k": catch_every_k,
        "replenish_bonds": replenish_bonds,
        "cumulative": {
            "escrow_in": cum_escrow_in,
            "slash_A": cum_slash_A,
            "slash_B": cum_slash_B,
            "challenger_bond_forfeited": cum_chal_forfeit,
            "worker_payout": cum_worker_payout,
            "verifier_payout": cum_verifier_payout,
            "buyer_refund": cum_buyer_refund,
            "challenger_bounty": cum_challenger_bounty,
            "burn": cum_burn,
            "total_protocol_in": total_in,
            "total_protocol_out": total_out,
            "supply_drift": cum_drift,
            "payoff_A": cum_payoff_A,
            "payoff_B": cum_payoff_B,
            "joint_cartel_payoff": cum_payoff_A + cum_payoff_B,
            "payoff_C": cum_payoff_C,
            "buyer_net_transfer": cum_buyer_net,
        },
        "rounds": round_records,
    }


# ---------------------------------------------------------------------------
# Regime Sweep Across Bond Multiples & Open-Challenger Detection Probabilities
# ---------------------------------------------------------------------------


def sweep_bond_and_detection_regimes(
    base_params: MarketParams,
    *,
    bond_multiples_of_escrow: Sequence[int] = (1, 2, 3, 5, 10),
    detection_probs_bps: Sequence[int] = (0, 500, 1_000, 2_500, 5_000, 10_000),
) -> list[dict[str, Any]]:
    """Sweep `(bond_A = bond_B = k * escrow_in)` x `p_open_bps` using exact integers."""
    rows: list[dict[str, Any]] = []
    for mult in bond_multiples_of_escrow:
        require_exact_int(mult, "bond_multiple", min_val=1)
        bond_val = mult * base_params.escrow_in
        p_cfg = base_params.with_overrides(bond_A=bond_val, bond_B=bond_val)
        for p_bps in detection_probs_bps:
            p_frac = fraction_from_bps(p_bps)
            cert = certify_protocol_equilibrium(p_cfg, p_open=p_frac)
            game = cert["game_matrix_p_open"]
            rows.append(
                {
                    "bond_multiple_of_escrow": mult,
                    "bond_A": bond_val,
                    "bond_B": bond_val,
                    "p_open_bps": p_bps,
                    "p_open_pct": format_bps(p_bps),
                    "regime_verdict": cert["regime_verdict"],
                    "whistleblower_dominates_p0": cert["checks"][
                        "whistleblower_dominates_bribery_at_p0"
                    ],
                    "whistleblower_dominates_abs_p0": cert["checks"][
                        "whistleblower_dominates_full_revenue_bribery_at_p0"
                    ],
                    "sybil_cartel_deterred": cert["checks"][
                        "open_challenger_deters_sybil_cartel"
                    ],
                    "unique_strict_honest_eq": cert["checks"][
                        "unique_strict_honest_equilibrium"
                    ],
                    "cartel_ev_milli": game["cartel_expected_joint_payoff"]["milli_str"],
                    "honest_joint_milli": game["honest_joint_payoff"]["milli_str"],
                    "supply_drift": cert["conservation"]["outcomes"]["cartel_slashed"][
                        "supply_drift"
                    ],
                }
            )
    return rows


# ---------------------------------------------------------------------------
# Human-Readable Report & CLI
# ---------------------------------------------------------------------------


def format_text_report(cert: dict[str, Any]) -> str:
    """Format a concise plain-text report from `certify_protocol_equilibrium` output."""
    p = cert["params"]
    th = cert["thresholds"]
    cs = cert["conservation"]["outcomes"]["cartel_slashed"]
    ss = cert["conservation"]["outcomes"]["solo_cheat_slashed"]
    wb0 = cert["bribery_analysis_p0"]
    gm = cert["game_matrix_p_open"]

    lines = [
        f"=== p4i-cartel-slashing ({cert['protocol']} | {cert['schema']}) ===",
        f"Regime Verdict : {cert['regime_verdict']} (all_checks_pass={cert['all_checks_pass']})",
        "",
        "1. Job & Bond Parameters (exact sats):",
        f"   escrow_in={p['escrow_in']} (worker_fee={p['worker_fee']} + verifier_bounty={p['verifier_bounty']})",
        f"   honest_costs=(A:{p['cost_honest_worker']}, B:{p['cost_honest_verify']}) | "
        f"cheap_costs=(A:{p['cost_cheap_model']}, B:{p['cost_rubber_stamp']}) | "
        f"dispute_cost={p['cost_dispute_proof']}",
        f"   bonds=(bond_A={p['bond_A']}, bond_B={p['bond_B']}, joint={p['joint_bond']}) | "
        f"challenger_bounty_bps={p['challenger_bounty_bps']} ({format_bps(p['challenger_bounty_bps'])})",
        "",
        "2. Cartel Collusion Slashed (ANY single honest open challenger):",
        f"   IN : escrow_in({cs['escrow_in']}) + slash_A({cs['slash_A']}) + slash_B({cs['slash_B']}) = {cs['total_protocol_in']} sats",
        f"   OUT: buyer_refund({cs['buyer_refund']}) + challenger_bounty({cs['challenger_bounty']}) + burn({cs['burn']}) = {cs['total_protocol_out']} sats",
        f"   supply_drift={cs['supply_drift']} | buyer_refund_100%={cs['buyer_refunded_100_pct']} | "
        f"challenger_net_payoff={cs['payoff_C']} sats | sybil_self_slash={gm['sybil_self_slash_net_payoff']} sats",
        "",
        "3. Whistleblower Defection Slashed (Attester B betrays briber Worker A):",
        f"   IN : escrow_in({ss['escrow_in']}) + slash_A({ss['slash_A']}) + slash_B({ss['slash_B']}) = {ss['total_protocol_in']} sats",
        f"   OUT: buyer_refund({ss['buyer_refund']}) + challenger_bounty({ss['challenger_bounty']}) + burn({ss['burn']}) = {ss['total_protocol_out']} sats",
        f"   B_whistleblow_payoff={wb0['whistleblower_payoff_B']} sats | "
        f"p0_bribery_feasible_marginal={wb0['bribery_feasible_marginal']} | "
        f"p0_bribery_feasible_absolute={wb0['bribery_feasible_absolute']}",
        "",
        "4. Exact Minimum Bonds & Ratios (zero-float Fraction):",
        f"   min_bond_A (watchtower)               = {th['min_bond_A_watchtower']} sats",
        f"   min_bond_A (whistleblower marginal)   = {th['min_bond_A_whistleblower_marginal_p0']} sats (at p_open=0)",
        f"   min_bond_A (whistleblower absolute)   = {th['min_bond_A_whistleblower_absolute_p0']} sats (at p_open=0)",
        f"   recommended_min_bonds                 = (A:{th['recommended_min_bond_A']}, B:{th['recommended_min_bond_B']})",
        f"   bond / challenger_bounty ratio        = {th['bond_to_challenger_bounty_ratio']['milli_str']}x "
        f"({th['bond_to_challenger_bounty_ratio']['exact_str']})",
    ]
    if th["min_bond_A_to_verifier_bounty_ratio"] is not None:
        lines.append(
            f"   min bond_A / verifier_bounty ratio    = "
            f"{th['min_bond_A_to_verifier_bounty_ratio']['milli_str']}x "
            f"({th['min_bond_A_to_verifier_bounty_ratio']['exact_str']})"
        )
    lines.extend(
        [
            f"   min bond_A / escrow_in ratio          = {th['min_bond_A_to_escrow_ratio']['milli_str']}x "
            f"({th['min_bond_A_to_escrow_ratio']['exact_str']})",
            f"   critical detection prob p_crit_honest = {th['p_crit_cartel_vs_honest_pct']} "
            f"({th['p_crit_cartel_vs_honest']['exact_str']})",
            f"   critical detection prob p_crit_neg_ev = {th['p_crit_cartel_unprofitable_pct']} "
            f"({th['p_crit_cartel_unprofitable']['exact_str']})",
            "",
            "5. Game Equilibrium:",
            f"   unique_strict_honest_equilibrium      = {gm['unique_strict_honest_equilibrium']}",
            f"   honest_verify_strictly_dominates_B    = {gm['honest_verify_strictly_dominates_for_B']}",
            f"   coalition_honest_dominates_cartel     = {gm['coalition_honest_strictly_dominates_cartel']}",
            f"   strict_nash_equilibria                = {gm['strict_nash_equilibria']}",
        ]
    )
    return "\n".join(lines)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="p4i/v2 exact-integer collusion & bribery deterrence simulator (zero float)."
    )
    parser.add_argument("--worker-fee", type=int, default=DEFAULT_WORKER_FEE_SATS)
    parser.add_argument("--verifier-bounty", type=int, default=DEFAULT_VERIFIER_BOUNTY_SATS)
    parser.add_argument("--cost-honest-worker", type=int, default=DEFAULT_COST_HONEST_WORKER_SATS)
    parser.add_argument("--cost-cheap-model", type=int, default=DEFAULT_COST_CHEAP_MODEL_SATS)
    parser.add_argument("--cost-honest-verify", type=int, default=DEFAULT_COST_HONEST_VERIFY_SATS)
    parser.add_argument("--cost-rubber-stamp", type=int, default=DEFAULT_COST_RUBBER_STAMP_SATS)
    parser.add_argument("--cost-dispute-proof", type=int, default=DEFAULT_COST_DISPUTE_PROOF_SATS)
    parser.add_argument("--bond-a", type=int, default=DEFAULT_BOND_A_SATS)
    parser.add_argument("--bond-b", type=int, default=DEFAULT_BOND_B_SATS)
    parser.add_argument("--challenger-bounty-bps", type=int, default=DEFAULT_CHALLENGER_BOUNTY_BPS)
    parser.add_argument("--challenger-bond", type=int, default=DEFAULT_CHALLENGER_BOND_SATS)
    parser.add_argument("--reveal-forfeit-b", type=int, default=DEFAULT_REVEAL_FORFEIT_B_SATS)
    parser.add_argument(
        "--p-open-bps",
        type=int,
        default=BPS_SCALE,
        help="Open-challenger detection probability in basis points (0..10000).",
    )
    parser.add_argument("--sweep", action="store_true", help="Include bond x detection regime sweep.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit exact JSON.")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    params = MarketParams(
        worker_fee=args.worker_fee,
        verifier_bounty=args.verifier_bounty,
        cost_honest_worker=args.cost_honest_worker,
        cost_cheap_model=args.cost_cheap_model,
        cost_honest_verify=args.cost_honest_verify,
        cost_rubber_stamp=args.cost_rubber_stamp,
        cost_dispute_proof=args.cost_dispute_proof,
        bond_A=args.bond_a,
        bond_B=args.bond_b,
        challenger_bounty_bps=args.challenger_bounty_bps,
        challenger_bond=args.challenger_bond,
        reveal_forfeit_B=args.reveal_forfeit_b,
    )
    p_open = fraction_from_bps(args.p_open_bps)
    cert = certify_protocol_equilibrium(params, p_open=p_open)
    if args.sweep:
        cert["regime_sweep"] = sweep_bond_and_detection_regimes(params)
    if args.as_json:
        print(json.dumps(cert, indent=2, sort_keys=True))
    else:
        print(format_text_report(cert))
        if args.sweep:
            print("\n6. Bond Multiple x Detection Probability Sweep:")
            for row in cert["regime_sweep"]:
                print(
                    f"   bond={row['bond_multiple_of_escrow']}x escrow | "
                    f"p_open={row['p_open_pct']:>6s} | {row['regime_verdict']:<29s} | "
                    f"cartel_ev={row['cartel_ev_milli']:>10s} | drift={row['supply_drift']}"
                )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
