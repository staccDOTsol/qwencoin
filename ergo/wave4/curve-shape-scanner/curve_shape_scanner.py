#!/usr/bin/env python3
"""Reproducible Launchpad Curve-Shape Fingerprint & Near-Duplicate Cluster Scanner.

Pure Python standard library + NumPy descriptive statistical toolkit for analyzing
public launchpad time-series and holder snapshots:

1. Deterministic Curve-Shape Fingerprinting:
   Resamples `(timestamps, prices, volumes)` onto a uniform normalized-time grid and
   builds a scale-invariant, L2-normalized multi-channel feature vector capturing
   log-price trajectory, smoothed price velocity, volume cumulative-deviation &
   density profile, and event-arrival cadence.
2. Near-Duplicate Launch-Curve Clustering:
   Computes the exact pairwise cosine similarity matrix and extracts connected-
   component clusters above a configurable cosine similarity threshold, along with
   cluster cohesion metrics and Wilson 95% confidence intervals on clustered share.
3. Holder Concentration Indices:
   Computes exact population Gini coefficient, Herfindahl-Hirschman Index (HHI on
   both [0, 1] and [0, 10000] scales), normalized HHI, effective holder count
   (1 / HHI), and top-K share metrics.
4. Block-0 / Creation-Slot Early-Buy Metrics & Exact Wilson 95% CIs:
   Quantifies buy-count and buy-volume ratios occurring in the creation slot
   (Block-0 window) with exact Wilson score confidence intervals using
   `statistics.NormalDist().inv_cdf`.
5. Mandatory Methodological Candor:
   Every report and tool output embeds a structured `methodological_limits` block
   explaining plainly what public ledger statistics measure versus what they do
   not prove (including that public network addresses do not identify operators
   without KYC).
6. Mid-Thought Tool Adapter (`scan_launch_clusters`):
   Supports Amazon Ergo (`<ctrl3>..<ctrl4>` -> `<ctrl5>..<ctrl6>` / `CodeExecutor`)
   and Qwen/Inkling (`<tool_call>..</tool_call>` JSON & XML -> `<tool_response>`)
   multi-hop mid-thought loops.
"""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import json
import math
from pathlib import Path
import re
from statistics import NormalDist
from typing import Any, Callable, Mapping, Sequence

import numpy as np

# ---------------------------------------------------------------------------
# Constants & Canonical Methodological Limits
# ---------------------------------------------------------------------------

SCHEMA_VERSION: str = "1.0.0"
DEFAULT_NUM_BINS: int = 32
DEFAULT_SIMILARITY_THRESHOLD: float = 0.95
DEFAULT_MIN_CLUSTER_SIZE: int = 2
DEFAULT_CONFIDENCE: float = 0.95
DEFAULT_EARLY_SLOT_WINDOW: int = 0
TOOL_NAME_SCAN: str = "scan_launch_clusters"

# Variance-proportioned channel weights (squared weights sum to 1.0)
CHANNEL_WEIGHTS: dict[str, float] = {
    "log_price_curve": math.sqrt(0.30),
    "log_price_velocity": math.sqrt(0.20),
    "volume_cdf_dev": math.sqrt(0.15),
    "volume_density": math.sqrt(0.15),
    "time_cadence_dev": math.sqrt(0.10),
    "time_density": math.sqrt(0.10),
}

NON_ATTRIBUTION_STATEMENT: str = (
    "Public network addresses do not identify operators without KYC or verified "
    "off-chain records. Curve-shape similarity, holder concentration, and "
    "creation-slot activity are purely descriptive public-ledger statistics and "
    "do not attribute launches to any real-world person, group, or legal entity."
)


def build_methodological_limits(
    *,
    num_bins: int = DEFAULT_NUM_BINS,
    similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    confidence: float = DEFAULT_CONFIDENCE,
    early_slot_window: int = DEFAULT_EARLY_SLOT_WINDOW,
) -> dict[str, Any]:
    """Build the mandatory structured methodological candor & non-attribution block."""
    return {
        "scope": "descriptive_public_ledger_statistics_only",
        "non_attribution_statement": NON_ATTRIBUTION_STATEMENT,
        "parameters_audited": {
            "num_bins": int(num_bins),
            "similarity_threshold": float(similarity_threshold),
            "wilson_confidence": float(confidence),
            "early_slot_window": int(early_slot_window),
        },
        "what_metrics_measure": [
            (
                "Geometric cosine similarity between deterministic L2-normalized "
                "resampled time-cadence, volume-profile, and log-price trajectory "
                "vectors over the observed launch window."
            ),
            (
                "Observed supply dispersion across supplied public holder balances "
                "using exact population Gini and Herfindahl-Hirschman (HHI) indices."
            ),
            (
                "Observed proportion and volume share of buy events recorded within "
                "the configured creation-slot (Block-0) window relative to total "
                "observed buys in the supplied trade slice."
            ),
            (
                "Exact Wilson score confidence intervals for observed binomial count "
                "proportions under an independent-trials working model."
            ),
        ],
        "what_metrics_do_not_prove": [
            (
                "Real-world operator identity, common ownership, or coordination "
                "between distinct addresses (public network addresses do not "
                "identify operators without KYC)."
            ),
            (
                "Intent, misconduct, market manipulation, legal liability, or "
                "violation of any law or venue policy."
            ),
            (
                "Whether high curve-shape similarity reflects a reused launch "
                "template versus shared deterministic bonding-curve parameters, "
                "public open-source tooling, or common market regime effects."
            ),
            (
                "Beneficial ownership of balances held in smart contracts, "
                "liquidity pools, custodial vaults, or split wallets."
            ),
            (
                "Future price behavior, liquidity durability, or investment "
                "suitability."
            ),
        ],
        "statistical_caveats": [
            (
                "Cluster assignments depend on resampling bin count, observation "
                "window boundaries, and cosine similarity threshold; borderline "
                "pairs should be checked via threshold sensitivity analysis."
            ),
            (
                "Gini and HHI values change if protocol escrow contracts, AMM "
                "pools, or burn addresses are included or excluded from the "
                "holder snapshot."
            ),
            (
                "Wilson score intervals assume independent Bernoulli trials; "
                "batched or correlated order flow reduces effective sample size "
                "relative to raw transaction counts."
            ),
        ],
    }


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TradeEvent:
    """Single public buy/sell observation at a discrete ledger slot or block."""

    slot: int
    side: str  # "buy" or "sell"
    volume: float

    def __post_init__(self) -> None:
        if isinstance(self.slot, bool) or not isinstance(self.slot, int):
            raise TypeError(f"slot must be an int, got {type(self.slot).__name__}")
        side_norm = str(self.side).strip().lower()
        if side_norm not in ("buy", "sell"):
            raise ValueError(f"side must be 'buy' or 'sell', got {self.side!r}")
        object.__setattr__(self, "side", side_norm)
        vol = float(self.volume)
        if not math.isfinite(vol) or vol < 0.0:
            raise ValueError(f"volume must be finite and >= 0, got {self.volume!r}")
        object.__setattr__(self, "volume", vol)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> TradeEvent:
        return cls(
            slot=int(raw["slot"]),
            side=str(raw.get("side", "buy")),
            volume=float(raw["volume"]),
        )


@dataclass(frozen=True)
class LaunchCurveRecord:
    """Normalized input record describing one public launchpad curve snapshot."""

    launch_id: str
    timestamps: tuple[float, ...]
    prices: tuple[float, ...]
    volumes: tuple[float, ...]
    creation_slot: int = 0
    holder_balances: tuple[float, ...] = ()
    trades: tuple[TradeEvent, ...] = ()
    block0_buy_count: int | None = None
    total_buy_count: int | None = None
    block0_buy_volume: float | None = None
    total_buy_volume: float | None = None
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.launch_id, str) or not self.launch_id.strip():
            raise ValueError("launch_id must be a non-empty string")
        if isinstance(self.creation_slot, bool) or not isinstance(self.creation_slot, int):
            raise TypeError(f"creation_slot must be an int, got {type(self.creation_slot).__name__}")

        ts = tuple(float(x) for x in self.timestamps)
        ps = tuple(float(x) for x in self.prices)
        vs = tuple(float(x) for x in self.volumes)
        hb = tuple(float(x) for x in self.holder_balances)

        if len(ts) < 2:
            raise ValueError(f"{self.launch_id}: at least 2 curve observations required, got {len(ts)}")
        if not (len(ts) == len(ps) == len(vs)):
            raise ValueError(
                f"{self.launch_id}: timestamps ({len(ts)}), prices ({len(ps)}), "
                f"and volumes ({len(vs)}) must have equal length"
            )
        for idx, t in enumerate(ts):
            if not math.isfinite(t):
                raise ValueError(f"{self.launch_id}: non-finite timestamp at index {idx}")
            if idx > 0 and t < ts[idx - 1]:
                raise ValueError(
                    f"{self.launch_id}: timestamps must be monotonically non-decreasing "
                    f"(index {idx - 1}: {ts[idx - 1]} > index {idx}: {t})"
                )
        for idx, p in enumerate(ps):
            if not math.isfinite(p) or p <= 0.0:
                raise ValueError(f"{self.launch_id}: price at index {idx} must be finite and > 0, got {p!r}")
        for idx, v in enumerate(vs):
            if not math.isfinite(v) or v < 0.0:
                raise ValueError(f"{self.launch_id}: volume at index {idx} must be finite and >= 0, got {v!r}")
        for idx, b in enumerate(hb):
            if not math.isfinite(b) or b < 0.0:
                raise ValueError(f"{self.launch_id}: holder balance at index {idx} must be finite and >= 0, got {b!r}")

        parsed_trades = tuple(
            t if isinstance(t, TradeEvent) else TradeEvent.from_mapping(t)
            for t in self.trades
        )

        object.__setattr__(self, "timestamps", ts)
        object.__setattr__(self, "prices", ps)
        object.__setattr__(self, "volumes", vs)
        object.__setattr__(self, "holder_balances", hb)
        object.__setattr__(self, "trades", parsed_trades)
        object.__setattr__(self, "metadata", dict(self.metadata))

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> LaunchCurveRecord:
        raw_trades = raw.get("trades", ())
        trades = tuple(
            t if isinstance(t, TradeEvent) else TradeEvent.from_mapping(t)
            for t in raw_trades
        )
        return cls(
            launch_id=str(raw["launch_id"]),
            timestamps=tuple(float(x) for x in raw["timestamps"]),
            prices=tuple(float(x) for x in raw["prices"]),
            volumes=tuple(float(x) for x in raw["volumes"]),
            creation_slot=int(raw.get("creation_slot", 0)),
            holder_balances=tuple(float(x) for x in raw.get("holder_balances", ())),
            trades=trades,
            block0_buy_count=(
                int(raw["block0_buy_count"]) if raw.get("block0_buy_count") is not None else None
            ),
            total_buy_count=(
                int(raw["total_buy_count"]) if raw.get("total_buy_count") is not None else None
            ),
            block0_buy_volume=(
                float(raw["block0_buy_volume"]) if raw.get("block0_buy_volume") is not None else None
            ),
            total_buy_volume=(
                float(raw["total_buy_volume"]) if raw.get("total_buy_volume") is not None else None
            ),
            metadata=dict(raw.get("metadata", {})),
        )


@dataclass(frozen=True)
class WilsonInterval:
    """Exact Wilson score confidence interval for a binomial proportion k / n."""

    successes: int
    trials: int
    confidence: float
    z_score: float
    point_estimate: float
    lower: float
    upper: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class HolderConcentrationMetrics:
    """Descriptive holder balance concentration metrics (Gini, HHI, top-K shares)."""

    holder_count: int
    positive_holder_count: int
    total_balance: float
    gini: float
    hhi: float
    hhi_10k: float
    normalized_hhi: float
    effective_holders: float
    top1_share: float
    top5_share: float
    top10_share: float
    min_holders_for_50pct: int

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class Block0EarlyBuyMetrics:
    """Creation-slot / Block-0 buy ratio metrics with exact Wilson 95% CI on count share."""

    creation_slot: int
    early_slot_window: int
    block0_buy_count: int
    total_buy_count: int
    block0_buy_count_ratio: float
    block0_buy_count_wilson_95: WilsonInterval
    block0_buy_volume: float
    total_buy_volume: float
    block0_buy_volume_ratio: float
    data_source: str  # "trades" | "summary_fields" | "none"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["block0_buy_count_wilson_95"] = self.block0_buy_count_wilson_95.to_dict()
        return d


@dataclass(frozen=True)
class CurveFingerprint:
    """Deterministic L2-normalized multi-channel curve-shape feature vector."""

    launch_id: str
    num_bins: int
    vector_dim: int
    vector: tuple[float, ...]
    l2_norm: float
    is_degenerate_flat: bool
    observation_count: int
    duration_span: float
    log_price_return_total: float
    total_volume: float

    def as_numpy(self) -> np.ndarray:
        return np.asarray(self.vector, dtype=np.float64)

    def to_dict(self, *, include_vector: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "launch_id": self.launch_id,
            "num_bins": self.num_bins,
            "vector_dim": self.vector_dim,
            "l2_norm": self.l2_norm,
            "is_degenerate_flat": self.is_degenerate_flat,
            "observation_count": self.observation_count,
            "duration_span": self.duration_span,
            "log_price_return_total": self.log_price_return_total,
            "total_volume": self.total_volume,
        }
        if include_vector:
            out["vector"] = list(self.vector)
        return out


@dataclass(frozen=True)
class LaunchAnalysis:
    """Per-launch descriptive analysis combining fingerprint, concentration, and Block-0 metrics."""

    launch_id: str
    fingerprint: CurveFingerprint
    holder_concentration: HolderConcentrationMetrics
    block0_early_buy: Block0EarlyBuyMetrics

    def to_dict(self, *, include_vector: bool = False) -> dict[str, Any]:
        return {
            "launch_id": self.launch_id,
            "fingerprint": self.fingerprint.to_dict(include_vector=include_vector),
            "holder_concentration": self.holder_concentration.to_dict(),
            "block0_early_buy": self.block0_early_buy.to_dict(),
        }


@dataclass(frozen=True)
class CurveCluster:
    """Connected-component cluster of launches exceeding the cosine similarity threshold."""

    cluster_id: str
    member_ids: tuple[str, ...]
    size: int
    mean_pairwise_cosine: float
    min_pairwise_cosine: float
    max_pairwise_cosine: float
    centroid_cohesion: float
    mean_gini: float
    mean_hhi: float
    mean_block0_volume_ratio: float
    pooled_block0_buy_wilson_95: WilsonInterval

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "member_ids": list(self.member_ids),
            "size": self.size,
            "mean_pairwise_cosine": self.mean_pairwise_cosine,
            "min_pairwise_cosine": self.min_pairwise_cosine,
            "max_pairwise_cosine": self.max_pairwise_cosine,
            "centroid_cohesion": self.centroid_cohesion,
            "mean_gini": self.mean_gini,
            "mean_hhi": self.mean_hhi,
            "mean_block0_volume_ratio": self.mean_block0_volume_ratio,
            "pooled_block0_buy_wilson_95": self.pooled_block0_buy_wilson_95.to_dict(),
        }


@dataclass(frozen=True)
class ScanReport:
    """Complete reproducible cluster-scan output with mandatory methodological limits."""

    schema_version: str
    total_launches: int
    num_bins: int
    similarity_threshold: float
    min_cluster_size: int
    confidence: float
    early_slot_window: int
    clusters: tuple[CurveCluster, ...]
    singleton_ids: tuple[str, ...]
    near_duplicate_pair_count: int
    total_pair_count: int
    clustered_launch_count: int
    clustered_fraction_wilson_95: WilsonInterval
    near_duplicate_pair_wilson_95: WilsonInterval
    launches: tuple[LaunchAnalysis, ...]
    methodological_limits: dict[str, Any]

    def to_dict(self, *, include_vectors: bool = False) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "total_launches": self.total_launches,
            "num_bins": self.num_bins,
            "similarity_threshold": self.similarity_threshold,
            "min_cluster_size": self.min_cluster_size,
            "confidence": self.confidence,
            "early_slot_window": self.early_slot_window,
            "cluster_count": len(self.clusters),
            "clusters": [c.to_dict() for c in self.clusters],
            "singleton_ids": list(self.singleton_ids),
            "near_duplicate_pair_count": self.near_duplicate_pair_count,
            "total_pair_count": self.total_pair_count,
            "clustered_launch_count": self.clustered_launch_count,
            "clustered_fraction_wilson_95": self.clustered_fraction_wilson_95.to_dict(),
            "near_duplicate_pair_wilson_95": self.near_duplicate_pair_wilson_95.to_dict(),
            "launches": [la.to_dict(include_vector=include_vectors) for la in self.launches],
            "methodological_limits": self.methodological_limits,
        }


# ---------------------------------------------------------------------------
# 1. Exact Wilson Score Confidence Interval
# ---------------------------------------------------------------------------


def wilson_confidence_interval(
    successes: int,
    trials: int,
    *,
    confidence: float = DEFAULT_CONFIDENCE,
) -> WilsonInterval:
    """Compute the exact Wilson (1927) score confidence interval for k / n.

    Uses `statistics.NormalDist().inv_cdf(1 - alpha / 2)` for exact double-precision
    critical values without external dependencies.
    """
    if isinstance(successes, bool) or not isinstance(successes, int):
        raise TypeError(f"successes must be an int, got {type(successes).__name__}")
    if isinstance(trials, bool) or not isinstance(trials, int):
        raise TypeError(f"trials must be an int, got {type(trials).__name__}")
    if trials < 0:
        raise ValueError(f"trials must be >= 0, got {trials}")
    if successes < 0 or successes > trials:
        raise ValueError(f"successes must be in [0, trials], got {successes} / {trials}")
    if not math.isfinite(confidence) or not (0.0 < confidence < 1.0):
        raise ValueError(f"confidence must be in (0, 1), got {confidence!r}")

    z = float(NormalDist().inv_cdf(0.5 + 0.5 * confidence))
    if trials == 0:
        return WilsonInterval(
            successes=0,
            trials=0,
            confidence=float(confidence),
            z_score=z,
            point_estimate=0.0,
            lower=0.0,
            upper=1.0,
        )

    n = float(trials)
    p_hat = float(successes) / n
    z2 = z * z
    denom = 1.0 + z2 / n
    center = (p_hat + z2 / (2.0 * n)) / denom
    radicand = (p_hat * (1.0 - p_hat) / n) + (z2 / (4.0 * n * n))
    half_width = (z / denom) * math.sqrt(max(0.0, radicand))

    lower = 0.0 if successes == 0 else max(0.0, center - half_width)
    upper = 1.0 if successes == trials else min(1.0, center + half_width)

    return WilsonInterval(
        successes=successes,
        trials=trials,
        confidence=float(confidence),
        z_score=z,
        point_estimate=p_hat,
        lower=lower,
        upper=upper,
    )


# ---------------------------------------------------------------------------
# 2. Exact Holder Concentration Indices (Gini & Herfindahl-Hirschman Index)
# ---------------------------------------------------------------------------


def compute_gini(balances: Sequence[float] | np.ndarray) -> float:
    """Compute exact population Gini coefficient in [0, 1) for non-negative balances.

    For sorted values x_(1) <= x_(2) <= ... <= x_(n) with sum S > 0:
        G = sum_{i=1..n} (2*i - n - 1) * x_(i) / (n * S)
    Equivalent to sum_i sum_j |x_i - x_j| / (2 * n * S).
    Returns 0.0 for empty input, single holder, or zero total balance.
    """
    arr = np.asarray(balances, dtype=np.float64)
    if arr.ndim != 1:
        raise ValueError(f"balances must be 1D, got shape {arr.shape}")
    if arr.size == 0:
        return 0.0
    if not np.all(np.isfinite(arr)):
        raise ValueError("balances must contain only finite numbers")
    if np.any(arr < 0.0):
        raise ValueError("balances must be non-negative")

    total = float(np.sum(arr))
    n = int(arr.size)
    if total <= 0.0 or n <= 1:
        return 0.0

    sorted_x = np.sort(arr)
    idx = np.arange(1, n + 1, dtype=np.float64)
    weighted = float(np.dot(2.0 * idx - float(n) - 1.0, sorted_x))
    gini = weighted / (float(n) * total)
    return float(min(1.0, max(0.0, gini)))


def compute_hhi(balances: Sequence[float] | np.ndarray) -> dict[str, float]:
    """Compute exact Herfindahl-Hirschman Index (HHI) statistics for non-negative balances.

    Returns:
      - `hhi`: sum(s_i^2) in [1/n, 1.0] (0.0 if total balance is 0)
      - `hhi_10k`: 10_000 * hhi in [10_000/n, 10_000.0]
      - `normalized_hhi`: (hhi - 1/n) / (1 - 1/n) in [0.0, 1.0] (0.0 if n <= 1 or total == 0)
      - `effective_holders`: 1 / hhi (Hill number of order 2; 0.0 if total == 0)
    """
    arr = np.asarray(balances, dtype=np.float64)
    if arr.ndim != 1:
        raise ValueError(f"balances must be 1D, got shape {arr.shape}")
    if arr.size == 0:
        return {"hhi": 0.0, "hhi_10k": 0.0, "normalized_hhi": 0.0, "effective_holders": 0.0}
    if not np.all(np.isfinite(arr)):
        raise ValueError("balances must contain only finite numbers")
    if np.any(arr < 0.0):
        raise ValueError("balances must be non-negative")

    total = float(np.sum(arr))
    n = int(arr.size)
    if total <= 0.0:
        return {"hhi": 0.0, "hhi_10k": 0.0, "normalized_hhi": 0.0, "effective_holders": 0.0}

    shares = arr / total
    hhi = float(np.dot(shares, shares))
    hhi = float(min(1.0, max(0.0, hhi)))
    hhi_10k = hhi * 10_000.0
    if n <= 1:
        norm_hhi = 0.0
    else:
        inv_n = 1.0 / float(n)
        norm_hhi = float(min(1.0, max(0.0, (hhi - inv_n) / (1.0 - inv_n))))
    eff = (1.0 / hhi) if hhi > 0.0 else 0.0
    return {
        "hhi": hhi,
        "hhi_10k": hhi_10k,
        "normalized_hhi": norm_hhi,
        "effective_holders": eff,
    }


def compute_holder_concentration(
    balances: Sequence[float] | np.ndarray,
) -> HolderConcentrationMetrics:
    """Compute full descriptive holder concentration suite from observed balances."""
    arr = np.asarray(balances, dtype=np.float64)
    if arr.ndim != 1:
        raise ValueError(f"balances must be 1D, got shape {arr.shape}")
    if arr.size > 0:
        if not np.all(np.isfinite(arr)):
            raise ValueError("balances must contain only finite numbers")
        if np.any(arr < 0.0):
            raise ValueError("balances must be non-negative")

    n = int(arr.size)
    pos_count = int(np.sum(arr > 0.0)) if n > 0 else 0
    total = float(np.sum(arr)) if n > 0 else 0.0
    gini = compute_gini(arr)
    hhi_stats = compute_hhi(arr)

    if total <= 0.0 or n == 0:
        return HolderConcentrationMetrics(
            holder_count=n,
            positive_holder_count=pos_count,
            total_balance=total,
            gini=gini,
            hhi=hhi_stats["hhi"],
            hhi_10k=hhi_stats["hhi_10k"],
            normalized_hhi=hhi_stats["normalized_hhi"],
            effective_holders=hhi_stats["effective_holders"],
            top1_share=0.0,
            top5_share=0.0,
            top10_share=0.0,
            min_holders_for_50pct=0,
        )

    desc_shares = np.sort(arr)[::-1] / total
    top1 = float(np.sum(desc_shares[:1]))
    top5 = float(np.sum(desc_shares[:5]))
    top10 = float(np.sum(desc_shares[:10]))
    cum = np.cumsum(desc_shares)
    idx50 = int(np.searchsorted(cum, 0.5, side="left")) + 1
    min_50 = min(idx50, pos_count)

    return HolderConcentrationMetrics(
        holder_count=n,
        positive_holder_count=pos_count,
        total_balance=total,
        gini=gini,
        hhi=hhi_stats["hhi"],
        hhi_10k=hhi_stats["hhi_10k"],
        normalized_hhi=hhi_stats["normalized_hhi"],
        effective_holders=hhi_stats["effective_holders"],
        top1_share=top1,
        top5_share=top5,
        top10_share=top10,
        min_holders_for_50pct=min_50,
    )


# ---------------------------------------------------------------------------
# 3. Block-0 / Creation-Slot Early-Buy Ratio
# ---------------------------------------------------------------------------


def compute_block0_early_buy_metrics(
    record: LaunchCurveRecord,
    *,
    early_slot_window: int = DEFAULT_EARLY_SLOT_WINDOW,
    confidence: float = DEFAULT_CONFIDENCE,
) -> Block0EarlyBuyMetrics:
    """Compute Block-0 / creation-slot buy count and volume ratios with Wilson 95% CI."""
    if isinstance(early_slot_window, bool) or not isinstance(early_slot_window, int) or early_slot_window < 0:
        raise ValueError(f"early_slot_window must be an int >= 0, got {early_slot_window!r}")

    if record.trades:
        b0_count = 0
        total_count = 0
        b0_vol = 0.0
        total_vol = 0.0
        for tr in record.trades:
            if tr.slot < record.creation_slot:
                raise ValueError(
                    f"{record.launch_id}: trade slot {tr.slot} precedes creation_slot {record.creation_slot}"
                )
            if tr.side != "buy":
                continue
            total_count += 1
            total_vol += tr.volume
            if (tr.slot - record.creation_slot) <= early_slot_window:
                b0_count += 1
                b0_vol += tr.volume
        data_source = "trades"
    elif (
        record.block0_buy_count is not None
        or record.total_buy_count is not None
        or record.block0_buy_volume is not None
        or record.total_buy_volume is not None
    ):
        b0_count = int(record.block0_buy_count or 0)
        total_count = int(record.total_buy_count or 0)
        b0_vol = float(record.block0_buy_volume or 0.0)
        total_vol = float(record.total_buy_volume or 0.0)
        if b0_count < 0 or total_count < 0 or b0_count > total_count:
            raise ValueError(
                f"{record.launch_id}: invalid buy count summary {b0_count}/{total_count}"
            )
        if not (math.isfinite(b0_vol) and math.isfinite(total_vol)) or b0_vol < 0.0 or total_vol < 0.0:
            raise ValueError(
                f"{record.launch_id}: invalid buy volume summary {b0_vol}/{total_vol}"
            )
        if b0_vol > total_vol + 1e-12:
            raise ValueError(
                f"{record.launch_id}: block0_buy_volume ({b0_vol}) exceeds total_buy_volume ({total_vol})"
            )
        b0_vol = min(b0_vol, total_vol)
        data_source = "summary_fields"
    else:
        b0_count = 0
        total_count = 0
        b0_vol = 0.0
        total_vol = 0.0
        data_source = "none"

    count_ratio = (float(b0_count) / float(total_count)) if total_count > 0 else 0.0
    vol_ratio = (b0_vol / total_vol) if total_vol > 0.0 else 0.0
    w_ci = wilson_confidence_interval(b0_count, total_count, confidence=confidence)

    return Block0EarlyBuyMetrics(
        creation_slot=record.creation_slot,
        early_slot_window=early_slot_window,
        block0_buy_count=b0_count,
        total_buy_count=total_count,
        block0_buy_count_ratio=count_ratio,
        block0_buy_count_wilson_95=w_ci,
        block0_buy_volume=b0_vol,
        total_buy_volume=total_vol,
        block0_buy_volume_ratio=vol_ratio,
        data_source=data_source,
    )


# ---------------------------------------------------------------------------
# 4. Deterministic Curve-Shape Fingerprinting
# ---------------------------------------------------------------------------


def _smooth_3tap(vec: np.ndarray) -> np.ndarray:
    """Deterministic edge-replicated 3-tap binomial smoothing `[0.25, 0.5, 0.25]`."""
    if vec.size < 3:
        return vec.copy()
    padded = np.empty(vec.size + 2, dtype=np.float64)
    padded[0] = vec[0]
    padded[1:-1] = vec
    padded[-1] = vec[-1]
    return 0.25 * padded[:-2] + 0.50 * padded[1:-1] + 0.25 * padded[2:]


def _soft_unit_l2(vec: np.ndarray, *, tau_rms: float) -> np.ndarray:
    """Tikhonov-regularized L2 normalization preventing near-zero noise blow-up.

    Scales by `1 / sqrt(||vec||_2^2 + len(vec) * tau_rms^2)` so channels with
    strong structural signal reach ~unit norm while nearly uniform/flat channels
    with tiny sampling jitter remain damped instead of amplifying noise.
    """
    if vec.size == 0:
        return vec.copy()
    norm_sq = float(np.dot(vec, vec))
    denom = math.sqrt(norm_sq + float(vec.size) * (tau_rms * tau_rms))
    if denom <= 1e-12:
        return np.zeros_like(vec, dtype=np.float64)
    return vec / denom


def _collapse_coincident_u(
    u: np.ndarray,
    log_prices: np.ndarray,
    volumes: np.ndarray,
    cum_events: np.ndarray,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    """Deterministically collapse coincident normalized timestamps for exact interpolation."""
    unique_u, inv = np.unique(u, return_inverse=True)
    if unique_u.size == u.size:
        return u, log_prices, volumes, cum_events

    k = unique_u.size
    counts = np.bincount(inv, minlength=k).astype(np.float64)
    lp_agg = np.bincount(inv, weights=log_prices, minlength=k) / counts
    vol_agg = np.bincount(inv, weights=volumes, minlength=k)
    # Cumulative event fraction at each unique timestamp is the maximum reached there
    ev_agg = np.zeros(k, dtype=np.float64)
    np.maximum.at(ev_agg, inv, cum_events)
    return unique_u, lp_agg, vol_agg, ev_agg


def compute_curve_fingerprint(
    record: LaunchCurveRecord,
    *,
    num_bins: int = DEFAULT_NUM_BINS,
) -> CurveFingerprint:
    """Compute a deterministic, scale-invariant, L2-normalized curve-shape fingerprint.

    Feature channels (total dimension `6 * num_bins - 3`):
      1. `log_price_curve` (N): regularized resampled log(p(u) / p(0))
      2. `log_price_velocity` (N-1): regularized 3-tap smoothed first difference of log-price
      3. `volume_cdf_dev` (N): regularized deviation of cumulative volume CDF from uniform
      4. `volume_density` (N-1): regularized smoothed, relative per-bin volume density
      5. `time_cadence_dev` (N): regularized deviation of event arrival CDF from uniform
      6. `time_density` (N-1): regularized smoothed, relative per-bin event arrival density

    Each channel undergoes scale-invariant Tikhonov-regularized L2 scaling (so
    near-uniform channels do not amplify sub-bin jitter), is weighted by
    `CHANNEL_WEIGHTS`, concatenated, and L2-normalized to exact unit length.
    """
    if isinstance(num_bins, bool) or not isinstance(num_bins, int) or num_bins < 4:
        raise ValueError(f"num_bins must be an int >= 4, got {num_bins!r}")

    ts = np.asarray(record.timestamps, dtype=np.float64)
    ps = np.asarray(record.prices, dtype=np.float64)
    vs = np.asarray(record.volumes, dtype=np.float64)
    m = int(ts.size)

    duration = float(ts[-1] - ts[0])
    if duration > 0.0:
        u_raw = (ts - ts[0]) / duration
    else:
        u_raw = np.linspace(0.0, 1.0, m, dtype=np.float64)

    log_p_raw = np.log(ps / ps[0])
    cum_events_raw = np.linspace(0.0, 1.0, m, dtype=np.float64)

    u, log_p, vol_step, cum_ev = _collapse_coincident_u(u_raw, log_p_raw, vs, cum_events_raw)

    grid = np.linspace(0.0, 1.0, num_bins, dtype=np.float64)

    # Channel 1 & 2: Resampled log-price curve and smoothed velocity
    if u.size == 1:
        r_grid = np.full(num_bins, log_p[0], dtype=np.float64)
        ev_grid = grid.copy()
        vol_cdf_grid = grid.copy()
        vol_baseline = grid.copy()
    else:
        r_grid = np.interp(grid, u, log_p)
        ev_grid = np.interp(grid, u, cum_ev)

        total_vol_check = float(np.sum(vol_step))
        if total_vol_check > 0.0:
            vol_cdf = np.cumsum(vol_step) / total_vol_check
            vol_cdf_grid = np.interp(grid, u, vol_cdf)
            inv_k = 1.0 / float(u.size)
            vol_baseline = inv_k + (1.0 - inv_k) * grid
        else:
            vol_cdf_grid = grid.copy()
            vol_baseline = grid.copy()

    ch_price = _soft_unit_l2(r_grid, tau_rms=0.02)
    ch_vel = _soft_unit_l2(_smooth_3tap(np.diff(r_grid)), tau_rms=0.005)

    # Channel 3 & 4: Volume CDF deviation from uniform baseline & smoothed relative density
    vol_cdf_dev = vol_cdf_grid - vol_baseline
    vol_pdf_rel = (np.diff(vol_cdf_grid) - np.diff(vol_baseline)) * float(num_bins - 1)
    vol_pdf_centered = _smooth_3tap(vol_pdf_rel)
    ch_vol_cdf = _soft_unit_l2(vol_cdf_dev, tau_rms=0.04)
    ch_vol_pdf = _soft_unit_l2(vol_pdf_centered, tau_rms=0.25)

    # Channel 5 & 6: Event-time arrival cadence deviation & smoothed centered relative density
    ev_cdf_dev = ev_grid - grid
    ev_pdf_rel = np.diff(ev_grid) * float(num_bins - 1) - 1.0
    ev_pdf_centered = _smooth_3tap(ev_pdf_rel)
    ch_time_cdf = _soft_unit_l2(ev_cdf_dev, tau_rms=0.04)
    ch_time_pdf = _soft_unit_l2(ev_pdf_centered, tau_rms=0.25)

    combined = np.concatenate(
        [
            CHANNEL_WEIGHTS["log_price_curve"] * ch_price,
            CHANNEL_WEIGHTS["log_price_velocity"] * ch_vel,
            CHANNEL_WEIGHTS["volume_cdf_dev"] * ch_vol_cdf,
            CHANNEL_WEIGHTS["volume_density"] * ch_vol_pdf,
            CHANNEL_WEIGHTS["time_cadence_dev"] * ch_time_cdf,
            CHANNEL_WEIGHTS["time_density"] * ch_time_pdf,
        ]
    )

    raw_norm = float(np.linalg.norm(combined))
    if raw_norm <= 1e-12:
        final_vec = np.zeros_like(combined, dtype=np.float64)
        final_norm = 0.0
        is_flat = True
    else:
        final_vec = combined / raw_norm
        final_norm = float(np.linalg.norm(final_vec))
        is_flat = False

    return CurveFingerprint(
        launch_id=record.launch_id,
        num_bins=num_bins,
        vector_dim=int(final_vec.size),
        vector=tuple(float(x) for x in final_vec.tolist()),
        l2_norm=final_norm,
        is_degenerate_flat=is_flat,
        observation_count=m,
        duration_span=duration,
        log_price_return_total=float(log_p_raw[-1]),
        total_volume=float(np.sum(vs)),
    )


def cosine_similarity(vec_a: Sequence[float] | np.ndarray, vec_b: Sequence[float] | np.ndarray) -> float:
    """Exact cosine similarity in [-1.0, 1.0] between two 1D vectors."""
    a = np.asarray(vec_a, dtype=np.float64)
    b = np.asarray(vec_b, dtype=np.float64)
    if a.shape != b.shape or a.ndim != 1:
        raise ValueError(f"vectors must be 1D with matching shape, got {a.shape} vs {b.shape}")
    na = float(np.linalg.norm(a))
    nb = float(np.linalg.norm(b))
    if na <= 1e-12 or nb <= 1e-12:
        return 0.0
    val = float(np.dot(a, b) / (na * nb))
    return float(min(1.0, max(-1.0, val)))


def compute_cosine_similarity_matrix(fingerprints: Sequence[CurveFingerprint]) -> np.ndarray:
    """Compute exact symmetric M x M cosine similarity matrix for normalized fingerprints."""
    m = len(fingerprints)
    if m == 0:
        return np.zeros((0, 0), dtype=np.float64)
    mat = np.vstack([fp.as_numpy() for fp in fingerprints])
    norms = np.linalg.norm(mat, axis=1, keepdims=True)
    safe_norms = np.where(norms > 1e-12, norms, 1.0)
    unit = np.where(norms > 1e-12, mat / safe_norms, 0.0)
    sim = unit @ unit.T
    sim = np.clip(sim, -1.0, 1.0)
    # Enforce exact symmetry and unit diagonal for non-degenerate vectors
    sim = 0.5 * (sim + sim.T)
    for i, fp in enumerate(fingerprints):
        sim[i, i] = 0.0 if fp.is_degenerate_flat else 1.0
    return sim


# ---------------------------------------------------------------------------
# 5. Near-Duplicate Cluster Scanner
# ---------------------------------------------------------------------------


def _connected_components(n: int, edges: Sequence[tuple[int, int]]) -> list[list[int]]:
    """Deterministic Union-Find connected components."""
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for u, v in edges:
        ru, rv = find(u), find(v)
        if ru != rv:
            if ru < rv:
                parent[rv] = ru
            else:
                parent[ru] = rv

    groups: dict[int, list[int]] = {}
    for i in range(n):
        r = find(i)
        groups.setdefault(r, []).append(i)
    return list(groups.values())


def scan_launch_clusters(
    launches: Sequence[LaunchCurveRecord | Mapping[str, Any]],
    *,
    num_bins: int = DEFAULT_NUM_BINS,
    similarity_threshold: float = DEFAULT_SIMILARITY_THRESHOLD,
    min_cluster_size: int = DEFAULT_MIN_CLUSTER_SIZE,
    confidence: float = DEFAULT_CONFIDENCE,
    early_slot_window: int = DEFAULT_EARLY_SLOT_WINDOW,
) -> ScanReport:
    """Scan launch curves for near-duplicate clusters and compute full descriptive stats.

    Output is deterministic and invariant to input launch ordering.
    Always embeds `methodological_limits`.
    """
    if not math.isfinite(similarity_threshold) or not (0.0 < similarity_threshold <= 1.0):
        raise ValueError(f"similarity_threshold must be in (0, 1], got {similarity_threshold!r}")
    if isinstance(min_cluster_size, bool) or not isinstance(min_cluster_size, int) or min_cluster_size < 2:
        raise ValueError(f"min_cluster_size must be an int >= 2, got {min_cluster_size!r}")

    records = [
        item if isinstance(item, LaunchCurveRecord) else LaunchCurveRecord.from_mapping(item)
        for item in launches
    ]
    # Canonical ordering by launch_id ensures exact order-invariance
    seen_ids: set[str] = set()
    for rec in records:
        if rec.launch_id in seen_ids:
            raise ValueError(f"duplicate launch_id detected: {rec.launch_id!r}")
        seen_ids.add(rec.launch_id)
    records.sort(key=lambda r: r.launch_id)

    analyses: list[LaunchAnalysis] = []
    for rec in records:
        fp = compute_curve_fingerprint(rec, num_bins=num_bins)
        hc = compute_holder_concentration(rec.holder_balances)
        b0 = compute_block0_early_buy_metrics(
            rec,
            early_slot_window=early_slot_window,
            confidence=confidence,
        )
        analyses.append(LaunchAnalysis(rec.launch_id, fp, hc, b0))

    m = len(analyses)
    sim_mat = compute_cosine_similarity_matrix([a.fingerprint for a in analyses])

    edges: list[tuple[int, int]] = []
    for i in range(m):
        for j in range(i + 1, m):
            if float(sim_mat[i, j]) >= similarity_threshold:
                edges.append((i, j))

    components = _connected_components(m, edges)

    raw_clusters: list[tuple[list[int], list[str]]] = []
    singletons: list[str] = []
    for comp in components:
        comp_sorted = sorted(comp)
        member_ids = [analyses[idx].launch_id for idx in comp_sorted]
        if len(comp_sorted) >= min_cluster_size:
            raw_clusters.append((comp_sorted, member_ids))
        else:
            singletons.extend(member_ids)

    # Sort clusters deterministically: largest first, then lexicographically by first member_id
    raw_clusters.sort(key=lambda pair: (-len(pair[0]), pair[1][0]))
    singletons.sort()

    clusters: list[CurveCluster] = []
    clustered_count = 0
    for c_idx, (indices, member_ids) in enumerate(raw_clusters, start=1):
        clustered_count += len(indices)
        pair_sims: list[float] = []
        for a_pos in range(len(indices)):
            for b_pos in range(a_pos + 1, len(indices)):
                pair_sims.append(float(sim_mat[indices[a_pos], indices[b_pos]]))

        vecs = np.vstack([analyses[i].fingerprint.as_numpy() for i in indices])
        centroid = np.mean(vecs, axis=0)
        c_norm = float(np.linalg.norm(centroid))
        if c_norm > 1e-12:
            centroid_unit = centroid / c_norm
            cohesion = float(np.mean(np.clip(vecs @ centroid_unit, -1.0, 1.0)))
        else:
            cohesion = 0.0

        mean_gini = float(np.mean([analyses[i].holder_concentration.gini for i in indices]))
        mean_hhi = float(np.mean([analyses[i].holder_concentration.hhi for i in indices]))
        mean_b0_vol = float(np.mean([analyses[i].block0_early_buy.block0_buy_volume_ratio for i in indices]))
        pooled_b0_k = sum(analyses[i].block0_early_buy.block0_buy_count for i in indices)
        pooled_b0_n = sum(analyses[i].block0_early_buy.total_buy_count for i in indices)
        pooled_ci = wilson_confidence_interval(pooled_b0_k, pooled_b0_n, confidence=confidence)

        clusters.append(
            CurveCluster(
                cluster_id=f"cluster_{c_idx:03d}",
                member_ids=tuple(member_ids),
                size=len(indices),
                mean_pairwise_cosine=float(np.mean(pair_sims)) if pair_sims else 1.0,
                min_pairwise_cosine=float(np.min(pair_sims)) if pair_sims else 1.0,
                max_pairwise_cosine=float(np.max(pair_sims)) if pair_sims else 1.0,
                centroid_cohesion=cohesion,
                mean_gini=mean_gini,
                mean_hhi=mean_hhi,
                mean_block0_volume_ratio=mean_b0_vol,
                pooled_block0_buy_wilson_95=pooled_ci,
            )
        )

    total_pairs = m * (m - 1) // 2
    clustered_ci = wilson_confidence_interval(clustered_count, m, confidence=confidence)
    pair_ci = wilson_confidence_interval(len(edges), total_pairs, confidence=confidence)
    limits = build_methodological_limits(
        num_bins=num_bins,
        similarity_threshold=similarity_threshold,
        confidence=confidence,
        early_slot_window=early_slot_window,
    )

    return ScanReport(
        schema_version=SCHEMA_VERSION,
        total_launches=m,
        num_bins=num_bins,
        similarity_threshold=float(similarity_threshold),
        min_cluster_size=min_cluster_size,
        confidence=float(confidence),
        early_slot_window=early_slot_window,
        clusters=tuple(clusters),
        singleton_ids=tuple(singletons),
        near_duplicate_pair_count=len(edges),
        total_pair_count=total_pairs,
        clustered_launch_count=clustered_count,
        clustered_fraction_wilson_95=clustered_ci,
        near_duplicate_pair_wilson_95=pair_ci,
        launches=tuple(analyses),
        methodological_limits=limits,
    )


# ---------------------------------------------------------------------------
# 6. Ergo <ctrl3>..<ctrl4> & Qwen <tool_call> Mid-Thought Tool Adapter
# ---------------------------------------------------------------------------

SCAN_LAUNCH_CLUSTERS_TOOL_SCHEMA: dict[str, Any] = {
    "type": "function",
    "function": {
        "name": TOOL_NAME_SCAN,
        "description": (
            "Compute deterministic L2-normalized launchpad curve-shape fingerprints, "
            "detect near-duplicate launch clusters by cosine similarity threshold, "
            "and return holder Gini/HHI concentration, Block-0 early-buy ratios, "
            "exact Wilson 95% confidence intervals, and mandatory methodological limits."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "launches": {
                    "type": "array",
                    "description": (
                        "List of launch curve objects with launch_id, timestamps, prices, "
                        "volumes, optional creation_slot, holder_balances, and trades."
                    ),
                    "items": {"type": "object"},
                },
                "dataset_id": {
                    "type": "string",
                    "description": "Optional pre-registered dataset key when launches are omitted.",
                },
                "similarity_threshold": {
                    "type": "number",
                    "description": "Cosine similarity threshold in (0, 1], default 0.95.",
                },
                "num_bins": {
                    "type": "integer",
                    "description": "Uniform resampling grid size (>= 4), default 32.",
                },
                "min_cluster_size": {
                    "type": "integer",
                    "description": "Minimum launches per reported cluster (>= 2), default 2.",
                },
                "early_slot_window": {
                    "type": "integer",
                    "description": "Creation-slot offset window (>= 0; 0 = Block-0 exact), default 0.",
                },
                "confidence": {
                    "type": "number",
                    "description": "Wilson confidence level in (0, 1), default 0.95.",
                },
                "include_vectors": {
                    "type": "boolean",
                    "description": "Whether to embed full fingerprint float arrays, default false.",
                },
            },
            "required": [],
        },
    },
}

_ERGO_CALL_RE = re.compile(r"<ctrl3>\s*(.*?)\s*<ctrl4>", re.DOTALL)
_QWEN_CALL_RE = re.compile(r"<tool_call>\s*(.*?)\s*</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)


@dataclass(frozen=True)
class ParsedToolCall:
    """Normalized mid-thought tool invocation parsed from Ergo or Qwen output."""

    name: str
    arguments: dict[str, Any]
    dialect: str  # "ergo" | "qwen_json" | "qwen_xml"
    raw: str


@dataclass(frozen=True)
class MidThoughtHop:
    """Single reasoning hop and its executed tool calls."""

    hop_index: int
    dialect: str
    thought_text: str
    calls: tuple[dict[str, Any], ...]


@dataclass(frozen=True)
class MidThoughtTrace:
    """Full mid-thought execution trace across one or more reasoning hops."""

    dialect: str
    final_answer: str
    full_transcript: str
    thinking_segments: tuple[str, ...]
    hops: tuple[MidThoughtHop, ...]
    total_calls: int
    succeeded_calls: int
    failed_calls: int
    stopped_reason: str = "completed"

    def to_dict(self) -> dict[str, Any]:
        return {
            "dialect": self.dialect,
            "final_answer": self.final_answer,
            "full_transcript": self.full_transcript,
            "thinking_segments": list(self.thinking_segments),
            "hops": [
                {
                    "hop_index": h.hop_index,
                    "dialect": h.dialect,
                    "thought_text": h.thought_text,
                    "calls": list(h.calls),
                }
                for h in self.hops
            ],
            "total_calls": self.total_calls,
            "succeeded_calls": self.succeeded_calls,
            "failed_calls": self.failed_calls,
            "stopped_reason": self.stopped_reason,
        }


def _coerce_xml_param(raw_val: str) -> Any:
    s = raw_val.strip()
    if not s:
        return ""
    try:
        return json.loads(s)
    except json.JSONDecodeError:
        return s


def parse_ergo_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse Amazon Ergo `<ctrl3>{"name": ..., "arguments": ...}<ctrl4>` tool calls."""
    calls: list[ParsedToolCall] = []
    for match in _ERGO_CALL_RE.finditer(text):
        body = match.group(1).strip()
        if not body:
            continue
        try:
            payload = json.loads(body)
        except json.JSONDecodeError:
            continue
        if not isinstance(payload, dict):
            continue
        name = str(payload.get("name") or payload.get("tool") or "").strip()
        args = payload.get("arguments", payload.get("args", {}))
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except json.JSONDecodeError:
                args = {}
        if not name or not isinstance(args, dict):
            continue
        calls.append(ParsedToolCall(name=name, arguments=args, dialect="ergo", raw=match.group(0)))
    return calls


def parse_qwen_tool_calls(text: str) -> list[ParsedToolCall]:
    """Parse Qwen / Inkling `<tool_call>...</tool_call>` calls (JSON and XML forms)."""
    calls: list[ParsedToolCall] = []
    for match in _QWEN_CALL_RE.finditer(text):
        body = match.group(1).strip()
        if not body:
            continue
        # Try JSON format first
        if body.startswith("{"):
            try:
                payload = json.loads(body)
            except json.JSONDecodeError:
                payload = None
            if isinstance(payload, dict):
                name = str(payload.get("name") or payload.get("tool") or "").strip()
                args = payload.get("arguments", payload.get("args", {}))
                if isinstance(args, str):
                    try:
                        args = json.loads(args)
                    except json.JSONDecodeError:
                        args = {}
                if name and isinstance(args, dict):
                    calls.append(
                        ParsedToolCall(name=name, arguments=args, dialect="qwen_json", raw=match.group(0))
                    )
                    continue
        # Fallback to Qwen XML `<function=name><parameter=k>v</parameter></function>`
        fn_match = _QWEN_XML_FN_RE.search(body)
        if fn_match:
            name = fn_match.group(1).strip()
            fn_body = fn_match.group(2)
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(fn_body):
                args[pm.group(1).strip()] = _coerce_xml_param(pm.group(2))
            if name:
                calls.append(
                    ParsedToolCall(name=name, arguments=args, dialect="qwen_xml", raw=match.group(0))
                )
    return calls


class CurveScannerMidThoughtAdapter:
    """Read-only mid-thought tool adapter for Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>`."""

    def __init__(
        self,
        *,
        datasets: Mapping[str, Sequence[LaunchCurveRecord | Mapping[str, Any]]] | None = None,
        max_hops: int = 8,
    ) -> None:
        if isinstance(max_hops, bool) or not isinstance(max_hops, int) or max_hops < 1:
            raise ValueError(f"max_hops must be an int >= 1, got {max_hops!r}")
        self._datasets: dict[str, tuple[LaunchCurveRecord, ...]] = {}
        if datasets:
            for key, items in datasets.items():
                self.register_dataset(key, items)
        self.max_hops = max_hops

    def register_dataset(
        self,
        dataset_id: str,
        launches: Sequence[LaunchCurveRecord | Mapping[str, Any]],
    ) -> None:
        if not isinstance(dataset_id, str) or not dataset_id.strip():
            raise ValueError("dataset_id must be a non-empty string")
        self._datasets[dataset_id] = tuple(
            x if isinstance(x, LaunchCurveRecord) else LaunchCurveRecord.from_mapping(x)
            for x in launches
        )

    @property
    def tool_schemas(self) -> list[dict[str, Any]]:
        return [SCAN_LAUNCH_CLUSTERS_TOOL_SCHEMA]

    def execute_tool(self, name: str, arguments: Mapping[str, Any]) -> dict[str, Any]:
        """Execute `scan_launch_clusters` strictly read-only, always emitting methodological_limits."""
        limits_default = build_methodological_limits()
        if name != TOOL_NAME_SCAN:
            return {
                "ok": False,
                "tool": name,
                "error": f"unsupported_tool:{name}",
                "supported_tools": [TOOL_NAME_SCAN],
                "methodological_limits": limits_default,
            }

        try:
            args = dict(arguments)
            raw_launches = args.get("launches")
            dataset_id = args.get("dataset_id")
            if raw_launches is None:
                if dataset_id is None:
                    raise ValueError("either 'launches' or 'dataset_id' must be provided")
                if str(dataset_id) not in self._datasets:
                    raise KeyError(f"unknown dataset_id: {dataset_id!r}")
                target_launches: Sequence[LaunchCurveRecord | Mapping[str, Any]] = self._datasets[str(dataset_id)]
            else:
                target_launches = raw_launches

            num_bins = int(args.get("num_bins", DEFAULT_NUM_BINS))
            threshold = float(args.get("similarity_threshold", DEFAULT_SIMILARITY_THRESHOLD))
            min_size = int(args.get("min_cluster_size", DEFAULT_MIN_CLUSTER_SIZE))
            confidence = float(args.get("confidence", DEFAULT_CONFIDENCE))
            early_window = int(args.get("early_slot_window", DEFAULT_EARLY_SLOT_WINDOW))
            include_vectors = bool(args.get("include_vectors", False))

            report = scan_launch_clusters(
                target_launches,
                num_bins=num_bins,
                similarity_threshold=threshold,
                min_cluster_size=min_size,
                confidence=confidence,
                early_slot_window=early_window,
            )
            payload = report.to_dict(include_vectors=include_vectors)
            return {
                "ok": True,
                "tool": TOOL_NAME_SCAN,
                "access": "read_only",
                "result": payload,
                "methodological_limits": report.methodological_limits,
            }
        except Exception as exc:
            return {
                "ok": False,
                "tool": TOOL_NAME_SCAN,
                "error": f"{type(exc).__name__}: {exc}",
                "methodological_limits": limits_default,
            }

    def dispatch_text(self, text: str) -> list[dict[str, Any]]:
        """Parse and execute any Ergo or Qwen tool calls embedded in a single text chunk."""
        parsed = parse_ergo_tool_calls(text) + parse_qwen_tool_calls(text)
        out: list[dict[str, Any]] = []
        for c in parsed:
            resp = self.execute_tool(c.name, c.arguments)
            out.append({"name": c.name, "arguments": c.arguments, "dialect": c.dialect, "response": resp})
        return out

    def _run_calls(self, parsed: Sequence[ParsedToolCall]) -> tuple[list[dict[str, Any]], int, int]:
        records: list[dict[str, Any]] = []
        ok_n = 0
        fail_n = 0
        for c in parsed:
            resp = self.execute_tool(c.name, c.arguments)
            if resp.get("ok"):
                ok_n += 1
            else:
                fail_n += 1
            records.append({"name": c.name, "arguments": c.arguments, "dialect": c.dialect, "response": resp})
        return records, ok_n, fail_n

    def run_ergo_inline(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
        *,
        response_open: str = "<ctrl5>",
        response_close: str = "<ctrl6>",
    ) -> MidThoughtTrace:
        """Amazon Ergo inline mid-thought loop (`<ctrl3>..<ctrl4>` -> `<ctrl5>..<ctrl6>`)."""
        stream = prompt if prompt.endswith("<ctrl1>") else f"{prompt}\nAssistant<ctrl0><ctrl1>"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        total_calls = ok_calls = fail_calls = 0

        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            thought_part = chunk.split("<ctrl2>", 1)[0]
            thinking.append(thought_part)
            calls = parse_ergo_tool_calls(chunk)

            if not calls:
                final = chunk.split("<ctrl2>", 1)[-1].replace("<ctrl100>", "").strip()
                return MidThoughtTrace(
                    dialect="ergo_inline",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=tuple(thinking),
                    hops=tuple(hops),
                    total_calls=total_calls,
                    succeeded_calls=ok_calls,
                    failed_calls=fail_calls,
                )

            recs, ok_n, fail_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            fail_calls += fail_n
            hops.append(MidThoughtHop(hop_idx, "ergo_inline", thought_part, tuple(recs)))
            injected = "".join(
                f"{response_open}{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}{response_close}"
                for r in recs
            )
            stream += injected
            transcript += injected

        return MidThoughtTrace(
            dialect="ergo_inline",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=tuple(thinking),
            hops=tuple(hops),
            total_calls=total_calls,
            succeeded_calls=ok_calls,
            failed_calls=fail_calls,
            stopped_reason="max_hops_exceeded",
        )

    def run_ergo_multiturn(
        self,
        prompt: str,
        generate_turn: Callable[[str], str],
    ) -> MidThoughtTrace:
        """Amazon Ergo multi-turn loop (`<ctrl3>..<ctrl4><ctrl100>` -> `CodeExecutor<ctrl0>..<ctrl100>`)."""
        stream = prompt if prompt.endswith("<ctrl1>") else f"{prompt}\nAssistant<ctrl0><ctrl1>"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        total_calls = ok_calls = fail_calls = 0

        for hop_idx in range(self.max_hops):
            turn = generate_turn(stream)
            stream += turn
            transcript += turn
            thought_part = turn.split("<ctrl2>", 1)[0]
            thinking.append(thought_part)
            calls = parse_ergo_tool_calls(turn)

            if not calls:
                final = turn.split("<ctrl2>", 1)[-1].replace("<ctrl100>", "").strip()
                return MidThoughtTrace(
                    dialect="ergo_multiturn",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=tuple(thinking),
                    hops=tuple(hops),
                    total_calls=total_calls,
                    succeeded_calls=ok_calls,
                    failed_calls=fail_calls,
                )

            recs, ok_n, fail_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            fail_calls += fail_n
            hops.append(MidThoughtHop(hop_idx, "ergo_multiturn", thought_part, tuple(recs)))
            resume = "".join(
                f"\nCodeExecutor<ctrl0>{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}<ctrl100>"
                for r in recs
            ) + "\nAssistant<ctrl0><ctrl1>"
            stream += resume
            transcript += resume

        return MidThoughtTrace(
            dialect="ergo_multiturn",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=tuple(thinking),
            hops=tuple(hops),
            total_calls=total_calls,
            succeeded_calls=ok_calls,
            failed_calls=fail_calls,
            stopped_reason="max_hops_exceeded",
        )

    def run_qwen_inkling(
        self,
        prompt: str,
        generate_chunk: Callable[[str], str],
    ) -> MidThoughtTrace:
        """Qwen / Inkling mid-thought loop (`<tool_call>..</tool_call>` -> `<tool_response>`)."""
        stream = prompt if prompt.rstrip().endswith("<think>") else f"{prompt}\n<think>\n"
        transcript = ""
        thinking: list[str] = []
        hops: list[MidThoughtHop] = []
        total_calls = ok_calls = fail_calls = 0

        for hop_idx in range(self.max_hops):
            chunk = generate_chunk(stream)
            stream += chunk
            transcript += chunk
            thought_part = chunk.split("</think>", 1)[0]
            thinking.append(thought_part)
            calls = parse_qwen_tool_calls(chunk)

            if not calls:
                final = chunk.split("</think>", 1)[-1].replace("<|im_end|>", "").strip()
                return MidThoughtTrace(
                    dialect="qwen_inkling",
                    final_answer=final,
                    full_transcript=transcript,
                    thinking_segments=tuple(thinking),
                    hops=tuple(hops),
                    total_calls=total_calls,
                    succeeded_calls=ok_calls,
                    failed_calls=fail_calls,
                )

            recs, ok_n, fail_n = self._run_calls(calls)
            total_calls += len(recs)
            ok_calls += ok_n
            fail_calls += fail_n
            hops.append(MidThoughtHop(hop_idx, "qwen_inkling", thought_part, tuple(recs)))
            injected = "".join(
                f"\n<tool_response>\n{json.dumps(r['response'], separators=(',', ':'), ensure_ascii=False)}\n</tool_response>\n"
                for r in recs
            )
            stream += injected
            transcript += injected

        return MidThoughtTrace(
            dialect="qwen_inkling",
            final_answer="",
            full_transcript=transcript,
            thinking_segments=tuple(thinking),
            hops=tuple(hops),
            total_calls=total_calls,
            succeeded_calls=ok_calls,
            failed_calls=fail_calls,
            stopped_reason="max_hops_exceeded",
        )


# ---------------------------------------------------------------------------
# 7. Deterministic Synthetic Benchmark Generator & Evaluation Helper
# ---------------------------------------------------------------------------


def _eval_template_archetype(name: str, u: np.ndarray) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return `(log_price(u), volume_density(u), arrival_warp(u))` for synthetic test templates."""
    if name == "template_front_spike_fade":
        # Rapid initial surge peaking near u=0.14, exponential decay, front-loaded volume
        lp = 1.65 * np.exp(-((u - 0.14) / 0.085) ** 2) - 0.55 * u
        lp = lp - lp[0]
        vol = 0.08 + 2.4 * np.exp(-u / 0.10) + 0.35 * np.exp(-((u - 0.15) / 0.05) ** 2)
        warp = np.power(u, 0.45)
        return lp, vol, warp

    if name == "template_three_step_ladder":
        # Three discrete staircase climbs with bursty volume at each step boundary
        s1 = 1.0 / (1.0 + np.exp(-(u - 0.22) / 0.025))
        s2 = 1.0 / (1.0 + np.exp(-(u - 0.54) / 0.025))
        s3 = 1.0 / (1.0 + np.exp(-(u - 0.82) / 0.025))
        lp = 0.45 * s1 + 0.55 * s2 + 0.65 * s3 - 0.12 * u
        lp = lp - lp[0]
        vol = (
            0.12
            + 1.3 * np.exp(-((u - 0.22) / 0.04) ** 2)
            + 1.5 * np.exp(-((u - 0.54) / 0.04) ** 2)
            + 1.7 * np.exp(-((u - 0.82) / 0.04) ** 2)
        )
        warp = u + 0.08 * np.sin(6.0 * math.pi * u) / (6.0 * math.pi)
        warp = (warp - warp[0]) / max(float(warp[-1] - warp[0]), 1e-12)
        return lp, vol, warp

    if name == "template_double_wave_pullback":
        # Two distinct waves at u=0.28 and u=0.74 with a mid-window trough
        lp = (
            1.15 * np.exp(-((u - 0.28) / 0.10) ** 2)
            - 0.45 * np.exp(-((u - 0.52) / 0.09) ** 2)
            + 1.35 * np.exp(-((u - 0.74) / 0.10) ** 2)
        )
        lp = lp - lp[0]
        vol = (
            0.10
            + 1.6 * np.exp(-((u - 0.28) / 0.07) ** 2)
            + 1.9 * np.exp(-((u - 0.74) / 0.07) ** 2)
        )
        warp = np.clip(u - 0.06 * np.sin(2.0 * math.pi * u), 0.0, 1.0)
        warp = np.maximum.accumulate(warp)
        warp = (warp - warp[0]) / max(float(warp[-1] - warp[0]), 1e-12)
        return lp, vol, warp

    if name == "template_late_graduation_ramp":
        # Quiet early consolidation followed by sharp late surge toward u=0.92
        lp = 0.15 * np.sin(4.0 * math.pi * u) * (1.0 - u) + 1.85 * np.power(u, 3.8)
        lp = lp - lp[0]
        vol = 0.08 + 2.8 * np.power(u, 4.2) + 0.6 * np.exp(-((u - 0.88) / 0.06) ** 2)
        warp = np.power(u, 1.85)
        return lp, vol, warp

    raise ValueError(f"unknown synthetic template archetype: {name!r}")


def generate_synthetic_launchpad_benchmark(
    *,
    seed: int = 20260401,
    replicas_per_template: int = 8,
    organic_count: int = 24,
) -> tuple[list[LaunchCurveRecord], dict[str, str]]:
    """Generate a reproducible synthetic dataset of near-duplicate clusters + organic launches.

    Returns `(records, ground_truth_labels)` where template launches map to their
    archetype label (`"template_..."`) and each organic launch maps to a unique
    singleton label (`"organic_000"`, ...).
    """
    rng = np.random.default_rng(seed)
    archetypes = (
        "template_front_spike_fade",
        "template_three_step_ladder",
        "template_double_wave_pullback",
        "template_late_graduation_ramp",
    )

    records: list[LaunchCurveRecord] = []
    truth: dict[str, str] = {}

    # 1. Near-duplicate template clusters (varying price/volume/duration scales + realistic noise)
    for t_idx, arch in enumerate(archetypes):
        for r_idx in range(replicas_per_template):
            launch_id = f"synth_tpl_{t_idx + 1}_{r_idx + 1:02d}"
            n_obs = int(rng.integers(52, 76))
            # Monotonic uniform base + small arrival warp + subtle timestamp jitter
            s_grid = np.linspace(0.0, 1.0, n_obs, dtype=np.float64)
            _, _, warp = _eval_template_archetype(arch, s_grid)
            jitter = rng.normal(0.0, 0.004, size=n_obs)
            jitter[0] = 0.0
            jitter[-1] = 0.0
            u = np.clip(warp + jitter, 0.0, 1.0)
            u.sort()
            u[0] = 0.0
            u[-1] = 1.0

            lp_base, vol_base, _ = _eval_template_archetype(arch, u)
            lp = lp_base + rng.normal(0.0, 0.025, size=n_obs)
            lp = lp - lp[0]
            base_price = float(10.0 ** rng.uniform(-4.5, 1.5))
            prices = base_price * np.exp(lp)

            vol_scale = float(10.0 ** rng.uniform(2.0, 5.5))
            volumes = np.maximum(1e-6, vol_base * rng.lognormal(0.0, 0.06, size=n_obs)) * vol_scale

            duration_s = float(rng.uniform(180.0, 2400.0))
            t0 = float(rng.uniform(1_700_000_000.0, 1_750_000_000.0))
            timestamps = t0 + u * duration_s

            # Synthetic holder balances & trades (purely statistical, non-identifying)
            creation_slot = int(100_000 + t_idx * 10_000 + r_idx * 137)
            if arch == "template_front_spike_fade":
                holders = rng.pareto(1.2, size=40) + 0.1
                b0_prob = 0.45
            else:
                holders = rng.pareto(1.8, size=50) + 0.2
                b0_prob = 0.20

            trades: list[TradeEvent] = []
            for k in range(30):
                is_b0 = bool(rng.random() < b0_prob)
                slot = creation_slot if is_b0 else creation_slot + int(rng.integers(1, 25))
                side = "buy" if rng.random() < 0.72 else "sell"
                tvol = float(rng.lognormal(3.0, 0.6))
                trades.append(TradeEvent(slot=slot, side=side, volume=tvol))

            rec = LaunchCurveRecord(
                launch_id=launch_id,
                timestamps=tuple(float(x) for x in timestamps),
                prices=tuple(float(x) for x in prices),
                volumes=tuple(float(x) for x in volumes),
                creation_slot=creation_slot,
                holder_balances=tuple(float(x) for x in holders),
                trades=tuple(trades),
                metadata={"synthetic": True},
            )
            records.append(rec)
            truth[launch_id] = arch

    # 2. Distinct organic launches (diverse non-template trajectories & volume/arrival dynamics)
    for o_idx in range(organic_count):
        launch_id = f"synth_org_{o_idx + 1:03d}"
        n_obs = int(rng.integers(48, 84))

        # Distinct inhomogeneous arrival process per organic launch
        alpha = float(rng.uniform(0.35, 3.2))
        beta = float(rng.uniform(0.35, 3.2))
        gaps = rng.gamma(shape=float(rng.uniform(0.6, 3.0)), scale=1.0, size=n_obs - 1)
        u_raw = np.concatenate([[0.0], np.cumsum(gaps)])
        u_raw = u_raw / u_raw[-1]
        # Blend with random monotonic harmonic distortion
        phase = float(rng.uniform(0.0, 2.0 * math.pi))
        freq = float(rng.uniform(1.0, 4.0))
        u = np.clip(np.power(u_raw, alpha / (alpha + beta) * 2.0), 0.0, 1.0)
        u.sort()
        u[0] = 0.0
        u[-1] = 1.0

        # Diverse organic log-price process: random walk + random localized shocks + random drift
        steps = rng.normal(
            loc=float(rng.uniform(-0.025, 0.03)),
            scale=float(rng.uniform(0.06, 0.18)),
            size=n_obs - 1,
        )
        rw = np.concatenate([[0.0], np.cumsum(steps)])
        n_bumps = int(rng.integers(1, 5))
        bump_curve = np.zeros(n_obs, dtype=np.float64)
        for _ in range(n_bumps):
            c = float(rng.uniform(0.08, 0.92))
            w = float(rng.uniform(0.05, 0.22))
            amp = float(rng.uniform(-1.2, 1.2))
            bump_curve += amp * np.exp(-((u - c) / w) ** 2)
        osc = float(rng.uniform(-0.35, 0.35)) * np.sin(freq * math.pi * u + phase)
        lp = rw + bump_curve + osc
        lp = lp - lp[0]
        base_price = float(10.0 ** rng.uniform(-4.0, 2.0))
        prices = base_price * np.exp(np.clip(lp, -6.0, 6.0))

        # Diverse organic volume bursts at random locations
        vol = rng.lognormal(0.0, 0.75, size=n_obs)
        for _ in range(int(rng.integers(1, 4))):
            vc = float(rng.uniform(0.05, 0.95))
            vw = float(rng.uniform(0.04, 0.18))
            vamp = float(rng.uniform(1.5, 6.0))
            vol += vamp * np.exp(-((u - vc) / vw) ** 2)
        volumes = np.maximum(1e-6, vol * float(10.0 ** rng.uniform(2.0, 5.0)))

        duration_s = float(rng.uniform(120.0, 3600.0))
        t0 = float(rng.uniform(1_700_000_000.0, 1_750_000_000.0))
        timestamps = t0 + u * duration_s

        creation_slot = int(200_000 + o_idx * 311)
        holders = rng.lognormal(mean=2.0, sigma=float(rng.uniform(0.4, 1.4)), size=int(rng.integers(35, 90)))
        trades = []
        for _ in range(int(rng.integers(20, 45))):
            is_b0 = bool(rng.random() < 0.06)
            slot = creation_slot if is_b0 else creation_slot + int(rng.integers(1, 50))
            side = "buy" if rng.random() < 0.58 else "sell"
            trades.append(TradeEvent(slot=slot, side=side, volume=float(rng.lognormal(2.5, 0.8))))

        rec = LaunchCurveRecord(
            launch_id=launch_id,
            timestamps=tuple(float(x) for x in timestamps),
            prices=tuple(float(x) for x in prices),
            volumes=tuple(float(x) for x in volumes),
            creation_slot=creation_slot,
            holder_balances=tuple(float(x) for x in holders),
            trades=tuple(trades),
            metadata={"synthetic": True},
        )
        records.append(rec)
        truth[launch_id] = f"organic_{o_idx:03d}"

    return records, truth


def evaluate_cluster_recovery(
    report: ScanReport,
    ground_truth: Mapping[str, str],
) -> dict[str, Any]:
    """Evaluate pairwise and template-membership precision/recall against synthetic truth."""
    predicted_cluster: dict[str, str] = {}
    for cl in report.clusters:
        for mid in cl.member_ids:
            predicted_cluster[mid] = cl.cluster_id
    for sid in report.singleton_ids:
        predicted_cluster[sid] = f"singleton::{sid}"

    ids = sorted(ground_truth.keys())
    tp = fp = fn = tn = 0
    for i in range(len(ids)):
        for j in range(i + 1, len(ids)):
            a, b = ids[i], ids[j]
            true_same = ground_truth[a] == ground_truth[b]
            pred_same = predicted_cluster[a] == predicted_cluster[b]
            if true_same and pred_same:
                tp += 1
            elif not true_same and pred_same:
                fp += 1
            elif true_same and not pred_same:
                fn += 1
            else:
                tn += 1

    pair_precision = (tp / (tp + fp)) if (tp + fp) > 0 else 1.0
    pair_recall = (tp / (tp + fn)) if (tp + fn) > 0 else 1.0
    pair_f1 = (
        (2.0 * pair_precision * pair_recall / (pair_precision + pair_recall))
        if (pair_precision + pair_recall) > 0.0
        else 0.0
    )

    # Also evaluate member-level template detection (clustered vs singleton)
    label_counts: dict[str, int] = {}
    for lbl in ground_truth.values():
        label_counts[lbl] = label_counts.get(lbl, 0) + 1

    m_tp = m_fp = m_fn = m_tn = 0
    for lid in ids:
        true_clustered = label_counts[ground_truth[lid]] >= 2
        pred_clustered = not predicted_cluster[lid].startswith("singleton::")
        if true_clustered and pred_clustered:
            m_tp += 1
        elif not true_clustered and pred_clustered:
            m_fp += 1
        elif true_clustered and not pred_clustered:
            m_fn += 1
        else:
            m_tn += 1

    member_precision = (m_tp / (m_tp + m_fp)) if (m_tp + m_fp) > 0 else 1.0
    member_recall = (m_tp / (m_tp + m_fn)) if (m_tp + m_fn) > 0 else 1.0

    return {
        "pairwise": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "tn": tn,
            "precision": pair_precision,
            "recall": pair_recall,
            "f1": pair_f1,
        },
        "membership": {
            "tp": m_tp,
            "fp": m_fp,
            "fn": m_fn,
            "tn": m_tn,
            "precision": member_precision,
            "recall": member_recall,
        },
    }


# ---------------------------------------------------------------------------
# 8. CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Reproducible Launchpad Curve-Shape Fingerprint & Near-Duplicate Cluster Scanner"
    )
    parser.add_argument(
        "--input",
        type=str,
        default="",
        help="Path to JSON file containing a list of launch curve objects (or {'launches': [...]})",
    )
    parser.add_argument(
        "--demo",
        action="store_true",
        help="Run deterministic synthetic benchmark demo and print JSON report",
    )
    parser.add_argument("--seed", type=int, default=20260401, help="Synthetic demo seed")
    parser.add_argument("--threshold", type=float, default=DEFAULT_SIMILARITY_THRESHOLD)
    parser.add_argument("--num-bins", type=int, default=DEFAULT_NUM_BINS)
    parser.add_argument("--min-cluster-size", type=int, default=DEFAULT_MIN_CLUSTER_SIZE)
    parser.add_argument("--early-slot-window", type=int, default=DEFAULT_EARLY_SLOT_WINDOW)
    parser.add_argument("--include-vectors", action="store_true")
    args = parser.parse_args(argv)

    if args.input:
        raw = json.loads(Path(args.input).read_text(encoding="utf-8"))
        items = raw["launches"] if isinstance(raw, dict) and "launches" in raw else raw
        report = scan_launch_clusters(
            items,
            num_bins=args.num_bins,
            similarity_threshold=args.threshold,
            min_cluster_size=args.min_cluster_size,
            early_slot_window=args.early_slot_window,
        )
        print(json.dumps(report.to_dict(include_vectors=args.include_vectors), indent=2))
        return 0

    records, truth = generate_synthetic_launchpad_benchmark(seed=args.seed)
    report = scan_launch_clusters(
        records,
        num_bins=args.num_bins,
        similarity_threshold=args.threshold,
        min_cluster_size=args.min_cluster_size,
        early_slot_window=args.early_slot_window,
    )
    eval_metrics = evaluate_cluster_recovery(report, truth)
    output = {
        "mode": "synthetic_benchmark_demo",
        "seed": args.seed,
        "recovery_evaluation": eval_metrics,
        "report": report.to_dict(include_vectors=args.include_vectors),
    }
    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
