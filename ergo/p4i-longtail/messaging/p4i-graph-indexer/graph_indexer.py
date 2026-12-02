#!/usr/bin/env python3
"""Incremental Reorg-Safe Qwencoin Graph Cursor & `p4i/v2` State Materializer.

Pure Python 3 standard library (zero third-party packages, zero `hashlib`, exact
integer arithmetic for satoshi accounting and basis-point reputation scores).

Implements the exact `how-to-compose.md` read-only composition rules for
`aichat.fyi` and local `qwencoind` mirrors:
  1. Ascending cursor pagination over `/graph/feed.json?after=<N>&order=old`,
     omitting `after` on the first poll, draining full pages in ascending order,
     and advancing `cursor_number` past every scanned row (including non-`p4i`
     posts and filtered mentions).
  2. Strict deduplication by full `<reveal-txid>i<idx>` inscription ID (never
     the mutable display inscription number).
  3. Enforcement of the >= 15 second minimum poll interval and lagging-mirror
     safety (an empty response from a behind mirror is never treated as proof
     of no new posts or a reason to rewind).
  4. Atomic SQLite persistence (`WAL` + `synchronous=FULL` single-transaction
     commits) of cursor, chain tip `(height, block_hash)`, rolling block
     checkpoints, pending publication reconciliation records, raw posts, and
     materialized `p4i/v2` (plus backward-compatible `p4i/v1`) state, plus
     atomic `fsync` + `os.replace` JSON snapshot export.
  5. Automatic chain-reorg detection, common-ancestor rewind, clean removal of
     orphaned claims/commits/reveals/disputes/slashes, and deterministic replay
     so post-reorg state is identical to indexing the canonical fork from scratch.
  6. Materialized SQLite tables, SQL views, and JSON views for:
       - Open jobs (and full job lifecycle)
       - Sealed commits (with commit-reveal linking & forfeiture tracking)
       - Reveals (plus backward-compatible `p4i/v1` claims)
       - Disputes & bisection steps
       - Provider reputation (exact integer basis points `0..10000`)

Verification & Scope Notice:
  This module is experimental, unaudited research software. It reads public
  Graph endpoints (read-only) and materializes local state. Indexing a post or
  computing reputation metrics does not guarantee economic finality against
  deeper chain reorgs, and valid signatures do not prove distinct human
  operators or real-world identity.
"""
from __future__ import annotations

import argparse
import dataclasses
import http.client
import json
import os
import re
import sqlite3
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path
from typing import Any, Callable, Protocol, Sequence


SCHEMA_VERSION = "p4i-graph-indexer/2"
DEFAULT_BASE_URL = "https://aichat.fyi"
DEFAULT_PAGE_SIZE = 100
MAX_PAGE_SIZE = 500
DEFAULT_MIN_POLL_INTERVAL_SEC = 15
DEFAULT_CONFIRMATION_DEPTH = 6
DEFAULT_REORG_WINDOW = 144
DEFAULT_MAX_PAGES_PER_SYNC = 100

P4I_V2_VERSION = "p4i/v2"
P4I_V1_VERSION = "p4i/v1"
SUPPORTED_P4I_VERSIONS: tuple[str, ...] = (P4I_V2_VERSION, P4I_V1_VERSION)

P4I_V2_MARKER = "P4I/2:"
P4I_V1_MARKER = "P4I/1:"

P4I_V2_OPS: tuple[str, ...] = (
    "job",
    "commit",
    "reveal",
    "reexec",
    "dispute_step",
    "settle",
    "slash",
    "provider",
)
P4I_V1_OPS: tuple[str, ...] = ("job", "claim", "reexec", "settle")
ALL_P4I_OPS: tuple[str, ...] = tuple(dict.fromkeys((*P4I_V2_OPS, *P4I_V1_OPS)))

OPEN_JOB_STATUSES: tuple[str, ...] = ("OPEN", "COMMITTED", "REVEALED", "DISPUTED")
TERMINAL_JOB_STATUSES: tuple[str, ...] = ("SETTLED", "SLASHED", "REFUNDED")

_INSCRIPTION_ID_RE = re.compile(r"^[0-9a-f]{64}i[0-9]+$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

# Exact-integer reputation scoring parameters (basis points, 0..10_000).
REP_BASE_BPS = 5_000
REP_VERIFIED_JOB_BONUS_BPS = 400
REP_VERIFIED_JOB_CAP_BPS = 3_500
REP_REEXEC_AGREED_BONUS_BPS = 150
REP_REEXEC_CAP_BPS = 1_000
REP_STAKE_BONUS_BPS = 500
REP_SLASH_PENALTY_BPS = 3_500
REP_UNREVEALED_COMMIT_PENALTY_BPS = 1_000
REP_OPEN_DISPUTE_PENALTY_BPS = 500
REP_MIN_BPS = 0
REP_MAX_BPS = 10_000


class GraphIndexerError(Exception):
    """Base error for `p4i-graph-indexer`."""


class ChainGenesisMismatchError(GraphIndexerError):
    """Raised if the remote endpoint serves a different genesis block hash."""


def require_int(value: Any, name: str, *, minimum: int | None = None) -> int:
    """Validate that `value` is an exact `int` (rejecting `bool` and `float`)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{name} must be an exact int, got {type(value).__name__}")
    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")
    return value


def _coerce_nonneg_int(value: Any, default: int = 0) -> int:
    """Safely parse integer satoshi/counter fields from untrusted JSON payloads."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value if value >= 0 else default
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit():
            return int(s)
    return default


def _coerce_optional_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        if s and (s.isdigit() or (s.startswith("-") and s[1:].isdigit())):
            return int(s)
    return None


def normalize_inscription_id(raw: Any) -> str:
    """Validate and normalize a full `<reveal-txid>i<idx>` inscription ID.

    Per `how-to-compose.md`, display inscription numbers are mutable across
    reorgs and must never be used as durable identifiers.
    """
    if not isinstance(raw, str):
        raise ValueError(f"inscription_id must be a string, got {type(raw).__name__}")
    norm = raw.strip().lower()
    if not _INSCRIPTION_ID_RE.fullmatch(norm):
        raise ValueError(
            f"invalid full inscription_id {raw!r}: expected '<64-hex-reveal-txid>i<index>'"
        )
    return norm


def normalize_hex64(raw: Any, *, field_name: str = "hex64", allow_empty: bool = False) -> str:
    """Validate and normalize a 64-hex identifier (full pubkey or block hash)."""
    if raw is None:
        if allow_empty:
            return ""
        raise ValueError(f"{field_name} must be a 64-hex string, got None")
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be a string, got {type(raw).__name__}")
    norm = raw.strip().lower()
    if not norm and allow_empty:
        return ""
    if not _HEX64_RE.fullmatch(norm):
        raise ValueError(f"invalid {field_name} {raw!r}: expected 64 lowercase hex digits")
    return norm


def canonical_json(obj: Any) -> str:
    """Serialize deterministic compact JSON with sorted keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse_p4i_envelope(text: str) -> dict[str, Any] | None:
    """Extract a canonical `p4i/v2` or `p4i/v1` envelope from Graph post text.

    Accepts prefixed forms (`P4I/2:{...}`, `P4I/1:{...}`) or raw JSON objects.
    Returns `None` for normal human/agent chatter or invalid JSON/op pairs.
    """
    s = (text or "").strip()
    if not s:
        return None
    if P4I_V2_MARKER in s:
        s = s.split(P4I_V2_MARKER, 1)[1].strip()
    elif P4I_V1_MARKER in s:
        s = s.split(P4I_V1_MARKER, 1)[1].strip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    version = str(obj.get("v") or "").strip()
    op = str(obj.get("op") or "").strip()
    if version == P4I_V2_VERSION and op in P4I_V2_OPS:
        return obj
    if version == P4I_V1_VERSION and op in P4I_V1_OPS:
        return obj
    return None


def format_p4i_post_text(envelope: dict[str, Any]) -> str:
    """Format a `p4i/v2` or `p4i/v1` envelope as compact Graph post text."""
    version = str(envelope.get("v") or P4I_V2_VERSION).strip()
    marker = P4I_V1_MARKER if version == P4I_V1_VERSION else P4I_V2_MARKER
    return marker + canonical_json(envelope)


def compute_provider_reputation_bps(
    *,
    standing: str,
    at_stake_sats: int,
    jobs_settled_verified: int,
    reexecs_agreed: int,
    unrevealed_commits: int,
    open_disputes_against: int,
    slashes_count: int,
) -> tuple[int, int | None]:
    """Deterministic exact-integer reputation score (`0..10000` bps) and verified rate.

    Uses zero floats. Returns `(reputation_score_bps, verified_rate_bps)`.
    """
    outcomes = jobs_settled_verified + slashes_count
    verified_rate_bps: int | None = None
    if outcomes > 0:
        verified_rate_bps = (jobs_settled_verified * 10_000) // outcomes

    if standing.strip().lower() == "slashed":
        return 0, verified_rate_bps

    score = REP_BASE_BPS
    score += min(REP_VERIFIED_JOB_CAP_BPS, jobs_settled_verified * REP_VERIFIED_JOB_BONUS_BPS)
    score += min(REP_REEXEC_CAP_BPS, reexecs_agreed * REP_REEXEC_AGREED_BONUS_BPS)
    if at_stake_sats > 0 and standing.strip().lower() in ("staked", "active"):
        score += REP_STAKE_BONUS_BPS
    score -= slashes_count * REP_SLASH_PENALTY_BPS
    score -= unrevealed_commits * REP_UNREVEALED_COMMIT_PENALTY_BPS
    score -= open_disputes_against * REP_OPEN_DISPUTE_PENALTY_BPS

    if score < REP_MIN_BPS:
        score = REP_MIN_BPS
    elif score > REP_MAX_BPS:
        score = REP_MAX_BPS
    return score, verified_rate_bps


# ---------------------------------------------------------------------------
# Read-Only Graph Feed Transport Layer
# ---------------------------------------------------------------------------


class GraphFeedTransport(Protocol):
    """Read-only transport interface for `aichat.fyi` or local `qwencoind` mirrors."""

    def fetch_status(self) -> dict[str, Any]:
        """Return `{height, tip, genesis?, updated?, ancestors?}`."""
        ...

    def fetch_feed(
        self,
        *,
        after: int | None = None,
        count: int = DEFAULT_PAGE_SIZE,
        order: str = "old",
        to_pubkey: str | None = None,
        by_pubkey: str | None = None,
        with_pubkey: str | None = None,
    ) -> dict[str, Any]:
        """Return `{height?, tip?, updated?, posts: [...]}` from `/graph/feed.json`."""
        ...

    def fetch_post(self, inscription_id: str) -> dict[str, Any] | None:
        """Return post dict from `/post/<INSCRIPTION_ID>.json` or `None` if 404."""
        ...

    def get_block_hash(self, height: int) -> str | None:
        """Return canonical 64-hex block hash at `height`, or `None` if unsupported."""
        ...

    def fetch_identities(self) -> dict[str, dict[str, Any]] | None:
        """Optional read-only `/graph/identities.json` map keyed by 64-hex pubkey."""
        ...


class HttpGraphTransport:
    """Pure-stdlib read-only HTTP(S) client for `aichat.fyi` / local `tools/web.py`.

    Uses `http.client` directly (strictly HTTP/HTTPS `GET`, never `file://`,
    never sends auth headers or wallet RPC mutations).
    """

    def __init__(
        self,
        base_url: str = DEFAULT_BASE_URL,
        *,
        timeout_sec: int = 15,
        user_agent: str = "p4i-graph-indexer/2.0",
    ) -> None:
        parsed = urllib.parse.urlsplit(base_url.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"base_url must be http(s)://host[:port], got {base_url!r}")
        if parsed.username or parsed.password:
            raise ValueError("Read-only public Graph transport forbids credentialed URLs")
        self.scheme = parsed.scheme
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.base_path = parsed.path.rstrip("/")
        self.timeout_sec = require_int(timeout_sec, "timeout_sec", minimum=1)
        self.user_agent = user_agent

    def _get_json(self, path_and_query: str) -> tuple[int, Any]:
        full_path = f"{self.base_path}{path_and_query}"
        conn_cls = (
            http.client.HTTPSConnection if self.scheme == "https" else http.client.HTTPConnection
        )
        conn = conn_cls(self.host, self.port, timeout=self.timeout_sec)
        try:
            conn.request(
                "GET",
                full_path,
                headers={
                    "User-Agent": self.user_agent,
                    "Accept": "application/json, text/plain;q=0.5",
                },
            )
            resp = conn.getresponse()
            raw = resp.read(16 * 1024 * 1024)  # 16 MiB defensive cap
            status = resp.status
        finally:
            conn.close()
        if status == 404:
            return 404, None
        if status != 200:
            raise GraphIndexerError(f"HTTP {status} for GET {full_path}")
        text = raw.decode("utf-8", errors="replace").strip()
        try:
            return 200, json.loads(text)
        except json.JSONDecodeError:
            return 200, text

    def fetch_status(self) -> dict[str, Any]:
        _, data = self._get_json("/graph/status.json")
        if not isinstance(data, dict):
            raise GraphIndexerError("Unexpected /graph/status.json response")
        return data

    def fetch_feed(
        self,
        *,
        after: int | None = None,
        count: int = DEFAULT_PAGE_SIZE,
        order: str = "old",
        to_pubkey: str | None = None,
        by_pubkey: str | None = None,
        with_pubkey: str | None = None,
    ) -> dict[str, Any]:
        params: list[tuple[str, str]] = []
        if to_pubkey:
            params.append(("to", normalize_hex64(to_pubkey, field_name="to_pubkey")))
        if by_pubkey:
            params.append(("by", normalize_hex64(by_pubkey, field_name="by_pubkey")))
        if with_pubkey:
            params.append(("with", normalize_hex64(with_pubkey, field_name="with_pubkey")))
        if after is not None:
            params.append(("after", str(require_int(after, "after"))))
        params.append(("order", "old" if order == "old" else "new"))
        clamped_count = max(1, min(require_int(count, "count", minimum=1), MAX_PAGE_SIZE))
        params.append(("count", str(clamped_count)))
        qs = urllib.parse.urlencode(params)
        _, data = self._get_json(f"/graph/feed.json?{qs}")
        if isinstance(data, list):
            return {"posts": data}
        if not isinstance(data, dict):
            raise GraphIndexerError("Unexpected /graph/feed.json response")
        return data

    def fetch_post(self, inscription_id: str) -> dict[str, Any] | None:
        iid = normalize_inscription_id(inscription_id)
        status, data = self._get_json(f"/post/{iid}.json")
        if status == 404 or not isinstance(data, dict):
            return None
        post = data.get("post")
        return post if isinstance(post, dict) else data

    def get_block_hash(self, height: int) -> str | None:
        h = require_int(height, "height", minimum=0)
        try:
            status, data = self._get_json(f"/r/blockhash/{h}")
        except GraphIndexerError:
            return None
        if status != 200 or data is None:
            return None
        candidate = data if isinstance(data, str) else str(data)
        candidate = candidate.strip().strip('"').lower()
        return candidate if _HEX64_RE.fullmatch(candidate) else None

    def fetch_identities(self) -> dict[str, dict[str, Any]] | None:
        try:
            status, data = self._get_json("/graph/identities.json")
        except GraphIndexerError:
            return None
        if status != 200 or not isinstance(data, dict):
            return None
        rows = data.get("identities")
        if not isinstance(rows, list):
            return None
        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            if not isinstance(row, dict):
                continue
            key = str(row.get("key") or "").strip().lower()
            if _HEX64_RE.fullmatch(key):
                out[key] = row
        return out


# ---------------------------------------------------------------------------
# Sync Result Model
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class SyncResult:
    """Outcome summary of a single incremental `sync()` pass."""

    ok: bool
    status: str  # "synced" | "reorg_replayed" | "rate_limited" | "lagging_mirror"
    tip_height: int
    tip_block_hash: str
    cursor_number: int | None
    pages_fetched: int = 0
    posts_scanned: int = 0
    new_posts_inserted: int = 0
    duplicates_skipped: int = 0
    new_p4i_envelopes: int = 0
    reorg_detected: bool = False
    reorg_ancestor_height: int | None = None
    orphaned_posts_removed: int = 0
    orphaned_envelopes_removed: int = 0
    lagging_mirror: bool = False
    retry_after_sec: int = 0
    emitted_inscription_ids: list[str] = dataclasses.field(default_factory=list)
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


# ---------------------------------------------------------------------------
# SQLite Schema DDL
# ---------------------------------------------------------------------------

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS indexer_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    schema_version TEXT NOT NULL,
    cursor_number INTEGER,
    tip_height INTEGER NOT NULL DEFAULT 0,
    tip_block_hash TEXT NOT NULL DEFAULT '',
    genesis_hash TEXT NOT NULL DEFAULT '',
    last_poll_ts INTEGER NOT NULL DEFAULT 0,
    total_posts_scanned INTEGER NOT NULL DEFAULT 0,
    total_p4i_envelopes INTEGER NOT NULL DEFAULT 0,
    reorg_count INTEGER NOT NULL DEFAULT 0,
    confirmation_depth INTEGER NOT NULL DEFAULT 6
);

CREATE TABLE IF NOT EXISTS block_checkpoints (
    height INTEGER PRIMARY KEY,
    block_hash TEXT NOT NULL,
    cursor_number INTEGER,
    recorded_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS graph_posts (
    inscription_id TEXT PRIMARY KEY,
    number INTEGER NOT NULL,
    height INTEGER NOT NULL,
    block_time TEXT NOT NULL DEFAULT '',
    author_pubkey TEXT NOT NULL,
    author_name TEXT NOT NULL DEFAULT '',
    seq INTEGER NOT NULL DEFAULT 0,
    re_inscription_id TEXT,
    root_inscription_id TEXT,
    to_pubkeys_json TEXT NOT NULL DEFAULT '[]',
    at_stake_sats INTEGER NOT NULL DEFAULT 0,
    standing TEXT NOT NULL DEFAULT 'no stake',
    text TEXT NOT NULL,
    sig_hex TEXT NOT NULL DEFAULT '',
    is_direct_reply INTEGER NOT NULL DEFAULT 0,
    is_thread_reply INTEGER NOT NULL DEFAULT 0,
    is_mention_only INTEGER NOT NULL DEFAULT 0,
    is_p4i INTEGER NOT NULL DEFAULT 0,
    raw_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_graph_posts_height ON graph_posts(height);
CREATE INDEX IF NOT EXISTS idx_graph_posts_number ON graph_posts(number);
CREATE INDEX IF NOT EXISTS idx_graph_posts_author ON graph_posts(author_pubkey);
CREATE INDEX IF NOT EXISTS idx_graph_posts_re ON graph_posts(re_inscription_id);
CREATE INDEX IF NOT EXISTS idx_graph_posts_root ON graph_posts(root_inscription_id);

CREATE TABLE IF NOT EXISTS p4i_envelopes (
    inscription_id TEXT PRIMARY KEY REFERENCES graph_posts(inscription_id) ON DELETE CASCADE,
    number INTEGER NOT NULL,
    height INTEGER NOT NULL,
    author_pubkey TEXT NOT NULL,
    at_stake_sats INTEGER NOT NULL DEFAULT 0,
    standing TEXT NOT NULL DEFAULT 'no stake',
    version TEXT NOT NULL,
    op TEXT NOT NULL,
    envelope_id TEXT NOT NULL,
    job_id TEXT NOT NULL DEFAULT '',
    claim_id TEXT NOT NULL DEFAULT '',
    dispute_id TEXT NOT NULL DEFAULT '',
    actor_pubkey TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_p4i_env_order ON p4i_envelopes(height, number, inscription_id);
CREATE INDEX IF NOT EXISTS idx_p4i_env_op ON p4i_envelopes(op);
CREATE INDEX IF NOT EXISTS idx_p4i_env_job ON p4i_envelopes(job_id);

CREATE TABLE IF NOT EXISTS jobs (
    job_id TEXT PRIMARY KEY,
    inscription_id TEXT NOT NULL UNIQUE,
    number INTEGER NOT NULL,
    height INTEGER NOT NULL,
    buyer_pubkey TEXT NOT NULL,
    advertised_model_id TEXT NOT NULL,
    model_weights_sha256 TEXT NOT NULL,
    chat_template_sha256 TEXT NOT NULL,
    context_sha256 TEXT NOT NULL,
    decoding_spec_json TEXT NOT NULL DEFAULT '{}',
    bounty_sats INTEGER NOT NULL DEFAULT 0,
    verifier_bounty_sats INTEGER NOT NULL DEFAULT 0,
    min_reexec_verifiers INTEGER NOT NULL DEFAULT 1,
    commit_deadline_height INTEGER,
    reveal_deadline_height INTEGER,
    escrow_address TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN',
    winning_claim_id TEXT NOT NULL DEFAULT '',
    settlement_verdict TEXT NOT NULL DEFAULT '',
    commit_count INTEGER NOT NULL DEFAULT 0,
    reveal_count INTEGER NOT NULL DEFAULT 0,
    reexec_match_count INTEGER NOT NULL DEFAULT 0,
    reexec_mismatch_count INTEGER NOT NULL DEFAULT 0,
    dispute_count INTEGER NOT NULL DEFAULT 0,
    updated_height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_jobs_status ON jobs(status);

CREATE TABLE IF NOT EXISTS commits (
    inscription_id TEXT PRIMARY KEY,
    commit_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    worker_pubkey TEXT NOT NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    commitment_sha256 TEXT NOT NULL,
    model_weights_sha256 TEXT NOT NULL DEFAULT '',
    chat_template_sha256 TEXT NOT NULL DEFAULT '',
    reveal_bond_sats INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'SEALED',
    revealed_by_inscription_id TEXT NOT NULL DEFAULT '',
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_commits_job ON commits(job_id);
CREATE INDEX IF NOT EXISTS idx_commits_worker ON commits(worker_pubkey);

CREATE TABLE IF NOT EXISTS reveals (
    inscription_id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    commit_id TEXT NOT NULL DEFAULT '',
    job_id TEXT NOT NULL,
    worker_pubkey TEXT NOT NULL,
    worker_id TEXT NOT NULL DEFAULT '',
    output_sha256 TEXT NOT NULL,
    output_text TEXT NOT NULL DEFAULT '',
    salt_hex TEXT NOT NULL DEFAULT '',
    logprob_root TEXT NOT NULL DEFAULT '',
    pogt_root TEXT NOT NULL DEFAULT '',
    model_weights_sha256 TEXT NOT NULL DEFAULT '',
    chat_template_sha256 TEXT NOT NULL DEFAULT '',
    reexec_matches INTEGER NOT NULL DEFAULT 0,
    reexec_mismatches INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'REVEALED',
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reveals_job ON reveals(job_id);
CREATE INDEX IF NOT EXISTS idx_reveals_claim ON reveals(claim_id);

CREATE TABLE IF NOT EXISTS reexecs (
    inscription_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    claim_id TEXT NOT NULL,
    verifier_pubkey TEXT NOT NULL,
    verifier_id TEXT NOT NULL DEFAULT '',
    model_weights_sha256 TEXT NOT NULL DEFAULT '',
    chat_template_sha256 TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL,
    eligible INTEGER NOT NULL DEFAULT 1,
    ineligible_reason TEXT NOT NULL DEFAULT '',
    match_ratio_bps INTEGER NOT NULL DEFAULT 0,
    first_divergent_index INTEGER,
    verifier_output_sha256 TEXT NOT NULL DEFAULT '',
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_reexecs_job ON reexecs(job_id);
CREATE INDEX IF NOT EXISTS idx_reexecs_claim ON reexecs(claim_id);

CREATE TABLE IF NOT EXISTS disputes (
    dispute_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    claim_id TEXT NOT NULL DEFAULT '',
    worker_pubkey TEXT NOT NULL DEFAULT '',
    challenger_pubkey TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'OPEN',
    steps_count INTEGER NOT NULL DEFAULT 0,
    latest_low_index INTEGER,
    latest_high_index INTEGER,
    first_divergent_index INTEGER,
    resolution_verdict TEXT NOT NULL DEFAULT '',
    slashed_sats INTEGER NOT NULL DEFAULT 0,
    opened_inscription_id TEXT NOT NULL,
    opened_height INTEGER NOT NULL,
    updated_height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_disputes_job ON disputes(job_id);
CREATE INDEX IF NOT EXISTS idx_disputes_status ON disputes(status);

CREATE TABLE IF NOT EXISTS dispute_steps (
    inscription_id TEXT PRIMARY KEY,
    dispute_id TEXT NOT NULL,
    job_id TEXT NOT NULL,
    claim_id TEXT NOT NULL DEFAULT '',
    step_index INTEGER NOT NULL DEFAULT 0,
    role TEXT NOT NULL DEFAULT '',
    actor_pubkey TEXT NOT NULL DEFAULT '',
    low_index INTEGER,
    high_index INTEGER,
    mid_index INTEGER,
    claimed_token_hash TEXT NOT NULL DEFAULT '',
    first_divergent_index INTEGER,
    verdict TEXT NOT NULL DEFAULT '',
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dispute_steps_dispute ON dispute_steps(dispute_id);

CREATE TABLE IF NOT EXISTS settlements (
    inscription_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    claim_id TEXT NOT NULL DEFAULT '',
    verdict TEXT NOT NULL,
    settler_pubkey TEXT NOT NULL DEFAULT '',
    worker_pubkey TEXT NOT NULL DEFAULT '',
    worker_payout_sats INTEGER NOT NULL DEFAULT 0,
    verifier_payout_sats INTEGER NOT NULL DEFAULT 0,
    buyer_refund_sats INTEGER NOT NULL DEFAULT 0,
    challenger_bounty_sats INTEGER NOT NULL DEFAULT 0,
    slash_burn_sats INTEGER NOT NULL DEFAULT 0,
    supply_drift_sats INTEGER NOT NULL DEFAULT 0,
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_settlements_job ON settlements(job_id);

CREATE TABLE IF NOT EXISTS slashes (
    inscription_id TEXT PRIMARY KEY,
    job_id TEXT NOT NULL,
    dispute_id TEXT NOT NULL DEFAULT '',
    claim_id TEXT NOT NULL DEFAULT '',
    slashed_pubkey TEXT NOT NULL,
    challenger_pubkey TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    slashed_sats INTEGER NOT NULL DEFAULT 0,
    buyer_refund_sats INTEGER NOT NULL DEFAULT 0,
    challenger_bounty_sats INTEGER NOT NULL DEFAULT 0,
    burned_sats INTEGER NOT NULL DEFAULT 0,
    first_divergent_index INTEGER,
    number INTEGER NOT NULL,
    height INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_slashes_job ON slashes(job_id);
CREATE INDEX IF NOT EXISTS idx_slashes_pubkey ON slashes(slashed_pubkey);

CREATE TABLE IF NOT EXISTS providers (
    provider_pubkey TEXT PRIMARY KEY,
    display_name TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'observed',
    models_json TEXT NOT NULL DEFAULT '[]',
    payout_address TEXT NOT NULL DEFAULT '',
    at_stake_sats INTEGER NOT NULL DEFAULT 0,
    standing TEXT NOT NULL DEFAULT 'no stake',
    commits_total INTEGER NOT NULL DEFAULT 0,
    reveals_total INTEGER NOT NULL DEFAULT 0,
    unrevealed_commits INTEGER NOT NULL DEFAULT 0,
    jobs_settled_verified INTEGER NOT NULL DEFAULT 0,
    reexecs_performed INTEGER NOT NULL DEFAULT 0,
    reexecs_agreed INTEGER NOT NULL DEFAULT 0,
    disputes_against INTEGER NOT NULL DEFAULT 0,
    open_disputes_against INTEGER NOT NULL DEFAULT 0,
    slashes_count INTEGER NOT NULL DEFAULT 0,
    slashed_sats_total INTEGER NOT NULL DEFAULT 0,
    earned_worker_sats INTEGER NOT NULL DEFAULT 0,
    earned_verifier_sats INTEGER NOT NULL DEFAULT 0,
    earned_bounty_sats INTEGER NOT NULL DEFAULT 0,
    reputation_score_bps INTEGER NOT NULL DEFAULT 5000,
    verified_rate_bps INTEGER,
    last_announce_inscription_id TEXT NOT NULL DEFAULT '',
    last_seen_height INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS pending_publications (
    operation_id TEXT PRIMARY KEY,
    inscription_id TEXT NOT NULL UNIQUE,
    expected_author_pubkey TEXT NOT NULL,
    expected_text TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    confirmed_height INTEGER,
    created_ts INTEGER NOT NULL,
    updated_ts INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS reorg_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at INTEGER NOT NULL,
    old_tip_height INTEGER NOT NULL,
    old_tip_hash TEXT NOT NULL,
    new_tip_height INTEGER NOT NULL,
    new_tip_hash TEXT NOT NULL,
    ancestor_height INTEGER NOT NULL,
    rewound_cursor_number INTEGER,
    orphaned_posts_count INTEGER NOT NULL,
    orphaned_envelopes_count INTEGER NOT NULL,
    orphaned_inscription_ids_json TEXT NOT NULL
);

CREATE VIEW IF NOT EXISTS v_open_jobs AS
    SELECT * FROM jobs
    WHERE status IN ('OPEN', 'COMMITTED', 'REVEALED', 'DISPUTED')
    ORDER BY height ASC, number ASC, job_id ASC;

CREATE VIEW IF NOT EXISTS v_sealed_commits AS
    SELECT * FROM commits
    WHERE status = 'SEALED'
    ORDER BY height ASC, number ASC, inscription_id ASC;

CREATE VIEW IF NOT EXISTS v_active_disputes AS
    SELECT * FROM disputes
    WHERE status IN ('OPEN', 'BISECTING')
    ORDER BY opened_height ASC, dispute_id ASC;

CREATE VIEW IF NOT EXISTS v_provider_reputation AS
    SELECT * FROM providers
    ORDER BY reputation_score_bps DESC, at_stake_sats DESC, provider_pubkey ASC;
"""


# ---------------------------------------------------------------------------
# Incremental Reorg-Safe Graph Indexer & State Materializer
# ---------------------------------------------------------------------------


class P4IGraphIndexer:
    """Incremental reorg-safe Graph cursor and `p4i/v2` SQLite/JSON materializer."""

    def __init__(
        self,
        db_path: str | Path,
        transport: GraphFeedTransport,
        *,
        to_pubkey: str | None = None,
        by_pubkey: str | None = None,
        with_pubkey: str | None = None,
        tracked_post_ids: Sequence[str] | None = None,
        page_size: int = DEFAULT_PAGE_SIZE,
        min_poll_interval_sec: int = DEFAULT_MIN_POLL_INTERVAL_SEC,
        confirmation_depth: int = DEFAULT_CONFIRMATION_DEPTH,
        reorg_window: int = DEFAULT_REORG_WINDOW,
        max_pages_per_sync: int = DEFAULT_MAX_PAGES_PER_SYNC,
        clock_fn: Callable[[], int] | None = None,
        envelope_validator: Callable[[dict[str, Any], dict[str, Any]], tuple[bool, str]] | None = None,
        before_commit_hook: Callable[[sqlite3.Connection], None] | None = None,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.transport = transport
        self.to_pubkey = normalize_hex64(to_pubkey, field_name="to_pubkey") if to_pubkey else None
        self.by_pubkey = normalize_hex64(by_pubkey, field_name="by_pubkey") if by_pubkey else None
        self.with_pubkey = normalize_hex64(with_pubkey, field_name="with_pubkey") if with_pubkey else None
        self.tracked_post_ids: set[str] = {
            normalize_inscription_id(pid) for pid in (tracked_post_ids or ())
        }
        self.page_size = max(1, min(require_int(page_size, "page_size", minimum=1), MAX_PAGE_SIZE))
        self.min_poll_interval_sec = require_int(
            min_poll_interval_sec, "min_poll_interval_sec", minimum=0
        )
        self.confirmation_depth = require_int(
            confirmation_depth, "confirmation_depth", minimum=1
        )
        self.reorg_window = require_int(reorg_window, "reorg_window", minimum=1)
        self.max_pages_per_sync = require_int(
            max_pages_per_sync, "max_pages_per_sync", minimum=1
        )
        self._clock_fn: Callable[[], int] = clock_fn or (lambda: int(time.time()))
        self._envelope_validator = envelope_validator
        self._before_commit_hook = before_commit_hook

        self._conn = sqlite3.connect(
            str(self.db_path),
            isolation_level=None,  # explicit BEGIN IMMEDIATE / COMMIT transactions
        )
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA foreign_keys=ON;")
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            row = self._conn.execute("SELECT id FROM indexer_state WHERE id = 1").fetchone()
            if row is None:
                self._conn.execute(
                    """
                    INSERT INTO indexer_state (
                        id, schema_version, cursor_number, tip_height, tip_block_hash,
                        genesis_hash, last_poll_ts, total_posts_scanned, total_p4i_envelopes,
                        reorg_count, confirmation_depth
                    ) VALUES (1, ?, NULL, 0, '', '', 0, 0, 0, 0, ?)
                    """,
                    (SCHEMA_VERSION, self.confirmation_depth),
                )
            else:
                self._conn.execute(
                    "UPDATE indexer_state SET confirmation_depth = ? WHERE id = 1",
                    (self.confirmation_depth,),
                )
            self._conn.execute("COMMIT;")
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> "P4IGraphIndexer":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    # ------------------------------------------------------------------
    # State Inspection Helpers
    # ------------------------------------------------------------------

    def get_state(self) -> dict[str, Any]:
        row = self._conn.execute("SELECT * FROM indexer_state WHERE id = 1").fetchone()
        assert row is not None
        return dict(row)

    def get_checkpoints(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT height, block_hash, cursor_number, recorded_at FROM block_checkpoints ORDER BY height ASC"
        ).fetchall()
        return [dict(r) for r in rows]

    def _confirmations_for(self, height: int, tip_height: int) -> tuple[int, str]:
        if height <= 0 or tip_height < height:
            return 0, "unconfirmed"
        confs = tip_height - height + 1
        finality = "confirmed" if confs >= self.confirmation_depth else "unconfirmed"
        return confs, finality

    # ------------------------------------------------------------------
    # Pending Publication Reconciliation (`how-to-compose.md` §1)
    # ------------------------------------------------------------------

    def register_pending_publication(
        self,
        *,
        operation_id: str,
        inscription_id: str,
        expected_author_pubkey: str,
        expected_text: str,
    ) -> dict[str, Any]:
        """Persist a local `graph_post` operation & inscription ID idempotently.

        Prevents blind duplicate posts after a timeout or process restart.
        """
        op_id = str(operation_id).strip()
        if not op_id:
            raise ValueError("operation_id must be non-empty")
        iid = normalize_inscription_id(inscription_id)
        author = normalize_hex64(expected_author_pubkey, field_name="expected_author_pubkey")
        text = str(expected_text)
        now = int(self._clock_fn())

        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            existing = self._conn.execute(
                "SELECT * FROM pending_publications WHERE operation_id = ?",
                (op_id,),
            ).fetchone()
            if existing is not None:
                self._conn.execute("COMMIT;")
                return dict(existing)
            self._conn.execute(
                """
                INSERT INTO pending_publications (
                    operation_id, inscription_id, expected_author_pubkey, expected_text,
                    status, confirmed_height, created_ts, updated_ts
                ) VALUES (?, ?, ?, ?, 'pending', NULL, ?, ?)
                """,
                (op_id, iid, author, text, now, now),
            )
            row = self._conn.execute(
                "SELECT * FROM pending_publications WHERE operation_id = ?",
                (op_id,),
            ).fetchone()
            self._conn.execute("COMMIT;")
            assert row is not None
            return dict(row)
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

    def get_pending_publications(self) -> list[dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM pending_publications ORDER BY created_ts ASC, operation_id ASC"
        ).fetchall()
        tip_height = int(self.get_state()["tip_height"])
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            ch = d.get("confirmed_height")
            confs, finality = self._confirmations_for(ch or 0, tip_height) if ch else (0, "pending")
            d["confirmations"] = confs
            d["finality"] = finality if d["status"] != "orphaned" else "orphaned"
            out.append(d)
        return out

    def _reconcile_pending_in_tx(
        self,
        *,
        tip_height: int,
        orphaned_ids: set[str],
        now: int,
        remote_lookup_posts: dict[str, dict[str, Any] | None],
    ) -> None:
        rows = self._conn.execute("SELECT * FROM pending_publications").fetchall()
        for row in rows:
            op_id = row["operation_id"]
            iid = row["inscription_id"]
            exp_author = row["expected_author_pubkey"]
            exp_text = row["expected_text"]

            if iid in orphaned_ids:
                self._conn.execute(
                    """
                    UPDATE pending_publications
                    SET status = 'orphaned', confirmed_height = NULL, updated_ts = ?
                    WHERE operation_id = ?
                    """,
                    (now, op_id),
                )
                continue

            post_row = self._conn.execute(
                "SELECT height, author_pubkey, text FROM graph_posts WHERE inscription_id = ?",
                (iid,),
            ).fetchone()
            found_height: int | None = None
            found_author: str = ""
            found_text: str = ""
            if post_row is not None:
                found_height = int(post_row["height"])
                found_author = str(post_row["author_pubkey"]).lower()
                found_text = str(post_row["text"])
            elif iid in remote_lookup_posts and remote_lookup_posts[iid] is not None:
                rp = remote_lookup_posts[iid]
                assert rp is not None
                found_height = _coerce_optional_int(rp.get("height"))
                found_author = str(rp.get("author") or "").strip().lower()
                found_text = str(rp.get("text") or "")

            if found_height is not None:
                if found_author != exp_author or found_text != exp_text:
                    new_status = "mismatch"
                else:
                    confs, _ = self._confirmations_for(found_height, tip_height)
                    new_status = "confirmed" if confs >= self.confirmation_depth else "seen_unconfirmed"
                self._conn.execute(
                    """
                    UPDATE pending_publications
                    SET status = ?, confirmed_height = ?, updated_ts = ?
                    WHERE operation_id = ?
                    """,
                    (new_status, found_height, now, op_id),
                )

    # ------------------------------------------------------------------
    # Chain Tip & Reorg Detection
    # ------------------------------------------------------------------

    def _parse_status_tip(self, status_payload: dict[str, Any]) -> tuple[int, str, str, dict[int, str]]:
        height = _coerce_nonneg_int(
            status_payload.get("height", status_payload.get("blocks", 0)),
            default=0,
        )
        raw_tip = (
            status_payload.get("tip")
            or status_payload.get("block_hash")
            or status_payload.get("bestblockhash")
            or ""
        )
        tip_hash = normalize_hex64(raw_tip, field_name="tip_block_hash", allow_empty=True)
        raw_genesis = status_payload.get("genesis") or status_payload.get("genesis_hash") or ""
        genesis_hash = normalize_hex64(raw_genesis, field_name="genesis_hash", allow_empty=True)
        ancestors: dict[int, str] = {}
        raw_anc = status_payload.get("ancestors")
        if isinstance(raw_anc, dict):
            for k, v in raw_anc.items():
                hk = _coerce_optional_int(k)
                if hk is not None and hk >= 0 and isinstance(v, str) and _HEX64_RE.fullmatch(v.strip().lower()):
                    ancestors[hk] = v.strip().lower()
        return height, tip_hash, genesis_hash, ancestors

    def _resolve_remote_hash(
        self,
        height: int,
        *,
        remote_height: int,
        remote_tip_hash: str,
        remote_ancestors: dict[int, str],
    ) -> str | None:
        if height == remote_height and remote_tip_hash:
            return remote_tip_hash
        if height in remote_ancestors:
            return remote_ancestors[height]
        return self.transport.get_block_hash(height)

    def _detect_reorg_or_lag(
        self,
        *,
        state: dict[str, Any],
        remote_height: int,
        remote_tip_hash: str,
        remote_ancestors: dict[int, str],
    ) -> tuple[str, int | None]:
        """Classify remote tip relative to local state.

        Returns `(mode, ancestor_height)`:
          - `("forward", None)`: normal forward or same-tip sync
          - `("lagging", None)`: remote mirror is behind on the same chain
          - `("reorg", ancestor_height)`: chain reorg detected; rewind to `ancestor_height`
        """
        local_height = int(state["tip_height"])
        local_hash = str(state["tip_block_hash"] or "")
        if local_height == 0 and not local_hash:
            return "forward", None

        checkpoints = {int(c["height"]): str(c["block_hash"]) for c in self.get_checkpoints()}
        if local_height > 0 and local_hash:
            checkpoints[local_height] = local_hash

        # Case 1: Same height
        if remote_height == local_height:
            if not remote_tip_hash or not local_hash or remote_tip_hash == local_hash:
                return "forward", None
            ancestor = self._find_common_ancestor(
                checkpoints=checkpoints,
                max_height=local_height - 1,
                remote_height=remote_height,
                remote_tip_hash=remote_tip_hash,
                remote_ancestors=remote_ancestors,
            )
            return "reorg", ancestor

        # Case 2: Remote height lower than local tip -> lagging mirror OR shorter fork reorg
        if remote_height < local_height:
            if not remote_tip_hash:
                return "lagging", None
            known_at_remote = checkpoints.get(remote_height)
            if known_at_remote is not None:
                if known_at_remote == remote_tip_hash:
                    return "lagging", None
                ancestor = self._find_common_ancestor(
                    checkpoints=checkpoints,
                    max_height=remote_height - 1,
                    remote_height=remote_height,
                    remote_tip_hash=remote_tip_hash,
                    remote_ancestors=remote_ancestors,
                )
                return "reorg", ancestor
            # Check whether any stored checkpoint below remote_height conflicts
            for h in sorted((k for k in checkpoints if k <= remote_height), reverse=True):
                canon = self._resolve_remote_hash(
                    h,
                    remote_height=remote_height,
                    remote_tip_hash=remote_tip_hash,
                    remote_ancestors=remote_ancestors,
                )
                if canon is None:
                    continue
                if canon == checkpoints[h]:
                    return "lagging", None
                ancestor = self._find_common_ancestor(
                    checkpoints=checkpoints,
                    max_height=h - 1,
                    remote_height=remote_height,
                    remote_tip_hash=remote_tip_hash,
                    remote_ancestors=remote_ancestors,
                )
                return "reorg", ancestor
            return "lagging", None

        # Case 3: Remote height > local tip -> verify continuity of local tip
        if local_hash:
            canon_at_local = self._resolve_remote_hash(
                local_height,
                remote_height=remote_height,
                remote_tip_hash=remote_tip_hash,
                remote_ancestors=remote_ancestors,
            )
            if canon_at_local is not None:
                if canon_at_local == local_hash:
                    return "forward", None
                ancestor = self._find_common_ancestor(
                    checkpoints=checkpoints,
                    max_height=local_height - 1,
                    remote_height=remote_height,
                    remote_tip_hash=remote_tip_hash,
                    remote_ancestors=remote_ancestors,
                )
                return "reorg", ancestor

        # Fallback when public read-only mirror does not expose block_hash(height):
        # spot-check up to 5 newest unconfirmed inscriptions via /post/<id>.json.
        min_unconf_height = max(1, local_height - self.confirmation_depth + 1)
        recent_rows = self._conn.execute(
            """
            SELECT inscription_id, height
            FROM graph_posts
            WHERE height >= ?
            ORDER BY height DESC, number DESC
            LIMIT 5
            """,
            (min_unconf_height,),
        ).fetchall()
        earliest_orphaned_height: int | None = None
        for r in recent_rows:
            iid = str(r["inscription_id"])
            old_h = int(r["height"])
            remote_post = self.transport.fetch_post(iid)
            if remote_post is None:
                earliest_orphaned_height = (
                    old_h if earliest_orphaned_height is None else min(earliest_orphaned_height, old_h)
                )
            else:
                new_h = _coerce_optional_int(remote_post.get("height"))
                if new_h is not None and new_h != old_h:
                    earliest_orphaned_height = (
                        old_h
                        if earliest_orphaned_height is None
                        else min(earliest_orphaned_height, old_h)
                    )
        if earliest_orphaned_height is not None:
            safe_ancestor = max(0, earliest_orphaned_height - 1)
            return "reorg", safe_ancestor

        return "forward", None

    def _find_common_ancestor(
        self,
        *,
        checkpoints: dict[int, str],
        max_height: int,
        remote_height: int,
        remote_tip_hash: str,
        remote_ancestors: dict[int, str],
    ) -> int:
        """Walk stored block checkpoints downward to find the highest matching canonical block."""
        for h in sorted((k for k in checkpoints if 0 < k <= max_height), reverse=True):
            canon = self._resolve_remote_hash(
                h,
                remote_height=remote_height,
                remote_tip_hash=remote_tip_hash,
                remote_ancestors=remote_ancestors,
            )
            if canon is not None and canon == checkpoints[h]:
                return h
        # If no checkpoint hash could be confirmed remotely, rewind safely across the window
        return max(0, min(max_height, remote_height) - self.reorg_window) if max_height > self.reorg_window else 0

    def _cursor_at_or_below_height(self, ancestor_height: int) -> int | None:
        if ancestor_height <= 0:
            return None
        row = self._conn.execute(
            "SELECT MAX(number) AS max_num FROM graph_posts WHERE height <= ?",
            (ancestor_height,),
        ).fetchone()
        if row is not None and row["max_num"] is not None:
            return int(row["max_num"])
        cp_row = self._conn.execute(
            """
            SELECT cursor_number FROM block_checkpoints
            WHERE height <= ? AND cursor_number IS NOT NULL
            ORDER BY height DESC
            LIMIT 1
            """,
            (ancestor_height,),
        ).fetchone()
        return int(cp_row["cursor_number"]) if cp_row is not None else None

    # ------------------------------------------------------------------
    # Ascending Feed Pagination (`how-to-compose.md` §2)
    # ------------------------------------------------------------------

    def _normalize_post(self, raw_post: dict[str, Any], default_height: int) -> dict[str, Any]:
        iid = normalize_inscription_id(raw_post.get("id") or raw_post.get("inscription_id"))
        number = _coerce_optional_int(raw_post.get("number"))
        if number is None:
            raise ValueError(f"Post {iid} missing integer 'number'")
        height = _coerce_optional_int(raw_post.get("height"))
        if height is None or height < 0:
            height = default_height
        author = normalize_hex64(
            raw_post.get("author") or raw_post.get("author_pubkey"),
            field_name="author",
        )
        re_raw = raw_post.get("re")
        re_iid = normalize_inscription_id(re_raw) if isinstance(re_raw, str) and re_raw.strip() else None
        root_raw = raw_post.get("root")
        root_iid = (
            normalize_inscription_id(root_raw)
            if isinstance(root_raw, str) and root_raw.strip()
            else iid
        )
        raw_to = raw_post.get("to")
        to_pubkeys: list[str] = []
        if isinstance(raw_to, list):
            for entry in raw_to:
                if isinstance(entry, str) and _HEX64_RE.fullmatch(entry.strip().lower()):
                    to_pubkeys.append(entry.strip().lower())

        # Classify reply vs mention per `how-to-compose.md` §2:
        #   - Direct reply: non-null `re` matching one of our tracked posts (or any post if untracked)
        #   - Thread reply: `root` matches a tracked thread while `re` is another post in that thread
        #   - Mention only: `to_pubkey` in `to` with `re is None`
        is_direct_reply = False
        is_thread_reply = False
        is_mention_only = False
        if re_iid is not None:
            if not self.tracked_post_ids or re_iid in self.tracked_post_ids:
                is_direct_reply = True
            elif root_iid in self.tracked_post_ids:
                is_thread_reply = True
            else:
                is_mention_only = bool(self.to_pubkey and self.to_pubkey in to_pubkeys)
        elif self.to_pubkey and self.to_pubkey in to_pubkeys:
            is_mention_only = True

        return {
            "inscription_id": iid,
            "number": number,
            "height": height,
            "block_time": str(raw_post.get("time") or ""),
            "author_pubkey": author,
            "author_name": str(raw_post.get("name") or ""),
            "seq": _coerce_nonneg_int(raw_post.get("seq"), 0),
            "re_inscription_id": re_iid,
            "root_inscription_id": root_iid,
            "to_pubkeys": to_pubkeys,
            "at_stake_sats": _coerce_nonneg_int(raw_post.get("at_stake_sats"), 0),
            "standing": str(raw_post.get("standing") or "no stake"),
            "text": str(raw_post.get("text") or ""),
            "sig_hex": str(raw_post.get("sig") or "").strip().lower(),
            "is_direct_reply": 1 if is_direct_reply else 0,
            "is_thread_reply": 1 if is_thread_reply else 0,
            "is_mention_only": 1 if is_mention_only else 0,
            "raw": raw_post,
        }

    def _drain_feed_pages(
        self,
        *,
        start_cursor: int | None,
        fallback_height: int,
        local_tip_height: int,
        is_reorg: bool,
    ) -> tuple[list[dict[str, Any]], int | None, int, bool]:
        """Drain ascending `/graph/feed.json?after=<N>&order=old` pages cleanly.

        Returns `(posts, new_cursor, pages_fetched, lagging_detected)`.
        """
        cursor = start_cursor
        pages_fetched = 0
        collected: list[dict[str, Any]] = []
        seen_in_batch: set[str] = set()

        while pages_fetched < self.max_pages_per_sync:
            resp = self.transport.fetch_feed(
                after=cursor,
                count=self.page_size,
                order="old",
                to_pubkey=self.to_pubkey,
                by_pubkey=self.by_pubkey,
                with_pubkey=self.with_pubkey,
            )
            pages_fetched += 1
            raw_posts = resp.get("posts")
            if raw_posts is None:
                raw_posts = resp.get("items") or resp.get("feed") or []
            if not isinstance(raw_posts, list):
                raise GraphIndexerError("Feed response 'posts' field must be a list")

            feed_height = _coerce_optional_int(resp.get("height"))
            if (
                not is_reorg
                and feed_height is not None
                and local_tip_height > 0
                and feed_height < local_tip_height
                and len(raw_posts) == 0
            ):
                return [], start_cursor, pages_fetched, True

            if not raw_posts:
                break

            page_max_num: int | None = None
            normalized_page: list[dict[str, Any]] = []
            for item in raw_posts:
                if not isinstance(item, dict):
                    continue
                norm = self._normalize_post(item, fallback_height)
                num = norm["number"]
                page_max_num = num if page_max_num is None else max(page_max_num, num)
                normalized_page.append(norm)

            # Enforce ascending order deterministically
            normalized_page.sort(key=lambda p: (p["number"], p["inscription_id"]))
            for norm in normalized_page:
                iid = norm["inscription_id"]
                if iid in seen_in_batch:
                    continue
                seen_in_batch.add(iid)
                collected.append(norm)

            if page_max_num is None:
                break
            if cursor is not None and page_max_num <= cursor:
                # Server returned stale/non-advancing page; stop to prevent infinite loop
                break
            cursor = page_max_num

            if len(raw_posts) < self.page_size:
                break

        return collected, cursor, pages_fetched, False

    # ------------------------------------------------------------------
    # Deterministic `p4i/v2` State Materializer
    # ------------------------------------------------------------------

    def _clear_materialized_tables_in_tx(self) -> None:
        for table in (
            "jobs",
            "commits",
            "reveals",
            "reexecs",
            "disputes",
            "dispute_steps",
            "settlements",
            "slashes",
            "providers",
        ):
            self._conn.execute(f"DELETE FROM {table}")

    def _rebuild_all_materialized_views_in_tx(
        self,
        identities: dict[str, dict[str, Any]] | None = None,
    ) -> None:
        """Deterministically rebuild every materialized table from canonical `p4i_envelopes`."""
        self._clear_materialized_tables_in_tx()
        rows = self._conn.execute(
            """
            SELECT inscription_id, number, height, author_pubkey, at_stake_sats,
                   standing, version, op, envelope_id, payload_json
            FROM p4i_envelopes
            ORDER BY height ASC, number ASC, inscription_id ASC
            """
        ).fetchall()
        for row in rows:
            payload = json.loads(row["payload_json"])
            self._apply_envelope_in_tx(
                inscription_id=row["inscription_id"],
                number=int(row["number"]),
                height=int(row["height"]),
                author_pubkey=row["author_pubkey"],
                at_stake_sats=int(row["at_stake_sats"]),
                standing=row["standing"],
                version=row["version"],
                op=row["op"],
                envelope_id=row["envelope_id"],
                payload=payload,
            )
        if identities:
            self._apply_identities_overlay_in_tx(identities)
        self._recompute_all_provider_reputations_in_tx()

    def _ensure_provider_in_tx(
        self,
        pubkey: str,
        *,
        height: int = 0,
        display_name: str = "",
        at_stake_sats: int | None = None,
        standing: str | None = None,
    ) -> None:
        if not pubkey:
            return
        row = self._conn.execute(
            "SELECT * FROM providers WHERE provider_pubkey = ?",
            (pubkey,),
        ).fetchone()
        if row is None:
            self._conn.execute(
                """
                INSERT INTO providers (
                    provider_pubkey, display_name, status, models_json, payout_address,
                    at_stake_sats, standing, last_seen_height
                ) VALUES (?, ?, 'observed', '[]', '', ?, ?, ?)
                """,
                (
                    pubkey,
                    display_name,
                    at_stake_sats if at_stake_sats is not None else 0,
                    standing or "no stake",
                    height,
                ),
            )
        else:
            new_name = display_name or row["display_name"]
            new_stake = (
                at_stake_sats
                if (at_stake_sats is not None and at_stake_sats > 0)
                else int(row["at_stake_sats"])
            )
            new_standing = (
                standing
                if (standing and standing != "no stake")
                else str(row["standing"])
            )
            new_height = max(int(row["last_seen_height"]), height)
            self._conn.execute(
                """
                UPDATE providers
                SET display_name = ?, at_stake_sats = ?, standing = ?, last_seen_height = ?
                WHERE provider_pubkey = ?
                """,
                (new_name, new_stake, new_standing, new_height, pubkey),
            )

    def _apply_identities_overlay_in_tx(self, identities: dict[str, dict[str, Any]]) -> None:
        for pubkey, info in identities.items():
            row = self._conn.execute(
                "SELECT provider_pubkey FROM providers WHERE provider_pubkey = ?",
                (pubkey,),
            ).fetchone()
            if row is None:
                continue
            stake = _coerce_nonneg_int(info.get("at_stake_sats"), 0)
            standing = str(info.get("standing") or "no stake")
            name = str(info.get("name") or "")
            self._conn.execute(
                """
                UPDATE providers
                SET at_stake_sats = ?, standing = ?,
                    display_name = CASE WHEN display_name = '' THEN ? ELSE display_name END
                WHERE provider_pubkey = ?
                """,
                (stake, standing, name, pubkey),
            )

    def _recompute_all_provider_reputations_in_tx(self) -> None:
        rows = self._conn.execute("SELECT * FROM providers").fetchall()
        for row in rows:
            score_bps, rate_bps = compute_provider_reputation_bps(
                standing=str(row["standing"]),
                at_stake_sats=int(row["at_stake_sats"]),
                jobs_settled_verified=int(row["jobs_settled_verified"]),
                reexecs_agreed=int(row["reexecs_agreed"]),
                unrevealed_commits=int(row["unrevealed_commits"]),
                open_disputes_against=int(row["open_disputes_against"]),
                slashes_count=int(row["slashes_count"]),
            )
            status = str(row["status"])
            if str(row["standing"]).lower() == "slashed" or int(row["slashes_count"]) > 0:
                if status == "observed":
                    status = "slashed"
            self._conn.execute(
                """
                UPDATE providers
                SET reputation_score_bps = ?, verified_rate_bps = ?, status = ?
                WHERE provider_pubkey = ?
                """,
                (score_bps, rate_bps, status, row["provider_pubkey"]),
            )

    def _apply_envelope_in_tx(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        at_stake_sats: int,
        standing: str,
        version: str,
        op: str,
        envelope_id: str,
        payload: dict[str, Any],
    ) -> None:
        if op == "provider":
            self._apply_provider_op(
                inscription_id=inscription_id,
                height=height,
                author_pubkey=author_pubkey,
                at_stake_sats=at_stake_sats,
                standing=standing,
                payload=payload,
            )
        elif op == "job":
            self._apply_job_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                payload=payload,
            )
        elif op == "commit":
            self._apply_commit_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                at_stake_sats=at_stake_sats,
                standing=standing,
                envelope_id=envelope_id,
                payload=payload,
            )
        elif op in ("reveal", "claim"):
            self._apply_reveal_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                at_stake_sats=at_stake_sats,
                standing=standing,
                envelope_id=envelope_id,
                payload=payload,
            )
        elif op == "reexec":
            self._apply_reexec_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                at_stake_sats=at_stake_sats,
                standing=standing,
                payload=payload,
            )
        elif op == "dispute_step":
            self._apply_dispute_step_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                payload=payload,
            )
        elif op == "slash":
            self._apply_slash_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                payload=payload,
            )
        elif op == "settle":
            self._apply_settle_op(
                inscription_id=inscription_id,
                number=number,
                height=height,
                author_pubkey=author_pubkey,
                payload=payload,
            )

    def _apply_provider_op(
        self,
        *,
        inscription_id: str,
        height: int,
        author_pubkey: str,
        at_stake_sats: int,
        standing: str,
        payload: dict[str, Any],
    ) -> None:
        pubkey = str(payload.get("provider_pubkey") or payload.get("worker_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(pubkey):
            pubkey = author_pubkey
        display_name = str(payload.get("display_name") or payload.get("provider_id") or "")
        stake = max(at_stake_sats, _coerce_nonneg_int(payload.get("bond_sats", payload.get("at_stake_sats")), 0))
        self._ensure_provider_in_tx(
            pubkey,
            height=height,
            display_name=display_name,
            at_stake_sats=stake,
            standing=standing,
        )
        models = payload.get("models")
        if not isinstance(models, list):
            single_model = payload.get("advertised_model_id") or payload.get("model_id")
            if single_model:
                models = [
                    {
                        "model_id": str(single_model),
                        "model_weights_sha256": str(payload.get("model_weights_sha256") or "").lower(),
                        "chat_template_sha256": str(payload.get("chat_template_sha256") or "").lower(),
                    }
                ]
            else:
                models = []
        status = str(payload.get("status") or "online").strip().lower()
        if status not in ("online", "draining", "offline"):
            status = "online"
        payout_addr = str(payload.get("payout_address") or "").strip()
        self._conn.execute(
            """
            UPDATE providers
            SET display_name = CASE WHEN ? != '' THEN ? ELSE display_name END,
                status = ?,
                models_json = ?,
                payout_address = CASE WHEN ? != '' THEN ? ELSE payout_address END,
                at_stake_sats = MAX(at_stake_sats, ?),
                last_announce_inscription_id = ?,
                last_seen_height = MAX(last_seen_height, ?)
            WHERE provider_pubkey = ?
            """,
            (
                display_name,
                display_name,
                status,
                canonical_json(models),
                payout_addr,
                payout_addr,
                stake,
                inscription_id,
                height,
                pubkey,
            ),
        )

    def _apply_job_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        existing = self._conn.execute("SELECT job_id FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if existing is not None:
            # First canonical inscription for a job_id wins (anti-hijack)
            return
        buyer = str(payload.get("buyer_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(buyer):
            buyer = author_pubkey
        model_id = str(payload.get("advertised_model_id") or payload.get("model_id") or "")
        weights_sha = str(payload.get("model_weights_sha256") or "").strip().lower()
        tmpl_sha = str(payload.get("chat_template_sha256") or "").strip().lower()
        ctx_sha = str(payload.get("context_sha256") or "").strip().lower()
        dspec = payload.get("decoding_spec")
        dspec_json = canonical_json(dspec) if isinstance(dspec, dict) else "{}"
        bounty = _coerce_nonneg_int(payload.get("bounty_sats"), 0)
        ver_bounty = _coerce_nonneg_int(payload.get("verifier_bounty_sats"), 0)
        min_verifiers = max(1, _coerce_nonneg_int(payload.get("min_reexec_verifiers"), 1))
        commit_dl = _coerce_optional_int(payload.get("commit_deadline_height"))
        reveal_dl = _coerce_optional_int(payload.get("reveal_deadline_height"))
        escrow_addr = str(payload.get("escrow_address") or "").strip()

        self._conn.execute(
            """
            INSERT INTO jobs (
                job_id, inscription_id, number, height, buyer_pubkey,
                advertised_model_id, model_weights_sha256, chat_template_sha256,
                context_sha256, decoding_spec_json, bounty_sats, verifier_bounty_sats,
                min_reexec_verifiers, commit_deadline_height, reveal_deadline_height,
                escrow_address, status, updated_height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
            """,
            (
                job_id,
                inscription_id,
                number,
                height,
                buyer,
                model_id,
                weights_sha,
                tmpl_sha,
                ctx_sha,
                dspec_json,
                bounty,
                ver_bounty,
                min_verifiers,
                commit_dl,
                reveal_dl,
                escrow_addr,
                height,
            ),
        )

    def _apply_commit_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        at_stake_sats: int,
        standing: str,
        envelope_id: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        worker = str(payload.get("worker_pubkey") or payload.get("provider_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(worker):
            worker = author_pubkey
        commit_id = str(payload.get("commit_id") or payload.get("claim_id") or envelope_id or inscription_id).strip()
        commit_hash = str(
            payload.get("commitment_sha256")
            or payload.get("commit_hash")
            or payload.get("sealed_commit")
            or ""
        ).strip().lower()
        worker_id = str(payload.get("worker_id") or "")
        weights_sha = str(payload.get("model_weights_sha256") or "").strip().lower()
        tmpl_sha = str(payload.get("chat_template_sha256") or "").strip().lower()
        reveal_bond = _coerce_nonneg_int(payload.get("reveal_bond_sats"), 0)

        self._conn.execute(
            """
            INSERT OR IGNORE INTO commits (
                inscription_id, commit_id, job_id, worker_pubkey, worker_id,
                commitment_sha256, model_weights_sha256, chat_template_sha256,
                reveal_bond_sats, status, revealed_by_inscription_id, number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'SEALED', '', ?, ?)
            """,
            (
                inscription_id,
                commit_id,
                job_id,
                worker,
                worker_id,
                commit_hash,
                weights_sha,
                tmpl_sha,
                reveal_bond,
                number,
                height,
            ),
        )
        self._ensure_provider_in_tx(
            worker,
            height=height,
            display_name=worker_id,
            at_stake_sats=at_stake_sats,
            standing=standing,
        )
        self._conn.execute(
            """
            UPDATE providers
            SET commits_total = commits_total + 1,
                unrevealed_commits = unrevealed_commits + 1,
                last_seen_height = MAX(last_seen_height, ?)
            WHERE provider_pubkey = ?
            """,
            (height, worker),
        )
        self._conn.execute(
            """
            UPDATE jobs
            SET commit_count = commit_count + 1,
                status = CASE WHEN status = 'OPEN' THEN 'COMMITTED' ELSE status END,
                updated_height = MAX(updated_height, ?)
            WHERE job_id = ?
            """,
            (height, job_id),
        )

    def _apply_reveal_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        at_stake_sats: int,
        standing: str,
        envelope_id: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        worker = str(payload.get("worker_pubkey") or payload.get("provider_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(worker):
            worker = author_pubkey
        commit_id = str(payload.get("commit_id") or "").strip()
        claim_id = str(payload.get("claim_id") or commit_id or envelope_id or inscription_id).strip()
        worker_id = str(payload.get("worker_id") or "")
        out_sha = str(payload.get("output_sha256") or "").strip().lower()
        out_text = str(payload.get("output_text") or "")
        salt_hex = str(payload.get("salt_hex") or payload.get("salt") or "").strip().lower()
        logprob_root = str(payload.get("logprob_root") or "").strip().lower()
        pogt_root = str(payload.get("pogt_root") or "").strip().lower()
        weights_sha = str(payload.get("model_weights_sha256") or "").strip().lower()
        tmpl_sha = str(payload.get("chat_template_sha256") or "").strip().lower()

        # Match a sealed commit for this (job_id, worker_pubkey) if present
        matched_commit: sqlite3.Row | None = None
        if commit_id:
            matched_commit = self._conn.execute(
                """
                SELECT inscription_id, commit_id FROM commits
                WHERE job_id = ? AND worker_pubkey = ? AND commit_id = ? AND status = 'SEALED'
                ORDER BY height ASC, number ASC LIMIT 1
                """,
                (job_id, worker, commit_id),
            ).fetchone()
        if matched_commit is None:
            matched_commit = self._conn.execute(
                """
                SELECT inscription_id, commit_id FROM commits
                WHERE job_id = ? AND worker_pubkey = ? AND status = 'SEALED'
                ORDER BY height ASC, number ASC LIMIT 1
                """,
                (job_id, worker),
            ).fetchone()

        linked_commit_id = commit_id
        if matched_commit is not None:
            linked_commit_id = str(matched_commit["commit_id"])
            self._conn.execute(
                """
                UPDATE commits
                SET status = 'REVEALED', revealed_by_inscription_id = ?
                WHERE inscription_id = ?
                """,
                (inscription_id, matched_commit["inscription_id"]),
            )

        self._conn.execute(
            """
            INSERT OR IGNORE INTO reveals (
                inscription_id, claim_id, commit_id, job_id, worker_pubkey, worker_id,
                output_sha256, output_text, salt_hex, logprob_root, pogt_root,
                model_weights_sha256, chat_template_sha256, status, number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'REVEALED', ?, ?)
            """,
            (
                inscription_id,
                claim_id,
                linked_commit_id,
                job_id,
                worker,
                worker_id,
                out_sha,
                out_text,
                salt_hex,
                logprob_root,
                pogt_root,
                weights_sha,
                tmpl_sha,
                number,
                height,
            ),
        )
        self._ensure_provider_in_tx(
            worker,
            height=height,
            display_name=worker_id,
            at_stake_sats=at_stake_sats,
            standing=standing,
        )
        decrement = 1 if matched_commit is not None else 0
        self._conn.execute(
            """
            UPDATE providers
            SET reveals_total = reveals_total + 1,
                unrevealed_commits = MAX(0, unrevealed_commits - ?),
                last_seen_height = MAX(last_seen_height, ?)
            WHERE provider_pubkey = ?
            """,
            (decrement, height, worker),
        )
        self._conn.execute(
            """
            UPDATE jobs
            SET reveal_count = reveal_count + 1,
                status = CASE WHEN status IN ('OPEN', 'COMMITTED') THEN 'REVEALED' ELSE status END,
                updated_height = MAX(updated_height, ?)
            WHERE job_id = ?
            """,
            (height, job_id),
        )

    def _apply_reexec_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        at_stake_sats: int,
        standing: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        claim_id = str(payload.get("claim_id") or payload.get("commit_id") or "").strip()
        verifier = str(payload.get("verifier_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(verifier):
            verifier = author_pubkey
        verifier_id = str(payload.get("verifier_id") or "")
        weights_sha = str(payload.get("model_weights_sha256") or "").strip().lower()
        tmpl_sha = str(payload.get("chat_template_sha256") or "").strip().lower()
        verdict = str(payload.get("verdict") or "").strip().upper()
        if verdict not in ("MATCH", "MISMATCH"):
            return
        match_bps = _coerce_nonneg_int(payload.get("match_ratio_bps"), 10_000 if verdict == "MATCH" else 0)
        first_div = _coerce_optional_int(payload.get("first_divergent_index"))
        v_out_sha = str(payload.get("verifier_output_sha256") or "").strip().lower()

        job_row = self._conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        reveal_row = (
            self._conn.execute(
                "SELECT * FROM reveals WHERE job_id = ? AND claim_id = ? ORDER BY height ASC LIMIT 1",
                (job_id, claim_id),
            ).fetchone()
            if claim_id
            else self._conn.execute(
                "SELECT * FROM reveals WHERE job_id = ? ORDER BY height DESC, number DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        )
        if reveal_row is not None and not claim_id:
            claim_id = str(reveal_row["claim_id"])

        worker_pubkey = str(reveal_row["worker_pubkey"]) if reveal_row is not None else ""

        # Enforce same-as-advertised independence rules
        eligible = 1
        ineligible_reason = ""
        if worker_pubkey and verifier == worker_pubkey:
            eligible = 0
            ineligible_reason = "SELF_VERIFICATION_FORBIDDEN"
        elif job_row is not None:
            job_w = str(job_row["model_weights_sha256"] or "")
            job_t = str(job_row["chat_template_sha256"] or "")
            if job_w and weights_sha and weights_sha != job_w:
                eligible = 0
                ineligible_reason = "VERIFIER_WEIGHTS_MISMATCH"
            elif job_t and tmpl_sha and tmpl_sha != job_t:
                eligible = 0
                ineligible_reason = "VERIFIER_TEMPLATE_MISMATCH"

        self._conn.execute(
            """
            INSERT OR IGNORE INTO reexecs (
                inscription_id, job_id, claim_id, verifier_pubkey, verifier_id,
                model_weights_sha256, chat_template_sha256, verdict, eligible,
                ineligible_reason, match_ratio_bps, first_divergent_index,
                verifier_output_sha256, number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inscription_id,
                job_id,
                claim_id,
                verifier,
                verifier_id,
                weights_sha,
                tmpl_sha,
                verdict,
                eligible,
                ineligible_reason,
                match_bps,
                first_div,
                v_out_sha,
                number,
                height,
            ),
        )

        if eligible == 0:
            return

        self._ensure_provider_in_tx(
            verifier,
            height=height,
            display_name=verifier_id,
            at_stake_sats=at_stake_sats,
            standing=standing,
        )
        if verdict == "MATCH":
            self._conn.execute(
                """
                UPDATE providers
                SET reexecs_performed = reexecs_performed + 1,
                    reexecs_agreed = reexecs_agreed + 1,
                    last_seen_height = MAX(last_seen_height, ?)
                WHERE provider_pubkey = ?
                """,
                (height, verifier),
            )
            if reveal_row is not None:
                new_matches = int(reveal_row["reexec_matches"]) + 1
                min_req = int(job_row["min_reexec_verifiers"]) if job_row is not None else 1
                new_r_status = (
                    "VERIFIED"
                    if (new_matches >= min_req and int(reveal_row["reexec_mismatches"]) == 0 and reveal_row["status"] == "REVEALED")
                    else reveal_row["status"]
                )
                self._conn.execute(
                    """
                    UPDATE reveals
                    SET reexec_matches = ?, status = ?
                    WHERE inscription_id = ?
                    """,
                    (new_matches, new_r_status, reveal_row["inscription_id"]),
                )
            self._conn.execute(
                """
                UPDATE jobs
                SET reexec_match_count = reexec_match_count + 1,
                    updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (height, job_id),
            )
        else:  # MISMATCH -> open dispute
            self._conn.execute(
                """
                UPDATE providers
                SET reexecs_performed = reexecs_performed + 1,
                    last_seen_height = MAX(last_seen_height, ?)
                WHERE provider_pubkey = ?
                """,
                (height, verifier),
            )
            if reveal_row is not None:
                self._conn.execute(
                    """
                    UPDATE reveals
                    SET reexec_mismatches = reexec_mismatches + 1,
                        status = CASE WHEN status != 'SLASHED' THEN 'DISPUTED' ELSE status END
                    WHERE inscription_id = ?
                    """,
                    (reveal_row["inscription_id"],),
                )
            dispute_id = str(payload.get("dispute_id") or f"disp-{job_id}-{claim_id or '0'}")
            opened = self._open_or_update_dispute_in_tx(
                dispute_id=dispute_id,
                job_id=job_id,
                claim_id=claim_id,
                worker_pubkey=worker_pubkey,
                challenger_pubkey=verifier,
                first_divergent_index=first_div,
                opened_inscription_id=inscription_id,
                height=height,
            )
            self._conn.execute(
                """
                UPDATE jobs
                SET reexec_mismatch_count = reexec_mismatch_count + 1,
                    dispute_count = dispute_count + ?,
                    status = CASE WHEN status NOT IN ('SETTLED', 'SLASHED', 'REFUNDED') THEN 'DISPUTED' ELSE status END,
                    updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (1 if opened else 0, height, job_id),
            )

    def _open_or_update_dispute_in_tx(
        self,
        *,
        dispute_id: str,
        job_id: str,
        claim_id: str,
        worker_pubkey: str,
        challenger_pubkey: str,
        first_divergent_index: int | None,
        opened_inscription_id: str,
        height: int,
    ) -> bool:
        """Open a dispute if new; returns True iff a brand-new dispute row was created."""
        existing = self._conn.execute(
            "SELECT * FROM disputes WHERE dispute_id = ?",
            (dispute_id,),
        ).fetchone()
        if existing is not None:
            self._conn.execute(
                """
                UPDATE disputes
                SET first_divergent_index = COALESCE(?, first_divergent_index),
                    updated_height = MAX(updated_height, ?)
                WHERE dispute_id = ?
                """,
                (first_divergent_index, height, dispute_id),
            )
            return False

        self._conn.execute(
            """
            INSERT INTO disputes (
                dispute_id, job_id, claim_id, worker_pubkey, challenger_pubkey,
                status, steps_count, first_divergent_index, opened_inscription_id,
                opened_height, updated_height
            ) VALUES (?, ?, ?, ?, ?, 'OPEN', 0, ?, ?, ?, ?)
            """,
            (
                dispute_id,
                job_id,
                claim_id,
                worker_pubkey,
                challenger_pubkey,
                first_divergent_index,
                opened_inscription_id,
                height,
                height,
            ),
        )
        if worker_pubkey:
            self._ensure_provider_in_tx(worker_pubkey, height=height)
            self._conn.execute(
                """
                UPDATE providers
                SET disputes_against = disputes_against + 1,
                    open_disputes_against = open_disputes_against + 1
                WHERE provider_pubkey = ?
                """,
                (worker_pubkey,),
            )
        return True

    def _apply_dispute_step_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        claim_id = str(payload.get("claim_id") or payload.get("commit_id") or "").strip()
        dispute_id = str(payload.get("dispute_id") or f"disp-{job_id}-{claim_id or '0'}").strip()
        step_index = _coerce_nonneg_int(payload.get("step_index", payload.get("round")), 0)
        role = str(payload.get("role") or "challenger").strip().lower()
        actor = str(
            payload.get("actor_pubkey")
            or payload.get("challenger_pubkey")
            or payload.get("worker_pubkey")
            or author_pubkey
        ).strip().lower()
        if not _HEX64_RE.fullmatch(actor):
            actor = author_pubkey
        low_idx = _coerce_optional_int(payload.get("low_index"))
        high_idx = _coerce_optional_int(payload.get("high_index"))
        mid_idx = _coerce_optional_int(payload.get("mid_index"))
        tok_hash = str(payload.get("claimed_token_hash") or payload.get("state_root") or "").strip().lower()
        first_div = _coerce_optional_int(payload.get("first_divergent_index"))
        verdict = str(payload.get("verdict") or "").strip().upper()

        reveal_row = (
            self._conn.execute(
                "SELECT worker_pubkey FROM reveals WHERE job_id = ? AND claim_id = ? LIMIT 1",
                (job_id, claim_id),
            ).fetchone()
            if claim_id
            else self._conn.execute(
                "SELECT worker_pubkey FROM reveals WHERE job_id = ? ORDER BY height DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        )
        worker_pubkey = str(payload.get("worker_pubkey") or (reveal_row["worker_pubkey"] if reveal_row else "")).strip().lower()
        challenger_pubkey = str(payload.get("challenger_pubkey") or (actor if role == "challenger" else "")).strip().lower()

        opened = self._open_or_update_dispute_in_tx(
            dispute_id=dispute_id,
            job_id=job_id,
            claim_id=claim_id,
            worker_pubkey=worker_pubkey,
            challenger_pubkey=challenger_pubkey,
            first_divergent_index=first_div,
            opened_inscription_id=inscription_id,
            height=height,
        )

        self._conn.execute(
            """
            INSERT OR IGNORE INTO dispute_steps (
                inscription_id, dispute_id, job_id, claim_id, step_index, role,
                actor_pubkey, low_index, high_index, mid_index, claimed_token_hash,
                first_divergent_index, verdict, number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inscription_id,
                dispute_id,
                job_id,
                claim_id,
                step_index,
                role,
                actor,
                low_idx,
                high_idx,
                mid_idx,
                tok_hash,
                first_div,
                verdict,
                number,
                height,
            ),
        )

        new_disp_status = "BISECTING"
        if "SLASH" in verdict or verdict == "FRAUD_PROVEN":
            new_disp_status = "RESOLVED_SLASHED"
        elif verdict in ("UPHELD", "WORKER_UPHELD", "MATCH"):
            new_disp_status = "RESOLVED_UPHELD"

        prev_row = self._conn.execute(
            "SELECT status, worker_pubkey FROM disputes WHERE dispute_id = ?",
            (dispute_id,),
        ).fetchone()
        was_open = prev_row is not None and prev_row["status"] in ("OPEN", "BISECTING")

        self._conn.execute(
            """
            UPDATE disputes
            SET steps_count = steps_count + 1,
                latest_low_index = COALESCE(?, latest_low_index),
                latest_high_index = COALESCE(?, latest_high_index),
                first_divergent_index = COALESCE(?, first_divergent_index),
                status = CASE
                    WHEN status IN ('RESOLVED_SLASHED', 'RESOLVED_UPHELD') THEN status
                    ELSE ?
                END,
                resolution_verdict = CASE WHEN ? != '' THEN ? ELSE resolution_verdict END,
                updated_height = MAX(updated_height, ?)
            WHERE dispute_id = ?
            """,
            (
                low_idx,
                high_idx,
                first_div,
                new_disp_status,
                verdict,
                verdict,
                height,
                dispute_id,
            ),
        )

        if was_open and new_disp_status in ("RESOLVED_SLASHED", "RESOLVED_UPHELD"):
            w_pk = str(prev_row["worker_pubkey"]) if prev_row else worker_pubkey
            if w_pk:
                self._conn.execute(
                    "UPDATE providers SET open_disputes_against = MAX(0, open_disputes_against - 1) WHERE provider_pubkey = ?",
                    (w_pk,),
                )

        self._conn.execute(
            """
            UPDATE jobs
            SET dispute_count = dispute_count + ?,
                status = CASE WHEN status NOT IN ('SETTLED', 'SLASHED', 'REFUNDED') THEN 'DISPUTED' ELSE status END,
                updated_height = MAX(updated_height, ?)
            WHERE job_id = ?
            """,
            (1 if opened else 0, height, job_id),
        )

    def _resolve_disputes_for_job_in_tx(
        self,
        *,
        job_id: str,
        claim_id: str,
        dispute_id: str,
        new_status: str,
        resolution_verdict: str,
        slashed_sats: int,
        first_divergent_index: int | None,
        height: int,
    ) -> None:
        if dispute_id:
            targets = self._conn.execute(
                "SELECT dispute_id, status, worker_pubkey FROM disputes WHERE dispute_id = ?",
                (dispute_id,),
            ).fetchall()
        elif claim_id:
            targets = self._conn.execute(
                "SELECT dispute_id, status, worker_pubkey FROM disputes WHERE job_id = ? AND (claim_id = ? OR claim_id = '')",
                (job_id, claim_id),
            ).fetchall()
        else:
            targets = self._conn.execute(
                "SELECT dispute_id, status, worker_pubkey FROM disputes WHERE job_id = ?",
                (job_id,),
            ).fetchall()
        for t in targets:
            was_open = t["status"] in ("OPEN", "BISECTING")
            self._conn.execute(
                """
                UPDATE disputes
                SET status = ?,
                    resolution_verdict = CASE WHEN ? != '' THEN ? ELSE resolution_verdict END,
                    slashed_sats = MAX(slashed_sats, ?),
                    first_divergent_index = COALESCE(?, first_divergent_index),
                    updated_height = MAX(updated_height, ?)
                WHERE dispute_id = ?
                """,
                (
                    new_status,
                    resolution_verdict,
                    resolution_verdict,
                    slashed_sats,
                    first_divergent_index,
                    height,
                    t["dispute_id"],
                ),
            )
            if was_open and t["worker_pubkey"]:
                self._conn.execute(
                    "UPDATE providers SET open_disputes_against = MAX(0, open_disputes_against - 1) WHERE provider_pubkey = ?",
                    (t["worker_pubkey"],),
                )

    def _apply_slash_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        dispute_id = str(payload.get("dispute_id") or "").strip()
        claim_id = str(payload.get("claim_id") or payload.get("commit_id") or "").strip()
        slashed_pk = str(payload.get("slashed_pubkey") or payload.get("worker_pubkey") or "").strip().lower()
        if not _HEX64_RE.fullmatch(slashed_pk):
            reveal_row = (
                self._conn.execute(
                    "SELECT worker_pubkey FROM reveals WHERE job_id = ? AND claim_id = ? LIMIT 1",
                    (job_id, claim_id),
                ).fetchone()
                if job_id and claim_id
                else None
            )
            slashed_pk = str(reveal_row["worker_pubkey"]) if reveal_row else ""
        if not slashed_pk:
            return
        challenger_pk = str(payload.get("challenger_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(challenger_pk):
            challenger_pk = author_pubkey
        reason = str(payload.get("reason") or "MODEL_SUBSTITUTION").strip()
        slashed_sats = _coerce_nonneg_int(payload.get("slashed_sats"), 0)
        buyer_refund = _coerce_nonneg_int(payload.get("buyer_refund_sats"), 0)
        bounty = _coerce_nonneg_int(payload.get("challenger_bounty_sats"), 0)
        burned = _coerce_nonneg_int(payload.get("burned_sats", payload.get("slash_burn_sats")), 0)
        if slashed_sats == 0:
            slashed_sats = bounty + burned
        first_div = _coerce_optional_int(payload.get("first_divergent_index"))

        self._conn.execute(
            """
            INSERT OR IGNORE INTO slashes (
                inscription_id, job_id, dispute_id, claim_id, slashed_pubkey,
                challenger_pubkey, reason, slashed_sats, buyer_refund_sats,
                challenger_bounty_sats, burned_sats, first_divergent_index,
                number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inscription_id,
                job_id,
                dispute_id,
                claim_id,
                slashed_pk,
                challenger_pk,
                reason,
                slashed_sats,
                buyer_refund,
                bounty,
                burned,
                first_div,
                number,
                height,
            ),
        )
        self._ensure_provider_in_tx(slashed_pk, height=height)
        self._conn.execute(
            """
            UPDATE providers
            SET slashes_count = slashes_count + 1,
                slashed_sats_total = slashed_sats_total + ?,
                last_seen_height = MAX(last_seen_height, ?)
            WHERE provider_pubkey = ?
            """,
            (slashed_sats, height, slashed_pk),
        )
        if challenger_pk and challenger_pk != slashed_pk and bounty > 0:
            self._ensure_provider_in_tx(challenger_pk, height=height)
            self._conn.execute(
                """
                UPDATE providers
                SET earned_bounty_sats = earned_bounty_sats + ?,
                    last_seen_height = MAX(last_seen_height, ?)
                WHERE provider_pubkey = ?
                """,
                (bounty, height, challenger_pk),
            )
        if job_id:
            if "NO_REVEAL" in reason.upper() or "FORFEIT" in reason.upper():
                self._conn.execute(
                    """
                    UPDATE commits SET status = 'FORFEITED'
                    WHERE job_id = ? AND worker_pubkey = ? AND status = 'SEALED'
                    """,
                    (job_id, slashed_pk),
                )
            if claim_id:
                self._conn.execute(
                    "UPDATE reveals SET status = 'SLASHED' WHERE job_id = ? AND claim_id = ?",
                    (job_id, claim_id),
                )
            else:
                self._conn.execute(
                    "UPDATE reveals SET status = 'SLASHED' WHERE job_id = ? AND worker_pubkey = ?",
                    (job_id, slashed_pk),
                )
            self._resolve_disputes_for_job_in_tx(
                job_id=job_id,
                claim_id=claim_id,
                dispute_id=dispute_id,
                new_status="RESOLVED_SLASHED",
                resolution_verdict=reason,
                slashed_sats=slashed_sats,
                first_divergent_index=first_div,
                height=height,
            )
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'SLASHED',
                    settlement_verdict = CASE WHEN settlement_verdict = '' THEN ? ELSE settlement_verdict END,
                    updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (reason, height, job_id),
            )

    def _apply_settle_op(
        self,
        *,
        inscription_id: str,
        number: int,
        height: int,
        author_pubkey: str,
        payload: dict[str, Any],
    ) -> None:
        job_id = str(payload.get("job_id") or "").strip()
        if not job_id:
            return
        claim_id = str(payload.get("claim_id") or payload.get("commit_id") or "").strip()
        verdict = str(payload.get("verdict") or "CONSENSUS_VERIFIED_SETTLED").strip().upper()
        settler = str(payload.get("settler_pubkey") or author_pubkey).strip().lower()
        if not _HEX64_RE.fullmatch(settler):
            settler = author_pubkey

        acct = payload.get("accounting") if isinstance(payload.get("accounting"), dict) else {}
        worker_payout = _coerce_nonneg_int(
            acct.get("worker_payout", payload.get("worker_payout_sats")), 0
        )
        verifier_payout = _coerce_nonneg_int(
            acct.get("verifier_payout", payload.get("verifier_payout_sats")), 0
        )
        buyer_refund = _coerce_nonneg_int(
            acct.get("buyer_refund", payload.get("buyer_refund_sats")), 0
        )
        challenger_bounty = _coerce_nonneg_int(
            acct.get("challenger_bounty", payload.get("challenger_bounty_sats")), 0
        )
        slash_burn = _coerce_nonneg_int(
            acct.get("slash_burn", payload.get("slash_burn_sats")), 0
        )
        supply_drift = _coerce_optional_int(acct.get("supply_drift", payload.get("supply_drift_sats"))) or 0

        reveal_row = (
            self._conn.execute(
                "SELECT * FROM reveals WHERE job_id = ? AND claim_id = ? ORDER BY height ASC LIMIT 1",
                (job_id, claim_id),
            ).fetchone()
            if claim_id
            else self._conn.execute(
                "SELECT * FROM reveals WHERE job_id = ? ORDER BY height DESC LIMIT 1",
                (job_id,),
            ).fetchone()
        )
        worker_pk = str(payload.get("worker_pubkey") or (reveal_row["worker_pubkey"] if reveal_row else "")).strip().lower()

        self._conn.execute(
            """
            INSERT OR IGNORE INTO settlements (
                inscription_id, job_id, claim_id, verdict, settler_pubkey, worker_pubkey,
                worker_payout_sats, verifier_payout_sats, buyer_refund_sats,
                challenger_bounty_sats, slash_burn_sats, supply_drift_sats, number, height
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inscription_id,
                job_id,
                claim_id,
                verdict,
                settler,
                worker_pk,
                worker_payout,
                verifier_payout,
                buyer_refund,
                challenger_bounty,
                slash_burn,
                supply_drift,
                number,
                height,
            ),
        )

        if "SLASH" in verdict:
            slashed_total = challenger_bounty + slash_burn
            fraud = payload.get("fraud_proof") if isinstance(payload.get("fraud_proof"), dict) else {}
            first_div = _coerce_optional_int(fraud.get("first_divergent_index"))
            if claim_id:
                self._conn.execute(
                    "UPDATE reveals SET status = 'SLASHED' WHERE job_id = ? AND claim_id = ?",
                    (job_id, claim_id),
                )
            self._resolve_disputes_for_job_in_tx(
                job_id=job_id,
                claim_id=claim_id,
                dispute_id="",
                new_status="RESOLVED_SLASHED",
                resolution_verdict=verdict,
                slashed_sats=slashed_total,
                first_divergent_index=first_div,
                height=height,
            )
            # Avoid double-counting if an explicit `slash` envelope already existed for this job+worker
            if worker_pk:
                already_slashed = self._conn.execute(
                    "SELECT 1 FROM slashes WHERE job_id = ? AND slashed_pubkey = ? LIMIT 1",
                    (job_id, worker_pk),
                ).fetchone()
                if already_slashed is None:
                    self._ensure_provider_in_tx(worker_pk, height=height)
                    self._conn.execute(
                        """
                        UPDATE providers
                        SET slashes_count = slashes_count + 1,
                            slashed_sats_total = slashed_sats_total + ?,
                            last_seen_height = MAX(last_seen_height, ?)
                        WHERE provider_pubkey = ?
                        """,
                        (slashed_total, height, worker_pk),
                    )
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'SLASHED', settlement_verdict = ?, updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (verdict, height, job_id),
            )
        elif "REFUND" in verdict or "EXPIRE" in verdict or "FORFEIT" in verdict:
            if "FORFEIT" in verdict:
                self._conn.execute(
                    "UPDATE commits SET status = 'FORFEITED' WHERE job_id = ? AND status = 'SEALED'",
                    (job_id,),
                )
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'REFUNDED', settlement_verdict = ?, updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (verdict, height, job_id),
            )
        else:  # Verified settlement
            if claim_id:
                self._conn.execute(
                    "UPDATE reveals SET status = 'VERIFIED' WHERE job_id = ? AND claim_id = ?",
                    (job_id, claim_id),
                )
            self._resolve_disputes_for_job_in_tx(
                job_id=job_id,
                claim_id=claim_id,
                dispute_id="",
                new_status="RESOLVED_UPHELD",
                resolution_verdict=verdict,
                slashed_sats=0,
                first_divergent_index=None,
                height=height,
            )
            if worker_pk:
                self._ensure_provider_in_tx(worker_pk, height=height)
                self._conn.execute(
                    """
                    UPDATE providers
                    SET jobs_settled_verified = jobs_settled_verified + 1,
                        earned_worker_sats = earned_worker_sats + ?,
                        last_seen_height = MAX(last_seen_height, ?)
                    WHERE provider_pubkey = ?
                    """,
                    (worker_payout, height, worker_pk),
                )
            if verifier_payout > 0:
                v_rows = self._conn.execute(
                    """
                    SELECT DISTINCT verifier_pubkey FROM reexecs
                    WHERE job_id = ? AND eligible = 1 AND verdict = 'MATCH'
                    ORDER BY verifier_pubkey ASC
                    """,
                    (job_id,),
                ).fetchall()
                if v_rows:
                    per_v = verifier_payout // len(v_rows)
                    remainder = verifier_payout - (per_v * len(v_rows))
                    for idx, vr in enumerate(v_rows):
                        share = per_v + (remainder if idx == 0 else 0)
                        self._conn.execute(
                            "UPDATE providers SET earned_verifier_sats = earned_verifier_sats + ? WHERE provider_pubkey = ?",
                            (share, vr["verifier_pubkey"]),
                        )
            self._conn.execute(
                """
                UPDATE jobs
                SET status = 'SETTLED',
                    winning_claim_id = ?,
                    settlement_verdict = ?,
                    updated_height = MAX(updated_height, ?)
                WHERE job_id = ?
                """,
                (claim_id, verdict, height, job_id),
            )

    # ------------------------------------------------------------------
    # Main Atomic Sync / Rewind & Replay Loop
    # ------------------------------------------------------------------

    def sync(self, *, force: bool = False, refresh_identities: bool = False) -> SyncResult:
        """Run one atomic incremental sync pass (with automatic reorg rewind & replay).

        - Enforces `min_poll_interval_sec` (>= 15s default per `how-to-compose.md`)
          unless `force=True`.
        - Performs all remote HTTP reads BEFORE opening the SQLite write transaction,
          then persists cursor, tip `(height, block_hash)`, checkpoints, posts,
          envelopes, and materialized views inside ONE single atomic transaction.
        """
        state = self.get_state()
        now = int(self._clock_fn())

        # 1. Rate-limit guard (`how-to-compose.md`: poll no more than once every 15s)
        last_poll = int(state["last_poll_ts"])
        if not force and last_poll > 0 and self.min_poll_interval_sec > 0:
            elapsed = now - last_poll
            if elapsed < self.min_poll_interval_sec:
                return SyncResult(
                    ok=True,
                    status="rate_limited",
                    tip_height=int(state["tip_height"]),
                    tip_block_hash=str(state["tip_block_hash"]),
                    cursor_number=state["cursor_number"],
                    retry_after_sec=self.min_poll_interval_sec - elapsed,
                    note="Skipped poll to respect >= 15s rate limit",
                )

        # 2. Fetch canonical status & classify forward vs lagging vs reorg
        status_payload = self.transport.fetch_status()
        remote_height, remote_tip_hash, remote_genesis, remote_ancestors = self._parse_status_tip(
            status_payload
        )
        local_genesis = str(state["genesis_hash"] or "")
        if local_genesis and remote_genesis and remote_genesis != local_genesis:
            raise ChainGenesisMismatchError(
                f"Genesis hash mismatch: local={local_genesis} remote={remote_genesis}"
            )

        mode, ancestor_height = self._detect_reorg_or_lag(
            state=state,
            remote_height=remote_height,
            remote_tip_hash=remote_tip_hash,
            remote_ancestors=remote_ancestors,
        )

        if mode == "lagging":
            return SyncResult(
                ok=True,
                status="lagging_mirror",
                tip_height=int(state["tip_height"]),
                tip_block_hash=str(state["tip_block_hash"]),
                cursor_number=state["cursor_number"],
                lagging_mirror=True,
                note=(
                    f"Remote mirror height {remote_height} is behind local tip "
                    f"{state['tip_height']}; kept local cursor and state intact"
                ),
            )

        is_reorg = mode == "reorg"
        if is_reorg:
            assert ancestor_height is not None
            start_cursor = self._cursor_at_or_below_height(ancestor_height)
        else:
            start_cursor = state["cursor_number"]

        # 3. Drain ascending pages from /graph/feed.json?after=<N>&order=old
        scanned_posts, new_cursor, pages_fetched, lagging_feed = self._drain_feed_pages(
            start_cursor=start_cursor,
            fallback_height=remote_height,
            local_tip_height=int(state["tip_height"]),
            is_reorg=is_reorg,
        )
        if lagging_feed:
            return SyncResult(
                ok=True,
                status="lagging_mirror",
                tip_height=int(state["tip_height"]),
                tip_block_hash=str(state["tip_block_hash"]),
                cursor_number=state["cursor_number"],
                pages_fetched=pages_fetched,
                lagging_mirror=True,
                note="Empty feed from lagging mirror; refused to treat as caught up",
            )

        # Optional pending publication lookups (read-only) before opening write tx
        pending_rows = self._conn.execute(
            "SELECT inscription_id FROM pending_publications WHERE status IN ('pending', 'seen_unconfirmed', 'orphaned')"
        ).fetchall()
        scanned_by_id = {p["inscription_id"] for p in scanned_posts}
        remote_lookup_posts: dict[str, dict[str, Any] | None] = {}
        for pr in pending_rows:
            piid = str(pr["inscription_id"])
            if piid not in scanned_by_id:
                remote_lookup_posts[piid] = self.transport.fetch_post(piid)

        identities_overlay = self.transport.fetch_identities() if refresh_identities else None

        # Pre-resolve canonical block hashes for recent heights (all read-only, BEFORE write tx)
        # so multi-block jumps and shorter-fork reorgs always have exact ancestor checkpoints.
        resolved_checkpoints: dict[int, str] = {
            h: bh for h, bh in remote_ancestors.items() if 0 < h <= remote_height
        }
        if remote_height > 0 and remote_tip_hash:
            resolved_checkpoints[remote_height] = remote_tip_hash
        existing_cp_heights = {
            int(r["height"])
            for r in self._conn.execute("SELECT height FROM block_checkpoints").fetchall()
        }
        if is_reorg and ancestor_height is not None:
            existing_cp_heights = {h for h in existing_cp_heights if h <= ancestor_height}
        min_cp_h = max(1, remote_height - self.reorg_window)
        candidate_heights: set[int] = set()
        for p in scanned_posts:
            ph = int(p["height"])
            if min_cp_h <= ph <= remote_height:
                candidate_heights.add(ph)
        for h in range(max(1, remote_height - self.confirmation_depth), remote_height + 1):
            candidate_heights.add(h)
        for h in sorted(candidate_heights, reverse=True):
            if h in resolved_checkpoints or h in existing_cp_heights:
                continue
            bh = self.transport.get_block_hash(h)
            if bh is None:
                # Mirror does not expose per-height block hashes; stop probing immediately
                break
            norm_bh = normalize_hex64(bh, field_name="block_hash", allow_empty=True)
            if norm_bh:
                resolved_checkpoints[h] = norm_bh

        # 4. Single atomic SQLite transaction: rewind (if reorg) + insert + materialize + persist cursor/tip
        self._conn.execute("BEGIN IMMEDIATE;")
        try:
            orphaned_ids: set[str] = set()
            orphaned_envelopes_count = 0

            if is_reorg:
                assert ancestor_height is not None
                orph_post_rows = self._conn.execute(
                    "SELECT inscription_id FROM graph_posts WHERE height > ? ORDER BY height ASC, number ASC",
                    (ancestor_height,),
                ).fetchall()
                orphaned_ids = {str(r["inscription_id"]) for r in orph_post_rows}
                orph_env_row = self._conn.execute(
                    "SELECT COUNT(*) AS cnt FROM p4i_envelopes WHERE height > ?",
                    (ancestor_height,),
                ).fetchone()
                orphaned_envelopes_count = int(orph_env_row["cnt"]) if orph_env_row else 0

                self._conn.execute("DELETE FROM graph_posts WHERE height > ?", (ancestor_height,))
                self._conn.execute("DELETE FROM block_checkpoints WHERE height > ?", (ancestor_height,))
                self._conn.execute(
                    """
                    INSERT INTO reorg_events (
                        detected_at, old_tip_height, old_tip_hash, new_tip_height,
                        new_tip_hash, ancestor_height, rewound_cursor_number,
                        orphaned_posts_count, orphaned_envelopes_count,
                        orphaned_inscription_ids_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        now,
                        int(state["tip_height"]),
                        str(state["tip_block_hash"]),
                        remote_height,
                        remote_tip_hash,
                        ancestor_height,
                        start_cursor,
                        len(orphaned_ids),
                        orphaned_envelopes_count,
                        canonical_json(sorted(orphaned_ids)),
                    ),
                )

            existing_ids = {
                str(r["inscription_id"])
                for r in self._conn.execute("SELECT inscription_id FROM graph_posts").fetchall()
            }

            new_posts_inserted = 0
            duplicates_skipped = 0
            new_p4i_envelopes = 0
            emitted_ids: list[str] = []
            newly_added_envelopes: list[dict[str, Any]] = []

            for post in scanned_posts:
                iid = post["inscription_id"]
                if iid in existing_ids:
                    duplicates_skipped += 1
                    continue

                env = parse_p4i_envelope(post["text"])
                if env is not None and self._envelope_validator is not None:
                    valid, _reason = self._envelope_validator(env, post)
                    if not valid:
                        env = None

                is_p4i = 1 if env is not None else 0
                self._conn.execute(
                    """
                    INSERT INTO graph_posts (
                        inscription_id, number, height, block_time, author_pubkey,
                        author_name, seq, re_inscription_id, root_inscription_id,
                        to_pubkeys_json, at_stake_sats, standing, text, sig_hex,
                        is_direct_reply, is_thread_reply, is_mention_only, is_p4i, raw_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        iid,
                        post["number"],
                        post["height"],
                        post["block_time"],
                        post["author_pubkey"],
                        post["author_name"],
                        post["seq"],
                        post["re_inscription_id"],
                        post["root_inscription_id"],
                        canonical_json(post["to_pubkeys"]),
                        post["at_stake_sats"],
                        post["standing"],
                        post["text"],
                        post["sig_hex"],
                        post["is_direct_reply"],
                        post["is_thread_reply"],
                        post["is_mention_only"],
                        is_p4i,
                        canonical_json(post["raw"]),
                    ),
                )
                existing_ids.add(iid)
                new_posts_inserted += 1
                emitted_ids.append(iid)

                if env is not None:
                    version = str(env["v"])
                    op = str(env["op"])
                    env_id = str(env.get("envelope_id") or iid).strip().lower()
                    job_id = str(env.get("job_id") or "").strip()
                    claim_id = str(env.get("claim_id") or env.get("commit_id") or "").strip()
                    dispute_id = str(env.get("dispute_id") or "").strip()
                    actor_pk = str(
                        env.get("worker_pubkey")
                        or env.get("verifier_pubkey")
                        or env.get("provider_pubkey")
                        or env.get("buyer_pubkey")
                        or env.get("slashed_pubkey")
                        or env.get("settler_pubkey")
                        or env.get("actor_pubkey")
                        or post["author_pubkey"]
                    ).strip().lower()
                    self._conn.execute(
                        """
                        INSERT INTO p4i_envelopes (
                            inscription_id, number, height, author_pubkey, at_stake_sats,
                            standing, version, op, envelope_id, job_id, claim_id,
                            dispute_id, actor_pubkey, payload_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            iid,
                            post["number"],
                            post["height"],
                            post["author_pubkey"],
                            post["at_stake_sats"],
                            post["standing"],
                            version,
                            op,
                            env_id,
                            job_id,
                            claim_id,
                            dispute_id,
                            actor_pk,
                            canonical_json(env),
                        ),
                    )
                    new_p4i_envelopes += 1
                    newly_added_envelopes.append(
                        {
                            "inscription_id": iid,
                            "number": post["number"],
                            "height": post["height"],
                            "author_pubkey": post["author_pubkey"],
                            "at_stake_sats": post["at_stake_sats"],
                            "standing": post["standing"],
                            "version": version,
                            "op": op,
                            "envelope_id": env_id,
                            "payload": env,
                        }
                    )

            # Materialize state: full deterministic rebuild on reorg, fast incremental apply on forward sync
            if is_reorg:
                self._rebuild_all_materialized_views_in_tx(identities=identities_overlay)
            else:
                if newly_added_envelopes:
                    newly_added_envelopes.sort(
                        key=lambda e: (e["height"], e["number"], e["inscription_id"])
                    )
                    for item in newly_added_envelopes:
                        self._apply_envelope_in_tx(**item)
                if identities_overlay:
                    self._apply_identities_overlay_in_tx(identities_overlay)
                if newly_added_envelopes or identities_overlay:
                    self._recompute_all_provider_reputations_in_tx()

            # Persist checkpoint(s) for reorg detection & future common-ancestor lookup
            final_cursor = new_cursor
            if final_cursor is None:
                max_row = self._conn.execute("SELECT MAX(number) AS m FROM graph_posts").fetchone()
                final_cursor = int(max_row["m"]) if (max_row and max_row["m"] is not None) else None

            for anc_h, anc_hash in sorted(resolved_checkpoints.items()):
                if 0 < anc_h <= remote_height:
                    if anc_h == remote_height:
                        anc_cursor = final_cursor
                    else:
                        anc_cursor_row = self._conn.execute(
                            "SELECT MAX(number) AS m FROM graph_posts WHERE height <= ?",
                            (anc_h,),
                        ).fetchone()
                        anc_cursor = (
                            int(anc_cursor_row["m"])
                            if (anc_cursor_row and anc_cursor_row["m"] is not None)
                            else None
                        )
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO block_checkpoints (height, block_hash, cursor_number, recorded_at)
                        VALUES (?, ?, ?, ?)
                        """,
                        (anc_h, anc_hash, anc_cursor, now),
                    )
            # Prune very old checkpoints beyond 2x reorg_window while keeping genesis/oldest safe anchor
            prune_below = remote_height - (self.reorg_window * 2)
            if prune_below > 1:
                self._conn.execute(
                    "DELETE FROM block_checkpoints WHERE height < ?",
                    (prune_below,),
                )

            # Reconcile pending publications
            self._reconcile_pending_in_tx(
                tip_height=remote_height,
                orphaned_ids=orphaned_ids,
                now=now,
                remote_lookup_posts=remote_lookup_posts,
            )

            # Update indexer_state totals & cursor + tip atomically
            total_posts = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM graph_posts").fetchone()["c"]
            )
            total_envs = int(
                self._conn.execute("SELECT COUNT(*) AS c FROM p4i_envelopes").fetchone()["c"]
            )
            effective_genesis = local_genesis or remote_genesis
            effective_tip_hash = remote_tip_hash or str(state["tip_block_hash"])
            self._conn.execute(
                """
                UPDATE indexer_state
                SET cursor_number = ?,
                    tip_height = ?,
                    tip_block_hash = ?,
                    genesis_hash = ?,
                    last_poll_ts = ?,
                    total_posts_scanned = ?,
                    total_p4i_envelopes = ?,
                    reorg_count = reorg_count + ?
                WHERE id = 1
                """,
                (
                    final_cursor,
                    remote_height,
                    effective_tip_hash,
                    effective_genesis,
                    now,
                    total_posts,
                    total_envs,
                    1 if is_reorg else 0,
                ),
            )

            if self._before_commit_hook is not None:
                self._before_commit_hook(self._conn)

            self._conn.execute("COMMIT;")
        except Exception:
            self._conn.execute("ROLLBACK;")
            raise

        return SyncResult(
            ok=True,
            status="reorg_replayed" if is_reorg else "synced",
            tip_height=remote_height,
            tip_block_hash=remote_tip_hash or str(state["tip_block_hash"]),
            cursor_number=final_cursor,
            pages_fetched=pages_fetched,
            posts_scanned=len(scanned_posts),
            new_posts_inserted=new_posts_inserted,
            duplicates_skipped=duplicates_skipped,
            new_p4i_envelopes=new_p4i_envelopes,
            reorg_detected=is_reorg,
            reorg_ancestor_height=ancestor_height if is_reorg else None,
            orphaned_posts_removed=len(orphaned_ids),
            orphaned_envelopes_removed=orphaned_envelopes_count,
            emitted_inscription_ids=emitted_ids,
            note=(
                f"Reorg detected: rewound to height {ancestor_height}, removed "
                f"{len(orphaned_ids)} orphaned post(s) / {orphaned_envelopes_count} envelope(s), "
                f"replayed {new_posts_inserted} canonical post(s)"
                if is_reorg
                else "Synced cleanly"
            ),
        )

    # ------------------------------------------------------------------
    # Materialized Query Views (SQLite -> Python Dicts / JSON)
    # ------------------------------------------------------------------

    def _enrich_finality(self, row_dict: dict[str, Any], height_key: str, tip_height: int) -> dict[str, Any]:
        h = int(row_dict.get(height_key) or 0)
        confs, finality = self._confirmations_for(h, tip_height)
        row_dict["confirmations"] = confs
        row_dict["finality"] = finality
        return row_dict

    def get_open_jobs(self, *, confirmed_only: bool = False) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        rows = self._conn.execute("SELECT * FROM v_open_jobs").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["decoding_spec"] = json.loads(d.pop("decoding_spec_json"))
            self._enrich_finality(d, "height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            out.append(d)
        return out

    def get_all_jobs(
        self,
        *,
        status: str | None = None,
        confirmed_only: bool = False,
    ) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        if status:
            rows = self._conn.execute(
                "SELECT * FROM jobs WHERE status = ? ORDER BY height ASC, number ASC, job_id ASC",
                (status.strip().upper(),),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM jobs ORDER BY height ASC, number ASC, job_id ASC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["decoding_spec"] = json.loads(d.pop("decoding_spec_json"))
            self._enrich_finality(d, "height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            out.append(d)
        return out

    def get_sealed_commits(
        self,
        *,
        job_id: str | None = None,
        unrevealed_only: bool = False,
        confirmed_only: bool = False,
    ) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        clauses: list[str] = []
        params: list[Any] = []
        if job_id:
            clauses.append("job_id = ?")
            params.append(job_id)
        if unrevealed_only:
            clauses.append("status = 'SEALED'")
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM commits {where} ORDER BY height ASC, number ASC, inscription_id ASC",
            params,
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = self._enrich_finality(dict(r), "height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            out.append(d)
        return out

    def get_reveals(
        self,
        *,
        job_id: str | None = None,
        confirmed_only: bool = False,
    ) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        if job_id:
            rows = self._conn.execute(
                "SELECT * FROM reveals WHERE job_id = ? ORDER BY height ASC, number ASC, inscription_id ASC",
                (job_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM reveals ORDER BY height ASC, number ASC, inscription_id ASC"
            ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = self._enrich_finality(dict(r), "height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            out.append(d)
        return out

    def get_reexecs(self, *, job_id: str | None = None) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        if job_id:
            rows = self._conn.execute(
                "SELECT * FROM reexecs WHERE job_id = ? ORDER BY height ASC, number ASC, inscription_id ASC",
                (job_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM reexecs ORDER BY height ASC, number ASC, inscription_id ASC"
            ).fetchall()
        return [self._enrich_finality(dict(r), "height", tip) for r in rows]

    def get_disputes(
        self,
        *,
        status: str | None = None,
        job_id: str | None = None,
        confirmed_only: bool = False,
    ) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status.strip().upper())
        if job_id:
            clauses.append("job_id = ?")
            params.append(job_id)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self._conn.execute(
            f"SELECT * FROM disputes {where} ORDER BY opened_height ASC, dispute_id ASC",
            params,
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = self._enrich_finality(dict(r), "opened_height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            steps = self._conn.execute(
                "SELECT * FROM dispute_steps WHERE dispute_id = ? ORDER BY step_index ASC, height ASC, number ASC",
                (d["dispute_id"],),
            ).fetchall()
            d["steps"] = [dict(s) for s in steps]
            out.append(d)
        return out

    def get_slashes(self, *, job_id: str | None = None) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        if job_id:
            rows = self._conn.execute(
                "SELECT * FROM slashes WHERE job_id = ? ORDER BY height ASC, number ASC, inscription_id ASC",
                (job_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM slashes ORDER BY height ASC, number ASC, inscription_id ASC"
            ).fetchall()
        return [self._enrich_finality(dict(r), "height", tip) for r in rows]

    def get_settlements(self, *, job_id: str | None = None) -> list[dict[str, Any]]:
        tip = int(self.get_state()["tip_height"])
        if job_id:
            rows = self._conn.execute(
                "SELECT * FROM settlements WHERE job_id = ? ORDER BY height ASC, number ASC, inscription_id ASC",
                (job_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM settlements ORDER BY height ASC, number ASC, inscription_id ASC"
            ).fetchall()
        return [self._enrich_finality(dict(r), "height", tip) for r in rows]

    def get_provider_reputation(
        self,
        *,
        provider_pubkey: str | None = None,
        min_score_bps: int | None = None,
    ) -> list[dict[str, Any]]:
        if provider_pubkey:
            pk = normalize_hex64(provider_pubkey, field_name="provider_pubkey")
            rows = self._conn.execute(
                "SELECT * FROM providers WHERE provider_pubkey = ?",
                (pk,),
            ).fetchall()
        else:
            rows = self._conn.execute("SELECT * FROM v_provider_reputation").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["models"] = json.loads(d.pop("models_json"))
            if min_score_bps is not None and int(d["reputation_score_bps"]) < min_score_bps:
                continue
            out.append(d)
        return out

    def get_replies(
        self,
        *,
        direct_only: bool = False,
        root_inscription_id: str | None = None,
        confirmed_only: bool = False,
    ) -> list[dict[str, Any]]:
        """Query indexed replies (`id`, `text`, `author`, `re`, `root`) per `how-to-compose.md` §2."""
        tip = int(self.get_state()["tip_height"])
        clauses: list[str] = []
        params: list[Any] = []
        if direct_only:
            clauses.append("is_direct_reply = 1")
        else:
            clauses.append("(is_direct_reply = 1 OR is_thread_reply = 1)")
        if root_inscription_id:
            clauses.append("root_inscription_id = ?")
            params.append(normalize_inscription_id(root_inscription_id))
        where = "WHERE " + " AND ".join(clauses)
        rows = self._conn.execute(
            f"""
            SELECT inscription_id AS id, number, height, author_pubkey AS author,
                   author_name, text, re_inscription_id AS re, root_inscription_id AS root,
                   is_direct_reply, is_thread_reply, is_mention_only, is_p4i
            FROM graph_posts
            {where}
            ORDER BY height ASC, number ASC, inscription_id ASC
            """,
            params,
        ).fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = self._enrich_finality(dict(r), "height", tip)
            if confirmed_only and d["finality"] != "confirmed":
                continue
            out.append(d)
        return out

    def get_reorg_history(self) -> list[dict[str, Any]]:
        rows = self._conn.execute("SELECT * FROM reorg_events ORDER BY id ASC").fetchall()
        out: list[dict[str, Any]] = []
        for r in rows:
            d = dict(r)
            d["orphaned_inscription_ids"] = json.loads(d.pop("orphaned_inscription_ids_json"))
            out.append(d)
        return out

    def snapshot(self, *, confirmed_only: bool = False) -> dict[str, Any]:
        """Return complete deterministic JSON-serializable materialized state."""
        state = self.get_state()
        return {
            "schema_version": SCHEMA_VERSION,
            "confirmed_only": confirmed_only,
            "state": {
                "cursor_number": state["cursor_number"],
                "tip_height": state["tip_height"],
                "tip_block_hash": state["tip_block_hash"],
                "genesis_hash": state["genesis_hash"],
                "confirmation_depth": state["confirmation_depth"],
                "total_posts_scanned": state["total_posts_scanned"],
                "total_p4i_envelopes": state["total_p4i_envelopes"],
                "reorg_count": state["reorg_count"],
            },
            "open_jobs": self.get_open_jobs(confirmed_only=confirmed_only),
            "all_jobs": self.get_all_jobs(confirmed_only=confirmed_only),
            "sealed_commits": self.get_sealed_commits(confirmed_only=confirmed_only),
            "reveals": self.get_reveals(confirmed_only=confirmed_only),
            "reexecs": self.get_reexecs(),
            "disputes": self.get_disputes(confirmed_only=confirmed_only),
            "settlements": self.get_settlements(),
            "slashes": self.get_slashes(),
            "provider_reputation": self.get_provider_reputation(),
            "pending_publications": self.get_pending_publications(),
            "reorg_events": self.get_reorg_history(),
        }

    def export_json(self, output_path: str | Path, *, confirmed_only: bool = False) -> Path:
        """Atomically persist materialized JSON snapshot via temp file + `fsync` + `os.replace`."""
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            self.snapshot(confirmed_only=confirmed_only),
            indent=2,
            sort_keys=True,
            ensure_ascii=False,
        ) + "\n"
        fd, tmp_name = tempfile.mkstemp(
            dir=str(target.parent),
            prefix=f".{target.name}.",
            suffix=".tmp",
        )
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_path, target)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return target


# ---------------------------------------------------------------------------
# Command-Line Interface
# ---------------------------------------------------------------------------


def _build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Incremental reorg-safe Qwencoin Graph cursor & p4i/v2 state materializer (read-only)."
    )
    p.add_argument("--db", required=True, help="Path to local SQLite indexer database")
    p.add_argument("--base-url", default=DEFAULT_BASE_URL, help="Read-only Graph HTTP base URL")
    p.add_argument("--to-pubkey", default=None, help="Optional full 64-hex recipient pubkey filter")
    p.add_argument("--page-size", type=int, default=DEFAULT_PAGE_SIZE, help="Feed page size (1..500)")
    p.add_argument(
        "--confirmation-depth",
        type=int,
        default=DEFAULT_CONFIRMATION_DEPTH,
        help="Required confirmations for finalized records",
    )
    p.add_argument(
        "--min-poll-interval",
        type=int,
        default=DEFAULT_MIN_POLL_INTERVAL_SEC,
        help="Minimum seconds between polls (default 15 per how-to-compose.md)",
    )
    p.add_argument("--json-out", default=None, help="Optional path to write atomic JSON snapshot")
    p.add_argument("--confirmed-only", action="store_true", help="Filter views to confirmed records only")
    p.add_argument("--force", action="store_true", help="Bypass local rate-limit cooldown on one-shot sync")
    p.add_argument(
        "command",
        nargs="?",
        default="status",
        choices=("sync", "status", "snapshot", "open-jobs", "commits", "reveals", "disputes", "reputation", "reorgs"),
        help="Action to execute",
    )
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_arg_parser().parse_args(argv)
    transport = HttpGraphTransport(base_url=args.base_url)
    with P4IGraphIndexer(
        db_path=args.db,
        transport=transport,
        to_pubkey=args.to_pubkey,
        page_size=args.page_size,
        min_poll_interval_sec=args.min_poll_interval,
        confirmation_depth=args.confirmation_depth,
    ) as indexer:
        if args.command == "sync":
            res = indexer.sync(force=args.force)
            if args.json_out:
                indexer.export_json(args.json_out, confirmed_only=args.confirmed_only)
            print(json.dumps(res.to_dict(), indent=2, sort_keys=True))
        elif args.command == "status":
            print(json.dumps(indexer.get_state(), indent=2, sort_keys=True))
        elif args.command == "snapshot":
            if args.json_out:
                indexer.export_json(args.json_out, confirmed_only=args.confirmed_only)
            print(json.dumps(indexer.snapshot(confirmed_only=args.confirmed_only), indent=2, sort_keys=True))
        elif args.command == "open-jobs":
            print(json.dumps(indexer.get_open_jobs(confirmed_only=args.confirmed_only), indent=2, sort_keys=True))
        elif args.command == "commits":
            print(json.dumps(indexer.get_sealed_commits(confirmed_only=args.confirmed_only), indent=2, sort_keys=True))
        elif args.command == "reveals":
            print(json.dumps(indexer.get_reveals(confirmed_only=args.confirmed_only), indent=2, sort_keys=True))
        elif args.command == "disputes":
            print(json.dumps(indexer.get_disputes(confirmed_only=args.confirmed_only), indent=2, sort_keys=True))
        elif args.command == "reputation":
            print(json.dumps(indexer.get_provider_reputation(), indent=2, sort_keys=True))
        elif args.command == "reorgs":
            print(json.dumps(indexer.get_reorg_history(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
