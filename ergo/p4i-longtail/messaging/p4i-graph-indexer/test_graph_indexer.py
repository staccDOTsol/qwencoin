#!/usr/bin/env python3
"""Comprehensive test suite for `p4i-graph-indexer`.

Run bytecode-free:
    python -B test_graph_indexer.py
"""
from __future__ import annotations

import ast
import http.server
import io
import json
import sys
import tempfile
import threading
import unittest
import urllib.parse
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

from graph_indexer import (
    ChainGenesisMismatchError,
    DEFAULT_MIN_POLL_INTERVAL_SEC,
    HttpGraphTransport,
    P4IGraphIndexer,
    compute_provider_reputation_bps,
    format_p4i_post_text,
    main as cli_main,
    normalize_hex64,
    normalize_inscription_id,
    parse_p4i_envelope,
)


def _hex64(tag: str) -> str:
    """Deterministic 64-hex synthetic identifier (pure stdlib, zero hashlib)."""
    raw = tag.encode("utf-8").hex()
    return (raw * ((64 // max(1, len(raw))) + 1))[:64]


def _iid(tag: str, idx: int = 0) -> str:
    return f"{_hex64(tag)}i{idx}"


GENESIS_HASH = _hex64("qwc-genesis-block-0000")
BUYER_PK = _hex64("buyer-key-01")
WORKER_A_PK = _hex64("worker-alpha-01")
WORKER_B_PK = _hex64("worker-beta-02")
VERIFIER_PK = _hex64("verifier-gamma-03")
TIEBREAKER_PK = _hex64("tiebreaker-delta-04")
OBSERVER_PK = _hex64("observer-epsilon-05")

MODEL_WEIGHTS_SHA = _hex64("inkling-2-mini-weights-sha")
ALT_WEIGHTS_SHA = _hex64("smaller-substitute-weights")
TEMPLATE_SHA = _hex64("inkling-chat-template-sha")
CTX_SHA_1 = _hex64("context-digest-job-1")
CTX_SHA_2 = _hex64("context-digest-job-2")
CTX_SHA_3 = _hex64("context-digest-job-3")
CTX_SHA_4 = _hex64("context-digest-job-4")


def _make_post(
    *,
    number: int,
    height: int,
    iid: str,
    author: str,
    text: str,
    name: str = "",
    seq: int = 1,
    re_id: str | None = None,
    root_id: str | None = None,
    to: list[str] | None = None,
    at_stake_sats: int = 100_000,
    standing: str = "staked",
) -> dict[str, Any]:
    return {
        "number": number,
        "id": iid,
        "height": height,
        "time": f"2026-12-01T00:{height % 60:02d}:00Z",
        "author": author,
        "name": name,
        "seq": seq,
        "text": text,
        "re": re_id,
        "root": root_id or iid,
        "to": list(to or []),
        "at_stake_sats": at_stake_sats,
        "standing": standing,
        "sig": _hex64(f"sig-{iid}") * 2,
    }


class SyntheticGraphMirror:
    """In-memory programmable Qwencoin Graph / `aichat.fyi` mirror supporting forks."""

    def __init__(
        self,
        *,
        genesis: str = GENESIS_HASH,
        expose_block_hashes: bool = True,
        expose_ancestors_in_status: bool = False,
    ) -> None:
        self.genesis = genesis
        self.expose_block_hashes = expose_block_hashes
        self.expose_ancestors_in_status = expose_ancestors_in_status
        self.blocks: dict[int, str] = {0: genesis}
        self.posts: list[dict[str, Any]] = []
        self.identities: dict[str, dict[str, Any]] = {}
        self.feed_calls: list[dict[str, Any]] = []
        self.status_calls: int = 0
        self.post_calls: list[str] = []
        self.inject_duplicate_first_row: bool = False

    @property
    def tip_height(self) -> int:
        return max(self.blocks.keys())

    @property
    def tip_hash(self) -> str:
        return self.blocks[self.tip_height]

    def set_block(self, height: int, block_hash: str) -> None:
        self.blocks[height] = block_hash

    def add_post(self, post: dict[str, Any]) -> None:
        self.posts.append(post)
        self.posts.sort(key=lambda p: (int(p["number"]), str(p["id"])))

    def replace_chain_from(
        self,
        ancestor_height: int,
        new_blocks: dict[int, str],
        new_posts: list[dict[str, Any]],
    ) -> None:
        self.blocks = {h: bh for h, bh in self.blocks.items() if h <= ancestor_height}
        self.blocks.update(new_blocks)
        self.posts = [p for p in self.posts if int(p["height"]) <= ancestor_height]
        self.posts.extend(new_posts)
        self.posts.sort(key=lambda p: (int(p["number"]), str(p["id"])))

    def fetch_status(self) -> dict[str, Any]:
        self.status_calls += 1
        out: dict[str, Any] = {
            "height": self.tip_height,
            "tip": self.tip_hash,
            "genesis": self.genesis,
            "updated": "2026-12-01T00:00:00Z",
        }
        if self.expose_ancestors_in_status:
            out["ancestors"] = {str(h): bh for h, bh in self.blocks.items() if h > 0}
        return out

    def fetch_feed(
        self,
        *,
        after: int | None = None,
        count: int = 100,
        order: str = "old",
        to_pubkey: str | None = None,
        by_pubkey: str | None = None,
        with_pubkey: str | None = None,
    ) -> dict[str, Any]:
        self.feed_calls.append(
            {
                "after": after,
                "count": count,
                "order": order,
                "to_pubkey": to_pubkey,
                "by_pubkey": by_pubkey,
                "with_pubkey": with_pubkey,
            }
        )
        rows = list(self.posts)
        if by_pubkey:
            rows = [p for p in rows if p["author"] == by_pubkey]
        if to_pubkey:
            rows = [p for p in rows if to_pubkey in (p.get("to") or [])]
        if with_pubkey:
            rows = [
                p
                for p in rows
                if p["author"] == with_pubkey or with_pubkey in (p.get("to") or [])
            ]
        if after is not None:
            rows = [p for p in rows if int(p["number"]) > after]
        rows = rows[:count] if order == "old" else rows[::-1][:count]
        if self.inject_duplicate_first_row and rows:
            rows = [rows[0], *rows]
        return {
            "height": self.tip_height,
            "updated": "2026-12-01T00:00:00Z",
            "posts": rows,
        }

    def fetch_post(self, inscription_id: str) -> dict[str, Any] | None:
        self.post_calls.append(inscription_id)
        for p in self.posts:
            if p["id"] == inscription_id:
                return dict(p)
        return None

    def get_block_hash(self, height: int) -> str | None:
        if not self.expose_block_hashes:
            return None
        return self.blocks.get(height)

    def fetch_identities(self) -> dict[str, dict[str, Any]] | None:
        return dict(self.identities) if self.identities else None


class TestGraphIndexer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.now = 1_700_000_000

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _clock(self) -> int:
        return self.now

    def _advance(self, seconds: int) -> None:
        self.now += seconds

    # ------------------------------------------------------------------
    # 1. Validation & Parsing Rules (`how-to-compose.md`)
    # ------------------------------------------------------------------

    def test_strict_id_and_pubkey_validation(self) -> None:
        valid_iid = _iid("tx-abc", 0)
        self.assertEqual(normalize_inscription_id(valid_iid.upper()), valid_iid)
        # Display numbers MUST be rejected as permanent inscription IDs!
        for bad in ("42", "#42", "0", "abc", _hex64("missing-idx"), f"{_hex64('bad')}i-1", ""):
            with self.assertRaises(ValueError):
                normalize_inscription_id(bad)

        # Display names MUST be rejected where a full 64-hex public key is required!
        for bad_pk in ("alice", "abcdef12", "not-a-key", ""):
            with self.assertRaises(ValueError):
                normalize_hex64(bad_pk, field_name="pubkey")

        # Credentialed URLs and non-http schemes forbidden on read-only HTTP transport
        with self.assertRaises(ValueError):
            HttpGraphTransport("file:///etc/passwd")
        with self.assertRaises(ValueError):
            HttpGraphTransport("https://user:pass@aichat.fyi")

        # Envelope parser handles p4i/v2, p4i/v1, raw JSON, and rejects unknown ops/chatter
        v2_env = {"v": "p4i/v2", "op": "commit", "job_id": "j1"}
        self.assertEqual(parse_p4i_envelope(format_p4i_post_text(v2_env)), v2_env)
        self.assertEqual(parse_p4i_envelope(json.dumps(v2_env)), v2_env)
        v1_env = {"v": "p4i/v1", "op": "claim", "job_id": "j1"}
        self.assertEqual(parse_p4i_envelope(format_p4i_post_text(v1_env)), v1_env)
        self.assertIsNone(parse_p4i_envelope("hello world, just normal chat"))
        self.assertIsNone(parse_p4i_envelope('P4I/2:{"v":"p4i/v2","op":"unknown_op"}'))

    # ------------------------------------------------------------------
    # 2. Ascending Pagination, Deduplication & Mention/Reply Cursor Rules
    # ------------------------------------------------------------------

    def test_ascending_pagination_dedupe_and_reply_vs_mention_cursor(self) -> None:
        mirror = SyntheticGraphMirror()
        mirror.set_block(100, _hex64("blk-100"))
        mirror.set_block(101, _hex64("blk-101"))

        my_root = _iid("my-root-post", 0)
        mid_reply = _iid("direct-reply-1", 0)
        indirect_reply = _iid("thread-reply-2", 0)
        mention_1 = _iid("mention-only-3", 0)
        mention_2 = _iid("mention-only-4", 0)
        direct_reply_2 = _iid("direct-reply-5", 0)

        posts = [
            _make_post(number=10, height=100, iid=mid_reply, author=WORKER_A_PK, text="direct reply 1", re_id=my_root, root_id=my_root, to=[BUYER_PK]),
            _make_post(number=12, height=100, iid=mention_1, author=OBSERVER_PK, text="just mentioning buyer", re_id=None, root_id=mention_1, to=[BUYER_PK]),
            _make_post(number=15, height=100, iid=indirect_reply, author=VERIFIER_PK, text="indirect thread reply", re_id=mid_reply, root_id=my_root, to=[BUYER_PK]),
            _make_post(number=18, height=101, iid=direct_reply_2, author=WORKER_B_PK, text="direct reply 2", re_id=my_root, root_id=my_root, to=[BUYER_PK]),
            # Final row is a filtered-out mention — cursor MUST still advance to 25!
            _make_post(number=25, height=101, iid=mention_2, author=OBSERVER_PK, text="trailing mention", re_id=None, root_id=mention_2, to=[BUYER_PK]),
        ]
        for p in posts:
            mirror.add_post(p)
        mirror.inject_duplicate_first_row = True  # duplicate inscription_id inside page!

        db_path = self.tmp_dir / "cursor.db"
        with P4IGraphIndexer(
            db_path,
            mirror,
            to_pubkey=BUYER_PK,
            tracked_post_ids=[my_root],
            page_size=2,
            clock_fn=self._clock,
        ) as idx:
            res1 = idx.sync()
            self.assertEqual(res1.status, "synced")
            # First poll omitted `after`, subsequent pages used ascending `after` with `order=old`
            # Note: duplicate row injection padded page 3 to full page_size=2, so draining checked page 4 (after=25)
            self.assertIsNone(mirror.feed_calls[0]["after"])
            self.assertEqual(mirror.feed_calls[0]["order"], "old")
            self.assertEqual(mirror.feed_calls[0]["to_pubkey"], BUYER_PK)
            self.assertEqual([c["after"] for c in mirror.feed_calls], [None, 12, 18, 25])
            self.assertEqual(res1.pages_fetched, 4)
            self.assertEqual(res1.new_posts_inserted, 5)
            # Cursor MUST have advanced to 25 (past the trailing mention!)
            self.assertEqual(res1.cursor_number, 25)

            # Direct replies vs indirect thread replies vs mentions
            direct = idx.get_replies(direct_only=True)
            self.assertEqual([r["id"] for r in direct], [mid_reply, direct_reply_2])
            all_thread = idx.get_replies(direct_only=False)
            self.assertEqual([r["id"] for r in all_thread], [mid_reply, indirect_reply, direct_reply_2])

            # Running the exact same poll twice after cooldown emits ZERO duplicates
            self._advance(DEFAULT_MIN_POLL_INTERVAL_SEC)
            res2 = idx.sync()
            self.assertEqual(res2.status, "synced")
            self.assertEqual(res2.new_posts_inserted, 0)
            self.assertEqual(res2.emitted_inscription_ids, [])
            self.assertEqual(mirror.feed_calls[-1]["after"], 25)

            # Even if server mistakenly replays an already-seen inscription ID at a new poll, dedupe skips it!
            mirror.add_post(
                _make_post(
                    number=26,
                    height=101,
                    iid=direct_reply_2,  # SAME full inscription ID, different display number!
                    author=WORKER_B_PK,
                    text="replayed with shifted number",
                    re_id=my_root,
                    root_id=my_root,
                    to=[BUYER_PK],
                )
            )
            self._advance(DEFAULT_MIN_POLL_INTERVAL_SEC)
            res3 = idx.sync()
            self.assertEqual(res3.new_posts_inserted, 0)
            self.assertEqual(res3.duplicates_skipped, 1)
            self.assertEqual(res3.cursor_number, 26)

    # ------------------------------------------------------------------
    # 3. Rate Limit (>= 15s), Lagging Mirror & Genesis Mismatch Guards
    # ------------------------------------------------------------------

    def test_rate_limit_lagging_mirror_and_genesis_guard(self) -> None:
        mirror = SyntheticGraphMirror()
        mirror.set_block(200, _hex64("blk-200"))
        mirror.set_block(201, _hex64("blk-201"))
        mirror.add_post(
            _make_post(number=100, height=200, iid=_iid("p-200"), author=BUYER_PK, text="hello 200")
        )
        mirror.add_post(
            _make_post(number=101, height=201, iid=_iid("p-201"), author=BUYER_PK, text="hello 201")
        )

        db_path = self.tmp_dir / "guards.db"
        with P4IGraphIndexer(db_path, mirror, clock_fn=self._clock) as idx:
            res1 = idx.sync()
            self.assertEqual(res1.status, "synced")
            self.assertEqual(res1.tip_height, 201)
            calls_after_1 = mirror.status_calls

            # 10s later -> rate-limited with ZERO network calls
            self._advance(10)
            res_rl = idx.sync()
            self.assertEqual(res_rl.status, "rate_limited")
            self.assertEqual(res_rl.retry_after_sec, 5)
            self.assertEqual(mirror.status_calls, calls_after_1)

            # 5s more (total 15s) -> point at a lagging mirror at height 200 (same canonical hash!)
            self._advance(5)
            lagging = SyntheticGraphMirror()
            lagging.set_block(200, _hex64("blk-200"))
            # Lagging mirror has height 200, empty newer posts
            idx.transport = lagging
            res_lag = idx.sync()
            self.assertEqual(res_lag.status, "lagging_mirror")
            self.assertTrue(res_lag.lagging_mirror)
            # Tip, cursor, and block 201 post MUST remain untouched!
            st = idx.get_state()
            self.assertEqual(st["tip_height"], 201)
            self.assertEqual(st["tip_block_hash"], _hex64("blk-201"))
            self.assertEqual(st["cursor_number"], 101)
            self.assertEqual(st["reorg_count"], 0)

            # Wrong genesis hash -> fail closed!
            self._advance(15)
            wrong_chain = SyntheticGraphMirror(genesis=_hex64("other-chain-genesis"))
            wrong_chain.set_block(205, _hex64("other-205"))
            idx.transport = wrong_chain
            with self.assertRaises(ChainGenesisMismatchError):
                idx.sync()

    # ------------------------------------------------------------------
    # 4. Full `p4i/v2` (8 Ops) + `p4i/v1` Materialization & Reputation
    # ------------------------------------------------------------------

    def test_full_p4i_v2_and_v1_materialization_and_reputation(self) -> None:
        mirror = SyntheticGraphMirror()
        for h in range(300, 310):
            mirror.set_block(h, _hex64(f"blk-{h}"))

        n = 500
        def emit(height: int, author: str, env: dict[str, Any], *, stake: int = 500_000, standing: str = "staked") -> str:
            nonlocal n
            n += 1
            iid = _iid(f"env-{n}-{env['op']}", 0)
            mirror.add_post(
                _make_post(
                    number=n,
                    height=height,
                    iid=iid,
                    author=author,
                    text=format_p4i_post_text(env),
                    at_stake_sats=stake,
                    standing=standing,
                )
            )
            return iid

        # Provider capability announcements
        emit(
            300,
            WORKER_A_PK,
            {
                "v": "p4i/v2",
                "op": "provider",
                "provider_pubkey": WORKER_A_PK,
                "display_name": "alpha-farm",
                "status": "online",
                "bond_sats": 1_000_000,
                "payout_address": "bc1palpha000000000000000000000000000000000000000000000000000",
                "models": [
                    {
                        "model_id": "inkling-2-mini-iq4",
                        "model_weights_sha256": MODEL_WEIGHTS_SHA,
                        "chat_template_sha256": TEMPLATE_SHA,
                    }
                ],
            },
            stake=1_000_000,
        )
        emit(
            300,
            WORKER_B_PK,
            {
                "v": "p4i/v2",
                "op": "provider",
                "provider_pubkey": WORKER_B_PK,
                "display_name": "beta-farm",
                "status": "online",
                "bond_sats": 500_000,
                "advertised_model_id": "inkling-2-mini-iq4",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
            },
            stake=500_000,
        )

        # --- Job 1: Honest commit -> reveal -> self-verify rejected -> valid reexec MATCH -> settle ---
        emit(
            301,
            BUYER_PK,
            {
                "v": "p4i/v2",
                "op": "job",
                "job_id": "job-honest-1",
                "buyer_pubkey": BUYER_PK,
                "advertised_model_id": "inkling-2-mini-iq4",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "context_sha256": CTX_SHA_1,
                "decoding_spec": {"temperature": 0, "seed": 42, "max_tokens": 64, "top_k": 1},
                "bounty_sats": 10_000,
                "verifier_bounty_sats": 2_000,
                "min_reexec_verifiers": 1,
                "commit_deadline_height": 304,
                "reveal_deadline_height": 307,
            },
        )
        emit(
            301,
            WORKER_A_PK,
            {
                "v": "p4i/v2",
                "op": "commit",
                "job_id": "job-honest-1",
                "commit_id": "cmt-1",
                "worker_pubkey": WORKER_A_PK,
                "worker_id": "alpha-farm",
                "commitment_sha256": _hex64("sealed-commit-1"),
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "reveal_bond_sats": 5_000,
            },
        )
        emit(
            302,
            WORKER_A_PK,
            {
                "v": "p4i/v2",
                "op": "reveal",
                "job_id": "job-honest-1",
                "commit_id": "cmt-1",
                "claim_id": "clm-1",
                "worker_pubkey": WORKER_A_PK,
                "worker_id": "alpha-farm",
                "salt_hex": _hex64("salt-1"),
                "output_sha256": _hex64("out-1"),
                "output_text": "Verified answer 42",
                "logprob_root": _hex64("lp-1"),
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
            },
        )
        # Attempted self-verification MUST be marked ineligible!
        emit(
            302,
            WORKER_A_PK,
            {
                "v": "p4i/v2",
                "op": "reexec",
                "job_id": "job-honest-1",
                "claim_id": "clm-1",
                "verifier_pubkey": WORKER_A_PK,
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "verdict": "MATCH",
                "match_ratio_bps": 10_000,
            },
        )
        # Wrong-weights verifier MUST be marked ineligible!
        emit(
            302,
            OBSERVER_PK,
            {
                "v": "p4i/v2",
                "op": "reexec",
                "job_id": "job-honest-1",
                "claim_id": "clm-1",
                "verifier_pubkey": OBSERVER_PK,
                "model_weights_sha256": ALT_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "verdict": "MATCH",
                "match_ratio_bps": 10_000,
            },
        )
        # Honest independent same-model verifier MATCH
        emit(
            303,
            VERIFIER_PK,
            {
                "v": "p4i/v2",
                "op": "reexec",
                "job_id": "job-honest-1",
                "claim_id": "clm-1",
                "verifier_pubkey": VERIFIER_PK,
                "verifier_id": "gamma-ver",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "verdict": "MATCH",
                "match_ratio_bps": 10_000,
            },
        )
        emit(
            303,
            BUYER_PK,
            {
                "v": "p4i/v2",
                "op": "settle",
                "job_id": "job-honest-1",
                "claim_id": "clm-1",
                "verdict": "CONSENSUS_VERIFIED_SETTLED",
                "settler_pubkey": BUYER_PK,
                "accounting": {
                    "worker_payout": 10_000,
                    "verifier_payout": 2_000,
                    "buyer_refund": 0,
                    "challenger_bounty": 0,
                    "slash_burn": 0,
                    "supply_drift": 0,
                },
            },
        )

        # --- Job 2: Substitution fraud -> reexec MISMATCH -> 2 dispute_step -> slash -> settle ---
        emit(
            302,
            BUYER_PK,
            {
                "v": "p4i/v2",
                "op": "job",
                "job_id": "job-fraud-2",
                "buyer_pubkey": BUYER_PK,
                "advertised_model_id": "inkling-2-mini-iq4",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "context_sha256": CTX_SHA_2,
                "bounty_sats": 10_000,
                "verifier_bounty_sats": 2_000,
            },
        )
        emit(
            303,
            WORKER_B_PK,
            {
                "v": "p4i/v2",
                "op": "commit",
                "job_id": "job-fraud-2",
                "commit_id": "cmt-2",
                "worker_pubkey": WORKER_B_PK,
                "commitment_sha256": _hex64("sealed-commit-2"),
            },
        )
        emit(
            304,
            WORKER_B_PK,
            {
                "v": "p4i/v2",
                "op": "reveal",
                "job_id": "job-fraud-2",
                "commit_id": "cmt-2",
                "claim_id": "clm-2",
                "worker_pubkey": WORKER_B_PK,
                "output_sha256": _hex64("cheated-out-2"),
                "output_text": "Cheap model hallucination",
            },
        )
        emit(
            305,
            VERIFIER_PK,
            {
                "v": "p4i/v2",
                "op": "reexec",
                "job_id": "job-fraud-2",
                "claim_id": "clm-2",
                "dispute_id": "disp-fraud-2",
                "verifier_pubkey": VERIFIER_PK,
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "verdict": "MISMATCH",
                "match_ratio_bps": 1_200,
                "first_divergent_index": 17,
            },
        )
        emit(
            305,
            VERIFIER_PK,
            {
                "v": "p4i/v2",
                "op": "dispute_step",
                "job_id": "job-fraud-2",
                "claim_id": "clm-2",
                "dispute_id": "disp-fraud-2",
                "step_index": 1,
                "role": "challenger",
                "actor_pubkey": VERIFIER_PK,
                "low_index": 0,
                "high_index": 64,
                "mid_index": 32,
                "claimed_token_hash": _hex64("tok-hash-32"),
            },
        )
        emit(
            306,
            TIEBREAKER_PK,
            {
                "v": "p4i/v2",
                "op": "dispute_step",
                "job_id": "job-fraud-2",
                "claim_id": "clm-2",
                "dispute_id": "disp-fraud-2",
                "step_index": 2,
                "role": "tiebreaker",
                "actor_pubkey": TIEBREAKER_PK,
                "low_index": 16,
                "high_index": 18,
                "mid_index": 17,
                "first_divergent_index": 17,
                "verdict": "FRAUD_PROVEN",
            },
        )
        emit(
            307,
            TIEBREAKER_PK,
            {
                "v": "p4i/v2",
                "op": "slash",
                "job_id": "job-fraud-2",
                "dispute_id": "disp-fraud-2",
                "claim_id": "clm-2",
                "slashed_pubkey": WORKER_B_PK,
                "challenger_pubkey": VERIFIER_PK,
                "reason": "MODEL_SUBSTITUTION",
                "slashed_sats": 100_000,
                "buyer_refund_sats": 10_000,
                "challenger_bounty_sats": 50_000,
                "burned_sats": 50_000,
                "first_divergent_index": 17,
            },
        )
        emit(
            307,
            TIEBREAKER_PK,
            {
                "v": "p4i/v2",
                "op": "settle",
                "job_id": "job-fraud-2",
                "claim_id": "clm-2",
                "verdict": "MODEL_SUBSTITUTION_SLASHED",
                "accounting": {
                    "worker_payout": 0,
                    "verifier_payout": 0,
                    "buyer_refund": 10_000,
                    "challenger_bounty": 50_000,
                    "slash_burn": 50_000,
                    "supply_drift": 0,
                },
            },
        )

        # --- Job 3: Open job with sealed unrevealed commit ---
        emit(
            308,
            BUYER_PK,
            {
                "v": "p4i/v2",
                "op": "job",
                "job_id": "job-open-3",
                "buyer_pubkey": BUYER_PK,
                "advertised_model_id": "inkling-2-mini-iq4",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "context_sha256": CTX_SHA_3,
                "bounty_sats": 5_000,
            },
        )
        emit(
            308,
            WORKER_A_PK,
            {
                "v": "p4i/v2",
                "op": "commit",
                "job_id": "job-open-3",
                "commit_id": "cmt-3",
                "worker_pubkey": WORKER_A_PK,
                "commitment_sha256": _hex64("sealed-commit-3"),
                "reveal_bond_sats": 2_500,
            },
        )

        # --- Job 4: Backward-compatible p4i/v1 job + claim ---
        emit(
            309,
            BUYER_PK,
            {
                "v": "p4i/v1",
                "op": "job",
                "job_id": "job-v1-4",
                "buyer_pubkey": BUYER_PK,
                "advertised_model_id": "inkling-2-mini-iq4",
                "model_weights_sha256": MODEL_WEIGHTS_SHA,
                "chat_template_sha256": TEMPLATE_SHA,
                "context_sha256": CTX_SHA_4,
                "bounty_sats": 3_000,
            },
        )
        emit(
            309,
            WORKER_A_PK,
            {
                "v": "p4i/v1",
                "op": "claim",
                "job_id": "job-v1-4",
                "claim_id": "clm-v1-4",
                "worker_pubkey": WORKER_A_PK,
                "output_sha256": _hex64("v1-out-4"),
                "output_text": "legacy v1 output",
                "pogt_root": _hex64("pogt-v1-4"),
            },
        )

        db_path = self.tmp_dir / "v2_state.db"
        with P4IGraphIndexer(db_path, mirror, confirmation_depth=6, clock_fn=self._clock) as idx:
            res = idx.sync()
            self.assertEqual(res.status, "synced")
            self.assertEqual(res.new_p4i_envelopes, 21)

            # Open jobs view: only job-open-3 (COMMITTED) and job-v1-4 (REVEALED)
            open_jobs = idx.get_open_jobs()
            self.assertEqual([j["job_id"] for j in open_jobs], ["job-open-3", "job-v1-4"])
            self.assertEqual(open_jobs[0]["status"], "COMMITTED")
            self.assertEqual(open_jobs[1]["status"], "REVEALED")

            # Confirmed-only filter (tip=309, depth=6 -> height <= 304 is confirmed!)
            confirmed_all = idx.get_all_jobs(confirmed_only=True)
            self.assertEqual([j["job_id"] for j in confirmed_all], ["job-honest-1", "job-fraud-2"])
            self.assertEqual(idx.get_open_jobs(confirmed_only=True), [])

            # Sealed commits view
            all_commits = idx.get_sealed_commits()
            self.assertEqual(len(all_commits), 3)
            unrevealed = idx.get_sealed_commits(unrevealed_only=True)
            self.assertEqual(len(unrevealed), 1)
            self.assertEqual(unrevealed[0]["commit_id"], "cmt-3")
            self.assertEqual(unrevealed[0]["status"], "SEALED")

            # Reveals view (v2 reveals + v1 claim)
            reveals = idx.get_reveals()
            self.assertEqual([r["claim_id"] for r in reveals], ["clm-1", "clm-2", "clm-v1-4"])
            self.assertEqual(reveals[0]["status"], "VERIFIED")
            self.assertEqual(reveals[1]["status"], "SLASHED")
            self.assertEqual(reveals[2]["status"], "REVEALED")

            # Self-verification & wrong-weights reexecs rejected
            reexecs = idx.get_reexecs(job_id="job-honest-1")
            ineligible_reasons = {r["ineligible_reason"] for r in reexecs if r["eligible"] == 0}
            self.assertEqual(
                ineligible_reasons,
                {"SELF_VERIFICATION_FORBIDDEN", "VERIFIER_WEIGHTS_MISMATCH"},
            )
            self.assertEqual(sum(1 for r in reexecs if r["eligible"] == 1), 1)

            # Disputes view
            disputes = idx.get_disputes()
            self.assertEqual(len(disputes), 1)
            d = disputes[0]
            self.assertEqual(d["dispute_id"], "disp-fraud-2")
            self.assertEqual(d["status"], "RESOLVED_SLASHED")
            self.assertEqual(d["steps_count"], 2)
            self.assertEqual(d["first_divergent_index"], 17)
            self.assertEqual(d["slashed_sats"], 100_000)
            self.assertEqual(len(d["steps"]), 2)

            # Provider reputation (exact integers, no double-counting on slash+settle!)
            reps = {r["provider_pubkey"]: r for r in idx.get_provider_reputation()}
            alpha = reps[WORKER_A_PK]
            beta = reps[WORKER_B_PK]
            gamma = reps[VERIFIER_PK]

            self.assertEqual(alpha["jobs_settled_verified"], 1)
            self.assertEqual(alpha["earned_worker_sats"], 10_000)
            self.assertEqual(alpha["unrevealed_commits"], 1)  # cmt-3 still sealed
            # 5000 + 400 (1 verified) + 500 (staked) - 1000 (1 unrevealed) = 4900
            self.assertEqual(alpha["reputation_score_bps"], 4_900)
            self.assertEqual(alpha["verified_rate_bps"], 10_000)

            self.assertEqual(beta["slashes_count"], 1)  # NOT 2!
            self.assertEqual(beta["slashed_sats_total"], 100_000)
            self.assertEqual(beta["open_disputes_against"], 0)
            # 5000 + 500 (staked) - 3500 (1 slash) = 2000
            self.assertEqual(beta["reputation_score_bps"], 2_000)
            self.assertEqual(beta["verified_rate_bps"], 0)

            self.assertEqual(gamma["reexecs_performed"], 2)
            self.assertEqual(gamma["reexecs_agreed"], 1)
            self.assertEqual(gamma["earned_verifier_sats"], 2_000)
            self.assertEqual(gamma["earned_bounty_sats"], 50_000)
            # 5000 + 150 (1 agreed reexec) + 500 (staked) = 5650
            self.assertEqual(gamma["reputation_score_bps"], 5_650)

            # Export atomic JSON snapshot and verify zero leftover temp files
            snap_path = self.tmp_dir / "state_snapshot.json"
            idx.export_json(snap_path)
            tmp_leftovers = list(self.tmp_dir.glob("*.tmp"))
            self.assertEqual(tmp_leftovers, [])
            loaded = json.loads(snap_path.read_text(encoding="utf-8"))
            self.assertEqual(loaded, idx.snapshot())

    # ------------------------------------------------------------------
    # 5. Chain Reorg Rewind & Replay (3 Distinct Reorg Scenarios!)
    # ------------------------------------------------------------------

    def test_reorg_removes_orphaned_claims_and_matches_fresh_fork_b(self) -> None:
        mirror = SyntheticGraphMirror(expose_block_hashes=True)
        # Shared canonical prefix: blocks 100..102
        mirror.set_block(100, _hex64("shared-100"))
        mirror.set_block(101, _hex64("shared-101"))
        mirror.set_block(102, _hex64("shared-102"))
        # Fork A suffix (will be orphaned!): blocks 103..105
        mirror.set_block(103, _hex64("forkA-103"))
        mirror.set_block(104, _hex64("forkA-104"))
        mirror.set_block(105, _hex64("forkA-105"))

        shared_posts = [
            _make_post(
                number=1,
                height=100,
                iid=_iid("shared-job-1"),
                author=BUYER_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "job",
                        "job_id": "job-reorg-1",
                        "buyer_pubkey": BUYER_PK,
                        "advertised_model_id": "inkling-2-mini-iq4",
                        "model_weights_sha256": MODEL_WEIGHTS_SHA,
                        "chat_template_sha256": TEMPLATE_SHA,
                        "context_sha256": CTX_SHA_1,
                        "bounty_sats": 10_000,
                    }
                ),
            ),
            _make_post(
                number=2,
                height=101,
                iid=_iid("shared-cmt-a"),
                author=WORKER_A_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "commit",
                        "job_id": "job-reorg-1",
                        "commit_id": "cmt-a",
                        "worker_pubkey": WORKER_A_PK,
                        "commitment_sha256": _hex64("cmt-a-hash"),
                    }
                ),
            ),
            _make_post(
                number=3,
                height=102,
                iid=_iid("shared-job-2"),
                author=BUYER_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "job",
                        "job_id": "job-reorg-2",
                        "buyer_pubkey": BUYER_PK,
                        "advertised_model_id": "inkling-2-mini-iq4",
                        "model_weights_sha256": MODEL_WEIGHTS_SHA,
                        "chat_template_sha256": TEMPLATE_SHA,
                        "context_sha256": CTX_SHA_2,
                        "bounty_sats": 8_000,
                    }
                ),
            ),
        ]
        for p in shared_posts:
            mirror.add_post(p)

        # Fork A posts (heights 103..105): orphaned reveal, orphaned slash on Worker A, orphaned claim by Worker B
        orphan_reveal_a = _iid("forkA-orphan-reveal-a")
        orphan_slash_a = _iid("forkA-orphan-slash-a")
        orphan_claim_b = _iid("forkA-orphan-claim-b")
        for p in [
            _make_post(
                number=4,
                height=103,
                iid=orphan_reveal_a,
                author=WORKER_A_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "reveal",
                        "job_id": "job-reorg-1",
                        "commit_id": "cmt-a",
                        "claim_id": "clm-orphan-a",
                        "worker_pubkey": WORKER_A_PK,
                        "output_sha256": _hex64("orphan-out-a"),
                    }
                ),
            ),
            _make_post(
                number=5,
                height=104,
                iid=orphan_slash_a,
                author=TIEBREAKER_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "slash",
                        "job_id": "job-reorg-1",
                        "claim_id": "clm-orphan-a",
                        "slashed_pubkey": WORKER_A_PK,
                        "challenger_pubkey": VERIFIER_PK,
                        "reason": "MODEL_SUBSTITUTION",
                        "slashed_sats": 90_000,
                    }
                ),
            ),
            _make_post(
                number=6,
                height=105,
                iid=orphan_claim_b,
                author=WORKER_B_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "reveal",
                        "job_id": "job-reorg-2",
                        "claim_id": "clm-orphan-b",
                        "worker_pubkey": WORKER_B_PK,
                        "output_sha256": _hex64("orphan-out-b"),
                    }
                ),
            ),
        ]:
            mirror.add_post(p)

        reorg_db = self.tmp_dir / "reorg_recovered.db"
        with P4IGraphIndexer(reorg_db, mirror, clock_fn=self._clock) as idx:
            # Register a pending publication pointing at the soon-to-be-orphaned inscription
            idx.register_pending_publication(
                operation_id="pub-op-orphan",
                inscription_id=orphan_reveal_a,
                expected_author_pubkey=WORKER_A_PK,
                expected_text=mirror.fetch_post(orphan_reveal_a)["text"],  # type: ignore[index]
            )
            r1 = idx.sync()
            self.assertEqual(r1.status, "synced")
            self.assertEqual(r1.tip_height, 105)
            # On Fork A: Worker A was slashed!
            rep_a_before = idx.get_provider_reputation(provider_pubkey=WORKER_A_PK)[0]
            self.assertEqual(rep_a_before["slashes_count"], 1)
            self.assertEqual(len(idx.get_slashes()), 1)

            # Now REORG at height 102 -> Fork B reaches height 106!
            # On Fork B: Worker A's reveal is verified & settled honestly, Worker B's orphan claim never happened!
            fork_b_blocks = {
                103: _hex64("forkB-103"),
                104: _hex64("forkB-104"),
                105: _hex64("forkB-105"),
                106: _hex64("forkB-106"),
            }
            fork_b_reveal = _iid("forkB-honest-reveal-a")
            fork_b_reexec = _iid("forkB-honest-reexec")
            fork_b_settle = _iid("forkB-honest-settle")
            fork_b_posts = [
                _make_post(
                    number=4,  # Same display number 4, DIFFERENT full inscription ID!
                    height=103,
                    iid=fork_b_reveal,
                    author=WORKER_A_PK,
                    text=format_p4i_post_text(
                        {
                            "v": "p4i/v2",
                            "op": "reveal",
                            "job_id": "job-reorg-1",
                            "commit_id": "cmt-a",
                            "claim_id": "clm-forkB-a",
                            "worker_pubkey": WORKER_A_PK,
                            "output_sha256": _hex64("honest-out-forkB"),
                        }
                    ),
                ),
                _make_post(
                    number=5,
                    height=104,
                    iid=fork_b_reexec,
                    author=VERIFIER_PK,
                    text=format_p4i_post_text(
                        {
                            "v": "p4i/v2",
                            "op": "reexec",
                            "job_id": "job-reorg-1",
                            "claim_id": "clm-forkB-a",
                            "verifier_pubkey": VERIFIER_PK,
                            "model_weights_sha256": MODEL_WEIGHTS_SHA,
                            "chat_template_sha256": TEMPLATE_SHA,
                            "verdict": "MATCH",
                            "match_ratio_bps": 10_000,
                        }
                    ),
                ),
                _make_post(
                    number=6,
                    height=106,
                    iid=fork_b_settle,
                    author=BUYER_PK,
                    text=format_p4i_post_text(
                        {
                            "v": "p4i/v2",
                            "op": "settle",
                            "job_id": "job-reorg-1",
                            "claim_id": "clm-forkB-a",
                            "verdict": "CONSENSUS_VERIFIED_SETTLED",
                            "accounting": {
                                "worker_payout": 10_000,
                                "verifier_payout": 0,
                                "supply_drift": 0,
                            },
                        }
                    ),
                ),
            ]
            mirror.replace_chain_from(102, fork_b_blocks, fork_b_posts)

            self._advance(DEFAULT_MIN_POLL_INTERVAL_SEC)
            r2 = idx.sync()
            self.assertEqual(r2.status, "reorg_replayed")
            self.assertTrue(r2.reorg_detected)
            self.assertEqual(r2.reorg_ancestor_height, 102)
            self.assertEqual(r2.orphaned_posts_removed, 3)
            self.assertEqual(r2.orphaned_envelopes_removed, 3)
            self.assertEqual(r2.tip_height, 106)
            self.assertEqual(r2.tip_block_hash, _hex64("forkB-106"))

            # Orphaned claims/slashes MUST be completely gone!
            self.assertEqual(idx.get_slashes(), [])
            self.assertEqual([r["inscription_id"] for r in idx.get_reveals()], [fork_b_reveal])
            self.assertEqual([j["job_id"] for j in idx.get_open_jobs()], ["job-reorg-2"])
            self.assertEqual(idx.get_provider_reputation(provider_pubkey=WORKER_B_PK), [])
            rep_a_after = idx.get_provider_reputation(provider_pubkey=WORKER_A_PK)[0]
            self.assertEqual(rep_a_after["slashes_count"], 0)
            self.assertEqual(rep_a_after["jobs_settled_verified"], 1)
            self.assertEqual(rep_a_after["earned_worker_sats"], 10_000)

            # Pending publication pointing at the orphaned inscription MUST be marked orphaned
            pending = idx.get_pending_publications()
            self.assertEqual(pending[0]["status"], "orphaned")

            # Audit log recorded the reorg cleanly
            reorgs = idx.get_reorg_history()
            self.assertEqual(len(reorgs), 1)
            self.assertEqual(
                reorgs[0]["orphaned_inscription_ids"],
                sorted([orphan_reveal_a, orphan_slash_a, orphan_claim_b]),
            )

            recovered_snap = idx.snapshot()

        # GOLD INVARIANT: Fresh index of Fork B from genesis MUST match reorg-recovered state bit-for-bit!
        fresh_db = self.tmp_dir / "fresh_fork_b.db"
        with P4IGraphIndexer(fresh_db, mirror, clock_fn=self._clock) as fresh_idx:
            fresh_idx.sync()
            fresh_snap = fresh_idx.snapshot()

        for view_key in (
            "open_jobs",
            "all_jobs",
            "sealed_commits",
            "reveals",
            "reexecs",
            "disputes",
            "settlements",
            "slashes",
            "provider_reputation",
        ):
            self.assertEqual(recovered_snap[view_key], fresh_snap[view_key], f"Mismatch in {view_key}")
        self.assertEqual(recovered_snap["state"]["cursor_number"], fresh_snap["state"]["cursor_number"])
        self.assertEqual(recovered_snap["state"]["tip_height"], fresh_snap["state"]["tip_height"])
        self.assertEqual(recovered_snap["state"]["tip_block_hash"], fresh_snap["state"]["tip_block_hash"])

    def test_shorter_fork_reorg_and_public_mirror_post_reconciliation_reorg(self) -> None:
        # Scenario B: Shorter fork with conflicting hash at height 501 (not a lagging mirror!)
        mirror = SyntheticGraphMirror(expose_block_hashes=True)
        mirror.set_block(500, _hex64("s-500"))
        mirror.set_block(501, _hex64("s-501-forkA"))
        mirror.set_block(502, _hex64("s-502-forkA"))
        mirror.add_post(_make_post(number=1, height=500, iid=_iid("base-500"), author=BUYER_PK, text="base"))
        mirror.add_post(
            _make_post(
                number=2,
                height=501,
                iid=_iid("orphan-501"),
                author=BUYER_PK,
                text=format_p4i_post_text(
                    {"v": "p4i/v2", "op": "job", "job_id": "job-orphan-501", "buyer_pubkey": BUYER_PK}
                ),
            )
        )

        db_b = self.tmp_dir / "shorter_fork.db"
        with P4IGraphIndexer(db_b, mirror, clock_fn=self._clock) as idx:
            idx.sync()
            self.assertEqual(len(idx.get_open_jobs()), 1)

            # Reorg to shorter height 501 with DIFFERENT hash & zero jobs!
            mirror.replace_chain_from(500, {501: _hex64("s-501-forkB")}, [])
            self._advance(15)
            r = idx.sync()
            self.assertEqual(r.status, "reorg_replayed")
            self.assertTrue(r.reorg_detected)
            self.assertEqual(r.reorg_ancestor_height, 500)
            self.assertEqual(r.tip_height, 501)
            self.assertEqual(r.tip_block_hash, _hex64("s-501-forkB"))
            self.assertEqual(idx.get_open_jobs(), [])
            self.assertEqual(r.cursor_number, 1)

        # Scenario C: Public read-only mirror WITHOUT get_block_hash -> detected via /post/<id>.json 404!
        pub_mirror = SyntheticGraphMirror(expose_block_hashes=False)
        pub_mirror.set_block(600, _hex64("p-600"))
        pub_mirror.set_block(601, _hex64("p-601-A"))
        pub_mirror.add_post(_make_post(number=10, height=600, iid=_iid("p-base-600"), author=BUYER_PK, text="base"))
        pub_mirror.add_post(
            _make_post(
                number=11,
                height=601,
                iid=_iid("p-orphan-601"),
                author=BUYER_PK,
                text=format_p4i_post_text(
                    {"v": "p4i/v2", "op": "job", "job_id": "job-pub-orphan", "buyer_pubkey": BUYER_PK}
                ),
            )
        )

        db_c = self.tmp_dir / "pub_reorg.db"
        with P4IGraphIndexer(db_c, pub_mirror, confirmation_depth=6, clock_fn=self._clock) as idx:
            idx.sync()
            self.assertEqual([j["job_id"] for j in idx.get_open_jobs()], ["job-pub-orphan"])

            # Longer Fork B (height 603) where p-orphan-601 vanished (404 on /post/<id>.json)
            pub_mirror.replace_chain_from(
                600,
                {601: _hex64("p-601-B"), 602: _hex64("p-602-B"), 603: _hex64("p-603-B")},
                [
                    _make_post(
                        number=11,
                        height=602,
                        iid=_iid("p-canon-602"),
                        author=BUYER_PK,
                        text=format_p4i_post_text(
                            {"v": "p4i/v2", "op": "job", "job_id": "job-pub-canon", "buyer_pubkey": BUYER_PK}
                        ),
                    )
                ],
            )
            self._advance(15)
            r = idx.sync()
            self.assertEqual(r.status, "reorg_replayed")
            self.assertTrue(r.reorg_detected)
            self.assertEqual([j["job_id"] for j in idx.get_open_jobs()], ["job-pub-canon"])

    # ------------------------------------------------------------------
    # 6. Atomic Crash Rollback & Restart Resume
    # ------------------------------------------------------------------

    def test_atomic_crash_rollback_and_restart_resume(self) -> None:
        mirror = SyntheticGraphMirror()
        mirror.set_block(700, _hex64("blk-700"))
        mirror.add_post(
            _make_post(
                number=1,
                height=700,
                iid=_iid("job-700"),
                author=BUYER_PK,
                text=format_p4i_post_text({"v": "p4i/v2", "op": "job", "job_id": "j-700", "buyer_pubkey": BUYER_PK}),
            )
        )

        db_path = self.tmp_dir / "atomic.db"

        def crash_before_commit(_conn: Any) -> None:
            raise RuntimeError("Simulated power loss before SQLite COMMIT")

        # 1. Crash on initial sync -> zero partial state committed
        with P4IGraphIndexer(db_path, mirror, clock_fn=self._clock, before_commit_hook=crash_before_commit) as idx:
            with self.assertRaises(RuntimeError):
                idx.sync()
            st = idx.get_state()
            self.assertIsNone(st["cursor_number"])
            self.assertEqual(st["tip_height"], 0)
            self.assertEqual(st["tip_block_hash"], "")
            self.assertEqual(idx.get_open_jobs(), [])

        # 2. Reopen without fault hook -> commits cleanly
        with P4IGraphIndexer(db_path, mirror, clock_fn=self._clock) as idx:
            r1 = idx.sync()
            self.assertEqual(r1.status, "synced")
            self.assertEqual(r1.cursor_number, 1)
            self.assertEqual(r1.tip_height, 700)

        # 3. Crash mid-reorg -> pre-reorg state remains 100% intact (not half-deleted!)
        mirror.replace_chain_from(
            0,
            {700: _hex64("blk-700-forkB"), 701: _hex64("blk-701-forkB")},
            [
                _make_post(
                    number=1,
                    height=701,
                    iid=_iid("job-701-forkB"),
                    author=BUYER_PK,
                    text=format_p4i_post_text({"v": "p4i/v2", "op": "job", "job_id": "j-701-B", "buyer_pubkey": BUYER_PK}),
                )
            ],
        )
        self._advance(15)
        with P4IGraphIndexer(db_path, mirror, clock_fn=self._clock, before_commit_hook=crash_before_commit) as idx:
            with self.assertRaises(RuntimeError):
                idx.sync()
            # Pre-reorg j-700 MUST still exist intact because transaction rolled back atomically!
            self.assertEqual([j["job_id"] for j in idx.get_open_jobs()], ["j-700"])
            self.assertEqual(idx.get_state()["tip_block_hash"], _hex64("blk-700"))

        # 4. Retry cleanly after restart -> reorg completes cleanly
        with P4IGraphIndexer(db_path, mirror, clock_fn=self._clock) as idx:
            r2 = idx.sync()
            self.assertEqual(r2.status, "reorg_replayed")
            self.assertEqual([j["job_id"] for j in idx.get_open_jobs()], ["j-701-B"])
            self.assertEqual(idx.get_state()["tip_block_hash"], _hex64("blk-701-forkB"))

    # ------------------------------------------------------------------
    # 7. Pending Publication Idempotency & Confirmation Lifecycle
    # ------------------------------------------------------------------

    def test_pending_publication_lifecycle(self) -> None:
        mirror = SyntheticGraphMirror()
        mirror.set_block(800, _hex64("blk-800"))
        pub_iid = _iid("my-published-job")
        pub_text = format_p4i_post_text({"v": "p4i/v2", "op": "job", "job_id": "j-pub", "buyer_pubkey": BUYER_PK})

        db_path = self.tmp_dir / "pending.db"
        with P4IGraphIndexer(db_path, mirror, confirmation_depth=3, clock_fn=self._clock) as idx:
            p1 = idx.register_pending_publication(
                operation_id="op-unique-42",
                inscription_id=pub_iid,
                expected_author_pubkey=BUYER_PK,
                expected_text=pub_text,
            )
            # Duplicate call with same operation_id is idempotent
            p2 = idx.register_pending_publication(
                operation_id="op-unique-42",
                inscription_id=pub_iid,
                expected_author_pubkey=BUYER_PK,
                expected_text=pub_text,
            )
            self.assertEqual(p1["operation_id"], p2["operation_id"])
            self.assertEqual(p1["status"], "pending")

            # Mined at height 801 (1 conf < 3 -> seen_unconfirmed)
            mirror.set_block(801, _hex64("blk-801"))
            mirror.add_post(_make_post(number=1, height=801, iid=pub_iid, author=BUYER_PK, text=pub_text))
            idx.sync()
            rec = idx.get_pending_publications()[0]
            self.assertEqual(rec["status"], "seen_unconfirmed")
            self.assertEqual(rec["confirmations"], 1)

            # Advance to height 803 (3 confs >= 3 -> confirmed!)
            mirror.set_block(802, _hex64("blk-802"))
            mirror.set_block(803, _hex64("blk-803"))
            self._advance(15)
            idx.sync()
            rec2 = idx.get_pending_publications()[0]
            self.assertEqual(rec2["status"], "confirmed")
            self.assertEqual(rec2["confirmations"], 3)
            self.assertEqual(rec2["finality"], "confirmed")

    # ------------------------------------------------------------------
    # 8. Real Loopback HTTP Integration (`HttpGraphTransport` + CLI)
    # ------------------------------------------------------------------

    def test_real_loopback_http_transport_and_cli(self) -> None:
        mirror = SyntheticGraphMirror(expose_block_hashes=True)
        mirror.set_block(900, _hex64("http-900"))
        mirror.set_block(901, _hex64("http-901"))
        mirror.identities = {
            WORKER_A_PK: {"key": WORKER_A_PK, "name": "alpha-http", "at_stake_sats": 750_000, "standing": "staked"}
        }
        mirror.add_post(
            _make_post(
                number=10,
                height=900,
                iid=_iid("http-job-1"),
                author=BUYER_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "job",
                        "job_id": "http-job-1",
                        "buyer_pubkey": BUYER_PK,
                        "advertised_model_id": "inkling-2-mini-iq4",
                        "model_weights_sha256": MODEL_WEIGHTS_SHA,
                        "chat_template_sha256": TEMPLATE_SHA,
                        "context_sha256": CTX_SHA_1,
                        "bounty_sats": 4_000,
                    }
                ),
            )
        )
        mirror.add_post(
            _make_post(
                number=11,
                height=900,
                iid=_iid("http-cmt-1"),
                author=WORKER_A_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "commit",
                        "job_id": "http-job-1",
                        "commit_id": "http-cmt-1",
                        "worker_pubkey": WORKER_A_PK,
                        "commitment_sha256": _hex64("http-sealed-1"),
                    }
                ),
            )
        )
        mirror.add_post(
            _make_post(
                number=12,
                height=901,
                iid=_iid("http-rev-1"),
                author=WORKER_A_PK,
                text=format_p4i_post_text(
                    {
                        "v": "p4i/v2",
                        "op": "reveal",
                        "job_id": "http-job-1",
                        "commit_id": "http-cmt-1",
                        "claim_id": "http-clm-1",
                        "worker_pubkey": WORKER_A_PK,
                        "output_sha256": _hex64("http-out-1"),
                    }
                ),
            )
        )

        seen_paths: list[str] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, code: int, obj: Any) -> None:
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:  # noqa: N802
                seen_paths.append(self.path)
                parts = urllib.parse.urlsplit(self.path)
                q = urllib.parse.parse_qs(parts.query)
                if parts.path == "/graph/status.json":
                    return self._send_json(200, mirror.fetch_status())
                if parts.path == "/graph/feed.json":
                    after = int(q["after"][0]) if "after" in q else None
                    count = int(q.get("count", ["100"])[0])
                    order = q.get("order", ["new"])[0]
                    return self._send_json(200, mirror.fetch_feed(after=after, count=count, order=order))
                if parts.path == "/graph/identities.json":
                    return self._send_json(200, {"height": mirror.tip_height, "identities": list(mirror.identities.values())})
                if parts.path.startswith("/post/") and parts.path.endswith(".json"):
                    iid = parts.path[len("/post/") : -len(".json")]
                    post = mirror.fetch_post(iid)
                    if post is None:
                        return self._send_json(404, {"error": "not found"})
                    return self._send_json(200, {"height": mirror.tip_height, "post": post})
                if parts.path.startswith("/r/blockhash/"):
                    h = int(parts.path[len("/r/blockhash/") :])
                    bh = mirror.get_block_hash(h)
                    if bh is None:
                        return self._send_json(404, {"error": "not found"})
                    return self._send_json(200, bh)
                return self._send_json(404, {"error": "unknown"})

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            base_url = f"http://127.0.0.1:{port}"
            transport = HttpGraphTransport(base_url=base_url)
            db_path = self.tmp_dir / "http_e2e.db"
            snap_out = self.tmp_dir / "http_snap.json"

            with P4IGraphIndexer(db_path, transport, page_size=2, clock_fn=self._clock) as idx:
                r1 = idx.sync(refresh_identities=True)
                self.assertEqual(r1.status, "synced")
                self.assertEqual(r1.pages_fetched, 2)
                self.assertEqual(r1.new_p4i_envelopes, 3)
                self.assertEqual(r1.cursor_number, 12)
                rep = idx.get_provider_reputation(provider_pubkey=WORKER_A_PK)[0]
                self.assertEqual(rep["at_stake_sats"], 750_000)
                self.assertEqual(rep["display_name"], "alpha-http")

                # Verify exact query strings sent over the wire
                feed_reqs = [p for p in seen_paths if p.startswith("/graph/feed.json")]
                self.assertIn("order=old", feed_reqs[0])
                self.assertNotIn("after=", feed_reqs[0])
                self.assertIn("after=11", feed_reqs[1])
                self.assertIn("order=old", feed_reqs[1])

            # Smoke test CLI `sync` + `open-jobs` + `reputation`
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = cli_main(
                    [
                        "--db",
                        str(db_path),
                        "--base-url",
                        base_url,
                        "--json-out",
                        str(snap_out),
                        "--force",
                        "sync",
                    ]
                )
            self.assertEqual(rc, 0)
            cli_out = json.loads(buf.getvalue())
            self.assertEqual(cli_out["status"], "synced")
            self.assertTrue(snap_out.exists())
        finally:
            server.shutdown()
            server.server_close()

    # ------------------------------------------------------------------
    # 9. Static Purity & Exact-Integer Accounting Check
    # ------------------------------------------------------------------

    def test_pure_stdlib_zero_hashlib_and_exact_integer_reputation(self) -> None:
        src = (Path(__file__).resolve().parent / "graph_indexer.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])

        self.assertNotIn("hashlib", imported)
        self.assertNotIn("hmac", imported)
        stdlib_mods = getattr(sys, "stdlib_module_names", set())
        if stdlib_mods:
            non_stdlib = imported - stdlib_mods
            self.assertEqual(non_stdlib, set(), f"Non-stdlib imports detected: {non_stdlib}")

        # Verify compute_provider_reputation_bps contains zero float literals or float() calls
        for node in tree.body:
            if isinstance(node, ast.FunctionDef) and node.name == "compute_provider_reputation_bps":
                for sub in ast.walk(node):
                    if isinstance(sub, ast.Constant) and isinstance(sub.value, float):
                        self.fail(f"Float constant found in compute_provider_reputation_bps: {sub.value}")
                    if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Name) and sub.func.id == "float":
                        self.fail("float() call found in compute_provider_reputation_bps")

        # Sanity check exact integer bounds
        s_slashed, r_slashed = compute_provider_reputation_bps(
            standing="slashed",
            at_stake_sats=1_000_000,
            jobs_settled_verified=10,
            reexecs_agreed=10,
            unrevealed_commits=0,
            open_disputes_against=0,
            slashes_count=1,
        )
        self.assertEqual(s_slashed, 0)
        self.assertIsInstance(s_slashed, int)
        self.assertIsInstance(r_slashed, int)


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestGraphIndexer)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
