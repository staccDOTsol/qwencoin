#!/usr/bin/env python3
"""Comprehensive test suite for `nat_poller_sdk.py` (Zero-Inbound-Port NAT Provider SDK).

Covers:
  1. Static zero-inbound-port & pure-stdlib posture + loopback-only guard
  2. BIP-340 Schnorr Vector 0 + `p4i/v2` envelope signing, parsing & tamper rejection
  3. 15-second rate limiting, HTTP 429 Retry-After, exponential backoff & cursor persistence
  4. Exact model eligibility (`model_weights_sha256` & `chat_template_sha256`), context hash,
     anti-self-verification & exact-integer stake-weighted VRF committee selection
  5. Local loopback GPU slot queueing, verifier priority, backpressure & live loopback HTTP
  6. End-to-end two-peer `p4i/v2` commit -> reveal -> reexec (honest MATCH, rogue MISMATCH
     with single-token `dispute_step`, and forged reveal rejection)
  7. Crash recovery & idempotent resume across 4 failure modes with ZERO duplicate posts
  8. Pluggable transports (InMemory, Loopback JSON-RPC, Subprocess CLI `shell=False`)
  9. CLI `--self-test` subprocess verification
"""
from __future__ import annotations

import ast
import http.server
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any, Mapping

SDK_DIR = Path(__file__).resolve().parent
if str(SDK_DIR) not in sys.path:
    sys.path.insert(0, str(SDK_DIR))

import nat_poller_sdk as sdk  # noqa: E402


MODEL_A_WEIGHTS = "140d1f59" + "a" * 52 + "a4da"
MODEL_A_TEMPLATE = "b" * 64
MODEL_B_WEIGHTS = "c" * 64
MODEL_B_TEMPLATE = "d" * 64
ANCHOR_HASH = "9" * 64


class FakeClock:
    def __init__(self, start: float = 1_700_000_000.0) -> None:
        self.now = float(start)

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> float:
        self.now += float(seconds)
        return self.now


class SimulatedGraphFeed:
    """In-memory `aichat.fyi/graph/feed.json` mirror + pluggable `graph_post` sink."""

    def __init__(self) -> None:
        self.posts: list[dict[str, Any]] = []
        self.http_requests: list[str] = []
        self.next_status_override: tuple[int, dict[str, str], bytes] | None = None
        self.broadcast_calls: int = 0

    def append_envelope(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        num = len(self.posts) + 1
        env_id = str(envelope["envelope_id"])
        post = {
            "number": num,
            "inscription_id": f"{env_id}i0",
            "text": sdk.format_graph_post_text(envelope),
        }
        self.posts.append(post)
        return post

    def http_get(self, url: str, _headers: Mapping[str, str], _timeout: float) -> tuple[int, dict[str, str], bytes]:
        self.http_requests.append(url)
        if self.next_status_override is not None:
            override = self.next_status_override
            self.next_status_override = None
            return override
        import urllib.parse

        parsed = urllib.parse.urlparse(url)
        qs = dict(urllib.parse.parse_qsl(parsed.query))
        after = int(qs.get("after", "0"))
        count = int(qs.get("count", "100"))
        selected = [p for p in self.posts if p["number"] > after][:count]
        payload = json.dumps({"posts": selected}).encode("utf-8")
        return 200, {"content-type": "application/json"}, payload

    def make_transport(self, *, fail_times: int = 0, crash_after_publish: bool = False) -> Any:
        feed = self

        class _FeedTransport:
            def __init__(self) -> None:
                self._rem_fail = fail_times
                self._crash_once = crash_after_publish

            def broadcast(
                self,
                post_text: str,
                envelope: Mapping[str, Any],
                *,
                idempotency_key: str,
            ) -> dict[str, Any]:
                feed.broadcast_calls += 1
                if self._rem_fail > 0:
                    self._rem_fail -= 1
                    raise RuntimeError("simulated_transient_transport_error")
                post = feed.append_envelope(envelope)
                if self._crash_once:
                    self._crash_once = False
                    raise RuntimeError("SIMULATED_CRASH_AFTER_NETWORK_PUBLISH")
                return {
                    "ok": True,
                    "mode": "sim_feed_transport",
                    "idempotency_key": idempotency_key,
                    "envelope_id": str(envelope["envelope_id"]),
                    "txid": post["inscription_id"],
                }

        return _FeedTransport()


def _make_signer(seed_int: int) -> sdk.EnvelopeSigner:
    return sdk.EnvelopeSigner(seed_int.to_bytes(32, "big"))


def _make_deterministic_executor(prefix: str = "VERIFIED_ANSWER") -> Any:
    def _exec(slot: sdk.LocalGpuSlot, job: Mapping[str, Any]) -> sdk.InferenceResult:
        msgs = job.get("context_messages") or []
        prompt = str(msgs[-1]["content"]) if msgs else ""
        text = f"{prefix}: {prompt} [model={slot.model_id}]"
        lp = [-12, -25, -8, -40]
        out_sha = sdk.default_sha256(text.encode("utf-8")).hex()
        lp_root = sdk.compute_logprob_root(lp)
        pogt_root = sdk.default_sha256(
            f"p4i/v2/pogt|{job['job_id']}|{job['context_sha256']}|{out_sha}".encode("utf-8")
        ).hex()
        return sdk.InferenceResult(
            output_text=text,
            output_sha256=out_sha,
            logprob_root=lp_root,
            logprob_checkpoints_milli=lp,
            pogt_root=pogt_root,
            slot_id=slot.slot_id,
        )

    return _exec


class TestNatPollerSdk(unittest.TestCase):
    def test_zero_inbound_port_posture_and_loopback_guard(self) -> None:
        src = (SDK_DIR / "nat_poller_sdk.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden_imports = {"socket", "socketserver", "http.server", "flask", "fastapi", "aiohttp", "requests"}
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertEqual(imported & forbidden_imports, set(), f"Forbidden server/3p imports: {imported & forbidden_imports}")
        self.assertNotIn(".bind(", src)
        self.assertNotIn(".listen(", src)

        # Valid loopback URLs
        for ok_url in ("http://127.0.0.1:8081", "http://localhost:8082", "http://[::1]:8083"):
            self.assertEqual(sdk.validate_loopback_url(ok_url), ok_url)

        # Non-loopback / wrong scheme URLs strictly rejected
        for bad_url in (
            "http://0.0.0.0:8081",
            "http://192.168.1.50:8081",
            "http://example.com:8081",
            "https://127.0.0.1:8081",
            "file:///etc/hosts",
            "http://127.0.0.1",
        ):
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad_url}"):
                sdk.validate_loopback_url(bad_url)

        # Enforce 15s minimum poll interval
        with self.assertRaises(ValueError):
            sdk.DaemonConfig(provider_id="too-fast", min_poll_interval_sec=5.0)

    def test_bip340_and_p4i_v2_envelopes(self) -> None:
        res = sdk.run_self_test()
        self.assertTrue(res["ok"])
        self.assertEqual(res["bip340_vector0"], "PASS")

        buyer = _make_signer(11)
        job = sdk.build_p4i_job_envelope(
            job_id="job-env-1",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "compute deterministic summary"}],
            anchor_block_hash=ANCHOR_HASH,
            bounty_sats=2_000,
            verifier_bounty_sats=500,
            timestamp=1_700_000_010,
        )
        ok, reason = sdk.verify_envelope(job, require_signature=True)
        self.assertTrue(ok, reason)
        self.assertEqual(reason, "verified_bip340")

        # Graph post wire format round-trip
        post_txt = sdk.format_graph_post_text(job)
        self.assertTrue(post_txt.startswith(sdk.P4I_V2_MARKER))
        parsed = sdk.parse_p4i_envelope_text(post_txt)
        self.assertEqual(parsed, job)

        # Tamper detection on body field
        tampered = dict(job)
        tampered["bounty_sats"] = 9_999_999
        ok_t, reason_t = sdk.verify_envelope(tampered, require_signature=True)
        self.assertFalse(ok_t)
        self.assertEqual(reason_t, "envelope_id_mismatch")

        # Tamper detection on signature bit
        bad_sig = dict(job)
        sig_chars = list(bad_sig["sig_bip340"])
        sig_chars[0] = "0" if sig_chars[0] != "0" else "1"
        bad_sig["sig_bip340"] = "".join(sig_chars)
        ok_s, reason_s = sdk.verify_envelope(bad_sig, require_signature=True)
        self.assertFalse(ok_s)
        self.assertEqual(reason_s, "invalid_bip340_signature")

        # Pluggable custom sha256_fn interoperability
        calls = {"n": 0}

        def custom_sha(data: bytes) -> bytes:
            calls["n"] += 1
            return sdk.default_sha256(data)

        custom_signer = sdk.EnvelopeSigner((17).to_bytes(32, "big"), sha256_fn=custom_sha)
        env = sdk.sign_envelope({"v": sdk.P4I_V2_VERSION, "op": "provider", "actor_pubkey": custom_signer.pubkey_hex}, custom_signer)
        ok_c, _ = sdk.verify_envelope(env, sha256_fn=custom_sha)
        self.assertTrue(ok_c)
        self.assertGreater(calls["n"], 5)

    def test_rate_limit_backoff_and_cursor_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "daemon_state.json"
            clock = FakeClock(1_700_000_000.0)
            feed = SimulatedGraphFeed()
            buyer = _make_signer(21)

            # Seed 2 posts at numbers 1 and 2
            j1 = sdk.build_p4i_job_envelope(
                job_id="job-rl-1",
                buyer_signer=buyer,
                advertised_model_id="other-model",
                model_weights_sha256=MODEL_B_WEIGHTS,
                chat_template_sha256=MODEL_B_TEMPLATE,
                context_messages=[{"role": "user", "content": "hi"}],
                anchor_block_hash=ANCHOR_HASH,
                timestamp=1_700_000_000,
            )
            feed.append_envelope(j1)
            feed.posts.append({"number": 42, "inscription_id": "nonp4i_42i0", "text": "hello graph"})

            slot = sdk.LocalGpuSlot("slot-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8081")
            daemon = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="rl-test", min_poll_interval_sec=15.0),
                signer=_make_signer(22),
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor()),
                transport=sdk.InMemoryGraphPostTransport(),
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )

            # Poll 1 at t=0 succeeds and persists cursor=42
            r1 = daemon.poll_feed_once()
            self.assertTrue(r1["ok"])
            self.assertEqual(r1["cursor_after"], 42)
            self.assertEqual(len(feed.http_requests), 1)
            self.assertIn("order=old", feed.http_requests[0])

            # Poll 2 at t+5s blocked by 15s rate limit (NO outbound HTTP call!)
            clock.advance(5.0)
            r2 = daemon.poll_feed_once()
            self.assertFalse(r2["ok"])
            self.assertTrue(r2["rate_limited"])
            self.assertAlmostEqual(r2["retry_in_sec"], 10.0, places=2)
            self.assertEqual(len(feed.http_requests), 1)

            # Poll 3 at t+14.9s still blocked
            clock.advance(9.9)
            r3 = daemon.poll_feed_once()
            self.assertTrue(r3["rate_limited"])
            self.assertEqual(len(feed.http_requests), 1)

            # Poll 4 at t+15.0s succeeds and requests after=42
            clock.advance(0.1)
            feed.posts.append({"number": 55, "inscription_id": "nonp4i_55i0", "text": "post 55"})
            r4 = daemon.poll_feed_once()
            self.assertTrue(r4["ok"])
            self.assertEqual(r4["cursor_after"], 55)
            self.assertIn("after=42", feed.http_requests[1])

            # HTTP 429 Retry-After=45 respected and persisted across restart!
            clock.advance(15.0)
            feed.next_status_override = (429, {"retry-after": "45"}, b"rate limited")
            r5 = daemon.poll_feed_once()
            self.assertFalse(r5["ok"])
            self.assertTrue(r5["rate_limited"])
            self.assertEqual(r5["retry_in_sec"], 45.0)

            # Cold restart from disk 20s later STILL honors remaining 25s backoff + cursor=55
            clock.advance(20.0)
            restarted = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="rl-test", min_poll_interval_sec=15.0),
                signer=_make_signer(22),
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor()),
                transport=sdk.InMemoryGraphPostTransport(),
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )
            self.assertEqual(restarted.state.cursor_after, 55)
            self.assertAlmostEqual(restarted.seconds_until_next_poll(), 25.0, places=2)
            r6 = restarted.poll_feed_once()
            self.assertTrue(r6["rate_limited"])

            # After 25s more, poll succeeds and clears backoff; test HTTP 503 exponential backoff too
            clock.advance(25.0)
            feed.next_status_override = (503, {}, b"unavailable")
            r7 = restarted.poll_feed_once()
            self.assertFalse(r7["ok"])
            self.assertEqual(r7["http_status"], 503)
            self.assertGreaterEqual(r7["backoff_sec"], 15.0)

            clock.advance(r7["backoff_sec"])
            r8 = restarted.poll_feed_once()
            self.assertTrue(r8["ok"])
            self.assertEqual(restarted.state.consecutive_errors, 0)

    def test_model_eligibility_anti_self_verify_and_vrf_selection(self) -> None:
        worker_signer = _make_signer(31)
        peer_high = _make_signer(32)
        peer_low = _make_signer(33)
        peer_wrong_model = _make_signer(34)

        candidates = [
            sdk.PeerBondRecord(worker_signer.pubkey_hex, 999_999_999, MODEL_A_WEIGHTS, MODEL_A_TEMPLATE),
            sdk.PeerBondRecord(peer_high.pubkey_hex, 900_000, MODEL_A_WEIGHTS, MODEL_A_TEMPLATE),
            sdk.PeerBondRecord(peer_low.pubkey_hex, 100_000, MODEL_A_WEIGHTS, MODEL_A_TEMPLATE),
            sdk.PeerBondRecord(peer_wrong_model.pubkey_hex, 999_999_999, MODEL_B_WEIGHTS, MODEL_A_TEMPLATE),
        ]

        # Across 200 jobs: worker NEVER selected, wrong-model peer NEVER selected, higher bond wins ~90%
        high_wins = 0
        low_wins = 0
        for i in range(200):
            comm = sdk.select_vrf_verifier_committee(
                anchor_block_hash=ANCHOR_HASH,
                job_id=f"job-vrf-{i}",
                model_weights_sha256=MODEL_A_WEIGHTS,
                chat_template_sha256=MODEL_A_TEMPLATE,
                worker_pubkey_hex=worker_signer.pubkey_hex,
                candidates=candidates,
                committee_size=1,
            )
            self.assertEqual(len(comm), 1)
            winner = comm[0]["pubkey_hex"]
            self.assertNotEqual(winner, worker_signer.pubkey_hex)
            self.assertNotEqual(winner, peer_wrong_model.pubkey_hex)
            if winner == peer_high.pubkey_hex:
                high_wins += 1
            elif winner == peer_low.pubkey_hex:
                low_wins += 1
        self.assertGreater(high_wins, low_wins * 3, f"Expected stake-weighted dominance: high={high_wins} low={low_wins}")

        # Verify daemon eligibility reason codes
        buyer = _make_signer(35)
        clock = FakeClock(1_700_001_000.0)
        slot = sdk.LocalGpuSlot("slot-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8081")
        daemon = sdk.NatProviderDaemon(
            config=sdk.DaemonConfig(
                provider_id="elig-check",
                enable_worker_role=False,
                enable_verifier_role=True,
                bond_sats=500_000,
            ),
            signer=worker_signer,
            gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor()),
            transport=sdk.InMemoryGraphPostTransport(),
            peer_directory=candidates,
            clock_fn=clock,
        )

        # 1. Wrong model weights
        job_w = sdk.build_p4i_job_envelope(
            job_id="j-wrong-w",
            buyer_signer=buyer,
            advertised_model_id="other",
            model_weights_sha256=MODEL_B_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "q"}],
            anchor_block_hash=ANCHOR_HASH,
        )
        role, reason, _ = daemon._evaluate_job_eligibility(job_w, clock())
        self.assertIsNone(role)
        self.assertEqual(reason, "SKIP_MODEL_WEIGHTS_MISMATCH")

        # 2. Wrong chat template
        job_t = sdk.build_p4i_job_envelope(
            job_id="j-wrong-t",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_B_TEMPLATE,
            context_messages=[{"role": "user", "content": "q"}],
            anchor_block_hash=ANCHOR_HASH,
        )
        role, reason, _ = daemon._evaluate_job_eligibility(job_t, clock())
        self.assertIsNone(role)
        self.assertEqual(reason, "SKIP_CHAT_TEMPLATE_MISMATCH")

        # 3. Tampered context_sha256
        job_bad_ctx = sdk.build_p4i_job_envelope(
            job_id="j-bad-ctx",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "q"}],
            anchor_block_hash=ANCHOR_HASH,
        )
        job_bad_ctx["context_sha256"] = "0" * 64
        role, reason, _ = daemon._evaluate_job_eligibility(job_bad_ctx, clock())
        self.assertIsNone(role)
        self.assertEqual(reason, "SKIP_CONTEXT_HASH_MISMATCH")

        # 4. Expired deadline
        job_exp = sdk.build_p4i_job_envelope(
            job_id="j-exp",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "q"}],
            anchor_block_hash=ANCHOR_HASH,
            commit_deadline_ts=int(clock() - 10),
        )
        role, reason, _ = daemon._evaluate_job_eligibility(job_exp, clock())
        self.assertIsNone(role)
        self.assertEqual(reason, "SKIP_DEADLINE_EXPIRED")

        # 5. Self-verification forbidden when assigned_worker_pubkey == self
        job_self = sdk.build_p4i_job_envelope(
            job_id="j-self",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "q"}],
            anchor_block_hash=ANCHOR_HASH,
            assigned_worker_pubkey=worker_signer.pubkey_hex,
        )
        role, reason, _ = daemon._evaluate_job_eligibility(job_self, clock())
        self.assertIsNone(role)
        self.assertEqual(reason, "SKIP_SELF_VERIFICATION_FORBIDDEN")

    def test_loopback_gpu_pool_priority_and_live_loopback_http(self) -> None:
        # Spin up an ephemeral loopback mock OpenAI `/v1/chat/completions` server strictly inside the test
        class _MockGpuHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                req_data = json.loads(self.rfile.read(length).decode("utf-8"))
                prompt = req_data["messages"][-1]["content"]
                resp = {
                    "choices": [{"message": {"role": "assistant", "content": f"LOOPBACK_OK:{prompt}"}}],
                    "logprob_checkpoints_milli": [-5, -10],
                }
                raw = json.dumps(resp).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockGpuHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            slot1 = sdk.LocalGpuSlot("gpu-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, f"http://127.0.0.1:{port}")
            pool = sdk.LoopbackGpuSlotPool([slot1], max_queue_depth=2)

            buyer = _make_signer(41)
            job_w = sdk.build_p4i_job_envelope(
                job_id="j-worker",
                buyer_signer=buyer,
                advertised_model_id="inkling-iq4",
                model_weights_sha256=MODEL_A_WEIGHTS,
                chat_template_sha256=MODEL_A_TEMPLATE,
                context_messages=[{"role": "user", "content": "worker_prompt"}],
                anchor_block_hash=ANCHOR_HASH,
            )
            job_v = sdk.build_p4i_job_envelope(
                job_id="j-verifier",
                buyer_signer=buyer,
                advertised_model_id="inkling-iq4",
                model_weights_sha256=MODEL_A_WEIGHTS,
                chat_template_sha256=MODEL_A_TEMPLATE,
                context_messages=[{"role": "user", "content": "verifier_prompt"}],
                anchor_block_hash=ANCHOR_HASH,
            )
            job_extra = sdk.build_p4i_job_envelope(
                job_id="j-overflow",
                buyer_signer=buyer,
                advertised_model_id="inkling-iq4",
                model_weights_sha256=MODEL_A_WEIGHTS,
                chat_template_sha256=MODEL_A_TEMPLATE,
                context_messages=[{"role": "user", "content": "overflow"}],
                anchor_block_hash=ANCHOR_HASH,
            )

            self.assertTrue(pool.enqueue("j-worker", "worker", job_w))
            self.assertTrue(pool.enqueue("j-verifier", "verifier", job_v))
            self.assertFalse(pool.enqueue("j-overflow", "worker", job_extra))  # max_queue_depth=2 enforced

            # Verifier job executes FIRST (priority queue) over real loopback HTTP!
            first = pool.execute_next()
            self.assertIsNotNone(first)
            assert first is not None
            self.assertEqual(first[0], "j-verifier")
            self.assertEqual(first[1], "verifier")
            self.assertEqual(first[2].output_text, "LOOPBACK_OK:verifier_prompt")

            second = pool.execute_next()
            self.assertIsNotNone(second)
            assert second is not None
            self.assertEqual(second[0], "j-worker")
            self.assertEqual(second[2].output_text, "LOOPBACK_OK:worker_prompt")
            self.assertEqual(pool.stats()["slots"][0]["completed"], 2)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_two_peer_commit_reveal_reexec_match_and_mismatch(self) -> None:
        feed = SimulatedGraphFeed()
        clock = FakeClock(1_700_010_000.0)
        buyer = _make_signer(51)
        worker_signer = _make_signer(52)
        verifier_signer = _make_signer(53)

        peers = [
            sdk.PeerBondRecord(worker_signer.pubkey_hex, 500_000, MODEL_A_WEIGHTS, MODEL_A_TEMPLATE),
            sdk.PeerBondRecord(verifier_signer.pubkey_hex, 500_000, MODEL_A_WEIGHTS, MODEL_A_TEMPLATE),
        ]

        slot_w = sdk.LocalGpuSlot("w-slot-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8081")
        slot_v = sdk.LocalGpuSlot("v-slot-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8082")

        worker_daemon = sdk.NatProviderDaemon(
            config=sdk.DaemonConfig(provider_id="worker-nat-home", enable_worker_role=True, enable_verifier_role=False),
            signer=worker_signer,
            gpu_pool=sdk.LoopbackGpuSlotPool([slot_w], executor_fn=_make_deterministic_executor("HONEST")),
            transport=feed.make_transport(),
            peer_directory=peers,
            http_getter=feed.http_get,
            clock_fn=clock,
        )
        verifier_daemon = sdk.NatProviderDaemon(
            config=sdk.DaemonConfig(provider_id="verifier-nat-home", enable_worker_role=False, enable_verifier_role=True),
            signer=verifier_signer,
            gpu_pool=sdk.LoopbackGpuSlotPool([slot_v], executor_fn=_make_deterministic_executor("HONEST")),
            transport=feed.make_transport(),
            peer_directory=peers,
            http_getter=feed.http_get,
            clock_fn=clock,
        )

        # 1. Buyer publishes p4i_job assigned to worker_signer
        job = sdk.build_p4i_job_envelope(
            job_id="job-e2e-match",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "prove same-as-advertised consensus"}],
            anchor_block_hash=ANCHOR_HASH,
            assigned_worker_pubkey=worker_signer.pubkey_hex,
            min_reexec_verifiers=1,
            timestamp=int(clock()),
        )
        feed.append_envelope(job)

        # Tick 1: Both peers poll feed independently, run loopback GPU, broadcast SEALED COMMITS (no reveals yet!)
        worker_daemon.step()
        verifier_daemon.step()

        ops_after_t1 = [sdk.parse_p4i_envelope_text(p["text"])["op"] for p in feed.posts]  # type: ignore[index]
        self.assertEqual(ops_after_t1, ["job", "commit", "commit"])

        # Tick 2 (15s later): Both observe each other's sealed commits -> broadcast REVEALS!
        clock.advance(15.0)
        worker_daemon.step()
        verifier_daemon.step()

        # Tick 3 (15s later): Verifier observes worker's reveal -> verifies opening & broadcasts REEXEC MATCH!
        clock.advance(15.0)
        verifier_daemon.step()

        envelopes = [sdk.parse_p4i_envelope_text(p["text"]) for p in feed.posts]
        self.assertTrue(all(e is not None for e in envelopes))
        for env in envelopes:
            assert env is not None
            ok, reason = sdk.verify_envelope(env, require_signature=True)
            self.assertTrue(ok, f"Envelope {env.get('op')} failed verify: {reason}")

        reexecs = [e for e in envelopes if e and e["op"] == "reexec"]
        self.assertEqual(len(reexecs), 1)
        self.assertEqual(reexecs[0]["verdict"], "MATCH")
        self.assertTrue(reexecs[0]["exact_match"])
        self.assertEqual(reexecs[0]["match_ratio_bps"], 10_000)
        self.assertIsNone(reexecs[0]["dispute_step"])
        self.assertEqual(verifier_daemon.state.jobs["job-e2e-match:verifier"]["stage"], "COMPLETED")
        self.assertEqual(worker_daemon.state.jobs["job-e2e-match:worker"]["stage"], "COMPLETED")

        # 2. Rogue model substitution -> Verifier detects MISMATCH + compact single-token dispute_step!
        rogue_worker = sdk.NatProviderDaemon(
            config=sdk.DaemonConfig(provider_id="rogue-home", enable_worker_role=True, enable_verifier_role=False),
            signer=worker_signer,
            gpu_pool=sdk.LoopbackGpuSlotPool([slot_w], executor_fn=_make_deterministic_executor("CHEAP_SUBSTITUTE")),
            transport=feed.make_transport(),
            peer_directory=peers,
            http_getter=feed.http_get,
            clock_fn=clock,
        )
        job_bad = sdk.build_p4i_job_envelope(
            job_id="job-e2e-mismatch",
            buyer_signer=buyer,
            advertised_model_id="inkling-iq4",
            model_weights_sha256=MODEL_A_WEIGHTS,
            chat_template_sha256=MODEL_A_TEMPLATE,
            context_messages=[{"role": "user", "content": "check model substitution"}],
            anchor_block_hash=ANCHOR_HASH,
            assigned_worker_pubkey=worker_signer.pubkey_hex,
            min_reexec_verifiers=1,
            timestamp=int(clock()),
        )
        feed.append_envelope(job_bad)

        clock.advance(15.0)
        rogue_worker.step()
        verifier_daemon.step()
        clock.advance(15.0)
        rogue_worker.step()
        verifier_daemon.step()
        clock.advance(15.0)
        verifier_daemon.step()

        mismatch_reexecs = [
            e
            for e in (sdk.parse_p4i_envelope_text(p["text"]) for p in feed.posts)
            if e and e["op"] == "reexec" and e["job_id"] == "job-e2e-mismatch"
        ]
        self.assertEqual(len(mismatch_reexecs), 1)
        self.assertEqual(mismatch_reexecs[0]["verdict"], "MISMATCH")
        self.assertEqual(mismatch_reexecs[0]["first_divergent_index"], 0)
        ds = mismatch_reexecs[0]["dispute_step"]
        self.assertIsNotNone(ds)
        self.assertEqual(ds["claimed_token"], "CHEAP_SUBSTITUTE")
        self.assertEqual(ds["verifier_token"], "HONEST")

        # 3. Forged reveal that doesn't open prior commit is strictly rejected!
        forged_reveal = sdk.sign_envelope(
            {
                "v": sdk.P4I_V2_VERSION,
                "op": "reveal",
                "job_id": "job-e2e-mismatch",
                "commit_envelope_id": "0" * 64,
                "role": "worker",
                "actor_pubkey": worker_signer.pubkey_hex,
                "salt_hex": "f" * 64,
                "output_text": "FORGED_AFTER_THE_FACT",
                "output_sha256": sdk.default_sha256(b"FORGED_AFTER_THE_FACT").hex(),
                "logprob_root": sdk.compute_logprob_root([]),
                "logprob_checkpoints_milli": [],
                "pogt_root": "1" * 64,
                "timestamp": int(clock()),
            },
            worker_signer,
        )
        before_dropped = verifier_daemon.state.metrics["malformed_dropped"]
        feed.append_envelope(forged_reveal)
        clock.advance(15.0)
        verifier_daemon.poll_feed_once()
        self.assertEqual(verifier_daemon.state.metrics["malformed_dropped"], before_dropped + 1)

    def test_crash_recovery_and_idempotent_resume_zero_duplicates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            state_path = Path(td) / "crash_state.json"
            feed = SimulatedGraphFeed()
            clock = FakeClock(1_700_020_000.0)
            buyer = _make_signer(61)
            worker_signer = _make_signer(62)

            slot = sdk.LocalGpuSlot("gpu-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8081")
            job = sdk.build_p4i_job_envelope(
                job_id="job-crash-1",
                buyer_signer=buyer,
                advertised_model_id="inkling-iq4",
                model_weights_sha256=MODEL_A_WEIGHTS,
                chat_template_sha256=MODEL_A_TEMPLATE,
                context_messages=[{"role": "user", "content": "survive sudden power loss"}],
                anchor_block_hash=ANCHOR_HASH,
                assigned_worker_pubkey=worker_signer.pubkey_hex,
                commit_deadline_ts=int(clock() + 30),
                timestamp=int(clock()),
            )
            feed.append_envelope(job)

            # --- Crash A: Crash right after polling & queueing BEFORE GPU execution ---
            d1 = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="crash-node", enable_worker_role=True, enable_verifier_role=False),
                signer=worker_signer,
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor("STABLE")),
                transport=feed.make_transport(),
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )
            d1.poll_feed_once()
            self.assertEqual(d1.state.jobs["job-crash-1:worker"]["stage"], "QUEUED")
            # Process "crashes" here (d1 discarded without running GPU!)

            # --- Crash B: Cold restart restores QUEUED job, runs GPU, then crashes AFTER transport
            # published `commit` to feed BEFORE state could mark `SENT`! ---
            d2 = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="crash-node", enable_worker_role=True, enable_verifier_role=False),
                signer=worker_signer,
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor("STABLE")),
                transport=feed.make_transport(crash_after_publish=True),
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )
            self.assertEqual(d2.gpu_pool.queue_depth(), 1)
            ex = d2.process_gpu_queue_once()
            self.assertIsNotNone(ex)
            res_flush = d2.flush_outbox()
            # Transport published to feed, then crashed -> outbox still shows PENDING on disk!
            self.assertEqual(res_flush["failed"], 1)
            self.assertEqual(d2.state.outbox["job-crash-1:worker:commit"]["status"], "PENDING")
            commits_on_feed = [
                p for p in feed.posts if sdk.parse_p4i_envelope_text(p["text"])["op"] == "commit"  # type: ignore[index]
            ]
            self.assertEqual(len(commits_on_feed), 1)
            # Process "crashes" here (d2 discarded!)

            # --- Restart C: Cold restart polls feed, reconciles our already-published commit ->
            # ZERO duplicate commit broadcasts! Also tests transient failure retry on reveal! ---
            clock.advance(30.0)  # Past 15s poll interval AND commit_deadline_ts
            d3 = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="crash-node", enable_worker_role=True, enable_verifier_role=False),
                signer=worker_signer,
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor("STABLE")),
                transport=feed.make_transport(fail_times=2),  # Reveal fails twice before succeeding
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )
            d3.poll_feed_once()
            # Reconciled PENDING commit directly to CONFIRMED_ON_FEED!
            self.assertEqual(d3.state.outbox["job-crash-1:worker:commit"]["status"], "CONFIRMED_ON_FEED")
            self.assertGreaterEqual(d3.state.metrics["recoveries_reconciled"], 1)

            # Flush 1 & 2 fail on reveal (commit NOT re-sent!)
            f1 = d3.flush_outbox()
            self.assertEqual(f1["sent"], 0)
            self.assertEqual(f1["failed"], 1)
            f2 = d3.flush_outbox()
            self.assertEqual(f2["sent"], 0)
            self.assertEqual(f2["failed"], 1)

            # Flush 3 succeeds on reveal!
            f3 = d3.flush_outbox()
            self.assertEqual(f3["sent"], 1)
            self.assertEqual(f3["failed"], 0)

            # Repeated flushes and another cold restart broadcast ZERO duplicates!
            f4 = d3.flush_outbox()
            self.assertEqual(f4["sent"], 0)

            d4 = sdk.NatProviderDaemon(
                config=sdk.DaemonConfig(provider_id="crash-node", enable_worker_role=True, enable_verifier_role=False),
                signer=worker_signer,
                gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor("STABLE")),
                transport=feed.make_transport(),
                state=sdk.DurableDaemonState(state_path),
                http_getter=feed.http_get,
                clock_fn=clock,
            )
            clock.advance(15.0)
            d4.step()
            d4.step()

            all_envs = [sdk.parse_p4i_envelope_text(p["text"]) for p in feed.posts]
            commit_envs = [e for e in all_envs if e and e["op"] == "commit"]
            reveal_envs = [e for e in all_envs if e and e["op"] == "reveal"]
            self.assertEqual(len(commit_envs), 1, f"Duplicate commits found: {len(commit_envs)}")
            self.assertEqual(len(reveal_envs), 1, f"Duplicate reveals found: {len(reveal_envs)}")
            self.assertEqual(d4.state.jobs["job-crash-1:worker"]["stage"], "COMPLETED")

    def test_pluggable_loopback_rpc_and_subprocess_transports(self) -> None:
        # 1. Loopback JSON-RPC transport test against local ephemeral server
        seen_rpc: list[dict[str, Any]] = []

        class _MockRpcHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                seen_rpc.append(body)
                raw = json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": "rpc_tx_abc123"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, _fmt: str, *_args: Any) -> None:
                return

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockRpcHandler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(ValueError):
                sdk.LoopbackRpcGraphPostTransport("http://0.0.0.0:9332")

            rpc_tx = sdk.LoopbackRpcGraphPostTransport(f"http://127.0.0.1:{port}")
            env = {"envelope_id": "a" * 64, "op": "commit"}
            receipt = rpc_tx.broadcast("P4I/2:{}", env, idempotency_key="job1:worker:commit")
            self.assertTrue(receipt["ok"])
            self.assertEqual(receipt["txid"], "rpc_tx_abc123")
            self.assertEqual(seen_rpc[0]["method"], "graph_post")
        finally:
            srv.shutdown()
            srv.server_close()

        # 2. Subprocess CLI transport (`shell=False`)
        cli_tx = sdk.SubprocessGraphPostTransport(
            [sys.executable, "-B", "-c", "import sys; print('cli_tx_' + str(len(sys.argv[1])))"]
        )
        cli_receipt = cli_tx.broadcast("P4I/2:{\"op\":\"commit\"}", {"envelope_id": "b" * 64, "op": "commit"}, idempotency_key="k1")
        self.assertTrue(cli_receipt["ok"])
        self.assertTrue(cli_receipt["txid"].startswith("cli_tx_"))

    def test_logprob_margin_and_run_forever_loop(self) -> None:
        # Divergent token fails greedy replay AND ignores self-reported logprobs alone
        res_fail = sdk.compare_outputs_exact(
            "alpha beta gamma",
            "alpha delta gamma",
            worker_logprobs_milli=[-10, -20, -30],
            verifier_logprobs_milli=[-10, -20, -30],
        )
        self.assertEqual(res_fail["verdict"], "MISMATCH")
        self.assertEqual(res_fail["first_divergent_index"], 1)

        # Genuine cross-hardware near-tie passes when teacher-forced gap <= eps_margin_milli (250)
        res_tie = sdk.compare_outputs_exact(
            "alpha beta gamma",
            "alpha delta gamma",
            teacher_forced_gaps_milli=[0, 120, 0],
            eps_margin_milli=250,
        )
        self.assertEqual(res_tie["verdict"], "MATCH")
        self.assertEqual(res_tie["match_mode"], "logprob_margin")
        self.assertEqual(res_tie["max_logprob_gap_milli"], 120)

        # Large teacher-forced gap (> 250 milli-nats) strictly rejects with dispute_step
        res_bad_gap = sdk.compare_outputs_exact(
            "alpha beta gamma",
            "alpha delta gamma",
            teacher_forced_gaps_milli=[0, 1800, 0],
            eps_margin_milli=250,
        )
        self.assertEqual(res_bad_gap["verdict"], "MISMATCH")
        self.assertEqual(res_bad_gap["dispute_step"]["max_logprob_gap_milli"], 1800)

        # Daemon run_forever executes bounded ticks with zero inbound ports
        clock = FakeClock(1_700_030_000.0)
        feed = SimulatedGraphFeed()
        slot = sdk.LocalGpuSlot("gpu-0", "inkling-iq4", MODEL_A_WEIGHTS, MODEL_A_TEMPLATE, "http://127.0.0.1:8081")
        daemon = sdk.NatProviderDaemon(
            config=sdk.DaemonConfig(provider_id="loop-node", min_poll_interval_sec=15.0),
            signer=_make_signer(77),
            gpu_pool=sdk.LoopbackGpuSlotPool([slot], executor_fn=_make_deterministic_executor()),
            transport=sdk.InMemoryGraphPostTransport(),
            http_getter=feed.http_get,
            clock_fn=clock,
        )
        slept: list[float] = []

        def _fake_sleep(sec: float) -> None:
            slept.append(sec)
            clock.advance(sec)

        ticks = daemon.run_forever(max_ticks=2, sleep_fn=_fake_sleep)
        self.assertEqual(ticks, 2)
        self.assertEqual(len(slept), 1)
        self.assertGreaterEqual(slept[0], 15.0)
        self.assertEqual(daemon.status()["network_posture"]["inbound_ports_required"], 0)

    def test_cli_self_test_subprocess(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(SDK_DIR / "nat_poller_sdk.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["inbound_ports_required"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
