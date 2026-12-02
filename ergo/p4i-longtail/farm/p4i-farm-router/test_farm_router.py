#!/usr/bin/env python3
"""Comprehensive unit, adversarial invariant, and concurrency tests for `farm_router.py`.

Run with:
    python -B test_farm_router.py
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import contextlib
import hashlib
import io
import json
import math
import unittest

import farm_router as fr


PIN_IQ4 = fr.CANONICAL_MODEL_PINS["staccs/Inkling-2-Mini-QWork-IQ4"]
PIN_Q8 = fr.CANONICAL_MODEL_PINS["staccs/Inkling-2-Mini-QWork-Q8"]
PIN_QWEN35 = {
    "model_weights_sha256": hashlib.sha256(b"weights|qwen35-9b").hexdigest(),
    "chat_template_sha256": hashlib.sha256(b"template|qwen35-9b").hexdigest(),
}
ALT_TEMPLATE_SHA = hashlib.sha256(b"template|inkling-v2-modified").hexdigest()


def _make_slot(
    slot_id: str,
    *,
    port: int,
    pubkey: str | None = None,
    model_id: str = "staccs/Inkling-2-Mini-QWork-IQ4",
    weights_sha: str | None = None,
    template_sha: str | None = None,
    max_concurrency: int = 1,
    max_in_flight: int = 4,
    bond_sats: int = 100_000,
    healthy: bool = True,
    draining: bool = False,
    endpoint: str | None = None,
) -> fr.FarmSlot:
    return fr.FarmSlot(
        slot_id=slot_id,
        pubkey=pubkey or fr.deterministic_demo_pubkey(slot_id),
        endpoint=endpoint or f"http://127.0.0.1:{port}/v1",
        advertised_model_id=model_id,
        model_weights_sha256=weights_sha or PIN_IQ4["model_weights_sha256"],
        chat_template_sha256=template_sha or PIN_IQ4["chat_template_sha256"],
        max_concurrency=max_concurrency,
        max_in_flight=max_in_flight,
        bond_sats=bond_sats,
        healthy=healthy,
        draining=draining,
    )


def _make_job(
    job_id: str = "job-test-1",
    *,
    weights_sha: str | None = None,
    template_sha: str | None = None,
    model_id: str = "staccs/Inkling-2-Mini-QWork-IQ4",
    context_messages: tuple[dict[str, str], ...] = (),
    prompt: str = "",
    min_reexec_verifiers: int = 1,
    require_tiebreaker: bool = False,
    min_bond_sats: int = 0,
    buyer_pubkey: str = "",
    anchor_block_hash: str = "",
    preferred_worker_slot_id: str | None = None,
    preferred_verifier_slot_ids: tuple[str, ...] = (),
    preferred_tiebreaker_slot_id: str | None = None,
    exclude_slot_ids: tuple[str, ...] = (),
    exclude_pubkeys: tuple[str, ...] = (),
) -> fr.P4IJobRequest:
    return fr.P4IJobRequest(
        job_id=job_id,
        advertised_model_id=model_id,
        model_weights_sha256=weights_sha or PIN_IQ4["model_weights_sha256"],
        chat_template_sha256=template_sha or PIN_IQ4["chat_template_sha256"],
        context_messages=context_messages,
        prompt=prompt,
        min_reexec_verifiers=min_reexec_verifiers,
        require_tiebreaker=require_tiebreaker,
        min_bond_sats=min_bond_sats,
        buyer_pubkey=buyer_pubkey,
        anchor_block_hash=anchor_block_hash,
        preferred_worker_slot_id=preferred_worker_slot_id,
        preferred_verifier_slot_ids=preferred_verifier_slot_ids,
        preferred_tiebreaker_slot_id=preferred_tiebreaker_slot_id,
        exclude_slot_ids=exclude_slot_ids,
        exclude_pubkeys=exclude_pubkeys,
    )


class TestHardConsensusInvariants(unittest.TestCase):
    """Fail-closed enforcement of anti-self-verification and identical model-pin rules."""

    def test_fail_closed_zero_and_single_slot(self) -> None:
        empty_router = fr.FarmRouter()
        with self.assertRaises(fr.FarmRoutingError) as ctx0:
            empty_router.route_job(_make_job("job-empty"))
        self.assertEqual(ctx0.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

        one_slot_router = fr.create_reference_inkling_farm(slots_count=1)
        summary = one_slot_router.model_pool_summary()
        self.assertFalse(summary["model_pools"][0]["consensus_ready"])
        self.assertFalse(summary["model_pools"][0]["tiebreaker_ready"])

        with self.assertRaises(fr.FarmRoutingError) as ctx1:
            one_slot_router.route_job(_make_job("job-single"))
        self.assertEqual(ctx1.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_fail_closed_weights_mismatch_same_template(self) -> None:
        """Inkling-IQ4 + Inkling-Q8 share chat_template_sha256 but differ in model_weights_sha256."""
        router = fr.FarmRouter()
        router.register_slot(_make_slot("slot-iq4", port=8081, weights_sha=PIN_IQ4["model_weights_sha256"]))
        router.register_slot(
            _make_slot(
                "slot-q8",
                port=8082,
                model_id="staccs/Inkling-2-Mini-QWork-Q8",
                weights_sha=PIN_Q8["model_weights_sha256"],
                template_sha=PIN_Q8["chat_template_sha256"],
            )
        )
        self.assertEqual(PIN_IQ4["chat_template_sha256"], PIN_Q8["chat_template_sha256"])

        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-cross-weights"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_fail_closed_template_mismatch_same_weights(self) -> None:
        """Identical model_weights_sha256 with differing chat_template_sha256 MUST fail closed."""
        router = fr.FarmRouter()
        router.register_slot(_make_slot("slot-t1", port=8081, template_sha=PIN_IQ4["chat_template_sha256"]))
        router.register_slot(_make_slot("slot-t2", port=8082, template_sha=ALT_TEMPLATE_SHA))

        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-cross-template"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_fail_closed_duplicate_pubkey_sybil_alias(self) -> None:
        """Two distinct slots/ports sharing one pubkey count as 1 peer -> MUST fail closed."""
        shared_pub = fr.deterministic_demo_pubkey("shared-operator-key")
        router = fr.FarmRouter()
        router.register_slot(_make_slot("slot-a", port=8081, pubkey=shared_pub))
        router.register_slot(_make_slot("slot-b", port=8082, pubkey=shared_pub))

        summary = router.model_pool_summary()["model_pools"][0]
        self.assertEqual(summary["total_slots"], 2)
        self.assertEqual(summary["distinct_pubkeys_eligible"], 1)
        self.assertFalse(summary["consensus_ready"])

        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-dup-pubkey"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_fail_closed_duplicate_endpoint_alias(self) -> None:
        """Two distinct slot IDs and pubkeys pointing to the same normalized endpoint fail closed."""
        router = fr.FarmRouter()
        router.register_slot(_make_slot("slot-a", port=8081, endpoint="http://127.0.0.1:8081/v1"))
        router.register_slot(_make_slot("slot-b", port=8081, endpoint="HTTP://127.0.0.1:8081/v1/"))

        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-dup-endpoint"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_fail_closed_zero_verifiers_rejected(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=4)
        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-no-verifiers", min_reexec_verifiers=0))
        self.assertEqual(ctx.exception.code, "INVALID_CONSENSUS_CONFIG")

    def test_fail_closed_unhealthy_draining_underbonded_saturated(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=2)

        # Unhealthy peer
        router.set_slot_health("farm-inkling-iq4-2", False, reason="oom")
        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-unhealthy"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")
        router.set_slot_health("farm-inkling-iq4-2", True)

        # Draining peer
        router.set_slot_draining("farm-inkling-iq4-2", True)
        with self.assertRaises(fr.FarmRoutingError) as ctx2:
            router.route_job(_make_job("job-draining"))
        self.assertEqual(ctx2.exception.code, "INSUFFICIENT_DISTINCT_PEERS")
        router.set_slot_draining("farm-inkling-iq4-2", False)

        # Under-bonded peer
        router.get_slot("farm-inkling-iq4-2").bond_sats = 50_000
        with self.assertRaises(fr.FarmRoutingError) as ctx3:
            router.route_job(_make_job("job-bond", min_bond_sats=100_000))
        self.assertEqual(ctx3.exception.code, "INSUFFICIENT_DISTINCT_PEERS")
        router.get_slot("farm-inkling-iq4-2").bond_sats = 100_000

        # Saturated peer (max_in_flight reached)
        s2 = router.get_slot("farm-inkling-iq4-2")
        s2.in_flight = s2.max_in_flight
        with self.assertRaises(fr.FarmRoutingError) as ctx4:
            router.route_job(_make_job("job-saturated"))
        self.assertEqual(ctx4.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_preferred_peer_anti_self_verification_and_pin_guards(self) -> None:
        shared_pub = fr.deterministic_demo_pubkey("shared-key")
        router = fr.FarmRouter()
        router.register_slot(_make_slot("w1", port=8081, pubkey=shared_pub))
        router.register_slot(_make_slot("w2-same-key", port=8082, pubkey=shared_pub))
        router.register_slot(_make_slot("v-ok", port=8083))
        router.register_slot(_make_slot("v-wrong-weights", port=8084, weights_sha=PIN_Q8["model_weights_sha256"]))
        router.register_slot(_make_slot("v-wrong-template", port=8085, template_sha=ALT_TEMPLATE_SHA))

        # Exact same slot for worker and verifier -> SELF_VERIFICATION_FORBIDDEN
        with self.assertRaises(fr.FarmRoutingError) as c1:
            router.route_job(
                _make_job("j1", preferred_worker_slot_id="w1", preferred_verifier_slot_ids=("w1",))
            )
        self.assertEqual(c1.exception.code, "SELF_VERIFICATION_FORBIDDEN")

        # Different slot IDs but identical pubkey -> SELF_VERIFICATION_FORBIDDEN
        with self.assertRaises(fr.FarmRoutingError) as c2:
            router.route_job(
                _make_job("j2", preferred_worker_slot_id="w1", preferred_verifier_slot_ids=("w2-same-key",))
            )
        self.assertEqual(c2.exception.code, "SELF_VERIFICATION_FORBIDDEN")

        # Preferred verifier with wrong weights -> MODEL_WEIGHTS_MISMATCH
        with self.assertRaises(fr.FarmRoutingError) as c3:
            router.route_job(
                _make_job("j3", preferred_worker_slot_id="w1", preferred_verifier_slot_ids=("v-wrong-weights",))
            )
        self.assertEqual(c3.exception.code, "MODEL_WEIGHTS_MISMATCH")

        # Preferred verifier with wrong chat template -> CHAT_TEMPLATE_MISMATCH
        with self.assertRaises(fr.FarmRoutingError) as c4:
            router.route_job(
                _make_job("j4", preferred_worker_slot_id="w1", preferred_verifier_slot_ids=("v-wrong-template",))
            )
        self.assertEqual(c4.exception.code, "CHAT_TEMPLATE_MISMATCH")

        # Valid distinct same-pin pair succeeds
        asgn = router.route_job(
            _make_job("j5", preferred_worker_slot_id="w1", preferred_verifier_slot_ids=("v-ok",))
        )
        self.assertTrue(asgn.invariant_verified)
        self.assertEqual(asgn.worker.slot_id, "w1")
        self.assertEqual(asgn.verifiers[0].slot_id, "v-ok")

    def test_buyer_self_serve_excluded(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=2)
        buyer_pub = router.get_slot("farm-inkling-iq4-1").pubkey
        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-buyer-self", buyer_pubkey=buyer_pub))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

    def test_tiebreaker_peer_c_upfront_and_escalated(self) -> None:
        # 2-slot farm: A/B works, but upfront C and escalated C MUST fail closed
        r2 = fr.create_reference_inkling_farm(slots_count=2)
        with self.assertRaises(fr.FarmRoutingError) as c_up:
            r2.route_job(_make_job("job-tb-upfront-fail", require_tiebreaker=True))
        self.assertEqual(c_up.exception.code, "INSUFFICIENT_TIEBREAKER_PEERS")

        asgn2 = r2.route_job(_make_job("job-ab-ok"))
        r2.complete_assignment(asgn2.assignment_id)
        with self.assertRaises(fr.FarmRoutingError) as c_esc:
            r2.escalate_tiebreaker(asgn2.assignment_id)
        self.assertEqual(c_esc.exception.code, "INSUFFICIENT_TIEBREAKER_PEERS")

        # 3-slot farm where slot 3 reuses slot 1's pubkey -> escalated C fails closed
        r3_alias = fr.FarmRouter()
        pub_a = fr.deterministic_demo_pubkey("pub-a")
        pub_b = fr.deterministic_demo_pubkey("pub-b")
        r3_alias.register_slot(_make_slot("s1", port=8081, pubkey=pub_a))
        r3_alias.register_slot(_make_slot("s2", port=8082, pubkey=pub_b))
        r3_alias.register_slot(_make_slot("s3-dup-a", port=8083, pubkey=pub_a))
        asgn_alias = r3_alias.route_job(_make_job("job-alias-ab"))
        with self.assertRaises(fr.FarmRoutingError) as c_alias:
            r3_alias.escalate_tiebreaker(asgn_alias.assignment_id)
        self.assertEqual(c_alias.exception.code, "INSUFFICIENT_TIEBREAKER_PEERS")

        # 4-slot homogeneous farm: upfront A/B/C and escalated A/B -> C both verify strictly
        r4 = fr.create_reference_inkling_farm(slots_count=4)
        asgn_abc = r4.route_job(_make_job("job-abc-upfront", require_tiebreaker=True))
        self.assertIsNotNone(asgn_abc.tiebreaker)
        peers = asgn_abc.all_peers()
        self.assertEqual(len(peers), 3)
        self.assertEqual(len({p.slot_id for p in peers}), 3)
        self.assertEqual(len({p.pubkey for p in peers}), 3)
        self.assertEqual(len({p.normalized_endpoint for p in peers}), 3)
        ok, reason = fr.verify_consensus_assignment(
            expected_model_weights_sha256=PIN_IQ4["model_weights_sha256"],
            expected_chat_template_sha256=PIN_IQ4["chat_template_sha256"],
            worker=asgn_abc.worker,
            verifiers=asgn_abc.verifiers,
            tiebreaker=asgn_abc.tiebreaker,
        )
        self.assertTrue(ok, reason)

        # Escalation after A/B completion
        asgn_ab = r4.route_job(_make_job("job-ab-then-c"))
        r4.complete_assignment(asgn_ab.assignment_id)
        # Attempting to force Worker A as tie-breaker MUST fail with SELF_VERIFICATION_FORBIDDEN
        with self.assertRaises(fr.FarmRoutingError) as c_self_tb:
            r4.escalate_tiebreaker(asgn_ab.assignment_id, preferred_slot_id=asgn_ab.worker.slot_id)
        self.assertEqual(c_self_tb.exception.code, "SELF_VERIFICATION_FORBIDDEN")

        tb = r4.escalate_tiebreaker(asgn_ab.assignment_id)
        self.assertNotIn(tb.slot_id, {asgn_ab.worker.slot_id, asgn_ab.verifiers[0].slot_id})
        self.assertNotIn(tb.pubkey, {asgn_ab.worker.pubkey, asgn_ab.verifiers[0].pubkey})
        self.assertEqual(tb.model_weights_sha256, PIN_IQ4["model_weights_sha256"])
        self.assertEqual(tb.chat_template_sha256, PIN_IQ4["chat_template_sha256"])

        # Double escalation rejected
        with self.assertRaises(fr.FarmRoutingError) as c_dbl:
            r4.escalate_tiebreaker(asgn_ab.assignment_id)
        self.assertEqual(c_dbl.exception.code, "TIEBREAKER_ALREADY_ASSIGNED")

    def test_bipartite_feasibility_lookahead_avoids_dead_end(self) -> None:
        """Even if an aliased bridge slot has the warmest KV prefix, router avoids stranding Peer B."""
        pub1 = fr.deterministic_demo_pubkey("p1")
        pub2 = fr.deterministic_demo_pubkey("p2")
        router = fr.FarmRouter()
        router.register_slot(_make_slot("s1-p1-e1", port=8081, pubkey=pub1, endpoint="http://127.0.0.1:8081/v1"))
        router.register_slot(_make_slot("s2-p2-e1", port=8081, pubkey=pub2, endpoint="http://127.0.0.1:8081/v1"))
        router.register_slot(_make_slot("s3-p2-e2", port=8082, pubkey=pub2, endpoint="http://127.0.0.1:8082/v1"))

        # Warm the trap bridge slot (s2-p2-e1) so it has the highest raw score
        msgs = ({"role": "system", "content": "shared system prompt " * 20},)
        router.warm_slot_prefix("s2-p2-e1", context_messages=msgs)

        # Router MUST avoid picking s2-p2-e1 (which would block both s1-p1-e1 and s3-p2-e2)
        asgn = router.route_job(_make_job("job-bipartite", context_messages=msgs))
        chosen_ids = {asgn.worker.slot_id, asgn.verifiers[0].slot_id}
        self.assertEqual(chosen_ids, {"s1-p1-e1", "s3-p2-e2"})
        self.assertTrue(asgn.invariant_verified)


class TestPrefixCacheQueueAndEwmaScoring(unittest.TestCase):
    """Verify KV prefix-cache affinity, least-in-flight load balancing, EWMA TTFT, and circuit breaker."""

    def test_prefix_block_chaining_template_and_divergence(self) -> None:
        sys_msg = {"role": "system", "content": "deterministic consensus tool specification " * 8}
        msgs_a = (sys_msg, {"role": "user", "content": "question alpha about merkle step zero"})
        msgs_b = (sys_msg, {"role": "user", "content": "question beta about qwork header bits"})

        h_a = fr.compute_prefix_block_hashes(
            chat_template_sha256=PIN_IQ4["chat_template_sha256"],
            context_messages=msgs_a,
            block_size_tokens=8,
        )
        h_b = fr.compute_prefix_block_hashes(
            chat_template_sha256=PIN_IQ4["chat_template_sha256"],
            context_messages=msgs_b,
            block_size_tokens=8,
        )
        h_other_tmpl = fr.compute_prefix_block_hashes(
            chat_template_sha256=ALT_TEMPLATE_SHA,
            context_messages=msgs_a,
            block_size_tokens=8,
        )

        # Leading system blocks match identically; divergent user turn differs from divergence onward
        self.assertGreaterEqual(len(h_a), 5)
        self.assertEqual(h_a[:3], h_b[:3])
        self.assertNotEqual(h_a[-1], h_b[-1])
        # Different chat template produces zero matching blocks even on block 0
        self.assertNotEqual(h_a[0], h_other_tmpl[0])

    def test_multiturn_kv_prefix_affinity_routes_to_warm_slots(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=4)
        sys_prompt = {"role": "system", "content": "Canonical verifiable inference harness rules. " * 12}
        turn1_msgs = (sys_prompt, {"role": "user", "content": "Explain BIP-340 Schnorr signature verification."})

        # Warm ONLY slots 3 and 4 explicitly
        router.warm_slot_prefix("farm-inkling-iq4-3", context_messages=turn1_msgs)
        router.warm_slot_prefix("farm-inkling-iq4-4", context_messages=turn1_msgs)

        turn2_msgs = turn1_msgs + (
            {"role": "assistant", "content": "BIP-340 uses x-only secp256k1 keys and tagged hashes."},
            {"role": "user", "content": "Now compute the next verification step."},
        )
        asgn = router.route_job(_make_job("job-warm-turn2", context_messages=turn2_msgs))

        self.assertEqual({asgn.worker.slot_id, asgn.verifiers[0].slot_id}, {"farm-inkling-iq4-3", "farm-inkling-iq4-4"})
        self.assertGreater(asgn.worker.score.prefix_affinity_score, 0.5)
        self.assertGreater(asgn.verifiers[0].score.prefix_affinity_score, 0.5)

    def test_prefix_cache_lru_and_ttl_eviction(self) -> None:
        fake_now = [100.0]
        cache = fr.SlotPrefixCache(max_blocks=3, ttl_sec=60.0, clock_fn=lambda: fake_now[0])
        cache.record_prefix(["b0", "b1", "b2"])
        self.assertEqual(cache.longest_prefix_match(["b0", "b1", "b2"]), (3, 3))

        # Adding 4th block evicts LRU ("b0"), breaking contiguous prefix from block 0
        cache.record_prefix(["b3"])
        self.assertEqual(len(cache), 3)
        self.assertEqual(cache.longest_prefix_match(["b0", "b1", "b2"]), (0, 3))
        self.assertEqual(cache.longest_prefix_match(["b1", "b2", "b3"]), (3, 3))

        # Advancing clock past TTL expires all blocks
        fake_now[0] += 61.0
        self.assertEqual(cache.longest_prefix_match(["b1", "b2", "b3"]), (0, 3))
        self.assertEqual(len(cache), 0)

    def test_least_in_flight_queue_depth_balancing(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=4)
        asgn1 = router.route_job(_make_job("job-q1", prompt="first independent prompt"))
        pair1 = {asgn1.worker.slot_id, asgn1.verifiers[0].slot_id}

        # While job-q1 is still in-flight, job-q2 MUST prefer the 2 idle slots
        asgn2 = router.route_job(_make_job("job-q2", prompt="second independent prompt"))
        pair2 = {asgn2.worker.slot_id, asgn2.verifiers[0].slot_id}
        self.assertEqual(len(pair1 & pair2), 0)
        self.assertEqual(len(pair1 | pair2), 4)

        # Every slot now has in_flight == 1
        for slot_info in router.list_slots():
            self.assertEqual(slot_info["in_flight"], 1)

        router.complete_assignment(asgn1.assignment_id)
        router.complete_assignment(asgn2.assignment_id)
        for slot_info in router.list_slots():
            self.assertEqual(slot_info["in_flight"], 0)

    def test_ewma_ttft_math_and_latency_preference(self) -> None:
        cfg = fr.ScoringConfig(ewma_alpha=0.25)
        router = fr.create_reference_inkling_farm(slots_count=4, config=cfg)

        # Verify exact EWMA recurrence
        t1 = router.record_ttft("farm-inkling-iq4-1", 400.0)
        self.assertAlmostEqual(t1, 400.0)
        t2 = router.record_ttft("farm-inkling-iq4-1", 200.0)
        self.assertAlmostEqual(t2, 0.25 * 200.0 + 0.75 * 400.0)  # 350.0

        # Make slots 3 & 4 significantly faster than slots 1 & 2
        router.record_ttft("farm-inkling-iq4-2", 900.0)
        router.record_ttft("farm-inkling-iq4-3", 55.0)
        router.record_ttft("farm-inkling-iq4-4", 75.0)

        asgn = router.route_job(_make_job("job-latency", prompt="cold prompt latency race"))
        self.assertEqual(asgn.worker.slot_id, "farm-inkling-iq4-3")
        self.assertEqual(asgn.verifiers[0].slot_id, "farm-inkling-iq4-4")
        self.assertGreater(asgn.worker.score.ewma_ttft_score, 0.85)

        # Reject invalid TTFT observations
        for bad in (0.0, -10.0, math.nan, math.inf):
            with self.assertRaises(fr.FarmRoutingError):
                router.record_ttft("farm-inkling-iq4-1", bad)

    def test_circuit_breaker_quarantines_failing_slot(self) -> None:
        cfg = fr.ScoringConfig(circuit_breaker_failures=2)
        router = fr.create_reference_inkling_farm(slots_count=2, config=cfg)

        for idx in range(2):
            asgn = router.route_job(_make_job(f"job-cb-{idx}", preferred_worker_slot_id="farm-inkling-iq4-1"))
            res1 = router.complete_slot_execution(asgn.assignment_id, "farm-inkling-iq4-1", success=False)
            router.complete_slot_execution(asgn.assignment_id, "farm-inkling-iq4-2", ttft_ms=120.0, success=True)
            if idx == 1:
                self.assertTrue(res1["circuit_tripped"])

        # Slot 1 is now quarantined -> only 1 healthy slot left -> MUST fail closed
        self.assertFalse(router.get_slot("farm-inkling-iq4-1").healthy)
        with self.assertRaises(fr.FarmRoutingError) as ctx:
            router.route_job(_make_job("job-cb-after"))
        self.assertEqual(ctx.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

        # Manual recovery restores consensus readiness
        router.set_slot_health("farm-inkling-iq4-1", True)
        asgn_ok = router.route_job(_make_job("job-cb-recovered"))
        self.assertTrue(asgn_ok.invariant_verified)


class TestMixedFarmEnvelopeVrfAndConcurrency(unittest.TestCase):
    """Mixed-model isolation, p4i/v2 envelope adapter, VRF determinism, and thread safety."""

    def test_mixed_farm_model_isolation(self) -> None:
        router = fr.FarmRouter()
        # 2x Inkling-IQ4 + 2x Qwen3.5-9B + 1x Inkling-Q8 (insufficient for consensus)
        router.register_slots(
            [
                _make_slot("iq4-1", port=8081),
                _make_slot("iq4-2", port=8082),
                _make_slot(
                    "qwen35-1",
                    port=8083,
                    model_id="Qwen3.5-9B",
                    weights_sha=PIN_QWEN35["model_weights_sha256"],
                    template_sha=PIN_QWEN35["chat_template_sha256"],
                ),
                _make_slot(
                    "qwen35-2",
                    port=8084,
                    model_id="Qwen3.5-9B",
                    weights_sha=PIN_QWEN35["model_weights_sha256"],
                    template_sha=PIN_QWEN35["chat_template_sha256"],
                ),
                _make_slot(
                    "q8-solo",
                    port=8085,
                    model_id="staccs/Inkling-2-Mini-QWork-Q8",
                    weights_sha=PIN_Q8["model_weights_sha256"],
                    template_sha=PIN_Q8["chat_template_sha256"],
                ),
            ]
        )

        a_iq4 = router.route_job(_make_job("job-mix-iq4"))
        self.assertEqual({a_iq4.worker.slot_id, a_iq4.verifiers[0].slot_id}, {"iq4-1", "iq4-2"})

        a_qwen = router.route_job(
            _make_job(
                "job-mix-qwen",
                model_id="Qwen3.5-9B",
                weights_sha=PIN_QWEN35["model_weights_sha256"],
                template_sha=PIN_QWEN35["chat_template_sha256"],
            )
        )
        self.assertEqual({a_qwen.worker.slot_id, a_qwen.verifiers[0].slot_id}, {"qwen35-1", "qwen35-2"})

        with self.assertRaises(fr.FarmRoutingError) as ctx_q8:
            router.route_job(
                _make_job(
                    "job-mix-q8-solo",
                    model_id="staccs/Inkling-2-Mini-QWork-Q8",
                    weights_sha=PIN_Q8["model_weights_sha256"],
                    template_sha=PIN_Q8["chat_template_sha256"],
                )
            )
        self.assertEqual(ctx_q8.exception.code, "INSUFFICIENT_DISTINCT_PEERS")

        pools = {p["model_weights_sha256"]: p for p in router.model_pool_summary()["model_pools"]}
        self.assertTrue(pools[PIN_IQ4["model_weights_sha256"]]["consensus_ready"])
        self.assertTrue(pools[PIN_QWEN35["model_weights_sha256"]]["consensus_ready"])
        self.assertFalse(pools[PIN_Q8["model_weights_sha256"]]["consensus_ready"])

    def test_from_p4i_envelope_and_vrf_tiebreak_determinism(self) -> None:
        env = {
            "v": "p4i/v2",
            "op": "job",
            "job_id": "job-env-42",
            "buyer_pubkey": fr.deterministic_demo_pubkey("external-buyer"),
            "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
            "model_weights_sha256": PIN_IQ4["model_weights_sha256"],
            "chat_template_sha256": PIN_IQ4["chat_template_sha256"],
            "context_messages": [{"role": "user", "content": "Compute merkle root"}],
            "min_reexec_verifiers": 1,
            "anchor_block_hash": hashlib.sha256(b"block-height-777").hexdigest(),
        }
        job = fr.P4IJobRequest.from_p4i_envelope(env)

        r_a = fr.create_reference_inkling_farm(slots_count=4)
        r_b = fr.create_reference_inkling_farm(slots_count=4)
        asgn_a = r_a.route_job(job)
        asgn_b = r_b.route_job(job)

        # Exact same pool + anchor_block_hash => identical deterministic route
        self.assertEqual(asgn_a.worker.slot_id, asgn_b.worker.slot_id)
        self.assertEqual(asgn_a.verifiers[0].slot_id, asgn_b.verifiers[0].slot_id)
        self.assertTrue(len(asgn_a.worker.score.vrf_tiebreak_hex) == 64)

        # Across many anchor block hashes, cold VRF tie-breaking spreads across multiple workers
        workers_seen: set[str] = set()
        for h_idx in range(16):
            fresh_r = fr.create_reference_inkling_farm(slots_count=4)
            j_h = fr.P4IJobRequest.from_p4i_envelope(
                env,
                job_id=f"job-vrf-{h_idx}",
                anchor_block_hash=hashlib.sha256(f"anchor-{h_idx}".encode("utf-8")).hexdigest(),
            )
            workers_seen.add(fresh_r.route_job(j_h).worker.slot_id)
        self.assertGreaterEqual(len(workers_seen), 3)

    def test_concurrent_multithreaded_routing_and_pruning(self) -> None:
        router = fr.create_reference_inkling_farm(slots_count=4)
        for idx in range(1, 5):
            router.get_slot(f"farm-inkling-iq4-{idx}").max_in_flight = 64

        def _run_one(i: int) -> None:
            job = _make_job(
                f"job-mt-{i}",
                context_messages=(
                    {"role": "system", "content": f"session group {i % 3} system context " * 10},
                    {"role": "user", "content": f"request number {i}"},
                ),
                require_tiebreaker=(i % 4 == 0),
                anchor_block_hash=hashlib.sha256(f"mt-anchor-{i}".encode("utf-8")).hexdigest(),
            )
            asgn = router.route_job(job)
            ok, reason = fr.verify_consensus_assignment(
                expected_model_weights_sha256=PIN_IQ4["model_weights_sha256"],
                expected_chat_template_sha256=PIN_IQ4["chat_template_sha256"],
                worker=asgn.worker,
                verifiers=asgn.verifiers,
                tiebreaker=asgn.tiebreaker,
            )
            if not ok:
                raise AssertionError(f"Invariant failure on job {i}: {reason}")
            if i % 4 == 1:
                router.escalate_tiebreaker(asgn.assignment_id)
            router.complete_assignment(
                asgn.assignment_id,
                ttft_by_slot_ms={p.slot_id: 90.0 + (i % 50) for p in asgn.all_peers()},
            )

        with ThreadPoolExecutor(max_workers=12) as pool:
            futs = [pool.submit(_run_one, i) for i in range(120)]
            for fut in futs:
                fut.result()

        # Every in-flight lease must drain cleanly to zero with exact total completion conservation:
        # 120 jobs * 2 base peers (A + B) + 30 upfront tie-breakers (i%4==0) + 30 escalated (i%4==1) = 300
        slots_after = router.list_slots()
        total_completed = 0
        for slot_info in slots_after:
            self.assertEqual(slot_info["in_flight"], 0)
            self.assertEqual(slot_info["total_assigned"], slot_info["total_completed"])
            total_completed += slot_info["total_completed"]
        self.assertEqual(total_completed, 300)

        # Duplicate completion must be rejected
        with self.assertRaises(fr.FarmRoutingError):
            first_aid = next(iter(router._assignments))
            first_slot = router.get_assignment(first_aid).worker.slot_id
            router.complete_slot_execution(first_aid, first_slot)

        pruned = router.prune_completed_assignments(keep_latest=20)
        self.assertEqual(pruned, 100)
        self.assertEqual(router.model_pool_summary()["active_assignments"], 20)

    def test_four_peer_quorum_uses_all_four_slots_and_fails_closed_on_three(self) -> None:
        r3 = fr.create_reference_inkling_farm(slots_count=3)
        with self.assertRaises(fr.FarmRoutingError) as ctx3:
            r3.route_job(_make_job("job-q4-fail", min_reexec_verifiers=2, require_tiebreaker=True))
        self.assertEqual(ctx3.exception.code, "INSUFFICIENT_TIEBREAKER_PEERS")

        r4 = fr.create_reference_inkling_farm(slots_count=4)
        asgn = r4.route_job(_make_job("job-q4-ok", min_reexec_verifiers=2, require_tiebreaker=True))
        peers = asgn.all_peers()
        self.assertEqual(len(peers), 4)
        self.assertEqual(len({p.slot_id for p in peers}), 4)
        self.assertEqual(len({p.pubkey for p in peers}), 4)
        self.assertEqual(len({p.normalized_endpoint for p in peers}), 4)
        r4.complete_assignment(asgn.assignment_id)
        for slot_info in r4.list_slots():
            self.assertEqual(slot_info["total_completed"], 1)
            self.assertEqual(slot_info["in_flight"], 0)

    def test_verify_consensus_assignment_direct_negatives(self) -> None:
        s1 = _make_slot("s1", port=8081)
        s2 = _make_slot("s2", port=8082)
        s_bad_w = _make_slot("s-bad-w", port=8083, weights_sha=PIN_Q8["model_weights_sha256"])
        s_bad_t = _make_slot("s-bad-t", port=8084, template_sha=ALT_TEMPLATE_SHA)
        s_dup_pub = _make_slot("s-dup-pub", port=8085, pubkey=s1.pubkey)
        s_dup_ep = _make_slot("s-dup-ep", port=8081, endpoint="http://127.0.0.1:8081/v1/")

        ok, _ = fr.verify_consensus_assignment(
            expected_model_weights_sha256=PIN_IQ4["model_weights_sha256"],
            expected_chat_template_sha256=PIN_IQ4["chat_template_sha256"],
            worker=s1,
            verifiers=[s2],
        )
        self.assertTrue(ok)

        for bad_verifiers, expected_prefix in (
            ([], "INSUFFICIENT_DISTINCT_PEERS"),
            ([s1], "SELF_VERIFICATION_FORBIDDEN"),
            ([s_dup_pub], "SELF_VERIFICATION_FORBIDDEN"),
            ([s_dup_ep], "SELF_VERIFICATION_FORBIDDEN"),
            ([s_bad_w], "MODEL_WEIGHTS_MISMATCH"),
            ([s_bad_t], "CHAT_TEMPLATE_MISMATCH"),
        ):
            v_ok, v_reason = fr.verify_consensus_assignment(
                expected_model_weights_sha256=PIN_IQ4["model_weights_sha256"],
                expected_chat_template_sha256=PIN_IQ4["chat_template_sha256"],
                worker=s1,
                verifiers=bad_verifiers,
            )
            self.assertFalse(v_ok)
            self.assertTrue(v_reason.startswith(expected_prefix), f"got {v_reason}")

    def test_cli_demo_smoke_and_fail_closed_exit_code(self) -> None:
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = fr.main(["--slots", "4", "--pretty"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertTrue(payload["turn1_assignment"]["invariant_verified"])
        self.assertTrue(payload["turn2_assignment"]["invariant_verified"])
        self.assertIsNotNone(payload["tiebreaker_escalated"])
        self.assertEqual(payload["single_slot_fail_closed_code"], "INSUFFICIENT_DISTINCT_PEERS")
        # Turn 2 must hit warm KV prefix cache on the worker
        self.assertGreater(payload["turn2_assignment"]["worker"]["score"]["prefix_affinity_score"], 0.0)

        # CLI with --slots 1 fails closed cleanly with rc=2
        buf1 = io.StringIO()
        with contextlib.redirect_stdout(buf1):
            rc1 = fr.main(["--slots", "1"])
        self.assertEqual(rc1, 2)
        err_payload = json.loads(buf1.getvalue())
        self.assertEqual(err_payload["error_code"], "INSUFFICIENT_DISTINCT_PEERS")


if __name__ == "__main__":
    unittest.main(verbosity=2)
