#!/usr/bin/env python3
"""Comprehensive verification suite for TowerSync Multi-Slot Vote-Batching Economics.

Tests (100% pure stdlib, exact integer arithmetic — ZERO float):
  1. Exact monotonicity of per-item vsize and fee savings across N=1..32, all 4 channels,
     all 4 fee regimes (1, 5, 20, 100 sat/vB), and protocol base-fee bleed regimes.
  2. Exact conservation of bytes, witness bytes, weight units, vsize, fees, integer
     per-item fee allocation, heterogeneous witness payloads, and epoch tail batches.
  3. Exact 2D Pareto frontier correctness (dominance pruning, latency SLA feasibility,
     regime monotonicity of shadow-price N*, and interior utopia-knee optimality).
  4. `AdaptiveBatchScheduler` for `ergo_fleet_router` (target flush, low-volume adaptive
     deadline flush, high/urgent priority, dynamic fee spike/drop, witness byte-cap guard,
     epoch boundary flush, anti-equivocation lock, and multi-batch conservation).
  5. Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` (XML & JSON) mid-thought tool adapter
     (`optimize_batch_schedule`) including strict rejection of non-integer inputs.
  6. AST zero-float audit, zero-hashlib poisoned subprocess check, and OPSEC/hygiene scan.
"""
from __future__ import annotations

import ast
from fractions import Fraction
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import batch_econ_model as bem  # noqa: E402


class TestMonotonicityAndCurves(unittest.TestCase):
    """Verify exact strict monotonicity across N=1..32, all channels, and all regimes."""

    def test_strict_monotonicity_all_channels_all_regimes_full_range(self) -> None:
        all_sizes = tuple(range(1, bem.MAX_TOWERSYNC_BATCH + 1))
        for channel in bem.CHANNELS:
            for rate in bem.DEFAULT_FEE_REGIMES_SAT_VB:
                curve = bem.compute_fee_curve(channel, rate, batch_sizes=all_sizes)
                self.assertEqual(len(curve), 32)
                self.assertEqual(curve[0].fee_savings_bps, 0)
                self.assertEqual(curve[0].vsize_savings_bps, 0)
                for i in range(len(curve) - 1):
                    a = curve[i]
                    b = curve[i + 1]
                    # Exact rational per-item vsize & fee strictly decrease as N grows
                    self.assertGreater(
                        a.per_item_vsize_exact,
                        b.per_item_vsize_exact,
                        f"{channel} rate={rate} N={a.batch_size}->{b.batch_size} vsize not strictly decreasing",
                    )
                    self.assertGreater(
                        a.per_item_fee_exact,
                        b.per_item_fee_exact,
                        f"{channel} rate={rate} N={a.batch_size}->{b.batch_size} fee not strictly decreasing",
                    )
                    # Integer bps fee savings strictly increase across N=1..32
                    self.assertLess(
                        a.fee_savings_bps,
                        b.fee_savings_bps,
                        f"{channel} rate={rate} N={a.batch_size}->{b.batch_size} bps not strictly increasing",
                    )

    def test_op_pushdata1_boundary_and_tapscript_520b_chunk_monotonicity(self) -> None:
        # TowerSync hits OP_PUSHDATA1 exactly at N=28 (48 + 28 = 76B > 75B)
        p27 = bem.compute_batch_point("towersync_vote_batch", 27, 20)
        p28 = bem.compute_batch_point("towersync_vote_batch", 28, 20)
        p32 = bem.compute_batch_point("towersync_vote_batch", 32, 20)
        self.assertEqual(p27.wire.op_return_payload_bytes, 75)
        self.assertEqual(p28.wire.op_return_payload_bytes, 76)
        self.assertEqual(p32.wire.op_return_payload_bytes, 80)
        self.assertEqual(p28.wire.base_bytes - p27.wire.base_bytes, 2)  # +1 payload +1 OP_PUSHDATA1
        self.assertGreater(p27.per_item_fee_exact, p28.per_item_fee_exact)
        self.assertGreater(p28.per_item_fee_exact, p32.per_item_fee_exact)

        # Taproot witness graph crosses 520B Tapscript chunk boundaries cleanly (N=8 -> 550B)
        w7 = bem.compute_batch_point("taproot_witness_graph", 7, 20)
        w8 = bem.compute_batch_point("taproot_witness_graph", 8, 20)
        self.assertLessEqual(w7.wire.witness_payload_bytes, 520)
        self.assertGreater(w8.wire.witness_payload_bytes, 520)
        self.assertGreater(w7.per_item_fee_exact, w8.per_item_fee_exact)

    def test_small_node_savings_band_70_to_97_pct_for_n4_to_n32(self) -> None:
        for channel in bem.CHANNELS:
            matrix = bem.compute_regime_matrix(channel)
            for rate, pts in matrix.items():
                by_n = {p.batch_size: p for p in pts}
                # Every channel delivers >= 70% savings by N=4 and 91%-97% at N=32
                self.assertGreaterEqual(by_n[4].fee_savings_bps, 7_000, f"{channel}@{rate} N=4")
                self.assertGreaterEqual(by_n[32].fee_savings_bps, 9_100, f"{channel}@{rate} N=32")
                self.assertLess(by_n[32].fee_savings_bps, 10_000, f"{channel}@{rate} N=32")

    def test_protocol_base_fee_bleed_amplifies_savings(self) -> None:
        # Modeling validator fixed 5,000 sat/lamport base signature fee per tx
        no_base = bem.compute_batch_point("towersync_vote_batch", 32, 1, protocol_base_fee_sats=0)
        with_base = bem.compute_batch_point("towersync_vote_batch", 32, 1, protocol_base_fee_sats=5_000)
        self.assertGreater(with_base.fee_savings_bps, no_base.fee_savings_bps)
        self.assertGreaterEqual(with_base.fee_savings_bps, 9_680)


class TestExactConservation(unittest.TestCase):
    """Verify bit-exact conservation of bytes, weight, vsize, fees, and epoch totals."""

    def test_wire_and_fee_conservation_every_default_point(self) -> None:
        for channel in bem.CHANNELS:
            for rate in bem.DEFAULT_FEE_REGIMES_SAT_VB:
                for n in bem.DEFAULT_BATCH_SIZES:
                    pt = bem.compute_batch_point(channel, n, rate, protocol_base_fee_sats=250)
                    w = pt.wire
                    # Byte & weight conservation
                    self.assertEqual(w.base_bytes, w.commit_base_bytes + w.reveal_base_bytes)
                    self.assertEqual(w.witness_bytes, w.commit_witness_bytes + w.reveal_witness_bytes)
                    self.assertEqual(w.total_bytes, w.base_bytes + w.witness_bytes)
                    self.assertEqual(w.weight_units, w.base_bytes * 4 + w.witness_bytes)
                    self.assertEqual(w.commit_weight_units, w.commit_base_bytes * 4 + w.commit_witness_bytes)
                    self.assertEqual(w.reveal_weight_units, w.reveal_base_bytes * 4 + w.reveal_witness_bytes)
                    self.assertEqual(w.weight_units, w.commit_weight_units + w.reveal_weight_units)
                    self.assertEqual(w.vsize, w.commit_vsize + w.reveal_vsize)
                    self.assertEqual(w.commit_vsize, bem.ceil_div(w.commit_weight_units, 4))
                    if w.tx_count == 2:
                        self.assertEqual(w.reveal_vsize, bem.ceil_div(w.reveal_weight_units, 4))
                    else:
                        self.assertEqual(w.reveal_vsize, 0)

                    # Fee & vsize savings conservation
                    self.assertEqual(pt.fee_sats, w.vsize * rate + 250)
                    self.assertEqual(pt.unbatched_total_vsize, w.vsize + pt.saved_vsize)
                    self.assertEqual(pt.unbatched_total_fee_sats, pt.fee_sats + pt.saved_fee_sats)

                    # Exact integer per-item fee allocation conservation
                    alloc = bem.allocate_fee_conservatively(pt.fee_sats, n)
                    self.assertEqual(len(alloc), n)
                    self.assertEqual(sum(alloc), pt.fee_sats)
                    self.assertLessEqual(max(alloc) - min(alloc), 1)

    def test_heterogeneous_witness_payload_conservation(self) -> None:
        sizes = (41, 64, 113, 29, 88)
        pt = bem.compute_batch_point(
            "taproot_witness_graph",
            len(sizes),
            20,
            item_payload_sizes=sizes,
        )
        expected_witness_payload = bem.GRAPH_BATCH_WITNESS_HEADER_BYTES + sum(sizes)
        self.assertEqual(pt.wire.witness_payload_bytes, expected_witness_payload)
        # Unbatched baseline must equal exact sum of individual single-item tx vsizes
        manual_unbatched_vsize = sum(
            bem.compute_wire_breakdown("taproot_witness_graph", 1, per_item_payload_bytes=s).vsize
            for s in sizes
        )
        self.assertEqual(pt.unbatched_total_vsize, manual_unbatched_vsize)
        self.assertEqual(pt.unbatched_total_vsize, pt.wire.vsize + pt.saved_vsize)
        self.assertEqual(pt.unbatched_total_fee_sats, pt.fee_sats + pt.saved_fee_sats)

    def test_epoch_economics_conservation_with_and_without_remainder(self) -> None:
        for items_per_epoch, batch_size in ((1_440, 16), (1_440, 31), (1_000, 32), (144, 8)):
            ep = bem.compute_epoch_economics(
                "towersync_vote_batch",
                batch_size,
                20,
                slots_per_epoch=items_per_epoch,
                items_per_epoch=items_per_epoch,
                operator_epoch_revenue_sats=5_000_000,
                protocol_base_fee_sats=5_000,
            )
            self.assertEqual(ep.full_batch_count * batch_size + ep.remainder_item_count, items_per_epoch)
            self.assertEqual(ep.total_bytes, ep.total_base_bytes + ep.total_witness_bytes)
            self.assertEqual(ep.total_weight_units, ep.total_base_bytes * 4 + ep.total_witness_bytes)
            self.assertEqual(ep.unbatched_total_vsize, ep.total_vsize + ep.saved_vsize)
            self.assertEqual(ep.unbatched_total_fee_sats, ep.total_fee_sats + ep.saved_fee_sats)
            self.assertEqual(
                ep.batched_net_margin_sats - ep.unbatched_net_margin_sats,
                ep.saved_fee_sats,
            )
            self.assertEqual(ep.bleed_reduction_bps, ep.unbatched_fee_bleed_bps - ep.batched_fee_bleed_bps)
            self.assertGreater(ep.bleed_reduction_bps, 0)
            self.assertGreaterEqual(ep.epoch_fee_savings_bps, 8_600)


class TestParetoFrontier(unittest.TestCase):
    """Verify Pareto frontier dominance pruning, SLA bounds, and regime-adaptive N*."""

    def test_strictly_monotonic_curve_is_all_pareto_efficient(self) -> None:
        for channel in bem.CHANNELS:
            pts = bem.compute_fee_curve(channel, 20)
            frontier, dominated = bem.compute_pareto_frontier(pts)
            self.assertEqual(dominated, [])
            self.assertEqual([p.batch_size for p in frontier], list(bem.DEFAULT_BATCH_SIZES))

    def test_synthetic_fee_cliff_is_pruned_from_pareto_frontier(self) -> None:
        base_pts = bem.compute_fee_curve("taproot_op_return_merkle", 20, batch_sizes=(1, 2, 4, 8))
        # Construct an adversarial dominated N=6 point with higher fee/item AND higher latency than N=4
        p4 = base_pts[2]
        bad_p6 = bem.BatchEconomicsPoint(
            channel=p4.channel,
            batch_size=6,
            fee_rate_sat_vb=p4.fee_rate_sat_vb,
            protocol_base_fee_sats=0,
            wire=p4.wire,
            fee_sats=p4.fee_sats * 2,  # 2x fee for 1.5x items -> strictly worse per-item fee than N=4!
            unbatched_single_vsize=p4.unbatched_single_vsize,
            unbatched_single_fee_sats=p4.unbatched_single_fee_sats,
            unbatched_total_vsize=6 * p4.unbatched_single_vsize,
            unbatched_total_fee_sats=6 * p4.unbatched_single_fee_sats,
            saved_vsize=6 * p4.unbatched_single_vsize - p4.wire.vsize,
            saved_fee_sats=6 * p4.unbatched_single_fee_sats - p4.fee_sats * 2,
            per_item_vsize_milli=bem.round_half_up_div(p4.wire.vsize * 1_000, 6),
            per_item_fee_millisats=bem.round_half_up_div(p4.fee_sats * 2 * 1_000, 6),
            vsize_savings_bps=0,
            fee_savings_bps=0,
            max_wait_slots=5,
            avg_wait_slots_x2=5,
            inclusion_slots=1,
            max_confirmation_slots=6,
        )
        analysis = bem.select_pareto_optimal([*base_pts, bad_p6])
        self.assertIn(6, analysis.dominated_batch_sizes)
        self.assertNotIn(6, [p.batch_size for p in analysis.frontier])
        self.assertNotEqual(analysis.optimal_by_utility.batch_size, 6)
        self.assertNotEqual(analysis.optimal_by_utopia_knee.batch_size, 6)

    def test_optimal_batch_size_rises_monotonically_with_fee_regime(self) -> None:
        for channel in bem.CHANNELS:
            matrix = bem.compute_regime_matrix(channel, fee_regimes=bem.DEFAULT_FEE_REGIMES_SAT_VB)
            opt_ns = [
                bem.select_pareto_optimal(matrix[rate]).optimal_by_utility.batch_size
                for rate in bem.DEFAULT_FEE_REGIMES_SAT_VB
            ]
            # Higher sat/vB makes fee savings dominate latency -> N* is monotonically non-decreasing
            for i in range(len(opt_ns) - 1):
                self.assertLessEqual(opt_ns[i], opt_ns[i + 1], f"{channel}: {opt_ns}")
            # Strictly higher at 100 sat/vB than at 1 sat/vB
            self.assertLess(opt_ns[0], opt_ns[-1], f"{channel}: {opt_ns}")

            # Utopia knee picks an interior balanced point (neither N=1 nor N=32)
            knee_n = bem.select_pareto_optimal(matrix[20]).optimal_by_utopia_knee.batch_size
            self.assertGreater(knee_n, 1)
            self.assertLess(knee_n, 32)

    def test_latency_sla_hard_cap(self) -> None:
        pts = bem.compute_fee_curve("taproot_witness_graph", 100)
        # max_latency_slots = 8 allows N up to 8 (max_confirmation_slots = (8-1)+1 = 8)
        analysis = bem.select_pareto_optimal(pts, max_latency_slots=8)
        self.assertEqual(analysis.optimal_by_utility.batch_size, 8)
        self.assertEqual(analysis.infeasible_batch_sizes, (16, 31, 32))


class TestAdaptiveBatchScheduler(unittest.TestCase):
    """Verify AdaptiveBatchScheduler for `ergo_fleet_router` across all operational modes."""

    def _make_item(
        self,
        idx: int,
        slot: int,
        *,
        mind_id: str = "ergo-mxfp8-qwencoin",
        kind: str = "graph_post",
        payload_bytes: int = 64,
        epoch: int = 10,
        priority: str = "normal",
        singleton_epoch_head: bool = False,
        digest_hex: str | None = None,
    ) -> bem.FleetBatchItem:
        return bem.FleetBatchItem(
            item_id=f"item_{idx}",
            mind_id=mind_id,
            kind=kind,
            digest_hex=digest_hex if digest_hex is not None else f"{idx:064x}",
            payload_bytes=payload_bytes,
            enqueue_slot=slot,
            epoch=epoch,
            priority=priority,
            singleton_epoch_head=singleton_epoch_head,
        )

    def test_low_volume_adaptive_deadline_flush(self) -> None:
        cfg = bem.SchedulerConfig(
            channel="taproot_witness_graph",
            fee_rate_sat_vb=100,  # high fee -> high target N* (16)
            max_batch_size=32,
            max_wait_slots=10,
        )
        sched = bem.AdaptiveBatchScheduler(cfg)
        self.assertGreaterEqual(sched.current_target_batch_size(), 8)

        # Only 2 items arrive at slots 100 and 103 (far below target N*)
        self.assertEqual(sched.enqueue(self._make_item(1, 100)), [])
        self.assertEqual(sched.enqueue(self._make_item(2, 103)), [])
        self.assertEqual(sched.pending_count, 2)

        # Tick up to slot 109 (age = 9 < 10) -> still accumulating
        for s in range(104, 110):
            self.assertIsNone(sched.tick(s))
        self.assertEqual(sched.pending_count, 2)

        # At slot 110 (age == max_wait_slots == 10) -> deterministic deadline flush!
        flushed = sched.tick(110)
        self.assertIsNotNone(flushed)
        assert flushed is not None
        self.assertEqual(flushed.flush_reason, "deadline_flush")
        self.assertEqual(flushed.item_count, 2)
        self.assertEqual(flushed.oldest_item_wait_slots, 10)
        self.assertEqual(sched.pending_count, 0)
        self.assertEqual(sum(flushed.per_item_fee_allocation_sats), flushed.economics.fee_sats)

        # Arrival landing right on the exact deadline slot (slot 200 -> 210) includes itself in flush
        self.assertEqual(sched.enqueue(self._make_item(3, 200)), [])
        on_boundary = sched.enqueue(self._make_item(4, 210))
        self.assertEqual(len(on_boundary), 1)
        self.assertEqual(on_boundary[0].flush_reason, "deadline_flush")
        self.assertEqual(on_boundary[0].item_count, 2)
        self.assertEqual(on_boundary[0].oldest_item_wait_slots, 10)

        # Mind-step fee cap guardrail blocks over-cap flushes cleanly
        capped_sched = bem.AdaptiveBatchScheduler(
            bem.SchedulerConfig(
                channel="taproot_witness_graph",
                fee_rate_sat_vb=100,
                mind_step_fee_cap_sats=1_000,  # far below 30,300 sat single-item fee
            )
        )
        with self.assertRaises(ValueError):
            capped_sched.enqueue(self._make_item(5, 300, priority="urgent"))

    def test_high_priority_halves_deadline_and_urgent_flushes_immediately(self) -> None:
        cfg = bem.SchedulerConfig(
            channel="taproot_op_return_merkle",
            fee_rate_sat_vb=20,
            max_wait_slots=12,
        )
        sched = bem.AdaptiveBatchScheduler(cfg)
        self.assertEqual(sched.enqueue(self._make_item(1, 10, priority="high")), [])
        # High priority halves deadline: 12 // 2 = 6 -> flushes at slot 16
        self.assertIsNone(sched.tick(15))
        b_high = sched.tick(16)
        self.assertIsNotNone(b_high)
        assert b_high is not None
        self.assertEqual(b_high.flush_reason, "deadline_flush")

        # Urgent item flushes immediately in the same enqueue call
        sched.enqueue(self._make_item(2, 20, priority="normal"))
        emitted = sched.enqueue(self._make_item(3, 21, priority="urgent"))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0].flush_reason, "urgent_priority")
        self.assertEqual(emitted[0].item_count, 2)

    def test_dynamic_fee_regime_update_and_high_volume_target_flush(self) -> None:
        cfg = bem.SchedulerConfig(
            channel="taproot_op_return_merkle",
            fee_rate_sat_vb=1,
            max_batch_size=32,
            max_wait_slots=31,
        )
        sched = bem.AdaptiveBatchScheduler(cfg)
        low_target = sched.current_target_batch_size()
        high_target = sched.update_fee_regime(100)
        self.assertGreater(high_target, low_target)

        # Feed items rapidly at 100 sat/vB -> flushes automatically at target_batch_reached
        flushed_all: list[bem.ScheduledBatch] = []
        for i in range(1, high_target + 1):
            flushed_all.extend(sched.enqueue(self._make_item(i, slot=i)))
        self.assertEqual(len(flushed_all), 1)
        self.assertIn(flushed_all[0].flush_reason, ("target_batch_reached", "max_batch_cap"))
        self.assertEqual(flushed_all[0].item_count, high_target)

        # Now accumulate 10 items at 100 sat/vB, then drop fee to 1 sat/vB -> tick flushes immediately
        for i in range(100, 110):
            sched.enqueue(self._make_item(i, slot=i))
        self.assertEqual(sched.pending_count, 10)
        sched.update_fee_regime(1)
        drop_flush = sched.tick(110)
        self.assertIsNotNone(drop_flush)
        assert drop_flush is not None
        self.assertEqual(drop_flush.flush_reason, "target_batch_reached")

    def test_witness_byte_cap_epoch_rollover_and_anti_equivocation(self) -> None:
        cfg = bem.SchedulerConfig(
            channel="taproot_witness_graph",
            fee_rate_sat_vb=20,
            max_batch_size=32,
            max_wait_slots=30,
            max_witness_bytes=300,  # Small cap to trigger byte_cap_flush cleanly
        )
        sched = bem.AdaptiveBatchScheduler(cfg)
        # 2 items of 120B each + 38B header = 278B <= 300B; 3rd item would be 398B > 300B -> flush first 2!
        self.assertEqual(sched.enqueue(self._make_item(1, 1, payload_bytes=120, epoch=7)), [])
        self.assertEqual(sched.enqueue(self._make_item(2, 2, payload_bytes=120, epoch=7)), [])
        emitted = sched.enqueue(self._make_item(3, 3, payload_bytes=120, epoch=7))
        self.assertEqual(len(emitted), 1)
        self.assertEqual(emitted[0].flush_reason, "byte_cap_flush")
        self.assertEqual(emitted[0].item_count, 2)
        self.assertEqual(sched.pending_count, 1)

        # Epoch rollover (epoch 7 -> 8) flushes item 3 before queueing epoch 8 item
        emitted_ep = sched.enqueue(
            self._make_item(
                4,
                4,
                payload_bytes=64,
                epoch=8,
                singleton_epoch_head=True,
                digest_hex="aa" * 32,
            )
        )
        self.assertEqual(len(emitted_ep), 1)
        self.assertEqual(emitted_ep[0].flush_reason, "epoch_boundary_flush")
        self.assertEqual(emitted_ep[0].epoch, 7)

        # Idempotent re-submission of same epoch head digest succeeds
        sched.enqueue(
            self._make_item(
                5,
                5,
                payload_bytes=64,
                epoch=8,
                singleton_epoch_head=True,
                digest_hex="aa" * 32,
            )
        )
        # Conflicting digest for same (mind_id, epoch=8, kind="graph_post") raises BatchEquivocationError
        with self.assertRaises(bem.BatchEquivocationError):
            sched.enqueue(
                self._make_item(
                    6,
                    6,
                    payload_bytes=64,
                    epoch=8,
                    singleton_epoch_head=True,
                    digest_hex="bb" * 32,
                )
            )

    def test_multi_batch_conservation_and_fleet_router_dispatch(self) -> None:
        cfg = bem.SchedulerConfig(
            channel="hybrid_pogt_witness_bundle",
            fee_rate_sat_vb=20,
            max_batch_size=16,
            max_wait_slots=12,
        )
        sched = bem.AdaptiveBatchScheduler(cfg)
        payloads = (32, 40, 48, 36, 52)
        total_enqueued = 53
        slot = 0
        for idx in range(total_enqueued):
            slot += 1 if idx < 45 else 4  # burst then sparse trickle
            sched.enqueue(
                self._make_item(
                    idx,
                    slot,
                    mind_id="inkling-2-mini-qwork-q8" if idx % 2 == 0 else "ergo-mxfp8-qwencoin",
                    kind="pogt_root",
                    payload_bytes=payloads[idx % len(payloads)],
                    epoch=1 if idx < 30 else 2,
                )
            )
        sched.force_flush(slot + 1)

        summary = sched.summary()
        self.assertEqual(summary["pending_items"], 0)
        self.assertEqual(summary["total_items_flushed"], total_enqueued)
        self.assertEqual(summary["total_bytes"], summary["total_base_bytes"] + summary["total_witness_bytes"])
        self.assertEqual(
            summary["total_weight_units"],
            summary["total_base_bytes"] * 4 + summary["total_witness_bytes"],
        )
        self.assertEqual(summary["total_unbatched_vsize"], summary["total_vsize"] + summary["total_saved_vsize"])
        self.assertEqual(summary["total_unbatched_fee_sats"], summary["total_fee_sats"] + summary["total_saved_fee_sats"])
        self.assertGreaterEqual(summary["aggregate_fee_savings_bps"], 7_500)

        # Verify every individual batch dispatch envelope for `ergo_fleet_router`
        for batch in sched.flushed_batches:
            d = batch.fleet_router_dispatch
            self.assertEqual(d["router"], "ergo_fleet_router")
            self.assertTrue(d["within_mind_step_cap"])
            self.assertEqual(d["spend_sats"], batch.economics.fee_sats)
            self.assertEqual(len(d["item_ids"]), batch.item_count)
            self.assertEqual(sum(batch.per_item_fee_allocation_sats), batch.economics.fee_sats)


class TestMidThoughtToolAdapter(unittest.TestCase):
    """Verify Ergo `<ctrl3>..<ctrl4>` and Qwen `<tool_call>` mid-thought adapter."""

    def test_ergo_ctrl3_mid_thought_execution(self) -> None:
        trace = (
            '<ctrl1>Checking optimal TowerSync PoGT batching at 20 sat/vB...'
            '<ctrl3>{"name":"optimize_batch_schedule","arguments":'
            '{"channel":"taproot_op_return_merkle","fee_rate_sat_vb":20,'
            '"pending_items":3,"oldest_wait_slots":16,"max_wait_slots":16}}<ctrl4>'
            'Wait for result.<ctrl2>'
        )
        out = bem.execute_mid_thought_block(trace)
        self.assertEqual(out["call_count"], 1)
        ex = out["executions"][0]
        self.assertEqual(ex["dialect"], "ergo_ctrl3")
        self.assertTrue(ex["ok"])
        self.assertTrue(ex["wire_response"].startswith("<ctrl5>"))
        self.assertTrue(ex["wire_response"].endswith("<ctrl6>"))
        res = ex["payload"]["result"]
        self.assertEqual(res["recommended_batch_size"], 32)
        self.assertGreaterEqual(res["recommended_fee_savings_bps"], 9_600)
        self.assertTrue(res["scheduler_advice"]["flush_now"])
        self.assertEqual(res["scheduler_advice"]["reason"], "deadline_flush")

    def test_qwen_xml_and_json_mid_thought_execution(self) -> None:
        qwen_xml = (
            "<think>Need Graph witness batch size at 5 sat/vB.\n"
            "<tool_call>\n"
            "<function=optimize_batch_schedule>\n"
            "<parameter=channel>taproot_witness_graph</parameter>\n"
            "<parameter=fee_rate_sat_vb>5</parameter>\n"
            "<parameter=max_latency_slots>16</parameter>\n"
            "<parameter=pending_items>4</parameter>\n"
            "<parameter=oldest_wait_slots>3</parameter>\n"
            "</function>\n"
            "</tool_call>\n"
            "</think>"
        )
        out_xml = bem.execute_mid_thought_block(qwen_xml)
        self.assertEqual(out_xml["call_count"], 1)
        ex_xml = out_xml["executions"][0]
        self.assertEqual(ex_xml["dialect"], "qwen_xml")
        self.assertTrue(ex_xml["ok"])
        self.assertTrue(ex_xml["wire_response"].startswith("<tool_response>"))
        self.assertTrue(ex_xml["wire_response"].endswith("</tool_response>"))
        self.assertEqual(ex_xml["payload"]["result"]["recommended_batch_size"], 16)
        self.assertFalse(ex_xml["payload"]["result"]["scheduler_advice"]["flush_now"])
        self.assertEqual(ex_xml["payload"]["result"]["scheduler_advice"]["reason"], "accumulate")

        qwen_json = (
            '<tool_call>{"name":"optimize_batch_schedule","arguments":'
            '{"channel":"towersync_vote_batch","fee_rate_sat_vb":100,"protocol_base_fee_sats":5000}}</tool_call>'
        )
        out_json = bem.execute_mid_thought_block(qwen_json)
        self.assertEqual(out_json["call_count"], 1)
        self.assertEqual(out_json["executions"][0]["dialect"], "qwen_json")
        self.assertTrue(out_json["executions"][0]["ok"])
        self.assertEqual(out_json["executions"][0]["payload"]["result"]["recommended_batch_size"], 32)

    def test_rejects_non_integer_numbers_and_unknown_tools(self) -> None:
        bad_decimal = (
            '<ctrl3>{"name":"optimize_batch_schedule","arguments":'
            '{"channel":"taproot_op_return_merkle","fee_rate_sat_vb":12.5}}<ctrl4>'
        )
        out_dec = bem.execute_mid_thought_block(bad_decimal)
        self.assertEqual(out_dec["call_count"], 1)
        self.assertFalse(out_dec["executions"][0]["ok"])
        self.assertIn("disallowed", out_dec["executions"][0]["payload"]["error"])

        bad_tool = '<tool_call>{"name":"wallet_send","arguments":{"sats":1000}}</tool_call>'
        out_tool = bem.execute_mid_thought_block(bad_tool)
        self.assertEqual(out_tool["call_count"], 1)
        self.assertFalse(out_tool["executions"][0]["ok"])
        self.assertIn("Unsupported tool", out_tool["executions"][0]["payload"]["error"])


class TestASTZeroFloatAndHygiene(unittest.TestCase):
    """Enforce zero-float AST purity, zero hashlib dependency, and strict OPSEC hygiene."""

    def test_ast_zero_float_purity_across_all_python_files(self) -> None:
        py_files = sorted(HERE.glob("*.py"))
        self.assertGreaterEqual(len(py_files), 2)
        forbidden_modules = {"math", "cmath", "statistics", "numpy", "scipy", "hashlib", "decimal"}
        for py_path in py_files:
            src = py_path.read_text(encoding="utf-8")
            tree = ast.parse(src, filename=py_path.name)
            for node in ast.walk(tree):
                if isinstance(node, ast.Constant):
                    self.assertNotEqual(
                        type(node.value).__name__,
                        "float",
                        f"Float literal found in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, ast.Name):
                    self.assertNotEqual(
                        node.id,
                        "float",
                        f"Identifier 'float' referenced in {py_path.name}:{getattr(node, 'lineno', '?')}",
                    )
                if isinstance(node, (ast.BinOp, ast.AugAssign)) and isinstance(node.op, ast.Div):
                    self.fail(
                        f"True division operator '/' found in {py_path.name}:{getattr(node, 'lineno', '?')}"
                    )
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        top = alias.name.split(".")[0]
                        self.assertNotIn(top, forbidden_modules, f"Forbidden import {top} in {py_path.name}")
                if isinstance(node, ast.ImportFrom) and node.module:
                    top = node.module.split(".")[0]
                    self.assertNotIn(top, forbidden_modules, f"Forbidden from-import {top} in {py_path.name}")

    def test_zero_hashlib_poisoned_subprocess_execution(self) -> None:
        code = (
            "import sys; sys.modules['hashlib'] = None; "
            "import batch_econ_model as bem; "
            "r = bem.optimize_batch_schedule({'channel': 'towersync_vote_batch', 'fee_rate_sat_vb': 20}); "
            "assert r['recommended_batch_size'] == 32; "
            "assert r['exact_integer_math'] is True; "
            "print('POISONED_HASHLIB_OK')"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        self.assertIn("POISONED_HASHLIB_OK", proc.stdout)

    def test_cli_json_and_table_modes(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE.joinpath("batch_econ_model.py")), "--channel", "towersync_vote_batch", "--json"],
            cwd=str(HERE),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertIn("towersync_vote_batch", parsed)
        self.assertEqual(set(parsed["towersync_vote_batch"].keys()), {"1", "5", "20", "100"})

    def test_opsec_and_hygiene_scan(self) -> None:
        # Zero __pycache__ inside package directory
        caches = list(HERE.rglob("__pycache__"))
        self.assertEqual(caches, [], f"Found unexpected __pycache__: {caches}")

        # Construct regexes dynamically so this test itself never contains literal local path tokens
        local_path_patterns = [
            re.compile(r"[A-Za-z]:" + r"\\" + "Us" + "ers" + r"\\"),
            re.compile("/" + "Us" + "ers/"),
            re.compile("/" + "ho" + "me/"),
        ]
        secret_patterns = [
            re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        ]
        hype_patterns = [
            re.compile(r"floor\s+only\s+goes\s+up", re.IGNORECASE),
            re.compile(r"guaranteed\s+returns?", re.IGNORECASE),
            re.compile(r"paying\s+(?:their\s+)?holders", re.IGNORECASE),
        ]

        for path in sorted(HERE.rglob("*")):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            for pat in local_path_patterns:
                self.assertIsNone(pat.search(text), f"Hardcoded local path matched in {path.name}")
            for pat in secret_patterns:
                self.assertIsNone(pat.search(text), f"Secret-like token matched in {path.name}")
            if path.name != Path(__file__).name:
                for pat in hype_patterns:
                    self.assertIsNone(pat.search(text), f"Forbidden hype phrase matched in {path.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
