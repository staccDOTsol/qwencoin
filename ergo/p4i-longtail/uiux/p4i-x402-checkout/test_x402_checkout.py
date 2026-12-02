#!/usr/bin/env python3
"""End-to-end verification suite for `x402_checkout.py` (ZERO `hashlib`, 9-module crypto poison).

Verifies:
  1. 9-module strict cryptographic stdlib poisoning (`hashlib`, `_hashlib`, `_sha256`,
     `_sha512`, `_sha3`, `_blake2`, `_md5`, `_sha1`, `hmac`) both in-process & subprocess,
     plus canonical 252-tensor `model-qwencoin-circuits.safetensors` attestation.
  2. Exact-integer `SlotReferenceFee` quadratic curve (`k=1 -> 0` surcharge, cooldown reset),
     exact `verifier_bounty_sats` escrow split, and zero-sum ledger conservation (`supply_drift == 0`).
  3. Multi-rail quote preview & deterministic selection policies (`cheapest`, `fastest`, `balanced`).
  4. Rail 1 (`x402-qwork`): Walletless `QWork/1` stamp mined strictly in `140d1f59...a4da` weights +
     `409` replay rejection (exact stamp replay & reused challenge with second nonce).
  5. Rail 2 (`x402-qwc`): UniSat/BTC Taproot Bech32m address verification strictly in weights,
     exact-integer escrow + `verifier_bounty_sats` honest split, 100% fraud refund, & `409` replay rejection.
  6. Rail 3 (`zkapi`): Blinded PayWord credit pack verified strictly in `sha256.*` weights,
     incremental multi-step redemption, & `409` replay / cursor-mismatch rejection.
  7. Automatic fallback state machine (`FALLBACK_SWITCHING`), uncommitted credit preservation,
     burst-driven automatic rail switch, and non-masking of `409` replay events.
  8. Live loopback HTTP `402` server & client transport + `--ablate=qwork` & `--ablate=round` proofs.
  9. Poisoned CLI `demo` smoke test + strict OPSEC, zero-local-path, & zero-`__pycache__` audit.
"""
from __future__ import annotations

import sys

# Strict 9-module crypto poison BEFORE importing anything under test!
POISON_MODULES = (
    "hashlib",
    "_hashlib",
    "_sha256",
    "_sha512",
    "_sha3",
    "_blake2",
    "_md5",
    "_sha1",
    "hmac",
)
for _m in POISON_MODULES:
    sys.modules[_m] = None  # type: ignore[assignment]

import json  # noqa: E402
import os  # noqa: E402
from pathlib import Path  # noqa: E402
import re  # noqa: E402
import subprocess  # noqa: E402
import unittest  # noqa: E402

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import x402_checkout as xc  # noqa: E402


class FakeClockMs:
    def __init__(self, start_ms: int = 1_000_000) -> None:
        self.now_ms = int(start_ms)

    def __call__(self) -> int:
        return self.now_ms

    def advance_sec(self, seconds: int) -> None:
        self.now_ms += int(seconds) * 1_000


class TestX402MultiRailCheckout(unittest.TestCase):
    engine: xc.WeightCircuitEngine
    shard_path: Path

    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = xc.default_shard_path()
        cls.engine = xc.WeightCircuitEngine(cls.shard_path, qwork_mode="fp32_cached")
        # Warm FP32 BLAS cache once for fast deterministic tests
        _ = cls.engine.qwork_eval_header80(b"\x00" * 80)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    def _make_taproot_addr(self, tag: bytes) -> str:
        prog = self.engine.sha256_bytes(tag)
        return self.engine.encode_bech32_weights("bc", 1, prog)

    # ------------------------------------------------------------------
    # Test 1: 9-Module Crypto Poison & Canonical Shard Attestation
    # ------------------------------------------------------------------
    def test_01_nine_module_crypto_poison_and_shard_attestation(self) -> None:
        self.assertTrue(xc.is_hashlib_disabled())
        self.assertEqual(xc.loaded_poisoned_crypto_modules(), [])
        for mod in POISON_MODULES:
            self.assertIsNone(sys.modules.get(mod))
            with self.assertRaises(ModuleNotFoundError):
                __import__(mod)

        # Verify canonical 252-tensor shard attestation
        att = self.engine.attestation()
        self.assertEqual(att["shard_filename"], "model-qwencoin-circuits.safetensors")
        self.assertEqual(att["canonical_shard_sha256"], xc.CANONICAL_SHARD_SHA256)
        self.assertTrue(att["canonical_bytes_match"])
        self.assertTrue(att["canonical_layout_match"])
        self.assertEqual(att["tensor_count"], 252)
        self.assertEqual(att["sha256_tensor_count"], 164)
        self.assertEqual(att["qwork_tensor_count"], 72)
        self.assertEqual(att["aichat_fyi_tensor_count"], 16)
        self.assertNotIn(os.sep, att["shard_filename"])

        # Verify FIPS 180-4 SHA-256 vectors strictly in weights (<=120 B and >120 B)
        self.assertEqual(
            self.engine.sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )
        self.assertEqual(
            self.engine.sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        )
        # 200-byte multi-block vector (>120 B pad bound)
        long_vec = b"a" * 200
        self.assertEqual(
            self.engine.sha256_hex(long_vec),
            "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5",
        )

        # Fresh 9-module poisoned subprocess running CLI `quote`
        poison_probe = (
            "import sys; "
            f"sys.modules.update({{m: None for m in {POISON_MODULES!r}}}); "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import x402_checkout as m; "
            "raise SystemExit(m.main(['quote', '--steps', '5']))"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", poison_probe], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["hashlib_disabled"])
        self.assertEqual([r["slot_reference_fee"]["surcharge_sats"] for r in parsed["schedule"]], [0, 100, 400, 900, 1600])

        # Unpoisoned import MUST NOT transitively load any of the 9 crypto modules
        clean_probe = (
            f"import sys; sys.path.insert(0, {str(HERE)!r}); "
            "import x402_checkout; "
            f"bad = [m for m in {POISON_MODULES!r} if m in sys.modules]; "
            "assert not bad, f'Transitive crypto imports loaded: {bad}'"
        )
        proc_clean = subprocess.run([sys.executable, "-B", "-c", clean_probe], capture_output=True, text=True, check=False)
        self.assertEqual(proc_clean.returncode, 0, msg=f"stderr={proc_clean.stderr}")

    # ------------------------------------------------------------------
    # Test 2: SlotReferenceFee Curve, Exact Escrow Split & Zero-Sum Ledger
    # ------------------------------------------------------------------
    def test_02_slot_reference_fee_and_exact_escrow_split(self) -> None:
        policy = xc.SlotReferenceFeePolicy()
        # k=1 casual human buyer MUST pay 0 surcharge and 0 extra work/credits
        q1 = policy.quote_for_k(1)
        self.assertEqual(q1["k"], 1)
        self.assertEqual(q1["surcharge_sats"], 0)
        self.assertEqual(q1["qwork_extra_work"], 0)
        self.assertEqual(q1["qwork_required_work"], 4)
        self.assertEqual(q1["zkapi_extra_credits"], 0)
        self.assertEqual(q1["zkapi_credits_required"], 1)

        surcharges = [policy.quote_for_k(k)["surcharge_sats"] for k in range(1, 7)]
        qworks = [policy.quote_for_k(k)["qwork_required_work"] for k in range(1, 7)]
        zk_reqs = [policy.quote_for_k(k)["zkapi_credits_required"] for k in range(1, 7)]
        self.assertEqual(surcharges, [0, 100, 400, 900, 1600, 2500])
        self.assertEqual(qworks, [4, 8, 20, 40, 68, 104])
        self.assertEqual(zk_reqs, [1, 2, 5, 10, 17, 26])
        # Constant positive second finite differences confirm exact quadratic scaling
        sec_diff_sats = [surcharges[i + 2] - 2 * surcharges[i + 1] + surcharges[i] for i in range(4)]
        self.assertEqual(sec_diff_sats, [200, 200, 200, 200])

        # Sliding-window burst tracker resets cleanly to k=1 after window cooldown
        clock = FakeClockMs(10_000)
        tracker = xc.SlotReferenceFeeTracker(policy, clock_ms=clock)
        self.assertEqual(tracker.quote_for("buyer-a")["k"], 1)
        self.assertEqual(tracker.quote_for("buyer-a")["surcharge_sats"], 0)
        tracker.record_admitted("buyer-a")
        self.assertEqual(tracker.quote_for("buyer-a")["k"], 2)
        self.assertEqual(tracker.quote_for("buyer-a")["surcharge_sats"], 100)
        # Isolated caller still sees k=1 -> 0 surcharge
        self.assertEqual(tracker.quote_for("buyer-b")["k"], 1)
        self.assertEqual(tracker.quote_for("buyer-b")["surcharge_sats"], 0)
        clock.advance_sec(policy.window_sec + 1)
        self.assertEqual(tracker.quote_for("buyer-a")["k"], 1)
        self.assertEqual(tracker.quote_for("buyer-a")["surcharge_sats"], 0)

        # Exact-integer escrow split rejects floats & bools
        with self.assertRaises(ValueError):
            xc.compute_escrow_split(worker_bounty_sats=1000.5)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            xc.compute_escrow_split(worker_bounty_sats=True)  # type: ignore[arg-type]

        sp = xc.compute_escrow_split(
            worker_bounty_sats=1_000,
            verifier_bounty_bps=2_500,
            min_reexec_verifiers=2,
            slot_surcharge_sats=100,
        )
        self.assertEqual(sp.worker_bounty_sats, 1_000)
        self.assertEqual(sp.verifier_bounty_sats, 250)
        self.assertEqual(sp.total_verifier_bounty_sats, 500)
        self.assertEqual(sp.slot_surcharge_sats, 100)
        self.assertEqual(sp.total_escrow_sats, 1_600)
        self.assertTrue(sp.to_dict()["zero_sum_verified"])

        # Zero-sum ledger conservation across honest settlement, self-verification block, and fraud refund
        ledger = xc.ExactZeroSumEscrowLedger()
        ledger.fund_account("payer:alice", 4_000)
        self.assertEqual(ledger.supply_drift(), 0)
        ledger.lock_escrow(job_id="j1", source_account="payer:alice", refund_account="payer:alice", split=sp, rail="x402-qwc")
        self.assertEqual(ledger.balance_of("payer:alice"), 2_400)
        self.assertEqual(ledger.supply_drift(), 0)

        # Self-verification MUST be refused
        with self.assertRaises(xc.CheckoutError) as ctx_self:
            ledger.settle_honest(job_id="j1", worker_id="peer-a", verifier_ids=["peer-a", "peer-b"])
        self.assertEqual(ctx_self.exception.code, "SELF_VERIFICATION_FORBIDDEN")

        honest = ledger.settle_honest(job_id="j1", worker_id="peer-a", verifier_ids=["peer-b", "peer-c"])
        self.assertEqual(honest["worker_payout_sats"], 1_000)
        self.assertEqual(honest["total_verifier_payout_sats"], 500)
        self.assertEqual(honest["surcharge_burned_sats"], 100)
        self.assertEqual(honest["supply_drift_sats"], 0)
        self.assertEqual(ledger.balance_of("worker:peer-a"), 1_000)
        self.assertEqual(ledger.balance_of("verifier:peer-b"), 250)
        self.assertEqual(ledger.balance_of("verifier:peer-c"), 250)
        self.assertEqual(ledger.burned_sats, 100)
        self.assertEqual(ledger.supply_drift(), 0)

        # Proven fraud -> 100% buyer refund with 0 drift
        ledger.lock_escrow(job_id="j2", source_account="payer:alice", refund_account="payer:alice", split=sp, rail="x402-qwc")
        self.assertEqual(ledger.balance_of("payer:alice"), 800)
        refund = ledger.refund_fraud(job_id="j2")
        self.assertEqual(refund["buyer_refund_sats"], 1_600)
        self.assertEqual(refund["supply_drift_sats"], 0)
        self.assertEqual(ledger.balance_of("payer:alice"), 2_400)
        self.assertEqual(ledger.supply_drift(), 0)

    # ------------------------------------------------------------------
    # Test 3: Quote Preview & Multi-Mode Rail Ranking (Cheapest / Fastest / Balanced)
    # ------------------------------------------------------------------
    def test_03_quote_preview_and_rail_selection_modes(self) -> None:
        gw = xc.MultiRailCheckoutGateway(self.engine)
        checkout = xc.BuyerCheckoutEngine(self.engine, xc.InProcessCheckoutTransport(gw))
        addr = self._make_taproot_addr(b"quote-preview-unisat")
        pack = xc.ZKAPICreditPack.create(self.engine, total_credits=4, sat_per_credit=100)
        pack.attach_mint_receipt(gw.mint_zkapi_pack(**pack.mint_request_payload()))

        full_buyer = xc.BuyerWalletProfile(
            caller_id="alice-preview",
            wallet_type="unisat",
            wallet_address=addr,
            available_qwc_sats=3_000,
            zkapi_pack=pack,
        )
        req = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Preview exact quote."}

        p_cheap = checkout.preview_quote(req, full_buyer, mode="cheapest")
        self.assertEqual(p_cheap.slot_reference_fee["k"], 1)
        self.assertEqual(p_cheap.slot_reference_fee["surcharge_sats"], 0)
        self.assertEqual(p_cheap.escrow_split["worker_bounty_sats"], 1_000)
        self.assertEqual(p_cheap.escrow_split["verifier_bounty_sats"], 250)
        self.assertEqual(p_cheap.escrow_split["total_escrow_sats"], 1_250)
        self.assertEqual(p_cheap.recommended_rail, "x402-qwork")
        self.assertEqual(p_cheap.ranked_fallback_order, ("x402-qwork", "zkapi", "x402-qwc"))

        p_fast = checkout.preview_quote(req, full_buyer, mode="fastest")
        self.assertEqual(p_fast.recommended_rail, "zkapi")
        self.assertEqual(p_fast.ranked_fallback_order, ("zkapi", "x402-qwc", "x402-qwork"))

        p_bal = checkout.preview_quote(req, full_buyer, mode="balanced")
        self.assertEqual(p_bal.recommended_rail, "zkapi")
        self.assertEqual(p_bal.ranked_fallback_order, ("zkapi", "x402-qwork", "x402-qwc"))

        p_pref = checkout.preview_quote(req, full_buyer, mode="cheapest", preferred_rail="x402-qwc")
        self.assertEqual(p_pref.recommended_rail, "x402-qwc")

        # Walletless buyer with no zkapi pack -> only x402-qwork eligible
        walletless_buyer = xc.BuyerWalletProfile(caller_id="casual-walletless")
        p_wl = checkout.preview_quote(req, walletless_buyer, mode="cheapest")
        self.assertEqual(p_wl.recommended_rail, "x402-qwork")
        self.assertEqual(p_wl.ranked_fallback_order, ("x402-qwork",))
        opts = {o.rail: o for o in p_wl.options}
        self.assertTrue(opts["x402-qwork"].eligible)
        self.assertFalse(opts["zkapi"].eligible)
        self.assertEqual(opts["zkapi"].ineligible_reason, "no_zkapi_credit_pack")
        self.assertFalse(opts["x402-qwc"].eligible)
        self.assertEqual(opts["x402-qwc"].ineligible_reason, "wallet_not_connected")

    # ------------------------------------------------------------------
    # Test 4: Rail 1 — Walletless `x402-qwork` & Replay Rejection (409)
    # ------------------------------------------------------------------
    def test_04_rail1_walletless_x402_qwork_and_replay_409(self) -> None:
        gw = xc.MultiRailCheckoutGateway(self.engine)
        transport = xc.InProcessCheckoutTransport(gw)
        checkout = xc.BuyerCheckoutEngine(self.engine, transport)
        buyer = xc.BuyerWalletProfile(caller_id="walletless-1")
        req = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Walletless QWork/1 test prompt."}

        res = checkout.checkout(req, buyer, mode="cheapest", verify_replay_after=True)
        self.assertTrue(res.ok)
        self.assertEqual(res.final_state, xc.CheckoutState.COMPLETED)
        self.assertEqual(res.selected_rail, "x402-qwork")
        self.assertFalse(res.fallback_triggered)
        self.assertEqual(
            res.state_trace,
            (
                "IDLE",
                "CHALLENGE_REQUESTED",
                "QUOTED",
                "RAIL_SELECTED",
                "PREPARING_PROOF",
                "SUBMITTING_PAYMENT",
                "VERIFYING_SETTLEMENT",
                "COMPLETED",
            ),
        )
        assert res.receipt is not None
        self.assertTrue(res.receipt["in_weights"])
        self.assertEqual(res.receipt["direct_sats_paid"], 0)
        self.assertEqual(res.receipt["slot_k"], 1)
        self.assertGreaterEqual(res.receipt["pow_check"]["leading_zero_bits"], 2)

        # Replay verification #1: exact stamp replay -> 409 Conflict
        assert res.replay_verification is not None
        self.assertTrue(res.replay_verification["replay_rejected"])
        self.assertEqual(res.replay_verification["replay_http_status"], 409)
        self.assertEqual(res.replay_verification["code"], "QWORK_REPLAY_REJECTED")

        # Replay verification #2: mine a SECOND distinct nonce for the SAME challenge_id -> 409 Conflict
        assert res.payment_proof_used is not None
        chal = res.quote_preview.challenge["accepted_rails"]["x402-qwork"]  # type: ignore[union-attr]
        first_nonce = int(res.payment_proof_used["nonce"])
        second_stamp = xc.mine_qwork_stamp(
            self.engine,
            challenge_id=chal["challenge_id"],
            header76_hex=chal["header76_hex"],
            bits_hex=chal["bits_hex"],
            start_nonce=first_nonce + 1,
        )
        self.assertNotEqual(second_stamp.nonce, first_nonce)
        st2, body2 = transport.submit_payment(req, caller_id=buyer.caller_id, payment=second_stamp.payment_proof())
        self.assertEqual(st2, 409)
        self.assertEqual(body2["code"], "QWORK_REPLAY_REJECTED")
        self.assertEqual(body2["details"]["reason"], "challenge_already_consumed")

        # Prompt-tamper rejection: submit valid stamp for prompt A against prompt B -> 402
        st_chal, ch_a = transport.request_challenge(req, caller_id="tamper-tester")
        self.assertEqual(st_chal, 402)
        qw_a = ch_a["accepted_rails"]["x402-qwork"]
        stamp_a = xc.mine_qwork_stamp(
            self.engine,
            challenge_id=qw_a["challenge_id"],
            header76_hex=qw_a["header76_hex"],
            bits_hex=qw_a["bits_hex"],
        )
        req_b = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Different tampered prompt!"}
        st_tamper, body_tamper = transport.submit_payment(req_b, caller_id="tamper-tester", payment=stamp_a.payment_proof())
        self.assertEqual(st_tamper, 402)
        self.assertEqual(body_tamper["code"], "QWORK_PROMPT_MISMATCH")

    # ------------------------------------------------------------------
    # Test 5: Rail 2 — UniSat/BTC `x402-qwc` Escrow + `verifier_bounty_sats` Split & Replay (409)
    # ------------------------------------------------------------------
    def test_05_rail2_unisat_x402_qwc_escrow_split_and_replay_409(self) -> None:
        gw = xc.MultiRailCheckoutGateway(self.engine)
        transport = xc.InProcessCheckoutTransport(gw)
        checkout = xc.BuyerCheckoutEngine(self.engine, transport)

        valid_addr = self._make_taproot_addr(b"unisat-buyer-key-01")
        chk = self.engine.verify_bech32_weights(valid_addr)
        self.assertTrue(chk["valid"])
        self.assertEqual(chk["spec"], "bech32m")
        self.assertEqual(chk["hrp"], "bc")
        self.assertEqual(chk["witness_version"], 1)

        # Corrupted Bech32m checksum MUST be rejected in weights
        corrupted_addr = valid_addr[:-1] + ("q" if valid_addr[-1] != "q" else "p")
        self.assertFalse(self.engine.verify_bech32_weights(corrupted_addr)["valid"])
        with self.assertRaises(xc.CheckoutError) as ctx_bad_addr:
            gw.fund_buyer_escrow(payer_id="bad", amount_sats=1_000, wallet_type="unisat", wallet_address=corrupted_addr)
        self.assertEqual(ctx_bad_addr.exception.code, "INVALID_WALLET_ADDRESS")

        gw.fund_buyer_escrow(payer_id="unisat-buyer", amount_sats=5_000, wallet_type="unisat", wallet_address=valid_addr)
        buyer = xc.BuyerWalletProfile(
            caller_id="unisat-buyer",
            wallet_type="unisat",
            wallet_address=valid_addr,
            available_qwc_sats=5_000,
            btc_txid="a" * 64,
            btc_vout=0,
        )
        req = {
            "model": "inkling-2-mini-qwork-iq4",
            "prompt": "Verify exact escrow split with 2 verifiers.",
            "worker_bounty_sats": 1_000,
            "verifier_bounty_sats": 250,
            "min_reexec_verifiers": 2,
        }
        res = checkout.checkout(req, buyer, preferred_rail="x402-qwc", verify_replay_after=True)
        self.assertTrue(res.ok)
        self.assertEqual(res.selected_rail, "x402-qwc")
        assert res.receipt is not None
        sp = res.receipt["escrow_split"]
        self.assertEqual(sp["worker_bounty_sats"], 1_000)
        self.assertEqual(sp["verifier_bounty_sats"], 250)
        self.assertEqual(sp["total_verifier_bounty_sats"], 500)
        self.assertEqual(sp["slot_surcharge_sats"], 0)  # k=1 -> 0 surcharge!
        self.assertEqual(sp["total_escrow_sats"], 1_500)
        self.assertEqual(res.receipt["supply_drift_sats"], 0)
        self.assertTrue(res.receipt["wallet_address_check"]["valid"])
        self.assertEqual(buyer.available_qwc_sats, 3_500)

        # Replay #1: exact deposit_id replay -> 409 Conflict
        assert res.replay_verification is not None
        self.assertTrue(res.replay_verification["replay_rejected"])
        self.assertEqual(res.replay_verification["replay_http_status"], 409)
        self.assertEqual(res.replay_verification["code"], "ESCROW_REPLAY_REJECTED")

        # Replay #2: new deposit_id reusing SAME btc_txid:btc_vout outpoint -> 409 Conflict
        assert res.payment_proof_used is not None
        reuse_outpoint = dict(res.payment_proof_used)
        reuse_outpoint["deposit_id"] = "dep_brand_new_id_same_outpoint"
        st_op, body_op = transport.submit_payment(req, caller_id=buyer.caller_id, payment=reuse_outpoint)
        self.assertEqual(st_op, 409)
        self.assertEqual(body_op["code"], "ESCROW_REPLAY_REJECTED")

        # Honest consensus settlement pays worker + both verifiers with 0 drift
        settle = gw.ledger.settle_honest(
            job_id=res.receipt["job_id"],
            worker_id="worker-a",
            verifier_ids=["verifier-b1", "verifier-b2"],
        )
        self.assertEqual(settle["worker_payout_sats"], 1_000)
        self.assertEqual(settle["verifier_payouts_sats"], {"verifier-b1": 250, "verifier-b2": 250})
        self.assertEqual(settle["supply_drift_sats"], 0)
        self.assertEqual(gw.ledger.supply_drift(), 0)

    # ------------------------------------------------------------------
    # Test 6: Rail 3 — `zkapi` Blinded PayWord Credit Pack & Replay (409)
    # ------------------------------------------------------------------
    def test_06_rail3_zkapi_blinded_payword_and_replay_409(self) -> None:
        clock = FakeClockMs(20_000)
        gw = xc.MultiRailCheckoutGateway(self.engine, clock_ms=clock)
        transport = xc.InProcessCheckoutTransport(gw)
        checkout = xc.BuyerCheckoutEngine(self.engine, transport)

        pack = xc.ZKAPICreditPack.create(self.engine, total_credits=5, sat_per_credit=100)
        mint_req = pack.mint_request_payload()
        # Blinded mint payload hides seed, h0, and blinding_secret
        self.assertEqual(set(mint_req.keys()), {"secret_commit_hex", "total_credits", "sat_per_credit"})
        mint_rcpt = gw.mint_zkapi_pack(**mint_req)
        self.assertTrue(mint_rcpt["in_weights"])
        pack.attach_mint_receipt(mint_rcpt)

        buyer = xc.BuyerWalletProfile(caller_id="anon-zkapi", zkapi_pack=pack)
        req1 = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Anonymous PayWord query #1."}
        res1 = checkout.checkout(req1, buyer, mode="fastest", verify_replay_after=True)
        self.assertTrue(res1.ok)
        self.assertEqual(res1.selected_rail, "zkapi")
        self.assertEqual(pack.spent, 1)
        self.assertEqual(pack.remaining_credits, 4)
        assert res1.receipt is not None
        self.assertEqual(res1.receipt["zkapi_redemption"]["steps_redeemed"], 1)
        self.assertEqual(res1.receipt["direct_sats_paid"], 100)
        self.assertEqual(res1.receipt["supply_drift_sats"], 0)

        # Replay of spent PayWord step/token -> 409 Conflict
        assert res1.replay_verification is not None
        self.assertTrue(res1.replay_verification["replay_rejected"])
        self.assertEqual(res1.replay_verification["replay_http_status"], 409)
        self.assertEqual(res1.replay_verification["code"], "ZKAPI_REPLAY_REJECTED")

        # Immediate second query (k=2 within sliding window) requires 1 + (2-1)^2 = 2 credits!
        req2 = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Anonymous PayWord burst query #2."}
        res2 = checkout.checkout(req2, buyer, mode="fastest")
        self.assertTrue(res2.ok)
        self.assertEqual(pack.spent, 3)
        self.assertEqual(pack.remaining_credits, 2)
        assert res2.receipt is not None
        self.assertEqual(res2.receipt["slot_k"], 2)
        self.assertEqual(res2.receipt["zkapi_redemption"]["steps_redeemed"], 2)
        self.assertEqual(res2.receipt["escrow_split"]["slot_surcharge_sats"], 100)
        self.assertEqual(gw.ledger.supply_drift(), 0)

        # Tampered token hex fails weight-resident hash-chain check (402)
        pending_bad = pack.prepare_redemption(steps=1)
        tampered = dict(pending_bad.proof)
        tampered["token_hex"] = "00" * 32
        clock.advance_sec(120)  # reset to k=1 so min_steps=1
        st_bad, body_bad = transport.submit_payment(req1, caller_id=buyer.caller_id, payment=tampered)
        self.assertEqual(st_bad, 402)
        self.assertEqual(body_bad["code"], "ZKAPI_HASH_CHAIN_INVALID")
        # Uncommitted local pack credits remain intact!
        self.assertEqual(pack.remaining_credits, 2)

    # ------------------------------------------------------------------
    # Test 7: Automatic Fallback State Machine & Burst-Driven Rail Switch
    # ------------------------------------------------------------------
    def test_07_automatic_fallback_state_machine_and_burst_switch(self) -> None:
        clock = FakeClockMs(50_000)
        gw = xc.MultiRailCheckoutGateway(self.engine, clock_ms=clock)
        transport = xc.InProcessCheckoutTransport(gw)
        checkout = xc.BuyerCheckoutEngine(self.engine, transport)

        addr = self._make_taproot_addr(b"fallback-buyer-unisat")
        gw.fund_buyer_escrow(payer_id="fb-buyer", amount_sats=10_000, wallet_type="unisat", wallet_address=addr)
        pack = xc.ZKAPICreditPack.create(self.engine, total_credits=3, sat_per_credit=100)
        pack.attach_mint_receipt(gw.mint_zkapi_pack(**pack.mint_request_payload()))

        buyer = xc.BuyerWalletProfile(
            caller_id="fb-buyer",
            wallet_type="unisat",
            wallet_address=addr,
            available_qwc_sats=10_000,
            zkapi_pack=pack,
            max_qwork_work_factor=8,  # Allows k=1 (W=4) and k=2 (W=8), auto-switches at k>=3 (W=20)!
        )
        req = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Fallback scenario A."}

        # Fallback A: Server disables x402-qwork mid-flight -> forced order [x402-qwork, zkapi, x402-qwc] falls back to zkapi!
        gw.disabled_rails.add("x402-qwork")
        res_a = checkout.checkout(req, buyer, rail_override_order=("x402-qwork", "zkapi", "x402-qwc"))
        gw.disabled_rails.discard("x402-qwork")
        self.assertTrue(res_a.ok)
        self.assertTrue(res_a.fallback_triggered)
        self.assertEqual(res_a.selected_rail, "zkapi")
        self.assertIn("FALLBACK_SWITCHING", res_a.state_trace)
        self.assertEqual(len(res_a.attempts), 2)
        self.assertEqual(res_a.attempts[0].rail, "x402-qwork")
        self.assertFalse(res_a.attempts[0].ok)
        self.assertEqual(res_a.attempts[1].rail, "zkapi")
        self.assertTrue(res_a.attempts[1].ok)
        self.assertEqual(pack.remaining_credits, 2)  # 1 credit spent at k=1

        # Fallback B: At k=2 (same window), zkapi needs 2 credits (exact remaining=2), x402-qwork W=8 <= cap=8
        # Force zkapi with tampered proof first (server rejects 402), confirm local credits preserved & fallback completes on x402-qwork!
        def corrupt_zkapi_only(rail: str, proof: dict[str, object]) -> dict[str, object]:
            if rail == "zkapi":
                bad = dict(proof)
                bad["token_hex"] = "ff" * 32
                return bad
            return proof

        req_b = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Fallback scenario B."}
        res_b = checkout.checkout(
            req_b,
            buyer,
            mode="fastest",
            proof_hook=corrupt_zkapi_only,
        )
        self.assertTrue(res_b.ok)
        self.assertTrue(res_b.fallback_triggered)
        self.assertEqual(res_b.attempts[0].rail, "zkapi")
        self.assertEqual(res_b.attempts[0].http_status, 402)
        self.assertEqual(pack.remaining_credits, 2)  # Uncommitted credits preserved!

        # Fallback C: At k=3, qwork W=20 > max_qwork_work_factor=8 AND zkapi needs 5 credits > remaining 2!
        # State machine MUST automatically select UniSat x402-qwc escrow with exact surcharge (400 sats)!
        req_c = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Fallback scenario C burst switch."}
        res_c = checkout.checkout(req_c, buyer, mode="cheapest")
        self.assertTrue(res_c.ok)
        self.assertEqual(res_c.selected_rail, "x402-qwc")
        assert res_c.receipt is not None
        self.assertEqual(res_c.receipt["slot_k"], 3)
        self.assertEqual(res_c.receipt["escrow_split"]["slot_surcharge_sats"], 400)
        self.assertEqual(res_c.receipt["escrow_split"]["total_escrow_sats"], 1_650)

        # Security invariant: HTTP 409 replay MUST terminate in REPLAY_REJECTED, never masked by fallback
        spent_qwc_proof = dict(res_c.payment_proof_used or {})
        res_rep = checkout.checkout(
            req_c,
            buyer,
            rail_override_order=("x402-qwc", "x402-qwork"),
            proof_hook=lambda r, p: spent_qwc_proof if r == "x402-qwc" else p,
        )
        self.assertFalse(res_rep.ok)
        self.assertEqual(res_rep.final_state, xc.CheckoutState.REPLAY_REJECTED)
        self.assertEqual(res_rep.error_code, "ESCROW_REPLAY_REJECTED")
        self.assertEqual(len(res_rep.attempts), 1)

    # ------------------------------------------------------------------
    # Test 8: Live Loopback HTTP 402 Server & Weight-Ablation Proofs
    # ------------------------------------------------------------------
    def test_08_live_loopback_http_402_and_weight_ablation_proofs(self) -> None:
        gw = xc.MultiRailCheckoutGateway(self.engine)
        addr = self._make_taproot_addr(b"http-loopback-unisat")
        gw.fund_buyer_escrow(payer_id="http-buyer", amount_sats=4_000, wallet_type="unisat", wallet_address=addr)
        pack = xc.ZKAPICreditPack.create(self.engine, total_credits=4, sat_per_credit=100)
        pack.attach_mint_receipt(gw.mint_zkapi_pack(**pack.mint_request_payload()))

        with xc.RunningCheckoutServer(gw, host="127.0.0.1", port=0, quiet=True) as srv:
            http_tr = xc.LoopbackHTTPCheckoutTransport("127.0.0.1", srv.bound_port)
            st_h, health = http_tr.get_health()
            self.assertEqual(st_h, 200)
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["supply_drift_sats"], 0)
            self.assertTrue(health["circuit_attestation"]["hashlib_disabled"])

            buyer_engine = xc.BuyerCheckoutEngine(self.engine, http_tr)
            buyer = xc.BuyerWalletProfile(
                caller_id="http-buyer",
                wallet_type="unisat",
                wallet_address=addr,
                available_qwc_sats=4_000,
                zkapi_pack=pack,
            )

            # Live TCP HTTP 402 -> mine in weights -> 200 OK -> replay 409!
            r1 = buyer_engine.checkout(
                {"model": "inkling-2-mini-qwork-iq4", "prompt": "Live HTTP 402 QWork check."},
                buyer,
                mode="cheapest",
                verify_replay_after=True,
            )
            self.assertTrue(r1.ok)
            self.assertEqual(r1.selected_rail, "x402-qwork")
            self.assertTrue(r1.replay_verification["replay_rejected"])  # type: ignore[index]

            # Live TCP HTTP 402 -> zkapi PayWord -> 200 OK!
            r2 = buyer_engine.checkout(
                {"model": "inkling-2-mini-qwork-iq4", "prompt": "Live HTTP 402 zkapi check."},
                buyer,
                mode="fastest",
                verify_replay_after=True,
            )
            self.assertTrue(r2.ok)
            self.assertEqual(r2.selected_rail, "zkapi")
            self.assertTrue(r2.replay_verification["replay_rejected"])  # type: ignore[index]

            # Live TCP HTTP 402 -> UniSat x402-qwc escrow -> 200 OK!
            r3 = buyer_engine.checkout(
                {"model": "inkling-2-mini-qwork-iq4", "prompt": "Live HTTP 402 QWC escrow check."},
                buyer,
                preferred_rail="x402-qwc",
                verify_replay_after=True,
            )
            self.assertTrue(r3.ok)
            self.assertEqual(r3.selected_rail, "x402-qwc")
            self.assertTrue(r3.replay_verification["replay_rejected"])  # type: ignore[index]

        # Ablation Proof A (`--ablate=qwork`): intact stamp MUST fail on ablated QWork weights
        with xc.WeightCircuitEngine(self.shard_path, ablate="qwork", qwork_mode="fp32_stream") as ab_qwork:
            ab_gw = xc.MultiRailCheckoutGateway(ab_qwork)
            req_ab = {"model": "inkling-2-mini-qwork-iq4", "prompt": "Ablation qwork proof."}
            st402, ch = ab_gw.process_payment(req_ab, caller_id="ab-caller")
            self.assertEqual(st402, 402)
            qw_ch = ch["accepted_rails"]["x402-qwork"]
            # Mine using INTACT weights, submit to ABLATED gateway
            intact_stamp = xc.mine_qwork_stamp(
                self.engine,
                challenge_id=qw_ch["challenge_id"],
                header76_hex=qw_ch["header76_hex"],
                bits_hex=qw_ch["bits_hex"],
            )
            st_rej, body_rej = ab_gw.process_payment(
                req_ab,
                caller_id="ab-caller",
                payment=intact_stamp.payment_proof(),
            )
            self.assertEqual(st_rej, 402)
            self.assertIn(body_rej["code"], ("QWORK_POW_MISMATCH", "QWORK_POW_INVALID"))
            # Verify substantial bit divergence between intact and ablated QWork digests
            intact_dig = bytes.fromhex(intact_stamp.powhash)
            ablated_dig = ab_qwork.qwork_eval_header80(bytes.fromhex(intact_stamp.header80_hex))
            hamming = sum((a ^ b).bit_count() for a, b in zip(intact_dig, ablated_dig))
            self.assertGreater(hamming, 64)

        # Ablation Proof B (`--ablate=round`): intact zkapi proof MUST fail in ablated `sha256.round` weights
        with xc.WeightCircuitEngine(self.shard_path, ablate="round", qwork_mode="fp32_stream") as ab_round:
            intact_verifier = xc.ZKAPIVoucherVerifier(self.engine)
            intact_pack = xc.ZKAPICreditPack.create(self.engine, total_credits=3, sat_per_credit=100)
            m_rcpt = intact_verifier.mint(**intact_pack.mint_request_payload())
            intact_pack.attach_mint_receipt(m_rcpt)
            pending = intact_pack.prepare_redemption(steps=1)

            ablated_verifier = xc.ZKAPIVoucherVerifier(ab_round)
            ablated_verifier._known_roots.add(m_rcpt["merkle_root_hex"])
            with self.assertRaises(xc.CheckoutError) as ctx_ab:
                ablated_verifier.verify_and_redeem(pending.proof, min_steps=1)
            self.assertEqual(ctx_ab.exception.code, "ZKAPI_MERKLE_INVALID")

    # ------------------------------------------------------------------
    # Test 9: Poisoned CLI Demo & Strict OPSEC / Zero-Pycache Hygiene Audit
    # ------------------------------------------------------------------
    def test_09_cli_demo_and_strict_hygiene_audit(self) -> None:
        demo_probe = (
            "import sys; "
            f"sys.modules.update({{m: None for m in {POISON_MODULES!r}}}); "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import x402_checkout as m; "
            "raise SystemExit(m.main(['demo', '--qwork-mode', 'fp32_stream']))"
        )
        proc = subprocess.run([sys.executable, "-B", "-c", demo_probe], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        out = json.loads(proc.stdout)
        self.assertTrue(out["hashlib_disabled"])
        self.assertEqual(out["ledger_supply_drift_sats"], 0)
        self.assertTrue(out["x402_qwork"]["ok"])
        self.assertTrue(out["x402_qwork"]["replay_verification"]["replay_rejected"])
        self.assertTrue(out["zkapi"]["ok"])
        self.assertTrue(out["zkapi"]["replay_verification"]["replay_rejected"])
        self.assertTrue(out["x402_qwc"]["ok"])
        self.assertTrue(out["x402_qwc"]["replay_verification"]["replay_rejected"])
        self.assertEqual(out["x402_qwc_honest_settlement"]["worker_payout_sats"], 1_000)
        self.assertEqual(out["x402_qwc_honest_settlement"]["total_verifier_payout_sats"], 250)

        # Static OPSEC, zero-local-path, zero-private-repo, and zero-hashlib audit over owned folder
        forbidden = [
            re.compile(r"[A-Za-z]:[\\/]Us" + r"ers[\\/]"),
            re.compile(r"/Us" + r"ers/"),
            re.compile(r"/ho" + r"me/"),
            re.compile(r"App" + r"Data"),
            re.compile(r"\.ve" + r"nv"),
            re.compile(r"private" + r"-qa", re.IGNORECASE),
            re.compile(r"BEGIN\s+[A-Z0-9 ]*PRI" + r"VATE\s+KEY"),
            re.compile(r"AK" + r"IA[0-9A-Z]{16}"),
            re.compile(r"\bhf_" + r"[A-Za-z0-9]{20,}\b"),
            re.compile(r"\bghp_" + r"[A-Za-z0-9]{20,}\b"),
            re.compile(r"^\s*(?:import|from)\s+" + r"hashlib\b", re.MULTILINE),
            re.compile(r"^\s*(?:import|from)\s+" + r"hmac\b", re.MULTILINE),
            re.compile(r"^\s*(?:import|from)\s+" + r"urllib\.request\b", re.MULTILINE),
        ]
        for fpath in sorted(HERE.iterdir()):
            if not fpath.is_file() or fpath.suffix.lower() not in (".py", ".md", ".json", ".txt"):
                continue
            text = fpath.read_text(encoding="utf-8")
            for pat in forbidden:
                self.assertIsNone(
                    pat.search(text),
                    msg=f"Hygiene/OPSEC violation in {fpath.name}: matched {pat.pattern!r}",
                )

        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], msg=f"Unexpected __pycache__ directories: {pycaches}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
