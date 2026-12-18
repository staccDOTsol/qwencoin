#!/usr/bin/env python3
"""End-to-end verification suite for `qwork_x402_barter.py` (ZERO `hashlib`).

Verifies:
  1. `sys.modules['hashlib'] = None` poison pass (both in-process & subprocess)
  2. Quadratic `SlotReferenceFee` difficulty curve & Bitcoin/Qwencoin compact `nBits` parity
  3. Live loopback HTTP `402` challenge -> weight-resident `QWork/1` mining -> `200 OK`
     + 0-bit exact INT32 cross-verification against `ErgoQwencoinWeights`
     + long prompt (>120 bytes) chained weight-resident SHA-256 & `/v1/chat/completions`
  4. Replay rejection (`409 Conflict`) for both exact stamp replay & same-challenge double-spend
  5. Tampered stamp rejection (`402 Payment Required`) across 5 tamper vectors
  6. Live burst quadratic difficulty escalation (`k = 0..4`, `W = [4, 8, 20, 40, 68]`),
     multi-caller isolation, and sliding-window cooldown reset
  7. Bidirectional `--ablate=qwork` proof (intact stamp rejected by ablated server & vice versa)
  8. CLI smoke test + strict OPSEC & zero-`__pycache__` audit
"""
from __future__ import annotations

import sys

# Poison stdlib hashlib & C hash backends BEFORE importing anything under test!
for _crypto_mod in ("hashlib", "_hashlib", "_sha256", "_sha3", "_sha512", "hmac"):
    sys.modules[_crypto_mod] = None  # type: ignore[assignment]

import json  # noqa: E402
import os  # noqa: E402
import re  # noqa: E402
import struct  # noqa: E402
import subprocess  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
import unittest  # noqa: E402
from pathlib import Path  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent
EFFICACY_DIR = REPO_ROOT / "efficacy"

for _p in (HERE, REPO_ROOT, EFFICACY_DIR):
    _ps = str(_p)
    if _p.is_dir() and _ps not in sys.path:
        sys.path.insert(0, _ps)

import qwork_x402_barter as qx  # noqa: E402
from fast_qwencoin_runtime import FastErgoQwencoinWeights  # noqa: E402
from qwencoin_ergo_runtime import ErgoQwencoinWeights, _compact_bits_to_target  # noqa: E402


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self._now = float(start)

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += float(seconds)


class TestQWorkX402Barter(unittest.TestCase):
    shard_path: Path
    weights: FastErgoQwencoinWeights
    weights_lock: threading.Lock
    measured_metrics: dict[str, object]

    @classmethod
    def setUpClass(cls) -> None:
        cls.shard_path = qx.default_shard_path()
        cls.weights_lock = threading.Lock()
        cls.weights = FastErgoQwencoinWeights(cls.shard_path, qwork_mode="fp32_cached")
        # Warm FP32 BLAS cache once so per-query measurements reflect steady-state serving.
        _ = cls.weights.qwork_eval_header80(b"\x00" * 80)
        cls.measured_metrics = {}

    @classmethod
    def tearDownClass(cls) -> None:
        cls.weights.close()

    def test_01_hashlib_poison_pass(self) -> None:
        self.assertIsNone(sys.modules.get("hashlib"))
        with self.assertRaises(ModuleNotFoundError):
            __import__("hashlib")

        # Verify CLI runs cleanly in a fresh poisoned subprocess with -B AND zero transitive crypto loads.
        probe = (
            "import sys; "
            "sys.modules.update({m: None for m in ('hashlib', '_hashlib', '_sha256', '_sha3', '_sha512', 'hmac')}); "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import qwork_x402_barter as m; "
            "raise SystemExit(m.main(['schedule', '--steps', '5', '--json']))"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        rows = json.loads(proc.stdout)
        self.assertEqual([r["work_factor"] for r in rows], [4, 8, 20, 40, 68])

        # Also confirm unpoisoned import never transitively loads hashlib / _hashlib / hmac.
        clean_probe = (
            f"import sys; sys.path.insert(0, {str(HERE)!r}); "
            "import qwork_x402_barter; "
            "bad = [m for m in ('hashlib', '_hashlib', '_sha256', '_sha3', '_sha512', 'hmac') if m in sys.modules]; "
            "assert not bad, f'Transitive crypto imports loaded: {bad}'"
        )
        proc_clean = subprocess.run(
            [sys.executable, "-B", "-c", clean_probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_clean.returncode, 0, msg=f"stderr={proc_clean.stderr}")

    def test_02_compact_bits_and_quadratic_curve(self) -> None:
        policy = qx.DifficultyPolicy(base_zero_bits=2, max_zero_bits=12, quadratic_slope=1)
        sched = policy.schedule(steps=8)
        works = [row["work_factor"] for row in sched]
        self.assertEqual(works, [4, 8, 20, 40, 68, 104, 148, 200])

        # Constant positive second finite difference proves pure +k^2 quadratic scaling.
        second_diffs = [works[i + 2] - 2 * works[i + 1] + works[i] for i in range(len(works) - 2)]
        self.assertEqual(second_diffs, [8] * 6)

        for row in sched:
            bits = int(row["bits_hex"], 16)
            target_local = qx.compact_bits_to_target(bits)
            target_ref = _compact_bits_to_target(bits)
            self.assertEqual(target_local, target_ref)
            self.assertEqual(f"{target_local:064x}", row["target_display"])
            # Leading zero bits of target itself guarantees every valid hash <= target has >= min_zero_bits.
            self.assertGreaterEqual(256 - target_local.bit_length(), row["min_zero_bits"])

    def test_03_live_loopback_402_mine_200_and_int32_parity(self) -> None:
        policy = qx.DifficultyPolicy(base_zero_bits=2, max_zero_bits=12, quadratic_slope=1)
        gw = qx.QWorkX402Gateway(
            self.weights,
            policy=policy,
            allow_slot_header=True,
            weights_lock=self.weights_lock,
        )
        with qx.RunningGatewayServer(gw, host="127.0.0.1", port=0, quiet=True) as srv:
            client = qx.QWorkX402Client("127.0.0.1", srv.bound_port, self.weights, weights_lock=self.weights_lock)

            # Health check exposes only shard basename, never local filesystem paths.
            health = client.health()
            self.assertEqual(health["status"], "ok")
            self.assertTrue(health["accountless"])
            self.assertTrue(health["hashlib_disabled"])
            self.assertEqual(health["circuit_shard"], "model-qwencoin-circuits.safetensors")
            self.assertNotIn(os.sep, health["circuit_shard"])

            # Live accountless 402 -> mine -> 200 completion.
            res = client.complete("Explain weight-resident QWork/1 proof of work.", slot="casual-1")
            self.assertEqual(res["challenge_status"], 402)
            self.assertIn("x402-qwork", res["challenge_www_authenticate"])
            self.assertEqual(res["completion_status"], 200)
            self.assertEqual(res["challenge"]["burst_index_k"], 0)
            self.assertEqual(res["challenge"]["work_factor"], 4)
            self.assertEqual(res["challenge"]["min_zero_bits"], 2)

            receipt = res["response"]["x402_receipt"]
            self.assertTrue(receipt["in_weights"])
            self.assertTrue(receipt["hashlib_disabled"])
            self.assertGreaterEqual(receipt["leading_zero_bits"], 2)
            self.assertEqual(receipt["powhash"], res["stamp"]["powhash"])
            self.assertEqual(receipt["header80_hex"], res["stamp"]["header80_hex"])
            self.assertIn("choices", res["response"])
            self.assertTrue(res["response"]["choices"][0]["text"])

            self.measured_metrics["casual_k0"] = {
                "work_factor": 4,
                "hashes_tried": res["stamp"]["hashes_tried"],
                "h0_ms": res["stamp"]["h0_ms"],
                "search_ms": res["stamp"]["search_ms"],
                "mine_ms": res["stamp"]["mine_ms"],
                "verify_ms": receipt["verify_ms"],
                "e2e_ms": res["e2e_ms"],
            }

            # Cross-verify mined header80 against canonical exact INT32 ErgoQwencoinWeights!
            header80 = bytes.fromhex(receipt["header80_hex"])
            ref_weights = ErgoQwencoinWeights(self.shard_path)
            ref_check = ref_weights.verify_pow_header80(header80)
            self.assertTrue(ref_check["valid"])
            self.assertEqual(ref_check["powhash"], receipt["powhash"])
            self.assertEqual(ref_check["powhash_display"], receipt["powhash_display"])
            self.assertEqual(ref_check["bits_hex"], receipt["bits_hex"])

            # Long prompt (>120 bytes) + /v1/chat/completions endpoint.
            long_prompt = "Weight-resident QWork/1 barter test " * 12  # >400 bytes
            chat_payload = {
                "model": qx.DEFAULT_MODEL_NAME,
                "messages": [{"role": "user", "content": long_prompt}],
                "max_tokens": 48,
            }
            st_c, _, body_c = client.request_raw(
                "POST", "/v1/chat/completions", body=chat_payload, headers={"X-Caller-Slot": "chat-long"}
            )
            self.assertEqual(st_c, 402)
            stamp_long = client.mine_for_challenge(chat_payload, body_c["challenge"])
            st_ok, _, body_ok = client.request_raw(
                "POST",
                "/v1/chat/completions",
                body=chat_payload,
                headers={"X-Caller-Slot": "chat-long", "X-Payment": stamp_long.payment_header_value()},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(body_ok["x402_receipt"]["powhash"], stamp_long.powhash.hex())

    def test_04_replay_rejection_409(self) -> None:
        gw = qx.QWorkX402Gateway(
            self.weights,
            policy=qx.DifficultyPolicy(base_zero_bits=2),
            allow_slot_header=True,
            weights_lock=self.weights_lock,
        )
        with qx.RunningGatewayServer(gw, host="127.0.0.1", port=0, quiet=True) as srv:
            client = qx.QWorkX402Client("127.0.0.1", srv.bound_port, self.weights, weights_lock=self.weights_lock)
            prompt = "Single-use stamp replay test"
            payload = {"model": qx.DEFAULT_MODEL_NAME, "prompt": prompt, "max_tokens": 64}

            res = client.complete(prompt, slot="replay-tester")
            self.assertEqual(res["completion_status"], 200)
            used_header = res["stamp"]["payment_header"]
            challenge_id = res["challenge"]["challenge_id"]
            header76 = bytes.fromhex(res["challenge"]["header76_hex"])
            bits = int(res["challenge"]["bits_hex"], 16)
            first_nonce = int(res["stamp"]["nonce"])

            # 1) Verbatim replay -> 409 Conflict (nullifier_already_spent).
            st_rep, hdrs_rep, body_rep = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload,
                headers={"X-Caller-Slot": "replay-tester", "X-Payment": used_header},
            )
            self.assertEqual(st_rep, 409)
            self.assertEqual(body_rep["error"], "stamp_replay")
            self.assertEqual(body_rep["reason"], "nullifier_already_spent")
            self.assertIn("x-qwork-nullifier", hdrs_rep)

            # 2) Same challenge_id with a SECOND distinct valid nonce -> 409 Conflict (challenge_already_consumed).
            second_stamp = qx.mine_qwork_stamp(
                self.weights,
                challenge_id=challenge_id,
                header76=header76,
                bits=bits,
                work_factor=4,
                start_nonce=first_nonce + 1,
                weights_lock=self.weights_lock,
            )
            self.assertNotEqual(second_stamp.nonce, first_nonce)
            st_dup, _, body_dup = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload,
                headers={"X-Caller-Slot": "replay-tester", "X-Payment": second_stamp.payment_header_value()},
            )
            self.assertEqual(st_dup, 409)
            self.assertEqual(body_dup["error"], "stamp_replay")
            self.assertEqual(body_dup["reason"], "challenge_already_consumed")

    def test_05_tampered_stamp_rejections_402(self) -> None:
        gw = qx.QWorkX402Gateway(
            self.weights,
            policy=qx.DifficultyPolicy(base_zero_bits=2),
            allow_slot_header=True,
            weights_lock=self.weights_lock,
        )
        with qx.RunningGatewayServer(gw, host="127.0.0.1", port=0, quiet=True) as srv:
            client = qx.QWorkX402Client("127.0.0.1", srv.bound_port, self.weights, weights_lock=self.weights_lock)
            payload_a = {"model": qx.DEFAULT_MODEL_NAME, "prompt": "Original prompt A", "max_tokens": 64}
            payload_b = {"model": qx.DEFAULT_MODEL_NAME, "prompt": "Swapped prompt B", "max_tokens": 64}

            st0, _, body0 = client.request_raw(
                "POST", "/v1/completions", body=payload_a, headers={"X-Caller-Slot": "tamper-slot"}
            )
            self.assertEqual(st0, 402)
            ch = body0["challenge"]
            valid_stamp = client.mine_for_challenge(payload_a, ch)

            # (a) Prompt-swap attack: valid stamp for prompt A sent with prompt B -> 402 prompt_digest_mismatch.
            st_swap, _, body_swap = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_b,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": valid_stamp.payment_header_value()},
            )
            self.assertEqual(st_swap, 402)
            self.assertEqual(body_swap["error"], "tampered_stamp")
            self.assertEqual(body_swap["details"]["check"], "prompt_digest_mismatch")

            # (b) Flipped nonce bit while keeping old powhash -> 402 powhash_mismatch.
            mutated = bytearray(valid_stamp.header80)
            mutated[79] ^= 0x01
            bad_nonce_hdr = (
                f"x402-qwork challenge={valid_stamp.challenge_id}; "
                f"header80={bytes(mutated).hex()}; powhash={valid_stamp.powhash.hex()}"
            )
            st_mut, _, body_mut = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_a,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": bad_nonce_hdr},
            )
            self.assertEqual(st_mut, 402)
            self.assertEqual(body_mut["error"], "powhash_verification_failed")
            self.assertEqual(body_mut["details"]["check"], "powhash_mismatch")

            # (c) Honest powhash for a losing nonce (fails target) -> 402 insufficient_pow.
            header76 = bytes.fromhex(ch["header76_hex"])
            target = qx.compact_bits_to_target(int(ch["bits_hex"], 16))
            losing_header80 = b""
            losing_dig = b""
            for candidate_nonce in range(1, 200):
                cand_hdr = header76 + struct.pack("<I", candidate_nonce)
                with self.weights_lock:
                    cand_dig = self.weights.qwork_eval_header80(cand_hdr)
                if int.from_bytes(cand_dig, "little") > target:
                    losing_header80 = cand_hdr
                    losing_dig = cand_dig
                    break
            self.assertTrue(losing_header80, "Expected to find a losing nonce quickly")
            losing_hdr = (
                f"x402-qwork challenge={valid_stamp.challenge_id}; "
                f"header80={losing_header80.hex()}; powhash={losing_dig.hex()}"
            )
            st_low, _, body_low = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_a,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": losing_hdr},
            )
            self.assertEqual(st_low, 402)
            self.assertEqual(body_low["error"], "insufficient_pow")
            self.assertEqual(body_low["details"]["check"], "target_not_met")

            # (d) Downgraded nBits inside header80 -> 402 timestamp_or_nbits_mismatch.
            downgraded = bytearray(valid_stamp.header80)
            struct.pack_into("<I", downgraded, 72, 0x207FFFFF)  # Attempt to downgrade 2b -> 1b
            down_hdr = (
                f"x402-qwork challenge={valid_stamp.challenge_id}; "
                f"header80={bytes(downgraded).hex()}; powhash={valid_stamp.powhash.hex()}"
            )
            st_dn, _, body_dn = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_a,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": down_hdr},
            )
            self.assertEqual(st_dn, 402)
            self.assertEqual(body_dn["error"], "tampered_stamp")
            self.assertEqual(body_dn["details"]["check"], "timestamp_or_nbits_mismatch")

            # (e) Malformed payment header -> 402 malformed_stamp.
            st_mal, _, body_mal = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_a,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": "Bearer invalid-key"},
            )
            self.assertEqual(st_mal, 402)
            self.assertEqual(body_mal["error"], "malformed_stamp")

            # Confirm original unspent valid stamp STILL succeeds on legitimate retry!
            st_ok, _, body_ok = client.request_raw(
                "POST",
                "/v1/completions",
                body=payload_a,
                headers={"X-Caller-Slot": "tamper-slot", "X-Payment": valid_stamp.payment_header_value()},
            )
            self.assertEqual(st_ok, 200)
            self.assertEqual(body_ok["x402_receipt"]["challenge_id"], valid_stamp.challenge_id)

    def test_06_quadratic_difficulty_escalation_on_burst_and_window_reset(self) -> None:
        clock = FakeClock(start=5000.0)
        policy = qx.DifficultyPolicy(
            base_zero_bits=2,
            max_zero_bits=12,
            quadratic_slope=1,
            window_seconds=30.0,
            challenge_ttl_seconds=120.0,
        )
        gw = qx.QWorkX402Gateway(
            self.weights,
            policy=policy,
            clock=clock,
            allow_slot_header=True,
            weights_lock=self.weights_lock,
        )
        with qx.RunningGatewayServer(gw, host="127.0.0.1", port=0, quiet=True) as srv:
            client = qx.QWorkX402Client("127.0.0.1", srv.bound_port, self.weights, weights_lock=self.weights_lock)

            expected_works = [4, 8, 20, 40, 68]
            expected_min_bits = [2, 3, 4, 5, 6]
            observed_works: list[int] = []
            burst_telemetry: list[dict[str, object]] = []

            for k in range(5):
                res = client.complete(f"Rapid burst query k={k}", slot="burst-caller-A")
                self.assertEqual(res["completion_status"], 200)
                ch = res["challenge"]
                st = res["stamp"]
                rc = res["response"]["x402_receipt"]

                self.assertEqual(ch["burst_index_k"], k)
                self.assertEqual(ch["work_factor"], expected_works[k])
                self.assertEqual(ch["min_zero_bits"], expected_min_bits[k])
                self.assertGreaterEqual(st["leading_zero_bits"], expected_min_bits[k])
                self.assertEqual(rc["work_factor"], expected_works[k])

                observed_works.append(ch["work_factor"])
                burst_telemetry.append(
                    {
                        "k": k,
                        "work_factor": ch["work_factor"],
                        "min_zero_bits": ch["min_zero_bits"],
                        "achieved_zero_bits": st["leading_zero_bits"],
                        "hashes_tried": st["hashes_tried"],
                        "mine_ms": st["mine_ms"],
                        "verify_ms": rc["verify_ms"],
                    }
                )
                clock.advance(1.0)

            self.assertEqual(observed_works, expected_works)
            second_diffs = [
                observed_works[i + 2] - 2 * observed_works[i + 1] + observed_works[i]
                for i in range(len(observed_works) - 2)
            ]
            self.assertEqual(second_diffs, [8, 8, 8])
            self.measured_metrics["burst_ladder"] = burst_telemetry

            # Independent casual Caller B in the same active window still pays base difficulty (k=0, W=4).
            pricing_b = client.pricing(slot="casual-caller-B")
            self.assertEqual(pricing_b["current_caller_quote"]["burst_index_k"], 0)
            self.assertEqual(pricing_b["current_caller_quote"]["work_factor"], 4)
            res_b = client.complete("Casual single human query", slot="casual-caller-B")
            self.assertEqual(res_b["challenge"]["work_factor"], 4)
            self.assertEqual(res_b["completion_status"], 200)

            # Advance past window_seconds -> Caller A cools down back to k=0 (W=4).
            clock.advance(31.0)
            pricing_a_after = client.pricing(slot="burst-caller-A")
            self.assertEqual(pricing_a_after["current_caller_quote"]["burst_index_k"], 0)
            self.assertEqual(pricing_a_after["current_caller_quote"]["work_factor"], 4)

    def test_07_ablate_qwork_rejection_proof(self) -> None:
        policy = qx.DifficultyPolicy(base_zero_bits=2)
        with FastErgoQwencoinWeights(self.shard_path, ablate="qwork", qwork_mode="fp32_stream") as ablated_w:
            # Verify ablated QWork weights collapse folded state to all zeros.
            sample_h0 = ablated_w.sha256_bytes(b"ablation-sanity-check")
            self.assertEqual(ablated_w.qwork_eval_raw(sample_h0, 0), b"\x00" * 32)

            # Direction A: Server runs `--ablate=qwork`, client mines with INTACT weights -> MUST reject (402).
            ab_gw = qx.QWorkX402Gateway(ablated_w, policy=policy, allow_slot_header=True)
            with qx.RunningGatewayServer(ab_gw, host="127.0.0.1", port=0, quiet=True) as ab_srv:
                intact_client = qx.QWorkX402Client(
                    "127.0.0.1", ab_srv.bound_port, self.weights, weights_lock=self.weights_lock
                )
                payload = {"model": qx.DEFAULT_MODEL_NAME, "prompt": "Ablation server proof", "max_tokens": 64}
                st_ch, _, body_ch = intact_client.request_raw("POST", "/v1/completions", body=payload)
                self.assertEqual(st_ch, 402)
                intact_stamp = intact_client.mine_for_challenge(payload, body_ch["challenge"])
                st_rej, _, body_rej = intact_client.request_raw(
                    "POST",
                    "/v1/completions",
                    body=payload,
                    headers={"X-Payment": intact_stamp.payment_header_value()},
                )
                self.assertEqual(st_rej, 402)
                self.assertEqual(body_rej["error"], "powhash_verification_failed")
                self.assertEqual(body_rej["details"]["ablate"], "qwork")
                self.assertGreater(body_rej["details"]["hamming_distance_bits"], 64)
                self.measured_metrics["ablate_server_hamming_bits"] = body_rej["details"]["hamming_distance_bits"]

            # Direction B: Server runs INTACT weights, client uses `--ablate=qwork` -> MUST reject (402).
            intact_gw = qx.QWorkX402Gateway(
                self.weights, policy=policy, allow_slot_header=True, weights_lock=self.weights_lock
            )
            with qx.RunningGatewayServer(intact_gw, host="127.0.0.1", port=0, quiet=True) as in_srv:
                ab_client = qx.QWorkX402Client("127.0.0.1", in_srv.bound_port, ablated_w)
                payload = {"model": qx.DEFAULT_MODEL_NAME, "prompt": "Ablation client proof", "max_tokens": 64}
                st_ch2, _, body_ch2 = ab_client.request_raw("POST", "/v1/completions", body=payload)
                self.assertEqual(st_ch2, 402)
                hdr76 = bytes.fromhex(body_ch2["challenge"]["header76_hex"])
                ab_hdr80 = hdr76 + struct.pack("<I", 0)
                ab_dig = ablated_w.qwork_eval_header80(ab_hdr80)
                ab_pay = (
                    f"x402-qwork challenge={body_ch2['challenge']['challenge_id']}; "
                    f"header80={ab_hdr80.hex()}; powhash={ab_dig.hex()}"
                )
                st_rej2, _, body_rej2 = ab_client.request_raw(
                    "POST",
                    "/v1/completions",
                    body=payload,
                    headers={"X-Payment": ab_pay},
                )
                self.assertEqual(st_rej2, 402)
                self.assertEqual(body_rej2["error"], "powhash_verification_failed")
                self.assertGreater(body_rej2["details"]["hamming_distance_bits"], 64)

    def test_08_cli_demo_and_opsec_hygiene(self) -> None:
        # 1) Smoke test `demo` subcommand in a fresh poisoned subprocess (-B, zero __pycache__).
        demo_probe = (
            "import sys; sys.modules['hashlib'] = None; "
            f"sys.path.insert(0, {str(HERE)!r}); "
            "import qwork_x402_barter as m; "
            "raise SystemExit(m.main(['demo', '--burst', '2', '--ablate-proof']))"
        )
        proc = subprocess.run(
            [sys.executable, "-B", "-c", demo_probe],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stderr={proc.stderr}")
        summary = json.loads(proc.stdout)
        self.assertTrue(summary["hashlib_disabled"])
        self.assertEqual(len(summary["burst_ladder"]), 2)
        self.assertEqual([r["work_factor"] for r in summary["burst_ladder"]], [4, 8])
        self.assertEqual(summary["replay_check"]["status"], 409)
        self.assertEqual(summary["ablate_qwork_proof"]["ablated_server_status"], 402)

        # 2) Strict OPSEC & zero-hashlib static audit over all files in this directory.
        forbidden_patterns = [
            re.compile(r"[A-Za-z]:[\\/]Us" + r"ers[\\/]"),
            re.compile(r"/Us" + r"ers/"),
            re.compile(r"/ho" + r"me/"),
            re.compile(r"App" + r"Data"),
            re.compile(r"\.ve" + r"nv"),
            re.compile(r"BEGIN\s+(RSA\s+|EC\s+|OPENSSH\s+)?PRI" + r"VATE\s+KEY"),
            re.compile(r"AK" + r"IA[0-9A-Z]{16}"),
            re.compile(r"\b(?:import|from)\s+" + r"hashlib\b"),
        ]
        for fpath in sorted(HERE.iterdir()):
            if not fpath.is_file():
                continue
            if fpath.suffix.lower() not in (".py", ".md", ".json", ".txt"):
                continue
            text = fpath.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                self.assertIsNone(
                    pat.search(text),
                    msg=f"OPSEC/hashlib violation in {fpath.name}: matched {pat.pattern!r}",
                )

        # 3) Zero __pycache__ inside owned directory.
        pycaches = list(HERE.rglob("__pycache__"))
        self.assertEqual(pycaches, [], msg=f"Unexpected __pycache__ directories: {pycaches}")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestQWorkX402Barter)
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(suite)
    if TestQWorkX402Barter.measured_metrics:
        print("\n=== MEASURED QWORK-X402 TELEMETRY ===")
        print(json.dumps(TestQWorkX402Barter.measured_metrics, indent=2))
    raise SystemExit(0 if result.wasSuccessful() else 1)
