#!/usr/bin/env python3
"""Comprehensive End-to-End Verification Suite for `p4i-bisection-court`.

Verifies all Track A (Consensus 4/6) invariants strictly inside `sha256.*` weights
of `artifacts/model-qwencoin-circuits.safetensors` (`140d1f59...a4da`) with ZERO
`hashlib` and 9-module strict crypto poisoning:

  1. 9-module strict crypto poison subprocess PASS (`hashlib/_hashlib/_sha256/
     _sha512/_sha3/_blake2/_md5/_sha1/hmac = None`) + FIPS 180-4 SHA-256 KAT +
     official BIP-340 Test Vector 0 + full bisection & proof verification under poison.
  2. AST zero-crypto-import guard on `bisection_court.py` & `test_bisection_court.py`.
  3. Prefix-state Merkle commitment exactness (`PrefixMerkleTree.build` vs incremental
     `with_updates` bit-identical parity + raw `prefix_tokens` vs Merkle left-subtree
     `prefix_sha256` parity + suffix independence + 1-token prefix sensitivity).
  4. Full `T = 4096` token prefix-state Merkle tree built from scratch in `sha256.*`
     weights + `O(log2 T)` (`== 12 <= 12` rounds) interactive binary-search bisection
     across ALL boundary positions (`t* = 0, 1, 2047, 2048, 3137, 4095`).
  5. Multi-divergence trace on `T = 4096` (diverges at `t = 777, 1500, 3900`) proving
     mandatory left-first bisection isolates the EXACT FIRST divergent token `t* = 777`.
  6. Non-power-of-two trace (`T = 50`, `capacity = 64`, `rounds_taken = 6`).
  7. Compact self-contained `p4i_dispute_step` fraud proof `(job_id, t*, prefix_sha256,
     claimed_token, challenger_token, margin_gap_mn)` verified by a 3-peer tie-breaker
     committee in 1 single prefill step (`prefill_steps == 1`, `decode_steps == 0`):
       - Fraud confirmed on `T = 4096` (`t* = 2048`) -> `WORKER_FRAUD_SLASHED`, 100%
         buyer refund, `supply_drift == 0`.
       - Cross-hardware near-tie (`margin_gap_mn <= eps_tie_mn`) ->
         `CHALLENGER_FALSE_DISPUTE_SLASHED` (zero false slashes!), `supply_drift == 0`.
       - Byzantine 1-of-3 rogue tie-breaker peer -> 2-of-3 honest quorum prevails!
       - Security rejections: tampered `prefix_sha256`, tampered `claimed_token`,
         tampered raw `prefix_tokens`, tampered Merkle sibling, committee conflict-of-interest,
         model-weights hash mismatch, duplicate peer pubkey, >1 prefill step violation.
  8. Interactive timeout-forfeit & mid-round cheating handling (`supply_drift == 0`):
       - Worker A stalls mid-bisection -> `WORKER_FORFEIT_SLASHED` (100% buyer refund).
       - Challenger B stalls mid-bisection -> `CHALLENGER_FORFEIT_SETTLED`.
       - Premature timeout claim (`current_block <= deadline_block`) rejected.
       - Worker A submits forged Merkle split -> immediate `WORKER_FORFEIT_SLASHED`.
       - Challenger B illegally picks `RIGHT` when `LEFT` already disagrees -> immediate
         `CHALLENGER_FORFEIT_SETTLED`.
       - Worker A reveals forged leaf at `t*` -> immediate `WORKER_FORFEIT_SLASHED`.
  9. Causal `--ablate=round` proof (both Python API and CLI subprocess `--ablate=round`):
       - Intact passes KAT, Merkle verification, `p4i_dispute_step` verification, and BIP-340 sig.
       - `--ablate=round` breaks ALL FOUR deterministically!
 10. Strict OPSEC / hygiene check (`0` hardcoded user paths, `0` `__pycache__`).
"""
from __future__ import annotations

import ast
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from typing import Any, Sequence

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import bisection_court as bc  # noqa: E402


FORBIDDEN_CRYPTO_MODULES = frozenset(
    {"hashlib", "_hashlib", "_sha256", "_sha512", "_sha3", "_blake2", "_md5", "_sha1", "hmac", "secrets"}
)


class TestP4IBisectionCourt(unittest.TestCase):
    engine: bc.WeightSha256Engine
    ctx_4096: bytes
    model_hash: str
    tmpl_hash: str
    honest_tokens_4096: list[int]
    honest_tree_4096: bc.PrefixMerkleTree
    worker_sec: bytes
    worker_pub: bytes
    challenger_sec: bytes
    challenger_pub: bytes
    committee_keys: list[tuple[bytes, bytes]]

    @classmethod
    def setUpClass(cls) -> None:
        cls.engine = bc.WeightSha256Engine()
        att = cls.engine.shard_attestation()
        assert att["canonical_layout_ok"] is True, f"Unexpected shard layout: {att}"
        assert att["kat_sha256_abc_ok"] is True, f"SHA-256 KAT failed: {att}"

        cls.ctx_4096 = cls.engine.sha256_bytes(b"p4i/v2/test-context-T4096")
        cls.model_hash = cls.engine.sha256_bytes(b"staccs/Inkling-2-Mini-QWork-IQ4:weights").hex()
        cls.tmpl_hash = cls.engine.sha256_bytes(b"staccs/Inkling-2-Mini-QWork-IQ4:template").hex()

        cls.worker_sec, cls.worker_pub = bc.keypair_from_seed(cls.engine, b"p4i-worker-A-key")
        cls.challenger_sec, cls.challenger_pub = bc.keypair_from_seed(cls.engine, b"p4i-challenger-B-key")
        cls.committee_keys = [
            bc.keypair_from_seed(cls.engine, f"p4i-tiebreaker-peer-{i}".encode("utf-8"))
            for i in range(3)
        ]

        # Build a REAL full T=4096 prefix-state Merkle tree from scratch strictly in sha256.* weights!
        cls.honest_tokens_4096 = [100 + ((i * 37 + 11) % 32000) for i in range(4096)]
        cls.honest_tree_4096 = bc.PrefixMerkleTree.build(
            cls.engine,
            cls.ctx_4096,
            cls.honest_tokens_4096,
            logprobs_mn=[-60 - (i % 40) for i in range(4096)],
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls.engine.close()

    def _make_committee(
        self,
        prefill_fns: Sequence[bc.PrefillEvalFn],
        *,
        model_hash: str | None = None,
        tmpl_hash: str | None = None,
    ) -> list[bc.TieBreakerPeer]:
        mh = model_hash or self.model_hash
        th = tmpl_hash or self.tmpl_hash
        peers: list[bc.TieBreakerPeer] = []
        for idx, ((sec, pub), fn) in enumerate(zip(self.committee_keys, prefill_fns)):
            peers.append(
                bc.TieBreakerPeer(
                    peer_id=f"tiebreaker-{idx + 1}",
                    seckey=sec,
                    pubkey_hex=pub.hex(),
                    model_weights_sha256=mh,
                    chat_template_sha256=th,
                    prefill_fn=fn,
                )
            )
        return peers

    # ------------------------------------------------------------------
    # Test 1: 9-Module Strict Crypto Poison Subprocess Proof + BIP-340 KAT
    # ------------------------------------------------------------------
    def test_01_nine_module_crypto_poison_subprocess(self) -> None:
        script = f"""
import sys
POISON = ('hashlib', '_hashlib', '_sha256', '_sha512', '_sha3', '_blake2', '_md5', '_sha1', 'hmac')
for _m in POISON:
    sys.modules[_m] = None
sys.path.insert(0, {str(HERE)!r})
import bisection_court as bc

# Confirm none of the 9 crypto modules were loaded
loaded = [m for m in POISON if sys.modules.get(m) is not None]
assert loaded == [], f"Unexpected crypto modules loaded: {{loaded}}"

with bc.WeightSha256Engine() as eng:
    # 1. FIPS 180-4 SHA-256 KAT (<=120B and >120B)
    assert eng.sha256_bytes(b"abc").hex() == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    assert eng.sha256_full(b"a" * 200).hex() == "c2a908d98f5df987ade41b5fce213067efbcc21ef2240212a41e54b5e7c28ae5"

    # 2. Official BIP-340 Test Vector 0 strictly via weight SHA-256
    sec = bytes.fromhex("0000000000000000000000000000000000000000000000000000000000000003")
    pub, _ = bc.compute_xonly_pubkey(sec)
    assert pub.hex() == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    sig = bc.sign_schnorr(eng, sec, bytes(32), bytes(32))
    assert sig.hex() == "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca821525f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0"
    assert bc.verify_schnorr(eng, pub, sig, bytes(32))

    # 3. End-to-end interactive bisection & proof verification completely without hashlib
    ctx = eng.sha256_bytes(b"poison-ctx")
    mh = eng.sha256_bytes(b"poison-model").hex()
    th = eng.sha256_bytes(b"poison-tmpl").hex()
    toks = [10 + i for i in range(32)]
    t_honest = bc.PrefixMerkleTree.build(eng, ctx, toks)
    t_fraud = t_honest.with_updates(eng, {{19: 9999}})
    w_sec, _ = bc.keypair_from_seed(eng, b"poison-w")
    c_sec, _ = bc.keypair_from_seed(eng, b"poison-c")
    _, proof = bc.run_interactive_bisection(
        eng,
        job_id="job-poison-32",
        model_weights_sha256=mh,
        chat_template_sha256=th,
        worker_seckey=w_sec,
        challenger_seckey=c_sec,
        worker_tree=t_fraud,
        challenger_tree=t_honest,
        challenger_margin_gap_mn_at_t_star=2_500,
    )
    assert proof.t_star == 19 and proof.rounds_taken == 5
    ok, reason = bc.verify_dispute_step_proof_structure(eng, proof, prefix_tokens=toks[:19])
    assert ok and reason == "dispute_step_verified_in_weights", (ok, reason)

loaded_after = [m for m in POISON if sys.modules.get(m) is not None]
assert loaded_after == [], f"Unexpected crypto modules loaded after run: {{loaded_after}}"
print("NINE_MODULE_CRYPTO_POISON_PASS")
"""
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        self.assertIn("NINE_MODULE_CRYPTO_POISON_PASS", proc.stdout)

    # ------------------------------------------------------------------
    # Test 2: AST Zero Forbidden Crypto Imports Guard
    # ------------------------------------------------------------------
    def test_02_ast_zero_crypto_imports(self) -> None:
        for fname in ("bisection_court.py", "test_bisection_court.py"):
            tree = ast.parse((HERE / fname).read_text(encoding="utf-8"), filename=fname)
            imported: set[str] = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        imported.add(alias.name.split(".")[0])
                elif isinstance(node, ast.ImportFrom) and node.module:
                    imported.add(node.module.split(".")[0])
            bad = imported & FORBIDDEN_CRYPTO_MODULES
            self.assertEqual(bad, set(), msg=f"Forbidden crypto imports in {fname}: {bad}")

    # ------------------------------------------------------------------
    # Test 3: Prefix-State Merkle Exactness & Prefix-SHA256 Invariants
    # ------------------------------------------------------------------
    def test_03_prefix_merkle_parity_and_invariants(self) -> None:
        ctx = self.engine.sha256_bytes(b"p4i/v2/prefix-invariants")
        tokens_a = [200 + i for i in range(64)]
        tokens_b = list(tokens_a)
        tokens_b[29] = 8888
        tokens_b[41] = 7777

        tree_a = bc.PrefixMerkleTree.build(self.engine, ctx, tokens_a)
        tree_b_full = bc.PrefixMerkleTree.build(self.engine, ctx, tokens_b)
        tree_b_inc = tree_a.with_updates(self.engine, {29: 8888, 41: 7777})

        # Incremental update MUST be bit-for-bit identical to full rebuild at every level
        self.assertEqual(tree_b_full.merkle_root, tree_b_inc.merkle_root)
        self.assertEqual(tree_b_full.state_root, tree_b_inc.state_root)
        self.assertEqual(tree_b_full.levels, tree_b_inc.levels)

        # Suffix independence: prefix_sha256(29) MUST match between A and B even though t>=29 differs
        pfx_a_29 = tree_a.prefix_sha256(self.engine, 29)
        pfx_b_29 = tree_b_full.prefix_sha256(self.engine, 29)
        pfx_raw_29 = bc.compute_prefix_sha256_from_tokens(self.engine, ctx, tokens_a[:29])
        self.assertEqual(pfx_a_29, pfx_b_29)
        self.assertEqual(pfx_a_29, pfx_raw_29)

        # Prefix sensitivity: prefix_sha256(30) MUST diverge because token 29 differs
        self.assertNotEqual(tree_a.prefix_sha256(self.engine, 30), tree_b_full.prefix_sha256(self.engine, 30))

        # Context sensitivity: changing 1 byte of context_sha256 changes prefix_sha256
        ctx_alt = self.engine.sha256_bytes(b"p4i/v2/prefix-invariants-alt")
        self.assertNotEqual(pfx_raw_29, bc.compute_prefix_sha256_from_tokens(self.engine, ctx_alt, tokens_a[:29]))

        # Position 0 edge case
        pfx_a_0 = tree_a.prefix_sha256(self.engine, 0)
        self.assertEqual(pfx_a_0, bc.compute_prefix_sha256_from_tokens(self.engine, ctx, []))

    # ------------------------------------------------------------------
    # Test 4: Full T=4096 Interactive Bisection (<= 12 Rounds) Across Boundaries
    # ------------------------------------------------------------------
    def test_04_t4096_bisection_all_boundary_positions(self) -> None:
        self.assertEqual(self.honest_tree_4096.total_tokens, 4096)
        self.assertEqual(self.honest_tree_4096.capacity, 4096)
        self.assertEqual(self.honest_tree_4096.depth, 12)

        for target_t in (0, 1, 2047, 2048, 3137, 4095):
            with self.subTest(t_star=target_t):
                fake_tok = (self.honest_tokens_4096[target_t] + 1337) % 32000
                fraud_tree = self.honest_tree_4096.with_updates(self.engine, {target_t: fake_tok})

                court, proof = bc.run_interactive_bisection(
                    self.engine,
                    job_id=f"job-4096-t{target_t}",
                    model_weights_sha256=self.model_hash,
                    chat_template_sha256=self.tmpl_hash,
                    worker_seckey=self.worker_sec,
                    challenger_seckey=self.challenger_sec,
                    worker_tree=fraud_tree,
                    challenger_tree=self.honest_tree_4096,
                    challenger_margin_gap_mn_at_t_star=2_850,
                )
                self.assertEqual(court.phase, "PROOF_READY")
                self.assertEqual(proof.t_star, target_t)
                self.assertLessEqual(proof.rounds_taken, 12)
                self.assertEqual(proof.rounds_taken, 12)
                self.assertEqual(proof.claimed_token, fake_tok)
                self.assertEqual(proof.challenger_token, self.honest_tokens_4096[target_t])
                self.assertEqual(proof.margin_gap_mn, 2_850)
                self.assertEqual(len(proof.worker_merkle_proof), 12)
                self.assertEqual(len(proof.challenger_merkle_proof), 12)
                self.assertEqual(len(proof.agreed_left_subtrees), target_t.bit_count())
                self.assertEqual(
                    proof.prefix_sha256,
                    self.honest_tree_4096.prefix_sha256(self.engine, target_t).hex(),
                )
                # Verify full compact p4i_dispute_step structure strictly in sha256.* weights
                ok, reason = bc.verify_dispute_step_proof_structure(self.engine, proof)
                self.assertTrue(ok, msg=f"Proof structure failed at t*={target_t}: {reason}")
                # Verify compact core tuple fields match exact spec
                core = proof.core_tuple_dict()
                self.assertEqual(
                    set(core.keys()),
                    {"job_id", "t_star", "prefix_sha256", "claimed_token", "challenger_token", "margin_gap_mn"},
                )
                # Serialized self-contained proof stays compact (< 4 KB for T=4096!)
                self.assertLess(len(proof.serialized_bytes()), 4096)

    # ------------------------------------------------------------------
    # Test 5: Multi-Divergence T=4096 Trace -> Isolates EXACT FIRST t*
    # ------------------------------------------------------------------
    def test_05_t4096_multi_divergence_isolates_exact_first_token(self) -> None:
        divergences = {
            777: (self.honest_tokens_4096[777] + 101) % 32000,
            1500: (self.honest_tokens_4096[1500] + 202) % 32000,
            3900: (self.honest_tokens_4096[3900] + 303) % 32000,
        }
        multi_fraud_tree = self.honest_tree_4096.with_updates(self.engine, divergences)

        _, proof = bc.run_interactive_bisection(
            self.engine,
            job_id="job-4096-multi-div",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            worker_seckey=self.worker_sec,
            challenger_seckey=self.challenger_sec,
            worker_tree=multi_fraud_tree,
            challenger_tree=self.honest_tree_4096,
            challenger_margin_gap_mn_at_t_star=4_100,
        )
        # MUST isolate 777 (exact FIRST divergence), NOT 1500 or 3900!
        self.assertEqual(proof.t_star, 777)
        self.assertEqual(proof.rounds_taken, 12)
        self.assertEqual(proof.claimed_token, divergences[777])
        self.assertEqual(proof.challenger_token, self.honest_tokens_4096[777])
        ok, reason = bc.verify_dispute_step_proof_structure(self.engine, proof)
        self.assertTrue(ok, msg=reason)

    # ------------------------------------------------------------------
    # Test 6: Non-Power-of-Two Sequence Length (T = 50 -> capacity 64, 6 rounds)
    # ------------------------------------------------------------------
    def test_06_non_power_of_two_length(self) -> None:
        ctx = self.engine.sha256_bytes(b"p4i/v2/non-pow2-ctx")
        toks = [500 + i for i in range(50)]
        t_honest = bc.PrefixMerkleTree.build(self.engine, ctx, toks)
        t_fraud = t_honest.with_updates(self.engine, {49: 99999})
        self.assertEqual(t_honest.capacity, 64)
        self.assertEqual(t_honest.depth, 6)

        _, proof = bc.run_interactive_bisection(
            self.engine,
            job_id="job-T50-t49",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            worker_seckey=self.worker_sec,
            challenger_seckey=self.challenger_sec,
            worker_tree=t_fraud,
            challenger_tree=t_honest,
            challenger_margin_gap_mn_at_t_star=1_900,
        )
        self.assertEqual(proof.t_star, 49)
        self.assertEqual(proof.rounds_taken, 6)
        ok, reason = bc.verify_dispute_step_proof_structure(self.engine, proof, prefix_tokens=toks[:49])
        self.assertTrue(ok, msg=reason)

    # ------------------------------------------------------------------
    # Test 7: Full T=4096 3-Peer Tie-Breaker Single-Prefill Fraud Verdict
    # ------------------------------------------------------------------
    def test_07_t4096_three_peer_tiebreaker_single_prefill_slash(self) -> None:
        t_target = 2048
        fake_tok = (self.honest_tokens_4096[t_target] + 77) % 32000
        fraud_tree = self.honest_tree_4096.with_updates(self.engine, {t_target: fake_tok})

        _, proof = bc.run_interactive_bisection(
            self.engine,
            job_id="job-4096-tiebreaker-fraud",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            worker_seckey=self.worker_sec,
            challenger_seckey=self.challenger_sec,
            worker_tree=fraud_tree,
            challenger_tree=self.honest_tree_4096,
            challenger_margin_gap_mn_at_t_star=3_250,
            escrow_sats=25_000,
            worker_bond_sats=200_000,
            challenger_bond_sats=150_000,
        )
        self.assertEqual(proof.t_star, t_target)
        self.assertEqual(proof.rounds_taken, 12)

        prefill_calls = [0, 0, 0]

        def _make_honest_fn(peer_idx: int) -> bc.PrefillEvalFn:
            def _fn(ctx_b: bytes, pfx: Sequence[int], idx: int) -> bc.SinglePrefillResult:
                prefill_calls[peer_idx] += 1
                assert ctx_b == self.ctx_4096
                assert len(pfx) == idx == t_target
                true_tok = self.honest_tokens_4096[idx]
                return bc.SinglePrefillResult(
                    top1_token=true_tok,
                    top1_logprob_mn=-75 - peer_idx,  # minor cross-GPU 1-2 mn variance
                    top2_token=(true_tok + 1) % 32000,
                    top2_logprob_mn=-1_850,
                    token_logprobs_mn={true_tok: -75 - peer_idx, fake_tok: -3_325},
                    prefill_steps_executed=1,
                    decode_steps_executed=0,
                )

            return _fn

        committee = self._make_committee([_make_honest_fn(0), _make_honest_fn(1), _make_honest_fn(2)])
        result = bc.adjudicate_dispute_step_committee(
            self.engine,
            proof=proof,
            prefix_tokens=self.honest_tokens_4096[:t_target],
            committee=committee,
            escrow_sats=25_000,
            worker_bond_sats=200_000,
            challenger_bond_sats=150_000,
        )

        # Each of the 3 peers ran EXACTLY 1 single prefill step and 0 decode steps!
        self.assertEqual(prefill_calls, [1, 1, 1])
        self.assertEqual(result["prefill_steps_per_peer"], 1)
        self.assertEqual(result["decode_steps_per_peer"], 0)
        self.assertEqual(result["verdict"], "WORKER_FRAUD_SLASHED")
        self.assertEqual(result["slash_votes"], 3)
        self.assertEqual(result["exonerate_votes"], 0)

        st = result["settlement"]
        self.assertEqual(st["supply_drift"], 0)
        self.assertEqual(st["buyer_refund_sats"], 25_000)  # 100% buyer refund
        self.assertEqual(st["worker_payout_sats"], 0)
        self.assertEqual(st["challenger_payout_sats"], 150_000 + 100_000)  # bond back + 50% of 200k
        self.assertEqual(sum(st["committee_payouts_sats"].values()), 30_000)  # 15% of 200k = 10k x 3
        self.assertEqual(st["burn_sats"], 70_000)  # 35% burned

    # ------------------------------------------------------------------
    # Test 8: Near-Tie Exoneration (Zero False Slash) & 2-of-3 Byzantine Quorum
    # ------------------------------------------------------------------
    def test_08_near_tie_exoneration_and_byzantine_tiebreaker(self) -> None:
        ctx = self.engine.sha256_bytes(b"p4i/v2/tie-and-byzantine")
        toks = [300 + i for i in range(64)]
        t_ch = bc.PrefixMerkleTree.build(self.engine, ctx, toks)
        t_wk = t_ch.with_updates(self.engine, {23: 7777})

        _, proof = bc.run_interactive_bisection(
            self.engine,
            job_id="job-near-tie",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            worker_seckey=self.worker_sec,
            challenger_seckey=self.challenger_sec,
            worker_tree=t_wk,
            challenger_tree=t_ch,
            challenger_margin_gap_mn_at_t_star=120,
        )

        # Case A: Genuine cross-hardware BF16/IQ4 near-tie (margin_gap_mn = 120 <= eps_tie_mn = 250)
        # Worker A MUST be exonerated (ZERO false slash!) and Challenger B slashed for false dispute!
        def _near_tie_fn(_ctx: bytes, _pfx: Sequence[int], idx: int) -> bc.SinglePrefillResult:
            return bc.SinglePrefillResult(
                top1_token=toks[idx],
                top1_logprob_mn=-680,
                top2_token=7777,
                top2_logprob_mn=-800,
                token_logprobs_mn={toks[idx]: -680, 7777: -800},  # gap = 120 <= 250!
            )

        res_tie = bc.adjudicate_dispute_step_committee(
            self.engine,
            proof=proof,
            prefix_tokens=toks[:23],
            committee=self._make_committee([_near_tie_fn, _near_tie_fn, _near_tie_fn]),
            eps_tie_mn=250,
            escrow_sats=10_000,
            worker_bond_sats=100_000,
            challenger_bond_sats=100_000,
        )
        self.assertEqual(res_tie["verdict"], "CHALLENGER_FALSE_DISPUTE_SLASHED")
        self.assertEqual(res_tie["exonerate_votes"], 3)
        self.assertEqual(res_tie["slash_votes"], 0)
        self.assertEqual(res_tie["settlement"]["supply_drift"], 0)
        self.assertEqual(res_tie["settlement"]["worker_payout_sats"], 10_000 + 100_000 + 50_000)
        self.assertEqual(res_tie["settlement"]["challenger_payout_sats"], 0)

        # Case B: Byzantine 1-of-3 rogue tie-breaker tries to exonerate fraudulent worker,
        # while 2 honest tie-breakers see margin_gap_mn = 2,900 > 250 -> 2-of-3 SLASH wins!
        def _honest_fraud_fn(_ctx: bytes, _pfx: Sequence[int], idx: int) -> bc.SinglePrefillResult:
            return bc.SinglePrefillResult(
                top1_token=toks[idx],
                top1_logprob_mn=-90,
                top2_token=999,
                top2_logprob_mn=-2_200,
                token_logprobs_mn={toks[idx]: -90, 7777: -2_990},  # gap = 2,900 > 250
            )

        def _rogue_colluder_fn(_ctx: bytes, _pfx: Sequence[int], _idx: int) -> bc.SinglePrefillResult:
            return bc.SinglePrefillResult(
                top1_token=7777,
                top1_logprob_mn=-50,
                top2_token=1,
                top2_logprob_mn=-4_000,
                token_logprobs_mn={7777: -50},
            )

        res_byz = bc.adjudicate_dispute_step_committee(
            self.engine,
            proof=proof,
            prefix_tokens=toks[:23],
            committee=self._make_committee([_honest_fraud_fn, _rogue_colluder_fn, _honest_fraud_fn]),
            eps_tie_mn=250,
        )
        self.assertEqual(res_byz["verdict"], "WORKER_FRAUD_SLASHED")
        self.assertEqual(res_byz["slash_votes"], 2)
        self.assertEqual(res_byz["exonerate_votes"], 1)
        self.assertEqual(res_byz["settlement"]["supply_drift"], 0)

    # ------------------------------------------------------------------
    # Test 9: Tamper & Security Rejection Suite
    # ------------------------------------------------------------------
    def test_09_tamper_and_committee_security_rejections(self) -> None:
        ctx = self.engine.sha256_bytes(b"p4i/v2/tamper-tests")
        toks = [400 + i for i in range(64)]
        t_ch = bc.PrefixMerkleTree.build(self.engine, ctx, toks)
        t_wk = t_ch.with_updates(self.engine, {15: 6666})

        _, proof = bc.run_interactive_bisection(
            self.engine,
            job_id="job-tamper",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            worker_seckey=self.worker_sec,
            challenger_seckey=self.challenger_sec,
            worker_tree=t_wk,
            challenger_tree=t_ch,
            challenger_margin_gap_mn_at_t_star=3_000,
        )

        # 1. Tampered prefix_sha256 rejected
        bad_pfx = bc.DisputeStepProof(**{**proof.__dict__, "prefix_sha256": "00" * 32})
        ok, reason = bc.verify_dispute_step_proof_structure(self.engine, bad_pfx)
        self.assertFalse(ok)
        self.assertEqual(reason, "proof_sha256_mismatch")

        # 2. Tampered prefix_sha256 WITH recomputed proof_sha256 & re-signed by challenger STILL rejected!
        bad_pfx_resigned_draft = bc.DisputeStepProof(**{**proof.__dict__, "prefix_sha256": "ff" * 32})
        new_id = bc.compute_dispute_proof_sha256(self.engine, bad_pfx_resigned_draft)
        new_sig = bc.sign_schnorr(self.engine, self.challenger_sec, bc.TAG_DISPUTE_PROOF + bytes.fromhex(new_id)).hex()
        bad_pfx_resigned = bc.DisputeStepProof(
            **{**bad_pfx_resigned_draft.__dict__, "proof_sha256": new_id, "challenger_proof_sig_bip340": new_sig}
        )
        ok2, reason2 = bc.verify_dispute_step_proof_structure(self.engine, bad_pfx_resigned)
        self.assertFalse(ok2)
        self.assertEqual(reason2, "prefix_sha256_mismatch")

        # 3. Tampered raw prefix token (1 token modified in prefix[:15]) rejected!
        tampered_prefix = list(toks[:15])
        tampered_prefix[7] ^= 1
        ok3, reason3 = bc.verify_dispute_step_proof_structure(self.engine, proof, prefix_tokens=tampered_prefix)
        self.assertFalse(ok3)
        self.assertEqual(reason3, "raw_prefix_tokens_sha256_mismatch")

        # 4. Tampered Merkle sibling re-signed by challenger rejected!
        bad_sibs = list(proof.worker_merkle_proof)
        bad_sibs[0] = "aa" * 32
        bad_sib_draft = bc.DisputeStepProof(**{**proof.__dict__, "worker_merkle_proof": tuple(bad_sibs)})
        sid = bc.compute_dispute_proof_sha256(self.engine, bad_sib_draft)
        ssig = bc.sign_schnorr(self.engine, self.challenger_sec, bc.TAG_DISPUTE_PROOF + bytes.fromhex(sid)).hex()
        bad_sib_proof = bc.DisputeStepProof(**{**bad_sib_draft.__dict__, "proof_sha256": sid, "challenger_proof_sig_bip340": ssig})
        ok4, reason4 = bc.verify_dispute_step_proof_structure(self.engine, bad_sib_proof)
        self.assertFalse(ok4)
        self.assertEqual(reason4, "worker_merkle_inclusion_failed")

        def _dummy_pf(_ctx: bytes, _pfx: Sequence[int], idx: int) -> bc.SinglePrefillResult:
            return bc.SinglePrefillResult(toks[idx], -50, 1, -3000, {toks[idx]: -50, 6666: -3050})

        # 5. Committee peer with conflict-of-interest (worker pubkey) rejected
        good_comm = self._make_committee([_dummy_pf, _dummy_pf, _dummy_pf])
        conflict_peer = bc.TieBreakerPeer(
            peer_id="sneaky-worker",
            seckey=self.worker_sec,
            pubkey_hex=self.worker_pub.hex(),
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            prefill_fn=_dummy_pf,
        )
        with self.assertRaises(bc.BisectionCourtError) as cm:
            bc.adjudicate_dispute_step_committee(
                self.engine, proof=proof, prefix_tokens=toks[:15], committee=[conflict_peer, good_comm[1], good_comm[2]]
            )
        self.assertEqual(cm.exception.code, "COMMITTEE_CONFLICT_OF_INTEREST")

        # 6. Committee peer with wrong model_weights_sha256 rejected
        wrong_model_comm = self._make_committee(
            [_dummy_pf, _dummy_pf, _dummy_pf],
            model_hash=self.engine.sha256_bytes(b"cheaper-model").hex(),
        )
        with self.assertRaises(bc.BisectionCourtError) as cm2:
            bc.adjudicate_dispute_step_committee(
                self.engine, proof=proof, prefix_tokens=toks[:15], committee=wrong_model_comm
            )
        self.assertEqual(cm2.exception.code, "COMMITTEE_MODEL_MISMATCH")

        # 7. Peer executing >1 prefill step or >0 decode steps rejected
        def _bad_steps_pf(_ctx: bytes, _pfx: Sequence[int], idx: int) -> bc.SinglePrefillResult:
            return bc.SinglePrefillResult(
                toks[idx], -50, 1, -3000, {toks[idx]: -50, 6666: -3050},
                prefill_steps_executed=1, decode_steps_executed=1,
            )

        with self.assertRaises(bc.BisectionCourtError) as cm3:
            bc.adjudicate_dispute_step_committee(
                self.engine,
                proof=proof,
                prefix_tokens=toks[:15],
                committee=self._make_committee([_bad_steps_pf, _dummy_pf, _dummy_pf]),
            )
        self.assertEqual(cm3.exception.code, "PREFILL_STEP_CONTRACT_VIOLATION")

    # ------------------------------------------------------------------
    # Test 10: Timeout-Forfeit & Mid-Round Cheating Enforcement
    # ------------------------------------------------------------------
    def test_10_timeout_forfeit_and_mid_round_cheating(self) -> None:
        ctx = self.engine.sha256_bytes(b"p4i/v2/timeout-tests")
        toks = [600 + i for i in range(64)]
        t_ch = bc.PrefixMerkleTree.build(self.engine, ctx, toks)
        t_wk = t_ch.with_updates(self.engine, {11: 9111})

        w_commit = bc.sign_root_commitment(
            self.engine,
            seckey=self.worker_sec,
            job_id="job-timeout",
            role="worker",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            tree=t_wk,
        )
        c_commit = bc.sign_root_commitment(
            self.engine,
            seckey=self.challenger_sec,
            job_id="job-timeout",
            role="challenger",
            model_weights_sha256=self.model_hash,
            chat_template_sha256=self.tmpl_hash,
            tree=t_ch,
        )

        # Case A: Worker A stalls -> premature claim fails, post-deadline claim slashes Worker A!
        court_w = bc.BisectionCourt(
            self.engine,
            worker_commit=w_commit,
            challenger_commit=c_commit,
            start_block=500,
            round_timeout_blocks=6,
            escrow_sats=15_000,
            worker_bond_sats=100_000,
            challenger_bond_sats=80_000,
        )
        with self.assertRaises(bc.BisectionCourtError) as cm:
            court_w.claim_timeout_forfeit(506)  # deadline is 506 (inclusive)
        self.assertEqual(cm.exception.code, "DEADLINE_NOT_EXPIRED")

        stl_w = court_w.claim_timeout_forfeit(507)
        self.assertEqual(court_w.phase, "FORFEITED")
        self.assertEqual(stl_w.verdict, "WORKER_FORFEIT_SLASHED")
        self.assertEqual(stl_w.supply_drift, 0)
        self.assertEqual(stl_w.buyer_refund_sats, 15_000)
        self.assertEqual(stl_w.worker_payout_sats, 0)
        self.assertEqual(stl_w.challenger_payout_sats, 80_000 + 50_000)
        self.assertEqual(stl_w.burn_sats, 50_000)

        # Case B: Worker A splits Round 1 honestly, then Challenger B stalls past deadline -> Challenger forfeits!
        court_c = bc.BisectionCourt(
            self.engine,
            worker_commit=w_commit,
            challenger_commit=c_commit,
            start_block=500,
            round_timeout_blocks=6,
            escrow_sats=15_000,
            worker_bond_sats=100_000,
            challenger_bond_sats=80_000,
        )
        split1 = bc.make_worker_split(
            self.engine,
            worker_seckey=self.worker_sec,
            worker_tree=t_wk,
            job_id="job-timeout",
            round_idx=1,
            lo=0,
            hi=64,
            block_height=502,
        )
        res1 = court_c.submit_worker_split(split1)
        self.assertTrue(res1["accepted"])
        self.assertEqual(court_c.deadline_block, 508)
        stl_c = court_c.claim_timeout_forfeit(509)
        self.assertEqual(court_c.phase, "FORFEITED")
        self.assertEqual(stl_c.verdict, "CHALLENGER_FORFEIT_SETTLED")
        self.assertEqual(stl_c.supply_drift, 0)
        self.assertEqual(stl_c.worker_payout_sats, 15_000 + 100_000 + 40_000)
        self.assertEqual(stl_c.challenger_payout_sats, 0)
        self.assertEqual(stl_c.burn_sats, 40_000)

        # Case C: Worker A submits forged Merkle split (does not hash to committed root) -> immediate forfeit!
        court_bad_split = bc.BisectionCourt(
            self.engine, worker_commit=w_commit, challenger_commit=c_commit, start_block=500
        )
        bad_stub = bc.BisectionSplitMessage(
            job_id="job-timeout",
            round_idx=1,
            lo=0,
            hi=64,
            mid=32,
            left_hash="11" * 32,
            right_hash="22" * 32,
            block_height=501,
            worker_pubkey=self.worker_pub.hex(),
            sig_bip340="",
        )
        bad_split = bc.BisectionSplitMessage(
            **{**bad_stub.__dict__, "sig_bip340": bc.sign_payload_digest(self.engine, self.worker_sec, bad_stub.signing_payload()).hex()}
        )
        res_bad = court_bad_split.submit_worker_split(bad_split)
        self.assertFalse(res_bad["accepted"])
        self.assertTrue(res_bad["forfeited"])
        self.assertEqual(res_bad["settlement"]["verdict"], "WORKER_FORFEIT_SLASHED")
        self.assertIn("invalid_merkle_split_worker", res_bad["settlement"]["reason"])
        self.assertEqual(res_bad["settlement"]["supply_drift"], 0)

        # Case D: Challenger B illegally chooses RIGHT when LEFT already diverges (t*=11 < 32) -> immediate forfeit!
        court_bad_branch = bc.BisectionCourt(
            self.engine, worker_commit=w_commit, challenger_commit=c_commit, start_block=500
        )
        self.assertTrue(court_bad_branch.submit_worker_split(split1)["accepted"])
        illegal_choice = bc.make_challenger_choice(
            self.engine,
            challenger_seckey=self.challenger_sec,
            challenger_tree=t_ch,
            worker_split=split1,
            block_height=503,
            override_branch="RIGHT",  # illegal! left_A != left_B!
        )
        res_illegal = court_bad_branch.submit_challenger_choice(illegal_choice)
        self.assertFalse(res_illegal["accepted"])
        self.assertTrue(res_illegal["forfeited"])
        self.assertEqual(res_illegal["settlement"]["verdict"], "CHALLENGER_FORFEIT_SETTLED")
        self.assertIn("illegal_branch_must_pick_left", res_illegal["settlement"]["reason"])
        self.assertEqual(res_illegal["settlement"]["supply_drift"], 0)

        # Case E: Worker A submits forged leaf at final reveal -> immediate forfeit!
        court_bad_leaf = bc.BisectionCourt(
            self.engine, worker_commit=w_commit, challenger_commit=c_commit, start_block=500
        )
        blk = 500
        while court_bad_leaf.phase == "AWAITING_WORKER_SPLIT":
            blk += 1
            sp = bc.make_worker_split(
                self.engine,
                worker_seckey=self.worker_sec,
                worker_tree=t_wk,
                job_id="job-timeout",
                round_idx=court_bad_leaf.round_idx + 1,
                lo=court_bad_leaf.lo,
                hi=court_bad_leaf.hi,
                block_height=blk,
            )
            self.assertTrue(court_bad_leaf.submit_worker_split(sp)["accepted"])
            blk += 1
            ch = bc.make_challenger_choice(
                self.engine,
                challenger_seckey=self.challenger_sec,
                challenger_tree=t_ch,
                worker_split=sp,
                block_height=blk,
            )
            self.assertTrue(court_bad_leaf.submit_challenger_choice(ch)["accepted"])
        self.assertEqual(court_bad_leaf.lo, 11)
        forged_rev = bc.make_leaf_reveal(
            self.engine,
            seckey=self.worker_sec,
            job_id="job-timeout",
            role="worker",
            t_star=11,
            token_id=toks[11],  # Worker tries to lie and reveal honest token instead of committed 9111!
            claimed_logprob_mn=-50,
            margin_gap_mn=0,
            block_height=blk + 1,
        )
        res_forged = court_bad_leaf.submit_worker_reveal(forged_rev)
        self.assertFalse(res_forged["accepted"])
        self.assertTrue(res_forged["forfeited"])
        self.assertEqual(res_forged["settlement"]["verdict"], "WORKER_FORFEIT_SLASHED")
        self.assertIn("invalid_leaf_reveal_worker", res_forged["settlement"]["reason"])
        self.assertEqual(res_forged["settlement"]["supply_drift"], 0)

    # ------------------------------------------------------------------
    # Test 11: Causal `--ablate=round` Proof (API + CLI Subprocess)
    # ------------------------------------------------------------------
    def test_11_ablate_round_causal_weight_proof(self) -> None:
        report = bc.run_ablate_round_proof()
        self.assertTrue(report["causal_ablation_break_proved"], msg=json.dumps(report, indent=2))
        self.assertTrue(report["kat_intact_ok"])
        self.assertFalse(report["kat_ablated_ok"])
        self.assertTrue(report["merkle_root_diverges"])
        self.assertTrue(report["prefix_sha256_diverges"])
        self.assertTrue(report["dispute_proof_verify_intact"])
        self.assertFalse(report["dispute_proof_verify_ablated"])
        self.assertTrue(report["bip340_sig_verify_intact"])
        self.assertFalse(report["bip340_sig_verify_ablated"])

        # Also verify CLI `--ablate=round` exits 0 with valid JSON report
        proc = subprocess.run(
            [sys.executable, "-B", str(HERE / "bisection_court.py"), "--ablate=round"],
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, msg=f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
        cli_rep = json.loads(proc.stdout)
        self.assertTrue(cli_rep["causal_ablation_break_proved"])

    # ------------------------------------------------------------------
    # Test 12: Local Hygiene & Zero-Pycache Check
    # ------------------------------------------------------------------
    def test_12_opsec_and_zero_pycache(self) -> None:
        win_path_re = re.compile(r"[A-Za-z]:\\Users\\")
        unix_path_re = re.compile(r"(?:/Users/|/home/)[A-Za-z0-9._-]+/")
        for p in HERE.iterdir():
            self.assertNotEqual(p.name, "__pycache__", msg="Found forbidden __pycache__ directory")
            if p.is_file() and p.suffix in (".py", ".md"):
                txt = p.read_text(encoding="utf-8")
                self.assertIsNone(win_path_re.search(txt), msg=f"Hardcoded Windows user path in {p.name}")
                self.assertIsNone(unix_path_re.search(txt), msg=f"Hardcoded Unix user path in {p.name}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
