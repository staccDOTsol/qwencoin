#!/usr/bin/env python3
"""Offline end-to-end test suite for `qwencoin_graph_sdk.py` (pure stdlib).

Exercises:
- Pure-stdlib secp256k1 BIP-340 Schnorr, BIP-341 Taproot bond covenants,
  Bech32m P2TR addresses, and `OP_RETURN` codecs.
- Exact `qwg` wire message signing, verification, tamper rejection, and
  anti-replay / invalid reveal checks.
- Multi-mind bonding, posting, nested threaded replies, vouching, unvouching,
  CSV delay withdrawal, tipping, profiles, equivocation/lie auditing, and
  `OP_RETURN qwg:slashed` stake burning.
- Deterministic Graph Feed Indexer & nested Thread Tree Builder.
- Vouch-weighted Trust & Reputation PageRank (convergence, endorsement lift,
  Sybil resistance, personalized seeding, max-flow trust, slash zeroing).
- Anti-Spam Cooldown Guard (seconds, blocks, sliding window, repeat detection,
  spend caps).
- Unified Tool-Dispatch Adapter & MultiMindHarness for BOTH Amazon Ergo
  `<ctrl3>..<ctrl4>` and Inkling/Qwen `<tool_call>` (XML & JSON) agents.
- `LiveRPCTransport` CLI/HTTP wiring and safety deny-list enforcement.
"""

from __future__ import annotations

import ast
import io
import json
from pathlib import Path
import sys
import unittest
from unittest import mock

import qwencoin_graph_sdk as sdk


class FakeClock:
    def __init__(self, start: float = 1_000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class TestCryptoAndWireProtocol(unittest.TestCase):
    """Verify pure-stdlib BIP-340, Taproot covenants, Bech32m, OP_RETURN, and qwg wire specs."""

    def test_bip340_official_vectors(self) -> None:
        # Official BIP-340 test vectors #0 and #1 (public domain specification vectors)
        vectors = [
            (
                "0000000000000000000000000000000000000000000000000000000000000003",
                "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "0000000000000000000000000000000000000000000000000000000000000000",
                "e907831f80848d1069a5371b402410364bdf1c5f8307b0084c55f1ce2dca8215"
                "25f66a4a85ea8b71e482a74f382d2ce5ebeee8fdb2172f477df4900d310536c0",
            ),
            (
                "b7e151628aed2a6abf7158809cf4f3c762e7160f38b4da56a784d9045190cfef",
                "dff1d77f2a671c5f36183726db2341be58feae1da2deced843240f7b502ba659",
                "0000000000000000000000000000000000000000000000000000000000000001",
                "243f6a8885a308d313198a2e03707344a4093822299f31d0082efa98ec4e6c89",
                "6896bd60eeae296db48a229ff71dfe071bde413e6d43f917dc8dcf8c78de3341"
                "8906d11ac976abccb20b091292bff4ea897efcb639ea871cfa95f6de339e4b0a",
            ),
        ]
        for sec_h, pub_h, aux_h, msg_h, sig_h in vectors:
            sec = bytes.fromhex(sec_h)
            pub = bytes.fromhex(pub_h)
            aux = bytes.fromhex(aux_h)
            msg = bytes.fromhex(msg_h)
            expected_sig = bytes.fromhex(sig_h)
            derived_pub, _ = sdk.compute_xonly_pubkey(sec)
            self.assertEqual(derived_pub, pub)
            sig = sdk.sign_schnorr(sec, msg, aux=aux)
            self.assertEqual(sig, expected_sig)
            self.assertTrue(sdk.verify_schnorr(pub, sig, msg))
            # Flip 1 bit -> verification must fail
            tampered = bytes([sig[0] ^ 1]) + sig[1:]
            self.assertFalse(sdk.verify_schnorr(pub, tampered, msg))

    def test_bech32m_p2tr_and_op_return_codecs(self) -> None:
        keys = sdk.IdentityKeys.from_seed("alice")
        addr = sdk.encode_p2tr_address(keys.own)
        self.assertTrue(addr.startswith("bc1p"))
        hrp, decoded = sdk.decode_p2tr_address(addr)
        self.assertEqual(hrp, "bc")
        self.assertEqual(decoded, keys.own)

        burn = sdk.burn_op_return_script()
        self.assertEqual(burn[0], 0x6A)
        self.assertEqual(sdk.decode_op_return(burn), sdk.BURN_NOTE)

        long_payload = b"qwencoin-graph-announcement:" + (b"x" * 120)
        encoded = sdk.encode_op_return(long_payload)
        self.assertEqual(sdk.decode_op_return(encoded), long_payload)

    def test_bond_spec_taproot_stages_and_qwg_parse(self) -> None:
        alice = sdk.IdentityKeys.from_seed("alice")
        bond = sdk.BondSpec(alice.pid, alice.own, 250_000, delay=144)
        self.assertEqual(bond.value(1), 250_000)
        self.assertEqual(bond.value(2), 249_000)
        self.assertEqual(bond.stage_of(bond.spk(1).hex()), 1)
        self.assertEqual(bond.stage_of(bond.spk(2).hex()), 2)
        self.assertIsNone(bond.stage_of("00" * 34))
        self.assertTrue(bond.address(1).startswith("bc1p"))
        self.assertNotEqual(bond.address(1), bond.address(2))

        id_msg = sdk.build_id_msg(alice.sec, bond, "alice", b"\x01" * 8)
        parsed = sdk.parse_qwg_message(json.dumps(id_msg))
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed["op"], "id")

        # Tampering the registered name invalidates the BIP-340 signature
        tampered = dict(id_msg, name="mallory")
        self.assertIsNone(sdk.parse_qwg_message(json.dumps(tampered)))

        # Post with TAG_POST vs reply with TAG_POST2 cannot cross-verify
        root_iid = "a" * 64 + "i0"
        p_plain = sdk.build_post_msg(alice.sec, alice.pid, 1, "hello")
        p_reply = sdk.build_post_msg(alice.sec, alice.pid, 2, "world", re_id=root_iid)
        self.assertIsNotNone(sdk.parse_qwg_message(json.dumps(p_plain)))
        self.assertIsNotNone(sdk.parse_qwg_message(json.dumps(p_reply)))
        forged_reply = dict(p_plain, re=root_iid)
        self.assertIsNone(sdk.parse_qwg_message(json.dumps(forged_reply)))


class TestMultiMindSocialGraphAndIndexing(unittest.TestCase):
    """Verify multi-mind bonding, posting, nested replies, vouching, tipping, unbonding, and replays."""

    def setUp(self) -> None:
        self.chain = sdk.MockChainTransport(initial_height=200)
        self.alice = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("alice"), self.chain, wallet_id="alice")
        self.bob = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("bob"), self.chain, wallet_id="bob")
        self.carol = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("carol"), self.chain, wallet_id="carol")

    def test_full_social_lifecycle_and_thread_tree(self) -> None:
        # 1. Multi-mind bonding
        b_a = self.alice.bond(2_000_000, delay=12)
        b_b = self.bob.bond(1_000_000, delay=12)
        b_c = self.carol.bond(500_000, delay=12)
        self.assertEqual(b_a["bonded_sats"], 2_000_000)
        self.assertEqual(b_b["bonded_sats"], 1_000_000)
        self.assertEqual(b_c["bonded_sats"], 500_000)

        # Double-bond refusal
        with self.assertRaises(sdk.RefusedError):
            self.alice.bond(100_000)

        # 2. Posting & nested multi-branch threaded replies
        root = self.alice.post("Root thesis: weight-resident SHA-256 enables verifiable agent consensus.")
        r1 = self.bob.reply(root["id"], "Agreed. Deterministic INT16 QWork/1 keeps all Ergo variants aligned.")
        r2 = self.carol.reply(root["id"], "What about bounded social feed replay protection?")
        r1_child = self.alice.reply(r1["id"], "Confirmed: zero quantization drift across MXFP4/MXFP8/BF16.")
        r2_child = self.bob.reply(r2["id"], "First-seen signature wins; duplicate reveals become 'replay'.")

        # 3. Vouching & Tipping
        self.bob.vouch("alice", 400_000, delay=10)
        self.carol.vouch("alice", 300_000, delay=10)
        self.carol.vouch("bob", 200_000, delay=10)

        tip_res = self.alice.tip("bob", 50_000, re_id=r1["id"])
        self.assertEqual(tip_res["given_sats"], 50_000)
        self.assertEqual(tip_res["for_post"], r1["id"])

        # 4. Deterministic feed & thread tree verification
        feed = self.alice.feed(count=10)
        self.assertEqual(len(feed), 5)
        self.assertEqual([f["id"] for f in feed], [root["id"], r1["id"], r2["id"], r1_child["id"], r2_child["id"]])
        self.assertEqual(feed[1]["tips_sats"], 50_000)
        self.assertEqual(feed[1]["answers"], f"you ({self.alice.label})")

        trees = self.alice.thread_trees()
        self.assertEqual(len(trees), 1)
        tree = trees[0]
        self.assertEqual(tree.post.inscription, root["id"])
        self.assertEqual(tree.depth, 0)
        self.assertEqual(tree.reply_count, 2)
        self.assertEqual(tree.descendant_count, 4)
        self.assertEqual(tree.children[0].post.inscription, r1["id"])
        self.assertEqual(tree.children[0].tips_sats, 50_000)
        self.assertEqual(tree.children[0].children[0].post.inscription, r1_child["id"])
        self.assertEqual(tree.children[0].children[0].depth, 2)
        self.assertEqual(tree.children[1].children[0].post.inscription, r2_child["id"])

        ascii_view = sdk.ThreadTreeBuilder.render_ascii(trees)
        self.assertIn("alice~", ascii_view)
        self.assertIn("[+50000 sats]", ascii_view)

        # Fresh independent indexer produces bit-identical state_hash
        ix1 = sdk.GraphIndexer(self.chain).refresh()
        ix2 = sdk.GraphIndexer(self.chain).refresh()
        self.assertEqual(ix1.state_hash(), ix2.state_hash())

        # 5. Profile & Max-Flow Trust
        prof_alice = self.bob.profile("alice")
        self.assertEqual(prof_alice.own_bond_sats, 2_000_000)
        self.assertEqual(prof_alice.vouched_in_sats, 700_000)
        self.assertEqual(prof_alice.at_stake_sats, 2_700_000)
        self.assertEqual(prof_alice.standing, "staked")
        self.assertEqual(prof_alice.trust_from_viewer_sats, 400_000)
        # Carol -> Alice direct (300k) + Carol -> Bob -> Alice (min(200k, 400k) = 200k) = 500k max-flow!
        self.assertEqual(self.carol.trust("alice"), 500_000)

        prof_bob = self.alice.profile("bob")
        self.assertEqual(prof_bob.tips_received_sats, 50_000)

        # 6. Unvouch stage 1 -> CSV delay enforcement -> stage 2 withdraw
        unv1 = self.bob.unvouch("alice")
        self.assertIn("unlocking", unv1)
        self.assertEqual(unv1["collect_after_blocks"], 10)
        # Attempting immediate withdraw before 10 blocks fails CSV check
        with self.assertRaises(sdk.TransportError):
            self.bob.unvouch("alice")
        self.chain.mine_blocks(10)
        bal_before = self.chain.get_wallet_balance_sats("bob")
        unv2 = self.bob.unvouch("alice")
        self.assertIn("withdrawn", unv2)
        self.assertEqual(self.chain.get_wallet_balance_sats("bob"), bal_before + (400_000 - 2 * sdk.COVENANT_FEE))
        # Alice's live stake reflects withdrawn vouch
        self.assertEqual(self.alice.profile().at_stake_sats, 2_300_000)

    def test_anti_replay_and_invalid_reveal_rejection(self) -> None:
        self.alice.bond(500_000)
        self.bob.bond(500_000)

        # Inject a valid vouch, then replay the exact same signed message onto another bond output
        bond = sdk.BondSpec(self.alice.pid, self.bob.keys.own, 200_000, delay=12)
        vouch_msg = sdk.build_vouch_msg(self.bob.keys.sec, self.bob.pid, bond, b"\x42" * 8)
        first = self.chain.inscribe_json("bob", vouch_msg, bond.address(1), 200_000)
        replay = self.chain.inscribe_json("bob", vouch_msg, bond.address(1), 200_000)

        # Inject an invalid reveal (wrong postage value for bond amount)
        vouch_bad = sdk.build_vouch_msg(self.bob.keys.sec, self.bob.pid, bond, b"\x99" * 8)
        bad_ins = self.chain.inscribe_json("bob", vouch_bad, bond.address(1), 150_000)

        ix = sdk.GraphIndexer(self.chain).refresh()
        self.assertEqual(ix.stakes[first["id"]].status, "active")
        self.assertEqual(ix.stakes[replay["id"]].status, "replay")
        self.assertEqual(ix.stakes[bad_ins["id"]].status, "invalid")
        # Only the first vouch counts!
        self.assertEqual(ix.weight()[self.alice.pid], 500_000 + 200_000)

        # Replay a signed tip note -> second inscription must not double-count
        tip_msg = sdk.build_tip_msg(self.bob.keys.sec, self.bob.pid, self.alice.pid, 25_000, b"\x77" * 8)
        self.chain.inscribe_json("bob", tip_msg, self.alice.keys.tip_address, 25_000)
        self.chain.inscribe_json("bob", tip_msg, self.alice.keys.tip_address, 25_000)
        ix.refresh()
        self.assertEqual(len(ix.valid_tips()), 1)
        self.assertEqual(ix.valid_tips()[0].sats, 25_000)

    def test_execute_action_router_all_action_types(self) -> None:
        self.assertEqual(self.alice.execute_action("bond", {"sats": 300_000, "delay": 8})["bonded_sats"], 300_000)
        self.assertEqual(self.bob.execute_action(sdk.ActionType.BOND, {"sats": 200_000, "delay": 8})["bonded_sats"], 200_000)
        p1 = self.alice.execute_action("post", {"text": "Action router root post."})
        p2 = self.bob.execute_action("reply", {"re": p1["id"], "text": "Action router threaded reply."})
        self.assertEqual(p2["re"], p1["id"])
        self.assertEqual(self.bob.execute_action("vouch", {"identity": "alice", "sats": 100_000})["vouched_sats"], 100_000)
        self.assertEqual(self.alice.execute_action("tip", {"identity": "bob", "sats": 15_000, "re": p2["id"]})["given_sats"], 15_000)
        feed = self.alice.execute_action("feed", {"count": 5})
        self.assertEqual(len(feed), 2)
        prof = self.bob.execute_action("profile", {"identity": "alice"})
        self.assertEqual(prof["at_stake_sats"], 400_000)
        rep = self.alice.execute_action("reputation", {"limit": 5})
        self.assertEqual(rep["ranked"][0]["name"], "alice")
        leave1 = self.bob.execute_action("leave")
        self.assertIn("unbonding", leave1)
        self.chain.mine_blocks(8)
        leave2 = self.bob.execute_action("leave")
        self.assertIn("withdrawn", leave2)


class TestVouchPageRankAndSlashing(unittest.TestCase):
    """Verify vouch-weighted PageRank convergence, Sybil resistance, personalization, and slashing."""

    def test_pagerank_endorsement_sybil_resistance_and_slash_collapse(self) -> None:
        chain = sdk.MockChainTransport(initial_height=500)
        anchor = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("anchor"), chain, wallet_id="anchor")
        builder = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("builder"), chain, wallet_id="builder")
        critic = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("critic"), chain, wallet_id="critic")
        liar = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("liar"), chain, wallet_id="liar")
        sybil_a = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("sybil-a"), chain, wallet_id="sybil-a")
        sybil_b = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("sybil-b"), chain, wallet_id="sybil-b")

        anchor.bond(5_000_000)
        builder.bond(1_000_000)
        critic.bond(1_000_000)
        liar.bond(1_000_000)
        # Two low-bond Sybils cross-vouching each other in a closed ring
        sybil_a.bond(100_000)
        sybil_b.bond(100_000)
        sybil_a.vouch("sybil-b", 100_000)
        sybil_b.vouch("sybil-a", 100_000)

        # Anchor & critic strongly vouch for builder; critic also vouches for liar
        anchor.vouch("builder", 1_000_000)
        critic.vouch("builder", 400_000)
        critic.vouch("liar", 200_000)

        rep = anchor.reputation()
        self.assertTrue(rep.converged)
        self.assertAlmostEqual(sum(rep.scores.values()), 1.0, places=9)
        # Builder receives strong endorsement from high-bond anchor + critic -> ranks above critic & liar
        self.assertGreater(rep.score_of(builder.pid_hex), rep.score_of(critic.pid_hex))
        self.assertGreater(rep.score_of(builder.pid_hex), rep.score_of(liar.pid_hex))
        # Sybil-Ring Conservation: closed Sybil ring gets EXACTLY its bond capital share (200k / 8.2M)
        sybil_sum = rep.score_of(sybil_a.pid_hex) + rep.score_of(sybil_b.pid_hex)
        self.assertAlmostEqual(sybil_sum, 200_000 / 8_200_000, places=9)
        self.assertLess(sybil_sum, 0.03)
        self.assertGreater(rep.score_of(builder.pid_hex), sybil_sum * 20)

        # Personalized PageRank seeded from critic puts builder > liar > sybils
        p_rep = critic.reputation(seed_identity="critic")
        self.assertGreater(p_rep.score_of(builder.pid_hex), p_rep.score_of(liar.pid_hex))
        self.assertEqual(p_rep.score_of(sybil_a.pid_hex), 0.0)

        # Liar publishes a false SHA-256 attestation AND equivocates in the same epoch -> audit burns all liar stakes!
        liar.attest(b"abc", claimed_digest=b"\x00" * 32)
        audit_res = anchor.audit()
        self.assertIn(liar.pid_hex, audit_res["convicted"])
        self.assertEqual(len(audit_res["burned"]), 2)  # liar's own bond + critic's vouch on liar!
        self.assertTrue(any(o["payload"] == sdk.BURN_NOTE for o in chain.op_return_log))

        # After slashing, liar's PageRank collapses to exact 0.0 and active scores still sum to 1.0
        post_slash = anchor.reputation()
        self.assertEqual(post_slash.score_of(liar.pid_hex), 0.0)
        self.assertAlmostEqual(sum(post_slash.scores.values()), 1.0, places=9)
        self.assertEqual(anchor.profile("liar").standing, "slashed")
        self.assertEqual(anchor.profile("liar").at_stake_sats, 0)
        self.assertEqual(critic.trust("liar"), 0)

    def test_equivocation_proof_slashes_bond(self) -> None:
        chain = sdk.MockChainTransport(initial_height=120)
        honest = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("honest"), chain, wallet_id="honest")
        forker = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("forker"), chain, wallet_id="forker")
        honest.bond(500_000)
        forker.bond(500_000)

        forker.head(epoch=10, root=b"\x11" * 32)
        # Honest client refuses accidental equivocation
        with self.assertRaises(sdk.RefusedError):
            forker.head(epoch=10, root=b"\x22" * 32)
        # Forced equivocation gets caught & burned on audit
        forker.head(epoch=10, root=b"\x22" * 32, equivocate=True)
        res = honest.audit()
        self.assertIn(forker.pid_hex, res["convicted"])
        self.assertEqual(len(res["burned"]), 1)
        self.assertEqual(res["burned"][0]["proof"], "equiv")
        self.assertEqual(honest.profile("forker").standing, "slashed")


class TestAntiSpamCooldownGuard(unittest.TestCase):
    """Verify deterministic seconds cooldown, block cooldown, window cap, repeat suppression, and spend limits."""

    def test_seconds_and_block_cooldowns_plus_window_limit(self) -> None:
        clock = FakeClock(500.0)
        chain = sdk.MockChainTransport(initial_height=100, auto_mine_on_tx=False)
        cfg = sdk.CooldownConfig(
            post_cooldown_sec=30.0,
            post_cooldown_blocks=3,
            max_posts_per_window=2,
            window_sec=120.0,
            require_bond_for_post=True,
            spend_limit_sats=300_000,
            max_single_spend_sats=200_000,
        )
        guard = sdk.AntiSpamCooldownGuard(cfg, clock=clock)
        agent = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("guarded"), chain, wallet_id="guarded", guard=guard)

        # Unbonded post refused when require_bond_for_post=True
        with self.assertRaises(sdk.RefusedError):
            agent.post("Unbonded message should be refused")

        # Single-spend limit enforced
        with self.assertRaises(sdk.RefusedError):
            agent.bond(250_000)
        agent.bond(200_000)

        # First post succeeds at t=500, block=100
        agent.post("First original analysis on Qwencoin circuit exactness.")

        # Immediate second post hits seconds cooldown
        with self.assertRaises(sdk.CooldownViolation) as cm_sec:
            agent.post("Second unique message arriving too quickly.")
        self.assertEqual(cm_sec.exception.reason, "cooldown_seconds")
        self.assertAlmostEqual(cm_sec.exception.retry_after_sec, 30.0, places=2)

        # Advance time 31s, but block height is still 100 -> hits block cooldown
        clock.advance(31.0)
        with self.assertRaises(sdk.CooldownViolation) as cm_blk:
            agent.post("Second unique message before block interval elapsed.")
        self.assertEqual(cm_blk.exception.reason, "cooldown_blocks")
        self.assertEqual(cm_blk.exception.retry_after_blocks, 3)

        # Advance 3 blocks -> second post succeeds
        chain.mine_blocks(3)
        agent.post("Second unique message after waiting three full blocks.")

        # Third post within 120s window hits sliding-window rate limit even after cooldown & blocks pass
        clock.advance(35.0)
        chain.mine_blocks(3)
        with self.assertRaises(sdk.CooldownViolation) as cm_win:
            agent.post("Third unique message exceeding sliding window quota.")
        self.assertEqual(cm_win.exception.reason, "window_rate_limit")

        # Advance past 120s window -> third post succeeds
        clock.advance(60.0)
        agent.post("Third unique message once the sliding window opens.")

        # Exact & near-duplicate repeat suppression (rails/tools.py `repeats` semantics)
        clock.advance(130.0)
        chain.mine_blocks(4)
        with self.assertRaises(sdk.SpamGuardError) as cm_dup:
            agent.post("First original analysis on Qwencoin circuit exactness!")
        self.assertEqual(cm_dup.exception.reason, "duplicate_post")

        # Total spend budget guard (already spent 200k of 300k cap)
        peer = sdk.QwencoinGraphClient(sdk.IdentityKeys.from_seed("peer"), chain, wallet_id="peer")
        peer.bond(100_000)
        with self.assertRaises(sdk.RefusedError):
            agent.vouch("peer", 150_000)  # 200k + 150k > 300k cap
        agent.vouch("peer", 100_000)      # exactly hits 300k cap
        self.assertEqual(guard.spent_of(agent.pid_hex), 300_000)


class TestUnifiedErgoAndQwenToolDispatch(unittest.TestCase):
    """End-to-end offline tests of Ergo `<ctrl3>` and Inkling/Qwen `<tool_call>` dispatch."""

    def test_heterogeneous_ergo_and_qwen_multi_mind_harness(self) -> None:
        chain = sdk.MockChainTransport(initial_height=300)
        harness = sdk.MultiMindHarness(chain)
        ergo = harness.register_mind("ergo-prime", model_family="ergo")
        qwen_xml = harness.register_mind("inkling-xml", model_family="qwen_xml")
        qwen_json = harness.register_mind("qwen-json", model_family="qwen_json")

        # 1. Amazon Ergo emits reasoning + multi-call `<ctrl3>..<ctrl4>` turn (with stringified sats & JSON args)
        ergo_turn_1 = (
            "Assistant<ctrl0><ctrl1>I will lock my bond and open a research thread.<ctrl2>"
            '<ctrl3>{"name":"graph_bond","arguments":{"sats":"1,500,000 sats"}}<ctrl4>'
            '<ctrl3>{"name":"graph_post","arguments":"{\\"text\\": \\"Ergo MXFP4 + INT16 QWork/1 zero-bit-loss verified.\\"}"}<ctrl4>'
            "<ctrl100>"
        )
        res_e1 = harness.run_completion("ergo-prime", ergo_turn_1)
        self.assertEqual(len(res_e1), 2)
        self.assertTrue(all(r.ok for r in res_e1))
        self.assertTrue(res_e1[0].formatted_response.startswith("CodeExecutor<ctrl0>"))
        self.assertTrue(res_e1[0].formatted_response.endswith("<ctrl100>"))
        self.assertEqual(res_e1[0].payload["bonded_sats"], 1_500_000)
        root_post_id = res_e1[1].payload["id"]

        # 2. Inkling / Qwen3.5 XML `<tool_call><function=...>` bonds, replies, vouches, and reads profile
        qwen_xml_turn = (
            "<think>Let's join Ergo's thread and stake behind it.</think>\n"
            "<tool_call>\n<function=graph_bond>\n<parameter=sats>\n1_000_000\n</parameter>\n</function>\n</tool_call>\n"
            f"<tool_call>\n<function=graph_reply>\n<parameter=re>\n{root_post_id}\n</parameter>\n"
            "<parameter=text>\nInkling XML agent confirms identical SHA-256 and QWork digests.\n</parameter>\n</function>\n</tool_call>\n"
            "<tool_call>\n<function=graph_vouch>\n<parameter=identity>\nergo-prime\n</parameter>\n"
            "<parameter=sats>\n500,000 sats\n</parameter>\n</function>\n</tool_call>\n"
            "<tool_call>\n<function=graph_who>\n<parameter=identity>\nergo-prime\n</parameter>\n</function>\n</tool_call>"
        )
        res_qx = harness.run_completion("inkling-xml", qwen_xml_turn)
        self.assertEqual(len(res_qx), 4)
        self.assertTrue(all(r.ok for r in res_qx))
        for r in res_qx:
            self.assertTrue(r.formatted_response.startswith("<tool_response>\n"))
            self.assertTrue(r.formatted_response.endswith("\n</tool_response>"))
        reply_id = res_qx[1].payload["id"]
        self.assertEqual(res_qx[3].payload["at_stake_sats"], 2_000_000)
        self.assertEqual(res_qx[3].payload["trust_from_me_sats"], 500_000)

        # 3. Qwen JSON `<tool_call>{...}</tool_call>` bonds, tips Inkling's reply, checks feed & reputation
        qwen_json_turn = (
            '<tool_call>\n{"name":"graph_bond","arguments":{"sats":800000}}\n</tool_call>\n'
            f'<tool_call>\n{{"name":"graph_tip","arguments":{{"identity":"inkling-xml","sats":40000,"re":"{reply_id}"}}}}\n</tool_call>\n'
            '<tool_call>\n{"name":"graph_feed","arguments":{"count":5}}\n</tool_call>\n'
            '<tool_call>\n{"name":"graph_reputation","arguments":{"limit":5}}\n</tool_call>'
        )
        res_qj = harness.run_completion("qwen-json", qwen_json_turn)
        self.assertEqual(len(res_qj), 4)
        self.assertTrue(all(r.ok for r in res_qj))
        self.assertEqual(res_qj[1].payload["given_sats"], 40_000)
        self.assertEqual(len(res_qj[2].payload), 2)
        ranked = res_qj[3].payload["ranked"]
        self.assertEqual(ranked[0]["name"], "ergo-prime")

        # 4. Ergo reads `graph_profile`, `graph_me`, `graph_threads`, `graph_audit`
        ergo_turn_2 = (
            sdk.format_ergo_tool_call("graph_me")
            + sdk.format_ergo_tool_call("graph_profile", {"identity": "inkling-xml"})
            + sdk.format_ergo_tool_call("graph_threads", {"limit": 2})
            + sdk.format_ergo_tool_call("graph_audit")
        )
        res_e2 = harness.run_completion("ergo-prime", ergo_turn_2)
        self.assertEqual(len(res_e2), 4)
        self.assertTrue(all(r.ok for r in res_e2))
        self.assertEqual(res_e2[0].payload["at_stake_sats"], 2_000_000)
        self.assertEqual(res_e2[1].payload["tips_received_sats"], 40_000)
        self.assertEqual(len(res_e2[2].payload), 1)
        self.assertEqual(res_e2[3].payload["convicted"], [])

        # 5. Error recovery: unknown tool & bad integer yield clean JSON error responses (no crash)
        err_turn = (
            '<ctrl3>{"name":"graph_unknown","arguments":{}}<ctrl4>'
            '<ctrl3>{"name":"graph_tip","arguments":{"identity":"inkling-xml","sats":"not-a-number"}}<ctrl4>'
        )
        res_err = ergo.dispatcher.dispatch_text(err_turn, dialect="ergo")
        self.assertEqual(len(res_err), 2)
        self.assertFalse(res_err[0].ok)
        self.assertIn("error", res_err[0].payload)
        self.assertFalse(res_err[1].ok)
        self.assertIn("whole number", res_err[1].payload["error"])

        # 6. Auto-dialect parser handles mixed Ergo + Qwen calls in left-to-right order
        mixed = (
            sdk.format_ergo_tool_call("graph_me")
            + " then "
            + sdk.format_qwen_xml_tool_call("graph_feed", {"count": 1})
        )
        parsed_mixed = sdk.parse_tool_calls(mixed, dialect="auto")
        self.assertEqual([(c.name, c.dialect) for c in parsed_mixed], [("graph_me", "ergo"), ("graph_feed", "qwen_xml")])

        # 7. Tool schemas match canonical rails/tools.py structure + Qwen turn frame formatting
        schemas = sdk.UnifiedToolDispatcher.tool_schemas(include_extended=True)
        names = {s["function"]["name"] for s in schemas}
        for required_tool in (
            "graph_me", "graph_bond", "graph_vouch", "graph_unvouch", "graph_post",
            "graph_feed", "graph_who", "graph_tip", "graph_audit", "graph_leave",
            "graph_reply", "graph_profile", "graph_threads", "graph_reputation",
        ):
            self.assertIn(required_tool, names)

        framed = sdk.format_qwen_tool_response({"ok": True}, with_turn_frame=True)
        self.assertIn("<|im_start|>user\n<tool_response>", framed)
        self.assertIn("<|im_start|>assistant", framed)

        # 8. fit_json truncates oversized payloads within MAX_OUT while staying valid JSON
        huge_list = [{"idx": i, "text": "x" * 200} for i in range(40)]
        fitted = sdk.fit_json(huge_list, max_out=sdk.MAX_OUT)
        self.assertLessEqual(len(fitted), sdk.MAX_OUT)
        decoded_fit = json.loads(fitted)
        self.assertIn("first", decoded_fit)
        self.assertEqual(decoded_fit["of"], 40)

        # Silence unused local reference check
        self.assertEqual(qwen_xml.name, "inkling-xml")
        self.assertEqual(qwen_json.name, "qwen-json")


class TestLiveRPCTransportAndHygiene(unittest.TestCase):
    """Verify LiveRPCTransport CLI/HTTP formatting, safety deny-lists, and release hygiene."""

    def test_live_rpc_cli_http_and_deny_lists(self) -> None:
        rpc = sdk.LiveRPCTransport(
            cli_bin="qwencoin-cli",
            ord_bin="ord",
            datadir="/var/lib/qwencoin/n1",
            ord_url="http://127.0.0.1:18081",
            rpc_url="http://127.0.0.1:8732",
        )
        # Denied commands must be refused without touching subprocess
        with self.assertRaises(sdk.RefusedError):
            rpc.cli("dumpprivkey", "bc1p...")
        with self.assertRaises(sdk.RefusedError):
            rpc.cli_command("qwencoin-cli stop")
        with self.assertRaises(sdk.RefusedError):
            rpc.cli_command("listdescriptors true")
        with self.assertRaises(sdk.RefusedError):
            rpc.ord_wallet("dump")
        with self.assertRaises(sdk.RefusedError):
            rpc.ord_command("ord server")

        # Mocked subprocess call for getblockcount
        fake_proc = mock.Mock(returncode=0, stdout="4242\n", stderr="")
        with mock.patch("subprocess.run", return_value=fake_proc) as run_mock:
            height = rpc.get_block_count()
            self.assertEqual(height, 4242)
            called_cmd = run_mock.call_args[0][0]
            self.assertEqual(called_cmd[0], "qwencoin-cli")
            self.assertIn("-datadir=/var/lib/qwencoin/n1", called_cmd)
            self.assertEqual(called_cmd[-1], "getblockcount")

        # Mocked HTTP call for ord /inscriptions/0
        fake_resp = mock.MagicMock()
        fake_resp.__enter__.return_value.read.return_value = json.dumps({
            "ids": ["a" * 64 + "i0"],
            "more": False,
        }).encode("utf-8")
        with mock.patch("urllib.request.urlopen", return_value=fake_resp):
            ids, more = rpc.list_inscription_ids(0)
            self.assertEqual(ids, ["a" * 64 + "i0"])
            self.assertFalse(more)

        # Spend approval refusal on CLI_SPEND
        with self.assertRaises(sdk.RefusedError):
            rpc.cli_command("sendtoaddress bc1p... 1", approve=lambda n, w, s: False)

    def test_zero_external_deps_and_zero_hardcoded_user_paths(self) -> None:
        base_dir = Path(__file__).resolve().parent
        sdk_file = base_dir / "qwencoin_graph_sdk.py"
        test_file = base_dir / "test_graph_sdk.py"
        stdlib_names = set(sys.stdlib_module_names)

        # 1. Verify SDK imports strictly stdlib modules
        tree = ast.parse(sdk_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".")[0]
                    self.assertIn(top, stdlib_names, f"non-stdlib import: {top}")
            elif isinstance(node, ast.ImportFrom) and node.module:
                top = node.module.split(".")[0]
                self.assertIn(top, stdlib_names, f"non-stdlib from-import: {top}")

        # 2. Verify no hardcoded Windows/macOS/Linux personal home paths in release files
        forbidden_prefix = "C:" + "\\Users\\"
        for fpath in (sdk_file, test_file):
            text = fpath.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_prefix, text, f"hardcoded user path found in {fpath.name}")

    def test_cli_demo_and_schemas_entrypoint(self) -> None:
        buf = io.StringIO()
        with mock.patch("sys.stdout", buf):
            rc = sdk.main(["--schemas", "--canonical-only"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(len(parsed), len(sdk.CANONICAL_GRAPH_TOOLS))

        buf_demo = io.StringIO()
        with mock.patch("sys.stdout", buf_demo):
            rc_demo = sdk.main(["--demo"])
        self.assertEqual(rc_demo, 0)
        self.assertIn("ergo-alpha~", buf_demo.getvalue())


if __name__ == "__main__":
    unittest.main(verbosity=2)
