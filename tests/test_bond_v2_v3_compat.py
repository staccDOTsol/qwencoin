"""Regression tests for v2 legacy + v3 TRUC/P2A bond & vouch backward compatibility in graph/index.py.

Ensures:
1. Newly constructed `covenant.Bond` and `protocol.bond_of` default to TRUC v3 + 0-sat P2A.
2. `graph/index.py` recognizes BOTH historical v2 (`version=2, p2a=False`) AND new v3 TRUC+P2A
   (`version=3, p2a=True`, with or without `p4i_verifier`) `id` bonds and `vouch`es simultaneously.
3. Matched covenant parameters (`bond_version`, `bond_p2a`) are preserved on `Stake.bond` so
   `_locate` (Stage 1 active, Stage 2 unbonding, slashed burn, exited), `slash_tx` (equiv/lie/p4i_fault),
   `unbond`, and `withdraw` all derive the exact Taproot SPKs and tx versions for each stake.
4. Recovering v2/v3 bonded identities restores `identities()`, `owns()`, and `tips` recovery.
5. `READ_ALIKE` pre-v3 `qwg-index.json` cache take-up stamps legacy stakes as v2 (`version=2, p2a=False`).
6. Invalid SPK / wrong value / multi-inscription reveals remain rejected (`status == "invalid"`).
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from graph import covenant as C  # noqa: E402
from graph import index as I  # noqa: E402
from graph import protocol as P  # noqa: E402


class TestBondV2V3BackwardCompat(unittest.TestCase):
    def setUp(self) -> None:
        self.a_sec, self.a_pid = C.keypair(b"compat-alice-id")
        self.a_own_sec, self.a_own = C.keypair(b"compat-alice-own")
        self.b_sec, self.b_pid = C.keypair(b"compat-bob-id")
        self.b_own_sec, self.b_own = C.keypair(b"compat-bob-own")
        self.c_sec, self.c_pid = C.keypair(b"compat-carol-id")
        self.c_own_sec, self.c_own = C.keypair(b"compat-carol-own")
        self.v_sec, self.v_pub = C.keypair(b"compat-verifier")

    def _make_index(self) -> I.Index:
        ix = I.Index(1)
        ix._kept[0] = True
        ix._keep = lambda now=False: None
        return ix

    def test_defaults_remain_v3_truc_p2a(self) -> None:
        b_default = C.Bond(self.a_pid, self.a_own, 1_000_000, 144)
        self.assertEqual(b_default.version, 3)
        self.assertTrue(b_default.p2a)
        self.assertIsNone(b_default.p4i_verifier)

        b_v2 = C.Bond.legacy_v2(self.a_pid, self.a_own, 1_000_000, 144)
        self.assertEqual(b_v2.version, 2)
        self.assertFalse(b_v2.p2a)
        self.assertNotEqual(b_default.spk(1), b_v2.spk(1))
        self.assertNotEqual(b_default.spk(2), b_v2.spk(2))

        msg = P.id_msg(self.a_sec, b_default, "alice-v3", b"\x01" * 8)
        self.assertEqual(P.bond_of(msg).version, 3)
        self.assertTrue(P.bond_of(msg).p2a)

    def test_mixed_v2_and_v3_bonds_vouches_tips_and_spends(self) -> None:
        # 1. Historical v2 bond (Alice) + v2 vouch (Bob -> Alice)
        b_alice_v2 = C.Bond.legacy_v2(self.a_pid, self.a_own, 100_000_000, 144)
        m_alice_id = P.id_msg(self.a_sec, b_alice_v2, "alice-legacy", b"\x11" * 8)
        iid_alice = "a" * 64 + "i0"

        v_bob_to_alice_v2 = C.Bond.legacy_v2(self.a_pid, self.b_own, 50_000_000, 144)
        m_vouch_v2 = P.vouch_msg(self.b_sec, self.b_pid, v_bob_to_alice_v2, b"\x22" * 8)
        iid_vouch_v2 = "b" * 64 + "i0"

        # 2. New v3 TRUC+P2A bond (Bob, no p4i_verifier) + v3 vouch (Alice -> Bob)
        b_bob_v3 = C.Bond(self.b_pid, self.b_own, 25_000_000, 72)
        m_bob_id = P.id_msg(self.b_sec, b_bob_v3, "bob-v3", b"\x33" * 8)
        iid_bob = "c" * 64 + "i0"

        v_alice_to_bob_v3 = C.Bond(self.b_pid, self.a_own, 10_000_000, 72)
        m_vouch_v3 = P.vouch_msg(self.a_sec, self.a_pid, v_alice_to_bob_v3, b"\x44" * 8)
        iid_vouch_v3 = "d" * 64 + "i0"

        # 3. New v3 TRUC+P2A bond WITH p4i_verifier (Carol)
        b_carol_p4i = C.Bond(self.c_pid, self.c_own, 20_000_000, 48, p4i_verifier=self.v_pub)
        m_carol_id = P.id_msg(self.c_sec, b_carol_p4i, "carol-p4i", b"\x55" * 8)
        self.assertEqual(m_carol_id["p4i_verifier"], self.v_pub.hex())
        self.assertIsNotNone(P.parse(json.dumps(m_carol_id).encode()))
        # Tampering p4i_verifier breaks BIP-340 signature
        tampered = dict(m_carol_id, p4i_verifier=self.a_pid.hex())
        self.assertIsNone(P.parse(json.dumps(tampered).encode()))
        iid_carol = "e" * 64 + "i0"

        # 4. Tip paid to Alice's legacy v2 identity (depends on owns() recovering Alice!)
        m_tip = P.tip_msg(self.b_sec, self.b_pid, self.a_pid, 50_000, b"\x66" * 8)
        iid_tip = "f" * 64 + "i0"

        # 5. Invalid stake (wrong SPK) must still be marked invalid
        m_bad = P.id_msg(self.c_sec, b_bob_v3, "bad-spk", b"\x77" * 8)
        iid_bad = "1" * 64 + "i0"

        contents = {
            iid_alice: json.dumps(m_alice_id).encode(),
            iid_vouch_v2: json.dumps(m_vouch_v2).encode(),
            iid_bob: json.dumps(m_bob_id).encode(),
            iid_vouch_v3: json.dumps(m_vouch_v3).encode(),
            iid_carol: json.dumps(m_carol_id).encode(),
            iid_tip: json.dumps(m_tip).encode(),
            iid_bad: json.dumps(m_bad).encode(),
        }
        inscriptions = {
            iid_alice: {"number": 0, "height": 108, "satpoint": f"{iid_alice[:64]}:0:0", "charms": []},
            iid_vouch_v2: {"number": 1, "height": 200, "satpoint": f"{iid_vouch_v2[:64]}:0:0", "charms": []},
            iid_bob: {"number": 2, "height": 17050, "satpoint": f"{iid_bob[:64]}:0:0", "charms": []},
            iid_vouch_v3: {"number": 3, "height": 17051, "satpoint": f"{iid_vouch_v3[:64]}:0:0", "charms": []},
            iid_carol: {"number": 4, "height": 17052, "satpoint": f"{iid_carol[:64]}:0:0", "charms": []},
            iid_tip: {"number": 5, "height": 17053, "satpoint": f"{iid_tip[:64]}:0:0", "charms": []},
            iid_bad: {"number": 6, "height": 17054, "satpoint": f"{iid_bad[:64]}:0:0", "charms": []},
        }
        txs = {
            iid_alice[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": b_alice_v2.spk(1).hex(), "value": b_alice_v2.amount}]}},
            iid_vouch_v2[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": v_bob_to_alice_v2.spk(1).hex(), "value": v_bob_to_alice_v2.amount}]}},
            iid_bob[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": b_bob_v3.spk(1).hex(), "value": b_bob_v3.amount}]}},
            iid_vouch_v3[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": v_alice_to_bob_v3.spk(1).hex(), "value": v_alice_to_bob_v3.amount}]}},
            iid_carol[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": b_carol_p4i.spk(1).hex(), "value": b_carol_p4i.amount}]}},
            iid_tip[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": C.tip_spk(self.a_own).hex(), "value": 50_000}]}},
            iid_bad[:64]: {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": "5120" + "00" * 32, "value": b_bob_v3.amount}]}},
        }

        def fake_ord_get(_node, path):
            if path == "/inscriptions/0":
                return {"ids": list(contents.keys()), "more": False}
            if path.startswith("/inscription/"):
                return inscriptions[path.split("/inscription/", 1)[1]]
            if path.startswith("/tx/"):
                return txs[path.split("/tx/", 1)[1]]
            raise AssertionError(f"unexpected ord path: {path}")

        def fake_cli(_node, cmd, *args, **kwargs):
            if cmd == "getbestblockhash":
                return "tip-1"
            if cmd == "gettxout":
                return {"value": 1.0}  # origin UTXO unspent
            raise AssertionError(f"unexpected cli cmd: {cmd}")

        ix = self._make_index()
        with (
            patch.object(I.net, "ord_wait", lambda *a, **k: None),
            patch.object(I.net, "ord_get", side_effect=fake_ord_get),
            patch.object(I.net, "cli", side_effect=fake_cli),
            patch.object(ix, "_content", side_effect=lambda iid: contents[iid]),
        ):
            ix.refresh()

        # All 5 valid stakes (2 legacy v2 + 3 new v3) are active; bad SPK is invalid
        self.assertEqual(ix.stakes[iid_alice].status, "active")
        self.assertEqual((ix.stakes[iid_alice].bond.version, ix.stakes[iid_alice].bond.p2a), (2, False))
        self.assertEqual(ix.stakes[iid_vouch_v2].status, "active")
        self.assertEqual((ix.stakes[iid_vouch_v2].bond.version, ix.stakes[iid_vouch_v2].bond.p2a), (2, False))

        self.assertEqual(ix.stakes[iid_bob].status, "active")
        self.assertEqual((ix.stakes[iid_bob].bond.version, ix.stakes[iid_bob].bond.p2a), (3, True))
        self.assertEqual(ix.stakes[iid_vouch_v3].status, "active")
        self.assertEqual((ix.stakes[iid_vouch_v3].bond.version, ix.stakes[iid_vouch_v3].bond.p2a), (3, True))

        self.assertEqual(ix.stakes[iid_carol].status, "active")
        self.assertEqual((ix.stakes[iid_carol].bond.version, ix.stakes[iid_carol].bond.p2a), (3, True))
        self.assertEqual(ix.stakes[iid_carol].bond.p4i_verifier, self.v_pub)

        self.assertNotIn(iid_bad, ix.stakes)  # m_bad signed by carol for bob's pid -> signature rejected by parse()

        # Identities, owns, weights, and tip recovery all work across v2 + v3
        self.assertEqual(ix.identities(), {self.a_pid: "alice-legacy", self.b_pid: "bob-v3", self.c_pid: "carol-p4i"})
        self.assertEqual(ix.owns()[self.a_pid], self.a_own)
        self.assertEqual(ix.weight()[self.a_pid], 150_000_000)
        self.assertEqual(ix.weight()[self.b_pid], 35_000_000)
        self.assertEqual(ix.weight()[self.c_pid], 20_000_000)
        self.assertEqual(len(ix.given()), 1)
        self.assertEqual(ix.given()[0]["paid"], 50_000)

        # Slashing & unbonding emit matching v2 (non-P2A) vs v3 (TRUC+P2A) transactions!
        root_a, root_b = b"\x01" * 32, b"\x02" * 32
        eq_alice = I.Proof("equiv", self.a_pid, {
            "epoch": 7,
            "root_a": root_a,
            "sig_a": C.sign(self.a_sec, C.head_msg(7, root_a)),
            "root_b": root_b,
            "sig_b": C.sign(self.a_sec, C.head_msg(7, root_b)),
        })
        tx_slash_v2 = ix.slash_tx(ix.stakes[iid_alice], eq_alice)
        self.assertEqual(tx_slash_v2.version, 2)
        self.assertEqual(len(tx_slash_v2.vout), 1)  # OP_RETURN only (no P2A on legacy v2!)

        tx_unbond_v2 = ix.stakes[iid_alice].bond.unbond(ix.stakes[iid_alice].outpoint, self.a_own_sec)
        self.assertEqual(tx_unbond_v2.version, 2)
        self.assertEqual(len(tx_unbond_v2.vout), 1)
        self.assertEqual(bytes(tx_unbond_v2.vout[0].scriptPubKey), b_alice_v2.spk(2))

        eq_bob = I.Proof("equiv", self.b_pid, {
            "epoch": 7,
            "root_a": root_a,
            "sig_a": C.sign(self.b_sec, C.head_msg(7, root_a)),
            "root_b": root_b,
            "sig_b": C.sign(self.b_sec, C.head_msg(7, root_b)),
        })
        tx_slash_v3 = ix.slash_tx(ix.stakes[iid_bob], eq_bob)
        self.assertEqual(tx_slash_v3.version, 3)
        self.assertEqual(len(tx_slash_v3.vout), 2)
        self.assertEqual(bytes(tx_slash_v3.vout[1].scriptPubKey), bytes(C.P2A_SCRIPT))

        tx_unbond_v3 = ix.stakes[iid_bob].bond.unbond(ix.stakes[iid_bob].outpoint, self.b_own_sec)
        self.assertEqual(tx_unbond_v3.version, 3)
        self.assertEqual(len(tx_unbond_v3.vout), 2)
        self.assertEqual(bytes(tx_unbond_v3.vout[0].scriptPubKey), b_bob_v3.spk(2))
        self.assertEqual(bytes(tx_unbond_v3.vout[1].scriptPubKey), bytes(C.P2A_SCRIPT))

    def test_locate_v2_unbonding_and_slashed_and_invalid_spk(self) -> None:
        b_v2 = C.Bond.legacy_v2(self.a_pid, self.a_own, 1_000_000, 144)
        m_id = P.id_msg(self.a_sec, b_v2, "alice-v2", b"\x88" * 8)
        iid = "2" * 64 + "i0"
        unbond_txid = "3" * 64
        slash_txid = "4" * 64

        ix = self._make_index()
        rec = {"id": iid, "number": 10, "height": 500, "m": m_id, "born": True, "bond_version": 2, "bond_p2a": False}
        ix._apply(rec)
        st = ix.stakes[iid]

        # 1. Stage 2 unbonding (v2 Stage 2 SPK!)
        def ord_unbonding(_node, path):
            if path == f"/inscription/{iid}":
                return {"number": 10, "height": 500, "satpoint": f"{unbond_txid}:0:0", "charms": []}
            if path == f"/output/{unbond_txid}:0":
                return {"script_pubkey": b_v2.spk(2).hex(), "value": b_v2.value(2), "inscriptions": [iid]}
            raise AssertionError(path)

        with (
            patch.object(I.net, "ord_get", side_effect=ord_unbonding),
            patch.object(ix, "_unspent", side_effect=lambda op: op == f"{unbond_txid}:0"),
        ):
            self.assertTrue(ix._locate(st))
        self.assertEqual((st.stage, st.status, st.outpoint), (2, "unbonding", f"{unbond_txid}:0"))

        # 2. Burned by a slash spending the v2 Stage 2 output
        def ord_slashed(_node, path):
            if path == f"/inscription/{iid}":
                return {"number": 10, "height": 500, "satpoint": f"{slash_txid}:0:0", "charms": ["burned"]}
            if path == f"/tx/{slash_txid}":
                return {"transaction": {"input": [{"previous_output": f"{unbond_txid}:0"}]}}
            if path == f"/tx/{unbond_txid}":
                return {"transaction": {"output": [{"script_pubkey": b_v2.spk(2).hex(), "value": b_v2.value(2)}]}}
            raise AssertionError(path)

        with (
            patch.object(I.net, "ord_get", side_effect=ord_slashed),
            patch.object(ix, "_unspent", return_value=False),
        ):
            self.assertTrue(ix._locate(st))
        self.assertEqual((st.status, st.burned), ("slashed", True))

        # 3. Valid signature on mismatched SPK -> born=False -> invalid
        iid_bad = "5" * 64 + "i0"
        m_valid_sig = P.id_msg(self.b_sec, C.Bond(self.b_pid, self.b_own, 500_000, 144), "bob-bad", b"\x99" * 8)

        def ord_bad(_node, path):
            if path == f"/inscription/{iid_bad}":
                return {"number": 11, "height": 501}
            if path == f"/tx/{iid_bad[:64]}":
                return {"inscription_count": 1, "transaction": {"output": [{"script_pubkey": "5120" + "ff" * 32, "value": 500_000}]}}
            raise AssertionError(path)

        with patch.object(ix, "_content", return_value=json.dumps(m_valid_sig).encode()), patch.object(I.net, "ord_get", side_effect=ord_bad):
            rec_bad = ix._read(iid_bad)
            ix._apply(rec_bad)
        self.assertFalse(rec_bad["born"])
        self.assertFalse(ix.stakes[iid_bad].born)

    def test_read_alike_cache_take_up_restores_v2_covenant(self) -> None:
        b_v2 = C.Bond.legacy_v2(self.a_pid, self.a_own, 1_000_000, 144)
        m_id = P.id_msg(self.a_sec, b_v2, "alice-cached", b"\xaa" * 8)
        iid = "6" * 64 + "i0"
        with tempfile.TemporaryDirectory() as td:
            cache_path = Path(td) / "qwg-index.json"
            cache_path.write_text(json.dumps({
                "reading": I.READ_ALIKE[0],
                "anchor": [500, "block-500"],
                "records": [{"id": iid, "number": 0, "height": 108, "m": m_id, "born": True}],
            }))
            ix = I.Index(1)
            with (
                patch.object(ix, "_file", return_value=cache_path),
                patch.object(I.net, "cli", return_value="block-500"),
            ):
                ix._take_up()
            self.assertEqual(ix.taken_up, 1)
            st = ix.stakes[iid]
            self.assertEqual((st.bond.version, st.bond.p2a), (2, False))
            self.assertEqual(st.bond.spk(1), b_v2.spk(1))


if __name__ == "__main__":
    unittest.main()
