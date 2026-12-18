"""The exchange as it runs in production: verified on-chain prints, funding that conserves, dated futures,
every charge explained from the WAL, chain anchors a replay can check, a keeper, a covenant oracle that signs once.

    python3 -m pytest tests/test_exchange_prod.py -q
"""
import base64
import hashlib
import json
import os
import shutil
import struct
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import pyth_onchain as PO  # noqa: E402
from exchange_engine import (  # noqa: E402
    INSURANCE_ACCOUNT, ExchangeEngine, ExchangeError, RULES_VERSION, bip340_pubkey_hex,
)
from exchange_spec import SCALE, future_instrument  # noqa: E402
import exchange_audit  # noqa: E402
import exchange_keeper  # noqa: E402

BTC_FEED = "e62df6c8b4a85fe1a67db44dc12de5db330f7ac66b72dc658afedf0f4a415b43"
SOL_FEED = "ef0d8b6fda2ceba41da15d4095d1da392a0d2f8ed0c6c7bc0f4cfac8c280b56d"
L, S, MM = (bip340_pubkey_hex(x * 32) for x in ("a1", "b2", "c3"))


def proof(price=5_000_000_000_000, publish=0, tag="x"):
    return {"source": "pyth-solana", "chain": "solana-mainnet", "account": tag, "publish_time": publish,
            "price": price, "conf": 1, "expo": -8, "data_sha256": hashlib.sha256(f"{tag}{publish}".encode()).hexdigest(),
            "rpcs_agree": 1, "rpcs_asked": 1}


# ---------------------------------------------------------------- the on-chain reader
def account_bytes(address, feed_hex, *, price=6_300_000_000, conf=200_000, expo=-8, publish=1_800_000_000,
                  level=b"\x01", slot=477_000_000, disc=PO.DISCRIMINATOR):
    msg = bytes.fromhex(feed_hex) + struct.pack("<qQiqqqQ", price, conf, expo, publish, publish - 1, price, conf)
    return disc + PO.b58decode(address) + level + msg + struct.pack("<Q", slot) + (b"\0" if level == b"\x01" else b"")


class OnChainReader(unittest.TestCase):
    def test_pda_matches_pyth_sol_usd_account(self):
        self.assertEqual(PO.feed_account(SOL_FEED, PO.PROGRAMS[0]["feed_program"]), "7UVimffxr9ow1uXYxsr4LHAcV58mLzhmwaeKvJ1pjLiE")

    def check(self, **kw):
        prog = PO.PROGRAMS[0]
        addr = PO.feed_account(SOL_FEED, prog["feed_program"])
        owner = kw.pop("owner", prog["receiver"])
        wa = kw.pop("write_authority", addr)
        data = account_bytes(wa, kw.pop("feed", SOL_FEED), **kw)
        acct = {"owner": owner, "data": [base64.b64encode(data).decode(), "base64"]}
        return PO.check(acct, address=addr, program=prog, feed_id_hex=SOL_FEED, now=1_800_000_010, max_age=300, max_conf_bps=200)

    def test_a_good_account_passes(self):
        p = self.check()
        self.assertEqual((p["price"], p["expo"], p["verification"]), (6_300_000_000, -8, "full"))

    def test_every_check_refuses(self):
        for kw, why in (({"owner": "11111111111111111111111111111111"}, "owner"),
                        ({"write_authority": PO.feed_account(BTC_FEED, PO.PROGRAMS[0]["feed_program"])}, "write authority"),
                        ({"level": b"\x00\x05"}, "verification"),
                        ({"feed": BTC_FEED}, "holds feed"),
                        ({"publish": 1_799_999_000}, "stale"),
                        ({"publish": 1_800_000_100}, "future"),
                        ({"conf": 300_000_000}, "confidence"),
                        ({"price": -5}, "positive"),
                        ({"disc": b"\0" * 8}, "discriminator")):
            with self.assertRaisesRegex(PO.Refused, why):
                self.check(**kw)

    def test_rpcs_must_return_the_same_bytes(self):
        addr = PO.feed_account(SOL_FEED, PO.PROGRAMS[0]["feed_program"])
        good = base64.b64encode(account_bytes(addr, SOL_FEED, publish=1_800_000_000)).decode()
        lie = base64.b64encode(account_bytes(addr, SOL_FEED, publish=1_800_000_000, price=9_900_000_000)).decode()

        def fetch_for(blobs):
            it = iter(blobs)

            def f(url, keys):
                b = next(it)
                return 1, {k: ({"owner": PO.PROGRAMS[0]["receiver"], "data": [b, "base64"]} if k == addr else None) for k in keys}
            return f

        pol = {**PO.policy(), "rpcs": ["a", "b"], "quorum": 2, "liveness": 60}
        r = PO.read_solana({"SOL": SOL_FEED}, pol=pol, now=1_800_000_010, fetch=fetch_for([good, lie]))
        self.assertFalse(r["SOL"]["ok"])
        r = PO.read_solana({"SOL": SOL_FEED}, pol=pol, now=1_800_000_010, fetch=fetch_for([good, good]))
        self.assertTrue(r["SOL"]["ok"])
        self.assertEqual(r["SOL"]["proof"]["rpcs_agree"], 2)
        r = PO.read_solana({"SOL": SOL_FEED}, pol=pol, now=1_800_000_200, fetch=fetch_for([good, good]))
        self.assertFalse(r["SOL"]["ok"])  # nothing fresher than 60 s: the pusher is behind
        self.assertIn("pusher", r["SOL"]["refused"][0])

    def evm(self, answers, now=1_800_000_010, publish=1_800_000_000):
        def word(v, signed=False):
            return (v % (1 << 256)).to_bytes(32, "big").hex()
        res = "0x" + word(5_000_000_000_000) + word(100_000_000) + word(-8 % (1 << 256)) + word(publish)
        chain = {**PO.MONAD, "rpcs": list(answers), "quorum": 2}
        return PO.read_evm({"BTC": BTC_FEED}, chain=chain, now=now, height=lambda u: 100,
                           prices=lambda u, c, f, b: [answers[u](res)])

    def test_evm_quorum_and_liveness(self):
        r = self.evm({"a": lambda r: r, "b": lambda r: r})
        self.assertTrue(r["BTC"]["ok"])
        self.assertEqual(r["BTC"]["proof"]["block"], 98)
        self.assertAlmostEqual(r["BTC"]["usd"], 50_000.0)
        self.assertFalse(self.evm({"a": lambda r: r, "b": lambda r: r[:65] + ("1" if r[65] != "1" else "2") + r[66:]})["BTC"]["ok"])
        self.assertFalse(self.evm({"a": lambda r: r, "b": lambda r: r}, now=1_800_000_700)["BTC"]["ok"])

    def test_chains_must_agree(self):
        def one(usd, src):
            return {"ok": True, "usd": usd, "conf_bps": 1.0, "price": int(usd * 1e8), "expo": -8, "publish_time": 10,
                    "proof": {"source": src, "chain": src, "rpcs_agree": 1 if src == "s" else 2}}
        r = PO.read_all({"BTC": BTC_FEED}, now=20, solana=lambda f, **k: {"BTC": one(50_000, "s")},
                        evm=lambda f, **k: {"BTC": one(50_010, "m")})
        self.assertTrue(r["BTC"]["ok"])
        self.assertEqual(r["BTC"]["proof"]["source"], "m")  # two RPCs agreed on it
        self.assertEqual(r["BTC"]["proof"]["checked_against"][0]["chain"], "s")
        r = PO.read_all({"BTC": BTC_FEED}, now=20, solana=lambda f, **k: {"BTC": one(50_000, "s")},
                        evm=lambda f, **k: {"BTC": one(51_000, "m")})
        self.assertFalse(r["BTC"]["ok"])
        self.assertIn("disagree", r["BTC"]["refused"][0])


    def test_pro_signers_come_from_solana(self):
        addr = PO.find_program_address([b"storage"], PO.PRO_PROGRAM)[0]
        good, old = b"\x11" * 32, b"\x22" * 32
        data = (b"\0" * 8 + b"\0" * 64 + struct.pack("<Q", 1) + bytes([2]) + good + struct.pack("<q", 2_000_000_000)
                + old + struct.pack("<q", 1_000_000_000) + b"\0" * 120)
        acct = {"owner": PO.PRO_PROGRAM, "data": [base64.b64encode(data).decode(), "base64"]}
        keys, trust = PO.pro_signers({"rpcs": ["a"], "quorum": 1}, now=1_800_000_000, fetch=lambda u, k: (7, {addr: acct}))
        self.assertEqual(keys, [good.hex()])  # the expired one is not trusted
        self.assertEqual((trust["storage"], trust["slot"]), (addr, 7))
        forged = {"owner": "11111111111111111111111111111111", "data": acct["data"]}
        self.assertEqual(PO.pro_signers({"rpcs": ["a"], "quorum": 1}, now=1_800_000_000, fetch=lambda u, k: (7, {addr: forged}))[0], [])

    def test_pro_update_is_verified_against_those_signers(self):
        import exchange_pyth as XP
        now = 1_800_000_000
        raw, pub = XP.build_pyth_pro_proof(b"\x07" * 32, now * 1_000_000, [(346, 378_000_000_000, -8, 10_000_000, None)])
        post = lambda body: {"solana": {"encoding": "hex", "data": raw.hex()}}  # noqa: E731
        r = PO.read_pro({"XAU": 346}, key="k", signers=[pub], trust={"from": "test"}, now=now + 1, post=post)
        self.assertTrue(r["XAU"]["ok"])
        self.assertAlmostEqual(r["XAU"]["usd"], 3780.0)
        self.assertEqual(r["XAU"]["proof"]["update_hex"], raw.hex())  # the signed bytes are the proof
        r = PO.read_pro({"XAU": 346}, key="k", signers=["ab" * 32], trust={}, now=now + 1, post=post)
        self.assertFalse(r["XAU"]["ok"])  # signed, but not by a key Solana's storage trusts
        r = PO.read_pro({"XAU": 346}, key="k", signers=[pub], trust={}, now=now + 120, post=post)
        self.assertFalse(r["XAU"]["ok"])


# ---------------------------------------------------------------- the engine
class Engine(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="qex-prod-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def open(self, sub="a"):
        return ExchangeEngine(Path(self.tmp) / sub, enable_deadman_thread=False)

    def drain_funding(self, eng, t0, ticks=30):
        """L long 10 QWEN-PERP with 101,000 sats, a positive rate, funding until L's margin is gone."""
        eng.deposit(L, "BTC", 101_000, deposit_id="l", ts=t0)
        eng.deposit(S, "BTC", 5_000_000, deposit_id="s", ts=t0)
        eng.deposit(MM, "BTC", 5_000_000, deposit_id="m", ts=t0)
        for src in ("CLOB", "AMM"):
            eng.update_index_source("QWEN-BTC-PERP", src, 100_000, weight=50, ts=t0)
        eng.place_order(account=S, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_000, qty_sats=10 * SCALE, client_order_id="s", ts=t0)
        eng.place_order(account=L, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_000, qty_sats=10 * SCALE, client_order_id="l", ts=t0)
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="BUY", price_sats=100_400, qty_sats=2 * SCALE, client_order_id="mb", ts=t0)
        eng.place_order(account=MM, symbol="QWEN-BTC-PERP", side="SELL", price_sats=100_600, qty_sats=2 * SCALE, client_order_id="ma", ts=t0)
        broken = None
        for k in range(ticks):
            for src in ("CLOB", "AMM"):
                eng.update_index_source("QWEN-BTC-PERP", src, 100_000, weight=50, ts=t0 + 10 * k + 1)
            eng.apply_funding_tick("QWEN-BTC-PERP", now_ts=t0 + 10 * k + 2)
            try:
                eng.verify_invariants()
            except AssertionError as ex:
                broken = broken or str(ex)
        return broken

    def test_funding_never_pays_out_more_than_came_in(self):
        eng = self.open()
        eng.ensure_rules(verified_only=False, ts=1_800_000_000)
        self.assertIsNone(self.drain_funding(eng, 1_800_000_000))
        ev = [e for e in eng.events if e["kind"] == "FUNDING"]
        self.assertTrue(any(e["data"].get("haircut_sats", 0) > 0 for e in ev))  # receivers cut once L ran dry
        self.assertTrue(any(e["data"].get("unpaid_sats", 0) > 0 for e in ev))
        self.assertEqual(eng.balances.get(INSURANCE_ACCOUNT, {}).get("BTC").spendable if INSURANCE_ACCOUNT in eng.balances else 0, 0)
        f = ev[0]["data"]
        self.assertIn("CLOB", f["sources"])  # the inputs ride with every charge
        self.assertGreater(f["mark_price"], 0)
        eng.close()

    def test_rules_1_had_the_hole_and_still_replays_exactly(self):
        eng = self.open()
        broken = self.drain_funding(eng, 1_800_000_000)
        self.assertIn("CONSERVATION VIOLATION", broken or "")  # what rules 2 fixes
        h1 = eng.state_hash()
        eng.close()
        again = self.open()
        self.assertEqual(again.state_hash(), h1)  # old lines replay to the old state
        again.ensure_rules(verified_only=True, ts=1_800_001_000)
        h2 = again.state_hash()
        again.close()
        third = self.open()
        self.assertEqual(third.rules, {"version": RULES_VERSION, "verified_only": True})
        self.assertEqual(third.state_hash(), h2)
        third.close()

    def test_verified_only_marks_and_fail_closed(self):
        eng = self.open()
        t0 = 1_800_000_000
        eng.ensure_rules(verified_only=True, ts=t0)
        sym = "BTC-USD-PERP"
        eng.update_index_source(sym, "CEX", 5_000_000, ts=t0)
        self.assertTrue(eng.indices[sym].outage)
        self.assertEqual(eng.instruments[sym].state, "SETTLE_ONLY")
        eng.update_index_source(sym, "PYTH", 5_000_000, proof=proof(publish=t0), valid_until=t0 + 120, ts=t0)
        self.assertTrue(eng.indices[sym].outage)  # BTC margin needs a verified USD:BTC rate too
        eng.update_quote_fx("USD", "BTC", 20_000_000, proof=proof(publish=t0, tag="fx"), valid_until=t0 + 120, ts=t0)
        eng.update_index_source(sym, "PYTH", 5_000_000, proof=proof(publish=t0 + 1), valid_until=t0 + 120, ts=t0 + 1)
        self.assertFalse(eng.indices[sym].outage)
        self.assertEqual(eng.instruments[sym].state, "OPEN")
        self.assertEqual(eng.indices[sym].index_price, 5_000_000)  # the CEX price did not count
        self.assertFalse(eng.health_due(sym, t0 + 100))
        self.assertTrue(eng.health_due(sym, t0 + 121))
        eng.check_index_health(sym, now_ts=t0 + 121)
        self.assertEqual(eng.instruments[sym].state, "SETTLE_ONLY")
        # fork-tier contracts keep their market sources by design
        eng.update_index_source("QWEN-BTC-PERP", "CLOB", 100_000, ts=t0 + 130)
        self.assertFalse(eng.indices["QWEN-BTC-PERP"].outage)
        eng.close()

    def futures_book(self, eng, t0):
        eng.ensure_rules(verified_only=True, ts=t0)
        exp = t0 + 10 * 86_400
        sym = eng.list_future("BTC", exp, ts=t0)["symbol"]
        self.assertEqual(sym, future_instrument("BTC", exp).symbol)
        eng.update_quote_fx("USD", "BTC", 20_000_000, proof=proof(publish=t0, tag="fx"), valid_until=exp + 3600, ts=t0)
        eng.update_index_source(sym, "PYTH", 5_000_000, proof=proof(publish=t0), valid_until=exp + 3600, ts=t0)
        for who in (L, S):
            eng.deposit(who, "BTC", 10_000_000, deposit_id=who[:8], ts=t0)
        eng.place_order(account=S, symbol=sym, side="SELL", price_sats=5_000_000, qty_sats=10_000_000, client_order_id="s", ts=t0 + 1)
        eng.place_order(account=L, symbol=sym, side="BUY", price_sats=5_000_000, qty_sats=10_000_000, client_order_id="l", ts=t0 + 1)
        return sym, exp

    def test_dated_future_settles_at_its_fixing(self):
        eng = self.open()
        t0 = 1_800_000_000
        sym, exp = self.futures_book(eng, t0)
        self.assertEqual(eng.positions[(L, sym)].size_sats, 10_000_000)
        with self.assertRaises(ExchangeError):
            eng.place_order(account=L, symbol=sym, side="BUY", price_sats=5_000_000, qty_sats=100_000, client_order_id="late", ts=exp)
        with self.assertRaises(ExchangeError):
            eng.settle_future(sym, 5_100_000, publish_time=exp - 1, proof=proof(publish=exp - 1), ts=exp + 1)
        with self.assertRaises(ExchangeError):
            eng.settle_future(sym, 5_100_000, publish_time=exp + 5, proof=None, ts=exp + 6)
        res = eng.settle_future(sym, 5_100_000, publish_time=exp + 5, proof=proof(publish=exp + 5, tag="fix"), ts=exp + 6)
        self.assertEqual(res["positions"], 2)
        self.assertEqual(eng.instruments[sym].state, "EXPIRED")
        self.assertEqual(eng.positions[(L, sym)].size_sats, 0)
        self.assertEqual(eng.positions[(L, sym)].realized_pnl_sats, 200_000)  # 0.1 BTC x $1,000 at 2,000 sats/$
        self.assertEqual(eng.positions[(S, sym)].realized_pnl_sats, -200_000)
        eng.verify_invariants()
        ex = eng.explain(L, sym)
        self.assertTrue(ex["replay_matches"])
        kinds = [e["kind"] for e in ex["events"]]
        self.assertIn("TRADE", kinds)
        self.assertIn("FUTURE_SETTLEMENT", kinds)
        fs = next(e for e in ex["events"] if e["kind"] == "FUTURE_SETTLEMENT")["data"]
        self.assertEqual((fs["fixing_price_sats"], fs["publish_time"]), (5_100_000, exp + 5))
        eng.close()

    def test_audit_replays_and_checks_anchors(self):
        eng = self.open()
        sym, exp = self.futures_book(eng, 1_800_000_000)
        com = eng.commitment()
        wal = eng.wal_path.read_bytes()
        eng.close()
        res = exchange_audit.replay(wal, anchors={com["wal_lines"]: com["state_hash"]})
        self.assertIsNone(res["invariant_violation"])
        self.assertEqual(res["state_hash"], com["state_hash"])
        self.assertTrue(all(a["ok"] for a in res["anchors"].values()))
        forged = wal.replace(b'"amount_sats":10000000', b'"amount_sats":10000001', 1)
        bad = exchange_audit.replay(forged, anchors={com["wal_lines"]: com["state_hash"]})
        self.assertFalse(all(a["ok"] for a in bad["anchors"].values()))


# ---------------------------------------------------------------- the keeper
class Hub:
    def __init__(self, ver):
        self.ver = ver

    def verified(self):
        return dict(self.ver)

    def _verified_px(self, inst, ver, now):
        p = ver[inst.base_asset]
        return int(p["usd"] * 100), p["proof"], now + 120, ()


class Keeper(unittest.TestCase):
    def test_lists_funds_expires_and_halts(self):
        tmp = tempfile.mkdtemp(prefix="qex-keeper-")
        try:
            eng = ExchangeEngine(tmp, enable_deadman_thread=False)
            t0 = 1_800_000_000
            eng.ensure_rules(verified_only=False, ts=t0)
            did = exchange_keeper.tick(eng, None, t0)
            self.assertEqual(len(did["listed"]), 4)  # BTC and XAU, two quarterlies each
            # funding comes due on the 8 h wall-clock boundary
            for src in ("CLOB", "AMM"):
                eng.update_index_source("QWEN-BTC-PERP", src, 100_000, weight=50, ts=t0)
            due = eng.indices["QWEN-BTC-PERP"].next_funding_ts
            self.assertEqual(due % 28_800, 0)
            self.assertNotIn("QWEN-BTC-PERP", exchange_keeper.tick(eng, None, due - 1)["funding"])
            for src in ("CLOB", "AMM"):
                eng.update_index_source("QWEN-BTC-PERP", src, 100_000, weight=50, ts=due)
            self.assertIn("QWEN-BTC-PERP", exchange_keeper.tick(eng, None, due)["funding"])
            self.assertEqual(eng.indices["QWEN-BTC-PERP"].next_funding_ts, due + 28_800)
            # a future past expiry settles on the first verified print at or after it
            fut = next(s for s, i in eng.instruments.items() if i.kind == "FUTURE" and i.base_asset == "BTC")
            exp = eng.instruments[fut].expiry_ts
            hub = Hub({"BTC": {"usd": 51_000.0, "publish_time": exp - 3, "proof": proof(publish=exp - 3)}})
            self.assertEqual(exchange_keeper.tick(eng, hub, exp + 1)["settled"], [])
            hub.ver["BTC"] = {"usd": 51_000.0, "publish_time": exp + 2, "proof": proof(publish=exp + 2)}
            self.assertIn(fut, exchange_keeper.tick(eng, hub, exp + 3)["settled"])
            self.assertEqual(eng.futures_settled[fut]["price_sats"], 5_100_000)
            # a broken ledger stops everything
            eng.deposit(L, "BTC", 1_000, deposit_id="x", ts=exp + 4)
            eng.balances[L]["BTC"].spendable += 1
            did = exchange_keeper.tick(eng, hub, exp + 5)
            self.assertIn("CONSERVATION", did["halted"])
            self.assertEqual(eng.instruments["BTC-USD-PERP"].state, "HALTED")
            eng.close()
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


# ---------------------------------------------------------------- the covenant oracle
class CovenantOracle(unittest.TestCase):
    def test_signs_once_from_the_verified_price(self):
        import covenant_perp as cp
        import exchange_vault as V
        import exchange_ws as W
        import net
        from exchange_engine import _PureBIP340
        from exchange_vault import segwit_v1_encode
        tmp = tempfile.mkdtemp(prefix="qex-cov-")
        old_run = net.RUN
        net.RUN = Path(tmp)
        os.environ.pop("QWG_COVENANT_TEST_ATTEST", None)
        try:
            eng = ExchangeEngine(Path(tmp) / "ex", enable_deadman_thread=False)
            now = int(time.time())
            eng.ensure_rules(verified_only=True, ts=now)
            l_sec, s_sec = hashlib.sha256(b"L").digest(), hashlib.sha256(b"S").digest()
            l_pub, s_pub = (_PureBIP340.compute_xonly_pubkey(k)[0] for k in (l_sec, s_sec))
            _, o_pub = V.load_oracle_attestation_key()
            c = cp.build_covenant_perp_contract(
                contract_id="cperp-t", symbol="XAU-USD-PERP", asset="QWEN", long_xonly_hex=l_pub.hex(), short_xonly_hex=s_pub.hex(),
                long_payout_addr=segwit_v1_encode("bc", l_pub), short_payout_addr=segwit_v1_encode("bc", s_pub),
                oracle_xonly_hex=o_pub, long_collateral_sats=50_000_000, short_collateral_sats=50_000_000,
                entry_price_int=365_000, leverage=10, fee_sats=10_000, num_buckets=9)
            V.record_covenant_perp(c)
            prices = [lf["settlement_price_int"] for lf in c["outcome_leaves"]]
            with self.assertRaisesRegex(ExchangeError, "requested bucket"):
                W.covenant_attest(eng, {"contract_id": "cperp-t", "bucket_idx": 8}, now=now)
            with self.assertRaisesRegex(ExchangeError, "no verified"):
                W.covenant_attest(eng, {"contract_id": "cperp-t"}, now=now)
            eng.update_index_source("XAU-USD-PERP", "PYTH", 370_000, proof=proof(publish=now), valid_until=now + 120, ts=now)
            with self.assertRaisesRegex(ExchangeError, "only a party"):
                W.covenant_attest(eng, {"contract_id": "cperp-t"}, now=now)
            with self.assertRaises(ExchangeError):  # signed by the wrong side's key
                ts = now
                sig = _PureBIP340.sign_schnorr(s_sec, W.covenant_close_msg("cperp-t", "long", ts), b"\0" * 32)
                W.covenant_attest(eng, {"contract_id": "cperp-t", "side": "long", "ts": ts, "sig": sig.hex()}, now=now)
            sig = _PureBIP340.sign_schnorr(l_sec, W.covenant_close_msg("cperp-t", "long", now), b"\0" * 32)
            st, out = W.covenant_attest(eng, {"contract_id": "cperp-t", "side": "long", "ts": now, "sig": sig.hex()}, now=now)
            att = out["attestation"]
            want = max(i for i, p in enumerate(prices) if p <= 370_000)  # rounded against the long who asked
            self.assertEqual((att["bucket_idx"], att["mode"]), (want, "close"))
            self.assertTrue(att["price_proof"])
            # final: a later price, a liquidation, anything: the same signed outcome comes back
            eng.update_index_source("XAU-USD-PERP", "PYTH", 300_000, proof=proof(publish=now + 1, tag="y"), valid_until=now + 120, ts=now + 1)
            st, again = W.covenant_attest(eng, {"contract_id": "cperp-t"}, now=now + 2)
            self.assertEqual(again["attestation"]["oracle_sig64"], att["oracle_sig64"])
            eng.close()
        finally:
            net.RUN = old_run
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
