import json
import random
import unittest
from .risk import Contract,RiskEngine,RiskError
from .examples import example,examples

class RiskTests(unittest.TestCase):
    def test_worked_examples(self):
        demo=examples()
        p=demo["perpetual"]; self.assertEqual(p["index_mark_last_before_funding"],[1200,1212,1000])
        self.assertEqual(p["funding"]["transfers"],{"alice":-12,"bob":12})
        self.assertEqual([p["alice_final_sats"],p["bob_final_sats"]],[5388,4612])
        l=demo["liquidation"]; self.assertEqual(l["fill"]["insurance_paid"],30)
        self.assertEqual((l["fill"]["uncovered"],l["estate"],l["maker_position"]),(20,-20,1))
        d=demo["dated"];self.assertEqual((d["alice_final_sats"],d["bob_final_sats"]),(5200,4800))

    def test_atomic_two_sided_fill_and_retry(self):
        e,s,px=example(balances={"alice":1000,"bob":1});px(1,1000)
        s("reserve",1,account="alice",order="bid",side="buy",qty=2,price=1000)
        orig=e.state_hash()
        with self.assertRaisesRegex(RiskError,"initial margin"):
            s("fill",2,buyer="alice",seller="bob",qty=1,price=1000,buy_order="bid")
        self.assertEqual(orig,e.state_hash());self.assertEqual(e.orders["bid"]["qty"],2)
        s("credit",2,account="bob",sats=1000)
        c={"id":"a","op":"fill","ts":2,"buyer":"alice","seller":"bob","qty":1,"price":1000,"buy_order":"bid"}
        ack=e.apply(c);h=e.state_hash();self.assertEqual(e.apply(c),ack);self.assertEqual(e.state_hash(),h)
        with self.assertRaisesRegex(RiskError,"idempotency"): e.apply(dict(c,qty=2))
        self.assertEqual(e.orders["bid"]["qty"],1)

    def test_reserves_and_cancel(self):
        e,s,px=example(balances={"alice":100});px(1,1000)
        s("reserve",1,account="alice",order="B",side="buy",qty=1,price=1000)
        with self.assertRaisesRegex(RiskError,"initial margin"):s("reserve",1,account="alice",order="B2",side="buy",qty=1,price=1000)
        self.assertEqual(e.snapshot()["accounts"]["alice"]["available"],0)
        s("cancel",999,account="alice",order="B")
        with self.assertRaisesRegex(RiskError,"stale"):s("reserve",1000,account="alice",order="B2",side="buy",qty=1,price=1000)

    def test_partial_reservation_reject_wrong_price_account(self):
        e,s,px=example();px(1,1000)
        s("reserve",1,account="alice",order="B",side="buy",qty=2,price=1000)
        for who,price in [("maker",1000),("alice",1001)]:
            with self.assertRaises(RiskError): s("fill",2,buyer=who,seller="bob",qty=1,price=price,buy_order="B")
        s("fill",2,buyer="alice",seller="bob",qty=1,price=999,buy_order="B")
        self.assertEqual(e.orders["B"]["qty"],1)

    def test_reduce_only_never_flips_and_orphans_canceled(self):
        e,s,px=example();px(1,1000);s("fill",2,buyer="alice",seller="bob",qty=3,price=1000)
        s("reserve",2,account="alice",order="reduce",side="sell",qty=3,price=1000,reduce_only=True)
        with self.assertRaisesRegex(RiskError,"overcommitted"):
            s("reserve",2,account="alice",order="extra",side="sell",qty=1,price=1000,reduce_only=True)
        s("fill",2,buyer="bob",seller="alice",qty=2,price=1000,buy_reduce_only=True,sell_reduce_only=True)
        self.assertNotIn("reduce",e.orders)
        with self.assertRaisesRegex(RiskError,"flip"):
            s("fill",2,buyer="bob",seller="alice",qty=2,price=1000,sell_reduce_only=True)

    def test_mark_collar_and_reference_staleness(self):
        e,s,px=example();px(1,1000,999999);self.assertEqual(e.mark,1010)
        with self.assertRaisesRegex(RiskError,"collar"):s("fill",1,buyer="alice",seller="bob",qty=1,price=500)
        for obs in [dict(published=2,reference="wrong"),dict(published=31,reference=e.contract.reference),dict(published=1,reference=e.contract.reference)]:
            with self.assertRaises(RiskError):s("index",30,proof_id="fixture",index=1000,impact=1000,**obs)
        with self.assertRaisesRegex(RiskError,"stale"):s("fill",92,buyer="alice",seller="bob",qty=1,price=1000)
        with self.assertRaisesRegex(RiskError,"stale"):s("liquidate",92,account="alice")

    def test_funding_straddle_and_skip(self):
        e,s,px=example();px(80,1000,990);s("fill",80,buyer="alice",seller="bob",qty=3,price=1000)
        with self.assertRaisesRegex(RiskError,"boundary pending"):s("fill",100,buyer="alice",seller="bob",qty=1,price=1000)
        f=s("funding",110,boundary=100);self.assertEqual(f["transfers"],{"alice":15,"bob":-15})
        with self.assertRaisesRegex(RiskError,"boundary"):s("funding",110,boundary=100)
        with self.assertRaisesRegex(RiskError,"grace active"):s("skip_funding",201,boundary=200)
        self.assertEqual(s("skip_funding",261,boundary=200)["transfers"],{})
        self.assertEqual(e.next_funding,300)

    def test_realized_fifo_partial_and_direction_reversal(self):
        e,s,px=example();px(1,1000)
        for val in (990,1010):s("fill",1,buyer="alice",seller="bob",qty=1,price=val)
        s("fill",2,buyer="bob",seller="alice",qty=1,price=1000)
        self.assertEqual(e.snapshot()["accounts"]["alice"]["realized"],10)
        s("fill",2,buyer="bob",seller="alice",qty=2,price=1000)
        a=e.snapshot()["accounts"]["alice"];self.assertEqual((a["realized"],a["position"],a["lots"]),(0,-1,[[-1,1000]]))

    def test_liquidation_shortfall_recap_and_conservation(self):
        e,s,px=example(balances={"alice":100,"bob":5000,"maker":5000,"other":5000})
        px(1,1000);s("fill",2,buyer="alice",seller="bob",qty=1,price=1000)
        with self.assertRaisesRegex(RiskError,"not liquidatable"):s("liquidate",2,account="alice")
        px(3,750); self.assertEqual(s("liquidate",3,account="alice")["status"],"no-liquidity")
        s("place",3,account="maker",order="liq-bid",side="buy",qty=1,price=750)
        r=s("liquidate",3,account="alice")
        self.assertEqual(r["uncovered"],150)
        with self.assertRaisesRegex(RiskError,"shortfall"):s("fill",4,buyer="other",seller="bob",qty=1,price=750)
        s("insurance_credit",4,sats=200)
        self.assertEqual((e.insurance,e.equity("alice"),e.snapshot()["uncovered_shortfall"]),(50,0,0))
        s("fill",4,buyer="other",seller="bob",qty=1,price=750);e.assert_invariants()

    def test_dated_expiry_and_late_attested_observation(self):
        e,s,px=example(kind="dated");px(2,1000)
        s("fill",2,buyer="alice",seller="bob",qty=2,price=1000)
        with self.assertRaisesRegex(RiskError,"closed"):s("fill",300,buyer="bob",seller="alice",qty=2,price=1000)
        for pub in (230,301):
            with self.assertRaisesRegex(RiskError,"expiry window"):s("expire",400,round=300,reference=e.contract.reference,proof_id="fixture",index=1111,published=pub)
        s("expire",500,round=300,reference=e.contract.reference,proof_id="fixture",index=1111,published=299)
        self.assertEqual((e.pos("alice"),e.equity("alice"),e.expired),(0,5222,True))
        with self.assertRaisesRegex(RiskError,"not due"): s("expire",501,round=300,reference=e.contract.reference,proof_id="fixture",index=2222,published=299)

    def test_replay_fixed_point_fuzz(self):
        e,s,px=example(fee_bps=7);rng=random.Random(799);px(1,1000);who=list(e.accounts)
        for _ in range(100):
            b,a=rng.sample(who,2);p=rng.randint(981,1019)
            try:s("fill",2,buyer=b,seller=a,qty=rng.randint(1,3),price=p)
            except RiskError:pass
            e.assert_invariants()
        b=RiskEngine.replay(json.loads(json.dumps(e.journal())))
        self.assertGreater(len(e.events),30);self.assertEqual(b.state_hash(),e.state_hash())
        self.assertEqual(e.insurance,sum(a["fees"] for a in e.accounts.values()))

    def test_reject_invalid_schema_boolean_time_configuration(self):
        e,s,px=example();px(1,1000);h=e.state_hash()
        for c in [
          {"ts":2,"id":"x","op":"credit","account":"alice","sats":True},
          {"ts":0,"id":"x","op":"credit","account":"alice","sats":100},
          {"ts":2,"id":"x","op":"reserve","account":"alice","order":"q","qty":1,"price":100,"side":"buy","reduce_only":1},
          {"ts":2,"id":"x","op":"credit","account":"alice","sats":1,"operator":"invented"}]:
            with self.assertRaises(RiskError):e.apply(c)
        self.assertEqual(h,e.state_hash())
        with self.assertRaises(RiskError):Contract("T","R",maintenance_bps=2000)

    def test_price_time_matched_perp_partial_and_amend(self):
        e,s,px=example(); px(1,1000)
        aw=s("place",1,account="alice",order="offer-a",side="sell",qty=3,price=1000,post_only=True)
        s("place",2,account="bob",order="offer-b",side="sell",qty=2,price=1000)
        self.assertEqual(e.book()["asks"],[[1000,5]])
        # Quantity reduction keeps original priority, increase costs priority.
        self.assertTrue(s("amend",2,account="alice",order="offer-a",qty=2)["priority_retained"])
        s("amend",2,account="alice",order="offer-a",qty=3)
        f=s("place",2,account="maker",order="cross",side="buy",qty=3,price=1005,tif="IOC")
        self.assertEqual([(k["maker_order"],k["qty"],k["price"]) for k in f["fills"]],
                         [("offer-b",2,1000),("offer-a",1,1000)])
        self.assertEqual((e.pos("maker"),e.pos("bob"),e.pos("alice")),(3,-2,-1))
        self.assertEqual(e.book()["asks"],[[1000,2]])

    def test_venue_fok_post_only_ioc_stp_atomic(self):
        e,s,px=example();px(1,1000)
        s("place",1,account="alice",order="offer",side="sell",qty=1,price=1000)
        h=e.state_hash()
        with self.assertRaisesRegex(RiskError,"post-only would cross"):
            s("place",2,account="bob",order="bid",side="buy",qty=3,price=1001,post_only=True)
        with self.assertRaisesRegex(RiskError,"FOK unavailable"):
            s("place",2,account="bob",order="bid",side="buy",qty=3,price=1001,tif="FOK")
        self.assertEqual(e.state_hash(),h)
        stp=s("place",2,account="alice",order="mybid",side="buy",qty=1,price=1000)
        self.assertEqual(stp["reason"],"self-trade-prevented")
        ioc=s("place",2,account="bob",order="bid",side="buy",qty=3,price=1001,tif="IOC")
        self.assertEqual((ioc["filled_qty"],ioc["canceled_qty"],ioc["remaining"]),(1,2,0))
        self.assertEqual(e.book()["asks"],[]);self.assertEqual(e.pos("bob"),1)

    def test_durable_journal_competing_writers_restart_and_conflict(self):
        import tempfile
        from pathlib import Path
        from .store import SQLiteRiskBook
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)/"risk.sqlite3"; ct=Contract("G-PERP","XAU:gram/BTC:sat")
            a=SQLiteRiskBook(path,ct); b=SQLiteRiskBook(path,ct)
            try:
                for k,w in enumerate(("alice","bob")):
                    (a,b)[k].apply({"op":"credit","ts":0,"id":w,"account":w,"sats":10000})
                a.apply({"op":"index","ts":1,"id":"p","index":1000,"impact":1000,"published":1,"proof_id":"fixture","reference":ct.reference})
                a.apply({"op":"place","ts":1,"id":"offer","order":"S","account":"alice","side":"sell","qty":2,"price":1000})
                bid={"op":"place","ts":1,"id":"bid","order":"B","account":"bob","side":"buy","qty":1,"price":1000}
                ack=b.apply(bid); self.assertEqual(ack,a.apply(bid))
                with self.assertRaisesRegex(RiskError,"idempotency"):b.apply(dict(bid,qty=2))
                self.assertEqual(a.book(),b.book());self.assertEqual(a.book()["asks"],[[1000,1]])
                h=a.state_hash()
            finally:a.close();b.close()
            with SQLiteRiskBook(path,ct) as r:
                self.assertEqual(r.state_hash(),h); self.assertEqual(r.apply(bid),ack)
            with self.assertRaisesRegex(RiskError,"genesis"):SQLiteRiskBook(path,Contract("OTHER","R"))

    def test_post_boundary_price_cannot_overwrite_funding_fix(self):
        e,s,px=example();px(99,1000,990)
        with self.assertRaisesRegex(RiskError,"funding boundary pending"): px(101,2000,1999)
        s("funding",101,boundary=100)
        px(101,2000,1999)
        self.assertEqual(e.index,2000)

    def test_liquidation_only_takes_lots_needed_and_uses_voluntary_bid(self):
        e,s,px=example(balances={"alice":1000,"bob":5000,"maker":5000})
        px(1,1000);s("fill",1,buyer="alice",seller="bob",qty=10,price=1000)
        px(2,940)   # equity 400 < MM 470; liquidate two at mark -> 8*940*5%=376
        s("place",2,account="maker",order="voluntary",side="buy",qty=10,price=940)
        r=s("liquidate",2,account="alice")
        self.assertEqual((r["transferred_lots"],r["remaining_lots"],r["fills"][0]["price"]),(2,8,940))
        self.assertEqual(e.orders["voluntary"]["qty"],8)
        with self.assertRaisesRegex(RiskError,"not liquidatable"):s("liquidate",3,account="alice")

    def test_verified_btc_oracle_projection_and_expiry(self):
        from importlib import import_module
        from .verified import apply_verified_price
        base=__package__.rpartition(".")[0]
        prefix=(base+"." if base else "")+"oracle"
        oracle=import_module(prefix);fx=import_module(prefix+".fixture_tools")
        reg=fx.registry(); h=oracle.digest(oracle.canon(reg["versions"][0]))
        e=RiskEngine(Contract("XAU-FUT","XAU/g",kind="dated",expiry=300))
        kw={"registry":reg,"expected_registry_hash":h,"height":10,"ts":10,"round_us":10_000_000,"proofs":[fx.stock_fixture(10_000_000)]}
        x=apply_verified_price(e,**kw);self.assertEqual(x["receipt"]["mark"],100_000)
        self.assertEqual(e.published,10)
        with self.assertRaisesRegex(RiskError,"unapproved price route"):
            apply_verified_price(e,**dict(kw,expected_registry_hash="wrong"))
        with self.assertRaises(ValueError):apply_verified_price(e,**dict(kw,proofs=[kw["proofs"][0][:-1]]))
        with self.assertRaisesRegex(RiskError,"wrong expiry round"):
            apply_verified_price(e,**dict(kw,ts=301,round_us=299_000_000,proofs=[fx.stock_fixture(299_000_000)]),expiry=True)
        apply_verified_price(e,**dict(kw,ts=301,round_us=300_000_000,proofs=[fx.stock_fixture(300_000_000)]),expiry=True)
        self.assertTrue(e.expired)
