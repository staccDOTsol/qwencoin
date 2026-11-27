import concurrent.futures,copy,json,os,tempfile,unittest
from fractions import Fraction as F
from fun.__main__ import demo
from fun.launch import FunError, LaunchBook,SyntheticRoundReader,reg_for,sample_manifest

class FunTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.val={"XAU/g":100,"ENERGY/barrel":200};self.reg={"hash":reg_for(self.val),"assets":list(self.val)}
        self.reader=SyntheticRoundReader(self.val,self.reg["hash"])
        self.db=os.path.join(self.tmp.name,"fun.sqlite")
        self.b=LaunchBook(self.db,self.reg,self.reader)
        self.m=sample_manifest(self.reg["hash"]);self.a=self.b.launch(self.m)["id"]
    def tearDown(self):self.b.close();self.tmp.cleanup()
    def seed(self,aid=None,**kwargs):
        self.b.seed_venue(aid or self.a,"otc:regtest",kind="otc",**(dict(units=50,sats=10500,bid=105,ask=106,fee_bps=0)|kwargs))
    def exec(self,**kwargs):
        args=dict(asset_id=self.a,round_us=1_000_000,height=100,venue_id="otc:regtest",max_units=10)
        return self.b.rebalance(**(args|kwargs))
    def test_demo(self):
        d=demo();self.assertEqual(["mint_and_sell","buy_and_burn"],[r["action"] for r in d["receipts"]]);self.assertEqual(150,d["basket_quote"]["sats"])
        r,s=d["receipts"];self.assertEqual((10,1050),(r["fill_units"],r["fill_sats"]));self.assertEqual(5,s["fill_units"])
        self.assertEqual(1050-s["fill_sats"],s["reserve_after_sats"]);self.assertEqual(s["previous"],r["event_hash"])
    def test_replay_restart(self):
        self.seed();r=self.exec(request_id="nonce:01")
        self.b.close();self.b=LaunchBook(self.db,self.reg,self.reader)
        self.assertEqual(r,self.exec(request_id="nonce:01"))
        with self.assertRaisesRegex(FunError,"idempotency"):self.exec(request_id="nonce:01",max_units=11)
        with self.assertRaisesRegex(FunError,"cooldown"):self.exec(request_id="nonce:02")
        with self.assertRaisesRegex(FunError,"round"):self.exec(height=102)
        self.assertEqual([r],self.b.events(self.a));self.assertEqual(1010,self.b.asset(self.a)["supply"])
    def test_concurrency_exactly_once(self):
        self.seed()
        def insert(_):
            o=LaunchBook(self.db,self.reg,self.reader)
            try:return o.rebalance(self.a,1_000_000,100,"otc:regtest",10,request_id="same")
            finally:o.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as e:res=list(e.map(insert,range(8)))
        self.assertEqual(1,len({r["event_hash"] for r in res}))
        self.assertEqual(1,len(self.b.events(self.a)))
    def test_funds_exhausted_unchanged(self):
        self.seed(bid=92,ask=93)
        with self.assertRaisesRegex(FunError,"reserve exhausted"): self.exec()
        self.assertEqual([],self.b.events(self.a));self.assertEqual(50,self.b.venues(self.a)[0]["units"])
    def test_small_partial_to_escrow_inventory(self):
        self.seed(sats=212)
        r=self.exec();self.assertEqual(2,r["fill_units"]);self.assertEqual(210,r["fill_sats"])
        v=self.b.venues(self.a)[0];self.assertEqual((52,2),(v["units"],v["sats"]))
    def test_both_sides_and_conservation(self):
        self.seed();self.b.seed_venue(self.a,"amm:regtest",kind="amm",units=500,sats=45000)
        def totals():
            a=self.b.asset(self.a);v=self.b.venues(self.a)
            return (sum(x["sats"] for x in v)+a["reserve"],sum(x["units"] for x in v)+a["issuer"]-a["supply"])
        initial=totals();self.exec();self.assertEqual(initial,totals())
        r=self.exec(round_us=3_000_000,height=102,max_units=50,venue_id="amm:regtest")
        self.assertLess(r["fill_units"],50);self.assertGreater(r["fill_units"],0);self.assertGreaterEqual(r["reserve_after_sats"],0)
        self.assertEqual(initial,totals())
    def test_amm_expansion_respects_market_band(self):
        self.b.seed_venue(self.a,"amm:regtest",kind="amm",units=100,sats=10300)
        # With one atom the next marginal falls below 101. Do not consume liquidity.
        with self.assertRaises(FunError):self.exec(venue_id="amm:regtest")
        m=copy.deepcopy(self.m);m["symbol"]="AMMR";a=self.b.launch(m)["id"]
        self.b.seed_venue(a,"amm:regtest",kind="amm",units=100,sats=11500)
        r=self.exec(asset_id=a,venue_id="amm:regtest",max_units=50);v=self.b.venues(a)[0]
        self.assertGreaterEqual(F(v["sats"]*9970,v["units"]*10000),101)
        self.assertLess(r["fill_units"],50)
    def test_price_oracle_missing_or_wrong(self):
        self.seed();self.b.read_round=None
        with self.assertRaisesRegex(FunError,"not configured"):self.exec()
        for changes in ({"registry_hash":"1"*64},{"newest_us":1_000_001},{"proof_hashes":[]},{"low_sats":1},{"asset":"BTC"},{"denominator":False}):
            self.b.read_round=lambda a,h,t:self.reader(a,h,t)|changes
            with self.assertRaises(FunError):self.exec()
        self.assertEqual([],self.b.events(self.a))
    def test_formula(self):
        def ref(form):
            m=sample_manifest(self.reg["hash"],formula=form,terms=[{"asset":"ENERGY/barrel","numerator":1,"denominator":1},{"asset":"XAU/g","numerator":1,"denominator":1}])
            return self.b.launch(m)["id"]
        self.assertEqual(200000000,self.b.reference(ref("ratio"),1_000_000,10)["sats"])
        self.assertEqual(100,self.b.reference(ref("spread"),1_000_000,10)["sats"])
        self.val["ENERGY/barrel"]=80
        with self.assertRaisesRegex(FunError,"nonpositive"):self.b.reference(ref("spread"),1_000_000,10)
    def test_cross_leg_staleness_disagreement(self):
        m=sample_manifest(self.reg["hash"],formula="basket",terms=[{"asset":k,"numerator":1,"denominator":1} for k in sorted(self.val)])
        a=self.b.launch(m)["id"];now=100_000_000
        for lag,reason in ((59_000_000,"skew"),(61_000_000,"stale")):
            self.b.read_round=lambda a,h,t: self.reader(a,h,t)|({"oldest_us":t-lag,"newest_us":t-lag} if a=="XAU/g" else {})
            with self.assertRaisesRegex(FunError,reason):self.b.reference(a,now,100)
    def test_refuse_live_and_noncanonical(self):
        for modify in (lambda m:m.update(network="mainnet"),lambda m:m["reference"].update(registry_hash="1"*64),lambda m:m["reference"]["terms"][0].update(numerator=2,denominator=2),lambda m:m.update(decimals=True),lambda m:m.update(surprise="x")):
            m=copy.deepcopy(self.m);modify(m)
            with self.assertRaises(FunError):self.b.launch(m)
        reverse=json.loads(json.dumps(self.m,sort_keys=True))
        self.assertEqual(self.a,self.b.launch(reverse)["id"]);self.assertEqual(1,len(self.b.assets()))
    def test_nonelastic_restricted(self):
        for mode in ("physical_redemption","collateral_tracker","index_only"):
            m=copy.deepcopy(self.m);m["claim"]["type"]=mode
            a=self.b.launch(m)["id"];self.assertEqual(mode,self.b.asset(a)["manifest"]["claim"]["type"])
            with self.assertRaisesRegex(FunError,"no elastic"):self.exec(asset_id=a)
    def test_expiry_and_fractional_assets(self):
        self.seed(expiry_height=99)
        with self.assertRaisesRegex(FunError,"expired"):self.exec()
        m=copy.deepcopy(self.m);m.update(decimals=1); a=self.b.launch(m)["id"];self.seed(aid=a)
        r=self.exec(asset_id=a);self.assertEqual((10,105),(r["fill_units"],r["fill_sats"]))

if __name__=="__main__":unittest.main()
