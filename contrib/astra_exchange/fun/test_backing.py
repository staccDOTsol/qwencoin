import unittest
from fun.backing import BackedIssuer,policy_for
from fun.launch import LaunchBook,SyntheticRoundReader,reg_for,sample_manifest,h,FunError
class BackingTest(unittest.TestCase):
 def setUp(self):
    self.v={"XAU/g":100};reg={"assets":list(self.v),"hash":reg_for(self.v)};self.r=reg
    self.b=LaunchBook(":memory:",reg,SyntheticRoundReader(self.v,reg["hash"]));self.vault=BackedIssuer(self.b)
 def tearDown(self):self.b.close()
 def setup_asset(self,mode):
    m=sample_manifest(self.r["hash"]);m["supply"]["genesis_units"]=0;m["claim"].update(type=mode,terms_digest=h(policy_for(mode)))
    a=self.b.launch_verified(m,1,1)["id"];self.vault.enroll(a);return a
 def test_physical_fixture(self):
    a=self.setup_asset("physical_redemption")
    self.vault.seed_fixture_collateral(a,"maker",6);f=self.vault.settle
    r=f(a,"maker","req-1","mint",6,height=1,round_us=1);self.assertEqual(6,r["locked_after"])
    f(a,"maker","req-2","transfer",4,height=2,round_us=2,recipient="user")
    c=f(a,"user","req-3","redeem",4,height=3,round_us=3);self.assertEqual(2,c["locked_after"]);self.assertEqual(4,self.vault.balance(a,"user")["backing_atoms"])
    self.assertEqual(c,f(a,"user","req-3","redeem",4,height=3,round_us=3))
    with self.assertRaises(FunError):f(a,"user","req-3","redeem",3,height=3,round_us=3)
 def test_collateral_haircut(self):
    a=self.setup_asset("collateral_tracker");self.vault.seed_fixture_collateral(a,"maker",1500)
    f=self.vault.settle;r=f(a,"maker","m","mint",10,height=1,round_us=1)
    self.assertEqual(1500,r["locked_after"]);self.v["XAU/g"]=200
    r=f(a,"maker","r","redeem",5,height=2,round_us=2);self.assertEqual(750,r["backing_atoms"])
    self.assertEqual(750,f(a,"maker","r2","redeem",5,height=2,round_us=2)["backing_atoms"])
 def test_rejected_atomic(self):
    a=self.setup_asset("collateral_tracker");self.vault.seed_fixture_collateral(a,"maker",99)
    with self.assertRaises(FunError):self.vault.settle(a,"maker","m","mint",1,height=1,round_us=1)
    self.assertEqual(0,self.b.asset(a)["supply"]);self.assertEqual(99,self.vault.balance(a,"maker")["backing_atoms"])
 def test_failed_activation_rolls_back(self):
    m=sample_manifest(self.r["hash"]);self.b.read_round=None
    with self.assertRaises(FunError):self.b.launch_verified(m,1,1)
    self.assertEqual([],self.b.assets())
 def test_native_commitment_only(self):
    m=sample_manifest(self.r["hash"]);m["kind"]="derived_chain";m["mining"]={"algorithm":"sha256d","subsidy_units":0,"fee_asset":"GOLDR"}
    a=self.b.launch_verified(m,1,1);p=self.b.native_anchor_plan(a["id"])
    self.assertEqual("unsigned_plan_only",p["state"]);self.assertTrue(p["host_op_return_script_hex"].startswith("6a2446554e31"));self.assertFalse(a["independent_chain_running"])

if __name__=="__main__":unittest.main()
