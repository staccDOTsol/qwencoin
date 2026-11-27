import json
import unittest
from copy import deepcopy

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey as Key

from . import Config,Validator,BlockError,pack,unpack,public_key,sign_order
from .carrier import ORDER,COMMIT,payload

class ConsensusTest(unittest.TestCase):
    def setUp(self):
        self.keys={"alice":Key.from_private_bytes(bytes([1])*32),"bob":Key.from_private_bytes(bytes([2])*32)}
        self.config=self.setup_at()
        self.v=Validator(self.config);self.addCleanup(self.v.close)
    def setup_at(self,**changes):
        return Config(**{**dict(network="regtest:btc",native_genesis="00"*32,anchor="01"*32,activation_height=10,
          keyring={k:public_key(v) for k,v in self.keys.items()},instruments=[{"symbol":"X/BTC","base":"X","quote":"BTC"}],
          balances=[{"account":"alice","asset":"X","amount":9},{"account":"bob","asset":"BTC","amount":999}]),**changes})
    def order(self,who="alice",nonce=1,expires=15,oid=None,**changes):
        cmd=dict(op="place",symbol="X/BTC",client_order_id=oid or f"o-{who}-{nonce}",side="sell" if who=="alice" else "buy",
               price=100 if who=="alice" else 105,qty=3 if who=="alice" else 2)
        if who=="bob":cmd["tif"]="IOC"
        return sign_order(self.config,self.keys[who],who,nonce,expires,{**cmd,**changes})
    def book(self):return self.v.book("X/BTC")
    def check_no_effect(self,before):
        self.assertEqual(self.book(),before);self.assertEqual(self.v.blocks(),[])
    def test_provisional_cannot_match_two_peers_independent_verifier(self):
        before=self.book()
        a,b=self.order(),self.order("bob")
        self.assertEqual(self.v.preflight(b)["status"],"provisional_only")
        p=self.v.propose([a,b]); self.check_no_effect(before)
        with Validator(self.config) as peer:
            self.assertEqual(self.v.connect(p),peer.connect(deepcopy(p)))
            self.assertEqual(self.book(),peer.book("X/BTC"))
            self.assertEqual(self.book()["asks"],[[100,1]])
            self.assertEqual(self.v.account("bob")["balances"]["X"]["pending"],2)
            self.assertEqual(self.v.account("bob")["balances"]["X"]["available"],0)
    def test_block_canonical_order_changes_match_and_reorg_retries(self):
        sell,buy=self.order(),self.order("bob")
        old=self.v.propose([sell,buy]); new=self.v.propose([buy,sell])
        self.assertNotEqual(old["tx_root"],new["tx_root"])
        self.assertNotEqual(old["state_root"],new["state_root"])
        self.v.connect(old); old_id=self.v.tip()["block_id"]
        back=self.v.disconnect(old_id)
        self.assertEqual(back["tip"]["height"],10); self.assertEqual(len(back["outcomes_removed"]),2)
        self.assertTrue(self.v.events(at_tip=old_id)["resnapshot_required"])
        self.v.connect(new)
        self.assertEqual(self.book()["asks"],[[100,3]])
        self.assertNotIn("X",self.v.account("bob")["balances"])
        self.assertEqual(self.v.blocks(),[new])
    def test_replay_separated_on_network_genesis_checkpoint_and_rules(self):
        a=self.order()
        block=self.v.propose([a]); self.v.connect(block)
        with self.assertRaisesRegex(BlockError,"nonce_not_next"):self.v.propose([a])
        for diff in [dict(network="regtest:other"),dict(native_genesis="21"*32),dict(anchor="12"*32),
                     dict(balances=[{"account":"alice","asset":"X","amount":19}])]:
            with Validator(self.setup_at(**diff)) as fork:
                with self.assertRaisesRegex(BlockError,"wrong_domain"):fork.preflight(a)
                with self.assertRaisesRegex(BlockError,"wrong_domain"):fork.connect(block)
    def test_only_tip_disconnect_and_deterministic_restart(self):
        a=self.v.propose([self.order()]);self.v.connect(a)
        b=self.v.propose([]);r=self.v.connect(b)
        with self.assertRaisesRegex(BlockError,"not_active_tip"):self.v.disconnect(self.v.block_id(a))
        with Validator(self.config) as fresh:
            for q in self.v.blocks():fresh.connect(q)
            self.assertEqual(self.book(),fresh.book("X/BTC"))
            self.assertEqual(fresh.disconnect(r["block_id"]),self.v.disconnect(r["block_id"]))
    def test_tamper_parent_data_root_signature_and_state_root(self):
        before=self.book(); original=self.v.propose([self.order()])
        for field in ("parent","tx_root","state_root"):
            bad={**original,field:"de"*32}
            with self.assertRaises(BlockError):self.v.connect(bad)
            self.check_no_effect(before)
        order=deepcopy(original["orders"][0]); order["command"]["price"]=999
        with self.assertRaisesRegex(BlockError,"invalid_signature"):self.v.propose([order])
        self.check_no_effect(before)
    def test_signed_order_admin_and_other_account_do_not_authorize(self):
        before=self.book()
        for op in ("instrument","credit","tick","settle","deadman"):
            bad=sign_order(self.config,self.keys["alice"],"alice",1,14,{"op":op})
            with self.assertRaisesRegex(BlockError,"forbidden_op"):self.v.propose([bad])
        bad=sign_order(self.config,self.keys["bob"],"alice",1,14,{"op":"cancel_all"})
        with self.assertRaisesRegex(BlockError,"invalid_signature"):self.v.propose([bad])
        for field in ("account","id"):
            bad=self.order(**{field:"spoofed"})
            with self.assertRaisesRegex(BlockError,"invalid_command_envelope"):self.v.propose([bad])
        self.check_no_effect(before)
    def test_valid_authorized_but_failed_deterministically_consumes_nonce(self):
        bad=self.order(qty=999)
        next_=self.order(nonce=2,qty=2)
        block=self.v.propose([bad,next_])
        r=self.v.connect(block)
        self.assertEqual(r["outcomes"][0]["code"],"insufficient_available")
        self.assertEqual(r["outcomes"][1]["status"],"included_executed")
        self.assertEqual(self.book()["asks"],[[100,2]])
        with self.assertRaisesRegex(BlockError,"nonce_not_next"):self.v.preflight(bad)
    def test_client_id_retry_not_a_second_fill(self):
        ask=self.order();take=self.order("bob")
        retry=self.order("bob",nonce=2,oid="o-bob-1")
        applied=self.v.connect(self.v.propose([ask,take,retry]))
        self.assertEqual(applied["outcomes"][2]["status"],"included_duplicate")
        self.assertEqual(applied["outcomes"][2]["events"],[])
        pub=[e for e in self.v.events()["events"] if e["type"]=="trade"]
        self.assertEqual(len(pub),1)
    def test_expiry_and_bounds(self):
        with self.assertRaisesRegex(BlockError,"expired_order"):self.v.propose([self.order(expires=10)])
        with self.assertRaisesRegex(BlockError,"oversize_block"):self.v.propose([self.order()]*129)
        with self.assertRaisesRegex(BlockError,"invalid_wire_object"):self.order(qty=1.5)
        with self.assertRaisesRegex(BlockError,"invalid_order_envelope"):self.v.propose([self.order(client_order_id='x'*5000)])
    def test_carriers_bound_to_native_parent_and_canonical_bytes(self):
        parent=self.config.descriptor["anchor"]
        p=self.v.propose([self.order()])
        fixture=pack(p,parent);self.assertEqual(unpack(fixture,parent),p)
        with self.assertRaisesRegex(BlockError,"wrong_native_parent"):unpack(fixture,"ab"*32)
        with self.assertRaisesRegex(BlockError,"invalid_carrier_order_position"):unpack(fixture[::-1],parent)
        with self.assertRaisesRegex(BlockError,"missing_carrier_commit"):unpack(fixture[:1],parent)
        with self.assertRaisesRegex(BlockError,"invalid_carrier_json"):unpack([ORDER+b'{"a":1,"a":2}']+[fixture[-1]],parent)
        with self.assertRaisesRegex(BlockError,"noncanonical_carrier_json"):unpack([ORDER+b'{"a": 2}']+[fixture[-1]],parent)
        self.assertEqual(payload((b'\x6a\x4d'+len(fixture[0]).to_bytes(2,"little")+fixture[0]).hex()),fixture[0])
        self.assertIsNone(payload("6a4d010002"))

if __name__=="__main__":unittest.main()
