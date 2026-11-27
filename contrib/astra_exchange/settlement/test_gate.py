import hashlib, tempfile, unittest
from dataclasses import replace
from pathlib import Path
from .gate import *
from .gate import script
K1='0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'
K2='02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5'
H='33'*32
class GateTests(unittest.TestCase):
    def setUp(self):
        self.a=Leg('AX','11'*32,1,100,K1,K2,1796000000)
        self.b=Leg('BX','22'*32,1,200,K2,K1,1796010000)
        self.t=Terms('1:1','AX/BX','alice','bob',H,self.a,self.b)
        self.tmp=tempfile.TemporaryDirectory();self.g=Gate(Path(self.tmp.name)/'s.db')
    def tearDown(self):self.g.close();self.tmp.cleanup()
    def test_agreement(self):
        with self.assertRaisesRegex(Reject,'key not registered'): self.g.bind(self.t)
        self.g.authorize_key('alice',K1);self.g.authorize_key('bob',K2)
        self.g.bind(self.t);self.g.bind(self.t)
        with self.assertRaisesRegex(Reject,'hashlock reused'): self.g.bind(replace(self.t,trade_id='2:1'))
        with self.assertRaisesRegex(Reject,'outpoint already assigned'):self.g.bind(replace(self.t,trade_id='2:1',hashlock='44'*32))
        with self.assertRaisesRegex(Reject,'key conflict'):self.g.authorize_key('alice',K2)
    def test_timelock_and_owner(self):
        with self.assertRaises(Reject):replace(self.t,base=replace(self.a,expiry=self.b.expiry)).check()
        with self.assertRaises(Reject):replace(self.t,base=replace(self.a,pay=K2)).check()
    def test_checked_v8_hint_not_proof(self):
        w=script(H,K1,K2,self.a.expiry); expected='0020'+hashlib.sha256(w).hexdigest()
        record={'chain':'regtest','bestblockhash':'99'*32,'mediantime':1780000000}
        v={'n':1,'scriptPubKey':{'hex':expected},'value':'0.00000100'}
        def rpc(m,*_):
            return {'getblockchaininfo':record,'getrawtransaction':{'txid':self.a.txid,'blockhash':'88'*32,'vout':[v]},'getblockheader':{'confirmations':4,'height':10},'getblockhash':'88'*32,'gettxout':v}[m]
        good={'checked':True,'verified':True,'confs':3,'observed_sats':100,'txid':self.a.txid}
        for bad in [{},{**good,'observed_sats':99},{**good,'checked':False},{**good,'txid':'ff'*32}]:
            with self.assertRaisesRegex(Reject,'v8 funding precheck inconclusive'): evidence(rpc,self.a,H,precheck=lambda *_:bad)
        self.assertEqual(evidence(rpc,self.a,H,precheck=lambda *_:good)['state'],'locked')
        v['scriptPubKey']['hex']='00'
        with self.assertRaisesRegex(Reject,'lock script'):evidence(rpc,self.a,H,precheck=lambda *_:good)
