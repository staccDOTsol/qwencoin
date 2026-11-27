import json,os,pathlib,tempfile,threading,unittest
from urllib.parse import quote
from clob import Engine
from .gateway import Gateway,Key,signature_headers,save_new_key,load_keys,compact,BASE
class GatewayTests(unittest.TestCase):
    def setUp(self):
        self.t=tempfile.TemporaryDirectory();p=pathlib.Path(self.t.name)
        self.db=p/"state.db";self.auth=p/"auth.db";self.ex=Engine(self.db)
        self.now=1_700_000_000_000;self.counter=0
        self.k=Key("k","alice",bytes(range(32)),frozenset(["read","trade"]))
        self.ro=Key("ko","bob",bytes(range(32,64)),frozenset(["read"]))
        self.keys={k.kid:k for k in (self.k,self.ro)}
        self.g=Gateway(self.ex,keys=self.keys,clock=lambda:self.now,auth_db=self.auth)
    def tearDown(self):
        self.g.close();self.ex.close();self.t.cleanup()
    def send(self,method,path,body=None,k=None,**kw):
        target=BASE+path;b=compact(body) if body is not None else b""
        self.counter+=1;h=signature_headers(k,method,target,b,now=self.now,nonce=self.counter,**kw) if k else {}
        return self.g.dispatch(method,target,h,b)
    def seed(self):
        self.ex.execute(dict(op="instrument",id="i",symbol="S/B",base="S",quote="B"))
        self.ex.execute(dict(op="credit",id="c",account="alice",asset="B",amount=4000))
    def post(self,**c):return self.send("POST","command",c,self.k)
    def test_empty(self):
        self.assertEqual(self.send("GET","instruments")[1]["instruments"],[])
        self.assertEqual(self.send("GET","assets"),(200,{"items":[],"configured":False}))
    def test_auth(self):
        self.assertEqual(self.send("GET","account")[0],401)
        self.assertEqual(self.send("GET","account",k=self.ro)[1]["account"],"bob")
        self.assertEqual(self.send("POST","command",{"op":"place"},self.ro)[0],403)
        self.assertEqual(self.post(op="credit",account="alice")[0],403)
        self.assertEqual(self.post(op="cancel_all",id="x",account="bob")[0],403)
        self.assertEqual(self.send("GET","account?account=bob",k=self.k)[0],400)
        base=BASE+"account";h=signature_headers(self.k,"GET",base,b"",now=self.now,nonce=100)
        self.assertEqual(self.g.dispatch("GET",BASE+"private/events",h)[0],401)
        self.assertEqual(self.g.dispatch("GET",base,h)[0],200)
        self.g.close();self.g=Gateway(self.ex,keys=self.keys,clock=lambda:self.now,auth_db=self.auth)
        self.assertEqual(self.g.dispatch("GET",base,h)[0],409)
        h=signature_headers(self.k,"GET",base,b"",now=self.now-30001,nonce=101)
        self.assertEqual(self.g.dispatch("GET",base,h)[0],401)
    def test_strict_limits(self):
        self.assertEqual(self.send("GET","events?limit=500&limit=3")[0],400)
        self.assertEqual(self.send("GET","events?after=9")[0],409)
        self.assertEqual(self.send("GET","events?limit=501")[0],400)
        self.assertEqual(self.send("GET","book?symbol=absent")[0],404)
        raw=b'{"op":"cancel_all","op":"cancel_all","id":"x"}';target=BASE+"command"
        h=signature_headers(self.k,"POST",target,raw,now=self.now,nonce=99)
        self.assertEqual(self.g.dispatch("POST",target,h,raw)[0],400)
        self.assertEqual(self.g.dispatch("POST",target,h,b"a"*65537)[0],413)
    def test_deadman_and_retry(self):
        self.seed();order=dict(op="place",id="p",side="buy",symbol="S/B",qty=5,price=10,client_order_id="o")
        status,r=self.post(**order);self.assertEqual(status,200);self.assertEqual(self.post(**order)[1],r)
        self.assertEqual(self.post(**dict(order,qty=4))[1]["error"]["code"],"idempotency_conflict")
        self.assertEqual(self.post(op="deadman",id="w",deadline_ms=self.now+1000)[0],200)
        self.assertEqual(self.post(op="deadman",id="w2",deadline_ms=self.now+121000)[0],400)
        self.assertEqual(self.send("GET","book?symbol=S%2FB")[1]["bids"],[[10,5]])
        self.now+=1001;self.g.tick()
        self.assertEqual(self.send("GET","book?symbol=S%2FB")[1]["bids"],[])
        self.assertEqual(self.send("GET","account",k=self.k)[1]["balances"]["B"]["available"],4000)
        self.assertTrue(self.ex.verify_replay())
    def test_privacy_and_resume(self):
        self.seed();self.post(op="place",id="private_request",side="buy",symbol="S/B",qty=5,price=10,client_order_id="private_oid")
        page=self.send("GET","events?limit=1")[1];self.assertTrue(page["more"])
        page2=self.send("GET","events?after=%d"%page["next_cursor"])[1]
        self.assertEqual(page2["events"][0]["cursor"],page["next_cursor"]+1)
        pub=json.dumps(page)+json.dumps(page2)
        for x in ("private_oid","alice","balance"):self.assertNotIn(x,pub)
        self.assertFalse(self.send("GET","private/events",k=self.ro)[1]["events"])
        self.assertTrue(self.send("GET","private/events",k=self.k)[1]["events"])
    def test_private_rejection_journal(self):
        self.seed()
        bad=dict(op="place",id="reject-one",side="buy",symbol="S/B",qty=5000,price=100,client_order_id="rej")
        for _ in range(2):self.assertEqual(self.post(**bad)[0],422)
        self.assertEqual(self.send("GET","private/rejects")[0],401)
        rs=self.send("GET","private/rejects",k=self.k)[1]
        self.assertEqual(len(rs["events"]),1);self.assertEqual(rs["events"][0]["code"],"insufficient_available")
        self.assertFalse(self.send("GET","private/rejects",k=self.ro)[1]["events"])
    def test_keys_rate(self):
        p=pathlib.Path(self.t.name)/"keys";first=save_new_key(p,"test-maker")
        self.assertIn(first.kid,load_keys([p]))
        with self.assertRaises(FileExistsError):save_new_key(p,"test-other")
        if os.name=="posix":
            p.chmod(0o644)
            with self.assertRaises(ValueError):load_keys([p])
        self.g.rate=1
        self.assertEqual(self.send("GET","account",k=self.k)[0],200)
        self.assertEqual(self.send("GET","account",k=self.k)[0],429)
if __name__=="__main__":unittest.main()
