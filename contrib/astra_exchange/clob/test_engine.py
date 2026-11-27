import concurrent.futures
import json
import os
import random
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from . import Engine, Reject

class EngineTest(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.path=Path(self.temp.name)/"local.sqlite"
        self.e=Engine(self.path); self.i=0
        self.c("instrument",symbol="G/BTC",base="G",quote="BTC",lot_size=10,tick_size=5,maker_fee_ppm=1000,taker_fee_ppm=2000)
        for a in ("Alice","Bob","Carol"):
            for asset in ("G","BTC"): self.c("credit",account=a,asset=asset,amount=1_000_000)
    def tearDown(self):
        self.assertTrue(self.e.audit()["ok"]); self.assertTrue(self.e.verify_replay())
        self.e.close(); self.temp.cleanup()
    def c(self,op,**kw):
        self.i+=1; return self.e.execute(dict(id=str(self.i),op=op,**kw))
    def order(self,a,oid,side,p,q,**kw):
        return self.c("place",symbol="G/BTC",account=a,client_order_id=oid,side=side,price=p,qty=q,**kw)
    def amend(self,a,oid,**kw):
        return self.c("amend",symbol="G/BTC",account=a,client_order_id=oid,**kw)
    def bal(self,a,asset): return self.e.account(a)["balances"][asset]
    def test_priority_and_lot_fee_reservation_settlement(self):
        ask=self.order("Alice","a1","sell",1000,5)["order"]
        self.order("Carol","a2","sell",1000,5)
        take=self.order("Bob","bid","buy",1050,3)
        self.assertEqual(self.e.book("G/BTC")["asks"],[[1000,7]])
        self.assertEqual(self.e.account("Alice")["orders"][0]["priority"],ask["priority"])
        self.assertEqual(self.bal("Alice","G"),dict(available=999950,reserved=20,pending=0))
        self.assertEqual(self.bal("Bob","BTC"),dict(available=996994,reserved=0,pending=0))
        self.assertEqual(self.bal("Bob","G")["pending"],30)
        self.assertEqual(self.bal("Alice","BTC")["pending"],2997)
        t=next(x for x in take["events"] if x["type"]=="trade")
        self.assertEqual(t["price"],1000)
        self.assertNotIn("Alice",json.dumps(take))
        t=t["trade_id"]
        self.assertEqual(self.e.settlement_claim(t)["buyer_fee"],6)
        self.assertEqual(self.e.settlement_claim(t)["seller_fee"],3)
        self.c("settle",trade_id=t,outcome="settled")
        self.c("settle",trade_id=t,outcome="settled")
        self.assertEqual(self.bal("Bob","G")["available"],1_000_030)
        with self.assertRaisesRegex(Reject,"terminal_settlement_conflict"): self.c("settle",trade_id=t,outcome="refunded")
    def test_refund_price_improvement_and_buy_maker(self):
        self.order("Alice","bid","buy",1000,3)
        r=self.order("Bob","ask","sell",950,3)
        t=next(x for x in r["events"] if x["type"]=="trade")
        self.assertEqual(t["price"],1000); self.assertEqual(self.e.settlement_claim(t["trade_id"])["buyer_fee"],3)
        self.c("settle",trade_id=t["trade_id"],outcome="refunded")
        for a in ["Alice","Bob"]:
            for asset in ("BTC","G"): self.assertEqual(self.bal(a,asset),dict(available=1_000_000,reserved=0,pending=0))
    def test_amend_reduce_preserves_increase_loses(self):
        o=self.order("Alice","a","sell",100,10)["order"]; self.order("Carol","c","sell",100,5)
        r=self.amend("Alice","a",qty=6)["order"]; self.assertEqual(o["priority"],r["priority"])
        self.order("Bob","b1","buy",110,4); self.assertEqual(self.e.account("Alice")["orders"][0]["filled"],4)
        n=self.amend("Alice","a",qty=9)["order"]; self.assertGreater(n["priority"],r["priority"])
        self.order("Bob","b2","buy",105,3); self.assertEqual(self.e.account("Carol")["orders"][0]["filled"],3)
    def test_price_change_amend_executes_and_rejection_rolls_back(self):
        self.order("Alice","a","sell",100,8); self.order("Bob","b","buy",95,3)
        before=self.e.state_hash()
        with self.assertRaisesRegex(Reject,"post_only"): self.amend("Bob","b",price=100,post_only=True)
        self.assertEqual(before,self.e.state_hash())
        done=self.amend("Bob","b",price=105)
        self.assertEqual(done["order"]["status"],"filled"); self.assertEqual(self.e.book("G/BTC")["asks"],[[100,5]])
    def test_tif_and_stp(self):
        self.order("Alice","own","sell",105,5)
        self.order("Carol","first","sell",100,2)
        self.order("Bob","last","sell",110,3)
        before=self.e.state_hash()
        for kwargs,reason in [({"tif":"FOK"},"fok_unfilled"),({"post_only":True},"post_only_would_cross"),
                              ({"post_only":True,"tif":"IOC"},"post_only_requires_gtc")]:
            with self.assertRaisesRegex(Reject,reason): self.order("Alice","tr","buy",110,3,**kwargs)
            self.assertEqual(before,self.e.state_hash())
        o=self.order("Alice","tr","buy",110,6)["order"]
        self.assertEqual((o["status"],o["filled"],o["remaining"]),("canceled",2,4))
        self.assertEqual(self.e.book("G/BTC")["asks"],[[105,5],[110,3]])
        r=self.order("Carol","ioc","buy",105,7,tif="IOC")["order"]
        self.assertEqual((r["filled"],r["remaining"],r["status"]),(5,2,"canceled"))
        o=self.order("Carol","fok","buy",115,3,tif="FOK")["order"];self.assertEqual(o["status"],"filled")
    def test_request_and_client_idempotency(self):
        cmd=dict(op="place",id="abc",account="Alice",symbol="G/BTC",client_order_id="life",price=100,qty=1,side="sell")
        r=self.e.execute(cmd); h=self.e.state_hash()
        self.assertEqual(self.e.execute(cmd),r);self.assertEqual(h,self.e.state_hash())
        with self.assertRaisesRegex(Reject,"idempotency_conflict"): self.e.execute({**cmd,"qty":2})
        self.assertEqual(self.e.execute({**cmd,"id":"abc2","tif":"GTC","post_only":False}),r)
        with self.assertRaisesRegex(Reject,"client_order_id_conflict"): self.e.execute({**cmd,"id":"abc3","qty":2})
        self.assertEqual(len(self.e.account("Alice")["orders"]),1)
    def test_deadman_batches_atomic(self):
        self.order("Alice","a","sell",100,4); self.order("Alice","b","sell",105,3)
        h=self.e.state_hash()
        with self.assertRaisesRegex(Reject,"order_not_open"):
            self.c("batch_cancel",account="Alice",symbol="G/BTC",client_order_ids=["b","missing"])
        self.assertEqual(self.e.state_hash(),h)
        self.c("batch_cancel",account="Alice",symbol="G/BTC",client_order_ids=["b"])
        self.c("deadman",account="Alice",deadline_ms=1000);self.c("tick",now_ms=999);self.assertEqual(self.e.next_deadline_ms(),1000)
        self.c("deadman",account="Alice",deadline_ms=2000);self.c("tick",now_ms=1000);self.assertTrue(self.e.book("G/BTC")["asks"])
        self.c("tick",now_ms=2000);self.assertFalse(self.e.book("G/BTC")["asks"]);self.assertIsNone(self.e.next_deadline_ms())
        with self.assertRaisesRegex(Reject,"clock_regression"): self.c("tick",now_ms=1999)
    def test_validation_rollback(self):
        h=self.e.state_hash()
        for val in (-1,0,True,1.5,2**63):
            with self.assertRaises(Reject): self.order("Alice","ord","sell",100,val)
        with self.assertRaisesRegex(Reject,"insufficient_available"): self.order("Bob","big","buy",1000,5000)
        with self.assertRaisesRegex(Reject,"off_tick"): self.order("Bob","x","buy",101,1)
        with self.assertRaises(Reject): self.order("@fees","x","sell",100,1)
        with self.assertRaises(Reject): self.c("credit",account="Alice",asset="BTC",amount=2**63-1)
        self.assertEqual(h,self.e.state_hash())
    def test_public_private_cursors_and_gap_recovery(self):
        snap=self.e.book("G/BTC")
        self.order("Alice","secret-order","sell",100,2); self.order("Bob","other","buy",105,1)
        public=self.e.events(after=snap["cursor"]); self.assertEqual([x["cursor"] for x in public],list(range(snap["cursor"]+1,self.e.head()+1)))
        self.assertNotIn("Alice",json.dumps(public));self.assertNotIn("secret-order",json.dumps(public))
        self.assertFalse(any("seller" in x or "buyer" in x for x in self.e.account("Bob")["trades"]))
        book={}; 
        for row in public:
            if row["type"]=="level" and row["side"]=="sell":
                if row["qty"]: book[row["price"]]=row["qty"]
                else: book.pop(row["price"],None)
        self.assertEqual(sorted(map(list,book.items())),self.e.book("G/BTC")["asks"])
        self.assertEqual(self.e.instruments()["cursor"],self.e.head())
    def test_multiconnection_cancel_fill_race(self):
        self.order("Alice","ask","sell",100,2)
        barrier=threading.Barrier(2)
        def attempt(c):
            with Engine(self.path) as con:
                barrier.wait()
                try: return con.execute(c)
                except Reject as r: return r.code
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            fs=[pool.submit(attempt,c) for c in [
                dict(op="cancel",id="cancel-race",account="Alice",symbol="G/BTC",client_order_id="ask"),
                dict(op="place",id="buy-race",account="Bob",symbol="G/BTC",client_order_id="b",side="buy",price=100,qty=2,tif="IOC")]]
            results=[f.result() for f in fs]
        status=self.e.account("Alice")["orders"][0]["status"];buy=results[1]["order"]
        self.assertIn((status,buy["status"]),[("filled","filled"),("canceled","canceled")])
        self.assertEqual(self.bal("Alice","G")["reserved"],0)
    def test_two_writers_cannot_oversell(self):
        self.c("credit",account="Tiny",asset="G",amount=10)
        barrier=threading.Barrier(2)
        def run(k):
            with Engine(self.path) as con:
                barrier.wait()
                try: return con.execute(dict(op="place",id=k,account="Tiny",symbol="G/BTC",client_order_id=k,side="sell",price=100,qty=1))["order"]["status"]
                except Reject as e: return e.code
        with concurrent.futures.ThreadPoolExecutor(2) as pool: self.assertCountEqual(list(pool.map(run,["x","y"])),["open","insufficient_available"])
    def test_process_kill_before_commit_then_after_ack(self):
        before=self.e.state_hash()
        script="""import os,sys
from clob import Engine
e=Engine(sys.argv[1]); old=e.q
def crash(s,args=()):
    if s=='COMMIT': os._exit(77)
    return old(s,args)
e.q=crash
e.execute({'op':'place','id':'crash','account':'Alice','symbol':'G/BTC','client_order_id':'c','side':'sell','price':100,'qty':1})
"""
        base=Path(__file__).resolve().parent.parent
        r=subprocess.run([sys.executable,"-c",script,str(self.path)],cwd=base)
        self.assertEqual(r.returncode,77);self.assertEqual(self.e.state_hash(),before)
        cmd=dict(op="place",id="cli",account="Alice",symbol="G/BTC",client_order_id="a",side="sell",price=100,qty=1)
        data=subprocess.check_output([sys.executable,"-m","clob","--db",str(self.path),"exec"],cwd=base,input=(json.dumps(cmd)+"\n").encode())
        self.assertEqual(json.loads(data),self.e.execute(cmd))
        self.e.close();self.e=Engine(self.path);self.assertEqual(self.e.book("G/BTC")["asks"],[[100,1]])
    def test_seeded_independent_book(self):
        rng=random.Random(17); ref=[]; counts=[0,0]
        for n in range(120):
            a=rng.choice(("Alice","Bob","Carol"));side=rng.choice(("sell","buy"));p=rng.randrange(18,23)*5;q=rng.randrange(1,6)
            tif=rng.choice(("GTC","IOC","FOK")); own=[x for x in ref if x[2]!=side and (x[3]<=p if side=="buy" else x[3]>=p)]
            own.sort(key=lambda x: (x[3] if side=="buy" else -x[3],x[0]))
            capacity=0
            for x in own:
                if x[1]==a:break
                capacity+=x[4]
            if tif=="FOK" and capacity<q:
                with self.assertRaisesRegex(Reject,"fok_unfilled"): self.order(a,str(n),side,p,q,tif=tif)
                counts[0]+=1;continue
            result=self.order(a,str(n),side,p,q,tif=tif); rem=q; stp=False;expected=[]
            for x in own:
                if not rem: break
                if x[1]==a:stp=True;break
                take=min(rem,x[4]);rem-=take;x[4]-=take;expected.append((x[3],take))
            ref=[x for x in ref if x[4]]
            if rem and tif=="GTC" and not stp:ref.append([n,a,side,p,rem])
            actual=[(x["price"],x["qty"]) for x in result["events"] if x["type"]=="trade"]
            self.assertEqual(actual,expected); counts[1]+=len(actual)
            bk=self.e.book("G/BTC")
            for d,k in (("buy","bids"),("sell","asks")):
                l={}
                for x in ref:
                    if x[2]==d:l[x[3]]=l.get(x[3],0)+x[4]
                self.assertEqual(bk[k],[list(v) for v in sorted(l.items(),reverse=d=="buy")])
        self.assertTrue(all(counts))

if __name__=="__main__":unittest.main()
