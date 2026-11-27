"""Backstop relay/projection mechanics without a Bitcoin Core dependency."""
import os
import tempfile
import unittest
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aiohttp import ClientSession
from aiohttp.test_utils import TestServer
from . import Config,pack,public_key,sign_order,wire
from .intent_cli import keygen,load_key
from .intent_relay import PREFIX,Relay,RelayError,app_for,intent_id

class Branch:
    """Only for regression tests. Real acceptance exercises Bitcoin Core independently."""
    genesis="11"*32
    anchor="22"*32
    activation=10
    height=activation
    def __init__(self):
        self.history=[]
        self.called=[]
    def rpc(self,method,*a):
        self.called.append(method)
        if method=="getblockchaininfo":return {"chain":"regtest","blocks":self.height,"bestblockhash":self.best}
        if method=="getbestblockhash":return self.best
        if method=="getblockhash":
            if a[0]==0:return self.genesis
            if a[0]==self.activation:return self.anchor
            return self.history[a[0]-self.activation-1]["hash"]
        if method=="getblock":return next(b for b in self.history if b["hash"]==a[0])
        raise AssertionError("unexpected capability")
    @property
    def best(self):return self.history[-1]["hash"] if self.history else self.anchor
    def add(self,proposal=None):
        parent=self.best
        tx=[{"vout":[]}]
        def record(data):
            return {"vout":[{"scriptPubKey":{"hex":(b'\x6a\x4d'+len(data).to_bytes(2,"little")+data).hex()}}]}
        if proposal is not None:tx.extend(record(x) for x in pack(proposal,parent))
        self.height+=1
        self.history.append({"height":self.height,"hash":format(self.height,"064x"),"previousblockhash":parent,"tx":tx})
    def pop(self):
        self.height-=1
        return self.history.pop()["hash"]

class IntentRelayTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.branch=Branch()
        self.keys={a:Ed25519PrivateKey.generate() for a in ("maker","taker")}
        self.cfg=Config(network="regtest:relay-fixture",native_genesis=self.branch.genesis,anchor=self.branch.anchor,
                        activation_height=self.branch.activation,keyring={a:public_key(k) for a,k in self.keys.items()},
                        instruments=[{"symbol":"X/BTC","base":"X","quote":"BTC"}],
                        balances=[{"account":"maker","asset":"X","amount":9},{"account":"taker","asset":"BTC","amount":999}])
        self.r=Relay(self.cfg,self.branch.rpc)
    async def asyncTearDown(self):self.r.close()
    def order(self,account="maker",nonce=1,expires=15,**over):
        side="sell" if account=="maker" else "buy"
        cmd={"op":"place","symbol":"X/BTC","client_order_id":"p"+account,"side":side,"price":100,"qty":3,**over}
        return sign_order(self.cfg,self.keys[account],account,nonce,expires,cmd)
    async def test_http_verification_boundaries_and_opacity(self):
        order=self.order()
        good=wire(order)
        async with TestServer(app_for(self.r)) as s,ClientSession(trust_env=False) as h:
            url=lambda p:s.make_url(PREFIX+p)
            async def submit(raw,heads=None):
                async with h.post(url("intents"),data=raw,headers={"Content-Type":"application/json",**(heads or {})}) as r:
                    return r.status
            pairs=[(good,202),(wire({**order,"sig":"00"*64}),401),(wire({**order,"unknown":"seed"}),400),
                   (wire({**self.order(qty=1)}),409),(b'{"a":1,"a":1}',400),(b"0"*4097,413)]
            for raw,status in pairs:self.assertEqual(await submit(raw),status)
            self.assertEqual(await submit(good,{"Origin":"http://malicious.invalid"}),403)
            async with h.get(url("intents/"+"a"*64)) as r:self.assertEqual(r.status,404)
            async with h.get(url("account")) as r:self.assertEqual(r.status,404)
            async with h.get(url("book?symbol=X/BTC")) as r:self.assertEqual((await r.json())["asks"],[])
            with self.assertRaisesRegex(ValueError,"no such read capability"):self.r.rpc("generateblock",None)
    async def test_projection_restart_and_stale_nonce(self):
        order=self.order()
        receipt=self.r.submit(wire(order))
        self.assertEqual(receipt["status"],"provisional")
        other=self.order(qty=4)
        # Other proposer uses the same valid account nonce, outside this relay.
        self.branch.add(self.r.feed.validator.propose([other]))
        stale=self.r.status(receipt["intent_id"])
        self.assertEqual(stale["status"],"stale")
        successor=Relay(self.cfg,self.branch.rpc)
        try:
            self.assertEqual(successor.status(intent_id(other))["order"]["remaining"],4)
            with self.assertRaisesRegex(RelayError,"unknown_intent"):successor.status(receipt["intent_id"])
        finally:successor.close()
    async def test_unseen_error_never_returns_stale_canonical(self):
        order=self.order()
        self.r.submit(wire(order))
        _,p=self.r.candidate()
        self.branch.add({**p,"state_root":"aa"*32})
        with self.assertRaisesRegex(RelayError,"native_projection_unavailable"):
            self.r.status(intent_id(order))
        self.branch.pop()
        self.assertEqual(self.r.status(intent_id(order))["status"],"provisional")
    async def test_pending_expiry_and_no_advance_before_inclusion(self):
        order=self.order(expires=11)
        item=self.r.submit(wire(order))
        self.assertEqual(self.r.book("X/BTC")["asks"],[])
        self.branch.add()
        self.assertEqual(self.r.status(item["intent_id"])["status"],"expired")
        with self.assertRaisesRegex(RelayError,"no_provisional_intents"):self.r.candidate()
    async def test_key_file_is_nonoverwrite_and_permission_checked(self):
        with tempfile.TemporaryDirectory() as f:
            p=Path(f)/"test.seed"
            self.assertEqual(keygen(p)["public_key"],public_key(load_key(p)))
            with self.assertRaises(FileExistsError):keygen(p)
            if os.name=="posix":
                p.chmod(0o644)
                with self.assertRaisesRegex(ValueError,"private regular file"):load_key(p)
