"""Shared stream pages preserve authentication, exact cursor order, and external write visibility."""
import asyncio
import json
import tempfile
import threading
import unittest
from contextlib import AsyncExitStack
from pathlib import Path

from aiohttp import ClientSession, WSServerHandshakeError
from aiohttp.test_utils import TestServer
from clob import Engine
from .gateway import BASE, Gateway, Key, compact, signature_headers
from .server import _StreamPages, app_for

class SharedPageTest(unittest.IsolatedAsyncioTestCase):
    async def test_inflight_change_and_waiter_cancel_do_not_mix_versions(self):
        b=_StreamPages(capacity=4)
        allow=threading.Event()
        started=threading.Event()
        account="one"; calls=[]
        def read(a,c,n):
            calls.append((a,c,n))
            if len(calls)==1:
                started.set()
                assert allow.wait(3)
                return "old"
            return "new"
        try:
            old=asyncio.create_task(b.page(read,"public",None,account,0,2))
            self.assertTrue(await asyncio.to_thread(started.wait,2))
            other=asyncio.create_task(b.page(read,"public",None,account,0,2))
            await asyncio.sleep(0)
            old.cancel()
            with self.assertRaises(asyncio.CancelledError):await old
            b.notify()
            new,now=await b.page(read,"public",None,account,0,2)
            allow.set()
            prior,event=await other
            self.assertEqual((prior.data,new.data),("old","new"))
            self.assertTrue(event.is_set());self.assertFalse(now.is_set())
            self.assertEqual(len(calls),2)
        finally:
            allow.set();await b.close()

class FanoutTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.db=Path(self.temp.name)/"reg.db"
        self.e=Engine(self.db)
        self.e.execute(dict(op="instrument",id="init",symbol="G/BTC",base="G",quote="BTC"))
        self.keys={k:Key(k,k,bytes([i])*32,frozenset({"read","trade"})) for i,k in enumerate(("alice","bob"),1)}
        self.e.execute(dict(op="credit",id="a",account="alice",asset="G",amount=99))
        self.e.execute(dict(op="credit",id="b",account="bob",asset="BTC",amount=999))
        self.g=Gateway(self.e,keys=self.keys)
    async def asyncTearDown(self):
        self.assertTrue(self.e.audit()["ok"])
        self.g.close();self.e.close();self.temp.cleanup()
    def url(self,s,path):return s.make_url(BASE+path)
    def cmd(self,user,sid,side):
        return dict(op="place",id=sid,account=user,symbol="G/BTC",client_order_id=sid,side=side,price=100,qty=1)
    async def post(self,h,s,user,cmd):
        raw=compact(cmd)
        auth=signature_headers(self.keys[user],"POST",BASE+"command",raw)
        auth["Content-Type"]="application/json"
        async with h.post(self.url(s,"command"),data=raw,headers=auth) as r:
            self.assertEqual(r.status,200);return await r.json()
    async def receive(self,ws):
        async with asyncio.timeout(2):return await ws.receive_json()
    async def test_fanout_one_durable_read_per_generation_and_no_private_leak(self):
        origin=self.g.page;calls=[];mu=threading.Lock()
        def counted(who,after,limit):
            with mu:calls.append((who,after,limit))
            return origin(who,after,limit)
        self.g.page=counted
        async with TestServer(app_for(self.g,interval=30)) as s, ClientSession(trust_env=False) as h, AsyncExitStack() as stack:
            start=self.e.head()
            subs=[]
            for _ in range(8):
                ws=await stack.enter_async_context(h.ws_connect(self.url(s,f"ws/public?after={start}")))
                self.assertEqual((await self.receive(ws))["events"],[]);subs.append(ws)
            self.assertEqual(calls.count((None,start,100)),2) # sole first listener, then one shared page
            for user in ("alice","bob"):
                route="ws/private?after=1"
                # Private histories intentionally have equal cursor/page size.
                ws=await stack.enter_async_context(h.ws_connect(self.url(s,route),
                    headers=signature_headers(self.keys[user],"GET",BASE+route)))
                self.assertEqual((await self.receive(ws))["events"],[])
                if user=="alice":alice=ws
                else:bob=ws
            await self.post(h,s,"alice",self.cmd("alice","ask","sell"))
            pages=await asyncio.gather(*(self.receive(ws) for ws in subs))
            self.assertTrue(all(p==pages[0] for p in pages))
            self.assertEqual(pages[0]["next_cursor"],start+1)
            self.assertEqual(calls.count((None,start,100)),3) # all 8 post-change reads coalesced
            p=(await self.receive(alice))["events"]
            self.assertTrue(any(x["type"]=="order" and x["oid"]=="ask" for x in p))
            await self.post(h,s,"bob",self.cmd("bob","bid","buy"))
            p=(await self.receive(bob))["events"]
            self.assertTrue(any(x["type"]=="fill" and x["client_order_id"]=="bid" for x in p))
            self.assertNotIn("alice",json.dumps(p));self.assertNotIn("ask",json.dumps(p))
    async def test_separate_sqlite_writer_observed_via_shared_fallback(self):
        async with TestServer(app_for(self.g,interval=.04)) as s, ClientSession(trust_env=False) as h, AsyncExitStack() as stack:
            start=self.e.head(); route=f"ws/public?after={start}&limit=1"
            watchers=[await stack.enter_async_context(h.ws_connect(self.url(s,route))) for _ in range(4)]
            self.assertTrue(all(not p["events"] for p in await asyncio.gather(*(self.receive(w) for w in watchers))))
            def independent():
                with Engine(self.db) as ext:
                    ext.execute(self.cmd("alice","one","sell"))
                    ext.execute(self.cmd("bob","two","buy"))
            await asyncio.to_thread(independent)
            async def collect(w):
                rows=[]
                while len(rows)<3:rows+=(await self.receive(w))["events"]
                return rows
            sequences=await asyncio.gather(*(collect(w) for w in watchers))
            self.assertTrue(all(x==sequences[0] for x in sequences))
            self.assertEqual([z["cursor"] for z in sequences[0]],list(range(start+1,start+4)))
    async def test_socket_slots_reserved_before_read(self):
        async with TestServer(app_for(self.g,max_sockets=2)) as s, ClientSession(trust_env=False) as h, AsyncExitStack() as stack:
            async def try_open():
                try:
                    await stack.enter_async_context(h.ws_connect(self.url(s,"ws/public")))
                    return 101
                except WSServerHandshakeError as err:return err.status
            self.assertCountEqual(await asyncio.gather(*(try_open() for _ in range(6))),[101,101,429,429,429,429])
