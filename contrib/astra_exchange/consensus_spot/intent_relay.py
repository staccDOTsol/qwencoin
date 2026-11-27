"""Bounded, non-custodial staging for a single offline/regtest native consensus projection."""
from __future__ import annotations
from collections import OrderedDict
from dataclasses import dataclass
import re
import threading

from aiohttp import web
from .carrier import NativeFeed, unpack_json
from .state import BlockError, BODY_MAX, HASH, digest, hex_re, wire

PREFIX="/v1/spot/"
LOCAL_HOST=re.compile(r"127\.0\.0\.1(?::[0-9]{1,5})?\Z")
MAX_TRACKED=128
MAX_STAGE=32
MAX_SPAN=128

def intent_id(order):return digest(b"QWEN/SPOT/RELAY-ID/V1",wire(order))

class RelayError(ValueError):
    def __init__(self,status,code):
        self.status,self.code=status,code
        super().__init__(code)

@dataclass
class _Staged:
    envelope:bytes
    state:str="provisional"
    prior_hash:str|None=None

class _ReadOnlyRPC:
    """Capability membrane: gateway code cannot invoke wallet, send, mine or invalidate."""
    ALLOWED={"getblockchaininfo":0,"getblockhash":1,"getblock":2,"getbestblockhash":0}
    def __init__(self,rpc):self.__rpc=rpc
    def __call__(self,method,*args):
        if self.ALLOWED.get(method)!=len(args):raise ValueError("no such read capability")
        return self.__rpc(method,*args)

class Relay:
    """HTTP relayer and tip-indexed projection, never a matcher, producer or settlement authority.

    Its bounded queue is deliberately in-memory and may be lost on restart.
    Canonically observed IDs are rebuilt from the native blocks, not this queue.
    """
    def __init__(self,config,rpc):
        self.rpc=_ReadOnlyRPC(rpc)
        self.feed=NativeFeed(config,self.rpc)
        self.config=config
        self.stage=OrderedDict()
        self.active={}
        self.cut=None
        self.lock=threading.RLock()
    def close(self):
        with self.lock:self.feed.close()
    def _refresh(self):
        info=self.rpc("getblockchaininfo")
        if info["blocks"]-self.config.activation_height>MAX_SPAN:
            raise RelayError(503,"regtest_projection_history_limit")
        try:
            update=self.feed.sync()
        except (BlockError,RuntimeError,TimeoutError) as e:
            # No authoritative-looking cached output when the active native branch
            # cannot validate or the local node is unavailable.
            raise RelayError(503,"native_projection_unavailable") from e
        self.cut={"native_hash":update["native_tip"],**update["tip"]}
        active={}
        for applied,block in zip(self.feed.native,self.feed.validator.blocks(),strict=True):
            for i,(entry,outcome) in enumerate(zip(block["orders"],applied["outcomes"],strict=True)):
                ident=intent_id(entry)
                # Only the exact signed intent and a scoped order may be looked
                # up. Never return whole-account state or private ledger events.
                active[ident]=(entry,outcome,applied,i)
        self.active=active
        for ident,st in self.stage.items():
            if ident in active:
                st.state="canonical"
                st.prior_hash=active[ident][2]["native_hash"]
            elif st.state=="canonical":
                # An orphan does not return to the relay's proposal queue.
                st.state="reorged"
            elif st.state=="provisional":
                try:self.feed.validator.preflight(unpack_json(st.envelope))
                except BlockError as exc:st.state="expired" if exc.code=="expired_order" else "stale"
    def _cut(self):
        return {**self.cut,"native_enforcement":False,"external_orders":False}
    def tip(self):
        with self.lock:
            self._refresh();return self._cut()
    def public_config(self):
        with self.lock:
            self._refresh()
            d=self.config.descriptor
            return {"schema":"consensus-spot-intent/v1","domain":self.config.domain,"tip":self._cut(),
                    "network":d["network"],"instruments":d["instruments"],"public_keys":d["keyring"],
                    "stage_persistence":"memory_only","settlement":"disabled"}
    def book(self,symbol):
        with self.lock:
            self._refresh()
            try:b=self.feed.validator.book(symbol)
            except ValueError as ex:raise RelayError(404,"unknown_symbol") from ex
            return {**b,"tip":self._cut(),"provisional_included":False}
    def _status(self,ident):
        base={"intent_id":ident,"tip":self._cut(),"exchange_final":False,
              "native_rule_activated":False,"fills":[],"settled":False}
        if ident in self.active:
            obj,out,block,index=self.active[ident]
            cmd=obj["command"]
            fits=[{**r,"settlement":"pending"} for r in out.get("events",[]) if r.get("type")=="trade"]
            own=[{k:o[k] for k in ("symbol","side","price","remaining","filled","status")}
                 for o in self.feed.validator.account(obj["account"])["orders"]
                 if o["oid"]==cmd.get("client_order_id") and o["symbol"]==cmd.get("symbol")]
            return {**base,"status":"canonical","included":True,"native_block":block["native_hash"],
                    "native_height":block["height"],"position":list(block["carrier_positions"][index]),
                    "confirmations":self.cut["height"]-block["height"]+1,
                    "result":out["status"],"code":out.get("code"),"fills":fits,"order":own[0] if own else None}
        st=self.stage.get(ident)
        if st is None:raise RelayError(404,"unknown_intent")
        return {**base,"status":st.state,"included":False,"orphaned_block":st.prior_hash,
                "resubmission_required":st.state=="reorged"}
    def status(self,ident):
        if not hex_re(ident,HASH):raise RelayError(400,"invalid_intent_id")
        with self.lock:
            self._refresh();return self._status(ident)
    def _make_room(self):
        if len(self.stage)<MAX_TRACKED:return
        for ident,value in self.stage.items():
            if value.state!="provisional":
                del self.stage[ident];return
        raise RelayError(429,"intent_tracking_full")
    def submit(self,raw):
        if type(raw) is not bytes or len(raw)>BODY_MAX:raise RelayError(413,"intent_too_large")
        try:obj=unpack_json(raw)
        except BlockError as ex:raise RelayError(400,ex.code) from None
        ident=intent_id(obj)
        with self.lock:
            self._refresh()
            if ident in self.stage or ident in self.active:return self._status(ident)
            try:self.feed.validator.preflight(obj)
            except BlockError as ex:
                code=ex.code
                raise RelayError(401 if code in {"invalid_signature","unknown_signer"} else 409 if code in {"nonce_not_next","expired_order","wrong_domain"} else 400,code) from None
            # Keep at most one alternative signed intent per account and next nonce.
            eligible=[unpack_json(st.envelope) for st in self.stage.values() if st.state=="provisional"]
            if any(x["account"]==obj["account"] and x["nonce"]==obj["nonce"] for x in eligible):
                raise RelayError(409,"nonce_already_staged")
            if len(eligible)>=MAX_STAGE:raise RelayError(429,"intents_staged_full")
            self._make_room()
            self.stage[ident]=_Staged(raw)
            return self._status(ident)
    def candidate(self):
        """Local terminal operator method. Not reachable by HTTP, bus or contract."""
        with self.lock:
            self._refresh()
            queue=[unpack_json(st.envelope) for st in self.stage.values() if st.state=="provisional"]
            if not queue:raise RelayError(409,"no_provisional_intents")
            # FIFO is a fixture proposer policy, not protocol order fairness.
            return self.cut["native_hash"],self.feed.validator.propose(queue)

def app_for(relay):
    import asyncio
    @web.middleware
    async def boundary(req,handler):
        host=req.headers.get("Host","")
        if not LOCAL_HOST.fullmatch(host) or any(len(req.headers.getall(k,[]))>1 for k in ("Host","Origin")):
            raise web.HTTPForbidden()
        if req.headers.get("Origin","http://"+host)!="http://"+host:
            raise web.HTTPForbidden()
        if len(req.raw_path)>512:raise web.HTTPRequestURITooLong()
        return await handler(req)
    app=web.Application(client_max_size=BODY_MAX+1,middlewares=[boundary])
    # Reject bursts rather than enqueue unbounded native RPC jobs. One coherent
    # state session at a time; clients should retry 429 with backoff.
    queue=asyncio.Semaphore(8)
    async def call(fn,*args):
        if queue.locked():return web.json_response({"error":"busy"},status=429,headers={"Retry-After":"1"})
        async with queue:
            try:
                out=await asyncio.to_thread(fn,*args)
                status=202 if fn==relay.submit and out["status"]=="provisional" else 200
                return web.json_response(out,status=status,headers={"Cache-Control":"no-store"})
            except RelayError as ex:
                return web.json_response({"error":ex.code},status=ex.status,headers={"Cache-Control":"no-store"})
            except (RuntimeError,TimeoutError,BlockError):
                return web.json_response({"error":"native_projection_unavailable"},status=503,headers={"Cache-Control":"no-store"})
    async def read_config(req):
        if req.query:raise web.HTTPBadRequest()
        return await call(relay.public_config)
    async def read_tip(req):
        if req.query:raise web.HTTPBadRequest()
        return await call(relay.tip)
    async def read_book(req):
        if list(req.query)!=["symbol"]:raise web.HTTPBadRequest()
        return await call(relay.book,req.query["symbol"])
    async def read_intent(req):
        if req.query:raise web.HTTPBadRequest()
        return await call(relay.status,req.match_info["intent"])
    async def submit(req):
        if req.query:raise web.HTTPBadRequest()
        if req.content_type!="application/json":raise web.HTTPUnsupportedMediaType()
        return await call(relay.submit,await req.read())
    app.router.add_get(PREFIX+"config",read_config,allow_head=False)
    app.router.add_get(PREFIX+"tip",read_tip,allow_head=False)
    app.router.add_get(PREFIX+"book",read_book,allow_head=False)
    app.router.add_get(PREFIX+"intents/{intent}",read_intent,allow_head=False)
    app.router.add_post(PREFIX+"intents",submit)
    return app
