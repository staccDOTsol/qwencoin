"""Optional HTTP/WebSocket adapter. Intentionally no non-loopback serving option."""
import asyncio, contextlib, json, re
from aiohttp import web, WSMsgType
from .gateway import Gateway, ApiError, MAX_BODY, BASE

HOST=re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?\Z",re.I)
def fail(status,code):return web.json_response({"error":{"code":code,"message":code.replace("_"," ")}},status=status,headers={"Cache-Control":"no-store"})

class _StreamPage:
    __slots__=("data","frame")
    def __init__(self,data):
        self.data=data
        self.frame=None
    def frame_for(self,channel):
        if self.frame is None:self.frame=json.dumps({"type":"events","channel":channel,**self.data})
        return self.frame

class _StreamPages:
    """Share exact pages among subscribers within one notification generation.

    All mutable broker state is confined to the asyncio loop. A cache key binds
    the channel, risk instrument identity, authenticated account, and exact cursor
    and page limit. Every request still authenticates and every page comes from
    the durable stores; cached pages are discarded rather than patched.
    """
    def __init__(self,capacity):
        self.change=asyncio.Event()
        self.capacity=capacity
        self.pages={}
        self.active=set()
        self.closing=False
    def notify(self):
        prev=self.change
        self.change=asyncio.Event()
        self.pages.clear()
        prev.set()
    def _done(self,fut):
        self.active.discard(fut)
        # Retrieve exceptions even if every watcher closed while the read was in progress.
        if not fut.cancelled():fut.exception()
    async def page(self,fn,channel,risk,account,after,limit,share=True):
        if self.closing:raise ApiError(503,"stream_shutdown")
        seen=self.change
        if not share:
            # One listener cannot reuse a page. Don't allocate a shielded Task
            # or serialize through the broker on this common path.
            return _StreamPage(await asyncio.to_thread(fn,account,after,limit)),seen
        key=(channel,id(risk),account,after,limit)
        fut=self.pages.get(key)
        if fut is None:
            async def read():return _StreamPage(await asyncio.to_thread(fn,account,after,limit))
            fut=asyncio.create_task(read())
            self.active.add(fut)
            fut.add_done_callback(self._done)
            if len(self.pages)>=self.capacity:self.pages.pop(next(iter(self.pages)))
            self.pages[key]=fut
        return await asyncio.shield(fut), seen
    async def close(self):
        if self.active:await asyncio.gather(*self.active,return_exceptions=True)

def app_for(g:Gateway,*,interval=.1,max_sockets=30):
    sockets=set()
    # Share one durable read per equivalent page and notification, not a copy per client.
    pages=_StreamPages(capacity=max_sockets*2)
    @web.middleware
    async def boundary(request,handler):
        host=request.headers.get("Host","");origin=request.headers.get("Origin")
        if not HOST.fullmatch(host) or (origin is not None and origin!="http://"+host):
            return fail(403,"loopback_origin_required")
        if len(request.raw_path)>2048:return fail(414,"target_too_long")
        if any(len(request.headers.getall(k,[]))>1 for k in ["X-Astra-Key","X-Astra-Time","X-Astra-Nonce","X-Astra-Signature","Origin","Host"]):
            return fail(400,"ambiguous_headers")
        return await handler(request)
    app=web.Application(client_max_size=MAX_BODY,middlewares=[boundary])
    async def rest(req):
        if req.method=="POST" and req.content_type!="application/json":return fail(415,"application_json_required")
        raw=await req.read()
        status,payload=await asyncio.to_thread(g.dispatch,req.method,req.raw_path,req.headers,raw)
        if status in (200,422,404) and req.method=="POST":pages.notify()
        return web.json_response(payload,status=status,headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})
    async def stream(req):
        if len(sockets)>=max_sockets:return fail(429,"connection_limit")
        # Reserve the slot before the first await so simultaneous handshakes cannot exceed it.
        ws=web.WebSocketResponse(heartbeat=10.0,max_msg_size=4096,compress=False)
        sockets.add(ws)
        t=None
        try:
            channel,q=g.split(req.raw_path)
            risk=None
            if channel.startswith("ws/derivatives/"):risk,q=g.risk_query(q)
            page_fn=(g.rejects_page if channel=="ws/private/rejects" else risk.page if risk else g.page)
            after,limit=g.bounds(q)
            if req.can_read_body:return fail(400,"unexpected_body")
            k=(g.authenticate("GET",req.raw_path,req.headers,b"","read") if (channel.endswith("/private") or channel=="ws/private/rejects") else None)
            acct=k.account if k else None
            page,seen=await pages.page(page_fn,channel,risk,acct,after,limit,share=len(sockets)>1)
            await ws.prepare(req)
            async def receive_control():
                # One immutable subscription per socket; clients reconnect for another stream.
                async for msg in ws:
                    if msg.type in (WSMsgType.TEXT,WSMsgType.BINARY):
                        await ws.close(code=1003,message=b"read-only stream");break
            t=asyncio.create_task(receive_control())
            initial=True
            stream_kind="rejects" if channel=="ws/private/rejects" else "private" if k else "public"
            while not ws.closed and not t.done():
                if initial or page.data["events"]:
                    async with asyncio.timeout(5):
                        await ws.send_str(page.frame_for(stream_kind))
                    after=page.data["next_cursor"];initial=False
                if not page.data["more"]:await seen.wait()
                if ws.closed or t.done():break
                page,seen=await pages.page(page_fn,channel,risk,acct,after,limit,share=len(sockets)>1)
        except ApiError as e:
            if not ws.prepared:return fail(e.status,e.code)
            await ws.close(code=1011,message=b"resnapshot required")
        except (TimeoutError,ConnectionError):pass
        finally:
            if t:
                t.cancel()
                with contextlib.suppress(asyncio.CancelledError,ConnectionError):await t
            sockets.discard(ws)
            if ws.prepared:await ws.close()
        return ws
    async def timers(_):
        # Expire missed deadlines before accepting connections after a crash.
        await asyncio.to_thread(g.tick)
        async def pump():
            while True:
                await asyncio.sleep(interval)
                if await asyncio.to_thread(g.tick):pages.notify()
        async def fallback():
            # One shared refresh for external writers. Do not wait for a busy or
            # failed dead-man/timer dispatch to refresh otherwise-readable streams.
            while True:
                await asyncio.sleep(interval)
                if sockets:pages.notify()
        tasks=[asyncio.create_task(job()) for job in (pump,fallback)]
        try:yield
        finally:
            for task in tasks:task.cancel()
            await asyncio.gather(*tasks,return_exceptions=True)
    async def stop_ws(_):
        pages.closing=True
        pages.notify()
        await asyncio.gather(*(s.close(code=1001,message=b"local server stopping") for s in list(sockets) if s.prepared))
        await pages.close()
    app.cleanup_ctx.append(timers);app.on_shutdown.append(stop_ws)
    app.router.add_get(BASE+"ws/derivatives/private",stream,allow_head=False)
    app.router.add_get(BASE+"ws/derivatives/public",stream,allow_head=False)
    app.router.add_get(BASE+"ws/private/rejects",stream,allow_head=False)
    app.router.add_get(BASE+"ws/private",stream,allow_head=False)
    app.router.add_get(BASE+"ws/public",stream,allow_head=False)
    app.router.add_route("*","/{rest:.*}",rest)
    return app

def serve(g,port):
    web.run_app(app_for(g),host="127.0.0.1",port=port,access_log=None)
