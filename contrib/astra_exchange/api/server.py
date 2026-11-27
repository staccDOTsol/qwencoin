"""Optional HTTP/WebSocket adapter. Intentionally no non-loopback serving option."""
import asyncio, contextlib, re
from urllib.parse import urlsplit
from aiohttp import web, WSMsgType
from .gateway import Gateway, ApiError, MAX_BODY, BASE

HOST=re.compile(r"(?:127\.0\.0\.1|localhost|\[::1\])(?::[0-9]{1,5})?\Z",re.I)
def fail(status,code):return web.json_response({"error":{"code":code,"message":code.replace("_"," ")}},status=status,headers={"Cache-Control":"no-store"})

def app_for(g:Gateway,*,interval=.1,max_sockets=30):
    sockets=set()
    version=0
    changed=asyncio.Condition()
    async def notify():
        nonlocal version
        async with changed:
            version+=1;changed.notify_all()
    async def sleep_until_change(seen):
        async with changed:
            if seen!=version:return
            try:await asyncio.wait_for(changed.wait_for(lambda:version!=seen),timeout=interval)
            except TimeoutError:pass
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
        if status in (200,422,404) and req.method=="POST":await notify()
        return web.json_response(payload,status=status,headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff"})
    async def stream(req):
        if len(sockets)>=max_sockets:return fail(429,"connection_limit")
        try:
            channel,q=g.split(req.raw_path)
            risk=None
            if channel.startswith("ws/derivatives/"):risk,q=g.risk_query(q)
            page_fn=(g.rejects_page if channel=="ws/private/rejects" else risk.page if risk else g.page)
            after,limit=g.bounds(q)
            if req.can_read_body:return fail(400,"unexpected_body")
            k=(g.authenticate("GET",req.raw_path,req.headers,b"","read") if (channel.endswith("/private") or channel=="ws/private/rejects") else None)
            acct=k.account if k else None
            seen=version
            first=await asyncio.to_thread(page_fn,acct,after,limit)
        except ApiError as e:return fail(e.status,e.code)
        ws=web.WebSocketResponse(heartbeat=10.0,max_msg_size=4096,compress=False)
        await ws.prepare(req);sockets.add(ws)
        async def receive_control():
            # One immutable subscription per socket; clients reconnect for another stream.
            async for msg in ws:
                if msg.type in (WSMsgType.TEXT,WSMsgType.BINARY):
                    await ws.close(code=1003,message=b"read-only stream");break
        t=asyncio.create_task(receive_control())
        try:
            page=first; initial=True
            while not ws.closed and not t.done():
                if initial or page["events"]:
                    await asyncio.wait_for(ws.send_json({"type":"events","channel":"rejects" if channel=="ws/private/rejects" else "private" if k else "public",**page}),5)
                    after=page["next_cursor"];initial=False
                if not page["more"]: await sleep_until_change(seen)
                if ws.closed or t.done():break
                seen=version
                page=await asyncio.to_thread(page_fn,acct,after,limit)
        except (TimeoutError,ConnectionError): pass
        finally:
            t.cancel()
            with contextlib.suppress(asyncio.CancelledError,ConnectionError): await t
            sockets.discard(ws);await ws.close()
        return ws
    async def timers(_):
        # Expire missed deadlines before accepting connections after a crash.
        await asyncio.to_thread(g.tick)
        async def pump():
            while True:
                await asyncio.sleep(interval)
                if await asyncio.to_thread(g.tick):await notify()
        task=asyncio.create_task(pump())
        try:yield
        finally:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError): await task
    async def stop_ws(_):
        await asyncio.gather(*(s.close(code=1001,message=b"local server stopping") for s in list(sockets)))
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
