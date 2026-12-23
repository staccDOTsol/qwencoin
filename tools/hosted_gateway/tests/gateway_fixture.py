"""Loopback gateway with a text-only WebSocket worker for offline UI tests.

Run from the checkout root with
env -i PATH="$PATH" python3 -B -m tools.hosted_gateway.tests.gateway_fixture

The first line on stdout is the ephemeral origin. SIGTERM or Ctrl-C shuts it down.
"""
from __future__ import annotations

import os
import secrets
import signal
import sys
import tempfile
import threading
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path


@contextmanager
def gateway():
    from tools.hosted_gateway.server import create_hosted_gateway

    with ExitStack() as stack:
        folder = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        token = secrets.token_urlsafe(24)
        srv, app = create_hosted_gateway(
            host="127.0.0.1", port=0, db_path=folder / "gateway.db",
            worker_token=token, worker_pubkeys=set(), community_workers_enabled=False,
            start_peer_prober=False, base_pow_bits=8, hedge_ttft_ms=0,
        )
        stack.callback(app.close)
        stack.callback(srv.server_close)
        port = srv.server_address[1]
        app.public_base_url = app.receipts.public_base_url = f"http://127.0.0.1:{port}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        stack.callback(srv.shutdown)
        yield app, port, token


@contextmanager
def worker(app, port, token, name, pieces, *, metadata=None):
    from tools.hosted_gateway.worker_pool import OutboundWorkerClient

    def infer(_job):
        for piece in pieces:
            yield {"type": "delta", "content": piece}
        yield {"type": "done", "finish_reason": "stop", "usage": {"completion_tokens": len(pieces)}}

    client = OutboundWorkerClient(
        f"ws://127.0.0.1:{port}/v1/workers/connect",
        worker_id=name, models=[app.default_model_id], infer_fn=infer,
        auth_token=token, metadata=metadata, max_concurrent=2,
    )
    thread = threading.Thread(target=client.run_once, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5
        while client.last_registered is None and time.monotonic() < deadline:
            time.sleep(0.01)
        if client.last_registered is None:
            raise RuntimeError("Local worker registration failed")
        yield app.pool._workers[name]
    finally:
        client.stop()
        thread.join(timeout=2)


def _local_only(event, args):
    if event in ("socket.connect", "socket.bind", "socket.getaddrinfo"):
        host = args[0] if event == "socket.getaddrinfo" else args[1][0]
        if host != "127.0.0.1":
            raise RuntimeError("Only IPv4 loopback is allowed in this fixture")
    if event in ("subprocess.Popen", "os.system", "os.posix_spawn"):
        raise RuntimeError("No subprocesses in this fixture")


def main():
    os.environ.clear()
    sys.addaudithook(_local_only)
    stopped = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stopped.set())
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())
    with tempfile.TemporaryDirectory() as home:
        os.environ["HOME"] = home
        with gateway() as (app, port, token):
            with worker(app, port, token, "fixture-mac", ("Pong ", "from local fixture.")):
                print(app.public_base_url, flush=True)
                stopped.wait()


if __name__ == "__main__":
    main()
