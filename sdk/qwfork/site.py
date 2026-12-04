"""The hashfun site of a public node (aichat.fyi/fun by default): it runs every fork's node, so a fork can be
created, listed and read without one of your own. What it answers is data written by whoever runs it and
whoever made each coin: qwfork.fork.verify checks it against the rules and the chains before trusting any of it."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request

from . import SITE


class SiteRefused(RuntimeError):
    pass


def base() -> str:
    return (os.environ.get("QWFORK_SITE") or SITE).rstrip("/") + "/fun"


def _req(path: str, body=None, timeout: float = 60.0):
    url = base() + path
    hdrs = {"User-Agent": "qwfork/0.1", "Accept": "application/json"}
    data = None
    if body is not None:
        data, hdrs["Content-Type"] = json.dumps(body).encode(), "application/json"
    try:
        with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=hdrs), timeout=timeout) as r:
            return json.loads(r.read(4_000_001)[:4_000_000])
    except urllib.error.HTTPError as e:
        try:
            said = json.loads(e.read(4000)).get("error", "")
        except ValueError:
            said = ""
        raise SiteRefused(f"{url}: {said or 'HTTP ' + str(e.code)}") from None


def config() -> dict:
    """Which Bitcoin and Qwencoin the site follows, whether it creates launches, and every launch it runs
    (ticker -> hrp, name, id)."""
    return _req("/api/config")


def terms(qwen_total: int = 0, target_spacing: int = 5) -> dict:
    q = f"?qwen_total={int(qwen_total)}&target_spacing={int(target_spacing)}" if qwen_total else ""
    return _req("/api/launch/terms" + q)


def board() -> list:
    return _req("/api/board")


def coin(ticker: str) -> dict:
    return _req(f"/api/coin/{ticker.upper()}")


def descriptor(ticker: str) -> dict:
    d = coin(ticker).get("descriptor")
    if not isinstance(d, dict):
        raise SiteRefused(f"the site gave no launch file for {ticker.upper()}")
    return d


def launch(body: dict) -> dict:
    """POST /api/launch: the site takes its own anchors (from its Bitcoin and Qwencoin), grinds the genesis,
    registers the launch and starts its node. Returns {ticker, id, meta, qwen_confs, settle_deadline}."""
    return _req("/api/launch", body, timeout=600)
