"""The hashfun site of a public node (aichat.fyi/fun by default): it runs every fork's node, so a fork can be
created, listed and read without one of your own. What it answers is data written by whoever runs it and
whoever made each coin: qwfork.fork.verify and qwfork.nosync.NoSyncClient verify signatures, hashes, rules,
and anchors before trusting any of it."""
from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Optional

from . import SITE, governance


class SiteRefused(RuntimeError):
    pass


def root() -> str:
    return (os.environ.get("QWFORK_SITE") or SITE).rstrip("/")


def base() -> str:
    return root() + "/fun"


def _req_url(url: str, body=None, timeout: float = 60.0):
    hdrs = {"User-Agent": "qwfork/0.2", "Accept": "application/json"}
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


def _req(path: str, body=None, timeout: float = 60.0):
    return _req_url(base() + path, body=body, timeout=timeout)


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


def superchain() -> dict:
    """Read the site's superchain radar snapshot (/graph/superchain.json). Verify entries locally before acting."""
    return _req_url(root() + "/graph/superchain.json", timeout=30.0)


def relay_status() -> dict:
    """Read the site's keyless relay status (/graph/relay.json)."""
    return _req_url(root() + "/graph/relay.json", timeout=30.0)


def deeplink_target(kind: str, ref: str = "") -> dict:
    """Resolve a stable deeplink (/d/<kind>/<ref>?json) to its current target without following redirects."""
    from . import links

    return _req_url(links.link(kind, ref, base_url=root(), as_json=True), timeout=30.0)


def propose_launch(
    body: dict,
    *,
    gate: Optional[governance.GovernanceGate] = None,
    source: str = "model",
) -> governance.Proposal:
    """Wrap a /fun/api/launch request in a GovernanceGate LAUNCH_FORK proposal. Nothing is sent."""
    g = gate or governance.default_gate()
    g.check_descriptor_safe(body)
    ticker = str(body.get("ticker") or "?").upper()
    name = str(body.get("name") or ticker)
    return g.propose(
        "LAUNCH_FORK",
        body,
        f"Submit fork launch {ticker} ({name}) to {base()}/api/launch",
        target=f"{base()}/api/launch",
        reversible=False,
        source=source,
    )


def launch(body: dict) -> dict:
    """POST /api/launch: the site takes its own anchors (from its Bitcoin and Qwencoin), grinds the genesis,
    registers the launch and starts its node. Returns {ticker, id, meta, qwen_confs, settle_deadline}."""
    return _req("/api/launch", body, timeout=600)


def launch_governed(
    body: dict,
    approval: Optional[governance.HumanApproval],
    *,
    proposal: Optional[governance.Proposal] = None,
    gate: Optional[governance.GovernanceGate] = None,
) -> dict:
    """POST /api/launch ONLY after GovernanceGate validates a digest-bound HumanApproval for this exact body."""
    g = gate or governance.default_gate()
    g.check_descriptor_safe(body)
    expected_prop = propose_launch(body, gate=g)
    prop = proposal if proposal is not None else expected_prop
    if prop.action != "LAUNCH_FORK":
        raise governance.GovernanceViolation(f"launch_governed requires LAUNCH_FORK proposal, got {prop.action!r}")
    if prop.payload != body:
        raise governance.GovernanceViolation("launch body does not match the approved LAUNCH_FORK proposal payload")
    return g.execute(prop, approval, lambda: launch(body))
