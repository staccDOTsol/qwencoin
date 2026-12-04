"""A fork, from purpose to a running chain, with nothing to sync: plan it, have the site create it, verify it.

plan()    a launch built locally with the pinned hashfun (anchors from public Bitcoin and Qwencoin), and the
          exact request the site takes. Nothing is sent.
launch()  the request sent to the site, which takes its own anchors, grinds the genesis and starts the fork's
          node; then verify() on what it made.
verify()  a launch file (from the site or a path) against every rule hashfund enforces (hashfun's own parser),
          its genesis, its committed metadata, both anchors against public chains, and the live launches it
          must not collide with.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

from . import base, chains, links, site

COIN = 100_000_000


def _summary(d) -> dict:
    return {
        "id": d.id_hex, "ticker": d.ticker, "name": d.name, "hrp": d.hrp, "genesis_hash": d.genesis_hash,
        "chain_id": d.chain_id, "magic": d.magic.hex(), "p2p_port": d.p2p, "rpc_port": d.rpc,
        "curve": {"virtual_tokens": d.virtual_tokens, "graduation_tokens": d.graduation_tokens,
                  "graduation_work": d.graduation_work},
        "legs": {q: {"total": d.leg_total(q), "confs": d.confs(q)} for q in ("btc", "qwen")},
        "tail": {"reward": d.tail_reward, "halving_interval": d.tail_halving_interval},
        "creator_fee_bps": d.creator_fee_bps, "target_spacing": d.target_spacing, "test": d.test,
        "anchors": {q: {"height": d.anchor(q)[0], "block": chains.header_hash(d.anchor(q)[1])} for q in ("btc", "qwen")},
    }


def _meta(purpose: str, website: str = "", x: str = "", telegram: str = "", image: Optional[str] = None):
    M = base.hashfun(lambda *_: None).meta
    kw = {"description": purpose, "website": website or "", "x": x or "", "telegram": telegram or ""}
    m = M.from_image(Path(image).read_bytes(), **kw) if image else M.Meta(**kw)
    m.validate()
    return m


def plan(*, name: str, ticker: str, creator_address: str, purpose: str = "", website: str = "", x: str = "",
         telegram: str = "", image: Optional[str] = None, graduation_hashes: float = 1e22, sats_total: float = 0.7,
         qwen_total: float = 300.0, fee_bps: int = 100, say=print) -> dict:
    """creator_address: a Bitcoin address (bc1...). Its script is the creator's on the fork, on Bitcoin and on
    Qwencoin (Qwencoin uses Bitcoin's address forms). sats_total in BTC, qwen_total in QWEN: what each curve
    owes in all if it sells out."""
    hf = base.hashfun(say)
    D, ser = hf.descriptor, hf.ser
    ticker = ticker.strip().upper()
    try:
        script = ser.address_to_script(creator_address.strip(), "bc", 0, 5)
    except Exception as e:  # noqa: BLE001  (bech32 and base58 decoders raise all sorts)
        raise ValueError(f"creator address {creator_address!r}: not a Bitcoin mainnet address (bc1.., 1.., 3..): {e}") from None
    meta = _meta(purpose, website, x, telegram, image)
    btc_anchor = D.btc_anchor_from_rpc(chains.bitcoin())
    try:
        qwen_anchor = D.qwen_anchor_from_rpc(chains.qwencoin())
    except chains.ChainError as e:
        raise chains.ChainError(f"{e}. The public Qwencoin node is busy or down: try again, or set QWFORK_QWEN_RPC to "
                                "your own qwencoind (http://user:pass@host:port)") from None
    d = D.make(name, ticker, script, int(graduation_hashes), creator_fee_bps=int(fee_bps), btc_anchor=btc_anchor,
               sats_total=int(round(sats_total * COIN)), creator_btc_script=script, qwen_anchor=qwen_anchor,
               qwen_total=int(round(qwen_total * COIN)), creator_qwen_script=script, metadata=meta)
    body = {"name": name, "ticker": ticker, "creator_script": script.hex(), "graduation_hashes": int(graduation_hashes),
            "creator_fee_bps": int(fee_bps), "sats_total": int(round(sats_total * COIN)),
            "creator_btc_address": creator_address.strip(), "qwen_total": int(round(qwen_total * COIN)),
            "creator_qwen_address": creator_address.strip(), **({"metadata": meta.to_json()} if not meta.empty() else {})}
    return {"request": body, "preview": _summary(d),
            "note": "the site takes its own anchors and genesis time when it creates the fork, so the id it gives "
                    "differs from this preview's; everything else is what you set here"}


def launch(say=print, **kw) -> dict:
    p = plan(say=say, **kw)
    cfg = site.config()
    if not cfg.get("allow_launch"):
        raise site.SiteRefused(f"{site.base()} does not create launches")
    t = p["request"]["ticker"]
    if t in (cfg.get("launches") or {}):
        raise site.SiteRefused(f"{t} already runs on {site.base()}")
    made = site.launch(p["request"])
    say(f"qwfork: {site.base()} created {made.get('ticker')} ({made.get('id')}); verifying what it made")
    return {"created": made, "verify": verify(made["ticker"], say=say)}


def verify(source: str, *, check_chains: bool = True, check_site: bool = True, say=print) -> dict:
    hf = base.hashfun(say)
    D, M = hf.descriptor, hf.meta
    checks = []

    def note(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": str(detail)})

    p = Path(source)
    if p.is_file():
        obj, origin = json.loads(p.read_text()), str(p)
    else:
        obj, origin = site.descriptor(source), f"{site.base()}/api/coin/{source.upper()}"
    out = {"source": origin, "pin": dict(zip(("repository", "version", "sha256"), base.pin())), "checks": checks}
    try:
        d = D.parse(obj)
    except D.DescriptorError as e:
        note("rules", False, e)
        out["ok"] = False
        return out
    note("rules", True, f"rule set {d.version}: every bound hashfund applies (the pinned hashfun's own parser)")
    note("genesis", d.genesis_valid(), f"{d.genesis_hash} meets pow_limit_bits {d.pow_limit_bits:08x}")
    note("production", not d.test, "a production launch" if not d.test else "a test launch: its clock can be mocked")
    try:
        m = M.check(d)
        note("metadata", True, "matches the hash the launch id commits to" if m else "none committed")
    except M.MetaError as e:
        note("metadata", False, e)
    if check_chains:
        for quote, q, fn in (("btc", chains.bitcoin, D.check_anchor), ("qwen", chains.qwencoin, D.check_qwen_anchor)):
            if d.quote_regtest(quote):
                note(f"{quote}_anchor", True, "regtest leg: no public chain to check")
                continue
            src = q()
            try:
                fn(d, src)
                note(f"{quote}_anchor", True, f"block {d.anchor(quote)[0]} and its period start match "
                                              f"{', '.join(s.name for s in src.sources)} (all of them)")
            except (D.DescriptorError, chains.ChainError) as e:
                note(f"{quote}_anchor", False, e)
    if check_site:
        try:
            live = site.config().get("launches") or {}
            same = live.get(d.ticker)
            if same and same.get("id") == d.id_hex:
                note("listed", True, f"{d.ticker} runs on {site.base()} with this id")
            elif same:
                note("collision", False, f"{d.ticker} already runs on {site.base()} as another launch ({same.get('id', '')[:16]}..)")
            clash = [t for t, v in live.items() if t != d.ticker and v.get("hrp") == d.hrp]
            note("address prefix", not clash, f"hrp {d.hrp!r}" + (f" is {', '.join(clash)}'s too" if clash else " is its own"))
        except site.SiteRefused as e:
            note("site", False, e)
    out["ok"] = all(c["ok"] for c in checks)
    out["launch"] = _summary(d)
    out["links"] = links.for_fork(d.ticker)
    return out
