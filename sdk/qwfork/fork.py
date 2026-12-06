"""A fork, from purpose to a running chain and full release kit, with nothing to sync.

plan()               build a hashfun launch preview locally (anchors from public Bitcoin + Qwencoin); nothing sent.
propose_launch()     build a GovernanceGate LAUNCH_FORK Proposal from plan() so a human reviews & approves first.
launch()             send a launch request to the site (optionally enforcing GovernanceGate approval) and verify it.
launch_approved()    execute a human-approved LAUNCH_FORK Proposal and verify the created fork.
verify()             verify a legacy v3 hashfun launch OR a Fork Descriptor v2 (rules, base delta, governance,
                     anchors, interop tier, and live site collisions).
inspect_descriptor() run the full offline Fork SDK v2 pipeline (rules, governance, delta + audit, anchors,
                     HTLC tier, radar entry, 5-family covenant compatibility matrix, deeplinks).
build_kit()          validate, enforce, and generate a verified 4-platform release kit directory.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from . import base, chains, covenants, enforce, generate, governance, interop, links, rules, site

COIN = 100_000_000


def _summary(d) -> dict:
    return {
        "id": d.id_hex,
        "ticker": d.ticker,
        "name": d.name,
        "hrp": d.hrp,
        "genesis_hash": d.genesis_hash,
        "chain_id": d.chain_id,
        "magic": d.magic.hex(),
        "p2p_port": d.p2p,
        "rpc_port": d.rpc,
        "curve": {
            "virtual_tokens": d.virtual_tokens,
            "graduation_tokens": d.graduation_tokens,
            "graduation_work": d.graduation_work,
        },
        "legs": {q: {"total": d.leg_total(q), "confs": d.confs(q)} for q in ("btc", "qwen")},
        "tail": {"reward": d.tail_reward, "halving_interval": d.tail_halving_interval},
        "creator_fee_bps": d.creator_fee_bps,
        "target_spacing": d.target_spacing,
        "test": d.test,
        "anchors": {q: {"height": d.anchor(q)[0], "block": chains.header_hash(d.anchor(q)[1])} for q in ("btc", "qwen")},
    }


def _meta(purpose: str, website: str = "", x: str = "", telegram: str = "", image: Optional[str] = None):
    M = base.hashfun(lambda *_: None).meta
    kw = {"description": purpose, "website": website or "", "x": x or "", "telegram": telegram or ""}
    m = M.from_image(Path(image).read_bytes(), **kw) if image else M.Meta(**kw)
    m.validate()
    return m


def _is_v2_only(obj: dict) -> bool:
    return (
        isinstance(obj, dict)
        and obj.get("sdk_version") == 2
        and "genesis_nonce" not in obj
        and "btc_anchor_header" not in obj
    )


def _is_existing_file(p: Path) -> bool:
    try:
        return p.is_file()
    except (OSError, ValueError):
        return False


def load_descriptor(source: str | Path | dict[str, Any]) -> tuple[dict[str, Any], str]:
    """Load a fork descriptor dict from a dict, a local JSON path, or a live ticker on the site."""
    if isinstance(source, dict):
        return source, "<dict>"
    p = Path(source)
    if _is_existing_file(p):
        return json.loads(p.read_text(encoding="utf-8")), str(p)
    return site.descriptor(str(source)), f"{site.base()}/api/coin/{str(source).upper()}"


def plan(
    *,
    name: str,
    ticker: str,
    creator_address: str,
    purpose: str = "",
    website: str = "",
    x: str = "",
    telegram: str = "",
    image: Optional[str] = None,
    graduation_hashes: float = 1e22,
    sats_total: float = 0.7,
    qwen_total: float = 300.0,
    fee_bps: int = 100,
    say=print,
) -> dict:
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
        raise chains.ChainError(
            f"{e}. The public Qwencoin node is busy or down: try again, or set QWFORK_QWEN_RPC to "
            "your own qwencoind (http://user:pass@host:port)"
        ) from None
    d = D.make(
        name,
        ticker,
        script,
        int(graduation_hashes),
        creator_fee_bps=int(fee_bps),
        btc_anchor=btc_anchor,
        sats_total=int(round(sats_total * COIN)),
        creator_btc_script=script,
        qwen_anchor=qwen_anchor,
        qwen_total=int(round(qwen_total * COIN)),
        creator_qwen_script=script,
        metadata=meta,
    )
    body = {
        "name": name,
        "ticker": ticker,
        "creator_script": script.hex(),
        "graduation_hashes": int(graduation_hashes),
        "creator_fee_bps": int(fee_bps),
        "sats_total": int(round(sats_total * COIN)),
        "creator_btc_address": creator_address.strip(),
        "qwen_total": int(round(qwen_total * COIN)),
        "creator_qwen_address": creator_address.strip(),
        **({"metadata": meta.to_json()} if not meta.empty() else {}),
    }
    return {
        "request": body,
        "preview": _summary(d),
        "note": "the site takes its own anchors and genesis time when it creates the fork, so the id it gives "
        "differs from this preview's; everything else is what you set here",
    }


def propose_launch(
    *,
    gate: Optional[governance.GovernanceGate] = None,
    source: str = "model",
    say=print,
    **kw,
) -> dict:
    """Build a local launch preview and wrap the site request in a GovernanceGate LAUNCH_FORK proposal. Nothing sent."""
    p = plan(say=say, **kw)
    g = gate or governance.default_gate()
    prop = site.propose_launch(p["request"], gate=g, source=source)
    return {"plan": p, "proposal": prop.to_dict(), "proposal_obj": prop}


def launch_approved(
    proposal: governance.Proposal,
    approval: Optional[governance.HumanApproval],
    *,
    gate: Optional[governance.GovernanceGate] = None,
    say=print,
) -> dict:
    """Execute a human-approved LAUNCH_FORK proposal on the site, then verify what the site made."""
    g = gate or governance.default_gate()
    g.require_approval(proposal, approval)
    if proposal.action != "LAUNCH_FORK":
        raise governance.GovernanceViolation(f"launch_approved requires LAUNCH_FORK proposal, got {proposal.action!r}")
    body = proposal.payload
    cfg = site.config()
    if not cfg.get("allow_launch"):
        raise site.SiteRefused(f"{site.base()} does not create launches")
    t = str(body.get("ticker") or "").upper()
    if t in (cfg.get("launches") or {}):
        raise site.SiteRefused(f"{t} already runs on {site.base()}")
    made = site.launch_governed(body, approval, proposal=proposal, gate=g)
    say(f"qwfork: {site.base()} created {made.get('ticker')} ({made.get('id')}); verifying what it made")
    return {"created": made, "verify": verify(made["ticker"], say=say)}


def launch(
    say=print,
    *,
    gate: Optional[governance.GovernanceGate] = None,
    approval: Optional[governance.HumanApproval] = None,
    proposal: Optional[governance.Proposal] = None,
    require_approval: bool = False,
    **kw,
) -> dict:
    """Create a fork on the site and verify it. When require_approval=True (or approval/gate is supplied),
    enforces GovernanceGate human approval before sending any request."""
    p = plan(say=say, **kw)
    g = gate or governance.default_gate()
    g.check_descriptor_safe(p["request"])
    if require_approval or approval is not None or proposal is not None or gate is not None:
        prop = proposal if proposal is not None else site.propose_launch(p["request"], gate=g)
        return launch_approved(prop, approval, gate=g, say=say)
    cfg = site.config()
    if not cfg.get("allow_launch"):
        raise site.SiteRefused(f"{site.base()} does not create launches")
    t = p["request"]["ticker"]
    if t in (cfg.get("launches") or {}):
        raise site.SiteRefused(f"{t} already runs on {site.base()}")
    made = site.launch(p["request"])
    say(f"qwfork: {site.base()} created {made.get('ticker')} ({made.get('id')}); verifying what it made")
    return {"created": made, "verify": verify(made["ticker"], say=say)}


def _verify_v2(obj: dict, origin: str, *, check_chains: bool = True, check_site: bool = True) -> dict:
    checks: list[dict] = []

    def note(name: str, ok: bool, detail: Any = "") -> None:
        checks.append({"check": name, "ok": bool(ok), "detail": str(detail)})

    out: dict[str, Any] = {
        "source": origin,
        "pin": dict(zip(("repository", "version", "sha256"), base.pin())),
        "base": enforce.pinned_base(),
        "checks": checks,
    }

    vr = rules.validate_rules(obj)
    note(
        "rules",
        vr["ok"],
        f"sdk_version 2 descriptor {vr['descriptor_hash'][:16]}.."
        if vr["ok"]
        else "; ".join(vr["errors"]),
    )
    if not vr["ok"]:
        out["ok"] = False
        out["errors"] = vr["errors"]
        return out

    norm = vr["rules"]
    try:
        governance.default_gate().check_descriptor_safe(obj)
        note("governance", True, "mining off by default; no untrusted mining-arm or approval-bypass directives")
    except governance.GovernanceError as e:
        note("governance", False, e)

    try:
        delta = enforce.generate_delta(norm)
        audit = enforce.audit_delta(delta["patch"], norm)
        note("base_delta", bool(delta["ok"] and audit["ok"]), f"delta_hash={delta['delta_hash'][:16]}.. files={delta['files']}")
    except (enforce.EnforcementError, rules.RuleError) as e:
        delta = None
        audit = {"ok": False, "violations": [str(e)]}
        note("base_delta", False, e)

    try:
        bundle = interop.build_anchor_bundle(norm)
        ab_check = interop.verify_anchor_bundle(
            bundle,
            btc_rpc=chains.bitcoin() if check_chains else None,
            qwen_rpc=chains.qwencoin() if check_chains else None,
        )
        note(
            "anchors",
            ab_check["ok"],
            f"btc@{bundle['btc']['height']} ({bundle['btc']['block_hash'][:12]}..), "
            f"qwen@{bundle['qwen']['height']} ({bundle['qwen']['block_hash'][:12]}..)",
        )
    except (interop.InteropError, chains.ChainError, ValueError) as e:
        bundle = None
        note("anchors", False, e)

    tier = interop.classify_htlc_tier(norm)
    radar = interop.build_radar_entry(norm, anchors=bundle, htlc_tier=tier)
    rv = interop.validate_radar_entry(radar)
    note("interop_radar", rv["ok"], f"tier={tier['tier']} radar_tier={tier['radar_tier']}" if rv["ok"] else "; ".join(rv["errors"]))

    if check_site:
        try:
            live = site.config().get("launches") or {}
            ticker = norm["ticker"]
            hrp = norm["hrp"]
            clash = [t for t, v in live.items() if t != ticker and v.get("hrp") == hrp]
            note("address prefix", not clash, f"hrp {hrp!r}" + (f" is {', '.join(clash)}'s too" if clash else " is its own"))
        except site.SiteRefused as e:
            note("site", False, e)

    out["ok"] = all(c["ok"] for c in checks)
    out["descriptor_hash"] = vr["descriptor_hash"]
    out["rules"] = norm
    out["htlc_tier"] = tier
    out["radar"] = radar
    if delta is not None:
        out["delta_hash"] = delta["delta_hash"]
    out["links"] = links.for_fork(norm["ticker"])
    return out


def verify(source: str, *, check_chains: bool = True, check_site: bool = True, say=print) -> dict:
    p = Path(source)
    if _is_existing_file(p):
        obj, origin = json.loads(p.read_text(encoding="utf-8")), str(p)
    else:
        obj, origin = site.descriptor(source), f"{site.base()}/api/coin/{source.upper()}"

    if _is_v2_only(obj):
        return _verify_v2(obj, origin, check_chains=check_chains, check_site=check_site)

    hf = base.hashfun(say)
    D, M = hf.descriptor, hf.meta
    checks = []

    def note(name, ok, detail=""):
        checks.append({"check": name, "ok": bool(ok), "detail": str(detail)})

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
    try:
        governance.default_gate().check_descriptor_safe(obj)
        note("governance", True, "mining off by default; no untrusted mining-arm directives")
    except governance.GovernanceError as e:
        note("governance", False, e)
    vr = rules.validate_rules(obj)
    note("sdk_rules", vr["ok"], f"v2 rules ok (hash {vr['descriptor_hash'][:16]}..)" if vr["ok"] else "; ".join(vr["errors"]))
    if check_chains:
        for quote, q, fn in (("btc", chains.bitcoin, D.check_anchor), ("qwen", chains.qwencoin, D.check_qwen_anchor)):
            if d.quote_regtest(quote):
                note(f"{quote}_anchor", True, "regtest leg: no public chain to check")
                continue
            src = q()
            try:
                fn(d, src)
                note(
                    f"{quote}_anchor",
                    True,
                    f"block {d.anchor(quote)[0]} and its period start match "
                    f"{', '.join(s.name for s in src.sources)} (all of them)",
                )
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
    out["descriptor_hash"] = vr["descriptor_hash"]
    out["htlc_tier"] = interop.classify_htlc_tier(obj)
    out["links"] = links.for_fork(d.ticker)
    return out


def inspect_descriptor(source: str | Path | dict[str, Any], *, height: int = 1) -> dict:
    """Run the complete offline Fork SDK v2 inspection pipeline on a descriptor file or dict."""
    obj, origin = load_descriptor(source)
    gov = governance.default_gate().check_descriptor_safe(obj)
    vr = rules.validate_rules(obj)
    if not vr["ok"]:
        return {
            "ok": False,
            "source": origin,
            "descriptor_hash": vr["descriptor_hash"],
            "governance": gov,
            "rules": vr,
            "errors": vr["errors"],
        }
    norm = vr["rules"]
    delta = enforce.generate_delta(norm)
    audit = enforce.audit_delta(delta["patch"], norm)
    bundle = interop.build_anchor_bundle(norm)
    bundle_verify = interop.verify_anchor_bundle(bundle)
    tier = interop.classify_htlc_tier(norm, height=height)
    radar = interop.build_radar_entry(norm, anchors=bundle, htlc_tier=tier)
    radar_verify = interop.validate_radar_entry(radar)
    cov_compat = {
        fam: covenants.check_compatibility(fam, norm, height=height)
        for fam in covenants.COVENANT_FAMILIES
    }
    ok = bool(vr["ok"] and gov["ok"] and delta["ok"] and audit["ok"] and bundle_verify["ok"] and radar_verify["ok"])
    return {
        "ok": ok,
        "source": origin,
        "descriptor_hash": vr["descriptor_hash"],
        "base": enforce.pinned_base(),
        "governance": gov,
        "rules": vr,
        "delta": {
            "ok": delta["ok"],
            "delta_hash": delta["delta_hash"],
            "files": delta["files"],
            "audit": audit,
        },
        "anchors": bundle_verify,
        "htlc_tier": tier,
        "radar": radar,
        "radar_valid": radar_verify,
        "covenant_compatibility": cov_compat,
        "links": links.for_fork(norm["ticker"]),
        "pages": links.pages_routes(norm["ticker"]),
    }


def build_kit(source: str | Path | dict[str, Any], out_dir: str | Path) -> dict:
    """Validate a fork descriptor, generate its soft-fork delta + radar entry, emit the 4-platform kit, and verify it."""
    obj, origin = load_descriptor(source)
    governance.default_gate().check_descriptor_safe(obj)
    vr = rules.validate_rules(obj)
    if not vr["ok"]:
        raise rules.RuleError("invalid fork descriptor: " + "; ".join(vr["errors"]))
    norm = vr["rules"]
    delta = enforce.generate_delta(norm)
    audit = enforce.audit_delta(delta["patch"], norm)
    if not audit["ok"]:
        raise enforce.EnforcementError("delta audit failed: " + "; ".join(audit["violations"]))
    bundle = interop.build_anchor_bundle(norm)
    tier = interop.classify_htlc_tier(norm)
    radar = interop.build_radar_entry(norm, anchors=bundle, htlc_tier=tier)
    kit = generate.generate_fork_kit(obj, out_dir, rules=norm, delta=delta, interop_entry=radar)
    ver = generate.verify_kit(out_dir)
    return {
        "ok": bool(kit["ok"] and ver["ok"]),
        "source": origin,
        "descriptor_hash": vr["descriptor_hash"],
        "delta_hash": delta["delta_hash"],
        "kit": kit,
        "verify": ver,
    }
