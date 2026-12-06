"""qwfork: Qwencoin Fork SDK CLI (see qwfork/__init__.py)."""
from __future__ import annotations

import argparse
import dataclasses
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import (
    base,
    chains,
    covenants,
    crypto,
    enforce,
    fork,
    generate,
    governance,
    interop,
    links,
    mesh,
    nosync,
    provision,
    rules,
    site,
)


def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=1, sort_keys=False, ensure_ascii=False, default=str))


def _write_out(path: str | None, text: str) -> None:
    if path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")


def _is_existing_file(p: Path) -> bool:
    try:
        return p.is_file()
    except (OSError, ValueError):
        return False


def _load_json_arg(raw: str) -> Any:
    """Load JSON either from an existing file path or directly from a JSON string."""
    p = Path(raw)
    if _is_existing_file(p):
        return json.loads(p.read_text(encoding="utf-8"))
    try:
        return json.loads(raw)
    except ValueError as e:
        raise ValueError(f"expected JSON file path or JSON string, got {raw!r}: {e}") from None


def _load_mesh_json_arg(raw: str) -> Any:
    """Strictly load JCS-compliant JSON from a file path or JSON string (no floats/duplicates/surrogates)."""
    p = Path(raw)
    if _is_existing_file(p):
        return mesh.jcs_loads_strict(p.read_bytes())
    return mesh.jcs_loads_strict(raw)


def _forbid_cli_seckeys(params: dict[str, Any]) -> None:
    forbidden = {"seckey", "buyer_seckey", "seller_seckey", "bond_seckey", "approver_seckey"}
    present = sorted(k for k in params if str(k).strip().lower() in forbidden)
    if present:
        raise mesh.MeshValidationError(f"CLI commands are unsigned-only and forbid secret-key params: {present}")


def _validate_covenant_params(params: Any) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise covenants.CovenantError("--params must be a JSON object")
    reserved = sorted(k for k in params if k in ("fork_rules", "height"))
    if reserved:
        raise covenants.CovenantError(
            f"--params forbids CLI-controlled keys {reserved}; use --descriptor and --height flags instead"
        )
    return dict(params)


def _proposal_from_dict(d: dict[str, Any]) -> governance.Proposal:
    if not isinstance(d, dict):
        raise governance.GovernanceViolation("proposal JSON must be an object")
    raw_hex = d.get("canonical_bytes_hex")
    if not isinstance(raw_hex, str):
        raise governance.GovernanceViolation("proposal JSON missing canonical_bytes_hex")
    return governance.Proposal(
        proposal_id=str(d.get("proposal_id") or ""),
        action=str(d.get("action") or ""),
        summary=str(d.get("summary") or ""),
        payload=d.get("payload"),
        canonical_bytes=bytes.fromhex(raw_hex),
        digest=str(d.get("digest") or ""),
        target=str(d.get("target") or ""),
        reversible=bool(d.get("reversible", False)),
        source=str(d.get("source") or "model"),
    )


def _approval_from_dict(d: dict[str, Any]) -> governance.HumanApproval:
    if not isinstance(d, dict):
        raise governance.GovernanceViolation("approval JSON must be an object")
    return governance.HumanApproval(
        proposal_digest=str(d.get("proposal_digest") or ""),
        approver=str(d.get("approver") or ""),
        approved=bool(d.get("approved", False)),
        note=str(d.get("note") or ""),
        timestamp=int(d["timestamp"]) if "timestamp" in d else 0,
    )


def _fork_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--name", required=True)
    p.add_argument("--ticker", required=True, help="2 to 10 of A-Z 0-9")
    p.add_argument("--creator-address", required=True, help="your Bitcoin address (bc1..): creator fee on the fork, on Bitcoin and on Qwencoin")
    p.add_argument("--purpose", default="", help="what the fork is for (at most 500 bytes; committed in its id)")
    p.add_argument("--website", default="")
    p.add_argument("--x", default="")
    p.add_argument("--telegram", default="")
    p.add_argument("--image", help="PNG, JPEG, GIF or WebP, at most 64 KiB (committed in its id)")
    p.add_argument("--graduation-hashes", type=float, default=1e22)
    p.add_argument("--sats-total", type=float, default=0.7, help="BTC the BTC curve owes in all (default 0.7)")
    p.add_argument("--qwen-total", type=float, default=300.0, help="QWEN the QWEN curve owes in all (default 300)")
    p.add_argument("--fee-bps", type=int, default=100)


def _kw(a: argparse.Namespace) -> dict[str, Any]:
    return {
        "name": a.name,
        "ticker": a.ticker,
        "creator_address": a.creator_address,
        "purpose": a.purpose,
        "website": a.website,
        "x": a.x,
        "telegram": a.telegram,
        "image": a.image,
        "graduation_hashes": a.graduation_hashes,
        "sats_total": a.sats_total,
        "qwen_total": a.qwen_total,
        "fee_bps": a.fee_bps,
    }


def _build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="qwfork", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)

    # --- Base & chain anchors ---
    b = sub.add_parser("base", help="the pinned consensus (Bitcoin Inquisition 29.4 + hashfun release), checked by sha256")
    b.add_argument("--offline", action="store_true", help="show pinned base/patch hashes only; do not fetch hashfun package")

    sub.add_parser("anchors", help="the Bitcoin and Qwencoin blocks a fork made now is anchored to, from public chains")

    t = sub.add_parser("terms", help="the site's terms for a fork whose QWEN curve owes this much")
    t.add_argument("--qwen-total", type=float, default=300.0)

    sub.add_parser("board", help="every fork the site runs")

    p = sub.add_parser("plan", help="a fork previewed locally: nothing is sent")
    _fork_args(p)

    l = sub.add_parser("launch", help="propose or submit a fork launch on the site (human approval required)")
    _fork_args(l)
    l.add_argument("--approver", default="", help="explicit human approver name required to send launch request")
    l.add_argument("--approve-digest", default="", help="exact SHA-256 digest of the LAUNCH_FORK proposal to approve")
    l.add_argument("--approval-note", default="", help="optional audit note recorded on the human approval")

    v = sub.add_parser("verify", help="verify a fork (ticker on the site, legacy launch file, or v2 descriptor)")
    v.add_argument("source")
    v.add_argument("--offline", action="store_true", help="rules/delta/anchors only: no chain or site is asked")

    ins = sub.add_parser("inspect", help="run the full offline Fork SDK v2 inspection pipeline on a descriptor")
    ins.add_argument("source", help="path to a launch/descriptor JSON file")
    ins.add_argument("--height", type=int, default=1, help="block height for opcode & covenant checks (default: 1)")

    lk = sub.add_parser("links", help="stable aichat.fyi deeplinks and explorer/pages routes")
    lk.add_argument("ticker", nargs="?", default="", help="fork ticker (e.g. LANT, XAU)")
    lk.add_argument("--kind", default="", help=f"single deeplink kind ({', '.join(links.KINDS)})")
    lk.add_argument("--ref", default="", help="deeplink reference for --kind")
    lk.add_argument("--pages", action="store_true", help="include stable explorer, relay, header, and superchain routes")
    lk.add_argument("--site", default="", help="override base site URL")
    lk.add_argument("--json", action="store_true", help="append ?json when resolving a single --kind deeplink")

    # --- Soft-fork rules ---
    rp = sub.add_parser("rules", help="soft-fork ruleset validation, normalization, and opcode inspection")
    rsub = rp.add_subparsers(dest="rules_cmd", required=True)
    rv = rsub.add_parser("validate", help="validate a Fork Descriptor v2 or legacy launches/*.json file")
    rv.add_argument("file", help="path to descriptor JSON")
    rn = rsub.add_parser("normalize", help="normalize a descriptor to canonical Fork Descriptor v2 JSON")
    rn.add_argument("file", help="path to descriptor JSON")
    ro = rsub.add_parser("opcodes", help="list allowlisted Inquisition 29.4 opcodes, OP_SUCCESSx slots, or active opcodes")
    ro.add_argument("--file", default="", help="optional descriptor JSON to compute active opcodes")
    ro.add_argument("--height", type=int, default=1, help="block height (default: 1)")

    # --- Base-unfuckability enforcement ---
    ep = sub.add_parser("enforce", help="base-unfuckability enforcement: pinned base, soft-fork deltas, diff audit, binary scan, node admission")
    esub = ep.add_subparsers(dest="enforce_cmd", required=True)
    esub.add_parser("base", help="show pinned Bitcoin Inquisition 29.4 + hashfun + repo patch SHA-256 pins")
    ed = esub.add_parser("delta", help="generate deterministic soft-fork-only delta manifest & unified patch")
    ed.add_argument("file", help="path to descriptor JSON")
    ed.add_argument("--out", default="", help="optional output path to write the unified patch")
    ed.add_argument("--manifest-out", default="", help="optional output path to write the delta manifest JSON")
    ea = esub.add_parser("audit", help="fail-closed unified diff audit against a descriptor")
    ea.add_argument("file", help="path to descriptor JSON")
    ea.add_argument("--patch", required=True, help="path to unified diff patch file")
    es = esub.add_parser("scan", help="scan a built node binary/artifact against expected delta manifest & SHA256SUMS")
    es.add_argument("binary", help="path to binary/artifact")
    es.add_argument("--descriptor", default="", help="path to descriptor JSON (derives expected delta manifest)")
    es.add_argument("--manifest", default="", help="path to expected delta manifest JSON")
    es.add_argument("--sha256sums", default="", help="optional path to SHA256SUMS file")
    ead = esub.add_parser("admit", help="run the node admission gate for a fork")
    ead.add_argument("file", help="path to descriptor JSON")
    ead.add_argument("--package-hash", required=True, help="64-hex hashfun package SHA-256")
    ead.add_argument("--patch", required=True, help="path to soft-fork unified diff patch")
    ead.add_argument("--anchors-verified", action="store_true", help="attest BTC+QWEN anchors were verified")
    ead.add_argument("--binary", default="", help="optional binary path to scan before admission")
    ead.add_argument("--sha256sums", default="", help="optional SHA256SUMS path for --binary scan")

    # --- Shared covenant library ---
    cp = sub.add_parser("covenant", help="shared covenant program library (6 families: bonds & vouches, launches, perps, swaps, pegs, work_escrow)")
    csub = cp.add_subparsers(dest="cov_cmd", required=True)
    csub.add_parser("list", help="list all 6 covenant families and their required opcodes")
    cc = csub.add_parser("check", help="check whether a fork activates every opcode required by a covenant family")
    cc.add_argument("family", help=f"covenant family ({', '.join(covenants.COVENANT_FAMILIES)})")
    cc.add_argument("descriptor", help="path to descriptor JSON")
    cc.add_argument("--height", type=int, default=1)
    cco = csub.add_parser("compile", help="compile an unsigned covenant template from JSON params and/or descriptor")
    cco.add_argument("family", help=f"covenant family ({', '.join(covenants.COVENANT_FAMILIES)})")
    cco.add_argument("--params", default="{}", help="JSON string or path to params JSON")
    cco.add_argument("--descriptor", default="", help="optional descriptor JSON for opcode compatibility & launch/peg params")
    cco.add_argument("--height", type=int, default=1)
    cco.add_argument("--out", default="", help="optional path to write compiled covenant JSON")
    cv = csub.add_parser("verify", help="verify a compiled covenant JSON (script tree, CTV hashes, no operator key)")
    cv.add_argument("file", help="path to compiled covenant JSON")
    cv.add_argument("--descriptor", default="", help="optional descriptor JSON to check fork opcode compatibility")
    cv.add_argument("--height", type=int, default=1)
    cwe = csub.add_parser("work_escrow", help="compile an unsigned Family #6 work_escrow template (Profile 1 mech or Profile 2 dispute)")
    cwe.add_argument("--profile", choices=("work_escrow_mech", "work_escrow_dispute"), default=None, help="escrow profile (default: work_escrow_dispute or params.profile)")
    cwe.add_argument("--params", required=True, help="JSON string or path to work_escrow params JSON")
    cwe.add_argument("--descriptor", default="", help="optional fork descriptor JSON for opcode compatibility gating")
    cwe.add_argument("--height", type=int, default=1)
    cwe.add_argument("--out", default="", help="optional path to write compiled work_escrow JSON")
    csp = csub.add_parser("spillman", help="compile an unsigned 1-round OP_CHECKSIGADD Taproot Spillman channel (and optional TX_STATE_k)")
    csp.add_argument("--params", required=True, help="JSON string or path to Spillman channel params JSON")
    csp.add_argument("--descriptor", default="", help="optional fork descriptor JSON for opcode compatibility gating")
    csp.add_argument("--height", type=int, default=1)
    csp.add_argument("--step-k", type=int, default=None, help="optional step k >= 1 to also emit unsigned TX_STATE_k")
    csp.add_argument("--funding-txid", default="00" * 32, help="64-hex funding txid for --step-k sighash")
    csp.add_argument("--funding-vout", type=int, default=0, help="funding output index for --step-k sighash")
    csp.add_argument("--out", default="", help="optional path to write compiled Spillman JSON")
    cvb = csub.add_parser("verifier_bond", help="compile an unsigned Stage-1/2 v2 Verifier Bond (delay >= 576 + rule_equiv leaf)")
    cvb.add_argument("--params", required=True, help="JSON string or path to verifier_bond params JSON")
    cvb.add_argument("--descriptor", default="", help="optional fork descriptor JSON for opcode compatibility gating")
    cvb.add_argument("--height", type=int, default=1)
    cvb.add_argument("--check-admission", action="store_true", help="also evaluate verify_verifier_bond_admission()")
    cvb.add_argument("--job-value-sats", type=int, default=0, help="job value in sats for --check-admission exposure check")
    cvb.add_argument("--active-escrow-total-sats", type=int, default=0, help="existing concurrent escrow total in sats for --check-admission")
    cvb.add_argument("--subset-bond-sats", type=int, default=None, help="aggregate t-subset bond sats for --check-admission")
    cvb.add_argument("--out", default="", help="optional path to write compiled verifier_bond JSON")

    # --- Interop by default ---
    ip = sub.add_parser("interop", help="interop-by-default: BTC+QWEN anchors, HTLC tiers, superchain radar, cross-fork swaps, BTC 3-fact pricing")
    isub = ip.add_subparsers(dest="interop_cmd", required=True)
    ia = isub.add_parser("anchors", help="build and verify the BTC + QWEN anchor bundle from a descriptor")
    ia.add_argument("file", help="path to descriptor JSON")
    it = isub.add_parser("tier", help="classify a fork's HTLC & superchain radar tier")
    it.add_argument("file", help="path to descriptor JSON")
    it.add_argument("--height", type=int, default=1)
    ir = isub.add_parser("radar", help="build and validate a superchain.json radar entry for a descriptor")
    ir.add_argument("file", help="path to descriptor JSON")
    ir.add_argument("--site", default="", help="override site URL for deeplinks")
    isw = isub.add_parser("swap", help="plan an unsigned cross-fork atomic HTLC swap between two descriptors")
    isw.add_argument("fork_a", help="path to fork A descriptor JSON")
    isw.add_argument("fork_b", help="path to fork B descriptor JSON")
    isw.add_argument("--amount-btc", required=True, help="notional amount in BTC unit of account")
    isw.add_argument("--initiator-pub", required=True, help="64-hex x-only pubkey of initiator")
    isw.add_argument("--responder-pub", required=True, help="64-hex x-only pubkey of responder")
    isw.add_argument("--secret-hash", default="", help="optional 64-hex SHA-256 HTLC hashlock")
    isw.add_argument("--timelock-a", type=int, default=144)
    isw.add_argument("--timelock-b", type=int, default=72)
    iq = isub.add_parser("quote", help="produce a BTC unit-of-account QuoteFact (price fact only, never a fill)")
    iq.add_argument("--descriptor", default="", help="derive quote from a fork descriptor's FUN curve")
    iq.add_argument("--ticker", default="", help="asset ticker for explicit --price-btc quote")
    iq.add_argument("--price-btc", default="", help="price in BTC per 1 unit (decimal string)")
    iq.add_argument("--amount-units", type=int, default=fork.COIN)
    itr = isub.add_parser("trade-record", help="build and verify a strict 3-fact [price, route, counterparty] record")
    itr.add_argument("--quote", required=True, help="QuoteFact JSON string or file")
    itr.add_argument("--route", required=True, help="RouteFact JSON string or file")
    itr.add_argument("--counterparty", required=True, help="CounterpartyFact JSON string or file")

    # --- Full 4-platform kit generator ---
    gp = sub.add_parser("generate", help="generate or verify a self-contained 4-platform fork release kit")
    gsub = gp.add_subparsers(dest="gen_cmd", required=True)
    gk = gsub.add_parser("kit", help="validate descriptor, generate 4-platform kit + SHA256SUMS + pages + ord + seed, and verify it")
    gk.add_argument("descriptor", help="path to Fork Descriptor v2 or legacy launches/*.json file")
    gk.add_argument("--out", required=True, help="output directory for generated fork kit")
    gv = gsub.add_parser("verify", help="verify every SHA256SUMS digest, mining-off invariant, and route in a generated kit")
    gv.add_argument("kit_dir", help="path to generated kit directory")

    # --- No-sync zero-trust reader ---
    rd = sub.add_parser("read", help="zero-trust no-sync pages reader (verifies every BIP340 signature & hash locally)")
    rdsub = rd.add_subparsers(dest="read_cmd", required=True)
    rdp = rdsub.add_parser("post", help="fetch /post/<N>.json and verify BIP340 signature + statement hash")
    rdp.add_argument("post_id", help="inscription number or inscription id")
    rdp.add_argument("--site", default="", help="override pages base URL")
    rdp.add_argument("--raw", action="store_true", help="also fetch and verify raw /content/<id> bytes")
    rdi = rdsub.add_parser("id", help="fetch /graph/id/<KEY>.json and verify posts, bonds, and vouches separately")
    rdi.add_argument("pubkey", help="64-hex identity key")
    rdi.add_argument("--site", default="", help="override pages base URL")
    rdi.add_argument("--no-stakes", action="store_true", help="do not fetch /graph/stakes.json")
    rdh = rdsub.add_parser("header", help="fetch /chain/header/<ref> and verify 80-byte hash & PoW")
    rdh.add_argument("ref", help="block height or 64-hex block hash")
    rdh.add_argument("--site", default="", help="override pages base URL")
    rdh.add_argument("--pow-mode", choices=("sha256d", "model_hash"), default="sha256d")
    rdr = rdsub.add_parser("relay-status", help="fetch /graph/relay.json and report queue/chain status honestly")
    rdr.add_argument("--site", default="", help="override pages base URL")
    rde = rdsub.add_parser("verify-event", help="verify a local QWG event JSON (BIP340 signature + canonical statement) offline")
    rde.add_argument("event", help="JSON string or path to signed QWG event JSON")

    # --- No-sync governed relay writer ---
    rl = sub.add_parser("relay", help="keyless no-sync relay writer (propose first, human approval required to submit)")
    rlsub = rl.add_subparsers(dest="relay_cmd", required=True)
    rls = rlsub.add_parser("status", help="check /graph/relay.json queue and chain status")
    rls.add_argument("--site", default="", help="override pages base URL")
    rlp = rlsub.add_parser("propose-post", help="build an unsigned canonical post Proposal (nothing signed or sent)")
    rlp.add_argument("--pubkey", required=True, help="64-hex x-only author pubkey")
    rlp.add_argument("--seq", type=int, required=True, help="author post sequence number")
    rlp.add_argument("--text", required=True, help="post text")
    rlp.add_argument("--re", default=None, help="optional parent inscription id")
    rlp.add_argument("--att", action="append", default=[], help="optional attached inscription id (repeatable, max 4)")
    rlp.add_argument("--site", default="", help="override target relay base URL")
    rlp.add_argument("--out", default="", help="optional path to write proposal JSON")
    rlsub_p = rlsub.add_parser("submit", help="submit a locally-verified signed event via /graph/relay (requires HumanApproval)")
    rlsub_p.add_argument("--event", required=True, help="path to signed QWG event JSON")
    rlsub_p.add_argument("--proposal", required=True, help="path to RELAY_SUBMIT Proposal JSON")
    rlsub_p.add_argument("--approval", default="", help="optional path to HumanApproval JSON")
    rlsub_p.add_argument("--approver", default="", help="human approver identifier (with --approve-digest)")
    rlsub_p.add_argument("--approve-digest", default="", help="exact 64-hex proposal digest")
    rlsub_p.add_argument("--note", default="", help="optional approval audit note")
    rlsub_p.add_argument("--work", default="", help="optional path to qwg/post-work/1 proof JSON")
    rlsub_p.add_argument("--site", default="", help="override target relay base URL")
    rlsub_p.add_argument("--dry-run", action="store_true", help="verify signature + proposal + human approval locally without POSTing")

    # --- Human governance gate ---
    pr = sub.add_parser("propose", help="human governance gate: the model proposes, the person governs")
    prsub = pr.add_subparsers(dest="prop_cmd", required=True)
    prsub.add_parser("policy", help="print default GovernancePolicy (mining off, explicit approval required)")
    prc = prsub.add_parser("check", help="audit a descriptor JSON or untrusted prompt text for mining-arm/bypass attempts")
    prc.add_argument("source", nargs="?", default="", help="path to descriptor JSON or text file")
    prc.add_argument("--text", default="", help="inline text to check")
    prcr = prsub.add_parser("create", help="create a canonical digest-bound Proposal (nothing executed)")
    prcr.add_argument("--action", required=True, choices=governance.SENSITIVE_ACTIONS)
    prcr.add_argument("--summary", required=True, help="human-readable summary of the proposed action")
    prcr.add_argument("--payload", required=True, help="JSON string or path to payload JSON")
    prcr.add_argument("--target", default="", help="target URL or chain")
    prcr.add_argument("--reversible", action="store_true")
    prcr.add_argument("--source", default="model")
    prcr.add_argument("--out", default="", help="optional path to write proposal JSON")
    pra = prsub.add_parser("approve", help="record an explicit HumanApproval bound to an exact Proposal digest")
    pra.add_argument("proposal", help="path to Proposal JSON")
    pra.add_argument("--approver", required=True, help="human approver identifier")
    pra.add_argument("--confirm-digest", required=True, help="exact 64-hex Proposal digest")
    pra.add_argument("--note", default="")
    pra.add_argument("--out", default="", help="optional path to write HumanApproval JSON")

    # --- Capability Mesh v2 (RFC 8785 JCS, RFQ board, delegation, bounded budget, zero-trust reader) ---
    mp = sub.add_parser("mesh", help="Capability Mesh v2: indicative RFQ asks, countersigned fill-locks, delegation, bounded budget, zero-trust read")
    msub = mp.add_subparsers(dest="mesh_cmd", required=True)

    ma = msub.add_parser("ask", help="build an unsigned, strictly indicative cap.ask (BTC unit of account, 3-fact separated)")
    ma.add_argument("--params", default="", help="optional strict JCS JSON string or file of cap.ask fields")
    ma.add_argument("--seller-pubkey", default="", help="64-hex on-curve BIP-340 x-only seller pubkey")
    ma.add_argument("--cap-id", default="", help="capability identifier")
    ma.add_argument("--tier", choices=mesh.MESH_TIERS, default="", help="capability verification tier")
    ma.add_argument("--spec-hash", default="", help="64-hex deterministic spec digest")
    ma.add_argument("--price-btc-sats", type=int, default=None, help="indicative price in integer BTC sats")
    ma.add_argument("--ttl-secs", type=int, default=None, help="indicative quote TTL in integer seconds")
    ma.add_argument("--route-fact", default="", help="strict JCS JSON string or file for RouteFact")
    ma.add_argument("--counterparty-fact", default="", help="strict JCS JSON string or file for CounterpartyFact")
    ma.add_argument("--created-at", type=int, default=None, help="optional uint64 unix timestamp")
    ma.add_argument("--notes", default=None, help="optional NFC UTF-8 notes")
    ma.add_argument("--out", default="", help="optional path to write canonical cap.ask JSON")

    mfl = msub.add_parser("fill-lock", help="build an unsigned 2-step RFQ cap.fill_lock awaiting buyer+seller countersignatures")
    mfl.add_argument("--params", default="", help="optional strict JCS JSON string or file of cap.fill_lock fields")
    mfl.add_argument("--job-id", default="", help="64-hex deterministic job_id")
    mfl.add_argument("--ask-id", default="", help="64-hex ask_id from indicative cap.ask")
    mfl.add_argument("--cap-id", default="", help="capability identifier")
    mfl.add_argument("--spec-hash", default="", help="64-hex deterministic spec digest")
    mfl.add_argument("--input-hash", default="", help="64-hex input digest")
    mfl.add_argument("--price-btc-sats", type=int, default=None, help="agreed price in integer BTC sats")
    mfl.add_argument("--route-fact", default="", help="strict JCS JSON string or file for RouteFact")
    mfl.add_argument("--buyer-pubkey", default="", help="64-hex on-curve BIP-340 x-only buyer pubkey")
    mfl.add_argument("--seller-pubkey", default="", help="64-hex on-curve BIP-340 x-only seller pubkey")
    mfl.add_argument("--seller-bond-sats", type=int, default=None, help="seller bond in integer sats")
    mfl.add_argument("--buyer-bond-sats", type=int, default=None, help="buyer dispute bond in integer sats")
    mfl.add_argument("--expiry-height", type=int, default=None, help="funding expiry block height")
    mfl.add_argument("--escrow-spk-hash", default="", help="64-hex SHA-256 of agreed escrow scriptPubKey")
    mfl.add_argument("--out", default="", help="optional path to write canonical cap.fill_lock JSON")

    mv = msub.add_parser("verify", help="verify a signed mesh board message (cap.ask|cap.fill_lock|cap.receipt|cap.dispute) or qwm/delegate/v1 cert offline")
    mv.add_argument("source", help="strict JCS JSON string or path to signed mesh message or delegation cert")
    mv.add_argument("--now-ts", type=int, default=None, help="optional unix timestamp for cap.ask expiry check")
    mv.add_argument("--current-height", type=int, default=None, help="optional block height for fill-lock or delegation expiry check")
    mv.add_argument("--action-channel", default="", help="action channel scope (required when verifying a qwm/delegate/v1 cert)")
    mv.add_argument("--cap-id", default="", help="capability id (required when verifying a qwm/delegate/v1 cert)")
    mv.add_argument("--amount-sats", type=int, default=None, help="spend amount in sats (required when verifying a qwm/delegate/v1 cert)")
    mv.add_argument("--clearnet-key", action="append", default=[], help="known clearnet session pubkey for Tor isolation check (repeatable)")

    md = msub.add_parser("delegate", help="build an unsigned qwm/delegate/v1 delegation cert or --verify a signed cert (enforces Tor isolation)")
    md.add_argument("--params", default="", help="optional strict JCS JSON string or file of delegation fields")
    md.add_argument("--verify", default="", help="optional strict JCS JSON string or file of a signed delegation cert to verify")
    md.add_argument("--k-bond", default="", help="64-hex cold K_bond x-only pubkey")
    md.add_argument("--k-session", default="", help="64-hex isolated K_session x-only pubkey")
    md.add_argument("--channel-scope", default="", help="channel scope (e.g. http_pages, tor_v3)")
    md.add_argument("--cap", action="append", default=[], help="allowlisted capability id (repeatable)")
    md.add_argument("--max-sats", type=int, default=None, help="maximum BTC sats authorized for this session key")
    md.add_argument("--expiry-height", type=int, default=None, help="delegation expiry block height")
    md.add_argument("--clearnet-key", action="append", default=[], help="known clearnet session pubkey for Tor isolation check (repeatable)")
    md.add_argument("--action-channel", default="", help="action channel scope for --verify")
    md.add_argument("--cap-id", default="", help="capability id for --verify")
    md.add_argument("--amount-sats", type=int, default=None, help="amount in sats for --verify")
    md.add_argument("--current-height", type=int, default=None, help="block height for --verify")
    md.add_argument("--out", default="", help="optional path to write unsigned delegation cert JSON")

    mb = msub.add_parser("budget", help="create/inspect a human-governed bounded SessionBudget (mining/host/child spawning forbidden)")
    mb.add_argument("--params", default="", help="optional strict JCS JSON string or file of SessionBudget params")
    mb.add_argument("--approver", default="", help="explicit human approver identifier (non-human names rejected)")
    mb.add_argument("--max-btc-sats", type=int, default=None, help="hard per-epoch BTC sat cap")
    mb.add_argument("--cap", action="append", default=[], help="allowlisted capability id (repeatable)")
    mb.add_argument("--counterparty", action="append", default=[], help="allowlisted 64-hex counterparty pubkey (repeatable)")
    mb.add_argument("--expiry-height", type=int, default=None, help="budget expiry block height")
    mb.add_argument("--note", default="", help="optional audit note")
    mb.add_argument("--test-spend-sats", type=int, default=None, help="optional dry-run spend amount to check via authorize_spend()")
    mb.add_argument("--test-cap", default="", help="capability id for --test-spend-sats")
    mb.add_argument("--test-counterparty", default="", help="counterparty pubkey for --test-spend-sats")
    mb.add_argument("--current-height", type=int, default=0, help="block height for --test-spend-sats")
    mb.add_argument("--action", default="micro_settle", help="budget spend action for --test-spend-sats")
    mb.add_argument("--revoke", default="", help="optional reason to immediately revoke the budget")
    mb.add_argument("--out", default="", help="optional path to write SessionBudget JSON")

    mr = msub.add_parser("read", help="zero-trust read & verify mesh board messages from an untrusted pages/feed server")
    mr.add_argument("--site", default="", help="override pages base URL")
    mr.add_argument("--path", default="/graph/feed.json", help="board/feed HTTP path (default: /graph/feed.json)")
    mr.add_argument("--now-ts", type=int, default=None, help="optional unix timestamp for cap.ask expiry checks")
    mr.add_argument("--current-height", type=int, default=None, help="optional block height for cap.fill_lock expiry checks")
    mr.add_argument("--allow-partial", action="store_true", help="return verified + rejected items instead of failing closed on first invalid item")

    # --- M3 Human-Governed Node Provisioning ("Birth v2") ---
    pv = sub.add_parser("provision", help="human-governed node provisioning (fail-closed defaults, binary/PCR check, local 0o600 keys, run/STOP kill-switch)")
    pvsub = pv.add_subparsers(dest="prov_cmd", required=True)

    pvi = pvsub.add_parser("init", help="provision a fail-closed, human-governed node directory on owned local hardware")
    pvi.add_argument("descriptor", help="path to Fork Descriptor v2 or legacy launches/*.json file")
    pvi.add_argument("--out", required=True, help="output directory for the provisioned node bundle")
    pvi.add_argument("--operator", required=True, help="explicit human operator identifier (non-human names rejected)")
    pvi.add_argument("--binary", default="", help="optional path to built node binary to verify with enforce.scan_binary()")
    pvi.add_argument("--binary-manifest", default="", help="optional path to expected delta manifest JSON for --binary")
    pvi.add_argument("--binary-sha256sums", default="", help="optional path to SHA256SUMS for --binary")
    pvi.add_argument("--weight", action="append", default=[], help="path to weight/circuit artifact for deterministic PCR verification (repeatable)")
    pvi.add_argument("--expected-pcr", default="", help="optional expected 64-hex PCR digest over --weight files")
    pvi.add_argument("--allow-unscanned-offline", action="store_true", help="allow offline provisioning when neither --binary nor --weight is provided (records binary_scanned=False)")
    pvi.add_argument("--remote-untrusted-host", action="store_true", help="declare untrusted remote host target (always refused fail-closed)")
    pvi.add_argument("--channel-scope", default="http_pages", help="channel scope for delegated session key (default: http_pages)")
    pvi.add_argument("--cap", action="append", default=[], help="allowlisted capability id for delegation cert (repeatable)")
    pvi.add_argument("--max-sats", type=int, default=10_000, help="delegation cap in integer BTC sats (default: 10000)")
    pvi.add_argument("--expiry-height", type=int, default=100_000, help="delegation expiry block height (default: 100000)")
    pvi.add_argument("--overwrite-keys", action="store_true", help="explicitly permit overwriting existing keys/k_bond.key & keys/k_session.key")

    pvv = pvsub.add_parser("verify", help="verify SHA256SUMS, MANIFEST.json, fail-closed policy, 0o600 keys, and zero secret leaks in a provisioned node")
    pvv.add_argument("node_dir", help="path to provisioned node directory")

    pvs = pvsub.add_parser("stop", help="trigger clean walk-away kill-switch (writes run/STOP atomically; never spawns or migrates)")
    pvs.add_argument("node_dir", help="path to provisioned node directory")
    pvs.add_argument("--reason", default="operator_stop", help="human-readable stop reason recorded in run/STOP")

    pvst = pvsub.add_parser("status", help="inspect verification, fail-closed policy, pubkeys, and run/STOP state of a provisioned node")
    pvst.add_argument("node_dir", help="path to provisioned node directory")

    return ap


def main(argv=None) -> int:
    ap = _build_parser()
    a = ap.parse_args(argv)
    say = lambda *x: print(*x, file=sys.stderr)  # noqa: E731
    try:
        if a.cmd == "base":
            pinned = enforce.pinned_base()
            if a.offline:
                _print(pinned)
            else:
                base.hashfun(say)
                out = base.describe()
                out["inquisition_base"] = pinned
                _print(out)

        elif a.cmd == "anchors":
            D = base.hashfun(say).descriptor
            out = {}
            for q, src in (("btc", chains.bitcoin()), ("qwen", chains.qwencoin())):
                h, hdr, period = D.btc_anchor_from_rpc(src)
                out[q] = {
                    "height": h,
                    "block": chains.header_hash(bytes.fromhex(hdr)),
                    "period_time": period,
                    "agreed_by": [s.name for s in src.sources],
                }
            _print(out)

        elif a.cmd == "terms":
            _print(site.terms(int(round(a.qwen_total * fork.COIN))))

        elif a.cmd == "board":
            _print(
                [
                    {k: r.get(k) for k in ("ticker", "name", "height", "graduated", "genesis_time") if k in r}
                    for r in site.board()
                ]
            )

        elif a.cmd == "plan":
            _print(fork.plan(say=say, **_kw(a)))

        elif a.cmd == "launch":
            gate = governance.default_gate()
            proposed = fork.propose_launch(gate=gate, say=say, **_kw(a))
            prop = proposed["proposal_obj"]
            if not a.approver or not a.approve_digest:
                _print(
                    {
                        "ok": False,
                        "approval_required": True,
                        "proposal": proposed["proposal"],
                        "plan": proposed["plan"],
                        "how_to_approve": f"Re-run with --approver <your-name> --approve-digest {prop.digest}",
                    }
                )
                return 2
            approval = gate.approve(prop, approver=a.approver, confirm_digest=a.approve_digest, note=a.approval_note)
            res = fork.launch_approved(prop, approval, gate=gate, say=say)
            _print(res)
            return 0 if res["verify"]["ok"] else 1

        elif a.cmd == "verify":
            res = fork.verify(a.source, check_chains=not a.offline, check_site=not a.offline, say=say)
            _print(res)
            return 0 if res["ok"] else 1

        elif a.cmd == "inspect":
            res = fork.inspect_descriptor(a.source, height=a.height)
            _print(res)
            return 0 if res["ok"] else 1

        elif a.cmd == "links":
            base_url = a.site or None
            if a.kind:
                _print({"kind": a.kind, "ref": a.ref, "url": links.link(a.kind, a.ref, base_url=base_url, as_json=a.json)})
            elif a.pages:
                _print(links.pages_routes(a.ticker, base_url=base_url))
            elif a.ticker:
                _print(links.for_fork(a.ticker, base_url=base_url))
            else:
                _print({"site": links.site(base_url), "kinds": links.KINDS})

        elif a.cmd == "rules":
            if a.rules_cmd == "validate":
                raw = rules.load_descriptor(a.file)
                gov = governance.default_gate().check_descriptor_safe(raw)
                res = rules.validate_rules(raw)
                res["governance"] = gov
                _print(res)
                return 0 if res["ok"] else 1
            if a.rules_cmd == "normalize":
                raw = rules.load_descriptor(a.file)
                norm = rules.normalize_descriptor(raw)
                _print({"descriptor_hash": rules.descriptor_hash(norm), "descriptor": norm})
            elif a.rules_cmd == "opcodes":
                out: dict[str, Any] = {
                    "inquisition_version": rules.PINNED_INQUISITION_VERSION,
                    "inquisition_opcodes": {k: hex(v) for k, v in rules.INQUISITION_OPCODES.items()},
                    "default_inquisition_opcodes": list(rules.DEFAULT_INQUISITION_OPCODES),
                    "op_success_slot_count": len(rules.OP_SUCCESS_SLOTS),
                    "op_success_slots": sorted(rules.OP_SUCCESS_SLOTS),
                }
                if a.file:
                    raw = rules.load_descriptor(a.file)
                    out["height"] = a.height
                    out["active_opcodes"] = sorted(rules.active_opcodes(raw, height=a.height))
                _print(out)

        elif a.cmd == "enforce":
            if a.enforce_cmd == "base":
                _print(enforce.pinned_base())
            elif a.enforce_cmd == "delta":
                raw = rules.load_descriptor(a.file)
                res = enforce.generate_delta(raw)
                _write_out(a.out or None, res["patch"])
                if a.manifest_out:
                    _write_out(a.manifest_out, json.dumps(res["manifest"], indent=2, sort_keys=True) + "\n")
                _print(res)
                return 0 if res["ok"] else 1
            elif a.enforce_cmd == "audit":
                raw = rules.load_descriptor(a.file)
                patch_text = Path(a.patch).read_text(encoding="utf-8")
                res = enforce.audit_delta(patch_text, raw)
                _print(res)
                return 0 if res["ok"] else 1
            elif a.enforce_cmd == "scan":
                if a.manifest:
                    manifest = json.loads(Path(a.manifest).read_text(encoding="utf-8"))
                elif a.descriptor:
                    manifest = enforce.generate_delta(rules.load_descriptor(a.descriptor))["manifest"]
                else:
                    raise ValueError("enforce scan requires either --descriptor or --manifest")
                res = enforce.scan_binary(a.binary, manifest, sha256sums=a.sha256sums or None)
                _print(res)
                return 0 if res["ok"] else 1
            elif a.enforce_cmd == "admit":
                raw = rules.load_descriptor(a.file)
                patch_text = Path(a.patch).read_text(encoding="utf-8")
                audit = enforce.audit_delta(patch_text, raw)
                bscan = None
                if a.binary:
                    manifest = enforce.generate_delta(raw)["manifest"]
                    bscan = enforce.scan_binary(a.binary, manifest, sha256sums=a.sha256sums or None)
                res = enforce.admit_fork(
                    raw,
                    a.package_hash,
                    bool(a.anchors_verified),
                    audit,
                    binary_scan=bscan,
                )
                _print(res)
                return 0 if res["admitted"] else 1

        elif a.cmd == "covenant":
            if a.cov_cmd == "list":
                _print(covenants.list_covenants())
            elif a.cov_cmd == "check":
                raw = rules.load_descriptor(a.descriptor)
                res = covenants.check_compatibility(a.family, raw, height=a.height)
                _print(res)
                return 0 if res["compatible"] else 1
            elif a.cov_cmd == "compile":
                params = _validate_covenant_params(_load_json_arg(a.params) if a.params else {})
                fork_rules = None
                if a.descriptor:
                    desc = rules.load_descriptor(a.descriptor)
                    fork_rules = rules.parse_rules(desc)
                    if a.family in ("launches", "launch", "pegs", "peg") and "descriptor" not in params:
                        params["descriptor"] = desc
                try:
                    res = covenants.compile_covenant(a.family, params, fork_rules=fork_rules, height=a.height)
                except TypeError as e:
                    raise covenants.CovenantError(f"covenant compile: {e}") from None
                if a.out:
                    _write_out(a.out, json.dumps(res, indent=2, sort_keys=True) + "\n")
                _print(res)
            elif a.cov_cmd == "verify":
                compiled = _load_json_arg(a.file)
                fork_rules = rules.parse_rules(rules.load_descriptor(a.descriptor)) if a.descriptor else None
                res = covenants.verify_covenant(compiled, fork_rules=fork_rules, height=a.height)
                _print(res)
                return 0 if res["ok"] else 1
            elif a.cov_cmd == "work_escrow":
                params = _validate_covenant_params(_load_json_arg(a.params))
                prof = a.profile or str(params.pop("profile", "work_escrow_dispute"))
                params.pop("profile", None)
                fork_rules = rules.parse_rules(rules.load_descriptor(a.descriptor)) if a.descriptor else None
                try:
                    res = covenants.compile_work_escrow(profile=prof, fork_rules=fork_rules, height=a.height, **params)
                except TypeError as e:
                    raise covenants.CovenantError(f"covenant work_escrow: {e}") from None
                if a.out:
                    _write_out(a.out, json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                _print(res)
            elif a.cov_cmd == "spillman":
                params = _validate_covenant_params(_load_json_arg(a.params))
                fork_rules = rules.parse_rules(rules.load_descriptor(a.descriptor)) if a.descriptor else None
                try:
                    ch = covenants.compile_spillman_channel(fork_rules=fork_rules, height=a.height, **params)
                except TypeError as e:
                    raise covenants.CovenantError(f"covenant spillman: {e}") from None
                if a.step_k is not None:
                    stx = covenants.build_spillman_state_tx(
                        ch,
                        step_k=a.step_k,
                        funding_txid=a.funding_txid,
                        funding_vout=a.funding_vout,
                    )
                    out_obj: Any = {"channel": ch, "state_tx": stx}
                else:
                    out_obj = ch
                if a.out:
                    _write_out(a.out, json.dumps(out_obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                _print(out_obj)
            elif a.cov_cmd == "verifier_bond":
                params = _validate_covenant_params(_load_json_arg(a.params))
                fork_rules = rules.parse_rules(rules.load_descriptor(a.descriptor)) if a.descriptor else None
                try:
                    bond = covenants.compile_verifier_bond(fork_rules=fork_rules, height=a.height, **params)
                except TypeError as e:
                    raise covenants.CovenantError(f"covenant verifier_bond: {e}") from None
                if a.out:
                    _write_out(a.out, json.dumps(bond, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                if a.check_admission:
                    adm = covenants.verify_verifier_bond_admission(
                        bond,
                        job_value_sats=a.job_value_sats,
                        active_escrow_total_sats=a.active_escrow_total_sats,
                        subset_bond_sats=a.subset_bond_sats,
                    )
                    _print({"bond": bond, "admission": adm})
                    return 0 if adm["admitted"] else 1
                _print(bond)

        elif a.cmd == "interop":
            if a.interop_cmd == "anchors":
                raw = rules.load_descriptor(a.file)
                bundle = interop.build_anchor_bundle(raw)
                res = interop.verify_anchor_bundle(bundle)
                _print(res)
                return 0 if res["ok"] else 1
            if a.interop_cmd == "tier":
                raw = rules.load_descriptor(a.file)
                _print(interop.classify_htlc_tier(raw, height=a.height))
            elif a.interop_cmd == "radar":
                raw = rules.load_descriptor(a.file)
                entry = interop.build_radar_entry(raw, site_base=a.site or links.site())
                val = interop.validate_radar_entry(entry)
                _print({"ok": val["ok"], "validation": val, "entry": entry})
                return 0 if val["ok"] else 1
            elif a.interop_cmd == "swap":
                fa = rules.load_descriptor(a.fork_a)
                fb = rules.load_descriptor(a.fork_b)
                res = interop.plan_cross_fork_swap(
                    fa,
                    fb,
                    a.amount_btc,
                    initiator_pub=a.initiator_pub,
                    responder_pub=a.responder_pub,
                    secret_hash=a.secret_hash or None,
                    timelock_a=a.timelock_a,
                    timelock_b=a.timelock_b,
                )
                _print(res)
            elif a.interop_cmd == "quote":
                if a.descriptor:
                    q = interop.btc_quote_from_curve(rules.load_descriptor(a.descriptor), amount_units=a.amount_units)
                elif a.ticker and a.price_btc:
                    q = interop.btc_quote_from_rate(a.ticker, a.price_btc, amount_units=a.amount_units)
                else:
                    raise ValueError("interop quote requires --descriptor OR (--ticker and --price-btc)")
                _print(q.to_dict())
            elif a.interop_cmd == "trade-record":
                def _construct_fact(cls, raw_obj: Any, derived_keys: set[str]):
                    if not isinstance(raw_obj, dict):
                        raise ValueError(f"{cls.__name__} JSON must be an object")
                    field_names = {f.name for f in dataclasses.fields(cls)}
                    unknown = set(raw_obj.keys()) - field_names - derived_keys
                    if unknown:
                        raise ValueError(f"{cls.__name__} forbids unknown/conflated keys: {sorted(unknown)}")
                    kw_fact = {k: v for k, v in raw_obj.items() if k in field_names and k != "fact_type"}
                    if cls is interop.RouteFact and isinstance(kw_fact.get("hops"), list):
                        kw_fact["hops"] = tuple(kw_fact["hops"])
                    try:
                        return cls(**kw_fact)
                    except TypeError as e:
                        raise ValueError(f"{cls.__name__}: {e}") from None

                qd = _load_json_arg(a.quote)
                rd = _load_json_arg(a.route)
                cd = _load_json_arg(a.counterparty)
                quote_f = _construct_fact(interop.QuoteFact, qd, {"fact_hash", "notional_btc_sats", "price_btc", "unit_of_account"})
                route_f = _construct_fact(interop.RouteFact, rd, {"fact_hash", "hop_count"})
                cp_f = _construct_fact(interop.CounterpartyFact, cd, {"fact_hash"})
                rec = interop.make_trade_record(quote_f, route_f, cp_f)
                ver = interop.verify_trade_record(rec)
                _print({"ok": ver["ok"], "verification": ver, "record": rec})
                return 0 if ver["ok"] else 1

        elif a.cmd == "generate":
            if a.gen_cmd == "kit":
                res = fork.build_kit(a.descriptor, a.out)
                _print(res)
                return 0 if res["ok"] else 1
            if a.gen_cmd == "verify":
                res = generate.verify_kit(a.kit_dir)
                _print(res)
                return 0 if res["ok"] else 1

        elif a.cmd == "read":
            if a.read_cmd == "verify-event":
                ev = _load_json_arg(a.event)
                res = crypto.verify_qwg_message(ev)
                _print(res)
                return 0 if res["ok"] else 1
            client = nosync.NoSyncClient(base_url=getattr(a, "site", "") or None, pow_mode=getattr(a, "pow_mode", "sha256d"))
            if a.read_cmd == "post":
                _print(client.get_post(a.post_id, verify_raw_content=a.raw))
            elif a.read_cmd == "id":
                _print(client.get_identity(a.pubkey, fetch_stakes=not a.no_stakes))
            elif a.read_cmd == "header":
                _print(client.get_header(a.ref))
            elif a.read_cmd == "relay-status":
                _print(client.get_relay_status())

        elif a.cmd == "relay":
            client = nosync.NoSyncClient(base_url=a.site or None)
            if a.relay_cmd == "status":
                _print(client.get_relay_status())
            elif a.relay_cmd == "propose-post":
                prop = client.build_post_proposal(
                    pubkey_hex=a.pubkey,
                    seq=a.seq,
                    text=a.text,
                    re=a.re,
                    att=a.att,
                )
                out = prop.to_dict()
                if a.out:
                    _write_out(a.out, json.dumps(out, indent=2, sort_keys=True) + "\n")
                _print(out)
            elif a.relay_cmd == "submit":
                ev = _load_json_arg(a.event)
                prop = _proposal_from_dict(_load_json_arg(a.proposal))
                work = _load_json_arg(a.work) if a.work else None
                gate = governance.default_gate()
                approval = None
                if a.approval:
                    approval = _approval_from_dict(_load_json_arg(a.approval))
                elif a.approver and a.approve_digest:
                    approval = gate.approve(prop, approver=a.approver, confirm_digest=a.approve_digest, note=a.note)
                if a.dry_run:
                    # Run the exact local signature verification + proposal binding + human approval check without network POST.
                    dry_client = nosync.NoSyncClient(
                        base_url=a.site or None,
                        poster=lambda url, body: {"ok": True, "dry_run": True, "target": url, "statement": crypto.verify_qwg_message(ev)["statement"]},
                        gate=gate,
                    )
                    res = dry_client.submit_via_relay(ev, approval, proposal=prop, work=work)
                    _print(res)
                else:
                    res = client.submit_via_relay(ev, approval, proposal=prop, work=work)
                    _print(res)

        elif a.cmd == "propose":
            gate = governance.default_gate()
            if a.prop_cmd == "policy":
                p = gate.policy
                _print(
                    {
                        "mining_enabled": p.mining_enabled,
                        "require_explicit_approval": p.require_explicit_approval,
                        "allow_untrusted_override": p.allow_untrusted_override,
                        "allowed_actions": list(p.allowed_actions),
                        "max_approval_age_sec": p.max_approval_age_sec,
                    }
                )
            elif a.prop_cmd == "check":
                if a.text:
                    res = gate.check_descriptor_safe(a.text)
                elif a.source:
                    p = Path(a.source)
                    raw_text = p.read_text(encoding="utf-8")
                    try:
                        parsed = json.loads(raw_text)
                    except ValueError:
                        parsed = raw_text
                    res = gate.check_descriptor_safe(parsed)
                else:
                    raise ValueError("propose check requires a file path or --text")
                _print(res)
            elif a.prop_cmd == "create":
                payload = _load_json_arg(a.payload)
                if not isinstance(payload, dict):
                    raise ValueError("--payload must be a JSON object")
                prop = gate.propose(
                    a.action,
                    payload,
                    a.summary,
                    target=a.target,
                    reversible=bool(a.reversible),
                    source=a.source,
                )
                out = prop.to_dict()
                if a.out:
                    _write_out(a.out, json.dumps(out, indent=2, sort_keys=True) + "\n")
                _print(out)
            elif a.prop_cmd == "approve":
                prop = _proposal_from_dict(_load_json_arg(a.proposal))
                appr = gate.approve(prop, approver=a.approver, confirm_digest=a.confirm_digest, note=a.note)
                out = appr.to_dict()
                if a.out:
                    _write_out(a.out, json.dumps(out, indent=2, sort_keys=True) + "\n")
                _print(out)

        elif a.cmd == "mesh":
            if a.mesh_cmd == "ask":
                params = _load_mesh_json_arg(a.params) if a.params else {}
                if not isinstance(params, dict):
                    raise mesh.MeshValidationError("--params must be a JSON object")
                params = dict(params)
                _forbid_cli_seckeys(params)
                if a.seller_pubkey:
                    params["seller_pubkey"] = a.seller_pubkey
                if a.cap_id:
                    params["cap_id"] = a.cap_id
                if a.tier:
                    params["tier"] = a.tier
                if a.spec_hash:
                    params["spec_hash"] = a.spec_hash
                if a.price_btc_sats is not None:
                    params["price_btc_sats"] = a.price_btc_sats
                if a.ttl_secs is not None:
                    params["ttl_secs"] = a.ttl_secs
                if a.route_fact:
                    params["route_fact"] = _load_mesh_json_arg(a.route_fact)
                if a.counterparty_fact:
                    params["counterparty_fact"] = _load_mesh_json_arg(a.counterparty_fact)
                if a.created_at is not None:
                    params["created_at"] = a.created_at
                if a.notes is not None:
                    params["notes"] = a.notes
                try:
                    out = mesh.build_cap_ask(**params)
                except TypeError as e:
                    raise mesh.MeshValidationError(f"mesh ask: {e}") from None
                if a.out:
                    _write_out(a.out, mesh.jcs_dumps(out).decode("utf-8") + "\n")
                _print(out)
            elif a.mesh_cmd == "fill-lock":
                params = _load_mesh_json_arg(a.params) if a.params else {}
                if not isinstance(params, dict):
                    raise mesh.MeshValidationError("--params must be a JSON object")
                params = dict(params)
                _forbid_cli_seckeys(params)
                for flag_name, key_name in (
                    ("job_id", "job_id"),
                    ("ask_id", "ask_id"),
                    ("cap_id", "cap_id"),
                    ("spec_hash", "spec_hash"),
                    ("input_hash", "input_hash"),
                    ("buyer_pubkey", "buyer_pubkey"),
                    ("seller_pubkey", "seller_pubkey"),
                    ("escrow_spk_hash", "escrow_spk_hash"),
                ):
                    val = getattr(a, flag_name)
                    if val:
                        params[key_name] = val
                for flag_name in ("price_btc_sats", "seller_bond_sats", "buyer_bond_sats", "expiry_height"):
                    val = getattr(a, flag_name)
                    if val is not None:
                        params[flag_name] = val
                if a.route_fact:
                    params["route_fact"] = _load_mesh_json_arg(a.route_fact)
                try:
                    out = mesh.build_cap_fill_lock(**params)
                except TypeError as e:
                    raise mesh.MeshValidationError(f"mesh fill-lock: {e}") from None
                if a.out:
                    _write_out(a.out, mesh.jcs_dumps(out).decode("utf-8") + "\n")
                _print(out)
            elif a.mesh_cmd == "verify":
                obj = _load_mesh_json_arg(a.source)
                if not isinstance(obj, dict):
                    raise mesh.MeshValidationError("mesh verify expects a JSON object")
                if obj.get("schema") == mesh.DELEGATION_TAG or a.action_channel:
                    if not a.action_channel or not a.cap_id or a.amount_sats is None or a.current_height is None:
                        raise mesh.MeshValidationError(
                            "verifying a qwm/delegate/v1 cert requires --action-channel, --cap-id, --amount-sats, and --current-height"
                        )
                    res = mesh.verify_delegation(
                        obj,
                        action_channel=a.action_channel,
                        cap_id=a.cap_id,
                        amount_sats=a.amount_sats,
                        current_height=a.current_height,
                        clearnet_keys=a.clearnet_key,
                        strict=False,
                    )
                else:
                    res = mesh.verify_board_message(
                        obj,
                        now_ts=a.now_ts,
                        current_height=a.current_height,
                        strict=False,
                    )
                _print(res)
                return 0 if res["ok"] else 1
            elif a.mesh_cmd == "delegate":
                if a.verify:
                    cert = _load_mesh_json_arg(a.verify)
                    if not a.action_channel or not a.cap_id or a.amount_sats is None or a.current_height is None:
                        raise mesh.MeshValidationError(
                            "mesh delegate --verify requires --action-channel, --cap-id, --amount-sats, and --current-height"
                        )
                    res = mesh.verify_delegation(
                        cert,
                        action_channel=a.action_channel,
                        cap_id=a.cap_id,
                        amount_sats=a.amount_sats,
                        current_height=a.current_height,
                        clearnet_keys=a.clearnet_key,
                        strict=False,
                    )
                    _print(res)
                    return 0 if res["ok"] else 1
                params = _load_mesh_json_arg(a.params) if a.params else {}
                if not isinstance(params, dict):
                    raise mesh.MeshValidationError("--params must be a JSON object")
                params = dict(params)
                _forbid_cli_seckeys(params)
                if a.k_bond:
                    params["k_bond"] = a.k_bond
                if a.k_session:
                    params["k_session"] = a.k_session
                if a.channel_scope:
                    params["channel_scope"] = a.channel_scope
                if a.cap:
                    params["cap_allowlist"] = list(a.cap)
                if a.max_sats is not None:
                    params["max_sats"] = a.max_sats
                if a.expiry_height is not None:
                    params["expiry_height"] = a.expiry_height
                if a.clearnet_key:
                    params["clearnet_keys"] = list(a.clearnet_key)
                try:
                    out = mesh.build_delegation_cert(**params)
                except TypeError as e:
                    raise mesh.MeshValidationError(f"mesh delegate: {e}") from None
                if a.out:
                    _write_out(a.out, mesh.jcs_dumps(out).decode("utf-8") + "\n")
                _print(out)
            elif a.mesh_cmd == "budget":
                params = _load_mesh_json_arg(a.params) if a.params else {}
                if not isinstance(params, dict):
                    raise mesh.MeshValidationError("--params must be a JSON object")
                params = dict(params)
                _forbid_cli_seckeys(params)
                if a.approver:
                    params["approver"] = a.approver
                if a.max_btc_sats is not None:
                    params["max_btc_sats_per_epoch"] = a.max_btc_sats
                if a.cap:
                    params["allowlisted_cap_ids"] = list(a.cap)
                if a.counterparty:
                    params["allowlisted_counterparties"] = list(a.counterparty)
                if a.expiry_height is not None:
                    params["expiry_height"] = a.expiry_height
                if a.note:
                    params["note"] = a.note
                gate = governance.default_gate()
                try:
                    budget = mesh.SessionBudget.create(gate=gate, **params)
                except TypeError as e:
                    raise mesh.MeshValidationError(f"mesh budget: {e}") from None
                result: dict[str, Any] = {"ok": True, "budget": budget.to_dict()}
                if a.test_spend_sats is not None:
                    spend_cap = a.test_cap or budget.allowlisted_cap_ids[0]
                    spend_cp = a.test_counterparty or budget.allowlisted_counterparties[0]
                    result["spend_check"] = budget.authorize_spend(
                        a.test_spend_sats,
                        cap_id=spend_cap,
                        counterparty=spend_cp,
                        current_height=a.current_height,
                        action=a.action,
                    )
                    result["budget"] = budget.to_dict()
                if a.revoke:
                    result["revocation"] = budget.revoke(a.revoke)
                    result["budget"] = budget.to_dict()
                if a.out:
                    _write_out(a.out, json.dumps(result["budget"], indent=2, sort_keys=True, ensure_ascii=False) + "\n")
                _print(result)
            elif a.mesh_cmd == "read":
                client = mesh.MeshClient(base_url=a.site or None, gate=governance.default_gate())
                res = client.read_board_messages(
                    path=a.path,
                    now_ts=a.now_ts,
                    current_height=a.current_height,
                    fail_closed=not a.allow_partial,
                )
                _print(res)
                return 0 if res["ok"] else 1

        elif a.cmd == "provision":
            if a.prov_cmd == "init":
                bin_manifest = _load_json_arg(a.binary_manifest) if a.binary_manifest else None
                if bin_manifest is not None and not isinstance(bin_manifest, dict):
                    raise provision.ProvisionError("--binary-manifest must be a JSON object")
                caps = list(a.cap) if a.cap else ["qwork.int16.verify"]
                env_prefixes = (
                    "qwfork_",
                    "qwm_",
                    "qwencoin_",
                    "fork_",
                    "auto_",
                    "arm_",
                    "mine",
                    "mining",
                    "spawn",
                    "lease_",
                    "selling_",
                    "spending_",
                    "remote_",
                    "self_",
                    "procreate",
                    "bypass_",
                    "silent_",
                    "force_",
                )
                env_audit: dict[str, str] = {}
                for k, v in os.environ.items():
                    ck = provision._canonical_key_name(k)
                    stripped = ck
                    for ns in ("qwfork_", "qwm_", "qwencoin_", "fork_"):
                        if stripped.startswith(ns):
                            stripped = stripped[len(ns) :]
                            break
                    if (
                        ck in provision._FORBIDDEN_PROVISION_KEYS
                        or stripped in provision._FORBIDDEN_PROVISION_KEYS
                        or ck.startswith(env_prefixes)
                    ):
                        env_audit[k] = v
                        if stripped != ck and stripped in provision._FORBIDDEN_PROVISION_KEYS:
                            env_audit[stripped] = v
                res = provision.provision_node(
                    a.descriptor,
                    a.out,
                    operator_name=a.operator,
                    binary_path=a.binary or None,
                    binary_manifest=bin_manifest,
                    binary_sha256sums=a.binary_sha256sums or None,
                    weight_files=a.weight or None,
                    expected_pcr=a.expected_pcr or None,
                    remote_untrusted_host=bool(a.remote_untrusted_host),
                    allow_unscanned_offline=bool(a.allow_unscanned_offline),
                    channel_scope=a.channel_scope,
                    cap_allowlist=caps,
                    max_sats=a.max_sats,
                    expiry_height=a.expiry_height,
                    gate=governance.default_gate(),
                    env=env_audit or None,
                    overwrite_keys=bool(a.overwrite_keys),
                )
                _print(res)
                return 0 if res["ok"] else 1
            elif a.prov_cmd == "verify":
                res = provision.verify_provisioned_node(a.node_dir)
                _print(res)
                return 0 if res["ok"] else 1
            elif a.prov_cmd == "stop":
                res = provision.stop_node(a.node_dir, reason=a.reason)
                _print(res)
                return 0 if res["ok"] else 1
            elif a.prov_cmd == "status":
                res = provision.node_status(a.node_dir)
                _print(res)
                return 0 if res["ok"] else 1

    except (
        base.BaseRefused,
        site.SiteRefused,
        chains.ChainError,
        rules.RuleError,
        enforce.EnforcementError,
        covenants.CovenantError,
        interop.InteropError,
        crypto.CryptoError,
        mesh.MeshError,
        nosync.VerificationError,
        nosync.RelayError,
        provision.ProvisionError,
        governance.GovernanceError,
        generate.GenerationError,
        OSError,
        ValueError,
    ) as e:
        print(f"qwfork: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
