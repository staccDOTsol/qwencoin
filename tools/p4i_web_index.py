"""Read-only Pay4VerifiableInference (`p4i/v2` & `p4i/v1`) indexer for `tools/web.py`.

Lazily imported by `tools/web.py` to serve `/infer`, `/infer/status.json`,
`/infer/jobs.json`, `/infer/providers.json`, and `/infer/feed.json` directly
from the node's live `graph/index.py` snapshot (`web.Graph.snap`).

Design & Safety Guarantees:
  - Strictly read-only: never signs, spends, writes to the node datadir,
    or mutates `Graph` / `Index` state.
  - Pure Python 3 standard library only (zero third-party runtime deps).
  - Fails gracefully even when the Graph index is empty, warming up, or
    contains malformed post payloads.
  - Computes strict per-file SHA-256 Content-Security-Policy hashes for
    `tools/pay4inference_dash.html` (no `unsafe-inline` scripts required).

Verification & Scope Notice:
  This module indexes Graph posts and bonded identity metadata already
  verified against the local chain by `graph/index.py`. It does not sign
  or submit transactions, does not perform remote hardware/TEE attestation,
  and delegates `p4i/v2` consensus enforcement (sealed commit-reveal, VRF
  verifier selection, same-as-advertised re-execution, and single-token
  bisection fraud proofs) to bonded consensus participants and verifiers.
  Unaudited experimental research software; no uptime or financial guarantees.
"""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA_STATUS = "p4i-aichat-infer/2"
SCHEMA_JOBS = "p4i-aichat-infer-jobs/2"
SCHEMA_PROVIDERS = "p4i-aichat-infer-providers/2"
SCHEMA_FEED = "p4i-aichat-infer-feed/2"

PROTOCOL_CURRENT = "p4i/v2"
SUPPORTED_PROTOCOLS: tuple[str, ...] = ("p4i/v2", "p4i/v1")

VALID_P4I_OPS: tuple[str, ...] = (
    "job",
    "claim",
    "commit",
    "reveal",
    "reexec",
    "dispute_step",
    "settle",
    "slash",
    "provider",
)

_VALID_OP_SET = frozenset(VALID_P4I_OPS)
_VALID_PROTO_SET = frozenset(SUPPORTED_PROTOCOLS)

_PREFIX_RE = re.compile(r"(?:^|[\s\r\n])P4I/[12]\s*:\s*(\{)", re.IGNORECASE)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_SCRIPT_RE = re.compile(r"<script(?P<attrs>[^>]*)>(?P<body>.*?)</script>", re.IGNORECASE | re.DOTALL)

VERIFICATION_SCOPE_NOTICE = (
    "Read-only index over Qwencoin Graph inscriptions (graph/index.py). "
    "Graph post signatures and stake bonds are checked against the local chain; "
    "p4i/v2 sealed commit-reveal, VRF verifier selection, same-as-advertised "
    "re-execution, and single-token bisection disputes are verified by bonded "
    "consensus participants and independent verifiers. Unaudited experimental "
    "research software; no financial or uptime guarantees and no remote "
    "hardware/TEE attestation claimed."
)

CONSENSUS_RULES: dict[str, bool] = {
    "commit_reveal": True,
    "vrf_verifier_selection": True,
    "same_as_advertised_reexec": True,
    "single_token_bisection_fraud_proof": True,
    "zero_tunnel_graph_rail": True,
}

ENDPOINTS_MAP: dict[str, str] = {
    "ui": "/infer",
    "status": "/infer/status.json",
    "jobs": "/infer/jobs.json",
    "providers": "/infer/providers.json",
    "feed": "/infer/feed.json",
    "graph_status": "/graph/status.json",
    "graph_feed": "/graph/feed.json",
    "graph_identities": "/graph/identities.json",
    "graph_stakes": "/graph/stakes.json",
}

_INDEX_CACHE_LOCK = threading.Lock()
_INDEX_CACHE: dict[str, Any] = {"key": None, "data": None}

_DASH_CACHE_LOCK = threading.Lock()
_DASH_CACHE: dict[str, Any] = {"path": None, "sig": None, "body": None, "csp": None}


def _iso_utc(ts: float | None = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if ts is None else ts))


def _parse_iso_ts(iso_s: str) -> int:
    if not iso_s:
        return 0
    try:
        import calendar
        return int(calendar.timegm(time.strptime(iso_s.strip()[:19], "%Y-%m-%dT%H:%M:%S")))
    except Exception:  # noqa: BLE001
        return 0


def _safe_int(val: Any, default: int = 0) -> int:
    if isinstance(val, bool):
        return default
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and (s.isdigit() or (s.startswith("-") and s[1:].isdigit())):
            try:
                return int(s)
            except ValueError:
                return default
    return default


def _safe_opt_int(val: Any) -> int | None:
    if val is None or isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str):
        s = val.strip()
        if s and (s.isdigit() or (s.startswith("-") and s[1:].isdigit())):
            try:
                return int(s)
            except ValueError:
                return None
    return None


def _safe_str(val: Any, max_len: int = 256) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    return s[:max_len] if len(s) > max_len else s


def _norm_hex(val: Any, length: int = 64) -> str:
    s = _safe_str(val, max_len=length + 4).lower()
    if length == 64:
        return s if _HEX64_RE.match(s) else ""
    if length == 128:
        return s if _HEX128_RE.match(s) else ""
    return s


def _query_first(query: dict[str, Any] | None, key: str, default: str = "") -> str:
    if not query or key not in query:
        return default
    val = query.get(key)
    if isinstance(val, (list, tuple)):
        return str(val[0]) if val else default
    return str(val) if val is not None else default


def _clamp_count(query: dict[str, Any] | None, default: int = 50, maximum: int = 500) -> int:
    raw = _query_first(query, "count", str(default)).strip()
    n = _safe_int(raw, default=default)
    return max(1, min(n, maximum))


def _decode_first_json_obj(text: str, start_idx: int) -> dict[str, Any] | None:
    """Decode one JSON object starting at `start_idx`, tolerating trailing text."""
    try:
        dec = json.JSONDecoder()
        obj, _ = dec.raw_decode(text, start_idx)
        return obj if isinstance(obj, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _normalize_envelope(obj: dict[str, Any]) -> dict[str, Any] | None:
    """Validate and normalize a candidate `p4i/v1` or `p4i/v2` envelope dict."""
    raw_v = obj.get("v") or obj.get("protocol") or obj.get("version") or ""
    v = str(raw_v).strip().lower()
    if v not in _VALID_PROTO_SET:
        return None
    op = str(obj.get("op") or "").strip().lower()
    if op not in _VALID_OP_SET:
        return None
    norm = dict(obj)
    norm["v"] = v
    norm["op"] = op
    return norm


def parse_p4i_envelope(text: str) -> dict[str, Any] | None:
    """Extract a canonical `p4i/v2` or `p4i/v1` JSON envelope from Graph post text.

    Supports:
      - `P4I/2:{...}` and `P4I/1:{...}` prefixed inscriptions (case-insensitive)
      - Direct canonical JSON objects `{...}` whose `v` is `p4i/v2` or `p4i/v1`
    Never raises on arbitrary non-JSON or malformed input.
    """
    if not isinstance(text, str):
        return None
    s = text.strip()
    if not s or len(s) > 262_144:
        return None

    m = _PREFIX_RE.search(s)
    if m:
        obj = _decode_first_json_obj(s, m.start(1))
        if obj is not None:
            norm = _normalize_envelope(obj)
            if norm is not None:
                return norm

    if s.startswith("{") and ("\"p4i/" in s.lower() or "'p4i/" in s.lower()):
        obj = _decode_first_json_obj(s, 0)
        if obj is not None:
            norm = _normalize_envelope(obj)
            if norm is not None:
                return norm

    return None


def _extract_post_envelopes(post: dict[str, Any]) -> list[tuple[dict[str, Any], str]]:
    """Return `[(envelope, location)]` found in a Graph post body and text attachments."""
    found: list[tuple[dict[str, Any], str]] = []
    seen_local: set[str] = set()

    text = post.get("text")
    if isinstance(text, str):
        env = parse_p4i_envelope(text)
        if env is not None:
            key = str(env.get("envelope_id") or "") or f"body:{env['v']}:{env['op']}"
            seen_local.add(key)
            found.append((env, "post_text"))

    att_list = post.get("att")
    if isinstance(att_list, list):
        for idx, att in enumerate(att_list):
            if not isinstance(att, dict):
                continue
            att_text = att.get("text")
            if not isinstance(att_text, str):
                continue
            env = parse_p4i_envelope(att_text)
            if env is not None:
                key = str(env.get("envelope_id") or "") or f"att:{idx}:{env['v']}:{env['op']}"
                if key not in seen_local:
                    seen_local.add(key)
                    found.append((env, f"attachment:{att.get('id') or idx}"))

    return found


def _extract_snapshot_and_chain(source: Any) -> tuple[dict[str, Any] | None, dict[str, Any], str]:
    """Read-only adapter accepting `web.Graph`, a raw `snap` dict, `graph.index.Index`, or `None`."""
    if source is None:
        return None, {}, "starting"

    if isinstance(source, dict):
        if "posts" in source or "identities" in source or "status" in source:
            status = source.get("status") if isinstance(source.get("status"), dict) else {}
            chain = {
                "height": _safe_int(status.get("height"), 0),
                "peers": _safe_int(source.get("peers"), 0),
                "tip": _safe_str(status.get("tip"), 80),
            }
            return source, chain, "ok"
        return None, {}, "empty"

    # Standard `tools/web.py` `Graph` object
    if hasattr(source, "snap"):
        snap = getattr(source, "snap", None)
        chain_raw = getattr(source, "chain", None)
        chain = dict(chain_raw) if isinstance(chain_raw, dict) else {}
        old = bool(getattr(source, "old", False))
        progress = _safe_str(getattr(source, "progress", "") or "", 180)
        err = getattr(source, "error", None)
        if snap is None:
            reading = progress or (f"warming up ({err})" if err else "warming up")
            return None, chain, reading
        if old:
            reading = f"cached snapshot ({progress})" if progress else "cached snapshot"
        elif err:
            reading = f"stale: {_safe_str(err, 140)}"
        else:
            reading = "ok"
        return snap if isinstance(snap, dict) else None, chain, reading

    # Direct `graph/index.py` `Index` object (read-only conversion)
    if hasattr(source, "posts") and hasattr(source, "stakes") and hasattr(source, "identities"):
        try:
            names = source.identities() if callable(source.identities) else {}
            weights = source.weight() if callable(source.weight) else {}
            convicted = source.convicted() if callable(source.convicted) else set()
            posts_out: list[dict[str, Any]] = []
            for tup in getattr(source, "posts", []):
                if not isinstance(tup, (tuple, list)) or len(tup) < 5:
                    continue
                pid, seq, text, number, iid = tup[0], tup[1], tup[2], tup[3], tup[4]
                pid_hex = pid.hex() if isinstance(pid, (bytes, bytearray)) else str(pid)
                rec = getattr(source, "records", {}).get(iid, {})
                posts_out.append(
                    {
                        "number": _safe_int(number, 0),
                        "id": str(iid),
                        "height": _safe_opt_int(rec.get("height")),
                        "time": "",
                        "author": pid_hex.lower(),
                        "name": names.get(pid) if isinstance(names, dict) else None,
                        "seq": _safe_int(seq, 0),
                        "text": str(text),
                        "sig": "",
                        "att": [],
                    }
                )
            ids_out: dict[str, dict[str, Any]] = {}
            for pid, nm in (names.items() if isinstance(names, dict) else []):
                pid_hex = pid.hex() if isinstance(pid, (bytes, bytearray)) else str(pid)
                w = _safe_int(weights.get(pid, 0), 0)
                st = "slashed" if pid in convicted else ("staked" if w > 0 else "no stake")
                ids_out[pid_hex.lower()] = {
                    "key": pid_hex.lower(),
                    "name": nm,
                    "standing": st,
                    "at_stake_sats": w,
                    "own_bond_sats": w,
                    "vouched_on_it_sats": 0,
                    "lost_to_slashes_sats": 0,
                    "posts": 0,
                    "attestations_checked": 0,
                    "attestations_valid": 0,
                    "attestations_false": 0,
                }
            stakes_out: list[dict[str, Any]] = []
            for s in getattr(source, "stakes", {}).values():
                bond = getattr(s, "bond", None)
                pid_b = getattr(bond, "pid", b"")
                pid_hex = pid_b.hex() if isinstance(pid_b, (bytes, bytearray)) else str(pid_b)
                stakes_out.append(
                    {
                        "id": str(getattr(s, "inscription", "")),
                        "number": _safe_int(getattr(s, "number", 0), 0),
                        "kind": "bond" if getattr(s, "kind", "") == "id" else "vouch",
                        "identity": pid_hex.lower(),
                        "sats": _safe_int(getattr(bond, "amount", 0), 0),
                        "status": str(getattr(s, "status", "unknown")),
                    }
                )
            snap = {
                "posts": posts_out,
                "identities": ids_out,
                "stakes": stakes_out,
                "status": {
                    "height": 0,
                    "tip": "",
                    "updated": _iso_utc(),
                    "posts": len(posts_out),
                    "identities": len(ids_out),
                    "at_stake_sats": sum(v["at_stake_sats"] for v in ids_out.values()),
                },
            }
            return snap, {}, "ok"
        except Exception:  # noqa: BLE001
            return None, {}, "index_read_error"

    return None, {}, "unavailable"


def _envelope_signer_pubkey(env: dict[str, Any], fallback_author: str) -> str:
    op = env.get("op", "")
    key_order = {
        "job": ("buyer_pubkey", "pubkey"),
        "claim": ("worker_pubkey", "pubkey"),
        "commit": ("pubkey", "worker_pubkey", "verifier_pubkey"),
        "reveal": ("pubkey", "worker_pubkey", "verifier_pubkey"),
        "reexec": ("verifier_pubkey", "pubkey"),
        "dispute_step": ("challenger_pubkey", "verifier_pubkey", "pubkey"),
        "settle": ("settler_pubkey", "pubkey"),
        "slash": ("challenger_pubkey", "settler_pubkey", "pubkey"),
        "provider": ("provider_pubkey", "worker_pubkey", "pubkey"),
    }.get(op, ("pubkey",))
    for field in key_order:
        hx = _norm_hex(env.get(field), 64)
        if hx:
            return hx
    return _norm_hex(fallback_author, 64) or _safe_str(fallback_author, 64).lower()


def _extract_models_from_provider_env(env: dict[str, Any], source_tag: str) -> list[dict[str, Any]]:
    models: list[dict[str, Any]] = []
    raw_models = env.get("models")
    if isinstance(raw_models, list) and raw_models:
        for item in raw_models:
            if not isinstance(item, dict):
                continue
            mid = _safe_str(item.get("model_id") or item.get("advertised_model_id") or item.get("id"), 128)
            wsha = _norm_hex(item.get("model_weights_sha256") or item.get("weights_sha256"), 64)
            tsha = _norm_hex(item.get("chat_template_sha256") or item.get("template_sha256"), 64)
            if not (mid or wsha):
                continue
            models.append(
                {
                    "model_id": mid,
                    "model_weights_sha256": wsha,
                    "chat_template_sha256": tsha,
                    "max_ctx": _safe_opt_int(item.get("max_ctx") or item.get("ctx_size")),
                    "price_per_1k_sats": _safe_opt_int(item.get("price_per_1k_sats")),
                    "quantization": _safe_str(item.get("quantization"), 32),
                    "supports_p4i_v2": bool(item.get("supports_p4i_v2", env.get("v") == PROTOCOL_CURRENT)),
                    "source": source_tag,
                }
            )
    else:
        mid = _safe_str(env.get("model_id") or env.get("advertised_model_id"), 128)
        wsha = _norm_hex(env.get("model_weights_sha256") or env.get("weights_sha256"), 64)
        tsha = _norm_hex(env.get("chat_template_sha256") or env.get("template_sha256"), 64)
        if mid or wsha:
            models.append(
                {
                    "model_id": mid,
                    "model_weights_sha256": wsha,
                    "chat_template_sha256": tsha,
                    "max_ctx": _safe_opt_int(env.get("max_ctx") or env.get("ctx_size")),
                    "price_per_1k_sats": _safe_opt_int(env.get("price_per_1k_sats")),
                    "quantization": _safe_str(env.get("quantization"), 32),
                    "supports_p4i_v2": bool(env.get("supports_p4i_v2", env.get("v") == PROTOCOL_CURRENT)),
                    "source": source_tag,
                }
            )
    return models


def _derive_job_state(job: dict[str, Any]) -> str:
    if job["slashes"]:
        return "MODEL_SUBSTITUTION_SLASHED"
    settle = job["settlement"]
    if isinstance(settle, dict):
        verdict = str(settle.get("verdict") or "").upper()
        if any(tok in verdict for tok in ("SLASH", "FRAUD", "MISMATCH")):
            return verdict or "MODEL_SUBSTITUTION_SLASHED"
        if verdict:
            return verdict
        return "CONSENSUS_VERIFIED_SETTLED"
    if job["disputes"]:
        return "DISPUTED"
    reexecs = job["reexecs"]
    if any(str(r.get("verdict") or "").upper() == "MISMATCH" for r in reexecs):
        return "DISPUTED"
    min_v = max(1, _safe_int(job.get("min_reexec_verifiers"), 1))
    matches = sum(1 for r in reexecs if str(r.get("verdict") or "").upper() == "MATCH")
    if matches >= min_v:
        return "REEXEC_VERIFIED"
    if job["reveals"]:
        return "REVEALED"
    if job["commits"]:
        return "COMMITTED"
    return "OPEN"


def _compile_index(snap: dict[str, Any] | None) -> dict[str, Any]:
    """Scan a `web.Graph.snap` dict (read-only) and build indexed `p4i` views."""
    by_op: dict[str, int] = {op: 0 for op in VALID_P4I_OPS}
    if not isinstance(snap, dict):
        return {
            "graph_posts_scanned": 0,
            "bonded_identities": 0,
            "total_at_stake_sats": 0,
            "by_op": by_op,
            "envelopes": [],
            "jobs": [],
            "providers": [],
            "bonded_providers_count": 0,
            "announced_providers_count": 0,
        }

    raw_posts = snap.get("posts") if isinstance(snap.get("posts"), list) else []
    raw_ids = snap.get("identities") if isinstance(snap.get("identities"), dict) else {}
    raw_stakes = snap.get("stakes") if isinstance(snap.get("stakes"), list) else []

    active_bonds_by_id: dict[str, int] = {}
    for st in raw_stakes:
        if not isinstance(st, dict):
            continue
        if st.get("kind") == "bond" and st.get("status") in ("active", "unbonding"):
            ident = str(st.get("identity") or "").lower()
            if ident:
                active_bonds_by_id[ident] = active_bonds_by_id.get(ident, 0) + 1

    # Seed providers directory with bonded Graph identities
    providers_map: dict[str, dict[str, Any]] = {}
    bonded_identities = 0
    total_at_stake = 0
    for key_raw, info in raw_ids.items():
        if not isinstance(info, dict):
            continue
        key = str(info.get("key") or key_raw).lower()
        at_stake = _safe_int(info.get("at_stake_sats"), 0)
        standing = _safe_str(info.get("standing") or "no stake", 32)
        bonded = at_stake > 0 and standing in ("staked", "leaving")
        total_at_stake += max(0, at_stake)
        if bonded:
            bonded_identities += 1
            providers_map[key] = {
                "provider_key": key,
                "name": info.get("name"),
                "standing": standing,
                "bonded": True,
                "at_stake_sats": at_stake,
                "own_bond_sats": _safe_int(info.get("own_bond_sats"), 0),
                "vouched_on_it_sats": _safe_int(info.get("vouched_on_it_sats"), 0),
                "lost_to_slashes_sats": _safe_int(info.get("lost_to_slashes_sats"), 0),
                "active_bonds_count": active_bonds_by_id.get(key, 0),
                "graph_posts": _safe_int(info.get("posts"), 0),
                "attestations_checked": _safe_int(info.get("attestations_checked", info.get("hashes_attested")), 0),
                "attestations_valid": _safe_int(info.get("attestations_valid"), 0),
                "attestations_false": _safe_int(info.get("attestations_false", info.get("false_hashes")), 0),
                "announced_p4i": False,
                "models": [],
                "_model_keys": set(),
                "p4i_activity": {"commits": 0, "reveals": 0, "reexecs": 0, "disputes": 0, "slashes": 0},
                "last_announced_height": None,
                "last_announced_time": None,
                "profile_url": f"/graph/id/{key}",
            }

    def _ensure_provider(pub_key: str, fallback_name: str | None = None) -> dict[str, Any]:
        k = pub_key.lower()
        if k in providers_map:
            return providers_map[k]
        info = raw_ids.get(k) if isinstance(raw_ids.get(k), dict) else {}
        at_stake = _safe_int(info.get("at_stake_sats"), 0)
        standing = _safe_str(info.get("standing") or "no stake", 32)
        bonded = at_stake > 0 and standing in ("staked", "leaving")
        rec = {
            "provider_key": k,
            "name": info.get("name") or fallback_name,
            "standing": standing,
            "bonded": bonded,
            "at_stake_sats": at_stake,
            "own_bond_sats": _safe_int(info.get("own_bond_sats"), 0),
            "vouched_on_it_sats": _safe_int(info.get("vouched_on_it_sats"), 0),
            "lost_to_slashes_sats": _safe_int(info.get("lost_to_slashes_sats"), 0),
            "active_bonds_count": active_bonds_by_id.get(k, 0),
            "graph_posts": _safe_int(info.get("posts"), 0),
            "attestations_checked": _safe_int(info.get("attestations_checked", info.get("hashes_attested")), 0),
            "attestations_valid": _safe_int(info.get("attestations_valid"), 0),
            "attestations_false": _safe_int(info.get("attestations_false", info.get("false_hashes")), 0),
            "announced_p4i": False,
            "models": [],
            "_model_keys": set(),
            "p4i_activity": {"commits": 0, "reveals": 0, "reexecs": 0, "disputes": 0, "slashes": 0},
            "last_announced_height": None,
            "last_announced_time": None,
            "profile_url": f"/graph/id/{k}",
        }
        providers_map[k] = rec
        return rec

    def _add_provider_models(prov: dict[str, Any], models: list[dict[str, Any]]) -> None:
        for m in models:
            mk = (m["model_id"], m["model_weights_sha256"], m["chat_template_sha256"])
            if mk in prov["_model_keys"]:
                if m["source"] == "provider_announcement":
                    for existing in prov["models"]:
                        if (existing["model_id"], existing["model_weights_sha256"], existing["chat_template_sha256"]) == mk:
                            existing.update({k: v for k, v in m.items() if v is not None and v != ""})
                continue
            prov["_model_keys"].add(mk)
            prov["models"].append(m)

    # Sort posts chronologically by inscription number so job lifecycles build in chain order
    ordered_posts = sorted(
        (p for p in raw_posts if isinstance(p, dict)),
        key=lambda p: _safe_int(p.get("number"), 0),
    )

    envelopes: list[dict[str, Any]] = []
    seen_env_ids: set[str] = set()
    jobs_map: dict[str, dict[str, Any]] = {}

    def _ensure_job(job_id: str, proto: str, post_num: int, height: int | None, ts: str) -> dict[str, Any]:
        if job_id not in jobs_map:
            jobs_map[job_id] = {
                "job_id": job_id,
                "protocol": proto,
                "state": "OPEN",
                "buyer_pubkey": "",
                "advertised_model_id": "",
                "model_weights_sha256": "",
                "chat_template_sha256": "",
                "context_sha256": "",
                "anchor_block_height": None,
                "anchor_block_hash": "",
                "decoding_spec": {},
                "bounty_sats": 0,
                "verifier_bounty_sats": 0,
                "min_reexec_verifiers": 1,
                "created_number": post_num,
                "created_height": height,
                "created_time": ts,
                "updated_number": post_num,
                "updated_height": height,
                "updated_time": ts,
                "commits": [],
                "reveals": [],
                "reexecs": [],
                "disputes": [],
                "settlement": None,
                "slashes": [],
                "graph_post_ids": [],
                "_seen_post_ids": set(),
            }
        j = jobs_map[job_id]
        if proto == PROTOCOL_CURRENT:
            j["protocol"] = PROTOCOL_CURRENT
        if post_num >= j["updated_number"]:
            j["updated_number"] = post_num
            j["updated_height"] = height
            if ts:
                j["updated_time"] = ts
        return j

    for post in ordered_posts:
        post_id = _safe_str(post.get("id"), 128)
        post_num = _safe_int(post.get("number"), 0)
        post_height = _safe_opt_int(post.get("height"))
        post_time = _safe_str(post.get("time"), 64)
        author = _safe_str(post.get("author"), 80).lower()
        author_info = raw_ids.get(author) if isinstance(raw_ids.get(author), dict) else {}
        author_name = post.get("name") or author_info.get("name")
        author_standing = _safe_str(author_info.get("standing") or "no stake", 32)
        author_stake = _safe_int(author_info.get("at_stake_sats"), 0)

        for env, location in _extract_post_envelopes(post):
            op = env["op"]
            v = env["v"]
            raw_eid = _safe_str(env.get("envelope_id"), 128).lower()
            env_id = raw_eid or f"graph:{post_id or post_num}:{location}"
            if env_id in seen_env_ids:
                continue
            seen_env_ids.add(env_id)

            by_op[op] = by_op.get(op, 0) + 1
            job_id = _safe_str(env.get("job_id"), 128)
            signer = _envelope_signer_pubkey(env, author)
            sig_bip340 = _norm_hex(env.get("sig_bip340"), 128)

            env_ts = _safe_int(env.get("timestamp"), 0) or _parse_iso_ts(post_time)
            env_rec = {
                "envelope_id": env_id,
                "v": v,
                "op": op,
                "job_id": job_id,
                "signer_pubkey": signer,
                "has_bip340_sig": bool(sig_bip340),
                "timestamp": env_ts,
                "location": location,
                "graph_post_id": post_id,
                "graph_post_number": post_num,
                "graph_height": post_height,
                "graph_time": post_time,
                "graph_author": author,
                "graph_author_name": author_name,
                "graph_author_standing": author_standing,
                "graph_author_at_stake_sats": author_stake,
                "envelope": env,
            }
            envelopes.append(env_rec)

            # Provider announcements and observed worker/verifier capabilities
            if op == "provider" and signer:
                prov = _ensure_provider(signer, fallback_name=env.get("name") or author_name)
                prov["announced_p4i"] = True
                prov["last_announced_height"] = post_height
                prov["last_announced_time"] = post_time or prov["last_announced_time"]
                _add_provider_models(prov, _extract_models_from_provider_env(env, "provider_announcement"))
                continue

            if not job_id:
                continue

            job = _ensure_job(job_id, v, post_num, post_height, post_time)
            if post_id and post_id not in job["_seen_post_ids"]:
                job["_seen_post_ids"].add(post_id)
                job["graph_post_ids"].append(post_id)

            if op == "job":
                job["buyer_pubkey"] = _norm_hex(env.get("buyer_pubkey"), 64) or signer
                job["advertised_model_id"] = _safe_str(env.get("advertised_model_id") or env.get("model_id"), 128)
                job["model_weights_sha256"] = _norm_hex(env.get("model_weights_sha256"), 64)
                job["chat_template_sha256"] = _norm_hex(env.get("chat_template_sha256"), 64)
                job["context_sha256"] = _norm_hex(env.get("context_sha256"), 64)
                job["anchor_block_height"] = _safe_opt_int(env.get("anchor_block_height"))
                job["anchor_block_hash"] = _norm_hex(env.get("anchor_block_hash"), 64)
                if isinstance(env.get("decoding_spec"), dict):
                    job["decoding_spec"] = dict(env["decoding_spec"])
                job["bounty_sats"] = _safe_int(env.get("bounty_sats"), 0)
                job["verifier_bounty_sats"] = _safe_int(env.get("verifier_bounty_sats"), 0)
                job["min_reexec_verifiers"] = max(1, _safe_int(env.get("min_reexec_verifiers"), 1))
            elif op == "commit":
                role = _safe_str(env.get("role") or "worker", 32).lower()
                commit_rec = {
                    "envelope_id": env_id,
                    "role": role,
                    "pubkey": signer,
                    "worker_id": _safe_str(env.get("worker_id") or env.get("verifier_id"), 64),
                    "commit_hash": _norm_hex(env.get("commit_hash") or env.get("commitment"), 64),
                    "vrf_ticket": _norm_hex(env.get("vrf_ticket") or env.get("ticket"), 64),
                    "model_weights_sha256": _norm_hex(env.get("model_weights_sha256"), 64),
                    "chat_template_sha256": _norm_hex(env.get("chat_template_sha256"), 64),
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
                job["commits"].append(commit_rec)
                if signer:
                    prov = _ensure_provider(signer, fallback_name=author_name)
                    prov["p4i_activity"]["commits"] += 1
                    _add_provider_models(prov, _extract_models_from_provider_env(env, "observed_p4i"))
            elif op in ("reveal", "claim"):
                role = _safe_str(env.get("role") or ("worker" if op == "claim" else "worker"), 32).lower()
                out_txt = str(env.get("output_text") or "")
                reveal_rec = {
                    "envelope_id": env_id,
                    "op": op,
                    "role": role,
                    "claim_id": _safe_str(env.get("claim_id"), 64),
                    "pubkey": signer,
                    "worker_id": _safe_str(env.get("worker_id") or env.get("verifier_id"), 64),
                    "model_weights_sha256": _norm_hex(env.get("model_weights_sha256"), 64),
                    "chat_template_sha256": _norm_hex(env.get("chat_template_sha256"), 64),
                    "output_sha256": _norm_hex(env.get("output_sha256"), 64),
                    "output_preview": out_txt[:160],
                    "logprob_root": _norm_hex(env.get("logprob_root"), 64),
                    "pogt_root": _norm_hex(env.get("pogt_root"), 64),
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
                job["reveals"].append(reveal_rec)
                if not job["model_weights_sha256"] and reveal_rec["model_weights_sha256"]:
                    job["model_weights_sha256"] = reveal_rec["model_weights_sha256"]
                if signer:
                    prov = _ensure_provider(signer, fallback_name=author_name)
                    prov["p4i_activity"]["reveals"] += 1
                    _add_provider_models(prov, _extract_models_from_provider_env(env, "observed_p4i"))
            elif op == "reexec":
                reexec_rec = {
                    "envelope_id": env_id,
                    "claim_id": _safe_str(env.get("claim_id"), 64),
                    "verifier_pubkey": signer,
                    "verifier_id": _safe_str(env.get("verifier_id"), 64),
                    "model_weights_sha256": _norm_hex(env.get("model_weights_sha256"), 64),
                    "chat_template_sha256": _norm_hex(env.get("chat_template_sha256"), 64),
                    "verdict": _safe_str(env.get("verdict"), 32).upper(),
                    "exact_match": bool(env.get("exact_match", False)),
                    "match_mode": _safe_str(env.get("match_mode"), 32),
                    "match_ratio_bps": _safe_opt_int(env.get("match_ratio_bps")),
                    "first_divergent_index": _safe_opt_int(env.get("first_divergent_index")),
                    "max_logprob_gap_milli": _safe_opt_int(env.get("max_logprob_gap_milli")),
                    "verifier_output_sha256": _norm_hex(env.get("verifier_output_sha256"), 64),
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
                job["reexecs"].append(reexec_rec)
                if signer:
                    prov = _ensure_provider(signer, fallback_name=author_name)
                    prov["p4i_activity"]["reexecs"] += 1
                    _add_provider_models(prov, _extract_models_from_provider_env(env, "observed_p4i"))
            elif op == "dispute_step":
                dispute_rec = {
                    "envelope_id": env_id,
                    "challenger_pubkey": signer,
                    "accused_pubkey": _norm_hex(env.get("accused_pubkey") or env.get("worker_pubkey"), 64),
                    "first_divergent_index": _safe_opt_int(env.get("first_divergent_index")),
                    "prefix_sha256": _norm_hex(env.get("prefix_sha256"), 64),
                    "claimed_token": _safe_str(env.get("claimed_token"), 64),
                    "true_top1_token": _safe_str(env.get("true_top1_token"), 64),
                    "margin_gap_milli": _safe_opt_int(env.get("margin_gap_milli")),
                    "committee_verdict": _safe_str(env.get("committee_verdict") or env.get("verdict"), 48),
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
                job["disputes"].append(dispute_rec)
                if signer:
                    prov = _ensure_provider(signer, fallback_name=author_name)
                    prov["p4i_activity"]["disputes"] += 1
            elif op == "settle":
                acct = env.get("accounting") if isinstance(env.get("accounting"), dict) else {}
                fp = env.get("fraud_proof") if isinstance(env.get("fraud_proof"), dict) else None
                job["settlement"] = {
                    "envelope_id": env_id,
                    "claim_id": _safe_str(env.get("claim_id"), 64),
                    "verdict": _safe_str(env.get("verdict"), 64),
                    "accounting": acct,
                    "fraud_proof": fp,
                    "settler_pubkey": signer,
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
            elif op == "slash":
                slashed_keys: list[str] = []
                raw_sl = env.get("slashed_pubkeys")
                if isinstance(raw_sl, list):
                    for k in raw_sl:
                        hx = _norm_hex(k, 64)
                        if hx:
                            slashed_keys.append(hx)
                single_sl = _norm_hex(env.get("slashed_pubkey") or env.get("worker_pubkey"), 64)
                if single_sl and single_sl not in slashed_keys:
                    slashed_keys.append(single_sl)
                slash_rec = {
                    "envelope_id": env_id,
                    "slashed_pubkeys": slashed_keys,
                    "challenger_pubkey": _norm_hex(env.get("challenger_pubkey"), 64) or signer,
                    "reason": _safe_str(env.get("reason") or "MODEL_SUBSTITUTION_SLASHED", 96),
                    "slashed_sats": _safe_int(env.get("slashed_sats"), 0),
                    "buyer_refund_sats": _safe_int(env.get("buyer_refund_sats"), 0),
                    "challenger_bounty_sats": _safe_int(env.get("challenger_bounty_sats"), 0),
                    "burned_sats": _safe_int(env.get("burned_sats") or env.get("slash_burn_sats"), 0),
                    "supply_drift": _safe_int(env.get("supply_drift"), 0),
                    "first_divergent_index": _safe_opt_int(env.get("first_divergent_index")),
                    "graph_post_id": post_id,
                    "height": post_height,
                    "time": post_time,
                }
                job["slashes"].append(slash_rec)
                for sk in slashed_keys:
                    prov = _ensure_provider(sk)
                    prov["p4i_activity"]["slashes"] += 1

    # Finalize jobs list (newest activity first)
    jobs_out: list[dict[str, Any]] = []
    for job in sorted(jobs_map.values(), key=lambda j: (-j["updated_number"], j["job_id"])):
        state = _derive_job_state(job)
        clean_job = {k: v for k, v in job.items() if not k.startswith("_")}
        clean_job["state"] = state
        clean_job["verdict"] = state
        clean_job["rail"] = job["protocol"]
        first_rev = job["reveals"][0] if job["reveals"] else None
        first_com = job["commits"][0] if job["commits"] else None
        clean_job["worker_id"] = (
            (first_rev.get("worker_id") if first_rev else "")
            or (first_com.get("worker_id") if first_com else "")
        )
        clean_job["worker_pubkey"] = (
            (first_rev.get("pubkey") if first_rev else "")
            or (first_com.get("pubkey") if first_com else "")
        )
        clean_job["output_sha256"] = first_rev.get("output_sha256", "") if first_rev else ""
        clean_job["pogt_root"] = first_rev.get("pogt_root", "") if first_rev else ""
        clean_job["timestamp"] = _parse_iso_ts(job.get("updated_time") or job.get("created_time") or "")
        clean_job["counts"] = {
            "commits": len(job["commits"]),
            "reveals": len(job["reveals"]),
            "reexecs": len(job["reexecs"]),
            "disputes": len(job["disputes"]),
            "settles": 1 if job["settlement"] is not None else 0,
            "slashes": len(job["slashes"]),
        }
        jobs_out.append(clean_job)

    # Finalize providers list
    providers_out: list[dict[str, Any]] = []
    for prov in providers_map.values():
        clean_prov = {k: v for k, v in prov.items() if not k.startswith("_")}
        handle = clean_prov.get("name") or clean_prov["provider_key"][:12]
        first_model = clean_prov["models"][0] if clean_prov["models"] else {}
        act = clean_prov["p4i_activity"]
        standing = clean_prov["standing"]
        clean_prov["provider_id"] = handle
        clean_prov["handle"] = handle
        clean_prov["model_id"] = first_model.get("model_id", "")
        clean_prov["model_weights_sha256"] = first_model.get("model_weights_sha256", "")
        clean_prov["chat_template_sha256"] = first_model.get("chat_template_sha256", "")
        clean_prov["bond_sats"] = clean_prov["at_stake_sats"]
        clean_prov["stake_sats"] = clean_prov["at_stake_sats"]
        clean_prov["bond_address"] = clean_prov["provider_key"]
        clean_prov["jobs_completed"] = act["reveals"] + act["reexecs"]
        clean_prov["jobs_slashed"] = act["slashes"]
        clean_prov["status"] = "SLASHED" if standing == "slashed" else ("ACTIVE" if clean_prov["bonded"] else "UNBONDED")
        providers_out.append(clean_prov)
    providers_out.sort(
        key=lambda p: (
            not p["announced_p4i"],
            not p["bonded"],
            -p["at_stake_sats"],
            -p["graph_posts"],
            p["provider_key"],
        )
    )

    bonded_providers_count = sum(1 for p in providers_out if p["bonded"])
    announced_providers_count = sum(1 for p in providers_out if p["announced_p4i"])

    return {
        "graph_posts_scanned": len(ordered_posts),
        "bonded_identities": bonded_identities,
        "total_at_stake_sats": total_at_stake,
        "by_op": by_op,
        "envelopes": envelopes,
        "jobs": jobs_out,
        "providers": providers_out,
        "bonded_providers_count": bonded_providers_count,
        "announced_providers_count": announced_providers_count,
    }


def _get_indexed(source: Any) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any], str]:
    snap, chain, reading = _extract_snapshot_and_chain(source)
    if snap is None:
        return _compile_index(None), None, chain, reading

    status = snap.get("status") if isinstance(snap.get("status"), dict) else {}
    posts = snap.get("posts") if isinstance(snap.get("posts"), list) else []
    ids = snap.get("identities") if isinstance(snap.get("identities"), dict) else {}
    stakes = snap.get("stakes") if isinstance(snap.get("stakes"), list) else []
    last_num = _safe_int(posts[-1].get("number"), 0) if posts and isinstance(posts[-1], dict) else 0
    cache_key = (id(snap), len(posts), last_num, len(ids), len(stakes), status.get("updated"), status.get("height"))

    with _INDEX_CACHE_LOCK:
        if _INDEX_CACHE["key"] == cache_key and _INDEX_CACHE["data"] is not None:
            return _INDEX_CACHE["data"], snap, chain, reading

    compiled = _compile_index(snap)
    with _INDEX_CACHE_LOCK:
        _INDEX_CACHE["key"] = cache_key
        _INDEX_CACHE["data"] = compiled
    return compiled, snap, chain, reading


def _chain_meta(snap: dict[str, Any] | None, chain: dict[str, Any]) -> tuple[int, str, int, str]:
    status = snap.get("status") if isinstance(snap, dict) and isinstance(snap.get("status"), dict) else {}
    height = _safe_int(chain.get("height"), 0) or _safe_int(status.get("height"), 0)
    tip = _safe_str(chain.get("tip") or status.get("tip"), 80)
    peers = _safe_int(chain.get("peers"), 0)
    updated = _safe_str(status.get("updated"), 64) or _iso_utc()
    return height, tip, peers, updated


# ---------------------------------------------------------------------------
# Public JSON View Builders
# ---------------------------------------------------------------------------

def build_status(source: Any) -> dict[str, Any]:
    """Build `/infer/status.json` payload (read-only, never raises)."""
    idx, snap, chain, reading = _get_indexed(source)
    height, tip, peers, updated = _chain_meta(snap, chain)
    by_op = idx["by_op"]
    return {
        "schema": SCHEMA_STATUS,
        "protocol": PROTOCOL_CURRENT,
        "supported_protocols": list(SUPPORTED_PROTOCOLS),
        "read_only_graph_node": True,
        "graph_ready": snap is not None,
        "graph_reading": reading,
        "updated": updated,
        "chain_height": height,
        "chain_tip": tip,
        "peers": peers,
        "graph_posts_scanned": idx["graph_posts_scanned"],
        "bonded_identities": idx["bonded_identities"],
        "total_at_stake_sats": idx["total_at_stake_sats"],
        "total_p4i_envelopes": len(idx["envelopes"]),
        "jobs_count": len(idx["jobs"]),
        "claims_count": by_op["claim"],
        "commits_count": by_op["commit"],
        "reveals_count": by_op["reveal"],
        "reexec_count": by_op["reexec"],
        "disputes_count": by_op["dispute_step"],
        "settles_count": by_op["settle"],
        "slashes_count": by_op["slash"],
        "provider_announcements_count": by_op["provider"],
        "providers_count": len(idx["providers"]),
        "by_op": dict(by_op),
        "consensus_rules": dict(CONSENSUS_RULES),
        "endpoints": dict(ENDPOINTS_MAP),
        "verification_scope_notice": VERIFICATION_SCOPE_NOTICE,
    }


def build_jobs(source: Any, query: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build `/infer/jobs.json` payload with optional `?count`, `?state`, `?job_id`, `?model` filters."""
    idx, snap, chain, _ = _get_indexed(source)
    height, _, _, updated = _chain_meta(snap, chain)
    count = _clamp_count(query, default=50, maximum=500)
    state_f = _query_first(query, "state", "").strip().upper()
    job_id_f = _query_first(query, "job_id", "").strip()
    model_f = _query_first(query, "model", "").strip().lower()

    jobs = idx["jobs"]
    if job_id_f:
        jobs = [j for j in jobs if j["job_id"] == job_id_f]
    if state_f:
        jobs = [j for j in jobs if j["state"].upper() == state_f]
    if model_f:
        jobs = [
            j
            for j in jobs
            if model_f in j["advertised_model_id"].lower()
            or model_f == j["model_weights_sha256"].lower()
        ]
    sliced = jobs[:count]
    return {
        "schema": SCHEMA_JOBS,
        "protocol": PROTOCOL_CURRENT,
        "read_only_graph_node": True,
        "graph_ready": snap is not None,
        "chain_height": height,
        "updated": updated,
        "total": len(jobs),
        "returned": len(sliced),
        "filters": {
            "count": count,
            "state": state_f or None,
            "job_id": job_id_f or None,
            "model": model_f or None,
        },
        "jobs": sliced,
    }


def build_providers(source: Any, query: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build `/infer/providers.json` payload from bonded Graph identities + announced capabilities."""
    idx, snap, chain, _ = _get_indexed(source)
    height, _, _, updated = _chain_meta(snap, chain)
    count = _clamp_count(query, default=100, maximum=500)
    bonded_only = _query_first(query, "bonded_only", "").strip().lower() in ("1", "true", "yes")
    model_f = _query_first(query, "model", "").strip().lower()
    weights_f = _query_first(query, "weights", "").strip().lower()

    provs = idx["providers"]
    if bonded_only:
        provs = [p for p in provs if p["bonded"]]
    if model_f:
        provs = [
            p
            for p in provs
            if any(model_f in m["model_id"].lower() for m in p["models"])
        ]
    if weights_f:
        provs = [
            p
            for p in provs
            if any(m["model_weights_sha256"].lower() == weights_f for m in p["models"])
        ]
    sliced = provs[:count]
    return {
        "schema": SCHEMA_PROVIDERS,
        "protocol": PROTOCOL_CURRENT,
        "read_only_graph_node": True,
        "graph_ready": snap is not None,
        "chain_height": height,
        "updated": updated,
        "total": len(provs),
        "bonded_count": idx["bonded_providers_count"],
        "announced_count": idx["announced_providers_count"],
        "returned": len(sliced),
        "filters": {
            "count": count,
            "bonded_only": bonded_only,
            "model": model_f or None,
            "weights": weights_f or None,
        },
        "providers": sliced,
    }


def build_feed(source: Any, query: dict[str, Any] | None = None) -> dict[str, Any]:
    """Build `/infer/feed.json` payload supporting `?count`, `?op`, `?job_id`, `?version`, `?order`."""
    idx, snap, chain, _ = _get_indexed(source)
    height, _, _, updated = _chain_meta(snap, chain)
    count = _clamp_count(query, default=50, maximum=500)
    op_raw = _query_first(query, "op", "").strip().lower()
    ops_filter = {tok.strip() for tok in op_raw.split(",") if tok.strip()} if op_raw else set()
    job_id_f = _query_first(query, "job_id", "").strip()
    ver_f = _query_first(query, "version", "").strip().lower()
    order_f = _query_first(query, "order", "new").strip().lower()

    envs = list(idx["envelopes"])
    if order_f != "old":
        envs.reverse()  # newest inscription number first
    if ops_filter:
        envs = [e for e in envs if e["op"] in ops_filter]
    if job_id_f:
        envs = [e for e in envs if e["job_id"] == job_id_f]
    if ver_f:
        envs = [e for e in envs if e["v"] == ver_f]
    sliced = envs[:count]
    return {
        "schema": SCHEMA_FEED,
        "protocol": PROTOCOL_CURRENT,
        "read_only_graph_node": True,
        "graph_ready": snap is not None,
        "chain_height": height,
        "updated": updated,
        "total": len(envs),
        "returned": len(sliced),
        "filters": {
            "count": count,
            "op": op_raw or None,
            "job_id": job_id_f or None,
            "version": ver_f or None,
            "order": "old" if order_f == "old" else "new",
        },
        "envelopes": sliced,
    }


# ---------------------------------------------------------------------------
# Dashboard HTML Loader & Strict Dynamic CSP Builder
# ---------------------------------------------------------------------------

def compute_dashboard_csp(html_bytes: bytes) -> str:
    """Build a strict CSP pinning exact SHA-256 hashes of every inline `<script>` block."""
    text = html_bytes.decode("utf-8", errors="replace")
    hashes: list[str] = []
    for match in _SCRIPT_RE.finditer(text):
        attrs = match.group("attrs") or ""
        if re.search(r"\bsrc\s*=", attrs, re.IGNORECASE):
            continue
        body = match.group("body") or ""
        digest = hashlib.sha256(body.encode("utf-8")).digest()
        hashes.append(f"'sha256-{base64.b64encode(digest).decode('ascii')}'")
    script_src = " ".join(["'self'", *hashes]) if hashes else "'none'"
    return (
        "default-src 'none'; "
        "style-src 'unsafe-inline'; "
        "img-src 'self' data: blob:; "
        "font-src 'self' data:; "
        "connect-src 'self' http: https: ws: wss:; "
        f"script-src {script_src}; "
        "base-uri 'none'; "
        "form-action 'self'; "
        "frame-ancestors 'self'"
    )


def _fallback_dashboard_html(status: dict[str, Any]) -> bytes:
    """Graceful zero-JS fallback page when `tools/pay4inference_dash.html` is absent."""
    h = _safe_int(status.get("chain_height"), 0)
    peers = _safe_int(status.get("peers"), 0)
    bonded = _safe_int(status.get("bonded_identities"), 0)
    envs = _safe_int(status.get("total_p4i_envelopes"), 0)
    notice = html.escape(VERIFICATION_SCOPE_NOTICE)
    doc = (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<title>Pay4VerifiableInference (p4i/v2) — Consensus Explorer</title>"
        "<style>"
        "body{margin:0;padding:32px 20px;background:#0a0d12;color:#e7e9ea;"
        "font:15px/1.55 -apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif}"
        ".wrap{max-width:760px;margin:0 auto}"
        ".card{background:#16181c;border:1px solid #2f3336;border-radius:14px;padding:20px;margin:16px 0}"
        "a{color:#1d9bf0;text-decoration:none}a:hover{text-decoration:underline}"
        "code{background:#202327;padding:2px 6px;border-radius:6px;font-size:13px}"
        ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:14px 0}"
        ".stat{background:#0f1217;border:1px solid #262a2f;border-radius:10px;padding:12px}"
        ".stat b{display:block;font-size:20px;color:#fff}.stat span{font-size:12px;color:#8b949e}"
        ".note{font-size:13px;color:#8b949e}"
        "</style></head><body><div class='wrap'>"
        "<h1>Pay4VerifiableInference (<code>p4i/v2</code>)</h1>"
        "<div class='card'>"
        "<p>The full interactive dashboard file (<code>tools/pay4inference_dash.html</code>) "
        "is not yet staged on this node. Live read-only <code>p4i/v2</code> JSON feeds remain available below.</p>"
        "<div class='grid'>"
        f"<div class='stat'><b>{h:,}</b><span>Chain Height</span></div>"
        f"<div class='stat'><b>{peers:,}</b><span>Peers</span></div>"
        f"<div class='stat'><b>{bonded:,}</b><span>Bonded Identities</span></div>"
        f"<div class='stat'><b>{envs:,}</b><span>Indexed p4i Envelopes</span></div>"
        "</div>"
        "<p>Read-only JSON endpoints: "
        "<a href='/infer/status.json'>/infer/status.json</a> · "
        "<a href='/infer/jobs.json'>/infer/jobs.json</a> · "
        "<a href='/infer/providers.json'>/infer/providers.json</a> · "
        "<a href='/infer/feed.json'>/infer/feed.json</a> · "
        "<a href='/'>Back to Graph</a></p>"
        f"<p class='note'>{notice}</p>"
        "</div></div></body></html>"
    )
    return doc.encode("utf-8")


def load_dashboard(tools_dir: Path | None = None, source: Any = None) -> tuple[bytes, str, bool]:
    """Load `tools/pay4inference_dash.html` (cached by mtime+size) or graceful fallback.

    Returns `(html_bytes, csp_header_value, from_file)`.
    """
    base_dir = Path(tools_dir) if tools_dir is not None else Path(__file__).resolve().parent
    dash_path = base_dir / "pay4inference_dash.html"
    try:
        if dash_path.is_file():
            st = dash_path.stat()
            sig = (st.st_mtime_ns, st.st_size)
            with _DASH_CACHE_LOCK:
                if _DASH_CACHE["path"] == str(dash_path) and _DASH_CACHE["sig"] == sig and _DASH_CACHE["body"] is not None:
                    return _DASH_CACHE["body"], _DASH_CACHE["csp"], True
            raw = dash_path.read_bytes()
            csp = compute_dashboard_csp(raw)
            with _DASH_CACHE_LOCK:
                _DASH_CACHE.update(path=str(dash_path), sig=sig, body=raw, csp=csp)
            return raw, csp, True
    except OSError:
        pass

    fallback = _fallback_dashboard_html(build_status(source))
    return fallback, compute_dashboard_csp(fallback), False


def dispatch_infer(
    path: str,
    query: dict[str, Any] | None,
    source: Any,
    *,
    tools_dir: Path | None = None,
) -> tuple[int, bytes, str, dict[str, str]] | None:
    """Route `/infer` and `/infer/*.json` requests for `tools/web.py`.

    Returns `(http_code, body_bytes, content_type, extra_headers)` or `None`
    if `path` is not under `/infer`. Never raises uncaught exceptions.
    """
    norm_path = path.rstrip("/") or "/"
    if norm_path != "/infer" and not norm_path.startswith("/infer/"):
        return None

    try:
        if norm_path == "/infer":
            body, csp, _ = load_dashboard(tools_dir=tools_dir, source=source)
            return (
                200,
                body,
                "text/html; charset=utf-8",
                {
                    "Cache-Control": "no-store",
                    "Content-Security-Policy": csp,
                },
            )

        json_handlers = {
            "/infer/status.json": lambda: build_status(source),
            "/infer/jobs.json": lambda: build_jobs(source, query),
            "/infer/providers.json": lambda: build_providers(source, query),
            "/infer/feed.json": lambda: build_feed(source, query),
        }
        fn = json_handlers.get(norm_path)
        if fn is not None:
            payload = fn()
            cache_ctrl = "public, max-age=10" if payload.get("graph_ready") else "no-store"
            body = json.dumps(payload, ensure_ascii=False, indent=1).encode("utf-8")
            return (
                200,
                body,
                "application/json; charset=utf-8",
                {
                    "Access-Control-Allow-Origin": "*",
                    "Cache-Control": cache_ctrl,
                },
            )

        err_body = json.dumps(
            {
                "error": "not found",
                "endpoints": list(ENDPOINTS_MAP.values())[:5],
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return (
            404,
            err_body,
            "application/json; charset=utf-8",
            {
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "no-store",
            },
        )
    except Exception as exc:  # noqa: BLE001
        fallback = json.dumps(
            {
                "schema": SCHEMA_STATUS,
                "protocol": PROTOCOL_CURRENT,
                "read_only_graph_node": True,
                "graph_ready": False,
                "error": f"{type(exc).__name__}: {str(exc)[:160]}",
                "verification_scope_notice": VERIFICATION_SCOPE_NOTICE,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        return (
            200,
            fallback,
            "application/json; charset=utf-8",
            {
                "Access-Control-Allow-Origin": "*",
                "Cache-Control": "no-store",
            },
        )
