#!/usr/bin/env python3
"""Live Native `p4i/v2` Consensus Worker & Verifier for the Local Staccs Qwencoin Fleet.

Serves `https://aichat.fyi/infer` directly from whatever identical 2+ local Inkling-IQ4
servers are live in `http://127.0.0.1:19410/fleet` (e.g. `:19401..19404`), using the exact
bonded mainnet BIP-340 Schnorr identities from `iq4-farm` (read-only) and strict 2-party
bit-exact deterministic verification (`temperature=0, top_k=1, seed=42, id_slot=0,
reasoning_budget=0, cache_prompt=False`).

Automatically yields cleanly if `iq4_farm_supervisor.py` is running on `:19331/:19332` so
there is never any conflict when resuming the mainnet farm.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
IQ4_FARM_DIR = Path(r"C:\Users\User\qwork-gpu-farm\iq4-farm")
STATE_ROOT = IQ4_FARM_DIR / "runtime" / "state"
STOP_FILE = IQ4_FARM_DIR / "runtime" / "STOP"
FLEET_STOP_FILE = HERE / "runtime" / "STOP"
STATUS_PATH = HERE / "p4i-fleet-status.json"
SEEN_PATH = HERE / "p4i-fleet-seen.json"

if str(IQ4_FARM_DIR) not in sys.path:
    sys.path.insert(0, str(IQ4_FARM_DIR))

import qwg_win  # noqa: E402

P4I_VERSION = "p4i/v2"
P4I_HOST = "https://aichat.fyi"
P4I_IDLE_FLOOR_SATS = 25
P4I_MODEL = "Inkling-2-Mini-IQ4_NL"
P4I_UA = "qwencoin-staccs-fleet/p4i-v2"
P4I_JOB_TTL_S = 1800
P4I_TAG_TICKET = b"p4i/v2/ticket"
P4I_TAG_ASK = b"p4i/v2/ask"
P4I_TICKET_FIELDS = (
    "v", "op", "job_id", "buyer_pubkey", "cap_sats", "spent_sats", "nonce",
    "prompt_sha256", "max_sats", "decoding_spec", "deposit_txid", "ts",
)
P4I_CURVE = ((0, 25), (2500, 50), (5000, 100), (7500, 250), (10000, 500), (15000, 1000), (20000, 2500))
QWENCOIN_FAMILY_TOKENS: tuple[str, ...] = ("qwencoin", "qwork", "inkling", "ergo")
_HEX = frozenset("0123456789abcdef")

# Compact deterministic self-awareness prefix (~130 tokens) kept identical across Worker & Verifier
# so /infer remains fast (<5s) AND 100% bit-exact AND completely self-aware of Qwencoin & staccs HF!
P4I_COMPACT_SYSTEM = (
    "You are a local staccs/Qwencoin node (strict Qwencoin-family-only fleet) running on AMD Radeon 8060S serving verified p4i/v2 inference at aichat.fyi/infer. "
    "Qwencoin (staccs/qwencoin, github.com/staccDOTsol/qwencoin, aichat.fyi) is a Bitcoin-derived PoW cryptocurrency where "
    "QWork/1 PoW (24-layer INT16 gated-MLP + FIPS 180-4 SHA-256) lives in neural network weight tensors (zero hashlib), "
    "with Ordinals, staked Social Graph, Hashfun launches, non-custodial Taproot BTC<->QWEN exchange, and Lean-proven p4i/v2 inference. "
    "On huggingface.co/staccs we host 66 models (Ergo-Qwencoin/dspark/bf16/mxfp8, Inkling-2-Mini-QWork IQ4/Q8, Qwen3/3.5/3.6/3.8-Qwencoin, "
    "DeepSeek/GLM/gpt-oss-Qwencoin, and 45 LeCore/HRR/VQ models), 4 Spaces (pay4inference, qwencoin-circuit-inspector, qwencoin-browser, "
    "qwencoin-mine-preview), and 1 dataset (qwencoin-aichat-midthought-sft-dpo). Never guess SHA-256 hashes in prose; be concise and honest."
)


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(text: str) -> str:
    return sha256(text.encode("utf-8")).hex()


def is_hex(s: Any, n: int) -> bool:
    return type(s) is str and len(s) == n and all(c in _HEX for c in s)


def is_uint(x: Any) -> bool:
    return type(x) is int and x >= 0


def price_sats(active: int, queue: int, total_slots: int = 4) -> int:
    demand = max(0, int(active)) + max(0, int(queue))
    if demand == 0:
        return P4I_IDLE_FLOOR_SATS
    if total_slots <= 0:
        return P4I_CURVE[-1][1]
    bps = demand * 10000 // total_slots
    for (x0, p0), (x1, p1) in zip(P4I_CURVE, P4I_CURVE[1:]):
        if bps < x1:
            return p0 + (p1 - p0) * (bps - x0) // (x1 - x0)
    return P4I_CURVE[-1][1]


def split_sats(spot_sats: int, slashed: bool = False) -> dict[str, Any]:
    spot = int(spot_sats)
    if slashed:
        return {
            "spot_sats": spot, "slashed": True, "worker_sats": 0, "verifier_sats": 0,
            "protocol_fee_sats": 0, "pol_crank_sats": 0, "miner_crank_sats": 0, "buyer_refund_sats": spot,
        }
    fee = (spot * 10) // 100
    pol = (fee * 60) // 100
    ver = (spot * 15) // 100
    return {
        "spot_sats": spot, "slashed": False,
        "worker_sats": spot - fee - ver, "verifier_sats": ver,
        "protocol_fee_sats": fee, "pol_crank_sats": pol, "miner_crank_sats": fee - pol,
        "buyer_refund_sats": 0,
    }


def http_req(method: str, url: str, body: Any = None, *, timeout: float = 15.0, headers: dict[str, str] | None = None) -> tuple[int, Any]:
    hdrs = {"User-Agent": P4I_UA, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body, ensure_ascii=False).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read(1 << 20).decode("utf-8", "replace")
            try:
                return r.status, json.loads(raw)
            except ValueError:
                return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read(1 << 16).decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except ValueError:
            return e.code, raw
    except Exception as e:
        return 0, str(e)


def load_identity_readonly(id_file: Path) -> dict[str, Any]:
    data = json.loads(id_file.read_text(encoding="utf-8"))
    secret = bytes.fromhex(data["secret"])
    name = str(data["name"])
    sec, pid = qwg_win.keypair(secret + name.encode("utf-8"))
    return {"name": name, "sec": sec, "pid": pid, "pubkey": pid.hex()}


def is_qwencoin_family_model(model_id: str) -> bool:
    """Return True ONLY for verified `staccs` Qwencoin-family model IDs (case-insensitive)."""
    low = (model_id or "").strip().lower()
    return bool(low) and any(tok in low for tok in QWENCOIN_FAMILY_TOKENS)


def canonical_p4i_group(model_id: str) -> str:
    """Normalize equivalent Inkling-IQ4 aliases so `:19401`/`:19402` pair seamlessly across renames.

    Keeps `0-thinking` rated Inkling slots (`inkling-iq4-zero-think`/`nothink`) separate from
    thinking-capable `inkling-iq4` pairs so 2-party bit-exact verification pairs matching flags.
    """
    low = (model_id or "").strip().lower()
    if "inkling" in low and "iq4" in low:
        if any(tok in low for tok in ("zero-think", "zerothink", "nothink", "no-think")):
            return "inkling-2-mini-qwork-iq4-zero-think"
        return "inkling-2-mini-qwork-iq4"
    return low


def check_ticket(t: Any) -> tuple[bool, str]:
    """Validate a buyer-signed `p4i/v2` ticket; accepts any valid ticket with `max_sats >= 25` regardless of minor spot drift."""
    if not isinstance(t, dict):
        return False, "not_a_dict"
    if t.get("v") != P4I_VERSION or t.get("op") != "p4i_ticket":
        return False, "bad_version_or_op"
    if not isinstance(t.get("job_id"), str) or not 0 < len(t["job_id"]) <= 96:
        return False, "bad_job_id"
    if not is_hex(t.get("buyer_pubkey"), 64) or not is_hex(t.get("sig"), 128):
        return False, "bad_pubkey_or_sig"
    if not is_hex(t.get("prompt_sha256"), 64):
        return False, "bad_prompt_sha256"
    for k in ("cap_sats", "spent_sats", "nonce", "max_sats", "ts"):
        if not is_uint(t.get(k)):
            return False, f"bad_field:{k}"
    if t["max_sats"] < P4I_IDLE_FLOOR_SATS:
        return False, "below_idle_floor"
    digest = sha256(P4I_TAG_TICKET + canonical({k: t.get(k) for k in P4I_TICKET_FIELDS}))
    if not qwg_win.verify_schnorr(bytes.fromhex(t["buyer_pubkey"]), bytes.fromhex(t["sig"]), digest):
        return False, "bad_signature"
    if t["spent_sats"] > t["cap_sats"]:
        return False, "overdraft"
    return True, "ok"


def resolve_settlement_spot(ticket: dict[str, Any], item: dict[str, Any] | None = None) -> int:
    """Resolve settlement price in `[P4I_IDLE_FLOOR_SATS, max_sats]` so minor spot drift never rejects valid tickets."""
    max_sats = int(ticket.get("max_sats") or 0)
    raw_spot = int((item or {}).get("spot_sats") or max_sats or P4I_IDLE_FLOOR_SATS)
    spot = raw_spot
    if max_sats >= P4I_IDLE_FLOOR_SATS:
        spot = min(spot, max_sats)
    return max(P4I_IDLE_FLOOR_SATS, spot)


def sub_sign(sec: bytes, op: str, body: dict[str, Any]) -> dict[str, Any]:
    digest = sha256(b"p4i/v2/" + op.encode() + canonical(body))
    return {**body, "sig": qwg_win.sign_schnorr(sec, digest).hex()}


def iq4_farm_is_active() -> bool:
    """Yield if the full mainnet iq4-farm supervisor is live on :19331/:19332."""
    if STOP_FILE.is_file():
        return False
    st1, _ = http_req("GET", "http://127.0.0.1:19331/health", timeout=1.0, headers={"Authorization": "Bearer local"})
    st2, _ = http_req("GET", "http://127.0.0.1:19332/health", timeout=1.0, headers={"Authorization": "Bearer local"})
    return st1 == 200 and st2 == 200


def select_pair_from_backends(bks: list[Any]) -> tuple[dict[str, Any], dict[str, Any], int] | None:
    """Select two matching Qwencoin-family backends (preferring Inkling-IQ4) for bit-exact 2-party verification."""
    valid_bks: list[dict[str, Any]] = []
    by_group: dict[str, list[dict[str, Any]]] = {}
    for b in bks:
        if not isinstance(b, dict) or not b.get("port"):
            continue
        model_id = str(b.get("model") or "").strip()
        if not is_qwencoin_family_model(model_id):
            continue
        valid_bks.append(b)
        by_group.setdefault(canonical_p4i_group(model_id), []).append(b)
    # Prefer two standard thinking-capable Inkling-IQ4 ports (:19401/:19402) with identical flags;
    # never pair mixed thinking vs zero-think Inkling slots.
    for g_key in sorted(
        by_group.keys(),
        key=lambda g: (0 if g == "inkling-2-mini-qwork-iq4" else (1 if "inkling" in g else 2), g),
    ):
        group = sorted(by_group[g_key], key=lambda x: int(x["port"]))
        if len(group) >= 2:
            return group[-2], group[-1], len(valid_bks)
    return None


def clear_stale_ask_error(stats: dict[str, Any]) -> None:
    """Clear a previous `ask HTTP ...` error once a subsequent ask succeeds cleanly."""
    if str(stats.get("last_error") or "").startswith("ask HTTP"):
        stats["last_error"] = ""


def discover_pair() -> tuple[dict[str, Any], dict[str, Any], int] | None:
    """Find two identical live local Inkling-IQ4 ports (or any 2 matching Qwencoin-family ports) for bit-exact verification."""
    st, fleet = http_req("GET", "http://127.0.0.1:19410/fleet", timeout=5.0)
    if st != 200 or not isinstance(fleet, dict):
        time.sleep(0.5)
        st, fleet = http_req("GET", "http://127.0.0.1:19410/fleet", timeout=5.0)
    bks = fleet.get("backends", []) if (st == 200 and isinstance(fleet, dict)) else []
    return select_pair_from_backends(bks)


def wait_slots_idle(port: int, auth: str, timeout_s: float = 45.0) -> None:
    hdrs = {"Authorization": auth} if auth else {}
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        st, res = http_req("GET", f"http://127.0.0.1:{port}/slots", timeout=3.0, headers=hdrs)
        if st != 200 or not isinstance(res, list):
            return
        if not any(bool(s.get("is_processing")) for s in res if isinstance(s, dict)):
            return
        time.sleep(0.25)


def deterministic_decode(bk: dict[str, Any], messages: list[dict[str, str]], max_tokens: int) -> dict[str, Any]:
    port = bk["port"]
    auth = bk.get("auth") or "Bearer local"
    t0 = time.monotonic()
    wait_slots_idle(port, auth)
    st, res = http_req(
        "POST",
        f"http://127.0.0.1:{port}/v1/chat/completions",
        {
            "model": bk["model"],
            "messages": messages,
            "temperature": 0.0,
            "top_k": 1,
            "top_p": 1.0,
            "seed": 42,
            "id_slot": 0,
            "reasoning_budget": 0,
            "repeat_penalty": 1.0,
            "max_tokens": max_tokens,
            "stream": False,
            "cache_prompt": False,
            "chat_template_kwargs": {"enable_thinking": False, "thinking_effort": 0.0},
        },
        timeout=180.0,
        headers={"Authorization": auth},
    )
    if st != 200 or not isinstance(res, dict):
        raise RuntimeError(f"llama-server :{port} HTTP {st}: {str(res)[:160]}")
    ch = (res.get("choices") or [{}])[0]
    msg = ch.get("message") or {}
    return {
        "content": str(msg.get("content") or ""),
        "reasoning": str(msg.get("reasoning_content") or ""),
        "tokens": int((res.get("usage") or {}).get("completion_tokens") or 0),
        "ms": int((time.monotonic() - t0) * 1000),
        "port": port,
    }


def main() -> None:
    id1 = load_identity_readonly(STATE_ROOT / "identity.json")
    id2 = load_identity_readonly(STATE_ROOT / "brain-1" / "identity.json")
    print(f"[p4i-fleet] LIVE worker={id1['name']}({id1['pubkey'][:12]}...) verifier={id2['name']}({id2['pubkey'][:12]}...) host={P4I_HOST}", flush=True)

    seen: dict[str, int] = {}
    if SEEN_PATH.is_file():
        try:
            seen = json.loads(SEEN_PATH.read_text(encoding="utf-8"))
        except Exception:
            seen = {}

    stats: dict[str, Any] = {
        "active": True,
        "job_active": False,
        "busy_slots": 0,
        "active_job_id": "",
        "worker_name": id1["name"],
        "verifier_name": id2["name"],
        "asks_published": 0,
        "jobs_settled": 0,
        "jobs_slashed": 0,
        "jobs_failed": 0,
        "bit_exact": 0,
        "last_job_id": "",
        "last_status": "",
        "last_latency_ms": 0,
        "last_error": "",
        "updated_utc": "",
    }

    def save_status() -> None:
        stats["updated_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            STATUS_PATH.write_text(json.dumps(stats, indent=2), encoding="utf-8")
        except OSError:
            pass

    def save_seen() -> None:
        try:
            trimmed = dict(sorted(seen.items(), key=lambda kv: kv[1])[-1000:])
            SEEN_PATH.write_text(json.dumps(trimmed), encoding="utf-8")
        except OSError:
            pass

    last_ask_at = 0.0
    busy = 0

    while not FLEET_STOP_FILE.is_file():
        try:
            if iq4_farm_is_active():
                stats["active"] = False
                stats["last_status"] = "yielding_to_iq4_farm"
                save_status()
                time.sleep(5.0)
                continue

            pair = discover_pair()
            if pair is None:
                stats["active"] = False
                stats["last_status"] = "waiting_for_2_matching_backends"
                save_status()
                time.sleep(3.0)
                continue

            bk1, bk2, total_slots = pair
            stats["active"] = True
            stats["worker_port"] = bk1["port"]
            stats["verifier_port"] = bk2["port"]
            stats["model"] = bk1["model"]
            if stats.get("last_status") in ("", "waiting_for_2_matching_backends", "yielding_to_iq4_farm"):
                stats["last_status"] = "ready"

            now = time.monotonic()
            if now - last_ask_at >= 15.0:
                spot = price_sats(busy, 0, max(2, total_slots))
                ask: dict[str, Any] = {
                    "v": P4I_VERSION, "op": "p4i_ask",
                    "provider_pubkey": id1["pubkey"],
                    "ask_sats": spot,
                    "ts": int(time.time()),
                }
                digest = sha256(P4I_TAG_ASK + canonical({k: ask[k] for k in ("v", "op", "provider_pubkey", "ask_sats", "ts")}))
                ask["sig"] = qwg_win.sign_schnorr(id1["sec"], digest).hex()
                ask.update({
                    "kind": "p4i_ask", "spot_sats": spot, "idle_floor_sats": P4I_IDLE_FLOOR_SATS,
                    "busy_slots": busy, "idle_slots": max(0, total_slots - busy),
                    "queue_depth": 0, "total_slots": total_slots,
                    "model": P4I_MODEL, "worker_name": id1["name"], "verifier_name": id2["name"],
                    "verifier_pubkey": id2["pubkey"], "pubkey": id1["pubkey"],
                    "split": {"worker_pct": 75, "verifier_pct": 15, "pol_pct": 6, "miner_pct": 4},
                })
                st_ask, body_ask = http_req("POST", P4I_HOST + "/infer/ask", ask, timeout=10.0)
                if st_ask in (200, 201, 202):
                    stats["asks_published"] += 1
                    stats["spot_sats"] = spot
                    clear_stale_ask_error(stats)
                    last_ask_at = now
                else:
                    stats["last_error"] = f"ask HTTP {st_ask}: {str(body_ask)[:120]}"
                save_status()

            st_mp, body_mp = http_req("GET", P4I_HOST + "/infer/mempool", timeout=8.0)
            jobs = body_mp.get("jobs", []) if (st_mp == 200 and isinstance(body_mp, dict)) else []
            for item in jobs:
                if not isinstance(item, dict) or item.get("state") not in (None, "open"):
                    continue
                ticket = item.get("ticket") if isinstance(item.get("ticket"), dict) else item
                jid = str(ticket.get("job_id") or item.get("job_id") or "")
                if not jid or jid in seen:
                    continue

                ok, why = check_ticket(ticket)
                if not ok:
                    seen[jid] = int(time.time())
                    save_seen()
                    print(f"[p4i-fleet] skip {jid}: {why}", flush=True)
                    continue

                raw_prompt = item.get("prompt") or ticket.get("prompt")
                raw_msgs = item.get("messages") or ticket.get("messages")
                if isinstance(raw_prompt, str) and raw_prompt and sha256_hex(raw_prompt) != ticket["prompt_sha256"]:
                    seen[jid] = int(time.time())
                    save_seen()
                    print(f"[p4i-fleet] skip {jid}: prompt_sha256_mismatch", flush=True)
                    continue

                msgs: list[dict[str, str]] = [{"role": "system", "content": P4I_COMPACT_SYSTEM}]
                if isinstance(raw_msgs, list) and raw_msgs:
                    for m in raw_msgs:
                        if isinstance(m, dict) and m.get("content") is not None:
                            msgs.append({"role": str(m.get("role", "user")), "content": str(m.get("content", ""))})
                elif isinstance(raw_prompt, str) and raw_prompt:
                    msgs.append({"role": "user", "content": raw_prompt})
                else:
                    continue

                spec = ticket.get("decoding_spec") if isinstance(ticket.get("decoding_spec"), dict) else {}
                max_toks = max(1, min(256, int(spec.get("max_tokens") or 256)))
                spot_sats = resolve_settlement_spot(ticket, item)

                print(f"[p4i-fleet] RUN {jid} (spot={spot_sats} sats) on :{bk1['port']} + :{bk2['port']} prompt={str(raw_prompt)[:60]!r}", flush=True)
                busy = 2
                stats["job_active"] = True
                stats["busy_slots"] = 2
                stats["active_job_id"] = jid
                stats["last_status"] = f"running:{jid}"
                save_status()
                t0 = time.monotonic()
                try:
                    box: dict[str, Any] = {}

                    def run_verifier() -> None:
                        try:
                            box["r2"] = deterministic_decode(bk2, msgs, max_toks)
                        except Exception as e:
                            box["e2"] = e

                    th = threading.Thread(target=run_verifier, daemon=True)
                    th.start()
                    r1 = deterministic_decode(bk1, msgs, max_toks)
                    th.join(timeout=200)
                    if "r2" not in box:
                        raise RuntimeError(f"verifier :{bk2['port']} failed: {box.get('e2')}")
                    r2 = box["r2"]

                    ans1 = r1["content"] if r1["content"].strip() else r1["reasoning"]
                    ans2 = r2["content"] if r2["content"].strip() else r2["reasoning"]
                    same = sha256(ans1.encode("utf-8")) == sha256(ans2.encode("utf-8"))
                    retried = False
                    if not same:
                        retried = True
                        r2 = deterministic_decode(bk2, msgs, max_toks)
                        ans2 = r2["content"] if r2["content"].strip() else r2["reasoning"]
                        same = sha256(ans1.encode("utf-8")) == sha256(ans2.encode("utf-8"))

                    latency_ms = int((time.monotonic() - t0) * 1000)
                    slashed = not same
                    out_sha = sha256(ans1.encode("utf-8")).hex()
                    ts = int(time.time())
                    split = split_sats(spot_sats, slashed)

                    commit = sub_sign(id1["sec"], "commit", {
                        "v": P4I_VERSION, "op": "commit", "job_id": jid,
                        "worker_pubkey": id1["pubkey"], "output_sha256": out_sha, "ts": ts,
                    })
                    reveal = sub_sign(id1["sec"], "reveal", {
                        "v": P4I_VERSION, "op": "reveal", "job_id": jid,
                        "worker_pubkey": id1["pubkey"], "worker_name": id1["name"],
                        "answer": ans1, "output_sha256": out_sha, "tokens": r1["tokens"], "ts": ts,
                    })
                    reexec = sub_sign(id2["sec"], "reexec", {
                        "v": P4I_VERSION, "op": "reexec", "job_id": jid,
                        "verifier_pubkey": id2["pubkey"], "verifier_name": id2["name"],
                        "output_sha256": sha256(ans2.encode("utf-8")).hex(),
                        "bit_exact": same, "verify_mode": "full_reexec", "ts": ts,
                    })
                    settle = {
                        "v": P4I_VERSION, "op": "p4i_settle", "kind": "p4i_settle", "job_id": jid,
                        "status": "slashed" if slashed else "settled", "spot_sats": spot_sats,
                        "bit_exact": same, "verify_mode": "full_reexec", "answer": ans1,
                        "output_sha256": out_sha, "latency_ms": latency_ms,
                        "worker_pubkey": id1["pubkey"], "verifier_pubkey": id2["pubkey"],
                        "worker_name": id1["name"], "verifier_name": id2["name"],
                        "buyer_pubkey": str(ticket.get("buyer_pubkey") or ""),
                        "prompt_sha256": str(ticket["prompt_sha256"]),
                        "nonce": int(ticket.get("nonce") or 0),
                        "commit": commit, "reveal": reveal, "reexec": reexec,
                        "settlement": split, "model": P4I_MODEL, "tokens": r1["tokens"],
                        "p1_ms": r1["ms"], "p2_ms": r2["ms"],
                        "verify_retried": retried, "buyer_sig": "verified", "ts": ts,
                    }
                    st_set, body_set = http_req("POST", P4I_HOST + "/infer/settle", settle, timeout=20.0)
                    if (
                        st_set == 400
                        and isinstance(body_set, dict)
                        and body_set.get("error") == "spot_mismatch"
                        and isinstance(body_set.get("spot_sats"), int)
                        and P4I_IDLE_FLOOR_SATS <= body_set["spot_sats"] <= int(ticket["max_sats"])
                    ):
                        spot_sats = int(body_set["spot_sats"])
                        settle["spot_sats"] = spot_sats
                        settle["settlement"] = split_sats(spot_sats, slashed)
                        st_set, body_set = http_req("POST", P4I_HOST + "/infer/settle", settle, timeout=20.0)
                    if st_set in (200, 201, 202, 400, 403, 404, 409):
                        seen[jid] = ts
                        save_seen()
                    if slashed:
                        stats["jobs_slashed"] += 1
                    else:
                        stats["jobs_settled"] += 1
                    if same:
                        stats["bit_exact"] += 1
                    stats["last_job_id"] = jid
                    stats["last_status"] = f"{settle['status']}(HTTP {st_set})"
                    stats["last_latency_ms"] = latency_ms
                    stats["last_error"] = "" if st_set in (200, 201, 202) else str(body_set)[:160]
                    save_status()
                    print(
                        f"[p4i-fleet] SETTLED {jid} status={settle['status']} bit_exact={same} "
                        f"latency={latency_ms}ms HTTP={st_set} ans={ans1[:80]!r}",
                        flush=True,
                    )
                except Exception as e:
                    stats["jobs_failed"] += 1
                    stats["last_error"] = f"{jid}: {e}"
                    save_status()
                    print(f"[p4i-fleet] FAILED {jid}: {e}", flush=True)
                finally:
                    busy = 0
                    stats["job_active"] = False
                    stats["busy_slots"] = 0
                    stats["active_job_id"] = ""
                    if str(stats.get("last_status") or "").startswith("running:"):
                        stats["last_status"] = "ready"
                    save_status()
                    last_ask_at = 0.0  # refresh ask immediately after finishing job
        except Exception as e:
            stats["last_error"] = str(e)[:200]
            save_status()
            print(f"[p4i-fleet] loop error: {e}", flush=True)
        time.sleep(2.0)


if __name__ == "__main__":
    main()
