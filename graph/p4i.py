"""p4i/v2: native Qwencoin pay-for-inference consensus and market rules (experimental, unaudited).

Plain-English summary: a buyer signs a running tab (a "ticket") that only ever goes up and never
passes the deposit cap, so every chat message is paid with no on-chain wait. Settled jobs are
rolled into one Merkle root per 12-block epoch (one `p4i_batch` inscription). A second GPU
(the verifier) checks the first GPU's answer cheaply; a wrong answer becomes a `p4i_slash`
proof that burns the worker's bond and refunds the buyer in full.

  p4i_ticket  buyer-signed voucher: {v, op, job_id, buyer_pubkey, cap_sats, spent_sats, nonce,
              prompt_sha256, max_sats, decoding_spec, deposit_txid, ts, sig}. `nonce` and
              `spent_sats` only rise; `spent_sats <= cap_sats`; `max_sats` caps one step's price.
  p4i_ask     idle provider's signed quote, {v, op, provider_pubkey, ask_sats, ts, sig}; fresh for 60 s.
  p4i_batch   one per epoch: Merkle root over the settled job receipts.
  p4i_slash   fraud proof carrying its own evidence, so anyone can re-check it.

Signatures are BIP340 Schnorr over secp256k1 (the same x-only keys as every qwg identity),
computed with the pure-Python primitives of graph/e2ee.py; hashing is stdlib SHA-256. Money is
integer sats throughout: no floats, no rounding drift.

Verification scope: the code checks signatures, ordering rules, hashes and integer arithmetic.
It does not prove which GPU ran a job, that two keys belong to different people, or that the
deposit transaction exists on chain; the caller checks deposit_txid against a node.
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path

from .e2ee import G, N, P, _point_add, _point_mul, lift_x, pubkey_xonly

VERSION = "p4i/v2"
OP_TICKET, OP_ASK, OP_BATCH, OP_SLASH = "p4i_ticket", "p4i_ask", "p4i_batch", "p4i_slash"
EPOCH_BLOCKS = 12  # same epoch length as graph.protocol.EPOCH_BLOCKS (kept local: no covenant/numpy import)
ASK_TTL_S = 60
IDLE_FLOOR_SATS = 25
POL_LIQUIDITY_ACCOUNT, POL_MINER_ACCOUNT = "pol:liquidity_crank", "pol:qwork_miners"

TAG_TICKET = b"p4i/v2/ticket"
TAG_ASK = b"p4i/v2/ask"
TAG_RECEIPT = b"p4i/v2/receipt"
TAG_LEAF, TAG_NODE = b"\x00", b"\x01"

_HEX = frozenset("0123456789abcdef")


# ---------------- helpers ----------------
def _sha(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def sha256_hex(text: str) -> str:
    return _sha(text.encode("utf-8")).hex()


def canonical(obj) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, ensure_ascii=True).encode("utf-8")


def _is_hex(s, n: int) -> bool:
    return type(s) is str and len(s) == n and all(c in _HEX for c in s)


def _is_uint(x) -> bool:
    return type(x) is int and x >= 0


def _tagged(tag: str, data: bytes) -> bytes:
    t = _sha(tag.encode())
    return _sha(t + t + data)


# ---------------- BIP340 Schnorr (x-only, 32-byte message) ----------------
def schnorr_sign(sec: bytes, msg32: bytes, aux: bytes | None = None) -> bytes:
    if len(msg32) != 32:
        raise ValueError("message must be 32 bytes")
    d0 = int.from_bytes(sec, "big")
    if not (1 <= d0 < N):
        raise ValueError("seckey out of range")
    pt = _point_mul(d0, G)
    d = d0 if pt[1] % 2 == 0 else N - d0
    px = pt[0].to_bytes(32, "big")
    aux = os.urandom(32) if aux is None else aux
    t = (d ^ int.from_bytes(_tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("nonce is zero")
    r_pt = _point_mul(k0, G)
    k = k0 if r_pt[1] % 2 == 0 else N - k0
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged("BIP0340/challenge", rx + px + msg32), "big") % N
    return rx + ((k + e * d) % N).to_bytes(32, "big")


def schnorr_verify(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = lift_x(pub32)
        r, s = int.from_bytes(sig64[:32], "big"), int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        r_pt = _point_add(_point_mul(s, G), _point_mul(N - e, pt))
        return r_pt is not None and r_pt[1] % 2 == 0 and r_pt[0] == r
    except (ValueError, TypeError):
        return False


# ---------------- 1. spend-cap ticket (optimistic rollup voucher) ----------------
TICKET_FIELDS = ("v", "op", "job_id", "buyer_pubkey", "cap_sats", "spent_sats", "nonce", "prompt_sha256",
                 "max_sats", "decoding_spec", "deposit_txid", "ts")


def ticket_digest(ticket: dict) -> bytes:
    body = {k: ticket.get(k) for k in TICKET_FIELDS}
    return _sha(TAG_TICKET + canonical(body))


def build_ticket(sec: bytes, job_id: str, cap_sats: int, spent_sats: int, nonce: int, prompt_sha256: str,
                 max_sats: int, decoding_spec: dict, deposit_txid: str, ts: int | None = None,
                 aux: bytes | None = None) -> dict:
    """A signed `p4i_ticket` for the buyer holding `sec` (its x-only pubkey becomes buyer_pubkey)."""
    t = {"v": VERSION, "op": OP_TICKET, "job_id": job_id, "buyer_pubkey": pubkey_xonly(sec).hex(),
         "cap_sats": cap_sats, "spent_sats": spent_sats, "nonce": nonce, "prompt_sha256": prompt_sha256,
         "max_sats": max_sats, "decoding_spec": decoding_spec, "deposit_txid": deposit_txid,
         "ts": int(time.time()) if ts is None else ts}
    t["sig"] = schnorr_sign(sec, ticket_digest(t), aux).hex()
    return t


def _ticket_shape(t) -> str | None:
    """None when the ticket is well formed, else the reason."""
    if not isinstance(t, dict):
        return "not_object"
    if t.get("v") != VERSION:
        return "bad_version"
    if t.get("op") != OP_TICKET:
        return "bad_op"
    if type(t.get("job_id")) is not str or not t["job_id"]:
        return "bad_field:job_id"
    for k, n in (("buyer_pubkey", 64), ("prompt_sha256", 64), ("deposit_txid", 64), ("sig", 128)):
        if not _is_hex(t.get(k), n):
            return "bad_field:" + k
    for k in ("cap_sats", "spent_sats", "nonce", "max_sats", "ts"):
        if not _is_uint(t.get(k)):
            return "bad_field:" + k
    if not isinstance(t.get("decoding_spec"), dict):
        return "bad_field:decoding_spec"
    return None


def verify_spend_cap_ticket(ticket: dict, prev_nonce: int, prev_spent: int, cost_sats: int = 0) -> tuple[bool, str]:
    """(ok, reason). Order: shape, BIP340 signature, nonce > prev_nonce, spent >= prev_spent + cost,
    this step's price <= max_sats, spent <= cap. Pass prev_nonce=-1, prev_spent=0 for a job's first ticket."""
    bad = _ticket_shape(ticket)
    if bad:
        return False, bad
    if not schnorr_verify(bytes.fromhex(ticket["buyer_pubkey"]), bytes.fromhex(ticket["sig"]), ticket_digest(ticket)):
        return False, "bad_signature"
    if ticket["nonce"] <= prev_nonce:
        return False, "nonce_not_monotonic"
    if ticket["spent_sats"] < prev_spent + cost_sats:
        return False, "spent_below_prev_plus_cost"
    if ticket["spent_sats"] - prev_spent > ticket["max_sats"]:
        return False, "exceeds_max_sats"
    if ticket["spent_sats"] > ticket["cap_sats"]:
        return False, "overdraft"
    return True, "ok"


# ---------------- 1b. epoch batch (one L1 inscription per 12 blocks) ----------------
RECEIPT_KEYS = ("job_id", "buyer_pubkey", "worker_pubkey", "verifier_pubkey", "spot_sats", "slashed",
                "prompt_sha256", "output_sha256", "nonce")


def receipt_leaf(job: dict) -> bytes:
    return _sha(TAG_LEAF + TAG_RECEIPT + canonical({k: job.get(k) for k in RECEIPT_KEYS}))


def _merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    levels = [leaves]
    while len(levels[-1]) > 1:
        cur, nxt = levels[-1], []
        for i in range(0, len(cur), 2):
            # an odd node moves up unchanged (no duplicate-last, so no second-preimage ambiguity)
            nxt.append(_sha(TAG_NODE + cur[i] + cur[i + 1]) if i + 1 < len(cur) else cur[i])
        levels.append(nxt)
    return levels


def merkle_root(leaves: list[bytes]) -> bytes:
    return _merkle_levels(leaves)[-1][0] if leaves else _sha(b"p4i/v2/empty")


def build_epoch_batch(settled_jobs: list[dict], epoch: int, tip_hash: str) -> dict:
    """The `p4i_batch` for one epoch. Jobs are sorted by job_id, so the root ignores input order."""
    if not _is_uint(epoch):
        raise ValueError("epoch must be a non-negative int")
    if not _is_hex(tip_hash, 64):
        raise ValueError("tip_hash must be 64 hex chars")
    jobs = sorted(settled_jobs, key=lambda j: str(j.get("job_id")))
    ids = [j.get("job_id") for j in jobs]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate job_id in epoch")
    return {"v": VERSION, "op": OP_BATCH, "epoch": epoch, "epoch_blocks": EPOCH_BLOCKS, "tip_hash": tip_hash,
            "n_jobs": len(jobs), "total_sats": sum(int(j.get("spot_sats") or 0) for j in jobs),
            "merkle_root": merkle_root([receipt_leaf(j) for j in jobs]).hex(), "job_ids": ids}


def merkle_proof(settled_jobs: list[dict], job_id: str) -> list[tuple[str, str]]:
    """Sibling path [(side, hash_hex)] for `job_id`; side is 'L' or 'R' (where the sibling sits)."""
    jobs = sorted(settled_jobs, key=lambda j: str(j.get("job_id")))
    idx = [j.get("job_id") for j in jobs].index(job_id)
    path = []
    for level in _merkle_levels([receipt_leaf(j) for j in jobs])[:-1]:
        sib = idx ^ 1
        if sib < len(level):
            path.append(("L" if sib < idx else "R", level[sib].hex()))
        idx //= 2
    return path


def verify_merkle_proof(job: dict, path: list[tuple[str, str]], root_hex: str) -> bool:
    h = receipt_leaf(job)
    for side, sib in path:
        s = bytes.fromhex(sib)
        h = _sha(TAG_NODE + (s + h if side == "L" else h + s))
    return h.hex() == root_hex


# ---------------- 2. verification: 1-pass prefill argmax, exact hash, VRF election ----------------
def verify_prefill_argmax(output_tokens: list[int], verifier_top1_tokens: list[int]) -> dict:
    """Bit-for-bit: every generated token must equal the argmax of one batched prefill pass over
    prompt + output (position i's top-1 predicts token i). Any extra or missing token is a mismatch."""
    a, b = list(output_tokens), list(verifier_top1_tokens)
    n = min(len(a), len(b))
    first = -1
    for i in range(n):
        if type(a[i]) is not int or type(b[i]) is not int or a[i] != b[i]:
            first = i
            break
    if first < 0 and len(a) != len(b):
        first = n
    return {"matched": first < 0, "first_mismatch_idx": first, "bit_exact": first < 0,
            "n_output": len(a), "n_verifier": len(b)}


def verify_output_hash_exact(worker_answer: str, verifier_answer: str) -> dict:
    """Exact SHA-256 comparison of the UTF-8 bytes (no trimming, no case folding) for full greedy re-execution."""
    w, v = sha256_hex(worker_answer), sha256_hex(verifier_answer)
    return {"matched": w == v, "bit_exact": w == v, "worker_sha256": w, "verifier_sha256": v}


def elect_verifier(tip_block_hash: str, job_id: str, bonded_pubkeys: list[str], exclude_worker: str) -> str | None:
    """Lowest sha256(tip_block_hash || job_id || pubkey) among bonded keys other than the worker; None if none."""
    worker = str(exclude_worker).lower()
    best, best_key = None, None
    for pk in {str(p).lower() for p in bonded_pubkeys}:
        if pk == worker:
            continue
        score = _sha((tip_block_hash + job_id + pk).encode("utf-8"))
        if best is None or (score, pk) < (best, best_key):
            best, best_key = score, pk
    return best_key


# ---------------- 4. settlement split (exact integers) ----------------
def compute_settlement_split(spot_sats: int, slashed: bool = False) -> dict:
    """Honest: 10% protocol fee (60% to pol:liquidity_crank, 40% remainder to pol:qwork_miners),
    15% verifier, worker takes the exact remainder. Slashed: everything refunded to the buyer."""
    if not _is_uint(spot_sats):
        raise ValueError("spot_sats must be a non-negative int")
    if slashed:
        out = {"worker_sats": 0, "verifier_sats": 0, "protocol_fee_sats": 0, "pol_crank_sats": 0,
               "miner_crank_sats": 0, "buyer_refund_sats": spot_sats}
    else:
        fee = (spot_sats * 10) // 100
        pol = (fee * 60) // 100
        ver = (spot_sats * 15) // 100
        out = {"worker_sats": spot_sats - fee - ver, "verifier_sats": ver, "protocol_fee_sats": fee,
               "pol_crank_sats": pol, "miner_crank_sats": fee - pol, "buyer_refund_sats": 0}
        assert out["worker_sats"] + out["verifier_sats"] + out["pol_crank_sats"] + out["miner_crank_sats"] == spot_sats
    assert sum(v for k, v in out.items() if k != "protocol_fee_sats") == spot_sats  # fee = pol + miner
    return {"spot_sats": spot_sats, "slashed": bool(slashed), **out}


# ---------------- 1c. slash proof ----------------
def build_slash_proof(job: dict, commit_env: dict, reveal_env: dict, reexec_env: dict) -> dict:
    """Instant fraud proof (`p4i_slash`). Envelopes (all carry job_id):
      commit  {job_id, worker_pubkey, output_sha256}                the worker's early commitment
      reveal  {job_id, answer, tokens, output_sha256?}              what the worker delivered
      reexec  {job_id, verifier_pubkey, answer?, output_sha256?, top1_tokens?}   the verifier's check
    A fault is any of: reveal does not hash to the commit; the verifier's re-run hash differs; the
    delivered tokens differ from the prefill argmax. Raises ValueError when there is no fault."""
    jid = job.get("job_id")
    for name, env in (("commit", commit_env), ("reveal", reveal_env), ("reexec", reexec_env)):
        if env.get("job_id") != jid:
            raise ValueError(name + " job_id does not match job")
    worker = str(commit_env.get("worker_pubkey") or job.get("worker_pubkey") or "").lower()
    verifier = str(reexec_env.get("verifier_pubkey") or job.get("verifier_pubkey") or "").lower()
    if not worker or worker == verifier:
        raise ValueError("verifier must differ from worker")
    delivered = sha256_hex(str(reveal_env.get("answer", "")))
    faults = []
    if delivered != commit_env.get("output_sha256"):
        faults.append("reveal_hash_mismatch_commit")
    ref = reexec_env.get("output_sha256") or (sha256_hex(reexec_env["answer"]) if "answer" in reexec_env else None)
    if ref is not None and ref != delivered:
        faults.append("reexec_hash_mismatch")
    if reexec_env.get("top1_tokens") is not None:
        pf = verify_prefill_argmax(reveal_env.get("tokens") or [], reexec_env["top1_tokens"])
        if not pf["matched"]:
            faults.append("prefill_argmax_mismatch@%d" % pf["first_mismatch_idx"])
    if not faults:
        raise ValueError("no fault: worker output matches the verifier")
    spot = int(job.get("spot_sats", job.get("spent_sats", 0)))
    split = compute_settlement_split(spot, slashed=True)
    body = {"v": VERSION, "op": OP_SLASH, "job_id": jid, "buyer_pubkey": job.get("buyer_pubkey"),
            "worker_pubkey": worker, "verifier_pubkey": verifier, "faults": faults, "burn_worker_bond": True,
            "protocol_fee_sats": 0, "buyer_refund_sats": split["buyer_refund_sats"], "settlement": split,
            "evidence": {"commit_sha256": commit_env.get("output_sha256"), "delivered_sha256": delivered,
                         "reexec_sha256": ref, "n_tokens": len(reveal_env.get("tokens") or []),
                         "top1_sha256": _sha(canonical(reexec_env.get("top1_tokens"))).hex()
                         if reexec_env.get("top1_tokens") is not None else None,
                         "tokens_sha256": _sha(canonical(reveal_env.get("tokens") or [])).hex()}}
    body["proof_id"] = _sha(canonical(body)).hex()
    return body


def verify_slash_proof(proof: dict) -> tuple[bool, str]:
    """Structural re-check: id binds the body, bond burns, fee is 0, refund is the whole spot price."""
    try:
        body = {k: v for k, v in proof.items() if k != "proof_id"}
        if body.get("op") != OP_SLASH or body.get("v") != VERSION:
            return False, "bad_op"
        if _sha(canonical(body)).hex() != proof.get("proof_id"):
            return False, "bad_proof_id"
        s = body["settlement"]
        if not body["burn_worker_bond"] or body["protocol_fee_sats"] != 0 or not body["faults"]:
            return False, "bad_terms"
        if s != compute_settlement_split(s["spot_sats"], slashed=True) or body["buyer_refund_sats"] != s["spot_sats"]:
            return False, "bad_refund"
        if body["worker_pubkey"] == body["verifier_pubkey"]:
            return False, "verifier_is_worker"
        return True, "ok"
    except (KeyError, TypeError, ValueError, AttributeError):
        return False, "malformed"


# ---------------- 3. utilization curve + reverse auction ----------------
# (load in basis points of total slots, sats): idle 25 -> 50 -> 100 -> 250 -> 500 -> 1000 -> 2500
CURVE = ((0, IDLE_FLOOR_SATS), (2500, 50), (5000, 100), (7500, 250), (10000, 500), (15000, 1000), (20000, 2500))


def compute_utilization_price_sats(active_jobs: int, queue_depth: int, total_slots: int) -> int:
    """Integer piecewise-linear curve over load = (active + queued) / slots; capped at the last anchor."""
    demand = max(0, int(active_jobs)) + max(0, int(queue_depth))
    if demand == 0:
        return IDLE_FLOOR_SATS
    if total_slots <= 0:
        return CURVE[-1][1]
    bps = demand * 10000 // total_slots
    for (x0, p0), (x1, p1) in zip(CURVE, CURVE[1:]):
        if bps < x1:
            return p0 + (p1 - p0) * (bps - x0) // (x1 - x0)
    return CURVE[-1][1]


def ask_digest(ask: dict) -> bytes:
    return _sha(TAG_ASK + canonical({k: ask.get(k) for k in ("v", "op", "provider_pubkey", "ask_sats", "ts")}))


def build_ask(sec: bytes, ask_sats: int, ts: int | None = None, aux: bytes | None = None) -> dict:
    a = {"v": VERSION, "op": OP_ASK, "provider_pubkey": pubkey_xonly(sec).hex(), "ask_sats": ask_sats,
         "ts": int(time.time()) if ts is None else ts}
    a["sig"] = schnorr_sign(sec, ask_digest(a), aux).hex()
    return a


def verify_ask(ask: dict) -> tuple[bool, str]:
    """Shape check; a `sig`, when present, must verify (unsigned asks are local telemetry only)."""
    if not isinstance(ask, dict) or not _is_hex(ask.get("provider_pubkey"), 64):
        return False, "bad_field:provider_pubkey"
    if not _is_uint(ask.get("ask_sats")) or ask["ask_sats"] <= 0:
        return False, "bad_field:ask_sats"
    if not _is_uint(ask.get("ts")):
        return False, "bad_field:ts"
    if ask.get("sig") is not None:
        if not _is_hex(ask["sig"], 128) or not schnorr_verify(
                bytes.fromhex(ask["provider_pubkey"]), bytes.fromhex(ask["sig"]), ask_digest(ask)):
            return False, "bad_signature"
    return True, "ok"


def fresh_asks(provider_asks: list[dict] | None, now_ts: int) -> list[dict]:
    """Asks that are well formed, not marked unbonded/busy, no more than 60 s old (5 s clock skew allowed),
    keeping each provider's newest."""
    best: dict[str, dict] = {}
    for a in provider_asks or []:
        if not isinstance(a, dict) or a.get("bonded") is False or a.get("idle") is False:
            continue
        pk, sats, ts = a.get("provider_pubkey", a.get("provider")), a.get("ask_sats"), a.get("ts")
        if type(sats) is not int or sats <= 0 or type(ts) is not int or not -5 <= now_ts - ts <= ASK_TTL_S:
            continue
        key = str(pk)
        if key not in best or ts > best[key]["ts"]:
            best[key] = a
    return sorted(best.values(), key=lambda a: (a["ask_sats"], str(a.get("provider_pubkey", a.get("provider")))))


def compute_clearing_price_sats(active_jobs: int, queue_depth: int, total_slots: int,
                                provider_asks: list[dict] | None = None, now_ts: int | None = None) -> dict:
    """Spare capacity (empty queue and a free slot): clearing = max(25, min(curve, lowest fresh ask)).
    Otherwise the curve alone sets the price, so it climbs with load."""
    now = int(time.time()) if now_ts is None else now_ts
    curve = compute_utilization_price_sats(active_jobs, queue_depth, total_slots)
    asks = fresh_asks(provider_asks, now)
    lowest = asks[0]["ask_sats"] if asks else None
    spare = queue_depth <= 0 and active_jobs < total_slots
    if spare and lowest is not None:
        price, mode = max(IDLE_FLOOR_SATS, min(curve, lowest)), "reverse_auction"
    else:
        price, mode = curve, ("idle_floor" if curve == IDLE_FLOOR_SATS else "utilization_curve")
    return {"clearing_sats": price, "curve_sats": curve, "lowest_ask_sats": lowest, "fresh_asks": len(asks),
            "stale_asks": len(provider_asks or []) - len(asks), "mode": mode, "idle_floor_sats": IDLE_FLOOR_SATS,
            "utilization_bps": (max(0, active_jobs) + max(0, queue_depth)) * 10000 // total_slots if total_slots > 0 else None,
            "active_jobs": active_jobs, "queue_depth": queue_depth, "total_slots": total_slots, "now_ts": now}


# ---------------- 5. native mempool (JSONL, stdlib only, thread-safe) ----------------
class P4IMempool:
    """Append-only JSONL log replayed on open. Events: ticket (a job's newest voucher), claim, ask, settle.
    `path=None` keeps everything in memory. All public methods take one re-entrant lock."""

    def __init__(self, path: str | os.PathLike | None = None, total_slots: int = 8) -> None:
        self.path = Path(path) if path is not None else None
        self.total_slots = total_slots
        self._lock = threading.RLock()
        self._jobs: dict[str, dict] = {}
        self._asks: dict[str, dict] = {}
        if self.path is not None:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.exists():
                for line in self.path.read_text(encoding="utf-8").splitlines():
                    try:
                        self._apply(json.loads(line))
                    except (ValueError, KeyError, TypeError):
                        continue  # a torn or foreign line never blocks start-up

    # -- log --
    def _append(self, ev: dict) -> None:
        if self.path is not None:
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(ev, separators=(",", ":"), sort_keys=True) + "\n")
        self._apply(ev)

    def _apply(self, ev: dict) -> None:
        k = ev["k"]
        if k == "ticket":
            t = ev["ticket"]
            j = self._jobs.get(t["job_id"])
            if j is None:
                j = self._jobs[t["job_id"]] = {"job_id": t["job_id"], "status": "open", "submitted_ts": ev["ts"],
                                               "buyer_pubkey": t["buyer_pubkey"], "prompt_sha256": t["prompt_sha256"],
                                               "worker_pubkey": None, "verifier_pubkey": None,
                                               "base_spent_sats": ev.get("base_spent", 0)}
            j.update(ticket=t, nonce=t["nonce"], spent_sats=t["spent_sats"], cap_sats=t["cap_sats"], max_sats=t["max_sats"])
        elif k == "claim":
            j = self._jobs[ev["job_id"]]
            j.update(status="active", worker_pubkey=ev["worker_pubkey"], claimed_ts=ev["ts"])
        elif k == "ask":
            self._asks[ev["ask"]["provider_pubkey"]] = ev["ask"]
        elif k == "settle":
            self._jobs[ev["job_id"]].update(status="slashed" if ev["receipt"]["slashed"] else "settled",
                                            receipt=ev["receipt"], settled_ts=ev["ts"],
                                            worker_pubkey=ev["receipt"]["worker_pubkey"],
                                            verifier_pubkey=ev["receipt"]["verifier_pubkey"])

    @staticmethod
    def _copy(j: dict | None) -> dict | None:
        return None if j is None else json.loads(json.dumps(j))

    # -- API --
    def submit_job(self, ticket: dict, now_ts: int | None = None, prev_nonce: int | None = None,
                   prev_spent: int | None = None) -> dict:
        """Verify and store a `p4i_ticket`. A later ticket for the same job_id must be monotone
        (nonce and spent_sats up, never past cap). For a NEW job_id, `prev_nonce`/`prev_spent` (default
        -1 / 0) are the buyer's running tab from earlier jobs, so one buyer-wide ticket chain can span
        many jobs; this job's price is then spent_sats - prev_spent. Raises ValueError(reason) when rejected."""
        with self._lock:
            old = self._jobs.get(ticket.get("job_id")) if isinstance(ticket, dict) else None
            if old is not None and old["status"] in ("settled", "slashed"):
                raise ValueError("job_closed")
            if old is not None and ticket.get("buyer_pubkey") != old["buyer_pubkey"]:
                raise ValueError("buyer_mismatch")
            if old is not None:
                p_nonce, p_spent = old["nonce"], old["spent_sats"]
            else:
                p_nonce = -1 if prev_nonce is None else prev_nonce
                p_spent = 0 if prev_spent is None else prev_spent
                if type(p_nonce) is not int or not _is_uint(p_spent):
                    raise ValueError("bad_prev")
            ok, why = verify_spend_cap_ticket(ticket, p_nonce, p_spent)
            if not ok:
                raise ValueError(why)
            self._append({"k": "ticket", "ticket": ticket, "base_spent": p_spent,
                          "ts": int(time.time()) if now_ts is None else now_ts})
            return self._copy(self._jobs[ticket["job_id"]])

    def claim_job(self, job_id: str, worker_pubkey: str, now_ts: int | None = None) -> dict:
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None or j["status"] != "open":
                raise ValueError("job_not_open")
            if not _is_hex(worker_pubkey, 64) or worker_pubkey == j["buyer_pubkey"]:
                raise ValueError("bad_worker")
            self._append({"k": "claim", "job_id": job_id, "worker_pubkey": worker_pubkey,
                          "ts": int(time.time()) if now_ts is None else now_ts})
            return self._copy(j)

    def list_open_jobs(self, limit: int | None = None) -> list[dict]:
        """Jobs not yet claimed, oldest first."""
        with self._lock:
            rows = sorted((j for j in self._jobs.values() if j["status"] == "open"),
                          key=lambda j: (j["submitted_ts"], j["job_id"]))
            return [self._copy(j) for j in (rows if limit is None else rows[:limit])]

    def record_ask(self, ask: dict) -> dict:
        """Store a provider's quote (newest per provider wins). Raises ValueError(reason) when malformed."""
        with self._lock:
            ok, why = verify_ask(ask)
            if not ok:
                raise ValueError(why)
            cur = self._asks.get(ask["provider_pubkey"])
            if cur is not None and ask["ts"] < cur["ts"]:
                raise ValueError("stale_ask")
            self._append({"k": "ask", "ask": ask})
            return dict(ask)

    def get_market_snapshot(self, total_slots: int | None = None, now_ts: int | None = None) -> dict:
        with self._lock:
            now = int(time.time()) if now_ts is None else now_ts
            slots = self.total_slots if total_slots is None else total_slots
            st = [j["status"] for j in self._jobs.values()]
            snap = compute_clearing_price_sats(st.count("active"), st.count("open"), slots, list(self._asks.values()), now)
            snap.update(open_jobs=st.count("open"), settled_jobs=st.count("settled"), slashed_jobs=st.count("slashed"))
            return snap

    def settle_job(self, job_id: str, worker_pubkey: str | None = None, verifier_pubkey: str | None = None,
                   output_sha256: str | None = None, spot_sats: int | None = None, slashed: bool = False,
                   now_ts: int | None = None) -> dict:
        """Close a job with the exact split; returns the receipt (the leaf `build_epoch_batch` hashes).
        spot_sats defaults to this job's share of the newest ticket (spent_sats minus the
        tab before the job) and may not exceed it."""
        with self._lock:
            j = self._jobs.get(job_id)
            if j is None:
                raise ValueError("unknown_job")
            if j["status"] in ("settled", "slashed"):
                raise ValueError("already_settled")
            owed = j["spent_sats"] - j["base_spent_sats"]  # this job's share of the buyer's tab
            spot = owed if spot_sats is None else spot_sats
            if not _is_uint(spot) or spot > owed:
                raise ValueError("spot_exceeds_spent")
            worker = worker_pubkey or j["worker_pubkey"]
            if not _is_hex(worker, 64) or (verifier_pubkey is not None and (
                    not _is_hex(verifier_pubkey, 64) or verifier_pubkey == worker)):
                raise ValueError("bad_parties")
            rec = {"job_id": job_id, "buyer_pubkey": j["buyer_pubkey"], "worker_pubkey": worker,
                   "verifier_pubkey": verifier_pubkey, "prompt_sha256": j["prompt_sha256"],
                   "output_sha256": output_sha256, "nonce": j["nonce"], **compute_settlement_split(spot, slashed)}
            self._append({"k": "settle", "job_id": job_id, "receipt": rec, "ts": int(time.time()) if now_ts is None else now_ts})
            return dict(rec)

    def get_job(self, job_id: str) -> dict | None:
        with self._lock:
            return self._copy(self._jobs.get(job_id))

    def list_settled_jobs(self) -> list[dict]:
        """Receipts of every closed job (settled or slashed), ready for `build_epoch_batch`."""
        with self._lock:
            return [dict(j["receipt"]) for j in sorted(self._jobs.values(), key=lambda j: j["job_id"]) if "receipt" in j]


def self_test() -> None:
    """Fast checks (no network): BIP340 round trip, ticket rules, exact split, curve."""
    sec = hashlib.sha256(b"p4i-self-test").digest()
    t = build_ticket(sec, "job-1", 1000, 100, 1, "a" * 64, 500, {"temperature": 0}, "b" * 64, ts=1)
    assert verify_spend_cap_ticket(t, 0, 0) == (True, "ok")
    assert verify_spend_cap_ticket(t, 1, 0)[1] == "nonce_not_monotonic"
    assert all(sum(compute_settlement_split(s)[k] for k in ("worker_sats", "verifier_sats", "pol_crank_sats", "miner_crank_sats")) == s
               for s in range(0, 600))
    assert compute_utilization_price_sats(0, 0, 8) == IDLE_FLOOR_SATS
    print("OK: p4i/v2 self-test passed")


if __name__ == "__main__":
    self_test()
