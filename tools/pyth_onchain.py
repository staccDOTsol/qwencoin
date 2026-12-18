#!/usr/bin/env python3
"""Pyth prices read from Solana, where they were verified: no API key, no Hermes.

Pyth's sponsored pusher keeps one account per sponsored feed on Solana mainnet: the
address is a PDA of the price feed program with seeds [shard u16 LE, feed id], shard 0.
The push program can only write that account by CPI into the receiver program, and the
receiver writes it only after it has checked the update's signatures. So an account

  * owned by the receiver of the same program pair,
  * starting with the PriceUpdateV2 discriminator,
  * naming its own address as write authority (only the push program can sign for it),
  * at verification level Full,
  * holding the feed id it was derived from,

is a price Pyth published and Solana checked. We read it with plain JSON-RPC
(getMultipleAccounts), apply those five checks, then ours (fresh, tight confidence,
positive), and refuse everything else. With several RPCs configured a print counts only
when enough of them return the same bytes, so one lying RPC cannot move a mark.

Two program pairs exist since Pyth's August 26, 2026 upgrade (Pyth Core, upgraded in
place, and Pyth Core Compatible); sponsored updates reach both. We read both and keep
the newest print that passes.

    python3 tools/pyth_onchain.py            # table of every mapped feed, live
    python3 tools/pyth_onchain.py --json     # the same, as the engine sees it

Where Solana has no sponsored account for a feed (or it is stale), Pyth's contract on Monad
is read the same way: getPriceUnsafe(feed id) by eth_call, at one block height on every RPC,
so their answers have to be byte-identical; the contract verified each update when it was
pushed. Monad's sponsored pushes are on 0.2% deviation or an hour, so a Monad print is used
only while the contract shows a print of its own under five minutes old (its pusher is alive).

Prints that are not fresh anywhere are refused: an instrument on such a feed marks nothing
(the engine puts it settle-only) rather than marking on a price nobody can check.

Environment:
    QWG_SOLANA_RPCS      comma-separated RPC URLs (default: Solana's public endpoint alone)
    QWG_MONAD_RPCS       the same for Monad (default: Monad's and dRPC's public endpoints)
    QWG_SOLANA_QUORUM / QWG_MONAD_QUORUM   RPCs that must return identical bytes (default:
                         all configured, at most 2)
    QWG_PYTH_MAX_AGE     seconds a Solana print stays usable (default 300: the slowest
                         sponsored heartbeat is 4 min)
    QWG_PYTH_MAX_CONF_BPS  widest confidence interval accepted, in bps of price (200)
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import sys
import time
import urllib.request
from typing import Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------- programs
# docs.pyth.network/price-feeds/contract-addresses/solana; pyth-solana-receiver-sdk 2.0.0
PROGRAMS = (
    {"name": "core",
     "feed_program": "pythWSnswVUd12oZpeFP8e9CVaEqJg25g1Vtc2biRsT",
     "receiver": "rec5EKMGg6MxZYaMdyBfgwp4d5rB9T1VQH5pJv5LtFJ"},
    {"name": "core-compatible",
     "feed_program": "pyt2F414BA6dPttK6RddPZUdHfapoBN24GL5wbrPCou",
     "receiver": "rec2HHDDnjLfj4kE7VyEtFA1HPGQLK33259532cRyHp"},
)
SHARD = 0
DISCRIMINATOR = bytes([34, 241, 35, 99, 157, 126, 244, 205])  # sha256("account:PriceUpdateV2")[:8]
assert DISCRIMINATOR == hashlib.sha256(b"account:PriceUpdateV2").digest()[:8]
# Solana's own public endpoint. Its quorum is one: set QWG_SOLANA_RPCS to add an RPC of another operator (yours,
# Helius, Triton ..) and the bytes then have to match across them. Monad's defaults are two operators already.
SOLANA_RPCS = ("https://api.mainnet-beta.solana.com",)
SOLANA_LIVENESS = 60  # the freshest sponsored print must be younger than this, or the pusher (or the RPC) is behind
# Pyth Core contracts on Monad (pyth-crosschain contract_manager EvmPriceFeedContracts.json), chain id 143
MONAD = {
    "name": "monad", "chain_id": 143,
    "rpcs": ("https://rpc.monad.xyz", "https://monad-mainnet.drpc.org"),
    "contracts": ("0x2880aB155794e7179c9eE2e38200202908C17B43", "0xB754BA51E3861Ac0Cb67f73CD046dE790A36508d"),
    "max_age": 3600 + 300, "liveness": 300, "update_rule": "sponsored: 1 h heartbeat / 0.2% deviation",
}
GET_PRICE_UNSAFE = "0x96834ad3"  # keccak256("getPriceUnsafe(bytes32)")[:4]

# ---------------------------------------------------------------- base58
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(b) - len(b.lstrip(b"\0"))
    return "1" * pad + out


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + _B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\0" * pad + body


# ---------------------------------------------------------------- PDA
_P = 2 ** 255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def on_curve(b32: bytes) -> bool:
    """curve25519-dalek CompressedEdwardsY::decompress().is_some(), which Solana uses:
    the top bit is the sign, y is taken mod p, and the point exists iff x^2 has a root."""
    y = int.from_bytes(b32, "little") & ((1 << 255) - 1)
    y %= _P
    y2 = y * y % _P
    u, v = (y2 - 1) % _P, (_D * y2 + 1) % _P
    x2 = u * pow(v, _P - 2, _P) % _P
    if x2 == 0:
        return True
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P == 0:
        return True
    x = x * _SQRT_M1 % _P
    return (x * x - x2) % _P == 0


def find_program_address(seeds: Iterable[bytes], program_id: str) -> Tuple[str, int]:
    prog = b58decode(program_id)
    seeds = list(seeds)
    for bump in range(255, -1, -1):
        h = hashlib.sha256(b"".join(seeds) + bytes([bump]) + prog + b"ProgramDerivedAddress").digest()
        if not on_curve(h):
            return b58encode(h), bump
    raise ValueError("no program address")


def feed_account(feed_id_hex: str, feed_program: str, shard: int = SHARD) -> str:
    return find_program_address([struct.pack("<H", shard), bytes.fromhex(feed_id_hex)], feed_program)[0]


# ---------------------------------------------------------------- parse + verify
class Refused(Exception):
    pass


def parse_price_update(data: bytes) -> dict:
    """PriceUpdateV2 (Anchor/Borsh): disc 8 | write_authority 32 | verification_level
    (0 = Partial{num_signatures u8}, 1 = Full) | PriceFeedMessage | posted_slot u64."""
    if len(data) < 8 + 32 + 1 + 84 + 8:
        raise Refused(f"account is {len(data)} bytes, too short for PriceUpdateV2")
    if data[:8] != DISCRIMINATOR:
        raise Refused("not a PriceUpdateV2 account (discriminator)")
    tag = data[40]
    if tag == 1:
        level, off = "full", 41
    elif tag == 0:
        level, off = f"partial:{data[41]}", 42
    else:
        raise Refused(f"unknown verification level tag {tag}")
    feed_id = data[off:off + 32]
    price, conf, expo, publish_time, prev_publish_time, ema_price, ema_conf = struct.unpack_from("<qQiqqqQ", data, off + 32)
    (posted_slot,) = struct.unpack_from("<Q", data, off + 84)
    return {
        "write_authority": b58encode(data[8:40]), "verification": level,
        "feed_id": feed_id.hex(), "price": price, "conf": conf, "expo": expo,
        "publish_time": publish_time, "prev_publish_time": prev_publish_time,
        "ema_price": ema_price, "ema_conf": ema_conf, "posted_slot": posted_slot,
    }


def _rpcs(env: str, default: Iterable[str]) -> List[str]:
    return [u.strip() for u in (os.environ.get(env) or ",".join(default)).split(",") if u.strip()]


def policy() -> dict:
    rpcs = _rpcs("QWG_SOLANA_RPCS", SOLANA_RPCS)
    quorum = int(os.environ.get("QWG_SOLANA_QUORUM") or min(2, len(rpcs)))
    mrpcs = _rpcs("QWG_MONAD_RPCS", MONAD["rpcs"])
    mquorum = int(os.environ.get("QWG_MONAD_QUORUM") or min(2, len(mrpcs)))
    return {
        "rpcs": rpcs,
        "quorum": max(1, min(quorum, len(rpcs))),
        "max_age": int(os.environ.get("QWG_PYTH_MAX_AGE") or 300),
        "liveness": SOLANA_LIVENESS,
        "max_conf_bps": int(os.environ.get("QWG_PYTH_MAX_CONF_BPS") or 200),
        "monad": {**MONAD, "rpcs": mrpcs, "quorum": max(1, min(mquorum, len(mrpcs)))},
    }


def check(acct: dict, *, address: str, program: dict, feed_id_hex: str, now: float,
          max_age: int, max_conf_bps: int) -> dict:
    """The Solana checks, then ours. Returns the parsed print or raises Refused."""
    if acct is None:
        raise Refused("no such account (feed not sponsored on Solana)")
    if acct.get("owner") != program["receiver"]:
        raise Refused(f"owner {acct.get('owner')} is not the receiver {program['receiver']}")
    data = base64.b64decode(acct["data"][0])
    p = parse_price_update(data)
    if p["write_authority"] != address:
        raise Refused("write authority is not the feed account itself")
    if p["verification"] != "full":
        raise Refused(f"verification level {p['verification']}, need full")
    if p["feed_id"] != feed_id_hex.lower():
        raise Refused(f"account holds feed {p['feed_id'][:12]}, expected {feed_id_hex[:12]}")
    if p["price"] <= 0:
        raise Refused("price is not positive")
    age = now - p["publish_time"]
    if age < -10:
        raise Refused(f"publish_time is {-age:.0f}s in the future")
    if age > max_age:
        raise Refused(f"stale: published {age:.0f}s ago (limit {max_age}s)")
    if p["conf"] * 10_000 > p["price"] * max_conf_bps:
        raise Refused(f"confidence {p['conf'] * 10_000 / p['price']:.0f} bps wider than {max_conf_bps}")
    p["age_sec"] = round(age, 1)
    p["data_sha256"] = hashlib.sha256(data).hexdigest()
    return p


def _rpc(url: str, method: str, params: list, timeout: float = 10.0) -> dict:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                         "User-Agent": "qwencoin-pyth-onchain/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        out = json.loads(r.read())
    if "error" in out:
        raise RuntimeError(f"{url}: {out['error']}")
    return out["result"]


def fetch_accounts(url: str, addresses: List[str], commitment: str = "confirmed") -> Tuple[int, Dict[str, Optional[dict]]]:
    got: Dict[str, Optional[dict]] = {}
    slot = 0
    for i in range(0, len(addresses), 100):  # getMultipleAccounts takes at most 100 keys
        chunk = addresses[i:i + 100]
        res = _rpc(url, "getMultipleAccounts", [chunk, {"encoding": "base64", "commitment": commitment}])
        slot = max(slot, int(res["context"]["slot"]))
        got.update(zip(chunk, res["value"]))
    return slot, got


_ADDR_CACHE: Dict[Tuple[str, str], str] = {}


def addresses_for(feed_id_hex: str) -> List[Tuple[dict, str]]:
    out = []
    for prog in PROGRAMS:
        key = (feed_id_hex, prog["feed_program"])
        if key not in _ADDR_CACHE:
            _ADDR_CACHE[key] = feed_account(feed_id_hex, prog["feed_program"])
        out.append((prog, _ADDR_CACHE[key]))
    return out


def read_solana(feeds: Dict[str, str], *, pol: Optional[dict] = None, now: Optional[float] = None,
                fetch=fetch_accounts) -> Dict[str, dict]:
    """feeds: {symbol: feed id hex}. Returns {symbol: {"ok": True, ...print, "proof": {...}}
    or {"ok": False, "refused": [reasons]}} for every symbol."""
    pol = pol or policy()
    now = time.time() if now is None else now
    plan = {sym: addresses_for(fid) for sym, fid in feeds.items() if fid}
    keys = sorted({addr for pairs in plan.values() for _, addr in pairs})
    views: List[Tuple[str, int, Dict[str, Optional[dict]]]] = []
    errors = []
    for url in pol["rpcs"]:
        try:
            slot, accts = fetch(url, keys)
            views.append((url, slot, accts))
        except Exception as ex:  # an RPC that cannot answer simply does not vote
            errors.append(f"{url}: {type(ex).__name__}: {ex}"[:200])
    out: Dict[str, dict] = {}
    for sym, fid in feeds.items():
        if not fid:
            out[sym] = {"ok": False, "refused": ["no Pyth Core feed id mapped"]}
            continue
        best, refused = None, []
        for prog, addr in plan[sym]:
            votes: Dict[str, List[Tuple[str, int]]] = {}
            for url, slot, accts in views:
                a = accts.get(addr)
                raw = a["data"][0] if a else ""
                votes.setdefault(f"{a and a.get('owner')}|{raw}", []).append((url, slot))
            # the byte-identical view most RPCs agree on; ties go to the first configured
            tally = sorted(votes.items(), key=lambda kv: -len(kv[1]))
            if not tally:
                refused.append(f"{prog['name']}: no RPC answered")
                continue
            blob, voters = tally[0]
            if len(voters) < pol["quorum"]:
                refused.append(f"{prog['name']}: {len(voters)} of {len(views)} RPCs agree, need {pol['quorum']}")
                continue
            owner, raw = blob.split("|", 1)
            acct = {"owner": owner, "data": [raw, "base64"]} if raw else None
            try:
                p = check(acct, address=addr, program=prog, feed_id_hex=fid, now=now,
                          max_age=pol["max_age"], max_conf_bps=pol["max_conf_bps"])
            except Refused as ex:
                refused.append(f"{prog['name']}: {ex}")
                continue
            p["proof"] = {
                "source": "pyth-solana", "chain": "solana-mainnet", "program": prog["feed_program"], "receiver": prog["receiver"],
                "account": addr, "shard": SHARD, "feed_id": fid, "posted_slot": p["posted_slot"],
                "context_slot": min(s for _, s in voters), "publish_time": p["publish_time"],
                "price": p["price"], "conf": p["conf"], "expo": p["expo"],
                "data_sha256": p["data_sha256"], "rpcs_agree": len(voters), "rpcs_asked": len(views),
            }
            if best is None or (p["publish_time"], p["posted_slot"]) > (best["publish_time"], best["posted_slot"]):
                best = p
        if best is None:
            out[sym] = {"ok": False, "refused": refused + errors}
        else:
            best["ok"] = True
            best["usd"] = best["price"] * (10.0 ** best["expo"])
            best["conf_bps"] = round(best["conf"] * 10_000 / best["price"], 2)
            best["max_age"] = pol["max_age"]
            out[sym] = best
    # The sponsored pusher keeps BTC and SOL seconds old: if nothing read is fresh, it (or every RPC) is behind,
    # and an older print's "within 0.5%" no longer holds.
    newest = max((r["publish_time"] for r in out.values() if r["ok"]), default=0)
    if newest and now - newest > pol["liveness"]:
        for sym, r in list(out.items()):
            if r["ok"]:
                out[sym] = {"ok": False, "refused": [f"solana: newest sponsored print is {now - newest:.0f}s old (pusher or RPCs behind)"]}
    return out


read_feeds = read_solana  # the first name


# ---------------------------------------------------------------- EVM (Monad)
def _evm_batch(url: str, calls: List[Tuple[str, list]], timeout: float = 10.0) -> List[dict]:
    body = json.dumps([{"jsonrpc": "2.0", "id": i, "method": m, "params": p} for i, (m, p) in enumerate(calls)]).encode()
    req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json", "User-Agent": "qwencoin-pyth-onchain/1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        got = json.loads(r.read())
    if isinstance(got, dict):  # an RPC that does not batch answers with one error
        raise RuntimeError(f"{url}: {got.get('error')}")
    return sorted(got, key=lambda x: x.get("id", 0))


def evm_height(url: str) -> int:
    return int(_evm_batch(url, [("eth_blockNumber", [])])[0]["result"], 16)


def evm_prices(url: str, contract: str, feed_ids: List[str], block: int) -> List[Optional[str]]:
    """getPriceUnsafe(id) for each feed at one block: the raw 32*4-byte answers (None where it reverted)."""
    calls = [("eth_call", [{"to": contract, "data": GET_PRICE_UNSAFE + fid}, hex(block)]) for fid in feed_ids]
    out = []
    for r in _evm_batch(url, calls):
        res = r.get("result")
        out.append(res if isinstance(res, str) and len(res) >= 2 + 256 else None)
    return out


def parse_evm_price(res: str) -> dict:
    b = bytes.fromhex(res[2:])
    word = lambda i: b[32 * i:32 * (i + 1)]  # noqa: E731
    return {"price": int.from_bytes(word(0), "big", signed=True), "conf": int.from_bytes(word(1), "big"),
            "expo": int.from_bytes(word(2), "big", signed=True), "publish_time": int.from_bytes(word(3), "big")}


def read_evm(feeds: Dict[str, str], *, chain: Optional[dict] = None, now: Optional[float] = None,
             height=evm_height, prices=evm_prices) -> Dict[str, dict]:
    """The same contract read on every RPC at one block height; a feed counts where enough RPCs give identical
    bytes, the print is fresh within the chain's push rule and the contract shows its pusher alive."""
    chain = chain or policy()["monad"]
    now = time.time() if now is None else now
    syms = [s for s, f in feeds.items() if f]
    fids = [feeds[s].lower() for s in syms]
    errors: List[str] = []
    heights = {}
    for url in chain["rpcs"]:
        try:
            heights[url] = height(url)
        except Exception as ex:
            errors.append(f"{chain['name']} {url}: {type(ex).__name__}: {str(ex)[:120]}")
    out: Dict[str, dict] = {s: {"ok": False, "refused": [f"{chain['name']}: no Pyth Core feed id mapped"]} for s, f in feeds.items() if not f}
    if len(heights) < chain["quorum"]:
        for s in syms:
            out[s] = {"ok": False, "refused": [f"{chain['name']}: {len(heights)} RPCs answered, need {chain['quorum']}"] + errors}
        return out
    block = min(heights.values()) - 2  # a height every RPC has: the answers must then be byte-identical
    best: Dict[str, dict] = {}
    refused: Dict[str, List[str]] = {s: [] for s in syms}
    for contract in chain["contracts"]:
        answers = {}
        for url in heights:
            try:
                answers[url] = prices(url, contract, fids, block)
            except Exception as ex:
                errors.append(f"{chain['name']} {url}: {type(ex).__name__}: {str(ex)[:120]}")
        live = 0
        rows = {}
        for i, sym in enumerate(syms):
            votes: Dict[Optional[str], int] = {}
            for url, res in answers.items():
                votes[res[i]] = votes.get(res[i], 0) + 1
            if not votes:
                continue
            raw, n = max(votes.items(), key=lambda kv: kv[1])
            if n < chain["quorum"]:
                refused[sym].append(f"{chain['name']} {contract[:10]}: {n} of {len(answers)} RPCs agree")
                continue
            if raw is None:
                refused[sym].append(f"{chain['name']} {contract[:10]}: no price for this feed")
                continue
            p = parse_evm_price(raw)
            live = max(live, p["publish_time"])
            rows[sym] = (p, raw, n)
        for sym, (p, raw, n) in rows.items():
            age = now - p["publish_time"]
            why = None
            if now - live > chain["liveness"]:
                why = f"newest print on the contract is {now - live:.0f}s old (pusher behind)"
            elif p["price"] <= 0:
                why = "price is not positive"
            elif age < -10:
                why = f"publish_time is {-age:.0f}s in the future"
            elif age > chain["max_age"]:
                why = f"stale: published {age:.0f}s ago (limit {chain['max_age']}s)"
            elif p["conf"] * 10_000 > p["price"] * policy()["max_conf_bps"]:
                why = f"confidence {p['conf'] * 10_000 / p['price']:.0f} bps too wide"
            if why:
                refused[sym].append(f"{chain['name']} {contract[:10]}: {why}")
                continue
            p.update(feed_id=feeds[sym].lower(), age_sec=round(age, 1), ok=True,
                     usd=p["price"] * (10.0 ** p["expo"]), conf_bps=round(p["conf"] * 10_000 / p["price"], 2),
                     max_age=chain["max_age"])
            p["proof"] = {
                "source": "pyth-evm", "chain": f"{chain['name']}:{chain['chain_id']}", "contract": contract,
                "call": GET_PRICE_UNSAFE + feeds[sym].lower(), "block": block, "feed_id": feeds[sym].lower(),
                "publish_time": p["publish_time"], "price": p["price"], "conf": p["conf"], "expo": p["expo"],
                "result_sha256": hashlib.sha256(bytes.fromhex(raw[2:])).hexdigest(),
                "rpcs_agree": n, "rpcs_asked": len(answers), "update_rule": chain["update_rule"],
            }
            if sym not in best or p["publish_time"] > best[sym]["publish_time"]:
                best[sym] = p
    for sym in syms:
        out[sym] = best.get(sym) or {"ok": False, "refused": refused[sym] + errors}
    return out


# ---------------------------------------------------------------- Pyth Pro (a key), trusted signers from Solana
PRO_PROGRAM = "pytd2yyk641x7ak7mkaasSJVXh6YYZnC7wTmtgAyxPt"  # Pyth Pro on Solana; its Storage PDA ["storage"]
PRO_URL = "https://pyth-lazer.dourolabs.app/v1/latest_price"
PRO_MAX_AGE = 45  # a Pro print is milliseconds old when fetched; three refreshes at most


def pro_signers(pol: Optional[dict] = None, now: Optional[float] = None, fetch=fetch_accounts) -> Tuple[List[str], dict]:
    """The Ed25519 keys Pyth Pro updates must be signed by, read from the Pyth Pro program's Storage account on
    Solana (pyth-lazer-solana-contract 0.11: disc 8 | top_authority 32 | treasury 32 | fee u64 | n u8 |
    5 x (pubkey 32, expires_at i64) | ...), unexpired ones only. PYTH_PRO_TRUSTED_SIGNERS, if set, is used instead."""
    env = [k.strip().lower() for k in (os.environ.get("PYTH_PRO_TRUSTED_SIGNERS") or "").split(",") if len(k.strip()) == 64]
    if env:
        return env, {"from": "PYTH_PRO_TRUSTED_SIGNERS"}
    pol = pol or policy()
    now = time.time() if now is None else now
    addr = find_program_address([b"storage"], PRO_PROGRAM)[0]
    views = []
    for url in pol["rpcs"]:
        try:
            slot, got = fetch(url, [addr])
            views.append((slot, got.get(addr)))
        except Exception:  # noqa: BLE001
            pass
    blobs = {(a or {}).get("owner", "") + "|" + ((a or {}).get("data") or [""])[0] for _, a in views}
    if len(views) < pol["quorum"] or len(blobs) != 1:
        return [], {"from": "solana", "error": f"{len(views)} RPCs answered, {len(blobs)} different answers"}
    owner, raw = blobs.pop().split("|", 1)
    if owner != PRO_PROGRAM or not raw:
        return [], {"from": "solana", "error": "storage account missing or not owned by the Pyth Pro program"}
    d = base64.b64decode(raw)
    n, o, keys = d[8 + 32 + 32 + 8], 8 + 32 + 32 + 8 + 1, []
    for i in range(min(n, 5)):
        pk, (exp,) = d[o + 40 * i:o + 40 * i + 32], struct.unpack_from("<q", d, o + 40 * i + 32)
        if exp > now:
            keys.append(pk.hex())
    return keys, {"from": "solana", "storage": addr, "slot": min(s for s, _ in views)}


def read_pro(feeds: Dict[str, int], *, key: str, signers: List[str], trust: dict, now: Optional[float] = None,
             post=None) -> Dict[str, dict]:
    """feeds: {symbol: Pyth Pro (Lazer) feed id}. One signed update for all of them, verified against the signers
    from Solana; the signed bytes themselves are the proof (anyone can check the signature offline)."""
    from exchange_pyth import PythVerifyError, verify_pyth_pro_proof
    now = time.time() if now is None else now
    ids = sorted({int(v) for v in feeds.values() if v})
    body = {"channel": os.environ.get("QWG_PYTH_PRO_CHANNEL") or "fixed_rate@200ms", "formats": ["solana"],
            "properties": ["price", "exponent", "confidence"], "priceFeedIds": ids,
            "jsonBinaryEncoding": "hex", "parsed": False}
    out: Dict[str, dict] = {}
    try:
        if post is None:
            req = urllib.request.Request(PRO_URL, data=json.dumps(body).encode(), headers={
                "Authorization": f"Bearer {key}", "Content-Type": "application/json", "User-Agent": "qwencoin-pyth-onchain/1"})
            with urllib.request.urlopen(req, timeout=10) as r:
                resp = json.loads(r.read())
        else:
            resp = post(body)
        raw = bytes.fromhex(str(((resp.get("solana") or {}).get("data")) or ""))
        v = verify_pyth_pro_proof(raw, trusted_signers=signers)
    except (PythVerifyError, ValueError, OSError, KeyError, TypeError) as ex:
        return {s: {"ok": False, "refused": [f"pyth pro: {type(ex).__name__}: {str(ex)[:160]}"]} for s in feeds}
    published = v["publish_us"] / 1e6
    for sym, fid in feeds.items():
        f = v["feeds"].get(str(fid)) if fid else None
        if not f or "price_raw" not in f:
            out[sym] = {"ok": False, "refused": ["pyth pro: not in the signed update"]}
            continue
        price, expo, conf = int(f["price_raw"]), int(f["exponent"]), int(f.get("confidence_raw") or 0)
        age = now - published
        why = ("price is not positive" if price <= 0 else f"stale: {age:.0f}s" if age > PRO_MAX_AGE else
               f"publish time {-age:.0f}s ahead" if age < -10 else
               f"confidence {conf * 10_000 / price:.0f} bps too wide" if conf * 10_000 > price * policy()["max_conf_bps"] else None)
        if why:
            out[sym] = {"ok": False, "refused": [f"pyth pro: {why}"]}
            continue
        out[sym] = {"ok": True, "price": price, "expo": expo, "conf": conf, "publish_time": int(published),
                    "age_sec": round(age, 1), "usd": price * (10.0 ** expo), "conf_bps": round(conf * 10_000 / price, 2),
                    "max_age": PRO_MAX_AGE, "feed_id": str(fid),
                    "proof": {"source": "pyth-pro", "chain": "pyth-pro", "feed": int(fid), "signer": v["signer"],
                              "publish_us": v["publish_us"], "update_hex": raw.hex(), "update_sha256": v["proof_sha256"],
                              "trusted_signers": trust, "price": price, "expo": expo, "conf": conf,
                              "publish_time": int(published), "rpcs_agree": 0, "rpcs_asked": 0}}
    return out


CROSS_BPS = 50  # Solana's and Monad's prints of one feed may differ by this much plus both confidence intervals


def read_all(feeds: Dict[str, str], *, pol: Optional[dict] = None, now: Optional[float] = None,
             solana=None, evm=None, pro=None, lazer: Optional[Dict[str, int]] = None) -> Dict[str, dict]:
    """Every source, every feed: Solana's sponsored accounts, Monad's contract, and Pyth Pro when PYTH_API_KEY is
    set (its signers read from Solana). Where two sources both have a fresh print they must agree (within
    CROSS_BPS plus both confidence intervals) or none is used. A signed Pro update is kept first (its proof is
    the signature itself), then the print more RPCs agreed on, then the newer; its proof names the prints it was
    checked against. A refusal lists every source's reason."""
    pol = pol or policy()
    now = time.time() if now is None else now
    got = [(solana or read_solana)(feeds, pol=pol, now=now),
           (evm or read_evm)({s: f for s, f in feeds.items() if f}, chain=pol["monad"], now=now)]
    key = os.environ.get("PYTH_API_KEY") or ""
    if pro is not None or (key and lazer):
        if pro is None:
            signers, trust = pro_signers(pol, now)
            pro_res = (read_pro(lazer, key=key, signers=signers, trust=trust, now=now) if signers
                       else {s: {"ok": False, "refused": [f"pyth pro: no trusted signer ({trust.get('error', 'none')})"]} for s in lazer})
        else:
            pro_res = pro(feeds, now=now)
        got.append(pro_res)
    out = {}
    for s in feeds:
        rows = [g.get(s) or {} for g in got]
        oks = [r for r in rows if r.get("ok")]
        if not oks:
            out[s] = {"ok": False, "refused": [x for r in rows for x in r.get("refused", [])]}
            continue
        bad = None
        for i, a in enumerate(oks):
            for b in oks[i + 1:]:
                gap = abs(a["usd"] - b["usd"]) * 10_000 / min(a["usd"], b["usd"])
                room = CROSS_BPS + a["conf_bps"] + b["conf_bps"]
                if gap > room:
                    bad = f"{a['proof']['chain']} {a['usd']:.6g} and {b['proof']['chain']} {b['usd']:.6g} disagree by {gap:.0f} bps (allowed {room:.0f})"
        if bad:
            out[s] = {"ok": False, "refused": [bad]}
            continue
        pick = max(oks, key=lambda r: (r["proof"]["source"] == "pyth-pro", r["proof"]["rpcs_agree"], r["publish_time"]))
        others = [r for r in oks if r is not pick]
        if others:
            pick = {**pick, "proof": {**pick["proof"], "checked_against": [{
                "source": o["proof"]["source"], "chain": o["proof"]["chain"], "price": o["price"],
                "expo": o["expo"], "publish_time": o["publish_time"], "digest": proof_digest(o["proof"])} for o in others]}}
        out[s] = pick
    return out


def proof_digest(proof: dict) -> str:
    """What the engine's WAL and the chain anchor commit to for one print."""
    return hashlib.sha256(json.dumps(proof, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def main(argv: List[str]) -> int:
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from exchange_pyth import PYTH_FEEDS
    feeds = {sym: (m.get("pyth_feed_id") or "") for sym, m in PYTH_FEEDS.items() if sym != "USD"}
    lazer = {sym: m.get("pyth_lazer_id") for sym, m in PYTH_FEEDS.items() if sym != "USD" and m.get("pyth_lazer_id")}
    res = read_all(feeds, lazer=lazer)
    if "--json" in argv:
        print(json.dumps(res, indent=1, sort_keys=True))
        return 0
    for sym, r in res.items():
        if r["ok"]:
            pf = r["proof"]
            where = (f"slot {pf['posted_slot']}  {pf['account']}" if pf["source"] == "pyth-solana" else
                     f"{pf['chain']} block {pf['block']}  {pf['contract']}" if pf["source"] == "pyth-evm" else
                     f"pyth pro, signed by {pf['signer'][:16]}..")
            print(f"{sym:5} {r['usd']:>14,.6f}  ±{r['conf_bps']:>6} bps  age {r['age_sec']:>7}s  {where}")
        else:
            print(f"{sym:5} refused: {'; '.join(r['refused'])[:160]}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
