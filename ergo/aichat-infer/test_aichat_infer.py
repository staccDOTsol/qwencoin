#!/usr/bin/env python3
"""Comprehensive regression, loopback HTTP, diff, and hygiene test suite for `aichat.fyi/infer`.

Verifies:
  1. `py_compile` on staged `tools/web.py` and `tools/p4i_web_index.py` (zero `__pycache__`).
  2. Exact surgical diff integrity (`WEB-PY-SURGICAL-DIFF.patch`) against `baseline/web.py`.
  3. Byte-for-byte verbatim dashboard sync (`staged/tools/pay4inference_dash.html` ==
     `hf-space-pay4inference/index.html`), zero external CDNs, zero XSS sinks, valid HF YAML.
  4. Real loopback HTTP/1.1 `ThreadingHTTPServer` running staged `tools/web.py`:
     - Zero regressions on `/`, `/graph`, `/post/*`, `/u/*`, `/graph/status.json`,
       `/graph/feed.json`, `/graph/identities.json`, `/graph/stakes.json`,
       `/graph/agents.txt`, `/llms.txt`, `/sitemap.xml`, `OPTIONS`.
     - Full `/infer`, `/infer/`, `HEAD /infer`, `/infer/status.json`, `/infer/jobs.json`,
       `/infer/providers.json`, `/infer/feed.json` parsing synthetic `p4i/v2` + `p4i/v1`
       envelopes (`job`, `commit`, `reveal`, `reexec`, `dispute_step`, `settle`, `slash`,
       `provider`, `claim`) cleanly with strict CSP + `X-Content-Type-Options: nosniff` +
       `Access-Control-Allow-Origin: *`.
  5. Graceful behavior when Graph index is warming up (`g.snap is None`), empty, contains
     malformed JSON, or when `pay4inference_dash.html` is absent.
  6. Hygiene & candor audit: `0` secrets, `0` local user paths, `0` `__pycache__`,
     and `candor_hygiene_gate.py --fail-on warn` = `PASS (0/0/0)`.

Research & Candor Notice:
  Unaudited experimental open-source test suite for research and educational purposes only.
  Does not touch any live production server, never posts to mainnet, and makes no financial
  or uptime guarantees.
"""

from __future__ import annotations

import base64
import difflib
import hashlib
import http.client
import importlib.util
import json
import os
import py_compile
import re
import subprocess
import sys
import tempfile
import threading
import types
from http.server import ThreadingHTTPServer
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BASELINE_WEB = HERE / "baseline" / "web.py"
STAGED_TOOLS = HERE / "staged" / "tools"
STAGED_WEB = STAGED_TOOLS / "web.py"
STAGED_P4I = STAGED_TOOLS / "p4i_web_index.py"
STAGED_DASH = STAGED_TOOLS / "pay4inference_dash.html"
HF_SPACE_DIR = HERE / "hf-space-pay4inference"
HF_SPACE_INDEX = HF_SPACE_DIR / "index.html"
HF_SPACE_README = HF_SPACE_DIR / "README.md"
DIFF_PATCH = HERE / "WEB-PY-SURGICAL-DIFF.patch"

CANDOR_GATE = HERE.parent / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
SOURCE_DASH = HERE.parent / "pay4vwork" / "protocol" / "pay4inference_dash.html"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _http_req(
    host: str,
    port: int,
    method: str,
    target: str,
) -> tuple[int, dict[str, list[str]], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=10)
    try:
        conn.request(method, target, headers={"Host": f"{host}:{port}", "Connection": "close"})
        resp = conn.getresponse()
        body = resp.read()
        hdrs: dict[str, list[str]] = {}
        for k, v in resp.getheaders():
            hdrs.setdefault(k.lower(), []).append(v)
        return resp.status, hdrs, body
    finally:
        conn.close()


def _load_staged_web_module(tmp_run_dir: Path) -> Any:
    """Import `staged/tools/web.py` cleanly with isolated in-memory stubs for `net` and `fun`."""
    saved_modules = {k: sys.modules.get(k) for k in ("net", "fun", "p4i_web_index", "staged_web_uut")}
    saved_path = list(sys.path)

    net_stub = types.ModuleType("net")
    net_stub.RUN = tmp_run_dir
    net_stub.datadir = lambda node: tmp_run_dir / f"node{node}"
    net_stub.ordport = lambda node: 18080
    net_stub.cli = lambda *a, **k: {}
    net_stub.ord_get = lambda *a, **k: {}
    net_stub.ord_height = lambda *a, **k: 14412
    net_stub.ord_wait = lambda *a, **k: None

    fun_stub = types.ModuleType("fun")
    fun_stub.PORT = 18090
    fun_stub.serving = lambda: False

    sys.modules["net"] = net_stub
    sys.modules["fun"] = fun_stub
    if str(STAGED_TOOLS) not in sys.path:
        sys.path.insert(0, str(STAGED_TOOLS))

    try:
        spec = importlib.util.spec_from_file_location("staged_web_uut", STAGED_WEB)
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        sys.modules["staged_web_uut"] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        # Keep `p4i_web_index` importable via `STAGED_TOOLS` while server runs
        for k in ("net", "fun"):
            if saved_modules[k] is not None:
                sys.modules[k] = saved_modules[k]
        # Restore path except keep STAGED_TOOLS for lazy import in web.Handler
        sys.path[:] = [str(STAGED_TOOLS)] + [p for p in saved_path if p != str(STAGED_TOOLS)]


def _make_synthetic_graph() -> Any:
    """Build a realistic read-only `Graph` stub containing normal posts + `p4i/v2` + `p4i/v1` flows."""
    pk_buyer = "11" * 32
    pk_alice = "aa" * 32
    pk_bob = "bb" * 32
    pk_cheater = "cc" * 32
    pk_reserved = "dd" * 32

    w_inkling = "7a" * 32
    t_inkling = "8b" * 32
    ctx_sha_1 = "31" * 32
    ctx_sha_2 = "32" * 32
    out_sha_ok = "41" * 32
    out_sha_fake = "42" * 32
    out_sha_true = "43" * 32
    pogt_ok = "51" * 32
    lp_root = "61" * 32
    sig_dummy = "9e" * 64

    def _post(num: int, author: str, name: str, text: str, height: int = 14410, ts: str = "2026-12-01T21:00:00Z", att: list | None = None) -> dict[str, Any]:
        iid = f"{num:064x}i0"
        return {
            "number": num,
            "id": iid,
            "height": height,
            "time": ts,
            "author": author,
            "name": name,
            "seq": num,
            "text": text,
            "sig": sig_dummy,
            "re": None,
            "root": iid,
            "att": att or [],
            "to": [],
            "answers": 0,
            "tips": {"sats": 0, "count": 0, "from": []},
        }

    # 1. Normal non-p4i Graph post + malformed JSON post (must be ignored safely!)
    posts = [
        _post(101, pk_alice, "alice-peer", "Regular Qwencoin Graph status message at block 14409."),
        _post(102, pk_bob, "bob-verifier", "P4I/2:{not valid json at all"),
        _post(103, pk_bob, "bob-verifier", '{"v":"other/9","op":"job","job_id":"ignore-me"}'),
    ]

    # 2. Provider capability announcement (op == "provider")
    env_provider = {
        "v": "p4i/v2",
        "op": "provider",
        "envelope_id": "e0" * 32,
        "provider_pubkey": pk_alice,
        "name": "alice-peer",
        "models": [
            {
                "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                "model_weights_sha256": w_inkling,
                "chat_template_sha256": t_inkling,
                "max_ctx": 32768,
                "price_per_1k_sats": 1000,
                "quantization": "IQ4_XS",
                "supports_p4i_v2": True,
            }
        ],
        "timestamp": 1796158800,
        "sig_bip340": sig_dummy,
    }
    posts.append(_post(104, pk_alice, "alice-peer", "P4I/2:" + json.dumps(env_provider, separators=(",", ":"))))

    # 3. Full p4i/v2 settled lifecycle (job -> commit A -> commit B -> reveal A -> reexec MATCH B -> settle)
    env_job_1 = {
        "v": "p4i/v2",
        "op": "job",
        "envelope_id": "e1" * 32,
        "job_id": "job-v2-settled",
        "buyer_pubkey": pk_buyer,
        "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "context_sha256": ctx_sha_1,
        "anchor_block_height": 14410,
        "anchor_block_hash": "00" * 32,
        "decoding_spec": {"temperature": 0, "seed": 42, "max_tokens": 128, "top_k": 1},
        "bounty_sats": 1000,
        "verifier_bounty_sats": 250,
        "min_reexec_verifiers": 1,
        "timestamp": 1796158810,
        "sig_bip340": sig_dummy,
    }
    env_commit_1a = {
        "v": "p4i/v2",
        "op": "commit",
        "envelope_id": "e2" * 32,
        "job_id": "job-v2-settled",
        "role": "worker",
        "worker_id": "alice-slot-1",
        "pubkey": pk_alice,
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "commit_hash": "a1" * 32,
        "vrf_ticket": "b1" * 32,
        "timestamp": 1796158820,
        "sig_bip340": sig_dummy,
    }
    env_commit_1b = {
        "v": "p4i/v2",
        "op": "commit",
        "envelope_id": "e3" * 32,
        "job_id": "job-v2-settled",
        "role": "verifier",
        "verifier_id": "bob-slot-1",
        "pubkey": pk_bob,
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "commit_hash": "a2" * 32,
        "vrf_ticket": "b2" * 32,
        "timestamp": 1796158825,
        "sig_bip340": sig_dummy,
    }
    env_reveal_1a = {
        "v": "p4i/v2",
        "op": "reveal",
        "envelope_id": "e4" * 32,
        "job_id": "job-v2-settled",
        "role": "worker",
        "worker_id": "alice-slot-1",
        "pubkey": pk_alice,
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "output_text": "Verified deterministic Inkling reply.",
        "output_sha256": out_sha_ok,
        "logprob_root": lp_root,
        "pogt_root": pogt_ok,
        "timestamp": 1796158830,
        "sig_bip340": sig_dummy,
    }
    env_reexec_1b = {
        "v": "p4i/v2",
        "op": "reexec",
        "envelope_id": "e5" * 32,
        "job_id": "job-v2-settled",
        "verifier_id": "bob-slot-1",
        "verifier_pubkey": pk_bob,
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "verdict": "MATCH",
        "exact_match": True,
        "match_mode": "greedy_replay",
        "match_ratio_bps": 10000,
        "first_divergent_index": None,
        "max_logprob_gap_milli": 0,
        "verifier_output_sha256": out_sha_ok,
        "timestamp": 1796158835,
        "sig_bip340": sig_dummy,
    }
    env_settle_1 = {
        "v": "p4i/v2",
        "op": "settle",
        "envelope_id": "e6" * 32,
        "job_id": "job-v2-settled",
        "verdict": "CONSENSUS_VERIFIED_SETTLED",
        "accounting": {
            "escrow_in": 1250,
            "worker_payout": 1000,
            "verifier_payout": 250,
            "buyer_refund": 0,
            "slash_burn": 0,
            "supply_drift": 0,
        },
        "settler_pubkey": pk_bob,
        "timestamp": 1796158840,
        "sig_bip340": sig_dummy,
    }
    for offset, (auth, nm, env) in enumerate(
        [
            (pk_buyer, "buyer-1", env_job_1),
            (pk_alice, "alice-peer", env_commit_1a),
            (pk_bob, "bob-verifier", env_commit_1b),
            (pk_alice, "alice-peer", env_reveal_1a),
            (pk_bob, "bob-verifier", env_reexec_1b),
            (pk_bob, "bob-verifier", env_settle_1),
        ],
        start=105,
    ):
        posts.append(_post(offset, auth, nm, "P4I/2:" + json.dumps(env, separators=(",", ":")), height=14411, ts="2026-12-01T21:05:00Z"))

    # 4. Full p4i/v2 model-substitution slash lifecycle (job -> commit -> reveal -> reexec MISMATCH -> dispute_step -> slash)
    env_job_2 = {
        "v": "p4i/v2",
        "op": "job",
        "envelope_id": "f1" * 32,
        "job_id": "job-v2-slashed",
        "buyer_pubkey": pk_buyer,
        "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "context_sha256": ctx_sha_2,
        "anchor_block_height": 14411,
        "bounty_sats": 1000,
        "verifier_bounty_sats": 250,
        "min_reexec_verifiers": 1,
        "timestamp": 1796158900,
        "sig_bip340": sig_dummy,
    }
    env_commit_2c = {
        "v": "p4i/v2",
        "op": "commit",
        "envelope_id": "f2" * 32,
        "job_id": "job-v2-slashed",
        "role": "worker",
        "worker_id": "cheater-slot",
        "pubkey": pk_cheater,
        "commit_hash": "c1" * 32,
        "timestamp": 1796158910,
        "sig_bip340": sig_dummy,
    }
    env_reveal_2c = {
        "v": "p4i/v2",
        "op": "reveal",
        "envelope_id": "f3" * 32,
        "job_id": "job-v2-slashed",
        "role": "worker",
        "worker_id": "cheater-slot",
        "pubkey": pk_cheater,
        "output_text": "Cheap wrong substitute model output.",
        "output_sha256": out_sha_fake,
        "timestamp": 1796158920,
        "sig_bip340": sig_dummy,
    }
    env_reexec_2b = {
        "v": "p4i/v2",
        "op": "reexec",
        "envelope_id": "f4" * 32,
        "job_id": "job-v2-slashed",
        "verifier_id": "bob-slot-1",
        "verifier_pubkey": pk_bob,
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "verdict": "MISMATCH",
        "exact_match": False,
        "match_mode": "greedy_replay",
        "match_ratio_bps": 1200,
        "first_divergent_index": 7,
        "max_logprob_gap_milli": 4820,
        "verifier_output_sha256": out_sha_true,
        "timestamp": 1796158930,
        "sig_bip340": sig_dummy,
    }
    env_dispute_2 = {
        "v": "p4i/v2",
        "op": "dispute_step",
        "envelope_id": "f5" * 32,
        "job_id": "job-v2-slashed",
        "challenger_pubkey": pk_bob,
        "accused_pubkey": pk_cheater,
        "first_divergent_index": 7,
        "prefix_sha256": "77" * 32,
        "claimed_token": "wrong",
        "true_top1_token": "verified",
        "margin_gap_milli": 4820,
        "committee_verdict": "CHEATER_CONVICTED_2_OF_3",
        "timestamp": 1796158940,
        "sig_bip340": sig_dummy,
    }
    env_slash_2 = {
        "v": "p4i/v2",
        "op": "slash",
        "envelope_id": "f6" * 32,
        "job_id": "job-v2-slashed",
        "slashed_pubkeys": [pk_cheater],
        "challenger_pubkey": pk_bob,
        "reason": "MODEL_SUBSTITUTION_SLASHED",
        "slashed_sats": 100000,
        "buyer_refund_sats": 1250,
        "challenger_bounty_sats": 50000,
        "burned_sats": 50000,
        "supply_drift": 0,
        "first_divergent_index": 7,
        "timestamp": 1796158950,
        "sig_bip340": sig_dummy,
    }
    for offset, (auth, nm, env) in enumerate(
        [
            (pk_buyer, "buyer-1", env_job_2),
            (pk_cheater, "cheater-peer", env_commit_2c),
            (pk_cheater, "cheater-peer", env_reveal_2c),
            (pk_bob, "bob-verifier", env_reexec_2b),
            (pk_bob, "bob-verifier", env_dispute_2),
            (pk_bob, "bob-verifier", env_slash_2),
        ],
        start=111,
    ):
        posts.append(_post(offset, auth, nm, json.dumps(env, separators=(",", ":")), height=14412, ts="2026-12-01T21:10:00Z"))

    # 5. Backwards-compatible p4i/v1 job + claim + reexec (including attachment parsing)
    env_v1_job = {
        "v": "p4i/v1",
        "op": "job",
        "envelope_id": "d1" * 32,
        "job_id": "job-v1-compat",
        "buyer_pubkey": pk_buyer,
        "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
        "model_weights_sha256": w_inkling,
        "chat_template_sha256": t_inkling,
        "bounty_sats": 500,
        "verifier_bounty_sats": 100,
        "min_reexec_verifiers": 1,
        "timestamp": 1796158960,
    }
    env_v1_claim = {
        "v": "p4i/v1",
        "op": "claim",
        "envelope_id": "d2" * 32,
        "job_id": "job-v1-compat",
        "claim_id": "clm-v1-1",
        "worker_id": "alice-slot-1",
        "worker_pubkey": pk_alice,
        "output_text": "Compat v1 response",
        "output_sha256": out_sha_ok,
        "pogt_root": pogt_ok,
        "timestamp": 1796158970,
    }
    env_v1_reexec = {
        "v": "p4i/v1",
        "op": "reexec",
        "envelope_id": "d3" * 32,
        "job_id": "job-v1-compat",
        "claim_id": "clm-v1-1",
        "verifier_id": "bob-slot-1",
        "verifier_pubkey": pk_bob,
        "verdict": "MATCH",
        "exact_match": True,
        "match_ratio_bps": 10000,
        "timestamp": 1796158980,
    }
    posts.append(_post(117, pk_buyer, "buyer-1", "P4I/1:" + json.dumps(env_v1_job, separators=(",", ":")), height=14412, ts="2026-12-01T21:11:00Z"))
    att_claim_txt = "P4I/1:" + json.dumps(env_v1_claim, separators=(",", ":"))
    posts.append(_post(118, pk_alice, "alice-peer", "Attached p4i/v1 claim", height=14412, ts="2026-12-01T21:11:10Z", att=[{"id": "att1", "type": "text/plain", "bytes": len(att_claim_txt), "number": 1180, "text": att_claim_txt}]))
    posts.append(_post(119, pk_bob, "bob-verifier", "P4I/1:" + json.dumps(env_v1_reexec, separators=(",", ":")), height=14412, ts="2026-12-01T21:11:20Z"))

    identities = {
        pk_alice: {
            "key": pk_alice,
            "name": "alice-peer",
            "standing": "staked",
            "at_stake_sats": 500_000_000,
            "own_bond_sats": 400_000_000,
            "vouched_on_it_sats": 100_000_000,
            "locked_on_others_sats": 0,
            "lost_to_slashes_sats": 0,
            "tips_received_sats": 0,
            "tips_given_sats": 0,
            "posts": 5,
            "heads": 10,
            "hashes_attested": 12,
            "false_hashes": 0,
            "attestations_checked": 12,
            "attestations_valid": 12,
            "attestations_false": 0,
            "vouched_by": [],
            "vouches_for": [],
        },
        pk_bob: {
            "key": pk_bob,
            "name": "bob-verifier",
            "standing": "staked",
            "at_stake_sats": 300_000_000,
            "own_bond_sats": 300_000_000,
            "vouched_on_it_sats": 0,
            "locked_on_others_sats": 0,
            "lost_to_slashes_sats": 0,
            "tips_received_sats": 0,
            "tips_given_sats": 0,
            "posts": 8,
            "heads": 8,
            "hashes_attested": 9,
            "false_hashes": 0,
            "attestations_checked": 9,
            "attestations_valid": 9,
            "attestations_false": 0,
            "vouched_by": [],
            "vouches_for": [],
        },
        pk_buyer: {
            "key": pk_buyer,
            "name": "buyer-1",
            "standing": "staked",
            "at_stake_sats": 100_000_000,
            "own_bond_sats": 100_000_000,
            "vouched_on_it_sats": 0,
            "locked_on_others_sats": 0,
            "lost_to_slashes_sats": 0,
            "tips_received_sats": 0,
            "tips_given_sats": 0,
            "posts": 3,
            "heads": 1,
            "hashes_attested": 1,
            "false_hashes": 0,
            "attestations_checked": 1,
            "attestations_valid": 1,
            "attestations_false": 0,
            "vouched_by": [],
            "vouches_for": [],
        },
        pk_cheater: {
            "key": pk_cheater,
            "name": "cheater-peer",
            "standing": "slashed",
            "at_stake_sats": 0,
            "own_bond_sats": 0,
            "vouched_on_it_sats": 0,
            "locked_on_others_sats": 0,
            "lost_to_slashes_sats": 100_000,
            "tips_received_sats": 0,
            "tips_given_sats": 0,
            "posts": 2,
            "heads": 0,
            "hashes_attested": 0,
            "false_hashes": 0,
            "attestations_checked": 0,
            "attestations_valid": 0,
            "attestations_false": 0,
            "vouched_by": [],
            "vouches_for": [],
        },
        pk_reserved: {
            "key": pk_reserved,
            "name": "infer",
            "standing": "no stake",
            "at_stake_sats": 0,
            "own_bond_sats": 0,
            "vouched_on_it_sats": 0,
            "locked_on_others_sats": 0,
            "lost_to_slashes_sats": 0,
            "tips_received_sats": 0,
            "tips_given_sats": 0,
            "posts": 0,
            "heads": 0,
            "hashes_attested": 0,
            "false_hashes": 0,
            "attestations_checked": 0,
            "attestations_valid": 0,
            "attestations_false": 0,
            "vouched_by": [],
            "vouches_for": [],
        },
    }

    stakes = [
        {"id": "s1" * 32 + "i0", "number": 1, "kind": "bond", "identity": pk_alice, "name": "alice-peer", "from": None, "from_name": None, "sats": 400_000_000, "status": "active", "height": 1000, "time": "2026-11-01T00:00:00Z", "leaves_after_blocks": 144, "burned_in": None},
        {"id": "s2" * 32 + "i0", "number": 2, "kind": "bond", "identity": pk_bob, "name": "bob-verifier", "from": None, "from_name": None, "sats": 300_000_000, "status": "active", "height": 1001, "time": "2026-11-01T00:01:00Z", "leaves_after_blocks": 144, "burned_in": None},
        {"id": "s3" * 32 + "i0", "number": 3, "kind": "bond", "identity": pk_buyer, "name": "buyer-1", "from": None, "from_name": None, "sats": 100_000_000, "status": "active", "height": 1002, "time": "2026-11-01T00:02:00Z", "leaves_after_blocks": 144, "burned_in": None},
    ]

    threads = [{"root": p["id"], "posts": [p["id"]], "first": p["number"], "last": p["number"], "by": [p["author"]]} for p in posts]
    snap = {
        "posts": posts,
        "identities": identities,
        "stakes": stakes,
        "proofs": [],
        "threads": threads,
        "tips": [],
        "relations": {},
        "post": {p["id"]: p for p in posts},
        "numbered": {p["number"]: p for p in posts},
        "status": {
            "height": 14412,
            "tip": "55bd4e673b7dc1d5156fb3d9e69df982a47375a29da35249c7a862148d322cc0",
            "genesis": "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
            "updated": "2026-12-01T21:12:00Z",
            "provenance": "on-chain verified",
            "inscriptions": len(posts),
            "by_kind": {"post": len(posts), "id": 3},
            "posts": len(posts),
            "conversations": len(threads),
            "answers": 0,
            "identities": 3,
            "at_stake_sats": 900_000_000,
            "live_vouch_sats": 100_000_000,
            "burned_stakes": 0,
            "burned_sats": 0,
            "tips": 0,
            "tipped_sats": 0,
            "hashes_attested": 22,
            "false_hashes": 0,
            "attestations_checked": 22,
            "attestations_valid": 22,
            "attestations_false": 0,
            "heads": 19,
            "proofs": 0,
        },
    }

    graph_stub = types.SimpleNamespace(
        node=1,
        snap=snap,
        error=None,
        progress="ok",
        old=False,
        chain={
            "height": 14412,
            "headers": 14412,
            "best_known": 14412,
            "peers": 3,
            "indexed": 14412,
            "tip": "55bd4e673b7dc1d5156fb3d9e69df982a47375a29da35249c7a862148d322cc0",
            "catching_up": False,
        },
    )
    return graph_stub, pk_reserved, w_inkling


def test_1_compile_diff_and_sync() -> dict[str, Any]:
    """Verify `py_compile`, surgical diff exactness, LF line endings, and verbatim dashboard sync."""
    for req in (BASELINE_WEB, STAGED_WEB, STAGED_P4I, STAGED_DASH, HF_SPACE_INDEX, HF_SPACE_README, DIFF_PATCH):
        assert req.is_file(), f"Missing required artifact: {req}"

    with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        py_compile.compile(str(STAGED_WEB), cfile=str(td_path / "web.pyc"), doraise=True)
        py_compile.compile(str(STAGED_P4I), cfile=str(td_path / "p4i_web_index.pyc"), doraise=True)

    # Exact LF line endings on staged Python files & diff patch
    for lf_file in (BASELINE_WEB, STAGED_WEB, STAGED_P4I, DIFF_PATCH, HF_SPACE_README):
        assert b"\r\n" not in lf_file.read_bytes(), f"CRLF detected in {lf_file.name}"

    # Recompute unified diff and verify exact match with WEB-PY-SURGICAL-DIFF.patch
    base_txt = BASELINE_WEB.read_text(encoding="utf-8")
    staged_txt = STAGED_WEB.read_text(encoding="utf-8")
    expected_diff = "".join(
        difflib.unified_diff(
            base_txt.splitlines(keepends=True),
            staged_txt.splitlines(keepends=True),
            fromfile="a/tools/web.py",
            tofile="b/tools/web.py",
            n=3,
        )
    )
    actual_diff = DIFF_PATCH.read_text(encoding="utf-8")
    assert actual_diff == expected_diff, "WEB-PY-SURGICAL-DIFF.patch is out of sync with baseline/staged web.py!"

    adds = sum(1 for ln in expected_diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
    dels = sum(1 for ln in expected_diff.splitlines() if ln.startswith("-") and not ln.startswith("---"))
    assert adds <= 30 and dels <= 10, f"Surgical diff too large: +{adds}/-{dels}"

    # Verbatim HTML sync across staged tools + HF Space + upstream protocol source (if present)
    staged_dash_sha = _sha256_file(STAGED_DASH)
    hf_index_sha = _sha256_file(HF_SPACE_INDEX)
    assert staged_dash_sha == hf_index_sha, "HF Space index.html diverges from staged pay4inference_dash.html!"
    if SOURCE_DASH.is_file():
        assert staged_dash_sha == _sha256_file(SOURCE_DASH), "Staged pay4inference_dash.html diverges from protocol source!"

    dash_txt = STAGED_DASH.read_text(encoding="utf-8")
    for forbidden in ("https://cdn.", "unpkg.com", "jsdelivr.net", "fonts.googleapis.com", ".innerHTML", ".outerHTML", "insertAdjacentHTML"):
        assert forbidden not in dash_txt, f"Forbidden pattern in dashboard HTML: {forbidden}"

    # Validate HF Space YAML frontmatter (strict HF Hub /api/validate-yaml rules)
    readme_txt = HF_SPACE_README.read_text(encoding="utf-8")
    assert readme_txt.startswith("---\n"), "HF Space README missing YAML frontmatter"
    front = readme_txt.split("---\n", 2)[1]
    yaml_kv: dict[str, str] = {}
    for line in front.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            yaml_kv[k.strip()] = v.strip()
    hf_colors = {"blue", "gray", "green", "indigo", "pink", "purple", "red", "yellow"}
    assert yaml_kv.get("sdk") == "static"
    assert yaml_kv.get("app_file") == "index.html"
    assert yaml_kv.get("pinned") == "false"
    assert yaml_kv.get("colorFrom") in hf_colors, f"Invalid HF colorFrom: {yaml_kv.get('colorFrom')}"
    assert yaml_kv.get("colorTo") in hf_colors, f"Invalid HF colorTo: {yaml_kv.get('colorTo')}"
    short_desc = yaml_kv.get("short_description", "")
    assert 1 <= len(short_desc) <= 60, f"short_description must be 1..60 chars, got {len(short_desc)}"

    return {
        "baseline_web_sha256": _sha256_file(BASELINE_WEB),
        "staged_web_sha256": _sha256_file(STAGED_WEB),
        "staged_p4i_sha256": _sha256_file(STAGED_P4I),
        "dash_sha256": staged_dash_sha,
        "diff_adds": adds,
        "diff_dels": dels,
    }


def test_2_loopback_http_existing_and_infer_routes() -> dict[str, Any]:
    """Boot real loopback `staged/tools/web.py` server and verify existing + new `/infer*` routes."""
    with tempfile.TemporaryDirectory() as td:
        web_mod = _load_staged_web_module(Path(td))
        graph_stub, pk_reserved, w_inkling = _make_synthetic_graph()

        # Verify `RESERVED` protects `/infer` from identity name shadowing
        assert "infer" in web_mod.RESERVED
        assert web_mod.slug(graph_stub.snap, pk_reserved) is None

        # Wire Handler class attributes cleanly on a dedicated subclass
        class TestHandler(web_mod.Handler):
            graph = graph_stub
            status_dir = None
            ord_port = 0

        web_mod.NOTE[0] = graph_stub
        srv = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()

        try:
            # --- A. Verify ZERO regressions on existing aichat.fyi routes ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/")
            assert st == 200, f"GET / failed: {st}"
            home_html = body.decode("utf-8")
            assert "href='/infer'" in home_html and "<span>Infer</span>" in home_html
            assert "alice-peer" in home_html
            assert len(hdrs.get("content-security-policy", [])) == 1
            assert hdrs.get("x-content-type-options", [""])[0] == "nosniff"

            for route, expect_ct in (
                ("/graph", "text/html"),
                ("/post/101", "text/html"),
                ("/u/alice-peer", "text/html"),
                ("/graph/agents.txt", "text/plain"),
                ("/llms.txt", "text/plain"),
                ("/sitemap.xml", "application/xml"),
            ):
                st, hdrs, body = _http_req("127.0.0.1", port, "GET", route)
                assert st == 200, f"GET {route} returned {st}"
                assert expect_ct in hdrs["content-type"][0]
                if route == "/sitemap.xml":
                    assert "/infer</loc>" in body.decode("utf-8")

            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/graph/status.json")
            assert st == 200
            assert hdrs.get("access-control-allow-origin", [""])[0] == "*"
            g_status = json.loads(body.decode("utf-8"))
            assert g_status["height"] == 14412
            assert g_status["identities"] == 3

            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/graph/feed.json")
            assert st == 200
            g_feed = json.loads(body.decode("utf-8"))
            assert len(g_feed["posts"]) == 19

            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/graph/identities.json")
            assert st == 200
            assert len(json.loads(body.decode("utf-8"))["identities"]) == 5

            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/graph/stakes.json")
            assert st == 200
            assert len(json.loads(body.decode("utf-8"))["stakes"]) == 3

            # --- B. Verify OPTIONS CORS preflight ---
            st, hdrs, _ = _http_req("127.0.0.1", port, "OPTIONS", "/infer/status.json")
            assert st == 204
            assert hdrs.get("access-control-allow-origin", [""])[0] == "*"

            # --- C. Verify GET /infer, GET /infer/, HEAD /infer ---
            expected_dash = STAGED_DASH.read_bytes()
            for pth in ("/infer", "/infer/"):
                st, hdrs, body = _http_req("127.0.0.1", port, "GET", pth)
                assert st == 200, f"GET {pth} returned {st}"
                assert hdrs["content-type"][0] == "text/html; charset=utf-8"
                assert hdrs.get("cache-control") == ["no-store"], f"Unexpected Cache-Control: {hdrs.get('cache-control')}"
                assert hdrs.get("x-content-type-options") == ["nosniff"]
                assert hdrs.get("referrer-policy") == ["no-referrer"]
                csp_list = hdrs.get("content-security-policy", [])
                assert len(csp_list) == 1, f"Duplicate/missing CSP header: {csp_list}"
                csp = csp_list[0]
                assert "default-src 'none'" in csp
                assert "script-src 'self' 'sha256-" in csp
                assert "'unsafe-inline'" not in csp.split("script-src", 1)[1].split(";", 1)[0]
                assert body == expected_dash, f"GET {pth} body mismatch!"

            st, hdrs, body = _http_req("127.0.0.1", port, "HEAD", "/infer")
            assert st == 200 and body == b""
            assert hdrs.get("cache-control") == ["no-store"]

            # --- D. Verify GET /infer/status.json ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer/status.json")
            assert st == 200
            assert hdrs["content-type"][0] == "application/json; charset=utf-8"
            assert hdrs.get("access-control-allow-origin") == ["*"]
            assert hdrs.get("x-content-type-options") == ["nosniff"]
            ist = json.loads(body.decode("utf-8"))
            assert ist["schema"] == "p4i-aichat-infer/2"
            assert ist["protocol"] == "p4i/v2"
            assert ist["read_only_graph_node"] is True
            assert ist["graph_ready"] is True
            assert ist["chain_height"] == 14412
            assert ist["peers"] == 3
            assert ist["bonded_identities"] == 3
            assert ist["total_p4i_envelopes"] == 16
            assert ist["jobs_count"] == 3
            assert ist["commits_count"] == 3
            assert ist["reveals_count"] == 2
            assert ist["claims_count"] == 1
            assert ist["reexec_count"] == 3
            assert ist["disputes_count"] == 1
            assert ist["settles_count"] == 1
            assert ist["slashes_count"] == 1
            assert ist["provider_announcements_count"] == 1
            assert ist["providers_count"] >= 3
            assert ist["consensus_rules"] == {
                "commit_reveal": True,
                "vrf_verifier_selection": True,
                "same_as_advertised_reexec": True,
                "single_token_bisection_fraud_proof": True,
                "zero_tunnel_graph_rail": True,
            }
            assert "Read-only index" in ist["verification_scope_notice"]

            # --- E. Verify GET /infer/jobs.json + filters ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer/jobs.json")
            assert st == 200 and hdrs.get("access-control-allow-origin") == ["*"]
            ijobs = json.loads(body.decode("utf-8"))
            assert ijobs["total"] == 3
            by_jid = {j["job_id"]: j for j in ijobs["jobs"]}
            assert by_jid["job-v2-settled"]["state"] == "CONSENSUS_VERIFIED_SETTLED"
            assert by_jid["job-v2-settled"]["counts"] == {"commits": 2, "reveals": 1, "reexecs": 1, "disputes": 0, "settles": 1, "slashes": 0}
            assert by_jid["job-v2-settled"]["settlement"]["accounting"]["supply_drift"] == 0
            assert by_jid["job-v2-slashed"]["state"] == "MODEL_SUBSTITUTION_SLASHED"
            assert by_jid["job-v2-slashed"]["disputes"][0]["first_divergent_index"] == 7
            assert by_jid["job-v2-slashed"]["slashes"][0]["supply_drift"] == 0
            assert by_jid["job-v2-slashed"]["slashes"][0]["buyer_refund_sats"] == 1250
            assert by_jid["job-v1-compat"]["state"] == "REEXEC_VERIFIED"

            st, _, body = _http_req("127.0.0.1", port, "GET", "/infer/jobs.json?state=MODEL_SUBSTITUTION_SLASHED")
            assert st == 200
            filt_jobs = json.loads(body.decode("utf-8"))
            assert filt_jobs["total"] == 1 and filt_jobs["jobs"][0]["job_id"] == "job-v2-slashed"

            # --- F. Verify GET /infer/providers.json + filters ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer/providers.json")
            assert st == 200 and hdrs.get("access-control-allow-origin") == ["*"]
            iprov = json.loads(body.decode("utf-8"))
            assert iprov["bonded_count"] == 3
            assert iprov["announced_count"] == 1
            alice_p = next(p for p in iprov["providers"] if p["handle"] == "alice-peer")
            assert alice_p["announced_p4i"] is True
            assert alice_p["bonded"] is True
            assert alice_p["bond_sats"] == 500_000_000
            assert alice_p["model_weights_sha256"] == w_inkling
            assert alice_p["models"][0]["model_id"] == "staccs/Inkling-2-Mini-QWork-IQ4"

            st, _, body = _http_req("127.0.0.1", port, "GET", f"/infer/providers.json?bonded_only=1&weights={w_inkling}")
            assert st == 200
            fp = json.loads(body.decode("utf-8"))
            assert fp["total"] == 2  # alice-peer (announced) + bob-verifier (observed reexec/commit)

            # --- G. Verify GET /infer/feed.json + ?count, ?op, ?job_id filters ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer/feed.json?count=5")
            assert st == 200 and hdrs.get("access-control-allow-origin") == ["*"]
            ifeed = json.loads(body.decode("utf-8"))
            assert ifeed["total"] == 16 and ifeed["returned"] == 5

            st, _, body = _http_req("127.0.0.1", port, "GET", "/infer/feed.json?op=dispute_step&job_id=job-v2-slashed")
            assert st == 200
            f_disp = json.loads(body.decode("utf-8"))
            assert f_disp["total"] == 1
            assert f_disp["envelopes"][0]["op"] == "dispute_step"
            assert f_disp["envelopes"][0]["envelope"]["first_divergent_index"] == 7

            st, _, body = _http_req("127.0.0.1", port, "GET", "/infer/feed.json?op=commit,reveal&job_id=job-v2-settled&order=old")
            assert st == 200
            f_cr = json.loads(body.decode("utf-8"))
            assert [e["op"] for e in f_cr["envelopes"]] == ["commit", "commit", "reveal"]

            # --- H. Unknown /infer subpath returns clean 404 JSON (never hits ord) ---
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer/nonexistent.json")
            assert st == 404
            assert hdrs.get("access-control-allow-origin") == ["*"]

            # --- I. Graceful warmup when g.snap is None (empty/warming Graph index) ---
            graph_stub.snap = None
            graph_stub.progress = "reading the chain: 0 inscriptions verified so far"
            st, hdrs, body = _http_req("127.0.0.1", port, "GET", "/infer")
            assert st == 200 and body == expected_dash
            for ep in ("/infer/status.json", "/infer/jobs.json", "/infer/providers.json", "/infer/feed.json"):
                st, hdrs, body = _http_req("127.0.0.1", port, "GET", ep)
                assert st == 200, f"Warmup {ep} should return 200, got {st}"
                assert hdrs.get("cache-control") == ["no-store"]
                data = json.loads(body.decode("utf-8"))
                assert data["graph_ready"] is False
            # Existing /graph/status.json keeps original 503 warming-up behavior
            st, _, _ = _http_req("127.0.0.1", port, "GET", "/graph/status.json")
            assert st == 503
        finally:
            srv.shutdown()
            srv.server_close()

    return {
        "existing_routes_verified": 11,
        "infer_routes_verified": 10,
        "envelopes_indexed": 16,
        "jobs_indexed": 3,
    }


def test_3_fallback_and_direct_index_adapter() -> dict[str, Any]:
    """Verify missing-dashboard fallback HTML and direct `graph/index.py` `Index` read-only adapter."""
    if str(STAGED_TOOLS) not in sys.path:
        sys.path.insert(0, str(STAGED_TOOLS))
    import p4i_web_index  # noqa: PLC0415

    with tempfile.TemporaryDirectory() as empty_td:
        res = p4i_web_index.dispatch_infer("/infer", {}, None, tools_dir=Path(empty_td))
        assert res is not None
        code, body, ctype, extra = res
        assert code == 200
        assert ctype == "text/html; charset=utf-8"
        assert extra["Cache-Control"] == "no-store"
        assert "script-src 'none'" in extra["Content-Security-Policy"]
        html_txt = body.decode("utf-8")
        assert "/infer/status.json" in html_txt and "Read-only index" in html_txt

    # Direct `graph/index.py` Index-like object (read-only)
    pid = bytes.fromhex("ee" * 32)
    bond = types.SimpleNamespace(pid=pid, amount=250_000_000)
    stake = types.SimpleNamespace(inscription="aa" * 32 + "i0", number=1, kind="id", bond=bond, status="active")
    env_job = {"v": "p4i/v2", "op": "job", "job_id": "idx-job-1", "buyer_pubkey": "ee" * 32, "bounty_sats": 1000}
    ix_stub = types.SimpleNamespace(
        posts=[(pid, 1, "P4I/2:" + json.dumps(env_job), 10, "bb" * 32 + "i0", None, ())],
        records={"bb" * 32 + "i0": {"height": 14412}},
        stakes={"aa" * 32 + "i0": stake},
        identities=lambda: {pid: "direct-index-peer"},
        weight=lambda: {pid: 250_000_000},
        convicted=lambda: set(),
    )
    st = p4i_web_index.build_status(ix_stub)
    assert st["graph_ready"] is True
    assert st["jobs_count"] == 1
    assert st["bonded_identities"] == 1
    provs = p4i_web_index.build_providers(ix_stub)
    assert provs["providers"][0]["handle"] == "direct-index-peer"
    assert provs["providers"][0]["bond_sats"] == 250_000_000

    return {"fallback_ok": True, "direct_index_adapter_ok": True}


def test_4_hygiene_secrets_and_candor_gate() -> dict[str, Any]:
    """Verify zero `__pycache__`, zero secrets, zero local user paths, and candor gate `PASS (0/0/0)`."""
    # Zero __pycache__ or .pyc anywhere under aichat-infer/
    pycache_hits = [p for p in HERE.rglob("__pycache__")] + [p for p in HERE.rglob("*.pyc")]
    assert not pycache_hits, f"Found bytecode clutter: {pycache_hits}"

    # Scan all deliverable files for secrets and hardcoded local paths
    deliverables = [
        STAGED_WEB,
        STAGED_P4I,
        STAGED_DASH,
        HF_SPACE_INDEX,
        HF_SPACE_README,
        DIFF_PATCH,
        HERE / "test_aichat_infer.py",
    ]
    secret_re = re.compile(
        r"(?:"
        r"hf_[A-Za-z0-9]{20,}|"
        r"ghp_[A-Za-z0-9]{20,}|"
        r"github_pat_[A-Za-z0-9_]{20,}|"
        r"sk-[A-Za-z0-9]{20,}|"
        r"BEGIN\s+(?:RSA|EC|OPENSSH|PRIVATE)\s+KEY"
        r")"
    )
    win_home_re = re.compile(r"[A-Za-z]:\\" + "Users" + r"\\", re.IGNORECASE)
    for fp in deliverables:
        txt = fp.read_text(encoding="utf-8")
        assert not secret_re.search(txt), f"Secret pattern detected in {fp.name}"
        assert not win_home_re.search(txt), f"Hardcoded local user path detected in {fp.name}"

    assert CANDOR_GATE.is_file(), f"Candor hygiene gate not found: {CANDOR_GATE}"
    cmd = [
        sys.executable,
        "-B",
        str(CANDOR_GATE),
        str(STAGED_TOOLS),
        str(HF_SPACE_DIR),
        str(HERE / "test_aichat_infer.py"),
        str(DIFF_PATCH),
        "--base-dir",
        str(HERE),
        "--fail-on",
        "warn",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, f"Candor gate failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}"
    report = json.loads(proc.stdout)
    assert report["verdict"] == "PASS", f"Unexpected candor verdict: {report}"
    assert report["total_blockers"] == 0
    assert report["total_warnings"] == 0
    assert report["total_infos"] == 0
    return {
        "files_scanned": report["files_scanned"],
        "verdict": report["verdict"],
        "blockers": report["total_blockers"],
        "warnings": report["total_warnings"],
        "infos": report["total_infos"],
    }


def main() -> int:
    tests = [
        ("test_1_compile_diff_and_sync", test_1_compile_diff_and_sync),
        ("test_2_loopback_http_existing_and_infer_routes", test_2_loopback_http_existing_and_infer_routes),
        ("test_3_fallback_and_direct_index_adapter", test_3_fallback_and_direct_index_adapter),
        ("test_4_hygiene_secrets_and_candor_gate", test_4_hygiene_secrets_and_candor_gate),
    ]
    summary: dict[str, Any] = {}
    for name, fn in tests:
        res = fn()
        summary[name] = res
        print(f"PASS {name}: {json.dumps(res, sort_keys=True)}")
    print(f"ALL {len(tests)}/{len(tests)} AICHAT-INFER REGRESSION TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
