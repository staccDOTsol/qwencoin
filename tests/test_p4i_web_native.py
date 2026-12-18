"""Native p4i/v2 routes of `tools/web.py` + `tools/p4i_web_index.py` (stdlib only, no network, no node).

Run: `python -B tests/test_p4i_web_native.py`

Round trip (module level and over a real HTTP server running `web.Handler`):
  POST /infer/ask (live-bonded) -> GET /infer/market.json (idle 25 sats) -> POST /infer/submit
  -> GET /infer/mempool -> POST /infer/commit (worker sealed commit + post-commit bonded verifier election)
  -> POST /infer/verdict-commit (verifier commit-reveal) -> POST /infer/settle -> GET /infer/job/<id>
  (bit_exact, 75/15/6/4), plus BIP-340 slash with equal verifier pay, single-POST bypass rejection,
  live bond enforcement, logit-margin FP tolerance, canary verifier slashing, CORS, and size limits.
"""
from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from graph import p4i  # noqa: E402

import p4i_web_index as web_index  # noqa: E402

sys.dont_write_bytecode = True


def key(name: str) -> bytes:
    return hashlib.sha256(b"p4i-web-native-test/" + name.encode()).digest()


BUYER, WORKER, VERIFIER, VERIFIER2, MALLORY, SLASHED_SEC = (
    key("buyer"),
    key("worker"),
    key("verifier"),
    key("verifier2"),
    key("mallory"),
    key("slashed-worker"),
)
WPUB = p4i.pubkey_xonly(WORKER).hex()
VPUB = p4i.pubkey_xonly(VERIFIER).hex()
V2PUB = p4i.pubkey_xonly(VERIFIER2).hex()
MPUB = p4i.pubkey_xonly(MALLORY).hex()
SPUB = p4i.pubkey_xonly(SLASHED_SEC).hex()
ANCHOR_TIP = "ab" * 32


def bonded_snap(extra_bonds: dict[str, int] | None = None, *, height: int = 16285, tip: str = ANCHOR_TIP) -> dict:
    """Simulated read-only `web.Graph.snap` with live bonded identities (strict default mode)."""
    bonds = {WPUB: 100_000, VPUB: 100_000}
    if extra_bonds:
        bonds.update(extra_bonds)
    identities = {}
    for pk, sats in bonds.items():
        identities[pk] = {
            "key": pk,
            "name": "qwen-" + pk[:8],
            "standing": "staked" if sats > 0 else "no stake",
            "at_stake_sats": sats,
            "own_bond_sats": sats,
            "vouched_on_it_sats": 0,
            "lost_to_slashes_sats": 0,
            "posts": 1,
        }
    identities[MPUB] = {
        "key": MPUB,
        "name": "unbonded-mallory",
        "standing": "no stake",
        "at_stake_sats": 0,
        "own_bond_sats": 0,
        "vouched_on_it_sats": 0,
        "lost_to_slashes_sats": 0,
        "posts": 0,
    }
    identities[SPUB] = {
        "key": SPUB,
        "name": "slashed-worker",
        "standing": "slashed",
        "at_stake_sats": 0,
        "own_bond_sats": 0,
        "vouched_on_it_sats": 0,
        "lost_to_slashes_sats": 100_000,
        "posts": 1,
    }
    return {
        "posts": [],
        "identities": identities,
        "stakes": [
            {"id": f"bond-{pk[:8]}", "number": i, "kind": "bond", "identity": pk, "sats": sats, "status": "active"}
            for i, (pk, sats) in enumerate(bonds.items())
            if sats > 0
        ],
        "status": {
            "height": height,
            "tip": tip,
            "updated": "2026-12-06T00:00:00Z",
            "posts": 0,
            "identities": len(identities),
            "at_stake_sats": sum(max(0, s) for s in bonds.values()),
        },
        "peers": 4,
    }


def signed(op: str, sec: bytes, body: dict) -> dict:
    return p4i.sign_envelope(sec, op, body, aux=b"\x00" * 32)


def ask(sat: int, busy: int, idle: int, *, sec: bytes = WORKER, ts: int | None = None, **extra) -> dict:
    a = p4i.build_ask(sec, sat, ts or int(time.time()), aux=b"\x01" * 32)
    a.update(
        busy_slots=busy,
        idle_slots=idle,
        queue_depth=0,
        total_slots=busy + idle,
        model="Inkling-2-Mini-IQ4_NL",
        worker_name="qwen-0cf504cd",
        verifier_pubkey=VPUB,
        verifier_name="qwen-5d69d009",
    )
    a.update(extra)
    return a


def ticket(
    job_id: str,
    prompt: str,
    spent: int,
    *,
    nonce: int = 1,
    cap: int = 1000,
    max_sats: int = 500,
    sec: bytes = BUYER,
    decoding_spec: dict | None = None,
) -> dict:
    spec = {"temperature": 0, "top_k": 1} if decoding_spec is None else decoding_spec
    return p4i.build_ticket(
        sec,
        job_id,
        cap,
        spent,
        nonce,
        p4i.sha256_hex(prompt),
        max_sats,
        spec,
        "b" * 64,
        ts=int(time.time()),
        aux=b"\x02" * 32,
    )


def worker_commit_env(
    job_id: str,
    answer: str,
    *,
    sec: bytes = WORKER,
    tokens: list[int] | None = None,
    ts: int | None = None,
) -> dict:
    body: dict = {
        "job_id": job_id,
        "worker_pubkey": p4i.pubkey_xonly(sec).hex(),
        "output_sha256": p4i.sha256_hex(answer),
        "ts": int(time.time()) if ts is None else ts,
    }
    if tokens is not None:
        body["tokens_sha256"] = p4i.hash_token_ids(tokens)
    return signed("commit", sec, body)


def verdict_commit_env(
    job_id: str,
    verdict: str,
    nonce: str,
    *,
    sec: bytes = VERIFIER,
    ts: int | None = None,
) -> dict:
    vpub = p4i.pubkey_xonly(sec).hex()
    return signed(
        "verdict_commit",
        sec,
        {
            "job_id": job_id,
            "verifier_pubkey": vpub,
            "verdict_commit": p4i.commit_verdict(vpub, verdict, nonce),
            "ts": int(time.time()) if ts is None else ts,
        },
    )


def attest(
    job_id: str,
    answer: str,
    *,
    verifier_answer: str | None = None,
    mode: str = "full_reexec",
    verdict: str | None = None,
    verdict_nonce: str = "vn-1",
    worker_sec: bytes = WORKER,
    verifier_sec: bytes = VERIFIER,
    tokens: list[int] | None = None,
    top1_tokens: list[int] | None = None,
    logit_argmaxs: list[float] | None = None,
    logit_workers: list[float] | None = None,
    bit_exact_override: bool | None = None,
) -> dict:
    out = p4i.sha256_hex(answer)
    ref = p4i.sha256_hex(answer if verifier_answer is None else verifier_answer)
    ts = int(time.time())
    wpub = p4i.pubkey_xonly(worker_sec).hex()
    vpub = p4i.pubkey_xonly(verifier_sec).hex()
    is_exact = (out == ref) if bit_exact_override is None else bit_exact_override
    chosen_verdict = ("OK" if is_exact else "SLASH") if verdict is None else verdict
    rev_body: dict = {"job_id": job_id, "worker_pubkey": wpub, "answer": answer, "output_sha256": out, "ts": ts}
    if tokens is not None:
        rev_body["tokens"] = list(tokens)
    re_body: dict = {
        "job_id": job_id,
        "verifier_pubkey": vpub,
        "output_sha256": ref,
        "bit_exact": is_exact,
        "verify_mode": mode,
        "verdict": chosen_verdict,
        "verdict_nonce": verdict_nonce,
        "ts": ts,
    }
    if top1_tokens is not None:
        re_body["top1_tokens"] = list(top1_tokens)
    if logit_argmaxs is not None:
        re_body["logit_argmaxs"] = list(logit_argmaxs)
    if logit_workers is not None:
        re_body["logit_workers"] = list(logit_workers)
    return {
        "job_id": job_id,
        "status": "settled",
        "latency_ms": 1234,
        "worker_name": "qwen-0cf504cd",
        "verifier_name": "qwen-5d69d009",
        "reveal": signed("reveal", worker_sec, rev_body),
        "reexec": signed("reexec", verifier_sec, re_body),
    }


class Native(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name) / "p4i"
        self.snap = bonded_snap()

    def tearDown(self) -> None:
        self._td.cleanup()

    # -- module-level helpers (same payloads as HTTP) --
    def post(self, path: str, obj, raw: bytes | None = None, *, source="DEFAULT", allow_unbonded_fixture: bool = False):
        src = self.snap if source == "DEFAULT" else source
        body = raw if raw is not None else json.dumps(obj, ensure_ascii=False).encode("utf-8")
        code, b, ctype, hdr = web_index.dispatch_infer_post(
            path,
            body,
            src,
            mempool_dir=self.dir,
            allow_unbonded_fixture=allow_unbonded_fixture,
        )
        self.assertEqual(hdr["Access-Control-Allow-Origin"], "*")
        self.assertTrue(ctype.startswith("application/json"))
        return code, json.loads(b)

    def get(self, path: str, *, source="DEFAULT"):
        src = self.snap if source == "DEFAULT" else source
        code, b, ctype, hdr = web_index.dispatch_infer(path, {}, src, mempool_dir=self.dir)
        self.assertEqual(hdr["Access-Control-Allow-Origin"], "*")
        return code, json.loads(b)

    def commit_and_verdict(
        self,
        job_id: str,
        committed_answer: str,
        verdict: str = "OK",
        nonce: str = "vn-1",
        *,
        tokens: list[int] | None = None,
        via_commit_route: bool = False,
        source="DEFAULT",
        allow_unbonded_fixture: bool = False,
    ) -> dict:
        c1, r1 = self.post(
            "/infer/commit",
            {"job_id": job_id, "commit": worker_commit_env(job_id, committed_answer, tokens=tokens)},
            source=source,
            allow_unbonded_fixture=allow_unbonded_fixture,
        )
        self.assertEqual((c1, r1["ok"], r1["state"]), (200, True, "committed"), r1)
        self.assertEqual(r1["assigned_verifier"], VPUB)
        vc_path = "/infer/commit" if via_commit_route else "/infer/verdict-commit"
        c2, r2 = self.post(
            vc_path,
            {"job_id": job_id, "verdict_commit": verdict_commit_env(job_id, verdict, nonce)},
            source=source,
            allow_unbonded_fixture=allow_unbonded_fixture,
        )
        self.assertEqual((c2, r2["ok"], r2["state"]), (200, True, "verdict_committed"), r2)
        return r1

    def test_full_round_trip(self) -> None:
        # idle market with no provider: floor 25
        code, m = self.get("/infer/market.json")
        self.assertEqual((code, m["spot_sats"], m["active_asks"], m["total_slots"]), (200, 25, 0, 4))

        code, r = self.post("/infer/ask", ask(25, 0, 4))
        self.assertEqual((code, r["ok"], r["spot_sats"], r["bond_sats"]), (200, True, 25, 100_000))
        code, m = self.get("/infer/market.json")
        self.assertEqual(
            (m["spot_sats"], m["idle_floor_sats"], m["busy_slots"], m["queue_depth"], m["total_slots"], m["active_asks"]),
            (25, 25, 0, 0, 4, 1),
        )
        self.assertEqual(m["split"], {"worker_pct": 75, "verifier_pct": 15, "pol_pct": 6, "miner_pct": 4})
        self.assertEqual(m["chain_height"], 16285)

        # submit at 25 sats (with non-ASCII UTF-8 prompt to verify ensure_ascii=False parity!)
        prompt = "Café — what is 2+2?"
        code, r = self.post("/infer/submit", {"ticket": ticket("job-idle-1", prompt, 25), "prompt": prompt})
        self.assertEqual((code, r["ok"], r["job_id"], r["spot_sats"]), (201, True, "job-idle-1", 25))
        # Verifier is NEVER elected pre-commit (prevents job_id grinding!)
        self.assertIsNone(r["assigned_verifier"])
        self.assertTrue(r["commit_required"])
        code, mp = self.get("/infer/mempool")
        self.assertEqual((code, mp["count"]), (200, 1))
        j = mp["jobs"][0]
        self.assertEqual((j["job_id"], j["kind"], j["prompt"], j["ticket"]["op"]), ("job-idle-1", "p4i_job", prompt, "p4i_ticket"))
        self.assertEqual(self.get("/infer/job/job-idle-1")[1]["state"], "open")

        # Two-step: worker commit -> post-commit verifier election -> verifier verdict commit -> settle
        answer1 = "4 — voilà"
        self.commit_and_verdict("job-idle-1", answer1, verdict="OK", nonce="vn-idle-1")
        self.assertEqual(self.get("/infer/job/job-idle-1")[1]["state"], "verdict_committed")

        code, r = self.post("/infer/settle", attest("job-idle-1", answer1, verdict="OK", verdict_nonce="vn-idle-1"))
        self.assertEqual((code, r["ok"], r["state"], r["bit_exact"]), (200, True, "settled", True))
        s = r["settlement"]
        self.assertEqual(s["worker_sats"] + s["verifier_sats"] + s["pol_crank_sats"] + s["miner_crank_sats"], 25)
        self.assertEqual(self.get("/infer/mempool")[1]["count"], 0)
        self.assertEqual(self.post("/infer/settle", attest("job-idle-1", answer1, verdict_nonce="vn-idle-1"))[0], 409)

        # busy market (2/4 slots, ask 100) clears at 100: the exact 75/15/6/4
        self.assertEqual(self.post("/infer/ask", ask(100, 2, 2))[0], 200)
        m = self.get("/infer/market.json")[1]
        self.assertEqual((m["spot_sats"], m["busy_slots"], m["total_slots"]), (100, 2, 4))
        prompt2 = "Name a prime."
        self.assertEqual(
            self.post("/infer/submit", {"ticket": ticket("job-100", prompt2, 125, nonce=2), "prompt": prompt2})[1]["spot_sats"],
            100,
        )
        # Also exercise routing verdict_commit through POST /infer/commit
        self.commit_and_verdict("job-100", "7", verdict="OK", nonce="vn-100", tokens=[11, 22], via_commit_route=True)
        code, r100 = self.post(
            "/infer/settle",
            attest("job-100", "7", mode="prefill_1pass", verdict="OK", verdict_nonce="vn-100", tokens=[11, 22], top1_tokens=[11, 22]),
        )
        self.assertEqual(code, 200, r100)
        job = self.get("/infer/job/job-100")[1]
        self.assertEqual((job["state"], job["bit_exact"], job["verify_mode"], job["answer"]), ("settled", True, "prefill_1pass", "7"))
        self.assertEqual(job["output_sha256"], p4i.sha256_hex("7"))
        self.assertEqual(job["latency_ms"], 1234)
        self.assertEqual(
            {k: job["settlement"][k] for k in ("worker_sats", "verifier_sats", "pol_crank_sats", "miner_crank_sats")},
            {"worker_sats": 75, "verifier_sats": 15, "pol_crank_sats": 6, "miner_crank_sats": 4},
        )
        for who, pub, op in (("worker", WPUB, "reveal"), ("verifier", VPUB, "reexec")):
            att = job[who]["attestation"]
            self.assertEqual((job[who]["pubkey"], att["op"]), (pub, op))
            self.assertTrue(p4i.schnorr_verify(bytes.fromhex(pub), bytes.fromhex(att["sig"]), web_index.attestation_digest(op, att)))

        # status.json carries live market and commit endpoint
        st = self.get("/infer/status.json")[1]
        self.assertEqual((st["spot_sats"], st["market"]["spot_sats"]), (100, 100))
        self.assertEqual(st["endpoints"]["commit"], "/infer/commit")
        self.assertTrue(st["consensus_rules"]["bip340_signed_slash_proofs"])

        # state survives a restart (new store over the same directory)
        web_index._STORES.clear()
        self.assertEqual(self.get("/infer/job/job-100")[1]["state"], "settled")
        self.assertEqual(self.get("/infer/job/job-100")[1]["answer"], "7")

    def test_slash_refunds_buyer_and_pays_verifier_equally(self) -> None:
        self.post("/infer/ask", ask(100, 2, 2))
        self.post("/infer/submit", {"ticket": ticket("job-bad", "q", 100), "prompt": "q"})
        self.commit_and_verdict("job-bad", "wrong", verdict="SLASH", nonce="vn-bad")
        code, r = self.post("/infer/settle", attest("job-bad", "wrong", verifier_answer="right", verdict="SLASH", verdict_nonce="vn-bad"))
        self.assertEqual((code, r["state"], r["bit_exact"]), (200, "slashed", False))
        # Equal verifier pay (15% = 15 sats) funded from worker bond, 100% refund to buyer, remaining bond burns!
        self.assertEqual(r["settlement"]["buyer_refund_sats"], 100)
        self.assertEqual(r["settlement"]["protocol_fee_sats"], 0)
        self.assertEqual(r["settlement"]["worker_sats"], 0)
        self.assertEqual(r["settlement"]["verifier_sats"], 15)
        self.assertTrue(r["settlement"]["verifier_funded_from_bond"])
        self.assertEqual(r["settlement"]["bond_burn_sats"], 100_000 - 15)
        job = self.get("/infer/job/job-bad")[1]
        self.assertEqual((job["state"], job["answer"], job["slash_proof"]["op"]), ("slashed", None, "p4i_slash"))
        self.assertEqual(p4i.verify_slash_proof(job["slash_proof"]), (True, "ok"))
        self.assertTrue(job["slash_proof"]["burn_worker_bond"])
        # Providers endpoint credits honest verifier even on slash
        provs = self.get("/infer/providers.json")[1]["providers"]
        v_row = next(p for p in provs if p["provider_key"] == VPUB)
        self.assertGreaterEqual(v_row.get("earned_sats", 0), 15)

    def test_two_step_commit_bond_verifier_and_tier1_enforcement(self) -> None:
        # 1. Unbonded worker rejected by default (source=None AND unbonded/slashed identities)
        code, err = self.post("/infer/ask", ask(25, 0, 4), source=None)
        self.assertEqual((code, err["error"]), (403, "unbonded_worker"))
        code, err = self.post("/infer/ask", ask(25, 0, 4, sec=MALLORY))
        self.assertEqual((code, err["error"]), (403, "unbonded_worker"))
        code, err = self.post("/infer/ask", ask(25, 0, 4, sec=SLASHED_SEC))
        self.assertEqual((code, err["error"]), (403, "unbonded_worker"))
        # Unbonded verifier rejected on ask too
        code, err = self.post("/infer/ask", ask(25, 0, 4, verifier_pubkey=MPUB))
        self.assertEqual((code, err["error"]), (403, "unbonded_verifier"))

        # Explicit opt-in fixture mode works and labels fixture_mode=True
        code, fix_r = self.post("/infer/ask", ask(25, 0, 4), source=None, allow_unbonded_fixture=True)
        self.assertEqual((code, fix_r["ok"], fix_r["fixture_mode"]), (200, True, True))

        # Reset clean store with live bonded snapshot
        web_index._STORES.clear()
        self.dir = Path(self._td.name) / "p4i-strict"
        self.snap = bonded_snap({V2PUB: 100_000})
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4))[0], 200)

        # 2. Stochastic Tier-1 tickets rejected on /infer/submit
        for bad_spec, want in (
            ({"temperature": 0.7}, "non_deterministic_temperature"),
            ({"temperature": 0, "top_p": 0.9}, "non_deterministic_top_p"),
            ({"temperature": 0, "top_k": 40}, "non_deterministic_top_k"),
        ):
            t_bad = ticket("job-stoch", "hi", 25, decoding_spec=bad_spec)
            code, err = self.post("/infer/submit", {"ticket": t_bad, "prompt": "hi"})
            self.assertEqual((code, err["error"]), (400, want), bad_spec)

        # 3. Single-POST commit+answer bypass on /infer/settle WITHOUT prior /infer/commit MUST FAIL!
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("job-bypass", "hi", 25), "prompt": "hi"})[0], 201)
        code, err = self.post("/infer/settle", attest("job-bypass", "hello"))
        self.assertEqual((code, err["error"]), (409, "worker_commit_required"))

        # 4. Worker commit containing plaintext answer MUST FAIL!
        bad_c = signed("commit", WORKER, {"job_id": "job-bypass", "worker_pubkey": WPUB, "output_sha256": p4i.sha256_hex("hello"), "answer": "hello", "ts": int(time.time())})
        code, err = self.post("/infer/commit", {"job_id": "job-bypass", "commit": bad_c})
        self.assertEqual((code, err["error"]), (400, "commit_must_not_contain_answer"))

        # 4b. Unbound commit_hash (no output_sha256/tokens_sha256) AND grinded mismatched commit_hash MUST FAIL!
        unbound_c = signed("commit", WORKER, {"job_id": "job-bypass", "worker_pubkey": WPUB, "commit_hash": "11" * 32, "ts": int(time.time())})
        code, err = self.post("/infer/commit", {"job_id": "job-bypass", "commit": unbound_c})
        self.assertEqual((code, err["error"]), (400, "bad_commit"))
        grind_c = signed(
            "commit",
            WORKER,
            {"job_id": "job-bypass", "worker_pubkey": WPUB, "output_sha256": p4i.sha256_hex("hello"), "commit_hash": "22" * 32, "ts": int(time.time())},
        )
        code, err = self.post("/infer/commit", {"job_id": "job-bypass", "commit": grind_c})
        self.assertEqual((code, err["error"]), (400, "bad_commit"))

        # 5. Valid worker commit elects assigned_verifier (VPUB)
        code, c_r = self.post("/infer/commit", {"job_id": "job-bypass", "commit": worker_commit_env("job-bypass", "hello")})
        self.assertEqual((code, c_r["assigned_verifier"]), (200, VPUB))

        # 6. Wrong verifier pubkey rejected on /infer/verdict-commit and /infer/settle!
        code, err = self.post("/infer/verdict-commit", {"job_id": "job-bypass", "verdict_commit": verdict_commit_env("job-bypass", "OK", "n1", sec=VERIFIER2)})
        self.assertEqual((code, err["error"]), (403, "wrong_verifier"))
        code, err = self.post("/infer/settle", attest("job-bypass", "hello", verifier_sec=VERIFIER2))
        self.assertEqual((code, err["error"]), (403, "wrong_verifier"))

        # 7. Missing verifier verdict commit rejected on /infer/settle!
        code, err = self.post("/infer/settle", attest("job-bypass", "hello", verdict="OK", verdict_nonce="n1"))
        self.assertEqual((code, err["error"]), (409, "verdict_commit_required"))

        # 8. Mismatched verdict / wrong nonce rejected on /infer/settle!
        code, vc_r = self.post("/infer/verdict-commit", {"job_id": "job-bypass", "verdict_commit": verdict_commit_env("job-bypass", "OK", "real-nonce")})
        self.assertEqual(code, 200, vc_r)
        code, err = self.post("/infer/settle", attest("job-bypass", "hello", verdict="OK", verdict_nonce="wrong-nonce"))
        self.assertEqual((code, err["error"]), (400, "verdict_commit_mismatch"))
        code, err = self.post("/infer/settle", attest("job-bypass", "hello", verdict="SLASH", verdict_nonce="real-nonce"))
        self.assertEqual((code, err["error"]), (400, "verdict_commit_mismatch"))

        # 9. Corrupted assigned_verifier=None MUST FAIL on /infer/settle!
        st = web_index._store(self.dir)
        saved_v = st.meta["job-bypass"]["assigned_verifier"]
        st.meta["job-bypass"]["assigned_verifier"] = None
        st.commits["job-bypass"]["assigned_verifier"] = None
        code, err = self.post("/infer/settle", attest("job-bypass", "hello", verdict="OK", verdict_nonce="real-nonce"))
        self.assertEqual((code, err["error"]), (409, "no_assigned_verifier"))
        st.meta["job-bypass"]["assigned_verifier"] = saved_v
        st.commits["job-bypass"]["assigned_verifier"] = saved_v

        # 9b. Contradictory output_sha256 vs answer on reveal or reexec MUST FAIL (400)!
        bad_rev_att = attest("job-bypass", "hello", verdict="OK", verdict_nonce="real-nonce")
        bad_rev_att["reveal"] = signed(
            "reveal",
            WORKER,
            {"job_id": "job-bypass", "worker_pubkey": WPUB, "answer": "hello", "output_sha256": p4i.sha256_hex("other"), "ts": int(time.time())},
        )
        code, err = self.post("/infer/settle", bad_rev_att)
        self.assertEqual((code, err["error"]), (400, "bad_reveal"))

        bad_re_att = attest("job-bypass", "hello", verdict="OK", verdict_nonce="real-nonce")
        bad_re_att["reexec"] = signed(
            "reexec",
            VERIFIER,
            {
                "job_id": "job-bypass",
                "verifier_pubkey": VPUB,
                "answer": "hello",
                "output_sha256": p4i.sha256_hex("contradict"),
                "bit_exact": True,
                "verify_mode": "full_reexec",
                "verdict": "OK",
                "verdict_nonce": "real-nonce",
                "ts": int(time.time()),
            },
        )
        code, err = self.post("/infer/settle", bad_re_att)
        self.assertEqual((code, err["error"]), (400, "bad_reexec"))

        # 10. Proper reveal succeeds
        code, ok_r = self.post("/infer/settle", attest("job-bypass", "hello", verdict="OK", verdict_nonce="real-nonce"))
        self.assertEqual((code, ok_r["state"]), (200, "settled"))

    def test_logit_margin_fp_drift_vs_real_fault(self) -> None:
        self.assertEqual(self.post("/infer/ask", ask(100, 2, 2))[0], 200)

        # Sub-margin FP drift (margin = 0.15 <= 0.25) MUST NOT slash!
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("job-fp", "p", 100, nonce=1), "prompt": "p"})[0], 201)
        self.commit_and_verdict("job-fp", "ans-worker", verdict="OK", nonce="vn-fp", tokens=[1, 2, 3])
        # Attack: lowering epsilon_margin below DEFAULT_EPSILON_MARGIN on /infer/settle MUST FAIL!
        code_eps, err_eps = self.post(
            "/infer/settle",
            {
                **attest(
                    "job-fp",
                    "ans-worker",
                    verifier_answer="ans-verifier-near-tie",
                    mode="prefill_1pass",
                    verdict="OK",
                    verdict_nonce="vn-fp",
                    tokens=[1, 2, 3],
                    top1_tokens=[1, 2, 9],
                    logit_argmaxs=[5.0, 5.0, 5.0],
                    logit_workers=[5.0, 5.0, 4.85],
                    bit_exact_override=False,
                ),
                "epsilon_margin": 0.0,
            },
        )
        self.assertEqual((code_eps, err_eps["error"]), (400, "bad_epsilon_margin"))

        # Sub-margin FP drift (margin = 0.15 <= 0.25) MUST NOT slash!
        code, r_fp = self.post(
            "/infer/settle",
            attest(
                "job-fp",
                "ans-worker",
                verifier_answer="ans-verifier-near-tie",
                mode="prefill_1pass",
                verdict="OK",
                verdict_nonce="vn-fp",
                tokens=[1, 2, 3],
                top1_tokens=[1, 2, 9],
                logit_argmaxs=[5.0, 5.0, 5.0],
                logit_workers=[5.0, 5.0, 4.85],
                bit_exact_override=False,
            ),
        )
        self.assertEqual((code, r_fp["state"], r_fp["fp_margin_tolerated"]), (200, "settled", True), r_fp)
        self.assertEqual(r_fp["settlement"]["worker_sats"], 75)
        self.assertIsNone(r_fp["slash_proof_id"])

        # Clear above-margin fault (margin = 1.0 > 0.25) MUST slash with valid BIP-340 proof & equal verifier pay!
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("job-fault", "p", 200, nonce=2), "prompt": "p"})[0], 201)
        self.commit_and_verdict("job-fault", "ans-bad", verdict="SLASH", nonce="vn-fault", tokens=[1, 2, 3])
        code, r_bad = self.post(
            "/infer/settle",
            attest(
                "job-fault",
                "ans-bad",
                verifier_answer="ans-good",
                mode="prefill_1pass",
                verdict="SLASH",
                verdict_nonce="vn-fault",
                tokens=[1, 2, 3],
                top1_tokens=[1, 2, 9],
                logit_argmaxs=[5.0, 5.0, 5.0],
                logit_workers=[5.0, 5.0, 4.0],
                bit_exact_override=False,
            ),
        )
        self.assertEqual((code, r_bad["state"]), (200, "slashed"), r_bad)
        self.assertEqual(r_bad["settlement"]["verifier_sats"], 15)
        self.assertEqual(r_bad["settlement"]["buyer_refund_sats"], 100)
        job = self.get("/infer/job/job-fault")[1]
        self.assertEqual(p4i.verify_slash_proof(job["slash_proof"]), (True, "ok"))

    def test_canary_catches_rubber_stamping_and_rewards_honest_catch(self) -> None:
        self.assertEqual(self.post("/infer/ask", ask(100, 2, 2))[0], 200)

        # Case A: Honest verifier catches planted canary fault -> passes audit and earns equal verifier_sats!
        code, sub_a = self.post(
            "/infer/submit",
            {"ticket": ticket("job-canary-ok", "q1", 100, nonce=1), "prompt": "q1", "canary": {"is_canary": True, "planted_fault": True}},
        )
        self.assertEqual(code, 201, sub_a)
        # Canary flag MUST NOT be leaked on /infer/mempool or /infer/job/<id> prior to settlement!
        mp_job = self.get("/infer/mempool")[1]["jobs"][0]
        self.assertNotIn("canary", mp_job)
        self.assertNotIn("canary", self.get("/infer/job/job-canary-ok")[1])

        self.commit_and_verdict("job-canary-ok", "planted-wrong", verdict="SLASH", nonce="vn-ca")
        # Attack (Defect 4): on canary, committing SLASH while submitting matching reexec MUST FAIL (400 reexec_inconsistent)!
        code_inc, err_inc = self.post(
            "/infer/settle",
            attest(
                "job-canary-ok",
                "planted-wrong",
                verifier_answer="planted-wrong",
                verdict="SLASH",
                verdict_nonce="vn-ca",
                bit_exact_override=True,
            ),
        )
        self.assertEqual((code_inc, err_inc["error"]), (400, "reexec_inconsistent"))

        code, r_a = self.post(
            "/infer/settle",
            attest("job-canary-ok", "planted-wrong", verifier_answer="true-answer", verdict="SLASH", verdict_nonce="vn-ca"),
        )
        self.assertEqual((code, r_a["state"], r_a["verifier_slashed"]), (200, "slashed", False), r_a)
        self.assertEqual(r_a["canary"]["reason"], "canary_fault_caught")
        self.assertEqual(r_a["settlement"]["verifier_sats"], 15)

        # Case A2 (Defect 3): Lazy verifier tries invalid verdict "BOGUS" on canary to dodge slash -> MUST FAIL (400 invalid_verdict)!
        code, sub_bogus = self.post(
            "/infer/submit",
            {"ticket": ticket("job-canary-bogus", "q1b", 100, nonce=2), "prompt": "q1b", "canary": {"is_canary": True, "planted_fault": True}},
        )
        self.assertEqual(code, 201, sub_bogus)
        c_b1, r_b1 = self.post("/infer/commit", {"job_id": "job-canary-bogus", "commit": worker_commit_env("job-canary-bogus", "planted-wrong")})
        self.assertEqual(c_b1, 200, r_b1)
        # Manually craft raw SHA-256 commit for "BOGUS" bypassing commit_verdict()
        bogus_commit_hex = hashlib.sha256(
            p4i.TAG_VERDICT_COMMIT
            + bytes.fromhex(VPUB)
            + (5).to_bytes(4, "big") + b"BOGUS"
            + (5).to_bytes(4, "big") + b"vn-bg"
        ).hexdigest()
        bogus_vc = signed("verdict_commit", VERIFIER, {"job_id": "job-canary-bogus", "verifier_pubkey": VPUB, "verdict_commit": bogus_commit_hex, "ts": int(time.time())})
        self.assertEqual(self.post("/infer/verdict-commit", {"job_id": "job-canary-bogus", "verdict_commit": bogus_vc})[0], 200)
        code_bg, err_bg = self.post(
            "/infer/settle",
            attest("job-canary-bogus", "planted-wrong", verifier_answer="planted-wrong", verdict="BOGUS", verdict_nonce="vn-bg"),
        )
        self.assertEqual((code_bg, err_bg["error"]), (400, "invalid_verdict"))
        self.assertEqual(self.get("/infer/job/job-canary-bogus")[1]["state"], "verdict_committed")

        # Case B: Lazy verifier rubber-stamps OK on planted wrong canary -> FAILS & flags verifier slash!
        code, sub_b = self.post(
            "/infer/submit",
            {"ticket": ticket("job-canary-lazy", "q2", 100, nonce=3), "prompt": "q2", "canary": {"is_canary": True, "planted_fault": True}},
        )
        self.assertEqual(code, 201, sub_b)
        self.commit_and_verdict("job-canary-lazy", "planted-wrong", verdict="OK", nonce="vn-cb")
        code, r_b = self.post(
            "/infer/settle",
            attest("job-canary-lazy", "planted-wrong", verifier_answer="planted-wrong", verdict="OK", verdict_nonce="vn-cb"),
        )
        self.assertEqual((code, r_b["ok"], r_b["error"]), (422, False, "canary_verifier_slashed"), r_b)
        self.assertTrue(r_b["verifier_slashed"])
        self.assertTrue(r_b["slash_verifier"])
        self.assertEqual(r_b["buyer_refund_sats"], 100)
        self.assertEqual(r_b["canary"]["reason"], "canary_fault_missed_rubber_stamp")

        # Persisted across restart & blocks slashed verifier from subsequent asks
        web_index._STORES.clear()
        j_b = self.get("/infer/job/job-canary-lazy")[1]
        self.assertEqual((j_b["state"], j_b["verifier_slashed"]), ("verifier_slashed", True))
        code, err = self.post("/infer/ask", ask(25, 0, 4, verifier_pubkey=VPUB))
        self.assertEqual((code, err["error"]), (403, "verifier_slashed"))

    def test_rejects(self) -> None:
        self.assertEqual(self.post("/infer/ask", {**ask(25, 0, 4), "sig": None})[1]["error"], "unsigned_ask")
        bad = ask(25, 0, 4)
        bad["ask_sats"] = 1
        self.assertEqual(self.post("/infer/ask", bad)[1]["error"], "bad_signature")
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4, ts=int(time.time()) - 600))[1]["error"], "stale_ask")
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4))[0], 200)
        t = ticket("job-r", "p", 25)
        # forged ticket / tampered field / missing prompt / wrong prompt / below spot
        self.assertEqual(self.post("/infer/submit", {"ticket": dict(t, cap_sats=999999), "prompt": "p"})[1]["error"], "bad_signature")
        self.assertEqual(self.post("/infer/submit", {"ticket": t})[1]["error"], "prompt_required")
        self.assertEqual(self.post("/infer/submit", {"ticket": t, "prompt": "other"})[1]["error"], "prompt_hash_mismatch")
        code, r = self.post("/infer/submit", {"ticket": ticket("job-low", "p", 10), "prompt": "p"})
        self.assertEqual((code, r["error"], r["spot_sats"]), (402, "ticket_below_spot", 25))
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("job-od", "p", 600, cap=500), "prompt": "p"})[1]["error"], "exceeds_max_sats")
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("a b", "p", 25), "prompt": "p"})[1]["error"], "bad_job_id")
        self.assertEqual(self.post("/infer/submit", {"ticket": t, "prompt": "p"})[0], 201)
        self.assertEqual(self.post("/infer/submit", {"ticket": t, "prompt": "p"})[0], 409)
        # bare ticket as body is accepted too
        t2 = ticket("job-bare", "p", 50, nonce=2)  # one job is queued, so the curve now quotes 50
        self.assertEqual(self.post("/infer/submit", dict(t2, prompt="p"))[0], 201)
        # size / json / route
        self.assertEqual(self.post("/infer/submit", None, raw=b"x" * (32 * 1024 + 1))[0], 413)
        self.assertEqual(self.post("/infer/submit", None, raw=b"{nope")[1]["error"], "bad_json")
        self.assertEqual(self.post("/infer/nope", {})[0], 404)
        self.assertIsNone(web_index.dispatch_infer_post("/other", b"{}", self.snap, mempool_dir=self.dir))
        # commit + verdict_commit then test settle rejections (verifier==worker, bad sigs, wrong worker, unknown job)
        self.commit_and_verdict("job-r", "x", verdict="OK", nonce="vn-r")
        good = attest("job-r", "x", verdict="OK", verdict_nonce="vn-r")
        same = dict(
            good,
            reexec=signed(
                "reexec",
                WORKER,
                {"job_id": "job-r", "verifier_pubkey": WPUB, "output_sha256": p4i.sha256_hex("x"), "bit_exact": True, "verify_mode": "full_reexec", "ts": 1},
            ),
        )
        self.assertEqual(self.post("/infer/settle", same)[1]["error"], "verifier_is_worker")
        forged = json.loads(json.dumps(good))
        forged["reveal"]["answer"] = "y"
        self.assertEqual(self.post("/infer/settle", forged)[1]["error"], "bad_worker_signature")
        forged = json.loads(json.dumps(good))
        forged["reexec"]["sig"] = "0" * 128
        self.assertEqual(self.post("/infer/settle", forged)[1]["error"], "bad_verifier_signature")
        theft = dict(
            good,
            reveal=signed("reveal", MALLORY, {"job_id": "job-r", "worker_pubkey": MPUB, "answer": "x", "output_sha256": p4i.sha256_hex("x"), "ts": 1}),
        )
        code, r = self.post("/infer/settle", theft)
        self.assertEqual((code, r["error"]), (403, "worker_mismatch"))
        self.assertEqual(self.post("/infer/settle", dict(attest("ghost", "x")))[1]["error"], "unknown_job")
        self.assertEqual(self.get("/infer/job/job-r")[1]["state"], "verdict_committed")
        self.assertEqual(self.get("/infer/job/none")[0], 404)

    def test_pre_enqueue_spot_headroom_and_stale_asks(self) -> None:
        # Stale ask from an offline provider must not inflate an idle live worker's 25 sat quote
        st = web_index._store(self.dir)
        dead_sec = key("offline-worker")
        dead_ask = ask(500, 4, 0, sec=dead_sec, ts=int(time.time()) - 180)
        st.asks[dead_ask["provider_pubkey"]] = dead_ask
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4))[0], 200)
        m = self.get("/infer/market.json")[1]
        self.assertEqual((m["spot_sats"], m["active_asks"], m["stale_asks"], m["open_jobs"]), (25, 1, 1, 0))

        # Pre-enqueue spot check: incoming job is checked against spot=25 (never counting itself),
        # and auto-headroom max_sats=250 only locks/charges actual clearing spot_sats=25.
        t1 = ticket("job-headroom-1", "hi", 250, nonce=1, cap=10000, max_sats=250)
        code, r1 = self.post("/infer/submit", {"ticket": t1, "prompt": "hi"})
        self.assertEqual((code, r1["spot_sats"]), (201, 25))

        # With 1 open job, live spot bumps 25 -> 50; a 25-sat ticket gets ticket_below_spot with exact spot_sats=50
        m2 = self.get("/infer/market.json")[1]
        self.assertEqual((m2["open_jobs"], m2["spot_sats"]), (1, 50))
        buyer2 = key("buyer-2")
        low = ticket("job-race-low", "p2", 25, nonce=1, cap=10000, max_sats=25, sec=buyer2)
        code, err = self.post("/infer/submit", {"ticket": low, "prompt": "p2"})
        self.assertEqual((code, err["error"], err["spot_sats"], err["required_spent_sats"], err["open_jobs"]), (402, "ticket_below_spot", 50, 50, 1))
        self.assertEqual(self.get("/infer/mempool")[1]["count"], 1)  # rejected ticket was not enqueued

        # Re-signing with auto-headroom (max_sats=250) succeeds cleanly and locks clearing spot=50 (not 250)
        retry = ticket("job-race-ok", "p2", 250, nonce=2, cap=10000, max_sats=250, sec=buyer2)
        code, r2 = self.post("/infer/submit", {"ticket": retry, "prompt": "p2"})
        self.assertEqual((code, r2["spot_sats"]), (201, 50))

        # Settling job 1 charges buyer 1 only 25 sats (not 250), so tab grows from 0 -> 25
        self.commit_and_verdict("job-headroom-1", "yo", verdict="OK", nonce="vn-h1")
        self.assertEqual(self.post("/infer/settle", attest("job-headroom-1", "yo", verdict="OK", verdict_nonce="vn-h1"))[0], 200)
        self.commit_and_verdict("job-race-ok", "ok", verdict="OK", nonce="vn-h2")
        self.assertEqual(self.post("/infer/settle", attest("job-race-ok", "ok", verdict="OK", verdict_nonce="vn-h2"))[0], 200)
        self.assertEqual(self.get("/infer/market.json")[1]["spot_sats"], 25)

        # Buyer 1's next headroom ticket starts from settled tab=25 (spent=275, max_sats=250) and succeeds at 25
        t3 = ticket("job-headroom-2", "next", 275, nonce=2, cap=10000, max_sats=250)
        code, r3 = self.post("/infer/submit", {"ticket": t3, "prompt": "next"})
        self.assertEqual((code, r3["spot_sats"]), (201, 25))

        # Stale buyer tab error exposes verified buyer's exact tab + live spot for silent client recovery
        drift = ticket("job-drift", "drift", 20, nonce=3, cap=10000, max_sats=250)
        code, derr = self.post("/infer/submit", {"ticket": drift, "prompt": "drift"})
        self.assertEqual((code, derr["error"], derr["buyer_spent_sats"], derr["buyer_nonce"], derr["spot_sats"]), (400, "spent_below_prev_plus_cost", 25, 2, 50))

        # An abandoned open job older than OPEN_JOB_TTL_S does not keep an idle worker stuck above 25 sats
        st.mp._jobs["job-headroom-2"]["submitted_ts"] = int(time.time()) - (web_index.OPEN_JOB_TTL_S + 60)
        m3 = self.get("/infer/market.json")[1]
        self.assertEqual((m3["open_jobs"], m3["active_asks"], m3["spot_sats"]), (0, 1, 25))

    def test_market_rises_with_load_and_no_p4i_fallback(self) -> None:
        self.post("/infer/ask", ask(1000, 4, 0))  # all slots busy: the curve, not the ask, sets the price
        m = self.get("/infer/market.json")[1]
        self.assertEqual((m["busy_slots"], m["mode"]), (4, "utilization_curve"))
        self.assertEqual(m["spot_sats"], 500)
        saved, web_index._p4i = web_index._p4i, None
        try:
            self.assertEqual(self.get("/infer/market.json")[0], 503)
            self.assertEqual(web_index.dispatch_infer_post("/infer/ask", b"{}", self.snap, mempool_dir=self.dir)[0], 503)
            self.assertEqual(self.get("/infer/status.json")[1]["spot_sats"], None)
        finally:
            web_index._p4i = saved

    def test_live_fresh_verifier_pool_preferred_over_offline_historical_keys(self) -> None:
        # Offline historical whale (300M sats bond) persisted in store MUST NOT steal election from fresh live verifier (100K bond)
        offline_sec = bytes([0x77]) * 32
        offline_pub = p4i.pubkey_xonly(offline_sec).hex()
        self.snap = bonded_snap({WPUB: 100_000, VPUB: 100_000, offline_pub: 300_000_000})
        st = web_index._store(self.dir)
        st.providers.add(offline_pub)
        st.verifiers.add(offline_pub)

        # Live pair (WPUB + VPUB) publishes a fresh ask
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4))[0], 200)
        for idx in range(5):
            jid = f"job-live-pool-{idx}"
            cur_spot = self.get("/infer/market.json")[1]["spot_sats"]
            t = ticket(jid, f"hello-{idx}", cur_spot, nonce=1, sec=bytes([0x80 + idx]) * 32, cap=10_000, max_sats=max(cur_spot, 1000))
            self.assertEqual(self.post("/infer/submit", {"ticket": t, "prompt": f"hello-{idx}"})[0], 201)
            code_c, res_c = self.post("/infer/commit", {"job_id": jid, "commit": worker_commit_env(jid, f"ans-{idx}")})
            self.assertEqual(code_c, 200)
            self.assertEqual(res_c["assigned_verifier"], VPUB)

        # If all fresh asks expire, fallback still elects from historical bonded pool cleanly
        st.asks.clear()
        jid_fb = "job-hist-fallback"
        fb_spot = self.get("/infer/market.json")[1]["spot_sats"]
        t_fb = ticket(jid_fb, "fallback", fb_spot, nonce=1, sec=bytes([0x8F]) * 32, cap=10_000, max_sats=max(fb_spot, 2500))
        self.assertEqual(self.post("/infer/submit", {"ticket": t_fb, "prompt": "fallback"})[0], 201)
        code_fb, res_fb = self.post("/infer/commit", {"job_id": jid_fb, "commit": worker_commit_env(jid_fb, "ans-fb")})
        self.assertEqual(code_fb, 200)
        self.assertIn(res_fb["assigned_verifier"], {VPUB, offline_pub})


class Http(unittest.TestCase):
    """The same two-step flow through `web.Handler`: routing, live bonds, 32 KB cap, CORS and OPTIONS preflight."""

    @classmethod
    def setUpClass(cls) -> None:
        try:
            import web  # noqa: PLC0415
        except ImportError as exc:  # tools/net.py needs fcntl (POSIX): run this class under WSL/Linux
            raise unittest.SkipTest(f"web.py not importable here: {exc}") from None

        cls.td = tempfile.TemporaryDirectory()
        cls.saved_run = web.net.RUN
        cls.saved_graph = web.Handler.graph
        web.net.RUN = Path(cls.td.name)

        class _LiveGraphStub:
            snap = bonded_snap()
            chain = {"height": 16285, "peers": 4, "tip": ANCHOR_TIP}
            old = False
            progress = ""
            error = None

        web.Handler.graph = _LiveGraphStub()
        web_index._STORES.clear()
        cls.web = web
        cls.srv = ThreadingHTTPServer(("127.0.0.1", 0), web.Handler)
        cls.base = f"http://127.0.0.1:{cls.srv.server_address[1]}"
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.web.net.RUN = cls.saved_run
        cls.web.Handler.graph = cls.saved_graph
        web_index._STORES.clear()
        cls.td.cleanup()

    def call(self, method: str, path: str, obj=None, raw: bytes | None = None):
        data = raw if raw is not None else (json.dumps(obj, ensure_ascii=False).encode("utf-8") if obj is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            body = e.read()
            e.close()
            return e.code, dict(e.headers), body

    def test_http_round_trip(self) -> None:
        code, h, _ = self.call("OPTIONS", "/infer/submit")
        self.assertEqual((code, h["Access-Control-Allow-Origin"]), (204, "*"))
        self.assertIn("POST", h["Access-Control-Allow-Methods"])
        self.assertIn("Content-Type", h["Access-Control-Allow-Headers"])

        code, h, b = self.call("POST", "/infer/ask", ask(25, 0, 4))
        self.assertEqual((code, h["Access-Control-Allow-Origin"]), (200, "*"))
        code, h, b = self.call("GET", "/infer/market.json")
        m = json.loads(b)
        self.assertEqual((code, m["spot_sats"], m["busy_slots"], h["Access-Control-Allow-Origin"]), (200, 25, 0, "*"))
        self.assertEqual(h["Cache-Control"], "no-store")

        code, _, b = self.call("POST", "/infer/submit", {"ticket": ticket("job-http", "hi", 25), "prompt": "hi"})
        self.assertEqual((code, json.loads(b)["spot_sats"], json.loads(b)["assigned_verifier"]), (201, 25, None))
        self.assertEqual(json.loads(self.call("GET", "/infer/mempool")[2])["count"], 1)

        # Single-POST settle bypass over HTTP MUST FAIL (409 worker_commit_required)
        code_bypass, _, b_bypass = self.call("POST", "/infer/settle", attest("job-http", "hello"))
        self.assertEqual((code_bypass, json.loads(b_bypass)["error"]), (409, "worker_commit_required"))

        # Two-step: POST /infer/commit -> POST /infer/verdict-commit -> POST /infer/settle
        code_c, _, b_c = self.call("POST", "/infer/commit", {"job_id": "job-http", "commit": worker_commit_env("job-http", "hello")})
        self.assertEqual((code_c, json.loads(b_c)["assigned_verifier"]), (200, VPUB))
        code_vc, _, b_vc = self.call(
            "POST",
            "/infer/verdict-commit",
            {"job_id": "job-http", "verdict_commit": verdict_commit_env("job-http", "OK", "vn-http")},
        )
        self.assertEqual((code_vc, json.loads(b_vc)["state"]), (200, "verdict_committed"))
        code, _, b = self.call("POST", "/infer/settle", attest("job-http", "hello", verdict="OK", verdict_nonce="vn-http"))
        self.assertEqual((code, json.loads(b)["bit_exact"]), (200, True))
        job = json.loads(self.call("GET", "/infer/job/job-http")[2])
        self.assertEqual((job["state"], job["bit_exact"], job["answer"]), ("settled", True, "hello"))
        self.assertEqual(json.loads(self.call("GET", "/infer/status.json")[2])["market"]["spot_sats"], 25)

        # size cap is enforced before the body is read
        self.assertEqual(self.call("POST", "/infer/submit", raw=b"x" * (32 * 1024 + 1))[0], 413)
        self.assertEqual(self.call("POST", "/infer/submit", raw=b"")[0], 400)
        # existing routes untouched & now expose live native mempool jobs + active bonded p4i_ask providers
        code_j, _, body_j = self.call("GET", "/infer/jobs.json")
        self.assertEqual(code_j, 200)
        jobs_j = json.loads(body_j)
        self.assertTrue(any(j["job_id"] == "job-http" and j["state"] == "CONSENSUS_VERIFIED_SETTLED" for j in jobs_j["jobs"]))
        code_p, _, body_p = self.call("GET", "/infer/providers.json")
        self.assertEqual(code_p, 200)
        provs_p = json.loads(body_p)
        self.assertGreaterEqual(provs_p["announced_count"], 1)
        self.assertTrue(any(p.get("live_ask") and p.get("ask_sats") == 25 and p.get("jobs_completed", 0) >= 1 for p in provs_p["providers"]))
        st_j = json.loads(self.call("GET", "/infer/status.json")[2])
        self.assertEqual(st_j["market"]["settled_jobs"], 1)
        self.assertIn("market", st_j["endpoints"])
        self.assertEqual(st_j["endpoints"]["commit"], "/infer/commit")
        self.assertEqual(self.call("GET", "/robots.txt")[0], 200)


class FleetWorkerHttp(unittest.TestCase):
    """Isolated loopback HTTP E2E for `ergo/local-fleet/p4i_fleet_worker.py` 3-step commit-reveal against `web.Handler`."""

    @classmethod
    def setUpClass(cls) -> None:
        Http.setUpClass.__func__(cls)  # type: ignore[attr-defined]

    @classmethod
    def tearDownClass(cls) -> None:
        Http.tearDownClass.__func__(cls)  # type: ignore[attr-defined]

    def call(self, method: str, path: str, obj=None, raw: bytes | None = None):
        return Http.call(self, method, path, obj=obj, raw=raw)  # type: ignore[arg-type]

    def test_fleet_worker_3step_utf8_and_slash_round_trip(self) -> None:
        fleet_dir = str(ROOT / "ergo" / "local-fleet")
        if fleet_dir not in sys.path:
            sys.path.insert(0, fleet_dir)
        import p4i_fleet_worker as fleet  # noqa: PLC0415

        id1 = {"name": "qwen-worker", "sec": WORKER, "pid": bytes.fromhex(WPUB), "pubkey": WPUB}
        id2 = {"name": "qwen-verifier", "sec": VERIFIER, "pid": bytes.fromhex(VPUB), "pubkey": VPUB}
        id_other = {"name": "qwen-other", "sec": VERIFIER2, "pid": bytes.fromhex(V2PUB), "pubkey": V2PUB}

        saved_snap = self.web.Handler.graph.snap
        self.web.Handler.graph.snap = bonded_snap({V2PUB: 100_000})
        try:
            # 1. Unknown bonded worker (never posted /infer/ask) gets retryable commit error with refresh_ask=True
            t_unk = ticket("job-fleet-unk", "ping", 25, nonce=1, sec=bytes([0x61]) * 32, cap=10000, max_sats=250)
            self.assertEqual(self.call("POST", "/infer/submit", {"ticket": t_unk, "prompt": "ping"})[0], 201)
            r_unk = fleet.settle_job_3step(
                jid="job-fleet-unk", ticket=t_unk, id1=id_other, id2=id2,
                ans1="pong", ans2="pong", r1={"tokens": 2, "ms": 10}, r2={"tokens": 2, "ms": 10},
                spot_sats=25, latency_ms=20, host=self.base,
            )
            self.assertFalse(r_unk["ok"])
            self.assertEqual((r_unk["step"], r_unk["status_code"], r_unk["mark_seen"], r_unk["refresh_ask"]), ("commit", 403, False, True))

            # 2. Fleet worker publishes signed /infer/ask via build_signed_ask
            ask_env = fleet.build_signed_ask(id1, id2, spot=25, busy=0, total_slots=4)
            st_ask, body_ask = fleet.http_req("POST", self.base + "/infer/ask", ask_env, timeout=10.0)
            self.assertEqual(st_ask, 200, f"ask failed: {body_ask}")

            # 3. Honest 3-step settlement with UTF-8 non-ASCII prompt & answer ("olá" -> "Olá! — Qwencoin ✓")
            buyer_utf8 = bytes([0x62]) * 32
            t_utf8 = ticket("job-fleet-utf8", "olá", 250, nonce=1, sec=buyer_utf8, cap=10000, max_sats=250)
            sub_c, _, sub_b = self.call("POST", "/infer/submit", {"ticket": t_utf8, "prompt": "olá"})
            self.assertEqual(sub_c, 201, sub_b)
            sub_spot = json.loads(sub_b)["spot_sats"]
            ans_utf8 = "Olá! — Qwencoin ✓"
            r_ok = fleet.settle_job_3step(
                jid="job-fleet-utf8", ticket=t_utf8, id1=id1, id2=id2,
                ans1=ans_utf8, ans2=ans_utf8, r1={"tokens": 6, "ms": 120}, r2={"tokens": 6, "ms": 125},
                spot_sats=sub_spot, latency_ms=130, host=self.base,
            )
            self.assertTrue(r_ok["ok"], f"3-step UTF-8 settle failed: {r_ok}")
            self.assertEqual((r_ok["step"], r_ok["status_code"], r_ok["slashed"], r_ok["mark_seen"]), ("settle", 200, False, True))
            job_ok = json.loads(self.call("GET", "/infer/job/job-fleet-utf8")[2])
            self.assertEqual((job_ok["state"], job_ok["bit_exact"], job_ok["answer"]), ("settled", True, ans_utf8))

            # 4. Mismatching answer slashes cleanly with 100% buyer refund, equal 15% verifier pay, and valid BIP-340 slash_proof
            t_sl = ticket("job-fleet-slash", "olá 2", sub_spot + 250, nonce=2, sec=buyer_utf8, cap=10000, max_sats=250)
            sub_c2, _, sub_b2 = self.call("POST", "/infer/submit", {"ticket": t_sl, "prompt": "olá 2"})
            self.assertEqual(sub_c2, 201, sub_b2)
            sub_spot2 = json.loads(sub_b2)["spot_sats"]
            r_sl = fleet.settle_job_3step(
                jid="job-fleet-slash", ticket=t_sl, id1=id1, id2=id2,
                ans1="Olá — worker", ans2="Olá — verifier", r1={"tokens": 4, "ms": 100}, r2={"tokens": 4, "ms": 110},
                spot_sats=sub_spot2, latency_ms=120, host=self.base,
            )
            self.assertTrue(r_sl["ok"], f"3-step slash settle failed: {r_sl}")
            self.assertEqual((r_sl["step"], r_sl["status_code"], r_sl["slashed"], r_sl["mark_seen"]), ("settle", 200, True, True))
            job_sl = json.loads(self.call("GET", "/infer/job/job-fleet-slash")[2])
            self.assertEqual(job_sl["state"], "slashed")
            self.assertEqual(job_sl["settlement"]["buyer_refund_sats"], sub_spot2)
            self.assertEqual(job_sl["settlement"]["verifier_sats"], (sub_spot2 * 15) // 100)
            self.assertTrue(job_sl["settlement"]["verifier_funded_from_bond"])
            self.assertTrue(p4i.verify_slash_proof(job_sl["slash_proof"])[0])

            # 5. External verifier elected -> commits cleanly and yields without impersonating elected verifier
            t_ext = ticket("job-fleet-ext", "ext check", sub_spot + 250, nonce=3, sec=buyer_utf8, cap=10000, max_sats=250)
            sub_c3, _, sub_b3 = self.call("POST", "/infer/submit", {"ticket": t_ext, "prompt": "ext check"})
            self.assertEqual(sub_c3, 201, sub_b3)
            r_ext = fleet.settle_job_3step(
                jid="job-fleet-ext", ticket=t_ext, id1=id1, id2=id_other,
                ans1="hello ext", ans2="hello ext", r1={"tokens": 2, "ms": 50}, r2={"tokens": 2, "ms": 50},
                spot_sats=json.loads(sub_b3)["spot_sats"], latency_ms=60, host=self.base,
            )
            self.assertTrue(r_ext["ok"])
            self.assertEqual((r_ext["step"], r_ext["assigned_verifier"], r_ext["mark_seen"]), ("commit_external_verifier", VPUB, True))
        finally:
            self.web.Handler.graph.snap = saved_snap


if __name__ == "__main__":
    unittest.main(verbosity=2)
