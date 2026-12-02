"""Native p4i/v2 routes of `tools/web.py` + `tools/p4i_web_index.py` (stdlib only, no network, no node).

Run: `python -B tests/test_p4i_web_native.py`

Round trip (module level and over a real HTTP server running `web.Handler`):
  POST /infer/ask -> GET /infer/market.json (idle 25 sats) -> POST /infer/submit -> GET /infer/mempool
  -> POST /infer/settle -> GET /infer/job/<id> (bit_exact, 75/15/6/4), plus slash, rejects, CORS and size limits.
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


BUYER, WORKER, VERIFIER, MALLORY = key("buyer"), key("worker"), key("verifier"), key("mallory")
WPUB, VPUB = p4i.pubkey_xonly(WORKER).hex(), p4i.pubkey_xonly(VERIFIER).hex()


def signed(op: str, sec: bytes, body: dict) -> dict:
    env = dict(body, v=p4i.VERSION, op=op)
    env["sig"] = p4i.schnorr_sign(sec, web_index.attestation_digest(op, env), b"\x00" * 32).hex()
    return env


def ask(sat: int, busy: int, idle: int, *, sec: bytes = WORKER, ts: int | None = None, **extra) -> dict:
    a = p4i.build_ask(sec, sat, ts or int(time.time()), aux=b"\x01" * 32)
    a.update(busy_slots=busy, idle_slots=idle, queue_depth=0, total_slots=busy + idle, model="Inkling-2-Mini-IQ4_NL",
             worker_name="qwen-0cf504cd", verifier_pubkey=VPUB, verifier_name="qwen-5d69d009")
    a.update(extra)
    return a


def ticket(job_id: str, prompt: str, spent: int, *, nonce: int = 1, cap: int = 1000, max_sats: int = 500, sec: bytes = BUYER) -> dict:
    return p4i.build_ticket(sec, job_id, cap, spent, nonce, p4i.sha256_hex(prompt), max_sats, {"temperature": 0, "top_k": 1},
                            "b" * 64, ts=int(time.time()), aux=b"\x02" * 32)


def attest(job_id: str, answer: str, *, verifier_answer: str | None = None, mode: str = "full_reexec") -> dict:
    out = p4i.sha256_hex(answer)
    ref = p4i.sha256_hex(answer if verifier_answer is None else verifier_answer)
    ts = int(time.time())
    return {
        "job_id": job_id, "status": "settled", "latency_ms": 1234, "worker_name": "qwen-0cf504cd", "verifier_name": "qwen-5d69d009",
        "reveal": signed("reveal", WORKER, {"job_id": job_id, "worker_pubkey": WPUB, "answer": answer, "output_sha256": out, "ts": ts}),
        "reexec": signed("reexec", VERIFIER, {"job_id": job_id, "verifier_pubkey": VPUB, "output_sha256": ref,
                                              "bit_exact": out == ref, "verify_mode": mode, "ts": ts}),
    }


class Native(unittest.TestCase):
    def setUp(self) -> None:
        self._td = tempfile.TemporaryDirectory()
        self.dir = Path(self._td.name) / "p4i"

    def tearDown(self) -> None:
        self._td.cleanup()

    # -- module-level helpers (same payloads as HTTP) --
    def post(self, path: str, obj, raw: bytes | None = None):
        body = raw if raw is not None else json.dumps(obj).encode()
        code, b, ctype, hdr = web_index.dispatch_infer_post(path, body, None, mempool_dir=self.dir)
        self.assertEqual(hdr["Access-Control-Allow-Origin"], "*")
        self.assertTrue(ctype.startswith("application/json"))
        return code, json.loads(b)

    def get(self, path: str):
        code, b, ctype, hdr = web_index.dispatch_infer(path, {}, None, mempool_dir=self.dir)
        self.assertEqual(hdr["Access-Control-Allow-Origin"], "*")
        return code, json.loads(b)

    def test_full_round_trip(self) -> None:
        # idle market with no provider: floor 25
        code, m = self.get("/infer/market.json")
        self.assertEqual((code, m["spot_sats"], m["active_asks"], m["total_slots"]), (200, 25, 0, 4))

        code, r = self.post("/infer/ask", ask(25, 0, 4))
        self.assertEqual((code, r["ok"], r["spot_sats"]), (200, True, 25))
        code, m = self.get("/infer/market.json")
        self.assertEqual((m["spot_sats"], m["idle_floor_sats"], m["busy_slots"], m["queue_depth"], m["total_slots"], m["active_asks"]),
                         (25, 25, 0, 0, 4, 1))
        self.assertEqual(m["split"], {"worker_pct": 75, "verifier_pct": 15, "pol_pct": 6, "miner_pct": 4})
        self.assertEqual(m["chain_height"], 0)

        # submit at 25 sats
        prompt = "What is 2+2?"
        code, r = self.post("/infer/submit", {"ticket": ticket("job-idle-1", prompt, 25), "prompt": prompt})
        self.assertEqual((code, r["ok"], r["job_id"], r["spot_sats"]), (201, True, "job-idle-1", 25))
        self.assertIn(r["assigned_verifier"], (VPUB,))
        code, mp = self.get("/infer/mempool")
        self.assertEqual((code, mp["count"]), (200, 1))
        j = mp["jobs"][0]
        self.assertEqual((j["job_id"], j["kind"], j["prompt"], j["ticket"]["op"]), ("job-idle-1", "p4i_job", prompt, "p4i_ticket"))
        self.assertEqual(self.get("/infer/job/job-idle-1")[1]["state"], "open")

        # settle at 25 sats: exact conservation
        code, r = self.post("/infer/settle", attest("job-idle-1", "4"))
        self.assertEqual((code, r["ok"], r["state"], r["bit_exact"]), (200, True, "settled", True))
        s = r["settlement"]
        self.assertEqual(s["worker_sats"] + s["verifier_sats"] + s["pol_crank_sats"] + s["miner_crank_sats"], 25)
        self.assertEqual(self.get("/infer/mempool")[1]["count"], 0)
        self.assertEqual(self.post("/infer/settle", attest("job-idle-1", "4"))[0], 409)

        # busy market (2/4 slots, ask 100) clears at 100: the exact 75/15/6/4
        self.assertEqual(self.post("/infer/ask", ask(100, 2, 2))[0], 200)
        m = self.get("/infer/market.json")[1]
        self.assertEqual((m["spot_sats"], m["busy_slots"], m["total_slots"]), (100, 2, 4))
        prompt2 = "Name a prime."
        # the buyer's tab carries over: settled 25 so far, so this ticket signs spent = 25 + 100 and a higher nonce
        self.assertEqual(self.post("/infer/submit", {"ticket": ticket("job-100", prompt2, 125, nonce=2), "prompt": prompt2})[1]["spot_sats"], 100)
        self.assertEqual(self.post("/infer/settle", attest("job-100", "7", mode="prefill_1pass"))[0], 200)
        job = self.get("/infer/job/job-100")[1]
        self.assertEqual((job["state"], job["bit_exact"], job["verify_mode"], job["answer"]), ("settled", True, "prefill_1pass", "7"))
        self.assertEqual(job["output_sha256"], p4i.sha256_hex("7"))
        self.assertEqual(job["latency_ms"], 1234)
        self.assertEqual({k: job["settlement"][k] for k in ("worker_sats", "verifier_sats", "pol_crank_sats", "miner_crank_sats")},
                         {"worker_sats": 75, "verifier_sats": 15, "pol_crank_sats": 6, "miner_crank_sats": 4})
        for who, pub, op in (("worker", WPUB, "reveal"), ("verifier", VPUB, "reexec")):
            att = job[who]["attestation"]
            self.assertEqual((job[who]["pubkey"], att["op"]), (pub, op))
            self.assertTrue(p4i.schnorr_verify(bytes.fromhex(pub), bytes.fromhex(att["sig"]), web_index.attestation_digest(op, att)))

        # status.json carries the live market
        st = self.get("/infer/status.json")[1]
        self.assertEqual((st["spot_sats"], st["market"]["spot_sats"]), (100, 100))

        # state survives a restart (new store over the same directory)
        web_index._STORES.clear()
        self.assertEqual(self.get("/infer/job/job-100")[1]["state"], "settled")
        self.assertEqual(self.get("/infer/job/job-100")[1]["answer"], "7")

    def test_slash_refunds_buyer_in_full(self) -> None:
        self.post("/infer/ask", ask(25, 0, 4))
        self.post("/infer/submit", {"ticket": ticket("job-bad", "q", 25), "prompt": "q"})
        code, r = self.post("/infer/settle", attest("job-bad", "wrong", verifier_answer="right"))
        self.assertEqual((code, r["state"], r["bit_exact"]), (200, "slashed", False))
        self.assertEqual((r["settlement"]["buyer_refund_sats"], r["settlement"]["protocol_fee_sats"], r["settlement"]["worker_sats"]), (25, 0, 0))
        job = self.get("/infer/job/job-bad")[1]
        self.assertEqual((job["state"], job["answer"], job["slash_proof"]["op"]), ("slashed", None, "p4i_slash"))
        self.assertTrue(p4i.verify_slash_proof(job["slash_proof"])[0])
        self.assertTrue(job["slash_proof"]["burn_worker_bond"])

    def test_rejects(self) -> None:
        self.assertEqual(self.post("/infer/ask", {**ask(25, 0, 4), "sig": None})[1]["error"], "unsigned_ask")
        bad = ask(25, 0, 4)
        bad["ask_sats"] = 1
        self.assertEqual(self.post("/infer/ask", bad)[1]["error"], "bad_signature")
        self.assertEqual(self.post("/infer/ask", ask(25, 0, 4, ts=int(time.time()) - 600))[1]["error"], "stale_ask")
        self.post("/infer/ask", ask(25, 0, 4))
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
        self.assertIsNone(web_index.dispatch_infer_post("/other", b"{}", None, mempool_dir=self.dir))
        # settle: verifier == worker, bad signature, unknown worker, tampered answer
        good = attest("job-r", "x")
        same = dict(good, reexec=signed("reexec", WORKER, {"job_id": "job-r", "verifier_pubkey": WPUB, "output_sha256": p4i.sha256_hex("x"),
                                                         "bit_exact": True, "verify_mode": "full_reexec", "ts": 1}))
        self.assertEqual(self.post("/infer/settle", same)[1]["error"], "verifier_is_worker")
        forged = json.loads(json.dumps(good))
        forged["reveal"]["answer"] = "y"
        self.assertEqual(self.post("/infer/settle", forged)[1]["error"], "bad_worker_signature")
        forged = json.loads(json.dumps(good))
        forged["reexec"]["sig"] = "0" * 128
        self.assertEqual(self.post("/infer/settle", forged)[1]["error"], "bad_verifier_signature")
        mallory = p4i.pubkey_xonly(MALLORY).hex()
        theft = dict(good, reveal=signed("reveal", MALLORY, {"job_id": "job-r", "worker_pubkey": mallory, "answer": "x",
                                                           "output_sha256": p4i.sha256_hex("x"), "ts": 1}))
        code, r = self.post("/infer/settle", theft)
        self.assertEqual((code, r["error"]), (403, "unknown_worker"))
        self.assertEqual(self.post("/infer/settle", dict(attest("ghost", "x")))[1]["error"], "unknown_job")
        self.assertEqual(self.get("/infer/job/job-r")[1]["state"], "open")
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
        self.assertEqual((code, err["error"], err["spot_sats"], err["required_spent_sats"], err["open_jobs"]),
                         (402, "ticket_below_spot", 50, 50, 1))
        self.assertEqual(self.get("/infer/mempool")[1]["count"], 1)  # rejected ticket was not enqueued

        # Re-signing with auto-headroom (max_sats=250) succeeds cleanly and locks clearing spot=50 (not 250)
        retry = ticket("job-race-ok", "p2", 250, nonce=2, cap=10000, max_sats=250, sec=buyer2)
        code, r2 = self.post("/infer/submit", {"ticket": retry, "prompt": "p2"})
        self.assertEqual((code, r2["spot_sats"]), (201, 50))

        # Settling job 1 charges buyer 1 only 25 sats (not 250), so tab grows from 0 -> 25
        self.assertEqual(self.post("/infer/settle", attest("job-headroom-1", "yo"))[0], 200)
        self.assertEqual(self.post("/infer/settle", attest("job-race-ok", "ok"))[0], 200)
        self.assertEqual(self.get("/infer/market.json")[1]["spot_sats"], 25)

        # Buyer 1's next headroom ticket starts from settled tab=25 (spent=275, max_sats=250) and succeeds at 25
        t3 = ticket("job-headroom-2", "next", 275, nonce=2, cap=10000, max_sats=250)
        code, r3 = self.post("/infer/submit", {"ticket": t3, "prompt": "next"})
        self.assertEqual((code, r3["spot_sats"]), (201, 25))

        # Stale buyer tab error exposes verified buyer's exact tab + live spot for silent client recovery
        drift = ticket("job-drift", "drift", 20, nonce=3, cap=10000, max_sats=250)
        code, derr = self.post("/infer/submit", {"ticket": drift, "prompt": "drift"})
        self.assertEqual((code, derr["error"], derr["buyer_spent_sats"], derr["buyer_nonce"], derr["spot_sats"]),
                         (400, "spent_below_prev_plus_cost", 25, 2, 50))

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
            self.assertEqual(web_index.dispatch_infer_post("/infer/ask", b"{}", None, mempool_dir=self.dir)[0], 503)
            self.assertEqual(self.get("/infer/status.json")[1]["spot_sats"], None)
        finally:
            web_index._p4i = saved


class Http(unittest.TestCase):
    """The same flow through `web.Handler`: routing, 32 KB cap, CORS and OPTIONS preflight."""

    @classmethod
    def setUpClass(cls) -> None:
        try:
            import web  # noqa: PLC0415
        except ImportError as exc:  # tools/net.py needs fcntl (POSIX): run this class under WSL/Linux
            raise unittest.SkipTest(f"web.py not importable here: {exc}") from None

        cls.td = tempfile.TemporaryDirectory()
        cls.saved_run = web.net.RUN
        web.net.RUN = Path(cls.td.name)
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
        web_index._STORES.clear()
        cls.td.cleanup()

    def call(self, method: str, path: str, obj=None, raw: bytes | None = None):
        data = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
        req = urllib.request.Request(self.base + path, data=data, method=method, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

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
        self.assertEqual((code, json.loads(b)["spot_sats"]), (201, 25))
        self.assertEqual(json.loads(self.call("GET", "/infer/mempool")[2])["count"], 1)
        code, _, b = self.call("POST", "/infer/settle", attest("job-http", "hello"))
        self.assertEqual((code, json.loads(b)["bit_exact"]), (200, True))
        job = json.loads(self.call("GET", "/infer/job/job-http")[2])
        self.assertEqual((job["state"], job["bit_exact"], job["answer"]), ("settled", True, "hello"))
        self.assertEqual(json.loads(self.call("GET", "/infer/status.json")[2])["market"]["spot_sats"], 25)

        # size cap is enforced before the body is read
        self.assertEqual(self.call("POST", "/infer/submit", raw=b"x" * (32 * 1024 + 1))[0], 413)
        self.assertEqual(self.call("POST", "/infer/submit", raw=b"")[0], 400)
        # existing routes untouched & now expose live native mempool jobs + active p4i_ask providers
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
        self.assertEqual(self.call("GET", "/robots.txt")[0], 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
