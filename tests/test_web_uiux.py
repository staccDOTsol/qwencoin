"""Comprehensive UI/UX, CSP, BIP-340 JS parity, honesty badge, and relay timestamp tests for tools/web.py.

Stdlib-only (plus optional Node.js checks) so this suite runs cleanly on both Python 3.12 and 3.14.
"""
import ast
import base64
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "sdk"))
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT))

import web  # noqa: E402
from qwfork import crypto, links  # noqa: E402


def _make_signed_post(
    seckey: bytes,
    seq: int,
    text: str,
    number: int,
    height: int = 100,
    re_id: str | None = None,
    att: list[str] | None = None,
    name: str | None = "Alice",
) -> dict:
    pub_hex = crypto.xonly_pubkey(seckey).hex()
    att_ids = list(att or [])
    msg = crypto.post_bytes(pub_hex, seq, text, re=re_id, att=att_ids)
    sig_hex = crypto.bip340_sign(seckey, msg).hex()
    st_hex = crypto.post_statement(pub_hex, seq, text, re=re_id, att=att_ids)
    iid = hashlib.sha256(f"ins:{number}:{st_hex}".encode()).hexdigest() + "i0"
    return {
        "number": number,
        "id": iid,
        "height": height,
        "time": "2026-12-06T01:00:00Z",
        "author": pub_hex,
        "name": name,
        "seq": seq,
        "same_seq": [],
        "copies": [],
        "text": text,
        "sig": sig_hex,
        "statement": st_hex,
        "re": re_id,
        "root": re_id or iid,
        "att": [{"id": a, "type": "image/svg+xml", "bytes": 128, "number": 900 + idx, "text": None} for idx, a in enumerate(att_ids)],
        "to": [],
        "answers": 0,
        "tips": {"sats": 0, "count": 0, "from": []},
    }


def _build_fixture_graph():
    sk_a = hashlib.sha256(b"uiux-test-alice").digest()
    sk_b = hashlib.sha256(b"uiux-test-bob").digest()
    pub_a = crypto.xonly_pubkey(sk_a).hex()
    pub_b = crypto.xonly_pubkey(sk_b).hex()

    att_id = "ab" * 32 + "i0"
    p1 = _make_signed_post(sk_a, 1, "First signed post on Qwencoin.\nCheck `BIP-340` verification.", number=10, height=500, name="Alice")
    p2 = _make_signed_post(sk_b, 1, "Reply with attachment and challenge evidence.", number=11, height=501, re_id=p1["id"], att=[att_id], name="Bob")
    p1["answers"] = 1
    p2["root"] = p1["id"]

    posts = [p1, p2]
    by_id, by_num = web.lookups(posts)
    snap = {
        "posts": posts,
        "post": by_id,
        "numbered": by_num,
        "threads": [{"root": p1["id"], "posts": [p1["id"], p2["id"]], "first": 10, "last": 11, "by": sorted({pub_a, pub_b})}],
        "identities": {
            pub_a: {
                "key": pub_a, "name": "Alice", "standing": "staked",
                "at_stake_sats": 250_000_000, "own_bond_sats": 150_000_000, "vouched_on_it_sats": 100_000_000,
                "locked_on_others_sats": 50_000_000, "lost_to_slashes_sats": 0,
                "tips_received_sats": 10_000_000, "tips_given_sats": 5_000_000,
                "posts": 1, "heads": 4, "hashes_attested": 12, "false_hashes": 0,
                "attestations_checked": 12, "attestations_valid": 12, "attestations_false": 0,
                "vouched_by": [{"from": pub_b, "name": "Bob", "sats": 100_000_000}],
                "vouches_for": [{"to": pub_b, "name": "Bob", "sats": 50_000_000}],
            },
            pub_b: {
                "key": pub_b, "name": "Bob", "standing": "staked",
                "at_stake_sats": 150_000_000, "own_bond_sats": 100_000_000, "vouched_on_it_sats": 50_000_000,
                "locked_on_others_sats": 100_000_000, "lost_to_slashes_sats": 0,
                "tips_received_sats": 5_000_000, "tips_given_sats": 10_000_000,
                "posts": 1, "heads": 2, "hashes_attested": 6, "false_hashes": 0,
                "attestations_checked": 6, "attestations_valid": 6, "attestations_false": 0,
                "vouched_by": [{"from": pub_a, "name": "Alice", "sats": 50_000_000}],
                "vouches_for": [{"to": pub_a, "name": "Alice", "sats": 100_000_000}],
            },
        },
        "stakes": [
            {"id": "11" * 32 + "i0", "number": 1, "kind": "bond", "identity": pub_a, "name": "Alice", "from": None, "from_name": None,
             "sats": 150_000_000, "status": "active", "height": 490, "time": "2026-12-05T12:00:00Z", "leaves_after_blocks": 144, "burned_in": None},
            {"id": "22" * 32 + "i0", "number": 2, "kind": "vouch", "identity": pub_a, "name": "Alice", "from": pub_b, "from_name": "Bob",
             "sats": 100_000_000, "status": "active", "height": 495, "time": "2026-12-05T13:00:00Z", "leaves_after_blocks": 144, "burned_in": None},
        ],
        "tips": [],
        "proofs": [],
        "relations": {
            p1["id"]: {
                "author_corrections": [],
                "challenges": [{"number": 11, "author": pub_b, "name": "Bob", "snippet": "Counter-evidence"}],
                "evidence": [{"number": 11, "author": pub_b, "name": "Bob", "snippet": "Merkle proof attached"}],
            }
        },
        "status": {
            "height": 501, "tip": "cc" * 32, "genesis": web.GENESIS, "updated": "2026-12-06T01:05:00Z",
            "inscriptions": 11, "posts": 2, "conversations": 1, "answers": 1, "identities": 2,
            "at_stake_sats": 400_000_000, "live_vouch_sats": 150_000_000,
            "burned_stakes": 0, "burned_sats": 0, "tips": 0, "tipped_sats": 0,
            "hashes_attested": 18, "false_hashes": 0, "attestations_checked": 18, "attestations_valid": 18, "attestations_false": 0,
            "heads": 6, "proofs": 0,
        },
    }

    class FixtureGraph:
        old = False
        progress = "ok"
        error = None
        chain = {"height": 501, "headers": 501, "best_known": 501, "peers": 4, "indexed": 501, "catching_up": False}
        relay_snap = snap

    g = FixtureGraph()
    g.snap = snap
    return g, sk_a, sk_b, p1, p2


class TestWebCspAndSecurity(unittest.TestCase):
    def setUp(self):
        self.g, self.sk_a, self.sk_b, self.p1, self.p2 = _build_fixture_graph()
        self._prev_note = web.NOTE[0]
        web.NOTE[0] = self.g

    def tearDown(self):
        web.NOTE[0] = self._prev_note

    def test_csp_sha256_and_zero_external_cdn(self):
        web._policy.clear()
        pol = web.policy()
        expected_hash = base64.b64encode(hashlib.sha256(web.LIVE_JS.encode()).digest()).decode()
        self.assertIn(f"'sha256-{expected_hash}'", pol)
        self.assertIn("default-src 'none'", pol)
        self.assertIn("base-uri 'none'", pol)
        for cdn in ("fonts.googleapis", "cdn.jsdelivr", "unpkg.com", "cdnjs.cloudflare"):
            self.assertNotIn(cdn, web.CSS)
            self.assertNotIn(cdn, web.LIVE_JS)
            self.assertNotIn(cdn, pol)

    def test_deeplinks_ast_literal_parity(self):
        tree = ast.parse((ROOT / "tools" / "web.py").read_text())
        site = next(n.value for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, "id", "") == "DEEPLINKS" for t in n.targets))
        self.assertEqual(sorted(ast.literal_eval(k) for k in site.keys), sorted(links.KINDS))

    def test_zero_inline_event_handlers_across_all_doors(self):
        with patch.dict(os.environ, {"FUN_SERVE": "1", "FUN": "1"}):
            pages = {
                "/": web.home(self.g, None).decode(),
                "/graph": web.graph_page(self.g, {}).decode(),
                "/post/10": web.post_page(self.g, self.p1).decode(),
                "/post/11": web.post_page(self.g, self.p2).decode(),
                "/graph/id/alice": web.identity_page(self.g, self.p1["author"]).decode(),
                "/graph/exchange": web.trade_page(self.g, "XAU-BTC").decode(),
                "/graph/markets": web.markets_page(self.g).decode(),
                "/fun/": web.fun_exchange_page(self.g, "", open_launch=False).decode(),
                "/fun/launch": web.fun_exchange_page(self.g, "", open_launch=True).decode(),
                "/fun/c/XAU": web.fun_exchange_page(self.g, "XAU").decode(),
            }
        inline_re = re.compile(r"<[^>]+\bon[a-z]+\s*=", re.I)
        for route, doc in pages.items():
            # Strip the single CSP-hashed <script>LIVE_JS</script> block before scanning HTML tags
            no_script = doc.replace(web.LIVE, "")
            with self.subTest(route=route):
                self.assertIsNone(inline_re.search(no_script), f"Inline event handler found in {route}")
                self.assertNotIn("fonts.googleapis", no_script)
                self.assertNotIn("cdn.jsdelivr", no_script)
                self.assertNotIn("x-hero-psa", no_script)
                self.assertNotIn("Market Ape", doc)

    def test_xss_escaping_in_post_identity_and_ticker(self):
        evil_text = '<script>alert("xss")</script> " onmouseover="alert(1)'
        evil_name = '<img src=x onerror=alert(1)>'
        p_xss = _make_signed_post(self.sk_a, 99, evil_text, number=99, height=555, name=evil_name)
        snap = self.g.snap
        snap["posts"].append(p_xss)
        snap["post"][p_xss["id"]] = p_xss
        snap["numbered"][99] = p_xss
        snap["identities"][p_xss["author"]]["name"] = evil_name

        post_doc = web.post_page(self.g, p_xss).decode().replace(web.LIVE, "")
        self.assertNotIn('<script>alert("xss")</script>', post_doc)
        self.assertNotIn("<img src=x onerror=alert(1)>", post_doc)
        self.assertIn("&lt;script&gt;alert", post_doc)

        id_doc = web.identity_page(self.g, p_xss["author"]).decode().replace(web.LIVE, "")
        self.assertNotIn("<img src=x onerror=alert(1)>", id_doc)

        with patch.dict(os.environ, {"FUN_SERVE": "1", "FUN": "1"}):
            fun_doc = web.fun_exchange_page(self.g, '<script>X</script>').decode().replace(web.LIVE, "")
        self.assertNotIn("<script>X</script>", fun_doc)


class TestWebDesignSystemAndThreeDoors(unittest.TestCase):
    def setUp(self):
        self.g, self.sk_a, self.sk_b, self.p1, self.p2 = _build_fixture_graph()
        self._prev_note = web.NOTE[0]
        web.NOTE[0] = self.g

    def tearDown(self):
        web.NOTE[0] = self._prev_note

    def test_obsidian_paper_tokens_and_theme_support(self):
        self.assertIn("--bg:#0b0c0e", web.CSS)
        self.assertIn("--bg:#fafafa", web.CSS)
        self.assertIn("prefers-color-scheme:light", web.CSS)
        self.assertIn('html[data-theme="light"]', web.CSS)
        for var in ("--bg", "--fg", "--dim", "--line", "--card", "--acc", "--ok", "--warn", "--bad"):
            self.assertIn(var, web.CSS)
        doc = web.home(self.g, None).decode()
        self.assertIn("data-theme-toggle", doc)
        self.assertNotIn("x-hero-psa", doc)
        self.assertIn(web.PROJECT_LINKS, doc)
        self.assertIn(web.CREDITS, doc)

    def test_check_fun_invariants_fun_serve_1_and_0(self):
        with patch.dict(os.environ, {"FUN_SERVE": "1", "FUN": "1"}):
            pg = web.page("t", "<p>body</p>").decode()
            self.assertIn("<a href='/fun/'>fun: the coins these nodes mine</a>", pg)
            self.assertIn("Memes quoted in BTC. Mined, not minted.", web.FUN_FRONT)
            self.assertIn("The memes pay for the nodes.", web.FUN_FRONT)
            self.assertIn("href='/fun/'", web.FUN_FRONT)
            front = web.home(self.g, None).decode()
            self.assertIn(web.FUN_FRONT, front)
            self.assertLess(front.index(web.FUN_FRONT), front.index("<div class=nums>"))

        with patch.dict(os.environ, {"FUN_SERVE": "0"}):
            pg0 = web.page("t", "<p>body</p>").decode()
            front0 = web.home(self.g, None).decode()
            self.assertNotIn("/fun/", pg0)
            self.assertNotIn("/fun/", front0)

        # Also verify with minimal check_fun-style G and NOTE[0] = None
        web.NOTE[0] = None

        class MinimalG:
            old, progress, error, chain = False, "", None, {}
            snap = {"status": {k: 0 for k in ("height", "identities", "conversations", "answers", "at_stake_sats", "live_vouch_sats", "tipped_sats", "tips",
                                              "hashes_attested", "false_hashes", "burned_stakes", "burned_sats")} | {"tip": "00" * 32, "updated": "now"}}

        with patch.dict(os.environ, {"FUN_SERVE": "1", "FUN": "1"}):
            m_front = web.home(MinimalG, None).decode()
            self.assertIn(web.FUN_FRONT, m_front)
            self.assertLess(m_front.index(web.FUN_FRONT), m_front.index("<div class=nums>"))
        with patch.dict(os.environ, {"FUN_SERVE": "0"}):
            self.assertNotIn("/fun/", web.page("t", "<p>body</p>").decode())
            self.assertNotIn("/fun/", web.home(MinimalG, None).decode())

    def test_door1_read_verify_post_and_identity_separation(self):
        home_doc = web.home(self.g, None).decode()
        self.assertIn("class=x-doors", home_doc)
        self.assertIn("Read &amp; Verify", home_doc)
        self.assertIn("Gold &amp; Assets in BTC", home_doc)
        self.assertIn("Launch a Fork", home_doc)
        self.assertIn("<details class=x-drawer>", home_doc)
        self.assertNotIn("<span class=x-badge style='background:var(--ok)'>LIVE</span>", home_doc)

        post_doc = web.post_page(self.g, self.p2).decode()
        self.assertIn("data-verify-b64=", post_doc)
        self.assertIn("data-verify-focal='1'", post_doc)
        self.assertIn("<details class=x-drawer>", post_doc)
        self.assertIn(self.p2["statement"], post_doc)
        self.assertIn(self.p2["sig"], post_doc)
        self.assertIn(f"/chain/header/{self.p2['height']}", post_doc)
        self.assertIn("qwg/post2", post_doc)

        # Claim relations kept strictly separate (challenge & evidence both shown, never netted)
        p1_doc = web.post_page(self.g, self.p1).decode()
        self.assertIn("Challenged (1 open)", p1_doc)
        self.assertIn("Evidence attached (1)", p1_doc)

        id_doc = web.identity_page(self.g, self.p1["author"]).decode()
        self.assertIn("class=x-id-pillars", id_doc)
        self.assertIn("data-pillar=posts", id_doc)
        self.assertIn("data-pillar=bonds", id_doc)
        self.assertIn("data-pillar=vouches", id_doc)
        self.assertIn("never collapsed into a single score", id_doc)
        self.assertIn("<details class=x-drawer>", id_doc)
        self.assertIn(self.p1["author"], id_doc)

    def test_door2_gold_btc_posture_bar_and_honest_badges(self):
        ex_doc = web.trade_page(self.g, "XAU-BTC").decode()
        self.assertIn("class=x-asset-strip", ex_doc)
        self.assertIn("data-pick-sym='XAU-BTC'", ex_doc)
        self.assertIn("data-pick-sym='XAU-USD-PERP'", ex_doc)
        self.assertIn("class=x-posture-bar", ex_doc)
        self.assertIn("1. Price (BTC-First + USD Ref)", ex_doc)
        self.assertIn("2. Route (Execution &amp; Settlement)", ex_doc)
        self.assertIn("3. Counterparty &amp; Custody Honesty", ex_doc)
        self.assertIn("Unfunded Book", ex_doc)
        self.assertIn("Unfunded Vault", ex_doc)
        self.assertIn("2-of-2 + CSV", ex_doc)
        self.assertIn("<details class=x-drawer", ex_doc)
        # Preserve critical LIVE_JS DOM IDs
        for dom_id in ("x-trade-app", "x-tr-sym", "x-tr-form", "x-ob-asks", "x-ob-bids", "x-tv-chart", "x-pyth-verify-form", "x-tr-modal", "x-tr-bot-cmd"):
            self.assertIn(f"id={dom_id}", ex_doc)
        # Honest badges in LIVE_JS
        for token in ("Unfunded Book", "Unfunded Vault", "Single-Key", "2-of-2 + CSV", "Zero-Operator", "Fixture / Matrix"):
            self.assertIn(token, web.LIVE_JS)

        mk_doc = web.markets_page(self.g).decode()
        self.assertIn("Fixture / Matrix", mk_doc)
        self.assertIn("<details class=x-drawer>", mk_doc)

    def test_door3_launch_fork_guided_composer_and_human_approval_card(self):
        with patch.dict(os.environ, {"FUN_SERVE": "1", "FUN": "1"}):
            launch_doc = web.fun_exchange_page(self.g, "", open_launch=True).decode()
            coin_doc = web.fun_exchange_page(self.g, "XAU").decode()
        self.assertIn("Step 1 of 3", launch_doc)
        self.assertIn("Step 2 of 3", launch_doc)
        self.assertIn("Step 3 of 3", launch_doc)
        self.assertIn("Human-Approval Confirmation Card", launch_doc)
        self.assertIn("mining: OFF (gen=0)", launch_doc)
        self.assertIn("premint: 0", launch_doc)
        self.assertIn("id=x-fl-digest", launch_doc)
        self.assertIn("id=x-fl-approve-chk", launch_doc)
        self.assertIn("id=x-fl-confirm-btn class=x-btn-fun disabled", launch_doc)
        self.assertIn("qwfork plan --name", launch_doc)
        self.assertIn("--creator-address", launch_doc)
        self.assertNotIn("qwfork init", launch_doc)
        self.assertNotIn("qwfork init", web.LIVE_JS)
        # Verify emitted CLI flags are genuinely accepted by `qwfork plan --help`
        cli_help = subprocess.run(
            [sys.executable, "-m", "qwfork", "plan", "--help"],
            env={**os.environ, "PYTHONPATH": str(ROOT / "sdk")},
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(cli_help.returncode, 0, cli_help.stderr)
        for flag in ("--name", "--ticker", "--creator-address", "--purpose"):
            self.assertIn(flag, cli_help.stdout)
        self.assertIn("<details class=x-drawer>", launch_doc)
        self.assertIn("<details class=x-drawer>", coin_doc)
        for dom_id in ("x-fun-app", "x-fun-launch-card", "x-fun-launch-form", "x-fl-name", "x-fl-ticker", "x-fl-addr", "x-fun-launch-res"):
            self.assertIn(f"id={dom_id}", launch_doc)


class TestLiveJsNodeAndBip340Parity(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node runtime required for JS checks")
    def test_live_js_node_syntax_check(self):
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(web.LIVE_JS)
            path = tf.name
        try:
            res = subprocess.run(["node", "--check", path], capture_output=True, text=True, check=False)
            self.assertEqual(res.returncode, 0, res.stderr)
        finally:
            os.unlink(path)

    @unittest.skipUnless(shutil.which("node"), "node runtime required for JS BIP-340 verification")
    def test_verify_post_json_supports_qwg_post_and_qwg_post2_and_rejects_tamper(self):
        sk = hashlib.sha256(b"node-bip340-vector-key").digest()
        pub = crypto.xonly_pubkey(sk).hex()
        re_id = "aa" * 32 + "i0"
        att1 = "bb" * 32 + "i0"
        att2 = "cc" * 32 + "i1"

        # Vector 1: plain qwg/post (with unicode + newlines)
        txt1 = "Hello Qwencoin — line 1\nLine 2 with \"quotes\" & <tags>!"
        sig1 = crypto.bip340_sign(sk, crypto.post_bytes(pub, 1, txt1)).hex()
        st1 = crypto.post_statement(pub, 1, txt1)
        v1 = {"p": "qwg", "op": "post", "id": pub, "seq": 1, "text": txt1, "sig": sig1}

        # Vector 2: qwg/post2 with re only
        txt2 = "Replying to parent post"
        sig2 = crypto.bip340_sign(sk, crypto.post_bytes(pub, 2, txt2, re=re_id)).hex()
        st2 = crypto.post_statement(pub, 2, txt2, re=re_id)
        v2 = {"p": "qwg", "op": "post", "id": pub, "seq": 2, "text": txt2, "re": re_id, "sig": sig2}

        # Vector 3: qwg/post2 with BOTH re and att (list of strings AND list of dicts)
        txt3 = "Post with reply and two attachments"
        sig3 = crypto.bip340_sign(sk, crypto.post_bytes(pub, 3, txt3, re=re_id, att=[att1, att2])).hex()
        st3 = crypto.post_statement(pub, 3, txt3, re=re_id, att=[att1, att2])
        v3 = {"p": "qwg", "op": "post", "id": pub, "seq": 3, "text": txt3, "re": re_id, "att": [att1, att2], "sig": sig3}
        v3_dict_att = {**v3, "att": [{"id": att1, "type": "image/png"}, {"id": att2, "type": "text/plain"}]}

        # Base64 hook encoded by tools/web.py _post_verify_b64
        b64_v3 = web._post_verify_b64({"author": pub, "seq": 3, "text": txt3, "re": re_id, "att": v3_dict_att["att"], "sig": sig3})

        # Extract the QWG_E2EE IIFE directly from web.LIVE_JS
        start = web.LIVE_JS.index("var QWG_E2EE=(function(){")
        end = web.LIVE_JS.index("try{if(typeof window!=='undefined')window.QWG_E2EE=QWG_E2EE;}")
        qwg_src = web.LIVE_JS[start:end]

        harness = (
            qwg_src
            + "\nconst vectors = "
            + json.dumps({
                "v1": v1, "st1": st1,
                "v2": v2, "st2": st2,
                "v3": v3, "v3_dict": v3_dict_att, "st3": st3,
                "b64_v3": b64_v3,
            })
            + r""";
const assert = (cond, msg) => { if (!cond) { console.error("FAIL:", msg); process.exit(1); } };

// 1. Plain qwg/post
const r1 = QWG_E2EE.verifyPostDetailed(vectors.v1);
assert(r1.ok === true && r1.tag === 'qwg/post' && r1.statement === vectors.st1, 'v1 qwg/post valid');
assert(QWG_E2EE.verifyPostJson(vectors.v1) === true, 'v1 bool valid');
assert(QWG_E2EE.verifyPostJson({...vectors.v1, text: vectors.v1.text + ' '}) === false, 'v1 tampered text rejected');
const badSig1 = (vectors.v1.sig[0] === 'a' ? 'b' : 'a') + vectors.v1.sig.slice(1);
assert(QWG_E2EE.verifyPostJson({...vectors.v1, sig: badSig1}) === false, 'v1 tampered sig rejected');

// 2. qwg/post2 (re only)
const r2 = QWG_E2EE.verifyPostDetailed(vectors.v2);
assert(r2.ok === true && r2.tag === 'qwg/post2' && r2.statement === vectors.st2, 'v2 qwg/post2 valid');
assert(QWG_E2EE.verifyPostJson({...vectors.v2, re: 'dd'.repeat(32) + 'i0'}) === false, 'v2 tampered re rejected');

// 3. qwg/post2 (re + att strings and att dicts + base64 hook)
const r3 = QWG_E2EE.verifyPostDetailed(vectors.v3);
assert(r3.ok === true && r3.tag === 'qwg/post2' && r3.statement === vectors.st3, 'v3 qwg/post2 valid');
const r3d = QWG_E2EE.verifyPostDetailed(vectors.v3_dict);
assert(r3d.ok === true && r3d.tag === 'qwg/post2' && r3d.statement === vectors.st3, 'v3 dict att valid');
assert(QWG_E2EE.verifyPostJson({...vectors.v3, att: [vectors.v3.att[0]]}) === false, 'v3 tampered att rejected');

const decoded = JSON.parse(QWG_E2EE.b64DecodeUtf8(vectors.b64_v3));
const rB64 = QWG_E2EE.verifyPostDetailed(decoded);
assert(rB64.ok === true && rB64.tag === 'qwg/post2' && rB64.statement === vectors.st3, 'b64 hook roundtrip valid');

console.log(JSON.stringify({ok: true, tags: [r1.tag, r2.tag, r3.tag], b64_ok: rB64.ok}));
"""
        )
        res = subprocess.run(["node", "-e", harness], capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        out = json.loads(res.stdout.strip())
        self.assertTrue(out["ok"])
        self.assertEqual(out["tags"], ["qwg/post", "qwg/post2", "qwg/post2"])


class TestRelayQueueTimestampSplit(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name) / "run"
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self._orig_run = web.net.RUN
        web.net.RUN = self.run_dir

    def tearDown(self):
        web.net.RUN = self._orig_run
        self.tmp.cleanup()

    def test_queued_at_is_immutable_across_retries_and_status_transitions(self):
        st = "ab" * 32
        t0 = 1_700_000_000.0
        wait = 3600

        # 1. Enqueue at t0
        r0 = web.relay_apply_timestamps({"statement": st, "status": "queued", "at": t0, "tries": 0}, wait_sec=wait, now=t0)
        self.assertEqual(r0["queued_at"], t0)
        self.assertEqual(r0["status_at"], t0)
        self.assertEqual(r0["expires_at"], t0 + wait)
        self.assertEqual(r0["at"], t0)

        # 2. Retry increment (tries: 0 -> 1) at t1: queued_at MUST NOT change, status_at advances!
        t1 = t0 + 120.0
        r1 = web.relay_apply_timestamps({"statement": st, "status": "queued", "at": t0, "tries": 1}, wait_sec=wait, now=t1)
        self.assertEqual(r1["queued_at"], t0)
        self.assertEqual(r1["status_at"], t1)
        self.assertEqual(r1["expires_at"], t0 + wait)
        self.assertEqual(r1["at"], t0)

        # 3. Terminal status transition (queued -> inscribed) where legacy relay._note() overwrote `at` to t2
        t2 = t0 + 500.0
        r2 = web.relay_apply_timestamps({"statement": st, "status": "inscribed", "id": "cd" * 32 + "i0", "at": t2}, wait_sec=wait, now=t2)
        self.assertEqual(r2["queued_at"], t0, "queued_at must NEVER be overwritten on status transition")
        self.assertEqual(r2["status_at"], t2)
        self.assertEqual(r2["expires_at"], t0 + wait)
        self.assertEqual(r2["at"], t2, "backward-compatible alias `at` preserved")

        # 4. Subsequent transition (e.g. re-queued or expired) at t3 STILL never overwrites queued_at
        t3 = t0 + 900.0
        r3 = web.relay_apply_timestamps({"statement": st, "status": "expired", "at": t3}, wait_sec=wait, now=t3)
        self.assertEqual(r3["queued_at"], t0)
        self.assertEqual(r3["status_at"], t3)
        self.assertEqual(r3["expires_at"], t0 + wait)

    def test_handler_relay_endpoints_expose_split_timestamps_and_preserve_at_alias(self):
        st = "ef" * 32
        t0 = 1_750_000_000.0
        t2 = t0 + 600.0
        wait = 7200
        q_dir = self.run_dir / "relay" / "queue"
        q_dir.mkdir(parents=True, exist_ok=True)
        (q_dir / f"{st}.json").write_text(json.dumps({"statement": st, "post": {"id": "11" * 32, "seq": 1}, "bits": 14, "at": t0, "tries": 0}))

        state = {"status": "queued", "at": t0, "tries": 0}
        fake_relay = types.ModuleType("graph.relay")
        fake_relay.policy = lambda: {"on": True, "wait": wait}
        fake_relay.folder = lambda what: self.run_dir / "relay" / what
        fake_relay.SnapView = lambda snap, known=None: (snap, known)
        fake_relay.submit = lambda body, view, src="": (202, {"ok": True, "status": "queued", "statement": st, "ahead": 0, "bits": 14, "see": f"/graph/relay/{st}.json"})
        fake_relay.queue_json = lambda view=None: {"waiting": [{"statement": st, "post": {"id": "11" * 32, "seq": 1}, "bits": 14, "at": t0}]} if state["status"] == "queued" else {"waiting": []}
        fake_relay.noted = lambda s, view=None: ({"statement": st, "status": state["status"], "author": "11" * 32, "seq": 1, "bits": 14, "at": state["at"]} if s == st else None)
        fake_relay.describe = lambda view=None: {"relays": True, "waiting": 1 if state["status"] == "queued" else 0, "given_up_after_seconds": wait}

        fake_graph_pkg = types.ModuleType("graph")
        fake_graph_pkg.relay = fake_relay

        def make_handler(path, method="GET", body=b""):
            h = object.__new__(web.Handler)
            h.path = path
            h.command = method
            h.headers = {"Content-Length": str(len(body))} if body else {}
            h.rfile = io.BytesIO(body)
            h.graph = Mock(relay_snap={"status": {"height": 100}}, snap={"status": {"height": 100}}, chain={}, old=False, progress="ok", error=None)
            h.status_dir = None
            h.host = lambda: "http://127.0.0.1:8080"
            h.source = lambda: "127.0.0.1"
            h.send = Mock()
            return h

        with patch.dict(sys.modules, {"graph": fake_graph_pkg, "graph.relay": fake_relay}):
            # POST /graph/relay (enqueue)
            hp = make_handler("/graph/relay", "POST", b'{"post":{}}')
            hp.relay()
            code, raw, *_ = hp.send.call_args.args
            self.assertEqual(code, 202)
            post_res = json.loads(raw)
            self.assertEqual(post_res["queued_at"], t0)
            self.assertEqual(post_res["status_at"], t0)
            self.assertEqual(post_res["expires_at"], t0 + wait)
            self.assertEqual(post_res["at"], t0)

            # GET /graph/relay/queue.json
            hq = make_handler("/graph/relay/queue.json")
            hq.do_GET()
            code, raw, *_ = hq.send.call_args.args
            self.assertEqual(code, 200)
            q_item = json.loads(raw)["waiting"][0]
            self.assertEqual(q_item["queued_at"], t0)
            self.assertEqual(q_item["status_at"], t0)
            self.assertEqual(q_item["expires_at"], t0 + wait)
            self.assertEqual(q_item["at"], t0)

            # GET /graph/relay.json
            hd = make_handler("/graph/relay.json")
            hd.do_GET()
            code, raw, *_ = hd.send.call_args.args
            self.assertEqual(code, 200)
            desc = json.loads(raw)
            self.assertEqual(desc["waiting"], 1)
            self.assertEqual(desc["oldest_queued_at"], t0)
            self.assertEqual(desc["next_expires_at"], t0 + wait)
            self.assertIn("queued_at", desc["timestamp_fields"])
            self.assertIn("status_at", desc["timestamp_fields"])
            self.assertIn("expires_at", desc["timestamp_fields"])

            # Transition status to inscribed (legacy `at` overwritten to t2)
            state["status"] = "inscribed"
            state["at"] = t2
            hn = make_handler(f"/graph/relay/{st}.json")
            hn.do_GET()
            code, raw, *_ = hn.send.call_args.args
            self.assertEqual(code, 200)
            note = json.loads(raw)
            self.assertEqual(note["status"], "inscribed")
            self.assertEqual(note["queued_at"], t0)
            self.assertEqual(note["status_at"], t2)
            self.assertEqual(note["expires_at"], t0 + wait)
            self.assertEqual(note["at"], t2)


if __name__ == "__main__":
    unittest.main()
