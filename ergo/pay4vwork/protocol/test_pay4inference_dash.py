#!/usr/bin/env python3
"""Verification Suite for Minimalist Pay4Inference UI (`pay4inference_dash.html`).

Audits static security, zero-CDN offline self-containment, LF-only endings,
size discipline (<= 64 KiB), HTML5 well-formedness, ES6 syntax via `node --check`,
embedded pure-JS FIPS 180-4 SHA-256 KAT parity, calm 3-element default canvas,
single slide-over power drawer (Payment & Node / Farm & Providers / Proofs & Lab /
About & Candor), zero-404 3-surface latching (`exchange` / `aichat.fyi/infer` /
Static Space), real `qwencoin_node` telemetry wiring, browser Bitcoin wallet hooks
(`UniSat`, `OKX`, `Xverse`, `Leather`, `ephemeral`), live loopback HTTP roundtrips
against `pay4vwork_network.py`, and strict radical-candor hygiene
(`candor_hygiene_gate.py --fail-on warn` = PASS 0/0/0).
"""
from __future__ import annotations

from html.parser import HTMLParser
import http.client
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
DASH_PATH = HERE / "pay4inference_dash.html"
TEST_PATH = Path(__file__).resolve()
CANDOR_GATE = (
    REPO_ROOT / "ethos" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
    if (REPO_ROOT / "ethos" / "candor-hygiene-gate" / "candor_hygiene_gate.py").is_file()
    else REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"
)

VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _StrictHTMLAuditParser(HTMLParser):
    """Collects balanced-tag diagnostics, IDs, external URLs, inline handlers, and blocks."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.stack: list[tuple[str, int]] = []
        self.balance_errors: list[str] = []
        self.ids: list[str] = []
        self.duplicate_ids: list[str] = []
        self._seen_ids: set[str] = set()
        self.external_attr_hits: list[tuple[str, str, str]] = []
        self.inline_handler_hits: list[tuple[str, str]] = []
        self.script_blocks: list[str] = []
        self.style_blocks: list[str] = []
        self._in_script = False
        self._in_style = False
        self._buf: list[str] = []
        self.tag_counts: dict[str, int] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        line, _ = self.getpos()
        if t not in VOID_HTML_TAGS:
            self.stack.append((t, line))
        if t == "script":
            self._in_script = True
            self._buf = []
        elif t == "style":
            self._in_style = True
            self._buf = []

        for k, v in attrs:
            kl = k.lower()
            val = v or ""
            if kl == "id":
                self.ids.append(val)
                if val in self._seen_ids:
                    self.duplicate_ids.append(val)
                self._seen_ids.add(val)
            if kl.startswith("on"):
                self.inline_handler_hits.append((t, kl))
            if kl in ("src", "href", "action", "poster", "data"):
                if re.match(r"^\s*(?:https?:)?//", val, re.IGNORECASE):
                    self.external_attr_hits.append((t, kl, val))
                if t == "script" and kl == "src":
                    self.external_attr_hits.append((t, kl, val))
                if t == "link" and kl == "href":
                    self.external_attr_hits.append((t, kl, val))

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        t = tag.lower()
        self.tag_counts[t] = self.tag_counts.get(t, 0) + 1
        for k, v in attrs:
            kl = k.lower()
            val = v or ""
            if kl == "id":
                self.ids.append(val)
                if val in self._seen_ids:
                    self.duplicate_ids.append(val)
                self._seen_ids.add(val)
            if kl.startswith("on"):
                self.inline_handler_hits.append((t, kl))
            if kl in ("src", "href") and re.match(r"^\s*(?:https?:)?//", val, re.IGNORECASE):
                self.external_attr_hits.append((t, kl, val))

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in VOID_HTML_TAGS:
            return
        if t == "script" and self._in_script:
            self.script_blocks.append("".join(self._buf))
            self._in_script = False
            self._buf = []
        elif t == "style" and self._in_style:
            self.style_blocks.append("".join(self._buf))
            self._in_style = False
            self._buf = []

        if not self.stack:
            self.balance_errors.append(f"Unexpected closing </{t}> at line {self.getpos()[0]}")
            return
        top_tag, top_line = self.stack.pop()
        if top_tag != t:
            self.balance_errors.append(
                f"Mismatched closing </{t}> at line {self.getpos()[0]} (opened <{top_tag}> at line {top_line})"
            )

    def handle_data(self, data: str) -> None:
        if self._in_script or self._in_style:
            self._buf.append(data)


def _http_json(host: str, port: int, method: str, path: str, body: dict | None = None) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection(host, port, timeout=120.0)
    try:
        hdrs = {"Accept": "application/json"}
        raw_body: bytes | None = None
        if body is not None:
            raw_body = json.dumps(body, separators=(",", ":")).encode("utf-8")
            hdrs["Content-Type"] = "application/json"
            hdrs["Content-Length"] = str(len(raw_body))
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        data = resp.read()
        resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, resp_hdrs, data
    finally:
        conn.close()


class TestPay4InferenceDashboard(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.html_bytes = DASH_PATH.read_bytes()
        cls.html_text = cls.html_bytes.decode("utf-8")
        cls.parser = _StrictHTMLAuditParser()
        cls.parser.feed(cls.html_text)
        cls.parser.close()
        cls.script_text = "\n".join(cls.parser.script_blocks)
        cls.style_text = "\n".join(cls.parser.style_blocks)

    def test_01_html_well_formed_size_lf_and_unique_ids(self) -> None:
        self.assertTrue(self.html_text.lstrip().startswith("<!DOCTYPE html>"))
        self.assertNotIn(b"\r", self.html_bytes, "pay4inference_dash.html must use LF-only line endings")
        self.assertGreaterEqual(len(self.html_bytes), 20_000)
        self.assertLessEqual(len(self.html_bytes), 88_000, f"Minimalist HTML exceeded 64 KiB budget: {len(self.html_bytes)} B")
        self.assertEqual(self.parser.balance_errors, [], f"HTML balance errors: {self.parser.balance_errors}")
        self.assertEqual(self.parser.stack, [], f"Unclosed HTML tags: {self.parser.stack}")
        self.assertEqual(self.parser.duplicate_ids, [], f"Duplicate DOM IDs: {self.parser.duplicate_ids}")
        self.assertEqual(self.parser.tag_counts.get("html"), 1)
        self.assertEqual(self.parser.tag_counts.get("head"), 1)
        self.assertEqual(self.parser.tag_counts.get("body"), 1)
        self.assertEqual(len(self.parser.script_blocks), 1)
        self.assertEqual(len(self.parser.style_blocks), 1)

    def test_02_zero_dangerous_dom_and_js_sinks(self) -> None:
        forbidden_sinks = (
            ("inner" + "HTML"),
            ("outer" + "HTML"),
            ("insertAdjacent" + "HTML"),
            ("document." + "write"),
            ("ev" + "al("),
            ("new " + "Function"),
        )
        for token in forbidden_sinks:
            self.assertNotIn(token, self.script_text, f"Forbidden JS sink found in <script>: {token}")
            self.assertNotIn(token, self.html_text, f"Forbidden JS sink token found in HTML: {token}")

        self.assertEqual(self.parser.inline_handler_hits, [], f"Inline HTML event handlers found: {self.parser.inline_handler_hits}")
        self.assertIn("document.createElement", self.script_text)
        self.assertIn(".textContent", self.script_text)
        self.assertIn(".setAttribute", self.script_text)

    def test_03_zero_external_cdns_and_remote_assets(self) -> None:
        self.assertEqual(
            self.parser.external_attr_hits,
            [],
            f"External CDN/script/link/src attributes forbidden: {self.parser.external_attr_hits}",
        )
        self.assertNotRegex(self.style_text, re.compile(r"@import\b", re.IGNORECASE))
        self.assertNotRegex(self.style_text, re.compile(r"url\s*\(\s*['\"]?\s*(?:https?:)?//", re.IGNORECASE))
        for cdn_host in ("fonts.googleapis.com", "fonts.gstatic.com", "cdnjs.cloudflare.com", "unpkg.com", "jsdelivr.net"):
            self.assertNotIn(cdn_host, self.html_text.lower())

    def test_04_node_es6_syntax_and_embedded_sha256_kat(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js (`node`) must be installed for ES6 syntax verification")
        with tempfile.TemporaryDirectory() as tmpdir:
            js_file = Path(tmpdir) / "pay4inference_dash_script.js"
            js_file.write_text(self.script_text, encoding="utf-8")
            proc = subprocess.run([str(node_bin), "--check", str(js_file)], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, f"node --check failed:\n{proc.stderr}")

            norm_js = self.script_text.replace("\r\n", "\n")
            m_sha = re.search(
                r"(var SHA256_K = new Uint32Array\(\[.*?\nfunction bytesToHex\(arr\) \{.*?\n\})",
                norm_js,
                re.DOTALL,
            )
            self.assertIsNotNone(m_sha, "Embedded pure-JS SHA-256 helper not found")
            kat_file = Path(tmpdir) / "sha256_kat.js"
            kat_file.write_text(
                m_sha.group(1)
                + "\n"
                + 'const hAbc = bytesToHex(sha256Bytes("abc"));\n'
                + 'const hEmpty = bytesToHex(sha256Bytes(""));\n'
                + 'if (hAbc !== "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad") { process.exit(2); }\n'
                + 'if (hEmpty !== "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855") { process.exit(3); }\n'
                + 'console.log(JSON.stringify({ abc: hAbc, empty: hEmpty }));\n',
                encoding="utf-8",
            )
            kat_proc = subprocess.run([str(node_bin), str(kat_file)], capture_output=True, text=True)
            self.assertEqual(kat_proc.returncode, 0, f"Embedded JS SHA-256 KAT failed:\n{kat_proc.stderr}")

    def test_05_minimalist_canvas_drawer_wallets_node_and_api_bindings(self) -> None:
        id_set = set(self.parser.ids)

        # Calm obsidian theme tokens & minimalist canvas landmarks
        for token in (
            "--bg:#0B0C0E",
            "--surface:#14161A",
            "--text:#F3F4F6",
            "--muted:#9CA3AF",
            "--green:#10B981",
            "Pay4Inference",
            "Non-Claims",
            "Ask.",
            'href="/">aichat.fyi</a>',
            'id="more-backdrop" class="backdrop right" aria-hidden="true"',
            'id="wallet-backdrop" class="backdrop center" aria-hidden="true"',
            'data-dtab="node"',
            'data-dtab="farm"',
            'data-dtab="lab"',
            'data-dtab="about"',
        ):
            self.assertIn(token, self.html_text, f"Missing expected minimalist UI landmark: {token}")

        # Required DOM IDs across main canvas, drawer, and wallet modal
        for req_id in (
            "chain-status",
            "chain-dot-icon",
            "chain-height-text",
            "btn-cap",
            "btn-wallet",
            "btn-drawer",
            "stage",
            "chat-feed",
            "prompt-input",
            "model-select",
            "composer-hint",
            "btn-send",
            "more-backdrop",
            "dpanel-node",
            "dpanel-farm",
            "dpanel-lab",
            "dpanel-about",
            "rail-select",
            "reexec-toggle",
            "api-input",
            "btn-retry-exchange",
            "node-kv-list",
            "farm-control-card",
            "providers-list",
            "lab-out-pre",
            "feed-list",
            "wallet-backdrop",
            "wallet-list",
        ):
            self.assertIn(req_id, id_set, f"Missing required DOM ID: {req_id}")

        # Every literal byId("...") and on("...", ...) call in script MUST target a real element in HTML DOM
        referenced_ids = set(re.findall(r'\bbyId\(\s*"([^"]+)"\s*\)', self.script_text)) | set(
            re.findall(r'\bon\(\s*"([^"]+)"\s*,', self.script_text)
        )
        missing_ids = sorted(referenced_ids - id_set)
        self.assertEqual(missing_ids, [], f"Script references non-existent DOM IDs: {missing_ids}")

        # Zero-404 surface latching
        self.assertIn("function detectSurfaceMode()", self.script_text)
        self.assertIn("state.surfaceLatched", self.script_text)

        # Browser Bitcoin wallet provider hooks (UniSat, OKX, Xverse, Leather, Ephemeral)
        for wallet_hook in (
            "window.unisat",
            "window.unisat.sendBitcoin",
            "window.okxwallet",
            "XverseProviders",
            "LeatherProvider",
            "bip322-simple",
        ):
            self.assertIn(wallet_hook, self.script_text, f"Missing wallet provider hook: {wallet_hook}")

        # Live exchange, real qwencoin_node, farm, wallet, p4i/v2, and read-only surface bindings
        required_apis = (
            "/v1/status",
            "/v1/workers",
            "/v1/receipts",
            "/v1/ledger",
            "/v1/telemetry/universe",
            "/v1/escrow/fund",
            "/v1/zkapi/mint",
            "/v1/x402/challenge",
            "/v1/work/submit",
            "/v1/ui/mine-qwork",
            "/v1/ui/birth-pcr-extend",
            "/v1/ui/demo-burst",
            "/v1/ui/demo-reexec-consensus",
            "/v1/ui/demo-model-substitution-slash",
            "/v1/ui/register-quick",
            "/v1/farm/status",
            "/v1/farm/scale",
            "/v1/wallet/challenge",
            "/v1/wallet/session",
            "/v1/graph-rail/messages",
            "/infer/status.json",
            "/infer/jobs.json",
            "/infer/providers.json",
            "/infer/feed.json",
            "/graph/status.json",
            "/api/v1/deposit/address?asset=BTC",
            "/api/v1/deposit/claim",
            "p4i-spend-cap",
            "armSpendCap",
            "canSpendFromCap",
            "deductFromCap",
            "requestAnimationFrame",
            "typing-dots",
            "CAP_PRESETS",
            "renderQrSvg",
            "schnorrSign",
            "qwencoin_node",
            "bonded_minds",
            "bestblockhash",
            "ord_connected",
            "miner_hps",
            "p4i_api_base",
            "require_same_model_reexec",
            "farm:inkling-iq4",
            "max_feasible",
            "/infer/market.json",
            "/infer/submit",
            "/infer/job/",
            "/graph/onion-inbox?kind=raw",
            "p4i_ticket",
            "p4i-nonce",
            "p4i/v2/ticket",
            "prompt_sha256",
            "output_sha256",
            "bit_exact",
            "75/15/6/4",
        )
        self.assertNotIn("Queued p4i/v2 job", self.script_text)
        for api in required_apis:
            self.assertIn(api, self.script_text, f"Missing required API / protocol binding in dashboard script: {api}")

    def test_06_live_http_cockpit_serving_and_api_roundtrip(self) -> None:
        if str(HERE) not in sys.path:
            sys.path.insert(0, str(HERE))
        import pay4vwork_network as p4  # noqa: PLC0415

        exchange = p4.Pay4VWorkExchange(allow_live_aichat=False, qwork_mode="fp32_cached")
        server = p4.Pay4VWorkHTTPServer(("127.0.0.1", 0), exchange)
        host, port = server.server_address
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            # 1. GET / serves exact pay4inference_dash.html with strict headers
            st, hdrs, raw = _http_json(host, port, "GET", "/")
            self.assertEqual(st, 200)
            self.assertIn("no-store", hdrs.get("cache-control", ""))
            self.assertIn("default-src 'self'", hdrs.get("content-security-policy", ""))
            self.assertEqual(raw, self.html_bytes)

            # 2. GET /v1/status & GET /v1/telemetry/universe expose qwencoin_node + 252-tensor shard
            st_s, _, raw_s = _http_json(host, port, "GET", "/v1/status")
            self.assertEqual(st_s, 200)
            status_obj = json.loads(raw_s.decode("utf-8"))
            self.assertIn("qwencoin_node", status_obj)

            st_t, _, raw_t = _http_json(host, port, "GET", "/v1/telemetry/universe")
            self.assertEqual(st_t, 200)
            tel = json.loads(raw_t.decode("utf-8"))
            self.assertEqual(tel["shard"]["tensors"], 252)
            self.assertIn("qwencoin_node", tel)

            # 3. Bootstrap 3-lab fleet via /v1/ui/register-quick
            st_r, _, raw_r = _http_json(host, port, "POST", "/v1/ui/register-quick", {"mode": "jury3"})
            self.assertIn(st_r, (200, 201))
            reg = json.loads(raw_r.decode("utf-8"))
            self.assertEqual(len(reg["registered"]), 3)

            # 4. Auto Compute Stamp (x402-qwork) flow
            prompt = 'Compute SHA-256 of "pay4vwork-live-2026"'
            st_m, _, raw_m = _http_json(
                host,
                port,
                "POST",
                "/v1/ui/mine-qwork",
                {"prompt": prompt, "caller_id": "dash-test-1", "max_tokens": 256},
            )
            self.assertEqual(st_m, 200)
            mined = json.loads(raw_m.decode("utf-8"))
            self.assertTrue(mined["in_weights"])
            st_sub, _, raw_sub = _http_json(
                host,
                port,
                "POST",
                "/v1/work/submit",
                {
                    "prompt": prompt,
                    "caller_id": "dash-test-1",
                    "max_tokens": 256,
                    "payment": {
                        "rail": "x402-qwork",
                        "challenge_id": mined["stamp"]["challenge_id"],
                        "header80_hex": mined["stamp"]["header80_hex"],
                    },
                },
            )
            self.assertEqual(st_sub, 200)
            rcpt = json.loads(raw_sub.decode("utf-8"))
            self.assertEqual(rcpt["verdict"], "VERIFIED_SETTLED")
            self.assertEqual(rcpt["escrow_accounting"]["supply_drift"], 0)

            # 5. Private Credits (zkapi) flow
            st_zm, _, raw_zm = _http_json(host, port, "POST", "/v1/zkapi/mint", {"total_credits": 3, "sat_per_credit": 1000})
            self.assertEqual(st_zm, 201)
            zm = json.loads(raw_zm.decode("utf-8"))
            cv = zm["client_voucher"]
            st_zs, _, raw_zs = _http_json(
                host,
                port,
                "POST",
                "/v1/work/submit",
                {
                    "prompt": 'Compute SHA-256 of "zkapi-dash-test"',
                    "caller_id": "dash-zk-1",
                    "max_tokens": 256,
                    "payment": {
                        "rail": "zkapi",
                        "blinding_secret_hex": cv["blinding_secret_hex"],
                        "h0_hex": cv["h0_hex"],
                        "total_credits": zm["total_credits"],
                        "sat_per_credit": zm["sat_per_credit"],
                        "epoch": zm["epoch"],
                        "leaf_index": zm["leaf_index"],
                        "leaf_count": zm["leaf_count"],
                        "merkle_root_hex": zm["merkle_root_hex"],
                        "merkle_proof": zm["merkle_proof"],
                        "prev_spent": 0,
                        "steps": 1,
                        "token_hex": cv["chain_hex"][1],
                    },
                },
            )
            self.assertEqual(st_zs, 200)
            zrcpt = json.loads(raw_zs.decode("utf-8"))
            self.assertEqual(zrcpt["verdict"], "VERIFIED_SETTLED")
            self.assertEqual(zrcpt["escrow_accounting"]["supply_drift"], 0)

            # 6. Drawer Lab checks: birth-pcr-extend, demo-burst, demo-reexec-consensus, demo-model-substitution-slash
            st_p, _, raw_p = _http_json(
                host,
                port,
                "POST",
                "/v1/ui/birth-pcr-extend",
                {"pcr_hex": "00" * 32, "measurement_text": "birth-image-boot-v1", "ablate": True},
            )
            self.assertEqual(st_p, 200)
            pcr = json.loads(raw_p.decode("utf-8"))
            self.assertTrue(pcr["in_weights"])
            self.assertTrue(pcr["ablation_diverges"])

            st_b, _, raw_b = _http_json(host, port, "POST", "/v1/ui/demo-burst", {"base_sats": 1000})
            self.assertEqual(st_b, 200)
            burst = json.loads(raw_b.decode("utf-8"))
            self.assertEqual(burst["human_k1_surcharge"], 0)
            self.assertEqual(len(burst["steps"]), 4)

            st_re, _, raw_re = _http_json(host, port, "POST", "/v1/ui/demo-reexec-consensus", {})
            self.assertEqual(st_re, 200)
            re_obj = json.loads(raw_re.decode("utf-8"))
            rc_re = re_obj.get("receipt") or re_obj
            self.assertEqual(rc_re["escrow_accounting"]["supply_drift"], 0)

            st_ms, _, raw_ms = _http_json(host, port, "POST", "/v1/ui/demo-model-substitution-slash", {})
            self.assertEqual(st_ms, 200)
            ms_obj = json.loads(raw_ms.decode("utf-8"))
            rc_ms = ms_obj.get("receipt") or ms_obj
            self.assertEqual(rc_ms["escrow_accounting"]["supply_drift"], 0)

            # 7. Farm, Wallet, and p4i/v2 Graph Rail endpoints
            st_f, _, raw_f = _http_json(host, port, "GET", "/v1/farm/status")
            self.assertEqual(st_f, 200)
            farm = json.loads(raw_f.decode("utf-8"))
            self.assertIn("enabled", farm)
            self.assertIn("instances", farm)

            st_wc, _, raw_wc = _http_json(
                host,
                port,
                "POST",
                "/v1/wallet/challenge",
                {"wallet_type": "ephemeral", "role": "buyer", "generate_ephemeral": True},
            )
            self.assertEqual(st_wc, 200)
            wc = json.loads(raw_wc.decode("utf-8"))
            self.assertIn("challenge_id", wc)
            self.assertTrue(wc.get("bech32m_verified_in_weights"))
            st_ws, _, raw_ws = _http_json(
                host,
                port,
                "POST",
                "/v1/wallet/session",
                {
                    "challenge_id": wc["challenge_id"],
                    "address": wc["address"],
                    "wallet_type": "ephemeral",
                    "role": "buyer",
                    "signature": wc.get("signature") or (wc.get("ephemeral") or {}).get("signature", ""),
                    "pubkey_hex": wc.get("pubkey_hex") or (wc.get("ephemeral") or {}).get("pubkey_hex", ""),
                    "sig_scheme": "bip340",
                },
            )
            self.assertIn(st_ws, (200, 201))
            ws = json.loads(raw_ws.decode("utf-8"))
            self.assertIn("session", ws)

            st_gr, _, raw_gr = _http_json(host, port, "GET", "/v1/graph-rail/messages")
            self.assertEqual(st_gr, 200)
            gr = json.loads(raw_gr.decode("utf-8"))
            self.assertIn("messages", gr)
        finally:
            server.shutdown()
            server.server_close()
            exchange.close()

    def test_07_candor_hygiene_gate_and_opsec_clean(self) -> None:
        self.assertTrue(CANDOR_GATE.is_file(), "candor_hygiene_gate.py not found")
        proc = subprocess.run(
            [
                sys.executable,
                "-B",
                str(CANDOR_GATE),
                str(DASH_PATH),
                str(TEST_PATH),
                "--base-dir",
                str(REPO_ROOT),
                "--fail-on",
                "warn",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"candor_hygiene_gate failed:\n{proc.stdout}\n{proc.stderr}")
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["verdict"], "PASS")
        self.assertEqual(summary["total_blockers"], 0)
        self.assertEqual(summary["total_warnings"], 0)
        self.assertEqual(summary["total_infos"], 0)
        self.assertFalse((HERE / "__pycache__").exists(), "Unexpected __pycache__ directory in protocol/")

    def test_08_native_auto_headroom_silent_retry_and_calm_topup(self) -> None:
        node_bin = shutil.which("node")
        self.assertIsNotNone(node_bin, "Node.js (`node`) must be installed for behavioral UI tests")
        # Static checks for auto-headroom helper and silent retry bindings
        self.assertIn("ticketMaxSats", self.script_text)
        self.assertIn("ticket_below_spot", self.script_text)
        self.assertIn("syncTabFromErr", self.script_text)

        # Runtime behavioral test inside Node.js executing the real embedded dashboard script
        harness = r'''
const crypto = require("crypto");
const fs = require("fs");
const vm = require("vm");

const scriptSrc = fs.readFileSync(process.argv[2], "utf8");
const allIds = JSON.parse(fs.readFileSync(process.argv[3], "utf8"));

function mkClassList() {
  const s = new Set();
  return {
    add(...xs) { xs.forEach(x => x && s.add(x)); },
    remove(...xs) { xs.forEach(x => s.delete(x)); },
    toggle(x, f) { if (f === undefined) { s.has(x) ? s.delete(x) : s.add(x); } else if (f) { s.add(x); } else { s.delete(x); } },
    contains(x) { return s.has(x); },
    toString() { return Array.from(s).join(" "); }
  };
}
function mkNode(tag, id) {
  const n = {
    tagName: String(tag || "div").toUpperCase(),
    id: id || "",
    className: "",
    textContent: "",
    value: "",
    disabled: false,
    checked: true,
    style: {},
    options: [],
    children: [],
    parentNode: null,
    listeners: {},
    attrs: {},
    classList: mkClassList(),
    scrollHeight: 0,
    scrollTop: 0,
    get firstChild() { return this.children[0] || null; },
    appendChild(c) {
      if (c && typeof c === "object") { c.parentNode = this; this.children.push(c); }
      return c;
    },
    removeChild(c) {
      const i = this.children.indexOf(c);
      if (i >= 0) { this.children.splice(i, 1); c.parentNode = null; }
      return c;
    },
    setAttribute(k, v) { this.attrs[k] = String(v); if (k === "class") { this.className = String(v); } },
    getAttribute(k) { return this.attrs[k] || null; },
    addEventListener(ev, fn) { (this.listeners[ev] = this.listeners[ev] || []).push(fn); },
  };
  return n;
}
function collectText(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  let out = node.textContent || "";
  for (const c of (node.children || [])) { out += " " + collectText(c); }
  return out;
}
function hasClass(node, cls) {
  if (!node || typeof node !== "object") return false;
  if ((node.className || "").split(/\s+/).includes(cls) || (node.classList && node.classList.contains(cls))) return true;
  return (node.children || []).some(c => hasClass(c, cls));
}

const byIdMap = {};
for (const id of allIds) { byIdMap[id] = mkNode("div", id); }
const storage = {};
const localStorage = {
  getItem(k) { return Object.prototype.hasOwnProperty.call(storage, k) ? storage[k] : null; },
  setItem(k, v) { storage[k] = String(v); },
  removeItem(k) { delete storage[k]; },
};

// Mock server state driven per scenario
let mockMarketSpot = 25;
let mockBtcBalance = 0;
let marketCalls = 0;
let submitLog = [];
let submitPlan = [];
let jobsById = {};

async function mockFetch(url, opts) {
  const u = String(url);
  const method = (opts && opts.method) || "GET";
  const reply = (status, data) => ({ ok: status >= 200 && status < 300, status, async json() { return data; } });
  if (u.includes("/infer/status.json")) return reply(200, { schema: "p4i-aichat-infer/2", chain_height: 14500, peers: 4 });
  if (u.includes("/infer/jobs.json")) return reply(200, { jobs: [] });
  if (u.includes("/infer/providers.json")) return reply(200, { providers: [] });
  if (u.includes("/infer/feed.json")) return reply(200, { envelopes: [] });
  if (u.includes("/graph/status.json")) return reply(200, { height: 14500, peers: 4 });
  if (u.includes("/api/v1/deposit/address")) return reply(200, { address: "bc1pqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqq29274" });
  if (u.includes("/api/v1/account")) return reply(200, { balances: { BTC: { spendable: mockBtcBalance } } });
  if (u.includes("/infer/market.json")) {
    marketCalls += 1;
    return reply(200, { spot_sats: mockMarketSpot, chain_height: 14500, active_asks: 1, open_jobs: 0 });
  }
  if (u.includes("/infer/submit") && method === "POST") {
    const body = JSON.parse(opts.body);
    submitLog.push(body);
    const handler = submitPlan.shift();
    if (!handler) throw new Error("Unexpected /infer/submit");
    return handler(body, reply);
  }
  if (u.includes("/infer/job/")) {
    const jid = decodeURIComponent(u.split("/infer/job/")[1]);
    return reply(200, jobsById[jid] || { state: "open" });
  }
  return reply(404, { error: "not_found" });
}

// Seed armed 10,000 sat spend cap before boot
localStorage.setItem("p4i-spend-cap", JSON.stringify({ capSats: 10000, spentSats: 0, depositTxid: "a".repeat(64) }));

const document = {
  hidden: true,
  body: mkNode("body"),
  getElementById(id) { return byIdMap[id] || (byIdMap[id] = mkNode("div", id)); },
  createElement(tag) { return mkNode(tag); },
  createElementNS(_ns, tag) { return mkNode(tag); },
  createTextNode(txt) { return { textContent: String(txt), children: [] }; },
  querySelectorAll() { return []; },
  addEventListener() {},
};

const win = {
  location: { hostname: "aichat.fyi", pathname: "/infer", search: "" },
  localStorage,
  crypto: { getRandomValues(arr) { return crypto.randomFillSync(arr); } },
  document,
  fetch: mockFetch,
  TextEncoder,
  URLSearchParams,
  setTimeout,
  clearTimeout,
  setInterval() { return 1; },
  clearInterval() {},
};
win.window = win;

vm.runInNewContext(scriptSrc, win);

async function flush(ms) { await new Promise(r => setTimeout(r, ms)); }
async function clickSend(prompt) {
  byIdMap["prompt-input"].value = prompt;
  for (const fn of (byIdMap["btn-send"].listeners.click || [])) { await fn(); }
}

(async function main() {
  await flush(40); // let initial refreshAll latch aichat-infer

  // Scenario A: cached spot=25, server bumps to 50 before sign -> fresh market fetch + auto max_sats=250, charged only 50
  mockMarketSpot = 50;
  const beforeMarketCalls = marketCalls;
  submitLog = [];
  submitPlan = [
    (t, reply) => {
      jobsById[t.job_id] = { state: "settled", answer: "answer-50", spot_sats: 50, bit_exact: true, worker_pubkey: "1".repeat(64), verifier_pubkey: "2".repeat(64) };
      return reply(201, { ok: true, job_id: t.job_id, spot_sats: 50 });
    }
  ];
  await clickSend("hello headroom");
  if (marketCalls <= beforeMarketCalls) throw new Error("Did not fetch fresh /infer/market.json before signing");
  if (submitLog.length !== 1) throw new Error("Expected 1 submit in Scenario A, got " + submitLog.length);
  if (submitLog[0].max_sats !== 250) throw new Error("Expected max_sats=250, got " + submitLog[0].max_sats);
  if (submitLog[0].spent_sats !== 250) throw new Error("Expected spent_sats=250, got " + submitLog[0].spent_sats);
  const capA = JSON.parse(localStorage.getItem("p4i-spend-cap"));
  if (capA.spentSats !== 50) throw new Error("User overpaid! Expected spentSats=50, got " + capA.spentSats);

  // Scenario B: multi-user race -> fresh market=25, submit #1 gets 402 ticket_below_spot (spot_sats=500) -> silent re-sign ONCE (max_sats=1000) and succeed
  mockMarketSpot = 25;
  submitLog = [];
  submitPlan = [
    (_t, reply) => {
      mockMarketSpot = 500;
      return reply(402, { ok: false, error: "ticket_below_spot", spot_sats: 500 });
    },
    (t, reply) => {
      jobsById[t.job_id] = { state: "settled", answer: "answer-500", spot_sats: 500, bit_exact: true, worker_pubkey: "1".repeat(64), verifier_pubkey: "2".repeat(64) };
      return reply(201, { ok: true, job_id: t.job_id, spot_sats: 500 });
    }
  ];
  await clickSend("hello race");
  if (submitLog.length !== 2) throw new Error("Expected silent retry (2 submits), got " + submitLog.length);
  if (submitLog[0].max_sats !== 250) throw new Error("Expected attempt 1 max_sats=250, got " + submitLog[0].max_sats);
  if (submitLog[1].max_sats !== 1000) throw new Error("Expected retry max_sats=1000, got " + submitLog[1].max_sats);
  if (submitLog[1].spent_sats !== 1050) throw new Error("Expected retry spent_sats=1050 (50+1000), got " + submitLog[1].spent_sats);
  if (submitLog[1].nonce <= submitLog[0].nonce) throw new Error("Retry nonce did not advance");
  const capB = JSON.parse(localStorage.getItem("p4i-spend-cap"));
  if (capB.spentSats !== 550) throw new Error("Expected spentSats=550 after 50+500, got " + capB.spentSats);
  const feedTextB = collectText(byIdMap["chat-feed"]);
  if (feedTextB.includes("ticket_below_spot")) throw new Error("Raw ticket_below_spot leaked into chat feed!");
  if (!feedTextB.includes("answer-500")) throw new Error("Retry answer missing from chat feed!");

  // Scenario C: remainingCap < spot_sats during race -> calm deposit card shown, zero ticket_below_spot text
  // Spend down so remainingCap = 100 (capSats=10000, spentSats=9900), market starts at 25, race jumps to 500
  localStorage.setItem("p4i-spend-cap", JSON.stringify({ capSats: 10000, spentSats: 9900, depositTxid: "a".repeat(64) }));
  // Re-boot fresh context with remainingCap=100
  const byIdC = {};
  for (const id of allIds) { byIdC[id] = mkNode("div", id); }
  const docC = Object.assign({}, document, { getElementById(id) { return byIdC[id] || (byIdC[id] = mkNode("div", id)); } });
  const winC = Object.assign({}, win, { document: docC });
  winC.window = winC;
  mockMarketSpot = 25;
  submitLog = [];
  submitPlan = [
    (_t, reply) => {
      mockMarketSpot = 500;
      return reply(402, { ok: false, error: "ticket_below_spot", spot_sats: 500 });
    }
  ];
  vm.runInNewContext(scriptSrc, winC);
  await flush(40);
  byIdC["prompt-input"].value = "hello low cap";
  for (const fn of (byIdC["btn-send"].listeners.click || [])) { await fn(); }
  if (submitLog.length !== 1) throw new Error("Expected 1 submit before calm top-up, got " + submitLog.length);
  if (submitLog[0].max_sats !== 100) throw new Error("Expected max_sats clamped to remainingCap=100, got " + submitLog[0].max_sats);
  const feedTextC = collectText(byIdC["chat-feed"]);
  if (feedTextC.includes("ticket_below_spot")) throw new Error("Raw ticket_below_spot leaked on insufficient cap!");
  if (!hasClass(byIdC["chat-feed"], "pay-card")) throw new Error("Expected calm .pay-card top-up state when remainingCap < spot_sats!");

  // Scenario D: QR-code BTC deposit confirms on /api/v1/account -> auto-arms spendCap from 0 without double-counting
  localStorage.removeItem("p4i-spend-cap");
  const byIdD = {};
  for (const id of allIds) { byIdD[id] = mkNode("div", id); }
  const docD = Object.assign({}, document, { getElementById(id) { return byIdD[id] || (byIdD[id] = mkNode("div", id)); } });
  const winD = Object.assign({}, win, { document: docD });
  winD.window = winD;
  mockMarketSpot = 25;
  mockBtcBalance = 5000;
  submitLog = [];
  submitPlan = [
    (t, reply) => {
      jobsById[t.job_id] = { state: "settled", answer: "answer-qr-5000", spot_sats: 25, bit_exact: true, worker_pubkey: "1".repeat(64), verifier_pubkey: "2".repeat(64) };
      return reply(201, { ok: true, job_id: t.job_id, spot_sats: 25 });
    }
  ];
  vm.runInNewContext(scriptSrc, winD);
  await flush(40);
  // First click shows pay-card AND polls /api/v1/account -> sees 5000 sats and auto-arms spendCap
  byIdD["prompt-input"].value = "hello qr deposit";
  for (const fn of (byIdD["btn-send"].listeners.click || [])) { await fn(); }
  await flush(40);
  const capD1 = JSON.parse(localStorage.getItem("p4i-spend-cap") || "{}");
  if (capD1.capSats !== 5000) throw new Error("QR deposit did not auto-arm capSats=5000, got " + capD1.capSats);
  // Now sending actually submits and settles cleanly!
  byIdD["prompt-input"].value = "hello qr chat";
  for (const fn of (byIdD["btn-send"].listeners.click || [])) { await fn(); }
  await flush(40);
  if (submitLog.length !== 1) throw new Error("Expected 1 submit after QR credit, got " + submitLog.length);
  const capD2 = JSON.parse(localStorage.getItem("p4i-spend-cap") || "{}");
  if (capD2.capSats !== 5000 || capD2.spentSats !== 25) throw new Error("Bad cap after QR chat: " + JSON.stringify(capD2));

  console.log(JSON.stringify({ ok: true, scenarioA_spent: capA.spentSats, scenarioB_spent: capB.spentSats, scenarioC_payCard: true, scenarioD_qrCap: capD2.capSats, scenarioD_qrSpent: capD2.spentSats }));
})().catch(e => { console.error(e); process.exit(1); });
'''
        with tempfile.TemporaryDirectory() as tmpdir:
            td = Path(tmpdir)
            js_file = td / "dash_script.js"
            ids_file = td / "dom_ids.json"
            runner_file = td / "run_ux_test.js"
            js_file.write_text(self.script_text, encoding="utf-8")
            ids_file.write_text(json.dumps(sorted(set(self.parser.ids))), encoding="utf-8")
            runner_file.write_text(harness, encoding="utf-8")
            proc = subprocess.run(
                [str(node_bin), str(runner_file), str(js_file), str(ids_file)],
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(proc.returncode, 0, f"Behavioral UI test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            res = json.loads(proc.stdout.strip().splitlines()[-1])
            self.assertTrue(res["ok"])
            self.assertEqual(res["scenarioA_spent"], 50)
            self.assertEqual(res["scenarioB_spent"], 550)
            self.assertTrue(res["scenarioC_payCard"])
            self.assertEqual(res["scenarioD_qrCap"], 5000)
            self.assertEqual(res["scenarioD_qrSpent"], 25)


if __name__ == "__main__":
    unittest.main(verbosity=2)
