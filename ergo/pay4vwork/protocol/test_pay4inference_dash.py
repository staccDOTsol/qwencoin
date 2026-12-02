#!/usr/bin/env python3
"""Verification Suite for Dual-Persona Pay4Inference Cockpit (`pay4inference_dash.html`).

Audits static security, zero-CDN offline self-containment, HTML5 well-formedness,
ES6 syntax via `node --check`, embedded pure-JS SHA-256 KAT parity, Dual-Persona
(`Retail Buyer` | `Provider Farm` | `Consensus & Lab`) + 3-surface (`exchange` /
`aichat.fyi/infer` / Static Space) + browser Bitcoin wallet (`UniSat`, `OKX`,
`Xverse`, `Leather`, `ephemeral`) + multi-instance farm + `p4i/v2` consensus DOM
and API bindings, live HTTP roundtrips against `pay4vwork_network.py`, and strict
radical-candor hygiene (`candor_hygiene_gate.py --fail-on warn` = PASS 0/0/0).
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
CANDOR_GATE = REPO_ROOT / "ethos-merge" / "candor-hygiene-gate" / "candor_hygiene_gate.py"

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
    conn = http.client.HTTPConnection(host, port, timeout=30.0)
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
        cls.html_text = DASH_PATH.read_text(encoding="utf-8")
        cls.parser = _StrictHTMLAuditParser()
        cls.parser.feed(cls.html_text)
        cls.parser.close()
        cls.script_text = "\n".join(cls.parser.script_blocks)
        cls.style_text = "\n".join(cls.parser.style_blocks)

    def test_01_html_well_formed_and_unique_ids(self) -> None:
        self.assertTrue(self.html_text.lstrip().startswith("<!DOCTYPE html>"))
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
        self.assertIn("document.createElementNS", self.script_text)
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
                r"(var SHA256_K = new Uint32Array\(\[.*?\n  function bytesToHex\(arr\) \{.*?\n  \})",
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

    def test_05_dual_persona_wallets_farm_p4iv2_and_api_bindings(self) -> None:
        id_set = set(self.parser.ids)

        # Dual-Persona + Consensus & Lab landmarks
        for req_id in (
            "persona-buyer",
            "persona-provider",
            "persona-verify",
            "panel-buyer",
            "panel-provider",
            "panel-verify",
            "subtab-lab",
            "subtab-receipts",
            "subtab-connect",
            "vpanel-lab",
            "vpanel-receipts",
            "vpanel-connect",
            "wallet-backdrop",
            "inspector-backdrop",
            "candor-backdrop",
            "bench-svg-box",
            "burst-svg-box",
            "buyer-reexec-toggle",
            "farm-instances-grid",
            "graph-stream-tbody",
            "surface-mode-banner",
            "btn-surface-retry-exchange",
            "api-endpoint-input",
        ):
            self.assertIn(req_id, id_set, f"Missing required DOM ID: {req_id}")

        # QA polish regressions: surface-mode latching (zero 404 spam), burst chart top-left label, non-wrapping PCR badge
        self.assertIn("function detectSurfaceMode()", self.script_text)
        self.assertIn("state.surfaceLatched", self.script_text)
        self.assertIn('"text-anchor": "start", text: "k=1 Human = 0 sats"', self.script_text)
        self.assertIn('id="pcr-out-status" class="badge badge-emerald" style="white-space:nowrap;"', self.html_text)

        # Every byId("...") call in script MUST target a real element in HTML DOM
        referenced_ids = set(re.findall(r'byId\(\s*"([^"]+)"\s*\)', self.script_text))
        missing_ids = sorted(referenced_ids - id_set)
        self.assertEqual(missing_ids, [], f"Script references non-existent DOM IDs: {missing_ids}")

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

        # Payment rails, tiers, presets, and p4i/v2 landmarks
        for token in (
            'data-tier="farm-inkling"',
            'data-tier="jury3"',
            'data-tier="single"',
            'data-rail="x402-qwork"',
            'data-rail="x402-qwc"',
            'data-rail="zkapi"',
            'data-preset="sha256"',
            'data-preset="qwork"',
            'data-preset="aichat"',
            'data-preset="pcr"',
            'data-preset="writelock"',
            'data-stage="1"',
            'data-stage="5"',
            "p4i_commit",
            "p4i_reveal",
            "p4i_dispute_step",
        ):
            self.assertIn(token, self.html_text, f"Missing expected UI landmark: {token}")

        # Full API route bindings (Exchange + Farm + Wallet + p4i/v2 Graph Rail + aichat.fyi/infer read-only)
        required_apis = (
            "/v1/status",
            "/v1/workers",
            "/v1/receipts",
            "/v1/slashes",
            "/v1/ledger",
            "/v1/telemetry/universe",
            "/v1/escrow/fund",
            "/v1/zkapi/mint",
            "/v1/x402/challenge",
            "/v1/work/submit",
            "/v1/chat/completions",
            "/v1/ui/mine-qwork",
            "/v1/ui/birth-pcr-extend",
            "/v1/ui/demo-slash",
            "/v1/ui/demo-burst",
            "/v1/ui/demo-jury",
            "/v1/ui/demo-reexec-consensus",
            "/v1/ui/demo-model-substitution-slash",
            "/v1/ui/register-quick",
            "/v1/workers/local-switch",
            "/v1/farm/status",
            "/v1/farm/scale",
            "/v1/wallet/challenge",
            "/v1/wallet/session",
            "/v1/wallet/sessions",
            "/v1/graph-rail/messages",
            "/infer/status.json",
            "/infer/jobs.json",
            "/infer/providers.json",
            "/infer/feed.json",
            "/graph/status.json",
            "p4i_api_base",
            "require_same_model_reexec",
            "farm:inkling-iq4",
            "farm:auto",
            "max_feasible",
        )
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
            self.assertEqual(raw.decode("utf-8"), self.html_text)

            # 2. GET /v1/telemetry/universe
            st_t, _, raw_t = _http_json(host, port, "GET", "/v1/telemetry/universe")
            self.assertEqual(st_t, 200)
            tel = json.loads(raw_t.decode("utf-8"))
            self.assertEqual(tel["shard"]["tensors"], 252)

            # 3. Bootstrap 3-lab fleet via /v1/ui/register-quick
            st_r, _, raw_r = _http_json(host, port, "POST", "/v1/ui/register-quick", {"mode": "jury3"})
            self.assertIn(st_r, (200, 201))
            reg = json.loads(raw_r.decode("utf-8"))
            self.assertEqual(len(reg["registered"]), 3)

            # 4. Retail Buyer x402-qwork flow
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

            # 5. Retail Buyer zkapi private credit pack flow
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

            # 6. Lab demos: birth-pcr-extend (with ablation), demo-burst, demo-slash, demo-jury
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

            st_sl, _, raw_sl = _http_json(host, port, "POST", "/v1/ui/demo-slash", {})
            self.assertEqual(st_sl, 200)
            sl = json.loads(raw_sl.decode("utf-8"))
            self.assertGreater(sl["slashed_sats"], 0)
            self.assertEqual(sl["supply_drift"], 0)

            st_ju, _, raw_ju = _http_json(host, port, "POST", "/v1/ui/demo-jury", {"include_byzantine": True})
            self.assertEqual(st_ju, 200)
            ju = json.loads(raw_ju.decode("utf-8"))
            self.assertEqual(ju["quorum_verdict"], "VERIFIED_SETTLED")
            self.assertEqual(ju["agreeing"], 2)
            self.assertEqual(ju["total"], 3)
            self.assertEqual(ju["supply_drift"], 0)

            # 7. Verify new #304/#309/#313 Farm, Wallet, Graph Rail & p4i/v2 Consensus endpoints when present
            st_f, _, raw_f = _http_json(host, port, "GET", "/v1/farm/status")
            if st_f == 200:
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
            if st_wc == 200:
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

            st_re, _, raw_re = _http_json(host, port, "POST", "/v1/ui/demo-reexec-consensus", {})
            if st_re == 200:
                re_obj = json.loads(raw_re.decode("utf-8"))
                rc = re_obj.get("receipt") or re_obj
                self.assertEqual(rc["escrow_accounting"]["supply_drift"], 0)

            st_ms, _, raw_ms = _http_json(host, port, "POST", "/v1/ui/demo-model-substitution-slash", {})
            if st_ms == 200:
                ms_obj = json.loads(raw_ms.decode("utf-8"))
                rc_ms = ms_obj.get("receipt") or ms_obj
                self.assertEqual(rc_ms["escrow_accounting"]["supply_drift"], 0)

            st_gr, _, raw_gr = _http_json(host, port, "GET", "/v1/graph-rail/messages")
            if st_gr == 200:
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
