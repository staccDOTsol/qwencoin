#!/usr/bin/env python3
"""End-to-end verification of all 12 enabled nontraditional rails, CLI (`qwencoin rails` / `qwencoin worker`),
and `/rails` + `/v1/rails` web routes through `tools/web.py` with `leanify=None` isolation.
"""
from __future__ import annotations

import http.client
import io
import json
import subprocess
import sys
import tempfile
import threading
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner.cli import main as cli_main  # noqa: E402
from rails.nontraditional.registry import RAILS, list_rails, verify_all_rails  # noqa: E402
from tools import chain as chain_mod  # noqa: E402
from tools import web as web_mod  # noqa: E402
from tools.hosted_gateway.server import HostedGatewayApp  # noqa: E402


class _StubGraph:
    def __init__(self) -> None:
        self.snap = None
        self.relay_snap = None
        self.progress = "syncing"
        self.error = ""
        self.chain = {"height": 0}


def _http_get(port: int, path: str) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request("GET", path)
    resp = conn.getresponse()
    body = resp.read()
    hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, hdrs, body


def main() -> None:
    # 1. Verify leanify=None isolated import of rails.nontraditional + registry metadata
    iso_code = (
        "import sys; "
        f"sys.path.insert(0, {str(ROOT)!r}); "
        "sys.modules['leanify'] = None; "
        "from rails.nontraditional import RAILS, list_rails; "
        "assert len(RAILS) == 12 and all(r['enabled'] for r in list_rails()); "
        "print('ISO_RAILS_OK')"
    )
    iso_res = subprocess.run([sys.executable, "-I", "-B", "-c", iso_code], capture_output=True, text=True, check=True)
    assert "ISO_RAILS_OK" in iso_res.stdout
    rows = list_rails()
    assert len(rows) == 12 and all(r["enabled"] is True for r in rows)
    assert [r["rank"] for r in rows] == list(range(1, 13))
    for r in rows:
        assert (ROOT / r["spec_path"]).is_file(), f"Missing spec {r['spec_path']}"
    assert (ROOT / "docs" / "MULTIMACHINE_TENANT_BRINGUP.md").is_file()
    print("PASS 1: leanify=None isolated import, 12/12 enabled rail metadata, specs, and bringup guide verified")

    # 2. Execute ALL 12/12 rails in isolated python3 -I -B subprocesses
    ver = verify_all_rails(timeout_per_rail=60.0)
    assert ver["ok"] is True and ver["passed"] == 12 and ver["total"] == 12, f"Rail verification failed: {ver}"
    print(f"PASS 2: All 12/12 nontraditional rails passed isolated execution in {ver['elapsed_s']}s")

    # 3. Verify GET /v1/rails and GET /rails through tools/web.py (with g.snap is None!)
    with tempfile.TemporaryDirectory() as td:
        orig_graph = getattr(web_mod.Handler, "graph", None)
        orig_gw = web_mod.HOSTED_GATEWAY[0]
        web_mod.Handler.graph = _StubGraph()
        web_mod.HOSTED_GATEWAY[0] = HostedGatewayApp(db_path=Path(td) / "rails_web.db", base_pow_bits=8)
        srv = ThreadingHTTPServer(("127.0.0.1", 0), web_mod.Handler)
        srv.daemon_threads = True
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st_j, _, raw_j = _http_get(port, "/v1/rails")
            assert st_j == 200
            obj = json.loads(raw_j)
            assert obj["ok"] is True and obj["enabled_count"] == 12 and obj["total_count"] == 12
            assert len(obj["data"]) == 12 and obj["data"][0]["cell"] == "h3_v1"

            st_h, _, raw_h = _http_get(port, "/rails")
            html_txt = raw_h.decode("utf-8")
            assert st_h == 200 and "DustWarrant" in html_txt and "BreachWarrant" in html_txt and "Engram-Seal" in html_txt
            assert "\u2014" not in html_txt and "\u2013" not in html_txt

            st_home, _, raw_home = _http_get(port, "/")
            assert st_home == 200 and 'href="/rails"' in raw_home.decode("utf-8")
            st_buzz, _, raw_buzz = _http_get(port, "/buzz")
            assert st_buzz == 200 and 'href="/rails"' in raw_buzz.decode("utf-8")
        finally:
            srv.shutdown()
            srv.server_close()
            web_mod.Handler.graph = orig_graph
            web_mod.HOSTED_GATEWAY[0] = orig_gw
    print("PASS 3: tools/web.py serves GET /v1/rails (12 enabled JSON) and GET /rails (HTML, linked from / and /buzz)")

    # 4. Verify CLI `qwencoin rails list --json`, `qwencoin worker --help`, and tools/chain.py coverage
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = cli_main(["rails", "list", "--json"])
    assert rc == 0
    cli_obj = json.loads(buf.getvalue())
    assert cli_obj["ok"] is True and cli_obj["enabled_count"] == 12 and len(cli_obj["data"]) == 12

    h_proc = subprocess.run(
        [sys.executable, "-m", "qwencoin_runner.cli", "worker", "--help"],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    for flag in ("--gateway", "--upstream", "--worker-id", "--models", "--auth-token-env"):
        assert flag in h_proc.stdout, f"Missing CLI flag {flag}"

    chain_src = (ROOT / "tools" / "chain.py").read_text(encoding="utf-8")
    assert 'ROOT / "rails" / "nontraditional"' in chain_src
    assert len(chain_mod.tooling(web=True)) == 8
    print("PASS 4: CLI (`qwencoin rails list --json`, `qwencoin worker --help`) and tools/chain.py watch verified")

    print("\nALL 4 NONTRADITIONAL RAILS INTEGRATION SUITES PASSED (100%)")


if __name__ == "__main__":
    main()
