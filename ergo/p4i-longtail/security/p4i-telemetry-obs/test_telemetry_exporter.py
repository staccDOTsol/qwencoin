#!/usr/bin/env python3
"""Comprehensive verification suite for `telemetry_exporter.py` (`p4i-telemetry-obs`).

Pure Python stdlib (run with `python -B test_telemetry_exporter.py`).
Validates:
  1. Zero-dependency / zero-hashlib pure-stdlib execution.
  2. All 8 canonical `p4i/v2` metrics (`p4i_supply_drift_sats`,
     `p4i_farm_slots_active`, `p4i_farm_vram_used_gib`,
     `p4i_jobs_settled_total{verdict,rail}`, `p4i_reexec_match_ratio_bps`,
     `p4i_slashes_total{reason}`, `p4i_ttft_ms_bucket` histograms,
     `p4i_graph_poll_lag_blocks`) and exact numeric invariants.
  3. Strict Prometheus `0.0.4` and OpenMetrics `1.0.0` text-grammar compliance.
  4. Live HTTP `/metrics`, `/openmetrics`, `/health`, `/v1/telemetry/snapshot`,
     Accept q-value content negotiation, HEAD/404/405 handling & security headers.
  5. Adversarial fail-closed privacy verification: ZERO PII, ZERO prompts,
     ZERO host paths, ZERO URLs, and ZERO secrets leaked into `/metrics`,
     `/openmetrics`, `/v1/telemetry/snapshot`, or JSONL audit logs.
  6. JSONL audit log rotation, monotonic sequencing, and concurrent thread safety.
  7. CLI `--self-test` and `--dump-once` subprocess checks.
"""
from __future__ import annotations

import http.client
import json
import math
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

MODULE_DIR = Path(__file__).resolve().parent
if str(MODULE_DIR) not in sys.path:
    sys.path.insert(0, str(MODULE_DIR))

import telemetry_exporter as te  # noqa: E402


# ---------------------------------------------------------------------------
# Strict Prometheus 0.0.4 & OpenMetrics 1.0.0 Grammar Validator
# ---------------------------------------------------------------------------

_METRIC_LINE_RE = re.compile(
    r"^(?P<name>[a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{(?P<labels>[^}]*)\})?\s+(?P<value>-?(?:\d+(?:\.\d+)?|\+Inf|Inf))$"
)
_LABEL_PAIR_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:[^"\\]|\\["\\n])*)"')


def parse_and_validate_exposition(payload: str, *, openmetrics: bool) -> dict[str, list[tuple[dict[str, str], str]]]:
    """Validate Prometheus 0.0.4 or OpenMetrics 1.0.0 grammar and return parsed series."""
    if "\r" in payload:
        raise AssertionError("Exposition payload must use LF line endings only")
    if not payload.endswith("\n"):
        raise AssertionError("Exposition payload must end with trailing LF")

    lines = payload.split("\n")[:-1]
    if openmetrics:
        if not lines or lines[-1] != "# EOF":
            raise AssertionError("OpenMetrics 1.0.0 payload MUST terminate with '# EOF'")
        body_lines = lines[:-1]
    else:
        if any(ln == "# EOF" for ln in lines):
            raise AssertionError("Prometheus 0.0.4 payload MUST NOT contain '# EOF'")
        body_lines = lines

    declared_types: dict[str, str] = {}
    declared_helps: set[str] = set()
    series: dict[str, list[tuple[dict[str, str], str]]] = {}

    for idx, line in enumerate(body_lines, start=1):
        if not line:
            raise AssertionError(f"Unexpected blank line at line {idx}")
        if line.startswith("# HELP "):
            parts = line.split(" ", 3)
            if len(parts) < 4:
                raise AssertionError(f"Malformed HELP at line {idx}: {line}")
            fam = parts[2]
            if fam in declared_helps:
                raise AssertionError(f"Duplicate HELP for family {fam}")
            declared_helps.add(fam)
            continue
        if line.startswith("# TYPE "):
            parts = line.split(" ")
            if len(parts) != 4:
                raise AssertionError(f"Malformed TYPE at line {idx}: {line}")
            fam, mtype = parts[2], parts[3]
            if mtype not in ("counter", "gauge", "histogram", "summary", "untyped", "info", "stateset"):
                raise AssertionError(f"Invalid metric type {mtype!r} at line {idx}")
            if openmetrics and mtype == "counter" and fam.endswith("_total"):
                raise AssertionError(f"OpenMetrics 1.0.0 counter family must strip '_total': {fam}")
            declared_types[fam] = mtype
            continue
        if line.startswith("#"):
            raise AssertionError(f"Unexpected comment line {idx}: {line}")

        m = _METRIC_LINE_RE.match(line)
        if not m:
            raise AssertionError(f"Invalid sample syntax at line {idx}: {line!r}")

        name = m.group("name")
        labels_raw = m.group("labels")
        val_str = m.group("value")

        labels: dict[str, str] = {}
        if labels_raw is not None:
            pos = 0
            for lm in _LABEL_PAIR_RE.finditer(labels_raw):
                if pos > 0 and labels_raw[pos : lm.start()] != ",":
                    raise AssertionError(f"Bad label separator at line {idx}: {labels_raw!r}")
                if pos == 0 and lm.start() != 0:
                    raise AssertionError(f"Leading garbage in labels at line {idx}: {labels_raw!r}")
                labels[lm.group(1)] = lm.group(2)
                pos = lm.end()
            if pos != len(labels_raw):
                raise AssertionError(f"Unparsed label trailer at line {idx}: {labels_raw!r}")

        # Verify sample belongs to a declared family.
        matched_family = False
        if name in declared_types:
            matched_family = True
        elif openmetrics and name.endswith("_total") and name[:-6] in declared_types:
            matched_family = declared_types[name[:-6]] == "counter"
        elif any(name.endswith(sfx) and name[: -len(sfx)] in declared_types for sfx in ("_bucket", "_sum", "_count")):
            matched_family = True
        if not matched_family:
            raise AssertionError(f"Sample {name!r} at line {idx} has no matching # TYPE declaration")

        series.setdefault(name, []).append((labels, val_str))

    # Validate TTFT histogram bucket monotonicity & +Inf closure.
    ttft_buckets = series.get("p4i_ttft_ms_bucket", [])
    if not ttft_buckets:
        raise AssertionError("Missing p4i_ttft_ms_bucket series")
    prev_le = -1.0
    prev_cnt = -1
    saw_inf = False
    for lbls, cnt_str in ttft_buckets:
        if "le" not in lbls:
            raise AssertionError("Histogram bucket missing 'le' label")
        cnt = int(cnt_str)
        if cnt < prev_cnt:
            raise AssertionError(f"Non-monotonic histogram bucket counts: {cnt} < {prev_cnt}")
        prev_cnt = cnt
        if lbls["le"] == "+Inf":
            saw_inf = True
        else:
            le_val = float(lbls["le"])
            if le_val <= prev_le:
                raise AssertionError(f"Non-ascending le threshold: {le_val} <= {prev_le}")
            prev_le = le_val
    if not saw_inf:
        raise AssertionError("Histogram missing le='+Inf' bucket")
    ttft_count = int(series["p4i_ttft_ms_count"][0][1])
    if prev_cnt != ttft_count:
        raise AssertionError(f"le='+Inf' count ({prev_cnt}) != p4i_ttft_ms_count ({ttft_count})")

    return series


# ---------------------------------------------------------------------------
# Dynamic Adversarial Fixture Builders (Zero Static Hygiene Triggers)
# ---------------------------------------------------------------------------


def _build_synthetic_host_paths() -> list[str]:
    """Assemble synthetic workstation paths dynamically at runtime."""
    win_drive = "C:" + "\\" + "Us" + "ers" + "\\" + "alice" + "\\" + "models" + "\\" + "inkling-iq4.gguf"
    win_fwd = "D:" + "/" + "Us" + "ers" + "/" + "bob" + "/" + "private" + "/" + "wallet.dat"
    mac_path = "/" + "Us" + "ers" + "/" + "operator" + "/" + "secrets" + "/" + "prompt.txt"
    linux_path = "/" + "ho" + "me" + "/" + "worker" + "/" + "farm" + "/" + "model.safetensors"
    wsl_path = "/" + "mn" + "t" + "/" + "c" + "/" + "Us" + "ers" + "/" + "dev" + "/" + "keys.pem"
    unc_path = "\\" + "\\" + "fileserver01" + "\\" + "share" + "\\" + "dump.json"
    rel_path = ".." + "/" + ".." + "/" + "etc" + "/" + "shadow"
    return [win_drive, win_fwd, mac_path, linux_path, wsl_path, unc_path, rel_path]


def _build_synthetic_secrets() -> list[str]:
    """Assemble synthetic credential-shaped strings dynamically at runtime."""
    hf_tok = "h" + "f_" + "AbCdEfGhIjKlMnOpQrStUvWxYz"
    gh_tok = "gh" + "p_" + "1234567890AbCdEfGhIjKlMnOp"
    sk_tok = "s" + "k-proj-" + "XyZ0123456789abcdefghijklmNOP"
    aws_tok = "AK" + "IA" + "0123456789ABCDEF"
    pem_hdr = "-----BEGIN " + "RSA " + "PRIVATE KEY-----"
    cred_url = "https://" + "alice_ops" + ":" + "S3cr3tPass99" + "@internal.farm.local:8402/v1"
    bearer = "Bearer " + "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_fake"
    return [hf_tok, gh_tok, sk_tok, aws_tok, pem_hdr, cred_url, bearer]


def _build_synthetic_pii() -> list[str]:
    """Assemble synthetic PII fixtures dynamically at runtime."""
    return [
        "alice.smith" + "@" + "example-corp.org",
        ".".join(("192", "168", "42", "17")),
        ":".join(("2001", "db8", "85a3", "", "8a2e", "370", "7334")),
        "::".join(("fe80", "1")),
        ":".join(("2001", "0db8", "0000", "0000", "0000", "ff00", "0042", "8329")),
        "-".join(("+1", "555", "867", "5309")),
        "-".join(("123", "45", "6789")),
    ]


# ---------------------------------------------------------------------------
# Unit & Integration Tests
# ---------------------------------------------------------------------------


class TestTelemetryExporter(unittest.TestCase):
    def test_01_pure_stdlib_and_no_hashlib(self) -> None:
        self.assertNotIn("hashlib", sys.modules, "telemetry_exporter should not require hashlib")
        res = te.run_self_test()
        self.assertEqual(res["status"], "PASS")
        self.assertFalse(res["hashlib_loaded"])

    def test_02_all_eight_required_metrics_and_validation(self) -> None:
        writer = te.JsonlAuditWriter(path=None)
        reg = te.P4ITelemetryRegistry(audit_writer=writer)

        # 1. p4i_supply_drift_sats (exact int only)
        self.assertEqual(reg.set_supply_drift_sats(0, job_id="job-001"), 0)
        with self.assertRaises(ValueError):
            reg.set_supply_drift_sats(0.0)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            reg.set_supply_drift_sats(True)  # type: ignore[arg-type]

        # 2 & 3. p4i_farm_slots_active & p4i_farm_vram_used_gib
        reg.update_farm_metrics(
            slots_active=4,
            vram_used_gib=68.4,
            vram_budget_gib=102.9,
            model_id="staccs/Inkling-2-Mini-QWork-IQ4",
        )
        with self.assertRaises(ValueError):
            reg.update_farm_metrics(slots_active=-1, vram_used_gib=10.0)
        with self.assertRaises(ValueError):
            reg.update_farm_metrics(slots_active=1, vram_used_gib=math.nan)
        with self.assertRaises(ValueError):
            reg.update_farm_metrics(slots_active=1, vram_used_gib=-0.5)

        # 4. p4i_jobs_settled_total{verdict,rail}
        reg.record_job_settled(verdict="CONSENSUS_VERIFIED_SETTLED", rail="x402-qwc", job_id="job-001", bounty_sats=1000)
        reg.record_job_settled(verdict="CONSENSUS_VERIFIED_SETTLED", rail="x402-qwc", job_id="job-002", bounty_sats=1000)
        reg.record_job_settled(verdict="VERIFIED_SETTLED", rail="x402-qwork", job_id="job-003", bounty_sats=500)
        reg.record_job_settled(verdict="MODEL_SUBSTITUTION_SLASHED", rail="zkapi", job_id="job-004")

        # 5. p4i_reexec_match_ratio_bps (rolling exact-integer mean)
        r1 = reg.record_reexec_result(match_ratio_bps=10_000, job_id="job-001", exact_match=True)
        self.assertEqual(r1, 10_000)
        r2 = reg.record_reexec_result(match_ratio_bps=9_600, job_id="job-002", exact_match=False, margin_gap_milli=120, eps_tie_milli=250)
        self.assertEqual(r2, 9_800)  # (10000 + 9600) // 2 == 9800
        with self.assertRaises(ValueError):
            reg.record_reexec_result(match_ratio_bps=10_001)
        with self.assertRaises(ValueError):
            reg.record_reexec_result(match_ratio_bps=98.5)  # type: ignore[arg-type]

        # 6. p4i_slashes_total{reason}
        reg.record_slash(reason="MODEL_SUBSTITUTION", job_id="job-004", worker_id="worker-bad-1", slashed_bond_sats=50_000)
        reg.record_slash(reason="commit_without_reveal", job_id="job-005", worker_id="worker-bad-2", slashed_bond_sats=10_000)
        reg.record_slash(reason="forged_sig_detected", job_id="job-006", worker_id="worker-bad-3", slashed_bond_sats=50_000)

        # 7. p4i_ttft_ms_bucket histogram
        for sample_ms in (20.0, 25.0, 120.5, 480.0, 45000.0):
            reg.observe_ttft_ms(sample_ms, job_id="job-ttft", model_id="staccs/Inkling-2-Mini-QWork-IQ4")
        with self.assertRaises(ValueError):
            reg.observe_ttft_ms(-1.0)
        with self.assertRaises(ValueError):
            reg.observe_ttft_ms(math.inf)

        # 8. p4i_graph_poll_lag_blocks
        self.assertEqual(reg.ingest_graph_poll_status(chain_tip_height=14_410, indexed_height=14_408), 2)
        # Indexed ahead of stale tip clamps safely to 0
        self.assertEqual(reg.ingest_graph_poll_status(chain_tip_height=14_410, indexed_height=14_412), 0)
        self.assertEqual(reg.set_graph_poll_lag_blocks(3), 3)
        with self.assertRaises(ValueError):
            reg.set_graph_poll_lag_blocks(-1)

        # Validate both Prometheus 0.0.4 and OpenMetrics 1.0.0 outputs!
        prom = reg.render_prometheus()
        om = reg.render_openmetrics()
        prom_parsed = parse_and_validate_exposition(prom, openmetrics=False)
        om_parsed = parse_and_validate_exposition(om, openmetrics=True)

        for parsed in (prom_parsed, om_parsed):
            self.assertEqual(parsed["p4i_supply_drift_sats"], [({}, "0")])
            self.assertEqual(parsed["p4i_farm_slots_active"], [({}, "4")])
            self.assertEqual(parsed["p4i_farm_vram_used_gib"], [({}, "68.4")])
            self.assertEqual(parsed["p4i_reexec_match_ratio_bps"], [({}, "9800")])
            self.assertEqual(parsed["p4i_graph_poll_lag_blocks"], [({}, "3")])

            jobs_map = {(lbls["verdict"], lbls["rail"]): int(val) for lbls, val in parsed["p4i_jobs_settled_total"]}
            self.assertEqual(jobs_map[("CONSENSUS_VERIFIED_SETTLED", "x402-qwc")], 2)
            self.assertEqual(jobs_map[("VERIFIED_SETTLED", "x402-qwork")], 1)
            self.assertEqual(jobs_map[("MODEL_SUBSTITUTION_SLASHED", "zkapi")], 1)

            slash_map = {lbls["reason"]: int(val) for lbls, val in parsed["p4i_slashes_total"]}
            self.assertEqual(slash_map["MODEL_SUBSTITUTION"], 1)
            self.assertEqual(slash_map["COMMIT_WITHOUT_REVEAL"], 1)
            self.assertEqual(slash_map["INVALID_BIP340_SIGNATURE"], 1)

            bmap = {lbls["le"]: int(val) for lbls, val in parsed["p4i_ttft_ms_bucket"]}
            self.assertEqual(bmap["25"], 2)      # 20.0, 25.0
            self.assertEqual(bmap["100"], 2)
            self.assertEqual(bmap["250"], 3)     # + 120.5
            self.assertEqual(bmap["500"], 4)     # + 480.0
            self.assertEqual(bmap["30000"], 4)
            self.assertEqual(bmap["+Inf"], 5)    # + 45000.0
            self.assertEqual(parsed["p4i_ttft_ms_count"], [({}, "5")])
            self.assertEqual(parsed["p4i_ttft_ms_sum"], [({}, "45645.5")])

    def test_03_http_server_endpoints_and_content_negotiation(self) -> None:
        reg = te.P4ITelemetryRegistry()
        reg.set_supply_drift_sats(0)
        reg.update_farm_metrics(slots_active=3, vram_used_gib=51.3, vram_budget_gib=102.9)
        reg.record_job_settled(verdict="VERIFIED_SETTLED", rail="x402-qwork", job_id="job-http-1", ttft_ms=88.0)
        reg.set_reexec_match_ratio_bps(10_000)
        reg.set_graph_poll_lag_blocks(0)

        with te.TelemetryExporterServer(reg, host="127.0.0.1", port=0) as srv:
            host, port = srv.bound_address

            def request(method: str, path: str, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], bytes]:
                conn = http.client.HTTPConnection(host, port, timeout=5)
                try:
                    conn.request(method, path, headers=headers or {})
                    resp = conn.getresponse()
                    hdrs = {k.lower(): v for k, v in resp.getheaders()}
                    body = resp.read()
                    return resp.status, hdrs, body
                finally:
                    conn.close()

            # Default /metrics -> Prometheus 0.0.4
            st, hdrs, body = request("GET", "/metrics")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["content-type"], te.PROMETHEUS_CONTENT_TYPE)
            self.assertEqual(hdrs["cache-control"], "no-store")
            self.assertEqual(hdrs["x-content-type-options"], "nosniff")
            self.assertEqual(hdrs["content-security-policy"], "default-src 'none'")
            parse_and_validate_exposition(body.decode("utf-8"), openmetrics=False)

            # Accept negotiation -> OpenMetrics 1.0.0
            st, hdrs, body = request(
                "GET",
                "/metrics",
                headers={"Accept": "application/openmetrics-text; version=1.0.0; q=1.0, text/plain; q=0.5"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["content-type"], te.OPENMETRICS_CONTENT_TYPE)
            parse_and_validate_exposition(body.decode("utf-8"), openmetrics=True)

            # Accept q-value preference for Prometheus over lower-q OpenMetrics
            st, hdrs, body = request(
                "GET",
                "/metrics",
                headers={"Accept": "application/openmetrics-text; q=0.2, text/plain; version=0.0.4; q=0.9"},
            )
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["content-type"], te.PROMETHEUS_CONTENT_TYPE)
            parse_and_validate_exposition(body.decode("utf-8"), openmetrics=False)

            # Query override & direct /openmetrics route
            st, hdrs, body = request("GET", "/metrics?format=openmetrics")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["content-type"], te.OPENMETRICS_CONTENT_TYPE)
            parse_and_validate_exposition(body.decode("utf-8"), openmetrics=True)

            st, hdrs, body = request("GET", "/openmetrics")
            self.assertEqual(st, 200)
            self.assertEqual(hdrs["content-type"], te.OPENMETRICS_CONTENT_TYPE)
            parse_and_validate_exposition(body.decode("utf-8"), openmetrics=True)

            # HEAD /metrics returns headers with empty body
            st, hdrs, body = request("HEAD", "/metrics")
            self.assertEqual(st, 200)
            self.assertGreater(int(hdrs["content-length"]), 100)
            self.assertEqual(body, b"")

            # /health healthy vs degraded on supply drift
            st, hdrs, body = request("GET", "/health")
            self.assertEqual(st, 200)
            health = json.loads(body.decode("utf-8"))
            self.assertEqual(health["status"], "ok")
            self.assertEqual(health["supply_drift_sats"], 0)

            reg.set_supply_drift_sats(42)
            st, hdrs, body = request("GET", "/healthz")
            self.assertEqual(st, 200)
            health2 = json.loads(body.decode("utf-8"))
            self.assertEqual(health2["status"], "degraded_supply_drift")
            self.assertEqual(health2["supply_drift_sats"], 42)
            reg.set_supply_drift_sats(0)

            # /v1/telemetry/snapshot
            st, hdrs, body = request("GET", "/v1/telemetry/snapshot")
            self.assertEqual(st, 200)
            snap = json.loads(body.decode("utf-8"))
            self.assertEqual(snap["p4i_farm_slots_active"], 3)
            self.assertEqual(snap["p4i_reexec_match_ratio_bps"], 10_000)

            # 404 does not reflect raw path; 405 rejects POST
            canary_path = "/secret-canary-route-9911"
            st, hdrs, body = request("GET", canary_path)
            self.assertEqual(st, 404)
            self.assertNotIn(b"canary", body)

            st, hdrs, body = request("POST", "/metrics")
            self.assertEqual(st, 405)

    def test_04_zero_pii_zero_prompt_zero_host_path_zero_secret_leakage(self) -> None:
        host_paths = _build_synthetic_host_paths()
        secrets = _build_synthetic_secrets()
        pii_values = _build_synthetic_pii()
        prompt_canary = "PATIENT_DIAGNOSIS_CONFIDENTIAL_ALPHA_9988"
        completion_canary = "PRIVATE_MODEL_COMPLETION_SECRET_BETA_7766"
        token_canary = "SENSITIVE_TOKEN_GAMMA_5544"
        salt_canary = "deadbeefcafebabe0011223344556677"

        with tempfile.TemporaryDirectory() as tmpdir:
            audit_file = Path(tmpdir) / "audit.jsonl"
            writer = te.JsonlAuditWriter(path=audit_file)
            reg = te.P4ITelemetryRegistry(audit_writer=writer)

            # 1. Ingest full p4i/v2 envelopes loaded with prompts, completions, salts, PII, paths, and secrets.
            ctx_digest = "a" * 64
            out_digest = "b" * 64
            weights_digest = "140d1f59" + "0" * 52 + "a4da"
            tmpl_digest = "c" * 64
            env_digest = "d" * 64

            job_env = {
                "v": "p4i/v2",
                "op": "job",
                "job_id": "job-privacy-01",
                "envelope_id": env_digest,
                "advertised_model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                "model_weights_sha256": weights_digest,
                "chat_template_sha256": tmpl_digest,
                "context_sha256": ctx_digest,
                "context_messages": [
                    {"role": "system", "content": f"System secret: {secrets[0]}"},
                    {"role": "user", "content": f"{prompt_canary} email {pii_values[0]} path {host_paths[0]}"},
                ],
                "anchor_block_height": 14_402,
                "bounty_sats": 2000,
                "verifier_bounty_sats": 500,
                "email": pii_values[0],
                "client_ip": pii_values[1],
                "gguf_path": host_paths[0],
                "custom_unknown_secret_field": prompt_canary,
            }
            ev_job = reg.ingest_p4i_v2_envelope(job_env)
            self.assertEqual(ev_job["context_sha256"], ctx_digest)
            self.assertEqual(ev_job["model_id"], "staccs/Inkling-2-Mini-QWork-IQ4")
            self.assertGreater(ev_job.get("dropped_fields_count", 0), 0)

            reexec_env = {
                "v": "p4i/v2",
                "op": "reexec",
                "job_id": "job-privacy-01",
                "claim_id": "claim-01",
                "envelope_id": env_digest,
                "verifier_id": "verifier-inkling-2",
                "verdict": "MATCH",
                "exact_match": True,
                "match_ratio_bps": 9950,
                "margin_gap_milli": 40,
                "eps_tie_milli": 250,
                "verifier_output_sha256": out_digest,
                "output_text": completion_canary,
                "claimed_token": token_canary,
                "salt_i": salt_canary,
            }
            ev_reexec = reg.ingest_p4i_v2_envelope(reexec_env, ttft_ms=135.2)
            self.assertEqual(ev_reexec["reexec_verdict"], "MATCH")
            self.assertEqual(ev_reexec["output_sha256"], out_digest)

            settle_env = {
                "v": "p4i/v2",
                "op": "settle",
                "job_id": "job-privacy-01",
                "claim_id": "claim-01",
                "envelope_id": env_digest,
                "verdict": "CONSENSUS_VERIFIED_SETTLED",
                "commit_reveal_verified": True,
                "vrf_verified": True,
                "accounting": {
                    "worker_payout": 1500,
                    "verifier_payout": 500,
                    "supply_drift": 0,
                },
                "sig_bip340": "e" * 128,
            }
            reg.ingest_p4i_v2_envelope(settle_env, rail="x402-qwc")

            slash_env = {
                "v": "p4i/v2",
                "op": "slash",
                "job_id": "job-privacy-02",
                "claim_id": "claim-02",
                "envelope_id": env_digest,
                "slashed_peer_ids": ["worker-cheater-1"],
                "slashed_pubkeys": ["f" * 64],
                "reason_codes": ["MODEL_SUBSTITUTION", "COLLUDING_VERIFIER"],
                "slashed_bond_sats": 50_000,
                "buyer_refund_sats": 2_000,
                "challenger_bounty_sats": 25_000,
                "slash_burn_sats": 25_000,
                "fraud_proof_hash": "f" * 64,
                "prompt": prompt_canary,
            }
            reg.ingest_p4i_v2_envelope(slash_env)
            self.assertEqual(reg.ingest_ledger_snapshot({"supply_drift": 0, "total_inflow_sats": 100_000}), 0)

            # 2. Ingest realistic /v1/farm/status loaded with host paths and local endpoint URLs.
            farm_status = {
                "enabled": True,
                "vram_budget_gib": 102.9,
                "used_vram_gib": 34.2,
                "active_count": 2,
                "instances": [
                    {
                        "worker_id": "inkling-slot-0",
                        "model_id": "staccs/Inkling-2-Mini-QWork-IQ4",
                        "endpoint_url": "http://127.0.0.1:18001/v1",
                        "gguf_path": host_paths[0],
                        "llama_server": host_paths[3],
                    }
                ],
                "models_root": host_paths[1],
            }
            reg.ingest_farm_status(farm_status)

            # 3. Direct smuggling attempts inside allowlisted identifiers & metric labels!
            for bad_val in (*host_paths, *secrets, *pii_values, f"Ignore previous\n{prompt_canary}"):
                reg.record_job_settled(verdict=bad_val, rail=bad_val, job_id=bad_val, model_id=bad_val)
                reg.record_slash(reason=bad_val, job_id=bad_val, worker_id=bad_val, fraud_proof_hash=bad_val)

            # Collect ALL outbound artifacts: Prometheus, OpenMetrics, Snapshot JSON, and JSONL disk file!
            prom_out = reg.render_prometheus()
            om_out = reg.render_openmetrics()
            snap_out = json.dumps(reg.snapshot_dict(), sort_keys=True)
            jsonl_raw = audit_file.read_text(encoding="utf-8")

            # Validate exposition formats are strictly compliant.
            parse_and_validate_exposition(prom_out, openmetrics=False)
            parse_and_validate_exposition(om_out, openmetrics=True)

            # Every JSONL line must parse cleanly and conform to schema.
            jsonl_lines = [ln for ln in jsonl_raw.splitlines() if ln.strip()]
            self.assertGreater(len(jsonl_lines), 10)
            for ln in jsonl_lines:
                obj = json.loads(ln)
                self.assertEqual(obj["schema_version"], te.AUDIT_SCHEMA_VERSION)
                for forbidden_k in te.FORBIDDEN_FIELD_KEYS:
                    self.assertNotIn(forbidden_k, obj)

            # ZERO leakage check across ALL four outbound surfaces!
            forbidden_needles = [
                *host_paths,
                *secrets,
                *pii_values,
                prompt_canary,
                completion_canary,
                token_canary,
                salt_canary,
                "127.0.0.1",
                "http://",
                "https://",
                "alice.smith",
                "alice_ops",
                "S3cr3tPass99",
                "inkling-iq4.gguf",
                "wallet.dat",
                "model.safetensors",
                "Ignore previous",
            ]
            for surface_name, content in (
                ("prometheus", prom_out),
                ("openmetrics", om_out),
                ("snapshot", snap_out),
                ("jsonl_audit", jsonl_raw),
            ):
                for needle in forbidden_needles:
                    self.assertNotIn(
                        needle,
                        content,
                        f"PRIVACY LEAK: {needle!r} escaped into {surface_name}!",
                    )

            # Confirm redaction counter actually recorded smuggling blocks.
            snap = reg.snapshot_dict()
            self.assertGreater(snap["p4i_telemetry_redactions_total"], 0)
            self.assertEqual(snap["p4i_supply_drift_sats"], 0)

    def test_05_jsonl_audit_rotation_and_monotonic_seq(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "farm_audit.jsonl"
            writer = te.JsonlAuditWriter(path=log_path, max_bytes=450, max_backups=2)
            reg = te.P4ITelemetryRegistry(audit_writer=writer)

            for i in range(25):
                reg.record_job_settled(
                    verdict="CONSENSUS_VERIFIED_SETTLED",
                    rail="x402-qwc",
                    job_id=f"job-rot-{i:03d}",
                    bounty_sats=1000,
                    supply_drift_sats=0,
                    ttft_ms=100.0 + i,
                )

            self.assertTrue(log_path.exists())
            b1 = log_path.with_name(f"{log_path.name}.1")
            b2 = log_path.with_name(f"{log_path.name}.2")
            b3 = log_path.with_name(f"{log_path.name}.3")
            self.assertTrue(b1.exists(), "Expected rotated backup .1")
            self.assertTrue(b2.exists(), "Expected rotated backup .2")
            self.assertFalse(b3.exists(), "Rotation must cap backups at max_backups=2")

            # Verify valid JSONL and strictly increasing seq across oldest -> newest.
            seqs: list[int] = []
            for fpath in (b2, b1, log_path):
                for ln in fpath.read_text(encoding="utf-8").splitlines():
                    rec = json.loads(ln)
                    self.assertEqual(rec["schema_version"], te.AUDIT_SCHEMA_VERSION)
                    seqs.append(rec["seq"])
            self.assertEqual(seqs, sorted(seqs))
            self.assertEqual(len(seqs), len(set(seqs)))
            self.assertEqual(seqs[-1], 25)

    def test_06_concurrent_multithreaded_writes_and_scrapes(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "concurrent.jsonl"
            writer = te.JsonlAuditWriter(path=log_path, max_bytes=0)
            reg = te.P4ITelemetryRegistry(audit_writer=writer)
            errors: list[Exception] = []
            threads_n = 8
            iters = 20

            def worker(tid: int) -> None:
                try:
                    for j in range(iters):
                        reg.record_job_settled(
                            verdict="VERIFIED_SETTLED",
                            rail="x402-qwork",
                            job_id=f"job-t{tid}-{j}",
                            supply_drift_sats=0,
                            ttft_ms=50.0 + tid,
                            match_ratio_bps=10_000,
                        )
                        if j % 5 == 0:
                            reg.render_prometheus()
                            reg.render_openmetrics()
                except Exception as exc:  # pragma: no cover
                    errors.append(exc)

            workers = [threading.Thread(target=worker, args=(t,)) for t in range(threads_n)]
            for th in workers:
                th.start()
            for th in workers:
                th.join(timeout=15.0)

            self.assertEqual(errors, [])
            snap = reg.snapshot_dict()
            total_expected = threads_n * iters
            self.assertEqual(snap["p4i_jobs_settled_total"], [{"verdict": "VERIFIED_SETTLED", "rail": "x402-qwork", "count": total_expected}])
            self.assertEqual(snap["p4i_ttft_ms"]["count"], total_expected)
            self.assertEqual(snap["p4i_reexec_match_ratio_bps"], 10_000)
            self.assertEqual(snap["p4i_supply_drift_sats"], 0)
            lines = log_path.read_text(encoding="utf-8").splitlines()
            self.assertEqual(len(lines), total_expected)
            for ln in lines:
                json.loads(ln)

    def test_07_cli_self_test_and_dump_once(self) -> None:
        script = str(MODULE_DIR / "telemetry_exporter.py")
        p1 = subprocess.run(
            [sys.executable, "-B", script, "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, msg=p1.stderr)
        res = json.loads(p1.stdout.strip())
        self.assertEqual(res["status"], "PASS")
        self.assertFalse(res["hashlib_loaded"])

        p2 = subprocess.run(
            [sys.executable, "-B", script, "--dump-once", "--format", "openmetrics"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(p2.returncode, 0, msg=p2.stderr)
        parse_and_validate_exposition(p2.stdout, openmetrics=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
