#!/usr/bin/env python3
"""Comprehensive Test & Benchmark Suite for `lecore_forensic_index.py`.

Verifies and benchmarks:
  1. Unified 4-domain corpus completeness (8 cascades-lean modules, 18 the-book
     archetypes, all 145 aichat.fyi actions + 10 protocol rules, 18 synthetic incidents).
  2. Exact O(total tokens) inverted-postings BM25 parity & exact query-TF linearity.
  3. Dense bipolar MAP-I holographic VSA algebra (self-inverse binding, order-sensitive
     permutation, domain role unbinding, determinism, morphological OOV fallback).
  4. Top-3 recall >= 95% across 20 realistic multi-domain queries (unfiltered!).
  5. Build time (ms) and p95 query latency < 5 ms over 200 timed queries.
  6. Context token savings > 80% (including mid-thought tool-call overhead).
  7. Amazon Ergo (`<ctrl3>..<ctrl4>` inline + template) and Qwen/Inkling
     (`<tool_call>` JSON + XML) mid-thought adapters + CLI.
  8. Strict dependency, zero-hashlib subprocess, OPSEC, and bytecode-hygiene checks.
"""
from __future__ import annotations

import ast
import io
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import lecore_forensic_index as lfi  # noqa: E402


# 20 multi-domain benchmark queries (5 per domain), evaluated UNFILTERED across all 209 docs!
BENCHMARK_20_QUERIES: list[tuple[str, str, str]] = [
    # --- Domain (a): cascades_lean (5) ---
    (
        "when does LVR exceed fee burn during permanent trending price shock in CLMM",
        "LEAN-010",
        "cascades_lean",
    ),
    (
        "exact reserve conservation invariant for monotonic share wrapper mint redeem",
        "LEAN-005",
        "cascades_lean",
    ),
    (
        "how does 16 slot TWAP guard prevent flash loan recentering attacks",
        "LEAN-014",
        "cascades_lean",
    ),
    (
        "cyclic routing graph amplification hazard versus acyclic DAG schedule",
        "LEAN-004",
        "cascades_lean",
    ),
    (
        "quadratic same slot repetition surcharge zero penalty for single human tx",
        "LEAN-017",
        "cascades_lean",
    ),
    # --- Domain (b): the_book (5) ---
    (
        "asymmetric sell tax honeypot trapping retail buyers while buys pass",
        "BOOK-001",
        "the_book",
    ),
    (
        "thin single tick liquidity mirage collapsing on moderate sell order",
        "BOOK-002",
        "the_book",
    ),
    (
        "multiple wallets buying atomically in creation slot before public mempool",
        "BOOK-003",
        "the_book",
    ),
    (
        "near identical launch curve cosine similarity fingerprint automated templates",
        "BOOK-004",
        "the_book",
    ),
    (
        "wilson 95 percent confidence interval non attribution limits public ledger stats",
        "BOOK-018",
        "the_book",
    ),
    # --- Domain (c): aichat_fyi (5) ---
    (
        "export exchange write ahead log fence epoch and state hash",
        "AICHAT-ACT-108",
        "aichat_fyi",
    ),
    (
        "verify exchange solvency six bucket conservation unbacked credit zero",
        "AICHAT-ACT-107",
        "aichat_fyi",
    ),
    (
        "build non custodial 2 of 2 MuSig2 CSV unilateral escape transaction",
        "AICHAT-ACT-019",
        "aichat_fyi",
    ),
    (
        "mid thought policy read only auto execute versus write action approval gate",
        "AICHAT-RULE-002",
        "aichat_fyi",
    ),
    (
        "fetch 11x11 sovereign peg metals AMM matrix reserves and spot prices",
        "AICHAT-ACT-131",
        "aichat_fyi",
    ),
    # --- Domain (d): onchain_incidents (5) ---
    (
        "graph reply prompt injection lure attempting wallet_send or dumpprivkey quarantined",
        "INC-SYN-011",
        "onchain_incidents",
    ),
    (
        "first depositor 1 unit share donation drain blocked by min_initial_wrap",
        "INC-SYN-006",
        "onchain_incidents",
    ),
    (
        "protocol claiming decentralized immutable while single EOA holds upgrade key",
        "INC-SYN-009",
        "onchain_incidents",
    ),
    (
        "graph identity equivocation two heads signed bond and voucher stake burned",
        "INC-SYN-013",
        "onchain_incidents",
    ),
    (
        "circular three hop wash trading volume ring with near zero external inflow",
        "INC-SYN-017",
        "onchain_incidents",
    ),
]


def _naive_reference_bm25(
    docs: list[lfi.ForensicDocument],
    query: str,
    k1: float = 1.5,
    b: float = 0.75,
) -> np.ndarray:
    """Textbook O(N * |q|) reference BM25 with exact query-TF weighting."""
    doc_toks = [lfi.tokenize(d.bm25_text()) for d in docs]
    n = len(docs)
    avgdl = sum(len(t) for t in doc_toks) / max(n, 1)
    q_toks = lfi.tokenize(query)
    scores = np.zeros(n, dtype=np.float64)
    for qt in q_toks:
        df = sum(1 for toks in doc_toks if qt in toks)
        if df == 0:
            continue
        idf = math.log(1.0 + (n - df + 0.5) / (df + 0.5))
        for i, toks in enumerate(doc_toks):
            tf = toks.count(qt)
            if tf == 0:
                continue
            denom = tf + k1 * (1.0 - b + b * (len(toks) / avgdl))
            scores[i] += idf * (tf * (k1 + 1.0)) / denom
    return scores


def test_corpus_completeness(idx: lfi.LeCoreForensicIndex) -> None:
    stats = idx.stats()
    by_dom = stats["by_domain"]
    assert set(by_dom.keys()) == set(lfi.DOMAINS), f"Unexpected domains: {by_dom}"
    assert by_dom["cascades_lean"] >= 18
    assert by_dom["the_book"] >= 18
    assert by_dom["aichat_fyi"] == 155, f"Expected 145 actions + 10 rules = 155, got {by_dom['aichat_fyi']}"
    assert by_dom["onchain_incidents"] >= 18
    assert stats["total_documents"] == 209

    # Verify all 8 cascades-lean modules are covered
    lean_modules = {
        d.metadata.get("module")
        for d in idx.documents
        if d.domain == "cascades_lean"
    }
    required_8 = {
        "SingleTarget",
        "GraphSchedule",
        "YieldScaling",
        "UniversalBounds",
        "NonlinearCLMM",
        "NetLedger",
        "FullDynamics",
        "CompoundingAndLimits",
    }
    assert required_8.issubset(lean_modules), f"Missing Lean modules: {required_8 - lean_modules}"

    # Verify exact 145 aichat.fyi actions (111 read_only, 34 write, exact 7 categories)
    action_docs = [d for d in idx.documents if d.doc_id.startswith("AICHAT-ACT-")]
    assert len(action_docs) == 145
    ro_count = sum(1 for d in action_docs if d.metadata.get("access") == "read_only")
    wr_count = sum(1 for d in action_docs if d.metadata.get("access") == "write")
    assert ro_count == 111 and wr_count == 34, f"Expected 111/34, got {ro_count}/{wr_count}"
    cat_counts = Counter(d.metadata.get("category") for d in action_docs)
    expected_cats = {
        "weight_circuits": 21,
        "graph_social": 28,
        "ord_explorer": 29,
        "hashfun_markets": 14,
        "exchange_clob_perps": 38,
        "dex_amm_otc_swaps": 11,
        "e2ee_tor_transport": 4,
    }
    assert dict(cat_counts) == expected_cats, f"Category mismatch: {dict(cat_counts)}"

    # Verify all incident docs are explicitly marked synthetic
    inc_docs = [d for d in idx.documents if d.domain == "onchain_incidents"]
    assert all(d.metadata.get("synthetic") is True for d in inc_docs)
    print(f"  [PASS] corpus_completeness: {stats['total_documents']} docs across 4 domains (145 aichat actions: 111 RO / 34 WR)")


def test_exact_bm25_and_query_tf(idx: lfi.LeCoreForensicIndex) -> None:
    test_queries = [
        "lvr trending shock clmm",
        "lvr lvr lvr trending shock",
        "block-0 wilson confidence interval",
        "aichat_exchange_wal_export fence_epoch",
    ]
    for q in test_queries:
        got = idx.bm25_scores(q)
        ref = _naive_reference_bm25(idx.documents, q, k1=idx.k1, b=idx.b)
        max_diff = float(np.max(np.abs(got - ref)))
        assert max_diff < 1e-11, f"BM25 parity diff {max_diff} for query {q!r}"

    # Verify exact query-TF linearity: repeating a single term m times scales score by m
    s1 = idx.bm25_scores("lvr")
    s3 = idx.bm25_scores("lvr lvr lvr")
    assert float(s1.max()) > 0.0
    assert float(np.max(np.abs(s3 - 3.0 * s1))) < 1e-11
    print("  [PASS] exact_bm25_and_query_tf: parity < 1e-11 vs textbook O(N*|q|) ref & exact 3x qtf linearity")


def test_holographic_vsa_algebra(idx: lfi.LeCoreForensicIndex) -> None:
    dim = idx.vsa_dim
    a = lfi.generate_bipolar_vector("symbol_alpha", dim)
    b = lfi.generate_bipolar_vector("symbol_beta", dim)
    key = lfi.generate_bipolar_vector("role_key", dim)

    # 1. Exact self-inverse MAP-I binding/unbinding
    bound = lfi.vsa_bind(key, a)
    recovered = lfi.vsa_unbind(bound, key)
    assert abs(lfi.vsa_cosine(recovered, a) - 1.0) < 1e-6
    assert abs(lfi.vsa_cosine(bound, a)) < 0.2

    # 2. Non-commutative cyclic permutation sequence binding ("a then b" != "b then a")
    ab = lfi.vsa_bind(a, lfi.vsa_permute(b, 1))
    ba = lfi.vsa_bind(b, lfi.vsa_permute(a, 1))
    assert abs(lfi.vsa_cosine(ab, ba)) < 0.2

    # 3. Algebraic domain-role unbinding across all 4 domains
    sample_ids = ("LEAN-010", "BOOK-001", "AICHAT-ACT-108", "INC-SYN-011")
    for doc_id in sample_ids:
        doc = idx.documents[idx._doc_id_to_idx[doc_id]]
        resonances = idx.probe_domain_unbinding(doc_id)
        top_dom = max(resonances, key=resonances.get)
        assert top_dom == doc.domain, f"Unbinding failed for {doc_id}: {resonances}"

    # 4. Bit-identical determinism across independent builds
    idx2 = lfi.create_default_index(vsa_dim=dim)
    assert np.array_equal(idx.doc_vsa_matrix, idx2.doc_vsa_matrix)

    # 5. Morphological / OOV fuzzy VSA fallback (zero exact BM25 lexical overlap!)
    oov_queries = [
        ("honeypots selltax", {"BOOK-001", "INC-SYN-002"}),
        ("flashloaning recenterings", {"LEAN-014", "BOOK-013", "INC-SYN-005"}),
        ("sandwicher frontrunning", {"BOOK-007", "INC-SYN-007", "LEAN-017"}),
    ]
    for q, expected_set in oov_queries:
        bm = idx.bm25_scores(q)
        assert float(bm.max()) == 0.0, f"Expected pure OOV query for {q!r}, got max BM25 {bm.max()}"
        res = idx.query(q, top_k=3)
        hit_ids = {h.doc.doc_id for h in res.hits}
        assert hit_ids & expected_set, f"VSA OOV fallback missed {expected_set} for {q!r}: got {hit_ids}"

    print("  [PASS] holographic_vsa_algebra: exact unbind=1.0, order-sensitive permute, 4/4 domain unbind, 3/3 pure-OOV VSA fallback")


def benchmark_recall_latency_savings(idx: lfi.LeCoreForensicIndex) -> dict[str, float]:
    # 1. Measure fresh build time (median of 3 runs)
    build_times: list[float] = []
    for _ in range(3):
        fresh = lfi.LeCoreForensicIndex(lfi.build_default_corpus(), vsa_dim=idx.vsa_dim, auto_build=False)
        build_times.append(fresh.build())
    build_ms = float(np.median(build_times))

    # 2. Evaluate top-1 & top-3 recall + context savings across all 20 unfiltered queries
    top1_hits = 0
    top3_hits = 0
    savings_list: list[float] = []
    misses: list[str] = []

    for q, expected_id, expected_domain in BENCHMARK_20_QUERIES:
        res = idx.query(q, top_k=3)
        got_ids = [h.doc.doc_id for h in res.hits]
        if got_ids and got_ids[0] == expected_id:
            top1_hits += 1
        if expected_id in got_ids:
            top3_hits += 1
        else:
            misses.append(f"{expected_id} not in {got_ids} for {q!r}")
        savings_list.append(res.context_savings_pct)

        # Also check filtered recall per domain
        f_res = idx.query(q, top_k=3, domain=expected_domain)
        assert expected_id in [h.doc.doc_id for h in f_res.hits], (
            f"Filtered query missed {expected_id} in {expected_domain}"
        )

    top1_recall = (top1_hits / len(BENCHMARK_20_QUERIES)) * 100.0
    top3_recall = (top3_hits / len(BENCHMARK_20_QUERIES)) * 100.0
    avg_savings = float(np.mean(savings_list))
    min_savings = float(np.min(savings_list))

    assert top3_recall >= 95.0, f"Top-3 recall {top3_recall:.1f}% < 95%: {misses}"
    assert min_savings > 80.0, f"Min context savings {min_savings:.2f}% <= 80%"

    # 3. Latency benchmark: 200 queries (10 passes x 20 queries)
    latencies_ms: list[float] = []
    for _ in range(10):
        for q, _, _ in BENCHMARK_20_QUERIES:
            t0 = time.perf_counter()
            _ = idx.query(q, top_k=3)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

    p50_ms = float(np.percentile(latencies_ms, 50))
    p95_ms = float(np.percentile(latencies_ms, 95))
    p99_ms = float(np.percentile(latencies_ms, 99))
    max_ms = float(np.max(latencies_ms))
    assert p95_ms < 5.0, f"p95 query latency {p95_ms:.3f} ms >= 5.0 ms"

    metrics = {
        "build_time_ms": round(build_ms, 3),
        "p50_query_ms": round(p50_ms, 4),
        "p95_query_ms": round(p95_ms, 4),
        "p99_query_ms": round(p99_ms, 4),
        "max_query_ms": round(max_ms, 4),
        "top1_recall_pct": round(top1_recall, 1),
        "top3_recall_pct": round(top3_recall, 1),
        "top1_hits": top1_hits,
        "top3_hits": top3_hits,
        "total_queries": len(BENCHMARK_20_QUERIES),
        "avg_context_savings_pct": round(avg_savings, 2),
        "min_context_savings_pct": round(min_savings, 2),
        "full_corpus_tokens": idx.full_corpus_tokens,
    }
    print(
        f"  [PASS] benchmark_recall_latency_savings: build={metrics['build_time_ms']:.2f}ms, "
        f"p50={metrics['p50_query_ms']:.3f}ms, p95={metrics['p95_query_ms']:.3f}ms (<5ms), "
        f"top1={top1_hits}/20 ({top1_recall:.0f}%), top3={top3_hits}/20 ({top3_recall:.0f}% >=95%), "
        f"context_savings={avg_savings:.2f}% (min {min_savings:.2f}% >80%)"
    )
    return metrics


def test_mid_thought_adapters_and_cli(idx: lfi.LeCoreForensicIndex) -> None:
    adapter = lfi.MidThoughtMemoryAdapter(idx)

    # 1. Amazon Ergo inline mid-thought (<ctrl1>...<ctrl3>{...}<ctrl4> -> <ctrl5>...<ctrl6>)
    ergo_inline = (
        '<ctrl1>Need the exact CLMM trending shock LVR boundary before quoting LP risk.'
        '<ctrl3>{"name":"query_forensic_memory","arguments":{"query":"permanent trending shock LVR exceeds fee burn 8f","top_k":3}}<ctrl4>'
    )
    out_ergo = adapter.process_ergo_stream(ergo_inline, mode="inline")
    assert out_ergo["calls_executed"] == 1
    assert "<ctrl5>" in out_ergo["injected_stream"] and "<ctrl6>" in out_ergo["injected_stream"]
    ergo_ids = [r["doc_id"] for r in out_ergo["outputs"][0]["results"]]
    assert "LEAN-010" in ergo_ids
    assert out_ergo["outputs"][0]["latency_ms"] < 5.0
    assert out_ergo["outputs"][0]["context_savings_pct"] > 80.0

    # 2. Amazon Ergo native template multi-hop (CodeExecutor<ctrl0>...<ctrl100>Assistant<ctrl0><ctrl1>)
    ergo_tpl = (
        '<ctrl1>Check forensic archetype for hollow liquidity ladder.<ctrl2>'
        '<ctrl3>{"name":"query_forensic_memory","arguments":{"query":"hollow liquidity ladder single tick collapse","domain":"the_book","top_k":2}}<ctrl4>'
    )
    out_tpl = adapter.process_ergo_stream(ergo_tpl, mode="template")
    assert out_tpl["calls_executed"] == 1
    assert "CodeExecutor<ctrl0>" in out_tpl["injected_stream"]
    assert out_tpl["outputs"][0]["results"][0]["doc_id"] == "BOOK-002"
    assert "methodological_notice" in out_tpl["outputs"][0]

    # 3. Qwen JSON <tool_call> with chained multi-hop (2 calls in one thinking trace)
    qwen_json = (
        '<think>Let me inspect WAL export action and Graph prompt injection precedent.\n'
        '<tool_call>{"name":"query_forensic_memory","arguments":{"query":"aichat_exchange_wal_export state_hash","top_k":2}}</tool_call>\n'
        '<tool_call>{"name":"query_forensic_memory","arguments":{"query":"prompt injection wallet_send dumpprivkey quarantined","top_k":2}}</tool_call>'
    )
    out_qj = adapter.process_qwen_stream(qwen_json)
    assert out_qj["calls_executed"] == 2
    assert out_qj["injected_stream"].count("<tool_response>") == 2
    assert "AICHAT-ACT-108" in [r["doc_id"] for r in out_qj["outputs"][0]["results"]]
    assert "INC-SYN-011" in [r["doc_id"] for r in out_qj["outputs"][1]["results"]]
    assert "methodological_notice" in out_qj["outputs"][1]

    # 4. Qwen / Inkling XML <tool_call><function=...><parameter=...>
    qwen_xml = (
        "<think>Checking Block-0 creation slot cluster definition.\n"
        "<tool_call>\n"
        "<function=query_forensic_memory>\n"
        "<parameter=query>Block-0 bundled creation slot early buy ratio</parameter>\n"
        "<parameter=top_k>3</parameter>\n"
        "<parameter=domain>the_book</parameter>\n"
        "</function>\n"
        "</tool_call>"
    )
    out_qx = adapter.process_qwen_stream(qwen_xml)
    assert out_qx["calls_executed"] == 1
    assert out_qx["dialect"] == "qwen_xml"
    assert "BOOK-003" in [r["doc_id"] for r in out_qx["outputs"][0]["results"]]

    # 5. CLI smoke tests (schema, stats, query)
    for cli_args in (["--schema"], ["--stats"], ["-q", "SlotReferenceFee quadratic ratchet", "-k", "2"]):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = lfi.main(cli_args)
        assert rc == 0
        parsed = json.loads(buf.getvalue())
        assert isinstance(parsed, dict)

    print("  [PASS] mid_thought_adapters_and_cli: Ergo inline+template, Qwen JSON+XML multi-hop, methodological_notice, CLI")


def test_hygiene_and_opsec() -> None:
    # 1. Dependency discipline: stdlib + numpy only, zero hashlib / GPU / ML deps
    src_path = HERE / "lecore_forensic_index.py"
    tree = ast.parse(src_path.read_text(encoding="utf-8"))
    stdlib_names = set(sys.stdlib_module_names)
    forbidden = {"hashlib", "torch", "transformers", "sentence_transformers", "faiss", "openai", "requests", "sklearn"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    assert not (imported & forbidden), f"Forbidden import detected: {imported & forbidden}"
    non_stdlib = imported - stdlib_names
    assert non_stdlib <= {"numpy"}, f"Unexpected third-party imports: {non_stdlib}"

    # 2. Subprocess test with sys.modules['hashlib'] = None (pure zero-hashlib guarantee)
    poison_code = (
        "import sys; sys.modules['hashlib'] = None; "
        f"sys.path.insert(0, {str(HERE)!r}); "
        "import lecore_forensic_index as m; "
        "idx = m.create_default_index(); "
        "r = idx.query('NonlinearCLMM 8f trending shock', top_k=3); "
        "assert 'LEAN-010' in [h.doc.doc_id for h in r.hits]; "
        "assert sys.modules.get('hashlib') is None; "
        "print('ZERO_HASHLIB_OK')"
    )
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    proc = subprocess.run(
        [sys.executable, "-B", "-c", poison_code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0 and "ZERO_HASHLIB_OK" in proc.stdout, (
        f"Zero-hashlib subprocess failed: rc={proc.returncode}, out={proc.stdout}, err={proc.stderr}"
    )

    # 3. Scan all files in pack directory for local paths, secrets, and __pycache__
    assert not list(HERE.rglob("__pycache__")), "__pycache__ directory found"
    assert not list(HERE.rglob("*.pyc")), ".pyc file found"

    # Build patterns dynamically so this file itself never contains literal local-path strings
    win_users_re = re.compile(r"[A-Za-z]:[\\/]+" + "Us" + r"ers[\\/]", re.I)
    mac_users_re = re.compile(r"/" + "Us" + r"ers/[A-Za-z0-9._-]+/")
    gemini_re = re.compile(r"\.gem" + r"ini[\\/]antigravity[\\/](?:scratch|brain)", re.I)
    secret_res = [
        re.compile(r"\bhf_[A-Za-z0-9]{20,}\b"),
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
        re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b"),
    ]
    for p in HERE.iterdir():
        if p.is_file() and p.suffix.lower() in {".py", ".md", ".json", ".txt"}:
            txt = p.read_text(encoding="utf-8")
            assert not win_users_re.search(txt), f"Hardcoded Windows user path in {p.name}"
            assert not mac_users_re.search(txt), f"Hardcoded macOS user path in {p.name}"
            assert not gemini_re.search(txt), f"Hardcoded local scratch path in {p.name}"
            for srx in secret_res:
                assert not srx.search(txt), f"Secret-like pattern {srx.pattern} in {p.name}"

    print("  [PASS] hygiene_and_opsec: stdlib+numpy only, hashlib=None poison pass, 0 paths/secrets/pycache")


def main() -> int:
    print("Running leCore Zero-GPU Holographic BM25+VSA Forensic Index test & benchmark suite...")
    idx = lfi.create_default_index(vsa_dim=1024)
    test_corpus_completeness(idx)
    test_exact_bm25_and_query_tf(idx)
    test_holographic_vsa_algebra(idx)
    metrics = benchmark_recall_latency_savings(idx)
    test_mid_thought_adapters_and_cli(idx)
    test_hygiene_and_opsec()
    print("\nSUMMARY_JSON=" + json.dumps(metrics, sort_keys=True))
    print("ALL TESTS PASSED (6/6 suites).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
