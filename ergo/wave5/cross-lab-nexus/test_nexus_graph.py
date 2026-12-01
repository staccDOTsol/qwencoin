#!/usr/bin/env python3
"""Comprehensive verification suite for the Wave-5 Cross-Lab Knowledge Nexus.

Tests:
  1. Graph structural integrity (0 broken edges, 0 dangling nodes, 1 component,
     all 6 intersecting disciplines, all 8 core WIPs, all 5 waves linked,
     relative-paths-only enforcement, and negative integrity checks)
  2. Live cross-check of all 6 repository verification receipts and cross-receipt
     SHA-256 consensus on `model-qwencoin-circuits.safetensors`
  3. Shortest-path cross-discipline, cross-WIP, cross-wave, bridge, neighbor,
     and keyword search queries
  4. Mid-thought tool adapter (`query_cross_pollination_nexus`) across Amazon
     Ergo `<ctrl3>..<ctrl4>` (inline & CodeExecutor) and Qwen/Inkling
     `<tool_call>` (XML & JSON) dialects
  5. Deterministic JSON & Markdown (with Mermaid flowchart) export parity, CLI
     round-trip, pure-stdlib AST discipline, and strict OPSEC/hygiene audit
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PACK_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACK_DIR.parents[1]
if str(PACK_DIR) not in sys.path:
    sys.path.insert(0, str(PACK_DIR))

import nexus_graph as ng  # noqa: E402


class TestGraphIntegrity(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nexus = ng.CrossPollinationNexus(repo_root=REPO_ROOT)

    def test_zero_broken_edges_zero_dangling_nodes_single_component(self) -> None:
        val = self.nexus.validate_graph()
        self.assertTrue(val["passed"], f"Validation failed: {val}")
        self.assertEqual(val["broken_edges_count"], 0)
        self.assertEqual(val["dangling_nodes_count"], 0)
        self.assertEqual(val["connected_components"], 1)
        self.assertTrue(val["relative_paths_only"])
        self.assertEqual(val["required_paths_missing_count"], 0)

    def test_all_six_disciplines_represented_and_mutually_bridged(self) -> None:
        expected_disciplines = {
            "disc:formal-conservation-math",
            "disc:anti-extraction-mechanism-design",
            "disc:weight-resident-local-ai",
            "disc:epistemic-evidentiary-forensics",
            "disc:sovereign-key-collapse-crypto",
            "disc:hardware-sparse-compute-economics",
        }
        actual = {nid for nid, n in self.nexus.nodes.items() if n.kind == "discipline"}
        self.assertEqual(actual, expected_disciplines)

        matrix = self.nexus.cross_discipline_matrix()
        d_list = sorted(expected_disciplines)
        for i, d1 in enumerate(d_list):
            for d2 in d_list[i + 1 :]:
                self.assertGreater(
                    matrix[d1][d2],
                    0,
                    f"Missing cross-discipline bridge between {d1} and {d2}",
                )

    def test_all_eight_wips_and_five_waves_linked(self) -> None:
        expected_wips = {
            "wip:universal-models",
            "wip:aichat-fyi",
            "wip:cascades-lean",
            "wip:the-book",
            "wip:slot-ref-fee-eip-8429",
            "wip:toro-token-wrap",
            "wip:openzoo-lecore-ttfx",
            "wip:ouija-zeroknows-zkapi",
        }
        actual_wips = {nid for nid, n in self.nexus.nodes.items() if n.kind == "wip"}
        self.assertEqual(actual_wips, expected_wips)

        expected_waves = {f"wave:wave{i}" for i in range(1, 6)}
        actual_waves = {nid for nid, n in self.nexus.nodes.items() if n.kind == "wave"}
        self.assertEqual(actual_waves, expected_waves)

        for wid in sorted(expected_waves):
            lineage = self.nexus.wave_lineage(wid)
            self.assertTrue(lineage["found"])
            self.assertGreaterEqual(lineage["packs_count"], 4, f"{wid} should link >= 4 packs")

        # Wave 5 must include all 12 cross-pollination packs
        w5 = self.nexus.wave_lineage("wave:wave5")
        self.assertEqual(w5["packs_count"], 12)

        # Verify directed wave progression wave1 -> wave2 -> wave3 -> wave4 -> wave5
        w_path = self.nexus.shortest_path("wave:wave1", "wave:wave5", directed=True)
        self.assertIsNotNone(w_path)
        assert w_path is not None
        self.assertEqual(w_path["hops"], 4)
        self.assertEqual(
            [n["id"] for n in w_path["nodes"]],
            ["wave:wave1", "wave:wave2", "wave:wave3", "wave:wave4", "wave:wave5"],
        )

    def test_relative_path_guard_rejects_absolute_and_traversal(self) -> None:
        with self.assertRaises(ValueError):
            ng._normalize_relpath("/etc/passwd")
        with self.assertRaises(ValueError):
            ng._normalize_relpath("C:\\temp\\bad.json")
        with self.assertRaises(ValueError):
            ng._normalize_relpath("../outside/file.txt")
        self.assertEqual(ng._normalize_relpath("artifacts\\circuits-shard-receipt.json"), "artifacts/circuits-shard-receipt.json")

    def test_negative_broken_edge_and_dangling_node_detected(self) -> None:
        broken = ng.CrossPollinationNexus(repo_root=REPO_ROOT)
        broken.nodes["pack:orphan-node"] = ng.GraphNode(
            id="pack:orphan-node",
            kind="pack",
            label="Orphan Test Node",
            summary="Synthetic dangling node for negative integrity check.",
            status="RESEARCH_PROTOTYPE",
        )
        broken.edges.append(
            ng.GraphEdge(
                id="edge:999",
                source="pack:cross-lab-nexus",
                target="pack:nonexistent-target",
                relation="cross_pollinates",
                mechanism="Synthetic broken edge.",
            )
        )
        val = broken.validate_graph()
        self.assertFalse(val["passed"])
        self.assertEqual(val["broken_edges_count"], 1)
        self.assertEqual(val["dangling_nodes_count"], 1)
        self.assertGreater(val["connected_components"], 1)


class TestLiveReceiptsCrossCheck(unittest.TestCase):
    def test_all_six_live_receipts_pass_and_sha_consensus_holds(self) -> None:
        audit = ng.audit_live_receipts(REPO_ROOT)
        self.assertEqual(audit["total_receipts"], 6)
        self.assertEqual(audit["verified_receipts"], 6)
        self.assertTrue(audit["all_receipts_passed"], f"Receipt failures: {audit}")
        self.assertTrue(audit["cross_receipt_sha_consistent"])
        self.assertEqual(len(audit["cross_receipt_sha_sources"]), 4)
        self.assertEqual(audit["pinned_shard_sha256"], ng.PINNED_SHARD_SHA256)
        for rec in audit["receipts"]:
            self.assertTrue(rec["exists"], f"Missing receipt: {rec['relpath']}")
            self.assertTrue(rec["valid_json"], f"Invalid JSON: {rec['relpath']}")
            self.assertTrue(rec["passed"], f"Failed receipt checks: {rec}")

    def test_missing_receipts_detected_in_empty_root(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            audit = ng.audit_live_receipts(Path(td))
            self.assertEqual(audit["verified_receipts"], 0)
            self.assertFalse(audit["all_receipts_passed"])
            self.assertFalse(audit["cross_receipt_sha_consistent"])


class TestCrossDisciplineQueries(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nexus = ng.CrossPollinationNexus(repo_root=REPO_ROOT)

    def test_all_15_discipline_pairs_shortest_path(self) -> None:
        discs = sorted(nid for nid, n in self.nexus.nodes.items() if n.kind == "discipline")
        self.assertEqual(len(discs), 6)
        pair_count = 0
        for i, d1 in enumerate(discs):
            for d2 in discs[i + 1 :]:
                pair_count += 1
                path = self.nexus.shortest_path(d1, d2, directed=False)
                self.assertIsNotNone(path, f"No path from {d1} to {d2}")
                assert path is not None
                self.assertGreaterEqual(path["hops"], 1)
                self.assertEqual(path["nodes"][0]["id"], d1)
                self.assertEqual(path["nodes"][-1]["id"], d2)
        self.assertEqual(pair_count, 15)

    def test_multihop_cross_wip_and_cross_pack_paths(self) -> None:
        p1 = self.nexus.shortest_path("wip:the-book", "wip:toro-token-wrap")
        self.assertIsNotNone(p1)
        assert p1 is not None
        self.assertGreaterEqual(p1["hops"], 2)

        p2 = self.nexus.shortest_path("pack:dspark-nvme-prefetch", "pack:sovereign-id-collapse")
        self.assertIsNotNone(p2)
        assert p2 is not None
        self.assertGreaterEqual(p2["hops"], 2)

        p3 = self.nexus.shortest_path("receipt:live-local-ergo", "pack:lean-to-runtime-compiler")
        self.assertIsNotNone(p3)
        assert p3 is not None
        self.assertGreaterEqual(p3["hops"], 2)

        # Alias resolution & self-path
        p_self = self.nexus.shortest_path("cascades-lean", "wip:cascades-lean")
        self.assertIsNotNone(p_self)
        assert p_self is not None
        self.assertEqual(p_self["hops"], 0)

        # Unknown node returns None
        self.assertIsNone(self.nexus.shortest_path("wip:cascades-lean", "does-not-exist-xyz"))

    def test_bridges_neighbors_and_search(self) -> None:
        br = self.nexus.cross_discipline_bridges(
            "disc:formal-conservation-math",
            "disc:sovereign-key-collapse-crypto",
        )
        self.assertGreaterEqual(br["cross_pollination_edges_count"], 1)
        self.assertGreaterEqual(br["multi_discipline_nodes_count"], 2)
        self.assertIsNotNone(br.get("shortest_path"))

        nbrs = self.nexus.neighbors("pack:slashable-oracle-court")
        self.assertTrue(nbrs["found"])
        self.assertGreaterEqual(nbrs["degree"], 3)

        hits = self.nexus.search_nodes("merkle solvency nav", kind="pack", limit=5)
        self.assertGreaterEqual(len(hits), 1)
        self.assertEqual(hits[0]["id"], "pack:merkle-solvency-proof")


class TestMidThoughtToolAdapter(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.nexus = ng.CrossPollinationNexus(repo_root=REPO_ROOT)

    def test_ergo_ctrl3_ctrl4_inline_and_code_executor(self) -> None:
        ergo_trace = (
            "<ctrl1>Trace the shortest cross-discipline path from formal math to sovereign key collapse.\n"
            '<ctrl3>{"name":"query_cross_pollination_nexus","arguments":{'
            '"mode":"shortest_path",'
            '"source":"disc:formal-conservation-math",'
            '"target":"disc:sovereign-key-collapse-crypto"}}<ctrl4>\n'
            "<ctrl2>"
        )
        res_inline = ng.execute_midthought_text(ergo_trace, self.nexus, ergo_inline=True)
        self.assertEqual(res_inline["calls_detected"], 1)
        ex = res_inline["executions"][0]
        self.assertEqual(ex["dialect"], "ergo_ctrl3_ctrl4")
        self.assertTrue(ex["response"]["ok"])
        self.assertEqual(ex["response"]["access"], "read_only")
        self.assertFalse(ex["response"]["mutates_state"])
        self.assertTrue(ex["formatted_response"].startswith("<ctrl5>"))
        self.assertTrue(ex["formatted_response"].endswith("<ctrl6>"))

        res_exec = ng.execute_midthought_text(ergo_trace, self.nexus, ergo_inline=False)
        fmt = res_exec["executions"][0]["formatted_response"]
        self.assertTrue(fmt.startswith("CodeExecutor<ctrl0>"))
        self.assertTrue(fmt.endswith("<ctrl100>"))

    def test_qwen_xml_and_json_tool_calls(self) -> None:
        qwen_xml = (
            "<think>Audit live receipts and list Wave 5 packs.\n"
            "<tool_call><function=query_cross_pollination_nexus>"
            "<parameter=mode>receipts</parameter>"
            "</function></tool_call>\n"
            '<tool_call>{"name":"query_cross_pollination_nexus","arguments":{"mode":"wave","wave":"wave5"}}</tool_call>\n'
            "</think>"
        )
        res = ng.execute_midthought_text(qwen_xml, self.nexus)
        self.assertEqual(res["calls_detected"], 2)
        ex0, ex1 = res["executions"]
        self.assertEqual(ex0["dialect"], "qwen_xml_tool_call")
        self.assertTrue(ex0["response"]["ok"])
        self.assertTrue(ex0["response"]["result"]["all_receipts_passed"])
        self.assertTrue(ex0["formatted_response"].startswith("<tool_response>"))
        self.assertTrue(ex0["formatted_response"].endswith("</tool_response>"))

        self.assertEqual(ex1["dialect"], "qwen_json_tool_call")
        self.assertTrue(ex1["response"]["ok"])
        self.assertEqual(ex1["response"]["result"]["packs_count"], 12)

    def test_all_modes_and_error_guards(self) -> None:
        for payload in (
            {"mode": "summary"},
            {"mode": "search", "query": "quadratic ratchet", "limit": 5},
            {"mode": "bridges", "discipline_a": "disc:weight-resident-local-ai", "discipline_b": "disc:epistemic-evidentiary-forensics"},
            {"mode": "neighbors", "node_id": "wip:aichat-fyi"},
            {"mode": "wave", "wave": "wave:wave3"},
            {"mode": "receipts"},
        ):
            out = ng.query_cross_pollination_nexus(self.nexus, payload)
            self.assertTrue(out["ok"], f"Mode {payload['mode']} failed: {out}")

        bad_mode = ng.query_cross_pollination_nexus(self.nexus, {"mode": "delete_all"})
        self.assertFalse(bad_mode["ok"])

        bad_tool = ng.execute_midthought_text(
            '<ctrl3>{"name":"wallet_send","arguments":{"amount":1}}<ctrl4>',
            self.nexus,
        )
        self.assertEqual(bad_tool["calls_detected"], 1)
        self.assertFalse(bad_tool["executions"][0]["response"]["ok"])


class TestExportsCliAndOpsecHygiene(unittest.TestCase):
    def test_deterministic_exports_and_mermaid_syntax(self) -> None:
        nexus = ng.CrossPollinationNexus(repo_root=REPO_ROOT)
        with tempfile.TemporaryDirectory() as td:
            j1 = nexus.export_json(Path(td) / "g1.json")
            j2 = nexus.export_json(Path(td) / "g2.json")
            m1 = nexus.export_markdown(Path(td) / "m1.md")

            d1 = json.loads(j1.read_text(encoding="utf-8"))
            d2 = json.loads(j2.read_text(encoding="utf-8"))
            self.assertEqual(d1["graph_structure_fnv64a"], d2["graph_structure_fnv64a"])
            self.assertEqual(d1["nodes"], d2["nodes"])
            self.assertEqual(d1["edges"], d2["edges"])
            self.assertTrue(d1["validation"]["passed"])

            md = m1.read_text(encoding="utf-8")
            self.assertIn("```mermaid\nflowchart LR", md)
            self.assertIn("Formal Conservation Math", md)
            self.assertIn("SlotReferenceFee / EIP-8429 (Unmerged)", md)
            self.assertIn("query_cross_pollination_nexus", md)

        # Verify committed exports exist and stay synchronized with canonical structure
        committed_json = PACK_DIR / "CROSS-POLLINATION-GRAPH.json"
        committed_md = PACK_DIR / "CROSS-POLLINATION-MAP.md"
        self.assertTrue(committed_json.is_file(), "Missing committed CROSS-POLLINATION-GRAPH.json")
        self.assertTrue(committed_md.is_file(), "Missing committed CROSS-POLLINATION-MAP.md")
        loaded = json.loads(committed_json.read_text(encoding="utf-8"))
        self.assertEqual(loaded["graph_structure_fnv64a"], nexus.to_export_dict()["graph_structure_fnv64a"])
        self.assertTrue(loaded["validation"]["passed"])

    def test_cli_validate_and_shortest_path_subprocess(self) -> None:
        env = os.environ.copy()
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        p1 = subprocess.run(
            [sys.executable, "-B", str(PACK_DIR / "nexus_graph.py"), "--validate"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(p1.returncode, 0, p1.stderr or p1.stdout)
        val = json.loads(p1.stdout)
        self.assertTrue(val["passed"])

        p2 = subprocess.run(
            [
                sys.executable,
                "-B",
                str(PACK_DIR / "nexus_graph.py"),
                "--shortest-path",
                "wip:cascades-lean",
                "wip:ouija-zeroknows-zkapi",
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(p2.returncode, 0, p2.stderr or p2.stdout)
        sp = json.loads(p2.stdout)
        self.assertGreaterEqual(sp["hops"], 2)

    def test_pure_stdlib_ast_discipline(self) -> None:
        tree = ast.parse((PACK_DIR / "nexus_graph.py").read_text(encoding="utf-8"))
        stdlib_names = getattr(sys, "stdlib_module_names", set())
        imported: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name.split(".")[0])
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module.split(".")[0])
        non_stdlib = sorted(m for m in imported if m not in stdlib_names)
        self.assertEqual(non_stdlib, [], f"Non-stdlib imports detected: {non_stdlib}")
        self.assertNotIn("hashlib", imported)

    def test_strict_opsec_and_hygiene_scan(self) -> None:
        # 1. Zero __pycache__ / bytecode clutter
        clutter = [
            str(p.relative_to(PACK_DIR))
            for p in PACK_DIR.rglob("*")
            if (p.is_dir() and p.name == "__pycache__")
            or (p.is_file() and p.suffix.lower() in (".pyc", ".pyo"))
        ]
        self.assertEqual(clutter, [], f"Bytecode clutter found: {clutter}")

        # 2. Construct forbidden path, secret, private-term, and hype patterns dynamically
        local_path_patterns = [
            ("win_users", re.compile(r"[A-Za-z]:[\\/]+" + "Users" + r"[\\/]", re.I)),
            ("unix_home", re.compile(r"/(?:" + "Users" + "|" + "home" + r")/[A-Za-z0-9._-]+/")),
            ("agent_scratch", re.compile(r"\.gem" + r"ini[\\/]anti" + r"gravity", re.I)),
            ("priv_venv", re.compile("private" + "-qa", re.I)),
        ]
        secret_patterns = [
            ("hf_tok", re.compile(r"\bhf_[A-Za-z0-9]{20,}\b")),
            ("gh_tok", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
            ("aws_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
            ("pem_priv", re.compile("-----BEGIN " + r"(?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
            ("sk_tok", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{24,}\b")),
        ]
        private_and_hype_patterns = [
            ("personal_email", re.compile(r"\b[A-Za-z0-9._%+-]+@(?:gmail|yahoo|hotmail|icloud|protonmail|outlook)\.com\b", re.I)),
            ("priv_doc", re.compile(r"\b(?:" + "film" + "maker|" + "docu" + "mentary|" + "docu" + "series)\b", re.I)),
            ("priv_legal", re.compile(r"\b(?:" + "sub" + "poena|" + "depo" + "sition|" + "law" + "suit|" + "liti" + "gation|" + "indict" + "ment)\b", re.I)),
            ("hype_up", re.compile(r"\b(?:" + "floor only " + "goes up|" + "up-" + "only|" + "number go " + "up)\b", re.I)),
            ("hype_ret", re.compile(r"\b(?:" + "guaranteed " + "(?:yield|return|profit)|" + "paying their " + "holders|" + "buy " + "now|" + "to the " + "moon)\b", re.I)),
            ("hype_apr", re.compile(r"\b\d+(?:\.\d+)?%\s*(?:A" + r"PR|A" + r"PY|R" + r"OI)\b", re.I)),
            ("false_merged", re.compile(r"\b(?:EIP-8429\s*\(?\s*merged|merged\s+EIP-8429|SlotReferenceFee\s*\(?\s*merged|merged\s+SlotReferenceFee)\b", re.I)),
        ]

        all_patterns = local_path_patterns + secret_patterns + private_and_hype_patterns
        scanned = 0
        violations: list[str] = []
        for path in sorted(PACK_DIR.iterdir()):
            if not path.is_file() or path.suffix.lower() not in (".py", ".json", ".md"):
                continue
            scanned += 1
            text = path.read_text(encoding="utf-8")
            for label, pat in all_patterns:
                m = pat.search(text)
                if m:
                    violations.append(f"{path.name}:{label}:{m.group(0)!r}")

        self.assertGreaterEqual(scanned, 5, "Expected all 5 pack deliverables to be scanned")
        self.assertEqual(violations, [], f"OPSEC/hygiene violations: {violations}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
