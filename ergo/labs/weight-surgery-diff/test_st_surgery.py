#!/usr/bin/env python3
"""Comprehensive test suite for st_surgery.py (zero hardcoded user paths, 100% offline deterministic)."""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import st_surgery as st  # noqa: E402

REPO_ROOT = HERE.parents[1] if len(HERE.parents) >= 2 else HERE
CIRCUITS_SHARD = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
INSPECT_DIR = REPO_ROOT / "inspect"
ERGO_MXFP4_INDEX = INSPECT_DIR / "Amazon-FMR__Ergo" / "model.safetensors.index.json"
ERGO_BF16_INDEX = INSPECT_DIR / "Amazon-FMR__Ergo-bf16" / "model.safetensors.index.json"
ERGO_MXFP8_INDEX = INSPECT_DIR / "Amazon-FMR__Ergo-mxfp8" / "model.safetensors.index.json"

SCRIPT_PATH = HERE / "st_surgery.py"


def run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-B", str(SCRIPT_PATH), *args],
        capture_output=True,
        text=True,
        check=False,
    )


def write_synthetic_safetensors(
    path: Path,
    tensors: list[tuple[str, str, list[int], bytes]],
    *,
    metadata: dict[str, str] | None = None,
    align: int = 64,
    explicit_offsets: dict[str, tuple[int, int]] | None = None,
    trailing_garbage: bytes = b"",
    force_header_pad: int | None = None,
) -> Path:
    """Create a synthetic safetensors file (valid or deliberately malformed for audit tests)."""
    hdr: dict[str, Any] = {}
    if metadata:
        hdr["__metadata__"] = dict(metadata)

    cursor = 0
    payload_parts: list[bytes] = []
    for name, dtype, shape, raw in tensors:
        if explicit_offsets and name in explicit_offsets:
            s, e = explicit_offsets[name]
        else:
            s, e = cursor, cursor + len(raw)
            cursor = e
        hdr[name] = {"dtype": dtype, "shape": shape, "data_offsets": [s, e]}
        payload_parts.append(raw)

    raw_hdr = json.dumps(hdr, separators=(",", ":")).encode("utf-8")
    if force_header_pad is not None:
        pad = force_header_pad
    else:
        pad = (align - ((8 + len(raw_hdr)) % align)) % align
    padded_hdr = raw_hdr + (b" " * pad)

    with path.open("wb") as f:
        f.write(struct.pack("<Q", len(padded_hdr)))
        f.write(padded_hdr)
        for part in payload_parts:
            f.write(part)
        if trailing_garbage:
            f.write(trailing_garbage)
    return path


class _VirtualRangeServer:
    """Loopback HTTP server serving a virtual 17 GiB safetensors shard via HTTP 206 Range only."""

    VIRTUAL_SHARD_SIZE = 17 * 1024 * 1024 * 1024  # 17 GiB

    def __init__(self) -> None:
        # Construct a valid 64B-aligned header whose tensor offsets span the full 17 GiB virtual shard
        self.header_obj: dict[str, Any] = {
            "__metadata__": {"format": "pt", "virtual_shard": "17GiB-test"},
            "layers.0.attention.wq.weight": {
                "dtype": "BF16",
                "shape": [16384, 8192],  # 268,435,456 B
                "data_offsets": [0, 268435456],
            },
            "layers.0.mlp.experts.weight": {
                "dtype": "U8",
                "shape": [1],  # patched below to fill exact remaining virtual bytes
                "data_offsets": [268435456, 0],
            },
        }
        # First pass to determine exact padded header size -> then adjust final tensor to exact EOF
        raw_probe = json.dumps(self.header_obj, separators=(",", ":")).encode("utf-8")
        # Re-serialize iteratively until data_offset + payload == VIRTUAL_SHARD_SIZE
        # Start with approximate length
        remaining_bytes = self.VIRTUAL_SHARD_SIZE - 268435456 - 512
        for _ in range(4):
            self.header_obj["layers.0.mlp.experts.weight"]["shape"] = [remaining_bytes]
            self.header_obj["layers.0.mlp.experts.weight"]["data_offsets"] = [
                268435456,
                268435456 + remaining_bytes,
            ]
            raw = json.dumps(self.header_obj, separators=(",", ":")).encode("utf-8")
            pad = (64 - ((8 + len(raw)) % 64)) % 64
            data_offset = 8 + len(raw) + pad
            remaining_bytes = self.VIRTUAL_SHARD_SIZE - data_offset - 268435456

        raw = json.dumps(self.header_obj, separators=(",", ":")).encode("utf-8")
        pad = (64 - ((8 + len(raw)) % 64)) % 64
        self.padded_header = raw + (b" " * pad)
        self.prefix_bytes = struct.pack("<Q", len(self.padded_header)) + self.padded_header
        self.requests_log: list[dict[str, Any]] = []
        self._server: socketserver.TCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int = 0

    def __enter__(self) -> "_VirtualRangeServer":
        parent = self
        range_re = re.compile(r"^bytes=(\d+)-(\d+)$")

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt: str, *args: Any) -> None:
                return  # silence test output

            def do_GET(self) -> None:
                rng = self.headers.get("Range")
                parent.requests_log.append(
                    {
                        "path": self.path,
                        "range": rng,
                        "auth": self.headers.get("Authorization"),
                    }
                )
                if self.path == "/redirect-shard.safetensors":
                    self.send_response(302)
                    self.send_header("Location", f"http://127.0.0.1:{parent.port}/virtual-17gb.safetensors")
                    self.end_headers()
                    return

                if self.path == "/no-range-huge.safetensors":
                    # Simulates a broken server ignoring Range and trying to send 17 GiB HTTP 200
                    self.send_response(200)
                    self.send_header("Content-Length", str(parent.VIRTUAL_SHARD_SIZE))
                    self.send_header("Content-Type", "application/octet-stream")
                    self.end_headers()
                    return

                if self.path != "/virtual-17gb.safetensors":
                    self.send_response(404)
                    self.end_headers()
                    return

                if not rng:
                    self.send_response(400)
                    self.end_headers()
                    return

                m = range_re.match(rng.strip())
                if not m:
                    self.send_response(416)
                    self.end_headers()
                    return
                start, end = int(m.group(1)), int(m.group(2))
                if end >= len(parent.prefix_bytes):
                    # Refuse to ever serve payload bytes in this test!
                    self.send_response(403)
                    self.end_headers()
                    return

                chunk = parent.prefix_bytes[start : end + 1]
                self.send_response(206)
                self.send_header("Content-Range", f"bytes {start}-{end}/{parent.VIRTUAL_SHARD_SIZE}")
                self.send_header("Content-Length", str(len(chunk)))
                self.send_header("Content-Type", "application/octet-stream")
                self.end_headers()
                self.wfile.write(chunk)

        class ReusableHTTPServer(http.server.ThreadingHTTPServer):
            allow_reuse_address = True

        self._server = ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._server.server_address[1]
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *exc_info: Any) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3.0)

    def url(self, path: str) -> str:
        return f"http://127.0.0.1:{self.port}{path}"


class TestRemoteRangePeek(unittest.TestCase):
    def test_hf_uri_resolution(self) -> None:
        self.assertEqual(
            st.resolve_remote_url("hf://Amazon-FMR/Ergo-mxfp8/model-00001-of-00065.safetensors"),
            "https://huggingface.co/Amazon-FMR/Ergo-mxfp8/resolve/main/model-00001-of-00065.safetensors",
        )
        self.assertEqual(
            st.resolve_remote_url("hf://org/repo@v1.2/sub/shard.safetensors"),
            "https://huggingface.co/org/repo/resolve/v1.2/sub/shard.safetensors",
        )
        with self.assertRaises(st.SurgeryError):
            st.resolve_remote_url("hf://bad-uri-no-file")

    def test_remote_range_peek_virtual_17gb_shard(self) -> None:
        with _VirtualRangeServer() as srv:
            url = srv.url("/virtual-17gb.safetensors")
            hdr = st.read_remote_header(url, timeout=5.0)
            self.assertTrue(hdr.is_remote)
            self.assertEqual(hdr.requests_made, 2)
            self.assertEqual(hdr.file_size, srv.VIRTUAL_SHARD_SIZE)
            self.assertEqual(hdr.header_len, len(srv.padded_header))
            self.assertEqual(hdr.bytes_transferred, 8 + len(srv.padded_header))
            self.assertLess(hdr.bytes_transferred, 4096)  # Tiny header, NEVER 17 GiB!
            self.assertEqual(hdr.tensor_count, 2)
            self.assertEqual(hdr.data_offset % 64, 0)

            # Verify exact 2 HTTP Range requests
            self.assertEqual(len(srv.requests_log), 2)
            self.assertEqual(srv.requests_log[0]["range"], "bytes=0-7")
            self.assertEqual(
                srv.requests_log[1]["range"],
                f"bytes=8-{7 + len(srv.padded_header)}",
            )

            # Audit remote 17 GiB shard directly without downloading!
            report = st.audit_alignment(hdr, simd_align=64)
            self.assertTrue(report.passed)
            self.assertTrue(report.data_offset_aligned)
            self.assertTrue(report.natural_dtype_aligned)
            self.assertTrue(report.zero_overlaps)
            self.assertTrue(report.contiguous_coverage)
            self.assertEqual(report.eof_delta_bytes, 0)

            # CLI remote peek JSON test
            proc = run_cli("peek", url, "--json")
            self.assertEqual(proc.returncode, 0, proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["mode"], "remote-range")
            self.assertEqual(data["requests_made"], 2)
            self.assertEqual(data["file_size"], srv.VIRTUAL_SHARD_SIZE)

    def test_remote_redirect_preserves_range(self) -> None:
        with _VirtualRangeServer() as srv:
            hdr = st.read_remote_header(srv.url("/redirect-shard.safetensors"), timeout=5.0)
            self.assertEqual(hdr.tensor_count, 2)
            self.assertEqual(hdr.file_size, srv.VIRTUAL_SHARD_SIZE)

    def test_remote_http_200_huge_aborts_immediately(self) -> None:
        with _VirtualRangeServer() as srv:
            proc = run_cli("peek", srv.url("/no-range-huge.safetensors"))
            self.assertEqual(proc.returncode, 2)
            self.assertIn("aborting", proc.stderr.lower())


class TestSyntheticAuditAndDiff(unittest.TestCase):
    def test_audit_detects_all_failure_modes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)

            # 1. Valid baseline
            valid = write_synthetic_safetensors(
                d / "valid.safetensors",
                [
                    ("a.weight", "F32", [16], b"\x00" * 64),
                    ("b.scale", "U64", [2], b"\x01" * 16),
                    ("c.tag", "U8", [5], b"hello"),
                ],
                metadata={"k": "v"},
                align=64,
            )
            rep = st.audit_alignment(st.read_local_header(valid))
            self.assertTrue(rep.passed)
            self.assertEqual(run_cli("audit-align", str(valid)).returncode, 0)

            # 2. Misaligned data_offset (not multiple of 64)
            bad_hdr = write_synthetic_safetensors(
                d / "bad_hdr.safetensors",
                [("a.weight", "F32", [16], b"\x00" * 64)],
                force_header_pad=1,  # almost certainly misaligned mod 64; verify below
            )
            if st.read_local_header(bad_hdr).data_offset % 64 == 0:
                bad_hdr = write_synthetic_safetensors(
                    d / "bad_hdr.safetensors",
                    [("a.weight", "F32", [16], b"\x00" * 64)],
                    force_header_pad=2,
                )
            rep_hdr = st.audit_alignment(st.read_local_header(bad_hdr))
            self.assertFalse(rep_hdr.passed)
            self.assertFalse(rep_hdr.data_offset_aligned)
            self.assertEqual(run_cli("audit-align", str(bad_hdr)).returncode, 1)

            # 3. Natural dtype misalignment: 1-byte U8 followed immediately by 8-byte U64
            bad_nat = write_synthetic_safetensors(
                d / "bad_nat.safetensors",
                [
                    ("a.byte", "U8", [1], b"\x07"),
                    ("b.u64", "U64", [1], b"\x00" * 8),
                ],
                align=64,
            )
            rep_nat = st.audit_alignment(st.read_local_header(bad_nat))
            self.assertFalse(rep_nat.passed)
            self.assertFalse(rep_nat.natural_dtype_aligned)
            self.assertEqual(len(rep_nat.unaligned_natural), 1)
            self.assertEqual(run_cli("audit-align", str(bad_nat)).returncode, 1)

            # 4. Overlapping offsets
            bad_ov = write_synthetic_safetensors(
                d / "bad_ov.safetensors",
                [
                    ("a", "F32", [16], b"\x00" * 64),
                    ("b", "F32", [16], b"\x00" * 32),
                ],
                explicit_offsets={"a": (0, 64), "b": (32, 96)},
                align=64,
            )
            rep_ov = st.audit_alignment(st.read_local_header(bad_ov))
            self.assertFalse(rep_ov.passed)
            self.assertFalse(rep_ov.zero_overlaps)
            self.assertEqual(len(rep_ov.overlaps), 1)

            # 5. Gap between tensors
            bad_gap = write_synthetic_safetensors(
                d / "bad_gap.safetensors",
                [
                    ("a", "F32", [16], b"\x00" * 64),
                    ("b", "F32", [16], b"\x00" * 128),
                ],
                explicit_offsets={"a": (0, 64), "b": (128, 192)},
                align=64,
            )
            rep_gap = st.audit_alignment(st.read_local_header(bad_gap))
            self.assertFalse(rep_gap.passed)
            self.assertFalse(rep_gap.contiguous_coverage)
            self.assertGreaterEqual(len(rep_gap.gaps), 1)

            # 6. Trailing garbage bytes past EOF
            bad_eof = write_synthetic_safetensors(
                d / "bad_eof.safetensors",
                [("a", "F32", [16], b"\x00" * 64)],
                trailing_garbage=b"\xff" * 16,
                align=64,
            )
            rep_eof = st.audit_alignment(st.read_local_header(bad_eof))
            self.assertFalse(rep_eof.passed)
            self.assertFalse(rep_eof.contiguous_coverage)
            self.assertEqual(rep_eof.eof_delta_bytes, 16)

            # 7. Shape/dtype byte length mismatch
            bad_sz = write_synthetic_safetensors(
                d / "bad_sz.safetensors",
                [("a", "F32", [16], b"\x00" * 32)],  # F32[16] needs 64B, only 32B
                align=64,
            )
            rep_sz = st.audit_alignment(st.read_local_header(bad_sz))
            self.assertFalse(rep_sz.passed)
            self.assertFalse(rep_sz.size_integrity_ok)

    def test_synthetic_diff_and_graft_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            left = write_synthetic_safetensors(
                d / "left.safetensors",
                [
                    ("shared.same", "F32", [16], b"\x11" * 64),
                    ("shared.dtype", "F32", [16], b"\x22" * 64),
                    ("shared.bytes", "U8", [8], b"AAAAAAAA"),
                    ("only.left", "I32", [4], b"\x00" * 16),
                ],
                metadata={"ver": "1"},
            )
            right = write_synthetic_safetensors(
                d / "right.safetensors",
                [
                    ("shared.same", "F32", [16], b"\x11" * 64),
                    ("shared.dtype", "BF16", [16], b"\x22" * 32),
                    ("shared.bytes", "U8", [8], b"BBBBBBBB"),
                    ("only.right", "I16", [8], b"\x01" * 16),
                ],
                metadata={"ver": "2"},
            )

            # Header-only diff sees dtype/nbytes change on shared.dtype, not byte change on shared.bytes
            diff_hdr = st.diff_targets(left, right)
            self.assertTrue(diff_hdr["has_differences"])
            self.assertEqual(diff_hdr["summary"]["added"], 1)
            self.assertEqual(diff_hdr["summary"]["removed"], 1)
            self.assertEqual(diff_hdr["summary"]["changed"], 1)

            # --hash-data also detects shared.bytes payload mutation!
            diff_hash = st.diff_targets(left, right, hash_data=True)
            self.assertEqual(diff_hash["summary"]["changed"], 2)
            changed_names = {c["name"] for c in diff_hash["changed"]}
            self.assertEqual(changed_names, {"shared.dtype", "shared.bytes"})

            # CLI --fail-on-diff exits 1 on differing files, 0 on identical file
            self.assertEqual(run_cli("diff", str(left), str(right), "--fail-on-diff").returncode, 1)
            self.assertEqual(run_cli("diff", str(left), str(left), "--fail-on-diff", "--hash-data").returncode, 0)

            # Graft conflict under default --on-conflict error exits 1
            out_conflict = d / "conflict.safetensors"
            proc_err = run_cli("graft", str(left), str(right), "-o", str(out_conflict))
            self.assertEqual(proc_err.returncode, 1)
            self.assertFalse(out_conflict.exists())

            # Graft with --on-conflict right succeeds and uses right's bytes for shared.bytes
            out_right = d / "right_wins.safetensors"
            proc_ok = run_cli("graft", str(left), str(right), "-o", str(out_right), "--on-conflict", "right", "--verify")
            self.assertEqual(proc_ok.returncode, 0, proc_ok.stderr)
            h_out = st.read_local_header(out_right)
            self.assertEqual(h_out.tensor_count, 5)
            with out_right.open("rb") as f:
                t = h_out.tensors["shared.bytes"]
                f.seek(t.abs_start)
                self.assertEqual(f.read(t.nbytes), b"BBBBBBBB")

            # Synthetic index diff with shard reassignment
            idx1 = d / "a.safetensors.index.json"
            idx2 = d / "b.safetensors.index.json"
            idx1.write_text(
                json.dumps(
                    {
                        "metadata": {"total_size": 1000},
                        "weight_map": {
                            "layers.0.w": "model-00001.safetensors",
                            "layers.1.w": "model-00001.safetensors",
                            "layers.2.old": "model-00002.safetensors",
                        },
                    }
                ),
                encoding="utf-8",
            )
            idx2.write_text(
                json.dumps(
                    {
                        "metadata": {"total_size": 1200},
                        "weight_map": {
                            "layers.0.w": "model-00001.safetensors",
                            "layers.1.w": "model-00002.safetensors",
                            "layers.3.new": "model-00003.safetensors",
                        },
                    }
                ),
                encoding="utf-8",
            )
            idiff = st.diff_targets(idx1, idx2)
            self.assertEqual(idiff["mode"], "index")
            self.assertEqual(idiff["summary"]["added"], 1)
            self.assertEqual(idiff["summary"]["removed"], 1)
            self.assertEqual(idiff["summary"]["shard_changed"], 1)
            self.assertEqual(idiff["shard_changed"][0]["name"], "layers.1.w")
            self.assertEqual(idiff["summary"]["added_shards"], ["model-00003.safetensors"])

            # Cross-mode diff (safetensors vs index.json)
            cdiff = st.diff_targets(left, idx1)
            self.assertEqual(cdiff["mode"], "cross")
            self.assertEqual(cdiff["summary"]["left_tensors"], 4)
            self.assertEqual(cdiff["summary"]["right_tensors"], 3)

    def test_cli_error_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            # Missing file -> exit 2
            self.assertEqual(run_cli("peek", str(d / "does_not_exist.safetensors")).returncode, 2)

            # Corrupt binary -> exit 2
            corrupt = d / "corrupt.safetensors"
            corrupt.write_bytes(b"\x01\x02\x03")
            self.assertEqual(run_cli("peek", str(corrupt)).returncode, 2)

            # Valid file for remaining checks
            src = write_synthetic_safetensors(d / "src.safetensors", [("a.x", "F32", [16], b"\x00" * 64)])

            # Non-power-of-2 alignment -> exit 2
            self.assertEqual(run_cli("audit-align", str(src), "--align", "48").returncode, 2)

            # Extract with no matching prefix -> exit 1
            self.assertEqual(
                run_cli("extract", str(src), "-o", str(d / "empty.safetensors"), "--prefix", "nonexistent.*").returncode,
                1,
            )

            # Refuse in-place overwrite -> exit 2
            self.assertEqual(run_cli("extract", str(src), "-o", str(src), "--prefix", "a.*").returncode, 2)

            # Graft with only 1 source -> exit 2
            self.assertEqual(run_cli("graft", str(src), "-o", str(d / "out.safetensors")).returncode, 2)


@unittest.skipUnless(CIRCUITS_SHARD.is_file(), "Unified circuits shard not present in workspace")
class TestRealCircuitsShard(unittest.TestCase):
    def test_local_peek_252_tensors(self) -> None:
        hdr = st.read_local_header(CIRCUITS_SHARD)
        self.assertEqual(hdr.tensor_count, 252)
        self.assertEqual(hdr.file_size, 529_619_912)
        self.assertEqual(hdr.header_len, 26_424)
        self.assertEqual(hdr.data_offset, 26_432)
        self.assertEqual(hdr.data_offset % 64, 0)
        self.assertEqual(hdr.total_tensor_bytes, 529_593_480)
        self.assertEqual(hdr.bytes_transferred, 26_432)
        self.assertLess(hdr.elapsed_ms, 50.0)

        proc = run_cli("peek", str(CIRCUITS_SHARD), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["tensor_count"], 252)
        self.assertEqual(summary["dtypes"]["I16"]["count"], 72)
        self.assertEqual(summary["dtypes"]["I32"]["count"], 99)
        self.assertEqual(summary["dtypes"]["F32"]["count"], 67)
        self.assertEqual(summary["dtypes"]["U8"]["count"], 9)
        self.assertEqual(summary["dtypes"]["U64"]["count"], 5)
        self.assertEqual(summary["namespaces"]["qwork.v1"]["count"], 72)
        self.assertEqual(summary["namespaces"]["sha256"]["count"], 164)
        self.assertEqual(summary["namespaces"]["qwencoin.aichat_fyi"]["count"], 16)

    def test_audit_align_circuits_shard(self) -> None:
        proc = run_cli("audit-align", str(CIRCUITS_SHARD), "--require-64b-prefix", "qwork.v1.*", "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        rep = json.loads(proc.stdout)
        self.assertTrue(rep["passed"])
        self.assertTrue(rep["data_offset_aligned"])
        self.assertTrue(rep["natural_dtype_aligned"])
        self.assertTrue(rep["zero_overlaps"])
        self.assertTrue(rep["contiguous_coverage"])
        self.assertTrue(rep["size_integrity_ok"])
        self.assertEqual(rep["eof_delta_bytes"], 0)
        self.assertEqual(rep["namespace_alignment"]["qwork.v1"]["simd_aligned"], 72)

        # Strict mode checks every individual tensor for 64B alignment -> exits 1
        strict_proc = run_cli("audit-align", str(CIRCUITS_SHARD), "--strict-all-tensors")
        self.assertEqual(strict_proc.returncode, 1)

    def test_extract_aichat_16_and_full_252_graft_roundtrip_byte_parity(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            aichat_out = d / "aichat_only.safetensors"
            rest_out = d / "rest_236.safetensors"
            rebuilt_out = d / "rebuilt_252.safetensors"

            # 1. Extract qwencoin.aichat_fyi.* (16 tensors)
            p_ext1 = run_cli(
                "extract",
                str(CIRCUITS_SHARD),
                "-o",
                str(aichat_out),
                "--prefix",
                "qwencoin.aichat_fyi.*",
                "--verify",
                "--json",
            )
            self.assertEqual(p_ext1.returncode, 0, p_ext1.stderr)
            r1 = json.loads(p_ext1.stdout)
            self.assertEqual(r1["tensor_count"], 16)
            self.assertTrue(r1["audit_passed"])
            self.assertTrue(r1["data_offset_aligned"])
            self.assertTrue(r1["natural_dtype_aligned"])
            self.assertTrue(r1["verified_parity"])
            self.assertEqual(r1["simd_multiple_aligned"], r1["simd_multiple_tensors"])

            # Optional numpy check on extracted U64 tensor if numpy is available
            if st._np is not None:
                arr = st.load_tensor_numpy(aichat_out, "qwencoin.aichat_fyi.bech32_consts.u64")
                self.assertEqual(arr.shape, (2,))
                self.assertEqual(int(arr[0]), 1)
                self.assertEqual(int(arr[1]), 0x2BC830A3)  # Bech32m constant!

            # 2. Extract complement (236 tensors: qwork.v1.* + sha256.*)
            p_ext2 = run_cli(
                "extract",
                str(CIRCUITS_SHARD),
                "-o",
                str(rest_out),
                "--exclude-prefix",
                "qwencoin.aichat_fyi.*",
                "--json",
            )
            self.assertEqual(p_ext2.returncode, 0, p_ext2.stderr)
            r2 = json.loads(p_ext2.stdout)
            self.assertEqual(r2["tensor_count"], 236)
            self.assertTrue(r2["audit_passed"])

            # 3. Graft both disjoint shards back into a unified 252-tensor shard
            p_graft = run_cli(
                "graft",
                str(rest_out),
                str(aichat_out),
                "-o",
                str(rebuilt_out),
                "--verify",
                "--json",
            )
            self.assertEqual(p_graft.returncode, 0, p_graft.stderr)
            rg = json.loads(p_graft.stdout)
            self.assertEqual(rg["tensor_count"], 252)
            self.assertTrue(rg["audit_passed"])
            self.assertTrue(rg["data_offset_aligned"])
            self.assertTrue(rg["natural_dtype_aligned"])
            self.assertTrue(rg["verified_parity"])
            # Alignment-optimal layout aligns ALL 120 64B-multiple tensors (up from 72 in original!)
            self.assertEqual(rg["simd_multiple_aligned"], rg["simd_multiple_tensors"])
            self.assertEqual(rg["simd_multiple_aligned"], 120)

            # 4. Audit rebuilt shard including qwork.v1.* 64B SIMD guarantee
            p_aud = run_cli("audit-align", str(rebuilt_out), "--require-64b-prefix", "qwork.v1.*")
            self.assertEqual(p_aud.returncode, 0, p_aud.stderr)

            # 5. Exact byte-for-byte SHA-256 diff vs original 252-tensor shard -> ZERO differences!
            p_diff = run_cli(
                "diff",
                str(CIRCUITS_SHARD),
                str(rebuilt_out),
                "--hash-data",
                "--fail-on-diff",
                "--json",
            )
            self.assertEqual(p_diff.returncode, 0, p_diff.stderr)
            dres = json.loads(p_diff.stdout)
            self.assertFalse(dres["has_differences"])
            self.assertEqual(dres["summary"]["left_tensors"], 252)
            self.assertEqual(dres["summary"]["right_tensors"], 252)
            self.assertEqual(dres["summary"]["added"], 0)
            self.assertEqual(dres["summary"]["removed"], 0)
            self.assertEqual(dres["summary"]["changed"], 0)
            self.assertEqual(dres["summary"]["unchanged"], 252)
            self.assertEqual(dres["summary"]["byte_delta"], 0)


@unittest.skipUnless(
    ERGO_MXFP4_INDEX.is_file() and ERGO_BF16_INDEX.is_file(),
    "Ergo index JSONs not present in workspace",
)
class TestRealErgoIndexDiff(unittest.TestCase):
    def test_diff_ergo_mxfp4_vs_ergo_bf16(self) -> None:
        proc = run_cli("diff", str(ERGO_MXFP4_INDEX), str(ERGO_BF16_INDEX), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["mode"], "index")
        self.assertTrue(res["has_differences"])

        s = res["summary"]
        self.assertEqual(s["left_tensors"], 1275)
        self.assertEqual(s["right_tensors"], 1149)
        self.assertEqual(s["added"], 0)
        self.assertEqual(s["removed"], 126)
        self.assertEqual(s["shard_changed"], 0)
        self.assertEqual(s["unchanged"], 1149)
        self.assertEqual(s["left_shards"], 65)
        self.assertEqual(s["right_shards"], 65)
        self.assertEqual(s["left_total_size"], 625_993_710_592)
        self.assertEqual(s["right_total_size"], 2_215_668_481_024)
        self.assertEqual(s["byte_delta"], 1_589_674_770_432)

        # Verify collapsed architectural pattern summary catches both 63-layer MXFP scale groups
        patterns = {p["pattern"]: p["count"] for p in res["removed_patterns"]}
        self.assertEqual(
            patterns,
            {
                "layers.<N>.feed_forward.down_proj_scale": 63,
                "layers.<N>.feed_forward.up_proj_scale": 63,
            },
        )

        # CLI --fail-on-diff exits 1
        fail_proc = run_cli("diff", str(ERGO_MXFP4_INDEX), str(ERGO_BF16_INDEX), "--fail-on-diff")
        self.assertEqual(fail_proc.returncode, 1)

    @unittest.skipUnless(ERGO_MXFP8_INDEX.is_file(), "Ergo-mxfp8 index JSON not present")
    def test_diff_ergo_mxfp4_vs_ergo_mxfp8(self) -> None:
        proc = run_cli("diff", str(ERGO_MXFP4_INDEX), str(ERGO_MXFP8_INDEX), "--json")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertEqual(res["summary"]["added"], 0)
        self.assertEqual(res["summary"]["removed"], 0)
        self.assertEqual(res["summary"]["shard_changed"], 0)
        self.assertEqual(res["summary"]["unchanged"], 1275)
        self.assertFalse(res["has_tensor_differences"])
        self.assertTrue(res["has_metadata_differences"])
        self.assertEqual(res["summary"]["right_total_size"], 1_167_159_589_888)

        # Peek on index.json works too
        peek_proc = run_cli("peek", str(ERGO_MXFP8_INDEX), "--json")
        self.assertEqual(peek_proc.returncode, 0, peek_proc.stderr)
        pjson = json.loads(peek_proc.stdout)
        self.assertEqual(pjson["kind"], "safetensors_index")
        self.assertEqual(pjson["tensor_count"], 1275)
        self.assertEqual(pjson["shard_count"], 65)


if __name__ == "__main__":
    unittest.main(verbosity=2)
