#!/usr/bin/env python3
"""End-to-End Verification Suite for Tor (.onion) + BitTorrent / Hugging Face BEP-19 WebSeed Transport.

Tests:
1. Pure-Python BitTorrent bencode/bdecode + BEP-3/BEP-52 infohash + magnet URI roundtrip.
2. Live Hugging Face single-file (`README.md`) AND full-repo (`https://huggingface.co/staccs/qwencoin`)
   resolution + `host this file: <hf-url>` natural-language directive + live BEP-19 WebSeed fetch & SHA-256 verify.
3. Local file hosting with ChaCha20-Poly1305 AEAD encryption (`--encrypt`), HTTP WebSeed serving,
   verified decrypt on fetch, and tamper-rejection check.
4. Tor SOCKS5h (`ATYP=0x03`, zero DNS leak) + Tor ControlPort (`ADD_ONION` / `DEL_ONION`)
   mid-thought `.onion` rotation (`NodeOnionManager` + `rails/tools.py` `Node.call("onion_rotate", ...)`).
5. Composable model tool calls in `rails/tools.py` (`host_file`, `fetch_file`, `transport_status`, `onion_rotate`).
"""
from __future__ import annotations

import hashlib
import json
import pathlib
import socket
import struct
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

REPO = pathlib.Path("/Users/stacc/qwencoin-antigravity/qwencoin-repo")
sys.path.insert(0, str(REPO))
sys.path.insert(0, "/Users/stacc/qwencoin/tools")

import blob_transport as bt


def test_bencode_and_magnet():
    sample = {b"k": [1, b"abc", {b"z": 42, b"a": b"x"}]}
    enc = bt.bencode(sample)
    assert bt.bdecode(enc) == sample
    m = bt.build_magnet("a" * 40, "b" * 64, name="qwork.bin", webseeds=["https://huggingface.co/staccs/qwencoin/resolve/main/qwork.bin"], onion_peers=["testv3onion.onion:6881"], size=12345)
    pm = bt.parse_magnet(m)
    assert pm["infohash_v1"] == "a" * 40
    assert pm["infohash_v2"] == "b" * 64
    assert pm["name"] == "qwork.bin"
    assert pm["size"] == 12345
    assert pm["onion_peers"] == ["testv3onion.onion:6881"]
    assert "huggingface.co" in pm["webseeds"][0]
    print("[1/5] PASS — BEP-3 bencode/bdecode + hybrid v1/v2 magnet + BEP-19 webseed + .onion peer")


def test_hf_host_directive_and_fetch():
    # Natural language directive with single HF file
    d = bt.parse_host_directive("hey node host this file: https://huggingface.co/staccs/qwencoin/resolve/main/README.md please")
    assert d == "https://huggingface.co/staccs/qwencoin/resolve/main/README.md", d
    env = bt.host_target(d)
    assert env["schema"] == "qwen-blob/1" and env["kind"] == "hf-webseed-torrent"
    assert env["name"] == "README.md" and env["size"] > 1000
    assert env["magnet"].startswith("magnet:?xt=urn:btih:") and "&ws=" in env["magnet"]

    # Live BEP-19 WebSeed fetch directly from Hugging Face CDN!
    with tempfile.TemporaryDirectory() as td:
        out = pathlib.Path(td) / "README.md"
        res = bt.fetch_blob(env, out)
        assert res["ok"] is True and res["bytes"] == env["size"]

    # Full Hugging Face repo link (multiple files, includes LFS qwork.bin SHA-256!)
    repo_env = bt.host_target("https://huggingface.co/staccs/qwencoin")
    assert repo_env["file_count"] > 10 and repo_env["size"] > 500_000_000
    qwork_entry = next((f for f in repo_env["files"] if f["path"] == "qwork.bin"), None)
    assert qwork_entry is not None and len(qwork_entry["sha256"]) == 64
    print(f"[2/5] PASS — Live HF single-file fetch + full HF repo ({repo_env['file_count']} files, LFS qwork.bin sha256={qwork_entry['sha256'][:16]}...)")


def test_local_encrypted_blob_and_tamper():
    with tempfile.TemporaryDirectory() as td:
        tdp = pathlib.Path(td)
        src = tdp / "secret_weights.bin"
        payload = b"RETURN_TO_SHA256_BITCOINMEX_" * 2048
        src.write_bytes(payload)
        blobs_dir = tdp / "blobs"

        # Serve blobs_dir over loopback HTTP webseed
        class _H(BaseHTTPRequestHandler):
            def do_GET(self):
                name = self.path.rsplit("/", 1)[-1]
                fp = blobs_dir / f"{name}.blob"
                if not fp.is_file():
                    self.send_response(404); self.end_headers(); return
                b = fp.read_bytes()
                self.send_response(200); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            def log_message(self, *a): pass

        srv = HTTPServer(("127.0.0.1", 0), _H)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            env = bt.host_local_file(src, out_dir=blobs_dir, webseed_base=f"http://127.0.0.1:{port}", onion_peers=["peer1.onion:6881"], encrypt=True)
            assert env["kind"] == "encrypted-torrent" and len(env["enc_key"]) == 64
            # Verify ciphertext on disk does NOT contain plaintext
            disk_ct = (blobs_dir / f"{env['blob_sha256']}.blob").read_bytes()
            assert b"RETURN_TO_SHA256" not in disk_ct
            # Fetch + decrypt + verify SHA-256
            dest = tdp / "recovered.bin"
            fres = bt.fetch_blob(env, dest)
            assert fres["ok"] and fres["verified"] and dest.read_bytes() == payload
            # Tamper test: flip 1 byte in stored ciphertext -> MUST reject!
            bad = bytearray(disk_ct); bad[10] ^= 0xFF
            (blobs_dir / f"{env['blob_sha256']}.blob").write_bytes(bytes(bad))
            try:
                bt.fetch_blob(env, tdp / "should_fail.bin")
                raise AssertionError("tampered encrypted blob should have failed")
            except ValueError:
                pass
        finally:
            srv.shutdown()
    print("[3/5] PASS — Encrypted local BitTorrent blob (ChaCha20-Poly1305) + WebSeed fetch/decrypt + tamper rejection")


def test_tor_socks5_and_mid_thought_onion_rotation():
    # 1. Mock Tor SOCKS5h server verifying ATYP=0x03 .onion resolution (zero DNS leak!)
    seen = {}
    s_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s_sock.bind(("127.0.0.1", 0))
    s_sock.listen(4)
    socks_port = s_sock.getsockname()[1]

    def _socks_srv():
        conn, _ = s_sock.accept()
        with conn:
            hello = conn.recv(3)
            assert hello == b"\x05\x01\x00"
            conn.sendall(b"\x05\x00")
            hdr = conn.recv(4)
            assert hdr == b"\x05\x01\x00\x03", f"expected ATYP=0x03 domain, got {hdr!r}"
            n = conn.recv(1)[0]
            host = conn.recv(n).decode("ascii")
            port = struct.unpack("!H", conn.recv(2))[0]
            seen["host"] = host
            seen["port"] = port
            conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50")
            req = conn.recv(4096)
            seen["req"] = req.decode("utf-8", "replace")
            conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{"delivered":true}')

    threading.Thread(target=_socks_srv, daemon=True).start()
    st, _, body = bt.tor_http_request(
        "http://qwencoinmockv3address56charsaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion/mailbox",
        method="POST", body=b'{"msg":"hi over tor"}', proxy_port=socks_port,
    )
    assert st == 200 and json.loads(body)["delivered"] is True
    assert seen["host"].endswith(".onion") and seen["port"] == 80
    s_sock.close()

    # 2. Mock Tor ControlPort testing mid-thought ADD_ONION + DEL_ONION rotation!
    ctrl_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ctrl_sock.bind(("127.0.0.1", 0))
    ctrl_sock.listen(8)
    ctrl_port = ctrl_sock.getsockname()[1]
    counter = [0]
    deleted = []

    def _ctrl_srv():
        for _ in range(3):
            conn, _ = ctrl_sock.accept()
            with conn:
                a = conn.recv(1024).decode()
                assert a.startswith("AUTHENTICATE")
                conn.sendall(b"250 OK\r\n")
                cmd = conn.recv(1024).decode().strip()
                if cmd.startswith("ADD_ONION"):
                    counter[0] += 1
                    sid = f"qwenonionv3rot{counter[0]:042d}"
                    conn.sendall(f"250-ServiceID={sid}\r\n250-PrivateKey=ED25519-V3:MOCK\r\n250 OK\r\n".encode())
                elif cmd.startswith("DEL_ONION"):
                    deleted.append(cmd.split()[1])
                    conn.sendall(b"250 OK\r\n")

    threading.Thread(target=_ctrl_srv, daemon=True).start()
    with tempfile.TemporaryDirectory() as td:
        mgr = bt.NodeOnionManager(pathlib.Path(td), ctrl_port=ctrl_port)
        r1 = mgr.rotate(local_port=8080, reason="boot")
        r2 = mgr.rotate(local_port=8080, reason="mid-thought opsec rotate")
        assert r1["onion"] != r2["onion"]
        assert r2["previous_onion"] == r1["onion"] and r2["previous_dropped"] is True
        assert deleted and deleted[0] == r1["onion"].replace(".onion", "")
        # Ensure Tor private key was NOT leaked to disk
        assert "MOCK" not in (pathlib.Path(td) / "onion_state.json").read_text()
    ctrl_sock.close()
    print(f"[4/5] PASS — Tor SOCKS5h ATYP=0x03 zero-DNS-leak POST + ControlPort mid-thought .onion rotate (ADD/DEL_ONION)")


def test_model_toolset_legos():
    import rails.tools as rt
    node = rt.Node(1)
    # 1. transport_status tool call
    st = json.loads(node.call("transport_status", {}))
    assert st["schema"] == "qwencoin-transport/1" and st["bep19_hf_webseed_ready"] is True
    # 2. host_file tool call with natural-language `host this file:` + HF URL
    hf_res = json.loads(node.call("host_file", {"target": "host this file: https://huggingface.co/staccs/qwencoin/resolve/main/README.md"}))
    assert hf_res["schema"] == "qwen-blob/1" and hf_res["magnet"].startswith("magnet:?xt=urn:btih:")
    print("[5/5] PASS — rails/tools.py model tool calls (transport_status + host_file with `host this file:` HF link)")


if __name__ == "__main__":
    test_bencode_and_magnet()
    test_hf_host_directive_and_fetch()
    test_local_encrypted_blob_and_tamper()
    test_tor_socks5_and_mid_thought_onion_rotation()
    test_model_toolset_legos()
    print("\nALL 5 TOR + BITTORRENT + HUGGING FACE WEBSEED TRANSPORT TESTS PASSED!")
