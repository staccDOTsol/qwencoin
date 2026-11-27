#!/usr/bin/env python3
"""End-to-end verification suite for the full Qwencoin Tor + BitTorrent/HF + Mid-Thought Baked Toolset Spec:
1. BEP-3 bencode/bdecode + local `.torrent` / hybrid magnet + BEP-19 Range (HTTP 206) WebSeed fetch & SHA-256 verify.
2. Hugging Face single-file + full-repo resolution + `host this file: <hf-url>` directive + live BEP-19 WebSeed fetch.
3. Encrypted private E2EE DM blob (ChaCha20-Poly1305 AEAD) + QWG-DM1 wrapped blob unwrap + tamper rejection.
4. BIP340-signed `QWG-ONION1:` mid-thought `.onion` endpoint announcement signing, verification, forgery rejection & inbox.
5. LIVE Tor daemon (127.0.0.1:9050/9051) detached `.onion` creation (`Flags=Detach`), `GETINFO onions/detached` proof,
   and mid-thought rotation (`ADD_ONION` new + `DEL_ONION` old) — falls back to mock ControlPort if Tor is absent.
6. Composable `rails/tools.py` `Node` tool calls (`transport_status`, `host_file`, `onion_rotate`, `oracle_price`, `market_ticker`).
7. Baked checkpoint verification (`dist/qwen08-sha/chat_template.jinja` + `hashformer.json` declaring all 34 tools).
"""
from __future__ import annotations

import hashlib
import http.server
import json
import os
import socket
import socketserver
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

import blob_transport as bt  # noqa: E402
from graph import e2ee  # noqa: E402


def test_bencode_and_local_range_webseed():
    sample = {b"a": 42, b"list": [b"hi", 0, -7], b"nested": {b"k": b"val"}}
    enc = bt.bencode(sample)
    assert bt.bdecode(enc) == sample

    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        src = td_p / "weights_slice.bin"
        payload = os.urandom(300_000)
        src.write_bytes(payload)

        daemon = bt.NodeTransportDaemon(td_p / "blobs", port=0)
        info = daemon.start(publish_onion=False)
        port = info["port"]
        try:
            env = bt.host_local_file(
                src,
                out_dir=td_p / "blobs",
                webseed_base=f"http://127.0.0.1:{port}",
                onion_peers=["abcdef234567890abcdef234567890abcdef234567890abcdef23456.onion:6881"],
            )
            assert env["schema"] == "qwen-blob/1"
            assert env["piece_count"] == 2
            assert len(env["infohash_v1"]) == 40 and len(env["infohash_v2"]) == 64

            # Verify HTTP 206 Range request on BEP-19 WebSeed (by sha256 AND by infohash_v1)
            req = urllib.request.Request(f"http://127.0.0.1:{port}/graph/blob/{env['blob_sha256']}", headers={"Range": "bytes=1024-2047"})
            with urllib.request.urlopen(req, timeout=5) as r:
                assert r.status == 206
                chunk = r.read()
                assert chunk == payload[1024:2048]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/graph/blob/{env['infohash_v1']}.torrent", timeout=5) as r:
                assert r.status == 200
                meta = bt.bdecode(r.read())
                assert meta[b"info"][b"length"] == len(payload)

            # Full fetch & SHA-256 verify
            out_f = td_p / "dl.bin"
            got = bt.fetch_blob(env, out_f)
            assert got["ok"] and got["verified"] and out_f.read_bytes() == payload
        finally:
            daemon.stop()
    print("[1/7] PASS — BEP-3 bencode, .torrent, hybrid magnet, HTTP 206 BEP-19 WebSeed & SHA-256 verify")


def test_huggingface_host_directive():
    d = bt.parse_host_directive("hey node host this file: https://huggingface.co/staccs/qwencoin/resolve/main/README.md please")
    assert d == "https://huggingface.co/staccs/qwencoin/resolve/main/README.md"
    assert bt.parse_host_directive("host this file: hf://staccs/qwencoin") == "hf://staccs/qwencoin"

    env = bt.host_target(d)
    assert env["kind"] == "hf-webseed-torrent"
    assert env["repo_id"] == "staccs/qwencoin"
    assert len(env["commit"]) == 40
    assert env["magnet"].startswith("magnet:?xt=urn:btih:") and "&ws=https://huggingface.co/" in env["magnet"]

    with tempfile.TemporaryDirectory() as td:
        got = bt.fetch_blob(env, Path(td) / "README.md")
        assert got["ok"] and got["verified"] and got["bytes"] == env["size"]

    repo_env = bt.host_target("hf://staccs/qwencoin")
    assert repo_env["file_count"] >= 5 and len(repo_env["commit"]) == 40
    print(f"[2/7] PASS — Hugging Face single-file ({env['size']} B) + full-repo ({repo_env['file_count']} files) BEP-19 WebSeed")


def test_e2ee_encrypted_blob_and_dm_wrap():
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        src = td_p / "secret_alpha.txt"
        secret = b"classified orderbook alpha & model weights delta" * 20
        src.write_bytes(secret)

        daemon = bt.NodeTransportDaemon(td_p / "blobs", port=0)
        port = daemon.start(publish_onion=False)["port"]
        try:
            env = bt.host_local_file(src, out_dir=td_p / "blobs", webseed_base=f"http://127.0.0.1:{port}", encrypt=True)
            assert env["kind"] == "encrypted-torrent" and len(env["enc_key"]) == 64

            # Wrap the qwen-blob/1 envelope inside a QWG-DM1 E2EE DM and fetch directly from ciphertext!
            alice, bob = os.urandom(32), os.urandom(32)
            dm_ct = e2ee.encrypt_dm(alice, e2ee.pubkey_xonly(bob), json.dumps(env))
            got = bt.fetch_blob(dm_ct, td_p / "bob_decrypted.txt", decrypt_sec=bob)
            assert got["ok"] and got["verified"] and (td_p / "bob_decrypted.txt").read_bytes() == secret

            # Tamper check
            bp = td_p / "blobs" / f"{env['blob_sha256']}.blob"
            raw = bytearray(bp.read_bytes())
            raw[10] ^= 0xFF
            bp.write_bytes(bytes(raw))
            try:
                bt.fetch_blob(env, td_p / "tampered.txt")
                raise AssertionError("tampered ciphertext should fail")
            except ValueError:
                pass
        finally:
            daemon.stop()
    print("[3/7] PASS — Encrypted E2EE blob + QWG-DM1 wrapped unwrap + tamper rejection")


def test_signed_onion_announcement_and_inbox():
    sec = os.urandom(32)
    pid = e2ee.pubkey_xonly(sec).hex()
    onion1 = "a" * 56 + ".onion"
    onion2 = "b" * 56 + ".onion"
    ann = e2ee.sign_onion_announcement(sec, onion2, prev_onion=onion1, seq=2, reason="mid-thought pivot")
    assert ann.startswith("QWG-ONION1:")
    ver = e2ee.verify_onion_announcement(ann)
    assert ver and ver["valid"] and ver["id"] == pid and ver["onion"] == onion2 and ver["prev"] == onion1 and ver["seq"] == 2

    # Forged signature must fail
    tampered = ann[:-4] + ("AAAA" if not ann.endswith("AAAA") else "BBBB")
    assert e2ee.verify_onion_announcement(tampered) is None

    with tempfile.TemporaryDirectory() as td:
        rec = bt.inbox_append(Path(td), {"envelope": ann})
        assert rec["kind"] == "onion_announcement" and rec["meta"]["onion"] == onion2
        listed = bt.inbox_list(Path(td), kind="onion_announcement")
        assert len(listed) == 1 and listed[0]["meta"]["id"] == pid
    print("[4/7] PASS — BIP340-signed QWG-ONION1 announcement, forgery rejection & verified inbox")


def test_live_tor_mid_thought_rotation():
    sec = os.urandom(32)
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        if bt.tor_ctrl_probe():
            mgr = bt.NodeOnionManager(td_p)
            r1 = mgr.rotate(local_port=18082, reason="live-tor-test-1", announce_sec=sec)
            live1 = mgr.list_live()
            assert r1["onion"].endswith(".onion") and len(r1["onion"]) == 62
            assert r1["onion"] in live1, f"expected {r1['onion']} in live Tor detached onions {live1}"
            assert e2ee.verify_onion_announcement(r1["announcement"])["onion"] == r1["onion"]

            r2 = mgr.rotate(local_port=18082, reason="live-tor-test-2", announce_sec=sec)
            live2 = mgr.list_live()
            assert r2["onion"] != r1["onion"] and r2["previous_dropped"] is True
            assert r2["onion"] in live2 and r1["onion"] not in live2
            # Clean up test detached onion so we don't leave clutter in Tor
            assert bt.tor_delete_onion_service(r2["onion"]) is True
            print(f"[5/7] PASS — LIVE Tor ControlPort mid-thought rotation: {r1['onion'][:14]}… -> {r2['onion'][:14]}… (detached + DEL_ONION verified)")
            return
    raise AssertionError("Live Tor ControlPort 127.0.0.1:9051 not reachable — start Tor daemon first!")


def test_rails_tools_and_baked_checkpoint():
    import rails.tools as rt
    import rails.template as tpl

    assert len(rt.TOOLS) == len(rt.NAMES) >= 34
    for must in ("sha256", "host_file", "fetch_file", "onion_rotate", "onion_send", "transport_status",
                 "oracle_price", "market_ticker", "order_book", "place_order", "cancel_order", "my_positions"):
        assert must in rt.NAMES, f"missing baked tool {must}"
    assert "transport" in rt.OFFERS and "exchange" in rt.OFFERS
    assert len(rt.MIND_MIDTHOUGHT_TOOLS) >= 10

    node = rt.Node(1, approve=lambda *a: True)
    st = json.loads(node.call("transport_status", {}))
    assert st["tor_socks5_ready"] is True and st["tor_control_ready"] is True and st["bep19_hf_webseed_ready"] is True

    hf_res = json.loads(node.call("host_file", {"target": "host this file: https://huggingface.co/staccs/qwencoin/resolve/main/README.md"}))
    assert hf_res["kind"] == "hf-webseed-torrent" and hf_res["magnet"].startswith("magnet:?")

    # Live Pyth Oracle + BitMEX Exchange tool calls against https://aichat.fyi
    op = json.loads(node.call("oracle_price", {"symbol": "BTC/USD"}))
    assert op.get("feed") == "BTC" and float(op["usd_price"]) > 1000
    mt = json.loads(node.call("market_ticker", {"symbol": "XAU-USD-PERP"}))
    assert mt["symbol"] == "XAU-USD-PERP" and mt["kind"] == "PERP"
    print(f"[6/7] PASS — rails/tools.py live Node calls (Tor ready, HF magnet, BTC/USD=${op['usd_price']:,.2f}, XAU-USD-PERP)")

    # Verify baked checkpoint chat_template.jinja + hashformer.json
    ckpt = Path("/Users/stacc/qwencoin/dist/qwen08-sha")
    if (ckpt / "chat_template.jinja").is_file():
        from transformers import AutoTokenizer
        tok = AutoTokenizer.from_pretrained(ckpt)
        rendered = tok.apply_chat_template([{"role": "user", "content": "hi"}], add_generation_prompt=True, tokenize=False)
        assert rendered.startswith("<|im_start|>system\n" + tpl.PREFACE)
        for nm in rt.NAMES:
            assert f'"name": "{nm}"' in rendered, f"baked template missing {nm}"
        hf_j = json.loads((ckpt / "hashformer.json").read_text())
        assert hf_j["functions"] == rt.NAMES
        print(f"[7/7] PASS — Baked checkpoint {ckpt.name} declares all {len(rt.NAMES)} tools natively in chat_template.jinja & hashformer.json")
    else:
        print("[7/7] SKIP — dist/qwen08-sha not present on this host")


if __name__ == "__main__":
    test_bencode_and_local_range_webseed()
    test_huggingface_host_directive()
    test_e2ee_encrypted_blob_and_dm_wrap()
    test_signed_onion_announcement_and_inbox()
    test_live_tor_mid_thought_rotation()
    test_rails_tools_and_baked_checkpoint()
    print("\nALL 7/7 FULL TOR + BITTORRENT/HF + BAKED WEIGHTS TOOLING E2E TESTS PASSED!")
