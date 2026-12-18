#!/usr/bin/env python3
"""Comprehensive tests for Approach A: Live BIP-340 Signed Peer Gossip Registry,
Active Reachability & Tip Prober, `/v1/peers` live population, and `seed_resilience.py`
heartbeat + smart bootstrap ranking integration.

Binds strictly to ephemeral localhost ports (`0`); zero disturbance to live services.
"""
from __future__ import annotations

import http.client
import json
import socket
import socketserver
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent.parent
sys.path.insert(0, str(ROOT))

from qwencoin_runner.cli import main as runner_cli_main  # noqa: E402
from qwencoin_runner.seed_resilience import (  # noqa: E402
    PeerHeartbeatAgent,
    SeedProbeResult,
    audit_seeds,
    fetch_http_bootstrap,
    generate_peer_boost_bundle,
    rank_bootstrap_peers,
    send_peer_announce,
)
from tools.hosted_gateway.peer_gossip import PeerGossipRegistry  # noqa: E402
from tools.hosted_gateway.server import create_hosted_gateway  # noqa: E402
from tools.hosted_gateway.worker_auth import (  # noqa: E402
    QWENCOIN_GENESIS_HASH,
    build_signed_peer_announce,
    derive_pubkey_hex,
    generate_seckey_hex,
)

ONION_V3_A = "a" * 56 + ".onion:8733"
ONION_V3_B = "b" * 56 + ".onion:8733"


def http_req(
    port: int,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    hdrs = dict(headers or {})
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    conn.request(method, path, body=data, headers=hdrs)
    resp = conn.getresponse()
    raw = resp.read()
    r_hdrs = {k.lower(): v for k, v in resp.getheaders()}
    conn.close()
    return resp.status, r_hdrs, raw


class _VirtualClock:
    def __init__(self, start: float = 1_750_000_000.0) -> None:
        self.t = float(start)

    def __call__(self) -> float:
        return self.t

    def advance(self, delta: float) -> float:
        self.t += float(delta)
        return self.t


def test_signed_announce_mock_prober_median_height_and_ttl() -> None:
    """Suite 1: Signed announcements, injectable prober, median/best height, rejections, and TTL pruning."""
    clock = _VirtualClock()
    probe_plan: dict[str, dict] = {
        "45.33.32.156:8733": {"reachable": True, "rtt_ms": 22, "height": 14500, "error": ""},
        "8.8.4.4:8733": {"reachable": True, "rtt_ms": 65, "height": None, "error": ""},
        "1.1.1.1:8733": {"reachable": True, "rtt_ms": 140, "height": None, "error": ""},
        "9.9.9.9:8733": {"reachable": False, "rtt_ms": None, "height": None, "error": "tcp_timeout"},
    }
    probed_calls: list[tuple[str, str]] = []

    def mock_probe(addr: str, transport: str, timeout: float) -> dict:
        probed_calls.append((addr, transport))
        if addr in probe_plan:
            return dict(probe_plan[addr])
        if transport == "tor":
            return {"reachable": None, "rtt_ms": None, "height": None, "error": "tor_socks5_not_configured"}
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "unreachable"}

    with tempfile.TemporaryDirectory() as td:
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "gossip1.db",
            peer_probe_fn=mock_probe,
            peer_ttl_s=60.0,
            peer_probe_interval_s=0.05,
            start_peer_prober=False,  # Drive probe_once deterministically with virtual clock
            peer_clock=clock,
            peers_provider=lambda: {"height": 0, "connected_peers": 0, "active_peers": []},
        )
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            # Baseline dead-zone check: before announcements, connected_peers=0, height=0, active_peers=[]
            st, _, raw = http_req(port, "GET", "/v1/peers")
            assert st == 200
            p0 = json.loads(raw)
            assert p0["connected_peers"] == 0 and p0["height"] == 0 and p0["active_peers"] == []

            # 1a. Reject wrong genesis_hash (HTTP 400)
            sec1 = generate_seckey_hex()
            bad_gen = build_signed_peer_announce(
                sec1,
                addr="45.33.32.156:8733",
                height=14500,
                genesis_hash="0" * 64,
                timestamp=int(clock()),
            )
            st_g, _, raw_g = http_req(port, "POST", "/v1/peers/announce", bad_gen)
            assert st_g == 400 and json.loads(raw_g)["error"] == "genesis_hash_mismatch", (st_g, raw_g)

            # 1b. Reject tampered payload / bad BIP-340 signature (HTTP 401)
            good1 = build_signed_peer_announce(
                sec1,
                addr="45.33.32.156:8733",
                height=14490,
                services=1,
                agent_version="/qwencoin:0.3.1/",
                timestamp=int(clock()),
            )
            tampered = dict(good1, height=999999)
            st_t, _, raw_t = http_req(port, "POST", "/v1/peers/announce", tampered)
            assert st_t == 401 and json.loads(raw_t)["error"] == "invalid_signature", (st_t, raw_t)

            # 1c. Reject private/loopback address by default (SSRF protection, HTTP 400)
            priv_msg = build_signed_peer_announce(
                sec1,
                addr="127.0.0.1:8733",
                height=14500,
                timestamp=int(clock()),
            )
            st_p, _, raw_p = http_req(port, "POST", "/v1/peers/announce", priv_msg)
            assert st_p == 400 and json.loads(raw_p)["error"] == "private_addr_rejected", (st_p, raw_p)

            rfc1918_msg = build_signed_peer_announce(
                sec1,
                addr="192.168.1.50:8733",
                height=14500,
                timestamp=int(clock()),
            )
            st_r, _, raw_r = http_req(port, "POST", "/v1/peers/announce", rfc1918_msg)
            assert st_r == 400 and json.loads(raw_r)["error"] == "private_addr_rejected", (st_r, raw_r)

            # 1d. Reject expired timestamp (HTTP 401)
            old_msg = build_signed_peer_announce(
                sec1,
                addr="45.33.32.156:8733",
                height=14500,
                timestamp=int(clock()) - 600,
            )
            st_old, _, raw_old = http_req(port, "POST", "/v1/peers/announce", old_msg)
            assert st_old == 401 and json.loads(raw_old)["error"] == "timestamp_expired", (st_old, raw_old)

            # 1e. Accept 3 live clearnet peers (including 1 outlier height), 1 dead peer, and 1 .onion peer
            st_ok1, _, raw_ok1 = http_req(port, "POST", "/v1/peers/announce", good1)
            assert st_ok1 == 200 and json.loads(raw_ok1)["ok"] is True

            # Immediate replay of exact same signed payload MUST fail (HTTP 401 nonce_replayed)
            st_rep, _, raw_rep = http_req(port, "POST", "/v1/peers/announce", good1)
            assert st_rep == 401 and json.loads(raw_rep)["error"] == "nonce_replayed", (st_rep, raw_rep)

            sec2 = generate_seckey_hex()
            good2 = build_signed_peer_announce(
                sec2,
                addr="8.8.4.4:8733",
                height=14504,
                services="NODE_NETWORK",
                agent_version="/qwencoin:0.3.1/",
                timestamp=int(clock()),
            )
            assert http_req(port, "POST", "/v1/peers/announce", good2)[0] == 200

            sec3 = generate_seckey_hex()
            # Outlier height peer (must NOT hijack median height!)
            good3 = build_signed_peer_announce(
                sec3,
                addr="1.1.1.1:8733",
                height=9_999_999,
                services=1,
                agent_version="/qwencoin:0.3.1/",
                timestamp=int(clock()),
            )
            assert http_req(port, "POST", "/v1/peers/announce", good3)[0] == 200

            sec_dead = generate_seckey_hex()
            dead_msg = build_signed_peer_announce(
                sec_dead,
                addr="9.9.9.9:8733",
                height=14505,
                timestamp=int(clock()),
            )
            assert http_req(port, "POST", "/v1/peers/announce", dead_msg)[0] == 200

            sec_onion = generate_seckey_hex()
            onion_msg = build_signed_peer_announce(
                sec_onion,
                addr=ONION_V3_A,
                height=14502,
                timestamp=int(clock()),
            )
            assert http_req(port, "POST", "/v1/peers/announce", onion_msg)[0] == 200

            # Run active probe pass
            probe_res = app.peer_registry.probe_once()
            assert probe_res["probed"] == 5 and probe_res["verified"] == 3 and probe_res["failed"] == 1 and probe_res["skipped"] == 1, probe_res

            # Verify /v1/peers is now truthfully populated!
            st_p1, _, raw_p1 = http_req(port, "GET", "/v1/peers")
            assert st_p1 == 200
            p1 = json.loads(raw_p1)
            assert p1["connected_peers"] == 3, p1
            # Median of [14500 (probed!), 14504, 9999999] is 14504 (outlier resisted!)
            assert p1["height"] == 14504 and p1["median_height"] == 14504 and p1["best_height"] == 9_999_999, p1
            # Verified clearnet peers sorted by lowest RTT first; dead peer excluded!
            assert p1["active_peers"] == ["45.33.32.156:8733", "8.8.4.4:8733", "1.1.1.1:8733"], p1["active_peers"]
            assert "9.9.9.9:8733" not in p1["active_peers"]
            assert ONION_V3_A in p1["onion_seeds"]
            by_addr = {d["addr"]: d for d in p1["peer_details"]}
            assert by_addr["45.33.32.156:8733"]["verified"] is True
            assert by_addr["45.33.32.156:8733"]["rtt_ms"] == 22
            assert by_addr["45.33.32.156:8733"]["height"] == 14500
            assert by_addr["9.9.9.9:8733"]["verified"] is False
            assert by_addr[ONION_V3_A]["verified"] is False

            # /health also surfaces live peers_gossip counts
            st_h, _, raw_h = http_req(port, "GET", "/health")
            assert st_h == 200
            pg = json.loads(raw_h)["peers_gossip"]
            assert pg["verified"] == 3 and pg["connected_peers"] == 3 and pg["height"] == 14504

            # 1f. Dead peer gets evicted after max_probe_failures (default 3)
            app.peer_registry.probe_once(force=True)
            app.peer_registry.probe_once(force=True)
            p_after_fail = json.loads(http_req(port, "GET", "/v1/peers")[2])
            assert all(d["addr"] != "9.9.9.9:8733" for d in p_after_fail["peer_details"])

            # 1g. Advance virtual clock past TTL (60s) -> all stale peers age out cleanly!
            clock.advance(65.0)
            p_expired = json.loads(http_req(port, "GET", "/v1/peers")[2])
            assert p_expired["connected_peers"] == 0, p_expired
            assert p_expired["active_peers"] == [], p_expired
            assert p_expired["height"] == 0, p_expired
            assert p_expired["peer_details"] == [], p_expired

            # 1h. Rate limiting protection (per-pubkey)
            sec_rl = generate_seckey_hex()
            app.peer_registry.verifier.max_per_pubkey_per_min = 2
            for i in range(2):
                msg_ok = build_signed_peer_announce(sec_rl, addr="45.33.32.156:8733", height=15000 + i, timestamp=int(clock()))
                assert http_req(port, "POST", "/v1/peers/announce", msg_ok)[0] == 200
            msg_rl = build_signed_peer_announce(sec_rl, addr="45.33.32.156:8733", height=15002, timestamp=int(clock()))
            st_rl, _, raw_rl = http_req(port, "POST", "/v1/peers/announce", msg_rl)
            assert st_rl == 429 and json.loads(raw_rl)["error"] == "rate_limited_pubkey", (st_rl, raw_rl)
        finally:
            app.close()
            srv.shutdown()
            srv.server_close()
    print("PASS 1: BIP-340 announce verification, replay/genesis/SSRF/rate-limit rejections, median height, and TTL pruning verified")


def test_real_tcp_and_socks5_background_prober() -> None:
    """Suite 2: Real ephemeral TCP listener + mock SOCKS5h `.onion` proxy probed by background thread."""
    # Ephemeral TCP listener simulating a reachable Qwencoin clearnet node
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind(("127.0.0.1", 0))
    tcp_sock.listen(8)
    live_peer_port = tcp_sock.getsockname()[1]
    tcp_stop = threading.Event()

    def _accept_loop() -> None:
        tcp_sock.settimeout(0.2)
        while not tcp_stop.is_set():
            try:
                conn, _ = tcp_sock.accept()
                conn.close()
            except socket.timeout:
                continue
            except OSError:
                break

    threading.Thread(target=_accept_loop, daemon=True).start()

    # Reserve a closed port to simulate a dead clearnet peer
    closed_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_sock.bind(("127.0.0.1", 0))
    dead_peer_port = closed_sock.getsockname()[1]
    closed_sock.close()

    # Real local mock SOCKS5h server accepting ATYP=0x03 for ONION_V3_B
    socks_seen_domains: list[tuple[str, int]] = []

    class _MockSocks5Handler(socketserver.StreamRequestHandler):
        def handle(self) -> None:
            hdr = self.rfile.read(2)
            if len(hdr) < 2 or hdr[0] != 5:
                return
            n_methods = hdr[1]
            self.rfile.read(n_methods)
            self.wfile.write(b"\x05\x00")
            req_hdr = self.rfile.read(4)
            if len(req_hdr) < 4 or req_hdr[3] != 3:
                self.wfile.write(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                return
            dlen = self.rfile.read(1)[0]
            domain = self.rfile.read(dlen).decode("ascii", errors="ignore")
            port_b = self.rfile.read(2)
            dport = int.from_bytes(port_b, "big")
            socks_seen_domains.append((domain, dport))
            if f"{domain}:{dport}" == ONION_V3_B:
                self.wfile.write(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x22\x1d")
            else:
                self.wfile.write(b"\x05\x04\x00\x01\x00\x00\x00\x00\x00\x00")

    socks_srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _MockSocks5Handler)
    socks_srv.daemon_threads = True
    socks_port = socks_srv.server_address[1]
    threading.Thread(target=socks_srv.serve_forever, daemon=True).start()

    with tempfile.TemporaryDirectory() as td:
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "gossip2.db",
            peer_ttl_s=60.0,
            peer_probe_interval_s=0.1,
            peer_tor_socks5=("127.0.0.1", socks_port),
            allow_loopback_peers=True,
            start_peer_prober=True,
        )
        gw_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            live_addr = f"127.0.0.1:{live_peer_port}"
            dead_addr = f"127.0.0.1:{dead_peer_port}"

            for addr, h in ((live_addr, 21000), (dead_addr, 21001), (ONION_V3_B, 21002)):
                sec = generate_seckey_hex()
                payload = build_signed_peer_announce(sec, addr=addr, height=h)
                st, _, raw = http_req(gw_port, "POST", "/v1/peers/announce", payload)
                assert st == 200, (addr, st, raw)

            # Wait for non-blocking background prober to verify live TCP + Tor SOCKS5 peers
            deadline = time.monotonic() + 5.0
            p_obj: dict = {}
            while time.monotonic() < deadline:
                p_obj = json.loads(http_req(gw_port, "GET", "/v1/peers")[2])
                if p_obj.get("connected_peers") == 2 and live_addr in p_obj.get("active_peers", []):
                    break
                time.sleep(0.05)

            assert p_obj["connected_peers"] == 2, p_obj
            assert live_addr in p_obj["active_peers"], p_obj
            assert dead_addr not in p_obj["active_peers"], p_obj
            assert ONION_V3_B in p_obj["onion_seeds"], p_obj
            assert p_obj["height"] == 21002, p_obj  # median_high of [21000, 21002] == 21002
            by_addr = {d["addr"]: d for d in p_obj["peer_details"]}
            assert by_addr[live_addr]["verified"] is True and isinstance(by_addr[live_addr]["rtt_ms"], int)
            assert by_addr[ONION_V3_B]["verified"] is True and isinstance(by_addr[ONION_V3_B]["rtt_ms"], int)
            assert any(dom == ONION_V3_B.split(":")[0] and dp == 8733 for dom, dp in socks_seen_domains)
        finally:
            app.close()
            srv.shutdown()
            srv.server_close()
            tcp_stop.set()
            tcp_sock.close()
            socks_srv.shutdown()
            socks_srv.server_close()
    print("PASS 2: Real background TCP + Tor SOCKS5h reachability prober verified")


def test_runner_heartbeat_and_smart_bootstrap_ranking() -> None:
    """Suite 3: `seed_resilience.py` PeerHeartbeatAgent + smart ranking + genesis-checked `/v1/peers` bootstrap."""
    # Start 2 ephemeral TCP listeners (fast verified tip-synced peer vs slower unverified static seed)
    listeners: list[socket.socket] = []
    ports: list[int] = []
    stop_ev = threading.Event()

    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        s.listen(8)
        listeners.append(s)
        ports.append(s.getsockname()[1])

        def _serve(sock: socket.socket) -> None:
            sock.settimeout(0.2)
            while not stop_ev.is_set():
                try:
                    c, _ = sock.accept()
                    c.close()
                except socket.timeout:
                    continue
                except OSError:
                    break

        threading.Thread(target=_serve, args=(s,), daemon=True).start()

    peer_fast = f"127.0.0.1:{ports[0]}"
    peer_static = f"127.0.0.1:{ports[1]}"

    with tempfile.TemporaryDirectory() as td:
        srv, app = create_hosted_gateway(
            host="127.0.0.1",
            port=0,
            db_path=Path(td) / "gossip3.db",
            peer_ttl_s=120.0,
            peer_probe_interval_s=0.05,
            allow_loopback_peers=True,
            start_peer_prober=True,
            # Simulate dead /v1/peers provider (height=0, connected_peers=0)
            peers_provider=lambda: {"height": 0, "connected_peers": 0, "active_peers": []},
        )
        gw_port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        # Mock degraded status server (returns 503 for status.json & transport, proving /v1/peers recovers bootstrap!)
        class _DeadStatusHandler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                if self.path == "/v1/peers":
                    # Proxy to our live gateway /v1/peers
                    st, _, raw = http_req(gw_port, "GET", "/v1/peers")
                    self.send_response(st)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(raw)))
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if self.path == "/bad-genesis/v1/peers":
                    bad = json.dumps({"ok": True, "genesis_hash": "f" * 64, "height": 999, "active_peers": [peer_fast]}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(bad)))
                    self.end_headers()
                    self.wfile.write(bad)
                    return
                self.send_response(503)
                self.send_header("Content-Length", "0")
                self.end_headers()

        dead_srv = ThreadingHTTPServer(("127.0.0.1", 0), _DeadStatusHandler)
        dead_port = dead_srv.server_address[1]
        threading.Thread(target=dead_srv.serve_forever, daemon=True).start()

        try:
            # 3a. Periodic PeerHeartbeatAgent announces node & updates height across heartbeats
            heights = [30100, 30105]
            idx = {"i": 0}

            def _next_height() -> int:
                val = heights[min(idx["i"], len(heights) - 1)]
                idx["i"] += 1
                return val

            agent = PeerHeartbeatAgent(
                addr=peer_fast,
                announce_url=f"http://127.0.0.1:{gw_port}/v1/peers/announce",
                height_provider=_next_height,
                interval_s=0.12,
                ephemeral_key=True,
            )
            agent.start()
            try:
                deadline = time.monotonic() + 5.0
                while time.monotonic() < deadline:
                    st_a = agent.status()
                    if st_a["beats_ok"] >= 2:
                        break
                    time.sleep(0.05)
                st_a = agent.status()
                assert st_a["beats_ok"] >= 2, st_a
                assert len(st_a["pubkey"]) == 64
            finally:
                agent.stop()

            # Wait for background prober to verify peer_fast
            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                snap = app.peer_registry.snapshot()
                if snap["verified_count"] == 1 and snap["height"] == 30105:
                    break
                time.sleep(0.05)
            snap = app.peer_registry.snapshot()
            assert snap["verified_count"] == 1 and snap["height"] == 30105, snap

            # 3b. fetch_http_bootstrap recovers live height & connected_peers from /v1/peers even when status.json is 503!
            boot = fetch_http_bootstrap(
                status_url=f"http://127.0.0.1:{dead_port}/graph/status.json",
                transport_url=f"http://127.0.0.1:{dead_port}/api/v1/transport",
                peers_url=f"http://127.0.0.1:{dead_port}/v1/peers",
                hf_seeds_url=None,
                timeout=3.0,
            )
            assert boot["ok"] is True, boot
            assert boot["genesis_ok"] is True
            assert boot["height"] == 30105 and boot["connected_peers"] == 1, boot
            assert boot["discovered_clearnet"][0] == peer_fast, boot["discovered_clearnet"]
            assert peer_fast in boot["peer_metadata"] and boot["peer_metadata"][peer_fast]["verified"] is True

            # 3c. fetch_http_bootstrap MUST reject mismatched genesis_hash on /v1/peers
            boot_bad = fetch_http_bootstrap(
                status_url=f"http://127.0.0.1:{dead_port}/graph/status.json",
                transport_url=f"http://127.0.0.1:{dead_port}/api/v1/transport",
                peers_url=f"http://127.0.0.1:{dead_port}/bad-genesis/v1/peers",
                hf_seeds_url=None,
                timeout=3.0,
            )
            assert boot_bad["ok"] is False and any("peers_genesis_mismatch" in e for e in boot_bad["errors"]), boot_bad

            # 3d. Smart peer ranking puts verified tip-synced low-RTT peer ahead of lagging/slow/unverified peers
            ranked = rank_bootstrap_peers(
                ["unverified.example.org:8733", "lagging.example.org:8733", "slow.example.org:8733", "fast.example.org:8733"],
                peer_metadata={
                    "lagging.example.org:8733": {"verified": True, "height": 1000, "rtt_ms": 15, "ttl_remaining_s": 250},
                    "slow.example.org:8733": {"verified": True, "height": 30105, "rtt_ms": 480, "ttl_remaining_s": 250},
                    "fast.example.org:8733": {"verified": True, "height": 30105, "rtt_ms": 18, "ttl_remaining_s": 290},
                },
                reference_height=30105,
            )
            assert [r["addr"] for r in ranked[:2]] == ["fast.example.org:8733", "slow.example.org:8733"], ranked
            assert ranked[-1]["addr"] == "unverified.example.org:8733", ranked

            # 3e. audit_seeds + generate_peer_boost_bundle rank verified gossip peer ahead of static seed
            audit = audit_seeds(
                clearnet_seeds=[peer_static],
                onion_seeds=[],
                bootstrap=boot,
                tor_info={"tor_socks5_ready": False, "tor_socks5_addr": None, "tor_control_ready": False, "tor_control_addr": None},
                timeout=2.0,
            )
            assert audit["ok"] is True
            assert audit["recommended_clearnet_seeds"][0] == peer_fast, audit["recommended_clearnet_seeds"]
            bundle = generate_peer_boost_bundle(audit, {"local_ip": "192.168.1.5", "behind_nat": True, "recommended_mode": "outbound_only_plus_tor"})
            assert f"seednode={peer_fast}" in bundle["qwencoin.peer-boost.conf"]

            # 3f. CLI one-shot announce via `qwencoin seed-audit --announce-addr ... --announce-once`
            rc = runner_cli_main(
                [
                    "seed-audit",
                    "--announce-addr",
                    peer_static,
                    "--announce-url",
                    f"http://127.0.0.1:{gw_port}/v1/peers/announce",
                    "--announce-height",
                    "30106",
                    "--announce-once",
                    "--ephemeral-key",
                    "--json",
                ]
            )
            assert rc == 0
        finally:
            app.close()
            srv.shutdown()
            srv.server_close()
            dead_srv.shutdown()
            dead_srv.server_close()
            stop_ev.set()
            for s in listeners:
                s.close()
    print("PASS 3: Runner PeerHeartbeatAgent, smart bootstrap ranking, genesis-checked /v1/peers fallback, and CLI announce verified")


def main() -> None:
    test_signed_announce_mock_prober_median_height_and_ttl()
    test_real_tcp_and_socks5_background_prober()
    test_runner_heartbeat_and_smart_bootstrap_ranking()
    print("\nALL 3 PEER GOSSIP & ACTIVE PROBER TEST SUITES PASSED (100%)")


if __name__ == "__main__":
    main()
