#!/usr/bin/env python3
"""Comprehensive verification suite for Tor v3 Onion Seed Listener & Tor-by-Default Stack.

Tests specs `leanify/spec/05-channels.md` and `leanify/spec/06-transport-types-and-directive.md`:
  1. Real local TCP Tor ControlPort (PROTOCOLINFO, cookie auth, password auth,
     ADD_ONION NEW:ED25519-V3, persistent key reload ED25519-V3:<key>, GETINFO onions/detached,
     DEL_ONION) exposing P2P (:8733) + Web/Graph (:8080).
  2. Real local TCP SOCKS5h proxy (RFC 1928 ATYP=0x03 domain name -> zero DNS leak) + HTTP
     round-trip via `tor_http_fetch` against local `/graph`, `/graph/relay`, `/graph/onion-inbox`, `/ord`.
  3. BIP340-signed `QWG-ONION-SEED1:` descriptor signing, verification, and forgery rejection.
  4. `qwencoind_tor_args` / `qwencoind_tor_plan` flags and `tools/net.py` wiring
     (including 100% backward compatibility with regtest `QWEN_SEEDS=none`).
  5. End-to-end integration with `leanify.games.validate_position_certificate` and
     `leanify.rails.gates.check_position_gate` across all 9 spec/05 channels, clearnet honesty
     (`157.157.221.29:56877`), `unspecified != tor`, `addr_gossip`, and mailbox identity collapse.
  6. CLI subcommands (`up`, `status`, `down`, `config`, `dial-plan`, `cert`), `tools/seed.sh`,
     and `tools/runpod.py` bootstrap inspection (zero paid pods started).

Run:
  python3 -m unittest -v tests/test_tor_seed.py
"""
from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import socket
import socketserver
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import net as qnet  # noqa: E402
import runpod as qrunpod  # noqa: E402
import tor_seed as ts  # noqa: E402
from leanify import games as lgames  # noqa: E402
from leanify.rails import gates as lgates  # noqa: E402


def _b32_v3_service_id(seed_bytes: bytes) -> str:
    """Derive a deterministic 56-char lowercase base32 Tor v3 service ID from seed bytes."""
    h1 = hashlib.sha256(b"mock-tor-v3-1:" + seed_bytes).digest()
    h2 = hashlib.sha256(b"mock-tor-v3-2:" + seed_bytes).digest()
    raw = (h1 + h2)[:35]  # 35 bytes -> 56 base32 chars
    return base64.b32encode(raw).decode("ascii").lower()


class _MockTorControlServer:
    """Real local TCP Tor ControlPort implementing PROTOCOLINFO, cookie/password AUTH, ADD_ONION, DEL_ONION, GETINFO."""

    def __init__(self, *, cookie_bytes: bytes | None = None, cookie_path: Path | None = None, password: str | None = None):
        self.cookie_bytes = cookie_bytes
        self.cookie_path = cookie_path
        self.password = password
        self.detached: dict[str, dict] = {}
        self.key_to_sid: dict[str, str] = {}
        self.commands_seen: list[str] = []
        self._counter = 0
        self._lock = threading.Lock()
        self._srv: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> int:
        parent = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                authed = False
                while True:
                    raw = self.rfile.readline()
                    if not raw:
                        break
                    line = raw.decode("ascii", "replace").strip()
                    if not line:
                        continue
                    with parent._lock:
                        parent.commands_seen.append(line)

                    upper = line.upper()
                    if upper.startswith("PROTOCOLINFO"):
                        methods = []
                        extra = ""
                        if parent.cookie_bytes is not None:
                            methods.append("COOKIE")
                            if parent.cookie_path is not None:
                                extra = f' COOKIEFILE="{parent.cookie_path}"'
                        if parent.password is not None:
                            methods.append("HASHEDPASSWORD")
                        if not methods:
                            methods.append("NULL")
                        resp = (
                            "250-PROTOCOLINFO 1\r\n"
                            f"250-AUTH METHODS={','.join(methods)}{extra}\r\n"
                            '250-VERSION Tor="0.4.8.12-mock"\r\n'
                            "250 OK\r\n"
                        )
                        self.wfile.write(resp.encode("ascii"))
                        continue

                    if upper.startswith("AUTHENTICATE"):
                        arg = line[len("AUTHENTICATE"):].strip()
                        ok = False
                        if parent.cookie_bytes is None and parent.password is None:
                            ok = True
                        if parent.cookie_bytes is not None and arg.lower() == parent.cookie_bytes.hex().lower():
                            ok = True
                        if parent.password is not None and arg == f'"{parent.password}"':
                            ok = True
                        if ok:
                            authed = True
                            self.wfile.write(b"250 OK\r\n")
                        else:
                            self.wfile.write(b"515 Authentication failed\r\n")
                        continue

                    if not authed:
                        self.wfile.write(b"514 Authentication required\r\n")
                        continue

                    if upper == "GETINFO VERSION":
                        self.wfile.write(b"250-version=0.4.8.12-mock\r\n250 OK\r\n")
                    elif upper == "GETINFO ONIONS/DETACHED":
                        with parent._lock:
                            sids = sorted(parent.detached.keys())
                        if not sids:
                            self.wfile.write(b"250-onions/detached=\r\n250 OK\r\n")
                        elif len(sids) == 1:
                            self.wfile.write(f"250-onions/detached={sids[0]}\r\n250 OK\r\n".encode("ascii"))
                        else:
                            body = "250+onions/detached=\r\n" + "".join(f"{s}\r\n" for s in sids) + ".\r\n250 OK\r\n"
                            self.wfile.write(body.encode("ascii"))
                    elif upper.startswith("ADD_ONION "):
                        parts = line.split()
                        key_spec = parts[1]
                        ports = [p[5:] for p in parts[2:] if p.startswith("Port=")]
                        with parent._lock:
                            if key_spec == "NEW:ED25519-V3":
                                parent._counter += 1
                                key_raw = hashlib.sha512(f"ed25519-v3-seed-{parent._counter}".encode()).digest()
                                key_blob = "ED25519-V3:" + base64.b64encode(key_raw).decode("ascii")
                                sid = _b32_v3_service_id(key_raw)
                                parent.key_to_sid[key_blob] = sid
                                parent.detached[sid] = {"ports": ports, "key": key_blob}
                                resp = f"250-ServiceID={sid}\r\n250-PrivateKey={key_blob}\r\n250 OK\r\n"
                            elif key_spec.startswith("ED25519-V3:"):
                                raw_b = base64.b64decode(key_spec.split(":", 1)[1].encode("ascii"))
                                sid = parent.key_to_sid.get(key_spec) or _b32_v3_service_id(raw_b)
                                parent.key_to_sid[key_spec] = sid
                                parent.detached[sid] = {"ports": ports, "key": key_spec}
                                resp = f"250-ServiceID={sid}\r\n250 OK\r\n"
                            else:
                                resp = "512 Invalid key type\r\n"
                        self.wfile.write(resp.encode("ascii"))
                    elif upper.startswith("DEL_ONION "):
                        sid = line.split(None, 1)[1].strip()
                        with parent._lock:
                            existed = parent.detached.pop(sid, None) is not None
                        self.wfile.write(b"250 OK\r\n" if existed else b"552 Unknown Onion Service id\r\n")
                    else:
                        self.wfile.write(b"510 Unrecognized command\r\n")

        class ReuseServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True

        self._srv = ReuseServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None


class _MockTorSocks5hServer:
    """Real local TCP RFC 1928 SOCKS5h proxy verifying ATYP=0x03 domain name and forwarding to local HTTP backend."""

    def __init__(self, target_host: str, target_port: int):
        self.target_host = target_host
        self.target_port = target_port
        self.requests_seen: list[tuple[int, str, int]] = []
        self._lock = threading.Lock()
        self._srv: socketserver.ThreadingTCPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> int:
        parent = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                conn = self.request
                hdr = conn.recv(2)
                if len(hdr) < 2 or hdr[0] != 0x05:
                    return
                nmethods = hdr[1]
                conn.recv(nmethods)
                conn.sendall(b"\x05\x00")
                req = conn.recv(4)
                if len(req) < 4 or req[0] != 0x05 or req[1] != 0x01:
                    return
                atyp = req[3]
                if atyp == 0x03:
                    ln = conn.recv(1)[0]
                    host = conn.recv(ln).decode("ascii")
                elif atyp == 0x01:
                    host = socket.inet_ntoa(conn.recv(4))
                else:
                    conn.sendall(b"\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00")
                    return
                port = struct.unpack("!H", conn.recv(2))[0]
                with parent._lock:
                    parent.requests_seen.append((atyp, host, port))

                upstream = socket.create_connection((parent.target_host, parent.target_port), timeout=5.0)
                conn.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01" + struct.pack("!H", parent.target_port))

                def _pump(src, dst):
                    try:
                        while True:
                            data = src.recv(16384)
                            if not data:
                                break
                            dst.sendall(data)
                    except OSError:
                        pass
                    finally:
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass

                t1 = threading.Thread(target=_pump, args=(conn, upstream), daemon=True)
                t2 = threading.Thread(target=_pump, args=(upstream, conn), daemon=True)
                t1.start()
                t2.start()
                t1.join(timeout=5.0)
                t2.join(timeout=5.0)
                upstream.close()

        class ReuseServer(socketserver.ThreadingTCPServer):
            allow_reuse_address = True

        self._srv = ReuseServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None


class _LocalGraphHTTPServer:
    """Minimal local HTTP server emulating `/graph`, `/graph/relay`, `/graph/onion-inbox`, `/ord`."""

    def __init__(self):
        self._srv: http.server.ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port = 0

    def start(self) -> int:
        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                return

            def do_GET(self):
                body = json.dumps({
                    "ok": True,
                    "path": self.path,
                    "host": self.headers.get("Host", ""),
                    "routes": ["/graph", "/graph/relay", "/graph/onion-inbox", "/ord"],
                }).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                ln = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(ln) if ln > 0 else b""
                body = json.dumps({"ok": True, "path": self.path, "received_bytes": len(raw)}).encode("utf-8")
                self.send_response(202)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self._srv.server_address[1]
        self._thread = threading.Thread(target=self._srv.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self) -> None:
        if self._srv is not None:
            self._srv.shutdown()
            self._srv.server_close()
            self._srv = None


class TorOnionSeedTests(unittest.TestCase):
    def test_01_controlport_cookie_auth_persistent_v3_key_and_restart(self):
        """Real TCP ControlPort: cookie auth, multi-port ADD_ONION, persistent key reload, DEL_ONION."""
        with tempfile.TemporaryDirectory(prefix="qwen-tor-cookie-") as td:
            run_dir = Path(td) / "run"
            tor_dir = run_dir / "tor"
            tor_dir.mkdir(parents=True, exist_ok=True)
            cookie_bytes = os.urandom(32)
            cookie_path = tor_dir / "control_auth_cookie"
            cookie_path.write_bytes(cookie_bytes)

            ctrl = _MockTorControlServer(cookie_bytes=cookie_bytes, cookie_path=cookie_path)
            cport = ctrl.start()
            try:
                sec = os.urandom(32)
                seed = ts.TorOnionSeed(
                    run_dir=run_dir,
                    p2p_port=8733,
                    web_port=8080,
                    ctrl_port=cport,
                    cookie_path=str(cookie_path),
                    tor_bin=None,
                )
                up1 = seed.up(identity_sec=sec, clearnet_fallback=ts.PUBLIC_CLEARNET_SEED, allow_managed_tor=False)
                self.assertTrue(up1["ok"])
                self.assertEqual(up1["mode"], "control_port")
                self.assertEqual(up1["transport"], "tor")
                self.assertTrue(ts.is_valid_v3_onion(up1["onion"]))
                self.assertEqual(up1["p2p_seed"], f"{up1['onion']}:8733")
                self.assertEqual(up1["web_url"], f"http://{up1['onion']}:8080")
                self.assertTrue(up1["key_persisted"])
                self.assertFalse(up1["key_reused"])
                self.assertTrue(up1["signed_descriptor"])
                self.assertTrue(up1["gate_ok"])

                # Both P2P (:8733) and Web/Graph (:8080) port mappings must be registered in Tor
                sid = up1["service_id"]
                self.assertIn(sid, ctrl.detached)
                self.assertEqual(ctrl.detached[sid]["ports"], ["8733,127.0.0.1:8733", "8080,127.0.0.1:8080"])

                # Key file exists with strict 0o600 permissions; state/descriptor JSON never contain private key
                self.assertTrue(seed.key_file.is_file())
                if os.name == "posix":
                    mode = stat.S_IMODE(seed.key_file.stat().st_mode)
                    self.assertEqual(mode, 0o600)
                priv_text = seed.key_file.read_text().strip()
                self.assertTrue(priv_text.startswith("ED25519-V3:"))
                self.assertNotIn(priv_text, seed.state_file.read_text())
                self.assertNotIn(priv_text, seed.descriptor_file.read_text())

                # run/ONION_SEED written and readable via load_onion_seeds
                self.assertEqual(seed.onion_seed_file.read_text().strip(), up1["p2p_seed"])
                loaded = ts.load_onion_seeds(root=Path(td), run_dir=run_dir, env={})
                self.assertEqual(loaded, [up1["p2p_seed"]])

                # Verify signed QWG-ONION-SEED1 descriptor
                ver = ts.verify_onion_seed_descriptor(up1["descriptor"])
                self.assertIsNotNone(ver)
                self.assertTrue(ver["valid"] and ver["verified_sig"])
                self.assertEqual(ver["p2p"], up1["p2p_seed"])
                self.assertEqual(ver["clearnet_fallback"]["transport"], "clearnet")

                # Status confirms live_in_tor
                st = seed.status()
                self.assertTrue(st["active"] and st["live_in_tor"] and st["control_port_reachable"])
                self.assertIn(up1["onion"], st["detached_onions"])

                # Tear down (keeping persistent key), then restart -> EXACT same .onion address!
                dn = seed.down()
                self.assertTrue(dn["ok"] and dn["deleted_in_tor"] and dn["key_persisted"])
                self.assertFalse(seed.onion_seed_file.exists())
                self.assertNotIn(sid, ctrl.detached)

                up2 = seed.up(identity_sec=sec, allow_managed_tor=False)
                self.assertTrue(up2["ok"] and up2["key_reused"])
                self.assertEqual(up2["onion"], up1["onion"])
                self.assertEqual(up2["p2p_seed"], up1["p2p_seed"])
                self.assertEqual(up2["seq"], 2)
                self.assertTrue(any(c.startswith("ADD_ONION ED25519-V3:") for c in ctrl.commands_seen))
            finally:
                ctrl.stop()

    def test_02_controlport_password_auth_and_rejection(self):
        """Real TCP ControlPort: password auth succeeds with right password, rejects wrong password."""
        ctrl = _MockTorControlServer(password="qwencoin-tor-secret-pw")
        cport = ctrl.start()
        try:
            good = ts.TorControlClient(port=cport, password="qwencoin-tor-secret-pw")
            ok, ver = good.probe()
            self.assertTrue(ok)
            self.assertIn("0.4.8", ver)

            bad = ts.TorControlClient(port=cport, password="wrong-password")
            with self.assertRaises(ConnectionError):
                bad.execute(["GETINFO version"])
        finally:
            ctrl.stop()

    def test_03_socks5h_proxy_roundtrip_and_clearnet_refusal(self):
        """Real TCP SOCKS5h proxy (ATYP=0x03) + local HTTP server round-trip + clearnet honesty."""
        http_srv = _LocalGraphHTTPServer()
        hport = http_srv.start()
        socks = _MockTorSocks5hServer("127.0.0.1", hport)
        sport = socks.start()
        try:
            self.assertTrue(ts.tor_socks_probe("127.0.0.1", sport))
            onion = _b32_v3_service_id(b"graph-relay-onion-test") + ".onion"

            # 1. Tor-by-default GET /graph over SOCKS5h -> ATYP=0x03 (zero DNS leak), Transport.tor ACCEPTED
            res = ts.tor_http_fetch(
                f"http://{onion}:8080/graph",
                channel="graph_inscription",
                proxy_host="127.0.0.1",
                proxy_port=sport,
            )
            self.assertEqual(res["status"], 200)
            self.assertTrue(res["via_tor_socks5"])
            self.assertEqual(res["transport"], "tor")
            self.assertTrue(res["gate"]["ok"])
            self.assertEqual(res["certificate"]["channel"]["transport"], "tor")
            payload = json.loads(res["body"].decode("utf-8"))
            self.assertEqual(payload["path"], "/graph")
            # Confirm ATYP=0x03 domain-name resolution (zero local DNS leak)
            self.assertEqual(socks.requests_seen[-1], (0x03, onion, 8080))

            # 2. POST /graph/relay over SOCKS5h on relay_queue channel
            post_res = ts.tor_http_fetch(
                f"http://{onion}:8080/graph/relay",
                method="POST",
                body=b'{"post":"signed"}',
                headers={"Content-Type": "application/json"},
                channel="relay_queue",
                intensity="endorse",
                proxy_host="127.0.0.1",
                proxy_port=sport,
            )
            self.assertEqual(post_res["status"], 202)
            self.assertTrue(post_res["gate"]["ok"])
            self.assertEqual(post_res["certificate"]["channel"]["kind"], "relay_queue")

            # 3. Attempting to label clearnet seed 157.157.221.29:56877 as tor is REFUSED
            with self.assertRaises(ValueError):
                ts.tor_http_fetch(f"http://{ts.PUBLIC_CLEARNET_SEED}/graph", transport="tor", proxy_port=sport)

            # 4. Omitted/unspecified transport is REFUSED (unspecified != tor)
            with self.assertRaises(ValueError):
                ts.tor_http_fetch(f"http://{onion}:8080/graph", transport="", proxy_port=sport)
            with self.assertRaises(ValueError):
                ts.tor_http_fetch(f"http://{onion}:8080/graph", transport="unspecified", proxy_port=sport)

            # 5. Explicit clearnet opt-in against local HTTP server emits accepted Transport.clearnet certificate
            clr = ts.tor_http_fetch(
                f"http://127.0.0.1:{hport}/ord",
                channel="graph_inscription",
                transport="clearnet",
            )
            self.assertEqual(clr["status"], 200)
            self.assertFalse(clr["via_tor_socks5"])
            self.assertEqual(clr["transport"], "clearnet")
            self.assertEqual(clr["certificate"]["channel"]["transport"], "clearnet")
            self.assertEqual(clr["certificate"]["network_move"], "clearnet_dial")
            self.assertTrue(clr["gate"]["ok"])
        finally:
            socks.stop()
            http_srv.stop()

    def test_04_signed_descriptor_forgery_and_unsigned(self):
        """QWG-ONION-SEED1: BIP340 signature verification, forgery rejection, and unsigned mode."""
        onion = _b32_v3_service_id(b"desc-test") + ".onion"
        sec = os.urandom(32)
        signed = ts.sign_onion_seed_descriptor(onion, sec=sec, clearnet_fallback=ts.PUBLIC_CLEARNET_SEED)
        self.assertTrue(signed["signed"])
        self.assertTrue(signed["descriptor"].startswith("QWG-ONION-SEED1:"))
        ver = ts.verify_onion_seed_descriptor(signed["descriptor"])
        self.assertIsNotNone(ver)
        self.assertTrue(ver["verified_sig"])

        # Tamper descriptor -> MUST fail verification
        tampered = signed["descriptor"][:-4] + ("AAAA" if not signed["descriptor"].endswith("AAAA") else "BBBB")
        self.assertIsNone(ts.verify_onion_seed_descriptor(tampered))

        # Unsigned descriptor still parses cleanly with verified_sig=False
        unsigned = ts.sign_onion_seed_descriptor(onion, sec=None)
        self.assertFalse(unsigned["signed"])
        ver_u = ts.verify_onion_seed_descriptor(unsigned["descriptor"])
        self.assertIsNotNone(ver_u)
        self.assertFalse(ver_u["verified_sig"])

    def test_05_qwencoind_tor_args_and_net_py_wiring(self):
        """qwencoind_tor_args, qwencoind_tor_plan, and tools/net.py backward compatibility + Tor mode."""
        onion_seed = _b32_v3_service_id(b"seed-node-1") + ".onion:8733"

        # Tor-by-default with onion seed -> exact Bitcoin Core v29.4 Tor flags including -onlynet=onion & -discover=0
        args = ts.qwencoind_tor_args(transport="tor", onion_seeds=[onion_seed])
        for expected in (
            "-proxy=127.0.0.1:9050",
            "-onion=127.0.0.1:9050",
            "-onlynet=onion",
            "-listenonion=1",
            "-torcontrol=127.0.0.1:9051",
            "-dnsseed=0",
            "-discover=0",
        ):
            self.assertIn(expected, args)

        # Unspecified transport MUST raise ValueError (never silently tor)
        with self.assertRaises(ValueError):
            ts.qwencoind_tor_args(transport="")
        with self.assertRaises(ValueError):
            ts.qwencoind_tor_args(transport="unspecified")

        # Fallback to clearnet SEEDS (157.157.221.29:56877) when no onion seeds exist -> honest clearnet certificate
        plan_fallback = ts.qwencoind_tor_plan(
            transport="tor",
            onion_seeds=[],
            clearnet_seeds=[ts.PUBLIC_CLEARNET_SEED],
        )
        self.assertTrue(plan_fallback["ok"])
        self.assertEqual(plan_fallback["effective_transport"], "clearnet")
        self.assertTrue(plan_fallback["clearnet_fallback"])
        self.assertFalse(plan_fallback["onlynet_onion"])
        self.assertEqual(plan_fallback["certificates"][0]["channel"]["transport"], "clearnet")

        # tools/net.py wiring checks (isolated env, zero mutations to repo)
        saved_env = {k: os.environ.get(k) for k in ("QWEN_SEEDS", "QWEN_ONION_SEEDS", "QWEN_TRANSPORT", "QWEN_TOR")}
        try:
            # A) Backward-compatible private regtest mode (QWEN_SEEDS=none)
            os.environ["QWEN_SEEDS"] = "none"
            os.environ["QWEN_ONION_SEEDS"] = "none"
            os.environ.pop("QWEN_TOR", None)
            os.environ["QWEN_TRANSPORT"] = "tor"
            c_reg = qnet.conf(1, 3)
            self.assertIn("listenonion=0", c_reg)
            self.assertIn("dnsseed=0", c_reg)
            self.assertNotIn("addnode=", c_reg)

            # B) Tor-by-default with onion seed active -> onion addnode + onlynet=onion + discover=0
            os.environ["QWEN_SEEDS"] = ts.PUBLIC_CLEARNET_SEED
            os.environ["QWEN_ONION_SEEDS"] = onion_seed
            os.environ["QWEN_TOR"] = "1"
            os.environ["QWEN_TRANSPORT"] = "tor"
            c_tor = qnet.conf(1, 1)
            self.assertIn(f"addnode={onion_seed}", c_tor)
            self.assertNotIn(f"addnode={ts.PUBLIC_CLEARNET_SEED}", c_tor)
            self.assertIn("proxy=127.0.0.1:9050", c_tor)
            self.assertIn("onion=127.0.0.1:9050", c_tor)
            self.assertIn("onlynet=onion", c_tor)
            self.assertIn("listenonion=1", c_tor)
            self.assertIn("torcontrol=127.0.0.1:9051", c_tor)
            self.assertIn("discover=0", c_tor)
            plan_tor = qnet.seed_transport_plan()
            self.assertTrue(plan_tor["ok"])
            self.assertEqual(plan_tor["effective_transport"], "tor")

            # C) Clearnet fallback when no onion seeds exist -> dials SEEDS and records transport='clearnet'
            os.environ["QWEN_ONION_SEEDS"] = "none"
            os.environ["QWEN_TOR"] = "0"
            c_clr = qnet.conf(1, 1)
            self.assertIn(f"addnode={ts.PUBLIC_CLEARNET_SEED}", c_clr)
            plan_clr = qnet.seed_transport_plan()
            self.assertTrue(plan_clr["ok"])
            self.assertEqual(plan_clr["effective_transport"], "clearnet")
            self.assertTrue(plan_clr["clearnet_fallback"])
        finally:
            for k, v in saved_env.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    def test_06_spec05_spec06_games_and_rails_certificate_matrix(self):
        """End-to-end verification against leanify.games AND leanify.rails.gates."""
        onion_ep = _b32_v3_service_id(b"cert-matrix") + ".onion:8733"

        # 1. Classify peer transport
        self.assertEqual(ts.classify_peer_transport(onion_ep), "tor")
        self.assertEqual(ts.classify_peer_transport(f"http://{onion_ep}/graph"), "tor")
        self.assertEqual(ts.classify_peer_transport(ts.PUBLIC_CLEARNET_SEED), "clearnet")
        self.assertEqual(ts.classify_peer_transport("https://aichat.fyi/graph"), "clearnet")
        self.assertEqual(ts.classify_peer_transport(None), "unspecified")
        self.assertEqual(ts.classify_peer_transport(""), "unspecified")

        # 2. .onion seed labeled tor -> ACCEPTED by both games & rails.gates
        c_onion = ts.build_channel_certificate("block_relay", endpoint=onion_ep, transport="tor")
        self.assertTrue(lgames.validate_position_certificate(c_onion)["ok"])
        self.assertTrue(lgates.check_position_gate(c_onion).allowed)
        self.assertTrue(ts.verify_channel_certificate(c_onion)["ok"])

        # 3. 157.157.221.29:56877 labeled tor -> REJECTED by BOTH games & rails.gates
        c_dishonest = ts.build_channel_certificate("block_relay", endpoint=ts.PUBLIC_CLEARNET_SEED, transport="tor")
        g_bad = lgames.validate_position_certificate(c_dishonest)
        r_bad = lgates.check_position_gate(c_dishonest)
        self.assertFalse(g_bad["ok"])
        self.assertIn("clearnet_move_must_write_clearnet", g_bad["errors"])
        self.assertFalse(r_bad.allowed)
        self.assertFalse(ts.verify_channel_certificate(c_dishonest)["ok"])

        # 4. 157.157.221.29:56877 labeled clearnet -> ACCEPTED by BOTH
        c_honest = ts.build_channel_certificate(
            "block_relay",
            endpoint=ts.PUBLIC_CLEARNET_SEED,
            transport="clearnet",
            network_move="clearnet_dial",
        )
        self.assertTrue(lgames.validate_position_certificate(c_honest)["ok"])
        self.assertTrue(lgates.check_position_gate(c_honest).allowed)
        self.assertTrue(ts.verify_channel_certificate(c_honest)["ok"])

        # 5. Omitted transport -> 'unspecified', REJECTED by BOTH (unspecified != tor)
        c_unspec = ts.build_channel_certificate("graph_inscription", endpoint=onion_ep, transport=None)
        self.assertEqual(c_unspec["channel"]["transport"], "unspecified")
        g_unspec = lgames.validate_position_certificate(c_unspec)
        r_unspec = lgates.check_position_gate(c_unspec)
        self.assertFalse(g_unspec["ok"])
        self.assertIn("transport_unspecified_not_tor", g_unspec["errors"])
        self.assertFalse(r_unspec.allowed)

        # 6. addr_gossip on tor -> REJECTED; addr_gossip on clearnet -> ACCEPTED
        c_addr_tor = ts.build_channel_certificate("addr_gossip", endpoint=onion_ep, transport="tor")
        self.assertFalse(lgames.validate_position_certificate(c_addr_tor)["ok"])
        self.assertFalse(lgates.check_position_gate(c_addr_tor).allowed)

        c_addr_clr = ts.build_channel_certificate("addr_gossip", endpoint=ts.PUBLIC_CLEARNET_SEED, transport="clearnet")
        self.assertTrue(lgames.validate_position_certificate(c_addr_clr)["ok"])
        self.assertTrue(lgates.check_position_gate(c_addr_clr).allowed)

        # 7. All 9 spec/05 channels accepted under valid transport + honest channel rules
        for ch in ts.SPEC05_CHANNELS:
            if ch == "addr_gossip":
                cert = ts.build_channel_certificate(ch, endpoint=ts.PUBLIC_CLEARNET_SEED, transport="clearnet")
            else:
                cert = ts.build_channel_certificate(ch, endpoint=onion_ep, transport="tor")
            ver = ts.verify_channel_certificate(cert)
            self.assertTrue(ver["ok"], f"channel {ch} failed: {ver}")

        # 8. Broken traces on relay_queue (queued != inscribed) & mempool (mempool != spent)
        c_queued_done = ts.build_channel_certificate(
            "relay_queue", endpoint=onion_ep, transport="tor", intensity="exercise", relay_status="queued"
        )
        self.assertFalse(ts.verify_channel_certificate(c_queued_done)["ok"])
        c_mempool_done = ts.build_channel_certificate(
            "mempool", endpoint=onion_ep, transport="tor", intensity="exercise", tx_status="mempool"
        )
        self.assertFalse(ts.verify_channel_certificate(c_mempool_done)["ok"])

        # 9. Mailbox Ed25519/X25519 seats remain unlinked from wallet BIP340 unless explicitly named in Collapse
        c_mb_unlinked = ts.build_channel_certificate("mailbox_room", endpoint=onion_ep, transport="tor")
        ver_u = ts.verify_channel_certificate(c_mb_unlinked)
        self.assertTrue(ver_u["ok"])
        self.assertFalse(ver_u["mailbox_wallet_linked"])
        self.assertNotIn("wallet_bip340", c_mb_unlinked["collapse"]["assignments"])

        c_mb_linked = ts.build_channel_certificate(
            "mailbox_room", endpoint=onion_ep, transport="tor", link_mailbox_to_wallet=True
        )
        ver_l = ts.verify_channel_certificate(c_mb_linked)
        self.assertTrue(ver_l["ok"])
        self.assertTrue(ver_l["mailbox_wallet_linked"])
        self.assertEqual(
            c_mb_linked["collapse"]["assignments"]["wallet_bip340"],
            c_mb_linked["collapse"]["assignments"]["mailbox_ed25519"],
        )

    def test_07_cli_subcommands_seed_sh_and_runpod_bootstrap(self):
        """Exercise all 6 CLI subcommands, bash syntax of tools/seed.sh, and tools/runpod.py POD hooks."""
        with tempfile.TemporaryDirectory(prefix="qwen-tor-cli-") as td:
            run_dir = Path(td) / "run"
            ctrl = _MockTorControlServer()
            cport = ctrl.start()
            try:
                env = dict(os.environ)
                env["PYTHONPATH"] = str(ROOT)
                env["QWEN_RUN"] = str(run_dir)
                env["QWEN_TOR_CTRL_PORT"] = str(cport)
                env["QWEN_TOR_BIN"] = ""

                # up
                r_up = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "up", "--run-dir", str(run_dir), "--ctrl-port", str(cport), "--no-managed-tor"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_up.returncode, 0, r_up.stderr + r_up.stdout)
                up_j = json.loads(r_up.stdout)
                self.assertTrue(up_j["ok"] and ts.is_valid_v3_onion(up_j["onion"]))

                # status
                r_st = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "status", "--run-dir", str(run_dir), "--ctrl-port", str(cport)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_st.returncode, 0)
                st_j = json.loads(r_st.stdout)
                self.assertTrue(st_j["active"] and st_j["live_in_tor"])

                # config
                r_cfg = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "config", "--run-dir", str(run_dir), "--ctrl-port", str(cport)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_cfg.returncode, 0)
                self.assertIn("HiddenServiceVersion 3", r_cfg.stdout)
                self.assertIn("HiddenServicePort 8733 127.0.0.1:8733", r_cfg.stdout)
                self.assertIn("HiddenServicePort 8080 127.0.0.1:8080", r_cfg.stdout)
                self.assertIn("onlynet=onion", r_cfg.stdout)

                # dial-plan
                r_dp = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "dial-plan", "--run-dir", str(run_dir), "--ctrl-port", str(cport)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_dp.returncode, 0)
                dp_j = json.loads(r_dp.stdout)
                self.assertTrue(dp_j["ok"] and dp_j["effective_transport"] == "tor")
                self.assertIn(up_j["p2p_seed"], dp_j["selected_seeds"])

                # cert (ACCEPT .onion on tor; REJECT clearnet seed on tor)
                r_ok = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "cert", "--channel", "block_relay", "--endpoint", up_j["p2p_seed"], "--transport", "tor"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_ok.returncode, 0, r_ok.stdout)
                r_rej = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "cert", "--channel", "block_relay", "--endpoint", ts.PUBLIC_CLEARNET_SEED, "--transport", "tor"],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertNotEqual(r_rej.returncode, 0)

                # down
                r_dn = subprocess.run(
                    [sys.executable, str(ROOT / "tools" / "tor_seed.py"), "down", "--run-dir", str(run_dir), "--ctrl-port", str(cport)],
                    capture_output=True, text=True, env=env, timeout=15,
                )
                self.assertEqual(r_dn.returncode, 0)
                dn_j = json.loads(r_dn.stdout)
                self.assertTrue(dn_j["ok"] and dn_j["deleted_in_tor"])
            finally:
                ctrl.stop()

            # Graceful status when Tor ControlPort is closed and tor binary is absent
            seed_absent = ts.TorOnionSeed(run_dir=run_dir, ctrl_port=1, tor_bin="")
            seed_absent.tor_bin = None
            res_unavail = seed_absent.up(allow_managed_tor=True, clearnet_fallback=ts.PUBLIC_CLEARNET_SEED)
            self.assertFalse(res_unavail["ok"])
            self.assertEqual(res_unavail["status"], "tor_unavailable")

        # Verify tools/seed.sh syntax on POSIX
        if os.name == "posix":
            chk = subprocess.run(["bash", "-n", str(ROOT / "tools" / "seed.sh")], capture_output=True, text=True, timeout=10)
            self.assertEqual(chk.returncode, 0, chk.stderr)

        # Verify tools/runpod.py POD bootstrap includes Tor installation + QWEN_ONION_SEED=1 + /status/onion_seed
        self.assertIn("procps tor", qrunpod.POD)
        self.assertIn("ControlPort 127.0.0.1:9051", qrunpod.POD)
        self.assertIn("QWEN_ONION_SEED=1", qrunpod.POD)
        self.assertIn("/status/onion_seed", qrunpod.POD)
        self.assertTrue((ROOT / "ONION_SEEDS").is_file())


if __name__ == "__main__":
    unittest.main()
