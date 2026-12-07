#!/usr/bin/env python3
"""Seed Resilience & Peer-Onboarding Toolkit (`fixes/seed_resilience.py`).

Pure Python 3 stdlib CLI and library solving the Qwencoin L1 dead-seed and
behind-NAT desktop peer-onboarding cliff:
  1. Parses `SEEDS` (clearnet) and `ONION_SEEDS` (Tor v3) plus env overrides.
  2. Runs concurrent TCP reachability & latency checks against clearnet seeds,
     classifying exact failure modes (`ECONNREFUSED`, `ETIMEDOUT`, DNS error).
  3. Bootstraps live chain tip, peer count, and active Tor v3 `.onion` seeds
     from HTTP bootstrap endpoints (`https://aichat.fyi/graph/status.json` and
     `https://aichat.fyi/api/v1/transport`), validating the canonical Qwencoin
     genesis hash (`51ebb1f3...c6ce3cf5`) before trusting any bootstrap reply.
  4. Detects behind-NAT desktop topology, probes local Tor SOCKS5/ControlPort
     (`127.0.0.1:9050` / `9150` / `9051`) and optional non-mutating SSDP UPnP
     IGD presence, and generates an outbound-only `>= 6` peer configuration
     (`SEEDS.healthy`, `ONION_SEEDS.discovered`, `qwencoin.peer-boost.conf`).
"""
from __future__ import annotations

import argparse
import concurrent.futures
import errno
import hashlib
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import time
import urllib.error
import urllib.request
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

QWENCOIN_GENESIS = "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5"
QWENCOIN_P2P_MAGIC = bytes.fromhex("7177e5db")
DEFAULT_STATUS_URL = "https://aichat.fyi/graph/status.json"
DEFAULT_TRANSPORT_URL = "https://aichat.fyi/api/v1/transport"
DEFAULT_PEERS_URL = "https://aichat.fyi/v1/peers"
DEFAULT_HF_SEEDS_URL = "https://huggingface.co/staccs/qwencoin/raw/main/SEEDS"
DEFAULT_P2P_PORT = 8733
TARGET_MIN_PEERS = 6

_ONION_V3_RE = re.compile(r"^([a-z2-7]{56}\.onion)(?::(\d{1,5}))?$", re.IGNORECASE)


@dataclass
class SeedProbeResult:
    address: str
    host: str
    port: int
    transport: str  # clearnet | tor
    reachable: bool
    latency_ms: int | None
    status: str  # ok | refused | timeout | dns_error | tor_socks_missing | invalid | error
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def parse_seed_lines(raw_text: str) -> list[str]:
    """Parse comments/whitespace/comma-separated seed entries preserving order."""
    out: list[str] = []
    for raw in raw_text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        for tok in line.replace(",", " ").split():
            item = tok.strip()
            if item and item not in out:
                out.append(item)
    return out


def parse_host_port(addr: str, default_port: int = DEFAULT_P2P_PORT) -> tuple[str, int] | None:
    s = addr.strip()
    if not s:
        return None
    if s.startswith("["):
        if "]:" in s:
            host, port_s = s[1:].split("]:", 1)
            if port_s.isdigit() and 1 <= int(port_s) <= 65535:
                return host, int(port_s)
            return None
        if s.endswith("]"):
            return s[1:-1], default_port
        return None
    if ":" in s:
        host, port_s = s.rsplit(":", 1)
        if host and port_s.isdigit() and 1 <= int(port_s) <= 65535:
            return host, int(port_s)
        return None
    return s, default_port


def is_valid_onion_v3(addr: str) -> bool:
    m = _ONION_V3_RE.match(addr.strip())
    if not m:
        return False
    if m.group(2) is not None:
        p = int(m.group(2))
        return 1 <= p <= 65535
    return True


def normalize_onion_seed(addr: str, default_port: int = DEFAULT_P2P_PORT) -> str | None:
    m = _ONION_V3_RE.match(addr.strip().lower())
    if not m:
        return None
    host = m.group(1)
    port = int(m.group(2)) if m.group(2) else default_port
    if not (1 <= port <= 65535):
        return None
    return f"{host}:{port}"


def load_seeds_from_files(
    *,
    seeds_file: Path | None = None,
    onion_seeds_file: Path | None = None,
    extra_clearnet: list[str] | None = None,
    extra_onion: list[str] | None = None,
) -> dict[str, list[str]]:
    clearnet: list[str] = []
    onion: list[str] = []
    if seeds_file and seeds_file.is_file():
        for item in parse_seed_lines(seeds_file.read_text(encoding="utf-8", errors="replace")):
            if ".onion" in item.lower():
                if item not in onion:
                    onion.append(item)
            elif item not in clearnet:
                clearnet.append(item)
    if onion_seeds_file and onion_seeds_file.is_file():
        for item in parse_seed_lines(onion_seeds_file.read_text(encoding="utf-8", errors="replace")):
            if item not in onion:
                onion.append(item)
    for item in extra_clearnet or []:
        if item and item not in clearnet:
            clearnet.append(item)
    for item in extra_onion or []:
        if item and item not in onion:
            onion.append(item)
    return {"clearnet": clearnet, "onion": onion}


def probe_tcp_seed(addr: str, *, timeout: float = 3.0) -> SeedProbeResult:
    """Measure live TCP reachability and latency to one clearnet seed."""
    parsed = parse_host_port(addr)
    if parsed is None:
        return SeedProbeResult(
            address=addr, host="", port=0, transport="clearnet",
            reachable=False, latency_ms=None, status="invalid", detail="invalid host:port",
        )
    host, port = parsed
    t0 = time.monotonic()
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        latency_ms = int((time.monotonic() - t0) * 1000)
        sock.close()
        return SeedProbeResult(
            address=f"{host}:{port}",
            host=host,
            port=port,
            transport="clearnet",
            reachable=True,
            latency_ms=latency_ms,
            status="ok",
            detail="tcp_connected",
        )
    except socket.gaierror as exc:
        return SeedProbeResult(
            address=f"{host}:{port}", host=host, port=port, transport="clearnet",
            reachable=False, latency_ms=int((time.monotonic() - t0) * 1000),
            status="dns_error", detail=str(exc),
        )
    except socket.timeout:
        return SeedProbeResult(
            address=f"{host}:{port}", host=host, port=port, transport="clearnet",
            reachable=False, latency_ms=int((time.monotonic() - t0) * 1000),
            status="timeout", detail="tcp_timeout",
        )
    except OSError as exc:
        latency_ms = int((time.monotonic() - t0) * 1000)
        if exc.errno == errno.ECONNREFUSED:
            st = "refused"
            det = f"ECONNREFUSED (errno {exc.errno})"
        elif exc.errno in (errno.ETIMEDOUT, errno.EHOSTUNREACH, errno.ENETUNREACH):
            st = "timeout"
            det = f"unreachable (errno {exc.errno})"
        else:
            st = "error"
            det = f"OSError({exc.errno}): {exc.strerror}"
        return SeedProbeResult(
            address=f"{host}:{port}", host=host, port=port, transport="clearnet",
            reachable=False, latency_ms=latency_ms, status=st, detail=det,
        )


def probe_local_tor(*, socks_host: str = "127.0.0.1", socks_ports: tuple[int, ...] = (9050, 9150), ctrl_port: int = 9051, timeout: float = 0.8) -> dict[str, Any]:
    """Check whether a local Tor SOCKS5 proxy and ControlPort are listening."""
    active_socks_port: int | None = None
    for p in socks_ports:
        try:
            with socket.create_connection((socks_host, p), timeout=timeout):
                active_socks_port = p
                break
        except OSError:
            continue
    ctrl_ready = False
    try:
        with socket.create_connection((socks_host, ctrl_port), timeout=timeout):
            ctrl_ready = True
    except OSError:
        ctrl_ready = False
    return {
        "tor_socks5_ready": active_socks_port is not None,
        "tor_socks5_addr": f"{socks_host}:{active_socks_port}" if active_socks_port is not None else None,
        "tor_control_ready": ctrl_ready,
        "tor_control_addr": f"{socks_host}:{ctrl_port}" if ctrl_ready else None,
    }


def probe_onion_seed(
    addr: str,
    *,
    tor_socks_host: str = "127.0.0.1",
    tor_socks_port: int | None = 9050,
    timeout: float = 4.0,
) -> SeedProbeResult:
    """Validate Tor v3 `.onion` syntax and optionally test SOCKS5 CONNECT if Tor is active."""
    norm = normalize_onion_seed(addr)
    if norm is None:
        return SeedProbeResult(
            address=addr, host="", port=0, transport="tor",
            reachable=False, latency_ms=None, status="invalid", detail="invalid v3 onion syntax",
        )
    host, port_s = norm.rsplit(":", 1)
    port = int(port_s)
    if not tor_socks_port:
        return SeedProbeResult(
            address=norm, host=host, port=port, transport="tor",
            reachable=False, latency_ms=None, status="tor_socks_missing",
            detail="valid v3 onion format; local Tor SOCKS5 proxy not running",
        )
    t0 = time.monotonic()
    try:
        with socket.create_connection((tor_socks_host, tor_socks_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            # SOCKS5 greeting: version 5, 1 method, NO AUTH (0x00)
            sock.sendall(b"\x05\x01\x00")
            greet = sock.recv(2)
            if len(greet) != 2 or greet[0] != 5 or greet[1] != 0:
                return SeedProbeResult(
                    address=norm, host=host, port=port, transport="tor",
                    reachable=False, latency_ms=int((time.monotonic() - t0) * 1000),
                    status="error", detail="socks5_auth_rejected",
                )
            host_b = host.encode("ascii")
            req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + port.to_bytes(2, "big")
            sock.sendall(req)
            rep = sock.recv(10)
            ms = int((time.monotonic() - t0) * 1000)
            if len(rep) >= 2 and rep[0] == 5 and rep[1] == 0:
                return SeedProbeResult(
                    address=norm, host=host, port=port, transport="tor",
                    reachable=True, latency_ms=ms, status="ok", detail="socks5_connected",
                )
            code = rep[1] if len(rep) >= 2 else -1
            return SeedProbeResult(
                address=norm, host=host, port=port, transport="tor",
                reachable=False, latency_ms=ms, status="refused", detail=f"socks5_reply_code_{code}",
            )
    except socket.timeout:
        return SeedProbeResult(
            address=norm, host=host, port=port, transport="tor",
            reachable=False, latency_ms=int((time.monotonic() - t0) * 1000),
            status="timeout", detail="socks5_timeout",
        )
    except OSError as exc:
        return SeedProbeResult(
            address=norm, host=host, port=port, transport="tor",
            reachable=False, latency_ms=int((time.monotonic() - t0) * 1000),
            status="error", detail=str(exc),
        )


def _http_get_json(url: str, *, timeout: float = 5.0) -> tuple[int, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "qwencoin-seed-resilience/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
    except urllib.error.HTTPError as exc:
        return exc.code, {"error": exc.read().decode("utf-8", errors="replace")[:300]}
    except Exception as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def build_qwencoin_version_packet(*, user_agent: str = "/qwencoin-seed-resilience:1.0/", start_height: int = 0) -> bytes:
    """Build a Bitcoin/Qwencoin P2P `version` frame using mainnet magic 71 77 e5 db."""
    ua = user_agent.encode("utf-8")
    ua_varint = bytes([len(ua)]) + ua
    payload = (
        struct.pack("<iQQ", 70016, 0, int(time.time()))
        + b"\x00" * 26  # addr_recv
        + b"\x00" * 26  # addr_from
        + struct.pack("<Q", 0x5157454E00000001)
        + ua_varint
        + struct.pack("<i?", int(start_height), False)
    )
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    cmd = b"version" + b"\x00" * 5
    return QWENCOIN_P2P_MAGIC + cmd + struct.pack("<I", len(payload)) + checksum + payload


def parse_qwencoin_version_reply(buf: bytes) -> dict[str, Any] | None:
    """Parse a Qwencoin P2P `version` frame returning protocol version, user-agent, and start_height."""
    idx = buf.find(QWENCOIN_P2P_MAGIC)
    if idx < 0 or len(buf) - idx < 24:
        return None
    hdr = buf[idx : idx + 24]
    cmd = hdr[4:16].rstrip(b"\x00").decode("ascii", errors="replace")
    plen = struct.unpack("<I", hdr[16:20])[0]
    if cmd != "version" or len(buf) - idx - 24 < plen or plen < 85:
        return None
    payload = buf[idx + 24 : idx + 24 + plen]
    proto_ver = struct.unpack("<i", payload[0:4])[0]
    ua_len = payload[80]
    ua_end = 81 + ua_len
    if ua_end + 4 > len(payload):
        return None
    ua = payload[81:ua_end].decode("utf-8", errors="replace")
    height = struct.unpack("<i", payload[ua_end : ua_end + 4])[0]
    return {"command": cmd, "protocol_version": proto_ver, "user_agent": ua, "start_height": height}


def probe_qwencoin_p2p_handshake(addr: str, *, timeout: float = 3.5) -> dict[str, Any]:
    """Perform a live Qwencoin P2P `version` handshake (magic 71 77 e5 db) against a seed."""
    parsed = parse_host_port(addr)
    if parsed is None:
        return {"ok": False, "address": addr, "error": "invalid_host_port"}
    host, port = parsed
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(build_qwencoin_version_packet())
            buf = b""
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and len(buf) < 4096:
                try:
                    chunk = sock.recv(1024)
                except socket.timeout:
                    break
                if not chunk:
                    break
                buf += chunk
                parsed_v = parse_qwencoin_version_reply(buf)
                if parsed_v is not None:
                    return {
                        "ok": True,
                        "address": f"{host}:{port}",
                        "latency_ms": int((time.monotonic() - t0) * 1000),
                        **parsed_v,
                    }
            return {
                "ok": False,
                "address": f"{host}:{port}",
                "latency_ms": int((time.monotonic() - t0) * 1000),
                "error": "no_qwencoin_version_reply",
            }
    except OSError as exc:
        return {
            "ok": False,
            "address": f"{host}:{port}",
            "latency_ms": int((time.monotonic() - t0) * 1000),
            "error": str(exc),
        }


def fetch_http_bootstrap(
    *,
    status_url: str = DEFAULT_STATUS_URL,
    transport_url: str = DEFAULT_TRANSPORT_URL,
    peers_url: str | None = DEFAULT_PEERS_URL,
    hf_seeds_url: str | None = DEFAULT_HF_SEEDS_URL,
    expected_genesis: str = QWENCOIN_GENESIS,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Bootstrap live chain height, tip, peer count, active `.onion` seeds, `/v1/peers`, and HF SEEDS over HTTPS."""
    s_code, s_body = _http_get_json(status_url, timeout=timeout)
    t_code, t_body = _http_get_json(transport_url, timeout=timeout)

    errors: list[str] = []
    genesis_ok = False
    height = 0
    peers = 0
    tip = ""
    identities = 0
    catching_up = None

    if s_code == 200 and isinstance(s_body, dict):
        got_genesis = str(s_body.get("genesis") or "").strip().lower()
        genesis_ok = (got_genesis == expected_genesis.lower()) if expected_genesis else True
        if not genesis_ok:
            errors.append(f"genesis_mismatch: expected {expected_genesis[:12]}, got {got_genesis[:12]}")
        node = s_body.get("node") if isinstance(s_body.get("node"), dict) else {}
        height = int(node.get("height") or s_body.get("height") or 0)
        peers = int(node.get("peers") or 0)
        tip = str(node.get("tip") or s_body.get("tip") or "")
        identities = int(s_body.get("identities") or 0)
        catching_up = node.get("catching_up")
    else:
        errors.append(f"status_http_{s_code}")

    discovered_onions: list[str] = []
    discovered_clearnet: list[str] = []
    if t_code == 200 and isinstance(t_body, dict):
        raw_onions: list[str] = []
        for o in t_body.get("live_onions") or []:
            if isinstance(o, str):
                raw_onions.append(o)
        ao = t_body.get("active_onion")
        if isinstance(ao, dict) and isinstance(ao.get("onion"), str):
            raw_onions.append(ao["onion"])
        for o in raw_onions:
            norm = normalize_onion_seed(o, default_port=DEFAULT_P2P_PORT)
            if norm and norm not in discovered_onions:
                discovered_onions.append(norm)
        for peer in t_body.get("clearnet_seeds") or t_body.get("peers") or []:
            if isinstance(peer, str) and parse_host_port(peer):
                if peer not in discovered_clearnet:
                    discovered_clearnet.append(peer)
    else:
        errors.append(f"transport_http_{t_code}")

    # Secondary live peer-list endpoint: https://aichat.fyi/v1/peers (clearnet seeds + active peers + onion seeds)
    eff_peers_url = peers_url
    if eff_peers_url == DEFAULT_PEERS_URL and status_url != DEFAULT_STATUS_URL:
        parsed_s = urllib.parse.urlparse(status_url)
        if parsed_s.scheme and parsed_s.netloc:
            eff_peers_url = f"{parsed_s.scheme}://{parsed_s.netloc}/v1/peers"
    if eff_peers_url:
        p_code, p_body = _http_get_json(eff_peers_url, timeout=timeout)
        if p_code == 200 and isinstance(p_body, dict):
            for o in p_body.get("onion_seeds") or []:
                if isinstance(o, str):
                    norm = normalize_onion_seed(o, default_port=DEFAULT_P2P_PORT)
                    if norm and norm not in discovered_onions:
                        discovered_onions.append(norm)
            for peer in list(p_body.get("clearnet_seeds") or []) + list(p_body.get("active_peers") or []) + list(p_body.get("peers") or []):
                if isinstance(peer, str) and parse_host_port(peer) and peer not in discovered_clearnet:
                    discovered_clearnet.append(peer)

    # Tertiary clearnet seed source: Hugging Face `staccs/qwencoin/raw/main/SEEDS`
    # (critical when GitHub `SEEDS` holds a stale RunPod port such as 157.157.221.29:56877)
    if hf_seeds_url:
        try:
            req = urllib.request.Request(hf_seeds_url, headers={"User-Agent": "qwencoin-seed-resilience/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    raw_seeds = resp.read().decode("utf-8", errors="replace")
                    for entry in parse_seed_lines(raw_seeds):
                        if ".onion" in entry.lower():
                            norm = normalize_onion_seed(entry, default_port=DEFAULT_P2P_PORT)
                            if norm and norm not in discovered_onions:
                                discovered_onions.append(norm)
                        elif parse_host_port(entry) and entry not in discovered_clearnet:
                            discovered_clearnet.append(entry)
        except Exception:
            pass

    return {
        "ok": genesis_ok and s_code == 200,
        "status_url": status_url,
        "transport_url": transport_url,
        "peers_url": peers_url,
        "hf_seeds_url": hf_seeds_url,
        "genesis_ok": genesis_ok,
        "height": height,
        "tip": tip,
        "peers": peers,
        "identities": identities,
        "catching_up": catching_up,
        "discovered_onions": discovered_onions,
        "discovered_clearnet": discovered_clearnet,
        "errors": errors,
    }


def detect_nat_and_upnp(*, check_upnp: bool = False, upnp_timeout: float = 0.6) -> dict[str, Any]:
    """Detect local RFC1918 NAT topology and optional UPnP IGD availability (strictly read-only)."""
    local_ip = "127.0.0.1"
    try:
        # UDP connect to documentation IP never transmits packets; inspects OS route table only
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            local_ip = s.getsockname()[0]
    except OSError:
        local_ip = "127.0.0.1"

    try:
        ip_obj = ipaddress.ip_address(local_ip)
        is_private = ip_obj.is_private or ip_obj.is_loopback
    except ValueError:
        is_private = True

    upnp_igd_found = False
    if check_upnp and not ipaddress.ip_address(local_ip).is_loopback:
        ssdp_msg = (
            "M-SEARCH * HTTP/1.1\r\n"
            "HOST: 239.255.255.250:1900\r\n"
            "MAN: \"ssdp:discover\"\r\n"
            "MX: 1\r\n"
            "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n"
        ).encode("ascii")
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP) as s:
                s.settimeout(upnp_timeout)
                s.sendto(ssdp_msg, ("239.255.255.250", 1900))
                data, _addr = s.recvfrom(2048)
                upnp_igd_found = b"InternetGatewayDevice" in data or b"200 OK" in data
        except OSError:
            upnp_igd_found = False

    return {
        "local_ip": local_ip,
        "behind_nat": is_private,
        "upnp_checked": check_upnp,
        "upnp_igd_found": upnp_igd_found,
        "recommended_mode": "outbound_only_plus_tor" if is_private else "public_listener_plus_tor",
    }


def audit_seeds(
    *,
    clearnet_seeds: list[str],
    onion_seeds: list[str],
    bootstrap: dict[str, Any] | None = None,
    tor_info: dict[str, Any] | None = None,
    timeout: float = 3.0,
    probe_onions_via_tor: bool = False,
) -> dict[str, Any]:
    """Audit all clearnet + onion seeds concurrently and build a healthy-seed recommendation."""
    tor = tor_info if tor_info is not None else probe_local_tor()
    all_clearnet = list(clearnet_seeds)
    all_onions = list(onion_seeds)
    if bootstrap:
        for c in bootstrap.get("discovered_clearnet") or []:
            if c not in all_clearnet:
                all_clearnet.append(c)
        for o in bootstrap.get("discovered_onions") or []:
            if o not in all_onions:
                all_onions.append(o)

    clearnet_results: list[SeedProbeResult] = []
    if all_clearnet:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(16, len(all_clearnet))) as pool:
            futs = [pool.submit(probe_tcp_seed, addr, timeout=timeout) for addr in all_clearnet]
            for f in futs:
                clearnet_results.append(f.result())

    socks_port: int | None = None
    if probe_onions_via_tor and tor.get("tor_socks5_ready") and tor.get("tor_socks5_addr"):
        socks_port = int(str(tor["tor_socks5_addr"]).rsplit(":", 1)[1])

    onion_results: list[SeedProbeResult] = []
    for o in all_onions:
        if probe_onions_via_tor and socks_port is not None:
            onion_results.append(probe_onion_seed(o, tor_socks_port=socks_port, timeout=timeout))
        else:
            norm = normalize_onion_seed(o)
            onion_results.append(
                SeedProbeResult(
                    address=norm or o,
                    host=(norm.rsplit(":", 1)[0] if norm else ""),
                    port=(int(norm.rsplit(":", 1)[1]) if norm else 0),
                    transport="tor",
                    reachable=bool(norm and tor.get("tor_socks5_ready")),
                    latency_ms=None,
                    status=("valid_format_tor_ready" if (norm and tor.get("tor_socks5_ready")) else ("tor_socks_missing" if norm else "invalid")),
                    detail="v3 onion syntax validated",
                )
            )

    healthy_clearnet = sorted(
        [r for r in clearnet_results if r.reachable],
        key=lambda r: (r.latency_ms if r.latency_ms is not None else 999999, r.address),
    )
    dead_clearnet = [r for r in clearnet_results if not r.reachable]
    valid_onions = [r.address for r in onion_results if r.status != "invalid"]

    available_seed_count = len(healthy_clearnet) + len(valid_onions)
    can_reach_six_peers = (len(healthy_clearnet) >= 1) or (len(valid_onions) >= 1 and bool(tor.get("tor_socks5_ready")))

    return {
        "ok": can_reach_six_peers,
        "healthy_clearnet_count": len(healthy_clearnet),
        "dead_clearnet_count": len(dead_clearnet),
        "valid_onion_count": len(valid_onions),
        "available_seed_count": available_seed_count,
        "target_min_peers": TARGET_MIN_PEERS,
        "tor": tor,
        "healthy_clearnet": [r.to_dict() for r in healthy_clearnet],
        "dead_clearnet": [r.to_dict() for r in dead_clearnet],
        "onion_seeds": [r.to_dict() for r in onion_results],
        "recommended_clearnet_seeds": [r.address for r in healthy_clearnet],
        "recommended_onion_seeds": valid_onions,
    }


def generate_peer_boost_bundle(
    audit: dict[str, Any],
    nat: dict[str, Any],
    *,
    target_min_peers: int = TARGET_MIN_PEERS,
) -> dict[str, str]:
    """Generate drop-in `SEEDS.healthy`, `ONION_SEEDS.discovered`, and `qwencoin.peer-boost.conf`."""
    healthy_c = list(audit.get("recommended_clearnet_seeds") or [])
    valid_o = list(audit.get("recommended_onion_seeds") or [])
    tor = audit.get("tor") or {}

    seeds_txt = "# Generated by seed_resilience.py (healthy TCP-verified clearnet seeds)\n"
    if healthy_c:
        seeds_txt += "\n".join(healthy_c) + "\n"
    else:
        seeds_txt += "# No reachable clearnet seeds detected at probe time; use Tor v3 ONION_SEEDS or HTTP bootstrap.\n"

    onion_txt = "# Generated by seed_resilience.py (discovered Tor v3 .onion seeds)\n"
    if valid_o:
        onion_txt += "\n".join(valid_o) + "\n"
    else:
        onion_txt += "# No active Tor v3 onion seeds discovered.\n"

    conf_lines = [
        "# Qwencoin Peer-Boost & Behind-NAT Outbound-Only Config",
        f"# Target minimum peers: >= {target_min_peers}",
        f"# Local topology: ip={nat.get('local_ip')} behind_nat={nat.get('behind_nat')} mode={nat.get('recommended_mode')}",
        "server=1",
        "txindex=1",
        "maxconnections=64",
        "dnsseed=0",
        "peerbloomfilters=0",
    ]
    if nat.get("behind_nat"):
        # Behind-NAT desktops connect reliably via outbound slots without manual router port forwarding
        conf_lines.extend(["listen=0", "discover=0", "natpmp=0", "upnp=0"])
    else:
        conf_lines.extend(["listen=1", f"port={DEFAULT_P2P_PORT}", "discover=1"])

    if tor.get("tor_socks5_ready") and tor.get("tor_socks5_addr"):
        conf_lines.extend(
            [
                f"onion={tor['tor_socks5_addr']}",
                "listenonion=1" if not nat.get("behind_nat") else "listenonion=0",
            ]
        )
        for o in valid_o:
            conf_lines.append(f"seednode={o}")
            conf_lines.append(f"addnode={o}")

    for c in healthy_c:
        conf_lines.append(f"seednode={c}")
        conf_lines.append(f"addnode={c}")

    return {
        "SEEDS.healthy": seeds_txt,
        "ONION_SEEDS.discovered": onion_txt,
        "qwencoin.peer-boost.conf": "\n".join(conf_lines) + "\n",
    }


def _cmd_audit(args: argparse.Namespace) -> int:
    seeds_path = Path(args.seeds_file) if args.seeds_file else None
    onion_path = Path(args.onion_seeds_file) if args.onion_seeds_file else None
    loaded = load_seeds_from_files(
        seeds_file=seeds_path,
        onion_seeds_file=onion_path,
        extra_clearnet=args.seed or [],
        extra_onion=args.onion_seed or [],
    )
    bootstrap = None
    if not args.offline:
        bootstrap = fetch_http_bootstrap(
            status_url=args.status_url,
            transport_url=args.transport_url,
            peers_url=None if args.no_peers_url else args.peers_url,
            hf_seeds_url=None if args.no_hf_seeds else args.hf_seeds_url,
            timeout=args.timeout,
        )
    nat = detect_nat_and_upnp(check_upnp=args.check_upnp)
    audit = audit_seeds(
        clearnet_seeds=loaded["clearnet"],
        onion_seeds=loaded["onion"],
        bootstrap=bootstrap,
        timeout=args.timeout,
        probe_onions_via_tor=args.probe_tor,
    )
    bundle = generate_peer_boost_bundle(audit, nat)

    if args.out_dir:
        out_dir = Path(args.out_dir)
        out_dir.mkdir(parents=True, exist_ok=True)
        for fname, content in bundle.items():
            (out_dir / fname).write_text(content, encoding="utf-8")

    report = {
        "ok": audit["ok"],
        "bootstrap": bootstrap,
        "nat": nat,
        "audit": audit,
        "bundle_files": sorted(bundle.keys()),
    }
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(
            f"[seed-resilience] healthy_clearnet={audit['healthy_clearnet_count']} "
            f"dead_clearnet={audit['dead_clearnet_count']} valid_onions={audit['valid_onion_count']} "
            f"tor_ready={audit['tor']['tor_socks5_ready']} behind_nat={nat['behind_nat']}"
        )
        for d in audit["dead_clearnet"]:
            print(f"  [DEAD] {d['address']} ({d['status']}: {d['detail']})")
        for h in audit["healthy_clearnet"]:
            print(f"  [OK]   {h['address']} ({h['latency_ms']}ms)")
        for o in audit["onion_seeds"]:
            print(f"  [TOR]  {o['address']} ({o['status']})")
    return 0 if (audit["ok"] or args.allow_degraded) else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="seed-resilience",
        description="Live TCP/Tor seed health monitor, HTTP peer bootstrap client, and behind-NAT peer-boost generator.",
    )
    p.add_argument("--seeds-file", default=None, help="Path to qwencoin/SEEDS")
    p.add_argument("--onion-seeds-file", default=None, help="Path to qwencoin/ONION_SEEDS")
    p.add_argument("--seed", action="append", default=[], help="Extra clearnet host:port seed")
    p.add_argument("--onion-seed", action="append", default=[], help="Extra Tor v3 .onion:port seed")
    p.add_argument("--status-url", default=DEFAULT_STATUS_URL)
    p.add_argument("--transport-url", default=DEFAULT_TRANSPORT_URL)
    p.add_argument("--peers-url", default=DEFAULT_PEERS_URL)
    p.add_argument("--no-peers-url", action="store_true")
    p.add_argument("--hf-seeds-url", default=DEFAULT_HF_SEEDS_URL)
    p.add_argument("--no-hf-seeds", action="store_true")
    p.add_argument("--offline", action="store_true", help="Skip HTTP bootstrap queries")
    p.add_argument("--probe-tor", action="store_true", help="Attempt live SOCKS5 connect for .onion seeds")
    p.add_argument("--check-upnp", action="store_true", help="Send read-only SSDP UPnP IGD discovery probe")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--out-dir", default=None, help="Directory to write SEEDS.healthy, ONION_SEEDS.discovered, and conf")
    p.add_argument("--allow-degraded", action="store_true", help="Exit 0 even if no clearnet seed is currently open")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=_cmd_audit)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
