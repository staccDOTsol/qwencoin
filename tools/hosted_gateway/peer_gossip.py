"""Live BIP-340 Signed Peer Gossip Registry & Active Reachability Prober.

Pure Python 3 stdlib (zero external dependencies, zero `leanify` imports).
Verifies signed peer announcements from community Qwencoin nodes, probes clearnet
TCP reachability (and optional Tor SOCKS5h `.onion` reachability) in a lightweight
non-blocking background thread, computes consensus-resistant median & best live
chain height, prunes stale/dead peers past TTL, and feeds truthful live peer lists
into `GET /v1/peers`.
"""
from __future__ import annotations

import concurrent.futures
import os
import socket
import statistics
import threading
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .worker_auth import (
    QWENCOIN_GENESIS_HASH,
    PeerAnnounceVerifier,
)

DEFAULT_PEER_TTL_S = 300.0
DEFAULT_PROBE_INTERVAL_S = 30.0
DEFAULT_PROBE_TIMEOUT_S = 2.5
DEFAULT_MAX_PEERS = 512
DEFAULT_MAX_PROBE_FAILURES = 3

_AUTH_ERROR_CODES = frozenset(
    {
        "invalid_signature",
        "invalid_sig_format",
        "invalid_pubkey",
        "timestamp_expired",
        "nonce_replayed",
    }
)
_RATE_LIMIT_ERROR_CODES = frozenset({"rate_limited_ip", "rate_limited_pubkey"})


def parse_tor_socks5_spec(raw: str | tuple[str, int] | None) -> tuple[str, int] | None:
    """Parse a Tor SOCKS5 proxy address (`127.0.0.1:9050` or `(host, port)`)."""
    if raw is None:
        return None
    if isinstance(raw, tuple) and len(raw) == 2:
        host = str(raw[0]).strip()
        port = int(raw[1])
        return (host, port) if host and 1 <= port <= 65535 else None
    s = str(raw).strip()
    if not s or ":" not in s:
        return None
    host, _, port_s = s.rpartition(":")
    host = host.strip("[]")
    if not host or not port_s.isdigit():
        return None
    port = int(port_s)
    return (host, port) if 1 <= port <= 65535 else None


def _split_host_port(addr: str) -> tuple[str, int] | None:
    s = str(addr or "").strip()
    if not s:
        return None
    if s.startswith("["):
        if "]:" not in s:
            return None
        host, port_s = s[1:].split("]:", 1)
    elif ":" in s:
        host, _, port_s = s.rpartition(":")
    else:
        return None
    if not host or not port_s.isdigit():
        return None
    port = int(port_s)
    return (host, port) if 1 <= port <= 65535 else None


def probe_clearnet_tcp(addr: str, *, timeout: float = DEFAULT_PROBE_TIMEOUT_S) -> dict[str, Any]:
    """Verify clearnet TCP reachability and measure connect RTT in milliseconds."""
    hp = _split_host_port(addr)
    if hp is None:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "invalid_addr"}
    host, port = hp
    t0 = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            rtt_ms = max(0, int(round((time.monotonic() - t0) * 1000)))
            return {"reachable": True, "rtt_ms": rtt_ms, "height": None, "error": ""}
    except socket.timeout:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "tcp_timeout"}
    except OSError as exc:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": f"tcp_error:{exc.errno or type(exc).__name__}"}


def probe_tor_socks5(
    addr: str,
    *,
    socks_host: str,
    socks_port: int,
    timeout: float = 4.0,
) -> dict[str, Any]:
    """Verify `.onion:port` reachability via local Tor SOCKS5h proxy (RFC 1928 ATYP=0x03, zero DNS leak)."""
    hp = _split_host_port(addr)
    if hp is None:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "invalid_addr"}
    host, port = hp
    host_b = host.encode("ascii", errors="ignore")
    if not host_b or len(host_b) > 255:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "invalid_addr"}
    t0 = time.monotonic()
    try:
        with socket.create_connection((socks_host, socks_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            greet = sock.recv(2)
            if len(greet) != 2 or greet[0] != 5 or greet[1] != 0:
                return {"reachable": False, "rtt_ms": None, "height": None, "error": "socks5_auth_rejected"}
            req = b"\x05\x01\x00\x03" + bytes([len(host_b)]) + host_b + port.to_bytes(2, "big")
            sock.sendall(req)
            rep = sock.recv(10)
            rtt_ms = max(0, int(round((time.monotonic() - t0) * 1000)))
            if len(rep) >= 2 and rep[0] == 5 and rep[1] == 0:
                return {"reachable": True, "rtt_ms": rtt_ms, "height": None, "error": ""}
            code = rep[1] if len(rep) >= 2 else -1
            return {"reachable": False, "rtt_ms": None, "height": None, "error": f"socks5_reply_{code}"}
    except socket.timeout:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": "socks5_timeout"}
    except OSError as exc:
        return {"reachable": False, "rtt_ms": None, "height": None, "error": f"socks5_error:{exc.errno or type(exc).__name__}"}


def default_peer_probe(
    addr: str,
    transport: str,
    timeout: float = DEFAULT_PROBE_TIMEOUT_S,
    *,
    tor_socks5: tuple[str, int] | None = None,
) -> dict[str, Any]:
    """Default reachability probe for clearnet TCP and optional Tor SOCKS5h `.onion` peers."""
    if transport == "tor":
        if tor_socks5 is None:
            return {"reachable": None, "rtt_ms": None, "height": None, "error": "tor_socks5_not_configured"}
        return probe_tor_socks5(
            addr,
            socks_host=tor_socks5[0],
            socks_port=tor_socks5[1],
            timeout=max(timeout, 4.0),
        )
    return probe_clearnet_tcp(addr, timeout=timeout)


@dataclass
class PeerRecord:
    pubkey: str
    addr: str
    transport: str  # clearnet | tor
    genesis_hash: str
    height: int
    services: int | str
    agent_version: str
    announced_ts: int
    first_seen: float
    last_seen: float
    verified: bool = False
    reachable: bool | None = None
    rtt_ms: int | None = None
    probed_height: int | None = None
    last_probed: float | None = None
    probe_error: str = ""
    consecutive_failures: int = 0

    @property
    def effective_height(self) -> int:
        if self.probed_height is not None and self.probed_height > 0:
            return int(self.probed_height)
        return int(self.height)

    def to_dict(self, *, now: float, ttl_s: float) -> dict[str, Any]:
        return {
            "addr": self.addr,
            "transport": self.transport,
            "pubkey": self.pubkey,
            "height": self.effective_height,
            "announced_height": int(self.height),
            "probed_height": int(self.probed_height) if self.probed_height is not None else None,
            "services": self.services,
            "agent_version": self.agent_version,
            "verified": bool(self.verified),
            "reachable": self.reachable,
            "rtt_ms": int(self.rtt_ms) if self.rtt_ms is not None else None,
            "last_seen": int(self.last_seen),
            "last_probed": int(self.last_probed) if self.last_probed is not None else None,
            "ttl_remaining_s": max(0, int(ttl_s - (now - self.last_seen))),
            "probe_error": self.probe_error,
        }


class PeerGossipRegistry:
    """Thread-safe signed peer registry with non-blocking active reachability & tip prober."""

    def __init__(
        self,
        *,
        expected_genesis_hash: str = QWENCOIN_GENESIS_HASH,
        peer_ttl_s: float = DEFAULT_PEER_TTL_S,
        probe_interval_s: float = DEFAULT_PROBE_INTERVAL_S,
        probe_timeout_s: float = DEFAULT_PROBE_TIMEOUT_S,
        max_peers: int = DEFAULT_MAX_PEERS,
        max_probe_failures: int = DEFAULT_MAX_PROBE_FAILURES,
        max_skew_s: int = 120,
        max_per_ip_per_min: int = 30,
        max_per_pubkey_per_min: int = 10,
        allow_loopback: bool = False,
        tor_socks5: str | tuple[str, int] | None = None,
        probe_fn: Callable[[str, str, float], dict[str, Any]] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.expected_genesis_hash = str(expected_genesis_hash).strip().lower()
        self.peer_ttl_s = max(1.0, float(peer_ttl_s))
        self.probe_interval_s = max(0.05, float(probe_interval_s))
        self.probe_timeout_s = max(0.1, float(probe_timeout_s))
        self.max_peers = max(1, int(max_peers))
        self.max_probe_failures = max(1, int(max_probe_failures))
        self.allow_loopback = bool(allow_loopback)

        raw_tor = tor_socks5 if tor_socks5 is not None else os.environ.get("QWEN_TOR_SOCKS5", "").strip()
        self.tor_socks5 = parse_tor_socks5_spec(raw_tor) if raw_tor else None
        self._probe_fn = probe_fn
        self._clock = clock or time.time
        self.verifier = PeerAnnounceVerifier(
            expected_genesis_hash=self.expected_genesis_hash,
            max_skew_s=max_skew_s,
            max_per_ip_per_min=max_per_ip_per_min,
            max_per_pubkey_per_min=max_per_pubkey_per_min,
            allow_loopback=self.allow_loopback,
        )

        self._lock = threading.Lock()
        self._peers: dict[str, PeerRecord] = {}
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _now(self) -> float:
        return float(self._clock())

    def _run_probe(self, addr: str, transport: str) -> dict[str, Any]:
        if self._probe_fn is not None:
            res = self._probe_fn(addr, transport, self.probe_timeout_s)
            return dict(res) if isinstance(res, Mapping) else {"reachable": False, "rtt_ms": None, "height": None, "error": "invalid_probe_result"}
        return default_peer_probe(addr, transport, self.probe_timeout_s, tor_socks5=self.tor_socks5)

    def start(self) -> None:
        """Start the lightweight background prober daemon thread (idempotent)."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._prober_loop, name="qwg-peer-prober", daemon=True)
            self._thread.start()

    def stop(self, *, timeout: float = 2.0) -> None:
        """Signal the background prober thread to stop and wait briefly for exit."""
        self._stop_event.set()
        self._wake_event.set()
        th = self._thread
        if th is not None and th.is_alive():
            th.join(timeout=timeout)

    def _prober_loop(self) -> None:
        while not self._stop_event.is_set():
            self._wake_event.wait(timeout=self.probe_interval_s)
            self._wake_event.clear()
            if self._stop_event.is_set():
                break
            try:
                self.probe_once()
            except Exception:  # noqa: BLE001
                pass

    def _evict_locked(self, now: float) -> int:
        expired = [
            pk
            for pk, rec in self._peers.items()
            if (now - rec.last_seen) > self.peer_ttl_s or rec.consecutive_failures >= self.max_probe_failures
        ]
        for pk in expired:
            self._peers.pop(pk, None)
        return len(expired)

    def prune(self, *, now: float | None = None) -> int:
        cur = self._now() if now is None else float(now)
        with self._lock:
            return self._evict_locked(cur)

    def announce(
        self,
        payload: Mapping[str, Any],
        *,
        client_ip: str = "127.0.0.1",
        now: float | None = None,
    ) -> tuple[bool, str, int, dict[str, Any] | None]:
        """Verify and register a BIP-340 signed peer announcement.

        Returns `(ok, reason, http_status, peer_dict)`.
        Never blocks on network probing; signals the background prober asynchronously.
        """
        cur = self._now() if now is None else float(now)
        ok, reason, parsed = self.verifier.verify(payload, client_ip=client_ip, now=cur)
        if not ok or parsed is None:
            if reason in _RATE_LIMIT_ERROR_CODES:
                status = 429
            elif reason in _AUTH_ERROR_CODES:
                status = 401
            else:
                status = 400
            return False, reason, status, None

        pub = parsed["pubkey"]
        addr = parsed["addr"]
        transport = parsed["transport"]

        with self._lock:
            self._evict_locked(cur)
            existing = self._peers.get(pub)
            if existing is not None:
                addr_changed = existing.addr != addr or existing.transport != transport
                existing.addr = addr
                existing.transport = transport
                existing.height = int(parsed["height"])
                existing.services = parsed["services"]
                existing.agent_version = parsed["agent_version"]
                existing.announced_ts = int(parsed["timestamp"])
                existing.last_seen = cur
                if addr_changed:
                    existing.verified = False
                    existing.reachable = None
                    existing.rtt_ms = None
                    existing.probed_height = None
                    existing.last_probed = None
                    existing.probe_error = ""
                    existing.consecutive_failures = 0
                elif not existing.verified:
                    # Re-probe immediately when a previously unverified/failed node heartbeats again
                    existing.last_probed = None
                rec = existing
            else:
                if len(self._peers) >= self.max_peers:
                    # Evict oldest unverified peer first, else oldest seen peer
                    victim = min(
                        self._peers.values(),
                        key=lambda r: (1 if r.verified else 0, r.last_seen),
                    )
                    self._peers.pop(victim.pubkey, None)
                rec = PeerRecord(
                    pubkey=pub,
                    addr=addr,
                    transport=transport,
                    genesis_hash=parsed["genesis_hash"],
                    height=int(parsed["height"]),
                    services=parsed["services"],
                    agent_version=parsed["agent_version"],
                    announced_ts=int(parsed["timestamp"]),
                    first_seen=cur,
                    last_seen=cur,
                )
                self._peers[pub] = rec
            peer_dict = rec.to_dict(now=cur, ttl_s=self.peer_ttl_s)

        # Wake background prober immediately for freshly announced / unprobed peer
        self._wake_event.set()
        return True, "ok", 200, peer_dict

    def probe_once(self, *, now: float | None = None, force: bool = False) -> dict[str, Any]:
        """Run one non-blocking probe pass across due peers and prune expired/dead ones."""
        cur = self._now() if now is None else float(now)
        with self._lock:
            pruned = self._evict_locked(cur)
            targets: list[tuple[str, str, str]] = []
            for pk, rec in self._peers.items():
                due = force or rec.last_probed is None or (cur - rec.last_probed) >= self.probe_interval_s
                if due:
                    targets.append((pk, rec.addr, rec.transport))

        if not targets:
            return {"probed": 0, "verified": 0, "failed": 0, "skipped": 0, "pruned": pruned}

        results: dict[str, tuple[str, dict[str, Any]]] = {}
        max_workers = min(8, len(targets))
        if max_workers == 1:
            pk, addr, transport = targets[0]
            try:
                results[pk] = (addr, self._run_probe(addr, transport))
            except Exception as exc:  # noqa: BLE001
                results[pk] = (addr, {"reachable": False, "rtt_ms": None, "height": None, "error": f"probe_exc:{type(exc).__name__}"})
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as ex:
                fut_map = {ex.submit(self._run_probe, addr, transport): (pk, addr) for pk, addr, transport in targets}
                for fut in concurrent.futures.as_completed(fut_map):
                    pk, addr = fut_map[fut]
                    try:
                        results[pk] = (addr, fut.result())
                    except Exception as exc:  # noqa: BLE001
                        results[pk] = (addr, {"reachable": False, "rtt_ms": None, "height": None, "error": f"probe_exc:{type(exc).__name__}"})

        verified_n = 0
        failed_n = 0
        skipped_n = 0
        done_ts = self._now() if now is None else float(now)
        with self._lock:
            for pk, (probed_addr, res) in results.items():
                rec = self._peers.get(pk)
                if rec is None or rec.addr != probed_addr:
                    continue
                rec.last_probed = done_ts
                reachable = res.get("reachable")
                rec.probe_error = str(res.get("error") or "")
                raw_h = res.get("height")
                if isinstance(raw_h, int) and not isinstance(raw_h, bool) and raw_h > 0:
                    rec.probed_height = raw_h
                if reachable is True:
                    rec.verified = True
                    rec.reachable = True
                    raw_rtt = res.get("rtt_ms")
                    rec.rtt_ms = int(raw_rtt) if isinstance(raw_rtt, (int, float)) and not isinstance(raw_rtt, bool) else 0
                    rec.consecutive_failures = 0
                    verified_n += 1
                elif reachable is False:
                    rec.verified = False
                    rec.reachable = False
                    rec.rtt_ms = None
                    rec.consecutive_failures += 1
                    failed_n += 1
                else:
                    # e.g. Tor SOCKS5 not configured on gateway
                    rec.verified = False
                    rec.reachable = None
                    rec.rtt_ms = None
                    skipped_n += 1
            pruned += self._evict_locked(done_ts)

        return {
            "probed": len(targets),
            "verified": verified_n,
            "failed": failed_n,
            "skipped": skipped_n,
            "pruned": pruned,
        }

    def snapshot(self, *, now: float | None = None) -> dict[str, Any]:
        """Return pruned, deterministically ranked peer gossip snapshot for `/v1/peers`."""
        cur = self._now() if now is None else float(now)
        with self._lock:
            self._evict_locked(cur)
            records = list(self._peers.values())

        # Sort records: verified first, reachable before failed, lowest RTT, highest height, freshest last_seen
        records.sort(
            key=lambda r: (
                0 if r.verified else (1 if r.reachable is None else 2),
                r.rtt_ms if r.rtt_ms is not None else 999_999,
                -r.effective_height,
                -r.last_seen,
                r.addr,
            )
        )

        # Deduplicate by addr while preserving best record per addr
        dedup_records: list[PeerRecord] = []
        seen_addrs: set[str] = set()
        for rec in records:
            if rec.addr not in seen_addrs:
                seen_addrs.add(rec.addr)
                dedup_records.append(rec)

        verified_records = [r for r in dedup_records if r.verified]
        active_clearnet = [r.addr for r in verified_records if r.transport == "clearnet"]
        verified_onions = [r.addr for r in verified_records if r.transport == "tor"]
        announced_onions = [r.addr for r in dedup_records if r.transport == "tor" and r.reachable is not False]

        verified_heights = [r.effective_height for r in verified_records if r.effective_height > 0]
        median_height = int(statistics.median_high(verified_heights)) if verified_heights else 0
        best_height = max(verified_heights) if verified_heights else 0

        return {
            "active_peers": active_clearnet,
            "verified_onion_peers": verified_onions,
            "announced_onion_peers": announced_onions,
            "connected_peers": len(verified_records),
            "height": median_height,
            "median_height": median_height,
            "best_height": best_height,
            "total_announced": len(dedup_records),
            "verified_count": len(verified_records),
            "peer_ttl_s": int(self.peer_ttl_s),
            "tor_probing_enabled": self.tor_socks5 is not None,
            "peer_details": [r.to_dict(now=cur, ttl_s=self.peer_ttl_s) for r in dedup_records],
        }
