#!/usr/bin/env python3
"""Tor v3 Onion Seed Listener Infrastructure & Tor-by-Default Channel Dialer.

Implements `leanify/spec/05-channels.md` and `leanify/spec/06-transport-types-and-directive.md`:
  1. Persistent Tor v3 `.onion` seed listener (`TorOnionSeed`):
     - Provisions a persistent Tor v3 hidden service exposing P2P (`8733 -> 127.0.0.1:8733`)
       and public pages / Graph relay (`8080 -> 127.0.0.1:8080` for `/graph`, `/graph/relay`,
       `/graph/onion-inbox`, `/ord`) via Tor ControlPort (`ADD_ONION` / `DEL_ONION`, cookie or
       password auth, persistent Ed25519 v3 key in `run/tor/seed_ed25519_v3.key`) OR a managed
       `tor` subprocess with `HiddenServiceDir`.
     - Emits a BIP340-signable `QWG-ONION-SEED1:` descriptor and writes `<onion>:8733` to
       `run/ONION_SEED`.
  2. `qwencoind` Tor-by-Default flags builder (`qwencoind_tor_args`, `qwencoind_tor_conf_lines`):
     - Tor-by-default (`QWEN_TRANSPORT=tor`): `-proxy=127.0.0.1:9050`, `-onion=127.0.0.1:9050`,
       `-onlynet=onion` (when onion seeds exist and clearnet is not opted in), `-listenonion=1`,
       `-torcontrol=127.0.0.1:9051`, `-dnsseed=0`, `-discover=0`.
     - Explicit clearnet opt-in (`QWEN_TRANSPORT=clearnet` or dialing clearnet seed
       `157.157.221.29:56877`): explicitly emits a `Transport.clearnet` channel certificate.
     - Enforces `unspecified != tor` verbatim (omitted/unknown transport is NEVER promoted to `tor`).
  3. Tor-by-Default Channel Dialer (`tor_http_fetch`, `classify_peer_transport`,
     `build_channel_certificate`, `verify_channel_certificate`):
     - Routes HTTP/Graph/Relay/Mailbox fetches over Tor SOCKS5h (`127.0.0.1:9050`, ATYP=0x03,
       zero local DNS leak) by default.
     - Enforces spec/05 channel & identity-collapse rules across all 9 channels (`mempool`,
       `block_relay`, `addr_gossip`, `graph_inscription`, `relay_queue`, `mailbox_room`,
       `spot_book`, `perps_book`, `chain`) aligned verbatim with `leanify.games` and
       `leanify.rails.gates`.

CLI Usage:
  python3 tools/tor_seed.py up [--p2p-port 8733] [--web-port 8080] [--run-dir ./run]
  python3 tools/tor_seed.py status [--run-dir ./run] [--brief]
  python3 tools/tor_seed.py down [--run-dir ./run] [--purge-key]
  python3 tools/tor_seed.py config [--p2p-port 8733] [--web-port 8080]
  python3 tools/tor_seed.py dial-plan [--run-dir ./run]
  python3 tools/tor_seed.py cert --channel graph_inscription --endpoint <host:port> [--transport tor]
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

PUBLIC_CLEARNET_SEED = "157.157.221.30:21561"
DEFAULT_P2P_PORT = 8733
DEFAULT_WEB_PORT = 8080
DEFAULT_TOR_SOCKS_HOST = os.environ.get("QWEN_TOR_SOCKS_HOST", "127.0.0.1")
DEFAULT_TOR_SOCKS_PORT = int(os.environ.get("QWEN_TOR_SOCKS_PORT", "9050"))
DEFAULT_TOR_CTRL_HOST = os.environ.get("QWEN_TOR_CTRL_HOST", "127.0.0.1")
DEFAULT_TOR_CTRL_PORT = int(os.environ.get("QWEN_TOR_CTRL_PORT", "9051"))

ONION_SEED_PREFIX = "QWG-ONION-SEED1:"
ONION_SEED_WEB_PATHS = ("/graph", "/graph/relay", "/graph/onion-inbox", "/ord")
ONION_V3_HOST_RE = re.compile(r"^[a-z2-7]{56}\.onion$")
ONION_HOST_RE = re.compile(r"^[a-z2-7]{16,56}\.onion$")

VALID_TRANSPORTS = ("tor", "clearnet")
CLEARNET_MOVES = frozenset({
    "clearnet_dial",
    "addr_gossip",
    "addr_advertisement",
    "addr_advertise",
    "clearnet_seed_fetch",
})

# All 9 channels from spec/05-channels.md (plus canonical leanify.games aliases)
SPEC05_CHANNELS = (
    "mempool",
    "block_relay",
    "addr_gossip",
    "graph_inscription",
    "relay_queue",
    "mailbox_room",
    "spot_book",
    "perps_book",
    "chain",
)

CHANNEL_TO_GAMES_KIND: dict[str, str] = {
    "mempool": "tx_gossip",
    "tx_gossip": "tx_gossip",
    "block_relay": "block_relay",
    "addr_gossip": "addr_gossip",
    "graph_inscription": "graph_inscription",
    "graph": "graph_inscription",
    "relay_queue": "relay_queue",
    "bond_vouch_tip": "bond_vouch_tip",
    "mailbox_room": "mailbox_room",
    "room": "mailbox_room",
    "spot_book": "spot_book",
    "perps_book": "perps_book",
    "chain": "chain",
}

INTENSITY_TO_POSITION_KIND: dict[str, str] = {
    "hold": "live",
    "endorse": "closing",
    "exercise": "done",
}

INTENSITY_TO_INFO_SET: dict[str, str] = {
    "hold": "closed_hand",
    "endorse": "open_trick",
    "exercise": "common_knowledge",
}

OFFCHAIN_CHANNELS = frozenset({
    "mailbox_room",
    "relay_queue",
    "spot_book",
    "perps_book",
    "addr_gossip",
})


# ------------------------------------------------------------------ Transport Classification (spec/05 & spec/06)
def normalize_transport(raw: Any) -> str:
    """Normalize a transport token; omitted/empty is 'unspecified', NEVER silently 'tor'."""
    if raw is None:
        return "unspecified"
    s = str(raw).strip().lower()
    if not s or s == "unspecified":
        return "unspecified"
    return s


def extract_host_port(target: str | None) -> tuple[str, int | None]:
    """Extract (lowercase_host, port_or_None) from a URL, host:port, [ipv6]:port, or bare host."""
    if target is None:
        return "", None
    raw = str(target).strip()
    if not raw:
        return "", None
    if "://" in raw:
        u = urllib.parse.urlsplit(raw)
        host = (u.hostname or "").strip().lower()
        try:
            port = u.port
        except ValueError:
            port = None
        return host, port
    if raw.startswith("["):
        end = raw.find("]")
        if end > 1:
            host = raw[1:end].strip().lower()
            rest = raw[end + 1:]
            if rest.startswith(":") and rest[1:].isdigit():
                return host, int(rest[1:])
            return host, None
    if raw.count(":") == 1:
        h, p = raw.rsplit(":", 1)
        h = h.strip().lower()
        if p.isdigit():
            return h, int(p)
        return h, None
    return raw.lower(), None


def is_valid_v3_onion(host: str | None) -> bool:
    """True iff `host` (or host:port / URL) is a syntactically valid 56-char Tor v3 `.onion`."""
    h, _ = extract_host_port(host)
    return bool(ONION_V3_HOST_RE.fullmatch(h))


def is_onion_host(host: str | None) -> bool:
    """True iff `host` (or host:port / URL) resolves to a `.onion` hidden service hostname."""
    h, _ = extract_host_port(host)
    return bool(ONION_HOST_RE.fullmatch(h))


def classify_peer_transport(target: str | None) -> str:
    """Classify any peer/seed/URL target into 'tor', 'clearnet', or 'unspecified'.

    - `*.onion` (with or without port/scheme) -> 'tor'
    - IPv4, IPv6, DNS hostname (including `157.157.221.29:56877`) -> 'clearnet'
    - None / empty -> 'unspecified' (NEVER silently 'tor')
    """
    host, _ = extract_host_port(target)
    if not host:
        return "unspecified"
    if host.endswith(".onion"):
        return "tor" if is_onion_host(host) else "unspecified"
    return "clearnet"


# ------------------------------------------------------------------ Identity Collapse & Channel Certificates
def default_collapse_for_channel(
    channel_kind: str,
    *,
    wallet_seat: str = "wallet_bip340",
    mailbox_ed25519: str = "mailbox_ed25519",
    mailbox_x25519: str = "mailbox_x25519",
    link_mailbox_to_wallet: bool = False,
) -> dict[str, Any]:
    """Construct an explicit spec/05+06 identity collapse map (`seats -> Player`).

    Mailbox Ed25519/X25519 seats remain strictly unlinked from the BIP340 wallet key unless
    `link_mailbox_to_wallet=True` explicitly names that collapse.
    """
    ck = CHANNEL_TO_GAMES_KIND.get((channel_kind or "").strip().lower(), (channel_kind or "").strip().lower())
    if ck == "mailbox_room":
        if link_mailbox_to_wallet:
            return {
                "name": "explicit_mailbox_wallet_collapse",
                "assignments": {
                    wallet_seat: "node_player",
                    mailbox_ed25519: "node_player",
                    mailbox_x25519: "node_player",
                },
                "mailbox_wallet_linked": True,
            }
        return {
            "name": "unlinked_mailbox_room_seats",
            "assignments": {
                mailbox_ed25519: "mailbox_room_player",
                mailbox_x25519: "mailbox_room_player",
            },
            "mailbox_wallet_linked": False,
        }
    return {
        "name": "bonded_node_collapse",
        "assignments": {
            wallet_seat: "node_player",
        },
        "mailbox_wallet_linked": False,
    }


def mailbox_seats_linked_to_wallet(collapse: Mapping[str, Any] | None) -> bool:
    """Return True iff `collapse` maps a mailbox Ed25519/X25519 seat to the same player as `wallet_bip340`."""
    if not isinstance(collapse, Mapping):
        return False
    assignments = collapse.get("assignments")
    if not isinstance(assignments, Mapping):
        assignments = collapse
    wallet_player = assignments.get("wallet_bip340") or assignments.get("bonded_bip340")
    if not wallet_player:
        return False
    for seat, player in assignments.items():
        s_low = str(seat).lower()
        if ("mailbox" in s_low or "ed25519" in s_low or "x25519" in s_low) and player == wallet_player:
            return True
    return False


def build_channel_certificate(
    channel_kind: str,
    *,
    endpoint: str | None = None,
    transport: str | None = None,
    infer_transport: bool = False,
    network_move: str | None = None,
    intensity: str = "hold",
    collapse: dict[str, Any] | None = None,
    link_mailbox_to_wallet: bool = False,
    enforceability: str | None = None,
    relay_status: str | None = None,
    tx_status: str | None = None,
    claimed_inscribed: bool = False,
    claimed_spent: bool = False,
    claimed_silent_signature: bool = False,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a Position/Channel certificate compatible with both `leanify.games` and `leanify.rails.gates`.

    Honesty guarantees (spec/05 & spec/06):
    - If `transport` is None and `infer_transport` is False, `channel.transport` is written as
      `'unspecified'` (NEVER silently promoted to `'tor'`).
    - If `transport` is None and `infer_transport` is True, transport is classified from
      `endpoint` (and forced to `'clearnet'` for `addr_gossip` or clearnet moves).
    - If `transport` is explicitly provided (even `'tor'` for a clearnet seed), it is preserved
      verbatim so validators catch dishonest labels!
    """
    raw_kind = (channel_kind or "").strip().lower()
    games_kind = CHANNEL_TO_GAMES_KIND.get(raw_kind, raw_kind)

    if transport is None:
        if infer_transport:
            if games_kind == "addr_gossip" or (network_move or "").strip().lower() in CLEARNET_MOVES:
                eff_transport = "clearnet"
            else:
                eff_transport = classify_peer_transport(endpoint)
        else:
            eff_transport = "unspecified"
    else:
        eff_transport = normalize_transport(transport)

    int_low = (intensity or "").strip().lower()
    pos_kind = INTENSITY_TO_POSITION_KIND.get(int_low, "talk" if int_low == "talk" else int_low)
    info_set = INTENSITY_TO_INFO_SET.get(int_low, "closed_hand")
    enf = enforceability or ("offchain" if games_kind in OFFCHAIN_CHANNELS else "onchain")

    chan: dict[str, Any] = {
        "transport": eff_transport,
        "kind": games_kind,
    }
    if raw_kind and raw_kind != games_kind:
        chan["channel_alias"] = raw_kind
    if endpoint:
        chan["endpoint"] = str(endpoint).strip()
    if network_move:
        chan["network_move"] = str(network_move).strip().lower()

    col = collapse if collapse is not None else default_collapse_for_channel(
        games_kind,
        link_mailbox_to_wallet=link_mailbox_to_wallet,
    )

    cert: dict[str, Any] = {
        "kind": pos_kind,
        "channel": chan,
        "collapse": col,
        "intensity": int_low,
        "info_set": info_set,
        "enforceability": enf,
    }
    if endpoint:
        cert["endpoint"] = str(endpoint).strip()
    if network_move:
        cert["network_move"] = str(network_move).strip().lower()
    if relay_status is not None:
        cert["relay_status"] = relay_status
    if tx_status is not None:
        cert["tx_status"] = tx_status
    if claimed_inscribed:
        cert["claimed_inscribed"] = True
    if claimed_spent:
        cert["claimed_spent"] = True
    if claimed_silent_signature:
        cert["claimed_silent_signature"] = True
    if extra:
        cert.update(extra)
    return cert


def verify_channel_certificate(
    cert: dict[str, Any],
    *,
    peer_addr: str | None = None,
    channel_action: str | None = None,
) -> dict[str, Any]:
    """Validate a channel/position certificate against BOTH `leanify.games` and `leanify.rails.gates`."""
    from leanify import games as _games
    from leanify.rails import gates as _gates

    g_res = _games.validate_position_certificate(cert, check_equilibrium=True)
    r_res = _gates.check_position_gate(
        cert,
        peer_addr=peer_addr,
        channel_action=channel_action,
        use_games_module=True,
    )
    errors = list(g_res.get("errors") or [])
    if not r_res.allowed and r_res.reason and r_res.reason not in errors:
        errors.append(r_res.reason)

    # Extra strict clearnet endpoint honesty check for arbitrary IPv4/IPv6/domain endpoints
    ch = cert.get("channel") if isinstance(cert.get("channel"), dict) else {}
    ep = str(peer_addr or cert.get("endpoint") or ch.get("endpoint") or cert.get("seed") or "").strip()
    t = normalize_transport(ch.get("transport"))
    if ep and classify_peer_transport(ep) == "clearnet" and t != "clearnet":
        if "clearnet_endpoint_must_write_clearnet" not in errors:
            errors.append("clearnet_endpoint_must_write_clearnet")

    ok = bool(g_res.get("ok")) and bool(r_res.allowed) and len(errors) == 0
    return {
        "ok": ok,
        "verdict": "ACCEPT" if ok else "REJECT",
        "errors": errors,
        "games": g_res,
        "rails_gate": r_res.to_dict(),
        "mailbox_wallet_linked": mailbox_seats_linked_to_wallet(cert.get("collapse")),
    }


# ------------------------------------------------------------------ Signed QWG-ONION-SEED1 Descriptor
def _b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def _b64d(s: str) -> bytes:
    pad = "=" * ((4 - len(s) % 4) % 4)
    return base64.urlsafe_b64decode(s + pad)


def load_node_identity_sec(run_dir: Path | None = None, node_index: int = 1) -> bytes | None:
    """Optionally load a node's 32-byte BIP340 secp256k1 secret key from `run/n1/identity.json`."""
    rdir = Path(run_dir) if run_dir is not None else (ROOT / "run")
    id_path = rdir / f"n{node_index}" / "identity.json"
    if not id_path.is_file():
        return None
    try:
        data = json.loads(id_path.read_text())
        for k in ("sec", "seckey", "secret", "sk", "privkey"):
            val = data.get(k)
            if isinstance(val, str) and len(val.strip()) == 64:
                return bytes.fromhex(val.strip())
    except Exception:
        return None
    return None


def sign_onion_seed_descriptor(
    onion: str,
    *,
    p2p_port: int = DEFAULT_P2P_PORT,
    web_port: int = DEFAULT_WEB_PORT,
    web_paths: Sequence[str] = ONION_SEED_WEB_PATHS,
    sec: bytes | None = None,
    seq: int = 1,
    clearnet_fallback: str = "",
    ts: int | None = None,
) -> dict[str, Any]:
    """Emit a canonical `QWG-ONION-SEED1:` descriptor (BIP340-signed when `sec` is provided)."""
    o = onion.strip().lower()
    if not is_valid_v3_onion(o):
        raise ValueError(f"onion seed must be a valid 56-char Tor v3 .onion address, got: {onion!r}")
    body: dict[str, Any] = {
        "v": 1,
        "t": "onion_seed",
        "onion": o,
        "p2p": f"{o}:{int(p2p_port)}",
        "p2p_port": int(p2p_port),
        "web_port": int(web_port),
        "web_url": f"http://{o}" + ("" if int(web_port) == 80 else f":{int(web_port)}") if int(web_port) > 0 else "",
        "web_paths": list(web_paths) if int(web_port) > 0 else [],
        "transport": "tor",
        "seq": int(seq),
        "ts": int(ts if ts is not None else time.time()),
    }
    if clearnet_fallback and clearnet_fallback.strip():
        body["clearnet_fallback"] = {
            "endpoint": clearnet_fallback.strip(),
            "transport": "clearnet",
        }

    signed = False
    if sec is not None:
        from graph import covenant as C
        from graph import e2ee

        pid_hex = e2ee.pubkey_xonly(sec).hex()
        body["id"] = pid_hex
        canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
        digest = hashlib.sha256(canon).digest()
        sig_hex = C.sign(sec, b"qwg-onion-seed1:" + digest).hex()
        body["sig"] = sig_hex
        signed = True
    else:
        body["id"] = ""
        body["sig"] = ""

    encoded = ONION_SEED_PREFIX + _b64e(json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8"))
    return {
        "descriptor": encoded,
        "signed": signed,
        "payload": body,
    }


def verify_onion_seed_descriptor(text: str) -> dict[str, Any] | None:
    """Parse and (when signed) BIP340-verify a `QWG-ONION-SEED1:` descriptor. Returns None if invalid."""
    s = (text or "").strip()
    if not s.startswith(ONION_SEED_PREFIX):
        return None
    try:
        env = json.loads(_b64d(s[len(ONION_SEED_PREFIX):]).decode("utf-8"))
        if not isinstance(env, dict):
            return None
        if env.get("v") != 1 or env.get("t") != "onion_seed":
            return None
        if env.get("transport") != "tor":
            return None
        onion = str(env.get("onion") or "").strip().lower()
        if not is_valid_v3_onion(onion):
            return None
        p2p_port = int(env.get("p2p_port") or 0)
        if not (1 <= p2p_port <= 65535) or env.get("p2p") != f"{onion}:{p2p_port}":
            return None
        cf = env.get("clearnet_fallback")
        if cf is not None:
            if not isinstance(cf, dict) or cf.get("transport") != "clearnet":
                return None

        sig_hex = str(env.get("sig") or "").strip()
        pid_hex = str(env.get("id") or "").strip()
        verified_sig = False
        if sig_hex or pid_hex:
            if len(sig_hex) != 128 or len(pid_hex) != 64:
                return None
            from graph import covenant as C

            body = {k: v for k, v in env.items() if k != "sig"}
            canon = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
            digest = hashlib.sha256(canon).digest()
            if not C.verify(bytes.fromhex(pid_hex), bytes.fromhex(sig_hex), b"qwg-onion-seed1:" + digest):
                return None
            verified_sig = True

        out = dict(env)
        out["valid"] = True
        out["verified_sig"] = verified_sig
        return out
    except Exception:
        return None


# ------------------------------------------------------------------ Tor ControlPort & SOCKS5h Client
def find_tor_cookie(hint_dir: Path | None = None) -> str | None:
    """Auto-discover a readable Tor ControlPort auth cookie file."""
    cands: list[Path] = []
    if os.environ.get("QWEN_TOR_COOKIE"):
        cands.append(Path(os.environ["QWEN_TOR_COOKIE"]))
    if hint_dir is not None:
        hd = Path(hint_dir)
        cands.append(hd / "control_auth_cookie")
        cands.append(hd / "data" / "control_auth_cookie")
        cands.append(hd.parent / "tor" / "control_auth_cookie")
    cands.extend([
        ROOT / "run" / "tor" / "control_auth_cookie",
        ROOT / "run" / "tor" / "data" / "control_auth_cookie",
        Path("/qwencoin/run/tor/control_auth_cookie"),
        Path("/var/lib/tor/control_auth_cookie"),
        Path("/run/tor/control.authcookie"),
        Path("/opt/homebrew/var/lib/tor/control_auth_cookie"),
    ])
    for p in cands:
        try:
            if p.is_file() and os.access(p, os.R_OK):
                return str(p)
        except OSError:
            continue
    return None


def _recv_ctrl_reply(sock: socket.socket) -> str:
    buf = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        txt = buf.decode("ascii", "replace")
        if not txt.endswith("\r\n"):
            continue
        lines = [ln for ln in txt.split("\r\n") if ln]
        if lines and len(lines[-1]) >= 4 and lines[-1][:3].isdigit() and lines[-1][3] == " ":
            return txt
    return buf.decode("ascii", "replace")


def _parse_protocolinfo(reply: str) -> dict[str, Any]:
    methods: list[str] = []
    cookiefile: str | None = None
    for ln in reply.splitlines():
        if "AUTH METHODS=" in ln:
            m = re.search(r"METHODS=([^\s]+)", ln)
            if m:
                methods = [x.strip().upper() for x in m.group(1).split(",") if x.strip()]
            cm = re.search(r'COOKIEFILE="([^"]+)"', ln)
            if cm:
                cookiefile = cm.group(1)
    return {"methods": methods, "cookiefile": cookiefile}


class TorControlClient:
    """Pure-Python stdlib Tor ControlPort client supporting PROTOCOLINFO, cookie, password, and null auth."""

    def __init__(
        self,
        host: str = DEFAULT_TOR_CTRL_HOST,
        port: int = DEFAULT_TOR_CTRL_PORT,
        *,
        cookie_path: str | None = None,
        password: str | None = None,
        hint_dir: Path | None = None,
        timeout: float = 8.0,
    ):
        self.host = host
        self.port = int(port)
        self.cookie_path = cookie_path
        self.password = password if password is not None else os.environ.get("QWEN_TOR_PASSWORD")
        self.hint_dir = hint_dir
        self.timeout = float(timeout)

    def execute(self, commands: Sequence[str]) -> list[str]:
        with socket.create_connection((self.host, self.port), timeout=self.timeout) as s:
            s.settimeout(self.timeout)
            # 1. Probe PROTOCOLINFO 1 for auth methods and advertised cookie path
            s.sendall(b"PROTOCOLINFO 1\r\n")
            pinfo_raw = _recv_ctrl_reply(s)
            pinfo = _parse_protocolinfo(pinfo_raw) if pinfo_raw.startswith("250") else {"methods": [], "cookiefile": None}

            auth_candidates: list[str] = []
            cpath = self.cookie_path or pinfo.get("cookiefile") or find_tor_cookie(self.hint_dir)
            if cpath and Path(cpath).is_file():
                try:
                    auth_candidates.append(f"AUTHENTICATE {Path(cpath).read_bytes().hex()}\r\n")
                except OSError:
                    pass
            if self.password is not None and self.password != "":
                esc = self.password.replace("\\", "\\\\").replace('"', '\\"')
                auth_candidates.append(f'AUTHENTICATE "{esc}"\r\n')
            if not auth_candidates or "NULL" in pinfo.get("methods", []) or "NONE" in pinfo.get("methods", []):
                auth_candidates.append('AUTHENTICATE ""\r\n')
            elif 'AUTHENTICATE ""\r\n' not in auth_candidates:
                auth_candidates.append('AUTHENTICATE ""\r\n')

            authed = False
            last_err = ""
            for auth_cmd in auth_candidates:
                s.sendall(auth_cmd.encode("ascii"))
                rep = _recv_ctrl_reply(s)
                if rep.startswith("250"):
                    authed = True
                    break
                last_err = rep.strip()
            if not authed:
                raise ConnectionError(f"Tor ControlPort authentication failed: {last_err}")

            replies: list[str] = []
            for cmd in commands:
                s.sendall((cmd.rstrip("\r\n") + "\r\n").encode("ascii"))
                replies.append(_recv_ctrl_reply(s))
            return replies

    def probe(self) -> tuple[bool, str]:
        try:
            rep = self.execute(["GETINFO version"])[0]
            if "250" in rep:
                for ln in rep.splitlines():
                    if "version=" in ln:
                        return True, ln.split("=", 1)[1].strip()
                return True, "unknown"
            return False, ""
        except Exception:
            return False, ""

    def list_detached_onions(self) -> list[str]:
        try:
            rep = self.execute(["GETINFO onions/detached"])[0]
        except Exception:
            return []
        found: list[str] = []
        for ln in rep.splitlines():
            s = ln.strip()
            if s.startswith("250-onions/detached="):
                val = s.split("=", 1)[1].strip()
                if val:
                    found.append(val if val.endswith(".onion") else f"{val}.onion")
            elif re.fullmatch(r"[a-z2-7]{56}", s):
                found.append(f"{s}.onion")
        return found

    def add_onion(
        self,
        *,
        ports: Sequence[tuple[int, str]],
        key_spec: str = "NEW:ED25519-V3",
        detach: bool = True,
    ) -> dict[str, Any]:
        if not ports:
            raise ValueError("at least one virtual->target port mapping is required")
        flags = " Flags=Detach" if detach else ""
        port_args = " ".join(f"Port={int(vp)},{target}" for vp, target in ports)
        cmd = f"ADD_ONION {key_spec}{flags} {port_args}"
        rep = self.execute([cmd])[0]
        if "250 OK" not in rep:
            raise ConnectionError(f"Tor ADD_ONION failed: {rep.strip()}")
        svc_id = ""
        priv_key = ""
        for ln in rep.splitlines():
            if ln.startswith("250-ServiceID="):
                svc_id = ln.split("=", 1)[1].strip()
            elif ln.startswith("250-PrivateKey="):
                priv_key = ln.split("=", 1)[1].strip()
        if not svc_id:
            raise ConnectionError(f"Tor ADD_ONION returned no ServiceID: {rep.strip()}")
        return {
            "service_id": svc_id,
            "onion": f"{svc_id}.onion",
            "private_key": priv_key,
            "detached": detach,
            "ports": [(int(vp), target) for vp, target in ports],
        }

    def del_onion(self, service_id: str) -> bool:
        sid = service_id.replace(".onion", "").strip()
        if not sid:
            return False
        try:
            rep = self.execute([f"DEL_ONION {sid}"])[0]
            return "250 OK" in rep
        except Exception:
            return False


def tor_socks_probe(
    host: str = DEFAULT_TOR_SOCKS_HOST,
    port: int = DEFAULT_TOR_SOCKS_PORT,
    timeout: float = 1.5,
) -> bool:
    """Return True if a local Tor SOCKS5 proxy is listening and accepts no-auth handshake."""
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x05\x01\x00")
            return s.recv(2) == b"\x05\x00"
    except OSError:
        return False


def tor_socks5_connect(
    target_host: str,
    target_port: int,
    *,
    proxy_host: str = DEFAULT_TOR_SOCKS_HOST,
    proxy_port: int = DEFAULT_TOR_SOCKS_PORT,
    timeout: float = 35.0,
) -> socket.socket:
    """Connect TCP socket through Tor SOCKS5h using ATYP=0x03 (remote DNS resolution, zero DNS leak)."""
    s = socket.create_connection((proxy_host, int(proxy_port)), timeout=timeout)
    try:
        s.settimeout(timeout)
        s.sendall(b"\x05\x01\x00")
        if s.recv(2) != b"\x05\x00":
            raise ConnectionError("Tor SOCKS5 handshake rejected")
        hb = target_host.encode("ascii")
        if not (1 <= len(hb) <= 255):
            raise ValueError(f"invalid SOCKS5 target host length: {len(hb)}")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", int(target_port))
        s.sendall(req)
        hdr = _recv_exact(s, 4)
        if hdr[0] != 0x05 or hdr[1] != 0x00:
            raise ConnectionError(f"Tor SOCKS5 connect failed (rep=0x{hdr[1]:02x})")
        atyp = hdr[3]
        if atyp == 1:
            _recv_exact(s, 6)
        elif atyp == 3:
            ln = _recv_exact(s, 1)[0]
            _recv_exact(s, ln + 2)
        elif atyp == 4:
            _recv_exact(s, 18)
        else:
            raise ConnectionError(f"Tor SOCKS5 unknown ATYP=0x{atyp:02x}")
        return s
    except Exception:
        s.close()
        raise


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("unexpected EOF on SOCKS5 stream")
        out.extend(chunk)
    return bytes(out)


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    i = 0
    n = len(data)
    while i < n:
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        sz_s = data[i:j].split(b";", 1)[0].strip()
        if not sz_s:
            break
        sz = int(sz_s, 16)
        i = j + 2
        if sz == 0:
            break
        out.extend(data[i:i + sz])
        i += sz + 2
    return bytes(out)


def _http_exchange_on_socket(
    sock: socket.socket,
    *,
    scheme: str,
    host: str,
    port: int,
    path: str,
    method: str,
    body: bytes,
    headers: Mapping[str, str] | None,
) -> tuple[int, dict[str, str], bytes]:
    if scheme == "https":
        sock = ssl.create_default_context().wrap_socket(sock, server_hostname=host)
    try:
        hdrs: dict[str, str] = {
            "Host": host if port in (80, 443) else f"{host}:{port}",
            "Connection": "close",
            "User-Agent": "qwencoin-tor-seed/1",
        }
        if headers:
            hdrs.update(headers)
        if body:
            hdrs.setdefault("Content-Length", str(len(body)))
        head = f"{method} {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n"
        sock.sendall(head.encode("ascii") + body)
        buf = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf.extend(chunk)
        raw = bytes(buf)
        sep = raw.find(b"\r\n\r\n")
        if sep < 0:
            raise ConnectionError("malformed HTTP response")
        lines = raw[:sep].decode("iso-8859-1").split("\r\n")
        status = int(lines[0].split(" ", 2)[1])
        resp_h: dict[str, str] = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                resp_h[k.strip().lower()] = v.strip()
        payload = raw[sep + 4:]
        if "chunked" in resp_h.get("transfer-encoding", "").lower():
            payload = _decode_chunked(payload)
        return status, resp_h, payload
    finally:
        sock.close()


def tor_http_fetch(
    url: str,
    *,
    method: str = "GET",
    body: bytes = b"",
    headers: Mapping[str, str] | None = None,
    channel: str = "graph_inscription",
    transport: str | None = None,
    allow_clearnet: bool = False,
    proxy_host: str = DEFAULT_TOR_SOCKS_HOST,
    proxy_port: int = DEFAULT_TOR_SOCKS_PORT,
    timeout: float = 35.0,
    collapse: dict[str, Any] | None = None,
    intensity: str = "hold",
) -> dict[str, Any]:
    """Tor-by-Default HTTP/Graph/Relay/Mailbox dialer with automatic spec/05+06 certificate emission.

    - Routes over Tor SOCKS5h (`127.0.0.1:9050`, ATYP=0x03 -> zero DNS leaks) by default.
    - Rejects omitted/unspecified explicit `transport=""` or `transport="unspecified"` (`unspecified != tor`).
    - Rejects claiming `transport="tor"` for clearnet endpoints (including `157.157.221.29:56877`)
      unless dialed over Tor or explicitly opted into `clearnet` with an honest `Transport.clearnet`
      certificate.
    """
    u = urllib.parse.urlsplit(url)
    scheme = (u.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {scheme!r}")
    host = (u.hostname or "").strip().lower()
    if not host:
        raise ValueError(f"missing host in URL: {url!r}")
    port = u.port or (443 if scheme == "https" else 80)
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    endpoint = f"{host}:{port}"

    endpoint_class = classify_peer_transport(endpoint)
    if transport is not None:
        req_transport = normalize_transport(transport)
        if req_transport == "unspecified":
            raise ValueError("transport is unspecified; unspecified != tor (spec/06)")
        if req_transport not in VALID_TRANSPORTS:
            raise ValueError(f"invalid transport {req_transport!r}; expected 'tor' or 'clearnet'")
    else:
        req_transport = "tor"

    if endpoint_class == "clearnet" and req_transport == "tor":
        if PUBLIC_CLEARNET_SEED in endpoint or not allow_clearnet:
            raise ValueError(
                f"refusing to label clearnet endpoint {endpoint!r} as transport='tor'; "
                "pass transport='clearnet' (or use a .onion endpoint)"
            )

    via_tor = (req_transport == "tor")
    # Honest transport in the certificate: dialing a clearnet endpoint directly is ALWAYS clearnet!
    cert_transport = "tor" if (via_tor and endpoint_class == "tor") else "clearnet"
    net_move = "clearnet_dial" if cert_transport == "clearnet" else None

    if via_tor:
        sock = tor_socks5_connect(host, port, proxy_host=proxy_host, proxy_port=proxy_port, timeout=timeout)
    else:
        if not allow_clearnet and req_transport != "clearnet":
            raise ValueError("clearnet HTTP fetch requires explicit transport='clearnet'")
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.settimeout(timeout)

    status, resp_headers, resp_body = _http_exchange_on_socket(
        sock,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        method=method,
        body=body,
        headers=headers,
    )

    cert = build_channel_certificate(
        channel,
        endpoint=endpoint,
        transport=cert_transport,
        network_move=net_move,
        intensity=intensity,
        collapse=collapse,
    )
    gate = verify_channel_certificate(cert, peer_addr=endpoint, channel_action=net_move)
    return {
        "status": status,
        "headers": resp_headers,
        "body": resp_body,
        "url": url,
        "endpoint": endpoint,
        "transport": cert_transport,
        "via_tor_socks5": via_tor,
        "channel": channel,
        "certificate": cert,
        "gate": gate,
    }


# ------------------------------------------------------------------ qwencoind Tor-by-Default Flags Builder
def qwencoind_tor_args(
    *,
    transport: str = "tor",
    onion_seeds: Sequence[str] = (),
    clearnet_seeds: Sequence[str] = (),
    socks_host: str = DEFAULT_TOR_SOCKS_HOST,
    socks_port: int = DEFAULT_TOR_SOCKS_PORT,
    ctrl_host: str = DEFAULT_TOR_CTRL_HOST,
    ctrl_port: int = DEFAULT_TOR_CTRL_PORT,
    listen_onion: bool = True,
    allow_clearnet: bool = False,
) -> list[str]:
    """Build exact `qwencoind` (Bitcoin Core v29.4) Tor-by-default flags.

    - `transport='tor'` (default): `-proxy=127.0.0.1:9050`, `-onion=127.0.0.1:9050`,
      `-onlynet=onion` (when onion seeds exist and clearnet is not explicitly opted in),
      `-listenonion=1`, `-torcontrol=127.0.0.1:9051`, `-dnsseed=0`, `-discover=0`.
    - `transport='clearnet'`: explicit clearnet opt-in (no `-onlynet=onion`).
    - Omitted/empty/`unspecified` transport raises `ValueError` (`unspecified != tor`).
    """
    t = normalize_transport(transport)
    if t == "unspecified":
        raise ValueError("unspecified transport is not tor (spec/06)")
    if t not in VALID_TRANSPORTS:
        raise ValueError(f"invalid transport {t!r}; expected 'tor' or 'clearnet'")

    valid_onions = [s for s in onion_seeds if is_onion_host(s)]
    has_clearnet = any(classify_peer_transport(s) == "clearnet" for s in clearnet_seeds)

    if t == "tor":
        args = [
            f"-proxy={socks_host}:{int(socks_port)}",
            f"-onion={socks_host}:{int(socks_port)}",
        ]
        if valid_onions and not allow_clearnet and not has_clearnet:
            args.append("-onlynet=onion")
        args.extend([
            f"-listenonion={1 if listen_onion else 0}",
            f"-torcontrol={ctrl_host}:{int(ctrl_port)}",
            "-dnsseed=0",
            "-discover=0",
        ])
        return args

    # Explicit clearnet opt-in
    args = [
        "-dnsseed=0",
        f"-listenonion={1 if listen_onion else 0}",
    ]
    if valid_onions:
        args.append(f"-onion={socks_host}:{int(socks_port)}")
    return args


def qwencoind_tor_conf_lines(**kwargs: Any) -> list[str]:
    """Same as `qwencoind_tor_args`, formatted as `qwencoin.conf` `key=value` lines."""
    return [flag.lstrip("-") for flag in qwencoind_tor_args(**kwargs)]


def qwencoind_tor_plan(
    *,
    transport: str = "tor",
    onion_seeds: Sequence[str] = (),
    clearnet_seeds: Sequence[str] = (),
    socks_host: str = DEFAULT_TOR_SOCKS_HOST,
    socks_port: int = DEFAULT_TOR_SOCKS_PORT,
    ctrl_host: str = DEFAULT_TOR_CTRL_HOST,
    ctrl_port: int = DEFAULT_TOR_CTRL_PORT,
    listen_onion: bool = True,
    allow_clearnet: bool = False,
    channel: str = "block_relay",
) -> dict[str, Any]:
    """Build `qwencoind` Tor flags alongside validated spec/05+06 channel certificates."""
    req_t = normalize_transport(transport)
    valid_onions = [s.strip() for s in onion_seeds if is_onion_host(s)]
    valid_clearnet = [s.strip() for s in clearnet_seeds if classify_peer_transport(s) == "clearnet"]

    if req_t not in VALID_TRANSPORTS:
        bad_cert = build_channel_certificate(channel, endpoint=(valid_clearnet or valid_onions or [""])[0] or None, transport=req_t)
        gate = verify_channel_certificate(bad_cert)
        return {
            "ok": False,
            "requested_transport": req_t,
            "effective_transport": "unspecified" if req_t == "unspecified" else req_t,
            "error": "transport_unspecified_not_tor" if req_t == "unspecified" else f"invalid_transport:{req_t}",
            "selected_seeds": [],
            "onion_seeds": valid_onions,
            "clearnet_seeds": valid_clearnet,
            "clearnet_fallback": False,
            "onlynet_onion": False,
            "args": [],
            "conf_lines": [],
            "certificates": [bad_cert],
            "gates": [gate],
        }

    if req_t == "tor" and valid_onions and not allow_clearnet:
        selected = list(valid_onions)
        eff_t = "tor"
        clearnet_fallback = False
        args = qwencoind_tor_args(
            transport="tor",
            onion_seeds=valid_onions,
            clearnet_seeds=(),
            socks_host=socks_host,
            socks_port=socks_port,
            ctrl_host=ctrl_host,
            ctrl_port=ctrl_port,
            listen_onion=listen_onion,
            allow_clearnet=False,
        )
    elif req_t == "tor" and valid_clearnet:
        # Honest fallback: dialing clearnet seed(s) like 157.157.221.29:56877 MUST record clearnet!
        selected = list(valid_clearnet)
        eff_t = "clearnet"
        clearnet_fallback = True
        args = qwencoind_tor_args(
            transport="clearnet",
            onion_seeds=valid_onions,
            clearnet_seeds=valid_clearnet,
            socks_host=socks_host,
            socks_port=socks_port,
            ctrl_host=ctrl_host,
            ctrl_port=ctrl_port,
            listen_onion=listen_onion,
            allow_clearnet=True,
        )
    elif req_t == "clearnet":
        selected = list(valid_clearnet)
        eff_t = "clearnet"
        clearnet_fallback = False
        args = qwencoind_tor_args(
            transport="clearnet",
            onion_seeds=valid_onions,
            clearnet_seeds=valid_clearnet,
            socks_host=socks_host,
            socks_port=socks_port,
            ctrl_host=ctrl_host,
            ctrl_port=ctrl_port,
            listen_onion=listen_onion,
            allow_clearnet=True,
        )
    else:
        # Tor-by-default with no external seeds configured (e.g. isolated/listening-only node)
        selected = []
        eff_t = "tor"
        clearnet_fallback = False
        args = qwencoind_tor_args(
            transport="tor",
            onion_seeds=(),
            clearnet_seeds=(),
            socks_host=socks_host,
            socks_port=socks_port,
            ctrl_host=ctrl_host,
            ctrl_port=ctrl_port,
            listen_onion=listen_onion,
            allow_clearnet=False,
        )

    certs: list[dict[str, Any]] = []
    gates: list[dict[str, Any]] = []
    targets = selected if selected else [None]
    for ep in targets:
        move = "clearnet_dial" if eff_t == "clearnet" else None
        cert = build_channel_certificate(
            channel,
            endpoint=ep,
            transport=eff_t,
            network_move=move,
            intensity="hold",
        )
        gate = verify_channel_certificate(cert, peer_addr=ep, channel_action=move)
        certs.append(cert)
        gates.append(gate)

    return {
        "ok": all(g["ok"] for g in gates),
        "requested_transport": req_t,
        "effective_transport": eff_t,
        "selected_seeds": selected,
        "onion_seeds": valid_onions,
        "clearnet_seeds": valid_clearnet,
        "clearnet_fallback": clearnet_fallback,
        "onlynet_onion": "-onlynet=onion" in args,
        "args": args,
        "conf_lines": [a.lstrip("-") for a in args],
        "certificates": certs,
        "gates": gates,
    }


# ------------------------------------------------------------------ Seed Discovery & Dial Plan
def _parse_seed_lines(text: str) -> list[str]:
    out: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        for tok in line.replace(",", " ").split():
            tok = tok.strip()
            if tok and tok not in out:
                out.append(tok)
    return out


def load_onion_seeds(
    root: Path = ROOT,
    run_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Load Tor `.onion[:port]` seeds from `QWEN_ONION_SEEDS`, `ONION_SEEDS`, and `run/ONION_SEED`."""
    env_map = env if env is not None else os.environ
    env_val = env_map.get("QWEN_ONION_SEEDS")
    if env_val is not None:
        if env_val.strip().lower() == "none":
            return []
        return [s for s in _parse_seed_lines(env_val) if is_onion_host(s)]

    found: list[str] = []
    rdir = Path(run_dir) if run_dir is not None else Path(env_map.get("QWEN_RUN") or (Path(root) / "run"))
    for p in (Path(root) / "ONION_SEEDS", rdir / "ONION_SEED"):
        if p.is_file():
            try:
                for s in _parse_seed_lines(p.read_text(errors="replace")):
                    if is_onion_host(s) and s not in found:
                        found.append(s)
            except OSError:
                continue
    return found


def load_clearnet_seeds(
    root: Path = ROOT,
    env: Mapping[str, str] | None = None,
) -> list[str]:
    """Load clearnet seeds from `QWEN_SEEDS` or `SEEDS`."""
    env_map = env if env is not None else os.environ
    env_val = env_map.get("QWEN_SEEDS")
    if env_val is not None:
        if env_val.strip().lower() == "none":
            return []
        return _parse_seed_lines(env_val)
    p = Path(root) / "SEEDS"
    if p.is_file():
        try:
            return _parse_seed_lines(p.read_text(errors="replace"))
        except OSError:
            return []
    return []


def resolve_dial_plan(
    root: Path = ROOT,
    run_dir: Path | None = None,
    env: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Resolve the active seed dial plan and channel certificates from env + repo seed files."""
    env_map = env if env is not None else os.environ
    if "QWEN_TRANSPORT" in env_map:
        req_transport = env_map["QWEN_TRANSPORT"]
    else:
        req_transport = "tor"
    onion = load_onion_seeds(root=root, run_dir=run_dir, env=env_map)
    clearnet = load_clearnet_seeds(root=root, env=env_map)
    socks_host = env_map.get("QWEN_TOR_SOCKS_HOST", DEFAULT_TOR_SOCKS_HOST)
    socks_port = int(env_map.get("QWEN_TOR_SOCKS_PORT", str(DEFAULT_TOR_SOCKS_PORT)))
    ctrl_host = env_map.get("QWEN_TOR_CTRL_HOST", DEFAULT_TOR_CTRL_HOST)
    ctrl_port = int(env_map.get("QWEN_TOR_CTRL_PORT", str(DEFAULT_TOR_CTRL_PORT)))
    allow_clearnet = env_map.get("QWEN_ALLOW_CLEARNET", "0") == "1"
    return qwencoind_tor_plan(
        transport=req_transport,
        onion_seeds=onion,
        clearnet_seeds=clearnet,
        socks_host=socks_host,
        socks_port=socks_port,
        ctrl_host=ctrl_host,
        ctrl_port=ctrl_port,
        allow_clearnet=allow_clearnet,
    )


# ------------------------------------------------------------------ Persistent Tor v3 Onion Seed Listener
def render_torrc(
    tor_dir: Path,
    *,
    p2p_local_port: int = DEFAULT_P2P_PORT,
    p2p_virtual_port: int = DEFAULT_P2P_PORT,
    web_local_port: int = DEFAULT_WEB_PORT,
    web_virtual_port: int = DEFAULT_WEB_PORT,
    socks_host: str = DEFAULT_TOR_SOCKS_HOST,
    socks_port: int = DEFAULT_TOR_SOCKS_PORT,
    ctrl_host: str = DEFAULT_TOR_CTRL_HOST,
    ctrl_port: int = DEFAULT_TOR_CTRL_PORT,
) -> str:
    """Render a minimal Tor v3 hidden-service `torrc` exposing P2P (:8733) and Web/Graph (:8080)."""
    td = Path(tor_dir).resolve()
    lines = [
        f"DataDirectory {td / 'data'}",
        f"SocksPort {socks_host}:{int(socks_port)}",
        f"ControlPort {ctrl_host}:{int(ctrl_port)}",
        "CookieAuthentication 1",
        f"CookieAuthFile {td / 'control_auth_cookie'}",
        f"HiddenServiceDir {td / 'hidden_service'}",
        "HiddenServiceVersion 3",
        f"HiddenServicePort {int(p2p_virtual_port)} 127.0.0.1:{int(p2p_local_port)}",
    ]
    if int(web_local_port) > 0 and int(web_virtual_port) > 0:
        lines.append(f"HiddenServicePort {int(web_virtual_port)} 127.0.0.1:{int(web_local_port)}")
    return "\n".join(lines) + "\n"


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


class TorOnionSeed:
    """Persistent Tor v3 `.onion` seed listener exposing P2P (:8733) and Graph/Pages (:8080)."""

    def __init__(
        self,
        run_dir: Path | None = None,
        *,
        p2p_port: int = DEFAULT_P2P_PORT,
        web_port: int = DEFAULT_WEB_PORT,
        p2p_virtual_port: int | None = None,
        web_virtual_port: int | None = None,
        socks_host: str = DEFAULT_TOR_SOCKS_HOST,
        socks_port: int = DEFAULT_TOR_SOCKS_PORT,
        ctrl_host: str = DEFAULT_TOR_CTRL_HOST,
        ctrl_port: int = DEFAULT_TOR_CTRL_PORT,
        cookie_path: str | None = None,
        password: str | None = None,
        tor_bin: str | None = None,
    ):
        self.run_dir = Path(run_dir) if run_dir is not None else Path(os.environ.get("QWEN_RUN") or (ROOT / "run"))
        self.tor_dir = self.run_dir / "tor"
        self.key_file = self.tor_dir / "seed_ed25519_v3.key"
        self.state_file = self.tor_dir / "onion_seed_state.json"
        self.descriptor_file = self.tor_dir / "onion_seed_descriptor.json"
        self.onion_seed_file = self.run_dir / "ONION_SEED"
        self.torrc_file = self.tor_dir / "torrc"
        self.pid_file = self.tor_dir / "tor.pid"
        self.hs_dir = self.tor_dir / "hidden_service"

        self.p2p_port = int(p2p_port)
        self.web_port = int(web_port)
        self.p2p_virtual_port = int(p2p_virtual_port if p2p_virtual_port is not None else p2p_port)
        self.web_virtual_port = int(web_virtual_port if web_virtual_port is not None else web_port)
        self.socks_host = socks_host
        self.socks_port = int(socks_port)
        self.ctrl_host = ctrl_host
        self.ctrl_port = int(ctrl_port)
        self.cookie_path = cookie_path
        self.password = password
        self.tor_bin = tor_bin or os.environ.get("QWEN_TOR_BIN") or shutil.which("tor")

    def _client(self, timeout: float = 8.0) -> TorControlClient:
        return TorControlClient(
            host=self.ctrl_host,
            port=self.ctrl_port,
            cookie_path=self.cookie_path,
            password=self.password,
            hint_dir=self.tor_dir,
            timeout=timeout,
        )

    def _port_mappings(self) -> list[tuple[int, str]]:
        ports: list[tuple[int, str]] = [(self.p2p_virtual_port, f"127.0.0.1:{self.p2p_port}")]
        if self.web_port > 0 and self.web_virtual_port > 0:
            ports.append((self.web_virtual_port, f"127.0.0.1:{self.web_port}"))
        return ports

    def _load_saved_state(self) -> dict[str, Any]:
        if self.state_file.is_file():
            try:
                d = json.loads(self.state_file.read_text())
                if isinstance(d, dict):
                    return d
            except Exception:
                pass
        return {}

    def _load_persisted_key(self) -> str | None:
        if not self.key_file.is_file():
            return None
        try:
            raw = self.key_file.read_text().strip()
            if raw.startswith("ED25519-V3:") and len(raw) > len("ED25519-V3:"):
                return raw
        except OSError:
            return None
        return None

    def _save_persisted_key(self, private_key: str) -> None:
        if not private_key or not private_key.startswith("ED25519-V3:"):
            return
        self.tor_dir.mkdir(parents=True, exist_ok=True)
        self.key_file.write_text(private_key.strip() + "\n")
        try:
            os.chmod(self.key_file, 0o600)
        except OSError:
            pass

    def render_config(self) -> str:
        return render_torrc(
            self.tor_dir,
            p2p_local_port=self.p2p_port,
            p2p_virtual_port=self.p2p_virtual_port,
            web_local_port=self.web_port,
            web_virtual_port=self.web_virtual_port,
            socks_host=self.socks_host,
            socks_port=self.socks_port,
            ctrl_host=self.ctrl_host,
            ctrl_port=self.ctrl_port,
        )

    def verify_tor_config(self) -> tuple[bool, str]:
        if not self.tor_bin:
            return False, "tor binary not installed"
        self.tor_dir.mkdir(parents=True, exist_ok=True)
        (self.tor_dir / "data").mkdir(parents=True, exist_ok=True)
        self.hs_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.tor_dir / "data", 0o700)
            os.chmod(self.hs_dir, 0o700)
        except OSError:
            pass
        self.torrc_file.write_text(self.render_config())
        try:
            r = subprocess.run(
                [self.tor_bin, "--verify-config", "-f", str(self.torrc_file)],
                capture_output=True,
                text=True,
                timeout=15,
            )
            return r.returncode == 0, (r.stdout + r.stderr).strip()
        except Exception as exc:
            return False, str(exc)

    def up(
        self,
        *,
        detach: bool = True,
        identity_sec: bytes | None = None,
        clearnet_fallback: str = "",
        allow_managed_tor: bool = True,
        managed_timeout: float = 30.0,
    ) -> dict[str, Any]:
        """Stand up (or reattach) the persistent Tor v3 onion seed listener."""
        self.run_dir.mkdir(parents=True, exist_ok=True)
        self.tor_dir.mkdir(parents=True, exist_ok=True)

        client = self._client()
        ctrl_ok, tor_ver = client.probe()
        mode = ""
        onion = ""
        service_id = ""
        key_reused = False
        managed_pid: int | None = None

        if ctrl_ok:
            saved_key = self._load_persisted_key()
            key_spec = saved_key if saved_key else "NEW:ED25519-V3"
            key_reused = bool(saved_key)
            res = client.add_onion(ports=self._port_mappings(), key_spec=key_spec, detach=detach)
            onion = res["onion"]
            service_id = res["service_id"]
            if res.get("private_key") and not saved_key:
                self._save_persisted_key(res["private_key"])
            mode = "control_port"
        elif allow_managed_tor and self.tor_bin:
            (self.tor_dir / "data").mkdir(parents=True, exist_ok=True)
            self.hs_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(self.tor_dir / "data", 0o700)
                os.chmod(self.hs_dir, 0o700)
            except OSError:
                pass
            self.torrc_file.write_text(self.render_config())
            # Reuse already running managed tor if alive
            if self.pid_file.is_file():
                try:
                    pid = int(self.pid_file.read_text().strip())
                    if _pid_alive(pid):
                        managed_pid = pid
                except ValueError:
                    pass
            if managed_pid is None:
                log_f = open(self.tor_dir / "tor.log", "a")
                proc = subprocess.Popen(
                    [self.tor_bin, "-f", str(self.torrc_file)],
                    stdout=log_f,
                    stderr=log_f,
                    stdin=subprocess.DEVNULL,
                    start_new_session=True,
                )
                managed_pid = proc.pid
                self.pid_file.write_text(str(managed_pid) + "\n")
            hn_file = self.hs_dir / "hostname"
            deadline = time.monotonic() + float(managed_timeout)
            while time.monotonic() < deadline:
                if hn_file.is_file():
                    cand = hn_file.read_text().strip().lower()
                    if is_valid_v3_onion(cand):
                        onion = cand
                        service_id = cand[:-len(".onion")]
                        break
                time.sleep(0.25)
            if not onion:
                return {
                    "ok": False,
                    "status": "tor_startup_timeout",
                    "reason": f"managed tor did not publish {hn_file.name} within {managed_timeout}s",
                    "mode": "managed_tor",
                    "managed_pid": managed_pid,
                    "tor_binary": self.tor_bin,
                }
            mode = "managed_tor"
            tor_ver = "managed"
            key_reused = (self.hs_dir / "hs_ed25519_secret_key").is_file()
        else:
            return {
                "ok": False,
                "status": "tor_unavailable",
                "reason": "Tor ControlPort is unreachable and `tor` binary is not installed",
                "tor_binary": self.tor_bin,
                "control_port_reachable": False,
                "socks_reachable": tor_socks_probe(self.socks_host, self.socks_port),
                "clearnet_fallback": clearnet_fallback or None,
            }

        p2p_seed = f"{onion}:{self.p2p_virtual_port}"
        web_url = f"http://{onion}" + ("" if self.web_virtual_port == 80 else f":{self.web_virtual_port}") if self.web_port > 0 else ""

        self.onion_seed_file.write_text(p2p_seed + "\n")

        prev = self._load_saved_state()
        seq = int(prev.get("seq") or 0) + 1
        sec = identity_sec if identity_sec is not None else load_node_identity_sec(self.run_dir)
        desc_obj = sign_onion_seed_descriptor(
            onion,
            p2p_port=self.p2p_virtual_port,
            web_port=self.web_virtual_port if self.web_port > 0 else 0,
            sec=sec,
            seq=seq,
            clearnet_fallback=clearnet_fallback,
        )

        cert = build_channel_certificate(
            "block_relay",
            endpoint=p2p_seed,
            transport="tor",
            intensity="hold",
        )
        gate = verify_channel_certificate(cert, peer_addr=p2p_seed)

        # NEVER persist private_key in JSON state!
        state: dict[str, Any] = {
            "ok": True,
            "active": True,
            "mode": mode,
            "tor_version": tor_ver,
            "service_id": service_id,
            "onion": onion,
            "p2p_seed": p2p_seed,
            "p2p_port": self.p2p_port,
            "p2p_virtual_port": self.p2p_virtual_port,
            "web_url": web_url,
            "web_port": self.web_port,
            "web_virtual_port": self.web_virtual_port,
            "web_paths": list(ONION_SEED_WEB_PATHS) if self.web_port > 0 else [],
            "transport": "tor",
            "detached": bool(detach) if mode == "control_port" else False,
            "key_persisted": self.key_file.is_file() or (self.hs_dir / "hs_ed25519_secret_key").is_file(),
            "key_reused": key_reused,
            "seq": seq,
            "updated_at": int(time.time()),
            "signed_descriptor": desc_obj["signed"],
            "descriptor": desc_obj["descriptor"],
            "certificate": cert,
            "gate_ok": gate["ok"],
        }
        if managed_pid is not None:
            state["managed_pid"] = managed_pid
        if clearnet_fallback:
            state["clearnet_fallback"] = {"endpoint": clearnet_fallback, "transport": "clearnet"}

        self.state_file.write_text(json.dumps(state, indent=2) + "\n")
        self.descriptor_file.write_text(json.dumps(desc_obj, indent=2) + "\n")
        return state

    def status(self) -> dict[str, Any]:
        """Inspect live Tor SOCKS5, ControlPort, managed Tor process, and persisted onion seed state."""
        client = self._client(timeout=2.0)
        ctrl_ok, tor_ver = client.probe()
        socks_ok = tor_socks_probe(self.socks_host, self.socks_port, timeout=1.5)
        saved = self._load_saved_state()
        detached_live = client.list_detached_onions() if ctrl_ok else []
        managed_pid = None
        managed_alive = False
        if self.pid_file.is_file():
            try:
                managed_pid = int(self.pid_file.read_text().strip())
                managed_alive = _pid_alive(managed_pid)
            except ValueError:
                pass

        seed_file_entry = ""
        if self.onion_seed_file.is_file():
            lines = _parse_seed_lines(self.onion_seed_file.read_text(errors="replace"))
            seed_file_entry = lines[0] if lines else ""

        onion = saved.get("onion") or (seed_file_entry.split(":", 1)[0] if seed_file_entry else "")
        live_in_tor = bool(onion and (onion in detached_live or managed_alive))
        return {
            "ok": True,
            "active": bool(saved.get("active")) and (live_in_tor or not ctrl_ok and managed_alive),
            "live_in_tor": live_in_tor,
            "onion": onion or None,
            "p2p_seed": seed_file_entry or saved.get("p2p_seed"),
            "web_url": saved.get("web_url"),
            "transport": "tor" if onion else "clearnet",
            "mode": saved.get("mode"),
            "tor_binary": self.tor_bin,
            "tor_version": tor_ver or saved.get("tor_version"),
            "socks_reachable": socks_ok,
            "control_port_reachable": ctrl_ok,
            "detached_onions": detached_live,
            "managed_pid": managed_pid,
            "managed_alive": managed_alive,
            "key_persisted": self.key_file.is_file() or (self.hs_dir / "hs_ed25519_secret_key").is_file(),
            "signed_descriptor": bool(saved.get("signed_descriptor")),
            "onion_seeds_configured": load_onion_seeds(run_dir=self.run_dir),
            "clearnet_seeds_configured": load_clearnet_seeds(),
        }

    def down(self, *, purge_key: bool = False) -> dict[str, Any]:
        """Tear down the detached onion service and/or managed Tor subprocess."""
        saved = self._load_saved_state()
        svc_id = str(saved.get("service_id") or "")
        deleted_in_tor = False
        if svc_id:
            client = self._client(timeout=3.0)
            deleted_in_tor = client.del_onion(svc_id)

        stopped_managed = False
        if self.pid_file.is_file():
            try:
                pid = int(self.pid_file.read_text().strip())
                if _pid_alive(pid):
                    os.kill(pid, signal.SIGTERM)
                    deadline = time.monotonic() + 3.0
                    while time.monotonic() < deadline and _pid_alive(pid):
                        time.sleep(0.1)
                    if _pid_alive(pid):
                        os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                    stopped_managed = True
            except OSError:
                pass
            self.pid_file.unlink(missing_ok=True)

        self.onion_seed_file.unlink(missing_ok=True)
        if purge_key:
            self.key_file.unlink(missing_ok=True)

        if saved:
            saved["active"] = False
            saved["stopped_at"] = int(time.time())
            self.state_file.write_text(json.dumps(saved, indent=2) + "\n")

        return {
            "ok": True,
            "service_id": svc_id or None,
            "deleted_in_tor": deleted_in_tor,
            "stopped_managed_tor": stopped_managed,
            "key_persisted": self.key_file.is_file(),
        }


# ------------------------------------------------------------------ CLI Entrypoint
def _cli(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Qwencoin Tor v3 Onion Seed Listener & Tor-by-Default Dialer")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def _add_common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--run-dir", default=os.environ.get("QWEN_RUN") or str(ROOT / "run"))
        p.add_argument("--p2p-port", type=int, default=int(os.environ.get("QWEN_PORT", str(DEFAULT_P2P_PORT))))
        p.add_argument("--web-port", type=int, default=int(os.environ.get("QWEN_WEB_PORT", str(DEFAULT_WEB_PORT))))
        p.add_argument("--socks-host", default=DEFAULT_TOR_SOCKS_HOST)
        p.add_argument("--socks-port", type=int, default=DEFAULT_TOR_SOCKS_PORT)
        p.add_argument("--ctrl-host", default=DEFAULT_TOR_CTRL_HOST)
        p.add_argument("--ctrl-port", type=int, default=DEFAULT_TOR_CTRL_PORT)
        p.add_argument("--cookie", default=os.environ.get("QWEN_TOR_COOKIE"))

    p_up = sub.add_parser("up", help="Start or reattach persistent Tor v3 onion seed listener")
    _add_common(p_up)
    p_up.add_argument("--clearnet-fallback", default=os.environ.get("QWEN_EXTERNAL", ""))
    p_up.add_argument("--no-managed-tor", action="store_true")

    p_st = sub.add_parser("status", help="Show Tor onion seed status")
    _add_common(p_st)
    p_st.add_argument("--brief", action="store_true")

    p_dn = sub.add_parser("down", help="Tear down Tor onion seed listener")
    _add_common(p_dn)
    p_dn.add_argument("--purge-key", action="store_true")

    p_cfg = sub.add_parser("config", help="Print torrc and qwencoin.conf Tor configuration")
    _add_common(p_cfg)
    p_cfg.add_argument("--transport", default=os.environ.get("QWEN_TRANSPORT", "tor"))

    p_dp = sub.add_parser("dial-plan", help="Resolve active Tor/clearnet dial plan and certificates")
    _add_common(p_dp)

    p_cert = sub.add_parser("cert", help="Build and validate a spec/05+06 channel certificate")
    p_cert.add_argument("--channel", required=True, help="Channel kind (e.g. graph_inscription, addr_gossip, mailbox_room)")
    p_cert.add_argument("--endpoint", default=None)
    p_cert.add_argument("--transport", default=None, help="Explicit transport ('tor' or 'clearnet'); omit to test unspecified")
    p_cert.add_argument("--infer-transport", action="store_true")
    p_cert.add_argument("--intensity", default="hold", choices=["hold", "endorse", "exercise"])
    p_cert.add_argument("--move", default=None)
    p_cert.add_argument("--link-mailbox", action="store_true")

    ns = ap.parse_args(argv)

    if ns.cmd == "cert":
        cert = build_channel_certificate(
            ns.channel,
            endpoint=ns.endpoint,
            transport=ns.transport,
            infer_transport=ns.infer_transport,
            network_move=ns.move,
            intensity=ns.intensity,
            link_mailbox_to_wallet=ns.link_mailbox,
        )
        ver = verify_channel_certificate(cert, peer_addr=ns.endpoint, channel_action=ns.move)
        print(json.dumps({"certificate": cert, "verification": ver}, indent=2))
        return 0 if ver["ok"] else 2

    seed = TorOnionSeed(
        run_dir=Path(ns.run_dir),
        p2p_port=ns.p2p_port,
        web_port=ns.web_port,
        socks_host=ns.socks_host,
        socks_port=ns.socks_port,
        ctrl_host=ns.ctrl_host,
        ctrl_port=ns.ctrl_port,
        cookie_path=ns.cookie,
    )

    if ns.cmd == "up":
        res = seed.up(
            clearnet_fallback=ns.clearnet_fallback,
            allow_managed_tor=not ns.no_managed_tor,
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 1

    if ns.cmd == "status":
        st = seed.status()
        if ns.brief:
            if st.get("onion"):
                print(f"tor_seed: active={st['active']} onion={st['p2p_seed']} web={st.get('web_url') or 'none'} transport=tor")
            else:
                print(
                    f"tor_seed: inactive (control_port={st['control_port_reachable']} "
                    f"socks={st['socks_reachable']} tor_bin={'yes' if st['tor_binary'] else 'no'}; "
                    f"clearnet_seeds={st['clearnet_seeds_configured']})"
                )
        else:
            print(json.dumps(st, indent=2))
        return 0

    if ns.cmd == "down":
        res = seed.down(purge_key=ns.purge_key)
        print(json.dumps(res, indent=2))
        return 0

    if ns.cmd == "config":
        plan = qwencoind_tor_plan(
            transport=ns.transport,
            onion_seeds=load_onion_seeds(run_dir=Path(ns.run_dir)),
            clearnet_seeds=load_clearnet_seeds(),
            socks_host=ns.socks_host,
            socks_port=ns.socks_port,
            ctrl_host=ns.ctrl_host,
            ctrl_port=ns.ctrl_port,
        )
        print("# ---- torrc ----")
        print(seed.render_config().rstrip())
        print("\n# ---- qwencoin.conf (Tor section) ----")
        for ln in plan["conf_lines"]:
            print(ln)
        return 0 if plan["ok"] else 2

    if ns.cmd == "dial-plan":
        plan = resolve_dial_plan(run_dir=Path(ns.run_dir))
        print(json.dumps(plan, indent=2))
        return 0 if plan["ok"] else 2

    return 1


if __name__ == "__main__":
    raise SystemExit(_cli())
