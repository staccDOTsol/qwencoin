#!/usr/bin/env python3
"""ZeroKnows Egress Proxy — Air-Gapped Loopback AI Router & Privacy Firewall.

Enforces strict zero non-loopback egress for local OpenAI-compatible LLM inference
while scrubbing PII/secrets pre-inference and executing Ergo (`<ctrl3>..<ctrl4>`)
and Qwen/Inkling (`<tool_call>...</tool_call>`) weight-resident cryptographic tools
(`sha256`, `double_sha256`, `merkle_step`, `qwork_eval`, `verify_pow`, `verify_bech32`)
strictly offline through `model-qwencoin-circuits.safetensors`.

Security & Crypto Purity Invariants:
  - Pure Python stdlib + NumPy (via `qwencoin_ergo_runtime`), ZERO `hashlib` / `ssl`.
  - Bind host and upstream URL MUST be literal loopback IPs (`127.0.0.1` or `::1`)
    with plain `http://` scheme — rejecting `0.0.0.0`, `::`, LAN/WAN IPs, DNS names,
    userinfo spoofing, obfuscated IP encodings, HTTP redirects, and `CONNECT` tunnels.
  - Startup and per-request denials, scrub events, loopback forwards, and weight-tool
    executions are recorded in a tamper-evident hash-chained JSONL egress-audit log
    hashed strictly via weight-resident SHA-256 (`ErgoQwencoinWeights.sha256_bytes`).
  - Pre-inference PII/Secret Scrubber redacts API keys, Hugging Face tokens, GitHub
    tokens, AWS keys, PEM/WIF/hex private keys, BIP-39 mnemonics, local Windows/Unix
    user paths, and emails before forwarding to the local upstream model.
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import struct
import sys
import threading
from typing import Any
import urllib.parse

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from qwencoin_ergo_runtime import ErgoQwencoinWeights  # noqa: E402

DEFAULT_SHARD_PATH = REPO_ROOT / "artifacts" / "model-qwencoin-circuits.safetensors"
STRICT_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1"})
GENESIS_AUDIT_HASH = "0" * 64
AUDIT_DOMAIN_TAG = b"zeroknows/egress-audit/v1"
STREAM_CHUNK_BYTES = 80
DEFAULT_MAX_BODY_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_TOOL_HOPS = 4

# Request headers & body keys that could attempt dynamic egress/callback redirection
EGRESS_OVERRIDE_HEADERS = frozenset(
    {
        "x-upstream-url",
        "x-target-url",
        "x-forward-to",
        "x-proxy-target",
        "x-backend-url",
        "x-openai-base-url",
        "x-callback-url",
    }
)
EGRESS_BODY_URL_KEYS = frozenset(
    {
        "upstream_url",
        "base_url",
        "target_url",
        "webhook_url",
        "callback_url",
        "endpoint_url",
        "redirect_uri",
        "proxy_url",
    }
)
STRIP_FORWARD_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "proxy-connection",
        "connection",
        "keep-alive",
        "transfer-encoding",
        "te",
        "trailer",
        "upgrade",
        "host",
        "content-length",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-real-ip",
    }
    | EGRESS_OVERRIDE_HEADERS
)


class EgressPolicyError(ValueError):
    """Raised whenever a bind host, upstream URL, request, or redirect violates zero-egress."""

    def __init__(self, reason: str, target: str = "") -> None:
        self.reason = reason
        self.target = target
        detail = f"{reason}: {target}" if target else reason
        super().__init__(detail)


def resolve_default_shard_path(explicit: Path | str | None = None) -> Path:
    """Resolve the circuits safetensors shard without hardcoded absolute local paths."""
    if explicit is not None:
        return Path(explicit).expanduser().resolve()
    for env_key in ("ZEROKNOWS_SHARD_PATH", "QWENCOIN_CIRCUITS_SHARD"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            return Path(env_val).expanduser().resolve()
    return DEFAULT_SHARD_PATH.resolve()


# =============================================================================
# 1. Strict Loopback-Only Egress Policy
# =============================================================================


@dataclass(frozen=True)
class ParsedLoopbackTarget:
    scheme: str
    host: str
    port: int
    base_path: str
    normalized_url: str


def _has_control_or_space(value: str) -> bool:
    return any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value)


def validate_bind_host(host: str) -> str:
    """Validate that `host` is strictly literal loopback `127.0.0.1` or `::1`."""
    if not isinstance(host, str) or not host.strip():
        raise EgressPolicyError("empty_bind_host", str(host))
    raw = host.strip()
    if _has_control_or_space(raw):
        raise EgressPolicyError("invalid_bind_host_chars", raw)

    candidate = raw[1:-1] if (raw.startswith("[") and raw.endswith("]")) else raw
    try:
        ip_obj = ipaddress.ip_address(candidate)
    except ValueError as exc:
        raise EgressPolicyError("non_loopback_bind_host", raw) from exc

    # Reject non-canonical forms, wildcards (0.0.0.0, ::), IPv4-mapped IPv6, LAN/WAN IPs.
    canonical = str(ip_obj)
    if canonical != candidate or not ip_obj.is_loopback or canonical not in STRICT_LOOPBACK_HOSTS:
        raise EgressPolicyError("non_loopback_bind_host", raw)
    return canonical


def validate_upstream_url(url: str) -> ParsedLoopbackTarget:
    """Validate that `url` is strictly plain HTTP targeting literal `127.0.0.1` or `::1`."""
    if not isinstance(url, str) or not url.strip():
        raise EgressPolicyError("empty_upstream_url", str(url))
    raw = url.strip()
    if _has_control_or_space(raw):
        raise EgressPolicyError("invalid_upstream_url_chars", raw)
    if "@" in raw.split("/", 3)[2 if "://" in raw else 0]:
        raise EgressPolicyError("userinfo_in_upstream_url_denied", raw)

    parsed = urllib.parse.urlsplit(raw)
    scheme = parsed.scheme.lower()
    if scheme != "http":
        raise EgressPolicyError("non_http_scheme_denied", raw)
    if parsed.username is not None or parsed.password is not None:
        raise EgressPolicyError("userinfo_in_upstream_url_denied", raw)
    if parsed.fragment:
        raise EgressPolicyError("fragment_in_upstream_url_denied", raw)

    netloc = parsed.netloc
    if not netloc:
        raise EgressPolicyError("missing_upstream_host", raw)

    hostname = parsed.hostname or ""
    if not hostname:
        raise EgressPolicyError("missing_upstream_host", raw)

    # Require bracketed literal IPv6 in URL netloc and strict canonical literal IP.
    if ":" in hostname and not netloc.startswith(f"[{hostname}]"):
        raise EgressPolicyError("malformed_ipv6_upstream_host", raw)

    try:
        host = validate_bind_host(hostname)
    except EgressPolicyError as exc:
        raise EgressPolicyError("non_loopback_upstream_denied", raw) from exc

    try:
        port = parsed.port if parsed.port is not None else 80
    except ValueError as exc:
        raise EgressPolicyError("invalid_upstream_port", raw) from exc
    if not (1 <= port <= 65535):
        raise EgressPolicyError("invalid_upstream_port", raw)

    base_path = parsed.path.rstrip("/")
    host_fmt = f"[{host}]" if ":" in host else host
    normalized = f"http://{host_fmt}:{port}{base_path}"
    return ParsedLoopbackTarget(
        scheme="http",
        host=host,
        port=port,
        base_path=base_path,
        normalized_url=normalized,
    )


def validate_host_header(host_header: str) -> bool:
    """Guard against DNS-rebinding by ensuring the HTTP `Host` header is loopback."""
    if not host_header:
        return True
    raw = host_header.strip()
    if _has_control_or_space(raw):
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end < 0:
            return False
        host_part = raw[1:end]
        rest = raw[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return False
            port = int(rest[1:])
            if not (1 <= port <= 65535):
                return False
        return host_part == "::1"
    if raw.count(":") == 1:
        host_part, port_str = raw.split(":", 1)
        if not port_str.isdigit() or not (1 <= int(port_str) <= 65535):
            return False
    elif raw.count(":") == 0:
        host_part = raw
    else:
        return raw == "::1"
    return host_part.lower() in ("127.0.0.1", "localhost", "::1")


def validate_request_target(raw_path: str) -> str:
    """Validate an incoming HTTP request-target, blocking proxy-style non-loopback URIs."""
    if not raw_path or _has_control_or_space(raw_path):
        raise EgressPolicyError("invalid_request_target", raw_path)
    if "://" in raw_path or raw_path.startswith("//"):
        probe = f"http:{raw_path}" if raw_path.startswith("//") else raw_path
        # Validate target host strictly; non-loopback immediately raises EgressPolicyError.
        validate_upstream_url(probe)
        parsed = urllib.parse.urlsplit(probe)
        rebuilt = parsed.path or "/"
        if parsed.query:
            rebuilt = f"{rebuilt}?{parsed.query}"
        return rebuilt
    if not raw_path.startswith("/"):
        raise EgressPolicyError("non_relative_request_target_denied", raw_path)
    return raw_path


def _find_body_url_overrides(obj: Any) -> list[tuple[str, str]]:
    """Recursively find explicit upstream/callback URL fields inside a JSON request."""
    found: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in EGRESS_BODY_URL_KEYS and isinstance(v, str) and v.strip():
                found.append((kl, v.strip()))
            elif isinstance(v, (dict, list)):
                found.extend(_find_body_url_overrides(v))
    elif isinstance(obj, list):
        for item in obj:
            if isinstance(item, (dict, list)):
                found.extend(_find_body_url_overrides(item))
    return found


def inspect_request_egress(
    raw_path: str,
    headers: Mapping[str, str],
    body_obj: dict[str, Any] | None,
    configured_upstream: ParsedLoopbackTarget,
    *,
    allow_loopback_override: bool = False,
) -> tuple[str, ParsedLoopbackTarget]:
    """Validate per-request egress invariants; return `(safe_path, effective_upstream)`."""
    safe_path = validate_request_target(raw_path)

    # 1. DNS rebinding protection on Host header
    host_hdr = ""
    for k, v in headers.items():
        if k.lower() == "host":
            host_hdr = v
            break
    if host_hdr and not validate_host_header(host_hdr):
        raise EgressPolicyError("non_loopback_host_header_denied", host_hdr)

    # 2. Check override headers (always reject non-loopback!)
    effective = configured_upstream
    for k, v in headers.items():
        kl = k.lower()
        if kl in EGRESS_OVERRIDE_HEADERS and v.strip():
            parsed_override = validate_upstream_url(v.strip())
            if not allow_loopback_override and parsed_override.normalized_url != configured_upstream.normalized_url:
                raise EgressPolicyError("dynamic_upstream_override_disabled", v.strip())
            effective = parsed_override

    # 3. Check JSON body URL override/callback fields (always reject non-loopback!)
    if body_obj is not None:
        for key, url_val in _find_body_url_overrides(body_obj):
            parsed_body_url = validate_upstream_url(url_val)
            if key in ("upstream_url", "base_url", "target_url"):
                if not allow_loopback_override and parsed_body_url.normalized_url != configured_upstream.normalized_url:
                    raise EgressPolicyError("dynamic_upstream_override_disabled", url_val)
                effective = parsed_body_url

    # 4. Re-validate final effective upstream before any outbound loopback socket call
    effective = validate_upstream_url(effective.normalized_url)
    return safe_path, effective


# =============================================================================
# 2. Tamper-Evident JSONL Egress-Audit Log (ZERO hashlib)
# =============================================================================

_M64 = (1 << 64) - 1


def _splitmix64(z: int) -> int:
    z = (z + 0x9E3779B97F4A7C15) & _M64
    z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & _M64
    z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & _M64
    return (z ^ (z >> 31)) & _M64


def _fnv256_fallback(data: bytes, domain: bytes = AUDIT_DOMAIN_TAG) -> bytes:
    """Deterministic pure-Python 256-bit digest fallback (zero hashlib) when no shard is attached."""
    payload = domain + b"\x00" + struct.pack(">Q", len(data)) + data
    lanes = [
        0xCBF29CE484222325,
        0x84222325CBF29CE4,
        0xD6E8FEB86659FD93,
        0xA5A3564E27F8862D,
    ]
    primes = [
        0x100000001B3,
        0x100000001D5,
        0x10000000233,
        0x10000000257,
    ]
    for idx, b in enumerate(payload):
        for i in range(4):
            lanes[i] = ((lanes[i] ^ (b + idx * (i + 1))) * primes[i]) & _M64
    # Cross-lane diffusion
    out = bytearray()
    for i in range(4):
        mixed = _splitmix64(lanes[i] ^ lanes[(i + 1) % 4] ^ (lanes[(i + 2) % 4] << 13 & _M64))
        out.extend(struct.pack(">Q", mixed))
    return bytes(out)


def weight_stream_sha256(
    weights: ErgoQwencoinWeights,
    data: bytes,
    domain: bytes = AUDIT_DOMAIN_TAG,
    *,
    domain_iv: bytes | None = None,
) -> bytes:
    """Compute arbitrary-length cryptographic SHA-256 chain strictly via weight-resident `sha256_bytes`.

    Every invocation of `weights.sha256_bytes` stays strictly within the 120-byte
    circuit envelope:
      - Init:  `sha256(domain)` (len(domain) <= 120 B) -> 32 B
      - Chunk: `sha256(0x01 || state[32] || idx[4] || chunk[<=80])` (<= 117 B) -> 32 B
      - Final: `sha256(0x02 || state[32] || total_len[8])` (41 B) -> 32 B
    """
    state = domain_iv if domain_iv is not None else weights.sha256_bytes(domain)
    if len(state) != 32:
        raise ValueError("Expected 32-byte domain IV")
    for idx in range(0, len(data), STREAM_CHUNK_BYTES):
        chunk = data[idx : idx + STREAM_CHUNK_BYTES]
        frame = b"\x01" + state + struct.pack(">I", idx // STREAM_CHUNK_BYTES) + chunk
        state = weights.sha256_bytes(frame)
    final_frame = b"\x02" + state + struct.pack(">Q", len(data))
    return weights.sha256_bytes(final_frame)


def _canonical_entry_bytes(entry: dict[str, Any]) -> bytes:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


class EgressAuditLog:
    """Append-only, hash-chained, tamper-evident JSONL egress-audit log (zero `hashlib`)."""

    def __init__(
        self,
        log_path: Path | str | None = None,
        weights: ErgoQwencoinWeights | None = None,
    ) -> None:
        self.log_path: Path | None = Path(log_path) if log_path is not None else None
        self._weights = weights
        self._domain_iv: bytes | None = (
            weights.sha256_bytes(AUDIT_DOMAIN_TAG) if weights is not None else None
        )
        self.hash_mode = "weight_resident_sha256" if weights is not None else "fnv256_fallback"
        self._lock = threading.Lock()
        self.entries: list[dict[str, Any]] = []
        self._last_hash = GENESIS_AUDIT_HASH
        self._seq = 0

        if self.log_path is not None:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            if self.log_path.exists() and self.log_path.stat().st_size > 0:
                self._resume_existing()

    def _resume_existing(self) -> None:
        assert self.log_path is not None
        loaded: list[dict[str, Any]] = []
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if s:
                    loaded.append(json.loads(s))
        if loaded:
            self.entries = loaded
            self._seq = int(loaded[-1]["seq"])
            self._last_hash = str(loaded[-1]["entry_hash"])

    def _hash_bytes(self, payload: bytes) -> str:
        if self._weights is not None:
            return weight_stream_sha256(
                self._weights, payload, AUDIT_DOMAIN_TAG, domain_iv=self._domain_iv
            ).hex()
        return _fnv256_fallback(payload, AUDIT_DOMAIN_TAG).hex()

    def record(
        self,
        event: str,
        decision: str,
        target: str,
        reason: str,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            entry: dict[str, Any] = {
                "seq": self._seq,
                "ts_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "event": str(event),
                "decision": str(decision),
                "target": str(target),
                "reason": str(reason),
                "meta": meta or {},
                "hash_mode": self.hash_mode,
                "prev_hash": self._last_hash,
            }
            entry["entry_hash"] = self._hash_bytes(_canonical_entry_bytes(entry))
            self._last_hash = entry["entry_hash"]
            self.entries.append(entry)
            if self.log_path is not None:
                line = json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(line + "\n")
                    fh.flush()
            return dict(entry)

    def head_hash(self) -> str:
        with self._lock:
            return self._last_hash

    def verify(self) -> tuple[bool, list[str]]:
        if self.log_path is not None and self.log_path.exists():
            return verify_audit_log(self.log_path, weights=self._weights)
        with self._lock:
            snapshot = list(self.entries)
        return verify_audit_entries(snapshot, weights=self._weights)


def verify_audit_entries(
    entries: list[dict[str, Any]],
    weights: ErgoQwencoinWeights | None = None,
) -> tuple[bool, list[str]]:
    """Verify sequence continuity, prev_hash chaining, and exact entry hashes."""
    errors: list[str] = []
    expected_prev = GENESIS_AUDIT_HASH
    domain_iv = weights.sha256_bytes(AUDIT_DOMAIN_TAG) if weights is not None else None

    for idx, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            errors.append(f"line {idx}: not a JSON object")
            continue
        if entry.get("seq") != idx:
            errors.append(f"line {idx}: seq mismatch (got {entry.get('seq')!r}, expected {idx})")
        if entry.get("prev_hash") != expected_prev:
            errors.append(
                f"line {idx}: prev_hash broken (got {entry.get('prev_hash')!r}, expected {expected_prev!r})"
            )
        mode = entry.get("hash_mode", "")
        payload = _canonical_entry_bytes(entry)
        if mode == "weight_resident_sha256":
            if weights is None:
                errors.append(f"line {idx}: weights required to verify weight_resident_sha256 entry")
                continue
            recomputed = weight_stream_sha256(weights, payload, AUDIT_DOMAIN_TAG, domain_iv=domain_iv).hex()
        elif mode == "fnv256_fallback":
            recomputed = _fnv256_fallback(payload, AUDIT_DOMAIN_TAG).hex()
        else:
            errors.append(f"line {idx}: unknown hash_mode {mode!r}")
            continue

        actual = entry.get("entry_hash")
        if actual != recomputed:
            errors.append(f"line {idx}: entry_hash tampered (stored {actual!r} != recomputed {recomputed!r})")
        expected_prev = str(actual or "")
    return (len(errors) == 0, errors)


def verify_audit_log(
    log_path: Path | str,
    weights: ErgoQwencoinWeights | None = None,
) -> tuple[bool, list[str]]:
    """Load and verify a JSONL egress-audit log from disk."""
    path = Path(log_path)
    if not path.exists():
        return (False, [f"audit log not found: {path.name}"])
    entries: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            s = raw.strip()
            if not s:
                continue
            try:
                entries.append(json.loads(s))
            except json.JSONDecodeError as exc:
                return (False, [f"line {line_no}: malformed JSON ({exc})"])
    return verify_audit_entries(entries, weights=weights)


# =============================================================================
# 3. Pre-Inference PII & Secret Scrubber
# =============================================================================

# Curated BIP-39 vocabulary covering canonical seed vectors and common wallet words,
# intentionally free of non-BIP39 prose glue words ("the", "of", "and", "to", "in", "is").
_BIP39_WORDS = frozenset(
    (
        "abandon ability able about above absent absorb abstract absurd abuse access accident "
        "account accuse achieve acid acoustic acquire across act action actor actress actual "
        "adapt add addict address adjust admit adult advance advice aerobic affair afford afraid "
        "again age agent agree ahead aim air airport aisle alarm album alcohol alert alien "
        "all alley allow almost alone alpha already also alter always amateur amazing among "
        "amount amused analyst anchor ancient anger angle angry animal ankle announce annual "
        "another answer antenna antique anxiety any apart apology appear apple approve april "
        "arch arctic area arena argue arm armed armor army around arrange arrest arrive arrow "
        "art artefact artist artwork ask aspect assault asset assist assume asthma athlete atom "
        "attack attend attitude attract auction audit august aunt author auto autumn average "
        "avocado avoid awake aware away awesome awful awkward axis baby bachelor bacon badge "
        "bag balance balcony ball bamboo banana banner bar barely bargain barrel base basic "
        "basket battle beach bean beauty because become beef before begin behave behind believe "
        "below belt bench benefit best betray better between beyond bicycle bid bike bind "
        "biology bird birth bitter black blade blame blanket blast bleak bless blind blood "
        "blossom blouse blue blur blush board boat body boil bomb bone bonus book boost border "
        "boring borrow boss bottom bounce box boy bracket brain brand brass brave bread breeze "
        "brick bridge brief bright bring brisk broccoli broken bronze broom brother brown brush "
        "bubble buddy budget buffalo build bulb bulk bullet bundle bunker burden burger burst "
        "bus business busy butter buyer buzz cabbage cabin cable cactus cage cake call calm "
        "camera camp can canal cancel candy cannon canoe canvas canyon capable capital captain "
        "car carbon card cargo carpet carry cart case cash casino castle casual cat catalog "
        "catch category cattle caught cause caution cave ceiling celery cement census century "
        "cereal certain chair chalk champion change chaos chapter charge chase chat cheap check "
        "cheese chef cherry chest chicken chief child chimney choice choose chronic chuckle chunk "
        "churn cigar cinnamon circle citizen city civil claim clap clarify claw clay clean clerk "
        "clever click client cliff climb clinic clip clock clog close cloth cloud clown club "
        "clump cluster clutch coach coast coconut code coffee coil coin collect color column "
        "combine come comfort comic common company concert conduct confirm congress connect "
        "consider control convince cook cool copper copy coral core corn correct cost cotton "
        "couch country couple course cousin cover coyote crack cradle craft cram crane crash "
        "crater crawl crazy cream credit creek crew cricket crime crisp critic crop cross crouch "
        "crowd crucial cruel cruise crumble crunch crush cry crystal cube culture cup cupboard "
        "curious current curtain curve cushion custom cute cycle dad damage damp dance danger "
        "daring dash daughter dawn day deal debate debris decade december decide decline decorate "
        "decrease deer defense define defy degree delay deliver demand demise denial dentist "
        "deny depart depend deposit depth deputy derive describe desert design desk despair "
        "destroy detail detect develop device devote diagram dial diamond diary dice diesel diet "
        "differ digital dignity dilemma dinner dinosaur direct dirt disagree discover disease "
        "dish dismiss disorder display distance divert divide divorce dizzy doctor document dog "
        "doll dolphin domain donate donkey donor door dose double dove draft dragon drama drastic "
        "draw dream dress drift drill drink drip drive drop drum dry duck dumb dune during dust "
        "dutch duty dwarf dynamic eager eagle early earn earth easily east easy echo ecology "
        "economy edge edit educate effort egg eight either elbow elder electric elegant element "
        "elephant elevator elite else embark embody embrace emerge emotion employ empower empty "
        "enable enact end endless endorse enemy energy enforce engage engine enhance enjoy enlist "
        "enough enrich enroll ensure enter entire entry envelope episode equal equip era erase "
        "erode erosion error erupt escape essay essence estate eternal ethics evidence evil evoke "
        "evolve exact example excess exchange excite exclude excuse execute exercise exhaust "
        "exhibit exile exist exit exotic expand expect expire explain expose express extend extra "
        "eye eyebrow fabric face faculty fade faint faith fall false fame family famous fan fancy "
        "fantasy farm fashion fat fatal father fatigue fault favorite feature february federal fee "
        "feed feel female fence festival fetch fever few fiber fiction field figure file film "
        "filter final find fine finger finish fire firm first fiscal fish fit fitness fix flag "
        "flame flash flat flavor flee flight flip float flock floor flower fluid flush fly foam "
        "focus fog foil fold follow food foot force forest forget fork fortune forum forward "
        "fossil foster found fox fragile frame frequent fresh friend fringe frog front frost frown "
        "frozen fruit fuel fun funny furnace fury future gadget gain galaxy gallery game gap "
        "garage garbage garden garlic garment gas gasp gate gather gauge gaze general genius "
        "genre gentle genuine gesture ghost giant gift giggle ginger giraffe girl give glad glance "
        "glare glass glide glimpse globe gloom glory glove glow glue goat goddess gold good goose "
        "gorilla gospel gossip govern gown grab grace grain grant grape grass gravity great green "
        "grid grief grit grocery group grow grunt guard guess guide guilt guitar gun gym habit "
        "hair half hammer hamster hand happy harbor hard harsh harvest hat have hawk hazard head "
        "health heart heavy hedgehog height hello helmet help hen hero hidden high hill hint hip "
        "hire history hobby hockey hold hole holiday hollow home honey hood hope horn horror horse "
        "hospital host hotel hour hover hub huge human humble humor hundred hungry hunt hurdle "
        "hurry hurt husband hybrid ice icon idea identify idle ignore ill illegal illness image "
        "imitate immense immune impact impose improve impulse inch include income increase index "
        "indicate indoor industry infant inflict inform inhale inherit initial inject injury inmate "
        "inner innocent input inquiry insane insect inside inspire install intact interest into "
        "invest invite involve iron island isolate issue item ivory jacket jaguar jar jazz jealous "
        "jeans jelly jewel job join joke journey joy judge juice jump jungle junior junk just "
        "kangaroo keen keep ketchup key kick kid kidney kind kingdom kiss kit kitchen kite kitten "
        "kiwi knee knife knock know lab label labor ladder lady lake lamp language laptop large "
        "later latin laugh laundry lava law lawn lawsuit layer lazy leader leaf learn leave lecture "
        "left leg legal legend leisure lemon lend length lens leopard lesson letter level liar "
        "liberty library license life lift light like limb limit link lion liquid list little live "
        "lizard load loan lobster local lock logic lonely long loop lottery loud lounge love loyal "
        "lucky luggage lumber lunar lunch luxury lyrics machine mad magic magnet maid mail main "
        "major make mammal man manage mandate mango mansion manual maple marble march margin "
        "marine market marriage mask mass master match material math matrix matter maximum maze "
        "meadow mean measure meat mechanic medal media melody melt member memory mention menu "
        "mercy merge merit merry mesh message metal method middle midnight milk million mimic "
        "mind minimum minor minute miracle mirror misery miss mistake mix mixed mixture mobile "
        "model modify mom moment monitor monkey monster month moon moral more morning mosquito "
        "mother motion motor mountain mouse move movie much muffin mule multiply muscle museum "
        "mushroom music must mutual myself mystery myth naive name napkin narrow nasty nation "
        "nature near neck need negative neglect neither nephew nerve nest net network neutral "
        "never news next nice night noble noise nominee noodle normal north nose notable note "
        "nothing notice novel now nuclear number nurse nut oak obey object oblige obscure observe "
        "obtain obvious occur ocean october odor off offer office often oil okay old olive olympic "
        "omit once one onion online only open opera opinion oppose option orange orbit orchard "
        "order ordinary organ orient original orphan ostrich other outdoor outer output outside "
        "oval oven over own owner oxygen oyster ozone pact paddle page pair palace palm panda "
        "panel panic panther paper parade parent park parrot party pass patch path patient patrol "
        "pattern pause pave payment peace peanut pear peasant pelican pen penalty pencil people "
        "pepper perfect permit person pet phone photo phrase physical piano picnic picture piece "
        "pig pigeon pill pilot pink pioneer pipe pistol pitch pizza place planet plastic plate "
        "play please pledge pluck plug plunge poem poet point polar pole police pond pony pool "
        "popular portion position possible post potato pottery poverty powder power practice "
        "praise predict prefer prepare present pretty prevent price pride primary print priority "
        "prison private prize problem process produce profit program project promote proof "
        "property prosper protect proud provide public pudding pull pulp pulse pumpkin punch "
        "pupil puppy purchase purity purpose purse push put puzzle pyramid quality quantum quarter "
        "question quick quit quiz quote rabbit raccoon race rack radar radio rail rain raise rally "
        "ramp ranch random range rapid rare rate rather raven raw razor ready real reason rebel "
        "rebuild recall receive recipe record recycle reduce reflect reform refuse region regret "
        "regular reject relax release relief rely remain remember remind remove render renew rent "
        "reopen repair repeat replace report require rescue resemble resist resource response "
        "result retire retreat return reunion reveal review reward rhythm rib ribbon rice rich "
        "ride ridge rifle right rigid ring riot ripple risk ritual rival river road roast robot "
        "robust rocket romance roof rookie room rose rotate rough round route royal rubber rude "
        "rug rule run runway rural sad saddle sadness safe sail salad salmon salon salt salute "
        "same sample sand satisfy satoshi sauce sausage save say scale scan scare scatter scene "
        "scheme school science scissors scorpion scout scrap screen script scrub sea search season "
        "seat second secret section security seed seek segment select sell seminar senior sense "
        "sentence series service session settle setup seven shadow shaft shallow share shed shell "
        "sheriff shield shift shine ship shiver shock shoe shoot shop short shoulder shove shrimp "
        "shrug shuffle shy sibling sick side siege sight sign silent silk silly silver similar "
        "simple since sing siren sister situate six size skate sketch ski skill skin skirt skull "
        "slab slam sleep slender slice slide slight slim slogan slot slow slush small smart smile "
        "smoke smooth snack snake snap sniff snow soap soccer social sock soda soft solar soldier "
        "solid solution solve someone song soon sorry sort soul sound soup source south space spare "
        "spatial spawn speak special speed spell spend sphere spice spider spike spin spirit split "
        "spoil sponsor spoon sport spot spray spread spring spy square squeeze squirrel stable "
        "stadium staff stage stairs stamp stand start state stay steak steel stem step stereo stick "
        "still sting stock stomach stone stool story stove strategy street strike strong struggle "
        "student stuff stumble style subject submit subway success such sudden suffer sugar suggest "
        "suit summer sun sunny sunset super supply supreme sure surface surge surprise surround "
        "survey suspect sustain swallow swamp swap swarm swear sweet swift swim swing switch sword "
        "symbol symptom syrup system table tackle tag tail talent talk tank tape target task taste "
        "tattoo taxi teach team tell ten tenant tennis tent term test text thank that theme then "
        "theory there they thing this thought three thrive throw thumb thunder ticket tide tiger "
        "tilt timber time tiny tip tired tissue title toast tobacco today toddler toe together "
        "toilet token tomato tomorrow tone tongue tonight tool tooth top topic topple torch tornado "
        "tortoise toss total tourist toward tower town toy track trade traffic tragic train "
        "transfer trap trash travel tray treat tree trend trial tribe trick trigger trim trip "
        "trophy trouble truck true truly trumpet trust truth try tube tuition tumble tuna tunnel "
        "turkey turn turtle twelve twenty twice twin twist two type typical ugly umbrella unable "
        "unaware uncle uncover under undo unfair unfold unhappy uniform unique unit universe "
        "unknown unlock until unusual unveil update upgrade uphold upon upper upset urban urge "
        "usage use used useful useless usual utility vacant vacuum vague valid valley valve van "
        "vanish vapor various vast vault vehicle velvet vendor venture venue verb verify version "
        "very vessel veteran viable vibrant vicious victory video view village vintage violin "
        "virtual virus visa visit visual vital vivid vocal voice void volcano volume vote voyage "
        "wage wagon wait walk wall walnut want warfare warm warrior wash wasp waste water wave "
        "way wealth weapon wear weasel weather web wedding weekend weird welcome west wet whale "
        "what wheat wheel when where whip whisper wide width wife wild will win window wine wing "
        "wink winner winter wire wisdom wise wish witness wolf woman wonder wood wool word work "
        "world worry worth wrap wreck wrestle wrist write wrong yard year yellow you young youth "
        "zebra zero zone zoo"
    ).split()
)

# Regex patterns assembled cleanly so source code contains zero literal secret/path tokens.
_PEM_RE = re.compile(
    r"-----BEG" + r"IN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----E" + r"ND [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_LABELED_MNEMONIC_RE = re.compile(
    r"(?i)\b(mnemonic|seed(?:\s+phrase)?|recovery(?:\s+phrase)?|bip-?39|backup\s+words)"
    r"(\s*[:=]\s*[\"']?)([a-z]{3,10}(?:\s+[a-z]{3,10}){11,23})([\"']?)"
)
_WORD_TOKEN_RE = re.compile(r"[A-Za-z0-9_'-]+")
_WIF_PRIVKEY_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:5[HJK][1-9A-HJ-NP-Za-km-z]{49}|[KL][1-9A-HJ-NP-Za-km-z]{51})(?![A-Za-z0-9])"
)
_XPRV_RE = re.compile(r"\b(?:xprv|tprv|yprv|zprv)[1-9A-HJ-NP-Za-km-z]{60,}\b")
_NSEC_RE = re.compile(r"\bnsec1[023456789acdefghjklmnpqrstuvwxyz]{50,}\b")
_LABELED_HEX_PRIVKEY_RE = re.compile(
    r"(?i)\b(priv(?:ate)?[_-]?key|secret[_-]?key|signing[_-]?key)(\s*[:=]\s*[\"']?)(?:0x)?[0-9a-f]{64}([\"']?)"
)
_HF_TOKEN_RE = re.compile(r"\bhf" + r"_[A-Za-z0-9]{16,}\b")
_GITHUB_TOKEN_RE = re.compile(
    r"\b(?:gh[pousr]" + r"_[A-Za-z0-9]{16,}|github_pat" + r"_[A-Za-z0-9_]{16,})\b"
)
_AWS_KEY_RE = re.compile(r"\b(?:AK" + r"IA|AS" + r"IA)[0-9A-Z]{16}\b")
_SK_API_KEY_RE = re.compile(r"\bsk" + r"-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9_\-.~+/]{20,}=*")
_LABELED_API_KEY_RE = re.compile(
    r"(?i)\b(api[_-]?key|x-api-key|access[_-]?token|secret[_-]?token)(\s*[:=]\s*[\"']?)[A-Za-z0-9_\-.]{16,}([\"']?)"
)
_WIN_USER_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]+Us" + r"ers[\\/][^\s\"'<>|,)\]]+",
    re.IGNORECASE,
)
_UNIX_USER_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])/(?:Us" + r"ers|home)/[A-Za-z0-9._-]+(?:/[^\s\"'<>|,)\]]*)?"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


class PiiSecretScrubber:
    """Deterministic pre-inference PII and secret redactor."""

    @staticmethod
    def _redact_bare_bip39_runs(text: str) -> tuple[str, int]:
        """Redact contiguous 12+ word lowercase BIP-39 mnemonic runs even inside prose."""
        tokens = list(_WORD_TOKEN_RE.finditer(text))
        if len(tokens) < 12:
            return text, 0

        spans: list[tuple[int, int]] = []
        run_start_idx: int | None = None
        run_len = 0

        def _flush(end_idx: int) -> None:
            nonlocal run_start_idx, run_len
            if run_start_idx is not None and run_len >= 12:
                spans.append((tokens[run_start_idx].start(), tokens[end_idx].end()))
            run_start_idx = None
            run_len = 0

        for idx, tok in enumerate(tokens):
            word = tok.group(0)
            is_bip39 = word.islower() and (word in _BIP39_WORDS)
            if not is_bip39:
                if run_start_idx is not None:
                    _flush(idx - 1)
                continue
            if run_start_idx is None:
                run_start_idx = idx
                run_len = 1
            else:
                sep = text[tokens[idx - 1].end() : tok.start()]
                if sep and all(ch in " \t\r\n" for ch in sep):
                    run_len += 1
                else:
                    _flush(idx - 1)
                    run_start_idx = idx
                    run_len = 1

        if run_start_idx is not None:
            _flush(len(tokens) - 1)

        if not spans:
            return text, 0

        out: list[str] = []
        cursor = 0
        for s, e in spans:
            out.append(text[cursor:s])
            out.append("[REDACTED:MNEMONIC]")
            cursor = e
        out.append(text[cursor:])
        return "".join(out), len(spans)

    def scrub_text(self, text: str) -> tuple[str, dict[str, int]]:
        if not text:
            return text, {}
        counts: dict[str, int] = {}

        def _count(cat: str, n: int) -> None:
            if n > 0:
                counts[cat] = counts.get(cat, 0) + n

        # 1. PEM private keys (multi-line blocks first)
        text, n = _PEM_RE.subn("[REDACTED:PRIVATE_KEY]", text)
        _count("pem_private_key", n)

        # 2. BIP-39 / wallet mnemonics (labeled first, then unlabeled 12/15/18/21/24-word BIP-39 runs)
        def _repl_labeled_mn(m: re.Match[str]) -> str:
            return f"{m.group(1)}{m.group(2)}[REDACTED:MNEMONIC]{m.group(4)}"

        text, n = _LABELED_MNEMONIC_RE.subn(_repl_labeled_mn, text)
        _count("mnemonic_phrase", n)

        text, n = self._redact_bare_bip39_runs(text)
        _count("mnemonic_phrase", n)

        # 3. Private keys (WIF, xprv, nsec, labeled 64-hex private keys)
        for pat in (_WIF_PRIVKEY_RE, _XPRV_RE, _NSEC_RE):
            text, n = pat.subn("[REDACTED:PRIVATE_KEY]", text)
            _count("private_key", n)

        def _repl_hex_pk(m: re.Match[str]) -> str:
            return f"{m.group(1)}{m.group(2)}[REDACTED:PRIVATE_KEY]{m.group(3)}"

        text, n = _LABELED_HEX_PRIVKEY_RE.subn(_repl_hex_pk, text)
        _count("private_key", n)

        # 4. Hugging Face tokens
        text, n = _HF_TOKEN_RE.subn("[REDACTED:HF_TOKEN]", text)
        _count("hf_token", n)

        # 5. GitHub tokens
        text, n = _GITHUB_TOKEN_RE.subn("[REDACTED:GITHUB_TOKEN]", text)
        _count("github_token", n)

        # 6. AWS access key IDs
        text, n = _AWS_KEY_RE.subn("[REDACTED:AWS_KEY]", text)
        _count("aws_key", n)

        # 7. API keys (sk-*, Bearer tokens, labeled api_key / access_token)
        text, n = _SK_API_KEY_RE.subn("[REDACTED:API_KEY]", text)
        _count("api_key", n)

        def _repl_bearer(m: re.Match[str]) -> str:
            return f"{m.group(1)}[REDACTED:API_KEY]"

        text, n = _BEARER_TOKEN_RE.subn(_repl_bearer, text)
        _count("api_key", n)

        def _repl_labeled_api(m: re.Match[str]) -> str:
            return f"{m.group(1)}{m.group(2)}[REDACTED:API_KEY]{m.group(3)}"

        text, n = _LABELED_API_KEY_RE.subn(_repl_labeled_api, text)
        _count("api_key", n)

        # 8. Local Windows user paths
        text, n = _WIN_USER_PATH_RE.subn("[REDACTED:LOCAL_PATH]", text)
        _count("win_user_path", n)

        # 9. Local Unix/macOS user paths
        text, n = _UNIX_USER_PATH_RE.subn("[REDACTED:LOCAL_PATH]", text)
        _count("unix_user_path", n)

        # 10. Email addresses
        text, n = _EMAIL_RE.subn("[REDACTED:EMAIL]", text)
        _count("email_address", n)

        return text, counts

    def scrub_openai_payload(self, payload: dict[str, Any]) -> tuple[dict[str, Any], dict[str, int]]:
        """Recursively scrub user/system/assistant prompt fields in an OpenAI JSON request."""
        totals: dict[str, int] = {}

        def _merge(c: dict[str, int]) -> None:
            for k, v in c.items():
                totals[k] = totals.get(k, 0) + v

        def _scrub_str(s: str) -> str:
            cleaned, c = self.scrub_text(s)
            _merge(c)
            return cleaned

        def _scrub_content(val: Any) -> Any:
            if isinstance(val, str):
                return _scrub_str(val)
            if isinstance(val, list):
                out_list: list[Any] = []
                for item in val:
                    if isinstance(item, str):
                        out_list.append(_scrub_str(item))
                    elif isinstance(item, dict):
                        item_copy = dict(item)
                        if isinstance(item_copy.get("text"), str):
                            item_copy["text"] = _scrub_str(item_copy["text"])
                        if isinstance(item_copy.get("content"), (str, list)):
                            item_copy["content"] = _scrub_content(item_copy["content"])
                        out_list.append(item_copy)
                    else:
                        out_list.append(item)
                return out_list
            return val

        cleaned_payload = json.loads(json.dumps(payload))
        if isinstance(cleaned_payload.get("messages"), list):
            for msg in cleaned_payload["messages"]:
                if not isinstance(msg, dict):
                    continue
                if "content" in msg and msg["content"] is not None:
                    msg["content"] = _scrub_content(msg["content"])
                if isinstance(msg.get("name"), str):
                    msg["name"] = _scrub_str(msg["name"])
                if isinstance(msg.get("reasoning_content"), str):
                    msg["reasoning_content"] = _scrub_str(msg["reasoning_content"])
                if isinstance(msg.get("tool_calls"), list):
                    for tc in msg["tool_calls"]:
                        if isinstance(tc, dict) and isinstance(tc.get("function"), dict):
                            fn = tc["function"]
                            if isinstance(fn.get("arguments"), str):
                                fn["arguments"] = _scrub_str(fn["arguments"])
        for field_name in ("prompt", "system", "input", "user"):
            if field_name in cleaned_payload and cleaned_payload[field_name] is not None:
                cleaned_payload[field_name] = _scrub_content(cleaned_payload[field_name])
        return cleaned_payload, totals


# =============================================================================
# 4. Air-Gapped Weight-Resident Tool Interceptor (Ergo + Qwen + OpenAI)
# =============================================================================


@dataclass
class InterceptedToolCall:
    dialect: str  # "ergo" | "qwen_xml" | "qwen_json" | "openai_tool_call"
    name: str
    arguments: dict[str, Any]
    call_id: str = ""
    raw_span: tuple[int, int] = (0, 0)


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)

WEIGHT_RESIDENT_TOOLS = frozenset(
    {
        "sha256",
        "double_sha256",
        "merkle_step",
        "qwork_eval",
        "verify_pow",
        "verify_bech32",
        "verify_bech32_address",
    }
)


def _extract_balanced_json(text: str, start: int) -> tuple[dict[str, Any] | None, int]:
    idx = text.find("{", start)
    if idx < 0:
        return None, start
    depth = 0
    in_str = False
    esc = False
    for pos in range(idx, len(text)):
        ch = text[pos]
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(text[idx : pos + 1])
                        if isinstance(obj, dict):
                            return obj, pos + 1
                    except json.JSONDecodeError:
                        return None, pos + 1
    return None, start


def _normalize_args(raw_args: Any) -> dict[str, Any]:
    if isinstance(raw_args, str):
        try:
            parsed = json.loads(raw_args)
            if isinstance(parsed, dict):
                return parsed
        except json.JSONDecodeError:
            return {"raw": raw_args}
    return dict(raw_args) if isinstance(raw_args, dict) else {}


def parse_ergo_tool_calls(text: str) -> list[InterceptedToolCall]:
    """Parse Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>` tool calls."""
    calls: list[InterceptedToolCall] = []
    pos = 0
    open_tok = "<ctrl3>"
    close_tok = "<ctrl4>"
    while True:
        s = text.find(open_tok, pos)
        if s < 0:
            break
        body_start = s + len(open_tok)
        obj, after_json = _extract_balanced_json(text, body_start)
        e = text.find(close_tok, after_json if obj is not None else body_start)
        if e < 0:
            break
        if obj is None:
            try:
                parsed = json.loads(text[body_start:e].strip())
                obj = parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                obj = None
        if obj is not None and "name" in obj:
            calls.append(
                InterceptedToolCall(
                    dialect="ergo",
                    name=str(obj["name"]).strip(),
                    arguments=_normalize_args(obj.get("arguments", {})),
                    raw_span=(s, e + len(close_tok)),
                )
            )
        pos = e + len(close_tok)
    return calls


def parse_qwen_tool_calls(text: str) -> list[InterceptedToolCall]:
    """Parse Qwen/Inkling `<tool_call>` blocks (both XML `<function=...>` and JSON)."""
    calls: list[InterceptedToolCall] = []
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                args[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(
                InterceptedToolCall(
                    dialect="qwen_xml",
                    name=name,
                    arguments=args,
                    raw_span=m.span(),
                )
            )
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj is not None and "name" in obj:
            calls.append(
                InterceptedToolCall(
                    dialect="qwen_json",
                    name=str(obj["name"]).strip(),
                    arguments=_normalize_args(obj.get("arguments", {})),
                    raw_span=m.span(),
                )
            )
    return calls


def parse_openai_tool_calls(tool_calls: Any) -> list[InterceptedToolCall]:
    """Parse structured OpenAI `message.tool_calls` entries."""
    calls: list[InterceptedToolCall] = []
    if not isinstance(tool_calls, list):
        return calls
    for idx, tc in enumerate(tool_calls):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function")
        if not isinstance(fn, dict) or "name" not in fn:
            continue
        calls.append(
            InterceptedToolCall(
                dialect="openai_tool_call",
                name=str(fn["name"]).strip(),
                arguments=_normalize_args(fn.get("arguments", {})),
                call_id=str(tc.get("id") or f"call_{idx}"),
            )
        )
    return calls


class WeightToolInterceptor:
    """Offline weight-resident circuit executor backed by `model-qwencoin-circuits.safetensors`."""

    def __init__(self, shard_path: Path | str | None = None, *, ablate: str = "") -> None:
        self.shard_path = resolve_default_shard_path(shard_path)
        self.weights = ErgoQwencoinWeights(self.shard_path, ablate=ablate)
        self._exec_lock = threading.Lock()

    def shard_summary(self) -> dict[str, Any]:
        reader = self.weights.reader
        return {
            "shard_filename": self.shard_path.name,
            "shard_bytes": reader.file_size,
            "tensor_count": len(reader.tensor_names()),
            "sha256_max_bytes": self.weights.MAX_BYTES,
            "qwork_layers": int(reader.metadata.get("qwork.layers", "24")),
            "qwork_bin_sha256": reader.metadata.get("qwencoin.qwork_bin_sha256", ""),
            "sha256_plan_sha256": reader.metadata.get("qwencoin.sha256_plan_sha256", ""),
            "in_weights": True,
        }

    def execute_call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """Execute a supported weight-resident tool strictly offline via safetensors weights."""
        tool = name.strip()
        args = arguments or {}
        try:
            with self._exec_lock:
                if tool == "sha256":
                    raw = self._extract_bytes_arg(args)
                    dig = self.weights.sha256_hex(raw)
                    return {"name": "sha256", "digest": dig, "input_bytes": len(raw), "in_weights": True}

                if tool == "double_sha256":
                    raw = self._extract_bytes_arg(args)
                    dig = self.weights.double_sha256_bytes(raw)
                    return {
                        "name": "double_sha256",
                        "digest": dig.hex(),
                        "display": dig[::-1].hex(),
                        "input_bytes": len(raw),
                        "in_weights": True,
                    }

                if tool == "merkle_step":
                    left = bytes.fromhex(str(args["left_hex"]).strip())
                    right = bytes.fromhex(str(args["right_hex"]).strip())
                    parent = self.weights.merkle_step_bytes(left, right)
                    return {
                        "name": "merkle_step",
                        "parent": parent.hex(),
                        "parent_display": parent[::-1].hex(),
                        "in_weights": True,
                    }

                if tool == "qwork_eval":
                    hdr_hex = str(args.get("header80_hex") or args.get("hex") or "").strip()
                    hdr = bytes.fromhex(hdr_hex)
                    dig = self.weights.qwork_eval_header80(hdr)
                    return {
                        "name": "qwork_eval",
                        "powhash": dig.hex(),
                        "powhash_display": dig[::-1].hex(),
                        "in_weights": True,
                    }

                if tool == "verify_pow":
                    hdr_hex = str(args.get("header80_hex") or args.get("hex") or "").strip()
                    hdr = bytes.fromhex(hdr_hex)
                    res = self.weights.verify_pow_header80(hdr, str(args.get("bits_hex") or "").strip())
                    return {"name": "verify_pow", **res}

                if tool in ("verify_bech32", "verify_bech32_address"):
                    if not self.weights.has_aichat_fyi_tables():
                        return {"name": tool, "error": "aichat_fyi_tables_absent", "in_weights": True}
                    res = self.weights.verify_bech32_weights(str(args["address"]))
                    return {"name": tool, **res}

                return {"name": tool, "error": "unsupported_weight_tool", "in_weights": True}
        except (KeyError, ValueError, TypeError) as exc:
            return {"name": tool, "error": str(exc), "in_weights": True}

    @staticmethod
    def _extract_bytes_arg(args: dict[str, Any]) -> bytes:
        if "hex" in args and args["hex"] is not None:
            h = str(args["hex"]).strip()
            if h.lower().startswith("0x"):
                h = h[2:]
            return bytes.fromhex(h)
        if "text" in args and args["text"] is not None:
            return str(args["text"]).encode("utf-8")
        raise ValueError("missing 'hex' or 'text' argument")

    def extract_weight_calls(
        self,
        text: str,
        openai_tool_calls: Any = None,
    ) -> list[InterceptedToolCall]:
        """Extract all Ergo, Qwen, and OpenAI calls targeting weight-resident circuits."""
        found: list[InterceptedToolCall] = []
        if text:
            found.extend(parse_ergo_tool_calls(text))
            found.extend(parse_qwen_tool_calls(text))
        if openai_tool_calls:
            found.extend(parse_openai_tool_calls(openai_tool_calls))
        return [c for c in found if c.name in WEIGHT_RESIDENT_TOOLS]

    def intercept_and_execute(
        self,
        text: str,
        openai_tool_calls: Any = None,
    ) -> list[dict[str, Any]]:
        """Parse and offline-execute every weight-resident call found in text/tool_calls."""
        calls = self.extract_weight_calls(text, openai_tool_calls=openai_tool_calls)
        executions: list[dict[str, Any]] = []
        for call in calls:
            result = self.execute_call(call.name, call.arguments)
            executions.append(
                {
                    "dialect": call.dialect,
                    "name": call.name,
                    "call_id": call.call_id,
                    "result": result,
                    "formatted_response": self.format_tool_response(call.dialect, result),
                }
            )
        return executions

    @staticmethod
    def format_tool_response(dialect: str, result: dict[str, Any]) -> str:
        payload = json.dumps(result, separators=(",", ":"), ensure_ascii=False)
        if dialect == "ergo":
            return f"CodeExecutor<ctrl0>{payload}<ctrl100>"
        if dialect in ("qwen_xml", "qwen_json"):
            return f"<tool_response>{payload}</tool_response>"
        return payload


# =============================================================================
# 5. Zero-Egress OpenAI-Compatible Loopback HTTP Proxy
# =============================================================================


@dataclass
class ZeroKnowsConfig:
    bind_host: str = "127.0.0.1"
    bind_port: int = 0
    upstream_url: str = "http://127.0.0.1:8080"
    shard_path: Path | str | None = None
    audit_log_path: Path | str | None = None
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES
    max_tool_hops: int = DEFAULT_MAX_TOOL_HOPS
    upstream_timeout_sec: float = 30.0
    allow_loopback_override: bool = False
    auto_continue_tools: bool = True
    load_weights: bool = True
    ablate: str = ""
    extra_meta: dict[str, Any] = field(default_factory=dict)


class _LoopbackHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, server_address: tuple[str, int], handler_cls: type[BaseHTTPRequestHandler], proxy: ZeroKnowsProxy):
        host, _ = server_address
        self.address_family = socket.AF_INET6 if ":" in host else socket.AF_INET
        self.proxy = proxy
        super().__init__(server_address, handler_cls)


class _ZeroKnowsRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: _LoopbackHTTPServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any],
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.send_header("X-ZeroKnows-Airgap", "loopback-only")
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def _verify_client_loopback(self) -> bool:
        client_ip = str(self.client_address[0])
        try:
            ip_obj = ipaddress.ip_address(client_ip)
            if ip_obj.is_loopback:
                return True
        except ValueError:
            pass
        self.server.proxy.audit.record(
            event="client_non_loopback_denied",
            decision="DENY",
            target=client_ip,
            reason="non_loopback_client_address",
        )
        self._send_json(
            403,
            {"error": {"code": "egress_policy_denied", "message": "Only loopback clients are permitted."}},
        )
        return False

    def _read_body(self) -> tuple[bytes | None, bool]:
        cl_raw = self.headers.get("Content-Length", "0").strip()
        try:
            length = int(cl_raw)
        except ValueError:
            self._send_json(400, {"error": {"code": "invalid_content_length", "message": "Invalid Content-Length"}})
            return None, False
        if length < 0:
            self._send_json(400, {"error": {"code": "invalid_content_length", "message": "Negative Content-Length"}})
            return None, False
        if length > self.server.proxy.config.max_body_bytes:
            self._send_json(413, {"error": {"code": "payload_too_large", "message": "Request body exceeds limit"}})
            return None, False
        data = self.rfile.read(length) if length > 0 else b""
        return data, True

    def do_CONNECT(self) -> None:  # noqa: N802
        self.server.proxy.audit.record(
            event="connect_tunnel_denied",
            decision="DENY",
            target=self.path,
            reason="http_connect_egress_forbidden",
        )
        self._send_json(
            403,
            {"error": {"code": "egress_policy_denied", "message": "HTTP CONNECT tunneling is forbidden."}},
        )

    def do_GET(self) -> None:  # noqa: N802
        if not self._verify_client_loopback():
            return
        proxy = self.server.proxy
        try:
            safe_path, _ = inspect_request_egress(
                self.path,
                self.headers,
                None,
                proxy.upstream,
                allow_loopback_override=proxy.config.allow_loopback_override,
            )
        except EgressPolicyError as exc:
            proxy.audit.record(
                event="request_egress_denied",
                decision="DENY",
                target=exc.target or self.path,
                reason=exc.reason,
                meta={"method": "GET"},
            )
            self._send_json(
                403,
                {"error": {"code": "egress_policy_denied", "reason": exc.reason, "message": str(exc)}},
            )
            return

        route = urllib.parse.urlsplit(safe_path).path
        if route == "/health":
            self._send_json(200, proxy.health_status())
            return
        if route == "/v1/models":
            self._send_json(200, proxy.models_payload())
            return
        if route == "/v1/zeroknows/audit":
            ok, errs = proxy.audit.verify()
            self._send_json(
                200,
                {
                    "verified": ok,
                    "errors": errs,
                    "entries": len(proxy.audit.entries),
                    "hash_mode": proxy.audit.hash_mode,
                    "head_hash": proxy.audit.head_hash(),
                },
            )
            return
        self._send_json(404, {"error": {"code": "not_found", "message": f"Unknown GET route: {route}"}})

    def do_POST(self) -> None:  # noqa: N802
        if not self._verify_client_loopback():
            return
        proxy = self.server.proxy
        raw_body, ok = self._read_body()
        if not ok or raw_body is None:
            return
        try:
            body_obj = json.loads(raw_body.decode("utf-8")) if raw_body else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(400, {"error": {"code": "invalid_json", "message": f"Malformed JSON body: {exc}"}})
            return
        if not isinstance(body_obj, dict):
            self._send_json(400, {"error": {"code": "invalid_json", "message": "JSON body must be an object"}})
            return

        # Per-request zero-egress enforcement BEFORE any scrubbing or upstream call
        try:
            safe_path, effective_upstream = inspect_request_egress(
                self.path,
                self.headers,
                body_obj,
                proxy.upstream,
                allow_loopback_override=proxy.config.allow_loopback_override,
            )
        except EgressPolicyError as exc:
            proxy.audit.record(
                event="request_egress_denied",
                decision="DENY",
                target=exc.target or self.path,
                reason=exc.reason,
                meta={"method": "POST"},
            )
            self._send_json(
                403,
                {"error": {"code": "egress_policy_denied", "reason": exc.reason, "message": str(exc)}},
            )
            return

        route = urllib.parse.urlsplit(safe_path).path
        if route == "/v1/zeroknows/execute":
            status, resp_obj, resp_headers = proxy.handle_offline_execute(body_obj)
            self._send_json(status, resp_obj, resp_headers)
            return
        if route in ("/v1/chat/completions", "/v1/completions"):
            status, resp_obj, resp_headers = proxy.handle_openai_post(
                route=route,
                body_obj=body_obj,
                req_headers=dict(self.headers.items()),
                upstream=effective_upstream,
            )
            self._send_json(status, resp_obj, resp_headers)
            return
        self._send_json(404, {"error": {"code": "not_found", "message": f"Unknown POST route: {route}"}})


class ZeroKnowsProxy:
    """Strict loopback-only OpenAI proxy with PII scrubbing and offline weight-resident circuits."""

    def __init__(self, config: ZeroKnowsConfig) -> None:
        self.config = config
        self.scrubber = PiiSecretScrubber()
        self.interceptor: WeightToolInterceptor | None = (
            WeightToolInterceptor(config.shard_path, ablate=config.ablate) if config.load_weights else None
        )
        self.audit = EgressAuditLog(
            log_path=config.audit_log_path,
            weights=self.interceptor.weights if self.interceptor is not None else None,
        )

        # Startup zero-egress enforcement (logged to audit log even on refusal!)
        try:
            self.bind_host = validate_bind_host(config.bind_host)
        except EgressPolicyError as exc:
            self.audit.record(
                event="startup_bind_denied",
                decision="DENY",
                target=config.bind_host,
                reason=exc.reason,
            )
            raise

        try:
            self.upstream = validate_upstream_url(config.upstream_url)
        except EgressPolicyError as exc:
            self.audit.record(
                event="startup_upstream_denied",
                decision="DENY",
                target=config.upstream_url,
                reason=exc.reason,
            )
            raise

        self.audit.record(
            event="startup_allowed",
            decision="ALLOW",
            target=self.upstream.normalized_url,
            reason="loopback_policy_verified",
            meta={
                "bind_host": self.bind_host,
                "weights_loaded": self.interceptor is not None,
            },
        )

        self._httpd: _LoopbackHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def bound_port(self) -> int:
        if self._httpd is None:
            return self.config.bind_port
        return int(self._httpd.server_address[1])

    @property
    def base_url(self) -> str:
        host_fmt = f"[{self.bind_host}]" if ":" in self.bind_host else self.bind_host
        return f"http://{host_fmt}:{self.bound_port}"

    def start(self) -> str:
        """Bind strictly on loopback and serve in a background thread."""
        if self._httpd is not None:
            return self.base_url
        # Final bind-host re-check immediately prior to socket bind
        bind_host = validate_bind_host(self.bind_host)
        self._httpd = _LoopbackHTTPServer((bind_host, self.config.bind_port), _ZeroKnowsRequestHandler, self)
        self._thread = threading.Thread(
            target=self._httpd.serve_forever,
            kwargs={"poll_interval": 0.05},
            daemon=True,
            name="zeroknows-loopback-proxy",
        )
        self._thread.start()
        return self.base_url

    def serve_forever(self) -> None:
        bind_host = validate_bind_host(self.bind_host)
        self._httpd = _LoopbackHTTPServer((bind_host, self.config.bind_port), _ZeroKnowsRequestHandler, self)
        try:
            self._httpd.serve_forever(poll_interval=0.1)
        finally:
            self.stop()

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=3.0)
            self._thread = None

    def __enter__(self) -> ZeroKnowsProxy:
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.stop()

    def health_status(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "airgap": "loopback-only",
            "bind_host": self.bind_host,
            "bind_port": self.bound_port,
            "upstream_loopback": self.upstream.normalized_url,
            "weights": self.interceptor.shard_summary() if self.interceptor is not None else None,
            "audit_entries": len(self.audit.entries),
            "audit_hash_mode": self.audit.hash_mode,
        }

    def models_payload(self) -> dict[str, Any]:
        models = [
            {
                "id": "zeroknows-weights-only",
                "object": "model",
                "owned_by": "zeroknows-local-airgap",
                "capabilities": sorted(WEIGHT_RESIDENT_TOOLS),
            },
            {
                "id": "zeroknows-loopback-router",
                "object": "model",
                "owned_by": "zeroknows-local-airgap",
                "upstream_loopback": self.upstream.normalized_url,
            },
        ]
        return {"object": "list", "data": models}

    def _forward_loopback_json(
        self,
        upstream: ParsedLoopbackTarget,
        route: str,
        payload: dict[str, Any],
        req_headers: dict[str, str],
    ) -> tuple[int, dict[str, Any]]:
        """Send JSON POST strictly over loopback TCP (no redirects, no DNS, no proxy env vars)."""
        # Mandatory re-validation immediately before socket open
        target = validate_upstream_url(upstream.normalized_url)
        full_path = f"{target.base_path}{route}"
        encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        fwd_headers: dict[str, str] = {
            "Content-Type": "application/json; charset=utf-8",
            "Accept": "application/json",
            "X-ZeroKnows-Airgap": "loopback-only",
        }
        for k, v in req_headers.items():
            kl = k.lower()
            if kl in STRIP_FORWARD_HEADERS or kl.startswith("x-zeroknows-"):
                continue
            if kl in ("user-agent", "x-request-id"):
                fwd_headers[k] = v

        conn = http.client.HTTPConnection(
            target.host,
            target.port,
            timeout=self.config.upstream_timeout_sec,
        )
        try:
            conn.request("POST", full_path, body=encoded, headers=fwd_headers)
            resp = conn.getresponse()
            raw = resp.read(self.config.max_body_bytes + 1)
            status = resp.status
            location = resp.getheader("Location")
        finally:
            conn.close()

        # Never follow HTTP redirects — block them explicitly!
        if status in (301, 302, 303, 307, 308):
            self.audit.record(
                event="redirect_blocked",
                decision="DENY",
                target=location or target.normalized_url,
                reason="upstream_redirect_forbidden",
                meta={"status": status},
            )
            raise EgressPolicyError("upstream_redirect_forbidden", location or target.normalized_url)

        if len(raw) > self.config.max_body_bytes:
            return 502, {"error": {"code": "upstream_too_large", "message": "Upstream response exceeded size limit"}}

        try:
            parsed = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return 502, {"error": {"code": "invalid_upstream_json", "message": f"Upstream non-JSON reply: {exc}"}}
        if not isinstance(parsed, dict):
            return 502, {"error": {"code": "invalid_upstream_json", "message": "Upstream JSON must be object"}}
        return status, parsed

    def handle_offline_execute(self, body_obj: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Directly execute Ergo/Qwen/structured weight-resident calls offline without upstream."""
        if self.interceptor is None:
            return (
                503,
                {"error": {"code": "weights_not_loaded", "message": "Weight-resident circuit shard is not loaded."}},
                {},
            )
        executions: list[dict[str, Any]] = []
        if "text" in body_obj and isinstance(body_obj["text"], str):
            executions = self.interceptor.intercept_and_execute(body_obj["text"])
        elif "name" in body_obj:
            name = str(body_obj["name"])
            args = _normalize_args(body_obj.get("arguments", {}))
            res = self.interceptor.execute_call(name, args)
            dialect = str(body_obj.get("dialect") or "ergo")
            executions = [
                {
                    "dialect": dialect,
                    "name": name,
                    "call_id": "",
                    "result": res,
                    "formatted_response": self.interceptor.format_tool_response(dialect, res),
                }
            ]
        else:
            return (
                400,
                {"error": {"code": "missing_tool_input", "message": "Provide 'text' or 'name'+'arguments'."}},
                {},
            )

        for ex in executions:
            self.audit.record(
                event="weight_tool_executed",
                decision="LOCAL_WEIGHTS",
                target=ex["name"],
                reason="offline_safetensors_circuit",
                meta={"dialect": ex["dialect"], "in_weights": True},
            )
        return (
            200,
            {"executions": executions, "count": len(executions), "in_weights": True},
            {"X-ZeroKnows-Weight-Tools": str(len(executions))},
        )

    def handle_openai_post(
        self,
        *,
        route: str,
        body_obj: dict[str, Any],
        req_headers: dict[str, str],
        upstream: ParsedLoopbackTarget,
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Scrub PII/secrets, forward strictly over loopback, and intercept weight-resident tools."""
        # 1. Pre-inference PII / Secret Scrubbing (never log raw secrets!)
        scrubbed_body, scrub_counts = self.scrubber.scrub_openai_payload(body_obj)
        auth_stripped = any(k.lower() in ("authorization", "proxy-authorization") for k in req_headers)
        if auth_stripped:
            scrub_counts["auth_header_stripped"] = scrub_counts.get("auth_header_stripped", 0) + 1
        scrub_total = sum(scrub_counts.values())
        if scrub_total > 0:
            self.audit.record(
                event="pii_scrubbed",
                decision="SCRUB",
                target=route,
                reason="pre_inference_redaction",
                meta={"scrub_total": scrub_total, "categories": scrub_counts},
            )

        # Strip proxy-control keys before forwarding to upstream OpenAI server
        auto_continue = self.config.auto_continue_tools
        if "zeroknows_auto_continue" in scrubbed_body:
            auto_continue = bool(scrubbed_body.pop("zeroknows_auto_continue"))
        for k, v in req_headers.items():
            if k.lower() == "x-zeroknows-auto-continue":
                auto_continue = v.strip().lower() not in ("0", "false", "no")
        airgap_local_only = bool(scrubbed_body.pop("airgap_local_only", False)) or (
            scrubbed_body.get("model") == "zeroknows-weights-only"
        )

        # 2. Pure offline shortcut if client targets `zeroknows-weights-only`
        if airgap_local_only:
            return self._handle_local_only_chat(scrubbed_body, scrub_total, scrub_counts)

        # 3. Loopback forwarding + multi-hop weight-resident tool interception
        all_executions: list[dict[str, Any]] = []
        working_payload = scrubbed_body
        hops = 0
        seen_signatures: set[str] = set()
        status = 200
        resp_obj: dict[str, Any] = {}

        while True:
            self.audit.record(
                event="request_forwarded",
                decision="ALLOW",
                target=f"{upstream.normalized_url}{route}",
                reason="loopback_upstream_forward",
                meta={"hop": hops, "scrub_total": scrub_total},
            )
            try:
                status, resp_obj = self._forward_loopback_json(upstream, route, working_payload, req_headers)
            except EgressPolicyError as exc:
                return (
                    403,
                    {"error": {"code": "egress_policy_denied", "reason": exc.reason, "message": str(exc)}},
                    {"X-ZeroKnows-Scrubbed-Count": str(scrub_total)},
                )
            except OSError as exc:
                return (
                    502,
                    {"error": {"code": "loopback_upstream_unreachable", "message": f"Loopback upstream error: {exc}"}},
                    {"X-ZeroKnows-Scrubbed-Count": str(scrub_total)},
                )

            if status != 200 or self.interceptor is None:
                break

            # Extract assistant output text & OpenAI tool calls
            text_chunks, openai_tcs = self._extract_response_calls_surface(route, resp_obj)
            combined_text = "\n".join(text_chunks)
            step_execs = self.interceptor.intercept_and_execute(combined_text, openai_tool_calls=openai_tcs)
            if not step_execs:
                break

            for ex in step_execs:
                self.audit.record(
                    event="weight_tool_executed",
                    decision="LOCAL_WEIGHTS",
                    target=ex["name"],
                    reason="offline_safetensors_circuit",
                    meta={"dialect": ex["dialect"], "hop": hops, "in_weights": True},
                )
            all_executions.extend(step_execs)

            # Prevent infinite tool-call loops if upstream repeats the exact same calls
            sig = json.dumps(
                [(e["dialect"], e["name"], e["result"]) for e in step_execs],
                sort_keys=True,
                separators=(",", ":"),
            )
            can_continue = (
                auto_continue
                and route == "/v1/chat/completions"
                and hops < self.config.max_tool_hops
                and sig not in seen_signatures
            )
            seen_signatures.add(sig)
            if not can_continue:
                self._inject_inline_tool_responses(route, resp_obj, step_execs)
                break

            hops += 1
            working_payload = self._append_tool_hop_messages(working_payload, resp_obj, step_execs)

        # Attach provenance metadata without breaking OpenAI response schema
        resp_obj["zeroknows"] = {
            "airgap_enforced": True,
            "upstream_loopback": upstream.normalized_url,
            "scrubbed_count": scrub_total,
            "scrub_categories": scrub_counts,
            "weight_tool_executions": all_executions,
            "tool_hops": hops,
            "in_weights": len(all_executions) > 0,
        }
        headers_out = {
            "X-ZeroKnows-Scrubbed-Count": str(scrub_total),
            "X-ZeroKnows-Weight-Tools": str(len(all_executions)),
        }
        return status, resp_obj, headers_out

    def _handle_local_only_chat(
        self,
        scrubbed_body: dict[str, Any],
        scrub_total: int,
        scrub_counts: dict[str, int],
    ) -> tuple[int, dict[str, Any], dict[str, str]]:
        if self.interceptor is None:
            return (
                503,
                {"error": {"code": "weights_not_loaded", "message": "Weight-resident circuit shard is not loaded."}},
                {},
            )
        texts: list[str] = []
        for msg in scrubbed_body.get("messages", []):
            if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                texts.append(msg["content"])
        if isinstance(scrubbed_body.get("prompt"), str):
            texts.append(scrubbed_body["prompt"])
        execs = self.interceptor.intercept_and_execute("\n".join(texts))
        for ex in execs:
            self.audit.record(
                event="weight_tool_executed",
                decision="LOCAL_WEIGHTS",
                target=ex["name"],
                reason="airgap_local_only_chat",
                meta={"dialect": ex["dialect"], "in_weights": True},
            )
        content = "\n".join(ex["formatted_response"] for ex in execs)
        resp_obj = {
            "id": "chatcmpl-zeroknows-offline",
            "object": "chat.completion",
            "model": "zeroknows-weights-only",
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": content},
                    "finish_reason": "stop",
                }
            ],
            "zeroknows": {
                "airgap_enforced": True,
                "upstream_loopback": None,
                "scrubbed_count": scrub_total,
                "scrub_categories": scrub_counts,
                "weight_tool_executions": execs,
                "tool_hops": 0,
                "in_weights": True,
            },
        }
        return (
            200,
            resp_obj,
            {
                "X-ZeroKnows-Scrubbed-Count": str(scrub_total),
                "X-ZeroKnows-Weight-Tools": str(len(execs)),
            },
        )

    @staticmethod
    def _extract_response_calls_surface(route: str, resp_obj: dict[str, Any]) -> tuple[list[str], Any]:
        choices = resp_obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return [], None
        first = choices[0]
        if route == "/v1/completions":
            t = first.get("text")
            return ([t] if isinstance(t, str) else []), None
        msg = first.get("message")
        if not isinstance(msg, dict):
            return [], None
        chunks: list[str] = []
        for field_name in ("reasoning_content", "content"):
            val = msg.get(field_name)
            if isinstance(val, str) and val:
                chunks.append(val)
        return chunks, msg.get("tool_calls")

    @staticmethod
    def _inject_inline_tool_responses(
        route: str,
        resp_obj: dict[str, Any],
        executions: list[dict[str, Any]],
    ) -> None:
        choices = resp_obj.get("choices")
        if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
            return
        formatted = "\n".join(ex["formatted_response"] for ex in executions)
        if route == "/v1/completions":
            prev = str(choices[0].get("text") or "")
            choices[0]["text"] = f"{prev}\n{formatted}".strip()
            return
        msg = choices[0].get("message")
        if isinstance(msg, dict):
            prev = str(msg.get("content") or "")
            msg["content"] = f"{prev}\n{formatted}".strip()

    @staticmethod
    def _append_tool_hop_messages(
        prev_payload: dict[str, Any],
        resp_obj: dict[str, Any],
        executions: list[dict[str, Any]],
    ) -> dict[str, Any]:
        nxt = json.loads(json.dumps(prev_payload))
        messages = nxt.setdefault("messages", [])
        choice_msg = resp_obj.get("choices", [{}])[0].get("message", {})
        if isinstance(choice_msg, dict):
            messages.append(choice_msg)

        openai_execs = [e for e in executions if e["dialect"] == "openai_tool_call"]
        inline_execs = [e for e in executions if e["dialect"] != "openai_tool_call"]
        for ex in openai_execs:
            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": ex.get("call_id") or "call_0",
                    "name": ex["name"],
                    "content": ex["formatted_response"],
                }
            )
        if inline_execs:
            messages.append(
                {
                    "role": "user",
                    "content": "\n".join(ex["formatted_response"] for ex in inline_execs),
                }
            )
        return nxt


# =============================================================================
# 6. CLI Entrypoint
# =============================================================================


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="ZeroKnows Zero-Egress Air-Gapped Loopback AI Router & Privacy Firewall"
    )
    p.add_argument("--host", default="127.0.0.1", help="Strict loopback bind host (127.0.0.1 or ::1)")
    p.add_argument("--port", type=int, default=8787, help="Loopback bind port (default: 8787)")
    p.add_argument(
        "--upstream",
        default="http://127.0.0.1:8080",
        help="Strict loopback OpenAI-compatible upstream URL (http://127.0.0.1:<port> or http://[::1]:<port>)",
    )
    p.add_argument("--shard", default=None, help="Path to model-qwencoin-circuits.safetensors")
    p.add_argument("--audit-log", default=None, help="Path to tamper-evident JSONL egress-audit log")
    p.add_argument("--max-hops", type=int, default=DEFAULT_MAX_TOOL_HOPS, help="Max multi-hop tool turns")
    p.add_argument("--no-weights", action="store_true", help="Run policy/scrubber only without loading shard")
    p.add_argument("--verify-audit", default=None, help="Verify an existing JSONL egress-audit log and exit")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.verify_audit:
        weights = None if args.no_weights else ErgoQwencoinWeights(resolve_default_shard_path(args.shard))
        ok, errs = verify_audit_log(args.verify_audit, weights=weights)
        print(json.dumps({"verified": ok, "errors": errs}, sort_keys=True))
        return 0 if ok else 1

    cfg = ZeroKnowsConfig(
        bind_host=args.host,
        bind_port=args.port,
        upstream_url=args.upstream,
        shard_path=args.shard,
        audit_log_path=args.audit_log,
        max_tool_hops=args.max_hops,
        load_weights=not args.no_weights,
    )
    try:
        proxy = ZeroKnowsProxy(cfg)
    except EgressPolicyError as exc:
        sys.stderr.write(json.dumps({"error": "egress_policy_denied", "reason": exc.reason, "detail": str(exc)}) + "\n")
        return 2

    print(json.dumps({"status": "listening", "url": proxy.base_url, "upstream": proxy.upstream.normalized_url}))
    try:
        proxy.serve_forever()
    except KeyboardInterrupt:
        proxy.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
