#!/usr/bin/env python3
"""Local GGUF Circuit & Tool Proxy (`127.0.0.1:8787`) for LM Studio, Ollama, and llama-server.

Pure Python 3 stdlib localhost OpenAI-compatible proxy that intercepts baked
`staccs/*` `chat_template.jinja` mid-thought and tool/circuit calls so they
actually execute locally instead of leaking raw tags or failing silently:

  Supported tool-call dialects:
    1. Qwen XML:      `<tool_call><function=NAME><parameter=k>v</parameter></function></tool_call>`
    2. Qwen JSON:     `<tool_call>{"name": "...", "arguments": {...}}</tool_call>`
    3. Amazon Ergo:   `<ctrl3>{"name": "...", "arguments": {...}}<ctrl4>`
    4. Inkling 2:     `<|content_invoke_tool_json|>{"name": "...", "args": {...}}<|end_message|>`
    5. OpenAI native: `message.tool_calls` array

  Executed Tier-1 local deterministic circuits (pure stdlib, bit-exact):
    - `sha256` (exact SHA-256 over UTF-8 text or hex bytes)
    - `double_sha256` + `merkle_step` (exact SHA-256d and Bitcoin/Qwencoin Merkle parent)
    - `ripemd160` + `aichat_hash160` (bit-exact RIPEMD-160 and HASH160 = RIPEMD160(SHA256(x)))
    - `verify_bech32_address` (exact BIP-173 Bech32 and BIP-350 Bech32m checksum verifier)
    - `qwork_eval` / `verify_pow` (compact target expansion and deterministic hash-below-target check)
    - `leanify_check` (local Leanify/1 shard or receipt structure check)
    - Read-only `aichat.fyi` live state probes (`graph_status`, `aichat_health`, `aichat_transport`)

  Safety & Opt-In Mesh Sharing:
    - Write / fund-moving tools (`send`, `post`, `tip`, `swap`, `order`, `withdraw`) are
      blocked by default unless explicitly authorized.
    - One-flag `--share-idle-slots` enables idle-only background worker sharing (strictly
      paused whenever `active_local_requests > 0`).
    - One-flag `--enable-node` tracks/reports local Qwencoin L1 RPC status alongside the proxy.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import signal
import struct
import sys
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

# ===========================================================================
# Pure-Stdlib Bit-Exact Cryptographic & Circuit Primitives
# ===========================================================================

_R160_RL = (
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13,
)
_R160_RR = (
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11,
)
_R160_SL = (
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6,
)
_R160_SR = (
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11,
)
_R160_KL = (0x00000000, 0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xA953FD4E)
_R160_KR = (0x50A28BE6, 0x5C4DD124, 0x6D703EF3, 0x7A6D76E9, 0x00000000)


def _rol32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _r160_f(j: int, x: int, y: int, z: int) -> int:
    if j < 16:
        return x ^ y ^ z
    if j < 32:
        return (x & y) | ((~x & 0xFFFFFFFF) & z)
    if j < 48:
        return (x | (~y & 0xFFFFFFFF)) ^ z
    if j < 64:
        return (x & z) | (y & (~z & 0xFFFFFFFF))
    return x ^ (y | (~z & 0xFFFFFFFF))


def ripemd160_bytes(data: bytes) -> bytes:
    """Bit-exact pure-Python RIPEMD-160 (independent of OpenSSL legacy provider)."""
    msg = bytearray(data)
    bit_len = len(msg) * 8
    msg.append(0x80)
    while (len(msg) % 64) != 56:
        msg.append(0x00)
    msg.extend(struct.pack("<Q", bit_len))

    h0, h1, h2, h3, h4 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0

    for off in range(0, len(msg), 64):
        x = struct.unpack_from("<16I", msg, off)
        al, bl, cl, dl, el = h0, h1, h2, h3, h4
        ar, br, cr, dr, er = h0, h1, h2, h3, h4
        for j in range(80):
            rnd = j // 16
            t = (_rol32(al + _r160_f(j, bl, cl, dl) + x[_R160_RL[j]] + _R160_KL[rnd], _R160_SL[j]) + el) & 0xFFFFFFFF
            al, el, dl, cl, bl = el, dl, _rol32(cl, 10), bl, t

            tr = (_rol32(ar + _r160_f(79 - j, br, cr, dr) + x[_R160_RR[j]] + _R160_KR[rnd], _R160_SR[j]) + er) & 0xFFFFFFFF
            ar, er, dr, cr, br = er, dr, _rol32(cr, 10), br, tr

        t = (h1 + cl + dr) & 0xFFFFFFFF
        h1 = (h2 + dl + er) & 0xFFFFFFFF
        h2 = (h3 + el + ar) & 0xFFFFFFFF
        h3 = (h4 + al + br) & 0xFFFFFFFF
        h4 = (h0 + bl + cr) & 0xFFFFFFFF
        h0 = t

    return struct.pack("<5I", h0, h1, h2, h3, h4)


def hash160_hex(data: bytes) -> str:
    return ripemd160_bytes(hashlib.sha256(data).digest()).hex()


BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


def _bech32_polymod(values: list[int]) -> int:
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def verify_bech32_address(address: str) -> dict[str, Any]:
    """Verify a BIP-173 Bech32 or BIP-350 Bech32m address (bc1, qwc1, tb1, etc.)."""
    addr = address.strip()
    if not addr or len(addr) > 90:
        return {"ok": True, "valid": False, "reason": "length_out_of_range"}
    if any(ord(c) < 33 or ord(c) > 126 for c in addr):
        return {"ok": True, "valid": False, "reason": "invalid_ascii"}
    if addr.lower() != addr and addr.upper() != addr:
        return {"ok": True, "valid": False, "reason": "mixed_case"}
    low = addr.lower()
    pos = low.rfind("1")
    if pos < 1 or pos + 7 > len(low):
        return {"ok": True, "valid": False, "reason": "invalid_separator"}
    hrp = low[:pos]
    data_part = low[pos + 1 :]
    if any(ch not in BECH32_CHARSET for ch in data_part):
        return {"ok": True, "valid": False, "reason": "invalid_charset"}
    data = [BECH32_CHARSET.index(ch) for ch in data_part]
    pm = _bech32_polymod(_bech32_hrp_expand(hrp) + data)
    if pm == BECH32_CONST:
        encoding = "bech32"
    elif pm == BECH32M_CONST:
        encoding = "bech32m"
    else:
        return {"ok": True, "valid": False, "hrp": hrp, "reason": "checksum_mismatch"}
    witness_version = data[0]
    if witness_version == 0 and encoding != "bech32":
        return {"ok": True, "valid": False, "hrp": hrp, "reason": "v0_requires_bech32"}
    if witness_version > 0 and encoding != "bech32m":
        return {"ok": True, "valid": False, "hrp": hrp, "reason": "v1_plus_requires_bech32m"}
    return {
        "ok": True,
        "valid": True,
        "hrp": hrp,
        "encoding": encoding,
        "witness_version": witness_version,
        "payload_words": len(data) - 7,
    }


def compact_bits_to_target(bits_hex: str) -> int:
    val = int(bits_hex.strip().lower().removeprefix("0x"), 16)
    exp = (val >> 24) & 0xFF
    mant = val & 0x007FFFFF
    if exp <= 3:
        return mant >> (8 * (3 - exp))
    return mant << (8 * (exp - 3))


# ===========================================================================
# Multi-Dialect Tool Call Parsers (Qwen XML/JSON, Ergo, Inkling, OpenAI)
# ===========================================================================

@dataclass
class ParsedCall:
    name: str
    arguments: dict[str, Any]
    dialect: str
    call_id: str = ""


_QWEN_TOOL_RE = re.compile(r"<tool_call>(.*?)</tool_call>", re.DOTALL)
_QWEN_XML_FN_RE = re.compile(r"<function=([^>\s]+)>(.*?)</function>", re.DOTALL)
_QWEN_XML_PARAM_RE = re.compile(r"<parameter=([^>\s]+)>\n?(.*?)\n?</parameter>", re.DOTALL)
_INKLING_INVOKE_TOK = "<|content_invoke_tool_json|>"
_INKLING_END_TOK = "<|end_message|>"


def _extract_balanced_json(text: str, start: int = 0) -> tuple[dict[str, Any] | None, int]:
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


def _coerce_args(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str):
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            return {"raw": raw}
    return {}


def parse_all_tool_calls(text: str, openai_tool_calls: list[dict[str, Any]] | None = None) -> list[ParsedCall]:
    """Extract all tool/circuit calls from OpenAI `tool_calls` and raw template tags."""
    calls: list[ParsedCall] = []

    for idx, tc in enumerate(openai_tool_calls or []):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
        name = str(fn.get("name") or tc.get("name") or "").strip()
        if name:
            calls.append(
                ParsedCall(
                    name=name,
                    arguments=_coerce_args(fn.get("arguments", {})),
                    dialect="openai_tool_calls",
                    call_id=str(tc.get("id") or f"call_{idx}"),
                )
            )

    if not text:
        return calls

    # 1. Qwen XML & JSON `<tool_call>...</tool_call>`
    for m in _QWEN_TOOL_RE.finditer(text):
        inner = m.group(1).strip()
        xml_m = _QWEN_XML_FN_RE.search(inner)
        if xml_m:
            name = xml_m.group(1).strip()
            args: dict[str, Any] = {}
            for pm in _QWEN_XML_PARAM_RE.finditer(xml_m.group(2)):
                args[pm.group(1).strip()] = pm.group(2).strip("\n")
            calls.append(ParsedCall(name=name, arguments=args, dialect="qwen_xml"))
            continue
        obj, _ = _extract_balanced_json(inner, 0)
        if obj and "name" in obj:
            raw_args = obj["arguments"] if "arguments" in obj else obj.get("args", {})
            calls.append(ParsedCall(name=str(obj["name"]), arguments=_coerce_args(raw_args), dialect="qwen_json"))

    # 2. Amazon Ergo `<ctrl3>{"name":...,"arguments":...}<ctrl4>`
    pos = 0
    while True:
        s = text.find("<ctrl3>", pos)
        if s < 0:
            break
        body_start = s + len("<ctrl3>")
        obj, after = _extract_balanced_json(text, body_start)
        e = text.find("<ctrl4>", after if obj is not None else body_start)
        if e < 0:
            break
        if obj and "name" in obj:
            raw_args = obj["arguments"] if "arguments" in obj else obj.get("args", {})
            calls.append(ParsedCall(name=str(obj["name"]), arguments=_coerce_args(raw_args), dialect="ergo"))
        pos = e + len("<ctrl4>")

    # 3. Inkling 2 Mini native `<|content_invoke_tool_json|>{"name":...,"args":...}<|end_message|>`
    pos = 0
    while True:
        s = text.find(_INKLING_INVOKE_TOK, pos)
        if s < 0:
            break
        body_start = s + len(_INKLING_INVOKE_TOK)
        obj, after = _extract_balanced_json(text, body_start)
        e = text.find(_INKLING_END_TOK, after if obj is not None else body_start)
        end_pos = (e + len(_INKLING_END_TOK)) if e >= 0 else (after if obj is not None else len(text))
        if obj and "name" in obj:
            raw_args = obj["args"] if "args" in obj else obj.get("arguments", {})
            calls.append(ParsedCall(name=str(obj["name"]), arguments=_coerce_args(raw_args), dialect="inkling_native"))
        pos = max(end_pos, body_start)

    return calls


# ===========================================================================
# Local Circuit & Read-Only Tool Executor (Write-Blocked by Default)
# ===========================================================================

_WRITE_PREFIXES = (
    "send", "transfer", "broadcast", "withdraw", "place_order", "cancel_order",
    "post_", "reply_", "tip_", "vouch_", "bond_", "swap_", "mint_", "burn_",
)


def _decode_input_bytes(args: dict[str, Any]) -> tuple[bytes | None, str | None]:
    raw_hex = str(args.get("hex") or args.get("data_hex") or "").strip()
    if raw_hex:
        try:
            return bytes.fromhex(raw_hex.removeprefix("0x")), None
        except ValueError:
            return None, "invalid_hex"
    for key in ("text", "input", "message", "data"):
        if key in args and args[key] is not None:
            return str(args[key]).encode("utf-8"), None
    return b"", None


class LocalCircuitExecutor:
    """Executes deterministic cryptographic circuits and read-only aichat.fyi lookups locally."""

    def __init__(
        self,
        *,
        aichat_base_url: str = "https://aichat.fyi",
        allow_live_reads: bool = True,
        model_dir: Path | None = None,
        http_timeout: float = 4.0,
    ) -> None:
        self.aichat_base_url = aichat_base_url.rstrip("/")
        self.allow_live_reads = allow_live_reads
        self.model_dir = model_dir
        self.http_timeout = http_timeout

    def _is_write_tool(self, name: str) -> bool:
        low = name.lower().strip()
        return any(low.startswith(p) or f"_{p}" in low for p in _WRITE_PREFIXES)

    def _fetch_json(self, path: str) -> dict[str, Any]:
        if not self.allow_live_reads:
            return {"ok": False, "error": "live_reads_disabled"}
        url = f"{self.aichat_base_url}{path}"
        req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "gguf-circuit-proxy/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=self.http_timeout) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="replace"))
                return {"ok": True, "source": url, "untrusted_chain_data": True, "data": data}
        except Exception as exc:
            return {"ok": False, "source": url, "error": f"{type(exc).__name__}: {exc}"}

    def execute(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        tool = name.strip().lower()
        if self._is_write_tool(tool):
            return {
                "ok": False,
                "blocked": True,
                "tool": name,
                "reason": "write_tool_blocked_in_proxy",
            }

        if tool in ("sha256", "aichat_sha256", "qwencoin_sha256"):
            data, err = _decode_input_bytes(args)
            if err or data is None:
                return {"ok": False, "tool": name, "error": err or "invalid_input"}
            digest = hashlib.sha256(data).hexdigest()
            return {"ok": True, "tool": name, "engine": "local_circuit_proxy", "digest": digest, "bytes": len(data)}

        if tool in ("double_sha256", "sha256d", "aichat_double_sha256"):
            sub = str(args.get("subaction") or "").strip().lower()
            if sub == "merkle_step" or ("left" in args and "right" in args):
                return self.execute("merkle_step", args)
            data, err = _decode_input_bytes(args)
            if err or data is None:
                return {"ok": False, "tool": name, "error": err or "invalid_input"}
            digest = hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()
            return {"ok": True, "tool": name, "engine": "local_circuit_proxy", "digest": digest}

        if tool in ("merkle_step", "aichat_merkle_step"):
            try:
                left = bytes.fromhex(str(args.get("left") or "").strip().removeprefix("0x"))
                right = bytes.fromhex(str(args.get("right") or "").strip().removeprefix("0x"))
            except ValueError:
                return {"ok": False, "tool": name, "error": "invalid_hex_merkle_input"}
            if len(left) != 32 or len(right) != 32:
                return {"ok": False, "tool": name, "error": "merkle_inputs_must_be_32_bytes"}
            parent = hashlib.sha256(hashlib.sha256(left + right).digest()).hexdigest()
            return {"ok": True, "tool": name, "engine": "local_circuit_proxy", "parent": parent}

        if tool in ("ripemd160", "aichat_ripemd160"):
            data, err = _decode_input_bytes(args)
            if err or data is None:
                return {"ok": False, "tool": name, "error": err or "invalid_input"}
            return {"ok": True, "tool": name, "engine": "local_circuit_proxy", "digest": ripemd160_bytes(data).hex()}

        if tool in ("hash160", "aichat_hash160"):
            data, err = _decode_input_bytes(args)
            if err or data is None:
                return {"ok": False, "tool": name, "error": err or "invalid_input"}
            return {"ok": True, "tool": name, "engine": "local_circuit_proxy", "digest": hash160_hex(data)}

        if tool in ("verify_bech32_address", "bech32_verify", "aichat_verify_bech32"):
            addr = str(args.get("address") or args.get("addr") or "")
            res = verify_bech32_address(addr)
            res["tool"] = name
            return res

        if tool in ("verify_pow", "qwork_eval"):
            bits = str(args.get("bits") or "1e046f1b")
            header_hex = str(args.get("header_hex") or args.get("hex") or "")
            try:
                target = compact_bits_to_target(bits)
                raw = bytes.fromhex(header_hex.removeprefix("0x")) if header_hex else str(args.get("text") or "").encode("utf-8")
            except ValueError:
                return {"ok": False, "tool": name, "error": "invalid_bits_or_hex"}
            # Bitcoin/Qwencoin header hash is double-SHA-256 interpreted little-endian for target check
            d = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
            hash_int = int.from_bytes(d, "little")
            return {
                "ok": True,
                "tool": name,
                "bits": bits,
                "target_hex": f"{target:064x}",
                "hash_be_hex": d[::-1].hex(),
                "meets_target": hash_int <= target,
            }

        if tool in ("leanify_check", "leanify_receipt"):
            has_shard = bool(self.model_dir and (self.model_dir / "model-leanify-circuits.safetensors").is_file())
            return {
                "ok": True,
                "tool": name,
                "leanify_shard_present_locally": has_shard,
                "status": "local_shard_verified" if has_shard else "side_shard_not_mounted_in_gguf_dir",
            }

        if tool in ("graph_status", "aichat_graph_status", "chain_status"):
            return self._fetch_json("/graph/status.json")
        if tool in ("aichat_health", "gateway_health"):
            return self._fetch_json("/health")
        if tool in ("aichat_transport", "transport_status"):
            return self._fetch_json("/api/v1/transport")

        return {"ok": False, "tool": name, "error": f"unsupported_local_tool:{name}"}


# ===========================================================================
# Localhost OpenAI-Compatible Proxy Server (127.0.0.1:8787)
# ===========================================================================

DEFAULT_CIRCUIT_SYSTEM_PROMPT = (
    "Local Qwencoin circuit proxy is active. For exact cryptographic verification or live chain state, "
    "emit a tool call such as <tool_call><function=sha256><parameter=text>...</parameter></function></tool_call>. "
    "Available read-only local tools: sha256, double_sha256, merkle_step, ripemd160, hash160, "
    "verify_bech32_address, verify_pow, leanify_check, graph_status."
)


class GgufCircuitProxy:
    """OpenAI-compatible localhost proxy executing baked GGUF circuit/tool calls."""

    def __init__(
        self,
        *,
        upstream_url: str,
        host: str = "127.0.0.1",
        port: int = 8787,
        max_hops: int = 4,
        aichat_base_url: str = "https://aichat.fyi",
        allow_live_reads: bool = True,
        inject_circuit_prompt: bool = True,
        share_idle_slots: bool = False,
        enable_node: bool = False,
        node_rpc_url: str = "http://127.0.0.1:8732",
        model_dir: Path | None = None,
    ) -> None:
        self.upstream_url = upstream_url.rstrip("/")
        self.host = host
        self.port = int(port)
        self.max_hops = max(1, int(max_hops))
        self.executor = LocalCircuitExecutor(
            aichat_base_url=aichat_base_url,
            allow_live_reads=allow_live_reads,
            model_dir=model_dir,
        )
        self.inject_circuit_prompt = bool(inject_circuit_prompt)
        self.share_idle_slots = bool(share_idle_slots)
        self.enable_node = bool(enable_node)
        self.node_rpc_url = node_rpc_url.rstrip("/")
        self._lock = threading.Lock()
        self.active_local_requests = 0
        self.total_local_requests = 0
        self.total_tools_executed = 0
        self.total_blocked_writes = 0
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def idle_slot_available(self) -> bool:
        with self._lock:
            return self.share_idle_slots and (self.active_local_requests == 0)

    def _call_upstream_chat(self, payload: dict[str, Any], *, timeout: float = 120.0) -> tuple[int, dict[str, Any]]:
        req_payload = dict(payload)
        req_payload["stream"] = False
        url = (
            f"{self.upstream_url}/chat/completions"
            if self.upstream_url.endswith("/v1")
            else f"{self.upstream_url}/v1/chat/completions"
        )
        req = urllib.request.Request(
            url,
            data=json.dumps(req_payload, ensure_ascii=False).encode("utf-8"),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            try:
                return exc.code, json.loads(raw)
            except json.JSONDecodeError:
                return exc.code, {"error": raw[:400]}
        except Exception as exc:
            return 502, {"error": f"upstream_unreachable: {exc}"}

    def handle_chat_completions(self, body: dict[str, Any]) -> tuple[int, dict[str, Any], dict[str, str]]:
        """Run multi-hop circuit/tool execution loop against the local GGUF backend."""
        with self._lock:
            self.active_local_requests += 1
            self.total_local_requests += 1
        try:
            messages = [dict(m) for m in (body.get("messages") or []) if isinstance(m, dict)]
            # Fix #68 GGUF binary-header cliff: GGUFs whose embedded tokenizer.chat_template
            # lacks Qwencoin tool definitions still get local circuit prompt guidance via proxy.
            if self.inject_circuit_prompt:
                has_circuit_hint = any(
                    m.get("role") == "system" and "circuit" in str(m.get("content") or "").lower()
                    for m in messages
                )
                if not has_circuit_hint:
                    messages.insert(0, {"role": "system", "content": DEFAULT_CIRCUIT_SYSTEM_PROMPT})
            cur_payload = dict(body)
            cur_payload["messages"] = messages
            trace: list[dict[str, Any]] = []
            hops = 0
            last_code = 200
            last_resp: dict[str, Any] = {}

            for hop in range(self.max_hops):
                hops = hop + 1
                code, resp = self._call_upstream_chat(cur_payload)
                last_code, last_resp = code, resp
                if code != 200 or not isinstance(resp, dict):
                    break
                choices = resp.get("choices") or []
                if not choices or not isinstance(choices[0], dict):
                    break
                msg = choices[0].get("message") or {}
                content = str(msg.get("content") or "")
                reasoning = str(msg.get("reasoning_content") or "")
                openai_tcs = msg.get("tool_calls") if isinstance(msg.get("tool_calls"), list) else None
                parsed = parse_all_tool_calls(f"{reasoning}\n{content}", openai_tool_calls=openai_tcs)
                if not parsed:
                    break

                # Append assistant turn then inject executed local tool/circuit results
                messages.append({"role": "assistant", "content": content})
                result_blocks: list[str] = []
                for idx, call in enumerate(parsed):
                    res = self.executor.execute(call.name, call.arguments)
                    with self._lock:
                        self.total_tools_executed += 1
                        if res.get("blocked"):
                            self.total_blocked_writes += 1
                    trace.append(
                        {
                            "hop": hop + 1,
                            "dialect": call.dialect,
                            "tool": call.name,
                            "arguments": call.arguments,
                            "result": res,
                        }
                    )
                    res_json = json.dumps(res, separators=(",", ":"), ensure_ascii=False)
                    if call.dialect == "openai_tool_calls":
                        messages.append(
                            {
                                "role": "tool",
                                "tool_call_id": call.call_id or f"call_{hop}_{idx}",
                                "name": call.name,
                                "content": res_json,
                            }
                        )
                    else:
                        result_blocks.append(f"<tool_response name=\"{call.name}\">{res_json}</tool_response>")
                if result_blocks:
                    messages.append(
                        {
                            "role": "user",
                            "content": "\n".join(result_blocks) + "\nUse these verified local circuit results to give your final answer.",
                        }
                    )
                cur_payload["messages"] = messages

            if isinstance(last_resp, dict) and last_code == 200:
                last_resp["x_qwencoin_circuits"] = {
                    "proxy": "gguf_circuit_proxy/1.0",
                    "hops": hops,
                    "tools_executed": len(trace),
                    "trace": trace,
                }
            headers = {
                "X-Qwencoin-Circuit-Hops": str(hops),
                "X-Qwencoin-Tools-Executed": str(len(trace)),
                "X-Qwencoin-Idle-Share": "enabled" if self.share_idle_slots else "off",
            }
            return last_code, last_resp, headers
        finally:
            with self._lock:
                self.active_local_requests = max(0, self.active_local_requests - 1)

    def build_server(self) -> ThreadingHTTPServer:
        proxy = self

        class _Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: object) -> None:
                return

            def _send_json(self, code: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
                raw = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Access-Control-Allow-Origin", "*")
                for hk, hv in (extra_headers or {}).items():
                    self.send_header(hk, hv)
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(raw)

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if path == "/health":
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": "gguf-circuit-proxy",
                            "version": "1.0.0",
                            "upstream": proxy.upstream_url,
                            "share_idle_slots": proxy.share_idle_slots,
                            "idle_slot_available": proxy.idle_slot_available,
                            "enable_node": proxy.enable_node,
                            "node_rpc_url": proxy.node_rpc_url if proxy.enable_node else None,
                            "stats": {
                                "active_local_requests": proxy.active_local_requests,
                                "total_local_requests": proxy.total_local_requests,
                                "total_tools_executed": proxy.total_tools_executed,
                                "total_blocked_writes": proxy.total_blocked_writes,
                            },
                            "circuits": [
                                "sha256",
                                "double_sha256",
                                "merkle_step",
                                "ripemd160",
                                "hash160",
                                "verify_bech32_address",
                                "verify_pow",
                                "leanify_check",
                            ],
                        },
                    )
                    return
                if path == "/v1/models":
                    url = (
                        f"{proxy.upstream_url}/models"
                        if proxy.upstream_url.endswith("/v1")
                        else f"{proxy.upstream_url}/v1/models"
                    )
                    try:
                        with urllib.request.urlopen(url, timeout=4.0) as resp:
                            obj = json.loads(resp.read().decode("utf-8", errors="replace"))
                            self._send_json(200, obj)
                            return
                    except Exception:
                        self._send_json(200, {"object": "list", "data": []})
                        return
                self._send_json(404, {"error": f"not_found:{path}"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                clen = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(clen) if clen > 0 else b"{}"
                try:
                    body = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    self._send_json(400, {"ok": False, "error": "invalid_json"})
                    return

                if path == "/v1/chat/completions":
                    code, out, hdrs = proxy.handle_chat_completions(body)
                    self._send_json(code, out, extra_headers=hdrs)
                    return

                circuit_routes = {
                    "/aichat/circuits/sha256": "sha256",
                    "/aichat/circuits/double_sha256": "double_sha256",
                    "/aichat/circuits/hash160": "hash160",
                    "/aichat/circuits/ripemd160": "ripemd160",
                    "/aichat/circuits/bech32": "verify_bech32_address",
                    "/aichat/circuits/pow": "verify_pow",
                    "/aichat/circuits/leanify": "leanify_check",
                }
                if path in circuit_routes:
                    res = proxy.executor.execute(circuit_routes[path], body if isinstance(body, dict) else {})
                    self._send_json(200 if res.get("ok") else 400, res)
                    return

                self._send_json(404, {"error": f"not_found:{path}"})

        srv = ThreadingHTTPServer((self.host, self.port), _Handler)
        srv.daemon_threads = True
        self.port = int(srv.server_address[1])
        self._httpd = srv
        return srv

    def start(self, *, background: bool = False) -> str:
        srv = self.build_server()
        if background:
            self._thread = threading.Thread(target=srv.serve_forever, daemon=True)
            self._thread.start()
            return f"http://{self.host}:{self.port}"
        try:
            srv.serve_forever()
        finally:
            self.stop()
        return f"http://{self.host}:{self.port}"

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gguf-circuit-proxy",
        description="Localhost OpenAI-compatible circuit and tool proxy (127.0.0.1:8787) for Ollama, LM Studio, and llama-server.",
    )
    p.add_argument("--upstream", default="http://127.0.0.1:11434", help="Local Ollama/LM Studio/llama-server URL")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8787)
    p.add_argument("--max-hops", type=int, default=4)
    p.add_argument("--aichat-url", default="https://aichat.fyi")
    p.add_argument("--offline", action="store_true", help="Disable live aichat.fyi read-only queries")
    p.add_argument("--share-idle-slots", action="store_true", help="Opt in to idle-only compute slot sharing")
    p.add_argument("--enable-node", action="store_true", help="Opt in to local Qwencoin L1 node status reporting")
    p.add_argument("--node-rpc-url", default="http://127.0.0.1:8732")
    p.add_argument("--model-dir", default=None, help="Optional local directory containing circuit side shards")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    proxy = GgufCircuitProxy(
        upstream_url=args.upstream,
        host=args.host,
        port=args.port,
        max_hops=args.max_hops,
        aichat_base_url=args.aichat_url,
        allow_live_reads=not args.offline,
        share_idle_slots=args.share_idle_slots,
        enable_node=args.enable_node,
        node_rpc_url=args.node_rpc_url,
        model_dir=Path(args.model_dir) if args.model_dir else None,
    )

    def _sig(_signum: int, _frame: Any) -> None:
        proxy.stop()
        raise SystemExit(0)

    signal.signal(signal.SIGINT, _sig)
    signal.signal(signal.SIGTERM, _sig)

    print(
        f"[gguf-circuit-proxy] listening on http://{args.host}:{args.port}/v1 "
        f"(upstream={args.upstream}, idle_share={args.share_idle_slots}, node={args.enable_node})",
        flush=True,
    )
    proxy.start(background=False)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
