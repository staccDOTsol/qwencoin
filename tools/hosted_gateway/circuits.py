"""Unified deterministic verifiable circuits engine, BIP-340 proof envelopes & mid-stream interceptor.

Single source of truth imported by:
  - `tools/hosted_gateway/server.py` (hosted aichat.fyi `/v1/circuits*`, `/v1/chat/completions`, WS `/v1/stream`)
  - `qwencoin_runner/circuit_proxy.py` & `qwencoin_runner/supervisor.py` (local $0 `uvx qwencoin run`)

Combines:
  1. Pure-stdlib deterministic `qwc_*` circuits (SHA-256, SHA-256d, Merkle step, RIPEMD-160, HASH160,
     Bech32/Bech32m, QWork/x402 PoW, Leanify/1 verdict checker, WPSR PCR extend, 12-rail catalog),
     Jacobian secp256k1 BIP-340 Schnorr proof envelopes, OpenAI JSON schemas, and stateless
     `verify_proof_envelope()`.
  2. Sandboxed `verify_math`, `rail_lookup`, `rail_verify`, `catalog_lookup`, per-call daemon-thread
     timeout protection, canonical SHA-256 `tool_proof` commitments, zero-latency `MidStreamTagScanner`,
     and multi-hop `stream_with_verifiable_circuits()` for WS `/v1/stream` and SSE `tool_proof` pills.
"""
from __future__ import annotations

import ast
import hashlib
import hmac
import json
import math
import operator
import os
import re
import struct
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from fractions import Fraction
from pathlib import Path
from typing import Any

from .catalog import list_nontraditional_rails
from .worker_auth import (
    G,
    N,
    P,
    _even_priv,
    _lift_x,
    _tagged_hash,
    derive_pubkey_hex,
    generate_seckey_hex,
)

PROOF_ENVELOPE_SCHEMA = "qwencoin-circuit-proof/1"
VERIFY_REPORT_SCHEMA = "qwencoin-circuit-verify/1"
CATALOG_SCHEMA = "qwencoin-circuits-catalog/1"
TRACE_SCHEMA = "qwencoin-circuit-trace/1"
ATTESTATION_SCHEME = "bip340_schnorr_v1"

MAX_CIRCUIT_INPUT_BYTES = 262_144  # 256 KiB cap prevents CPU/memory DoS on public edge
MAX_ARG_JSON_BYTES = 16 * 1024
MAX_RAW_INPUT_BYTES = 64 * 1024
MAX_TAG_BUFFER_CHARS = 16 * 1024
DEFAULT_CIRCUIT_TIMEOUT_S = 2.5
DEFAULT_MAX_HOPS = 3
MAX_CALLS_PER_HOP = 4
MAX_MATH_EXPR_LEN = 512
MAX_MATH_EXPONENT = 4096
MAX_MATH_RESULT_DIGITS = 2048

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEX128_RE = re.compile(r"^[0-9a-f]{128}$")
_LEANIFY_VERDICT_RE = re.compile(
    r"^(?P<kind>derived|refuted|admitted|assumed)\[(?P<meta>[^\]]*)\]\s*:\s*(?P<stmt>.+)$"
)


# ===========================================================================
# Fast Pure-Stdlib Jacobian secp256k1 BIP-340 Schnorr (~2-4ms sign/verify)
# ===========================================================================

def _jdouble(pt: tuple[int, int, int] | None) -> tuple[int, int, int] | None:
    if pt is None:
        return None
    x1, y1, z1 = pt
    if y1 == 0 or z1 == 0:
        return None
    y1_sq = (y1 * y1) % P
    s = (4 * x1 * y1_sq) % P
    m = (3 * x1 * x1) % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y1_sq * y1_sq) % P
    z3 = (2 * y1 * z1) % P
    return (x3, y3, z3)


def _jadd(
    p1: tuple[int, int, int] | None,
    p2: tuple[int, int, int] | None,
) -> tuple[int, int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    z1z1 = (z1 * z1) % P
    z2z2 = (z2 * z2) % P
    u1 = (x1 * z2z2) % P
    u2 = (x2 * z1z1) % P
    s1 = (y1 * z2 * z2z2) % P
    s2 = (y2 * z1 * z1z1) % P
    if u1 == u2:
        if s1 != s2:
            return None
        return _jdouble(p1)
    h = (u2 - u1) % P
    r = (s2 - s1) % P
    hh = (h * h) % P
    hhh = (h * hh) % P
    v = (u1 * hh) % P
    x3 = (r * r - hhh - 2 * v) % P
    y3 = (r * (v - x3) - s1 * hhh) % P
    z3 = (h * z1 * z2) % P
    return (x3, y3, z3)


def _jmul_affine(k: int, pt: tuple[int, int] | None) -> tuple[int, int] | None:
    k %= N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            res = _jadd(res, addend)
        addend = _jdouble(addend)
        k >>= 1
    if res is None:
        return None
    x, y, z = res
    if z == 0:
        return None
    zi = pow(z, P - 2, P)
    zi2 = (zi * zi) % P
    return ((x * zi2) % P, (y * zi2 * zi) % P)


def _jmul(k: int, pt: tuple[int, int] | None) -> tuple[int, int, int] | None:
    k %= N
    if k == 0 or pt is None:
        return None
    res: tuple[int, int, int] | None = None
    addend: tuple[int, int, int] | None = (pt[0], pt[1], 1)
    while k:
        if k & 1:
            res = _jadd(res, addend)
        addend = _jdouble(addend)
        k >>= 1
    return res


def _to_affine(pt: tuple[int, int, int] | None) -> tuple[int, int] | None:
    if pt is None:
        return None
    x, y, z = pt
    if z == 0:
        return None
    zi = pow(z, P - 2, P)
    zi2 = (zi * zi) % P
    return ((x * zi2) % P, (y * zi2 * zi) % P)


def schnorr_sign_deterministic(seckey_bytes: bytes, msg32: bytes) -> bytes:
    """Deterministic BIP-340 Schnorr signature (aux=0x00*32) over a 32-byte digest."""
    if len(msg32) != 32:
        raise ValueError("msg32 must be 32 bytes")
    d, px = _even_priv(seckey_bytes)
    aux = bytes(32)
    t = (d ^ int.from_bytes(_tagged_hash("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(_tagged_hash("BIP0340/nonce", t + px + msg32), "big") % N
    if k0 == 0:
        raise ValueError("zero nonce")
    r_pt = _jmul_affine(k0, G)
    if r_pt is None:
        raise ValueError("point at infinity")
    k = k0 if (r_pt[1] % 2 == 0) else (N - k0)
    rx = r_pt[0].to_bytes(32, "big")
    e = int.from_bytes(_tagged_hash("BIP0340/challenge", rx + px + msg32), "big") % N
    s = (k + e * d) % N
    return rx + s.to_bytes(32, "big")


def schnorr_verify_fast(pub32: bytes, sig64: bytes, msg32: bytes) -> bool:
    """Fast Jacobian BIP-340 Schnorr signature verification over a 32-byte digest."""
    try:
        if len(pub32) != 32 or len(sig64) != 64 or len(msg32) != 32:
            return False
        pt = _lift_x(pub32)
        r = int.from_bytes(sig64[:32], "big")
        s = int.from_bytes(sig64[32:], "big")
        if r >= P or s >= N:
            return False
        e = int.from_bytes(_tagged_hash("BIP0340/challenge", sig64[:32] + pub32 + msg32), "big") % N
        r_jac = _jadd(_jmul(s, G), _jmul(N - e, pt))
        r_pt = _to_affine(r_jac)
        return r_pt is not None and (r_pt[1] % 2 == 0) and r_pt[0] == r
    except Exception:  # noqa: BLE001
        return False


# ===========================================================================
# Canonical JSON Hashing & Pure-Stdlib Cryptographic Primitives
# ===========================================================================

def canonical_json_bytes(obj: Any) -> bytes:
    """Canonical deterministic JSON encoding (sorted keys, compact separators, UTF-8)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def canonical_sha256(obj: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(obj)).hexdigest()


def build_attestation_digest(
    circuit_id: str,
    args_hash: str,
    result_hash: str,
    verified: bool,
) -> bytes:
    """Domain-separated 32-byte digest committed to by BIP-340 `attestation_sig`."""
    payload = (
        f"{PROOF_ENVELOPE_SCHEMA}:{circuit_id}:{args_hash.lower()}:{result_hash.lower()}:{'1' if verified else '0'}"
    ).encode("utf-8")
    return hashlib.sha256(payload).digest()


def compute_proof_hash(*, rail: str, inp: Any, output: Any, verified: bool) -> str:
    """Compute canonical deterministic SHA-256 commitment over a `tool_proof` record."""
    canon = json.dumps(
        {
            "schema": "qwencoin-tool-proof/1",
            "rail": str(rail),
            "input": inp,
            "output": output,
            "verified": bool(verified),
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canon).hexdigest()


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


def _leading_zero_bits(digest: bytes) -> int:
    lz = 0
    for b in digest:
        if b == 0:
            lz += 8
        else:
            lz += 8 - b.bit_length()
            break
    return lz


def decode_input_bytes(args: dict[str, Any], *, max_bytes: int = MAX_CIRCUIT_INPUT_BYTES) -> tuple[bytes | None, str | None]:
    raw_hex = str(args.get("hex") or args.get("data_hex") or "").strip()
    if raw_hex:
        clean = "".join(raw_hex.split())
        if clean.lower().startswith("0x"):
            clean = clean[2:]
        if len(clean) > max_bytes * 2:
            return None, "input_too_large"
        try:
            return bytes.fromhex(clean), None
        except ValueError:
            return None, "invalid_hex"
    for key in ("text", "input", "message", "data"):
        if key in args and args[key] is not None:
            raw = str(args[key]).encode("utf-8")
            if len(raw) > max_bytes:
                return None, "input_too_large"
            return raw, None
    return b"", None


def _hashformer_sha256_if_built(data: bytes) -> tuple[str, str]:
    """Use compiled hashformer C circuit if already built on disk (verified bit-exact), else stdlib hashlib."""
    py_hex = hashlib.sha256(data).hexdigest()
    try:
        from hashformer import executor as hf_exec

        if hf_exec.LIB.is_file() and len(data) <= 4096:
            c_hex = hf_exec.sha256(data).hex()
            if c_hex == py_hex:
                return c_hex, "hashformer_circuit"
    except Exception:  # noqa: BLE001
        pass
    return py_hex, "stdlib_sha256"


def _run_with_timeout(fn: Callable[[], dict[str, Any]], timeout_s: float) -> tuple[dict[str, Any] | None, str | None, bool]:
    """Execute `fn` in a daemon thread with strict wall-clock timeout.

    Returns `(result_dict, error_str, timed_out)`.
    """
    box: dict[str, Any] = {}
    done = threading.Event()

    def _worker() -> None:
        try:
            box["res"] = fn()
        except Exception as exc:  # noqa: BLE001
            box["err"] = f"{type(exc).__name__}: {exc}"
        finally:
            done.set()

    th = threading.Thread(target=_worker, daemon=True)
    th.start()
    if not done.wait(timeout=max(0.05, float(timeout_s))):
        return None, "circuit_timeout", True
    if "err" in box:
        return None, str(box["err"]), False
    res = box.get("res")
    if not isinstance(res, dict):
        return None, "invalid_circuit_output", False
    return res, None, False


# ===========================================================================
# Multi-Dialect Tool Call Parsers (OpenAI, Qwen XML/JSON, Ergo, Inkling)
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
_TOOL_TAG_TRIGGERS = ("<tool_call", "<ctrl3>", _INKLING_INVOKE_TOK)


def has_tool_tag_prefix(text: str) -> bool:
    """Return True if text contains or ends with a partial/full baked tool-call trigger."""
    if not text:
        return False
    for trig in _TOOL_TAG_TRIGGERS:
        if trig in text:
            return True
    tail = text[-32:]
    for trig in _TOOL_TAG_TRIGGERS:
        for k in range(1, len(trig)):
            if tail.endswith(trig[:k]):
                return True
    return False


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
        s = raw.strip()
        if not s:
            return {}
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            return {"raw": raw}
    return {}


def parse_all_tool_calls(
    text: str,
    openai_tool_calls: list[dict[str, Any]] | None = None,
) -> list[ParsedCall]:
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


def accumulate_tool_call_deltas(
    acc: dict[int, dict[str, Any]],
    deltas: list[dict[str, Any]],
) -> None:
    """Merge OpenAI SSE `delta.tool_calls` fragments into an index-keyed accumulator."""
    for pos, d in enumerate(deltas or []):
        if not isinstance(d, dict):
            continue
        idx = int(d.get("index")) if isinstance(d.get("index"), int) else pos
        entry = acc.setdefault(
            idx,
            {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
        )
        if d.get("id"):
            entry["id"] = str(d["id"])
        if d.get("type"):
            entry["type"] = str(d["type"])
        fn = d.get("function") if isinstance(d.get("function"), dict) else {}
        if fn.get("name"):
            entry["function"]["name"] += str(fn["name"])
        if "arguments" in fn and fn["arguments"] is not None:
            arg_part = fn["arguments"]
            if isinstance(arg_part, dict):
                entry["function"]["arguments"] = json.dumps(arg_part, separators=(",", ":"), ensure_ascii=False)
            else:
                entry["function"]["arguments"] += str(arg_part)


def finalize_tool_call_accumulator(acc: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for idx in sorted(acc.keys()):
        item = acc[idx]
        name = str((item.get("function") or {}).get("name") or "").strip()
        if not name:
            continue
        out.append(
            {
                "id": str(item.get("id") or f"call_qwc_{idx}"),
                "type": str(item.get("type") or "function"),
                "function": {
                    "name": name,
                    "arguments": str((item.get("function") or {}).get("arguments") or "{}"),
                },
            }
        )
    return out


# ===========================================================================
# Write-Tool Safety Policy (Unified across CircuitRuntime & SandboxedExecutor)
# ===========================================================================

BLOCKED_WRITE_TOOLS = frozenset({
    "wallet_send", "ord_send", "ord_inscribe", "draw",
    "graph_bond", "graph_vouch", "graph_unvouch", "graph_post", "graph_tip", "graph_audit", "graph_leave",
    "fun_mine", "fun_send", "fun_launch",
    "place_order", "cancel_order",
    "bitcoin_cli", "ord_cli", "host_file", "fetch_file", "onion_rotate", "onion_send",
})

_WRITE_PREFIXES = (
    "send", "transfer", "broadcast", "withdraw", "place_order", "cancel_order",
    "post_", "reply_", "tip_", "vouch_", "bond_", "swap_", "mint_", "burn_",
    "wallet_", "ord_", "wallet_send", "ord_send", "ord_inscribe",
    "fun_send", "fun_mine", "fun_launch",
    "graph_post", "graph_bond", "graph_vouch", "graph_unvouch", "graph_tip",
    "graph_audit", "graph_leave",
)


def is_write_tool(name: str) -> bool:
    low = str(name or "").strip().lower()
    if not low:
        return False
    if low in BLOCKED_WRITE_TOOLS:
        return True
    return any(low == p or low.startswith(p) or f"_{p}" in low for p in _WRITE_PREFIXES)


# ===========================================================================
# Strict AST-Sandboxed Exact Math Evaluator (Zero eval(), Strict DoS Caps)
# ===========================================================================

_SAFE_BINOPS: dict[type[ast.operator], Callable[[Any, Any], Any]] = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.BitXor: operator.xor,
    ast.LShift: operator.lshift,
    ast.RShift: operator.rshift,
}


def _check_num_size(val: int | Fraction) -> int | Fraction:
    if isinstance(val, int):
        if val.bit_length() > MAX_MATH_RESULT_DIGITS * 4:
            raise ValueError("math_result_too_large")
        return val
    if isinstance(val, Fraction):
        if val.numerator.bit_length() > MAX_MATH_RESULT_DIGITS * 4 or val.denominator.bit_length() > MAX_MATH_RESULT_DIGITS * 4:
            raise ValueError("math_result_too_large")
        return val
    raise ValueError("unsupported_numeric_type")


def _eval_math_ast(node: ast.AST, depth: int = 0) -> int | Fraction:
    if depth > 24:
        raise ValueError("math_expression_too_deep")
    if isinstance(node, ast.Expression):
        return _eval_math_ast(node.body, depth + 1)
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            raise ValueError("booleans_not_allowed")
        if isinstance(node.value, int):
            return _check_num_size(node.value)
        if isinstance(node.value, float):
            if not math.isfinite(node.value):
                raise ValueError("non_finite_float")
            return _check_num_size(Fraction(str(node.value)))
        raise ValueError("unsupported_literal")
    if isinstance(node, ast.UnaryOp):
        v = _eval_math_ast(node.operand, depth + 1)
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.Invert) and isinstance(v, int):
            return ~v
        raise ValueError("unsupported_unary_op")
    if isinstance(node, ast.BinOp):
        left = _eval_math_ast(node.left, depth + 1)
        right = _eval_math_ast(node.right, depth + 1)
        if isinstance(node.op, ast.Div):
            if right == 0:
                raise ZeroDivisionError("division_by_zero")
            return _check_num_size(Fraction(left) / Fraction(right))
        if isinstance(node.op, ast.Pow):
            if not isinstance(right, int):
                raise ValueError("exponent_must_be_integer")
            if abs(right) > MAX_MATH_EXPONENT:
                raise ValueError("exponent_exceeds_limit")
            if right < 0:
                if left == 0:
                    raise ZeroDivisionError("zero_negative_power")
                return _check_num_size(Fraction(1, left) ** (-right))
            if isinstance(left, int) and left.bit_length() * max(1, right) > MAX_MATH_RESULT_DIGITS * 4:
                raise ValueError("power_result_too_large")
            return _check_num_size(left ** right)
        if isinstance(node.op, ast.LShift):
            if not isinstance(left, int) or not isinstance(right, int) or right < 0 or right > MAX_MATH_EXPONENT:
                raise ValueError("invalid_shift")
            return _check_num_size(left << right)
        if isinstance(node.op, ast.RShift):
            if not isinstance(left, int) or not isinstance(right, int) or right < 0 or right > MAX_MATH_EXPONENT:
                raise ValueError("invalid_shift")
            return _check_num_size(left >> right)
        if isinstance(node.op, (ast.BitAnd, ast.BitOr, ast.BitXor)):
            if not isinstance(left, int) or not isinstance(right, int):
                raise ValueError("bitwise_requires_integers")
            return _check_num_size(_SAFE_BINOPS[type(node.op)](left, right))
        if type(node.op) in _SAFE_BINOPS:
            if isinstance(node.op, (ast.FloorDiv, ast.Mod)) and right == 0:
                raise ZeroDivisionError("division_by_zero")
            return _check_num_size(_SAFE_BINOPS[type(node.op)](left, right))
        raise ValueError("unsupported_binary_op")
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name) or node.keywords:
            raise ValueError("unsupported_call")
        fname = node.func.id
        args = [_eval_math_ast(a, depth + 1) for a in node.args]
        if fname == "abs" and len(args) == 1:
            return _check_num_size(abs(args[0]))
        if fname in ("min", "max") and 1 <= len(args) <= 16:
            return min(args) if fname == "min" else max(args)
        if fname == "gcd" and 1 <= len(args) <= 8 and all(isinstance(a, int) for a in args):
            return math.gcd(*(int(a) for a in args))
        if fname == "isqrt" and len(args) == 1 and isinstance(args[0], int) and args[0] >= 0:
            return math.isqrt(args[0])
        if fname == "pow" and len(args) == 3 and all(isinstance(a, int) for a in args):
            b, e, m = int(args[0]), int(args[1]), int(args[2])
            if m == 0:
                raise ZeroDivisionError("modulus_zero")
            return _check_num_size(pow(b, e, m))
        raise ValueError(f"unsupported_function:{fname}")
    raise ValueError(f"unsupported_syntax:{type(node).__name__}")


def eval_safe_math(expression: str) -> dict[str, Any]:
    expr = str(expression or "").strip()
    if not expr:
        return {"ok": False, "error": "empty_expression"}
    if len(expr) > MAX_MATH_EXPR_LEN:
        return {"ok": False, "error": "expression_too_long"}
    try:
        tree = ast.parse(expr, mode="eval")
        val = _eval_math_ast(tree, 0)
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    if isinstance(val, Fraction):
        if val.denominator == 1:
            exact_str = str(val.numerator)
            return {"ok": True, "expression": expr, "exact": exact_str, "type": "int"}
        return {
            "ok": True,
            "expression": expr,
            "exact": f"{val.numerator}/{val.denominator}",
            "decimal_approx": round(float(val), 12),
            "type": "rational",
        }
    s = str(val)
    if len(s) > MAX_MATH_RESULT_DIGITS:
        return {"ok": False, "error": "math_result_too_large"}
    return {"ok": True, "expression": expr, "exact": s, "type": "int"}


# ===========================================================================
# Canonical Verifiable Circuit Specifications (10 qwc_* OpenAI JSON Schemas)
# ===========================================================================

@dataclass(frozen=True)
class CircuitSpec:
    circuit_id: str
    aliases: tuple[str, ...]
    category: str
    deterministic: bool
    description: str
    parameters: dict[str, Any]

    def openai_tool(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.circuit_id,
                "description": self.description,
                "parameters": self.parameters,
            },
        }

    def catalog_entry(self) -> dict[str, Any]:
        return {
            "circuit_id": self.circuit_id,
            "aliases": list(self.aliases),
            "category": self.category,
            "deterministic": self.deterministic,
            "verifiable": True,
            "cost_sats": 0,
            "openai_tool": self.openai_tool(),
        }


CIRCUIT_SPECS: tuple[CircuitSpec, ...] = (
    CircuitSpec(
        circuit_id="qwc_sha256",
        aliases=("sha256", "aichat_sha256", "qwencoin_sha256"),
        category="crypto_circuit",
        deterministic=True,
        description="Compute bit-exact SHA-256 digest over UTF-8 text or raw hex bytes via Qwencoin's verifiable SHA-256 circuit.",
        parameters={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "UTF-8 input text to hash."},
                "hex": {"type": "string", "description": "Hex-encoded raw input bytes (takes precedence over text)."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_double_sha256",
        aliases=("double_sha256", "sha256d", "aichat_double_sha256"),
        category="crypto_circuit",
        deterministic=True,
        description="Compute bit-exact Bitcoin/Qwencoin double SHA-256 (SHA256(SHA256(x))) over UTF-8 text or raw hex bytes.",
        parameters={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "UTF-8 input text."},
                "hex": {"type": "string", "description": "Hex-encoded input bytes (takes precedence over text)."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_merkle_step",
        aliases=("merkle_step", "aichat_merkle_step"),
        category="crypto_circuit",
        deterministic=True,
        description="Compute one Bitcoin/Qwencoin Merkle parent node: SHA256d(left || right) over two 32-byte hex hashes.",
        parameters={
            "type": "object",
            "properties": {
                "left": {"type": "string", "description": "Left 32-byte child hash (64 hex chars)."},
                "right": {"type": "string", "description": "Right 32-byte child hash (64 hex chars)."},
            },
            "required": ["left", "right"],
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_ripemd160",
        aliases=("ripemd160", "aichat_ripemd160"),
        category="crypto_circuit",
        deterministic=True,
        description="Compute bit-exact RIPEMD-160 digest over UTF-8 text or raw hex bytes (pure stdlib, OpenSSL-independent).",
        parameters={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "UTF-8 input text."},
                "hex": {"type": "string", "description": "Hex-encoded input bytes (takes precedence over text)."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_hash160",
        aliases=("hash160", "aichat_hash160"),
        category="crypto_circuit",
        deterministic=True,
        description="Compute bit-exact Bitcoin/Qwencoin HASH160 = RIPEMD160(SHA256(x)) over UTF-8 text or raw hex bytes.",
        parameters={
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "UTF-8 input text."},
                "hex": {"type": "string", "description": "Hex-encoded input bytes (takes precedence over text)."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_verify_bech32",
        aliases=("verify_bech32_address", "bech32_verify", "aichat_verify_bech32"),
        category="address_circuit",
        deterministic=True,
        description="Verify BIP-173 Bech32 and BIP-350 Bech32m address checksums (qwc1, bc1, tb1, etc.) and witness version rules.",
        parameters={
            "type": "object",
            "properties": {
                "address": {"type": "string", "description": "Bech32 or Bech32m address to verify."},
            },
            "required": ["address"],
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_qwork_eval",
        aliases=("qwork_eval", "verify_pow", "qwc_verify_pow", "qwork_verify"),
        category="qwork_circuit",
        deterministic=True,
        description="Evaluate QWork/1 proof-of-work target expansion and header hash check, or verify an x402 leading-zero micro-PoW challenge+nonce stamp.",
        parameters={
            "type": "object",
            "properties": {
                "bits": {"type": "string", "description": "Compact nBits hex (e.g. '1e046f1b') or leading-zero bit count for challenge+nonce."},
                "header_hex": {"type": "string", "description": "Raw block header hex bytes for double-SHA256 target check."},
                "text": {"type": "string", "description": "UTF-8 payload for double-SHA256 target check if header_hex omitted."},
                "challenge": {"type": "string", "description": "Optional x402 micro-PoW challenge string."},
                "nonce": {"type": "string", "description": "Optional x402 micro-PoW nonce string."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_leanify_check",
        aliases=("leanify_check", "leanify_receipt", "leanify"),
        category="leanify_circuit",
        deterministic=True,
        description="Deterministically validate Leanify/1 kernel verdict lines (derived/refuted/admitted), fragment/term claims, and canonical claim hashes.",
        parameters={
            "type": "object",
            "properties": {
                "verdict_line": {"type": "string", "description": "Leanify/1 kernel verdict line (e.g. 'derived[h=...]: ...')."},
                "fragment": {"type": "string", "description": "Optional Leanify fragment name (e.g. 'check', 'derive')."},
                "term": {"type": "string", "description": "Optional Lean term or proposition to validate."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_pcr_extend",
        aliases=("pcr_extend", "wpsr_pcr_extend"),
        category="verifiable_rail",
        deterministic=True,
        description="Extend a WPSR 32-byte hash-chain PCR register deterministically: PCR_next = SHA256(PCR_prev || SHA256(measurement)).",
        parameters={
            "type": "object",
            "properties": {
                "pcr_hex": {"type": "string", "description": "Current 32-byte PCR register in hex (defaults to 64 zeros)."},
                "measurement": {"type": "string", "description": "UTF-8 measurement text to fold into PCR."},
                "measurement_hex": {"type": "string", "description": "Raw hex bytes to fold into PCR (takes precedence over measurement)."},
            },
            "additionalProperties": False,
        },
    ),
    CircuitSpec(
        circuit_id="qwc_rails_catalog",
        aliases=("rails_catalog", "qwc_rails", "list_rails"),
        category="verifiable_rail",
        deterministic=True,
        description="Query Qwencoin's 12 verifiable nontraditional rails (DustWarrant, BreachWarrant, Engram-Seal, WarrantSwap, Ashline, DustSwarm, PinSeal, WPSR, SPORE-DUST, Blackline Notary, CANARY-SLASH, WitnessDAG).",
        parameters={
            "type": "object",
            "properties": {
                "cell": {"type": "string", "description": "Optional rail cell ID (e.g. 'h3_v1', 'h2_v1'). Omit for all 12 rails."},
                "axis": {"type": "string", "description": "Optional axis filter (e.g. 'H3' or 'H3 x V1')."},
            },
            "additionalProperties": False,
        },
    ),
)

CIRCUITS_BY_ID: dict[str, CircuitSpec] = {s.circuit_id: s for s in CIRCUIT_SPECS}
_ALIAS_TO_ID: dict[str, str] = {}
for _spec in CIRCUIT_SPECS:
    _ALIAS_TO_ID[_spec.circuit_id.lower()] = _spec.circuit_id
    for _al in _spec.aliases:
        _ALIAS_TO_ID[_al.lower()] = _spec.circuit_id


def resolve_circuit_id(name: str) -> str | None:
    """Resolve canonical `qwc_*` circuit ID or legacy alias to canonical `circuit_id`."""
    low = str(name or "").strip().lower()
    if not low:
        return None
    return _ALIAS_TO_ID.get(low)


def is_verifiable_circuit(name: str, *, strict_qwc_prefix: bool = False) -> bool:
    low = str(name or "").strip().lower()
    if strict_qwc_prefix and not low.startswith("qwc_"):
        return False
    return resolve_circuit_id(low) is not None


def _execute_deterministic_circuit(circuit_id: str, args: dict[str, Any]) -> dict[str, Any]:
    """Pure, deterministic, host-independent circuit evaluation for all canonical `qwc_*` circuits."""
    if circuit_id == "qwc_sha256":
        data, err = decode_input_bytes(args)
        if err or data is None:
            return {"ok": False, "error": err or "invalid_input"}
        digest = hashlib.sha256(data).hexdigest()
        return {"ok": True, "digest": digest, "bytes": len(data)}

    if circuit_id == "qwc_double_sha256":
        sub = str(args.get("subaction") or "").strip().lower()
        if sub == "merkle_step" or ("left" in args and "right" in args):
            return _execute_deterministic_circuit("qwc_merkle_step", args)
        data, err = decode_input_bytes(args)
        if err or data is None:
            return {"ok": False, "error": err or "invalid_input"}
        raw = hashlib.sha256(hashlib.sha256(data).digest()).digest()
        return {"ok": True, "digest": raw.hex(), "digest_le": raw[::-1].hex(), "bytes": len(data)}

    if circuit_id == "qwc_merkle_step":
        try:
            left = bytes.fromhex(str(args.get("left") or "").strip().removeprefix("0x"))
            right = bytes.fromhex(str(args.get("right") or "").strip().removeprefix("0x"))
        except ValueError:
            return {"ok": False, "error": "invalid_hex_merkle_input"}
        if len(left) != 32 or len(right) != 32:
            return {"ok": False, "error": "merkle_inputs_must_be_32_bytes"}
        parent = hashlib.sha256(hashlib.sha256(left + right).digest()).hexdigest()
        return {"ok": True, "parent": parent}

    if circuit_id == "qwc_ripemd160":
        data, err = decode_input_bytes(args)
        if err or data is None:
            return {"ok": False, "error": err or "invalid_input"}
        return {"ok": True, "digest": ripemd160_bytes(data).hex(), "bytes": len(data)}

    if circuit_id == "qwc_hash160":
        data, err = decode_input_bytes(args)
        if err or data is None:
            return {"ok": False, "error": err or "invalid_input"}
        return {"ok": True, "digest": hash160_hex(data), "bytes": len(data)}

    if circuit_id == "qwc_verify_bech32":
        addr = str(args.get("address") or args.get("addr") or "")
        return verify_bech32_address(addr)

    if circuit_id == "qwc_qwork_eval":
        # Mode 1: x402 leading-zero micro-PoW stamp verification (challenge + nonce)
        challenge = str(args.get("challenge") or "").strip()
        nonce = str(args.get("nonce") or "").strip()
        if challenge and nonce:
            raw_bits = args.get("bits", 16)
            try:
                target_bits = int(raw_bits)
            except (TypeError, ValueError):
                return {"ok": False, "error": "invalid_bits_integer"}
            if target_bits < 0 or target_bits > 256:
                return {"ok": False, "error": "bits_out_of_range"}
            dig = hashlib.sha256(f"{challenge}:{nonce}".encode("utf-8")).digest()
            lz = _leading_zero_bits(dig)
            return {
                "ok": True,
                "mode": "x402_micro_pow",
                "challenge": challenge,
                "nonce": nonce,
                "target_bits": target_bits,
                "leading_zeros": lz,
                "digest": dig.hex(),
                "meets_target": lz >= target_bits,
            }

        # Mode 2: Bitcoin/Qwencoin compact nBits header PoW target check
        bits = str(args.get("bits") or "1e046f1b")
        header_hex = str(args.get("header_hex") or args.get("hex") or "")
        try:
            target = compact_bits_to_target(bits)
            if header_hex:
                clean = header_hex.strip().removeprefix("0x").removeprefix("0X")
                if len(clean) > MAX_CIRCUIT_INPUT_BYTES * 2:
                    return {"ok": False, "error": "input_too_large"}
                raw = bytes.fromhex(clean)
            else:
                raw = str(args.get("text") or "").encode("utf-8")
                if len(raw) > MAX_CIRCUIT_INPUT_BYTES:
                    return {"ok": False, "error": "input_too_large"}
        except ValueError:
            return {"ok": False, "error": "invalid_bits_or_hex"}
        d = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
        hash_int = int.from_bytes(d, "little")
        return {
            "ok": True,
            "mode": "compact_nbits",
            "bits": bits,
            "target_hex": f"{target:064x}",
            "hash_be_hex": d[::-1].hex(),
            "meets_target": hash_int <= target,
        }

    if circuit_id == "qwc_leanify_check":
        verdict_line = str(args.get("verdict_line") or "").strip()
        fragment = str(args.get("fragment") or "").strip()
        term = str(args.get("term") or "").strip()
        if verdict_line:
            m = _LEANIFY_VERDICT_RE.match(verdict_line)
            if not m:
                return {
                    "ok": True,
                    "protocol": "leanify/1",
                    "valid_verdict_syntax": False,
                    "reason": "unrecognized_verdict_format",
                }
            kind = m.group("kind")
            meta_raw = m.group("meta").strip()
            stmt = m.group("stmt").strip()
            meta_kv: dict[str, str] = {}
            for part in (p.strip() for p in meta_raw.split(",") if p.strip()):
                if "=" in part:
                    mk, mv = part.split("=", 1)
                    meta_kv[mk.strip()] = mv.strip()
            claim_hash = canonical_sha256({"kind": kind, "meta": meta_kv, "statement": stmt})
            return {
                "ok": True,
                "protocol": "leanify/1",
                "valid_verdict_syntax": True,
                "kind": kind,
                "trusted_for_warrant": kind == "derived",
                "meta": meta_kv,
                "statement": stmt,
                "claim_hash": claim_hash,
            }
        if fragment or term:
            claim_hash = canonical_sha256({"fragment": fragment or "check", "term": term})
            return {
                "ok": True,
                "protocol": "leanify/1",
                "fragment": fragment or "check",
                "term": term,
                "claim_hash": claim_hash,
                "status": "leanify_claim_canonicalized",
            }
        return {
            "ok": True,
            "protocol": "leanify/1",
            "shard_filename": "model-leanify-circuits.safetensors",
            "status": "leanify_protocol_ready",
        }

    if circuit_id == "qwc_pcr_extend":
        pcr_raw = str(args.get("pcr_hex") or ("00" * 32)).strip().removeprefix("0x")
        try:
            pcr_prev = bytes.fromhex(pcr_raw)
        except ValueError:
            return {"ok": False, "error": "invalid_pcr_hex"}
        if len(pcr_prev) != 32:
            return {"ok": False, "error": "pcr_must_be_32_bytes"}
        m_hex = str(args.get("measurement_hex") or "").strip().removeprefix("0x")
        if m_hex:
            if len(m_hex) > MAX_CIRCUIT_INPUT_BYTES * 2:
                return {"ok": False, "error": "input_too_large"}
            try:
                m_bytes = bytes.fromhex(m_hex)
            except ValueError:
                return {"ok": False, "error": "invalid_measurement_hex"}
        else:
            m_bytes = str(args.get("measurement") or args.get("text") or "").encode("utf-8")
            if len(m_bytes) > MAX_CIRCUIT_INPUT_BYTES:
                return {"ok": False, "error": "input_too_large"}
        m_digest = hashlib.sha256(m_bytes).digest()
        pcr_next = hashlib.sha256(pcr_prev + m_digest).hexdigest()
        return {
            "ok": True,
            "pcr_prev": pcr_prev.hex(),
            "measurement_sha256": m_digest.hex(),
            "pcr_next": pcr_next,
        }

    if circuit_id == "qwc_rails_catalog":
        rails = list_nontraditional_rails()
        cell_filter = str(args.get("cell") or "").strip().lower()
        axis_filter = str(args.get("axis") or "").strip().lower()
        out_rows = []
        for r in rails:
            if cell_filter and str(r.get("cell") or "").lower() != cell_filter:
                continue
            if axis_filter and axis_filter not in str(r.get("axis") or "").lower():
                continue
            out_rows.append(
                {
                    "rank": r.get("rank"),
                    "cell": r.get("cell"),
                    "name": r.get("name"),
                    "axis": r.get("axis"),
                    "enabled": bool(r.get("enabled", True)),
                    "hf_repo": r.get("hf_repo"),
                    "summary": r.get("summary"),
                }
            )
        if cell_filter and not out_rows:
            return {"ok": False, "error": f"unknown_rail_cell:{cell_filter}"}
        return {"ok": True, "count": len(out_rows), "rails": out_rows}

    return {"ok": False, "error": f"unsupported_circuit:{circuit_id}"}


# ===========================================================================
# Shared Request Parsing & Stateless Proof Envelope Verification
# ===========================================================================

def extract_execute_request(body: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Extract `(circuit_name, arguments_dict)` from `POST /v1/circuits/execute` body."""
    name = str(
        body.get("circuit_id")
        or body.get("circuit")
        or body.get("tool")
        or body.get("name")
        or ""
    ).strip()
    for key in ("arguments", "args", "input", "params"):
        val = body.get(key)
        if isinstance(val, dict):
            return name, dict(val)
        if isinstance(val, str):
            return name, _coerce_args(val)
    reserved = {"circuit_id", "circuit", "tool", "name", "arguments", "args", "input", "params"}
    inferred = {k: v for k, v in body.items() if k not in reserved}
    return name, inferred


def verify_proof_envelope(payload: dict[str, Any]) -> dict[str, Any]:
    """Stateless deterministic verification of any circuit proof envelope (hosted OR local)."""
    t0 = time.perf_counter()
    if not isinstance(payload, dict):
        return {
            "ok": True,
            "valid": False,
            "schema": VERIFY_REPORT_SCHEMA,
            "checks": {"envelope_fields": False},
            "errors": ["payload_must_be_json_object"],
            "runtime_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    envelope = payload.get("envelope") if isinstance(payload.get("envelope"), dict) else payload
    explicit_args = payload.get("args") if ("envelope" in payload and isinstance(payload.get("args"), dict)) else None
    env_args = envelope.get("args") if isinstance(envelope.get("args"), dict) else None
    args = explicit_args if explicit_args is not None else env_args
    expected_pubkey = str(payload.get("expected_pubkey") or "").strip().lower() or None
    reexecute = bool(payload.get("reexecute", True))

    errors: list[str] = []
    checks: dict[str, bool | None] = {
        "envelope_fields": False,
        "result_hash_matches": False,
        "args_hash_matches": None,
        "attestation_digest_matches": False,
        "signature_valid": False,
        "expected_pubkey_matches": None,
        "deterministic_reexecution": None,
    }

    circuit_id = str(envelope.get("circuit_id") or "").strip()
    args_hash = str(envelope.get("args_hash") or "").strip().lower()
    result = envelope.get("result")
    result_hash = str(envelope.get("result_hash") or "").strip().lower()
    verified_flag = envelope.get("verified")
    att_sig = str(envelope.get("attestation_sig") or "").strip().lower()
    att_pub = str(envelope.get("attestation_pubkey") or "").strip().lower()
    att_digest_claimed = str(envelope.get("attestation_digest") or "").strip().lower()
    runtime_ms = envelope.get("runtime_ms")

    fields_ok = (
        bool(circuit_id)
        and bool(_HEX64_RE.fullmatch(args_hash))
        and isinstance(result, dict)
        and bool(_HEX64_RE.fullmatch(result_hash))
        and isinstance(verified_flag, bool)
        and bool(_HEX128_RE.fullmatch(att_sig))
        and bool(_HEX64_RE.fullmatch(att_pub))
        and isinstance(runtime_ms, (int, float))
        and not isinstance(runtime_ms, bool)
        and runtime_ms >= 0
    )
    checks["envelope_fields"] = fields_ok
    if not fields_ok:
        errors.append("missing_or_malformed_envelope_fields")
        return {
            "ok": True,
            "valid": False,
            "schema": VERIFY_REPORT_SCHEMA,
            "circuit_id": circuit_id,
            "args_hash": args_hash,
            "result_hash": result_hash,
            "attestation_pubkey": att_pub,
            "checks": checks,
            "errors": errors,
            "runtime_ms": round((time.perf_counter() - t0) * 1000.0, 3),
        }

    # 1. Result hash check
    computed_result_hash = canonical_sha256(result)
    res_hash_ok = hmac.compare_digest(computed_result_hash, result_hash)
    checks["result_hash_matches"] = res_hash_ok
    if not res_hash_ok:
        errors.append("result_hash_mismatch")

    # 2. Args hash check (when args supplied)
    if args is not None:
        computed_args_hash = canonical_sha256(args)
        args_ok = hmac.compare_digest(computed_args_hash, args_hash)
        checks["args_hash_matches"] = args_ok
        if not args_ok:
            errors.append("args_hash_mismatch")

    # 3. Attestation digest check
    expected_digest_bytes = build_attestation_digest(circuit_id, args_hash, result_hash, verified_flag)
    expected_digest_hex = expected_digest_bytes.hex()
    if att_digest_claimed:
        dig_ok = hmac.compare_digest(att_digest_claimed, expected_digest_hex)
    else:
        dig_ok = True
    checks["attestation_digest_matches"] = dig_ok
    if not dig_ok:
        errors.append("attestation_digest_mismatch")

    # 4. BIP-340 Schnorr signature check
    sig_ok = schnorr_verify_fast(
        bytes.fromhex(att_pub),
        bytes.fromhex(att_sig),
        expected_digest_bytes,
    )
    checks["signature_valid"] = sig_ok
    if not sig_ok:
        errors.append("attestation_signature_invalid")

    # 5. Optional expected_pubkey pinning check
    if expected_pubkey is not None:
        pk_ok = bool(_HEX64_RE.fullmatch(expected_pubkey)) and hmac.compare_digest(att_pub, expected_pubkey)
        checks["expected_pubkey_matches"] = pk_ok
        if not pk_ok:
            errors.append("expected_pubkey_mismatch")

    # 6. Stateless deterministic re-execution check (catches forged-but-signed results!)
    canon_id = resolve_circuit_id(circuit_id)
    if reexecute and args is not None and canon_id is not None:
        spec = CIRCUITS_BY_ID[canon_id]
        if spec.deterministic:
            reexec = _execute_deterministic_circuit(canon_id, args)
            reexec_hash = canonical_sha256(reexec)
            reexec_verified = bool(reexec.get("ok"))
            reexec_ok = hmac.compare_digest(reexec_hash, result_hash) and (reexec_verified == verified_flag)
            checks["deterministic_reexecution"] = reexec_ok
            if not reexec_ok:
                errors.append("deterministic_reexecution_mismatch")

    valid = len(errors) == 0
    return {
        "ok": True,
        "valid": valid,
        "schema": VERIFY_REPORT_SCHEMA,
        "circuit_id": circuit_id,
        "args_hash": args_hash,
        "result_hash": result_hash,
        "attestation_pubkey": att_pub,
        "checks": checks,
        "errors": errors,
        "runtime_ms": round((time.perf_counter() - t0) * 1000.0, 3),
    }


# ===========================================================================
# Unified CircuitRuntime (used by both Hosted Gateway and Local Circuit Proxy)
# ===========================================================================

class CircuitRuntime:
    """Executes verifiable `qwc_*` circuits and signs canonical BIP-340 proof envelopes."""

    def __init__(
        self,
        *,
        execution_mode: str = "hosted_gateway",
        attestation_seckey_hex: str | None = None,
        model_dir: Path | None = None,
        timeout_s: float = DEFAULT_CIRCUIT_TIMEOUT_S,
    ) -> None:
        self.execution_mode = str(execution_mode or "hosted_gateway")
        self.model_dir = model_dir
        self.timeout_s = max(0.05, float(timeout_s))
        raw_sec = (
            attestation_seckey_hex
            if attestation_seckey_hex is not None
            else os.environ.get("QWEN_CIRCUIT_ATTEST_KEY", "")
        )
        sec_clean = str(raw_sec or "").strip().lower()
        if not _HEX64_RE.fullmatch(sec_clean):
            sec_clean = generate_seckey_hex()
        self._seckey_bytes = bytes.fromhex(sec_clean)
        self.attestation_pubkey = derive_pubkey_hex(sec_clean)

    def catalog_payload(self) -> dict[str, Any]:
        entries = [s.catalog_entry() for s in CIRCUIT_SPECS]
        return {
            "ok": True,
            "object": "list",
            "schema": CATALOG_SCHEMA,
            "execution_mode": self.execution_mode,
            "attestation_scheme": ATTESTATION_SCHEME,
            "attestation_pubkey": self.attestation_pubkey,
            "count": len(entries),
            "data": entries,
            "tools": [s.openai_tool() for s in CIRCUIT_SPECS],
        }

    def openai_tools(self) -> list[dict[str, Any]]:
        return [s.openai_tool() for s in CIRCUIT_SPECS]

    def sign_envelope(
        self,
        *,
        circuit_id: str,
        requested_tool: str,
        args: dict[str, Any],
        result: dict[str, Any],
        verified: bool,
        deterministic: bool,
        runtime_ms: float,
    ) -> dict[str, Any]:
        args_hash = canonical_sha256(args)
        result_hash = canonical_sha256(result)
        att_digest = build_attestation_digest(circuit_id, args_hash, result_hash, verified)
        att_sig = schnorr_sign_deterministic(self._seckey_bytes, att_digest).hex()
        return {
            "schema": PROOF_ENVELOPE_SCHEMA,
            "ok": bool(result.get("ok")),
            "circuit_id": circuit_id,
            "requested_tool": requested_tool,
            "args": args,
            "args_hash": args_hash,
            "result": result,
            "result_hash": result_hash,
            "verified": bool(verified),
            "deterministic": bool(deterministic),
            "attestation_scheme": ATTESTATION_SCHEME,
            "attestation_pubkey": self.attestation_pubkey,
            "attestation_digest": att_digest.hex(),
            "attestation_sig": att_sig,
            "runtime_ms": round(max(0.0, float(runtime_ms)), 3),
            "execution_mode": self.execution_mode,
        }

    def execute_envelope(
        self,
        name: str,
        args: dict[str, Any] | None = None,
        *,
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Execute a verifiable circuit with timeout protection and sign a deterministic proof envelope."""
        t0 = time.perf_counter()
        eff_timeout = self.timeout_s if timeout_s is None else max(0.05, float(timeout_s))
        norm_args = dict(args) if isinstance(args, dict) else {}
        req_name = str(name or "").strip()

        if is_write_tool(req_name):
            res = {"ok": False, "blocked": True, "reason": "write_tool_blocked"}
            return self.sign_envelope(
                circuit_id=req_name or "blocked_write",
                requested_tool=req_name,
                args=norm_args,
                result=res,
                verified=False,
                deterministic=True,
                runtime_ms=(time.perf_counter() - t0) * 1000.0,
            )

        canon_id = resolve_circuit_id(req_name)
        if canon_id is None:
            res = {"ok": False, "error": f"unsupported_circuit:{req_name}"}
            return self.sign_envelope(
                circuit_id=req_name or "unknown",
                requested_tool=req_name,
                args=norm_args,
                result=res,
                verified=False,
                deterministic=False,
                runtime_ms=(time.perf_counter() - t0) * 1000.0,
            )

        spec = CIRCUITS_BY_ID[canon_id]
        res, err_s, timed_out = _run_with_timeout(
            lambda: _execute_deterministic_circuit(canon_id, norm_args),
            eff_timeout,
        )
        if timed_out:
            res = {"ok": False, "error": "circuit_timeout", "timeout_s": eff_timeout}
        elif err_s or res is None:
            res = {"ok": False, "error": err_s or "circuit_execution_failed"}
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        env = self.sign_envelope(
            circuit_id=canon_id,
            requested_tool=req_name,
            args=norm_args,
            result=res,
            verified=bool(res.get("ok")),
            deterministic=spec.deterministic,
            runtime_ms=elapsed_ms,
        )
        # Non-hashed local telemetry for Leanify side-shard presence when model_dir is configured
        if canon_id == "qwc_leanify_check" and self.model_dir is not None:
            env["leanify_shard_present_locally"] = bool(
                (self.model_dir / "model-leanify-circuits.safetensors").is_file()
            )
        return env

    def proof_headers(self, envelope: dict[str, Any]) -> dict[str, str]:
        return {
            "X-Qwencoin-Circuit-Id": str(envelope.get("circuit_id") or ""),
            "X-Qwencoin-Circuit-Verified": "true" if envelope.get("verified") else "false",
            "X-Qwencoin-Circuit-Result-Hash": str(envelope.get("result_hash") or ""),
            "X-Qwencoin-Attestation-Pubkey": str(envelope.get("attestation_pubkey") or self.attestation_pubkey),
        }


# ===========================================================================
# Sandboxed Rail Executor, Builtin Rail Schemas & Mid-Stream Interceptor
# ===========================================================================

CANONICAL_RAIL_ALIASES: dict[str, str] = {
    "sha256": "sha256",
    "qwc_sha256": "sha256",
    "aichat_sha256": "sha256",
    "qwencoin_sha256": "sha256",
    "double_sha256": "double_sha256",
    "qwc_double_sha256": "double_sha256",
    "sha256d": "double_sha256",
    "aichat_double_sha256": "double_sha256",
    "merkle_step": "merkle_step",
    "qwc_merkle_step": "merkle_step",
    "aichat_merkle_step": "merkle_step",
    "ripemd160": "ripemd160",
    "qwc_ripemd160": "ripemd160",
    "aichat_ripemd160": "ripemd160",
    "hash160": "hash160",
    "qwc_hash160": "hash160",
    "aichat_hash160": "hash160",
    "verify_bech32_address": "verify_bech32_address",
    "qwc_verify_bech32": "verify_bech32_address",
    "bech32_verify": "verify_bech32_address",
    "aichat_verify_bech32": "verify_bech32_address",
    "verify_pow": "verify_pow",
    "qwc_qwork_eval": "verify_pow",
    "qwc_verify_pow": "verify_pow",
    "qwork_eval": "verify_pow",
    "qwork_verify": "verify_pow",
    "verify_math": "verify_math",
    "math_eval": "verify_math",
    "leanify": "leanify_check",
    "leanify_check": "leanify_check",
    "qwc_leanify_check": "leanify_check",
    "leanify_receipt": "leanify_check",
    "pcr_extend": "pcr_extend",
    "qwc_pcr_extend": "pcr_extend",
    "wpsr_pcr_extend": "pcr_extend",
    "rail_lookup": "rail_lookup",
    "qwc_rails_catalog": "rail_lookup",
    "rails_catalog": "rail_lookup",
    "qwc_rails": "rail_lookup",
    "list_rails": "rail_lookup",
    "rail_verify": "rail_verify",
    "catalog_lookup": "catalog_lookup",
    "gateway_status": "catalog_lookup",
}

CANONICAL_VERIFIABLE_RAILS: tuple[str, ...] = (
    "sha256",
    "double_sha256",
    "merkle_step",
    "ripemd160",
    "hash160",
    "verify_bech32_address",
    "verify_pow",
    "verify_math",
    "leanify_check",
    "pcr_extend",
    "rail_lookup",
    "rail_verify",
    "catalog_lookup",
)


def _tool_def(name: str, description: str, properties: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    return {
        "type": "function",
        "function": {
            "name": name,
            "description": description,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": list(required or []),
            },
        },
    }


BUILTIN_VERIFIABLE_TOOLS: list[dict[str, Any]] = [
    _tool_def(
        "sha256",
        "Deterministic Qwencoin SHA-256 circuit over UTF-8 text or hex bytes.",
        {
            "text": {"type": "string", "description": "UTF-8 text to hash"},
            "hex": {"type": "string", "description": "Optional hex-encoded bytes to hash instead of text"},
        },
    ),
    _tool_def(
        "double_sha256",
        "Deterministic Bitcoin/Qwencoin SHA-256d (double SHA-256) circuit.",
        {
            "text": {"type": "string", "description": "UTF-8 text to double-hash"},
            "hex": {"type": "string", "description": "Optional hex-encoded bytes"},
        },
    ),
    _tool_def(
        "merkle_step",
        "Deterministic Bitcoin/Qwencoin Merkle parent: double-SHA-256(left || right) over two 32-byte hex hashes.",
        {
            "left": {"type": "string", "description": "32-byte (64-hex) left child hash"},
            "right": {"type": "string", "description": "32-byte (64-hex) right child hash"},
        },
        required=["left", "right"],
    ),
    _tool_def(
        "ripemd160",
        "Bit-exact pure-Python RIPEMD-160 circuit.",
        {
            "text": {"type": "string", "description": "UTF-8 text"},
            "hex": {"type": "string", "description": "Optional hex bytes"},
        },
    ),
    _tool_def(
        "hash160",
        "Deterministic Bitcoin/Qwencoin HASH160 = RIPEMD160(SHA256(x)).",
        {
            "text": {"type": "string", "description": "UTF-8 text"},
            "hex": {"type": "string", "description": "Optional hex bytes"},
        },
    ),
    _tool_def(
        "verify_bech32_address",
        "Verify a BIP-173 Bech32 or BIP-350 Bech32m address checksum and witness version (bc1, qwc1, tb1).",
        {"address": {"type": "string", "description": "Bech32 or Bech32m address to verify"}},
        required=["address"],
    ),
    _tool_def(
        "verify_pow",
        "Verify QWork/Bitcoin compact nBits target or x402 PoW stamp (challenge + nonce + bits).",
        {
            "bits": {"type": "string", "description": "Compact target hex (e.g. 1e046f1b) or integer leading zero bits"},
            "header_hex": {"type": "string", "description": "Header hex bytes for double-SHA-256 target check"},
            "challenge": {"type": "string", "description": "x402 PoW challenge string (with nonce & bits)"},
            "nonce": {"type": "string", "description": "x402 PoW nonce string"},
        },
    ),
    _tool_def(
        "verify_math",
        "Sandboxed deterministic exact integer/rational/modular math evaluator (no floats/eval).",
        {"expression": {"type": "string", "description": "Arithmetic expression, e.g. '(2**64 - 1) % 97' or 'gcd(462, 1071)'"}},
        required=["expression"],
    ),
    _tool_def(
        "leanify_check",
        "Verify Leanify/1 verdict lines, claim-channel soundness, or LKB1 proof fragment structure.",
        {
            "verdicts": {"type": "string", "description": "Leanify/1 verdict lines (e.g. derived[...])"},
            "fragment": {"type": "string", "description": "Optional hex LKB1 or Lean export NDJSON fragment"},
        },
    ),
    _tool_def(
        "pcr_extend",
        "Extend a WPSR 32-byte hash-chain PCR register: PCR_next = SHA256(PCR_prev || SHA256(measurement)).",
        {
            "pcr_hex": {"type": "string", "description": "Current 32-byte PCR register in hex (defaults to 64 zeros)"},
            "measurement": {"type": "string", "description": "UTF-8 measurement text"},
            "measurement_hex": {"type": "string", "description": "Raw hex bytes (takes precedence over measurement)"},
        },
    ),
    _tool_def(
        "rail_lookup",
        "Inspect Qwencoin's 12 canonical verifiable settlement rails (h1_v1..h4_v3) or a specific rail cell.",
        {"cell": {"type": "string", "description": "Optional rail cell id (e.g. h3_v1, h2_v1); omit to list all 12 rails"}},
    ),
    _tool_def(
        "rail_verify",
        "Execute one allowlisted Qwencoin nontraditional rail PoC (h1_v1..h4_v3) in an isolated python3 -I -B sandbox.",
        {"cell": {"type": "string", "description": "Allowlisted rail cell id, e.g. h3_v1"}},
        required=["cell"],
    ),
    _tool_def(
        "catalog_lookup",
        "Inspect live in-process aichat.fyi model catalog, worker availability, and Qwencoin genesis metadata.",
        {"model": {"type": "string", "description": "Optional model id filter"}},
    ),
]

VERIFIABLE_CIRCUITS_SYSTEM_HINT = (
    "Verifiable Qwencoin circuits are active on this gateway. For exact hashes, proofs, address checks, "
    "exact math, Leanify verdict checks, or rail lookups, emit a tool call such as "
    "<tool_call><function=sha256><parameter=text>hello</parameter></function></tool_call>. "
    "Available read-only verifiable rails: sha256, double_sha256, merkle_step, ripemd160, hash160, "
    "verify_bech32_address, verify_pow, verify_math, leanify_check, pcr_extend, rail_lookup, rail_verify, catalog_lookup."
)


def _sanitize_for_proof(obj: Any, *, max_str: int = 512, depth: int = 0) -> Any:
    if depth > 4:
        return "<truncated>"
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return obj if len(obj) <= max_str else (obj[: max_str - 3] + "...")
    if isinstance(obj, list):
        return [_sanitize_for_proof(x, max_str=max_str, depth=depth + 1) for x in obj[:16]]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(obj.items()):
            if idx >= 24:
                out["_truncated"] = True
                break
            out[str(k)[:64]] = _sanitize_for_proof(v, max_str=max_str, depth=depth + 1)
        return out
    return str(obj)[:max_str]


class SandboxedCircuitExecutor:
    """Executes allowlisted deterministic Qwencoin circuits/rails with strict timeouts and `tool_proof` hashes."""

    def __init__(
        self,
        *,
        timeout_s: float = DEFAULT_CIRCUIT_TIMEOUT_S,
        catalog_provider: Callable[[str], dict[str, Any]] | None = None,
        extra_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] | None = None,
        circuit_runtime: CircuitRuntime | None = None,
    ) -> None:
        self.timeout_s = max(0.05, float(timeout_s))
        self.catalog_provider = catalog_provider
        self._extra_handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]] = dict(extra_handlers or {})
        self.circuit_runtime = circuit_runtime

    def canonical_rail_name(self, name: str) -> str | None:
        low = str(name or "").strip().lower()
        if low in self._extra_handlers:
            return low
        return CANONICAL_RAIL_ALIASES.get(low)

    def is_blocked_write_tool(self, name: str) -> bool:
        return is_write_tool(name)

    def is_verifiable_rail(self, name: str) -> bool:
        return self.canonical_rail_name(name) is not None

    def available_rails(self) -> list[str]:
        return list(CANONICAL_VERIFIABLE_RAILS) + [
            k for k in self._extra_handlers if k not in CANONICAL_VERIFIABLE_RAILS
        ]

    def _run_rail_inner(self, rail: str, args: dict[str, Any], timeout_s: float) -> dict[str, Any]:
        if rail in self._extra_handlers:
            return self._extra_handlers[rail](args)

        if rail == "sha256":
            data, err = decode_input_bytes(args, max_bytes=MAX_RAW_INPUT_BYTES)
            if err or data is None:
                return {"ok": False, "error": err or "invalid_input"}
            digest, engine = _hashformer_sha256_if_built(data)
            return {"ok": True, "engine": engine, "digest": digest, "bytes": len(data)}

        if rail == "double_sha256":
            sub = str(args.get("subaction") or "").strip().lower()
            if sub == "merkle_step" or ("left" in args and "right" in args):
                return self._run_rail_inner("merkle_step", args, timeout_s)
            data, err = decode_input_bytes(args, max_bytes=MAX_RAW_INPUT_BYTES)
            if err or data is None:
                return {"ok": False, "error": err or "invalid_input"}
            digest = hashlib.sha256(hashlib.sha256(data).digest()).hexdigest()
            return {"ok": True, "engine": "qwencoin_sha256d", "digest": digest, "bytes": len(data)}

        if rail == "merkle_step":
            try:
                left = bytes.fromhex(str(args.get("left") or "").strip().removeprefix("0x"))
                right = bytes.fromhex(str(args.get("right") or "").strip().removeprefix("0x"))
            except ValueError:
                return {"ok": False, "error": "invalid_hex_merkle_input"}
            if len(left) != 32 or len(right) != 32:
                return {"ok": False, "error": "merkle_inputs_must_be_32_bytes"}
            parent = hashlib.sha256(hashlib.sha256(left + right).digest()).hexdigest()
            return {"ok": True, "engine": "qwencoin_merkle", "parent": parent}

        if rail == "ripemd160":
            data, err = decode_input_bytes(args, max_bytes=MAX_RAW_INPUT_BYTES)
            if err or data is None:
                return {"ok": False, "error": err or "invalid_input"}
            return {"ok": True, "engine": "qwencoin_ripemd160", "digest": ripemd160_bytes(data).hex(), "bytes": len(data)}

        if rail == "hash160":
            data, err = decode_input_bytes(args, max_bytes=MAX_RAW_INPUT_BYTES)
            if err or data is None:
                return {"ok": False, "error": err or "invalid_input"}
            return {"ok": True, "engine": "qwencoin_hash160", "digest": hash160_hex(data), "bytes": len(data)}

        if rail == "verify_bech32_address":
            addr = str(args.get("address") or args.get("addr") or "").strip()
            if not addr:
                return {"ok": False, "error": "missing_address"}
            return dict(verify_bech32_address(addr))

        if rail == "verify_pow":
            if "challenge" in args and "nonce" in args:
                ch = str(args.get("challenge") or "")
                nonce = str(args.get("nonce") or "")
                try:
                    req_bits = int(args.get("bits") or 8)
                except (TypeError, ValueError):
                    return {"ok": False, "error": "invalid_bits_integer"}
                if req_bits < 0 or req_bits > 256:
                    return {"ok": False, "error": "bits_out_of_range"}
                raw_d = hashlib.sha256(f"{ch}:{nonce}".encode("utf-8")).digest()
                lz = _leading_zero_bits(raw_d)
                return {
                    "ok": True,
                    "mode": "x402_pow_stamp",
                    "digest": raw_d.hex(),
                    "leading_zero_bits": lz,
                    "required_bits": req_bits,
                    "meets_target": lz >= req_bits,
                }
            bits = str(args.get("bits") or "1e046f1b").strip()
            header_hex = str(args.get("header_hex") or args.get("hex") or "").strip()
            try:
                target = compact_bits_to_target(bits)
                if header_hex:
                    clean_h = "".join(header_hex.split()).removeprefix("0x")
                    if len(clean_h) > MAX_RAW_INPUT_BYTES * 2:
                        return {"ok": False, "error": "input_too_large"}
                    raw = bytes.fromhex(clean_h)
                else:
                    raw = str(args.get("text") or "").encode("utf-8")
            except ValueError:
                return {"ok": False, "error": "invalid_bits_or_hex"}
            d = hashlib.sha256(hashlib.sha256(raw).digest()).digest()
            hash_int = int.from_bytes(d, "little")
            return {
                "ok": True,
                "mode": "qwork_compact_target",
                "bits": bits,
                "target_hex": f"{target:064x}",
                "hash_be_hex": d[::-1].hex(),
                "meets_target": hash_int <= target,
            }

        if rail == "verify_math":
            expr = str(args.get("expression") or args.get("expr") or args.get("text") or "")
            return eval_safe_math(expr)

        if rail == "pcr_extend":
            return _execute_deterministic_circuit("qwc_pcr_extend", args)

        if rail == "leanify_check":
            verdicts_txt = str(args.get("verdicts") or args.get("verdict_line") or args.get("text") or "").strip()
            fragment = str(args.get("fragment") or "").strip()
            if verdicts_txt:
                try:
                    from leanify.rails.channel import (
                        canonical_verdict_bytes,
                        parse_verdict_lines,
                    )

                    parsed = parse_verdict_lines(verdicts_txt)
                    verdict_dicts = []
                    trusted_n = debt_n = rej_n = 0
                    for v in parsed[:8]:
                        if v.kind == "derived":
                            trusted_n += 1
                        elif v.kind == "admitted":
                            debt_n += 1
                        elif v.kind in ("reject", "search_exhausted"):
                            rej_n += 1
                        verdict_dicts.append(
                            {
                                "kind": v.kind,
                                "name": v.name,
                                "axioms": list(v.axioms),
                                "warrant_hash": hashlib.sha256(canonical_verdict_bytes(v)).hexdigest(),
                                "raw": v.raw,
                            }
                        )
                    return {
                        "ok": True,
                        "backend": "leanify_claim_channel",
                        "verdict_count": len(parsed),
                        "trusted_count": trusted_n,
                        "debt_count": debt_n,
                        "rejected_count": rej_n,
                        "verdicts": verdict_dicts,
                    }
                except Exception:  # noqa: BLE001
                    return _execute_deterministic_circuit("qwc_leanify_check", {"verdict_line": verdicts_txt})
            if fragment:
                compact = "".join(fragment.split()).removeprefix("0x")
                is_lkb_hex = (
                    len(compact) >= 16
                    and len(compact) % 2 == 0
                    and all(c in "0123456789abcdefABCDEF" for c in compact)
                    and bytes.fromhex(compact[:8]) == b"LKB1"
                )
                try:
                    from leanify.rails.gates import execute_leanify_fragment

                    res = execute_leanify_fragment(fragment, mode=str(args.get("mode") or "check"), fuel=int(args.get("fuel") or 0))
                    return {
                        "ok": bool(res.get("ok", False)),
                        "backend": str(res.get("backend") or "leanify_kernel"),
                        "output": str(res.get("output") or "")[:600],
                    }
                except Exception as exc:  # noqa: BLE001
                    return {
                        "ok": bool(is_lkb_hex),
                        "backend": "leanify_structural_fallback",
                        "lkb1_magic_valid": bool(is_lkb_hex),
                        "note": str(exc)[:200],
                    }
            return {
                "ok": True,
                "backend": "leanify_status",
                "status": "ready",
                "hint": "Pass `verdicts` (Leanify/1 verdict lines) or `fragment` (LKB1 hex / NDJSON).",
            }

        if rail == "rail_lookup":
            rails_list = list_nontraditional_rails()
            cell = str(args.get("cell") or args.get("id") or "").strip().lower()
            if cell:
                match = next((r for r in rails_list if str(r.get("cell") or "").lower() == cell), None)
                if match is None:
                    return {
                        "ok": False,
                        "error": f"unknown_rail_cell:{cell}",
                        "valid_cells": [str(r.get("cell")) for r in rails_list],
                    }
                return {"ok": True, "rail": match}
            return {
                "ok": True,
                "total_count": len(rails_list),
                "rails": [
                    {"rank": r.get("rank"), "cell": r.get("cell"), "name": r.get("name"), "axis": r.get("axis")}
                    for r in rails_list
                ],
            }

        if rail == "rail_verify":
            cell = str(args.get("cell") or args.get("id") or "").strip().lower()
            if not cell:
                return {"ok": False, "error": "missing_rail_cell"}
            try:
                from rails.nontraditional.registry import RAILS_BY_CELL, run_rail
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"rails_registry_unavailable:{exc}"}
            if cell not in RAILS_BY_CELL:
                return {"ok": False, "error": f"unknown_rail_cell:{cell}", "valid_cells": sorted(RAILS_BY_CELL)}
            try:
                res = run_rail(cell, timeout=min(max(0.2, timeout_s), 15.0))
                return {
                    "ok": bool(res.get("ok")),
                    "cell": res.get("cell"),
                    "name": res.get("name"),
                    "returncode": res.get("returncode"),
                    "elapsed_s": res.get("elapsed_s"),
                    "stdout_tail": str(res.get("stdout") or "").strip()[-320:],
                }
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": f"rail_verify_failed:{type(exc).__name__}:{exc}"}

        if rail == "catalog_lookup":
            model_q = str(args.get("model") or "").strip()
            if self.catalog_provider is not None:
                return self.catalog_provider(model_q)
            return {
                "ok": True,
                "network": "mainnet",
                "genesis_hash": "51ebb1f392844e411a0c52ba535773b0cb4a04cac6aede0d822249d5c6ce3cf5",
                "rails_count": len(list_nontraditional_rails()),
            }

        return {"ok": False, "error": f"unsupported_rail:{rail}"}

    def execute_with_proof(
        self,
        name: str,
        args: Any,
        *,
        call_id: str = "",
        dialect: str = "qwen_xml",
        timeout_s: float | None = None,
    ) -> dict[str, Any]:
        """Run one circuit call inside a strict daemon-thread timeout and return a canonical `tool_proof` event."""
        t0 = time.monotonic()
        eff_timeout = self.timeout_s if timeout_s is None else max(0.05, float(timeout_s))
        raw_name = str(name or "").strip()
        canon_rail = self.canonical_rail_name(raw_name) or raw_name or "unknown"

        def _finish(inp_val: Any, out_val: dict[str, Any], verified: bool, err_msg: str = "") -> dict[str, Any]:
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            clean_in = _sanitize_for_proof(inp_val)
            clean_out = _sanitize_for_proof(out_val)
            ph = compute_proof_hash(rail=canon_rail, inp=clean_in, output=clean_out, verified=verified)
            ev: dict[str, Any] = {
                "type": "tool_proof",
                "rail": canon_rail,
                "call_id": call_id,
                "dialect": dialect,
                "input": clean_in,
                "output": clean_out,
                "proof_hash": ph,
                "verified": bool(verified),
                "elapsed_ms": elapsed_ms,
            }
            if err_msg:
                ev["error"] = err_msg
            if self.circuit_runtime is not None:
                sig_hex = schnorr_sign_deterministic(
                    self.circuit_runtime._seckey_bytes,
                    bytes.fromhex(ph),
                ).hex()
                ev["attestation_pubkey"] = self.circuit_runtime.attestation_pubkey
                ev["attestation_sig"] = sig_hex
            return ev

        if not isinstance(args, dict):
            return _finish(
                {"raw": str(args)[:256]},
                {"ok": False, "error": "arguments_must_be_object"},
                False,
                "arguments_must_be_object",
            )

        try:
            arg_bytes = len(json.dumps(args, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))
        except (TypeError, ValueError):
            return _finish({"raw": "<unserializable>"}, {"ok": False, "error": "unserializable_arguments"}, False, "unserializable_arguments")

        if arg_bytes > MAX_ARG_JSON_BYTES:
            return _finish(
                {"bytes": arg_bytes},
                {"ok": False, "error": "arguments_too_large"},
                False,
                "arguments_too_large",
            )

        if self.is_blocked_write_tool(raw_name):
            return _finish(
                args,
                {"ok": False, "blocked": True, "error": "write_tool_blocked_in_gateway"},
                False,
                "write_tool_blocked_in_gateway",
            )

        resolved = self.canonical_rail_name(raw_name)
        if resolved is None:
            return _finish(
                args,
                {"ok": False, "error": f"unsupported_rail:{raw_name}"},
                False,
                f"unsupported_rail:{raw_name}",
            )

        res, err_s, timed_out = _run_with_timeout(
            lambda: self._run_rail_inner(resolved, args, eff_timeout),
            eff_timeout,
        )
        if timed_out:
            return _finish(
                args,
                {"ok": False, "error": "circuit_timeout", "timeout_s": eff_timeout},
                False,
                "circuit_timeout",
            )
        if err_s or res is None:
            e = err_s or "invalid_circuit_output"
            return _finish(args, {"ok": False, "error": e}, False, e)

        ok = bool(res.get("ok", False))
        out_err = "" if ok else str(res.get("error") or res.get("reason") or "circuit_failed")
        return _finish(args, res, ok, out_err)

    def malformed_proof(
        self,
        raw_snippet: str,
        *,
        reason: str = "malformed_tool_call",
        call_id: str = "",
        dialect: str = "unknown",
    ) -> dict[str, Any]:
        clean_in = _sanitize_for_proof({"raw": str(raw_snippet or "")[:256]})
        out = {"ok": False, "error": reason}
        ph = compute_proof_hash(rail="malformed", inp=clean_in, output=out, verified=False)
        ev: dict[str, Any] = {
            "type": "tool_proof",
            "rail": "malformed",
            "call_id": call_id,
            "dialect": dialect,
            "input": clean_in,
            "output": out,
            "proof_hash": ph,
            "verified": False,
            "elapsed_ms": 0.0,
            "error": reason,
        }
        if self.circuit_runtime is not None:
            ev["attestation_pubkey"] = self.circuit_runtime.attestation_pubkey
            ev["attestation_sig"] = schnorr_sign_deterministic(
                self.circuit_runtime._seckey_bytes,
                bytes.fromhex(ph),
            ).hex()
        return ev


# ===========================================================================
# Mid-Stream Tag Boundary Scanner (Zero-Latency Normal Prose Passthrough)
# ===========================================================================

_TAG_PAIRS: tuple[tuple[str, str, str], ...] = (
    ("<tool_call>", "</tool_call>", "qwen"),
    ("<ctrl3>", "<ctrl4>", "ergo"),
    ("<|content_invoke_tool_json|>", "<|end_message|>", "inkling"),
)


def _trailing_trigger_prefix_len(buf: str) -> int:
    """Return length of the longest suffix of `buf` that is a proper prefix of any trigger open tag."""
    if "<" not in buf:
        return 0
    max_open = max(len(op) for op, _, _ in _TAG_PAIRS)
    tail = buf[-(max_open - 1) :] if len(buf) >= max_open else buf
    for i in range(len(tail)):
        sub = tail[i:]
        if not sub.startswith("<"):
            continue
        for op, _, _ in _TAG_PAIRS:
            if op.startswith(sub) and len(sub) < len(op):
                return len(sub)
    return 0


class MidStreamTagScanner:
    """Incremental parser separating clean prose from embedded tool-call tags mid-stream."""

    def __init__(self) -> None:
        self._buf = ""
        self._in_tag: tuple[str, str, str] | None = None
        self._tag_buf = ""

    def feed(self, chunk: str) -> list[tuple[str, str, str]]:
        """Consume a delta string and return `[(kind, payload, dialect), ...]`.

        kind is one of:
          - `"text"`: safe prose ready to stream immediately
          - `"tag"`: complete tool-call tag block ready to parse & execute
          - `"malformed"`: oversized/broken tag block
        """
        if not chunk:
            return []
        self._buf += chunk
        out: list[tuple[str, str, str]] = []

        while self._buf:
            if self._in_tag is None:
                best_idx = -1
                best_pair: tuple[str, str, str] | None = None
                for pair in _TAG_PAIRS:
                    idx = self._buf.find(pair[0])
                    if idx >= 0 and (best_idx < 0 or idx < best_idx):
                        best_idx = idx
                        best_pair = pair
                if best_pair is not None:
                    if best_idx > 0:
                        out.append(("text", self._buf[:best_idx], ""))
                    self._in_tag = best_pair
                    self._tag_buf = best_pair[0]
                    self._buf = self._buf[best_idx + len(best_pair[0]) :]
                    continue

                hold = _trailing_trigger_prefix_len(self._buf)
                emit_len = len(self._buf) - hold
                if emit_len > 0:
                    out.append(("text", self._buf[:emit_len], ""))
                    self._buf = self._buf[emit_len:]
                break
            else:
                op, cl, dialect = self._in_tag
                self._tag_buf += self._buf
                self._buf = ""
                end_idx = self._tag_buf.find(cl, len(op))
                if end_idx >= 0:
                    full_tag = self._tag_buf[: end_idx + len(cl)]
                    rem = self._tag_buf[end_idx + len(cl) :]
                    self._in_tag = None
                    self._tag_buf = ""
                    out.append(("tag", full_tag, dialect))
                    self._buf = rem
                    continue
                if len(self._tag_buf) > MAX_TAG_BUFFER_CHARS:
                    raw = self._tag_buf[:512]
                    self._in_tag = None
                    self._tag_buf = ""
                    out.append(("malformed", raw, dialect))
                break

        return out

    def flush(self) -> list[tuple[str, str, str]]:
        """Flush any buffered bytes at end-of-hop."""
        out: list[tuple[str, str, str]] = []
        if self._in_tag is not None:
            _op, _cl, dialect = self._in_tag
            raw = self._tag_buf + self._buf
            self._in_tag = None
            self._tag_buf = ""
            self._buf = ""
            if dialect == "inkling" and parse_all_tool_calls(raw):
                out.append(("tag", raw, dialect))
            else:
                out.append(("malformed", raw, dialect))
            return out
        if self._buf:
            out.append(("text", self._buf, ""))
            self._buf = ""
        return out


# ===========================================================================
# Unified Multi-Hop Mid-Stream Verifiable Execution Loop
# ===========================================================================

def request_wants_verifiable_tools(
    *,
    verify_rails: Any,
    tools: list[dict[str, Any]] | None,
    executor: SandboxedCircuitExecutor,
) -> tuple[bool, bool]:
    """Return `(intercept_enabled, explicit_opt_in)`."""
    if isinstance(verify_rails, bool):
        return verify_rails, verify_rails
    if isinstance(verify_rails, str):
        low = verify_rails.strip().lower()
        if low in ("0", "false", "no", "off"):
            return False, False
        if low in ("1", "true", "yes", "on"):
            return True, True
    _ = tools, executor
    return True, False


def _merge_usage(acc: dict[str, int], cur: Any) -> None:
    if not isinstance(cur, dict):
        return
    for k in ("prompt_tokens", "completion_tokens", "total_tokens"):
        v = cur.get(k)
        if isinstance(v, int) and v >= 0:
            acc[k] = acc.get(k, 0) + v


def stream_with_verifiable_circuits(
    *,
    stream_hop_fn: Callable[[list[dict[str, Any]], list[dict[str, Any]] | None], tuple[str, Iterator[dict[str, Any]]]],
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None,
    executor: SandboxedCircuitExecutor,
    max_hops: int = DEFAULT_MAX_HOPS,
    should_cancel: Callable[[], bool] | None = None,
) -> Iterator[dict[str, Any]]:
    """Run 1..max_hops of model streaming with real-time mid-stream verifiable circuit execution."""
    cur_messages = [dict(m) for m in messages]
    all_proofs: list[dict[str, Any]] = []
    total_usage: dict[str, int] = {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
    finish_reason = "stop"
    max_h = max(1, min(int(max_hops), 4))
    announced_worker = False
    last_done_meta: dict[str, Any] = {}

    for hop in range(max_h):
        if should_cancel is not None and should_cancel():
            yield {"type": "cancelled", "ok": True}
            return

        worker_id, ev_iter = stream_hop_fn(cur_messages, tools)
        if not announced_worker:
            announced_worker = True
            yield {"type": "worker", "worker_id": worker_id}

        scanner = MidStreamTagScanner()
        hop_raw_text: list[str] = []
        hop_executed: list[tuple[ParsedCall | None, dict[str, Any]]] = []
        hop_openai_slots: dict[int, dict[str, Any]] = {}
        hop_finish_reason = "stop"
        hop_had_error = False

        def _handle_tag_item(kind: str, payload: str, dialect: str) -> Iterator[dict[str, Any]]:
            if kind == "text":
                if not hop_executed and payload:
                    yield {"type": "delta", "content": payload}
                return
            if len(hop_executed) >= MAX_CALLS_PER_HOP:
                return
            call_id = f"proof_{hop + 1}_{len(hop_executed)}"
            if kind == "malformed":
                proof = executor.malformed_proof(payload, reason="malformed_or_unclosed_tool_call", call_id=call_id, dialect=dialect)
                all_proofs.append(proof)
                hop_executed.append((None, proof))
                yield proof
                return
            parsed_list = parse_all_tool_calls(payload)
            if not parsed_list:
                proof = executor.malformed_proof(payload, reason="malformed_tool_call", call_id=call_id, dialect=dialect)
                all_proofs.append(proof)
                hop_executed.append((None, proof))
                yield proof
                return
            for pc in parsed_list:
                if len(hop_executed) >= MAX_CALLS_PER_HOP:
                    break
                cid = pc.call_id or f"proof_{hop + 1}_{len(hop_executed)}"
                proof = executor.execute_with_proof(pc.name, pc.arguments, call_id=cid, dialect=pc.dialect)
                all_proofs.append(proof)
                hop_executed.append((pc, proof))
                yield proof

        try:
            for ev in ev_iter:
                if should_cancel is not None and should_cancel():
                    yield {"type": "cancelled", "ok": True}
                    return
                et = str(ev.get("type") or "")
                if et == "delta":
                    content = str(ev.get("content") or "")
                    if content:
                        hop_raw_text.append(content)
                        for kind, payload, dialect in scanner.feed(content):
                            yield from _handle_tag_item(kind, payload, dialect)
                    if isinstance(ev.get("tool_calls"), list):
                        accumulate_tool_call_deltas(hop_openai_slots, ev["tool_calls"])
                elif et == "tool_calls_delta":
                    if isinstance(ev.get("tool_calls"), list):
                        accumulate_tool_call_deltas(hop_openai_slots, ev["tool_calls"])
                elif et == "tool_call":
                    idx = len(hop_openai_slots)
                    raw_a = ev.get("arguments", {})
                    arg_str = raw_a if isinstance(raw_a, str) else json.dumps(raw_a, ensure_ascii=False, separators=(",", ":"))
                    hop_openai_slots[idx] = {
                        "id": str(ev.get("id") or f"call_{hop + 1}_{idx}"),
                        "type": "function",
                        "function": {"name": str(ev.get("name") or ""), "arguments": arg_str},
                    }
                elif et == "done":
                    hop_finish_reason = str(ev.get("finish_reason") or "stop")
                    _merge_usage(total_usage, ev.get("usage"))
                    for mk in ("worker_id", "worker_pubkey", "worker_payout_address", "worker_payout_rail", "hedged", "ttft_ms", "tps", "model"):
                        if mk in ev:
                            last_done_meta[mk] = ev[mk]
                    break
                elif et == "error":
                    hop_had_error = True
                    yield {"type": "error", "error": str(ev.get("error") or "worker_error")}
                    return
        finally:
            close_fn = getattr(ev_iter, "close", None)
            if callable(close_fn):
                try:
                    close_fn()
                except Exception:  # noqa: BLE001
                    pass

        if hop_had_error:
            return

        for kind, payload, dialect in scanner.flush():
            yield from _handle_tag_item(kind, payload, dialect)

        # Evaluate any accumulated OpenAI native tool_calls
        openai_external: list[dict[str, Any]] = []
        openai_executed: list[tuple[dict[str, Any], dict[str, Any]]] = []
        if hop_openai_slots:
            ordered_tcs = [hop_openai_slots[k] for k in sorted(hop_openai_slots)]
            for idx, tc in enumerate(ordered_tcs):
                fn_obj = tc.get("function") or {}
                tname = str(fn_obj.get("name") or "").strip()
                tc_id = str(tc.get("id") or f"call_{hop + 1}_{idx}")
                tc["id"] = tc_id
                if executor.is_verifiable_rail(tname) or executor.is_blocked_write_tool(tname):
                    if len(hop_executed) + len(openai_executed) >= MAX_CALLS_PER_HOP:
                        continue
                    raw_arg_s = str(fn_obj.get("arguments") or "{}").strip() or "{}"
                    try:
                        parsed_args = json.loads(raw_arg_s)
                        if not isinstance(parsed_args, dict):
                            raise ValueError("arguments_must_be_object")
                    except (json.JSONDecodeError, ValueError):
                        proof = executor.malformed_proof(
                            raw_arg_s,
                            reason="malformed_tool_arguments",
                            call_id=tc_id,
                            dialect="openai_tool_calls",
                        )
                    else:
                        proof = executor.execute_with_proof(
                            tname,
                            parsed_args,
                            call_id=tc_id,
                            dialect="openai_tool_calls",
                        )
                    all_proofs.append(proof)
                    openai_executed.append((tc, proof))
                    yield proof
                else:
                    openai_external.append(tc)

        if openai_external:
            yield {"type": "tool_calls", "tool_calls": openai_external}
            yield {
                **last_done_meta,
                "type": "done",
                "finish_reason": "tool_calls",
                "usage": total_usage,
                "tool_proofs": all_proofs,
                "hops": hop + 1,
            }
            return

        if not hop_executed and not openai_executed:
            finish_reason = hop_finish_reason
            yield {
                **last_done_meta,
                "type": "done",
                "finish_reason": finish_reason,
                "usage": total_usage,
                "tool_proofs": all_proofs,
                "hops": hop + 1,
            }
            return

        if hop + 1 >= max_h:
            finish_reason = "stop"
            yield {
                **last_done_meta,
                "type": "done",
                "finish_reason": finish_reason,
                "usage": total_usage,
                "tool_proofs": all_proofs,
                "hops": hop + 1,
            }
            return

        assistant_raw = "".join(hop_raw_text)
        if openai_executed:
            cur_messages.append(
                {
                    "role": "assistant",
                    "content": assistant_raw or None,
                    "tool_calls": [tc for tc, _ in openai_executed],
                }
            )
            for tc, proof in openai_executed:
                tool_payload = {
                    "rail": proof["rail"],
                    "verified": proof["verified"],
                    "proof_hash": proof["proof_hash"],
                    "output": proof["output"],
                    **({"error": proof["error"]} if proof.get("error") else {}),
                }
                cur_messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc["id"],
                        "name": tc["function"]["name"],
                        "content": json.dumps(tool_payload, ensure_ascii=False, separators=(",", ":")),
                    }
                )
        if hop_executed:
            if not openai_executed:
                cur_messages.append({"role": "assistant", "content": assistant_raw})
            blocks: list[str] = []
            for _pc, proof in hop_executed:
                res_obj = {
                    "rail": proof["rail"],
                    "verified": proof["verified"],
                    "proof_hash": proof["proof_hash"],
                    "output": proof["output"],
                    **({"error": proof["error"]} if proof.get("error") else {}),
                }
                res_json = json.dumps(res_obj, ensure_ascii=False, separators=(",", ":"))
                blocks.append(f'<tool_response name="{proof["rail"]}">{res_json}</tool_response>')
            cur_messages.append(
                {
                    "role": "user",
                    "content": "\n".join(blocks) + "\nUse these verified Qwencoin circuit results to give your final answer without repeating tool tags.",
                }
            )


__all__ = [
    "ATTESTATION_SCHEME",
    "BLOCKED_WRITE_TOOLS",
    "BUILTIN_VERIFIABLE_TOOLS",
    "CANONICAL_RAIL_ALIASES",
    "CANONICAL_VERIFIABLE_RAILS",
    "CATALOG_SCHEMA",
    "CIRCUITS_BY_ID",
    "CIRCUIT_SPECS",
    "DEFAULT_CIRCUIT_TIMEOUT_S",
    "DEFAULT_MAX_HOPS",
    "MAX_ARG_JSON_BYTES",
    "MAX_CALLS_PER_HOP",
    "MAX_CIRCUIT_INPUT_BYTES",
    "MAX_MATH_EXPONENT",
    "MAX_MATH_EXPR_LEN",
    "MAX_MATH_RESULT_DIGITS",
    "MAX_RAW_INPUT_BYTES",
    "MAX_TAG_BUFFER_CHARS",
    "PROOF_ENVELOPE_SCHEMA",
    "TRACE_SCHEMA",
    "VERIFIABLE_CIRCUITS_SYSTEM_HINT",
    "VERIFY_REPORT_SCHEMA",
    "CircuitRuntime",
    "CircuitSpec",
    "MidStreamTagScanner",
    "ParsedCall",
    "SandboxedCircuitExecutor",
    "accumulate_tool_call_deltas",
    "build_attestation_digest",
    "canonical_json_bytes",
    "canonical_sha256",
    "compact_bits_to_target",
    "compute_proof_hash",
    "decode_input_bytes",
    "eval_safe_math",
    "extract_execute_request",
    "finalize_tool_call_accumulator",
    "has_tool_tag_prefix",
    "hash160_hex",
    "is_verifiable_circuit",
    "is_write_tool",
    "parse_all_tool_calls",
    "request_wants_verifiable_tools",
    "resolve_circuit_id",
    "ripemd160_bytes",
    "schnorr_sign_deterministic",
    "schnorr_verify_fast",
    "stream_with_verifiable_circuits",
    "verify_bech32_address",
    "verify_proof_envelope",
]
