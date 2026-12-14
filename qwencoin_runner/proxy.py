#!/usr/bin/env python3
"""Universal zero-dependency localhost desktop AI API proxy for https://aichat.fyi.

Speaks OpenAI, Anthropic, OpenRouter, and Ollama protocols simultaneously on
http://127.0.0.1:4141 (plus optional --ollama-port 11434) with a smart backend
waterfall: BYOK frontier fallback (never stored) -> local llama-server/Ollama
auto-detection ($0 local) -> hosted https://aichat.fyi with transparent SHA-256 PoW.
"""
from __future__ import annotations

import base64
import concurrent.futures
import hashlib
import http.client
import json
import os
import re
import secrets
import ssl
import sys
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Iterator

from tools.hosted_gateway.catalog import thinking_for_model, thinking_preference

from .holosol import (
    DEFAULT_SOLANA_RPC_URL,
    HOLOSOL_EVM_RPC_TEMPLATE,
    HOLOSOL_TRIAL_KEY_URL,
    get_holosol_api_key,
)

PROXY_VERSION = "1.0.1"
PROXY_SERVICE = "aichat-desktop-proxy"
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 4141
DEFAULT_UPSTREAM = "https://aichat.fyi"
DEFAULT_LOCAL_PORTS = (8080, 8089, 11434)
MAX_BODY_BYTES = 32 * 1024 * 1024
USER_AGENT = f"aichat-desktop-proxy/{PROXY_VERSION}"

PLACEHOLDER_KEYS = frozenset(
    {
        "",
        "aichat",
        "sk-aichat",
        "local",
        "ollama",
        "none",
        "null",
        "undefined",
        "test",
        "dummy",
        "empty",
        "free",
        "qwencoin",
        "lm-studio",
        "not-needed",
        "no-key",
        "placeholder",
        "changeme",
    }
)

AUTO_ALIASES = frozenset(
    {
        "",
        "auto",
        "default",
        "local",
        "aichat",
        "aichat/auto",
        "openrouter/auto",
        "qwencoin/auto",
    }
)

SHORT_MODEL_ALIASES: dict[str, str] = {
    "staccs/qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
    "qwen3.5:9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
    "qwen3.5-9b": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
    "staccs/qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
    "qwen3:4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
    "qwen3-4b": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
    "staccs/qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
    "qwen4:35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
    "qwen4-35b": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
    "staccs/deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
    "deepseek-v4.1": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
}

DEFAULT_CATALOG: tuple[dict[str, Any], ...] = (
    {
        "id": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "short_alias": "staccs/qwen3.5-9b",
        "name": "Qwen3.5 9B Ablit Qwencoin (staccs)",
        "context_length": 65536,
        "gguf_size_gib": 6.29,
        "ram_gb": 16,
        "quant": "IQ4_NL",
        "parameter_size": "9B",
        "family": "qwen",
        "live_workers": 0,
        "description": "Daily-driver 9B Qwencoin model with weight-resident circuits and multimodal input.",
    },
    {
        "id": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "short_alias": "staccs/qwen3-4b",
        "name": "Qwen3 4B Instruct Qwencoin (staccs)",
        "context_length": 32768,
        "gguf_size_gib": 2.8,
        "ram_gb": 8,
        "quant": "Q4_K_M",
        "parameter_size": "4B",
        "family": "qwen",
        "live_workers": 0,
        "description": "Fast 4B Qwencoin model tuned for 8 to 16 GB laptops.",
    },
    {
        "id": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "short_alias": "staccs/qwen4-35b",
        "name": "Qwen4 35B A3B Qwencoin (staccs)",
        "context_length": 65536,
        "gguf_size_gib": 22.8,
        "ram_gb": 36,
        "quant": "UD-Q4_K_XL",
        "parameter_size": "35B-A3B",
        "family": "qwen",
        "live_workers": 0,
        "description": "35B active-3B MoE Qwencoin model for 36+ GB unified RAM or discrete GPUs.",
    },
    {
        "id": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
        "short_alias": "staccs/deepseek-v4.1",
        "name": "DeepSeek V4.1 Flash Qwencoin (staccs)",
        "context_length": 65536,
        "gguf_size_gib": 92.31,
        "ram_gb": 128,
        "quant": "",
        "parameter_size": "unknown",
        "family": "deepseek",
        "live_workers": 0,
        "description": "Workstation-class DeepSeek V4.1 Qwencoin model for 128+ GB hosts.",
    },
)


def leading_zero_bits(digest: bytes) -> int:
    bits = 0
    for b in digest:
        if b == 0:
            bits += 8
        else:
            bits += 8 - b.bit_length()
            break
    return bits


def solve_pow_stamp(challenge: str, difficulty_bits: int, *, max_iters: int = 2_000_000) -> dict[str, Any]:
    started = time.monotonic()
    target = max(1, int(difficulty_bits or 12))
    prefix = f"{challenge}:".encode("utf-8")
    for nonce in range(max_iters):
        dig = hashlib.sha256(prefix + str(nonce).encode("ascii")).digest()
        if leading_zero_bits(dig) >= target:
            return {
                "challenge": challenge,
                "nonce": str(nonce),
                "digest": dig.hex(),
                "bits": target,
                "header": f"{challenge}:{nonce}",
                "elapsed_ms": int((time.monotonic() - started) * 1000),
            }
    raise RuntimeError(f"Failed to solve {target}-bit PoW within {max_iters} iterations")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _detect_base64_mime(b64: str) -> str:
    s = (b64 or "").strip()
    if s.startswith("data:"):
        semi = s.find(";")
        if semi > 5:
            return s[5:semi]
    if s.startswith("/9j/"):
        return "image/jpeg"
    if s.startswith("iVBORw0KGgo"):
        return "image/png"
    if s.startswith("R0lGOD"):
        return "image/gif"
    if s.startswith("UklGR"):
        return "image/webp"
    return "image/png"


def _to_data_uri(b64: str, explicit_mime: str = "") -> str:
    s = (b64 or "").strip()
    if s.startswith(("data:", "http://", "https://")):
        return s
    mime = explicit_mime or _detect_base64_mime(s)
    return f"data:{mime};base64,{s}"


def _est_tokens_text(text: str) -> int:
    if not text:
        return 0
    return max(1, (len(text.encode("utf-8")) + 3) // 4)


def _est_tokens_content(content: Any) -> int:
    if isinstance(content, str):
        return _est_tokens_text(content)
    if not isinstance(content, list):
        return _est_tokens_text(json.dumps(content)) if content else 0
    total = 0
    for part in content:
        if not isinstance(part, dict):
            continue
        ptype = str(part.get("type") or "")
        if ptype in ("text", "input_text", "output_text"):
            total += _est_tokens_text(str(part.get("text") or ""))
        elif ptype in ("image", "image_url", "input_image"):
            total += 256
        else:
            total += _est_tokens_text(json.dumps(part))
    return total


def estimate_prompt_tokens(messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> int:
    total = 3
    for m in messages or []:
        total += 4
        total += _est_tokens_content(m.get("content"))
        if isinstance(m.get("tool_calls"), list):
            total += _est_tokens_text(json.dumps(m["tool_calls"]))
    if tools:
        total += _est_tokens_text(json.dumps(tools))
    return total


def _clean_key(val: str | None) -> str:
    s = (val or "").strip()
    if s.lower() in PLACEHOLDER_KEYS:
        return ""
    return s


def _extract_bearer(auth_header: str | None) -> str:
    h = (auth_header or "").strip()
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return ""


def _is_real_openrouter_key(k: str | None) -> bool:
    s = _clean_key(k)
    return s.startswith("sk-or-") and len(s) >= 16


def _is_real_anthropic_key(k: str | None) -> bool:
    s = _clean_key(k)
    return s.startswith("sk-ant-") and len(s) >= 16


def _is_real_openai_key(k: str | None) -> bool:
    s = _clean_key(k)
    return (
        s.startswith("sk-")
        and not s.startswith(("sk-or-", "sk-ant-", "sk-aichat"))
        and len(s) >= 20
    )


def is_frontier_model_name(model: str | None, local_models: list[str] | None = None) -> bool:
    raw = (model or "").strip()
    low = raw.lower()
    if low.endswith(":latest"):
        low = low[:-7]
    if low in AUTO_ALIASES or low.startswith("staccs/") or low in SHORT_MODEL_ALIASES:
        return False
    for lm in local_models or []:
        lml = lm.lower()
        if lml == low or (lml.endswith(":latest") and lml[:-7] == low):
            return False
    frontier_prefixes = (
        "claude",
        "anthropic/",
        "gpt-",
        "chatgpt-",
        "o1",
        "o3",
        "o4",
        "openai/",
        "google/",
        "gemini-",
        "meta-llama/",
        "mistralai/",
        "x-ai/",
        "deepseek/",
        "qwen/",
        "cohere/",
        "perplexity/",
    )
    return low.startswith(frontier_prefixes) or "/" in low


def _normalize_openai_content(content: Any) -> Any:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return "" if content is None else str(content)
    out: list[dict[str, Any]] = []
    for part in content:
        if isinstance(part, str):
            out.append({"type": "text", "text": part})
            continue
        if not isinstance(part, dict):
            continue
        ptype = str(part.get("type") or "")
        if ptype in ("text", "input_text", "output_text"):
            out.append({"type": "text", "text": str(part.get("text") or "")})
        elif ptype in ("image_url", "input_image"):
            iu = part.get("image_url")
            raw_url = iu if isinstance(iu, str) else (iu.get("url") if isinstance(iu, dict) else part.get("url"))
            if raw_url:
                out.append({"type": "image_url", "image_url": {"url": _to_data_uri(str(raw_url))}})
        elif ptype == "image" and isinstance(part.get("source"), dict):
            src = part["source"]
            if src.get("type") == "base64" and src.get("data"):
                mime = str(src.get("media_type") or _detect_base64_mime(str(src["data"])))
                out.append({"type": "image_url", "image_url": {"url": _to_data_uri(str(src["data"]), mime)}})
            elif src.get("type") == "url" and src.get("url"):
                out.append({"type": "image_url", "image_url": {"url": str(src["url"])}})
        elif ptype == "document" and isinstance(part.get("source"), dict):
            src = part["source"]
            if src.get("type") == "text" and src.get("data"):
                out.append({"type": "text", "text": str(src["data"])})
            elif src.get("type") == "base64" and src.get("data"):
                mime = str(src.get("media_type") or "application/octet-stream")
                if mime.startswith("text/") or mime == "application/json":
                    try:
                        decoded = base64.b64decode(str(src["data"])).decode("utf-8", errors="replace")
                        out.append({"type": "text", "text": decoded})
                    except Exception:  # noqa: BLE001
                        out.append({"type": "text", "text": f"[Attached document: {mime}]"})
                else:
                    kb = max(1, (len(str(src["data"])) * 3) // 4 // 1024)
                    out.append({"type": "text", "text": f"[Attached document: {mime}, ~{kb} KB]"})
        elif "text" in part:
            out.append({"type": "text", "text": str(part["text"])})
    if len(out) == 1 and out[0].get("type") == "text":
        return out[0]["text"]
    return out


def _has_multimodal_images(messages: list[dict[str, Any]]) -> bool:
    for m in messages or []:
        c = m.get("content")
        if isinstance(c, list):
            for p in c:
                if isinstance(p, dict) and p.get("type") in ("image_url", "image", "input_image"):
                    return True
    return False


def _flatten_messages_to_text(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages or []:
        if not isinstance(m, dict) or not isinstance(m.get("content"), list):
            out.append(m)
            continue
        chunks: list[str] = []
        for p in m["content"]:
            if not isinstance(p, dict):
                continue
            pt = str(p.get("type") or "")
            if pt in ("text", "input_text", "output_text"):
                if p.get("text"):
                    chunks.append(str(p["text"]))
            elif pt == "image_url":
                iu = p.get("image_url")
                url = iu if isinstance(iu, str) else str((iu or {}).get("url") or "")
                if url.startswith("data:"):
                    comma = url.find(",")
                    meta = url[5 : comma if comma > 0 else 30]
                    mime = meta.split(";")[0] or "image/png"
                    b64_len = (len(url) - comma - 1) if comma > 0 else 0
                    kb = max(0.1, round((b64_len * 3) / 4 / 1024, 1))
                    chunks.append(f"[Attached image: {mime}, ~{kb} KB base64]")
                else:
                    chunks.append(f"[Attached image URL: {url[:120]}]")
        nm = dict(m)
        nm["content"] = "\n".join(chunks).strip() or "[Attached media]"
        out.append(nm)
    return out


def normalize_openai_messages(raw_messages: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in raw_messages or []:
        if not isinstance(m, dict):
            continue
        msg = dict(m)
        role = str(msg.get("role") or "user")
        if role == "developer":
            role = "system"
        msg["role"] = role
        imgs = msg.pop("images", None)
        if isinstance(imgs, list) and imgs:
            parts: list[dict[str, Any]] = []
            c = msg.get("content")
            if isinstance(c, str) and c:
                parts.append({"type": "text", "text": c})
            elif isinstance(c, list):
                norm = _normalize_openai_content(c)
                if isinstance(norm, list):
                    parts.extend(norm)
                elif norm:
                    parts.append({"type": "text", "text": str(norm)})
            for img in imgs:
                parts.append({"type": "image_url", "image_url": {"url": _to_data_uri(str(img))}})
            msg["content"] = parts
        elif "content" in msg:
            msg["content"] = _normalize_openai_content(msg["content"])
        else:
            msg["content"] = ""
        out.append(msg)
    return out


def anthropic_to_openai(body: dict[str, Any]) -> dict[str, Any]:
    messages: list[dict[str, Any]] = []
    sys_field = body.get("system")
    if isinstance(sys_field, str) and sys_field.strip():
        messages.append({"role": "system", "content": sys_field})
    elif isinstance(sys_field, list):
        sys_txt = "\n".join(
            str(b.get("text") or "") for b in sys_field if isinstance(b, dict) and b.get("type") == "text"
        ).strip()
        if sys_txt:
            messages.append({"role": "system", "content": sys_txt})

    for m in body.get("messages") or []:
        if not isinstance(m, dict):
            continue
        role = "assistant" if m.get("role") == "assistant" else "user"
        c = m.get("content")
        if isinstance(c, str):
            messages.append({"role": role, "content": c})
            continue
        if not isinstance(c, list):
            messages.append({"role": role, "content": "" if c is None else str(c)})
            continue

        if role == "assistant":
            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for blk in c:
                if not isinstance(blk, dict):
                    continue
                if blk.get("type") == "text" and blk.get("text"):
                    text_parts.append(str(blk["text"]))
                elif blk.get("type") == "tool_use":
                    inp = blk.get("input")
                    args_str = inp if isinstance(inp, str) else json.dumps(inp if inp is not None else {})
                    tool_calls.append(
                        {
                            "id": str(blk.get("id") or f"call_{secrets.token_hex(6)}"),
                            "type": "function",
                            "function": {"name": str(blk.get("name") or "tool"), "arguments": args_str},
                        }
                    )
            amsg: dict[str, Any] = {"role": "assistant", "content": "\n".join(text_parts) or (None if tool_calls else "")}
            if tool_calls:
                amsg["tool_calls"] = tool_calls
            messages.append(amsg)
        else:
            tool_results: list[dict[str, Any]] = []
            user_parts: list[Any] = []
            for blk in c:
                if not isinstance(blk, dict):
                    continue
                if blk.get("type") == "tool_result":
                    tc = blk.get("content")
                    if isinstance(tc, str):
                        tr_text = tc
                    elif isinstance(tc, list):
                        tr_text = "\n".join(
                            p if isinstance(p, str) else str(p.get("text") or json.dumps(p)) for p in tc
                        )
                    elif tc is not None:
                        tr_text = json.dumps(tc)
                    else:
                        tr_text = ""
                    tool_results.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(blk.get("tool_use_id") or f"call_{secrets.token_hex(6)}"),
                            "content": tr_text,
                        }
                    )
                else:
                    user_parts.append(blk)
            messages.extend(tool_results)
            if user_parts:
                messages.append({"role": "user", "content": _normalize_openai_content(user_parts)})

    out: dict[str, Any] = {
        "model": str(body.get("model") or "aichat/auto"),
        "messages": messages,
        "stream": bool(body.get("stream", False)),
    }
    if isinstance(body.get("max_tokens"), (int, float)):
        out["max_tokens"] = int(body["max_tokens"])
    if isinstance(body.get("temperature"), (int, float)):
        out["temperature"] = float(body["temperature"])
    if isinstance(body.get("top_p"), (int, float)):
        out["top_p"] = float(body["top_p"])
    if isinstance(body.get("stop_sequences"), list) and body["stop_sequences"]:
        out["stop"] = body["stop_sequences"]
    if isinstance(body.get("tools"), list) and body["tools"]:
        out["tools"] = [
            t
            if (isinstance(t, dict) and t.get("type") == "function" and t.get("function"))
            else {
                "type": "function",
                "function": {
                    "name": str((t or {}).get("name") or "tool"),
                    "description": str((t or {}).get("description") or ""),
                    "parameters": (t or {}).get("input_schema") or {"type": "object", "properties": {}},
                },
            }
            for t in body["tools"]
        ]
    tc = body.get("tool_choice")
    if isinstance(tc, dict):
        tct = str(tc.get("type") or "")
        if tct == "auto":
            out["tool_choice"] = "auto"
        elif tct == "any":
            out["tool_choice"] = "required"
        elif tct == "none":
            out["tool_choice"] = "none"
        elif tct == "tool" and tc.get("name"):
            out["tool_choice"] = {"type": "function", "function": {"name": str(tc["name"])}}
    elif isinstance(tc, str):
        out["tool_choice"] = tc
    return out


def responses_api_to_openai(body: dict[str, Any]) -> dict[str, Any]:
    messages: list[dict[str, Any]] = []
    if isinstance(body.get("instructions"), str) and body["instructions"].strip():
        messages.append({"role": "system", "content": body["instructions"]})
    inp = body.get("input")
    if isinstance(inp, str):
        messages.append({"role": "user", "content": inp})
    elif isinstance(inp, list):
        for item in inp:
            if isinstance(item, str):
                messages.append({"role": "user", "content": item})
            elif isinstance(item, dict):
                itype = item.get("type")
                if itype == "function_call_output":
                    ov = item.get("output")
                    messages.append(
                        {
                            "role": "tool",
                            "tool_call_id": str(item.get("call_id") or f"call_{secrets.token_hex(6)}"),
                            "content": ov if isinstance(ov, str) else json.dumps(ov if ov is not None else ""),
                        }
                    )
                elif itype == "function_call":
                    av = item.get("arguments")
                    messages.append(
                        {
                            "role": "assistant",
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": str(item.get("call_id") or f"call_{secrets.token_hex(6)}"),
                                    "type": "function",
                                    "function": {
                                        "name": str(item.get("name") or "tool"),
                                        "arguments": av if isinstance(av, str) else json.dumps(av if av is not None else {}),
                                    },
                                }
                            ],
                        }
                    )
                else:
                    role = "system" if item.get("role") == "developer" else str(item.get("role") or "user")
                    messages.append({"role": role, "content": _normalize_openai_content(item.get("content", item.get("text", "")))})
    elif isinstance(body.get("messages"), list):
        messages.extend(normalize_openai_messages(body["messages"]))

    out: dict[str, Any] = {
        "model": str(body.get("model") or "aichat/auto"),
        "messages": messages,
        "stream": bool(body.get("stream", False)),
    }
    if isinstance(body.get("max_output_tokens"), (int, float)):
        out["max_tokens"] = int(body["max_output_tokens"])
    elif isinstance(body.get("max_tokens"), (int, float)):
        out["max_tokens"] = int(body["max_tokens"])
    if isinstance(body.get("temperature"), (int, float)):
        out["temperature"] = float(body["temperature"])
    if isinstance(body.get("top_p"), (int, float)):
        out["top_p"] = float(body["top_p"])
    if isinstance(body.get("tools"), list) and body["tools"]:
        out["tools"] = [
            t
            if (isinstance(t, dict) and t.get("type") == "function" and t.get("function"))
            else {
                "type": "function",
                "function": {
                    "name": str((t or {}).get("name") or "tool"),
                    "description": str((t or {}).get("description") or ""),
                    "parameters": (t or {}).get("parameters") or {"type": "object", "properties": {}},
                },
            }
            for t in body["tools"]
        ]
    if "tool_choice" in body:
        out["tool_choice"] = body["tool_choice"]
    return out


def _map_finish_to_anthropic(reason: str | None) -> str:
    r = (reason or "stop").lower()
    if r in ("length", "max_tokens"):
        return "max_tokens"
    if r in ("tool_calls", "tool_use", "function_call"):
        return "tool_use"
    if r == "stop_sequence":
        return "stop_sequence"
    return "end_turn"


def _http_open(url: str, *, timeout: float = 120.0) -> tuple[http.client.HTTPConnection, str]:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "127.0.0.1"
    is_https = parsed.scheme == "https"
    port = parsed.port or (443 if is_https else 80)
    if is_https:
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
    else:
        conn = http.client.HTTPConnection(host, port, timeout=timeout)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    return conn, target


def _get_json_quick(url: str, timeout: float = 1.5) -> tuple[bool, int, Any]:
    conn: http.client.HTTPConnection | None = None
    try:
        conn, target = _http_open(url, timeout=timeout)
        conn.request("GET", target, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status < 200 or resp.status >= 300:
            return False, resp.status, None
        return True, resp.status, json.loads(raw)
    except Exception:  # noqa: BLE001
        return False, 0, None
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass


def _iter_openai_events(conn: http.client.HTTPConnection, resp: http.client.HTTPResponse) -> Iterator[dict[str, Any]]:
    try:
        ct = str(resp.getheader("Content-Type") or "").lower()
        if "text/event-stream" not in ct:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                yield {"type": "error", "error": f"upstream_non_json: {raw[:200]}"}
                return
            if isinstance(parsed, dict) and parsed.get("error"):
                err = parsed["error"]
                yield {"type": "error", "error": err if isinstance(err, str) else str(err.get("message") or err)}
                return
            choices = parsed.get("choices") or [] if isinstance(parsed, dict) else []
            ch0 = choices[0] if choices else {}
            msg = ch0.get("message") or {}
            if msg.get("reasoning_content"):
                yield {"type": "thinking", "content": str(msg["reasoning_content"])}
            if isinstance(msg.get("content"), str) and msg["content"]:
                yield {"type": "delta", "content": msg["content"]}
            for idx, tc in enumerate(msg.get("tool_calls") or []):
                fn = tc.get("function") or {}
                yield {
                    "type": "tool_call",
                    "index": idx,
                    "id": str(tc.get("id") or f"call_{secrets.token_hex(6)}"),
                    "name": str(fn.get("name") or ""),
                    "arguments_delta": str(fn.get("arguments") or ""),
                }
            yield {
                "type": "done",
                "finish_reason": str(ch0.get("finish_reason") or ("tool_calls" if msg.get("tool_calls") else "stop")),
                "usage": parsed.get("usage") if isinstance(parsed, dict) else None,
                "model": parsed.get("model") if isinstance(parsed, dict) else None,
            }
            return

        finish_reason = "stop"
        usage = None
        model = None
        saw_tools = False
        while True:
            raw_line = resp.readline()
            if not raw_line:
                break
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line or not line.startswith("data:"):
                continue
            payload = line[5:].strip()
            if payload == "[DONE]":
                yield {"type": "done", "finish_reason": finish_reason, "usage": usage, "model": model}
                return
            try:
                chunk = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if not isinstance(chunk, dict):
                continue
            if chunk.get("error"):
                err = chunk["error"]
                yield {"type": "error", "error": err if isinstance(err, str) else str(err.get("message") or err)}
                return
            if chunk.get("model"):
                model = str(chunk["model"])
            if isinstance(chunk.get("usage"), dict):
                usage = chunk["usage"]
            choices = chunk.get("choices") or []
            if not choices:
                continue
            ch0 = choices[0]
            delta = ch0.get("delta") or {}
            if delta.get("reasoning_content"):
                yield {"type": "thinking", "content": str(delta["reasoning_content"])}
            if isinstance(delta.get("content"), str) and delta["content"]:
                yield {"type": "delta", "content": delta["content"]}
            if isinstance(delta.get("tool_calls"), list):
                saw_tools = True
                for tc in delta["tool_calls"]:
                    fn = tc.get("function") or {}
                    yield {
                        "type": "tool_call",
                        "index": int(tc.get("index") or 0),
                        "id": str(tc.get("id") or ""),
                        "name": str(fn.get("name") or ""),
                        "arguments_delta": str(fn.get("arguments") or ""),
                    }
            if ch0.get("finish_reason"):
                finish_reason = str(ch0["finish_reason"])
        if saw_tools and finish_reason == "stop":
            finish_reason = "tool_calls"
        yield {"type": "done", "finish_reason": finish_reason, "usage": usage, "model": model}
    finally:
        try:
            conn.close()
        except Exception:  # noqa: BLE001
            pass


def format_env_snippet(
    target: str = "all",
    *,
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    ollama_port: int | None = None,
) -> str:
    base = f"http://{host}:{port}"
    ollama_base = f"http://{host}:{ollama_port}" if ollama_port else base
    t = (target or "all").strip().lower()
    snippets = {
        "claude-code": f"export ANTHROPIC_BASE_URL={base}\nexport ANTHROPIC_API_KEY=aichat\nexport ANTHROPIC_MODEL=aichat/auto\n# Launch: ANTHROPIC_BASE_URL={base} ANTHROPIC_API_KEY=aichat claude",
        "cursor": f"OpenAI Base URL: {base}/v1\nAPI Key: aichat\nModel: aichat/auto",
        "cline": f"API Provider: OpenAI Compatible\nBase URL: {base}/v1\nAPI Key: aichat\nModel ID: aichat/auto",
        "open-webui": f"export OPENAI_API_BASE_URL={base}/v1\nexport OPENAI_API_KEY=aichat\nexport OLLAMA_BASE_URL={ollama_base}",
        "codex": f"export OPENAI_BASE_URL={base}/v1\nexport OPENAI_API_KEY=aichat\n# Launch: OPENAI_BASE_URL={base}/v1 OPENAI_API_KEY=aichat codex",
        "aider": f"export OPENAI_API_BASE={base}/v1\nexport OPENAI_API_KEY=aichat\n# Launch: aider --model openai/aichat/auto",
        "ollama": f"export OLLAMA_HOST={ollama_base}",
        "openrouter": f"export OPENROUTER_BASE_URL={base}/openrouter/v1\nexport OPENROUTER_API_KEY=aichat",
    }
    if t != "all" and t in snippets:
        return snippets[t]
    return "\n".join(
        [
            "# Claude Code",
            f"export ANTHROPIC_BASE_URL={base}",
            "export ANTHROPIC_API_KEY=aichat",
            "export ANTHROPIC_MODEL=aichat/auto",
            "",
            "# OpenAI / Cursor / Cline / Continue / Zed / Open WebUI / Codex CLI",
            f"export OPENAI_BASE_URL={base}/v1",
            "export OPENAI_API_KEY=aichat",
            "",
            "# Aider",
            f"export OPENAI_API_BASE={base}/v1",
            "",
            "# OpenRouter",
            f"export OPENROUTER_BASE_URL={base}/openrouter/v1",
            "",
            "# Ollama",
            f"export OLLAMA_HOST={ollama_base}",
        ]
    )


def print_banner(health: dict[str, Any]) -> None:
    listen = health["listen"]
    base = listen["base_url"]
    ollama_base = f"http://{listen['host']}:{listen['ollama_port']}" if listen.get("ollama_port") else base
    ab = health["active_backend"]
    up = health["upstream"]
    if ab["mode"] == "aichat_pow":
        backend_line = f"{up['url']} (free SHA-256 PoW, {up['live_workers']} live workers, default {ab['model']})"
    else:
        backend_line = f"{ab['url']} ({ab['mode']}, $0 local, model {ab['model']})"
    extra_ollama = f" (+ Ollama port {ollama_base})" if listen.get("ollama_port") else ""
    lines = [
        "",
        f"aichat.fyi universal desktop proxy v{PROXY_VERSION}",
        f"Listen:    {base}{extra_ollama}",
        f"Backend:   {backend_line}",
        "Protocols: OpenAI (/v1) | Anthropic (/v1/messages) | OpenRouter (/openrouter/v1, /api/v1) | Ollama (/api/*)",
        "",
        "Copy-paste setup:",
        f"  Claude Code:  ANTHROPIC_BASE_URL={base} ANTHROPIC_API_KEY=aichat claude",
        f"  OpenAI apps:  OPENAI_BASE_URL={base}/v1 OPENAI_API_KEY=aichat",
        f"  Codex CLI:    OPENAI_BASE_URL={base}/v1 OPENAI_API_KEY=aichat codex",
        f"  Aider:        OPENAI_API_BASE={base}/v1 OPENAI_API_KEY=aichat aider --model openai/aichat/auto",
        f"  OpenRouter:   OPENROUTER_BASE_URL={base}/openrouter/v1",
        f"  Ollama:       OLLAMA_HOST={ollama_base}",
        f"  Health check: curl -s {base}/health",
        "",
    ]
    sys.stdout.write("\n".join(lines))
    sys.stdout.flush()


class ProxyRequestError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code


def _holosol_token(headers: dict[str, str], *, allow_env: bool = False) -> str:
    lower = {k.lower(): v.strip() for k, v in headers.items()}
    if lower.get("x-holosol-session"):
        return lower["x-holosol-session"]
    for token in (_extract_bearer(lower.get("authorization")), lower.get("x-api-key", ""), lower.get("x-openrouter-key", "")):
        if token.startswith("hs_"):
            return token
    return (get_holosol_api_key() or "") if allow_env else ""


def _model_key(name: str) -> str:
    return name.strip().lower().removesuffix(":latest")


class UniversalDesktopProxyServer:
    """Thread-safe universal localhost proxy speaking OpenAI, Anthropic, OpenRouter, and Ollama."""

    def __init__(
        self,
        *,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        ollama_port: int | None = None,
        upstream_url: str | None = None,
        local_url: str | None = None,
        local_enabled: bool = True,
        local_ports: tuple[int, ...] | list[int] = DEFAULT_LOCAL_PORTS,
        fallback_mode: str = "auto",
        default_model: str = "",
        quiet: bool = False,
    ) -> None:
        self.host = host
        self.port = int(port)
        self.ollama_port = int(ollama_port) if ollama_port else None
        self.upstream_url = (
            upstream_url
            or os.environ.get("AICHAT_UPSTREAM_URL")
            or os.environ.get("AICHAT_BASE_URL")
            or DEFAULT_UPSTREAM
        ).rstrip("/")
        self.local_url_override = (local_url or "").rstrip("/")
        self.local_enabled = bool(local_enabled)
        self.local_ports = tuple(int(p) for p in local_ports)
        self.fallback_mode = (fallback_mode or "auto").strip().lower()
        self.default_model_override = (default_model or "").strip()
        self.quiet = bool(quiet)

        self.bound_port: int = self.port
        self.bound_ollama_port: int | None = self.ollama_port
        self._main_srv: ThreadingHTTPServer | None = None
        self._ollama_srv: ThreadingHTTPServer | None = None
        self._threads: list[threading.Thread] = []
        self._lock = threading.Lock()

        self._local_state: dict[str, Any] = {
            "checked_at": 0.0,
            "found": False,
            "url": None,
            "kind": None,
            "models": [],
            "probed_ports": [],
        }
        self._upstream_state: dict[str, Any] = {
            "checked_at": 0.0,
            "reachable": False,
            "service": None,
            "live_workers": 0,
            "models": [],
            "default_model": "",
        }

    def _self_ports(self) -> set[int]:
        ports: set[int] = set()
        if self.bound_port > 0:
            ports.add(self.bound_port)
        if self.bound_ollama_port and self.bound_ollama_port > 0:
            ports.add(self.bound_ollama_port)
        return ports

    def detect_local_backend(self, force: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        if not self.local_enabled:
            with self._lock:
                self._local_state = {
                    "checked_at": now,
                    "found": False,
                    "url": None,
                    "kind": None,
                    "models": [],
                    "probed_ports": [],
                }
                return dict(self._local_state)
        with self._lock:
            if not force and self._local_state["checked_at"] > 0 and (now - self._local_state["checked_at"]) < 15.0:
                return dict(self._local_state)

        self_ports = self._self_ports()
        candidates: list[tuple[str, int | None]] = []
        probed_ports: list[int] = []
        if self.local_url_override:
            candidates.append((self.local_url_override, None))
        else:
            for p in self.local_ports:
                if p <= 0 or p in self_ports:
                    continue
                probed_ports.append(p)
                candidates.append((f"http://127.0.0.1:{p}", p))

        def _probe(item: tuple[str, int | None]) -> dict[str, Any] | None:
            url, port_num = item
            ok_h, _, hj = _get_json_quick(f"{url}/health", timeout=0.4)
            if ok_h and isinstance(hj, dict) and hj.get("service") == PROXY_SERVICE:
                return None
            ok_m, _, mj = _get_json_quick(f"{url}/v1/models", timeout=0.5)
            if ok_m and isinstance(mj, dict) and isinstance(mj.get("data"), list):
                ids = [str(x.get("id") or "") for x in mj["data"] if isinstance(x, dict) and x.get("id")]
                kind = "local_ollama" if port_num == 11434 else "local_llama"
                return {"url": url, "kind": kind, "models": ids}
            ok_t, _, tj = _get_json_quick(f"{url}/api/tags", timeout=0.5)
            if ok_t and isinstance(tj, dict) and isinstance(tj.get("models"), list):
                ids = [
                    str(x.get("model") or x.get("name") or "")
                    for x in tj["models"]
                    if isinstance(x, dict) and (x.get("model") or x.get("name"))
                ]
                return {"url": url, "kind": "local_ollama", "models": ids}
            if ok_h and isinstance(hj, dict) and (hj.get("status") == "ok" or hj.get("ok") is True):
                return {"url": url, "kind": "local_llama", "models": []}
            return None

        winner: dict[str, Any] | None = None
        if candidates:
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(candidates)) as ex:
                for res in ex.map(_probe, candidates):
                    if res is not None:
                        winner = res
                        break

        state = {
            "checked_at": now,
            "found": winner is not None,
            "url": winner["url"] if winner else None,
            "kind": winner["kind"] if winner else None,
            "models": list(winner["models"]) if winner else [],
            "probed_ports": probed_ports,
        }
        with self._lock:
            self._local_state = state
        return dict(state)

    def refresh_upstream_state(self, force: bool = False, *, community: bool = False) -> dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if not community and not force and self._upstream_state["checked_at"] > 0 and (now - self._upstream_state["checked_at"]) < 5.0:
                return dict(self._upstream_state)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f_h = ex.submit(_get_json_quick, f"{self.upstream_url}/health", 2.5)
            query = "?community=1" if community else ""
            f_m = ex.submit(_get_json_quick, f"{self.upstream_url}/v1/models{query}", 2.5)
            ok_h, _, hj = f_h.result()
            ok_m, _, mj = f_m.result()

        confirmed = community and ok_m and isinstance(mj, dict) and mj.get("community") is True
        models = mj["data"] if (ok_m and isinstance(mj, dict) and isinstance(mj.get("data"), list)) else []
        models = [m for m in models if isinstance(m, dict) and isinstance(m.get("id"), str) and m["id"]]
        if not confirmed:
            models = [dict(m, live_workers=0, recommended=False) if m.get("requires_community_consent") else m for m in models]
        live_models = [m for m in models if int(m.get("live_workers") or 0) > 0 and not m.get("is_alias")]
        selected = next((m for m in live_models if m.get("recommended")), live_models[0] if live_models else None)
        default_model = selected["id"] if selected else ""
        if self.default_model_override:
            override = SHORT_MODEL_ALIASES.get(_model_key(self.default_model_override), self.default_model_override)
            default_model = next((m["id"] for m in live_models if _model_key(m["id"]) == _model_key(override)), "")
        pool = hj.get("pool") if (ok_h and isinstance(hj, dict) and isinstance(hj.get("pool"), dict)) else {}
        # Connected sockets include probationary and unconsented providers.
        # Trust the live model list on legacy gateways lacking routable counts.
        live_workers = sum(int(x.get("live_workers") or 0) for x in live_models)
        count = "routable_workers_with_consent" if confirmed else "routable_workers"
        if live_workers and count in pool:
            live_workers = min(live_workers, int(pool[count] or 0) + int(pool.get("http_upstreams") or 0))

        state = {
            "checked_at": now,
            "community": confirmed,
            "reachable": bool(ok_h or ok_m),
            "service": hj.get("service") if (ok_h and isinstance(hj, dict)) else None,
            "live_workers": live_workers,
            "models": models,
            "default_model": default_model,
        }
        # Discovery with consent is request-local; it can never populate the
        # default cache used by another request or a concurrent client.
        if not community:
            with self._lock:
                self._upstream_state = state
        return dict(state)

    def _request_catalog(self, community: bool) -> dict[str, Any]:
        if community is True:
            return self.refresh_upstream_state(community=True)
        return self.refresh_upstream_state(force=False)

    def build_catalog(self, include_offline: bool = False, *, upstream: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        now = int(time.time())
        local, up = self._local_state, upstream if upstream is not None else self._upstream_state
        by_id: dict[str, dict[str, Any]] = {}
        if local.get("found"):
            for name in local.get("models") or []:
                by_id[_model_key(name)] = {
                    "object": "model", "id": name, "name": name, "created": now, "owned_by": "local",
                    "context_length": None, "live_workers": 1, "available": True, "availability": "live",
                    "backend": local["kind"], "description": "Local inference without a hosted fee.",
                    "pricing": {"prompt": "0", "completion": "0", "request": "0"},
                }
        registered = {m["id"]: dict(m, live_workers=0) for m in DEFAULT_CATALOG}
        for remote in up.get("models") or []:
            name = remote["id"]
            registered[name] = {**registered.get(name, {}), **remote}

        for name, row in registered.items():
            if _model_key(name) in by_id or _model_key(name) in AUTO_ALIASES:
                continue
            available = int(row.get("live_workers") or 0) > 0
            if not available and not include_offline:
                continue
            by_id[_model_key(name)] = {
                **row,
                "object": "model", "id": name, "name": row.get("name") or name,
                "created": row.get("created") or now, "owned_by": row.get("owned_by") or "staccs",
                "context_length": row.get("context_length"), "backend": "aichat",
                "available": available, "availability": "live" if available else "offline" if up["reachable"] else "unknown",
                "free_max_tokens": row.get("free_max_tokens", 512),
                "prepaid_max_tokens": row.get("prepaid_max_tokens", 512),
                "pricing": row.get("pricing") or {"prompt": "0", "completion": "0", "request": "0.0001"},
                "free_tier": row.get("free_tier") or {"method": "micro_pow", "price_usd": "0", "max_tokens": 512},
            }
        default = (local.get("models") or [None])[0] if local.get("found") else None
        selected = by_id.get(_model_key(default or up.get("default_model") or ""))
        if selected and selected["available"]:
            for alias in ("aichat/auto", "openrouter/auto"):
                by_id[alias] = {
                    **selected, "id": alias, "name": alias, "canonical_slug": alias,
                    "alias_for": selected["id"], "is_alias": True,
                    "description": "Use a local model first, then a live hosted worker.",
                }
        return list(by_id.values())

    def _to_openrouter_model(self, m: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": m["id"],
            "canonical_slug": m.get("canonical_slug") or m["id"].lower(),
            "name": m.get("name") or m["id"],
            "created": int(m.get("created") or time.time()),
            "description": m.get("description") or "Zero-cost local or free PoW model via aichat.fyi desktop proxy.",
            "context_length": m.get("context_length"),
            "architecture": {
                "modality": "text+image->text",
                "input_modalities": ["text", "image"],
                "output_modalities": ["text"],
                "tokenizer": "DeepSeek" if m.get("family") == "deepseek" else "Qwen",
                "instruct_type": "chatml",
            },
            "pricing": m["pricing"],
            **{key: m[key] for key in ("availability", "available", "live_workers", "free_max_tokens",
                                       "prepaid_max_tokens", "free_tier", "is_alias", "alias_for", "quant") if key in m},
            "top_provider": {
                "context_length": m.get("context_length"),
                "max_completion_tokens": m.get("prepaid_max_tokens"),
                "is_moderated": False,
            },
            "supported_parameters": [
                "max_tokens",
                "temperature",
                "top_p",
                "stop",
                "tools",
                "tool_choice",
                "response_format",
                "stream",
            ],
        }

    def _to_ollama_tag(self, m: dict[str, Any]) -> dict[str, Any]:
        mid = str(m["id"])
        name = mid if ":" in mid else f"{mid}:latest"
        size_bytes = round(float(m.get("gguf_size_gib") or 0) * (1024**3))
        fam = str(m.get("family") or "")
        return {
            "name": name,
            "model": mid,
            "modified_at": m.get("modified_at"),
            "size": size_bytes,
            "digest": m.get("digest", ""),
            "availability": m["availability"],
            "live_workers": m["live_workers"],
            "details": {
                "parent_model": "",
                "format": "gguf",
                "family": fam,
                "families": [fam],
                "parameter_size": str(m.get("parameter_size") or ""),
                "quantization_level": str(m.get("quant") or ""),
            },
        }

    def _resolve_byok(self, requested_model: str, req_headers: dict[str, str]) -> dict[str, str] | None:
        if self.fallback_mode == "none":
            return None
        hdrs = {k.lower(): v for k, v in req_headers.items()}
        bearer = _extract_bearer(hdrs.get("authorization"))
        hdr_or = _clean_key(hdrs.get("x-openrouter-key")) or (bearer if _is_real_openrouter_key(bearer) else "")
        hdr_ant = (
            _clean_key(hdrs.get("x-api-key"))
            if _is_real_anthropic_key(hdrs.get("x-api-key"))
            else (bearer if _is_real_anthropic_key(bearer) else "")
        )
        hdr_oai = bearer if _is_real_openai_key(bearer) else ""

        env_or = _clean_key(os.environ.get("OPENROUTER_API_KEY"))
        env_ant = _clean_key(os.environ.get("ANTHROPIC_API_KEY")) if _is_real_anthropic_key(os.environ.get("ANTHROPIC_API_KEY")) else ""
        env_oai = _clean_key(os.environ.get("OPENAI_API_KEY")) if _is_real_openai_key(os.environ.get("OPENAI_API_KEY")) else ""

        low = (requested_model or "").strip().lower()
        frontier = is_frontier_model_name(requested_model, self._local_state.get("models"))
        if not _is_real_openrouter_key(hdr_or):
            hdr_or = ""
        if not _is_real_openrouter_key(env_or):
            env_or = ""

        if hdr_or and (frontier or low == "openrouter/auto"):
            return {"kind": "byok_openrouter", "url": "https://openrouter.ai/api/v1/chat/completions", "api_key": hdr_or, "model": requested_model}
        if not frontier:
            return None
        if self.fallback_mode == "openrouter" and (hdr_or or env_or):
            return {"kind": "byok_openrouter", "url": "https://openrouter.ai/api/v1/chat/completions", "api_key": hdr_or or env_or, "model": requested_model}
        if low.startswith(("claude", "anthropic/")) and (hdr_ant or env_ant):
            m = requested_model[len("anthropic/") :] if low.startswith("anthropic/") else requested_model
            return {"kind": "byok_anthropic", "url": "https://api.anthropic.com/v1/messages", "api_key": hdr_ant or env_ant, "model": m}
        if low.startswith(("gpt-", "chatgpt-", "o1", "o3", "o4", "openai/")) and (hdr_oai or env_oai):
            m = requested_model[len("openai/") :] if low.startswith("openai/") else requested_model
            return {"kind": "byok_openai", "url": "https://api.openai.com/v1/chat/completions", "api_key": hdr_oai or env_oai, "model": m}
        if env_or:
            return {"kind": "byok_openrouter", "url": "https://openrouter.ai/api/v1/chat/completions", "api_key": env_or, "model": requested_model}
        return None

    def _resolve_target_model(self, requested_model: str, backend_kind: str, *, upstream: dict[str, Any] | None = None) -> str:
        key = _model_key(requested_model)
        canonical = _model_key(SHORT_MODEL_ALIASES.get(key, key))
        if backend_kind in ("local_llama", "local_ollama"):
            local_models = self._local_state.get("models") or []
            if key in AUTO_ALIASES:
                return local_models[0] if local_models else ""
            return next((m for m in local_models if _model_key(m) in (key, canonical)), "")

        if key in AUTO_ALIASES:
            target = (upstream if upstream is not None else self._upstream_state).get("default_model")
            if target:
                return target
            raise ProxyRequestError(503, "model_unavailable", "No live model is available. Check /v1/models.")
        for model in self.build_catalog(include_offline=True, upstream=upstream):
            if _model_key(model["id"]) not in (key, canonical):
                continue
            if model["available"] and model["backend"] == "aichat":
                return model["id"]
            raise ProxyRequestError(503, "model_unavailable", "Requested model is offline. Choose a live ID from /v1/models.")
        raise ProxyRequestError(404, "model_not_found", "Unknown model. Use a live ID from /v1/models or a supported provider key.")

    def _fetch_pow_challenge(self) -> dict[str, Any]:
        ok, status, data = _get_json_quick(f"{self.upstream_url}/v1/pow-challenge", timeout=5.0)
        if not ok or not isinstance(data, dict) or not data.get("challenge"):
            raise RuntimeError(f"Failed to fetch PoW challenge from {self.upstream_url}/v1/pow-challenge (status {status})")
        return data

    def _post_chat_once(
        self, url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float = 120.0
    ) -> tuple[bool, int, http.client.HTTPConnection | None, http.client.HTTPResponse | None, str]:
        conn, target = _http_open(url, timeout=timeout)
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            conn.request("POST", target, body=body_bytes, headers=headers)
            resp = conn.getresponse()
            if 200 <= resp.status < 300:
                return True, resp.status, conn, resp, ""
            err_text = resp.read().decode("utf-8", errors="replace")
            conn.close()
            return False, resp.status, None, None, err_text
        except Exception:
            try:
                conn.close()
            except Exception:  # noqa: BLE001
                pass
            raise

    def _post_with_vision_fallback(
        self, url: str, payload: dict[str, Any], headers: dict[str, str]
    ) -> tuple[bool, int, http.client.HTTPConnection | None, http.client.HTTPResponse | None, str, bool]:
        ok, status, conn, resp, err_text = self._post_chat_once(url, payload, headers)
        if ok:
            return True, status, conn, resp, "", False
        if "X-Holosol-Session" not in headers and _has_multimodal_images(payload.get("messages") or []) and status in (400, 422, 500, 502):
            flat = dict(payload)
            flat["messages"] = _flatten_messages_to_text(payload["messages"])
            retry_hdrs = dict(headers)
            if "X-Qwencoin-Work" in retry_hdrs and url.startswith(self.upstream_url):
                try:
                    ch = self._fetch_pow_challenge()
                    retry_hdrs["X-Qwencoin-Work"] = solve_pow_stamp(str(ch["challenge"]), int(ch.get("bits") or 12))["header"]
                except Exception:  # noqa: BLE001
                    pass
            ok2, st2, c2, r2, err2 = self._post_chat_once(url, flat, retry_hdrs)
            return ok2, st2, c2, r2, err2, True
        return False, status, None, None, err_text, False

    def dispatch_openai_chat(
        self, openai_req: dict[str, Any], req_headers: dict[str, str], *,
        thinking: bool | None = None, community: bool = False,
    ) -> tuple[Iterator[dict[str, Any]], str, str, bool]:
        self.detect_local_backend(force=False)

        hdrs_low = {k.lower(): v for k, v in req_headers.items()}
        accept_hdr = "text/event-stream" if openai_req.get("stream") else "application/json"

        # 1. BYOK frontier fallback (keys never stored)
        byok = self._resolve_byok(str(openai_req.get("model") or ""), hdrs_low)
        if byok and byok["kind"] in ("byok_openrouter", "byok_openai"):
            fwd = {
                "Content-Type": "application/json",
                "Accept": accept_hdr,
                "Authorization": f"Bearer {byok['api_key']}",
                "User-Agent": USER_AGENT,
            }
            if byok["kind"] == "byok_openrouter":
                fwd["HTTP-Referer"] = hdrs_low.get("http-referer") or "https://aichat.fyi"
                fwd["X-Title"] = hdrs_low.get("x-title") or "aichat.fyi Desktop Proxy"
            payload = dict(openai_req, model=byok["model"])
            ok, st, conn, resp, err = self._post_chat_once(byok["url"], payload, fwd)
            if not ok or conn is None or resp is None:
                raise RuntimeError(f"{byok['kind']}_http_{st}: {err[:400]}")
            return _iter_openai_events(conn, resp), byok["kind"], byok["model"], False

        if thinking is None:
            thinking = thinking_preference(openai_req)

        # 2. Local llama-server / Ollama ($0 local weights)
        lkind = str(self._local_state.get("kind") or "local_llama")
        lmodel = self._resolve_target_model(str(openai_req.get("model") or ""), lkind)
        if lmodel and self._local_state.get("found") and self._local_state.get("url"):
            lpayload = dict(openai_req, model=lmodel)
            local_thinking = thinking_for_model(lmodel, thinking)
            if local_thinking is not None:
                lpayload["chat_template_kwargs"] = {"enable_thinking": local_thinking}
            try:
                ok, _st, conn, resp, _err, vfb = self._post_with_vision_fallback(
                    f"{self._local_state['url']}/v1/chat/completions",
                    lpayload,
                    {"Content-Type": "application/json", "Accept": accept_hdr, "User-Agent": USER_AGENT},
                )
                if ok and conn is not None and resp is not None:
                    return _iter_openai_events(conn, resp), lkind, lmodel, vfb
            except Exception:  # noqa: BLE001
                with self._lock:
                    self._local_state["checked_at"] = 0.0
                    self._local_state["found"] = False

        # 3. Hosted https://aichat.fyi with transparent SHA-256 PoW
        upstream = self._request_catalog(community)
        tmodel = self._resolve_target_model(str(openai_req.get("model") or ""), "aichat_pow", upstream=upstream)
        hpayload = dict(openai_req, model=tmodel)
        hpayload.pop("community", None)
        if community is True and upstream.get("community") is True:
            hpayload["community"] = True
        hosted_thinking = thinking_for_model(tmodel, thinking)
        if hosted_thinking is not None:
            hpayload["chat_template_kwargs"] = {"enable_thinking": hosted_thinking}
        base_hdrs: dict[str, str] = {
            "Content-Type": "application/json",
            "Accept": accept_hdr,
            "User-Agent": USER_AGENT,
        }
        caller_auth = hdrs_low.get("authorization", "").strip()
        caller_pow = hdrs_low.get("x-qwencoin-work", "").strip()
        caller_pre = hdrs_low.get("x-aichat-preimage", "").strip()
        caller_ptok = (hdrs_low.get("x-payment-token") or hdrs_low.get("x-aichat-payment-token") or "").strip()
        trusted_host = self.upstream_url == DEFAULT_UPSTREAM
        caller_hs = _holosol_token(hdrs_low, allow_env=trusted_host and not (caller_pow or caller_ptok or caller_pre))
        if caller_hs and not trusted_host:
            raise ProxyRequestError(400, "untrusted_upstream", "Holosol keys require https://aichat.fyi as the upstream.")
        if caller_hs and not re.fullmatch(r"hs_[A-Za-z0-9_-]{8,80}", caller_hs):
            raise ProxyRequestError(400, "invalid_key", "Invalid Holosol session format.")
        if caller_auth.lower().startswith(("l402 ", "lsat ")):
            base_hdrs["Authorization"] = caller_auth
        elif caller_hs:
            base_hdrs["X-Holosol-Session"] = caller_hs
        if caller_pre:
            base_hdrs["X-Aichat-Preimage"] = caller_pre
        if caller_ptok:
            base_hdrs["X-Payment-Token"] = caller_ptok

        has_auth = bool(caller_hs or base_hdrs.get("Authorization") or caller_pow or caller_pre or caller_ptok)
        if caller_pow:
            base_hdrs["X-Qwencoin-Work"] = caller_pow
        elif not has_auth:
            ch = self._fetch_pow_challenge()
            base_hdrs["X-Qwencoin-Work"] = solve_pow_stamp(str(ch["challenge"]), int(ch.get("bits") or 12))["header"]

        ok, st, conn, resp, err, vfb = self._post_with_vision_fallback(
            f"{self.upstream_url}/v1/chat/completions", hpayload, base_hdrs
        )
        if not ok and st == 402 and not has_auth:
            try:
                p402 = json.loads(err)
                ch402 = p402.get("pow_challenge") if isinstance(p402, dict) else None
                if isinstance(ch402, dict) and ch402.get("challenge"):
                    retry_hdrs = dict(base_hdrs)
                    retry_hdrs["X-Qwencoin-Work"] = solve_pow_stamp(
                        str(ch402["challenge"]), int(ch402.get("bits") or 12)
                    )["header"]
                    ok, st, conn, resp, err, vfb = self._post_with_vision_fallback(
                        f"{self.upstream_url}/v1/chat/completions", hpayload, retry_hdrs
                    )
            except Exception:  # noqa: BLE001
                pass

        if not ok or conn is None or resp is None:
            if caller_hs:
                raise ProxyRequestError(st if 400 <= st < 600 else 502, "hosted_request_failed",
                                        "Hosted request failed. Check your Holosol key and remaining credits.")
            raise RuntimeError(f"upstream_http_{st}: {err[:400]}")
        backend = "aichat_holosol" if "X-Holosol-Session" in base_hdrs else "aichat_pow"
        return _iter_openai_events(conn, resp), backend, tmodel, vfb

    def build_health_payload(self, force_refresh: bool = False) -> dict[str, Any]:
        local = self.detect_local_backend(force=force_refresh)
        up = self.refresh_upstream_state(force=force_refresh)
        base_url = f"http://{self.host}:{self.bound_port}"
        configured = self.upstream_url == DEFAULT_UPSTREAM and bool(get_holosol_api_key())
        active_mode = local["kind"] if local["found"] else "aichat_holosol" if configured else "aichat_pow"
        active_url = local["url"] if local["found"] else self.upstream_url
        active_model = local["models"][0] if (local["found"] and local["models"]) else up["default_model"]
        return {
            "ok": True,
            "service": PROXY_SERVICE,
            "version": PROXY_VERSION,
            "listen": {
                "host": self.host,
                "port": self.bound_port,
                "ollama_port": self.bound_ollama_port,
                "base_url": base_url,
            },
            "active_backend": {
                "mode": active_mode,
                "url": active_url,
                "cost": "$0 local" if local["found"] else "2 Holosol credits" if configured else "$0 free SHA-256 PoW",
                "available": bool(active_model),
                "model": active_model,
            },
            "local_detection": {
                "enabled": self.local_enabled,
                "found": local["found"],
                "url": local["url"],
                "kind": local["kind"],
                "models": local["models"],
                "probed_ports": local["probed_ports"],
            },
            "upstream": {
                "url": self.upstream_url,
                "reachable": up["reachable"],
                "service": up["service"],
                "live_workers": up["live_workers"],
                "models_count": sum(1 for m in up["models"] if int(m.get("live_workers") or 0) > 0),
                "default_model": up["default_model"],
            },
            "byok_fallback": {
                "mode": self.fallback_mode,
                "env_configured": {
                    "openrouter": bool(_clean_key(os.environ.get("OPENROUTER_API_KEY"))),
                    "anthropic": _is_real_anthropic_key(os.environ.get("ANTHROPIC_API_KEY")),
                    "openai": _is_real_openai_key(os.environ.get("OPENAI_API_KEY")),
                    "holosol": bool(get_holosol_api_key()),
                },
            },
            "holosol": {
                "solana_rpc": DEFAULT_SOLANA_RPC_URL,
                "evm_rpc_template": HOLOSOL_EVM_RPC_TEMPLATE,
                "trial_key_url": HOLOSOL_TRIAL_KEY_URL,
                "api_key_configured": bool(get_holosol_api_key()),
            },
            "protocols": {
                "openai": f"{base_url}/v1",
                "anthropic": base_url,
                "openrouter": f"{base_url}/openrouter/v1",
                "openrouter_api": f"{base_url}/api/v1",
                "ollama": f"http://{self.host}:{self.bound_ollama_port}" if self.bound_ollama_port else base_url,
            },
        }

    def _make_handler(self, *, is_ollama_listener: bool) -> type[BaseHTTPRequestHandler]:
        engine = self

        class ProxyHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt: str, *args: Any) -> None:
                if not engine.quiet:
                    sys.stderr.write(f"[aichat-proxy] {fmt % args}\n")
                    sys.stderr.flush()

            def _send_cors(self, extra: dict[str, str] | None = None) -> None:
                self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header("Access-Control-Allow-Methods", "GET, HEAD, POST, OPTIONS")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Accept, Authorization, x-api-key, anthropic-version, anthropic-beta, HTTP-Referer, X-Title, X-OpenRouter-Key, X-OpenAI-Key, X-Holosol-Session, X-Qwencoin-Work, X-Aichat-Preimage, X-Payment-Token, X-Aichat-Payment-Token",
                )
                self.send_header(
                    "Access-Control-Expose-Headers",
                    "X-Aichat-Proxy, X-Aichat-Backend, X-Aichat-Model, X-Aichat-Vision, anthropic-version, request-id",
                )
                self.send_header("X-Aichat-Proxy", PROXY_VERSION)
                for k, v in (extra or {}).items():
                    self.send_header(k, v)

            def _send_json(self, code: int, obj: Any, extra: dict[str, str] | None = None) -> None:
                body = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(code)
                self._send_cors(extra)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                    self.wfile.flush()

            def _send_text(
                self, code: int, text: str, content_type: str = "text/plain; charset=utf-8", extra: dict[str, str] | None = None
            ) -> None:
                body = text.encode("utf-8")
                self.send_response(code)
                self._send_cors(extra)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(body)
                    self.wfile.flush()

            def _read_json(self) -> tuple[dict[str, Any] | None, int, str]:
                try:
                    clen = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    return None, 400, "invalid_content_length"
                if clen < 0 or clen > MAX_BODY_BYTES:
                    return None, 413, "payload_too_large"
                raw = self.rfile.read(clen) if clen else b"{}"
                try:
                    parsed = json.loads(raw.decode("utf-8"))
                except json.JSONDecodeError:
                    return None, 400, "invalid_json"
                if not isinstance(parsed, dict):
                    return None, 400, "json_object_required"
                return parsed, 200, ""

            def _req_headers_dict(self) -> dict[str, str]:
                return {k: v for k, v in self.headers.items()}

            def do_OPTIONS(self) -> None:
                self.send_response(204)
                self._send_cors()
                self.send_header("Content-Length", "0")
                self.send_header("Connection", "close")
                self.end_headers()

            def do_HEAD(self) -> None:
                self.do_GET()

            def do_GET(self) -> None:
                parsed = urllib.parse.urlparse(self.path)
                path = parsed.path.rstrip("/") or "/"
                qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

                if path == "/":
                    ua = str(self.headers.get("User-Agent") or "").lower()
                    acc = str(self.headers.get("Accept") or "").lower()
                    if is_ollama_listener or "ollama" in ua or ("text/plain" in acc and "application/json" not in acc):
                        self._send_text(200, "Ollama is running")
                        return
                    h = engine.build_health_payload(force_refresh=False)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "service": PROXY_SERVICE,
                            "version": PROXY_VERSION,
                            "message": "Ollama is running",
                            "active_backend": h["active_backend"],
                            "protocols": h["protocols"],
                        },
                    )
                    return

                if path == "/health":
                    force = qs.get("refresh", ["0"])[0] == "1"
                    self._send_json(200, engine.build_health_payload(force_refresh=force))
                    return

                if path in ("/api/v1/key", "/openrouter/v1/key"):
                    headers = {k.lower(): v for k, v in self.headers.items()}
                    token = _holosol_token(headers, allow_env=engine.upstream_url == DEFAULT_UPSTREAM)
                    byok = _is_real_openrouter_key(headers.get("x-openrouter-key") or _extract_bearer(headers.get("authorization")))
                    self._send_json(200, {"data": {
                        "label": "holosol-key-unverified" if token else "openrouter-byok" if byok else "aichat-desktop-proxy",
                        "usage": None, "limit": None, "limit_remaining": None, "rate_limit": None,
                        "is_free_tier": not token and not byok, "verified": False, "byok_detected": byok,
                        "holosol_key_detected": bool(re.fullmatch(r"hs_[A-Za-z0-9_-]{8,80}", token)),
                    }}, {"Cache-Control": "private, no-store"})
                    return
                if path == "/api/version":
                    self._send_json(200, {"version": "0.6.8-aichat-proxy"})
                    return

                match = re.fullmatch(r"/(?:api|openrouter)/v1/(models|endpoints|provider-models)(?:/(.+?)(/endpoints)?)?", path)
                if match or path in ("/v1/models", "/v1/catalog", "/models", "/api/tags", "/api/ps") or path.startswith("/v1/models/"):
                    engine.detect_local_backend(False)
                    upstream = engine._request_catalog(qs.get("community") in (["1"], ["true"]))
                    community = upstream.get("community") is True
                    include_offline = qs.get("include_offline") == ["1"] or path == "/v1/catalog"
                    endpoints = match and (match[1] == "endpoints" or match[3])
                    catalog = engine.build_catalog(include_offline=bool(include_offline or endpoints), upstream=upstream)
                    weights = [m for m in catalog if not m.get("is_alias")]
                    if path in ("/api/tags", "/api/ps"):
                        self._send_json(200, {"models": [
                            engine._to_ollama_tag(m) for m in weights if m["available"] or path == "/api/tags"
                        ]})
                        return
                    target = (match[2] if match else path.removeprefix("/v1/models/") if path.startswith("/v1/models/") else "")
                    if target:
                        name = _model_key(urllib.parse.unquote(target))
                        canonical = _model_key(SHORT_MODEL_ALIASES.get(name, name))
                        found = next((m for m in engine.build_catalog(True, upstream=upstream) if _model_key(m["id"]) in (name, canonical)), None)
                        if not found:
                            self._send_json(404, {"error": {"code": "model_not_found", "message": "Check /v1/models."}})
                            return
                        if not endpoints:
                            self._send_json(200, {"data": engine._to_openrouter_model(found)} if match else found)
                            return
                        weights = [found]
                    if endpoints:
                        health = engine.build_health_payload(False)
                        self._send_json(200, {"data": {
                            "active_backend": health["active_backend"],
                            "upstream": health["upstream"]["url"],
                            "models": [m["id"] for m in weights if m["available"]],
                            "endpoints": [{
                                "model_id": m["id"], "provider_name": m["backend"], "live_workers": m["live_workers"],
                                "availability": m["availability"], "status": 0 if m["available"] else -1,
                                "pricing": m["pricing"], "quantization": m.get("quant"),
                                "max_completion_tokens": m.get("prepaid_max_tokens"), "free_max_tokens": m.get("free_max_tokens"),
                            } for m in weights],
                        }})
                        return
                    if match:
                        data = [engine._to_openrouter_model(m) for m in (weights if match[1] == "provider-models" else catalog)]
                        self._send_json(200, {"community": community, "data": data, "catalog_url": "/v1/models?include_offline=1"})
                    else:
                        self._send_json(200, {"object": "list", "community": community, "data": catalog, "catalog_url": "/v1/models?include_offline=1"})
                    return

                self._send_json(404, {"error": {"message": f"Unknown route: GET {path}", "type": "not_found"}})

            def _relay_media(self, operation: str) -> None:
                # Stream audio and multipart requests intact. Never forward Holosol
                # or ambient provider credentials, and never retry a paid request.
                try:
                    length = int(self.headers.get("Content-Length") or "0")
                except ValueError:
                    length = -1
                if not 0 < length <= MAX_BODY_BYTES:
                    self._send_json(413 if length > MAX_BODY_BYTES else 400, {"error": {"message": "Invalid body size."}})
                    return
                bearer = _extract_bearer(self.headers.get("Authorization"))
                openai = self.headers.get("X-OpenAI-Key") or bearer
                router = self.headers.get("X-OpenRouter-Key") or bearer
                headers = {"Content-Type": self.headers.get("Content-Type") or "application/json",
                           "Accept": self.headers.get("Accept") or "*/*", "User-Agent": USER_AGENT}
                if engine.fallback_mode != "none" and _is_real_openai_key(openai):
                    root, backend = "https://api.openai.com/v1", "byok_openai"
                    headers["Authorization"] = "Bearer " + openai
                elif engine.fallback_mode != "none" and operation == "embeddings" and _is_real_openrouter_key(router):
                    root, backend = "https://openrouter.ai/api/v1", "byok_openrouter"
                    headers["Authorization"] = "Bearer " + router
                else:
                    local = engine.detect_local_backend()
                    url = local.get("url") or ""
                    parsed = urllib.parse.urlsplit(url)
                    if parsed.hostname not in ("127.0.0.1", "::1", "localhost") or parsed.scheme not in ("http", "https"):
                        self._send_json(501, {"error": {"code": "unsupported_operation",
                            "message": "Start a local OpenAI-compatible backend for this operation or supply a supported provider key."}})
                        return
                    root, backend = url + "/v1", str(local["kind"])
                conn, target = _http_open(root + "/" + operation)
                try:
                    conn.request("POST", target, body=self.rfile.read(length), headers=headers)
                    resp = conn.getresponse()
                    if backend.startswith("local_") and resp.status in (404, 405, 501):
                        self._send_json(501, {"error": {"code": "unsupported_operation",
                            "message": "The selected local backend does not support this operation."}})
                        return
                    self.send_response(resp.status)
                    self._send_cors({"X-Aichat-Backend": backend})
                    self.send_header("Content-Type", resp.getheader("Content-Type") or "application/octet-stream")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    while chunk := resp.read(65536):
                        self.wfile.write(chunk)
                finally:
                    conn.close()

            def do_POST(self) -> None:
                path = urllib.parse.urlparse(self.path).path.rstrip("/") or "/"
                media = re.fullmatch(r"/(?:api/|openrouter/)?v1/(embeddings|images/generations|audio/(?:speech|transcriptions|translations))", path)
                if media:
                    try:
                        self._relay_media(media[1])
                    except (OSError, http.client.HTTPException):
                        self._send_json(502, {"error": {"message": "Media backend unavailable."}})
                    return
                body, status_code, err = self._read_json()
                if body is None:
                    self._send_json(status_code, {"error": {"message": err, "type": "invalid_request_error"}})
                    return

                hdrs = self._req_headers_dict()
                try:
                    if path in ("/v1/chat/completions", "/chat/completions", "/api/v1/chat/completions", "/openrouter/v1/chat/completions"):
                        self._handle_openai_chat(body, hdrs)
                    elif path == "/v1/responses":
                        self._handle_openai_responses(body, hdrs)
                    elif path in ("/v1/messages", "/messages"):
                        self._handle_anthropic_messages(body, hdrs)
                    elif path in ("/v1/messages/count_tokens", "/messages/count_tokens"):
                        self._handle_anthropic_count_tokens(body, hdrs)
                    elif path == "/api/show":
                        self._handle_ollama_show(body)
                    elif path == "/api/chat":
                        self._handle_ollama_chat(body, hdrs)
                    elif path == "/api/generate":
                        self._handle_ollama_generate(body, hdrs)
                    else:
                        self._send_json(404, {"error": {"message": f"Unknown route: POST {path}", "type": "not_found"}})
                except ProxyRequestError as exc:
                    self._send_json(exc.status, {"type": "error", "error": {"code": exc.code, "message": str(exc)}})
                except Exception as exc:  # noqa: BLE001
                    msg = str(exc)
                    if path in ("/v1/messages", "/messages"):
                        self._send_json(
                            502,
                            {"type": "error", "error": {"type": "api_error", "message": msg}},
                            {"anthropic-version": str(self.headers.get("anthropic-version") or "2023-06-01")},
                        )
                    elif path in ("/api/chat", "/api/generate", "/api/show"):
                        self._send_json(502, {"error": msg})
                    else:
                        self._send_json(502, {"error": {"message": msg, "type": "upstream_error"}})

            def _collect_events(self, ev_iter: Iterator[dict[str, Any]], prompt_est: int) -> dict[str, Any]:
                text_parts: list[str] = []
                think_parts: list[str] = []
                finish = "stop"
                usage = None
                tool_map: dict[int, dict[str, Any]] = {}
                for ev in ev_iter:
                    et = ev.get("type")
                    if et == "error":
                        return {"error": str(ev.get("error") or "upstream_error")}
                    if et == "thinking":
                        think_parts.append(str(ev.get("content") or ""))
                    elif et == "delta":
                        text_parts.append(str(ev.get("content") or ""))
                    elif et == "tool_call":
                        idx = int(ev.get("index") or 0)
                        cur = tool_map.setdefault(
                            idx,
                            {"id": ev.get("id") or f"call_{secrets.token_hex(6)}", "type": "function", "function": {"name": "", "arguments": ""}},
                        )
                        if ev.get("id"):
                            cur["id"] = str(ev["id"])
                        if ev.get("name"):
                            cur["function"]["name"] = str(ev["name"])
                        if ev.get("arguments_delta"):
                            cur["function"]["arguments"] += str(ev["arguments_delta"])
                    elif et == "done":
                        finish = str(ev.get("finish_reason") or "stop")
                        usage = ev.get("usage")
                tcalls = [tool_map[k] for k in sorted(tool_map)]
                if tcalls and finish == "stop":
                    finish = "tool_calls"
                text = "".join(text_parts)
                thinking = "".join(think_parts)
                comp_est = _est_tokens_text(text + thinking + (json.dumps(tcalls) if tcalls else ""))
                has_real_usage = isinstance(usage, dict) and (int(usage.get("prompt_tokens") or 0) > 0 or int(usage.get("completion_tokens") or 0) > 0)
                norm_usage = usage if has_real_usage else {
                    "prompt_tokens": prompt_est,
                    "completion_tokens": comp_est,
                    "total_tokens": prompt_est + comp_est,
                }
                return {"error": None, "text": text, "thinking": thinking, "tool_calls": tcalls, "finish_reason": finish, "usage": norm_usage}

            def _handle_openai_chat(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                raw_msgs = body.get("messages")
                if not isinstance(raw_msgs, list) or not raw_msgs:
                    self._send_json(400, {"error": {"message": "messages array is required", "type": "invalid_request_error"}})
                    return
                stream = bool(body.get("stream", False))
                msgs = normalize_openai_messages(raw_msgs)
                req: dict[str, Any] = {"model": str(body.get("model") or "aichat/auto"), "messages": msgs, "stream": stream}
                if isinstance(body.get("max_tokens"), (int, float)):
                    req["max_tokens"] = int(body["max_tokens"])
                elif isinstance(body.get("max_completion_tokens"), (int, float)):
                    req["max_tokens"] = int(body["max_completion_tokens"])
                for k in ("temperature", "top_p", "stop", "tools", "tool_choice", "response_format"):
                    if k in body and body[k] is not None:
                        req[k] = body[k]
                if stream and isinstance(body.get("stream_options"), dict):
                    req["stream_options"] = body["stream_options"]

                ev_iter, backend, rmodel, vfb = engine.dispatch_openai_chat(req, hdrs, thinking=thinking_preference(body), community=body.get("community") is True)
                cid = f"chatcmpl-aichat-{secrets.token_hex(8)}"
                created = int(time.time())
                extra = {
                    "X-Aichat-Backend": backend,
                    "X-Aichat-Model": rmodel,
                    "X-Aichat-Vision": "text-summary" if vfb else "passthrough",
                }
                prompt_est = estimate_prompt_tokens(msgs, req.get("tools"))

                if stream:
                    self.send_response(200)
                    self._send_cors(extra)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    include_usage = bool((body.get("stream_options") or {}).get("include_usage"))
                    sent_role = False
                    comp_chars = 0
                    final_finish = "stop"
                    final_usage = None
                    for ev in ev_iter:
                        et = ev.get("type")
                        if et == "error":
                            self.wfile.write(f"data: {json.dumps({'error': {'message': ev['error'], 'type': 'upstream_error'}})}\n\ndata: [DONE]\n\n".encode("utf-8"))
                            self.wfile.flush()
                            return
                        if et == "delta":
                            txt = str(ev.get("content") or "")
                            comp_chars += len(txt)
                            delta = {"content": txt} if sent_role else {"role": "assistant", "content": txt}
                            sent_role = True
                            chunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": rmodel, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
                            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False, separators=(',', ':'))}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        elif et == "tool_call":
                            tc_d: dict[str, Any] = {"index": int(ev.get("index") or 0), "function": {}}
                            if ev.get("id"):
                                tc_d["id"] = ev["id"]
                                tc_d["type"] = "function"
                            if ev.get("name"):
                                tc_d["function"]["name"] = ev["name"]
                            if ev.get("arguments_delta"):
                                tc_d["function"]["arguments"] = ev["arguments_delta"]
                            delta = {"tool_calls": [tc_d]} if sent_role else {"role": "assistant", "tool_calls": [tc_d]}
                            sent_role = True
                            chunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": rmodel, "choices": [{"index": 0, "delta": delta, "finish_reason": None}]}
                            self.wfile.write(f"data: {json.dumps(chunk, ensure_ascii=False, separators=(',', ':'))}\n\n".encode("utf-8"))
                            self.wfile.flush()
                        elif et == "done":
                            final_finish = str(ev.get("finish_reason") or "stop")
                            final_usage = ev.get("usage")
                    fin = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": rmodel, "choices": [{"index": 0, "delta": {}, "finish_reason": final_finish}]}
                    self.wfile.write(f"data: {json.dumps(fin, separators=(',', ':'))}\n\n".encode("utf-8"))
                    if include_usage:
                        comp_est = max(1, (comp_chars + 3) // 4)
                        has_real = isinstance(final_usage, dict) and (int(final_usage.get("prompt_tokens") or 0) > 0 or int(final_usage.get("completion_tokens") or 0) > 0)
                        u = final_usage if has_real else {"prompt_tokens": prompt_est, "completion_tokens": comp_est, "total_tokens": prompt_est + comp_est}
                        uchunk = {"id": cid, "object": "chat.completion.chunk", "created": created, "model": rmodel, "choices": [], "usage": u}
                        self.wfile.write(f"data: {json.dumps(uchunk, separators=(',', ':'))}\n\n".encode("utf-8"))
                    self.wfile.write(b"data: [DONE]\n\n")
                    self.wfile.flush()
                    return

                agg = self._collect_events(ev_iter, prompt_est)
                if agg.get("error"):
                    self._send_json(502, {"error": {"message": agg["error"], "type": "upstream_error"}}, extra)
                    return
                msg: dict[str, Any] = {"role": "assistant", "content": agg["text"]}
                if agg["thinking"]:
                    msg["reasoning_content"] = agg["thinking"]
                if agg["tool_calls"]:
                    msg["tool_calls"] = agg["tool_calls"]
                    if not msg["content"]:
                        msg["content"] = None
                self._send_json(
                    200,
                    {
                        "id": cid,
                        "object": "chat.completion",
                        "created": created,
                        "model": rmodel,
                        "choices": [{"index": 0, "message": msg, "finish_reason": agg["finish_reason"]}],
                        "usage": agg["usage"],
                    },
                    extra,
                )

            def _handle_openai_responses(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                req = responses_api_to_openai(body)
                if not req["messages"]:
                    self._send_json(400, {"error": {"message": "input is required", "type": "invalid_request_error"}})
                    return
                ev_iter, backend, rmodel, _vfb = engine.dispatch_openai_chat(req, hdrs, thinking=thinking_preference(body), community=body.get("community") is True)
                resp_id = f"resp_{secrets.token_hex(8)}"
                msg_id = f"msg_{secrets.token_hex(8)}"
                created_at = int(time.time())
                prompt_est = estimate_prompt_tokens(req["messages"], req.get("tools"))
                extra = {"X-Aichat-Backend": backend, "X-Aichat-Model": rmodel}

                if req.get("stream"):
                    self.send_response(200)
                    self._send_cors(extra)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()

                    def _wev(name: str, data: dict[str, Any]) -> None:
                        self.wfile.write(f"event: {name}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n".encode("utf-8"))
                        self.wfile.flush()

                    base_r = {"id": resp_id, "object": "response", "created_at": created_at, "status": "in_progress", "model": rmodel, "output": []}
                    _wev("response.created", {"type": "response.created", "response": base_r})
                    _wev("response.in_progress", {"type": "response.in_progress", "response": base_r})
                    _wev("response.output_item.added", {"type": "response.output_item.added", "output_index": 0, "item": {"id": msg_id, "type": "message", "status": "in_progress", "role": "assistant", "content": []}})
                    _wev("response.content_part.added", {"type": "response.content_part.added", "item_id": msg_id, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": "", "annotations": []}})
                    full_parts: list[str] = []
                    final_usage = None
                    for ev in ev_iter:
                        if ev.get("type") == "delta":
                            d = str(ev.get("content") or "")
                            full_parts.append(d)
                            _wev("response.output_text.delta", {"type": "response.output_text.delta", "item_id": msg_id, "output_index": 0, "content_index": 0, "delta": d})
                        elif ev.get("type") == "done":
                            final_usage = ev.get("usage")
                        elif ev.get("type") == "error":
                            _wev("error", {"type": "error", "message": ev["error"]})
                            return
                    full_text = "".join(full_parts)
                    out_est = _est_tokens_text(full_text)
                    u = {
                        "input_tokens": int((final_usage or {}).get("prompt_tokens") or prompt_est),
                        "output_tokens": int((final_usage or {}).get("completion_tokens") or out_est),
                        "total_tokens": int((final_usage or {}).get("total_tokens") or (prompt_est + out_est)),
                    }
                    done_item = {"id": msg_id, "type": "message", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": full_text, "annotations": []}]}
                    _wev("response.output_text.done", {"type": "response.output_text.done", "item_id": msg_id, "output_index": 0, "content_index": 0, "text": full_text})
                    _wev("response.content_part.done", {"type": "response.content_part.done", "item_id": msg_id, "output_index": 0, "content_index": 0, "part": {"type": "output_text", "text": full_text, "annotations": []}})
                    _wev("response.output_item.done", {"type": "response.output_item.done", "output_index": 0, "item": done_item})
                    _wev("response.completed", {"type": "response.completed", "response": {"id": resp_id, "object": "response", "created_at": created_at, "status": "completed", "model": rmodel, "output": [done_item], "output_text": full_text, "usage": u}})
                    return

                agg = self._collect_events(ev_iter, prompt_est)
                if agg.get("error"):
                    self._send_json(502, {"error": {"message": agg["error"], "type": "upstream_error"}}, extra)
                    return
                output: list[dict[str, Any]] = []
                if agg["text"] or not agg["tool_calls"]:
                    output.append({"id": msg_id, "type": "message", "status": "completed", "role": "assistant", "content": [{"type": "output_text", "text": agg["text"], "annotations": []}]})
                for tc in agg["tool_calls"]:
                    output.append({"id": f"fc_{secrets.token_hex(6)}", "type": "function_call", "status": "completed", "call_id": tc["id"], "name": tc["function"]["name"], "arguments": tc["function"]["arguments"]})
                self._send_json(
                    200,
                    {
                        "id": resp_id,
                        "object": "response",
                        "created_at": created_at,
                        "status": "completed",
                        "model": rmodel,
                        "output": output,
                        "output_text": agg["text"],
                        "usage": {
                            "input_tokens": agg["usage"]["prompt_tokens"],
                            "output_tokens": agg["usage"]["completion_tokens"],
                            "total_tokens": agg["usage"]["total_tokens"],
                        },
                    },
                    extra,
                )

            def _handle_anthropic_count_tokens(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                ver = str(self.headers.get("anthropic-version") or "2023-06-01")
                oai = anthropic_to_openai(body)
                toks = estimate_prompt_tokens(oai["messages"], oai.get("tools"))
                self._send_json(200, {"input_tokens": toks}, {"anthropic-version": ver, "request-id": f"req_{secrets.token_hex(8)}"})

            def _handle_anthropic_messages(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                ver = str(self.headers.get("anthropic-version") or "2023-06-01")
                ant_hdrs = {"anthropic-version": ver, "request-id": f"req_{secrets.token_hex(8)}"}
                if not isinstance(body.get("messages"), list) or not body["messages"]:
                    self._send_json(400, {"type": "error", "error": {"type": "invalid_request_error", "message": "messages is required"}}, ant_hdrs)
                    return

                # Native Anthropic BYOK passthrough if caller supplied real sk-ant-* key + frontier claude model
                engine.detect_local_backend(False)
                byok = engine._resolve_byok(str(body.get("model") or ""), hdrs)
                if byok and byok["kind"] == "byok_anthropic":
                    conn, target = _http_open(byok["url"], timeout=120.0)
                    fwd_h = {"Content-Type": "application/json", "x-api-key": byok["api_key"], "anthropic-version": ver}
                    if self.headers.get("anthropic-beta"):
                        fwd_h["anthropic-beta"] = str(self.headers["anthropic-beta"])
                    try:
                        conn.request("POST", target, body=json.dumps(dict(body, model=byok["model"])).encode("utf-8"), headers=fwd_h)
                        resp = conn.getresponse()
                        self.send_response(resp.status)
                        self._send_cors({**ant_hdrs, "X-Aichat-Backend": "byok_anthropic", "X-Aichat-Model": byok["model"]})
                        self.send_header("Content-Type", resp.getheader("Content-Type") or "application/json; charset=utf-8")
                        self.send_header("Connection", "close")
                        self.end_headers()
                        while True:
                            chunk = resp.read(4096)
                            if not chunk:
                                break
                            self.wfile.write(chunk)
                            self.wfile.flush()
                    finally:
                        conn.close()
                    return

                oai = anthropic_to_openai(body)
                stream = bool(body.get("stream", False))
                req_model = str(body.get("model") or "aichat/auto")
                prompt_est = estimate_prompt_tokens(oai["messages"], oai.get("tools"))
                ev_iter, backend, rmodel, vfb = engine.dispatch_openai_chat(oai, hdrs, thinking=thinking_preference(body), community=body.get("community") is True)
                msg_id = f"msg_{secrets.token_hex(10)}"
                out_hdrs = {
                    **ant_hdrs,
                    "X-Aichat-Backend": backend,
                    "X-Aichat-Model": rmodel,
                    "X-Aichat-Vision": "text-summary" if vfb else "passthrough",
                }

                if stream:
                    self.send_response(200)
                    self._send_cors(out_hdrs)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()

                    def _emit(ev_type: str, data: dict[str, Any]) -> None:
                        self.wfile.write(f"event: {ev_type}\ndata: {json.dumps(data, ensure_ascii=False, separators=(',', ':'))}\n\n".encode("utf-8"))
                        self.wfile.flush()

                    _emit(
                        "message_start",
                        {
                            "type": "message_start",
                            "message": {
                                "id": msg_id,
                                "type": "message",
                                "role": "assistant",
                                "model": req_model,
                                "content": [],
                                "stop_reason": None,
                                "stop_sequence": None,
                                "usage": {"input_tokens": prompt_est, "output_tokens": 0, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0},
                            },
                        },
                    )
                    _emit("ping", {"type": "ping"})

                    next_idx = 0
                    open_text = -1
                    open_think = -1
                    tool_blocks: dict[int, dict[str, Any]] = {}
                    out_chars = 0
                    final_finish = "stop"
                    final_usage = None

                    def _close_text() -> None:
                        nonlocal open_text
                        if open_text != -1:
                            _emit("content_block_stop", {"type": "content_block_stop", "index": open_text})
                            open_text = -1

                    def _close_think() -> None:
                        nonlocal open_think
                        if open_think != -1:
                            _emit("content_block_stop", {"type": "content_block_stop", "index": open_think})
                            open_think = -1

                    for ev in ev_iter:
                        et = ev.get("type")
                        if et == "error":
                            _emit("error", {"type": "error", "error": {"type": "api_error", "message": ev["error"]}})
                            return
                        if et == "thinking":
                            if open_think == -1:
                                _close_text()
                                open_think = next_idx
                                next_idx += 1
                                _emit("content_block_start", {"type": "content_block_start", "index": open_think, "content_block": {"type": "thinking", "thinking": ""}})
                            txt = str(ev.get("content") or "")
                            out_chars += len(txt)
                            _emit("content_block_delta", {"type": "content_block_delta", "index": open_think, "delta": {"type": "thinking_delta", "thinking": txt}})
                        elif et == "delta":
                            _close_think()
                            if open_text == -1:
                                open_text = next_idx
                                next_idx += 1
                                _emit("content_block_start", {"type": "content_block_start", "index": open_text, "content_block": {"type": "text", "text": ""}})
                            txt = str(ev.get("content") or "")
                            out_chars += len(txt)
                            _emit("content_block_delta", {"type": "content_block_delta", "index": open_text, "delta": {"type": "text_delta", "text": txt}})
                        elif et == "tool_call":
                            _close_think()
                            _close_text()
                            ti = int(ev.get("index") or 0)
                            tb = tool_blocks.get(ti)
                            if tb is None:
                                bidx = next_idx
                                next_idx += 1
                                tb = {"block_index": bidx, "id": ev.get("id") or f"toolu_{secrets.token_hex(8)}", "name": ev.get("name") or "tool"}
                                tool_blocks[ti] = tb
                                _emit("content_block_start", {"type": "content_block_start", "index": bidx, "content_block": {"type": "tool_use", "id": tb["id"], "name": tb["name"], "input": {}}})
                            ad = str(ev.get("arguments_delta") or "")
                            if ad:
                                out_chars += len(ad)
                                _emit("content_block_delta", {"type": "content_block_delta", "index": tb["block_index"], "delta": {"type": "input_json_delta", "partial_json": ad}})
                        elif et == "done":
                            final_finish = str(ev.get("finish_reason") or "stop")
                            final_usage = ev.get("usage")

                    _close_think()
                    _close_text()
                    for tb in tool_blocks.values():
                        _emit("content_block_stop", {"type": "content_block_stop", "index": tb["block_index"]})
                    if next_idx == 0:
                        _emit("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}})
                        _emit("content_block_stop", {"type": "content_block_stop", "index": 0})
                    stop_r = "tool_use" if tool_blocks else _map_finish_to_anthropic(final_finish)
                    out_toks = int((final_usage or {}).get("completion_tokens") or max(1, (out_chars + 3) // 4))
                    _emit("message_delta", {"type": "message_delta", "delta": {"stop_reason": stop_r, "stop_sequence": None}, "usage": {"output_tokens": out_toks}})
                    _emit("message_stop", {"type": "message_stop"})
                    return

                agg = self._collect_events(ev_iter, prompt_est)
                if agg.get("error"):
                    self._send_json(502, {"type": "error", "error": {"type": "api_error", "message": agg["error"]}}, out_hdrs)
                    return
                content: list[dict[str, Any]] = []
                if agg["thinking"] and body.get("thinking"):
                    content.append({"type": "thinking", "thinking": agg["thinking"]})
                if agg["text"] or not agg["tool_calls"]:
                    content.append({"type": "text", "text": agg["text"]})
                for tc in agg["tool_calls"]:
                    try:
                        parsed_in = json.loads(tc["function"]["arguments"] or "{}")
                    except json.JSONDecodeError:
                        parsed_in = {}
                    content.append({"type": "tool_use", "id": tc["id"] or f"toolu_{secrets.token_hex(8)}", "name": tc["function"]["name"], "input": parsed_in})
                self._send_json(
                    200,
                    {
                        "id": msg_id,
                        "type": "message",
                        "role": "assistant",
                        "model": req_model,
                        "content": content,
                        "stop_reason": "tool_use" if agg["tool_calls"] else _map_finish_to_anthropic(agg["finish_reason"]),
                        "stop_sequence": None,
                        "usage": {
                            "input_tokens": agg["usage"]["prompt_tokens"],
                            "output_tokens": agg["usage"]["completion_tokens"],
                            "cache_creation_input_tokens": 0,
                            "cache_read_input_tokens": 0,
                        },
                    },
                    out_hdrs,
                )

            def _handle_ollama_show(self, body: dict[str, Any]) -> None:
                engine.detect_local_backend(False)
                engine.refresh_upstream_state(False)
                req_name = str(body.get("model") or body.get("name") or engine._upstream_state["default_model"])
                if req_name.lower().endswith(":latest"):
                    req_name = req_name[:-7]
                cat = engine.build_catalog()
                found = next((m for m in cat if m["id"].lower() == req_name.lower()), None)
                if found is None:
                    alias = SHORT_MODEL_ALIASES.get(req_name.lower(), "")
                    found = next((m for m in cat if m["id"] == alias), None)
                if found is None:
                    self._send_json(404, {"error": "Model unavailable. Check /api/tags."})
                    return
                tag = engine._to_ollama_tag(found)
                self._send_json(
                    200,
                    {
                        "modelfile": f"FROM {found['id']}\nPARAMETER num_ctx {found['context_length']}\n",
                        "parameters": f"num_ctx {found['context_length']}",
                        "template": "{{ .Prompt }}",
                        "details": tag["details"],
                        "model_info": {
                            "general.architecture": found.get("family") or "qwen",
                            "general.parameter_count": found.get("parameter_size") or "9B",
                            "qwen.context_length": found.get("context_length") or 65536,
                        },
                        "capabilities": ["completion", "tools", "vision"],
                        "modified_at": tag["modified_at"],
                    },
                )

            def _handle_ollama_chat(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                raw_msgs = body.get("messages")
                if not isinstance(raw_msgs, list) or not raw_msgs:
                    self._send_json(400, {"error": "messages array is required"})
                    return
                stream = body.get("stream") is not False
                opts = body.get("options") if isinstance(body.get("options"), dict) else {}
                msgs = normalize_openai_messages(raw_msgs)
                req: dict[str, Any] = {"model": str(body.get("model") or "aichat/auto"), "messages": msgs, "stream": stream}
                if isinstance(opts.get("num_predict"), (int, float)):
                    req["max_tokens"] = int(opts["num_predict"])
                if isinstance(opts.get("temperature"), (int, float)):
                    req["temperature"] = float(opts["temperature"])
                if isinstance(opts.get("top_p"), (int, float)):
                    req["top_p"] = float(opts["top_p"])
                if opts.get("stop"):
                    req["stop"] = opts["stop"]
                if isinstance(body.get("tools"), list) and body["tools"]:
                    req["tools"] = body["tools"]

                started_ns = time.monotonic_ns()
                ev_iter, backend, rmodel, _vfb = engine.dispatch_openai_chat(req, hdrs, thinking=thinking_preference(body), community=body.get("community") is True)
                model_out = rmodel
                prompt_est = estimate_prompt_tokens(msgs, req.get("tools"))
                extra = {"X-Aichat-Backend": backend, "X-Aichat-Model": rmodel}

                if stream:
                    self.send_response(200)
                    self._send_cors(extra)
                    self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    out_chars = 0
                    final_finish = "stop"
                    final_usage = None
                    t_acc: dict[int, dict[str, str]] = {}
                    for ev in ev_iter:
                        et = ev.get("type")
                        if et == "error":
                            self.wfile.write((json.dumps({"error": ev["error"], "done": True}) + "\n").encode("utf-8"))
                            self.wfile.flush()
                            return
                        if et == "delta":
                            txt = str(ev.get("content") or "")
                            out_chars += len(txt)
                            line = {"model": model_out, "created_at": _now_iso(), "message": {"role": "assistant", "content": txt}, "done": False}
                            self.wfile.write((json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                            self.wfile.flush()
                        elif et == "tool_call":
                            cur = t_acc.setdefault(int(ev.get("index") or 0), {"name": "", "args": ""})
                            if ev.get("name"):
                                cur["name"] = str(ev["name"])
                            if ev.get("arguments_delta"):
                                cur["args"] += str(ev["arguments_delta"])
                        elif et == "done":
                            final_finish = str(ev.get("finish_reason") or "stop")
                            final_usage = ev.get("usage")
                    fmsg: dict[str, Any] = {"role": "assistant", "content": ""}
                    if t_acc:
                        fmsg["tool_calls"] = [
                            {"function": {"name": v["name"], "arguments": json.loads(v["args"] or "{}")}} for v in t_acc.values()
                        ]
                    fin = {
                        "model": model_out,
                        "created_at": _now_iso(),
                        "message": fmsg,
                        "done": True,
                        "done_reason": final_finish,
                        "total_duration": time.monotonic_ns() - started_ns,
                        "prompt_eval_count": int((final_usage or {}).get("prompt_tokens") or prompt_est),
                        "eval_count": int((final_usage or {}).get("completion_tokens") or max(1, (out_chars + 3) // 4)),
                    }
                    self.wfile.write((json.dumps(fin, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                    self.wfile.flush()
                    return

                agg = self._collect_events(ev_iter, prompt_est)
                if agg.get("error"):
                    self._send_json(502, {"error": agg["error"]}, extra)
                    return
                msg: dict[str, Any] = {"role": "assistant", "content": agg["text"]}
                if agg["tool_calls"]:
                    msg["tool_calls"] = [
                        {"function": {"name": tc["function"]["name"], "arguments": json.loads(tc["function"]["arguments"] or "{}")}}
                        for tc in agg["tool_calls"]
                    ]
                self._send_json(
                    200,
                    {
                        "model": model_out,
                        "created_at": _now_iso(),
                        "message": msg,
                        "done": True,
                        "done_reason": agg["finish_reason"],
                        "total_duration": time.monotonic_ns() - started_ns,
                        "prompt_eval_count": agg["usage"]["prompt_tokens"],
                        "eval_count": agg["usage"]["completion_tokens"],
                    },
                    extra,
                )

            def _handle_ollama_generate(self, body: dict[str, Any], hdrs: dict[str, str]) -> None:
                messages: list[dict[str, Any]] = []
                if body.get("system"):
                    messages.append({"role": "system", "content": str(body["system"])})
                umsg: dict[str, Any] = {"role": "user", "content": str(body.get("prompt") or "")}
                if isinstance(body.get("images"), list) and body["images"]:
                    umsg["images"] = body["images"]
                messages.append(umsg)

                stream = body.get("stream") is not False
                opts = body.get("options") if isinstance(body.get("options"), dict) else {}
                norm = normalize_openai_messages(messages)
                req: dict[str, Any] = {"model": str(body.get("model") or "aichat/auto"), "messages": norm, "stream": stream}
                if isinstance(opts.get("num_predict"), (int, float)):
                    req["max_tokens"] = int(opts["num_predict"])
                if isinstance(opts.get("temperature"), (int, float)):
                    req["temperature"] = float(opts["temperature"])
                if isinstance(opts.get("top_p"), (int, float)):
                    req["top_p"] = float(opts["top_p"])
                if opts.get("stop"):
                    req["stop"] = opts["stop"]

                started_ns = time.monotonic_ns()
                ev_iter, backend, rmodel, _vfb = engine.dispatch_openai_chat(req, hdrs, thinking=thinking_preference(body), community=body.get("community") is True)
                model_out = rmodel
                prompt_est = estimate_prompt_tokens(norm)
                extra = {"X-Aichat-Backend": backend, "X-Aichat-Model": rmodel}

                if stream:
                    self.send_response(200)
                    self._send_cors(extra)
                    self.send_header("Content-Type", "application/x-ndjson; charset=utf-8")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    out_chars = 0
                    final_finish = "stop"
                    final_usage = None
                    for ev in ev_iter:
                        et = ev.get("type")
                        if et == "error":
                            self.wfile.write((json.dumps({"error": ev["error"], "done": True}) + "\n").encode("utf-8"))
                            self.wfile.flush()
                            return
                        if et == "delta":
                            txt = str(ev.get("content") or "")
                            out_chars += len(txt)
                            line = {"model": model_out, "created_at": _now_iso(), "response": txt, "done": False}
                            self.wfile.write((json.dumps(line, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                            self.wfile.flush()
                        elif et == "done":
                            final_finish = str(ev.get("finish_reason") or "stop")
                            final_usage = ev.get("usage")
                    fin = {
                        "model": model_out,
                        "created_at": _now_iso(),
                        "response": "",
                        "done": True,
                        "done_reason": final_finish,
                        "total_duration": time.monotonic_ns() - started_ns,
                        "prompt_eval_count": int((final_usage or {}).get("prompt_tokens") or prompt_est),
                        "eval_count": int((final_usage or {}).get("completion_tokens") or max(1, (out_chars + 3) // 4)),
                    }
                    self.wfile.write((json.dumps(fin, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8"))
                    self.wfile.flush()
                    return

                agg = self._collect_events(ev_iter, prompt_est)
                if agg.get("error"):
                    self._send_json(502, {"error": agg["error"]}, extra)
                    return
                self._send_json(
                    200,
                    {
                        "model": model_out,
                        "created_at": _now_iso(),
                        "response": agg["text"],
                        "done": True,
                        "done_reason": agg["finish_reason"],
                        "total_duration": time.monotonic_ns() - started_ns,
                        "prompt_eval_count": agg["usage"]["prompt_tokens"],
                        "eval_count": agg["usage"]["completion_tokens"],
                    },
                    extra,
                )

        return ProxyHandler

    def start(self, *, background: bool = False) -> dict[str, Any]:
        self._main_srv = ThreadingHTTPServer((self.host, self.port), self._make_handler(is_ollama_listener=False))
        self.bound_port = int(self._main_srv.server_address[1])

        if self.ollama_port is not None and self.ollama_port != self.bound_port:
            self._ollama_srv = ThreadingHTTPServer((self.host, self.ollama_port), self._make_handler(is_ollama_listener=True))
            self.bound_ollama_port = int(self._ollama_srv.server_address[1])

        health = self.build_health_payload(force_refresh=True)
        if not self.quiet:
            print_banner(health)

        if self._ollama_srv is not None:
            t_ol = threading.Thread(target=self._ollama_srv.serve_forever, daemon=True)
            t_ol.start()
            self._threads.append(t_ol)

        if background:
            t_main = threading.Thread(target=self._main_srv.serve_forever, daemon=True)
            t_main.start()
            self._threads.append(t_main)
            return health

        try:
            self._main_srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            self.stop()
        return health

    def stop(self) -> None:
        for srv in (self._main_srv, self._ollama_srv):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:  # noqa: BLE001
                    pass
        self._main_srv = None
        self._ollama_srv = None
