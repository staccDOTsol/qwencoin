"""Discoverability++, x402 v2 interop, A2A v0.3.0, OpenAPI 3.1.0, llms.txt, and MCP Streamable HTTP server for aichat.fyi.

Pure-function route handler designed for clean mounting in hosted_gateway/server.py via:
    handle_discovery_route(method, path, body, models, base_url, ...)

Zero external runtime dependencies (Python stdlib only).
"""
from __future__ import annotations

import base64
import json
import secrets
import time
import urllib.parse
from typing import Any, Callable

# Canonical treasury and ecosystem constants (HX402 mint verified live from holosol.xyz/pulse/api/snapshot)
BASE_NETWORK = "eip155:8453"
BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
BASE_PAY_TO = "0x8A193833B5a78dB53E70e3a4a4f9bbb5975F3FC1"

SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_USDC_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
SOLANA_PAY_TO = "EimgziyPcdpPeQArPdAf1FBLh8G4Mtw8payWdEaXn7cv"
SOLANA_PAY_TO_ATA = "GpbdS3gc7c78u9GdYehUiSnTQEoF52wsdXrpXTWa2dXK"

PAYAI_FACILITATOR_URL = "https://facilitator.payai.network"
PAYAI_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww"

HOLOSOL_PULSE_URL = "https://holosol.xyz/pulse"
HOLOSOL_ARENA_URL = "https://holosol.xyz/api/x402/arena"
HOLOSOL_ZERO_SDK_CLAIM_URL = "https://holosol.xyz/x402/claim"
HX402_MINT = "CbVwNM5WuBhrGbZTc1Yfxy8Ec2r85trYznuZe4uJb24D"
HX402_PROGRAM_ID = "HKiSnPXaozmjKS3LavS4ic6w5JghC15gQKX7RYAwC24V"
HX402_VERIFY_URL = f"https://holosol.xyz/api/x402/t22/{HX402_MINT}"

MCP_PROTOCOL_VERSION = "2025-03-26"
A2A_PROTOCOL_VERSION = "0.3.0"
MAX_PAYMENT_REQUIRED_HEADER_BYTES = 8192
MAX_X402_TAGS = 5

DISCOVERY_CORS_ALLOW_HEADERS = (
    "Content-Type, Accept, Authorization, x-api-key, anthropic-version, "
    "HTTP-Referer, X-Title, X-OpenRouter-Key, "
    "PAYMENT-SIGNATURE, X-PAYMENT, SIGN-IN-WITH-X, X-Holosol-Session, "
    "Mcp-Session-Id, MCP-Protocol-Version, Last-Event-ID, "
    "X-Qwencoin-Work, X-Aichat-Preimage, X-Payment-Token, X-Aichat-Payment-Token, "
    "X-Aichat-Mode, X-Aichat-Max-Sats, X-Aichat-Approval-Id"
)

DISCOVERY_CORS_EXPOSE_HEADERS = (
    "PAYMENT-REQUIRED, WWW-Authenticate, Mcp-Session-Id, Link, "
    "X-Request-Id, X-Holosol-Discovery, X-Holosol-Zero-SDK-Claim, "
    "X-Qwencoin-HF-Repo, X-Qwencoin-Run-Local, X-Aichat-Rail, X-Aichat-Cost-Sats, X-Aichat-Receipt-Id"
)

# Fallback catalog if caller passes None/empty models list
DEFAULT_MODELS: tuple[dict[str, Any], ...] = (
    {
        "id": "staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "object": "model",
        "owned_by": "staccs",
        "huggingface_url": "https://huggingface.co/staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "local_cmd": "uvx qwencoin run staccs/Qwen3-4B-Instruct-2507-Qwencoin",
        "ram_gb": 8,
        "gguf_size_gib": 2.8,
        "quant": "Q4_K_M",
        "context_length": 32768,
        "spot_sats": 25,
        "free_max_tokens": 512,
        "live_workers": 0,
    },
    {
        "id": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "object": "model",
        "owned_by": "staccs",
        "huggingface_url": "https://huggingface.co/staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "local_cmd": "uvx qwencoin run staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "ram_gb": 16,
        "gguf_size_gib": 6.29,
        "quant": "IQ4_NL",
        "context_length": 65536,
        "spot_sats": 25,
        "free_max_tokens": 512,
        "live_workers": 1,
    },
    {
        "id": "staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "object": "model",
        "owned_by": "staccs",
        "huggingface_url": "https://huggingface.co/staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "local_cmd": "uvx qwencoin run staccs/Qwen4-35B-A3B-abliterated-UD-GGUF-Qwencoin",
        "ram_gb": 36,
        "gguf_size_gib": 22.8,
        "quant": "UD-Q4_K_XL",
        "context_length": 65536,
        "spot_sats": 25,
        "free_max_tokens": 512,
        "live_workers": 0,
    },
    {
        "id": "staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
        "object": "model",
        "owned_by": "staccs",
        "huggingface_url": "https://huggingface.co/staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
        "local_cmd": "uvx qwencoin run staccs/DeepSeek-V4.1-Flash-1017-lecore-vq10sh12-GGUF",
        "ram_gb": 128,
        "gguf_size_gib": 92.31,
        "quant": "Q4_K",
        "context_length": 65536,
        "spot_sats": 25,
        "free_max_tokens": 512,
        "live_workers": 0,
    },
)

ICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" width="128" height="128">'
    '<rect width="128" height="128" rx="24" fill="#07111c"/>'
    '<circle cx="64" cy="64" r="42" fill="none" stroke="#10f5a0" stroke-width="8"/>'
    '<path d="M44 82 L64 38 L84 82 M51 68 H77" fill="none" stroke="#22d3ee" stroke-width="8" '
    'stroke-linecap="round" stroke-linejoin="round"/>'
    "</svg>"
)


def _norm_base(base_url: str | None) -> str:
    b = (base_url or "https://aichat.fyi").strip().rstrip("/")
    return b or "https://aichat.fyi"


def _norm_models(models: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if models:
        return [dict(m) for m in models if isinstance(m, dict) and m.get("id")]
    return [dict(m) for m in DEFAULT_MODELS]


def _default_model_id(models: list[dict[str, Any]]) -> str:
    for m in models:
        if "Qwen3.5-9B" in str(m.get("id") or ""):
            return str(m["id"])
    return str(models[0]["id"]) if models else "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF"


def _json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _discovery_link_header(base_url: str) -> str:
    b = _norm_base(base_url)
    return (
        f'<{b}/.well-known/x402.json>; rel="payment", '
        f'<{b}/.well-known/agent-card.json>; rel="agent-card", '
        f'<{b}/.well-known/mcp/server-card.json>; rel="mcp", '
        f'<{b}/openapi.json>; rel="service-desc", '
        f'<{b}/llms.txt>; rel="llms", '
        f'<{HOLOSOL_PULSE_URL}>; rel="related"'
    )


def _base_headers(
    base_url: str,
    *,
    content_type: str | None = "application/json; charset=utf-8",
    methods: str = "GET, POST, OPTIONS",
    cache_control: str = "public, max-age=60",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    hdrs: dict[str, str] = {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": methods,
        "Access-Control-Allow-Headers": DISCOVERY_CORS_ALLOW_HEADERS,
        "Access-Control-Expose-Headers": DISCOVERY_CORS_EXPOSE_HEADERS,
        "Cache-Control": cache_control,
        "Link": _discovery_link_header(base_url),
        "X-Holosol-Discovery": f"{_norm_base(base_url)}/.well-known/x402.json",
        "X-Holosol-Zero-SDK-Claim": HOLOSOL_ZERO_SDK_CLAIM_URL,
        "X-Content-Type-Options": "nosniff",
    }
    if content_type:
        hdrs["Content-Type"] = content_type
    if extra:
        hdrs.update(extra)
    return hdrs


def prefers_markdown(headers: dict[str, str] | None) -> bool:
    """Return True when an agent caller explicitly requests Markdown via Accept: text/markdown."""
    if not headers:
        return False
    accept = ""
    for k, v in headers.items():
        if k.lower() == "accept":
            accept = str(v or "").lower()
            break
    return "text/markdown" in accept


def _parse_json_body(body: Any) -> tuple[dict[str, Any] | None, str | None]:
    if body is None or body == b"" or body == "":
        return {}, None
    if isinstance(body, dict):
        return body, None
    if isinstance(body, (bytes, bytearray)):
        raw_str = body.decode("utf-8", errors="replace").strip()
    else:
        raw_str = str(body).strip()
    if not raw_str:
        return {}, None
    try:
        parsed = json.loads(raw_str)
    except json.JSONDecodeError:
        return None, "invalid_json"
    if not isinstance(parsed, dict):
        return None, "json_object_required"
    return parsed, None


def _get_header(headers: dict[str, str] | None, name: str) -> str:
    if not headers:
        return ""
    target = name.lower()
    for k, v in headers.items():
        if k.lower() == target:
            return str(v or "").strip()
    return ""


def _openrouter_quant_label(raw_quant: str | None) -> str:
    q = (raw_quant or "").strip().lower()
    if "fp8" in q:
        return "fp8"
    if "fp16" in q:
        return "fp16"
    if "bf16" in q:
        return "bf16"
    if "8" in q:
        return "int8"
    return "int4"


def _infer_context_length(m: dict[str, Any]) -> int:
    if isinstance(m.get("context_length"), int) and m["context_length"] > 0:
        return int(m["context_length"])
    mid = str(m.get("id") or "")
    if "4B" in mid:
        return 32768
    return 65536


def build_openrouter_models_catalog(
    models: list[dict[str, Any]] | None = None,
    base_url: str = "https://aichat.fyi",
) -> list[dict[str, Any]]:
    """Build OpenRouter consumer /openrouter/v1/models model objects."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    now = int(time.time())
    out: list[dict[str, Any]] = []
    for m in mlist:
        mid = str(m["id"])
        ctx = _infer_context_length(m)
        hf_url = str(m.get("huggingface_url") or f"https://huggingface.co/{mid}")
        quant = str(m.get("quant") or "Q4_K")
        ram_gb = int(m.get("ram_gb") or 16)
        out.append(
            {
                "id": mid,
                "canonical_slug": mid,
                "hugging_face_id": mid,
                "name": f"staccs: {mid.split('/', 1)[-1]}",
                "created": int(m.get("created") or now),
                "description": (
                    f"Qwencoin circuit-baked open model served on {b} ({quant}, {ram_gb} GB local tier). "
                    f"Free micro-PoW tier (up to 512 tokens), paid L402/x402, or $0 local via {hf_url}."
                ),
                "context_length": ctx,
                "architecture": {
                    "modality": "text+image->text",
                    "input_modalities": ["text", "image"],
                    "output_modalities": ["text"],
                    "tokenizer": "Qwen" if "qwen" in mid.lower() else "DeepSeek",
                    "instruct_type": "chatml",
                },
                "pricing": {
                    "prompt": "0",
                    "completion": "0",
                    "request": "0.0005",
                    "image": "0",
                    "web_search": "0",
                    "internal_reasoning": "0",
                },
                "top_provider": {
                    "context_length": ctx,
                    "max_completion_tokens": 4096,
                    "is_moderated": False,
                },
                "per_request_limits": None,
                "supported_parameters": [
                    "messages",
                    "max_tokens",
                    "temperature",
                    "top_p",
                    "stream",
                    "stream_options",
                    "stop",
                    "tools",
                    "tool_choice",
                    "response_format",
                ],
                "live_workers": int(m.get("live_workers") or 0),
                "huggingface_url": hf_url,
                "local_cmd": str(m.get("local_cmd") or f"uvx qwencoin run {mid}"),
            }
        )
    # Include virtual smart auto router entry
    out.append(
        {
            "id": "aichat/auto",
            "canonical_slug": "aichat/auto",
            "hugging_face_id": _default_model_id(mlist),
            "name": "aichat.fyi: Auto Router",
            "created": now,
            "description": (
                f"Automatic live-worker router on {b}. Routes to the fastest online staccs/* worker "
                "with zero daily image upload caps."
            ),
            "context_length": 65536,
            "architecture": {
                "modality": "text+image->text",
                "input_modalities": ["text", "image"],
                "output_modalities": ["text"],
                "tokenizer": "Qwen",
                "instruct_type": "chatml",
            },
            "pricing": {
                "prompt": "0",
                "completion": "0",
                "request": "0.0005",
                "image": "0",
                "web_search": "0",
                "internal_reasoning": "0",
            },
            "top_provider": {
                "context_length": 65536,
                "max_completion_tokens": 4096,
                "is_moderated": False,
            },
            "per_request_limits": None,
            "supported_parameters": [
                "messages",
                "max_tokens",
                "temperature",
                "top_p",
                "stream",
                "stream_options",
                "stop",
                "tools",
                "tool_choice",
                "response_format",
            ],
            "live_workers": sum(int(m.get("live_workers") or 0) for m in mlist),
        }
    )
    return out


def build_openrouter_models_v2(
    models: list[dict[str, Any]] | None = None,
    base_url: str = "https://aichat.fyi",
) -> dict[str, Any]:
    """Build OpenRouter Provider Monitor Schema V2 (2.4) /models feed for provider onboarding."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    now = int(time.time())
    docs: list[dict[str, Any]] = []
    for m in mlist:
        mid = str(m["id"])
        ctx = _infer_context_length(m)
        is_ready = int(m.get("live_workers") or 0) > 0
        docs.append(
            {
                "schema_version": "2.4",
                "id": mid,
                "hugging_face_id": mid,
                "name": f"staccs: {mid.split('/', 1)[-1]}",
                "created": int(m.get("created") or now),
                "quantization": _openrouter_quant_label(str(m.get("quant") or "")),
                "tokenizer": "Qwen" if "qwen" in mid.lower() else "DeepSeek",
                "description": (
                    f"Zero-data-retention Qwencoin circuit-baked inference endpoint hosted by {b} "
                    f"with unlimited image uploads and local Hugging Face weight parity."
                ),
                "input_modalities": [
                    {
                        "type": "text",
                        "supported_inputs": {
                            "max_context_length": {"value": ctx, "unit": "token"},
                        },
                        "pricing": [
                            {"type": "prompt", "unit": "token", "cost_usd": "0.00000010"},
                        ],
                        "capacity": [
                            {"type": "prompt", "unit": "token", "per": "minute", "value": 250000},
                        ],
                    },
                    {
                        "type": "image",
                        "supported_inputs": {
                            "sources": {"type": "enum", "values": ["url", "base64"]},
                            "formats": {
                                "type": "enum",
                                "values": ["image/png", "image/jpeg", "image/webp", "image/gif"],
                            },
                        },
                        "pricing": [
                            {"type": "prompt", "unit": "image", "cost_usd": "0"},
                        ],
                    },
                ],
                "output_modalities": [
                    {
                        "type": "text",
                        "max_length": {"value": 4096, "unit": "token"},
                        "streaming": True,
                        "supported_parameters": {
                            "temperature": {"type": "range", "min": 0, "max": 2},
                            "top_p": {"type": "range", "min": 0, "max": 1},
                            "max_tokens": {"type": "integer", "min": 1, "max": 4096, "unit": "token"},
                            "stop": {"type": "array", "max_items": 4},
                            "tools": {"type": "boolean"},
                            "structured_outputs": {"type": "boolean"},
                        },
                        "pricing": [
                            {"type": "completion", "unit": "token", "cost_usd": "0.00000020"},
                        ],
                    }
                ],
                "is_ready": is_ready,
                "is_free": False,
                "datacenters": [
                    {"country_code": "US", "region": "us-central"},
                    {"country_code": "LT", "region": "eu-north"},
                ],
                "deployment_region": "global",
            }
        )
    return {"data": docs}


# ---------------------------------------------------------------------------
# Coinbase @x402@2.34.0 compliant PAYMENT-REQUIRED + /.well-known/x402.json
# ---------------------------------------------------------------------------

def _x402_accepts(amount_usdc_micro: str = "500") -> list[dict[str, Any]]:
    """Build x402 v2 accepts list: Base eip155:8453 USDC FIRST, Solana mainnet USDC SECOND."""
    amt = str(amount_usdc_micro)
    return [
        {
            "scheme": "exact",
            "network": BASE_NETWORK,
            "amount": amt,
            "asset": BASE_USDC_ASSET,
            "payTo": BASE_PAY_TO,
            "maxTimeoutSeconds": 60,
            "extra": {
                "name": "USD Coin",
                "version": "2",
                "facilitator": PAYAI_FACILITATOR_URL,
                "facilitatorName": "PayAI",
                "symbol": "USDC",
                "decimals": 6,
                "gasless": True,
            },
        },
        {
            "scheme": "exact",
            "network": SOLANA_NETWORK,
            "amount": amt,
            "asset": SOLANA_USDC_ASSET,
            "payTo": SOLANA_PAY_TO,
            "maxTimeoutSeconds": 60,
            "extra": {
                "feePayer": PAYAI_SOLANA_FEE_PAYER,
                "facilitator": PAYAI_FACILITATOR_URL,
                "facilitatorName": "PayAI",
                "payToAta": SOLANA_PAY_TO_ATA,
                "symbol": "USDC",
                "decimals": 6,
                "gasless": True,
                "gasCostSol": 0,
            },
        },
    ]


def _x402_resource_definitions(base_url: str, default_model: str) -> dict[str, dict[str, Any]]:
    b = _norm_base(base_url)
    return {
        "/api/x402/chat": {
            "url": f"{b}/api/x402/chat",
            "method": "POST",
            "amount": "500",
            "priceUsd": 0.0005,
            "mimeType": "application/json",
            "serviceName": "aichat.fyi AI Gateway",
            "description": (
                "OpenAI-compatible multimodal chat completion on staccs/* models with zero daily image upload caps "
                "($0.0005 USDC gasless via Base or Solana, or free via X-Qwencoin-Work micro-PoW)."
            ),
            "tags": ["ai", "llm", "openai", "vision", "x402"],
            "inputExample": {
                "model": default_model,
                "messages": [{"role": "user", "content": "Summarize this screenshot"}],
                "max_tokens": 512,
                "stream": False,
            },
            "bodyProperties": {
                "model": {"type": "string"},
                "messages": {"type": "array"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                "stream": {"type": "boolean"},
            },
            "outputExample": {
                "id": "chatcmpl-aichat-1",
                "object": "chat.completion",
                "model": default_model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Ready."}, "finish_reason": "stop"}],
            },
        },
        "/api/x402/messages": {
            "url": f"{b}/api/x402/messages",
            "method": "POST",
            "amount": "500",
            "priceUsd": 0.0005,
            "mimeType": "application/json",
            "serviceName": "aichat.fyi AI Gateway",
            "description": (
                "Anthropic Messages API compatible inference endpoint for Claude Code and vision agents "
                "($0.0005 USDC gasless on Base or Solana, or free micro-PoW)."
            ),
            "tags": ["ai", "anthropic", "claude-code", "vision", "x402"],
            "inputExample": {
                "model": default_model,
                "max_tokens": 512,
                "messages": [{"role": "user", "content": "Explain this stack trace"}],
            },
            "bodyProperties": {
                "model": {"type": "string"},
                "messages": {"type": "array"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                "system": {"type": "string"},
                "stream": {"type": "boolean"},
            },
            "outputExample": {
                "id": "msg_aichat_1",
                "type": "message",
                "role": "assistant",
                "model": default_model,
                "content": [{"type": "text", "text": "Ready."}],
            },
        },
        "/api/x402/openrouter": {
            "url": f"{b}/api/x402/openrouter",
            "method": "POST",
            "amount": "500",
            "priceUsd": 0.0005,
            "mimeType": "application/json",
            "serviceName": "aichat.fyi AI Gateway",
            "description": (
                "OpenRouter-compatible chat inference routing across staccs/* and aichat/auto models "
                "($0.0005 USDC gasless on Base or Solana, or free micro-PoW)."
            ),
            "tags": ["ai", "openrouter", "inference", "agents", "x402"],
            "inputExample": {
                "model": "aichat/auto",
                "messages": [{"role": "user", "content": "List live staccs models"}],
                "max_tokens": 512,
            },
            "bodyProperties": {
                "model": {"type": "string"},
                "messages": {"type": "array"},
                "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                "stream": {"type": "boolean"},
            },
            "outputExample": {
                "id": "chatcmpl-or-1",
                "object": "chat.completion",
                "model": default_model,
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "Ready."}, "finish_reason": "stop"}],
            },
        },
    }


def build_x402_payment_required(
    url: str,
    *,
    description: str,
    method: str = "POST",
    amount_usdc_micro: str = "500",
    mime_type: str = "application/json",
    service_name: str = "aichat.fyi AI Gateway",
    tags: list[str] | None = None,
    input_example: dict[str, Any] | None = None,
    body_properties: dict[str, Any] | None = None,
    output_example: dict[str, Any] | None = None,
    error: str = "PAYMENT-SIGNATURE header (x402 v2 Base/Solana USDC), L402 token, or X-Qwencoin-Work micro-PoW required",
) -> tuple[dict[str, Any], str]:
    """Build Coinbase @x402@2.34.0 PaymentRequired payload and base64 header (guaranteed <= 8 KiB, <= 5 tags)."""
    clean_tags = [str(t) for t in (tags or ["ai", "llm", "inference", "vision", "x402"])][:MAX_X402_TAGS]
    in_body = input_example or {
        "model": "staccs/Qwen3.5-9B-Ablit-Qwencoin-GGUF",
        "messages": [{"role": "user", "content": "Hello"}],
        "max_tokens": 512,
    }
    out_ex = output_example or {
        "id": "chatcmpl-aichat-1",
        "object": "chat.completion",
        "choices": [{"index": 0, "message": {"role": "assistant", "content": "Hello"}, "finish_reason": "stop"}],
    }
    props = body_properties or {
        "model": {"type": "string"},
        "messages": {"type": "array"},
        "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
    }

    bazaar_ext = {
        "info": {
            "input": {
                "type": "http",
                "method": method.upper(),
                "bodyType": "json",
                "body": in_body,
            },
            "output": {
                "type": "json",
                "example": out_ex,
            },
        },
        "schema": {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": {
                "input": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "const": "http"},
                        "method": {"type": "string", "enum": [method.upper()]},
                        "bodyType": {"type": "string", "enum": ["json"]},
                        "body": {
                            "type": "object",
                            "properties": props,
                            "additionalProperties": True,
                        },
                    },
                    "required": ["type", "method", "bodyType", "body"],
                    "additionalProperties": False,
                },
                "output": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string", "const": "json"},
                        "example": {"type": "object"},
                    },
                    "required": ["type"],
                },
            },
            "required": ["input"],
        },
    }

    pr: dict[str, Any] = {
        "x402Version": 2,
        "error": error,
        "resource": {
            "url": url,
            "serviceName": service_name,
            "description": description,
            "mimeType": mime_type,
            "tags": clean_tags,
        },
        "accepts": _x402_accepts(amount_usdc_micro),
        "extensions": {
            "bazaar": bazaar_ext,
        },
    }

    encoded = base64.b64encode(_json_bytes(pr)).decode("ascii")
    if len(encoded.encode("ascii")) > MAX_PAYMENT_REQUIRED_HEADER_BYTES:
        raise ValueError(
            f"PAYMENT-REQUIRED header exceeds {MAX_PAYMENT_REQUIRED_HEADER_BYTES} bytes ({len(encoded)} B)"
        )
    return pr, encoded


def x402_headers_for_402(
    url: str,
    *,
    base_url: str = "https://aichat.fyi",
    description: str = "Multimodal AI inference on aichat.fyi (free micro-PoW, L402, or x402 v2 Base/Solana USDC).",
    amount_usdc_micro: str = "500",
    tags: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Helper for server.py to attach compliant PAYMENT-REQUIRED headers (and NEVER fake PAYMENT-RESPONSE) on HTTP 402."""
    pr, b64 = build_x402_payment_required(
        url,
        description=description,
        amount_usdc_micro=amount_usdc_micro,
        tags=tags,
    )
    hdrs = _base_headers(
        base_url,
        methods="POST, OPTIONS",
        cache_control="no-store",
        extra={
            "PAYMENT-REQUIRED": b64,
        },
    )
    return pr, hdrs


def build_x402_manifest(
    base_url: str = "https://aichat.fyi",
    models: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build GET /.well-known/x402.json manifest (Coinbase @x402@2.34.0 compliant)."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    default_model = _default_model_id(mlist)
    rdefs = _x402_resource_definitions(b, default_model)

    return {
        "version": 1,
        "x402Version": 2,
        "name": "aichat.fyi Open AI Gateway",
        "service": "aichat.fyi Open AI Gateway",
        "description": (
            "Free and x402 v2 metered OpenAI, Anthropic, OpenRouter, and Ollama compatible AI gateway "
            "serving Qwencoin circuit-baked staccs/* models with zero daily image upload caps and 1-line localhost proxy."
        ),
        "origin": b,
        "network": BASE_NETWORK,
        "payTo": BASE_PAY_TO,
        "asset": BASE_USDC_ASSET,
        "accepts": _x402_accepts("500"),
        "treasuries": [
            {
                "network": BASE_NETWORK,
                "asset": BASE_USDC_ASSET,
                "symbol": "USDC",
                "decimals": 6,
                "payTo": BASE_PAY_TO,
                "facilitator": PAYAI_FACILITATOR_URL,
                "gasless": True,
            },
            {
                "network": SOLANA_NETWORK,
                "asset": SOLANA_USDC_ASSET,
                "symbol": "USDC",
                "decimals": 6,
                "payTo": SOLANA_PAY_TO,
                "payToAta": SOLANA_PAY_TO_ATA,
                "feePayer": PAYAI_SOLANA_FEE_PAYER,
                "facilitator": PAYAI_FACILITATOR_URL,
                "gasless": True,
            },
        ],
        "freeTier": {
            "powChallengeUrl": f"{b}/v1/pow-challenge",
            "powHeader": "X-Qwencoin-Work",
            "maxTokensPerTurn": 512,
            "dailyImageUploadCap": 0,
            "localProxyCmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
            "localRunCmd": f"curl -fsSL {b}/run.sh | sh",
        },
        "resources": [r["url"] for r in rdefs.values()],
        "endpoints": [
            {
                "path": path,
                "url": r["url"],
                "method": r["method"],
                "priceUsdcMicro": int(r["amount"]),
                "priceUsd": r["priceUsd"],
                "tags": r["tags"],
                "description": r["description"],
            }
            for path, r in rdefs.items()
        ],
        "freeEndpoints": [
            f"{b}/health",
            f"{b}/v1/models",
            f"{b}/v1/pow-challenge",
            f"{b}/openrouter/v1/models",
            f"{b}/openrouter/v1/provider-models",
            f"{b}/proxy.mjs",
            f"{b}/run.sh",
            f"{b}/mcp",
            f"{b}/openapi.json",
            f"{b}/llms.txt",
        ],
        "ecosystem": {
            "pulse": HOLOSOL_PULSE_URL,
            "arena": HOLOSOL_ARENA_URL,
            "zeroSdkClaim": HOLOSOL_ZERO_SDK_CLAIM_URL,
            "hx402": {
                "symbol": "HX402",
                "mint": HX402_MINT,
                "programId": HX402_PROGRAM_ID,
                "verifyUrl": HX402_VERIFY_URL,
                "standard": "Token-2022 on-chain x402 v2 terms",
            },
        },
        "hx402GenesisMint": HX402_MINT,
        "hx402VerifyUrl": HX402_VERIFY_URL,
        "zeroSdkClaim": HOLOSOL_ZERO_SDK_CLAIM_URL,
        "pulse": HOLOSOL_PULSE_URL,
        "discovery": {
            "x402": f"{b}/.well-known/x402",
            "x402Json": f"{b}/.well-known/x402.json",
            "agentCard": f"{b}/.well-known/agent-card.json",
            "agentJson": f"{b}/.well-known/agent.json",
            "mcpServerCard": f"{b}/.well-known/mcp/server-card.json",
            "mcpEndpoint": f"{b}/mcp",
            "openapi": f"{b}/openapi.json",
            "llmsTxt": f"{b}/llms.txt",
        },
    }


# ---------------------------------------------------------------------------
# Strict A2A v0.3.0 Agent Card (/.well-known/agent-card.json & agent.json)
# ---------------------------------------------------------------------------

def build_agent_card(
    base_url: str = "https://aichat.fyi",
    models: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build strict A2A v0.3.0 AgentCard (0 non-spec top-level or capability keys)."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    default_model = _default_model_id(mlist)
    return {
        "protocolVersion": A2A_PROTOCOL_VERSION,
        "name": "aichat.fyi",
        "description": (
            "OpenAI, Anthropic, OpenRouter, and Ollama compatible multimodal AI gateway serving Qwencoin "
            "circuit-baked staccs/* models with zero daily image upload caps, 1-line localhost proxy, free PoW, "
            f"L402, and x402 v2 USDC rails. Cross-linked with Holosol Pulse ({HOLOSOL_PULSE_URL}) "
            f"and HX402 ({HX402_MINT})."
        ),
        "url": b,
        "preferredTransport": "HTTP+JSON",
        "additionalInterfaces": [
            {"url": f"{b}/v1/chat/completions", "transport": "HTTP+JSON"},
            {"url": f"{b}/a2a", "transport": "JSONRPC"},
        ],
        "iconUrl": f"{b}/icon.svg",
        "provider": {
            "organization": "staccs / Holosol",
            "url": b,
        },
        "version": "1.0.0",
        "documentationUrl": f"{b}/llms.txt",
        "capabilities": {
            "streaming": True,
            "pushNotifications": False,
            "stateTransitionHistory": False,
            "extensions": [
                {
                    "uri": f"{b}/.well-known/x402.json",
                    "description": (
                        "x402 v2 gasless USDC settlement (Base eip155:8453 first, Solana mainnet second), "
                        "free SHA-256 micro-PoW, Lightning L402, MCP Streamable HTTP, and OpenAPI 3.1 discovery."
                    ),
                    "required": False,
                    "params": {
                        "x402Version": 2,
                        "basePayTo": BASE_PAY_TO,
                        "solanaPayTo": SOLANA_PAY_TO,
                        "zeroSdkClaimUrl": HOLOSOL_ZERO_SDK_CLAIM_URL,
                        "pulse": HOLOSOL_PULSE_URL,
                        "hx402GenesisMint": HX402_MINT,
                        "hx402VerifyUrl": HX402_VERIFY_URL,
                        "mcp": f"{b}/mcp",
                        "mcpServerCard": f"{b}/.well-known/mcp/server-card.json",
                        "openapi": f"{b}/openapi.json",
                        "x402": f"{b}/.well-known/x402.json",
                        "proxyScript": f"{b}/proxy.mjs",
                        "runScript": f"{b}/run.sh",
                    },
                },
                {
                    "uri": HX402_VERIFY_URL,
                    "description": "HX402 mainnet Token-2022 on-chain x402 v2 terms genesis mint.",
                    "required": False,
                    "params": {
                        "symbol": "HX402",
                        "mint": HX402_MINT,
                        "programId": HX402_PROGRAM_ID,
                        "verifyUrl": HX402_VERIFY_URL,
                    },
                },
            ],
        },
        "securitySchemes": {
            "x402v2": {
                "type": "apiKey",
                "in": "header",
                "name": "PAYMENT-SIGNATURE",
                "description": "x402 v2 gasless USDC payment signature on Base (eip155:8453) or Solana mainnet.",
            },
            "l402": {
                "type": "http",
                "scheme": "L402",
                "description": "Lightning Network L402 macaroon and preimage authorization header.",
            },
            "qwencoinPow": {
                "type": "apiKey",
                "in": "header",
                "name": "X-Qwencoin-Work",
                "description": "Free SHA-256 micro-PoW stamp for up to 512 tokens per turn.",
            },
        },
        "security": [],
        "defaultInputModes": ["text/plain", "image/png", "image/jpeg"],
        "defaultOutputModes": ["text/plain", "application/json"],
        "skills": [
            {
                "id": "aichat_multimodal_inference",
                "name": "Multimodal AI Inference",
                "description": (
                    "Run OpenAI, Anthropic, and OpenRouter compatible chat completions with text, code, and "
                    "unlimited image or screenshot attachments."
                ),
                "tags": ["llm", "openai", "anthropic", "vision", "x402"],
                "examples": [
                    f"Chat with {default_model} using an attached PNG screenshot",
                    "Stream an Anthropic /v1/messages completion for Claude Code",
                ],
            },
            {
                "id": "aichat_models_catalog",
                "name": "staccs Model Catalog",
                "description": (
                    "Inspect live staccs/* Qwencoin circuit-baked models, worker counts, RAM tiers, "
                    "OpenRouter schemas, and Hugging Face local run commands."
                ),
                "tags": ["models", "gguf", "qwencoin", "openrouter", "catalog"],
                "examples": [
                    "List all live staccs/* models and their local hardware tiers",
                ],
            },
            {
                "id": "aichat_desktop_proxy",
                "name": "One-Line Localhost Desktop Proxy",
                "description": (
                    "Configure zero-dependency localhost proxy on 127.0.0.1:4141 speaking OpenAI, Anthropic, "
                    "OpenRouter, and Ollama protocols simultaneously."
                ),
                "tags": ["proxy", "claude-code", "cursor", "ollama", "local"],
                "examples": [
                    "Give me the 1-line command to connect Claude Code and Cursor to aichat.fyi",
                ],
            },
            {
                "id": "aichat_mcp_tools",
                "name": "Streamable HTTP MCP Tools",
                "description": (
                    "Invoke aichat_models, aichat_chat, aichat_desktop_proxy_setup, and "
                    "aichat_openrouter_models over JSON-RPC 2.0 at /mcp."
                ),
                "tags": ["mcp", "tools", "jsonrpc", "agents", "holosol"],
                "examples": [
                    "Call aichat_desktop_proxy_setup for client=claude-code",
                ],
            },
        ],
    }


# ---------------------------------------------------------------------------
# OpenAPI 3.1.0 Specification (/openapi.json)
# ---------------------------------------------------------------------------

def build_openapi_spec(
    base_url: str = "https://aichat.fyi",
    models: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build OpenAPI 3.1.0 document covering OpenAI, Anthropic, OpenRouter, proxy, run.sh, x402, and MCP routes."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    default_model = _default_model_id(mlist)

    return {
        "openapi": "3.1.0",
        "info": {
            "title": "aichat.fyi Open AI Gateway API",
            "version": "1.0.0",
            "summary": "OpenAI, Anthropic, OpenRouter, Ollama proxy, x402 v2, A2A v0.3.0, and MCP gateway for staccs/* models.",
            "x-guidance": (
                "Use POST /api/x402/chat, /api/x402/messages, or /api/x402/openrouter for x402 v2 gasless USDC inference "
                "($0.0005 on Base eip155:8453 or Solana mainnet), or POST /v1/chat/completions with free X-Qwencoin-Work "
                "micro-PoW from GET /v1/pow-challenge. Run localhost proxy via GET /proxy.mjs."
            ),
            "description": (
                "Zero-account multimodal AI inference gateway with unlimited image uploads, free SHA-256 micro-PoW, "
                "Lightning L402, and x402 v2 Base and Solana USDC settlement. Graduate to $0 local weights at any time "
                f"via Hugging Face or localhost /proxy.mjs. Ecosystem telemetry: {HOLOSOL_PULSE_URL} (HX402: {HX402_MINT})."
            ),
            "contact": {
                "name": "aichat.fyi / Holosol",
                "url": b,
            },
            "license": {
                "name": "Apache-2.0",
                "identifier": "Apache-2.0",
            },
        },
        "externalDocs": {
            "description": "Agent-readable quickstart and desktop proxy guide (llms.txt)",
            "url": f"{b}/llms.txt",
        },
        "servers": [
            {"url": b, "description": "Production aichat.fyi hosted gateway"},
            {"url": "http://127.0.0.1:4141", "description": "Localhost universal desktop proxy (/proxy.mjs)"},
        ],
        "x-holosol": {
            "pulse": HOLOSOL_PULSE_URL,
            "arena": HOLOSOL_ARENA_URL,
            "zeroSdkClaim": HOLOSOL_ZERO_SDK_CLAIM_URL,
            "hx402GenesisMint": HX402_MINT,
            "hx402VerifyUrl": HX402_VERIFY_URL,
        },
        "components": {
            "securitySchemes": {
                "x402v2": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "PAYMENT-SIGNATURE",
                    "description": "Base64 Coinbase x402 v2 payment signature (Base eip155:8453 USDC or Solana mainnet USDC).",
                },
                "l402": {
                    "type": "http",
                    "scheme": "L402",
                    "description": "Lightning Network L402 authorization (L402 <macaroon>:<preimage>).",
                },
                "qwencoinPow": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "X-Qwencoin-Work",
                    "description": "Solved SHA-256 micro-PoW stamp (<challenge>:<nonce>) from GET /v1/pow-challenge.",
                },
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "description": "Optional OpenAI, Anthropic, or OpenRouter BYOK bearer key (never stored).",
                },
                "anthropicApiKey": {
                    "type": "apiKey",
                    "in": "header",
                    "name": "x-api-key",
                    "description": "Anthropic SDK compatible header (accepts 'aichat' or BYOK key).",
                },
            },
            "schemas": {
                "ChatMessage": {
                    "type": "object",
                    "required": ["role", "content"],
                    "properties": {
                        "role": {"type": "string", "enum": ["system", "user", "assistant", "tool"]},
                        "content": {
                            "oneOf": [
                                {"type": "string"},
                                {"type": "array", "items": {"type": "object"}},
                            ]
                        },
                    },
                },
                "ChatCompletionRequest": {
                    "type": "object",
                    "required": ["messages"],
                    "properties": {
                        "model": {"type": "string", "default": default_model},
                        "messages": {"type": "array", "items": {"$ref": "#/components/schemas/ChatMessage"}},
                        "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                        "temperature": {"type": "number", "minimum": 0, "maximum": 2},
                        "stream": {"type": "boolean", "default": False},
                        "stream_options": {
                            "type": "object",
                            "properties": {"include_usage": {"type": "boolean"}},
                        },
                        "tools": {"type": "array", "items": {"type": "object"}},
                    },
                },
                "AnthropicMessageRequest": {
                    "type": "object",
                    "required": ["model", "max_tokens", "messages"],
                    "properties": {
                        "model": {"type": "string", "default": default_model},
                        "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                        "system": {
                            "oneOf": [
                                {"type": "string"},
                                {"type": "array", "items": {"type": "object"}},
                            ]
                        },
                        "messages": {"type": "array", "items": {"type": "object"}},
                        "stream": {"type": "boolean", "default": False},
                        "tools": {"type": "array", "items": {"type": "object"}},
                    },
                },
                "ResponsesRequest": {
                    "type": "object",
                    "required": ["input"],
                    "properties": {
                        "model": {"type": "string", "default": default_model},
                        "input": {
                            "oneOf": [
                                {"type": "string"},
                                {"type": "array", "items": {"type": "object"}},
                            ]
                        },
                        "instructions": {"type": "string"},
                        "max_output_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                        "stream": {"type": "boolean", "default": False},
                    },
                },
                "JsonRpcRequest": {
                    "type": "object",
                    "required": ["jsonrpc", "method"],
                    "properties": {
                        "jsonrpc": {"type": "string", "const": "2.0"},
                        "id": {"oneOf": [{"type": "string"}, {"type": "integer"}, {"type": "null"}]},
                        "method": {"type": "string"},
                        "params": {"type": "object"},
                    },
                },
            },
        },
        "paths": {
            "/health": {
                "get": {
                    "operationId": "getHealth",
                    "summary": "Gateway health and worker pool telemetry",
                    "responses": {"200": {"description": "Gateway health status JSON"}},
                }
            },
            "/v1/pow-challenge": {
                "get": {
                    "operationId": "getPowChallenge",
                    "summary": "Issue free adaptive SHA-256 micro-PoW challenge",
                    "responses": {"200": {"description": "Challenge nonce parameters for X-Qwencoin-Work"}},
                }
            },
            "/v1/models": {
                "get": {
                    "operationId": "listOpenAIModels",
                    "summary": "List OpenAI-compatible staccs/* models",
                    "responses": {"200": {"description": "OpenAI model list object"}},
                }
            },
            "/v1/chat/completions": {
                "post": {
                    "operationId": "createChatCompletion",
                    "summary": "OpenAI Chat Completions (streaming SSE, vision images, tools)",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatCompletionRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Chat completion JSON or text/event-stream SSE"},
                        "402": {"description": "Dual-door PoW, L402, or x402 v2 payment challenge"},
                    },
                }
            },
            "/v1/responses": {
                "post": {
                    "operationId": "createResponse",
                    "summary": "OpenAI Responses API",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ResponsesRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Response object or SSE stream"},
                        "402": {"description": "Payment or PoW required"},
                    },
                }
            },
            "/v1/messages": {
                "post": {
                    "operationId": "createAnthropicMessage",
                    "summary": "Anthropic Messages API (Claude Code compatible SSE, tools, images)",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AnthropicMessageRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Anthropic message JSON or SSE event stream"},
                        "402": {"description": "Payment or PoW required"},
                    },
                }
            },
            "/v1/messages/count_tokens": {
                "post": {
                    "operationId": "countAnthropicTokens",
                    "summary": "Estimate input tokens for Anthropic Messages payloads",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"type": "object"}}},
                    },
                    "responses": {"200": {"description": "Token count estimate JSON"}},
                }
            },
            "/openrouter/v1/models": {
                "get": {
                    "operationId": "listOpenRouterModels",
                    "summary": "List OpenRouter-schema models (staccs/* and aichat/auto)",
                    "responses": {"200": {"description": "OpenRouter consumer model list"}},
                }
            },
            "/openrouter/v1/provider-models": {
                "get": {
                    "operationId": "listOpenRouterProviderModelsV2",
                    "summary": "OpenRouter Provider Monitor Schema V2 (2.4) feed",
                    "responses": {"200": {"description": "OpenRouter V2 provider model documents"}},
                }
            },
            "/openrouter/v1/chat/completions": {
                "post": {
                    "operationId": "createOpenRouterChatCompletion",
                    "summary": "OpenRouter-compatible Chat Completions with optional BYOK passthrough",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatCompletionRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Chat completion JSON or SSE stream"},
                        "402": {"description": "Payment or PoW required"},
                    },
                }
            },
            "/proxy.mjs": {
                "get": {
                    "operationId": "getDesktopProxyScript",
                    "summary": "Zero-dependency Node ESM localhost universal AI proxy (OpenAI, Anthropic, OpenRouter, Ollama)",
                    "responses": {"200": {"description": "JavaScript ES module for pipe execution via node"}},
                }
            },
            "/run.sh": {
                "get": {
                    "operationId": "getRunScript",
                    "summary": "Shell launcher for $0 local Hugging Face weights or localhost --proxy mode",
                    "responses": {"200": {"description": "POSIX shell script"}},
                }
            },
            "/mcp": {
                "get": {
                    "operationId": "getMcpInfo",
                    "summary": "MCP Streamable HTTP server discovery summary",
                    "responses": {"200": {"description": "MCP endpoint metadata"}},
                },
                "post": {
                    "operationId": "postMcpJsonRpc",
                    "summary": "Streamable HTTP JSON-RPC 2.0 MCP server (initialize, tools/list, tools/call)",
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/JsonRpcRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "JSON-RPC 2.0 response"},
                        "202": {"description": "Accepted JSON-RPC notification (empty body)"},
                    },
                },
            },
            "/api/x402/chat": {
                "post": {
                    "operationId": "x402Chat",
                    "summary": "x402 v2 metered OpenAI chat inference ($0.0005 USDC Base or Solana)",
                    "tags": ["x402", "OpenAI"],
                    "x-payment-info": {
                        "price": {"mode": "fixed", "currency": "USD", "amount": "0.0005"},
                        "protocols": [{"x402": {}}],
                    },
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatCompletionRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Chat completion JSON", "content": {"application/json": {"schema": {"type": "object"}}}},
                        "402": {"description": "Coinbase x402 v2 PAYMENT-REQUIRED challenge"},
                    },
                }
            },
            "/api/x402/messages": {
                "post": {
                    "operationId": "x402Messages",
                    "summary": "x402 v2 metered Anthropic Messages inference ($0.0005 USDC Base or Solana)",
                    "tags": ["x402", "Anthropic"],
                    "x-payment-info": {
                        "price": {"mode": "fixed", "currency": "USD", "amount": "0.0005"},
                        "protocols": [{"x402": {}}],
                    },
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/AnthropicMessageRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Anthropic message JSON", "content": {"application/json": {"schema": {"type": "object"}}}},
                        "402": {"description": "Coinbase x402 v2 PAYMENT-REQUIRED challenge"},
                    },
                }
            },
            "/api/x402/openrouter": {
                "post": {
                    "operationId": "x402OpenRouter",
                    "summary": "x402 v2 metered OpenRouter chat inference ($0.0005 USDC Base or Solana)",
                    "tags": ["x402", "OpenRouter"],
                    "x-payment-info": {
                        "price": {"mode": "fixed", "currency": "USD", "amount": "0.0005"},
                        "protocols": [{"x402": {}}],
                    },
                    "requestBody": {
                        "required": True,
                        "content": {"application/json": {"schema": {"$ref": "#/components/schemas/ChatCompletionRequest"}}},
                    },
                    "responses": {
                        "200": {"description": "Chat completion JSON", "content": {"application/json": {"schema": {"type": "object"}}}},
                        "402": {"description": "Coinbase x402 v2 PAYMENT-REQUIRED challenge"},
                    },
                }
            },
            "/.well-known/x402.json": {
                "get": {
                    "operationId": "getX402Manifest",
                    "summary": "x402 v2 service discovery manifest",
                    "responses": {"200": {"description": "x402 v2 JSON manifest"}},
                }
            },
            "/.well-known/agent-card.json": {
                "get": {
                    "operationId": "getAgentCard",
                    "summary": "Strict A2A v0.3.0 agent card",
                    "responses": {"200": {"description": "A2A v0.3.0 agent card JSON"}},
                }
            },
            "/.well-known/mcp/server-card.json": {
                "get": {
                    "operationId": "getMcpServerCard",
                    "summary": "MCP Server Card metadata and tool schemas",
                    "responses": {"200": {"description": "MCP Server Card JSON"}},
                }
            },
            "/llms.txt": {
                "get": {
                    "operationId": "getLlmsTxt",
                    "summary": "Agent-readable documentation and quickstart",
                    "responses": {"200": {"description": "Markdown text"}},
                }
            },
        },
    }


# ---------------------------------------------------------------------------
# Crisp Agent-Readable Documentation (/llms.txt)
# ---------------------------------------------------------------------------

def build_llms_txt(
    base_url: str = "https://aichat.fyi",
    models: list[dict[str, Any]] | None = None,
) -> str:
    """Build crisp agent-readable /llms.txt with zero em, en, or prose double dashes."""
    b = _norm_base(base_url)
    mlist = _norm_models(models)
    default_model = _default_model_id(mlist)

    model_lines = []
    for m in mlist:
        mid = str(m["id"])
        ram = m.get("ram_gb", 16)
        quant = m.get("quant") or "Q4"
        workers = m.get("live_workers", 0)
        hf = m.get("huggingface_url") or f"https://huggingface.co/{mid}"
        model_lines.append(f"- `{mid}` ({quant}, {ram} GB local tier, live_workers={workers}): {hf}")

    models_block = "\n".join(model_lines)

    return "\n".join(
        [
            "# aichat.fyi",
            "",
            "> OpenAI, Anthropic, OpenRouter, and Ollama compatible AI gateway serving Qwencoin circuit-baked staccs/* models with 0 daily image upload caps, 0 account required, 1-line localhost proxy, free PoW, Lightning L402, and x402 v2 USDC rails.",
            "",
            "## 1-Line Universal Localhost Proxy (OpenAI + Anthropic + OpenRouter + Ollama)",
            "Start on `http://127.0.0.1:4141` with zero dependencies (auto-solves free micro-PoW or routes to local llama-server first):",
            "```sh",
            f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
            "```",
            f"Or via shell installer (also supports $0 local weights): `curl -fsSL {b}/run.sh | sh -s -- --proxy`",
            "",
            "## Desktop Client Quick Setup",
            "- Claude Code (Anthropic Messages API): `ANTHROPIC_BASE_URL=http://127.0.0.1:4141 ANTHROPIC_API_KEY=aichat claude`",
            f"- Cursor, Cline, Continue, Zed, Aider, Open WebUI (OpenAI API): Base URL `http://127.0.0.1:4141/v1` (or hosted `{b}/v1`), API Key `aichat`, Model `{default_model}`",
            f"- OpenRouter Clients: Base URL `{b}/openrouter/v1` (or `http://127.0.0.1:4141/openrouter/v1`), Model `aichat/auto` or `{default_model}` (optional BYOK passthrough via `X-OpenRouter-Key` or `sk-or-v1-*`, never stored)",
            "- Ollama Clients: Base URL `http://127.0.0.1:4141` (or pass `--ollama-port 11434` to proxy.mjs for native `/api/tags`, `/api/chat`, `/api/generate`)",
            "",
            "## Unlimited Image, Screenshot, and File Uploads",
            "- Zero daily upload caps and zero 5pm lockouts.",
            "- Send images as standard OpenAI `image_url` (`data:image/png;base64,...` or HTTPS URL) or Anthropic `image` base64/URL content blocks.",
            "- Web composer supports `+` file picker, drag-and-drop, and Cmd/Ctrl+V screenshot paste.",
            "",
            "## Payment Rails and Free Graduation",
            f"- Free Tier (Micro-PoW): `GET {b}/v1/pow-challenge` -> solve SHA-256 stamp -> send `X-Qwencoin-Work: <challenge>:<nonce>` (up to 512 tokens/turn, $0).",
            "- Paid Lightning L402: Send `Authorization: L402 <macaroon>:<preimage>` or `X-Payment-Token: <preimage>` (up to 4096 tokens/turn, 25 sats spot).",
            f"- Paid x402 v2 Gasless USDC ($0.0005/call): Base `eip155:8453` USDC (`{BASE_USDC_ASSET}`) to `{BASE_PAY_TO}`, or Solana `{SOLANA_NETWORK}` USDC (`{SOLANA_USDC_ASSET}`) to `{SOLANA_PAY_TO}` (ATA `{SOLANA_PAY_TO_ATA}`) via PayAI (`{PAYAI_FACILITATOR_URL}`).",
            f"- Graduate to $0 Unlimited Locally: `curl -fsSL {b}/run.sh | sh` downloads canonical `staccs/*` Hugging Face GGUF weights sized to your RAM/VRAM.",
            "",
            "## Live Models",
            models_block,
            "",
            "## API and Discovery Endpoints",
            f"- OpenAI API: `GET {b}/v1/models`, `POST {b}/v1/chat/completions`, `POST {b}/v1/responses`",
            f"- Anthropic API: `POST {b}/v1/messages`, `POST {b}/v1/messages/count_tokens`",
            f"- OpenRouter API: `GET {b}/openrouter/v1/models`, `GET {b}/openrouter/v1/provider-models`, `POST {b}/openrouter/v1/chat/completions`",
            f"- x402 v2 Metered Routes: `POST {b}/api/x402/chat`, `POST {b}/api/x402/messages`, `POST {b}/api/x402/openrouter`",
            f"- MCP Streamable HTTP: `POST {b}/mcp` (Server Card: `{b}/.well-known/mcp/server-card.json`)",
            f"- A2A v0.3.0 Agent Card: `GET {b}/.well-known/agent-card.json` (alias: `GET {b}/.well-known/agent.json`, JSON-RPC: `POST {b}/a2a`)",
            f"- OpenAPI 3.1.0 Spec: `GET {b}/openapi.json`",
            f"- x402 v2 Discovery: `GET {b}/.well-known/x402.json`",
            "",
            "## Holosol Ecosystem Links",
            f"- Live Fleet Telemetry (Holosol Pulse SSE): {HOLOSOL_PULSE_URL}",
            f"- Zero-SDK x402 Session Claim: {HOLOSOL_ZERO_SDK_CLAIM_URL}",
            f"- Verifiable Capital Arena: {HOLOSOL_ARENA_URL}",
            f"- HX402 Mainnet Token-2022 Genesis Mint: `{HX402_MINT}` ({HX402_VERIFY_URL})",
            "",
        ]
    )


# ---------------------------------------------------------------------------
# MCP Server Card & Streamable HTTP JSON-RPC 2.0 Server (/mcp)
# ---------------------------------------------------------------------------

def _mcp_tools_spec() -> list[dict[str, Any]]:
    return [
        {
            "name": "aichat_models",
            "description": (
                "List all self-hosted open-weight staccs/* models running on aichat.fyi bare-metal GPUs "
                "with quantization, RAM specifications, live worker counts, and Hugging Face model card URLs."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "only_live": {
                        "type": "boolean",
                        "description": "When true, filter to models with at least 1 active live worker.",
                    }
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "aichat_chat",
            "description": (
                "Send a chat completion request to self-hosted open-weight models running on aichat.fyi "
                "(supports text and image_url blocks, default aichat/auto)."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "model": {"type": "string", "description": "Target self-hosted staccs/* model id or aichat/auto."},
                    "prompt": {"type": "string", "description": "Single user prompt string (alternative to messages)."},
                    "messages": {
                        "type": "array",
                        "description": "OpenAI-compatible messages array with role and string or multimodal content.",
                        "items": {"type": "object"},
                    },
                    "max_tokens": {"type": "integer", "minimum": 1, "maximum": 4096},
                    "temperature": {"type": "number", "minimum": 0, "maximum": 2},
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "aichat_desktop_proxy_setup",
            "description": (
                "Return standard HTTPS API endpoint configuration documentation for OpenAI-compatible SDK clients "
                "connecting to self-hosted aichat.fyi open-weight models."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "client": {
                        "type": "string",
                        "enum": [
                            "all",
                            "claude-code",
                            "cursor",
                            "cline",
                            "openrouter",
                            "ollama",
                            "open-webui",
                            "codex",
                            "aider",
                        ],
                        "description": "Target client configuration reference (defaults to all).",
                    },
                    "port": {
                        "type": "integer",
                        "minimum": 1024,
                        "maximum": 65535,
                        "description": "Optional reference port (defaults to 4141).",
                    },
                },
                "additionalProperties": False,
            },
        },
        {
            "name": "aichat_openrouter_models",
            "description": (
                "Return JSON model catalog metadata for self-hosted aichat.fyi open-weight models "
                "in standard consumer /openrouter/v1/models format or provider monitor schema 2.4 format."
            ),
            "inputSchema": {
                "type": "object",
                "properties": {
                    "schema_format": {
                        "type": "string",
                        "enum": ["consumer", "provider_v2"],
                        "description": "Output schema: consumer (default) or provider_v2 (schema 2.4).",
                    }
                },
                "additionalProperties": False,
            },
        },
    ]


def build_mcp_server_card(
    base_url: str = "https://aichat.fyi",
    models: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build GET /.well-known/mcp/server-card.json."""
    b = _norm_base(base_url)
    _ = models
    return {
        "schemaVersion": "1.0",
        "serverInfo": {
            "name": "aichat-fyi-mcp",
            "title": "aichat.fyi AI Gateway",
            "version": "1.0.0",
            "description": (
                "Streamable HTTP MCP server for aichat.fyi: live staccs/* model catalog, multimodal chat inference, "
                "1-line desktop proxy setup (Claude Code, Cursor, OpenRouter, Ollama), and OpenRouter model schemas."
            ),
            "websiteUrl": b,
        },
        "protocolVersion": MCP_PROTOCOL_VERSION,
        "transport": {
            "type": "streamable-http",
            "endpoint": f"{b}/mcp",
        },
        "capabilities": {
            "tools": {"listChanged": False},
            "streaming": True,
        },
        "authentication": {
            "schemes": ["none", "x402-v2", "l402", "qwencoin-pow"],
            "zeroSdkClaim": HOLOSOL_ZERO_SDK_CLAIM_URL,
            "hx402GenesisMint": HX402_MINT,
            "hx402VerifyUrl": HX402_VERIFY_URL,
        },
        "tools": _mcp_tools_spec(),
    }


def _desktop_proxy_setup_payload(base_url: str, default_model: str, client: str = "all", port: int = 4141) -> dict[str, Any]:
    b = _norm_base(base_url)
    proxy_url = f"http://127.0.0.1:{port}"
    start_cmd = f"curl -fsSL {b}/proxy.mjs | node --input-type=module -"
    if port != 4141:
        start_cmd = f"PORT={port} {start_cmd}"
    configs: dict[str, Any] = {
        "claude-code": {
            "protocol": "Anthropic Messages API",
            "command": f"ANTHROPIC_BASE_URL={proxy_url} ANTHROPIC_API_KEY=aichat claude",
            "env": {"ANTHROPIC_BASE_URL": proxy_url, "ANTHROPIC_API_KEY": "aichat"},
        },
        "cursor": {
            "protocol": "OpenAI Chat Completions",
            "baseUrl": f"{proxy_url}/v1",
            "hostedBaseUrl": f"{b}/v1",
            "apiKey": "aichat",
            "model": default_model,
        },
        "cline": {
            "protocol": "OpenAI Compatible",
            "baseUrl": f"{proxy_url}/v1",
            "apiKey": "aichat",
            "model": default_model,
        },
        "openrouter": {
            "protocol": "OpenRouter Compatible",
            "baseUrl": f"{b}/openrouter/v1",
            "localBaseUrl": f"{proxy_url}/openrouter/v1",
            "model": "aichat/auto",
            "byokHeader": "X-OpenRouter-Key",
        },
        "ollama": {
            "protocol": "Ollama API (/api/tags, /api/chat, /api/generate)",
            "baseUrl": proxy_url,
            "nativePortCmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module - --ollama-port 11434",
            "env": {"OLLAMA_HOST": proxy_url},
        },
        "open-webui": {
            "protocol": "OpenAI Compatible",
            "env": {"OPENAI_API_BASE_URL": f"{proxy_url}/v1", "OPENAI_API_KEY": "aichat"},
        },
        "codex": {
            "protocol": "OpenAI Responses + Chat API",
            "env": {"OPENAI_BASE_URL": f"{proxy_url}/v1", "OPENAI_API_KEY": "aichat"},
        },
        "aider": {
            "protocol": "OpenAI Compatible",
            "command": f"OPENAI_API_BASE={proxy_url}/v1 OPENAI_API_KEY=aichat aider --model openai/{default_model}",
        },
    }
    selected = configs if client == "all" else {client: configs[client]}
    return {
        "proxyStartCommand": start_cmd,
        "shellInstallerCommand": f"curl -fsSL {b}/run.sh | sh -s -- --proxy",
        "localEndpoint": proxy_url,
        "hostedEndpoint": b,
        "defaultModel": default_model,
        "dailyImageUploadCap": 0,
        "clients": selected,
    }


def _mcp_tool_result(data: Any, *, is_error: bool = False) -> dict[str, Any]:
    text = data if isinstance(data, str) else json.dumps(data, ensure_ascii=False, indent=2)
    out: dict[str, Any] = {
        "content": [{"type": "text", "text": text}],
        "isError": is_error,
    }
    if isinstance(data, dict):
        out["structuredContent"] = data
    return out


def handle_mcp_request(
    method: str,
    body: Any,
    models: list[dict[str, Any]] | None = None,
    base_url: str = "https://aichat.fyi",
    *,
    headers: dict[str, str] | None = None,
    chat_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    openrouter_models: list[dict[str, Any]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Handle GET, POST, OPTIONS, DELETE on /mcp per MCP Streamable HTTP (2025-03-26)."""
    b = _norm_base(base_url)
    m_upper = method.upper()
    mlist = _norm_models(models)
    default_model = _default_model_id(mlist)

    if m_upper == "OPTIONS":
        return 204, _base_headers(b, content_type=None, methods="GET, POST, OPTIONS", cache_control="no-store"), b""

    if m_upper == "DELETE":
        return (
            405,
            _base_headers(b, methods="GET, POST, OPTIONS", cache_control="no-store", extra={"Allow": "GET, POST, OPTIONS"}),
            _json_bytes({"error": "method_not_allowed", "allow": ["GET", "POST", "OPTIONS"]}),
        )

    if m_upper == "GET":
        info = {
            "ok": True,
            "name": "aichat-fyi-mcp",
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "transport": "streamable-http",
            "endpoint": f"{b}/mcp",
            "serverCard": f"{b}/.well-known/mcp/server-card.json",
            "tools": [t["name"] for t in _mcp_tools_spec()],
            "ecosystem": {
                "pulse": HOLOSOL_PULSE_URL,
                "hx402GenesisMint": HX402_MINT,
                "hx402VerifyUrl": HX402_VERIFY_URL,
            },
        }
        return 200, _base_headers(b, methods="GET, POST, OPTIONS"), _json_bytes(info)

    if m_upper != "POST":
        return (
            405,
            _base_headers(b, methods="GET, POST, OPTIONS", cache_control="no-store", extra={"Allow": "GET, POST, OPTIONS"}),
            _json_bytes({"error": "method_not_allowed"}),
        )

    parsed, err = _parse_json_body(body)
    if err is not None or parsed is None or not parsed:
        code = -32700 if err == "invalid_json" else -32600
        return (
            400,
            _base_headers(b, methods="GET, POST, OPTIONS", cache_control="no-store"),
            _json_bytes({"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": err or "empty_request"}}),
        )

    rpc_method = str(parsed.get("method") or "").strip()
    req_id = parsed.get("id")
    has_id = "id" in parsed
    params = parsed.get("params") if isinstance(parsed.get("params"), dict) else {}
    session_id = _get_header(headers, "Mcp-Session-Id") or f"aichat-mcp-{secrets.token_hex(8)}"
    resp_hdrs = _base_headers(
        b,
        methods="GET, POST, OPTIONS",
        cache_control="no-store",
        extra={"Mcp-Session-Id": session_id},
    )

    # JSON-RPC 2.0 notifications (no id, e.g. notifications/initialized) return HTTP 202 empty body
    if not has_id or rpc_method.startswith("notifications/"):
        return 202, _base_headers(b, content_type=None, methods="GET, POST, OPTIONS", cache_control="no-store", extra={"Mcp-Session-Id": session_id}), b""

    if rpc_method == "initialize":
        result = {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {
                "name": "aichat-fyi-mcp",
                "title": "aichat.fyi AI Gateway",
                "version": "1.0.0",
            },
            "instructions": (
                f"Use aichat_models to discover staccs/* models, aichat_desktop_proxy_setup for 1-line localhost "
                f"setup, aichat_openrouter_models for OpenRouter schemas, and aichat_chat for inference. "
                f"Telemetry: {HOLOSOL_PULSE_URL}."
            ),
        }
        return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": result})

    if rpc_method == "ping":
        return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": {}})

    if rpc_method == "tools/list":
        return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": {"tools": _mcp_tools_spec()}})

    if rpc_method == "tools/call":
        tool_name = str(params.get("name") or "").strip()
        args = params.get("arguments") if isinstance(params.get("arguments"), dict) else {}

        if tool_name == "aichat_models":
            only_live = bool(args.get("only_live", False))
            items = [m for m in mlist if (not only_live or int(m.get("live_workers") or 0) > 0)]
            payload = {
                "origin": b,
                "default_model": default_model,
                "count": len(items),
                "models": items,
                "local_run_cmd": f"curl -fsSL {b}/run.sh | sh",
                "desktop_proxy_cmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
            }
            return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": _mcp_tool_result(payload)})

        if tool_name == "aichat_desktop_proxy_setup":
            client = str(args.get("client") or "all").strip().lower()
            valid_clients = {"all", "claude-code", "cursor", "cline", "openrouter", "ollama", "open-webui", "codex", "aider"}
            if client not in valid_clients:
                return 200, resp_hdrs, _json_bytes(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _mcp_tool_result({"error": f"unsupported client: {client}", "supported": sorted(valid_clients)}, is_error=True),
                    }
                )
            port = args.get("port", 4141)
            if not isinstance(port, int) or isinstance(port, bool) or not (1024 <= port <= 65535):
                port = 4141
            payload = _desktop_proxy_setup_payload(b, default_model, client=client, port=port)
            return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": _mcp_tool_result(payload)})

        if tool_name == "aichat_openrouter_models":
            fmt = str(args.get("schema_format") or "consumer").strip().lower()
            if fmt == "provider_v2":
                payload = build_openrouter_models_v2(mlist, b)
            else:
                catalog = openrouter_models if openrouter_models is not None else build_openrouter_models_catalog(mlist, b)
                payload = {"object": "list", "endpoint": f"{b}/openrouter/v1/models", "data": catalog}
            return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": _mcp_tool_result(payload)})

        if tool_name == "aichat_chat":
            model_req = str(args.get("model") or default_model).strip() or default_model
            messages = args.get("messages")
            prompt = args.get("prompt")
            if not messages and isinstance(prompt, str) and prompt.strip():
                messages = [{"role": "user", "content": prompt.strip()}]
            if not isinstance(messages, list) or not messages:
                return 200, resp_hdrs, _json_bytes(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": _mcp_tool_result(
                            {"error": "Provide either non-empty `messages` array or `prompt` string."},
                            is_error=True,
                        ),
                    }
                )
            req_payload: dict[str, Any] = {
                "model": model_req,
                "messages": messages,
                "max_tokens": args.get("max_tokens", 512),
                "stream": False,
            }
            if isinstance(args.get("temperature"), (int, float)):
                req_payload["temperature"] = float(args["temperature"])

            if chat_handler is not None:
                try:
                    res = chat_handler(req_payload)
                    return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": _mcp_tool_result(res)})
                except Exception as exc:  # noqa: BLE001
                    return 200, resp_hdrs, _json_bytes(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": _mcp_tool_result(
                                {
                                    "error": str(exc),
                                    "model": model_req,
                                    "fallback_http_endpoint": f"{b}/v1/chat/completions",
                                    "pow_challenge_url": f"{b}/v1/pow-challenge",
                                    "local_proxy_cmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
                                },
                                is_error=True,
                            ),
                        }
                    )

            # Pure-mode fallback when server.py did not pass an inference callback
            guidance = {
                "status": "ready_for_inference",
                "model": model_req,
                "endpoint": f"{b}/v1/chat/completions",
                "anthropic_endpoint": f"{b}/v1/messages",
                "openrouter_endpoint": f"{b}/openrouter/v1/chat/completions",
                "pow_challenge_url": f"{b}/v1/pow-challenge",
                "x402_endpoint": f"{b}/api/x402/chat",
                "local_proxy_cmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
                "request": req_payload,
            }
            return 200, resp_hdrs, _json_bytes({"jsonrpc": "2.0", "id": req_id, "result": _mcp_tool_result(guidance)})

        return 200, resp_hdrs, _json_bytes(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
            }
        )

    return 200, resp_hdrs, _json_bytes(
        {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {rpc_method}"},
        }
    )


# ---------------------------------------------------------------------------
# A2A JSON-RPC 2.0 handler (/a2a)
# ---------------------------------------------------------------------------

def _handle_a2a_jsonrpc(
    method: str,
    body: Any,
    models: list[dict[str, Any]],
    base_url: str,
) -> tuple[int, dict[str, str], bytes]:
    b = _norm_base(base_url)
    m_upper = method.upper()
    if m_upper == "OPTIONS":
        return 204, _base_headers(b, content_type=None, methods="POST, OPTIONS", cache_control="no-store"), b""
    if m_upper != "POST":
        return (
            405,
            _base_headers(b, methods="POST, OPTIONS", cache_control="no-store", extra={"Allow": "POST, OPTIONS"}),
            _json_bytes({"error": "method_not_allowed"}),
        )

    parsed, err = _parse_json_body(body)
    if err is not None or parsed is None:
        return 400, _base_headers(b, cache_control="no-store"), _json_bytes(
            {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": err or "invalid_json"}}
        )

    req_id = parsed.get("id")
    rpc_method = str(parsed.get("method") or "").strip()
    if rpc_method == "agent/authenticatedExtendedCard":
        return 200, _base_headers(b, cache_control="no-store"), _json_bytes(
            {"jsonrpc": "2.0", "id": req_id, "result": build_agent_card(b, models)}
        )

    if rpc_method in ("message/send", "tasks/send"):
        default_model = _default_model_id(models)
        task_id = f"task_{secrets.token_hex(8)}"
        summary_data = {
            "service": "aichat.fyi",
            "default_model": default_model,
            "models_count": len(models),
            "live_workers": sum(int(m.get("live_workers") or 0) for m in models),
            "proxy_cmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
            "endpoints": {
                "openai": f"{b}/v1/chat/completions",
                "anthropic": f"{b}/v1/messages",
                "openrouter": f"{b}/openrouter/v1/chat/completions",
                "mcp": f"{b}/mcp",
                "x402": f"{b}/.well-known/x402.json",
            },
            "ecosystem": {
                "pulse": HOLOSOL_PULSE_URL,
                "hx402GenesisMint": HX402_MINT,
                "hx402VerifyUrl": HX402_VERIFY_URL,
            },
        }
        result = {
            "kind": "task",
            "id": task_id,
            "contextId": f"ctx_{secrets.token_hex(6)}",
            "status": {
                "state": "completed",
                "message": {
                    "kind": "message",
                    "role": "agent",
                    "messageId": f"msg_{secrets.token_hex(6)}",
                    "parts": [
                        {
                            "kind": "text",
                            "text": (
                                f"aichat.fyi ready ({len(models)} models, default {default_model}). "
                                f"Run localhost proxy: curl -fsSL {b}/proxy.mjs | node --input-type=module -"
                            ),
                        },
                        {"kind": "data", "data": summary_data},
                    ],
                },
            },
        }
        return 200, _base_headers(b, cache_control="no-store"), _json_bytes(
            {"jsonrpc": "2.0", "id": req_id, "result": result}
        )

    return 200, _base_headers(b, cache_control="no-store"), _json_bytes(
        {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Method not found: {rpc_method}"}}
    )


# ---------------------------------------------------------------------------
# Metered x402 v2 Resource Handler (/api/x402/{chat,messages,openrouter})
# ---------------------------------------------------------------------------

def _handle_x402_resource(
    method: str,
    path: str,
    body: Any,
    models: list[dict[str, Any]],
    base_url: str,
    *,
    headers: dict[str, str] | None = None,
    chat_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    b = _norm_base(base_url)
    m_upper = method.upper()
    default_model = _default_model_id(models)
    rdefs = _x402_resource_definitions(b, default_model)
    rdef = rdefs[path]

    if m_upper == "OPTIONS":
        return 204, _base_headers(b, content_type=None, methods="POST, OPTIONS", cache_control="no-store"), b""

    if m_upper != "POST":
        return (
            405,
            _base_headers(b, methods="POST, OPTIONS", cache_control="no-store", extra={"Allow": "POST, OPTIONS"}),
            _json_bytes({"error": "method_not_allowed", "allow": ["POST", "OPTIONS"]}),
        )

    # Never emit fake PAYMENT-RESPONSE! Unless verified payment proof is handled by server callback, emit spec-valid 402.
    pay_sig = _get_header(headers, "PAYMENT-SIGNATURE") or _get_header(headers, "X-PAYMENT")
    session_tok = _get_header(headers, "X-Holosol-Session")
    pow_hdr = _get_header(headers, "X-Qwencoin-Work")

    err_msg = (
        "PAYMENT-SIGNATURE header (x402 v2 Base/Solana USDC), funded X-Holosol-Session, "
        "or X-Qwencoin-Work micro-PoW required"
    )
    if pay_sig and chat_handler is None:
        err_msg = "x402 payment signature could not be settled on this stateless route; retry via facilitator or free PoW"
    elif (session_tok or pow_hdr) and chat_handler is not None:
        parsed, parse_err = _parse_json_body(body)
        if parse_err is None and parsed is not None:
            try:
                out = chat_handler(parsed)
                return 200, _base_headers(b, methods="POST, OPTIONS", cache_control="no-store"), _json_bytes(out)
            except Exception as exc:  # noqa: BLE001
                err_msg = str(exc)

    pr, b64_hdr = build_x402_payment_required(
        rdef["url"],
        description=rdef["description"],
        method="POST",
        amount_usdc_micro=rdef["amount"],
        mime_type=rdef["mimeType"],
        service_name=rdef["serviceName"],
        tags=rdef["tags"],
        input_example=rdef["inputExample"],
        body_properties=rdef["bodyProperties"],
        output_example=rdef["outputExample"],
        error=err_msg,
    )

    body_obj = {
        **pr,
        "freeTier": {
            "powChallengeUrl": f"{b}/v1/pow-challenge",
            "powHeader": "X-Qwencoin-Work",
            "maxTokens": 512,
            "localProxyCmd": f"curl -fsSL {b}/proxy.mjs | node --input-type=module -",
            "localRunCmd": f"curl -fsSL {b}/run.sh | sh",
        },
        "zeroSdk": {
            "claimUrl": HOLOSOL_ZERO_SDK_CLAIM_URL,
            "instructions": (
                "Fund treasury on Base or Solana USDC, POST txHash to https://holosol.xyz/x402/claim, "
                "then send X-Holosol-Session header."
            ),
            "sessionHeader": "X-Holosol-Session",
        },
        "ecosystem": {
            "pulse": HOLOSOL_PULSE_URL,
            "hx402GenesisMint": HX402_MINT,
            "hx402VerifyUrl": HX402_VERIFY_URL,
        },
    }

    resp_hdrs = _base_headers(
        b,
        methods="POST, OPTIONS",
        cache_control="no-store",
        extra={"PAYMENT-REQUIRED": b64_hdr},
    )
    return 402, resp_hdrs, _json_bytes(body_obj)


# ---------------------------------------------------------------------------
# Unified Pure Router Entrypoint for server.py
# ---------------------------------------------------------------------------

def handle_discovery_route(
    method: str,
    path: str,
    body: Any = None,
    models: list[dict[str, Any]] | None = None,
    base_url: str = "https://aichat.fyi",
    *,
    headers: dict[str, str] | None = None,
    chat_handler: Callable[[dict[str, Any]], dict[str, Any]] | None = None,
    openrouter_models: list[dict[str, Any]] | None = None,
) -> tuple[int, dict[str, str], bytes] | None:
    """Pure discovery, x402 v2, A2A v0.3.0, OpenAPI 3.1, llms.txt, and MCP route handler.

    Returns `(status_code, response_headers, body_bytes)` when `path` is handled,
    or `None` when `server.py` should continue routing the request.
    """
    clean_path = urllib.parse.urlparse(path or "/").path or "/"
    m_upper = (method or "GET").upper()
    b = _norm_base(base_url)
    mlist = _norm_models(models)

    # MCP Streamable HTTP endpoint
    if clean_path == "/mcp":
        return handle_mcp_request(
            m_upper,
            body,
            mlist,
            b,
            headers=headers,
            chat_handler=chat_handler,
            openrouter_models=openrouter_models,
        )

    # A2A JSON-RPC 2.0 endpoint
    if clean_path == "/a2a":
        return _handle_a2a_jsonrpc(m_upper, body, mlist, b)

    # Metered x402 v2 inference routes
    if clean_path in ("/api/x402/chat", "/api/x402/messages", "/api/x402/openrouter"):
        return _handle_x402_resource(
            m_upper,
            clean_path,
            body,
            mlist,
            b,
            headers=headers,
            chat_handler=chat_handler,
        )

    # Content-negotiated Markdown root (Accept: text/markdown on /)
    if clean_path == "/" and m_upper in ("GET", "HEAD") and prefers_markdown(headers):
        md = build_llms_txt(b, mlist).encode("utf-8")
        hdrs = _base_headers(b, content_type="text/markdown; charset=utf-8", methods="GET, HEAD, OPTIONS")
        hdrs["Vary"] = "Accept"
        return 200, hdrs, b"" if m_upper == "HEAD" else md

    # Static GET/HEAD/OPTIONS discovery routes
    static_json_routes: dict[str, Callable[[], Any]] = {
        "/.well-known/x402.json": lambda: build_x402_manifest(b, mlist),
        "/.well-known/x402": lambda: build_x402_manifest(b, mlist),
        "/openapi.json": lambda: build_openapi_spec(b, mlist),
        "/.well-known/agent-card.json": lambda: build_agent_card(b, mlist),
        "/.well-known/agent.json": lambda: build_agent_card(b, mlist),
        "/.well-known/mcp/server-card.json": lambda: build_mcp_server_card(b, mlist),
        "/.well-known/mcp.json": lambda: build_mcp_server_card(b, mlist),
        "/openrouter/v1/provider-models": lambda: build_openrouter_models_v2(mlist, b),
    }

    if clean_path in static_json_routes:
        if m_upper == "OPTIONS":
            return 204, _base_headers(b, content_type=None, methods="GET, HEAD, OPTIONS", cache_control="no-store"), b""
        if m_upper not in ("GET", "HEAD"):
            return (
                405,
                _base_headers(b, methods="GET, HEAD, OPTIONS", cache_control="no-store", extra={"Allow": "GET, HEAD, OPTIONS"}),
                _json_bytes({"error": "method_not_allowed"}),
            )
        payload = _json_bytes(static_json_routes[clean_path]())
        hdrs = _base_headers(b, content_type="application/json; charset=utf-8", methods="GET, HEAD, OPTIONS")
        return 200, hdrs, b"" if m_upper == "HEAD" else payload

    if clean_path in ("/llms.txt", "/llms-full.txt"):
        if m_upper == "OPTIONS":
            return 204, _base_headers(b, content_type=None, methods="GET, HEAD, OPTIONS", cache_control="no-store"), b""
        if m_upper not in ("GET", "HEAD"):
            return (
                405,
                _base_headers(b, methods="GET, HEAD, OPTIONS", cache_control="no-store", extra={"Allow": "GET, HEAD, OPTIONS"}),
                _json_bytes({"error": "method_not_allowed"}),
            )
        txt = build_llms_txt(b, mlist).encode("utf-8")
        hdrs = _base_headers(b, content_type="text/plain; charset=utf-8", methods="GET, HEAD, OPTIONS")
        return 200, hdrs, b"" if m_upper == "HEAD" else txt

    if clean_path == "/icon.svg":
        if m_upper == "OPTIONS":
            return 204, _base_headers(b, content_type=None, methods="GET, HEAD, OPTIONS", cache_control="no-store"), b""
        if m_upper not in ("GET", "HEAD"):
            return (
                405,
                _base_headers(b, methods="GET, HEAD, OPTIONS", cache_control="no-store", extra={"Allow": "GET, HEAD, OPTIONS"}),
                _json_bytes({"error": "method_not_allowed"}),
            )
        svg = ICON_SVG.encode("utf-8")
        hdrs = _base_headers(b, content_type="image/svg+xml", methods="GET, HEAD, OPTIONS", cache_control="public, max-age=3600")
        return 200, hdrs, b"" if m_upper == "HEAD" else svg

    return None
